//! A* search over decoder sequences.
//!
//! Each node is a piece of text plus the decoder path that produced it. Expanding a node
//! runs every applicable decoder on the text; each output becomes a child, and outputs the
//! decoder's own checker flagged as plaintext become result nodes.
//!
//! Nodes are ordered by `f = g + h`, where `g` is the summed [`edge_cost`] of the path and
//! `h` is [`generate_heuristic`]. Ties go to the deeper node. Up to `PARALLEL_BATCH_SIZE`
//! nodes are expanded concurrently per iteration, and within a node all decoders run
//! concurrently (on WebAssembly, one after another: see [`crate::parallel`]).

use crate::cli_pretty_printing::decoded_how_many_times;
use crate::clock::Deadline;
use crate::decoders::hash_decoder::may_be_crackable;
use crate::decoders::interface::Crack;
use crate::decoders::modhex_decoder::is_modhex;
use crate::decoders::reverse_each_word_decoder::reads_backwards;
use crate::decoders::xxencode_decoder::is_xxencoded_file;
use crate::decoders::DECODER_MAP;
use crate::filtration_system::get_all_decoders;

use log::{debug, trace};
use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};

use crate::parallel::*;
use dashmap::DashSet;

use crate::checkers::athena::Athena;
use crate::checkers::checker_type::{Check, Checker};
use crate::checkers::english::EnglishChecker;
use crate::checkers::lemmeknow_checker::{is_ctf_flag_shaped, is_unmarked_ctf_flag};
use crate::checkers::CheckerTypes;
use crate::config::get_config;
use crate::searchers::helper_functions::{
    calculate_string_worth, check_if_string_cant_be_decoded, edge_cost, generate_heuristic,
    is_common_sequence, update_decoder_stats,
};
use crate::storage::wait_athena_storage;
use crate::DecoderResult;
use gibberish_or_not::Sensitivity;

/// Clear the seen-set once it grows past this many entries.
const PRUNE_THRESHOLD: usize = 200_000;

/// Number of nodes to expand in parallel per iteration of the main loop.
const PARALLEL_BATCH_SIZE: usize = 10;

/// A search that ends with at least this many queued nodes frees them on another
/// thread, see [`free_leftovers`].
const FREE_IN_BACKGROUND_MIN_NODES: usize = 1_000;

/// Frees what a finished search leaves behind (`queued_nodes` nodes and the seen-sets).
///
/// The caller gets its answer, or its timeout, only once the search thread has finished,
/// and a search can end with hundreds of thousands of queued nodes, each holding its
/// text and decoder path: freeing them took up to a quarter of a second. Big leftovers
/// are therefore freed on a new thread. Small ones are freed here, which is cheaper than
/// starting a thread, and so are big ones if the thread can't be started, and on
/// WebAssembly, which has no threads.
fn free_leftovers<T: Send + 'static>(leftovers: T, queued_nodes: usize) {
    if cfg!(target_family = "wasm") || queued_nodes < FREE_IN_BACKGROUND_MIN_NODES {
        return;
    }
    // If the thread can't be started the closure, and with it `leftovers`, is dropped here.
    let _ = std::thread::Builder::new()
        .name("ciphey-free-search".to_string())
        .spawn(move || drop(leftovers));
}

/// Hash for the seen-set.
fn calculate_hash(text: &str) -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let mut hasher = DefaultHasher::new();
    text.hash(&mut hasher);
    hasher.finish()
}

/// A search node.
#[derive(Debug)]
struct AStarNode {
    /// Text at this node (exactly one string) and the decoder path to it.
    state: DecoderResult,
    /// Number of decoders applied.
    depth: u32,
    /// g: summed `edge_cost` along the path.
    cost: f32,
    /// f = g + h.
    total_cost: f32,
    /// The last decoder's checker identified `state.text` as plaintext.
    is_result: bool,
    /// Unique within the search, in the order nodes were made: the input is 0. Set when
    /// the batch that made the node is collected. 32 bits keep the open set's nodes small;
    /// a search makes a few million nodes a minute.
    id: u32,
    /// The id of the node it was decoded from, [`NO_PARENT`] for the input.
    parent: u32,
}

/// [`AStarNode::parent`] of the input.
const NO_PARENT: u32 = u32::MAX;

impl Ord for AStarNode {
    fn cmp(&self, other: &Self) -> Ordering {
        // Min-heap on f; deeper node wins ties.
        other
            .total_cost
            .partial_cmp(&self.total_cost)
            .unwrap_or(Ordering::Equal)
            .then_with(|| self.depth.cmp(&other.depth))
    }
}

impl PartialOrd for AStarNode {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for AStarNode {
    fn eq(&self, other: &Self) -> bool {
        self.total_cost == other.total_cost && self.depth == other.depth
    }
}

impl Eq for AStarNode {}

/// The open set.
#[derive(Default)]
struct ThreadSafePriorityQueue {
    /// Backing heap.
    queue: Mutex<BinaryHeap<AStarNode>>,
}

impl ThreadSafePriorityQueue {
    /// Empty queue.
    fn new() -> Self {
        ThreadSafePriorityQueue {
            queue: Mutex::new(BinaryHeap::new()),
        }
    }

    /// Push one node.
    fn push(&self, node: AStarNode) {
        self.queue.lock().unwrap().push(node);
    }

    /// Whether the queue is empty.
    fn is_empty(&self) -> bool {
        self.queue.lock().unwrap().is_empty()
    }

    /// Number of queued nodes.
    fn len(&self) -> usize {
        self.queue.lock().unwrap().len()
    }

    /// Pop up to `batch_size` nodes.
    fn extract_batch(&self, batch_size: usize) -> Vec<AStarNode> {
        let mut queue = self.queue.lock().unwrap();
        let mut batch = Vec::with_capacity(batch_size);
        for _ in 0..batch_size {
            match queue.pop() {
                Some(node) => batch.push(node),
                None => break,
            }
        }
        batch
    }
}

/// Skip edges that cannot make progress: a reciprocal decoder applied twice is the
/// identity, and two consecutive Caesar shifts (or substitutions, etc.) collapse into one.
/// Binary-to-text encodings are exempt since `base64(base64(x))` is a common layering.
fn should_try_decoder(decoder: &(dyn Crack + Sync), last: Option<&crate::CrackResult>) -> bool {
    let Some(last) = last else {
        return true;
    };
    let name = decoder.get_name();
    if last.decoder != name {
        return true;
    }
    if decoder.get_tags().contains(&"reciprocal") {
        return false;
    }
    is_common_sequence(last.decoder, name)
}

/// Whether the decoder of `step` is tagged `program`: its output can be a tiny part of its
/// input by design. A steganography decoder (Zero-width) returns the hidden message
/// without its cover text, which can be any length, an interpreter prints less than its
/// program, and Chuck Norris unary and Manchester code take about 20 characters to write one.
fn shrinks_by_design(step: &crate::CrackResult) -> bool {
    DECODER_MAP
        .get(step.decoder)
        .is_some_and(|decoder| decoder.get::<()>().get_tags().contains(&"program"))
}

/// Reject results no correct answer could look like: under 3 chars, mostly non-printable,
/// under 5% of the input length (no decoder shrinks text that much, except the ones in
/// [`shrinks_by_design`], wherever they are in the path), an English-checker hit that is
/// more than a third punctuation, or a CTF flag without a flag word in its prefix
/// (`SEKAI{...}`) when the input was already shaped like a flag: Caesar, Atbash, Vigenère
/// and their combinations with Reverse keep that shape, so such a result is just the input
/// with its letters changed.
fn result_passes_sanity(node: &AStarNode, original_input_len: usize, input_is_flag: bool) -> bool {
    let Some(text) = node.state.text.first() else {
        return false;
    };
    if check_if_string_cant_be_decoded(text) {
        return false;
    }
    if input_is_flag && is_unmarked_ctf_flag(text) {
        return false;
    }
    // The steps after a program-tagged one can't undo its shrinking: in
    // AAEncode -> Base64 the answer is a fraction of the Base64 the program printed.
    if original_input_len >= 40
        && text.chars().count() * 20 < original_input_len
        && !node.state.path.iter().any(shrinks_by_design)
    {
        return false;
    }
    // gibberish_or_not at Medium passes strings like `-t{)-+&it|{})h"#/,")isoe'$h` on bigrams.
    if let Some(last) = node.state.path.last() {
        if last.checker_name == "English Checker" {
            let total = text.chars().count().max(1);
            let symbols = text
                .chars()
                .filter(|c| !c.is_alphanumeric() && !c.is_whitespace())
                .count();
            if symbols * 3 > total {
                return false;
            }
        }
    }
    true
}

/// Run every applicable decoder on the node's text, with an Athena checker at
/// `sensitivity`, and return the children. Decoders that haven't started when the search
/// is stopped or `deadline` passes are skipped.
fn expand_node(
    current_node: &AStarNode,
    seen_strings: &DashSet<u64>,
    stop: &Arc<AtomicBool>,
    deadline: Deadline,
    sensitivity: Sensitivity,
) -> Vec<AStarNode> {
    if stop.load(AtomicOrdering::Relaxed) || deadline.has_passed() {
        return Vec::new();
    }

    let Some(text) = current_node.state.text.first() else {
        return Vec::new();
    };
    let last_decoder = current_node.state.path.last();
    let decoders = get_all_decoders();
    // Modhex is only letters, which most ciphers can turn into English-looking junk
    let is_modhex = is_modhex(text);
    // ROT18 changes the digits in a file and keeps the words around the data, which pass for
    // English then
    let is_xxencoded_file = is_xxencoded_file(text);

    decoders
        .components
        .par_iter()
        .filter(|d| should_try_decoder(d.as_ref(), last_decoder))
        .filter(|d| !is_modhex || matches!(d.get_name(), "Modhex" | "Reverse"))
        .filter(|d| !is_xxencoded_file || d.get_name() == "Xxencode")
        .filter(|d| d.get_name() != "Hash" || may_be_crackable(text))
        .flat_map_iter(|decoder| {
            let mut children = Vec::new();
            if stop.load(AtomicOrdering::Relaxed) || deadline.has_passed() {
                return children;
            }

            let checker =
                CheckerTypes::CheckAthena(Checker::<Athena>::new().with_sensitivity(sensitivity));
            let mut result = decoder.crack(text, &checker);

            // Taken out so the per-candidate clones below don't copy every candidate.
            let Some(candidates) = result.unencrypted_text.take() else {
                update_decoder_stats(decoder.get_name(), false);
                return children;
            };

            if result.success {
                let plaintext = candidates.first().cloned().unwrap_or_default();
                if !plaintext.is_empty() {
                    result.unencrypted_text = Some(candidates);
                    let mut path = current_node.state.path.clone();
                    path.push(result);
                    children.push(AStarNode {
                        state: DecoderResult {
                            text: vec![plaintext],
                            path,
                        },
                        depth: current_node.depth + 1,
                        // Every result step costs the same, so results found in the same
                        // step that tie on confidence keep the decoder list's order:
                        // `filter_and_get_decoders` puts each decoder before the ones that
                        // turn its input into junk the checkers accept.
                        cost: current_node.cost + 1.0,
                        total_cost: f32::NEG_INFINITY,
                        is_result: true,
                        id: 0,
                        parent: current_node.id,
                    });
                    update_decoder_stats(decoder.get_name(), true);
                }
                return children;
            }

            let step_cost = edge_cost(decoder.as_ref(), candidates.len());
            let mut produced_any = false;
            for candidate in candidates {
                if candidate.is_empty() || !calculate_string_worth(&candidate) {
                    continue;
                }
                if !seen_strings.insert(calculate_hash(&candidate)) {
                    continue;
                }
                produced_any = true;

                let mut path = current_node.state.path.clone();
                let mut step = result.clone();
                step.unencrypted_text = Some(vec![candidate.clone()]);
                path.push(step);

                let cost = current_node.cost + step_cost;
                let heuristic = generate_heuristic(&candidate, &path, Some(decoder.as_ref()));
                children.push(AStarNode {
                    state: DecoderResult {
                        text: vec![candidate],
                        path,
                    },
                    depth: current_node.depth + 1,
                    cost,
                    total_cost: cost + heuristic,
                    is_result: false,
                    id: 0,
                    parent: current_node.id,
                });
            }
            update_decoder_stats(decoder.get_name(), produced_any);
            children
        })
        .collect()
}

/// Sort key for competing results from one batch: regex-style checker hits and strict
/// English hits first, lenient English hits second, then cheaper paths. Without this a
/// Vigenere output that scrapes past the Medium English check can beat a correct Reverse.
///
/// Before the cost comes whether a text reached by reversing has its words in the wrong order:
/// `Reverse → atbash` and `Reverse each word → atbash` give the same words.
fn result_confidence(node: &AStarNode) -> (u8, bool, f32) {
    let Some(text) = node.state.text.first() else {
        return (u8::MAX, false, f32::INFINITY);
    };
    let Some(last) = node.state.path.last() else {
        return (u8::MAX, false, f32::INFINITY);
    };
    let class = if last.checker_name == "English Checker" {
        let strict = Checker::<EnglishChecker>::new().with_sensitivity(Sensitivity::Low);
        if strict.check(text).is_identified {
            0
        } else {
            1
        }
    } else {
        0
    };
    let is_reversed =
        |step: &crate::CrackResult| matches!(step.decoder, "Reverse" | "Reverse each word");
    let backwards = node.state.path.iter().any(is_reversed) && reads_backwards(text);
    (class, backwards, node.cost)
}

/// Keeps only the first result for each text, in batch order (for one node's results, the
/// order the decoders are listed in).
///
/// When two decoders find the same plaintext in one step, the list order says which one
/// describes it (Quoted-Printable before Hexadecimal for `=48=65`). Results are then
/// sorted by checker class and path cost, so a duplicate found from a cheaper node of the
/// same batch must not get the chance to come first.
fn keep_first_of_each_text(results: &mut Vec<AStarNode>) {
    let mut seen = std::collections::HashSet::new();
    results.retain(|node| {
        node.state
            .text
            .first()
            .is_none_or(|text| seen.insert(calculate_hash(text)))
    });
}

/// How [`AStar::step`] left the search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StepEnd {
    /// There is more to search.
    Running,
    /// A result was sent, and the search stopped (not in `top_results` mode).
    Found,
    /// Nothing is left to search. `None` was sent.
    Exhausted,
    /// The stop flag was set or the deadline passed.
    Stopped,
}

/// A node [`AStar::step`] expanded, as it reports it to its watcher.
pub(crate) struct Expanded<'a> {
    /// The node's text and the decoder path to it
    pub(crate) state: &'a DecoderResult,
    /// The node's id: unique within the search, the input is 0
    pub(crate) id: u64,
    /// The id of the node it was decoded from, `None` for the input
    pub(crate) parent: Option<u64>,
    /// Decoders applied
    pub(crate) depth: u32,
    /// Its A* priority, f = g + h: the open set expands the lowest first
    pub(crate) total_cost: f32,
    /// How many of the children expanding it made were queued: results and texts the
    /// search had already seen aren't
    pub(crate) children: usize,
}

/// What [`AStar::step`] calls for each node it expanded.
pub(crate) type Watcher<'w> = &'w mut dyn FnMut(&Expanded<'_>);

/// What [`AStar::step`] calls with each result and the id of the node it was decoded from,
/// or with `(None, None)` once the search space is exhausted.
pub(crate) type Sender<'s> = &'s mut dyn FnMut(Option<DecoderResult>, Option<u64>);

/// An A* search that runs one batch of nodes at a time, see [`AStar::step`].
pub(crate) struct AStar {
    /// Characters in the input, for [`result_passes_sanity`].
    original_input_len: usize,
    /// Whether the input is shaped like a CTF flag, for [`result_passes_sanity`].
    input_is_flag: bool,
    /// The sensitivity of the Athena checker the decoders get.
    sensitivity: Sensitivity,
    /// Hashes of the texts already queued.
    seen_strings: DashSet<u64>,
    /// Hashes of the results already handled.
    seen_results: DashSet<u64>,
    /// The nodes still to expand.
    open_set: ThreadSafePriorityQueue,
    /// The deepest node expanded so far.
    curr_depth: u32,
    /// How many nodes have been expanded.
    expanded_nodes: usize,
    /// How the search ended, once it has.
    ended: Option<StepEnd>,
    /// The id the next node gets
    next_id: u32,
    /// The seen-set's size when the search ended and freed it
    seen_at_end: usize,
}

impl AStar {
    /// A search for plaintext in `input`, with nothing expanded yet. The decoders get an
    /// Athena checker at `sensitivity`; the CLI's search uses `Sensitivity::Medium`.
    pub(crate) fn new(input: String, sensitivity: Sensitivity) -> AStar {
        let original_input_len = input.chars().count();
        // With a crib the crib decides what the flag looks like
        let input_is_flag = is_ctf_flag_shaped(&input) && get_config().regex.is_none();
        let initial = DecoderResult {
            text: vec![input],
            path: vec![],
        };

        let open_set = ThreadSafePriorityQueue::new();
        // Like the seen-sets, Athena's memory of rejected candidates starts empty.
        crate::checkers::athena::forget_rejections();

        open_set.push(AStarNode {
            state: initial,
            depth: 0,
            cost: 0.0,
            total_cost: 0.0,
            is_result: false,
            id: 0,
            parent: NO_PARENT,
        });

        AStar {
            original_input_len,
            input_is_flag,
            sensitivity,
            seen_strings: DashSet::new(),
            seen_results: DashSet::new(),
            open_set,
            curr_depth: 0,
            expanded_nodes: 0,
            ended: None,
            // The input is node 0
            next_id: 1,
            seen_at_end: 0,
        }
    }

    /// How many nodes have been expanded.
    pub(crate) fn expanded_nodes(&self) -> usize {
        self.expanded_nodes
    }

    /// How many nodes are waiting to be expanded.
    pub(crate) fn queued_nodes(&self) -> usize {
        self.open_set.len()
    }

    /// The depth of the deepest node expanded so far.
    pub(crate) fn depth(&self) -> u32 {
        self.curr_depth
    }

    /// How many texts the seen-set holds, or held when the search ended.
    pub(crate) fn seen(&self) -> usize {
        self.seen_strings.len().max(self.seen_at_end)
    }

    /// Expands the next batch of up to `PARALLEL_BATCH_SIZE` nodes. Calls `send` with
    /// each result and the id of the node it came from (in `top_results` mode the search
    /// goes on after one), or with `None` when the search space is exhausted, and `watch`,
    /// if given, with each node of the batch once it is expanded.
    ///
    /// Decoders that haven't started when `stop` is set or `deadline` passes are skipped,
    /// and the search ends with [`StepEnd::Stopped`]. Once it has ended, calling this
    /// again does nothing and returns the same end.
    pub(crate) fn step(
        &mut self,
        stop: &Arc<AtomicBool>,
        deadline: Deadline,
        send: Sender<'_>,
        watch: Option<Watcher<'_>>,
    ) -> StepEnd {
        if let Some(ended) = self.ended {
            return ended;
        }
        if stop.load(AtomicOrdering::Relaxed) || deadline.has_passed() {
            return self.end(StepEnd::Stopped);
        }
        if self.open_set.is_empty() {
            send(None, None);
            return self.end(StepEnd::Exhausted);
        }

        let batch = self.open_set.extract_batch(PARALLEL_BATCH_SIZE);
        if let Some(deepest) = batch.iter().map(|n| n.depth).max() {
            self.curr_depth = self.curr_depth.max(deepest);
        }
        self.expanded_nodes += batch.len();
        trace!(
            "Expanding batch of {} nodes (depth {}, open set {}, seen {}, expanded {})",
            batch.len(),
            self.curr_depth,
            self.open_set.len(),
            self.seen_strings.len(),
            self.expanded_nodes
        );

        let seen_strings = &self.seen_strings;
        let sensitivity = self.sensitivity;
        let mut new_nodes: Vec<AStarNode> = batch
            .par_iter()
            .flat_map(|node| expand_node(node, seen_strings, stop, deadline, sensitivity))
            .collect();
        for node in &mut new_nodes {
            node.id = self.next_id;
            // Past 4 billion nodes, ids would repeat
            self.next_id = self.next_id.saturating_add(1);
        }

        let (mut results, children): (Vec<AStarNode>, Vec<AStarNode>) =
            new_nodes.into_iter().partition(|n| n.is_result);

        if let Some(watch) = watch {
            for node in &batch {
                watch(&Expanded {
                    state: &node.state,
                    id: u64::from(node.id),
                    parent: (node.parent != NO_PARENT).then_some(u64::from(node.parent)),
                    depth: node.depth,
                    total_cost: node.total_cost,
                    children: children
                        .iter()
                        .filter(|child| child.parent == node.id)
                        .count(),
                });
            }
        }

        if results.len() > 1 {
            keep_first_of_each_text(&mut results);
            results.sort_by(|a, b| {
                result_confidence(a)
                    .partial_cmp(&result_confidence(b))
                    .unwrap_or(Ordering::Equal)
            });
        }

        for node in results {
            let Some(text) = node.state.text.first() else {
                continue;
            };
            if !self.seen_results.insert(calculate_hash(text)) {
                debug!("Skipping duplicate result: {:?}", text);
                continue;
            }
            if !result_passes_sanity(&node, self.original_input_len, self.input_is_flag) {
                debug!(
                    "Rejected implausible result {:?} from path {:?}; continuing search",
                    text,
                    node.state
                        .path
                        .iter()
                        .map(|p| p.decoder)
                        .collect::<Vec<_>>()
                );
                if self.seen_strings.insert(calculate_hash(text)) {
                    let heuristic = generate_heuristic(text, &node.state.path, None);
                    self.open_set.push(AStarNode {
                        total_cost: node.cost + heuristic,
                        is_result: false,
                        ..node
                    });
                }
                continue;
            }

            debug!(
                "Found result after expanding {} nodes: {:?}",
                self.expanded_nodes, node.state.text
            );
            decoded_how_many_times(node.depth);

            if get_config().top_results {
                if let Some(last) = node.state.path.last() {
                    if !last.checker_name.is_empty() {
                        wait_athena_storage::add_plaintext_result(
                            text.clone(),
                            format!("Decoded successfully at depth {}", node.depth),
                            last.checker_name.to_string(),
                            last.decoder.to_string(),
                        );
                    }
                }
            }

            send(
                Some(node.state.clone()),
                (node.parent != NO_PARENT).then_some(u64::from(node.parent)),
            );

            if !get_config().top_results {
                stop.store(true, AtomicOrdering::Relaxed);
                self.seen_at_end = self.seen_strings.len();
                let queued_nodes = self.open_set.len() + children.len();
                free_leftovers(
                    (
                        std::mem::take(&mut self.open_set),
                        children,
                        std::mem::take(&mut self.seen_strings),
                        std::mem::take(&mut self.seen_results),
                    ),
                    queued_nodes,
                );
                self.ended = Some(StepEnd::Found);
                return StepEnd::Found;
            }
        }

        for node in children {
            self.open_set.push(node);
        }

        if self.seen_strings.len() > PRUNE_THRESHOLD {
            debug!("Seen-set exceeded {} entries; clearing", PRUNE_THRESHOLD);
            self.seen_strings.clear();
        }
        StepEnd::Running
    }

    /// Ends the search with `end`, and frees what it leaves behind.
    fn end(&mut self, end: StepEnd) -> StepEnd {
        self.ended = Some(end);
        self.seen_at_end = self.seen_strings.len();
        let queued_nodes = self.open_set.len();
        free_leftovers(
            (
                std::mem::take(&mut self.open_set),
                std::mem::take(&mut self.seen_strings),
                std::mem::take(&mut self.seen_results),
            ),
            queued_nodes,
        );
        end
    }
}

/// Search for a decoder sequence that turns `input` into plaintext. Calls `send` with
/// `Some(result)` on success (repeatedly in `top_results` mode), or `None` if the space is
/// exhausted. Stops early, without calling `send(None)`, when `stop` is set or `deadline`
/// passes.
pub fn astar(
    input: String,
    mut send: impl FnMut(Option<DecoderResult>),
    stop: Arc<AtomicBool>,
    deadline: Deadline,
) {
    let mut search = AStar::new(input, Sensitivity::Medium);
    let mut send = |result: Option<DecoderResult>, _: Option<u64>| send(result);
    while search.step(&stop, deadline, &mut send, None) == StepEnd::Running {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossbeam::channel::bounded;

    #[test]
    fn astar_handles_empty_input() {
        let (sender, receiver) = bounded::<Option<DecoderResult>>(1);
        let stop = Arc::new(AtomicBool::new(false));
        astar(
            "".to_string(),
            |result| sender.send(result).unwrap(),
            stop,
            Deadline::NEVER,
        );
        let result = receiver.recv().unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn astar_prevents_cycles() {
        // `AAAA` is a fixpoint of several decoders and has no plaintext. The search used to
        // end on a false positive (`pppp` via ROT47); now nothing is accepted, and without
        // the timer `perform_cracking` sets, it would search until memory runs out. So
        // stop it after a second, as the timer would.
        let (sender, receiver) = bounded::<Option<DecoderResult>>(1);
        let stop = Arc::new(AtomicBool::new(false));
        let stopper = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(1));
                stop.store(true, AtomicOrdering::Relaxed);
            })
        };
        let started = std::time::Instant::now();
        astar(
            "AAAA".to_string(),
            |result| sender.send(result).unwrap(),
            stop,
            Deadline::NEVER,
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(60),
            "the search didn't stop"
        );
        if let Ok(Some(result)) = receiver.try_recv() {
            panic!("junk accepted as the plaintext of AAAA: {:?}", result.text);
        }
        stopper.join().unwrap();
    }

    #[test]
    fn astar_stops_at_the_deadline() {
        // As on WebAssembly: no timer thread sets `stop`, the deadline ends the search. It
        // isn't exhausted, so nothing is sent.
        let mut sent = Vec::new();
        let started = std::time::Instant::now();
        astar(
            "AAAA".to_string(),
            |result| sent.push(result),
            Arc::new(AtomicBool::new(false)),
            Deadline::after(std::time::Duration::from_millis(500)),
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(60),
            "the search didn't stop"
        );
        assert!(sent.is_empty(), "{sent:?}");

        // A deadline that has passed stops it before the first step
        astar(
            "SGVsbG8gV29ybGQ=".to_string(),
            |result| sent.push(result),
            Arc::new(AtomicBool::new(false)),
            Deadline::after(std::time::Duration::ZERO),
        );
        assert!(sent.is_empty(), "{sent:?}");
    }

    #[test]
    fn expand_node_starts_no_decoder_after_the_deadline() {
        // On WebAssembly this is what keeps a step from running past the timeout
        let node = AStarNode {
            state: DecoderResult {
                text: vec!["SGVsbG8gV29ybGQ=".to_string()],
                path: vec![],
            },
            depth: 0,
            cost: 0.0,
            total_cost: 0.0,
            is_result: false,
            id: 0,
            parent: NO_PARENT,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let children = expand_node(
            &node,
            &DashSet::new(),
            &stop,
            Deadline::NEVER,
            Sensitivity::Medium,
        );
        assert!(children.iter().any(|child| child.is_result), "{children:?}");
        let passed = Deadline::after(std::time::Duration::ZERO);
        assert!(expand_node(&node, &DashSet::new(), &stop, passed, Sensitivity::Medium).is_empty());
    }

    #[test]
    fn test_parallel_astar() {
        let (sender, receiver) = bounded::<Option<DecoderResult>>(1);
        let stop = Arc::new(AtomicBool::new(false));
        let input = "SGVsbG8gV29ybGQ=".to_string();
        let stop_clone = stop.clone();
        std::thread::spawn(move || {
            astar(
                input,
                |result| sender.send(result).unwrap(),
                stop_clone,
                Deadline::NEVER,
            );
        });
        let result = receiver.recv().unwrap();
        assert!(result.is_some());
        if let Some(decoder_result) = result {
            assert!(!decoder_result.path.is_empty());
        }
    }

    #[test]
    fn reciprocal_decoder_is_not_applied_twice() {
        let decoders = get_all_decoders();
        let rot47 = decoders
            .components
            .iter()
            .find(|d| d.get_name() == "rot47")
            .unwrap();
        let base64 = decoders
            .components
            .iter()
            .find(|d| d.get_name() == "Base64")
            .unwrap();

        let mut last = crate::CrackResult::new(&crate::Decoder::default(), String::new());
        last.decoder = "rot47";
        assert!(!should_try_decoder(rot47.as_ref(), Some(&last)));
        assert!(should_try_decoder(base64.as_ref(), Some(&last)));

        // Stackable encodings may repeat.
        last.decoder = "Base64";
        assert!(should_try_decoder(base64.as_ref(), Some(&last)));
    }

    #[test]
    fn quoted_printable_may_be_applied_twice() {
        // Layered Quoted-Printable: `=3D41` -> `=41` -> `A`
        let decoders = get_all_decoders();
        let quoted_printable = decoders
            .components
            .iter()
            .find(|d| d.get_name() == "Quoted-Printable")
            .unwrap();

        let mut last = crate::CrackResult::new(&crate::Decoder::default(), String::new());
        last.decoder = "Quoted-Printable";
        assert!(should_try_decoder(quoted_printable.as_ref(), Some(&last)));
    }

    /// Reports the thread it is dropped on.
    struct DropProbe(crossbeam::channel::Sender<std::thread::ThreadId>);

    impl Drop for DropProbe {
        fn drop(&mut self) {
            let _ = self.0.send(std::thread::current().id());
        }
    }

    #[test]
    fn big_leftovers_are_freed_on_another_thread() {
        let (sender, receiver) = bounded(2);
        free_leftovers(DropProbe(sender.clone()), FREE_IN_BACKGROUND_MIN_NODES - 1);
        assert_eq!(receiver.recv().unwrap(), std::thread::current().id());

        free_leftovers(DropProbe(sender), FREE_IN_BACKGROUND_MIN_NODES);
        let dropped_on = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the leftovers should be freed");
        assert_ne!(dropped_on, std::thread::current().id());
    }

    #[test]
    fn sanity_rejects_tiny_outputs_from_long_inputs() {
        let node = AStarNode {
            state: DecoderResult {
                text: vec!["\u{2}".to_string()],
                path: vec![],
            },
            depth: 1,
            cost: 1.0,
            total_cost: 0.0,
            is_result: true,
            id: 0,
            parent: NO_PARENT,
        };
        assert!(!result_passes_sanity(&node, 800, false));

        let node = AStarNode {
            state: DecoderResult {
                text: vec!["Hello World".to_string()],
                path: vec![],
            },
            depth: 1,
            cost: 1.0,
            total_cost: 0.0,
            is_result: true,
            id: 0,
            parent: NO_PARENT,
        };
        assert!(result_passes_sanity(&node, 16, false));
    }

    #[test]
    fn the_first_decoder_to_find_a_text_describes_it() {
        let result = |decoder: &'static str, text: &str, cost: f32| {
            let mut step = crate::CrackResult::new(&crate::Decoder::default(), String::new());
            step.decoder = decoder;
            AStarNode {
                state: DecoderResult {
                    text: vec![text.to_string()],
                    path: vec![step],
                },
                depth: 1,
                cost,
                total_cost: f32::NEG_INFINITY,
                is_result: true,
                id: 0,
                parent: NO_PARENT,
            }
        };
        let mut results = vec![
            result("Quoted-Printable", "Hello World", 2.0),
            result("Hexadecimal", "Hello World", 1.5),
            result("Base64", "something else", 1.0),
        ];
        keep_first_of_each_text(&mut results);
        let decoders: Vec<&str> = results.iter().map(|n| n.state.path[0].decoder).collect();
        assert_eq!(decoders, ["Quoted-Printable", "Base64"]);
    }

    #[test]
    fn reversed_words_in_the_right_order_come_first() {
        let result = |decoder: &'static str, text: &str, cost: f32| {
            let mut node = result_node(text, decoder, "English Checker");
            node.cost = cost;
            node
        };
        let in_order = result("Reverse each word", "attack at dawn", 2.5);
        let backwards = result("Reverse", "dawn at attack", 2.0);
        assert!(result_confidence(&in_order) < result_confidence(&backwards));
        // Without a reversal in the path only the cost counts
        let other = result("caesar", "dawn at attack", 2.0);
        assert!(result_confidence(&other) < result_confidence(&in_order));
    }

    #[test]
    fn sanity_rejects_unmarked_flags_from_flag_shaped_input() {
        let flag = |text: &str| AStarNode {
            state: DecoderResult {
                text: vec![text.to_string()],
                path: vec![],
            },
            depth: 3,
            cost: 3.0,
            total_cost: 0.0,
            is_result: true,
            id: 0,
            parent: NO_PARENT,
        };
        // e.g. Reverse -> Atbash -> Reverse of FRXNV{l0h_s0haq_z3}
        assert!(!result_passes_sanity(
            &flag("UICME{o0s_h0szj_a3}"),
            19,
            true
        ));
        // From input that wasn't a flag (Base64, hex ...) it may be the answer
        assert!(result_passes_sanity(
            &flag("SEKAI{y0u_f0und_m3}"),
            28,
            false
        ));
        // A flag word in the prefix is always fine
        assert!(result_passes_sanity(
            &flag("flag{this_is_the_flag}"),
            22,
            true
        ));
    }

    /// A result node whose path is one step by `decoder`, checked by `checker_name`
    fn result_node(text: &str, decoder: &'static str, checker_name: &'static str) -> AStarNode {
        let mut step = crate::CrackResult::new(&crate::Decoder::default(), String::new());
        step.decoder = decoder;
        step.checker_name = checker_name;
        AStarNode {
            state: DecoderResult {
                text: vec![text.to_string()],
                path: vec![step],
            },
            depth: 1,
            cost: 1.0,
            total_cost: 0.0,
            is_result: true,
            id: 0,
            parent: NO_PARENT,
        }
    }

    #[test]
    fn sanity_lets_program_decoders_shrink_text() {
        // A 23-character flag hidden in a 615-character cover: 23 * 20 < 615
        let flag = "flag{zero_width_is_fun}";
        assert!(result_passes_sanity(
            &result_node(flag, "Zero-width", "LemmeKnow Checker"),
            615,
            false
        ));
        // The same result from a decoder without the tag is still too short
        assert!(!result_passes_sanity(
            &result_node(flag, "Base64", "LemmeKnow Checker"),
            615,
            false
        ));
        // The tag only skips the length rule: unprintable and tiny results are still
        // rejected, and so is an English-checker hit that is mostly punctuation
        assert!(!result_passes_sanity(
            &result_node("\u{2}\u{3}\u{4}\u{5}", "Zero-width", "LemmeKnow Checker"),
            615,
            false
        ));
        assert!(!result_passes_sanity(
            &result_node("hi", "Zero-width", "LemmeKnow Checker"),
            615,
            false
        ));
        assert!(!result_passes_sanity(
            &result_node(
                "-t{)-+&it|{})h\"#/,\")isoe'$h",
                "Zero-width",
                "English Checker"
            ),
            615,
            false
        ));
    }

    #[test]
    fn sanity_lets_ook_print_much_less_than_its_program() {
        // 1,329 characters of Ook! print `hello world`, 11: under 5% of the input. Fine for
        // an interpreter (tag `program`), not for Base64.
        assert!(result_passes_sanity(
            &result_node("hello world", "Ook!", "English Checker"),
            1_329,
            false
        ));
        assert!(!result_passes_sanity(
            &result_node("hello world", "Base64", "English Checker"),
            1_329,
            false
        ));
        // Two characters are still too few
        assert!(!result_passes_sanity(
            &result_node("hi", "Ook!", "English Checker"),
            299,
            false
        ));
    }

    #[test]
    fn sanity_lets_steps_after_a_program_decoder_shrink_text() {
        // An 11-character answer from a 1,405-character AAEncode program: 11 * 20 < 1,405
        let path = |decoders: &[&'static str]| {
            let mut node = result_node("hello world", "AAEncode", "English Checker");
            node.state.path = decoders
                .iter()
                .map(|&decoder| {
                    let mut step =
                        crate::CrackResult::new(&crate::Decoder::default(), String::new());
                    step.decoder = decoder;
                    step.checker_name = "English Checker";
                    step
                })
                .collect();
            node
        };
        assert!(result_passes_sanity(&path(&["AAEncode"]), 1405, false));
        assert!(!result_passes_sanity(&path(&["Base64"]), 1405, false));
        // The program printed Base64, which the next step decoded
        assert!(result_passes_sanity(
            &path(&["AAEncode", "Base64"]),
            1405,
            false
        ));
        assert!(result_passes_sanity(
            &path(&["Base64", "AAEncode"]),
            1405,
            false
        ));
        assert!(!result_passes_sanity(
            &path(&["Base64", "Base64"]),
            1405,
            false
        ));
    }

    #[test]
    fn sanity_lets_chuck_norris_unary_shrink_text() {
        // `HELLO WORLD` is 223 zeros and spaces: 11 * 20 < 223
        for (decoder, passes) in [("Chuck Norris unary", true), ("Base64", false)] {
            let node = result_node("HELLO WORLD", decoder, "English Checker");
            assert_eq!(result_passes_sanity(&node, 223, false), passes);
        }
    }

    #[test]
    fn sanity_lets_jsfuck_shrink_text() {
        // jsfuck.js 0.4.0 writes `hello world` in 4,103 characters: 11 * 20 < 4,103
        assert!(result_passes_sanity(
            &result_node("hello world", "JSFuck", "English Checker"),
            4103,
            false
        ));
        assert!(!result_passes_sanity(
            &result_node("hello world", "Base64", "English Checker"),
            4103,
            false
        ));
    }
}
