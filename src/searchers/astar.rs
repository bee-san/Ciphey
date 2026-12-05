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
use crate::decoders::interface::Crack;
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
use crate::decoders::freedom::{counted_free_steps, free_steps, freedom, Freedom};
use crate::detection::CheckerKind;
use crate::searchers::helper_functions::{
    calculate_string_worth, check_if_string_cant_be_decoded, edge_cost, generate_heuristic,
    is_common_sequence, update_decoder_stats,
};
use crate::storage::wait_athena_storage;
use crate::DecoderResult;

use super::Found;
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
}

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

/// Stop queueing nodes past this many: the worst are dropped ([`ThreadSafePriorityQueue::prune`]).
const MAX_QUEUED_NODES: usize = 250_000;

/// Stop queueing nodes past about this many bytes of text and paths, which long input
/// reaches long before [`MAX_QUEUED_NODES`].
const MAX_QUEUED_BYTES: usize = 256 * 1024 * 1024;

/// About how much memory a node holds: its text, and every step of its path with that
/// step's input and output.
fn approx_node_bytes(node: &AStarNode) -> usize {
    let texts: usize = node.state.text.iter().map(String::len).sum();
    let path: usize = node
        .state
        .path
        .iter()
        .map(|step| {
            std::mem::size_of::<crate::CrackResult>()
                + step.encrypted_text.len()
                + step
                    .unencrypted_text
                    .as_ref()
                    .map_or(0, |texts| texts.iter().map(String::len).sum())
                + step.key.as_ref().map_or(0, String::len)
        })
        .sum();
    std::mem::size_of::<AStarNode>() + texts + path
}

/// The queued nodes and how much memory they hold, about.
struct Queue {
    /// The nodes, cheapest first.
    heap: BinaryHeap<AStarNode>,
    /// Sum of [`approx_node_bytes`] over `heap`.
    bytes: usize,
}

/// The open set. It holds at most `max_nodes` nodes and about `max_bytes` bytes: past
/// either, [`ThreadSafePriorityQueue::prune`] drops the most expensive nodes, which the
/// search would expand last (#1144: without a bound a search with no answer grew by about
/// 100 MB a second).
struct ThreadSafePriorityQueue {
    /// Backing heap.
    queue: Mutex<Queue>,
    /// Most nodes to keep.
    max_nodes: usize,
    /// Most bytes to keep, about.
    max_bytes: usize,
}

impl ThreadSafePriorityQueue {
    /// Empty queue with the default limits.
    fn new() -> Self {
        Self::with_limits(MAX_QUEUED_NODES, MAX_QUEUED_BYTES)
    }

    /// Empty queue that keeps at most `max_nodes` nodes and about `max_bytes` bytes.
    fn with_limits(max_nodes: usize, max_bytes: usize) -> Self {
        ThreadSafePriorityQueue {
            queue: Mutex::new(Queue {
                heap: BinaryHeap::new(),
                bytes: 0,
            }),
            max_nodes: max_nodes.max(1),
            max_bytes,
        }
    }

    /// Push one node.
    fn push(&self, node: AStarNode) {
        let bytes = approx_node_bytes(&node);
        let mut queue = self.queue.lock().unwrap();
        queue.bytes += bytes;
        queue.heap.push(node);
    }

    /// Whether the queue is empty.
    fn is_empty(&self) -> bool {
        self.queue.lock().unwrap().heap.is_empty()
    }

    /// Number of queued nodes.
    fn len(&self) -> usize {
        self.queue.lock().unwrap().heap.len()
    }

    /// Pop up to `batch_size` nodes.
    fn extract_batch(&self, batch_size: usize) -> Vec<AStarNode> {
        let mut queue = self.queue.lock().unwrap();
        let mut batch = Vec::with_capacity(batch_size);
        for _ in 0..batch_size {
            match queue.heap.pop() {
                Some(node) => {
                    queue.bytes = queue.bytes.saturating_sub(approx_node_bytes(&node));
                    batch.push(node);
                }
                None => break,
            }
        }
        batch
    }

    /// If the queue holds more than its limits, drops its most expensive nodes until it
    /// holds three quarters of them, and returns the dropped nodes for the caller to free
    /// (see [`free_leftovers`]). Pruning to below the limits means it runs once per
    /// quarter of the limit, not after every batch.
    fn prune(&self) -> Vec<AStarNode> {
        let mut queue = self.queue.lock().unwrap();
        if queue.heap.len() <= self.max_nodes && queue.bytes <= self.max_bytes {
            return Vec::new();
        }
        let target_nodes = self.max_nodes / 4 * 3;
        let target_bytes = self.max_bytes / 4 * 3;
        // Ord is reversed (the cheapest node is the greatest), so sorting puts the most
        // expensive nodes first.
        let mut nodes = std::mem::take(&mut queue.heap).into_sorted_vec();
        let mut bytes = queue.bytes;
        let mut cut = 0;
        while cut < nodes.len() && (nodes.len() - cut > target_nodes || bytes > target_bytes) {
            bytes = bytes.saturating_sub(approx_node_bytes(&nodes[cut]));
            cut += 1;
        }
        let kept = nodes.split_off(cut);
        debug!(
            "Open set over its limits; dropped the {} most expensive nodes, kept {}",
            nodes.len(),
            kept.len()
        );
        queue.heap = BinaryHeap::from(kept);
        queue.bytes = bytes;
        nodes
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

/// Whether the path of decoders `path` followed by `decoder` has two or more free steps
/// (see [`crate::decoders::freedom`]). Nothing below it can pass the free-step rule: every
/// step but a final Reverse counts once another follows it, so the count never goes down.
fn too_free(path: &[&str], decoder: &str) -> bool {
    let mut extended = Vec::with_capacity(path.len() + 1);
    extended.extend_from_slice(path);
    extended.push(decoder);
    let free = counted_free_steps(&extended).count();
    free >= 2
}

/// Whether the decoder of `step` is tagged `program`: its output can be a tiny part of its
/// input by design. A steganography decoder (Zero-width) returns the hidden message
/// without its cover text, which can be any length, and an interpreter prints less than
/// its program.
fn shrinks_by_design(step: &crate::CrackResult) -> bool {
    DECODER_MAP
        .get(step.decoder)
        .is_some_and(|decoder| decoder.get::<()>().get_tags().contains(&"program"))
}

/// Whether `node`'s path shrank its text too much: 40 or more characters to under a
/// twentieth as many. No decoder shrinks text that much, except the ones in
/// [`shrinks_by_design`].
///
/// Each step is measured on its own, since stacked encodings multiply: the URL encoding of
/// Base58 of binary is 37 times as long as its plaintext. So the steps after a program are
/// measured from what it printed: in AAEncode -> Base64 the Base64 shrinks by a third.
///
/// But when a free step (a transform or a cracker, see [`crate::decoders::freedom`]) comes
/// before the last step, the whole path is measured too: the steps after it decode one of
/// many readings, and encodings that accept nearly any text, like Base91, can shrink one
/// to a word. Hexadecimal -> ROT47 -> Base91 three times turned Polish text into `stet`.
fn shrinks_too_much(node: &AStarNode) -> bool {
    let path = &node.state.path;
    let Some(answer) = node.state.text.first() else {
        return false;
    };
    // A step's output is the next step's input, and the last one's the answer
    let outputs = path
        .iter()
        .skip(1)
        .map(|step| step.encrypted_text.as_str())
        .chain([answer.as_str()]);
    if path.iter().zip(outputs).any(|(step, output)| {
        is_under_a_twentieth(output, &step.encrypted_text) && !shrinks_by_design(step)
    }) {
        return true;
    }
    let free_before_the_last_step = path.split_last().is_some_and(|(_, before)| {
        before
            .iter()
            .any(|step| freedom(step.decoder) != Freedom::Fixed)
    });
    free_before_the_last_step
        && !path.iter().any(shrinks_by_design)
        && path
            .first()
            .is_some_and(|first| is_under_a_twentieth(answer, &first.encrypted_text))
}

/// Whether `output` is under a twentieth as long as `input`, of 40 or more characters
fn is_under_a_twentieth(output: &str, input: &str) -> bool {
    let input = input.chars().count();
    input >= 40 && output.chars().count() * 20 < input
}

/// Whether the checker that accepted `step`'s output was a crib or a wordlist: the user
/// said what the plaintext looks like.
fn accepted_by_crib_or_wordlist(step: &crate::CrackResult) -> bool {
    matches!(
        step.checker_name.parse::<CheckerKind>(),
        Ok(CheckerKind::Regex | CheckerKind::Wordlist)
    )
}

/// Reject results that two or more free steps produced (see [`crate::decoders::freedom`]),
/// unless a crib or wordlist accepted them: on inputs with no plaintext those were nearly
/// every wrong answer, and no right answer of the end-to-end benchmark had them.
///
/// Reject results no correct answer could look like: under 3 chars, mostly non-printable,
/// from a step that shrank its text too much (see [`shrinks_too_much`]), an English-checker
/// hit that is more than a third punctuation, or a CTF flag without a flag word in its prefix
/// (`SEKAI{...}`) when the input was already shaped like a flag: Caesar, Atbash, Vigenère
/// and their combinations with Reverse keep that shape, so such a result is just the input
/// with its letters changed.
fn result_passes_sanity(node: &AStarNode, input_is_flag: bool) -> bool {
    let Some(text) = node.state.text.first() else {
        return false;
    };
    if check_if_string_cant_be_decoded(text) {
        return false;
    }
    if free_steps(&node.state.path) >= 2
        && !node
            .state
            .path
            .last()
            .is_some_and(accepted_by_crib_or_wordlist)
    {
        return false;
    }
    if input_is_flag && is_unmarked_ctf_flag(text) {
        return false;
    }
    if shrinks_too_much(node) {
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

/// Run every applicable decoder on the node's text and return the children. Decoders that
/// haven't started when the search is stopped or `deadline` passes are skipped.
fn expand_node(
    current_node: &AStarNode,
    seen_strings: &DashSet<u64>,
    stop: &Arc<AtomicBool>,
    deadline: Deadline,
) -> Vec<AStarNode> {
    if stop.load(AtomicOrdering::Relaxed) || deadline.has_passed() {
        return Vec::new();
    }

    let Some(text) = current_node.state.text.first() else {
        return Vec::new();
    };
    let last_decoder = current_node.state.path.last();
    let decoders = get_all_decoders();
    // Without a crib or a wordlist, results of two or more free steps are rejected
    // (`result_passes_sanity`), so a step that makes the path that free leads nowhere
    let prune_free = {
        let config = get_config();
        config.regex.is_none() && config.wordlist.is_none()
    };
    let path_names: Vec<&str> = current_node
        .state
        .path
        .iter()
        .map(|step| step.decoder)
        .collect();

    decoders
        .components
        .par_iter()
        .filter(|d| should_try_decoder(d.as_ref(), last_decoder))
        .filter(|d| !prune_free || !too_free(&path_names, d.get_name()))
        .flat_map_iter(|decoder| {
            let mut children = Vec::new();
            if stop.load(AtomicOrdering::Relaxed) || deadline.has_passed() {
                return children;
            }

            let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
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
fn result_confidence(node: &AStarNode) -> (u8, f32) {
    let Some(text) = node.state.text.first() else {
        return (u8::MAX, f32::INFINITY);
    };
    let Some(last) = node.state.path.last() else {
        return (u8::MAX, f32::INFINITY);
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
    (class, node.cost)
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

/// Search for a decoder sequence that turns `input` into plaintext. Calls `send` with
/// `Some((result, alternatives))` on success, or `None` if the space is exhausted. Stops
/// early, without calling `send(None)`, when `stop` is set or `deadline` passes.
///
/// The alternatives are the other results of the same step that pass the same checks,
/// each a different text, best first (at most [`MAX_ALTERNATIVES`](super::MAX_ALTERNATIVES)).
/// In `top_results` mode every result is sent, with none.
pub fn astar(
    input: String,
    mut send: impl FnMut(Option<Found>),
    stop: Arc<AtomicBool>,
    deadline: Deadline,
) {
    // With a crib the crib decides what the flag looks like
    let input_is_flag = is_ctf_flag_shaped(&input) && get_config().regex.is_none();
    let initial = DecoderResult {
        text: vec![input],
        path: vec![],
    };

    let seen_strings: DashSet<u64> = DashSet::new();
    let seen_results: DashSet<u64> = DashSet::new();
    let open_set = ThreadSafePriorityQueue::new();
    // Like the seen-sets, Athena's memory of rejected candidates starts empty.
    crate::checkers::athena::forget_rejections();

    open_set.push(AStarNode {
        state: initial,
        depth: 0,
        cost: 0.0,
        total_cost: 0.0,
        is_result: false,
    });

    let mut curr_depth: u32 = 0;
    let mut expanded_nodes: usize = 0;

    while !open_set.is_empty() && !stop.load(AtomicOrdering::Relaxed) && !deadline.has_passed() {
        let batch = open_set.extract_batch(PARALLEL_BATCH_SIZE);
        if let Some(deepest) = batch.iter().map(|n| n.depth).max() {
            curr_depth = curr_depth.max(deepest);
        }
        expanded_nodes += batch.len();
        trace!(
            "Expanding batch of {} nodes (depth {}, open set {}, seen {}, expanded {})",
            batch.len(),
            curr_depth,
            open_set.len(),
            seen_strings.len(),
            expanded_nodes
        );

        let new_nodes: Vec<AStarNode> = batch
            .par_iter()
            .flat_map(|node| expand_node(node, &seen_strings, &stop, deadline))
            .collect();

        let (mut results, children): (Vec<AStarNode>, Vec<AStarNode>) =
            new_nodes.into_iter().partition(|n| n.is_result);

        if results.len() > 1 {
            keep_first_of_each_text(&mut results);
            results.sort_by(|a, b| {
                result_confidence(a)
                    .partial_cmp(&result_confidence(b))
                    .unwrap_or(Ordering::Equal)
            });
        }

        let mut accepted: Vec<AStarNode> = Vec::new();
        for node in results {
            let Some(text) = node.state.text.first() else {
                continue;
            };
            if !seen_results.insert(calculate_hash(text)) {
                debug!("Skipping duplicate result: {:?}", text);
                continue;
            }
            if !result_passes_sanity(&node, input_is_flag) {
                debug!(
                    "Rejected implausible result {:?} from path {:?}; continuing search",
                    text,
                    node.state
                        .path
                        .iter()
                        .map(|p| p.decoder)
                        .collect::<Vec<_>>()
                );
                if seen_strings.insert(calculate_hash(text)) {
                    let heuristic = generate_heuristic(text, &node.state.path, None);
                    open_set.push(AStarNode {
                        total_cost: node.cost + heuristic,
                        is_result: false,
                        ..node
                    });
                }
                continue;
            }

            if !get_config().top_results {
                // The first is the answer; the rest are its alternatives
                accepted.push(node);
                if accepted.len() > super::MAX_ALTERNATIVES {
                    break;
                }
                continue;
            }

            debug!(
                "Found result after expanding {} nodes: {:?}",
                expanded_nodes, node.state.text
            );
            decoded_how_many_times(node.depth);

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

            send(Some((node.state, Vec::new())));
        }

        if !accepted.is_empty() {
            let mut accepted = accepted.into_iter();
            let Some(answer) = accepted.next() else {
                unreachable!("accepted isn't empty")
            };
            debug!(
                "Found result after expanding {} nodes: {:?}",
                expanded_nodes, answer.state.text
            );
            decoded_how_many_times(answer.depth);
            let alternatives = accepted
                .take(super::MAX_ALTERNATIVES)
                .map(|node| node.state)
                .collect();
            send(Some((answer.state, alternatives)));
            stop.store(true, AtomicOrdering::Relaxed);
            let queued_nodes = open_set.len() + children.len();
            free_leftovers(
                (open_set, children, seen_strings, seen_results),
                queued_nodes,
            );
            return;
        }

        for node in children {
            open_set.push(node);
        }
        let dropped = open_set.prune();
        let dropped_nodes = dropped.len();
        free_leftovers(dropped, dropped_nodes);

        if seen_strings.len() > PRUNE_THRESHOLD {
            debug!("Seen-set exceeded {} entries; clearing", PRUNE_THRESHOLD);
            seen_strings.clear();
        }
    }

    // The search space is exhausted, unless the search was stopped or ran out of time
    if !stop.load(AtomicOrdering::Relaxed) && !deadline.has_passed() {
        send(None);
    }
    let queued_nodes = open_set.len();
    free_leftovers((open_set, seen_strings, seen_results), queued_nodes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossbeam::channel::bounded;

    #[test]
    fn astar_handles_empty_input() {
        let (sender, receiver) = bounded::<Option<Found>>(1);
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
        // end on a false positive (`pppp` via ROT47); now nothing is accepted. In case it
        // runs on, stop it after a second, as the timer `perform_cracking` sets would.
        let (sender, receiver) = bounded::<Option<Found>>(1);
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
        if let Ok(Some((result, _))) = receiver.try_recv() {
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
            super::super::random_base64_letters(2_000),
            |result| sent.push(result),
            Arc::new(AtomicBool::new(false)),
            Deadline::after(std::time::Duration::from_millis(50)),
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

    fn queued(text: &str, total_cost: f32) -> AStarNode {
        AStarNode {
            state: DecoderResult {
                text: vec![text.to_string()],
                path: vec![],
            },
            depth: 1,
            cost: 0.0,
            total_cost,
            is_result: false,
        }
    }

    #[test]
    fn open_set_drops_its_most_expensive_nodes_past_its_limits() {
        // #1144: the open set grew for as long as the search ran
        let queue = ThreadSafePriorityQueue::with_limits(100, usize::MAX);
        for i in 0..100 {
            queue.push(queued("a", i as f32));
        }
        assert!(queue.prune().is_empty(), "at the limit nothing is dropped");
        queue.push(queued("a", 1000.0));
        let dropped = queue.prune();
        assert_eq!(queue.len(), 75);
        assert_eq!(dropped.len(), 26);
        assert!(dropped.iter().all(|node| node.total_cost >= 75.0));
        // The cheapest nodes stay, in order
        let batch = queue.extract_batch(3);
        let costs: Vec<f32> = batch.iter().map(|node| node.total_cost).collect();
        assert_eq!(costs, [0.0, 1.0, 2.0]);

        // Long texts hit the byte limit first
        let text = "x".repeat(10_000);
        let queue = ThreadSafePriorityQueue::with_limits(usize::MAX, 100_000);
        for i in 0..20 {
            queue.push(queued(&text, i as f32));
        }
        queue.prune();
        assert!(queue.len() < 10, "{}", queue.len());
        assert!(queue.queue.lock().unwrap().bytes <= 75_000);
        assert_eq!(queue.extract_batch(1)[0].total_cost, 0.0);
        let queue = queue.queue.lock().unwrap();
        let counted: usize = queue.heap.iter().map(approx_node_bytes).sum();
        assert_eq!(queue.bytes, counted);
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
        };
        let stop = Arc::new(AtomicBool::new(false));
        let children = expand_node(&node, &DashSet::new(), &stop, Deadline::NEVER);
        assert!(children.iter().any(|child| child.is_result), "{children:?}");
        let passed = Deadline::after(std::time::Duration::ZERO);
        assert!(expand_node(&node, &DashSet::new(), &stop, passed).is_empty());
    }

    #[test]
    fn test_parallel_astar() {
        let (sender, receiver) = bounded::<Option<Found>>(1);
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
        if let Some((decoder_result, _)) = result {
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

    #[test]
    fn steps_that_make_a_path_too_free_are_not_tried() {
        assert!(!too_free(&[], "Vigenere"));
        assert!(!too_free(&["Base64"], "caesar"));
        assert!(too_free(&["Vigenere"], "caesar"));
        // A final Reverse after a key-fitting step doesn't count, until a step follows it
        assert!(!too_free(&["Vigenere"], "Reverse"));
        assert!(too_free(&["Vigenere", "Reverse"], "Base64"));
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
        let node = chain(&[("Base64", 800)], "\u{2}", "English Checker");
        assert!(!result_passes_sanity(&node, false));

        let node = chain(&[("Base64", 16)], "Hello World", "English Checker");
        assert!(result_passes_sanity(&node, false));
    }

    #[test]
    fn sanity_measures_each_step_of_stacked_encodings() {
        // corpus v1's chain4.05 from its URL encoding on: 2,136 characters to 58, but no
        // step shrinks its text to a twentieth
        let answer = "Your appointment with the dentist is on Thursday at three.";
        let stacked = [("URL", 2_136), ("Base58 Bitcoin", 712), ("Binary", 522)];
        assert!(result_passes_sanity(
            &chain(&stacked, answer, "English Checker"),
            false
        ));
        // So are stacked encodings with a free step last, which doesn't shrink text
        assert!(result_passes_sanity(
            &chain(
                &[("Decimal", 1_000), ("Hexadecimal", 250), ("Reverse", 58)],
                answer,
                "English Checker"
            ),
            false
        ));
        // One step that does is still rejected, wherever it is
        assert!(!result_passes_sanity(
            &chain(&[("Base64", 2_136)], answer, "English Checker"),
            false
        ));
        assert!(!result_passes_sanity(
            &chain(
                &[("Base64", 2_136), ("Base58 Bitcoin", 80)],
                answer,
                "English Checker"
            ),
            false
        ));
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
        };
        // e.g. Reverse -> Atbash -> Reverse of FRXNV{l0h_s0haq_z3}
        assert!(!result_passes_sanity(&flag("UICME{o0s_h0szj_a3}"), true));
        // From input that wasn't a flag (Base64, hex ...) it may be the answer
        assert!(result_passes_sanity(&flag("SEKAI{y0u_f0und_m3}"), false));
        // A flag word in the prefix is always fine
        assert!(result_passes_sanity(&flag("flag{this_is_the_flag}"), true));
    }

    /// A result node with the answer `text`, which `checker_name` accepted, and a path of
    /// `steps`: each a decoder and the length of its input
    fn chain(steps: &[(&'static str, usize)], text: &str, checker_name: &'static str) -> AStarNode {
        let path: Vec<crate::CrackResult> = steps
            .iter()
            .map(|&(decoder, input)| {
                let mut step =
                    crate::CrackResult::new(&crate::Decoder::default(), "x".repeat(input));
                step.decoder = decoder;
                step.checker_name = checker_name;
                step
            })
            .collect();
        AStarNode {
            state: DecoderResult {
                text: vec![text.to_string()],
                path,
            },
            depth: steps.len() as u32,
            cost: steps.len() as f32,
            total_cost: 0.0,
            is_result: true,
        }
    }

    /// A result node whose path is one step by `decoder` of `input` characters, checked by
    /// `checker_name`
    fn result_node(
        text: &str,
        decoder: &'static str,
        checker_name: &'static str,
        input: usize,
    ) -> AStarNode {
        chain(&[(decoder, input)], text, checker_name)
    }

    #[test]
    fn sanity_lets_program_decoders_shrink_text() {
        // A 23-character flag hidden in a 615-character cover: 23 * 20 < 615
        let flag = "flag{zero_width_is_fun}";
        assert!(result_passes_sanity(
            &result_node(flag, "Zero-width", "LemmeKnow Checker", 615),
            false
        ));
        // The same result from a decoder without the tag is still too short
        assert!(!result_passes_sanity(
            &result_node(flag, "Base64", "LemmeKnow Checker", 615),
            false
        ));
        // The tag only skips the length rule: unprintable and tiny results are still
        // rejected, and so is an English-checker hit that is mostly punctuation
        assert!(!result_passes_sanity(
            &result_node(
                "\u{2}\u{3}\u{4}\u{5}",
                "Zero-width",
                "LemmeKnow Checker",
                615
            ),
            false
        ));
        assert!(!result_passes_sanity(
            &result_node("hi", "Zero-width", "LemmeKnow Checker", 615),
            false
        ));
        assert!(!result_passes_sanity(
            &result_node(
                "-t{)-+&it|{})h\"#/,\")isoe'$h",
                "Zero-width",
                "English Checker",
                615
            ),
            false
        ));
    }

    #[test]
    fn sanity_lets_ook_print_much_less_than_its_program() {
        // 1,329 characters of Ook! print `hello world`, 11: under 5% of the input. Fine for
        // an interpreter (tag `program`), not for Base64.
        assert!(result_passes_sanity(
            &result_node("hello world", "Ook!", "English Checker", 1_329),
            false
        ));
        assert!(!result_passes_sanity(
            &result_node("hello world", "Base64", "English Checker", 1_329),
            false
        ));
        // Two characters are still too few
        assert!(!result_passes_sanity(
            &result_node("hi", "Ook!", "English Checker", 299),
            false
        ));
    }

    #[test]
    fn sanity_measures_the_whole_path_after_a_free_step() {
        // corpus v1's lang.pl.hex: Polish text in hex, read as ROT47 then Base91 three
        // times. No step shrank its text to a twentieth, the path did: 88 characters to 4.
        let junk = [
            ("Hexadecimal", 88),
            ("rot47", 40),
            ("Base91", 40),
            ("Base91", 32),
            ("Base91", 22),
        ];
        assert!(!result_passes_sanity(
            &chain(&junk, "stet", "English Checker"),
            false
        ));
        // The same steps without the free one are encodings of encodings
        let mut encodings = junk.to_vec();
        encodings.remove(1);
        assert!(result_passes_sanity(
            &chain(&encodings, "stet", "English Checker"),
            false
        ));
    }

    #[test]
    fn sanity_lets_steps_after_a_program_decoder_shrink_text() {
        // An 11-character answer from a 1,405-character AAEncode program: 11 * 20 < 1,405
        let path = |steps: &[(&'static str, usize)]| chain(steps, "hello world", "English Checker");
        assert!(result_passes_sanity(&path(&[("AAEncode", 1405)]), false));
        assert!(!result_passes_sanity(&path(&[("Base64", 1405)]), false));
        // The program printed Base64, which the next step decoded
        assert!(result_passes_sanity(
            &path(&[("AAEncode", 1405), ("Base64", 16)]),
            false
        ));
        // Base64 of the program
        assert!(result_passes_sanity(
            &path(&[("Base64", 1876), ("AAEncode", 1405)]),
            false
        ));
        assert!(!result_passes_sanity(
            &path(&[("Base64", 1405), ("Base64", 16)]),
            false
        ));
    }

    #[test]
    fn sanity_lets_jsfuck_shrink_text() {
        // jsfuck.js 0.4.0 writes `hello world` in 4,103 characters: 11 * 20 < 4,103
        assert!(result_passes_sanity(
            &result_node("hello world", "JSFuck", "English Checker", 4103),
            false
        ));
        assert!(!result_passes_sanity(
            &result_node("hello world", "Base64", "English Checker", 4103),
            false
        ));
    }
}
