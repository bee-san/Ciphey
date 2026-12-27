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
//!
//! The order of the search doesn't depend on which of them is done first. Expanding a batch
//! only reads what the batches before it left behind: the texts seen and the decoders'
//! success rates. When two decoders of a batch make the same text, the first in the order of
//! the batch and the decoder list keeps it ([`AStar::keep_unseen`]).
//!
//! When everything is searched and nothing was found, the [deep pass](super::deep_pass) starts over
//! from the texts without a cipher in their path, and tries the pairs of ciphers that were left
//! out until then.

use crate::cli_pretty_printing::decoded_how_many_times;
use crate::clock::{Deadline, Instant};
use crate::decoders::crack_results::CandidateKeys;
use crate::decoders::hash_decoder::{crack_listed, hash_behind_encoding, hash_shape_result};
use crate::decoders::interface::Crack;
use crate::decoders::modhex_decoder::is_modhex;
use crate::decoders::monoalphabetic_substitution_decoder::crack_quickly;
use crate::decoders::other_languages::english_only;
use crate::decoders::reverse_each_word_decoder::reads_backwards;
use crate::decoders::tokens::reader_of;
use crate::decoders::xxencode_decoder::is_xxencoded_file;
use crate::decoders::DECODER_MAP;
use crate::filtration_system::get_all_decoders;

use log::{debug, trace};
use std::cmp::Ordering;
use std::collections::{BTreeSet, BinaryHeap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::parallel::*;

use crate::checkers::athena::Athena;
use crate::checkers::checker_result::CheckResult;
use crate::checkers::checker_type::{Check, Checker};
use crate::checkers::crib::with_stakes;
use crate::checkers::english::{is_short_plaintext, short_plaintext, EnglishChecker};
use crate::checkers::failure_message::is_failure_message;
use crate::checkers::human_checker::{human_checker, without_prompts};
use crate::checkers::is_blank;
use crate::checkers::lemmeknow_checker::{
    has_punctuated_prefix, is_ctf_flag_shaped, is_marked_ctf_flag, is_unmarked_ctf_flag,
};
use crate::checkers::regex_checker::weigh;
use crate::checkers::{identify_plaintext, CheckerTypes};
use crate::config::get_config;
use crate::decoders::binary_decoder::{are_text, hex_digits, hex_digits_result, HEX_DIGITS_KEY};
use crate::decoders::freedom::{
    counted_free_steps, freedom, margin_in_another_language, margin_over_choices, outweighs_chance,
    outweighs_readings, stakes, too_free, Freedom, SUBSTITUTION,
};
use crate::decoders::outer_layers::OuterLayers;
use crate::detection::{for_accepted_decoding, CheckerKind};
use crate::searchers::helper_functions::{
    calculate_string_worth, check_if_string_cant_be_decoded, edge_cost, generate_heuristic,
    get_decoder_success_rate, is_common_sequence, update_decoder_stats,
};
use crate::storage::wait_athena_storage;
use crate::DecoderResult;

use super::deep_pass::{first_layer, is_start, Pass, MAX_STARTS, MIN_MARGIN};
use super::near_misses::{first_cipher, CribMatch, Ending, NearMiss, NearMisses, SearchReport};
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
#[derive(Debug, Clone)]
struct AStarNode {
    /// Text at this node (exactly one string) and the decoder path to it.
    state: DecoderResult,
    /// Number of decoders applied.
    depth: u32,
    /// g: summed `edge_cost` along the path.
    cost: f32,
    /// f = g + h.
    total_cost: f32,
    /// Unique within the search, in the order nodes were made: the input is 0. Set when
    /// the batch that made the node is collected. 32 bits keep the open set's nodes small;
    /// a search makes a few million nodes a minute.
    id: u32,
    /// The id of the node it was decoded from, [`NO_PARENT`] for the input.
    parent: u32,
}

/// [`AStarNode::parent`] of the input.
const NO_PARENT: u32 = u32::MAX;

impl AStarNode {
    /// The names of the decoders in its path.
    fn decoders(&self) -> Vec<&'static str> {
        self.state.path.iter().map(|step| step.decoder).collect()
    }

    /// Whether the deep pass [starts from it](is_start).
    fn is_start(&self) -> bool {
        let text = self.state.text.first();
        text.is_some_and(|text| is_start(&self.decoders(), text))
    }
}

/// The id of the node that `node` was decoded from, `None` for the input.
fn parent_of(node: &AStarNode) -> Option<u64> {
    (node.parent != NO_PARENT).then_some(u64::from(node.parent))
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

impl Default for ThreadSafePriorityQueue {
    fn default() -> Self {
        Self::new()
    }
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

    /// Drops the nodes that `keep` doesn't want, and returns them for the caller to free.
    fn keep_only(&self, keep: impl Fn(&AStarNode) -> bool) -> Vec<AStarNode> {
        let mut queue = self.queue.lock().unwrap();
        let nodes = std::mem::take(&mut queue.heap).into_vec();
        let (kept, dropped): (Vec<_>, Vec<_>) = nodes.into_iter().partition(keep);
        queue.bytes = kept.iter().map(approx_node_bytes).sum();
        queue.heap = BinaryHeap::from(kept);
        dropped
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

/// Runs `decoder` on `text`, which `path` led to. `None` if that is no use to the search: the hash
/// cracker found no word in the lists with the hash `text`, and only knows the types it can be, or
/// the text is for a [later pass](crack_substitution).
///
/// In the deep pass, the first of two ciphers has no plaintext to check (`is_last` is false). What
/// the last one finds isn't shown to the user yet, because most of it is rejected later.
///
/// Transpositions of other languages than English are only looked for behind encodings.
fn run_decoder(
    decoder: &(dyn Crack + Sync),
    text: &str,
    checker: &CheckerTypes,
    path: &[&str],
    pass: Pass,
    is_last: bool,
) -> Option<crate::CrackResult> {
    let crack = || match decoder.get_name() {
        "Hash" => crack_listed(text, checker),
        SUBSTITUTION => crack_substitution(decoder, text, checker, path, pass),
        _ => Some(decoder.crack(text, checker)),
    };
    match pass {
        Pass::First if path.iter().all(|name| freedom(name) == Freedom::Fixed) => crack(),
        Pass::First => english_only(crack),
        Pass::Deep(_) if is_last => without_prompts(|| english_only(crack)),
        Pass::Deep(_) => Some(first_layer(decoder, text)),
    }
}

/// The fewest letters of a substitution that the first pass looks at. A shorter one takes up to a
/// quarter of a second, and the other decoders of a batch would have to wait for it.
const MIN_LETTERS_IN_FIRST_PASS: usize = 100;

/// The fewest letters of a substitution under a rail fence, which has 72 readings to try.
const MIN_LETTERS_UNDER_FENCE: usize = 60;

/// Runs `decoder`, the [`SUBSTITUTION`] cracker, on `text`, which `path` led to. It is thorough in
/// the deep pass and quick in the first one, unless a crib or a wordlist means that no other
/// follows. `None` if the text is too short to be quick.
fn crack_substitution(
    decoder: &(dyn Crack + Sync),
    text: &str,
    checker: &CheckerTypes,
    path: &[&str],
    pass: Pass,
) -> Option<crate::CrackResult> {
    let is_encoding = |name: &&str| *name == "Reverse" || freedom(name) == Freedom::Fixed;
    let is_only_look = !prunes_free_paths() && path.iter().all(is_encoding);
    match pass {
        Pass::First if !is_only_look => crack_quickly(text, checker, MIN_LETTERS_IN_FIRST_PASS),
        Pass::Deep(_) if path.contains(&"railfence") => {
            crack_quickly(text, checker, MIN_LETTERS_UNDER_FENCE)
        }
        _ => Some(decoder.crack(text, checker)),
    }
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

/// The checker that accepted `step`'s output.
fn checker_of(step: &crate::CrackResult) -> Option<CheckerKind> {
    step.checker_name.parse().ok()
}

/// Whether the match of the crib in `text`, which `path` led to, means anything: it
/// [outweighs chance](crate::checkers::crib), or the search would take the text without a crib.
fn is_crib_evidence(path: &[crate::CrackResult], names: &[&str], text: &str) -> bool {
    let stakes = stakes(path, None);
    weigh(text, &stakes).is_none_or(|found| found.is_enough())
        || !too_free(names)
            && identify_plaintext(text, Sensitivity::Medium).is_some_and(|found| {
                stakes.counts(found.checker_name)
                    && is_evidence(text, found.checker_name, path, names)
            })
}

/// Whether the search leaves out the paths that are [`too_free`], because
/// [`result_passes_sanity`] would reject what they find. It keeps what a crib or a wordlist
/// accepts, and everything in `top_results` mode.
fn prunes_free_paths() -> bool {
    let config = get_config();
    config.regex.is_none() && config.wordlist.is_none() && !config.top_results
}

/// Whether `text`, which `checker_name` accepted, is evidence enough for the free steps of `path`,
/// whose decoders are `decoders` (see [`crate::decoders::freedom`]).
///
/// After one, English needs [`MIN_LETTERS_AFTER_FREE_STEP`] letters and has to
/// [outweigh chance](outweighs_chance). So has a flag that [was one before](was_flag_before). After
/// more, it has to [outweigh the readings](outweighs_readings), or be a CTF flag with a flag word in
/// its prefix if no step fitted a key that could have made it.
fn is_evidence(
    text: &str,
    checker_name: &str,
    path: &[crate::CrackResult],
    decoders: &[&str],
) -> bool {
    match counted_free_steps(decoders).count() {
        0 => true,
        1 => {
            (checker_name != "English Checker" && !was_flag_before(path, text))
                || (text.chars().filter(|c| c.is_alphabetic()).count()
                    >= MIN_LETTERS_AFTER_FREE_STEP
                    && outweighs_chance(path, text))
        }
        _ => {
            let fitted = decoders
                .iter()
                .any(|name| freedom(name) == Freedom::Fitting);
            outweighs_readings(path, text) || (!fitted && is_marked_ctf_flag(text))
        }
    }
}

/// Whether `text` is a flag without a flag word like `AXO-{...}`, and a cipher in `path` only changed
/// the letters of one. A key of Affine makes words of junk at times: `cdf-xif{Ifal1eRTH4iM}`.
fn was_flag_before(path: &[crate::CrackResult], text: &str) -> bool {
    is_unmarked_ctf_flag(text)
        && has_punctuated_prefix(text)
        && path.iter().any(|step| {
            freedom(step.decoder) != Freedom::Fixed && is_ctf_flag_shaped(&step.encrypted_text)
        })
}

/// The English checker takes no English word shorter than this, but it does take a letter or two
/// with an accent (`S\u{31e}O`, `K\u{1ef2}`), which ciphers and Base91 make of random text.
const MIN_LETTERS_AFTER_FREE_STEP: usize = 4;

/// Reject results of a path that is too free (see [`too_free`]) or whose text is no evidence
/// for its free steps (see [`is_evidence`]), unless a wordlist accepted them: on inputs
/// with no plaintext those were nearly every wrong answer. What a crib accepted has a test of its
/// own (see [`is_crib_evidence`]). In `top_results` mode they are kept,
/// since the user asked for every candidate.
///
/// Reject results no correct answer could look like: under 3 chars, mostly non-printable,
/// from a step that shrank its text too much (see [`shrinks_too_much`]), an English-checker
/// hit that is more than a third punctuation, or a CTF flag without a flag word in its prefix
/// (`SEKAI{...}`) when the input was already shaped like a flag: Caesar, Atbash, Vigenère
/// and their combinations with Reverse keep that shape, so such a result is just the input
/// with its letters changed.
///
/// The deep pass goes by how much more evidence there is than there were keys (see
/// [`margin_over_choices`]).
fn result_passes_sanity(node: &AStarNode, input_is_flag: bool, pass: Pass) -> bool {
    let Some(text) = node.state.text.first() else {
        return false;
    };
    if check_if_string_cant_be_decoded(text) {
        return false;
    }
    if let Some(last) = node.state.path.last() {
        let names = node.decoders();
        let path = &node.state.path;
        let is_convincing = || match pass {
            _ if checker_of(last) == Some(CheckerKind::Wordlist) => true,
            _ if checker_of(last) == Some(CheckerKind::Regex) => {
                is_crib_evidence(path, &names, text)
            }
            Pass::First => !too_free(&names) && is_evidence(text, last.checker_name, path, &names),
            Pass::Deep(_) => margin_over_choices(path, text) >= MIN_MARGIN,
        };
        if !get_config().top_results && !is_convincing() {
            return false;
        }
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

/// The texts among `candidates`, made of `input` by the decoder called `decoder` after those
/// in `path`, that may be a [short plaintext](is_short_plaintext).
///
/// Only encodings count, which have one reading of an input ([`Freedom::Fixed`]): the keys
/// of a cipher turn any two or three letters into words. A decoder that leaves the text as it
/// is says nothing about it. With a crib there are none, because the crib decides.
fn short_plaintexts(
    path: &[&str],
    decoder: &str,
    input: &str,
    candidates: &[String],
) -> Vec<String> {
    let mut decoders = path.iter().chain([&decoder]);
    if decoders.any(|name| freedom(name) != Freedom::Fixed) || get_config().regex.is_some() {
        return Vec::new();
    }
    candidates
        .iter()
        .filter(|text| is_short_plaintext(text) && !text.trim().eq_ignore_ascii_case(input.trim()))
        .cloned()
        .collect()
}

/// Whether `digits`, the [`hex_digits`] of a text that the decoders in `path` led to, may be the
/// answer. Only encodings may be in the path, as for the [`short_plaintexts`], and with a crib there
/// is no such answer.
///
/// The bytes of a text that no checker knows [aren't digits](are_text), and a byte order mark by
/// itself, `FEFF` or `FFFE`, says how a text is written that isn't there.
fn is_hex_answer(path: &[&str], digits: &str) -> bool {
    path.iter().all(|name| freedom(name) == Freedom::Fixed)
        && get_config().regex.is_none()
        && !matches!(digits, "FEFF" | "FFFE")
        && !are_text(digits)
}

/// The fewest hexadecimal digits of a hash that Ciphey cracks, MD5.
const MIN_HASH_DIGITS: usize = 32;

/// The hash among `candidates`, which the decoder called `decoder` made of `input` after those in
/// `path`, see [`hash_behind_encoding`].
///
/// Only an encoding can lead to one, and no cracker may come before it: a key that turns text into
/// hexadecimal digits could be fitted. Modhex doesn't count, because it makes such digits of any of
/// its letters: of 40 random numerals behind ROT47, for example. With a crib there is none, because
/// the crib decides.
fn decoded_hash(
    path: &[&str],
    decoder: &str,
    input: &str,
    candidates: &[String],
) -> Option<String> {
    let is_fitted = path.iter().any(|name| freedom(name) == Freedom::Fitting);
    let is_encoding = freedom(decoder) == Freedom::Fixed && decoder != "Modhex";
    if is_fitted || !is_encoding || get_config().regex.is_some() {
        return None;
    }
    hash_behind_encoding(input, candidates).map(str::to_string)
}

/// Whether each of `decoders` has one reading of a text: the encodings, and Reverse.
fn have_one_reading(decoders: &[&str]) -> bool {
    decoders
        .iter()
        .all(|name| *name == "Reverse" || freedom(name) == Freedom::Fixed)
}

/// The most bytes of a text that isn't long. The search is careful with ciphers of longer ones:
/// each makes up to 93 texts, and to expand one of those takes a while.
const SHORT_TEXT: usize = 820;

/// Texts up to this many bytes, if they are longer than [`SHORT_TEXT`], aren't followed behind a
/// cipher. Longer ones always were, but come [late](LONG_DETOUR).
const MIDDLE_TEXT: usize = 5_000;

/// What the first cipher of a long text costs more, about as much as four encodings. Its texts would
/// otherwise come before the third layer or so of a chain of encodings: for a chain of five from
/// Discord the search expanded 760 nodes, most of them Caesar and ROT47 shifts of the input.
const LONG_DETOUR: f32 = 5.0;

/// What `decoder` costs more than its [`edge_cost`] on `text`, which the decoders in `path` led to:
/// the [`LONG_DETOUR`] or nothing.
fn detour_cost(path: &[&str], decoder: &str, text: &str) -> f32 {
    let is_first_cipher = have_one_reading(path) && !have_one_reading(&[decoder]);
    if is_first_cipher && text.len() > SHORT_TEXT {
        LONG_DETOUR
    } else {
        0.0
    }
}

/// Whether the search goes on from `text`, which the last of `decoders` made after the others.
/// `digits` are the [`hex_digits`] among what it made: they can be a hash, but fewer are only good
/// for finding words in them by chance, because their bytes are there too.
///
/// The layers of a deep chain are easily long, so length is only held against a text behind a
/// cipher, or one with bytes in it that aren't text. An encoding has none. Base91 makes some of
/// nearly any input, and long enough garbage has something in it that a cracker reads as English.
fn is_worth_following(decoders: &[&str], text: &str, digits: Option<&str>) -> bool {
    let is_too_short = digits == Some(text) && text.len() < MIN_HASH_DIGITS;
    let is_middle = (SHORT_TEXT + 1..=MIDDLE_TEXT).contains(&text.len());
    let is_garbage =
        |c: char| c == char::REPLACEMENT_CHARACTER || c.is_control() && !c.is_whitespace();
    !text.is_empty()
        && !is_too_short
        && calculate_string_worth(text)
        && (!is_middle || have_one_reading(decoders) && !text.contains(is_garbage))
}

/// A decoder and its success rate before the batch, for [`edge_cost`].
type RatedDecoder = (Box<dyn Crack + Sync>, f32);

/// A text that a decoder made.
struct Made {
    /// Its [`calculate_hash`].
    hash: u64,
    /// The text.
    text: String,
    /// The key that gave it, if the decoder says so.
    key: Option<String>,
}

/// What one decoder made of a node's text.
struct Expansion<'a> {
    /// The node.
    parent: &'a AStarNode,
    /// The decoder.
    decoder: &'a (dyn Crack + Sync),
    /// What the decoder returned. Its texts are moved to `texts`, unless one is a result.
    step: crate::CrackResult,
    /// The [`edge_cost`] of the step.
    cost: f32,
    /// The result if the decoder's checker accepted one, or else the texts to search on from.
    /// Empty only if there are `short_plaintexts`, `hex_digits` or a `hash`, and never after
    /// [`AStar::keep_unseen`].
    texts: Vec<Made>,
    /// The [`short_plaintexts`] among what the decoder returned.
    short_plaintexts: Vec<String>,
    /// The [`hex_digits`] of the node's text, if they [may be the answer](is_hex_answer).
    hex_digits: Option<String>,
    /// The [`decoded_hash`] among them.
    hash: Option<String>,
    /// The [`AStarNode::id`] of the first text's node, the others follow. Set by
    /// [`AStar::keep_unseen`].
    first_id: u32,
}

impl Expansion<'_> {
    /// A result node for `text`, one of `short_plaintexts`.
    fn short_answer(&self, text: &str) -> AStarNode {
        self.last_resort(&short_plaintext(text), None)
    }

    /// A result node for `hex_digits`.
    fn hex_answer(&self) -> Option<AStarNode> {
        let digits = self.hex_digits.as_deref()?;
        Some(self.last_resort(&hex_digits_result(digits), Some(HEX_DIGITS_KEY)))
    }

    /// A result node for `hash`.
    fn hash_answer(&self) -> Option<AStarNode> {
        let hash = self.hash.as_deref()?;
        Some(self.last_resort(&hash_shape_result(hash), None))
    }

    /// A result node for the text of `check`, which the decoder made with `key`. It is for the
    /// end of the search.
    fn last_resort(&self, check: &CheckResult, key: Option<&str>) -> AStarNode {
        let mut step = self.step.clone();
        step.unencrypted_text = Some(vec![check.text.clone()]);
        step.update_checker(check);
        if key.is_some() {
            step.key = key.map(str::to_string);
        }
        let mut path = self.parent.state.path.clone();
        path.push(step);
        AStarNode {
            state: DecoderResult {
                text: vec![check.text.clone()],
                path,
            },
            depth: self.parent.depth + 1,
            // The same for every decoder, as for the results in `expand_node`: the order of the
            // decoder list says which one describes the text
            cost: self.parent.cost + 1.0,
            total_cost: f32::NEG_INFINITY,
            // It is an answer, not a node of the search
            id: NO_PARENT,
            parent: self.parent.id,
        }
    }

    /// The result node, or a child node for each text.
    fn into_nodes(self) -> Vec<AStarNode> {
        let Expansion {
            parent,
            decoder,
            step,
            cost,
            texts,
            short_plaintexts: _,
            hex_digits: _,
            hash: _,
            first_id,
        } = self;
        let is_result = step.success;
        let cost = parent.cost + cost;
        texts
            .into_iter()
            .enumerate()
            .map(|(i, Made { text, key, .. })| {
                let mut step = step.clone();
                if !is_result {
                    step.unencrypted_text = Some(vec![text.clone()]);
                    step.key = key;
                }
                let mut path = parent.state.path.clone();
                path.push(step);
                let total_cost = if is_result {
                    f32::NEG_INFINITY
                } else {
                    cost + generate_heuristic(&text, &path, Some(decoder))
                };
                AStarNode {
                    state: DecoderResult {
                        text: vec![text],
                        path,
                    },
                    depth: parent.depth + 1,
                    cost,
                    total_cost,
                    id: first_id.saturating_add(i as u32),
                    parent: parent.id,
                }
            })
            .collect()
    }
}

/// Every decoder, with the success rate it has now.
fn rated_decoders() -> Vec<RatedDecoder> {
    let decoders = get_all_decoders().components.into_iter();
    decoders
        .map(|decoder| {
            let success_rate = get_decoder_success_rate(decoder.get_name());
            (decoder, success_rate)
        })
        .collect()
}

/// What the nodes of a batch are expanded with. The decoders (`'d`) outlive the rest (`'s`), which
/// the search changes once it has the expansions.
struct Expander<'d, 's> {
    /// The decoders.
    decoders: &'d [RatedDecoder],
    /// The pass, which says which of them may follow a path.
    pass: Pass,
    /// The hashes of the texts that are queued already.
    seen_strings: &'s HashSet<u64>,
    /// Looks at the texts for the near misses.
    watched: &'s Watched,
    /// Set when the search is over.
    stop: &'s AtomicBool,
    /// When it is.
    deadline: Deadline,
    /// The sensitivity of the Athena checker the decoders get.
    sensitivity: Sensitivity,
}

impl Expander<'_, '_> {
    /// Whether the search has to end now.
    fn has_to_stop(&self) -> bool {
        self.stop.load(AtomicOrdering::Relaxed) || self.deadline.has_passed()
    }
}

/// Run every applicable decoder of `expander` on the node's text, and return what they made of it,
/// in the order of the decoders. Texts that the search has seen are left out, and so are decoders
/// without any others. Decoders that haven't started when the search has to stop are skipped.
///
/// The nodes of a batch are expanded at the same time, so this must not read anything it
/// changes, or the order of the search would depend on thread timing (#1139). It does count
/// the decoders that made nothing in the statistics, which are only read between batches, and
/// adds to `watched` the rejected texts that are English enough.
fn expand_node<'a>(current_node: &'a AStarNode, expander: &Expander<'a, '_>) -> Vec<Expansion<'a>> {
    if expander.has_to_stop() {
        return Vec::new();
    }

    // Nothing is hidden in a message that says a text couldn't be decoded
    let text = current_node.state.text.first();
    let Some(text) = text.filter(|text| !is_failure_message(text)) else {
        return Vec::new();
    };
    let last_decoder = current_node.state.path.last();
    let (prune_free, pass) = (prunes_free_paths(), expander.pass);
    let path_names = current_node.decoders();
    // Modhex is only letters, which most ciphers can turn into English-looking junk
    let is_modhex = is_modhex(text);
    // ROT18 changes the digits in a file and keeps the words around the data, which pass for
    // English then
    let is_xxencoded_file = is_xxencoded_file(text);
    // What a token says is certain, so everything else made of it is junk
    let token_reader = reader_of(text);
    // With `top_results` the user wants to see every match
    let weighs_crib = get_config().regex.is_some() && !get_config().top_results;

    expander
        .decoders
        .par_iter()
        .filter(|(d, _)| should_try_decoder(d.as_ref(), last_decoder))
        .filter(|(d, _)| !prune_free || pass.allows(&path_names, d.get_name()))
        .filter(|(d, _)| !is_modhex || matches!(d.get_name(), "Modhex" | "Reverse"))
        .filter(|(d, _)| !is_xxencoded_file || d.get_name() == "Xxencode")
        .filter(|(d, _)| token_reader.is_none_or(|reader| d.get_name() == reader))
        .flat_map_iter(|(decoder, success_rate)| {
            if expander.has_to_stop() {
                return None;
            }

            let athena = Checker::<Athena>::new().with_sensitivity(expander.sensitivity);
            let checker = CheckerTypes::CheckAthena(athena);
            let is_last =
                prune_free && pass.is_dead_end(&[&path_names, &[decoder.get_name()][..]].concat());
            let path = &current_node.state.path;
            let stakes = weighs_crib.then(|| Arc::new(stakes(path, Some(decoder.get_name()))));
            let step = with_stakes(stakes.clone(), || {
                run_decoder(decoder.as_ref(), text, &checker, &path_names, pass, is_last)
            });
            let mut step = step?;
            if let Some(stakes) = stakes {
                let weak = std::mem::take(&mut *stakes.weak.lock().unwrap());
                expander
                    .watched
                    .keep_crib_matches(current_node, &step, weak);
            }

            // Taken out so the per-candidate clones of the step don't copy every candidate.
            let Some(candidates) = step.unencrypted_text.take() else {
                update_decoder_stats(decoder.get_name(), false);
                return None;
            };

            if step.success {
                let plaintext = candidates.first().filter(|text| !is_blank(text))?.clone();
                step.unencrypted_text = Some(candidates);
                return Some(Expansion {
                    parent: current_node,
                    decoder: decoder.as_ref(),
                    step,
                    // Every result step costs the same, so results found in the same
                    // step that tie on confidence keep the decoder list's order:
                    // `filter_and_get_decoders` puts each decoder before the ones that
                    // turn its input into junk the checkers accept.
                    cost: 1.0,
                    texts: vec![Made {
                        hash: calculate_hash(&plaintext),
                        text: plaintext,
                        key: None,
                    }],
                    short_plaintexts: Vec::new(),
                    hex_digits: None,
                    hash: None,
                    first_id: 0,
                });
            }
            let count = candidates.len();
            expander.watched.look_at(current_node, &step, &candidates);
            // Nothing can follow this step. Its texts aren't marked as seen either: a path that
            // goes on may reach the same ones
            if is_last {
                return None;
            }

            let names = [&path_names, &[decoder.get_name()][..]].concat();
            let cost = edge_cost(decoder.as_ref(), candidates.len(), *success_rate)
                + detour_cost(&path_names, decoder.get_name(), text);
            let short_plaintexts =
                short_plaintexts(&path_names, decoder.get_name(), text, &candidates);
            let is_binary = decoder.get_name() == "Binary";
            let digits = is_binary.then(|| hex_digits(text)).flatten();
            let hash = decoded_hash(&path_names, decoder.get_name(), text, &candidates);
            let followers = pass.followers(&names);
            let texts: Vec<Made> = candidates
                .into_iter()
                .enumerate()
                .filter(|(_, text)| is_worth_following(&names, text, digits.as_deref()))
                .map(|(index, text)| (index, calculate_hash(&text) ^ followers, text))
                .filter(|(_, hash, _)| !expander.seen_strings.contains(hash))
                .map(|(index, hash, text)| Made {
                    hash,
                    text,
                    key: step.key_of(index, count),
                })
                .collect();
            step.candidate_keys = CandidateKeys::default();
            let hex_digits = digits.filter(|digits| is_hex_answer(&path_names, digits));
            if texts.is_empty()
                && short_plaintexts.is_empty()
                && hex_digits.is_none()
                && hash.is_none()
            {
                update_decoder_stats(decoder.get_name(), false);
                return None;
            }
            Some(Expansion {
                parent: current_node,
                decoder: decoder.as_ref(),
                step,
                cost,
                texts,
                short_plaintexts,
                hex_digits,
                hash,
                first_id: 0,
            })
        })
        .collect()
}

/// Looks at the texts that the nodes of a batch are decoded into, for the near misses.
struct Watched {
    /// The least evidence worth keeping, as of the batches before.
    floor: f64,
    /// What was found: the node's id, the decoder's name and the near miss.
    found: Mutex<Vec<(u32, &'static str, NearMiss)>>,
    /// The texts that only the crib spoke for, with the same.
    crib_matches: Mutex<Vec<(u32, &'static str, CribMatch)>>,
}

impl Watched {
    /// One that keeps what has more evidence than `floor`.
    fn new(floor: f64) -> Watched {
        Watched {
            floor,
            found: Mutex::default(),
            crib_matches: Mutex::default(),
        }
    }

    /// Keeps `texts`, which the decoder of `step` made of `node`, and in which the crib matched
    /// something that chance explains. If it had a better one, those are nothing to look at.
    fn keep_crib_matches(&self, node: &AStarNode, step: &crate::CrackResult, texts: Vec<String>) {
        if step.success || texts.is_empty() {
            return;
        }
        let made = step.unencrypted_text.as_deref().unwrap_or_default();
        let matches = texts.into_iter().filter_map(|text| {
            let index = made.iter().position(|made| *made == text);
            let last = crate::CrackResult {
                key: index.and_then(|index| step.key_of(index, made.len())),
                candidate_keys: CandidateKeys::default(),
                unencrypted_text: Some(vec![text.clone()]),
                ..step.clone()
            };
            let found = CribMatch::new(&text, &node.state.path, last)?;
            Some((node.id, step.decoder, found))
        });
        let matches: Vec<_> = matches.collect();
        self.crib_matches.lock().unwrap().extend(matches);
    }

    /// Keeps the English ones of `texts`, which the decoder of `step` made of `node`.
    fn look_at(&self, node: &AStarNode, step: &crate::CrackResult, texts: &[String]) {
        let misses = texts.iter().enumerate().filter_map(|(index, text)| {
            let last = || crate::CrackResult {
                key: step.key_of(index, texts.len()),
                candidate_keys: CandidateKeys::default(),
                ..step.clone()
            };
            NearMiss::new(text, &node.state.path, last, self.floor)
        });
        let mut misses: Vec<NearMiss> = misses.collect();
        if misses.is_empty() {
            return;
        }
        if step.decoder == SUBSTITUTION {
            NearMiss::level(&mut misses);
        }
        let misses = misses.into_iter().map(|miss| (node.id, step.decoder, miss));
        self.found.lock().unwrap().extend(misses);
    }

    /// Adds what was found to `near_misses`.
    fn add_to(self, near_misses: &mut NearMisses) {
        near_misses.extend(in_order(self.found));
        near_misses.add_crib_matches(in_order(self.crib_matches));
    }
}

/// What was `found` at each node by each decoder, in an order that doesn't depend on which thread was
/// first.
fn in_order<T>(found: Mutex<Vec<(u32, &'static str, T)>>) -> impl Iterator<Item = T> {
    let mut found = found.into_inner().unwrap();
    // Stable: the texts of one decoder were added in their order
    found.sort_by_key(|&(node, decoder, _)| (node, decoder));
    found.into_iter().map(|(_, _, found)| found)
}

/// How much margin a plaintext of the deep pass loses if its words are likelier in the opposite order.
const BACKWARDS_HANDICAP: f64 = 5.0;

/// What the checker said that accepted `node`, for asking the user.
fn check_of(node: &AStarNode) -> CheckResult {
    let text = node.state.text.concat();
    let last = node.state.path.last();
    let checker_name = last.map_or("", |last| last.checker_name);
    let checker_description = last.map_or("", |last| last.checker_description);
    let found = for_accepted_decoding(checker_name, checker_description, &text);
    CheckResult {
        is_identified: true,
        description: found.map(|found| found.description).unwrap_or_default(),
        text,
        checker_name,
        checker_description,
        link: "",
    }
}

/// Sort key for competing results from one batch: regex-style checker hits and strict
/// English hits first, lenient English hits second, then cheaper paths. Without this a
/// Vigenere output that scrapes past the Medium English check can beat a correct Reverse.
///
/// Of the texts that a crib matches the one that [more speaks for](crate::checkers::crib) goes first.
/// Vigenere finds a key for a text behind Caesar that gets most of the words right, and `the` as well.
///
/// Before that comes whether a text reached by reversing has its words in the wrong order:
/// `Reverse → atbash` and `Reverse each word → atbash` give the same words.
///
/// After the cost comes the evidence for another language than English (as a negative number, 0 for
/// English). A transposition cracker often gets part of the words right in what another one solves.
fn result_confidence(node: &AStarNode) -> (u8, bool, f64, f32, f64) {
    let Some(text) = node.state.text.first() else {
        return (u8::MAX, false, 0.0, f32::INFINITY, 0.0);
    };
    let Some(last) = node.state.path.last() else {
        return (u8::MAX, false, 0.0, f32::INFINITY, 0.0);
    };
    let another_language = margin_in_another_language(&node.state.path, text);
    let class = if another_language.is_some() {
        0
    } else if last.checker_name == "English Checker" {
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
    let crib = if checker_of(last) == Some(CheckerKind::Regex) {
        weigh(text, &stakes(&node.state.path, None)).map_or(0.0, |weight| weight.surplus.round())
    } else {
        0.0
    };
    (
        class,
        backwards,
        -crib,
        node.cost,
        -another_language.unwrap_or(0.0),
    )
}

/// Keeps only the first result for each text, in batch order (for one node's results, the
/// order the decoders are listed in).
///
/// When two decoders find the same plaintext in one step, the list order says which one
/// describes it (Quoted-Printable before Hexadecimal for `=48=65`). Results are then
/// sorted by checker class and path cost, so a duplicate found from a cheaper node of the
/// same batch must not get the chance to come first.
fn keep_first_of_each_text(results: &mut Vec<AStarNode>) {
    let mut seen = HashSet::new();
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

/// What [`AStar::step`] calls with each result, its alternatives and the id of the node the
/// result was decoded from, or with `(None, None)` once the search space is exhausted.
///
/// The alternatives are the other results of the same step that pass the same checks, each a
/// different text, best first (at most [`MAX_ALTERNATIVES`](super::MAX_ALTERNATIVES)). In
/// `top_results` mode every result is sent by itself, with none.
pub(crate) type Sender<'s> = &'s mut dyn FnMut(Option<Found>, Option<u64>);

/// An A* search that runs one batch of nodes at a time, see [`AStar::step`].
pub(crate) struct AStar {
    /// Whether the input is shaped like a CTF flag, for [`result_passes_sanity`].
    input_is_flag: bool,
    /// The sensitivity of the Athena checker the decoders get.
    sensitivity: Sensitivity,
    /// Hashes of the texts already queued.
    seen_strings: HashSet<u64>,
    /// Hashes of the results already handled.
    seen_results: HashSet<u64>,
    /// Words too short for the checkers (`dog`, `OK`) that encodings alone led to, best first,
    /// at most one more than [`MAX_ALTERNATIVES`](super::MAX_ALTERNATIVES). They are the answer
    /// if the search ends without another one, see [`AStar::end`].
    short_answers: Vec<AStarNode>,
    /// The hexadecimal digits of binary in groups of four bits, the first that encodings alone led
    /// to. They come after every other answer. The deep pass runs in spite of them, because the bits
    /// may be of a text that it can read.
    hex_answer: Option<AStarNode>,
    /// The first [hash](decoded_hash) that was decoded. The search only [goes on from
    /// it](AStar::follow_hash) then, and it is the answer if that leads to nothing.
    hash_answer: Option<AStarNode>,
    /// What is being searched.
    pass: Pass,
    /// The nodes that the deep pass starts from, at most [`MAX_STARTS`].
    starts: Vec<AStarNode>,
    /// What the running stage of the deep pass found, each with its [`margin_over_choices`], the
    /// largest first, at most one more than [`MAX_ALTERNATIVES`](super::MAX_ALTERNATIVES).
    deep_answers: Vec<(f64, AStarNode)>,
    /// The rejected texts that came nearest to English, for [`AStar::report`].
    near_misses: NearMisses,
    /// The first ciphers of the paths that were expanded, for the same.
    first_ciphers: BTreeSet<&'static str>,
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
    /// How many texts were in the seen-set when a pass, or the search, ended and freed it
    seen_before: usize,
}

impl AStar {
    /// A search for plaintext in `input`, with nothing expanded yet. The decoders get an
    /// Athena checker at `sensitivity`; the CLI's search uses `Sensitivity::Medium`.
    pub(crate) fn new(input: String, sensitivity: Sensitivity) -> AStar {
        // With a crib the crib decides what the flag looks like
        let input_is_flag = is_ctf_flag_shaped(&input) && get_config().regex.is_none();
        let near_misses = NearMisses::new(&input);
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
            id: 0,
            parent: NO_PARENT,
        });

        AStar {
            input_is_flag,
            sensitivity,
            seen_strings: HashSet::new(),
            seen_results: HashSet::new(),
            short_answers: Vec::new(),
            hex_answer: None,
            hash_answer: None,
            pass: Pass::First,
            starts: Vec::new(),
            deep_answers: Vec::new(),
            near_misses,
            first_ciphers: BTreeSet::new(),
            open_set,
            curr_depth: 0,
            expanded_nodes: 0,
            ended: None,
            // The input is node 0
            next_id: 1,
            seen_before: 0,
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

    /// How many texts the seen-set holds, or held when the passes before ended.
    pub(crate) fn seen(&self) -> usize {
        self.seen_before + self.seen_strings.len()
    }

    /// What the search did, once it has ended without a result after `elapsed`.
    pub(crate) fn report(mut self, elapsed: Duration) -> SearchReport {
        let ending = match self.ended {
            Some(StepEnd::Exhausted) => Ending::Finished,
            Some(StepEnd::Stopped) => Ending::TimedOut,
            Some(StepEnd::Found | StepEnd::Running) | None => return SearchReport::default(),
        };
        // The crackers' best keys can be near misses, for texts they rejected
        self.near_misses.add_guesses();
        SearchReport::new(ending, elapsed, self.near_misses, &self.first_ciphers)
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
            return self.end(StepEnd::Stopped, send);
        }
        if self.open_set.is_empty() && !self.start_next_pass() {
            return self.end(StepEnd::Exhausted, send);
        }

        let batch = self.open_set.extract_batch(PARALLEL_BATCH_SIZE);
        if let Some(deepest) = batch.iter().map(|n| n.depth).max() {
            self.curr_depth = self.curr_depth.max(deepest);
        }
        // The deep pass starts from nodes that were expanded before
        let is_new = |node: &&AStarNode| self.pass == Pass::First || !node.is_start();
        let new_nodes: Vec<&AStarNode> = batch.iter().filter(is_new).collect();
        self.expanded_nodes += new_nodes.len();
        trace!(
            "Expanding batch of {} nodes (depth {}, open set {}, seen {}, expanded {})",
            batch.len(),
            self.curr_depth,
            self.open_set.len(),
            self.seen_strings.len(),
            self.expanded_nodes
        );

        if prunes_free_paths() {
            let ciphers = batch
                .iter()
                .filter_map(|node| first_cipher(&node.state.path));
            self.first_ciphers.extend(ciphers);
            if self.pass == Pass::First {
                let room = MAX_STARTS - self.starts.len();
                let starts = batch.iter().filter(|node| node.is_start()).take(room);
                self.starts.extend(starts.cloned());
            }
        }

        let decoders = rated_decoders();
        let watched = Watched::new(self.near_misses.floor());
        let expander = Expander {
            decoders: &decoders,
            pass: self.pass,
            seen_strings: &self.seen_strings,
            watched: &watched,
            stop,
            deadline,
            sensitivity: self.sensitivity,
        };
        let mut expansions: Vec<Expansion> = batch
            .par_iter()
            .flat_map(|node| expand_node(node, &expander))
            .collect();
        watched.add_to(&mut self.near_misses);
        self.keep_outer_layers(&expansions);
        self.keep_short_answers(&expansions);
        if self.hex_answer.is_none() {
            self.hex_answer = expansions.iter().find_map(Expansion::hex_answer);
        }
        let is_first_hash = self.hash_answer.is_none();
        if is_first_hash {
            self.hash_answer = expansions.iter().find_map(Expansion::hash_answer);
        }
        self.keep_unseen(&mut expansions);
        let (found, expansions): (Vec<Expansion>, Vec<Expansion>) =
            expansions.into_iter().partition(|e| e.step.success);
        let mut results: Vec<AStarNode> =
            found.into_iter().flat_map(Expansion::into_nodes).collect();

        if let Some(watch) = watch {
            for node in new_nodes {
                watch(&Expanded {
                    state: &node.state,
                    id: u64::from(node.id),
                    parent: parent_of(node),
                    depth: node.depth,
                    total_cost: node.total_cost,
                    children: expansions
                        .iter()
                        .filter(|expansion| expansion.parent.id == node.id)
                        .map(|expansion| expansion.texts.len())
                        .sum(),
                });
            }
        }

        if self.pass != Pass::First {
            self.keep_deep_answers(std::mem::take(&mut results));
        }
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
            if self.seen_results.contains(&calculate_hash(text)) {
                debug!("Skipping duplicate result: {:?}", text);
                continue;
            }
            // A rejected text isn't marked as seen: a less free path may reach it too
            if !result_passes_sanity(&node, self.input_is_flag, self.pass) {
                debug!(
                    "Rejected implausible result {:?} from path {:?}; continuing search",
                    text,
                    node.state
                        .path
                        .iter()
                        .map(|p| p.decoder)
                        .collect::<Vec<_>>()
                );
                self.near_misses.extend(NearMiss::of_result(&node.state));
                if get_config().regex.is_some() {
                    let found = CribMatch::of_result(&node.state);
                    self.near_misses.add_crib_matches(found);
                }
                if prunes_free_paths() && self.pass.is_dead_end(&node.decoders()) {
                    continue;
                }
                if self.seen_strings.insert(calculate_hash(text)) {
                    let heuristic = generate_heuristic(text, &node.state.path, None);
                    self.open_set.push(AStarNode {
                        total_cost: node.cost + heuristic,
                        ..node
                    });
                }
                continue;
            }

            self.seen_results.insert(calculate_hash(text));

            if !get_config().top_results {
                // The first is the answer; the rest are its alternatives
                accepted.push(node);
                if accepted.len() > super::MAX_ALTERNATIVES {
                    break;
                }
                continue;
            }

            self.send_listed(node, send);
        }

        if !accepted.is_empty() {
            self.send_answer(accepted, send);
            stop.store(true, AtomicOrdering::Relaxed);
            self.seen_before = self.seen();
            let queued_nodes = self.open_set.len();
            free_leftovers(
                (
                    std::mem::take(&mut self.open_set),
                    std::mem::take(&mut self.seen_strings),
                    std::mem::take(&mut self.seen_results),
                ),
                queued_nodes,
            );
            self.ended = Some(StepEnd::Found);
            return StepEnd::Found;
        }

        // Made only now: a search that has its answer doesn't need them
        let children: Vec<AStarNode> = expansions
            .into_par_iter()
            .flat_map_iter(Expansion::into_nodes)
            .collect();
        for node in children {
            self.open_set.push(node);
        }
        if is_first_hash {
            self.follow_hash();
        }
        let dropped = self.open_set.prune();
        let dropped_nodes = dropped.len();
        free_leftovers(dropped, dropped_nodes);

        if self.seen_strings.len() > PRUNE_THRESHOLD {
            debug!("Seen-set exceeded {} entries; clearing", PRUNE_THRESHOLD);
            self.seen_strings.clear();
        }
        StepEnd::Running
    }

    /// Sends a result of `top_results` mode, and lists it for the CLI to print at the end.
    fn send_listed(&self, node: AStarNode, send: Sender<'_>) {
        if let (Some(text), Some(last)) = (node.state.text.first(), node.state.path.last()) {
            if !last.checker_name.is_empty() {
                wait_athena_storage::add_plaintext_result(
                    text.clone(),
                    format!("Decoded successfully at depth {}", node.depth),
                    last.checker_name.to_string(),
                    last.decoder.to_string(),
                );
            }
        }
        self.send_answer(vec![node], send);
    }

    /// Sends the first of `nodes` as the answer and the others as its alternatives.
    fn send_answer(&self, nodes: Vec<AStarNode>, send: Sender<'_>) {
        let mut nodes = nodes.into_iter();
        let Some(answer) = nodes.next() else {
            return;
        };
        debug!(
            "Found result after expanding {} nodes: {:?}",
            self.expanded_nodes, answer.state.text
        );
        decoded_how_many_times(answer.depth);
        let alternatives = nodes
            .take(super::MAX_ALTERNATIVES)
            .map(|node| node.state)
            .collect();
        let parent = parent_of(&answer);
        send(Some((answer.state, alternatives)), parent);
    }

    /// Drops the texts that an earlier decoder of the batch made too, in the order of the
    /// batch's nodes and the decoder list, and marks the others as seen. Drops the expansions
    /// that are left without a text, counts them all in the decoders' statistics and numbers
    /// the nodes of the rest.
    fn keep_unseen(&mut self, expansions: &mut Vec<Expansion>) {
        expansions.retain_mut(|expansion| {
            if !expansion.step.success {
                expansion
                    .texts
                    .retain(|made| self.seen_strings.insert(made.hash));
            }
            let made_any = !expansion.texts.is_empty();
            update_decoder_stats(expansion.decoder.get_name(), made_any);
            expansion.first_id = self.next_id;
            // Past 4 billion nodes, ids would repeat
            self.next_id = self.next_id.saturating_add(expansion.texts.len() as u32);
            made_any
        });
    }

    /// Keeps the layers that are certainly right for the report, if nothing readable is found.
    fn keep_outer_layers(&mut self, expansions: &[Expansion]) {
        if self.pass != Pass::First {
            return;
        }
        for expansion in expansions
            .iter()
            .filter(|expansion| !expansion.step.success)
        {
            let path = &expansion.parent.state.path;
            let layers = expansion.texts.iter().filter_map(|made| {
                OuterLayers::new(path, &expansion.step, &made.text, made.key.clone())
            });
            for layers in layers {
                self.near_misses.add_outer_layers(layers);
            }
        }
    }

    /// Keeps the best of the short plaintexts in `expansions` for the end of the search, one
    /// path for each.
    fn keep_short_answers(&mut self, expansions: &[Expansion]) {
        let known = self.short_answers.len();
        for expansion in expansions {
            let texts = expansion.short_plaintexts.iter();
            let answers = texts.map(|text| expansion.short_answer(text));
            self.short_answers
                .extend(answers.filter(|answer| !shrinks_too_much(answer)));
        }
        if self.short_answers.len() > known {
            // Stable: answers that cost the same stay in the order they were found in
            self.short_answers.sort_by(|a, b| a.cost.total_cmp(&b.cost));
            keep_first_of_each_text(&mut self.short_answers);
            self.short_answers.truncate(super::MAX_ALTERNATIVES + 1);
        }
    }

    /// Once a hash was decoded, drops every queued node but the ones with it, and the short answers.
    ///
    /// Reading a hash by chance is out of the question, so its layers were read right and no other
    /// path leads anywhere. What is left to try is a word with that hash, or another layer that
    /// only looks like one. In `top_results` mode the user wants the other paths too.
    fn follow_hash(&mut self) {
        let Some(answer) = self.hash_answer.as_ref() else {
            return;
        };
        if get_config().top_results {
            return;
        }
        let dropped = self
            .open_set
            .keep_only(|node| node.state.text == answer.state.text);
        self.short_answers.clear();
        let dropped_nodes = dropped.len();
        free_leftovers(dropped, dropped_nodes);
    }

    /// Queues the nodes in `starts` for the next pass, now that nothing is queued any more. False if
    /// there is none, or nothing to start from, or if the search has its answer.
    fn start_next_pass(&mut self) -> bool {
        let has_answer = !self.short_answers.is_empty()
            || !self.deep_answers.is_empty()
            || self.hash_answer.is_some();
        if has_answer || self.starts.is_empty() || !prunes_free_paths() {
            return false;
        }
        let Some(pass) = self.pass.next() else {
            return false;
        };
        debug!("Nothing found, going on with {pass:?}");
        self.pass = pass;
        self.seen_before = self.seen();
        self.seen_strings.clear();
        for node in &self.starts {
            self.open_set.push(node.clone());
        }
        true
    }

    /// Keeps the best of `results`, which the deep pass found, for the end of its stage.
    fn keep_deep_answers(&mut self, results: Vec<AStarNode>) {
        for node in results {
            if result_passes_sanity(&node, self.input_is_flag, self.pass) {
                let margin = margin_over_choices(&node.state.path, &node.state.text.concat());
                // `Reverse` and `Reverse each word` give the same words
                let (_, is_backwards, ..) = result_confidence(&node);
                let handicap = if is_backwards {
                    BACKWARDS_HANDICAP
                } else {
                    0.0
                };
                self.deep_answers.push((margin - handicap, node));
            } else {
                self.near_misses.extend(NearMiss::of_result(&node.state));
            }
        }
        // Stable, and of the paths to a text the one with the fewest keys is first
        self.deep_answers.sort_by(|a, b| b.0.total_cmp(&a.0));
        let mut texts = HashSet::new();
        self.deep_answers
            .retain(|(_, node)| texts.insert(node.state.text.concat()));
        self.deep_answers.truncate(super::MAX_ALTERNATIVES + 1);
    }

    /// Ends the search, which ran into `end`, and frees what it leaves behind.
    ///
    /// The [`AStar::hash_answer`] and any [`AStar::short_answers`], [`AStar::deep_answers`] or
    /// [`AStar::hex_answer`] are sent now, in this order, and the search ends with
    /// [`StepEnd::Found`]: the best one with the others as its alternatives, or in `top_results`
    /// mode each by itself, after the other results. Otherwise there are no other results, or the
    /// search would have ended with them.
    fn end(&mut self, mut end: StepEnd, send: Sender<'_>) -> StepEnd {
        let mut answers = Vec::from_iter(self.hash_answer.take());
        answers.append(&mut self.short_answers);
        // Once the user has agreed to one, the others aren't asked about
        answers.retain(|node| human_checker(&check_of(node)));
        let mut deep_answers = std::mem::take(&mut self.deep_answers);
        deep_answers.retain(|(_, node)| human_checker(&check_of(node)));
        answers.extend(deep_answers.into_iter().map(|(_, node)| node));
        let hex_answer = self.hex_answer.take();
        answers.extend(hex_answer.filter(|node| human_checker(&check_of(node))));
        if answers.is_empty() {
            if end == StepEnd::Exhausted {
                send(None, None);
            }
        } else if get_config().top_results {
            for node in answers {
                self.send_listed(node, send);
            }
            end = StepEnd::Found;
        } else {
            self.send_answer(answers, send);
            end = StepEnd::Found;
        }
        self.ended = Some(end);
        self.seen_before = self.seen();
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

/// Search for a decoder sequence that turns `input` into plaintext. Calls `send` with the
/// result and its alternatives (see [`Sender`]) on success, repeatedly in `top_results` mode,
/// or with `None` if the space is exhausted. Stops early, without calling `send(None)`, when
/// `stop` is set or `deadline` passes. Returns what it did if it found nothing.
pub fn astar(
    input: String,
    mut send: impl FnMut(Option<Found>),
    stop: Arc<AtomicBool>,
    deadline: Deadline,
) -> SearchReport {
    let started = Instant::now();
    let mut search = AStar::new(input, Sensitivity::Medium);
    let mut send = |found: Option<Found>, _: Option<u64>| send(found);
    while search.step(&stop, deadline, &mut send, None) == StepEnd::Running {}
    search.report(started.elapsed())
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
    fn a_stopped_search_answers_with_its_short_words() {
        let mut search = AStar::new("ZG9n".to_string(), Sensitivity::Medium);
        let stop = Arc::new(AtomicBool::new(false));
        let mut found = Vec::new();
        let mut send = |result: Option<Found>, parent: Option<u64>| found.push((result, parent));
        // The first step only keeps it: a better answer may follow
        let end = search.step(&stop, Deadline::NEVER, &mut send, None);
        assert_eq!(end, StepEnd::Running);
        stop.store(true, AtomicOrdering::Relaxed);
        for _ in 0..2 {
            let end = search.step(&stop, Deadline::NEVER, &mut send, None);
            assert_eq!(end, StepEnd::Found);
        }
        assert_eq!(found.len(), 1);
        let (result, parent) = found.remove(0);
        let (answer, _) = result.unwrap();
        assert_eq!(answer.text, ["dog"]);
        assert_eq!(answer.path.len(), 1);
        assert_eq!(answer.path[0].decoder, "Base64");
        assert!(answer.path[0].success);
        assert_eq!(parent, Some(0));
    }

    #[test]
    fn a_rejected_text_that_reads_backwards_is_a_near_miss() {
        // `whatarethenamesof...crawfish`, reversed and then encrypted with Affine. The Affine
        // decoder's checker doesn't take it backwards.
        let input = "zoybkgpeotgfyzeydtgtcewyzeomipywbsocugtczncpgngzk".to_string();
        let mut search = AStar::new(input, Sensitivity::Medium);
        let stop = Arc::new(AtomicBool::new(false));
        search.step(&stop, Deadline::NEVER, &mut |_, _| (), None);
        stop.store(true, AtomicOrdering::Relaxed);
        search.step(&stop, Deadline::NEVER, &mut |_, _| (), None);
        let near_misses = search.near_misses.best();
        let nearest = &near_misses[0];
        assert_eq!(
            nearest.text,
            "hsifwarcsnabihcidnaneckihcsuyrikfosemanehteratahw"
        );
        assert!(nearest.evidence.backwards);
        assert_eq!(nearest.path.len(), 1);
        assert_eq!(nearest.path[0].decoder, "Affine");
        assert_eq!(nearest.path[0].key.as_deref(), Some("a=25, b=6"));
    }

    #[test]
    fn every_child_knows_its_key() {
        let mut search = AStar::new("qzxjvkwpfmdhgtlbnrcysa".to_string(), Sensitivity::Medium);
        let stop = Arc::new(AtomicBool::new(false));
        search.step(&stop, Deadline::NEVER, &mut |_, _| (), None);
        let children = search.open_set.extract_batch(10_000);
        let keys: Vec<&str> = children
            .iter()
            .filter_map(|node| node.state.path.last())
            .filter(|step| step.decoder == "caesar")
            .filter_map(|step| step.key.as_deref())
            .collect();
        assert_eq!(keys.len(), 25, "{keys:?}");
        assert!(keys.contains(&"13") && !keys.iter().any(|key| key.contains(',')));
    }

    #[test]
    fn short_substitutions_are_for_the_deep_pass() {
        let input = "twthqfhrmqblwlhprntoyxpirmfrhqrfvlxnkprtqqlnylytny".to_string();
        let mut search = AStar::new(input, Sensitivity::Medium);
        let stop = Arc::new(AtomicBool::new(false));
        let mut answers = Vec::new();
        let mut send = |found: Option<Found>, _: Option<u64>| answers.push(found);
        while search.step(&stop, Deadline::NEVER, &mut send, None) == StepEnd::Running {}
        assert_eq!(search.ended, Some(StepEnd::Found));
        assert_ne!(search.pass, Pass::First);
        let [Some((answer, _))] = &answers[..] else {
            panic!("{answers:?}");
        };
        assert_eq!(answer.path[0].decoder, SUBSTITUTION);
        assert_eq!(
            answer.text,
            ["apartfromthepersonaldiscomfortofbeingsoattendedand"]
        );
    }

    #[test]
    fn long_texts_are_followed_behind_encodings() {
        let follows = |decoders: &[&str], length: usize| {
            is_worth_following(decoders, &"MzAg".repeat(length / 4), None)
        };
        for length in [800, 1_200, 3_776, 5_000, 6_000] {
            assert!(follows(&["Base64"], length), "{length}");
            assert!(
                follows(&["Reverse", "Base64", "Hexadecimal"], length),
                "{length}"
            );
        }
        assert!(follows(&["caesar"], 800) && !follows(&["caesar"], 1_200));
        assert!(!follows(&["Base64", "caesar", "Base64"], 1_200));
        assert!(!follows(&["Base64"], 0));

        // Lines, and letters of any script, but no garbage
        let lines = "MzAgMzEg\r\n".repeat(200);
        for text in [&lines, &"\u{1f602}\u{e9}".repeat(200)] {
            assert!(is_worth_following(&["Base91"], text, None));
        }
        for garbage in ["\u{fffd}", "\u{1}", "\0"] {
            assert!(!is_worth_following(
                &["Base91"],
                &format!("{lines}{garbage}"),
                None
            ));
            assert!(is_worth_following(
                &["Base91"],
                &format!("MzAg{garbage}"),
                None
            ));
        }
    }

    #[test]
    fn ciphers_of_a_long_text_come_after_its_encodings() {
        let cost = |path: &[&str], decoder: &str, length: usize| {
            detour_cost(path, decoder, &"MzAg".repeat(length / 4))
        };
        assert_eq!(cost(&[], "caesar", 5_036), LONG_DETOUR);
        assert_eq!(cost(&["Base64", "Reverse"], "rot47", 1_200), LONG_DETOUR);
        assert_eq!(cost(&[], "caesar", 820), 0.0);
        assert_eq!(cost(&[], "Base64", 5_036), 0.0);
        assert_eq!(cost(&["Base64"], "Reverse", 5_036), 0.0);
        // The first cipher has paid for the steps after it
        assert_eq!(cost(&["caesar"], "Base64", 5_036), 0.0);
        assert_eq!(cost(&["caesar"], "atbash", 5_036), 0.0);
    }

    #[test]
    fn a_hash_ends_the_other_paths() {
        // Base64 of a hash in Base32
        let hash = "9bc33b88eb5e31f11417ed34210798aa";
        let input = "SEZSR0dNWlRNSTREUVpMQ0dWU1RHTUxHR0VZVElNSlhNVlNER05CU0dFWURPT0pZTUZRUT09PT0=";
        let mut search = AStar::new(input.to_string(), Sensitivity::Medium);
        let stop = Arc::new(AtomicBool::new(false));
        let mut answers = Vec::new();
        let mut send = |found: Option<Found>, _: Option<u64>| answers.push(found);
        while search.hash_answer.is_none() {
            let end = search.step(&stop, Deadline::NEVER, &mut send, None);
            assert_eq!(end, StepEnd::Running);
        }
        let queued = search.open_set.extract_batch(10);
        let texts: Vec<&String> = queued.iter().flat_map(|node| &node.state.text).collect();
        assert_eq!(texts, [hash]);
        for node in queued {
            search.open_set.push(node);
        }
        while search.step(&stop, Deadline::NEVER, &mut send, None) == StepEnd::Running {}
        assert_eq!(
            (search.ended, search.pass),
            (Some(StepEnd::Found), Pass::First)
        );
        let [Some((answer, _))] = &answers[..] else {
            panic!("{answers:?}");
        };
        assert_eq!(answer.text, [hash]);
    }

    #[test]
    fn only_an_encoding_leads_to_a_hash() {
        let hash = "9bc33b88eb5e31f11417ed34210798aa".to_string();
        let candidates = ["junk".to_string(), hash.clone()];
        let found = |path: &[&str], decoder: &str| decoded_hash(path, decoder, "in", &candidates);
        assert_eq!(found(&[], "Base64"), Some(hash.clone()));
        assert_eq!(found(&["caesar"], "Base64"), Some(hash.clone()));
        assert_eq!(found(&["Base64"], "Reverse"), None);
        assert_eq!(found(&["Vigenere"], "Base64"), None);
        assert_eq!(found(&["rot47"], "Modhex"), None);
        assert_eq!(decoded_hash(&[], "URL", &hash, &candidates), None);
    }

    #[test]
    fn only_encodings_make_short_plaintexts() {
        let texts = |path: &[&str], decoder: &str, input: &str| {
            let candidates = ["dog", "xqz", "to"].map(String::from);
            short_plaintexts(path, decoder, input, &candidates)
        };
        assert_eq!(texts(&["Base32"], "Base64", "ZG9n"), ["dog", "to"]);
        assert!(texts(&[], "caesar", "grj").is_empty());
        assert!(texts(&["Reverse"], "Base64", "ZG9n").is_empty());
        // Not a decoding: the decoder left the text as it was
        assert_eq!(texts(&[], "URL", "Dog"), ["to"]);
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
            id: 0,
            parent: NO_PARENT,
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
            id: 0,
            parent: NO_PARENT,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let (decoders, unseen) = (rated_decoders(), HashSet::new());
        let watched = Watched::new(0.0);
        let expander = |deadline| Expander {
            decoders: &decoders,
            pass: Pass::First,
            seen_strings: &unseen,
            watched: &watched,
            stop: &stop,
            deadline,
            sensitivity: Sensitivity::Medium,
        };
        let expand = |deadline| expand_node(&node, &expander(deadline));
        assert!(expand(Deadline::NEVER).iter().any(|e| e.step.success));
        assert!(expand(Deadline::after(std::time::Duration::ZERO)).is_empty());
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
        assert!(!result_passes_sanity(&node, false, Pass::First));

        let node = chain(&[("Base64", 16)], "Hello World", "English Checker");
        assert!(result_passes_sanity(&node, false, Pass::First));
    }

    #[test]
    fn sanity_measures_each_step_of_stacked_encodings() {
        // corpus v1's chain4.05 from its URL encoding on: 2,136 characters to 58, but no
        // step shrinks its text to a twentieth
        let answer = "Your appointment with the dentist is on Thursday at three.";
        let stacked = [("URL", 2_136), ("Base58 Bitcoin", 712), ("Binary", 522)];
        assert!(result_passes_sanity(
            &chain(&stacked, answer, "English Checker"),
            false,
            Pass::First
        ));
        // So are stacked encodings with a free step last, which doesn't shrink text
        assert!(result_passes_sanity(
            &chain(
                &[("Decimal", 1_000), ("Hexadecimal", 250), ("Reverse", 58)],
                answer,
                "English Checker"
            ),
            false,
            Pass::First
        ));
        // One step that does is still rejected, wherever it is
        assert!(!result_passes_sanity(
            &chain(&[("Base64", 2_136)], answer, "English Checker"),
            false,
            Pass::First
        ));
        assert!(!result_passes_sanity(
            &chain(
                &[("Base64", 2_136), ("Base58 Bitcoin", 80)],
                answer,
                "English Checker"
            ),
            false,
            Pass::First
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
            let mut node = result_node(text, decoder, "English Checker", text.len());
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
            id: 0,
            parent: NO_PARENT,
        };
        // e.g. Reverse -> Atbash -> Reverse of FRXNV{l0h_s0haq_z3}
        assert!(!result_passes_sanity(
            &flag("UICME{o0s_h0szj_a3}"),
            true,
            Pass::First
        ));
        // From input that wasn't a flag (Base64, hex ...) it may be the answer
        assert!(result_passes_sanity(
            &flag("SEKAI{y0u_f0und_m3}"),
            false,
            Pass::First
        ));
        // A flag word in the prefix is always fine
        assert!(result_passes_sanity(
            &flag("flag{this_is_the_flag}"),
            true,
            Pass::First
        ));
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
            id: 0,
            parent: NO_PARENT,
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
            false,
            Pass::First
        ));
        // The same result from a decoder without the tag is still too short
        assert!(!result_passes_sanity(
            &result_node(flag, "Base64", "LemmeKnow Checker", 615),
            false,
            Pass::First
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
            false,
            Pass::First
        ));
        assert!(!result_passes_sanity(
            &result_node("hi", "Zero-width", "LemmeKnow Checker", 615),
            false,
            Pass::First
        ));
        assert!(!result_passes_sanity(
            &result_node(
                "-t{)-+&it|{})h\"#/,\")isoe'$h",
                "Zero-width",
                "English Checker",
                615
            ),
            false,
            Pass::First
        ));
    }

    #[test]
    fn sanity_lets_ook_print_much_less_than_its_program() {
        // 1,329 characters of Ook! print `hello world`, 11: under 5% of the input. Fine for
        // an interpreter (tag `program`), not for Base64.
        assert!(result_passes_sanity(
            &result_node("hello world", "Ook!", "English Checker", 1_329),
            false,
            Pass::First
        ));
        assert!(!result_passes_sanity(
            &result_node("hello world", "Base64", "English Checker", 1_329),
            false,
            Pass::First
        ));
        // Two characters are still too few
        assert!(!result_passes_sanity(
            &result_node("hi", "Ook!", "English Checker", 299),
            false,
            Pass::First
        ));
    }

    #[test]
    fn sanity_asks_for_evidence_after_free_steps() {
        let passes = |decoders: &[&'static str], text: &str, checker_name| {
            let steps: Vec<_> = decoders.iter().map(|&name| (name, 40)).collect();
            result_passes_sanity(&chain(&steps, text, checker_name), false, Pass::First)
        };
        let english = "English Checker";
        // Two transforms people stack: known words, or a flag with a flag word
        let stacked = ["caesar", "Base64", "Reverse"];
        assert!(passes(&stacked, "hello world", english));
        assert!(!passes(&stacked, "NNOONNOONNNOOONNOONONNOO", english));
        assert!(passes(&stacked, "flag{both_of_them}", "LemmeKnow Checker"));
        assert!(!passes(&stacked, "131.0.4.45", "LemmeKnow Checker"));
        // Unless the user said what the plaintext looks like
        assert!(passes(&stacked, "131.0.4.45", "Regex Checker"));
        // A reversal and a cracker, with evidence for its key or known words
        let sentence = "therewasanotherreasontooforheropposition";
        assert!(passes(&["Reverse", "Affine"], sentence, english));
        assert!(!passes(&["Reverse", "Affine"], "glad he dines", english));
        assert!(passes(&["Reverse", "Vigenere"], "hello world", english));
        assert!(!passes(
            &["Reverse", "Vigenere"],
            "NNOONNOONNNOOONNOONOONNOO",
            english
        ));
        // Any other two are too free, whatever they give
        assert!(!passes(&["Reverse", "Porta"], sentence, english));
        assert!(!passes(&["rot47", "Affine"], sentence, english));
        // One: the checker decides, but two letters and an accent are junk
        assert!(passes(&["rot47", "Base91"], "tend", english));
        assert!(!passes(&["rot47", "Base91"], "S\u{31e}O", english));
        // and a cracker with many keys needs more than the checker asks for
        assert!(passes(&["Hill"], "MEETMEATTHEOLDLIGHTHOUSE", english));
        assert!(!passes(&["Hill"], "WRONSOTOWEHAWGHETHEF", english));
        assert!(passes(&["Hill"], "WRONSOTOWEHAWGHETHEF", "Regex Checker"));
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
            false,
            Pass::First
        ));
        // The same steps without the free one are encodings of encodings
        let mut encodings = junk.to_vec();
        encodings.remove(1);
        assert!(result_passes_sanity(
            &chain(&encodings, "stet", "English Checker"),
            false,
            Pass::First
        ));
    }

    #[test]
    fn sanity_lets_steps_after_a_program_decoder_shrink_text() {
        // An 11-character answer from a 1,405-character AAEncode program: 11 * 20 < 1,405
        let path = |steps: &[(&'static str, usize)]| chain(steps, "hello world", "English Checker");
        assert!(result_passes_sanity(
            &path(&[("AAEncode", 1405)]),
            false,
            Pass::First
        ));
        assert!(!result_passes_sanity(
            &path(&[("Base64", 1405)]),
            false,
            Pass::First
        ));
        // The program printed Base64, which the next step decoded
        assert!(result_passes_sanity(
            &path(&[("AAEncode", 1405), ("Base64", 16)]),
            false,
            Pass::First
        ));
        // Base64 of the program
        assert!(result_passes_sanity(
            &path(&[("Base64", 1876), ("AAEncode", 1405)]),
            false,
            Pass::First
        ));
        assert!(!result_passes_sanity(
            &path(&[("Base64", 1405), ("Base64", 16)]),
            false,
            Pass::First
        ));
    }

    #[test]
    fn sanity_lets_chuck_norris_unary_shrink_text() {
        // `HELLO WORLD` is 223 zeros and spaces: 11 * 20 < 223
        for (decoder, passes) in [("Chuck Norris unary", true), ("Base64", false)] {
            let node = result_node("HELLO WORLD", decoder, "English Checker", 223);
            assert_eq!(result_passes_sanity(&node, false, Pass::First), passes);
        }
    }

    #[test]
    fn sanity_lets_jsfuck_shrink_text() {
        // jsfuck.js 0.4.0 writes `hello world` in 4,103 characters: 11 * 20 < 4,103
        assert!(result_passes_sanity(
            &result_node("hello world", "JSFuck", "English Checker", 4103),
            false,
            Pass::First
        ));
        assert!(!result_passes_sanity(
            &result_node("hello world", "Base64", "English Checker", 4103),
            false,
            Pass::First
        ));
    }
}
