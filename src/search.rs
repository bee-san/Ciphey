//! Ciphey's search, a step at a time.
//!
//! [`perform_cracking`](crate::perform_cracking) runs a whole search and returns when it
//! ends. A [`Search`] runs the same search in steps. [`Search::step`] works for about as
//! long as it is given, then reports what the search expanded and found meanwhile, so a
//! caller can show the search as it goes, or give up, between steps. A web page runs it
//! this way in a Web Worker (`docs/wasm.md`). Each search has its own [`SearchOptions`],
//! unlike `perform_cracking`, whose config is set once for the process.
//!
//! ```
//! use std::time::Duration;
//! use ciphey::search::{Search, SearchOptions, SearchState};
//!
//! let mut search = Search::new("aGVsbG8gdGhlcmUgZ2VuZXJhbA==", SearchOptions::default())?;
//! while search.state() == SearchState::Running {
//!     let progress = search.step(Duration::from_millis(50));
//!     for node in &progress.expanded {
//!         // node.parent is the node node.decoder turned into node.text
//!     }
//! }
//! let found = search.result().expect("the Base64 should be decoded");
//! assert_eq!(found.plaintext, "hello there general");
//! assert_eq!(found.path[0].decoder, "Base64");
//! # Ok::<(), ciphey::CipheyError>(())
//! ```
//!
//! A search never asks a human, uses no cache and prints nothing.
//!
//! # One config at a time
//!
//! The library's checkers read a config that the whole process shares. While a search runs,
//! it is a config made from the search's options. `Search::new` puts it in place and each
//! [`Search::step`] puts it back, and it stays after the search ends, until another search
//! does the same or [`perform_cracking`](crate::perform_cracking) goes back to the global
//! config. So, natively:
//!
//! - don't run [`perform_cracking`](crate::perform_cracking), [`Search::new`] or
//!   [`Search::step`] on one thread while a search with other options steps on another.
//!   The checks would read the wrong options, and the search would give wrong answers,
//!   such as a plaintext the other search's crib accepted;
//! - the single decoders ([`decoders`](crate::decoders)) and [`config::get_config`] see the
//!   last search's options too. [`detect_plaintext`](crate::detect_plaintext) only reads its
//!   own.
//!
//! Searches with the same options can run on several threads at once. On WebAssembly there
//! is one thread. Interleaving the steps of several searches on one thread is fine,
//! because each step puts its own options back in place, but the searches then share the
//! decoders' statistics, which the search's costs use, so their trees can differ from
//! those of searches run one after another. Their answers didn't, in Ciphey's tests.

use std::collections::HashSet;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::agent::{DecodeOutput, DecodeStatus};
use crate::clock::{Deadline, Instant};
use crate::config::{self, Config, SearchConfig};
use crate::detection::{self, CheckerKind, Detection, Sensitivity};
use crate::searchers::astar::{AStar, Expanded, StepEnd};
use crate::searchers::{deep_pass, Found, SearchReport};
use crate::{CipheyError, CrackResult, DecodeOptions, Decoded, DecoderResult};

/// Options for one [`Search`].
///
/// ```
/// use std::time::Duration;
/// use ciphey::detection::Sensitivity;
/// use ciphey::search::SearchOptions;
///
/// let options = SearchOptions::new()
///     .timeout(Duration::from_secs(10))
///     .regex(r"flag\{")?
///     .top_results(true)
///     .sensitivity(Sensitivity::Low);
/// # Ok::<(), ciphey::CipheyError>(())
/// ```
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct SearchOptions {
    /// How long the search may run, counted from [`Search::new`]. 5 seconds by default,
    /// like `ciphey`.
    pub timeout: Duration,
    /// A crib: only text this regular expression matches is plaintext, and the other
    /// checkers are off, like `ciphey --regex`. None by default.
    pub regex: Option<String>,
    /// Text that is exactly one of these entries is plaintext too, checked before the other
    /// checkers, like `ciphey --wordlist`. A crib turns it off. None by default.
    pub wordlist: Option<Arc<HashSet<String>>>,
    /// Keep searching after the first plaintext, until the timeout or until there is
    /// nothing left to search, and report every plaintext found, like
    /// `ciphey --top-results`. Off by default.
    pub top_results: bool,
    /// How strict the English checker is, for the decoders that don't choose for
    /// themselves (the ciphers do), and for the input itself. Medium by default.
    pub sensitivity: Sensitivity,
    /// How much of a node's text [`SearchNode::text`] keeps, in characters (`char`s).
    /// 120 by default.
    pub preview_chars: usize,
}

impl Default for SearchOptions {
    fn default() -> Self {
        SearchOptions {
            timeout: Duration::from_secs(5),
            regex: None,
            wordlist: None,
            top_results: false,
            sensitivity: Sensitivity::Medium,
            preview_chars: 120,
        }
    }
}

impl SearchOptions {
    /// The default options.
    pub fn new() -> Self {
        SearchOptions::default()
    }

    /// Sets [`SearchOptions::timeout`].
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets [`SearchOptions::regex`].
    ///
    /// # Errors
    ///
    /// [`CipheyError::InvalidRegex`] if `pattern` doesn't compile.
    pub fn regex(mut self, pattern: &str) -> Result<Self, CipheyError> {
        regex::Regex::new(pattern).map_err(CipheyError::InvalidRegex)?;
        self.regex = Some(pattern.to_string());
        Ok(self)
    }

    /// Sets [`SearchOptions::wordlist`].
    pub fn wordlist(mut self, words: HashSet<String>) -> Self {
        self.wordlist = Some(Arc::new(words));
        self
    }

    /// Sets [`SearchOptions::top_results`].
    pub fn top_results(mut self, top_results: bool) -> Self {
        self.top_results = top_results;
        self
    }

    /// Sets [`SearchOptions::sensitivity`].
    pub fn sensitivity(mut self, sensitivity: Sensitivity) -> Self {
        self.sensitivity = sensitivity;
        self
    }

    /// Sets [`SearchOptions::preview_chars`].
    pub fn preview_chars(mut self, chars: usize) -> Self {
        self.preview_chars = chars;
        self
    }
}

/// Where a [`Search`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SearchState {
    /// There is more to search: call [`Search::step`].
    Running,
    /// The search is over and found plaintext: [`Search::results`]. Without `top_results`
    /// it ends at the first plaintext.
    Found,
    /// The search is over: there was nothing left to try, and nothing was plaintext.
    Exhausted,
    /// The search is over: the timeout passed before any plaintext was found.
    TimedOut,
}

/// One decoder in the path from the input to a text.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct PathStep {
    /// The decoder's name, as in [`DecoderInfo::name`](crate::DecoderInfo::name), such
    /// as `Base64` or `caesar`.
    pub decoder: &'static str,
    /// The key it decoded with, such as `13` for a Caesar shift, if it takes one.
    pub key: Option<String>,
    /// The checker that accepted the decoder's output as plaintext, if one did. Only the
    /// last step of a result has one.
    pub checker: Option<CheckerKind>,
}

impl PathStep {
    /// The step that `result` describes.
    fn new(result: &CrackResult) -> Self {
        PathStep {
            decoder: result.decoder,
            key: result.key.clone(),
            checker: if result.success {
                CheckerKind::from_name(result.checker_name)
            } else {
                None
            },
        }
    }
}

/// A node of the search tree that [`Search::step`] expanded: a text the decoders made from
/// the input, which every decoder then ran on.
///
/// The nodes form a tree by their ids: the input is node 0, and every other node has the
/// id of the node it was decoded from as its parent. A node's parent is always expanded,
/// and reported, before the node.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct SearchNode {
    /// Unique within the search. The input is 0.
    pub id: u64,
    /// The id of the node this one was decoded from, `None` for the input.
    pub parent: Option<u64>,
    /// How many decoders turned the input into this text.
    pub depth: u32,
    /// The decoder that made this text from its parent's, `None` for the input.
    pub decoder: Option<&'static str>,
    /// The key it decoded with, such as `13` for a Caesar shift, if it takes one.
    pub key: Option<String>,
    /// The text, cut to its first [`SearchOptions::preview_chars`] characters (`char`s:
    /// Unicode scalar values).
    pub text: String,
    /// How many characters (`char`s) the whole text has.
    pub text_chars: usize,
    /// The A* search's priority for the node, f = g + h: the path's cost so far plus an
    /// estimate of what is left. The search expands the lowest first.
    pub cost: f32,
    /// How many children expanding it queued. Results aren't counted, even one the search
    /// rejected and queued as an ordinary node, and neither are texts it had already seen.
    pub children: usize,
}

impl SearchNode {
    /// The node `expanded`, with its text cut to `preview_chars` characters.
    fn new(expanded: &Expanded<'_>, preview_chars: usize) -> Self {
        let text = expanded
            .state
            .text
            .first()
            .map(String::as_str)
            .unwrap_or_default();
        let last = expanded.state.path.last();
        SearchNode {
            id: expanded.id,
            parent: expanded.parent,
            depth: expanded.depth,
            decoder: last.map(|step| step.decoder),
            key: last.and_then(|step| step.key.clone()),
            text: text.chars().take(preview_chars).collect(),
            text_chars: text.chars().count(),
            cost: expanded.total_cost,
            children: expanded.children,
        }
    }
}

/// Plaintext that a [`Search`] found.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct SearchResult {
    /// The plaintext.
    pub plaintext: String,
    /// The decoders that turned the input into the plaintext, in order. Empty if the input
    /// was already plaintext.
    pub path: Vec<PathStep>,
    /// What the checker that accepted the plaintext took it for, and for pyWhat's formats,
    /// how sure it is (`confidence`).
    pub detection: Option<Detection>,
    /// Whether only the deep pass found it, which goes through pairs of ciphers when there is
    /// nothing else left to try. It is a little less certain than other answers.
    pub deep_pass: bool,
    /// How long after [`Search::new`] it was found.
    pub elapsed: Duration,
    /// How many nodes the search had expanded by then.
    pub nodes_expanded: usize,
    /// The id of the node it was decoded from (see [`SearchNode::id`]): the end of the
    /// winning branch. `None` if the input was already plaintext.
    pub node_id: Option<u64>,
}

/// What one [`Search::step`] did.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Progress {
    /// Where the search is now.
    pub state: SearchState,
    /// The nodes this step expanded, in order.
    pub expanded: Vec<SearchNode>,
    /// The plaintexts this step found, in order. More than one only with `top_results`.
    pub found: Vec<SearchResult>,
    /// How many nodes the search has expanded so far.
    pub nodes_expanded: usize,
    /// How many nodes are waiting to be expanded.
    pub nodes_queued: usize,
    /// How many texts the search has seen: it doesn't queue a text twice.
    pub nodes_seen: usize,
    /// The depth of the deepest node expanded so far: the number of decoders in its path.
    pub depth: u32,
    /// How long the search has run, counted from [`Search::new`].
    pub elapsed: Duration,
}

/// Where a [`Search`] is in its work.
enum Phase {
    /// The input hasn't been checked yet.
    Start,
    /// The A* search is running.
    Searching(Box<AStar>),
    /// The search is over.
    Done,
}

/// Ciphey's search for the plaintext of one input, run a step at a time. See the
/// [module documentation](self).
pub struct Search {
    /// The text it searches
    input: String,
    /// The config the checkers read while this search runs
    config: &'static SearchConfig,
    /// What it is doing
    phase: Phase,
    /// The English checker's sensitivity
    sensitivity: gibberish_or_not::Sensitivity,
    /// How many characters of each node's text to report
    preview_chars: usize,
    /// When it started
    started: Instant,
    /// When it times out
    deadline: Deadline,
    /// Where it is
    state: SearchState,
    /// What it found
    results: Vec<SearchResult>,
    /// The first result as the search gave it, with its alternatives, for
    /// [`Search::into_answer`]
    first: Option<Found>,
    /// What it did, if it found nothing, for the same
    report: SearchReport,
    /// How many nodes it expanded, queued and saw, and the deepest node's depth
    counts: (usize, usize, usize, u32),
    /// Set by the A* search once it found its result
    stop: Arc<AtomicBool>,
}

impl Search {
    /// A search for the plaintext of `input`. Nothing is searched until
    /// [`Search::step`]. The timeout counts from here.
    ///
    /// # Errors
    ///
    /// [`CipheyError::InvalidRegex`] if `options.regex` doesn't compile.
    pub fn new(input: &str, options: SearchOptions) -> Result<Search, CipheyError> {
        let config = search_config(&options)?;
        config::use_search_config(config);
        // What earlier searches worked out (rejected texts, the substitution cracker's
        // results) is forgotten, and the decoders' statistics, which the search's edge
        // costs use, start empty: the search explores like a new `ciphey` process
        config::forget_config_dependent_state();
        crate::reset_decoder_stats();
        if options.top_results {
            crate::storage::wait_athena_storage::clear_plaintext_results();
        }
        Ok(Search {
            config,
            input: input.to_string(),
            phase: Phase::Start,
            sensitivity: options.sensitivity.into(),
            preview_chars: options.preview_chars,
            started: Instant::now(),
            deadline: Deadline::after(options.timeout),
            state: SearchState::Running,
            results: Vec::new(),
            first: None,
            report: SearchReport::default(),
            counts: (0, 0, 0, 0),
            stop: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Searches for about `budget`, then reports what it did.
    ///
    /// The search expands its tree up to ten nodes at a time, and this returns once
    /// `budget` has passed after one of those batches, so a step can run longer than
    /// `budget`: as long as the slowest batch (Playfair's cracker allows itself 1.5 s), or
    /// until the timeout, which the search checks before every decoder. The first step
    /// also checks whether the input is already plaintext. Once the search is over, this
    /// returns at once.
    pub fn step(&mut self, budget: Duration) -> Progress {
        let mut expanded = Vec::new();
        let first_new_result = self.results.len();
        if self.state == SearchState::Running {
            config::use_search_config(self.config);
            let step_ends = Deadline::after(budget);
            self.search_until(step_ends, &mut expanded);
        }
        self.progress(expanded, first_new_result)
    }

    /// Steps until the search is over, and returns its first result.
    ///
    /// # Errors
    ///
    /// [`CipheyError::Timeout`] if the timeout passes before any plaintext is found.
    pub fn run(mut self) -> Result<Option<SearchResult>, CipheyError> {
        while self.state == SearchState::Running {
            self.step(Duration::MAX);
        }
        match self.state {
            SearchState::TimedOut => Err(CipheyError::Timeout {
                secs: self.config.config.timeout,
            }),
            _ => Ok(self.results.into_iter().next()),
        }
    }

    /// Steps until the search is over, and returns its answer: what `ciphey --json` prints and
    /// the `decode` tool of `ciphey-mcp` returns for the same input, timeout and crib, with
    /// every step's output, a confidence and the other plaintexts it found.
    ///
    /// ```
    /// use ciphey::agent::DecodeStatus;
    /// use ciphey::search::{Search, SearchOptions};
    ///
    /// let search = Search::new("aGVsbG8gdGhlcmUgZ2VuZXJhbA==", SearchOptions::default())?;
    /// let answer = search.into_answer();
    /// assert_eq!(answer.status, DecodeStatus::Decoded);
    /// assert_eq!(answer.plaintext.as_deref(), Some("hello there general"));
    /// assert_eq!(answer.path[0].decoder, "Base64");
    /// # Ok::<(), ciphey::CipheyError>(())
    /// ```
    pub fn into_answer(mut self) -> DecodeOutput {
        while self.state == SearchState::Running {
            self.step(Duration::MAX);
        }
        // The answer runs the checker that accepted the plaintext once more
        config::use_search_config(self.config);
        let timeout_secs = self.config.config.timeout;
        let answer = match (&self.first, self.state) {
            (Some((result, others)), _) => DecodeOutput::found(result, others, timeout_secs),
            (None, SearchState::TimedOut) => {
                DecodeOutput::without_plaintext(DecodeStatus::TimedOut, timeout_secs)
            }
            (None, _) => DecodeOutput::without_plaintext(DecodeStatus::NotFound, timeout_secs),
        };
        answer
            .or_hash_types(&self.input)
            .or_report(&self.report, &self.input)
    }

    /// Runs one decoder on `text`, as [`decode_with`](crate::decode_with) without a key
    /// does, checking what it makes of it with this search's crib and wordlist. The search
    /// itself doesn't change, so it can be running or over.
    ///
    /// # Errors
    ///
    /// [`CipheyError::UnknownDecoder`] if no decoder has the name `decoder`.
    pub fn run_decoder(&self, decoder: &str, text: &str) -> Result<Decoded, CipheyError> {
        self.run_decoder_with(decoder, text, &DecodeOptions::default())
    }

    /// [`run_decoder`](Search::run_decoder) with options: a key to decrypt with instead of
    /// cracking.
    ///
    /// # Errors
    ///
    /// * [`CipheyError::UnknownDecoder`] if no decoder has the name `decoder`.
    /// * [`CipheyError::KeyNotSupported`] if there is a key and the decoder takes none.
    /// * [`CipheyError::InvalidKey`] if the decoder can't use the key.
    pub fn run_decoder_with(
        &self,
        decoder: &str,
        text: &str,
        options: &DecodeOptions,
    ) -> Result<Decoded, CipheyError> {
        config::use_search_config(self.config);
        crate::decode_with(decoder, text, options)
    }

    /// Where the search is.
    pub fn state(&self) -> SearchState {
        self.state
    }

    /// The plaintexts found so far, in the order they were found.
    pub fn results(&self) -> &[SearchResult] {
        &self.results
    }

    /// The first plaintext found, if any.
    pub fn result(&self) -> Option<&SearchResult> {
        self.results.first()
    }

    /// How long the search has run, counted from [`Search::new`].
    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    /// Searches until `step_ends`, the search's own deadline or its end, recording the
    /// nodes it expands in `expanded`.
    fn search_until(&mut self, step_ends: Deadline, expanded: &mut Vec<SearchNode>) {
        if let Phase::Start = self.phase {
            let input = self.input.clone();
            if self.check_input(&input) {
                return;
            }
            self.phase = Phase::Searching(Box::new(AStar::new(input, self.sensitivity)));
        }
        let Phase::Searching(astar) = &mut self.phase else {
            return;
        };
        let preview_chars = self.preview_chars;
        loop {
            let mut found = Vec::new();
            let mut send = |result: Option<Found>, parent: Option<u64>| {
                found.extend(result.map(|result| (result, parent)));
            };
            let mut watch = |node: &Expanded<'_>| {
                expanded.push(SearchNode::new(node, preview_chars));
            };
            let end = astar.step(&self.stop, self.deadline, &mut send, Some(&mut watch));
            let nodes_expanded = astar.expanded_nodes();
            self.counts = (
                nodes_expanded,
                astar.queued_nodes(),
                astar.seen(),
                astar.depth(),
            );
            for (result, parent) in found {
                let elapsed = self.started.elapsed();
                self.results
                    .push(search_result(&result.0, parent, elapsed, nodes_expanded));
                self.first.get_or_insert(result);
            }
            let over = match end {
                // The deadline may have passed during the batch: the next step says so
                StepEnd::Running if self.deadline.has_passed() => continue,
                StepEnd::Running if step_ends.has_passed() => return,
                StepEnd::Running => continue,
                StepEnd::Found => SearchState::Found,
                StepEnd::Exhausted => SearchState::Exhausted,
                StepEnd::Stopped => SearchState::TimedOut,
            };
            self.finish(over);
            return;
        }
    }

    /// Checks the input itself, as `perform_cracking` does, and ends the search if it is
    /// already plaintext. Returns whether it was.
    fn check_input(&mut self, input: &str) -> bool {
        let check = crate::check_input(input, self.sensitivity);
        if !check.is_identified {
            return false;
        }
        self.first = Some((crate::plaintext_input(input, &check), Vec::new()));
        let detection = detection::from_check_result(check, input);
        self.results.push(SearchResult {
            plaintext: input.to_string(),
            path: Vec::new(),
            detection,
            deep_pass: false,
            elapsed: self.started.elapsed(),
            nodes_expanded: 0,
            node_id: None,
        });
        self.finish(SearchState::Found);
        true
    }

    /// Ends the search. A search that found plaintext is [`SearchState::Found`], whatever
    /// ended it (in `top_results` mode the timeout or running out of nodes does).
    fn finish(&mut self, state: SearchState) {
        self.state = if self.results.is_empty() {
            state
        } else {
            SearchState::Found
        };
        if let Phase::Searching(astar) = std::mem::replace(&mut self.phase, Phase::Done) {
            self.report = astar.report(self.started.elapsed());
        }
        // Nothing is queued any more
        self.counts.1 = 0;
    }

    /// The [`Progress`] after a step that expanded `expanded` and found the results from
    /// `first_new_result` on.
    fn progress(&self, expanded: Vec<SearchNode>, first_new_result: usize) -> Progress {
        let (nodes_expanded, nodes_queued, nodes_seen, depth) = self.counts;
        Progress {
            state: self.state,
            expanded,
            found: self.results[first_new_result..].to_vec(),
            nodes_expanded,
            nodes_queued,
            nodes_seen,
            depth,
            elapsed: self.started.elapsed(),
        }
    }
}

/// The [`SearchResult`] for `result`, decoded from node `parent`, found after `elapsed`, with
/// `nodes_expanded` nodes expanded.
fn search_result(
    result: &DecoderResult,
    parent: Option<u64>,
    elapsed: Duration,
    nodes_expanded: usize,
) -> SearchResult {
    let plaintext = result.text.first().cloned().unwrap_or_default();
    let detection = result.path.last().and_then(|last| {
        detection::for_accepted_decoding(last.checker_name, last.checker_description, &plaintext)
    });
    SearchResult {
        path: result.path.iter().map(PathStep::new).collect(),
        deep_pass: deep_pass::found(&result.path, &plaintext),
        plaintext,
        detection,
        elapsed,
        nodes_expanded,
        node_id: parent,
    }
}

/// How many configs [`search_config`] keeps for reuse.
const KEPT_CONFIGS: usize = 16;

/// The config for a search with `options`. A config lives as long as the process (about
/// 1 KB, plus the crib's text and the wordlist), so the last [`KEPT_CONFIGS`] are kept and used again for
/// options seen before. The crib's compiled regex isn't part of it: the regex checker
/// compiles it, and each thread keeps only the last one.
fn search_config(options: &SearchOptions) -> Result<&'static SearchConfig, CipheyError> {
    /// The configs made, newest last, with the options they were made for
    static MADE: Mutex<Vec<(SearchOptions, &'static SearchConfig)>> = Mutex::new(Vec::new());

    if let Some(pattern) = options.regex.as_deref() {
        regex::Regex::new(pattern).map_err(CipheyError::InvalidRegex)?;
    }
    // Neither is part of the config
    let key = SearchOptions {
        sensitivity: Sensitivity::Medium,
        preview_chars: 0,
        ..options.clone()
    };
    let mut made = MADE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(i) = made.iter().position(|(options, _)| *options == key) {
        let entry = made.remove(i);
        let config = entry.1;
        made.push(entry);
        return Ok(config);
    }
    let config = Config {
        timeout: whole_seconds(options.timeout),
        regex: options.regex.clone(),
        wordlist: options.wordlist.as_deref().cloned(),
        top_results: options.top_results,
        human_checker_on: false,
        api_mode: true,
        ..Config::default()
    };
    let config: &'static SearchConfig = Box::leak(Box::new(SearchConfig { config }));
    if made.len() == KEPT_CONFIGS {
        made.remove(0);
    }
    made.push((key, config));
    Ok(config)
}

/// `duration` in whole seconds, rounded up, as `Config::timeout` and
/// [`CipheyError::Timeout`] count it.
fn whole_seconds(duration: Duration) -> u32 {
    let secs = duration
        .as_secs()
        .saturating_add(u64::from(duration.subsec_nanos() > 0));
    u32::try_from(secs).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The searches themselves are tested in tests/search.rs: a search sets the config the
    // whole process reads, which would disturb the other unit tests running beside it.

    #[test]
    fn configs_are_reused_when_the_options_match() {
        let a = search_config(&SearchOptions::default()).unwrap();
        let b = search_config(&SearchOptions::default().sensitivity(Sensitivity::Low)).unwrap();
        assert!(std::ptr::eq(a, b));
        let c = search_config(&SearchOptions::default().top_results(true)).unwrap();
        assert!(!std::ptr::eq(a, c));
        assert!(c.config.top_results && !c.config.human_checker_on && c.config.api_mode);
        // Alternating between two option sets makes no new configs
        assert!(std::ptr::eq(
            a,
            search_config(&SearchOptions::default()).unwrap()
        ));
        assert!(std::ptr::eq(
            c,
            search_config(&SearchOptions::default().top_results(true)).unwrap()
        ));
    }

    #[test]
    fn timeouts_round_up_to_whole_seconds() {
        assert_eq!(whole_seconds(Duration::from_millis(400)), 1);
        assert_eq!(whole_seconds(Duration::from_secs(5)), 5);
        assert_eq!(whole_seconds(Duration::from_millis(5001)), 6);
        assert_eq!(whole_seconds(Duration::ZERO), 0);
        assert_eq!(whole_seconds(Duration::MAX), u32::MAX);
    }
}
