//! Ciphey in the browser: the JavaScript API of the ciphey library, for WebAssembly.
//!
//! Build it with wasm-bindgen into a JavaScript package. `docs/wasm.md` has the commands,
//! the API and an example for a Web Worker:
//!
//! - `new Search(input, options)` and `search.step(budgetMs)` run the search a step at a
//!   time and report the search tree as it grows, so a page can show it live;
//! - `search.report()` says what a search that is over has to say besides its results: whether only
//!   the crib speaks for the answer, and without one, what came near and which layers are certain;
//! - `search.runDecoder(name, text, key)` runs one decoder with the search's options, and
//!   with a key if there is one;
//! - `decode(input, options)` runs a whole search and returns its answer;
//! - `listDecoders()` lists the decoders;
//! - `detectPlaintext(text, options)` says whether a text is plaintext, and what it is;
//! - `addLanguagePacks(packs)` adds the languages that a module built without them lacks;
//! - `renderGraphSvg(graph, options)` draws how a text was decoded, as an SVG picture;
//! - `cipheyVersion()` is the library's version.
//!
//! The JavaScript names don't collide with those of pyWhat's and gibberish-or-not's
//! WebAssembly bindings (`identify`, `tags`, `version`, `detect`, `score`, ...), so one
//! module can link all three.
//!
//! Every function here works on plain Rust values ([`JsSearchOptions`] in,
//! [`JsSearchProgress`] and the like out), and only the `#[wasm_bindgen]` wrappers convert
//! them to and from JavaScript, so the conversions are tested natively too.

use std::time::Duration;

use ciphey::agent::{NearMiss, NearMissStep, OuterLayers};
use ciphey::detection::{add_language_packs, CheckerKind, DetectOptions, Detection, Sensitivity};
use ciphey::graph_svg::{render_svg, DecodeGraph, SvgOptions};
use ciphey::search::{
    PathStep, Progress, Search, SearchNode, SearchOptions, SearchResult, SearchState,
};
use ciphey::{detect_plaintext, list_decoders as decoders, Candidate, DecodeOptions, DecoderInfo};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

#[wasm_bindgen(typescript_custom_section)]
const TYPES: &'static str = r#"
/** Where a search is. */
export type SearchStatus = "running" | "decoded" | "not_found" | "timed_out";

/** How readily the English checker takes text for English: "low" is the strictest. */
export type EnglishSensitivity = "low" | "medium" | "high";

/** A plaintext checker, by id. */
export type CheckerId = "regex" | "wordlist" | "lemmeknow" | "json" | "password" | "english" | "code" | "jwt_structure" | "hash_match" | "hex_digits" | "hash_shape";

/** Options for `new Search` and `decode`. Every field is optional. */
export interface SearchOptions {
  /** How long the search may run, in seconds, counted from `new Search`. Default 5. */
  timeout?: number;
  /** The same in milliseconds. Give one of `timeout` and `timeoutMs`. */
  timeoutMs?: number;
  /** A crib: only text this regular expression (Rust syntax) matches is plaintext, and the other checkers are off. */
  regex?: string;
  /** Text that is exactly one of these is plaintext too, checked before the other checkers. A crib turns it off. */
  wordlist?: string[];
  /** Keep searching after the first plaintext, until the timeout or the end, and report every one. Default false. */
  topResults?: boolean;
  /** The English checker's sensitivity, for the input and the decoders that don't choose (the ciphers do). Default "medium". */
  sensitivity?: EnglishSensitivity;
  /** How many characters (code points) of each node's text `SearchNode.text` keeps. Default 120. */
  previewChars?: number;
}

/** One decoder in the path from the input to a result. */
export interface PathStep {
  /** The decoder's name, as in `listDecoders()`, such as "Base64" or "caesar". */
  decoder: string;
  /** The key it decoded with, such as "13" for a Caesar shift, or null. */
  key: string | null;
  /** The checker that accepted the decoder's output as plaintext. Only the last step has one. */
  checker: CheckerId | null;
  /** That checker's name, such as "English Checker". */
  checkerName: string | null;
  /** What it took the output for, such as "Words". */
  description: string | null;
  /** For pyWhat's formats, how sure it is, from 0 to 1. */
  confidence: number | null;
}

/** Plaintext a search found. */
export interface SearchResult {
  plaintext: string;
  /** The decoders that turned the input into the plaintext, in order. Empty if the input was already plaintext. */
  path: PathStep[];
  /** The checker that accepted the plaintext. */
  checker: CheckerId | null;
  /** Its name, such as "English Checker", "LemmeKnow Checker" or "Regex Checker". */
  checkerName: string | null;
  /** What it took the plaintext for, such as "Words" or "Internet Protocol (IP) Address Version 4". */
  description: string | null;
  /** For pyWhat's formats, how sure the checker is, from 0 to 1, else null. */
  confidence: number | null;
  /** Whether only the deep pass found it, which goes through pairs of ciphers when there is nothing else left to try. */
  deepPass: boolean;
  /** When it was found, in milliseconds since `new Search`. */
  elapsedMs: number;
  /** The id of the node it was decoded from, the end of the winning branch. null if the input was plaintext. */
  nodeId: number | null;
}

/**
 * A node of the search tree that the search expanded: a text the decoders made from the
 * input. The input is node 0; every other node's `parent` is the node it was decoded
 * from, which was expanded, and reported, before it.
 */
export interface SearchNode {
  id: number;
  parent: number | null;
  /** How many decoders turned the input into this text. */
  depth: number;
  /** The decoder that made this text from its parent's, null for the input. */
  decoder: string | null;
  key: string | null;
  /** The start of the text, at most `previewChars` characters (code points: an emoji is one, though its JavaScript `length` is 2). */
  text: string;
  /** How many characters (code points) the whole text has. */
  length: number;
  /** The search's priority for the node (f = g + h): it expands the lowest first. */
  cost: number;
  /** How many children expanding it queued. */
  children: number;
}

/** What one `search.step()` did. */
export interface SearchProgress {
  status: SearchStatus;
  /** Milliseconds since `new Search`. */
  elapsedMs: number;
  /** Nodes expanded so far. */
  expanded: number;
  /** Nodes waiting to be expanded. */
  queued: number;
  /** Texts the search has seen: it doesn't queue a text twice. */
  seen: number;
  /** The number of decoders in the deepest node expanded so far. */
  depth: number;
  /** The nodes this step expanded, in order. */
  nodes: SearchNode[];
  /** The plaintexts this step found: more than one only with `topResults`. */
  results: SearchResult[];
  /** The search's first plaintext, from this step or an earlier one, or null. */
  result: SearchResult | null;
}

/** A decoder on the way to a `NearMiss` or through `OuterLayers`, and its key if it has one. */
export interface ReportStep {
  decoder: string;
  key: string | null;
}

/** A text that a search rejected: a clue, not an answer. */
export interface NearMiss {
  /** Cut to 120 characters. The first one that the crib matches has up to 1,000. */
  text: string;
  /** Whether the crib matches it. Nothing else speaks for it, and a crib this short or common is found in random text as well. */
  matchesCrib: boolean;
  /** Whether the letters make more sense from right to left. `reversed` is the text turned round then. */
  readsBackwards: boolean;
  reversed: string | null;
  path: ReportStep[];
  /** How English the letters are for the number of keys tried, from 0 (chance) to 1 (like a sentence). */
  score: number;
  rejectedBecause: string;
}

/** Layers that are certainly right, though what is inside couldn't be read, or a token without the crib in its contents. */
export interface OuterLayers {
  path: ReportStep[];
  /** What is left, cut to 4,096 characters. */
  text: string;
  truncated: boolean;
  explanation: string;
}

/** What a search that is over says besides its results. */
export interface SearchReport {
  /** Whether the crib is all that speaks for the first result, and could be in it by chance: check that it makes sense. */
  onlyCrib: boolean;
  /** Only without a result: the texts that the crib matches first, then the most English ones. */
  nearMisses: NearMiss[];
  /** Only without a result. */
  outerLayers: OuterLayers | null;
}

/** A decoder, as `listDecoders()` lists it. */
export interface DecoderInfo {
  name: string;
  /** Its name in the Rust library, such as "base64". */
  id: string;
  aliases: string[];
  tags: string[];
  description: string;
  link: string;
  /** The key it can decrypt with and how to write it, or null if it takes none. */
  keyFormat: string | null;
}

/** One decoding of a text, from `search.runDecoder`. */
export interface Decoding {
  text: string;
  /** The key that gave this text, such as "13" for a Caesar shift, if the decoder reports one. */
  key: string | null;
  /** The id of the checker that accepted it as plaintext, if one did. */
  checker: CheckerId | null;
  checkerName: string | null;
  /** What that checker took it for, such as "Words". */
  description: string | null;
  confidence: number | null;
}

/** Options for `detectPlaintext`. Every field is optional. */
export interface DetectOptions {
  /** The checkers to run, in Ciphey's order. Default: lemmeknow, json, password, english, code. */
  checkers?: CheckerId[];
  /** The English checker's sensitivity. Default "medium". */
  sensitivity?: EnglishSensitivity;
  /** A crib: only text this regular expression matches is plaintext, and the other checkers are off. */
  regex?: string;
}

/** What a checker took a text for. */
export interface PlaintextDetection {
  checker: CheckerId;
  checkerName: string;
  description: string;
  /** For pyWhat's formats, how sure the checker is, from 0 to 1, else null. */
  confidence: number | null;
}

/** A text in a `DecodeGraph`. */
export interface GraphNode {
  /** Unique in the graph. */
  id: number;
  /** The id of the text it was decoded from, null for the input. */
  parent?: number | null;
  /** The decoder that made it, null for the input. */
  decoder?: string | null;
  key?: string | null;
  /** The text, or the start of it. */
  text: string;
  /** How many characters (code points) the whole text has, if `text` is only the start of it. */
  length?: number | null;
  /** Whether it is on the path to highlight. The texts it was decoded from are then on it too. */
  onPath?: boolean;
  /** The checker that accepted it as plaintext, such as "English Checker". Marks it as the answer. */
  checker?: string | null;
}

/** What `renderGraphSvg` draws. */
export interface DecodeGraph {
  /** The input first, and every other text after the one it was decoded from. */
  nodes: GraphNode[];
}

/** Options for `renderGraphSvg`. Every field is optional. */
export interface SvgOptions {
  /** The most boxes to draw, from 3 to 1,000. Default 60. */
  maxBoxes?: number;
  /** How many characters of its text a box's tooltip has. Default 1,000. */
  textChars?: number;
}
"#;

/// Logs a panic's message to the console before the module aborts. Without it a panic
/// only shows as "RuntimeError: unreachable". Every entry point installs it, rather than a
/// `#[wasm_bindgen(start)]` function, so this module can share a bundle with other
/// bindings that have their own.
fn install_panic_hook() {
    #[cfg(target_family = "wasm")]
    {
        static INSTALLED: std::sync::Once = std::sync::Once::new();
        INSTALLED.call_once(|| {
            std::panic::set_hook(Box::new(|info| console_error(&format!("ciphey: {info}"))));
        });
    }
}

#[cfg(target_family = "wasm")]
#[wasm_bindgen]
extern "C" {
    /// `console.error`
    #[wasm_bindgen(js_namespace = console, js_name = error)]
    fn console_error(message: &str);
}

#[wasm_bindgen]
extern "C" {
    /// The options of `new Search` and `decode`, as JavaScript passes them
    #[wasm_bindgen(typescript_type = "SearchOptions")]
    pub type SearchOptionsArg;

    /// The options of `detectPlaintext`, as JavaScript passes them
    #[wasm_bindgen(typescript_type = "DetectOptions")]
    pub type DetectOptionsArg;

    /// The graph of `renderGraphSvg`, as JavaScript passes it
    #[wasm_bindgen(typescript_type = "DecodeGraph")]
    pub type DecodeGraphArg;

    /// The options of `renderGraphSvg`, as JavaScript passes them
    #[wasm_bindgen(typescript_type = "SvgOptions")]
    pub type SvgOptionsArg;
}

/// The version of the ciphey library in this module, such as "0.12.1".
#[wasm_bindgen(js_name = cipheyVersion)]
pub fn ciphey_version() -> String {
    ciphey::VERSION.to_string()
}

/// Searches for the plaintext of `input` to the end and returns the first plaintext it
/// found, or null if it found none (nothing left to try, or the timeout). It blocks until
/// then, up to the timeout, so call it in a Web Worker, or use `Search`.
///
/// # Errors
///
/// Throws if the options aren't valid: an unknown field, a negative timeout, a regex that
/// doesn't compile.
#[wasm_bindgen(unchecked_return_type = "SearchResult | null")]
pub fn decode(input: &str, options: Option<SearchOptionsArg>) -> Result<JsValue, JsError> {
    install_panic_hook();
    to_js(&decode_with_options(
        input,
        from_js(options.map(JsValue::from))?,
    )?)
}

/// A search for the plaintext of one input, run a step at a time.
#[wasm_bindgen(js_name = Search)]
pub struct JsSearch {
    /// The search
    search: Search,
}

#[wasm_bindgen(js_class = Search)]
impl JsSearch {
    /// A search for the plaintext of `input`. Nothing is searched until `step`; the
    /// timeout counts from here.
    ///
    /// # Errors
    ///
    /// Throws if the options aren't valid.
    #[wasm_bindgen(constructor)]
    pub fn new(input: &str, options: Option<SearchOptionsArg>) -> Result<JsSearch, JsError> {
        install_panic_hook();
        let options = search_options(from_js(options.map(JsValue::from))?)?;
        Ok(JsSearch {
            search: Search::new(input, options).map_err(Error::from)?,
        })
    }

    /// Searches for about `budgetMs` milliseconds and reports what it did. A step can run
    /// longer: it ends between two batches of up to ten nodes, and one batch can take a
    /// while on long text. `Infinity` runs it to its end. Once the search is over, it
    /// returns at once.
    ///
    /// # Errors
    ///
    /// Throws if `budgetMs` is negative or not a number.
    #[wasm_bindgen(unchecked_return_type = "SearchProgress")]
    pub fn step(
        &mut self,
        #[wasm_bindgen(js_name = budgetMs)] budget_ms: f64,
    ) -> Result<JsValue, JsError> {
        let budget = if budget_ms == f64::INFINITY {
            Duration::MAX
        } else {
            millis(budget_ms, "budgetMs")?
        };
        let progress = self.search.step(budget);
        to_js(&JsSearchProgress::new(&self.search, progress))
    }

    /// Where the search is.
    #[wasm_bindgen(getter, unchecked_return_type = "SearchStatus")]
    pub fn status(&self) -> String {
        status(self.search.state()).to_string()
    }

    /// Runs one decoder on `text`, checking what it makes of it with this search's options.
    /// Returns every decoding (a Caesar shift for each key, say), an accepted one alone. It
    /// doesn't change the search. With `key`, written as the decoder's `keyFormat` says, it
    /// decrypts with that key instead of trying them all.
    ///
    /// # Errors
    ///
    /// Throws if no decoder has the name `decoder`, if it takes no key, or if it can't use `key`.
    #[wasm_bindgen(js_name = runDecoder, unchecked_return_type = "Decoding[]")]
    pub fn run_decoder(
        &self,
        decoder: &str,
        text: &str,
        key: Option<String>,
    ) -> Result<JsValue, JsError> {
        to_js(&decodings(&self.search, decoder, text, key)?)
    }

    /// The plaintexts found so far, in order.
    ///
    /// # Errors
    ///
    /// Only if a result can't be converted to JavaScript.
    #[wasm_bindgen(unchecked_return_type = "SearchResult[]")]
    pub fn results(&self) -> Result<JsValue, JsError> {
        let results: Vec<JsSearchResult> = self
            .search
            .results()
            .iter()
            .map(JsSearchResult::from)
            .collect();
        to_js(&results)
    }

    /// What the search says besides its results, once it is over. It uses the search up, as
    /// `free()` does.
    ///
    /// # Errors
    ///
    /// Throws if the search is still running.
    #[wasm_bindgen(unchecked_return_type = "SearchReport")]
    pub fn report(self) -> Result<JsValue, JsError> {
        to_js(&search_report(self.search)?)
    }
}

/// Every decoder Ciphey has.
///
/// # Errors
///
/// Only if the list can't be converted to JavaScript.
#[wasm_bindgen(js_name = listDecoders, unchecked_return_type = "DecoderInfo[]")]
pub fn list_decoders() -> Result<JsValue, JsError> {
    install_panic_hook();
    to_js(&decoder_list())
}

/// Runs Ciphey's plaintext checkers on `text` and returns what the first one that accepts
/// it took it for, or null.
///
/// # Errors
///
/// Throws if the options aren't valid: an unknown checker or field, a regex that doesn't
/// compile.
#[wasm_bindgen(js_name = detectPlaintext, unchecked_return_type = "PlaintextDetection | null")]
pub fn detect_plaintext_js(
    text: &str,
    options: Option<DetectOptionsArg>,
) -> Result<JsValue, JsError> {
    install_panic_hook();
    to_js(&detect_with_options(
        text,
        from_js(options.map(JsValue::from))?,
    )?)
}

/// Adds the languages in `packs`, the `ciphey_languages.bin` that `SEPARATE_LANGUAGES=1
/// wasm/build.sh` writes, to a module built without them. A running search would judge some texts
/// without them and some with them: start it again.
///
/// # Errors
///
/// Throws if `packs` isn't such a file, or if packs were added before. The module works as before
/// then.
#[wasm_bindgen(js_name = addLanguagePacks)]
pub fn add_language_packs_js(packs: &[u8]) -> Result<(), JsError> {
    install_panic_hook();
    Ok(add_language_packs(packs).map_err(Error::from)?)
}

/// Draws `graph` as an SVG picture, like the "Steps" graph on Ciphey's website, and returns
/// the SVG's source. It needs nothing else to show, so it can be saved as a file.
///
/// # Errors
///
/// Throws if the graph or the options aren't valid: an unknown field, a node without an id
/// or a text.
#[wasm_bindgen(js_name = renderGraphSvg)]
pub fn render_graph_svg(
    graph: DecodeGraphArg,
    options: Option<SvgOptionsArg>,
) -> Result<String, JsError> {
    install_panic_hook();
    let graph: DecodeGraph = parse_object(&graph, "graph")?;
    let options = svg_options(from_js(options.map(JsValue::from))?);
    Ok(render_svg(&graph, &options))
}

/// The options of `new Search` and `decode`, as JavaScript passes them.
#[derive(Debug, Default, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct JsSearchOptions {
    /// `timeout`, in seconds
    pub timeout: Option<f64>,
    /// `timeoutMs`
    pub timeout_ms: Option<f64>,
    /// `regex`
    pub regex: Option<String>,
    /// `wordlist`
    pub wordlist: Option<Vec<String>>,
    /// `topResults`
    pub top_results: Option<bool>,
    /// `sensitivity`
    pub sensitivity: Option<Sensitivity>,
    /// `previewChars`
    pub preview_chars: Option<usize>,
}

/// The options of `detectPlaintext`, as JavaScript passes them.
#[derive(Debug, Default, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct JsDetectOptions {
    /// `checkers`
    pub checkers: Option<Vec<String>>,
    /// `sensitivity`
    pub sensitivity: Option<Sensitivity>,
    /// `regex`
    pub regex: Option<String>,
}

/// The options of `renderGraphSvg`, as JavaScript passes them.
#[derive(Debug, Default, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct JsSvgOptions {
    /// `maxBoxes`
    pub max_boxes: Option<usize>,
    /// `textChars`
    pub text_chars: Option<usize>,
}

/// A `PathStep`, as JavaScript gets it.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct JsPathStep {
    /// `decoder`
    pub decoder: &'static str,
    /// `key`
    pub key: Option<String>,
    /// `checker`
    pub checker: Option<&'static str>,
    /// `checkerName`
    pub checker_name: Option<&'static str>,
    /// `description`
    pub description: Option<String>,
    /// `confidence`
    pub confidence: Option<f32>,
}

impl JsPathStep {
    /// `step`, with `detection` if it is the last step of a result.
    fn new(step: &PathStep, detection: Option<&Detection>) -> Self {
        JsPathStep {
            decoder: step.decoder,
            key: step.key.clone(),
            checker: step.checker.map(CheckerKind::id),
            checker_name: step.checker.map(CheckerKind::name),
            description: detection.map(|d| d.description.clone()),
            confidence: detection.and_then(|d| d.confidence),
        }
    }
}

/// A `SearchResult`, as JavaScript gets it.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct JsSearchResult {
    /// `plaintext`
    pub plaintext: String,
    /// `path`
    pub path: Vec<JsPathStep>,
    /// `checker`
    pub checker: Option<&'static str>,
    /// `checkerName`
    pub checker_name: Option<&'static str>,
    /// `description`
    pub description: Option<String>,
    /// `confidence`
    pub confidence: Option<f32>,
    /// `deepPass`
    pub deep_pass: bool,
    /// `elapsedMs`
    pub elapsed_ms: f64,
    /// `nodeId`
    pub node_id: Option<u64>,
}

impl From<&SearchResult> for JsSearchResult {
    fn from(result: &SearchResult) -> Self {
        let detection = result.detection.as_ref();
        let last = result.path.len().saturating_sub(1);
        JsSearchResult {
            plaintext: result.plaintext.clone(),
            path: result
                .path
                .iter()
                .enumerate()
                .map(|(i, step)| JsPathStep::new(step, detection.filter(|_| i == last)))
                .collect(),
            checker: detection.map(|d| d.checker.id()),
            checker_name: detection.map(|d| d.checker.name()),
            description: detection.map(|d| d.description.clone()),
            confidence: detection.and_then(|d| d.confidence),
            deep_pass: result.deep_pass,
            elapsed_ms: as_millis(result.elapsed),
            node_id: result.node_id,
        }
    }
}

/// A `SearchNode`, as JavaScript gets it.
#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct JsSearchNode {
    /// `id`
    pub id: u64,
    /// `parent`
    pub parent: Option<u64>,
    /// `depth`
    pub depth: u32,
    /// `decoder`
    pub decoder: Option<&'static str>,
    /// `key`
    pub key: Option<String>,
    /// `text`
    pub text: String,
    /// `length`
    pub length: usize,
    /// `cost`
    pub cost: f32,
    /// `children`
    pub children: usize,
}

impl From<SearchNode> for JsSearchNode {
    fn from(node: SearchNode) -> Self {
        JsSearchNode {
            id: node.id,
            parent: node.parent,
            depth: node.depth,
            decoder: node.decoder,
            key: node.key,
            text: node.text,
            length: node.text_chars,
            // JSON has no infinities; a node's cost is always finite, but be safe
            cost: if node.cost.is_finite() {
                node.cost
            } else {
                f32::MAX
            },
            children: node.children,
        }
    }
}

/// A `Progress`, as JavaScript gets it.
#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct JsSearchProgress {
    /// `status`
    pub status: &'static str,
    /// `elapsedMs`
    pub elapsed_ms: f64,
    /// `expanded`
    pub expanded: usize,
    /// `queued`
    pub queued: usize,
    /// `seen`
    pub seen: usize,
    /// `depth`
    pub depth: u32,
    /// `nodes`
    pub nodes: Vec<JsSearchNode>,
    /// `results`
    pub results: Vec<JsSearchResult>,
    /// `result`
    pub result: Option<JsSearchResult>,
}

impl JsSearchProgress {
    /// What `search` reports after the step that returned `progress`.
    fn new(search: &Search, progress: Progress) -> Self {
        JsSearchProgress {
            status: status(progress.state),
            elapsed_ms: as_millis(progress.elapsed),
            expanded: progress.nodes_expanded,
            queued: progress.nodes_queued,
            seen: progress.nodes_seen,
            depth: progress.depth,
            nodes: progress
                .expanded
                .into_iter()
                .map(JsSearchNode::from)
                .collect(),
            results: progress.found.iter().map(JsSearchResult::from).collect(),
            result: search.result().map(JsSearchResult::from),
        }
    }
}

/// A `NearMissStep`, as JavaScript gets it.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct JsReportStep {
    /// `decoder`
    pub decoder: String,
    /// `key`
    pub key: Option<String>,
}

/// `path`, as JavaScript gets it.
fn report_steps(path: Vec<NearMissStep>) -> Vec<JsReportStep> {
    path.into_iter()
        .map(|NearMissStep { decoder, key }| JsReportStep { decoder, key })
        .collect()
}

/// A `NearMiss`, as JavaScript gets it.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct JsNearMiss {
    /// `text`
    pub text: String,
    /// `matchesCrib`
    pub matches_crib: bool,
    /// `readsBackwards`
    pub reads_backwards: bool,
    /// `reversed`
    pub reversed: Option<String>,
    /// `path`
    pub path: Vec<JsReportStep>,
    /// `score`
    pub score: f64,
    /// `rejectedBecause`
    pub rejected_because: String,
}

impl From<NearMiss> for JsNearMiss {
    fn from(miss: NearMiss) -> Self {
        JsNearMiss {
            text: miss.text,
            matches_crib: miss.matches_crib,
            reads_backwards: miss.reads_backwards,
            reversed: miss.reversed,
            path: report_steps(miss.path),
            score: miss.score,
            rejected_because: miss.rejected_because,
        }
    }
}

/// An `OuterLayers`, as JavaScript gets it.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct JsOuterLayers {
    /// `path`
    pub path: Vec<JsReportStep>,
    /// `text`
    pub text: String,
    /// `truncated`
    pub truncated: bool,
    /// `explanation`
    pub explanation: String,
}

impl From<OuterLayers> for JsOuterLayers {
    fn from(layers: OuterLayers) -> Self {
        JsOuterLayers {
            path: report_steps(layers.path),
            text: layers.text,
            truncated: layers.truncated,
            explanation: layers.explanation,
        }
    }
}

/// What a search that is over says besides its results, as JavaScript gets it.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct JsSearchReport {
    /// `onlyCrib`
    pub only_crib: bool,
    /// `nearMisses`
    pub near_misses: Vec<JsNearMiss>,
    /// `outerLayers`
    pub outer_layers: Option<JsOuterLayers>,
}

/// A `DecoderInfo`, as JavaScript gets it.
#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct JsDecoderInfo {
    /// `name`
    pub name: &'static str,
    /// `id`
    pub id: &'static str,
    /// `aliases`
    pub aliases: &'static [&'static str],
    /// `tags`
    pub tags: Vec<&'static str>,
    /// `description`
    pub description: &'static str,
    /// `link`
    pub link: &'static str,
    /// `keyFormat`
    pub key_format: Option<&'static str>,
}

impl From<&DecoderInfo> for JsDecoderInfo {
    fn from(info: &DecoderInfo) -> Self {
        JsDecoderInfo {
            name: info.name,
            id: info.function,
            aliases: info.aliases,
            tags: info.tags.clone(),
            description: info.description,
            link: info.link,
            key_format: info.key_format,
        }
    }
}

/// A `Detection`, as JavaScript gets it.
#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct JsPlaintextDetection {
    /// `checker`
    pub checker: &'static str,
    /// `checkerName`
    pub checker_name: &'static str,
    /// `description`
    pub description: String,
    /// `confidence`
    pub confidence: Option<f32>,
}

impl From<Detection> for JsPlaintextDetection {
    fn from(detection: Detection) -> Self {
        JsPlaintextDetection {
            checker: detection.checker.id(),
            checker_name: detection.checker.name(),
            description: detection.description,
            confidence: detection.confidence,
        }
    }
}

/// A `Candidate`, as JavaScript gets it.
#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct JsDecoding {
    /// `text`
    pub text: String,
    /// `key`
    pub key: Option<String>,
    /// `checker`
    pub checker: Option<&'static str>,
    /// `checkerName`
    pub checker_name: Option<&'static str>,
    /// `description`
    pub description: Option<String>,
    /// `confidence`
    pub confidence: Option<f32>,
}

impl From<Candidate> for JsDecoding {
    fn from(candidate: Candidate) -> Self {
        let found = candidate.detection.map(JsPlaintextDetection::from);
        JsDecoding {
            text: candidate.text,
            key: candidate.key,
            checker: found.as_ref().map(|found| found.checker),
            checker_name: found.as_ref().map(|found| found.checker_name),
            confidence: found.as_ref().and_then(|found| found.confidence),
            description: found.map(|found| found.description),
        }
    }
}

/// `search.runDecoder`, on Rust values.
///
/// # Errors
///
/// If no decoder has the name `decoder`, if it takes no key, or if it can't use `key`.
pub fn decodings(
    search: &Search,
    decoder: &str,
    text: &str,
    key: Option<String>,
) -> Result<Vec<JsDecoding>, Error> {
    let options = key.map_or_else(DecodeOptions::default, DecodeOptions::with_key);
    let decoded = search.run_decoder_with(decoder, text, &options)?;
    Ok(decoded
        .candidates
        .into_iter()
        .map(JsDecoding::from)
        .collect())
}

/// `search.report()`, on Rust values.
///
/// # Errors
///
/// If the search is still running: its answer would only come at its end.
pub fn search_report(search: Search) -> Result<JsSearchReport, Error> {
    if search.state() == SearchState::Running {
        return Err(Error("the search is still running".to_string()));
    }
    let answer = search.into_answer();
    Ok(JsSearchReport {
        only_crib: answer.only_crib,
        near_misses: answer
            .near_misses
            .into_iter()
            .map(JsNearMiss::from)
            .collect(),
        outer_layers: answer.outer_layers.map(JsOuterLayers::from),
    })
}

/// `decode`, on Rust values.
///
/// # Errors
///
/// If the options aren't valid.
pub fn decode_with_options(
    input: &str,
    options: JsSearchOptions,
) -> Result<Option<JsSearchResult>, Error> {
    let mut search = Search::new(input, search_options(options)?)?;
    while search.state() == SearchState::Running {
        search.step(Duration::MAX);
    }
    Ok(search.result().map(JsSearchResult::from))
}

/// `detectPlaintext`, on Rust values.
///
/// # Errors
///
/// If the options aren't valid.
pub fn detect_with_options(
    text: &str,
    options: JsDetectOptions,
) -> Result<Option<JsPlaintextDetection>, Error> {
    let mut detect = DetectOptions::new();
    if let Some(checkers) = options.checkers {
        let checkers = checkers
            .iter()
            .map(|id| id.parse::<CheckerKind>())
            .collect::<Result<Vec<_>, _>>()?;
        detect = detect.checkers(checkers);
    }
    if let Some(sensitivity) = options.sensitivity {
        detect = detect.sensitivity(sensitivity);
    }
    if let Some(regex) = options.regex {
        detect = detect.regex(&regex)?;
    }
    Ok(detect_plaintext(text, &detect).map(JsPlaintextDetection::from))
}

/// `listDecoders`, on Rust values.
pub fn decoder_list() -> Vec<JsDecoderInfo> {
    decoders().iter().map(JsDecoderInfo::from).collect()
}

/// The [`SearchOptions`] `options` asks for.
///
/// # Errors
///
/// If both `timeout` and `timeoutMs` are given, the timeout isn't a number of seconds or
/// milliseconds, or the regex doesn't compile.
pub fn search_options(options: JsSearchOptions) -> Result<SearchOptions, Error> {
    let mut search = SearchOptions::new().top_results(options.top_results.unwrap_or(false));
    let timeout = match (options.timeout, options.timeout_ms) {
        (Some(_), Some(_)) => {
            return Err(Error(
                "give timeout (seconds) or timeoutMs (milliseconds), not both".to_string(),
            ))
        }
        (Some(secs), None) => Some(millis(secs * 1000.0, "timeout")?),
        (None, Some(ms)) => Some(millis(ms, "timeoutMs")?),
        (None, None) => None,
    };
    if let Some(timeout) = timeout {
        search = search.timeout(timeout);
    }
    if let Some(regex) = options.regex {
        search = search.regex(&regex)?;
    }
    if let Some(words) = options.wordlist {
        search = search.wordlist(words.into_iter().collect());
    }
    if let Some(sensitivity) = options.sensitivity {
        search = search.sensitivity(sensitivity);
    }
    if let Some(chars) = options.preview_chars {
        search = search.preview_chars(chars);
    }
    Ok(search)
}

/// The [`SvgOptions`] `options` asks for.
pub fn svg_options(options: JsSvgOptions) -> SvgOptions {
    let mut svg = SvgOptions::new();
    if let Some(boxes) = options.max_boxes {
        svg = svg.max_boxes(boxes);
    }
    if let Some(chars) = options.text_chars {
        svg = svg.text_chars(chars);
    }
    svg
}

/// `ms` milliseconds, which JavaScript passed as `name`.
fn millis(ms: f64, name: &str) -> Result<Duration, Error> {
    Duration::try_from_secs_f64(ms / 1000.0)
        .map_err(|_| Error(format!("{name}: {ms} isn't a number of milliseconds")))
}

/// `duration` in milliseconds.
fn as_millis(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

/// The JavaScript name of `state`.
fn status(state: SearchState) -> &'static str {
    match state {
        SearchState::Running => "running",
        SearchState::Found => "decoded",
        SearchState::Exhausted => "not_found",
        SearchState::TimedOut => "timed_out",
        _ => "unknown",
    }
}

/// Why options or arguments from JavaScript were rejected. It becomes the message of the
/// `Error` thrown in JavaScript.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<ciphey::CipheyError> for Error {
    fn from(error: ciphey::CipheyError) -> Self {
        Error(error.to_string())
    }
}

/// `value` as a JavaScript value, through JSON: objects for structs, `null` for `None`.
fn to_js<T: Serialize>(value: &T) -> Result<JsValue, JsError> {
    let json = serde_json::to_string(value).map_err(|e| JsError::new(&e.to_string()))?;
    js_sys::JSON::parse(&json).map_err(|_| JsError::new("couldn't make a JavaScript value"))
}

/// The options JavaScript passed, through JSON (`JSON.stringify`), so that unknown fields
/// are errors: `undefined` and `null` are the defaults.
///
/// Only a plain object is options: an array, a `Map` or a number throws. So does a field
/// that is `NaN` or ±`Infinity`, which `JSON.stringify` would turn into `null`, the
/// default.
fn from_js<T: for<'de> Deserialize<'de> + Default>(value: Option<JsValue>) -> Result<T, JsError> {
    let Some(value) = value.filter(|value| !value.is_undefined() && !value.is_null()) else {
        return Ok(T::default());
    };
    if !is_plain_object(&value) {
        return Err(not_an_object("options"));
    }
    for entry in js_sys::Object::entries(value.unchecked_ref()).iter() {
        let entry: js_sys::Array = entry.unchecked_into();
        if entry.get(1).as_f64().is_some_and(|n| !n.is_finite()) {
            let field = entry.get(0).as_string().unwrap_or_default();
            return Err(JsError::new(&format!(
                "options: {field} isn't a finite number"
            )));
        }
    }
    parse_object(&value, "options")
}

/// The plain object JavaScript passed as `name`, through JSON (`JSON.stringify`).
fn parse_object<T: for<'de> Deserialize<'de>>(value: &JsValue, name: &str) -> Result<T, JsError> {
    if !is_plain_object(value) {
        return Err(not_an_object(name));
    }
    let json = js_sys::JSON::stringify(value).map_err(|_| not_an_object(name))?;
    serde_json::from_str(&String::from(json)).map_err(|e| JsError::new(&format!("{name}: {e}")))
}

/// The error for something other than a plain object passed as `name`.
fn not_an_object(name: &str) -> JsError {
    JsError::new(&format!("{name}: not a plain object"))
}

/// Whether `value` is a plain object, `{...}`: its prototype is null or an object without
/// a prototype of its own, `Object.prototype` of any realm.
fn is_plain_object(value: &JsValue) -> bool {
    if !value.is_object() || js_sys::Array::is_array(value) || value.is_function() {
        return false;
    }
    let prototype = js_sys::Object::get_prototype_of(value);
    prototype.is_null() || js_sys::Object::get_prototype_of(&prototype).is_null()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    /// The config that every check reads is the process's, and each search sets it while it runs,
    /// so the tests that run one take turns: `let _turn = turn();`
    fn turn() -> MutexGuard<'static, ()> {
        static TURN: Mutex<()> = Mutex::new(());
        TURN.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[test]
    fn decode_returns_the_answer_with_its_path() {
        let _turn = turn();
        let found = decode_with_options(
            "NTA3NjYzNzU3MjZjMjA3NjY2MjA2OTcyNjU2YzIwNzM2ZTY2Njc=",
            JsSearchOptions {
                timeout: Some(30.0),
                ..JsSearchOptions::default()
            },
        )
        .unwrap()
        .expect("decoded");
        assert_eq!(found.plaintext, "Ciphey is very fast");
        let path: Vec<&str> = found.path.iter().map(|step| step.decoder).collect();
        assert_eq!(path, ["Base64", "Hexadecimal", "caesar"]);
        assert_eq!(found.path[2].key.as_deref(), Some("13"));
        assert_eq!(found.path[2].checker, Some("english"));
        assert_eq!(found.path[2].checker_name, Some("English Checker"));
        assert_eq!(found.path[2].description.as_deref(), Some("Words"));
        assert!(found.path[..2]
            .iter()
            .all(|step| step.checker.is_none() && step.description.is_none()));
        assert_eq!(found.checker, Some("english"));
        assert_eq!(found.description.as_deref(), Some("Words"));
        assert!(found.node_id.is_some());

        // The JSON JavaScript gets
        let json = serde_json::to_value(&found).unwrap();
        assert_eq!(json["path"][0]["key"], serde_json::Value::Null);
        assert_eq!(json["checkerName"], "English Checker");
        assert!(json["elapsedMs"].is_number() && json["nodeId"].is_number());

        // Nothing to decode
        assert!(decode_with_options("", JsSearchOptions::default())
            .unwrap()
            .is_none());
    }

    #[test]
    fn options_are_checked() {
        let options: JsSearchOptions = serde_json::from_str(
            r#"{"timeoutMs": 1500, "regex": "^flag", "topResults": true, "sensitivity": "low", "previewChars": 40}"#,
        )
        .unwrap();
        let search = search_options(options).unwrap();
        assert_eq!(search.timeout, Duration::from_millis(1500));
        assert_eq!(search.regex.as_deref(), Some("^flag"));
        assert!(search.top_results);
        assert_eq!(search.sensitivity, Sensitivity::Low);
        assert_eq!(search.preview_chars, 40);

        let seconds: JsSearchOptions = serde_json::from_str(r#"{"timeout": 2.5}"#).unwrap();
        assert_eq!(
            search_options(seconds).unwrap().timeout,
            Duration::from_millis(2500)
        );
        let both: JsSearchOptions =
            serde_json::from_str(r#"{"timeout": 2, "timeoutMs": 2000}"#).unwrap();
        assert!(search_options(both).is_err());

        assert!(serde_json::from_str::<JsSearchOptions>(r#"{"timout": 5}"#).is_err()); // codespell:ignore timout
        assert!(serde_json::from_str::<JsSearchOptions>(r#"{"sensitivity": "max"}"#).is_err());
        for bad in [-1.0, f64::NAN, f64::INFINITY] {
            let options = JsSearchOptions {
                timeout_ms: Some(bad),
                ..JsSearchOptions::default()
            };
            assert!(search_options(options).is_err(), "{bad}");
        }
        let options = JsSearchOptions {
            regex: Some("(unclosed".to_string()),
            ..JsSearchOptions::default()
        };
        let error = search_options(options).unwrap_err();
        assert!(error.0.contains("regex"), "{error}");
    }

    #[test]
    fn progress_reports_the_tree() {
        let _turn = turn();
        let mut search = Search::new(
            "aGVsbG8gdGhlcmUgZ2VuZXJhbA==",
            SearchOptions::new().timeout(Duration::from_secs(30)),
        )
        .unwrap();
        let mut nodes = Vec::new();
        let mut last = None;
        while search.state() == SearchState::Running {
            let step = search.step(Duration::ZERO);
            let progress = JsSearchProgress::new(&search, step);
            nodes.extend(progress.nodes.iter().map(|node| (node.id, node.parent)));
            last = Some(progress);
        }
        let last = last.unwrap();
        assert_eq!(last.status, "decoded");
        let result = last.result.clone().expect("the answer");
        assert_eq!(result.plaintext, "hello there general");
        assert_eq!(last.results, std::slice::from_ref(&result));
        assert_eq!(nodes[0], (0, None));
        assert!(nodes.iter().any(|&(id, _)| Some(id) == result.node_id));
        let json = serde_json::to_value(&last).unwrap();
        for field in [
            "status",
            "elapsedMs",
            "expanded",
            "queued",
            "seen",
            "depth",
            "nodes",
            "results",
            "result",
        ] {
            assert!(json.get(field).is_some(), "{field}");
        }
    }

    /// The report of a whole search of `input` with the crib `regex`.
    fn report_of(input: &str, regex: Option<&str>) -> (SearchState, JsSearchReport) {
        let options = JsSearchOptions {
            timeout: Some(60.0),
            regex: regex.map(str::to_string),
            ..JsSearchOptions::default()
        };
        let mut search = Search::new(input, search_options(options).unwrap()).unwrap();
        while search.state() == SearchState::Running {
            search.step(Duration::MAX);
        }
        (search.state(), search_report(search).unwrap())
    }

    #[test]
    fn the_report_passes_on_what_isnt_an_answer() {
        let _turn = turn();
        // Text that Ciphey can read needs no crib to speak for it
        let (state, report) = report_of("aGVsbG8gdGhlcmUgZ2VuZXJhbA==", Some("(?i)hello"));
        assert_eq!(state, SearchState::Found);
        assert!(!report.only_crib && report.near_misses.is_empty());
        assert_eq!(report.outer_layers, None);

        // Random letters: some text that a decoder makes of them has these two in it
        let (state, report) = report_of("qzxjvkwpfmdhgtlbnrcysa", Some("(?i)the"));
        assert_ne!(state, SearchState::Found);
        let weak = report.near_misses.first().expect("a match by chance");
        assert!(weak.matches_crib && weak.text.to_lowercase().contains("the"));
        assert!(!weak.path.is_empty() && !weak.rejected_because.is_empty());

        // The JSON JavaScript gets
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["onlyCrib"], false);
        assert_eq!(json["outerLayers"], serde_json::Value::Null);
        let first = &json["nearMisses"][0];
        assert_eq!(first["matchesCrib"], true);
        assert_eq!(first["reversed"], serde_json::Value::Null);
        assert!(first["path"][0]["decoder"].is_string() && first["path"][0].get("key").is_some());
        assert!(first["score"].is_number() && first["rejectedBecause"].is_string());
        assert!(first["readsBackwards"].is_boolean());

        // A token without the crib: its contents are certain all the same
        let token = "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoic2FtIn0.c2lnbmF0dXJl";
        let (_, report) = report_of(token, Some("^no-such-text$"));
        let layers = report.outer_layers.expect("the token's contents");
        assert_eq!(layers.path[0].decoder, "JWT");
        assert_eq!(layers.text, r#"{"user":"sam"}"#);
        assert!(!layers.truncated && layers.explanation.contains("JSON Web Token"));
    }

    #[test]
    fn a_running_search_has_no_report() {
        let _turn = turn();
        let search = Search::new("aGVsbG8=", SearchOptions::default()).unwrap();
        assert!(search_report(search).is_err());
    }

    #[test]
    fn detect_plaintext_names_what_it_found() {
        let _turn = turn();
        let found = detect_with_options("192.168.0.1", JsDetectOptions::default())
            .unwrap()
            .unwrap();
        assert_eq!(found.checker, "lemmeknow");
        assert_eq!(found.checker_name, "LemmeKnow Checker");
        assert_eq!(
            found.description,
            "Internet Protocol (IP) Address Version 4"
        );
        assert_eq!(found.confidence, Some(0.7));

        let english_only = JsDetectOptions {
            checkers: Some(vec!["english".to_string()]),
            ..JsDetectOptions::default()
        };
        assert!(detect_with_options("192.168.0.1", english_only)
            .unwrap()
            .is_none());

        let unknown = JsDetectOptions {
            checkers: Some(vec!["nope".to_string()]),
            ..JsDetectOptions::default()
        };
        assert!(detect_with_options("hello", unknown).is_err());
    }

    #[test]
    fn one_decoder_runs_with_the_searchs_options() {
        let _turn = turn();
        let options: JsSearchOptions = serde_json::from_str(r#"{"wordlist": ["qwpzx7"]}"#).unwrap();
        let search = Search::new("", search_options(options).unwrap()).unwrap();
        let found = decodings(&search, "Base64", "cXdwejh4", None).unwrap();
        assert_eq!((found.len(), found[0].text.as_str()), (1, "qwpz8x"));
        assert_eq!(found[0].checker, None);
        let found = decodings(&search, "b64", "cXdweng3", None).unwrap();
        assert_eq!(found[0].text, "qwpzx7");
        assert_eq!(found[0].checker, Some("wordlist"));
        assert!(decodings(&search, "Base64", "not base64!", None)
            .unwrap()
            .is_empty());
        assert!(decodings(&search, "nope", "x", None).is_err());
        let json = serde_json::to_value(&found[0]).unwrap();
        assert_eq!(json["checkerName"], "Wordlist Checker");
        assert_eq!(json["key"], serde_json::Value::Null);
    }

    #[test]
    fn one_decoder_runs_with_a_key() {
        let _turn = turn();
        let search = Search::new("", SearchOptions::default()).unwrap();
        let with =
            |decoder, key: &str| decodings(&search, decoder, "Rijvs uyvjn", Some(key.into()));
        let found = with("Vigenere", "key").unwrap();
        assert_eq!(found[0].text, "Hello world");
        assert_eq!(found[0].key.as_deref(), Some("KEY"));
        assert!(with("Base64", "key").is_err());
        assert!(with("caesar", "lemon").is_err());
    }

    #[test]
    fn svg_options_have_defaults() {
        let options: JsSvgOptions = serde_json::from_str("{}").unwrap();
        assert_eq!(svg_options(options), SvgOptions::default());
        let options: JsSvgOptions =
            serde_json::from_str(r#"{"maxBoxes": 5, "textChars": null}"#).unwrap();
        assert_eq!(svg_options(options), SvgOptions::new().max_boxes(5));
        assert!(serde_json::from_str::<JsSvgOptions>(r#"{"maxBoxes": -1}"#).is_err());
        assert!(serde_json::from_str::<JsSvgOptions>(r#"{"boxes": 5}"#).is_err());
    }

    #[test]
    fn decoders_are_listed_with_their_ids() {
        let list = decoder_list();
        let base64 = list.iter().find(|d| d.name == "Base64").unwrap();
        assert_eq!(base64.id, "base64");
        assert!(base64.aliases.contains(&"b64"));
        let caesar = list.iter().find(|d| d.id == "caesar").unwrap();
        assert!(caesar.key_format.is_some());
    }
}
