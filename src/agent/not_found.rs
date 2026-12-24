//! What an answer says when the search found nothing, so that the caller knows what to try next:
//! the readings that came near, why the search stopped, what it left out and which calls may help.
//!
//! ```
//! use ciphey::search::{Search, SearchOptions};
//!
//! // Reversed, then encrypted with an Atbash that is shifted by 7
//! let search = Search::new("zoybkgpeotgfyzeydtgtcewyzeomipywbsocugtczncpgngzk", SearchOptions::default())?;
//! let answer = search.into_answer();
//! if answer.plaintext.is_none() {
//!     assert!(answer.stopped_because.is_some());
//!     assert!(answer.near_misses.len() <= 5);
//! }
//! # Ok::<(), ciphey::CipheyError>(())
//! ```

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::round2;
use crate::checkers::english::known_share;
use crate::decoders::freedom::too_free;
use crate::searchers::near_misses::{self, Ending};
use crate::SearchReport;

/// The most characters of a near miss that an answer has.
const MAX_TEXT_CHARS: usize = 120;

/// The most characters that the texts of all near misses have between them, which keeps the
/// report to about 400 tokens. The first near miss is always there.
const MAX_ALL_TEXT_CHARS: usize = 360;

/// The longest text that a next step repeats.
const MAX_ARGUMENT_CHARS: usize = 80;

/// The largest `timeout_secs` that `ciphey-mcp` takes.
const MAX_TIMEOUT_SECS: u32 = 30;

/// Why a search that found nothing stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
#[serde(rename_all = "snake_case")]
pub enum StoppedBecause {
    /// It had tried everything it tries without a crib. More time doesn't help.
    SearchFinished,
    /// The time ran out.
    Timeout,
}

/// A reading that Ciphey REJECTED: it has some English in it, but not enough to be an answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct NearMiss {
    /// The rejected text, cut to 120 characters.
    pub text: String,
    /// True if the letters make more sense from right to left.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reads_backwards: bool,
    /// `text` turned round, if it `reads_backwards`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reversed: Option<String>,
    /// The decoders that gave it, in order, as `verify` takes them.
    pub path: Vec<NearMissStep>,
    /// How English the letters are for the number of keys tried, from 0 (chance) to 1 (like a
    /// sentence). It isn't the `confidence` of an answer.
    pub score: f64,
    /// Why it isn't an answer.
    pub rejected_because: String,
}

/// A decoder on the way to a [`NearMiss`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct NearMissStep {
    /// The decoder's name.
    pub decoder: String,
    /// The key it used, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

/// A tool call that tries something the search didn't.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct NextStep {
    /// The tool of `ciphey-mcp` to call.
    pub tool: String,
    /// Its arguments. Without a `text`, pass the same one again.
    pub arguments: Value,
    /// What it tries.
    pub why: String,
}

/// The near misses in `report`, for an answer.
pub(super) fn near_misses(report: &SearchReport) -> Vec<NearMiss> {
    let mut chars = 0;
    let misses = report.near_misses.iter().map(near_miss);
    misses
        .enumerate()
        .take_while(|(index, miss)| {
            chars += miss.text.chars().count();
            chars += miss
                .reversed
                .as_ref()
                .map_or(0, |text| text.chars().count());
            *index == 0 || chars <= MAX_ALL_TEXT_CHARS
        })
        .map(|(_, miss)| miss)
        .collect()
}

/// `miss` as an answer has it.
fn near_miss(miss: &near_misses::NearMiss) -> NearMiss {
    let backwards = miss.evidence.backwards;
    let reversed = backwards.then(|| cut(miss.text.chars().rev()));
    let rejected_because = if backwards {
        "it reads backwards".to_string()
    } else if miss.was_checked {
        "it reads as English, but so many readings were tried that some do by chance".to_string()
    } else {
        let known = (known_share(&miss.text) * 100.0).round();
        format!("known words are only {known}% of it")
    };
    NearMiss {
        text: cut(miss.text.chars()),
        reads_backwards: backwards,
        reversed,
        path: miss
            .path
            .iter()
            .map(|step| NearMissStep {
                decoder: step.decoder.to_string(),
                key: step.key.clone(),
            })
            .collect(),
        score: round2(miss.evidence.score()),
        rejected_because,
    }
}

/// The first [`MAX_TEXT_CHARS`] of `chars`, and `…` if there are more.
fn cut(chars: impl Iterator<Item = char>) -> String {
    let mut chars = chars.peekable();
    let mut text: String = chars.by_ref().take(MAX_TEXT_CHARS).collect();
    if chars.peek().is_some() {
        text.push('…');
    }
    text
}

/// Whether `text` looks like the output of a cipher on letters: ten letters or more, and at least
/// half of its characters.
fn is_letters(text: &str) -> bool {
    let letters = text.chars().filter(char::is_ascii_alphabetic).count();
    letters >= 10 && letters * 2 >= text.chars().filter(|c| !c.is_whitespace()).count()
}

/// What the search left out of its paths for `input`, in a line.
pub(super) fn skipped(report: &SearchReport, input: &str) -> Option<String> {
    let pairs: Vec<String> = report
        .skipped
        .iter()
        .take(3)
        .map(|(first, second)| format!("{first} > {second}"))
        .collect();
    if pairs.is_empty() || !is_letters(input) {
        return None;
    }
    Some(format!(
        "most pairs of ciphers, such as {}: tried only with a `regex` crib",
        pairs.join(", ")
    ))
}

/// Calls that try something new after a search for the plaintext of `input`, at most three.
/// `had_crib` says whether it had a crib, `can_be_hash` whether the input can be a hash, and
/// `timeout_secs` how long it could run.
pub(super) fn next_steps(
    report: &SearchReport,
    input: &str,
    had_crib: bool,
    can_be_hash: bool,
    timeout_secs: u32,
) -> Vec<NextStep> {
    let mut steps = Vec::new();
    let mut add = |tool: &str, arguments: Value, why: &str| {
        steps.push(NextStep {
            tool: tool.to_string(),
            arguments,
            why: why.to_string(),
        });
    };
    let best = report.near_misses.first();
    let is_short = |text: &str| text.chars().count() <= MAX_ARGUMENT_CHARS;
    if let Some(miss) = best.filter(|miss| miss.evidence.backwards && is_short(&miss.text)) {
        add(
            "decode_with",
            json!({ "decoder": "reverse", "text": miss.text }),
            "check the first near miss, turned round",
        );
    }
    if report.ending == Some(Ending::TimedOut) && timeout_secs < MAX_TIMEOUT_SECS {
        add(
            "decode",
            json!({ "timeout_secs": MAX_TIMEOUT_SECS }),
            "the time ran out before everything was tried",
        );
    }
    if had_crib {
        add(
            "decode",
            json!({}),
            "without `regex`: nothing matched it, so it may be wrong",
        );
    } else if is_letters(input) && !report.skipped.is_empty() {
        add(
            "decode",
            json!({ "regex": "(?i)WORD" }),
            "WORD = one of 5+ letters that you expect in the plaintext: also tries pairs of ciphers",
        );
        let skips_reverse = report.skipped.iter().any(|(first, _)| *first == "Reverse");
        if skips_reverse && best.is_none_or(|miss| !miss.evidence.backwards) {
            if is_short(input) {
                let reversed: String = input.chars().rev().collect();
                let why = "the text turned round: tries every cipher behind Reverse";
                add("decode", json!({ "text": reversed }), why);
            } else {
                let why = "then `decode` its output: tries every cipher behind Reverse";
                add("decode_with", json!({ "decoder": "reverse" }), why);
            }
        }
    }
    if steps.is_empty() && !can_be_hash {
        steps.push(NextStep {
            tool: "identify".to_string(),
            arguments: json!({}),
            why: "says what kind of string it is".to_string(),
        });
    }
    steps.truncate(3);
    steps
}
