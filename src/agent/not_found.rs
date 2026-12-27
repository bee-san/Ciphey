//! What an answer says when the search found nothing, so that the caller knows what to try next:
//! the readings that came near, why the search stopped, what it left out and which calls may help.
//!
//! ```
//! use ciphey::search::{Search, SearchOptions};
//!
//! // Random letters
//! let answer = Search::new("qzxjvkwpfmdhgtlbnrcysa", SearchOptions::default())?.into_answer();
//! assert_eq!(answer.plaintext, None);
//! assert!(answer.stopped_because.is_some());
//! assert!(answer.near_misses.is_empty());
//! assert!(answer.next_steps.iter().any(|step| step.tool == "decode"));
//! # Ok::<(), ciphey::CipheyError>(())
//! ```

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{capped, round2, MAX_STEP_OUTPUT_CHARS};
use crate::checkers::english::known_share;
use crate::config::get_config;
use crate::decoders::freedom::SUBSTITUTION;
use crate::decoders::{outer_layers, tokens};
use crate::searchers::near_misses::{self, CribMatch, Ending, Evidence};
use crate::CrackResult;
use crate::SearchReport;

/// The most characters of a near miss that an answer has.
const MAX_TEXT_CHARS: usize = 120;

/// The most characters that the texts of all near misses have between them, which keeps the
/// report to about 400 tokens. The first near miss is always there.
const MAX_ALL_TEXT_CHARS: usize = 360;

/// The most characters of the best text that the crib matched. It may well be the answer, so there is
/// more of it.
const MAX_CRIB_MATCH_CHARS: usize = 1_000;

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

/// A reading that Ciphey REJECTED: it has some English in it, or the crib matches it, but not enough
/// to be an answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct NearMiss {
    /// The rejected text, cut to 120 characters. The first one that the crib matches has up to 1,000.
    pub text: String,
    /// True if the `regex` crib matches it. Nothing else speaks for it, and a crib this short or
    /// common is found in random text as well.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub matches_crib: bool,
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

/// The outer layers of a text whose inside Ciphey couldn't read. They are certain, but what is left
/// isn't a plaintext. Or a token (a JSON Web Token, a Chrome origin trial token) and its contents,
/// which can be read, but don't have the `regex` in them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct OuterLayers {
    /// The decoders that take them off, in order.
    pub path: Vec<NearMissStep>,
    /// What is left, still encrypted or encoded, or the token's contents. Cut to 4,096 characters.
    pub text: String,
    /// Whether `text` was cut.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// All that in a sentence or two, and why it is certain.
    pub explanation: String,
}

/// The outer layers in `report`, for an answer.
pub(super) fn outer_layers(report: &SearchReport) -> Option<OuterLayers> {
    report.outer_layers.as_ref().map(OuterLayers::new)
}

impl OuterLayers {
    /// `layers` as an answer has them.
    fn new(layers: &outer_layers::OuterLayers) -> OuterLayers {
        let (text, truncated) = capped(&layers.text, MAX_STEP_OUTPUT_CHARS);
        let names: Vec<&str> = layers.path.iter().map(|step| step.decoder).collect();
        let last = layers.path.last();
        if let Some(token) = last.filter(|step| tokens::is_reader(step.decoder)) {
            let explanation = token_explanation(token.decoder, get_config().regex.is_some());
            return OuterLayers {
                path: steps(&layers.path),
                text,
                truncated,
                explanation,
            };
        }
        let why = layers.certainty.explanation();
        let repaired = match last.and_then(|step| step.key.as_deref()) {
            Some(key) => format!(" Characters were missing ({key})."),
            None => String::new(),
        };
        OuterLayers {
            path: steps(&layers.path),
            text,
            truncated,
            explanation: format!(
                "The outer layers are certain: {}. After that, {why}.{repaired} What is inside is still \
                 encrypted or encoded, and Ciphey couldn't read it.",
                names.join(", then ")
            ),
        }
    }
}

/// What to say about the contents of a token that `decoder` read, which aren't the answer.
fn token_explanation(decoder: &str, had_crib: bool) -> String {
    let name = match decoder {
        tokens::JWT => "a JSON Web Token",
        _ => "a Chrome origin trial token",
    };
    let crib = if had_crib {
        " The `regex` crib isn't in them."
    } else {
        ""
    };
    format!("This is {name}, and these are its contents.{crib}")
}

/// `path` as `verify` takes it.
fn steps(path: &[CrackResult]) -> Vec<NearMissStep> {
    path.iter()
        .map(|step| NearMissStep {
            decoder: step.decoder.to_string(),
            key: step.key.clone(),
        })
        .collect()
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

/// The near misses in `report`, for an answer: those that the crib matches first.
pub(super) fn near_misses(report: &SearchReport) -> Vec<NearMiss> {
    let matches = report.crib_matches.iter().enumerate();
    let mut found: Vec<NearMiss> = matches
        .map(|(index, found)| crib_match(found, index))
        .collect();
    let mut chars = 0;
    let misses = report.near_misses.iter().map(near_miss);
    let misses = misses
        .enumerate()
        .take_while(|(index, miss)| {
            chars += miss.text.chars().count();
            chars += miss
                .reversed
                .as_ref()
                .map_or(0, |text| text.chars().count());
            *index == 0 || chars <= MAX_ALL_TEXT_CHARS
        })
        .map(|(_, miss)| miss);
    found.extend(misses);
    found
}

/// `found`, the text at `index` of those that the crib matched, as an answer has it.
fn crib_match(found: &CribMatch, index: usize) -> NearMiss {
    let most = if index == 0 {
        MAX_CRIB_MATCH_CHARS
    } else {
        MAX_TEXT_CHARS
    };
    let one_in = 10f64.powf(-found.weight.log10_chance).round();
    NearMiss {
        text: cut_to(most, found.text.chars()),
        matches_crib: true,
        reads_backwards: false,
        reversed: None,
        path: steps(&found.path),
        score: Evidence::of(&found.text).map_or(0.0, |evidence| round2(evidence.score())),
        rejected_because: format!(
            "the crib is all that speaks for it: one in {one_in} random texts of this length \
             matches it, and a search goes through many more"
        ),
    }
}

/// `miss` as an answer has it.
fn near_miss(miss: &near_misses::NearMiss) -> NearMiss {
    let backwards = miss.evidence.backwards;
    let reversed = backwards.then(|| cut(miss.text.chars().rev()));
    NearMiss {
        text: cut(miss.text.chars()),
        matches_crib: false,
        reads_backwards: backwards,
        reversed,
        path: steps(&miss.path),
        score: round2(miss.evidence.score()),
        rejected_because: rejected_because(miss),
    }
}

/// Why `miss` isn't an answer. The share of known words is what tells a sentence from letters that
/// only look like one: it is 100% for each of 2,000 sentences without spaces, and about 50% for
/// text made of the letter pairs of English.
fn rejected_because(miss: &near_misses::NearMiss) -> String {
    let known = if miss.evidence.backwards {
        known_share(&miss.text.chars().rev().collect::<String>())
    } else {
        known_share(&miss.text)
    };
    let known = (known * 100.0).round();
    let last = miss.path.last().map(|step| step.decoder);
    if last == Some(SUBSTITUTION) && !miss.evidence.backwards {
        return "it is a guess: other substitution keys make as much sense of so few letters"
            .to_string();
    }
    match (miss.evidence.backwards, known < 100.0) {
        (true, true) => {
            format!("it reads backwards, and known English words are only {known}% of `reversed`")
        }
        (true, false) => "it reads backwards".to_string(),
        (false, true) => format!("known English words are only {known}% of it"),
        (false, false) => {
            "so many readings were tried that some have English words by chance".to_string()
        }
    }
}

/// The first [`MAX_TEXT_CHARS`] of `chars`, and `…` if there are more.
pub(super) fn cut(chars: impl Iterator<Item = char>) -> String {
    cut_to(MAX_TEXT_CHARS, chars)
}

/// The first `most` of `chars`, and `…` if there are more.
fn cut_to(most: usize, chars: impl Iterator<Item = char>) -> String {
    let mut chars = chars.peekable();
    let mut text: String = chars.by_ref().take(most).collect();
    if chars.peek().is_some() {
        text.push('…');
    }
    text
}

/// Whether `text` looks like the output of a cipher on letters: ten letters or more, and at least
/// half of its characters.
pub(super) fn is_letters(text: &str) -> bool {
    let letters = text.chars().filter(char::is_ascii_alphabetic).count();
    letters >= 10 && letters * 2 >= text.chars().filter(|c| !c.is_whitespace()).count()
}

/// What the search left out of its paths for `input`, in a line.
pub(super) fn skipped(report: &SearchReport, input: &str) -> Option<String> {
    let pairs: Vec<String> = report
        .skipped
        .iter()
        .take(2)
        .map(|(first, second)| format!("{first} > {second}"))
        .collect();
    if pairs.is_empty() || !is_letters(input) {
        return None;
    }
    Some(format!(
        "pairs of ciphers such as {}: tried only with a `regex` crib",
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
            "turns the first near miss round: an answer makes sense as a whole when you read it",
        );
    }
    if report.ending == Some(Ending::TimedOut) && timeout_secs < MAX_TIMEOUT_SECS {
        add(
            "decode",
            json!({ "timeout_secs": MAX_TIMEOUT_SECS }),
            "the time ran out before everything was tried",
        );
    }
    if !report.crib_matches.is_empty() {
        add(
            "decode",
            json!({ "regex": "(?i)LONGER CRIB" }),
            "only with more of the plaintext than now, 5+ letters: this `regex` is found in random \
             text too",
        );
    } else if had_crib {
        add(
            "decode",
            json!({}),
            "without `regex`: nothing matched it, so it may be wrong",
        );
    } else if is_letters(input) && !report.skipped.is_empty() {
        add(
            "decode",
            json!({ "regex": "(?i)WORD" }),
            "only with a WORD you know is in it (a name, 5+ letters): also tries more pairs of ciphers, \
             and finds common words like `the` anywhere",
        );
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::{DecodeOutput, DecodeStatus};
    use crate::{CrackResult, Decoder};
    use std::time::Duration;

    const INPUT: &str = "zoybkgpeotgfyzeydtgtcewyzeomipywbsocugtczncpgngzk";
    const BACKWARDS: &str = "hsifwarcsnabihcidnaneckihcsuyrikfosemanehteratahw";
    const PLAINTEXT: &str = "whatarethenamesofkiryuschikcenandichibanscrawfish";

    /// A near miss that the decoder `name` made with `key`.
    fn miss(text: &str, name: &'static str, key: &str) -> near_misses::NearMiss {
        let mut step = CrackResult::new(&Decoder::default(), String::new());
        step.decoder = name;
        step.key = Some(key.to_string());
        near_misses::NearMiss::new(text, &[], || step, 0.0).unwrap()
    }

    fn report(near_misses: Vec<near_misses::NearMiss>) -> SearchReport {
        SearchReport {
            ending: Some(Ending::Finished),
            elapsed: Duration::from_millis(1_640),
            near_misses,
            crib_matches: vec![],
            outer_layers: None,
            skipped: vec![
                ("Vigenere", "Columnar Transposition"),
                ("railfence", "Playfair"),
            ],
        }
    }

    #[test]
    fn a_near_miss_says_why_it_was_rejected() {
        let found = near_misses(&report(vec![
            miss(BACKWARDS, "Affine", "a=25, b=6"),
            miss("the xames of qhe broxhers in thz house", "caesar", "3"),
        ]));
        let first = &found[0];
        assert!(first.reads_backwards);
        assert_eq!(first.text, BACKWARDS);
        assert_eq!(first.reversed.as_deref(), Some(PLAINTEXT));
        assert_eq!(first.path[0].decoder, "Affine");
        assert_eq!(first.path[0].key.as_deref(), Some("a=25, b=6"));
        assert!((0.1..1.0).contains(&first.score), "{}", first.score);
        // `kiryuschikcen` isn't a known word
        let reason = &first.rejected_because;
        assert!(reason.starts_with("it reads backwards, and"), "{reason}");
        let second = &found[1];
        assert!(!second.reads_backwards && second.reversed.is_none());
        let reason = &second.rejected_because;
        assert!(
            reason.starts_with("known English words are only"),
            "{reason}"
        );
        let sentence = "the names of the brothers were on the door";
        let backwards: String = sentence.chars().rev().collect();
        let reason = |text| rejected_because(&miss(text, "caesar", "3"));
        assert_eq!(reason(&backwards), "it reads backwards");
        assert!(reason(sentence).starts_with("so many readings"));
        let guess = rejected_because(&miss(sentence, SUBSTITUTION, "ZEBRASCDFGHIJKLMNOPQTUVWXY"));
        assert!(guess.starts_with("it is a guess"), "{guess}");
    }

    #[test]
    fn long_near_misses_are_cut() {
        let long = "the names of the brothers were on the door of the house ".repeat(4);
        let misses = ["Affine", "caesar", "rot47", "atbash"].map(|name| miss(&long, name, ""));
        let found = near_misses(&report(misses.to_vec()));
        assert_eq!(found[0].text.chars().count(), MAX_TEXT_CHARS + 1);
        assert!(found[0].text.ends_with('…'));
        assert!(found.len() < 4, "{}", found.len());
    }

    /// The tools and arguments of the next steps for `input`.
    fn steps(report: &SearchReport, input: &str, had_crib: bool) -> Vec<(String, Value)> {
        let steps = next_steps(report, input, had_crib, false, 10).into_iter();
        steps.map(|step| (step.tool, step.arguments)).collect()
    }

    #[test]
    fn next_steps_follow_from_what_the_search_did() {
        let crib = ("decode".to_string(), json!({ "regex": "(?i)WORD" }));
        let near = report(vec![miss(BACKWARDS, "Affine", "a=25, b=6")]);
        let check = json!({ "decoder": "reverse", "text": BACKWARDS });
        let expected = [("decode_with".to_string(), check), crib.clone()];
        assert_eq!(steps(&near, INPUT, false), expected);
        assert_eq!(steps(&report(vec![]), INPUT, false), [crib]);

        let timed_out = SearchReport {
            ending: Some(Ending::TimedOut),
            ..report(vec![])
        };
        let first = &steps(&timed_out, INPUT, false)[0];
        assert_eq!(first.1, json!({ "timeout_secs": 30 }));

        // The crib may be wrong
        let nothing_skipped = SearchReport {
            skipped: vec![],
            ..report(vec![])
        };
        let expected = [("decode".to_string(), json!({}))];
        assert_eq!(steps(&nothing_skipped, INPUT, true), expected);

        // Ciphers on letters have nothing to do with it
        let digits = "4961120871966029";
        let expected = [("identify".to_string(), json!({}))];
        assert_eq!(steps(&report(vec![]), digits, false), expected);
        assert!(next_steps(&report(vec![]), digits, false, true, 10).is_empty());
        assert_eq!(skipped(&report(vec![]), digits), None);
    }

    #[test]
    fn an_alphabet_leaves_nothing_to_try() {
        let near = report(vec![miss(BACKWARDS, "Affine", "a=25, b=6")]);
        let empty = DecodeOutput::without_plaintext(DecodeStatus::NotFound, 10);
        // From Discord
        let text = "Jf2Pk7UqCZvHe1Nj6TpBYuGdzMi5SoAXtFcyLh4Rn9WsEbxKg3Qm8VrDaw";
        let answer = empty.clone().or_report(&near, text);
        assert_eq!(answer.alphabet.as_ref().unwrap().encoding, "Base58");
        assert_eq!(answer.stopped_because, Some(StoppedBecause::SearchFinished));
        assert!(answer.near_misses.is_empty() && answer.next_steps.is_empty());
        assert_eq!(answer.skipped, None);
        assert_eq!(empty.or_report(&near, INPUT).alphabet, None);
        // A plaintext that was found is the answer
        let decoded = DecodeOutput::without_plaintext(DecodeStatus::Decoded, 10);
        assert_eq!(decoded.or_report(&near, text).alphabet, None);
    }

    #[test]
    fn a_report_is_short_and_only_for_answers_without_a_plaintext() {
        let near = [
            miss(BACKWARDS, "Affine", "a=25, b=6"),
            miss(
                "the xames of qhe broxhers in thz house of cards",
                "caesar",
                "3",
            ),
            miss(
                "whence comest thou qxz and why the haste",
                "railfence",
                "rails=3, offset=1",
            ),
            miss("somewhere over qhe rainxow way up high", "caesar", "5"),
            miss("nevermore said the ravzn to the xad poet", "caesar", "9"),
        ];
        let empty = DecodeOutput::without_plaintext(DecodeStatus::NotFound, 10);
        let answer = empty.clone().or_report(&report(near.to_vec()), INPUT);
        assert_eq!(answer.stopped_because, Some(StoppedBecause::SearchFinished));
        assert_eq!(answer.elapsed_secs, Some(1.6));
        assert_eq!(answer.near_misses.len(), 5);
        assert!(answer.skipped.is_some() && !answer.next_steps.is_empty());
        let length = |answer: &DecodeOutput| serde_json::to_string(answer).unwrap().len();
        // About 400 tokens
        let added = length(&answer) - length(&empty);
        assert!(added < 1_600, "{added}");
        // It is read back as it was written
        let json = serde_json::to_string(&answer).unwrap();
        assert_eq!(serde_json::from_str::<DecodeOutput>(&json).unwrap(), answer);

        assert_eq!(
            empty.clone().or_report(&SearchReport::default(), INPUT),
            empty
        );
        let decoded = DecodeOutput::without_plaintext(DecodeStatus::Decoded, 10);
        assert_eq!(decoded.clone().or_report(&report(vec![]), INPUT), decoded);
    }
}
