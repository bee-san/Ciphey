//! The answers about single decoders: what the `decode_with` and `list_decoders` tools of
//! `ciphey-mcp` return.
//!
//! ```
//! use ciphey::agent::{DecodeWithOutput, DecodeWithStatus};
//! use ciphey::DecodeOptions;
//!
//! let decoded = ciphey::decode_with("rot13", "Uryyb jbeyq", &DecodeOptions::default())?;
//! let answer = DecodeWithOutput::from_decoded(decoded);
//! assert_eq!(answer.status, DecodeWithStatus::PlaintextFound);
//! assert_eq!(answer.candidates[0].text, "Hello world");
//! assert_eq!(answer.candidates[0].key.as_deref(), Some("13"));
//! # Ok::<(), ciphey::CipheyError>(())
//! ```

use serde::{Deserialize, Serialize};

use std::cmp::Ordering;
use std::collections::HashSet;

use super::english::Reading;
use super::flags::{flags, Flag};
use super::DetectionOutput;
use crate::decoders::evidence::evidence;
use crate::decoders::freedom::{log10_keys, outweighs_chance};
use crate::decoders::porta_decoder;
use crate::detection::CheckerKind;
use crate::{Candidate, CrackResult, Decoded, Decoder, HashCandidate};

/// How much of a text decides its place among candidates with the same `score`.
const RANKED_CHARS: usize = 100;
/// A candidate this many times shorter than the longest one is what a decoder found in a text
/// that isn't in its format. The search drops such texts too.
const REMNANT: usize = 20;

/// Result of the `list_decoders` tool.
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct DecoderList {
    /// Every decoder ciphey has, sorted by `id`.
    pub decoders: Vec<DecoderInfo>,
}

/// A decoder ciphey can apply.
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct DecoderInfo {
    /// What to pass to `decode_with` as `decoder`, such as `base64` or `caesar`.
    pub id: String,
    /// The decoder's name, as `decode` paths and `decode_with` results show it, such as
    /// `Base64` or `caesar`. `decode_with` accepts it too.
    pub name: String,
    /// Other names `decode_with` accepts, such as `b64` or `rot13`.
    pub aliases: Vec<String>,
    /// What the decoder handles.
    pub description: String,
    /// Where to read more.
    pub link: String,
    /// Categories such as `base`, `substitution`, `classic` or `decoder`.
    pub tags: Vec<String>,
    /// The key `decode_with` can decrypt with and how to write it, or null if the decoder
    /// takes no key. Without a key, ciphers are cracked and encodings decoded.
    pub key_format: Option<String>,
    /// A key written that way, such as `a=5, b=8`.
    pub key_example: Option<String>,
}

impl DecoderList {
    /// Every decoder the library can run on its own.
    pub fn all() -> Self {
        Self {
            decoders: crate::list_decoders()
                .iter()
                .map(DecoderInfo::from)
                .collect(),
        }
    }
}

impl From<&crate::DecoderInfo> for DecoderInfo {
    fn from(info: &crate::DecoderInfo) -> Self {
        Self {
            id: info.function.to_string(),
            name: info.name.to_string(),
            aliases: info.aliases.iter().map(|alias| alias.to_string()).collect(),
            description: info.description.to_string(),
            link: info.link.to_string(),
            tags: info.tags.iter().map(|tag| tag.to_string()).collect(),
            key_format: info.key_format.map(str::to_string),
            key_example: info.key_example.map(str::to_string),
        }
    }
}

/// How a `decode_with` call ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
#[serde(rename_all = "snake_case")]
pub enum DecodeWithStatus {
    /// A candidate passed the plaintext check. It comes first.
    PlaintextFound,
    /// There are candidates, but the plaintext check rejected them all: see the `score` of each.
    NoPlaintext,
    /// There are none, usually because the text isn't in the decoder's format. For the
    /// `hash` decoder, no word in its wordlist has this hash: see `hash_candidates`.
    NoCandidates,
}

/// Result of the `decode_with` tool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct DecodeWithOutput {
    /// The decoder that ran, by name, as `list_decoders` and `decode` paths show it. Left out
    /// if several ran: each candidate has its own then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoder: Option<String>,
    /// `plaintext_found`, `no_plaintext` or `no_candidates`.
    pub status: DecodeWithStatus,
    /// The decodings, those that passed the plaintext check first and the others by their
    /// `score`. Without a key, a decoder whose check accepts a decoding returns only that one.
    /// Otherwise it returns every one it has, unfiltered: all 25 Caesar shifts, say, or the best
    /// few keys of crackers with many keys, however bad.
    pub candidates: Vec<CandidateOutput>,
    /// How many candidates there were. More than are listed if some were left out.
    pub total_candidates: usize,
    /// If several decoders ran, those that gave no candidates. The MCP tool leaves them out of an
    /// answer with a plaintext.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub no_candidates_from: Vec<String>,
    /// If several decoders ran, those that couldn't, and why.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed: Vec<FailedDecoder>,
    /// Every hash type the text can be, the common ones first, whether or not the hash was
    /// cracked. Only from the `hash` decoder; left out if there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hash_candidates: Vec<HashCandidate>,
}

/// A decoder that couldn't run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct FailedDecoder {
    /// The decoder's name.
    pub decoder: String,
    /// Why: the key isn't one of its keys, or the time ran out.
    pub error: String,
}

/// One decoding of the text.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct CandidateOutput {
    /// The decoded text.
    pub text: String,
    /// Whether `text` was cut short to keep the result small.
    #[serde(default)]
    pub truncated: bool,
    /// The decoder that gave it, if several ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoder: Option<String>,
    /// True if the input was turned round before it was decoded, a step of its own: `reverse`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub input_reversed: bool,
    /// The key that gave this text, such as the Caesar shift `13`, if the decoder reports
    /// one. A few decoders report other details here: the JWT header, the gzip file name,
    /// the UTF-16 byte order.
    pub key: Option<String>,
    /// Whether ciphey's plaintext checks accept this text.
    pub is_plaintext: bool,
    /// How English the letters are for the number of keys tried, from 0 (chance) to 1 (like a
    /// sentence), the same measure for every decoder. Left out if there are too few letters to
    /// tell. Another encoding or cipher underneath and other languages score 0 too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    /// The share of the letters that are in known English words, if the score is above 0: nearly
    /// 1 for sentences, about 0.5 for letters that only look like English.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_words: Option<f64>,
    /// True if the letters make more sense from right to left.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reads_backwards: bool,
    /// `text` turned round, cut to 120 characters, if it `reads_backwards`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reversed: Option<String>,
    /// What the plaintext check found, if `is_plaintext` is true.
    pub detection: Option<DetectionOutput>,
    /// What the text contains that you should know before using it, as `decode` lists it:
    /// `instruction_to_model`, `secret`, `shell_command`, `url`, `ip_address`.
    #[serde(default)]
    pub flags: Vec<Flag>,
}

/// What a decoder made of a text, for [`DecodeWithOutput::from_runs`].
#[derive(Debug, Clone, PartialEq)]
pub struct DecoderRun {
    /// The decoder's name.
    pub decoder: String,
    /// The text it ran on.
    pub text: String,
    /// Whether that is the caller's text turned round.
    pub input_reversed: bool,
    /// What it made of it, or why it couldn't run.
    pub result: Result<Decoded, String>,
}

impl DecodeWithOutput {
    /// Converts what [`crate::decode_with`] returned: every candidate, uncut.
    pub fn from_decoded(decoded: Decoded) -> Self {
        let decoder = decoded.decoder.to_string();
        let mut output = Self::from_runs(vec![DecoderRun {
            decoder: decoder.clone(),
            text: String::new(),
            input_reversed: false,
            result: Ok(decoded),
        }]);
        for candidate in &mut output.candidates {
            candidate.decoder = None;
        }
        output.no_candidates_from.clear();
        output.decoder = Some(decoder);
        output
    }

    /// One answer for several decoders, or one text read in both directions: every candidate of
    /// all `runs`, uncut, the best first, and each text only once.
    ///
    /// With several runs there are more chances to find English where there is none, so a
    /// plaintext also has to pass the search's rule for that: what a Null cipher picks out of any
    /// text, for example, is only a rejected candidate then.
    ///
    /// ```
    /// use ciphey::agent::{DecodeWithOutput, DecoderRun};
    /// use ciphey::{decode_with, DecodeOptions};
    ///
    /// let runs = ["atbash", "rot13"].map(|decoder| {
    ///     let decoded = decode_with(decoder, "Uryyb jbeyq", &DecodeOptions::default());
    ///     DecoderRun {
    ///         decoder: decoder.to_string(),
    ///         text: "Uryyb jbeyq".to_string(),
    ///         input_reversed: false,
    ///         result: decoded.map_err(|error| error.to_string()),
    ///     }
    /// });
    /// let best = &DecodeWithOutput::from_runs(runs.into()).candidates[0];
    /// assert_eq!(best.text, "Hello world");
    /// assert_eq!(best.decoder.as_deref(), Some("caesar"));
    /// ```
    pub fn from_runs(runs: Vec<DecoderRun>) -> Self {
        // Every run is another chance for letters to look like English
        let log10_runs = (runs.len().max(1) as f64).log10();
        let is_one_of_several = runs.len() > 1;
        let (mut candidates, mut hash_candidates) = (Vec::new(), Vec::new());
        let (mut failed, mut silent) = (Vec::new(), Vec::new());
        for run in runs {
            match run.result {
                Ok(mut decoded) => {
                    if is_one_of_several && !decoded.with_key {
                        reject_chance_finds(&mut decoded, &run.text, run.input_reversed);
                    }
                    if decoded.is_empty() {
                        silent.push(decoded.decoder.to_string());
                    }
                    let cracked_by = (!decoded.with_key).then_some(decoded.decoder);
                    candidates.extend(decoded.candidates.into_iter().map(|candidate| {
                        CandidateOutput {
                            decoder: Some(decoded.decoder.to_string()),
                            input_reversed: run.input_reversed,
                            ..CandidateOutput::new(candidate, cracked_by, log10_runs)
                        }
                    }));
                    if hash_candidates.is_empty() {
                        hash_candidates = decoded.hash_candidates;
                    }
                }
                Err(error) => failed.push(FailedDecoder {
                    decoder: run.decoder,
                    error,
                }),
            }
        }
        let candidates = ranked(candidates);
        let status = match candidates.first() {
            Some(best) if best.is_plaintext => DecodeWithStatus::PlaintextFound,
            Some(_) => DecodeWithStatus::NoPlaintext,
            None => DecodeWithStatus::NoCandidates,
        };
        // A decoder that ran twice is named once, and not at all if one of the runs gave something
        let mut named: HashSet<String> = candidates
            .iter()
            .filter_map(|candidate| candidate.decoder.clone())
            .collect();
        silent.retain(|decoder| named.insert(decoder.clone()));
        failed.dedup();
        Self {
            decoder: None,
            status,
            total_candidates: candidates.len(),
            candidates,
            no_candidates_from: silent,
            failed,
            hash_candidates,
        }
    }
}

/// Takes the detection from the candidates of `decoded` that chance explains, as the search does
/// (see [`outweighs_chance`]). `text` is what the decoder ran on.
fn reject_chance_finds(decoded: &mut Decoded, text: &str, input_reversed: bool) {
    let step = |decoder: &'static str, text: &str, output: &str, key: Option<&String>| {
        let mut step = CrackResult::new(&Decoder::default(), text.to_string());
        step.decoder = decoder;
        step.unencrypted_text = Some(vec![output.to_string()]);
        step.key = key.cloned();
        step
    };
    for candidate in &mut decoded.candidates {
        let found = candidate.detection.as_ref();
        if found.is_none_or(|found| found.checker != CheckerKind::English) {
            continue;
        }
        let mut path = Vec::new();
        if input_reversed {
            path.push(step("Reverse", "", text, None));
        }
        let key = candidate.key.as_ref();
        path.push(step(decoded.decoder, text, &candidate.text, key));
        if !outweighs_chance(&path, &candidate.text) {
            candidate.detection = None;
        }
    }
}

/// `candidates`, the best first, without those that say what a better one says: the same text, or
/// a plaintext from right to left.
fn ranked(candidates: Vec<CandidateOutput>) -> Vec<CandidateOutput> {
    let length = |candidate: &CandidateOutput| candidate.text.chars().count();
    let longest = candidates.iter().map(length).max().unwrap_or_default();
    let mut ranked: Vec<(f64, f64, CandidateOutput)> = candidates
        .into_iter()
        .map(|candidate| {
            let start: String = candidate.text.chars().take(RANKED_CHARS).collect();
            let evidence = if length(&candidate) * REMNANT < longest {
                f64::NEG_INFINITY
            } else {
                evidence(&start)
            };
            (candidate.rank(), evidence, candidate)
        })
        .collect();
    // Stable, so equals keep the decoder's order
    let descending = |a: f64, b: f64| b.total_cmp(&a);
    ranked.sort_by(|a, b| match descending(a.0, b.0) {
        Ordering::Equal => descending(a.1, b.1),
        order => order,
    });
    let mut seen = HashSet::new();
    let mut plaintexts = HashSet::new();
    let mut candidates: Vec<CandidateOutput> = ranked.into_iter().map(|ranked| ranked.2).collect();
    candidates.retain(|candidate| {
        if candidate.is_plaintext {
            plaintexts.insert(candidate.text.chars().rev().collect::<String>());
        } else if plaintexts.contains(&candidate.text) {
            return false;
        }
        seen.insert(candidate.text.clone())
    });
    candidates
}

impl CandidateOutput {
    /// What the candidates are sorted by, the largest first. Those that a check accepted are above
    /// all others, and among them a format or a crib is above English, which goes by its score.
    fn rank(&self) -> f64 {
        let score = self.score.unwrap_or(0.0);
        match &self.detection {
            Some(found) if found.checker == CheckerKind::English.id() => 2.0 + score,
            Some(_) => 4.0,
            None => score,
        }
    }

    /// `candidate`, one of the best of `10^log10_runs` runs. If a cracker chose its key, that is
    /// `cracked_by`.
    fn new(candidate: Candidate, cracked_by: Option<&'static str>, log10_runs: f64) -> Self {
        let log10_keys = cracked_by.map_or(0.0, |decoder| {
            if let ("Porta", Some(key)) = (decoder, &candidate.key) {
                return porta_decoder::log10_keys(key);
            }
            let mut step = CrackResult::new(&Decoder::default(), candidate.text.clone());
            step.decoder = decoder;
            step.key.clone_from(&candidate.key);
            log10_keys(&step)
        });
        let reading = Reading::of(&candidate.text, log10_keys + log10_runs);
        Self {
            is_plaintext: candidate.is_plaintext(),
            score: reading.score,
            known_words: reading.known_words,
            reads_backwards: reading.reversed.is_some(),
            reversed: reading.reversed,
            detection: candidate.detection.as_ref().map(DetectionOutput::from),
            flags: flags(&candidate.text),
            text: candidate.text,
            truncated: false,
            decoder: None,
            input_reversed: false,
            key: candidate.key,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decode_with, DecodeOptions};

    /// Runs `decoders` on `text`, and on `text` turned round if `reversed`.
    fn run(
        decoders: &[&str],
        text: &str,
        options: &DecodeOptions,
        reversed: bool,
    ) -> DecodeWithOutput {
        let turned: String = text.chars().rev().collect();
        let inputs = [(false, text), (true, turned.as_str())];
        let inputs = &inputs[..if reversed { 2 } else { 1 }];
        let runs = decoders.iter().flat_map(|decoder| {
            inputs.iter().map(|&(input_reversed, text)| DecoderRun {
                decoder: decoder.to_string(),
                text: text.to_string(),
                input_reversed,
                result: decode_with(decoder, text, options).map_err(|error| error.to_string()),
            })
        });
        DecodeWithOutput::from_runs(runs.collect())
    }

    const PLAINTEXT: &str = "thebrotherswereonthedoorstepofthehouse";

    #[test]
    fn several_decoders_give_one_ranked_list() {
        let text = "gsvyilgsvihdvivlmgsvwllihgvklugsvslfhv"; // Atbash
        let options = DecodeOptions::default();
        let output = run(
            &["base64", "caesar", "atbash", "hexadecimal"],
            text,
            &options,
            false,
        );
        assert_eq!(output.decoder, None);
        assert_eq!(output.status, DecodeWithStatus::PlaintextFound);
        let best = &output.candidates[0];
        assert_eq!((best.text.as_str(), best.is_plaintext), (PLAINTEXT, true));
        assert_eq!(best.decoder.as_deref(), Some("atbash"));
        // Caesar's shifts are still there, below it
        assert!(output.total_candidates > 20, "{}", output.total_candidates);
        assert!(output.candidates[1..].iter().all(|c| !c.is_plaintext));
        assert_eq!(output.no_candidates_from, ["Base64"]);
        // The two hexadecimal digits in the text give a letter, which is the last thing to read
        let last = output.candidates.last().unwrap();
        assert_eq!(last.decoder.as_deref(), Some("Hexadecimal"));
        assert!(output.failed.is_empty());
    }

    #[test]
    fn texts_are_read_in_both_directions() {
        let text: String = PLAINTEXT.chars().rev().collect();
        let options = DecodeOptions::with_key("0");
        let output = run(&["caesar"], &text, &options, true);
        let best = &output.candidates[0];
        assert_eq!((best.text.as_str(), best.input_reversed), (PLAINTEXT, true));
        // What it gives as it is says the same from right to left
        assert_eq!(output.candidates.len(), 1, "{output:?}");
    }

    #[test]
    fn a_decoder_that_cannot_run_does_not_stop_the_others() {
        let options = DecodeOptions::with_key("LEMON");
        let output = run(&["caesar", "vigenere"], "Lxfopv ef rnhr", &options, false);
        assert_eq!(output.candidates[0].text, "Attack at dawn");
        assert_eq!(output.failed.len(), 1);
        assert_eq!(output.failed[0].decoder, "caesar");
        assert!(
            output.failed[0].error.contains("whole number"),
            "{output:?}"
        );
    }

    #[test]
    fn what_chance_explains_is_no_plaintext_of_several_decoders() {
        // Letters that a Null cipher picks out of words that hide nothing
        let text = "yes these ideas evoke the ironic new temporary alarm reports";
        let options = DecodeOptions::default();
        let alone = run(&["null_cipher"], text, &options, false);
        assert_eq!(alone.status, DecodeWithStatus::PlaintextFound, "{alone:?}");
        let output = run(&["null_cipher", "base64"], text, &options, false);
        assert_eq!(output.status, DecodeWithStatus::NoPlaintext);
        assert_eq!(output.candidates[0].text, "YTIETINTAR", "{output:?}");
        assert_eq!(output.candidates[0].detection, None);
    }

    #[test]
    fn candidates_too_short_for_a_score_are_ranked_too() {
        // No check takes a word this short in a list of shifts
        let output = run(&["caesar"], "gdqfh", &DecodeOptions::default(), false);
        let place = output.candidates.iter().position(|c| c.text == "dance");
        assert!(place < Some(3), "{place:?} in {output:?}");
    }

    #[test]
    fn one_decoder_is_named_once() {
        let decoded = decode_with("caesar", "xqzjv kplmw", &DecodeOptions::default()).unwrap();
        let output = DecodeWithOutput::from_decoded(decoded);
        assert_eq!(output.decoder.as_deref(), Some("caesar"));
        assert_eq!(output.candidates.len(), 25);
        assert!(output.candidates.iter().all(|c| c.decoder.is_none()));
        let decoded = decode_with("base64", "!!!", &DecodeOptions::default()).unwrap();
        let output = DecodeWithOutput::from_decoded(decoded);
        assert_eq!(output.status, DecodeWithStatus::NoCandidates);
        assert!(output.no_candidates_from.is_empty());
    }
}
