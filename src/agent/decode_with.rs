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

use super::english::Reading;
use super::flags::{flags, Flag};
use super::DetectionOutput;
use crate::decoders::freedom::log10_keys;
use crate::decoders::porta_decoder;
use crate::{Candidate, CrackResult, Decoded, Decoder, HashCandidate};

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
    /// The decoder gave candidates, but the plaintext check rejected them all: see the `score`
    /// of each.
    NoPlaintext,
    /// The decoder gave nothing, usually because the text isn't in its format. For the
    /// `hash` decoder, no word in its wordlist has this hash: see `hash_candidates`.
    NoCandidates,
}

/// Result of the `decode_with` tool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct DecodeWithOutput {
    /// The decoder that ran, by name, as `list_decoders` and `decode` paths show it.
    pub decoder: String,
    /// `plaintext_found`, `no_plaintext` or `no_candidates`.
    pub status: DecodeWithStatus,
    /// The decodings, the one that passed the plaintext check first and the others by their
    /// `score`. Without a key, a decoder whose check accepts a decoding returns only that one.
    /// Otherwise it returns every one it has, unfiltered: all 25 Caesar shifts, say, or the best
    /// few keys of crackers with many keys, however bad.
    pub candidates: Vec<CandidateOutput>,
    /// How many candidates the decoder returned. More than are listed if some were left out
    /// to keep the result to 100 candidates and 65536 characters of text (as JSON writes it,
    /// so an escaped control character such as `\u0001` counts as 6).
    pub total_candidates: usize,
    /// Every hash type the text can be, the common ones first, whether or not the hash was
    /// cracked. Only from the `hash` decoder; left out if there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hash_candidates: Vec<HashCandidate>,
    /// A picture of the steps in `history` and this one, as an SVG file. Left out if there
    /// are no candidates or `include_svg` is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub svg: Option<String>,
}

/// One decoding of the text.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct CandidateOutput {
    /// The decoded text.
    pub text: String,
    /// Whether `text` was cut short to keep the result to 65536 characters of text.
    pub truncated: bool,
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
    /// What the plaintext check found. Null unless `is_plaintext` is true.
    pub detection: Option<DetectionOutput>,
    /// What the text contains that you should know before using it, as `decode` lists it:
    /// `instruction_to_model`, `secret`, `shell_command`, `url`, `ip_address`.
    #[serde(default)]
    pub flags: Vec<Flag>,
}

impl DecodeWithOutput {
    /// Converts what [`crate::decode_with`] returned: every candidate, uncut.
    pub fn from_decoded(decoded: Decoded) -> Self {
        let status = if decoded.plaintext().is_some() {
            DecodeWithStatus::PlaintextFound
        } else if decoded.is_empty() {
            DecodeWithStatus::NoCandidates
        } else {
            DecodeWithStatus::NoPlaintext
        };
        let total_candidates = decoded.candidates.len();
        let from_candidate = |candidate| {
            CandidateOutput::new(candidate, (!decoded.with_key).then_some(decoded.decoder))
        };
        let candidates = decoded.candidates.into_iter().map(from_candidate);
        let mut candidates: Vec<CandidateOutput> = candidates.collect();
        // Stable, so equals keep the decoder's order
        candidates.sort_by(|a, b| b.rank().total_cmp(&a.rank()));
        Self {
            decoder: decoded.decoder.to_string(),
            status,
            candidates,
            total_candidates,
            hash_candidates: decoded.hash_candidates,
            svg: None,
        }
    }
}

impl CandidateOutput {
    /// What the candidates are sorted by, the largest first.
    fn rank(&self) -> f64 {
        if self.is_plaintext {
            2.0
        } else {
            self.score.unwrap_or(0.0)
        }
    }

    /// `candidate`, which the cracker called `cracked_by` chose the key of, if one did.
    fn new(candidate: Candidate, cracked_by: Option<&'static str>) -> Self {
        let log10_keys = cracked_by.map_or(0.0, |decoder| {
            if let ("Porta", Some(key)) = (decoder, &candidate.key) {
                return porta_decoder::log10_keys(key);
            }
            let mut step = CrackResult::new(&Decoder::default(), candidate.text.clone());
            step.decoder = decoder;
            step.key.clone_from(&candidate.key);
            log10_keys(&step)
        });
        let reading = Reading::of(&candidate.text, log10_keys);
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
            key: candidate.key,
        }
    }
}
