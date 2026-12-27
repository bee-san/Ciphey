//! The answer to "is this plaintext, and what is it?": what the `detect_plaintext` tool of
//! `ciphey-mcp` returns.
//!
//! ```
//! use ciphey::agent::DetectOutput;
//! use ciphey::DetectOptions;
//!
//! let answer = DetectOutput::new("192.168.0.1", &DetectOptions::default());
//! assert!(answer.is_plaintext);
//! let detection = answer.detection.unwrap();
//! assert_eq!(detection.checker, "lemmeknow");
//! assert_eq!(detection.description, "Internet Protocol (IP) Address Version 4");
//!
//! let answer = DetectOutput::new("kcolc xis ta em teem", &DetectOptions::default());
//! assert!(answer.reads_backwards);
//! assert_eq!(answer.reversed.as_deref(), Some("meet me at six clock"));
//! ```

use serde::{Deserialize, Serialize};

use super::english::Reading;
use super::not_found::cut;
use crate::detection::{detect_plaintext, CheckerKind, DetectOptions, Detection};

/// Result of the `detect_plaintext` tool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct DetectOutput {
    /// Whether one of the checkers accepted the text as plaintext.
    pub is_plaintext: bool,
    /// What the checker that accepted the text found. Null if none accepted it.
    pub detection: Option<DetectionOutput>,
    /// True if the text is English from right to left. `is_plaintext` can be true or false then:
    /// without spaces, the English checker accepts some sentences written backwards.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reads_backwards: bool,
    /// The text turned round, cut to 120 characters, if it `reads_backwards`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reversed: Option<String>,
    /// The checkers that ran, in order, such as
    /// `["lemmeknow", "json", "password", "english", "code"]`.
    pub checkers: Vec<String>,
}

impl DetectOutput {
    /// Runs the checks `options` asks for on `text`.
    pub fn new(text: &str, options: &DetectOptions) -> Self {
        let detection = detect_plaintext(text, options);
        let reversed = turned_round(text, detection.is_some(), options);
        Self {
            is_plaintext: detection.is_some(),
            detection: detection.as_ref().map(DetectionOutput::from),
            reads_backwards: reversed.is_some(),
            reversed,
            checkers: options
                .enabled_checkers()
                .map(|kind| kind.id().to_string())
                .collect(),
        }
    }
}

/// `text` turned round and cut to 120 characters, if `options` ask for the English checker and it
/// accepts that. If `text` `is_plaintext` as it is, its letters have to make more sense the other
/// way round too.
fn turned_round(text: &str, is_plaintext: bool, options: &DetectOptions) -> Option<String> {
    let mut checkers = options.enabled_checkers();
    if !checkers.any(|kind| kind == CheckerKind::English) {
        return None;
    }
    if is_plaintext && Reading::of(text, 0.0).reversed.is_none() {
        return None;
    }
    let reversed: String = text.trim().chars().rev().collect();
    let english = options.clone().checkers([CheckerKind::English]);
    detect_plaintext(&reversed, &english).map(|_| cut(reversed.chars()))
}

/// What one of ciphey's plaintext checkers found.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct DetectionOutput {
    /// The checker that accepted the text: `regex` (the crib), `lemmeknow`, `json`,
    /// `password`, `english`, `code`, or, only in `decode_with` results, `jwt_structure` (a
    /// well-formed JSON Web Token, from the JWT decoder) or `hash_match` (a word that has
    /// the hash, from the hash decoder). `hash_shape` is only in results of `decode`: a hash
    /// that an encoding led to.
    pub checker: String,
    /// What the checker took the text for: `Words` for English, the name of the format
    /// LemmeKnow matched, such as `Internet Protocol (IP) Address Version 4`,
    /// `Common Password`, or `Regex matched: <pattern>`.
    pub description: String,
    /// How sure the checker is, from 0 to 1, if it has a measure of it. Only LemmeKnow does:
    /// the rarity of the format it matched, 1 for formats little else matches (an AWS S3
    /// URL), less for broad ones (0.7 for an IP address or a URL, 0.5 for an email address).
    /// Null for the other checkers, which answer yes or no.
    pub confidence: Option<f64>,
}

impl From<&Detection> for DetectionOutput {
    fn from(detection: &Detection) -> Self {
        Self {
            checker: detection.checker.id().to_string(),
            description: detection.description.clone(),
            confidence: detection.confidence.map(tidy_confidence),
        }
    }
}

/// `confidence` as the `f64` with the same shortest decimal form, so that 0.7 is sent as
/// 0.7 and not as 0.699999988079071.
fn tidy_confidence(confidence: f32) -> f64 {
    confidence
        .to_string()
        .parse()
        .unwrap_or_else(|_| f64::from(confidence))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn english_backwards_is_recognised() {
        let detect = |text: &str| DetectOutput::new(text, &DetectOptions::default());
        let reverse = |text: &str| text.chars().rev().collect::<String>();
        for text in [
            "whatarethenamesofkiryuschikcenandichibanscrawfish",
            "The names of the brothers were on the door.",
            "\"Would you not?\" \"Truly, madame, I think so.",
        ] {
            assert!(!detect(text).reads_backwards, "{text}");
            let answer = detect(&reverse(text));
            assert!(answer.reads_backwards, "{text}");
            assert_eq!(answer.reversed.as_deref(), Some(text));
        }
        // Letters that say nothing, the letter pairs of English, and a format
        for text in [
            "qzxjvkwpfmdhgtlbnrcysa",
            "borilearofe s me dan arom sthe and imm mancthan tosens",
            "192.168.0.1",
        ] {
            let answer = detect(&reverse(text));
            assert_eq!((answer.reads_backwards, answer.reversed), (false, None));
        }
        // Nobody asked for English
        let formats = DetectOptions::new().checkers([CheckerKind::LemmeKnow]);
        let text = reverse("The names of the brothers were on the door.");
        assert!(!DetectOutput::new(&text, &formats).reads_backwards);
    }

    #[test]
    fn confidences_keep_their_decimal_form() {
        assert_eq!(tidy_confidence(0.7), 0.7);
        assert_eq!(tidy_confidence(0.5), 0.5);
        assert_eq!(tidy_confidence(1.0), 1.0);
    }
}
