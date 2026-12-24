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
//! ```

use serde::{Deserialize, Serialize};

use crate::detection::{detect_plaintext, DetectOptions, Detection};

/// Result of the `detect_plaintext` tool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct DetectOutput {
    /// Whether one of the checkers accepted the text as plaintext.
    pub is_plaintext: bool,
    /// What the checker that accepted the text found. Null if none accepted it.
    pub detection: Option<DetectionOutput>,
    /// The checkers that ran, in order, such as
    /// `["lemmeknow", "json", "password", "english", "code"]`.
    pub checkers: Vec<String>,
}

impl DetectOutput {
    /// Runs the checks `options` asks for on `text`.
    pub fn new(text: &str, options: &DetectOptions) -> Self {
        let detection = detect_plaintext(text, options);
        Self {
            is_plaintext: detection.is_some(),
            detection: detection.as_ref().map(DetectionOutput::from),
            checkers: options
                .enabled_checkers()
                .map(|kind| kind.id().to_string())
                .collect(),
        }
    }
}

/// What one of ciphey's plaintext checkers found.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct DetectionOutput {
    /// The checker that accepted the text: `regex` (the crib), `lemmeknow`, `json`,
    /// `password`, `english`, `code`, or, only in `decode_with` results, `jwt_structure` (a
    /// well-formed JSON Web Token, from the JWT decoder) or `hash_match` (a word that has
    /// the hash, from the hash decoder).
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
    use super::tidy_confidence;

    #[test]
    fn confidences_keep_their_decimal_form() {
        assert_eq!(tidy_confidence(0.7), 0.7);
        assert_eq!(tidy_confidence(0.5), 0.5);
        assert_eq!(tidy_confidence(1.0), 1.0);
    }
}
