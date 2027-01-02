//! What Ciphey says when it finds nothing is never a plaintext.
//!
//! Python Ciphey returned the string `Failed to crack` in place of a plaintext, and the Discord
//! bot of the time showed it as "The plaintext is: Failed to crack". The checkers would do the
//! same with it, since it is good English. Only the whole messages are rejected: a text
//! that has one in it (`Failed to crack the safe`) is a text like any other.

/// What the command prints when it finds nothing.
pub(crate) const FAILED_TO_DECODE: &str = "⛔️ ciphey has failed to decode the text.\nIf you want more help, please ask in #coded-messages in our Discord https://characterdictionary.tokyo/discord";

/// The messages, as Ciphey and the Discord bot write them.
const FAILURE_MESSAGES: &[&str] = &[
    // Python Ciphey, up to 5.14
    "Failed to crack",
    // The command: all of it, and its first line with and without the sign
    FAILED_TO_DECODE,
    "⛔️ ciphey has failed to decode the text.",
    "ciphey has failed to decode the text.",
    // The Discord bot until December 2026: `$ciphey` and `$ares`
    "😭 Error: Your text could not be decoded",
    "Error: Your text could not be decoded",
    "Your text could not be decoded",
    "Sadly your text could not be decoded 🙈",
    "Sadly your text could not be decoded",
];

/// Whether `text` is one of the [`FAILURE_MESSAGES`] and nothing else. Whitespace and double
/// quotes around it don't count: the bot got the message as a JSON string.
pub(crate) fn is_failure_message(text: &str) -> bool {
    let text = text.trim_matches(|c: char| c == '"' || c.is_whitespace());
    FAILURE_MESSAGES.contains(&text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkers::{
        athena::Athena,
        checker_type::{Check, Checker},
        english::EnglishChecker,
        wait_athena::WaitAthena,
    };
    use crate::detection::is_plaintext;
    use gibberish_or_not::Sensitivity;

    #[test]
    fn no_checker_accepts_a_failure_message() {
        for message in FAILURE_MESSAGES {
            for text in [
                message.to_string(),
                format!("\"{message}\""),
                format!("  {message}\r\n"),
            ] {
                assert!(is_failure_message(&text), "{text:?}");
                assert!(!is_plaintext(&text), "{text:?}");
                for sensitivity in [Sensitivity::Low, Sensitivity::Medium, Sensitivity::High] {
                    let english = Checker::<EnglishChecker>::new().with_sensitivity(sensitivity);
                    let athena = Checker::<Athena>::new().with_sensitivity(sensitivity);
                    let wait_athena = Checker::<WaitAthena>::new().with_sensitivity(sensitivity);
                    assert!(!english.check(&text).is_identified, "{text:?}");
                    assert!(!athena.check(&text).is_identified, "{text:?}");
                    assert!(!wait_athena.check(&text).is_identified, "{text:?}");
                }
            }
        }
    }

    #[test]
    fn a_text_with_a_failure_message_in_it_is_a_text() {
        for text in [
            "Failed to crack the safe",
            "They failed to crack the code before midnight",
            "Your text could not be decoded because the key was wrong",
        ] {
            assert!(!is_failure_message(text), "{text:?}");
            assert!(is_plaintext(text), "{text:?}");
        }
        for text in ["", " ", "\"", "\"\"", "Failed", "Failed to", "🙈"] {
            assert!(!is_failure_message(text), "{text:?}");
        }
    }
}
