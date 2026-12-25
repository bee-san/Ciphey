//! How English a text reads, in either direction: what the answers say about texts that no check
//! accepted, so that their caller sees which of them are nearly right.

use super::not_found::{cut, is_letters};
use super::round2;
use crate::checkers::english::known_share;
use crate::searchers::near_misses::{Evidence, MIN_EVIDENCE};

/// Known words are only looked for in this many characters at the start.
const MAX_WORD_CHARS: usize = 1000;

/// How English a text reads.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Reading {
    /// How English its letters are for the number of keys tried, from 0 (chance) to 1 (like a
    /// sentence). `None` if it has too few letters to tell.
    pub(super) score: Option<f64>,
    /// The share of its letters that are in known English words, if it has a score above 0.
    pub(super) known_words: Option<f64>,
    /// The text turned round and cut to 120 characters, if that is how it makes sense.
    pub(super) reversed: Option<String>,
}

impl Reading {
    /// How English `text` is, one of `10^log10_keys` readings of the same ciphertext.
    pub(super) fn of(text: &str, log10_keys: f64) -> Reading {
        let mut reading = Reading {
            score: is_letters(text).then_some(0.0),
            known_words: None,
            reversed: None,
        };
        let evidence = Evidence::of(text).map(|evidence| Evidence {
            log10: evidence.log10 - log10_keys,
            ..evidence
        });
        let Some(evidence) = evidence.filter(|evidence| evidence.score() > 0.0) else {
            return reading;
        };
        reading.score = Some(round2(evidence.score()));
        let words: String = if evidence.backwards {
            text.chars().rev().take(MAX_WORD_CHARS).collect()
        } else {
            text.chars().take(MAX_WORD_CHARS).collect()
        };
        reading.known_words = Some(round2(known_share(&words)));
        if evidence.backwards && evidence.log10 >= MIN_EVIDENCE {
            reading.reversed = Some(cut(text.chars().rev()));
        }
        reading
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAINTEXT: &str = "whatarethenamesofkiryuschikcenandichibanscrawfish";

    #[test]
    fn sentences_score_higher_than_gibberish() {
        let sentence = Reading::of("The names of the brothers were on the door.", 0.0);
        assert!(sentence.score > Some(0.8), "{sentence:?}");
        assert_eq!(sentence.known_words, Some(1.0));
        assert_eq!(sentence.reversed, None);
        // Made of the letter pairs of English
        let gibberish = "borilearofe s me dan arom sthe and imm mancthan tosens";
        let gibberish = Reading::of(gibberish, 0.0);
        assert!(gibberish.score > Some(0.2), "{gibberish:?}");
        assert!(gibberish.known_words < Some(0.7), "{gibberish:?}");
        let random = Reading::of("qzxjvkwpfmdhgtlbnrcysa", 0.0);
        assert_eq!((random.score, random.known_words), (Some(0.0), None));
        // Nothing to tell by
        for text in [
            "",
            "hi mom",
            "192.168.0.1",
            "5f4dcc3b5aa765d61d8327deb882cf99",
        ] {
            assert_eq!(Reading::of(text, 0.0).score, None, "{text}");
        }
    }

    #[test]
    fn keys_count_against_a_reading() {
        let score = |log10_keys| Reading::of(PLAINTEXT, log10_keys).score;
        assert!(score(0.0) > score(2.5) && score(2.5) > Some(0.0));
        assert_eq!(score(26.6), Some(0.0));
    }

    #[test]
    fn text_that_reads_backwards_is_turned_round() {
        let text: String = PLAINTEXT.chars().rev().collect();
        let backwards = Reading::of(&text, 2.5);
        assert_eq!(backwards.reversed.as_deref(), Some(PLAINTEXT));
        let forwards = Reading::of(PLAINTEXT, 2.5);
        assert_eq!(forwards.reversed, None);
        assert_eq!(forwards.score, backwards.score);
        assert_eq!(forwards.known_words, backwards.known_words);
        let long = Reading::of(&text.repeat(3), 0.0).reversed.unwrap();
        assert!(long.ends_with('…') && long.chars().count() == 121, "{long}");
    }
}
