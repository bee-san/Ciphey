//! Decode character codes written in a base that has no decoder of its own: base 3
//! (ternary), 4 to 7, 9, 11 to 15 and 17 to 36. `10212 10202 11000 11000 11010` is `hello`
//! in base 3 and `404 401 413 413 421` is `hello` in base 5.
//!
//! Binary, octal, decimal and hexadecimal are left to the decoders for those bases.
//!
//! The codes are separated by whitespace, `,`, `;` or `:`, the delimiters CyberChef's
//! `To Charcode` writes. Digits above 9 are letters in either case, as in JavaScript's
//! `toString(36)` and Python's `int(x, 36)`. The base isn't known, so every base in which all
//! the codes are printable ASCII (32 to 126) is a candidate. The value of a code grows with
//! the base, so these are always a run of neighbouring bases, and usually only one or two of
//! them: a space has the lowest code there is, and `x`, `y` and `z` nearly the highest.
//!
//! References: [CyberChef From Charcode](https://gchq.github.io/CyberChef/#recipe=From_Charcode('Space',3))
//! and [dCode Ternary Code](https://www.dcode.fr/ternary-code).
//!
//! ```
//! use ciphey::checkers::{
//!     athena::Athena,
//!     checker_type::{Check, Checker},
//!     CheckerTypes,
//! };
//! use ciphey::decoders::base_n_decoder::BaseNDecoder;
//! use ciphey::decoders::interface::{Crack, Decoder};
//!
//! let decoder = Decoder::<BaseNDecoder>::new();
//! let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
//!
//! let result = decoder.crack(
//!     "10212 10202 11000 11000 11010 1012 11102 11010 11020 11000 10201",
//!     &checker,
//! );
//! assert!(result.success);
//! assert_eq!(result.unencrypted_text.unwrap()[0], "hello world");
//! assert_eq!(result.key.unwrap(), "base 3");
//! ```

use crate::checkers::CheckerTypes;
use crate::decoders::interface::check_string_success;
use crate::storage::ngrams::bigram_fitness;

use super::crack_results::CrackResult;
use super::interface::Crack;
use super::interface::Decoder;

use log::{debug, trace};

/// The bases that have their own decoders: Binary, Octal, Decimal and Hexadecimal
const COVERED_BASES: [u32; 4] = [2, 8, 10, 16];

/// The largest base with a digit for every value: `0` to `9`, then `a` to `z`
const MAX_BASE: u32 = 36;

/// The longest code read. `~` (126) is `11200` in base 3, and a leading zero makes it a
/// six-trit tryte. Six digits fit in a `u32` in every base.
const MAX_DIGITS: usize = 6;

/// Fewer codes than this are too likely to be something else, like a time (`12:30`).
const MIN_CODES: usize = 3;

/// How many decodings are handed back for the search to explore when none is plaintext
const MAX_RETURNED: usize = 3;

/// Base-N character codes decoder
pub struct BaseNDecoder;

impl Crack for Decoder<BaseNDecoder> {
    fn new() -> Decoder<BaseNDecoder> {
        Decoder {
            name: "Base-N character codes",
            description: "Each character is written as its character code in a base other than 2, 8, 10 or 16, such as base 3 (ternary), where h is 10212. The base, from 3 to 36, is worked out from the text and reported as the key.",
            link: "https://www.dcode.fr/ternary-code",
            tags: vec!["base_n", "ternary", "charcode", "base", "decoder"],
            popularity: 0.3,
            phantom: std::marker::PhantomData,
        }
    }

    /// Decodes `text` in every base that fits it and checks the decodings, the most English
    /// one first. Returns the first one the checker identifies, with its base as the key, or
    /// else the best few for the search to decode further.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying Base-N character codes with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());

        let mut candidates = decode_all_bases(text);
        if candidates.is_empty() {
            debug!("No base reads the text as printable character codes");
            return results;
        }

        let accepted = candidates.iter().find_map(|(base, decoded)| {
            let check = checker.check(decoded);
            check.is_identified.then(|| (*base, decoded.clone(), check))
        });
        if let Some((base, decoded, check)) = accepted {
            results.key = Some(format!("base {base}"));
            results.update_checker(&check);
            results.unencrypted_text = Some(vec![decoded]);
        } else {
            candidates.truncate(MAX_RETURNED);
            let candidates = candidates.into_iter();
            results.set_candidates(
                candidates.map(|(base, decoded)| (decoded, format!("base {base}"))),
            );
        }
        results
    }

    /// Gets all tags for this decoder
    fn get_tags(&self) -> &Vec<&str> {
        &self.tags
    }
    /// Gets the name for the current decoder
    fn get_name(&self) -> &str {
        self.name
    }
    /// Gets the popularity for the current decoder
    fn get_popularity(&self) -> f32 {
        self.popularity
    }
    /// Gets the description for the current decoder
    fn get_description(&self) -> &str {
        self.description
    }
    /// Gets the link for the current decoder
    fn get_link(&self) -> &str {
        self.link
    }
}

/// Every base that reads `text` as printable ASCII and what it reads, sorted by how English
/// the letter pairs look. Decodings with no letter or digit in them are left out.
fn decode_all_bases(text: &str) -> Vec<(u32, String)> {
    let Some((lowest, highest)) = possible_bases(text) else {
        return Vec::new();
    };
    let mut candidates: Vec<(u32, String)> = (lowest..=highest)
        .filter(|base| !COVERED_BASES.contains(base))
        .map(|base| (base, decode(text, base)))
        .filter(|(_, decoded)| {
            decoded.contains(|c: char| c.is_ascii_alphanumeric())
                && check_string_success(decoded, text)
        })
        .collect();
    // Without two letters there is nothing to rank, so those go last. The sort is stable:
    // ties stay in order of base.
    let fitness = |decoded: &str| bigram_fitness(decoded).unwrap_or(f64::NEG_INFINITY);
    candidates.sort_by(|(_, a), (_, b)| fitness(b).total_cmp(&fitness(a)));
    candidates
}

/// The lowest and highest base in which every code in `text` is 32 to 126, or `None` if there
/// is no such base or `text` isn't a list of codes.
///
/// It narrows the range one code at a time and stops at the first code that leaves nothing,
/// without allocating. Words fail on their first letters: `at` is 137 in base 11 already.
fn possible_bases(text: &str) -> Option<(u32, u32)> {
    let (mut lowest, mut highest) = (3, MAX_BASE);
    let mut count = 0;
    for code in codes(text) {
        if code.len() > MAX_DIGITS {
            return None;
        }
        for &digit in code {
            lowest = lowest.max(digit_value(digit)? + 1);
        }
        // A code's value never falls as the base grows, so both ends only move inwards
        while lowest <= highest && code_value(code, lowest) < 32 {
            lowest += 1;
        }
        while lowest <= highest && code_value(code, highest) > 126 {
            highest -= 1;
        }
        if lowest > highest {
            return None;
        }
        count += 1;
    }
    (count >= MIN_CODES).then_some((lowest, highest))
}

/// Reads `text` in `base`, which must be one of its [`possible_bases`].
fn decode(text: &str, base: u32) -> String {
    codes(text)
        .filter_map(|code| char::from_u32(code_value(code, base)))
        .collect()
}

/// The codes in `text`. Runs of separators count as one, and those around the text are
/// ignored.
fn codes(text: &str) -> impl Iterator<Item = &[u8]> {
    text.as_bytes()
        .split(|byte| byte.is_ascii_whitespace() || matches!(byte, b',' | b';' | b':'))
        .filter(|code| !code.is_empty())
}

/// The value of a digit, 0 to 35, or `None` if `byte` isn't one in any base
fn digit_value(byte: u8) -> Option<u32> {
    char::from(byte).to_digit(MAX_BASE)
}

/// The value of `code`, up to [`MAX_DIGITS`] digits, in `base`
fn code_value(code: &[u8], base: u32) -> u32 {
    code.iter()
        .filter_map(|&digit| digit_value(digit))
        .fold(0, |value, digit| value * base + digit)
}

#[cfg(test)]
mod tests {
    use super::{decode_all_bases, possible_bases, BaseNDecoder, COVERED_BASES};
    use crate::checkers::athena::Athena;
    use crate::checkers::checker_type::{Check, Checker};
    use crate::checkers::CheckerTypes;
    use crate::decoders::crack_results::CrackResult;
    use crate::decoders::interface::{Crack, Decoder};
    use crate::decoders::{DecoderType, DECODER_MAP};
    use crate::filtration_system::get_decoder_by_name;

    // The vectors were made with Python 3 and decode back with `chr(int(code, base))`

    const PANGRAM: &str = "The quick brown fox jumps over the lazy dog";

    fn run(text: &str) -> CrackResult {
        let athena = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<BaseNDecoder>::new().crack(text, &athena)
    }

    /// Asserts that Athena accepts `plaintext`, decoded from `text` in `base`.
    #[track_caller]
    fn assert_decodes(text: &str, plaintext: &str, base: u32) {
        let result = run(text);
        assert_eq!(result.unencrypted_text.unwrap(), [plaintext], "{text:?}");
        assert!(result.success, "{text:?}");
        assert_eq!(result.key.unwrap(), format!("base {base}"));
    }

    /// Asserts that `text` gives no candidate at all.
    #[track_caller]
    fn assert_rejected(text: &str) {
        let result = run(text);
        assert_eq!(result.unencrypted_text, None, "{text:?}");
        assert!(!result.success, "{text:?}");
    }

    /// `text` as character codes in `base`, like CyberChef's `To Charcode`
    fn encode(text: &str, base: u32) -> String {
        let codes: Vec<String> = text
            .bytes()
            .map(|byte| {
                let (mut value, mut digits) = (u32::from(byte), Vec::new());
                while value > 0 {
                    digits.push(char::from_digit(value % base, base).unwrap());
                    value /= base;
                }
                digits.iter().rev().collect()
            })
            .collect();
        codes.join(" ")
    }

    #[test]
    fn decodes_the_issue_examples() {
        // https://github.com/bee-san/Ciphey/issues/953
        assert_decodes(
            "10212 10202 11000 11000 11010 1012 11102 11010 11020 11000 10201",
            "hello world",
            3,
        );
        assert_decodes(
            "404 401 413 413 421 112 434 421 424 413 400",
            "hello world",
            5,
        );
    }

    #[test]
    fn decodes_bases_with_letters_for_digits() {
        assert_decodes("88 85 90 90 93 28 9b 93 96 90 84", "hello world", 12);
        assert_decodes("88 85 90 90 93 28 9B 93 96 90 84", "hello world", 12);
        assert_decodes("2w 2t 30 30 33 w 3b 33 36 30 2s", "hello world", 36);
    }

    #[test]
    fn round_trips_in_every_base() {
        for base in (3..=36).filter(|base| !COVERED_BASES.contains(base)) {
            assert_decodes(&encode(PANGRAM, base), PANGRAM, base);
            assert_decodes(&encode("hello world", base), "hello world", base);
        }
    }

    #[test]
    fn decodes_every_separator() {
        for text in [
            "10212,10202,11000,11000,11010",
            "10212;10202;11000;11000;11010",
            "10212:10202:11000:11000:11010",
            "10212\n10202\n11000\n11000\n11010",
            "\r\n10212\r\n10202\r\n11000, 11000,\t11010\r\n",
        ] {
            assert_decodes(text, "hello", 3);
        }
    }

    #[test]
    fn decodes_trytes_with_a_leading_zero() {
        assert_decodes("010212 010202 011000 011000 011010", "hello", 3);
    }

    #[test]
    fn printable_ascii_bounds_the_base() {
        // 1012 and 11200 are 32 and 126 in base 3, the lowest and highest code allowed
        assert_eq!(possible_bases("1012 11200 10000"), Some((3, 3)));
        // 31 and 127
        assert_eq!(possible_bases("1011 10000 10000"), None);
        assert_eq!(possible_bases("11201 10000 10000"), None);
        // "hello" in base 20 is printable from base 12 (b is a digit) to 23 (5b is 126)
        assert_eq!(possible_bases("54 51 58 58 5b"), Some((12, 23)));
    }

    #[test]
    fn the_most_english_base_wins() {
        // 11 bases read this as printable ASCII
        assert_eq!(decode_all_bases("54 51 58 58 5b").len(), 11);
        assert_decodes("54 51 58 58 5b", "hello", 20);
    }

    #[test]
    fn hands_on_the_best_three_when_none_is_plaintext() {
        // "qzxjv" in base 20
        let result = run("5d 62 60 56 5i");
        assert!(!result.success);
        assert_eq!(result.key, None);
        let texts = result.unencrypted_text.unwrap();
        assert!((1..=3).contains(&texts.len()), "{texts:?}");
        assert!(texts.iter().any(|text| text == "qzxjv"), "{texts:?}");
    }

    #[test]
    fn leaves_other_bases_to_their_decoders() {
        for base in COVERED_BASES {
            let bases = decode_all_bases(&encode(PANGRAM, base));
            assert!(bases.is_empty(), "base {base}: {bases:?}");
        }
    }

    #[test]
    fn rejects_near_misses() {
        // One code too low (A1Z26 of "hello"), too high, or too long
        assert_rejected("8 5 12 12 15");
        assert_rejected("10212 10202 11000 11000 1");
        assert_rejected("10212 10202 22222");
        assert_rejected("10212 10202 0010212");
        // Not a digit in any base, or another separator
        assert_rejected("10212 10202 1100!");
        assert_rejected("10212 10202 110é0");
        assert_rejected("10212-10202-11000-11000-11010");
        // Too few codes, or no separators
        assert_rejected("10212 10202");
        assert_rejected("1021210202110001100011010");
        // Only spaces, and only symbols
        assert_rejected("w w w");
        assert_rejected("x y z");
    }

    #[test]
    fn rejects_text_that_is_not_codes() {
        for text in [
            "",
            "   ",
            " ,;:\r\n",
            "😀",
            "😀 😀 😀",
            "hello world",
            "I am at an ox",
            "hello my name is panicky mc panic face!",
            PANGRAM,
        ] {
            assert_rejected(text);
        }
    }

    #[test]
    fn is_registered() {
        let name = "Base-N character codes";
        assert_eq!(get_decoder_by_name(name).components.len(), 1);
        // Cached results look their decoder up here
        let decoder = DECODER_MAP[name].get::<DecoderType>();
        assert_eq!(decoder.get_name(), name);
    }
}
