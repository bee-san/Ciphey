//! Decode ROT8000, the ROT13 of Unicode: `籑籮籵籵籸 籠籸类籵籭` is `Hello World`.
//!
//! ROT8000 lists every character of the Basic Multilingual Plane except control characters,
//! spaces and surrogates, 63,404 in all, and moves each one half of the list forward. That is
//! about 0x8000 code points, hence the name, and doing it twice gives the text back. The
//! characters that aren't on the list, spaces and emoji among them, are copied.
//!
//! The 94 printable ASCII characters `!` to `~` become the Chinese characters U+7C2A to
//! U+7C87. Only text made mostly of those is decoded: any other text can be rotated too, but
//! the result is never English.
//!
//! References: [rot8000.com](https://rot8000.com/info), its
//! [source](https://github.com/rottytooth/rot8000) and
//! [CyberChef's operation](https://gchq.github.io/CyberChef/#recipe=ROT8000()).
//!
//! ```
//! use ciphey::checkers::{
//!     athena::Athena,
//!     checker_type::{Check, Checker},
//!     CheckerTypes,
//! };
//! use ciphey::decoders::interface::{Crack, Decoder};
//! use ciphey::decoders::rot8000_decoder::ROT8000Decoder;
//!
//! let decoder = Decoder::<ROT8000Decoder>::new();
//! let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
//!
//! let result = decoder.crack("籑籮籵籵籸 籠籸类籵籭", &checker);
//! assert!(result.success);
//! assert_eq!(result.unencrypted_text.unwrap()[0], "Hello World");
//! ```

use crate::checkers::CheckerTypes;

use super::crack_results::CrackResult;
use super::interface::Crack;
use super::interface::Decoder;

use log::{debug, trace};
use once_cell::sync::Lazy;
use std::ops::RangeInclusive;

/// The characters ROT8000 moves, in order: `valid-code-point-transitions.json` of the
/// original, which CyberChef copies. A range of `char` leaves the surrogates out by itself.
const BLOCKS: [RangeInclusive<char>; 8] = [
    '!'..='~',
    '\u{A1}'..='\u{167F}',
    '\u{1681}'..='\u{1FFF}',
    '\u{200B}'..='\u{2027}',
    '\u{202A}'..='\u{202E}',
    '\u{2030}'..='\u{205E}',
    '\u{2060}'..='\u{2FFF}',
    '\u{3001}'..='\u{FFFF}',
];

/// Every character of [`BLOCKS`], sorted. Built when the first ROT8000 text turns up.
static ALPHABET: Lazy<Vec<char>> = Lazy::new(|| BLOCKS.into_iter().flatten().collect());

/// What `!` to `~` turn into
const ROTATED_ASCII: RangeInclusive<char> = '\u{7C2A}'..='\u{7C87}';

/// ROT8000 decoder
pub struct ROT8000Decoder;

impl Crack for Decoder<ROT8000Decoder> {
    fn new() -> Decoder<ROT8000Decoder> {
        Decoder {
            name: "ROT8000",
            description: "ROT13 for all of Unicode: each character of the Basic Multilingual Plane, except spaces and control characters, moves about 0x8000 places, half of the alphabet. English text turns into Chinese characters, and doing it twice gives the text back.",
            link: "https://rot8000.com/info",
            tags: vec!["rot8000", "substitution", "unicode", "reciprocal", "decoder"],
            popularity: 0.3,
            phantom: std::marker::PhantomData,
        }
    }

    /// Rotates `text` and checks the result with `checker`. `unencrypted_text` is `None` when
    /// `text` isn't mostly rotated ASCII.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying ROT8000 with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());

        // No `check_string_success`: if this is some text, at least one character has changed
        let decoded_text: Option<String> =
            is_mostly_rotated_ascii(text).then(|| text.chars().map(rotate).collect());
        match &decoded_text {
            Some(decoded_text) => results.update_checker(&checker.check(decoded_text)),
            None => debug!("Failed to decode ROT8000: the text isn't mostly rotated ASCII"),
        }
        results.unencrypted_text = decoded_text.map(|decoded_text| vec![decoded_text]);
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

/// Whether more than half of the characters in `text`, not counting whitespace, are printable
/// ASCII after the rotation. It doesn't allocate, and ASCII text stops at the first check.
fn is_mostly_rotated_ascii(text: &str) -> bool {
    if text.is_ascii() {
        return false;
    }
    let (mut rotated, mut others) = (0, 0);
    for c in text.chars().filter(|c| !c.is_whitespace()) {
        if ROTATED_ASCII.contains(&c) {
            rotated += 1;
        } else {
            others += 1;
        }
    }
    rotated > others
}

/// Moves `c` half of the alphabet forward, or returns it as it is if it isn't in there.
fn rotate(c: char) -> char {
    match ALPHABET.binary_search(&c) {
        Ok(place) => ALPHABET[(place + ALPHABET.len() / 2) % ALPHABET.len()],
        Err(_) => c,
    }
}

#[cfg(test)]
mod tests {
    use super::{is_mostly_rotated_ascii, rotate, ROT8000Decoder, ALPHABET, ROTATED_ASCII};
    use crate::checkers::athena::Athena;
    use crate::checkers::checker_type::{Check, Checker};
    use crate::checkers::CheckerTypes;
    use crate::decoders::crack_results::CrackResult;
    use crate::decoders::interface::{Crack, Decoder};
    use crate::decoders::{DecoderType, DECODER_MAP};
    use crate::filtration_system::get_decoder_by_name;

    fn run(text: &str) -> CrackResult {
        let athena = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<ROT8000Decoder>::new().crack(text, &athena)
    }

    /// Asserts that Athena accepts `plaintext`, decoded from `text`, and that rotating it
    /// gives `text` again.
    #[track_caller]
    fn assert_decodes(text: &str, plaintext: &str) {
        let result = run(text);
        assert_eq!(result.unencrypted_text.unwrap(), [plaintext], "{text:?}");
        assert!(result.success, "{text:?}");
        assert_eq!(plaintext.chars().map(rotate).collect::<String>(), text);
    }

    #[test]
    fn decodes_the_issue_example() {
        // https://github.com/bee-san/Ciphey/issues/993
        assert_decodes("籑籮籵籵籸 籠籸类籵籭", "Hello World");
    }

    #[test]
    fn decodes_cyberchefs_test() {
        // "ROT8000: backward" in CyberChef's tests/operations/tests/Rotate.mjs
        assert_decodes(
            "籝籱籮 籚籾籲籬籴 籋类籸粀籷 籏籸粁 籓籾籶籹籮籭 籘籿籮类 籝籱籮 籕籪粃粂 籍籸籰簷",
            "The Quick Brown Fox Jumped Over The Lazy Dog.",
        );
    }

    #[test]
    fn copies_whitespace_and_emoji() {
        assert_decodes("籑籮籵籵籸\n\t籠籸类籵籭 🎉", "Hello\n\tWorld 🎉");
    }

    #[test]
    fn decodes_accented_letters() {
        // é lands after the characters that ASCII turns into
        assert_decodes("籖籮籮籽 籶籮 籪籽 籽籱籮 籬籪籯糐", "Meet me at the café");
    }

    #[test]
    fn rotates_like_the_original() {
        // The ends of every run of characters that move by the same distance, from rot8000.js
        for (c, rotated) in [
            ('!', '\u{7C2A}'),
            ('~', '\u{7C87}'),
            ('\u{A1}', '\u{7C88}'),
            ('\u{167F}', '\u{9266}'),
            ('\u{1681}', '\u{9267}'),
            ('\u{1FFF}', '\u{9BE5}'),
            ('\u{200B}', '\u{9BE6}'),
            ('\u{2027}', '\u{9C02}'),
            ('\u{202A}', '\u{9C03}'),
            ('\u{202E}', '\u{9C07}'),
            ('\u{2030}', '\u{9C08}'),
            ('\u{205E}', '\u{9C36}'),
            ('\u{2060}', '\u{9C37}'),
            ('\u{2FFF}', '\u{ABD6}'),
            ('\u{3001}', '\u{ABD7}'),
            ('\u{5C29}', '\u{D7FF}'),
            ('\u{5C2A}', '\u{E000}'),
            ('\u{7C29}', '\u{FFFF}'),
        ] {
            assert_eq!(rotate(c), rotated, "{c:?}");
            assert_eq!(rotate(rotated), c, "{rotated:?}");
        }
        assert_eq!(ALPHABET.len(), 63_404);
    }

    #[test]
    fn is_its_own_inverse() {
        for c in '\0'..=char::MAX {
            assert_eq!(rotate(rotate(c)), c, "{c:?}");
            assert_eq!(rotate(c) == c, ALPHABET.binary_search(&c).is_err(), "{c:?}");
        }
        assert!(('!'..='~').map(rotate).eq(ROTATED_ASCII));
    }

    #[test]
    fn hands_on_text_that_is_not_english() {
        // Two Chinese characters that happen to be rotated ASCII
        let result = run("米类");
        assert!(!result.success);
        assert_eq!(result.unencrypted_text.unwrap(), ["jr"]);
    }

    #[test]
    fn rejects_text_that_is_not_mostly_rotated_ascii() {
        for text in [
            "",
            "   ",
            "\u{3000}",
            "😀",
            "🎉🎊🥳",
            "hello my name is panicky mc panic face!",
            "Crème brûlée, s'il vous plaît!",
            // ROT8000 quoted in English, and exactly half of each
            "ROT8000 of Hello is 籑籮籵籵籸",
            "Hello籑籮籵籵籸",
            // Chinese, the second one with 类 and 籍, which are rotated ASCII
            "人人生而自由，在尊严和权利上一律平等。",
            "这类书籍很受欢迎",
            // Japanese, Korean and the characters next to the block
            "こんにちは世界",
            "안녕하세요",
            "\u{7C29}\u{7C88}",
            // Core Socialist Values
            "公正公正公正诚信文明公正民主公正法治法治",
        ] {
            assert!(!is_mostly_rotated_ascii(text), "{text:?}");
            let result = run(text);
            assert_eq!(result.unencrypted_text, None, "{text:?}");
            assert!(!result.success, "{text:?}");
        }
    }

    #[test]
    fn is_registered() {
        assert_eq!(get_decoder_by_name("ROT8000").components.len(), 1);
        // Cached results look their decoder up here
        let decoder = DECODER_MAP["ROT8000"].get::<DecoderType>();
        assert_eq!(decoder.get_name(), "ROT8000");
        assert!(decoder.get_tags().contains(&"reciprocal"));
    }
}
