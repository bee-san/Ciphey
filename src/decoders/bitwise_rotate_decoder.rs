//! Crack bytes whose bits were rotated, inverted or reversed.
//!
//! Malware and CTFs hide text by doing the same thing to the bits of every byte: rotating
//! them left or right (`ROL`, `ROR`), inverting them (`NOT`), swapping the two halves of the
//! byte (a rotation by 4) or reversing their order. Rotating right by `n` is rotating left by
//! `8 - n`, which leaves 9 different operations, so the cracker undoes each of them. A wrong
//! one nearly always gives a control character or invalid UTF-8 within a few bytes, and what
//! is left goes to the checker.
//!
//! The bytes are read from hex, Base64 or raw characters, as the single-byte XOR cracker
//! reads them. Bytes that are printable text already are left to the other decoders.
//!
//! References: [Circular shift](https://en.wikipedia.org/wiki/Circular_shift) and CyberChef's
//! [Rotate left](https://gchq.github.io/CyberChef/#recipe=Rotate_left(3,false)).
//!
//! ```
//! use ciphey::checkers::{
//!     athena::Athena,
//!     checker_type::{Check, Checker},
//!     CheckerTypes,
//! };
//! use ciphey::decoders::bitwise_rotate_decoder::BitwiseRotateDecoder;
//! use ciphey::decoders::interface::{Crack, Decoder};
//!
//! let decoder = Decoder::<BitwiseRotateDecoder>::new();
//! let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
//!
//! let result = decoder.crack("432b63637b01bb7b936323", &checker);
//! assert!(result.success);
//! assert_eq!(result.key.as_deref(), Some("ROL 3"));
//! assert_eq!(result.unencrypted_text.unwrap()[0], "hello world");
//! ```

use crate::checkers::CheckerTypes;
use gibberish_or_not::Sensitivity;

use super::crack_results::CrackResult;
use super::interface::Crack;
use super::interface::Decoder;
use super::xor_single_byte_decoder::{byte_views, is_printable, is_printable_utf8};

use log::{debug, trace};

/// Undoes an operation on one byte.
type Undo = fn(u8) -> u8;

/// What can have been done to every byte of the plaintext, and how to undo it.
const OPERATIONS: [(&str, Undo); 9] = [
    ("ROL 1", |byte| byte.rotate_right(1)),
    ("ROL 2", |byte| byte.rotate_right(2)),
    ("ROL 3", |byte| byte.rotate_right(3)),
    ("ROL 4 (nibble swap)", |byte| byte.rotate_right(4)),
    ("ROL 5", |byte| byte.rotate_right(5)),
    ("ROL 6", |byte| byte.rotate_right(6)),
    ("ROL 7", |byte| byte.rotate_right(7)),
    ("NOT", |byte| !byte),
    ("bit reverse", u8::reverse_bits),
];

/// Text the checker doesn't identify is handed to the search only if it is at least this many
/// bytes. Fewer than 3 in 1,000 random strings of 12 bytes become printable text, and
/// longer ones hardly ever do.
const MIN_UNCONFIRMED_BYTES: usize = 12;

/// The bitwise rotate / NOT cracker, see the [module documentation](self).
pub struct BitwiseRotateDecoder;

impl Crack for Decoder<BitwiseRotateDecoder> {
    fn new() -> Decoder<BitwiseRotateDecoder> {
        Decoder {
            name: "Bitwise rotate / NOT",
            description: "Every byte of the plaintext had its bits rotated left or right (ROL, ROR), inverted (NOT) or reversed. The cracker reads hex, Base64 or raw bytes and undoes each of the 9 operations. A rotation right by n is reported as ROL 8 - n, and swapping nibbles is ROL 4. Uses Low sensitivity for gibberish detection.",
            link: "https://en.wikipedia.org/wiki/Circular_shift",
            tags: vec!["bitwise_rotate", "bitwise", "crypto"],
            popularity: 0.3,
            phantom: std::marker::PhantomData,
        }
    }

    /// Returns the first candidate the checker identifies, with its operation as the key. If
    /// it identifies none, returns those of at least [`MIN_UNCONFIRMED_BYTES`] for the search
    /// to go on with, or no text at all.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying bitwise rotate / NOT with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());
        let mut candidates = candidates(text);
        if candidates.is_empty() {
            debug!("No bitwise operation gives printable text");
            return results;
        }

        let checker = checker.with_sensitivity(Sensitivity::Low);
        for (operation, plaintext) in &candidates {
            let checker_result = checker.check(plaintext);
            if checker_result.is_identified {
                results.unencrypted_text = Some(vec![plaintext.clone()]);
                results.key = Some((*operation).to_string());
                results.update_checker(&checker_result);
                return results;
            }
        }

        candidates.retain(|(_, plaintext)| plaintext.len() >= MIN_UNCONFIRMED_BYTES);
        if !candidates.is_empty() {
            let (operations, plaintexts): (Vec<_>, Vec<_>) = candidates.into_iter().unzip();
            results.key = Some(operations.join(", "));
            results.unencrypted_text = Some(plaintexts);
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

/// The operations that explain the bytes behind `text`, each with the plaintext it gives.
fn candidates(text: &str) -> Vec<(&'static str, String)> {
    byte_views(text)
        .iter()
        // Printable bytes are another decoder's layer, such as Base64 of decimal codes, whose
        // digits a rotation turns into letters. English is never printable after one of
        // these operations, unless it is a few letters without spaces.
        .filter(|bytes| !is_printable_utf8(bytes))
        .flat_map(|bytes| {
            OPERATIONS
                .iter()
                .filter_map(|&(operation, undo)| Some((operation, plaintext(bytes, undo)?)))
        })
        .collect()
}

/// `undo` applied to every byte, if that gives printable text. Stops at the first control
/// character.
fn plaintext(bytes: &[u8], undo: Undo) -> Option<String> {
    let plaintext: Option<Vec<u8>> = bytes
        .iter()
        .map(|&byte| Some(undo(byte)).filter(|&byte| !is_control(byte)))
        .collect();
    // The C1 control characters are two bytes in UTF-8, so they are only seen here
    String::from_utf8(plaintext?)
        .ok()
        .filter(|text| is_printable(text))
}

/// Whether `byte` is an ASCII control character that text doesn't have.
fn is_control(byte: u8) -> bool {
    byte.is_ascii_control() && !matches!(byte, b'\t' | b'\n' | b'\r')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkers::{
        athena::Athena,
        checker_type::{Check, Checker},
    };

    /// `hello world` with every byte rotated left by 3, from the issue
    const HELLO_ROL_3: &str = "432b63637b01bb7b936323";

    fn crack(text: &str) -> CrackResult {
        let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<BitwiseRotateDecoder>::new().crack(text, &checker)
    }

    /// Asserts that the checker accepts `plaintext`, found in `text` with the key `operation`
    fn assert_cracks(text: &str, operation: &str, plaintext: &str) {
        let result = crack(text);
        assert!(result.success, "{text:?}: {result:?}");
        assert_eq!(result.key.as_deref(), Some(operation), "{text:?}");
        assert_eq!(result.unencrypted_text.unwrap(), [plaintext], "{text:?}");
    }

    /// Asserts that `text` gives no plaintext and nothing for the search to go on with
    fn assert_nothing(text: &str) {
        let result = crack(text);
        assert!(!result.success, "{text:?}: {result:?}");
        assert_eq!(result.unencrypted_text, None, "{text:?}");
        assert_eq!(result.key, None, "{text:?}");
    }

    /// The hex of `plaintext` with `operation` done to every byte
    fn hex_after(plaintext: &str, operation: impl Fn(u8) -> u8) -> String {
        plaintext
            .bytes()
            .map(|byte| format!("{:02x}", operation(byte)))
            .collect()
    }

    #[test]
    fn issue_examples_decode() {
        assert_cracks(HELLO_ROL_3, "ROL 3", "hello world");
        assert_cracks("979a939390df88908d939b", "NOT", "hello world");
    }

    /// Made with Python and decoded back
    #[test]
    fn every_operation_is_undone() {
        for (text, operation) in [
            ("d0cad8d8de40eedee4d8c8", "ROL 1"),
            ("a195b1b1bd80ddbdc9b191", "ROL 2"),
            ("8656c6c6f60277f627c646", "ROL 4 (nibble swap)"),
            ("0dac8d8ded04eeed4e8d8c", "ROL 5"),
            ("1a591b1bdb08dddb9c1b19", "ROL 6"),
            ("34b23636b710bbb7393632", "ROL 7"),
            ("16a63636f604eef64e3626", "bit reverse"),
        ] {
            assert_cracks(text, operation, "hello world");
        }
    }

    #[test]
    fn rotating_right_is_rotating_left_by_the_rest() {
        for (n, operation) in [(1, "ROL 7"), (4, "ROL 4 (nibble swap)"), (6, "ROL 2")] {
            let plaintext = "Attack the north gate at dawn";
            let text = hex_after(plaintext, |byte| byte.rotate_right(n));
            assert_cracks(&text, operation, plaintext);
        }
    }

    #[test]
    fn other_input_shapes_decode() {
        // Hex with separators, Base64, and what the Hexadecimal decoder makes of the bytes
        for text in [
            "43 2B 63 63 7B 01 BB 7B 93 63 23",
            "0x43 0x2b 0x63 0x63 0x7b 0x01 0xbb 0x7b 0x93 0x63 0x23",
            "43:2b:63:63:7b:01:bb:7b:93:63:23",
            "QytjY3sBu3uTYyM=",
            "C+cc{\u{1}»{\u{93}c#",
        ] {
            assert_cracks(text, "ROL 3", "hello world");
        }
    }

    #[test]
    fn a_flag_and_other_languages_decode() {
        assert_cracks(
            &hex_after("flag{r0t4t3_th3_b1ts}", |byte| byte.rotate_left(5)),
            "ROL 5",
            "flag{r0t4t3_th3_b1ts}",
        );
        let russian = "Встретимся у старого маяка";
        let result = crack(&hex_after(russian, u8::reverse_bits));
        assert_eq!(result.key.as_deref(), Some("bit reverse"));
        assert_eq!(result.unencrypted_text.unwrap(), [russian]);
    }

    #[test]
    fn text_the_checker_rejects_goes_on_to_the_search() {
        let base64 = "TWVldCBtZSBhdCBub29u";
        let result = crack(&hex_after(base64, |byte| byte.rotate_left(3)));
        assert!(!result.success);
        assert_eq!(result.key.as_deref(), Some("ROL 3"));
        assert_eq!(result.unencrypted_text.unwrap(), [base64]);
        // Too short to be sure that it isn't chance
        assert_nothing(&hex_after("TWVldCBtZQ", |byte| byte.rotate_left(3)));
    }

    #[test]
    fn other_text_gives_nothing() {
        for text in [
            "",
            " ",
            "😀😀😀",
            "hello world",
            "The quick brown fox jumps over the lazy dog",
            "Où est la bibliothèque ? Déjà vu, garçon, à bientôt",
            // The issue's example without its first digit, with a letter that isn't hex, and
            // with a byte in front that none of the operations turns into text
            &HELLO_ROL_3[1..],
            "432b63637b01bb7b93632g",
            "ff432b63637b01bb7b936323",
            // Under 8 bytes: `hello` rotated by 4
            "8656c6c6f6",
            // An MD5 hash
            "5d41402abc4b2a76b9719d911017c592",
        ] {
            assert_nothing(text);
        }
    }

    #[test]
    fn encodings_of_text_are_left_alone() {
        for text in [
            // Hex and Base64 of English
            "497420776173207468652062657374206f662074696d6573",
            "SGVsbG8gV29ybGQhIEhvdyBhcmUgeW91Pw==",
            // Base64 of the octal codes of `hello world`: undoing ROL 7 gives letters
            "MTUwIDE0NSAxNTQgMTU0IDE1NyA0MCAxNjcgMTU3IDE2MiAxNTQgMTQ0",
            // Hex of Russian: NOT gives ASCII symbols
            "d092d181d182d180d0b5d182d0b8d0bcd181d18f",
        ] {
            assert_nothing(text);
        }
    }

    #[test]
    fn it_is_registered() {
        let decoders = crate::filtration_system::get_decoder_by_name("Bitwise rotate / NOT");
        assert_eq!(decoders.components.len(), 1);
        assert!(!decoders.components[0].get_tags().contains(&"decoder"));
    }
}
