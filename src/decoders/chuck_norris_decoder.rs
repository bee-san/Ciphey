//! Decode Chuck Norris unary, the code of CodinGame's "Chuck Norris" puzzle, which writes text
//! with only zeros and spaces: `0 0 00 0000 0 00` is `C`.
//!
//! The text is turned into 7-bit ASCII and the bits are split into runs of equal bits. Each run
//! is written as two blocks of zeros: `0` for ones or `00` for zeros, then as many zeros as the
//! run is long. `C` is `1000011`, one 1 (`0 0`), four 0s (`00 0000`) and two 1s (`0 00`).
//!
//! References: [the CodinGame puzzle](https://www.codingame.com/training/easy/unary) and
//! [dCode](https://www.dcode.fr/chuck-norris-code).
//!
//! ```
//! use ciphey::checkers::{
//!     athena::Athena,
//!     checker_type::{Check, Checker},
//!     CheckerTypes,
//! };
//! use ciphey::decoders::chuck_norris_decoder::ChuckNorrisDecoder;
//! use ciphey::decoders::interface::{Crack, Decoder};
//!
//! let decoder = Decoder::<ChuckNorrisDecoder>::new();
//! let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
//!
//! let result = decoder.crack(
//!     "0 00 00 0 0 0 00 000 0 00 00 00 0 0 00 0 0 000 00 0 0 00 00 00 0 00 00 0 0 00 00 00 0 00 00 0 0 0000 00 0 0 0 00 00000 0 000 00 0 0 00000 00 0 0 0000000 00 00 0 0 00 0 0 00 00 0 0 00 00 00 0 00 00 00 0 0 00 00",
//!     &checker,
//! );
//! assert!(result.success);
//! assert_eq!(result.unencrypted_text.unwrap()[0], "hello world");
//! ```

use crate::checkers::CheckerTypes;

use super::crack_results::CrackResult;
use super::interface::Crack;
use super::interface::Decoder;

use log::{debug, trace};

/// Bits per character
const CHARACTER_BITS: u32 = 7;

/// Chuck Norris unary decoder
pub struct ChuckNorrisDecoder;

impl Crack for Decoder<ChuckNorrisDecoder> {
    fn new() -> Decoder<ChuckNorrisDecoder> {
        Decoder {
            name: "Chuck Norris unary",
            description: "Chuck Norris unary, from a CodinGame puzzle, writes the 7-bit ASCII bits of a text with only zeros and spaces. Each run of equal bits is 0 (ones) or 00 (zeros), a space, and as many zeros as the run is long.",
            link: "https://www.dcode.fr/chuck-norris-code",
            // `program` lets the search accept an answer under 5% of its input's length: a
            // character takes 18 to 28 zeros and spaces here
            tags: vec!["chuck_norris", "unary", "binary", "decoder", "program"],
            popularity: 0.3,
            phantom: std::marker::PhantomData,
        }
    }

    /// Decodes `text` and checks the result with `checker`. `unencrypted_text` is `None` when
    /// `text` isn't Chuck Norris unary.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying Chuck Norris unary with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());

        // No `check_string_success`: the output is never empty and always shorter than `text`
        if let Some(decoded) = decode_chuck_norris(text) {
            results.update_checker(&checker.check(&decoded));
            results.unencrypted_text = Some(vec![decoded]);
        } else {
            debug!("The text isn't Chuck Norris unary");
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

/// Decodes `text`, or returns `None` if it has anything but zeros and whitespace in it, a
/// block is missing, the bits don't make whole characters, or a character isn't text.
///
/// Other text fails on its first character that isn't a zero, before anything is allocated.
/// Two runs of the same bit in a row are allowed, which is what encoding one character at a
/// time gives.
fn decode_chuck_norris(text: &str) -> Option<String> {
    if !text
        .bytes()
        .all(|byte| byte == b'0' || byte.is_ascii_whitespace())
    {
        return None;
    }

    let mut decoded = String::new();
    let (mut code, mut bits) = (0_u8, 0);
    let mut blocks = text.split_ascii_whitespace();
    while let Some(marker) = blocks.next() {
        let bit = match marker {
            "0" => 1,
            "00" => 0,
            _ => return None,
        };
        // A run that is far too long stops at its first seven bits, which are NUL or DEL
        for _ in 0..blocks.next()?.len() {
            code = code << 1 | bit;
            bits += 1;
            if bits == CHARACTER_BITS {
                if code.is_ascii_control() && !code.is_ascii_whitespace() {
                    return None;
                }
                decoded.push(char::from(code));
                (code, bits) = (0, 0);
            }
        }
    }
    (bits == 0 && !decoded.trim().is_empty()).then_some(decoded)
}

#[cfg(test)]
mod tests {
    use super::{decode_chuck_norris, ChuckNorrisDecoder};
    use crate::checkers::athena::Athena;
    use crate::checkers::checker_type::{Check, Checker};
    use crate::checkers::CheckerTypes;
    use crate::decoders::crack_results::CrackResult;
    use crate::decoders::interface::{Crack, Decoder};
    use crate::decoders::{DecoderType, DECODER_MAP};
    use crate::filtration_system::get_decoder_by_name;

    /// `Hi!`, from <https://github.com/bee-san/Ciphey/issues/954>
    const ISSUE_EXAMPLE: &str = "0 0 00 00 0 0 00 000 0 00 00 0 0 0 00 00 0 0 00 0 0 0 00 0000 0 0";

    fn run(text: &str) -> CrackResult {
        let athena = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<ChuckNorrisDecoder>::new().crack(text, &athena)
    }

    /// Asserts that `text` gives no candidate at all.
    #[track_caller]
    fn assert_rejected(text: &str) {
        let result = run(text);
        assert_eq!(result.unencrypted_text, None, "{text:?}");
        assert!(!result.success, "{text:?}");
    }

    /// `text` in Chuck Norris unary
    fn encode(text: &str) -> String {
        let bits: String = text.bytes().map(|byte| format!("{byte:07b}")).collect();
        let runs: Vec<String> = bits
            .as_bytes()
            .chunk_by(|a, b| a == b)
            .map(|run| {
                let marker = if run[0] == b'1' { "0" } else { "00" };
                format!("{marker} {}", "0".repeat(run.len()))
            })
            .collect();
        runs.join(" ")
    }

    #[test]
    fn decodes_the_issue_example() {
        // Athena doesn't accept a single word this short, so these are only candidates
        assert_eq!(run(ISSUE_EXAMPLE).unencrypted_text.unwrap(), ["Hi!"]);
        assert_eq!(run("0 0 00 0000 0 00").unencrypted_text.unwrap(), ["C"]);
    }

    #[test]
    fn athena_accepts_decoded_text() {
        let result = run(&encode("hello world"));
        assert_eq!(result.unencrypted_text.unwrap(), ["hello world"]);
        assert!(result.success);
    }

    #[test]
    fn runs_go_on_into_the_next_character() {
        // CodinGame's second example: the 11 at the end of one C and the 1 that starts the
        // next are one run
        let result = run("0 0 00 0000 0 000 00 0000 0 00");
        assert_eq!(result.unencrypted_text.unwrap(), ["CC"]);
    }

    #[test]
    fn round_trips() {
        let printable: String = (' '..='~').collect();
        for text in [
            "hello world",
            "flag{chuck_norris}",
            "line one\r\n\tline two\n",
            &printable,
        ] {
            assert_eq!(decode_chuck_norris(&encode(text)).as_deref(), Some(text));
        }
        assert_eq!(encode("Hi!"), ISSUE_EXAMPLE);
    }

    #[test]
    fn decodes_other_whitespace() {
        let wrapped = format!("\n{}\r\n", ISSUE_EXAMPLE.replace(" 00 ", "\r\n00\t "));
        assert_eq!(decode_chuck_norris(&wrapped).as_deref(), Some("Hi!"));
    }

    #[test]
    fn decodes_characters_encoded_one_at_a_time() {
        let text = "hello world";
        let characters: Vec<String> = text.split("").map(encode).collect();
        let encoded = characters.join(" ");
        assert_ne!(encoded.trim(), encode(text));
        assert_eq!(decode_chuck_norris(&encoded).as_deref(), Some(text));
    }

    #[test]
    fn rejects_near_misses() {
        // The last block is missing
        assert_rejected("0 0 00 0000 0");
        // 6 and 8 bits
        assert_rejected("0 0 00 0000 0 0");
        assert_rejected("0 0 00 0000 0 000");
        // 000 isn't a marker
        assert_rejected("0 0 000 0000 0 00");
        // Another character
        assert_rejected("0 0 00 0000 0 01");
        assert_rejected("0 0 00 0000 O 00");
        assert_rejected("0,0,00,0000,0,00");
        // No spaces
        assert_rejected("0000000000000");
        // NUL, DEL and a space
        assert_rejected("00 0000000");
        assert_rejected("0 0000000");
        assert_rejected("00 0 0 0 00 00000");
        // Runs longer than any text has
        assert_rejected(&format!("0 {}", "0".repeat(700_000)));
    }

    #[test]
    fn rejects_other_text() {
        for text in [
            "",
            "   ",
            "0",
            "😀",
            "0 0 😀",
            "hello my name is panicky mc panic face!",
            "01001000 01101001",
            "0 1 2 3",
        ] {
            assert_rejected(text);
        }
    }

    #[test]
    fn is_registered() {
        let name = "Chuck Norris unary";
        assert_eq!(get_decoder_by_name(name).components.len(), 1);
        // Cached results look their decoder up here
        let decoder = DECODER_MAP[name].get::<DecoderType>();
        assert_eq!(decoder.get_name(), name);
    }
}
