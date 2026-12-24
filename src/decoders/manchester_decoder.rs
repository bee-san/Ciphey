//! Decode Manchester code (phase encoding), the line code of early Ethernet, RFID and consumer
//! infrared remotes, written as `0`s and `1`s.
//!
//! Every bit is sent as two opposite signal levels, so it takes two digits. The two conventions
//! are each other's inverse:
//!
//! * IEEE 802.3: `01` is 1 and `10` is 0,
//! * G. E. Thomas: `10` is 1 and `01` is 0.
//!
//! Two equal levels in a row can only be the end of one bit and the start of the next. That
//! gives away where the bits start, so there is no offset to try, and ordinary binary is
//! rejected as soon as two such pairs disagree, usually within a character.
//!
//! The bits are read as 8-bit characters (UTF-8), then as 7-bit ASCII, with each convention.
//! If none of that is text, the bits themselves are returned for decoders like Binary, which
//! knows other character lengths, and Baudot.
//!
//! References: <https://en.wikipedia.org/wiki/Manchester_code> and
//! <https://www.dcode.fr/manchester-code>.
//!
//! ```
//! use ciphey::checkers::{
//!     athena::Athena,
//!     checker_type::{Check, Checker},
//!     CheckerTypes,
//! };
//! use ciphey::decoders::interface::{Crack, Decoder};
//! use ciphey::decoders::manchester_decoder::ManchesterDecoder;
//!
//! let decoder = Decoder::<ManchesterDecoder>::new();
//! let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
//!
//! let result = decoder.crack(
//!     "10010110011010101001011010011001100101100101101010010110010110101001011001010101101001101010101010010101100101011001011001010101100101011010011010010110010110101001011010011010",
//!     &checker,
//! );
//! assert!(result.success);
//! assert_eq!(result.unencrypted_text.unwrap()[0], "hello world");
//! ```

use crate::checkers::CheckerTypes;

use super::bzip2_decoder::as_plaintext;
use super::crack_results::CrackResult;
use super::interface::Crack;
use super::interface::Decoder;

use log::{debug, trace};

/// The conventions, with what turns an IEEE 802.3 bit into theirs. `CrackResult::key` starts
/// with the name.
const CONVENTIONS: [(&str, u8); 2] = [("IEEE 802.3", 0), ("G. E. Thomas", 1)];

/// Bits per character, in the order they are tried
const CHARACTER_BITS: [usize; 2] = [8, 7];

/// Shorter input is rejected: it can't hold a character.
const MIN_BITS: usize = 7;

/// Manchester code decoder
pub struct ManchesterDecoder;

impl Crack for Decoder<ManchesterDecoder> {
    fn new() -> Decoder<ManchesterDecoder> {
        Decoder {
            name: "Manchester code",
            description: "Manchester code (phase encoding) sends each bit as two opposite signal levels: 01 for 1 and 10 for 0 in IEEE 802.3, the other way round in G. E. Thomas's convention. Early Ethernet, RFID tags and infrared remotes use it.",
            link: "https://en.wikipedia.org/wiki/Manchester_code",
            // `program` lets the search accept an answer under 5% of its input's length: a
            // character takes 16 digits here, 24 if there is a space after every bit
            tags: vec!["manchester", "line_code", "binary", "decoder", "program"],
            popularity: 0.3,
            phantom: std::marker::PhantomData,
        }
    }

    /// Returns the first reading of `text` that `checker` identifies, with its convention and
    /// character length as the key. Otherwise returns every reading that is text, or the bits
    /// if there is none. `unencrypted_text` is `None` when `text` isn't Manchester code.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying Manchester code with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());

        let Some(signal) = Signal::parse(text) else {
            debug!("The text isn't Manchester code");
            return results;
        };

        // No `check_string_success`: the output is never empty and always shorter than `text`
        let readings = signal.readings();
        for (decoded, key) in &readings {
            let checker_result = checker.check(decoded);
            if checker_result.is_identified {
                results.unencrypted_text = Some(vec![decoded.clone()]);
                results.update_checker(&checker_result);
                results.key = Some(key.clone());
                return results;
            }
        }

        results.set_candidates(if readings.is_empty() {
            signal.bit_strings()
        } else {
            readings
        });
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

/// The bits (0 or 1) of a Manchester code signal, in the IEEE 802.3 convention.
struct Signal {
    /// All bits. The first and the last one can come from a single level.
    bits: Vec<u8>,
    /// Whether the first bit comes from a single level
    cut_start: bool,
    /// Whether the last bit comes from a single level
    cut_end: bool,
}

impl Signal {
    /// Reads `text`, or returns `None` if it isn't Manchester code: it has something other than
    /// `0`, `1` and whitespace in it, two equal levels where a bit should be, or too few bits.
    /// Bits that are all the same are rejected too. They aren't text, and `010101...` doesn't
    /// say where a bit starts.
    ///
    /// Other text fails on its first character and binary after a few, before anything is
    /// allocated.
    fn parse(text: &str) -> Option<Signal> {
        let digits = || text.bytes().filter(|byte| !byte.is_ascii_whitespace());

        // Whether the bits start at even or at odd positions, once two equal levels show it
        let mut start = None;
        let mut previous = None;
        let mut len = 0;
        for digit in digits() {
            if !matches!(digit, b'0' | b'1') {
                return None;
            }
            if previous == Some(digit) && *start.get_or_insert(len % 2) != len % 2 {
                return None;
            }
            previous = Some(digit);
            len += 1;
        }
        let start = start?;

        // A bit's second level is its value. If the bits start at position 1, the level at
        // position 0 is the second one of a bit that was cut.
        let mut bits: Vec<u8> = digits()
            .skip(1 - start)
            .step_by(2)
            .map(|digit| digit - b'0')
            .collect();
        // The last level can be the first one of a bit that was cut
        let cut_end = (len - start) % 2 == 1;
        if cut_end {
            bits.push((previous? - b'0') ^ 1);
        }
        (bits.len() >= MIN_BITS).then_some(Signal {
            bits,
            cut_start: start == 1,
            cut_end,
        })
    }

    /// The readings that are text, each with its key: the convention and character length.
    ///
    /// A single level at either end is half of a bit that was cut, or a level from before or
    /// after the message. Only one of the two usually makes whole characters, so both are tried.
    fn readings(&self) -> Vec<(String, String)> {
        let whole = usize::from(self.cut_start)..self.bits.len() - usize::from(self.cut_end);
        let mut spans = vec![&self.bits[..]];
        if whole.len() < self.bits.len() {
            spans.push(&self.bits[whole]);
        }

        let mut readings = Vec::new();
        for size in CHARACTER_BITS {
            for bits in spans.iter().filter(|bits| bits.len() % size == 0) {
                for (convention, flip) in CONVENTIONS {
                    let bytes = bits
                        .chunks_exact(size)
                        .map(|bits| bits.iter().fold(0, |byte, bit| byte << 1 | (bit ^ flip)))
                        .collect();
                    if let Ok(decoded) = as_plaintext(bytes) {
                        readings.push((decoded, format!("{convention}, {size}-bit")));
                    }
                }
            }
        }
        readings
    }

    /// The bits as `0`s and `1`s, in each convention, with its name.
    fn bit_strings(&self) -> Vec<(String, String)> {
        CONVENTIONS
            .iter()
            .map(|(convention, flip)| {
                let digits = self.bits.iter().map(|bit| char::from(b'0' + (bit ^ flip)));
                (digits.collect(), convention.to_string())
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::ManchesterDecoder;
    use crate::checkers::athena::Athena;
    use crate::checkers::checker_type::{Check, Checker};
    use crate::checkers::CheckerTypes;
    use crate::decoders::crack_results::CrackResult;
    use crate::decoders::interface::{Crack, Decoder};
    use crate::decoders::{DecoderType, DECODER_MAP};
    use crate::filtration_system::get_decoder_by_name;

    /// `Hi` in both conventions, from <https://github.com/bee-san/Ciphey/issues/955>
    const ISSUE_IEEE: &str = "10011010011010101001011001101001";
    /// See [`ISSUE_IEEE`]
    const ISSUE_THOMAS: &str = "01100101100101010110100110010110";

    fn run(text: &str) -> CrackResult {
        let athena = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<ManchesterDecoder>::new().crack(text, &athena)
    }

    /// Asserts that Athena takes `text` for `plaintext`, read with `key`.
    #[track_caller]
    fn assert_plaintext(text: &str, plaintext: &str, key: &str) {
        let result = run(text);
        assert!(result.success, "{text:?}");
        assert_eq!(result.unencrypted_text.unwrap(), [plaintext]);
        assert_eq!(result.key.as_deref(), Some(key));
    }

    /// Asserts that `text` gives these candidates and that Athena accepts none of them.
    #[track_caller]
    fn assert_candidates(text: &str, candidates: &[&str]) {
        let result = run(text);
        assert!(!result.success, "{text:?}");
        assert_eq!(result.unencrypted_text.unwrap(), candidates, "{text:?}");
        assert_eq!(result.key, None);
    }

    /// Asserts that `text` gives no candidate at all.
    #[track_caller]
    fn assert_rejected(text: &str) {
        let result = run(text);
        assert!(!result.success, "{text:?}");
        assert_eq!(result.unencrypted_text, None, "{text:?}");
    }

    /// `bits` with `one` for every 1 and `zero` for every 0
    fn encode(bits: &str, one: &str, zero: &str) -> String {
        bits.chars()
            .map(|bit| if bit == '1' { one } else { zero })
            .collect()
    }

    /// The 8-bit characters of `text` in the IEEE 802.3 convention
    fn ieee(text: &str) -> String {
        let bits: String = text.bytes().map(|byte| format!("{byte:08b}")).collect();
        encode(&bits, "01", "10")
    }

    #[test]
    fn decodes_the_issue_examples() {
        // Athena doesn't accept a word this short, so these are only candidates
        assert_candidates(ISSUE_IEEE, &["Hi"]);
        assert_candidates(ISSUE_THOMAS, &["Hi"]);
        assert_eq!(ieee("Hi"), ISSUE_IEEE);
    }

    #[test]
    fn decodes_both_conventions_and_character_lengths() {
        let text = "hello world";
        let bits_7: String = text.bytes().map(|byte| format!("{byte:07b}")).collect();
        let bits_8: String = text.bytes().map(|byte| format!("{byte:08b}")).collect();
        for (bits, length) in [(bits_8, "8-bit"), (bits_7, "7-bit")] {
            let ieee = encode(&bits, "01", "10");
            assert_plaintext(&ieee, text, &format!("IEEE 802.3, {length}"));
            let thomas = encode(&bits, "10", "01");
            assert_plaintext(&thomas, text, &format!("G. E. Thomas, {length}"));
        }
    }

    #[test]
    fn decodes_utf8() {
        assert_plaintext(&ieee("café"), "café", "IEEE 802.3, 8-bit");
    }

    #[test]
    fn ignores_whitespace() {
        let pairs = "10 01 10 10 01 10 10 10\r\n10 01 01 10 01 10 10 01\n";
        assert_candidates(pairs, &["Hi"]);
        assert_candidates("1 0011010 01101010\t10010110 0110100 1", &["Hi"]);
    }

    #[test]
    fn completes_bits_that_were_cut() {
        assert_candidates(&ISSUE_IEEE[1..], &["Hi"]);
        assert_candidates(&ISSUE_IEEE[..31], &["Hi"]);
        // At both ends
        let text = "hello world";
        assert_plaintext(&ieee(text)[1..175], text, "IEEE 802.3, 8-bit");
    }

    #[test]
    fn drops_levels_around_the_message() {
        for level in ["0", "1"] {
            assert_candidates(&format!("{level}{ISSUE_IEEE}"), &["Hi"]);
            assert_candidates(&format!("{ISSUE_IEEE}{level}"), &["Hi"]);
            assert_candidates(&format!("{level}{ISSUE_THOMAS}{level}"), &["Hi"]);
        }
    }

    #[test]
    fn returns_bits_that_are_not_text() {
        // `i` and a control character
        let (bits, inverse) = ("0110100100010111", "1001011011101000");
        assert_candidates(&encode(bits, "01", "10"), &[bits, inverse]);
        // 12 bits aren't whole characters
        let (bits, inverse) = ("011010010001", "100101101110");
        assert_candidates(&encode(bits, "01", "10"), &[bits, inverse]);
        assert_candidates(&encode(bits, "10", "01"), &[inverse, bits]);
    }

    #[test]
    fn rejects_near_misses() {
        // Plain binary: `Hi`, and `ffh`, whose last pair is the only wrong one
        assert_rejected("0100100001101001");
        assert_rejected("01001000 01101001");
        assert_rejected("011001100110011001101000");
        // One level wrong, missing or doubled in the middle
        assert_rejected("10011010011010111001011001101001");
        assert_rejected("1001101001101011001011001101001");
        assert_rejected("100110100110101001001011001101001");
        // Another character
        assert_rejected("10011010011010101001011001101002");
        assert_rejected("1001101001101010,1001011001101001");
        // All bits the same
        assert_rejected(&"01".repeat(16));
        assert_rejected("0000000000000000");
        // Six bits
        assert_rejected("011001011010");
    }

    #[test]
    fn rejects_other_text() {
        for text in [
            "",
            "   ",
            "0",
            "1",
            "😀",
            "01 10 😀",
            "hello my name is panicky mc panic face!",
            "The meeting is at 1001 Main Street",
            "10",
        ] {
            assert_rejected(text);
        }
    }

    #[test]
    fn is_registered() {
        let name = "Manchester code";
        assert_eq!(get_decoder_by_name(name).components.len(), 1);
        // Cached results look their decoder up here
        let decoder = DECODER_MAP[name].get::<DecoderType>();
        assert_eq!(decoder.get_name(), name);
    }
}
