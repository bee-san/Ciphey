use crate::checkers::checker_result::CheckResult;
use crate::checkers::checker_type::Checker;
use crate::checkers::CheckerTypes;
use crate::config::get_config;
use crate::decoders::interface::{bytes_to_string, check_string_success};
use data_encoding::HEXUPPER;
use gibberish_or_not::Sensitivity;
use pywhat::Identifier;

use super::crack_results::{CandidateKeys, CrackResult};
use super::interface::Crack;
use super::interface::Decoder;

use log::{debug, info, trace};

/// Binary Decoder
pub struct BinaryDecoder;

impl Crack for Decoder<BinaryDecoder> {
    fn new() -> Decoder<BinaryDecoder> {
        Decoder {
            name: "Binary",
            description: "A binary code represents text, computer processor instructions, or any other data using a two-symbol system. The two-symbol system used is often \"0\" and \"1\" from the binary number system. The binary code assigns a pattern of binary digits, also known as bits, to each character, instruction, etc.",
            link: "https://en.wikipedia.org/wiki/Binary_code",
            tags: vec!["binary", "base", "decoder"],
            popularity: 0.8,
            phantom: std::marker::PhantomData,
        }
    }

    /// This function does the actual decoding
    /// It returns an `Option<String>` if it was successful
    /// Else the Option returns nothing and the error is logged in Trace
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying binary with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());
        let mut decoded_strings = Vec::new();

        for shift in 1..25 {
            let decoded_text = binary_to_string(text, shift);

            decoded_strings.push(decoded_text);
            let borrowed_decoded_text = &decoded_strings[decoded_strings.len() - 1];
            if !check_string_success(borrowed_decoded_text, text) {
                debug!(
                    "Failed to decode binary because binary returned false on string {}. This means the string is 'funny' as it wasn't modified.",
                    borrowed_decoded_text
                );
                return results;
            }
            let checker_result = checker.check(borrowed_decoded_text);
            // If checkers return true, exit early with the correct result
            if checker_result.is_identified {
                info!("Found a match with binary bit {}", shift);
                results.unencrypted_text = Some(vec![borrowed_decoded_text.to_string()]);
                results.update_checker(&checker_result);
                return results;
            }
        }
        if let Some(digits) = hex_digits(text) {
            // Without a crib nothing checks the digits: a checker can take a few of them for a
            // number, and the text may have more layers. The search answers with them if it finds
            // nothing else.
            if get_config().regex.is_some() {
                let checker_result = checker.check(&digits);
                if checker_result.is_identified {
                    results.unencrypted_text = Some(vec![digits]);
                    results.key = Some(HEX_DIGITS_KEY.to_string());
                    results.update_checker(&checker_result);
                    return results;
                }
            }
            results.set_candidates(readings_of_nibbles(digits, decoded_strings));
            return results;
        }
        results.unencrypted_text = Some(decoded_strings);
        results.candidate_keys = CandidateKeys::Numbered(key_of_width);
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

/// The key of the text at `index` of those that the decoder makes: how many bits a character has
fn key_of_width(index: usize) -> String {
    format!("{} bits", index + 1)
}

/// The key of the [`hex_digits`].
pub(crate) const HEX_DIGITS_KEY: &str = "4 bits";

/// The hexadecimal digits that `text` stands for, if it is binary in groups of four bits:
/// `1011 1001 1010 1100` is `B9AC`.
///
/// Every group has to have four bits, and there have to be two or more of them, with whitespace or
/// one of `,;:-_|/` between them. Other binary doesn't say that it is meant as digits.
pub(crate) fn hex_digits(text: &str) -> Option<String> {
    let is_separator =
        |c: char| c.is_whitespace() || matches!(c, ',' | ';' | ':' | '-' | '_' | '|' | '/');
    let digits: String = text
        .split(is_separator)
        .filter(|group| !group.is_empty())
        .map(hex_digit)
        .collect::<Option<_>>()?;
    (digits.len() >= 2).then_some(digits)
}

/// The hexadecimal digit that `group` stands for, if it is four bits
fn hex_digit(group: &str) -> Option<char> {
    let is_nibble = group.len() == 4 && group.bytes().all(|b| matches!(b, b'0' | b'1'));
    let value = u32::from_str_radix(group, 2).ok().filter(|_| is_nibble)?;
    char::from_digit(value, 16).map(|digit| digit.to_ascii_uppercase())
}

/// The fewest bytes that [`are_text`] looks at. Fewer are printable by chance: two in a row are one
/// time in seven.
const MIN_TEXT_BYTES: usize = 6;

/// Whether `digits`, [`hex_digits`] of a text, are the bytes of a text with nothing unprintable in
/// it, so that the digits aren't what somebody wrote in binary.
pub(crate) fn are_text(digits: &str) -> bool {
    let bytes = HEXUPPER.decode(digits.as_bytes()).unwrap_or_default();
    bytes.len() >= MIN_TEXT_BYTES
        && std::str::from_utf8(&bytes)
            .is_ok_and(|text| text.chars().all(|c| !c.is_control() || c.is_whitespace()))
}

/// What the search goes on with for binary in groups of four bits: its `digits`, and those of
/// `decoded`, a text for each number of bits from 1, whose characters are whole groups. The others
/// are junk that the ciphers find words in (`DEADBEEF` in characters of 6 bits, shifted, is
/// `namur:`).
fn readings_of_nibbles(digits: String, decoded: Vec<String>) -> Vec<(String, String)> {
    let whole_groups = decoded
        .into_iter()
        .enumerate()
        .filter(|(index, _)| index + 1 > 4 && (index + 1) % 4 == 0)
        .map(|(index, text)| (text, key_of_width(index)));
    std::iter::once((digits, HEX_DIGITS_KEY.to_string()))
        .chain(whole_groups)
        .collect()
}

/// Marker type for [`hex_digits_checker`]
pub(crate) struct HexDigits;

/// The checker named on [`hex_digits`] that the search answers with. It is registered in
/// `CHECKER_MAP` so cached results can be read back.
pub(crate) fn hex_digits_checker() -> Checker<HexDigits> {
    Checker {
        name: "Hex Digits",
        description: "Binary in groups of four bits, each of them a hexadecimal digit",
        link: "https://en.wikipedia.org/wiki/Nibble",
        tags: vec!["binary", "hexadecimal"],
        expected_runtime: 0.0,
        popularity: 0.5,
        lemmeknow_config: Identifier::default(),
        sensitivity: Sensitivity::Medium,
        _phantom: std::marker::PhantomData,
    }
}

/// The result for `digits`, the [`hex_digits`] that the search answers with
pub(crate) fn hex_digits_result(digits: &str) -> CheckResult {
    CheckResult {
        is_identified: true,
        text: digits.to_string(),
        description: "Hexadecimal digits".to_string(),
        ..CheckResult::new(&hex_digits_checker())
    }
}

/// Decodes binary to string
/// bit is the byte length
fn binary_to_string(binary: &str, bit: u8) -> String {
    let mut bytes: Vec<u8> = Vec::new();
    let mut iter = binary.as_bytes().iter().filter_map(|byte| match byte {
        b'0' => Some(0),
        b'1' => Some(1),
        _ => None,
    });
    loop {
        let byte = iter
            .by_ref()
            .take(usize::from(bit))
            .reduce(|acc, elem| (acc << 1) | elem);
        match byte {
            Some(byte) => bytes.push(byte),
            None => break,
        }
    }
    bytes_to_string(bytes)
}

#[cfg(test)]
mod tests {
    use super::{are_text, binary_to_string, hex_digits, BinaryDecoder};
    use crate::{
        checkers::{
            athena::Athena,
            checker_type::{Check, Checker},
            CheckerTypes,
        },
        decoders::interface::{Crack, Decoder},
    };

    // helper for tests
    fn get_athena_checker() -> CheckerTypes {
        let athena_checker = Checker::<Athena>::new();
        CheckerTypes::CheckAthena(athena_checker)
    }

    #[test]
    #[ignore]
    fn binary_bit_7_decodes_successfully() {
        // This tests if Binary can decode Binary bit 7 successfully
        let decoder = Decoder::<BinaryDecoder>::new();
        let input = "1010011111000011010001101001110111011110000100000110111111001100100000110001011011001100001110001111010110100000111000111101011100001111001011101001111010010110001000001101010111010111001001100111110010101000001101101111100101000001110110110111111101110101110";
        let expected = "Sphinx of black quartz, judge my vow.";

        println!("Input text length: {}", input.len());
        println!("Input text: {:?}", input);

        // Try decoding with specific bit lengths to debug
        for bit in 5..10 {
            let decoded = binary_to_string(input, bit);
            println!("Bit length: {}, Result: {:?}", bit, decoded);
        }

        // Specifically check bit 7
        let manual_decode = binary_to_string(input, 7);
        println!("Manual decode with bit 7: {:?}", manual_decode);
        println!("Manual decode length: {}", manual_decode.len());

        // Check if there are any non-binary characters in the input
        let non_binary_chars: Vec<char> =
            input.chars().filter(|c| *c != '0' && *c != '1').collect();
        println!("Non-binary characters in input: {:?}", non_binary_chars);

        let result = decoder.crack(input, &get_athena_checker());

        if let Some(decoded_texts) = &result.unencrypted_text {
            println!("Number of decoded texts: {}", decoded_texts.len());
            for (i, text) in decoded_texts.iter().enumerate() {
                println!("Decoded text {}: {:?}", i, text);
            }

            if !decoded_texts.is_empty() {
                println!("First decoded text: {:?}", decoded_texts[0]);
                println!("Expected text: {:?}", expected);
            }
        } else {
            println!("No decoded texts found");
        }

        assert_eq!(result.unencrypted_text.unwrap()[0], expected);
    }

    #[test]
    fn binary_bit_8_decodes_successfully() {
        // This tests if Binary can decode Binary bit 8 successfully
        let decoder = Decoder::<BinaryDecoder>::new();
        let result = decoder.crack("0110100001100101011011000110110001101111001000000111011101101111011100100110110001100100", &get_athena_checker());
        assert_eq!(result.unencrypted_text.unwrap()[0], "hello world");
    }

    #[test]
    fn binary_decodes_utf8_text() {
        // Every byte used to become its own Latin-1 character: "café" came out as "cafÃ©"
        let cafe = "0110001101100001011001101100001110101001";
        assert_eq!(binary_to_string(cafe, 8), "café");
        // Latin-1 encoded text still decodes
        assert_eq!(
            binary_to_string("01100011011000010110011011101001", 8),
            "café"
        );
    }

    #[test]
    fn binary_bit_12_with_delimiters_decodes_successfully() {
        // This tests if Binary can decode Binary bit 12 with delimiters successfully
        let decoder = Decoder::<BinaryDecoder>::new();
        let result = decoder.crack("000001101000;000001110100;000001110100;000001110000;000001110011;000000111010;000000101111;000000101111;000001110111;000001110111;000001110111;000000101110;000001100111;000001101111;000001101111;000001100111;000001101100;000001100101;000000101110;000001100011;000001101111;000001101101", &get_athena_checker());
        assert_eq!(
            result.unencrypted_text.unwrap()[0],
            "https://www.google.com"
        );
    }

    #[test]
    fn binary_bit_15_with_a_lot_of_delimiters_decodes_successfully() {
        // This tests if Binary can decode Binary bit 15 with a lot of delimiters successfully
        let decoder = Decoder::<BinaryDecoder>::new();
        let result = decoder.crack(r"000+00\0001\010||100;00[000]00{}011'010'00;0'000:000:0110:10;01;0.00.000.001.11.00.11;000 ,000,000,1 00,000;0$00 0$000 0$1101$001;0!00 !00000!1 1100!1 1;000`000`000`100~000;00~000-00=0110_0011;00\\000\00\/011/0111/1 ;00?000<>000}110{11150;09008goodluck003005011h10110;00,00m00b0011f0s11f11;0h00j0r00c001t1011*00;00* 000%00011#101301;0070040 08001-1101=00;000_0 0.0001,100 .101;00090006 00113001 ~00;00d00-0 000-0101=110", &get_athena_checker());
        assert_eq!(result.unencrypted_text.unwrap()[0], "This is convoluted.");
    }

    #[test]
    fn groups_of_four_bits_are_hexadecimal_digits() {
        for (text, digits) in [
            // Somebody asked the Discord bot for this one
            ("1011 1001 1010 1100", "B9AC"),
            ("1101 1110 1010 1101 1011 1110 1110 1111", "DEADBEEF"),
            (
                "0000 0001 0010 0011 0100 0101 0110 0111 1000 1001 1010 1011 1100 1101 1110 1111",
                "0123456789ABCDEF",
            ),
            ("1011 1001", "B9"),
            (" 1011\t1001\r\n1010\u{a0}1100\n", "B9AC"),
            ("1011-1001, 1010_1100", "B9AC"),
        ] {
            assert_eq!(hex_digits(text).as_deref(), Some(digits), "{text:?}");
        }
        for text in [
            "",
            " ",
            "1011",
            "1011100110101100",
            "10111001 10101100",
            "1011 1001 1010 110",
            "1011 1001 1010 11001",
            "1011 1001 1012 1100",
            "+101 1001",
            "1011 1001 x",
            "\u{ff11}\u{ff10}\u{ff11}\u{ff11} 1001",
            "\u{661}0 1001",
        ] {
            assert_eq!(hex_digits(text), None, "{text:?}");
        }
    }

    #[test]
    fn digits_can_be_the_bytes_of_a_text() {
        // `La, la`, `Zażółć` and `a\tb\r\nc`
        for digits in ["4C612C206C61", "5A61C5BCC3B3C582C487", "6109620D0A63"] {
            assert!(are_text(digits), "{digits}");
        }
        // Too short, an odd number of them, control characters and bytes that aren't UTF-8
        for digits in [
            "",
            "B9AC",
            "4C612C206C",
            "4C612C206C612",
            "4C612C206C00",
            "4C612C206CE9",
        ] {
            assert!(!are_text(digits), "{digits}");
        }
    }

    #[test]
    fn groups_of_four_bits_give_their_digits_first() {
        let decoder = Decoder::<BinaryDecoder>::new();
        let result = decoder.crack("1011 1001 1010 1100", &get_athena_checker());
        assert!(!result.success);
        let texts = result.unencrypted_text.clone().unwrap();
        assert_eq!(texts[..2], ["B9AC", "\u{b9}\u{ac}"]);
        let keys: Vec<_> = (0..texts.len())
            .map(|index| result.key_of(index, texts.len()).unwrap())
            .collect();
        assert_eq!(
            keys,
            ["4 bits", "8 bits", "12 bits", "16 bits", "20 bits", "24 bits"]
        );
    }

    #[test]
    fn groups_of_eight_bits_are_characters() {
        let decoder = Decoder::<BinaryDecoder>::new();
        for text in [
            "01101000 01100101 01101100 01101100 01101111 00100000 01110111 01101111 01110010 01101100 01100100",
            "0110 1000 0110 0101 0110 1100 0110 1100 0110 1111 0010 0000 0111 0111 0110 1111 0111 0010 0110 1100 0110 0100",
        ] {
            let result = decoder.crack(text, &get_athena_checker());
            assert!(result.success, "{text}");
            assert_eq!(result.unencrypted_text.unwrap()[0], "hello world");
        }
        // 7-bit ASCII in groups of four
        let seven = "1101 0001 1001 0111 0110 0110 1100 1101 1110 1000 0011 1010 0110 1000 1100 1011 1100 1011 0010 1010 0001";
        let result = decoder.crack(seven, &get_athena_checker());
        assert_eq!(result.unencrypted_text.unwrap(), ["hello there!"]);
        // Two characters that aren't text are still all there is to them
        let result = decoder.crack("10111001 10101100", &get_athena_checker());
        assert_eq!(result.unencrypted_text.unwrap()[7], "\u{b9}\u{ac}");
    }

    #[test]
    fn odd_input_does_not_panic() {
        let decoder = Decoder::<BinaryDecoder>::new();
        let checker = get_athena_checker();
        let long = "1011 ".repeat(2_000);
        for text in [
            "1",
            "1011",
            "1011 1001 1010 110",
            " ",
            "----",
            "1011 \0 1001",
            "1111 1110 1111 1111",
            "\u{feff}1011 1001",
            "\u{1f602}011 1001",
            "\u{e9}\u{e9} 1001",
            &long,
        ] {
            decoder.crack(text, &checker);
        }
    }

    #[test]
    fn binary_handles_panics() {
        // This tests if Binary can handle panics
        // It should return None
        let binary_decoder = Decoder::<BinaryDecoder>::new();
        let result = binary_decoder
            .crack(
                "hello my name is panicky mc panic face!",
                &get_athena_checker(),
            )
            .unencrypted_text;
        assert!(result.is_none());
    }

    #[test]
    fn binary_handles_panic_if_empty_string() {
        // This tests if Binary can handle an empty string
        // It should return None
        let citrix_ctx1_decoder = Decoder::<BinaryDecoder>::new();
        let result = citrix_ctx1_decoder
            .crack("", &get_athena_checker())
            .unencrypted_text;
        assert!(result.is_none());
    }

    #[test]
    fn binary_handles_panic_if_emoji() {
        // This tests if Binary can handle an emoji
        // It should return None
        let base64_url_decoder = Decoder::<BinaryDecoder>::new();
        let result = base64_url_decoder
            .crack("😂", &get_athena_checker())
            .unencrypted_text;
        assert!(result.is_none());
    }
}
