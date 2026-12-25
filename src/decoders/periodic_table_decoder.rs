//! Decode the periodic table cipher, which writes words as the atomic numbers of chemical
//! elements: `32 28 92 16` is Ge, Ni, U, S, or `GENIUS`.
//!
//! Text is read in one of two ways:
//! * Atomic numbers become element symbols. Each number is 1 to 118, and they are separated by
//!   whitespace, `,`, `;` or `-`. A number followed by an apostrophe is a symbol written
//!   backwards, dCode's way to spell more words: `35'` is `RB`. The letters come out in upper
//!   case. A separator wider than the others is a space between words: the space in
//!   `53-16 49`, the `/` in `53 16 / 49`, or a line break.
//! * Element symbols become atomic numbers, when all of those are printable ASCII codes (32 to
//!   118): `TaPoGeHoAt` is `73 84 32 67 85`, which Decimal reads as `IT CU`. CTFs hide character
//!   codes this way.
//!
//! Numbers up to 26 are also A1Z26, and numbers that are all printable ASCII codes are also
//! Decimal. Such a list is only decoded if it spells known words, as `14 3 6 8 7` does
//! (`SILICON`): the symbols of any other text in those encodings look enough like English to be
//! taken for the answer now and then.
//!
//! References: [dCode's periodic table cipher](https://www.dcode.fr/atomic-number-substitution)
//! and the [periodic table on Wikipedia](https://en.wikipedia.org/wiki/Periodic_table).
//!
//! ```
//! use ciphey::checkers::{
//!     athena::Athena,
//!     checker_type::{Check, Checker},
//!     CheckerTypes,
//! };
//! use ciphey::decoders::interface::{Crack, Decoder};
//! use ciphey::decoders::periodic_table_decoder::PeriodicTableDecoder;
//!
//! let decoder = Decoder::<PeriodicTableDecoder>::new();
//! let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
//!
//! let result = decoder.crack("32 28 92 16", &checker);
//! assert!(result.success);
//! assert_eq!(result.unencrypted_text.unwrap()[0], "GENIUS");
//! ```

use crate::checkers::CheckerTypes;
use crate::storage::ngrams::is_short_word;

use super::crack_results::CrackResult;
use super::interface::Crack;
use super::interface::Decoder;

use crate::checkers::english::is_word;
use log::{debug, trace};

/// The element symbols by atomic number, from hydrogen (1) to oganesson (118)
const SYMBOLS: [&str; 118] = [
    "H", "He", "Li", "Be", "B", "C", "N", "O", "F", "Ne", "Na", "Mg", "Al", "Si", "P", "S", "Cl",
    "Ar", "K", "Ca", "Sc", "Ti", "V", "Cr", "Mn", "Fe", "Co", "Ni", "Cu", "Zn", "Ga", "Ge", "As",
    "Se", "Br", "Kr", "Rb", "Sr", "Y", "Zr", "Nb", "Mo", "Tc", "Ru", "Rh", "Pd", "Ag", "Cd", "In",
    "Sn", "Sb", "Te", "I", "Xe", "Cs", "Ba", "La", "Ce", "Pr", "Nd", "Pm", "Sm", "Eu", "Gd", "Tb",
    "Dy", "Ho", "Er", "Tm", "Yb", "Lu", "Hf", "Ta", "W", "Re", "Os", "Ir", "Pt", "Au", "Hg", "Tl",
    "Pb", "Bi", "Po", "At", "Rn", "Fr", "Ra", "Ac", "Th", "Pa", "U", "Np", "Pu", "Am", "Cm", "Bk",
    "Cf", "Es", "Fm", "Md", "No", "Lr", "Rf", "Db", "Sg", "Bh", "Hs", "Mt", "Ds", "Rg", "Cn", "Nh",
    "Fl", "Mc", "Lv", "Ts", "Og",
];

/// The lowest atomic number that is a printable ASCII code: germanium is a space
const FIRST_PRINTABLE: usize = 32;

/// Fewer symbols than this are too likely to be something else, like initials. Decimal needs
/// three character codes too.
const MIN_SYMBOLS: usize = 3;

/// Periodic table (atomic numbers) decoder
pub struct PeriodicTableDecoder;

impl Crack for Decoder<PeriodicTableDecoder> {
    fn new() -> Decoder<PeriodicTableDecoder> {
        Decoder {
            name: "Periodic table",
            description: "Chemical elements written as their atomic numbers, so that their symbols spell the text: 32 28 92 16 is Ge Ni U S, GENIUS. Element symbols that stand for character codes are turned back into numbers.",
            link: "https://www.dcode.fr/atomic-number-substitution",
            tags: vec!["periodic table", "atomic numbers", "substitution", "decoder"],
            popularity: 0.4,
            phantom: std::marker::PhantomData,
        }
    }

    /// Swaps the atomic numbers in `text` for element symbols, or the other way round, and
    /// checks the result with `checker`. `unencrypted_text` is `None` when `text` is neither.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying Periodic table with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());

        match numbers_to_symbols(text).or_else(|| symbols_to_numbers(text)) {
            Some(decoded_text) => {
                results.update_checker(&checker.check(&decoded_text));
                results.unencrypted_text = Some(vec![decoded_text]);
            }
            None => debug!("Failed to decode Periodic table: no atomic numbers or symbols"),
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

/// Whether `byte` can stand between two numbers or symbols. `:` can't, so that times aren't
/// read.
fn is_separator(byte: u8) -> bool {
    byte.is_ascii_whitespace() || matches!(byte, b',' | b';' | b'-' | b'/')
}

/// Spells the elements in a list of at least two atomic numbers, in upper case. Returns `None`
/// if `text` is anything else, for most text at its first character.
fn numbers_to_symbols(text: &str) -> Option<String> {
    let text = text
        .trim_matches(|c: char| u8::try_from(c).is_ok_and(is_separator) || matches!(c, '[' | ']'))
        .as_bytes();
    if !text.first()?.is_ascii_digit() {
        return None;
    }

    // Numbers and separators in turn
    let runs = || text.chunk_by(|&a, &b| is_separator(a) == is_separator(b));
    let narrowest = runs().skip(1).step_by(2).map(width).min()?;
    if narrowest == SLASH {
        return None;
    }
    let mut decoded = String::with_capacity(text.len());
    let (mut is_a1z26, mut is_decimal) = (true, true);
    for (i, run) in runs().enumerate() {
        if i % 2 == 0 {
            let digits = run.strip_suffix(b"'").unwrap_or(run);
            let number = atomic_number(digits)?;
            is_a1z26 &= number <= 26;
            is_decimal &= matches!(number, 9 | 10 | 13 | FIRST_PRINTABLE..);
            let letters = SYMBOLS[number - 1].chars().map(|c| c.to_ascii_uppercase());
            if digits.len() < run.len() {
                decoded.extend(letters.rev());
            } else {
                decoded.extend(letters);
            }
        } else if width(run) > narrowest {
            decoded.push(' ');
        }
    }
    (!(is_a1z26 || is_decimal) || decoded.split(' ').all(is_known_word)).then_some(decoded)
}

/// The [`width`] of a separator with a `/`. It only stands between words, so `8/7/58` is a date.
const SLASH: u8 = 3;

/// How far apart a separator puts two numbers. Commas and hyphens join the numbers of a word
/// even with a space after them.
fn width(separator: &[u8]) -> u8 {
    match separator {
        _ if separator.contains(&b'/') => SLASH,
        _ if !separator.iter().all(u8::is_ascii_whitespace) => 0,
        [_] if separator != b"\n" => 1,
        _ => 2,
    }
}

/// Parses the atomic number of an element, 1 to 118
fn atomic_number(digits: &[u8]) -> Option<usize> {
    if digits.len() > 3 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let number = digits
        .iter()
        .fold(0, |value, digit| value * 10 + usize::from(digit - b'0'));
    (1..=SYMBOLS.len()).contains(&number).then_some(number)
}

/// Whether `word`, in upper case, is in a word list
fn is_known_word(word: &str) -> bool {
    match word.len() {
        0..=3 => is_short_word(&word.to_ascii_lowercase()),
        _ => is_word(word),
    }
}

/// Writes at least three element symbols as their atomic numbers, separated by spaces. Returns
/// `None` if a number isn't a printable ASCII code or `text` is anything else. That rules out
/// most capitals (`CONFUSION` is a list of symbols too) at the first one.
fn symbols_to_numbers(text: &str) -> Option<String> {
    let mut decoded = String::new();
    let mut symbols = 0;
    // A symbol is a capital and the lower case letter after it, if any
    let runs = text
        .trim()
        .as_bytes()
        .chunk_by(|_, next| next.is_ascii_lowercase());
    for run in runs {
        match run {
            [byte] if is_separator(*byte) => continue,
            [_] | [_, _] => {}
            _ => return None,
        }
        let index = SYMBOLS[FIRST_PRINTABLE - 1..]
            .iter()
            .position(|symbol| symbol.as_bytes() == run)?;
        if symbols > 0 {
            decoded.push(' ');
        }
        decoded.push_str(&(FIRST_PRINTABLE + index).to_string());
        symbols += 1;
    }
    // I, U, W and Y are 5, `\`, J and an apostrophe, which spell nothing by themselves
    let has_long_symbol = text.bytes().any(|byte| byte.is_ascii_lowercase());
    (symbols >= MIN_SYMBOLS && has_long_symbol).then_some(decoded)
}

#[cfg(test)]
mod tests {
    use super::{PeriodicTableDecoder, SYMBOLS};
    use crate::checkers::athena::Athena;
    use crate::checkers::checker_type::{Check, Checker};
    use crate::checkers::CheckerTypes;
    use crate::decoders::crack_results::CrackResult;
    use crate::decoders::decimal_decoder::DecimalDecoder;
    use crate::decoders::interface::{Crack, Decoder};
    use crate::decoders::{DecoderType, DECODER_MAP};
    use crate::filtration_system::get_decoder_by_name;

    fn athena() -> CheckerTypes {
        CheckerTypes::CheckAthena(Checker::<Athena>::new())
    }

    fn run(text: &str) -> CrackResult {
        Decoder::<PeriodicTableDecoder>::new().crack(text, &athena())
    }

    /// Asserts that `text` decodes to `expected`, whether or not Athena accepts it.
    #[track_caller]
    fn assert_reads(text: &str, expected: &str) {
        assert_eq!(run(text).unencrypted_text.unwrap(), [expected], "{text:?}");
    }

    /// Asserts that Athena accepts `plaintext`, decoded from `text`.
    #[track_caller]
    fn assert_decodes(text: &str, plaintext: &str) {
        assert_reads(text, plaintext);
        assert!(run(text).success, "{text:?}");
    }

    #[test]
    fn decodes_the_issue_example() {
        // https://github.com/bee-san/Ciphey/issues/975
        assert_decodes("32 28 92 16", "GENIUS");
    }

    #[test]
    fn decodes_dcodes_examples() {
        assert_decodes("17 33 14 9 53 20 22 8 7", "CLASSIFICATION");
        assert_decodes("9,92,14,8,7", "FUSION");
        assert_decodes("20,37,8,7", "CARBON");
    }

    #[test]
    fn numbers_that_a1z26_or_decimal_reads_have_to_spell_words() {
        // NCFHG in A1Z26
        assert_decodes("14 3 6 8 7", "SILICON");
        assert_decodes("20-7-13 17-8-6-19-16", "CANAL CLOCKS");
        // #5I1 in Decimal
        assert_decodes("35 53 73 49", "BRITAIN");
        for text in [
            // hello, HELLO WORLD and Tap Code
            "8 5 12 12 15",
            "72 69 76 76 79 32 87 79 82 76 68",
            "2 3 1 5 3 1 3 1 3 4",
        ] {
            assert_eq!(run(text).unencrypted_text, None, "{text:?}");
        }
    }

    #[test]
    fn reads_every_element() {
        for (index, symbol) in SYMBOLS.iter().enumerate() {
            // With H and Ce it is neither A1Z26 nor Decimal
            let expected = format!("{}HCE", symbol.to_uppercase());
            assert_reads(&format!("{}-1-58", index + 1), &expected);
        }
        // A few places where a slip in the table would show
        for (number, symbol) in [(26, "Fe"), (57, "La"), (79, "Au"), (89, "Ac"), (118, "Og")] {
            assert_eq!(SYMBOLS[number - 1], symbol);
        }
    }

    #[test]
    fn reads_every_way_to_separate_numbers() {
        for text in [
            "32-28-92-16",
            "32, 28, 92, 16",
            "32, 28,92,16",
            "32;28;92;16",
            "32\n28\n92\n16\n",
            "32\t28\t92\t16",
            "  32  28  92  16  ",
            "[32, 28, 92, 16]",
            "032 028 092 016",
        ] {
            assert_reads(text, "GENIUS");
        }
    }

    #[test]
    fn a_wider_separator_is_a_space() {
        for text in [
            "53-16 1-53-16 56-6-19",
            "53,16 1,53,16 56,6,19",
            "53 16  1 53 16  56 6 19",
            "53 16 / 1 53 16 / 56 6 19",
            "53 16\n1 53 16\r\n56 6 19",
            "53, 16 / 1, 53, 16 / 56, 6, 19",
        ] {
            assert_reads(text, "IS HIS BACK");
        }
    }

    #[test]
    fn an_apostrophe_turns_a_symbol_around() {
        // He and Br backwards, then S
        assert_reads("2' 35' 16", "EHRBS");
    }

    #[test]
    fn symbols_that_are_character_codes_become_numbers() {
        // The start of nullcon HackIM 2015's "Crypto Question 1"
        let codes = "73 84 32 73 83 32 84 72 69";
        assert_reads("TaPoGeTaBiGePoHfTm", codes);
        assert_reads("Ta Po Ge Ta Bi Ge Po Hf Tm", codes);
        assert_reads("Ta-Po-Ge\nTa-Bi-Ge\nPo-Hf-Tm", codes);
        let result = Decoder::<DecimalDecoder>::new().crack(codes, &athena());
        assert_eq!(result.unencrypted_text.unwrap(), ["IT IS THE"]);
    }

    #[test]
    fn rejects_other_text() {
        for text in [
            "",
            "   ",
            "😀",
            "32 28 92 😀",
            "hello my name is panicky mc panic face!",
            "He was in his office",
            // One number
            "32",
            "- 32 -",
            // A date and a time
            "8/7/58",
            "20:7:22",
            // There are no elements 0 and 119
            "32 28 92 0",
            "32 28 92 119",
            "32 28 92 16777216",
            // Not whole numbers, or not only numbers
            "3.2 2.8 9.2",
            "32.28.92.16",
            "32 28 x 92 16",
            "32 28 9'2 16",
            // Binary, and the decimal codes of "hey"
            "01101000 01101001",
            "104 101 121",
            // Two symbols, symbols of control characters, and wrong capitals
            "TaPo",
            "CONFUSION",
            "TaPoGeH",
            "UUUU",
            "TAPOGE",
            "tapoge",
            "Ta Po ge",
        ] {
            let result = run(text);
            assert_eq!(result.unencrypted_text, None, "{text:?}");
            assert!(!result.success, "{text:?}");
        }
    }

    #[test]
    fn is_registered() {
        assert_eq!(get_decoder_by_name("Periodic table").components.len(), 1);
        // Cached results look their decoder up here
        let decoder = DECODER_MAP["Periodic table"].get::<DecoderType>();
        assert_eq!(decoder.get_name(), "Periodic table");
    }
}
