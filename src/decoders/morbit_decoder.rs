//! Cracks Morbit, Morse code written two symbols to a digit.
//!
//! The message is written in Morse code with an `x` after each letter and `xx` between
//! words, and one more `x` at the end if that makes the length even. Then each pair of symbols
//! becomes a digit from 1 to 9. Which pair gets which digit is the key, usually made from the
//! alphabetical order of the letters of a keyword. With `WISECRACK`:
//!
//! ```text
//! W I S E C R A C K
//! 9 5 8 4 2 7 1 3 6      O   N  C    E
//! . . . - - - x x x      --- -. -.-. .
//! . - x . - x . - x      -- -x -. x- .- .x .x  ->  2 7 4 3 5 8 8
//! ```
//!
//! See <https://www.cryptogram.org/downloads/aca.info/ciphers/Morbit.pdf> and
//! <https://www.dcode.fr/morbit-cipher>.
//!
//! There are 9! = 362,880 keys. The search gives the digits their pairs in the order they
//! first appear, and drops a partial key as soon as what it reads isn't Morse code or is less
//! likely to be a message than the digits are to be noise. That leaves few enough keys that
//! it takes 5 to 10 ms on most texts, whatever the length.
//!
//! Many keys read a short text as some letters, so the probability decides:
//! * A text's score is the log10 probability of its letters in English, each given the three
//!   before it, less a penalty for each word that isn't English and for each character that
//!   isn't a letter.
//! * It has to beat the probability of the digits if they are no message at all (see
//!   [`noise_score`]), with all the keys to choose from, by [`MIN_MARGIN`].
//!
//! Only the most likely text is shown to the checker. In a test with book sentences and
//! random keys, 83% of those with 10 or 11 letters (about 23 digits) were read exactly right,
//! 97% of those with 12 to 19 and all but one in 800 longer ones. Of 18,000 strings of 16 to
//! 40 random digits, 5 gave a message.

use super::crack_results::CrackResult;
use super::interface::{Crack, Decoder};
use super::pollux_decoder::MORSE;
use crate::checkers::english::is_known_word;
use crate::checkers::CheckerTypes;
use crate::storage::ngrams::LetterRun;
use gibberish_or_not::Sensitivity;
use log::{debug, trace};

/// Fewest digits tried. Shorter ones, up to about 6 letters, hardly ever have only one
/// likely reading.
const MIN_DIGITS: usize = 14;

/// Ciphertexts are often printed in groups of this many digits.
const GROUP: usize = 5;

/// log10 of the number of keys, 9!. With so many to choose from, the best of the texts that
/// noise can be read as is that much likelier than one of them.
const KEYS: f64 = 5.56;

/// How much likelier a text has to be than noise, in powers of ten.
const MIN_MARGIN: f64 = 2.5;

/// Added to the score for each word that isn't English.
const UNKNOWN_WORD: f64 = -2.0;

/// Added to the score for each digit or punctuation mark. Their Morse codes are long, so
/// wrong keys would make many of them otherwise.
const NOT_A_LETTER: f64 = -3.0;

/// log10 probability that a digit after four that came before is the same one as then, if
/// the digits are a repeated pattern...
const REPEATED: f64 = -0.05;

/// ...and that it is one of the others.
const NOT_REPEATED: f64 = -1.9;

/// The search stops after reading this many digits, which takes about 50 ms. The slowest of
/// 3,600 sentences took 840,000. Only some repeated patterns take more than this.
const MAX_WORK: usize = 2_000_000;

/// The Morbit cracker. Call:
/// `let decoder = Decoder::<MorbitDecoder>::new()` to create one,
/// and `decoder.crack(text, &checker)` to crack `text`.
/// ```
/// use ciphey::checkers::{athena::Athena, checker_type::{Check, Checker}, CheckerTypes};
/// use ciphey::decoders::interface::{Crack, Decoder};
/// use ciphey::decoders::morbit_decoder::MorbitDecoder;
///
/// let decoder = Decoder::<MorbitDecoder>::new();
/// let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
///
/// let result = decoder.crack("9911485932657275859396", &checker);
/// assert!(result.success);
/// assert_eq!(result.unencrypted_text.unwrap()[0], "HELLO WORLD");
/// assert_eq!(
///     result.key.unwrap(),
///     "..=9 .-=5 .x=8 -.=4 --=2 -x=7 x.=1 x-=3 xx=6"
/// );
/// ```
pub struct MorbitDecoder;

impl Crack for Decoder<MorbitDecoder> {
    fn new() -> Decoder<MorbitDecoder> {
        Decoder {
            name: "Morbit",
            description: "Morbit writes a message in Morse code, with x between letters and xx between words, and replaces each pair of symbols with a digit from 1 to 9. The key says which digit each of the nine pairs gets. Tries the keys that read the digits as Morse code and checks the most likely English text.",
            link: "https://www.dcode.fr/morbit-cipher",
            tags: vec!["morbit", "morse", "fractionated", "classic", "cipher"],
            popularity: 0.3,
            phantom: std::marker::PhantomData,
        }
    }

    /// On success the plaintext, in capitals, is the only element of `unencrypted_text`, and
    /// `key` lists the digit of each pair: `..=9 .-=5 .x=8 -.=4 --=2 -x=7 x.=1 x-=3 xx=6`.
    /// Pairs that aren't in the message are left out.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying Morbit with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());
        let Some(solution) = ciphertext_digits(text).and_then(|digits| solve(&digits)) else {
            return results;
        };
        let check = checker
            .with_sensitivity(Sensitivity::Low)
            .check(&solution.text);
        debug!(
            "Morbit reads {:?}, identified: {}",
            solution.text, check.is_identified
        );
        if check.is_identified {
            results.key = Some(format_key(&solution.pairs));
            results.unencrypted_text = Some(vec![solution.text]);
            results.update_checker(&check);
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

/// The digits of `text` if it can be Morbit: at least [`MIN_DIGITS`] digits from 1 to 9, and
/// nothing else but whitespace around them and between groups of [`GROUP`].
fn ciphertext_digits(text: &str) -> Option<Vec<u8>> {
    if !text
        .bytes()
        .all(|b| matches!(b, b'1'..=b'9') || b.is_ascii_whitespace())
    {
        return None;
    }
    let groups: Vec<&str> = text.split_ascii_whitespace().collect();
    let (last, rest) = groups.split_last()?;
    if !rest.is_empty() && (last.len() > GROUP || rest.iter().any(|group| group.len() != GROUP)) {
        return None;
    }
    let digits: Vec<u8> = groups
        .iter()
        .flat_map(|group| group.bytes())
        .map(|b| b - b'0')
        .collect();
    (digits.len() >= MIN_DIGITS).then_some(digits)
}

/// Two Morse symbols, `3 * first + second`, with 0 for a dot, 1 for a dash and
/// [`SEPARATOR`].
type Pair = u8;

/// The `x` between letters, as a symbol.
const SEPARATOR: u8 = 2;

/// Stands for the pair of a digit that has none yet. The pairs are 0 to 8.
const UNKNOWN: Pair = 9;

/// The pair of each digit, or [`UNKNOWN`]. Index 0 isn't used.
type Pairs = [Pair; 10];

/// `..=9 .-=5 .x=8 -.=4 --=2 -x=7 x.=1 x-=3 xx=6`
fn format_key(pairs: &Pairs) -> String {
    ["..", ".-", ".x", "-.", "--", "-x", "x.", "x-", "xx"]
        .iter()
        .zip(0..)
        .filter_map(|(symbols, pair)| {
            let digit = pairs.iter().position(|&p| p == pair)?;
            Some(format!("{symbols}={digit}"))
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// What a key reads.
#[derive(Debug, Clone, PartialEq)]
struct Solution {
    /// The message
    text: String,
    /// The key
    pairs: Pairs,
}

/// The most likely message in `digits`, if it is likely enough.
fn solve(digits: &[u8]) -> Option<Solution> {
    let mut search = Search {
        digits,
        pairs: [UNKNOWN; 10],
        text: Vec::with_capacity(2 * digits.len()),
        min_score: noise_score(digits) + KEYS + MIN_MARGIN,
        best: None,
        work: 0,
    };
    let start = Reading {
        code: 1,
        // A message doesn't start with a separator
        separators: 2,
        run: LetterRun::default(),
        score: 0.0,
    };
    search.read_from(0, start);
    search.best
}

/// The log10 probability of `digits` if they aren't a message: random digits, or a pattern
/// that repeats, whichever is likelier. English repeats itself too, but in much less than
/// half of the digits.
fn noise_score(digits: &[u8]) -> f64 {
    let random = -(9f64.log10());
    // The digit that came after each four digits the last time, or 0
    let mut next = vec![0; 10_000];
    let mut last_four = 0;
    let mut repeats = 0.0;
    for (position, &digit) in digits.iter().enumerate() {
        repeats += match next[last_four] {
            0 => random,
            expected if expected == digit => REPEATED,
            _ => NOT_REPEATED,
        };
        if position >= 4 {
            next[last_four] = digit;
        }
        last_four = (last_four * 10 + usize::from(digit)) % next.len();
    }
    repeats.max(random * digits.len() as f64)
}

/// How far a key has read the digits.
#[derive(Debug, Clone, Copy)]
struct Reading {
    /// The dots and dashes of the letter being read, as an index of [`MORSE`]: 1 if there
    /// are none
    code: usize,
    /// How many separators came after the last dot or dash
    separators: u8,
    /// The last letters
    run: LetterRun,
    /// The score of the text so far, without the penalty for unknown words
    score: f64,
}

/// The key search.
struct Search<'a> {
    /// The ciphertext, digits from 1 to 9
    digits: &'a [u8],
    /// The key so far
    pairs: Pairs,
    /// What it reads
    text: Vec<u8>,
    /// Texts have to score more than this. A score only goes down as more of the text is
    /// read, so a key can be dropped as soon as it is below.
    min_score: f64,
    /// The best solution so far
    best: Option<Solution>,
    /// How many digits have been read
    work: usize,
}

impl Search<'_> {
    /// Reads the digits from `position` on. At the first one without a pair, tries each pair
    /// that no other digit has.
    fn read_from(&mut self, position: usize, mut reading: Reading) {
        for position in position..self.digits.len() {
            let digit = usize::from(self.digits[position]);
            let pair = self.pairs[digit];
            if pair == UNKNOWN {
                let length = self.text.len();
                for pair in 0..UNKNOWN {
                    if !self.pairs.contains(&pair) {
                        self.pairs[digit] = pair;
                        self.read_from(position, reading);
                        self.pairs[digit] = UNKNOWN;
                        self.text.truncate(length);
                    }
                }
                return;
            }
            self.work += 1;
            if self.work > MAX_WORK
                || !self.read_symbol(pair / 3, &mut reading)
                || !self.read_symbol(pair % 3, &mut reading)
            {
                return;
            }
        }
        self.finish(reading);
    }

    /// Reads a dot, a dash or a separator. `false` if no message starts like that, or only
    /// one that is too unlikely.
    fn read_symbol(&mut self, symbol: u8, reading: &mut Reading) -> bool {
        if symbol != SEPARATOR {
            reading.separators = 0;
            reading.code = reading.code << 1 | usize::from(symbol);
            return reading.code < MORSE.len();
        }
        reading.separators += 1;
        match reading.separators {
            1 => self.end_letter(reading),
            2 => {
                self.text.push(b' ');
                true
            }
            _ => false,
        }
    }

    /// Adds the character whose dots and dashes were read. `false` if there is none, or if it
    /// makes the text too unlikely.
    fn end_letter(&mut self, reading: &mut Reading) -> bool {
        let character = MORSE[reading.code];
        reading.code = 1;
        reading.score += match character {
            0 => return false,
            letter if letter.is_ascii_alphabetic() => reading.run.push(letter),
            _ => NOT_A_LETTER,
        };
        self.text.push(character);
        reading.score > self.min_score
    }

    /// Keeps the text as the best one if it is, at the end of the digits.
    fn finish(&mut self, mut reading: Reading) {
        if reading.separators == 0 && !self.end_letter(&mut reading) {
            return;
        }
        // The Morse alphabet is ASCII
        let text = String::from_utf8_lossy(&self.text);
        let score = reading.score + UNKNOWN_WORD * unknown_words(&text) as f64;
        if score > self.min_score {
            self.min_score = score;
            self.best = Some(Solution {
                text: text.trim_end().to_string(),
                pairs: self.pairs,
            });
        }
    }
}

/// How many words of `text` aren't English. Punctuation around them and numbers don't count.
fn unknown_words(text: &str) -> usize {
    text.split(' ')
        .map(|word| word.trim_matches(|c: char| !c.is_ascii_alphabetic()))
        .filter(|word| !word.is_empty() && !is_known_word(&word.to_ascii_lowercase()))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkers::{
        athena::Athena,
        checker_type::{Check, Checker},
    };
    use crate::decoders::morse_code::morse_to_alphanumeric;
    use crate::filtration_system::{get_all_decoders, get_decoder_by_name};

    /// `HELLO WORLD`, the example of issue #1001.
    const ISSUE: &str = "9911485932657275859396";

    /// The key of the keyword WISECRACK, which the issue and the ACA use.
    const WISECRACK: &str = "..=9 .-=5 .x=8 -.=4 --=2 -x=7 x.=1 x-=3 xx=6";

    /// `plaintext` in Morbit, with the digits of the pairs `..`, `.-`, `.x`, `-.` and so on.
    fn encrypt(plaintext: &str, key: [u8; 9]) -> String {
        let codes: Vec<String> = (1..=6)
            .flat_map(|length| {
                (0..1 << length).map(move |bits: u32| {
                    (0..length)
                        .map(|i| if bits >> i & 1 == 0 { '.' } else { '-' })
                        .collect()
                })
            })
            .collect();
        let mut morse = String::new();
        for c in plaintext.chars() {
            if c != ' ' {
                let letter = c.to_string();
                morse += codes
                    .iter()
                    .find(|code| morse_to_alphanumeric(code) == Some(letter.as_str()))
                    .unwrap();
            }
            morse.push('x');
        }
        if morse.len() % 2 == 1 {
            morse.push('x');
        }
        let symbols: Vec<usize> = morse.chars().map(|c| ".-x".find(c).unwrap()).collect();
        symbols
            .chunks(2)
            .map(|pair| char::from(b'0' + key[3 * pair[0] + pair[1]]))
            .collect()
    }

    /// `crack` with the Athena checker.
    fn crack(text: &str) -> CrackResult {
        let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<MorbitDecoder>::new().crack(text, &checker)
    }

    /// Asserts that `ciphertext` is cracked, and returns the key.
    #[track_caller]
    fn assert_cracks(ciphertext: &str, plaintext: &str) -> String {
        let result = crack(ciphertext);
        assert!(result.success, "{ciphertext:?} wasn't cracked");
        assert_eq!(result.unencrypted_text.unwrap(), [plaintext]);
        result.key.unwrap()
    }

    /// Asserts that nothing is returned for `text`.
    #[track_caller]
    fn assert_rejects(text: &str) {
        let result = crack(text);
        assert!(!result.success, "{text:?}: {result:?}");
        assert!(result.unencrypted_text.is_none(), "{text:?}: {result:?}");
        assert!(result.key.is_none(), "{text:?}: {result:?}");
    }

    #[test]
    fn cracks_the_issue_example() {
        assert_eq!(assert_cracks(ISSUE, "HELLO WORLD"), WISECRACK);
        assert_eq!(encrypt("HELLO WORLD", [9, 5, 8, 4, 2, 7, 1, 3, 6]), ISSUE);
        // Without the separators at the end
        assert_cracks(ISSUE.strip_suffix('6').unwrap(), "HELLO WORLD");
    }

    #[test]
    fn cracks_the_aca_example() {
        // The American Cryptogram Association's page, in groups of five digits
        let ciphertext = "27435 88151 28274 65679 378";
        assert_eq!(assert_cracks(ciphertext, "ONCE UPON A TIME"), WISECRACK);
        let one_group = ciphertext.replace(' ', "");
        assert_cracks(&format!("{one_group}\n"), "ONCE UPON A TIME");
    }

    #[test]
    fn cracks_dcodes_key() {
        // MORSECODE is 568931724. dCode's own example, MORE BITS, is too short.
        let key = [5, 6, 8, 9, 3, 1, 7, 2, 4];
        assert_eq!(encrypt("MORE BITS", key), "32379749578158");
        assert_eq!(
            assert_cracks(
                &encrypt("MEET ME AT THE BRIDGE", key),
                "MEET ME AT THE BRIDGE"
            ),
            "..=5 .-=6 .x=8 -.=9 --=3 -x=1 x.=7 x-=2 xx=4"
        );
    }

    #[test]
    fn cracks_numbers_punctuation_and_text_without_spaces() {
        for plaintext in [
            "THE TRAIN LEAVES AT 1230, NOT AT 1300.",
            "WEAREDISCOVEREDFLEEATONCE",
        ] {
            assert_cracks(&encrypt(plaintext, [3, 1, 4, 5, 9, 2, 6, 8, 7]), plaintext);
        }
    }

    #[test]
    fn the_key_leaves_out_pairs_that_are_not_in_the_message() {
        // No `.-` and no `--`
        let plaintext = "SHE IS IN THE HIGH SEAS";
        assert_eq!(
            assert_cracks(&encrypt(plaintext, [1, 2, 3, 4, 5, 6, 7, 8, 9]), plaintext),
            "..=1 .x=3 -.=4 -x=6 x.=7 x-=8 xx=9"
        );
    }

    #[test]
    fn rejects_other_text() {
        for text in [
            "",
            "😂",
            "hello world",
            "The quick brown fox jumps over the lazy dog.",
            // Too short, a 0, a letter, and groups that aren't of five
            "9911485932657",
            "99114859326572758593960",
            "9911485932657275859396a",
            "991148 593265 727585 9396",
            // Random digits, and digits of pi and e
            "5928374619283746152938",
            "31415926535897932384626433832795",
            "271828182845914523536287471352662497757247",
        ] {
            assert_rejects(text);
        }
    }

    #[test]
    fn rejects_repeated_patterns() {
        // Without the second half of noise_score most of these are messages like
        // `BATH BATH BATH`
        for text in [
            "123456789",
            "987654321",
            "12",
            "7",
            "1234",
            "52718",
            "4662817395",
        ] {
            assert_rejects(&text.repeat(10));
        }
    }

    #[test]
    fn rejects_other_ciphers_with_digits() {
        for text in [
            // MEET ME AT THE OLD LIGHTHOUSE in the Polybius square, T9 and Multi-tap
            "321515443215114444231534311431242223442334454315",
            "633863288436535444846873",
            "6333386332884433666555355544444484466688777733",
            // MEET ME BY THE BRIDGE in A1Z26 and ACROSS THE RIVER in decimal, without the
            // letters that have a 0
            "13552013522520852189475",
            "6567827983838472698273866982",
        ] {
            assert_rejects(text);
        }
    }

    #[test]
    fn noise_can_be_random_or_a_pattern() {
        let per_digit = |text: &str| {
            let digits: Vec<u8> = text.bytes().map(|b| b - b'0').collect();
            noise_score(&digits) / digits.len() as f64
        };
        assert!((per_digit(ISSUE) + 9f64.log10()).abs() < 1e-9);
        assert!(per_digit(&"4662817395".repeat(20)) > -0.15);
    }

    #[test]
    fn is_registered() {
        let found = get_decoder_by_name("Morbit");
        assert_eq!(found.components.len(), 1);
        assert!(!found.components[0].get_tags().contains(&"decoder"));
        // Results of the same step that tie keep this order, and ROT47 turns digits into
        // others that can pass for a known kind of number
        let decoders = get_all_decoders().components;
        let position = |name: &str| decoders.iter().position(|d| d.get_name() == name).unwrap();
        assert!(position("Morbit") < position("rot47"));
    }
}
