//! Cracks the Trifid cipher (Félix Delastelle, 1902), which splits letters into the layer, the
//! row and the column they have in a 3×3×3 cube and mixes those up.
//!
//! ```text
//!     layer 1   layer 2   layer 3     plaintext    D E F E N
//!       1 2 3     1 2 3     1 2 3     layer        1 1 3 1 2
//! 1     E P S     M . Z     F G O     row          2 1 1 1 3
//! 2     D U C     L K X     R I J     column       1 1 1 1 1
//! 3     V W Y     N B T     H A Q
//!                                     read off     113 122 111 311 111
//!                                     ciphertext   S   U   E   F   E
//! ```
//!
//! The layers of a block of letters are written down, then the rows, then the columns, and every
//! three numbers are the layer, row and column of a ciphertext letter. The length of the blocks
//! is the period; without one the whole message is one block. The cube is often a keyword
//! without its repeated letters, then the rest of the alphabet. It has 27 cells, so there is a
//! symbol after Z: a plus sign for Delastelle and
//! [Wikipedia](https://en.wikipedia.org/wiki/Trifid_cipher), a full stop in the example above,
//! `#` for the American Cryptogram Association.
//!
//! The key is the cube and the period: 2 to 15, or the whole message. These cubes are tried:
//! 1. The cube of the example above, and about 140 keywords that puzzles like.
//! 2. The 11,800 words of `src/storage/ngrams/english_words.txt`.
//! 3. If those don't work and there are 200 letters or more: any cube, by simulated annealing
//!    over swaps of its letters. The period is known by then, because the ciphertext letters
//!    that share plaintext letters are a third of a period apart, and some pairs of them repeat
//!    more often than chance (see [`period_evidence`]).
//!
//! The more keys are tried, the likelier it is that one of them turns a text into English by
//! chance, so a plaintext needs more evidence the longer the list is that its keyword came from
//! (see [`MIN_MARGIN`]). In practice it takes about 16 letters for 1 and 20 for 2.
//!
//! Text that can't be Trifid is rejected in one pass: too few letters, many digits, or the letter
//! frequencies of English.
//!
//! Spaces, other punctuation and case stay where they are, unless the spaces only split the
//! letters into groups.

use super::bifid_decoder::{excess_repeats, COMMON_KEYWORDS};
use super::crack_results::CrackResult;
use super::interface::{Crack, Decoder};
use super::playfair_decoder::{chi_squared, index_of_coincidence, Fnv, Rng};
use super::redefence_decoder::{NOT_A_LETTER, PAIRS};
use super::route_transposition_decoder::drops_whitespace;
use crate::checkers::CheckerTypes;
use crate::clock::Instant;
use crate::storage::ngrams::{LetterRun, QUADGRAM_SCALE};
use crate::storage::ENGLISH_FREQS;
use gibberish_or_not::Sensitivity;
use log::{debug, trace};
use once_cell::sync::Lazy;
use std::time::Duration;

/// Fewest letters. Shorter English hardly ever has the evidence that a common keyword takes.
const MIN_LETTERS: usize = 10;

/// Longer texts are left alone, so the checks before the search stay cheap.
const MAX_BYTES: usize = 10_000;

/// The number that the 27th symbol has among the letters, which are 0 to 25.
const EXTRA: u8 = NOT_A_LETTER as u8;

/// What the 27th symbol can be (see [`extra_symbol`]).
const EXTRA_SYMBOLS: &str = "+#_*&@$%.";

/// The most common 27th symbol, and the one of a text that has none.
const FULL_STOP: char = '.';

/// The other common one.
const PLUS_SIGN: char = '+';

/// The longest period tried, other than the whole message.
const MAX_PERIOD: usize = 15;

/// The plain alphabet, the cube of the example above, which is
/// [Practical Cryptography's](http://practicalcryptography.com/ciphers/trifid-cipher/), and
/// keywords that go with this cipher, the second of them Wikipedia's. The American Cryptogram
/// Association's is one of the [`COMMON_KEYWORDS`].
const TRIFID_KEYWORDS: [&str; 5] = [
    "A",
    "EPSDUCVWYM.ZLKXNBTFGORIJHAQ",
    "FELIXMARIEDELASTELLE",
    "FELIXDELASTELLE",
    "TRIFID",
];

/// A plaintext has to be this many powers of ten likelier as English than as random letters,
/// after dividing by the number of keys it is the best of.
const MIN_MARGIN: f64 = 3.0;

/// The same for each letter of the plaintext. 99% of English texts of 40 letters or more have
/// 0.3 or more. Long texts that a similar keyword decrypts in part have less.
const MIN_EVIDENCE_PER_LETTER: f64 = 0.25;

/// How many powers of ten unlikelier each random letter is, log10(27).
const RANDOM_LETTER: f64 = 1.431_363_764_158_987_3;

/// The evidence for English of a 27th symbol in the plaintext, where it is a full stop or
/// stands for one, as if it were every 50th letter.
const EXTRA_EVIDENCE: f64 = -0.27;

/// A key is dropped as soon as what it has read is this many powers of ten likelier as random
/// letters than as English. For two in three wrong keys the first four letters are enough: four
/// letters that English never has in a row have 3.83. One in 800 sentences dips that far, most of
/// them because they start with a name. CIPHEYIS has 3.65.
const MAX_DIP: f64 = 3.7;

/// The numbers in [`EVIDENCE`] are powers of ten times this.
const EVIDENCE_SCALE: f64 = 20.0;

/// The keyword search reads this many letters. More don't change which key is best.
const KEYWORD_SEARCH_LETTERS: usize = 100;

/// The fewest letters for the whole dictionary. Shorter English hardly ever has the evidence it
/// takes.
const DICTIONARY_MIN_LETTERS: usize = 14;

/// Minimum [`chi_squared`] of the letter frequencies against English's. More than 99% of Trifid
/// ciphertexts have more, whatever their length. From 40 letters on, most English texts and
/// transpositions of them have less.
const MIN_CHI_SQUARED: f64 = 0.85;

/// Highest index of coincidence of a long ciphertext. Trifid evens the letters out. English and
/// substitutions of it have 0.066, and text that uses few letters, such as Baconian, more.
const MAX_IOC: f64 = 0.056;

/// This divided by the number of letters is added to [`MAX_IOC`], since short texts vary more.
/// Together they let through more than 99.5% of ciphertexts of 10 to 500 letters.
const IOC_SPREAD: f64 = 1.2;

/// The fewest letters for the annealing. It finds the cube of about a sixth of the texts of this
/// length, of 40% with 250 letters and of 90% with 500.
const ANNEALING_MIN_LETTERS: usize = 200;

/// Minimum [`period_evidence`] for the annealing. Four in ten random texts have more, but texts
/// that aren't Trifid hardly ever get this far (see [`likely_periods`]).
const MIN_PERIOD_EVIDENCE: f64 = 2.0;

/// The annealing scores this many letters. More cost time and hardly help it find the cube.
const ANNEALING_LETTERS: usize = 500;

/// The most annealing runs. The search stops at the first that finds the cube.
const RUNS: u64 = 16;

/// Swaps tried in a run.
const SWAPS_PER_RUN: u32 = 100_000;

/// The temperature of the annealing for each letter it scores, in log10 probability. It stays
/// the same during a run. Of 0.006 to 0.02, 0.008 to 0.01 found the cube most often.
const TEMPERATURE_PER_LETTER: f64 = 0.009;

/// No run starts, and none but the first goes on, after this long. The search can't stop a
/// decoder that is running. Playfair and Bifid allow themselves the same.
const TIME_LIMIT: Duration = Duration::from_millis(1_500);

/// The Trifid cracker. Call:
/// `let decoder = Decoder::<TrifidDecoder>::new()` to create one,
/// and `decoder.crack(text, &checker)` to crack `text`.
/// ```
/// use ciphey::decoders::trifid_decoder::TrifidDecoder;
/// use ciphey::decoders::interface::{Crack, Decoder};
/// use ciphey::checkers::{athena::Athena, CheckerTypes, checker_type::{Check, Checker}};
///
/// let decoder = Decoder::<TrifidDecoder>::new();
/// let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
///
/// let result = decoder.crack("SUEFECPHSEGYYJIXIMFOFOCEJLBSP", &checker);
/// assert!(result.success);
/// assert_eq!(result.unencrypted_text.unwrap()[0], "DEFENDTHEEASTWALLOFTHECASTLE.");
/// assert_eq!(result.key.unwrap(), "EPSDUCVWYM.ZLKXNBTFGORIJHAQ, period=5");
/// ```
pub struct TrifidDecoder;

impl Crack for Decoder<TrifidDecoder> {
    fn new() -> Decoder<TrifidDecoder> {
        Decoder {
            name: "Trifid",
            description: "Trifid cipher: the layers, rows and columns that letters have in a keyed 3x3x3 cube are written down separately and read off as new letters, in blocks of a fixed length. Tries keywords from about 16 letters of ciphertext, and any cube from 200, by simulated annealing scored with English letter pairs.",
            link: "https://en.wikipedia.org/wiki/Trifid_cipher",
            tags: vec!["trifid", "fractionated", "polybius", "classic", "cipher"],
            popularity: 0.2,
            phantom: std::marker::PhantomData,
        }
    }

    /// Searches for the cube and the period. On success the plaintext is the only element of
    /// `unencrypted_text`, and `key` is the keyword and the period, as in `CIPHEY, period=5`,
    /// or `CIPHEY` if the whole message is one block. If there is no keyword it has the 27
    /// symbols of the cube, layer by layer. When the checker doesn't accept a decryption that
    /// reads like English, it is returned unconfirmed, so the search can keep decoding it.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying Trifid with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());
        let Some((letters, extra)) = parse(text) else {
            return results;
        };
        if let Some(solution) = solve(&letters) {
            let (plaintext, key) = solution.written_like(text, extra);
            debug!("Trifid found {plaintext:?} with {key}");
            let checker = checker.with_sensitivity(Sensitivity::Low);
            results.update_checker(&checker.check(&plaintext));
            results.unencrypted_text = Some(vec![plaintext]);
            results.key = Some(key);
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

/// The number of a letter, in either case, or of the 27th symbol, `extra`.
fn letter_of(c: char, extra: char) -> Option<u8> {
    match c {
        'a'..='z' => Some(c as u8 - b'a'),
        'A'..='Z' => Some(c as u8 - b'A'),
        _ => (c == extra).then_some(EXTRA),
    }
}

/// The upper-case letter with this number, or `extra`, the 27th symbol.
fn char_of(letter: u8, extra: char) -> char {
    if letter == EXTRA {
        extra
    } else {
        char::from(b'A' + letter)
    }
}

/// The 27th symbol of `text`: the first of the [`EXTRA_SYMBOLS`] that it has. If its full stops
/// end sentences they are punctuation, which the cipher left alone. The symbol is a plus sign
/// then, and the text happens to have none.
fn extra_symbol(text: &str) -> char {
    let mut symbols = EXTRA_SYMBOLS.chars();
    let symbol = symbols.find(|&symbol| text.contains(symbol));
    if symbol == Some(FULL_STOP) && ends_sentences(text) {
        PLUS_SIGN
    } else {
        symbol.unwrap_or(FULL_STOP)
    }
}

/// Whether most full stops of `text` have a space and a capital letter after them, or nothing.
fn ends_sentences(text: &str) -> bool {
    let mut stops = 0;
    let mut inside = 0;
    for after in text.split(FULL_STOP).skip(1) {
        let next = after.chars().find(char::is_ascii_alphabetic);
        stops += 1;
        inside += usize::from(
            after.starts_with(|c: char| c.is_ascii_alphabetic())
                || next.is_some_and(|c| c.is_ascii_lowercase()),
        );
    }
    inside * 2 < stops && !drops_whitespace(&text.replace(FULL_STOP, "A"))
}

/// Runs the cheap checks on `text` and returns its letters and its 27th symbol.
fn parse(text: &str) -> Option<(Vec<u8>, char)> {
    if !(MIN_LETTERS..=MAX_BYTES).contains(&text.len()) {
        return None;
    }
    let extra = extra_symbol(text);
    let mut counts = [0; 27];
    let (mut others, mut digits, mut lower_upper) = (0, 0, 0);
    let mut previous = ' ';
    for c in text.chars() {
        match letter_of(c, extra) {
            Some(letter) => counts[usize::from(letter)] += 1,
            None => others += usize::from(!c.is_whitespace()),
        }
        digits += usize::from(c.is_ascii_digit());
        // Where the case is kept, it changes inside a word if a full stop became a letter
        lower_upper += usize::from(previous.is_ascii_lowercase() && c.is_ascii_uppercase());
        previous = c;
    }
    let total: usize = counts.iter().sum();
    if total < MIN_LETTERS
        || others * 5 > total
        // In Base32 there is one for every four letters
        || digits * 10 > total
        || lower_upper > 1 + total / 40
        || index_of_coincidence(&counts, total) > MAX_IOC + IOC_SPREAD / total as f64
        || chi_squared(&counts, total) < MIN_CHI_SQUARED
    {
        return None;
    }
    let letters: Vec<u8> = text.chars().filter_map(|c| letter_of(c, extra)).collect();
    // `ABCDEABCDEABCDE` decrypts to a pattern that repeats too, which soon looks like English
    let repeats = (1..=total / 2).any(|length| letters.starts_with(&letters[length..]));
    (!repeats).then_some((letters, extra))
}

/// The letter in each cell of the cube: the rows of the first layer from top to bottom, then
/// those of the second and the third.
type Cube = [u8; 27];

/// The cube made from `keyword`: its letters and its 27th symbol, if it has one, each once, then
/// the rest of the alphabet in order and the symbol. The 27 symbols of a cube are their own
/// keyword. Whitespace is ignored.
///
/// `None` if `keyword` has no letters, or two symbols that aren't letters, or a digit.
fn cube_from_keyword(keyword: &str) -> Option<(Cube, Option<char>)> {
    let symbols = keyword.chars().filter(|c| !c.is_whitespace());
    let extra = symbols.clone().find(|c| !c.is_alphanumeric());
    let mut cube = Vec::with_capacity(27);
    // One bit for each letter that has a cell
    let mut placed = 0u32;
    let mut place = |letter: u8| {
        if placed & (1 << letter) == 0 {
            placed |= 1 << letter;
            cube.push(letter);
        }
    };
    let mut has_letters = false;
    for c in symbols {
        has_letters |= c.is_ascii_alphabetic();
        place(letter_of(c, extra.unwrap_or(FULL_STOP))?);
    }
    (0..=EXTRA).for_each(place);
    let cube = cube.try_into().ok()?;
    has_letters.then_some((cube, extra))
}

/// A coordinate of a ciphertext letter: three times the letter, plus 1 for its row or 2 for its
/// column.
type Coordinate = u8;

/// The three coordinates of the ciphertext that are the layer, the row and the column of each
/// plaintext letter. They depend on the period, but not on the cube.
fn coordinates(ciphertext: &[u8], period: usize) -> Vec<[Coordinate; 3]> {
    ciphertext
        .chunks(period)
        .flat_map(|block| {
            let coordinate = |i: usize| 3 * block[i / 3] + (i % 3) as u8;
            (0..block.len()).map(move |i| [0, 1, 2].map(|axis| coordinate(axis * block.len() + i)))
        })
        .collect()
}

/// A cube, and where its letters are.
#[derive(Debug, Clone, Copy)]
struct Key {
    /// The letter in each cell.
    cube: Cube,
    /// The value, 0 to 2, of each [`Coordinate`].
    values: [u8; 81],
}

impl Key {
    /// The key with this cube.
    fn new(cube: Cube) -> Key {
        let values = [0; 81];
        let mut key = Key { cube, values };
        (0..27).for_each(|cell| key.put(cell, cube[cell]));
        key
    }

    /// Puts `letter` into `cell`.
    fn put(&mut self, cell: usize, letter: u8) {
        self.cube[cell] = letter;
        let first = 3 * usize::from(letter);
        let axes = [cell / 9, cell / 3 % 3, cell % 3];
        self.values[first..first + 3].copy_from_slice(&axes.map(|value| value as u8));
    }

    /// Swaps the letters of two cells.
    fn swap(&mut self, a: usize, b: usize) {
        let (in_a, in_b) = (self.cube[a], self.cube[b]);
        self.put(a, in_b);
        self.put(b, in_a);
    }

    /// The plaintext letter that has these coordinates.
    fn letter(&self, coordinates: [Coordinate; 3]) -> u8 {
        let [layer, row, column] = coordinates.map(|i| self.values[usize::from(i)]);
        self.cube[usize::from(layer * 9 + row * 3 + column)]
    }

    /// Decrypts a whole text.
    fn decrypt<'a>(&'a self, coordinates: &'a [[Coordinate; 3]]) -> impl Iterator<Item = u8> + 'a {
        coordinates.iter().map(|&letter| self.letter(letter))
    }
}

/// A decryption of the whole text.
#[derive(Debug, Clone, PartialEq)]
struct Solution {
    /// The plaintext letters.
    letters: Vec<u8>,
    /// The keyword, or `None` if it is the cube.
    keyword: Option<&'static str>,
    /// The cube.
    cube: Cube,
    /// The period, or `None` if the whole message is one block.
    period: Option<usize>,
}

impl Solution {
    /// The decryption of `ciphertext` with a cube.
    fn new(ciphertext: &[u8], keyword: Option<&'static str>, key: &Key, period: usize) -> Solution {
        Solution {
            letters: key.decrypt(&coordinates(ciphertext, period)).collect(),
            keyword,
            cube: key.cube,
            period: (period < ciphertext.len()).then_some(period),
        }
    }

    /// The plaintext, with everything of `text` kept that isn't a letter, and the key. `extra`
    /// is the 27th symbol.
    fn written_like(&self, text: &str, extra: char) -> (String, String) {
        let cube = || self.cube.map(|letter| char_of(letter, extra));
        let name = self
            .keyword
            .map_or_else(|| cube().iter().collect(), str::to_string);
        (
            with_layout_of(text, &self.letters, extra),
            key_string(&name, self.period),
        )
    }
}

/// The key as [`CrackResult::key`] has it.
fn key_string(name: &str, period: Option<usize>) -> String {
    period.map_or_else(
        || name.to_string(),
        |period| format!("{name}, period={period}"),
    )
}

/// `text` with its letters and its 27th symbol, `extra`, replaced by `letters`. They have the
/// case of the letter they replace, or of the one before it if that is the symbol. Spaces that
/// only split the text into groups are dropped.
fn with_layout_of(text: &str, letters: &[u8], extra: char) -> String {
    let drop_spaces = drops_whitespace(&text.replace(extra, "A"));
    let mut letters = letters.iter();
    let mut lower = false;
    text.chars()
        .filter(|c| !(drop_spaces && c.is_whitespace()))
        .map(|c| {
            if c.is_ascii_alphabetic() {
                lower = c.is_ascii_lowercase();
            }
            match letter_of(c, extra).and_then(|_| letters.next()) {
                Some(&letter) if lower => char_of(letter, extra).to_ascii_lowercase(),
                Some(&letter) => char_of(letter, extra),
                None => c,
            }
        })
        .collect()
}

/// Decrypts `ciphertext`, letters that passed [`parse`], if it finds the key.
fn solve(ciphertext: &[u8]) -> Option<Solution> {
    solve_with_keywords(ciphertext).or_else(|| solve_by_annealing(ciphertext))
}

/// Looks for a keyword that decrypts `ciphertext`.
fn solve_with_keywords(ciphertext: &[u8]) -> Option<Solution> {
    let long_enough = ciphertext.len() >= DICTIONARY_MIN_LETTERS;
    let dictionary = long_enough.then(|| best_keyword(ciphertext, &DICTIONARY));
    // A keyword that is similar to the right one decrypts a part of the text, so one that is on
    // the short list can still lose to one that isn't
    let found = [dictionary.flatten(), best_keyword(ciphertext, &COMMON)];
    let best = found
        .into_iter()
        .flatten()
        .max_by(|a, b| a.0.total_cmp(&b.0));
    best.map(|(_, solution)| solution)
}

/// Keywords with their cubes.
type Keywords = Vec<(&'static str, Key)>;

/// The [`Keywords`] of `words`.
fn keywords(words: impl Iterator<Item = &'static str>) -> Keywords {
    words
        .filter_map(|word| Some((word, Key::new(cube_from_keyword(word)?.0))))
        .collect()
}

/// The [`TRIFID_KEYWORDS`] and the [`COMMON_KEYWORDS`].
static COMMON: Lazy<Keywords> = Lazy::new(|| {
    let common = COMMON_KEYWORDS.split_ascii_whitespace();
    keywords(TRIFID_KEYWORDS.into_iter().chain(common))
});

/// The dictionary's words.
static DICTIONARY: Lazy<Keywords> = Lazy::new(|| {
    let lines = include_str!("../storage/ngrams/english_words.txt").lines();
    keywords(lines.filter(|line| line.len() >= 3 && !line.starts_with('#')))
});

/// The periods that a text of `letters` letters can have.
fn periods(letters: usize) -> impl Iterator<Item = usize> {
    (2..=MAX_PERIOD.min(letters - 1)).chain([letters])
}

/// The decryption of `ciphertext` with one of `keywords` that has the most evidence of being
/// English, if that is enough for so many keys, and how much more it is than the best of so many
/// wrong keys has by chance.
fn best_keyword(ciphertext: &[u8], keywords: &Keywords) -> Option<(f64, Solution)> {
    let letters = ciphertext.len().min(KEYWORD_SEARCH_LETTERS);
    let coordinates: Vec<(usize, Vec<[Coordinate; 3]>)> = periods(ciphertext.len())
        .map(|period| (period, coordinates(ciphertext, period)))
        .collect();
    let by_chance = ((coordinates.len() * keywords.len()) as f64).log10();
    let mut min_evidence = (by_chance + MIN_MARGIN + evidence_of_english(ciphertext))
        .max(MIN_EVIDENCE_PER_LETTER * letters as f64);
    let mut best = None;
    // All periods of a keyword in a row, since the cubes don't fit into the processor's cache
    for (word, key) in keywords {
        for (period, coordinates) in &coordinates {
            let evidence = evidence(key.decrypt(&coordinates[..letters]));
            if let Some(evidence) = evidence.filter(|&evidence| evidence > min_evidence) {
                min_evidence = evidence;
                best = Some((word, key, *period));
            }
        }
    }
    best.map(|(word, key, period)| {
        let solution = Solution::new(ciphertext, Some(word), key, period);
        (min_evidence - by_chance, solution)
    })
}

/// How many powers of ten likelier `ciphertext` is as English, or as English with its letters in
/// another order, than as random letters. 0 if it isn't. Texts of common letters decrypt to
/// common letters with many keys, so a plaintext has to be likelier than this as well.
fn evidence_of_english(ciphertext: &[u8]) -> f64 {
    let letter_evidence = |&letter: &u8| {
        let frequency = ENGLISH_FREQS.get(usize::from(letter));
        frequency.map_or(EXTRA_EVIDENCE, |f| f.log10() + RANDOM_LETTER)
    };
    let transposed: f64 = ciphertext.iter().map(letter_evidence).sum();
    let english = evidence(ciphertext.iter().copied()).unwrap_or(0.0);
    transposed.max(english).max(0.0)
}

/// How much likelier each letter is in English than at random after each three others: log10 of
/// the ratio, times [`EVIDENCE_SCALE`]. `D` after `ABC` is at `((0 * 27 + 1) * 27 + 2) * 27 + 3`.
/// A sentence or a word ends at a 27th symbol, so the letters before it don't matter.
static EVIDENCE: Lazy<Vec<i8>> = Lazy::new(|| {
    let after = |three_letters: usize| {
        let mut run = LetterRun::default();
        for letter in [729, 27, 1].map(|place| (three_letters / place % 27) as u8) {
            if letter == EXTRA {
                run = LetterRun::default();
            } else {
                run.push(b'A' + letter);
            }
        }
        (0..=EXTRA).map(move |letter| {
            let mut run = run;
            let evidence = if letter == EXTRA {
                EXTRA_EVIDENCE
            } else {
                run.push(b'A' + letter) + RANDOM_LETTER
            };
            (evidence * EVIDENCE_SCALE).round() as i8
        })
    };
    (0..19_683).flat_map(after).collect()
});

/// The [`EVIDENCE`] of each of `letters` after the ones before it.
fn evidence_by_letter(letters: impl Iterator<Item = u8>) -> impl Iterator<Item = i32> {
    let table = &*EVIDENCE;
    // The text starts like a sentence, after the 27th symbol
    let mut index = table.len() - 1;
    letters.map(move |letter| {
        index = index % 19_683 * 27 + usize::from(letter);
        i32::from(table[index])
    })
}

/// How many powers of ten likelier `letters` are in English than if they were random, or `None`
/// once random is [`MAX_DIP`] powers of ten likelier.
fn evidence(letters: impl Iterator<Item = u8>) -> Option<f64> {
    let sum = evidence_by_letter(letters).try_fold(0, |sum, evidence| {
        let sum = sum + evidence;
        (sum >= (-MAX_DIP * EVIDENCE_SCALE) as i32).then_some(sum)
    });
    sum.map(|sum| f64::from(sum) / EVIDENCE_SCALE)
}

/// How much more often than chance pairs of ciphertext letters repeat that share plaintext
/// letters if this is the period, in standard deviations.
///
/// The layer of a plaintext letter comes from one ciphertext letter, its row from another, a
/// third of a block later, and its column from a third one. Three letters in a row in the
/// plaintext share them, if the length of the block is a multiple of 3, and two or one if it
/// isn't, so the common runs of letters of English show.
fn period_evidence(ciphertext: &[u8], period: usize) -> f64 {
    let pairs = [(0, 1), (1, 2), (0, 2)].map(|(a, b)| {
        let mut counts = [0; 27 * 27];
        for block in ciphertext.chunks(period) {
            let length = block.len();
            for i in 0..length / 3 {
                let letters = [0, 1, 2].map(|axis| usize::from(block[i + (axis * length + 1) / 3]));
                counts[letters[a] * 27 + letters[b]] += 1;
            }
        }
        counts
    });
    let mut counts = [0; 27];
    for &letter in ciphertext {
        counts[usize::from(letter)] += 1;
    }
    let coincidence = index_of_coincidence(&counts, ciphertext.len());
    excess_repeats(pairs.into_iter(), coincidence.powi(2))
}

/// The periods that `ciphertext` can have, the likeliest first. None if it is too short for the
/// annealing or hardly has the 27th symbol, as texts that other ciphers made.
fn likely_periods(ciphertext: &[u8]) -> Vec<usize> {
    let extras = ciphertext.iter().filter(|&&letter| letter == EXTRA).count();
    if ciphertext.len() < ANNEALING_MIN_LETTERS || extras * 100 < ciphertext.len() {
        return Vec::new();
    }
    let mut periods: Vec<(f64, usize)> = periods(ciphertext.len())
        .map(|period| (period_evidence(ciphertext, period), period))
        .filter(|&(evidence, _)| evidence >= MIN_PERIOD_EVIDENCE)
        .collect();
    periods.sort_by(|a, b| b.0.total_cmp(&a.0));
    let best = periods.first().map_or(0.0, |&(evidence, _)| evidence);
    periods
        .into_iter()
        .filter(|&(evidence, _)| evidence >= best * 0.6)
        .map(|(_, period)| period)
        .take(3)
        .collect()
}

/// Looks for the cube that decrypts `ciphertext` with simulated annealing from random cubes, up
/// to [`RUNS`] times. The runs are seeded from the text, so it is always cracked the same way
/// unless [`TIME_LIMIT`] cuts the search short.
fn solve_by_annealing(ciphertext: &[u8]) -> Option<Solution> {
    let started = Instant::now();
    let periods = likely_periods(ciphertext);
    let mut hash = Fnv::new();
    for &letter in ciphertext {
        hash.write(u32::from(letter));
    }
    for (run, &period) in (0..RUNS).zip(periods.iter().cycle()) {
        let deadline = (run > 0).then(|| started + TIME_LIMIT);
        let mut rng = Rng::new(hash.finish().wrapping_add(run));
        let coordinates = coordinates(ciphertext, period);
        let scored = &coordinates[..ciphertext.len().min(ANNEALING_LETTERS)];
        let Some(key) = anneal(scored, &mut rng, deadline) else {
            debug!("Trifid stopped in run {run}: out of time");
            return None;
        };
        let evidence = f64::from(total_evidence(scored, &key)) / EVIDENCE_SCALE;
        trace!("Trifid run {run}: period {period}, evidence {evidence:.0}");
        if evidence >= MIN_EVIDENCE_PER_LETTER * scored.len() as f64 {
            // Letters that are rare in the scored part can still be in the wrong cells
            let key = Key::new(canonical(&polish(&coordinates, key).cube));
            return Some(Solution::new(ciphertext, None, &key, period));
        }
    }
    None
}

/// [`PAIRS`] as costs: log10 probabilities times -[`QUADGRAM_SCALE`].
static PAIR_COSTS: Lazy<[[u8; 27]; 27]> =
    Lazy::new(|| PAIRS.map(|row| row.map(|score| (-QUADGRAM_SCALE * f64::from(score)) as u8)));

/// How rare the pairs of letters of the decryption with `key` are in English: the sum of their
/// [`PAIR_COSTS`].
fn pair_cost(coordinates: &[[Coordinate; 3]], key: &Key) -> u32 {
    let costs = &*PAIR_COSTS;
    let mut row = &costs[0];
    let letters = key.decrypt(coordinates);
    letters
        .map(|letter| {
            let cost = row[usize::from(letter)];
            row = &costs[usize::from(letter)];
            u32::from(cost)
        })
        .sum()
}

/// One annealing run from a random cube: swaps two letters, and keeps that if it doesn't raise
/// the [`pair_cost`] and, with a probability that falls with the difference, if it does. Then
/// polishes the best cube. `None` if `deadline` passed first.
///
/// Pairs find the cube far more often than the [`EVIDENCE`], which takes longer runs of letters
/// and hardly changes until most of the letters are in place. It then tells whether the cube is the
/// right one.
fn anneal(
    coordinates: &[[Coordinate; 3]],
    rng: &mut Rng,
    deadline: Option<Instant>,
) -> Option<Key> {
    let mut key = Key::new(std::array::from_fn(|cell| cell as u8));
    for cell in (1..27).rev() {
        key.swap(cell, rng.below(cell + 1));
    }
    let mut current = pair_cost(coordinates, &key);
    let mut best = (current, key);
    let temperature = TEMPERATURE_PER_LETTER * QUADGRAM_SCALE * coordinates.len() as f64;
    for swap in 0..SWAPS_PER_RUN {
        if swap % 1_000 == 0 && deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return None;
        }
        let (a, b) = (rng.below(27), rng.below(27));
        key.swap(a, b);
        let cost = pair_cost(coordinates, &key);
        if f64::from(cost) - f64::from(current) <= -temperature * rng.unit().ln() {
            current = cost;
            if cost < best.0 {
                best = (cost, key);
            }
        } else {
            key.swap(a, b);
        }
    }
    Some(polish(coordinates, best.1))
}

/// The sum of [`evidence_by_letter`] for the decryption with `key`.
fn total_evidence(coordinates: &[[Coordinate; 3]], key: &Key) -> i32 {
    evidence_by_letter(key.decrypt(coordinates)).sum()
}

/// Swaps two letters of the cube as long as that raises the [`total_evidence`].
fn polish(coordinates: &[[Coordinate; 3]], mut key: Key) -> Key {
    let mut best = total_evidence(coordinates, &key);
    let mut improved = true;
    while improved {
        improved = false;
        for (a, b) in (0..27).flat_map(|a| (0..a).map(move |b| (a, b))) {
            key.swap(a, b);
            let evidence = total_evidence(coordinates, &key);
            if evidence > best {
                best = evidence;
                improved = true;
            } else {
                key.swap(a, b);
            }
        }
    }
    key
}

/// The cube that decrypts like `cube` and ends in the longest run of letters in alphabetical
/// order, the first of them in alphabetical order on a tie: usually the one a keyword made.
///
/// A layer number of one letter is a row or column number of another, so the layers, rows and
/// columns can be put in another order if it is the same for all.
fn canonical(cube: &Cube) -> Cube {
    let orders = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let candidates = orders.map(|order: [usize; 3]| -> Cube {
        std::array::from_fn(|cell| {
            cube[order[cell / 9] * 9 + order[cell / 3 % 3] * 3 + order[cell % 3]]
        })
    });
    let ordered_tail = |cube: &Cube| {
        let pairs = cube.windows(2).rev();
        pairs.take_while(|pair| pair[0] < pair[1]).count()
    };
    let best = candidates
        .iter()
        .min_by_key(|cube| (27 - ordered_tail(cube), **cube));
    *best.unwrap_or(cube)
}

/// Decrypts `text` with the cube of `keyword`, or the 27 symbols of the cube itself, in blocks of
/// `period` letters, or in one if that is `None`. The 27th symbol is the one that the keyword
/// has, or else the text.
///
/// Returns the plaintext and the key, or `None` if the period is 0 or the keyword isn't one (see
/// [`cube_from_keyword`]).
pub(crate) fn decrypt_with_keyword(
    text: &str,
    keyword: &str,
    period: Option<usize>,
) -> Option<(String, String)> {
    let (cube, extra) = cube_from_keyword(keyword)?;
    let extra = extra.unwrap_or_else(|| extra_symbol(text));
    let letters: Vec<u8> = text.chars().filter_map(|c| letter_of(c, extra)).collect();
    let period = period.unwrap_or(letters.len().max(1));
    let solution = (period > 0).then(|| Solution::new(&letters, None, &Key::new(cube), period))?;
    let (plaintext, _) = solution.written_like(text, extra);
    let key = key_string(&keyword.to_ascii_uppercase(), solution.period);
    Some((plaintext, key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkers::{
        athena::Athena,
        checker_type::{Check, Checker},
    };
    use crate::filtration_system::{get_all_decoders, get_decoder_by_name};

    /// A message and how it was encrypted.
    struct Example {
        /// The ciphertext.
        ciphertext: &'static str,
        /// The plaintext.
        plaintext: &'static str,
        /// The keyword or cube, without the 27th symbol if that comes last.
        keyword: &'static str,
        /// The 27th symbol.
        extra: char,
        /// The length of the blocks, if the message is split.
        period: Option<usize>,
    }

    /// The issue's, Practical Cryptography's.
    const CASTLE: Example = Example {
        ciphertext: "SUEFECPHSEGYYJIXIMFOFOCEJLBSP",
        plaintext: "DEFENDTHEEASTWALLOFTHECASTLE.",
        keyword: "EPSDUCVWYM.ZLKXNBTFGORIJHAQ",
        extra: '.',
        period: Some(5),
    };

    /// The American Cryptogram Association's.
    const CIPHERS: Example = Example {
        ciphertext: "EYMXVUCRYYYYEAYVYOVVXITDPATHE",
        plaintext: "TRIFIDSAREFRACTIONATEDCIPHERS",
        keyword: "EXTRAORDINARY",
        extra: '#',
        period: Some(10),
    };

    /// Wikipedia's, in French.
    const AIDE_TOI: Example = Example {
        ciphertext: "FMJFVOISSUFTFPUFEQQC",
        plaintext: "AIDETOILECIELTAIDERA",
        keyword: "FELIXMARIEDELASTELLE",
        extra: '+',
        period: Some(5),
    };

    // The other ciphertexts were made with secretpy 0.12.0's `Trifid`, which reproduces the
    // examples above.

    /// dCode's alphabet, with `_` for the spaces.
    const UNDERSCORES: Example = Example {
        ciphertext: "FZALBQV_N_PKAMW_YMUJYUHOVJHTYDYRJMPJFGBDIBSJ",
        plaintext: "MEET_ME_AT_THE_OLD_LIGHTHOUSE_AFTER_MIDNIGHT",
        keyword: "CIPHEY",
        extra: '_',
        period: Some(9),
    };

    /// One block.
    const TREASURE: Example = Example {
        ciphertext: "FATHGJUTOBFT+FTINUTYBUBX",
        plaintext: "MEETMEATTHEOLDLIGHTHOUSE",
        keyword: "TREASURE",
        extra: '+',
        period: None,
    };

    /// With everything that isn't in the cube kept.
    const TORCH: Example = Example {
        ciphertext:
            "Fwks qy uk boo gen +hthchdvhk xmtjq thfxpnmf lte ciyhu the hqn, ehm nvh e+e b rfqkh.",
        plaintext:
            "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.",
        keyword: "VOYAGE",
        extra: '+',
        period: Some(5),
    };

    /// The same without a plus sign in the ciphertext (`medium` in `benches/data/decoders.toml`).
    const NO_PLUS: Example = Example {
        ciphertext:
            "Ftck fi ea ter bch eggabrcytl fkjae akmhnsfl anx rugti tmv vtg, ngj uoq lmb m pgamx.",
        keyword: "LANTERN",
        period: Some(7),
        ..TORCH
    };

    /// A plaintext that starts with a word the quadgrams don't know (`long` in
    /// `benches/data/decoders.toml`).
    const VOYAGE: Example = Example {
        ciphertext: "GFMSAOPPXIRBUIKHAYVVJZSC.LUQFRFFJGZLORBALQDCLMYAUQPSUUVBXCUUPSVH.IXJAPO.SCDHOGEKJTXQHKBTBZIEWUOHMMXIQTOFHKCJGBJYJMCHKZAYJKVRWUVNOHTMSHWJWQROGWMXRDMBHVKXKRHAJWBKOZZAVVUW.DZOIABTRPLLEVFTLCLRJHYBXUJPQRQTTGHH.WEWFNOFHMUPJALGNFWU.IIAVURKVLRIJGRZRLMXWRKBMYLKBHGHWHBMDVSRPAEDPRDETRBHXPWLKDRYQMC.AUICFUIEJIQCGGRFM.JJLGUCWXTDIRNQFQEATUCHIJEBRPATOKGXE..HBOEHXHDOCHSTBKZUHCTUFHO.AFIOXVWPGI.CGJJHGRSVHHLGLGIZYPTJWUPUPNXHEHXKBMBFIOQUJNPIZAVLULADQSSEVARLSXF.HUAALRJJFCCHUTUKVJ.",
        plaintext: "CIPHEYISANAUTOMATEDDECODINGTOOLYOUGIVEITENCRYPTEDORENCODEDTEXTANDITTRIESTOWORKOUTWHATWASDONETOITWITHOUTYOUHAVINGTOKNOWTHEKEYOREVENTHECIPHERITSEARCHESTHROUGHMANYPOSSIBLEDECODINGSCHECKSEACHCANDIDATETOSEEWHETHERITLOOKSLIKEENGLISHORMATCHESAKNOWNPATTERNSUCHASANEMAILADDRESSANDSTOPSWHENITFINDSSOMETHINGTHATREADSLIKEPLAINTEXTMOSTOFTHETIMETHISTAKESLESSTHANASECONDWHICHMAKESITHANDYFORCAPTURETHEFLAGCHALLENGESPUZZLEHUNTSANDFORANYONEWHOSTUMBLESACROSSASTRANGESTRINGINALOGFILE",
        keyword: "VOYAGE",
        extra: '.',
        period: Some(9),
    };

    /// WORLD is on the short list and decrypts most of it.
    const LORDY: Example = Example {
        ciphertext: "I qehi gmlq pe mkkr, dvr ginax egug, P zeto uum+ rcn z+n.",
        plaintext: "I have lost no time, and since then, I have seen the spy.",
        keyword: "LORDY",
        extra: '+',
        period: Some(15),
    };

    /// 300 letters of A Tale of Two Cities (chapter 1), encrypted with a random cube.
    const TALE: Example = Example {
        ciphertext: "PVZVMLLMOFLEHVUYGHSTCHWXLTPBMBHFORQXBCFNYIDYSGRO.DVRZIBYTDDQPMCTYDWFD.YKUDZCGBICFYVHXBIREOATCG.PJLIVHO.MSMOJEEC.YXJPQTJYKDRVYKYWYNTYSLCRBB.LRDMUEL.DMGHUFMYXHMACTSBJWKFYSXSPGHTNOCZXLMEYFDRDVXGEEAVUK.UFDOVGME.RQXYBOZCAWGGPPWR.LYOIOFIXTLJDLKXDPDABYGRMBYITNSNGUAY..HABAPYHNEOBBLNGZULTCMSXJNCMWOXYYSYWNKBC",
        plaintext: "ALIVEBECAUSEHEHADNOTKNEELEDDOWNINTHERAINTODOHONOURTOADIRTYPROCESSIONOFMONKSWHICHPASSEDWITHINHISVIEWATADISTANCEOFSOMEFIFTYORSIXTYYARDSITISLIKELYENOUGHTHATROOTEDINTHEWOODSOFFRANCEANDNORWAYTHEREWEREGROWINGTREESWHENTHATSUFFERERWASPUTTODEATHALREADYMARKEDBYTHEWOODMANFATETOCOMEDOWNANDBESAWNINTOBOARDSTOMAKE",
        keyword: "GXZFERJKDWVAQPI.LBHNOUCMSTY",
        extra: '.',
        period: Some(7),
    };

    impl Example {
        /// The key as [`TrifidDecoder`] reports it.
        fn key(&self) -> String {
            key_string(self.keyword, self.period)
        }

        /// The cube.
        fn cube(&self) -> Cube {
            cube_from_keyword(self.keyword).unwrap().0
        }

        /// The letters of the ciphertext.
        fn letters(&self) -> Vec<u8> {
            letters_of(self.ciphertext, self.extra)
        }

        /// Cracks the ciphertext, and checks the plaintext and the key.
        #[track_caller]
        fn assert_cracked(&self) {
            let result = crack(self.ciphertext);
            assert!(result.success, "{result:?}");
            assert_eq!(result.unencrypted_text.unwrap(), [self.plaintext]);
            assert_eq!(result.key.unwrap(), self.key());
        }
    }

    /// The letters of `text` as numbers.
    fn letters_of(text: &str, extra: char) -> Vec<u8> {
        text.chars().filter_map(|c| letter_of(c, extra)).collect()
    }

    /// Encrypts letters the way the cipher is described: three rows of numbers for each block,
    /// read off three at a time.
    fn encrypt(plaintext: &[u8], cube: &Cube, period: usize) -> Vec<u8> {
        let cell = |letter: &u8| cube.iter().position(|c| c == letter).unwrap();
        let mut ciphertext = Vec::new();
        for block in plaintext.chunks(period) {
            let cells: Vec<usize> = block.iter().map(cell).collect();
            let mut numbers: Vec<usize> = cells.iter().map(|cell| cell / 9).collect();
            numbers.extend(cells.iter().map(|cell| cell / 3 % 3));
            numbers.extend(cells.iter().map(|cell| cell % 3));
            let (triples, _) = numbers.as_chunks::<3>();
            ciphertext.extend(triples.iter().map(|[a, b, c]| cube[a * 9 + b * 3 + c]));
        }
        ciphertext
    }

    /// Cracks `text` with the Athena checker, as the search does.
    fn crack(text: &str) -> CrackResult {
        let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<TrifidDecoder>::new().crack(text, &checker)
    }

    #[test]
    fn examples_match_their_keys() {
        for example in [
            CASTLE,
            CIPHERS,
            AIDE_TOI,
            UNDERSCORES,
            TREASURE,
            TORCH,
            NO_PLUS,
            VOYAGE,
            LORDY,
            TALE,
        ] {
            let letters = letters_of(example.plaintext, example.extra);
            let period = example.period.unwrap_or(letters.len());
            assert_eq!(
                encrypt(&letters, &example.cube(), period),
                example.letters()
            );
            let (plaintext, key) =
                decrypt_with_keyword(example.ciphertext, example.keyword, example.period).unwrap();
            assert_eq!(
                (plaintext.as_str(), key),
                (example.plaintext, example.key())
            );
        }
    }

    #[test]
    fn every_period_decrypts() {
        let plaintext = letters_of(CASTLE.plaintext, '.');
        let key = Key::new(CASTLE.cube());
        for period in 1..=plaintext.len() + 1 {
            let ciphertext = encrypt(&plaintext, &key.cube, period);
            let decrypted: Vec<u8> = key.decrypt(&coordinates(&ciphertext, period)).collect();
            assert_eq!(decrypted, plaintext, "period {period}");
        }
        // With a period of 1 every letter stays the same
        assert_eq!(encrypt(&plaintext, &key.cube, 1), plaintext);
    }

    #[test]
    fn keywords_make_cubes() {
        let cube = |keyword: &str| {
            let (cube, extra) = cube_from_keyword(keyword)?;
            Some((
                cube.map(|letter| char_of(letter, '?')).iter().collect(),
                extra,
            ))
        };
        let of = |cube: &str, extra| Some((cube.to_string(), extra));
        // Wikipedia's
        let felix = "FELIXMARDSTBCGHJKNOPQUVWYZ?";
        assert_eq!(cube("Felix Marie Delastelle"), of(felix, None));
        assert_eq!(cube("FELIXMARDSTBCGHJKNOPQUVWYZ+"), of(felix, Some('+')));
        assert_eq!(cube("b#a"), of("B?ACDEFGHIJKLMNOPQRSTUVWXYZ", Some('#')));
        for keyword in ["", " ", "+", "K3Y", "A+B.", "É"] {
            assert_eq!(cube(keyword), None, "{keyword:?}");
        }
        assert_eq!(decrypt_with_keyword("ABC", "KEY", Some(0)), None);
        assert_eq!(decrypt_with_keyword("", "KEY", None).unwrap().0, "");
    }

    #[test]
    fn cracks_published_examples() {
        CASTLE.assert_cracked();
        CIPHERS.assert_cracked();
    }

    #[test]
    fn cracks_keywords() {
        UNDERSCORES.assert_cracked();
        TREASURE.assert_cracked();
        VOYAGE.assert_cracked();
        LORDY.assert_cracked();
    }

    #[test]
    fn keeps_the_layout() {
        TORCH.assert_cracked();
        NO_PLUS.assert_cracked();
    }

    #[test]
    fn cracks_random_cubes() {
        TALE.assert_cracked();
    }

    #[test]
    fn cracks_groups_and_lower_case() {
        let result = crack("suefe cphse gyyji ximfo focej lbsp");
        assert!(result.success, "{result:?}");
        assert_eq!(
            result.unencrypted_text.unwrap(),
            ["defendtheeastwallofthecastle."]
        );
    }

    #[test]
    fn finds_nothing_in_other_texts() {
        for text in [
            "",
            "   ",
            "😀😀😀😀😀😀",
            "hello world",
            "The quick brown fox jumps over the lazy dog",
            "a sentence of ordinary English words. And another one, which is a bit longer.",
            CASTLE.plaintext,
            TALE.plaintext,
            "YYMZZDCHXZDTATKLQRGZCISUDREN",   // Bifid
            "ZGROZBMOVKEIPMOLYRAFLYQMOMBVDM", // Playfair
            "RIJVSUYVJNLXFOPVEQDWLKZR",       // letters
        ] {
            let result = crack(text);
            assert!(!result.success, "{text:?}: {result:?}");
            assert_eq!(result.unencrypted_text, None, "{text:?}");
            assert_eq!(result.key, None, "{text:?}");
        }
    }

    #[test]
    fn rejects_text_that_is_not_trifid_before_searching() {
        assert!(parse(CASTLE.ciphertext).is_some());
        for text in [
            "SUEFECPHS",                                                  // too short
            "SUE1FE2CPH3SEG4YYJ5IXI6MFO7F",                               // digits
            "SueFecPhsEgyYjiXimFofOcejLbsp",                              // cases as in Base64
            "SUEFECPHSSUEFECPHSSUEFE",                                    // repeats
            "AABABBBAABAABBBABAABABBA",                                   // few different letters
            "ITWASTHEBESTOFTIMESITWASTHEWORSTOFTIMESITWASTHEAGEOFWISDOM", // English
        ] {
            assert!(parse(text).is_none(), "{text:?}");
        }
        let long = "SUE".to_string() + &TALE.ciphertext.repeat(MAX_BYTES / 300 + 1);
        assert!(parse(&long[..MAX_BYTES]).is_some());
        assert!(parse(&long[..MAX_BYTES + 1]).is_none());
    }

    #[test]
    fn the_27th_symbol_is_one_the_text_has() {
        for (text, symbol) in [
            ("SUEFECPHSE", '.'),
            ("BOJN+", '+'),
            ("BOJN. FE+EC", '+'),
            ("SUE_FECPHS", '_'),
            ("SUEFE CPH.E GYY.I XI", '.'),
            ("SUEFE CPHS. GYYJI XI", '.'),
            // Inside a word, or in the middle of a sentence
            ("Su.fe cp hseg yyj iximf of", '.'),
            ("Suefe cp hseg. yyj iximf of", '.'),
            // At the end of sentences
            ("Suefe cp hseg. Yyj iximf of.", '+'),
        ] {
            assert_eq!(extra_symbol(text), symbol, "{text:?}");
        }
    }

    #[test]
    fn evidence_grows_with_english_and_stops_early_without() {
        let of = |text: &str| evidence(letters_of(text, '.').into_iter());
        let (short, long) = (of("FLEEATONCE").unwrap(), of(CASTLE.plaintext).unwrap());
        assert!((2.5..4.0).contains(&short), "{short}");
        assert!(long > 14.0, "{long}");
        // English never has these letters in a row
        assert_eq!(of("QXZK"), None);
        // or CABX, but a sentence can end after CAB
        assert!(of("TAKETHECAB.XRAYSAREBAD") > of("TAKETHECABXRAYSAREBAD"));
        assert!(evidence_of_english(&letters_of(CASTLE.plaintext, '.')) > 14.0);
        assert_eq!(evidence_of_english(&CASTLE.letters()), 0.0);
    }

    #[test]
    fn the_period_shows() {
        let ciphertext = TALE.letters();
        assert_eq!(likely_periods(&ciphertext), [7]);
        assert!(likely_periods(&ciphertext[..ANNEALING_MIN_LETTERS - 1]).is_empty());
        let plaintext = letters_of(TALE.plaintext, '.');
        for period in [6, 9, 12, 15] {
            let ciphertext = encrypt(&plaintext, &TALE.cube(), period);
            assert_eq!(likely_periods(&ciphertext)[0], period);
        }
        // Other ciphers have no 27th symbol
        let letters = |&letter: &u8| letter.min(EXTRA - 1);
        let without: Vec<u8> = ciphertext.iter().map(letters).collect();
        assert!(period_evidence(&without, 7) > MIN_PERIOD_EVIDENCE);
        assert!(likely_periods(&without).is_empty());
    }

    #[test]
    fn coordinates_in_another_order_decrypt_the_same() {
        let cube = cube_from_keyword("CIPHEY").unwrap().0;
        let order = [2, 0, 1];
        let reordered: Cube = std::array::from_fn(|cell| {
            cube[order[cell / 9] * 9 + order[cell / 3 % 3] * 3 + order[cell % 3]]
        });
        assert_ne!(reordered, cube);
        let plaintext = letters_of(CASTLE.plaintext, '.');
        assert_eq!(
            encrypt(&plaintext, &reordered, 5),
            encrypt(&plaintext, &cube, 5)
        );
        // The one with the keyword is reported
        assert_eq!(canonical(&reordered), cube);
    }

    #[test]
    fn annealing_stops_at_the_deadline() {
        let coordinates = coordinates(&TALE.letters(), 7);
        let deadline = Some(Instant::now());
        assert!(anneal(&coordinates, &mut Rng::new(1), deadline).is_none());
    }

    #[test]
    fn is_registered_once_and_before_vigenere() {
        let found = get_decoder_by_name("Trifid").components;
        assert_eq!(found.len(), 1);
        assert!(!found[0].get_tags().contains(&"decoder"));
        let decoders = get_all_decoders().components;
        let place = |name: &str| {
            decoders
                .iter()
                .position(|decoder| decoder.get_name() == name)
        };
        assert!(place("Trifid") < place("Vigenere"));
    }
}
