//! Cracks the Nihilist substitution cipher of the Russian Nihilists (1880s): Vigenère with the
//! numbers of a Polybius square.
//!
//! ```text
//!       1 2 3 4 5       plaintext    D   Y   N   A   M   I   T   E
//!   1   Z E B R A                    23  55  41  15  35  32  45  12
//!   2   S C D F G       key          R   U   S   S   I   A   N   R
//!   3   H I K L M                    14  51  21  21  32  15  41  14
//!   4   N O P Q T
//!   5   U V W X Y       ciphertext   37  106 62  36  67  47  86  26
//! ```
//!
//! The square has a keyword without its repeated letters, then the rest of the alphabet. Every
//! letter becomes the number of its row and column, and the numbers of the plaintext and of the
//! key, which is repeated, are added up. That is the example on
//! [Wikipedia](https://en.wikipedia.org/wiki/Nihilist_cipher). Sums above 99 are often written
//! without the hundred, and the numbers without spaces, as on
//! [dCode](https://www.dcode.fr/nihilist-cipher). Both are read, and so are commas and other
//! separators, groups of digits and word breaks.
//!
//! The sums give the length of the key away. The digits of a cell are 1 to 5, so the sums that a
//! letter of the key is part of can't differ by more than 4 in either digit, and there are only a
//! few cells that this letter can have (see [`Period`]). For each length that is possible, the
//! shortest first:
//! 1. The squares of the plain alphabet, of keywords that puzzles like and of all words of
//!    `src/storage/ngrams/english_words.txt` are tried, each with the key that gives the most
//!    English letter pairs (see [`Period::best_key`]) and with all words that can be the key.
//! 2. If none of them gives English, the square is found by simulated annealing, which starts from
//!    the best squares of 1 (see [`Climber`]).
//!
//! The more keys are tried, the likelier it is that one of them turns the numbers into English by
//! chance, so a plaintext needs more evidence the rarer its kind of square and key is (see
//! [`Search::evidence`]).

use super::bifid_decoder::COMMON_KEYWORDS;
use super::crack_results::CrackResult;
use super::interface::{Crack, Decoder};
use super::playfair_decoder::{index_of_coincidence, Fnv, Rng};
use super::redefence_decoder::PAIRS;
use crate::checkers::english::has_mostly_words;
use crate::checkers::CheckerTypes;
use crate::clock::Instant;
use crate::storage::ngrams::LetterRun;
use gibberish_or_not::Sensitivity;
use log::{debug, trace};
use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::ops::RangeInclusive;
use std::time::Duration;

/// Fewest numbers. Shorter English hardly ever has the evidence that even the usual squares take.
const MIN_NUMBERS: usize = 10;

/// Longer texts are left alone, so the checks before the search stay cheap.
const MAX_BYTES: usize = 10_000;

/// Squares and keys are compared by this many numbers. More don't change which ones are best.
const SEARCH_NUMBERS: usize = 100;

/// The longest key.
const MAX_PERIOD: usize = 20;

/// Word breaks are only kept if the words have at most this many letters on average.
const MAX_WORD_LENGTH: usize = 10;

/// A key that isn't a word needs this many numbers for each of its letters.
const NUMBERS_PER_KEY_LETTER: f64 = 2.5;

/// log10 of how many squares without a keyword there are: the alphabet without one of six letters,
/// by rows or by columns.
const PLAIN_COST: f64 = 1.0;

/// log10 of how many [`COMMON_KEYWORDS`] there are, by rows or by columns.
const COMMON_COST: f64 = 2.4;

/// log10 of how many words the dictionary has.
const DICTIONARY_COST: f64 = 4.1;

/// log10 of how many cells a letter of the key can have, 25.
const KEY_LETTER_COST: f64 = 1.397_940_008_672_037_7;

/// log10 of how many lengths a key can have.
const PERIOD_COST: f64 = 1.3;

/// Least [`Search::evidence`] for a plaintext.
const MIN_EVIDENCE: f64 = 3.0;

/// Least [`Search::evidence_of_words`] for a plaintext.
const MIN_EVIDENCE_OF_WORDS: f64 = 1.0;

/// Hardly any English text has more [`Search::evidence`] than this for each letter.
const MAX_EVIDENCE_PER_LETTER: f64 = 1.1;

/// A key is dropped as soon as the letters it has read are this many powers of ten likelier by
/// chance.
const MAX_DIP: f64 = 4.0;

/// Squares aren't tried with the best key if this takes more lookups of letter pairs for each.
/// Only numbers that hardly differ take so many.
const MAX_LOOKUPS: usize = 6_000;

/// Squares aren't tried with words if more than this many of them can be the key of a square.
const MAX_WORDS_PER_SQUARE: f64 = 100.0;

/// How many keys that aren't words are improved for each length.
const REFINED: usize = 10;

/// How often a cell is expected before the first letter, in [`log_chance_of_cells`].
const CELL_PRIOR: f64 = 0.7;

/// The fewest numbers for the annealing.
const ANNEALING_MIN_NUMBERS: usize = 25;

/// The most annealing runs. The search stops when it finds the best square a second time.
const RUNS: usize = 100;

/// Changes tried in a run. Many short runs find the square more often than a few long ones.
const CHANGES_PER_RUN: usize = 3_000;

/// The temperature of the annealing for each letter it scores, in log10 probability.
const TEMPERATURE_PER_LETTER: f64 = 0.012;

/// After this long no other length of the key is tried. Then the annealing has as long again: no
/// run but the first starts later. Hardly any text takes so long, but the search can't stop a
/// decoder that is running.
///
/// The unit tests run in a slow debug build, on busy machines, and are about the cracker and not
/// its speed.
const TIME_LIMIT: Duration = Duration::from_millis(if cfg!(test) { 30_000 } else { 1_000 });

/// The chance that two numbers of a ciphertext are the same is at most this, and
/// [`MORE_COINCIDENCES`] divided by how many numbers there are. 99.7% of English texts are below
/// that even with a key of one letter, and longer keys make it rarer. Digits that stand for
/// something else, such as binary in ROT5, often have only a few different numbers, and those fit
/// keys of every length.
const MAX_COINCIDENCES: f64 = 0.08;

/// See [`MAX_COINCIDENCES`].
const MORE_COINCIDENCES: f64 = 1.5;

/// The Nihilist substitution cracker. Call:
/// `let decoder = Decoder::<NihilistSubstitutionDecoder>::new()` to create one,
/// and `decoder.crack(text, &checker)` to crack `text`.
/// ```
/// use ciphey::decoders::nihilist_substitution_decoder::NihilistSubstitutionDecoder;
/// use ciphey::decoders::interface::{Crack, Decoder};
/// use ciphey::checkers::{athena::Athena, CheckerTypes, checker_type::{Check, Checker}};
///
/// let decoder = Decoder::<NihilistSubstitutionDecoder>::new();
/// let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
///
/// let ciphertext = "37 106 62 36 67 47 86 26 104 53 62 77 27 55 57 66 55 36 54 27";
/// let result = decoder.crack(ciphertext, &checker);
/// assert!(result.success);
/// assert_eq!(result.unencrypted_text.unwrap()[0], "DYNAMITEWINTERPALACE");
/// assert_eq!(result.key.unwrap(), "square=ZEBRAS, key=RUSSIAN");
/// ```
pub struct NihilistSubstitutionDecoder;

impl Crack for Decoder<NihilistSubstitutionDecoder> {
    fn new() -> Decoder<NihilistSubstitutionDecoder> {
        Decoder {
            name: "Nihilist Substitution",
            description: "Nihilist substitution cipher: letters become the numbers of their row and column in a keyed 5x5 square, and the numbers of a repeated key are added to them, as in 37 106 62 36. Tries dictionary words for the square and the key, and from 25 numbers on any square, by simulated annealing scored with English letter pairs.",
            link: "https://en.wikipedia.org/wiki/Nihilist_cipher",
            tags: vec!["nihilist", "polybius", "polyalphabetic", "substitution", "classic", "cipher"],
            popularity: 0.2,
            phantom: std::marker::PhantomData,
        }
    }

    /// Searches for the square and the key. On success the plaintext, in capitals, is the only
    /// element of `unencrypted_text`, and `key` is something like `square=ZEBRAS, key=RUSSIAN`. If
    /// the square has no keyword that Ciphey knows, it is given as its 25 letters, row by row.
    /// When the checker doesn't accept a decryption that reads like English, it is returned
    /// unconfirmed, so the search can keep decoding it.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying Nihilist Substitution with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());
        let ciphertext = Ciphertext::readings(text).into_iter().next();
        let Some(ciphertext) = ciphertext.filter(|c| c.sums.len() >= MIN_NUMBERS) else {
            return results;
        };
        if let Some(solution) = solve(&ciphertext.sums) {
            let plaintext = ciphertext.decrypt(&solution.square.letters, &solution.key);
            let key = solution.key_string();
            debug!("Nihilist Substitution found {plaintext:?} with {key}");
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

/// A cell of a square, 0 to 24 row by row.
type Cell = u8;

/// A number of the ciphertext: the sums of the rows and of the columns of two cells. They are
/// counted from 0, so both sums are 0 to 8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Sum {
    /// The row of the plaintext letter plus the one of the key letter.
    row: u8,
    /// The same for the columns.
    column: u8,
}

impl Sum {
    /// Takes a number apart: 22 to 110, or 0 to 10 if it lost its hundred. `None` if no two cells
    /// add up to it.
    fn new(number: u8) -> Option<Sum> {
        let number = if number <= 10 { number + 100 } else { number };
        // Two columns are 2 to 10: a 0 at the end is a 10 with a carry, and a 1 can't happen
        let column = (number % 10 + 8) % 10;
        let row = number.checked_sub(column + 22)? / 10;
        (row <= 8 && column <= 8).then_some(Sum { row, column })
    }

    /// The cell that has this sum with the cell `key`.
    fn minus(self, key: Cell) -> Option<Cell> {
        let row = self.row.checked_sub(key / 5)?;
        let column = self.column.checked_sub(key % 5)?;
        (row < 5 && column < 5).then_some(row * 5 + column)
    }

    /// log10 of how likely it is that two random cells have this sum.
    fn log_chance(self) -> f64 {
        let ways = |sum: u8| f64::from(5 - sum.abs_diff(4));
        (ways(self.row) * ways(self.column) / 625.0).log10()
    }
}

/// The numbers of a ciphertext.
#[derive(Debug, Clone, PartialEq)]
struct Ciphertext {
    /// The numbers.
    sums: Vec<Sum>,
    /// For each of them, whether a new word starts there.
    breaks: Vec<bool>,
}

impl Ciphertext {
    /// The ways to read `text` as numbers, at most two. If only one of them has its numbers where
    /// the separators are, it comes first.
    fn readings(text: &str) -> Vec<Ciphertext> {
        let text = text.trim_matches(|c: char| c.is_whitespace() || "[]()".contains(c));
        // Most texts are turned away at their first character
        if text.len() > MAX_BYTES || !text.bytes().all(|b| b.is_ascii_digit() || is_separator(b)) {
            return Vec::new();
        }
        let numbers = [true, false].map(|hundreds| split(text, hundreds));
        let mut numbers: Vec<_> = numbers.into_iter().flatten().collect();
        numbers.sort_by_key(|(straddling, _)| *straddling);
        numbers.dedup();
        let numbers = numbers.into_iter().map(|(_, numbers)| numbers);
        numbers.map(Ciphertext::with_breaks).collect()
    }

    /// Finds out where the words end. That is wherever something else stands between two numbers
    /// than between most of them.
    fn with_breaks(numbers: Vec<(Sum, &str)>) -> Ciphertext {
        let separators = || numbers.iter().skip(1).map(|&(_, separator)| separator);
        let mut counts: HashMap<&str, usize> = HashMap::new();
        separators().for_each(|separator| *counts.entry(separator).or_default() += 1);
        let usual = counts
            .into_iter()
            .max_by_key(|&(separator, count)| (count, separator));
        let is_break = |separator| usual.is_some_and(|(usual, _)| separator != usual);
        Ciphertext {
            breaks: std::iter::once(false)
                .chain(separators().map(is_break))
                .collect(),
            sums: numbers.iter().map(|&(sum, _)| sum).collect(),
        }
    }

    /// The plaintext, in capitals and with spaces between its words. `key` has to fit the numbers.
    fn decrypt(&self, square: &Letters, key: &[Cell]) -> String {
        let mut text = String::with_capacity(self.sums.len() * 5 / 4);
        for (cell, &starts_word) in plain_cells(&self.sums, key).iter().zip(&self.breaks) {
            if starts_word {
                text.push(' ');
            }
            text.push(char::from(b'A' + square[usize::from(*cell)]));
        }
        let words = 1 + text.len() - self.sums.len();
        let are_words = text.len() <= MAX_WORD_LENGTH * words && has_mostly_words(&text, 0.7);
        if words > 1 && !are_words {
            // They only split the numbers into groups or lines
            text.retain(|c| c != ' ');
        }
        text
    }
}

/// Whether `byte` can stand between two numbers.
fn is_separator(byte: u8) -> bool {
    byte.is_ascii_whitespace() || b",;:-/|".contains(&byte)
}

/// Splits the digits of `text` into numbers, each with what stands before it, and counts how often
/// something stands inside of one. Numbers have two digits, or three if they start with a 1 and
/// `hundreds` is true.
///
/// `None` if one of them isn't the sum of two cells, or if something stands inside of numbers but
/// doesn't split the digits into groups of the same length.
fn split(text: &str, hundreds: bool) -> Option<(usize, Vec<(Sum, &str)>)> {
    let mut digits = text.bytes().enumerate().filter(|(_, b)| b.is_ascii_digit());
    let mut numbers = Vec::with_capacity(text.len() / 2);
    let mut straddling = 0;
    let mut end = 0;
    while let Some((start, first)) = digits.next() {
        let mut number = first - b'0';
        let mut last = start;
        let more = if hundreds && first == b'1' { 2 } else { 1 };
        for _ in 0..more {
            let (index, digit) = digits.next()?;
            straddling += usize::from(index > last + 1);
            number = number * 10 + (digit - b'0');
            last = index;
        }
        numbers.push((Sum::new(number)?, &text[end..start]));
        end = last + 1;
    }
    let mut groups = text.split(|c: char| !c.is_ascii_digit()).map(str::len);
    let length = groups.next();
    let same_length = groups.rev().skip(1).all(|group| Some(group) == length);
    (straddling == 0 || same_length).then_some((straddling, numbers))
}

/// The cells of the plaintext letters that make `sums` with the repeated `key`.
fn plain_cells(sums: &[Sum], key: &[Cell]) -> Vec<Cell> {
    let sums = sums.iter().zip(key.iter().cycle());
    sums.filter_map(|(sum, &key)| sum.minus(key)).collect()
}

/// The letter, 0 to 25, in each cell of a square.
type Letters = [u8; 25];

/// The letter I, which J is written as in most squares.
const I: u8 = 8;

/// The letter J.
const J: u8 = 9;

/// The square of `keyword`, which has only capitals: its letters, each once, then the rest of the
/// alphabet without `missing`. If that is J, a J in the keyword is an I.
fn letters_of(keyword: &str, missing: u8) -> Letters {
    let mut letters = [0; 25];
    let mut cells = letters.iter_mut();
    // One bit for each letter that has a cell, or doesn't get one
    let mut placed = 1u32 << missing;
    for letter in keyword.bytes().map(|byte| byte - b'A').chain(0..26) {
        let letter = if letter == J && missing == J {
            I
        } else {
            letter
        };
        if placed & (1 << letter) == 0 {
            placed |= 1 << letter;
            if let Some(cell) = cells.next() {
                *cell = letter;
            }
        }
    }
    letters
}

/// The cell of `letter`, or of I for a J if the square doesn't have one.
fn cell_of(letter: u8, letters: &Letters) -> Option<Cell> {
    let find = |letter: u8| letters.iter().position(|&other| other == letter);
    let cell = find(letter).or_else(|| find(I).filter(|_| letter == J));
    cell.map(|cell| cell as Cell)
}

/// A square.
#[derive(Debug, Clone)]
struct Square {
    /// Its letters.
    letters: Letters,
    /// Its keyword, if it is on a list.
    keyword: Option<&'static str>,
    /// log10 of how many squares of its kind there are.
    cost: f64,
}

/// The [`COMMON_KEYWORDS`], then the dictionary's words, with the log10 of how many there are.
fn words() -> impl Iterator<Item = (&'static str, f64)> {
    let common = COMMON_KEYWORDS.split_ascii_whitespace();
    let lines = include_str!("../storage/ngrams/english_words.txt").lines();
    let dictionary = lines.filter(|line| line.len() >= 3 && !line.starts_with('#'));
    let common = common.map(|word| (word, COMMON_COST));
    common.chain(dictionary.map(|word| (word, DICTIONARY_COST)))
}

/// The squares that are tried.
static SQUARES: Lazy<Vec<Square>> = Lazy::new(|| {
    // J is missing in most of them, and W on dCode
    let plain = b"JWQKVZ".iter().map(|missing| Square {
        letters: letters_of("", missing - b'A'),
        keyword: None,
        cost: PLAIN_COST,
    });
    let keyed = words().map(|(word, cost)| Square {
        letters: letters_of(word, J),
        keyword: Some(word),
        cost,
    });
    let mut squares: Vec<Square> = plain.chain(keyed).collect();
    // The usual ones with the column before the row
    let usual = squares
        .iter()
        .filter(|square| square.cost < DICTIONARY_COST);
    let transposed: Vec<Square> = usual
        .map(|square| Square {
            letters: std::array::from_fn(|cell| square.letters[cell % 5 * 5 + cell / 5]),
            keyword: None,
            ..*square
        })
        .collect();
    squares.extend(transposed);
    squares
});

/// The longest word of [`words`] has this many letters.
const LONGEST_WORD: usize = 17;

/// A word that can be the key.
struct KeyWord {
    /// The word, in capitals.
    word: &'static str,
    /// log10 of how many words of its kind there are.
    cost: f64,
    /// For each of its letters, the index of the next word that isn't the same up to there.
    next: [u16; LONGEST_WORD],
}

/// The words that can be the key, by length and then in alphabetical order.
static KEY_WORDS: Lazy<Vec<Vec<KeyWord>>> = Lazy::new(|| {
    let mut words: Vec<(&str, f64)> = words().collect();
    // Of two that are the same, the common one stays
    words.sort_by_key(|&(word, _)| word);
    words.dedup_by_key(|&mut (word, _)| word);
    let mut lists: Vec<Vec<KeyWord>> = (0..=LONGEST_WORD).map(|_| Vec::new()).collect();
    for (word, cost) in words {
        let next = [0; LONGEST_WORD];
        lists[word.len()].push(KeyWord { word, cost, next });
    }
    for list in &mut lists {
        let mut next = [list.len() as u16; LONGEST_WORD];
        for index in (0..list.len()).rev() {
            if let Some(after) = list.get(index + 1) {
                let pairs = list[index].word.bytes().zip(after.word.bytes());
                let shared = pairs.take_while(|(a, b)| a == b).count();
                next[shared..].fill(index as u16 + 1);
            }
            list[index].next = next;
        }
    }
    lists
});

/// A length that the key can have, with the cells that each of its letters can have.
#[derive(Debug)]
struct Period {
    /// The cells, for each letter of the key.
    options: Vec<Vec<Cell>>,
    /// The cells of the plaintext letters that are scored: for each letter of the key and each of
    /// its options, those it encrypted.
    plain: Vec<Cell>,
    /// For each letter of the key, where it starts in `plain`, and how many letters it encrypted.
    columns: Vec<(usize, usize)>,
}

impl Period {
    /// Finds the cells for a key of `length` letters. `None` if one of them can't have any.
    fn new(sums: &[Sum], length: usize) -> Option<Period> {
        /// The rows or columns that make all of `sums` with something from 0 to 4.
        fn fitting(sums: impl Iterator<Item = u8>) -> RangeInclusive<u8> {
            let (least, most) = sums.fold((4, 0), |(a, b), sum| (sum.min(a), sum.max(b)));
            most.saturating_sub(4)..=least
        }
        let mut period = Period {
            options: Vec::with_capacity(length),
            plain: Vec::new(),
            columns: Vec::with_capacity(length),
        };
        for place in 0..length {
            let column = sums.iter().skip(place).step_by(length);
            let columns = fitting(column.clone().map(|sum| sum.column));
            let options: Vec<Cell> = fitting(column.map(|sum| sum.row))
                .flat_map(|row| columns.clone().map(move |column| row * 5 + column))
                .collect();
            if options.is_empty() {
                return None;
            }
            let scored = sums.iter().take(SEARCH_NUMBERS);
            let scored = scored.skip(place).step_by(length);
            period.columns.push((period.plain.len(), scored.len()));
            for &key in &options {
                let cells = scored.clone().filter_map(|sum| sum.minus(key));
                period.plain.extend(cells);
            }
            period.options.push(options);
        }
        Some(period)
    }

    /// The number of letters of the key.
    fn length(&self) -> usize {
        self.options.len()
    }

    /// How many pairs of letters [`Period::best_key`] looks up.
    fn lookups(&self) -> usize {
        let next = self.options.iter().cycle().skip(1);
        let places = self.options.iter().zip(next).zip(&self.columns);
        places
            .map(|((a, b), (_, count))| a.len() * b.len() * count)
            .sum()
    }

    /// log10 of how many keys fit the numbers.
    fn log_keys(&self) -> f64 {
        let options = self.options.iter();
        options.map(|options| (options.len() as f64).log10()).sum()
    }

    /// The key that gives the most English letter pairs with a square.
    ///
    /// A pair only depends on two neighbouring letters of the key, so the best way to get to each
    /// option of a place is the best way to get to one of the options of the place before, and one
    /// step more (the Viterbi algorithm). The key is a circle, so this goes round twice and takes
    /// the second lap, where it hardly matters any more where the first one started.
    fn best_key<'a>(&self, square: &Letters, memory: &'a mut Memory) -> &'a [Cell] {
        self.score_pairs(square, memory);
        let Memory {
            steps,
            came_from,
            key,
            ..
        } = memory;
        let length = self.length();
        let options = |place: usize| self.options[place % length].as_slice();
        key.clear();
        if length == 1 {
            // Both letters of a pair have the same key letter
            let scores = steps.iter().step_by(options(0).len() + 1);
            let best = options(0).iter().zip(scores);
            key.extend(best.max_by(|a, b| a.1.total_cmp(b.1)).map(|(cell, _)| cell));
            return key;
        }
        let mut scores = [0.0f32; 25];
        came_from.clear();
        for _ in 0..2 {
            let mut steps = steps.as_slice();
            for place in 0..length {
                let next = options(place + 1).len();
                let mut best = [f32::NEG_INFINITY; 25];
                let mut from = [0; 25];
                for (option, score) in (0..).zip(&scores[..options(place).len()]) {
                    let (row, others) = steps.split_at(next);
                    steps = others;
                    for ((best, from), step) in best.iter_mut().zip(&mut from).zip(row) {
                        if score + step > *best {
                            (*best, *from) = (score + step, option);
                        }
                    }
                }
                scores = best;
                came_from.push(from);
            }
        }
        let last = (0..options(0).len()).max_by(|&a, &b| scores[a].total_cmp(&scores[b]));
        let mut option = last.unwrap_or(0);
        for place in (0..length).rev() {
            option = usize::from(came_from[length + place][option]);
            key.push(options(place)[option]);
        }
        key.reverse();
        key
    }

    /// Writes the scores of all letter pairs to [`Memory::steps`].
    fn score_pairs(&self, square: &Letters, memory: &mut Memory) {
        let table = &*PAIRS;
        let Memory { letters, steps, .. } = memory;
        letters.clear();
        letters.extend(self.plain.iter().map(|&cell| square[usize::from(cell)]));
        steps.clear();
        let length = self.length();
        for (place, &(start, count)) in self.columns.iter().enumerate() {
            let (next_start, next_count) = self.columns[(place + 1) % length];
            // After the last letter of the key comes the first one of the next turn
            let skipped = usize::from(place + 1 == length);
            for a in 0..self.options[place].len() {
                let first = &letters[start + a * count..][..count];
                for b in 0..self.options[(place + 1) % length].len() {
                    let second = &letters[next_start + b * next_count..][skipped..next_count];
                    let pairs = first.iter().zip(second);
                    let score = |(&a, &b): (&u8, &u8)| table[usize::from(a)][usize::from(b)];
                    steps.push(pairs.map(score).sum());
                }
            }
        }
    }

    /// The words that can be the key with a square.
    fn key_words(&self, square: &Letters) -> impl Iterator<Item = &'static KeyWord> {
        // For each letter of the key, one bit for each letter it can be
        let letters = self.options.iter().map(|options| {
            let bit = |&cell: &Cell| 1u32 << square[usize::from(cell)];
            let bits = options.iter().map(bit).fold(0, |bits, bit| bits | bit);
            bits | (bits >> I & 1) << J
        });
        let letters: Vec<u32> = letters.collect();
        let words = KEY_WORDS.get(self.length()).map_or(&[][..], Vec::as_slice);
        let mut index = 0;
        std::iter::from_fn(move || loop {
            let word = words.get(index)?;
            let mut places = word.word.bytes().zip(&letters);
            match places.position(|(byte, bits)| bits >> (byte - b'A') & 1 == 0) {
                // The words with the same letters up to there don't fit either
                Some(place) => index = usize::from(word.next[place]),
                None => {
                    index += 1;
                    return Some(word);
                }
            }
        })
    }
}

/// What [`Period::best_key`] works with, so that it doesn't need new memory for every square.
#[derive(Default)]
struct Memory {
    /// [`Period::plain`] as letters.
    letters: Vec<u8>,
    /// For each letter of the key, each of its options and each option of the next one, the score
    /// of the letter pairs.
    steps: Vec<f32>,
    /// For each step and each option, the best option of the place before.
    came_from: Vec<[u8; 25]>,
    /// The key.
    key: Vec<Cell>,
}

/// A square and a key.
#[derive(Debug, Clone)]
struct Solution {
    /// The square.
    square: Square,
    /// The key.
    key: Vec<Cell>,
    /// The key, if it is on a list.
    key_word: Option<&'static str>,
    /// See [`Search::evidence`].
    evidence: f64,
}

impl Solution {
    /// The key as [`CrackResult::key`] has it.
    fn key_string(&self) -> String {
        let Square {
            letters, keyword, ..
        } = &self.square;
        let string = |letters: &[u8]| {
            letters
                .iter()
                .map(|letter| char::from(b'A' + letter))
                .collect()
        };
        let square: String = keyword.map_or_else(|| string(letters), str::to_string);
        let key = || {
            self.key
                .iter()
                .map(|&cell| letters[usize::from(cell)])
                .collect::<Vec<u8>>()
        };
        let key: String = self.key_word.map_or_else(|| string(&key()), str::to_string);
        format!("square={square}, key={key}")
    }
}

/// log10 of the probability of these letters in English.
fn log_english(letters: &Letters, cells: &[Cell]) -> f64 {
    let mut run = LetterRun::default();
    let letters = cells.iter().map(|&cell| b'A' + letters[usize::from(cell)]);
    letters.map(|letter| run.push(letter)).sum()
}

/// log10 of the probability of these cells if some letters are more common than others, but it
/// isn't known which: each cell is as likely as it was often before.
fn log_chance_of_cells(cells: &[Cell]) -> f64 {
    let mut counts = [CELL_PRIOR; 25];
    let mut total = 25.0 * CELL_PRIOR;
    let mut chance = 0.0;
    for &cell in cells {
        let count = &mut counts[usize::from(cell)];
        chance += (*count / total).log10();
        *count += 1.0;
        total += 1.0;
    }
    chance
}

/// Whether there are as many different numbers as in English, see [`MAX_COINCIDENCES`].
fn has_enough_variety(sums: &[Sum]) -> bool {
    let mut counts = [0; 9 * 9];
    for sum in sums {
        counts[usize::from(sum.row * 9 + sum.column)] += 1;
    }
    let most = MAX_COINCIDENCES + MORE_COINCIDENCES / sums.len() as f64;
    index_of_coincidence(&counts, sums.len()) <= most
}

/// The search for the square and the key.
struct Search<'a> {
    /// The numbers that are scored.
    sums: &'a [Sum],
    /// How many times likelier the numbers are as a pattern that repeats itself than as random
    /// ones, as a log10. A key as long as the pattern can spell any word, and every repetition
    /// would count as more evidence for it.
    repetition: f64,
    /// The solution with the most evidence so far.
    best: Option<Solution>,
}

impl<'a> Search<'a> {
    /// A search that hasn't tried anything yet.
    fn new(sums: &'a [Sum]) -> Search<'a> {
        let sums = &sums[..sums.len().min(SEARCH_NUMBERS)];
        let mut next = HashMap::new();
        let mut repetition: f64 = 0.0;
        for run in sums.windows(3) {
            repetition += match next.insert(&run[..2], run[2]) {
                Some(expected) if expected == run[2] => 0.9f64.log10() - run[2].log_chance(),
                Some(_) => 0.1f64.log10(),
                None => 0.0,
            };
        }
        Search {
            sums,
            repetition: repetition.max(0.0),
            best: None,
        }
    }

    /// How many times likelier the numbers are as English with this square and this key than as
    /// the sums of random cells, less the number of squares and keys of this kind, all as log10s.
    /// `None` if the first letters are far from English.
    fn evidence(&self, square: &Square, key: &[Cell], key_cost: f64) -> Option<f64> {
        let mut run = LetterRun::default();
        let mut evidence = 0.0;
        for (sum, &key) in self.sums.iter().zip(key.iter().cycle()) {
            let letter = square.letters[usize::from(sum.minus(key)?)];
            evidence += run.push(b'A' + letter) - sum.log_chance();
            if evidence < -MAX_DIP {
                return None;
            }
        }
        Some(evidence - self.repetition - square.cost - key_cost)
    }

    /// How many times likelier the plaintext is English than any other text in which some letters
    /// are more common than others, less the number of squares and of keys that fit the numbers,
    /// all as log10s. All numbers can be decrypted with the right key, which is most of the
    /// [`Search::evidence`], so that alone doesn't tell whether the square is the right one.
    fn evidence_of_words(&self, solution: &Solution, period: &Period) -> f64 {
        let cells = plain_cells(self.sums, &solution.key);
        let english = log_english(&solution.square.letters, &cells);
        // Hardly any of the words on the lists fit
        let keys = solution.key_word.map_or_else(|| period.log_keys(), |_| 0.0);
        english - log_chance_of_cells(&cells) - solution.square.cost - keys
    }

    /// Keeps a square and a key if they have more evidence than the best ones.
    fn consider(&mut self, square: &Square, key: &[Cell], word: Option<&'static str>, cost: f64) {
        let least = self
            .best
            .as_ref()
            .map_or(f64::NEG_INFINITY, |best| best.evidence);
        let evidence = self.evidence(square, key, cost);
        if let Some(evidence) = evidence.filter(|&evidence| evidence > least) {
            self.best = Some(Solution {
                square: square.clone(),
                key: key.to_vec(),
                key_word: word,
                evidence,
            });
        }
    }

    /// Whether the best solution has enough evidence.
    fn is_solved(&self) -> bool {
        self.best
            .as_ref()
            .is_some_and(|best| best.evidence >= MIN_EVIDENCE)
    }

    /// Whether the plaintext of the best solution is as English as 99% of English texts. A
    /// square that is similar to the right one gives a part of the plaintext.
    fn is_fluent(&self) -> bool {
        self.best.as_ref().is_some_and(|best| {
            let cells = plain_cells(self.sums, &best.key);
            log_english(&best.square.letters, &cells) >= -5.0 - 0.9 * cells.len() as f64
        })
    }

    /// The most that a square and a key can cost for the plaintext to have enough evidence.
    fn budget(&self) -> f64 {
        let evidence = MAX_EVIDENCE_PER_LETTER * self.sums.len() as f64;
        evidence - self.repetition - MIN_EVIDENCE
    }

    /// The cost of a key that isn't a word.
    fn key_cost(length: usize) -> f64 {
        PERIOD_COST + KEY_LETTER_COST * length as f64
    }

    /// Whether there are enough numbers to find a key of this length that isn't a word.
    fn has_enough_numbers(&self, period: &Period) -> bool {
        let needed = NUMBERS_PER_KEY_LETTER * period.length() as f64;
        self.sums.len() as f64 >= needed && period.lookups() <= MAX_LOOKUPS
    }

    /// Tries all [`SQUARES`] with the words that can be the key.
    fn try_words(&mut self, period: &Period) {
        let words = KEY_WORDS.get(period.length()).map_or(0, Vec::len) as f64;
        let share = period.log_keys() - KEY_LETTER_COST * period.length() as f64;
        if words * 10f64.powf(share) > MAX_WORDS_PER_SQUARE {
            return;
        }
        let budget = self.budget();
        let mut key = Vec::with_capacity(LONGEST_WORD);
        for square in SQUARES
            .iter()
            .filter(|square| square.cost + COMMON_COST <= budget)
        {
            for word in period.key_words(&square.letters) {
                if square.cost + word.cost <= budget {
                    key.clear();
                    let letters = word.word.bytes().map(|byte| byte - b'A');
                    key.extend(letters.filter_map(|letter| cell_of(letter, &square.letters)));
                    self.consider(square, &key, Some(word.word), word.cost);
                }
            }
        }
    }

    /// Tries all [`SQUARES`] with the best key for each, and improves the best ones of those by
    /// longer runs of letters.
    fn try_best_keys(&mut self, period: &Period) {
        let cost = Search::key_cost(period.length());
        let budget = self.budget() - cost;
        if !self.has_enough_numbers(period) || budget < PLAIN_COST {
            return;
        }
        let mut memory = Memory::default();
        let mut found: Vec<(f64, &Square, Vec<Cell>)> = Vec::new();
        for square in SQUARES.iter().filter(|square| square.cost <= budget) {
            let key = period.best_key(&square.letters, &mut memory);
            if let Some(evidence) = self.evidence(square, key, cost) {
                found.push((evidence, square, key.to_vec()));
            }
        }
        found.sort_by(|a, b| b.0.total_cmp(&a.0));
        for (_, square, key) in found.into_iter().take(REFINED) {
            let mut climber = Climber::new(self.sums, period, square.letters, key);
            climber.climb(&climber.key_changes());
            self.consider(square, &climber.key, None, cost);
        }
    }

    /// Looks for any square with simulated annealing, up to [`RUNS`] times, from the [`SQUARES`]
    /// that give the most English with their best keys. `sums` are all numbers. The runs are
    /// seeded from the numbers, so a text is always cracked the same way unless [`TIME_LIMIT`]
    /// cuts the search short.
    fn anneal(&mut self, period: &Period, sums: &[Sum]) {
        let started = Instant::now();
        let mut memory = Memory::default();
        let mut starts: Vec<(f64, &Letters, Vec<Cell>)> = SQUARES
            .iter()
            .map(|Square { letters, .. }| {
                let key = period.best_key(letters, &mut memory);
                let english = log_english(letters, &plain_cells(self.sums, key));
                (english, letters, key.to_vec())
            })
            .collect();
        starts.sort_by(|a, b| b.0.total_cmp(&a.0));

        let mut hash = Fnv::new();
        for sum in self.sums {
            hash.write(u32::from(sum.row * 9 + sum.column));
        }
        let mut rng = Rng::new(hash.finish());
        let mut best: Option<(f64, Climber)> = None;
        for (_, square, key) in starts.into_iter().take(RUNS) {
            if best.is_some() && started.elapsed() > TIME_LIMIT {
                break;
            }
            let mut climber = Climber::new(self.sums, period, *square, key);
            climber.anneal(&mut rng);
            let score = climber.climb(&climber.all_changes());
            let least = best.as_ref().map_or(f64::NEG_INFINITY, |(least, _)| *least);
            if (score - least).abs() < 1e-6 {
                break;
            }
            if score > least {
                best = Some((score, climber));
            }
        }
        if let Some((_, climber)) = best {
            // Letters that are rare in the scored numbers can still be in the wrong cells
            let mut climber = Climber::new(sums, period, climber.square, climber.key);
            climber.climb(&climber.all_changes());
            let square = Square {
                letters: climber.square,
                keyword: None,
                cost: keyword_cost(&climber.square),
            };
            let cost = Search::key_cost(period.length());
            self.consider(&square, &climber.key, None, cost);
        }
    }
}

/// Finds the square and the key of a ciphertext.
fn solve(sums: &[Sum]) -> Option<Solution> {
    let periods = (1..=MAX_PERIOD.min(sums.len())).filter_map(|length| Period::new(sums, length));
    let periods: Vec<Period> = periods.collect();
    let mut search = Search::new(sums);
    if search.budget() < PLAIN_COST + COMMON_COST || !has_enough_variety(sums) {
        return None;
    }
    let started = Instant::now();
    for period in &periods {
        if started.elapsed() > TIME_LIMIT {
            break;
        }
        search.try_best_keys(period);
        search.try_words(period);
        if search.is_solved() {
            break;
        }
    }
    // With this many numbers a length that is possible is nearly always the right one, or twice
    // or three times as long
    let period = periods
        .first()
        .filter(|period| search.has_enough_numbers(period));
    if let Some(period) = period.filter(|_| search.sums.len() >= ANNEALING_MIN_NUMBERS) {
        if !(search.is_solved() && search.is_fluent()) {
            search.anneal(period, sums);
        }
    }
    let best = search.best.take()?;
    let period = periods.iter().find(|p| p.length() == best.key.len())?;
    let evidence_of_words = search.evidence_of_words(&best, period);
    trace!("Nihilist Substitution: evidence of words {evidence_of_words:.1}, {best:?}");
    let is_english = best.evidence >= MIN_EVIDENCE && evidence_of_words >= MIN_EVIDENCE_OF_WORDS;
    is_english.then_some(best)
}

/// log10 of how many squares there are with a keyword as long as this one's: the letters before
/// those that are in alphabetical order up to the end.
fn keyword_cost(square: &Letters) -> f64 {
    /// By the number of letters in alphabetical order.
    static COSTS: Lazy<[f64; 26]> = Lazy::new(|| {
        let mut costs = [0.0; 26];
        for ordered in (0..25).rev() {
            costs[ordered] = costs[ordered + 1] + (ordered as f64 + 1.0).log10();
        }
        costs
    });
    let pairs = square.windows(2).rev();
    COSTS[1 + pairs.take_while(|pair| pair[0] < pair[1]).count()]
}

/// A change to a square or a key.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Change {
    /// Swaps the letters in two cells.
    Swap(usize, usize),
    /// Moves a letter from one cell to another one, and those between them by one.
    Move(usize, usize),
    /// Puts a letter of the key into a cell.
    Key(usize, Cell),
}

/// A square and a key that are changed step by step.
///
/// Its scores are log10 probabilities of the plaintext in English, less how many squares there are
/// with a keyword as long as this one's. So it finds unknown keywords in texts that are too short
/// for any other square.
struct Climber<'a> {
    /// The numbers.
    sums: &'a [Sum],
    /// The cells that the letters of the key can have.
    period: &'a Period,
    /// The square.
    square: Letters,
    /// The key.
    key: Vec<Cell>,
    /// The cells of the plaintext letters.
    cells: Vec<Cell>,
}

impl<'a> Climber<'a> {
    /// Starts with this square and this key.
    fn new(sums: &'a [Sum], period: &'a Period, square: Letters, key: Vec<Cell>) -> Climber<'a> {
        let cells = plain_cells(sums, &key);
        Climber {
            sums,
            period,
            square,
            key,
            cells,
        }
    }

    /// Makes a change and returns the one that takes it back.
    fn make(&mut self, change: Change) -> Change {
        match change {
            Change::Swap(a, b) => {
                self.square.swap(a, b);
                change
            }
            Change::Move(from, to) => {
                if from < to {
                    self.square[from..=to].rotate_left(1);
                } else {
                    self.square[to..=from].rotate_right(1);
                }
                Change::Move(to, from)
            }
            Change::Key(place, cell) => {
                let length = self.key.len();
                let sums = self.sums.iter().skip(place).step_by(length);
                let cells = self.cells.iter_mut().skip(place).step_by(length);
                for (plain, sum) in cells.zip(sums) {
                    *plain = sum.minus(cell).unwrap_or(*plain);
                }
                Change::Key(place, std::mem::replace(&mut self.key[place], cell))
            }
        }
    }

    /// The score by letter pairs.
    fn pair_score(&self) -> f64 {
        let table = &*PAIRS;
        let mut row = &table[26];
        let mut score = 0.0;
        for &cell in &self.cells {
            let letter = usize::from(self.square[usize::from(cell)]);
            score += row[letter];
            row = &table[letter];
        }
        f64::from(score) - keyword_cost(&self.square)
    }

    /// The score by runs of four letters.
    fn score(&self) -> f64 {
        log_english(&self.square, &self.cells) - keyword_cost(&self.square)
    }

    /// Makes random changes, and keeps those that don't lower the [`Climber::pair_score`] and, with
    /// a probability that falls with the difference, others. Ends with the best square and key.
    fn anneal(&mut self, rng: &mut Rng) {
        let temperature = TEMPERATURE_PER_LETTER * self.cells.len() as f64;
        let mut current = self.pair_score();
        let mut best = (current, self.square, self.key.clone());
        for _ in 0..CHANGES_PER_RUN {
            let (a, b) = (rng.below(25), rng.below(25));
            let change = match rng.below(20) {
                0..2 => {
                    let place = rng.below(self.key.len());
                    let options = &self.period.options[place];
                    Change::Key(place, options[rng.below(options.len())])
                }
                2..11 => Change::Swap(a, b),
                _ => Change::Move(a, b),
            };
            let back = self.make(change);
            let score = self.pair_score();
            if score < current + temperature * rng.unit().ln() {
                self.make(back);
                continue;
            }
            current = score;
            if score > best.0 {
                best = (score, self.square, self.key.clone());
            }
        }
        *self = Climber::new(self.sums, self.period, best.1, best.2);
    }

    /// Every change of a letter of the key.
    fn key_changes(&self) -> Vec<Change> {
        let places = self.period.options.iter().enumerate();
        let changes = |(place, options): (usize, &'a Vec<Cell>)| {
            options.iter().map(move |&cell| Change::Key(place, cell))
        };
        places.flat_map(changes).collect()
    }

    /// Every change.
    fn all_changes(&self) -> Vec<Change> {
        let mut changes = self.key_changes();
        for (a, b) in (0..25).flat_map(|a| (0..25).map(move |b| (a, b))) {
            if a < b {
                changes.push(Change::Swap(a, b));
            }
            if a != b {
                changes.push(Change::Move(a, b));
            }
        }
        changes
    }

    /// Makes `changes` as long as one of them raises the [`Climber::score`], and returns it.
    fn climb(&mut self, changes: &[Change]) -> f64 {
        let mut best = self.score();
        loop {
            let before = best;
            for &change in changes {
                let back = self.make(change);
                let score = self.score();
                if score > best {
                    best = score;
                } else {
                    self.make(back);
                }
            }
            if best <= before {
                return best;
            }
        }
    }
}

/// Decrypts `text` with the square of a keyword, or the 25 letters of the square itself, and a key.
///
/// Returns the plaintext and the key, once for each way to read the numbers that fits the key, or
/// `None` if `square` or `key` has no letters or anything but letters and whitespace, or if the key
/// has a letter that the square doesn't have.
pub(crate) fn decrypt_with_key(
    text: &str,
    square: &str,
    key: &str,
) -> Option<Vec<(String, String)>> {
    let capitals = |text: &str| -> Option<String> {
        let letters: String = text.split_whitespace().collect();
        let is_word = !letters.is_empty() && letters.bytes().all(|b| b.is_ascii_alphabetic());
        is_word.then(|| letters.to_ascii_uppercase())
    };
    let (square, key) = (capitals(square)?, capitals(key)?);
    // The letter that a whole square doesn't have, or J
    let missing = (b'A'..=b'Z').find(|&letter| !square.contains(char::from(letter)));
    let missing = missing
        .filter(|_| square.len() == 25)
        .map_or(J, |letter| letter - b'A');
    let letters = letters_of(&square, missing);
    let cells = key.bytes().map(|byte| cell_of(byte - b'A', &letters));
    let cells: Vec<Cell> = cells.collect::<Option<_>>()?;
    let mut readings = Ciphertext::readings(text);
    readings.retain(|c| !c.sums.is_empty() && plain_cells(&c.sums, &cells).len() == c.sums.len());
    let decrypt = |ciphertext: Ciphertext| {
        let plaintext = ciphertext.decrypt(&letters, &cells);
        (plaintext, format!("square={square}, key={key}"))
    };
    Some(readings.into_iter().map(decrypt).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkers::{
        athena::Athena,
        checker_type::{Check, Checker},
    };
    use crate::filtration_system::{get_all_decoders, get_decoder_by_name};

    /// Wikipedia's example, with the square of ZEBRAS and the key RUSSIAN.
    const DYNAMITE: &str = "37 106 62 36 67 47 86 26 104 53 62 77 27 55 57 66 55 36 54 27";

    /// Alex Barter's, <https://alexbarter.com/cipher-types/nihilist-substitution-cipher/>, with
    /// the square of CIPHER and the key PAGE.
    const TWELVE: &str = "65364650573646264663424756665227453774596537646628447559353363";

    /// The bench `medium` plaintext.
    const LIGHTHOUSE: &str = "MEETMEATTHEOLDLIGHTHOUSEAFTERMIDNIGHTANDBRINGTHEMAPTHEKEYANDATORCH";

    /// The start of A Tale of Two Cities, book 1, chapter 1, from its fourth paragraph.
    const TALE: &str = "ALIVEBECAUSEHEHADNOTKNEELEDDOWNINTHERAINTODOHONOURTOADIRTYPROCESSIONOFMONKSWHICHPASSEDWITHINHISVIEWATADISTANCEOFSOMEFIFTYORSIXTYYARDSITISLIKELYENOUGHTHATROOTEDINTHEWOODSOFFRANCEANDNORWAYTHEREWEREGROWINGTREES";

    /// `crack` with the Athena checker, as the search does.
    fn crack(text: &str) -> CrackResult {
        let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<NihilistSubstitutionDecoder>::new().crack(text, &checker)
    }

    /// Asserts that `crack` finds `plaintext` with this square and this key.
    #[track_caller]
    fn assert_cracks(ciphertext: &str, plaintext: &str, square: &str, key: &str) {
        let result = crack(ciphertext);
        assert!(result.success, "{ciphertext:?}: {result:?}");
        assert_eq!(result.unencrypted_text.unwrap(), [plaintext]);
        assert_eq!(result.key.unwrap(), format!("square={square}, key={key}"));
    }

    /// The numbers of a text of capitals, added up as the cipher is described.
    fn encrypt(plaintext: &str, square: &Letters, key: &str) -> Vec<u8> {
        let number = |byte: u8| {
            let cell = cell_of(byte - b'A', square).unwrap();
            (cell / 5 + 1) * 10 + cell % 5 + 1
        };
        let key = key.bytes().cycle();
        let pairs = plaintext.bytes().zip(key);
        pairs.map(|(a, b)| number(a) + number(b)).collect()
    }

    /// `numbers` with spaces between them.
    fn join(numbers: &[u8]) -> String {
        let numbers: Vec<String> = numbers.iter().map(u8::to_string).collect();
        numbers.join(" ")
    }

    /// The sums of a ciphertext.
    fn sums_of(ciphertext: &str) -> Vec<Sum> {
        Ciphertext::readings(ciphertext).remove(0).sums
    }

    #[test]
    fn cracks_published_examples() {
        assert_cracks(DYNAMITE, "DYNAMITEWINTERPALACE", "ZEBRAS", "RUSSIAN");
        assert_cracks(TWELVE, "WHENTHECLOCKSTRIKESTWELVEATTACK", "CIPHER", "PAGE");
        // The American Cryptogram Association's
        let early_bird = "65 55 32 75 43 65 26 08 44 34 54 79";
        assert_cracks(early_bird, "THEEARLYBIRD", "SIMPLE", "EASY");
        // Unit 80 of madness's book on classical cryptography
        assert_cracks(
            "92 67 35 76 54 77 54 64 56 48 85 65 69 54 73 75 39 98 26 \
             56 82 73 63 67 74 63 80 55 75 77 35 84 37 66 42 76 64 59",
            "THISMESSAGEWASENCRYPTEDWITHAGRIDCIPHER",
            "POLYBIUS",
            "KEYWORD",
        );
    }

    #[test]
    fn encrypts_the_published_examples() {
        for (ciphertext, plaintext, square, key) in [
            (DYNAMITE, "DYNAMITEWINTERPALACE", "ZEBRAS", "RUSSIAN"),
            (TWELVE, "WHENTHECLOCKSTRIKESTWELVEATTACK", "CIPHER", "PAGE"),
        ] {
            let numbers = encrypt(plaintext, &letters_of(square, J), key);
            assert_eq!(sums_of(&join(&numbers)), sums_of(ciphertext));
            let decrypted = decrypt_with_key(ciphertext, square, key).unwrap();
            let key = format!("square={square}, key={key}");
            assert_eq!(decrypted, [(plaintext.to_string(), key)]);
        }
    }

    #[test]
    fn cracks_keys_that_are_not_words() {
        for (square, key) in [("LANTERN", "QZKXB"), ("CASTLE", "Q")] {
            let numbers = encrypt(LIGHTHOUSE, &letters_of(square, J), key);
            assert_cracks(&join(&numbers), LIGHTHOUSE, square, key);
        }
    }

    #[test]
    fn cracks_squares_without_a_keyword() {
        // dCode's, without a W
        let square = "ABCDEFGHIJKLMNOPQRSTUVXYZ";
        let numbers = encrypt(LIGHTHOUSE, &letters_of("", b'W' - b'A'), "KREMLIN");
        assert_cracks(&join(&numbers), LIGHTHOUSE, square, "KREMLIN");
        // The one of SECRET, with the column before the row
        let square = "SAHNVEBIOWCDKPXRFLQYTGMUZ";
        let numbers = encrypt(LIGHTHOUSE, &letters_of(square, J), "TREASURE");
        assert_cracks(&join(&numbers), LIGHTHOUSE, square, "TREASURE");
    }

    #[test]
    fn cracks_random_squares() {
        let square = "LFENGUAMIORKDZCHVTWPQYSXB";
        let numbers = encrypt(TALE, &letters_of(square, J), "NORWAY");
        assert_cracks(&join(&numbers), TALE, square, "NORWAY");
    }

    #[test]
    fn cracks_keywords_that_are_not_on_the_list() {
        // CryptoCrack's example. The keyword is YOUNGMAN, and the plaintext has no U.
        let result = crack(
            "54 42 67 48 43 64 56 58 45 56 78 62 59 65 23 68 65 55 55 56 66 62 38 26 23 68 76 65 \
             47 42 78 53 35 45 64 55 42",
        );
        assert!(result.success, "{result:?}");
        let plaintext = "MYWIFEDRESSESTOKILLSHECOOKSTHESAMEWAY";
        assert_eq!(result.unencrypted_text.unwrap(), [plaintext]);
    }

    #[test]
    fn reads_every_way_to_write_numbers() {
        let words = "69 36 65 90 / 59 37 / 53 79 / 57 52 69 / 39 47 64 / \
                     68 44 72 56 69 24 56 55 56 65 / 57 49 58 65 47 / 47 73 68 65 45 72 45 57";
        let plaintext = "MEET ME AT THE OLD LIGHTHOUSE AFTER MIDNIGHT";
        let without_spaces = plaintext.replace(' ', "");
        assert_cracks(words, plaintext, "HARBOUR", "LANTERN");
        for text in [
            words.replace(" / ", "  "),
            words.replace(" / ", "\n"),
            words.replace(' ', "").replace('/', " "),
        ] {
            assert_cracks(&text, plaintext, "HARBOUR", "LANTERN");
        }
        let numbers = words.replace(" /", "");
        let digits = numbers.replace(' ', "");
        let groups: Vec<&str> = (0..digits.len())
            .step_by(5)
            .map(|i| &digits[i..digits.len().min(i + 5)])
            .collect();
        for text in [
            format!("[{}]", numbers.replace(' ', ", ")),
            numbers.replace(' ', "-"),
            // Lines
            numbers.replacen(" 44 72 ", " 44\n72 ", 1),
            groups.join(" "),
            digits,
        ] {
            assert_cracks(&text, &without_spaces, "HARBOUR", "LANTERN");
        }
    }

    #[test]
    fn numbers_above_99_can_lose_their_hundred() {
        let numbers: Vec<u8> = DYNAMITE.split(' ').map(|n| n.parse().unwrap()).collect();
        let two_digits: Vec<String> = numbers.iter().map(|n| format!("{:02}", n % 100)).collect();
        for text in [
            two_digits.join(" "),
            two_digits.concat(),
            DYNAMITE.replace(' ', ""),
        ] {
            assert_eq!(sums_of(&text), sums_of(DYNAMITE), "{text}");
        }
    }

    #[test]
    fn a_sum_is_two_cells() {
        let mut numbers = [false; 256];
        for (a, b) in (0..25).flat_map(|a| (0..25).map(move |b| (a, b))) {
            let number = 22 + 10 * (a / 5 + b / 5) + a % 5 + b % 5;
            let sum = Sum::new(number).unwrap();
            assert_eq!(sum.minus(a), Some(b));
            assert_eq!(
                Sum::new(if number > 99 { number - 100 } else { number }),
                Some(sum)
            );
            numbers[usize::from(number)] = true;
        }
        for number in 11..=255 {
            assert_eq!(
                Sum::new(number).is_some(),
                numbers[usize::from(number)],
                "{number}"
            );
        }
        // 2 to 10 add up to 1 for all pairs of cells
        let chances = (0..=8).flat_map(|row| (0..=8).map(move |column| Sum { row, column }));
        let total: f64 = chances.map(|sum| 10f64.powf(sum.log_chance())).sum();
        assert!((total - 1.0).abs() < 1e-9, "{total}");
    }

    #[test]
    fn keywords_make_squares() {
        let string = |letters: Letters| -> String {
            letters
                .iter()
                .map(|letter| char::from(b'A' + letter))
                .collect()
        };
        assert_eq!(string(letters_of("ZEBRAS", J)), "ZEBRASCDFGHIKLMNOPQTUVWXY");
        assert_eq!(string(letters_of("JIGSAW", J)), "IGSAWBCDEFHKLMNOPQRTUVXYZ");
        assert_eq!(
            string(letters_of("", b'Q' - b'A')),
            "ABCDEFGHIJKLMNOPRSTUVWXYZ"
        );
        // As many as the constants say
        let count = |cost: f64| SQUARES.iter().filter(|square| square.cost == cost).count() as f64;
        for cost in [PLAIN_COST, COMMON_COST, DICTIONARY_COST] {
            assert!(
                (count(cost).log10() - cost).abs() < 0.15,
                "{cost}: {}",
                count(cost)
            );
        }
    }

    #[test]
    fn keyword_costs_grow_with_the_keyword() {
        let cost = |keyword: &str| keyword_cost(&letters_of(keyword, J));
        assert_eq!(cost(""), 0.0);
        // 25 first letters
        assert!((cost("Q") - 25f64.log10()).abs() < 1e-9);
        assert!((cost("QB") - (25f64 * 24.0).log10()).abs() < 1e-9);
        // 25!
        assert!((cost("ZYXWVUTSRQPONMLKIHGFEDCBA") - 25.19).abs() < 0.01);
    }

    #[test]
    fn finds_the_length_of_the_key() {
        let sums = sums_of(DYNAMITE);
        let lengths: Vec<usize> = (1..=20)
            .filter(|&n| Period::new(&sums, n).is_some())
            .collect();
        assert_eq!(lengths, [7, 14, 19, 20]);
        let period = Period::new(&sums, 7).unwrap();
        let square = letters_of("ZEBRAS", J);
        for (letter, options) in "RUSSIAN".bytes().zip(&period.options) {
            assert!(options.contains(&cell_of(letter - b'A', &square).unwrap()));
        }
    }

    #[test]
    fn best_key_is_as_good_as_any_key() {
        // The score of the same pairs, for a key of three letters that is repeated
        let score = |cells: &[Cell], square: &Letters| -> f32 {
            let letters: Vec<usize> = cells
                .iter()
                .map(|&c| square[usize::from(c)].into())
                .collect();
            letters.windows(2).map(|pair| PAIRS[pair[0]][pair[1]]).sum()
        };
        let mut memory = Memory::default();
        for keyword in ["ZEBRAS", "HARBOUR", "QUARTZ"] {
            let square = letters_of(keyword, J);
            for key in ["K", "KEY", "NOON"] {
                let sums = sums_of(&join(&encrypt(&LIGHTHOUSE[..14], &square, key)));
                let period = Period::new(&sums, key.len()).unwrap();
                let mut keys: Vec<Vec<Cell>> = vec![Vec::new()];
                for options in &period.options {
                    let longer = |key: &Vec<Cell>| -> Vec<Vec<Cell>> {
                        options
                            .iter()
                            .map(|&cell| [&key[..], &[cell]].concat())
                            .collect()
                    };
                    keys = keys.iter().flat_map(longer).collect();
                }
                let score = |key: &[Cell]| score(&plain_cells(&sums, key), &square);
                let best = keys
                    .iter()
                    .map(|key| score(key))
                    .fold(f32::NEG_INFINITY, f32::max);
                let found = score(period.best_key(&square, &mut memory));
                // Where the first lap started can still matter a little
                assert!(found > best - 0.5, "{keyword} {key}: {found} {best}");
            }
        }
    }

    #[test]
    fn key_words_are_all_that_fit() {
        let sums = sums_of(DYNAMITE);
        let period = Period::new(&sums, 7).unwrap();
        for keyword in ["ZEBRAS", "HARBOUR"] {
            let square = letters_of(keyword, J);
            let fits = |word: &KeyWord| {
                let cells = word
                    .word
                    .bytes()
                    .map(|byte| cell_of(byte - b'A', &square).unwrap());
                cells
                    .zip(&period.options)
                    .all(|(cell, options)| options.contains(&cell))
            };
            let expected: Vec<&str> = KEY_WORDS[7]
                .iter()
                .filter(|word| fits(word))
                .map(|word| word.word)
                .collect();
            let found: Vec<&str> = period.key_words(&square).map(|word| word.word).collect();
            assert_eq!(found, expected);
            assert_eq!(found.contains(&"RUSSIAN"), keyword == "ZEBRAS");
        }
    }

    #[test]
    fn changes_can_be_taken_back() {
        let sums = sums_of(DYNAMITE);
        let period = Period::new(&sums, 7).unwrap();
        let key = period.options.iter().map(|options| options[0]).collect();
        let mut climber = Climber::new(&sums, &period, letters_of("ZEBRAS", J), key);
        let before = (climber.square, climber.key.clone(), climber.cells.clone());
        for change in climber.all_changes() {
            let back = climber.make(change);
            assert_eq!(climber.cells, plain_cells(&sums, &climber.key));
            climber.make(back);
            let after = (climber.square, climber.key.clone(), climber.cells.clone());
            assert_eq!(after, before, "{change:?}");
        }
        climber.make(Change::Move(0, 2));
        assert_eq!(climber.square[..4], [4, 1, 25, 17]);
    }

    #[test]
    fn finds_nothing_in_other_texts() {
        let decimal: Vec<u8> = LIGHTHOUSE.bytes().collect();
        for text in [
            "",
            "   ",
            "😀😀😀😀😀😀😀😀😀😀😀😀",
            "hello world",
            "The quick brown fox jumps over the lazy dog",
            LIGHTHOUSE,
            &join(&decimal),
            // Decimal, hexadecimal, Polybius, A1Z26, T9 and a phone number
            "77 101 101 116 32 109 101 32 97 116 32 110 111 111 110",
            "4d 65 65 74 20 6d 65 20 61 74 20 6e 6f 6f 6e",
            "32 15 15 44 32 15 11 44 44 23 15 34 31 14 31 24 22 23 44",
            "13 5 5 20 13 5 1 20 20 8 5 15 12 4 12 9 7 8 20",
            "633863288436535444484687323837643644826327464843627843539263286724",
            "+44 20 7946 0958 22 33 44 55 66 77 88 99",
            // A pattern that repeats itself
            &"64 68 47 55 ".repeat(9),
            // Letters that aren't English
            "45 86 66 38 75 57 94 67 35 58 48 76 65 53 87 46 64 77 39 55 84 63 37 56",
            // Too short
            "37 106 62 36 67 47 86 26 104",
        ] {
            let result = crack(text);
            assert!(!result.success, "{text:?}: {result:?}");
            assert_eq!(result.unencrypted_text, None, "{text:?}");
            assert_eq!(result.key, None, "{text:?}");
        }
    }

    #[test]
    fn a_few_different_numbers_are_not_searched() {
        // Binary in ROT5 and other digits, whose numbers fit keys of every length
        let binary = "55556566 66556556 56556555 56565656 55656555 55656655 66556656 56556655";
        for text in [binary, &binary.replace('5', "4"), &binary.replace('6', "7")] {
            let sums = sums_of(text);
            assert!((1..=20).all(|length| Period::new(&sums, length).is_some()));
            assert!(!has_enough_variety(&sums), "{text}");
            assert!(solve(&sums).is_none());
        }
        // English has enough of them, even with a key of one letter
        for plaintext in [LIGHTHOUSE, TALE, "THEEARLYBIRD"] {
            let sums = sums_of(&join(&encrypt(plaintext, &letters_of("", J), "A")));
            assert!(has_enough_variety(&sums), "{plaintext}");
        }
    }

    #[test]
    fn rejects_text_that_is_not_the_sum_of_cells() {
        assert_eq!(Ciphertext::readings(DYNAMITE).len(), 1);
        for text in [
            "",
            " ",
            "37 106 62 36 67 47 86 26 104 53x",
            "37 106 62 36 67 47 86 26 104 21",
            "37 106 62 36 67 47 86 26 104 5",
            "37 111 62 36 67 47 86 26 104 53",
            // Groups of different lengths
            "4 26 335444833 86 4327 48 43 7243",
        ] {
            let numbers: usize = Ciphertext::readings(text)
                .iter()
                .map(|c| c.sums.len())
                .sum();
            assert_eq!(numbers, 0, "{text:?}");
        }
        let long = "37 ".repeat(MAX_BYTES / 3 + 1);
        assert_eq!(Ciphertext::readings(&long[..MAX_BYTES - 1]).len(), 1);
        assert_eq!(Ciphertext::readings(&long).len(), 0);
    }

    #[test]
    fn known_keys_decrypt() {
        let decrypt = |text: &str, square: &str, key: &str| -> Option<Vec<String>> {
            let decrypted = decrypt_with_key(text, square, key)?;
            Some(
                decrypted
                    .into_iter()
                    .map(|(plaintext, _)| plaintext)
                    .collect(),
            )
        };
        let of = |plaintext: &str| Some(vec![plaintext.to_string()]);
        // dCode's examples
        let square = "ABCDEFGHIJKLMNOPQRSTUVXYZ";
        assert_eq!(decrypt("83782964437669", square, "VODKA"), of("KREMLIN"));
        assert_eq!(decrypt("577066392880", square, "code"), of("SOVIET"));
        assert_eq!(
            decrypt(DYNAMITE, "zebras", "Russian"),
            of("DYNAMITEWINTERPALACE")
        );
        // Numbers that this key can't make, and other text
        for text in ["22 22", "hello", ""] {
            assert_eq!(decrypt(text, "ZEBRAS", "RUSSIAN"), Some(vec![]), "{text:?}");
        }
        for (square, key) in [
            ("", "KEY"),
            ("KEY", ""),
            ("K3Y", "KEY"),
            ("KEY", "K-Y"),
            (square, "WAR"),
        ] {
            assert_eq!(decrypt(DYNAMITE, square, key), None, "{square:?} {key:?}");
        }
    }

    #[test]
    fn is_registered_before_vigenere() {
        let found = get_decoder_by_name("Nihilist Substitution");
        assert_eq!(found.components.len(), 1);
        let decoders = get_all_decoders().components;
        let position = |name: &str| decoders.iter().position(|d| d.get_name() == name);
        assert!(position("Nihilist Substitution") < position("Vigenere"));
    }
}
