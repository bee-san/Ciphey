//! Cracks the Bifid cipher (Félix Delastelle, 1895), which splits letters into the row and the
//! column they have in a 5×5 square and mixes those up.
//!
//! ```text
//!     1 2 3 4 5     plaintext    F L E E A  T O N C E
//! 1   B G W K Z     row          4 4 3 3 3  5 3 2 4 3
//! 2   Q P N D S     column       1 3 5 5 3  1 2 3 2 5
//! 3   I O A X E
//! 4   F C L U M     read off     44 33 35 32 43  13 55 31 23 25
//! 5   T H Y V R     ciphertext   U  A  E  O  L   W  R  I  N  S
//! ```
//!
//! The rows of all letters are written down, then the columns, and every two numbers are the
//! row and the column of a ciphertext letter. This is
//! [Wikipedia's example](https://en.wikipedia.org/wiki/Bifid_cipher), where the whole message
//! is one block. Usually it is cut into blocks of a fixed length, the period, and each is
//! encrypted on its own. The square is often a keyword without its repeated letters, then the
//! rest of the alphabet. It has no J, which is written as I.
//!
//! The key is the square and the period: 2 to 20, or the whole message. The more keys are
//! tried, the likelier it is that one of them turns a text into English by chance, so a
//! plaintext needs more evidence the longer the list is that its key came from (see
//! [`MIN_MARGIN`]). In order:
//! 1. A few squares that explanations of the cipher use, from 10 letters.
//! 2. Those and about 130 keywords that puzzles like, in practice from about 16 letters.
//! 3. The 11,800 words of `src/storage/ngrams/english_words.txt`, from about 20 letters.
//! 4. From 120 letters, any square, by simulated annealing over swaps of its letters, following
//!    [Practical Cryptography](http://practicalcryptography.com/cryptanalysis/stochastic-searching/cryptanalysis-bifid-cipher/).
//!    The period is known by then: the ciphertext letters that share plaintext letters are half
//!    a period apart, and some pairs of them repeat more often than chance (see
//!    [`period_evidence`]).
//!
//! Text that can't be Bifid is rejected in one pass: too few letters, a J, or the letter
//! frequencies of English.
//!
//! Spaces, punctuation and case stay where they are, as CyberChef leaves them, unless the
//! spaces only split the letters into groups.

use super::crack_results::CrackResult;
use super::interface::{Crack, Decoder};
use super::playfair_decoder::{
    chi_squared, index_of_coincidence, square_from_keyword, square_string, Fnv, Rng, Square,
};
use super::route_transposition_decoder::{drops_whitespace, word_coverage};
use crate::checkers::CheckerTypes;
use crate::clock::Instant;
use crate::storage::ngrams::{QUADGRAM_SCALE, QUADGRAM_TABLE};
use crate::storage::ENGLISH_FREQS;
use gibberish_or_not::Sensitivity;
use log::{debug, trace};
use once_cell::sync::Lazy;
use std::time::Duration;

/// Fewest letters, those of Wikipedia's example.
const MIN_LETTERS: usize = 10;

/// Longer texts are left alone, so the checks before the search stay cheap.
const MAX_BYTES: usize = 10_000;

/// Letter J, which the square doesn't have.
const J: u8 = 9;

/// The longest period tried, other than the whole message.
const MAX_PERIOD: usize = 20;

/// The squares of explanations of the cipher: the plain alphabet (Rosetta Code, and CyberChef
/// without a keyword), Wikipedia's, Practical Cryptography's (which pycipher also defaults
/// to) and the American Cryptogram Association's.
const TEXTBOOK_SQUARES: [&str; 4] = [
    "ABCDEFGHIKLMNOPQRSTUVWXYZ",
    "BGWKZQPNDSIOAXEFCLUMTHYVR",
    "PHQGMEAYLNOFDXKRCVSZWBUTI",
    "EXTRAKLMPOHWZQDGVUSIFCBYN",
];

/// Keywords that puzzles like, many of which are too modern for the dictionary.
const COMMON_KEYWORDS: &str = "\
    ABSCISSA AGENT ALGORITHM ALICE ALPHA AMERICA APPLE BATMAN BERLIN BIFID BLACK BOB BRAVO \
    CAESAR CASTLE CHALLENGE CIPHER CIPHEY CODE CODEBREAKER CODES COMPUTER CRYPTANALYSIS CRYPTO \
    CRYPTOGRAM CRYPTOGRAPHY CRYPTOLOGY CTF CYBERCHEF DARKNESS DARWIN DECRYPT DELASTELLE DELTA \
    DEMOCRACY DIAMOND DRAGON EINSTEIN ENCRYPT ENCRYPTION ENGLAND ENIGMA EVE EXAMPLE \
    EXTRAORDINARY FELIX FIRST FLAG FORTIFICATION FRACTIONATION FRANCE FREEDOM GALILEO GOLD \
    GOVERNMENT HACKER HELLO HIDDEN HOLMES INTELLIGENCE INTERNET JACKSON JEFFERSON JOKER JUSTICE \
    KEY KEYS KEYWORD KING KNIGHT KRYPTOS LEMON LIBERTY LIGHT LINCOLN LONDON MAGIC MASTER \
    MATHEMATICS MATRIX MESSAGE MILITARY MONARCHY MONKEY MORIARTY MYSTERY NETWORK NEWTON ORANGE \
    PALIMPSEST PARIS PASSPHRASE PASSWORD PHOENIX PIRATE PLAYFAIR POLYBIUS PUZZLE PYTHON QUEEN \
    RAINBOW REPUBLIC SCHRODINGER SCIENCE SECRET SECURITY SHADOW SHERLOCK SILENCE SILVER SOLDIER \
    SPY SQUARE STUDENT SUNSHINE TEST TIGER TREASURE TURING UNICORN UNIVERSITY UNKNOWN VICTORY \
    VIGENERE WASHINGTON WATSON WHEATSTONE WHITE WIZARD WORLD ZEBRA ZEBRAS";

/// A plaintext has to be this many powers of ten likelier as English than as random letters,
/// after dividing by the number of keys it is the best of.
const MIN_MARGIN: f64 = 3.0;

/// The same for the [`TEXTBOOK_SQUARES`] if the plaintext is made of dictionary words, which is
/// evidence of its own. Low enough for Wikipedia's example, 10 letters.
const TEXTBOOK_MARGIN: f64 = 0.5;

/// The same for each letter of the plaintext. 99% of English texts of 40 letters or more have
/// 0.3 or more. Long texts that a similar keyword decrypts in part have less.
const MIN_EVIDENCE_PER_LETTER: f64 = 0.25;

/// How many powers of ten unlikelier each random letter is, log10(25).
const RANDOM_LETTER: f64 = 1.397_940_008_672_037_7;

/// A key is dropped as soon as what it has read is this many powers of ten likelier as random
/// letters than as English. For three in four wrong keys the first four letters are enough:
/// four letters that English never has in a row have 3.97.
const MAX_DIP: f64 = 3.95;

/// The keyword search reads this many letters. More don't change which key is best.
const KEYWORD_SEARCH_LETTERS: usize = 100;

/// The fewest letters for the whole dictionary. Shorter English hardly ever has the evidence it
/// takes.
const DICTIONARY_MIN_LETTERS: usize = 16;

/// Minimum [`chi_squared`] of the letter frequencies against English's. More than 99% of Bifid
/// ciphertexts have more, whatever their length. From 40 letters on, most English texts and
/// transpositions of them have less.
const MIN_CHI_SQUARED: f64 = 0.7;

/// Highest index of coincidence of a long ciphertext. Bifid evens the letters out, to about
/// 0.046. English and substitutions of it have 0.066, and text that uses few letters, such as
/// Baconian, more.
const MAX_IOC: f64 = 0.056;

/// This divided by the number of letters is added to [`MAX_IOC`], since short texts vary more.
/// Together they let through 99.8% of ciphertexts of 10 to 500 letters.
const IOC_SPREAD: f64 = 1.2;

/// The fewest letters for the annealing. It finds the square of about a fifth of the texts of
/// this length, and of hardly any shorter ones.
const ANNEALING_MIN_LETTERS: usize = 120;

/// Minimum [`period_evidence`] for the annealing. About 6% of random texts have more.
const MIN_PERIOD_EVIDENCE: f64 = 3.0;

/// The annealing scores this many letters. More don't help it find the square.
const ANNEALING_LETTERS: usize = 300;

/// The highest mean [`cost`] of a quadgram at which the annealing has found the square. In 2,560
/// runs on texts of 120 to 300 letters it ended at 96 to 111 when it did, and above 123 when it
/// didn't.
const MAX_MEAN_COST: f64 = 118.0;

/// The most annealing runs. The search stops at the first that finds the square.
const RUNS: u64 = 24;

/// Temperature steps in a run.
const STEPS: u32 = 100;

/// Squares scored at each temperature.
const SQUARES_PER_STEP: u32 = 600;

/// The starting temperature of the annealing, in log10 probability. It falls linearly to 0. Of 5
/// to 30, 15 and 20 found the square most often.
const START_TEMPERATURE: f64 = 15.0;

/// No run starts, and none but the first goes on, after this long. The search can't stop a
/// decoder that is running. Playfair allows itself the same.
const TIME_LIMIT: Duration = Duration::from_millis(1_500);

/// The Bifid cracker. Call:
/// `let decoder = Decoder::<BifidDecoder>::new()` to create one,
/// and `decoder.crack(text, &checker)` to crack `text`.
/// ```
/// use ciphey::decoders::bifid_decoder::BifidDecoder;
/// use ciphey::decoders::interface::{Crack, Decoder};
/// use ciphey::checkers::{athena::Athena, CheckerTypes, checker_type::{Check, Checker}};
///
/// let decoder = Decoder::<BifidDecoder>::new();
/// let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
///
/// let result = decoder.crack("YYMZZDCHXZDTATKLQRGZCISUDREN", &checker);
/// assert!(result.success);
/// assert_eq!(result.unencrypted_text.unwrap()[0], "DEFENDTHEEASTWALLOFTHECASTLE");
/// assert_eq!(result.key.unwrap(), "CIPHEY, period=5");
/// ```
pub struct BifidDecoder;

impl Crack for Decoder<BifidDecoder> {
    fn new() -> Decoder<BifidDecoder> {
        Decoder {
            name: "Bifid",
            description: "Bifid cipher: the rows and columns that letters have in a keyed 5x5 square are written down separately and read off as new letters, in blocks of a fixed length. Tries well-known squares from 10 letters of ciphertext, keywords from about 20, and any square from 120, by simulated annealing scored with English quadgrams.",
            link: "https://en.wikipedia.org/wiki/Bifid_cipher",
            tags: vec!["bifid", "fractionated", "polybius", "classic", "cipher"],
            popularity: 0.2,
            phantom: std::marker::PhantomData,
        }
    }

    /// Searches for the square and the period. On success the plaintext is the only element of
    /// `unencrypted_text`, and `key` is the keyword and the period, as in `CIPHEY, period=5`,
    /// or `CIPHEY` if the whole message is one block. If there is no keyword it has the 25
    /// letters of the square, row by row. When the checker doesn't accept a decryption that
    /// reads like English, it is returned unconfirmed, so the search can keep decoding it.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying Bifid with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());
        let Some(solution) = parse(text).and_then(|letters| solve(&letters)) else {
            return results;
        };
        debug!("Bifid found {solution:?}");
        let plaintext = with_layout_of(text, &solution.letters);
        let check = checker.with_sensitivity(Sensitivity::Low).check(&plaintext);
        results.key = Some(solution.key);
        results.unencrypted_text = Some(vec![plaintext]);
        if check.is_identified {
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

/// Runs the cheap checks on `text` and returns its letters, as 0 to 25.
fn parse(text: &str) -> Option<Vec<u8>> {
    if !(MIN_LETTERS..=MAX_BYTES).contains(&text.len()) {
        return None;
    }
    let mut counts = [0; 26];
    let (mut others, mut lower_upper) = (0, 0);
    let mut previous = b' ';
    for byte in text.bytes() {
        if byte.is_ascii_alphabetic() {
            let letter = byte.to_ascii_uppercase() - b'A';
            if letter == J {
                return None;
            }
            counts[usize::from(letter)] += 1;
            // The cipher keeps the case, and English hardly ever changes it inside a word
            lower_upper += usize::from(previous.is_ascii_lowercase() && byte.is_ascii_uppercase());
        } else {
            others += usize::from(!byte.is_ascii_whitespace());
        }
        previous = byte;
    }
    let total: usize = counts.iter().sum();
    if total < MIN_LETTERS
        || others * 5 > total
        || lower_upper > 1
        || index_of_coincidence(&counts, total) > MAX_IOC + IOC_SPREAD / total as f64
        || chi_squared(&counts, total) < MIN_CHI_SQUARED
    {
        return None;
    }
    let letters = letters_of(text);
    // `ABCDEABCDEABCDE` decrypts to a pattern that repeats too, which soon looks like English
    let repeats = (1..=total / 2).any(|length| letters.starts_with(&letters[length..]));
    (!repeats).then_some(letters)
}

/// The ASCII letters of `text`, in either case, as 0 to 25.
fn letters_of(text: &str) -> Vec<u8> {
    text.bytes()
        .filter(u8::is_ascii_alphabetic)
        .map(|byte| byte.to_ascii_uppercase() - b'A')
        .collect()
}

/// `letters`, 0 to 25, in upper case.
fn upper_case(letters: &[u8]) -> String {
    letters
        .iter()
        .map(|&letter| char::from(b'A' + letter))
        .collect()
}

/// `text` with its letters replaced by `letters`, in the same case. Spaces that only split the
/// text into groups are dropped.
fn with_layout_of(text: &str, letters: &[u8]) -> String {
    let drop_spaces = drops_whitespace(text);
    let mut letters = letters.iter();
    text.chars()
        .filter(|c| !(drop_spaces && c.is_whitespace()))
        .map(|c| match c {
            'a'..='z' => letters
                .next()
                .map_or(c, |&letter| char::from(b'a' + letter)),
            'A'..='Z' => letters
                .next()
                .map_or(c, |&letter| char::from(b'A' + letter)),
            _ => c,
        })
        .collect()
}

/// A coordinate of a ciphertext letter: twice the letter, plus 1 for its column.
type Coordinate = u8;

/// The two coordinates of the ciphertext that are the row and the column of each plaintext
/// letter. They depend on the period, but not on the square.
fn coordinates(ciphertext: &[u8], period: usize) -> Vec<[Coordinate; 2]> {
    ciphertext
        .chunks(period)
        .flat_map(|block| {
            let coordinate = |i: usize| 2 * block[i / 2] + (i % 2) as u8;
            (0..block.len()).map(move |i| [coordinate(i), coordinate(block.len() + i)])
        })
        .collect()
}

/// A square, and where its letters are.
#[derive(Debug, Clone, Copy)]
struct Key {
    /// The letter in each cell, row by row, as 0 to 25.
    square: Square,
    /// The value, 0 to 4, of each [`Coordinate`].
    values: [u8; 52],
}

impl Key {
    /// The key with this square.
    fn new(square: Square) -> Key {
        let mut values = [0; 52];
        for (cell, &letter) in (0..).zip(&square) {
            values[2 * usize::from(letter)] = cell / 5;
            values[2 * usize::from(letter) + 1] = cell % 5;
        }
        Key { square, values }
    }

    /// The plaintext letter that has these coordinates.
    fn letter(&self, [row, column]: [Coordinate; 2]) -> u8 {
        let [row, column] = [row, column].map(|i| self.values[usize::from(i)]);
        self.square[usize::from(row * 5 + column)]
    }

    /// Decrypts a whole text.
    fn decrypt(&self, coordinates: &[[Coordinate; 2]]) -> Vec<u8> {
        coordinates.iter().map(|&pair| self.letter(pair)).collect()
    }
}

/// A decryption of the whole text.
#[derive(Debug, Clone, PartialEq)]
struct Solution {
    /// The plaintext letters, as 0 to 25.
    letters: Vec<u8>,
    /// The keyword or square, and the period.
    key: String,
}

impl Solution {
    /// The decryption of `ciphertext` with a square, which `name` stands for.
    fn new(ciphertext: &[u8], name: &str, key: &Key, period: usize) -> Solution {
        Solution {
            letters: key.decrypt(&coordinates(ciphertext, period)),
            key: if period < ciphertext.len() {
                format!("{name}, period={period}")
            } else {
                name.to_string()
            },
        }
    }
}

/// Decrypts `ciphertext`, letters that passed [`parse`], if it finds the key.
fn solve(ciphertext: &[u8]) -> Option<Solution> {
    solve_with_keywords(ciphertext).or_else(|| solve_by_annealing(ciphertext))
}

/// Keywords, or the 25 letters of squares, with their squares.
type Keywords = Vec<(&'static str, Key)>;

/// The [`Keywords`] of `words`.
fn keywords(words: impl Iterator<Item = &'static str>) -> Keywords {
    words
        .filter_map(|word| Some((word, Key::new(square_from_keyword(word)?))))
        .collect()
}

/// The [`TEXTBOOK_SQUARES`].
static TEXTBOOK: Lazy<Keywords> = Lazy::new(|| keywords(TEXTBOOK_SQUARES.into_iter()));

/// Those and the [`COMMON_KEYWORDS`].
static COMMON: Lazy<Keywords> = Lazy::new(|| {
    let common = COMMON_KEYWORDS.split_ascii_whitespace();
    keywords(TEXTBOOK_SQUARES.into_iter().chain(common))
});

/// The dictionary's words.
static DICTIONARY: Lazy<Keywords> = Lazy::new(|| {
    let lines = include_str!("../storage/ngrams/english_words.txt").lines();
    keywords(lines.filter(|line| line.len() >= 3 && !line.starts_with('#')))
});

/// Looks for a keyword that decrypts `ciphertext`, in one list after the other.
fn solve_with_keywords(ciphertext: &[u8]) -> Option<Solution> {
    let whole = ciphertext.len();
    let periods: Vec<usize> = (2..=MAX_PERIOD.min(whole - 1)).chain([whole]).collect();
    // The examples of the textbook squares have a period of 5 or none
    best_keyword(ciphertext, &[5, whole], &TEXTBOOK, TEXTBOOK_MARGIN)
        .filter(|solution| word_coverage(&upper_case(&solution.letters)) == 1.0)
        .or_else(|| best_keyword(ciphertext, &periods, &COMMON, MIN_MARGIN))
        .or_else(|| {
            (whole >= DICTIONARY_MIN_LETTERS)
                .then(|| best_keyword(ciphertext, &periods, &DICTIONARY, MIN_MARGIN))
                .flatten()
        })
}

/// The decryption of `ciphertext` with one of `periods` and one of `keywords` that has the most
/// evidence of being English, if that is enough for so many keys, with a `margin` to spare.
fn best_keyword(
    ciphertext: &[u8],
    periods: &[usize],
    keywords: &Keywords,
    margin: f64,
) -> Option<Solution> {
    let letters = ciphertext.len().min(KEYWORD_SEARCH_LETTERS);
    let keys = (periods.len() * keywords.len()) as f64;
    let mut min_evidence = (keys.log10() + margin + evidence_of_english(ciphertext))
        .max(MIN_EVIDENCE_PER_LETTER * letters as f64);
    let mut best = None;
    for &period in periods {
        let coordinates = coordinates(ciphertext, period);
        for (word, key) in keywords {
            let plaintext = coordinates[..letters].iter().map(|&pair| key.letter(pair));
            if let Some(evidence) = evidence(plaintext).filter(|&e| e > min_evidence) {
                min_evidence = evidence;
                best = Some((word, key, period));
            }
        }
    }
    best.map(|(word, key, period)| Solution::new(ciphertext, word, key, period))
}

/// How many powers of ten likelier `ciphertext` is as English, or as English with its letters in
/// another order, than as random letters. 0 if it isn't. Texts of common letters decrypt to
/// common letters with many keys, so a plaintext has to be likelier than this as well.
fn evidence_of_english(ciphertext: &[u8]) -> f64 {
    let transposed: f64 = ciphertext
        .iter()
        .map(|&letter| ENGLISH_FREQS[usize::from(letter)].log10() + RANDOM_LETTER)
        .sum();
    let english = evidence(ciphertext.iter().copied()).unwrap_or(0.0);
    transposed.max(english).max(0.0)
}

/// How often letters follow each other in English if J is written as I, as in the plaintexts of
/// this cipher.
struct English {
    /// [`QUADGRAM_TABLE`] with J counted as I.
    quadgrams: Vec<u8>,
    /// log10 probability of three letters in a row. `ABC` is at `(0 * 26 + 1) * 26 + 2`.
    trigrams: Vec<f64>,
}

/// The [`English`] statistics.
static ENGLISH: Lazy<English> = Lazy::new(|| {
    let mut quadgrams = vec![0.0; QUADGRAM_TABLE.len()];
    let mut trigrams = vec![0.0; QUADGRAM_TABLE.len() / 26];
    for (index, &cost) in QUADGRAM_TABLE.iter().enumerate() {
        let with_i = [17_576, 676, 26, 1].iter().fold(index, |with_i, place| {
            let is_j = index / place % 26 == usize::from(J);
            with_i - if is_j { *place } else { 0 }
        });
        let probability = 10f64.powf(-f64::from(cost) / QUADGRAM_SCALE);
        quadgrams[with_i] += probability;
        trigrams[with_i / 26] += probability;
    }
    let cost = |probability: f64| (-QUADGRAM_SCALE * probability.log10()).round() as u8;
    English {
        quadgrams: quadgrams.into_iter().map(cost).collect(),
        trigrams: trigrams.into_iter().map(f64::log10).collect(),
    }
});

/// How many powers of ten likelier `letters` are in English than if they were random, or `None`
/// once random is [`MAX_DIP`] powers of ten likelier.
fn evidence(mut letters: impl Iterator<Item = u8>) -> Option<f64> {
    let english = &*ENGLISH;
    let next = |index: usize, letter: u8| index % 17_576 * 26 + usize::from(letter);
    let log10 = |index: usize| -f64::from(english.quadgrams[index]) / QUADGRAM_SCALE;
    let mut index = letters.by_ref().take(4).fold(0, next);
    let mut evidence = log10(index) + 4.0 * RANDOM_LETTER;
    for letter in letters {
        if evidence < -MAX_DIP {
            return None;
        }
        let before = english.trigrams[index % 17_576];
        index = next(index, letter);
        evidence += log10(index) - before + RANDOM_LETTER;
    }
    (evidence >= -MAX_DIP).then_some(evidence)
}

/// Index of coincidence of a whole text.
fn coincidence(ciphertext: &[u8]) -> f64 {
    let mut counts = [0; 26];
    for &letter in ciphertext {
        counts[usize::from(letter)] += 1;
    }
    index_of_coincidence(&counts, ciphertext.len())
}

/// How far the repeats in some `groups` are above chance, in standard deviations. Each group has
/// how often each of its things occurs, and two things are the same with a probability of
/// `chance`.
fn excess_repeats<const N: usize>(groups: impl Iterator<Item = [usize; N]>, chance: f64) -> f64 {
    let couples = |n: usize| (n * n.saturating_sub(1) / 2) as f64;
    let (mut same, mut expected) = (0.0, 0.0);
    for counts in groups {
        same += counts.iter().map(|&n| couples(n)).sum::<f64>();
        expected += couples(counts.iter().sum()) * chance;
    }
    // Half a repeat keeps groups that have next to none from standing out
    (same - expected) / (expected + 0.5).sqrt()
}

/// How much more often than chance pairs of ciphertext letters repeat that share plaintext
/// letters if this is the period.
///
/// The row of a plaintext letter comes from one ciphertext letter and its column from another,
/// half a block later. In a block of even length such a pair of letters stands for two whole
/// plaintext letters, and in one of odd length for one and two halves, so the common pairs of
/// letters of English show.
fn period_evidence(ciphertext: &[u8], period: usize) -> f64 {
    // In a block of odd length there are two distances, one letter apart
    let groups = [0, 1].map(|round_up| {
        let mut pairs = [0; 676];
        for block in ciphertext.chunks(period) {
            if round_up == 0 || !block.len().is_multiple_of(2) {
                let later = &block[(block.len() + round_up) / 2..];
                for (&a, &b) in block.iter().zip(later) {
                    pairs[usize::from(a) * 26 + usize::from(b)] += 1;
                }
            }
        }
        pairs
    });
    excess_repeats(groups.into_iter(), coincidence(ciphertext).powi(2))
}

/// How much more often than chance letters repeat at a distance of `length`, as they do in
/// Vigenère with a key of that length.
fn key_length_evidence(ciphertext: &[u8], length: usize) -> f64 {
    let groups = (0..length).map(|start| {
        let mut counts = [0; 26];
        for &letter in ciphertext.iter().skip(start).step_by(length) {
            counts[usize::from(letter)] += 1;
        }
        counts
    });
    excess_repeats(groups, coincidence(ciphertext))
}

/// The periods that `ciphertext` can have, the likeliest first. None if it is too short for the
/// annealing, or looks more like another cipher.
fn likely_periods(ciphertext: &[u8]) -> Vec<usize> {
    if ciphertext.len() < ANNEALING_MIN_LETTERS {
        return Vec::new();
    }
    let mut periods: Vec<(f64, usize)> = (2..=MAX_PERIOD)
        .chain([ciphertext.len()])
        .map(|period| (period_evidence(ciphertext, period), period))
        .collect();
    periods.sort_by(|a, b| b.0.total_cmp(&a.0));
    let (best, period) = periods[0];
    // Playfair and four-square encrypt pairs of letters, which looks like a period of 2. Pairs
    // repeat in Vigenère as well, but not as much as letters do at the length of its key
    if period == 2
        || best < MIN_PERIOD_EVIDENCE
        || (2..=MAX_PERIOD).any(|length| key_length_evidence(ciphertext, length) > best)
    {
        return Vec::new();
    }
    periods
        .into_iter()
        .filter(|&(evidence, period)| period > 2 && evidence >= MIN_PERIOD_EVIDENCE.max(best * 0.6))
        .map(|(_, period)| period)
        .take(3)
        .collect()
}

/// Looks for the square that decrypts `ciphertext` with simulated annealing from random
/// squares, up to [`RUNS`] times. The runs are seeded from the text, so it is always cracked the
/// same way unless [`TIME_LIMIT`] cuts the search short.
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
        let Some(square) = anneal(scored, &mut rng, deadline) else {
            debug!("Bifid stopped in run {run}: out of time");
            return None;
        };
        let mean_cost = f64::from(cost(scored, &square)) / (scored.len() - 3) as f64;
        trace!("Bifid run {run}: period {period}, mean cost {mean_cost:.0}");
        if mean_cost <= MAX_MEAN_COST {
            // Letters that are rare in the scored part can still be in the wrong cells
            let square = canonical(&polish(&coordinates, square));
            let name = square_string(&square);
            return Some(Solution::new(ciphertext, &name, &Key::new(square), period));
        }
    }
    None
}

/// How rare the quadgrams of the decryption with `square` are in English: the sum of their log10
/// probabilities, times -[`QUADGRAM_SCALE`].
fn cost(coordinates: &[[Coordinate; 2]], square: &Square) -> u32 {
    let quadgrams = &ENGLISH.quadgrams;
    let key = Key::new(*square);
    let mut letters = coordinates
        .iter()
        .map(|&pair| usize::from(key.letter(pair)));
    // Keeping the last three letters apart avoids a division for each letter
    let [mut a, mut b, mut c] = [0; 3].map(|_| letters.next().unwrap_or(0));
    letters
        .map(|d| {
            let quadgram = ((a * 26 + b) * 26 + c) * 26 + d;
            (a, b, c) = (b, c, d);
            u32::from(quadgrams[quadgram])
        })
        .sum()
}

/// One annealing run from a random square: keeps a change that doesn't raise the cost and, with
/// a probability that falls with the temperature, one that does. Then polishes the best square.
/// `None` if `deadline` passed first.
fn anneal(
    coordinates: &[[Coordinate; 2]],
    rng: &mut Rng,
    deadline: Option<Instant>,
) -> Option<Square> {
    let mut square = square_from_keyword("A")?;
    for i in (1..25).rev() {
        square.swap(i, rng.below(i + 1));
    }
    let mut current = cost(coordinates, &square);
    let mut best = (current, square);
    for step in 0..STEPS {
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return None;
        }
        let left = f64::from(STEPS - step) / f64::from(STEPS);
        let temperature = START_TEMPERATURE * QUADGRAM_SCALE * left;
        for _ in 0..SQUARES_PER_STEP {
            let mut candidate = square;
            mutate(&mut candidate, rng);
            let cost = cost(coordinates, &candidate);
            if f64::from(cost) - f64::from(current) <= -temperature * rng.unit().ln() {
                (current, square) = (cost, candidate);
                best = best.min((cost, candidate));
            }
        }
    }
    Some(polish(coordinates, best.1))
}

/// Changes `square` at random: usually it swaps two letters, and now and then two rows or two
/// columns, or the rows with the columns.
fn mutate(square: &mut Square, rng: &mut Rng) {
    let two_of = |n: usize, rng: &mut Rng| {
        let (a, b) = (rng.below(n), rng.below(n - 1));
        (a, if b >= a { b + 1 } else { b })
    };
    match rng.below(60) {
        0 => {
            let (a, b) = two_of(5, rng);
            (0..5).for_each(|column| square.swap(a * 5 + column, b * 5 + column));
        }
        1 => {
            let (a, b) = two_of(5, rng);
            (0..5).for_each(|row| square.swap(row * 5 + a, row * 5 + b));
        }
        2 => *square = std::array::from_fn(|cell| square[cell % 5 * 5 + cell / 5]),
        _ => {
            let (a, b) = two_of(25, rng);
            square.swap(a, b);
        }
    }
}

/// Swaps two letters of `square` as long as that lowers the cost.
fn polish(coordinates: &[[Coordinate; 2]], mut square: Square) -> Square {
    let mut best = cost(coordinates, &square);
    let mut improved = true;
    while improved {
        improved = false;
        for a in 0..25 {
            for b in a + 1..25 {
                square.swap(a, b);
                let cost = cost(coordinates, &square);
                if cost < best {
                    best = cost;
                    improved = true;
                } else {
                    square.swap(a, b);
                }
            }
        }
    }
    square
}

/// The square that decrypts like `square` and ends in the longest run of letters in
/// alphabetical order, the first of them in alphabetical order on a tie: usually the one a
/// keyword made.
///
/// A row number of one letter is a column number of another, so the rows and the columns can
/// be put in another order if it is the same for both.
fn canonical(square: &Square) -> Square {
    let ordered_tail = |square: &Square| {
        let pairs = square.windows(2).rev();
        pairs.take_while(|pair| pair[0] < pair[1]).count()
    };
    let mut best = (ordered_tail(square), *square);
    for code in 0..5usize.pow(5) {
        let order: [usize; 5] = std::array::from_fn(|i| code / 5usize.pow(i as u32) % 5);
        if !(0..5).all(|line| order.contains(&line)) {
            continue;
        }
        let candidate: Square =
            std::array::from_fn(|cell| square[order[cell / 5] * 5 + order[cell % 5]]);
        let tail = ordered_tail(&candidate);
        if tail > best.0 || (tail == best.0 && candidate < best.1) {
            best = (tail, candidate);
        }
    }
    best.1
}

/// Decrypts `text` with the square of `keyword`, or the 25 letters of the square itself, in
/// blocks of `period` letters, or in one if that is `None`. J is read as I.
///
/// Returns the plaintext and the key, or `None` if the keyword has no letters, or anything but
/// letters and spaces, or if the period is 0.
pub(crate) fn decrypt_with_keyword(
    text: &str,
    keyword: &str,
    period: Option<usize>,
) -> Option<(String, String)> {
    let key = Key::new(square_from_keyword(keyword)?);
    let letters: Vec<u8> = letters_of(text)
        .into_iter()
        .map(|letter| if letter == J { J - 1 } else { letter })
        .collect();
    let period = period.unwrap_or(letters.len().max(1));
    let solution = (period > 0)
        .then(|| Solution::new(&letters, &keyword.to_ascii_uppercase(), &key, period))?;
    Some((with_layout_of(text, &solution.letters), solution.key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkers::{
        athena::Athena,
        checker_type::{Check, Checker},
    };
    use crate::filtration_system::{get_all_decoders, get_decoder_by_name};

    /// A ciphertext, its plaintext, the keyword or square, and the period, if there is one.
    type Vector = (&'static str, &'static str, &'static str, Option<usize>);

    /// Published examples: Wikipedia's, Rosetta Code's, Practical Cryptography's, the American
    /// Cryptogram Association's, and CyberChef's two tests.
    const PUBLISHED: [Vector; 6] = [
        ("UAEOLWRINS", "FLEEATONCE", TEXTBOOK_SQUARES[1], None),
        ("DQBDAXDQPDQH", "ATTACKATDAWN", TEXTBOOK_SQUARES[0], None),
        (
            "FFYHMKHYCPLIASHADTRLHCCHLBLR",
            "DEFENDTHEEASTWALLOFTHECASTLE",
            TEXTBOOK_SQUARES[2],
            Some(5),
        ),
        ("MWEINGIMGEOYYRLVEYWY", "ODDPERIODSAREPOPULAR", TEXTBOOK_SQUARES[3], Some(7)),
        (
            "Vq daqcliho rmltofvlnc qbdhlcr nt qdq Fbm-Rdkkm vuoottnoi aitp al axf tdtmvt owppkaodtx.",
            "We recreate conditions similar to the Van-Allen radiation belt in our secure facilities.",
            TEXTBOOK_SQUARES[0],
            None,
        ),
        (
            "Wc snpsigdd cpfrrcxnfi hikdnnp dm crc Fcb-Pdeug vueageacc vtyl sa zxm crebzp lyoeuaiwpv.",
            "We recreate conditions similar to the Van-Allen radiation belt in our secure facilities.",
            "SCHRODINGER",
            None,
        ),
    ];

    // The other ciphertexts were made with pycipher 0.5.2's `Bifid(square, period)`, which
    // reproduces the examples of Wikipedia and Practical Cryptography.

    /// The issue's other example.
    const CIPHEY: Vector = (
        "YYMZZDCHXZDTATKLQRGZCISUDREN",
        "DEFENDTHEEASTWALLOFTHECASTLE",
        "CIPHEY",
        Some(5),
    );

    /// A word of the dictionary, with everything but letters kept (`medium` in
    /// `benches/data/decoders.toml`).
    const LANTERN: Vector = (
        "Glgl nt an ins oal chnilabggg goggv alpczyzd pvt napeu fue kia, pkr itf wdf u pkdlh.",
        "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.",
        "LANTERN",
        None,
    );

    /// A word of the dictionary, and a plaintext that starts with one the quadgrams don't know
    /// (`long` in `benches/data/decoders.toml`).
    const VOYAGE: Vector = (
        "CQELYBVIXNZYGEPOXVBBOLANIPGTYVTHBQBUOMDDVOVYQSBADBVPNYOBUZONNAAPMXINPVPGTTQGTCDIEWGTPYAYSPPTMWTVBYEHZVWVBYBAYNTLVETCOZIIVQVYYDEDWBHVVVIQDMPOVPGAPISLAHGVPTKAAOTXYBRIIBFUDAYOLACBPGWVCPOIYMAHLPIGFVPRVOPFIWFVHVVQWVLLEPCXKBNKPHVXFHQGCEDXYVNLGRGQOHDZDRUHVNUHAACYLXVXDODDNRRNZNDTRWDTBWVQULDNEUAZYFKNUTVETHXEDHNNRXKDHLUHDPVFWATENUTFWFKFHVOTVLTIQBTQGNRWAAFTAATEPWIKEQOHHIQWGQGEAPOAENQUQPZPWBHDVVXVCYIRWARVORZWFGBZNMSNPEEGNSAAVPURYEYHSWCEFOUNNDANSQPZSXAOSNRGGALYNHOGERFCIUN",
        "CIPHEYISANAUTOMATEDDECODINGTOOLYOUGIVEITENCRYPTEDORENCODEDTEXTANDITTRIESTOWORKOUTWHATWASDONETOITWITHOUTYOUHAVINGTOKNOWTHEKEYOREVENTHECIPHERITSEARCHESTHROUGHMANYPOSSIBLEDECODINGSCHECKSEACHCANDIDATETOSEEWHETHERITLOOKSLIKEENGLISHORMATCHESAKNOWNPATTERNSUCHASANEMAILADDRESSANDSTOPSWHENITFINDSSOMETHINGTHATREADSLIKEPLAINTEXTMOSTOFTHETIMETHISTAKESLESSTHANASECONDWHICHMAKESITHANDYFORCAPTURETHEFLAGCHALLENGESPUZZLEHUNTSANDFORANYONEWHOSTUMBLESACROSSASTRANGESTRINGINALOGFILE",
        "VOYAGE",
        Some(9),
    );

    /// JOIN US AT THE JETTY JUST BEFORE MIDNIGHT: J becomes I.
    const JETTY: Vector = (
        "KGSGIYLNNDPXLEKYSMORDSFVRIREXQIGGD",
        "IOINUSATTHEIETTYIUSTBEFOREMIDNIGHT",
        "LANTERN",
        Some(6),
    );

    /// 300 letters of A Tale of Two Cities (chapter 1), encrypted with a random square.
    const TALE: Vector = (
        "BYXIELNNMDADQDPYDYQNZIBXDLGZYLBBWSROZFRURSFZKVQSSBOZIFRXQYGIXNLPVDOGXDUZNPWPDIKIPEERHBWPIDGPNRITXGMRTWNTGEMWXKDWVXUUWUPWWMXGRCCXHPKGXOVRPLCGHFIFBARCSBEBIDMHMRXBPYQBPWTSACAGOXNIDEAEOFWIBTWWBVLXOWSGMFAMWQDGVNINNOVTCZMDWAPIFOGRMBOIRFFCIYUNEWZFIANTWXWZTGRZNIVSTCLBLOITIRTHWUKGYWHZXEDKVBGHWNLWHZOGDDDVDKDU",
        "TADISTANCEOFSOMEFIFTYORSIXTYYARDSITISLIKELYENOUGHTHATROOTEDINTHEWOODSOFFRANCEANDNORWAYTHEREWEREGROWINGTREESWHENTHATSUFFERERWASPUTTODEATHALREADYMARKEDBYTHEWOODMANFATETOCOMEDOWNANDBESAWNINTOBOARDSTOMAKEACERTAINMOVABLEFRAMEWORKWITHASACKANDAKNIFEINITTERRIBLEINHISTORYITISLIKELYENOUGHTHATINTHEROUGHOUTHOUS",
        "PCWEMFUKDYNLRGZQSTXBAHIOV",
        Some(7),
    );

    /// The key as [`BifidDecoder`] reports it.
    fn reported((_, _, keyword, period): Vector) -> String {
        period.map_or(keyword.to_string(), |period| {
            format!("{keyword}, period={period}")
        })
    }

    /// Encrypts letters the way the cipher is described: the rows of a block are written down,
    /// then the columns, and every two numbers are a letter.
    fn encrypt(plaintext: &str, square: &Square, period: usize) -> String {
        let square = square_string(square);
        let cells: Vec<usize> = plaintext.chars().map(|c| square.find(c).unwrap()).collect();
        cells
            .chunks(period)
            .flat_map(|block| {
                let rows = block.iter().map(|cell| cell / 5);
                let numbers: Vec<usize> = rows.chain(block.iter().map(|cell| cell % 5)).collect();
                let (pairs, _) = numbers.as_chunks::<2>();
                pairs
                    .iter()
                    .map(|[row, column]| square.as_bytes()[row * 5 + column] as char)
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// Cracks `text` with the Athena checker, as the search does.
    fn crack(text: &str) -> CrackResult {
        let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<BifidDecoder>::new().crack(text, &checker)
    }

    #[track_caller]
    fn assert_cracked(vector: Vector) {
        let result = crack(vector.0);
        assert!(result.success, "{result:?}");
        assert_eq!(result.unencrypted_text.unwrap(), [vector.1]);
        assert_eq!(result.key.unwrap(), reported(vector));
    }

    #[test]
    fn vectors_match_their_keys() {
        let ours = [CIPHEY, LANTERN, VOYAGE, JETTY, TALE];
        for vector in PUBLISHED.into_iter().chain(ours) {
            let (ciphertext, plaintext, keyword, period) = vector;
            let letters = upper_case(&letters_of(plaintext));
            let square = square_from_keyword(keyword).unwrap();
            assert_eq!(
                encrypt(&letters, &square, period.unwrap_or(letters.len())),
                upper_case(&letters_of(ciphertext))
            );
            assert_eq!(
                decrypt_with_keyword(ciphertext, keyword, period),
                Some((plaintext.to_string(), reported(vector)))
            );
        }
    }

    #[test]
    fn every_period_decrypts() {
        let square = square_from_keyword("CIPHEY").unwrap();
        for period in 1..=CIPHEY.1.len() + 1 {
            let ciphertext = encrypt(CIPHEY.1, &square, period);
            let (plaintext, _) = decrypt_with_keyword(&ciphertext, "ciphey", Some(period)).unwrap();
            assert_eq!(plaintext, CIPHEY.1, "period {period}");
        }
        // With a period of 1 every letter stays the same
        assert_eq!(encrypt(CIPHEY.1, &square, 1), CIPHEY.1);
        assert_eq!(decrypt_with_keyword("ABC", "KEY", Some(0)), None);
        assert_eq!(decrypt_with_keyword("ABC", "", None), None);
        assert_eq!(decrypt_with_keyword("", "KEY", None).unwrap().0, "");
    }

    #[test]
    fn cracks_published_examples() {
        PUBLISHED.into_iter().for_each(assert_cracked);
    }

    #[test]
    fn cracks_common_keywords() {
        assert_cracked(CIPHEY);
    }

    #[test]
    fn cracks_dictionary_words() {
        assert_cracked(LANTERN);
        assert_cracked(VOYAGE);
    }

    #[test]
    fn cracks_plaintexts_with_a_j() {
        assert_cracked(JETTY);
    }

    #[test]
    fn cracks_random_squares() {
        assert_cracked(TALE);
    }

    #[test]
    fn cracks_groups_and_lower_case() {
        for length in [4, 5] {
            let groups: Vec<String> = CIPHEY
                .0
                .to_ascii_lowercase()
                .as_bytes()
                .chunks(length)
                .map(|group| String::from_utf8_lossy(group).into_owned())
                .collect();
            let result = crack(&groups.join(" "));
            assert!(result.success, "{result:?}");
            assert_eq!(
                result.unencrypted_text.unwrap(),
                [CIPHEY.1.to_ascii_lowercase()]
            );
        }
    }

    #[test]
    fn finds_nothing_in_other_texts() {
        for text in [
            "",
            "   ",
            "😀😀😀😀😀😀",
            "hello world",
            "The quick brown fox jumps over the lazy dog",
            "a sentence of ordinary English words without the missing letter",
            CIPHEY.1,
            TALE.1,
            "ZGROZBMOVKEIPMOLYRAFLYQMOMBVDM", // Playfair
            "FYGMKYHOBXMFKKKIMD",             // four-square
        ] {
            let result = crack(text);
            assert!(!result.success, "{text:?}: {result:?}");
            assert_eq!(result.unencrypted_text, None, "{text:?}");
            assert_eq!(result.key, None, "{text:?}");
        }
    }

    #[test]
    fn rejects_text_that_is_not_bifid_before_searching() {
        assert!(parse(CIPHEY.0).is_some());
        for text in [
            "YYMZZDCHX",                                                  // too short
            "YYMZZDCHXJDTATKLQRGZ",                                       // a J
            "YYMZZDCHXZDTATKLQRGj",                                       // a j
            "YYMZZ1DCHX2ZDTA3TKL4QRG5",                                   // digits
            "YymzZdchXzdTatkLqrg",                                        // cases as in Base64
            "YYMZZDCHXZYYMZZDCHXZYYMZZ",                                  // repeats
            "AABABBBAABABAABBBABAABABBA",                                 // few different letters
            "ITWASTHEBESTOFTIMESITWASTHEWORSTOFTIMESITWASTHEAGEOFWISDOM", // English
        ] {
            assert!(parse(text).is_none(), "{text:?}");
        }
        let long = CIPHEY.0.to_string() + &VOYAGE.0.repeat(MAX_BYTES / VOYAGE.0.len());
        assert!(parse(&long[..MAX_BYTES]).is_some());
        assert!(parse(&long[..MAX_BYTES + 1]).is_none());
    }

    #[test]
    fn evidence_grows_with_english_and_stops_early_without() {
        let of = |text: &str| evidence(letters_of(text).into_iter());
        let (short, long) = (of("FLEEATONCE").unwrap(), of(CIPHEY.1).unwrap());
        assert!((2.5..3.5).contains(&short), "{short}");
        assert!(long > 14.0, "{long}");
        // English never has these letters in a row
        assert_eq!(of("QXZK"), None);
        assert_eq!(of("THEQXZKVWQ"), None);
        // J counts as I, so OBIECT isn't a surprise
        assert!(of("OBIECTION").unwrap() > 3.0);
        assert!(evidence_of_english(&letters_of(CIPHEY.1)) > 14.0);
        assert_eq!(evidence_of_english(&letters_of(CIPHEY.0)), 0.0);
    }

    #[test]
    fn the_period_shows() {
        let letters = letters_of(TALE.0);
        assert_eq!(likely_periods(&letters), [7]);
        assert!(likely_periods(&letters[..ANNEALING_MIN_LETTERS - 1]).is_empty());
        let square = square_from_keyword(TALE.2).unwrap();
        for period in [3, 5, 10, 16, 300] {
            let ciphertext = letters_of(&encrypt(TALE.1, &square, period));
            assert_eq!(likely_periods(&ciphertext)[0], period);
        }
    }

    #[test]
    fn other_ciphers_have_no_period() {
        let plaintext = letters_of(TALE.1);
        // Encrypts pairs of letters
        let square = square_from_keyword(TALE.2).unwrap();
        let pairs = letters_of(&encrypt(TALE.1, &square, 2));
        assert!(period_evidence(&pairs, 2) > MIN_PERIOD_EVIDENCE);
        assert!(likely_periods(&pairs).is_empty());
        // Vigenère
        let key = letters_of("LEMON");
        let shifts = key.iter().cycle();
        let vigenere: Vec<u8> = plaintext
            .iter()
            .zip(shifts)
            .map(|(a, b)| (a + b) % 26)
            .collect();
        assert!(key_length_evidence(&vigenere, key.len()) > 10.0);
        assert!(likely_periods(&vigenere).is_empty());
        // Random letters
        let mut rng = Rng::new(1);
        let random: Vec<u8> = (0..300).map(|_| rng.below(25) as u8).collect();
        assert!(likely_periods(&random).is_empty());
    }

    #[test]
    fn rows_and_columns_in_another_order_decrypt_the_same() {
        let square = square_from_keyword("CIPHEY").unwrap();
        let order = [3, 0, 4, 1, 2];
        let reordered: Square =
            std::array::from_fn(|cell| square[order[cell / 5] * 5 + order[cell % 5]]);
        assert_ne!(reordered, square);
        assert_eq!(encrypt(CIPHEY.1, &reordered, 5), CIPHEY.0);
        // The one with the keyword is reported
        assert_eq!(canonical(&reordered), square);
    }

    #[test]
    fn annealing_stops_at_the_deadline() {
        let coordinates = coordinates(&letters_of(TALE.0), 7);
        let mut rng = Rng::new(1);
        assert_eq!(anneal(&coordinates, &mut rng, Some(Instant::now())), None);
    }

    #[test]
    fn mutations_keep_every_letter() {
        let alphabet = square_from_keyword("A").unwrap();
        let (mut square, mut rng) = (alphabet, Rng::new(7));
        for _ in 0..1_000 {
            mutate(&mut square, &mut rng);
            let mut sorted = square;
            sorted.sort_unstable();
            assert_eq!(sorted, alphabet);
        }
        assert_ne!(square, alphabet);
    }

    #[test]
    fn is_registered_once_and_before_vigenere() {
        let found = get_decoder_by_name("Bifid").components;
        assert_eq!(found.len(), 1);
        assert!(!found[0].get_tags().contains(&"decoder"));
        let names: Vec<String> = get_all_decoders()
            .components
            .iter()
            .map(|decoder| decoder.get_name().to_string())
            .collect();
        let bifid = names.iter().position(|name| name == "Bifid").unwrap();
        assert!(names[bifid..].iter().any(|name| name == "Vigenere"));
    }
}
