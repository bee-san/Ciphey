//! Cracks the four-square cipher (Félix Delastelle, 1902), which encrypts pairs of letters
//! with four 5×5 squares:
//!
//! ```text
//! a b c d e   E X A M P
//! f g h i j   L B C D F
//! k l m n o   G H I J K
//! p r s t u   N O R S T
//! v w x y z   U V W Y Z
//!
//! K E Y W O   a b c d e
//! R D A B C   f g h i j
//! F G H I J   k l m n o
//! L M N P S   p r s t u
//! T U V X Z   v w x y z
//! ```
//!
//! The top left and bottom right squares are the plain alphabet, and the other two are the
//! key: each is usually a keyword without its repeated letters, then the rest of the
//! alphabet. The first letter of a pair is looked up top left and the second bottom right,
//! and they become the two other corners of the rectangle, top right first: `he` is `FY`. A
//! square holds 25 letters, so either Q is left out, as here and on
//! [Wikipedia](https://en.wikipedia.org/wiki/Four-square_cipher), or J is written as I, as in
//! [Practical Cryptography](http://practicalcryptography.com/ciphers/four-square-cipher/).
//! The ciphertext never has the missing letter, which tells the two apart.
//!
//! The shorter a text is, the more pairs of squares decrypt it to something like English, so
//! the length decides which are tried. Decryptions are scored by how often their quadgrams
//! (runs of four letters) occur in English:
//! 1. From 18 letters, pairs of a few textbook keywords.
//! 2. From 24 letters, pairs of about 130 keywords that puzzles like.
//! 3. From 40 letters, pairs of the 11,800 words of `src/storage/ngrams/english_words.txt`.
//!    That is 140 million pairs, but one square on its own gives the rows of half of the
//!    plaintext letters and the columns of the other half. Each word is ranked by how English
//!    those are, and only the best 1,000 for each square are paired. Then each keyword of the
//!    best pair is tried with the whole dictionary, in case the ranking missed the other.
//! 4. From 200 letters, any two squares, by simulated annealing over swaps of two letters in
//!    either of them.
//!
//! Text that can't be four-square is rejected in one pass: anything but letters of one case
//! (in groups of one length, or without spaces), an odd number of them, both a J and a Q, or
//! the letter frequencies of English.
//!
//! The plaintext comes back upper case and without spaces, as the cipher leaves it.

use super::crack_results::CrackResult;
use super::interface::{Crack, Decoder};
use super::playfair_decoder::{chi_squared, index_of_coincidence, Fnv, Rng};
use crate::checkers::CheckerTypes;
use crate::clock::Instant;
use crate::storage::ngrams::{quadgram_score, QUADGRAM_SCALE, QUADGRAM_TABLE};
use gibberish_or_not::Sensitivity;
use log::{debug, trace};
use once_cell::sync::Lazy;
use std::time::Duration;

/// Fewer letters than this fit too many keys: even with the few [`TEXTBOOK_KEYWORDS`], 1 in
/// 40 random texts of 16 letters has a decryption that scores like English.
const MIN_LETTERS: usize = 18;

/// The fewest letters for the [`COMMON_KEYWORDS`].
pub(super) const COMMON_MIN_LETTERS: usize = 24;

/// The fewest letters for the whole dictionary.
const DICTIONARY_MIN_LETTERS: usize = 40;

/// The fewest letters for the annealing. One run finds the squares of about 1 in 7 texts of
/// this length, and hardly any shorter ones.
const ANNEALING_MIN_LETTERS: usize = 200;

/// Longer texts are left alone, so the checks before the search stay cheap.
const MAX_BYTES: usize = 10_000;

/// The keywords that examples and exercises use, tried on the shortest texts.
pub(super) const TEXTBOOK_KEYWORDS: [&str; 8] = [
    "KEYWORD", "EXAMPLE", "SECRET", "CIPHER", "CRYPTO", "PASSWORD", "PLAYFAIR", "MONARCHY",
];

/// Keywords that puzzles like, many of which are too modern for the dictionary. The square of
/// `A` is the plain alphabet, for when only one of the squares has a keyword.
const COMMON_KEYWORDS: &str = "\
    A ABSCISSA AGENT ALGORITHM ALICE ALPHA AMERICA APPLE BATMAN BERLIN BLACK BOB BRAVO CAESAR \
    CASTLE CHALLENGE CODE CODEBREAKER CODES COMPUTER CRYPTANALYSIS CRYPTOGRAM CRYPTOGRAPHY \
    CRYPTOLOGY CTF DARKNESS DARWIN DECRYPT DELASTELLE DELTA DEMOCRACY DIAMOND DRAGON EINSTEIN \
    ENCRYPT ENCRYPTION ENGLAND ENIGMA EVE FIRST FLAG FORTIFICATION FOURSQUARE FRANCE FREEDOM \
    GALILEO GOLD GOVERNMENT HACKER HELLO HIDDEN HOLMES INTELLIGENCE INTERNET JACKSON JEFFERSON \
    JOKER JUSTICE KEY KEYONE KEYS KEYTWO KING KNIGHT KRYPTOS LEMON LIBERTY LIGHT LINCOLN LONDON \
    MAGIC MASTER MATHEMATICS MATRIX MESSAGE MILITARY MONKEY MORIARTY MYSTERY NETWORK NEWTON \
    ORANGE PALIMPSEST PARIS PASSPHRASE PHOENIX PIRATE POLYBIUS PUZZLE PYTHON QUEEN RAINBOW \
    REPUBLIC SCIENCE SECOND SECURITY SHADOW SHERLOCK SILENCE SILVER SOLDIER SPY SQUARE STUDENT \
    SUNSHINE TEST TIGER TREASURE TURING UNICORN UNIVERSITY UNKNOWN VICTORY VIGENERE WASHINGTON \
    WATSON WHEATSTONE WHITE WIZARD WORLD ZEBRA ZEBRAS";

/// How many keywords for each square the dictionary search pairs. With 1,000 it finds more
/// than eight in ten keys of 40-letter texts and almost all from 60 letters on, in about 15 ms.
const RANKED_KEYWORDS: usize = 1_000;

/// The fewest letters for a second look at the dictionary. The first drops a pair of keywords
/// if the first ten letters of its plaintext are unlikely, as in `CIPHEYISAN`, so this one
/// starts in the middle.
const SECOND_LOOK_MIN_LETTERS: usize = 80;

/// How many keywords for each square the second look pairs. Its texts are long enough to rank
/// the right ones higher, and it takes about 1 ms.
const SECOND_LOOK_KEYWORDS: usize = 300;

/// The keyword search scores this many letters. More don't change which pair is best.
const KEYWORD_SEARCH_LETTERS: usize = 100;

/// Fitness, the average log10 probability of a decryption's quadgrams, a pair of
/// [`TEXTBOOK_KEYWORDS`] needs on a text shorter than [`COMMON_MIN_LETTERS`]. Low enough for
/// Wikipedia's example, `HELPMEOBIWANKENOBI` (-5.4). English is around -4.1.
const TEXTBOOK_FITNESS: f64 = -5.5;

/// Fitness a pair of the [`COMMON_KEYWORDS`] needs on a text shorter than
/// [`DICTIONARY_MIN_LETTERS`]. 99% of English texts of 24 letters score higher, and the best
/// decryption of 99% of random ones scores below -5.2.
const COMMON_FITNESS: f64 = -4.9;

/// Fitness any two keywords need on longer texts. The best decryption of 40 random letters
/// scores about -6.
const DICTIONARY_FITNESS: f64 = -4.8;

/// Fitness at which the annealing has found the squares. It ends at -4.0 to -4.4 when it
/// finds them, and below -4.7 when it doesn't.
const ANNEALING_FITNESS: f64 = -4.6;

/// Minimum [`chi_squared`] of the letter frequencies against English's. 96% of four-square
/// ciphertexts have more. From 40 letters on, 97% of English texts and transpositions of
/// them have less.
const MIN_CHI_SQUARED: f64 = 1.2;

/// Maximum index of coincidence for the annealing. 99% of four-square ciphertexts of 200
/// letters have less, and 95% of monoalphabetic substitutions have more.
const MAX_IOC: f64 = 0.06;

/// Minimum chance, for the annealing, that two pairs of ciphertext letters are the same: 99%
/// of four-square ciphertexts of 200 letters have more. It is 1/625 in random letters.
const MIN_PAIR_COINCIDENCE: f64 = 0.0035;

/// The annealing scores this many letters. More don't help it find the squares.
const ANNEALING_LETTERS: usize = 400;

/// The most annealing runs. The search stops at the first that finds the squares.
const RUNS: u64 = 16;

/// Temperature steps in a run.
const STEPS: u32 = 100;

/// Swaps tried at each temperature.
const SWAPS_PER_STEP: u32 = 3_000;

/// The starting temperature of the annealing, in log10 probability. It falls linearly to 0.
/// Of 5 to 30, 7 to 10 found the squares most often.
const START_TEMPERATURE: f64 = 10.0;

/// No run starts, and none but the first goes on, after this long. The search can't stop a
/// decoder that is running. Playfair allows itself the same.
const TIME_LIMIT: Duration = Duration::from_millis(1_500);

/// The four-square cracker. Call:
/// `let decoder = Decoder::<FourSquareDecoder>::new()` to create one,
/// and `decoder.crack(text, &checker)` to crack `text`.
/// ```
/// use ciphey::decoders::four_square_decoder::FourSquareDecoder;
/// use ciphey::decoders::interface::{Crack, Decoder};
/// use ciphey::checkers::{athena::Athena, CheckerTypes, checker_type::{Check, Checker}};
///
/// let decoder = Decoder::<FourSquareDecoder>::new();
/// let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
///
/// let result = decoder.crack("FYGMKYHOBXMFKKKIMD", &checker);
/// assert!(result.success);
/// assert_eq!(result.unencrypted_text.unwrap()[0], "HELPMEOBIWANKENOBI");
/// assert_eq!(result.key.unwrap(), "EXAMPLE KEYWORD");
/// ```
pub struct FourSquareDecoder;

impl Crack for Decoder<FourSquareDecoder> {
    fn new() -> Decoder<FourSquareDecoder> {
        Decoder {
            name: "Four-square",
            description: "Four-square cipher: pairs of letters are substituted with two keyed 5x5 squares and two plain ones. Tries well-known keywords from 18 letters of ciphertext, dictionary words from 40, and any squares from 200, by simulated annealing scored with English quadgrams.",
            link: "https://en.wikipedia.org/wiki/Four-square_cipher",
            tags: vec!["four_square", "digraph", "substitution", "classic", "cipher"],
            popularity: 0.2,
            phantom: std::marker::PhantomData,
        }
    }

    /// Searches for the two key squares. On success the plaintext is the only element of
    /// `unencrypted_text`, and `key` is the two keywords, the top right one first, or the two
    /// squares row by row if the annealing found them. When the checker doesn't accept a
    /// decryption that reads like English, it is returned unconfirmed, so the search can keep
    /// decoding it.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying four-square with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());
        let Some(solution) = parse(text, MIN_CHI_SQUARED).and_then(|letters| solve(&letters))
        else {
            return results;
        };
        debug!("Four-square found {solution:?}");
        let check = checker
            .with_sensitivity(Sensitivity::Low)
            .check(&solution.plaintext);
        results.unencrypted_text = Some(vec![solution.plaintext]);
        results.key = Some(solution.key);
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

/// Runs the cheap checks on `text` and returns its letters, as 0 to 25. The [`chi_squared`] of
/// their frequencies must be at least `min_chi_squared`.
pub(super) fn parse(text: &str, min_chi_squared: f64) -> Option<Vec<u8>> {
    if !(MIN_LETTERS..=MAX_BYTES).contains(&text.len()) {
        return None;
    }
    let mut groups = text.split_ascii_whitespace().peekable();
    let first = groups.peek()?;
    let group_len = first.len();
    let a = if first.as_bytes()[0].is_ascii_uppercase() {
        b'A'
    } else {
        b'a'
    };
    let mut counts = [0usize; 26];
    while let Some(group) = groups.next() {
        // Only the last group can be shorter
        if group.len() > group_len || (group.len() < group_len && groups.peek().is_some()) {
            return None;
        }
        for byte in group.bytes() {
            *counts.get_mut(usize::from(byte.wrapping_sub(a)))? += 1;
        }
    }
    let total: usize = counts.iter().sum();
    if total < MIN_LETTERS
        || !total.is_multiple_of(2)
        || Missing::BOTH
            .iter()
            .all(|&letter| counts[letter as usize] > 0)
        || chi_squared(&counts, total) < min_chi_squared
    {
        return None;
    }
    let letters = text.bytes().filter(u8::is_ascii_alphabetic);
    Some(letters.map(|byte| byte - a).collect())
}

/// The letter the squares don't have, as 0 to 25.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Missing {
    /// J is written as I.
    J = 9,
    /// Q is left out.
    Q = 16,
}

impl Missing {
    /// The two of them.
    const BOTH: [Missing; 2] = [Missing::J, Missing::Q];

    /// The ones that `letters` can be ciphertext with: those it doesn't have.
    pub(super) fn options(letters: &[u8]) -> Vec<Missing> {
        let mut options = Missing::BOTH.to_vec();
        options.retain(|&missing| !letters.contains(&(missing as u8)));
        options
    }

    /// The 25 letters of a square, in alphabetical order.
    pub(super) fn alphabet(self) -> [u8; 25] {
        std::array::from_fn(|i| i as u8 + u8::from(i as u8 >= self as u8))
    }
}

/// A key square: the cell, 0 to 24 row by row, of each letter.
pub(super) type Cells = [u8; 26];

/// The square of `keyword`, upper-case letters: each of them once, then the rest of the
/// alphabet. If the square has no J, a J counts as I, and if it has no Q, a Q is dropped.
pub(super) fn cells_of(keyword: &str, missing: Missing) -> Cells {
    /// The cell of a letter that isn't placed yet.
    const UNSET: u8 = u8::MAX;
    let mut cells = [UNSET; 26];
    // Any cell will do: the ciphertext doesn't have this letter
    cells[missing as usize] = 0;
    let letters = keyword.bytes().map(|byte| match byte - b'A' {
        9 if missing == Missing::J => 8,
        letter => letter,
    });
    let mut next = 0;
    for letter in letters.chain(0..26) {
        let cell = &mut cells[usize::from(letter)];
        if *cell == UNSET {
            *cell = next;
            next += 1;
        }
    }
    cells
}

/// The 25 letters of a square, row by row.
fn square_string(cells: &Cells, missing: Missing) -> String {
    let mut letters = missing.alphabet();
    letters.sort_unstable_by_key(|&letter| cells[usize::from(letter)]);
    letters
        .iter()
        .map(|&letter| char::from(b'A' + letter))
        .collect()
}

/// What each pair of cells stands for: `[a * 25 + b]` is the plaintext pair, as 26 times the
/// first letter plus the second, of a ciphertext pair in cell `a` of the top right square and
/// cell `b` of the bottom left one.
struct Plain([u16; 625]);

impl Plain {
    /// The table for plain squares without the letter `missing`.
    fn new(missing: Missing) -> Plain {
        let alphabet = missing.alphabet();
        Plain(std::array::from_fn(|cells| {
            let (right, left) = (cells / 25, cells % 25);
            let first = alphabet[right / 5 * 5 + left % 5];
            let second = alphabet[left / 5 * 5 + right % 5];
            u16::from(first) * 26 + u16::from(second)
        }))
    }

    /// Decrypts a pair of letters.
    fn pair(&self, pair: [u8; 2], right: &Cells, left: &Cells) -> usize {
        let right = usize::from(right[usize::from(pair[0])]);
        let left = usize::from(left[usize::from(pair[1])]);
        usize::from(self.0[right * 25 + left])
    }
}

/// The two letters of a plaintext pair.
pub(super) fn split(pair: usize) -> [u8; 2] {
    [(pair / 26) as u8, (pair % 26) as u8]
}

/// How rare the quadgram made of two pairs is in English: its log10 probability times
/// -[`QUADGRAM_SCALE`].
pub(super) fn pairs_cost(first: usize, second: usize) -> u32 {
    u32::from(QUADGRAM_TABLE[first * 676 + second])
}

/// [`pairs_cost`] of four letters.
fn quadgram_cost(letters: &[u8]) -> u32 {
    let index = letters
        .iter()
        .fold(0, |index, &letter| index * 26 + usize::from(letter));
    u32::from(QUADGRAM_TABLE[index])
}

/// A decryption of the whole text.
#[derive(Debug, Clone, PartialEq)]
struct Solution {
    /// The plaintext.
    plaintext: String,
    /// The keywords or squares, top right first.
    key: String,
    /// The average log10 probability of the plaintext's quadgrams.
    fitness: f64,
}

impl Solution {
    /// The decryption of `pairs` with the squares `right` and `left`.
    fn new(pairs: &[[u8; 2]], plain: &Plain, right: &Cells, left: &Cells, key: String) -> Self {
        let plaintext: String = pairs
            .iter()
            .flat_map(|&pair| split(plain.pair(pair, right, left)))
            .map(|letter| char::from(b'A' + letter))
            .collect();
        Solution {
            fitness: quadgram_score(&plaintext).unwrap_or(f64::NEG_INFINITY),
            plaintext,
            key,
        }
    }

    /// The decryption of `pairs` with the squares of two keywords, the top right one first.
    fn of_keywords(pairs: &[[u8; 2]], missing: Missing, [right, left]: [Key; 2]) -> Self {
        let key = format!("{} {}", right.word, left.word);
        let plain = Plain::new(missing);
        Solution::new(pairs, &plain, &right.cells, &left.cells, key)
    }
}

/// Decrypts `letters`, a ciphertext that passed [`parse`], if it finds the key.
fn solve(letters: &[u8]) -> Option<Solution> {
    let (pairs, _) = letters.as_chunks::<2>();
    let options = Missing::options(letters);
    let solution = solve_with_keywords(pairs, &options);
    if solution.is_none() && can_anneal(letters) {
        return solve_by_annealing(pairs, &options);
    }
    solution
}

/// A keyword and its square.
#[derive(Debug, Clone, Copy)]
struct Key {
    /// The keyword, in upper case.
    word: &'static str,
    /// Its square.
    cells: Cells,
}

impl Key {
    /// The squares of `words`.
    fn list(words: impl Iterator<Item = &'static str>, missing: Missing) -> Vec<Key> {
        words
            .map(|word| Key {
                word,
                cells: cells_of(word, missing),
            })
            .collect()
    }
}

/// The [`TEXTBOOK_KEYWORDS`] and the [`COMMON_KEYWORDS`].
pub(super) fn common_keywords() -> impl Iterator<Item = &'static str> {
    TEXTBOOK_KEYWORDS
        .into_iter()
        .chain(COMMON_KEYWORDS.split_ascii_whitespace())
}

/// Looks for two keywords that decrypt `pairs`. The length decides which are tried, and how
/// English the plaintext must be.
fn solve_with_keywords(pairs: &[[u8; 2]], options: &[Missing]) -> Option<Solution> {
    let best = |min_fitness: f64, search: &dyn Fn(Missing) -> Option<Solution>| {
        options
            .iter()
            .filter_map(|&missing| search(missing))
            .max_by(|a, b| a.fitness.total_cmp(&b.fitness))
            .filter(|solution| solution.fitness >= min_fitness)
    };
    let letters = 2 * pairs.len();
    if letters < COMMON_MIN_LETTERS {
        return best(TEXTBOOK_FITNESS, &|missing| {
            let keys = Key::list(TEXTBOOK_KEYWORDS.into_iter(), missing);
            let found = best_keywords(pairs, &[0], missing, &keys, &keys)?;
            Some(Solution::of_keywords(pairs, missing, found))
        });
    }
    let min_fitness = if letters < DICTIONARY_MIN_LETTERS {
        COMMON_FITNESS
    } else {
        DICTIONARY_FITNESS
    };
    let common = best(min_fitness, &|missing| {
        let keys = Key::list(common_keywords(), missing);
        let found = best_keywords(pairs, &[0, middle(pairs)], missing, &keys, &keys)?;
        Some(Solution::of_keywords(pairs, missing, found))
    });
    if common.is_some() || letters < DICTIONARY_MIN_LETTERS {
        return common;
    }
    best(DICTIONARY_FITNESS, &|missing| {
        solve_with_dictionary(pairs, missing)
    })
}

/// Looks for two words of the dictionary that decrypt `pairs`.
fn solve_with_dictionary(pairs: &[[u8; 2]], missing: Missing) -> Option<Solution> {
    let dictionary = Dictionary::get(missing);
    let [rights, lefts] = dictionary.rank(pairs);
    let search = |start: usize, rights: &[Key], lefts: &[Key]| {
        let find =
            |rights: &[Key], lefts: &[Key]| best_keywords(pairs, &[start], missing, rights, lefts);
        // When the ranking misses one of the keywords, the best pair still has the other, so
        // each is tried with the whole dictionary
        let [right, _] = find(rights, lefts)?;
        let [_, left] = find(&[right], &dictionary.keys)?;
        let found = find(&dictionary.keys, &[left])?;
        let solution = Solution::of_keywords(pairs, missing, found);
        (solution.fitness >= DICTIONARY_FITNESS).then_some(solution)
    };
    search(0, &rights, &lefts).or_else(|| {
        let [rights, lefts] = [&rights, &lefts].map(|keys| &keys[..SECOND_LOOK_KEYWORDS]);
        (2 * pairs.len() >= SECOND_LOOK_MIN_LETTERS)
            .then(|| search(middle(pairs), rights, lefts))
            .flatten()
    })
}

/// The middle of the pairs that the keyword search scores.
fn middle(pairs: &[[u8; 2]]) -> usize {
    pairs.len().min(KEYWORD_SEARCH_LETTERS / 2) / 2
}

/// The keywords, one of `rights` for the top right square and one of `lefts` for the bottom
/// left one, whose decryption of `pairs` reads most like English. A few letters from one of
/// `starts`, which count pairs of letters, must be likely enough for the rest to be looked at.
fn best_keywords(
    pairs: &[[u8; 2]],
    starts: &[usize],
    missing: Missing,
    rights: &[Key],
    lefts: &[Key],
) -> Option<[Key; 2]> {
    /// The most 2 to 5 pairs of letters may cost. English costs about 100 for each pair after
    /// the first, and almost all wrong keys are dropped here, after a few lookups.
    const MAX_COSTS: [u32; 4] = [255, 350, 480, 600];
    let plain = Plain::new(missing);
    let scored = &pairs[..pairs.len().min(KEYWORD_SEARCH_LETTERS / 2)];
    let mut letters = Vec::with_capacity(KEYWORD_SEARCH_LETTERS);
    let mut best: Option<(u32, &Key, &Key)> = None;
    for right in rights {
        for left in lefts {
            let decrypt = |pair: &[u8; 2]| plain.pair(*pair, &right.cells, &left.cells);
            let is_likely = |&start: &usize| {
                let mut previous = decrypt(&scored[start]);
                let mut cost = 0;
                scored[start + 1..]
                    .iter()
                    .zip(MAX_COSTS)
                    .all(|(pair, max_cost)| {
                        let next = decrypt(pair);
                        cost += pairs_cost(previous, next);
                        previous = next;
                        cost <= max_cost
                    })
            };
            if !starts.iter().any(is_likely) {
                continue;
            }
            letters.clear();
            letters.extend(scored.iter().flat_map(|pair| split(decrypt(pair))));
            let cost = letters.windows(4).map(quadgram_cost).sum();
            if best.is_none_or(|(best_cost, ..)| cost < best_cost) {
                best = Some((cost, right, left));
            }
        }
    }
    best.map(|(_, right, left)| [*right, *left])
}

/// Every keyword, with what it takes to rank them for one square at a time.
struct Dictionary {
    /// The common keywords and the dictionary's words.
    keys: Vec<Key>,
    /// For the top right square and the bottom left one, how much likelier than in random
    /// letters it is that cell `b` follows cell `a` (`[a * 25 + b]`) if the plaintext is
    /// English, as a log10. The cell of a ciphertext letter is the row of one letter of its
    /// plaintext pair and the column of the other.
    likelihoods: [Vec<f32>; 2],
}

/// The [`Dictionary`] for squares without J.
static WITHOUT_J: Lazy<Dictionary> = Lazy::new(|| Dictionary::new(Missing::J));

/// The [`Dictionary`] for squares without Q.
static WITHOUT_Q: Lazy<Dictionary> = Lazy::new(|| Dictionary::new(Missing::Q));

impl Dictionary {
    /// The dictionary for squares without the letter `missing`, built on first use.
    fn get(missing: Missing) -> &'static Dictionary {
        match missing {
            Missing::J => &WITHOUT_J,
            Missing::Q => &WITHOUT_Q,
        }
    }

    /// Builds the dictionary for squares without the letter `missing`.
    fn new(missing: Missing) -> Dictionary {
        let words = include_str!("../storage/ngrams/english_words.txt")
            .lines()
            .filter(|line| line.len() >= 3 && !line.starts_with('#'));
        let plain = Plain::new(missing);
        let probabilities: [f64; 256] =
            std::array::from_fn(|cost| 10f64.powf(-(cost as f64) / QUADGRAM_SCALE));
        // joint[square][a * 25 + b]: how likely cell a and then cell b is
        let mut joint = [vec![0.0; 625], vec![0.0; 625]];
        for (first, &first_pair) in plain.0.iter().enumerate() {
            for (second, &second_pair) in plain.0.iter().enumerate() {
                let cost = pairs_cost(usize::from(first_pair), usize::from(second_pair));
                let probability = probabilities[cost as usize];
                joint[0][first / 25 * 25 + second / 25] += probability;
                joint[1][first % 25 * 25 + second % 25] += probability;
            }
        }
        Dictionary {
            keys: Key::list(common_keywords().chain(words), missing),
            likelihoods: joint.map(|joint| {
                let (rows, _) = joint.as_chunks::<25>();
                rows.iter()
                    .flat_map(|row| {
                        let total: f64 = row.iter().sum();
                        row.map(|probability| (25.0 * probability / total).log10() as f32)
                    })
                    .collect()
            }),
        }
    }

    /// The [`RANKED_KEYWORDS`] likeliest keywords of the top right square of `pairs`, and
    /// those of the bottom left one, the likeliest first.
    fn rank(&self, pairs: &[[u8; 2]]) -> [Vec<Key>; 2] {
        std::array::from_fn(|side| {
            let likelihoods = &self.likelihoods[side];
            let score = |key: &Key| -> f32 {
                let cells = pairs
                    .iter()
                    .take(KEYWORD_SEARCH_LETTERS)
                    .map(|pair| usize::from(key.cells[usize::from(pair[side])]));
                let following = cells.clone().skip(1);
                cells
                    .zip(following)
                    .map(|(a, b)| likelihoods[a * 25 + b])
                    .sum()
            };
            let mut ranked: Vec<(f32, &Key)> =
                self.keys.iter().map(|key| (score(key), key)).collect();
            ranked.select_nth_unstable_by(RANKED_KEYWORDS, |a, b| b.0.total_cmp(&a.0));
            ranked.truncate(RANKED_KEYWORDS);
            ranked.sort_unstable_by(|a, b| b.0.total_cmp(&a.0));
            ranked.into_iter().map(|(_, key)| *key).collect()
        })
    }
}

/// Whether `letters` can be a four-square ciphertext that the annealing finds the squares of:
/// long enough, not a substitution of single letters, with pairs that repeat as often as
/// English's, and with a pair of the same letter twice, which Playfair never makes.
pub(super) fn can_anneal(letters: &[u8]) -> bool {
    if letters.len() < ANNEALING_MIN_LETTERS {
        return false;
    }
    let mut counts = [0; 26];
    for &letter in letters {
        counts[usize::from(letter)] += 1;
    }
    if index_of_coincidence(&counts, letters.len()) > MAX_IOC {
        return false;
    }
    let (pairs, _) = letters.as_chunks::<2>();
    let mut pair_counts = [0usize; 676];
    for &[first, second] in pairs {
        pair_counts[usize::from(first) * 26 + usize::from(second)] += 1;
    }
    let same: usize = pair_counts.iter().map(|&n| n * n.saturating_sub(1)).sum();
    same as f64 >= MIN_PAIR_COINCIDENCE * (pairs.len() * (pairs.len() - 1)) as f64
        && pairs.iter().any(|[first, second]| first == second)
}

/// Looks for the squares that decrypt `pairs` with simulated annealing from random squares, up
/// to [`RUNS`] times. The runs are seeded from the text, so it is always cracked the same way
/// unless [`TIME_LIMIT`] cuts the search short.
fn solve_by_annealing(pairs: &[[u8; 2]], options: &[Missing]) -> Option<Solution> {
    let started = Instant::now();
    let mut hash = Fnv::new();
    for &[first, second] in pairs {
        hash.write(u32::from(first) * 26 + u32::from(second));
    }
    let scored = &pairs[..pairs.len().min(ANNEALING_LETTERS / 2)];
    for (run, &missing) in (0..RUNS).zip(options.iter().cycle()) {
        let deadline = (run > 0).then(|| started + TIME_LIMIT);
        let mut rng = Rng::new(hash.finish().wrapping_add(run));
        let mut annealer = Annealer::new(scored, missing, random_squares(missing, &mut rng));
        if !annealer.run(&mut rng, deadline) {
            debug!("Four-square stopped in run {run}: out of time");
            return None;
        }
        let solution = annealer.solution(pairs, missing);
        trace!("Four-square run {run}: fitness {:.2}", solution.fitness);
        if solution.fitness >= ANNEALING_FITNESS {
            // Letters that are rare in the scored pairs can still be in the wrong cells
            let mut whole = Annealer::new(pairs, missing, annealer.squares);
            whole.polish();
            return Some(whole.solution(pairs, missing));
        }
    }
    None
}

/// Two random squares.
fn random_squares(missing: Missing, rng: &mut Rng) -> [Cells; 2] {
    let alphabet = missing.alphabet().map(usize::from);
    std::array::from_fn(|_| {
        let mut cells = cells_of("", missing);
        for i in (1..25).rev() {
            cells.swap(alphabet[i], alphabet[rng.below(i + 1)]);
        }
        cells
    })
}

/// Swaps letters of two squares until the decryption of `pairs` reads like English.
struct Annealer<'a> {
    /// The ciphertext.
    pairs: &'a [[u8; 2]],
    /// The plaintext pairs of the cells.
    plain: Plain,
    /// The top right square and the bottom left one.
    squares: [Cells; 2],
    /// The decryption with `squares`, as 0 to 25.
    text: Vec<u8>,
    /// Every swap of two letters in one square that changes the decryption.
    swaps: Vec<Swap>,
}

/// A swap of two letters in a square.
struct Swap {
    /// The square: 0 for the top right one, 1 for the bottom left one.
    side: usize,
    /// The letters.
    letters: [usize; 2],
    /// The pairs of the ciphertext that have one of them on this side.
    pairs: Vec<u16>,
    /// Where the quadgrams that overlap those pairs start.
    quadgrams: Vec<u16>,
}

impl Swap {
    /// The swap of `letters` in the square `side`, for the ciphertext `pairs`.
    fn new(side: usize, letters: [u8; 2], pairs: &[[u8; 2]]) -> Swap {
        let changed: Vec<usize> = (0..pairs.len())
            .filter(|&i| letters.contains(&pairs[i][side]))
            .collect();
        let last = 2 * pairs.len() - 4;
        let mut quadgrams: Vec<u16> = changed
            .iter()
            .flat_map(|i| (2 * i).saturating_sub(3)..=(2 * i + 1).min(last))
            .map(|start| start as u16)
            .collect();
        quadgrams.sort_unstable();
        quadgrams.dedup();
        Swap {
            side,
            letters: letters.map(usize::from),
            pairs: changed.iter().map(|&i| i as u16).collect(),
            quadgrams,
        }
    }

    /// The cost of the quadgrams of `text` that this swap changes.
    fn cost(&self, text: &[u8]) -> u32 {
        self.quadgrams
            .iter()
            .map(|&start| quadgram_cost(&text[usize::from(start)..][..4]))
            .sum()
    }
}

impl<'a> Annealer<'a> {
    /// Starts from `squares`.
    fn new(pairs: &'a [[u8; 2]], missing: Missing, squares: [Cells; 2]) -> Annealer<'a> {
        let alphabet = missing.alphabet();
        let plain = Plain::new(missing);
        let mut swaps = Vec::with_capacity(600);
        for side in 0..2 {
            for (i, &a) in alphabet.iter().enumerate() {
                for &b in &alphabet[i + 1..] {
                    let swap = Swap::new(side, [a, b], pairs);
                    if !swap.pairs.is_empty() {
                        swaps.push(swap);
                    }
                }
            }
        }
        let text = pairs
            .iter()
            .flat_map(|&pair| split(plain.pair(pair, &squares[0], &squares[1])))
            .collect();
        Annealer {
            pairs,
            plain,
            squares,
            text,
            swaps,
        }
    }

    /// Makes the swap `index`, and undoes it if it raises the cost of the decryption by more
    /// than `allowance`. Whether it was kept.
    fn try_swap(&mut self, index: usize, allowance: f64) -> bool {
        let before = self.swaps[index].cost(&self.text);
        self.swap(index);
        let after = self.swaps[index].cost(&self.text);
        let keep = f64::from(after) - f64::from(before) <= allowance;
        if !keep {
            self.swap(index);
        }
        keep
    }

    /// Makes the swap `index`. Making it again undoes it.
    fn swap(&mut self, index: usize) {
        let swap = &self.swaps[index];
        let [a, b] = swap.letters;
        self.squares[swap.side].swap(a, b);
        let [right, left] = &self.squares;
        for &i in &swap.pairs {
            let i = usize::from(i);
            let plain = split(self.plain.pair(self.pairs[i], right, left));
            self.text[2 * i..][..2].copy_from_slice(&plain);
        }
    }

    /// One annealing run: tries random swaps, and keeps those that don't raise the cost and,
    /// with a probability that falls with the temperature, those that do. Then polishes the
    /// result. `false` if `deadline` passed first.
    fn run(&mut self, rng: &mut Rng, deadline: Option<Instant>) -> bool {
        for step in 0..STEPS {
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return false;
            }
            let left = f64::from(STEPS - step) / f64::from(STEPS);
            let temperature = START_TEMPERATURE * QUADGRAM_SCALE * left;
            for _ in 0..SWAPS_PER_STEP {
                let index = rng.below(self.swaps.len());
                self.try_swap(index, -temperature * rng.unit().ln());
            }
        }
        self.polish();
        true
    }

    /// Makes the swaps that lower the cost, until none does.
    fn polish(&mut self) {
        let mut improved = true;
        while improved {
            improved = false;
            for index in 0..self.swaps.len() {
                improved |= self.try_swap(index, -1.0);
            }
        }
    }

    /// The decryption of `pairs` with the squares as they are.
    fn solution(&self, pairs: &[[u8; 2]], missing: Missing) -> Solution {
        let [right, left] = &self.squares;
        let key = [right, left].map(|square| square_string(square, missing));
        Solution::new(pairs, &self.plain, right, left, key.join(" "))
    }
}

/// The letters of `text`, in either case, as 0 to 25, and the letters that can be missing from
/// the squares of `keywords`, in upper case, or the 25 letters of the squares themselves.
/// Everything else in the text is dropped. `None` if it has an odd number of letters.
pub(super) fn letters_for_keywords(
    text: &str,
    keywords: &[String; 2],
) -> Option<(Vec<u8>, Vec<Missing>)> {
    let letters: Vec<u8> = text
        .bytes()
        .filter(u8::is_ascii_alphabetic)
        .map(|byte| byte.to_ascii_uppercase() - b'A')
        .collect();
    let mut options = Missing::options(&letters);
    // A square has every letter but the missing one
    options.retain(|&missing| {
        let missing = char::from(b'A' + missing as u8);
        !keywords
            .iter()
            .any(|keyword| keyword.len() == 25 && keyword.contains(missing))
    });
    letters
        .len()
        .is_multiple_of(2)
        .then_some((letters, options))
}

/// Decrypts the letters of `text`, in either case, with the squares of two keywords, or the 25
/// letters of the squares themselves, the top right one first. The keywords must be ASCII
/// letters. Everything else in the text is dropped.
///
/// Returns the plaintext and the key. If the text and the keys don't tell whether J or Q is
/// missing from the squares, it returns both decryptions, the one that reads more like English
/// first. It returns none if the text has both letters, or an odd number of letters.
pub(crate) fn decrypt_with_keywords(text: &str, keywords: [&str; 2]) -> Vec<(String, String)> {
    let keywords = keywords.map(str::to_ascii_uppercase);
    let Some((letters, options)) = letters_for_keywords(text, &keywords) else {
        return Vec::new();
    };
    let (pairs, _) = letters.as_chunks::<2>();
    let mut solutions: Vec<Solution> = options
        .into_iter()
        .map(|missing| {
            let [right, left] = keywords.each_ref().map(|word| cells_of(word, missing));
            let plain = Plain::new(missing);
            Solution::new(pairs, &plain, &right, &left, keywords.join(" "))
        })
        .collect();
    solutions.sort_by(|a, b| b.fitness.total_cmp(&a.fitness));
    solutions
        .into_iter()
        .map(|solution| (solution.plaintext, solution.key))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkers::{
        athena::Athena,
        checker_type::{Check, Checker},
    };
    use crate::filtration_system::{get_all_decoders, get_decoder_by_name};

    /// A text, its encryption and the two squares, top right first.
    struct Vector {
        ciphertext: &'static str,
        plaintext: &'static str,
        squares: [&'static str; 2],
        missing: Missing,
        key: &'static str,
    }

    /// Wikipedia's example and the issue's.
    const ISSUE: Vector = Vector {
        ciphertext: "FYGMKYHOBXMFKKKIMD",
        plaintext: "HELPMEOBIWANKENOBI",
        squares: ["EXAMPLBCDFGHIJKNORSTUVWYZ", "KEYWORDABCFGHIJLMNPSTUVXZ"],
        missing: Missing::Q,
        key: "EXAMPLE KEYWORD",
    };

    // The other ciphertexts were made with a Python four-square that reproduces the
    // examples of Wikipedia and Practical Cryptography.

    /// Two of the [`COMMON_KEYWORDS`].
    const COMMON: Vector = Vector {
        ciphertext: "QCRDPUYCTITUQNTCIPBLIGQGKKKW",
        plaintext: "THEIURYISOUTUNTILTHEMORNINGX",
        squares: ["SHERLOCKABDFGIMNPQTUVWXYZ", "HOLMESABCDFGIKNPQRTUVWXYZ"],
        missing: Missing::J,
        key: "SHERLOCK HOLMES",
    };

    /// Two words of the dictionary (`medium` in `benches/data/decoders.toml`).
    const DICTIONARY: Vector = Vector {
        ciphertext: "JDHUJDHONBTLFIFTSTNBJURDLHRNNFENFBSTKNFNIPEKEPADBDPOADJMVNFNHOCUGA",
        plaintext: "MEETMEATTHEOLDLIGHTHOUSEAFTERMIDNIGHTANDBRINGTHEMAPTHEKEYANDATORCH",
        squares: ["LIGHTOUSEABCDFJKMNPRVWXYZ", "MIDNGHTABCEFJKLOPRSUVWXYZ"],
        missing: Missing::Q,
        key: "LIGHTHOUSE MIDNIGHT",
    };

    /// Two words of the dictionary, and a plaintext that starts with a word the quadgrams don't
    /// know (`long` in `benches/data/decoders.toml`).
    const CIPHEY: Vector = Vector {
        ciphertext: "HCKFHZDRCHONTLGOUAHACGLADLEPLLLTMREBZVERCMNQZLUAHLUOKYLAHGUAYQCHHDTRTBCSTLYIUBMRQXRYQXCNHLMYTLERYBSDMRTXMRRYYEICTLDMIXSDOFHZIRAZCMSDCGFLFYTBSRAGSOFYTQBQMRDBGOLWLMSQBAMVOAHKHDICSYFYOCUYCVDYCHHDAAUATLUYNZFYSDNSERLHMDPKFDOGICLESCIRGOSAFYPYDMIXMKHNUASIUQCCCNCHNMHEGVHAUOSQCHCRTLKSXBCMEREELYSQILHSECICSDHNUOHVPKFDOMGVDLUAYQLITQGDSDHSBLHSECTQOECSMVSQSDCHCNCGKLNXECCCGOFGTCSDCHHXEHSOOHURUOSDAFGVDORYGHCMFOUKUZVMCFSMSRCHADIRCHYLMYXBKRURIOMVPYNQKRPYTQPOICCSQRDLEBGYLHRBRLCZ",
        plaintext: "CIPHEYISANAUTOMATEDDECODINGTOOLYOUGIVEITENCRYPTEDORENCODEDTEXTANDITTRIESTOWORKOUTWHATWASDONETOITWITHOUTYOUHAVINGTOKNOWTHEKEYOREVENTHECIPHERITSEARCHESTHROUGHMANYPOSSIBLEDECODINGSCHECKSEACHCANDIDATETOSEEWHETHERITLOOKSLIKEENGLISHORMATCHESAKNOWNPATTERNSUCHASANEMAILADDRESSANDSTOPSWHENITFINDSSOMETHINGTHATREADSLIKEPLAINTEXTMOSTOFTHETIMETHISTAKESLESSTHANASECONDWHICHMAKESITHANDYFORCAPTURETHEFLAGCHALLENGESPUZZLEHUNTSANDFORANYONEWHOSTUMBLESACROSSASTRANGESTRINGINALOGFILEX",
        squares: ["ANCHORBDEFGIKLMPQSTUVWXYZ", "VOYAGEBCDFHIKLMNPQRSTUWXZ"],
        missing: Missing::J,
        key: "ANCHOR VOYAGE",
    };

    /// 300 letters of Treasure Island (chapter 1), encrypted with two random squares.
    const TREASURE: Vector = Vector {
        ciphertext: "ZWXRXRWTSCKEXKOBNWITYTIIDPAHGIBISSXGXAGHTLCINENVHHPNNEHITRSCKWYNXUPNDPPAJLJZNEZTXDNEXBKENEXJCAAIAKYLBTUIJLDPYLJBPNGMMEDHAVJZFECANSDPAKDFDJNVCJECAAHCJBEZAHSBXHPOVRWIYLKJKWYOZECGALYGWOCKNSSSCAXWUTZCCGCAXWGNVVCGMCSBALXUJUYLTUHECJFVCACWPNUNAVXGDHXUYLSPHRXGPNGRCUZWDYHCMJAYNSYIZWXRXRWTSCKETLERNEZVTHHISBXG",
        plaintext: "IREMEMBERHIMASIFITWEREYESTERDAYASHECAMEPLODDINGTOTHEINNDOORHISSEACHESTFOLLOWINGBEHINDHIMINAHANDBARROWATALLSTRONGHEAVYNUTBROWNMANHISTARRYPIGTAILFALLINGOVERTHESHOULDEROFHISSOILEDBLUECOATHISHANDSRAGGEDANDSCARREDWITHBLACKBROKENNAILSANDTHESABRECUTACROSSONECHEEKADIRTYLIVIDWHITEIREMEMBERHIMLOOKINGROUNDTHEC",
        squares: ["GAXCWOZKNPEJFHTUVSDYBLRMI", "UTNIGJCSBDALOERKVPWHMFXYZ"],
        missing: Missing::Q,
        key: "GAXCWOZKNPEJFHTUVSDYBLRMI UTNIGJCSBDALOERKVPWHMFXYZ",
    };

    /// Encrypts `plaintext` the way the cipher is described: the first letter of a pair is
    /// looked up in the top left square and the second in the bottom right one.
    fn encrypt(plaintext: &str, vector: &Vector) -> String {
        let plain = square_string(&cells_of("", vector.missing), vector.missing);
        let [right, left] = vector.squares.map(str::as_bytes);
        let (pairs, _) = plaintext.as_bytes().as_chunks::<2>();
        pairs
            .iter()
            .flat_map(|pair| {
                let [first, second] = pair.map(|byte| plain.find(char::from(byte)).unwrap());
                [
                    right[first / 5 * 5 + second % 5],
                    left[second / 5 * 5 + first % 5],
                ]
            })
            .map(char::from)
            .collect()
    }

    /// Cracks `text` with the Athena checker, as the search does.
    fn crack(text: &str) -> CrackResult {
        let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<FourSquareDecoder>::new().crack(text, &checker)
    }

    #[track_caller]
    fn assert_cracked(text: &str, vector: &Vector) {
        let result = crack(text);
        assert!(result.success, "{result:?}");
        assert_eq!(
            result.unencrypted_text,
            Some(vec![vector.plaintext.to_string()])
        );
        assert_eq!(result.key.as_deref(), Some(vector.key));
    }

    #[test]
    fn vectors_match_their_squares() {
        for vector in [ISSUE, COMMON, DICTIONARY, CIPHEY, TREASURE] {
            assert_eq!(encrypt(vector.plaintext, &vector), vector.ciphertext);
            let decrypted = decrypt_with_keywords(vector.ciphertext, vector.squares);
            assert_eq!(decrypted.len(), 1);
            assert_eq!(decrypted[0].0, vector.plaintext);
        }
    }

    #[test]
    fn every_pair_of_letters_decrypts() {
        for vector in [ISSUE, COMMON] {
            let alphabet = square_string(&cells_of("", vector.missing), vector.missing);
            let pairs: String = alphabet
                .chars()
                .flat_map(|a| alphabet.chars().flat_map(move |b| [a, b]))
                .collect();
            assert_eq!(pairs.len(), 2 * 625);
            let decrypted = decrypt_with_keywords(&encrypt(&pairs, &vector), vector.squares);
            assert_eq!(decrypted[0].0, pairs);
        }
    }

    #[test]
    fn squares_come_from_keywords() {
        for vector in [ISSUE, COMMON, DICTIONARY, CIPHEY] {
            for (keyword, square) in vector.key.split(' ').zip(vector.squares) {
                let cells = cells_of(keyword, vector.missing);
                assert_eq!(square_string(&cells, vector.missing), square);
            }
        }
        // J is I, or Q is dropped
        let square = |keyword, missing| square_string(&cells_of(keyword, missing), missing);
        assert_eq!(square("JAIL", Missing::J), "IALBCDEFGHKMNOPQRSTUVWXYZ");
        assert_eq!(square("QUEEN", Missing::Q), "UENABCDFGHIJKLMOPRSTVWXYZ");
    }

    #[test]
    fn cracks_the_issue_example() {
        assert_cracked(ISSUE.ciphertext, &ISSUE);
    }

    #[test]
    fn cracks_common_keywords() {
        assert_cracked(COMMON.ciphertext, &COMMON);
    }

    #[test]
    fn cracks_dictionary_words() {
        assert_cracked(DICTIONARY.ciphertext, &DICTIONARY);
        assert_cracked(CIPHEY.ciphertext, &CIPHEY);
    }

    #[test]
    fn cracks_random_squares() {
        assert_cracked(TREASURE.ciphertext, &TREASURE);
    }

    #[test]
    fn cracks_groups_and_lower_case() {
        for (length, vector) in [(2, ISSUE), (5, DICTIONARY)] {
            let groups: Vec<&str> = vector
                .ciphertext
                .as_bytes()
                .chunks(length)
                .map(|group| std::str::from_utf8(group).unwrap())
                .collect();
            assert_cracked(&groups.join(" "), &vector);
            assert_cracked(&groups.join("\n").to_ascii_lowercase(), &vector);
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
            DICTIONARY.plaintext,
            TREASURE.plaintext,
            "ZGROZBMOVKEIPMOLYRAFLYQMOMBVDM", // Playfair
        ] {
            let result = crack(text);
            assert!(!result.success, "{text:?}: {result:?}");
            assert_eq!(result.unencrypted_text, None, "{text:?}");
            assert_eq!(result.key, None, "{text:?}");
        }
    }

    #[test]
    fn rejects_text_that_is_not_four_square_before_searching() {
        assert!(parse(ISSUE.ciphertext, MIN_CHI_SQUARED).is_some());
        for text in [
            "FYGMKYHOBXMFKKKI",                         // too short
            "FYGMKYHOBXMFKKKIM",                        // an odd number of letters
            "FYGMKYHOBXMFKKKIMDJQ",                     // both J and Q
            "FYGMKYHOBXMFKKKIMd",                       // both cases
            "FYGMKYHOBX1FKKKIMD",                       // a digit
            "FYGMKYHOBXMFKKKIM\u{c4}",                  // not ASCII
            "FYG MKYHO BXMFKK KIMD",                    // words
            "FYGMK YHOBX MFKKK IMDFYG",                 // the last group is longer
            "ITWASTHEBESTOFTIMESITWASTHEWORSTOFTIMESX", // English
        ] {
            assert!(parse(text, MIN_CHI_SQUARED).is_none(), "{text:?}");
        }
        assert!(parse(&ISSUE.ciphertext.repeat(MAX_BYTES / 18), MIN_CHI_SQUARED).is_some());
        assert!(parse(
            &ISSUE.ciphertext.repeat(MAX_BYTES / 18 + 1),
            MIN_CHI_SQUARED
        )
        .is_none());
    }

    #[test]
    fn annealing_needs_four_square_statistics() {
        let letters = |text| parse(text, MIN_CHI_SQUARED).unwrap();
        assert!(can_anneal(&letters(TREASURE.ciphertext)));
        assert!(!can_anneal(&letters(DICTIONARY.ciphertext)), "too short");
        // A substitution keeps the index of coincidence of English
        let atbash: Vec<u8> = TREASURE.plaintext.bytes().map(|byte| b'Z' - byte).collect();
        assert!(!can_anneal(&atbash));
        // Pairs don't repeat in random letters
        let mut rng = Rng::new(1);
        let random: Vec<u8> = (0..300).map(|_| rng.below(25) as u8).collect();
        assert!(!can_anneal(&random));
    }

    #[test]
    fn swaps_update_the_decryption() {
        let (pairs, _) = TREASURE.ciphertext.as_bytes().as_chunks::<2>();
        let pairs: Vec<[u8; 2]> = pairs.iter().map(|pair| pair.map(|b| b - b'A')).collect();
        let mut rng = Rng::new(1);
        let squares = random_squares(Missing::Q, &mut rng);
        let mut annealer = Annealer::new(&pairs, Missing::Q, squares);
        let whole = |text: &[u8]| -> u32 { text.windows(4).map(quadgram_cost).sum() };
        for _ in 0..50 {
            let index = rng.below(annealer.swaps.len());
            let (text, cost) = (annealer.text.clone(), whole(&annealer.text));
            let before = annealer.swaps[index].cost(&annealer.text);
            annealer.swap(index);
            let after = annealer.swaps[index].cost(&annealer.text);
            assert_eq!(whole(&annealer.text) + before, cost + after);
            let fresh = Annealer::new(&pairs, Missing::Q, annealer.squares);
            assert_eq!(annealer.text, fresh.text);
            annealer.swap(index);
            assert_eq!(annealer.text, text);
            annealer.swap(index);
        }
    }

    #[test]
    fn stops_at_the_deadline() {
        let (pairs, _) = TREASURE.ciphertext.as_bytes().as_chunks::<2>();
        let pairs: Vec<[u8; 2]> = pairs.iter().map(|pair| pair.map(|b| b - b'A')).collect();
        let mut rng = Rng::new(1);
        let squares = random_squares(Missing::Q, &mut rng);
        let mut annealer = Annealer::new(&pairs, Missing::Q, squares);
        assert!(!annealer.run(&mut rng, Some(Instant::now())));
        assert_eq!(annealer.squares, squares);
    }

    #[test]
    fn is_registered_once_and_before_the_other_classical_ciphers() {
        let decoders = get_decoder_by_name("Four-square");
        assert_eq!(decoders.components.len(), 1);
        assert_eq!(decoders.components[0].get_name(), "Four-square");
        assert!(!decoders.components[0].get_tags().contains(&"decoder"));

        let all = get_all_decoders();
        let position = |name: &str| {
            let found = all.components.iter().position(|d| d.get_name() == name);
            found.unwrap_or_else(|| panic!("{name} isn't registered"))
        };
        for other in ["Hill", "Playfair", "Vigenere"] {
            assert!(position("Four-square") < position(other), "{other}");
        }
    }
}
