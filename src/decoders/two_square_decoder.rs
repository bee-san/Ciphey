//! Cracks the two-square cipher (Félix Delastelle, 1901), also called double Playfair, which
//! encrypts pairs of letters with two keyed 5×5 squares:
//!
//! ```text
//! E X A M P     help me obi wan kenobi
//! L B C D F     he lp me ob iw an ke no bi
//! G H I J K     HE DL XW SD JY AN HO TK DG
//! N O R S T
//! U V W Y Z
//!
//! K E Y W O
//! R D A B C
//! F G H I J
//! L M N P S
//! T U V X Z
//! ```
//!
//! Each square is usually a keyword without its repeated letters, then the rest of the
//! alphabet. The first letter of a pair is looked up in the first square and the second in the
//! second one, and they become the two other corners of the rectangle: `lp` is `DL`. A square
//! holds 25 letters, so either Q is left out, as here and on
//! [Wikipedia](https://en.wikipedia.org/wiki/Two-square_cipher), or J is written as I.
//!
//! The squares are one above the other, as here, or side by side (see [`Layout`]). Two letters
//! in the same column, or in the same row if the squares are side by side, have no other
//! corners. They stay as they are (`he` is `HE`), or change places if the squares are side by
//! side. That happens to about one pair in five.
//!
//! The shorter a text is, the more pairs of squares decrypt it to something like English, so
//! the length decides which are tried. Of the decryptions with each list of keywords, the one
//! whose quadgrams (runs of four letters) are the most common in English is kept. It has to be
//! more like English than the best of as many wrong keys would be, or the next list is tried:
//! 1. From 18 letters, pairs of a few textbook keywords.
//! 2. From 24 letters, pairs of about 130 keywords that puzzles like.
//! 3. From 40 letters, pairs of the 11,800 words of `src/storage/ngrams/english_words.txt`.
//!    That is 140 million pairs, so the words are first ranked for one square at a time (see
//!    [`Likelihoods`]), and only likely ones are paired. The ranking also tells which layouts
//!    are worth a search, and that most other texts aren't two-square at all.
//! 4. From 200 letters, any two squares, by simulated annealing over swaps of two letters in
//!    either of them.
//!
//! Text that can't be two-square is rejected in one pass: anything but letters of one case (in
//! groups of one length, or without spaces), an odd number of them, both a J and a Q, or the
//! letter frequencies of English.
//!
//! The plaintext comes back upper case and without spaces, as the cipher leaves it.

use super::crack_results::CrackResult;
use super::four_square_decoder::{
    can_anneal, cells_of, common_keywords, letters_for_keywords, pairs_cost, parse, split, Cells,
    Missing, COMMON_MIN_LETTERS, TEXTBOOK_KEYWORDS,
};
use super::interface::{Crack, Decoder};
use super::playfair_decoder::{Fnv, Rng};
use crate::checkers::CheckerTypes;
use crate::clock::Instant;
use crate::storage::ngrams::{LetterRun, QUADGRAM_SCALE};
use crate::storage::ENGLISH_FREQS;
use gibberish_or_not::Sensitivity;
use log::{debug, trace};
use once_cell::sync::Lazy;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

/// The fewest letters for the whole dictionary.
const DICTIONARY_MIN_LETTERS: usize = 40;

/// Minimum χ² statistic of the letter frequencies against English's.
const MIN_CHI_SQUARED: f64 = 0.7;

/// The most [`evidence`] a ciphertext may have that it is English already.
const MAX_CIPHERTEXT_EVIDENCE: f64 = 1.0;

/// Minimum share of different pairs among those that the keyword search scores.
const MIN_DIFFERENT_PAIRS: f64 = 0.6;

/// The keywords of Wikipedia's example, `HELPMEOBIWANKENOBI`. Half of it is a name, so it has
/// hardly any [`evidence`]. Texts with these keywords therefore need none, but the checker has to
/// accept them: that happens to 1 in 10,000 other texts of 18 letters.
const WIKIPEDIA_KEYWORDS: [&str; 2] = ["EXAMPLE", "KEYWORD"];

/// How much more [`evidence`] a decryption needs than the best of as many random ones as there
/// are keys.
const MIN_MARGIN: f64 = 1.0;

/// The least [`evidence`] a decryption needs for each letter.
const MIN_EVIDENCE_PER_LETTER: f64 = 0.14;

/// How much more [`evidence`] a decryption needs than what Playfair makes of the same text with one
/// of the squares: see [`Pairing::solution`].
const PLAYFAIR_MARGIN: f64 = 2.0;

/// Fitness, the average log10 probability of a decryption's quadgrams, at which the annealing has
/// found the squares.
const ANNEALING_FITNESS: f64 = -4.7;

/// The keyword search scores this many letters. More don't change which pair is best.
const KEYWORD_SEARCH_LETTERS: usize = 100;

/// How many of the likeliest keywords for one square are paired with [`MANY_KEYWORDS`] of the
/// likeliest for the other.
const FEW_KEYWORDS: usize = 200;

/// See [`FEW_KEYWORDS`].
const MANY_KEYWORDS: usize = 2_000;

/// The least [`Ranking::likelihood`] of a layout that is worth a search.
const MIN_LIKELIHOOD: f64 = -4.0;

/// This is added to [`MIN_LIKELIHOOD`] for each letter that the keyword search scores.
const MIN_LIKELIHOOD_PER_LETTER: f64 = 0.33;

/// How many pairs of ciphertext letters [`sieve`] decrypts.
const SIEVE_PAIRS: usize = 6;

/// The most the digraphs of those pairs may cost if the keywords are from the dictionary.
const DICTIONARY_SIEVE_COST: u16 = 730;

/// The most they may cost if they are [`common_keywords`]: there are few enough to be generous.
const COMMON_SIEVE_COST: u16 = 800;

/// The least [`transparency`] of pairs that are worth the annealing.
const MIN_TRANSPARENCY: f64 = 0.0;

/// The annealing scores this many letters. More don't help it find the squares.
const ANNEALING_LETTERS: usize = 400;

/// The most swaps the annealing tries for the order of the pairs that looks right, and then for
/// the other one, and when it stops with each, unless it hasn't tried [`MIN_SWAPS`] yet. The
/// search can't stop a decoder that is running. Playfair allows itself the same time.
const LIMITS: [(u32, Duration); 2] = [
    (3_000_000, Duration::from_millis(1_000)),
    (1_500_000, Duration::from_millis(1_500)),
];

/// The swaps the annealing tries however long they take.
const MIN_SWAPS: u32 = 50_000;

/// The annealing looks at the clock, and whether it is done, after this many swaps.
const SWAPS_PER_LOOK: u32 = 1_000;

/// The temperature of the annealing, in log10 probability, divided by the square root of the
/// number of letters.
const TEMPERATURE: f64 = 0.39;

/// When the annealing has found the squares, the temperature falls to 0 in this many steps of
/// [`SWAPS_PER_LOOK`] swaps.
const COOLING_STEPS: u32 = 100;

/// The two-square cracker. Call:
/// `let decoder = Decoder::<TwoSquareDecoder>::new()` to create one,
/// and `decoder.crack(text, &checker)` to crack `text`.
/// ```
/// use ciphey::decoders::two_square_decoder::TwoSquareDecoder;
/// use ciphey::decoders::interface::{Crack, Decoder};
/// use ciphey::checkers::{athena::Athena, CheckerTypes, checker_type::{Check, Checker}};
///
/// let decoder = Decoder::<TwoSquareDecoder>::new();
/// let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
///
/// let result = decoder.crack("HEDLXWSDJYANHOTKDG", &checker);
/// assert!(result.success);
/// assert_eq!(result.unencrypted_text.unwrap()[0], "HELPMEOBIWANKENOBI");
/// assert_eq!(result.key.unwrap(), "EXAMPLE KEYWORD, vertical");
/// ```
pub struct TwoSquareDecoder;

impl Crack for Decoder<TwoSquareDecoder> {
    fn new() -> Decoder<TwoSquareDecoder> {
        Decoder {
            name: "Two-square",
            description: "Two-square cipher (double Playfair): pairs of letters are substituted with two keyed 5x5 squares, one above the other or side by side. Tries well-known keywords from 18 letters of ciphertext, dictionary words from 40, and any squares from 200, by simulated annealing scored with English quadgrams.",
            link: "https://en.wikipedia.org/wiki/Two-square_cipher",
            tags: vec!["two_square", "digraph", "substitution", "classic", "cipher"],
            popularity: 0.2,
            phantom: std::marker::PhantomData,
        }
    }

    /// Searches for the two squares. On success the plaintext is the only element of
    /// `unencrypted_text`, and `key` is the two keywords, or the two squares row by row if the
    /// annealing found them, and the layout. When the checker doesn't accept a decryption that
    /// reads like English, it is returned unconfirmed, so the search can keep decoding it.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying two-square with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());
        let checker = checker.with_sensitivity(Sensitivity::Low);
        let is_plaintext = |text: &str| checker.check(text).is_identified;
        let solution =
            parse(text, MIN_CHI_SQUARED).and_then(|letters| solve(&letters, is_plaintext));
        if let Some(Solution { plaintext, key, .. }) = solution {
            debug!("Two-square found {plaintext:?} with {key}");
            let check = checker.check(&plaintext);
            if check.is_identified {
                results.update_checker(&check);
            }
            results.key = Some(key);
            results.unencrypted_text = Some(vec![plaintext]);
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

/// How the squares are placed, and in which order the two letters of a ciphertext pair are
/// written.
///
/// The convention is that the first ciphertext letter comes from the first square if they are
/// one above the other, and from the second one if they are side by side, as in Wikipedia's
/// examples and the [American Cryptogram Association's
/// rules](https://www.cryptogram.org/downloads/aca.info/ciphers/TwoSquare.pdf).
/// [dCode](https://www.dcode.fr/two-square-cipher) has a setting for the order, and by default
/// it takes the first letter from the second square in both layouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Layout {
    /// Whether the squares are side by side.
    horizontal: bool,
    /// Whether the letters of a pair are the other way round than by convention.
    reversed: bool,
}

impl Layout {
    /// Every layout, with its name in the key.
    const ALL: [(Layout, &'static str); 4] = [
        (Layout::new(false, false), "vertical"),
        (Layout::new(true, false), "horizontal"),
        (Layout::new(false, true), "vertical, pairs reversed"),
        (Layout::new(true, true), "horizontal, pairs reversed"),
    ];

    /// The layout with these properties.
    const fn new(horizontal: bool, reversed: bool) -> Layout {
        Layout {
            horizontal,
            reversed,
        }
    }

    /// The name of the layout in the key.
    fn name(self) -> &'static str {
        let found = Layout::ALL.iter().find(|(layout, _)| *layout == self);
        found.map_or("", |(_, name)| name)
    }

    /// The layout with these `words` as its [`name`](Layout::name).
    pub(crate) fn from_words(words: &[&str]) -> Option<Layout> {
        let name = words.join(" ").to_ascii_lowercase();
        let found = Layout::ALL
            .iter()
            .find(|(_, other)| other.replace(',', "") == name);
        found.map(|(layout, _)| *layout)
    }

    /// The pairs of the ciphertext `letters`, with the letter from the first square first.
    fn pairs(self, letters: &[u8]) -> Vec<[u8; 2]> {
        let (pairs, _) = letters.as_chunks::<2>();
        let swapped = self.horizontal != self.reversed;
        pairs
            .iter()
            .map(|&[a, b]| if swapped { [b, a] } else { [a, b] })
            .collect()
    }
}

/// A key square. If the squares are side by side, its rows and columns are swapped, so that
/// both layouts are decrypted the same way: a plaintext letter is in the row of the ciphertext
/// letter in its own square, and in the column of the other one.
#[derive(Debug, Clone, PartialEq)]
struct Square {
    /// The keyword, if it was made from one.
    word: &'static str,
    /// The cell, 0 to 24 row by row, of each letter.
    cells: Cells,
    /// The letter, 0 to 25, in each cell.
    letters: [u8; 25],
}

impl Square {
    /// The square that has the letters in `cells`.
    fn new(cells: Cells, missing: Missing) -> Square {
        let mut letters = missing.alphabet();
        letters.sort_unstable_by_key(|&letter| cells[usize::from(letter)]);
        Square {
            word: "",
            cells,
            letters,
        }
    }

    /// The square of a keyword.
    fn of_keyword(word: &str, missing: Missing, layout: Layout) -> Square {
        let mut cells = cells_of(word, missing);
        if layout.horizontal {
            cells = cells.map(|cell| cell % 5 * 5 + cell / 5);
        }
        Square::new(cells, missing)
    }

    /// The squares of `words`.
    fn list(
        words: impl Iterator<Item = &'static str>,
        missing: Missing,
        layout: Layout,
    ) -> Vec<Square> {
        words
            .map(|word| Square {
                word,
                ..Square::of_keyword(word, missing, layout)
            })
            .collect()
    }

    /// The row and the column of `letter`.
    fn position(&self, letter: u8) -> (usize, usize) {
        let cell = usize::from(self.cells[usize::from(letter)]);
        (cell / 5, cell % 5)
    }

    /// The five letters in `row`.
    fn row(&self, row: usize) -> &[u8] {
        &self.letters[row * 5..][..5]
    }

    /// Swaps two letters.
    fn swap(&mut self, a: u8, b: u8) {
        self.cells.swap(a.into(), b.into());
        for letter in [a, b] {
            self.letters[usize::from(self.cells[usize::from(letter)])] = letter;
        }
    }
}

/// The two other corners of a rectangle, `[a * 25 + b]` for one in cell `a` of the first square
/// and one in cell `b` of the second.
static CORNERS: [[u8; 2]; 625] = {
    let mut corners = [[0; 2]; 625];
    let mut i = 0;
    while i < 625 {
        let (a, b) = (i / 25, i % 25);
        corners[i] = [(a / 5 * 5 + b % 5) as u8, (b / 5 * 5 + a % 5) as u8];
        i += 1;
    }
    corners
};

/// Decrypts a pair of letters: 26 times the first letter plus the second.
fn decrypt([a, b]: [u8; 2], [first, second]: [&Square; 2]) -> usize {
    let a = usize::from(first.cells[usize::from(a)]);
    let b = usize::from(second.cells[usize::from(b)]);
    let [a, b] = CORNERS[a * 25 + b].map(usize::from);
    usize::from(first.letters[a]) * 26 + usize::from(second.letters[b])
}

/// How rare the quadgram in the middle of three pairs is: see [`pairs_cost`].
fn middle_cost([first, second, third]: [usize; 3]) -> u32 {
    pairs_cost(first % 26 * 26 + second / 26, second % 26 * 26 + third / 26)
}

/// How rare the quadgrams of the decryption of `pairs` are, if that is less than `limit`.
fn cost(pairs: &[[u8; 2]], squares: [&Square; 2], limit: u32) -> Option<u32> {
    let (&[first, second], rest) = pairs.split_first_chunk()?;
    let mut last = [first, second].map(|pair| decrypt(pair, squares));
    let mut cost = pairs_cost(last[0], last[1]);
    for &pair in rest {
        let next = decrypt(pair, squares);
        cost += middle_cost([last[0], last[1], next]) + pairs_cost(last[1], next);
        if cost >= limit {
            return None;
        }
        last = [last[1], next];
    }
    Some(cost)
}

/// A decryption of the whole text.
#[derive(Debug, Clone, PartialEq)]
struct Solution {
    /// The plaintext.
    plaintext: String,
    /// The keywords or squares, the first one first, and the layout.
    key: String,
    /// The [`evidence`] that the plaintext is English.
    evidence: f64,
}

impl Solution {
    /// The decryption of `letters` with `squares`, which are written as `names` in the key.
    fn new(letters: &[u8], layout: Layout, squares: [&Square; 2], names: [&str; 2]) -> Solution {
        let plaintext: String = layout
            .pairs(letters)
            .into_iter()
            .flat_map(|pair| split(decrypt(pair, squares)))
            .map(|letter| char::from(b'A' + letter))
            .collect();
        Solution {
            evidence: evidence(plaintext.bytes()),
            plaintext,
            key: format!("{}, {}", names.join(" "), layout.name()),
        }
    }

    /// Whether the plaintext is more English than the best of `keys` wrong ones would be.
    fn reads_as_english(&self, keys: usize) -> bool {
        let least = MIN_EVIDENCE_PER_LETTER * self.plaintext.len() as f64;
        self.evidence >= least.max((keys as f64).log10() + MIN_MARGIN)
    }
}

/// How many powers of ten likelier it is that English has these ASCII letters in this order than
/// that they are in it by chance.
fn evidence(letters: impl Iterator<Item = u8>) -> f64 {
    let mut run = LetterRun::default();
    letters
        .map(|letter| {
            let frequency = ENGLISH_FREQS[usize::from(letter.to_ascii_uppercase() - b'A')];
            run.push(letter) - frequency.log10()
        })
        .sum()
}

/// Decrypts `letters`, a ciphertext that passed [`parse`], if it finds the key. `is_plaintext`
/// is the checker.
fn solve(letters: &[u8], is_plaintext: impl Fn(&str) -> bool) -> Option<Solution> {
    let scored = &letters[..letters.len().min(KEYWORD_SEARCH_LETTERS)];
    let (pairs, _) = scored.as_chunks::<2>();
    let different = pairs.iter().collect::<HashSet<_>>().len();
    // Some key makes a word of any pattern, and each time it is repeated counts as evidence
    if (different as f64) < MIN_DIFFERENT_PAIRS * pairs.len() as f64
        || evidence(letters.iter().map(|letter| b'A' + letter)) > MAX_CIPHERTEXT_EVIDENCE
    {
        return None;
    }
    let options = Missing::options(letters);
    let common: Vec<&str> = common_keywords().collect();
    let solve_with = |words: [&[&'static str]; 2]| {
        let keys = words[0].len() * words[1].len() * Layout::ALL.len() * options.len();
        solve_with_keywords(letters, &options, words)
            .filter(|solution| solution.reads_as_english(keys))
    };
    let [first, second] = WIKIPEDIA_KEYWORDS;
    solve_with_keywords(letters, &options, [&[first], &[second]])
        .filter(|solution| solution.evidence >= 0.0 && is_plaintext(&solution.plaintext))
        .or_else(|| solve_with([&TEXTBOOK_KEYWORDS; 2]))
        .or_else(|| {
            (letters.len() >= COMMON_MIN_LETTERS)
                .then(|| solve_with([&common; 2]))
                .flatten()
        })
        .or_else(|| {
            (letters.len() >= DICTIONARY_MIN_LETTERS)
                .then(|| solve_with_dictionary(letters, &options))
                .flatten()
        })
        .or_else(|| {
            can_anneal(letters)
                .then(|| solve_by_annealing(letters, options[0]))
                .flatten()
        })
}

/// The decryption of `letters` with a word from each of the two lists that reads most like
/// English.
fn solve_with_keywords(
    letters: &[u8],
    options: &[Missing],
    words: [&[&'static str]; 2],
) -> Option<Solution> {
    let mut solutions = Vec::new();
    for (layout, _) in Layout::ALL {
        let pairs = layout.pairs(&letters[..letters.len().min(KEYWORD_SEARCH_LETTERS)]);
        for &missing in options {
            let squares = words.map(|words| Square::list(words.iter().copied(), missing, layout));
            let [firsts, seconds] = squares.each_ref().map(Vec::from_iter);
            let mut pairing = Pairing::new(&pairs);
            let [costs, _] = &*DIGRAPH_COSTS;
            sieve(
                &pairs,
                costs,
                COMMON_SIEVE_COST,
                [&firsts, &seconds],
                |a, b| {
                    pairing.try_pair([a, b]);
                },
            );
            solutions.extend(pairing.solution(letters, layout));
        }
    }
    solutions
        .into_iter()
        .max_by(|a, b| a.evidence.total_cmp(&b.evidence))
}

/// Looks for the pair of squares whose decryption reads most like English.
struct Pairing<'a> {
    /// The ciphertext.
    pairs: &'a [[u8; 2]],
    /// The best squares so far.
    best: Option<[&'a Square; 2]>,
    /// The [`cost`] of their decryption.
    cost: u32,
}

impl<'a> Pairing<'a> {
    /// Nothing tried yet.
    fn new(pairs: &'a [[u8; 2]]) -> Pairing<'a> {
        Pairing {
            pairs,
            best: None,
            cost: u32::MAX,
        }
    }

    /// Tries `squares`.
    fn try_pair(&mut self, squares: [&'a Square; 2]) {
        if let Some(cost) = cost(self.pairs, squares, self.cost) {
            self.cost = cost;
            self.best = Some(squares);
        }
    }

    /// The decryption of the whole ciphertext, `letters`, with the best squares, unless it looks
    /// like Playfair. Two-square with the same square twice, or two that are almost the same,
    /// decrypts most pairs of a Playfair ciphertext, so it reads like English with a few typos.
    fn solution(&self, letters: &[u8], layout: Layout) -> Option<Solution> {
        let squares = self.best?;
        let names = squares.map(|square| square.word);
        let solution = Solution::new(letters, layout, squares, names);
        let is_playfair = squares.iter().any(|square| {
            let plaintext = layout
                .pairs(letters)
                .into_iter()
                .flat_map(|pair| decrypt_as_playfair(pair, square, layout))
                .map(|letter| b'A' + letter);
            evidence(plaintext) > solution.evidence - PLAYFAIR_MARGIN
        });
        (!is_playfair).then_some(solution)
    }
}

/// Decrypts a pair of letters the way Playfair does with one `square`. The only difference to
/// [`decrypt`] with it as both squares is that two letters in the same row or column are replaced
/// with the ones before them.
fn decrypt_as_playfair(pair: [u8; 2], square: &Square, layout: Layout) -> [u8; 2] {
    let [(row, column), (other_row, other_column)] = pair.map(|letter| square.position(letter));
    if row != other_row && column != other_column {
        return split(decrypt(pair, [square; 2]));
    }
    let [first, second] = pair.map(|letter| {
        let (letter_row, letter_column) = square.position(letter);
        if row == other_row {
            square.row(row)[(letter_column + 4) % 5]
        } else {
            square.row((letter_row + 4) % 5)[column]
        }
    });
    if layout.horizontal {
        [second, first]
    } else {
        [first, second]
    }
}

/// `pairs` read backwards, which swaps the roles of the two squares.
fn backwards(pairs: &[[u8; 2]]) -> Vec<[u8; 2]> {
    pairs.iter().rev().map(|&[a, b]| [b, a]).collect()
}

/// `[first][second]`: a number for every two letters.
type Digraphs<T> = [[T; 26]; 26];

/// How often each digraph occurs in English, from the quadgram table, and in English that is
/// read [`backwards`].
static DIGRAPHS: Lazy<[Digraphs<f32>; 2]> = Lazy::new(|| {
    let probability = |a, b| 10f64.powf(-f64::from(pairs_cost(a, b)) / QUADGRAM_SCALE);
    let starts: Vec<f64> = (0..676)
        .map(|a| (0..676).map(|b| probability(a, b)).sum())
        .collect();
    let total: f64 = starts.iter().sum();
    let digraph = |a: usize, b: usize| (starts[a * 26 + b] / total) as f32;
    [
        std::array::from_fn(|a| std::array::from_fn(|b| digraph(a, b))),
        std::array::from_fn(|a| std::array::from_fn(|b| digraph(b, a))),
    ]
});

/// How rare each of the [`DIGRAPHS`] is, in the unit of [`pairs_cost`].
static DIGRAPH_COSTS: Lazy<[Digraphs<u16>; 2]> = Lazy::new(|| {
    // Not infinite for digraphs that English doesn't have
    let cost = |probability| (-QUADGRAM_SCALE * (f64::from(probability) + 1e-6).log10()) as u16;
    DIGRAPHS.map(|digraphs| digraphs.map(|row| row.map(cost)))
});

/// Passes the pairs of one of `firsts` and one of `seconds` to `keep` that decrypt the first
/// [`SIEVE_PAIRS`] of `pairs` to digraphs that cost at most `max_cost`.
///
/// This is where most wrong keys are dropped, so it does little for each: it adds up one number
/// from a table for each digraph. There is one in each pair, and one between a pair and the next.
fn sieve<'a>(
    pairs: &[[u8; 2]],
    digraph_costs: &Digraphs<u16>,
    max_cost: u16,
    [firsts, seconds]: [&[&'a Square]; 2],
    mut keep: impl FnMut(&'a Square, &'a Square),
) {
    // What a second square says about a digraph is a number below 130 for each column the first
    // ciphertext letter can have: the second plaintext letter of the pair, and the column of the
    // second ciphertext letter of this pair or the next, where its first plaintext letter is
    let codes: Vec<[Vec<u8>; 5]> = (0..2 * SIEVE_PAIRS - 1)
        .map(|i| {
            let (own, next) = (pairs[i / 2][1], pairs[i.div_ceil(2)][1]);
            std::array::from_fn(|column| {
                let code = |square: &&Square| {
                    let letter = square.row(square.position(own).0)[column];
                    letter * 5 + square.position(next).1 as u8
                };
                seconds.iter().map(code).collect()
            })
        })
        .collect();
    let mut costs = vec![0; seconds.len()];
    for first in firsts {
        costs.fill(0);
        for (i, codes) in codes.iter().enumerate() {
            let (_, column) = first.position(pairs[i / 2][0]);
            let (row, _) = first.position(pairs[i.div_ceil(2)][0]);
            let row = first.row(row);
            let mut table = [0; 256];
            for (code, cost) in table.iter_mut().enumerate().take(130) {
                let (second, first) = (code / 5, usize::from(row[code % 5]));
                *cost = if i % 2 == 0 {
                    digraph_costs[first][second]
                } else {
                    digraph_costs[second][first]
                };
            }
            for (cost, &code) in costs.iter_mut().zip(&codes[column]) {
                *cost += table[usize::from(code)];
            }
        }
        for (&cost, second) in costs.iter().zip(seconds) {
            if cost <= max_cost {
                keep(first, second);
            }
        }
    }
}

/// How likely a square is to be the first one, if all that is known about the second is that it
/// is one of the dictionary's.
///
/// The square gives the row of the first letter of a plaintext pair. The column is that of a
/// ciphertext letter in the other square. The squares of the dictionary tell how likely each
/// column is, and how likely each second letter is then. So a square is as likely as the
/// digraphs that it makes from the ciphertext this way.
struct Likelihoods {
    /// `[letter][column]`: how likely the letter is in the column of the other square.
    columns: [[f32; 5]; 26],
    /// `[(other * 5 + column) * 26 + letter][other_column]`: how much likelier than by chance a
    /// digraph is that starts with `letter`, if the ciphertext letters are in `column` of this
    /// square and in `other_column` of the other one, and that is the letter `other`.
    digraphs: Vec<[f32; 5]>,
}

impl Likelihoods {
    /// The likelihoods if the other square is one of `squares`, for text with these `digraphs`.
    fn new(squares: &[Square], digraphs: &Digraphs<f32>) -> Likelihoods {
        // [letter][its column][another column][the letter there in its row]: number of squares
        let mut counts = vec![[[[0u16; 26]; 5]; 5]; 26];
        for square in squares {
            for letter in square.letters {
                let (row, column) = square.position(letter);
                for (other, &neighbour) in square.row(row).iter().enumerate() {
                    counts[usize::from(letter)][column][other][usize::from(neighbour)] += 1;
                }
            }
        }
        // How many squares have the letter in the column. Never 0, since other squares might.
        let count = |letter: usize, column: usize| {
            let same = counts[letter][column][column][letter];
            f32::from(same) + 0.5
        };
        let likelihoods = |i: usize| {
            let (other, column, letter) = (i / 130, i / 26 % 5, i % 26);
            std::array::from_fn(|other_column| {
                let seconds = &counts[other][other_column][column];
                let sum: f32 = std::iter::zip(seconds, &digraphs[letter])
                    .map(|(&count, probability)| f32::from(count) * probability)
                    .sum();
                (625.0 * sum / count(other, other_column)).max(0.02)
            })
        };
        let total = squares.len() as f32;
        Likelihoods {
            columns: std::array::from_fn(|letter| {
                std::array::from_fn(|column| count(letter, column) / total)
            }),
            digraphs: (0..26 * 5 * 26).map(likelihoods).collect(),
        }
    }

    /// Multiplies `likelihoods`, one for each column that the ciphertext letter `other` can be in
    /// in the other square, by how likely they make it that a ciphertext letter in `column` of
    /// this square, in this `row`, comes with it.
    fn multiply(&self, likelihoods: &mut [f32; 5], other: u8, column: usize, row: &[u8]) {
        let digraphs = &self.digraphs[(usize::from(other) * 5 + column) * 26..][..26];
        for (column, (likelihood, &letter)) in likelihoods.iter_mut().zip(row).enumerate() {
            *likelihood *= digraphs[usize::from(letter)][column];
        }
    }

    /// How likely a `row` of the first square is. `others` has the second letters of the
    /// ciphertext pairs that start with each letter.
    fn of_row(&self, row: &[u8; 5], others: &[Vec<u8>; 26]) -> f64 {
        let mut likelihood = 1.0;
        for (column, &letter) in row.iter().enumerate() {
            for &other in &others[usize::from(letter)] {
                let mut likelihoods = self.columns[usize::from(other)];
                self.multiply(&mut likelihoods, other, column, row);
                likelihood *= f64::from(likelihoods.iter().sum::<f32>());
            }
        }
        likelihood
    }

    /// How likely a square is. Unlike the product of its rows, this takes into account that a
    /// letter is in the same column of the other square every time. `firsts` has the first
    /// letters of the ciphertext pairs that end with each letter.
    fn of_square(&self, square: &Square, firsts: &[Vec<u8>; 26]) -> f64 {
        let mut likelihood = 1.0;
        for (other, letters) in (0..).zip(firsts) {
            let mut likelihoods = self.columns[usize::from(other)];
            for &letter in letters {
                let (row, column) = square.position(letter);
                self.multiply(&mut likelihoods, other, column, square.row(row));
            }
            if !letters.is_empty() {
                likelihood *= f64::from(likelihoods.iter().sum::<f32>());
            }
        }
        likelihood
    }
}

/// The square of every keyword in one layout.
struct Dictionary {
    /// The squares of the common keywords and of the dictionary's words.
    squares: Vec<Square>,
    /// The different rows they have, which are far fewer than five for each.
    rows: Vec<[u8; 5]>,
    /// The index in `rows` of each row of each square.
    square_rows: Vec<[u16; 5]>,
    /// How likely they are for text that is read forwards, and [`backwards`].
    likelihoods: [Likelihoods; 2],
}

impl Dictionary {
    /// The dictionary for squares without the letter `missing`, built on first use.
    fn get(missing: Missing, layout: Layout) -> &'static Dictionary {
        /// The dictionaries, by whether the squares are side by side and whether they have no Q.
        static DICTIONARIES: [[Lazy<Dictionary>; 2]; 2] = [
            [
                Lazy::new(|| Dictionary::new(Missing::J, Layout::new(false, false))),
                Lazy::new(|| Dictionary::new(Missing::Q, Layout::new(false, false))),
            ],
            [
                Lazy::new(|| Dictionary::new(Missing::J, Layout::new(true, false))),
                Lazy::new(|| Dictionary::new(Missing::Q, Layout::new(true, false))),
            ],
        ];
        &DICTIONARIES[usize::from(layout.horizontal)][usize::from(missing == Missing::Q)]
    }

    /// Builds the dictionary.
    fn new(missing: Missing, layout: Layout) -> Dictionary {
        let words = include_str!("../storage/ngrams/english_words.txt")
            .lines()
            .filter(|line| line.len() >= 3 && !line.starts_with('#'));
        let squares = Square::list(common_keywords().chain(words), missing, layout);
        let mut rows = Vec::new();
        let mut indices = HashMap::new();
        let mut index = |row: [u8; 5]| {
            *indices.entry(row).or_insert_with(|| {
                rows.push(row);
                (rows.len() - 1) as u16
            })
        };
        let square_rows = squares
            .iter()
            .map(|square| {
                let (rows, _) = square.letters.as_chunks::<5>();
                std::array::from_fn(|i| index(rows[i]))
            })
            .collect();
        let likelihoods = [0, 1].map(|i| Likelihoods::new(&squares, &DIGRAPHS[i]));
        Dictionary {
            squares,
            rows,
            square_rows,
            likelihoods,
        }
    }

    /// The [`MANY_KEYWORDS`] likeliest squares for the first letters of `pairs`, the likeliest
    /// first, and how likely that one is: the natural logarithm of how much likelier it makes
    /// the pairs than chance does.
    fn rank(&self, pairs: &[[u8; 2]], likelihoods: &Likelihoods) -> (f64, Vec<&Square>) {
        let mut others: [Vec<u8>; 26] = Default::default();
        let mut firsts: [Vec<u8>; 26] = Default::default();
        for &[first, other] in pairs {
            others[usize::from(first)].push(other);
            firsts[usize::from(other)].push(first);
        }
        let rows: Vec<f64> = self
            .rows
            .iter()
            .map(|row| likelihoods.of_row(row, &others))
            .collect();
        let of_rows = |square_rows: &[u16; 5]| -> f64 {
            square_rows
                .iter()
                .map(|&row| rows[usize::from(row)])
                .product()
        };
        let mut ranked: Vec<(f64, &Square)> = self
            .square_rows
            .iter()
            .map(of_rows)
            .zip(&self.squares)
            .collect();
        ranked.select_nth_unstable_by(MANY_KEYWORDS, |a, b| b.0.total_cmp(&a.0));
        ranked.truncate(MANY_KEYWORDS);
        for (likelihood, square) in &mut ranked {
            *likelihood = likelihoods.of_square(square, &firsts);
        }
        ranked.sort_unstable_by(|a, b| b.0.total_cmp(&a.0));
        let best = ranked[0].0.ln();
        (best, ranked.into_iter().map(|(_, square)| square).collect())
    }
}

/// The keywords that are likely for each of the two squares.
struct Ranking {
    /// The layout.
    layout: Layout,
    /// The squares they are from.
    dictionary: &'static Dictionary,
    /// The start of the ciphertext, forwards and [`backwards`].
    pairs: [Vec<[u8; 2]>; 2],
    /// The likeliest keywords for each square, the likeliest first.
    squares: [Vec<&'static Square>; 2],
    /// How likely the best ones are: see [`Dictionary::rank`].
    likelihood: f64,
}

impl Ranking {
    /// Ranks the keywords for `letters`.
    fn new(letters: &[u8], missing: Missing, layout: Layout) -> Ranking {
        let dictionary = Dictionary::get(missing, layout);
        let forwards = layout.pairs(&letters[..letters.len().min(KEYWORD_SEARCH_LETTERS)]);
        let pairs = [backwards(&forwards), forwards];
        let [backwards, forwards] = pairs;
        let (first, firsts) = dictionary.rank(&forwards, &dictionary.likelihoods[0]);
        let (second, seconds) = dictionary.rank(&backwards, &dictionary.likelihoods[1]);
        Ranking {
            layout,
            dictionary,
            pairs: [forwards, backwards],
            squares: [firsts, seconds],
            likelihood: first + second,
        }
    }

    /// The decryption of `letters` with the two keywords that make it read most like English.
    fn solution(&self, letters: &[u8]) -> Option<Solution> {
        let max_cost = DICTIONARY_SIEVE_COST;
        let [forwards, backwards] = &self.pairs;
        let [firsts, seconds] = &self.squares;
        let mut pairing = Pairing::new(forwards);
        let (few, rest) = firsts.split_at(FEW_KEYWORDS);
        let costs = &DIGRAPH_COSTS[0];
        sieve(
            forwards,
            costs,
            max_cost,
            [few, seconds],
            |first, second| {
                pairing.try_pair([first, second]);
            },
        );
        let few = &seconds[..FEW_KEYWORDS];
        let costs = &DIGRAPH_COSTS[1];
        sieve(backwards, costs, max_cost, [few, rest], |second, first| {
            pairing.try_pair([first, second]);
        });
        // If one of the keywords isn't in the lists, the best pair still has the other
        for side in 0..2 {
            let best = pairing.best?;
            for square in &self.dictionary.squares {
                let mut squares = best;
                squares[side] = square;
                pairing.try_pair(squares);
            }
        }
        pairing.solution(letters, self.layout)
    }
}

/// Looks for two words of the dictionary that decrypt `letters`.
fn solve_with_dictionary(letters: &[u8], options: &[Missing]) -> Option<Solution> {
    let mut rankings: Vec<Ranking> = Layout::ALL
        .iter()
        .flat_map(|&(layout, _)| {
            let rank = move |&missing| Ranking::new(letters, missing, layout);
            options.iter().map(rank)
        })
        .collect();
    let scored = letters.len().min(KEYWORD_SEARCH_LETTERS);
    let min_likelihood = MIN_LIKELIHOOD + MIN_LIKELIHOOD_PER_LETTER * scored as f64;
    let words = rankings[0].dictionary.squares.len();
    let keys = words * words * rankings.len();
    rankings.retain(|ranking| ranking.likelihood >= min_likelihood);
    rankings.sort_by(|a, b| b.likelihood.total_cmp(&a.likelihood));
    rankings
        .iter()
        .filter_map(|ranking| ranking.solution(letters))
        .find(|solution| solution.reads_as_english(keys))
}

/// How much `pairs` look as if one kind of pair in five were encrypted to itself: the natural
/// logarithm of how much likelier that makes it that each kind occurs as often as it does.
fn transparency(pairs: &[[u8; 2]]) -> f64 {
    let mut counts: Digraphs<usize> = [[0; 26]; 26];
    for &[a, b] in pairs {
        counts[usize::from(a)][usize::from(b)] += 1;
    }
    let digraphs = DIGRAPHS[0].as_flattened();
    // How likely it is that a pair occurs `count` times if its plaintext has this probability
    let likelihood = |count: usize, probability: f32| {
        let expected = pairs.len() as f64 * (f64::from(probability) + 1e-6);
        (1..=count).fold((-expected).exp(), |product, i| {
            product * expected / i as f64
        })
    };
    // The same if its plaintext can be any
    let mut averages = HashMap::new();
    std::iter::zip(counts.as_flattened(), digraphs)
        .map(|(&count, &probability)| {
            let average = *averages.entry(count).or_insert_with(|| {
                let sum: f64 = digraphs.iter().map(|&other| likelihood(count, other)).sum();
                sum / digraphs.len() as f64
            });
            (0.8 + 0.2 * likelihood(count, probability) / average).ln()
        })
        .sum()
}

/// Looks for the squares that decrypt `letters` with simulated annealing from random squares.
/// The random numbers are seeded from the text, so it is always cracked the same way unless
/// it runs out of time.
///
/// Squares side by side decrypt like squares one above the other with their rows and columns
/// swapped, so of the four layouts only the two orders of the pairs have to be tried. Pairs that
/// stayed as they were tell which of them is likelier, and that most four-square ciphertexts,
/// which look the same otherwise, aren't worth a search.
fn solve_by_annealing(letters: &[u8], missing: Missing) -> Option<Solution> {
    let started = Instant::now();
    let mut hash = Fnv::new();
    for &letter in letters {
        hash.write(letter.into());
    }
    let mut rng = Rng::new(hash.finish());
    let mut layouts = Vec::new();
    for horizontal in [false, true] {
        let layout = Layout::new(horizontal, false);
        let pairs = layout.pairs(letters);
        let transparency = transparency(&pairs[..pairs.len().min(ANNEALING_LETTERS / 2)]);
        if transparency >= MIN_TRANSPARENCY {
            layouts.push((transparency, layout, pairs));
        }
    }
    layouts.sort_by(|(a, ..), (b, ..)| b.total_cmp(a));
    for ((_, layout, pairs), (swaps, time)) in layouts.iter().zip(LIMITS) {
        let scored = &pairs[..pairs.len().min(ANNEALING_LETTERS / 2)];
        let mut annealer = Annealer::new(scored, random_squares(missing, &mut rng));
        for tried in (0..swaps).step_by(SWAPS_PER_LOOK as usize) {
            if tried >= MIN_SWAPS && started.elapsed() >= time {
                debug!("Two-square stopped after {tried} swaps: out of time");
                break;
            }
            annealer.run(1.0, &mut rng);
            if annealer.fitness() >= ANNEALING_FITNESS {
                // Some letters are still in the wrong cells: cool down, then use the whole text
                for step in (0..COOLING_STEPS).rev() {
                    annealer.run(f64::from(step) / f64::from(COOLING_STEPS), &mut rng);
                }
                let squares = polish(pairs, annealer.squares);
                let names = tidy(&squares, *layout);
                let names = names.each_ref().map(String::as_str);
                return Some(Solution::new(letters, *layout, squares.each_ref(), names));
            }
        }
    }
    None
}

/// Two random squares.
fn random_squares(missing: Missing, rng: &mut Rng) -> [Square; 2] {
    let alphabet = missing.alphabet().map(usize::from);
    std::array::from_fn(|_| {
        let mut cells = cells_of("", missing);
        for i in (1..25).rev() {
            cells.swap(alphabet[i], alphabet[rng.below(i + 1)]);
        }
        Square::new(cells, missing)
    })
}

/// Makes the swaps of two letters in one of `squares` that make the decryption of `pairs` read
/// more like English, until none does.
fn polish(pairs: &[[u8; 2]], mut squares: [Square; 2]) -> [Square; 2] {
    let mut best = u32::MAX;
    let mut improved = true;
    while improved {
        improved = false;
        for side in 0..2 {
            let letters = squares[side].letters;
            for (i, &a) in letters.iter().enumerate() {
                for &b in &letters[i + 1..] {
                    squares[side].swap(a, b);
                    if let Some(cost) = cost(pairs, squares.each_ref(), best) {
                        best = cost;
                        improved = true;
                    } else {
                        squares[side].swap(a, b);
                    }
                }
            }
        }
    }
    squares
}

/// Writes the squares row by row, with the lines in the order they are likely to have had.
///
/// The columns can be in any order that is the same in both squares, and the rows of each square
/// in any order (or the other way round if the squares are side by side): it decrypts the same
/// way. A square made from a keyword ends with the rest of the alphabet in order, so the order
/// with the most letters at the end that are in order is usually the right one.
fn tidy(squares: &[Square; 2], layout: Layout) -> [String; 2] {
    let orders: Vec<[usize; 5]> = (0..5usize.pow(5))
        .map(|code| std::array::from_fn(|i| code / 5usize.pow(i as u32) % 5))
        .filter(|order| (0..5).all(|line| order.contains(&line)))
        .collect();
    let arrange = |square: &Square, rows: &[usize; 5], columns: &[usize; 5]| {
        let letters: [u8; 25] = std::array::from_fn(|cell| {
            let (line, place) = (cell / 5, cell % 5);
            if layout.horizontal {
                square.row(rows[place])[columns[line]]
            } else {
                square.row(rows[line])[columns[place]]
            }
        });
        let ordered = letters.windows(2).rev().take_while(|two| two[0] < two[1]);
        (ordered.count(), letters)
    };
    let arranged = orders.iter().filter_map(|columns| {
        let [first, second] = squares.each_ref().map(|square| {
            let arranged = orders.iter().map(|rows| arrange(square, rows, columns));
            arranged.max()
        });
        first.zip(second)
    });
    let best = arranged.max_by_key(|(first, second)| (first.0 + second.0, first.1));
    let letters = best.map_or(
        [squares[0].letters, squares[1].letters],
        |(first, second)| [first.1, second.1],
    );
    letters.map(|letters| {
        letters
            .map(|letter| char::from(b'A' + letter))
            .iter()
            .collect()
    })
}

/// A set of pairs of the ciphertext, by their index.
#[derive(Debug, Clone, Copy, Default)]
struct PairSet([u64; ANNEALING_LETTERS.div_ceil(128)]);

impl PairSet {
    /// Puts pair `i` in the set, or takes it out if it is there.
    fn toggle(&mut self, i: usize) {
        self.0[i / 64] ^= 1 << (i % 64);
    }

    /// The pairs that are in this set or in `other`.
    fn or(self, other: PairSet) -> PairSet {
        PairSet(std::array::from_fn(|i| self.0[i] | other.0[i]))
    }

    /// The pairs of this set, and those before them.
    fn with_previous(self) -> PairSet {
        self.or(PairSet(std::array::from_fn(|i| {
            let next = self.0.get(i + 1).map_or(0, |next| next << 63);
            self.0[i] >> 1 | next
        })))
    }

    /// Calls `f` with each index below `end`.
    fn for_each(self, end: usize, mut f: impl FnMut(usize)) {
        for (i, mut bits) in self.0.into_iter().enumerate() {
            while bits != 0 {
                let index = 64 * i + bits.trailing_zeros() as usize;
                if index < end {
                    f(index);
                }
                bits &= bits - 1;
            }
        }
    }
}

/// The pairs that have each letter as their first one, and as their second one.
fn pairs_with_letters(pairs: impl Iterator<Item = [u8; 2]>) -> [[PairSet; 26]; 2] {
    let mut sets = [[PairSet::default(); 26]; 2];
    for (i, pair) in pairs.enumerate() {
        for (sets, letter) in sets.iter_mut().zip(pair) {
            sets[usize::from(letter)].toggle(i);
        }
    }
    sets
}

/// Swaps letters of two squares until the decryption of `pairs` reads like English.
struct Annealer<'a> {
    /// The ciphertext, at most [`ANNEALING_LETTERS`].
    pairs: &'a [[u8; 2]],
    /// The squares.
    squares: [Square; 2],
    /// The decryption with them: see [`decrypt`].
    text: Vec<usize>,
    /// The costs of the quadgrams that start in each pair but the last two: the one made of the
    /// pair and the next, and the one that starts with its second letter.
    costs: Vec<[u32; 2]>,
    /// The sum of the costs.
    cost: u32,
    /// The [`pairs_with_letters`] of the ciphertext.
    cipher: [[PairSet; 26]; 2],
    /// The [`pairs_with_letters`] of the decryption.
    plain: [[PairSet; 26]; 2],
    /// The decryption before a swap, of the pairs that it changes.
    before: Vec<usize>,
}

/// The costs of the quadgrams of `text` that start in pair `i`: see [`Annealer::costs`].
fn costs_at(text: &[usize], i: usize) -> [u32; 2] {
    let three = [text[i], text[i + 1], text[i + 2]];
    [pairs_cost(three[0], three[1]), middle_cost(three)]
}

impl<'a> Annealer<'a> {
    /// Starts from `squares`.
    fn new(pairs: &'a [[u8; 2]], squares: [Square; 2]) -> Annealer<'a> {
        let decrypted = pairs.iter().map(|&pair| decrypt(pair, squares.each_ref()));
        let text: Vec<usize> = decrypted.collect();
        let costs: Vec<[u32; 2]> = (0..pairs.len() - 2).map(|i| costs_at(&text, i)).collect();
        Annealer {
            pairs,
            squares,
            cost: costs.iter().flatten().sum(),
            costs,
            cipher: pairs_with_letters(pairs.iter().copied()),
            plain: pairs_with_letters(text.iter().map(|&pair| split(pair))),
            text,
            before: Vec::new(),
        }
    }

    /// The average log10 probability of the decryption's quadgrams.
    fn fitness(&self) -> f64 {
        -f64::from(self.cost) / QUADGRAM_SCALE / (2 * self.costs.len()) as f64
    }

    /// Tries [`SWAPS_PER_LOOK`] random swaps of two letters in a square. Keeps those that don't
    /// raise the cost and, with a probability that depends on the temperature, those that do. The
    /// temperature is `heat` times the usual one.
    fn run(&mut self, heat: f64, rng: &mut Rng) {
        let letters = 2.0 * self.pairs.len() as f64;
        let temperature = heat * TEMPERATURE * letters.sqrt() * QUADGRAM_SCALE;
        for _ in 0..SWAPS_PER_LOOK {
            let side = rng.below(2);
            let a = rng.below(25);
            let b = (a + 1 + rng.below(24)) % 25;
            let letters = [a, b].map(|cell| self.squares[side].letters[cell]);
            self.try_swap(side, letters, -temperature * rng.unit().ln());
        }
    }

    /// Swaps two letters in the square `side`, and undoes it if that raises the cost by more than
    /// `allowance`.
    fn try_swap(&mut self, side: usize, [a, b]: [u8; 2], allowance: f64) {
        let sets = [a, b].map(usize::from).map(|letter| {
            let [cipher, plain] = [&self.cipher, &self.plain].map(|sets| sets[side][letter]);
            cipher.or(plain)
        });
        let changed = sets[0].or(sets[1]);
        self.squares[side].swap(a, b);
        self.before.clear();
        changed.for_each(self.pairs.len(), |i| {
            self.before.push(self.text[i]);
            self.text[i] = decrypt(self.pairs[i], self.squares.each_ref());
        });

        // A pair is in the quadgrams that start in it and in the two pairs before it
        let starts = changed.with_previous().with_previous();
        let mut cost = self.cost;
        starts.for_each(self.costs.len(), |i| {
            let [new, old] = [costs_at(&self.text, i), self.costs[i]].map(|[a, b]| a + b);
            cost = cost + new - old;
        });

        let mut before = self.before.iter();
        if f64::from(cost) - f64::from(self.cost) <= allowance {
            self.cost = cost;
            starts.for_each(self.costs.len(), |i| {
                self.costs[i] = costs_at(&self.text, i)
            });
            changed.for_each(self.pairs.len(), |i| {
                for pair in before.next().into_iter().chain([&self.text[i]]) {
                    for (sets, letter) in self.plain.iter_mut().zip(split(*pair)) {
                        sets[usize::from(letter)].toggle(i);
                    }
                }
            });
        } else {
            self.squares[side].swap(a, b);
            changed.for_each(self.pairs.len(), |i| {
                if let Some(&pair) = before.next() {
                    self.text[i] = pair;
                }
            });
        }
    }
}

/// Decrypts the letters of `text`, in either case, with the squares of two keywords, or the 25
/// letters of the squares themselves. The keywords must be ASCII letters. Everything else in the
/// text is dropped.
///
/// Returns the plaintext and the key. Without a `layout` it returns the decryptions with all four
/// of them, and if the text and the keys don't tell whether J or Q is missing from the squares,
/// those with both. The one that reads most like English comes first. It returns none if the text
/// has both letters, or an odd number of letters.
pub(crate) fn decrypt_with_keywords(
    text: &str,
    keywords: [&str; 2],
    layout: Option<Layout>,
) -> Vec<(String, String)> {
    let keywords = keywords.map(str::to_ascii_uppercase);
    let Some((letters, options)) = letters_for_keywords(text, &keywords) else {
        return Vec::new();
    };
    let names = keywords.each_ref().map(String::as_str);
    let mut solutions = Vec::new();
    for (other, _) in Layout::ALL {
        if layout.is_some_and(|layout| layout != other) {
            continue;
        }
        for &missing in &options {
            let squares = names.map(|word| Square::of_keyword(word, missing, other));
            solutions.push(Solution::new(&letters, other, squares.each_ref(), names));
        }
    }
    solutions.sort_by(|a, b| b.evidence.total_cmp(&a.evidence));
    solutions
        .into_iter()
        .map(|solution| (solution.plaintext, solution.key))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkers::athena::Athena;
    use crate::checkers::checker_type::{Check, Checker};
    use crate::filtration_system::{get_all_decoders, get_decoder_by_name};

    /// A text, its encryption and the key.
    struct Vector {
        ciphertext: &'static str,
        plaintext: &'static str,
        /// The top or left square first.
        squares: [&'static str; 2],
        /// What they were made from, if it isn't random.
        keywords: Option<&'static str>,
        layout: &'static str,
    }

    // All but the issue's were made with a Python two-square that reproduces the examples of
    // Wikipedia and the American Cryptogram Association.

    /// Wikipedia's example and the issue's.
    const ISSUE: Vector = Vector {
        ciphertext: "HEDLXWSDJYANHOTKDG",
        plaintext: "HELPMEOBIWANKENOBI",
        squares: ["EXAMPLBCDFGHIJKNORSTUVWYZ", "KEYWORDABCFGHIJLMNPSTUVXZ"],
        keywords: Some("EXAMPLE KEYWORD"),
        layout: "vertical",
    };

    /// The same, with the squares side by side.
    const SIDE_BY_SIDE: Vector = Vector {
        ciphertext: "GXBNEMPBIAYRGPSEBH",
        plaintext: "HELPMEOBIWANKENOBI",
        squares: ["EXAMPLBCDFGHIJKNORSTUVWYZ", "KEYWORDABCFGHIJLMNPSTUVXZ"],
        keywords: Some("EXAMPLE KEYWORD"),
        layout: "horizontal",
    };

    /// Two of the [`TEXTBOOK_KEYWORDS`].
    const TEXTBOOK: Vector = Vector {
        ciphertext: "OSKSOSRRLMESLGPMMORROPMO",
        plaintext: "MEETMEATTHESTATIONATNOON",
        squares: ["MONARCHYBDEFGIKLPQSTUVWXZ", "SECRTABDFGHIKLMNOPQUVWXYZ"],
        keywords: Some("MONARCHY SECRET"),
        layout: "vertical",
    };

    /// Two of the [`common_keywords`].
    const COMMON: Vector = Vector {
        ciphertext: "VHEGWRPLSYEELMIMQOURKNEHKRQHHOIAEL",
        plaintext: "WHENYOUHAVEELIMINATEDTHEIMPOSSIBLE",
        squares: ["SHERLOCKABDFGIMNPQTUVWXYZ", "HOLMESABCDFGIKNPQRTUVWXYZ"],
        keywords: Some("SHERLOCK HOLMES"),
        layout: "horizontal",
    };

    /// The same keyword for both squares, which decrypts the same way in both layouts.
    const SAME_KEYWORD: Vector = Vector {
        ciphertext: "VYGMHNVCOXEESEAEANLKDTCFEAPOSSIBLE",
        plaintext: "WHENYOUHAVEELIMINATEDTHEIMPOSSIBLE",
        squares: ["MONARCHYBDEFGIKLPQSTUVWXZ", "MONARCHYBDEFGIKLPQSTUVWXZ"],
        keywords: Some("MONARCHY MONARCHY"),
        layout: "horizontal",
    };

    /// Two words of the dictionary (`medium` in `benches/data/decoders.toml`).
    const DICTIONARY: Vector = Vector {
        ciphertext: "KFUBKFUCLCOSGMIMLALCAOOJULLLKGGIMDLAGCNDDOHIIALKNTMBLKKEXBNDUCSOBT",
        plaintext: "MEETMEATTHEOLDLIGHTHOUSEAFTERMIDNIGHTANDBRINGTHEMAPTHEKEYANDATORCH",
        squares: ["LIGHTOUSEABCDFJKMNPRVWXYZ", "MIDNGHTABCEFJKLOPRSUVWXYZ"],
        keywords: Some("LIGHTHOUSE MIDNIGHT"),
        layout: "vertical",
    };

    /// Two words of the dictionary, with the letters of each pair the other way round.
    const REVERSED: Vector = Vector {
        ciphertext: "RMYERMVVKMHBFKLIGHKMZODMRGEMMEBKIOGHHRBAPDPIVHEVARWMEVEHHXBAVVUAJV",
        plaintext: "MEETMEATTHEOLDLIGHTHOUSEAFTERMIDNIGHTANDBRINGTHEMAPTHEKEYANDATORCH",
        squares: ["ANCHORBDEFGIJKLMPSTUVWXYZ", "VOYAGEBCDFHIJKLMNPRSTUWXZ"],
        keywords: Some("ANCHOR VOYAGE"),
        layout: "horizontal, pairs reversed",
    };

    /// Two words of the dictionary, and a plaintext that starts with a word the quadgrams don't know
    /// (`long` in `benches/data/decoders.toml`).
    const CIPHEY: Vector = Vector {
        ciphertext: "OKNGCHMQVPOVPHLONEDDCEAFHQHVOOKHOZIGTRHWETASUTNEBCERYBAFDENETXVPBKNYBGFTPHUNCGOZQYAHQYGPBCVBPHHWUINLOZQHOZAHUGGNPHHSYZNLCLCHAUEHETNLCEIQVEBGSTDHCRVENXATOZHGLOYNPASSIBHEEDOCBKGNQDVEYKNDYRYEVPBKDCNEPHNDCYVENLDTHWIHYMRKKIEEGNILNKAULOQEVERCHSYZOQVVNEEPPXVKGPVPFLOGLHDDERSSVPFSPHSPTIETHWBMABSSGMEYOLGNNLVVERARRKKIBTLHHQNETXIONXGFNLEYMIEYOLNXYGFTHESSNLVPGPCEVUCXOLVKLOHDPKNLVPCCBOCROPPYERNLFELHKRAHLLETHRPSSZXMELNUSTVPFDAUVPUHVBTIGUPYIFHERCASGURCNXDAGNFTRTHQIGANIHMRLIDY",
        plaintext: "CIPHEYISANAUTOMATEDDECODINGTOOLYOUGIVEITENCRYPTEDORENCODEDTEXTANDITTRIESTOWORKOUTWHATWASDONETOITWITHOUTYOUHAVINGTOKNOWTHEKEYOREVENTHECIPHERITSEARCHESTHROUGHMANYPOSSIBLEDECODINGSCHECKSEACHCANDIDATETOSEEWHETHERITLOOKSLIKEENGLISHORMATCHESAKNOWNPATTERNSUCHASANEMAILADDRESSANDSTOPSWHENITFINDSSOMETHINGTHATREADSLIKEPLAINTEXTMOSTOFTHETIMETHISTAKESLESSTHANASECONDWHICHMAKESITHANDYFORCAPTURETHEFLAGCHALLENGESPUZZLEHUNTSANDFORANYONEWHOSTUMBLESACROSSASTRANGESTRINGINALOGFILEX",
        squares: [
            "ANCHORBDEFGIKLMPQSTUVWXYZ",
            "VOYAGEBCDFHIKLMNPQRSTUWXZ",
        ],
        keywords: Some("ANCHOR VOYAGE"),
        layout: "horizontal",
    };

    /// 300 letters of Pride and Prejudice (chapter 1), encrypted with two random squares.
    const PRIDE: Vector = Vector {
        ciphertext: "ITHVSXMMLXRYIVFTZTTKGTNQZUWLXZBSVRHAQXSISPLEHHSUNPXENVZVHIZUXRGOXKXWIXRYKIHFQNEICUANQMXRYMOFHOBCLVRLITTLOZZUWNLXFVOVVUSPZIICMVGCFENINRAMANHHGGXINHHVEWHCLCSHFTRGGANEIGHBOUMXXUVRIOSTMMLXHVZIBCTKEWOSVWSHMSIUZKZIERMSNIUXOUZKRGPSAMRZMVSTHALXEIAVKPSILFMCQRSTMSIMBADCRQPROPFTDNFEZIMEKPXIHMLXFTFELXEIHLNMBALC",
        plaintext: "ITISATRUTHUNIVERSALLYACKNOWLEDGEDTHATASINGLEMANINPOSSESSIONOFAGOODFORTUNEMUSTBEINWANTOFAWIFEHOWEVERLITTLEKNOWNTHEFEELINGSORVIEWSOFSUCHAMANMAYBEONHISFIRSTENTERINGANEIGHBOURHOODTHISTRUTHISSOWELLFIXEDINTHEMINDSOFTHESURROUNDINGFAMILIESTHATHEISCONSIDEREDASTHERIGHTFULPROPERTYOFSOMEONEOROTHEROFTHEIRDAUGHTE",
        squares: [
            "HIRUMZSACNGYWPBXEKFOQVTDL",
            "BGNYPATXRHOIMWUDZLQKSVCFE",
        ],
        keywords: None,
        layout: "vertical",
    };

    /// The same, with two others side by side.
    const PRIDE_SIDE_BY_SIDE: Vector = Vector {
        ciphertext: "TIQVRIROBFKYWATQEDBSSKNFONZQTBEGULOZQOMDGNQSSDKDDMACESEMQHONOOEUUFOFRTKYFQOYBTFXGLMVQFOONXOROHSQSALRTIBRFBONNWBFFEQQFDGNENVRQASWITRDZFMAMVSDZPQBHNQVKOECQRDLTQFVEKOSWHHIUOLFAFULKZRLROBFQVENSQBSKOAQIDDLOANDDNENDTOARDRRUODNFVMPMABAQARLOZBFFXVDICMDASERADRLOAMOLUFTHGTGUCTQWCITENSSICQBEFBFTQITBFFXRFRZLUQR",
        plaintext: "ITISATRUTHUNIVERSALLYACKNOWLEDGEDTHATASINGLEMANINPOSSESSIONOFAGOODFORTUNEMUSTBEINWANTOFAWIFEHOWEVERLITTLEKNOWNTHEFEELINGSORVIEWSOFSUCHAMANMAYBEONHISFIRSTENTERINGANEIGHBOURHOODTHISTRUTHISSOWELLFIXEDINTHEMINDSOFTHESURROUNDINGFAMILIESTHATHEISCONSIDEREDASTHERIGHTFULPROPERTYOFSOMEONEOROTHEROFTHEIRDAUGHTE",
        squares: [
            "NFUHBSRGAQLTPIEDOKZXMCYVW",
            "HKGDOLMVREBFWTQXICUAZNYPS",
        ],
        keywords: None,
        layout: "horizontal",
    };

    const VECTORS: [Vector; 10] = [
        ISSUE,
        SIDE_BY_SIDE,
        TEXTBOOK,
        COMMON,
        SAME_KEYWORD,
        DICTIONARY,
        REVERSED,
        CIPHEY,
        PRIDE,
        PRIDE_SIDE_BY_SIDE,
    ];

    impl Vector {
        /// The letter that the squares don't have.
        fn missing(&self) -> Missing {
            let has_j = self.squares[0].contains('J');
            [Missing::J, Missing::Q][usize::from(has_j)]
        }

        /// How the squares are placed.
        fn layout(&self) -> Layout {
            let words: Vec<&str> = self.layout.split(", ").collect();
            Layout::from_words(&words).unwrap()
        }

        /// The ciphertext as numbers.
        fn letters(&self) -> Vec<u8> {
            self.ciphertext.bytes().map(|byte| byte - b'A').collect()
        }
    }

    /// Encrypts `text` the way the cipher is described: by the rows and columns of the squares as
    /// they are written.
    fn encrypt(text: &str, vector: &Vector) -> String {
        let layout = vector.layout();
        let mut ciphertext = String::new();
        for pair in text.as_bytes().chunks(2) {
            let [(row, column), (other_row, other_column)] = [0, 1].map(|side| {
                let cell = vector.squares[side].find(char::from(pair[side])).unwrap();
                (cell / 5, cell % 5)
            });
            let letter = |side: usize, row: usize, column: usize| {
                char::from(vector.squares[side].as_bytes()[row * 5 + column])
            };
            let mut corners = if layout.horizontal {
                [letter(1, row, other_column), letter(0, other_row, column)]
            } else {
                [letter(0, row, other_column), letter(1, other_row, column)]
            };
            if layout.reversed {
                corners.reverse();
            }
            ciphertext.extend(corners);
        }
        ciphertext
    }

    /// Cracks `text` with the Athena checker, as the search does.
    fn crack(text: &str) -> CrackResult {
        let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<TwoSquareDecoder>::new().crack(text, &checker)
    }

    /// Asserts that `text` is cracked and returns the key.
    #[track_caller]
    fn assert_cracked(text: &str, vector: &Vector) -> String {
        let result = crack(text);
        assert!(result.success, "{result:?}");
        assert_eq!(result.unencrypted_text.unwrap(), [vector.plaintext]);
        let key = result.key.unwrap();
        if let Some(keywords) = vector.keywords {
            assert_eq!(key, format!("{keywords}, {}", vector.layout));
        }
        key
    }

    #[test]
    fn vectors_match_their_squares() {
        for vector in VECTORS {
            assert_eq!(encrypt(vector.plaintext, &vector), vector.ciphertext);
            let layout = Some(vector.layout());
            let decrypted = decrypt_with_keywords(vector.ciphertext, vector.squares, layout);
            assert_eq!(decrypted[0].0, vector.plaintext);
        }
    }

    #[test]
    fn every_pair_of_letters_decrypts_in_every_layout() {
        for (layout, name) in Layout::ALL {
            let vector = Vector {
                layout: name,
                ..ISSUE
            };
            assert_eq!(vector.layout(), layout);
            let alphabet = Missing::Q
                .alphabet()
                .map(|letter| char::from(b'A' + letter));
            let pairs: String = alphabet
                .iter()
                .flat_map(|&a| alphabet.iter().flat_map(move |&b| [a, b]))
                .collect();
            let ciphertext = encrypt(&pairs, &vector);
            let decrypted = decrypt_with_keywords(&ciphertext, vector.squares, Some(layout));
            assert_eq!(decrypted.len(), 1);
            assert_eq!(decrypted[0].0, pairs, "{name}");
        }
    }

    #[test]
    fn cracks_keywords() {
        for vector in VECTORS.iter().filter(|vector| vector.keywords.is_some()) {
            assert_cracked(vector.ciphertext, vector);
        }
    }

    #[test]
    fn cracks_random_squares() {
        for vector in [PRIDE, PRIDE_SIDE_BY_SIDE] {
            // The squares that it reports are another way to write the same key
            let key = assert_cracked(vector.ciphertext, &vector);
            let (squares, layout) = key.split_once(", ").unwrap();
            assert_eq!(layout, vector.layout);
            let squares: Vec<&str> = squares.split(' ').collect();
            let decrypted = decrypt_with_keywords(
                vector.ciphertext,
                [squares[0], squares[1]],
                Some(vector.layout()),
            );
            assert_eq!(decrypted[0].0, vector.plaintext);
        }
    }

    #[test]
    fn cracks_groups_and_lower_case() {
        for (length, vector) in [(2, ISSUE), (5, COMMON)] {
            let mut groups = String::new();
            for (i, letter) in vector.ciphertext.chars().enumerate() {
                if i > 0 && i % length == 0 {
                    groups.push(' ');
                }
                groups.push(letter);
            }
            assert_cracked(&groups, &vector);
            assert_cracked(&groups.to_lowercase().replace(' ', "\n"), &vector);
        }
    }

    #[test]
    fn finds_nothing_in_other_texts() {
        for text in [
            "",
            "   ",
            "😀😀😀😀😀😀😀😀😀😀",
            "hello world",
            "The quick brown fox jumps over the lazy dog",
            "HEDLXWSDJYANHOTK",    // too short
            "HEDLXWSDJYANHOTKDGH", // an odd number of letters
            "HEDLXWSDJYANHOTKDQ",  // both J and Q
            "HEDLXWSDJY4NHOTKDG",  // a digit
            "FYGMKYHOBXMFKKKIMD",  // four-square
            "JDHUJDHONBTLFIFTSTNBJURDLHRNNFENFBSTKNFNIPEKEPADBDPOADJMVNFNHOCUGA", // four-square
            "ZGROZBMOVKEIPMOLYRAFLYQMOMBVDM", // Playfair
            "TNMHKSARSEBCAKVKBCCUWDAEGBAIQA", // Playfair with TEST, nearly TEST twice
            "PLBDBGFAPUILDMMLDCARKFMRHDCUBDKHIY", // Playfair with DARKNESS
            "XQKZXQKZXQKZXQKZXQKZXQKZXQKZXQKZXQKZXQKZXQKZ", // the same pairs again and again
            DICTIONARY.plaintext,
            PRIDE.plaintext,
        ] {
            let result = crack(text);
            assert!(!result.success, "{text:?}: {result:?}");
            assert_eq!(result.unencrypted_text, None, "{text:?}");
            assert_eq!(result.key, None, "{text:?}");
        }
    }

    #[test]
    fn wikipedias_keywords_need_the_checker() {
        let letters = ISSUE.letters();
        let solution = solve(&letters, |text| text == ISSUE.plaintext).unwrap();
        assert_eq!(solution.key, "EXAMPLE KEYWORD, vertical");
        assert!(!solution.reads_as_english(1));
        assert_eq!(solve(&letters, |_| false), None);
    }

    #[test]
    fn sieve_keeps_the_pairs_with_likely_digraphs() {
        let pairs = DICTIONARY.layout().pairs(&DICTIONARY.letters());
        let words = common_keywords().take(40);
        let squares = Square::list(words, DICTIONARY.missing(), DICTIONARY.layout());
        let list = Vec::from_iter(&squares);
        let [digraph_costs, _] = &*DIGRAPH_COSTS;
        let mut expected = Vec::new();
        for first in &list {
            for second in &list {
                let letters: Vec<u8> = pairs[..SIEVE_PAIRS]
                    .iter()
                    .flat_map(|&pair| split(decrypt(pair, [first, second])))
                    .collect();
                let cost: u16 = letters
                    .windows(2)
                    .map(|two| digraph_costs[usize::from(two[0])][usize::from(two[1])])
                    .sum();
                if cost <= COMMON_SIEVE_COST {
                    expected.push((first.word, second.word));
                }
            }
        }
        assert!((100..500).contains(&expected.len()), "{}", expected.len());
        let mut kept = Vec::new();
        sieve(
            &pairs,
            digraph_costs,
            COMMON_SIEVE_COST,
            [&list, &list],
            |a, b| {
                kept.push((a.word, b.word));
            },
        );
        assert_eq!(kept, expected);
    }

    #[test]
    fn the_right_keywords_rank_high() {
        for vector in [DICTIONARY, REVERSED, CIPHEY] {
            let (letters, missing) = (vector.letters(), vector.missing());
            let ranking = Ranking::new(&letters, missing, vector.layout());
            let keywords: Vec<&str> = vector.keywords.unwrap().split(' ').collect();
            for (squares, keyword) in ranking.squares.iter().zip(keywords) {
                let rank = squares.iter().position(|square| square.word == keyword);
                assert!(rank.is_some_and(|rank| rank < 1_000), "{keyword}: {rank:?}");
            }
            let scored = letters.len().min(KEYWORD_SEARCH_LETTERS) as f64;
            assert!(ranking.likelihood >= MIN_LIKELIHOOD + MIN_LIKELIHOOD_PER_LETTER * scored);
        }
    }

    #[test]
    fn transparent_pairs_tell_the_order_and_the_cipher() {
        let transparency = |ciphertext: &str, horizontal| {
            let letters: Vec<u8> = ciphertext.bytes().map(|byte| byte - b'A').collect();
            transparency(&Layout::new(horizontal, false).pairs(&letters))
        };
        for vector in [PRIDE, PRIDE_SIDE_BY_SIDE, CIPHEY] {
            let horizontal = vector.layout().horizontal;
            let right = transparency(vector.ciphertext, horizontal);
            assert!(right >= MIN_TRANSPARENCY, "{right}");
            assert!(right > transparency(vector.ciphertext, !horizontal));
        }
        // Four-square, from benches/data/e2e/corpus-v1.tsv
        let four_square = "RBPLSGFKRPHQAMFOABXSSPSOALRQSIVNDQMOHXNYZKSURBCIDNFYWWNQKKTENEHEXSXKNQSQFYNKMPQSXLIQSIDMFYHUSGTWERXZKRNYOYMGSSRBACCQSISUGBRBPLSDKPCIFGTERPPNSINYSPSOALOBLINKMQBPPOGOFEQVDQCHKQASIIRBPLPFXSRBMCNAAFMQFYGEAACIASAFPWZKKYTEUEEYTEFMKKLWBNXFGBDHYNFYSXNOUERPMSMULYKY";
        assert!(can_anneal(&parse(four_square, MIN_CHI_SQUARED).unwrap()));
        for horizontal in [false, true] {
            assert!(transparency(four_square, horizontal) < MIN_TRANSPARENCY);
        }
    }

    #[test]
    fn swaps_update_the_cost() {
        let pairs = PRIDE.layout().pairs(&PRIDE.letters());
        let mut rng = Rng::new(1);
        let squares = random_squares(Missing::J, &mut rng);
        let mut annealer = Annealer::new(&pairs, squares);
        for i in 0..200 {
            let letters = [annealer.squares[i % 2].letters[i % 25], (i % 9) as u8];
            // Every other swap is kept
            let allowance = [f64::INFINITY, f64::NEG_INFINITY][i / 2 % 2];
            annealer.try_swap(i % 2, letters, allowance);
            let fresh = Annealer::new(&pairs, annealer.squares.clone());
            assert_eq!(annealer.text, fresh.text);
            assert_eq!(annealer.costs, fresh.costs);
            assert_eq!(annealer.cost, fresh.cost);
            let whole = cost(&pairs, annealer.squares.each_ref(), u32::MAX);
            assert_eq!(
                Some(annealer.cost + pairs_cost(annealer.text[148], annealer.text[149])),
                whole
            );
        }
    }

    #[test]
    fn squares_are_written_as_their_keywords_make_them() {
        for vector in [DICTIONARY, CIPHEY] {
            let (missing, layout) = (vector.missing(), vector.layout());
            // Five other orders of the rows, and the same order of the columns in both squares
            let shuffled = vector.squares.map(|letters| {
                let mut cells = Square::of_keyword(letters, missing, layout).cells;
                for cell in &mut cells {
                    *cell = [3, 0, 4, 1, 2][usize::from(*cell / 5) % 5] * 5 + (*cell % 5 + 2) % 5;
                }
                Square::new(cells, missing)
            });
            assert_eq!(tidy(&shuffled, layout), vector.squares);
        }
    }

    #[test]
    fn is_registered_once_and_before_the_other_classical_ciphers() {
        let found = get_decoder_by_name("Two-square").components;
        assert_eq!(found.len(), 1);
        assert!(!found[0].get_tags().contains(&"decoder"));

        let all = get_all_decoders().components;
        let names: Vec<&str> = all.iter().map(|decoder| decoder.get_name()).collect();
        let position = |name| names.iter().position(|other| *other == name).unwrap();
        for other in ["Hill", "Playfair", "Vigenere"] {
            assert!(position("Two-square") < position(other), "{other}");
        }
    }
}
