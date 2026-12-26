//! Find the words hidden in a word search: a grid of letters with words in straight lines, in
//! any of the eight directions.
//!
//! ```text
//! GIASFCLFUBREHBER
//! NPBCUWCJJCSOEMER
//! IWLSNOTELEKSTMYY     SPRING, upwards in the first column
//! RLXEPMONSTERMPTO     SKELETONS, backwards in the third row
//! PMDITMIEMAIOJHIT     MONSTER and CIGARS, forwards
//! SCIGARSUXRCOCDCW
//! ```
//!
//! The answer is the words with spaces between them, in the order in which their first cells are
//! met when the grid is read like a page. The key is the number of columns.
//!
//! # The grid
//!
//! Rows on lines of their own give the grid. Without them (`GIASFCLFUBREHBERNPBC...`, or rows with
//! spaces in between) every rectangle with that many letters is tried that is at most
//! [`MAX_RATIO`] times as long as it is wide. Spaces between the letters don't matter. If all words
//! are in rows, they are the same in grids of several widths, and the key may be another one.
//!
//! # Which words count
//!
//! Every grid is full of short words that nobody hid: the one above has `CITY`, `RATE`, `HERB` and
//! `CASE` in it. So for each length of word the decoder works out how many a grid of random letters
//! has, of the same size and with the same letters, and only believes a length if the grid has
//! [many more](MAX_CHANCE_SHARE). That usually leaves words of five or six letters and up, and
//! shorter ones in a small grid or if there are a lot of them.
//!
//! The words come from `src/storage/ngrams/english_words.txt`, the modern words that the T9 decoder
//! adds to it and `english_word_pairs.txt`, 15,000 of them. Once they have shown that a text is a word search, the bigger list of the English checker
//! is used to complete the answer.
//!
//! # What isn't a word search
//!
//! The search runs every decoder on everything that the others make, and most of that is letters.
//!
//! * All words together have to be far more than chance ([`MIN_EVIDENCE`]).
//! * They have to go in at least two of the eight directions, with
//!   [enough of them in each](MIN_EVIDENCE_PER_DIRECTION). Text that is partly English has its words
//!   in one. A puzzle that only has words from left to right isn't found.
//! * The grid may not [look like a text](Grid::text_likeness): a sentence without spaces, or one
//!   that a transposition wrote in columns. Other decoders read those.
//! * Repeated patterns make the same words over and over, and are left out.
//!
//! Measured on 2,400 made-up puzzles of 10 by 10 to 20 by 20 letters without line breaks: 99% had
//! an answer. The answers have 96% of the hidden words of 6 letters or more in them, one in five
//! of those with 5 letters, none with 4, and 7% of the words in them are chance. Of 8,000 texts
//! each of random letters, English, and English behind Caesar, Vigenère, a substitution or a
//! columnar transposition none had an answer. Of as many sentences written in columns 16 had one,
//! and with every other row backwards 46.

use super::crack_results::CrackResult;
use super::evidence::repetition_per_letter;
use super::interface::{Crack, Decoder};
use super::t9_decoder::listed_words;
use crate::checkers::english::is_word;
use crate::checkers::CheckerTypes;
use crate::storage::ngrams::LetterRun;
use log::trace;
use once_cell::sync::Lazy;
use std::collections::HashSet;
use std::ops::Range;

/// The shortest words that are looked for.
const MIN_WORD: usize = 4;

/// The longest words that are looked for.
const MAX_WORD: usize = 15;

/// The fewest rows and columns: a shorter side has no room for a word.
const MIN_SIDE: usize = MIN_WORD;

/// The most letters, a grid of 50 by 50.
const MAX_LETTERS: usize = 2_500;

/// How many times as long as wide a grid is at most, if the text doesn't say where its rows end.
const MAX_RATIO: usize = 4;

/// Words of one length are kept if at most this share of them is likely to be there by chance.
const MAX_CHANCE_SHARE: f64 = 0.2;

/// How much likelier than chance the words have to be, as a power of ten. The number of grids
/// that were tried is taken off.
const MIN_EVIDENCE: f64 = 5.0;

/// How much likelier than chance the words in each of two directions have to be by themselves.
const MIN_EVIDENCE_PER_DIRECTION: f64 = 1.5;

/// How much a grid may [look like a text](Grid::text_likeness).
const MAX_TEXT_LIKENESS: f64 = 0.75;

/// The [evidence for English](most_english) between the words that counts as much as if all letters
/// were in words.
const ENGLISH_LIKE_WORDS: f64 = 10.0;

/// The most [`repetition_per_letter`]. Writing has up to 0.31, and patterns have 0.6 or more.
const MAX_REPETITION: f64 = 0.45;

/// The shortest words of the English checker's list that complete an answer. Many of its shorter
/// ones are rare (`GICS`, `ETON`).
const MIN_LISTED_WORD: usize = 6;

/// How many times as many words of 6, 7, 8... letters the English checker's list has as [`WORDS`],
/// rounded up. It can't be counted here.
const LISTED_PER_WORD: [f64; MAX_WORD - MIN_LISTED_WORD + 1] =
    [4.0, 5.0, 6.0, 8.0, 10.0, 13.0, 17.0, 25.0, 32.0, 58.0];

/// The directions, as rows and columns per step. Two in a row are the same axis there and back.
const DIRECTIONS: [(isize, isize); 8] = [
    (0, 1),
    (0, -1),
    (1, 0),
    (-1, 0),
    (1, 1),
    (-1, -1),
    (1, -1),
    (-1, 1),
];

/// How many runs of [`MIN_WORD`] letters there are.
const STARTS: usize = 26usize.pow(MIN_WORD as u32);

/// The words that the decoder knows, as letters from 0 to 25.
struct Words {
    /// All of them.
    all: HashSet<Vec<u8>>,
    /// Whether a word starts with these [`MIN_WORD`] letters, by [`start_index`].
    starts: Vec<bool>,
}

/// The [`listed_words`] and those of `english_word_pairs.txt` with [`MIN_WORD`] to [`MAX_WORD`]
/// letters.
static WORDS: Lazy<Words> = Lazy::new(|| {
    let pairs = include_str!("../storage/ngrams/english_word_pairs.txt").lines();
    let mut words = Words {
        all: HashSet::with_capacity(16_000),
        starts: vec![false; STARTS],
    };
    // The second file has the words that often follow each word in the same line
    for word in listed_words().chain(pairs.filter_map(|line| line.split(' ').next())) {
        let is_word = word.bytes().all(|b| b.is_ascii_alphabetic());
        if is_word && (MIN_WORD..=MAX_WORD).contains(&word.len()) {
            let letters: Vec<u8> = word.bytes().map(letter_index).collect();
            words.starts[start_index(&letters)] = true;
            words.all.insert(letters);
        }
    }
    words
});

/// 0 for `a`/`A` to 25 for `z`/`Z`. Only call it on ASCII letters.
fn letter_index(letter: u8) -> u8 {
    letter.to_ascii_uppercase() - b'A'
}

/// The index of the first [`MIN_WORD`] letters of `letters`.
fn start_index(letters: &[u8]) -> usize {
    letters[..MIN_WORD]
        .iter()
        .fold(0, |index, &letter| index * 26 + usize::from(letter))
}

/// The word search decoder, call:
/// `let word_search_decoder = Decoder::<WordSearchDecoder>::new()` to create a new instance
/// And then call:
/// `result = word_search_decoder.crack(input, &checker)` to find the hidden words
/// The struct generated by new() comes from interface.rs
/// ```
/// use ciphey::decoders::word_search_decoder::WordSearchDecoder;
/// use ciphey::decoders::interface::{Crack, Decoder};
/// use ciphey::checkers::{athena::Athena, CheckerTypes, checker_type::{Check, Checker}};
///
/// let word_search_decoder = Decoder::<WordSearchDecoder>::new();
/// let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
///
/// let grid = "GIASFCLFUBREHBERNPBCUWCJJCSOEMERIWLSNOTELEKSTMYY\
///             RLXEPMONSTERMPTOPMDITMIEMAIOJHITSCIGARSUXRCOCDCW";
/// let result = word_search_decoder.crack(grid, &checker);
/// assert!(result.success);
/// assert_eq!(result.unencrypted_text.unwrap()[0], "SPRING SKELETONS MONSTER CIGARS");
/// assert_eq!(result.key.unwrap(), "columns=16");
/// ```
pub struct WordSearchDecoder;

impl Crack for Decoder<WordSearchDecoder> {
    fn new() -> Decoder<WordSearchDecoder> {
        Decoder {
            name: "Word search",
            description: "A grid of letters with words hidden in it in straight lines: across, down or diagonally, forwards or backwards. The English words that are too long or too many to be there by chance are listed. The rows can be on lines of their own or run together.",
            link: "https://en.wikipedia.org/wiki/Word_search",
            tags: vec!["word_search", "puzzle", "grid", "steganography"],
            // Rare outside puzzles
            popularity: 0.3,
            phantom: std::marker::PhantomData,
        }
    }

    /// Looks for hidden words in `text`. They are the only element of `unencrypted_text`, which is
    /// `None` if `text` isn't a word search.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying word search with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());
        if let Some((words, columns)) = solve(text) {
            results.update_checker(&checker.check(&words));
            results.key = Some(format!("columns={columns}"));
            results.unencrypted_text = Some(vec![words]);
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

/// The words hidden in `text`, with spaces between them and in its case, and the number of columns
/// of its grid.
fn solve(text: &str) -> Option<(String, usize)> {
    let (letters, widths) = parse(text)?;
    let tried = (widths.len() as f64).log10();
    // Patterns have thousands of words, which take long to compare. Most texts don't get that far.
    let is_pattern = Lazy::new(|| repetition_per_letter(text) > MAX_REPETITION);
    let mut best: Option<(f64, usize)> = None;
    for &columns in &widths {
        let grid = Grid::new(&letters, columns);
        let hits = grid.find(MIN_WORD, |word| WORDS.all.contains(word));
        // Counting what chance does takes longer than all the rest
        if hits.iter().all(|hit| hit.direction == hits[0].direction) {
            continue;
        }
        if *is_pattern {
            return None;
        }
        let evidence = grid.evidence(without_parts(hits)) - tried;
        if evidence >= MIN_EVIDENCE && best.is_none_or(|(most, _)| evidence > most) {
            best = Some((evidence, columns));
        }
    }
    let (_, columns) = best?;
    let is_text =
        |&columns: &usize| Grid::new(&letters, columns).text_likeness() > MAX_TEXT_LIKENESS;
    if widths.iter().any(is_text) {
        return None;
    }
    let is_lower = text.trim_start().starts_with(|c: char| c.is_lowercase());
    let first = if is_lower { b'a' } else { b'A' };
    let words: Vec<String> = Grid::new(&letters, columns)
        .hidden_words()
        .iter()
        .map(|hit| hit.word.iter().map(|&l| char::from(first + l)).collect())
        .collect();
    Some((words.join(" "), columns))
}

/// The letters of `text`, from 0 to 25, and how many columns their grid can have. `None` if it
/// can't be a word search: anything else than ASCII letters in one case and whitespace, or no
/// rectangle.
fn parse(text: &str) -> Option<(Vec<u8>, Vec<usize>)> {
    let mut letters = Vec::new();
    let (mut upper, mut lower) = (false, false);
    for c in text.chars() {
        if c.is_whitespace() {
            continue;
        }
        if !c.is_ascii_alphabetic() || letters.len() == MAX_LETTERS {
            return None;
        }
        upper |= c.is_ascii_uppercase();
        lower |= c.is_ascii_lowercase();
        if upper && lower {
            return None;
        }
        letters.push(letter_index(c as u8));
    }
    let count = letters.len();
    if count < MIN_SIDE * MIN_SIDE {
        return None;
    }

    let rows: Vec<usize> = text
        .lines()
        .map(|line| line.chars().filter(|c| !c.is_whitespace()).count())
        .filter(|&length| length > 0)
        .collect();
    let columns = rows[0];
    let widths = if rows.len() >= MIN_SIDE
        && columns >= MIN_SIDE
        && rows.iter().all(|&length| length == columns)
    {
        vec![columns]
    } else {
        (MIN_SIDE..=count / MIN_SIDE)
            .filter(|&columns| count.is_multiple_of(columns))
            .filter(|&columns| {
                let rows = count / columns;
                columns <= rows * MAX_RATIO && rows <= columns * MAX_RATIO
            })
            .collect()
    };
    (!widths.is_empty()).then_some((letters, widths))
}

/// A word in a grid.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Hit {
    /// Its letters, from 0 to 25.
    word: Vec<u8>,
    /// The index of its direction in [`DIRECTIONS`].
    direction: usize,
    /// The indices of its cells, in ascending order.
    cells: Vec<usize>,
}

impl Hit {
    /// How many cells it shares with `other`, 0 if that is on another axis.
    fn shared_cells(&self, other: &Hit) -> usize {
        if self.direction / 2 != other.direction / 2 {
            return 0;
        }
        let is_shared = |cell: &&usize| other.cells.binary_search(cell).is_ok();
        self.cells.iter().filter(is_shared).count()
    }
}

/// How many words of each length to expect by chance.
type Chance = [f64; MAX_WORD + 1];

/// The letters of a text, written in rows.
struct Grid<'a> {
    /// The letters, from 0 to 25.
    letters: &'a [u8],
    /// How many rows there are.
    rows: usize,
    /// How many columns there are.
    columns: usize,
}

impl Grid<'_> {
    /// The grid of `letters` with this many columns, a divisor of their number.
    fn new(letters: &[u8], columns: usize) -> Grid<'_> {
        Grid {
            letters,
            rows: letters.len() / columns,
            columns,
        }
    }

    /// The straight lines from edge to edge in this direction, as the indices of their cells.
    fn lines(&self, (down, right): (isize, isize)) -> impl Iterator<Item = Vec<usize>> + '_ {
        let cell = move |row: usize, column: usize| {
            (row < self.rows && column < self.columns).then_some((row, column))
        };
        let step = move |(row, column): (usize, usize), down: isize, right: isize| {
            cell(
                row.checked_add_signed(down)?,
                column.checked_add_signed(right)?,
            )
        };
        (0..self.letters.len())
            .map(|index| (index / self.columns, index % self.columns))
            // A line starts where there is no cell before
            .filter(move |&start| step(start, -down, -right).is_none())
            .map(move |start| {
                std::iter::successors(Some(start), |&here| step(here, down, right))
                    .map(|(row, column)| row * self.columns + column)
                    .collect()
            })
    }

    /// Every run of `shortest` to [`MAX_WORD`] letters that `is_word` accepts, in all directions.
    fn find(&self, shortest: usize, is_word: impl Fn(&[u8]) -> bool) -> Vec<Hit> {
        let starts = &WORDS.starts;
        // The words of the English checker's list may start with other letters
        let all_starts = shortest > MIN_WORD;
        let mut hits = Vec::new();
        for (index, &direction) in DIRECTIONS.iter().enumerate() {
            if self.places(index, shortest) == 0 {
                continue;
            }
            for line in self.lines(direction) {
                let letters: Vec<u8> = line.iter().map(|&cell| self.letters[cell]).collect();
                for start in 0..(letters.len() + 1).saturating_sub(shortest) {
                    if !all_starts && !starts[start_index(&letters[start..])] {
                        continue;
                    }
                    for end in start + shortest..=letters.len().min(start + MAX_WORD) {
                        if is_word(&letters[start..end]) {
                            let mut cells = line[start..end].to_vec();
                            cells.sort_unstable();
                            hits.push(Hit {
                                word: letters[start..end].to_vec(),
                                direction: index,
                                cells,
                            });
                        }
                    }
                }
            }
        }
        hits
    }

    /// The share that each letter of the alphabet has of the letters.
    fn frequencies(&self) -> [f64; 26] {
        let mut frequencies = [0.0; 26];
        for &letter in self.letters {
            frequencies[usize::from(letter)] += 1.0 / self.letters.len() as f64;
        }
        frequencies
    }

    /// How many of the [`WORDS`] of each length start in a cell and go in one direction by chance,
    /// if there is room for them and the letters are as frequent as in this grid.
    fn chance_per_place(&self) -> Chance {
        let frequencies = self.frequencies();
        let mut chance = [0.0; MAX_WORD + 1];
        for word in &WORDS.all {
            chance[word.len()] += word
                .iter()
                .map(|&letter| frequencies[usize::from(letter)])
                .product::<f64>();
        }
        chance
    }

    /// How many places a word of `length` letters has in the direction with this index.
    fn places(&self, direction: usize, length: usize) -> usize {
        let (down, right) = DIRECTIONS[direction];
        let room = |cells: usize, step: isize| match step {
            0 => cells,
            _ => (cells + 1).saturating_sub(length),
        };
        room(self.rows, down) * room(self.columns, right)
    }

    /// How much likelier it is that somebody hid the words of `hits` than that they are there by
    /// chance, as a power of ten. Nothing if they don't go in two directions.
    fn evidence(&self, hits: Vec<Hit>) -> f64 {
        let per_place = self.chance_per_place();
        let all = 0..DIRECTIONS.len();
        let hits = more_than_chance(hits, &self.chance(&per_place, all.clone()));
        let directions = all.clone().filter(|&direction| {
            let hits = hits.iter().filter(|hit| hit.direction == direction);
            let chance = self.chance(&per_place, direction..direction + 1);
            evidence(hits, &chance) >= MIN_EVIDENCE_PER_DIRECTION
        });
        if directions.count() < 2 {
            return 0.0;
        }
        evidence(hits.iter(), &self.chance(&per_place, all))
    }

    /// How many words of each length to expect in these directions if there are so many
    /// `per_place`.
    fn chance(&self, per_place: &Chance, directions: Range<usize>) -> Chance {
        std::array::from_fn(|length| {
            let places = directions.clone().map(|d| self.places(d, length));
            per_place[length] * places.sum::<usize>() as f64
        })
    }

    /// How much the grid looks like a text if it is read along its rows, columns or diagonals, all
    /// lines in the same direction or every other one backwards. For each reading it is the share
    /// of the letters that are in words, and more if what is left between them, where a text has its
    /// short words, is [English](most_english) as well.
    fn text_likeness(&self) -> f64 {
        let frequencies = self.frequencies();
        let mut most = 0.0f64;
        for &direction in DIRECTIONS.iter().step_by(2) {
            for turns in [false, true] {
                let mut reading = Vec::with_capacity(self.letters.len());
                for (index, mut line) in self.lines(direction).enumerate() {
                    if turns && index % 2 == 1 {
                        line.reverse();
                    }
                    reading.extend(line.into_iter().map(|cell| self.letters[cell]));
                }
                let mut is_covered = vec![false; reading.len()];
                let row = Grid::new(&reading, reading.len());
                for hit in row.find(MIN_WORD, |word| WORDS.all.contains(word)) {
                    for cell in hit.cells {
                        is_covered[cell] = true;
                    }
                }
                let leftover = reading.iter().zip(&is_covered);
                let mut leftover: Vec<u8> = leftover
                    .filter(|(_, &is_covered)| !is_covered)
                    .map(|(&letter, _)| letter)
                    .collect();
                let covered = 1.0 - leftover.len() as f64 / reading.len() as f64;
                let forwards = most_english(&leftover, &frequencies);
                leftover.reverse();
                let english = forwards.max(most_english(&leftover, &frequencies));
                most = most.max(covered + english / ENGLISH_LIKE_WORDS);
            }
        }
        most
    }

    /// The hidden words, in the order of their first cells, each once.
    fn hidden_words(&self) -> Vec<Hit> {
        let mut chance = self.chance(&self.chance_per_place(), 0..DIRECTIONS.len());
        let known = without_parts(self.find(MIN_WORD, |word| WORDS.all.contains(word)));
        let mut listed = self.find(MIN_LISTED_WORD, |word| {
            let word: String = word.iter().map(|&l| char::from(b'a' + l)).collect();
            is_word(&word)
        });
        // `FLUTER` is `FLUTE` and the letter behind it
        listed.retain(|hit| {
            let mut shorter = known
                .iter()
                .filter(|w| w.cells.len() + 1 == hit.cells.len());
            !shorter.any(|word| word.shared_cells(hit) == word.cells.len())
        });
        let mut hits = more_than_chance(known, &chance);
        for (chance, more) in chance[MIN_LISTED_WORD..].iter_mut().zip(LISTED_PER_WORD) {
            *chance *= more;
        }
        hits.extend(more_than_chance(without_parts(listed), &chance));
        let mut hits = without_parts(hits);
        hits.sort_by_key(|hit| (hit.cells[0], hit.direction));
        let mut seen = HashSet::new();
        hits.retain(|hit| seen.insert(hit.word.clone()));
        hits
    }
}

/// How much likelier the most English run of `letters` is in English than as letters with these
/// `frequencies` in any order, as a power of ten.
fn most_english(letters: &[u8], frequencies: &[f64; 26]) -> f64 {
    let mut run = LetterRun::default();
    let (mut most, mut here) = (0.0f64, 0.0f64);
    for &letter in letters {
        let by_chance = frequencies[usize::from(letter)].log10();
        here = (here + run.push(b'a' + letter) - by_chance).max(0.0);
        most = most.max(here);
    }
    most
}

/// `hits` without those that have half of their cells or more in a longer one on the same line:
/// `CIGAR` and `GARS` in `CIGARS`, and `TERM` where `MONSTER` has an M behind it.
fn without_parts(mut hits: Vec<Hit>) -> Vec<Hit> {
    hits.sort_by_key(|hit| std::cmp::Reverse(hit.cells.len()));
    let mut kept: Vec<Hit> = Vec::new();
    for hit in hits {
        let is_part = kept
            .iter()
            .any(|longer| hit.shared_cells(longer) * 2 >= hit.cells.len());
        if !is_part {
            kept.push(hit);
        }
    }
    kept
}

/// How many different words of each length `hits` has.
fn count_by_length<'a>(hits: impl Iterator<Item = &'a Hit>) -> [usize; MAX_WORD + 1] {
    let words: HashSet<&[u8]> = hits.map(|hit| hit.word.as_slice()).collect();
    let mut counts = [0; MAX_WORD + 1];
    for word in words {
        counts[word.len()] += 1;
    }
    counts
}

/// The `hits` of the lengths of which there are many more than by `chance`.
fn more_than_chance(mut hits: Vec<Hit>, chance: &Chance) -> Vec<Hit> {
    let counts = count_by_length(hits.iter());
    hits.retain(|hit| {
        let length = hit.word.len();
        chance[length] <= MAX_CHANCE_SHARE * counts[length] as f64
    });
    hits
}

/// How much likelier the words in `hits` are to be hidden than to be there by `chance`, as a power
/// of ten: for each length, one over the probability of so many words in a Poisson distribution.
fn evidence<'a>(hits: impl Iterator<Item = &'a Hit>, chance: &Chance) -> f64 {
    let counts = count_by_length(hits);
    let words = counts.iter().zip(chance).filter(|(&count, _)| count > 0);
    words
        .map(|(&count, &chance)| {
            (1..=count)
                .map(|n| (n as f64 / chance).log10())
                .sum::<f64>()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkers::athena::Athena;
    use crate::checkers::checker_type::{Check, Checker};

    /// Sent to Ciphey's Discord bot in one line: 6 rows of 16 letters
    const GRID: &str = "GIASFCLFUBREHBER\n\
                        NPBCUWCJJCSOEMER\n\
                        IWLSNOTELEKSTMYY\n\
                        RLXEPMONSTERMPTO\n\
                        PMDITMIEMAIOJHIT\n\
                        SCIGARSUXRCOCDCW";

    /// The words in [`GRID`]
    const HIDDEN: &str = "SPRING SKELETONS MONSTER CIGARS";

    /// Made up: random letters around four words in four directions
    const SMALL_GRID: &str =
        "LAQDTLRJ\nWRLJAVOP\nNSODDJCL\nGAYEVAKA\nZTOBTNEN\nUUPOGETE\nSRTCAJMT\nANLJXCHY";

    /// What the decoder finds in `text`: the words and the key
    fn words(text: &str) -> Option<(String, String)> {
        let decoder = Decoder::<WordSearchDecoder>::new();
        let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        let result = decoder.crack(text, &checker);
        assert_eq!(result.success, result.unencrypted_text.is_some());
        let texts = result.unencrypted_text?;
        assert_eq!(texts.len(), 1);
        Some((texts[0].clone(), result.key.unwrap()))
    }

    /// `words` as [`words`] returns them, for a grid with this many columns
    fn found(words: &str, columns: usize) -> Option<(String, String)> {
        Some((words.to_string(), format!("columns={columns}")))
    }

    /// `text` in columns, read from top to bottom
    fn columns(text: &str, count: usize) -> String {
        (0..count)
            .flat_map(|start| text.chars().skip(start).step_by(count))
            .collect()
    }

    const SENTENCE: &str = "ofcourseshedidshedidntlikeitheinsistedandthisisalwaysthewaywithhim\
                            sheaddedthatthewholecompanywasstandingbeforethehousewaitingforus";

    #[test]
    fn finds_the_words_of_the_bug_report() {
        assert_eq!(words(&GRID.replace('\n', "")), found(HIDDEN, 16));
    }

    #[test]
    fn the_layout_of_the_letters_does_not_matter() {
        let spaced: String = GRID.chars().flat_map(|c| [c, ' ']).collect();
        for text in [
            GRID.to_string(),
            GRID.replace('\n', " "),
            GRID.replace('\n', "\r\n"),
            GRID.replace('\n', "\n\n"),
            format!("\n  {GRID}\n\n"),
            spaced,
        ] {
            assert_eq!(words(&text), found(HIDDEN, 16), "{text:?}");
        }
        let lower = words(&GRID.to_lowercase());
        assert_eq!(lower, found(&HIDDEN.to_lowercase(), 16));
    }

    #[test]
    fn finds_the_words_of_a_small_grid() {
        let expected = found("ROCKET METEOR PLANET SATURN", 8);
        assert_eq!(words(SMALL_GRID), expected);
        assert_eq!(words(&SMALL_GRID.replace('\n', "")), expected);
    }

    #[test]
    fn looks_in_all_eight_directions() {
        // The eight ways to turn and mirror a square put the words in every direction
        let rows: Vec<Vec<char>> = SMALL_GRID.lines().map(|l| l.chars().collect()).collect();
        let last = rows.len() - 1;
        for turn in 0..8 {
            let letter = |row: usize, column: usize| {
                let (row, column) = if turn & 1 == 0 {
                    (row, column)
                } else {
                    (column, row)
                };
                let row = if turn & 2 == 0 { row } else { last - row };
                rows[row][if turn & 4 == 0 { column } else { last - column }]
            };
            let grid: String = (0..=last)
                .flat_map(|row| {
                    (0..=last)
                        .map(move |column| letter(row, column))
                        .chain(['\n'])
                })
                .collect();
            let (found, _) = words(&grid).unwrap_or_else(|| panic!("nothing in\n{grid}"));
            let mut found: Vec<&str> = found.split(' ').collect();
            found.sort_unstable();
            assert_eq!(found, ["METEOR", "PLANET", "ROCKET", "SATURN"], "{grid}");
        }
    }

    #[test]
    fn lines_go_from_edge_to_edge() {
        let grid = Grid::new(&[0; 12], 4);
        let lines = |direction| grid.lines(direction).collect::<Vec<_>>();
        assert_eq!(lines((0, 1)), [[0, 1, 2, 3], [4, 5, 6, 7], [8, 9, 10, 11]]);
        assert_eq!(
            lines((-1, 0)),
            [[8, 4, 0], [9, 5, 1], [10, 6, 2], [11, 7, 3]]
        );
        let diagonals = lines((1, -1));
        assert_eq!(
            diagonals,
            [
                vec![0],
                vec![1, 4],
                vec![2, 5, 8],
                vec![3, 6, 9],
                vec![7, 10],
                vec![11]
            ]
        );
        for (index, &direction) in DIRECTIONS.iter().enumerate() {
            let lines = lines(direction);
            let mut cells: Vec<usize> = lines.concat();
            cells.sort_unstable();
            assert_eq!(cells, (0..12).collect::<Vec<_>>(), "{direction:?}");
            let places = lines.iter().map(|line| (line.len() + 1).saturating_sub(3));
            assert_eq!(grid.places(index, 3), places.sum::<usize>());
        }
    }

    #[test]
    fn short_words_are_there_by_chance() {
        let (letters, widths) = parse(GRID).unwrap();
        let grid = Grid::new(&letters, widths[0]);
        let hits = without_parts(grid.find(MIN_WORD, |word| WORDS.all.contains(word)));
        let chance = grid.chance(&grid.chance_per_place(), 0..DIRECTIONS.len());
        let counts = count_by_length(hits.iter());
        // HERB, RATE, CITY and CASE, where random letters have three such words
        assert_eq!(counts[4], 4, "{hits:?}");
        assert!((2.5..4.0).contains(&chance[4]), "{chance:?}");
        assert!(chance[6] < 0.02, "{chance:?}");
        assert_eq!(
            count_by_length(more_than_chance(hits, &chance).iter())[4],
            0
        );
    }

    #[test]
    fn text_is_no_word_search() {
        let backwards: String = SENTENCE.chars().rev().collect();
        let in_columns = columns(SENTENCE, 8);
        let every_other_row: String = SENTENCE
            .as_bytes()
            .chunks(10)
            .enumerate()
            .flat_map(|(index, row)| {
                let mut row = row.to_vec();
                if index % 2 == 1 {
                    row.reverse();
                }
                row.into_iter().map(char::from)
            })
            .collect();
        let words_in_a_row = "computerkeyboardnetworkpasswordfirewallhackermalwareserver";
        for text in [
            SENTENCE,
            &SENTENCE.to_uppercase(),
            &backwards,
            &in_columns,
            &every_other_row,
            words_in_a_row,
            &"monster".repeat(20),
            &"xqkz".repeat(16),
            &"a".repeat(100),
            "Meet me at the old lighthouse after midnight and bring the map",
        ] {
            assert_eq!(words(text), None, "{text}");
        }
        // The wrong rail fence and the like: letters of English in disorder
        for step in [2, 3, 5, 7, 11, 13] {
            assert_eq!(words(&columns(&in_columns, step)), None, "{step}");
        }
    }

    #[test]
    fn other_input_is_rejected() {
        let one_letter = GRID.replacen('G', "g", 1);
        let digit = GRID.replacen('G', "6", 1);
        let accent = GRID.replacen('G', "\u{11e}", 1);
        // 97 letters are no rectangle, and neither are 2 by 48
        let prime = format!("{}X", GRID.replace('\n', ""));
        let too_long = GRID.replace('\n', "").repeat(27);
        for text in [
            "",
            " ",
            "\n\n\n",
            "\r",
            "A",
            "SPRING",
            "ABCDEFGHIJKLMNO",
            "\u{0}",
            "🔤🔠",
            &one_letter,
            &digit,
            &accent,
            &prime,
            &too_long,
        ] {
            assert_eq!(words(text), None, "{text:?}");
        }
        assert_eq!(parse(&"A".repeat(94)), None);
        assert!(parse(&"A".repeat(MAX_LETTERS)).is_some());
        assert_eq!(parse(&"A".repeat(MAX_LETTERS + 1)), None);
    }

    #[test]
    fn lines_only_count_as_rows_if_they_are_as_long() {
        let widths = |text: &str| parse(text).map(|(_, widths)| widths);
        assert_eq!(widths("ABCDE\nABCDE\nABCDE\nABCDE"), Some(vec![5]));
        // Wrapped somewhere else
        assert_eq!(widths("ABCDEFGH\nABCDEFGH\nABCD"), Some(vec![4, 5]));
        assert_eq!(
            widths("A\nB\nC\nD\nE\nF\nG\nH\nA\nB\nC\nD\nE\nF\nG\nH"),
            Some(vec![4])
        );
        assert_eq!(widths(&"A".repeat(96)), Some(vec![6, 8, 12, 16]));
        assert_eq!(widths("ABCDEFGHABCDEFG"), None);
    }

    #[test]
    fn random_letters_have_no_hidden_words_and_do_not_panic() {
        // A linear congruential generator, so that a failure can be repeated
        let mut state = 1u64;
        let mut next = |below: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) % below
        };
        for round in 0..400 {
            let length = next(200);
            let alphabet = 2 + next(25);
            let breaks = 2 + next(30);
            let mut text = String::new();
            for _ in 0..length {
                text.push(char::from(b'A' + next(alphabet) as u8));
                if round % 2 == 0 && next(breaks) == 0 {
                    text.push(if next(2) == 0 { '\n' } else { ' ' });
                }
            }
            assert_eq!(words(&text), None, "{text:?}");
        }
    }
}
