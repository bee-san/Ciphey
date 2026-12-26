//! Cracks the columnar transposition without its keyword.
//!
//! The plaintext is written in rows under a keyword, and the columns are read off in the
//! alphabetical order of the keyword's letters. `WEAREDISCOVEREDFLEEATONCE` under `ZEBRAS`:
//!
//! ```text
//! Z E B R A S
//! 6 3 2 4 1 5
//! W E A R E D
//! I S C O V E
//! R E D F L E
//! E A T O N C
//! E
//! ```
//!
//! gives `EVLN ACDT ESEA ROFO DEEC WIREE` without the spaces, and the key
//! `columns=6, order=6-3-2-4-1-5`: the numbers under the keyword, which is all of it that
//! matters. The last row can be short, as here, or filled up. See
//! <https://en.wikipedia.org/wiki/Transposition_cipher#Columnar_transposition>.
//!
//! After cheap checks have turned away text that can't be a transposition of English (see
//! [`ciphertext`]), the search goes in these steps:
//! 1. Orders are scored by the letter pairs of their plaintext. Two columns next to each
//!    other always give the same pairs, so a score is a sum with one part for each column
//!    (see [`PairSums`]). For 2 to [`MAX_EXHAUSTIVE`] columns that finds the best
//!    [`SHORTLIST`] of all orders, without looking at those that start too badly.
//! 2. The shortlist is decrypted and ranked by [`evidence`]: how much likelier the plaintext
//!    is as English than as random letters, given how many orders there were to choose from.
//!    Of the best few, the one that is easiest to spell with dictionary words wins (see
//!    [`spelling_cost`]).
//! 3. If it isn't likely enough, 10 to [`MAX_COLUMNS`] columns are tried by hill climbing:
//!    random orders are improved until moving columns around doesn't help any more.
//! 4. The checker is shown the best reading, if its evidence is at least [`MIN_EVIDENCE`].
//!
//! CTF flags in leetspeak don't pass the first checks. [`only_flag`] looks for those.
//!
//! In a test with book sentences and random orders of 3 to 9 columns, 65% of the texts of 10
//! to 20 characters came out exactly right, 90% of those up to 45 and 99% of the longer ones.
//! With 10 to 12 columns it was 94% of those with 70 or more.

use super::crack_results::CrackResult;
use super::interface::{check_string_success, Crack, Decoder};
use super::other_languages::{self, layout, Found, Statistics};
use super::playfair_decoder::Rng;
use super::redefence_decoder::{ciphertext, NOT_A_LETTER};
use super::route_transposition_decoder::DICTIONARY;
use crate::checkers::lemmeknow_checker::is_marked_ctf_flag;
use crate::checkers::CheckerTypes;
use crate::storage::ngrams::languages::{Language, PairTable};
use crate::storage::ENGLISH_FREQS;
use gibberish_or_not::Sensitivity;
use log::{debug, trace};
use std::fmt;

/// Most columns for which every order is looked at.
const MAX_EXHAUSTIVE: usize = 9;

/// Most columns tried.
const MAX_COLUMNS: usize = 12;

/// Fewest full rows for hill climbing. With fewer, the letter pairs don't lead to the key.
const MIN_CLIMBING_ROWS: usize = 5;

/// Random orders that are improved for each number of columns above [`MAX_EXHAUSTIVE`].
const CLIMBS: usize = 12;

/// The least evidence for each character with which the best climb is improved further. Of
/// the climbs that lead to the right order, 99.8% have more.
const MIN_CLIMBED: f64 = -0.4;

/// How many of the orders with the best letter pairs are decrypted, for each number of
/// columns: as many as there are texts in [`SHORTLIST_CHARS`], but no more than the first of
/// these and no fewer than the second. The pairs of a long text leave less doubt.
const SHORTLIST: (usize, usize) = (200, 20);

/// See [`SHORTLIST`].
const SHORTLIST_CHARS: usize = 20_000;

/// How many of the likeliest readings are compared by [`spelling_cost`].
const SPELLED: usize = 5;

/// Only the pairs of about this many characters at the start of the plaintext are scored:
/// enough to get the right order into the shortlist.
const SCORED_CHARS: usize = 250;

/// The least [`evidence`] that a reading is shown to the checker with. Rail fences, double
/// columnar transpositions, shuffled sentences and texts in other ciphers have a wrong reading
/// with this much once in about 2,000 texts.
const MIN_EVIDENCE: f64 = 2.5;

/// What the evidence loses for leaving out padding. There can be up to 11 letters of it, so
/// that is about how much likelier the best place to cut makes a wrong reading.
const PADDING_PENALTY: f64 = 1.0;

/// What the evidence gains if a reading is a CTF flag like `picoCTF{...}`. Neither `picoCTF`
/// nor its braces are English, but a wrong order hardly ever puts them all in their places.
const FLAG_EVIDENCE: f64 = 5.0;

/// Longest text, in bytes, that [`only_flag`] looks at.
const MAX_FLAG: usize = 100;

/// Most columns that [`only_flag`] tries. All their orders fit in a [`SHORTLIST`], and a
/// prefix like `ctf{` leaves no choice between them.
const MAX_FLAG_COLUMNS: usize = 5;

/// What a point of [`spelling_cost`] takes off the evidence when readings are compared.
const SPELLING_WEIGHT: f64 = 0.5;

/// The columnar transposition cracker. Call:
/// `let decoder = Decoder::<ColumnarTranspositionDecoder>::new()` to create one,
/// and `decoder.crack(text, &checker)` to crack `text`.
/// ```
/// use ciphey::checkers::{athena::Athena, checker_type::{Check, Checker}, CheckerTypes};
/// use ciphey::decoders::columnar_transposition_decoder::ColumnarTranspositionDecoder;
/// use ciphey::decoders::interface::{Crack, Decoder};
///
/// let decoder = Decoder::<ColumnarTranspositionDecoder>::new();
/// let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
///
/// let result = decoder.crack("EVLNACDTESEAROFODEECWIREE", &checker);
/// assert!(result.success);
/// assert_eq!(result.unencrypted_text.unwrap()[0], "WEAREDISCOVEREDFLEEATONCE");
/// assert_eq!(result.key.unwrap(), "columns=6, order=6-3-2-4-1-5");
/// ```
pub struct ColumnarTranspositionDecoder;

impl Crack for Decoder<ColumnarTranspositionDecoder> {
    fn new() -> Decoder<ColumnarTranspositionDecoder> {
        Decoder {
            name: "Columnar Transposition",
            description: "In a columnar transposition the text is written in rows under a keyword, and the columns are read off in the alphabetical order of its letters. Tries every order of 2 to 9 columns, and hill climbing for 10 to 12, with English letter statistics.",
            link: "https://en.wikipedia.org/wiki/Transposition_cipher#Columnar_transposition",
            tags: vec!["columnar", "transposition", "classic", "cipher"],
            popularity: 0.5,
            phantom: std::marker::PhantomData,
        }
    }

    /// On success the plaintext is the only element of `unencrypted_text`, and `key` is
    /// `columns=6, order=6-3-2-4-1-5`: for each column of the plaintext, when it was read.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying columnar transposition with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());
        let reading = ciphertext(text)
            .map_or_else(|| only_flag(text), |chars| best_english_reading(&chars))
            .filter(|reading| check_string_success(&reading.plaintext, text));
        if let Some(reading) = reading {
            debug!("Columnar transposition reads {:?}", reading.plaintext);
            let check = checker
                .with_sensitivity(Sensitivity::Low)
                .check(&reading.plaintext[..reading.message]);
            if check.is_identified {
                results.update_checker(&check);
                results.key = Some(reading.key.to_string());
                results.unencrypted_text = Some(vec![reading.plaintext]);
                return results;
            }
        }
        other_languages::crack(text, checker, &mut results, reading_in, Key::decrypt);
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

/// The order in which the columns were read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Key {
    /// How many columns there are.
    columns: usize,
    /// For each column of the plaintext, how many columns were read before it. Only the
    /// first `columns` entries count.
    order: [u8; MAX_COLUMNS],
}

impl Key {
    /// The key with this order.
    pub(super) fn new(order: &[u8]) -> Key {
        let mut key = Key {
            columns: order.len(),
            order: [0; MAX_COLUMNS],
        };
        key.order[..order.len()].copy_from_slice(order);
        key
    }

    /// For each column of the plaintext, how many columns were read before it.
    pub(super) fn order(&self) -> &[u8] {
        &self.order[..self.columns]
    }

    /// Undoes the transposition of `chars`.
    pub(super) fn decrypt(&self, chars: &[char]) -> String {
        let (rows, longer) = (chars.len() / self.columns, chars.len() % self.columns);
        let mut column_read = [0; MAX_COLUMNS];
        for (column, &rank) in self.order().iter().enumerate() {
            column_read[usize::from(rank)] = column;
        }
        let mut starts = [0; MAX_COLUMNS];
        let mut start = 0;
        for &column in &column_read[..self.columns] {
            starts[column] = start;
            start += rows + usize::from(column < longer);
        }
        (0..chars.len())
            .map(|i| chars[starts[i % self.columns] + i / self.columns])
            .collect()
    }
}

impl fmt::Display for Key {
    /// `columns=6, order=6-3-2-4-1-5`
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let order: Vec<String> = self.order().iter().map(|r| (r + 1).to_string()).collect();
        write!(f, "columns={}, order={}", self.columns, order.join("-"))
    }
}

/// A plaintext that the ciphertext can be read as.
struct Reading {
    /// The key that gives it.
    key: Key,
    /// The text.
    plaintext: String,
    /// How many bytes of the text are left without the padding.
    message: usize,
    /// How much likelier the text is as English than as random letters.
    evidence: f64,
}

impl Reading {
    /// What `chars` are with the columns in this order.
    fn new(chars: &[char], order: &[u8], statistics: Statistics) -> Reading {
        let key = Key::new(order);
        let plaintext = key.decrypt(chars);
        // Only a last row without gaps can have been padded
        let most_padding = match chars.len() % key.columns {
            0 => key.columns - 1,
            _ => 0,
        };
        let (evidence, message) = evidence(&plaintext, key.columns, most_padding, statistics);
        Reading {
            key,
            plaintext,
            message,
            evidence,
        }
    }
}

/// The reading of `chars` that is most like English, if it has enough evidence.
fn best_english_reading(chars: &[char]) -> Option<Reading> {
    let letters = pair_indexes(chars);
    if !has_english_letters(&letters) {
        return None;
    }
    best_reading(chars, &letters, Statistics::English)
}

/// The best reading of `chars`, which are `letters` as indexes into the letter pairs, by the
/// `statistics` of a language, if it has enough evidence.
fn best_reading(chars: &[char], letters: &[usize], statistics: Statistics) -> Option<Reading> {
    let few_columns = (2..=MAX_EXHAUSTIVE.min(chars.len() / 2))
        .flat_map(|columns| best_orders(letters, columns, statistics.pairs()))
        .map(|key| Reading::new(chars, key.order(), statistics))
        .collect();
    best_spelled(few_columns, statistics).or_else(|| hill_climb(chars, letters, statistics))
}

/// The best reading of `chars` in another language than English.
fn reading_in(chars: &[char], language: &'static Language) -> Option<Found<Key>> {
    let statistics = Statistics::Other(language);
    let reading = best_reading(chars, &pair_indexes(chars), statistics)?;
    Some(Found {
        log10_keys: log10_orders(reading.key.columns),
        padding: reading.plaintext.len() - reading.message,
        key: reading.key,
    })
}

/// Whether each letter is about as frequent as in English. [`ciphertext`] only asks whether
/// the letters are common ones. That lets through hexadecimal or Base32 under a cipher that
/// turned its few letters into those, and many short texts, and the search is full of both.
///
/// This is the G-test: how much likelier the letters are with the frequencies they have here
/// than with those of English, as a power of ten. X, Z and other rare letters count little,
/// since they are the usual padding. Of pieces of books and of Ciphey's docs, 1.2% are above
/// the limit.
pub(super) fn has_english_letters(letters: &[usize]) -> bool {
    let mut counts = [0.0; 26];
    for &letter in letters.iter().filter(|&&letter| letter != NOT_A_LETTER) {
        counts[letter] += 1.0;
    }
    let total: f64 = counts.iter().sum();
    let g: f64 = counts
        .iter()
        .zip(ENGLISH_FREQS)
        .filter(|(&count, _)| count > 0.0)
        .map(|(&count, frequency)| {
            let g = count * (count / (total * frequency)).log10();
            if frequency < 0.003 {
                g.min(3.0)
            } else {
                g
            }
        })
        .sum();
    g <= 7.0 + 0.12 * total
}

/// `text` as a CTF flag, if there is only one order that makes it one. A flag in leetspeak has
/// too few letters for [`ciphertext`], but `f1stg}th10_ej{s__act_nam` can only be
/// `jctf{th1s_1s_n0t_a_game}`.
fn only_flag(text: &str) -> Option<Reading> {
    let once = |brace| text.matches(brace).count() == 1;
    if text.len() > MAX_FLAG || !once('{') || !once('}') {
        return None;
    }
    let chars: Vec<char> = text.trim().chars().collect();
    let letters = pair_indexes(&chars);
    let mut flags = (2..=MAX_FLAG_COLUMNS.min(chars.len() / 2))
        .flat_map(|columns| best_orders(&letters, columns, Statistics::English.pairs()))
        .map(|key| Reading::new(&chars, key.order(), Statistics::English))
        .filter(|reading| is_marked_ctf_flag(&reading.plaintext));
    flags.next().filter(|_| flags.next().is_none())
}

/// The index of each character in a [`PairTable`].
pub(super) fn pair_indexes(chars: &[char]) -> Vec<usize> {
    chars
        .iter()
        .map(|c| match c.to_ascii_uppercase() {
            letter @ 'A'..='Z' => letter as usize - 'A' as usize,
            _ => NOT_A_LETTER,
        })
        .collect()
}

/// The best by evidence and spelling of the `readings` with enough evidence. There are no words
/// of the other languages, so there it goes by the layout.
fn best_spelled(mut readings: Vec<Reading>, statistics: Statistics) -> Option<Reading> {
    readings.retain(|reading| reading.evidence >= MIN_EVIDENCE);
    readings.sort_by(|a, b| b.evidence.total_cmp(&a.evidence).then(a.key.cmp(&b.key)));
    readings.truncate(SPELLED);
    let score = |Reading {
                     plaintext,
                     evidence,
                     ..
                 }: &Reading| match statistics {
        Statistics::English => evidence - SPELLING_WEIGHT * f64::from(spelling_cost(plaintext)),
        Statistics::Other(_) => evidence + layout(plaintext),
    };
    readings
        .into_iter()
        .map(|reading| (score(&reading), reading))
        .reduce(|best, next| if next.0 > best.0 { next } else { best })
        .map(|(_, reading)| reading)
}

/// How much likelier `plaintext` is as English, or in another language that the `statistics` are of,
/// than as random letters that are as frequent as in it, as a power of ten. The best of many wrong readings is likelier than a single
/// one, so the number of orders that `columns` columns have counts against it.
///
/// Up to `most_padding` letters at the end can be left out as padding, like the `QKJEU` in
/// `WEAREDISCOVEREDFLEEATONCEQKJEU`. The second number is where the rest ends, in bytes.
fn evidence(
    plaintext: &str,
    columns: usize,
    most_padding: usize,
    statistics: Statistics,
) -> (f64, usize) {
    let padding = plaintext
        .bytes()
        .rev()
        .take(most_padding)
        .take_while(u8::is_ascii_alphabetic)
        .count();
    let first_padding = plaintext.len() - padding;
    let mut letter_evidence = statistics.letter_evidence();
    let mut likelihood = 0.0;
    // The best likelihood without padding, and where that starts
    let mut padded = (f64::NEG_INFINITY, 0);
    for (i, letter) in plaintext.bytes().enumerate() {
        if i >= first_padding && likelihood > padded.0 {
            padded = (likelihood, i);
        }
        if letter.is_ascii_alphabetic() {
            likelihood += letter_evidence(letter);
        }
    }
    let (likelihood, message) = if padded.0 - PADDING_PENALTY > likelihood {
        (padded.0 - PADDING_PENALTY, padded.1)
    } else {
        (likelihood, plaintext.len())
    };
    let flag = if is_marked_ctf_flag(plaintext) {
        FLAG_EVIDENCE
    } else {
        0.0
    };
    (likelihood - log10_orders(columns) + flag, message)
}

/// log10 of how many orders `columns` columns have.
fn log10_orders(columns: usize) -> f64 {
    (2..=columns).map(|n| (n as f64).log10()).sum()
}

/// How hard it is to spell `plaintext` with dictionary words: 1 for each word, 3 for each
/// letter that isn't in one, and 6 for a space at either end or punctuation at the start.
///
/// Some keys give the plaintext with its last letter at the front or its first at the end
/// (`NIHAVEKNOWNHIMTOOLONG`), which has almost the same evidence.
pub(super) fn spelling_cost(plaintext: &str) -> u32 {
    let mut letters: Vec<u8> = Vec::with_capacity(plaintext.len());
    // Whether a word can't go on from the letter before this one
    let mut starts_word: Vec<bool> = Vec::with_capacity(plaintext.len());
    let mut separated = true;
    for c in plaintext.chars() {
        if c.is_ascii_alphabetic() {
            letters.push(c.to_ascii_uppercase() as u8);
            starts_word.push(separated);
            separated = false;
        } else if c != '\'' {
            separated = true;
        }
    }
    let dictionary = &*DICTIONARY;
    // costs[i]: what the first i letters cost
    let mut costs = vec![u32::MAX; letters.len() + 1];
    costs[0] = 0;
    for start in 0..letters.len() {
        let cost = costs[start];
        costs[start + 1] = costs[start + 1].min(cost + 3);
        let longest = dictionary.longest.min(letters.len() - start);
        for end in start + 1..=start + longest {
            if end - start > 1 && starts_word[end - 1] {
                break;
            }
            if dictionary.contains(&letters[start..end]) {
                costs[end] = costs[end].min(cost + 1);
            }
        }
    }
    let cut_off = plaintext.starts_with(|c: char| c.is_whitespace() || ".,;:!?)".contains(c))
        || plaintext.ends_with(char::is_whitespace);
    costs[letters.len()] + if cut_off { 6 } else { 0 }
}

/// The log10 probabilities of the letter pairs that two columns next to each other give,
/// summed up over the rows. Each sum is worked out when it is first needed.
///
/// Where a column starts in the ciphertext depends on how many columns were read before it,
/// and on how many of those go down to the last row. The two together are its slot.
struct PairSums<'a> {
    /// The ciphertext as indexes into `pairs`.
    letters: &'a [usize],
    /// The log10 probabilities of the letter pairs.
    pairs: &'static PairTable,
    /// How many columns there are.
    columns: usize,
    /// How many rows there are above the last one.
    rows: usize,
    /// How many characters the last row has, 1 to `columns`.
    last_row: usize,
    /// Where the column in each slot starts.
    starts: Vec<usize>,
    /// The sums by left and right slot, or NaN.
    sums: Vec<f32>,
}

impl PairSums<'_> {
    /// No sums yet.
    fn new<'a>(letters: &'a [usize], columns: usize, pairs: &'static PairTable) -> PairSums<'a> {
        let rows = (letters.len() - 1) / columns;
        let last_row = letters.len() - rows * columns;
        // One more than there can be longer columns, for `around`
        let starts: Vec<usize> = (0..columns)
            .flat_map(|rank| (0..last_row + 2).map(move |longer| rank * rows + longer))
            .collect();
        PairSums {
            letters,
            pairs,
            columns,
            rows,
            last_row,
            sums: vec![f32::NAN; starts.len().pow(2)],
            starts,
        }
    }

    /// The slot of each column, by when it is read. `long` has a bit for each column that
    /// goes down to the last row.
    fn slots(&self, long: u32) -> [usize; MAX_COLUMNS] {
        let mut slots = [0; MAX_COLUMNS];
        for (rank, slot) in slots.iter_mut().enumerate().take(self.columns) {
            let longer_before = (long & ((1 << rank) - 1)).count_ones() as usize;
            *slot = rank * (self.last_row + 2) + longer_before;
        }
        slots
    }

    /// The pairs of the rows above the last one, with the column in slot `right` to the
    /// right of the one in slot `left`.
    fn side_by_side(&mut self, left: usize, right: usize) -> f32 {
        let index = left * self.starts.len() + right;
        if self.sums[index].is_nan() {
            let left = &self.letters[self.starts[left]..];
            let right = &self.letters[self.starts[right]..];
            self.sums[index] = left
                .iter()
                .zip(right)
                .take(self.rows.min(SCORED_CHARS.div_ceil(self.columns)))
                .map(|(&a, &b)| self.pairs[a][b])
                .sum();
        }
        self.sums[index]
    }

    /// The pair of the last row, for two columns that go down to it.
    fn last_pair(&self, left: usize, right: usize) -> f32 {
        let last = |slot| self.letters[self.starts[slot] + self.rows];
        self.pairs[last(left)][last(right)]
    }

    /// The pairs of the end of each row and the start of the next one.
    fn around(&mut self, last: usize, first: usize) -> f32 {
        // One character further down. The first column always goes down to the last row.
        self.side_by_side(last, first + 1)
    }

    /// The score of a whole order.
    fn score(&mut self, order: &[u8]) -> f32 {
        let long = order[..self.last_row]
            .iter()
            .fold(0, |long, rank| long | 1 << rank);
        let slots = self.slots(long);
        let slot = |column: usize| slots[usize::from(order[column])];
        let mut score = self.around(slot(order.len() - 1), slot(0));
        for column in 1..order.len() {
            score += self.side_by_side(slot(column - 1), slot(column));
            if column < self.last_row {
                score += self.last_pair(slot(column - 1), slot(column));
            }
        }
        score
    }
}

/// The orders of up to [`MAX_EXHAUSTIVE`] columns with the best letter `pairs`, see
/// [`SHORTLIST`].
fn best_orders(letters: &[usize], columns: usize, pairs: &'static PairTable) -> Vec<Key> {
    let (most, fewest) = SHORTLIST;
    let wanted = (SHORTLIST_CHARS / letters.len()).clamp(fewest, most);
    best_orders_of(letters, columns, wanted, pairs)
}

/// The `wanted` orders of up to [`MAX_EXHAUSTIVE`] columns with the best letter `pairs`.
pub(super) fn best_orders_of(
    letters: &[usize],
    columns: usize,
    wanted: usize,
    pairs: &'static PairTable,
) -> Vec<Key> {
    let mut sums = PairSums::new(letters, columns, pairs);
    let mut search = Search {
        columns,
        last_row: sums.last_row,
        long: 0,
        pairs: [[0.0; MAX_EXHAUSTIVE]; MAX_EXHAUSTIVE],
        around: [[0.0; MAX_EXHAUSTIVE]; MAX_EXHAUSTIVE],
        most: vec![[f32::NAN; MAX_EXHAUSTIVE]; 1 << columns],
        order: [0; MAX_COLUMNS],
        wanted,
        found: Vec::with_capacity(2 * wanted),
        min_score: f32::NEG_INFINITY,
    };
    // The columns that go down to the last row are the first ones of the plaintext. With them
    // given, it is known where every column starts.
    for long in 0..1u32 << columns {
        if long.count_ones() as usize == sums.last_row {
            search.set_long_columns(long, &mut sums);
            search.place(0, 0, 0.0);
        }
    }
    search.keep_best();
    search.found.into_iter().map(|(_, key)| key).collect()
}

/// A search through all orders of the columns, from the first column of the plaintext to
/// the last. Columns are numbered by when they are read.
struct Search {
    /// How many columns there are.
    columns: usize,
    /// How many of them go down to the last row.
    last_row: usize,
    /// Which ones do, as bits.
    long: u32,
    /// The score of a column (first index) with another to the right of it.
    pairs: [[f32; MAX_EXHAUSTIVE]; MAX_EXHAUSTIVE],
    /// The score of the last column (first index) and the first one, a row further down.
    around: [[f32; MAX_EXHAUSTIVE]; MAX_EXHAUSTIVE],
    /// What [`Search::most`] found for the columns placed (as bits) and the last of them, or
    /// NaN.
    most: Vec<[f32; MAX_EXHAUSTIVE]>,
    /// The columns placed so far.
    order: [u8; MAX_COLUMNS],
    /// How many orders are wanted.
    wanted: usize,
    /// The best orders so far with their scores, up to twice as many as are wanted.
    found: Vec<(f32, Key)>,
    /// Orders with this score or less aren't among the best.
    min_score: f32,
}

impl Search {
    /// Fills in the scores for this choice of columns that go down to the last row.
    fn set_long_columns(&mut self, long: u32, sums: &mut PairSums<'_>) {
        self.long = long;
        self.most.fill([f32::NAN; MAX_EXHAUSTIVE]);
        self.around = [[f32::NEG_INFINITY; MAX_EXHAUSTIVE]; MAX_EXHAUSTIVE];
        let slots = sums.slots(long);
        let is_long = |column: usize| long >> column & 1 == 1;
        for right in 0..self.columns {
            for left in (0..self.columns).filter(|&left| left != right) {
                if is_long(right) {
                    self.around[left][right] = sums.around(slots[left], slots[right]);
                }
                // The long columns come first
                if is_long(left) || !is_long(right) {
                    let mut score = sums.side_by_side(slots[left], slots[right]);
                    if is_long(right) {
                        score += sums.last_pair(slots[left], slots[right]);
                    }
                    self.pairs[left][right] = score;
                }
            }
        }
    }

    /// The columns that can come next when those in `used` are placed.
    fn next_columns(&self, used: u32) -> impl Iterator<Item = usize> {
        let long = if used.count_ones() as usize >= self.last_row {
            !self.long
        } else {
            self.long
        };
        let mut free = long & !used & ((1 << self.columns) - 1);
        std::iter::from_fn(move || {
            let next = (free != 0).then(|| free.trailing_zeros() as usize);
            free &= free.wrapping_sub(1);
            next
        })
    }

    /// The most that the columns not in `used` can add to the right of the column `last`.
    fn most(&mut self, used: u32, last: usize) -> f32 {
        let known = self.most[used as usize][last];
        if !known.is_nan() {
            return known;
        }
        let most = if used.count_ones() as usize == self.columns {
            self.around[last]
                .into_iter()
                .fold(f32::NEG_INFINITY, f32::max)
        } else {
            self.next_columns(used)
                .fold(f32::NEG_INFINITY, |most, next| {
                    most.max(self.pairs[last][next] + self.most(used | 1 << next, next))
                })
        };
        self.most[used as usize][last] = most;
        most
    }

    /// Finds the best orders that begin with the `placed` columns in `used`, which score
    /// `score`.
    fn place(&mut self, placed: usize, used: u32, score: f32) {
        if placed == self.columns {
            let (first, last) = (self.order[0], self.order[placed - 1]);
            let score = score + self.around[usize::from(last)][usize::from(first)];
            if score > self.min_score {
                self.found.push((score, Key::new(&self.order[..placed])));
                if self.found.len() == 2 * self.wanted {
                    self.keep_best();
                }
            }
            return;
        }
        for column in self.next_columns(used) {
            let pairs = match placed {
                0 => 0.0,
                _ => self.pairs[usize::from(self.order[placed - 1])][column],
            };
            let (score, used) = (score + pairs, used | 1 << column);
            if score + self.most(used, column) > self.min_score {
                self.order[placed] = column as u8;
                self.place(placed + 1, used, score);
            }
        }
    }

    /// Drops all but the best orders.
    fn keep_best(&mut self) {
        if self.found.len() > self.wanted {
            let by_score = |a: &(f32, Key), b: &(f32, Key)| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1));
            let (_, worst, _) = self.found.select_nth_unstable_by(self.wanted - 1, by_score);
            self.min_score = worst.0;
            self.found.truncate(self.wanted);
        }
    }
}

/// The likeliest reading that hill climbing finds with more than [`MAX_EXHAUSTIVE`] columns,
/// or `None` if `chars` are too few for that.
fn hill_climb(chars: &[char], letters: &[usize], statistics: Statistics) -> Option<Reading> {
    let most_columns = MAX_COLUMNS.min(chars.len() / MIN_CLIMBING_ROWS);
    let best = (MAX_EXHAUSTIVE + 1..=most_columns)
        .flat_map(|columns| {
            let mut sums = PairSums::new(letters, columns, statistics.pairs());
            let mut random = Rng::new(columns as u64);
            let mut order: Vec<u8> = (0..columns as u8).collect();
            (0..CLIMBS).map(move |_| {
                for i in (1..columns).rev() {
                    order.swap(i, random.below(i + 1));
                }
                improve(&mut order, |order| f64::from(sums.score(order)));
                Reading::new(chars, &order, statistics)
            })
        })
        .max_by(|a, b| a.evidence.total_cmp(&b.evidence))?;
    if best.evidence < MIN_CLIMBED * chars.len() as f64 {
        return None;
    }
    // Longer runs of letters can still tell what the pairs got wrong
    let mut order = best.key.order().to_vec();
    improve(&mut order, |order| {
        Reading::new(chars, order, statistics).evidence
    });
    // With the first column at the end, or the last one at the front, the plaintext can come
    // out with a letter moved from one end to the other
    let turned = [0, 1, order.len() - 1].map(|by| {
        let mut turned = order.clone();
        turned.rotate_left(by);
        Reading::new(chars, &turned, statistics)
    });
    best_spelled(turned.into(), statistics)
}

/// Swaps neighbouring blocks of columns, and single columns, until that doesn't raise the
/// `score` any more.
pub(super) fn improve(order: &mut [u8], mut score: impl FnMut(&[u8]) -> f64) {
    let mut best = score(order);
    let mut improved = true;
    while improved {
        improved = false;
        for start in 0..order.len() {
            for end in start + 2..=order.len() {
                // Turning the block by `middle` swaps its two parts. 0 stands for its ends.
                for middle in 0..end - start {
                    match middle {
                        0 => order.swap(start, end - 1),
                        _ => order[start..end].rotate_left(middle),
                    }
                    let new = score(order);
                    if new > best {
                        best = new;
                        improved = true;
                        continue;
                    }
                    match middle {
                        0 => order.swap(start, end - 1),
                        _ => order[start..end].rotate_right(middle),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkers::{
        athena::Athena,
        checker_type::{Check, Checker},
    };
    use crate::decoders::redefence_decoder::PAIRS;
    use crate::filtration_system::{get_all_decoders, get_decoder_by_name};

    /// The bench `medium` plaintext.
    const LIGHTHOUSE: &str =
        "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.";

    /// The key that a keyword stands for.
    fn key(keyword: &str) -> Key {
        let letters: Vec<char> = keyword.chars().collect();
        let mut alphabetical: Vec<usize> = (0..letters.len()).collect();
        // Stable, so equal letters are read from left to right
        alphabetical.sort_by_key(|&column| letters[column]);
        let mut order = vec![0; letters.len()];
        for (rank, column) in alphabetical.into_iter().enumerate() {
            order[column] = rank as u8;
        }
        Key::new(&order)
    }

    /// Writes `plaintext` in rows and reads the columns in the order of the key.
    fn encrypt(plaintext: &str, key: Key) -> String {
        let read = |rank| key.order().iter().position(|&r| usize::from(r) == rank);
        (0..key.columns)
            .filter_map(read)
            .flat_map(|column| plaintext.chars().skip(column).step_by(key.columns))
            .collect()
    }

    /// `crack` with the Athena checker.
    fn crack(text: &str) -> CrackResult {
        let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<ColumnarTranspositionDecoder>::new().crack(text, &checker)
    }

    /// Asserts that `crack` finds `plaintext` with `key`.
    #[track_caller]
    fn assert_cracks(ciphertext: &str, plaintext: &str, key: Key) {
        let result = crack(ciphertext);
        assert!(result.success, "{ciphertext:?} wasn't cracked");
        assert_eq!(result.unencrypted_text.unwrap(), [plaintext]);
        assert_eq!(result.key, Some(key.to_string()));
    }

    #[test]
    fn cracks_the_issue_example() {
        // Also Wikipedia's irregular example, and pycipher's ColTrans("ZEBRAS")
        let plaintext = "WEAREDISCOVEREDFLEEATONCE";
        assert_eq!(key("ZEBRAS").to_string(), "columns=6, order=6-3-2-4-1-5");
        assert_eq!(
            encrypt(plaintext, key("ZEBRAS")),
            "EVLNACDTESEAROFODEECWIREE"
        );
        assert_cracks("EVLNACDTESEAROFODEECWIREE", plaintext, key("ZEBRAS"));
        assert_cracks("EVLNACDTESEAROFODEECWIREE\n", plaintext, key("ZEBRAS"));
    }

    #[test]
    fn cracks_padded_grids() {
        // Wikipedia's regular example, padded with QKJEU. The checker rejects the plaintext
        // as a whole.
        let plaintext = "WEAREDISCOVEREDFLEEATONCEQKJEU";
        assert_cracks(
            "EVLNE ACDTK ESEAQ ROFOJ DEECU WIREE",
            plaintext,
            key("ZEBRAS"),
        );
        // The example of practicalcryptography.com, padded with XX
        assert_cracks(
            "NALCXEHWTTDTTFSEELEEDSOAXFEAHL",
            "DEFENDTHEEASTWALLOFTHECASTLEXX",
            key("GERMAN"),
        );
    }

    #[test]
    fn cracks_text_with_spaces() {
        for keyword in ["KEY", "CIPHER", "LANTERN", "TREASURE", "DISCOVERY"] {
            let ciphertext = encrypt(LIGHTHOUSE, key(keyword));
            assert_cracks(&ciphertext, LIGHTHOUSE, key(keyword));
        }
    }

    #[test]
    fn cracks_long_keywords() {
        let plaintext = "It was a bright cold day in April, and the clocks were striking thirteen \
                         when the old man walked down to the harbour to look for his boat.";
        for keyword in ["LIGHTHOUSE", "CRYPTOGRAPHY"] {
            let ciphertext = encrypt(plaintext, key(keyword));
            assert_cracks(&ciphertext, plaintext, key(keyword));
        }
    }

    #[test]
    fn cracks_flags() {
        let words = "picoCTF{keywords_put_the_columns_in_order}";
        assert_cracks(&encrypt(words, key("CTFKEY")), words, key("CTFKEY"));
        // JerseyCTF III, "roko-cipher-in-the-console": too few letters for the other checks
        assert_cracks(
            "f1stg}th10_ej{s__act_nam",
            "jctf{th1s_1s_n0t_a_game}",
            Key::new(&[2, 3, 1, 0]),
        );
    }

    #[test]
    fn cracks_accented_letters() {
        // The last letter also has to be left alone when padding is cut off
        let plaintext = "They met in the old town after the last train and went to the café";
        for keyword in ["ZEBRAS", "GARDEN", "KEYWORD"] {
            assert_cracks(&encrypt(plaintext, key(keyword)), plaintext, key(keyword));
        }
    }

    #[test]
    fn rejects_other_text() {
        for text in [
            "",
            "😂",
            "😂😂😂😂😂😂😂😂😂😂😂😂😂😂😂😂",
            "hello world",
            LIGHTHOUSE,
            "EEEEEEEEEEEEEEEEEEEEEEEE",
            // The letters of the issue's example in alphabetical order
            "AACCDDEEEEEEEEFILNOORRSTVW",
            // Hexadecimal, Base64 and ROT13
            "4d656574206d6520617420746865206f6c64206c69676874686f757365",
            "TWVldCBtZSBhdCB0aGUgb2xkIGxpZ2h0aG91c2UgYWZ0ZXIgbWlkbmlnaHQ=",
            "JREWNERQVFPBIRERQSYRRNGBAPR",
            // Redefence with rails 3-1-2
            "AIVDENWECRLTEERDSOEEFEAOC",
            // LIGHTHOUSE under GERMAN and then under ZEBRAS
            &encrypt(&encrypt(LIGHTHOUSE, key("GERMAN")), key("ZEBRAS")),
            // Braces, but no flag
            "synt{guvf_vf_gur_synt}",
            "}{",
            "a{b}",
        ] {
            let result = crack(text);
            assert!(!result.success, "{text:?}");
            assert!(result.unencrypted_text.is_none(), "{text:?}");
            assert!(result.key.is_none(), "{text:?}");
        }
    }

    #[test]
    fn few_letters_are_not_english() {
        let english =
            |text: &str| has_english_letters(&pair_indexes(&text.chars().collect::<Vec<char>>()));
        assert!(english("EVLNACDTESEAROFODEECWIREE"));
        // Padded with seven Xs
        assert!(english("EVLNXACDTXESEAXROFOXDEECXWIREEXX"));
        assert!(english(LIGHTHOUSE));
        assert!(english(&LIGHTHOUSE.repeat(20)));
        assert!(english(""));
        // Hexadecimal of English, ROT13 and with its digits as letters
        let few = "orop5ooototompmorplnmpnolo2o5pqorptplooono1ompm";
        assert!(ciphertext(&few.repeat(12)).is_some());
        assert!(!english(&few.repeat(12)));
        // Typed at random
        assert!(!english("nbvruogzgvemesydpengdpluxcnj"));
    }

    #[test]
    fn only_one_order_may_give_a_flag() {
        assert!(only_flag("f1stg}th10_ej{s__act_nam").is_some());
        // With 5 columns the last two letters of CTFAA can change places
        assert!(only_flag(&encrypt("CTFAA{1234}", key("BACED"))).is_none());
    }

    #[test]
    fn the_best_orders_are_the_best_of_all() {
        // 84 characters fill the last row of 6 and 7 columns, and leave 4 in that of 8
        for (keyword, len) in [
            ("CIPHER", 84),
            ("CIPHER", 80),
            ("LANTERN", 82),
            ("LANTERN", 78),
        ] {
            let plaintext: String = LIGHTHOUSE.chars().take(len).collect();
            let chars: Vec<char> = encrypt(&plaintext, key(keyword)).chars().collect();
            let letters = pair_indexes(&chars);
            let columns = keyword.len();

            let mut sums = PairSums::new(&letters, columns, &PAIRS);
            let mut all: Vec<f32> = permutations(columns)
                .iter()
                .map(|order| sums.score(order))
                .collect();
            all.sort_by(|a, b| b.total_cmp(a));

            let best = best_orders(&letters, columns, &PAIRS);
            assert!(best.contains(&key(keyword)), "{keyword}, {len}");
            let mut found: Vec<f32> = best.iter().map(|key| sums.score(key.order())).collect();
            found.sort_by(|a, b| b.total_cmp(a));
            assert_eq!(found.len(), SHORTLIST.0);
            for (found, expected) in found.iter().zip(&all) {
                assert!((found - expected).abs() < 0.01, "{found}, {expected}");
            }
        }
    }

    /// Every order of `columns` columns.
    fn permutations(columns: usize) -> Vec<Vec<u8>> {
        (0..columns as u8).fold(vec![vec![]], |orders, column| {
            orders
                .iter()
                .flat_map(|order: &Vec<u8>| {
                    (0..=order.len()).map(move |at| {
                        let mut longer = order.clone();
                        longer.insert(at, column);
                        longer
                    })
                })
                .collect()
        })
    }

    #[test]
    fn scores_are_the_sums_of_the_letter_pairs() {
        for len in [60, 61, 64] {
            let ciphertext: Vec<char> = LIGHTHOUSE.chars().take(len).collect();
            let letters = pair_indexes(&ciphertext);
            for keyword in ["KEY", "CIPHER", "CRYPTOGRAPHY"] {
                let key = key(keyword);
                let plaintext: Vec<char> = key.decrypt(&ciphertext).chars().collect();
                let expected: f32 = pair_indexes(&plaintext)
                    .windows(2)
                    .map(|pair| PAIRS[pair[0]][pair[1]])
                    .sum();
                let score = PairSums::new(&letters, key.columns, &PAIRS).score(key.order());
                assert!((score - expected).abs() < 0.01, "{keyword}, {len}");
            }
        }
    }

    #[test]
    fn decrypt_undoes_encrypt() {
        for keyword in ["AB", "KEY", "ZEBRAS", "DISCOVERY", "CRYPTOGRAPHY"] {
            for len in [24, 25, 35, 36, 37] {
                let plaintext: String = LIGHTHOUSE.chars().take(len).collect();
                let chars: Vec<char> = encrypt(&plaintext, key(keyword)).chars().collect();
                assert_eq!(key(keyword).decrypt(&chars), plaintext, "{keyword}, {len}");
            }
        }
    }

    #[test]
    fn words_tell_a_plaintext_from_its_rotations() {
        assert_eq!(spelling_cost("THEKEY"), 2);
        assert_eq!(spelling_cost("the key"), 2);
        // A word can't go across a space
        assert!(spelling_cost("th ekey") > 2);
        assert!(spelling_cost("IHAVEKNOWNHIM") < spelling_cost("NIHAVEKNOWNHI"));
        assert!(spelling_cost("the key.") < spelling_cost(".the key"));
        assert_eq!(spelling_cost(""), 0);
    }

    #[test]
    fn padding_doesnt_count_against_the_evidence() {
        let message = "WEAREDISCOVEREDFLEEATONCE";
        let evidence = |text: &str, columns, most_padding| {
            evidence(text, columns, most_padding, Statistics::English)
        };
        let (evidence_of_all, end) = evidence("WEAREDISCOVEREDFLEEATONCEQKJEU", 6, 0);
        assert_eq!(end, 30);
        let (padded, end) = evidence("WEAREDISCOVEREDFLEEATONCEQKJEU", 6, 5);
        assert_eq!(end, message.len());
        assert!(padded > evidence_of_all);
        assert!((padded + PADDING_PENALTY - evidence(message, 6, 0).0).abs() < 1e-9);
        // Only letters are padding
        assert_eq!(evidence("They met in the café", 5, 4).1, 21);
    }

    #[test]
    fn is_registered_between_skip_and_redefence() {
        let found = get_decoder_by_name("Columnar Transposition").components;
        assert_eq!(found.len(), 1);
        assert!(!found[0].get_tags().contains(&"decoder"));
        let decoders = get_all_decoders().components;
        let position = |name: &str| decoders.iter().position(|d| d.get_name() == name);
        let order = [
            "Route Transposition",
            "Skip",
            "Columnar Transposition",
            "Redefence",
            "Vigenere",
        ]
        .map(position);
        assert!(order.is_sorted(), "{order:?}");
    }
}
