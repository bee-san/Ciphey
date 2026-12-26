//! Cracks Redefence, the rail fence cipher with a key.
//!
//! The plaintext is written in a zigzag over a number of rails, as in the rail fence, but
//! the rails are read off in the order the key gives instead of from top to bottom. The
//! zigzag can start at any point of its cycle, the offset. `WEAREDISCOVEREDFLEEATONCE` on
//! 3 rails, with the third rail read first, then the first and the second:
//!
//! ```text
//! W . . . E . . . C . . . R . . . L . . . T . . . E    2nd: WECRLTE
//! . E . R . D . S . O . E . E . F . E . A . O . C .    3rd: ERDSOEEFEAOC
//! . . A . . . I . . . V . . . D . . . E . . . N . .    1st: AIVDEN
//! ```
//!
//! gives `AIVDENWECRLTEERDSOEEFEAOC`, and the key `rails=3, order=3-1-2, offset=0`. The
//! American Cryptogram Association numbers the rails by when they are read instead, so it
//! would write that key as 231. See
//! <http://www.cryptogram.org/downloads/aca.info/ciphers/Redefence.pdf> and
//! <https://www.dcode.fr/redefence-cipher>.
//!
//! The key search covers 3 to 7 rails, the ACA's range, every order and every offset. Two
//! rails read bottom first are the ordinary rail fence with offset 1, and turning the fence
//! upside down gives the same text as moving the offset by `rails - 1`, so that is
//! 34,404 different keys. It goes in three steps, after cheap checks have turned away text
//! that can't be a transposition of English (see [`ciphertext`]):
//! 1. Every key is scored by the letter pairs of its plaintext. Neighbours in the plaintext
//!    are always on neighbouring rails, so the score is a sum over the pairs of
//!    neighbouring rails, and each part of it is shared by many orders (see
//!    [`score_orders`]). All keys together take about 3 ms.
//! 2. The best [`SHORTLIST`] are decrypted and ranked by their letter quadgrams.
//! 3. The checker sees the best [`MAX_CHECKED`] of those, if they read like English. Text
//!    without spaces also has to be made of dictionary words, since the best of so many
//!    readings of jumbled English often looks like English to the checker.
//!
//! When the offset isn't 0, the answer can be the plaintext with its first letters moved to
//! the end or its last ones to the front, which is what a neighbouring offset gives (see
//! [`OFFSET_ZERO_BONUS`]).

use super::crack_results::CrackResult;
use super::interface::{check_string_success, Crack, Decoder};
use super::other_languages::{self, layout, Found};
use super::route_transposition_decoder::{
    check_letters, drops_whitespace, fits_english_letters, word_coverage,
};
use crate::checkers::CheckerTypes;
use crate::storage::ngrams::languages::{Language, PairTable};
use crate::storage::ngrams::{quadgram_score, quadgram_score_and_letters, BIGRAMS};
use gibberish_or_not::Sensitivity;
use log::{debug, trace};
use once_cell::sync::Lazy;
use std::fmt;

/// Fewest rails tried: with two, every key is a rail fence.
const MIN_RAILS: usize = 3;

/// Most rails tried, as many as the American Cryptogram Association's puzzles use.
const MAX_RAILS: usize = 7;

/// Fewest characters per rail. The ACA asks for 10 to 15; with fewer than this, some of the
/// many keys turn any text into something that reads like English.
const MIN_CHARS_PER_RAIL: usize = 5;

/// How many of the keys with the best letter pairs are ranked by quadgrams.
const SHORTLIST: usize = 200;

/// Only the pairs of this many characters at the start of the plaintext are scored: enough
/// to get the right key into the shortlist.
const SCORED_CHARS: usize = 200;

/// Most readings shown to the checker.
const MAX_CHECKED: usize = 3;

/// Mean log10 probability of its quadgrams from which text reads as English.
const ENGLISH_FITNESS: f64 = -4.8;

/// The checker isn't asked about readings whose quadgrams score below this.
const MIN_FITNESS: f64 = -5.5;

/// A reading without spaces needs its fitness plus this times the share of it that
/// dictionary words cover...
const WORD_WEIGHT: f64 = 6.0;

/// ...to be at least this. So words have to cover 70% of a reading with the fitness of
/// average English, -4, and 88% of one with -5.1.
const MIN_WORD_FITNESS: f64 = 0.2;

/// How much better (in summed log10 quadgram probability) a reading with another offset has
/// to be than one with offset 0. With the offset off by one, a key can give the plaintext
/// with its first letter at the end (`HETURNEDTOHERHUSBANDS`), which scores about the same,
/// and most fences start at the first rail.
const OFFSET_ZERO_BONUS: f64 = 4.0;

/// Taken off readings that start with the end of a sentence or with a space, or end with a
/// space: they are rotated plaintexts too (`.Meet me at the lighthouse`).
const ROTATED_PENALTY: f64 = 10.0;

/// How many keys there are.
const KEYS: f64 = 34_404.0;

/// Stands for every character that isn't an ASCII letter in [`PAIRS`].
pub(super) const NOT_A_LETTER: usize = 26;

/// log10 probability of every pair of characters, with the letters as 0 to 25 and
/// everything else as [`NOT_A_LETTER`]. A word starts or ends with a given letter about once
/// in 400 pairs, and two characters that aren't letters are rare.
pub(super) static PAIRS: Lazy<PairTable> = Lazy::new(|| {
    let mut pairs = [[-2.6; 27]; 27];
    for (row, letters) in pairs.iter_mut().zip(BIGRAMS.iter()) {
        for (pair, &score) in row.iter_mut().zip(letters) {
            *pair = score as f32;
        }
    }
    pairs[NOT_A_LETTER][NOT_A_LETTER] = -4.0;
    pairs
});

/// The Redefence cracker. Call:
/// `let decoder = Decoder::<RedefenceDecoder>::new()` to create one,
/// and `decoder.crack(text, &checker)` to crack `text`.
/// ```
/// use ciphey::checkers::{athena::Athena, checker_type::{Check, Checker}, CheckerTypes};
/// use ciphey::decoders::interface::{Crack, Decoder};
/// use ciphey::decoders::redefence_decoder::RedefenceDecoder;
///
/// let decoder = Decoder::<RedefenceDecoder>::new();
/// let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
///
/// let result = decoder.crack("AIVDENWECRLTEERDSOEEFEAOC", &checker);
/// assert!(result.success);
/// assert_eq!(result.unencrypted_text.unwrap()[0], "WEAREDISCOVEREDFLEEATONCE");
/// assert_eq!(result.key.unwrap(), "rails=3, order=3-1-2, offset=0");
/// ```
pub struct RedefenceDecoder;

impl Crack for Decoder<RedefenceDecoder> {
    fn new() -> Decoder<RedefenceDecoder> {
        Decoder {
            name: "Redefence",
            description: "Redefence is a rail fence cipher with a key: the text is written in a zigzag over a number of rails, and the rails are read off in the order the key gives. Tries every order and offset for 3 to 7 rails, ranks them by English letter statistics and checks the best few.",
            link: "https://www.dcode.fr/redefence-cipher",
            tags: vec!["redefence", "railfence", "transposition", "classic", "cipher"],
            popularity: 0.3,
            phantom: std::marker::PhantomData,
        }
    }

    /// On success the plaintext is the only element of `unencrypted_text`, and `key` is
    /// `rails=3, order=3-1-2, offset=0`: the rails, counted from the top, in the order they
    /// were read, and how far into the zigzag the text starts.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying Redefence with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());
        if !crack_english(text, checker, &mut results) {
            other_languages::crack(text, checker, &mut results, reading_in, Key::decrypt);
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

/// Puts the English plaintext of `text` into `results`, if there is one. Returns whether `text` is
/// done with: it is in English, if only as a rail fence.
fn crack_english(text: &str, checker: &CheckerTypes, results: &mut CrackResult) -> bool {
    let Some(chars) = ciphertext(text) else {
        return false;
    };
    let spaced = chars.iter().any(|c| c.is_whitespace());
    let checker = checker.with_sensitivity(Sensitivity::Low);
    for (key, plaintext) in best_readings(&chars) {
        if key.is_rail_fence() {
            debug!("Redefence leaves {key} to the rail fence decoder");
            return false;
        }
        if !check_string_success(&plaintext, text) || !(spaced || is_made_of_words(&plaintext)) {
            continue;
        }
        let check = checker.check(&plaintext);
        if check.is_identified {
            debug!("Redefence found {key}: {plaintext}");
            results.key = Some(key.to_string());
            results.unencrypted_text = Some(vec![plaintext]);
            results.update_checker(&check);
            return true;
        }
    }
    false
}

/// The best reading of `chars` in another language than English. `None` if that is a rail fence.
fn reading_in(chars: &[char], language: &'static Language) -> Option<Found<Key>> {
    let readings = shortlist(chars, &language.pairs).into_iter().map(|key| {
        let plaintext = key.decrypt(chars);
        let evidence = language.order_evidence(&plaintext) + layout(&plaintext);
        (evidence - key.log10_keys(), key)
    });
    let (_, key) = readings.max_by(|a, b| a.0.total_cmp(&b.0).then(b.1.cmp(&a.1)))?;
    (!key.is_rail_fence()).then_some(Found {
        key,
        log10_keys: key.log10_keys(),
        padding: 0,
    })
}

/// The characters of `text` that were transposed, or `None` if it can't be a transposition
/// of English. The checks are Route Transposition's: mostly letters, and as many of each as
/// English has, which turns away encodings and substitution ciphers before any key is tried.
/// Text that reads as English already is left alone.
///
/// Spaces are part of the ciphertext, unless they only split it into groups of the same
/// length.
pub(super) fn ciphertext(text: &str) -> Option<Vec<char>> {
    let text = text.trim_end_matches(['\r', '\n']);
    let counts = check_letters(text).ok()?;
    if !fits_english_letters(&counts) || quadgram_score(text)? >= ENGLISH_FITNESS {
        return None;
    }
    let grouped = drops_whitespace(text);
    Some(
        text.chars()
            .filter(|c| !(grouped && c.is_whitespace()))
            .collect(),
    )
}

/// A Redefence key. Keys compare by rails, then offset, then order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    /// Number of rails.
    rails: u8,
    /// How far into the zigzag the text starts. 0 is the top rail, and `rails - 1`, the
    /// bottom one, is the same as 0 with the fence upside down.
    offset: u8,
    /// The first `rails` entries are the rails in the order they are read, 0 at the top.
    order: [u8; MAX_RAILS],
}

impl Key {
    /// The rails in the order they are read.
    fn order(&self) -> &[u8] {
        &self.order[..usize::from(self.rails)]
    }

    /// The rail of each character of a plaintext of `len` characters.
    fn rails_of(&self, len: usize) -> impl Iterator<Item = usize> {
        let (rails, offset) = (usize::from(self.rails), usize::from(self.offset));
        (0..len).map(move |position| rail(position, rails, offset))
    }

    /// Whether the rails are read from top to bottom or from bottom to top. The second is a
    /// rail fence too, with another offset.
    fn is_rail_fence(&self) -> bool {
        self.order().is_sorted() || self.order().iter().rev().is_sorted()
    }

    /// log10 of how many keys there are, with those that nobody uses counted as more.
    fn log10_keys(&self) -> f64 {
        let unusual = if self.offset == 0 {
            0.0
        } else {
            OFFSET_ZERO_BONUS
        };
        KEYS.log10() + unusual
    }

    /// Undoes the transposition of `chars`.
    fn decrypt(&self, chars: &[char]) -> String {
        let mut lengths = [0; MAX_RAILS];
        for rail in self.rails_of(chars.len()) {
            lengths[rail] += 1;
        }
        // Where the next character of each rail is in the ciphertext
        let mut next = [0; MAX_RAILS];
        let mut start = 0;
        for rail in self.order().iter().copied().map(usize::from) {
            next[rail] = start;
            start += lengths[rail];
        }
        self.rails_of(chars.len())
            .map(|rail| {
                next[rail] += 1;
                chars[next[rail] - 1]
            })
            .collect()
    }
}

impl fmt::Display for Key {
    /// `rails=3, order=3-1-2, offset=0`
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rails={}, order=", self.rails)?;
        for (i, rail) in self.order().iter().enumerate() {
            let separator = if i == 0 { "" } else { "-" };
            write!(f, "{separator}{}", rail + 1)?;
        }
        write!(f, ", offset={}", self.offset)
    }
}

/// The rail that the character at `position` of the plaintext is on, 0 at the top.
fn rail(position: usize, rails: usize, offset: usize) -> usize {
    let cycle = 2 * (rails - 1);
    let step = (position + offset) % cycle;
    step.min(cycle - step)
}

/// The at most [`MAX_CHECKED`] different plaintexts of `chars` that read most like English,
/// best first, with their keys.
fn best_readings(chars: &[char]) -> Vec<(Key, String)> {
    let mut ranked: Vec<(f64, Key, String)> = shortlist(chars, &PAIRS)
        .into_iter()
        .filter_map(|key| {
            let plaintext = key.decrypt(chars);
            let (fitness, letters) = quadgram_score_and_letters(&plaintext);
            let fitness = fitness.filter(|&fitness| fitness >= MIN_FITNESS)?;
            let mut score = fitness * (letters - 3) as f64;
            if key.offset == 0 {
                score += OFFSET_ZERO_BONUS;
            }
            if plaintext.starts_with(|c: char| c.is_whitespace() || ".,;:!?)".contains(c))
                || plaintext.ends_with(char::is_whitespace)
            {
                score -= ROTATED_PENALTY;
            }
            Some((score, key, plaintext))
        })
        .collect();
    ranked.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    // Keys that give the same text score the same, apart from the bonus
    let mut readings: Vec<(Key, String)> = Vec::with_capacity(MAX_CHECKED);
    for (_, key, plaintext) in ranked {
        if readings.len() == MAX_CHECKED {
            break;
        }
        if readings.iter().all(|(_, seen)| *seen != plaintext) {
            readings.push((key, plaintext));
        }
    }
    readings
}

/// Whether a reading without spaces is made of English words. There are so many keys to
/// choose from that the checker alone accepts a reading of about half of all columnar
/// transpositions of 30 to 70 letters. With this it accepts one of about 1 in 250 jumbled
/// sentences, and still 94% or more of the plaintexts.
pub(super) fn is_made_of_words(plaintext: &str) -> bool {
    quadgram_score(plaintext)
        .is_some_and(|fitness| fitness + WORD_WEIGHT * word_coverage(plaintext) >= MIN_WORD_FITNESS)
}

/// The [`SHORTLIST`] keys whose plaintexts have the likeliest letter `pairs`, in no
/// particular order. Rail fences are among them: if one of those reads best, the text isn't
/// Redefence.
fn shortlist(chars: &[char], pairs: &PairTable) -> Vec<Key> {
    let letters: Vec<usize> = chars
        .iter()
        .map(|c| match c.to_ascii_uppercase() {
            letter @ 'A'..='Z' => letter as usize - 'A' as usize,
            _ => NOT_A_LETTER,
        })
        .collect();
    let mut scored = Vec::new();
    for rails in MIN_RAILS..=MAX_RAILS.min(chars.len() / MIN_CHARS_PER_RAIL) {
        for offset in 0..rails - 1 {
            score_orders(&letters, rails, offset, pairs, &mut scored);
        }
    }
    if scored.len() > SHORTLIST {
        scored.select_nth_unstable_by(SHORTLIST, |a: &(f32, Key), b| {
            b.0.total_cmp(&a.0).then(a.1.cmp(&b.1))
        });
        scored.truncate(SHORTLIST);
    }
    scored.into_iter().map(|(_, key)| key).collect()
}

/// Two neighbouring characters of the plaintext, on rail `k` and the rail below it.
struct Pair {
    /// Index of the first of them on rail `k`.
    upper: usize,
    /// Index of the other on rail `k + 1`.
    lower: usize,
    /// Whether the one on rail `k` comes first in the plaintext.
    down: bool,
}

/// Adds every order of the rails to `scored`, with the summed log10 probability of the
/// letter pairs of its plaintext by `table`.
///
/// The pairs between rail `k` and rail `k + 1` depend only on where in the ciphertext the
/// two rails start, and so on which rails are read before each of them, not in what order.
/// With 7 rails that is a few hundred sums for each `k`, against 5,040 orders.
fn score_orders(
    letters: &[usize],
    rails: usize,
    offset: usize,
    table: &PairTable,
    scored: &mut Vec<(f32, Key)>,
) {
    let mut lengths = [0; MAX_RAILS];
    let mut pairs: [Vec<Pair>; MAX_RAILS - 1] = Default::default();
    let mut previous: Option<(usize, usize)> = None;
    for position in 0..letters.len() {
        let rail = rail(position, rails, offset);
        let index = lengths[rail];
        lengths[rail] += 1;
        match previous {
            _ if position >= SCORED_CHARS => {}
            Some((above, upper)) if above < rail => pairs[above].push(Pair {
                upper,
                lower: index,
                down: true,
            }),
            Some((_, lower)) => pairs[rail].push(Pair {
                upper: index,
                lower,
                down: false,
            }),
            None => {}
        }
        previous = Some((rail, index));
    }

    let sum = |k: usize, upper_start: usize, lower_start: usize| -> f32 {
        pairs[k]
            .iter()
            .map(|pair| {
                let upper = letters[upper_start + pair.upper];
                let lower = letters[lower_start + pair.lower];
                if pair.down {
                    table[upper][lower]
                } else {
                    table[lower][upper]
                }
            })
            .sum()
    };
    // The sums so far, by k and the sets of rails (as bits) read before rails k and k + 1.
    // NaN is a sum that isn't known yet.
    let mut sums = vec![f32::NAN; (rails - 1) << (2 * rails)];
    let mut order = [0, 1, 2, 3, 4, 5, 6];
    loop {
        let mut before = [0; MAX_RAILS];
        let mut starts = [0; MAX_RAILS];
        let (mut read, mut start) = (0, 0);
        for rail in order[..rails].iter().copied().map(usize::from) {
            before[rail] = read;
            starts[rail] = start;
            read |= 1 << rail;
            start += lengths[rail];
        }
        let score = (0..rails - 1)
            .map(|k| {
                let known = &mut sums[(((k << rails) | before[k]) << rails) | before[k + 1]];
                if known.is_nan() {
                    *known = sum(k, starts[k], starts[k + 1]);
                }
                *known
            })
            .sum();
        // At most 7 rails, so both fit
        let key = Key {
            rails: rails as u8,
            offset: offset as u8,
            order,
        };
        scored.push((score, key));
        if !next_permutation(&mut order[..rails]) {
            break;
        }
    }
}

/// Turns `order` into the next permutation in lexicographic order, or returns `false` if it
/// is the last one.
fn next_permutation(order: &mut [u8]) -> bool {
    let Some(pivot) = order.windows(2).rposition(|pair| pair[0] < pair[1]) else {
        return false;
    };
    // The entries after the pivot are in descending order, and the first of them is larger
    if let Some(larger) = order.iter().rposition(|&rail| rail > order[pivot]) {
        order.swap(pivot, larger);
    }
    order[pivot + 1..].reverse();
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkers::{
        athena::Athena,
        checker_type::{Check, Checker},
    };
    use crate::decoders::railfence_decoder::railfence_decoder;

    /// The bench `medium` plaintext.
    const LIGHTHOUSE: &str =
        "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.";

    /// The key that reads `rails` (counted from 1, as in the key's text) with `offset`.
    fn key(rails: &[u8], offset: u8) -> Key {
        let mut order = [0, 1, 2, 3, 4, 5, 6];
        for (slot, rail) in order.iter_mut().zip(rails) {
            *slot = rail - 1;
        }
        Key {
            rails: rails.len() as u8,
            offset,
            order,
        }
    }

    /// Writes `plaintext` on the rails, one string each, and joins them in the key's order.
    fn encrypt(plaintext: &str, key: Key) -> String {
        let mut rails = [const { String::new() }; MAX_RAILS];
        for (rail, c) in key
            .rails_of(plaintext.chars().count())
            .zip(plaintext.chars())
        {
            rails[rail].push(c);
        }
        key.order()
            .iter()
            .map(|&rail| rails[usize::from(rail)].as_str())
            .collect()
    }

    /// `crack` with the Athena checker.
    fn crack(text: &str) -> CrackResult {
        let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<RedefenceDecoder>::new().crack(text, &checker)
    }

    /// Asserts that `crack` finds `plaintext` with `key`.
    #[track_caller]
    fn assert_cracks(ciphertext: &str, plaintext: &str, key: &str) {
        let result = crack(ciphertext);
        assert!(result.success, "{ciphertext:?} wasn't cracked");
        assert_eq!(result.unencrypted_text.unwrap(), [plaintext]);
        assert_eq!(result.key.as_deref(), Some(key));
    }

    /// Every key of the search for a long text.
    fn all_keys() -> Vec<Key> {
        let mut scored = Vec::new();
        for rails in MIN_RAILS..=MAX_RAILS {
            for offset in 0..rails - 1 {
                score_orders(&[], rails, offset, &PAIRS, &mut scored);
            }
        }
        scored.into_iter().map(|(_, key)| key).collect()
    }

    #[test]
    fn cracks_the_issue_example() {
        assert_cracks(
            "AIVDENWECRLTEERDSOEEFEAOC",
            "WEAREDISCOVEREDFLEEATONCE",
            "rails=3, order=3-1-2, offset=0",
        );
    }

    #[test]
    fn cracks_the_aca_example() {
        // The Redefence page of the American Cryptogram Association, key "213 0"
        assert_cracks(
            "IIWRI LCPEC LFDHV AEIR",
            "CIVILWARFIELDCIPHER",
            "rails=3, order=2-1-3, offset=0",
        );
    }

    #[test]
    fn cracks_text_with_spaces() {
        let ciphertext = encrypt(LIGHTHOUSE, key(&[4, 2, 5, 1, 3], 0));
        let expected = "rails=5, order=4-2-5-1-3, offset=0";
        assert_cracks(&ciphertext, LIGHTHOUSE, expected);
        assert_cracks(&format!("{ciphertext}\n"), LIGHTHOUSE, expected);
    }

    #[test]
    fn cracks_seven_rails_with_an_offset() {
        // Also a check that the full stop isn't moved to the front, a reading with another
        // offset
        assert_cracks(
            &encrypt(LIGHTHOUSE, key(&[3, 7, 1, 5, 2, 6, 4], 4)),
            LIGHTHOUSE,
            "rails=7, order=3-7-1-5-2-6-4, offset=4",
        );
    }

    #[test]
    fn prefers_offset_zero_over_a_rotation() {
        // HETURNEDTOHERHUSBANDS is a reading with offset 1, and has the better quadgrams
        let plaintext = "SHETURNEDTOHERHUSBAND";
        assert_cracks(
            &encrypt(plaintext, key(&[2, 1, 3], 0)),
            plaintext,
            "rails=3, order=2-1-3, offset=0",
        );
    }

    #[test]
    fn rejects_other_transpositions_without_spaces() {
        // Columnar transpositions of the start of LIGHTHOUSE. The checker alone accepts the
        // best Redefence reading of many texts like these.
        let letters: Vec<char> = LIGHTHOUSE
            .chars()
            .filter(char::is_ascii_alphabetic)
            .map(|c| c.to_ascii_uppercase())
            .collect();
        for columns in [
            [4, 1, 6, 3, 7, 2, 5],
            [2, 7, 1, 5, 3, 6, 4],
            [7, 3, 5, 1, 6, 4, 2],
        ] {
            for len in [35, 42, 49, 56] {
                let text: String = columns
                    .iter()
                    .flat_map(|column| letters[..len].iter().skip(column - 1).step_by(7))
                    .collect();
                assert!(crack(&text).unencrypted_text.is_none(), "{text}");
            }
        }
    }

    #[test]
    fn leaves_rail_fences_to_the_rail_fence_decoder() {
        for order in [[1, 2, 3, 4], [4, 3, 2, 1]] {
            for offset in 0..3 {
                let ciphertext = encrypt(LIGHTHOUSE, key(&order, offset));
                let chars = super::ciphertext(&ciphertext).unwrap();
                assert!(best_readings(&chars)[0].0.is_rail_fence());
                assert!(crack(&ciphertext).unencrypted_text.is_none());
            }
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
            // Too short for three rails
            "LHLOOLERWD",
            // Every reading is the text itself
            "EEEEEEEEEEEEEEEEEEEEEEEE",
            // Hexadecimal, Base64 and ROT13
            "4d656574206d6520617420746865206f6c64206c69676874686f757365",
            "TWVldCBtZSBhdCB0aGUgb2xkIGxpZ2h0aG91c2UgYWZ0ZXIgbWlkbmlnaHQ=",
            "JREWNERQVFPBIRERQSYRRNGBAPR",
            // The scytale, 7 columns
            "M  ge hbh y eaoh mtret tetltai i haot dhfdanmenr t otnnga dcmhlueid pk heeisrg t,ea.",
        ] {
            let result = crack(text);
            assert!(!result.success, "{text:?}");
            assert!(result.unencrypted_text.is_none(), "{text:?}");
            assert!(result.key.is_none(), "{text:?}");
        }
    }

    #[test]
    fn cheap_checks_turn_away_other_ciphers() {
        assert!(ciphertext("AIVDENWECRLTEERDSOEEFEAOC").is_some());
        for text in [
            // English already
            "WEAREDISCOVEREDFLEEATONCE",
            LIGHTHOUSE,
            // ROT13 and Vigenère: not as many of each letter as English has
            "Zrrg zr ng gur byq yvtugubhfr nsgre zvqavtug naq oevat gur znc, gur xrl naq n gbepu.",
            "Wicd qc kx rri mvh jskfdlmewc kjrov kshlskfd eln fpsre dlc wen, dlc uiw krb k xmbgf.",
            // Few letters
            "57 45 41 52 45 44 49 53 43 4f 56 45",
        ] {
            assert!(ciphertext(text).is_none(), "{text:?}");
        }
    }

    #[test]
    fn every_key_decrypts_what_it_encrypted() {
        let keys = all_keys();
        assert_eq!(keys.len() as f64, KEYS);
        for key in keys.into_iter().step_by(7) {
            for len in [15, 36, 61] {
                let plaintext: String = LIGHTHOUSE.chars().take(len).collect();
                let chars: Vec<char> = encrypt(&plaintext, key).chars().collect();
                assert_eq!(key.decrypt(&chars), plaintext, "{key}");
            }
        }
    }

    #[test]
    fn top_to_bottom_is_the_rail_fence() {
        let chars: Vec<char> = "ÄIVDENWECRLTEERDSOEEFEAOC".chars().collect();
        let text: String = chars.iter().collect();
        for rails in MIN_RAILS..=MAX_RAILS {
            let order: Vec<u8> = (1..=rails as u8).collect();
            for offset in 0..rails - 1 {
                assert_eq!(
                    key(&order, offset as u8).decrypt(&chars),
                    railfence_decoder(&text, rails, offset)
                );
            }
        }
    }

    #[test]
    fn an_upside_down_fence_only_moves_the_offset() {
        // "213 0" is equivalent to "312 2" in the ACA's notation, which says when each rail
        // is read. That is rails 2, 1, 3 here, and rails 2, 3, 1.
        let plaintext = "CIVILWARFIELDCIPHER";
        assert_eq!(
            encrypt(plaintext, key(&[2, 1, 3], 0)),
            "IIWRILCPECLFDHVAEIR"
        );
        assert_eq!(
            encrypt(plaintext, key(&[2, 3, 1], 2)),
            "IIWRILCPECLFDHVAEIR"
        );
    }

    #[test]
    fn scores_are_the_sums_of_the_letter_pairs() {
        let ciphertext = encrypt(LIGHTHOUSE, key(&[2, 4, 1, 3], 1));
        let index = |c: char| match c.to_ascii_uppercase() {
            letter @ 'A'..='Z' => letter as usize - 'A' as usize,
            _ => NOT_A_LETTER,
        };
        let chars: Vec<char> = ciphertext.chars().collect();
        let letters: Vec<usize> = chars.iter().copied().map(index).collect();
        for (rails, offset) in [(3, 1), (4, 1), (5, 3)] {
            let mut scored = Vec::new();
            score_orders(&letters, rails, offset, &PAIRS, &mut scored);
            for (score, key) in scored {
                let plaintext: Vec<usize> = key.decrypt(&chars).chars().map(index).collect();
                let expected: f32 = plaintext.windows(2).map(|p| PAIRS[p[0]][p[1]]).sum();
                assert!(
                    (score - expected).abs() < 0.01,
                    "{key}: {score}, {expected}"
                );
            }
        }
    }

    #[test]
    fn is_registered_before_vigenere() {
        let found = crate::filtration_system::get_decoder_by_name("Redefence");
        assert_eq!(found.components.len(), 1);
        assert!(!found.components[0].get_tags().contains(&"decoder"));
        // Results of the same step that tie keep this order, and Vigenère turns
        // transpositions without spaces into junk that reads like English
        let decoders = crate::filtration_system::get_all_decoders().components;
        let position = |name: &str| decoders.iter().position(|d| d.get_name() == name).unwrap();
        assert!(position("Route Transposition") < position("Redefence"));
        assert!(position("Redefence") < position("Vigenere"));
    }
}
