//! Finds the key of a cipher whose key letters take turns to pick one of a few alphabets, as
//! Vigenère's (26 alphabets) and Porta's (13) do.
//!
//! The search works with shifts, the numbers of the alphabets that the letters of the key stand
//! for. It scores a key by its evidence: how many times likelier the letters of its plaintext are
//! in English than at random, less the number of keys there are to choose from, both as log10s
//! (see [`Candidate`]). For every key length, [`KeySearch::best_shifts`] finds the shifts that give
//! the most English letter pairs. [`KeySearch::ranked`] improves the best of these keys with
//! letter quadgrams.

use super::interface::MAX_GUESSES;
use crate::storage::ngrams::{LetterRun, BIGRAMS, QUADGRAM_TABLE};
use std::collections::HashMap;
use std::ops::RangeInclusive;

/// Least evidence for a key to be refined.
const MIN_ROUGH_EVIDENCE: f64 = -25.0;

/// Most times the refinement goes through the key.
const REFINE_ROUNDS: usize = 4;

/// log10 of how many key lengths there are.
const PERIODS_LOG: f64 = 1.3;

/// The evidence for a repeated pattern from a letter that is the same one as the last time, after
/// the four letters before it came up again: `log10(0.9 / (1 / 26))`...
const REPEATED: f64 = 1.37;

/// ...and from one that is another letter, `log10(0.1 / 25 / (1 / 26))`.
const NOT_REPEATED: f64 = -0.98;

/// The most [`repetition`] for each letter of a text. Patterns of 3 to 24 letters have 0.41 or more,
/// and 1,600 Beaufort ciphertexts of book sentences at most 0.27.
const MAX_REPETITION: f64 = 0.33;

/// The longest key that [`KeySearch::guesses`] looks for.
const MAX_GUESSED_PERIOD: usize = 29;

/// How many letters it needs for each letter of a key.
const LETTERS_PER_GUESSED_SHIFT: usize = 3;

/// The `N` alphabets of a cipher.
pub(super) struct Alphabets<const N: usize> {
    /// `plain[shift][letter]`: what the letter of a ciphertext decrypts to, all 0 to 25.
    plain: [[u8; 26]; N],
    /// `followers[first][letter][shift]`: the log10 probability in English of the letter pair of
    /// `first`, already decrypted, and `letter` decrypted with `shift`.
    followers: Vec<[[f32; N]; 26]>,
}

impl<const N: usize> Alphabets<N> {
    /// The alphabets of the cipher in which `decrypt(letter, shift)` decrypts a letter.
    pub(super) fn new(decrypt: fn(u8, u8) -> u8) -> Alphabets<N> {
        let plain: [[u8; 26]; N] = std::array::from_fn(|shift| {
            std::array::from_fn(|letter| decrypt(letter as u8, shift as u8))
        });
        let pairs = |row: &[f64; 26]| {
            std::array::from_fn(|letter| {
                std::array::from_fn(|shift| row[usize::from(plain[shift][letter])] as f32)
            })
        };
        let followers = BIGRAMS.iter().map(pairs).collect();
        Alphabets { plain, followers }
    }

    /// Decrypts a letter, 0 to 25.
    pub(super) fn decrypt(&self, letter: u8, shift: u8) -> u8 {
        self.plain[usize::from(shift)][usize::from(letter)]
    }
}

/// The search for the key of one ciphertext.
pub(super) struct KeySearch<'a, const N: usize> {
    /// The cipher.
    pub(super) alphabets: &'a Alphabets<N>,
    /// The letters of the ciphertext, 0 to 25.
    pub(super) letters: &'a [u8],
}

impl<const N: usize> KeySearch<'_, N> {
    /// The most likely keys with one of the lengths `periods`, best first: the best `refined` of
    /// them, improved with quadgrams.
    pub(super) fn ranked(&self, periods: RangeInclusive<usize>, refined: usize) -> Vec<Candidate> {
        let mut keys: Vec<Candidate> = periods
            .map(|period| self.periodic(self.best_shifts(period)))
            .filter(|key| key.evidence >= MIN_ROUGH_EVIDENCE)
            .collect();
        sort_best_first(&mut keys);
        keys.truncate(refined);
        let mut keys: Vec<Candidate> = keys
            .into_iter()
            .map(|key| self.periodic(self.refine(key.shifts)))
            .collect();
        sort_best_first(&mut keys);
        keys
    }

    /// The best [`MAX_GUESSES`] keys of two letters or more, however little evidence they have:
    /// what a cracker says when it isn't sure of any. None if the letters are a pattern, see
    /// [`is_pattern`].
    pub(super) fn guesses(&self) -> Vec<Candidate> {
        if is_pattern(self.letters) {
            return Vec::new();
        }
        let longest = MAX_GUESSED_PERIOD.min(self.letters.len() / LETTERS_PER_GUESSED_SHIFT);
        let mut keys = self.ranked(2..=longest, MAX_GUESSES);
        // One that repeats itself was shortened
        keys.retain(|key| key.shifts.len() > 1);
        keys
    }

    /// The key `shifts`, one of `10^keys_log`.
    pub(super) fn candidate(&self, shifts: Vec<u8>, keys_log: f64) -> Candidate {
        let mut run = Evidence::default();
        for (&letter, &shift) in self.letters.iter().zip(shifts.iter().cycle()) {
            run.push(self.alphabets.decrypt(letter, shift));
        }
        Candidate {
            shifts,
            evidence: run.total - keys_log,
        }
    }

    /// The key `shifts`, one of all the keys of its length. A key that repeats itself is
    /// shortened.
    pub(super) fn periodic(&self, mut shifts: Vec<u8>) -> Candidate {
        let repeats = |period: &usize| {
            shifts.len().is_multiple_of(*period)
                && shifts[*period..]
                    .iter()
                    .eq(&shifts[..shifts.len() - period])
        };
        let period = (1..shifts.len()).find(repeats).unwrap_or(shifts.len());
        shifts.truncate(period);
        self.candidate(shifts, log10_keys::<N>(period))
    }

    /// The `period` shifts that give the most likely letter pairs.
    ///
    /// A pair only depends on two neighbouring shifts, so this needs no guessing: the best way to
    /// get to each shift of a place in the key is the best way to get to one of the shifts of the
    /// place before it, and one step more (the Viterbi algorithm). The key is a circle, so this
    /// goes round twice and takes the second lap, where it no longer matters where the first one
    /// started.
    pub(super) fn best_shifts(&self, period: usize) -> Vec<u8> {
        // steps[place][first][second]: the score of the shifts of this place and the next one
        let mut steps = vec![[[0.0f32; N]; N]; period];
        for (index, pair) in self.letters.windows(2).enumerate() {
            let rows = steps[index % period].iter_mut();
            for (sums, plain) in rows.zip(&self.alphabets.plain) {
                let first = usize::from(plain[usize::from(pair[0])]);
                let scores = &self.alphabets.followers[first][usize::from(pair[1])];
                for (sum, score) in sums.iter_mut().zip(scores) {
                    *sum += score;
                }
            }
        }
        if period == 1 {
            let score = |shift: &usize| steps[0][*shift][*shift];
            let best = (0..N).max_by(|a, b| score(a).total_cmp(&score(b)));
            return best.into_iter().map(|shift| shift as u8).collect();
        }
        let mut scores = [0.0f32; N];
        // came_from[step][shift]: the best shift of the place before
        let mut came_from = Vec::with_capacity(2 * period);
        for step in 0..2 * period {
            let mut best = [f32::NEG_INFINITY; N];
            let mut from = [0u32; N];
            for (shift, row) in steps[step % period].iter().enumerate() {
                for ((best, from), score) in best.iter_mut().zip(&mut from).zip(row) {
                    let score = scores[shift] + score;
                    let better = score > *best;
                    *best = if better { score } else { *best };
                    *from = if better { shift as u32 } else { *from };
                }
            }
            scores = best;
            came_from.push(from);
        }
        let last = (0..N).max_by(|&a, &b| scores[a].total_cmp(&scores[b]));
        let mut shift = last.unwrap_or(0);
        let mut shifts = vec![0; period];
        for (place, from) in came_from[period..].iter().enumerate().rev() {
            shift = from[shift] as usize;
            shifts[place] = shift as u8;
        }
        shifts
    }

    /// Improves a key by the letter quadgrams of its plaintext, two neighbouring shifts at a time,
    /// until nothing gets better.
    pub(super) fn refine(&self, mut shifts: Vec<u8>) -> Vec<u8> {
        let period = shifts.len();
        for _ in 0..REFINE_ROUNDS {
            let before = shifts.clone();
            for first in 0..period {
                let second = (first + 1) % period;
                let costs = self.pair_costs(&shifts, first, second);
                let current = (usize::from(shifts[first]), usize::from(shifts[second]));
                let pairs = (0..N).flat_map(|a| (0..N).map(move |b| (a, b)));
                // With one shift, only the pairs of the same one are a key
                let pairs = pairs.filter(|(a, b)| first != second || a == b);
                let best = pairs.min_by_key(|&(a, b)| (costs[a][b], (a, b) != current));
                if let Some((a, b)) = best {
                    shifts[first] = a as u8;
                    shifts[second] = b as u8;
                }
            }
            if shifts == before {
                break;
            }
        }
        shifts
    }

    /// The cost of the plaintext's quadgrams (see [`QUADGRAM_TABLE`]) with each pair of shifts at
    /// the places `first` and `second` of the key. Leaves out the quadgrams that are the same with
    /// all of them.
    pub(super) fn pair_costs(&self, shifts: &[u8], first: usize, second: usize) -> [[u32; N]; N] {
        let mut costs = [[0; N]; N];
        for (start, run) in self.letters.windows(4).enumerate() {
            // The index of a quadgram is a sum with a part for each letter
            let mut fixed = 0;
            let mut by_shift = [[0; N]; 2];
            let mut changes = false;
            for ((offset, &letter), weight) in
                run.iter().enumerate().zip([26 * 26 * 26, 676, 26, 1])
            {
                let part = |shift: u8| weight * usize::from(self.alphabets.decrypt(letter, shift));
                let place = (start + offset) % shifts.len();
                if place != first && place != second {
                    fixed += part(shifts[place]);
                    continue;
                }
                changes = true;
                for (shift, sum) in (0..).zip(&mut by_shift[usize::from(place != first)]) {
                    *sum += part(shift);
                }
            }
            if changes {
                for (costs, first) in costs.iter_mut().zip(by_shift[0]) {
                    for (cost, second) in costs.iter_mut().zip(by_shift[1]) {
                        *cost += u32::from(QUADGRAM_TABLE[fixed + first + second]);
                    }
                }
            }
        }
        costs
    }
}

/// Whether `letters` are a pattern that repeats itself, going by their [`repetition`]. A key of
/// the pattern's length can turn it into any words.
pub(super) fn is_pattern(letters: &[u8]) -> bool {
    repetition(letters) > MAX_REPETITION * letters.len() as f64
}

/// log10 of how many keys of this length there are with `N` alphabets, and of any other length that
/// could have been as good.
pub(super) fn log10_keys<const N: usize>(length: usize) -> f64 {
    PERIODS_LOG + length as f64 * (N as f64).log10()
}

/// A key, with its evidence.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Candidate {
    /// The shift for each letter of the key, from 0.
    pub(super) shifts: Vec<u8>,
    /// How many times likelier the plaintext is in English than as random letters, less the
    /// number of keys of this kind, as log10s.
    ///
    /// Random letters have a one in ten chance of a key with an evidence of 1, one in a
    /// hundred of a key with 2 and so on, or less. The same goes for the wrong keys of a
    /// ciphertext.
    pub(super) evidence: f64,
}

/// Sorts keys by their evidence.
pub(super) fn sort_best_first(keys: &mut [Candidate]) {
    keys.sort_by(|a, b| b.evidence.total_cmp(&a.evidence));
}

/// Adds up how many times likelier letters are in English than at random, as a log10.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Evidence {
    /// The last letters.
    run: LetterRun,
    /// The sum.
    pub(super) total: f64,
}

impl Evidence {
    /// Adds a letter, 0 to 25.
    pub(super) fn push(&mut self, letter: u8) {
        self.total += self.run.push(b'A' + letter) + 26f64.log10();
    }
}

/// The evidence that `letters` are a pattern that repeats itself and not a text: how many times
/// likelier that makes them than random letters, as a log10, or 0 if it doesn't.
///
/// A key as long as the pattern can turn `XQKZXQKZXQKZ` into `THATTHATTHAT`, and every
/// repetition would count as more evidence for that key.
pub(super) fn repetition(letters: &[u8]) -> f64 {
    let mut next = HashMap::new();
    let mut evidence = 0.0;
    for run in letters.windows(5) {
        evidence += match next.insert(&run[..4], run[4]) {
            Some(expected) if expected == run[4] => REPEATED,
            Some(_) => NOT_REPEATED,
            None => 0.0,
        };
    }
    evidence.max(0.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::ngrams::quadgram_score;

    /// Vigenère's alphabets.
    fn vigenere() -> Alphabets<26> {
        Alphabets::new(|letter, shift| (letter + 26 - shift) % 26)
    }

    /// The letters of `text` as 0 to 25.
    fn letters_of(text: &str) -> Vec<u8> {
        text.bytes()
            .filter(u8::is_ascii_alphabetic)
            .map(|b| b.to_ascii_uppercase() - b'A')
            .collect()
    }

    /// The bench `medium` plaintext, encrypted with Vigenère and the key LEMON.
    const CIPHERTEXT: &str =
        "Xiqh zp ef hup sxr ytkthuzyes nqxqf zthzwtsx mbq mvubt elq ana, xts xpc mbq l xafps.";

    #[test]
    fn finds_the_shifts_from_letter_pairs() {
        let (alphabets, letters) = (vigenere(), letters_of(CIPHERTEXT));
        let search = KeySearch {
            alphabets: &alphabets,
            letters: &letters,
        };
        let shifts = letters_of("LEMON");
        assert_eq!(search.best_shifts(5), shifts);
        // Twice the key is the key
        let key = search.periodic(shifts.repeat(2));
        assert_eq!(key, search.periodic(shifts.clone()));
        assert_eq!(key.shifts, shifts);
        assert!(key.evidence > 20.0, "{}", key.evidence);
        assert_eq!(search.ranked(1..=20, 3)[0], key);
    }

    #[test]
    fn a_key_of_one_letter_is_found() {
        let (alphabets, letters) = (vigenere(), letters_of("Wkh wuhdvxuh lv exulhg khuh"));
        let search = KeySearch {
            alphabets: &alphabets,
            letters: &letters,
        };
        assert_eq!(search.best_shifts(1), [3]);
        assert_eq!(search.refine(vec![7]), [3]);
    }

    #[test]
    fn refining_corrects_shifts() {
        let (alphabets, letters) = (vigenere(), letters_of(CIPHERTEXT));
        let search = KeySearch {
            alphabets: &alphabets,
            letters: &letters,
        };
        assert_eq!(search.refine(letters_of("LQBON")), letters_of("LEMON"));
    }

    #[test]
    fn pair_costs_are_the_cost_of_the_plaintext() {
        let alphabets = vigenere();
        let letters = &letters_of(CIPHERTEXT)[..30];
        let search = KeySearch {
            alphabets: &alphabets,
            letters,
        };
        // The table has -25 times the log10 probability
        let cost = |shifts: &[u8]| -> f64 {
            let plain = letters.iter().zip(shifts.iter().cycle());
            let plain = plain.map(|(&letter, &shift)| alphabets.decrypt(letter, shift));
            let text: String = plain.map(|letter| char::from(b'A' + letter)).collect();
            -25.0 * quadgram_score(&text).unwrap() * (letters.len() - 3) as f64
        };
        // Shorter keys have the same shift more than once in a quadgram
        for key in ["C", "KE", "KEY", "LEMON", "SECRETS"] {
            let mut shifts = letters_of(key);
            let (first, second) = (shifts.len() - 1, 0);
            let costs = search.pair_costs(&shifts, first, second);
            let mut constant = None;
            for (a, b) in [(0, 0), (3, 3), (25, 25), (5, 0), (0, 17)] {
                if first == second && a != b {
                    continue;
                }
                (shifts[first], shifts[second]) = (a, b);
                let rest = cost(&shifts) - f64::from(costs[usize::from(a)][usize::from(b)]);
                let constant = *constant.get_or_insert(rest);
                assert!((rest - constant).abs() < 0.01, "{key}: {rest} {constant}");
            }
        }
    }

    #[test]
    fn repeated_patterns_are_recognised() {
        let repetition = |text: &str| repetition(&letters_of(text));
        assert!(repetition("SDWQYWRBCWOUSFKOSDWQYWRBCWOUSFKO") > 12.0);
        assert_eq!(repetition(CIPHERTEXT), 0.0);
        assert_eq!(repetition("ABC"), 0.0);
    }
}
