//! Cracks the double transposition: two columnar transpositions, one after the other.
//!
//! The plaintext is written in rows under a first keyword and the columns are read off in
//! the alphabetical order of its letters; the result is written in rows under a second
//! keyword and read off again. `ITWASTHEBESTOFTIMES...` under `ZEBRAS` and then `STRIPE`
//! gives `TFANWSLEIESEHTIFTDESTOWATWFARAIHT...` (see the tests). See
//! <https://en.wikipedia.org/wiki/Transposition_cipher#Double_transposition>.
//!
//! Neither keyword can be recovered, so a key is the numbers under the letters of both:
//! `columns=6, order=6-3-2-4-1-5; columns=6, order=5-6-4-2-3-1`, the first key applied first.
//!
//! For each pair of key lengths, 2 to [`MAX_COLUMNS`] columns each, the outer key is found
//! by hill climbing: a random order is improved by turning blocks of columns while the
//! plaintext, decrypted with the best inner key for that order, reads as English. The inner
//! key is the columnar transposition's letter-pair search, which is exact for up to 9
//! columns. The pairs of key lengths are tried cheapest first, and the search stops as soon
//! as a reading is English enough. If none is, the best few pairs are climbed again from
//! other random orders, shaken when they get stuck.
//!
//! The checker is shown the best reading, if its evidence (how much likelier the plaintext is
//! as English than as random letters, minus log10 of the keys tried) is at least
//! [`MIN_EVIDENCE`]. Of the likeliest readings, the one that is easiest to spell with
//! dictionary words wins, which puts a plaintext turned by whole columns back in its place.

use super::columnar_transposition_decoder::{
    best_orders_of, has_english_letters, improve, pair_indexes, spelling_cost, Key,
};
use super::crack_results::CrackResult;
use super::interface::{check_string_success, Crack, Decoder};
use super::other_languages::{self, layout, Found, Statistics};
use super::playfair_decoder::Rng;
use super::redefence_decoder::ciphertext;
use crate::checkers::lemmeknow_checker::is_marked_ctf_flag;
use crate::checkers::CheckerTypes;
use crate::storage::ngrams::languages::Language;
use crate::storage::ngrams::quadgram_score;
use gibberish_or_not::Sensitivity;
use log::{debug, trace};
use std::fmt;

/// Longest key, in columns, that is tried.
const MAX_COLUMNS: usize = 7;

/// Shortest text that is tried, in characters: each column needs at least two rows.
const MIN_CHARS: usize = 40;

/// How many of the best inner orders by letter pairs are decrypted and scored.
const INNER_ORDERS: usize = 3;

/// How many keys are tried for each pair of key lengths: the swaps of the short climb and
/// the block moves of the longer one. It counts against the evidence.
const TRIED_PER_PAIR: usize = 100;

/// How many pairs of key lengths, with the best score after the first climb, are climbed
/// again with [`KICKS`] shakes.
const CLIMBED: usize = 2;

/// How many times the outer order is shaken and climbed again for those pairs.
const KICKS: usize = 6;

/// The least evidence for a reading to be shown to the checker.
const MIN_EVIDENCE: f64 = 10.0;

/// The evidence at which the search stops trying more key lengths.
const SURE_EVIDENCE: f64 = 15.0;

/// How many of the likeliest readings are compared by [`spelling_cost`].
const SPELLED: usize = 5;

/// What a point of [`spelling_cost`] takes off the evidence when readings are compared.
const SPELLING_WEIGHT: f64 = 0.5;

/// What the evidence gains if a reading is a CTF flag like `picoCTF{...}`.
const FLAG_EVIDENCE: f64 = 5.0;

/// The double transposition cracker. Call:
/// `let decoder = Decoder::<DoubleTranspositionDecoder>::new()` to create one,
/// and `decoder.crack(text, &checker)` to crack `text`.
/// ```
/// use ciphey::checkers::{athena::Athena, checker_type::{Check, Checker}, CheckerTypes};
/// use ciphey::decoders::double_transposition_decoder::DoubleTranspositionDecoder;
/// use ciphey::decoders::interface::{Crack, Decoder};
///
/// let decoder = Decoder::<DoubleTranspositionDecoder>::new();
/// let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
///
/// let result = decoder.crack(
///     "TFANWSLEIESEHTIFTDESTOWATWFARAIHTDESETNTGIAAIIEGTATNTOGWCHOHIESOETSTEOHLEHSFAEIELSSSEIOMWHUATOOYOHABSKFOWOTWHOTHANCISTSPHBTSOWFEAREWMCIFREESSSAFESEIISTOSESIDPTNWTLHEIFSOIMOTF",
///     &checker,
/// );
/// assert!(result.success);
/// assert_eq!(
///     result.unencrypted_text.unwrap()[0],
///     "ITWASTHEBESTOFTIMESITWASTHEWORSTOFTIMESITWASTHEAGEOFWISDOMITWASTHEAGEOFFOOLISHNESSITWASTHEEPOCHOFBELIEFITWASTHEEPOCHOFINCREDULITYITWASTHESEASONOFLIGHTITWASTHESEASONOFDARKNESS"
/// );
/// assert_eq!(
///     result.key.unwrap(),
///     "columns=6, order=6-3-2-4-1-5; columns=6, order=5-6-4-2-3-1"
/// );
/// ```
pub struct DoubleTranspositionDecoder;

impl Crack for Decoder<DoubleTranspositionDecoder> {
    fn new() -> Decoder<DoubleTranspositionDecoder> {
        Decoder {
            name: "Double Transposition",
            description: "A double transposition is two columnar transpositions one after the other, often with different keywords. Tries every pair of key lengths of 2 to 7 columns, climbing the outer order and finding the inner one by English letter statistics.",
            link: "https://en.wikipedia.org/wiki/Transposition_cipher#Double_transposition",
            tags: vec!["double", "transposition", "classic", "cipher"],
            popularity: 0.2,
            phantom: std::marker::PhantomData,
        }
    }

    /// On success the plaintext is the only element of `unencrypted_text`, and `key` is
    /// `columns=6, order=6-3-2-4-1-5; columns=6, order=5-6-4-2-3-1`: for each column of the
    /// plaintext, when it was read, first under the inner key and then under the outer one.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying double transposition with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());
        let reading = ciphertext(text)
            .and_then(|chars| best_english_reading(&chars))
            .filter(|reading| check_string_success(&reading.plaintext, text));
        let Some(reading) = reading else {
            other_languages::crack(text, checker, &mut results, reading_in, DoubleKey::decrypt);
            return results;
        };
        debug!("Double transposition reads {:?}", reading.plaintext);
        let check = checker
            .with_sensitivity(Sensitivity::Low)
            .check(&reading.plaintext);
        if check.is_identified {
            results.update_checker(&check);
            results.key = Some(reading.key.to_string());
            results.unencrypted_text = Some(vec![reading.plaintext]);
        }
        results
    }

    /// Gets the name for the current decoder
    fn get_name(&self) -> &str {
        self.name
    }
    /// Gets the description for the current decoder
    fn get_description(&self) -> &str {
        self.description
    }
    /// Gets the link for the current decoder
    fn get_link(&self) -> &str {
        self.link
    }
    /// Gets all tags for this decoder
    fn get_tags(&self) -> &Vec<&str> {
        &self.tags
    }
    /// Gets the popularity for the current decoder
    fn get_popularity(&self) -> f32 {
        self.popularity
    }
}

/// A double transposition key: the inner key was applied first, the outer key to its output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct DoubleKey {
    /// The key of the first transposition.
    inner: Key,
    /// The key of the second transposition.
    outer: Key,
}

impl DoubleKey {
    /// Undoes the transposition of `chars`.
    fn decrypt(&self, chars: &[char]) -> String {
        let middle: Vec<char> = self.outer.decrypt(chars).chars().collect();
        self.inner.decrypt(&middle)
    }
}

impl fmt::Display for DoubleKey {
    /// `columns=6, order=6-3-2-4-1-5; columns=6, order=5-6-4-2-3-1`
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}; {}", self.inner, self.outer)
    }
}

/// A plaintext that the ciphertext can be read as.
struct Reading {
    /// The key that gives it.
    key: DoubleKey,
    /// The text.
    plaintext: String,
    /// The mean log10 probability of its letters.
    score: f64,
    /// How much likelier it is as English than as random letters, minus log10 of the keys
    /// that were tried.
    evidence: f64,
    /// How many keys were tried to find it.
    tried: usize,
}

impl Reading {
    /// The reading of `chars` under `key`, scored by the `statistics` of a language.
    fn new(chars: &[char], key: DoubleKey, statistics: Statistics) -> Reading {
        let plaintext = key.decrypt(chars);
        let score = score(&plaintext, statistics);
        Reading {
            key,
            plaintext,
            score,
            evidence: 0.0,
            tried: 0,
        }
    }

    /// Fills in the evidence, given how many keys were tried to find the reading.
    fn with_evidence(mut self, tried: usize, statistics: Statistics) -> Reading {
        self.evidence = evidence(&self.plaintext, &self.key, tried, statistics);
        self.tried = tried;
        self
    }
}

/// How likely `plaintext` is by the `statistics` of a language, to compare readings of a text by:
/// the mean log10 probability of its letter quadgrams in English.
fn score(plaintext: &str, statistics: Statistics) -> f64 {
    match statistics {
        Statistics::English => quadgram_score(plaintext).unwrap_or(f64::NEG_INFINITY),
        Statistics::Other(language) => language.order_evidence(plaintext),
    }
}

/// The best reading of `chars` as a double transposition of English, if it has enough evidence.
fn best_english_reading(chars: &[char]) -> Option<Reading> {
    if !has_english_letters(&pair_indexes(chars)) {
        return None;
    }
    best_reading(chars, Statistics::English)
}

/// The best reading of `chars` in another language than English.
fn reading_in(chars: &[char], language: &'static Language) -> Option<Found<DoubleKey>> {
    let reading = best_reading(chars, Statistics::Other(language))?;
    Some(Found {
        log10_keys: log10_keys(&reading.key, reading.tried),
        padding: 0,
        key: reading.key,
    })
}

/// The best reading of `chars` as a double transposition by the `statistics` of a language, if it
/// has enough evidence.
fn best_reading(chars: &[char], statistics: Statistics) -> Option<Reading> {
    if chars.len() < MIN_CHARS {
        return None;
    }
    let lengths = key_lengths(chars.len());
    // Every pair of key lengths, and the keys tried for each, count against the evidence
    let tried = lengths.len() * TRIED_PER_PAIR;
    let mut readings = Vec::new();
    for (inner, outer) in lengths {
        let reading = search(chars, inner, outer, 0, statistics).with_evidence(tried, statistics);
        let sure = reading.evidence >= SURE_EVIDENCE;
        readings.push(reading);
        if sure {
            return best_spelled(chars, readings, statistics);
        }
    }
    // The best few pairs are climbed again, shaken when they get stuck
    let mut ranked: Vec<(f64, usize, usize)> = readings
        .iter()
        .map(|reading| {
            (
                reading.score,
                reading.key.inner.order().len(),
                reading.key.outer.order().len(),
            )
        })
        .collect();
    ranked.sort_by(|a, b| b.0.total_cmp(&a.0));
    for &(_, inner, outer) in ranked.iter().take(CLIMBED) {
        let reading = search(chars, inner, outer, KICKS, statistics);
        readings.push(reading.with_evidence(tried, statistics));
    }
    best_spelled(chars, readings, statistics)
}

/// The pairs of key lengths to try, cheapest first: 2 to [`MAX_COLUMNS`] columns, each with
/// at least two rows.
fn key_lengths(len: usize) -> Vec<(usize, usize)> {
    let most = MAX_COLUMNS.min(len / 2);
    let mut lengths: Vec<(usize, usize)> = (2..=most)
        .flat_map(|inner| (2..=most).map(move |outer| (inner, outer)))
        .collect();
    lengths.sort_by(|&(a, b), &(c, d)| {
        (log_factorial(a) + log_factorial(b))
            .total_cmp(&(log_factorial(c) + log_factorial(d)))
            .then((a, b).cmp(&(c, d)))
    });
    lengths
}

/// log10 of `n` factorial: the number of orders of `n` columns, as a power of ten.
fn log_factorial(n: usize) -> f64 {
    (2..=n).map(|k| (k as f64).log10()).sum()
}

/// The best reading of `chars` with `inner` inner columns and `outer` outer columns, from a
/// random outer order improved by turning blocks of columns, which also turns the plaintext
/// by whole columns. Then `kicks` times the order is shaken and climbed again, to get out
/// of a reading that reads almost as well as English but isn't.
fn search(
    chars: &[char],
    inner: usize,
    outer: usize,
    kicks: usize,
    statistics: Statistics,
) -> Reading {
    let mut random = Rng::new(inner as u64 * 31 + outer as u64 + kicks as u64 * 7919);
    let mut order: Vec<u8> = (0..outer as u8).collect();
    for i in (1..outer).rev() {
        order.swap(i, random.below(i + 1));
    }
    let mut best = climb(chars, inner, &mut order, statistics);
    for _ in 0..kicks {
        let mut shaken = order.clone();
        for _ in 0..2 {
            let (i, j) = (random.below(outer), random.below(outer));
            shaken.swap(i, j);
        }
        let reading = climb(chars, inner, &mut shaken, statistics);
        if reading.score > best.score {
            best = reading;
            order = shaken;
        }
    }
    best
}

/// The best reading found from `order` by turning blocks of columns of the outer key.
fn climb(chars: &[char], inner: usize, order: &mut [u8], statistics: Statistics) -> Reading {
    let mut best = evaluate(chars, inner, order, statistics);
    improve(order, |order| {
        let reading = evaluate(chars, inner, order, statistics);
        if reading.score > best.score {
            best = reading;
        }
        best.score
    });
    best
}

/// The best inner key for the outer key `order`, and the plaintext it gives.
fn evaluate(chars: &[char], inner: usize, order: &[u8], statistics: Statistics) -> Reading {
    let outer = Key::new(order);
    let middle: Vec<char> = outer.decrypt(chars).chars().collect();
    let letters = pair_indexes(&middle);
    let mut best: Option<Reading> = None;
    for key in best_orders_of(&letters, inner, INNER_ORDERS, statistics.pairs()) {
        let plaintext = key.decrypt(&middle);
        let score = score(&plaintext, statistics);
        if best.as_ref().is_none_or(|b| score > b.score) {
            best = Some(Reading {
                key: DoubleKey { inner: key, outer },
                plaintext,
                score,
                evidence: 0.0,
                tried: 0,
            });
        }
    }
    best.expect("the letter-pair search returns at least one order")
}

/// log10 of how many keys there are for as many columns as `key` has, times those that were `tried`.
fn log10_keys(key: &DoubleKey, tried: usize) -> f64 {
    log_factorial(key.inner.order().len())
        + log_factorial(key.outer.order().len())
        + (tried as f64).log10()
}

/// How much likelier `plaintext` is as English, or in another language that the `statistics` are
/// of, than as random letters that are as frequent as in it, as a power of ten, minus log10 of the
/// keys that were tried.
fn evidence(plaintext: &str, key: &DoubleKey, tried: usize, statistics: Statistics) -> f64 {
    let mut letter_evidence = statistics.letter_evidence();
    let mut likelihood = 0.0;
    for letter in plaintext.bytes().filter(u8::is_ascii_alphabetic) {
        likelihood += letter_evidence(letter);
    }
    let flag = if is_marked_ctf_flag(plaintext) {
        FLAG_EVIDENCE
    } else {
        0.0
    };
    likelihood - log10_keys(key, tried) + flag
}

/// The reading that is easiest to spell with dictionary words among the likeliest. There are no
/// words of the other languages, so there it goes by the layout.
fn best_spelled(chars: &[char], readings: Vec<Reading>, statistics: Statistics) -> Option<Reading> {
    let mut readings: Vec<Reading> = readings
        .into_iter()
        .filter(|reading| reading.evidence >= MIN_EVIDENCE)
        .collect();
    readings.sort_by(|a, b| b.evidence.total_cmp(&a.evidence).then(a.key.cmp(&b.key)));
    readings.truncate(SPELLED);
    // Turning the outer key gives the plaintext turned by whole columns, which reads almost
    // as well: words tell them apart
    let turned: Vec<Reading> = readings
        .iter()
        .flat_map(|reading| turned_readings(chars, reading, statistics))
        .collect();
    readings.extend(turned);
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
        .max_by(|a, b| score(a).total_cmp(&score(b)))
}

/// Readings with the inner or the outer key turned by whole columns, which moves letters
/// from one end of the plaintext to the other.
fn turned_readings(chars: &[char], reading: &Reading, statistics: Statistics) -> Vec<Reading> {
    let turn = |order: &[u8], by: usize| {
        let mut turned = order.to_vec();
        turned.rotate_left(by);
        Key::new(&turned)
    };
    let (inner, outer) = (reading.key.inner.order(), reading.key.outer.order());
    let turned_inners = (1..inner.len()).map(|by| DoubleKey {
        inner: turn(inner, by),
        outer: reading.key.outer,
    });
    let turned_outers = (1..outer.len()).map(|by| DoubleKey {
        inner: reading.key.inner,
        outer: turn(outer, by),
    });
    turned_inners
        .chain(turned_outers)
        .map(|key| Reading::new(chars, key, statistics).with_evidence(reading.tried, statistics))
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

    /// The issue's ciphertext and plaintext: `ZEBRAS` and then `STRIPE`.
    const DICKENS: &str = "ITWASTHEBESTOFTIMESITWASTHEWORSTOFTIMESITWASTHEAGEOFWISDOMITWASTHEAGEOFFOOLISHNESSITWASTHEEPOCHOFBELIEFITWASTHEEPOCHOFINCREDULITYITWASTHESEASONOFLIGHTITWASTHESEASONOFDARKNESS";
    const DICKENS_CIPHER: &str = "TFANWSLEIESEHTIFTDESTOWATWFARAIHTDESETNTGIAAIIEGTATNTOGWCHOHIESOETSTEOHLEHSFAEIELSSSEIOMWHUATOOYOHABSKFOWOTWHOTHANCISTSPHBTSOWFEAREWMCIFREESSSAFESEIISTOSESIDPTNWTLHEIFSOIMOTF";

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
        (0..key.order().len())
            .filter_map(read)
            .flat_map(|column| plaintext.chars().skip(column).step_by(key.order().len()))
            .collect()
    }

    /// `plaintext` under the inner keyword and then the outer one.
    fn encrypt_twice(plaintext: &str, inner: &str, outer: &str) -> String {
        encrypt(&encrypt(plaintext, key(inner)), key(outer))
    }

    /// `crack` with the Athena checker.
    fn crack(text: &str) -> CrackResult {
        let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<DoubleTranspositionDecoder>::new().crack(text, &checker)
    }

    /// Asserts that `crack` finds `plaintext` with the two keywords.
    #[track_caller]
    fn assert_cracks(ciphertext: &str, plaintext: &str, inner: &str, outer: &str) {
        let result = crack(ciphertext);
        assert!(result.success, "{ciphertext:?} wasn't cracked");
        assert_eq!(result.unencrypted_text.unwrap(), [plaintext]);
        assert_eq!(
            result.key,
            Some(
                DoubleKey {
                    inner: key(inner),
                    outer: key(outer)
                }
                .to_string()
            )
        );
    }

    #[test]
    fn cracks_the_issue_example() {
        assert_eq!(key("ZEBRAS").to_string(), "columns=6, order=6-3-2-4-1-5");
        assert_eq!(key("STRIPE").to_string(), "columns=6, order=5-6-4-2-3-1");
        assert_eq!(encrypt_twice(DICKENS, "ZEBRAS", "STRIPE"), DICKENS_CIPHER);
        assert_cracks(DICKENS_CIPHER, DICKENS, "ZEBRAS", "STRIPE");
        assert_cracks(&format!("{DICKENS_CIPHER}\n"), DICKENS, "ZEBRAS", "STRIPE");
    }

    #[test]
    fn cracks_other_keys() {
        for (inner, outer) in [
            ("KEY", "GARDEN"),
            ("CIPHER", "LANTERN"),
            ("LANTERN", "GARDEN"),
            ("ZEBRAS", "STRIPE"),
        ] {
            let ciphertext = encrypt_twice(DICKENS, inner, outer);
            assert_cracks(&ciphertext, DICKENS, inner, outer);
        }
    }

    #[test]
    fn cracks_text_with_spaces() {
        for (inner, outer) in [("KEY", "GARDEN"), ("ZEBRAS", "STRIPE")] {
            let ciphertext = encrypt_twice(LIGHTHOUSE, inner, outer);
            assert_cracks(&ciphertext, LIGHTHOUSE, inner, outer);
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
            // Hexadecimal, Base64 and ROT13
            "4d656574206d6520617420746865206f6c64206c69676874686f757365",
            "TWVldCBtZSBhdCB0aGUgb2xkIGxpZ2h0aG91c2UgYWZ0ZXIgbWlkbmlnaHQ=",
            "JREWNERQVFPBIRERQSYRRNGBAPR",
            // A single columnar transposition, and a Redefence
            &encrypt(LIGHTHOUSE, key("GERMAN")),
            "AIVDENWECRLTEERDSOEEFEAOC",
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
    fn decrypt_undoes_encrypt() {
        for (inner, outer) in [("AB", "KEY"), ("KEY", "GARDEN"), ("ZEBRAS", "STRIPE")] {
            for len in [24, 25, 35, 36, 37] {
                let plaintext: String = LIGHTHOUSE.chars().take(len).collect();
                let chars: Vec<char> = encrypt_twice(&plaintext, inner, outer).chars().collect();
                let key = DoubleKey {
                    inner: key(inner),
                    outer: key(outer),
                };
                assert_eq!(key.decrypt(&chars), plaintext, "{inner}, {outer}, {len}");
            }
        }
    }

    #[test]
    fn key_lengths_are_cheapest_first() {
        let lengths = key_lengths(174);
        assert_eq!(lengths.len(), 36);
        assert_eq!(lengths[0], (2, 2));
        assert!(lengths.windows(2).all(|pair| {
            let cost = |(a, b): (usize, usize)| log_factorial(a) + log_factorial(b);
            cost(pair[0]) <= cost(pair[1])
        }));
        // A short text has fewer columns
        assert_eq!(key_lengths(12).len(), 25);
        assert!(key_lengths(12).iter().all(|&(a, b)| a <= 6 && b <= 6));
    }

    #[test]
    fn is_registered_between_columnar_and_redefence() {
        let found = get_decoder_by_name("Double Transposition").components;
        assert_eq!(found.len(), 1);
        assert!(!found[0].get_tags().contains(&"decoder"));
        let decoders = get_all_decoders().components;
        let position = |name: &str| decoders.iter().position(|d| d.get_name() == name);
        let order = [
            "Columnar Transposition",
            "Double Transposition",
            "Redefence",
        ]
        .map(position);
        assert!(order.is_sorted(), "{order:?}");
    }
}
