//! Cracks the Beaufort cipher, finding the key length and the key itself.
//!
//! Beaufort is the reciprocal variant of Vigenère: with key letter K, the letter P is
//! encrypted as C = K − P (mod 26) and decrypted the same way, P = K − C, so encrypting
//! twice with the same key gives the text back. Only ASCII letters change, and they keep
//! their case. Digits, whitespace, punctuation and non-ASCII characters are copied and
//! don't use up a key letter, as in the Vigenère decoder.
//!
//! Since K − C = (25 − C) − (25 − K), a Beaufort ciphertext is a Vigenère ciphertext of
//! the same plaintext once both the text and the key go through Atbash. The key search is
//! the one the Vigenère decoder uses, with Beaufort's alphabets. "Variant Beaufort"
//! (P = C + K) is Vigenère with a negated key, which the Vigenère decoder already cracks, so
//! it isn't handled here.
//!
//! The search, after cheap checks that turn most text away in microseconds (see
//! `passes_gates`: too few letters, other symbols or changes of case inside words, an
//! index of coincidence or letter frequencies like English's, or a Caesar, Atbash or
//! Affine key that reads it as English):
//! 1. from 100 letters on, text whose columns at the best-ranked key length read as Caesar
//!    shifts of English rather than reflected ones is Vigenère, and is left to the
//!    Vigenère decoder,
//! 2. the shared key search ([`KeySearch::ranked`]) ranks the keys of 2 to 29 letters (and
//!    at most a third of the text): for every length it finds the key that gives the most
//!    English letter pairs, and improves the best three with letter quadgrams. When none of
//!    those three has any evidence, every key length is refined as well: letter pairs alone
//!    rank a short text's right key below wrong ones,
//! 3. the checker sees each key's decryption, best first, if its key has enough evidence
//!    ([`is_proven`]): how many times likelier the plaintext is in English than as random
//!    letters, less the number of keys there are to choose from. A key of one letter is
//!    Atbash (Z) or an Affine key with a = 25, which those decoders crack.
//!
//! On 810 test texts (9 English paragraphs, prefixes of 30 to 200 letters, 10 keys of 2
//! to 15 letters) its first version, which had a weaker key search, found 98% of the keys with 15 or more letters of text per key letter,
//! 89% with 10 to 14 and 59% with 6 to 9. The quadgram counts are in
//! `src/storage/ngrams/english_quadgrams.txt`, and the table is the Vigenère autokey
//! cracker's: almost every text that gets as far as the key search here is scored there
//! too, so it is only built once.
//!
//! References: <https://en.wikipedia.org/wiki/Beaufort_cipher>,
//! <https://www.dcode.fr/beaufort-cipher>,
//! <http://practicalcryptography.com/ciphers/classical-era/beaufort/>

use super::affine_decoder::BIGRAM_LOG_PROBS;
use super::crack_results::CrackResult;
use super::interface::{Crack, Decoder};
use super::periodic_key::{is_pattern, repetition, Alphabets, Candidate, KeySearch};
use super::vigenere_decoder::{guess_keys, is_proven, key_string, letter_values};
use crate::checkers::CheckerTypes;
use crate::config::get_config;
use crate::storage::ENGLISH_FREQS;
use gibberish_or_not::Sensitivity;
use log::{debug, trace};
use once_cell::sync::Lazy;

/// Gate 1: the fewest ASCII letters worth searching.
const MIN_LETTERS: usize = 20;

/// Gate 2: there must be at least this many ASCII letters for each character that is
/// neither an ASCII letter nor ASCII whitespace (digits, punctuation, non-ASCII
/// characters), so at most 7.7% of the rest. English and its Beaufort ciphertexts have
/// 2 to 3%, Base64, Base32 and Base58 10 to 18% and the decoder benchmarks' `miss` string
/// 37%.
const LETTERS_PER_OTHER: usize = 12;

/// Gate 3 applies once the text has this many pairs of adjacent ASCII letters. Fewer
/// give a noisy share: one "McDonald" in 20 letters is already one pair in seven.
const MIN_PAIRS_FOR_CASE_GATE: usize = 20;

/// Gate 3: at most one pair of adjacent letters in this many may be a lower-case letter
/// followed by an upper-case one (`aB`). Beaufort keeps each letter's case, and English
/// almost never changes case inside a word: the Affine decoder measured at most one pair
/// in 11 in 4,480 windows of Project Gutenberg books and Ciphey's docs. Base64 does it
/// about one pair in four, and Base64 of text that is mostly digits and spaces, such as
/// binary or Baudot, has almost no digits of its own to fail gate 2 with.
const LOWER_UPPER_PAIRS_ONE_IN: usize = 8;

/// Gate 4 applies from this many letters on. Shorter English varies too much: prefixes of
/// 30 to 60 letters have an index of coincidence as low as 0.049.
const IOC_GATE_LETTERS: usize = 100;

/// Gate 4: the highest index of coincidence. English of 100 letters or more has 0.063 to
/// 0.066 (and so do its Caesar, Atbash and Affine encryptions), Beaufort ciphertexts of it
/// with keys of two or more letters at most 0.057.
const MAX_IOC: f64 = 0.060;

/// Gate 5: the highest mean natural log of the English frequency of each letter. Below 100
/// letters gate 4 lets English through, and transpositions of it (reversed text, rail
/// fence) keep its letters. On windows of 20 to 200 letters of 17 English paragraphs, 90%
/// score above −3.13 (and every window of 100 or more letters above −3.15); their
/// Beaufort ciphertexts never scored above −3.20.
const MAX_ENGLISH_LETTER_LOG_PROB: f64 = -3.15;

/// Gate 6: the highest mean `ln P` per pair of consecutive letters (across word breaks)
/// that the best Caesar, Atbash or Affine key may give, below 40 pairs. With that key the
/// text reads as English letter pairs, and the decoder of that key is cheaper. On windows
/// of 17 English paragraphs: the best key for their affine encryptions scored at least
/// −6.81 (20 to 39 letters, 90% above −5.84), the best key for their Beaufort ciphertexts
/// at most −5.49 (90% below −6.27).
const MAX_AFFINE_PAIR_LOG_PROB_SHORT: f32 = -6.0;

/// Gate 6, from 40 pairs on. The best key for affine encryptions scored at least −6.40
/// (40 to 59 letters), −6.01 (60 to 99) and −5.78 (100 to 200), for Beaufort ciphertexts
/// at most −6.13, −6.68 and −6.93.
const MAX_AFFINE_PAIR_LOG_PROB: f32 = -6.3;

/// Gate 6 only scores this many letters: more don't tell the keys apart any better, and
/// scoring 312 keys on every distinct letter pair of a long text takes a few hundred
/// microseconds.
const AFFINE_GATE_MAX_LETTERS: usize = 150;

/// Gate 7 applies from this many letters on: below it a column is too short to tell a
/// Caesar shift of English from a reflected one.
const VIGENERE_GATE_LETTERS: usize = 100;

/// Gate 7: a text is left to the Vigenère decoder if, at the best-ranked key length, its
/// columns fit English better as Caesar shifts than as reflected (Beaufort) shifts by more
/// than this many nats per letter, divided by the square root of the number of letters
/// (see [`reflection_preference`]). On windows of 100 to 576 letters of 17 English
/// paragraphs this rejected none of 1,080 Beaufort ciphertexts, and 51% of their Vigenère
/// ciphertexts of 100 to 149 letters, 77% of 150 to 199, 97% of 200 to 299 and all longer
/// ones.
const VIGENERE_PREFERENCE_SCALE: f64 = 1.1;

/// How many letters are searched for a pattern that repeats itself.
const REPETITION_LETTERS: usize = 1000;

/// Only this many letters at the start are searched, ten for each letter of the longest key.
const SEARCH_LETTERS: usize = 290;

/// The shortest key searched. A key of one letter is Atbash or Affine.
const MIN_KEY_LENGTH: usize = 2;

/// The longest key searched.
const MAX_KEY_LENGTH: usize = 29;

/// A key needs this many letters of text for each of its own.
const LETTERS_PER_KEY_LETTER: usize = 3;

/// The fewest letters of text each letter of a key may decrypt for the key length that gate 7
/// tests to be estimated. With fewer, a column is too short to tell its index of coincidence
/// from a wrong length's.
const GATE_LETTERS_PER_KEY_LETTER: usize = 6;

/// How many key lengths gate 7 ranks by index of coincidence; it tests the best one.
const GATE_KEY_LENGTHS: usize = 6;

/// How many of the best keys are refined. Refining is most of the cost of a search that finds
/// nothing, as on short Vigenère ciphertexts, which pass the gates. When the best of them has
/// no evidence, [`search_keys`] refines every key length too.
const KEYS_REFINED: usize = 3;

/// The 26 alphabets.
pub(super) static ALPHABETS: Lazy<Alphabets<26>> =
    Lazy::new(|| Alphabets::new(|letter, shift| beaufort(shift, letter)));

/// The Beaufort cracker. Call:
/// `let decoder = Decoder::<BeaufortDecoder>::new()` to create one,
/// and `decoder.crack(text, &checker)` to crack `text`.
/// ```
/// use ciphey::decoders::beaufort_decoder::BeaufortDecoder;
/// use ciphey::decoders::interface::{Crack, Decoder};
/// use ciphey::checkers::{athena::Athena, CheckerTypes, checker_type::{Check, Checker}};
///
/// let decoder = Decoder::<BeaufortDecoder>::new();
/// let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
///
/// // Encrypted with the key LEMON
/// let result = decoder.crack(
///     "Zaiv bh et vgh qbl cdyfvgxkuk nglix bdbzghel mbk knebh sxi cnw, lfk dhg mbk l lyxle.",
///     &checker,
/// );
/// assert!(result.success);
/// assert_eq!(
///     result.unencrypted_text.unwrap()[0],
///     "Meet me at the old lighthouse after midnight and bring the map, the key and a torch."
/// );
/// assert_eq!(result.key.unwrap(), "LEMON");
/// ```
pub struct BeaufortDecoder;

impl Crack for Decoder<BeaufortDecoder> {
    fn new() -> Decoder<BeaufortDecoder> {
        Decoder {
            name: "Beaufort",
            description: "Beaufort cipher, the reciprocal Vigenère variant P = K − C. Finds the key length and key automatically. Uses Low sensitivity for gibberish detection.",
            link: "https://en.wikipedia.org/wiki/Beaufort_cipher",
            tags: vec!["beaufort", "vigenere", "polyalphabetic", "substitution", "classical", "reciprocal"],
            popularity: 0.4,
            phantom: std::marker::PhantomData,
        }
    }

    /// Searches for the key. On success the plaintext is the only element of
    /// `unencrypted_text` and `key` holds the key in capitals. When the checker accepts
    /// none of the decryptions but the best one still has enough evidence, that one is
    /// returned unconfirmed, with its key, so the search can keep decoding it.
    ///
    /// Decryptions are checked with Low sensitivity, like the other classical ciphers.
    /// Without whitespace the English checker scores them by their quadgrams.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying Beaufort with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());
        let keys = rank_keys(text);
        if keys.is_empty() {
            trace!("Beaufort found no key worth checking");
            return results;
        }
        let checker = checker.with_sensitivity(Sensitivity::Low);
        let mut confirm = |plaintext: &str| {
            let check = checker.check(plaintext);
            check.is_identified.then_some(check)
        };
        // With a crib, the crib alone decides which of the keys is right
        let crib = get_config().regex.is_some();
        match solve(text, keys, crib, &mut confirm) {
            Outcome::Confirmed {
                plaintext,
                key,
                check,
            } => {
                debug!("Beaufort found key {key}");
                results.unencrypted_text = Some(vec![plaintext]);
                results.update_checker(&check);
                results.key = Some(key);
            }
            Outcome::Unconfirmed { plaintext, key } => {
                debug!("Beaufort best guess, key {key}: {plaintext}");
                results.unencrypted_text = Some(vec![plaintext]);
                results.key = Some(key);
            }
            Outcome::Failed => trace!("Beaufort found no key"),
        }
        results
    }

    fn best_guesses(&self, text: &str) -> Vec<(String, String)> {
        if !passes_gates(text) {
            return Vec::new();
        }
        let keys = guess_keys(text, &ALPHABETS).into_iter();
        keys.map(|key| (decrypt(text, &key), key)).collect()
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

/// What [`solve`] found. `T` is what the checker returns.
enum Outcome<T> {
    /// The checker accepted this decryption.
    Confirmed {
        /// The decryption of the whole text.
        plaintext: String,
        /// Its key, in capitals.
        key: String,
        /// What the checker said.
        check: T,
    },
    /// The checker accepted nothing, but this decryption reads like English.
    Unconfirmed {
        /// The decryption of the whole text.
        plaintext: String,
        /// Its key, in capitals.
        key: String,
    },
    /// Nothing worth returning.
    Failed,
}

/// Cracks `text` with `keys`, what [`rank_keys`] found for it: shows the decryptions,
/// best first, to `confirm` until it returns `Some`. A decryption is only shown if its key
/// has enough evidence ([`is_proven`]), unless a crib decides (`crib`). When `confirm`
/// accepts none of them, the first one shown is returned unconfirmed.
fn solve<T>(
    text: &str,
    keys: Vec<Candidate>,
    crib: bool,
    confirm: &mut dyn FnMut(&str) -> Option<T>,
) -> Outcome<T> {
    let mut unconfirmed: Option<(String, String)> = None;
    for candidate in keys {
        let key = key_string(&candidate.shifts);
        let plaintext = decrypt(text, &key);
        if !crib && !is_proven(&plaintext, candidate.evidence) {
            continue;
        }
        if let Some(check) = confirm(&plaintext) {
            trace!(
                "Beaufort key {key} (evidence {:.1}) confirmed",
                candidate.evidence
            );
            return Outcome::Confirmed {
                plaintext,
                key,
                check,
            };
        }
        unconfirmed.get_or_insert((plaintext, key));
    }
    match unconfirmed {
        Some((plaintext, key)) => Outcome::Unconfirmed { plaintext, key },
        None => Outcome::Failed,
    }
}

/// The keys worth showing the checker for `text`, best first, with their evidence: what
/// [`KeySearch::ranked`] finds, less the evidence of a repeated pattern. Empty if `text`
/// fails [`passes_gates`].
fn rank_keys(text: &str) -> Vec<Candidate> {
    if !passes_gates(text) {
        return Vec::new();
    }
    search_keys(text)
}

/// [`rank_keys`] without the gates. `text` has at least [`MIN_LETTERS`] ASCII letters.
fn search_keys(text: &str) -> Vec<Candidate> {
    let cipher: Vec<u8> = letter_values(text).collect();
    let start = &cipher[..cipher.len().min(REPETITION_LETTERS)];
    if is_pattern(start) {
        trace!("Beaufort: the text is a pattern that repeats itself");
        return Vec::new();
    }
    let letters = cipher_letters(text);
    if let Some(&best) = likely_key_lengths(&letters).first() {
        if looks_like_vigenere(&letters, best) {
            trace!("Beaufort: the columns at key length {best} read as Vigenère");
            return Vec::new();
        }
    }
    let sample = &cipher[..cipher.len().min(SEARCH_LETTERS)];
    let search = KeySearch {
        alphabets: &*ALPHABETS,
        letters: sample,
    };
    let longest = MAX_KEY_LENGTH.min(sample.len() / LETTERS_PER_KEY_LETTER);
    let repetition = repetition(sample);
    // With a crib, the crib alone decides
    let crib = get_config().regex.is_some();
    let mut keys = search.ranked(
        MIN_KEY_LENGTH..=longest,
        if crib { MAX_KEY_LENGTH } else { KEYS_REFINED },
    );
    // When the best of the keys refined has no evidence at all, letter pairs have not told
    // the key lengths apart: refine every one of them, as a crib does. A short text's right
    // key can be ranked well below wrong ones by letter pairs alone (the 41-letter WINTER
    // text: its rough key ranks 5th of 12 lengths at -23.6, and refines to 10.0).
    if !crib && keys.first().is_some_and(|key| key.evidence < 0.0) {
        keys = search.ranked(MIN_KEY_LENGTH..=longest, MAX_KEY_LENGTH);
    }
    trace!(
        "Beaufort keys: {:?}",
        keys.iter()
            .map(|key| (key_string(&key.shifts), key.evidence))
            .collect::<Vec<_>>()
    );
    keys.into_iter()
        // A key of one letter is Atbash or Affine, which their own decoders crack
        .filter(|key| key.shifts.len() >= MIN_KEY_LENGTH)
        .map(|key| Candidate {
            shifts: key.shifts,
            evidence: key.evidence - repetition,
        })
        .collect()
}

/// The cheap checks, in one pass over the text: at least [`MIN_LETTERS`] ASCII letters,
/// at most one other character (not whitespace) per [`LETTERS_PER_OTHER`] letters, few
/// changes from lower to upper case between adjacent letters (see
/// [`LOWER_UPPER_PAIRS_ONE_IN`]), and from [`IOC_GATE_LETTERS`] letters on an index of
/// coincidence of at most [`MAX_IOC`], below English's. Shorter texts must not have
/// English letter frequencies already ([`MAX_ENGLISH_LETTER_LOG_PROB`]), and no Caesar,
/// Atbash or Affine key may turn them into English letter pairs (see
/// [`reads_as_affine_english`]).
fn passes_gates(text: &str) -> bool {
    let mut counts = [0u32; 26];
    let mut letters = 0usize;
    let mut other = 0usize;
    // Adjacent pairs of ASCII letters, and those that are lower case then upper case
    let mut pairs = 0usize;
    let mut lower_upper_pairs = 0usize;
    let mut previous_letter: Option<u8> = None;
    for byte in text.bytes() {
        if byte.is_ascii_alphabetic() {
            counts[usize::from(byte.to_ascii_uppercase() - b'A')] += 1;
            letters += 1;
            if let Some(previous) = previous_letter {
                pairs += 1;
                if previous.is_ascii_lowercase() && byte.is_ascii_uppercase() {
                    lower_upper_pairs += 1;
                }
            }
            previous_letter = Some(byte);
        } else {
            previous_letter = None;
            if !byte.is_ascii_whitespace() && !is_utf8_continuation(byte) {
                // Counts every character that isn't an ASCII letter or whitespace once
                other += 1;
            }
        }
    }
    if letters < MIN_LETTERS || other * LETTERS_PER_OTHER > letters {
        return false;
    }
    if pairs >= MIN_PAIRS_FOR_CASE_GATE && lower_upper_pairs * LOWER_UPPER_PAIRS_ONE_IN > pairs {
        return false;
    }
    if letters >= IOC_GATE_LETTERS && index_of_coincidence(&counts, letters) > MAX_IOC {
        return false;
    }
    english_letter_log_prob(&counts, letters) <= MAX_ENGLISH_LETTER_LOG_PROB
        && !reads_as_affine_english(text)
}

/// The mean natural log of the English frequency of each of the `total` letters counted
/// in `counts`.
fn english_letter_log_prob(counts: &[u32; 26], total: usize) -> f64 {
    let sum: f64 = counts
        .iter()
        .zip(ENGLISH_FREQS)
        .map(|(&count, frequency)| f64::from(count) * frequency.ln())
        .sum();
    sum / total.max(1) as f64
}

/// Whether the identity, a Caesar shift, Atbash or another Affine key turns the pairs of
/// consecutive ASCII letters of `text` (across word breaks, the first
/// [`AFFINE_GATE_MAX_LETTERS`] letters) into pairs that are as likely in English as
/// [`MAX_AFFINE_PAIR_LOG_PROB`] says, scored with the Affine decoder's letter-pair table.
/// Such text is plain English or one of those ciphers, which their own decoders crack, and
/// not worth a Beaufort key search. Stops at the first key that does, so English and its
/// Caesar shifts take a few microseconds and Beaufort ciphertexts, which try all 312 keys,
/// a few dozen.
fn reads_as_affine_english(text: &str) -> bool {
    let mut pair_counts = [[0u16; 26]; 26];
    let mut previous: Option<usize> = None;
    let mut total = 0usize;
    let letters = text
        .bytes()
        .filter(u8::is_ascii_alphabetic)
        .take(AFFINE_GATE_MAX_LETTERS);
    for byte in letters {
        let letter = usize::from(byte.to_ascii_uppercase() - b'A');
        if let Some(first) = previous {
            pair_counts[first][letter] = pair_counts[first][letter].saturating_add(1);
            total += 1;
        }
        previous = Some(letter);
    }
    let pairs: Vec<(usize, usize, f32)> = pair_counts
        .iter()
        .enumerate()
        .flat_map(|(first, row)| {
            row.iter()
                .enumerate()
                .filter(|(_, &count)| count > 0)
                .map(move |(second, &count)| (first, second, f32::from(count)))
        })
        .collect();
    let limit = if total < 40 {
        MAX_AFFINE_PAIR_LOG_PROB_SHORT
    } else {
        MAX_AFFINE_PAIR_LOG_PROB
    } * total as f32;
    let log_probs = &*BIGRAM_LOG_PROBS;
    // The identity and Caesar shifts first, then Atbash and its shifts: the likeliest
    AFFINE_MULTIPLIERS.iter().any(|&a| {
        (0..26).any(|b| {
            let table: [usize; 26] = std::array::from_fn(|c| (a * c + b) % 26);
            let score: f32 = pairs
                .iter()
                .map(|&(first, second, count)| count * log_probs[table[first]][table[second]])
                .sum();
            score >= limit
        })
    })
}

/// The multipliers of the Affine keys p = a·c + b, the identity's first and Atbash's next.
const AFFINE_MULTIPLIERS: [usize; 12] = [1, 25, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23];

/// Whether `byte` continues a multi-byte UTF-8 character.
fn is_utf8_continuation(byte: u8) -> bool {
    byte & 0xC0 == 0x80
}

/// Index of coincidence: the chance that two letters picked at random are the same.
fn index_of_coincidence(counts: &[u32; 26], total: usize) -> f64 {
    if total < 2 {
        return 0.0;
    }
    let pairs: u64 = counts
        .iter()
        .map(|&n| u64::from(n) * u64::from(n.saturating_sub(1)))
        .sum();
    pairs as f64 / (total as f64 * (total - 1) as f64)
}

/// The [`GATE_KEY_LENGTHS`] key lengths, from [`MIN_KEY_LENGTH`] to [`MAX_KEY_LENGTH`]
/// and at most a [`GATE_LETTERS_PER_KEY_LETTER`]th of the text, whose columns (the letters
/// that one key letter decrypts) have the highest average index of coincidence. A column
/// of the right length is a Caesar shift of English, with English's index of
/// coincidence; a wrong one mixes several shifts and has a lower one. Shorter lengths
/// come first on ties.
fn likely_key_lengths(letters: &[usize]) -> Vec<usize> {
    let longest = MAX_KEY_LENGTH.min(letters.len() / GATE_LETTERS_PER_KEY_LETTER);
    let mut lengths: Vec<(f64, usize)> = (MIN_KEY_LENGTH..=longest)
        .map(|length| (mean_column_coincidence(letters, length), length))
        .collect();
    // A stable sort, so ties keep the shorter length first
    lengths.sort_by(|a, b| b.0.total_cmp(&a.0));
    lengths
        .into_iter()
        .take(GATE_KEY_LENGTHS)
        .map(|(_, length)| length)
        .collect()
}

/// The average index of coincidence of the `length` columns of `letters`.
fn mean_column_coincidence(letters: &[usize], length: usize) -> f64 {
    let total: f64 = (0..length)
        .map(|column| {
            let mut counts = [0u32; 26];
            let mut size = 0;
            for &letter in letters[column..].iter().step_by(length) {
                counts[letter] += 1;
                size += 1;
            }
            index_of_coincidence(&counts, size)
        })
        .sum();
    total / length as f64
}

/// Gate 7: whether, from [`VIGENERE_GATE_LETTERS`] letters on, the columns of `letters`
/// for a key of `length` letters fit English letter frequencies so much better as Caesar
/// shifts (Vigenère) than as reflected shifts (Beaufort) that the text is a Vigenère
/// ciphertext, which the Vigenère decoder cracks. See [`VIGENERE_PREFERENCE_SCALE`].
fn looks_like_vigenere(letters: &[usize], length: usize) -> bool {
    letters.len() >= VIGENERE_GATE_LETTERS
        && reflection_preference(letters, length)
            < -VIGENERE_PREFERENCE_SCALE / (letters.len() as f64).sqrt()
}

/// How much better, in nats per letter, the columns of `letters` for a key of `length`
/// letters fit English letter frequencies as reflected shifts, `k − c` (Beaufort), than
/// as Caesar shifts, `c − k` (Vigenère), each with its best key letter. Positive for
/// Beaufort ciphertexts, negative for Vigenère ones, near 0 for random letters.
fn reflection_preference(letters: &[usize], length: usize) -> f64 {
    let log_freqs = ENGLISH_FREQS.map(f64::ln);
    let mut total = 0.0;
    for column in 0..length {
        let mut counts = [0u32; 26];
        for &letter in letters[column..].iter().step_by(length) {
            counts[letter] += 1;
        }
        let mut best_reflected = f64::NEG_INFINITY;
        let mut best_shifted = f64::NEG_INFINITY;
        for key in 0..26 {
            let mut reflected = 0.0;
            let mut shifted = 0.0;
            for (cipher, &count) in counts.iter().enumerate() {
                let count = f64::from(count);
                reflected += count * log_freqs[(key + 26 - cipher) % 26];
                shifted += count * log_freqs[(cipher + 26 - key) % 26];
            }
            best_reflected = best_reflected.max(reflected);
            best_shifted = best_shifted.max(shifted);
        }
        total += best_reflected - best_shifted;
    }
    total / letters.len().max(1) as f64
}

/// The ASCII letters of `text` as 0 to 25.
fn cipher_letters(text: &str) -> Vec<usize> {
    letter_values(text).map(usize::from).collect()
}

/// Beaufort with key letter `key` on `letter`, both 0 to 25. It encrypts and decrypts.
fn beaufort(key: u8, letter: u8) -> u8 {
    (key + 26 - letter) % 26
}

/// Decrypts (or encrypts: Beaufort is its own inverse) `text` with `key`. ASCII letters
/// are decrypted with the key's letters in turn and keep their case; everything else is
/// copied and uses up no key letter. Letters of the key may be in either case and
/// anything else in it is ignored; a key without letters leaves the text as it is.
pub(crate) fn decrypt(text: &str, key: &str) -> String {
    let shifts: Vec<u8> = key
        .bytes()
        .filter(u8::is_ascii_alphabetic)
        .map(|byte| byte.to_ascii_uppercase() - b'A')
        .collect();
    if shifts.is_empty() {
        return text.to_string();
    }
    let mut next = 0;
    text.chars()
        .map(|c| {
            if !c.is_ascii_alphabetic() {
                return c;
            }
            let base = if c.is_ascii_uppercase() { b'A' } else { b'a' };
            let shift = shifts[next % shifts.len()];
            next += 1;
            char::from(base + beaufort(shift, c as u8 - base))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkers::{
        athena::Athena,
        checker_result::CheckResult,
        checker_type::{Check, Checker},
    };

    // Test vectors from the implementation plan in
    // https://github.com/bee-san/Ciphey/issues/1002. The ciphertexts were made with a
    // case-preserving Beaufort and match, on their letters, pycipher 0.5.2
    // `Beaufort(key).encipher` (round-tripped with `Beaufort.decipher`) and secretpy 0.12
    // `Beaufort().encrypt`; `vectors_match_their_keys` re-encrypts them.

    /// The decoder benchmarks' medium plaintext.
    const LIGHTHOUSE: &str =
        "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.";
    /// [`LIGHTHOUSE`] with the key LEMON.
    const LEMON_CIPHERTEXT: &str =
        "Zaiv bh et vgh qbl cdyfvgxkuk nglix bdbzghel mbk knebh sxi cnw, lfk dhg mbk l lyxle.";

    /// No punctuation, key SECRET.
    const SECRET_PLAINTEXT: &str =
        "Defend the east wall of the castle at dawn and hold it until the relief column arrives";
    /// [`SECRET_PLAINTEXT`] with the key SECRET.
    const SECRET_CIPHERTEXT: &str =
        "Paxnrq zxy nebz icgt fn lvn ctalrn ea pege egp xogb lz kpywi zxy aaikax pqiysp rnckjyz"; // codespell:ignore pege

    /// Key CASTLE.
    const CASTLE_PLAINTEXT: &str = "Defend the east wall of the castle at dawn and hold it until the relief column arrives, then fall back to the keep.";
    /// [`CASTLE_PLAINTEXT`] with the key CASTLE.
    const CASTLE_CIPHERTEXT: &str = "Zwnpyb jto plmj esia qx hlp jekhhp ll zawg lrz teii wj gfadt jto chtuwn rxtiof tunufob, sxyn ntat baqj sq jto jhan.";

    /// The 174-letter Dickens text the monoalphabetic substitution tests use.
    const DICKENS: &str = "It was the best of times, it was the worst of times, it was the age of wisdom, it was the age of foolishness, it was the epoch of belief, it was the epoch of incredulity, it was the season of Light, it was the season of Darkness";
    /// [`DICKENS`] with the key CIPHEY.
    const CIPHEY_CIPHERTEXT: &str = "Up thm fve odmf od wzsuk, aw leg jbl lqhkp bc lqqex, zl ccq waa ywe bc iqkfbv, wf gix oxu ccl tz touezmrpexp, wf gix oxu ytbfx kx hlwwux, aw leg jbl dpkab bc wlarleknupr, zl ccq waa gyixtr kx Xhbxf, up thm fve xdegov bc Bylycdmg";

    /// [`DICKENS`] without spaces or punctuation, in capitals.
    const DICKENS_UNSPACED: &str = "ITWASTHEBESTOFTIMESITWASTHEWORSTOFTIMESITWASTHEAGEOFWISDOMITWASTHEAGEOFFOOLISHNESSITWASTHEEPOCHOFBELIEFITWASTHEEPOCHOFINCREDULITYITWASTHESEASONOFLIGHTITWASTHESEASONOFDARKNESS";
    /// [`DICKENS_UNSPACED`] with the key CIPHEY.
    const CIPHEY_UNSPACED: &str = "UPTHMFVEODMFODWZSUKAWLEGJBLLQHKPBCLQQEXZLCCQWAAYWEBCIQKFBVWFGIXOXUCCLTZTOUEZMRPEXPWFGIXOXUYTBFXKXHLWWUXAWLEGJBLDPKABBCWLARLEKNUPRZLCCQWAAGYIXTRKXXHBXFUPTHMFVEXDEGOVBCBYLYCDMG";

    /// The decoder benchmarks' long plaintext.
    const LONG_PLAINTEXT: &str = "Ciphey is an automated decoding tool. You give it encrypted or encoded text and it tries to work out what was done to it, without you having to know the key or even the cipher. It searches through many possible decodings, checks each candidate to see whether it looks like English or matches a known pattern such as an email address, and stops when it finds something that reads like plaintext. Most of the time this takes less than a second, which makes it handy for capture the flag challenges, puzzle hunts and for anyone who stumbles across a strange string in a log file.";
    /// [`LONG_PLAINTEXT`] with the key FORTIFICATION.
    const FORTIFICATION_CIPHERTEXT: &str = "Dgcmeh ak ag iuurcraec fyyffgaz vdfx. Hui ulnk fm kerrhtjwq ux jsmdqec pyda ibk xv ycabq jm xuxd ruy xbfp gab faab vd lp, jajtfov pru ktnxvw hf ybzj vkp ybk oj pnka mhn raqbyj. Lp wjfxpmen pvjfoig toev trqkssxk kbmdqasck, ymemdn krrb dipxlfoub vd beb mvwabkw xv gfuvq rsje Kazdjbb rr qaaghjn o hgujv naapkws wxrb fq cn pwofu ooqrbqk, agf wurzz xbbv uh oabkn wdhembunn phnm xntfn xuqp tdnxbyplm. Woia uj uyk ylwb pvsb podbw gpqn pvag i wjdaeq, myaat hiejn gy misfe vfr mnqvxce mby viii lyogiescyi, eopouk kzvmq cnq daw fbtfvb mvm bpubednb idroib i wuooene nplsgc ga f ddn dxxy.";

    /// The issue's example, from pycipher 0.5.2 `Beaufort('FORTIFICATION')`: 28 letters
    /// for a 13-letter key, too few to find it.
    const ISSUE_CIPHERTEXT: &str = "CKMPVCPVWPIWUJOGIUAPVWRIWUUK";
    /// The plaintext of [`ISSUE_CIPHERTEXT`].
    const ISSUE_PLAINTEXT: &str = "DEFENDTHEEASTWALLOFTHECASTLE";

    /// The atbash decoder benchmarks' medium input: Beaufort with the key Z.
    const ATBASH_CIPHERTEXT: &str =
        "Nvvg nv zg gsv low ortsgslfhv zugvi nrwmrtsg zmw yirmt gsv nzk, gsv pvb zmw z glixs.";
    /// Beaufort with the key D, which is Affine with a = 25, b = 3.
    const KEY_D_CIPHERTEXT: &str =
        "Rzzk rz dk kwz psa svxwkwpjlz dykzm rvaqvxwk dqa cmvqx kwz rdo, kwz tzf dqa d kpmbw.";

    /// The Vigenère decoder benchmarks' inputs (keys KEY and LEMON).
    const VIGENERE_MEDIUM: &str =
        "Wicd qc kx rri mvh jskfdlmewc kjrov kshlskfd eln fpsre dlc wen, dlc uiw krb k xmbgf.";
    /// See [`VIGENERE_MEDIUM`].
    const VIGENERE_LONG: &str = "Nmbvrj me oa lyfczlxqr qpgarvyk fcbw. Cai ttzq wg proflaxqr bc izqboip hrix mbq tx ffvpw fc jzvw che atog hee rbyi fc ve, auhuzyf mbf lmjvyk fc xysi hup oqm bc ihsa elq qvalqf. Ve wqoenlqg gsvaits qmbl asegvmpq rrnspwarw, ovrnoe snnl ooaompogp xa grp atsgsid wg wsayf wmws Rykxwfs sd anegtsf l ozcjy tmhgpvz ghnl mg ny iyovw eprepwe, oao wfccd atsa tx rwaow eczpxtwar xtog cimrf wmws cweubgpbf. Abdx at gsi fwzp xtwf eewsf wieg gsez o fpgabq, hluqu xewsf tx toaoc rce nebhhci fvr qpmu psexzrykqg, cfdlzr syzhf lrp tbc ezmbyi ivb dxgaowie opcseg n dxdoari ehetrs wa l pau stpq.";

    /// The decoder benchmarks' `miss` input.
    const MISS: &str =
        "T00 l3= ox+#G WKyV pajU6j qxH@ %B4+a 5Pn^ 7p_v1q 9sLvu *+36i R5rL&3 mVJZI iO0 Ut8_m COTV";

    /// The Autokey test vector of https://github.com/bee-san/Ciphey/issues/1003.
    const AUTOKEY: &str =
        "Wicf qi tf xhx hsh ztjsbnvnzs uxxew fmuzqjub guw belox buk fht, fht dlc krb a grrvv.";

    /// The search benchmarks' Base64 input.
    const BASE64: &str = "TWVldCBtZSBhdCB0aGUgb2xkIGxpZ2h0aG91c2UgYWZ0ZXIgbWlkbmlnaHQgYW5kIGJyaW5nIHRoZSBtYXAsIHRoZSBrZXkgYW5kIGEgdG9yY2gu";

    /// Base64 of Baudot code (tests/baudot_decoder.rs): 87 letters and one `=`, so only
    /// its changes of case give it away. The checker accepted a decryption of it once.
    const BASE64_OF_DIGITS: &str =
        "MTAxMDAgMDAwMDEgMTAwMTAgMTAwMTAgMTEwMDAgMDAxMDAgMTAwMTEgMTEwMDAgMDEwMTAgMTAwMTAgMDEwMDE=";

    /// Every vector the cracker solves: (ciphertext, key, plaintext).
    const SOLVED: [(&str, &str, &str); 6] = [
        (LEMON_CIPHERTEXT, "LEMON", LIGHTHOUSE),
        (SECRET_CIPHERTEXT, "SECRET", SECRET_PLAINTEXT),
        (CASTLE_CIPHERTEXT, "CASTLE", CASTLE_PLAINTEXT),
        (CIPHEY_CIPHERTEXT, "CIPHEY", DICKENS),
        (CIPHEY_UNSPACED, "CIPHEY", DICKENS_UNSPACED),
        (FORTIFICATION_CIPHERTEXT, "FORTIFICATION", LONG_PLAINTEXT),
    ];

    fn athena() -> CheckerTypes {
        CheckerTypes::CheckAthena(Checker::<Athena>::new())
    }

    /// Runs `crack` with the Athena checker.
    fn crack(text: &str) -> CrackResult {
        Decoder::<BeaufortDecoder>::new().crack(text, &athena())
    }

    /// `x` with every ASCII letter Caesar-shifted by `shift`.
    fn caesar(text: &str, shift: u8) -> String {
        text.chars()
            .map(|c| match c {
                'a'..='z' => char::from(b'a' + (c as u8 - b'a' + shift) % 26),
                'A'..='Z' => char::from(b'A' + (c as u8 - b'A' + shift) % 26),
                other => other,
            })
            .collect()
    }

    #[test]
    fn vectors_match_their_keys() {
        for (ciphertext, key, plaintext) in SOLVED {
            assert_eq!(decrypt(ciphertext, key), plaintext, "{key}");
            // Beaufort is its own inverse
            assert_eq!(decrypt(plaintext, key), ciphertext, "{key}");
        }
        assert_eq!(decrypt(ISSUE_CIPHERTEXT, "FORTIFICATION"), ISSUE_PLAINTEXT);
        assert_eq!(decrypt(ATBASH_CIPHERTEXT, "Z"), LIGHTHOUSE);
        assert_eq!(decrypt(KEY_D_CIPHERTEXT, "D"), LIGHTHOUSE);
    }

    #[test]
    fn cracks_every_vector() {
        for (ciphertext, key, plaintext) in SOLVED {
            let result = crack(ciphertext);
            assert!(result.success, "{key}: {:?}", result.unencrypted_text);
            assert_eq!(
                result.unencrypted_text,
                Some(vec![plaintext.to_string()]),
                "{key}"
            );
            assert_eq!(result.key.as_deref(), Some(key));
            assert_eq!(result.decoder, "Beaufort");
        }
    }

    /// Short held-out sentences without spaces, 20 to 39 letters, that the shared key
    /// search finds: (ciphertext, key, plaintext). The first four have word keys and the
    /// last four random-letter keys. The cracker's own search before the shared one found
    /// 11 of 60 word-key and 12 of 60 random-letter texts of this length, and missed these.
    const SHORT: [(&str, &str, &str); 8] = [
        ("wxcymthtjkealaznstfbyo", "SECRET", "whatsallthathedemanded"),
        (
            "wnmqkxryvultcaisxmvziwyuvzez",
            "LEMON",
            "praydonottalkofthatodiousman",
        ),
        (
            "skaugchrnhcgaxtnlacrxjyrqdgwoadm",
            "ORANGE",
            "whatachangeyouhavemadeinyourself",
        ),
        (
            "yutcsddbjcweeavamxhuavqxfilracdaanwy",
            "WINTER",
            "yourmotherinsistsuponyouracceptingit",
        ),
        ("joyquimoyqunhhesvass", "FVYJCA", "whatisthatinyourhand"),
        (
            "ijspanysqkmayfqmdnqxphivr",
            "QLGJL",
            "icouldnotbelieveittobeyou",
        ),
        (
            "nihuxmxeoplwmxhlqlwxfrvildwchei",
            "LWBEKAT",
            "youknowhimtoowelltodoubttherest",
        ),
        (
            "kqbkkwelxappcrlxavuidlxtauwyatzvvcpzmd",
            "DXBDNKK",
            "thatdogsaboyitsabitchsaidtomdecisively",
        ),
    ];

    #[test]
    fn cracks_short_sentences_without_spaces() {
        for (ciphertext, key, plaintext) in SHORT {
            let result = crack(ciphertext);
            assert!(result.success, "{key}: {:?}", result.unencrypted_text);
            assert_eq!(
                result.unencrypted_text,
                Some(vec![plaintext.to_string()]),
                "{key}"
            );
            assert_eq!(result.key.as_deref(), Some(key));
        }
    }

    #[test]
    fn cracks_a_short_text_whose_rough_key_ranks_below_the_best() {
        // 41 letters, key WINTER. Letter pairs alone rank its rough key (WJNTEP, -23.6) 5th
        // of the 12 key lengths, below three wrong ones (-17.4, -20.3, -23.2) that refine to
        // -10.7, -15.4 and -13.0; refining every length finds WINTER at 10.0.
        let ciphertext = "owhljjjczzllfejgtdiyncqxjfvzylsqupblwpvsg";
        let plaintext = "imgivingoutgreenlookaroundsuggestedgatsby";
        let result = crack(ciphertext);
        assert!(result.success, "{:?}", result.unencrypted_text);
        assert_eq!(result.unencrypted_text, Some(vec![plaintext.to_string()]));
        assert_eq!(result.key.as_deref(), Some("WINTER"));
    }

    #[test]
    fn rejects_short_text_that_is_not_beaufort() {
        // Random letters, shuffled English and Vigenère ciphertexts of 20 to 39 letters
        // without spaces. A key of up to a third of the text can fit any of them, and
        // only the evidence tells a right key from the wrong ones.
        for text in [
            "tixlzwxuqaoyhubfdlph",
            "mrdshaxgnifymfyzcettoeeaagy",
            "gffjkgrvugfwgmjalnfeickjtsatvwkcj",
            "ljpwkfppwfbiaxlmarznlmsaobwftgdyholqlqi",
            // Shuffled English
            "ljessbdirrwiefaytnkoi",
            "inehydeistialayorauzwhzdog",
            // Vigenère ciphertexts, with word and random-letter keys
            "aoaysjgzufvefquuwakaousowut",
            "oeduuawdpbywwslrorckhrxw",
            "zvwjckvptzooauyriiqkedfijieqbal",
        ] {
            let result = crack(text);
            assert!(!result.success, "{text:?}: {:?}", result.unencrypted_text);
            assert_eq!(result.unencrypted_text, None, "{text:?}");
        }
    }

    #[test]
    fn finds_every_key_first() {
        for (ciphertext, key, _) in SOLVED {
            let keys = rank_keys(ciphertext);
            assert_eq!(
                keys.first().map(|found| key_string(&found.shifts)),
                Some(key.to_string()),
                "{keys:?}"
            );
        }
    }

    #[test]
    fn unspaced_text_is_checked_with_low_sensitivity() {
        // Athena at Low scores the unspaced plaintext by its quadgrams and accepts it
        let low = athena().with_sensitivity(Sensitivity::Low);
        assert!(low.check(DICKENS_UNSPACED).is_identified);
        assert!(crack(CIPHEY_UNSPACED).success);
    }

    #[test]
    fn issue_example_decrypts_with_its_key_but_is_too_short_to_crack() {
        assert_eq!(decrypt(ISSUE_CIPHERTEXT, "FORTIFICATION"), ISSUE_PLAINTEXT);
        assert_eq!(decrypt(ISSUE_PLAINTEXT, "fortification"), ISSUE_CIPHERTEXT);
        let result = crack(ISSUE_CIPHERTEXT);
        assert!(!result.success, "{:?}", result.unencrypted_text);
    }

    #[test]
    fn fails_without_panicking() {
        let rot13 = caesar(LIGHTHOUSE, 13);
        for text in [
            "",
            "😀",
            "hello world",
            "12345!@#$%",
            MISS,
            LIGHTHOUSE,
            &rot13,
            VIGENERE_MEDIUM,
            VIGENERE_LONG,
            ATBASH_CIPHERTEXT,
            KEY_D_CIPHERTEXT,
            AUTOKEY,
            BASE64,
            BASE64_OF_DIGITS,
        ] {
            let result = crack(text);
            assert!(!result.success, "{text:?}");
            assert_eq!(result.unencrypted_text, None, "{text:?}");
            assert_eq!(result.key, None, "{text:?}");
        }
    }

    #[test]
    fn rejects_other_formats_at_the_gates() {
        let hex = "4d656574206d6520617420746865206f6c64206c69676874686f757365";
        for text in [
            "",
            "😀",
            "hello world",
            "12345!@#$%",
            MISS,
            BASE64,
            BASE64_OF_DIGITS,
            hex,
        ] {
            assert!(!passes_gates(text), "{text:?}");
        }
        // English of 100 letters or more has too high an index of coincidence, and so do
        // its Caesar, Atbash and Affine encryptions
        assert!(!passes_gates(DICKENS));
        assert!(!passes_gates(&caesar(DICKENS, 3)));
        assert!(!passes_gates(LONG_PLAINTEXT));
        // Shorter English has English letter frequencies, and so do its transpositions
        let reversed: String = LIGHTHOUSE.chars().rev().collect();
        for text in [LIGHTHOUSE, &reversed, DICKENS_UNSPACED] {
            let (counts, letters) = letter_counts(text);
            assert!(english_letter_log_prob(&counts, letters) > MAX_ENGLISH_LETTER_LOG_PROB);
            assert!(!passes_gates(text), "{text:?}");
        }
        // Every vector passes them
        for (ciphertext, key, _) in SOLVED {
            assert!(passes_gates(ciphertext), "{key}");
        }
    }

    #[test]
    fn leaves_caesar_atbash_and_affine_to_their_decoders() {
        // Shorter than 100 letters, so their index of coincidence doesn't give them away,
        // but a Caesar, Atbash or Affine key turns them into English letter pairs
        let rot13 = caesar(LIGHTHOUSE, 13);
        for text in [rot13.as_str(), ATBASH_CIPHERTEXT, KEY_D_CIPHERTEXT] {
            let (counts, letters) = letter_counts(text);
            assert!(letters < IOC_GATE_LETTERS);
            assert!(english_letter_log_prob(&counts, letters) <= MAX_ENGLISH_LETTER_LOG_PROB);
            assert!(reads_as_affine_english(text), "{text:?}");
            assert!(!passes_gates(text), "{text:?}");
        }
        // No such key reads a Beaufort ciphertext as English
        for (ciphertext, key, _) in SOLVED {
            assert!(!reads_as_affine_english(ciphertext), "{key}");
        }
        // Should one get through anyway, the key search finds Z and D, keys of one
        // letter, and drops them
        for text in [ATBASH_CIPHERTEXT, KEY_D_CIPHERTEXT] {
            assert!(search_keys(text).is_empty(), "{:?}", search_keys(text));
        }
    }

    #[test]
    fn leaves_long_vigenere_to_the_vigenere_decoder() {
        // The Vigenère benchmarks' long input passes the gates, but its columns read as
        // Caesar shifts of English, not as reflected ones
        assert!(passes_gates(VIGENERE_LONG));
        let letters = cipher_letters(VIGENERE_LONG);
        let length = likely_key_lengths(&letters)[0];
        assert!(reflection_preference(&letters, length) < -0.1);
        assert!(looks_like_vigenere(&letters, length));
        assert!(search_keys(VIGENERE_LONG).is_empty());
        // Every Beaufort vector of 100 letters or more leans the other way
        for (ciphertext, key, _) in SOLVED {
            let letters = cipher_letters(ciphertext);
            if letters.len() < VIGENERE_GATE_LETTERS {
                continue;
            }
            let length = likely_key_lengths(&letters)[0];
            assert!(reflection_preference(&letters, length) > 0.0, "{key}");
            assert!(!looks_like_vigenere(&letters, length), "{key}");
        }
        // Too short to tell
        let letters = cipher_letters(VIGENERE_MEDIUM);
        assert!(!looks_like_vigenere(&letters, 3));
    }

    /// The letter counts and the number of ASCII letters of `text`.
    fn letter_counts(text: &str) -> ([u32; 26], usize) {
        let mut counts = [0u32; 26];
        let letters = cipher_letters(text);
        for &letter in &letters {
            counts[letter] += 1;
        }
        (counts, letters.len())
    }

    #[test]
    fn gates_count_characters_not_bytes() {
        // 20 letters and one other character are allowed (12 letters per other), however
        // many bytes it takes: 'é' is two, '€' three and '😀' four
        for other in ['!', 'é', '€', '😀'] {
            let text = format!("abcdefghij{other}klmnopqrst");
            assert!(passes_gates(&text), "{text:?}");
            // ...but not two of them, until there are 24 letters
            let text = format!("abcdefghij{other}klmnopqrst{other}");
            assert!(!passes_gates(&text), "{text:?}");
            let text = format!("abcdefghij{other}klmnopqrstuvwx{other}");
            assert!(passes_gates(&text), "{text:?}");
        }
        // Whitespace doesn't count
        assert!(passes_gates("abcde fghij\tklmno\npqrst \r\n"));
        assert!(!passes_gates("abcdefghijklmnopqrs"));
        assert_eq!(index_of_coincidence(&[0; 26], 0), 0.0);
    }

    #[test]
    fn rejects_changes_of_case_inside_words() {
        // Base64 changes from lower to upper case about one letter pair in four
        assert!(!passes_gates(BASE64_OF_DIGITS));
        let letters_only: String = BASE64_OF_DIGITS.replace('=', "");
        assert!(!passes_gates(&letters_only));
        // English names and acronyms are fine, and so is text in capitals or without
        // spaces
        assert!(passes_gates(LEMON_CIPHERTEXT));
        assert!(passes_gates(&LEMON_CIPHERTEXT.replace("Zaiv", "ZaIv")));
        assert!(passes_gates(CIPHEY_UNSPACED));
        assert!(passes_gates(&CIPHEY_UNSPACED.to_ascii_lowercase()));
        // Too few pairs to tell: 20 letters are 19 pairs
        assert!(passes_gates("aBcDeFgHiJkLmNoPqRsT"));
        assert!(!passes_gates("aBcDeFgHiJkLmNoPqRsTu"));
    }

    #[test]
    fn checks_at_most_three_decryptions() {
        // Even when the checker accepts nothing, it is asked at most KEYS_REFINED times, and
        // no more than KEYS_REFINED keys are refined unless the best of them has no evidence:
        // then every key length is refined (see `search_keys`).
        let texts = [
            LEMON_CIPHERTEXT,
            SECRET_CIPHERTEXT,
            CIPHEY_UNSPACED,
            FORTIFICATION_CIPHERTEXT,
            LIGHTHOUSE,
            VIGENERE_LONG,
            AUTOKEY,
            ISSUE_CIPHERTEXT,
        ];
        for text in texts {
            let keys = rank_keys(text);
            let mut calls = 0;
            let outcome = solve(text, keys.clone(), false, &mut |_| -> Option<()> {
                calls += 1;
                None
            });
            assert!(calls <= KEYS_REFINED, "{calls} calls for {text:?}");
            if keys.first().is_some_and(|key| key.evidence >= 0.0) {
                assert!(keys.len() <= KEYS_REFINED, "{text:?}");
            }
            assert!(!matches!(outcome, Outcome::Confirmed { .. }));
        }
    }

    #[test]
    fn stops_at_the_first_accepted_decryption() {
        let mut calls = 0;
        let keys = rank_keys(LEMON_CIPHERTEXT);
        let outcome = solve(LEMON_CIPHERTEXT, keys, false, &mut |plaintext| {
            calls += 1;
            (plaintext == LIGHTHOUSE).then_some(())
        });
        assert_eq!(calls, 1);
        assert!(matches!(
            outcome,
            Outcome::Confirmed { ref key, .. } if key == "LEMON"
        ));
    }

    #[test]
    fn returns_the_best_decryption_unconfirmed() {
        // When the checker accepts nothing, the best decryption is returned if its key has
        // enough evidence, so the search can decode it further
        let keys = rank_keys(FORTIFICATION_CIPHERTEXT);
        let outcome = solve(FORTIFICATION_CIPHERTEXT, keys, false, &mut |_| -> Option<
            CheckResult,
        > {
            None
        });
        match outcome {
            Outcome::Unconfirmed { plaintext, key } => {
                assert_eq!(plaintext, LONG_PLAINTEXT);
                assert_eq!(key, "FORTIFICATION");
            }
            _ => panic!("expected an unconfirmed decryption"),
        }
    }

    #[test]
    fn keeps_case_and_non_letters() {
        // Non-ASCII letters are copied and don't use up a key letter. Checked with the
        // case-preserving Beaufort the vectors were checked with.
        let plaintext = "Café, Öl and 42 émigrés: done!";
        let ciphertext = decrypt(plaintext, "KEY");
        assert_eq!(ciphertext, "Ieté, Öz elh 42 ésqenég: hqlg!");
        assert_eq!(decrypt(&ciphertext, "key"), plaintext);
        assert_eq!(decrypt("", "KEY"), "");
        assert_eq!(decrypt("Text", ""), "Text");
        assert_eq!(decrypt("Text", "12"), "Text");
    }

    #[test]
    fn cracks_text_with_non_ascii_letters() {
        let plaintext = LIGHTHOUSE.replace("old", "öld café");
        let result = crack(&decrypt(&plaintext, "LEMON"));
        assert!(result.success);
        assert_eq!(result.unencrypted_text, Some(vec![plaintext]));
        assert_eq!(result.key.as_deref(), Some("LEMON"));
    }

    #[test]
    fn hex_decoded_latin1_does_not_panic() {
        // What the hexadecimal decoder can hand on: Latin-1 characters from bytes that
        // aren't UTF-8 (https://github.com/bee-san/ciphey/issues/908). Rejected at the
        // gates on their own, and skipped by the key search among enough letters.
        let latin1 = "'V&ÖWæõVg\u{96}f";
        assert!(!crack(latin1).success);
        let text = format!("{LEMON_CIPHERTEXT} ÖVæ\u{96}f");
        assert!(passes_gates(&text));
        let keys = rank_keys(&text);
        assert_eq!(
            keys.first().map(|key| key_string(&key.shifts)),
            Some("LEMON".to_string())
        );
    }

    #[test]
    fn refining_corrects_the_key() {
        // The shared refinement, with Beaufort's alphabets
        let letters = letter_values(LEMON_CIPHERTEXT).collect::<Vec<u8>>();
        let search = KeySearch {
            alphabets: &*ALPHABETS,
            letters: &letters,
        };
        let mut key = letter_values("LQBON").collect::<Vec<u8>>();
        key[2] = 3;
        let refined = search.refine(key);
        assert_eq!(key_string(&refined), "LEMON");
    }

    #[test]
    fn repeated_patterns_are_left_alone() {
        for (pattern, times) in [("xdkozbikr ", 3), ("SDWQYWRBCWOUSFKO", 2), ("qwerasdf", 4)] {
            assert!(rank_keys(&pattern.repeat(times)).is_empty(), "{pattern}");
        }
    }

    #[test]
    fn likely_key_lengths_rank_the_true_length_first() {
        let letters = cipher_letters(FORTIFICATION_CIPHERTEXT);
        let lengths = likely_key_lengths(&letters);
        assert_eq!(lengths.len(), GATE_KEY_LENGTHS);
        assert_eq!(lengths[0], 13, "{lengths:?}");
        // At most a sixth of the text
        let letters = cipher_letters("abcdefghijklmnopqrstuvwxyz");
        assert_eq!(likely_key_lengths(&letters), [2, 3, 4]);
        // No key lengths at all for fewer than 12 letters
        assert!(likely_key_lengths(&cipher_letters("abcdefghijk")).is_empty());
    }

    #[test]
    fn is_registered_once() {
        let decoders = crate::filtration_system::get_decoder_by_name("Beaufort");
        assert_eq!(decoders.components.len(), 1);
        let decoder = &decoders.components[0];
        assert_eq!(decoder.get_name(), "Beaufort");
        assert_eq!(
            decoder.get_tags(),
            &vec![
                "beaufort",
                "vigenere",
                "polyalphabetic",
                "substitution",
                "classical",
                "reciprocal"
            ]
        );
        assert!(!decoder.get_tags().contains(&"decoder"));
        assert_eq!(decoder.get_popularity(), 0.4);
        assert_eq!(
            decoder.get_link(),
            "https://en.wikipedia.org/wiki/Beaufort_cipher"
        );
        assert!(crate::decoders::DECODER_MAP.contains_key("Beaufort"));
    }

    #[test]
    fn comes_before_vigenere_in_the_search() {
        // When both find plaintext in the same step, the search keeps this order
        let decoders = crate::filtration_system::get_all_decoders();
        let names: Vec<&str> = decoders
            .components
            .iter()
            .map(|decoder| decoder.get_name())
            .collect();
        let beaufort = names.iter().position(|&name| name == "Beaufort");
        let vigenere = names.iter().position(|&name| name == "Vigenere");
        assert!(beaufort.is_some() && beaufort < vigenere, "{names:?}");
    }
}
