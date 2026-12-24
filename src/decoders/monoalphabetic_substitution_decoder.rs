//! Cracks monoalphabetic substitution ciphers: every letter is replaced by another,
//! using any permutation of the alphabet as the key. Aristocrats keep the word breaks
//! and punctuation, Patristocrats drop them (or write the letters in groups of five).
//! Caesar, Atbash and Affine are special cases, which their own decoders crack faster.
//!
//! [`substitution_key`](super::substitution_key) finds the key. It also says how sure it is,
//! because a short text can be decrypted to several sentences. Only a key without reasonable doubt
//! is shown to the checker, and the likeliest others are returned as guesses. Of 50 letters without
//! spaces it is sure of the right key in half of all texts, of 100 in three quarters.
//!
//! Finding a key takes a tenth of a second and more, so cheap checks run first and reject, in
//! microseconds, text that can't be a substitution of English:
//! 1. At least 30 ASCII letters, and nothing but letters, whitespace and common
//!    punctuation. This rules out Base64, hexadecimal and the other encodings.
//! 2. An index of coincidence like English's. A substitution doesn't change it, while
//!    Vigenère and random letters have a much lower one.
//! 3. Letter frequencies that aren't English's already, as they are in plain English
//!    and in transpositions of it (reversed text, rail fence).
//! 4. No Caesar, Atbash or Affine key turns it into English, and it isn't English as it is.
//!
//! In a search, other decoders wait for the slowest. There, [`crack_quickly`] gives up early and
//! leaves texts under 60 letters alone, and the search comes back to the [`open_question`]s once it
//! has nothing better to do.
//!
//! Every substitution of one plaintext has the same letter pattern, so results are cached
//! by pattern. The 25 Caesar shifts of a ciphertext, which a search with a crib tries next,
//! don't each start a new search for the key.

use super::crack_results::CrackResult;
use super::interface::{Crack, Decoder};
use super::playfair_decoder::Fnv;
use super::substitution_key::{Effort, Key, Search, Text, SEARCH_LETTERS};
use crate::checkers::checker_result::CheckResult;
use crate::checkers::CheckerTypes;
use crate::config::get_config;
use crate::storage::ngrams::{QUADGRAM_SCALE, QUADGRAM_TABLE};
use crate::storage::ENGLISH_FREQS;
use gibberish_or_not::Sensitivity;
use log::{debug, trace};
use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
#[cfg(not(target_family = "wasm"))]
use std::time::Duration;

/// Fewer letters than this have too many keys that make sentences of them: of 30 letters without
/// spaces, the search is sure of the key in 1 text of 20.
const MIN_LETTERS: usize = 30;

/// [`crack_quickly`] leaves texts with fewer letters than this alone. They take the longest.
const MIN_QUICK_LETTERS: usize = 60;

/// Minimum index of coincidence of a long text. A substitution doesn't change it. English has
/// about 0.066, Vigenère averages 0.044 and random letters 0.038. Short texts vary more, so they
/// may have less, see [`min_ioc`].
const MIN_IOC: f64 = 0.050;

/// The mean log10 probability of a text's quadgrams from which on it reads as English. Of 1,800
/// texts of 40 to 150 letters under a random alphabet, the best Caesar, Atbash or Affine key gave
/// -5.93 at most, while 99% of the texts themselves had -5.7 or more.
const ENGLISH_FITNESS: f64 = -5.6;

/// Minimum [`frequency_gap`]. Below it the letters already have English frequencies.
/// Plain English paragraphs of 60 or more letters stay under 0.15 (99% under 0.11), and
/// substitutions of them start at 0.13 (99% above 0.2).
const MIN_FREQUENCY_GAP: f64 = 0.1;

/// This many letters of a long text are used to find the letters of the key that don't occur in the
/// first [`SEARCH_LETTERS`].
const COMPLETED_LETTERS: usize = 2_000;

/// The cache is cleared when it grows past this many patterns.
const CACHE_LIMIT: usize = 1024;

/// How long a thread waits for another thread searching the same pattern before giving up.
#[cfg(not(target_family = "wasm"))]
const CACHE_WAIT: Duration = Duration::from_secs(10);

/// Marks a letter that doesn't occur in a key or label table.
const NONE: u8 = u8::MAX;

/// What [`crack_quickly`] found, by letter pattern, for every thread.
static QUICK_CACHE: Lazy<SearchCache> = Lazy::new(SearchCache::new);

/// What [`Crack::crack`] found. Apart from the other, so that a search doesn't depend on whether
/// the same text was cracked before.
static FULL_CACHE: Lazy<SearchCache> = Lazy::new(SearchCache::new);

/// Forgets what earlier searches found. Their results depend on the checker's config (a
/// crib or a wordlist), so they are forgotten when a search with another config starts,
/// see `config::use_search_config`.
pub(crate) fn forget_search_cache() {
    QUICK_CACHE.forget();
    FULL_CACHE.forget();
}

/// What [`Crack::crack`] does, but in less time, for the searches that try every decoder on many
/// texts. `None` if it doesn't look at `text` at all, because it is no substitution or too short to
/// be quick. It runs on one thread.
pub(crate) fn crack_quickly(text: &str, checker: &CheckerTypes) -> Option<CrackResult> {
    let ciphertext = Ciphertext::parse(text).ok()?;
    (ciphertext.letters.len() >= MIN_QUICK_LETTERS).then(|| {
        let decoder = Decoder::<MonoalphabeticSubstitutionDecoder>::new();
        decoder.crack_with(text, checker, Effort::Quick)
    })
}

/// Whether [`Crack::crack`] may find a key for `text` that [`crack_quickly`] didn't: the letter
/// pattern of the text if so. Texts with the same pattern have the same plaintext.
pub(crate) fn open_question(text: &str) -> Option<u64> {
    let ciphertext = Ciphertext::parse(text).ok()?;
    Some(ciphertext.pattern)
}

/// The monoalphabetic substitution cracker. Call:
/// `let decoder = Decoder::<MonoalphabeticSubstitutionDecoder>::new()` to create one,
/// and `decoder.crack(text, &checker)` to crack `text`.
/// ```
/// use ciphey::decoders::monoalphabetic_substitution_decoder::MonoalphabeticSubstitutionDecoder;
/// use ciphey::decoders::interface::{Crack, Decoder};
/// use ciphey::checkers::{athena::Athena, CheckerTypes, checker_type::{Check, Checker}};
///
/// let decoder = Decoder::<MonoalphabeticSubstitutionDecoder>::new();
/// let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
///
/// // Key PHQGIUMEAYLNOFDXJKRCVSTZWB: plaintext A is written P, B is written H, ...
/// let result = decoder.crack(
///     "Qaxeiw ar pf pvcdopcaq giqkwxcadf cddn. Wdv masi ac ifqkwxcig cizc pfg ac ckair cd \
///      tdkl dvc tepc tpr gdfi cd ac, ceif redtr wdv cei xnpafcizc. Ac lfdtr opfw ifqdgafmr \
///      pfg qnprraqpn qaxeikr, pfg ac liixr nipkfafm fit dfir.",
///     &checker,
/// );
/// assert!(result.success);
/// assert_eq!(
///     result.unencrypted_text.unwrap()[0],
///     "Ciphey is an automatic decryption tool. You give it encrypted text and it tries to \
///      work out what was done to it, then shows you the plaintext. It knows many encodings \
///      and classical ciphers, and it keeps learning new ones."
/// );
/// // The cipher letter of each plaintext letter, `?` for letters the plaintext doesn't have
/// assert_eq!(result.key.unwrap(), "P?QGI?MEA?LNOFDX?KRCVSTZW?");
/// ```
pub struct MonoalphabeticSubstitutionDecoder;

impl Crack for Decoder<MonoalphabeticSubstitutionDecoder> {
    fn new() -> Decoder<MonoalphabeticSubstitutionDecoder> {
        Decoder {
            name: "Monoalphabetic Substitution",
            description: "A simple substitution cipher replaces every letter with another letter, using any permutation of the alphabet as the key, as in cryptograms, keyword ciphers, Aristocrats and Patristocrats. Ciphey finds the key with simulated annealing scored by English letter quadgrams, words and pairs of words, from 30 letters on. It only takes a key for the right one if no other makes nearly as good a sentence, and returns the best ones as guesses otherwise. Uses Low sensitivity for gibberish detection.",
            link: "https://en.wikipedia.org/wiki/Substitution_cipher",
            tags: vec!["substitution", "monoalphabetic", "classic", "cryptogram"],
            popularity: 0.4,
            phantom: std::marker::PhantomData,
        }
    }

    /// Searches for the key. On success the plaintext is the only element of
    /// `unencrypted_text`, and `key` holds the cipher letter of each plaintext letter A
    /// to Z, with `?` for letters the plaintext doesn't have. If no key is without doubt, or the
    /// checker doesn't accept the plaintext, up to three guesses are returned unconfirmed, the
    /// likeliest first, with their keys in the same order, separated by `, `.
    ///
    /// The plaintext keeps the case, punctuation and other characters of `text`, except
    /// that text without word breaks loses its whitespace, such as the spaces between
    /// groups of five letters.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        self.crack_with(text, checker, Effort::Full)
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

impl Decoder<MonoalphabeticSubstitutionDecoder> {
    /// [`Crack::crack`] with this much `effort`.
    fn crack_with(&self, text: &str, checker: &CheckerTypes, effort: Effort) -> CrackResult {
        trace!("Trying monoalphabetic substitution with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());
        let checker = checker.with_sensitivity(Sensitivity::Low);
        let mut confirm = |candidate: &str| -> Option<CheckResult> {
            let result = checker.check(candidate);
            result.is_identified.then_some(result)
        };
        let cache = match effort {
            Effort::Quick => &QUICK_CACHE,
            Effort::Full => &FULL_CACHE,
        };
        // A crib tells the readings apart better than their words
        let ask_all = get_config().regex.is_some();

        match crack_text(text, effort, cache, ask_all, &mut confirm) {
            Ok(Outcome::Confirmed(reading, check)) => {
                debug!("Monoalphabetic substitution found key {}", reading.key);
                results.unencrypted_text = Some(vec![reading.plaintext]);
                results.update_checker(&check);
                results.key = Some(reading.key);
            }
            Ok(Outcome::Guesses(readings)) => {
                debug!("Monoalphabetic substitution isn't sure of {readings:?}");
                let keys: Vec<&str> = readings.iter().map(|reading| &*reading.key).collect();
                results.key = Some(keys.join(", "));
                let texts = readings.into_iter().map(|reading| reading.plaintext);
                results.unencrypted_text = Some(texts.collect());
            }
            Err(reason) => trace!("Monoalphabetic substitution gave up: {reason:?}"),
        }
        results
    }
}

/// A decryption.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reading {
    /// The plaintext, laid out as [`Ciphertext::decrypt`] describes.
    plaintext: String,
    /// The cipher letter of each plaintext letter A to Z, `?` for missing ones.
    key: String,
}

/// What [`crack_text`] found. `T` is what the checker returns.
#[derive(Debug)]
enum Outcome<T> {
    /// The checker accepted this decryption, and said this.
    Confirmed(Reading, T),
    /// These may be right, the likeliest first.
    Guesses(Vec<Reading>),
}

/// Why [`crack_text`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reason {
    /// A character no cryptogram has: a digit, `+`, `/`, `=`, an emoji...
    Alphabet,
    /// Fewer than [`MIN_LETTERS`] letters.
    TooShort,
    /// The index of coincidence is too low for a substitution of English.
    Coincidence,
    /// The letters already have English frequencies, so they weren't substituted.
    EnglishFrequencies,
    /// It reads as English already.
    AlreadyEnglish,
    /// A Caesar, Atbash or Affine key decrypts it, and those decoders are cheaper.
    Affine,
    /// Another thread is still searching the same letter pattern.
    Busy,
    /// No key makes sense of it.
    NotFound,
    /// Fewer different letters than English uses (see [`min_distinct_letters`]).
    FewDistinctLetters,
}

/// How the letters of a text are divided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    /// Words are separated by spaces, as in an Aristocrat.
    Words,
    /// No word breaks: a Patristocrat, maybe in groups of five letters. The whitespace is
    /// removed.
    Unspaced,
}

/// Cracks `text`. The decryption is passed to `confirm` if there is no reasonable doubt about it, or
/// if it should `ask_all`, each of the likeliest ones until it returns `Some`.
fn crack_text<T>(
    text: &str,
    effort: Effort,
    cache: &SearchCache,
    ask_all: bool,
    confirm: &mut dyn FnMut(&str) -> Option<T>,
) -> Result<Outcome<T>, Reason> {
    let ciphertext = Ciphertext::parse(text)?;
    let (found, searching) = match effort {
        Effort::Quick => match cache.lookup(ciphertext.pattern) {
            Lookup::Hit(cached) => (Some(cached), None),
            Lookup::Miss(searching) => (None, Some(searching)),
            Lookup::Busy => return Err(Reason::Busy),
        },
        // Its search runs on several threads, and one that waits for its share to be done may start
        // on another text meanwhile. If that had the same pattern it would wait for itself
        Effort::Full => (cache.get(ciphertext.pattern), None),
    };
    let is_new = found.is_none();
    let mut found = found.unwrap_or_else(|| search(text, &ciphertext, effort));

    let mut keys = Vec::new();
    for labels in &found.keys {
        // Only a hash collision has a key that doesn't fit
        keys.push(ciphertext.key_from_labels(labels).ok_or(Reason::NotFound)?);
    }
    let is_affine = keys.first().is_some_and(|key| ciphertext.is_affine(key));
    let mut readings: Vec<Reading> = keys
        .iter()
        .map(|key| Reading {
            plaintext: ciphertext.decrypt(text, key),
            key: key_string(key, &ciphertext.present),
        })
        .collect();

    let asked = match (is_affine, ask_all && is_new) {
        (true, _) => 0,
        (_, true) => readings.len(),
        _ => usize::from(found.is_sure),
    };
    let confirmed = (0..asked).find_map(|at| Some((at, confirm(&readings[at].plaintext)?)));
    if let Some((at, _)) = confirmed {
        found.keys.swap(0, at);
    }
    // Whether it is confirmed isn't known if nobody was asked. If somebody said no, they aren't
    // asked again
    found.is_sure = confirmed.is_some() || is_affine && found.is_sure;
    match searching {
        Some(searching) => searching.finish(found),
        None => cache.store(ciphertext.pattern, found),
    }
    match confirmed {
        _ if is_affine => Err(Reason::Affine),
        Some((at, check)) => Ok(Outcome::Confirmed(readings.swap_remove(at), check)),
        None if readings.is_empty() => Err(Reason::NotFound),
        None => Ok(Outcome::Guesses(readings)),
    }
}

/// The likeliest keys for a text that passed the checks in [`Ciphertext::parse`]. None if it is
/// likelier to be no substitution of English.
fn search(text: &str, ciphertext: &Ciphertext, effort: Effort) -> Cached {
    let start = ciphertext.text(text, SEARCH_LETTERS);
    let found = Search::new(&start).readings(effort);
    trace!(
        "The best key has an evidence of {:.1} and {:.4} of its letters wrong",
        found.evidence,
        found.wrong
    );
    let mut keys = Vec::new();
    if found.is_likely() {
        keys = found.keys.clone();
        if ciphertext.letters.len() > SEARCH_LETTERS {
            // Letters that only occur later are still missing
            let more = ciphertext.text(text, COMPLETED_LETTERS);
            let more = Search::new(&more);
            keys.iter_mut()
                .for_each(|key| *key = more.complete(*key, &start));
        }
    }
    Cached {
        keys: keys
            .iter()
            .map(|key| ciphertext.labels_to_plain(key))
            .collect(),
        is_sure: found.is_sure(),
    }
}

/// The input, reduced to what the search needs.
struct Ciphertext {
    /// The ASCII letters, upper-cased, as 0 to 25.
    letters: Vec<u8>,
    /// Which letters occur.
    present: [bool; 26],
    /// Number of each letter in order of first appearance, or [`NONE`].
    labels: [u8; 26],
    /// Hash of the text with each letter replaced by its label. It is the same for every
    /// substitution of one plaintext.
    pattern: u64,
    /// How they are divided.
    layout: Layout,
}

impl Ciphertext {
    /// Runs the cheap checks on `text` and splits out its letters.
    fn parse(text: &str) -> Result<Ciphertext, Reason> {
        if text.len() < MIN_LETTERS {
            return Err(Reason::TooShort);
        }
        let mut letters = Vec::with_capacity(text.len());
        let mut labels = [NONE; 26];
        let mut distinct = 0;
        let mut pattern = Fnv::new();
        for c in text.chars() {
            if c.is_ascii_alphabetic() {
                let letter = c.to_ascii_uppercase() as u8 - b'A';
                let label = &mut labels[usize::from(letter)];
                if *label == NONE {
                    *label = distinct;
                    distinct += 1;
                }
                letters.push(letter);
                pattern.write(u32::from(*label));
            } else if is_cryptogram_symbol(c) {
                // Above every label, so a letter and a symbol never hash the same
                pattern.write(0x100 + u32::from(c));
            } else {
                return Err(Reason::Alphabet);
            }
        }
        if letters.len() < MIN_LETTERS {
            return Err(Reason::TooShort);
        }
        if usize::from(distinct) < min_distinct_letters(letters.len()) {
            return Err(Reason::FewDistinctLetters);
        }

        let mut counts = [0usize; 26];
        for &letter in &letters {
            counts[usize::from(letter)] += 1;
        }
        if index_of_coincidence(&counts, letters.len()) < min_ioc(letters.len()) {
            return Err(Reason::Coincidence);
        }
        if frequency_gap(&counts, letters.len()) < MIN_FREQUENCY_GAP {
            return Err(Reason::EnglishFrequencies);
        }
        match affine_key(&letters[..letters.len().min(SEARCH_LETTERS)]) {
            Some(IDENTITY) => return Err(Reason::AlreadyEnglish),
            Some(_) => return Err(Reason::Affine),
            None => {}
        }

        Ok(Ciphertext {
            present: counts.map(|count| count > 0),
            letters,
            labels,
            pattern: pattern.finish(),
            layout: Layout::of(text),
        })
    }

    /// About the first `limit` of its letters, divided into words or into stretches of text without
    /// other characters between them. `text` is the ciphertext.
    fn text(&self, text: &str, limit: usize) -> Text {
        let unspaced = self.layout == Layout::Unspaced;
        let (mut pieces, mut letters, mut is_inside) = (Vec::<Vec<u8>>::new(), 0, false);
        for c in text.chars() {
            if c.is_ascii_alphabetic() {
                // A word isn't cut in two
                if letters >= limit && (unspaced || !is_inside) {
                    break;
                }
                let letter = c.to_ascii_uppercase() as u8 - b'A';
                match pieces.last_mut().filter(|_| is_inside) {
                    Some(piece) => piece.push(letter),
                    None => pieces.push(vec![letter]),
                }
                letters += 1;
                is_inside = true;
            } else if !(matches!(c, '\'' | '’') || unspaced && c.is_whitespace()) {
                is_inside = false;
            }
        }
        let pieces: Vec<&[u8]> = pieces.iter().map(Vec::as_slice).collect();
        Text::new(&pieces, self.layout == Layout::Words)
    }

    /// Whether some Affine key decrypts every letter that occurs the way `key` does.
    fn is_affine(&self, key: &Key) -> bool {
        let is_same = |affine: Key| (0..26).all(|c| !self.present[c] || affine[c] == key[c]);
        affine_keys().any(is_same)
    }

    /// Decrypts `text`, this ciphertext, with `key`. Case and everything that isn't an
    /// ASCII letter are kept, except that text without word breaks loses its whitespace.
    fn decrypt(&self, text: &str, key: &[u8; 26]) -> String {
        let plaintext = decrypt(text, key);
        match self.layout {
            Layout::Words => plaintext,
            Layout::Unspaced => plaintext.split_whitespace().collect(),
        }
    }

    /// The plaintext letter of each label under `key`, for the cache.
    fn labels_to_plain(&self, key: &[u8; 26]) -> [u8; 26] {
        let mut plain_of_label = [NONE; 26];
        for (letter, &label) in self.labels.iter().enumerate() {
            if label != NONE {
                plain_of_label[usize::from(label)] = key[letter];
            }
        }
        plain_of_label
    }

    /// The key that decrypts this text to the plaintext a cache entry was made from,
    /// with [`NONE`] for letters that don't occur. `None` if the entry doesn't fit,
    /// which only a hash collision can cause.
    fn key_from_labels(&self, plain_of_label: &[u8; 26]) -> Option<[u8; 26]> {
        let mut key = [NONE; 26];
        let mut used = [false; 26];
        for (letter, &label) in self.labels.iter().enumerate() {
            if label == NONE {
                continue;
            }
            let plain = plain_of_label[usize::from(label)];
            if plain >= 26 || std::mem::replace(&mut used[usize::from(plain)], true) {
                return None;
            }
            key[letter] = plain;
        }
        Some(key)
    }
}

impl Layout {
    /// Whether `text` has word breaks. Text with no whitespace has none, and neither does
    /// text in three or more groups of letters that are all the same length, apart from
    /// a shorter last one.
    fn of(text: &str) -> Layout {
        let groups: Vec<&str> = text.split_whitespace().collect();
        let Some((last, rest)) = groups.split_last() else {
            return Layout::Unspaced;
        };
        let size = groups[0].len();
        let grouped = groups.len() >= 3
            && rest.iter().all(|group| group.len() == size)
            && last.len() <= size
            && groups
                .iter()
                .all(|group| group.bytes().all(|b| b.is_ascii_alphabetic()));
        if groups.len() == 1 || grouped {
            Layout::Unspaced
        } else {
            Layout::Words
        }
    }
}

/// Characters a cryptogram can have besides ASCII letters. Non-ASCII letters are kept
/// as they are. Digits and `+ / =` are left out: almost every Base64, hexadecimal or
/// numeric encoding has one.
fn is_cryptogram_symbol(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '.' | ','
                | ';'
                | ':'
                | '!'
                | '?'
                | '\''
                | '"'
                | '-'
                | '('
                | ')'
                | '‘'
                | '’'
                | '“'
                | '”'
                | '–'
                | '—'
                | '…'
        )
        || (!c.is_ascii() && c.is_alphabetic())
}

/// Minimum index of coincidence of a text with this many letters. Of texts of 40 to 60 letters 98%
/// have more, and of longer ones 99%.
fn min_ioc(letters: usize) -> f64 {
    MIN_IOC.min(0.06 - 0.68 / letters as f64)
}

/// Index of coincidence: the chance that two letters picked at random are the same.
fn index_of_coincidence(counts: &[usize; 26], total: usize) -> f64 {
    let pairs: usize = counts.iter().map(|&n| n * n.saturating_sub(1)).sum();
    pairs as f64 / (total * (total - 1)) as f64
}

/// How much better English letter frequencies fit the text after relabelling its letters
/// in frequency order than as they are, in log10 likelihood per letter. Substituted text
/// gains a lot. English, or any rearrangement of English, gains next to nothing.
fn frequency_gap(counts: &[usize; 26], total: usize) -> f64 {
    let log_freqs = ENGLISH_FREQS.map(f64::log10);
    let as_is: f64 = counts
        .iter()
        .zip(log_freqs)
        .map(|(&n, log_freq)| n as f64 * log_freq)
        .sum();

    let mut sorted_counts = *counts;
    sorted_counts.sort_unstable_by(|a, b| b.cmp(a));
    let mut sorted_log_freqs = log_freqs;
    sorted_log_freqs.sort_unstable_by(|a, b| b.total_cmp(a));
    let relabelled: f64 = sorted_counts
        .iter()
        .zip(sorted_log_freqs)
        .map(|(&n, log_freq)| n as f64 * log_freq)
        .sum();

    (relabelled - as_is) / total as f64
}

/// The key that leaves every letter alone.
const IDENTITY: [u8; 26] = {
    let mut key = [0; 26];
    let mut i = 0;
    while i < 26 {
        key[i] = i as u8;
        i += 1;
    }
    key
};

/// The 312 Affine decryption keys `p = a(c - b) mod 26`, the identity first. They
/// include every Caesar shift (`a = 1`) and Atbash (`a = 25, b = 25`).
fn affine_keys() -> impl Iterator<Item = [u8; 26]> {
    const MULTIPLIERS: [usize; 12] = [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25];
    MULTIPLIERS.into_iter().flat_map(|a| {
        (0..26).map(move |b| {
            let mut key = [0; 26];
            for (c, plain) in key.iter_mut().enumerate() {
                *plain = (a * (c + 26 - b) % 26) as u8;
            }
            key
        })
    })
}

/// The fewest different letters a substitution of English with `letters` letters has.
/// A key maps distinct letters to distinct letters, and in more than 13,000 windows of
/// Project Gutenberg books and Ciphey's docs, English never used fewer than 10 different
/// letters in 60, 15 in 150 or 17 in 300. Text with fewer is in a smaller alphabet, such as
/// Baconian (2 letters) or Citrix CTX1 (16), and an annealing run on it is wasted.
fn min_distinct_letters(letters: usize) -> usize {
    match letters {
        300.. => 17,
        150.. => 14,
        _ => 9,
    }
}

/// The Caesar, Atbash or Affine key that turns `letters` into English, [`IDENTITY`] if they are
/// already.
fn affine_key(letters: &[u8]) -> Option<Key> {
    let quadgrams = letters.len().saturating_sub(3) as f64;
    let most = -ENGLISH_FITNESS * QUADGRAM_SCALE * quadgrams;
    let cost = |key: &Key| {
        let (mut index, mut cost) = (0, 0u32);
        for (place, &letter) in letters.iter().enumerate() {
            index = index % 26usize.pow(3) * 26 + usize::from(key[usize::from(letter)]);
            if place >= 3 {
                cost += u32::from(QUADGRAM_TABLE[index]);
            }
        }
        f64::from(cost)
    };
    affine_keys().find(|key| cost(key) <= most)
}

/// Decrypts `text` with `key`, keeping case and everything that isn't an ASCII letter.
/// Every letter of `text` has a plaintext letter in `key`.
pub(crate) fn decrypt(text: &str, key: &[u8; 26]) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii_uppercase() {
                char::from(b'A' + key[usize::from(c as u8 - b'A')])
            } else if c.is_ascii_lowercase() {
                char::from(b'a' + key[usize::from(c as u8 - b'a')])
            } else {
                c
            }
        })
        .collect()
}

/// The cipher letter of each plaintext letter A to Z under `key`, `?` for the plaintext
/// letters that no letter in the text decrypts to.
fn key_string(key: &[u8; 26], present: &[bool; 26]) -> String {
    let mut cipher_of_plain = ['?'; 26];
    for (cipher, (&plain, &present)) in key.iter().zip(present).enumerate() {
        if present {
            cipher_of_plain[usize::from(plain)] = char::from(b'A' + cipher as u8);
        }
    }
    cipher_of_plain.iter().collect()
}

/// What an earlier search found for a letter pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Cached {
    /// The likeliest keys, the best first. Entry `i` of each is the plaintext letter of the
    /// pattern's `i`th distinct letter.
    keys: Vec<Key>,
    /// Whether the first one is right without reasonable doubt, and the checker didn't say no.
    is_sure: bool,
}

/// Search results by pattern hash, shared by every thread.
struct SearchCache {
    /// `None` while a thread is searching the pattern.
    entries: Mutex<HashMap<u64, Option<Cached>>>,
    /// Notified when a search finishes.
    finished: Condvar,
}

/// The answer to [`SearchCache::lookup`].
enum Lookup<'c> {
    /// An earlier search found this.
    Hit(Cached),
    /// No result yet. The caller searches, and publishes what it finds through this.
    Miss(Searching<'c>),
    /// Another thread has been searching the pattern for too long.
    Busy,
}

/// Marks a pattern as being searched until it is finished or dropped.
struct Searching<'c> {
    /// The cache to publish to.
    cache: &'c SearchCache,
    /// The pattern being searched.
    pattern: u64,
}

impl SearchCache {
    /// An empty cache.
    fn new() -> SearchCache {
        SearchCache {
            entries: Mutex::new(HashMap::new()),
            finished: Condvar::new(),
        }
    }

    /// Locks the entries. Every update leaves them consistent, so a lock poisoned by a
    /// panic elsewhere is fine to use.
    fn entries(&self) -> MutexGuard<'_, HashMap<u64, Option<Cached>>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The result for `pattern`, if there is one.
    fn get(&self, pattern: u64) -> Option<Cached> {
        self.entries().get(&pattern).cloned().flatten()
    }

    /// The result for `pattern`. If another thread is searching it, waits for that
    /// search instead of repeating it.
    ///
    /// WebAssembly has one thread, so no other search can be running there, and waiting
    /// would read std's clock (`Condvar::wait_timeout_while` starts with
    /// `Instant::now()`, which panics on wasm32-unknown-unknown).
    fn lookup(&self, pattern: u64) -> Lookup<'_> {
        #[cfg(not(target_family = "wasm"))]
        let (mut entries, timed_out) = {
            let (entries, wait) = self
                .finished
                .wait_timeout_while(self.entries(), CACHE_WAIT, |entries| {
                    matches!(entries.get(&pattern), Some(None))
                })
                .unwrap_or_else(PoisonError::into_inner);
            (entries, wait.timed_out())
        };
        #[cfg(target_family = "wasm")]
        let (mut entries, timed_out) = (self.entries(), false);
        match entries.get(&pattern) {
            Some(Some(cached)) => Lookup::Hit(cached.clone()),
            Some(None) if timed_out => Lookup::Busy,
            _ => {
                entries.insert(pattern, None);
                Lookup::Miss(Searching {
                    cache: self,
                    pattern,
                })
            }
        }
    }

    /// Forgets every finished search's result. Searches still running keep their markers.
    fn forget(&self) {
        self.entries().retain(|_, cached| cached.is_none());
    }

    /// Records the result for `pattern`.
    fn store(&self, pattern: u64, cached: Cached) {
        let mut entries = self.entries();
        if entries.len() >= CACHE_LIMIT {
            // Keep the markers of searches still running
            entries.retain(|_, cached| cached.is_none());
        }
        entries.insert(pattern, Some(cached));
        drop(entries);
        self.finished.notify_all();
    }
}

impl Searching<'_> {
    /// Publishes the search's result.
    fn finish(self, cached: Cached) {
        self.cache.store(self.pattern, cached);
        // The entry isn't a marker any more, so dropping `self` leaves it alone
    }
}

impl Drop for Searching<'_> {
    /// Removes the marker if the search ended without a result to cache, so the next
    /// lookup searches again.
    fn drop(&mut self) {
        let mut entries = self.cache.entries();
        if matches!(entries.get(&self.pattern), Some(None)) {
            entries.remove(&self.pattern);
        }
        drop(entries);
        self.cache.finished.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkers::{
        athena::Athena,
        checker_type::{Check, Checker},
    };

    // Test vectors from the implementation plan in
    // https://github.com/bee-san/Ciphey/issues/1005. The ciphertexts were made with
    // CyberChef 11.5 `Substitute` (plaintext alphabet -> key), and the first matches
    // pycipher 0.5.2 `SimpleSubstitution`; `vectors_match_their_keys` re-encrypts them.

    /// The issue's example, an Aristocrat with key QWERTYUIOPASDFGHJKLZXCVBNM.
    const DICKENS_CIPHERTEXT: &str = "OZ VQL ZIT WTLZ GY ZODTL, OZ VQL ZIT VGKLZ GY ZODTL, OZ VQL ZIT QUT GY VOLRGD, OZ VQL ZIT QUT GY YGGSOLIFTLL, OZ VQL ZIT THGEI GY WTSOTY, OZ VQL ZIT THGEI GY OFEKTRXSOZN, OZ VQL ZIT LTQLGF GY SOUIZ, OZ VQL ZIT LTQLGF GY RQKAFTLL";
    /// Its plaintext.
    const DICKENS: &str = "IT WAS THE BEST OF TIMES, IT WAS THE WORST OF TIMES, IT WAS THE AGE OF WISDOM, IT WAS THE AGE OF FOOLISHNESS, IT WAS THE EPOCH OF BELIEF, IT WAS THE EPOCH OF INCREDULITY, IT WAS THE SEASON OF LIGHT, IT WAS THE SEASON OF DARKNESS";
    /// The key of [`DICKENS_CIPHERTEXT`].
    const QWERTY: &str = "QWERTYUIOPASDFGHJKLZXCVBNM";

    /// The same as a Patristocrat: no spaces or punctuation.
    const DICKENS_PATRISTOCRAT: &str = "OZVQLZITWTLZGYZODTLOZVQLZITVGKLZGYZODTLOZVQLZITQUTGYVOLRGDOZVQLZITQUTGYYGGSOLIFTLLOZVQLZITTHGEIGYWTSOTYOZVQLZITTHGEIGYOFEKTRXSOZNOZVQLZITLTQLGFGYSOUIZOZVQLZITLTQLGFGYRQKAFTLL";
    /// The plaintext the issue gives for the example.
    const DICKENS_UNSPACED: &str = "ITWASTHEBESTOFTIMESITWASTHEWORSTOFTIMESITWASTHEAGEOFWISDOMITWASTHEAGEOFFOOLISHNESSITWASTHEEPOCHOFBELIEFITWASTHEEPOCHOFINCREDULITYITWASTHESEASONOFLIGHTITWASTHESEASONOFDARKNESS";

    /// Mixed case and a full stop, keyword key ZEBRAS.
    const ZEBRAS_CIPHERTEXT: &str = "Fq vzp qda eapq ls qfjap, fq vzp qda vlopq ls qfjap, fq vzp qda zca ls vfprlj, fq vzp qda zca ls sllifpdkapp, fq vzp qda amlbd ls eaifas, fq vzp qda amlbd ls fkboartifqx, fq vzp qda pazplk ls ifcdq, fq vzp qda pazplk ls rzohkapp.";
    /// Its plaintext.
    const ZEBRAS_PLAINTEXT: &str = "It was the best of times, it was the worst of times, it was the age of wisdom, it was the age of foolishness, it was the epoch of belief, it was the epoch of incredulity, it was the season of light, it was the season of darkness.";
    /// The key of [`ZEBRAS_CIPHERTEXT`].
    const ZEBRAS: &str = "ZEBRASCDFGHIJKLMNOPQTUVWXY";

    /// Modern text, with a word ("Ciphey") no dictionary has.
    const CIPHEY_CIPHERTEXT: &str = "Qaxeiw ar pf pvcdopcaq giqkwxcadf cddn. Wdv masi ac ifqkwxcig cizc pfg ac ckair cd tdkl dvc tepc tpr gdfi cd ac, ceif redtr wdv cei xnpafcizc. Ac lfdtr opfw ifqdgafmr pfg qnprraqpn qaxeikr, pfg ac liixr nipkfafm fit dfir.";
    /// Its plaintext.
    const CIPHEY_PLAINTEXT: &str = "Ciphey is an automatic decryption tool. You give it encrypted text and it tries to work out what was done to it, then shows you the plaintext. It knows many encodings and classical ciphers, and it keeps learning new ones.";
    /// The key of [`CIPHEY_CIPHERTEXT`].
    const PHQG: &str = "PHQGIUMEAYLNOFDXJKRCVSTZWB";

    /// Encrypts the ASCII letters of `plaintext`: plaintext letter A becomes `key[0]`,
    /// B becomes `key[1]` and so on, keeping case.
    fn encrypt(plaintext: &str, key: &str) -> String {
        let key = key.as_bytes();
        plaintext
            .chars()
            .map(|c| {
                if c.is_ascii_uppercase() {
                    char::from(key[usize::from(c as u8 - b'A')])
                } else if c.is_ascii_lowercase() {
                    char::from(key[usize::from(c as u8 - b'a')].to_ascii_lowercase())
                } else {
                    c
                }
            })
            .collect()
    }

    /// `key` with `?` for the letters `plaintext` doesn't have: what `crack` can recover.
    fn recoverable_key(key: &str, plaintext: &str) -> String {
        let upper = plaintext.to_ascii_uppercase();
        key.chars()
            .zip('A'..='Z')
            .map(|(cipher, plain)| if upper.contains(plain) { cipher } else { '?' })
            .collect()
    }

    /// Rotates the ASCII letters of `text` by `shift`.
    fn caesar(text: &str, shift: u8) -> String {
        let key: String = (0..26)
            .map(|i| char::from(b'A' + (i + shift) % 26))
            .collect();
        encrypt(text, &key)
    }

    fn athena() -> CheckerTypes {
        CheckerTypes::CheckAthena(Checker::<Athena>::new())
    }

    /// Cracks `text` through `cache` with the Athena checker.
    fn crack_cached(
        text: &str,
        effort: Effort,
        cache: &SearchCache,
    ) -> Result<Outcome<CheckResult>, Reason> {
        let checker = athena().with_sensitivity(Sensitivity::Low);
        crack_text(text, effort, cache, false, &mut |candidate| {
            Some(checker.check(candidate)).filter(|result| result.is_identified)
        })
    }

    /// The plaintext and key that `effort` confirms for `text`, if any.
    fn solve_with(text: &str, effort: Effort) -> Option<(String, String)> {
        match crack_cached(text, effort, &SearchCache::new()) {
            Ok(Outcome::Confirmed(reading, _)) => Some((reading.plaintext, reading.key)),
            _ => None,
        }
    }

    /// The same for [`Crack::crack`].
    fn solve(text: &str) -> Option<(String, String)> {
        solve_with(text, Effort::Full)
    }

    /// Asserts that `text` is rejected with `reason` before a key is searched for.
    fn assert_fails_fast(text: &str, reason: Reason) {
        assert_eq!(Ciphertext::parse(text).err(), Some(reason), "{text:?}");
    }

    #[test]
    fn vectors_match_their_keys() {
        assert_eq!(encrypt(DICKENS, QWERTY), DICKENS_CIPHERTEXT);
        assert_eq!(encrypt(DICKENS_UNSPACED, QWERTY), DICKENS_PATRISTOCRAT);
        assert_eq!(encrypt(ZEBRAS_PLAINTEXT, ZEBRAS), ZEBRAS_CIPHERTEXT);
        assert_eq!(encrypt(CIPHEY_PLAINTEXT, PHQG), CIPHEY_CIPHERTEXT);
    }

    #[test]
    fn cracks_the_issue_example() {
        let (plaintext, key) = solve(DICKENS_CIPHERTEXT).expect("not cracked");
        assert_eq!(plaintext, DICKENS);
        assert_eq!(key, recoverable_key(QWERTY, DICKENS));
        assert_eq!(key, "QWERTYUIO?ASDFGH?KLZX?V?N?");
    }

    #[test]
    fn cracks_a_patristocrat() {
        let (plaintext, key) = solve(DICKENS_PATRISTOCRAT).expect("not cracked");
        assert_eq!(plaintext, DICKENS_UNSPACED);
        assert_eq!(key, recoverable_key(QWERTY, DICKENS));
    }

    #[test]
    fn cracks_a_patristocrat_in_groups_of_five() {
        let groups: Vec<String> = DICKENS_PATRISTOCRAT
            .as_bytes()
            .chunks(5)
            .map(|group| String::from_utf8_lossy(group).into_owned())
            .collect();
        let (plaintext, key) = solve(&groups.join(" ")).expect("not cracked");
        // The groups aren't words, so they are joined up
        assert_eq!(plaintext, DICKENS_UNSPACED);
        assert_eq!(key, recoverable_key(QWERTY, DICKENS));
    }

    #[test]
    fn cracks_mixed_case_keeping_case_and_punctuation() {
        let (plaintext, key) = solve(ZEBRAS_CIPHERTEXT).expect("not cracked");
        assert_eq!(plaintext, ZEBRAS_PLAINTEXT);
        assert_eq!(key, recoverable_key(ZEBRAS, ZEBRAS_PLAINTEXT));
    }

    #[test]
    fn cracks_modern_text() {
        let (plaintext, key) = solve(CIPHEY_CIPHERTEXT).expect("not cracked");
        assert_eq!(plaintext, CIPHEY_PLAINTEXT);
        assert_eq!(key, recoverable_key(PHQG, CIPHEY_PLAINTEXT));
        assert_eq!(key, "P?QGI?MEA?LNOFDX?KRCVSTZW?");
    }

    #[test]
    fn non_ascii_letters_pass_through() {
        let plaintext = CIPHEY_PLAINTEXT.replace("tool.", "tool, résumé in hand.");
        let (cracked, _) = solve(&encrypt(&plaintext, PHQG)).expect("not cracked");
        assert_eq!(cracked, plaintext);
    }

    #[test]
    fn crack_reports_success_and_key() {
        let decoder = Decoder::<MonoalphabeticSubstitutionDecoder>::new();
        let result = decoder.crack(ZEBRAS_CIPHERTEXT, &athena());
        assert!(result.success);
        assert_eq!(result.decoder, "Monoalphabetic Substitution");
        assert_eq!(
            result.unencrypted_text,
            Some(vec![ZEBRAS_PLAINTEXT.to_string()])
        );
        assert_eq!(
            result.key.unwrap(),
            recoverable_key(ZEBRAS, ZEBRAS_PLAINTEXT)
        );
    }

    #[test]
    fn crack_fails_without_panicking() {
        let decoder = Decoder::<MonoalphabeticSubstitutionDecoder>::new();
        let rot13 = caesar(DICKENS, 13);
        for text in [
            "",
            "😀",
            "Hello, World!",
            DICKENS,
            &rot13,
            "aGVsbG8gdGhlcmUgZ2VuZXJhbA==",
        ] {
            let result = decoder.crack(text, &athena());
            assert!(!result.success, "{text:?}");
            assert_eq!(result.unencrypted_text, None, "{text:?}");
            assert_eq!(result.key, None, "{text:?}");
        }
    }

    #[test]
    fn rejects_short_text_without_searching() {
        for text in ["", "😀", "Hello, World!", &DICKENS_CIPHERTEXT[..36]] {
            assert_fails_fast(text, Reason::TooShort);
        }
    }

    #[test]
    fn rejects_other_alphabets_without_searching() {
        let with_digit = DICKENS_CIPHERTEXT.replace("OZ VQL", "OZ 2 VQL");
        let with_emoji = format!("{DICKENS_CIPHERTEXT} 😀");
        let base64 = "SXQgd2FzIHRoZSBiZXN0IG9mIHRpbWVzLCBpdCB3YXMgdGhlIHdvcnN0IG9mIHRpbWVzLCBpdCB3YXMgdGhlIGFnZSBvZiB3aXNkb20=";
        let hex = "4974207761732074686520626573742074696d65732c206974207761732074686520776f7273742074696d6573";
        for text in [&with_digit, &with_emoji, base64, hex] {
            assert_fails_fast(text, Reason::Alphabet);
        }
    }

    #[test]
    fn rejects_polyalphabetic_and_random_text_without_searching() {
        // Vigenère, key CRYPTII, from the Vigenère decoder's tests
        let vigenere = "Err xgbmncgvxvkg zq toqlger xg bpgzp puqtkkw ih ilcgr, axizp kfghcoj fzhxzdckgdg, ivf jmaom xtfzaxua, yzrw kmagrpra apqngcz bpgp ndlamuj qikwvi dcbhzqgj, cmaqjkk ltnzwrcyhmqkkkw, pgl lkjnatg kqxlxmqdg jixeta efketzidcc ih i gqllv vpqnu.";
        let random =
            "QWHDKZMVBXPLRUGTCJYOEFANSIWQKZXMJVBDYHGLUTPRCOEFSNAIZKQXWJVMBYDHLGUTRPOCFENSAIQZWKX";
        for text in [vigenere, random] {
            assert_fails_fast(text, Reason::Coincidence);
        }
    }

    #[test]
    fn rejects_english_and_its_transpositions_without_searching() {
        let reversed: String = DICKENS.chars().rev().collect();
        // Two-rail rail fence: every other character, then the rest
        let rail_fence: String = DICKENS
            .chars()
            .step_by(2)
            .chain(DICKENS.chars().skip(1).step_by(2))
            .collect();
        for text in [
            DICKENS,
            DICKENS_UNSPACED,
            CIPHEY_PLAINTEXT,
            &reversed,
            &rail_fence,
        ] {
            assert_fails_fast(text, Reason::EnglishFrequencies);
        }
    }

    #[test]
    fn leaves_caesar_atbash_and_affine_to_their_decoders() {
        let atbash: String = "ZYXWVUTSRQPONMLKJIHGFEDCBA".to_string();
        // Affine a = 5, b = 8: plaintext letter p becomes 5p + 8
        let affine: String = (0..26u8)
            .map(|p| char::from(b'A' + (5 * p + 8) % 26))
            .collect();
        for text in [
            caesar(DICKENS, 13),
            caesar(DICKENS_UNSPACED, 3),
            encrypt(ZEBRAS_PLAINTEXT, &atbash),
            encrypt(CIPHEY_PLAINTEXT, &affine),
        ] {
            assert_fails_fast(&text, Reason::Affine);
        }
        // Substitutions with other alphabets aren't
        for text in [
            DICKENS_CIPHERTEXT,
            DICKENS_PATRISTOCRAT,
            ZEBRAS_CIPHERTEXT,
            CIPHEY_CIPHERTEXT,
        ] {
            assert!(Ciphertext::parse(text).is_ok(), "{text:?}");
        }
    }

    #[test]
    fn rejects_small_alphabets_without_searching() {
        // The Baconian input of benches/data/search.toml: two letters
        let baconian = "ABABBAABAAAABAABAABA ABABBAABAA AAAAABAABA BAABAAABBBAABAA ABBABABABAAAABB ABABAABAAAAABBAAABBBBAABAAABBBABBABBAABBBAAABAABAA AAAAAAABABBAABAAABAABAAAA ABABBABAAAAAABBABBAAABAAAAABBAAABBBBAABA AAAAAABBAAAAABB AAAABBAAAAABAAAABBAAAABBA BAABAAABBBAABAA ABABBAAAAAABBBA BAABAAABBBAABAA ABAABAABAABABBA AAAAAABBAAAAABB AAAAA BAABAABBABBAAAAAAABAAABBB";
        // Its Citrix CTX1 input: 336 letters from A to P
        let citrix = "OIENINCIOIENJMDJLMBJNBHELEBBJEDBPFFAIBCEKBAENFHALNBINIHNPIFNJHDCPLFOJPDKLPBKNDHGLKBPNNHILFBAMBGEKJAMMGGDLDBGMAGFKFAAIFCAOEEBICCHPGFDJDDGOBEEMBGEKMAJMFGAKBAEMPGKKGADMBGEKJAMNNHIPNFIJMDJPCFHJGDDLGBDNEHBKGADMPGKKBAEMGGDOGEDJCDHPKFPJPDKLPBKNCHHLDBGMDGGOPEKMPGKLLBONDHGLGBDJGDDPNFIJIDNOBEEMBGEKAAFMOGLKKAPIKCPOLEOMLGOLPBKNAHFKCAHMBGEKJAMIHCC";
        for text in [baconian, citrix] {
            assert_fails_fast(text, Reason::FewDistinctLetters);
        }
        // English has more: the test texts from 60 letters up
        for text in [
            &DICKENS_CIPHERTEXT[..80],
            DICKENS_CIPHERTEXT,
            ZEBRAS_CIPHERTEXT,
            CIPHEY_CIPHERTEXT,
        ] {
            let ciphertext = Ciphertext::parse(text);
            assert!(
                !matches!(ciphertext, Err(Reason::FewDistinctLetters)),
                "{text:?}"
            );
        }
        assert_eq!(min_distinct_letters(60), 9);
        assert_eq!(min_distinct_letters(150), 14);
        assert_eq!(min_distinct_letters(336), 17);
    }

    /// About 40, 50 and 60 letters of novels without spaces, under random keys, with the plaintexts.
    const SHORT: [(&str, &str); 3] = [
        (
            "tnzxknzjtzgzwdqxzbgdqggjwlszvnebtnwknznwv",
            "whentheywerealonemrlorryaskedhimwhathehad",
        ),
        (
            "twthqfhrmqblwlhprntoyxpirmfrhqrfvlxnkprtqqlnylytny",
            "apartfromthepersonaldiscomfortofbeingsoattendedand",
        ),
        (
            "pandtvbdypmavkreqfdnddjlabdzabpedqrfqjpqgdazwajfdbtqpyajeqrlytt",
            "tobesureitwouldhavebeenmorefortheadvantageofconversationhadmiss",
        ),
    ];

    /// Another one, and what it may say. The novel has the second.
    const AMBIGUOUS: (&str, [&str; 3]) = (
        "egiikxyvhsybymhxhihsyihwwthkylszmhkyvkwthzlsslszyg",
        [
            "collartwentytherelentlessbeatingheatwasbeginningto",
            "dollartwentytherelentlessbeatingheatwasbeginningto",
            "follartwentytherelentlessbeatingheatwasbeginningto",
        ],
    );

    /// Sentences whose letters were shuffled or written in columns, and random letters. All have an
    /// index of coincidence like English.
    const NOTHING: [&str; 3] = [
        "azvpgttayrqrqrrefgnqwslyqrxdnacagqxlclaqfshsxtqyolqyitlqfsgahn",
        "jhsojgzhljybkqjbjktiitrkjmkkoyynhamvhjrzbtjbjsmmrytuornnykitce",
        "rttahskugyxktitirchybkjltbzdhfugxojpatvgcessztttskrrjfjttlio",
    ];

    /// The letters J, Q, X and Z only come after the first 250.
    const LATE_LETTERS: &str = "When the rain had stopped we walked down to the harbour and looked at the boats that were coming in with the morning tide. One of the men told us that he had been out on the water all night and had caught nothing but a few small herring, which he gave to the children who were standing on the wall. We thanked him and went back up the hill to have our breakfast in the garden, just before the quiet voices next door woke the lazy dog.";

    #[test]
    fn cracks_short_texts_without_spaces() {
        for (text, plaintext) in SHORT {
            let (cracked, _) = solve(text).unwrap_or_else(|| panic!("{text} not cracked"));
            assert_eq!(cracked, plaintext);
        }
    }

    #[test]
    fn a_text_with_two_readings_is_a_guess() {
        let (text, readings) = AMBIGUOUS;
        match crack_cached(text, Effort::Full, &SearchCache::new()) {
            Ok(Outcome::Guesses(guesses)) => {
                let texts: Vec<&str> = guesses.iter().map(|guess| &*guess.plaintext).collect();
                assert_eq!(texts, readings);
            }
            other => panic!("{other:?}"),
        }
        // A crib tells which one is right
        let last = readings[readings.len() - 1];
        let mut crib = |candidate: &str| (candidate == last).then_some(());
        let found = crack_text(text, Effort::Full, &SearchCache::new(), true, &mut crib);
        assert!(matches!(found, Ok(Outcome::Confirmed(reading, ())) if reading.plaintext == last));
    }

    #[test]
    fn guesses_are_returned_with_their_keys() {
        let (text, readings) = AMBIGUOUS;
        let decoder = Decoder::<MonoalphabeticSubstitutionDecoder>::new();
        let result = decoder.crack(text, &athena());
        assert!(!result.success);
        assert_eq!(result.unencrypted_text.unwrap(), readings);
        let keys = result.key.unwrap();
        let keys: Vec<&str> = keys.split(", ").collect();
        assert_eq!(keys.len(), readings.len());
        for (key, reading) in keys.iter().zip(readings) {
            assert_eq!(encrypt(reading, key), text);
        }
    }

    #[test]
    fn text_without_a_plaintext_has_no_guesses() {
        for text in NOTHING {
            for effort in [Effort::Quick, Effort::Full] {
                let found = crack_cached(text, effort, &SearchCache::new());
                assert_eq!(found.err(), Some(Reason::NotFound), "{text}");
            }
        }
    }

    #[test]
    fn nonsense_made_of_words_is_no_answer() {
        for text in [
            // The old cracker, which only knew letters, made this of another cipher
            "derelivemydiferthanoldabledisuninethaveitdowevertatecapsagal",
            // `whatarethenamesofkiryu...` under Affine and reversed
            "zoybkgpeotgfyzeydtgtcewyzeomipywbsocugtczncpgngzk",
        ] {
            let found = crack_cached(&encrypt(text, PHQG), Effort::Full, &SearchCache::new());
            assert!(!matches!(found, Ok(Outcome::Confirmed(..))), "{found:?}");
        }
    }

    #[test]
    fn a_quick_search_leaves_short_texts_open() {
        let checker = athena();
        let (short, plaintext) = SHORT[1];
        assert!(crack_quickly(short, &checker).is_none());
        assert!(open_question(short).is_some());
        assert_eq!(open_question(short), open_question(&caesar(short, 1)));
        // Long ones are cracked
        let result = crack_quickly(CIPHEY_CIPHERTEXT, &checker).unwrap();
        assert_eq!(result.unencrypted_text.unwrap(), [CIPHEY_PLAINTEXT]);
        // Neither looks at what isn't a cryptogram
        for text in ["Hello, World!", plaintext, "aGVsbG8gdGhlcmUgZ2VuZXJhbA=="] {
            assert!(crack_quickly(text, &checker).is_none(), "{text}");
            assert_eq!(open_question(text), None, "{text}");
        }
    }

    #[test]
    fn long_texts_are_cracked_by_their_start() {
        let text = encrypt(LATE_LETTERS, PHQG);
        for effort in [Effort::Quick, Effort::Full] {
            let (cracked, _) = solve_with(&text, effort).expect("not cracked");
            assert_eq!(cracked, LATE_LETTERS);
        }
    }

    #[test]
    fn letters_are_divided_at_spaces_or_not_at_all() {
        let text = |text: &str, limit| Ciphertext::parse(text).unwrap().text(text, limit);
        let words = |words: &[&str], has_spaces| {
            let letters = |word: &&str| word.bytes().map(|b| b - b'A').collect::<Vec<u8>>();
            let words: Vec<Vec<u8>> = words.iter().map(letters).collect();
            let words: Vec<&[u8]> = words.iter().map(Vec::as_slice).collect();
            Text::new(&words, has_spaces)
        };
        let spaced = "Zit wtlz gy zodtl, oz'l zit vgklz-gy zodtl; oz vql zit qut gy volrgd.";
        let divided = ["ZIT", "WTLZ", "GY", "ZODTL", "OZL", "ZIT", "VGKLZ", "GY"];
        // The word that reaches the limit is whole
        assert_eq!(text(spaced, 22), words(&divided[..7], true));
        assert_eq!(text(spaced, 26), words(&divided, true));
        let groups = "ZITWT LZGYZ ODTLO ZLZIT VGKLZ GYZOD TLOZV";
        assert_eq!(
            text(groups, 33),
            words(&["ZITWTLZGYZODTLOZLZITVGKLZGYZODTLO"], false)
        );
        let unspaced = "ZITWTLZGYZODTL,OZLZITVGKLZGYZODTLOZVQLZIT";
        assert_eq!(
            text(unspaced, 1000),
            words(&["ZITWTLZGYZODTL", "OZLZITVGKLZGYZODTLOZVQLZIT"], false)
        );
    }

    #[test]
    fn substitutions_of_a_solved_text_hit_the_cache() {
        let cache = SearchCache::new();
        let first = crack_cached(DICKENS_CIPHERTEXT, Effort::Quick, &cache);
        assert!(matches!(first, Ok(Outcome::Confirmed(..))));
        let pattern = Ciphertext::parse(DICKENS_CIPHERTEXT).unwrap().pattern;
        assert!(cache.get(pattern).unwrap().is_sure);

        // A Caesar shift of the ciphertext is another substitution of the same plaintext
        let shifted = caesar(DICKENS_CIPHERTEXT, 5);
        let shifted_key = caesar(QWERTY, 5);
        match crack_cached(&shifted, Effort::Quick, &cache) {
            Ok(Outcome::Confirmed(reading, _)) => {
                assert_eq!(reading.plaintext, DICKENS);
                assert_eq!(reading.key, recoverable_key(&shifted_key, DICKENS));
            }
            other => panic!("cache hit not confirmed: {other:?}"),
        }
        assert_eq!(cache.entries().len(), 1);
    }

    #[test]
    fn nobody_is_asked_twice_about_a_plaintext() {
        let cache = SearchCache::new();
        let mut asked = 0;
        for shift in 0..3 {
            let text = caesar(CIPHEY_CIPHERTEXT, shift);
            let mut reject = |_: &str| -> Option<()> {
                asked += 1;
                None
            };
            match crack_text(&text, Effort::Quick, &cache, false, &mut reject) {
                Ok(Outcome::Guesses(readings)) => {
                    assert_eq!(readings[0].plaintext, CIPHEY_PLAINTEXT)
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(asked, 1);
    }

    #[test]
    fn concurrent_searches_of_one_pattern_search_once() {
        let cache = SearchCache::new();
        let searches: usize = std::thread::scope(|scope| {
            let search = || match cache.lookup(7) {
                Lookup::Miss(searching) => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    searching.finish(NO_KEYS);
                    1
                }
                Lookup::Hit(cached) => {
                    assert_eq!(cached, NO_KEYS);
                    0
                }
                Lookup::Busy => panic!("the others wait"),
            };
            let handles: Vec<_> = (0..4).map(|_| scope.spawn(search)).collect();
            handles.into_iter().map(|h| h.join().unwrap()).sum()
        });
        assert_eq!(searches, 1);
    }

    /// What is cached for a text without a plaintext.
    const NO_KEYS: Cached = Cached {
        keys: Vec::new(),
        is_sure: false,
    };

    #[test]
    fn cache_marker_is_removed_when_a_search_has_nothing_to_store() {
        let cache = SearchCache::new();
        let Lookup::Miss(searching) = cache.lookup(1) else {
            panic!("empty cache hit");
        };
        drop(searching);
        assert!(matches!(cache.lookup(1), Lookup::Miss(_)));
    }

    #[test]
    fn cache_is_cleared_when_full() {
        let cache = SearchCache::new();
        for pattern in 0..CACHE_LIMIT as u64 {
            cache.store(pattern, NO_KEYS);
        }
        assert_eq!(cache.get(0), Some(NO_KEYS));
        cache.store(u64::MAX, NO_KEYS);
        assert!(matches!(cache.lookup(1), Lookup::Miss(_)));
        assert_eq!(cache.get(u64::MAX), Some(NO_KEYS));
    }

    #[test]
    fn pattern_is_the_same_for_every_substitution() {
        let pattern = |text: &str| Ciphertext::parse(text).unwrap().pattern;
        let plain = pattern(&encrypt(DICKENS, QWERTY));
        assert_eq!(pattern(&caesar(DICKENS_CIPHERTEXT, 9)), plain);
        assert_eq!(pattern(&encrypt(DICKENS, ZEBRAS)), plain);
        assert_eq!(
            pattern(&encrypt(&DICKENS.to_ascii_lowercase(), PHQG)),
            plain
        );
        assert_ne!(pattern(&encrypt(&DICKENS.replace(',', ";"), QWERTY)), plain);
        assert_ne!(pattern(DICKENS_PATRISTOCRAT), plain);
    }

    #[test]
    fn layout_detects_word_breaks() {
        assert_eq!(Layout::of(DICKENS_CIPHERTEXT), Layout::Words);
        assert_eq!(Layout::of(DICKENS_PATRISTOCRAT), Layout::Unspaced);
        assert_eq!(Layout::of("OZVQL ZITWT LZGYZ ODTLO ZV"), Layout::Unspaced);
        assert_eq!(Layout::of("OZVQLZ ITWTLZ GYZODT"), Layout::Unspaced);
        assert_eq!(Layout::of("OZVQL ZITWT"), Layout::Words);
        assert_eq!(Layout::of("OZVQL, ZITWT LZGYZ"), Layout::Words);
        assert_eq!(Layout::of("OZV QLZIT WTLZG"), Layout::Words);
    }

    #[test]
    fn statistics_of_the_vectors() {
        let ciphertext = Ciphertext::parse(DICKENS_CIPHERTEXT).unwrap();
        let mut counts = [0; 26];
        for &letter in &ciphertext.letters {
            counts[usize::from(letter)] += 1;
        }
        let ioc = index_of_coincidence(&counts, ciphertext.letters.len());
        assert!((ioc - 0.0797).abs() < 0.0001, "{ioc}");
        assert!(frequency_gap(&counts, ciphertext.letters.len()) > 0.5);
    }

    #[test]
    fn affine_keys_are_distinct_permutations() {
        let keys: Vec<[u8; 26]> = affine_keys().collect();
        assert_eq!(keys.len(), 312);
        assert_eq!(keys[0], IDENTITY);
        let distinct: std::collections::HashSet<[u8; 26]> = keys.iter().copied().collect();
        assert_eq!(distinct.len(), 312);
        for key in &keys {
            let mut sorted = *key;
            sorted.sort_unstable();
            assert_eq!(sorted, IDENTITY);
        }
        let atbash: [u8; 26] = std::array::from_fn(|c| 25 - c as u8);
        assert!(keys.contains(&atbash));
        let mut ciphertext = Ciphertext::parse(CIPHEY_CIPHERTEXT).unwrap();
        ciphertext.present = [true; 26];
        assert!(ciphertext.is_affine(&atbash));
        let mut swapped = IDENTITY;
        swapped.swap(0, 1);
        assert!(!ciphertext.is_affine(&swapped));
        // Only the letters that occur count
        ciphertext.present[0] = false;
        ciphertext.present[1] = false;
        assert!(ciphertext.is_affine(&swapped));
    }

    #[test]
    fn key_string_marks_missing_letters() {
        let mut key = IDENTITY;
        key.swap(0, 25);
        let mut present = [false; 26];
        present[0] = true; // cipher A decrypts to Z
        present[1] = true; // cipher B decrypts to B
        assert_eq!(key_string(&key, &present), "?B???????????????????????A");
    }

    #[test]
    fn decrypt_keeps_case_and_symbols() {
        let mut key = IDENTITY;
        key.swap(0, 1);
        assert_eq!(decrypt("Ab, ba! é 😀", &key), "Ba, ab! é 😀");
    }

    #[test]
    fn is_registered_once() {
        let name = "Monoalphabetic Substitution";
        let decoders = crate::filtration_system::get_decoder_by_name(name);
        assert_eq!(decoders.components.len(), 1);
        let decoder = &decoders.components[0];
        assert_eq!(decoder.get_name(), name);
        assert_eq!(
            decoder.get_tags(),
            &vec!["substitution", "monoalphabetic", "classic", "cryptogram"]
        );
        assert!(!decoder.get_tags().contains(&"decoder"));
        assert_eq!(decoder.get_popularity(), 0.4);
        assert_eq!(
            decoder.get_link(),
            "https://en.wikipedia.org/wiki/Substitution_cipher"
        );
        assert!(crate::decoders::DECODER_MAP.contains_key(name));
    }
}
