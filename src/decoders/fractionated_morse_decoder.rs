//! Cracks Fractionated Morse, Morse code written three symbols to a letter.
//!
//! The message is written in Morse code with an `x` after each letter and `xx` between words.
//! Then every three symbols become a letter. There are 26 of these triplets, because `xxx`
//! never occurs, and the key says which letter each of them gets. It is an alphabet, usually a
//! keyword without its repeated letters and then the rest of the letters. With `ROUNDTABLE`:
//!
//! ```text
//! R O U N D T A B L E C F G H I J K M P Q S V W X Y Z
//! . . . . . . . . . - - - - - - - - - x x x x x x x x
//! . . . - - - x x x . . . - - - x x x . . . - - - x x
//! . - x . - x . - x . - x . - x . - x . - x . - x . -
//!
//! ONCE  ->  --- -. -.-. .  ->  --- x-. x-. -.x .x  ->  HVVFL
//! ```
//!
//! See <https://www.cryptogram.org/downloads/aca.info/ciphers/FractionatedMorse.pdf>,
//! <http://practicalcryptography.com/ciphers/fractionated-morse-cipher/> and
//! <https://www.dcode.fr/fractionated-morse>.
//!
//! These keys are tried:
//! 1. `ROUNDTABLE`, which most explanations of the cipher use, and the plain alphabet.
//! 2. About 140 keywords that puzzles like, and the 11,800 words of
//!    `src/storage/ngrams/english_words.txt`.
//! 3. If none of them works and there are 60 letters or more: any alphabet, by simulated annealing
//!    over swaps of its letters.
//!
//! The more keys are tried, the likelier it is that one of them reads a text as English by chance,
//! so a message needs more evidence the longer the list is that its keyword came from (see
//! [`MIN_MARGIN`]). Its evidence is how much likelier its letters are in English, each given the
//! three before it, than the ciphertext is as random letters, less a penalty for each word that
//! isn't English.
//!
//! In a test with sentences from novels, 9 of 10 messages were read exactly right from 10 letters
//! of plaintext with `ROUNDTABLE` and from 14 with a word of the dictionary, and 97% from 17. With
//! a random alphabet it was 27% of messages of 60 letters, 67% of 80, 87% of 100 and 98% of 125 or
//! more. Of 132,000 texts that were random, English or in other ciphers, 15 gave a message, all of
//! them shorter than 16 letters.

use super::bifid_decoder::{excess_repeats, COMMON_KEYWORDS};
use super::crack_results::CrackResult;
use super::interface::{Crack, Decoder};
use super::playfair_decoder::{chi_squared, index_of_coincidence, Fnv, Rng};
use super::pollux_decoder::MORSE;
use super::route_transposition_decoder::drops_whitespace;
use crate::checkers::english::is_known_word;
use crate::checkers::CheckerTypes;
use crate::clock::Instant;
use crate::storage::ngrams::{LetterRun, BIGRAMS};
use crate::storage::ENGLISH_FREQS;
use gibberish_or_not::Sensitivity;
use log::{debug, trace};
use once_cell::sync::Lazy;
use std::time::Duration;

/// Fewest letters. Shorter messages hardly ever have enough evidence.
const MIN_LETTERS: usize = 10;

/// Longer texts are left alone, so the checks before the search stay cheap.
const MAX_BYTES: usize = 10_000;

/// The key that the American Cryptogram Association, Practical Cryptography and pycipher use,
/// and dCode's plain alphabet.
const TEXTBOOK_KEYWORDS: [&str; 2] = ["ROUNDTABLE", "A"];

/// Keywords that go with this cipher.
const MORSE_KEYWORDS: [&str; 6] = [
    "FRACTIONATED",
    "FRACTIONATEDMORSE",
    "MORSE",
    "MORSECODE",
    "SAMUELMORSE",
    "TELEGRAPH",
];

/// Minimum [`chi_squared`] of the letter frequencies against English's. More than 99% of
/// ciphertexts have 1.5 or more, whatever their length. From 60 letters on, 19 in 20 English texts
/// and transpositions of them have less than 1.
const MIN_CHI_SQUARED: f64 = 1.0;

/// Highest index of coincidence of a long ciphertext. This cipher has 0.047, or 0.057 if the
/// plaintext has no spaces. Text that uses few letters, such as Baconian, has more.
const MAX_COINCIDENCE: f64 = 0.066;

/// This divided by the number of letters is added to [`MAX_COINCIDENCE`], since short texts vary
/// more. Together with the other checks they let through 99% of messages of 12 letters or more.
const COINCIDENCE_SPREAD: f64 = 1.2;

/// A plaintext has to be this many powers of ten likelier as English than the ciphertext is as
/// random letters, after dividing by the number of keys it is the best of.
const MIN_MARGIN: f64 = 3.0;

/// The same for the annealing. Right keys have 12 or more in 99 of 100 texts, 33 on average. None of
/// 12,000 texts of 64 to 300 letters that were random, English or in other ciphers reached it.
const ANNEALING_MIN_MARGIN: f64 = 12.0;

/// The same for each letter of the ciphertext. Long texts that a similar keyword decrypts in
/// part have less.
const MIN_EVIDENCE_PER_LETTER: f64 = 0.2;

/// How many powers of ten unlikelier each random letter is, log10(26).
const RANDOM_LETTER: f64 = 1.414_973_347_970_818;

/// The evidence of a digit or punctuation mark. Their Morse codes are long, so wrong keys would
/// make many of them otherwise.
const NOT_A_LETTER: f64 = -3.0;

/// The evidence of dots and dashes that aren't a character, and of a third separator in a row.
const NOT_MORSE: f64 = -10.0;

/// log10 probability that a word ends after a letter.
const WORD_GAP: f64 = -0.7;

/// The evidence of each word that isn't English.
const UNKNOWN_WORD: f64 = -2.0;

/// A keyword is dropped as soon as what it has read is this many powers of ten likelier as
/// random letters than as English.
const MAX_DIP: f64 = 4.0;

/// The keyword search reads this many letters. More don't change which key is best.
const KEYWORD_SEARCH_LETTERS: usize = 100;

/// Fewest letters for the annealing. It hardly ever finds the key of a shorter text, which has too
/// few letters to tell the right one from the others.
const ANNEALING_MIN_LETTERS: usize = 60;

/// Pairs of letters have to repeat more often than chance, by one standard deviation for this many
/// letters, less 1.5. In this cipher many pairs can't occur, because three separators would meet,
/// and others are common. At least 97% of its texts pass. In transpositions, Bifid and autokey
/// ciphers no pairs are common.
const LETTERS_PER_REPEAT: f64 = 60.0;

/// Longer texts don't need more repeated pairs than one of this length.
const MAX_PAIR_LETTERS: f64 = 400.0;

/// Minimum [`chi_squared`] for the annealing after any Caesar shift and Atbash. More than 99% of
/// ciphertexts have more, and 19 in 20 texts in those ciphers have less.
const MIN_SHIFTED_CHI_SQUARED: f64 = 0.6;

/// The annealing scores this many letters. More cost time and hardly help it find the key.
const ANNEALING_LETTERS: usize = 300;

/// The most annealing runs, times the letters they score: 23 runs for 60 letters, 4 for 300. One
/// run finds the key of 1 in 7 messages of 80 letters and of 3 in 4 of 150. All of them take about
/// 0.2 s, whatever the length.
const RUNS_TIMES_LETTERS: usize = 1_400;

/// Swaps tried in a run.
const SWAPS_PER_RUN: u32 = 30_000;

/// The temperature of the annealing for each letter it scores, in log10 probability. It stays
/// the same during a run. Of 0.004 to 0.05, 0.01 found the key most often.
const TEMPERATURE_PER_LETTER: f64 = 0.01;

/// No run starts after this long, on slow computers. The search can't stop a decoder that is
/// running.
const TIME_LIMIT: Duration = Duration::from_millis(500);

/// The Fractionated Morse cracker. Call:
/// `let decoder = Decoder::<FractionatedMorseDecoder>::new()` to create one,
/// and `decoder.crack(text, &checker)` to crack `text`.
/// ```
/// use ciphey::checkers::{athena::Athena, checker_type::{Check, Checker}, CheckerTypes};
/// use ciphey::decoders::fractionated_morse_decoder::FractionatedMorseDecoder;
/// use ciphey::decoders::interface::{Crack, Decoder};
///
/// let decoder = Decoder::<FractionatedMorseDecoder>::new();
/// let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
///
/// let result = decoder.crack("ESOAVVLJRSSTRX", &checker);
/// assert!(result.success);
/// assert_eq!(result.unencrypted_text.unwrap()[0], "DEFEND THE EAST");
/// assert_eq!(result.key.unwrap(), "ROUNDTABLE");
/// ```
pub struct FractionatedMorseDecoder;

impl Crack for Decoder<FractionatedMorseDecoder> {
    fn new() -> Decoder<FractionatedMorseDecoder> {
        Decoder {
            name: "Fractionated Morse",
            description: "Fractionated Morse writes a message in Morse code, with x between letters and xx between words, and replaces every three symbols with a letter. The key is the alphabet of these letters, often made from a keyword. Tries keywords from 10 letters of ciphertext, and any alphabet from 60, by simulated annealing scored with English letter pairs.",
            link: "https://www.dcode.fr/fractionated-morse",
            tags: vec!["fractionated morse", "morse", "fractionated", "classic", "cipher"],
            popularity: 0.2,
            phantom: std::marker::PhantomData,
        }
    }

    /// Searches for the key. On success the plaintext, in capitals, is the only element of
    /// `unencrypted_text`, and `key` is the keyword. If there is none it has the 26 letters of
    /// the triplets from `...` to `xx-`. Those that the ciphertext doesn't have are in
    /// alphabetical order. When the checker doesn't accept a decryption that reads like English,
    /// it is returned unconfirmed, so the search can keep decoding it.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying Fractionated Morse with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());
        let solution = parse(text).and_then(|letters| solve(&letters));
        let Some((plaintext, key)) = solution else {
            return results;
        };
        let check = checker.with_sensitivity(Sensitivity::Low).check(&plaintext);
        debug!(
            "Fractionated Morse reads {plaintext:?} with {key}, identified: {}",
            check.is_identified
        );
        results.key = Some(key);
        results.unencrypted_text = Some(vec![plaintext]);
        results.update_checker(&check);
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

/// Runs the cheap checks on `text` and returns its letters, as 0 to 25: letters of one case and
/// nothing else, but for spaces between groups of the same length.
fn parse(text: &str) -> Option<Vec<u8>> {
    if !(MIN_LETTERS..=MAX_BYTES).contains(&text.len()) {
        return None;
    }
    let (mut upper, mut lower) = (0, 0);
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' => upper += 1,
            b'a'..=b'z' => lower += 1,
            b' ' | b'\n' | b'\r' | b'\t' => {}
            _ => return None,
        }
        if upper > 0 && lower > 0 {
            return None;
        }
    }
    if upper + lower < MIN_LETTERS || !drops_whitespace(text) {
        return None;
    }
    let letters = letters_of(text);
    let counts = counts_of(&letters);
    let spread = COINCIDENCE_SPREAD / letters.len() as f64;
    if chi_squared(&counts, letters.len()) < MIN_CHI_SQUARED
        || index_of_coincidence(&counts, letters.len()) > MAX_COINCIDENCE + spread
        // `ABCDEABCDEABC` has a key that reads it as a word again and again
        || (1..=letters.len() * 2 / 3).any(|length| letters.starts_with(&letters[length..]))
    {
        return None;
    }
    Some(letters)
}

/// How often each letter occurs in `letters`.
fn counts_of(letters: &[u8]) -> [usize; 26] {
    let mut counts = [0; 26];
    for &letter in letters {
        counts[usize::from(letter)] += 1;
    }
    counts
}

/// The ASCII letters of `text`, in either case, as 0 to 25.
fn letters_of(text: &str) -> Vec<u8> {
    text.bytes()
        .filter(u8::is_ascii_alphabetic)
        .map(|byte| byte.to_ascii_uppercase() - b'A')
        .collect()
}

/// Three Morse symbols: `9 * first + 3 * second + third`, with 0 for a dot, 1 for a dash and
/// [`SEPARATOR`]. This is also the place of its letter in the key's alphabet.
type Triplet = u8;

/// The `x` between letters, as a symbol.
const SEPARATOR: u8 = 2;

/// The three symbols of a triplet.
fn symbols_of(triplet: Triplet) -> [u8; 3] {
    [triplet / 9, triplet / 3 % 3, triplet % 3]
}

/// The triplet of each ciphertext letter.
type Key = [Triplet; 26];

/// The key made from `keyword`: its letters, each once, then the rest of the alphabet in order.
/// 26 different letters are their own keyword.
fn key_from_keyword(keyword: &str) -> Key {
    let mut key = [Triplet::MAX; 26];
    let mut triplets = 0..;
    for letter in letters_of(keyword).into_iter().chain(0..26) {
        let triplet = &mut key[usize::from(letter)];
        if *triplet == Triplet::MAX {
            *triplet = triplets.next().unwrap_or_default();
        }
    }
    key
}

/// The alphabet of `key`: the letters of the triplets from `...` to `xx-`.
fn alphabet(key: &Key) -> String {
    let mut letters: Vec<u8> = (0..26).collect();
    letters.sort_by_key(|&letter| key[usize::from(letter)]);
    letters
        .into_iter()
        .map(|letter| char::from(b'A' + letter))
        .collect()
}

/// How far a key has read the ciphertext.
#[derive(Debug, Clone)]
struct Reading {
    /// The dots and dashes of the character being read, as an index of [`MORSE`]: 1 if there
    /// are none.
    code: usize,
    /// How many separators came after the last dot or dash.
    separators: u8,
    /// The last letters.
    run: LetterRun,
    /// How many powers of ten likelier the message is as English than the ciphertext as random
    /// letters, before the penalty for unknown words.
    evidence: f64,
    /// The message, in capitals, with `?` for dots and dashes that aren't a character.
    text: Vec<u8>,
}

impl Reading {
    /// Reads up to `limit` letters of `ciphertext` with `key`, and ends the message if those are
    /// all. `None` as soon as the evidence is below `min_evidence`.
    fn new(ciphertext: &[u8], limit: usize, key: &Key, min_evidence: f64) -> Option<Reading> {
        let mut reading = Reading {
            code: 1,
            // A message doesn't start with a separator
            separators: 2,
            run: LetterRun::default(),
            evidence: 0.0,
            text: Vec::new(),
        };
        for &letter in ciphertext.iter().take(limit) {
            symbols_of(key[usize::from(letter)])
                .into_iter()
                .for_each(|symbol| reading.read_symbol(symbol));
            reading.evidence += RANDOM_LETTER;
            if reading.evidence < min_evidence {
                return None;
            }
        }
        if limit >= ciphertext.len() {
            reading.finish();
        }
        Some(reading)
    }

    /// Reads a dot, a dash or a separator.
    fn read_symbol(&mut self, symbol: u8) {
        if symbol != SEPARATOR {
            self.separators = 0;
            self.code = self.code << 1 | usize::from(symbol);
            if self.code >= MORSE.len() {
                // Too long for any character. This stands for six dots, which aren't one either
                self.code = MORSE.len() / 2;
                self.evidence += NOT_MORSE;
            }
            return;
        }
        self.separators = (self.separators + 1).min(3);
        match self.separators {
            1 => self.end_letter(),
            2 => {
                self.evidence += WORD_GAP;
                self.text.push(b' ');
            }
            _ => self.evidence += NOT_MORSE,
        }
    }

    /// Adds the character whose dots and dashes were read.
    fn end_letter(&mut self) {
        let character = MORSE[self.code];
        self.code = 1;
        let (character, evidence) = match character {
            0 => (b'?', NOT_MORSE),
            letter if letter.is_ascii_alphabetic() => (letter, self.run.push(letter)),
            _ => (character, NOT_A_LETTER),
        };
        self.evidence += evidence;
        self.text.push(character);
    }

    /// The evidence with the penalty for unknown words, if it is above `min`.
    fn evidence_above(&self, min: f64) -> Option<f64> {
        // Looking the words up takes longer than reading them
        let evidence = (self.evidence > min)
            .then(|| self.evidence + UNKNOWN_WORD * unknown_words(&self.text) as f64);
        evidence.filter(|&evidence| evidence > min)
    }

    /// Ends the message. The last separator is often left out.
    fn finish(&mut self) {
        // dCode fills the last triplet up with dots or dashes after the end of the last word
        let is_filler =
            self.text.ends_with(b" ") && matches!(self.code, 0b10 | 0b11 | 0b100 | 0b111);
        if self.separators == 0 && !is_filler {
            self.end_letter();
        }
        while self.text.last() == Some(&b' ') {
            self.text.pop();
        }
    }
}

/// How many words of `text` aren't English, or 0 if it has no spaces. Punctuation around them
/// and numbers don't count.
fn unknown_words(text: &[u8]) -> usize {
    if !text.contains(&b' ') {
        return 0;
    }
    String::from_utf8_lossy(text)
        .to_ascii_lowercase()
        .split(' ')
        .map(|word| word.trim_matches(|c: char| !c.is_ascii_alphabetic()))
        .filter(|word| !word.is_empty() && !is_known_word(word))
        .count()
}

/// Decrypts `ciphertext`, letters that passed [`parse`], if it finds the key. Returns the
/// plaintext and the keyword or alphabet.
fn solve(ciphertext: &[u8]) -> Option<(String, String)> {
    let (key, name) = solve_with_keywords(ciphertext)
        .map(|(key, keyword)| (key, keyword.to_string()))
        .or_else(|| solve_by_annealing(ciphertext).map(|key| (key, alphabet(&key))))?;
    Some((decrypt(ciphertext, &key), name))
}

/// Decrypts `ciphertext` with `key`.
fn decrypt(ciphertext: &[u8], key: &Key) -> String {
    let reading = Reading::new(ciphertext, usize::MAX, key, f64::NEG_INFINITY);
    reading.map_or_else(String::new, |reading| {
        String::from_utf8_lossy(&reading.text).into_owned()
    })
}

/// Decrypts `text` with the key made from `keyword` (see [`key_from_keyword`]). Returns the
/// plaintext and the keyword, or `None` if that is empty or has anything but ASCII letters and
/// whitespace.
pub(crate) fn decrypt_with_keyword(text: &str, keyword: &str) -> Option<(String, String)> {
    let letters: String = keyword.split_whitespace().collect();
    if letters.is_empty() || !letters.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return None;
    }
    let plaintext = decrypt(&letters_of(text), &key_from_keyword(&letters));
    Some((plaintext, letters.to_ascii_uppercase()))
}

/// Lists of keywords with their keys, the most common ones first.
static KEYWORDS: Lazy<[Vec<(&str, Key)>; 3]> = Lazy::new(|| {
    let dictionary = include_str!("../storage/ngrams/english_words.txt").lines();
    let common = COMMON_KEYWORDS.split_ascii_whitespace();
    let with_keys = |words: Vec<&'static str>| -> Vec<(&'static str, Key)> {
        words
            .into_iter()
            .map(|word| (word, key_from_keyword(word)))
            .collect()
    };
    [
        TEXTBOOK_KEYWORDS.to_vec(),
        MORSE_KEYWORDS.into_iter().chain(common).collect(),
        dictionary
            .filter(|line| line.len() >= 3 && !line.starts_with('#'))
            .collect(),
    ]
    .map(with_keys)
});

/// Looks for a keyword that decrypts `ciphertext`: the one with the most evidence, after dividing
/// by the length of the list it is on.
fn solve_with_keywords(ciphertext: &[u8]) -> Option<(Key, &'static str)> {
    let letters = ciphertext.len().min(KEYWORD_SEARCH_LETTERS);
    let min_evidence = MIN_EVIDENCE_PER_LETTER * letters as f64;
    let mut margin = MIN_MARGIN;
    let mut best = None;
    for list in KEYWORDS.iter() {
        let by_chance = (list.len() as f64).log10();
        for (keyword, key) in list {
            let min = min_evidence.max(by_chance + margin);
            let reading = Reading::new(ciphertext, letters, key, -MAX_DIP);
            if let Some(evidence) = reading.and_then(|reading| reading.evidence_above(min)) {
                margin = evidence - by_chance;
                best = Some((*key, *keyword));
            }
        }
    }
    best
}

/// What the annealing knows of the message before a triplet: `previous * CODES + code`. `code` is
/// the dots and dashes read since the last separator, as an index of [`MORSE`], or 0 between two
/// words, or [`FIVE_SYMBOLS`] and up. `previous` is the last letter, 0 to 25, or [`NO_LETTER`].
type State = u16;

/// The code of five dots and dashes, which only digits and punctuation have. One more has the next
/// code, and [`TOO_LONG`] is the last one.
const FIVE_SYMBOLS: usize = 32;

/// The code of seven or more dots and dashes.
const TOO_LONG: usize = 34;

/// How many codes there are.
const CODES: usize = TOO_LONG + 1;

/// Stands for the previous letter where there is none: at the start of a word, or after something
/// that isn't a letter.
const NO_LETTER: usize = 26;

/// The state at the start of a message.
const START: usize = NO_LETTER * CODES;

/// What a triplet does.
#[derive(Debug, Clone, Copy)]
struct Step {
    /// The state after it.
    next: State,
    /// How unlikely the characters are that end in it, in [`COST_SCALE`].
    cost: u16,
}

/// Costs are log10 probabilities times minus this.
const COST_SCALE: f64 = 25.0;

/// The most that a letter costs. Annealing gets stuck if single rare pairs cost much more.
const MAX_LETTER_COST: f64 = 4.0;

/// The cost of dots and dashes that aren't a character.
const NOT_MORSE_COST: f64 = 6.0;

/// The cost of each dot or dash after the seventh in a row.
const EXTRA_SYMBOL_COST: f64 = 0.7;

/// The [`Step`] of each triplet in each state.
static STEPS: Lazy<Vec<[Step; 26]>> = Lazy::new(|| {
    let step = |state: usize, triplet: Triplet| {
        let mut next = (state % CODES, state / CODES);
        let mut cost = 0.0;
        for symbol in symbols_of(triplet) {
            let (code, previous, symbol_cost) = read_symbol(next.0, next.1, symbol);
            next = (code, previous);
            cost += symbol_cost;
        }
        Step {
            next: (next.1 * CODES + next.0) as State,
            cost: (cost * COST_SCALE).round() as u16,
        }
    };
    (0..CODES * (NO_LETTER + 1))
        .map(|state| std::array::from_fn(|triplet| step(state, triplet as Triplet)))
        .collect()
});

/// The code and the previous letter after `symbol`, and what it costs.
fn read_symbol(code: usize, previous: usize, symbol: u8) -> (usize, usize, f64) {
    if symbol != SEPARATOR {
        return match code {
            0..=15 => (code.max(1) << 1 | usize::from(symbol), previous, 0.0),
            16..FIVE_SYMBOLS => (FIVE_SYMBOLS, previous, 0.0),
            TOO_LONG => (TOO_LONG, previous, EXTRA_SYMBOL_COST),
            _ => {
                let cost = if code + 1 == TOO_LONG {
                    NOT_MORSE_COST
                } else {
                    0.0
                };
                (code + 1, previous, cost)
            }
        };
    }
    match code {
        0 => (0, NO_LETTER, MAX_LETTER_COST),
        1 => (0, NO_LETTER, -WORD_GAP),
        // Its cost was added with the seventh symbol
        TOO_LONG => (1, NO_LETTER, 0.0),
        FIVE_SYMBOLS.. => (1, NO_LETTER, MAX_LETTER_COST),
        _ if MORSE[code].is_ascii_alphabetic() => {
            let letter = usize::from(MORSE[code] - b'A');
            let probability = if previous == NO_LETTER {
                ENGLISH_FREQS[letter].log10()
            } else {
                BIGRAMS[previous][letter] - ENGLISH_FREQS[previous].log10()
            };
            (1, letter, (-probability).clamp(0.0, MAX_LETTER_COST))
        }
        _ => (1, NO_LETTER, NOT_MORSE_COST),
    }
}

/// How unlikely the message is that `key` reads, by the pairs of letters in it, or `None` once
/// that is more than `max_cost`.
fn cost(letters: &[u8], key: &Key, max_cost: u32) -> Option<u32> {
    let steps = &*STEPS;
    let mut state = START;
    letters.iter().try_fold(0, |cost, &letter| {
        let step = steps[state][usize::from(key[usize::from(letter)])];
        state = usize::from(step.next);
        let cost = cost + u32::from(step.cost);
        (cost <= max_cost).then_some(cost)
    })
}

/// Whether `ciphertext` is worth annealing: it is long enough, its pairs of letters repeat like
/// those of this cipher, and it isn't English in Caesar or Atbash.
fn can_anneal(ciphertext: &[u8]) -> bool {
    if ciphertext.len() < ANNEALING_MIN_LETTERS {
        return false;
    }
    let mut pairs = [0; 26 * 26];
    for pair in ciphertext.windows(2) {
        pairs[usize::from(pair[0]) * 26 + usize::from(pair[1])] += 1;
    }
    let mut counts = counts_of(ciphertext);
    let chance = index_of_coincidence(&counts, ciphertext.len()).powi(2);
    let min_repeats = (ciphertext.len() as f64).min(MAX_PAIR_LETTERS) / LETTERS_PER_REPEAT - 1.5;
    if excess_repeats([pairs].into_iter(), chance) < min_repeats {
        return false;
    }
    (0..52).all(|shift| {
        if shift == 26 {
            counts.reverse();
        }
        counts.rotate_left(1);
        chi_squared(&counts, ciphertext.len()) >= MIN_SHIFTED_CHI_SQUARED
    })
}

/// Looks for the key that decrypts `ciphertext` with simulated annealing from random keys. The runs
/// are seeded from the text, so it is always cracked the same way unless [`TIME_LIMIT`] cuts the
/// search short.
fn solve_by_annealing(ciphertext: &[u8]) -> Option<Key> {
    if !can_anneal(ciphertext) {
        return None;
    }
    let started = Instant::now();
    let letters = &ciphertext[..ciphertext.len().min(ANNEALING_LETTERS)];
    let present: Vec<u8> = (0..26).filter(|letter| letters.contains(letter)).collect();
    let keys: f64 = (0..present.len())
        .map(|placed| ((26 - placed) as f64).log10())
        .sum();
    let min_evidence =
        (keys + ANNEALING_MIN_MARGIN).max(MIN_EVIDENCE_PER_LETTER * letters.len() as f64);
    let mut hash = Fnv::new();
    letters
        .iter()
        .for_each(|&letter| hash.write(u32::from(letter)));
    let mut rng = Rng::new(hash.finish());
    for run in 0..RUNS_TIMES_LETTERS / letters.len() {
        if started.elapsed() > TIME_LIMIT {
            debug!("Fractionated Morse stopped before run {run}: out of time");
            break;
        }
        let key = anneal(letters, &present, &mut rng);
        let (evidence, key) = polish(ciphertext, letters.len(), key);
        trace!("Fractionated Morse run {run}: evidence {evidence:.1}");
        if evidence >= min_evidence {
            // Letters that are rare in the scored part can still have the wrong triplets
            let (_, key) = polish(ciphertext, usize::MAX, key);
            return Some(with_unused_in_order(ciphertext, key));
        }
    }
    None
}

/// `key` with the letters that `ciphertext` doesn't have in alphabetical order, as a keyword would
/// leave most of them. Nothing tells which triplets they really have.
fn with_unused_in_order(ciphertext: &[u8], mut key: Key) -> Key {
    let unused: Vec<usize> = (0..26)
        .filter(|&letter| !ciphertext.contains(&(letter as u8)))
        .collect();
    let mut triplets: Vec<Triplet> = unused.iter().map(|&letter| key[letter]).collect();
    triplets.sort_unstable();
    for (letter, triplet) in unused.into_iter().zip(triplets) {
        key[letter] = triplet;
    }
    key
}

/// One annealing run from a random key: swaps the triplets of two letters, and keeps that if it
/// doesn't raise the [`cost`] and, with a probability that falls with the difference, if it does.
/// Returns the best key. `present` are the letters that the ciphertext has.
fn anneal(letters: &[u8], present: &[u8], rng: &mut Rng) -> Key {
    let mut key: Key = std::array::from_fn(|letter| letter as Triplet);
    for letter in (1..26).rev() {
        key.swap(letter, rng.below(letter + 1));
    }
    let mut current = u32::MAX;
    let mut best = (current, key);
    let temperature = TEMPERATURE_PER_LETTER * COST_SCALE * letters.len() as f64;
    for _ in 0..SWAPS_PER_RUN {
        let (a, b) = (
            usize::from(present[rng.below(present.len())]),
            rng.below(26),
        );
        key.swap(a, b);
        let max_cost = f64::from(current) - temperature * rng.unit().ln();
        if let Some(cost) = cost(letters, &key, max_cost as u32) {
            current = cost;
            if cost < best.0 {
                best = (cost, key);
            }
        } else {
            key.swap(a, b);
        }
    }
    best.1
}

/// Swaps the triplets of two letters as long as that raises the evidence of the first `limit`
/// letters. Returns it with the key.
fn polish(ciphertext: &[u8], limit: usize, mut key: Key) -> (f64, Key) {
    let evidence_above = |min: f64, key: &Key| {
        Reading::new(ciphertext, limit, key, f64::NEG_INFINITY)
            .and_then(|reading| reading.evidence_above(min))
    };
    let mut best = evidence_above(f64::NEG_INFINITY, &key).unwrap_or(f64::NEG_INFINITY);
    let mut improved = true;
    while improved {
        improved = false;
        for (a, b) in (0..26).flat_map(|a| (0..a).map(move |b| (a, b))) {
            key.swap(a, b);
            if let Some(evidence) = evidence_above(best, &key) {
                best = evidence;
                improved = true;
            } else {
                key.swap(a, b);
            }
        }
    }
    (best, key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkers::{
        athena::Athena,
        checker_type::{Check, Checker},
    };
    use crate::filtration_system::{get_all_decoders, get_decoder_by_name};

    /// The example of issue #1016 and of Practical Cryptography. pycipher 0.5.2 makes the same.
    const ISSUE: &str = "ESOAVVLJRSSTRX";

    /// A message for the annealing.
    const HARBOUR: &str = "THE SHIP LEAVES THE HARBOUR AT MIDNIGHT AND THE CAPTAIN WILL WAIT FOR \
                           YOU BY THE OLD LIGHTHOUSE PLEASE BRING THE MAPS AND THE KEY";

    /// An alphabet that isn't made from a keyword.
    const MIXED: &str = "QZJXKVBYWGPFMUCLDRHSNIOATE";

    /// `plaintext`, letters and spaces, in Fractionated Morse.
    fn encrypt(plaintext: &str, keyword: &str) -> String {
        let mut symbols = Vec::new();
        for byte in plaintext.bytes() {
            if let Some(code) = MORSE.iter().position(|&c| c == byte && c != 0) {
                let length = usize::BITS - 1 - code.leading_zeros();
                symbols.extend((0..length).rev().map(|i| (code >> i & 1) as u8));
            }
            symbols.push(SEPARATOR);
        }
        // Like pycipher, with a separator more or less at the end if that fills the last triplet
        match symbols.len() % 3 {
            1 => symbols.truncate(symbols.len() - 1),
            2 => symbols.push(SEPARATOR),
            _ => {}
        }
        let alphabet = alphabet(&key_from_keyword(keyword)).into_bytes();
        symbols
            .chunks(3)
            .map(|s| char::from(alphabet[usize::from(s[0] * 9 + s[1] * 3 + s[2])]))
            .collect()
    }

    /// `crack` with the Athena checker.
    fn crack(text: &str) -> CrackResult {
        let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<FractionatedMorseDecoder>::new().crack(text, &checker)
    }

    /// Asserts that `ciphertext` is cracked, and returns the key.
    #[track_caller]
    fn assert_cracks(ciphertext: &str, plaintext: &str) -> String {
        let result = crack(ciphertext);
        assert!(result.success, "{ciphertext:?}: {result:?}");
        assert_eq!(result.unencrypted_text.unwrap(), [plaintext]);
        result.key.unwrap()
    }

    #[test]
    fn cracks_the_examples_of_the_references() {
        assert_eq!(assert_cracks(ISSUE, "DEFEND THE EAST"), "ROUNDTABLE");
        assert_eq!(encrypt("DEFEND THE EAST", "ROUNDTABLE"), ISSUE);
        // The American Cryptogram Association's
        assert_eq!(
            assert_cracks("CBIIL TMHVV FL", "COME AT ONCE"),
            "ROUNDTABLE"
        );
        // dCode's example, with the plain alphabet, is too short to be sure of. The dot that fills
        // up its last triplet isn't an E
        for ciphertext in ["JVLNVGZQODSGY", "JVLNVGZQODSG"] {
            let decryption = decrypt_with_keyword(ciphertext, "A").unwrap();
            assert_eq!(decryption, ("DCODE MORSE".to_string(), "A".to_string()));
        }
        assert_eq!(encrypt("DCODE MORSE", "A"), "JVLNVGZQODSG");
    }

    #[test]
    fn cracks_keywords_in_any_layout() {
        for (keyword, plaintext) in [
            ("CIPHEY", "MEET ME AT THE OLD LIGHTHOUSE"),
            ("LANTERN", "MEETMEATTHEOLDLIGHTHOUSE"),
            ("VOYAGE", "THE TRAIN LEAVES AT 1230"),
        ] {
            let ciphertext = encrypt(plaintext, keyword);
            assert_eq!(assert_cracks(&ciphertext, plaintext), keyword);
            let groups: Vec<&str> = (0..ciphertext.len())
                .step_by(5)
                .map(|i| &ciphertext[i..ciphertext.len().min(i + 5)])
                .collect();
            let grouped = groups.join(" ").to_lowercase() + "\n";
            assert_eq!(assert_cracks(&grouped, plaintext), keyword);
        }
    }

    #[test]
    fn cracks_any_alphabet() {
        let ciphertext = encrypt(HARBOUR, MIXED);
        let key = assert_cracks(&ciphertext, HARBOUR);
        for (letter, right) in key.chars().zip(MIXED.chars()) {
            assert!(letter == right || !ciphertext.contains(letter), "{key}");
        }
        // The letters that aren't in the ciphertext are in alphabetical order
        let unused = key.chars().filter(|&letter| !ciphertext.contains(letter));
        assert!(unused.is_sorted(), "{key}");
        // It is always the same one
        assert_eq!(assert_cracks(&ciphertext, HARBOUR), key);
    }

    #[test]
    fn rejects_other_text() {
        for text in [
            "",
            "\u{1F602}",
            "hello world",
            "The quick brown fox jumps over the lazy dog.",
            "MEETMEATTHEOLDLIGHTHOUSEAFTERMIDNIGHTANDBRINGTHEMAPTHEKEYANDATORCH",
            // Too short, a digit, both cases, and groups that aren't of one length
            "ESOAVVLJR",
            "ESOAVVLJRSSTR1",
            "ESOAVVLJRSSTRx",
            "ESOAV VLJ RSSTRX",
            // Random letters
            "QKZJXWVPLMGTRB",
            "XQWJZKVBPYGMFHCUDLRTNSOIEAWQZXKJVBPGYMFWCHUDLRTNSOIEAKQXZJVWBPG",
        ] {
            let result = crack(text);
            assert!(!result.success, "{text:?}: {result:?}");
            assert!(result.unencrypted_text.is_none(), "{text:?}: {result:?}");
            assert!(result.key.is_none(), "{text:?}: {result:?}");
        }
    }

    #[test]
    fn rejects_repeated_patterns() {
        // With one of the keywords most of these are messages like `THETHETHETHE`
        for text in ["AB", "ELR", "LVQG", "FLUID", "PRODUCED", "KLSUXAP"] {
            let result = crack(&text.repeat(12));
            assert!(result.unencrypted_text.is_none(), "{text:?}: {result:?}");
        }
    }

    #[test]
    fn a_keyword_gives_an_alphabet() {
        for (keyword, expected) in [
            ("ROUNDTABLE", "ROUNDTABLECFGHIJKMPQSVWXYZ"),
            ("a", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
            (MIXED, MIXED),
        ] {
            assert_eq!(alphabet(&key_from_keyword(keyword)), expected);
        }
    }

    #[test]
    fn the_annealing_has_a_step_for_every_state() {
        for step in STEPS.iter().flatten() {
            assert!(usize::from(step.next) < STEPS.len());
        }
        // The right key costs less than another one
        let letters = letters_of(&encrypt(HARBOUR, MIXED));
        let cost = |keyword| cost(&letters, &key_from_keyword(keyword), u32::MAX).unwrap();
        assert!(cost(MIXED) * 2 < cost("ROUNDTABLE"));
    }

    #[test]
    fn is_registered() {
        let found = get_decoder_by_name("Fractionated Morse");
        assert_eq!(found.components.len(), 1);
        assert!(!found.components[0].get_tags().contains(&"decoder"));
        // Vigenère finds wrong readings of it, and results of the same step that tie keep this order
        let decoders = get_all_decoders().components;
        let position = |name: &str| decoders.iter().position(|d| d.get_name() == name).unwrap();
        assert!(position("Fractionated Morse") < position("Vigenere"));
    }
}
