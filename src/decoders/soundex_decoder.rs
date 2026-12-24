//! Crack Soundex codes: `H400 W643` is `hello world`.
//!
//! American Soundex keeps the first letter of a word and writes the next three consonants as
//! digits: 1 is B, F, P and V, 2 is C, G, J, K, Q, S, X and Z, 3 is D and T, 4 is L, 5 is M and
//! N, and 6 is R. Vowels, H, W and Y are left out, letters next to each other with the same
//! digit count once, and short words are filled up with zeros. See
//! <https://en.wikipedia.org/wiki/Soundex> and <https://www.dcode.fr/soundex-key>.
//!
//! That is a hash, not a cipher: `H400` is also `hall`, `hill` and `holy`. The plaintext is a
//! guess, and rare words are never found. The guess is made with the 12,000 words of
//! `src/storage/ngrams/english_word_pairs.txt` and the words that often follow each of them:
//!
//! 1. Everything in the text has to be a code: a letter and three digits from 0 to 6, zeros only
//!    at the end. Codes can have spaces or punctuation between them, or nothing. Other text is
//!    turned away at its first word.
//! 2. A beam search reads the codes from left to right, and keeps the 16 likeliest sentences.
//!    How likely a word is depends on the word before it. A code that no word has is copied.
//! 3. The best sentence has to be likelier as English than as random codes. That turns away
//!    lists of part numbers and Soundex codes with other letters in front.
//! 4. The checker is asked about the 16 sentences, the likeliest first.
//!
//! ```
//! use ciphey::checkers::{
//!     athena::Athena,
//!     checker_type::{Check, Checker},
//!     CheckerTypes,
//! };
//! use ciphey::decoders::interface::{Crack, Decoder};
//! use ciphey::decoders::soundex_decoder::SoundexDecoder;
//!
//! let decoder = Decoder::<SoundexDecoder>::new();
//! let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
//!
//! let result = decoder.crack("H400 W643", &checker);
//! assert!(result.success);
//! assert_eq!(result.unencrypted_text.unwrap()[0], "hello world");
//! ```

use crate::checkers::CheckerTypes;

use super::crack_results::CrackResult;
use super::interface::Crack;
use super::interface::Decoder;

use gibberish_or_not::Sensitivity;
use log::{debug, trace};
use once_cell::sync::Lazy;
use std::collections::HashMap;

/// A Soundex code in upper case, like `H400`
type Code = [u8; 4];

/// How many sentences the search keeps after each code
const BEAM_WIDTH: usize = 16;

/// How many sentences are returned if the checker accepts none
const MAX_RETURNED: usize = 5;

/// How many Soundex codes there are: 26 letters, each with 259 endings from `000` to `666`
const CODES: f64 = 26.0 * 259.0;

/// The least evidence for English, as log10 of how much likelier the best sentence is than
/// random codes. Of real sentences, 2% have less. Of three random codes or more, 0.2% or
/// fewer have as much.
const MIN_EVIDENCE: f64 = -2.0;

/// The share that the rarest pair in the file has of all pairs, which `gen_word_pairs.py` prints
const RAREST_PAIR: f64 = 3.28e-6;

/// The probability of a word that isn't in the file. Every word in it is likelier.
const UNKNOWN_WORD: f64 = 1e-7;

/// How much the word before counts. The rest is how frequent the word is anywhere.
const PAIR_WEIGHT: f64 = 0.9;

/// The marks after which the word before doesn't count
const SENTENCE_ENDS: [char; 5] = ['.', '!', '?', ':', ';'];

/// The first entry of [`Model::words`], which isn't a word. As the word before, it is the start
/// of a sentence. In a sentence, it is a code that no word has.
const NO_WORD: usize = 0;

/// The longest words that [`split_score`] looks for. Longer ones are rare.
const LONGEST_SPLIT_WORD: usize = 16;

/// Words and the words that often follow them. `gen_word_pairs.py` writes it.
const WORDS_FILE: &str = include_str!("../storage/ngrams/english_word_pairs.txt");

/// [`WORDS_FILE`], read when the first Soundex text comes in
static MODEL: Lazy<Model> = Lazy::new(|| Model::parse(WORDS_FILE));

/// Soundex cracker
pub struct SoundexDecoder;

impl Crack for Decoder<SoundexDecoder> {
    fn new() -> Decoder<SoundexDecoder> {
        Decoder {
            name: "Soundex",
            description: "A phonetic code for words: the first letter and three digits for the consonants after it, so that hello is H400. Many words share a code, so the plaintext is the likeliest English sentence, and some of its words can be wrong.",
            link: "https://en.wikipedia.org/wiki/Soundex",
            tags: vec!["soundex", "phonetic", "hash", "dictionary"],
            popularity: 0.2,
            phantom: std::marker::PhantomData,
        }
    }

    /// Reads `text` as Soundex codes and shows `checker` the likeliest sentences with Low
    /// sensitivity. The first one that it accepts is returned, or the five likeliest if there is
    /// none. `unencrypted_text` is `None` if `text` isn't Soundex. There is no key.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying Soundex with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());

        let mut sentences = likeliest_sentences(text);
        if sentences.is_empty() {
            debug!("Failed to crack Soundex: not codes, or not codes of English words");
            return results;
        }
        let checker = checker.with_sensitivity(Sensitivity::Low);
        let accepted = sentences.iter().enumerate().find_map(|(index, sentence)| {
            let checked = checker.check(sentence);
            checked.is_identified.then_some((index, checked))
        });
        if let Some((index, checked)) = accepted {
            results.update_checker(&checked);
            sentences.swap(0, index);
            sentences.truncate(1);
        }
        sentences.truncate(MAX_RETURNED);
        results.unencrypted_text = Some(sentences);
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

/// The sentences that `text` can stand for, the likeliest first. Empty if it isn't Soundex.
fn likeliest_sentences(text: &str) -> Vec<String> {
    let Some((codes, end)) = split_codes(text.trim()) else {
        return Vec::new();
    };
    let steps = MODEL.search(&codes);
    let best = steps.last().map_or(f64::NEG_INFINITY, |beam| beam[0].score);
    if best + codes.len() as f64 * CODES.log10() < MIN_EVIDENCE {
        return Vec::new();
    }
    (0..steps[steps.len() - 1].len())
        .map(|rank| write_sentence(&codes, end, &steps, rank))
        .collect()
}

/// The codes in `text`, each after the characters in front of it, and what follows the last one.
/// `None` if there is anything else with letters or digits in it.
fn split_codes(text: &str) -> Option<(Vec<(&str, Code)>, &str)> {
    let mut codes = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(char::is_alphanumeric) {
        let (gap, word) = rest.split_at(start);
        codes.push((gap, parse_code(word)?));
        rest = &word[4..];
    }
    (!codes.is_empty()).then_some((codes, rest))
}

/// The code that `text` starts with, in upper case
fn parse_code(text: &str) -> Option<Code> {
    let code: Code = text.as_bytes().get(..4)?.try_into().ok()?;
    let [letter, digits @ ..] = code;
    let is_code = letter.is_ascii_alphabetic()
        && digits.iter().all(|digit| matches!(digit, b'0'..=b'6'))
        // Zeros only fill up the end
        && digits.windows(2).all(|pair| pair[0] != b'0' || pair[1] == b'0');
    is_code.then(|| code.map(|byte| byte.to_ascii_uppercase()))
}

/// The American Soundex code of `word`, which starts with an ASCII letter
fn soundex(word: &str) -> Code {
    let mut code = *b"0000";
    let mut len = 0;
    let mut last = None;
    for letter in word.bytes().map(|byte| byte.to_ascii_uppercase()) {
        let digit = match letter {
            b'B' | b'F' | b'P' | b'V' => Some(b'1'),
            b'C' | b'G' | b'J' | b'K' | b'Q' | b'S' | b'X' | b'Z' => Some(b'2'),
            b'D' | b'T' => Some(b'3'),
            b'L' => Some(b'4'),
            b'M' | b'N' => Some(b'5'),
            b'R' => Some(b'6'),
            // Equal digits with an H or W between them count once
            b'H' | b'W' | b'\'' if len > 0 => continue,
            _ => None,
        };
        if len == 0 {
            code[0] = letter;
            len = 1;
        } else if let Some(digit) = digit.filter(|_| digit != last && len < code.len()) {
            code[len] = digit;
            len += 1;
        }
        last = digit;
    }
    code
}

/// A sentence that [`Model::search`] keeps, up to one of its words
#[derive(Clone, Copy)]
struct Path {
    /// log10 of its probability
    score: f64,
    /// Its last word, an index into [`Model::words`]
    word: usize,
    /// Its rank among the sentences kept for the code before
    previous: usize,
}

/// Which words are frequent, and which often follow each other
struct Model {
    /// The words, the most frequent first, after [`NO_WORD`]
    words: Vec<&'static str>,
    /// Where each word is in `words`
    index: HashMap<&'static str, usize>,
    /// The words that each code can stand for
    by_code: HashMap<Code, Vec<usize>>,
    /// log10 of the probability of the second word after the first
    pairs: HashMap<(usize, usize), f64>,
}

impl Model {
    /// Reads lines of a word and the words that follow it, both the most frequent first.
    fn parse(file: &'static str) -> Model {
        let lines = || file.lines().filter(|line| !line.starts_with('#'));
        let words: Vec<&str> = lines().filter_map(|line| line.split(' ').next()).collect();
        let index: HashMap<&str, usize> = words.iter().copied().zip(0..).collect();

        let mut by_code: HashMap<Code, Vec<usize>> = HashMap::new();
        for (word, text) in words.iter().enumerate().skip(1) {
            by_code.entry(soundex(text)).or_default().push(word);
        }

        let mut pairs = HashMap::new();
        for (first, line) in lines().enumerate() {
            let followers: Vec<usize> = line
                .split(' ')
                .skip(1)
                .filter_map(|word| index.get(word).copied())
                .collect();
            for (rank, &second) in (1u32..).zip(&followers) {
                // By Zipf's law, the most frequent of n is n times as frequent as the last,
                // which is about as frequent as the rarest pair of all
                let share = RAREST_PAIR * followers.len() as f64 / f64::from(rank);
                let after_first = (share / probability(first)).min(1.0);
                let mixed = PAIR_WEIGHT * after_first + (1.0 - PAIR_WEIGHT) * probability(second);
                pairs.insert((first, second), mixed.log10());
            }
        }
        Model {
            words,
            index,
            by_code,
            pairs,
        }
    }

    /// log10 of the probability of `word` after `previous`
    fn score(&self, previous: usize, word: usize) -> f64 {
        if word == NO_WORD {
            return UNKNOWN_WORD.log10();
        }
        self.pairs
            .get(&(previous, word))
            .copied()
            .unwrap_or_else(|| ((1.0 - PAIR_WEIGHT) * probability(word)).log10())
    }

    /// The [`BEAM_WIDTH`] likeliest sentences up to each of `codes`, the likeliest first
    fn search(&self, codes: &[(&str, Code)]) -> Vec<Vec<Path>> {
        let start = [Path {
            score: 0.0,
            word: NO_WORD,
            previous: 0,
        }];
        let mut steps: Vec<Vec<Path>> = Vec::with_capacity(codes.len());
        for (gap, code) in codes {
            let is_new_sentence = gap.contains(SENTENCE_ENDS);
            let words = self.by_code.get(code).map_or(&[NO_WORD][..], Vec::as_slice);
            let before = steps.last().map_or(&start[..], Vec::as_slice);
            let mut beam = Vec::with_capacity(before.len() * words.len());
            for (previous, path) in before.iter().enumerate() {
                let context = if is_new_sentence { NO_WORD } else { path.word };
                beam.extend(words.iter().map(|&word| Path {
                    score: path.score + self.score(context, word),
                    word,
                    previous,
                }));
            }
            // Stable, so that of equals the one with the more frequent words stays first
            beam.sort_by(|a, b| b.score.total_cmp(&a.score));
            beam.truncate(BEAM_WIDTH);
            steps.push(beam);
        }
        steps
    }
}

/// log10 of the probability that the words of `text` follow each other, for decoders that have to
/// choose between two orders of the same words
pub(super) fn word_order_score(text: &str) -> f64 {
    let mut score = 0.0;
    let mut previous = NO_WORD;
    for token in text.split_whitespace() {
        let word = token
            .trim_matches(|c: char| !c.is_alphanumeric())
            .to_lowercase()
            .replace('’', "'");
        if word.is_empty() {
            continue;
        }
        let word = MODEL.index.get(word.as_str()).copied().unwrap_or(NO_WORD);
        score += MODEL.score(previous, word);
        let ends_sentence = token
            .trim_end_matches(|c: char| !c.is_alphanumeric() && !SENTENCE_ENDS.contains(&c))
            .ends_with(SENTENCE_ENDS);
        previous = if ends_sentence { NO_WORD } else { word };
    }
    score
}

/// log10 of the probability of the likeliest way to split `letters` (lower case) into frequent
/// words and letters that aren't in one, each of which has `stray` of its own, for decoders whose
/// output has no spaces. Which words follow each other doesn't count.
pub(super) fn split_score(letters: &str, stray: impl Fn(u8) -> f64) -> f64 {
    // best[i]: the score of the likeliest split of letters[..i]
    let mut best = vec![f64::NEG_INFINITY; letters.len() + 1];
    best[0] = 0.0;
    for (start, letter) in letters.bytes().enumerate() {
        best[start + 1] = best[start + 1].max(best[start] + stray(letter));
        for end in start + 1..=letters.len().min(start + LONGEST_SPLIT_WORD) {
            let word = letters
                .get(start..end)
                .and_then(|word| MODEL.index.get(word));
            if let Some(&word) = word.filter(|&&word| word != NO_WORD) {
                best[end] = best[end].max(best[start] + probability(word).log10());
            }
        }
    }
    best[letters.len()]
}

/// How frequent the word with this index is, by Zipf's law. One in ten words starts a sentence.
fn probability(word: usize) -> f64 {
    match word {
        NO_WORD => 0.1,
        rank => 0.105 / (rank as f64 + 1.7),
    }
}

/// Writes out the sentence with this rank after the last of the `steps`. What is between two
/// codes is kept if there is whitespace in it, and is a space otherwise. Quotes and square
/// brackets are left out, so a list that a script printed (`['H400', 'W643']`) is a sentence.
fn write_sentence(
    codes: &[(&str, Code)],
    end: &str,
    steps: &[Vec<Path>],
    mut rank: usize,
) -> String {
    let mut words = Vec::with_capacity(codes.len());
    for beam in steps.iter().rev() {
        words.push(beam[rank].word);
        rank = beam[rank].previous;
    }
    let is_kept = |c: &char| !matches!(c, '[' | ']' | '\'' | '"');
    let mut sentence = String::new();
    for (index, ((gap, code), word)) in codes.iter().zip(words.into_iter().rev()).enumerate() {
        if index == 0 || gap.contains(char::is_whitespace) {
            sentence.extend(gap.chars().filter(is_kept));
        } else {
            sentence.push(' ');
        }
        if word == NO_WORD {
            sentence.extend(code.map(char::from));
        } else {
            sentence.push_str(MODEL.words[word]);
        }
    }
    sentence.extend(end.chars().filter(is_kept));
    sentence
}

#[cfg(test)]
mod tests {
    use super::{
        likeliest_sentences, probability, soundex, split_score, SoundexDecoder, MODEL, WORDS_FILE,
    };
    use crate::checkers::athena::Athena;
    use crate::checkers::checker_type::{Check, Checker};
    use crate::checkers::CheckerTypes;
    use crate::decoders::crack_results::CrackResult;
    use crate::decoders::interface::{Crack, Decoder};
    use crate::decoders::{DecoderType, DECODER_MAP};
    use crate::filtration_system::get_decoder_by_name;

    fn run(text: &str) -> CrackResult {
        let athena = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<SoundexDecoder>::new().crack(text, &athena)
    }

    /// Asserts that each text is cracked, and what the plaintext is.
    #[track_caller]
    fn assert_cracked(cases: &[(&str, &str)]) {
        for (text, plaintext) in cases {
            let result = run(text);
            assert!(result.success, "{text:?}: {result:?}");
            assert_eq!(result.unencrypted_text.unwrap(), [*plaintext], "{text:?}");
        }
    }

    /// The codes of the words in `sentence`
    fn encode(sentence: &str) -> String {
        let codes: Vec<String> = sentence
            .split(' ')
            .map(|word| soundex(word).map(char::from).iter().collect())
            .collect();
        codes.join(" ")
    }

    #[test]
    fn encodes_the_examples_of_wikipedia() {
        // https://en.wikipedia.org/wiki/Soundex
        for (word, code) in [
            ("Robert", b"R163"),
            ("Rupert", b"R163"),
            ("Rubin", b"R150"),
            ("Ashcraft", b"A261"),
            ("Ashcroft", b"A261"),
            ("Tymczak", b"T522"),
            ("Pfister", b"P236"),
            ("Honeyman", b"H555"),
            // jellyfish 1.2.1, from https://github.com/bee-san/Ciphey/issues/981
            ("hello", b"H400"),
            ("world", b"W643"),
            ("he'll", b"H400"),
        ] {
            assert_eq!(&soundex(word), code, "{word}");
        }
    }

    #[test]
    fn cracks_the_issue_example() {
        assert_cracked(&[("H400 W643", "hello world")]);
    }

    #[test]
    fn cracks_sentences() {
        for sentence in [
            "attack at dawn",
            "the flag is hidden in the garden",
            "the quick brown fox jumps over the lazy dog",
            "you have been told that i have the key to the house",
            "she said that the door was open and there was no one in the room",
        ] {
            assert_cracked(&[(&encode(sentence), sentence)]);
        }
    }

    #[test]
    fn reads_codes_with_anything_between_them() {
        assert_cracked(&[
            ("h400 w643", "hello world"),
            ("  H400\nW643\r\n", "hello\nworld"),
            ("H400W643", "hello world"),
            ("H400,W643", "hello world"),
            ("H400-W643", "hello world"),
            ("['H400', 'W643']", "hello, world"),
            (
                "W600 A600 Y000? I000 A500 A300 T000 S335.",
                "where are you? i am at the station.",
            ),
        ]);
    }

    #[test]
    fn ranks_the_words_of_one_code() {
        let candidates = likeliest_sentences("H400");
        for word in ["hall", "hell", "hello", "hill", "hole", "holy"] {
            assert!(candidates.iter().any(|c| c == word), "{candidates:?}");
        }
        assert_eq!(likeliest_sentences("W643")[0], "world");
        // The checker doesn't accept short words on their own
        let result = run("T000");
        assert!(!result.success);
        let candidates = result.unencrypted_text.unwrap();
        assert_eq!(candidates.len(), 5);
        assert_eq!(candidates[0], "the");
    }

    #[test]
    fn copies_a_code_without_a_word() {
        assert_cracked(&[("T000 P263 I200 S631", "the password is S631")]);
    }

    #[test]
    fn rejects_text_that_is_not_soundex() {
        for text in [
            "",
            "   ",
            "...",
            "😀",
            "hello world",
            "hello my name is panicky mc panic face!",
            "aGVsbG8gd29ybGQ=",
            "7400 6643",
            "H40",
            "H4000",
            // 7 isn't a digit of Soundex, and zeros are only at the end
            "H407",
            "H040",
            "H400 W643 hello",
            "H400 W643 9",
            "Ｈ400",
            "H４00",
            // Codes, but hardly of an English sentence
            "A100 B200 C300 D400",
            "X123 Y456",
        ] {
            let result = run(text);
            assert_eq!(result.unencrypted_text, None, "{text:?}");
            assert!(!result.success, "{text:?}");
        }
    }

    #[test]
    fn splits_letters_into_frequent_words() {
        let score = |letters: &str| split_score(letters, |_| -3.0);
        let meet_at_dawn: f64 = ["meet", "at", "dawn"]
            .map(|word| probability(MODEL.index[word]).log10())
            .iter()
            .sum();
        assert_eq!(score(""), 0.0);
        assert_eq!(score("qxz"), -9.0);
        assert!((score("meetatdawn") - meet_at_dawn).abs() < 1e-9);
        assert!((score("meetatdawnq") - meet_at_dawn + 3.0).abs() < 1e-9);
        // `.` is the first entry of the file, not a word
        assert_eq!(score("."), -3.0);
        assert_eq!(score("é"), -6.0);
    }

    #[test]
    fn the_word_file_is_complete() {
        // `NO_WORD` and 12,000 words
        assert_eq!(MODEL.words.len(), 12_001);
        assert_eq!(MODEL.words[0], ".");
        // A follower that isn't a word of its own would be missing here
        assert_eq!(MODEL.pairs.len(), 30_000);
        let codes = MODEL.by_code.values();
        assert_eq!(codes.map(Vec::len).sum::<usize>(), 12_000);
        assert!(WORDS_FILE.is_ascii());
    }

    #[test]
    fn is_registered() {
        assert_eq!(get_decoder_by_name("Soundex").components.len(), 1);
        // Cached results look their decoder up here
        let decoder = DECODER_MAP["Soundex"].get::<DecoderType>();
        assert_eq!(decoder.get_name(), "Soundex");
    }
}
