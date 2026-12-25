//! How much likelier a text is as English than as letters that say nothing.
//!
//! A search shows the checkers many readings of its input, and asks this of the ones they accept:
//! [`evidence`] of 3 means that the letters are 1,000 times likelier in English than by chance. So
//! behind a cipher with 285 keys (`log10(285)` = 2.5) a text of random letters gets that far with
//! one of the keys about once in three times, and an evidence of 6 about once in 3,000.
//!
//! What the letters are likely to be is a sum over whole models, not a score, which is why it can
//! be compared with a number of keys:
//!
//! * **English** is the likelier of two. One is letters that each depend on the three before
//!   ([`LetterRun`]). The other is words next to each other: the 12,000 frequent words, each as
//!   often as it is used, the longer list of [`is_word`], and runs of letters that are in neither,
//!   such as a name or a typing mistake. A run costs about as much as a frequent word brings in, so
//!   `whatarethenamesofkiryuschikcen` is still a sentence, but letters that only have words in them
//!   here and there aren't.
//! * **Chance** is the likeliest of a few as well: random letters, letters as frequent as in
//!   English (a transposition, or English that a wrong key left in disorder), and letters that repeat
//!   what came before them, one, two or three at a time. The last ones are for patterns and for texts
//!   of few different letters (`NNOONNONON`, binary behind a cipher), where any word that fits once
//!   fits again and again.
//!
//! Text read backwards is no evidence either: it has the letters of English and nearly none of its
//! words. The English checker can't tell without spaces: it accepts
//! `noitisopporehrofootnosaerrehtonasawereht`.

use super::soundex_decoder::frequent_word;
use crate::checkers::english::is_word;
use crate::storage::ngrams::LetterRun;
use std::collections::HashMap;
use std::hash::Hash;

/// Only this many letters at the start are looked at. They are plenty.
const MAX_LETTERS: usize = 1000;

/// The longest words that are looked for. Longer ones are rare.
const LONGEST_WORD: usize = 16;

/// The shortest words of [`is_word`] that count. Its list has nearly half of all pairs of letters.
const SHORTEST_LISTED_WORD: usize = 4;

/// The probability that a word is a certain one of the 100,000 or so in the list of [`is_word`]
/// that aren't frequent.
const LISTED_WORD: f64 = 0.04 / 100_000.0;

/// The probability that a run of unknown letters starts where a word could.
const UNKNOWN_START: f64 = 0.03;

/// The probability that such a run goes on after a letter.
const UNKNOWN_NEXT: f64 = 0.85;

/// What a letter counts as in advance, wherever [`repeated`] expects letters it has seen before.
const UNSEEN: f64 = 0.2;

/// How much likelier the ASCII letters of `text` are in English than by chance, as a power of ten,
/// see the [module docs](self). Spaces and everything else that isn't a letter are left out.
pub(crate) fn evidence(text: &str) -> f64 {
    let letters: String = text
        .chars()
        .filter(char::is_ascii_alphabetic)
        .map(|letter| letter.to_ascii_lowercase())
        .take(MAX_LETTERS)
        .collect();
    let frequencies = letters.bytes().map(|l| LetterRun::default().push(l)).sum();
    let chance = (0..=2)
        .map(|before| repeated(letters.as_bytes(), before))
        .fold(at_random(letters.len()).max(frequencies), f64::max);
    let mut run = LetterRun::default();
    let as_letters: f64 = letters.bytes().map(|letter| run.push(letter)).sum();
    as_letters.max(as_words(&letters)) - chance
}

/// log10 of the probability of `count` letters if every letter is as likely.
fn at_random(count: usize) -> f64 {
    -26f64.log10() * count as f64
}

/// How much likelier each letter of `text`, in any alphabet, is as a repetition of what came before
/// it than at random, as a power of ten. It is near 0 for writing: of 13,000 texts in 12 languages
/// the highest had 0.31. Patterns (`lezepnmalezepnma`) and texts of two or three different letters
/// have 0.6 or more.
pub(crate) fn repetition_per_letter(text: &str) -> f64 {
    let letters: Vec<char> = text
        .chars()
        .filter(|c| c.is_alphabetic())
        .flat_map(char::to_lowercase)
        .take(MAX_LETTERS)
        .collect();
    let likeliest = (0..=2)
        .map(|before| repeated(&letters, before))
        .fold(f64::NEG_INFINITY, f64::max);
    (likeliest - at_random(letters.len())) / letters.len().max(1) as f64
}

/// log10 of the probability of the likeliest way to divide `letters` (lower case) into words and
/// runs of unknown letters.
fn as_words(letters: &str) -> f64 {
    let end_of_run = (1.0 - UNKNOWN_NEXT).log10();
    // Of the first i letters, if a word or a run ends there, and if a run goes on
    let mut divided = vec![f64::NEG_INFINITY; letters.len() + 1];
    let mut in_run = f64::NEG_INFINITY;
    divided[0] = 0.0;
    for start in 0..letters.len() {
        let here = divided[start];
        for end in start + 1..=letters.len().min(start + LONGEST_WORD) {
            if let Some(word) = word_probability(&letters[start..end]) {
                divided[end] = divided[end].max(here + word.log10());
            }
        }
        in_run = (here + UNKNOWN_START.log10()).max(in_run + UNKNOWN_NEXT.log10()) + at_random(1);
        divided[start + 1] = divided[start + 1].max(in_run + end_of_run);
    }
    divided[letters.len()]
}

/// How often a word of English is `word` (lower case). `None` if it isn't one.
fn word_probability(word: &str) -> Option<f64> {
    frequent_word(word)
        .or_else(|| (word.len() >= SHORTEST_LISTED_WORD && is_word(word)).then_some(LISTED_WORD))
}

/// log10 of the probability of `letters` if each is one that already followed the `before` letters
/// in front of it, the more often the likelier. It doesn't matter which letters they are, so it is
/// the same for a text and its encryption with any alphabet.
pub(super) fn repeated<T: Copy + Eq + Hash>(letters: &[T], before: usize) -> f64 {
    let mut followers: HashMap<&[T], HashMap<T, f64>> = HashMap::new();
    let mut score = 0.0;
    for (index, letter) in letters.iter().enumerate() {
        let seen = followers
            .entry(&letters[index.saturating_sub(before)..index])
            .or_default();
        let total: f64 = seen.values().sum();
        let count = seen.entry(*letter).or_default();
        score += ((*count + UNSEEN) / (total + 26.0 * UNSEEN)).log10();
        *count += 1.0;
    }
    score
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentences_have_evidence() {
        for (text, least) in [
            ("Meet me at the old lighthouse after midnight", 20.0),
            ("meetmeattheoldlighthouseaftermidnight", 20.0),
            ("ATTACKATDAWN", 5.0),
            // Names and a typing mistake
            ("whatarethenamesofkiryuschikcenandichibanscrawfish", 8.0),
            ("sephirothkilledaerithattheendofdiscone", 4.0),
        ] {
            assert!(evidence(text) > least, "{text}: {}", evidence(text));
        }
    }

    #[test]
    fn text_that_says_nothing_has_none() {
        for text in [
            // Sentences read backwards
            "noitisopporehrofootnosaerrehtonasawereht",
            "sesserdriehtnahttnageleeromgnihtynawasefilymnireveni",
            // Wrong rail fences
            "toseherefobersteetelthoryfnldoteaidwhaerinrdgamrff",
            "stoulneekuldoushoatyhnetooudyavehhatwonedyouehavtwha",
            // Random letters, letters as frequent as in English, patterns and few letters
            "qzjxkvbwpyfgmucldrhsnioate",
            "etaoinshrdluetaoinsretahoitnse",
            "xqkzxqkzxqkzxqkzxqkz",
            "NNOONNOONNNOOONNOONOONNOO",
            "nononononononono",
        ] {
            assert!(evidence(text) < 0.0, "{text}: {}", evidence(text));
        }
        assert_eq!(evidence(""), 0.0);
        assert_eq!(evidence("123 .,!"), 0.0);
    }

    #[test]
    fn only_letters_count() {
        assert_eq!(evidence("Attack at dawn!"), evidence("attackatdawn"));
        // One of 26 letters says nothing about English or chance
        assert!(evidence("x").abs() < 2.0);
        // Only the start of a long text is read
        let text = "it was the best of times ".repeat(400);
        assert_eq!(evidence(&text), evidence(&text[..text.len() / 2]));
    }

    #[test]
    fn letters_are_divided_into_words() {
        let words = |words: &[&str]| -> f64 {
            let probabilities = words.iter().map(|word| word_probability(word).unwrap());
            probabilities.map(f64::log10).sum()
        };
        assert_eq!(as_words(""), 0.0);
        assert!((as_words("meetatdawn") - words(&["meet", "at", "dawn"])).abs() < 1e-9);
        // Not among the frequent words
        assert_eq!(word_probability("crawfish"), Some(LISTED_WORD));
        assert_eq!(word_probability("qx"), None);
        // An unknown run costs its start, its letters and its end
        let run = UNKNOWN_START.log10()
            + 5.0 * UNKNOWN_NEXT.log10()
            + (1.0 - UNKNOWN_NEXT).log10()
            + at_random(6);
        let name = as_words("meetkiryuqatdawn");
        assert!((name - words(&["meet", "at", "dawn"]) - run).abs() < 1e-9);
    }

    #[test]
    fn repeated_letters_are_likelier_the_more_there_are() {
        // The first letter is one of 26, whatever it is
        assert!((repeated(b"a", 0) - at_random(1)).abs() < 1e-9);
        // The same in every alphabet
        assert_eq!(repeated(b"abcabcabd", 1), repeated(b"xyzxyzxyw", 1));
        // After the first round every letter of a pattern is expected
        let pattern = b"xqkzxqkzxqkzxqkz";
        assert!(repeated(pattern, 1) > repeated(pattern, 0));
        assert!(repeated(pattern, 1) > at_random(pattern.len()));
        assert!(repeated(b"itcouldntbehelpedcrieddaisy", 1) < at_random(27));
    }
}
