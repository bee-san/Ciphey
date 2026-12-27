//! Letter statistics of languages other than English, for the ciphers that only move letters.
//!
//! A transposition keeps how frequent each letter is, so [`likely_languages`] can tell which
//! languages a text may be in before anything is decrypted. [`Language::order_evidence`] then
//! says how much likelier the letters are in the order of a reading than in any other, which is
//! all that a transposition changes.
//!
//! `other_trigrams.bin` has one byte for each letter trigram and language. It is generated from
//! public-domain books by `gen_other_trigrams.py` in this directory. The trigrams are counted
//! without accents and spaces: `perquè no` is `PERQUENO`.

use super::{letter_index, QUADGRAM_SCALE};
use crate::storage::ENGLISH_FREQS;
use once_cell::sync::Lazy;
use unicode_normalization::UnicodeNormalization;

/// Number of letter trigrams, `AAA` to `ZZZ`.
const TRIGRAMS: usize = 26 * 26 * 26;

/// What a checker says that finds words of each language, in the order of `gen_other_trigrams.py`.
const WORDS: [&str; 7] = [
    "Words (Catalan)",
    "Words (Spanish)",
    "Words (French)",
    "Words (Italian)",
    "Words (Portuguese)",
    "Words (German)",
    "Words (Dutch)",
];

/// A byte `q` for each language and trigram: `log10 P(trigram) = -q / QUADGRAM_SCALE`.
static TRIGRAM_TABLES: &[u8; WORDS.len() * TRIGRAMS] = include_bytes!("other_trigrams.bin");

/// Every language there are statistics of.
static LANGUAGES: Lazy<Vec<Language>> = Lazy::new(|| {
    let tables = TRIGRAM_TABLES.chunks(TRIGRAMS);
    let languages = WORDS.into_iter().zip(tables);
    languages
        .map(|(words, table)| Language::new(words, table))
        .collect()
});

/// log10 probability of every pair of characters, with the letters as 0 to 25 and everything
/// else as 26.
pub(crate) type PairTable = [[f32; 27]; 27];

/// How much less likely (log10) the letters of a text may be in a language than in the likeliest
/// one for it to be tried, and how much more that is for each letter: how frequent they are varies
/// with the subject too, and with the padding.
const LIKELY: (f64, f64) = (2.0, 0.03);

/// The least letters for a language to be tried. Fewer can't be evidence for a plaintext.
const MIN_LETTERS: usize = 20;

/// The most languages tried for a text.
const MAX_LIKELY: usize = 3;

/// log10 of how frequent a rare letter is at most.
const RARE_LETTER: f64 = -2.5;

/// A language's letter statistics.
#[derive(Debug)]
pub(crate) struct Language {
    /// What a checker says that finds words of it: `Words (Catalan)`.
    pub(crate) words: &'static str,
    /// log10 of how frequent each letter is.
    letters: [f64; 26],
    /// log10 probability of every pair of characters.
    pub(crate) pairs: PairTable,
    /// log10 of how much likelier a letter is after the one before it than anywhere.
    after_one: Vec<f32>,
    /// The same after the two letters before it.
    after_two: Vec<f32>,
}

impl Language {
    /// The language of these `words` with this table of trigrams.
    fn new(words: &'static str, table: &[u8]) -> Language {
        // Looked up, because there are only 256 bytes
        let probabilities: [f64; 256] =
            std::array::from_fn(|byte| 10f64.powf(-(byte as f64) / QUADGRAM_SCALE));
        let (mut ones, mut twos) = (vec![0.0; 26], vec![0.0; 676]);
        for (index, &byte) in table.iter().enumerate() {
            let probability = probabilities[usize::from(byte)];
            ones[index / 676] += probability;
            twos[index / 26] += probability;
        }
        // The table is rounded, so it doesn't add up to exactly 1
        let total = ones.iter().sum::<f64>().log10();
        let to_log10 = |sums: Vec<f64>| -> Vec<f64> {
            let logarithms = sums.into_iter().map(|sum| sum.log10() - total);
            logarithms.collect()
        };
        let (ones, twos) = (to_log10(ones), to_log10(twos));

        // The rest is as for English, see `PAIRS` in `redefence_decoder.rs`
        let mut pairs = [[-2.6; 27]; 27];
        for (index, &pair) in twos.iter().enumerate() {
            pairs[index / 26][index % 26] = pair as f32;
        }
        pairs[26][26] = -4.0;
        let after_one = twos.iter().enumerate();
        let after_two = table.iter().enumerate();
        Language {
            words,
            letters: std::array::from_fn(|letter| ones[letter]),
            pairs,
            after_one: after_one
                .map(|(index, pair)| (pair - ones[index / 26] - ones[index % 26]) as f32)
                .collect(),
            after_two: after_two
                .map(|(index, &byte)| {
                    let trigram = -f64::from(byte) / QUADGRAM_SCALE - total;
                    (trigram - twos[index / 26] - ones[index % 26]) as f32
                })
                .collect(),
        }
    }

    /// log10 of how much likelier the ASCII letters of `text` are in this order than in any
    /// other. Everything else is skipped, so the text has to be [folded](fold).
    pub(crate) fn order_evidence(&self, text: &str) -> f64 {
        let mut run = Run::new(self);
        let letters = text.bytes().filter(u8::is_ascii_alphabetic);
        letters.map(|letter| run.push(letter)).sum()
    }

    /// log10 of the probability that a text of this language has the ASCII letters of `text`.
    pub(crate) fn likelihood(&self, text: &str) -> f64 {
        self.order_evidence(text) + likelihood(&count_letters(text.chars()), &self.letters)
    }

    /// Whether letters that occur `counts` times can be this language's: the same test as
    /// `has_english_letters` in `columnar_transposition_decoder.rs`, but stricter for long texts.
    /// 99% of the pieces of 40 to 300 letters from books pass it.
    fn has_letters(&self, counts: &[usize; 26]) -> bool {
        let total = counts.iter().sum::<usize>() as f64;
        let used = counts.iter().zip(self.letters).filter(|(&n, _)| n > 0);
        let g: f64 = used
            .map(|(&count, letter)| {
                let count = count as f64;
                let g = count * ((count / total).log10() - letter);
                // Rare letters count little, because they are the usual padding
                if letter < RARE_LETTER {
                    g.min(3.0)
                } else {
                    g
                }
            })
            .sum();
        g <= 7.0 + 0.07 * total
    }
}

/// The last letters of a text, up to two of them, for how likely the next one is.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Run<'a> {
    /// The language of the text.
    language: &'a Language,
    /// How many letters there are, 0 to 2.
    letters: usize,
    /// Their index, made like a trigram's.
    index: usize,
}

impl Run<'_> {
    /// A text in `language` that has no letters yet.
    pub(crate) fn new(language: &Language) -> Run<'_> {
        Run {
            language,
            letters: 0,
            index: 0,
        }
    }

    /// Adds an ASCII letter, and returns log10 of how much likelier it is after the letters
    /// before it than anywhere.
    pub(crate) fn push(&mut self, letter: u8) -> f64 {
        self.index = self.index * 26 + letter_index(letter);
        match self.letters {
            0 => {
                self.letters = 1;
                0.0
            }
            1 => {
                self.letters = 2;
                f64::from(self.language.after_one[self.index])
            }
            _ => {
                let evidence = f64::from(self.language.after_two[self.index]);
                self.index %= 676;
                evidence
            }
        }
    }
}

/// log10 of the probability of letters that occur `counts` times, if each is as likely as
/// `letters` (log10) says.
fn likelihood(counts: &[usize; 26], letters: &[f64; 26]) -> f64 {
    let letters = counts.iter().zip(letters);
    letters.map(|(&n, letter)| n as f64 * letter).sum()
}

/// How often each ASCII letter is in `text`, in any case.
pub(crate) fn count_letters(text: impl IntoIterator<Item = char>) -> [usize; 26] {
    let mut counts = [0; 26];
    for letter in text.into_iter().filter(char::is_ascii_alphabetic) {
        counts[letter_index(letter as u8)] += 1;
    }
    counts
}

/// `c` without its accent, for the [`Language`]s: `é` is `e` and `ñ` is `n`.
pub(crate) fn fold(c: char) -> char {
    match c {
        _ if c.is_ascii() => c,
        'ß' => 's',
        _ => std::iter::once(c).nfd().next().unwrap_or(c),
    }
}

/// The languages that a text may be in whose letters occur `counts` times, the likeliest first.
/// None if the letters are likeliest in English, or no language's, as those of a text in another
/// cipher. Of pieces of 40 letters from books in other languages 97% are likelier in one of them,
/// and all of those of 200 letters.
pub(crate) fn likely_languages(counts: &[usize; 26]) -> Vec<&'static Language> {
    let letters = counts.iter().sum::<usize>();
    if letters < MIN_LETTERS {
        return Vec::new();
    }
    let mut languages: Vec<(f64, &Language)> = LANGUAGES
        .iter()
        .map(|language| (likelihood(counts, &language.letters), language))
        .collect();
    languages.sort_by(|a, b| b.0.total_cmp(&a.0));
    let best = languages[0].0;
    if best < likelihood(counts, &ENGLISH_FREQS.map(f64::log10)) {
        return Vec::new();
    }
    let least = best - LIKELY.0 - LIKELY.1 * letters as f64;
    languages
        .into_iter()
        .take(MAX_LIKELY)
        .filter(|(likelihood, language)| *likelihood >= least && language.has_letters(counts))
        .map(|(_, language)| language)
        .collect()
}

/// The most [`Language::order_evidence`] that `text`, which is [folded](fold), has in a language.
pub(crate) fn best_order_evidence(text: &str) -> f64 {
    let languages = LANGUAGES.iter();
    languages
        .map(|language| language.order_evidence(text))
        .fold(f64::NEG_INFINITY, f64::max)
}

/// Whether `description` is what a checker says that finds words of one of the languages.
pub(crate) fn is_words_of_a_language(description: &str) -> bool {
    WORDS.contains(&description)
}

/// The language that the letters of `text`, which is [folded](fold), are likeliest in, and log10
/// of that probability.
pub(crate) fn likeliest_language(text: &str) -> (&'static Language, f64) {
    let first = &LANGUAGES[0];
    LANGUAGES[1..]
        .iter()
        .map(|language| (language, language.likelihood(text)))
        .fold((first, first.likelihood(text)), |best, next| {
            if next.1 > best.1 {
                next
            } else {
                best
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sentence in each language, without accents. The tables weren't made from them.
    const SENTENCES: [(&str, &str); 7] = [
        ("Words (Catalan)", "els pescadors van tornar al port amb les barques plenes i les dones els esperaven"),
        ("Words (Spanish)", "los pescadores volvieron al puerto con las barcas llenas y las mujeres los esperaban"),
        ("Words (French)", "les pecheurs sont revenus au port avec les barques pleines et les femmes attendaient"),
        ("Words (Italian)", "i pescatori tornarono al porto con le barche piene e le donne li aspettavano sulla riva"),
        ("Words (Portuguese)", "os pescadores voltaram ao porto com os barcos cheios e as mulheres esperavam na praia"),
        ("Words (German)", "die fischer kehrten mit vollen booten in den hafen zurueck und die frauen warteten dort"),
        ("Words (Dutch)", "de vissers keerden met volle boten terug naar de haven en de vrouwen wachtten op het strand"),
    ];

    #[test]
    fn tables_are_complete() {
        assert_eq!(LANGUAGES.len(), WORDS.len());
        for language in LANGUAGES.iter() {
            let sum: f64 = language.letters.iter().map(|p| 10f64.powf(*p)).sum();
            assert!((sum - 1.0).abs() < 1e-6, "{}: {sum}", language.words);
            // E or A is the most frequent letter of each
            let best = (0..26).max_by(|&a, &b| language.letters[a].total_cmp(&language.letters[b]));
            assert!(matches!(best, Some(0 | 4)), "{}: {best:?}", language.words);
        }
    }

    #[test]
    fn sentences_are_likeliest_in_their_language() {
        for (name, sentence) in SENTENCES {
            assert_eq!(likeliest_language(sentence).0.words, name);
        }
    }

    #[test]
    fn languages_are_told_by_their_letters() {
        for (name, sentence) in SENTENCES {
            let likely = likely_languages(&count_letters(sentence.chars()));
            assert!(
                likely.iter().any(|language| language.words == name),
                "{name}"
            );
            assert!(likely.len() <= MAX_LIKELY);
        }
    }

    #[test]
    fn no_language_has_the_letters_of_a_cipher() {
        // Caesar with 7 of the Spanish sentence
        let (_, spanish) = SENTENCES[1];
        let caesar = spanish.bytes().filter(u8::is_ascii_lowercase);
        let caesar: String = caesar
            .map(|c| char::from((c - b'a' + 7) % 26 + b'a'))
            .collect();
        assert!(likely_languages(&count_letters(caesar.chars())).is_empty());
        assert!(likely_languages(&[0; 26]).is_empty());
    }

    #[test]
    fn order_evidence_is_for_the_right_order() {
        for (language, (name, sentence)) in LANGUAGES.iter().zip(SENTENCES) {
            assert_eq!(language.words, name);
            let backwards: String = sentence.chars().rev().collect();
            assert!(language.order_evidence(sentence) > 10.0, "{name}");
            assert!(language.order_evidence(&backwards) < 5.0, "{name}");
        }
        assert_eq!(LANGUAGES[0].order_evidence(""), 0.0);
        assert_eq!(LANGUAGES[0].order_evidence("q"), 0.0);
    }

    #[test]
    fn accents_are_folded() {
        let folded: String = "¿Perquè? Señor, Straße, ÇA, 日本"
            .chars()
            .map(fold)
            .collect();
        assert_eq!(folded, "¿Perque? Senor, Strase, CA, 日本");
    }
}
