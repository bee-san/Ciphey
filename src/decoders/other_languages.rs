//! Transpositions of text that isn't English.
//!
//! The transposition crackers look for the order of the letters that reads most like English, and
//! leave text alone whose letters aren't as frequent as in English. When that finds nothing, they
//! call [`crack`], which does the same with the languages that the letters are frequent in (see
//! [`likely_languages`]). A transposition doesn't change the letters, so those languages are known
//! before anything is known about the key.
//!
//! The English checker says little about them: it takes most of their text without spaces, some of
//! it in the wrong order too, and hardly any with spaces. So the evidence decides here. It is how
//! much likelier the letters are in the order of the plaintext than in any other order, less the
//! number of keys that there were to choose from.
//!
//! The search has this done only to the input and to what encodings make of it (see
//! [`english_only`]). Behind another cipher there would be too many texts to try.

use super::crack_results::CrackResult;
use super::evidence::repeated;
use super::redefence_decoder::PAIRS;
use super::route_transposition_decoder::{check_letters, drops_whitespace};
use crate::checkers::checker_result::CheckResult;
use crate::checkers::checker_type::{Check, Checker};
use crate::checkers::english::EnglishChecker;
use crate::checkers::human_checker::human_checker;
use crate::checkers::CheckerTypes;
use crate::config::get_config;
use crate::storage::ngrams::languages::{
    best_order_evidence, count_letters, fold, likeliest_language, likely_languages, Language,
    PairTable, Run,
};
use crate::storage::ngrams::LetterRun;
use log::debug;
use std::cell::Cell;
use std::fmt::Display;

/// The least evidence for a plaintext.
pub(super) const MIN_EVIDENCE: f64 = 5.0;

/// How much likelier (log10) a text has to be in another language than in English to be called
/// that.
const NOT_ENGLISH: f64 = 3.0;

thread_local! {
    /// Whether [`crack`] is turned off on this thread, see [`english_only`].
    static ENGLISH_ONLY: Cell<bool> = const { Cell::new(false) };
}

/// Runs `f` with the transposition crackers looking for English only.
pub(crate) fn english_only<T>(f: impl FnOnce() -> T) -> T {
    /// Puts the setting before `english_only` back when dropped, even if `f` panics.
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            ENGLISH_ONLY.with(|only| only.set(self.0));
        }
    }
    let _restore = Restore(ENGLISH_ONLY.with(|only| only.replace(true)));
    f()
}

/// The letter statistics that a cracker compares its keys by.
#[derive(Debug, Clone, Copy)]
pub(super) enum Statistics {
    /// Those of English.
    English,
    /// Those of another language.
    Other(&'static Language),
}

impl Statistics {
    /// log10 probability of every pair of characters.
    pub(super) fn pairs(self) -> &'static PairTable {
        match self {
            Statistics::English => &PAIRS,
            Statistics::Other(language) => &language.pairs,
        }
    }

    /// For each ASCII letter that is given to it, log10 of how much likelier it is after the
    /// letters before it than anywhere.
    pub(super) fn letter_evidence(self) -> impl FnMut(u8) -> f64 {
        let mut english = LetterRun::default();
        let mut other = match self {
            Statistics::English => None,
            Statistics::Other(language) => Some(Run::new(language)),
        };
        move |letter| match &mut other {
            None => english.push(letter) - LetterRun::default().push(letter),
            Some(run) => run.push(letter),
        }
    }
}

/// A plaintext that a cracker found.
pub(super) struct Found<K> {
    /// The key that gives it.
    pub(super) key: K,
    /// log10 of how many keys it was chosen from, the unusual ones counted as more.
    pub(super) log10_keys: f64,
    /// How many letters at its end are padding.
    pub(super) padding: usize,
}

/// Looks for a plaintext of `text`, a transposition, in the languages it may be in, and puts it
/// into `results`. Returns whether there is one.
///
/// `find` gives the best reading of some characters in a language, and `decrypt` undoes the
/// transposition with a key. The characters that `find` gets have no accents.
pub(super) fn crack<K: Display>(
    text: &str,
    checker: &CheckerTypes,
    results: &mut CrackResult,
    find: impl Fn(&[char], &'static Language) -> Option<Found<K>>,
    decrypt: impl Fn(&K, &[char]) -> String,
) -> bool {
    if ENGLISH_ONLY.with(Cell::get) || matches!(checker, CheckerTypes::CheckNothing(_)) {
        return false;
    }
    let Some(chars) = ciphertext(text) else {
        return false;
    };
    let folded: Vec<char> = chars.iter().copied().map(fold).collect();
    let best = likely_languages(&count_letters(folded.iter().copied()))
        .into_iter()
        .filter_map(|language| {
            let found = find(&folded, language)?;
            let plaintext = decrypt(&found.key, &folded);
            let message = &plaintext[..plaintext.len() - found.padding];
            let evidence = evidence(message, language) + layout(&plaintext) - found.log10_keys;
            Some((evidence, found.key))
        })
        .max_by(|a, b| a.0.total_cmp(&b.0));
    let Some((evidence, key)) = best else {
        return false;
    };
    let plaintext = decrypt(&key, &chars);
    if plaintext.chars().eq(chars.iter().copied()) {
        return false;
    }
    let Some(check) = confirm(checker, &plaintext, evidence) else {
        return false;
    };
    debug!("A transposition of {}", check.description);
    results.update_checker(&check);
    results.key = Some(key.to_string());
    results.unencrypted_text = Some(vec![plaintext]);
    true
}

/// What `checker` says about `plaintext`, if it is one. A crib decides alone.
fn confirm(checker: &CheckerTypes, plaintext: &str, evidence: f64) -> Option<CheckResult> {
    if get_config().regex.is_some() {
        return Some(checker.check(plaintext)).filter(|check| check.is_identified);
    }
    if evidence < MIN_EVIDENCE {
        return None;
    }
    // Often not the language of the key: any that is near finds the same one
    let (language, _) = another_language(plaintext)?;
    let check = CheckResult {
        is_identified: true,
        text: plaintext.to_string(),
        description: language.words.to_string(),
        checker_description: language.words,
        ..CheckResult::new(&Checker::<EnglishChecker>::new())
    };
    human_checker(&check).then_some(check)
}

/// The characters of `text` that were transposed: mostly letters. Whitespace is left out if it
/// only splits them into groups.
fn ciphertext(text: &str) -> Option<Vec<char>> {
    let text = text.trim_end_matches(['\r', '\n']);
    check_letters(text).ok()?;
    let grouped = drops_whitespace(text);
    let chars = text.chars().filter(|c| !(grouped && c.is_whitespace()));
    Some(chars.collect())
}

/// How much likelier the letters of `text`, which has no accents, are in `language` than by
/// chance, as a power of ten. Chance is the likelier of the same letters in any order and of a
/// pattern that repeats itself.
fn evidence(text: &str, language: &Language) -> f64 {
    let letters: Vec<u8> = text
        .bytes()
        .filter(u8::is_ascii_alphabetic)
        .map(|letter| letter.to_ascii_lowercase())
        .collect();
    let pattern = (0..=2)
        .map(|before| repeated(&letters, before))
        .fold(f64::NEG_INFINITY, f64::max);
    let by_order = language.order_evidence(text);
    by_order.min(language.likelihood(text) - pattern)
}

/// The order evidence of each letter (log10) that text [in disorder](is_in_disorder) has at most.
/// It is -0.45 for the median transposition, and -0.2 or less for 93% of those of 40 letters and 99%
/// of longer ones. Finnish, Hungarian, Polish and other languages without statistics here are at 0,
/// and 1 to 2% of their texts of 40 to 100 letters at -0.2 or less.
const DISORDER: f64 = -0.2;

/// Whether the letters of `text`, which has no spaces, are those of a language that Ciphey has
/// letter statistics of (see [`likely_languages`]), but much likelier in any other order than in
/// this one. The English checker takes a third of the transpositions of Spanish, French or Italian
/// for words, because it only knows that such letters are frequent.
pub(crate) fn is_in_disorder(text: &str) -> bool {
    let counts = count_letters(text.chars());
    if likely_languages(&counts).is_empty() {
        return false;
    }
    let letters = text.bytes().filter(u8::is_ascii_alphabetic);
    let english: f64 = letters.map(Statistics::English.letter_evidence()).sum();
    let most = DISORDER * counts.iter().sum::<usize>() as f64;
    english <= most && best_order_evidence(text) <= most
}

/// The language other than English that `text` is evidently in, and its evidence.
pub(super) fn another_language(text: &str) -> Option<(&'static Language, f64)> {
    let folded: String = text.chars().map(fold).collect();
    let (language, likelihood) = likeliest_language(&folded);
    let evidence = evidence(&folded, language);
    if evidence < MIN_EVIDENCE {
        return None;
    }
    let mut run = LetterRun::default();
    let letters = folded.bytes().filter(u8::is_ascii_alphabetic);
    let english: f64 = letters.map(|letter| run.push(letter)).sum();
    (likelihood >= english + NOT_ENGLISH).then_some((language, evidence))
}

/// How much less likely (log10, so 0 at most) `text` is as writing for its spaces, punctuation and
/// capitals: spaces next to each other or at either end, and capitals inside words.
pub(super) fn layout(text: &str) -> f64 {
    let is_odd = |(a, b): &(char, char)| {
        a.is_whitespace() && (b.is_whitespace() || is_closing(*b))
            || a.is_lowercase() && b.is_uppercase()
            || is_closing(*a) && b.is_alphabetic()
    };
    let pairs = text.chars().zip(text.chars().skip(1));
    let odd = pairs.filter(is_odd).count() as f64;
    let is_cut_off = text.starts_with(|c: char| c.is_whitespace() || is_closing(c))
        || text.ends_with(char::is_whitespace);
    let starts_small = text.starts_with(char::is_lowercase) && text.contains(char::is_uppercase);
    -1.5 * odd - if is_cut_off { 3.0 } else { 0.0 } - if starts_small { 1.0 } else { 0.0 }
}

/// Whether `c` is punctuation that comes right after a word.
fn is_closing(c: char) -> bool {
    ".,;:!?)".contains(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is said about the words of `text`.
    fn words_of(text: &str) -> Option<&'static str> {
        another_language(text).map(|(language, _)| language.words)
    }

    /// Spanish, as it is written.
    const SPANISH: &str = "Los pescadores volvieron al puerto con las barcas llenas.";

    #[test]
    fn languages_are_named() {
        assert_eq!(words_of(SPANISH), Some("Words (Spanish)"));
        assert_eq!(
            words_of("ELSPESCADORSVANTORNARALPORTAMBLESBARQUESPLENES"),
            Some("Words (Catalan)")
        );
    }

    #[test]
    fn english_and_junk_are_in_no_other_language() {
        for text in [
            "The fishermen came back to the harbour with their boats full of fish.",
            "THEFISHERMENCAMEBACKTOTHEHARBOURWITHTHEIRBOATSFULLOFFISH",
            "SRNLOPEASDCEOSVLIVOREAOLNPUETRONCOSALBARSCALLNESA",
            "enenenenenenenenenenenenenenenenenenenenenenenen",
            "hola",
            "",
        ] {
            assert_eq!(words_of(text), None, "{text}");
        }
    }

    #[test]
    fn disorder_is_told_from_every_language() {
        for text in [
            "THEFISHERMENCAMEBACKTOTHEHARBOURWITHTHEIRBOATS",
            "LOSPESCADORESVOLVIERONALPUERTOCONLASBARCASLLENAS",
            "DIEFISCHERKEHRTENMITVOLLENBOOTENINDENHAFENZURUECK",
            // Finnish, Polish and Hungarian, which there are no statistics of
            "NKAHANOLIVIHAINENHANPURESKELIRAIVOISSAANHAMMASPUIKKOAANJATUNNETTE",
            "WIATANANICNIEZDAMBIERZLICHOWASZEDOMYZEBYTAKIPIESSZCZURKOTNASMIERC",
            // Too short to say
            "SRNLOPEASDCEOSVL",
        ] {
            assert!(!is_in_disorder(text), "{text}");
        }
        assert!(is_in_disorder(
            "SRNLOPEASDCEOSVLIVOREAOLNPUETRONCOSALBARSCALLNESA"
        ));
    }

    #[test]
    fn layout_is_that_of_writing() {
        assert_eq!(layout(SPANISH), 0.0);
        assert_eq!(layout("LOSPESCADORES"), 0.0);
        assert!(layout(" os pescadoresL") < -3.0);
        assert!(layout("volvieron al puerto , con  las barcas") < -2.0);
    }

    #[test]
    fn english_only_ends_with_the_closure() {
        assert!(!ENGLISH_ONLY.with(Cell::get));
        english_only(|| {
            english_only(|| assert!(ENGLISH_ONLY.with(Cell::get)));
            assert!(ENGLISH_ONLY.with(Cell::get));
        });
        assert!(!ENGLISH_ONLY.with(Cell::get));
        let panicked = std::panic::catch_unwind(|| english_only(|| panic!("on purpose")));
        assert!(panicked.is_err());
        assert!(!ENGLISH_ONLY.with(Cell::get));
    }

    #[test]
    fn english_only_leaves_other_languages_out() {
        use crate::decoders::columnar_transposition_decoder::ColumnarTranspositionDecoder;
        use crate::decoders::interface::{Crack, Decoder};
        // Catalan in six columns
        let text = "UOPDENSSSRPBRLLESELNENREALAAAREUNSEEATLVREMYPOTAABSSOSAAAQSAERUEEROLMAPINEVPESDRSNSDNRTSEEDLRLJALOALTECVNOLQEESPNA";
        let decoder = Decoder::<ColumnarTranspositionDecoder>::new();
        let checker = CheckerTypes::CheckEnglish(Checker::<EnglishChecker>::new());
        let found = decoder.crack(text, &checker);
        assert!(found.success);
        assert_eq!(found.checker_description, "Words (Catalan)");
        assert_eq!(found.key.as_deref(), Some("columns=6, order=4-1-6-2-5-3"));
        assert!(!english_only(|| decoder.crack(text, &checker)).success);
    }
}
