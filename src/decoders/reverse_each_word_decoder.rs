//! Decode text with the letters of each word reversed: `olleh dlrow` is `hello world`.
//!
//! Reversing the whole text (the `Reverse` decoder) gives `world hello` here: the same words, in
//! the opposite order. Both pass for English, so this decoder looks at the order of the words
//! before it answers:
//!
//! 1. The text has to be two words or more, and mostly letters.
//! 2. Every word is reversed where it is. Punctuation is read in the way the text has it:
//!    `,olleH !dlrow` was reversed up to the spaces, `olleH, dlrow!` only between the marks. A
//!    capital that still starts its word (`Olleh Dlrow`) stays at the start.
//! 3. If the checker accepts that, the words are compared with the same words in the opposite
//!    order: which ones often follow each other (`word_order_score`, from the word pairs that
//!    Soundex uses), and whether a capital comes first and a full stop last. When the opposite
//!    order is as good and the checker accepts it too, the text is left to `Reverse`, since
//!    reversing a whole text is more common.
//!
//! With another cipher on top, neither order reads as English yet. The search then tries what
//! follows both decoders, and prefers the plaintext that doesn't read backwards.
//!
//! References: [dCode](https://www.dcode.fr/reverse-writing), "Letters in each word".
//!
//! ```
//! use ciphey::checkers::{
//!     athena::Athena,
//!     checker_type::{Check, Checker},
//!     CheckerTypes,
//! };
//! use ciphey::decoders::interface::{Crack, Decoder};
//! use ciphey::decoders::reverse_each_word_decoder::ReverseEachWordDecoder;
//!
//! let decoder = Decoder::<ReverseEachWordDecoder>::new();
//! let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
//!
//! let result = decoder.crack("olleh dlrow", &checker);
//! assert!(result.success);
//! assert_eq!(result.unencrypted_text.unwrap()[0], "hello world");
//! ```

use crate::checkers::human_checker::without_prompts;
use crate::checkers::CheckerTypes;

use super::crack_results::CrackResult;
use super::interface::Crack;
use super::interface::Decoder;
use super::soundex_decoder::word_order_score;

use log::{debug, trace};

/// How much likelier the words have to be in the order they are in than in the opposite one, as
/// log10. With less, `Reverse` gets the text. Two or three words are often undecided.
const MIN_EVIDENCE: f64 = 0.5;

/// What a capital at the start and a full stop at the end of the text count, as log10
const SENTENCE_WEIGHT: f64 = 2.0;

/// What comes after the apostrophe in English, reversed: `don't`, `it's`, `I'd`, `I'm`, `I'll`,
/// `you're` and `I've`
const ENDINGS: [&str; 7] = ["t", "s", "d", "m", "ll", "er", "ev"];

/// Reverse each word decoder
pub struct ReverseEachWordDecoder;

impl Crack for Decoder<ReverseEachWordDecoder> {
    fn new() -> Decoder<ReverseEachWordDecoder> {
        Decoder {
            name: "Reverse each word",
            description: "Reverses the letters of each word and keeps the order of the words, so that olleh dlrow is hello world.",
            link: "https://www.dcode.fr/reverse-writing",
            tags: vec!["reverse", "words", "decoder", "reciprocal"],
            // Just under Reverse: the search then tries what follows either of them in the same step,
            // so it can compare the orders of the words, and picks Reverse when that settles nothing
            popularity: 0.65,
            phantom: std::marker::PhantomData,
        }
    }

    /// Reverses each word of `text` and checks the result with `checker`. It isn't a success if
    /// the text is better read with `Reverse`. `unencrypted_text` is `None` if `text` isn't
    /// words, or if `Reverse` gives the same.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying Reverse each word with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());

        let Some(plaintext) = reverse_each_word(text) else {
            debug!("Failed to reverse each word: not two or more different words");
            return results;
        };
        // The human is only asked about the order that is reported
        let accepts = |text: &str| without_prompts(|| checker.check(text).is_identified);
        if accepts(&plaintext) {
            let whole: String = text.chars().rev().collect();
            if word_order_evidence(&plaintext, &whole) >= MIN_EVIDENCE || !accepts(&whole) {
                results.update_checker(&checker.check(&plaintext));
            }
        }
        results.unencrypted_text = Some(vec![plaintext]);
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

/// `text` with each of its words reversed. `None` if it isn't words, or if reversing the words
/// changes nothing or is the same as reversing the text.
fn reverse_each_word(text: &str) -> Option<String> {
    text.split_whitespace().nth(1)?;
    let (mut letters, mut others) = (0usize, 0usize);
    for c in text.chars().filter(|c| !c.is_whitespace()) {
        if c.is_alphabetic() {
            letters += 1;
        } else {
            others += 1;
        }
    }
    if letters <= others {
        return None;
    }

    let is_separator = if marks_stayed(text) {
        |c: char| !c.is_alphanumeric()
    } else {
        char::is_whitespace
    };
    let mut plaintext = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(separator) = rest.chars().next() {
        let len = word_len(rest, is_separator);
        if len == 0 {
            plaintext.push(separator);
            rest = &rest[separator.len_utf8()..];
        } else {
            push_reversed(&mut plaintext, &rest[..len]);
            rest = &rest[len..];
        }
    }
    let is_new = plaintext != text && !plaintext.chars().eq(text.chars().rev());
    is_new.then_some(plaintext)
}

/// Whether the punctuation of `text` is still where it was before the words were reversed: more
/// words end in a comma or the like than start with one. `nod't` counts too.
fn marks_stayed(text: &str) -> bool {
    let (mut stayed, mut moved) = (0usize, 0usize);
    for word in text.split_whitespace() {
        let word = word.trim_matches(is_quote);
        let ending = word.rsplit_once(is_apostrophe).map(|(_, ending)| ending);
        if word.ends_with(is_closing) || ending.is_some_and(is_ending) {
            stayed += 1;
        }
        if word.starts_with(is_closing) {
            moved += 1;
        }
    }
    stayed > moved
}

/// How many bytes of `text` are its first word, 0 if it starts with a separator
fn word_len(text: &str, is_separator: fn(char) -> bool) -> usize {
    let len = |text: &str| text.find(is_separator).unwrap_or(text.len());
    let first = len(text);
    let (word, rest) = text.split_at(first);
    match rest.strip_prefix(is_apostrophe) {
        // `t'nod` and `kcolc'o` are one word
        Some(next) if is_ending(word) || first > 0 && matches!(&next[..len(next)], "o" | "O") => {
            text.len() - next.len() + len(next)
        }
        _ => first,
    }
}

/// Adds `word` to `text` in reverse. If only its first letter is a capital, so it is afterwards:
/// `Olleh` was `Hello`, not `hellO`.
fn push_reversed(text: &mut String, word: &str) {
    let mut letters = word.chars();
    let is_capitalised = letters.next().is_some_and(char::is_uppercase)
        && letters.clone().next().is_some()
        && letters.all(|c| c.is_lowercase() || is_apostrophe(c));
    if !is_capitalised {
        text.extend(word.chars().rev());
        return;
    }
    let mut reversed = word.chars().rev().flat_map(char::to_lowercase);
    text.extend(reversed.next().into_iter().flat_map(char::to_uppercase));
    text.extend(reversed);
}

/// How much likelier `text` is than `opposite`, which has the same words in the opposite order,
/// as log10
fn word_order_evidence(text: &str, opposite: &str) -> f64 {
    let score = |text: &str| {
        let starts = text.trim_start_matches(|c: char| !c.is_alphanumeric());
        let ends = text.trim_end().trim_end_matches(is_quote);
        let misplaced = text
            .split_whitespace()
            .filter(|word| word.starts_with(is_closing))
            .count();
        let sentence = usize::from(starts.starts_with(char::is_uppercase))
            + usize::from(ends.ends_with(['.', '!', '?']));
        word_order_score(text) + SENTENCE_WEIGHT * sentence as f64 - misplaced as f64
    };
    score(text) - score(opposite)
}

/// Whether the words of `text` are likelier in the opposite order. `Reverse` and this decoder can't
/// tell when another cipher is on top, so the search asks again when it has a plaintext.
pub(crate) fn reads_backwards(text: &str) -> bool {
    let words: Vec<&str> = text.split_whitespace().rev().collect();
    word_order_evidence(&words.join(" "), text) >= MIN_EVIDENCE
}

/// Whether `text` is one of the [`ENDINGS`]
fn is_ending(text: &str) -> bool {
    ENDINGS
        .iter()
        .any(|ending| ending.eq_ignore_ascii_case(text))
}

/// Whether `c` belongs at the end of a word
fn is_closing(c: char) -> bool {
    matches!(c, '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']' | '}')
}

/// Whether `c` is a quotation mark or an apostrophe
fn is_quote(c: char) -> bool {
    is_apostrophe(c) || matches!(c, '"' | '‘' | '“' | '”')
}

/// Whether `c` is an apostrophe, straight or curly
fn is_apostrophe(c: char) -> bool {
    matches!(c, '\'' | '’')
}

#[cfg(test)]
mod tests {
    use super::{reverse_each_word, ReverseEachWordDecoder};
    use crate::checkers::athena::Athena;
    use crate::checkers::checker_type::{Check, Checker};
    use crate::checkers::CheckerTypes;
    use crate::decoders::crack_results::CrackResult;
    use crate::decoders::interface::{Crack, Decoder};
    use crate::decoders::{DecoderType, DECODER_MAP};
    use crate::filtration_system::get_decoder_by_name;

    fn run(text: &str) -> CrackResult {
        let athena = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<ReverseEachWordDecoder>::new().crack(text, &athena)
    }

    /// Asserts what each text is with its words reversed.
    #[track_caller]
    fn assert_reversed(cases: &[(&str, &str)]) {
        for (text, plaintext) in cases {
            let reversed = reverse_each_word(text);
            assert_eq!(reversed.as_deref(), Some(*plaintext), "{text:?}");
        }
    }

    #[test]
    fn athena_accepts_the_examples() {
        for (text, plaintext) in [
            // https://github.com/bee-san/Ciphey/issues/983
            ("olleh dlrow", "hello world"),
            // Lines stay in order too
            ("tsriF enil\ndnoceS enil", "First line\nSecond line"),
        ] {
            let result = run(text);
            assert_eq!(result.unencrypted_text.unwrap(), [plaintext], "{text:?}");
            assert!(result.success, "{text:?}");
        }
    }

    #[test]
    fn leaves_a_reversed_text_to_reverse() {
        for plaintext in [
            "hello world",
            "Hello, world!",
            "attack at dawn",
            "The meeting is at noon. Bring the key!",
            // Nothing says which order is right
            "zebra umbrella",
        ] {
            let whole: String = plaintext.chars().rev().collect();
            assert!(!run(&whole).success, "{whole:?}");
        }
        let result = run("noon ta si gniteem eht");
        assert_eq!(result.unencrypted_text.unwrap(), ["noon at is meeting the"]);
    }

    #[test]
    fn answers_when_the_words_are_in_order() {
        for (text, plaintext) in [
            (
                "ehT gniteem si ta .noon gnirB eht !yek",
                "The meeting is at noon. Bring the key!",
            ),
            ("kcatta ta nwad", "attack at dawn"),
            // Reversing the whole text isn't JSON
            (":\"eman\"{ }\"ecila\"", "{\"name\": \"alice\"}"),
        ] {
            let result = run(text);
            assert_eq!(result.unencrypted_text.unwrap(), [plaintext], "{text:?}");
            assert!(result.success, "{text:?}");
        }
    }

    #[test]
    fn reads_punctuation_in_both_places() {
        assert_reversed(&[
            // Reversed up to the spaces
            (",olleH !dlrow", "Hello, world!"),
            ("ehs\t,dias \"t'noD\n\"!og", "she\tsaid, Don't\"\ngo!\""),
            // Reversed between the marks
            ("olleH, dlrow!", "Hello, world!"),
            ("(eeS egap 21.)", "(See page 12.)"),
            // With the apostrophe a mark, and part of the word
            ("I'll og, nod't tiaw.", "I'll go, don't wait."),
            ("ll'I og, t'nod tiaw.", "I'll go, don't wait."),
            ("ruof kcolc’o, S’TI etal!", "four o’clock, IT’S late!"),
            ("“O ym!” ehs dias.", "“O my!” she said."),
        ]);
    }

    #[test]
    fn keeps_capitals_at_the_start() {
        assert_reversed(&[
            ("Olleh Dlrow", "Hello World"),
            ("Llet Em, nhoJ! T'nod!", "Tell Me, John! Don't!"),
            // One letter, all of them, or a word of its own
            ("I ma EREH", "I am HERE"),
            ("I--ti dna", "it--I and"),
            ("Égétorp àlioV", "Protégé Voilà"),
        ]);
    }

    #[test]
    fn rejects_text_that_is_not_words() {
        for text in [
            "",
            "   ",
            "olleh",
            " olleh ",
            "😀 😀 👍",
            "68 65 6c 6c 6f",
            "01101000 01101001",
            ".... . .-.. .-.. ---",
            // Nothing changes, or Reverse gives the same
            "level noon",
            "olleh olleh",
        ] {
            let result = run(text);
            assert_eq!(result.unencrypted_text, None, "{text:?}");
            assert!(!result.success, "{text:?}");
        }
    }

    #[test]
    fn english_is_not_a_success() {
        for text in [
            "hello world",
            "The meeting is at noon. Bring the key!",
            "hello my name is panicky mc panic face!",
            "good morning 😀",
        ] {
            assert!(!run(text).success, "{text:?}");
        }
    }

    #[test]
    fn is_registered() {
        let name = "Reverse each word";
        assert_eq!(get_decoder_by_name(name).components.len(), 1);
        // Cached results look their decoder up here
        let decoder = DECODER_MAP[name].get::<DecoderType>();
        assert_eq!(decoder.get_name(), name);
        // The search doesn't run it on its own output
        assert!(decoder.get_tags().contains(&"reciprocal"));
    }
}
