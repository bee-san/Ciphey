//! Decode Pig Latin: `ellohay orldway` is `hello world`.
//!
//! The consonants that a word starts with go to its end, followed by `ay`. A word that starts
//! with a vowel only gets an ending: `way` in most descriptions, `yay` on dCode, and sometimes
//! `hay` or just `ay`. These variants are read as well:
//!
//! * dCode's `ENCODER-YAY ANG-SLAY`, with a dash, and words of one or two letters left alone,
//! * only the first letter moved, whatever it is: `igPay atinlay siay oolcay`.
//!
//! The way back is ambiguous: `opstay` is `stop` or `tops`, and `asway` is `was` or `as`. Every
//! word is read in all ways, and dictionary words win. Between those, the one with the most
//! consonants moved wins (`stop`), except for a few words that are far more common than their
//! rival (`PREFERRED`), and two where the words next to them decide (`CONFUSABLES`). A text uses one ending for its vowels, so each ending is tried on the
//! whole text, and the one that leaves the fewest unknown words is kept.
//!
//! References: [Wikipedia](https://en.wikipedia.org/wiki/Pig_Latin),
//! [dCode](https://www.dcode.fr/pig-latin-language) and
//! [Omniglot](https://www.omniglot.com/language/phrases/piglatin.htm).
//!
//! ```
//! use ciphey::checkers::{
//!     athena::Athena,
//!     checker_type::{Check, Checker},
//!     CheckerTypes,
//! };
//! use ciphey::decoders::interface::{Crack, Decoder};
//! use ciphey::decoders::pig_latin_decoder::PigLatinDecoder;
//!
//! let decoder = Decoder::<PigLatinDecoder>::new();
//! let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
//!
//! let result = decoder.crack("ellohay orldway", &checker);
//! assert!(result.success);
//! assert_eq!(result.unencrypted_text.unwrap()[0], "hello world");
//! ```

use crate::checkers::CheckerTypes;
use crate::storage::ngrams::is_short_word;

use super::crack_results::CrackResult;
use super::interface::Crack;
use super::interface::Decoder;
use super::runic_decoder::COMMON_WORDS;

use gibberish_or_not::is_word;
use log::{debug, trace};
use std::cmp::Reverse;

/// What a word that starts with a vowel can end in, the usual one first
const VOWEL_ENDINGS: [&str; 4] = ["way", "yay", "hay", "ay"];

/// The most consonants moved back to the start of a word. Some encoders count y as one, so
/// `rhythmic` is `icrhythmay`.
const MAX_MOVED: usize = 6;

/// Words that win against another reading with more consonants in front: `all` against
/// `wall`, `words` against `sword`. They were found by encoding the common words and counting
/// both readings in ten novels.
const PREFERRED: [&str; 30] = [
    "a", "add", "air", "all", "am", "an", "and", "are", "arm", "arms", "art", "at", "edge",
    "eight", "end", "how", "i", "in", "it", "its", "lips", "no", "old", "on", "or", "over", "ring",
    "takes", "ways", "words",
];

/// Two common words that can be written the same
struct Confusable {
    /// The one that is read by default
    word: &'static str,
    /// The other one
    other: &'static str,
    /// Words that call for the other one when they follow it
    after: &'static [&'static str],
    /// Words that call for the other one when they are in front of it
    before: &'static [&'static str],
}

/// `asway` is `was`, but `as` in `such as` and `as if`. `owhay` is `how`, but `who` in `those
/// who` and `who had`. The neighbours are the ones that settled the most cases in ten novels:
/// about half of the `as` and `who` that would be read wrongly.
const CONFUSABLES: [Confusable; 2] = [
    Confusable {
        word: "was",
        other: "as",
        after: &[
            "far", "he", "i", "if", "it", "much", "possible", "she", "they", "though", "usual",
            "we", "well", "you",
        ],
        before: &["far", "just", "much", "so", "soon", "such", "well"],
    },
    Confusable {
        word: "how",
        other: "who",
        after: &["had", "has", "have", "will", "would"],
        before: &[
            "anyone", "man", "men", "one", "people", "someone", "those", "woman",
        ],
    },
];

/// The groups of consonants that English words start with
const ONSETS: [&str; 56] = [
    "bl", "br", "ch", "chr", "cl", "cr", "dr", "dw", "fl", "fr", "gh", "gl", "gn", "gr", "kl",
    "kn", "kr", "ph", "pl", "pn", "pr", "ps", "qu", "rh", "sc", "sch", "scr", "sh", "shr", "sk",
    "sl", "sm", "sn", "sp", "sph", "spl", "spr", "squ", "st", "str", "sv", "sw", "th", "thr",
    "thw", "tr", "ts", "tw", "tz", "vl", "wh", "wr", "zh", "zw", "schw", "schm",
];

/// Pig Latin decoder
pub struct PigLatinDecoder;

impl Crack for Decoder<PigLatinDecoder> {
    fn new() -> Decoder<PigLatinDecoder> {
        Decoder {
            name: "Pig Latin",
            description: "A language game that moves the consonants a word starts with to its end and adds ay, so that pig is igpay. Words that start with a vowel get way, yay or hay. Of the words that can have been meant, the most common one is picked.",
            link: "https://en.wikipedia.org/wiki/Pig_Latin",
            tags: vec!["pig_latin", "language_game", "decoder"],
            popularity: 0.4,
            phantom: std::marker::PhantomData,
        }
    }

    /// Reads `text` as Pig Latin and checks the result with `checker`. `unencrypted_text` is
    /// `None` when most words don't end in `ay`.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying Pig Latin with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());

        if let Some(plaintext) = decode_pig_latin(text) {
            results.update_checker(&checker.check(&plaintext));
            results.unencrypted_text = Some(vec![plaintext]);
        } else {
            debug!("Failed to decode Pig Latin: most words don't end in ay");
        }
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

/// Whether `text` is Pig Latin rather than English. Enough of its words can be English to
/// pass for it: `Is-thay is my onephay`, or `away` for `a`.
pub(crate) fn is_pig_latin(text: &str) -> bool {
    most_words(text, |word| {
        strip_ending(word, "ay").is_some_and(|stem| {
            // `today` and `Sunday` start with a consonant that would have been moved
            (!stem.starts_with(is_consonant) || !stem.contains(is_vowel))
                && !is_in_dictionary(&word.replace('-', "").to_lowercase())
        })
    })
}

/// The plaintext of `text`, or `None` if most of its words don't end in `ay`
fn decode_pig_latin(text: &str) -> Option<String> {
    if !most_words(text, |word| strip_ending(word, "ay").is_some()) {
        return None;
    }
    VOWEL_ENDINGS
        .iter()
        .map(|ending| read(text, ending))
        // The last of equals is the maximum
        .rev()
        .max_by_key(|reading| (Reverse(reading.unknown), reading.familiarity))
        .map(|reading| reading.plaintext)
}

/// Whether `is_pig` holds for more than half of the words of `text`, not counting short words
/// for which it doesn't, since some encoders leave them alone. Ordinary text is turned away
/// after two words.
fn most_words(text: &str, is_pig: impl Fn(&str) -> bool) -> bool {
    let (mut pig, mut other) = (0usize, 0usize);
    for (_, word) in words(text) {
        if is_pig(word) {
            pig += 1;
        } else if word.len() > 2 {
            other += 1;
            if other > pig + 1 {
                return false;
            }
        }
    }
    pig > other
}

/// The words of `text`, each after the characters in front of it. An apostrophe between letters
/// is part of the word, and so is the dash of `ang-slay`.
fn words(mut text: &str) -> impl Iterator<Item = (&str, &str)> {
    std::iter::from_fn(move || {
        if text.is_empty() {
            return None;
        }
        let start = text.find(char::is_alphabetic).unwrap_or(text.len());
        let (gap, rest) = text.split_at(start);
        let mut end = word_len(rest);
        if let Some(after) = rest[end..].strip_prefix('-') {
            let moved = &after[..word_len(after)];
            if moved.eq_ignore_ascii_case("ay")
                || strip_ending(moved, "ay").is_some_and(|m| moved_len(m) == m.len())
            {
                end += 1 + moved.len();
            }
        }
        let (word, rest) = rest.split_at(end);
        text = rest;
        Some((gap, word))
    })
}

/// How many bytes of `text` are its first word, if it starts with one
fn word_len(text: &str) -> usize {
    let mut chars = text.char_indices().peekable();
    while let Some((index, c)) = chars.next() {
        let next_is_letter = chars.peek().is_some_and(|(_, next)| next.is_alphabetic());
        if !(c.is_alphabetic() || (is_apostrophe(c) && index > 0 && next_is_letter)) {
            return index;
        }
    }
    text.len()
}

/// `word` without `ending`, in either case, if something is left of it
fn strip_ending<'a>(word: &'a str, ending: &str) -> Option<&'a str> {
    let end = word
        .len()
        .checked_sub(ending.len())
        .filter(|&end| end > 0)?;
    let is_ending = word.get(end..)?.eq_ignore_ascii_case(ending);
    is_ending.then(|| &word[..end])
}

/// How many bytes at the end of `stem` can have been moved there: consonants, y, and the u of
/// `qu`
fn moved_len(stem: &str) -> usize {
    let mut rest = stem.as_bytes();
    loop {
        rest = match rest {
            [start @ .., b'q' | b'Q', b'u' | b'U'] => start,
            [start @ .., last] if is_consonant(char::from(*last)) => start,
            _ => return stem.len() - rest.len(),
        }
    }
}

/// Whether `c` is a, e, i, o or u
fn is_vowel(c: char) -> bool {
    matches!(c.to_ascii_lowercase(), 'a' | 'e' | 'i' | 'o' | 'u')
}

/// Whether `c` is another ASCII letter
fn is_consonant(c: char) -> bool {
    c.is_ascii_alphabetic() && !is_vowel(c)
}

/// Whether `c` is an apostrophe, straight or curly
fn is_apostrophe(c: char) -> bool {
    matches!(c, '\'' | '’')
}

/// A text read with one of the [`VOWEL_ENDINGS`]
#[derive(Default)]
struct Reading {
    /// The text it gives
    plaintext: String,
    /// How many of the words are in no word list
    unknown: usize,
    /// The sum of the words' [`familiarity`]
    familiarity: usize,
}

/// Reads every word of `text` that ends in `ay`, and copies the rest.
fn read(text: &str, vowel_ending: &str) -> Reading {
    let mut reading = Reading::default();
    let mut plain_words: Vec<String> = Vec::new();
    for (_, word) in words(text) {
        if let Some((plain, familiarity)) = read_word(word, vowel_ending) {
            plain_words.push(plain);
            reading.familiarity += familiarity;
            reading.unknown += usize::from(familiarity == 0);
        } else {
            plain_words.push(word.to_string());
        }
    }
    for (index, (gap, word)) in words(text).enumerate() {
        if let Some(plain) = confused_with(&plain_words, index, word, vowel_ending) {
            plain_words[index] = plain;
        }
        reading.plaintext.push_str(gap);
        reading.plaintext.push_str(&plain_words[index]);
    }
    reading
}

/// The other reading of the [`CONFUSABLES`] word at `index`, if its neighbours call for it and
/// `word` can stand for it
fn confused_with(
    plain_words: &[String],
    index: usize,
    word: &str,
    vowel_ending: &str,
) -> Option<String> {
    let is_one_of = |index: usize, words: &[&str]| {
        let plain = plain_words.get(index);
        plain.is_some_and(|plain| words.iter().any(|word| plain.eq_ignore_ascii_case(word)))
    };
    let pair = CONFUSABLES
        .iter()
        .find(|pair| is_one_of(index, &[pair.word]))?;
    if !is_one_of(index + 1, pair.after) && !is_one_of(index.wrapping_sub(1), pair.before) {
        return None;
    }
    candidates(word, vowel_ending)?
        .into_iter()
        .map(|(plain, _)| plain)
        .find(|plain| plain.eq_ignore_ascii_case(pair.other))
}

/// The likeliest word that `word` stands for, and its [`familiarity`]. `None` if it doesn't
/// end in `ay`.
fn read_word(word: &str, vowel_ending: &str) -> Option<(String, usize)> {
    candidates(word, vowel_ending)?
        .into_iter()
        // The last of equals is the maximum
        .rev()
        .map(|(plain, moved)| {
            let familiarity = familiarity(&plain);
            // Names with a vowel are more common than names with a w, y or h in front of it
            let is_name = familiarity == 0 && moved == 0 && vowel_ending != "ay";
            let is_onset = moved == 0 || is_onset(&plain, moved);
            ((familiarity, is_name, is_onset, moved), plain)
        })
        .max_by_key(|(rank, _)| *rank)
        .map(|(rank, plain)| (plain, rank.0))
}

/// The words that `word` can stand for, and how many bytes of each were at the end of `word`.
/// `None` if it doesn't end in `ay`.
fn candidates(word: &str, vowel_ending: &str) -> Option<Vec<(String, usize)>> {
    let stem = strip_ending(word, "ay")?;
    let mut candidates = Vec::new();
    if let Some((start, moved)) = stem.split_once('-') {
        // The dash shows what was moved
        if moved.is_empty() || vowel_ending[..vowel_ending.len() - 2].eq_ignore_ascii_case(moved) {
            candidates.push((start.to_string(), 0));
        }
        if !moved.is_empty() {
            candidates.push((move_back(word, start, moved), moved.len()));
        }
        return Some(candidates);
    }

    if stem.chars().all(is_consonant) {
        // Without a vowel to stop at, the whole word was moved
        candidates.push((stem.to_string(), stem.len()));
    }
    if !stem.starts_with(is_consonant) || stem.starts_with(['y', 'Y']) {
        if let Some(plain) = strip_ending(word, vowel_ending) {
            candidates.push((plain.to_string(), 0));
        }
        for moved in 1..=moved_len(stem).min(MAX_MOVED).min(stem.len() - 1) {
            let (start, end) = stem.split_at(stem.len() - moved);
            // An apostrophe is never the end of a word
            if !start.ends_with(is_apostrophe) {
                candidates.push((move_back(word, start, end), moved));
            }
        }
    }
    // Only the first letter was moved. If that is a consonant, and a vowel came next, this is
    // a candidate already.
    if candidates.iter().all(|(_, moved)| *moved != 1) {
        let last = stem.char_indices().next_back()?.0;
        let (start, end) = stem.split_at(last);
        candidates.push((move_back(word, start, end), end.len()));
    }
    Some(candidates)
}

/// Puts `moved` in front of `start`, two parts of `word`. If `word` is capitalised, so is the
/// result.
fn move_back(word: &str, start: &str, moved: &str) -> String {
    let mut letters = word.chars();
    let is_capitalised = letters.next().is_some_and(char::is_uppercase)
        && !letters.next().is_some_and(char::is_uppercase)
        && word.ends_with('y');
    if !is_capitalised {
        return format!("{moved}{start}");
    }
    let mut plain = String::with_capacity(word.len());
    let mut moved = moved.chars();
    plain.extend(moved.next().into_iter().flat_map(char::to_uppercase));
    plain.push_str(moved.as_str());
    let mut start = start.chars();
    plain.extend(start.next().into_iter().flat_map(char::to_lowercase));
    plain.push_str(start.as_str());
    plain
}

/// Whether an English word can start with the first `len` letters of `word`, all consonants
fn is_onset(word: &str, len: usize) -> bool {
    let onset = word.get(..len).unwrap_or_default().to_ascii_lowercase();
    match len {
        1 => onset.starts_with(is_consonant),
        _ => len == word.len() || ONSETS.contains(&onset.as_str()),
    }
}

/// How well known `word` is: 3 for [`PREFERRED`] words, 2 for the words of ten novels, 1 for
/// other dictionary words and 0 for the rest
fn familiarity(word: &str) -> usize {
    let word = word.to_ascii_lowercase().replace('’', "'");
    // `it's` is as common as `it`
    let start = match word.split_once('\'') {
        Some((start, "s" | "t" | "d" | "m" | "ll" | "re" | "ve")) => start,
        _ => &word,
    };
    if PREFERRED.contains(&start) {
        3
    } else if COMMON_WORDS.contains(start.to_ascii_uppercase().as_str()) {
        2
    } else {
        usize::from(is_in_dictionary(&word) || is_in_dictionary(start))
    }
}

/// Whether `word`, in lower case, is an English word
fn is_in_dictionary(word: &str) -> bool {
    match word.len() {
        0..=3 => is_short_word(word),
        _ => is_word(word),
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_pig_latin, is_pig_latin, PigLatinDecoder};
    use crate::checkers::athena::Athena;
    use crate::checkers::checker_type::{Check, Checker};
    use crate::checkers::CheckerTypes;
    use crate::decoders::crack_results::CrackResult;
    use crate::decoders::interface::{Crack, Decoder};
    use crate::decoders::{DecoderType, DECODER_MAP};
    use crate::filtration_system::get_decoder_by_name;

    fn run(text: &str) -> CrackResult {
        let athena = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<PigLatinDecoder>::new().crack(text, &athena)
    }

    /// Asserts what each text is decoded to.
    #[track_caller]
    fn assert_decoded(cases: &[(&str, &str)]) {
        for (text, plaintext) in cases {
            let decoded = decode_pig_latin(text);
            assert_eq!(decoded.as_deref(), Some(*plaintext), "{text:?}");
        }
    }

    #[test]
    fn athena_accepts_the_examples() {
        for (text, plaintext) in [
            // https://github.com/bee-san/Ciphey/issues/980
            ("ellohay orldway", "hello world"),
            // https://en.wikipedia.org/wiki/Pig_Latin
            ("eshay oesday otnay owknay", "she does not know"),
            // enc.pig_latin.1 of the end-to-end benchmark
            (
                "ethay irdsbay ingsay atway unrisesay",
                "the birds sing at sunrise",
            ),
        ] {
            let result = run(text);
            assert_eq!(result.unencrypted_text.unwrap(), [plaintext], "{text:?}");
            assert!(result.success, "{text:?}");
        }
    }

    #[test]
    fn decodes_the_phrases_of_omniglot() {
        // https://www.omniglot.com/language/phrases/piglatin.htm
        assert_decoded(&[
            ("Owhay arehay ouyay?", "How are you?"),
            ("Inefay anksthay, andway ouyay?", "Fine thanks, and you?"),
            ("Onglay imetay onay eesay", "Long time no see"),
            ("Atwhay isway ouryay amenay?", "What is your name?"),
            ("Oodgay afternoonway", "Good afternoon"),
            ("Avehay away icenay ayday", "Have a nice day"),
            ("Iway on'tday understandway", "I don't understand"),
            (
                "Isthay entlemangay illway aypay orfay everythingway",
                "This gentleman will pay for everything",
            ),
        ]);
    }

    #[test]
    fn decodes_the_dash_and_short_words_of_dcode() {
        // https://www.dcode.fr/pig-latin-language
        assert_decoded(&[
            ("IG-PAY", "PIG"),
            ("ENCODER-YAY ANG-SLAY", "ENCODER SLANG"),
            ("E-thay eeting-may is at oon-nay", "The meeting is at noon"),
            // The dash shows how much was moved
            ("ops-tay op-stay", "tops stop"),
        ]);
    }

    #[test]
    fn decodes_words_with_only_the_first_letter_moved() {
        // https://www.codewars.com/kata/520b9d2ad5c005041100000f
        assert_decoded(&[
            ("igPay atinlay siay oolcay", "Pig latin is cool"),
            ("elloHay orldway !", "Hello world !"),
            (
                "hetay uickqay rownbay oxfay umpsjay veroay hetay azylay ogday",
                "the quick brown fox jumps over the lazy dog",
            ),
        ]);
    }

    #[test]
    fn finds_out_what_words_with_a_vowel_end_in() {
        assert_decoded(&[
            ("Iway inkthay ehay anray inway", "I think he ran in"),
            ("Iyay inkthay ehay anray inyay", "I think he ran in"),
            ("Ihay inkthay ehay anray inhay", "I think he ran in"),
            ("Iay inkthay ehay anray inay", "I think he ran in"),
            // `illway` can only be `ill` where that is the ending of vowels
            ("Iway amway illway", "I am will"),
            ("Iyay amyay illyay illway", "I am ill will"),
        ]);
    }

    #[test]
    fn decodes_q_and_y() {
        assert_decoded(&[
            // With the u of `qu`, or without it
            ("ickquay uickqay ealsquay", "quick quick squeal"),
            // y as a vowel, or as a consonant
            ("ymay ylestay ellowyay", "my style yellow"),
            ("myay estylay icallytypay", "my style typically"),
        ]);
    }

    #[test]
    fn picks_the_likeliest_word() {
        assert_decoded(&[
            // Not `tops`, `rustt`, `lusp` and `hangec`
            ("opstay usttray usplay angechay", "stop trust plus change"),
            // Not `wall`, `sword`, `wit's` and `won`
            ("allway ordsway it'sway onway", "all words it's on"),
            // Names are in no word list, so what an English word can start with decides
            ("Arnayday Yverstray Atsbygay", "Darnay Stryver Gatsby"),
        ]);
    }

    #[test]
    fn neighbours_tell_as_from_was_and_who_from_how() {
        assert_decoded(&[
            (
                "Itway asway asway ifway eshay asway onegay",
                "It was as if she was gone",
            ),
            ("ingsthay uchsay asway isthay", "things such as this"),
            (
                "Osethay owhay owknay owhay otay aitway",
                "Those who know how to wait",
            ),
            // `asyay` would be `as` here
            (
                "Asway ityay oneday, ifyay asway isyay",
                "Was it done, if was is",
            ),
        ]);
    }

    #[test]
    fn keeps_case_and_what_is_not_a_word() {
        assert_decoded(&[
            ("ELLOHAY, Orldway! (At'sthay)", "HELLO, World! (That's)"),
            (
                "At 10:30 eetmay emay,\n oomray 7!",
                "At 10:30 meet me,\n room 7!",
            ),
            ("on’tday omecay éclairway 😀", "don’t come éclair 😀"),
            // From The Lion King, with English words between the others
            ("ixnay on the upidstay", "nix on the stupid"),
        ]);
    }

    #[test]
    fn rejects_text_that_is_not_pig_latin() {
        for text in [
            "",
            "   ",
            "😀",
            "ay",
            "1234 5678",
            "hello world",
            "hello my name is panicky mc panic face!",
            "Meet me on Sunday by the bay",
            "aGVsbG8gd29ybGQ=",
        ] {
            let result = run(text);
            assert_eq!(result.unencrypted_text, None, "{text:?}");
            assert!(!result.success, "{text:?}");
        }
    }

    #[test]
    fn tells_pig_latin_from_english() {
        for text in [
            "ellohay orldway",
            "Is-thay is e-thay end-yay of it",
            "Elizabethway",
            "ymay othermay",
        ] {
            assert!(is_pig_latin(text), "{text:?}");
        }
        for text in [
            "",
            "birthday",
            "anyway",
            "okay, go away",
            "today is Sunday",
            "my birthday is Monday",
            "every-day life",
            "The gray bay, far away",
        ] {
            assert!(!is_pig_latin(text), "{text:?}");
        }
    }

    #[test]
    fn is_registered() {
        assert_eq!(get_decoder_by_name("Pig Latin").components.len(), 1);
        // Cached results look their decoder up here
        let decoder = DECODER_MAP["Pig Latin"].get::<DecoderType>();
        assert_eq!(decoder.get_name(), "Pig Latin");
    }
}
