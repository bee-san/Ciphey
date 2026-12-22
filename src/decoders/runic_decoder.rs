//! Decode English (or any Latin text) written letter by letter in Unicode runes: `ᚺᛖᛚᛚᛟ` is
//! `hello`.
//!
//! The letters are those of the Elder Futhark, the 24 runes most online translators use:
//!
//! ```text
//! ᚠ f   ᚢ u   ᚦ th   ᚨ a   ᚱ r   ᚲ c k  ᚷ g   ᚹ w v
//! ᚺ h   ᚾ n   ᛁ i    ᛃ y j ᛇ i ei ᛈ p   ᛉ z   ᛊ s
//! ᛏ t   ᛒ b   ᛖ e    ᛗ m   ᛚ l   ᛜ ng   ᛞ d   ᛟ o
//! ```
//!
//! The other letters of the Runic block (Anglo-Saxon, Younger Futhark, medieval and Tolkien's)
//! are read by their usual transliteration, so `ᚻ` is h, `ᛋ` is s and `ᚩ` is o.
//!
//! English has more letters than the Elder Futhark, so some runes have several readings:
//! `ᚲᚨᛏ` is `cat` and `ᚲᛁᛏ` is `kit`. `ᚲᛊ` can also be x, as in `ᚠᛟᚲᛊ`, and `ᚲᚢ` can be qu.
//! Every word is spelled in all the ways its runes allow, and the most English spelling is
//! kept: common words first, then rarer ones, then the one with the most English letter
//! groups. Words that share their runes can't be told apart: `ᛚᚨᚲᛖ` is `lace` and `lake`.
//!
//! Runes have no case, so the letters come out in lower case. The runic word dividers `᛫`,
//! `᛬` and `᛭` become spaces and everything else is copied.
//!
//! References: [Elder Futhark on Wikipedia](https://en.wikipedia.org/wiki/Elder_Futhark) and
//! [dCode's translator](https://www.dcode.fr/elder-futhark).
//!
//! ```
//! use ciphey::checkers::{
//!     athena::Athena,
//!     checker_type::{Check, Checker},
//!     CheckerTypes,
//! };
//! use ciphey::decoders::interface::{Crack, Decoder};
//! use ciphey::decoders::runic_decoder::RunicDecoder;
//!
//! let decoder = Decoder::<RunicDecoder>::new();
//! let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
//!
//! let result = decoder.crack("ᚺᛖᛚᛚᛟ ᚹᛟᚱᛚᛞ", &checker);
//! assert!(result.success);
//! assert_eq!(result.unencrypted_text.unwrap()[0], "hello world");
//! ```

use crate::checkers::CheckerTypes;
use crate::storage::ngrams::{bigram_fitness, is_short_word, quadgram_score};

use super::crack_results::CrackResult;
use super::interface::Crack;
use super::interface::Decoder;

use gibberish_or_not::is_word;
use log::{debug, trace};
use once_cell::sync::Lazy;
use std::collections::HashSet;

/// The words of ten novels, in upper case. They settle most ties between the many words
/// gibberish-or-not knows: `kept` is here and `cept` isn't.
static COMMON_WORDS: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    include_str!("../storage/ngrams/english_words.txt")
        .lines()
        .collect()
});

/// Fewer runes than this aren't a word
const MIN_RUNES: usize = 2;

/// The most spellings of a word compared at once: six runes with two readings each. The few
/// words with more, and text without spaces, are spelled piece by piece.
const MAX_SPELLINGS: usize = 64;

/// Runic (Elder Futhark) decoder
pub struct RunicDecoder;

impl Crack for Decoder<RunicDecoder> {
    fn new() -> Decoder<RunicDecoder> {
        Decoder {
            name: "Runic",
            description: "Runes of the Elder Futhark (ᚠᚢᚦᚨᚱᚲ) and its successors, each written for the Latin letter or sound it stands for. Runes with several readings, such as ᚲ for c and k, are read as whichever makes an English word.",
            link: "https://en.wikipedia.org/wiki/Elder_Futhark",
            tags: vec!["runic", "futhark", "runes", "substitution", "decoder"],
            popularity: 0.3,
            phantom: std::marker::PhantomData,
        }
    }

    /// Reads the runes in `text` as Latin letters and checks the result with `checker`.
    /// `unencrypted_text` is `None` when `text` isn't mostly runes.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying Runic with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());

        if !is_mostly_runes(text) {
            debug!("Failed to decode Runic because the text isn't mostly runes");
            return results;
        }

        let decoded_text = decode_runes(text);
        results.update_checker(&checker.check(&decoded_text));
        results.unencrypted_text = Some(vec![decoded_text]);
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

/// The readings of a rune, the most common letter in English first, or an empty slice if `c`
/// isn't a runic letter.
fn readings(c: char) -> &'static [&'static str] {
    match c {
        'ᚠ' => &["f"],
        'ᚡ' => &["v"],
        'ᚢ' => &["u"],
        'ᚣ' | 'ᚤ' | 'ᛨ' => &["y"],
        'ᚥ' => &["w"],
        'ᚦ' | 'ᚧ' => &["th"],
        'ᚨ' | 'ᚪ' | 'ᛆ' | 'ᛷ' => &["a"],
        'ᚫ' | 'ᛅ' | 'ᛸ' => &["a", "ae"],
        'ᚩ' | 'ᚬ' | 'ᚭ' | 'ᚮ' | 'ᚰ' | 'ᛟ' | 'ᛴ' => &["o"],
        'ᚯ' => &["o", "oe"],
        'ᚱ' => &["r"],
        'ᚲ' | 'ᚳ' | 'ᚴ' => &["c", "k"],
        'ᛣ' | 'ᛤ' | 'ᛱ' => &["k"],
        'ᚵ' | 'ᚷ' | 'ᚸ' => &["g"],
        'ᚶ' | 'ᛜ' | 'ᛝ' => &["ng"],
        'ᚹ' => &["w", "v"],
        'ᚺ' | 'ᚻ' | 'ᚼ' | 'ᚽ' => &["h"],
        'ᚾ' | 'ᚿ' | 'ᛀ' => &["n"],
        'ᛁ' | 'ᛵ' => &["i"],
        'ᛂ' | 'ᛖ' | 'ᛶ' => &["e"],
        'ᛃ' | 'ᛄ' => &["y", "j"],
        'ᛇ' => &["i", "ei"],
        'ᛈ' | 'ᛔ' | 'ᛕ' => &["p"],
        'ᛊ' | 'ᛋ' | 'ᛌ' => &["s"],
        'ᛍ' => &["c"],
        'ᛉ' | 'ᛎ' => &["z"],
        'ᛏ' | 'ᛐ' => &["t"],
        'ᛑ' | 'ᛞ' => &["d"],
        'ᛒ' | 'ᛓ' => &["b"],
        'ᛗ' | 'ᛘ' | 'ᛙ' => &["m"],
        'ᛚ' | 'ᛛ' => &["l"],
        'ᛠ' => &["ea"],
        'ᛡ' => &["io"],
        'ᛢ' | 'ᛩ' => &["q"],
        'ᛥ' => &["st"],
        'ᛦ' | 'ᛧ' => &["r", "y"],
        'ᛪ' => &["x"],
        'ᛲ' => &["sh"],
        'ᛳ' => &["oo"],
        _ => &[],
    }
}

/// Whether two runes in a row have readings of their own: `ᚲᛊ` is also x and `ᚲᚢ` also qu.
fn pair_readings(first: char, second: char) -> Option<&'static [&'static str]> {
    match (first, second) {
        ('ᚲ' | 'ᚳ' | 'ᚴ', 'ᛊ' | 'ᛋ' | 'ᛌ') => Some(&["x", "cs", "ks"]),
        ('ᚲ' | 'ᚳ' | 'ᚴ', 'ᚢ') => Some(&["cu", "ku", "qu"]),
        _ => None,
    }
}

/// Whether `c` is a runic letter
fn is_rune(c: char) -> bool {
    !readings(c).is_empty()
}

/// Whether at least half of the characters in `text` are runes, not counting whitespace, runic
/// dividers, digits and ASCII punctuation. It doesn't allocate, and ASCII text stops at the
/// first check.
fn is_mostly_runes(text: &str) -> bool {
    if text.is_ascii() {
        return false;
    }
    let (mut runes, mut others) = (0, 0);
    for c in text.chars() {
        if is_rune(c) {
            runes += 1;
        } else if !(c.is_whitespace()
            || c.is_ascii_digit()
            || c.is_ascii_punctuation()
            || is_divider(c))
        {
            others += 1;
        }
    }
    runes >= MIN_RUNES && runes >= others
}

/// Whether `c` is one of the points or crosses that divide words in inscriptions
fn is_divider(c: char) -> bool {
    matches!(c, '᛫' | '᛬' | '᛭')
}

/// Spells every word in Latin letters, turns dividers into spaces and copies the rest.
fn decode_runes(text: &str) -> String {
    // The apostrophe belongs to the word, so that the `ᚹᛖ` of `you've` isn't read as `we`
    let in_word = |c: char| is_rune(c) || c == '\'';
    let chars: Vec<char> = text.chars().collect();
    let mut decoded = String::with_capacity(text.len());
    for run in chars.chunk_by(|&a, &b| in_word(a) == in_word(b)) {
        if in_word(run[0]) {
            spell(run, &mut decoded);
        } else {
            decoded.extend(run.iter().map(|&c| if is_divider(c) { ' ' } else { c }));
        }
    }
    decoded
}

/// Appends the most English spelling of `word`, runes and apostrophes, to `decoded`.
fn spell(word: &[char], decoded: &mut String) {
    let mut spellings = vec![String::new()];
    let mut rest = word;
    while let [rune, after @ ..] = rest {
        let pair = after
            .first()
            .and_then(|&second| pair_readings(*rune, second));
        let options = match (pair, rune) {
            (Some(options), _) => options,
            (None, '\'') => &["'"],
            (None, rune) => readings(*rune),
        };
        rest = if pair.is_some() { &after[1..] } else { after };

        if let [only] = options {
            spellings.iter_mut().for_each(|s| s.push_str(only));
            continue;
        }
        if spellings.len() * options.len() > MAX_SPELLINGS {
            decoded.push_str(most_english(&spellings));
            spellings = vec![String::new()];
        }
        spellings = spellings
            .iter()
            .flat_map(|start| options.iter().map(move |end| format!("{start}{end}")))
            .collect();
    }
    decoded.push_str(most_english(&spellings));
}

/// The spelling with the best [`rank`], the first one if several tie
fn most_english(spellings: &[String]) -> &str {
    let mut best = &spellings[0];
    if spellings.len() > 1 {
        let mut best_rank = rank(best);
        for spelling in &spellings[1..] {
            let rank = rank(spelling);
            if rank > best_rank {
                (best, best_rank) = (spelling, rank);
            }
        }
    }
    best
}

/// How English a spelling is: common words before rare ones, those before anything else, and
/// then by how common the letter groups are, so `like` comes before `lice`.
fn rank(spelling: &str) -> (bool, bool, f64) {
    let word = spelling.trim_matches('\'');
    let is_english = match word.len() {
        0..=3 => is_short_word(word),
        _ => is_word(word),
    };
    let score = quadgram_score(word).or_else(|| bigram_fitness(word));
    (
        COMMON_WORDS.contains(word.to_ascii_uppercase().as_str()),
        is_english,
        score.unwrap_or(f64::NEG_INFINITY),
    )
}

#[cfg(test)]
mod tests {
    use super::{decode_runes, is_mostly_runes, is_rune, RunicDecoder};
    use crate::checkers::athena::Athena;
    use crate::checkers::checker_type::{Check, Checker};
    use crate::checkers::CheckerTypes;
    use crate::decoders::crack_results::CrackResult;
    use crate::decoders::interface::{Crack, Decoder};
    use crate::decoders::{DecoderType, DECODER_MAP};
    use crate::filtration_system::get_decoder_by_name;

    fn run(text: &str) -> CrackResult {
        let athena = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<RunicDecoder>::new().crack(text, &athena)
    }

    /// Asserts that Athena accepts `plaintext`, decoded from `text`.
    #[track_caller]
    fn assert_decodes(text: &str, plaintext: &str) {
        let result = run(text);
        assert_eq!(result.unencrypted_text.unwrap(), [plaintext], "{text:?}");
        assert!(result.success, "{text:?}");
    }

    /// `text`, in lower case, written with dCode's table, which has one rune for c, k and q,
    /// one for v and w and one for j and y. dCode has no x and suggests ks.
    fn encode(text: &str) -> String {
        const RUNES: &str = "ᚨᛒᚲᛞᛖᚠᚷᚺᛁᛃᚲᛚᛗᚾᛟᛈᚲᚱᛋᛏᚢᚹᚹ_ᛃᛉ";
        text.replace("th", "ᚦ")
            .replace("ng", "ᛝ")
            .replace('x', "ks")
            .chars()
            .map(|c| match c {
                'a'..='z' => RUNES.chars().nth(c as usize - 'a' as usize).unwrap(),
                _ => c,
            })
            .collect()
    }

    #[test]
    fn decodes_the_issue_examples() {
        // https://github.com/bee-san/Ciphey/issues/974
        assert_decodes("ᚺᛖᛚᛚᛟ ᚹᛟᚱᛚᛞ", "hello world");
        assert_eq!(run("ᚲᚨᛏ").unencrypted_text.unwrap(), ["cat"]);
    }

    #[test]
    fn decodes_every_letter() {
        let pangram = "the quick brown fox jumps over the lazy dog";
        let runes = "ᚦᛖ ᚲᚢᛁᚲᚲ ᛒᚱᛟᚹᚾ ᚠᛟᚲᛋ ᛃᚢᛗᛈᛋ ᛟᚹᛖᚱ ᚦᛖ ᛚᚨᛉᛃ ᛞᛟᚷ";
        assert_eq!(encode(pangram), runes);
        assert_decodes(runes, pangram);
        // th and ng written with two runes, and the other s
        assert_decodes("ᛏᚺᛖ ᛒᛁᚱᛞᛊ ᛊᛁᚾᚷ", "the birds sing");
    }

    #[test]
    fn picks_the_reading_that_makes_a_word() {
        for word in [
            "back",
            "cake",
            "clock",
            "kick",
            "kit",
            "make",
            "like",
            "public", // c and k
            "queen",
            "require",
            "cup",
            "skull", // ku
            "box",
            "exactly",
            "next",
            "books",
            "topics", // ks
            "wave",
            "view",
            "very",
            "west",
            "loved",
            "never", // v and w
            "job",
            "yes",
            "joy",
            "enjoy",
            "major", // j and y
            "accomplice",
            "invitation",
            "congratulations",
        ] {
            assert_eq!(decode_runes(&encode(word)), word);
        }
    }

    #[test]
    fn an_apostrophe_is_part_of_the_word() {
        for text in ["you've", "i've", "don't", "we'll", "'very well'"] {
            assert_eq!(decode_runes(&encode(text)), text);
        }
    }

    #[test]
    fn copies_what_is_not_a_rune() {
        assert_decodes("ᛗᛖᛖᛏ ᛗᛖ ᚨᛏ 10:30, ᚱᛟᛟᛗ 7!", "meet me at 10:30, room 7!");
        assert_decodes("CTF{ᚱᚢᚾᛖᛋ_ᚨᚱᛖ_ᛚᛖᛏᛏᛖᚱᛋ}", "CTF{runes_are_letters}");
    }

    #[test]
    fn dividers_are_spaces() {
        assert_decodes("ᚺᛖᛚᛚᛟ᛫ᚹᛟᚱᛚᛞ", "hello world");
        assert_decodes("ᚺᛖᛚᛚᛟ᛬ᚹᛟᚱᛚᛞ", "hello world");
        assert_decodes("ᚺᛖᛚᛚᛟ᛭ᚹᛟᚱᛚᛞ", "hello world");
    }

    #[test]
    fn reads_the_rest_of_the_runic_block() {
        // Anglo-Saxon, short-twig Younger Futhark and medieval letters
        assert_decodes("ᚻᛖᛚᛚᚩ ᚹᚩᚱᛚᛞ", "hello world");
        assert_eq!(decode_runes("ᚳᚪᛥᛚᛖ ᛒᛠᚳᚻ"), "castle beach");
        assert_eq!(decode_runes("ᛌᛐᚭᚿᛂ"), "stone");
        // Everything assigned is a letter, except three dividers and three calendar numbers
        let others: String = ('\u{16A0}'..='\u{16F8}').filter(|&c| !is_rune(c)).collect();
        assert_eq!(others, "᛫᛬᛭ᛮᛯᛰ");
    }

    #[test]
    fn decodes_text_without_spaces() {
        assert_eq!(decode_runes("ᚺᛖᛚᛚᛟᚹᛟᚱᛚᛞ"), "helloworld");
        // Far more readings than are compared at once
        let decoded = decode_runes(&"ᚲᚹᛃ".repeat(2_000));
        assert_eq!(decoded.len(), 6_000);
    }

    #[test]
    fn hands_on_text_that_is_not_english() {
        // The Golden Horns of Gallehus, in Proto-Norse
        let result = run("ᚺᛟᚱᚾᚨ ᛏᚨᚹᛁᛞᛟ");
        assert!(!result.success);
        assert_eq!(result.unencrypted_text.unwrap(), ["horna tavido"]);
    }

    #[test]
    fn rejects_text_that_is_not_mostly_runes() {
        for text in [
            "",
            "   ",
            "😀",
            "hello world",
            "hello my name is panicky mc panic face!",
            "Crème brûlée, s'il vous plaît!",
            // One rune, dividers only, and calendar numbers only
            "ᚠ",
            "᛫᛬᛭",
            "ᛮᛯᛰ",
            // Runes in English text
            "The first six runes are ᚠᚢᚦᚨᚱᚲ",
            // Ogham, the block before Runic, then Braille and the Standard Galactic Alphabet
            "ᚁᚂᚃᚄᚅ ᚆᚇᚈᚉᚊ",
            "⠓⠑⠇⠇⠕⠀⠺⠕⠗⠇⠙",
            "⍑ᒷꖎꖎ𝙹 ∴𝙹∷ꖎ↸",
        ] {
            assert!(!is_mostly_runes(text), "{text:?}");
            let result = run(text);
            assert_eq!(result.unencrypted_text, None, "{text:?}");
            assert!(!result.success, "{text:?}");
        }
    }

    #[test]
    fn is_registered() {
        assert_eq!(get_decoder_by_name("Runic").components.len(), 1);
        // Cached results look their decoder up here
        let decoder = DECODER_MAP["Runic"].get::<DecoderType>();
        assert_eq!(decoder.get_name(), "Runic");
    }
}
