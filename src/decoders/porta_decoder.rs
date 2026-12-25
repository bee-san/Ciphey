//! Cracks the Porta cipher, a polyalphabetic cipher like Vigenère with 13 alphabets.
//!
//! The letters of a keyword take turns to pick the alphabet, and two neighbouring letters pick
//! the same one: A or B, C or D and so on. An alphabet swaps the two halves of A to Z. With A
//! or B it is ROT13, and each one after it shifts the second half by one more:
//!
//! ```text
//!         A B C D E F G H I J K L M
//! A, B    N O P Q R S T U V W X Y Z
//! C, D    O P Q R S T U V W X Y Z N
//! E, F    P Q R S T U V W X Y Z N O
//! ...
//! Y, Z    Z N O P Q R S T U V W X Y
//! ```
//!
//! A stands above N and N below A, so encrypting twice with the same key gives the text back.
//! This is the table of the American Cryptogram Association, pycipher and
//! <http://practicalcryptography.com/ciphers/porta-cipher/>. By default
//! <https://www.dcode.fr/porta-cipher> shifts the second half the other way, which is the same
//! 13 alphabets with other key letters. Only ASCII letters change and use up key letters.
//!
//! The cracker works with the shifts, 0 to 12, that the letters of the key stand for. It scores
//! a key by its evidence: how many times likelier the letters of its plaintext are in English
//! than at random, less the number of keys there are to choose from, both as log10s (see
//! [`Candidate`]). After cheap checks have turned away text that can't be Porta of English:
//! 1. For every key length up to [`MAX_PERIOD`] it finds the shifts that give the most English
//!    letter pairs (see [`KeySearch::best_shifts`]).
//! 2. It improves the best [`REFINED`] of these keys with letter quadgrams.
//! 3. If the text is short, it also tries every word of a dictionary as the key, which finds
//!    long keywords in texts with only two letters for each letter of the key.
//! 4. The checker sees the plaintext with the most evidence, if it has enough. A ciphertext
//!    that repeats itself needs more (see [`repetition`]).
//!
//! In a test on book sentences with random words as keys, 1,200 for each length, it read 65% of
//! those with about 12 letters, 90% with 16, 96% with 20 and 99% or more from 25 on. If the key
//! isn't a word, it needs about four letters of text for each letter of the key: with 9 to 16
//! random letters as the key it read half of the texts of 40 letters, 89% with 60 and 97% with
//! 80. With fewer letters it can get one or two letters of such a key wrong, so that a few words
//! come out misspelt.

use super::crack_results::CrackResult;
use super::interface::{Crack, Decoder, MAX_GUESSES};
use super::periodic_key::{
    self, is_pattern, repetition, sort_best_first, Alphabets, Candidate, Evidence, KeySearch,
};
use super::route_transposition_decoder::drops_whitespace;
use super::t9_decoder::listed_words;
use super::trithemius_decoder::could_be_polyalphabetic;
use super::vigenere_decoder::letter_values;
use crate::checkers::english::{has_mostly_words, is_word};
use crate::checkers::lemmeknow_checker::is_marked_ctf_flag;
use crate::checkers::CheckerTypes;
use crate::config::get_config;
use gibberish_or_not::Sensitivity;
use log::{debug, trace};
use once_cell::sync::Lazy;

/// Number of alphabets.
const ALPHABETS: usize = 13;

/// Only this many letters at the start are searched. That is eight for each letter of
/// the longest key, which is plenty.
const SEARCH_LETTERS: usize = 160;

/// Highest index of coincidence of a long ciphertext, see [`could_be_polyalphabetic`]. A key
/// with two letters gives up to 0.060, and English and its substitutions have 0.066.
const MAX_COINCIDENCE: f64 = 0.062;

/// Longest key that isn't a word.
const MAX_PERIOD: usize = 20;

/// Such a key needs this many letters of text for each of its own.
const LETTERS_PER_SHIFT: usize = 3;

/// How many key lengths are refined.
const REFINED: usize = 3;

/// Words are tried as keys if there are fewer letters of text than this for each letter of the
/// word. With more, the search without words finds the key.
const LETTERS_PER_WORD_LETTER: usize = 6;

/// A word is dropped as soon as the evidence for the start of its plaintext is below this.
const MIN_PREFIX_EVIDENCE: f64 = -3.0;

/// Keys of well-known examples that the word list doesn't have: practicalcryptography's (and
/// pycipher's), dCode's and the usual ones for Vigenère.
const EXAMPLE_KEYS: [&str; 5] = ["FORTIFICATION", "PORTA", "LEMON", "VIGENERE", "CIPHEY"];

/// The longest of these words has this many letters.
const LONGEST_WORD: usize = 17;

/// A key with this many letters or fewer is looked up as a word with both letters of each pair.
const LONGEST_SPELLED: usize = 12;

/// log10 of how many words there are, each with both directions of the alphabets.
const WORDS_LOG: f64 = 4.4;

/// Least evidence for a plaintext to be shown to the checker. Of 187,000 texts of 12 to 80
/// letters that weren't Porta (other ciphers, random letters, repeated words), 7 had a plaintext
/// with this much that the checker accepted, and none of the junk texts captured from searches.
const MIN_EVIDENCE: f64 = 3.0;

/// The same for a flag with a flag word in front of the braces, which is evidence of its own.
const MIN_EVIDENCE_FOR_FLAG: f64 = 0.0;

/// The Porta cracker. Call:
/// `let decoder = Decoder::<PortaDecoder>::new()` to create one,
/// and `decoder.crack(text, &checker)` to crack `text`.
/// ```
/// use ciphey::checkers::{athena::Athena, checker_type::{Check, Checker}, CheckerTypes};
/// use ciphey::decoders::interface::{Crack, Decoder};
/// use ciphey::decoders::porta_decoder::PortaDecoder;
///
/// let decoder = Decoder::<PortaDecoder>::new();
/// let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
///
/// let result = decoder.crack("SYNNJSCVRNRLAHUTUKUCVRYRLANY", &checker);
/// assert!(result.success);
/// assert_eq!(result.unencrypted_text.unwrap()[0], "DEFENDTHEEASTWALLOFTHECASTLE");
/// assert_eq!(result.key.unwrap(), "FORTIFICATION");
/// ```
pub struct PortaDecoder;

impl Crack for Decoder<PortaDecoder> {
    fn new() -> Decoder<PortaDecoder> {
        Decoder {
            name: "Porta",
            description: "The Porta cipher is a polyalphabetic cipher like Vigenère with 13 alphabets that swap the two halves of A to Z, so encrypting twice gives the text back. Finds the key from English letter statistics, and tries dictionary words as keys for short texts.",
            link: "https://www.dcode.fr/porta-cipher",
            tags: vec!["porta", "polyalphabetic", "substitution", "classic", "cipher"],
            popularity: 0.3,
            phantom: std::marker::PhantomData,
        }
    }

    /// On success the plaintext is the only element of `unencrypted_text`, and `key` is a key
    /// that gives it, see [`key_name`].
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying Porta with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());
        if !could_be_polyalphabetic(text, MAX_COINCIDENCE) {
            return results;
        }
        let letters = search_letters(text);
        let checker = checker.with_sensitivity(Sensitivity::Low);
        let repetition = repetition(&letters);
        let mut keys = ranked_keys(&letters);
        // With a crib, the crib alone decides which of the keys is right
        let crib = get_config().regex.is_some();
        if !crib {
            keys.truncate(1);
        }
        for key in keys {
            let mut plaintext = decrypt(text, &key.shifts);
            let enough = if is_marked_ctf_flag(&plaintext) {
                MIN_EVIDENCE_FOR_FLAG
            } else {
                MIN_EVIDENCE
            };
            if !crib && key.evidence < enough + repetition {
                break;
            }
            if drops_whitespace(text) && !has_mostly_words(&plaintext, 1.0) {
                // `RTXMS WPAMN WMRXR`: the spaces only split the letters into groups
                plaintext.retain(|c| !c.is_whitespace());
            }
            let check = checker.check(&plaintext);
            if check.is_identified {
                let name = key_name(&key.shifts);
                debug!("Porta found key {name}, evidence {:.1}", key.evidence);
                results.key = Some(name);
                results.unencrypted_text = Some(vec![plaintext]);
                results.update_checker(&check);
                break;
            }
        }
        results
    }

    fn best_guesses(&self, text: &str) -> Vec<(String, String)> {
        if !could_be_polyalphabetic(text, MAX_COINCIDENCE) {
            return Vec::new();
        }
        let letters = search_letters(text);
        if is_pattern(&letters) {
            return Vec::new();
        }
        let keys = ranked_keys(&letters);
        let keys = keys.iter().take(MAX_GUESSES);
        keys.map(|key| (decrypt(text, &key.shifts), key_name(&key.shifts)))
            .collect()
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

/// The letters of `text` that are searched, 0 to 25.
fn search_letters(text: &str) -> Vec<u8> {
    letter_values(text).take(SEARCH_LETTERS).collect()
}

/// The 13 alphabets, see [`swap`].
static SWAPS: Lazy<Alphabets<ALPHABETS>> = Lazy::new(|| Alphabets::new(swap));

/// Encrypts or decrypts a letter, 0 to 25, with the alphabet `shift`, 0 to 12.
fn swap(letter: u8, shift: u8) -> u8 {
    if letter < 13 {
        13 + (letter + shift) % 13
    } else {
        (letter - shift) % 13
    }
}

/// Encrypts or decrypts the ASCII letters of `text`, which keep their case.
fn decrypt(text: &str, shifts: &[u8]) -> String {
    let mut shifts = shifts.iter().cycle();
    text.chars()
        .map(|c| {
            let first = match c {
                'a'..='z' => b'a',
                'A'..='Z' => b'A',
                _ => return c,
            };
            let shift = shifts.next().copied().unwrap_or(0);
            char::from(first + swap(c as u8 - first, shift))
        })
        .collect()
}

/// A key with these shifts, in capitals. Every letter of a key could be the other one of its
/// pair, so this is a guess: a word of the word list, for the alphabets of dCode if not for the
/// usual ones, then any other English word, and otherwise the first letter of each pair.
fn key_name(shifts: &[u8]) -> String {
    for (mirrored, note) in [(false, ""), (true, " (dCode's alphabets)")] {
        let word = KEY_WORDS.iter().map(|key| key.word).find(|word| {
            let word = word.bytes().map(|letter| shift_of(letter, mirrored));
            word.eq(shifts.iter().copied())
        });
        if let Some(word) = word {
            return format!("{word}{note}");
        }
    }
    // Bit n of `choice` picks the second letter of the pair for letter n
    let spell = |choice: usize| -> String {
        let letters = shifts.iter().enumerate();
        letters
            .map(|(n, shift)| char::from(b'A' + 2 * shift + (choice >> n & 1) as u8))
            .collect()
    };
    let spellings = 1 << shifts.len().min(LONGEST_SPELLED);
    let word = (0..spellings).map(spell).find(|word| is_word(word));
    word.unwrap_or_else(|| spell(0))
}

/// log10 of how many keys there are with as many letters as `key`, which [`key_name`] wrote.
pub(crate) fn log10_keys(key: &str) -> f64 {
    let letters = key.split(' ').next().map_or(0, str::len);
    periodic_key::log10_keys::<13>(letters)
}

/// Finds the most likely keys of `letters` (0 to 25), the one with the most evidence first.
fn ranked_keys(letters: &[u8]) -> Vec<Candidate> {
    let longest = MAX_PERIOD.min(letters.len() / LETTERS_PER_SHIFT);
    let search = KeySearch {
        alphabets: &*SWAPS,
        letters,
    };
    let mut keys = search.ranked(1..=longest, REFINED);
    keys.extend(word_keys(&search));
    sort_best_first(&mut keys);
    let mut ranked: Vec<Candidate> = Vec::with_capacity(keys.len());
    for key in keys {
        // A key of only As is ROT13, which the Caesar decoder reads
        if key.shifts != [0] && ranked.iter().all(|other| other.shifts != key.shifts) {
            ranked.push(key);
        }
    }
    ranked
}

/// A word that can be the key.
struct KeyWord {
    /// The word, in capitals.
    word: &'static str,
    /// How many shifts at the start it has in common with the word before it.
    shared: usize,
}

/// The words that can be the key, in the order of the word list, which is sorted.
static KEY_WORDS: Lazy<Vec<KeyWord>> = Lazy::new(|| {
    let mut previous = "";
    let words = listed_words().chain(EXAMPLE_KEYS);
    let words = words.map(|word| {
        let pairs = word.bytes().zip(previous.bytes());
        let same = |(a, b): &(u8, u8)| shift_of(*a, false) == shift_of(*b, false);
        let shared = pairs.take_while(same).count();
        previous = word;
        KeyWord { word, shared }
    });
    words.collect()
});

/// The shift that a letter of a key stands for. The alphabets of dCode are `mirrored`.
fn shift_of(letter: u8, mirrored: bool) -> u8 {
    let shift = (letter - b'A') / 2;
    if mirrored {
        (13 - shift) % 13
    } else {
        shift
    }
}

/// The best few words as keys, if the text is short enough to need them.
fn word_keys(search: &KeySearch<ALPHABETS>) -> Vec<Candidate> {
    let mut found: Vec<Candidate> = Vec::new();
    let letters = search.letters;
    let shortest = letters.len() / LETTERS_PER_WORD_LETTER + 1;
    if shortest > LONGEST_WORD {
        return found;
    }
    for mirrored in [false, true] {
        // starts[n]: the evidence for the first n letters, as far as the word before got
        let mut starts = vec![Evidence::default()];
        // How many shifts at the start this word has in common with that one
        let mut shared = 0;
        for KeyWord {
            word,
            shared: with_last,
        } in KEY_WORDS.iter()
        {
            shared = shared.min(*with_last);
            if word.len() < shortest || word.len() > letters.len() {
                continue;
            }
            // With more in common than that, the last word was dropped for a letter that this
            // one has too
            if shared < starts.len() {
                starts.truncate(shared + 1);
                if extend(&mut starts, letters, word.as_bytes(), mirrored) {
                    let shifts = word.bytes().map(|letter| shift_of(letter, mirrored));
                    found.push(search.candidate(shifts.collect(), WORDS_LOG));
                }
            }
            shared = usize::MAX;
        }
    }
    sort_best_first(&mut found);
    found.truncate(REFINED);
    found
}

/// Goes on decrypting `letters` with the key `word` from where `starts` ends, and adds the
/// evidence after each letter of the first turn of the key. Returns whether the evidence for
/// every start of the plaintext is good enough.
fn extend(starts: &mut Vec<Evidence>, letters: &[u8], word: &[u8], mirrored: bool) -> bool {
    let done = starts.len() - 1;
    let mut evidence = starts[done];
    for (index, &letter) in letters.iter().enumerate().skip(done) {
        evidence.push(swap(letter, shift_of(word[index % word.len()], mirrored)));
        if evidence.total < MIN_PREFIX_EVIDENCE {
            return false;
        }
        if index < word.len() {
            starts.push(evidence);
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkers::{
        athena::Athena,
        checker_type::{Check, Checker},
    };

    /// The bench `medium` plaintext.
    const LIGHTHOUSE: &str =
        "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.";

    // The ciphertexts are pycipher 0.5.2's `Porta(key).encipher(...)`, with the case, the spaces
    // and the punctuation of the plaintext put back.

    /// [`LIGHTHOUSE`] with the key LEMON.
    const LEMON_CIPHERTEXT: &str =
        "Rtxm sw pa mnw mrx rnvnmnjfmy txexk snshpzze tgw tcogz bwx ttk, eny qwj tgw s eikvz.";

    /// The shifts of a key.
    fn shifts_of(key: &str, mirrored: bool) -> Vec<u8> {
        key.bytes().map(|b| shift_of(b, mirrored)).collect()
    }

    /// `crack` with the Athena checker.
    fn crack(text: &str) -> CrackResult {
        let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<PortaDecoder>::new().crack(text, &checker)
    }

    /// Asserts that `crack` finds `plaintext` with `key`.
    #[track_caller]
    fn assert_cracks(ciphertext: &str, plaintext: &str, key: &str) {
        let result = crack(ciphertext);
        assert!(result.success, "{ciphertext:?} wasn't cracked");
        assert_eq!(result.unencrypted_text.unwrap(), [plaintext]);
        assert_eq!(result.key.as_deref(), Some(key));
    }

    #[test]
    fn cracks_the_issue_example() {
        assert_cracks(
            "SYNNJSCVRNRLAHUTUKUCVRYRLANY",
            "DEFENDTHEEASTWALLOFTHECASTLE",
            "FORTIFICATION",
        );
    }

    #[test]
    fn cracks_a_sentence() {
        assert_cracks(LEMON_CIPHERTEXT, LIGHTHOUSE, "LEMON");
        assert_cracks("ZTXQM KJCXV ECVPM", "HELLO WORLD TODAY", "KEY");
    }

    #[test]
    fn cracks_keys_that_are_not_words() {
        // Q or R, W or X, U or V, I or J, Y or Z: any choice is the same key as QXVJZ
        assert_cracks(
            "Upoc yz yj ctz dvu xqrrctgjiv znioa yqodzspi xjp wgsjs lso qzh, irv wza xjp v ieaop.",
            LIGHTHOUSE,
            "QWUIY",
        );
        // XQZKVBWTJD
        assert_cracks(
            "Xzqb wr yk cvp gxv vvrqcvdmgw xsina ntybnqui wjr zjuiq gsn qoe, ltw ura wjr y lcmzu.",
            LIGHTHOUSE,
            "WQYKUAWSIC",
        );
        // C, one alphabet for all letters
        assert_cracks(
            "Nssf ns of fvs azr zwuvfvages otfsd nwrmwuvf omr pdwmu fvs nob, fvs ysk omr o fadqv.",
            LIGHTHOUSE,
            "C",
        );
    }

    #[test]
    fn cracks_the_alphabets_of_dcode() {
        // dCode's example
        let porta = shifts_of("PORTA", true);
        assert_eq!(decrypt("WVJUR", &porta), "DCODE");
        assert_cracks(
            &decrypt(LIGHTHOUSE, &porta),
            LIGHTHOUSE,
            "PORTA (dCode's alphabets)",
        );
    }

    #[test]
    fn cracks_groups_of_five() {
        assert_cracks(
            "NRNKR TOGKQ WMZQU RYWFU FLATO SKNMO WQERY WFNEZ TCWAP KZTNN GKZTY RCWIS OGFIU W",
            "MEETMEATTHEOLDLIGHTHOUSEAFTERMIDNIGHTANDBRINGTHEMAPTHEKEYANDATORCH",
            "CASTLE",
        );
    }

    #[test]
    fn cracks_flags() {
        assert_cracks(
            "tpuw{agdcu_yd_awxyktjs_fpdw_popz_dwz_opixpwscl}",
            "flag{porta_is_vigenere_with_half_the_alphabets}",
            "CIPHER",
        );
    }

    #[test]
    fn non_ascii_letters_are_kept() {
        assert_cracks(
            "Vtsl on we fpt ywué mzpi kws gnz xcwyvn we 7:30, ofs xixmo eqn loïat zixhzc", // codespell:ignore fpt
            "Meet me at the café near the old bridge at 7:30, and bring the naïve driver",
            "SECRET",
        );
    }

    #[test]
    fn decryption_is_encryption() {
        for shift in 0..13 {
            for letter in 0..26 {
                let other = swap(letter, shift);
                assert_ne!(letter < 13, other < 13, "in the other half of the alphabet");
                assert_eq!(swap(other, shift), letter);
            }
        }
        for key in ["A", "LEMON", "FORTIFICATION"] {
            let shifts = shifts_of(key, false);
            assert_eq!(decrypt(&decrypt(LIGHTHOUSE, &shifts), &shifts), LIGHTHOUSE);
        }
        assert_eq!(
            decrypt(LIGHTHOUSE, &shifts_of("LEMON", false)),
            LEMON_CIPHERTEXT
        );
    }

    #[test]
    fn rejects_repeated_patterns() {
        // Keys turn these into `EERENTHEEERENTHE...`, `atthersthatthersth...` and the like
        for (pattern, times) in [
            ("ZFWLTSYRQOBHVXLED", 5),
            ("QIKMRSVPUKUOILOLGNBXNJCO", 9),
            ("xdkozbikr ", 3),
            ("pgceasyv ", 4),
            ("SDWQYWRBCWOUSFKO", 2),
            ("qwerasdf", 4),
        ] {
            let text = pattern.repeat(times);
            let result = crack(&text);
            assert!(!result.success, "{text:?}: {:?}", result.unencrypted_text);
        }
    }

    #[test]
    fn names_keys() {
        assert_eq!(key_name(&shifts_of("SECRET", false)), "SECRET");
        assert_eq!(
            key_name(&shifts_of("SECRET", true)),
            "SECRET (dCode's alphabets)"
        );
        // Not in the word list
        assert_eq!(key_name(&shifts_of("KANGAROO", false)), "KANGAROO");
        assert_eq!(key_name(&shifts_of("ZXQJ", false)), "YWQI");
    }

    #[test]
    fn word_list_is_as_long_as_the_constants_say() {
        let longest = KEY_WORDS.iter().map(|key| key.word.len()).max();
        assert_eq!(longest, Some(LONGEST_WORD));
        let keys_log = (2.0 * KEY_WORDS.len() as f64).log10();
        assert!((keys_log - WORDS_LOG).abs() < 0.05, "{keys_log}");
    }

    #[test]
    fn rejects_other_text() {
        for text in [
            "",
            "😂",
            "😂😂😂😂😂😂😂😂😂😂😂😂",
            "hello world",
            LIGHTHOUSE,
            // ROT13, which is Porta with the key A
            "Zrrg zr ng gur byq yvtugubhfr nsgre zvqavtug naq oevat gur znc, gur xrl naq n gbepu.",
            // Vigenère and Beaufort with the key LEMON, Trithemius and a rail fence
            "Xiqh zp ef hup sxr ytkthuzyes nqxqf zthzwtsx mbq mvubt elq ana, xts xpc mbq l xafps.",
            "Zaiv bh et vgh qbl cdyfvgxkuk nglix bdbzghel mbk knebh sxi cnw, lfk dhg mbk l lyxle.",
            "Mfgw qj ga bqo zxq zxwylaipob yetft pmitpoqd lzq pgyey mbz ixn, shf mhc ftk i cycou.",
            "M  ahlihetmi  nhatkaaretm tteodlgtos fe ingtadbigtemp h e n  oc.ee   huardhnr  ,eydth",
            // Random letters
            "QEOTFMBKNIXDWPLGAZRUVHSC",
            // Few letters, in runs
            "AABBB AABAA ABABA ABABA ABBAB BABAA ABBAB BAAAA ABABA AAABB",
            // Hexadecimal, Base64 and JSON
            "4d656574206d6520617420746865206f6c64206c69676874686f757365",
            "TWVldCBtZSBhdCB0aGUgb2xkIGxpZ2h0aG91c2UgYWZ0ZXIgbWlkbmlnaHQ=",
            "{\"greeting\": \"ZTXQM KJCXV ECVPM\"}",
        ] {
            let result = crack(text);
            assert!(!result.success, "{text:?}");
            assert!(result.unencrypted_text.is_none(), "{text:?}");
            assert!(result.key.is_none(), "{text:?}");
        }
    }

    #[test]
    fn is_registered_before_vigenere() {
        let found = crate::filtration_system::get_decoder_by_name("Porta");
        assert_eq!(found.components.len(), 1);
        // Vigenère keys turn some Porta ciphertexts into English-looking junk
        let decoders = crate::filtration_system::get_all_decoders().components;
        let position = |name: &str| decoders.iter().position(|d| d.get_name() == name).unwrap();
        assert!(position("Porta") < position("Vigenere"));
    }
}
