//! Cracks the Trithemius cipher, a Caesar cipher whose shift grows with every letter.
//!
//! The first letter is shifted by `start`, and every one after it by `step` more. The
//! original, Trithemius's tabula recta read row by row, has start 0 and step 1, which is a
//! Vigenère cipher with the key `ABC…XYZ`:
//!
//! ```text
//! plaintext   H E L L O  W O R L D
//! shift       0 1 2 3 4  5 6 7 8 9
//! ciphertext  H F N O S  B U Y T M
//! ```
//!
//! Only ASCII letters change, and they keep their case. The textbook cipher counts letters
//! only, but a script that shifts `text[i]` by `i` counts the spaces and punctuation too, and
//! the Trithemius challenges of DownUnderCTF 2020 and HTB Cyber Apocalypse 2024 were made
//! like that. So the cracker tries both. See
//! <https://en.wikipedia.org/wiki/Tabula_recta#Trithemius_cipher> and
//! <https://www.dcode.fr/trithemius-cipher>.
//!
//! There are 26 starts and 25 steps (step 0 is a Caesar cipher, and a step of -1 is one of
//! 25), so 1,300 keys with both ways of counting. After cheap checks have turned away text
//! that can't be Trithemius of English (see [`could_be_polyalphabetic`]):
//! 1. Every key is scored by the letter pairs of its plaintext. The 26 starts of a step are
//!    scored together, from one table lookup per pair (see [`SHIFTED_PAIRS`]).
//! 2. The best [`SHORTLIST`] are decrypted and ranked by their letter quadgrams.
//! 3. The checker sees the best [`MAX_CHECKED`] of those whose quadgrams are English enough.
//!    The shorter the text, the more English they have to be: out of 1,300 readings of a few
//!    random letters, the best one often consists of words (see [`MIN_EVIDENCE`]).

use super::crack_results::CrackResult;
use super::interface::{check_string_success, Crack, Decoder};
use super::route_transposition_decoder::drops_whitespace;
use crate::checkers::checker_result::CheckResult;
use crate::checkers::english::has_mostly_words;
use crate::checkers::json_checker::is_json_object_or_array;
use crate::checkers::lemmeknow_checker::{is_marked_ctf_flag, is_unmarked_ctf_flag};
use crate::checkers::CheckerTypes;
use crate::config::get_config;
use crate::storage::ngrams::{quadgram_score, quadgram_score_and_letters, BIGRAMS};
use gibberish_or_not::Sensitivity;
use log::{debug, trace};
use once_cell::sync::Lazy;
use std::fmt;

/// Fewest ASCII letters.
const MIN_LETTERS: usize = 8;

/// Only the pairs of this many letters at the start are scored: enough to get the right key
/// into the shortlist.
const SCORED_LETTERS: usize = 200;

/// How many of the keys with the best letter pairs are ranked by quadgrams.
const SHORTLIST: usize = 50;

/// Most plaintexts shown to the checker.
const MAX_CHECKED: usize = 3;

/// Mean log10 probability of its quadgrams from which text reads as English.
const ENGLISH_FITNESS: f64 = -4.8;

/// Mean log10 probability of the quadgrams of random letters, log10(1 / 26^4).
const RANDOM_FITNESS: f64 = -5.66;

/// How much evidence it takes to believe a plaintext made of English words. The evidence is
/// how many times likelier its quadgrams are in English than among random letters, as a sum
/// of log10s, plus [`USUAL_KEY_BONUS`]. `HELLO WORLD` has 11 without the bonus.
///
/// On 156,000 texts of 8 to 200 letters that aren't Trithemius (other ciphers, Base64, random
/// letters), the checker accepted 234 wrong plaintexts without this and 5 with it.
const MIN_EVIDENCE: f64 = 10.0;

/// The same for a plaintext with names or rare words in it, which [`has_mostly_words`] turns
/// down.
const MIN_EVIDENCE_WITHOUT_WORDS: f64 = 18.0;

/// The same for a flag with a flag word in its prefix, which is evidence of its own.
const MIN_EVIDENCE_FOR_FLAG: f64 = 0.0;

/// Added to the evidence for the usual keys, see [`Key::is_usual`].
const USUAL_KEY_BONUS: f64 = 5.0;

/// At most one pair of neighbouring letters in this many may be a lower-case letter followed
/// by an upper-case one. The cipher keeps the case, and English hardly ever changes it inside
/// a word, while Base64 does it in one pair in four.
const LOWER_UPPER_PAIRS_ONE_IN: usize = 8;

/// Highest index of coincidence of a long ciphertext. The changing shift evens the letters out,
/// so it is about 0.038, or 0.054 with step 13, which only switches between two shifts. English
/// and its Caesar shifts have 0.066, and text that uses few letters, such as Baconian, more.
/// Step 13 turns a run of one letter into `ananan`, which looks like English.
const MAX_COINCIDENCE: f64 = 0.055;

/// This divided by the number of letters is added to [`MAX_COINCIDENCE`], since short texts
/// vary more. Together they let through 99.8% of ciphertexts of 8 to 300 letters, and 90% or
/// more of those with step 13.
const COINCIDENCE_SPREAD: f64 = 1.2;

/// Share of the words of a plaintext that have to be English words for [`MIN_EVIDENCE`].
const MIN_WORD_RATIO: f64 = 0.75;

/// log10 probability of every pair of letters under all 26 starts: with `a` and `b` as 0 to
/// 25, entry `[26 * a + b][start]` is that of the letters `a - start` and `b - start`.
static SHIFTED_PAIRS: Lazy<Vec<[f32; 26]>> = Lazy::new(|| {
    (0..26 * 26)
        .map(|pair| {
            std::array::from_fn(|start| {
                let unshift = |letter: usize| (letter + 26 - start) % 26;
                BIGRAMS[unshift(pair / 26)][unshift(pair % 26)] as f32
            })
        })
        .collect()
});

/// The Trithemius cracker. Call:
/// `let decoder = Decoder::<TrithemiusDecoder>::new()` to create one,
/// and `decoder.crack(text, &checker)` to crack `text`.
/// ```
/// use ciphey::checkers::{athena::Athena, checker_type::{Check, Checker}, CheckerTypes};
/// use ciphey::decoders::interface::{Crack, Decoder};
/// use ciphey::decoders::trithemius_decoder::TrithemiusDecoder;
///
/// let decoder = Decoder::<TrithemiusDecoder>::new();
/// let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
///
/// let result = decoder.crack("HFNOS BUYTM", &checker);
/// assert!(result.success);
/// assert_eq!(result.unencrypted_text.unwrap()[0], "HELLO WORLD");
/// assert_eq!(result.key.unwrap(), "start=0, step=+1");
/// ```
pub struct TrithemiusDecoder;

impl Crack for Decoder<TrithemiusDecoder> {
    fn new() -> Decoder<TrithemiusDecoder> {
        Decoder {
            name: "Trithemius",
            description: "The Trithemius cipher, or progressive Caesar, shifts every letter by one more than the letter before it. Tries every start and step, counting letters only or every character, ranks them by English letter statistics and checks the best few.",
            link: "https://en.wikipedia.org/wiki/Tabula_recta#Trithemius_cipher",
            tags: vec!["trithemius", "caesar", "substitution", "classic", "cipher"],
            popularity: 0.4,
            phantom: std::marker::PhantomData,
        }
    }

    /// On success the plaintext is the only element of `unencrypted_text`, and `key` is
    /// `start=0, step=+1`, with `, every character counted` after it if spaces and
    /// punctuation move the shift on too.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying Trithemius with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());
        if !could_be_polyalphabetic(text, MAX_COINCIDENCE) {
            return results;
        }
        let checker = checker.with_sensitivity(Sensitivity::Low);
        let mut found = find(text, &checker);
        if found.is_none() && drops_whitespace(text) {
            // `HFNOS BUYTM KJSUZ`: the spaces only split the letters into groups
            let letters: String = text.split_whitespace().collect();
            if letters != text {
                found = find(&letters, &checker);
            }
        }
        if let Some((candidate, check)) = found {
            debug!("Trithemius found {}", candidate.key);
            results.key = Some(candidate.key.to_string());
            results.unencrypted_text = Some(vec![candidate.plaintext]);
            results.update_checker(&check);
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

/// How the shift moves on from one letter to the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Key {
    /// Shift of the first letter (or character), 0 to 25.
    start: usize,
    /// How much the shift grows by, 1 to 25.
    step: usize,
    /// Whether spaces, digits and punctuation move the shift on too.
    every_character: bool,
}

impl Key {
    /// The keys people use: step 1 or -1, with the first letter shifted by 0 or by one step.
    /// dCode calls the ones other than start 0 and step 1 variants of the cipher.
    fn is_usual(&self) -> bool {
        matches!(self.step, 1 | 25) && (self.start == 0 || self.start == self.step)
    }

    /// What the key itself adds to the evidence.
    fn bonus(&self) -> f64 {
        if self.is_usual() {
            USUAL_KEY_BONUS
        } else {
            0.0
        }
    }

    /// Undoes the shifts.
    fn decrypt(&self, text: &str) -> String {
        let mut shift = self.start;
        text.chars()
            .map(|c| {
                let plain = match c {
                    'a'..='z' => unshift(c, b'a', shift),
                    'A'..='Z' => unshift(c, b'A', shift),
                    _ => c,
                };
                if self.every_character || c.is_ascii_alphabetic() {
                    shift = (shift + self.step) % 26;
                }
                plain
            })
            .collect()
    }
}

/// Moves `letter` back by `shift` places in the alphabet that starts at `first`.
fn unshift(letter: char, first: u8, shift: usize) -> char {
    char::from(first + ((letter as usize - usize::from(first) + 26 - shift) % 26) as u8)
}

impl fmt::Display for Key {
    /// `start=0, step=+1`. Steps over 13 are shown as negative ones.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (sign, step) = if self.step > 13 {
            ('-', 26 - self.step)
        } else {
            ('+', self.step)
        };
        write!(f, "start={}, step={sign}{step}", self.start)?;
        if self.every_character {
            write!(f, ", every character counted")?;
        }
        Ok(())
    }
}

/// Whether `text` could be English in a cipher that changes its alphabet from letter to letter:
/// at least [`MIN_LETTERS`] ASCII letters that make up two thirds of the characters other than
/// whitespace, few changes of case inside words, none of the letters too common, and not
/// English or JSON already. All but the last two are one pass over the text.
/// `max_coincidence` is the highest index of coincidence of a long ciphertext.
pub(super) fn could_be_polyalphabetic(text: &str, max_coincidence: f64) -> bool {
    let (mut letters, mut visible, mut pairs, mut lower_upper) = (0, 0, 0, 0);
    let mut counts = [0; 26];
    let mut previous = ' ';
    for c in text.chars() {
        visible += usize::from(!c.is_whitespace());
        if c.is_ascii_alphabetic() {
            letters += 1;
            counts[c.to_ascii_uppercase() as usize - 'A' as usize] += 1;
            if previous.is_ascii_alphabetic() {
                pairs += 1;
                lower_upper += usize::from(previous.is_ascii_lowercase() && c.is_ascii_uppercase());
            }
        }
        previous = c;
    }
    letters >= MIN_LETTERS
        && letters * 3 >= visible * 2
        && lower_upper * LOWER_UPPER_PAIRS_ONE_IN <= pairs.max(LOWER_UPPER_PAIRS_ONE_IN)
        && index_of_coincidence(&counts, letters)
            <= max_coincidence + COINCIDENCE_SPREAD / letters as f64
        && quadgram_score(text).is_some_and(|fitness| fitness < ENGLISH_FITNESS)
        && !is_json_object_or_array(text)
}

/// The chance that two of the `letters` letters of a text, which has `counts` of each, are
/// the same.
fn index_of_coincidence(counts: &[usize; 26], letters: usize) -> f64 {
    let same: usize = counts.iter().map(|n| n * n.saturating_sub(1)).sum();
    same as f64 / (letters * (letters - 1)) as f64
}

/// The first of the most English plaintexts of `text` that the checker accepts, and what it
/// said. With a crib, the crib alone decides which plaintexts of the shortlist are right.
fn find(text: &str, checker: &CheckerTypes) -> Option<(Candidate, CheckResult)> {
    let crib = get_config().regex.is_some();
    ranked_plaintexts(text)
        .into_iter()
        .filter(|candidate| {
            check_string_success(&candidate.plaintext, text)
                && (crib || candidate.is_worth_checking())
        })
        .take(if crib { SHORTLIST } else { MAX_CHECKED })
        .find_map(|candidate| {
            let check = checker.check(&candidate.plaintext);
            check.is_identified.then_some((candidate, check))
        })
}

/// A plaintext, with its key.
struct Candidate {
    /// The key that gave it.
    key: Key,
    /// The plaintext.
    plaintext: String,
    /// See [`MIN_EVIDENCE`].
    evidence: f64,
}

impl Candidate {
    /// Whether there is enough evidence for this plaintext to ask the checker about it.
    fn is_worth_checking(&self) -> bool {
        if is_marked_ctf_flag(&self.plaintext) {
            return self.evidence >= MIN_EVIDENCE_FOR_FLAG;
        }
        // The cipher keeps the shape of a flag, so without a flag word it says nothing
        self.evidence >= MIN_EVIDENCE
            && !is_unmarked_ctf_flag(&self.plaintext)
            && (self.evidence >= MIN_EVIDENCE_WITHOUT_WORDS
                || has_mostly_words(&self.plaintext, MIN_WORD_RATIO))
    }
}

/// The plaintexts of `text` with the [`SHORTLIST`] best keys, the one with the most evidence
/// first.
fn ranked_plaintexts(text: &str) -> Vec<Candidate> {
    let mut ranked: Vec<Candidate> = shortlist(text)
        .into_iter()
        .filter_map(|key| {
            let plaintext = key.decrypt(text);
            let (fitness, letters) = quadgram_score_and_letters(&plaintext);
            let evidence = (fitness? - RANDOM_FITNESS) * (letters - 3) as f64;
            Some(Candidate {
                key,
                plaintext,
                evidence: evidence + key.bonus(),
            })
        })
        .collect();
    // A stable sort: on a tie, the key that counts letters only comes first
    ranked.sort_by(|a, b| b.evidence.total_cmp(&a.evidence));
    ranked
}

/// The [`SHORTLIST`] keys whose plaintexts have the most English letter pairs, best first.
fn shortlist(text: &str) -> Vec<Key> {
    // Each letter as 0 to 25, with its place among all characters
    let letters: Vec<(usize, usize)> = text
        .chars()
        .enumerate()
        .filter(|(_, c)| c.is_ascii_alphabetic())
        .map(|(place, c)| (c.to_ascii_uppercase() as usize - 'A' as usize, place))
        .take(SCORED_LETTERS)
        .collect();
    // Without anything else between the letters, both ways of counting are the same
    let only_letters = text.trim().bytes().all(|b| b.is_ascii_alphabetic());
    let ways: &[bool] = if only_letters {
        &[false]
    } else {
        &[false, true]
    };
    let mut scored = Vec::with_capacity(ways.len() * 25 * 26);
    for &every_character in ways {
        for step in 1..26 {
            let shifted: Vec<usize> = letters
                .iter()
                .enumerate()
                .map(|(index, &(letter, place))| {
                    let count = if every_character { place } else { index };
                    (letter + (26 - step) * count) % 26
                })
                .collect();
            let mut scores = [0.0; 26];
            for pair in shifted.windows(2) {
                let pair = &SHIFTED_PAIRS[26 * pair[0] + pair[1]];
                for (score, log_p) in scores.iter_mut().zip(pair) {
                    *score += log_p;
                }
            }
            for (start, &score) in scores.iter().enumerate() {
                let key = Key {
                    start,
                    step,
                    every_character,
                };
                scored.push((score + key.bonus() as f32, key));
            }
        }
    }
    scored.sort_by(|a, b| b.0.total_cmp(&a.0));
    scored.truncate(SHORTLIST);
    scored.into_iter().map(|(_, key)| key).collect()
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

    /// Every key of the search.
    fn all_keys() -> impl Iterator<Item = Key> {
        [false, true].into_iter().flat_map(|every_character| {
            (1..26).flat_map(move |step| {
                (0..26).map(move |start| Key {
                    start,
                    step,
                    every_character,
                })
            })
        })
    }

    /// Shifts `plaintext` forward, which is what decrypting with the negated key does.
    fn encrypt(plaintext: &str, key: Key) -> String {
        let negated = Key {
            start: (26 - key.start) % 26,
            step: 26 - key.step,
            ..key
        };
        negated.decrypt(plaintext)
    }

    /// `crack` with the Athena checker.
    fn crack(text: &str) -> CrackResult {
        let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<TrithemiusDecoder>::new().crack(text, &checker)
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
        assert_cracks("HFNOS BUYTM", "HELLO WORLD", "start=0, step=+1");
    }

    #[test]
    fn cracks_another_start_and_step() {
        assert_cracks("KJSUZ JDIEY", "HELLO WORLD", "start=3, step=+2");
        assert_cracks("Pjlc xr pk gjlm", "Meet me at noon", "start=3, step=+2");
    }

    #[test]
    fn cracks_descending_shifts() {
        assert_cracks(
            "Mionp, Wnpiz! Obx cvo xg hzooa bok rew.",
            "Hello, World! The key is under the mat.",
            "start=5, step=-1",
        );
    }

    #[test]
    fn cracks_text_with_every_character_counted() {
        // HTB Cyber Apocalypse 2024, Dynastic
        assert_cracks(
            "DJF_CTA_SWYH_NPDKK_MBZ_QPHTIGPMZY_KRZSQE?!_ZL_CN_PGLIMCU_YU_KJODME_RYGZXL",
            "DID_YOU_KNOW_ABOUT_THE_TRITHEMIUS_CIPHER?!_IT_IS_SIMILAR_TO_CAESAR_CIPHER",
            "start=0, step=+1, every character counted",
        );
    }

    #[test]
    fn cracks_flags() {
        assert_cracks(
            "fmcj{uxvoaodevjt_tsxmvn_qgigv}",
            "flag{progressive_caesar_shift}",
            "start=0, step=+1, every character counted",
        );
        // The prefix isn't a flag word, so any key gives something that is shaped like a flag
        assert!(crack("SFMDM{ynl_ydsnw_ofdme_xhr_eqjnr}")
            .unencrypted_text
            .is_none());
    }

    #[test]
    fn cracks_groups_of_five() {
        assert_cracks(
            "MFGWQ JGABQ OZXQZ XWYLA IPOBY ETFTP MITPO QD",
            "MEETMEATTHEOLDLIGHTHOUSEAFTERMIDNIGHT",
            "start=0, step=+1",
        );
        // Words that happen to have the same length keep their spaces
        assert_cracks("HFNOS BUYTM DZPNM", "HELLO WORLD TODAY", "start=0, step=+1");
    }

    #[test]
    fn non_ascii_letters_are_kept() {
        assert_cracks(
            "hémnr aöwrk, bqo nmsé ceuek tn 7:30 okayx",
            "héllo wörld, the café opens at 7:30 today",
            "start=0, step=+1",
        );
    }

    #[test]
    fn decrypts_the_references_examples() {
        let key = Key {
            start: 0,
            step: 1,
            every_character: false,
        };
        // Wikipedia, and dCode's two
        assert_eq!(key.decrypt("HFNOS"), "HELLO");
        assert_eq!(key.decrypt("DDQGI"), "DCODE");
        assert_eq!(key.decrypt("TSKWLJSPCB"), "TRITHEMIUS");
    }

    #[test]
    fn finds_every_key() {
        assert_eq!(all_keys().count(), 1_300);
        for key in all_keys() {
            let ciphertext = encrypt(LIGHTHOUSE, key);
            assert_eq!(key.decrypt(&ciphertext), LIGHTHOUSE, "{key}");
        }
        for key in all_keys().step_by(7) {
            let best = &ranked_plaintexts(&encrypt(LIGHTHOUSE, key))[0];
            assert_eq!(best.plaintext, LIGHTHOUSE, "{key}");
            assert_eq!(best.key, key);
        }
    }

    #[test]
    fn shifted_pairs_are_the_pairs_before_the_shift() {
        // N and U are A and H with start 13
        let index = |letter: u8| usize::from(letter - b'A');
        let pair = &SHIFTED_PAIRS[26 * index(b'N') + index(b'U')];
        assert_eq!(pair[13], BIGRAMS[index(b'A')][index(b'H')] as f32);
        assert_eq!(pair[0], BIGRAMS[index(b'N')][index(b'U')] as f32);
    }

    #[test]
    fn short_text_needs_a_usual_key() {
        // `an apple a` has too few letters to tell key 9, 7 from a wrong one
        let plaintext = "an apple a";
        let usual = Key {
            start: 1,
            step: 1,
            every_character: false,
        };
        let other = Key {
            start: 9,
            step: 7,
            every_character: false,
        };
        assert!(crack(&encrypt(plaintext, usual)).success);
        assert!(!crack(&encrypt(plaintext, other)).success);
    }

    #[test]
    fn rejects_other_text() {
        for text in [
            "",
            "😂",
            "😂😂😂😂😂😂😂😂😂😂😂😂",
            "hello world",
            LIGHTHOUSE,
            // Too short
            "HFNOS",
            // ROT13, Vigenère with the key LEMON, and a rail fence
            "Zrrg zr ng gur byq yvtugubhfr nsgre zvqavtug naq oevat gur znc, gur xrl naq n gbepu.",
            "Xiqh zp ef hup sxr ytkthuzyes nqxqf zthzwtsx mbq mvubt elq ana, xts xpc mbq l xafps.",
            "M ahlihetmi  nhatkaaretm tteodlgtos fe ingtadbigtemp h e n  oc.ee   huardhnr  ,eydth",
            // Random letters
            "QEOTFMBKNIXD",
            // A Brainfuck program in Alphuck, and Baconian: few letters, in runs
            "aceeeeeeeepaeeeeeeeeeeeeecisajiiijeeeeeeejjeeejpisceeeepaeeeeeeeecisajp",
            "AABBB AABAA ABABA ABABA ABBAB BABAA ABBAB BAAAA ABABA AAABB",
            // Hexadecimal, Base64 and JSON
            "4d656574206d6520617420746865206f6c64206c69676874686f757365",
            "TWVldCBtZSBhdCB0aGUgb2xkIGxpZ2h0aG91c2UgYWZ0ZXIgbWlkbmlnaHQ=",
            "{\"greeting\": \"HFNOS BUYTM\"}",
        ] {
            let result = crack(text);
            assert!(!result.success, "{text:?}");
            assert!(result.unencrypted_text.is_none(), "{text:?}");
            assert!(result.key.is_none(), "{text:?}");
        }
    }

    #[test]
    fn is_registered_before_vigenere() {
        let found = crate::filtration_system::get_decoder_by_name("Trithemius");
        assert_eq!(found.components.len(), 1);
        // A long Trithemius ciphertext is a Vigenère one too, and the first one listed wins
        let decoders = crate::filtration_system::get_all_decoders().components;
        let position = |name: &str| decoders.iter().position(|d| d.get_name() == name).unwrap();
        assert!(position("Trithemius") < position("Vigenere"));
    }
}
