//! Cracks the skip cipher, also called the jump cipher or decimation.
//!
//! The ciphertext is every `skip`-th character of the plaintext, counting on from the
//! beginning when the end is reached. `HELLOWORLD` with a skip of 3, starting at the first
//! letter:
//!
//! ```text
//! H E L L O W O R L D H E L L O W O R L D H E L L O W O R L D
//! H . . L . . O . . D . . L . . W . . L . . E . . O . . R . .
//! ```
//!
//! gives `HLODLWLEOR`, and the key `skip=3, start=0`. Every character is read exactly once
//! only if the skip and the length have no common divisor. See
//! <https://www.dcode.fr/skip-cipher>, which counts the start from 1.
//!
//! Neighbours in the plaintext are always the same distance apart in the ciphertext: the
//! inverse of the skip modulo the length, 7 in the example. And another start only rotates
//! the plaintext. So there is no need to try every start with every skip. After cheap checks
//! have turned away text that can't be a transposition of English (see [`ciphertext`]):
//! 1. Every distance is scored by how common the letter pairs that far apart are in English.
//!    `len - 1` is left out, since that is the text backwards, and Reverse decodes it.
//! 2. The best [`SHORTLIST`] are decrypted and ranked by their letter quadgrams.
//! 3. The best [`MAX_CHECKED`] get their start (see [`best_start`]) and go to the checker, if
//!    they are a CTF flag or made of dictionary words.
//!
//! With another start than 0, the answer is a rotation of the plaintext (`WORLDHELLO`) unless
//! capitals or punctuation show where it begins.

use super::crack_results::CrackResult;
use super::interface::{check_string_success, Crack, Decoder};
use super::other_languages::{self, layout, Found};
use super::railfence_decoder::railfence_decoder;
use super::redefence_decoder::{ciphertext, is_made_of_words, NOT_A_LETTER, PAIRS};
use crate::checkers::checker_result::CheckResult;
use crate::checkers::lemmeknow_checker::is_marked_ctf_flag;
use crate::checkers::CheckerTypes;
use crate::storage::ngrams::languages::{Language, PairTable};
use crate::storage::ngrams::quadgram_score;
use gibberish_or_not::Sensitivity;
use log::{debug, trace};
use std::fmt;

/// How many letter pairs of each distance are scored: enough to get the right one into the
/// shortlist, and it keeps the cost of a long text down.
const SCORED_PAIRS: usize = 200;

/// How many of the distances with the best letter pairs are ranked by quadgrams.
const SHORTLIST: usize = 20;

/// Most readings shown to the checker.
const MAX_CHECKED: usize = 3;

/// The skip cipher cracker. Call:
/// `let decoder = Decoder::<SkipDecoder>::new()` to create one,
/// and `decoder.crack(text, &checker)` to crack `text`.
/// ```
/// use ciphey::checkers::{athena::Athena, checker_type::{Check, Checker}, CheckerTypes};
/// use ciphey::decoders::interface::{Crack, Decoder};
/// use ciphey::decoders::skip_decoder::SkipDecoder;
///
/// let decoder = Decoder::<SkipDecoder>::new();
/// let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
///
/// let result = decoder.crack("HLODLWLEOR", &checker);
/// assert!(result.success);
/// assert_eq!(result.unencrypted_text.unwrap()[0], "HELLOWORLD");
/// assert_eq!(result.key.unwrap(), "skip=3, start=0");
/// ```
pub struct SkipDecoder;

impl Crack for Decoder<SkipDecoder> {
    fn new() -> Decoder<SkipDecoder> {
        Decoder {
            name: "Skip",
            description: "The skip cipher (jump cipher, decimation) reads every n-th letter of the text, going round until all of them are read. Tries every skip and start, ranks them by English letter statistics and checks the best few.",
            link: "https://www.dcode.fr/skip-cipher",
            tags: vec!["skip", "decimation", "transposition", "classic", "cipher"],
            popularity: 0.3,
            phantom: std::marker::PhantomData,
        }
    }

    /// On success the plaintext is the only element of `unencrypted_text`, and `key` is
    /// `skip=3, start=0`: how far apart the letters were read, and the position of the first
    /// one, counted from 0.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying the skip cipher with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());
        let solved = ciphertext(text).and_then(|chars| solve(&chars, text, checker));
        if let Some((key, check, plaintext)) = solved {
            debug!("Skip cipher with {key}: {plaintext}");
            results.update_checker(&check);
            results.unencrypted_text = Some(vec![plaintext]);
            results.key = Some(key.to_string());
        } else {
            other_languages::crack(text, checker, &mut results, reading_in, Key::decrypt);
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

/// How a text was enciphered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Key {
    /// How far apart in the plaintext the characters were read.
    skip: usize,
    /// The position in the plaintext, from 0, of the character that was read first.
    start: usize,
}

impl Key {
    /// Undoes the transposition of `chars`.
    fn decrypt(&self, chars: &[char]) -> String {
        let len = chars.len();
        let mut plaintext = vec![' '; len];
        for (i, &c) in chars.iter().enumerate() {
            plaintext[(self.start + i * self.skip) % len] = c;
        }
        plaintext.into_iter().collect()
    }
}

impl fmt::Display for Key {
    /// `skip=3, start=0`
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "skip={}, start={}", self.skip, self.start)
    }
}

/// The first of the [`best_readings`] of `chars` that the checker accepts, with its key and
/// what the checker said. `text` is the ciphertext as it was given.
fn solve(chars: &[char], text: &str, checker: &CheckerTypes) -> Option<(Key, CheckResult, String)> {
    let checker = checker.with_sensitivity(Sensitivity::Low);
    best_readings(chars)
        .into_iter()
        .filter(|(_, reading)| check_string_success(reading, text))
        .filter(|(_, reading)| is_marked_ctf_flag(reading) || is_made_of_words(reading))
        .map(|(key, reading)| (key, checker.check(&reading), reading))
        .find(|(_, check, _)| check.is_identified)
        .filter(|(_, _, reading)| !is_rail_fence(chars, reading))
}

/// The [`MAX_CHECKED`] plaintexts of `chars` that read most like English, best first, with
/// their keys. Each has another skip.
fn best_readings(chars: &[char]) -> Vec<(Key, String)> {
    let mut ranked: Vec<(f64, usize, Vec<char>)> = shortlist(chars, &PAIRS)
        .into_iter()
        .filter_map(|(distance, skip)| {
            let reading: Vec<char> = (0..chars.len())
                .map(|i| chars[i * distance % chars.len()])
                .collect();
            let fitness = quadgram_score(&reading.iter().collect::<String>())?;
            Some((fitness, skip, reading))
        })
        .collect();
    ranked.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    ranked
        .into_iter()
        .take(MAX_CHECKED)
        .map(|(_, skip, mut reading)| {
            let start = best_start(&reading);
            reading.rotate_right(start);
            (Key { skip, start }, reading.into_iter().collect())
        })
        .collect()
}

/// The best reading of `chars` in another language than English. `None` if a rail fence gives a
/// better one, as in [`is_rail_fence`].
fn reading_in(chars: &[char], language: &'static Language) -> Option<Found<Key>> {
    let evidence = |text: &str| language.order_evidence(text) + layout(text);
    // Small skips are the likeliest ones
    let log10_keys = |skip: usize| (4.0 * skip as f64).log10();
    let readings = shortlist(chars, &language.pairs)
        .into_iter()
        .map(|(_, skip)| {
            let key = Key { skip, start: 0 };
            let reading: Vec<char> = key.decrypt(chars).chars().collect();
            let start = best_start(&reading);
            let key = Key { skip, start };
            (evidence(&key.decrypt(chars)), key)
        });
    let (best, key) = readings
        .max_by(|(a, k), (b, l)| (a - log10_keys(k.skip)).total_cmp(&(b - log10_keys(l.skip))))?;
    let ciphertext: String = chars.iter().collect();
    let is_rail_fence =
        (2..10).any(|rails| evidence(&railfence_decoder(&ciphertext, rails, 0)) > best);
    (!is_rail_fence).then_some(Found {
        key,
        log10_keys: log10_keys(key.skip),
        padding: 0,
    })
}

/// The [`SHORTLIST`] distances with the likeliest letter pairs by `table`, each with the skip that
/// puts neighbours in the plaintext that far apart.
fn shortlist(chars: &[char], table: &PairTable) -> Vec<(usize, usize)> {
    let len = chars.len();
    let letters: Vec<usize> = chars.iter().copied().map(pair_index).collect();
    let mut scored: Vec<(f32, usize, usize)> = (2..len - 1)
        .filter_map(|distance| {
            let skip = inverse(distance, len)?;
            let second = letters.iter().cycle().skip(distance);
            let pairs = letters.iter().zip(second).take(SCORED_PAIRS);
            Some((pairs.map(|(&a, &b)| table[a][b]).sum(), distance, skip))
        })
        .collect();
    scored.sort_unstable_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    scored
        .into_iter()
        .take(SHORTLIST)
        .map(|(_, distance, skip)| (distance, skip))
        .collect()
}

/// The index of `c` in a [`PairTable`].
fn pair_index(c: char) -> usize {
    match c.to_ascii_uppercase() {
        letter @ 'A'..='Z' => letter as usize - 'A' as usize,
        _ => NOT_A_LETTER,
    }
}

/// What `value` has to be multiplied by to get 1 modulo `modulus`, or `None` if the two have a
/// common divisor. Euclid's algorithm.
fn inverse(value: usize, modulus: usize) -> Option<usize> {
    let (mut previous, mut remainder) = (modulus as isize, value as isize);
    // What `value` has to be multiplied by to get those two
    let (mut previous_factor, mut factor) = (0, 1);
    while remainder != 0 {
        let quotient = previous / remainder;
        (previous, remainder) = (remainder, previous - quotient * remainder);
        (previous_factor, factor) = (factor, previous_factor - quotient * factor);
    }
    (previous == 1).then(|| previous_factor.rem_euclid(modulus as isize) as usize)
}

/// Where in the plaintext the first character of `reading` belongs. `reading` is the
/// plaintext if the start is 0, as in nearly every skip cipher, and a rotation of it if not.
/// Then the end of the plaintext runs into its beginning somewhere inside, which shows if a
/// letter comes right after a full stop, or a capital right after a small letter. That has
/// to happen only once, and not in a reading that begins or ends like a text already.
fn best_start(reading: &[char]) -> usize {
    let len = reading.len();
    if reading[0].is_uppercase() || ".!?}".contains(reading[len - 1]) {
        return 0;
    }
    let mut seams = (1..len).filter(|&start| {
        // The plaintext begins `start` characters before the end of the reading
        let (last, first) = (reading[len - start - 1], reading[len - start]);
        ".!?".contains(last) && first.is_alphabetic() || last.is_lowercase() && first.is_uppercase()
    });
    match (seams.next(), seams.next()) {
        (Some(start), None) => start,
        _ => 0,
    }
}

/// Whether a rail fence turns `chars` into better English than `reading`. A short rail fence
/// can have a skip reading that passes for English (`TOMTHISMEN` for `THISMOMENT`), and
/// rail fences are far more common.
fn is_rail_fence(chars: &[char], reading: &str) -> bool {
    let ciphertext: String = chars.iter().collect();
    let fitness = quadgram_score(reading);
    (2..10).any(|rails| quadgram_score(&railfence_decoder(&ciphertext, rails, 0)) > fitness)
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

    /// Every `skip`-th character of `plaintext`, from `start` on.
    fn encrypt(plaintext: &str, skip: usize, start: usize) -> String {
        let chars: Vec<char> = plaintext.chars().collect();
        (0..chars.len())
            .map(|i| chars[(start + i * skip) % chars.len()])
            .collect()
    }

    /// `crack` with the Athena checker.
    fn crack(text: &str) -> CrackResult {
        let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<SkipDecoder>::new().crack(text, &checker)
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
        assert_eq!(encrypt("HELLOWORLD", 3, 0), "HLODLWLEOR");
        assert_cracks("HLODLWLEOR", "HELLOWORLD", "skip=3, start=0");
        assert_cracks("HLODLWLEOR\n", "HELLOWORLD", "skip=3, start=0");
    }

    #[test]
    fn reads_the_dcode_example() {
        // https://www.dcode.fr/skip-cipher: too short for `crack`
        let key = Key { skip: 3, start: 0 };
        let chars: Vec<char> = "DDCEO".chars().collect();
        assert!(best_readings(&chars).contains(&(key, "DCODE".to_string())));
    }

    #[test]
    fn cracks_every_skip() {
        // All but 1 and 83, the text itself and the text backwards
        for skip in (2..83).filter(|&skip| inverse(skip, 84).is_some()) {
            for start in [0, 5, 83] {
                assert_cracks(
                    &encrypt(LIGHTHOUSE, skip, start),
                    LIGHTHOUSE,
                    &format!("skip={skip}, start={start}"),
                );
            }
        }
    }

    #[test]
    fn cracks_groups_of_five() {
        // WEAREDISCOVEREDFLEEATONCE with a skip of 7
        assert_cracks(
            "WSDOR VEEIE TAOLC DRAEC FNEEE",
            "WEAREDISCOVEREDFLEEATONCE",
            "skip=7, start=0",
        );
    }

    #[test]
    fn cracks_flags() {
        for flag in [
            "picoCTF{skip_every_other_letter_until_done}",
            "flag{skipCiphersAreFun}",
        ] {
            assert_cracks(&encrypt(flag, 5, 0), flag, "skip=5, start=0");
        }
    }

    #[test]
    fn cracks_accented_letters() {
        let plaintext = "They met at the café in the old town after the last train had left";
        assert_cracks(&encrypt(plaintext, 5, 0), plaintext, "skip=5, start=0");
    }

    #[test]
    fn plain_letters_dont_show_another_start() {
        assert_cracks(
            &encrypt("HELLOWORLD", 7, 5),
            "WORLDHELLO",
            "skip=7, start=0",
        );
    }

    #[test]
    fn leaves_rail_fences_to_the_rail_fence_decoder() {
        // THISMOMENT on 4 rails
        let chars: Vec<char> = "TMHOEIMNST".chars().collect();
        assert_eq!(best_readings(&chars)[0].1, "TOMTHISMEN");
        assert!(is_rail_fence(&chars, "TOMTHISMEN"));
        assert!(crack("TMHOEIMNST").unencrypted_text.is_none());
    }

    #[test]
    fn rejects_other_text() {
        let backwards: String = LIGHTHOUSE.chars().rev().collect();
        for text in [
            "",
            "😂",
            "😂😂😂😂😂😂😂😂😂😂😂😂😂😂😂😂",
            "hello world",
            LIGHTHOUSE,
            &backwards,
            // Every reading is the text itself
            "EEEEEEEEEEEEEEEEEEEEEEEE",
            // Two letters of the example swapped
            "LHODLWLEOR",
            // Hexadecimal, Base64 and ROT13
            "4d656574206d6520617420746865206f6c64206c69676874686f757365",
            "TWVldCBtZSBhdCB0aGUgb2xkIGxpZ2h0aG91c2UgYWZ0ZXIgbWlkbmlnaHQ=",
            "JREWNERQVFPBIRERQSYRRNGBAPR",
            // Redefence with rails 3-1-2, and the letters of LIGHTHOUSE in columns 4-1-6-3-7-2-5
            "AIVDENWECRLTEERDSOEEFEAOC",
            "TEHADNTHDMTLURHIAYRELHTIBEKTEHGEIAGTNHADOEGRMEOETISMTNPACMOTFNDHEA",
        ] {
            let result = crack(text);
            assert!(!result.success, "{text:?}");
            assert!(result.unencrypted_text.is_none(), "{text:?}");
            assert!(result.key.is_none(), "{text:?}");
        }
    }

    #[test]
    fn inverses_undo_a_multiplication() {
        for modulus in 2..60 {
            for value in 1..modulus {
                let expected = (1..modulus).find(|x| x * value % modulus == 1);
                assert_eq!(inverse(value, modulus), expected, "{value} mod {modulus}");
            }
        }
    }

    #[test]
    fn is_registered_before_vigenere() {
        let found = crate::filtration_system::get_decoder_by_name("Skip").components;
        assert_eq!(found.len(), 1);
        assert!(!found[0].get_tags().contains(&"decoder"));
        // Vigenère turns transpositions without spaces into junk that reads like English
        let decoders = crate::filtration_system::get_all_decoders().components;
        let names: Vec<&str> = decoders.iter().map(|decoder| decoder.get_name()).collect();
        let order = ["Route Transposition", "Skip", "Redefence", "Vigenere"]
            .map(|name| names.iter().position(|found| *found == name).unwrap());
        assert!(order.is_sorted(), "{order:?}");
    }
}
