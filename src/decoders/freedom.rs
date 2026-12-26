//! How freely each decoder can turn a string that says nothing into one that passes the
//! plaintext checks.
//!
//! Text without a plaintext (random letters, digits, keyboard mash) still gets answers from a
//! search that goes deep enough: `rot47 → Affine`, `railfence → Null cipher`, `Reverse →
//! Keyboard layout → Vigenere`. Each step that isn't [`Freedom::Fixed`] multiplies the readings
//! the checkers see, until one of them passes by chance. So the search counts these free steps,
//! and unless a crib or a wordlist accepted the answer:
//!
//! * with one free step, the checkers decide, but the answer must also
//!   [outweigh chance](outweighs_chance): text without spaces, and what the decoders found that
//!   made most of the junk with one step alone;
//! * with two, both must be transforms that people stack, such as ROT13 and Reverse, or a
//!   Reverse and then a cracker that is allowed [after one](AFTER_REVERSAL). The answer must have
//!   more [evidence](super::evidence) than the number of readings explains, or be
//!   [convincing by its words](outweighs_readings);
//! * other paths are [`too_free`] and aren't searched. That also ends the search of an input
//!   without a plaintext in about a second instead of at the timeout.
//!
//! `docs/benchmark-e2e.md` has the numbers.
//!
//! One step doesn't count: reversing the text right after a key-fitting step, as the last
//! step. "XOR with a repeating key, then reverse" is a real layering: the XOR cracker fits its
//! key by letter frequencies, which reversed English has too, and reversing then adds one
//! reading.

use super::baconian_decoder::reads_letter_case;
use super::crack_results::CrackResult;
use super::evidence::evidence;
use super::other_languages::another_language;
use super::{hill_decoder, periodic_key, t9_decoder};
use crate::checkers::crib::Stakes;
use crate::checkers::english::{identify, is_convincing, is_word};
use crate::checkers::lemmeknow_checker::{is_ctf_flag, is_marked_ctf_flag};
use gibberish_or_not::{Lang, Sensitivity};
use std::collections::HashSet;

/// How a decoder can turn text that says nothing into text that passes the checks.
///
/// The search also takes words too short for the checkers (`dog`) behind [`Freedom::Fixed`]
/// steps alone, if it finds nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freedom {
    /// Its output is fixed by its input, and most inputs aren't valid: Base64, hex, and
    /// other encodings.
    Fixed,
    /// It applies to any text and has a few readings of it, one of which may happen to
    /// pass: Reverse, ROT47, the Caesar shifts, the rail fence.
    Transform,
    /// It picks, out of a huge number of keys, the one whose output looks most like
    /// English: Vigenère, the Null cipher, XOR with a repeating key.
    Fitting,
}

/// The decoders that are [`Freedom::Transform`]s.
pub const TRANSFORMS: &[&str] = &[
    "caesar",
    "rot47",
    "atbash",
    "Reverse",
    "railfence",
    "Keyboard shift",
    "Keyboard layout",
    "ASCII shift",
    "Affine",
    "rot18",
    "Leetspeak",
    "Route Transposition",
    "Pollux",
    "Reverse each word",
    "Trithemius",
    "Skip",
    "Bitwise rotate / NOT",
    "Burrows-Wheeler Transform",
];

/// The decoders that are [`Freedom::Fitting`] crackers.
pub const FITTING: &[&str] = &[
    "Vigenere",
    "Vigenere Autokey",
    "Beaufort",
    "Hill",
    "Null cipher",
    "Word search",
    "simplesubstitution",
    "Monoalphabetic Substitution",
    "Repeating-key XOR",
    "Single-byte XOR",
    "Playfair",
    "T9",
    "Multi-tap",
    "Polybius Square",
    "Porta",
    "Bifid",
    "Trifid",
    "Two-square",
    "Four-square",
    "Nihilist Substitution",
    "Fractionated Morse",
    "Columnar Transposition",
    "Double Transposition",
    "Redefence",
    "Morbit",
    "Soundex",
    "ADFGX / ADFGVX",
];

/// How much freedom the decoder called `name` has, see [`Freedom`].
pub fn freedom(name: &str) -> Freedom {
    if TRANSFORMS.contains(&name) {
        Freedom::Transform
    } else if FITTING.contains(&name) {
        Freedom::Fitting
    } else {
        Freedom::Fixed
    }
}

/// The steps of a path of `decoders` (by name) that count as free, with their freedom:
/// those that aren't [`Freedom::Fixed`], less a final Reverse right after a key-fitting
/// step (see the [module docs](self)). The search's rule and an answer's confidence both
/// count these.
pub fn counted_free_steps<'s, 'a: 's>(
    decoders: &'s [&'a str],
) -> impl Iterator<Item = (&'a str, Freedom)> + 's {
    let exempt = match decoders {
        [.., fitted, "Reverse"] => freedom(fitted) == Freedom::Fitting,
        _ => false,
    };
    let counted = decoders.len() - usize::from(exempt);
    decoders[..counted]
        .iter()
        .map(|&name| (name, freedom(name)))
        .filter(|&(_, freedom)| freedom != Freedom::Fixed)
}

/// The [`TRANSFORMS`] people stack on each other. They are cheap to try, too: the search runs
/// them on every text behind one other transform.
const STACKED: &[&str] = &[
    "caesar",
    "rot47",
    "rot18",
    "atbash",
    "Reverse",
    "Reverse each word",
    "railfence",
];

/// The [`TRANSFORMS`] with a single reading that a cracker can't undo itself, as it does
/// Caesar's.
const REVERSALS: &[&str] = &["Reverse", "Reverse each word"];

/// The crackers that may follow one of the [`REVERSALS`], which only doubles the readings, so what
/// they find is as good as without it. The other order needs no search of its own: reversing a
/// text and changing its letters can be undone in either order, and only the text that is the
/// right way round looks like English to a cracker.
const AFTER_REVERSAL: &[&str] = &["Affine", "Beaufort", "Vigenere", SINGLE_BYTE_XOR];

/// The cracker of XOR with one byte.
const SINGLE_BYTE_XOR: &str = "Single-byte XOR";

/// log10 of how many keys it has.
fn log10_bytes() -> f64 {
    255f64.log10()
}

/// The cracker of simple substitutions, the ones of Caesar and Affine among them.
///
/// It only answers if the plaintext is so much likelier in English than by chance that the number of
/// its keys is no explanation, by a better model of English than [`evidence`] has: see
/// [`substitution_key`](super::substitution_key).
pub(crate) const SUBSTITUTION: &str = "Monoalphabetic Substitution";

/// What it leaves open is which of the keys is right that differ in two letters.
const SUBSTITUTIONS_LEFT: f64 = 325.0;

/// Whether a path of `decoders` (by name) is too free to follow: two or more steps count as
/// free (see [`counted_free_steps`]), except two [`STACKED`] transforms, or one of the
/// [`REVERSALS`] and a cracker that may be [after it](AFTER_REVERSAL), with the second one last.
///
/// A path that is too free stays too free, whatever follows, so the search doesn't extend it.
pub fn too_free(decoders: &[&str]) -> bool {
    let free: Vec<&str> = counted_free_steps(decoders).map(|(name, _)| name).collect();
    match free.as_slice() {
        [] | [_] => false,
        [first, second] => {
            let allowed = STACKED.contains(first) && STACKED.contains(second)
                || REVERSALS.contains(first) && AFTER_REVERSAL.contains(second);
            !allowed || decoders.last() != Some(second)
        }
        _ => true,
    }
}

/// The least [`evidence`] for what the decoders that hide a message in a text find, the Null cipher
/// and Baconian in the letter case of a text.
const MIN_HIDDEN_EVIDENCE: f64 = 2.0;

/// The least [`t9_decoder::evidence`] for a sentence. Of 200,000 random strings of 16 digits the
/// decoder reads 1.0% as English and 0.02% have this much; of phrases of two words 95% have it, of
/// three or more 99%.
const MIN_T9_EVIDENCE: f64 = 1.25;

/// Behind two free steps, the least [`evidence`] once the number of readings is taken off.
///
/// With 3, none of 390 inputs without a plaintext had an answer that needed it, and with 2 one did.
/// Held-out sentences of 40 to 80 letters behind a reversal and Affine all had 9 or more left.
/// Beaufort has many more keys, and there the one with the least had 2.4.
const MARGIN: f64 = 3.0;

/// The [`evidence`] of a CTF flag with a flag word in it, see [`margin_over_choices`].
const FLAG_EVIDENCE: f64 = 8.0;

/// The crackers of transpositions, which look for other languages than English as well.
const TRANSPOSITIONS: &[&str] = &[
    "railfence",
    "Route Transposition",
    "Skip",
    "Columnar Transposition",
    "Double Transposition",
    "Redefence",
];

/// Text without spaces needs [`evidence`] from this many letters on, see [`outweighs_chance`].
/// The English checker takes nothing shorter but single words, which it looks up.
const MIN_LETTERS_FOR_EVIDENCE: usize = 6;

/// log10 of how many readings of its input the decoder of `step` chose this one from, 0 if that
/// isn't known here.
fn log10_readings(step: &CrackResult) -> f64 {
    let key = step.key.as_deref().unwrap_or_default();
    match step.decoder {
        "caesar" => 25f64.log10(),
        "railfence" => 72f64.log10(),
        "rot47" => 93f64.log10(),
        "Affine" => 285f64.log10(),
        "Hill" => hill_decoder::log10_keys(key),
        "Beaufort" | "Vigenere" | "Vigenere Autokey" => periodic_key::log10_keys::<26>(key.len()),
        SUBSTITUTION => {
            // Alphabets that only differ in letters that the text doesn't have give the same reading
            let letters = step.encrypted_text.bytes().filter(u8::is_ascii_alphabetic);
            let different: HashSet<u8> = letters.map(|b| b.to_ascii_lowercase()).collect();
            (27 - different.len()..=26)
                .map(|n| (n as f64).log10())
                .sum()
        }
        _ => 0.0,
    }
}

/// Whether the plaintext `text`, behind the only free step of `path` or none, is more than what the
/// decoders find in text that says nothing. The English checker had accepted it, but it takes some
/// junk, and these show it so many readings that some pass:
///
/// * **Text without spaces**, with any free step. The checker only has its letters to go by, and
///   accepts sentences written backwards (`noitisopporehrofootnosaerrehtonasawereht`) and pieces of
///   sentences from a wrong rail fence. They have less evidence than there are keys. Of 599
///   sentences of 40 to 80 letters behind Affine, Caesar, Atbash, Beaufort and Vigenère all had
///   more. The substitution cracker asks for more [itself](SUBSTITUTION).
/// * **Hill** tries 157,248 keys of 2×2. Of random strings of 20 letters 5% had one that made
///   English of them (`WRONSOTOWEHAWGHETHEF`), and 1 in 6,000 with this rule, which loses 5% of
///   the plaintexts of 20 letters and under 1% from 30 on.
/// * **Null cipher** picks a few letters out of a text by 26 rules. Splitting into words isn't
///   enough: `YTIETINTAR` is `TIE TIN TAR` and two letters. Of 12,000 texts without a message 68 had
///   one, and 8 with this rule, which loses 1% of the messages.
/// * **Baconian** in the letter case of a cover text reads any text whose case changes often,
///   as ROT47's other shifts make it. If there is a free step too, it has to be like the Null
///   cipher.
/// * **T9** reads most short runs of digits as a word (`496 a us won by`).
///
/// There is evidence for English only. The crackers of [`TRANSPOSITIONS`] ask for their own when they
/// find [another language](super::other_languages).
pub(crate) fn outweighs_chance(path: &[CrackResult], text: &str) -> bool {
    let decoders: Vec<&str> = path.iter().map(|step| step.decoder).collect();
    let has_free_step = counted_free_steps(&decoders).next().is_some();
    let is_unspaced = has_free_step && is_unspaced_sentence(text);
    path.iter().all(|step| match step.decoder {
        "Null cipher" => evidence(text) >= MIN_HIDDEN_EVIDENCE,
        "Baconian" if has_free_step && reads_letter_case(step.key.as_deref().unwrap_or("")) => {
            evidence(text) >= MIN_HIDDEN_EVIDENCE
        }
        "T9" => step
            .unencrypted_text
            .iter()
            .flatten()
            .next()
            .is_none_or(|sentence| {
                t9_decoder::evidence(&step.encrypted_text, sentence) >= MIN_T9_EVIDENCE
            }),
        SUBSTITUTION => true,
        name if TRANSPOSITIONS.contains(&name) && another_language(text).is_some() => true,
        name if name == "Hill" || is_unspaced && freedom(name) != Freedom::Fixed => {
            evidence(text) >= log10_readings(step)
        }
        _ => true,
    })
}

/// Whether `text` is long enough for a sentence and has no spaces between its words. Other
/// languages don't count: there is no evidence for them.
fn is_unspaced_sentence(text: &str) -> bool {
    let text = text.trim();
    let letters = text.chars().filter(|c| c.is_alphabetic()).count();
    letters >= MIN_LETTERS_FOR_EVIDENCE
        && !text.contains(char::is_whitespace)
        && !is_word(&text.to_lowercase())
        && identify(text, Sensitivity::Medium).is_none_or(|language| language == Lang::En)
}

/// Whether the plaintext `text`, behind the two free steps of `path`, is more than the number of
/// readings of the input explains. The English checker had accepted it.
///
/// Its [`evidence`] has to outweigh that number by [`MARGIN`]. A name or a typing mistake doesn't
/// hurt it much: `whatarethenamesofkiryuschikcenandichibanscrawfish` has 8.5, and 5.5 is enough
/// behind Reverse and Affine.
///
/// A short text can't have that much. Behind the steps with few readings, the [`STACKED`] ones, and
/// behind Vigenère, whose cracker asks for evidence itself, known words will do too
/// ([`is_convincing`]).
///
/// A CTF flag has few letters that say anything (`AXO-{CIPHER_TITAN}` has 0.2). Behind Caesar or
/// Vigenère its shape is no evidence, because they leave the braces where they are. XOR changes
/// them like every other byte, so what the flag checker takes is a flag: of 5 million random
/// strings of small letters a key made one of 107, and of random bytes none.
pub(crate) fn outweighs_readings(path: &[CrackResult], text: &str) -> bool {
    let is_xored = |step: &CrackResult| step.decoder == SINGLE_BYTE_XOR;
    if path.last().is_some_and(is_xored) && is_ctf_flag(text) {
        return true;
    }
    // Not in `log10_readings`, which would ask more of XOR by itself: `helloworld` might not do
    let keys = |step| {
        if is_xored(step) {
            log10_bytes()
        } else {
            log10_readings(step)
        }
    };
    let readings: f64 = path.iter().map(keys).sum();
    if evidence(text) >= readings + MARGIN {
        return true;
    }
    let words_will_do = path.iter().all(|step| {
        freedom(step.decoder) == Freedom::Fixed
            || STACKED.contains(&step.decoder)
            || step.decoder == "Vigenere"
    });
    words_will_do && is_convincing(text) && (!is_unspaced_sentence(text) || evidence(text) >= 0.0)
}

/// How many letters the key of a step has that doesn't say which it was.
const USUAL_KEYWORD: usize = 6;

/// log10 of how many keys the decoder of `step` tried on the way to this one, for the deep pass.
///
/// The crackers that look for a keyed square or alphabet have a bar of their own for the ones that
/// are no keyword, so what counts is how many keywords they try, 12,000.
///
/// Some keys are much likelier than others, and only the evidence would decide between a reading and
/// the same one with a few letters moved from its end to its start: a rail fence starts on the top
/// rail unless somebody chose another offset, and a skip is a small number.
fn log10_choices(step: &CrackResult) -> f64 {
    let key = step.key.as_deref().unwrap_or_default();
    match step.decoder {
        "railfence" if key.ends_with("offset=0") => 8f64.log10(),
        "railfence" if key.contains("offset=") => 72f64.log10() + 3.0,
        "Skip" => {
            let skip = key
                .strip_prefix("skip=")
                .and_then(|key| key.split(',').next());
            skip.and_then(|skip| skip.parse::<f64>().ok())
                .map_or(2.0, |skip| (4.0 * skip).log10())
        }
        "Vigenere" | "Vigenere Autokey" | "Beaufort" | "Porta" => {
            let letters = match key.bytes().filter(u8::is_ascii_alphabetic).count() {
                0 => USUAL_KEYWORD,
                letters => letters,
            };
            if step.decoder == "Porta" {
                periodic_key::log10_keys::<13>(letters)
            } else {
                periodic_key::log10_keys::<26>(letters)
            }
        }
        "Columnar Transposition" | "Double Transposition" => key
            .split("columns=")
            .skip(1)
            .filter_map(|rest| rest.split(',').next()?.parse::<u32>().ok())
            .map(|columns| (1..=columns).map(|n| f64::from(n).log10()).sum::<f64>())
            .sum(),
        SUBSTITUTION => SUBSTITUTIONS_LEFT.log10(),
        "Redefence" => 34_404f64.log10(),
        "Route Transposition" => 150f64.log10(),
        "Trithemius" => 1_300f64.log10(),
        SINGLE_BYTE_XOR | "ASCII shift" => log10_bytes(),
        "Repeating-key XOR" => {
            let bytes = key
                .strip_prefix("0x")
                .map_or(key.len(), |hex| hex.len() / 2);
            log10_bytes() * bytes as f64
        }
        "Playfair"
        | "Bifid"
        | "Trifid"
        | "Nihilist Substitution"
        | "Fractionated Morse"
        | "ADFGX / ADFGVX"
        | "Morbit" => 12_000f64.log10(),
        "Two-square" | "Four-square" => 2.0 * 12_000f64.log10(),
        "Polybius Square" | "Pollux" | "Keyboard shift" | "Keyboard layout" => 1.0,
        _ => log10_readings(step),
    }
}

/// About how many texts the decoder called `name` shows a crib, as a power of ten. Most crackers
/// check every key or the best of each length then.
fn log10_shown(name: &str) -> f64 {
    match name {
        "caesar" => 25f64.log10(),
        "railfence" => 72f64.log10(),
        "rot47" => 93f64.log10(),
        "Affine" => 285f64.log10(),
        "Route Transposition" => 150f64.log10(),
        "ASCII shift" | SINGLE_BYTE_XOR => log10_bytes(),
        _ => match freedom(name) {
            Freedom::Fixed => 0.0,
            Freedom::Transform => 1.0,
            Freedom::Fitting => 2.0,
        },
    }
}

/// How many decoders of its kind the one called `name` stands for in [`stakes`], as a power of ten:
/// each of them could have led to a match as well.
fn log10_others(name: &str) -> f64 {
    if freedom(name) == Freedom::Fixed {
        0.7
    } else {
        1.0
    }
}

/// How many texts a crib was shown on paths like `path`, the steps so far, and then `next`, a decoder
/// that runs now.
pub(crate) fn stakes(path: &[CrackResult], next: Option<&str>) -> Stakes {
    let names = || path.iter().map(|step| step.decoder).chain(next);
    let others: f64 = names().map(log10_others).sum();
    Stakes {
        shown: others + names().map(log10_shown).sum::<f64>(),
        keys: others + path.iter().map(log10_choices).sum::<f64>() + next.map_or(0.0, log10_shown),
        is_fitted: names().any(|name| freedom(name) == Freedom::Fitting && name != SINGLE_BYTE_XOR),
        ..Stakes::default()
    }
}

/// How much more [`evidence`] the plaintext `text` has than there were keys to choose from on the
/// way to it, as a power of ten. The deep pass goes by this.
///
/// A CTF flag with a flag word in front of its braces is evidence by itself: about as likely as one
/// in 10^8 by chance, however few of its letters are English.
pub(crate) fn margin_over_choices(path: &[CrackResult], text: &str) -> f64 {
    let choices: f64 = path.iter().map(log10_choices).sum();
    let evidence = if is_marked_ctf_flag(text) {
        evidence(text).max(FLAG_EVIDENCE)
    } else {
        evidence(text)
    };
    evidence - choices
}

/// The same for a plaintext in another language than English at the end of a transposition. `None`
/// for any other.
pub(crate) fn margin_in_another_language(path: &[CrackResult], text: &str) -> Option<f64> {
    let last = path.last()?;
    if !TRANSPOSITIONS.contains(&last.decoder) {
        return None;
    }
    let (_, evidence) = another_language(text)?;
    // The numbers of columns, and the pairs of them with the outer orders that were tried, which
    // aren't in `log10_choices`
    let unlisted = match last.decoder {
        "Columnar Transposition" => 1.0,
        "Double Transposition" => 3.5,
        _ => 0.0,
    };
    Some(evidence - unlisted - path.iter().map(log10_choices).sum::<f64>())
}

/// [`log10_readings`], or about how many there are if that doesn't know the decoder of `step`: a
/// few for a transform, and for a cracker 26!, the number of alphabets. It is for texts that no
/// checker accepted, where a guess that is too high does no harm.
pub(crate) fn log10_keys(step: &CrackResult) -> f64 {
    let known = log10_readings(step);
    match freedom(step.decoder) {
        _ if step.decoder == SUBSTITUTION => SUBSTITUTIONS_LEFT.log10(),
        _ if known > 0.0 => known,
        Freedom::Fixed => 0.0,
        Freedom::Transform => 1.2,
        Freedom::Fitting => 26.6,
    }
}

/// Whether every step after a path of `decoders` (by name) would make it [`too_free`], or can't lead
/// anywhere: the substitution cracker's guesses are the likeliest plaintexts, not another cipher.
pub fn is_dead_end(decoders: &[&str]) -> bool {
    // An encoding is the least free step there is
    decoders.last() == Some(&SUBSTITUTION) || too_free(&[decoders, &["Base64"]].concat())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoders::api::list_decoders;

    #[test]
    fn every_listed_name_is_a_decoder() {
        // A renamed decoder would silently become Fixed
        let names: Vec<&str> = list_decoders().iter().map(|info| info.name).collect();
        for &name in TRANSFORMS.iter().chain(FITTING) {
            assert!(names.contains(&name), "{name} isn't a decoder: {names:?}");
            assert_ne!(freedom(name), Freedom::Fixed);
        }
        assert_eq!(freedom("Base64"), Freedom::Fixed);
    }

    #[test]
    fn every_cipher_has_a_freedom() {
        // A new cipher that nobody sorted would count as an encoding, and its answers to text
        // that says nothing would get through
        const CIPHER_TAGS: &[&str] = &[
            "cipher",
            "classic",
            "classical",
            "crypto",
            "cryptogram",
            "decryption",
            "reciprocal",
            "transposition",
        ];
        // They only read text in symbols of their own, which has one reading
        const ENCODINGS: &[&str] = &["Baconian", "ROT8000", "Upside-down Text"];
        for info in list_decoders() {
            let is_cipher = info.tags.iter().any(|tag| CIPHER_TAGS.contains(tag));
            if is_cipher && !ENCODINGS.contains(&info.name) {
                assert_ne!(
                    freedom(info.name),
                    Freedom::Fixed,
                    "add {} to TRANSFORMS or FITTING",
                    info.name
                );
            }
        }
    }

    /// A step of the decoder `name` that made `output` of `input` with `key`.
    fn step(name: &'static str, input: &str, output: &str, key: &str) -> CrackResult {
        let mut step = CrackResult::new(&crate::Decoder::default(), input.to_string());
        step.decoder = name;
        step.unencrypted_text = Some(vec![output.to_string()]);
        step.key = Some(key.to_string());
        step
    }

    #[test]
    fn the_deep_pass_weighs_evidence_against_the_keys() {
        let text = "maybeevenifyouhaventbeenthereforalongtime";
        let margin = |steps: &[(&'static str, &str)], text: &str| {
            let path: Vec<CrackResult> = steps
                .iter()
                .map(|(name, key)| step(name, "", text, key))
                .collect();
            margin_over_choices(&path, text)
        };
        let affine = [("railfence", "rails=5, offset=0"), ("Affine", "a=15, b=4")];
        let vigenere = [("railfence", "rails=5, offset=0"), ("Vigenere", "SECRET")];
        let long_key = [
            ("railfence", "rails=5, offset=0"),
            ("Vigenere", "SECRETSECRET"),
        ];
        assert!(margin(&affine, text) > margin(&vigenere, text));
        assert!(margin(&vigenere, text) > margin(&long_key, text) + 8.0);
        assert!(margin(&affine, text) > 10.0, "{}", margin(&affine, text));
        // What the crackers make of random letters, which the English checker accepts
        for junk in [
            "heepmonlareatissatlicklebreshoabyenalmfrnofe",
            "raythecraiflydangmerwedslemp",
        ] {
            let margin = margin(&[("Vigenere", "ADOWZEA"), ("railfence", "")], junk);
            assert!(margin < 0.0, "{junk} {margin}");
        }
        // The columns of a transposition can be in any order
        let columns = |key| margin(&[("Reverse", ""), ("Columnar Transposition", key)], text);
        assert!(
            columns("columns=3, order=2-1-3") > columns("columns=8, order=1-2-3-4-5-6-7-8") + 3.0
        );
        // Few letters, but the format is evidence
        let flag = margin(&[("Reverse", ""), ("Skip", "5")], "flag{x9_k2_z7}");
        assert!(flag > 5.0, "{flag}");
    }

    #[test]
    fn hill_needs_more_evidence_than_it_has_keys() {
        let passes = |key, text: &str| outweighs_chance(&[step("Hill", "", text, key)], text);
        let key = "[[3,3],[2,5]]";
        // From #1256: random letters, the last of them in Morse code
        assert!(!passes(key, "WRONSOTOWEHAWGHETHEF"));
        assert!(!passes(key, "nmondenwilitaclacioo"));
        assert!(!passes(key, "GUNWANCHEGOSOURACEWNWISH"));
        // A CTF flag and #1011's example
        assert!(passes(key, "hiTHEREwelcomeTOlinearALGEBRAZ"));
        assert!(passes(key, "SHORTMESSAGEFORHILLX"));
        // There are ten million times as many 3×3 keys
        let text = "SHORTMESSAGEFORHILLXX";
        assert!(!passes("[[6,24,1],[13,16,10],[20,17,15]]", text));
        assert!(passes(key, text));
    }

    #[test]
    fn hidden_messages_need_evidence() {
        let null = |text: &str| outweighs_chance(&[step("Null cipher", "", text, "")], text);
        // From #1256
        assert!(!null("LONEHEEYER"));
        assert!(!null("YTIETINTAR"));
        assert!(null("HELLOWORLD"));
        assert!(null("MEETATDAWN"));

        let baconian = |first, text: &str, key| {
            outweighs_chance(
                &[step(first, "", "", ""), step("Baconian", "", text, key)],
                text,
            )
        };
        let case = "standard, lowercase=A uppercase=B";
        assert!(!baconian("rot47", "FLUB", case));
        assert!(!baconian("rot47", "CKNERLATITHDUGA", case));
        assert!(baconian("Reverse", "MEETATDAWN", case));
        // Without a free step the checker decides, and so it does for two symbols in groups of 5
        assert!(baconian("Base64", "FLUB", case));
        assert!(baconian("Reverse", "FLUB", "standard, A=A B=B"));
    }

    #[test]
    fn unspaced_sentences_need_more_evidence_than_there_are_keys() {
        let passes = |decoder, text: &str| outweighs_chance(&[step(decoder, "", text, "")], text);
        // Both are English to the checker
        assert!(passes("Affine", "therewasanotherreasontooforheropposition"));
        let backwards = "noitisopporehrofootnosaerrehtonasawereht";
        assert!(!passes("Affine", backwards));
        assert!(!passes("atbash", backwards));
        assert!(!passes(
            "railfence",
            "toseherefobersteetelthoryfnldoteaidwhaerinrdgamrff"
        ));
        // Without a free step nobody could have made it up
        assert!(passes("Base64", backwards));
        // The checker looks words up, and needs no help with spaces
        assert!(passes("caesar", "mississippi"));
        assert!(passes("caesar", "kiryu"));
        assert!(passes(
            "caesar",
            "noitisoppo rehrofootnosaer rehtona sawereht"
        ));
    }

    #[test]
    fn two_free_steps_need_evidence_for_their_readings() {
        let passes = |decoders: [&'static str; 2], key, text: &str| {
            let steps = [
                step(decoders[0], "", "", ""),
                step(decoders[1], "", text, key),
            ];
            outweighs_readings(&steps, text)
        };
        let names = "whatarethenamesofkiryuschikcenandichibanscrawfish";
        assert!(passes(["Reverse", "Affine"], "a=25, b=6", names));
        assert!(passes(["Reverse", "caesar"], "20", names));
        assert!(passes(["Reverse", "atbash"], "", names));
        // A longer key needs more: 10^1.3 key lengths and 26 shifts for each letter
        let sentence = "therewasanotherreasontooforheropposition";
        assert!(passes(["Reverse", "Beaufort"], "SECRET", sentence));
        assert!(!passes(
            ["Reverse", "Beaufort"],
            "SECRETSECRETSECRET",
            sentence
        ));

        // Short texts can't have that much, so their words count behind steps with few readings
        assert!(passes(["Reverse", "caesar"], "3", "glad he dines"));
        assert!(passes(["Reverse", "Vigenere"], "KEY", "glad he dines"));
        assert!(!passes(["Reverse", "Affine"], "a=3, b=1", "glad he dines"));
        // but not for text that is likelier by chance
        assert!(!passes(["Reverse", "caesar"], "3", "tententententententen"));
        // From an input without a plaintext: shuffled letters behind ROT47
        assert!(!passes(
            ["caesar", "rot47"],
            "",
            "TTHE LE D TINTS AS=ANGE T=ANTS;CAR ERERITSE THEDFANGED ASSE" // codespell:ignore
        ));
    }

    #[test]
    fn xor_behind_a_reversal_needs_evidence_or_a_flag() {
        let passes = |last: &'static str, text: &str| {
            let path = [step("Reverse", "", "", ""), step(last, "", text, "0x21")];
            outweighs_readings(&path, text)
        };
        // Its letters say nothing, but XOR doesn't leave braces where they are, as Affine does
        for flag in [
            "AXO-{CIPHER_TITAN}",
            "SEKAI{y0u_f0und_m3}",
            "flag{7e1b9e3a}",
        ] {
            assert!(passes("Single-byte XOR", flag), "{flag}");
            assert!(!passes("Affine", flag), "{flag}");
        }
        // Contents that aren't words, and no flag word in front
        assert!(!passes("Single-byte XOR", "zw{~|~vw|}"));
        assert!(passes(
            "Single-byte XOR",
            "Cooking MC's like a pound of bacon"
        ));
        // Words by chance, with one of 255 keys
        assert!(!passes("Single-byte XOR", "glad he dines"));
        assert!(!passes("Single-byte XOR", "ananananananananan"));
    }

    #[test]
    fn t9_needs_evidence() {
        let passes = |digits: &str, sentence: &str| {
            outweighs_chance(&[step("T9", digits, sentence, "")], sentence)
        };
        // From #1256: a card number
        assert!(!passes("4961120871966029", "496 a us won by"));
        assert!(passes("43556 96753", "hello world"));
        assert!(passes("43556", "hello"));
        assert!(passes("93 273 843 242674667", "we are the 242674667"));
        // What was found has to be evidence, not what later steps made of it
        let path = [
            step("T9", "4961120871966029", "496 a us won by", ""),
            step("Reverse", "", "", ""),
        ];
        assert!(!outweighs_chance(&path, "yb now su a 694"));
    }

    #[test]
    fn a_final_reverse_after_a_fitting_step_is_not_counted() {
        assert!(!too_free(&["Vigenere", "Reverse"]));
        assert!(too_free(&["Reverse", "Porta"]));
        assert!(too_free(&["Reverse", "Vigenere", "Reverse"]));
        assert!(too_free(&["Vigenere", "Reverse", "Base64"]));
        let counted: Vec<_> = counted_free_steps(&["Base64", "Vigenere", "Reverse"]).collect();
        assert_eq!(counted, [("Vigenere", Freedom::Fitting)]);
    }

    #[test]
    fn one_free_step_or_two_that_go_together_are_allowed() {
        for path in [
            &[][..],
            &["Base64", "Vigenere"],
            &["caesar", "Base64", "Base64"],
            &["atbash", "Reverse each word"],
            &["Reverse", "Base64", "caesar"],
            &["rot47", "railfence"],
            &["Reverse", "Affine"],
            &["Reverse", "Beaufort"],
            &["Base64", "Reverse each word", "Vigenere"],
            &["Reverse", "Single-byte XOR"],
            &["Reverse", "Base64", "Single-byte XOR"],
        ] {
            assert!(!too_free(path), "{path:?}");
        }
        assert!(!is_dead_end(&["Base64", "caesar"]));
        assert!(is_dead_end(&["Reverse", "Base64", "caesar"]));
        assert!(is_dead_end(&["Vigenere", "Reverse"]));
        assert!(is_dead_end(&["Reverse", "Vigenere"]));
        for path in [
            &["atbash", "Vigenere"][..],
            &["Vigenere", "Vigenere"],
            &["caesar", "Affine"],
            &["Affine", "Reverse"],
            &["Reverse", "Porta"],
            &["Reverse", "Repeating-key XOR"],
            &["caesar", "Single-byte XOR"],
            &["Reverse", "caesar", "Base64"],
            &["Reverse", "caesar", "Reverse"],
        ] {
            assert!(too_free(path), "{path:?}");
        }
    }
}
