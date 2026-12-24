//! How freely each decoder can turn a string that says nothing into one that passes the
//! plaintext checks.
//!
//! Text without a plaintext (random letters, digits, keyboard mash) still gets answers from a
//! search that goes deep enough: `rot47 → Affine`, `railfence → Null cipher`, `Reverse →
//! Keyboard layout → Vigenere`. Each step that isn't [`Freedom::Fixed`] multiplies the readings
//! the checkers see, until one of them passes by chance. So the search counts these free steps,
//! and unless a crib or a wordlist accepted the answer:
//!
//! * with one free step, the checkers decide, and for the decoders that found most of the junk
//!   with it alone the answer must also [outweigh chance](outweighs_chance);
//! * with two, both must be transforms that people stack, such as ROT13 and Reverse, and the
//!   answer must be convincing by itself: known words, or a CTF flag with a flag word;
//! * a cracker that asks for evidence for its key ([`Vigenère`](PROVEN)) may also follow a
//!   Reverse, if the answer is convincing;
//! * other paths are [`too_free`] and aren't searched. That also ends the search of an input
//!   without a plaintext in about a second instead of at the timeout.
//!
//! The words are what tells the answers behind two transforms apart: `docs/benchmark-e2e.md`
//! has the numbers. They don't help behind a key-fitting cracker, which picks the key that
//! makes the most words (`EUROPEHASIO`, from the Null cipher and shuffled letters).
//!
//! One step doesn't count: reversing the text right after a key-fitting step, as the last
//! step. "XOR with a repeating key, then reverse" is a real layering: the XOR cracker fits its
//! key by letter frequencies, which reversed English has too, and reversing then adds one
//! reading.

use super::baconian_decoder::reads_letter_case;
use super::crack_results::CrackResult;
use super::soundex_decoder::split_score;
use super::{hill_decoder, t9_decoder};
use crate::storage::ngrams::LetterRun;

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

/// The [`FITTING`] crackers that only answer if the plaintext is so much more likely in English
/// than at random that the number of keys is no explanation (see
/// [`periodic_key`](super::periodic_key)). A [`REVERSALS`] step before one only doubles the
/// readings: with 43,000 texts that weren't Vigenère, its cracker had no wrong answer.
const PROVEN: &[&str] = &["Vigenere"];

/// The [`TRANSFORMS`] with a single reading that a [`PROVEN`] cracker can't undo itself, as it
/// does Caesar's.
const REVERSALS: &[&str] = &["Reverse", "Reverse each word"];

/// Whether a path of `decoders` (by name) is too free to follow: two or more steps count as
/// free (see [`counted_free_steps`]), except two [`STACKED`] transforms, or one of the
/// [`REVERSALS`] and a [`PROVEN`] cracker, with the second one last.
///
/// A path that is too free stays too free, whatever follows, so the search doesn't extend it.
pub fn too_free(decoders: &[&str]) -> bool {
    let free: Vec<&str> = counted_free_steps(decoders).map(|(name, _)| name).collect();
    match free.as_slice() {
        [] | [_] => false,
        [first, second] => {
            let allowed = STACKED.contains(first) && STACKED.contains(second)
                || REVERSALS.contains(first) && PROVEN.contains(second);
            !allowed || decoders.last() != Some(second)
        }
        _ => true,
    }
}

/// How much likelier than chance an answer has to be, as a power of ten, once the number of keys
/// that were tried is taken off.
const MARGIN: f64 = 2.0;

/// The least [`t9_decoder::evidence`] for a sentence. Of 200,000 random strings of 16 digits the
/// decoder reads 1.0% as English and 0.02% have this much; of phrases of two words 95% have it, of
/// three or more 99%.
const MIN_T9_EVIDENCE: f64 = 1.25;

/// Whether the plaintext `text` that `path` found is more than what its key-fitting step finds in
/// text that says nothing. The English checker had accepted it, but these four decoders show it so
/// many readings that some pass:
///
/// * **Hill** tries 157,248 keys of 2×2. Of random strings of 20 letters 5% had one that made
///   English of them (`WRONSOTOWEHAWGHETHEF`), and 0.02% with this rule, which loses 4% of the
///   plaintexts of 20 letters and under 1% of longer ones. The letters have to be likelier as
///   English than as random letters by more than the number of keys.
/// * **Null cipher** picks a few letters out of a text by 26 rules, so they are compared with
///   letters that are as frequent as in English. Splitting into words isn't enough:
///   `YTIETINTAR` is `TIE TIN TAR` and two letters. Of 32,000 texts without a message 147 had one,
///   and 12 with this rule, which loses 1% of the messages.
/// * **Baconian** in the letter case of a cover text reads any text whose case changes often,
///   as ROT47's other shifts make it. If there is a free step too, it has to be like the Null
///   cipher.
/// * **T9** reads most short runs of digits as a word (`496 a us won by`).
pub(crate) fn outweighs_chance(path: &[CrackResult], text: &str) -> bool {
    let decoders: Vec<&str> = path.iter().map(|step| step.decoder).collect();
    let has_free_step = counted_free_steps(&decoders).next().is_some();
    let key = |step: &CrackResult| step.key.clone().unwrap_or_default();
    path.iter().all(|step| match step.decoder {
        "Hill" => evidence(text, Noise::Uniform) >= hill_decoder::log10_keys(&key(step)) + MARGIN,
        "Null cipher" => evidence(text, Noise::English) >= MARGIN,
        "Baconian" if has_free_step && reads_letter_case(&key(step)) => {
            evidence(text, Noise::English) >= MARGIN
        }
        "T9" => step
            .unencrypted_text
            .iter()
            .flatten()
            .next()
            .is_none_or(|sentence| {
                t9_decoder::evidence(&step.encrypted_text, sentence) >= MIN_T9_EVIDENCE
            }),
        _ => true,
    })
}

/// The letters that chance gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Noise {
    /// Every letter is as likely.
    Uniform,
    /// They are as frequent as in English.
    English,
}

/// What a letter that isn't in a word takes off the [`evidence`].
const STRAY_LETTER_PENALTY: f64 = 1.5;

/// How much likelier the ASCII letters of `text` are as English than as `noise`, as a power of
/// ten, by the letters before each or by the frequent words they split into. The words are better
/// evidence for short messages, whose words may be next to each other in few others: `MEETATDAWN`
/// has two letters after `MEETAT` that English seldom has there.
fn evidence(text: &str, noise: Noise) -> f64 {
    let letters: String = text
        .chars()
        .filter(char::is_ascii_alphabetic)
        .map(|letter| letter.to_ascii_lowercase())
        .collect();
    let by_chance = |letter| match noise {
        Noise::Uniform => -26f64.log10(),
        Noise::English => LetterRun::default().push(letter),
    };
    let mut run = LetterRun::default();
    let as_letters: f64 = letters.bytes().map(|letter| run.push(letter)).sum();
    let as_words = split_score(&letters, |letter| by_chance(letter) - STRAY_LETTER_PENALTY);
    as_letters.max(as_words) - letters.bytes().map(by_chance).sum::<f64>()
}

/// The [`evidence`] by words alone for `letters`, ASCII in lower case, against random letters.
pub(crate) fn word_evidence(letters: &str) -> f64 {
    let random = 26f64.log10();
    split_score(letters, |_| -random - STRAY_LETTER_PENALTY) + letters.len() as f64 * random
}

/// About how many keys the decoder of `step` chose from, as a power of ten: what the evidence for
/// its text has to be more than.
pub(crate) fn log10_keys(step: &CrackResult) -> f64 {
    let key = step.key.as_deref().unwrap_or_default();
    let letters = key.bytes().filter(u8::is_ascii_alphabetic).count() as f64;
    match (step.decoder, freedom(step.decoder)) {
        (_, Freedom::Fixed) => 0.0,
        // The Caesar shifts, ROT47's 93, Affine's 285, the rail fence's 72
        ("caesar", _) => 1.4,
        ("rot47", _) => 2.0,
        ("Affine", _) => 2.5,
        ("railfence", _) => 1.9,
        (_, Freedom::Transform) => 1.0,
        ("Hill", _) => hill_decoder::log10_keys(key),
        ("Vigenere" | "Vigenere Autokey" | "Beaufort", _) => letters * 26f64.log10(),
        ("Porta", _) => letters * 13f64.log10(),
        // 26!, which is also about how many Playfair squares there are
        (_, Freedom::Fitting) => 26.0,
    }
}

/// Whether every step after a path of `decoders` (by name) would make it [`too_free`].
pub fn is_dead_end(decoders: &[&str]) -> bool {
    // An encoding is the least free step there is
    too_free(&[decoders, &["Base64"]].concat())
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
        assert!(too_free(&["Reverse", "Beaufort"]));
        assert!(too_free(&["Reverse", "Vigenere", "Reverse"]));
        assert!(too_free(&["Vigenere", "Reverse", "Base64"]));
        let counted: Vec<_> = counted_free_steps(&["Base64", "Vigenere", "Reverse"]).collect();
        assert_eq!(counted, [("Vigenere", Freedom::Fitting)]);
    }

    #[test]
    fn one_free_step_or_two_transforms_are_allowed() {
        for path in [
            &[][..],
            &["Base64", "Vigenere"],
            &["caesar", "Base64", "Base64"],
            &["atbash", "Reverse each word"],
            &["Reverse", "Base64", "caesar"],
            &["rot47", "railfence"],
            &["Reverse", "Vigenere"],
            &["Base64", "Reverse each word", "Vigenere"],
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
            &["Reverse", "Affine"],
            &["Reverse", "caesar", "Base64"],
            &["Reverse", "caesar", "Reverse"],
        ] {
            assert!(too_free(path), "{path:?}");
        }
    }
}
