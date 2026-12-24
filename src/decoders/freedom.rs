//! How freely each decoder can turn a string that says nothing into one that passes the
//! plaintext checks.
//!
//! Text without a plaintext (random letters, digits, keyboard mash) still gets answers from a
//! search that goes deep enough: `rot47 → Affine`, `railfence → Null cipher`, `Reverse →
//! Keyboard layout → Vigenere`. Each step that isn't [`Freedom::Fixed`] multiplies the readings
//! the checkers see, until one of them passes by chance. So the search counts these free steps,
//! and unless a crib or a wordlist accepted the answer:
//!
//! * with one free step, the checkers decide;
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

/// How a decoder can turn text that says nothing into text that passes the checks.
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
/// readings: with 43,000 texts that weren't Vigenère, its cracker had no answer to any.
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
