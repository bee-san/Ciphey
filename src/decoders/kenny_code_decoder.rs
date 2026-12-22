//! Decode Kenny code (KennySpeak), the mumbling of South Park's Kenny: `Mfpmpppmfpmfppf` is
//! `Hello`.
//!
//! Every letter is its place in the alphabet, from 0 to 25, as three base-3 digits written
//! `m` (0), `p` (1) and `f` (2):
//!
//! ```text
//! a mmm  b mmp  c mmf  d mpm  e mpp  f mpf  g mfm  h mfp  i mff
//! j pmm  k pmp  l pmf  m ppm  n ppp  o ppf  p pfm  q pfp  r pff
//! s fmm  t fmp  u fmf  v fpm  w fpp  x fpf  y ffm  z ffp
//! ```
//!
//! A capital letter starts with a capital, and everything that isn't a letter is copied. The
//! tools differ in two ways, and both are read:
//!
//! * `fff`, the one code left over, is a space in python-codext and on ASecuritySite.
//! * The letters can be apart, as in dCode's `MPM,MMF,PPF,MPM,MPP`. When every group is a
//!   single letter, what separates them isn't part of the text. A longer gap is.
//!
//! References: Kohan Ikin's [Kenny Translator](https://www.namesuppressed.com/kenny/) of 1998,
//! [dCode](https://www.dcode.fr/kenny-code-southpark) and
//! [python-codext](https://github.com/dhondta/python-codext/blob/main/src/codext/languages/southpark.py).
//!
//! ```
//! use ciphey::checkers::{
//!     athena::Athena,
//!     checker_type::{Check, Checker},
//!     CheckerTypes,
//! };
//! use ciphey::decoders::interface::{Crack, Decoder};
//! use ciphey::decoders::kenny_code_decoder::KennyCodeDecoder;
//!
//! let decoder = Decoder::<KennyCodeDecoder>::new();
//! let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
//!
//! let result = decoder.crack("Mfpmpppmfpmfppf", &checker);
//! assert!(result.success);
//! assert_eq!(result.unencrypted_text.unwrap()[0], "Hello");
//! ```

use crate::checkers::CheckerTypes;

use super::crack_results::CrackResult;
use super::interface::Crack;
use super::interface::Decoder;

use log::{debug, trace};

/// Fewer sounds than two letters take aren't a message
const MIN_SOUNDS: usize = 6;

/// Kenny code (South Park) decoder
pub struct KennyCodeDecoder;

impl Crack for Decoder<KennyCodeDecoder> {
    fn new() -> Decoder<KennyCodeDecoder> {
        Decoder {
            name: "Kenny code",
            description: "The mumbling of Kenny from South Park, also called KennySpeak. Each letter is written as three of the sounds m, p and f, which are the base-3 digits of its place in the alphabet.",
            link: "https://www.dcode.fr/kenny-code-southpark",
            tags: vec!["kenny", "southpark", "substitution", "decoder"],
            popularity: 0.3,
            phantom: std::marker::PhantomData,
        }
    }

    /// Reads `text` as Kenny code and checks the result with `checker`. `unencrypted_text` is
    /// `None` when `text` has other letters or doesn't split into threes.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying Kenny code with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());

        match decode_kenny(text) {
            Some(plaintext) => {
                results.update_checker(&checker.check(&plaintext));
                results.unencrypted_text = Some(vec![plaintext]);
            }
            None => debug!("Failed to decode Kenny code: not groups of three m, p and f"),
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

/// Whether `text` has at least two letters of Kenny code and no others: its only ASCII letters
/// are m, p and f, in groups of three. Almost every text a search tries has another letter near
/// its start and stops there.
pub(super) fn is_kenny_code(text: &[u8]) -> bool {
    let mut sounds: usize = 0;
    for &byte in text {
        if sound(byte).is_some() {
            sounds += 1;
        } else if byte.is_ascii_alphabetic() || !sounds.is_multiple_of(3) {
            return false;
        }
    }
    sounds >= MIN_SOUNDS && sounds.is_multiple_of(3)
}

/// The text that `text` is Kenny code for, or `None` if it isn't [Kenny code](is_kenny_code)
fn decode_kenny(text: &str) -> Option<String> {
    let text = text.trim();
    if !is_kenny_code(text.as_bytes()) {
        return None;
    }

    // Words and the gaps between them, in turns
    let runs = || {
        text.as_bytes()
            .chunk_by(|&a, &b| sound(a).is_some() == sound(b).is_some())
    };
    let is_word = |run: &&[u8]| sound(run[0]).is_some();
    // When all letters are apart, the shortest gap is the one between the letters of a word
    let letter_gap = if runs().filter(is_word).all(|word| word.len() == 3) {
        runs()
            .filter(|run| run.iter().all(|&byte| is_separator(byte)))
            .min_by_key(|gap| gap.len())
    } else {
        None
    };

    let mut decoded = Vec::with_capacity(text.len());
    for run in runs() {
        if is_word(&run) {
            decoded.extend(run.as_chunks().0.iter().map(letter));
        } else if Some(run) != letter_gap {
            decoded.extend_from_slice(run);
        }
    }
    // `fff fff` is only spaces
    if !decoded.iter().any(u8::is_ascii_alphabetic) {
        return None;
    }
    String::from_utf8(decoded).ok()
}

/// The base-3 digit that a sound stands for, or `None` if `byte` isn't m, p or f
fn sound(byte: u8) -> Option<u8> {
    match byte {
        b'm' | b'M' => Some(0),
        b'p' | b'P' => Some(1),
        b'f' | b'F' => Some(2),
        _ => None,
    }
}

/// Whether `byte` can stand between letters that are written apart
fn is_separator(byte: u8) -> bool {
    byte.is_ascii_whitespace() || matches!(byte, b',' | b';' | b':' | b'-')
}

/// The letter that three sounds stand for, a capital if the first one is, or a space for `fff`
fn letter(sounds: &[u8; 3]) -> u8 {
    let index = sounds
        .iter()
        .filter_map(|&byte| sound(byte))
        .fold(0, |index, digit| index * 3 + digit);
    match index {
        26 => b' ',
        _ if sounds[0].is_ascii_uppercase() => b'A' + index,
        _ => b'a' + index,
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_kenny, KennyCodeDecoder};
    use crate::checkers::athena::Athena;
    use crate::checkers::checker_type::{Check, Checker};
    use crate::checkers::CheckerTypes;
    use crate::decoders::crack_results::CrackResult;
    use crate::decoders::interface::{Crack, Decoder};
    use crate::decoders::{DecoderType, DECODER_MAP};
    use crate::filtration_system::get_decoder_by_name;

    fn run(text: &str) -> CrackResult {
        let athena = CheckerTypes::CheckAthena(Checker::<Athena>::new());
        Decoder::<KennyCodeDecoder>::new().crack(text, &athena)
    }

    /// Asserts that Athena accepts `plaintext`, decoded from `text`.
    #[track_caller]
    fn assert_decodes(text: &str, plaintext: &str) {
        let result = run(text);
        assert_eq!(result.unencrypted_text.unwrap(), [plaintext], "{text:?}");
        assert!(result.success, "{text:?}");
    }

    /// Writes `text` in Kenny code the way the Kenny Translator does.
    fn encode(text: &str) -> String {
        let mut encoded = String::new();
        for c in text.chars() {
            if !c.is_ascii_alphabetic() {
                encoded.push(c);
                continue;
            }
            let index = usize::from(c.to_ascii_lowercase() as u8 - b'a');
            let digits = [index / 9, index / 3 % 3, index % 3];
            let code: String = digits.iter().map(|&digit| ['m', 'p', 'f'][digit]).collect();
            if c.is_ascii_uppercase() {
                encoded.push_str(&code[..1].to_ascii_uppercase());
                encoded.push_str(&code[1..]);
            } else {
                encoded.push_str(&code);
            }
        }
        encoded
    }

    #[test]
    fn decodes_the_issue_example() {
        // https://github.com/bee-san/Ciphey/issues/979
        assert_decodes("Mfpmpppmfpmfppf", "Hello");
    }

    #[test]
    fn decodes_the_examples_of_other_encoders() {
        // The README of https://github.com/particleflux/kenny
        assert_decodes(
            "Ppfmfp ppmffm Mfmppfmpm! Fmpmfpmppffm pmpmffpmfpmfmppmpm Pmpmppppppppffm!",
            "Oh my God! They killed Kenny!",
        );
        // The manual of https://www.cgarbs.de's kenny.pl, over two lines
        assert_decodes(
            "\"Ppfmfp ppmffm mfmppfmpm, fmpmfpmppffm'fpmmpp\n     pmpmffpmfpmfmppmpm Pmpmppppppppffm!\"",
            "\"Oh my god, they've\n     killed Kenny!\"",
        );
    }

    #[test]
    fn decodes_every_letter() {
        let pangram = "The Quick Brown Fox Jumps Over The Lazy Dog";
        assert_decodes(&encode(pangram), pangram);
        let alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        assert_eq!(decode_kenny(&encode(alphabet)).unwrap(), alphabet);
    }

    #[test]
    fn copies_what_is_not_a_letter() {
        for text in [
            "Meet me at 10:30, room 7!",
            "flag{k3nny_1s_d34d}",
            "Schöne Grüße 😀",
        ] {
            assert_eq!(decode_kenny(&encode(text)).unwrap(), text);
        }
    }

    #[test]
    fn fff_is_a_space() {
        // https://asecuritysite.com/cipher/kenny
        assert_decodes(
            "FmpmfpmppffmfffpmpmffpmfpmfmppmpmfffPmpmppppppppffm",
            "They killed Kenny",
        );
        // python-codext's southpark-icase codec, which has no lower case
        assert_decodes(
            "FMPMFPMFFFMMFFFMFFFMMFFFMMMFFFFMPMPPFMMFMP",
            "THIS IS A TEST",
        );
    }

    #[test]
    fn decodes_letters_that_are_apart() {
        // dCode's example
        assert_eq!(decode_kenny("MPM,MMF,PPF,MPM,MPP").unwrap(), "DCODE");
        // https://asecuritysite.com/cipher/kenny, with a space between the letters as well
        assert_decodes(
            "Fmp mfp mff fmm fff mff fmm fff fmm ppf ppm mpp fff fmp mpp fpf fmp",
            "This is some text",
        );
        for text in [
            "Mfp mpp pmf pmf ppf  fpp ppf pff pmf mpm",
            "Mfp-mpp-pmf-pmf-ppf  fpp-ppf-pff-pmf-mpm",
            "Mfp, mpp, pmf, pmf, ppf  fpp, ppf, pff, pmf, mpm\n",
        ] {
            let decoded = decode_kenny(text).unwrap();
            assert_eq!(decoded, "Hello  world", "{text:?}");
        }
        // One longer word is enough to make the spaces part of the text
        assert_eq!(decode_kenny("Mff mmmppm mmm").unwrap(), "I am a");
    }

    #[test]
    fn hands_on_text_that_is_not_english() {
        let result = run(&encode("SGVsbG8gd29ybGQ="));
        assert!(!result.success);
        assert_eq!(result.unencrypted_text.unwrap(), ["SGVsbG8gd29ybGQ="]);
    }

    #[test]
    fn rejects_text_that_is_not_kenny_code() {
        for text in [
            "",
            "   ",
            "😀",
            "hello world",
            "hello my name is panicky mc panic face!",
            // One letter, spaces only, and no sounds at all
            "Mmm",
            "fff fff",
            "0123 4567 89",
            // The issue's example with a sound missing, added or replaced
            "Mfpmpppmfpmfpp",
            "Mfpmpppmfpmfppfm",
            "Mfpmpppmfpmfppb",
            // Fifteen sounds, but words of eight and seven
            "Mfpmpppm fpmfppf",
        ] {
            let result = run(text);
            assert_eq!(result.unencrypted_text, None, "{text:?}");
            assert!(!result.success, "{text:?}");
        }
    }

    #[test]
    fn is_registered() {
        assert_eq!(get_decoder_by_name("Kenny code").components.len(), 1);
        // Cached results look their decoder up here
        let decoder = DECODER_MAP["Kenny code"].get::<DecoderType>();
        assert_eq!(decoder.get_name(), "Kenny code");
    }
}
