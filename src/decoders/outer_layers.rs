//! Outer layers that are certainly right, whatever is inside.
//!
//! An encoding of bytes (Base64, Base85, hexadecimal digits) turns a text that isn't written with it
//! into any of 256 bytes. If all that come out are capital letters and digits, it was the right
//! encoding, even if those say nothing: it is a cipher that Ciphey can't break, a key, or another
//! encoding. A search that finds no plaintext says so, see
//! [`DecodeOutput::outer_layers`](crate::agent::DecodeOutput::outer_layers).

use std::collections::HashSet;

use super::freedom::{freedom, Freedom};
use super::tokens::is_reader;
use crate::CrackResult;

/// The decoders whose output is bytes that could be any for a text that isn't written with them.
/// Those of numbers aren't here: two digits for each letter, as many ciphers write them, are
/// character codes of printable characters more often than not.
const OF_BYTES: &[&str] = &[
    "Base64",
    "Base32",
    "Base32 Variants",
    "Hexadecimal",
    "Binary",
    "Base85",
    "Ascii85",
    "Z85",
    "Base91",
    "Base92",
    "Base45",
    "Base62",
    "Base58 Bitcoin",
    "Base58 Flickr",
    "Base58 Monero",
    "Base58 Ripple",
];

/// How much less likely than one in ten a decoding by chance has to be, as a power of ten.
const LEAST: f64 = 12.0;

/// The same for the contents of a [token](super::tokens), which are beyond any doubt.
const TOKEN: f64 = 100.0;

/// A kind of characters: what they are called, a test, and how many there are.
type Kind = (&'static str, fn(u8) -> bool, f64);

/// The kinds of characters that an output can be made of, the smallest first.
const KINDS: [Kind; 9] = [
    ("digits", |b| b.is_ascii_digit(), 10.0),
    (
        "hexadecimal digits",
        |b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'),
        16.0,
    ),
    ("capital letters", |b| b.is_ascii_uppercase(), 26.0),
    ("small letters", |b| b.is_ascii_lowercase(), 26.0),
    (
        "capital letters and digits",
        |b| b.is_ascii_uppercase() || b.is_ascii_digit(),
        36.0,
    ),
    (
        "small letters and digits",
        |b| b.is_ascii_lowercase() || b.is_ascii_digit(),
        36.0,
    ),
    ("letters", |b| b.is_ascii_alphabetic(), 52.0),
    ("letters and digits", |b| b.is_ascii_alphanumeric(), 62.0),
    (
        "printable characters",
        |b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\r' | b'\n'),
        98.0,
    ),
];

/// What makes a decoding certain.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Certainty {
    /// How many characters came out.
    pub(crate) characters: usize,
    /// What all of them are, such as "capital letters and digits".
    pub(crate) kind: &'static str,
    /// log10 of how rarely chance does that, from [`LEAST`] on.
    pub(crate) log10: f64,
}

impl Certainty {
    /// Whether the output of `decoder` can say anything about it.
    pub(crate) fn is_known(decoder: &str) -> bool {
        OF_BYTES.contains(&decoder)
    }

    /// Whether `output` can only be what `decoder` was meant to give.
    pub(crate) fn of(decoder: &str, output: &str) -> Option<Certainty> {
        if !Certainty::is_known(decoder) || !output.is_ascii() {
            return None;
        }
        let (kind, _, size) = KINDS
            .iter()
            .find(|(_, is_kind, _)| output.bytes().all(is_kind))?;
        let characters = output.len();
        let log10 = telling(output.as_bytes()) as f64 * (256.0 / size).log10()
            - (KINDS.len() as f64).log10();
        (log10 >= LEAST).then_some(Certainty {
            characters,
            kind,
            log10,
        })
    }

    /// It in words.
    pub(crate) fn explanation(&self) -> String {
        format!(
            "all {} characters that come out are {}, which chance does once in 10^{:.0}",
            self.characters, self.kind, self.log10
        )
    }
}

/// How many characters of `output` say something new: those that didn't come after the same three
/// before. An input that repeats itself has decodings that do, and each round would count as more
/// evidence for the decoder.
fn telling(output: &[u8]) -> usize {
    let runs: HashSet<&[u8]> = output.windows(4).collect();
    output.len().min(runs.len() + 3)
}

/// The start of a path to a plaintext that wasn't found.
#[derive(Debug, Clone)]
pub(crate) struct OuterLayers {
    /// The decoders, in order.
    pub(crate) path: Vec<CrackResult>,
    /// What is inside.
    pub(crate) text: String,
    /// Why the last of them is right. Those before it are too, or it wouldn't have been.
    pub(crate) certainty: Certainty,
}

impl OuterLayers {
    /// `text`, which `last` made after the decoders in `path`, if they are certainly right. Only
    /// encodings and Reverse can be: a cipher gives such a text with every key.
    pub(crate) fn new(
        path: &[CrackResult],
        last: &CrackResult,
        text: &str,
        key: Option<String>,
    ) -> Option<OuterLayers> {
        let certainty = if is_reader(last.decoder) {
            Certainty {
                characters: text.chars().count(),
                kind: "JSON",
                log10: TOKEN,
            }
        } else {
            Certainty::of(last.decoder, text)?
        };
        let is_layer = |step: &CrackResult| {
            step.decoder == "Reverse" || freedom(step.decoder) == Freedom::Fixed
        };
        path.iter().all(is_layer).then(|| {
            let last = CrackResult {
                unencrypted_text: Some(vec![text.to_string()]),
                key,
                ..last.clone()
            };
            OuterLayers {
                path: path.iter().cloned().chain([last]).collect(),
                text: text.to_string(),
                certainty,
            }
        })
    }

    /// Whether it says more than `other`: it has more layers, or as many and is more certain.
    pub(crate) fn is_better_than(&self, other: &OuterLayers) -> bool {
        let layers = |found: &OuterLayers| found.path.len();
        layers(self) > layers(other)
            || layers(self) == layers(other) && self.certainty.log10 > other.certainty.log10
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoders::DECODER_MAP;

    #[test]
    fn every_listed_name_is_an_encoding() {
        for name in OF_BYTES {
            assert!(DECODER_MAP.contains_key(name), "{name}");
            assert_eq!(freedom(name), Freedom::Fixed, "{name}");
        }
    }

    #[test]
    fn few_or_any_characters_are_no_certainty() {
        let of = |output: &str| Certainty::of("Base64", output);
        let found = of("BVR7UZPLPFB5ASH5DJCSNARZCR0J").unwrap();
        assert_eq!(
            (found.characters, found.kind),
            (28, "capital letters and digits")
        );
        assert!((22.0..24.0).contains(&found.log10), "{found:?}");
        assert_eq!(of("BVR7UZPLPF"), None);
        assert_eq!(of(""), None);
        assert_eq!(of("d\u{e9}j\u{e0} vu, encore une fois et encore"), None);
        // Printable characters say less than letters
        let text = "x9#Qz|7~k2%W(4)Zq0^!m$Ld";
        assert_eq!(of(text), None);
        assert!(of(&format!("{text}{}", "u)3Hv@}8Tb$1Rn;5Yc=6Jf&K")).is_some());
        // Nobody can know what else a cipher would have given
        assert_eq!(
            Certainty::of("caesar", "BVR7UZPLPFB5ASH5DJCSNARZCR0J"),
            None
        );
        assert_eq!(
            Certainty::of("Decimal", "BVR7UZPLPFB5ASH5DJCSNARZCR0J"),
            None
        );
    }

    #[test]
    fn a_pattern_is_worth_as_much_as_its_first_round() {
        let log10 = |output: &str| Certainty::of("Hexadecimal", output).map(|found| found.log10);
        // The same letter again says nothing new, and neither does the same word
        assert_eq!(log10(&"l".repeat(17)), None);
        assert_eq!(log10(&"l".repeat(2_000)), None);
        assert_eq!(log10(&"XQKZ".repeat(100)), None);
        // Enough letters before they are repeated
        let text = "BVR7UZPLPFB5ASH5DJCSNARZCR0J";
        let (once, often) = (log10(text).unwrap(), log10(&text.repeat(50)).unwrap());
        assert!((once..once + 4.0).contains(&often), "{once} {often}");
        // Few different characters aren't a pattern
        assert!(log10("0110100001100101011011000110110001101111").is_some());
    }

    #[test]
    fn the_last_layer_has_to_be_certain() {
        let step = |decoder| {
            let mut step = CrackResult::new(&crate::Decoder::default(), String::new());
            step.decoder = decoder;
            step
        };
        let text = "BVR7UZPLPFB5ASH5DJCSNARZCR0J";
        let layers = |path: &[&'static str]| {
            let (last, path) = path.split_last().unwrap();
            let path: Vec<CrackResult> = path.iter().copied().map(step).collect();
            OuterLayers::new(&path, &step(last), text, None)
        };
        let one = layers(&["Base85"]).unwrap();
        let two = layers(&["Reverse", "Base85"]).unwrap();
        assert_eq!(two.path.len(), 2);
        assert!(two.is_better_than(&one) && !one.is_better_than(&two));
        assert!(!one.is_better_than(&one));
        assert!(layers(&["Base85", "Reverse"]).is_none());
        assert!(layers(&["caesar", "Base85"]).is_none());
        // A token's layout says that its contents are right, whatever they are
        assert!(layers(&["JWT"]).unwrap().is_better_than(&one));
        assert!(layers(&["caesar", "JWT"]).is_none());
    }
}
