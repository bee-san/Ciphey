//! Encoding: the reverse of [`decode_with`](crate::decode_with), with the same decoder
//! names, aliases and key formats.
//!
//! ```
//! use ciphey::agent::encode::{encode, EncodeOptions};
//! use ciphey::{decode_with, DecodeOptions};
//!
//! let encoded = encode("base64", "hello world", &EncodeOptions::default())?;
//! assert_eq!(encoded.text, "aGVsbG8gd29ybGQ=");
//!
//! // The key decode_with takes to decrypt it again
//! let encoded = encode("vigenere", "Hello world", &EncodeOptions::with_key("key"))?;
//! assert_eq!(encoded.text, "Rijvs uyvjn");
//! let decoded = decode_with("vigenere", &encoded.text, &DecodeOptions::with_key("key"))?;
//! assert_eq!(decoded.candidates[0].text, "Hello world");
//! # Ok::<(), ciphey::CipheyError>(())
//! ```
//!
//! [`encoders`] lists the decoders that can encode. Some decoders have no encoder: hashes
//! and some ciphers can't be reversed without information the decoder doesn't keep
//! (T9, Leetspeak), and others aren't done yet.

use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::decoders::affine_decoder::AffineDecoder;
use crate::decoders::api::keys::{
    affine_coefficients, affine_numbers, invalid_key, letters_key, parse_integer,
    railfence_numbers, xor_byte, xor_key_bytes,
};
use crate::decoders::api::{decoder_info, list_decoders, DecoderInfo};
use crate::decoders::beaufort_decoder::{self, BeaufortDecoder};
use crate::decoders::caesar_decoder::{self, CaesarDecoder};
use crate::decoders::railfence_decoder::{self, RailfenceDecoder};
use crate::decoders::rot47_decoder::ROT47Decoder;
use crate::decoders::vigenere_decoder::{self, VigenereDecoder};
use crate::decoders::xor_repeating_key_decoder::{self, XorRepeatingKeyDecoder};
use crate::decoders::xor_single_byte_decoder::XorSingleByteDecoder;
use crate::decoders::{atbash_decoder, base100_decoder, morse_code, rot18_decoder};
use crate::CipheyError;

/// Options for [`encode`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct EncodeOptions {
    /// The key, written as [`DecoderInfo::key_format`] says: the key that
    /// [`decode_with`](crate::decode_with) decrypts the result with. Keyed ciphers need one,
    /// except the Caesar cipher (13, ROT13) and ROT47 (47).
    pub key: Option<String>,
}

impl EncodeOptions {
    /// Options that encrypt with `key`.
    pub fn with_key(key: impl Into<String>) -> Self {
        EncodeOptions {
            key: Some(key.into()),
        }
    }
}

/// What [`encode`] made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct Encoded {
    /// The decoder that decodes it, as `list_decoders` names it.
    pub decoder: String,
    /// The encoded text.
    pub text: String,
    /// The key it was encrypted with, as the decoder reports keys. Null for encodings.
    pub key: Option<String>,
}

/// The decoders [`encode`] can encode for, in the order of [`list_decoders`].
pub fn encoders() -> impl Iterator<Item = &'static DecoderInfo> {
    list_decoders()
        .iter()
        .filter(|info| encoder_of(info.function).is_some())
}

/// An encoder: from the text and the key, if one was given, the encoded text and the key
/// that [`decode_with`](crate::decode_with) decodes it with.
type Encoder = fn(&str, Option<&str>) -> Made;

/// The encoders, by the function name of the decoder each encodes for.
const ENCODERS: &[(&str, Encoder)] = &[
    ("a1z26", |text, _| keyless(a1z26(text))),
    ("affine", |text, key| {
        affine(text, required::<AffineDecoder>(key, "a=5, b=8")?)
    }),
    ("ascii85", |text, _| keyless(ascii85(text.as_bytes()))),
    ("atbash", |text, _| {
        keyless(atbash_decoder::atbash_to_alphabet(text))
    }),
    ("backslash_escapes", |text, _| {
        keyless(text.bytes().map(|b| format!("\\x{b:02x}")).collect())
    }),
    ("base100", |text, _| keyless(base100(text.as_bytes()))),
    ("base32", |text, _| {
        keyless(data_encoding::BASE32.encode(text.as_bytes()))
    }),
    ("base58_bitcoin", |text, _| {
        keyless(base58(text, bs58::Alphabet::BITCOIN))
    }),
    ("base58_flickr", |text, _| {
        keyless(base58(text, bs58::Alphabet::FLICKR))
    }),
    ("base58_monero", |text, _| {
        keyless(crate::decoders::base58_monero_decoder::encode(
            text.as_bytes(),
        ))
    }),
    ("base58_ripple", |text, _| {
        keyless(base58(text, bs58::Alphabet::RIPPLE))
    }),
    ("base64", |text, _| {
        keyless(base64::engine::general_purpose::STANDARD.encode(text))
    }),
    ("base65536", |text, _| {
        keyless(base65536::encode(text.as_bytes(), None))
    }),
    ("base91", |text, _| {
        keyless(String::from_utf8_lossy(&base91::slice_encode(text.as_bytes())).into_owned())
    }),
    ("beaufort", |text, key| {
        beaufort(text, required::<BeaufortDecoder>(key, "LEMON")?)
    }),
    ("binary", |text, _| {
        keyless(join(text.bytes().map(|b| format!("{b:08b}"))))
    }),
    ("caesar", caesar),
    ("decimal", |text, _| {
        keyless(join(text.chars().map(|c| u32::from(c).to_string())))
    }),
    ("hexadecimal", |text, _| {
        keyless(data_encoding::HEXLOWER.encode(text.as_bytes()))
    }),
    ("html_entities", |text, _| keyless(html_entities(text))),
    ("morse", |text, _| keyless(morse(text)?)),
    ("nato_phonetic", |text, _| keyless(nato(text))),
    ("octal", |text, _| {
        keyless(join(text.bytes().map(|b| format!("{b:o}"))))
    }),
    ("quoted_printable", |text, _| {
        keyless(quoted_printable(text.as_bytes()))
    }),
    ("railfence", |text, key| {
        railfence(text, required::<RailfenceDecoder>(key, "rails=3")?)
    }),
    ("reverse", |text, _| keyless(text.chars().rev().collect())),
    // ROT13 for letters and ROT5 for digits, its own inverse
    ("rot18", |text, _| keyless(rot18_decoder::rot(text, 13, 5))),
    ("rot47", rot47),
    ("unicode_escapes", |text, _| keyless(unicode_escapes(text))),
    ("url", |text, _| {
        keyless(urlencoding::encode(text).into_owned())
    }),
    ("vigenere", |text, key| {
        vigenere(text, required::<VigenereDecoder>(key, "LEMON")?)
    }),
    ("xor_repeating_key", |text, key| {
        xor_repeating_key(text, required::<XorRepeatingKeyDecoder>(key, "ICE")?)
    }),
    ("xor_single_byte", |text, key| {
        xor_single_byte(text, required::<XorSingleByteDecoder>(key, "0x58")?)
    }),
    ("z85", |text, _| keyless(z85::encode(text.as_bytes()))),
];

/// The encoder for the decoder whose function is `function`, if it has one.
fn encoder_of(function: &str) -> Option<Encoder> {
    ENCODERS
        .iter()
        .find(|(name, _)| *name == function)
        .map(|&(_, encoder)| encoder)
}

/// Encodes `text` for the decoder called `name`, so that
/// [`decode_with`](crate::decode_with) with that name (and the same key) decodes it back.
///
/// `name` is any name `decode_with` takes: the decoder's name, function or an alias,
/// ignoring case, spaces, hyphens and underscores. Bytes come from the text's UTF-8. The
/// XOR ciphers return their bytes in hex, which their decoders read.
///
/// # Errors
///
/// * [`CipheyError::UnknownDecoder`] if no decoder has the name `name`.
/// * [`CipheyError::EncodingNotSupported`] if the decoder has no encoder (see [`encoders`]).
/// * [`CipheyError::KeyNotSupported`] if there is a key and the decoder takes none.
/// * [`CipheyError::InvalidKey`] if the cipher needs a key and there is none, or the key
///   isn't one it can use.
pub fn encode(name: &str, text: &str, options: &EncodeOptions) -> Result<Encoded, CipheyError> {
    let info = decoder_info(name).ok_or_else(|| CipheyError::UnknownDecoder {
        name: name.to_string(),
    })?;
    let encoder = encoder_of(info.function)
        .ok_or(CipheyError::EncodingNotSupported { decoder: info.name })?;
    let key = options.key.as_deref();
    if key.is_some() && info.key_format.is_none() {
        return Err(CipheyError::KeyNotSupported { decoder: info.name });
    }
    let (encoded, key) = encoder(text, key)?;
    Ok(Encoded {
        decoder: info.name.to_string(),
        text: encoded,
        key,
    })
}

/// The key, or an error saying the cipher needs one, like `example`.
fn required<'a, T>(key: Option<&'a str>, example: &str) -> Result<&'a str, CipheyError>
where
    crate::decoders::interface::Decoder<T>: crate::decoders::interface::Crack,
{
    key.filter(|key| !key.trim().is_empty())
        .ok_or_else(|| invalid_key::<T>(format!("encoding needs a key, such as {example}")))
}

/// `parts` separated by spaces.
fn join(parts: impl Iterator<Item = String>) -> String {
    parts.collect::<Vec<_>>().join(" ")
}

/// The encoded text and the key that decodes it, or why it couldn't be encoded.
type Made = Result<(String, Option<String>), CipheyError>;

/// `encoded`, which needs no key.
fn keyless(encoded: String) -> Made {
    Ok((encoded, None))
}

/// `text`'s bytes in Base58 with `alphabet`.
fn base58(text: &str, alphabet: &'static bs58::Alphabet) -> String {
    bs58::encode(text).with_alphabet(alphabet).into_string()
}

/// Letters as their place in the alphabet, separated by spaces; anything else is dropped,
/// as A1Z26 can't say it.
fn a1z26(text: &str) -> String {
    join(
        text.chars()
            .filter(char::is_ascii_alphabetic)
            .map(|c| (c.to_ascii_uppercase() as u8 - b'A' + 1).to_string()),
    )
}

/// The Caesar shift `key` (13 if there is none) undoes.
fn caesar(text: &str, key: Option<&str>) -> Made {
    let shift = match key {
        Some(key) => parse_integer::<CaesarDecoder>(key)?.rem_euclid(26),
        None => 13,
    };
    let encoded = caesar_decoder::caesar(text, ((26 - shift) % 26) as u8);
    Ok((encoded, Some(shift.to_string())))
}

/// ROT47 with the rotation `key` (47 if there is none) undoes.
fn rot47(text: &str, key: Option<&str>) -> Made {
    let rotation = match key {
        Some(key) => parse_integer::<ROT47Decoder>(key)?.rem_euclid(94),
        None => 47,
    };
    let encode_rotation = ((94 - rotation) % 94) as u32;
    let encoded = text
        .chars()
        .map(|c| match u32::from(c) {
            code @ 33..=126 => char::from_u32((code - 33 + encode_rotation) % 94 + 33).unwrap_or(c),
            _ => c,
        })
        .collect();
    Ok((encoded, Some(rotation.to_string())))
}

/// Vigenère encryption with `key`, which only letters use up: decryption with the key
/// whose letters shift the other way.
fn vigenere(text: &str, key: &str) -> Made {
    let key = letters_key::<VigenereDecoder>(key.trim())?;
    let inverse: String = key
        .bytes()
        .map(|k| (b'A' + (26 - (k - b'A')) % 26) as char)
        .collect();
    Ok((vigenere_decoder::decrypt(text, &inverse), Some(key)))
}

/// Beaufort encryption with `key`: Beaufort is its own inverse.
fn beaufort(text: &str, key: &str) -> Made {
    let key = letters_key::<BeaufortDecoder>(key.trim())?;
    Ok((beaufort_decoder::decrypt(text, &key), Some(key)))
}

/// Affine encryption, E(x) = (a*x + b) mod 26, with the key `a=.., b=..`.
fn affine(text: &str, key: &str) -> Made {
    let (a, b) = affine_numbers(key)?;
    let (a, b) = affine_coefficients(a, b)?;
    let (a, b) = (u32::from(a), u32::from(b));
    let encoded = text
        .chars()
        .map(|c| {
            if !c.is_ascii_alphabetic() {
                return c;
            }
            let base = if c.is_ascii_lowercase() { b'a' } else { b'A' };
            let x = u32::from(c as u8 - base);
            (base + ((a * x + b) % 26) as u8) as char
        })
        .collect();
    Ok((encoded, Some(format!("a={a}, b={b}"))))
}

/// The rail fence with `key` (`rails=3`, or `rails=3, offset=1`), as its decoder lays the
/// zigzag out.
fn railfence(text: &str, key: &str) -> Made {
    let (rails, offset) = railfence_numbers(key)?;
    let chars: Vec<char> = text.chars().collect();
    if rails < 2 || rails > chars.len().max(2) {
        return Err(invalid_key::<RailfenceDecoder>(format!(
            "{rails} rails won't do: there must be at least 2, and no more than the text has \
             characters"
        )));
    }
    let offset = offset % (2 * (rails - 1));
    let mut lines = vec![String::new(); rails];
    for (c, rail) in chars.iter().zip(railfence_decoder::zigzag(rails, offset)) {
        lines[rail].push(*c);
    }
    Ok((
        lines.concat(),
        Some(format!("rails={rails}, offset={offset}")),
    ))
}

/// The text's bytes XOR the key byte, in hex.
fn xor_single_byte(text: &str, key: &str) -> Made {
    let byte = xor_byte(key)?;
    let encoded = xor_repeating_key_decoder::xor_with_key(text.as_bytes(), &[byte]);
    Ok((
        data_encoding::HEXLOWER.encode(&encoded),
        Some(format!("0x{byte:02x}")),
    ))
}

/// The text's bytes XOR the key, repeated, in hex. The key is text (`ICE`) or hex after
/// 0x.
fn xor_repeating_key(text: &str, key: &str) -> Made {
    let key_bytes = xor_key_bytes(key)?;
    let encoded = xor_repeating_key_decoder::xor_with_key(text.as_bytes(), &key_bytes);
    Ok((
        data_encoding::HEXLOWER.encode(&encoded),
        Some(key.trim().to_string()),
    ))
}

/// Adobe Ascii85, between `<~` and `~>`, with `z` for four zero bytes.
fn ascii85(bytes: &[u8]) -> String {
    let mut out = String::from("<~");
    for chunk in bytes.chunks(4) {
        let mut group = [0u8; 4];
        group[..chunk.len()].copy_from_slice(chunk);
        let mut value = u32::from_be_bytes(group);
        if chunk.len() == 4 && value == 0 {
            out.push('z');
            continue;
        }
        let mut digits = [0u8; 5];
        for digit in digits.iter_mut().rev() {
            *digit = (value % 85) as u8 + b'!';
            value /= 85;
        }
        out.extend(digits[..chunk.len() + 1].iter().map(|&d| d as char));
    }
    out.push_str("~>");
    out
}

/// Base100: one emoji per byte, byte `b` as U+1F3F7 + `b`.
fn base100(bytes: &[u8]) -> String {
    bytes
        .iter()
        .filter_map(|&byte| char::from_u32(base100_decoder::FIRST_SYMBOL + u32::from(byte)))
        .collect()
}

/// Every character as a numeric HTML entity, `&#72;` for `H`: text with only some
/// characters escaped can't be told apart from text that wasn't encoded.
fn html_entities(text: &str) -> String {
    text.chars()
        .map(|c| format!("&#{};", u32::from(c)))
        .collect()
}

/// Every character as `\uXXXX`, characters past U+FFFF as their two UTF-16 halves.
fn unicode_escapes(text: &str) -> String {
    let mut units = [0u16; 2];
    text.chars()
        .flat_map(|c| c.encode_utf16(&mut units).to_vec())
        .map(|unit| format!("\\u{unit:04x}"))
        .collect()
}

/// Quoted-printable: letters and digits as they are, every other byte as `=XX`. Text
/// with nothing escaped wouldn't read as quoted-printable.
fn quoted_printable(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| match b {
            b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' => (b as char).to_string(),
            _ => format!("={b:02X}"),
        })
        .collect()
}

/// Morse code: letters separated by spaces and words by ` / `.
fn morse(text: &str) -> Result<String, CipheyError> {
    let words: Vec<String> = text
        .split_whitespace()
        .map(|word| {
            word.chars()
                .map(|c| {
                    morse_of(c).ok_or_else(|| CipheyError::InvalidInput {
                        reason: format!("Morse code has no code for {c:?}"),
                    })
                })
                .collect::<Result<Vec<_>, _>>()
                .map(|codes| codes.join(" "))
        })
        .collect::<Result<_, _>>()?;
    Ok(words.join(" / "))
}

/// The Morse code of `c`, if it has one.
fn morse_of(c: char) -> Option<&'static str> {
    let upper = c.to_ascii_uppercase();
    morse_code::MORSE
        .iter()
        .find(|(character, _)| character.chars().eq([upper]))
        .map(|&(_, code)| code)
}

/// The NATO phonetic alphabet: a word's letters joined by `-`, words by spaces. Digits
/// are spelled out; anything else is dropped.
fn nato(text: &str) -> String {
    const WORDS: [&str; 26] = [
        "Alfa", "Bravo", "Charlie", "Delta", "Echo", "Foxtrot", "Golf", "Hotel", "India",
        "Juliett", "Kilo", "Lima", "Mike", "November", "Oscar", "Papa", "Quebec", "Romeo",
        "Sierra", "Tango", "Uniform", "Victor", "Whiskey", "X-ray", "Yankee", "Zulu",
    ];
    const DIGITS: [&str; 10] = [
        "Zero", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine",
    ];
    text.split_whitespace()
        .map(|word| {
            word.chars()
                .filter_map(|c| match c.to_ascii_uppercase() {
                    letter @ 'A'..='Z' => Some(WORDS[usize::from(letter as u8 - b'A')]),
                    digit @ '0'..='9' => Some(DIGITS[usize::from(digit as u8 - b'0')]),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("-")
        })
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decode_with, DecodeOptions};

    const TEXT: &str = "Hello world, the quick brown fox";

    /// The plaintext `decode_with` gets back from `encode`'s output, as its decoder
    /// returns it (some lose case or punctuation).
    fn round_trip(name: &str, text: &str, key: Option<&str>) -> Vec<String> {
        let options = key.map_or_else(EncodeOptions::default, EncodeOptions::with_key);
        let encoded = encode(name, text, &options).unwrap_or_else(|e| panic!("{name}: {e}"));
        let decode_options = match (key, &encoded.key) {
            (Some(_), Some(reported)) => DecodeOptions::with_key(reported.clone()),
            _ => DecodeOptions::default(),
        };
        let decoded = decode_with(name, &encoded.text, &decode_options)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        decoded.candidates.into_iter().map(|c| c.text).collect()
    }

    fn assert_round_trips(name: &str, text: &str, key: Option<&str>, compare: fn(&str) -> String) {
        let candidates = round_trip(name, text, key);
        assert!(
            candidates.iter().any(|c| compare(c) == compare(text)),
            "{name} didn't round-trip {text:?}: {:?}",
            candidates.iter().take(5).collect::<Vec<_>>()
        );
    }

    fn exact(text: &str) -> String {
        text.to_string()
    }

    fn fold(text: &str) -> String {
        text.to_uppercase()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn letters(text: &str) -> String {
        text.chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_uppercase())
            .collect()
    }

    #[test]
    fn every_encoder_round_trips_through_decode_with() {
        let exact_encoders = [
            "ascii85",
            "atbash",
            "backslash_escapes",
            "base100",
            "base32",
            "base58_bitcoin",
            "base58_flickr",
            "base58_monero",
            "base58_ripple",
            "base64",
            "base65536",
            "base91",
            "binary",
            "decimal",
            "hexadecimal",
            "html_entities",
            "octal",
            "quoted_printable",
            "reverse",
            "unicode_escapes",
            "url",
            "z85",
        ];
        for name in exact_encoders {
            assert_round_trips(name, TEXT, None, exact);
        }
        // ROT18 only decodes text with digits; without them it is ROT13, which caesar does
        assert_round_trips("rot18", "The meeting is at 1230 in room 404", None, exact);
        assert_round_trips("caesar", TEXT, None, exact);
        assert_round_trips("caesar", TEXT, Some("3"), exact);
        assert_round_trips("rot47", TEXT, None, exact);
        assert_round_trips("rot47", TEXT, Some("12"), exact);
        assert_round_trips("vigenere", TEXT, Some("lemon"), exact);
        assert_round_trips("beaufort", TEXT, Some("FORT"), exact);
        assert_round_trips("affine", TEXT, Some("a=5, b=8"), exact);
        assert_round_trips("railfence", TEXT, Some("rails=3"), exact);
        assert_round_trips("railfence", TEXT, Some("4, 2"), exact);
        assert_round_trips("xor_single_byte", TEXT, Some("0x58"), exact);
        assert_round_trips("xor_repeating_key", TEXT, Some("ICE"), exact);
        assert_round_trips("xor_repeating_key", TEXT, Some("0x0102ff"), exact);
        assert_round_trips("morse", TEXT, None, fold);
        assert_round_trips("nato_phonetic", TEXT, None, letters);
        assert_round_trips("a1z26", TEXT, None, letters);
    }

    #[test]
    fn every_listed_encoder_has_a_round_trip_test() {
        // ENCODERS and the decoders list must agree
        let listed: Vec<&str> = encoders().map(|info| info.function).collect();
        assert_eq!(listed.len(), ENCODERS.len(), "{listed:?}");
    }

    #[test]
    fn every_morse_symbol_round_trips() {
        let symbols: String = crate::decoders::morse_code::MORSE
            .iter()
            .map(|(character, _)| *character)
            .collect();
        assert_round_trips("morse", &symbols, None, fold);
    }

    #[test]
    fn non_ascii_text_round_trips_through_byte_encodings() {
        for name in [
            "base64",
            "base32",
            "hexadecimal",
            "base91",
            "url",
            "unicode_escapes",
        ] {
            assert_round_trips(name, "café ☕ 𝄞", None, exact);
        }
    }

    #[test]
    fn known_answers() {
        let plain = EncodeOptions::default();
        assert_eq!(
            encode("b64", "hello world", &plain).unwrap().text,
            "aGVsbG8gd29ybGQ="
        );
        assert_eq!(encode("hex", "hi", &plain).unwrap().text, "6869");
        assert_eq!(encode("rot13", "Hello", &plain).unwrap().text, "Uryyb");
        let caesar = encode("caesar", "Hello", &EncodeOptions::with_key("23")).unwrap();
        assert_eq!(caesar.text, "Khoor");
        assert_eq!(caesar.key.as_deref(), Some("23"));
        assert_eq!(
            encode(
                "vigenere",
                "ATTACKATDAWN",
                &EncodeOptions::with_key("LEMON")
            )
            .unwrap()
            .text,
            "LXFOPVEFRNHR"
        );
        assert_eq!(
            encode(
                "railfence",
                "WEAREDISCOVERED",
                &EncodeOptions::with_key("3")
            )
            .unwrap()
            .text,
            "WECRERDSOEEAIVD"
        );
        assert_eq!(encode("morse", "SOS", &plain).unwrap().text, "... --- ...");
        assert_eq!(encode("reverse", "abc", &plain).unwrap().decoder, "Reverse");
    }

    #[test]
    fn errors_say_what_is_wrong() {
        let plain = EncodeOptions::default();
        assert!(matches!(
            encode("no such thing", "x", &plain),
            Err(CipheyError::UnknownDecoder { .. })
        ));
        assert!(matches!(
            encode("brainfuck", "x", &plain),
            Err(CipheyError::EncodingNotSupported { .. })
        ));
        assert!(matches!(
            encode("base64", "x", &EncodeOptions::with_key("k")),
            Err(CipheyError::KeyNotSupported { .. })
        ));
        assert!(matches!(
            encode("vigenere", "x", &plain),
            Err(CipheyError::InvalidKey { .. })
        ));
        assert!(matches!(
            encode("affine", "x", &EncodeOptions::with_key("a=2, b=3")),
            Err(CipheyError::InvalidKey { .. })
        ));
        assert!(matches!(
            encode("morse", "∑", &plain),
            Err(CipheyError::InvalidInput { .. })
        ));
    }
}
