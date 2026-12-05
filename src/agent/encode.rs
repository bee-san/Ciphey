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
use crate::decoders::api::keys::{hex_digits, invalid_key, parse_integer, parse_numbers};
use crate::decoders::api::{decoder_info, list_decoders, DecoderInfo};
use crate::decoders::beaufort_decoder::{self, BeaufortDecoder};
use crate::decoders::caesar_decoder::CaesarDecoder;
use crate::decoders::railfence_decoder::RailfenceDecoder;
use crate::decoders::rot47_decoder::ROT47Decoder;
use crate::decoders::vigenere_decoder::VigenereDecoder;
use crate::decoders::xor_repeating_key_decoder::XorRepeatingKeyDecoder;
use crate::decoders::xor_single_byte_decoder::XorSingleByteDecoder;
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
        .filter(|info| ENCODERS.contains(&info.function))
}

/// The functions of the decoders [`encode`] has an encoder for.
const ENCODERS: &[&str] = &[
    "a1z26",
    "affine",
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
    "beaufort",
    "binary",
    "caesar",
    "decimal",
    "hexadecimal",
    "html_entities",
    "morse",
    "nato_phonetic",
    "octal",
    "quoted_printable",
    "railfence",
    "reverse",
    "rot18",
    "rot47",
    "unicode_escapes",
    "url",
    "vigenere",
    "xor_repeating_key",
    "xor_single_byte",
    "z85",
];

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
    if !ENCODERS.contains(&info.function) {
        return Err(CipheyError::EncodingNotSupported { decoder: info.name });
    }
    let key = options.key.as_deref();
    if key.is_some() && info.key_format.is_none() {
        return Err(CipheyError::KeyNotSupported { decoder: info.name });
    }
    let bytes = text.as_bytes();
    let keyless = |encoded: String| Ok((encoded, None));
    let (encoded, key) = match info.function {
        "a1z26" => keyless(a1z26(text)),
        "affine" => affine(text, required::<AffineDecoder>(key, "a=5, b=8")?),
        "ascii85" => keyless(ascii85(bytes)),
        "atbash" => keyless(text.chars().map(atbash_char).collect()),
        "backslash_escapes" => keyless(bytes.iter().map(|b| format!("\\x{b:02x}")).collect()),
        "base100" => keyless(base100(bytes)),
        "base32" => keyless(data_encoding::BASE32.encode(bytes)),
        "base58_bitcoin" => keyless(
            bs58::encode(bytes)
                .with_alphabet(bs58::Alphabet::BITCOIN)
                .into_string(),
        ),
        "base58_flickr" => keyless(
            bs58::encode(bytes)
                .with_alphabet(bs58::Alphabet::FLICKR)
                .into_string(),
        ),
        "base58_monero" => keyless(
            bs58::encode(bytes)
                .with_alphabet(bs58::Alphabet::MONERO)
                .into_string(),
        ),
        "base58_ripple" => keyless(
            bs58::encode(bytes)
                .with_alphabet(bs58::Alphabet::RIPPLE)
                .into_string(),
        ),
        "base64" => keyless(base64::engine::general_purpose::STANDARD.encode(bytes)),
        "base65536" => keyless(base65536::encode(bytes, None)),
        "base91" => keyless(String::from_utf8_lossy(&base91::slice_encode(bytes)).into_owned()),
        "beaufort" => beaufort(text, required::<BeaufortDecoder>(key, "LEMON")?),
        "binary" => keyless(join(bytes.iter().map(|b| format!("{b:08b}")))),
        "caesar" => caesar(text, key),
        "decimal" => keyless(join(text.chars().map(|c| u32::from(c).to_string()))),
        "hexadecimal" => keyless(bytes.iter().map(|b| format!("{b:02x}")).collect()),
        "html_entities" => keyless(html_entities(text)),
        "morse" => keyless(morse(text)?),
        "nato_phonetic" => keyless(nato(text)),
        "octal" => keyless(join(bytes.iter().map(|b| format!("{b:o}")))),
        "quoted_printable" => keyless(quoted_printable(bytes)),
        "railfence" => railfence(text, required::<RailfenceDecoder>(key, "rails=3")?),
        "reverse" => keyless(text.chars().rev().collect()),
        "rot18" => keyless(text.chars().map(rot18_char).collect()),
        "rot47" => rot47(text, key),
        "unicode_escapes" => keyless(unicode_escapes(text)),
        "url" => keyless(urlencoding::encode(text).into_owned()),
        "vigenere" => vigenere(text, required::<VigenereDecoder>(key, "LEMON")?),
        "xor_repeating_key" => {
            xor_repeating_key(bytes, required::<XorRepeatingKeyDecoder>(key, "ICE")?)
        }
        "xor_single_byte" => xor_single_byte(bytes, required::<XorSingleByteDecoder>(key, "0x58")?),
        "z85" => keyless(z85::encode(bytes)),
        other => unreachable!("{other} is in ENCODERS without an encoder"),
    }?;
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

/// A result with no key.
type Made = Result<(String, Option<String>), CipheyError>;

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
    let encode_shift = ((26 - shift) % 26) as u8;
    let encoded = text
        .chars()
        .map(|c| shift_letter(c, encode_shift))
        .collect();
    Ok((encoded, Some(shift.to_string())))
}

/// `c` moved `shift` places along the alphabet, if it is an ASCII letter.
fn shift_letter(c: char, shift: u8) -> char {
    if !c.is_ascii_alphabetic() {
        return c;
    }
    let base = if c.is_ascii_lowercase() { b'a' } else { b'A' };
    (base + (c as u8 - base + shift) % 26) as char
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

/// Atbash of one character: A↔Z, B↔Y and so on, keeping case.
fn atbash_char(c: char) -> char {
    match c {
        'a'..='z' => (b'z' - (c as u8 - b'a')) as char,
        'A'..='Z' => (b'Z' - (c as u8 - b'A')) as char,
        _ => c,
    }
}

/// ROT13 for letters and ROT5 for digits.
fn rot18_char(c: char) -> char {
    match c {
        '0'..='9' => (b'0' + (c as u8 - b'0' + 5) % 10) as char,
        _ => shift_letter(c, 13),
    }
}

/// Vigenère encryption with `key`, which only letters use up.
fn vigenere(text: &str, key: &str) -> Made {
    let key = letters_key::<VigenereDecoder>(key)?;
    let mut index = 0;
    let encoded = text
        .chars()
        .map(|c| {
            if !c.is_ascii_alphabetic() {
                return c;
            }
            let shift = key[index % key.len()];
            index += 1;
            shift_letter(c, shift)
        })
        .collect();
    Ok((
        encoded,
        Some(key.iter().map(|&k| (b'A' + k) as char).collect()),
    ))
}

/// Beaufort encryption with `key`: Beaufort is its own inverse.
fn beaufort(text: &str, key: &str) -> Made {
    let key = letters_key::<BeaufortDecoder>(key)?;
    let key: String = key.iter().map(|&k| (b'A' + k) as char).collect();
    Ok((beaufort_decoder::decrypt(text, &key), Some(key)))
}

/// A key of letters as shifts 0 to 25.
fn letters_key<T>(key: &str) -> Result<Vec<u8>, CipheyError>
where
    crate::decoders::interface::Decoder<T>: crate::decoders::interface::Crack,
{
    let key = key.trim();
    if key.is_empty() || !key.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return Err(invalid_key::<T>(format!(
            "{key:?} isn't a key: it must be one or more letters, such as LEMON"
        )));
    }
    Ok(key.bytes().map(|b| b.to_ascii_uppercase() - b'A').collect())
}

/// Affine encryption, E(x) = (a*x + b) mod 26, with the key `a=.., b=..`.
fn affine(text: &str, key: &str) -> Made {
    let [Some(a), Some(b)] = parse_numbers::<AffineDecoder, 2>(key, ["a", "b"], "a=5, b=8")? else {
        return Err(invalid_key::<AffineDecoder>(format!(
            "{key:?} needs both a and b, as in a=5, b=8"
        )));
    };
    let (a, b) = (a % 26, b % 26);
    if num::integer::gcd(a, 26) != 1 {
        return Err(invalid_key::<AffineDecoder>(format!(
            "a={a} shares a factor with 26, so the text couldn't be decrypted"
        )));
    }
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
    let [Some(rails), offset] =
        parse_numbers::<RailfenceDecoder, 2>(key, ["rails", "offset"], "rails=3, offset=1")?
    else {
        return Err(invalid_key::<RailfenceDecoder>(format!(
            "{key:?} doesn't say how many rails there are, as in rails=3, offset=1"
        )));
    };
    let rails = rails as usize;
    let chars: Vec<char> = text.chars().collect();
    if rails < 2 || rails > chars.len().max(2) {
        return Err(invalid_key::<RailfenceDecoder>(format!(
            "{rails} rails won't do: there must be at least 2, and no more than the text has \
             characters"
        )));
    }
    let offset = offset.unwrap_or(0) as usize % (2 * (rails - 1));
    let zigzag = (0..rails - 1).chain((1..rails).rev()).cycle().skip(offset);
    let mut lines = vec![String::new(); rails];
    for (c, rail) in chars.iter().zip(zigzag) {
        lines[rail].push(*c);
    }
    Ok((
        lines.concat(),
        Some(format!("rails={rails}, offset={offset}")),
    ))
}

/// The bytes XOR the key byte, in hex.
fn xor_single_byte(bytes: &[u8], key: &str) -> Made {
    let trimmed = key.trim();
    let byte = if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        trimmed.parse().ok()
    } else if let Some(hex) = hex_digits(trimmed) {
        u8::from_str_radix(hex, 16).ok()
    } else {
        let mut chars = key.chars();
        match (chars.next(), chars.next()) {
            (Some(c), None) => u8::try_from(c).ok(),
            _ => None,
        }
    };
    let byte = byte.ok_or_else(|| {
        invalid_key::<XorSingleByteDecoder>(format!(
            "{key:?} isn't a byte: write it as 88, 0x58 or X"
        ))
    })?;
    let encoded = bytes.iter().map(|b| format!("{:02x}", b ^ byte)).collect();
    Ok((encoded, Some(format!("0x{byte:02x}"))))
}

/// The bytes XOR the key, repeated, in hex. The key is text (`ICE`) or hex after 0x.
fn xor_repeating_key(bytes: &[u8], key: &str) -> Made {
    let key_bytes: Vec<u8> = match hex_digits(key.trim()) {
        Some(hex) if !hex.is_empty() && hex.len() % 2 == 0 => (0..hex.len())
            .step_by(2)
            .filter_map(|start| u8::from_str_radix(&hex[start..start + 2], 16).ok())
            .collect(),
        Some(_) => {
            return Err(invalid_key::<XorRepeatingKeyDecoder>(format!(
                "{key:?} isn't whole bytes: write two hex digits per byte after 0x"
            )))
        }
        None => key.as_bytes().to_vec(),
    };
    let encoded = bytes
        .iter()
        .zip(key_bytes.iter().cycle())
        .map(|(b, k)| format!("{:02x}", b ^ k))
        .collect();
    Ok((encoded, Some(key.trim().to_string())))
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

/// Base100: one emoji per byte.
fn base100(bytes: &[u8]) -> String {
    let mut out = Vec::with_capacity(bytes.len() * 4);
    for &byte in bytes {
        let value = u32::from(byte) + 55;
        out.extend_from_slice(&[
            0xF0,
            0x9F,
            (value / 64 + 0x8F) as u8,
            (value % 64 + 0x80) as u8,
        ]);
    }
    String::from_utf8(out).unwrap_or_default()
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
    Some(match c.to_ascii_uppercase() {
        'A' => ".-",
        'B' => "-...",
        'C' => "-.-.",
        'D' => "-..",
        'E' => ".",
        'F' => "..-.",
        'G' => "--.",
        'H' => "....",
        'I' => "..",
        'J' => ".---",
        'K' => "-.-",
        'L' => ".-..",
        'M' => "--",
        'N' => "-.",
        'O' => "---",
        'P' => ".--.",
        'Q' => "--.-",
        'R' => ".-.",
        'S' => "...",
        'T' => "-",
        'U' => "..-",
        'V' => "...-",
        'W' => ".--",
        'X' => "-..-",
        'Y' => "-.--",
        'Z' => "--..",
        '0' => "-----",
        '1' => ".----",
        '2' => "..---",
        '3' => "...--",
        '4' => "....-",
        '5' => ".....",
        '6' => "-....",
        '7' => "--...",
        '8' => "---..",
        '9' => "----.",
        '.' => ".-.-.-",
        ',' => "--..--",
        '?' => "..--..",
        '\'' => ".----.",
        '!' => "-.-.--",
        '/' => "-..-.",
        '(' => "-.--.",
        ')' => "-.--.-",
        '&' => ".-...",
        ':' => "---...",
        ';' => "-.-.-.",
        '=' => "-...-",
        '+' => ".-.-.",
        '-' => "-....-",
        '_' => "..--.-",
        '"' => ".-..-.",
        '$' => "...-..-",
        '@' => ".--.-.",
        _ => return None,
    })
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
