//! Decrypting with a known key: the `*_with_key` functions, and the keys
//! [`decode_with`](super::decode_with) parses for them.

use super::{decrypted, name_of, Decoded, KeySupport};
use crate::decoders::affine_decoder::{self, AffineDecoder};
use crate::decoders::beaufort_decoder::{self, BeaufortDecoder};
use crate::decoders::bifid_decoder::{self, BifidDecoder};
use crate::decoders::caesar_decoder::{self, CaesarDecoder};
use crate::decoders::four_square_decoder::{self, FourSquareDecoder};
use crate::decoders::fractionated_morse_decoder::{self, FractionatedMorseDecoder};
use crate::decoders::hill_decoder::{self, HillDecoder, KeyError};
use crate::decoders::interface::{bytes_to_string, Crack, Decoder};
use crate::decoders::monoalphabetic_substitution_decoder::{
    self, MonoalphabeticSubstitutionDecoder,
};
use crate::decoders::nihilist_substitution_decoder::{self, NihilistSubstitutionDecoder};
use crate::decoders::playfair_decoder::{self, PlayfairDecoder};
use crate::decoders::railfence_decoder::{self, RailfenceDecoder};
use crate::decoders::rot47_decoder::{self, ROT47Decoder};
use crate::decoders::trifid_decoder::{self, TrifidDecoder};
use crate::decoders::two_square_decoder::{self, Layout, TwoSquareDecoder};
use crate::decoders::vigenere_autokey_decoder::{self, VigenereAutokeyDecoder};
use crate::decoders::vigenere_decoder::{self, VigenereDecoder};
use crate::decoders::xor_repeating_key_decoder::{self, XorRepeatingKeyDecoder};
use crate::decoders::xor_single_byte_decoder::{self, XorSingleByteDecoder};
use crate::CipheyError;

/// Decrypts the Caesar cipher with a known shift.
///
/// `shift` is how far each letter moves forward to decode, the key
/// [`caesar`](super::caesar) reports, taken mod 26: 13 decodes ROT13, and text encrypted
/// with the classic shift of 3 decodes with 23, or -3. Only ASCII letters change.
///
/// ```
/// use ciphey::decoders::caesar_with_key;
///
/// assert_eq!(caesar_with_key("Uryyb jbeyq", 13).candidates[0].text, "Hello world");
///
/// let decoded = caesar_with_key("Khoor zruog", -3);
/// assert_eq!(decoded.candidates[0].text, "Hello world");
/// assert_eq!(decoded.candidates[0].key.as_deref(), Some("23"));
/// ```
pub fn caesar_with_key(text: &str, shift: i64) -> Decoded {
    let shift = shift.rem_euclid(26) as u8;
    decrypted::<CaesarDecoder>(vec![(
        caesar_decoder::caesar(text, shift),
        shift.to_string(),
    )])
}

/// Decrypts ROT47, or another rotation of the 94 printable ASCII characters `!` to `~`.
///
/// `shift` is how far each of them moves forward to decode, taken mod 94. ROT47 is 47,
/// which undoes itself.
///
/// ```
/// let decoded = ciphey::decoders::rot47_with_key("96==@ H@C=5", 47);
/// assert_eq!(decoded.candidates[0].text, "hello world");
/// ```
pub fn rot47_with_key(text: &str, shift: i64) -> Decoded {
    let shift = shift.rem_euclid(94) as u8;
    decrypted::<ROT47Decoder>(vec![(
        rot47_decoder::rot47_to_alphabet(text, shift),
        shift.to_string(),
    )])
}

/// Decrypts the Vigenère cipher with a known key.
///
/// The key is ASCII letters in either case, such as `LEMON`. The text's letters are
/// decrypted with the key's letters in turn; anything else is copied and uses up no key
/// letter.
///
/// ```
/// let decoded = ciphey::decoders::vigenere_with_key("Rijvs uyvjn", "key")?;
/// assert_eq!(decoded.candidates[0].text, "Hello world");
/// assert_eq!(decoded.candidates[0].key.as_deref(), Some("KEY"));
/// # Ok::<(), ciphey::CipheyError>(())
/// ```
///
/// # Errors
///
/// [`CipheyError::InvalidKey`] if the key is empty or has anything but ASCII letters.
pub fn vigenere_with_key(text: &str, key: &str) -> Result<Decoded, CipheyError> {
    let key = letters_key::<VigenereDecoder>(key)?;
    Ok(decrypted::<VigenereDecoder>(vec![(
        vigenere_decoder::decrypt(text, &key),
        key,
    )]))
}

/// Decrypts the Vigenère autokey (autoclave) cipher with a known primer.
///
/// The primer is ASCII letters in either case, such as `QUEENLY`. The text's first letters
/// are decrypted with the primer's letters, and the rest with the plaintext's own letters
/// from the first on. Anything that isn't an ASCII letter is copied and uses up no key
/// letter.
///
/// ```
/// // Wikipedia's example
/// let decoded = ciphey::decoders::vigenere_autokey_with_key("QNXEPVYTWTWP", "queenly")?;
/// assert_eq!(decoded.candidates[0].text, "ATTACKATDAWN");
/// assert_eq!(decoded.candidates[0].key.as_deref(), Some("QUEENLY"));
/// # Ok::<(), ciphey::CipheyError>(())
/// ```
///
/// # Errors
///
/// [`CipheyError::InvalidKey`] if the primer is empty or has anything but ASCII letters.
pub fn vigenere_autokey_with_key(text: &str, primer: &str) -> Result<Decoded, CipheyError> {
    if primer.is_empty() || !primer.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return Err(invalid_key::<VigenereAutokeyDecoder>(format!(
            "{primer:?} isn't a primer: it must be one or more letters, such as QUEENLY"
        )));
    }
    let primer = primer.to_ascii_uppercase();
    Ok(decrypted::<VigenereAutokeyDecoder>(vec![(
        vigenere_autokey_decoder::decrypt(text, &primer),
        primer,
    )]))
}

/// Decrypts the Beaufort cipher with a known key.
///
/// The key is ASCII letters in either case, such as `LEMON`. Each of the text's letters
/// becomes the key letter minus it, P = K − C (mod 26), with the key's letters in turn;
/// anything else is copied and uses up no key letter. Beaufort is its own inverse, so this
/// also encrypts.
///
/// ```
/// // pycipher 0.5.2 Beaufort('LEMON').encipher('Hello world') is EABDZPQVDK
/// let decoded = ciphey::decoders::beaufort_with_key("Eabdz pqvdk", "lemon")?;
/// assert_eq!(decoded.candidates[0].text, "Hello world");
/// assert_eq!(decoded.candidates[0].key.as_deref(), Some("LEMON"));
/// # Ok::<(), ciphey::CipheyError>(())
/// ```
///
/// # Errors
///
/// [`CipheyError::InvalidKey`] if the key is empty or has anything but ASCII letters.
pub fn beaufort_with_key(text: &str, key: &str) -> Result<Decoded, CipheyError> {
    let key = letters_key::<BeaufortDecoder>(key)?;
    Ok(decrypted::<BeaufortDecoder>(vec![(
        beaufort_decoder::decrypt(text, &key),
        key,
    )]))
}

/// Decrypts the Affine cipher with a known key: text encrypted as E(x) = (a·x + b) mod 26
/// is decrypted as D(y) = a⁻¹·(y − b) mod 26.
///
/// Both numbers are taken mod 26, and `a` must be coprime with 26: 1, 3, 5, 7, 9, 11, 15,
/// 17, 19, 21, 23 or 25. Letters keep their case and anything else is copied.
///
/// ```
/// let decoded = ciphey::decoders::affine_with_key("IHHWVC SWFRCP", 5, 8)?;
/// assert_eq!(decoded.candidates[0].text, "AFFINE CIPHER");
/// assert_eq!(decoded.candidates[0].key.as_deref(), Some("a=5, b=8"));
/// # Ok::<(), ciphey::CipheyError>(())
/// ```
///
/// # Errors
///
/// [`CipheyError::InvalidKey`] if `a` isn't coprime with 26.
pub fn affine_with_key(text: &str, a: u32, b: u32) -> Result<Decoded, CipheyError> {
    let (reduced_a, reduced_b) = affine_coefficients(a, b)?;
    Ok(decrypted::<AffineDecoder>(vec![(
        affine_decoder::decrypt(text, reduced_a, reduced_b),
        format!("a={reduced_a}, b={reduced_b}"),
    )]))
}

/// Decrypts the Hill cipher with a known key.
///
/// `key` is the encryption matrix K, 2×2 or 3×3, rows in order, as
/// [`hill`](super::hill) reports it. The text was encrypted, as on Wikipedia and dCode, by
/// multiplying each block of letters (A = 0, …, Z = 25), as a column vector, by K mod 26;
/// it is decrypted with K⁻¹. Entries are taken mod 26. Letters keep their case and
/// anything else is copied.
///
/// ```
/// // Wikipedia's examples
/// let decoded = ciphey::decoders::hill_with_key("HIAT", [[3, 3], [2, 5]])?;
/// assert_eq!(decoded.candidates[0].text, "HELP");
/// assert_eq!(decoded.candidates[0].key.as_deref(), Some("[[3,3],[2,5]]"));
///
/// let decoded = ciphey::decoders::hill_with_key("POH", [[6, 24, 1], [13, 16, 10], [20, 17, 15]])?;
/// assert_eq!(decoded.candidates[0].text, "ACT");
/// # Ok::<(), ciphey::CipheyError>(())
/// ```
///
/// # Errors
///
/// [`CipheyError::InvalidKey`] if the key isn't 2×2 or 3×3, isn't invertible mod 26 (its
/// determinant must be coprime with 26), or the text's letters don't fill whole blocks of
/// its size.
pub fn hill_with_key<const N: usize>(
    text: &str,
    key: [[u32; N]; N],
) -> Result<Decoded, CipheyError> {
    let reason = match hill_decoder::decrypt(text, &key) {
        Ok(plaintext) => {
            // Some, since decrypt only succeeds with a 2×2 or 3×3 key
            let key = hill_decoder::format_key(&key).unwrap_or_default();
            return Ok(decrypted::<HillDecoder>(vec![(plaintext, key)]));
        }
        Err(KeyError::Size) => format!("the key is {N}x{N}: it must be 2x2 or 3x3"),
        Err(KeyError::Singular(determinant)) => format!(
            "{} isn't invertible mod 26: its determinant is {determinant} (mod 26), which \
             must be coprime with 26",
            hill_decoder::format_key(&key).unwrap_or_default()
        ),
        Err(KeyError::Length(letters)) => {
            format!("the text has {letters} letters, which isn't a whole number of blocks of {N}")
        }
    };
    Err(invalid_key::<HillDecoder>(reason))
}

/// Decrypts the rail fence cipher with a known number of rails and offset.
///
/// The plaintext was written in a zigzag over `rails` rails, starting `offset` steps into
/// the zigzag, and read off one rail after another. There must be at least 2 rails, and
/// no more than the text is long. The offset is taken mod the zigzag's length,
/// 2·(rails − 1).
///
/// ```
/// let decoded = ciphey::decoders::railfence_with_key("Hoo!el,Wrdl l", 3, 0)?;
/// assert_eq!(decoded.candidates[0].text, "Hello, World!");
/// assert_eq!(decoded.candidates[0].key.as_deref(), Some("rails=3, offset=0"));
/// # Ok::<(), ciphey::CipheyError>(())
/// ```
///
/// # Errors
///
/// [`CipheyError::InvalidKey`] if there are fewer than 2 rails, or more rails than the
/// text has bytes.
pub fn railfence_with_key(text: &str, rails: usize, offset: usize) -> Result<Decoded, CipheyError> {
    if rails < 2 {
        return Err(invalid_key::<RailfenceDecoder>(
            "there must be at least 2 rails",
        ));
    }
    if rails > text.len().max(2) {
        return Err(invalid_key::<RailfenceDecoder>(format!(
            "{rails} rails is more than the text is long"
        )));
    }
    let offset = offset % (2 * (rails - 1));
    Ok(decrypted::<RailfenceDecoder>(vec![(
        railfence_decoder::railfence_decoder(text, rails, offset),
        format!("rails={rails}, offset={offset}"),
    )]))
}

/// Decrypts single-byte XOR with a known key byte.
///
/// The ciphertext bytes are read from `text` the way the cracker reads them, whatever
/// their length: the bytes it spells in hex, if it is hex; otherwise its Base64 decoding,
/// if it is Base64, and its own bytes. Each reading gives a candidate. Bytes that aren't
/// UTF-8 come back one character per byte (Latin-1).
///
/// ```
/// let decoded = ciphey::decoders::xor_single_byte_with_key(
///     "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736",
///     0x58,
/// );
/// assert_eq!(decoded.candidates[0].text, "Cooking MC's like a pound of bacon");
/// assert!(decoded.candidates[0].is_plaintext());
/// ```
pub fn xor_single_byte_with_key(text: &str, key: u8) -> Decoded {
    decrypted::<XorSingleByteDecoder>(xor_decryptions(
        text,
        &[key],
        &xor_single_byte_decoder::format_key(key),
    ))
}

/// Decrypts XOR with a known key, repeated over the text.
///
/// The ciphertext is read from `text` as [`xor_single_byte_with_key`] reads it.
///
/// ```
/// // Cryptopals set 1 challenge 5
/// let decoded = ciphey::decoders::xor_repeating_key_with_key(
///     "0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c2a26226324272765272a282b2f20430a652e2c652a3124333a653e2b2027630c692b20283165286326302e27282f",
///     b"ICE",
/// )?;
/// assert_eq!(
///     decoded.candidates[0].text,
///     "Burning 'em, if you ain't quick and nimble\nI go crazy when I hear a cymbal",
/// );
/// # Ok::<(), ciphey::CipheyError>(())
/// ```
///
/// # Errors
///
/// [`CipheyError::InvalidKey`] if the key is empty.
pub fn xor_repeating_key_with_key(text: &str, key: &[u8]) -> Result<Decoded, CipheyError> {
    if key.is_empty() {
        return Err(invalid_key::<XorRepeatingKeyDecoder>(
            "the key must be at least one byte",
        ));
    }
    Ok(decrypted::<XorRepeatingKeyDecoder>(xor_decryptions(
        text,
        key,
        &xor_repeating_key_decoder::format_key(key),
    )))
}

/// Decrypts monoalphabetic substitution with a known key.
///
/// The key is 26 letters, the cipher letter of each plaintext letter A to Z:
/// `QWERTYUIOPASDFGHJKLZXCVBNM` says A was written as Q, B as W and so on. That is how
/// [`monoalphabetic_substitution`](super::monoalphabetic_substitution) reports the keys it
/// finds, with `?` for plaintext letters that don't occur. Letters keep their case and
/// anything else is copied.
///
/// ```
/// let decoded = ciphey::decoders::monoalphabetic_substitution_with_key(
///     "Itssg vgksr",
///     "QWERTYUIOPASDFGHJKLZXCVBNM",
/// )?;
/// assert_eq!(decoded.candidates[0].text, "Hello world");
/// # Ok::<(), ciphey::CipheyError>(())
/// ```
///
/// # Errors
///
/// [`CipheyError::InvalidKey`] if the key isn't 26 letters or `?`s, has a letter twice,
/// or doesn't say which letter one of the text's letters stands for.
pub fn monoalphabetic_substitution_with_key(text: &str, key: &str) -> Result<Decoded, CipheyError> {
    let letters: Vec<char> = key.chars().collect();
    if letters.len() != 26 || !letters.iter().all(|&c| c == '?' || c.is_ascii_alphabetic()) {
        return Err(invalid_key::<MonoalphabeticSubstitutionDecoder>(format!(
            "{key:?} isn't a key: it must be 26 letters, the cipher letter of each plaintext \
             letter A to Z, with ? for letters that aren't used"
        )));
    }
    // The plaintext letter of each cipher letter
    let mut plain_of = [None; 26];
    for (plain, cipher) in (0u8..).zip(letters.iter().map(char::to_ascii_uppercase)) {
        if cipher == '?' {
            continue;
        }
        let slot = &mut plain_of[letter_index(cipher)];
        if slot.is_some() {
            return Err(invalid_key::<MonoalphabeticSubstitutionDecoder>(format!(
                "{cipher} is in the key twice"
            )));
        }
        *slot = Some(plain);
    }
    let missing = text
        .chars()
        .filter(char::is_ascii_alphabetic)
        .map(|c| c.to_ascii_uppercase())
        .find(|&c| plain_of[letter_index(c)].is_none());
    if let Some(missing) = missing {
        return Err(invalid_key::<MonoalphabeticSubstitutionDecoder>(format!(
            "the key doesn't say which letter {missing} stands for"
        )));
    }
    let table = plain_of.map(Option::unwrap_or_default);
    Ok(decrypted::<MonoalphabeticSubstitutionDecoder>(vec![(
        monoalphabetic_substitution_decoder::decrypt(text, &table),
        letters.iter().map(char::to_ascii_uppercase).collect(),
    )]))
}

/// Decrypts the Playfair cipher with a known key.
///
/// The key is the keyword the square was made from, such as `PLAYFAIR EXAMPLE`, or the
/// square itself, its 25 letters row by row, as [`playfair`](super::playfair) reports it.
/// A keyword's square starts with its letters, each once and with J as I, and goes on with
/// the rest of the alphabet. Spaces in the key are ignored.
///
/// The letters of the text are decrypted in pairs, with J read as I, and everything else
/// is dropped. The plaintext is upper case and keeps the X fillers, and the key comes back
/// as the square. Text with an odd number of letters isn't Playfair ciphertext and gives
/// no candidates.
///
/// ```
/// let decoded = ciphey::decoders::playfair_with_key(
///     "BMODZBXDNABEKUDMUIXMMOUVIF",
///     "playfair example",
/// )?;
/// assert_eq!(decoded.candidates[0].text, "HIDETHEGOLDINTHETREXESTUMP");
/// assert_eq!(decoded.candidates[0].key.as_deref(), Some("PLAYFIREXMBCDGHKNOQSTUVWZ"));
/// # Ok::<(), ciphey::CipheyError>(())
/// ```
///
/// # Errors
///
/// [`CipheyError::InvalidKey`] if the key has no letters, or anything but letters and
/// spaces.
pub fn playfair_with_key(text: &str, key: &str) -> Result<Decoded, CipheyError> {
    let square = playfair_decoder::square_from_keyword(key).ok_or_else(|| {
        invalid_key::<PlayfairDecoder>(format!(
            "{key:?} isn't a key: it must be a keyword in letters, such as PLAYFAIR \
             EXAMPLE, or the 25 letters of the square"
        ))
    })?;
    let key = playfair_decoder::square_string(&square);
    Ok(decrypted::<PlayfairDecoder>(
        playfair_decoder::decipher_text(text, &square)
            .map(|plaintext| (plaintext, key))
            .into_iter()
            .collect(),
    ))
}

/// Decrypts the Bifid cipher with a known key.
///
/// `keyword` is the keyword the square was made from, such as `CIPHEY`, or the square itself,
/// its 25 letters row by row. A keyword's square starts with its letters, each once and with J
/// as I, and goes on with the rest of the alphabet. `period` is the length of the blocks, or
/// `None` if the whole message is one.
///
/// The letters of the text are decrypted with J read as I, and everything else stays where it
/// is. Spaces that only split the text into groups are dropped.
///
/// ```
/// // Wikipedia's example
/// let square = "BGWKZQPNDSIOAXEFCLUMTHYVR";
/// let decoded = ciphey::decoders::bifid_with_key("UAEOLWRINS", square, None)?;
/// assert_eq!(decoded.candidates[0].text, "FLEEATONCE");
///
/// let decoded = ciphey::decoders::bifid_with_key("YYMZZ DCHXZ DTATK", "ciphey", Some(5))?;
/// assert_eq!(decoded.candidates[0].text, "DEFENDTHEEASTWA");
/// assert_eq!(decoded.candidates[0].key.as_deref(), Some("CIPHEY, period=5"));
/// # Ok::<(), ciphey::CipheyError>(())
/// ```
///
/// # Errors
///
/// [`CipheyError::InvalidKey`] if the keyword has no letters, or anything but letters and
/// spaces, or if the period is 0.
pub fn bifid_with_key(
    text: &str,
    keyword: &str,
    period: Option<usize>,
) -> Result<Decoded, CipheyError> {
    let decryption = bifid_decoder::decrypt_with_keyword(text, keyword, period);
    let decryption = decryption.ok_or_else(|| {
        invalid_key::<BifidDecoder>(format!(
            "{keyword:?} with period {period:?} isn't a key: it must be a keyword in letters, \
             such as CIPHEY, or the 25 letters of the square, and a period of 1 or more, or none"
        ))
    })?;
    Ok(decrypted::<BifidDecoder>(vec![decryption]))
}

/// Decrypts the Trifid cipher with a known key.
///
/// `keyword` is the keyword the cube was made from, such as `CIPHEY`, or the cube itself, its 27
/// symbols layer by layer. A keyword's cube starts with its letters, each once, and goes on with
/// the rest of the alphabet and the 27th symbol. That is one of `+#_*&@$%.` that the text has, or a
/// full stop. If `keyword` has a symbol that isn't a letter, it is that one, and it stays where it
/// is among the letters. `period` is the length of the blocks, or `None` if the whole message is
/// one.
///
/// Everything but the letters and the 27th symbol stays where it is. Spaces that only split the
/// text into groups are dropped.
///
/// ```
/// // Wikipedia's example
/// let keyword = "FELIX MARIE DELASTELLE";
/// let decoded = ciphey::decoders::trifid_with_key("FMJFV OISSU FTFPU FEQQC", keyword, Some(5))?;
/// assert_eq!(decoded.candidates[0].text, "AIDETOILECIELTAIDERA");
///
/// let decoded = ciphey::decoders::trifid_with_key("BOJN+", "A", None)?;
/// assert_eq!(decoded.candidates[0].text, "HELLO");
/// # Ok::<(), ciphey::CipheyError>(())
/// ```
///
/// # Errors
///
/// [`CipheyError::InvalidKey`] if the keyword has no letters, a digit, or two different symbols
/// that aren't letters, or if the period is 0.
pub fn trifid_with_key(
    text: &str,
    keyword: &str,
    period: Option<usize>,
) -> Result<Decoded, CipheyError> {
    let Some(decryption) = trifid_decoder::decrypt_with_keyword(text, keyword, period) else {
        return Err(invalid_key::<TrifidDecoder>(format!(
            "{keyword:?} with period {period:?} isn't a key: it must be a keyword, such as \
             CIPHEY, or the 27 symbols of the cube, and a period of 1 or more, or none"
        )));
    };
    Ok(decrypted::<TrifidDecoder>(vec![decryption]))
}

/// Decrypts the Nihilist substitution cipher with a known key.
///
/// `square` is the keyword the 5×5 square was made from, such as `ZEBRAS`, or the square itself,
/// its 25 letters row by row. A keyword's square starts with its letters, each once, and goes on
/// with the rest of the alphabet without J, which is written as I. `key` is the word whose numbers
/// were added to those of the plaintext.
///
/// The numbers can have separators or not, and those above 99 can be written without the hundred.
/// Text with anything else, or with numbers that this key can't make, gives no candidates. If the
/// digits can be split into numbers in two ways, there are two.
///
/// ```
/// // dCode's example, with a square that has no W
/// let square = "ABCDEFGHIJKLMNOPQRSTUVXYZ";
/// let decoded = ciphey::decoders::nihilist_substitution_with_key("83782964437669", square, "VODKA")?;
/// assert_eq!(decoded.candidates[0].text, "KREMLIN");
/// # Ok::<(), ciphey::CipheyError>(())
/// ```
///
/// # Errors
///
/// [`CipheyError::InvalidKey`] if `square` or `key` is empty or has anything but ASCII letters and
/// spaces, or if `key` has a letter that the square doesn't have.
pub fn nihilist_substitution_with_key(
    text: &str,
    square: &str,
    key: &str,
) -> Result<Decoded, CipheyError> {
    let decryptions = nihilist_substitution_decoder::decrypt_with_key(text, square, key);
    let decryptions = decryptions.ok_or_else(|| {
        invalid_key::<NihilistSubstitutionDecoder>(format!(
            "{square:?} and {key:?} aren't the keyword of a square, or its 25 letters, and a key \
             made of its letters, such as ZEBRAS and RUSSIAN"
        ))
    })?;
    Ok(decrypted::<NihilistSubstitutionDecoder>(decryptions))
}

/// Decrypts the four-square cipher with a known key.
///
/// The key is the keywords the two keyed squares were made from, `top_right` and
/// `bottom_left`, or the squares themselves, their 25 letters row by row. A keyword's square
/// starts with its letters, each once, and goes on with the rest of the alphabet.
///
/// The letters of the text are decrypted in pairs, and everything else is dropped. The squares
/// have no J (written as I) or no Q. If neither the text nor the key tells which, there are
/// two candidates, with the one that reads more like English first. Text with both letters, or
/// with an odd number of letters, isn't four-square ciphertext and gives none.
///
/// ```
/// let decoded = ciphey::decoders::four_square_with_key("FYGMKYHOBXMFKKKIMD", "example", "keyword")?;
/// assert_eq!(decoded.candidates[0].text, "HELPMEOBIWANKENOBI");
/// assert_eq!(decoded.candidates[0].key.as_deref(), Some("EXAMPLE KEYWORD"));
/// # Ok::<(), ciphey::CipheyError>(())
/// ```
///
/// # Errors
///
/// [`CipheyError::InvalidKey`] if a keyword is empty or has anything but ASCII letters.
pub fn four_square_with_key(
    text: &str,
    top_right: &str,
    bottom_left: &str,
) -> Result<Decoded, CipheyError> {
    let keywords = [top_right, bottom_left];
    check_squares::<FourSquareDecoder>(keywords)?;
    Ok(decrypted::<FourSquareDecoder>(
        four_square_decoder::decrypt_with_keywords(text, keywords),
    ))
}

/// An error if one of `keywords` can't be made into a square: it is empty or has anything but
/// ASCII letters.
fn check_squares<T>(keywords: [&str; 2]) -> Result<(), CipheyError>
where
    Decoder<T>: Crack,
{
    for keyword in keywords {
        if keyword.is_empty() || !keyword.bytes().all(|byte| byte.is_ascii_alphabetic()) {
            return Err(invalid_key::<T>(format!(
                "{keyword:?} isn't a keyword in letters, such as EXAMPLE, or the 25 letters of \
                 a square"
            )));
        }
    }
    Ok(())
}

/// Decrypts Fractionated Morse with a known key.
///
/// `keyword` is the keyword the alphabet was made from, such as `ROUNDTABLE`, or the alphabet
/// itself: the 26 letters of the triplets from `...` to `xx-`. A keyword's alphabet starts with its
/// letters, each once, and goes on with the rest of the alphabet. Spaces in it are ignored.
///
/// The plaintext comes back upper case. Dots and dashes that aren't a character become `?`, and
/// anything in `text` that isn't a letter is left out.
///
/// ```
/// // The American Cryptogram Association's example
/// let decoded = ciphey::decoders::fractionated_morse_with_key("CBIIL TMHVV FL", "round table")?;
/// assert_eq!(decoded.candidates[0].text, "COME AT ONCE");
/// # Ok::<(), ciphey::CipheyError>(())
/// ```
///
/// # Errors
///
/// [`CipheyError::InvalidKey`] if the keyword is empty or has anything but ASCII letters.
pub fn fractionated_morse_with_key(text: &str, keyword: &str) -> Result<Decoded, CipheyError> {
    let Some(decryption) = fractionated_morse_decoder::decrypt_with_keyword(text, keyword) else {
        return Err(invalid_key::<FractionatedMorseDecoder>(format!(
            "{keyword:?} isn't a key: it must be a keyword, such as ROUNDTABLE, or the 26 letters \
             of the triplets"
        )));
    };
    Ok(decrypted::<FractionatedMorseDecoder>(vec![decryption]))
}

/// Decrypts the two-square cipher with a known key.
///
/// The key is the keywords of the first (top or left) and the second square, or their 25 letters
/// row by row. The squares can be one above the other or side by side, and the letters of a pair
/// in either order, so there are up to four candidates, or eight if nothing tells whether J or Q
/// is missing from the squares. The one that reads most like English is the first. The key of a
/// candidate ends with its layout, such as `vertical`, and
/// [`decode_with`](super::decode_with) takes that as well.
///
/// The plaintext comes back upper case and without spaces. Text with both J and Q, or with an
/// odd number of letters, isn't two-square ciphertext and gives none.
///
/// ```
/// let decoded = ciphey::decoders::two_square_with_key("HEDLXWSDJYANHOTKDG", "example", "keyword")?;
/// assert_eq!(decoded.candidates[0].text, "HELPMEOBIWANKENOBI");
/// assert_eq!(decoded.candidates[0].key.as_deref(), Some("EXAMPLE KEYWORD, vertical"));
/// # Ok::<(), ciphey::CipheyError>(())
/// ```
///
/// # Errors
///
/// [`CipheyError::InvalidKey`] if a keyword is empty or has anything but ASCII letters.
pub fn two_square_with_key(text: &str, first: &str, second: &str) -> Result<Decoded, CipheyError> {
    two_square_with_layout(text, [first, second], None)
}

/// [`two_square_with_key`], with only one layout if there is a `layout`.
fn two_square_with_layout(
    text: &str,
    keywords: [&str; 2],
    layout: Option<Layout>,
) -> Result<Decoded, CipheyError> {
    check_squares::<TwoSquareDecoder>(keywords)?;
    Ok(decrypted::<TwoSquareDecoder>(
        two_square_decoder::decrypt_with_keywords(text, keywords, layout),
    ))
}

/// Caesar's key for [`decode_with`](super::decode_with).
pub(super) const CAESAR: KeySupport = KeySupport {
    example: "13",
    format: "A whole number, the shift that decodes the text (taken mod 26), as the cracker \
             reports it: 13 for ROT13, 23 or -3 to undo the classic shift of 3.",
    decrypt: caesar_key,
};

/// ROT47's key for [`decode_with`](super::decode_with).
pub(super) const ROT47: KeySupport = KeySupport {
    example: "47",
    format: "A whole number, the rotation of the printable ASCII characters that decodes \
             the text (taken mod 94): 47 for ROT47.",
    decrypt: rot47_key,
};

/// Vigenère's key for [`decode_with`](super::decode_with).
pub(super) const VIGENERE: KeySupport = KeySupport {
    example: "LEMON",
    format: "The keyword, in letters: LEMON.",
    decrypt: vigenere_key,
};

/// The Vigenère autokey's key for [`decode_with`](super::decode_with).
pub(super) const VIGENERE_AUTOKEY: KeySupport = KeySupport {
    example: "QUEENLY",
    format: "The primer, in letters: QUEENLY.",
    decrypt: vigenere_autokey_key,
};

/// Beaufort's key for [`decode_with`](super::decode_with).
pub(super) const BEAUFORT: KeySupport = KeySupport {
    example: "LEMON",
    format: "The keyword, in letters: LEMON.",
    decrypt: beaufort_key,
};

/// Affine's key for [`decode_with`](super::decode_with).
pub(super) const AFFINE: KeySupport = KeySupport {
    example: "a=5, b=8",
    format: "a and b of E(x) = (a*x + b) mod 26, as the cracker reports them: a=5, b=8 \
             (or 5, 8). a must be coprime with 26.",
    decrypt: affine_key,
};

/// Hill's key for [`decode_with`](super::decode_with).
pub(super) const HILL: KeySupport = KeySupport {
    example: "[[3,3],[2,5]]",
    format: "The encryption matrix, 2x2 or 3x3, rows in order, as the cracker reports it: \
             [[3,3],[2,5]] (or 3 3 2 5), or its entries as one word of letters with A = 0: \
             GYBNQKURP is [[6,24,1],[13,16,10],[20,17,15]].",
    decrypt: hill_key,
};

/// The rail fence's key for [`decode_with`](super::decode_with).
pub(super) const RAILFENCE: KeySupport = KeySupport {
    example: "rails=3, offset=1",
    format: "The number of rails, and the offset into the zigzag if it isn't 0: 3, \
             rails=3, offset=1 (or 3, 1).",
    decrypt: railfence_key,
};

/// Single-byte XOR's key for [`decode_with`](super::decode_with).
pub(super) const XOR_SINGLE_BYTE: KeySupport = KeySupport {
    example: "0x58",
    format: "The key byte, as a number (88), in hex (0x58, as the cracker reports it) or \
             as one character (X).",
    decrypt: xor_single_byte_key,
};

/// Repeating-key XOR's key for [`decode_with`](super::decode_with).
pub(super) const XOR_REPEATING_KEY: KeySupport = KeySupport {
    example: "ICE",
    format: "The key as text (ICE), or as bytes in hex after 0x (0x494345).",
    decrypt: xor_repeating_key_key,
};

/// Monoalphabetic substitution's key for [`decode_with`](super::decode_with).
pub(super) const MONOALPHABETIC_SUBSTITUTION: KeySupport = KeySupport {
    example: "QWERTYUIOPASDFGHJKLZXCVBNM",
    format: "26 letters, the cipher letter of each plaintext letter A to Z, with ? for \
             letters the text doesn't use, as the cracker reports it: \
             QWERTYUIOPASDFGHJKLZXCVBNM.",
    decrypt: monoalphabetic_substitution_key,
};

/// Playfair's key for [`decode_with`](super::decode_with).
pub(super) const PLAYFAIR: KeySupport = KeySupport {
    example: "KEYWORD",
    format: "The keyword (PLAYFAIR EXAMPLE), or the 25 letters of the square row by row, as \
             the cracker reports it: PLAYFIREXMBCDGHKNOQSTUVWZ.",
    decrypt: playfair_with_key,
};

/// Bifid's key for [`decode_with`](super::decode_with).
pub(super) const BIFID: KeySupport = KeySupport {
    example: "KEYWORD, period=5",
    format: "The keyword, or the 25 letters of the square row by row, and the period if the \
             message is split into blocks, as the cracker reports them: CIPHEY, period=5 (or \
             CIPHEY 5).",
    decrypt: bifid_key,
};

/// Trifid's key for [`decode_with`](super::decode_with).
pub(super) const TRIFID: KeySupport = KeySupport {
    example: "KEYWORD, period=5",
    format: "The keyword, or the 27 symbols of the cube layer by layer, and the period if the \
             message is split into blocks, as the cracker reports them: CIPHEY, period=5 (or \
             CIPHEY 5).",
    decrypt: trifid_key,
};

/// Nihilist substitution's key for [`decode_with`](super::decode_with).
pub(super) const NIHILIST_SUBSTITUTION: KeySupport = KeySupport {
    example: "square=ZEBRAS, key=RUSSIAN",
    format: "The keyword of the square, or its 25 letters row by row, and the key, as the cracker \
             reports them: square=ZEBRAS, key=RUSSIAN (or ZEBRAS RUSSIAN).",
    decrypt: nihilist_substitution_key,
};

/// Fractionated Morse's key for [`decode_with`](super::decode_with).
pub(super) const FRACTIONATED_MORSE: KeySupport = KeySupport {
    example: "ROUNDTABLE",
    format: "The keyword, or the 26 letters of the triplets from ... to xx-, as the cracker \
             reports them: ROUNDTABLE.",
    decrypt: fractionated_morse_with_key,
};

/// Four-square's key for [`decode_with`](super::decode_with).
pub(super) const FOUR_SQUARE: KeySupport = KeySupport {
    example: "EXAMPLE KEYWORD",
    format: "The keywords of the top right and bottom left squares, as the cracker reports \
             them: EXAMPLE KEYWORD. Or the 25 letters of each square, row by row.",
    decrypt: four_square_key,
};

/// Two-square's key for [`decode_with`](super::decode_with).
pub(super) const TWO_SQUARE: KeySupport = KeySupport {
    example: "EXAMPLE KEYWORD",
    format: "The keywords of the first (top or left) and the second square, or the 25 letters of \
             each square, row by row: EXAMPLE KEYWORD. The layout can follow, as the cracker \
             reports it: vertical or horizontal, then pairs reversed if they are. Without it \
             every layout is tried.",
    decrypt: two_square_key,
};

/// [`caesar_with_key`] with the key written as [`CAESAR`] says.
fn caesar_key(text: &str, key: &str) -> Result<Decoded, CipheyError> {
    Ok(caesar_with_key(text, parse_integer::<CaesarDecoder>(key)?))
}

/// [`rot47_with_key`] with the key written as [`ROT47`] says.
fn rot47_key(text: &str, key: &str) -> Result<Decoded, CipheyError> {
    Ok(rot47_with_key(text, parse_integer::<ROT47Decoder>(key)?))
}

/// [`vigenere_with_key`] with the key written as [`VIGENERE`] says.
fn vigenere_key(text: &str, key: &str) -> Result<Decoded, CipheyError> {
    vigenere_with_key(text, key.trim())
}

/// [`vigenere_autokey_with_key`] with the key written as [`VIGENERE_AUTOKEY`] says.
fn vigenere_autokey_key(text: &str, key: &str) -> Result<Decoded, CipheyError> {
    vigenere_autokey_with_key(text, key.trim())
}

/// [`beaufort_with_key`] with the key written as [`BEAUFORT`] says.
fn beaufort_key(text: &str, key: &str) -> Result<Decoded, CipheyError> {
    beaufort_with_key(text, key.trim())
}

/// [`bifid_with_key`] with the key written as [`BIFID`] says.
fn bifid_key(text: &str, key: &str) -> Result<Decoded, CipheyError> {
    let (keyword, period) = keyword_and_period(key);
    bifid_with_key(text, keyword, period)
}

/// [`trifid_with_key`] with the key written as [`TRIFID`] says.
fn trifid_key(text: &str, key: &str) -> Result<Decoded, CipheyError> {
    let (keyword, period) = keyword_and_period(key);
    trifid_with_key(text, keyword, period)
}

/// Splits a key like `CIPHEY, period=5`, `CIPHEY 5` or `CIPHEY`.
fn keyword_and_period(key: &str) -> (&str, Option<usize>) {
    let key = key.trim_end();
    let keyword = key.trim_end_matches(|c: char| c.is_ascii_digit());
    let period = match &key[keyword.len()..] {
        "" => None,
        // Too many digits for a number are too many for a message as well
        digits => Some(digits.parse().unwrap_or(usize::MAX)),
    };
    let keyword = keyword.trim_end_matches(|c: char| c.is_whitespace() || c == '=');
    let keyword = keyword.strip_suffix("period").unwrap_or(keyword);
    let keyword = keyword.trim_matches(|c: char| c.is_whitespace() || c == ',');
    (keyword, period)
}

/// [`nihilist_substitution_with_key`] with the key written as [`NIHILIST_SUBSTITUTION`] says.
fn nihilist_substitution_key(text: &str, key: &str) -> Result<Decoded, CipheyError> {
    match key_words(key)[..] {
        [square, key] => nihilist_substitution_with_key(
            text,
            square.strip_prefix("square=").unwrap_or(square),
            key.strip_prefix("key=").unwrap_or(key),
        ),
        _ => Err(invalid_key::<NihilistSubstitutionDecoder>(format!(
            "{key:?} isn't the keyword of a square and a key, as in ZEBRAS RUSSIAN"
        ))),
    }
}

/// [`four_square_with_key`] with the key written as [`FOUR_SQUARE`] says: two words separated
/// by spaces, commas or slashes.
fn four_square_key(text: &str, key: &str) -> Result<Decoded, CipheyError> {
    match key_words(key)[..] {
        [top_right, bottom_left] => four_square_with_key(text, top_right, bottom_left),
        _ => Err(invalid_key::<FourSquareDecoder>(format!(
            "{key:?} isn't two keywords, as in EXAMPLE KEYWORD"
        ))),
    }
}

/// The words of a key, which are separated by spaces, commas or slashes.
fn key_words(key: &str) -> Vec<&str> {
    key.split(|c: char| c.is_whitespace() || matches!(c, ',' | '/'))
        .filter(|word| !word.is_empty())
        .collect()
}

/// [`two_square_with_key`] with the key written as [`TWO_SQUARE`] says.
fn two_square_key(text: &str, key: &str) -> Result<Decoded, CipheyError> {
    let words = key_words(key);
    if let [first, second, name @ ..] = &words[..] {
        let layout = Layout::from_words(name);
        if name.is_empty() || layout.is_some() {
            return two_square_with_layout(text, [first, second], layout);
        }
    }
    Err(invalid_key::<TwoSquareDecoder>(format!(
        "{key:?} isn't two keywords and maybe a layout, as in EXAMPLE KEYWORD, vertical"
    )))
}

/// [`affine_with_key`] with the key written as [`AFFINE`] says.
fn affine_key(text: &str, key: &str) -> Result<Decoded, CipheyError> {
    let (a, b) = affine_numbers(key)?;
    affine_with_key(text, a, b)
}

/// `a` and `b` of an affine key written as [`AFFINE`] says.
pub(crate) fn affine_numbers(key: &str) -> Result<(u32, u32), CipheyError> {
    match parse_numbers::<AffineDecoder, 2>(key, ["a", "b"], "a=5, b=8")? {
        [Some(a), Some(b)] => Ok((a, b)),
        _ => Err(invalid_key::<AffineDecoder>(format!(
            "{key:?} needs both a and b, as in a=5, b=8"
        ))),
    }
}

/// `a` and `b` mod 26, if `a` is coprime with 26, so that the cipher can be undone.
pub(crate) fn affine_coefficients(a: u32, b: u32) -> Result<(u8, u8), CipheyError> {
    let (reduced_a, reduced_b) = ((a % 26) as u8, (b % 26) as u8);
    if affine_decoder::inverse_mod_26(reduced_a).is_none() {
        return Err(invalid_key::<AffineDecoder>(format!(
            "a = {a} isn't coprime with 26: it must be 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23 or 25 (mod 26)"
        )));
    }
    Ok((reduced_a, reduced_b))
}

/// [`hill_with_key`] with the key written as [`HILL`] says: 4 or 9 whole numbers separated
/// by spaces, commas, semicolons or brackets, or one word of 4 or 9 letters.
fn hill_key(text: &str, key: &str) -> Result<Decoded, CipheyError> {
    let invalid = || {
        invalid_key::<HillDecoder>(format!(
            "{key:?} isn't a key like [[3,3],[2,5]], 3 3 2 5 or GYBNQKURP: it must be the 4 \
             entries of a 2x2 matrix or the 9 of a 3x3 one"
        ))
    };
    let tokens: Vec<&str> = key
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '[' | ']' | '(' | ')'))
        .filter(|token| !token.is_empty())
        .collect();
    let entries: Vec<u32> = match tokens.as_slice() {
        [word] if word.bytes().all(|byte| byte.is_ascii_alphabetic()) => word
            .bytes()
            .map(|byte| u32::from(byte.to_ascii_uppercase() - b'A'))
            .collect(),
        _ => tokens
            .iter()
            .map(|token| {
                let entry: i64 = token.parse().map_err(|_| invalid())?;
                // Below 26 after rem_euclid, so the conversion can't fail
                u32::try_from(entry.rem_euclid(26)).map_err(|_| invalid())
            })
            .collect::<Result<_, _>>()?,
    };
    match *entries.as_slice() {
        [a, b, c, d] => hill_with_key(text, [[a, b], [c, d]]),
        [a, b, c, d, e, f, g, h, i] => hill_with_key(text, [[a, b, c], [d, e, f], [g, h, i]]),
        _ => Err(invalid()),
    }
}

/// [`railfence_with_key`] with the key written as [`RAILFENCE`] says.
fn railfence_key(text: &str, key: &str) -> Result<Decoded, CipheyError> {
    let (rails, offset) = railfence_numbers(key)?;
    railfence_with_key(text, rails, offset)
}

/// The rails and the offset (0 if not given) of a rail fence key written as [`RAILFENCE`]
/// says.
pub(crate) fn railfence_numbers(key: &str) -> Result<(usize, usize), CipheyError> {
    match parse_numbers::<RailfenceDecoder, 2>(key, ["rails", "offset"], "rails=3, offset=1")? {
        [Some(rails), offset] => Ok((rails as usize, offset.unwrap_or(0) as usize)),
        [None, _] => Err(invalid_key::<RailfenceDecoder>(format!(
            "{key:?} doesn't say how many rails there are, as in rails=3, offset=1"
        ))),
    }
}

/// [`xor_single_byte_with_key`] with the key written as [`XOR_SINGLE_BYTE`] says.
fn xor_single_byte_key(text: &str, key: &str) -> Result<Decoded, CipheyError> {
    Ok(xor_single_byte_with_key(text, xor_byte(key)?))
}

/// The byte of a single-byte XOR key written as [`XOR_SINGLE_BYTE`] says.
pub(crate) fn xor_byte(key: &str) -> Result<u8, CipheyError> {
    let trimmed = key.trim();
    let byte = if !trimmed.is_empty() && trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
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
    byte.ok_or_else(|| {
        invalid_key::<XorSingleByteDecoder>(format!(
            "{key:?} isn't a byte: write it as 88, 0x58 or X"
        ))
    })
}

/// [`xor_repeating_key_with_key`] with the key written as [`XOR_REPEATING_KEY`] says.
fn xor_repeating_key_key(text: &str, key: &str) -> Result<Decoded, CipheyError> {
    xor_repeating_key_with_key(text, &xor_key_bytes(key)?)
}

/// The bytes of a repeating XOR key written as [`XOR_REPEATING_KEY`] says: the bytes its
/// hex digits spell after `0x`, otherwise its own.
pub(crate) fn xor_key_bytes(key: &str) -> Result<Vec<u8>, CipheyError> {
    let Some(hex) = hex_digits(key.trim()) else {
        return Ok(key.as_bytes().to_vec());
    };
    if hex.is_empty() || hex.len() % 2 != 0 {
        return Err(invalid_key::<XorRepeatingKeyDecoder>(format!(
            "{key:?} isn't whole bytes: write two hex digits per byte after 0x, as in 0x494345"
        )));
    }
    Ok((0..hex.len())
        .step_by(2)
        // Two ASCII hex digits, so neither the slice nor the parse can fail
        .filter_map(|start| u8::from_str_radix(&hex[start..start + 2], 16).ok())
        .collect())
}

/// [`monoalphabetic_substitution_with_key`] with the key written as
/// [`MONOALPHABETIC_SUBSTITUTION`] says.
fn monoalphabetic_substitution_key(text: &str, key: &str) -> Result<Decoded, CipheyError> {
    monoalphabetic_substitution_with_key(text, key.trim())
}

/// A key of one or more ASCII letters, such as `LEMON`, in upper case.
pub(crate) fn letters_key<T>(key: &str) -> Result<String, CipheyError>
where
    Decoder<T>: Crack,
{
    if key.is_empty() || !key.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return Err(invalid_key::<T>(format!(
            "{key:?} isn't a key: it must be one or more letters, such as LEMON"
        )));
    }
    Ok(key.to_ascii_uppercase())
}

/// The digits of `0x...` or `0X...`, if `key` is hex digits after one of those.
pub(crate) fn hex_digits(key: &str) -> Option<&str> {
    key.strip_prefix("0x")
        .or_else(|| key.strip_prefix("0X"))
        .filter(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// `key` as a whole number.
pub(crate) fn parse_integer<T>(key: &str) -> Result<i64, CipheyError>
where
    Decoder<T>: Crack,
{
    key.trim()
        .parse()
        .map_err(|_| invalid_key::<T>(format!("{key:?} isn't a whole number")))
}

/// The numbers in `key` for each of `names`, given in order (`5, 8`) or by name
/// (`a=5, b=8`, in any order and case), separated by commas, semicolons or spaces. The
/// ones not given are `None`. `example` shows the right way in the error.
pub(crate) fn parse_numbers<T, const N: usize>(
    key: &str,
    names: [&str; N],
    example: &str,
) -> Result<[Option<u32>; N], CipheyError>
where
    Decoder<T>: Crack,
{
    let invalid = || invalid_key::<T>(format!("{key:?} isn't a key like {example}"));
    // "a = 5" is "a=5"
    let tight = key.split('=').map(str::trim).collect::<Vec<_>>().join("=");
    let mut values = [None; N];
    let parts = tight
        .split(|c: char| matches!(c, ',' | ';') || c.is_whitespace())
        .map(|part| part.trim_matches(|c| matches!(c, '(' | ')')))
        .filter(|part| !part.is_empty());
    for part in parts {
        let (slot, value) = match part.split_once('=') {
            Some((name, value)) => (
                names
                    .iter()
                    .position(|known| known.eq_ignore_ascii_case(name)),
                value,
            ),
            None => (values.iter().position(Option::is_none), part),
        };
        let slot = slot
            .filter(|&slot| values[slot].is_none())
            .ok_or_else(invalid)?;
        values[slot] = Some(value.parse().map_err(|_| invalid())?);
    }
    Ok(values)
}

/// The decryption of each reading of `text`'s bytes (see [`xor_views`]) with `key`,
/// repeated, each with `formatted_key` as its key.
fn xor_decryptions(text: &str, key: &[u8], formatted_key: &str) -> Vec<(String, String)> {
    xor_views(text)
        .iter()
        .map(|view| {
            let plaintext = xor_repeating_key_decoder::xor_with_key(view, key);
            (bytes_to_string(plaintext), formatted_key.to_string())
        })
        .collect()
}

/// The ciphertext bytes `text` can stand for, as the XOR crackers read them but whatever
/// their length: what it spells in hex, if it is hex; otherwise what it spells in Base64,
/// if it is Base64, and its own bytes.
fn xor_views(text: &str) -> Vec<Vec<u8>> {
    let trimmed = text.trim();
    if let Some(bytes) = xor_single_byte_decoder::hex_view(trimmed) {
        return vec![bytes];
    }
    let mut views: Vec<Vec<u8>> = xor_single_byte_decoder::decode_base64(trimmed)
        .into_iter()
        .collect();
    views.push(own_bytes(text));
    views
}

/// The bytes of `text`: one per character if all of them are below U+0100, as in text an
/// earlier decoder made from bytes, otherwise its UTF-8.
fn own_bytes(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| u8::try_from(c).ok())
        .collect::<Option<Vec<u8>>>()
        .unwrap_or_else(|| text.as_bytes().to_vec())
}

/// The position of an upper-case ASCII letter in the alphabet, 0 to 25.
fn letter_index(letter: char) -> usize {
    usize::from(letter as u8 - b'A')
}

/// A [`CipheyError::InvalidKey`] for `Decoder<T>`.
pub(crate) fn invalid_key<T>(reason: impl Into<String>) -> CipheyError
where
    Decoder<T>: Crack,
{
    CipheyError::InvalidKey {
        decoder: name_of::<T>(),
        reason: reason.into(),
    }
}
