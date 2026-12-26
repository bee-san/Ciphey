//! Full searches that need the single-byte XOR cracker (#1017).

use base64::{engine::general_purpose::STANDARD, Engine as _};
use ciphey::config::Config;
use ciphey::perform_cracking;
use ciphey::DecoderResult;

/// The fox pangram
const FOX: &str = "The quick brown fox jumps over the lazy dog";

/// Runs the full search on `input` with the default config. The cache is in memory, so
/// every search is a miss and nothing under `~/.ciphey` is read or written.
fn crack(input: &str) -> DecoderResult {
    let _ = ciphey::storage::database::DB_PATH.set(None);
    perform_cracking(input, Config::default())
        .unwrap_or_else(|e| panic!("search failed for {input:?}: {e}"))
        .unwrap_or_else(|| panic!("no plaintext found for {input:?}"))
}

/// The decoders on the path, in order
fn decoders(result: &DecoderResult) -> Vec<&'static str> {
    result.path.iter().map(|step| step.decoder).collect()
}

/// The key the XOR step reported
fn xor_key(result: &DecoderResult) -> Option<&str> {
    let step = result
        .path
        .iter()
        .find(|step| step.decoder == "Single-byte XOR")?;
    step.key.as_deref()
}

#[test]
fn cryptopals_hex() {
    // https://cryptopals.com/sets/1/challenges/3
    let result = crack("1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736");
    assert_eq!(result.text[0], "Cooking MC's like a pound of bacon");
    assert!(
        decoders(&result).contains(&"Single-byte XOR"),
        "{:?}",
        decoders(&result)
    );
    assert_eq!(xor_key(&result), Some("0x58"));
}

#[test]
fn high_bit_key_in_base64() {
    // Every byte has its high bit set, so the Base64 decoder alone gets nowhere
    let result = crack("l6um47K2qqCo46GxrLSt46Wsu+Optq6zsOOstaax47erpuOvorm646espA==");
    assert_eq!(result.text[0], FOX);
    assert!(
        decoders(&result).contains(&"Single-byte XOR"),
        "{:?}",
        decoders(&result)
    );
    assert_eq!(xor_key(&result), Some("0xc3"));
}

#[test]
fn ctf_flag_in_hex() {
    let result = crack("3c363b3d21226a28056b2905346a2e0569343928232a2e6b6a3427");
    assert_eq!(result.text[0], "flag{x0r_1s_n0t_3ncrypt10n}");
    assert!(
        decoders(&result).contains(&"Single-byte XOR"),
        "{:?}",
        decoders(&result)
    );
    assert_eq!(xor_key(&result), Some("0x5a"));
}

#[test]
fn base64_xor_base64() {
    // #808: Base64 of the pangram, XORed with 0x42, then Base64 again
    let result =
        crack("FAUqLgsKBHMjFQwwCwUIOyBxJjcLBRg0JwEAMyYVczUhOwA0Ji8UOwsKEC0YEQAxGxoydwsFEDQYNX9/");
    assert_eq!(result.text[0], FOX);
    assert_eq!(decoders(&result), ["Single-byte XOR", "Base64"]);
    assert_eq!(xor_key(&result), Some("0x42"));
}

/// The flag behind a message that the Discord bot was asked to decode. `CLV` is no word that
/// flags usually start with, and an MD5 hash isn't English.
const HASH_FLAG: &str = "CLV{43b4acdcbb71c75d1b69fbb80279732b}";

#[test]
fn flag_with_a_hash_from_discord() {
    let result =
        crack("1f100a27686f3e683d3f383f3e3e6b6d3f6b69386d3e6a653a3e3e646c6e6b656b6f6e3e21");
    assert_eq!(result.text[0], HASH_FLAG);
    assert_eq!(decoders(&result), ["Single-byte XOR"]);
    assert_eq!(xor_key(&result), Some("0x5c"));
}

#[test]
fn flag_with_a_hash_in_encodings() {
    for (input, decoder) in [
        (
            "Q0xWezQzYjRhY2RjYmI3MWM3NWQxYjY5ZmJiODAyNzk3MzJifQ==",
            "Base64",
        ),
        ("}b23797208bbf96b1d57c17bbcdca4b34{VLC", "Reverse"),
    ] {
        let result = crack(input);
        assert_eq!(result.text[0], HASH_FLAG);
        assert_eq!(decoders(&result), [decoder]);
    }
}

/// `text` XORed with `key`
fn xor(text: &str, key: u8) -> Vec<u8> {
    text.bytes().map(|byte| byte ^ key).collect()
}

/// The bytes in hex
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// `text` from its last character to its first
fn reverse(text: &str) -> String {
    text.chars().rev().collect()
}

/// Asserts that `input` is `plaintext` XORed with `key`, reversed or not
fn assert_xored(input: &str, plaintext: &str, key: u8, is_reversed: bool) {
    let result = crack(input);
    assert_eq!(result.text[0], plaintext, "{input:?}");
    let path: &[&str] = if is_reversed {
        &["Reverse", "Single-byte XOR"]
    } else {
        &["Single-byte XOR"]
    };
    assert_eq!(decoders(&result), path, "{input:?}");
    let key = format!("0x{key:02x}");
    assert_eq!(xor_key(&result), Some(key.as_str()), "{input:?}");
}

#[test]
fn reversed_base64_of_a_flag_from_discord() {
    // The prefix has a hyphen and no flag word, and the letters are no evidence of English
    let flag = "AXO-{CIPHER_TITAN}";
    assert_xored("c9GY1hWd+NHZpFHaipFDulHY", flag, 0x21, true);
    assert_xored("YHluDFpiaHFpZHN+dWh1YG9c", flag, 0x21, false);
}

#[test]
fn reversed_flags_are_found_in_base64_and_hex() {
    for (flag, key) in [
        ("AXO-{CIPHER_TITAN}", 0x58),
        ("SEKAI-{y0u_f0und_m3}", 0xc3),
        ("my_team{hidden_message}", 0x07),
        ("CLV{43b4acdcbb71c75d1b69fbb80279732b}", 0x5c),
        ("flag{7e1b9e3a55}", 0x5a),
        // The repeating-key cracker made `flag{ciucyqZrcrvdig}` of its hex
        ("dice{always_partake}", 0xb0),
    ] {
        let bytes = xor(flag, key);
        assert_xored(&reverse(&STANDARD.encode(&bytes)), flag, key, true);
        assert_xored(&reverse(&hex(&bytes)), flag, key, true);
        assert_xored(&hex(&bytes), flag, key, false);
    }
}

#[test]
fn reversed_cryptopals_hex() {
    assert_xored(
        &reverse("1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736"),
        "Cooking MC's like a pound of bacon",
        0x58,
        true,
    );
}
