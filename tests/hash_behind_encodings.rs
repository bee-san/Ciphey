//! Hashes that encodings lead to. No checker can read `9bc33b88eb5e31f1...`, so the search used to
//! find nothing in a hash behind Base64, however many layers it had taken off. And it stopped at
//! texts of 821 to 5,000 bytes, which the outer layers of a deep chain easily are.

mod common;

use std::time::Duration;

use ciphey::agent::{DecodeOutput, DecodeStatus};
use ciphey::detection::CheckerKind;
use ciphey::search::{Search, SearchOptions, SearchState};
use common::assert_cracked;
use data_encoding::{BASE32, BASE64, HEXLOWER};
use serial_test::serial;

/// A message somebody sent the Discord bot: a flag's hash in Base32, Base64, binary, the
/// hexadecimal codes of the bits, and Base64. The flag is `CYBERCOM{...}` with [`HASH`] in it.
const MESSAGE: &str = include_str!("test_fixtures/cybercom_base64_hex_binary_base64_base32");

/// What it says.
const HASH: &str = "9bc33b88eb5e31f11417ed34210798aaca133965852a4de49eaa6e662984f2da";

/// The layers of [`MESSAGE`], from the outside.
const LAYERS: [&str; 5] = ["Base64", "Hexadecimal", "Binary", "Base64", "Base32"];

/// The time limit is for unoptimised builds on CI.
fn options() -> SearchOptions {
    SearchOptions::default().timeout(Duration::from_secs(60))
}

fn answer_with(input: &str, options: SearchOptions) -> DecodeOutput {
    Search::new(input, options).unwrap().into_answer()
}

fn answer(input: &str) -> DecodeOutput {
    answer_with(input, options())
}

/// The names of the decoders in `answer`'s path
fn path(answer: &DecodeOutput) -> Vec<&str> {
    let steps = answer.path.iter();
    steps.map(|step| step.decoder.as_str()).collect()
}

/// Asserts that `answer` is `hash`, found through `decoders`.
fn assert_hash(answer: &DecodeOutput, hash: &str, decoders: &[&str]) {
    assert_eq!(answer.plaintext.as_deref(), Some(hash), "{answer:?}");
    assert_eq!(path(answer), decoders);
    assert_eq!(answer.checker.as_deref(), Some("Hash Shape"));
    let identified_as = answer.identified_as.as_deref().unwrap();
    assert!(identified_as.starts_with("Hash with "), "{identified_as}");
    assert!(answer.confidence.unwrap() >= 0.9, "{answer:?}");
}

/// Every layer of [`MESSAGE`], from the message itself to [`HASH`].
fn layers() -> Vec<String> {
    let hex = String::from_utf8(BASE64.decode(MESSAGE.as_bytes()).unwrap()).unwrap();
    let binary: String = hex
        .split(' ')
        .map(|code| char::from(u8::from_str_radix(code, 16).unwrap()))
        .collect();
    let base64: String = binary
        .split(' ')
        .map(|bits| char::from(u8::from_str_radix(bits, 2).unwrap()))
        .collect();
    let base32 = String::from_utf8(BASE64.decode(base64.as_bytes()).unwrap()).unwrap();
    let hash = String::from_utf8(BASE32.decode(base32.as_bytes()).unwrap()).unwrap();
    vec![MESSAGE.to_string(), hex, binary, base64, base32, hash]
}

#[test]
#[serial]
fn the_message_and_each_of_its_layers_are_decoded() {
    let layers = layers();
    let lengths: Vec<usize> = layers.iter().map(String::len).collect();
    assert_eq!(lengths, [5036, 3776, 1259, 140, 104, 64]);
    assert_eq!(layers[5], HASH);
    for (index, layer) in layers[..5].iter().enumerate() {
        let found = answer(layer);
        assert_hash(&found, HASH, &LAYERS[index..]);
        let outputs = found.path.iter().map(|step| &step.output);
        assert!(outputs.eq(&layers[index + 1..]), "{found:?}");
        assert_eq!(
            found.identified_as.as_deref(),
            Some("Hash with 64 digits, like SHA-256")
        );
    }
}

#[test]
#[serial]
fn a_hash_by_itself_is_not_an_answer() {
    // It is what was put in: there is nothing to decode, only the types it can be
    let found = answer(HASH);
    assert_eq!(found.status, DecodeStatus::NotFound, "{found:?}");
    assert_eq!(found.hash_candidates[0].name, "SHA-256");
}

#[test]
#[serial]
fn hashes_of_every_length_are_found() {
    let digits = HASH.repeat(2);
    for length in [32, 40, 56, 64, 96, 128] {
        let hash = &digits[..length];
        assert_hash(&answer(&BASE64.encode(hash.as_bytes())), hash, &["Base64"]);
    }
    // As `sha256sum` and `base64` write them
    let line = format!("{}\n", HASH.to_uppercase());
    let found = answer(&BASE64.encode(line.as_bytes()));
    assert_hash(&found, &line, &["Base64"]);
}

#[test]
#[serial]
fn the_word_behind_a_decoded_hash_is_the_better_answer() {
    // MD5 of `password`
    let input = BASE64.encode(b"5f4dcc3b5aa765d61d8327deb882cf99");
    let found = answer(&input);
    assert_eq!(found.plaintext.as_deref(), Some("password"), "{found:?}");
    assert_eq!(path(&found), ["Base64", "Hash"]);

    // A word from the user's list, and its MD5
    let words = ["ciphey rocks".to_string()].into_iter().collect();
    let input = BASE64.encode(b"2aeb9d3e73d561b2cdbd7334f24af7de");
    let found = answer_with(&input, options().wordlist(words));
    assert_eq!(
        found.plaintext.as_deref(),
        Some("ciphey rocks"),
        "{found:?}"
    );
}

#[test]
#[serial]
fn text_as_long_as_a_hash_is_still_decoded() {
    // 32 bytes in hexadecimal have the length of a SHA-256
    let plaintext = "the treasure is under the bridge";
    assert_eq!(plaintext.len(), 32);
    let hex = HEXLOWER.encode(plaintext.as_bytes());
    let input = BASE64.encode(hex.as_bytes());
    assert_cracked(&input, plaintext, &["Base64", "Hexadecimal"]);

    // As are these bytes, which look like a hash until the key is found
    let key = 0xA7;
    let bytes: Vec<u8> = plaintext.bytes().map(|byte| byte ^ key).collect();
    let input = BASE64.encode(HEXLOWER.encode(&bytes).as_bytes());
    let found = answer(&input);
    assert_eq!(found.plaintext.as_deref(), Some(plaintext), "{found:?}");
}

#[test]
#[serial]
fn a_crib_decides_alone() {
    let input = &layers()[3];
    let crib = |pattern: &str| answer_with(input, options().regex(pattern).unwrap());
    let found = crib("^[0-9a-f]{64}$");
    assert_eq!(found.plaintext.as_deref(), Some(HASH), "{found:?}");
    assert_eq!(found.checker.as_deref(), Some("Regex Checker"));

    let options = SearchOptions::default().timeout(Duration::from_secs(5));
    let found = answer_with(input, options.regex(r"^CYBERCOM\{").unwrap());
    assert_eq!(found.plaintext, None, "{found:?}");
}

#[test]
#[serial]
fn top_results_lists_the_hash() {
    let options = SearchOptions::default().timeout(Duration::from_secs(10));
    let input = &layers()[4];
    let mut search = Search::new(input, options.top_results(true)).unwrap();
    while search.state() == SearchState::Running {
        search.step(Duration::from_secs(1));
    }
    let mut results = search.results().iter();
    let found = results.find(|result| result.plaintext == HASH).unwrap();
    let detection = found.detection.as_ref().unwrap();
    assert_eq!(detection.checker, CheckerKind::HashShape);
}

#[test]
#[serial]
fn damaged_chains_give_no_hash() {
    // Somebody typed the inner Base64 by hand, with a few wrong letters. Two of the digits
    // behind it aren't hexadecimal.
    let typed = "SEZSR0dNWlRNSTREUVpMS0dWU1RHTUxHR0VZVElNSlhNVlNER05CU0dFWURPT0pZTUZRV0dZSlJHTVpUU05CTkhBMlRFWUpTTVRTVElPTEZNRlFUTVpKV0dZWkRTT0JTTVlaR0lZST0=";
    let options = SearchOptions::default().timeout(Duration::from_secs(3));
    let mut inputs = vec![typed.to_string()];
    for layer in &layers()[..5] {
        // Cut in the middle, so that the hash is too short
        inputs.push(layer[..layer.len() / 2].to_string());
    }
    for input in inputs {
        let found = answer_with(&input, options.clone());
        assert_ne!(found.checker.as_deref(), Some("Hash Shape"), "{found:?}");
    }
}

#[test]
#[serial]
fn long_garbage_is_not_followed() {
    // ROT47 of the Base64 of a text that repeats itself, which isn't found. Base91 twice made garbage
    // of it, and in that was `Gore\rGore\rGore\r`.
    let sentence =
        "It was the best of times, it was the worst of times, it was the age of wisdom, it was \
        the age of foolishness. ";
    let encoded = BASE64.encode(sentence.repeat(9).as_bytes());
    let input: String = encoded
        .bytes()
        .map(|byte| char::from(33 + (byte - 33 + 47) % 94))
        .collect();
    let options = SearchOptions::default().timeout(Duration::from_secs(20));
    let found = answer_with(&input, options);
    assert_eq!(found.plaintext, None, "{found:?}");
}

#[test]
#[serial]
fn long_texts_between_encodings_are_followed() {
    // The Base64 step makes 1,199 characters of hexadecimal codes, which used to be dropped
    let plaintext =
        "It was the best of times, it was the worst of times, it was the age of wisdom, \
        it was the age of foolishness, it was the epoch of belief, it was the epoch of \
        incredulity, it was the season of Light, it was the season of Darkness, it was the \
        spring of hope, it was the winter of despair, we had everything before us, we had \
        nothing before us, we were all going direct to Heaven, we were all going direct the \
        other way.";
    let codes: Vec<String> = plaintext.bytes().map(|b| format!("{b:02x}")).collect();
    let hex = codes.join(" ");
    assert!((821..=5_000).contains(&hex.len()), "{}", hex.len());
    let input = BASE64.encode(hex.as_bytes());
    assert_cracked(&input, plaintext, &["Base64", "Hexadecimal"]);
}
