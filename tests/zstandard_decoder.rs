//! End-to-end tests for the Zstandard decoder
//! (<https://github.com/bee-san/Ciphey/issues/1025>): the whole search, as the CLI runs it,
//! has to find the plaintext through Zstandard.
//!
//! The frames were made with libzstd 1.5.7.

mod common;

use ciphey::decoders::zstandard;
use common::assert_cracked;
use serial_test::serial;

const FOX: &str = "The quick brown fox jumps over the lazy dog";

#[test]
#[serial]
fn base64_is_cracked() {
    assert_cracked(
        "KLUv/SArWQEAVGhlIHF1aWNrIGJyb3duIGZveCBqdW1wcyBvdmVyIHRoZSBsYXp5IGRvZw==",
        FOX,
        &["Zstandard"],
    );
}

#[test]
#[serial]
fn hex_is_cracked() {
    // From the zstd command, with a checksum
    assert_cracked(
        "28b52ffd045859010054686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67bc71da1f",
        FOX,
        &["Zstandard"],
    );
}

#[test]
#[serial]
fn a_flag_is_cracked() {
    assert_cracked(
        "KLUv/SAZyQAAZmxhZ3t6c3RkX21hZ2ljXzI4YjUyZmZkfQ==",
        "flag{zstd_magic_28b52ffd}",
        &["Zstandard"],
    );
}

#[test]
#[serial]
fn zstandard_inside_other_encodings_is_cracked() {
    for (text, outer) in [
        // Base64 of the hex
        ("MjhiNTJmZmQyMDJiNTkwMTAwNTQ2ODY1MjA3MTc1Njk2MzZiMjA2MjcyNmY3NzZlMjA2NjZmNzgyMDZhNzU2ZDcwNzMyMDZmNzY2NTcyMjA3NDY4NjUyMDZjNjE3YTc5MjA2NDZmNjc=", "Base64"),
        ("Q65036034FBB*10+8DP44.$EQPCA440LEJ4FE4464EI441%EW9EN44O/EBJEAWEDZCPVDXLFC44Y3E", "Base45"),
        ("QlpoOTFBWSZTWfADRSEAAAXTiOAAQEiEID////ACAAACIABUYYJgTAQ0ZNMDHppAGmhoaaHqNigWLA4noQFvirn9NkEqDYU4m3sGIQ5+zGHxiiPpVUxkXckU4UJDwA0UhA==", "Bzip2"),
        ("KLUv/SA0oQEAKLUv/SArWQEAVGhlIHF1aWNrIGJyb3duIGZveCBqdW1wcyBvdmVyIHRoZSBsYXp5IGRvZw==", "Zstandard"),
    ] {
        assert_cracked(text, FOX, &[outer, "Zstandard"]);
    }
}

#[test]
fn only_its_own_benchmark_inputs_are_decoded() {
    let fixtures = include_str!("../benches/data/decoders.toml");
    let fixtures: toml::Table = fixtures.parse().unwrap();
    for case in fixtures["case"].as_array().unwrap() {
        let decoded = zstandard(case["input"].as_str().unwrap());
        if case["decoder"].as_str() == Some("Zstandard") {
            let plaintext = &decoded.plaintext().unwrap().text;
            assert_eq!(plaintext, case["expected"].as_str().unwrap());
        } else {
            assert!(decoded.is_empty(), "{case}");
        }
    }
}
