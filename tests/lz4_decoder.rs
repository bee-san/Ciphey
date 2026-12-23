//! End-to-end tests for the LZ4 decoder (<https://github.com/bee-san/Ciphey/issues/1026>): the
//! whole search, as the CLI runs it, has to find the plaintext through LZ4.
//!
//! The frames were made with PyPI lz4 4.4.5.

mod common;

use ciphey::decoders::lz4;
use common::assert_cracked;
use serial_test::serial;

const FOX: &str = "The quick brown fox jumps over the lazy dog";
const FOX_HEX: &str = "04224d186040822b00008054686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f6700000000";

#[test]
#[serial]
fn lz4_is_cracked() {
    for (text, plaintext) in [
        // The example in the issue
        (
            "BCJNGGhAJQAAAAAAAACOJQAAgFNwaGlueCBvZiBibGFjayBxdWFydHosIGp1ZGdlIG15IHZvdy4AAAAA",
            "Sphinx of black quartz, judge my vow.",
        ),
        (
            "BCJNGGhAGAAAAAAAAABPGAAAgGZsYWd7bHo0X21hZ2ljXzA0MjI0ZDE4fQAAAAA=",
            "flag{lz4_magic_04224d18}",
        ),
        (FOX_HEX, FOX),
    ] {
        assert_cracked(text, plaintext, &["LZ4"]);
    }
}

#[test]
#[serial]
fn lz4_inside_other_encodings_is_cracked() {
    // All of them hold the bytes of `FOX_HEX`, Base64 as hex
    for (outer, text) in [
        ("Base64", "MDQyMjRkMTg2MDQwODIyYjAwMDA4MDU0Njg2NTIwNzE3NTY5NjM2YjIwNjI3MjZmNzc2ZTIwNjY2Zjc4MjA2YTc1NmQ3MDczMjA2Zjc2NjU3MjIwNzQ2ODY1MjA2YzYxN2E3OTIwNjQ2ZjY3MDAwMDAwMDA="),
        ("Base45", "NN0QX9P7CNKG0002AG+8DP44.$EQPCA440LEJ4FE4464EI441%EW9EN44O/EBJEAWEDZCPVDXLFC44Y3E000000"),
        ("Bzip2", "QlpoOTFBWSZTWTzfJ+EAAAP3wEQAAEBQCEACBAB////wUAAgAFRhkxBiZNBhMmE9QzaagBo00AaMjxI0FUgqvQuCzgELpObJvbng+Y1xLk5/AWkRd6Q6/GKJteAVD8XckU4UJA83yfhA"),
        ("LZ4", "BCJNGGhAOgAAAAAAAAAtOgAAgAQiTRhgQIIrAACAVGhlIHF1aWNrIGJyb3duIGZveCBqdW1wcyBvdmVyIHRoZSBsYXp5IGRvZwAAAAAAAAAA"),
    ] {
        assert_cracked(text, FOX, &[outer, "LZ4"]);
    }
}

#[test]
fn benchmark_inputs() {
    let fixtures: toml::Table = include_str!("../benches/data/decoders.toml")
        .parse()
        .unwrap();
    let (own, others): (Vec<_>, Vec<_>) = fixtures["case"]
        .as_array()
        .unwrap()
        .iter()
        .partition(|case| case.get("decoder").and_then(|name| name.as_str()) == Some("LZ4"));
    assert_eq!(own.len(), 2);
    for case in own {
        let decoded = lz4(case["input"].as_str().unwrap());
        assert_eq!(
            Some(decoded.plaintext().unwrap().text.as_str()),
            case["expected"].as_str()
        );
    }
    for case in others {
        assert!(lz4(case["input"].as_str().unwrap()).is_empty(), "{case}");
    }
}
