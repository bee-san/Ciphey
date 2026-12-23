//! End-to-end tests for the Burrows-Wheeler transform decoder
//! (<https://github.com/bee-san/Ciphey/issues/1028>): the whole search has to find the
//! plaintext through it.
//!
//! The transforms are the last characters of the sorted rotations, made with Python.

mod common;

use ciphey::decoders::burrows_wheeler;
use common::assert_cracked;
use serial_test::serial;

const FOX: &str = "The quick brown fox jumps over the lazy dog";

#[test]
#[serial]
fn transforms_are_undone() {
    for (text, plaintext) in [
        // The issue's example, and without the space at its end
        ("odlh$rellwo ", "hello world"),
        ("odlh$rellwo", "hello world"),
        // The row of the text, and nothing at all
        ("kynxesergl i hhv otTu c uwd rfm ebp qjoooza, 8", FOX),
        ("kynxesergl i hhv otTu c uwd rfm ebp qjoooza", FOX),
        (
            "}sedl_tiertvrl$astfboisra__eonr{oraege",
            "flag{sorted_rotations_are_reversible}",
        ),
    ] {
        assert_cracked(text, plaintext, &["Burrows-Wheeler Transform"]);
    }
}

#[test]
#[serial]
fn transforms_in_and_around_base64_are_undone() {
    assert_cracked(
        "a3lueGVzZXJnJGwgaSBoaHYgb3RUdSBjIHV3ZCByZm0gZWJwIHFqb29vemE=",
        FOX,
        &["Base64", "Burrows-Wheeler Transform"],
    );
    // Marked with STX and ETX, like in Wikipedia's Python
    assert_cracked(
        "A2dreW54ZXNlcgJsIGkgaGh2IG90VHUgYyB1d2QgcmZtIGVicCBxam9vb3ph",
        FOX,
        &["Base64", "Burrows-Wheeler Transform"],
    );
    assert_cracked(
        "=FWbp=wCSyeHIIIVIIr5ulyGWHGZ$mdaYsoGv1ywqv3vGhdRXBNBdRBZZ1cVJ",
        FOX,
        &["Burrows-Wheeler Transform", "Base64"],
    );
}

#[test]
#[serial]
fn reversed_text_still_goes_to_reverse() {
    let text: String = FOX.chars().rev().collect();
    assert_cracked(&text, FOX, &["Reverse"]);
}

#[test]
fn benchmark_inputs_are_undone() {
    let fixtures: toml::Table = include_str!("../benches/data/decoders.toml")
        .parse()
        .unwrap();
    let cases = fixtures["case"].as_array().unwrap();
    let mut undone = 0;
    for case in cases {
        if case["decoder"].as_str() == Some("Burrows-Wheeler Transform") {
            let decoded = burrows_wheeler(case["input"].as_str().unwrap());
            let plaintext = &decoded.plaintext().unwrap().text;
            assert_eq!(Some(plaintext.as_str()), case["expected"].as_str());
            undone += 1;
        }
    }
    assert_eq!(undone, 2);
}
