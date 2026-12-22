//! End-to-end tests for the JJEncode decoder (<https://github.com/bee-san/Ciphey/issues/989>):
//! the whole search, as the CLI runs it, has to find the source of a JJEncode program.
//!
//! The programs are in `tests/test_fixtures/jjencode.toml`. The example in the issue decodes to
//! `console.log("hi")`, which Athena doesn't take for plaintext, so it only has a unit test.

mod common;

use base64::{engine::general_purpose::STANDARD, Engine};
use common::assert_cracked;
use serial_test::serial;

/// The programs for `source` in the fixture
fn programs(source: &str) -> Vec<String> {
    let fixture: toml::Table = include_str!("test_fixtures/jjencode.toml").parse().unwrap();
    let vectors = fixture["vector"].as_array().unwrap().iter();
    vectors
        .filter(|vector| vector["source"].as_str() == Some(source))
        .map(|vector| vector["code"].as_str().unwrap().to_string())
        .collect()
}

#[test]
#[serial]
fn jjencode_is_cracked() {
    // The answer is under 5% of the 1,227 characters with the longest variable name. The search
    // keeps it because JJEncode is tagged `program`.
    for (source, count) in [
        ("hello world", 4),
        ("flag{jj_3nc0de}", 1),
        ("console.log(\"hello world\")", 1),
    ] {
        let programs = programs(source);
        assert_eq!(programs.len(), count);
        for program in programs {
            assert_cracked(&program, source, &["JJEncode"]);
        }
    }
}

#[test]
#[serial]
fn base64_inside_jjencode_is_cracked() {
    let program = &programs("aGVsbG8gd29ybGQ=")[0];
    assert_cracked(program, "hello world", &["JJEncode", "Base64"]);
}

#[test]
#[serial]
fn jjencode_inside_base64_is_cracked() {
    // The search drops texts of 821 to 5,000 bytes between two steps. This one has 619.
    let program = &programs("hello world")[0];
    assert_cracked(
        &STANDARD.encode(program),
        "hello world",
        &["Base64", "JJEncode"],
    );
}
