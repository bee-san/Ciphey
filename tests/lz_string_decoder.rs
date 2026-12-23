//! End-to-end tests for the LZ-String decoder (<https://github.com/bee-san/Ciphey/issues/1027>):
//! the whole search, as the CLI runs it, has to find the plaintext through LZ-String.
//!
//! The vectors were made with npm lz-string 1.5.0.

mod common;

use ciphey::decoders::lz_string;
use common::assert_cracked;
use serial_test::serial;

#[test]
#[serial]
fn lz_string_is_cracked() {
    for (text, plaintext) in [
        // The two forms in the issue: compressToBase64 and compressToEncodedURIComponent
        (
            "MoBwFglgdgHgBAewGZwEYBsCGBjA1nARwFdMAnAFwC8AaOAKyIBMBzAUzgFsBPOANwQDuAOiA===",
            "Sphinx of black quartz, judge my vow.",
        ),
        (
            "MoBwFglgdgHgBAewGZwEYBsCGBjA1nARwFdMAnAFwC8AaOAKyIBMBzAUzgFsBPOANwQDuAOiA",
            "Sphinx of black quartz, judge my vow.",
        ),
        (
            "GYGwhg5g3iBeD6BnALgJwJYDsLy-ZAFgKbwCuqIAvkA",
            "flag{lz_string_in_the_url}",
        ),
    ] {
        assert_cracked(text, plaintext, &["LZ-String"]);
    }
}

#[test]
fn reads_only_its_own_benchmark_inputs() {
    let fixtures: toml::Table = include_str!("../benches/data/decoders.toml")
        .parse()
        .unwrap();
    let mut own = 0;
    for case in fixtures["case"].as_array().unwrap() {
        let field = |name| case.get(name).and_then(toml::Value::as_str);
        let decoded = lz_string(field("input").unwrap());
        if field("decoder") == Some("LZ-String") {
            let plaintext = decoded.plaintext().map(|found| found.text.as_str());
            assert_eq!(plaintext, field("expected"));
            own += 1;
        } else {
            assert!(decoded.is_empty(), "{case}");
        }
    }
    assert_eq!(own, 2);
}
