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
#[serial]
fn lz_string_in_and_around_other_encodings_is_cracked() {
    for (path, text) in [
        (
            ["Base64", "LZ-String"],
            "Q29Dd3BnQkFqZ3JnbGdZd05ZUUVZQ2NEMkIzQWRoQU0wd0E4SUFyR0FXd0FjQm5DVEFOekhRZ0Jkd0lBYkFRd0M4QW5oQUFtbUFPWkE9PT0=",
        ),
        (
            ["Hexadecimal", "LZ-String"],
            "436f4377706742416a6772676c6759774e59514559436344324233416468414d30774138494172474157774163426e4354414e7a4851674264774941624151774338416e6841416d6d414f5a413d3d3d",
        ),
        (
            ["URL", "LZ-String"],
            "CoCwpgBAjgrglgYwNYQEYCcD2B3AdhAM0wA8IArGAWwAcBnCTANzHQgBdwIAbAQwC8AnhAAmmAOZA%3D%3D%3D",
        ),
        (
            ["LZ-String", "Base64"],
            "GocQFgNgkgEgYgRgIYHUByAnKIBSBPAIwGYATAV2wC0A3AUwGEAhARxJQQHcBjPR6kgLbA8sAEoB7SgGVGAZwCaADQAOAVmyjqlDgF4dQA==",
        ),
        (
            ["LZ-String", "LZ-String"],
            "MIe2HcAcHMCEEEBW0BO0A20Ca4ByWBFAUS2AGMARAJlgGZ4ATAC3gFkAGceADgEl4UAcXgB1LmVgA7YABV4uAF4AJAnAbh+AI3gFwwbvEkt4AWxPwA8gC14AXntA",
        ),
    ] {
        assert_cracked(text, "The quick brown fox jumps over the lazy dog", &path);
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
