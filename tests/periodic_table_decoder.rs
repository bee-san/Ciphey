//! End-to-end tests for the Periodic table decoder
//! (<https://github.com/bee-san/Ciphey/issues/975>): the whole search, as the CLI runs it, has
//! to find the plaintext through Periodic table.
//!
//! `nullcon-hackim-2015-crypto-1` in `tests/ctf_corpus.rs` covers the other direction, element
//! symbols that stand for character codes.

mod common;

use common::assert_cracked;
use serial_test::serial;

#[test]
#[serial]
fn issue_example_is_cracked() {
    assert_cracked("32 28 92 16", "GENIUS", &["Periodic table"]);
}

#[test]
#[serial]
fn dcodes_example_is_cracked() {
    assert_cracked(
        "17 33 14 9 53 20 22 8 7",
        "CLASSIFICATION",
        &["Periodic table"],
    );
}

#[test]
#[serial]
fn sentence_is_cracked() {
    // The benchmark's medium text: hyphens inside words and spaces between them
    assert_cracked(
        "2 53-16 56-6-19 49 1-53-16 8-9-9-53-58 4-20-92-34 102 8-10 19-102-74-16 90-53-16 6-53-15-1-68",
        "HE IS BACK IN HIS OFFICE BECAUSE NO ONE KNOWS THIS CIPHER",
        &["Periodic table"],
    );
}

#[test]
#[serial]
fn atomic_numbers_inside_base64_are_cracked() {
    // base64.b64encode(b"17 33 14 9 53 20 22 8 7")
    assert_cracked(
        "MTcgMzMgMTQgOSA1MyAyMCAyMiA4IDc=",
        "CLASSIFICATION",
        &["Base64", "Periodic table"],
    );
}
