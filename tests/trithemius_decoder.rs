//! End-to-end tests for the Trithemius decoder
//! (<https://github.com/bee-san/Ciphey/issues/995>): the whole search has to find the
//! plaintext through it. `tests/ctf_corpus.rs` has two real challenges.

mod common;

use common::assert_cracked;
use serial_test::serial;

/// The bench `medium` plaintext.
const LIGHTHOUSE: &str =
    "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.";

#[test]
#[serial]
fn issue_example_is_cracked() {
    assert_cracked("HFNOS BUYTM", "HELLO WORLD", &["Trithemius"]);
}

#[test]
#[serial]
fn another_start_and_step_are_cracked() {
    // Start 3, step 2
    let ciphertext =
        "Pjlc xr pk mcb nmg qppsgwfnnb zgwjy vtqczzcq zog gyryt iyx hxo, ukj rnj ncu t olqdk.";
    assert_cracked(ciphertext, LIGHTHOUSE, &["Trithemius"]);
}

#[test]
#[serial]
fn trithemius_inside_base64_is_cracked() {
    // base64.b64encode() of LIGHTHOUSE with start 0 and step 1
    let ciphertext = "TWZndyBxaiBnYSBicW8genhxIHp4d3lsYWlwb2IgeWV0ZnQgcG1pdHBvcWQgbHpxIHBneWV5IG1ieiBpeG4sIHNoZiBtaGMgZnRrIGkgY3ljb3Uu";
    assert_cracked(ciphertext, LIGHTHOUSE, &["Base64", "Trithemius"]);
}

#[test]
#[serial]
fn rot13_still_goes_to_caesar() {
    let ciphertext =
        "Zrrg zr ng gur byq yvtugubhfr nsgre zvqavtug naq oevat gur znc, gur xrl naq n gbepu.";
    assert_cracked(ciphertext, LIGHTHOUSE, &["caesar"]);
}
