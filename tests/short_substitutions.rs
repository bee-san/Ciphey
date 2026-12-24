//! End-to-end tests for simple substitutions of 40 to 60 letters without spaces: the whole search
//! has to find the plaintext without a crib, and must not answer when it can't be sure.

mod common;

use ciphey::config::Config;
use ciphey::perform_cracking;
use common::assert_cracked;
use serial_test::serial;

/// The path of a substitution by itself.
const SUBSTITUTION: &str = "Monoalphabetic Substitution";

/// Sentences of novels under a random key each.
const TEXTS: [(&str, &str); 3] = [
    (
        "tnzxknzjtzgzwdqxzbgdqggjwlszvnebtnwknznwv",
        "whentheywerealonemrlorryaskedhimwhathehad",
    ),
    (
        "twthqfhrmqblwlhprntoyxpirmfrhqrfvlxnkprtqqlnylytny",
        "apartfromthepersonaldiscomfortofbeingsoattendedand",
    ),
    (
        "pandtvbdypmavkreqfdnddjlabdzabpedqrfqjpqgdazwajfdbtqpyajeqrlytt",
        "tobesureitwouldhavebeenmorefortheadvantageofconversationhadmiss",
    ),
];

#[test]
#[serial]
fn short_substitutions_are_cracked() {
    for (text, plaintext) in TEXTS {
        assert_cracked(text, plaintext, &[SUBSTITUTION]);
    }
}

#[test]
#[serial]
fn reversed_and_encoded_ones_too() {
    let (text, plaintext) = TEXTS[1];
    let reversed: String = text.chars().rev().collect();
    assert_cracked(&reversed, plaintext, &["Reverse", SUBSTITUTION]);
    let hex: String = text.bytes().map(|byte| format!("{byte:02x}")).collect();
    assert_cracked(&hex, plaintext, &["Hexadecimal", SUBSTITUTION]);
}

#[test]
#[serial]
fn a_text_with_two_readings_has_no_answer() {
    // `dollar twenty` in the novel, but `collar twenty` and `follar twenty` are as good
    let text = "egiikxyvhsybymhxhihsyihwwthkylszmhkyvkwthzlsslszyg";
    let config = Config {
        timeout: 30,
        ..Config::default()
    };
    assert!(perform_cracking(text, config).unwrap().is_none());
}
