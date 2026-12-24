//! End-to-end tests for simple substitutions of 40 to 60 letters without spaces: the whole search
//! has to find the plaintext without a crib, and must not answer when it can't be sure.

mod common;

use ciphey::search::{Search, SearchOptions};
use common::assert_cracked;
use serial_test::serial;
use std::time::Duration;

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
fn a_text_with_two_readings_has_near_misses() {
    // `dollar twenty` in the novel, but `collar twenty` and `follar twenty` are as good
    let text = "egiikxyvhsybymhxhihsyihwwthkylszmhkyvkwthzlsslszyg";
    let options = SearchOptions::default().timeout(Duration::from_secs(30));
    let answer = Search::new(text, options).unwrap().into_answer();
    assert_eq!(answer.plaintext, None);
    let near_misses = answer.near_misses.iter().take(3);
    let near_misses: Vec<&str> = near_misses.map(|miss| &*miss.text).collect();
    let readings = ["collar", "dollar", "follar"]
        .map(|first| format!("{first}twentytherelentlessbeatingheatwasbeginningto"));
    assert_eq!(near_misses, readings);
    let nearest = &answer.near_misses[0];
    assert_eq!(nearest.path[0].decoder, SUBSTITUTION);
    assert_eq!(nearest.path[0].key.as_ref().map(String::len), Some(26));
}
