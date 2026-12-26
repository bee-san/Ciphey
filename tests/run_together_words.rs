//! End-to-end tests for short messages without spaces, such as `youcrackedme`: the whole search has
//! to find them without a crib.

mod common;

use ciphey::search::{Search, SearchOptions};
use common::assert_cracked;
use serial_test::serial;
use std::time::Duration;

/// The answer of the search for `text`, if any.
fn answer(text: &str) -> Option<String> {
    let options = SearchOptions::default().timeout(Duration::from_secs(30));
    let answer = Search::new(text, options).unwrap().into_answer();
    answer.plaintext
}

#[test]
#[serial]
fn the_message_from_discord_is_cracked() {
    // The bot said that it could not be decoded. It is Caesar's cipher with the key 17, which is
    // undone by a shift of 9
    assert_cracked("pfltirtbvudv", "youcrackedme", &["caesar"]);
    assert_cracked("PFLTIRTBVUDV", "YOUCRACKEDME", &["caesar"]);
}

#[test]
#[serial]
fn other_short_messages_are_cracked() {
    for (text, plaintext, decoder) in [
        ("jyhjrtl", "crackme", "caesar"),
        ("nvvkqvi", "goodjob", "caesar"),
        ("psprljhaz", "ilikecats", "caesar"),
        ("Y3JhY2ttZQ==", "crackme", "Base64"),
        ("ZG9udHBhbmlj", "dontpanic", "Base64"),
        ("6465636f64656d65", "decodeme", "Hexadecimal"),
    ] {
        assert_cracked(text, plaintext, &[decoder]);
    }
}

#[test]
#[serial]
fn letters_that_say_nothing_have_no_answer() {
    // `soexpq` and `monkam` are nearly words, the others are random
    for text in ["soexpq", "monkam", "qzjxkvbw", "xqkzxqkz", "zzzzzzzz"] {
        assert_eq!(answer(text), None, "{text}");
    }
}
