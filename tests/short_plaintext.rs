//! Plaintexts too short for the English checker (`dog`, `OK`), #1255. The search answers with
//! them only behind encodings, and only if it finds nothing else.

use std::time::Duration;

use ciphey::agent::{DecodeOutput, DecodeStatus};
use ciphey::detection::CheckerKind;
use ciphey::search::{Search, SearchOptions, SearchState};

/// Short answers come at the end of the search. It ends by itself in a second or two, or in an
/// unoptimised build at this timeout: both are ends.
fn options() -> SearchOptions {
    SearchOptions::default().timeout(Duration::from_secs(10))
}

/// The answer for `input`
fn answer(input: &str) -> DecodeOutput {
    Search::new(input, options()).unwrap().into_answer()
}

/// The names of the decoders in `answer`'s path
fn path(answer: &DecodeOutput) -> Vec<&str> {
    answer
        .path
        .iter()
        .map(|step| step.decoder.as_str())
        .collect()
}

// One test, because searches with different options mustn't run at the same time
#[test]
fn short_plaintext_is_the_last_resort() {
    short_words_behind_encodings_are_found();
    a_cipher_makes_no_short_answers();
    a_crib_decides_alone();
    top_results_lists_short_words();
}

fn short_words_behind_encodings_are_found() {
    for (input, plaintext, decoders) in [
        ("ZG9n", "dog", &["Base64"][..]),
        ("KJ2W4LQ=", "Run.", &["Base32"]),
        // `%` is one of the separators Hexadecimal knows, and it is listed before URL
        ("%79%65%73", "yes", &["Hexadecimal"]),
        ("117 113", "OK", &["Octal"]),
        ("Z28gb24=", "go on", &["Base64"]),
        ("Wkc5bg==", "dog", &["Base64", "Base64"]),
    ] {
        let found = answer(input);
        assert_eq!(found.plaintext.as_deref(), Some(plaintext), "{found:?}");
        assert_eq!(path(&found), decoders, "{input}");
        assert_eq!(found.identified_as.as_deref(), Some("Short word"));
        assert!(found.confidence.unwrap() <= 0.7, "{found:?}");
    }

    // Two known words, one of them of three letters, are enough for the checker
    let found = answer("104 105 32 109 111 109");
    assert_eq!(found.plaintext.as_deref(), Some("hi mom"));
    assert_eq!(found.identified_as.as_deref(), Some("Words"));
}

fn a_cipher_makes_no_short_answers() {
    // `go` in Caesar's cipher, or `we` in ROT13: only a crib can tell
    let found = answer("jr");
    assert_ne!(found.status, DecodeStatus::Decoded, "{found:?}");
}

fn a_crib_decides_alone() {
    let options = options().regex("^cat$").unwrap();
    let mut search = Search::new("ZG9n", options).unwrap();
    while search.state() == SearchState::Running {
        search.step(Duration::from_secs(1));
    }
    assert!(search.results().is_empty(), "{:?}", search.results());
}

fn top_results_lists_short_words() {
    let mut search = Search::new("ZG9n", options().top_results(true)).unwrap();
    while search.state() == SearchState::Running {
        search.step(Duration::from_secs(1));
    }
    assert_eq!(search.state(), SearchState::Found);
    // Every candidate is a result here, so there may be others before it
    let found = search
        .results()
        .iter()
        .find(|result| result.plaintext == "dog")
        .unwrap();
    let detection = found.detection.as_ref().unwrap();
    assert_eq!(detection.checker, CheckerKind::English);
    assert_eq!(detection.description, "Short word");
}
