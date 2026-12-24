//! End-to-end tests for the deep pass: two ciphers that the search only tries together once it has
//! found nothing else. It answered `not_found` for all of these with most of its time unused.

mod common;

use ciphey::agent::DecodeStatus;
use ciphey::search::{Search, SearchOptions};
use common::assert_cracked;
use serial_test::serial;
use std::time::Duration;

/// The bench `medium` plaintext.
const LIGHTHOUSE: &str =
    "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.";

#[test]
#[serial]
fn a_letter_cipher_over_a_rail_fence_is_cracked() {
    assert_cracked(
        "crhdememuemrfzncahbfrmmggutmasdmzbrdmgtmq",
        "maybeevenifyouhaventbeenthereforalongtime",
        &["Affine", "railfence"],
    );
}

#[test]
#[serial]
fn a_rail_fence_over_a_letter_cipher_is_cracked() {
    assert_cracked(
        "vmmggmqphqytcsvsmnicsweviriqdcpmcgeciagtlhetwnmcmgwwlndcbckdhpswcudqqtpfbwggplt",
        "theraincontinuedthewholeeveningwithoutintermissionjanecertainlycouldnotcomeback",
        &["railfence", "Vigenere"],
    );
}

/// The answer says that it comes from the deep pass, and is less sure of it.
#[test]
#[serial]
fn a_deep_answer_says_so() {
    let options = SearchOptions::new().timeout(Duration::from_secs(60));
    let deep = Search::new(
        "V2ljcml0Y2sgeWh2eCBha3IgbGdpZXYgb2t0IGZ1amhmcmd6cWkueSBndyB4dmhheiBsYg==",
        options.clone(),
    );
    let deep = deep.unwrap().into_answer();
    assert_eq!(
        deep.plaintext.as_deref(),
        Some("I have no pleasure in talking to undutiful children.")
    );
    assert!(deep.deep_pass);

    // Base64 of the plaintext, for the first pass
    let first = Search::new(
        "TWVldCBtZSBhdCB0aGUgb2xkIGxpZ2h0aG91c2UgYWZ0ZXIgbWlkbmlnaHQgYW5kIGJyaW5nIHRoZSBtYXAsIHRoZSBrZXkgYW5kIGEgdG9yY2gu",
        options.clone(),
    );
    let first = first.unwrap().into_answer();
    assert_eq!(first.plaintext.as_deref(), Some(LIGHTHOUSE));
    assert!(!first.deep_pass);
    assert!(deep.confidence < first.confidence);

    // Random letters: still no answer
    let nothing = Search::new("qzxjvkwpfmdhgtlbnrcysaeotuix", options).unwrap();
    let nothing = nothing.into_answer();
    assert_eq!(nothing.status, DecodeStatus::NotFound);
    assert!(!nothing.deep_pass);
}
