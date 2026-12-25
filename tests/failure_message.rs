//! What Ciphey says when it finds nothing is never its answer. The Discord bot answered two
//! messages with "The plaintext is: Failed to crack", the string that Python Ciphey returned
//! in place of a plaintext.
//!
//! `Search::into_answer` is what `ciphey --json`, `ciphey-mcp`, the Python package and the website
//! share, so this is about all of them.

use std::time::Duration;

use ciphey::agent::{DecodeOutput, DecodeStatus};
use ciphey::search::{Search, SearchOptions};
use serial_test::serial;

/// The answer for `input`
fn answer(input: &str) -> DecodeOutput {
    // `cargo test` builds without optimisations, and CI runners have few cores
    let options = SearchOptions::default().timeout(Duration::from_secs(30));
    Search::new(input, options).unwrap().into_answer()
}

/// Asserts that nothing was found, and that no hint offers the message either.
fn assert_nothing(input: &str) {
    let found = answer(input);
    assert_ne!(found.status, DecodeStatus::Decoded, "{input:?}: {found:?}");
    assert_eq!(found.plaintext, None, "{input:?}");
    let shown = format!("{found:?}");
    assert!(!shown.contains("Failed to crack"), "{input:?}: {shown}");
}

#[test]
#[serial]
fn the_vigenere_message_is_decoded() {
    let found = answer(
        "Af jju nmfl tsmoloz lhp orfctde za dvkahhpmieo lzid, YM dm kg I nvn jmfv yzp ae qfniez \
         tf i kwplmakm kwrgzr",
    );
    assert_eq!(
        found.plaintext.as_deref(),
        Some(
            "If you went through the trouble of deciphering this, DM me so I can send you an \
             invite to a separate server"
        )
    );
    assert_eq!(found.path.len(), 1);
    assert_eq!(found.path[0].decoder, "Vigenere");
    assert_eq!(found.path[0].key.as_deref(), Some("SALVARIS"));
}

#[test]
#[serial]
fn the_hexagons_message_has_no_failure_message_for_an_answer() {
    // Its plaintext isn't known. A search that finds it one day passes too
    let found = answer(
        "Two similar Hexagons told me 4xt4yh2c 5dx67921 5r55b965c5lx5682b \
         4vt5gu59c2uk57b6gz69m12l6lc5oh4y54vo54053j56b1v 5dx5rd67o6551t 5tw20 \
         5405lx56865c5ol4vq5gu59c6a056b5404vg5mo5x256a2c 5dx1u 56650o2f 5dt6805gz1u 64v2f \
         64p6a15tz27 5s04vk56c64p11c4y76a027 56o6a056520 \
         4vq5405ud5r656a65c5wu11c3ji5405eo58p5bp64l51c5x168c1u 6d02f 5dt6805gz27 \
         5s06a05401e651c53d67c",
    );
    assert_ne!(found.plaintext.as_deref(), Some("Failed to crack"));
    assert_eq!(
        found.plaintext.is_some(),
        found.status == DecodeStatus::Decoded
    );
}

#[test]
#[serial]
fn a_failure_message_is_no_answer() {
    for input in [
        "Failed to crack",
        "\"Failed to crack\"",
        " Failed to crack\n",
        // Base64, Base64 twice and hexadecimal
        "RmFpbGVkIHRvIGNyYWNr",
        "Um1GcGJHVmtJSFJ2SUdOeVlXTnI=",
        "4661696c656420746f20637261636b",
    ] {
        assert_nothing(input);
    }
    // ROT13. Other ciphers make words of this that a checker accepts, but not the message
    let found = answer("Snvyrq gb penpx");
    assert_ne!(found.plaintext.as_deref(), Some("Failed to crack"));
}

#[test]
#[serial]
fn a_text_with_the_message_in_it_is_decoded() {
    // Base64
    let found = answer("VGhleSBmYWlsZWQgdG8gY3JhY2sgdGhlIGNvZGUgYmVmb3JlIG1pZG5pZ2h0");
    assert_eq!(
        found.plaintext.as_deref(),
        Some("They failed to crack the code before midnight")
    );
}
