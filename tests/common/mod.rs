//! The helper that the end-to-end decoder tests share.
//!
//! Every search uses all cores, so mark the tests that call it `#[serial]`. Side by side on a
//! slow CI runner they would slow each other down.

use ciphey::config::Config;
use ciphey::perform_cracking;
use ciphey::storage::database::DB_PATH;
use ciphey::DecoderResult;

/// Searches `text` and asserts that it finds `plaintext` through `decoders`, in order.
pub fn assert_cracked(text: &str, plaintext: &str, decoders: &[&str]) {
    // With no database path every connection is a fresh in-memory database, so an answer
    // cached in ~/.ciphey by another build can't stand in for the search under test.
    let _ = DB_PATH.set(None);
    // Forget which decoders worked in the tests that ran before this one.
    ciphey::reset_decoder_stats();
    // `cargo test` builds without optimisations, and CI runners have few cores.
    let config = Config {
        timeout: 30,
        ..Config::default()
    };
    let result: DecoderResult = perform_cracking(text, config)
        .unwrap_or_else(|error| panic!("searching {text:?} failed: {error}"))
        .unwrap_or_else(|| panic!("the search found nothing for {text:?}"));
    assert_eq!(result.text[0], plaintext);
    let path: Vec<&str> = result.path.iter().map(|step| step.decoder).collect();
    assert_eq!(path, decoders);
}
