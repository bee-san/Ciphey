//! Full searches with a crib that need the single-byte XOR cracker to try every key against it,
//! as `ciphey -r '^AXO-\{'` runs them. It only checked its 5 best keys before, so they ran until
//! the timeout or ended with a wrong answer.

use ciphey::agent::DecodeOutput;
use ciphey::search::{Search, SearchOptions};
use serial_test::serial;
use std::time::Duration;

/// Asked on Discord: the flag XORed with 0x21, in Base64, reversed
const PUZZLE: &str = "c9GY1hWd+NHZpFHaipFDulHY";
/// The same without the last step
const REVERSED_PUZZLE: &str = "YHluDFpiaHFpZHN+dWh1YG9c";
/// What it says
const FLAG: &str = "AXO-{CIPHER_TITAN}";

/// The answer to `input` with `crib`
fn search(input: &str, crib: &str) -> DecodeOutput {
    ciphey::reset_decoder_stats();
    let options = SearchOptions::new().timeout(Duration::from_secs(30));
    let options = options.regex(crib).unwrap();
    Search::new(input, options).unwrap().into_answer()
}

#[test]
#[serial]
fn cribs_find_the_flag() {
    // The loose ones match other decoders' junk too: `CIPHER` gave `AXO\r;CIPHER_TITAN=`
    for crib in [r"^AXO-\{", "CIPHER", "(?i)cipher", "TITAN", r"_TITAN\}$"] {
        for (input, path) in [
            (PUZZLE, &["Reverse", "Single-byte XOR"][..]),
            (REVERSED_PUZZLE, &["Single-byte XOR"]),
        ] {
            let answer = search(input, crib);
            assert_eq!(answer.plaintext.as_deref(), Some(FLAG), "{input} {crib}");
            let steps: Vec<&str> = answer.path.iter().map(|s| s.decoder.as_str()).collect();
            assert_eq!(steps, path, "{input} {crib}");
        }
    }
}

#[test]
#[serial]
fn a_crib_finds_what_looks_like_nothing() {
    // Neither English nor a flag
    let plaintext = "x9#Qz|7~k2%W(4)Zq0^";
    let hex: String = plaintext
        .bytes()
        .map(|byte| format!("{:02x}", byte ^ 0x21))
        .collect();
    let answer = search(&hex, r"^x9#Qz");
    assert_eq!(answer.plaintext.as_deref(), Some(plaintext));
}
