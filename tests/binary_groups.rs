//! Binary in groups of four bits is hexadecimal: `1011 1001 1010 1100` is `B9AC`. Somebody asked the
//! Discord bot for it and got `feff`, and the search found nothing. It answers with the digits only
//! if there is no text in the bits.

use std::time::Duration;

use ciphey::agent::{DecodeOutput, DecodeStatus};
use ciphey::detection::CheckerKind;
use ciphey::search::{Search, SearchOptions, SearchState};
use ciphey::{decode_with, DecodeOptions};
use serial_test::serial;

mod common;
use common::assert_cracked;

/// The text from Discord
const FROM_DISCORD: &str = "1011 1001 1010 1100";

/// The digits come at the end of the search. It ends by itself in a second, or in an unoptimised
/// build at this timeout: both are ends.
fn options() -> SearchOptions {
    SearchOptions::default().timeout(Duration::from_secs(10))
}

/// The answer for `input`
fn answer(input: &str) -> DecodeOutput {
    Search::new(input, options()).unwrap().into_answer()
}

/// `bytes` in binary, in groups of `size` bits
fn groups(bytes: &[u8], size: usize) -> String {
    let bits: String = bytes.iter().map(|byte| format!("{byte:08b}")).collect();
    let bits: Vec<char> = bits.chars().collect();
    let groups: Vec<String> = bits
        .chunks(size)
        .map(|group| group.iter().collect())
        .collect();
    groups.join(" ")
}

#[test]
#[serial]
fn the_text_from_discord_is_four_digits() {
    let found = answer(FROM_DISCORD);
    assert_eq!(found.status, DecodeStatus::Decoded);
    assert_eq!(found.plaintext.as_deref(), Some("B9AC"), "{found:?}");
    assert_eq!(found.path.len(), 1);
    assert_eq!(found.path[0].decoder, "Binary");
    assert_eq!(found.path[0].key.as_deref(), Some("4 bits"));
    assert_eq!(found.identified_as.as_deref(), Some("Hexadecimal digits"));
    assert!(found.confidence.unwrap() <= 0.7, "{found:?}");
    // What the command and the Python package's older functions call
    assert_cracked(FROM_DISCORD, "B9AC", &["Binary"]);
    // In Base64
    assert_cracked(
        "MTAxMSAxMDAxIDEwMTAgMTEwMA==",
        "B9AC",
        &["Base64", "Binary"],
    );
}

#[test]
#[serial]
fn text_in_the_bits_comes_first() {
    let sentence = b"Meet me at the old lighthouse after midnight";
    for (bytes, plaintext, decoders) in [
        (&b"dog"[..], "dog", &["Binary"][..]),
        (b"hello world", "hello world", &["Binary"]),
        (
            sentence,
            "Meet me at the old lighthouse after midnight",
            &["Binary"],
        ),
        // Base64 of `hello world`
        (b"aGVsbG8gd29ybGQ=", "hello world", &["Binary", "Base64"]),
    ] {
        for size in [4, 8] {
            assert_cracked(&groups(bytes, size), plaintext, decoders);
        }
    }
    // MD5 of `password`: the digits are only a step on the way
    let hash = b"\x5f\x4d\xcc\x3b\x5a\xa7\x65\xd6\x1d\x83\x27\xde\xb8\x82\xcf\x99";
    assert_cracked(&groups(hash, 4), "password", &["Binary", "Hash"]);
}

#[test]
#[serial]
fn the_digits_are_not_searched_for_words() {
    // `8379` and `A325`: ciphers and Soundex found `HEAL` and `attachment`
    for (input, digits) in [
        ("1000 0011 0111 1001", "8379"),
        ("1010 0011 0010 0101", "A325"),
    ] {
        assert_cracked(input, digits, &["Binary"]);
    }
    // `DEADBEEF` is `EDDOANDA` by Base-N character codes, Reverse and caesar, which the English
    // checker takes for words run together (`ED DO AND A`), so the digits aren't its answer
    assert_cracked(
        "1101 1110 1010 1101 1011 1110 1110 1111",
        "EDDOANDA",
        &["Base-N character codes", "Reverse", "caesar"],
    );
}

#[test]
#[serial]
fn a_text_that_no_checker_knows_is_no_number() {
    let found = answer(&groups(b"La, la, la; La, la, la!", 4));
    assert_ne!(found.identified_as.as_deref(), Some("Hexadecimal digits"));
}

#[test]
#[serial]
fn a_byte_order_mark_is_no_answer() {
    // `feff` is also what a shift by 53 characters makes of the first group, the only part of the
    // text that the bot sent
    let marks = ["1011", "1111 1110 1111 1111", "1111 1111 1111 1110"];
    for input in marks
        .into_iter()
        .chain(["11111110 11111111", "/v8=", "FEFF"])
    {
        let found = answer(input);
        assert_ne!(found.status, DecodeStatus::Decoded, "{input}: {found:?}");
    }
}

#[test]
#[serial]
fn a_crib_decides_alone() {
    let run = |crib: &str| {
        let options = options().regex(crib).unwrap();
        let mut search = Search::new(FROM_DISCORD, options).unwrap();
        while search.state() == SearchState::Running {
            search.step(Duration::from_secs(1));
        }
        search.into_answer()
    };
    assert_eq!(run("^B9AC$").plaintext.as_deref(), Some("B9AC"));
    assert_eq!(run("^no such plaintext$").plaintext, None);
}

#[test]
#[serial]
fn top_results_lists_the_digits() {
    let mut search = Search::new(FROM_DISCORD, options().top_results(true)).unwrap();
    while search.state() == SearchState::Running {
        search.step(Duration::from_secs(1));
    }
    let results = search.results().iter();
    let found = results.filter(|result| result.plaintext == "B9AC").count();
    assert_eq!(found, 1);
    let last = search.results().last().unwrap();
    assert_eq!(last.plaintext, "B9AC");
    let detection = last.detection.as_ref().unwrap();
    assert_eq!(detection.checker, CheckerKind::HexDigits);
}

#[test]
#[serial]
fn the_decoder_by_itself_gives_the_digits_first() {
    let decoded = decode_with("binary", FROM_DISCORD, &DecodeOptions::default()).unwrap();
    assert_eq!(decoded.candidates[0].text, "B9AC");
    assert_eq!(decoded.candidates[0].key.as_deref(), Some("4 bits"));
    // It isn't known to be the plaintext
    assert!(decoded.plaintext().is_none());
}
