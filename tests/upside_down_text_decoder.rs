//! End-to-end tests for the Upside-down Text decoder
//! (<https://github.com/bee-san/Ciphey/issues/970>): the whole search, as the CLI runs it, has
//! to find the plaintext through Upside-down Text, and the decoder has to leave other decoders'
//! inputs alone.
//!
//! The inputs were made with `upsidedown` 0.4 from PyPI unless a test says otherwise.

mod common;

use ciphey::decoders::upside_down_text;
use common::assert_cracked;
use serial_test::serial;

const FOX: &str = "The quick brown fox jumps over the lazy dog";

#[test]
#[serial]
fn the_issue_example_is_cracked() {
    assert_cracked("pꞁɹoʍ oꞁꞁǝɥ", "hello world", &["Upside-down Text"]);
}

#[test]
#[serial]
fn a_sentence_is_cracked() {
    // From the end-to-end benchmark, whose generator only knows lowercase letters
    assert_cracked(
        "˙ʇɐlɟ ʍǝu ǝɥʇ oʇuᴉ ǝʌoɯ ǝɯ ƃuᴉdlǝɥ ɹoɟ noʎ ʞuɐɥʇ",
        "thank you for helping me move into the new flat.",
        &["Upside-down Text"],
    );
}

#[test]
#[serial]
fn a_flag_is_cracked() {
    // flip-text 1.2.0 from npm
    assert_cracked(
        "{spɹㄣʍʞɔㄣq‾puㄣ‾uʍ0p‾ǝpƖsdn}ƃɐlɟ",
        "flag{ups1de_d0wn_4nd_b4ckw4rds}",
        &["Upside-down Text"],
    );
}

#[test]
#[serial]
fn text_that_was_not_written_backwards_is_cracked() {
    assert_cracked(
        "⊥ɥǝ bnᴉɔʞ qɹoʍu ɟox ɾnɯds oʌǝɹ ʇɥǝ ꞁɐzʎ poƃ",
        FOX,
        &["Upside-down Text", "Reverse"],
    );
}

#[test]
#[serial]
fn upside_down_text_inside_base64_is_cracked() {
    assert_cracked(
        "xoNvcCDKjnrJkOqegSDHncmlyocgybnHncqMbyBzZMmvbsm+IHhvyZ8gdcqNb8m5cSDKnsmU4bSJbmIgx53JpeKKpQ==",
        FOX,
        &["Base64", "Upside-down Text"],
    );
}

#[test]
#[serial]
fn base64_inside_upside_down_text_is_cracked() {
    assert_cracked(
        "==ʍZʌᴚ⅁I5dX⅄sᗺSZoᴚHIʎɅɯpʌᗺʎɔʍІMpbᗺƆǝʌZ⅁InpƐqʎᒋ⅁IɹNMɐІᖵHIꞁɥ⅁Ʌ",
        FOX,
        &["Upside-down Text", "Base64"],
    );
}

#[test]
fn only_its_own_benchmark_inputs_are_decoded() {
    let fixtures = include_str!("../benches/data/decoders.toml");
    let fixtures: toml::Table = fixtures.parse().unwrap();
    for case in fixtures["case"].as_array().unwrap() {
        let decoded = upside_down_text(case["input"].as_str().unwrap());
        if case["decoder"].as_str() == Some("Upside-down Text") {
            let plaintext = &decoded.plaintext().unwrap().text;
            assert_eq!(plaintext, case["expected"].as_str().unwrap());
        } else {
            assert!(decoded.is_empty(), "{case}");
        }
    }
}
