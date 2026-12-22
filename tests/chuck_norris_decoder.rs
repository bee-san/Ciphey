//! End-to-end tests for the Chuck Norris unary decoder
//! (<https://github.com/bee-san/Ciphey/issues/954>): the whole search has to find the plaintext
//! through it, and it has to leave other text alone.

use ciphey::checkers::athena::Athena;
use ciphey::checkers::checker_type::{Check, Checker};
use ciphey::checkers::CheckerTypes;
use ciphey::config::Config;
use ciphey::decoders::chuck_norris_decoder::ChuckNorrisDecoder;
use ciphey::decoders::interface::{Crack, Decoder};
use ciphey::storage::database::DB_PATH;

const NAME: &str = "Chuck Norris unary";

/// Asserts that the search finds `plaintext` in `text` through `decoders`. With no database
/// path the cache is in memory, so ~/.ciphey is neither read nor written.
#[track_caller]
fn assert_search(text: &str, plaintext: &str, decoders: &[&str]) {
    let _ = DB_PATH.set(None);
    let found = ciphey::perform_cracking(text, Config::default())
        .expect("the search runs")
        .expect("the search finds something");
    let path: Vec<&str> = found.path.iter().map(|step| step.decoder).collect();
    assert_eq!(
        (found.text[0].as_str(), path.as_slice()),
        (plaintext, decoders)
    );
}

#[test]
fn issue_example_is_cracked() {
    assert_search(
        "0 0 00 00 0 0 00 000 0 00 00 0 0 0 00 00 0 0 00 0 0 0 00 0000 0 0",
        "Hi!",
        &[NAME],
    );
}

#[test]
fn text_and_flags_are_cracked() {
    assert_search(
        "0 00 00 0 0 0 00 000 0 00 00 00 0 0 00 0 0 000 00 0 0 00 00 00 0 00 00 0 0 00 00 00 0 00 00 0 0 0000 00 0 0 0 00 00000 0 000 00 0 0 00000 00 0 0 0000000 00 00 0 0 00 0 0 00 00 0 0 00 00 00 0 00 00 00 0 0 00 00",
        "hello world",
        &[NAME],
    );
    assert_search(
        "0 00 00 00 0 00 00 0 0 00 00 0 0 00 00 00 0 00 00 0000 0 000 00 00 0 0000000 00 0 0 0000 00 000 0 0000 00 0 0 0 00 000 0 000 00 0 0 0 00 0 0 000 00 000 0 0000 00 0 0 0 00 0 0 000 00 0 0 0000000 00 0 0 000 00 0 0 00 00 0 0 0000000 00 00 0 0 00 0 0 000 00 00 0 0 00 0 0 00 00 0 0 0 00 00 0 0000 00 00 0 0000000 00 0 0 0",
        "flag{chuck_norris}",
        &[NAME],
    );
}

#[test]
fn chains_with_base64_are_cracked() {
    assert_search(
        "MCAwMCAwMCAwIDAgMCAwMCAwMDAgMCAwMCAwMCAwMCAwIDAgMDAgMCAwIDAwMCAwMCAwIDAgMDAgMDAgMDAgMCAwMCAwMCAwIDAgMDAgMDAgMDAgMCAwMCAwMCAwIDAgMDAwMCAwMCAwIDAgMCAwMCAwMDAwMCAwIDAwMCAwMCAwIDAgMDAwMDAgMDAgMCAwIDAwMDAwMDAgMDAgMDAgMCAwIDAwIDAgMCAwMCAwMCAwIDAgMDAgMDAgMDAgMCAwMCAwMCAwMCAwIDAgMDAgMDA=",
        "hello world",
        &["Base64", NAME],
    );
    assert_search(
        "0 00 00 0000 0 00 00 000 0 0000 00 0 0 0 00 0 0 00 00 0 0 000 00 00 0 0000 00 000 0 0 00 0 0 0 00 000 0 000 00 0 0 000 00 000 0 00 00 00 0 00000 00 00 0 0 00 000 0 00 00 00 0 0 00 00 0 000 00 00 0 00000 00 00 0 000 00 000 0 0 00 0 0 0 00 000 0 0000 00 0 0 0 00 000 0 0 00 0 0 0000 00 0 0 0",
        "hello world",
        &[NAME, "Base64"],
    );
}

#[test]
fn other_bench_inputs_get_no_candidate() {
    let decoder = Decoder::<ChuckNorrisDecoder>::new();
    let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
    let fixtures: toml::Value =
        toml::from_str(include_str!("../benches/data/decoders.toml")).expect("the fixtures parse");
    let cases = fixtures["case"].as_array().expect("a list of cases");
    let others = cases
        .iter()
        .filter(|case| case["decoder"].as_str() != Some(NAME));
    let mut checked = 0;
    for case in others {
        let input = case["input"].as_str().expect("an input");
        let result = decoder.crack(input, &checker);
        assert_eq!(result.unencrypted_text, None, "{input:?}");
        checked += 1;
    }
    assert!(checked > 150, "only {checked} inputs");
}
