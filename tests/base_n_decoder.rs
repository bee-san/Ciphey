//! End-to-end tests for the Base-N character codes decoder
//! (<https://github.com/bee-san/Ciphey/issues/953>): the whole search has to find the
//! plaintext through it, and it has to leave other text alone.

use ciphey::checkers::athena::Athena;
use ciphey::checkers::checker_type::{Check, Checker};
use ciphey::checkers::CheckerTypes;
use ciphey::config::Config;
use ciphey::decoders::base_n_decoder::BaseNDecoder;
use ciphey::decoders::interface::{Crack, Decoder};
use ciphey::storage::database::DB_PATH;

const NAME: &str = "Base-N character codes";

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
fn issue_examples_are_cracked() {
    assert_search(
        "10212 10202 11000 11000 11010 1012 11102 11010 11020 11000 10201",
        "hello world",
        &[NAME],
    );
    assert_search(
        "404 401 413 413 421 112 434 421 424 413 400",
        "hello world",
        &[NAME],
    );
}

#[test]
fn other_bases_are_cracked() {
    // Base 12, base 36 and a flag in base 7
    assert_search("88 85 90 90 93 28 9b 93 96 90 84", "hello world", &[NAME]);
    assert_search("2w 2t 30 30 33 w 3b 33 36 30 2s", "hello world", &[NAME]);
    assert_search(
        "204 213 166 205 234 200 166 223 203 164 215 164 201 216 202 203 223 236",
        "flag{base_n_codes}",
        &[NAME],
    );
}

#[test]
fn ternary_inside_base64_is_cracked() {
    assert_search(
        "MTAyMTIgMTAyMDIgMTEwMDAgMTEwMDAgMTEwMTAgMTAxMiAxMTEwMiAxMTAxMCAxMTAyMCAxMTAwMCAxMDIwMQ==",
        "hello world",
        &["Base64", NAME],
    );
}

#[test]
fn other_bench_inputs_get_no_candidate() {
    let decoder = Decoder::<BaseNDecoder>::new();
    let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
    let mut checked = 0;
    for file in [
        include_str!("../benches/data/decoders.toml"),
        include_str!("../benches/data/search.toml"),
    ] {
        let fixtures: toml::Value = toml::from_str(file).expect("the fixtures parse");
        for case in fixtures["case"].as_array().expect("a list of cases") {
            let label = case.get("decoder").or(case.get("name"));
            if matches!(label.and_then(|l| l.as_str()), Some(NAME | "base_n")) {
                continue;
            }
            let input = case["input"].as_str().expect("an input");
            let result = decoder.crack(input, &checker);
            assert_eq!(result.unencrypted_text, None, "{input:?}");
            checked += 1;
        }
    }
    assert!(checked > 250, "only {checked} inputs");
}

/// Lists of random codes that are printable in some base. These are the only texts that reach
/// the checker, and short ones can spell a word by chance.
#[test]
fn random_codes_are_rarely_taken_for_plaintext() {
    const LISTS: usize = 5_000;
    let decoder = Decoder::<BaseNDecoder>::new();
    let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
    // A linear congruential generator with a fixed seed (Knuth's MMIX constants)
    let mut state = 953_u64;
    let mut below = |n: u64| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (state >> 33) % n
    };
    for (codes, most_accepted) in [(3, LISTS), (5, LISTS), (8, LISTS), (12, LISTS), (20, LISTS)] {
        let (mut candidates, mut accepted) = (0, 0);
        for _ in 0..LISTS {
            // Two decimal digits, like lottery numbers, ages or scores
            let list: Vec<String> = (0..codes).map(|_| (10 + below(90)).to_string()).collect();
            let result = decoder.crack(&list.join(" "), &checker);
            candidates += usize::from(result.unencrypted_text.is_some());
            accepted += usize::from(result.success);
            if result.success {
                eprintln!("  {list:?} {:?} {:?}", result.unencrypted_text, result.key);
            }
        }
        eprintln!("{codes} codes: {candidates} candidates, {accepted} accepted of {LISTS}");
        assert!(accepted <= most_accepted, "{codes} codes: {accepted}");
    }
}
