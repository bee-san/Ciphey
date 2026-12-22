//! End-to-end tests for the Morbit cracker (<https://github.com/bee-san/Ciphey/issues/1001>):
//! the whole search has to find the plaintext through it, and it must leave the other
//! decoders' inputs alone.

mod common;

use ciphey::checkers::athena::Athena;
use ciphey::checkers::checker_type::{Check, Checker};
use ciphey::checkers::CheckerTypes;
use ciphey::decoders::interface::{Crack, Decoder};
use ciphey::decoders::morbit_decoder::MorbitDecoder;
use common::assert_cracked;
use serial_test::serial;

#[test]
#[serial]
fn issue_example_is_cracked() {
    assert_cracked("9911485932657275859396", "HELLO WORLD", &["Morbit"]);
}

#[test]
#[serial]
fn morbit_inside_base64_is_cracked() {
    // base64.b64encode(b"27435 88151 28274 65679 378"), the ACA's example
    assert_cracked(
        "Mjc0MzUgODgxNTEgMjgyNzQgNjU2NzkgMzc4",
        "ONCE UPON A TIME",
        &["Base64", "Morbit"],
    );
}

#[test]
#[serial]
fn bench_inputs_are_only_cracked_if_they_are_morbit() {
    let decoder = Decoder::<MorbitDecoder>::new();
    let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
    let table: toml::Table = include_str!("../benches/data/decoders.toml")
        .parse()
        .unwrap();
    let mut cracked = 0;
    for case in table["case"].as_array().unwrap() {
        let field = |name: &str| case[name].as_str().unwrap();
        let result = decoder.crack(field("input"), &checker);
        if field("decoder") == "Morbit" {
            assert_eq!(result.unencrypted_text.unwrap(), [field("expected")]);
            cracked += 1;
        } else {
            assert!(result.unencrypted_text.is_none(), "{result:?}");
        }
    }
    assert_eq!(cracked, 2);
}
