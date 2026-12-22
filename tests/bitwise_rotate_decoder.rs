//! End-to-end tests for the bitwise rotate / NOT cracker
//! (<https://github.com/bee-san/Ciphey/issues/1019>): the whole search has to find the
//! plaintext through it, and it has to leave other decoders' inputs alone.
//!
//! The inputs were made with Python.

mod common;

use ciphey::decoders::bitwise_rotate;
use common::assert_cracked;
use serial_test::serial;

const NAME: &str = "Bitwise rotate / NOT";

#[test]
#[serial]
fn issue_example_is_cracked() {
    assert_cracked("432b63637b01bb7b936323", "hello world", &[NAME]);
}

/// Single-byte XOR finds this too, with the key 0xff
#[test]
#[serial]
fn not_is_reported_as_not() {
    assert_cracked("979a939390df88908d939b", "hello world", &[NAME]);
}

#[test]
#[serial]
fn a_flag_with_swapped_nibbles_is_cracked() {
    assert_cracked(
        "66c61676b7270347434733f543e646f513e667332747d7",
        "flag{r0t4t3_4nd_1nv3rt}",
        &[NAME],
    );
}

#[test]
#[serial]
fn benchmark_sentence_is_cracked() {
    // enc.rotl3+hex.1 in benches/data/e2e/corpus-v1.tsv
    assert_cracked(
        "62ab731b4301bb4b636301132b019b2b93b32b23014b7301a3432b016b0b4b7301430b6363010ba3017b732b017b391b637b1b5b71",
        "Lunch will be served in the main hall at one o'clock.",
        &[NAME],
    );
}

#[test]
#[serial]
fn base64_is_cracked_inside_it() {
    // Base64, rotated left by 5, then Base64 again
    assert_cracked(
        "iurKjYxoSI5LakgtrGpIBizoquxMRg9tKegnDSwvSAZsrcqNKejIBinops5MRoan",
        "Meet me by the old oak tree at noon",
        &[NAME, "Base64"],
    );
}

#[test]
#[serial]
fn it_is_cracked_inside_binary() {
    // Rotated left by 6: the Binary decoder passes the bytes on as Latin-1 text
    assert_cracked(
        "01010011 01011001 01011001 00011101 00001000 01011011 01011001 00001000 10011000 01011110 00001000 00011101 00011010 01011001 00001000 11011011 00011011 00011001 00001000 11011011 01011000 11011010 00001000 00011101 10011100 01011001 01011001 00001000 01011000 00011101 00001000 10011011 11011011 11011011 10011011",
        "Meet me by the old oak tree at noon",
        &["Binary", NAME],
    );
}

#[test]
fn inputs_of_other_decoders_give_nothing() {
    let fixtures: toml::Table = include_str!("../benches/data/decoders.toml")
        .parse()
        .unwrap();
    let (own, others): (Vec<_>, Vec<_>) = fixtures["case"]
        .as_array()
        .unwrap()
        .iter()
        .partition(|case| case["decoder"].as_str() == Some(NAME));
    assert_eq!(own.len(), 2);
    assert!(others.len() > 150, "only {} inputs", others.len());
    for case in others {
        let input = case["input"].as_str().unwrap();
        assert!(bitwise_rotate(input).is_empty(), "{input:?}");
    }
}
