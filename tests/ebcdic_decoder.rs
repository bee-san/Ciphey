//! End-to-end tests for the EBCDIC decoder (<https://github.com/bee-san/Ciphey/issues/944>):
//! the whole search has to find the plaintext through it, and it has to leave the inputs of
//! the other decoders alone.
//!
//! The bytes were made with Python's `cp037` and `cp500` codecs.

mod common;

use ciphey::decoders::ebcdic;
use common::assert_cracked;
use serial_test::serial;

#[test]
#[serial]
fn ebcdic_as_hex_is_cracked() {
    // The issue's example, and enc.ebcdic+hex.1 in benches/data/e2e/corpus-v1.tsv
    assert_cracked(
        "e297888995a74096864082938183924098a48199a3a96b4091a48487854094a840a596a64b",
        "Sphinx of black quartz, judge my vow.",
        &["EBCDIC"],
    );
    assert_cracked(
        "e38885409996839285a3409381a495838840a681a24084859381a885844082a84081408681a493a3a840a28595a296994b",
        "The rocket launch was delayed by a faulty sensor.",
        &["EBCDIC"],
    );
}

#[test]
#[serial]
fn capitals_as_base64_are_cracked() {
    assert_cracked(
        "wePjwcPSQOPIxUDV1tnjyEDHwePFQMHjQMTB5tU=",
        "ATTACK THE NORTH GATE AT DAWN",
        &["EBCDIC"],
    );
}

#[test]
#[serial]
fn a_flag_in_code_page_500_is_cracked() {
    // In cp037 the last symbol would be a `|`
    assert_cracked(
        "86938187c0a9f0a26d94f4f1958699f494f36d97a695f3844fd0",
        "flag{z0s_m41nfr4m3_pwn3d!}",
        &["EBCDIC"],
    );
}

#[test]
#[serial]
fn a_hexdump_of_ebcdic_is_cracked() {
    // hexdump -C, which passes the bytes on as Latin-1 text
    let dump = concat!(
        "00000000  d4 85 85 a3 40 94 85 40  82 a8 40 a3 88 85 40 96  |....@..@..@...@.|\n",
        "00000010  93 84 40 96 81 92 40 a3  99 85 85 40 81 a3 40 95  |..@...@....@..@.|\n",
        "00000020  96 96 95 6b 40 81 95 84  40 82 99 89 95 87 40 a3  |...k@...@.....@.|\n",
        "00000030  88 85 40 83 96 84 85                              |..@....|\n",
        "00000037\n",
    );
    assert_cracked(
        dump,
        "Meet me by the old oak tree at noon, and bring the code",
        &["Hexdump", "EBCDIC"],
    );
}

#[test]
#[serial]
fn base64_inside_ebcdic_is_cracked() {
    assert_cracked(
        "e5c78893c9c8c6f181e6d599c9c7d1a882f384a4c9c7e9a585c3c29884e6f1a683a8c2a58494e5a8c9c8d996e9e2c2a2e8e797f5c9c7d9a5e9a67e7e",
        "The quick brown fox jumps over the lazy dog",
        &["EBCDIC", "Base64"],
    );
}

#[test]
fn benchmark_inputs_of_other_decoders_are_rejected() {
    let benchmarks: toml::Table = include_str!("../benches/data/decoders.toml")
        .parse()
        .unwrap();
    let mut decoded = 0;
    for case in benchmarks["case"].as_array().unwrap() {
        let found = ebcdic(case["input"].as_str().unwrap());
        if case["decoder"].as_str() == Some("EBCDIC") {
            let plaintext = found.plaintext().expect("EBCDIC text");
            assert_eq!(Some(plaintext.text.as_str()), case["expected"].as_str());
            decoded += 1;
        } else {
            assert!(found.is_empty(), "{case}");
        }
    }
    assert_eq!(decoded, 2);
}
