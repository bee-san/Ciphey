//! End-to-end tests for the Modhex decoder (<https://github.com/bee-san/Ciphey/issues/932>):
//! the whole search, as the CLI runs it, has to find the plaintext through Modhex, and the
//! decoder has to leave other decoders' inputs alone.
//!
//! The inputs were made with Python: `bytes.hex()`, then `str.translate` to the letters.

mod common;

use ciphey::decoders::modhex;
use common::assert_cracked;
use serial_test::serial;

const FOX: &str = "The quick brown fox jumps over the lazy dog";

#[test]
#[serial]
fn modhex_is_cracked() {
    // The issue's example, and enc.modhex.1 in benches/data/e2e/corpus-v1.tsv
    for (text, plaintext) in [
        ("hj hg hr hr hv dc ii hv id hr hf", "hello world"),
        (
            "fnhghgicdcifhjhkiedchthgieiehbhihgdciehgheidhgifdchbhuhfdchfhgieifidhvikdchkifdchbhhifhgiddcidhghbhfhkhuhidu",
            "Keep this message secret and destroy it after reading.",
        ),
    ] {
        assert_cracked(text, plaintext, &["Modhex"]);
    }
}

#[test]
#[serial]
fn an_upper_case_flag_is_cracked() {
    assert_cracked(
        "HHHRHBHIINIKECIGHDEBHNEEIKGVHTECHFHJEEIJIT",
        "flag{y0ub1k3y_m0dh3x}",
        &["Modhex"],
    );
}

#[test]
#[serial]
fn modhex_inside_base64_is_cracked() {
    assert_cracked(
        "Z2ZoamhnZGNpYmlnaGtoZWhuZGNoZGlkaHZpaWh1ZGNoaGh2aWpkY2hsaWdodGljaWVkY2h2aWhoZ2lkZGNpZmhqaGdkY2hyaGJpbGlrZGNoZmh2aGk=",
        FOX,
        &["Base64", "Modhex"],
    );
}

#[test]
#[serial]
fn base64_inside_modhex_is_cracked() {
    assert_cracked(
        "ghfihjhrfkfjfhebhbgifuidfkfiflikhdeehfigfkfiglihhgfefdibhfgiebiiheikfdihhfhtghikfkfjgdhvglgefdiegkgjicegfkfigdihgliietet",
        FOX,
        &["Modhex", "Base64"],
    );
}

#[test]
#[serial]
fn zlib_inside_modhex_is_cracked() {
    // The Modhex decoder returns the compressed bytes as hex, which Zlib reads
    assert_cracked(
        "ijtlcnrkfjggdjdrrtfrrughfjdlrldvrvgefjrnlvgcrjdlrtdtdjghrjdvfndtgddjcbfluidfghggdllfufliceccgntrcvtl",
        FOX,
        &["Modhex", "Zlib"],
    );
}

#[test]
#[serial]
fn modhex_twice_is_cracked() {
    // The search only runs a decoder twice in a row if it is in `STACKABLE`
    // (src/searchers/helper_functions.rs)
    assert_cracked(
        "hjhlhjhihjidhjidhjihhfhehkhkhjihhkhfhjidhjhh",
        "hello world",
        &["Modhex", "Modhex"],
    );
}

#[test]
#[serial]
fn reversed_modhex_is_cracked() {
    // On text that is almost certainly Modhex, the search only tries Modhex and Reverse
    assert_cracked(
        "fh rh di vh ii cd vh rh rh gh jh",
        "hello world",
        &["Reverse", "Modhex"],
    );
}

#[test]
fn only_its_own_benchmark_inputs_are_decoded() {
    let fixtures: toml::Table =
        toml::from_str(include_str!("../benches/data/decoders.toml")).unwrap();
    for case in fixtures["case"].as_array().unwrap() {
        let own = case["decoder"].as_str() == Some("Modhex");
        let candidates = modhex(case["input"].as_str().unwrap()).candidates;
        let expected = own.then(|| case["expected"].as_str().unwrap());
        assert_eq!(candidates.first().map(|c| c.text.as_str()), expected);
    }
}
