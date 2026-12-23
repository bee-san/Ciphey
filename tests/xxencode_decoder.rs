//! End-to-end tests for the Xxencode decoder (<https://github.com/bee-san/Ciphey/issues/934>):
//! the whole search, as the CLI runs it, has to find the plaintext through Xxencode, and the
//! decoder has to leave other decoders' inputs alone.
//!
//! The files were made with `uuenview -x` from UUDeview 0.5.20.

mod common;

use ciphey::decoders::xxencode;
use common::assert_cracked;
use serial_test::serial;

const FOX: &str = "The quick brown fox jumps over the lazy dog";

#[test]
#[serial]
fn a_file_is_cracked() {
    // enc.xxencode.1 in benches/data/e2e/corpus-v1.tsv. The English checker took the file
    // itself for plaintext: `begin`, `message`, `txt` and `end` are words.
    assert_cracked(
        "begin 644 message.txt\n\
         hIaJhNKpWNL6UR4wUMa3XOm-pQ0-tPrJm64NdP4Jn647ZNaxmNG-dPbBoMKlg\n\
         DOKtb65FcNG-pQ4FVR4Ii\n+\nend",
        "Remember to back up your files before installing the update.",
        &["Xxencode"],
    );
}

#[test]
#[serial]
fn data_lines_are_cracked() {
    for (text, plaintext) in [
        (
            // The issue's example
            "ZIr-cOKts64xa647gMKBf653pML7oSWkUObJYNqIUPLYURaxr9U++",
            "Sphinx of black quartz, judge my vow.",
        ),
        ("9O4JgP4wURqxmP4E+", "hello world"),
        ("INalVNrhZMaBYOKBTNnFoNLRVSLo+", "flag{ebcdic_g4teway}"),
        (
            "fJ4VZ653pOKBf647mPrRi64NjS0-eRKpkQm-jRaJm65FcNG-gMLdt64FjNk++",
            FOX,
        ),
    ] {
        assert_cracked(text, plaintext, &["Xxencode"]);
    }
}

#[test]
#[serial]
fn a_file_inside_base64_is_cracked() {
    assert_cracked(
        "YmVnaW4gNjQ0IGZveC50eHQKZko0Vlo2NTNwT0tCZjY0N21QclJpNjROalMwLWVSS3BrUW0talJhSm02NUZjTkctZ01MZHQ2NEZqTmsrKworCmVuZAo=",
        FOX,
        &["Base64", "Xxencode"],
    );
}

#[test]
#[serial]
fn a_data_line_inside_hex_is_cracked() {
    assert_cracked(
        "664a34565a363533704f4b42663634376d5072526936344e6a53302d65524b706b516d2d6a52614a6d363546634e472d674d4c64743634466a4e6b2b2b",
        FOX,
        &["Hexadecimal", "Xxencode"],
    );
}

#[test]
#[serial]
fn base64_inside_xxencode_is_cracked() {
    assert_cracked(
        "hJYRcP2Z6FX3VJotmGIR8SK6nN5J7FpdqNIB0QKFLALRXSI7qN4pKSIZ6IaxO\nDIo7nKJVkBIZ5IbNORnox",
        FOX,
        &["Xxencode", "Base64"],
    );
}

#[test]
#[serial]
fn a_gzip_file_inside_xxencode_is_cracked() {
    assert_cracked(
        "begin 644 fox.gz\n\
         h5sg6+++++++0+kj7G3Ic9ApAnZN68gcjnpB6muxEm0fB9GVKm0x99J6c+Ifb\n\
         F73NJ8eHYdkA+COBDEGg+++++\n+\nend",
        FOX,
        &["Xxencode", "Gzip"],
    );
}

#[test]
#[serial]
fn xxencode_twice_is_cracked() {
    // The search only runs a decoder twice in a row if it is in `STACKABLE`
    // (src/searchers/helper_functions.rs)
    assert_cracked(
        "hNYcoJZcqBHBkHoh0NXMoBqpEQZ7dBXFCOZAk9KJGGr-fIKohOZ7VGaoqBINX\nEHYQhNopAN5EqB2NeHagf8k++",
        FOX,
        &["Xxencode", "Xxencode"],
    );
}

#[test]
fn only_its_own_benchmark_inputs_are_decoded() {
    let fixtures: toml::Table =
        toml::from_str(include_str!("../benches/data/decoders.toml")).unwrap();
    for case in fixtures["case"].as_array().unwrap() {
        let own = case["decoder"].as_str() == Some("Xxencode");
        let candidates = xxencode(case["input"].as_str().unwrap()).candidates;
        let expected = own.then(|| case["expected"].as_str().unwrap());
        assert_eq!(candidates.first().map(|c| c.text.as_str()), expected);
    }
}
