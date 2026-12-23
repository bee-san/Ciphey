//! End-to-end tests for the Soundex cracker (<https://github.com/bee-san/Ciphey/issues/981>):
//! the whole search, as the CLI runs it, has to find the plaintext through Soundex.

mod common;

use common::assert_cracked;
use serial_test::serial;

#[test]
#[serial]
fn issue_example_is_cracked() {
    assert_cracked("H400 W643", "hello world", &["Soundex"]);
}

#[test]
#[serial]
fn a_sentence_is_cracked() {
    // jellyfish.soundex of each word
    assert_cracked(
        "T000 F420 I200 H350 I500 T000 G635",
        "the flag is hidden in the garden",
        &["Soundex"],
    );
}

#[test]
#[serial]
fn soundex_inside_base64_is_cracked() {
    // base64.b64encode of the sentence above
    assert_cracked(
        "VDAwMCBGNDIwIEkyMDAgSDM1MCBJNTAwIFQwMDAgRzYzNQ==",
        "the flag is hidden in the garden",
        &["Base64", "Soundex"],
    );
}
