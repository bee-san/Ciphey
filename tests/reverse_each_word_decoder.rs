//! End-to-end tests for the Reverse each word decoder
//! (<https://github.com/bee-san/Ciphey/issues/983>): the whole search, as the CLI runs it, has to
//! tell it from Reverse, which reads the same words in the opposite order.

mod common;

use common::assert_cracked;
use serial_test::serial;

#[test]
#[serial]
fn issue_example_is_cracked() {
    assert_cracked("olleh dlrow", "hello world", &["Reverse each word"]);
}

#[test]
#[serial]
fn sentences_are_cracked_in_the_right_order() {
    let plaintext = "Meet me at the old lighthouse, and bring the key.";
    // Reversed up to the spaces, and between the punctuation marks
    for text in [
        "teeM em ta eht dlo ,esuohthgil dna gnirb eht .yek",
        "teeM em ta eht dlo esuohthgil, dna gnirb eht yek.",
    ] {
        assert_cracked(text, plaintext, &["Reverse each word"]);
    }
    // The whole text reversed
    assert_cracked(
        ".yek eht gnirb dna ,esuohthgil dlo eht ta em teeM",
        plaintext,
        &["Reverse"],
    );
}

#[test]
#[serial]
fn atbash_on_top_keeps_the_right_order() {
    // Atbash of `teem em ta eht dlo esuohthgil` and of the whole text reversed
    let plaintext = "meet me at the old lighthouse";
    for (text, decoder) in [
        ("gvvn vn gz vsg wol vhflsgstro", "Reverse each word"),
        ("vhflsgstro wol vsg gz vn gvvn", "Reverse"),
    ] {
        assert_cracked(text, plaintext, &[decoder, "atbash"]);
    }
}

#[test]
#[serial]
fn reversed_words_inside_base64_are_cracked() {
    // base64.b64encode of `teem em ta eht dlo esuohthgil`
    assert_cracked(
        "dGVlbSBlbSB0YSBlaHQgZGxvIGVzdW9odGhnaWw=",
        "meet me at the old lighthouse",
        &["Base64", "Reverse each word"],
    );
}
