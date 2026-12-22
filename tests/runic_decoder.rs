//! End-to-end tests for the Runic decoder (<https://github.com/bee-san/Ciphey/issues/974>):
//! the whole search, as the CLI runs it, has to find the plaintext through Runic.

mod common;

use common::assert_cracked;
use serial_test::serial;

#[test]
#[serial]
fn issue_example_is_cracked() {
    assert_cracked("ᚺᛖᛚᛚᛟ ᚹᛟᚱᛚᛞ", "hello world", &["Runic"]);
}

#[test]
#[serial]
fn benchmark_sentence_is_cracked() {
    // enc.runic.1 in benches/data/e2e/corpus-v1.tsv, which spells th and ng with two runes
    assert_cracked(
        "ᛏᚺᛖ ᛒᛁᚱᛞᛊ ᛊᛁᚾᚷ ᚨᛏ ᛊᚢᚾᚱᛁᛊᛖ",
        "the birds sing at sunrise",
        &["Runic"],
    );
}

#[test]
#[serial]
fn pangram_in_dcodes_table_is_cracked() {
    // c, k and q are all `ᚲ`, j and y both `ᛃ`, v and w both `ᚹ`, and x is `ᚲᛋ`
    assert_cracked(
        "ᚦᛖ ᚲᚢᛁᚲᚲ ᛒᚱᛟᚹᚾ ᚠᛟᚲᛋ ᛃᚢᛗᛈᛋ ᛟᚹᛖᚱ ᚦᛖ ᛚᚨᛉᛃ ᛞᛟᚷ",
        "the quick brown fox jumps over the lazy dog",
        &["Runic"],
    );
}

#[test]
#[serial]
fn flag_is_cracked() {
    assert_cracked(
        "ᚠᛚᚨᚷ{ᚱᚢᚾᛖᛋ_ᚨᚱᛖ_ᛚᛖᛏᛏᛖᚱᛋ}",
        "flag{runes_are_letters}",
        &["Runic"],
    );
}

#[test]
#[serial]
fn runes_inside_base64_are_cracked() {
    // base64.b64encode of the issue example, as UTF-8
    assert_cracked(
        "4Zq64ZuW4Zua4Zua4ZufIOGaueGbn+GaseGbmuGbng==",
        "hello world",
        &["Base64", "Runic"],
    );
}
