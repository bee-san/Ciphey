//! End-to-end tests for the Two-square cracker
//! (<https://github.com/bee-san/Ciphey/issues/1007>): the whole search has to find the
//! plaintext through it.

mod common;

use common::assert_cracked;
use serial_test::serial;

#[test]
#[serial]
fn wikipedias_examples_are_cracked() {
    // The squares one above the other, as in the issue, and side by side
    for ciphertext in ["HEDLXWSDJYANHOTKDG", "GXBNEMPBIAYRGPSEBH"] {
        assert_cracked(ciphertext, "HELPMEOBIWANKENOBI", &["Two-square"]);
    }
}

#[test]
#[serial]
fn dictionary_words_are_cracked_alone_and_in_base64() {
    // The keywords are LIGHTHOUSE and MIDNIGHT
    let plaintext = "MEETMEATTHEOLDLIGHTHOUSEAFTERMIDNIGHTANDBRINGTHEMAPTHEKEYANDATORCH";
    let groups = "kfubk fuclc osgmi mlalc aooju lllkg gimdl agcnd dohii alknt mblkk exbnd ucsob t";
    assert_cracked(groups, plaintext, &["Two-square"]);
    let base64 =
        "S0ZVQktGVUNMQ09TR01JTUxBTENBT09KVUxMTEtHR0lNRExBR0NORERPSElJQUxLTlRNQkxLS0VYQk5EVUNTT0JU";
    assert_cracked(base64, plaintext, &["Base64", "Two-square"]);
}
