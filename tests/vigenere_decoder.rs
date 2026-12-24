//! End-to-end tests for the Vigenère cracker: the whole search has to find the plaintext through
//! it (<https://github.com/bee-san/Ciphey/issues/1254>).

mod common;

use common::assert_cracked;
use serial_test::serial;

/// The bench `medium` plaintext.
const LIGHTHOUSE: &str =
    "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.";

#[test]
#[serial]
fn issue_example_is_cracked() {
    // Key LEMON
    let plaintext = "The treasure is buried under the old oak tree near the river by the bridge";
    assert_cracked(
        "Elq hepeeiep me phcmqr hyhqf gsi azq zew hepi zsnc xts etzqf oj xts ocmpur",
        plaintext,
        &["Vigenere"],
    );
    assert_cracked(
        "rupmco stx jo fqzte stx cnsz ipeh wez qza isg fqhyh rqmchp em peieepeh qlE",
        plaintext,
        &["Reverse", "Vigenere"],
    );
}

#[test]
#[serial]
fn reversed_vigenere_inside_base64_is_cracked() {
    // Key CASTLE
    assert_cracked(
        "Lmxua2d0IGMgaHl0IHFlbSBpc20gLGhhbyBpc20geW5rdm0gd2ZhIHZscmJmZGtxIGN4bGZjIGlkbmdodmxyYmQgZG5zIHBhbCB0YyBpeCBtd2VP",
        LIGHTHOUSE,
        &["Base64", "Reverse", "Vigenere"],
    );
}

#[test]
#[serial]
fn vigenere_with_each_word_reversed_is_cracked() {
    // Key SECRET
    assert_cracked(
        "kgiE xq xs iyv hdh xwlqllakzn vvvjs lakzphaf upe irakf xlk ,ree xlk aic wrr s .agiqx",
        LIGHTHOUSE,
        &["Reverse each word", "Vigenere"],
    );
}
