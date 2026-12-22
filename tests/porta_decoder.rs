//! End-to-end tests for the Porta cracker (<https://github.com/bee-san/Ciphey/issues/1004>): the
//! whole search has to find the plaintext through it.

mod common;

use common::assert_cracked;
use serial_test::serial;

/// The bench `medium` plaintext.
const LIGHTHOUSE: &str =
    "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.";

#[test]
#[serial]
fn issue_example_is_cracked() {
    // Key FORTIFICATION
    assert_cracked(
        "SYNNJSCVRNRLAHUTUKUCVRYRLANY",
        "DEFENDTHEEASTWALLOFTHECASTLE",
        &["Porta"],
    );
}

#[test]
#[serial]
fn key_that_is_not_a_word_is_cracked() {
    // Key QXVJ
    assert_cracked(
        "Upoc up xc lso kto vzosjygjiv vqjvj xsuftqyl ydu wgsjo irv uyf, cpp uvd ydu v ieaxs.",
        LIGHTHOUSE,
        &["Porta"],
    );
}

#[test]
#[serial]
fn porta_inside_base64_is_cracked() {
    // base64.b64encode() of LIGHTHOUSE with the key LEMON
    let ciphertext = "UnR4bSBzdyBwYSBtbncgbXJ4IHJudm5tbmpmbXkgdHhleGsgc25zaHB6emUgdGd3IHRjb2d6IGJ3eCB0dGssIGVueSBxd2ogdGd3IHMgZWlrdnou";
    assert_cracked(ciphertext, LIGHTHOUSE, &["Base64", "Porta"]);
}
