//! End-to-end tests for the Skip decoder (<https://github.com/bee-san/Ciphey/issues/998>):
//! the whole search has to find the plaintext through it.

mod common;

use common::assert_cracked;
use serial_test::serial;

/// The bench `medium` plaintext.
const LIGHTHOUSE: &str =
    "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.";

#[test]
#[serial]
fn issue_example_is_cracked() {
    assert_cracked("HLODLWLEOR", "HELLOWORLD", &["Skip"]);
}

#[test]
#[serial]
fn another_start_is_cracked() {
    // Every 11th character, starting at the 31st
    let ciphertext =
        "agn dehtrah tmlsdba htifhgt eeh nekoedenrpa. gtt hat omd er   ii,nMthe te  oui mycal";
    assert_cracked(ciphertext, LIGHTHOUSE, &["Skip"]);
}

#[test]
#[serial]
fn skip_inside_base64_is_cracked() {
    // base64.b64encode() of LIGHTHOUSE with a skip of 5
    let ciphertext = "TW0gb2lvYSBpYXJ0YWh5IHJlZXRsZ3VmbWduaWhwZSBhY2UgaGRoc3RpaGRuZSwgYSBodGFlIHRlZWR0IGcgIGtudC4gdCBsaCBybiBiIG10ZWRv";
    assert_cracked(ciphertext, LIGHTHOUSE, &["Base64", "Skip"]);
}

#[test]
#[serial]
fn reversed_text_still_goes_to_reverse() {
    let ciphertext: String = LIGHTHOUSE.chars().rev().collect();
    assert_cracked(&ciphertext, LIGHTHOUSE, &["Reverse"]);
}
