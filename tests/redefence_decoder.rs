//! End-to-end tests for the Redefence decoder
//! (<https://github.com/bee-san/Ciphey/issues/999>): the whole search has to find the
//! plaintext through it.

mod common;

use common::assert_cracked;
use serial_test::serial;

/// The plaintext of the ciphertexts with spaces, the bench `medium` text.
const LIGHTHOUSE: &str =
    "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.";

#[test]
#[serial]
fn issue_example_is_cracked() {
    assert_cracked(
        "AIVDENWECRLTEERDSOEEFEAOC",
        "WEAREDISCOVEREDFLEEATONCE",
        &["Redefence"],
    );
}

#[test]
#[serial]
fn text_with_spaces_is_cracked() {
    // 4 rails, read in the order 3-1-4-2
    let ciphertext =
        "e a  lihuetrdi nrnh ,tkydarhMeh hamh  aeatttogsenaie e cem tedlto f igtdbgtmph  n o.";
    assert_cracked(ciphertext, LIGHTHOUSE, &["Redefence"]);
}

#[test]
#[serial]
fn redefence_inside_base64_is_cracked() {
    // base64.b64encode() of the ciphertext above
    let ciphertext = "ZSBhICBsaWh1ZXRyZGkgbnJuaCAsdGt5ZGFyaE1laCBoYW1oICBhZWF0dHRvZ3NlbmFpZSBlIGNlbSB0ZWRsdG8gZiBpZ3RkYmd0bXBoICBuIG8u";
    assert_cracked(ciphertext, LIGHTHOUSE, &["Base64", "Redefence"]);
}

#[test]
#[serial]
fn rail_fence_still_goes_to_the_rail_fence_decoder() {
    // 3 rails, top to bottom
    let ciphertext =
        "M ahlihetmi  nhatkaaretm tteodlgtos fe ingtadbigtemp h e n  oc.ee   huardhnr  ,eydth";
    assert_cracked(ciphertext, LIGHTHOUSE, &["railfence"]);
}
