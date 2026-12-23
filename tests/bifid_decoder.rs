//! End-to-end tests for the Bifid cracker (<https://github.com/bee-san/Ciphey/issues/1009>): the
//! whole search has to find the plaintext through it.

mod common;

use common::assert_cracked;
use serial_test::serial;

/// The bench `medium` plaintext.
const LIGHTHOUSE: &str =
    "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.";

#[test]
#[serial]
fn wikipedia_example_is_cracked() {
    assert_cracked("UAEOLWRINS", "FLEEATONCE", &["Bifid"]);
}

#[test]
#[serial]
fn period_of_five_is_cracked() {
    // Keyword CIPHEY, in groups
    assert_cracked(
        "YYMZZ DCHXZ DTATK LQRGZ CISUD REN",
        "DEFENDTHEEASTWALLOFTHECASTLE",
        &["Bifid"],
    );
}

#[test]
#[serial]
fn cyberchef_layout_is_cracked() {
    // Keyword LANTERN, the whole message in one block
    assert_cracked(
        "Glgl nt an ins oal chnilabggg goggv alpczyzd pvt napeu fue kia, pkr itf wdf u pkdlh.",
        LIGHTHOUSE,
        &["Bifid"],
    );
}

#[test]
#[serial]
fn bifid_inside_base64_is_cracked() {
    // base64.b64encode() of the ciphertext above
    let ciphertext = "R2xnbCBudCBhbiBpbnMgb2FsIGNobmlsYWJnZ2cgZ29nZ3YgYWxwY3p5emQgcHZ0IG5hcGV1IGZ1ZSBraWEsIHBrciBpdGYgd2RmIHUgcGtkbGgu";
    assert_cracked(ciphertext, LIGHTHOUSE, &["Base64", "Bifid"]);
}
