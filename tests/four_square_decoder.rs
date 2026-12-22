//! End-to-end tests for the Four-square cracker
//! (<https://github.com/bee-san/Ciphey/issues/1008>): the whole search has to find the
//! plaintext through it.

mod common;

use common::assert_cracked;
use serial_test::serial;

/// The plaintext of the ciphertexts with the keywords LIGHTHOUSE and MIDNIGHT, the bench
/// `medium` text.
const LIGHTHOUSE: &str = "MEETMEATTHEOLDLIGHTHOUSEAFTERMIDNIGHTANDBRINGTHEMAPTHEKEYANDATORCH";

#[test]
#[serial]
fn issue_example_is_cracked() {
    assert_cracked("FYGMKYHOBXMFKKKIMD", "HELPMEOBIWANKENOBI", &["Four-square"]);
}

#[test]
#[serial]
fn grouped_lower_case_ciphertext_is_cracked() {
    let ciphertext =
        "jdhuj dhonb tlfif tstnb jurdl hrnnf enfbs tknfn ipeke padbd poadj mvnfn hocug a";
    assert_cracked(ciphertext, LIGHTHOUSE, &["Four-square"]);
}

#[test]
#[serial]
fn four_square_inside_base64_is_cracked() {
    // base64.b64encode() of the ciphertext in upper case, without spaces
    let ciphertext =
        "SkRIVUpESE9OQlRMRklGVFNUTkJKVVJETEhSTk5GRU5GQlNUS05GTklQRUtFUEFEQkRQT0FESk1WTkZOSE9DVUdB";
    assert_cracked(ciphertext, LIGHTHOUSE, &["Base64", "Four-square"]);
}
