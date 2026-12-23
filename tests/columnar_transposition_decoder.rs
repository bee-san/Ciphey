//! End-to-end tests for the Columnar Transposition decoder
//! (<https://github.com/bee-san/Ciphey/issues/1014>): the whole search has to find the
//! plaintext through it.

mod common;

use common::assert_cracked;
use serial_test::serial;

#[test]
#[serial]
fn issue_example_is_cracked() {
    assert_cracked(
        "EVLNACDTESEAROFODEECWIREE",
        "WEAREDISCOVEREDFLEEATONCE",
        &["Columnar Transposition"],
    );
}

#[test]
#[serial]
fn padded_example_is_cracked() {
    assert_cracked(
        "EVLNE ACDTK ESEAQ ROFOJ DEECU WIREE",
        "WEAREDISCOVEREDFLEEATONCEQKJEU",
        &["Columnar Transposition"],
    );
}

#[test]
#[serial]
fn columnar_transposition_inside_base64_is_cracked() {
    // base64.b64encode() of the plaintext under the keyword CIPHER
    assert_cracked(
        "TWVoIGhhbWggIGFlYXQgIGxoZXJpbm4gdHlhaHR0b2dzZW5haWUgZSBjZSBlbG9maXRidHAgbm9lYSBpdXRkIHJoLGtkcm10ZHQgIGdkZ21oICAu",
        "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.",
        &["Base64", "Columnar Transposition"],
    );
}

#[test]
#[serial]
fn flag_in_leetspeak_is_cracked() {
    assert_cracked(
        "f1stg}th10_ej{s__act_nam",
        "jctf{th1s_1s_n0t_a_game}",
        &["Columnar Transposition"],
    );
}
