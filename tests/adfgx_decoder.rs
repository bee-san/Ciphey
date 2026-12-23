//! End-to-end tests for the ADFGX / ADFGVX decoder
//! (<https://github.com/bee-san/Ciphey/issues/1013>): the whole search has to find the
//! plaintext through it.

mod common;

use common::assert_cracked;
use serial_test::serial;

/// pycipher's ADFGX example: its default square, key GERMAN.
const PYCIPHER: &str = "FFDGDFADDFAGAGGDAGAFDXDXDFDGDAXDDAGGDGDFAGDADDGDDADXDXGX";

#[test]
#[serial]
fn issue_adfgx_example_is_cracked() {
    assert_cracked(
        PYCIPHER,
        "DEFENDTHEEASTWALLOFTHECASTLE",
        &["ADFGX / ADFGVX"],
    );
}

#[test]
#[serial]
fn adfgx_inside_base64_is_cracked() {
    // Python 3: base64.b64encode of the ciphertext above
    assert_cracked(
        "RkZER0RGQURERkFHQUdHREFHQUZEWERYREZER0RBWEREQUdHREdERkFHREFEREdEREFEWERYR1g=",
        "DEFENDTHEEASTWALLOFTHECASTLE",
        &["Base64", "ADFGX / ADFGVX"],
    );
}
