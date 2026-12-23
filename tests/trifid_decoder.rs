//! End-to-end tests for the Trifid cracker (<https://github.com/bee-san/Ciphey/issues/1010>): the
//! whole search has to find the plaintext through it.

mod common;

use common::assert_cracked;
use serial_test::serial;

#[test]
#[serial]
fn practical_cryptography_example_is_cracked() {
    assert_cracked(
        "SUEFECPHSEGYYJIXIMFOFOCEJLBSP",
        "DEFENDTHEEASTWALLOFTHECASTLE.",
        &["Trifid"],
    );
}

#[test]
#[serial]
fn aca_example_in_groups_is_cracked() {
    assert_cracked(
        "EYMXV UCRYY YYEAY VYOVV XITDP ATHE",
        "TRIFIDSAREFRACTIONATEDCIPHERS",
        &["Trifid"],
    );
}

#[test]
#[serial]
fn text_with_spaces_is_cracked() {
    // Keyword VOYAGE, period 5
    assert_cracked(
        "Fwks qy uk boo gen +hthchdvhk xmtjq thfxpnmf lte ciyhu the hqn, ehm nvh e+e b rfqkh.",
        "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.",
        &["Trifid"],
    );
}

#[test]
#[serial]
fn trifid_inside_base64_is_cracked() {
    // base64.b64encode() of the first ciphertext
    assert_cracked(
        "U1VFRkVDUEhTRUdZWUpJWElNRk9GT0NFSkxCU1A=",
        "DEFENDTHEEASTWALLOFTHECASTLE.",
        &["Base64", "Trifid"],
    );
}
