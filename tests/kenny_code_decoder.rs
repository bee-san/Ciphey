//! End-to-end tests for the Kenny code decoder (<https://github.com/bee-san/Ciphey/issues/979>):
//! the whole search, as the CLI runs it, has to find the plaintext through Kenny code.

mod common;

use common::assert_cracked;
use serial_test::serial;

#[test]
#[serial]
fn issue_example_is_cracked() {
    assert_cracked("Mfpmpppmfpmfppf", "Hello", &["Kenny code"]);
}

#[test]
#[serial]
fn magnet_summit_2022_egg_hunt_is_cracked() {
    // The "OMG They Killed Me" question of the Magnet Virtual Summit 2022 CTF:
    // https://variablebytes.blogspot.com/2022/05/magnet-summit-2022-virtual-ctf-egg-hunt.html
    assert_cracked(
        "Mmfppfpppmfmpffmmmfmpfmfpmfmmmfmpmffppfpppfmm ffmppffmf mpfppffmfpppmpm fmpmfpmpp mppmfmmfm Fmpmfpmpp mpfpmfmmmmfm mfffmm mfm1mmmpppfmppffmmmfmp",
        "Congratulations you found the egg The flag is g1antrat",
        &["Kenny code"],
    );
}

#[test]
#[serial]
fn upper_case_with_fff_for_spaces_is_cracked() {
    // python-codext's example for its southpark-icase codec
    assert_cracked(
        "FMPMFPMFFFMMFFFMFFFMMFFFMMMFFFFMPMPPFMMFMP",
        "THIS IS A TEST",
        &["Kenny code"],
    );
}

#[test]
#[serial]
fn kenny_code_inside_base64_is_cracked() {
    // base64.b64encode of `They killed Kenny`
    assert_cracked(
        "Rm1wbWZwbXBwZmZtIHBtcG1mZnBtZnBtZm1wcG1wbSBQbXBtcHBwcHBwcHBmZm0=",
        "They killed Kenny",
        &["Base64", "Kenny code"],
    );
}
