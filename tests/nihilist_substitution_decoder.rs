//! End-to-end tests for the Nihilist substitution cracker
//! (<https://github.com/bee-san/Ciphey/issues/1012>): the whole search has to find the plaintext
//! through it.

mod common;

use common::assert_cracked;
use serial_test::serial;

#[test]
#[serial]
fn wikipedia_example_is_cracked() {
    assert_cracked(
        "37 106 62 36 67 47 86 26 104 53 62 77 27 55 57 66 55 36 54 27",
        "DYNAMITEWINTERPALACE",
        &["Nihilist Substitution"],
    );
}

#[test]
#[serial]
fn digits_without_spaces_are_cracked() {
    // Alex Barter's example
    assert_cracked(
        "65364650573646264663424756665227453774596537646628447559353363",
        "WHENTHECLOCKSTRIKESTWELVEATTACK",
        &["Nihilist Substitution"],
    );
}

#[test]
#[serial]
fn text_with_word_breaks_is_cracked() {
    // Square HARBOUR, key LANTERN. Without a number above 99 these are also printable character
    // codes in some bases.
    assert_cracked(
        "69 36 65 90  59 37  53 79  57 52 69  39 47 64  68 44 72 56 69 24 56 55 56 65  57 49 58 65 47  47 73 68 65 45 72 45 57  53 86 47  27 54 66 53 72  90 35 37  76 46 54  86 56 48  46 65 88  24 82 68  36  58 56 47 34 52",
        "MEET ME AT THE OLD LIGHTHOUSE AFTER MIDNIGHT AND BRING THE MAP THE KEY AND A TORCH",
        &["Nihilist Substitution"],
    );
}

#[test]
#[serial]
fn nihilist_inside_base64_is_cracked() {
    // base64.b64encode() of the first ciphertext
    assert_cracked(
        "MzcgMTA2IDYyIDM2IDY3IDQ3IDg2IDI2IDEwNCA1MyA2MiA3NyAyNyA1NSA1NyA2NiA1NSAzNiA1NCAyNw==",
        "DYNAMITEWINTERPALACE",
        &["Base64", "Nihilist Substitution"],
    );
}
