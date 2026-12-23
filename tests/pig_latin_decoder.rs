//! End-to-end tests for the Pig Latin decoder (<https://github.com/bee-san/Ciphey/issues/980>):
//! the whole search, as the CLI runs it, has to find the plaintext through Pig Latin.

mod common;

use common::assert_cracked;
use serial_test::serial;

#[test]
#[serial]
fn issue_example_is_cracked() {
    assert_cracked("ellohay orldway", "hello world", &["Pig Latin"]);
}

#[test]
#[serial]
fn text_that_dcode_writes_is_cracked() {
    // Short words are left alone, so the English checker used to take this for the plaintext
    assert_cracked(
        "Is-thay is e-thay end-yay of e-thay ory-stay",
        "This is the end of the story",
        &["Pig Latin"],
    );
}

#[test]
#[serial]
fn pig_latin_inside_base64_is_cracked() {
    // base64.b64encode of `Eetmay emay atway ethay oldway ighthouselay`
    assert_cracked(
        "RWV0bWF5IGVtYXkgYXR3YXkgZXRoYXkgb2xkd2F5IGlnaHRob3VzZWxheQ==",
        "Meet me at the old lighthouse",
        &["Base64", "Pig Latin"],
    );
}
