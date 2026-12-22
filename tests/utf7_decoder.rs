//! End-to-end tests for the UTF-7 decoder (<https://github.com/bee-san/Ciphey/issues/942>):
//! the whole search, as the CLI runs it, has to find the plaintext through UTF-7.
//! The issue's examples need a crib and are in `tests/utf7_decoder_crib.rs`.

mod common;

use common::assert_cracked;
use serial_test::serial;

const FOX: &str = "The quick brown fox jumps over the lazy dog";

#[test]
#[serial]
fn xss_payload_is_cracked() {
    assert_cracked(
        "+ADw-script+AD4-alert('XSS')+ADw-/script+AD4-",
        "<script>alert('XSS')</script>",
        &["UTF-7"],
    );
}

#[test]
#[serial]
fn utf7_flag_is_cracked() {
    // glibc's iconv -t UTF-7, which writes `{`, `_` and `}` in Base64
    assert_cracked(
        "flag+AHs-utf7+AF8-is+AF8-7bit+AH0-",
        "flag{utf7_is_7bit}",
        &["UTF-7"],
    );
}

#[test]
#[serial]
fn text_in_one_run_is_cracked() {
    assert_cracked("+AFQAaABlACAAcQB1AGkAYwBrACAAYgByAG8AdwBuACAAZgBvAHgAIABqAHUAbQBwAHMAIABvAHYAZQByACAAdABoAGUAIABsAGEAegB5ACAAZABvAGc-", FOX, &["UTF-7"]);
}

#[test]
#[serial]
fn utf7_inside_base64_is_cracked() {
    assert_cracked("K0FGUUFhQUJsQUNBQWNRQjFBR2tBWXdCckFDQUFZZ0J5QUc4QWR3QnVBQ0FBWmdCdkFIZ0FJQUJxQUhVQWJRQndBSE1BSUFCdkFIWUFaUUJ5QUNBQWRBQm9BR1VBSUFCc0FHRUFlZ0I1QUNBQVpBQnZBR2Mt", FOX, &["Base64", "UTF-7"]);
}

#[test]
#[serial]
fn base64_inside_utf7_is_cracked() {
    // iconv writes the padding of the Base64 as `+AD0APQ-`
    assert_cracked(
        "VGhlIHF1aWNrIGJyb3duIGZveCBqdW1wcyBvdmVyIHRoZSBsYXp5IGRvZw+AD0APQ-",
        FOX,
        &["UTF-7", "Base64"],
    );
}

#[test]
#[serial]
fn utf7_inside_a_url_is_cracked() {
    assert_cracked(
        "%2BADw-script%2BAD4-alert(1)%2BADw-/script%2BAD4-",
        "<script>alert(1)</script>",
        &["URL", "UTF-7"],
    );
}
