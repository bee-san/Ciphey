//! End-to-end tests for the Whitespace decoder
//! (<https://github.com/bee-san/Ciphey/issues/986>): the whole search has to find the plaintext
//! by running the program, although the program looks like an empty text.
//!
//! For a program hidden in a readable text, see `tests/whitespace_crib.rs`.
//!
//! The programs were made with a Python script that pushes and prints each character, and
//! checked with a separate interpreter in Python.

mod common;

use ciphey::cli::read_and_parse_file;
use common::assert_cracked;
use serial_test::serial;

/// Prints `hello world`
const HELLO_WORLD: &str = "   \t\t \t   \n\t\n     \t\t  \t \t\n\t\n     \t\t \t\t  \n\t\n     \t\t \t\t  \n\t\n     \t\t \t\t\t\t\n\t\n     \t     \n\t\n     \t\t\t \t\t\t\n\t\n     \t\t \t\t\t\t\n\t\n     \t\t\t  \t \n\t\n     \t\t \t\t  \n\t\n     \t\t  \t  \n\t\n  \n\n\n";

#[test]
#[serial]
fn program_is_cracked() {
    assert_cracked(HELLO_WORLD, "hello world", &["Whitespace"]);
}

#[test]
#[serial]
fn file_is_cracked() {
    // `ciphey -f` drops the line breaks at the end of a file, here the last instruction
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("hello.ws");
    std::fs::write(&path, HELLO_WORLD).unwrap();
    let text = read_and_parse_file(path.display().to_string());
    std::fs::remove_file(&path).unwrap();
    assert_cracked(&text, "hello world", &["Whitespace"]);
}

#[test]
#[serial]
fn letters_are_cracked() {
    assert_cracked(
        "SSSTTSSTTSLTLSSSSSTTSTTSSLTLSSSSSTTSSSSTLTLSSSSSTTSSTTTLTLSSSSSTTTTSTTLTLSSSSSTTTSTSSLTLSSSSSTTSTSSSLTLSSSSSTTSSTTLTLSSSSSTSTTTTTLTLSSSSSTTSSTSTLTLSSSSSTTSTTSTLTLSSSSSTTTSSSSLTLSSSSSTTTSTSSLTLSSSSSTTTTSSTLTLSSSSSTSTTTTTLTLSSSSSTTSSTTSLTLSSSSSTTSSSTLTLSSSSSTTSTTSSLTLSSSSSTTSSTSTLTLSSSSSTTTTTSTLTLSSLLL",
        "flag{th3_empty_f1le}",
        &["Whitespace"],
    );
}

#[test]
#[serial]
fn program_inside_base64_is_cracked() {
    // base64.b64encode of HELLO_WORLD
    assert_cracked(
        "ICAgCQkgCSAgIAoJCiAgICAgCQkgIAkgCQoJCiAgICAgCQkgCQkgIAoJCiAgICAgCQkgCQkgIAoJCiAgICAgCQkgCQkJCQoJCiAgICAgCSAgICAgCgkKICAgICAJCQkgCQkJCgkKICAgICAJCSAJCQkJCgkKICAgICAJCQkgIAkgCgkKICAgICAJCSAJCSAgCgkKICAgICAJCSAgCSAgCgkKICAKCgo=",
        "hello world",
        &["Base64", "Whitespace"],
    );
}
