//! Base64 with binary data behind it, from a message on Discord: `aGVsbG8=]ÒC`.

mod common;

use common::assert_cracked;

use ciphey::agent::identify::identify;
use ciphey::{config::Config, perform_cracking};
use serial_test::serial;

#[test]
#[serial]
fn binary_data_behind_base64_is_left_out() {
    assert_cracked("aGVsbG8=]\u{d2}C", "hello", &["Base64"]);
    assert_cracked("aGVsbG8=", "hello", &["Base64"]);
    // Base64 of `aGVsbG8gd29ybGQ=`
    assert_cracked(
        "YUdWc2JHOGdkMjl5YkdRPQ==]\u{d2}C",
        "hello world",
        &["Base64", "Base64"],
    );
}

#[test]
#[serial]
fn binary_data_alone_has_no_answer() {
    let config = Config {
        timeout: 10,
        ..Config::default()
    };
    if let Ok(Some(found)) = perform_cracking("]\u{d2}C", config) {
        panic!("{:?}", found.text);
    }
}

#[test]
fn identify_names_the_base64() {
    let found = identify("aGVsbG8=]\u{d2}C");
    assert_eq!(found.guesses[0].name, "Base64", "{found:?}");
}
