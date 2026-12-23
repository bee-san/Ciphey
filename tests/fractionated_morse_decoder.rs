//! End-to-end tests for the Fractionated Morse cracker
//! (<https://github.com/bee-san/Ciphey/issues/1016>): the whole search has to find the plaintext
//! through it. The ciphertexts were made with pycipher 0.5.2.

mod common;

use ciphey::decoders::fractionated_morse;
use common::assert_cracked;
use serial_test::serial;

/// The decoder's path when it reads the ciphertext as it is.
const DIRECT: &[&str] = &["Fractionated Morse"];

#[test]
#[serial]
fn keywords_are_cracked() {
    // The issue's and Practical Cryptography's example, and the ACA's in groups of five
    assert_cracked("ESOAVVLJRSSTRX", "DEFEND THE EAST", DIRECT);
    assert_cracked("CBIIL TMHVV FL", "COME AT ONCE", DIRECT);
    // `cls.fractionated_morse.1` of the end-to-end benchmark
    assert_cracked("DSQABULTMIUEVPWARX", "WE RIDE AT MIDNIGHT", DIRECT);
}

#[test]
#[serial]
fn any_alphabet_is_cracked() {
    // QZJXKVBYWGPFMUCLDRHSNIOATE
    assert_cracked(
        "LQNHBQHSFSJBLZNQEHJWQBLFGYCZSWVRCJGIHOBQASIIWLQNIFVKYSHITCJXBGTCVJRZYCXEKOLVIJPRLQNOLGIWXBYFQYHJUHLJWKBGNVQNIJXHIOWLQNOSSFQTDYJAQBEVYK",
        "THE SHIP LEAVES THE HARBOUR AT MIDNIGHT AND THE CAPTAIN WILL WAIT FOR YOU BY THE OLD LIGHTHOUSE PLEASE BRING THE MAPS AND THE KEY",
        DIRECT,
    );
}

#[test]
#[serial]
fn fractionated_morse_inside_base64_is_cracked() {
    // base64.b64encode(b"ESOAVVLJRSSTRX")
    assert_cracked(
        "RVNPQVZWTEpSU1NUUlg=",
        "DEFEND THE EAST",
        &["Base64", "Fractionated Morse"],
    );
}

#[test]
fn bench_inputs_decode_as_their_file_says() {
    let table: toml::Table = include_str!("../benches/data/decoders.toml")
        .parse()
        .unwrap();
    let cases = table["case"].as_array().unwrap().iter();
    let mut own = cases.filter(|case| case["decoder"].as_str() == Some("Fractionated Morse"));
    for size in ["medium", "long"] {
        let case = own.next().unwrap();
        assert_eq!(case["size"].as_str(), Some(size));
        let decoded = fractionated_morse(case["input"].as_str().unwrap());
        let plaintext = decoded.plaintext().map(|plaintext| plaintext.text.as_str());
        assert_eq!(plaintext, case["expected"].as_str());
    }
}
