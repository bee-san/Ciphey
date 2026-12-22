//! End-to-end tests for the ROT8000 decoder (<https://github.com/bee-san/Ciphey/issues/993>):
//! the whole search, as the CLI runs it, has to find the plaintext through ROT8000. rot47 and
//! ASCII shift read each character as its low byte, so they find most of it too.

mod common;

use common::assert_cracked;
use serial_test::serial;

#[test]
#[serial]
fn issue_example_is_cracked() {
    assert_cracked("籑籮籵籵籸 籠籸类籵籭", "Hello World", &["ROT8000"]);
}

#[test]
#[serial]
fn benchmark_sentence_is_cracked() {
    // enc.rot8000.1 in benches/data/e2e/corpus-v1.tsv, made with CyberChef
    assert_cracked(
        "籝籱籮 籺籾籲籬籴 籫类籸粀籷 籯籸粁 米籾籶籹籼 籸籿籮类 籽籱籮 籵籪粃粂 籭籸籰簷",
        "The quick brown fox jumps over the lazy dog.",
        &["ROT8000"],
    );
}

#[test]
#[serial]
fn flag_is_cracked() {
    // No spaces, so every character is also in Base65536's alphabet
    assert_cracked(
        "籯籵籪籰粄类籸籽籁簹簹簹籨籲籼籨米籾籼籽籨籾籷籲籬籸籭籮籨类籸籽簺簼粆",
        "flag{rot8000_is_just_unicode_rot13}",
        &["ROT8000"],
    );
}

#[test]
#[serial]
fn rot8000_inside_base64_is_cracked() {
    // base64.b64encode of the issue example, as UTF-8
    assert_cracked(
        "57GR57Gu57G157G157G4IOexoOexuOexu+exteexrQ==",
        "Hello World",
        &["Base64", "ROT8000"],
    );
}

#[test]
#[serial]
fn base64_inside_rot8000_is_cracked() {
    // rot8000.js of the Base64 of the plaintext
    assert_cracked(
        "籝籠籟籵籭籌籋籽籣籜籋籱籭籌籋簹籪籐籞籰籫簻粁籴籒籐粁籹籣簻籱簹籪籐籂簺籬簻籞籆",
        "Meet me at the old lighthouse",
        &["ROT8000", "Base64"],
    );
}
