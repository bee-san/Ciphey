//! End-to-end tests for the Brainfuck dialects decoder
//! (<https://github.com/bee-san/Ciphey/issues/985>): the whole search, as the CLI runs it, has
//! to find the plaintext by running the program.
//!
//! Unless a test says otherwise, the inputs are a Brainfuck program that prints `hello world`,
//! translated with the table on <https://esolangs.org/wiki/Trivial_brainfuck_substitution> and
//! checked with a separate interpreter in Python.

mod common;

use common::assert_cracked;
use serial_test::serial;

/// The decoder's name
const DIALECTS: &str = "Brainfuck dialects";

#[test]
#[serial]
fn alphuck_is_cracked() {
    assert_cracked(
        "aceeeeeeeepaeeeeeeeeeeeeecisajiiijeeeeeeejjeeejpisceeeepaeeeeeeeecisajpisceeeeeeeeeepaeeeeeeeeeeeecisaijiiiiiiiijeeejiiiiiijiiiiiiiij",
        "hello world",
        &[DIALECTS],
    );
}

#[test]
#[serial]
fn reversefuck_is_cracked() {
    assert_cracked(
        "<>--------]<------------->+[<,+++,-------,,---,]+[>----]<-------->+[<,]+[>----------]<------------>+[<+,++++++++,---,++++++,++++++++,",
        "hello world",
        &[DIALECTS],
    );
}

#[test]
#[serial]
fn binaryfuck_is_cracked() {
    assert_cracked(
        "010011000000000000000000000000110010000000000000000000000000000000000000000011001111010100001001001100000000000000000000000100100000000000100110001111011000000000000110010000000000000000000000000011001111010100110001111011000000000000000000000000000000110010000000000000000000000000000000000000011001111010001100001001001001001001001001100000000000100001001001001001001100001001001001001001001001100",
        "hello world",
        &[DIALECTS],
    );
}

#[test]
#[serial]
fn spoon_is_cracked() {
    assert_cracked(
        "01001111111111001000101111111111111011000001101000101000000000000101011111110010100010101110010100010000000110111111001000101111111101100000110100010100010000000110111111111111001000101111111111110110000011010000001010000000000000000000000000001010111001010000000000000000000001010000000000000000000000000001010",
        "hello world",
        &[DIALECTS],
    );
}

#[test]
#[serial]
fn pikalang_is_cracked() {
    assert_cracked(
        "pipi pichu pi pi pi pi pi pi pi pi pika pipi pi pi pi pi pi pi pi pi pi pi pi pi pi pichu ka chu pipi pikachu ka ka ka pikachu pi pi pi pi pi pi pi pikachu pikachu pi pi pi pikachu pika ka chu pichu pi pi pi pi pika pipi pi pi pi pi pi pi pi pi pichu ka chu pipi pikachu pika ka chu pichu pi pi pi pi pi pi pi pi pi pi pika pipi pi pi pi pi pi pi pi pi pi pi pi pi pichu ka chu pipi ka pikachu ka ka ka ka ka ka ka ka pikachu pi pi pi pikachu ka ka ka ka ka ka pikachu ka ka ka ka ka ka ka ka pikachu",
        "hello world",
        &[DIALECTS],
    );
}

#[test]
#[serial]
fn blub_benchmark_case_is_cracked() {
    // enc.blub.1 in benches/data/e2e/corpus-v1.tsv
    assert_cracked(
        "Blub. Blub? Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub! Blub? Blub? Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub? Blub! Blub! Blub? Blub! Blub? Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub! Blub. Blub. Blub. Blub. Blub. Blub! Blub. Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub! Blub. Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub! Blub. Blub. Blub? Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub. Blub! Blub? Blub? Blub. Blub! Blub! Blub. Blub? Blub! Blub! Blub? Blub! Blub? Blub. Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub! Blub.",
        "sunrise",
        &[DIALECTS],
    );
}

#[test]
#[serial]
fn alphuck_inside_base64_is_cracked() {
    // base64.b64encode of the program in alphuck_is_cracked
    assert_cracked(
        "YWNlZWVlZWVlZXBhZWVlZWVlZWVlZWVlZWNpc2FqaWlpamVlZWVlZWVqamVlZWpwaXNjZWVlZXBhZWVlZWVlZWVjaXNhanBpc2NlZWVlZWVlZWVlcGFlZWVlZWVlZWVlZWVjaXNhaWppaWlpaWlpaWplZWVqaWlpaWlpamlpaWlpaWlpag==",
        "hello world",
        &["Base64", DIALECTS],
    );
}
