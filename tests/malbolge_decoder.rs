//! End-to-end tests for the Malbolge decoder (<https://github.com/bee-san/Ciphey/issues/990>):
//! the whole search, as the CLI runs it, has to find what a Malbolge program prints, and the
//! decoder has to leave other decoders' inputs alone.
//!
//! `tests/ctf_corpus.rs` has a program from a CTF in Base64.

mod common;

use base64::{engine::general_purpose::STANDARD, Engine};
use ciphey::decoders::malbolge;
use common::assert_cracked;
use serial_test::serial;

/// The program on <https://en.wikipedia.org/wiki/Malbolge>
const HELLO_WORLD: &str =
    r#"(=<`#9]~6ZY327Uv4-QsqpMn&+Ij"'E%e{Ab~w=_:]Kw%o44Uqp0/Q?xNvL:`H%c#DD2^WV>gY;dts76qKJImZkj"#;

#[test]
#[serial]
fn malbolge_is_cracked() {
    assert_cracked(HELLO_WORLD, "Hello, world.", &["Malbolge"]);
    // From a writeup of EKOPARTY CTF 2017, "Malbolge":
    // https://github.com/p4-team/ctf/tree/master/2017-09-17-ekoparty/malbolge_misc
    assert_cracked(
        r#"bCBA@?>=<;:9876543210/.-,+*)('&%$#"!~}|{zyxwvutsrqponmlkjihgfedcba`_^]\[ZYXWVUTSRQPONMLKJIHGFEDCBA@?>=<;:9y765432+O/.-,+*)i'&}C{"!~w={zyxwYutsrqponmlkjiha'Hdcba`_^]\[ZYXWVUTSRQPONMLKJIHGFED=a;@?>7[|:981U543s10/.',+*#G'&%$#"!~`|u;yxqvun4rqpRhmf,Mchgfedcba`_^]VzZYXWVUTSRQJnNM/KDIBfFEDCBA#?>=<54X810T4321q/.-,+$H('&%$#"bx>|{tyxwvutsrqponmlkd*Kafedc\"m"#,
        "Welcome to EKOPARTY!",
        &["Malbolge"],
    );
}

#[test]
#[serial]
fn malbolge_inside_base64_is_cracked() {
    assert_cracked(
        &STANDARD.encode(HELLO_WORLD),
        "Hello, world.",
        &["Base64", "Malbolge"],
    );
}

#[test]
#[serial]
fn base64_inside_malbolge_is_cracked() {
    // Prints `aGVsbG8gd29ybGQ=`, in the original interpreter too
    assert_cracked(
        r#"bCBA@?>=<;:9876543210/.-,+*)('&%$#"!~}|{zyxwvutsrqponmlkjihgfedcba`_^]\[ZYXWVUTSRQPONMLKJIHGFEDCBA@?>=<;:98765432+O/.-,%*)(!~%|B"!~}|{tyxqpotsrqji/mlkjihgfedcba`Y^]\[ZYXWVUTSRQPONMFjJIHGFEDC%A@98=<5Y9y76543,P0)(',%*#G'g%$#z@~}|{zyxwYun4Ukj0nmlkjihJ`_%cba`_^@\UZSXQuUT6RQPONGkEJCHA@?cC<;@9]=};4XE"#,
        "hello world",
        &["Malbolge", "Base64"],
    );
}

#[test]
fn only_its_own_benchmark_inputs_are_decoded() {
    let fixtures = include_str!("../benches/data/decoders.toml");
    let fixtures: toml::Table = fixtures.parse().unwrap();
    for case in fixtures["case"].as_array().unwrap() {
        let decoded = malbolge(case["input"].as_str().unwrap());
        if case["decoder"].as_str() == Some("Malbolge") {
            let plaintext = &decoded.plaintext().unwrap().text;
            assert_eq!(plaintext, case["expected"].as_str().unwrap());
        } else {
            assert!(decoded.is_empty(), "{case}");
        }
    }
}
