//! End-to-end tests for the Base69 decoder (<https://github.com/bee-san/Ciphey/issues/957>):
//! the whole search, as the CLI runs it, has to find the plaintext through Base69, and the
//! decoder has to leave other decoders' inputs alone.
//!
//! The inputs were made with `encode` from npm `base69` 0.1.0.

mod common;

use ciphey::decoders::base69;
use common::assert_cracked;
use serial_test::serial;

const FOX: &str = "The quick brown fox jumps over the lazy dog";

#[test]
#[serial]
fn the_issue_example_is_cracked() {
    assert_cracked(
        "0AZAtABBeB8A-AyB3AXBIBBBgAAAAA3=",
        "hello world",
        &["Base69"],
    );
}

#[test]
#[serial]
fn a_flag_is_cracked() {
    assert_cracked(
        "zAbAMAWA7AoBXBxAxAUBrAxBRAMBhBgBvAXBhBXA>AMBtBaB3AMAtAhBrAvBAA2=",
        "flag{n1ce_b4se_s1xty_n1ne}",
        &["Base69"],
    );
}

#[test]
#[serial]
fn base69_without_padding_or_symbols_is_cracked() {
    // Every character is in Base64's alphabet too
    assert_cracked(
        "wAYBOABBLANARBgAwAYBEAGAjAFApBpB",
        "attack at dawn",
        &["Base69"],
    );
}

#[test]
#[serial]
fn base69_inside_base64_is_cracked() {
    assert_cracked(
        "cUFhQU1BTkJEQUFCbEJrQnhBVkJmQkdBVEFFQlpCeUIzQUlBTUFoQjJCYkItQWxCNkFXQnVBSEFaQUJBWkJ4QnlBWEJ8QUhBakFoQUZCZ0EyQVlBdkFuQUVCQkFEQnFCekEtQUFBQUFBQUFBQUE2PQ==",
        FOX,
        &["Base64", "Base69"],
    );
}

#[test]
#[serial]
fn base64_inside_base69_is_cracked() {
    assert_cracked(
        "rARAoBGAdBlAQABBYATBqAvBuBEBSACBlAeAsAjAbARAlBEBjARBJBhBqANAEAsByAVAhBXA7ANAtB<A7AZANAQBzAgBSADBpAbAmBlAaAJAhBUBsAcAGAPBFBdAkAxBtAdAiBOBjBAAAA3=",
        FOX,
        &["Base69", "Base64"],
    );
}

#[test]
#[serial]
fn zlib_inside_base69_is_cracked() {
    assert_cracked(
        "8AnABA8AFBhAqAoAWAzApAHBtBUBQAqAgBLA0BwBaAjAXAvAoAyAFAsAkB0ALBRBfBLAkByAlBDBLBBAlA5AfBAByAPBQBkAtBpAbBwACAqB4APAoBAAAAAAAAAAAA6=",
        FOX,
        &["Base69", "Zlib"],
    );
}

#[test]
#[serial]
fn base69_twice_is_cracked() {
    // The search only runs a decoder twice in a row if it is in `STACKABLE`
    // (src/searchers/helper_functions.rs)
    assert_cracked(
        "YAQArAkALAMBCA<AhAZAoAjA<AEAVB*A8ALBBB0AKAcBEAEBhAQADBmA6AFACA*AgALBmAzAjBAAAA3=",
        "hello world",
        &["Base69", "Base69"],
    );
}

#[test]
fn only_its_own_benchmark_inputs_are_decoded() {
    let fixtures = include_str!("../benches/data/decoders.toml");
    let fixtures: toml::Table = fixtures.parse().unwrap();
    for case in fixtures["case"].as_array().unwrap() {
        let decoded = base69(case["input"].as_str().unwrap());
        if case["decoder"].as_str() == Some("Base69") {
            let plaintext = &decoded.plaintext().unwrap().text;
            assert_eq!(plaintext, case["expected"].as_str().unwrap());
        } else {
            assert!(decoded.is_empty(), "{case}");
        }
    }
}
