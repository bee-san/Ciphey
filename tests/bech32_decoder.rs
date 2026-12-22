//! End-to-end tests for the Bech32 decoder (<https://github.com/bee-san/Ciphey/issues/931>):
//! the whole search, as the CLI runs it, has to find the plaintext through Bech32, and the
//! decoder has to leave other decoders' inputs alone.
//!
//! The inputs were made with PyPI `bech32` 1.2.0, the reference code of BIP-173.

mod common;

use ciphey::decoders::bech32;
use common::assert_cracked;
use serial_test::serial;

const FOX: &str = "The quick brown fox jumps over the lazy dog";

#[test]
#[serial]
fn bech32_is_cracked() {
    // The issue's example, and enc.bech32.1 in benches/data/e2e/corpus-v1.tsv
    for (text, plaintext) in [
        ("ciphey1dpjkcmr0ypmk7unvvs4w4jxq", "hello world"),
        (
            "msg1f3857jeqgfz5sj2wgss9gjz9ypgyzj2w23y5u3cr6csrj",
            "LOOK BEHIND THE PAINTING",
        ),
    ] {
        assert_cracked(text, plaintext, &["Bech32"]);
    }
}

#[test]
#[serial]
fn a_bech32m_flag_is_cracked() {
    // The same code with the constant of BIP-350
    assert_cracked(
        "ctf1vekxzemmvgekx6pnxfk47cmgxd3kkum4d40nq6maglk322",
        "flag{b3ch32m_ch3cksum_0k}",
        &["Bech32"],
    );
}

#[test]
#[serial]
fn bech32_inside_base64_is_cracked() {
    assert_cracked(
        "Zm94MTIzNXgyZ3IzdzQ1a3g2ZXF2ZmV4N2Ftd3lwbng3N3BxZGY2azZ1cm55cGhodmV0anlwNnhzZWZxZDNzaDU3ZnF2M2hrd3I1MzBzOQ==",
        FOX,
        &["Base64", "Bech32"],
    );
}

#[test]
#[serial]
fn base64_inside_bech32_is_cracked() {
    assert_cracked(
        "data12erksmzffprrzc2hfeeyj362093rxer4f9r45an9gdp8zezhx9mkx72zwejx64nef9y9ym662dp8xk2cwq65j36jwed8w0fa8gn3p6",
        FOX,
        &["Bech32", "Base64"],
    );
}

#[test]
#[serial]
fn zlib_inside_bech32_is_cracked() {
    // The Bech32 decoder returns the compressed bytes as hex, which Zlib reads
    assert_cracked(
        "data10rdqhj2g255zen2veetys2k29l84xjxt4agvs2kd9559djp0fvk4y2qpftnjg4j492jwffcrqpdacr76y73eat",
        FOX,
        &["Bech32", "Zlib"],
    );
}

#[test]
#[serial]
fn bech32_twice_is_cracked() {
    // The search only runs a decoder twice in a row if it is in `STACKABLE`
    // (src/searchers/helper_functions.rs)
    assert_cracked(
        "a1vgckgur2dd3k6u3s09cx66ehw4h8vannw35xk6mcd5plv4na",
        "hello world",
        &["Bech32", "Bech32"],
    );
}

#[test]
fn only_its_own_benchmark_inputs_are_decoded() {
    let fixtures: toml::Table = include_str!("../benches/data/decoders.toml")
        .parse()
        .unwrap();
    for case in fixtures["case"].as_array().unwrap() {
        let [decoder, input, expected] =
            ["decoder", "input", "expected"].map(|key| case.get(key).and_then(|v| v.as_str()));
        let decoded = bech32(input.unwrap());
        let decoded = decoded.candidates.first().map(|found| found.text.as_str());
        assert_eq!(decoded, expected.filter(|_| decoder == Some("Bech32")));
    }
}
