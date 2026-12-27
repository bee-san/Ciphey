//! End-to-end tests for Chrome origin trial tokens and other JSON behind binary data: the whole
//! search has to find the JSON, alone and under another encoding.

mod common;

use ciphey::checkers::athena::Athena;
use ciphey::checkers::checker_type::{Check, Checker};
use ciphey::checkers::CheckerTypes;
use ciphey::decoders::DECODER_MAP;
use common::assert_cracked;
use serial_test::serial;

/// A token that google.com sent in public
const GOOGLE: &str = "A7vZI3v+Gz7JfuRolKNM4Aff6zaGuT7X0mf3wtoZTnKv6497cVMnhy03KDqX7kBz/q/iidW7srW31oQbBt4VhgoAAACUeyJvcmlnaW4iOiJodHRwczovL3d3dy5nb29nbGUuY29tOjQ0MyIsImZlYXR1cmUiOiJEaXNhYmxlVGhpcmRQYXJ0eVN0b3JhZ2VQYXJ0aXRpb25pbmczIiwiZXhwaXJ5IjoxNzU3OTgwODAwLCJpc1N1YmRvbWFpbiI6dHJ1ZSwiaXNUaGlyZFBhcnR5Ijp0cnVlfQ==";
/// The JSON in [`GOOGLE`]
const GOOGLE_JSON: &str = r#"{"origin":"https://www.google.com:443","feature":"DisableThirdPartyStoragePartitioning3","expiry":1757980800,"isSubdomain":true,"isThirdParty":true}"#;

#[test]
#[serial]
fn a_real_token_is_cracked() {
    assert_cracked(GOOGLE, GOOGLE_JSON, &["Origin Trial Token"]);
}

#[test]
#[serial]
fn a_token_without_padding_in_url_safe_base64_is_cracked() {
    let token = GOOGLE
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_");
    assert_cracked(&token, GOOGLE_JSON, &["Origin Trial Token"]);
}

#[test]
#[serial]
fn a_made_up_version_2_token_is_cracked() {
    assert_cracked(
        "AqXsN36ByBNa7TR/hskQW+I1fIfOEVjjKn2EzxZZ4CtyhcwXXuEoc7rNFF/mKXC7whVc5y5xuMMKXeQvdrnAC1IAAABOeyJvcmlnaW4iOiJodHRwczovL3Nob3AuZXhhbXBsZTo4NDQzIiwiZmVhdHVyZSI6IlRlYVBvdHMiLCJleHBpcnkiOjE4OTM0NTYwMDB9",
        r#"{"origin":"https://shop.example:8443","feature":"TeaPots","expiry":1893456000}"#,
        &["Origin Trial Token"],
    );
}

#[test]
#[serial]
fn a_token_in_base64_and_in_hex_is_cracked() {
    // Python: base64.b64encode(token) and token.hex()
    for (text, decoder) in [
        (
            "QTd2WkkzditHejdKZnVSb2xLTk00QWZmNnphR3VUN1gwbWYzd3RvWlRuS3Y2NDk3Y1ZNbmh5MDNLRHFYN2tCei9xL2lpZFc3c3JXMzFvUWJCdDRWaGdvQUFBQ1VleUp2Y21sbmFXNGlPaUpvZEhSd2N6b3ZMM2QzZHk1bmIyOW5iR1V1WTI5dE9qUTBNeUlzSW1abFlYUjFjbVVpT2lKRWFYTmhZbXhsVkdocGNtUlFZWEowZVZOMGIzSmhaMlZRWVhKMGFYUnBiMjVwYm1jeklpd2laWGh3YVhKNUlqb3hOelUzT1Rnd09EQXdMQ0pwYzFOMVltUnZiV0ZwYmlJNmRISjFaU3dpYVhOVWFHbHlaRkJoY25SNUlqcDBjblZsZlE9PQ==",
            "Base64",
        ),
        (
            "4137765a4933762b477a374a6675526f6c4b4e4d34416666367a614775543758306d663377746f5a546e4b763634393763564d6e687930334b447158376b427a2f712f696964573773725733316f51624274345668676f414141435565794a76636d6c6e615734694f694a6f64485277637a6f764c3364336479356e6232396e62475575593239744f6a51304d794973496d5a6c59585231636d55694f694a4561584e68596d786c56476870636d525159584a3065564e3062334a685a32565159584a306158527062323570626d637a496977695a58687761584a35496a6f784e7a55334f5467774f4441774c434a7063314e31596d5276625746706269493664484a315a53776961584e5561476c795a464268636e5235496a7030636e566c66513d3d",
            "Hexadecimal",
        ),
    ] {
        assert_cracked(text, GOOGLE_JSON, &[decoder, "Origin Trial Token"]);
    }
}

#[test]
#[serial]
fn a_token_with_a_wrong_length_is_json_after_binary() {
    // It says it has 149 bytes of JSON, but it has 148
    let wrong = GOOGLE.replacen("AAACU", "AAACV", 1);
    assert_ne!(wrong, GOOGLE);
    assert_cracked(&wrong, GOOGLE_JSON, &["JSON after binary"]);
}

#[test]
#[serial]
fn json_after_a_checksum_is_cracked() {
    // The CRC-32 of the JSON, then the JSON, in Base64 and in hex
    for text in [
        "W39Si3sidXNlciI6ImFsaWNlIiwicm9sZXMiOlsiYWRtaW4iXX0=",
        "5b7f528b7b2275736572223a22616c696365222c22726f6c6573223a5b2261646d696e225d7d",
    ] {
        assert_cracked(
            text,
            r#"{"user":"alice","roles":["admin"]}"#,
            &["JSON after binary"],
        );
    }
}

/// CI builds the benchmarks but doesn't run them, so what their fixtures expect is checked here.
#[test]
fn the_benchmark_fixtures_are_right() {
    let fixtures: toml::Table = include_str!("../benches/data/decoders.toml")
        .parse()
        .unwrap();
    let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
    for name in ["Origin Trial Token", "JSON after binary"] {
        let decoder = DECODER_MAP[name].get::<()>();
        let cases = fixtures["case"].as_array().unwrap().iter();
        let mut checked = 0;
        for case in cases.filter(|case| case["decoder"].as_str() == Some(name)) {
            let result = decoder.crack(case["input"].as_str().unwrap(), &checker);
            assert!(result.success, "{case}");
            assert_eq!(
                result.unencrypted_text.unwrap()[0],
                case["expected"].as_str().unwrap()
            );
            checked += 1;
        }
        assert_eq!(checked, 2, "{name}");
        let miss = decoder.crack(fixtures["miss"].as_str().unwrap(), &checker);
        assert_eq!(miss.unencrypted_text, None, "{name}");
    }
}
