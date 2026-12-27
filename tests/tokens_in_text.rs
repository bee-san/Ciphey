//! What a search says of a token that only has to be read, with words around it, line breaks inside, or
//! a crib that isn't in it.
//!
//! A search sets the config every check reads while it runs, so the tests run one after another.

mod common;

use std::time::{Duration, Instant};

use ciphey::agent::extract::{extract, ExtractOptions};
use ciphey::agent::{DecodeOutput, DecodeStatus};
use ciphey::search::{Search, SearchOptions};
use common::assert_cracked;
use serial_test::serial;

/// A token that google.com sent in public
const TRIAL: &str = "A7vZI3v+Gz7JfuRolKNM4Aff6zaGuT7X0mf3wtoZTnKv6497cVMnhy03KDqX7kBz/q/iidW7srW31oQbBt4VhgoAAACUeyJvcmlnaW4iOiJodHRwczovL3d3dy5nb29nbGUuY29tOjQ0MyIsImZlYXR1cmUiOiJEaXNhYmxlVGhpcmRQYXJ0eVN0b3JhZ2VQYXJ0aXRpb25pbmczIiwiZXhwaXJ5IjoxNzU3OTgwODAwLCJpc1N1YmRvbWFpbiI6dHJ1ZSwiaXNUaGlyZFBhcnR5Ijp0cnVlfQ==";
/// The JSON in [`TRIAL`]
const TRIAL_JSON: &str = r#"{"origin":"https://www.google.com:443","feature":"DisableThirdPartyStoragePartitioning3","expiry":1757980800,"isSubdomain":true,"isThirdParty":true}"#;
/// The example token from jwt.io
const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
/// The payload of [`JWT`]
const JWT_JSON: &str = r#"{"sub":"1234567890","name":"John Doe","iat":1516239022}"#;

/// The tokens, what they say and the decoders that read them.
const TOKENS: [(&str, &str, &str); 2] = [
    (TRIAL, TRIAL_JSON, "Origin Trial Token"),
    (JWT, JWT_JSON, "JWT"),
];

/// `token` in lines of 76 characters.
fn wrapped(token: &str) -> String {
    let mut lines = String::new();
    for (index, c) in token.chars().enumerate() {
        if index > 0 && index % 76 == 0 {
            lines.push('\n');
        }
        lines.push(c);
    }
    lines
}

/// The answer for `text` with a crib.
fn with_crib(text: &str, crib: &str, seconds: u64) -> DecodeOutput {
    let options = SearchOptions::new().timeout(Duration::from_secs(seconds));
    let options = options.regex(crib).unwrap();
    Search::new(text, options).unwrap().into_answer()
}

#[test]
#[serial]
fn words_around_a_token_arent_the_answer() {
    for (token, json, decoder) in TOKENS {
        for text in [
            format!("{token}\n\nCan u decode this"),
            format!("Can u decode this {token}"),
            format!("\"{token}\""),
            format!("Origin-Trial: {token}"),
        ] {
            assert_cracked(&text, json, &[decoder]);
        }
    }
}

#[test]
#[serial]
fn a_line_break_in_a_token_doesnt_hide_its_contents() {
    for (token, json, decoder) in TOKENS {
        let lines = wrapped(token);
        assert_cracked(&lines, json, &[decoder]);
        assert_cracked(&format!("{lines}\n\nCan u decode this"), json, &[decoder]);
    }
}

#[test]
#[serial]
fn a_line_break_in_the_signature_of_a_quoted_token_doesnt_hide_its_contents() {
    let (head, signature) = JWT.rsplit_once('.').unwrap();
    // As long as the signatures of RS256, so most of it is behind the line break
    let long = signature.repeat(8);
    let lines = format!("{head}.{}\n{}", &long[..9], &long[9..]);
    assert_cracked(&format!("\"{lines}\""), JWT_JSON, &["JWT"]);
    let header = format!("curl -H \"Authorization: Bearer {lines}\"");
    assert_cracked(&header, JWT_JSON, &["JWT"]);
}

#[test]
#[serial]
fn a_crib_that_isnt_in_a_token_still_leaves_its_contents() {
    for (token, json, decoder) in TOKENS {
        for text in [token.to_string(), format!("Can u decode this {token}")] {
            let answer = with_crib(&text, r"flag\{", 1);
            // It isn't the answer, because the crib decides that
            assert_ne!(answer.status, DecodeStatus::Decoded, "{text}");
            assert_eq!(answer.plaintext, None);
            let layers = answer.outer_layers.expect("the contents");
            assert_eq!(layers.text, json);
            assert_eq!(layers.path.len(), 1);
            assert_eq!(layers.path[0].decoder, decoder);
            assert!(
                layers
                    .explanation
                    .ends_with("The `regex` crib isn't in them."),
                "{}",
                layers.explanation
            );
        }
    }
}

#[test]
#[serial]
fn a_crib_in_the_contents_is_found_at_once() {
    let started = Instant::now();
    for (text, crib, json) in [
        (TRIAL.to_string(), "google", TRIAL_JSON),
        (format!("Can u decode this {TRIAL}"), "google", TRIAL_JSON),
        (wrapped(JWT), "John Doe", JWT_JSON),
    ] {
        let answer = with_crib(&text, crib, 30);
        assert_eq!(answer.plaintext.as_deref(), Some(json), "{text}");
        assert_eq!(answer.checker.as_deref(), Some("Regex Checker"));
    }
    assert!(started.elapsed() < Duration::from_secs(20));
}

#[test]
#[serial]
fn a_crib_is_still_looked_for_behind_the_contents() {
    // {"alg":"none"}, and {"data":"synt{wjg_vf_abg_rapelcgvba}"}, whose value is in ROT13
    let token = "eyJhbGciOiJub25lIn0.eyJkYXRhIjoic3ludHt3amdfdmZfYWJnX3JhcGVsY2d2YmF9In0.";
    let answer = with_crib(token, r"flag\{", 30);
    let plaintext = answer.plaintext.expect("the flag");
    assert!(
        plaintext.contains("flag{jwt_is_not_encryption}"),
        "{plaintext}"
    );
    assert_eq!(answer.path[0].decoder, "JWT");
}

#[test]
#[serial]
fn a_token_in_a_longer_text_isnt_the_answer() {
    let text = format!(
        "{} The page sent this token with it: {JWT}",
        "The fishermen came back to the harbour before the storm. ".repeat(6)
    );
    let answer = Search::new(&text, SearchOptions::new())
        .unwrap()
        .into_answer();
    assert_eq!(answer.plaintext.as_deref(), Some(text.as_str()));
}

#[test]
#[serial]
fn extract_finds_a_token_with_line_breaks() {
    for (token, json, _) in TOKENS {
        let lines = wrapped(token);
        let text = format!("The log says:\n{lines}\nand then it stops.");
        let found = extract(&text, &ExtractOptions::default());
        assert_eq!(found.spans.len(), 1, "{found:?}");
        assert_eq!(found.spans[0].text, lines);
        let decoded = found.spans[0].decoded.as_ref().unwrap();
        assert_eq!(decoded.plaintext.as_deref(), Some(json));
    }
}
