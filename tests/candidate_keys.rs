//! Every candidate of a decoder says which key gave it, also those that no check accepted.
//!
//! The crib that rejects everything is global to the process, so this is a test of its own.

use ciphey::search::{Search, SearchOptions};

/// Decoders without a key: their candidates are whole sentences that the same code can stand for,
/// or readings of the same text by similar rules.
const NO_KEY: &[&str] = &["Soundex", "T9", "UTF-7", "Whitespace", "simplesubstitution"];

#[test]
fn rejected_candidates_have_their_keys() {
    let options = SearchOptions::default()
        .regex("^no such plaintext$")
        .unwrap();
    let search = Search::new("", options).unwrap();
    let fixtures: toml::Table =
        toml::from_str(include_str!("../benches/data/decoders.toml")).unwrap();
    let mut several = Vec::new();
    for case in fixtures["case"].as_array().unwrap() {
        let field = |name: &str| case[name].as_str().unwrap();
        // The long inputs have the same kinds of keys, and some take seconds
        if field("size") != "medium" {
            continue;
        }
        let decoded = search
            .run_decoder(field("decoder"), field("input"))
            .unwrap();
        assert_eq!(decoded.plaintext(), None, "{decoded:?}");
        if decoded.candidates.len() < 2 {
            continue;
        }
        several.push(decoded.decoder);
        let has_keys = !NO_KEY.contains(&decoded.decoder);
        for candidate in &decoded.candidates {
            assert_eq!(candidate.key.is_some(), has_keys, "{decoded:?}");
        }
    }
    for decoder in ["Affine", "Baconian", "Binary", "caesar", "railfence", "T9"] {
        assert!(several.contains(&decoder), "{several:?}");
    }
}
