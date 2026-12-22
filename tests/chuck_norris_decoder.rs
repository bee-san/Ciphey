//! End-to-end tests for the Chuck Norris unary decoder
//! (<https://github.com/bee-san/Ciphey/issues/954>): the whole search has to find the plaintext
//! through it, and it has to leave other decoders' inputs alone.

use ciphey::config::Config;
use ciphey::decoders::chuck_norris;
use ciphey::storage::database::DB_PATH;

const HELLO_WORLD: &str = "0 00 00 0 0 0 00 000 0 00 00 00 0 0 00 0 0 000 00 0 0 00 00 00 0 00 00 0 0 00 00 00 0 00 00 0 0 0000 00 0 0 0 00 00000 0 000 00 0 0 00000 00 0 0 0000000 00 00 0 0 00 0 0 00 00 0 0 00 00 00 0 00 00 00 0 0 00 00";

/// What the search finds in `text`: the decoders it went through, then the plaintext.
fn search(text: &str) -> String {
    // Keeps the cache in memory instead of ~/.ciphey
    let _ = DB_PATH.set(None);
    let Ok(Some(found)) = ciphey::perform_cracking(text, Config::default()) else {
        return "nothing".to_string();
    };
    let mut steps: Vec<&str> = found.path.iter().map(|step| step.decoder).collect();
    steps.push(&found.text[0]);
    steps.join(" > ")
}

#[test]
fn text_is_cracked() {
    assert_eq!(search(HELLO_WORLD), "Chuck Norris unary > hello world");
}

/// Over 20 characters of input per letter, more than the search allows most decoders
#[test]
fn capitals_are_cracked() {
    let capitals = "0 0 00 00 0 0 00 000 0 0 00 000 0 0 00 0 0 00 00 00 0 00 00 00 0 0 00 00 0 00 00 00 0 0 00 00 0 0000 00 0 0 0 00 00000 0 0 00 0 0 0 00 0 0 0000 00 00 0 00000 00 0 0 0 00 00 0 0 00 0 0 0 00 00 0 00 00 00 0 0 00 000 0 0 00 00";
    assert_eq!(search(capitals), "Chuck Norris unary > HELLO WORLD");
}

#[test]
fn a_flag_is_cracked() {
    let flag = "0 00 00 00 0 00 00 0 0 00 00 0 0 00 00 00 0 00 00 0000 0 000 00 00 0 0000000 00 0 0 0000 00 000 0 0000 00 0 0 0 00 000 0 000 00 0 0 0 00 0 0 000 00 000 0 0000 00 0 0 0 00 0 0 000 00 0 0 0000000 00 0 0 000 00 0 0 00 00 0 0 0000000 00 00 0 0 00 0 0 000 00 00 0 0 00 0 0 00 00 0 0 0 00 00 0 0000 00 00 0 0000000 00 0 0 0";
    assert_eq!(search(flag), "Chuck Norris unary > flag{chuck_norris}");
}

#[test]
fn it_is_cracked_inside_base64() {
    let base64 = "MCAwMCAwMCAwIDAgMCAwMCAwMDAgMCAwMCAwMCAwMCAwIDAgMDAgMCAwIDAwMCAwMCAwIDAgMDAgMDAgMDAgMCAwMCAwMCAwIDAgMDAgMDAgMDAgMCAwMCAwMCAwIDAgMDAwMCAwMCAwIDAgMCAwMCAwMDAwMCAwIDAwMCAwMCAwIDAgMDAwMDAgMDAgMCAwIDAwMDAwMDAgMDAgMDAgMCAwIDAwIDAgMCAwMCAwMCAwIDAgMDAgMDAgMDAgMCAwMCAwMCAwMCAwIDAgMDAgMDA=";
    assert_eq!(search(base64), "Base64 > Chuck Norris unary > hello world");
}

#[test]
fn base64_is_cracked_inside_it() {
    let text = "0 00 00 0000 0 00 00 000 0 0000 00 0 0 0 00 0 0 00 00 0 0 000 00 00 0 0000 00 000 0 0 00 0 0 0 00 000 0 000 00 0 0 000 00 000 0 00 00 00 0 00000 00 00 0 0 00 000 0 00 00 00 0 0 00 00 0 000 00 00 0 00000 00 00 0 000 00 000 0 0 00 0 0 0 00 000 0 0000 00 0 0 0 00 000 0 0 00 0 0 0000 00 0 0 0";
    assert_eq!(search(text), "Chuck Norris unary > Base64 > hello world");
}

#[test]
fn inputs_of_other_decoders_give_nothing() {
    let fixtures: toml::Table = include_str!("../benches/data/decoders.toml")
        .parse()
        .unwrap();
    let (own, others): (Vec<_>, Vec<_>) = fixtures["case"]
        .as_array()
        .unwrap()
        .iter()
        .partition(|case| case["decoder"].as_str() == Some("Chuck Norris unary"));
    assert_eq!(own.len(), 2);
    assert!(others.len() > 150, "only {} inputs", others.len());
    for case in others {
        let input = case["input"].as_str().unwrap();
        assert!(chuck_norris(input).is_empty(), "{input:?}");
    }
}
