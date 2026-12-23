//! End-to-end test for the wordlist hash cracker with a crib, as `ciphey -r` runs it: a cracked
//! word only counts as the plaintext if it matches the crib.
//!
//! The config is global to the process, so this is apart from `tests/hash_decoder.rs`.

use ciphey::config::Config;
use ciphey::storage::database::DB_PATH;

#[test]
fn a_cracked_word_has_to_match_the_crib() {
    // Nothing in the ~/.ciphey cache may stand in for the search
    let _ = DB_PATH.set(None);
    let crib = Config {
        regex: Some("^letme".to_string()),
        timeout: 30,
        ..Config::default()
    };
    // SHA-1 of "letmein"
    let found = ciphey::perform_cracking("b7a875fc1ea228b9061041b7cec4bd3c52ab3ce3", crib)
        .expect("the search returned an error")
        .expect("the search cracked nothing");
    assert_eq!(found.text[0], "letmein");
    let last = found.path.last().expect("the search took no steps");
    assert_eq!((last.decoder, last.key.as_deref()), ("Hash", Some("SHA-1")));

    // MD5 of "password", with the same crib: cracked, but not what was asked for
    let decoded = ciphey::decoders::hash("5f4dcc3b5aa765d61d8327deb882cf99");
    assert!(decoded.plaintext().is_none(), "{decoded:?}");
    assert_eq!(decoded.candidates[0].text, "password");
}
