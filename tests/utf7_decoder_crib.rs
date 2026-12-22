//! End-to-end tests for the UTF-7 decoder (<https://github.com/bee-san/Ciphey/issues/942>)
//! with a crib, as `ciphey -r '☺'` runs it.
//!
//! Without a crib, English with a few UTF-7 runs in it is accepted as plaintext before any
//! decoder runs. The config is global to the process, so these tests are apart from the ones
//! in `tests/utf7_decoder.rs`.

use ciphey::config::Config;
use ciphey::perform_cracking;
use ciphey::storage::database::DB_PATH;

#[test]
fn utf7_is_cracked_with_a_crib() {
    // No cache: an answer from an earlier run can't stand in for this search
    let _ = DB_PATH.set(None);
    for (text, plaintext) in [
        ("Hi Mom -+Jjo--!", "Hi Mom -☺-!"),
        ("+AKM-1 for +ZeVnLIqe-", "£1 for 日本語"),
        (
            "+ADw-script+AD4-alert('XSS')+ADw-/script+AD4-",
            "<script>alert('XSS')</script>",
        ),
        // The IMAP variant, from RFC 3501
        ("~peter/mail/&U,BTFw-/&ZeVnLIqe-", "~peter/mail/台北/日本語"),
    ] {
        let config = Config {
            timeout: 30,
            regex: Some("☺|£|<script>|日本語".to_string()),
            ..Config::default()
        };
        let result = perform_cracking(text, config).unwrap().unwrap();
        assert_eq!(result.text[0], plaintext);
        assert_eq!(result.path.len(), 1, "{text}");
        assert_eq!(result.path[0].decoder, "UTF-7");
    }
}
