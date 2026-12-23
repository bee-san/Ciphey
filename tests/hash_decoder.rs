//! End-to-end test for the wordlist hash cracker: the whole search, as the CLI runs it,
//! has to crack a hash down to its preimage — both digests of common passwords from the
//! built-in list and a digest of a word that only the user's wordlist
//! ([`Config::wordlist`]) holds.
//!
//! One test, run alone: it sets the process-global `Config` once (with the wordlist) and
//! then cracks every case against it, so there is no second config to fight the first.
//!
//! [`Config::wordlist`]: ciphey::config::Config::wordlist

use std::collections::HashSet;

use ciphey::config::Config;
use ciphey::perform_cracking;
use ciphey::storage::database::DB_PATH;

#[test]
fn the_search_cracks_hashes_from_the_builtin_list_and_from_a_wordlist() {
    // A fresh in-memory database keeps the ~/.ciphey cache from standing in for the search
    // (see the gzip tests). The one custom word goes in the wordlist; "password" and
    // "admin" are already in the decoder's built-in list.
    let _ = DB_PATH.set(None);
    let only_in_wordlist = "correcthorsebatterystaple";
    let words = HashSet::from([only_in_wordlist.to_string()]);

    // (hex digest, the word it is of, the algorithm that gives it)
    for (digest, preimage, algorithm) in [
        ("5f4dcc3b5aa765d61d8327deb882cf99", "password", "MD5"),
        (
            "8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918",
            "admin",
            "SHA-256",
        ),
        ("e9f5bd2bae1c70770ff8c6e6cf2d7b76", only_in_wordlist, "MD5"),
        // As long as an MD5, but the MD4 of the word in UTF-16LE
        ("8846f7eaee8fb117ad06bdd830b7586c", "password", "NTLM"),
        ("4a537119ceb6f51224dad23d01caa45c", only_in_wordlist, "NTLM"),
    ] {
        let settings = Config {
            timeout: 30,
            wordlist: Some(words.clone()),
            ..Config::default()
        };
        let found = perform_cracking(digest, settings)
            .expect("the search returned an error")
            .expect("the search cracked nothing");
        assert_eq!(found.text[0], preimage, "wrong preimage for {digest}");
        let last = found.path.last().expect("the search took no steps");
        assert_eq!(
            last.decoder, "Hash",
            "{digest} was not cracked by the Hash decoder"
        );
        assert_eq!(
            last.key.as_deref(),
            Some(algorithm),
            "wrong algorithm for {digest}"
        );
    }
}
