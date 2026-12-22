//! End-to-end tests for the Base62 decoder (<https://github.com/bee-san/Ciphey/issues/924>):
//! the whole search, as the CLI runs it, has to find the plaintext through Base62.
//!
//! Unless a test says otherwise, the inputs were made with `encodebytes` from the `pybase62`
//! 1.0.0 package on PyPI.

mod common;

use common::assert_cracked;
use serial_test::serial;

const FOX: &str = "The quick brown fox jumps over the lazy dog";

#[test]
#[serial]
fn base62_is_cracked() {
    assert_cracked(
        "83UM8dOjD4xrzASgmqLOXTgTagvV1jPegUJ39mcYnwHwTlzpdfKXvpp4RL",
        FOX,
        &["Base62"],
    );
}

#[test]
#[serial]
fn base62_with_the_inverted_alphabet_is_cracked() {
    assert_cracked(
        "83um8DoJd4XRZasGMQloxtGtAGVv1JpEGuj39MCyNWhWtLZPDFkxVPP4rl",
        FOX,
        &["Base62"],
    );
}

#[test]
#[serial]
fn base62_benchmark_sentence_is_cracked() {
    // enc.base62.1 in benches/data/e2e/corpus-v1.tsv
    assert_cracked(
        "2r49WY9eIuWQ75RqyZfUQo8GCScewIefLW73vhDr41AiXbN7ZIVnkV8Jf9XgupOUZR8Oc",
        "The library fine for late books is ten cents a day.",
        &["Base62"],
    );
}

#[test]
#[serial]
fn base62_benchmark_flag_is_cracked() {
    // flag.30 in benches/data/e2e/corpus-v1.tsv
    assert_cracked(
        "FVBwX4Kb7igjhvfqPoKrBDm1M6LfoOUzBgj",
        "THM{h1dd3n_1n_pl41n_s1ght}",
        &["Base62"],
    );
}

#[test]
#[serial]
fn base62_inside_base32_is_cracked() {
    // IDEH V4 CTF, "Fundatur": ideh-v4-fundatur in tests/data/ctf_corpus.json
    assert_cracked(
        "IRKFS6SOLBFFUMTRGVVTOWTLGZCGSR3ZJBIEE22MNRVFONCPNJHGCTZV",
        "IDEH{b4se_62_then_b4se_32}",
        &["Base32", "Base62"],
    );
}

#[test]
#[serial]
fn base62_inside_base64_is_cracked() {
    // base64.b64encode(encodebytes(FOX))
    assert_cracked(
        "ODNVTThkT2pENHhyekFTZ21xTE9YVGdUYWd2VjFqUGVnVUozOW1jWW53SHdUbHpwZGZLWHZwcDRSTA==",
        FOX,
        &["Base64", "Base62"],
    );
}

#[test]
#[serial]
fn zlib_inside_base62_is_cracked() {
    // encodebytes(zlib.compress(FOX))
    assert_cracked(
        "zH5ueS9ATV3HHBweDS16vCt6y2qTQPZxDY4N4SJQQLtI0Qtxxhr8tppjZqrkclHa1DW",
        FOX,
        &["Base62", "Zlib"],
    );
}

#[test]
#[serial]
fn base62_twice_is_cracked() {
    // The search only runs a decoder twice in a row if it is in `STACKABLE`
    // (src/searchers/helper_functions.rs)
    assert_cracked(
        "A7YFDY2AEUCN7FvlXf3T9FcZMNaiYYCNehwBwQxA5rQyQqzqplAcYFWeWCCkkF2h7Yy8UbsZYLHeE0",
        FOX,
        &["Base62", "Base62"],
    );
}
