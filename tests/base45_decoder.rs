//! End-to-end tests for the Base45 decoder (<https://github.com/bee-san/Ciphey/issues/923>):
//! the whole search, as the CLI runs it, has to find the plaintext through Base45.
//!
//! The inputs were made with `b45encode` from the `base45` 0.4.4 package on PyPI.
//!
//! The tests run one at a time: every search uses all cores, and side by side on a slow
//! CI runner they would slow each other down.

use ciphey::config::Config;
use ciphey::perform_cracking;
use ciphey::storage::database::DB_PATH;
use ciphey::DecoderResult;
use serial_test::serial;

const FOX: &str = "The quick brown fox jumps over the lazy dog";

/// Searches `text` and asserts that it finds `plaintext` through `decoders`, in order.
fn assert_cracked(text: &str, plaintext: &str, decoders: &[&str]) {
    // With no database path every connection is a fresh in-memory database, so an answer
    // cached in ~/.ciphey by another build can't stand in for the search under test.
    let _ = DB_PATH.set(None);
    // Forget which decoders worked in the tests that ran before this one.
    ciphey::reset_decoder_stats();
    // `cargo test` builds without optimisations, and CI runners have few cores.
    let config = Config {
        timeout: 30,
        ..Config::default()
    };
    let result: DecoderResult = perform_cracking(text, config)
        .unwrap_or_else(|error| panic!("searching {text:?} failed: {error}"))
        .unwrap_or_else(|| panic!("the search found nothing for {text:?}"));
    assert_eq!(result.text[0], plaintext);
    let path: Vec<&str> = result.path.iter().map(|step| step.decoder).collect();
    assert_eq!(path, decoders);
}

#[test]
#[serial]
fn base45_is_cracked() {
    assert_cracked(
        "8UADZCKFEOEDJOD2KC54EM-DX.CH8FSKDQ$D.OE44E5$CS44+8DK44OEC3EFGVCD2",
        FOX,
        &["Base45"],
    );
}

#[test]
#[serial]
fn base45_benchmark_case_is_cracked() {
    // enc.base45.1 in benches/data/e2e/corpus-v1.tsv
    assert_cracked(
        "12ABJEKWE7ECM-DTVDKEC6$CE440LE ZDP9EIECX.C/KEM44ZEDDZCIECG44AEC:+CE9E QER449$C1$C11",
        "Our train leaves from platform nine at half past seven.",
        &["Base45"],
    );
}

#[test]
#[serial]
fn base45_flag_is_cracked() {
    assert_cracked(
        "U.C5EC-QFHS6BM60R6/2CTKECOC1UCZ2",
        "flag{b4s3_45_qr_c0d3}",
        &["Base45"],
    );
}

#[test]
#[serial]
fn zlib_inside_base45_is_cracked() {
    // "HC1:" + b45encode(zlib.compress(FOX)), the layers of an EU Digital COVID Certificate
    // around text instead of a signed CBOR message
    assert_cracked(
        "HC1:6BF2M1M69O35-.P$3QO599PPK9Q599F7MWDPA.PL45$DPUM9HHAF70.9T6-AQH5Z+S3H0QRB802",
        FOX,
        &["Base45", "Zlib"],
    );
}

#[test]
#[serial]
fn base45_inside_base64_is_cracked() {
    // base64.b64encode(b45encode(FOX))
    assert_cracked(
        "OFVBRFpDS0ZFT0VESk9EMktDNTRFTS1EWC5DSDhGU0tEUSRELk9FNDRFNSRDUzQ0KzhESzQ0T0VDM0VGR1ZDRDI=",
        FOX,
        &["Base64", "Base45"],
    );
}

#[test]
#[serial]
fn base45_twice_is_cracked() {
    // The search only runs a decoder twice in a row if it is in `STACKABLE`
    // (src/searchers/helper_functions.rs)
    assert_cracked(
        "L57DB8MIBAN9DY82Y8XH9/R87N9UW6BY8NW5T6BYM8657%NATS8EQ4K%5VX8GR6EW60N8:Q6*K5NS8:Q6/0ADM84Y8$09UM851",
        FOX,
        &["Base45", "Base45"],
    );
}
