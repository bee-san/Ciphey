//! End-to-end tests for the Base2048 decoder (<https://github.com/bee-san/Ciphey/issues/929>):
//! the whole search, as the CLI runs it, has to find the plaintext through Base2048.
//!
//! The `qntm` inputs were made with `encode` from npm `base2048`, the others with `encode`
//! from the `base2048` 0.1.3 package on PyPI.

mod common;

use common::assert_cracked;
use serial_test::serial;

const FOX: &str = "The quick brown fox jumps over the lazy dog";

#[test]
#[serial]
fn qntm_base2048_is_cracked() {
    assert_cracked("նҿԈคאଢહƕݑޛඒҬک௫ߤԾ۹ࠈಕධڤடߥࢻڛZɜཐपХఉ7", FOX, &["Base2048"]);
}

#[test]
#[serial]
fn rust_base2048_is_cracked() {
    assert_cracked("дΩϐཉхఒறĢԬցຜΕӐಣखІԄथ൪໕ӋಉगণӂÚƂၿਅɑರ༒", FOX, &["Base2048"]);
}

#[test]
#[serial]
fn base2048_inside_base64_is_cracked() {
    // base64.b64encode(encode(FOX)), qntm
    assert_cracked(
        "1bbSv9SI4LiE15DgrKLgqrnGld2R3pvgtpLSrNqp4K+r36TUvtu54KCI4LKV4Law2qTgrp/fpeCiu9qbWsmc4L2Q4KSq0KXgsIk3",
        FOX,
        &["Base64", "Base2048"],
    );
}

#[test]
#[serial]
fn zlib_inside_base2048_is_cracked() {
    // encode(zlib.compress(FOX))
    assert_cracked(
        "ը༕ၕ৭ХųɩઌуΙఙҕႁଦȵ႟൫фϪЖӽŽȥஐȀĒಐϕӃਥਗਢÕÓႣƽÇ",
        FOX,
        &["Base2048", "Zlib"],
    );
}

#[test]
#[serial]
fn base2048_twice_is_cracked() {
    // The search only runs a decoder twice in a row if it is in `STACKABLE`
    // (src/searchers/helper_functions.rs)
    assert_cracked(
        "ලହஒૠİҏǺɅ༗भ౭ѼƢМЦખघí୧પѺ൭टд༗ǥదĭϒԛਉಣళщȷȝʅ၅ൿʠଧೡȍύʁҧӱඹ༦įႬЙѵ൱टс༗ཙ༏",
        FOX,
        &["Base2048", "Base2048"],
    );
}
