//! End-to-end tests for the Base32768 decoder (<https://github.com/bee-san/Ciphey/issues/930>):
//! the whole search, as the CLI runs it, has to find the plaintext through Base32768.
//!
//! The inputs were made with `encode` from npm `base32768` 5.0.1.

mod common;

use common::assert_cracked;
use serial_test::serial;

const FOX: &str = "The quick brown fox jumps over the lazy dog";

#[test]
#[serial]
fn issue_example_is_cracked() {
    assert_cracked(
        "倘䁚启ቦꇑᆉ缢觋㙸莸咮渂蝣倵漮讀崜湽瑎饏",
        "Sphinx of black quartz, judge my vow.",
        &["Base32768"],
    );
}

#[test]
#[serial]
fn flag_is_cracked() {
    assert_cracked(
        "妖㺙闌䦇㿚ꍬ諎岘嘘Ⳙ鏆籗䟋䏡轛",
        "flag{b4s3_32768_p4ck5_t1ght}",
        &["Base32768"],
    );
}

#[test]
#[serial]
fn base32768_inside_base64_is_cracked() {
    // Buffer.from(encode(FOX)).toString('base64')
    assert_cracked(
        "5YKU476I45Gu57O25IaZ4YaJ6Ky+6beO45mz5Iie4ZaN5LaW6Yej54uh6JWM6K+S45m65IGZ5KmN5rG356ip4YaR6JSv",
        FOX,
        &["Base64", "Base32768"],
    );
}

#[test]
#[serial]
fn zlib_inside_base32768_is_cracked() {
    // encode(zlib.deflateSync(FOX))
    assert_cracked(
        "抮ᑲ佪磢賊妙勰優㸧笲㾵魬架嬔眍溏䯖竪ԉ哒䣲笊瀩䵃ԍ鵣ꇿ",
        FOX,
        &["Base32768", "Zlib"],
    );
}

#[test]
#[serial]
fn base32768_twice_is_cracked() {
    // The search only runs a decoder twice in a row if it is in `STACKABLE`
    // (src/searchers/helper_functions.rs)
    assert_cracked(
        "餡䭸鸱㑹⺷䔎鐩⋙霣䢺㯗铻拗㒦踩☾霫䦹㴒铸捿䑮樱㯌骷謘馗咨ⲏ㣦䈍堗騴僘圲䓉䮿",
        FOX,
        &["Base32768", "Base32768"],
    );
}
