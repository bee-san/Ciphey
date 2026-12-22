//! End-to-end tests for the yEnc decoder (<https://github.com/bee-san/Ciphey/issues/935>):
//! the whole search, as the CLI runs it, has to find the plaintext through yEnc.
//!
//! The encoded lines were made with npm `yenc` 2.0.0 and the messages with npm `yencode`
//! 1.2.4.

mod common;

use common::assert_cracked;
use serial_test::serial;

const FOX: &str = "The quick brown fox jumps over the lazy dog";

#[test]
#[serial]
fn yenc_lines_are_cracked() {
    assert_cracked(
        "\u{92}\u{8F}\u{96}\u{96}\u{99}J\u{A1}\u{99}\u{9C}\u{96}\u{8E}",
        "hello world",
        &["yEnc"],
    );
}

#[test]
#[serial]
fn yenc_lines_in_hex_are_cracked() {
    // The issue's example as hex
    assert_cracked(
        "928f9696994aa1999c968e",
        "hello world",
        &["Hexadecimal", "yEnc"],
    );
}

#[test]
#[serial]
fn yenc_message_is_cracked() {
    assert_cracked(
        "=ybegin line=16 size=43 name=fox.txt\r\n\
         ~\u{92}\u{8F}J\u{9B}\u{9F}\u{93}\u{8D}\u{95}J\u{8C}\u{9C}\u{99}\u{A1}\u{98}J\r\n\
         \u{90}\u{99}\u{A2}J\u{94}\u{9F}\u{97}\u{9A}\u{9D}J\u{99}\u{A0}\u{8F}\u{9C}J\u{9E}\r\n\
         \u{92}\u{8F}J\u{96}\u{8B}\u{A4}\u{A3}J\u{8E}\u{99}\u{91}\r\n\
         =yend size=43 crc32=414fa339\r\n",
        FOX,
        &["yEnc"],
    );
}

#[test]
#[serial]
fn yenc_message_in_base64_is_cracked() {
    assert_cracked(
        "PXliZWdpbiBsaW5lPTE2IHNpemU9NDMgbmFtZT1mb3gudHh0DQp+ko9Km5+TjZVKjJyZoZhKDQqQmaJKlJ+Xmp1KmaCPnEqeDQqSj0qWi6SjSo6ZkQ0KPXllbmQgc2l6ZT00MyBjcmMzMj00MTRmYTMzOQ==",
        FOX,
        &["yEnc"],
    );
}

#[test]
#[serial]
fn yenc_message_in_hex_is_cracked() {
    assert_cracked(
        "3d79626567696e206c696e653d31362073697a653d3433206e616d653d666f782e7478740d0a7e928f4a9b9f938d954a8c9c99a1984a0d0a9099a24a949f979a9d4a99a08f9c4a9e0d0a928f4a968ba4a34a8e99910d0a3d79656e642073697a653d34332063726333323d3431346661333339",
        FOX,
        &["Hexadecimal", "yEnc"],
    );
}

#[test]
#[serial]
fn zlib_inside_yenc_is_cracked() {
    // zlib.deflateSync(FOX) as fox.z, in Base64
    assert_cracked(
        "PXliZWdpbiBsaW5lPTEyOCBzaXplPTUwIG5hbWU9Zm94LnoNCqLGNfNyf1JW93b4gHJU9Fn5fXL12XryVPdXUoDyWXVXfFIrdBFOgH9Uzg7RLSqFBjkEDQo9eWVuZCBzaXplPTUwIGNyYzMyPTBiNWQxNjFk",
        FOX,
        &["yEnc", "Zlib"],
    );
}
