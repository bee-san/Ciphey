//! End-to-end tests for the Twin Hex decoder: the whole search, as the CLI runs it, has to find
//! the plaintext through Twin Hex.
//!
//! Unless a test says otherwise, the inputs were made with `TwinHexEncoder` of
//! <https://github.com/htr-tech/0xTwin>.

mod common;

use common::assert_cracked;
use serial_test::serial;

const FOX: &str = "The quick brown fox jumps over the lazy dog";

#[test]
#[serial]
fn the_message_from_discord_is_cracked() {
    // Sent to the Discord bot with the hint "Two similar Hexagons told me ..."
    assert_cracked(
        "4vt5gu59c2uk57b6gz69m12l6lc5oh4y54vo54053j56b1v 5dx5rd67o6551t 5tw20 5405lx56865c5ol4vq5gu59c6a056b5404vg5mo5x256a2c 5dx1u 56650o2f 5dt6805gz1u 64v2f 64p6a15tz27 5s04vk56c64p11c4y76a027 56o6a056520 4vq5405ud5r656a65c5wu11c3ji5405eo58p5bp64l51c5x168c1u 6d02f 5dt6805gz27 5s06a05401e651c53d67c",
        "aying FLf7wCtZ.My labmate does chemistry and he keeps leaving these all over the bench what is bro writing on apetri. both of them have numbers on. One i figured out, but what is on the 2nd dish",
        &["Twin Hex"],
    );
}

#[test]
#[serial]
fn twin_hex_is_cracked() {
    for (text, plaintext) in [
        ("5dx5os5uo6i764s51c", "hello world"),
        (
            "3wo54062d5gj5k04ya5x35s058v6io5jp5rk65c5x256a2c 5dx24 4vu6lc53j59c",
            FOX,
        ),
        // The README of 0xTwin
        (
            "2uk2h36s42zt3tr32r4pg43t3gf2mh3l42s26w0",
            "FLAG{THIS_IS_TWIN_CIPHER}",
        ),
    ] {
        assert_cracked(text, plaintext, &["Twin Hex"]);
    }
}

#[test]
#[serial]
fn twin_hex_inside_other_encodings_is_cracked() {
    assert_cracked(
        "M3dvNTQwNjJkNWdqNWswNHlhNXgzNXMwNTh2NmlvNWpwNXJrNjVjNXgyNTZhMmMgNWR4MjQgNHZ1NmxjNTNqNTlj",
        FOX,
        &["Base64", "Twin Hex"],
    );
    assert_cracked("33776f35343036326435676a356b3034796135783335733035387636696f356a7035726b363563357832353661326320356478323420347675366c6335336a353963", FOX, &["Hexadecimal", "Twin Hex"]);
}

#[test]
#[serial]
fn encodings_inside_twin_hex_are_cracked() {
    assert_cracked("4135e432g2tt4uv3gy32f36h4wj53p32f4d254z2kx52v1br5152l253h42h32g3rj4c32kz49k5xx32f3rq4d3265", FOX, &["Twin Hex", "Base64"]);
    assert_cracked("1h35v91hs1n651x5be1m31786n51mg1f965s1ko6dy5gv1m25xx64r1n94z96j61km4tu4yo1lw6j61hc1jq6ba5oj1kj5hx1wj", FOX, &["Twin Hex", "Twin Hex"]);
}
