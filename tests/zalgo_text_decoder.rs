//! End-to-end tests for the Zalgo Text decoder
//! (<https://github.com/bee-san/Ciphey/issues/972>): the whole search, as the CLI runs it, has
//! to find the plaintext through Zalgo Text, and the decoder has to leave other decoders'
//! inputs alone.
//!
//! The inputs were made with `zalgo-js` 1.0.0 from npm unless a test says otherwise.

mod common;

use ciphey::decoders::zalgo_text;
use common::assert_cracked;
use serial_test::serial;

const FOX: &str = "The quick brown fox jumps over the lazy dog";

/// `FOX` with two marks on every character
const ZALGO_FOX: &str =
    "T\u{34c}\u{330}h\u{358}\u{33b}e\u{301}\u{366} \u{336}\u{30d}q\u{325}\u{359}u\u{307}\u{30b}i\
     \u{366}\u{315}c\u{33a}\u{327}k\u{36e}\u{34b} \u{35a}\u{350}b\u{326}\u{31d}r\u{35a}\u{35c}o\
     \u{333}\u{345}w\u{316}\u{304}n\u{34c}\u{313} \u{35e}\u{352}f\u{354}\u{34d}o\u{35d}\u{32f}x\
     \u{36b}\u{312} \u{30f}\u{306}j\u{31b}\u{30a}u\u{365}\u{316}m\u{33c}\u{326}p\u{32e}\u{363}s\
     \u{360}\u{363} \u{358}\u{36d}o\u{31f}\u{35d}v\u{316}\u{344}e\u{35b}\u{324}r\u{349}\u{327} \
     \u{357}\u{313}t\u{335}\u{31b}h\u{352}\u{340}e\u{36c}\u{313} \u{341}\u{359}l\u{36e}\u{354}a\
     \u{330}\u{31c}z\u{30e}\u{36e}y\u{331}\u{31e} \u{34d}\u{30d}d\u{328}\u{33a}o\u{366}\u{332}g\
     \u{310}\u{334}";

#[test]
#[serial]
fn the_issue_example_is_cracked() {
    assert_cracked(
        "h\u{300}\u{30d}\u{31a}e\u{307}\u{314}\u{321}l\u{30e}\u{31b}\u{328}l\u{315}\u{322}\u{32f}o\
         \u{31c}\u{329}\u{336} \u{323}\u{330}\u{33d}w\u{32a}\u{337}\u{344}o\u{331}\u{33e}\u{34b}r\
         \u{338}\u{345}\u{352}l\u{33f}\u{34c}\u{359}d\u{346}\u{353}\u{360}",
        "hello world",
        &["Zalgo Text"],
    );
}

#[test]
#[serial]
fn a_sentence_is_cracked() {
    assert_cracked(ZALGO_FOX, FOX, &["Zalgo Text"]);
}

#[test]
#[serial]
fn one_mark_per_character_is_cracked() {
    assert_cracked(
        "h\u{34c}e\u{32c}l\u{32b}l\u{36c}o\u{36a} \u{32e}w\u{34e}o\u{359}r\u{342}l\u{327}d\u{353}",
        "hello world",
        &["Zalgo Text"],
    );
}

#[test]
#[serial]
fn a_flag_is_cracked() {
    // Lunicode, which lingojam.com/ZalgoText runs, at its lowest setting
    assert_cracked(
        "f\u{336}\u{346}\u{34e}l\u{337}\u{308}\u{345}a\u{336}\u{30f}\u{31e}g\u{338}\u{34b}\u{34d}{\
         \u{337}\u{346}\u{347}z\u{336}\u{357}\u{332}4\u{336}\u{312}\u{31f}l\u{338}\u{350}\u{327}g\
         \u{337}\u{30e}\u{328}0\u{337}\u{30f}\u{348}_\u{336}\u{30d}\u{33c}t\u{336}\u{304}\u{331}3\
         \u{338}\u{344}\u{32b}x\u{335}\u{311}\u{347}t\u{336}\u{350}\u{356}_\u{336}\u{313}\u{330}1\
         \u{336}\u{306}\u{318}s\u{338}\u{306}\u{35f}_\u{338}\u{305}\u{349}f\u{337}\u{301}\u{339}u\
         \u{337}\u{31b}\u{31c}n\u{335}\u{30c}\u{31e}}\u{336}\u{350}\u{359}",
        "flag{z4lg0_t3xt_1s_fun}",
        &["Zalgo Text"],
    );
}

#[test]
#[serial]
fn a_plaintext_under_a_twentieth_of_the_input_is_cracked() {
    // The search rejects such short answers unless the decoder is tagged `program`
    let marks = "\u{30D}\u{316}\u{334}".repeat(20);
    let zalgo: String = FOX.chars().map(|c| format!("{c}{marks}")).collect();
    assert_cracked(&zalgo, FOX, &["Zalgo Text"]);
}

#[test]
#[serial]
fn struck_through_text_is_still_fancy_text() {
    // Both decoders read it
    assert_cracked("h̶e̶l̶l̶o̶ ̶w̶o̶r̶l̶d̶", "hello world", &["Unicode Fancy Text"]);
}

#[test]
#[serial]
fn zalgo_text_inside_base64_is_cracked() {
    assert_cracked(
        "VM2MzLBozZjMu2XMgc2mIMy2zI1xzKXNmXXMh8yLac2mzJVjzLrMp2vNrs2LIM2azZBizKbMnXLNms2cb8yzzYV3z\
         JbMhG7NjMyTIM2ezZJmzZTNjW/NncyveM2rzJIgzI/MhmrMm8yKdc2lzJZtzLzMpnDMrs2jc82gzaMgzZjNrW/Mn8\
         2ddsyWzYRlzZvMpHLNicynIM2XzJN0zLXMm2jNks2AZc2szJMgzYHNmWzNrs2UYcywzJx6zI7NrnnMscyeIM2NzI1\
         kzKjMum/NpsyyZ8yQzLQ=",
        FOX,
        &["Base64", "Zalgo Text"],
    );
}

#[test]
#[serial]
fn base64_inside_zalgo_text_is_cracked() {
    assert_cracked(
        "V\u{33e}\u{324}G\u{331}\u{33e}h\u{341}\u{337}l\u{34c}\u{369}I\u{310}\u{365}H\u{347}\
         \u{357}F\u{364}\u{317}1\u{343}\u{35f}a\u{36a}\u{35e}W\u{322}\u{34c}N\u{33f}\u{301}r\
         \u{30f}\u{352}I\u{301}\u{306}G\u{32b}\u{35b}J\u{368}\u{31f}y\u{354}\u{356}b\u{32c}\u{322}\
         3\u{355}\u{330}d\u{315}\u{35d}u\u{34e}\u{354}I\u{34a}\u{345}G\u{32b}\u{316}Z\u{35c}\
         \u{319}v\u{353}\u{353}e\u{348}\u{36e}C\u{353}\u{35f}B\u{311}\u{357}q\u{311}\u{32b}d\
         \u{343}\u{33a}W\u{32f}\u{316}1\u{31b}\u{32c}w\u{331}\u{33b}c\u{362}\u{30b}y\u{303}\u{30a}\
         B\u{366}\u{344}v\u{34b}\u{35f}d\u{349}\u{33a}m\u{302}\u{35c}V\u{32d}\u{309}y\u{303}\
         \u{327}I\u{341}\u{33f}H\u{310}\u{303}R\u{344}\u{309}o\u{335}\u{31b}Z\u{361}\u{33a}S\
         \u{322}\u{313}B\u{362}\u{345}s\u{332}\u{36f}Y\u{360}\u{36a}X\u{354}\u{354}p\u{33a}\u{31c}\
         5\u{368}\u{321}I\u{360}\u{361}G\u{338}\u{36f}R\u{32b}\u{35f}v\u{343}\u{354}Z\u{30a}\
         \u{351}w\u{362}\u{34a}=\u{32f}\u{36d}=\u{324}\u{36f}",
        FOX,
        &["Zalgo Text", "Base64"],
    );
}

#[test]
fn only_its_own_benchmark_inputs_are_decoded() {
    let fixtures = include_str!("../benches/data/decoders.toml");
    let fixtures: toml::Table = fixtures.parse().unwrap();
    let mut own = 0;
    for case in fixtures["case"].as_array().unwrap() {
        let decoded = zalgo_text(case["input"].as_str().unwrap());
        if case["decoder"].as_str() == Some("Zalgo Text") {
            own += 1;
            assert_eq!(
                decoded.candidates[0].text,
                case["expected"].as_str().unwrap()
            );
        } else {
            assert!(decoded.is_empty(), "{case}");
        }
    }
    assert_eq!(own, 2);
}
