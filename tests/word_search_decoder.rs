//! End-to-end tests for the word search decoder: the whole search, as the CLI runs it, has to find
//! the words in the grid.

mod common;

use common::assert_cracked;
use serial_test::serial;

/// Sent to Ciphey's Discord bot, which couldn't decode it
const GRID: &str = "GIASFCLFUBREHBERNPBCUWCJJCSOEMERIWLSNOTELEKSTMYY\
                    RLXEPMONSTERMPTOPMDITMIEMAIOJHITSCIGARSUXRCOCDCW";

#[test]
#[serial]
fn grid_of_the_bug_report_is_cracked() {
    assert_cracked(GRID, "SPRING SKELETONS MONSTER CIGARS", &["Word search"]);
}

#[test]
#[serial]
fn rows_on_lines_of_their_own_are_cracked() {
    let rows = "laqdtlrj\nwrljavop\nnsoddjcl\ngayevaka\nztobtnen\nuupogete\nsrtcajmt\nanljxchy";
    assert_cracked(rows, "rocket meteor planet saturn", &["Word search"]);
}

#[test]
#[serial]
fn grid_inside_base64_is_cracked() {
    // base64.b64encode of GRID
    assert_cracked(
        "R0lBU0ZDTEZVQlJFSEJFUk5QQkNVV0NKSkNTT0VNRVJJV0xTTk9URUxFS1NUTVlZUkxYRVBNT05TVEVSTVBUT1BNRElUTUlFTUFJT0pISVRTQ0lHQVJTVVhSQ09DRENX",
        "SPRING SKELETONS MONSTER CIGARS",
        &["Base64", "Word search"],
    );
}

#[test]
fn benchmark_inputs_have_the_expected_words() {
    let fixtures: toml::Table = include_str!("../benches/data/decoders.toml")
        .parse()
        .unwrap();
    let cases = fixtures["case"].as_array().unwrap().iter();
    let ours: Vec<_> = cases
        .filter(|case| case["decoder"].as_str() == Some("Word search"))
        .collect();
    assert_eq!(ours.len(), 2);
    for case in ours {
        let decoded = ciphey::decoders::word_search(case["input"].as_str().unwrap());
        let plaintext = decoded.plaintext().map(|plaintext| plaintext.text.as_str());
        assert_eq!(plaintext, case["expected"].as_str());
    }
}
