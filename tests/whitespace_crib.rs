//! End-to-end test for the Whitespace decoder
//! (<https://github.com/bee-san/Ciphey/issues/986>) with a crib, as `ciphey -r 'flag\{'` runs
//! it.
//!
//! Without a crib, a readable text with a program at the ends of its lines is accepted as
//! plaintext before any decoder runs. The config is global to the process, so this is apart
//! from the tests in `tests/whitespace_decoder.rs`.

use ciphey::config::Config;
use ciphey::perform_cracking;
use ciphey::storage::database::DB_PATH;

/// The lines of the cover text, over and over
const COVER: [&str; 7] = [
    "Dear Sam",
    "thanks for the parcel",
    "It came on Monday",
    "and",
    "the jam survived",
    "Yours",
    "Ada",
];

/// Prints the flag. Made with a Python script that pushes and prints each character.
const PROGRAM: &str = "   \t\t  \t\t \n\t\n     \t\t \t\t  \n\t\n     \t\t    \t\n\t\n     \t\t  \t\t\t\n\t\n     \t\t\t\t \t\t\n\t\n     \t\t \t\t  \n\t\n     \t\t    \n\t\n     \t\t    \n\t\n     \t\t \t \t\t\n\t\n     \t \t\t\t\t\t\n\t\n     \t\t   \t \n\t\n     \t\t  \t \t\n\t\n     \t\t \t   \n\t\n     \t\t   \t\n\t\n     \t\t \t\t\t \n\t\n     \t\t  \t  \n\t\n     \t \t\t\t\t\t\n\t\n     \t\t\t \t  \n\t\n     \t\t \t   \n\t\n     \t\t  \t \t\n\t\n     \t \t\t\t\t\t\n\t\n     \t\t \t\t  \n\t\n     \t\t \t  \t\n\t\n     \t\t \t\t\t \n\t\n     \t\t  \t \t\n\t\n     \t\t\t  \t\t\n\t\n     \t\t\t\t\t \t\n\t\n  ";

#[test]
fn flag_behind_the_lines_of_a_text_is_cracked() {
    // No cache: an answer from an earlier run can't stand in for this search
    let _ = DB_PATH.set(None);
    let text: String = PROGRAM
        .split_inclusive('\n')
        .zip(COVER.iter().cycle())
        .map(|(end, line)| format!("{line}{end}"))
        .collect();
    let config = Config {
        timeout: 30,
        regex: Some(r"flag\{".to_string()),
        ..Config::default()
    };
    let result = perform_cracking(&text, config).unwrap().unwrap();
    assert_eq!(result.text[0], "flag{l00k_beh1nd_the_lines}");
    assert_eq!(result.path.len(), 1);
    assert_eq!(result.path[0].decoder, "Whitespace");
}
