use super::{colorize, hash_message, no_color_requested, without_controls};
use crate::identify_hash;
use crate::storage::INVISIBLE_CHARS;
use std::ffi::OsStr;
use termcolor::{Color, ColorSpec};

/// The colour spec `statement()` uses with the default colour scheme
fn bold_white() -> ColorSpec {
    let mut color_spec = ColorSpec::new();
    color_spec
        .set_fg(Some(Color::Rgb(255, 255, 255)))
        .set_bold(true);
    color_spec
}

/// Regression test for https://github.com/bee-san/Ciphey/issues/903
/// When colours are disabled (a console that can't display ANSI codes, or NO_COLOR is set)
/// the text must be returned as-is, otherwise the console prints the raw escape codes.
#[test]
fn test_colorize_without_color_returns_plain_text() {
    let text = "Enhanced detection enabled.";
    assert_eq!(colorize(text, &bold_white(), false), text);
}

/// Terminals that support colour keep getting the same ANSI escape codes as before
#[test]
fn test_colorize_with_color_adds_ansi_codes() {
    assert_eq!(
        colorize("Enhanced detection enabled.", &bold_white(), true),
        "\x1b[0m\x1b[1m\x1b[38;2;255;255;255mEnhanced detection enabled.\x1b[0m"
    );
}

/// NO_COLOR disables colour when it is set to any non-empty value (https://no-color.org/)
#[test]
fn test_no_color_requested() {
    assert!(!no_color_requested(None));
    assert!(!no_color_requested(Some(OsStr::new(""))));
    assert!(no_color_requested(Some(OsStr::new("1"))));
    assert!(no_color_requested(Some(OsStr::new("0"))));
    assert!(no_color_requested(Some(OsStr::new("false"))));
}

/// The two hashes from Discord that ciphey only said it couldn't decode
#[test]
fn test_hash_message_names_each_likely_type_once() {
    let message = hash_message(&identify_hash("1e743ed952f1091ef677b8ffad29ef46"));
    let md5 = "could be a hash:\n  MD5 (hashcat mode 0, john format raw-md5)\n";
    assert!(message.contains(md5), "{message}");
    let more = " other types (--json lists them all)\n";
    assert!(message.contains(more), "{message}");

    // DES(Unix), Traditional DES and DEScrypt are one type
    let message = hash_message(&identify_hash("lbyjpfdh38hec"));
    let des = "could be a hash:\n  DES(Unix) (hashcat mode 1500, john format descrypt)\n";
    assert!(message.contains(des), "{message}");
    assert_eq!(message.matches("1500").count(), 1, "{message}");
}

/// Test that checks if the invisible character detection works correctly
#[test]
fn test_invisible_character_detection() {
    // Get a zero width space character
    let zero_width_space = char::from_u32(0x200B).unwrap();
    assert!(INVISIBLE_CHARS.contains(&zero_width_space));

    // Create a string with 50% invisible characters (alternating normal and invisible)
    let mut test_string = String::new();
    for _ in 0..10 {
        test_string.push('a');
        test_string.push(zero_width_space);
    }

    // Count the number of characters (not bytes)
    let char_count = test_string.chars().count();

    // Count invisible characters
    let mut invis_chars_found = 0.0;
    for char in test_string.chars() {
        if INVISIBLE_CHARS
            .iter()
            .any(|invis_chars| *invis_chars == char)
        {
            invis_chars_found += 1.0;
        }
    }

    // Calculate percentage based on character count, not byte length
    let invis_char_percentage = invis_chars_found / char_count as f64;

    // Should be 50%
    assert_eq!(invis_char_percentage, 0.5);
}

/// Test with a string that has no invisible characters except spaces
/// Note: Spaces are considered invisible characters in our implementation
#[test]
fn test_no_invisible_characters() {
    // This string has no invisible characters except spaces
    let test_string = "This is a normal string with no invisible characters.";

    // Count invisible characters
    let mut invis_chars_found = 0.0;
    for char in test_string.chars() {
        if INVISIBLE_CHARS
            .iter()
            .any(|invis_chars| *invis_chars == char)
        {
            invis_chars_found += 1.0;
        }
    }

    // Calculate percentage based on character count, not byte length
    let char_count = test_string.chars().count();
    let invis_char_percentage = invis_chars_found / char_count as f64;

    // Count spaces
    let space_count = test_string.chars().filter(|c| *c == ' ').count() as f64;
    let expected_percentage = space_count / char_count as f64;

    // The invisible characters should be exactly the spaces
    assert_eq!(invis_char_percentage, expected_percentage);

    // Verify that spaces are indeed counted as invisible
    assert!(INVISIBLE_CHARS.contains(&' '));
}

/// Test with a string that has spaces (which are considered invisible)
#[test]
fn test_spaces_as_invisible_characters() {
    let test_string = "This string has spaces.";

    // Count invisible characters
    let mut invis_chars_found = 0.0;
    for char in test_string.chars() {
        if INVISIBLE_CHARS
            .iter()
            .any(|invis_chars| *invis_chars == char)
        {
            invis_chars_found += 1.0;
        }
    }

    // Calculate percentage - should be the number of spaces divided by the total length
    let space_count = test_string.chars().filter(|c| *c == ' ').count() as f64;
    let expected_percentage = space_count / test_string.len() as f64;
    let invis_char_percentage = invis_chars_found / test_string.len() as f64;

    assert_eq!(invis_char_percentage, expected_percentage);
}

/// A rejected text may be anything, a command for the terminal too
#[test]
fn control_characters_are_written_out() {
    assert_eq!(
        without_controls("the\x1b[2J end\r\nof \u{9b}it\u{7f}"),
        "the\\u{1b}[2J end\\u{d}\nof \\u{9b}it\\u{7f}"
    );
    assert_eq!(without_controls("caf\u{e9} \u{2615}"), "caf\u{e9} \u{2615}");
}
