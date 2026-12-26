//! What a crib and an outer layer say, and what they don't.
//!
//! A crib of a few letters is in one of the many texts that a search makes of any input, so a match
//! alone is no answer. And a text can have an outer layer that is certainly right, while nobody can
//! read what is inside.
//!
//! A search sets the config every check reads while it runs, so the checks are one test, run in order.
//! The answers are read as JSON, as a caller of `ciphey --json` or the MCP server does.

use std::time::Duration;

use ciphey::agent::identify::identify;
use ciphey::search::{Search, SearchOptions};
use serde_json::Value;

/// 224 capital letters and digits, encoded with Base85 and reversed. Somebody posted it on Discord.
/// What the letters say isn't known.
const DISCORD: &str = include_str!("data/reversed_base85.txt");

/// The 224 characters.
const DISCORD_INSIDE: &str = include_str!("data/reversed_base85_inside.txt");

/// The digits of Base85 (RFC 1924).
const BASE85: &[u8; 85] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";

/// Of 124 characters, the last group whole.
const SENTENCE: &str = "The fishermen came back to the harbour before the storm, and nobody asked \
                        them what they had seen behind the old lighthouse...";

/// `text` in Base85.
fn base85(text: &str) -> String {
    let mut encoded = Vec::new();
    for group in text.as_bytes().chunks(4) {
        let mut bytes = [0; 4];
        bytes[..group.len()].copy_from_slice(group);
        let value = u32::from_be_bytes(bytes);
        let digits = (0..5).rev().map(|place| value / 85u32.pow(place) % 85);
        let digits = digits.map(|digit| BASE85[digit as usize]);
        encoded.extend(digits.take(group.len() + 1));
    }
    String::from_utf8(encoded).unwrap()
}

fn reversed(text: &str) -> String {
    text.chars().rev().collect()
}

/// `text` with every letter `shift` further.
fn caesar(text: &str, shift: u8) -> String {
    let moved = |c: char| match c {
        'a'..='z' => char::from((c as u8 - b'a' + shift) % 26 + b'a'),
        'A'..='Z' => char::from((c as u8 - b'A' + shift) % 26 + b'A'),
        _ => c,
    };
    text.chars().map(moved).collect()
}

/// Texts of `alphabet` that say nothing, the same ones each time.
struct Random(u64);

impl Random {
    fn text(&mut self, alphabet: &[u8], length: usize) -> String {
        let mut next = || {
            // xorshift64
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            char::from(alphabet[(self.0 >> 20) as usize % alphabet.len()])
        };
        (0..length).map(|_| next()).collect()
    }
}

/// The answer to `input`, with a `crib` unless it is empty.
fn answer(input: &str, crib: &str, seconds: u64) -> Value {
    let mut options = SearchOptions::default().timeout(Duration::from_secs(seconds));
    if !crib.is_empty() {
        options = options.regex(crib).unwrap();
    }
    let answer = Search::new(input, options).unwrap().into_answer();
    serde_json::to_value(answer).unwrap()
}

#[test]
fn cribs_and_outer_layers() {
    let _ = ciphey::storage::database::DB_PATH.set(None);
    a_short_crib_makes_no_answer_of_the_discord_text();
    a_short_crib_makes_no_answer_of_random_text();
    short_cribs_still_find_what_can_be_read();
    rare_cribs_find_what_nobody_can_read();
    outer_layers_are_told_without_a_plaintext();
    lost_characters_are_put_back();
}

fn a_short_crib_makes_no_answer_of_the_discord_text() {
    for crib in ["(?i)map", "(?i)the", "(?i)flag"] {
        let answer = answer(DISCORD, crib, 8);
        assert_ne!(answer["status"], "decoded", "{crib}: {answer}");
        assert_eq!(answer["outer_layers"]["text"], DISCORD_INSIDE, "{crib}");

        // The match is shown as a rejected one
        let first = &answer["near_misses"][0];
        assert_eq!(first["matches_crib"], true, "{answer}");
        let text = first["text"].as_str().unwrap();
        assert!(regex::Regex::new(crib).unwrap().is_match(text), "{text}");
        let why = first["rejected_because"].as_str().unwrap();
        assert!(why.contains("the crib is all that speaks for it"), "{why}");
    }
}

fn a_short_crib_makes_no_answer_of_random_text() {
    // Vigenere finds a key of 24 letters that makes English words of this, `the` three times
    let input = "DOANHWGVSNGHNKMRQYNAPVRXXSZIHYWOOTEJWXOKUYVLXRCDNMQPLFJGRXQTHBZZVJHPSHKWWHKXLPOJ";
    let answer = answer(input, "(?i)the", 3);
    assert_ne!(answer["status"], "decoded", "{answer}");

    let mut random = Random(0x5EED);
    let letters_and_digits: Vec<u8> = (b'0'..=b'z').filter(u8::is_ascii_alphanumeric).collect();
    let capitals: Vec<u8> = (b'A'..=b'Z').collect();
    let cribs = ["(?i)the", "(?i)flag", "(?i)and"];
    for alphabet in [&BASE85[..], &letters_and_digits, &capitals] {
        for (length, crib) in [80, 280, 600].into_iter().zip(cribs) {
            let input = random.text(alphabet, length);
            if regex::Regex::new(crib).unwrap().is_match(&input) {
                continue;
            }
            let answer = self::answer(&input, crib, 3);
            assert_ne!(answer["status"], "decoded", "{crib} in {input}: {answer}");
        }
    }
}

fn short_cribs_still_find_what_can_be_read() {
    for crib in ["(?i)the", "(?i)and", "(?i)had"] {
        for input in [
            caesar(SENTENCE, 7),
            reversed(&base85(SENTENCE)),
            reversed(&caesar(SENTENCE, 19)),
        ] {
            let answer = answer(&input, crib, 60);
            assert_eq!(answer["plaintext"], SENTENCE, "{crib} in {input}");
            assert_eq!(answer.get("only_crib"), None, "{crib} in {input}");
            assert!(answer["confidence"].as_f64().unwrap() > 0.8, "{answer}");
        }
    }
}

fn rare_cribs_find_what_nobody_can_read() {
    let flag = "AXO-{9f1c0b7de25a4483}";
    let german = "Der Schatz liegt hinter dem dritten Stein neben der Mauer.";
    let finnish = "Tapaamme huomenna vanhassa satamassa kello kahdeksan.";
    for (plaintext, crib) in [
        (flag, r"^AXO-\{"),
        (flag, r"^AXO-\{[0-9a-f]{16}\}$"),
        (german, "(?i)schatz"),
        (german, "^Der Schatz"),
        (finnish, "satamassa"),
        (finnish, "^Tapaamme"),
    ] {
        for input in [caesar(plaintext, 5), reversed(&base85(plaintext))] {
            let answer = answer(&input, crib, 60);
            assert_eq!(answer["plaintext"], plaintext, "{crib} in {input}");
        }
    }
}

fn outer_layers_are_told_without_a_plaintext() {
    let answer = answer(DISCORD, "", 10);
    assert_ne!(answer["status"], "decoded", "{answer}");
    let layers = &answer["outer_layers"];
    assert_eq!(layers["text"], DISCORD_INSIDE);
    let decoders = layers["path"].as_array().unwrap().iter();
    let decoders: Vec<&str> = decoders
        .map(|step| step["decoder"].as_str().unwrap())
        .collect();
    assert_eq!(decoders, ["Reverse", "Base85"]);

    let guesses = serde_json::to_value(identify(DISCORD)).unwrap();
    assert_eq!(
        guesses["guesses"][0]["name"], "Base85, reversed",
        "{guesses}"
    );

    // One letter many times has none (#1319), whatever its decodings look like
    for (letter, crib) in [("T", "(?i)the"), ("T", ""), ("a", "(?i)the")] {
        let answer = self::answer(&letter.repeat(280), crib, 5);
        assert_eq!(answer.get("outer_layers"), None, "{letter}: {answer}");
    }

    // Random characters have none
    let random = Random(0xABCDEF).text(BASE85, 280);
    let guesses = serde_json::to_value(identify(&random)).unwrap();
    assert!(!guesses.to_string().contains("reversed"), "{guesses}");
    let nothing = self::answer(&random, "", 5);
    assert_eq!(nothing.get("outer_layers"), None, "{nothing}");
}

fn lost_characters_are_put_back() {
    let whole = reversed(&base85(SENTENCE));
    let eaten: Vec<usize> = whole
        .char_indices()
        .filter(|(_, c)| "*_~|`".contains(*c))
        .map(|(index, _)| index)
        .collect();
    assert!(eaten.len() >= 6, "{whole}");
    for count in [1, 2, 6] {
        // Spread over the text
        let lost: Vec<usize> = (0..count).map(|n| eaten[n * eaten.len() / count]).collect();
        let kept = whole
            .char_indices()
            .filter(|(index, _)| !lost.contains(index));
        let input: String = kept.map(|(_, c)| c).collect();
        let answer = answer(&input, "", 60);
        assert_eq!(answer["plaintext"], SENTENCE, "{count} lost: {answer}");
        let key = answer["path"][1]["key"].as_str().unwrap();
        assert_eq!(key.matches(" at ").count(), count, "{key}");
    }
    // The Discord text as the chat shows it
    let input: String = DISCORD.chars().filter(|c| !"*`".contains(*c)).collect();
    let answer = answer(&input, "", 10);
    assert_eq!(answer["outer_layers"]["text"], DISCORD_INSIDE, "{answer}");
}
