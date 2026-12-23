//! Undoes the Burrows–Wheeler transform (BWT), the reordering that bzip2 compresses with.
//!
//! The transform sorts every rotation of the text and keeps the last character of each. For
//! `banana$`, where `$` marks the end:
//!
//! ```text
//! $banana
//! a$banan
//! ana$ban
//! anana$b
//! banana$
//! na$bana
//! nana$ba
//! ```
//!
//! gives `annb$aa`. Sorting those characters gives the first column of the table back, and so
//! which character follows which. All rotations of a text have the same transform, so
//! something has to tell where the text starts. In this order, the decoder reads:
//! 1. `nnbaaa, 3`, the transform of `banana` and its row in the table, counted from 0, or from
//!    1 as dCode does. `('nnbaaa', 3)`, as Python prints it, works too.
//! 2. An end marker, one of [`MARKERS`]. It can be sorted by its character code, or before or
//!    after everything else.
//! 3. Neither. Then the text has to be English, and starts where the last word and the first
//!    one, a full stop or a capital say so (see [`seam_score`]). Without spaces that is mostly
//!    a guess, and the answer can be a rotation of the text (`WORLDHELLO`).
//!
//! What tells a transform from other text is that following the characters has to lead through
//! all of them before it is back at the first. In other text of `n` characters it does that
//! once in `n` times.
//!
//! See <https://en.wikipedia.org/wiki/Burrows%E2%80%93Wheeler_transform> and
//! <https://www.dcode.fr/burrows-wheeler-transform>.

use super::crack_results::CrackResult;
use super::interface::{Crack, Decoder};
use super::redefence_decoder::{ciphertext, is_made_of_words};
use super::route_transposition_decoder::word_coverage;
use crate::checkers::checker_result::CheckResult;
use crate::checkers::lemmeknow_checker::is_marked_ctf_flag;
use crate::checkers::CheckerTypes;
use crate::storage::ngrams::{is_short_word, quadgram_score, quadgram_score_and_letters};
use gibberish_or_not::{is_word, Sensitivity};
use log::{debug, trace};
use std::iter;

/// The characters that mark the end of the text: the usual `$`, `|` and `#`, NUL, and ETX (end
/// of text). One of them has to occur exactly once.
const MARKERS: [char; 5] = ['$', '|', '#', '\0', '\x03'];

/// What Wikipedia's examples put before the text, besides the marker at its end: `^` or STX
/// (start of text).
const START_MARKERS: [char; 2] = ['^', '\x02'];

/// What a transform can end in and easily loses when it is copied. The spaces before the words
/// that start with the last letters of the alphabet are at its end, so one in three English
/// sentences has a transform that ends in spaces.
const LOST_ENDS: [&str; 5] = [" ", "\n", "  ", "   ", "    "];

/// Fewest characters in a transform: three, the least the search looks at, and a marker.
const MIN_CHARS: usize = 4;

/// Most bytes in a transform.
const MAX_BYTES: usize = 100_000;

/// How many characters on each side of the start [`seam_score`] looks at.
const SEAM_CHARS: usize = 20;

/// How much likelier (log10) it is that a marker was sorted by its character code than that it
/// was sorted before or after everything else.
const CHARACTER_CODE_BONUS: f64 = 1.0;

/// The Burrows–Wheeler transform decoder. Call:
/// `let decoder = Decoder::<BurrowsWheelerDecoder>::new()` to create one,
/// and `decoder.crack(text, &checker)` to undo the transform of `text`.
/// ```
/// use ciphey::checkers::{athena::Athena, checker_type::{Check, Checker}, CheckerTypes};
/// use ciphey::decoders::burrows_wheeler_decoder::BurrowsWheelerDecoder;
/// use ciphey::decoders::interface::{Crack, Decoder};
///
/// let decoder = Decoder::<BurrowsWheelerDecoder>::new();
/// let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
///
/// let result = decoder.crack("odlh$rellwo ", &checker);
/// assert!(result.success);
/// assert_eq!(result.unencrypted_text.unwrap()[0], "hello world");
/// assert_eq!(result.key.unwrap(), "marker='$'");
/// ```
pub struct BurrowsWheelerDecoder;

impl Crack for Decoder<BurrowsWheelerDecoder> {
    fn new() -> Decoder<BurrowsWheelerDecoder> {
        Decoder {
            name: "Burrows-Wheeler Transform",
            description: "The Burrows-Wheeler transform (BWT) sorts all rotations of a text and keeps the last character of each, which puts equal characters next to each other. bzip2 uses it. Reads transforms with an end marker ($, |, #, NUL or ETX) or a row number after them, and those of English text without either.",
            link: "https://en.wikipedia.org/wiki/Burrows%E2%80%93Wheeler_transform",
            tags: vec!["burrows_wheeler", "transposition", "decoder"],
            popularity: 0.3,
            phantom: std::marker::PhantomData,
        }
    }

    /// On success the plaintext is the only element of `unencrypted_text`, and `key` is
    /// `marker='$'` or `index=3`, the row of the plaintext in the table, counted from 0.
    /// Otherwise `unencrypted_text` has what a marker or a row number in `text` leads to.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying the Burrows-Wheeler transform with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());
        if text.len() > MAX_BYTES {
            return results;
        }
        let text = text.trim_end_matches(['\r', '\n']);
        let checker = checker.with_sensitivity(Sensitivity::Low);
        let markers: Vec<char> = MARKERS
            .into_iter()
            .filter(|&marker| text.matches(marker).take(2).count() == 1)
            .collect();

        let mut readings = with_index(text);
        readings.extend(markers.iter().flat_map(|&marker| with_marker(text, marker)));
        let found = first_accepted(readings.iter().cloned(), &checker)
            .or_else(|| {
                let ends = markers
                    .iter()
                    .flat_map(|&marker| LOST_ENDS.map(|end| (marker, end)));
                let readings =
                    ends.flat_map(|(marker, end)| with_marker(&format!("{text}{end}"), marker));
                first_accepted(readings, &checker)
            })
            .or_else(|| first_accepted(without_start(text), &checker));

        if let Some((reading, check)) = found {
            debug!(
                "Burrows-Wheeler transform with {}: {}",
                reading.key, reading.text
            );
            results.update_checker(&check);
            results.unencrypted_text = Some(vec![reading.text]);
            results.key = Some(reading.key);
        } else if !readings.is_empty() {
            let texts = readings.into_iter().map(|reading| reading.text);
            results.unencrypted_text = Some(texts.collect());
        }
        results
    }

    /// Gets all tags for this decoder
    fn get_tags(&self) -> &Vec<&str> {
        &self.tags
    }
    /// Gets the name for the current decoder
    fn get_name(&self) -> &str {
        self.name
    }
    /// Gets the popularity for the current decoder
    fn get_popularity(&self) -> f32 {
        self.popularity
    }
    /// Gets the description for the current decoder
    fn get_description(&self) -> &str {
        self.description
    }
    /// Gets the link for the current decoder
    fn get_link(&self) -> &str {
        self.link
    }
}

/// A text that has the given transform.
#[derive(Debug, Clone, PartialEq)]
struct Reading {
    /// What told where the text starts: `marker='$'` or `index=3`.
    key: String,
    /// The text.
    text: String,
}

/// The first of `readings` that the checker accepts, with what it said.
fn first_accepted(
    readings: impl IntoIterator<Item = Reading>,
    checker: &CheckerTypes,
) -> Option<(Reading, CheckResult)> {
    readings
        .into_iter()
        .map(|reading| {
            let check = checker.check(&reading.text);
            (reading, check)
        })
        .find(|(_, check)| check.is_identified)
}

/// Reads a transform with the row of the text after it, counted from 0 or from 1. The row that
/// starts and ends like a text comes first.
fn with_index(text: &str) -> Vec<Reading> {
    let Some((column, index)) = split_index(text) else {
        return Vec::new();
    };
    let column: Vec<char> = column.chars().collect();
    let rows = sorted_rows(&column);
    let mut readings: Vec<(f64, Reading)> = [Some(index), index.checked_sub(1)]
        .into_iter()
        .flatten()
        .filter(|&row| row < column.len())
        .filter_map(|row| {
            let rotation = rotation(&column, &rows, row)?;
            let key = format!("index={row}");
            let text = rotation.iter().collect();
            Some((seam_score(&rotation, 0), Reading { key, text }))
        })
        .collect();
    readings.sort_by(|a, b| b.0.total_cmp(&a.0));
    readings.into_iter().map(|(_, reading)| reading).collect()
}

/// Splits `nnbaaa, 3` or `('nnbaaa', 3)` into the transform and the number.
fn split_index(text: &str) -> Option<(&str, usize)> {
    let tuple = text
        .strip_prefix('(')
        .and_then(|text| text.strip_suffix(')'));
    let (column, index) = tuple.unwrap_or(text).rsplit_once(',')?;
    let index = index.trim_start().parse().ok()?;
    let quoted = ['\'', '"']
        .into_iter()
        .find_map(|quote| column.strip_prefix(quote)?.strip_suffix(quote));
    Some((quoted.unwrap_or(column), index))
}

/// Reads a transform of a text that ends in `marker`, which occurs once in `text`. The marker
/// can be sorted by its character code, first or last. In text with spaces two of those can
/// work, and the wrong one shuffles the words, so the better English comes first.
///
/// Texts that start or end with a space are left out. The marker is part of the text then, as
/// in `it costs $5`.
fn with_marker(text: &str, marker: char) -> Vec<Reading> {
    let column: Vec<char> = text.chars().collect();
    let mut rows = sorted_rows(&column);
    let Some(by_code) = rows.iter().position(|&row| column[row] == marker) else {
        return Vec::new();
    };
    let marker_row = rows.remove(by_code);
    let mut readings: Vec<(f64, Reading)> = Vec::new();
    for place in [by_code, 0, rows.len()] {
        rows.insert(place, marker_row);
        let rotation = rotation(&column, &rows, marker_row);
        rows.remove(place);
        // The rotation that ends in the marker
        let Some((_, mut text)) = rotation.as_deref().and_then(<[char]>::split_last) else {
            continue;
        };
        if START_MARKERS.contains(&text[0]) {
            text = &text[1..];
        }
        if text[0] == ' ' || text.ends_with(&[' ']) {
            continue;
        }
        let bonus = if place == by_code {
            CHARACTER_CODE_BONUS
        } else {
            0.0
        };
        // `echo text | bwt` leaves a line break at the end
        let score = english_score(text.strip_suffix(&['\n']).unwrap_or(text)) + bonus;
        let reading = Reading {
            key: format!("marker={marker:?}"),
            text: text.iter().collect(),
        };
        if readings.iter().all(|(_, other)| *other != reading) {
            readings.push((score, reading));
        }
    }
    readings.sort_by(|a, b| b.0.total_cmp(&a.0));
    readings.into_iter().map(|(_, reading)| reading).collect()
}

/// Reads a transform of an English text or CTF flag that has nothing to tell where the text
/// starts, as it is and with each of [`LOST_ENDS`]. The first checks are those of the
/// transposition ciphers (see [`ciphertext`]).
fn without_start(text: &str) -> impl Iterator<Item = Reading> {
    ciphertext(text)
        .into_iter()
        .flat_map(|column| {
            iter::once("").chain(LOST_ENDS).filter_map(move |end| {
                let column: Vec<char> = column.iter().copied().chain(end.chars()).collect();
                best_rotation(&column)
            })
        })
        .filter(|reading| is_marked_ctf_flag(&reading.text) || is_made_of_words(&reading.text))
}

/// The rotation of the text that starts and ends most like a text, or `None` if `column` isn't
/// a transform.
fn best_rotation(column: &[char]) -> Option<Reading> {
    let rows = sorted_rows(column);
    let mut text = rotation(column, &rows, 0)?;
    let scores: Vec<f64> = (0..text.len())
        .map(|start| seam_score(&text, start))
        .collect();
    let start = (0..text.len()).max_by(|&a, &b| scores[a].total_cmp(&scores[b]).then(b.cmp(&a)))?;
    let row = (0..start).fold(0, |row, _| rows[row]);
    text.rotate_left(start);
    Some(Reading {
        key: format!("index={row}"),
        text: text.into_iter().collect(),
    })
}

/// The rows of the table in the order of the last characters in them, `column`. Row `i` of the
/// table without its first character is the start of row `sorted_rows[i]`.
fn sorted_rows(column: &[char]) -> Vec<usize> {
    let mut rows: Vec<usize> = (0..column.len()).collect();
    rows.sort_by_key(|&row| column[row]);
    rows
}

/// Row `start` of the table: the rotation of the text that is in it. `None` if following the
/// characters leads back to that row before all of them are used, so `column` isn't the last
/// column of a table, or if there are fewer than [`MIN_CHARS`].
fn rotation(column: &[char], rows: &[usize], start: usize) -> Option<Vec<char>> {
    if column.len() < MIN_CHARS {
        return None;
    }
    let mut text = Vec::with_capacity(column.len());
    let mut row = start;
    loop {
        row = rows[row];
        text.push(column[row]);
        if row == start {
            break;
        }
    }
    (text.len() == column.len()).then_some(text)
}

/// How much `text` reads like a whole English text: the log10 probability of its letter
/// quadgrams, and the [`seam_score`] of its start.
fn english_score(text: &[char]) -> f64 {
    let (score, letters) = quadgram_score_and_letters(&text.iter().collect::<String>());
    score.map_or(0.0, |score| score * (letters - 3) as f64) + 2.0 * seam_score(text, 0)
}

/// How likely it is that a text starts at `start` and ends right before it, going round.
///
/// A full stop before it counts most, then a capital after it. In text with spaces, a word that
/// becomes two words when it is split there is the last one and the first one of the text
/// (`hello worldhello world`). In text without, words have to fit on both sides. The letter
/// quadgrams across the seam settle ties: the rarer, the better.
fn seam_score(text: &[char], start: usize) -> f64 {
    let len = text.len();
    let (last, first) = (text[(start + len - 1) % len], text[start]);
    if last.is_whitespace() || first.is_whitespace() {
        return -10.0;
    }
    let side = len.min(SEAM_CHARS);
    let around: Vec<char> = (start + len - side..start + len + side)
        .map(|position| text[position % len])
        .collect();
    let (before, after) = around.split_at(side);
    let word_before: String = before
        .rsplit(|c| c.is_whitespace())
        .next()
        .into_iter()
        .flatten()
        .collect();
    let word_after: String = after
        .split(|c| c.is_whitespace())
        .next()
        .into_iter()
        .flatten()
        .collect();

    let mut score = if around.iter().any(|c| c.is_whitespace()) {
        let words = [&word_before, &word_after].map(|word| f64::from(u8::from(is_known(word))));
        let joined = is_known(&format!("{word_before}{word_after}"));
        words[0] + words[1] - f64::from(u8::from(joined))
    } else {
        word_coverage(&word_before) + word_coverage(&word_after)
    };
    let ends_a_text = |c| ".!?\"}".contains(c);
    if ends_a_text(last) && !ends_a_text(first) {
        score += 3.0;
    }
    if first.is_uppercase() && !last.is_uppercase() {
        score += 2.0;
    }
    let across: String = around[side.saturating_sub(3)..].iter().take(6).collect();
    score - quadgram_score(&across).unwrap_or(-6.0) / 50.0
}

/// Whether `word` is an English word, not counting what is around its letters.
fn is_known(word: &str) -> bool {
    let word = word
        .trim_matches(|c: char| !c.is_alphabetic())
        .to_lowercase();
    if word.chars().count() <= 3 {
        is_short_word(&word)
    } else {
        is_word(&word)
    }
}

#[cfg(test)]
mod tests {
    use super::MAX_BYTES;
    use crate::decoders::{burrows_wheeler, DECODER_MAP};
    use crate::filtration_system::get_decoder_by_name;

    const FOX: &str = "The quick brown fox jumps over the lazy dog";

    /// The transform of `text`, with the characters sorted by `code`, and the row of `text`.
    fn transform(text: &str, code: impl Fn(char) -> u32) -> (String, usize) {
        let chars: Vec<char> = text.chars().collect();
        let mut starts: Vec<usize> = (0..chars.len()).collect();
        starts.sort_by_key(|&start| -> Vec<u32> {
            let rotation = chars[start..].iter().chain(&chars[..start]);
            rotation.map(|&c| code(c)).collect()
        });
        let column = starts
            .iter()
            .map(|&start| chars[(start + chars.len() - 1) % chars.len()])
            .collect();
        (column, starts.iter().position(|&start| start == 0).unwrap())
    }

    /// The transform of `text`, sorted by the character codes.
    fn by_code(text: &str) -> String {
        transform(text, u32::from).0
    }

    /// Asserts that `transform` decodes to `plaintext` with `key`.
    #[track_caller]
    fn assert_decodes(transform: &str, plaintext: &str, key: &str) {
        let decoded = burrows_wheeler(transform);
        let found = decoded.plaintext();
        let found = found.unwrap_or_else(|| panic!("{transform:?} wasn't decoded"));
        assert_eq!(found.text, plaintext);
        assert_eq!(found.key.as_deref(), Some(key));
    }

    /// Asserts that `text` is one of the candidates for `transform`.
    #[track_caller]
    fn assert_reads(transform: &str, text: &str) {
        let candidates = burrows_wheeler(transform).candidates;
        assert!(
            candidates.iter().any(|candidate| candidate.text == text),
            "{candidates:?}"
        );
    }

    #[test]
    fn decodes_the_issue_example() {
        assert_eq!(by_code("hello world$"), "odlh$rellwo ");
        assert_decodes("odlh$rellwo ", "hello world", "marker='$'");
        assert_decodes("odlh$rellwo \n", "hello world", "marker='$'");
        // Its last space is lost
        assert_decodes("odlh$rellwo", "hello world", "marker='$'");
    }

    #[test]
    fn reads_the_examples_of_the_references() {
        // Wikipedia: `$` sorted last in the table, by its code in the Python
        for transform in ["BNN^AA$A", "ANNB^AA$", "\x03ANNB\x02AA"] {
            assert_reads(transform, "BANANA");
        }
        assert_reads(
            "TEXYDST.E.IXIXIXXSSMPPS.B..E.S.EUSFXDIIOIIIT, 29",
            "SIX.MIXED.PIXIES.SIFT.SIXTY.PIXIE.DUST.BOXES",
        );
        // dCode, which counts the rows from 1
        assert_reads("EODC, 1", "CODE");
        assert_reads("EEODDC, 2", "DECODE");
        // The paper by Burrows and Wheeler
        assert_reads("caraab, 1", "abraca");
        // The paper on the FM-index
        assert_reads("ipssm#pissii", "mississippi");
    }

    #[test]
    fn decodes_every_marker_in_every_place() {
        for marker in ['$', '|', '#', '\0', '\x03'] {
            let text = format!("{FOX}{marker}");
            let key = format!("marker={marker:?}");
            assert_decodes(&by_code(&text), FOX, &key);
            for place in [0, u32::MAX] {
                let code = |c| if c == marker { place } else { u32::from(c) + 1 };
                assert_decodes(&transform(&text, code).0, FOX, &key);
            }
        }
        assert_decodes(
            &by_code("\x02hello world\x03"),
            "hello world",
            "marker='\\u{3}'",
        );
        assert_decodes(&by_code("^hello world|"), "hello world", "marker='|'");
        assert_decodes(&by_code("hello world\n$"), "hello world\n", "marker='$'");
    }

    #[test]
    fn decodes_with_the_row_number() {
        let (column, row) = transform(FOX, u32::from);
        let key = format!("index={row}");
        for text in [
            format!("{column}, {row}"),
            format!("{column},{}", row + 1),
            format!("('{column}', {row})"),
            format!("(\"{column}\", {row})"),
        ] {
            assert_decodes(&text, FOX, &key);
        }
        assert!(burrows_wheeler(&format!("{column}, 99")).is_empty());
    }

    #[test]
    fn finds_the_start_of_english() {
        for text in [
            FOX,
            "hello world",
            "Meet me at the old lighthouse after midnight. Bring the map.",
            "the café opens at nine and closes late",
            "You owe me $5 for the coffee this morning",
            "this is the first line\nand then there is the second one",
            "picoCTF{sorted_rotations_are_reversible}",
        ] {
            let (column, row) = transform(text, u32::from);
            assert_decodes(&column, text, &format!("index={row}"));
            assert_decodes(column.trim_end(), text, &format!("index={row}"));
        }
        // Without spaces it is a guess
        let decoded = burrows_wheeler(&by_code("WEAREDISCOVEREDFLEEATONCE"));
        let text = &decoded.plaintext().unwrap().text;
        assert!("WEAREDISCOVEREDFLEEATONCE".repeat(2).contains(text));
        assert_eq!(text.len(), 25);
    }

    #[test]
    fn hands_on_what_is_encoded_inside() {
        let base64 = "VGhlIHF1aWNrIGJyb3duIGZveCBqdW1wcyBvdmVyIHRoZSBsYXp5IGRvZw==";
        let decoded = burrows_wheeler(&by_code(&format!("{base64}$")));
        assert!(decoded.plaintext().is_none());
        assert_eq!(decoded.candidates.len(), 1);
        assert_eq!(decoded.candidates[0].text, base64);
    }

    #[test]
    fn rejects_text_that_is_not_a_transform() {
        let changed = by_code(&format!("{FOX}$")).replacen("ky", "yk", 1);
        let too_long = by_code("hello world$").repeat(MAX_BYTES / 12 + 1);
        for text in [
            "",
            "$",
            "$$$$",
            "a$b",
            ", 3",
            "😂",
            "hello world",
            FOX,
            "It costs $5 to get in, and the show starts at 10.",
            "Meet me at the old lighthouse, 10",
            "104, 101, 108, 108, 111",
            // The pangram backwards, in Base64 and in hex
            "god yzal eht revo spmuj xof nworb kciuq ehT",
            "VGhlIHF1aWNrIGJyb3duIGZveCBqdW1wcyBvdmVyIHRoZSBsYXp5IGRvZw==",
            "54686520717569636b2062726f776e20666f78",
            &changed,
            &too_long,
        ] {
            assert!(burrows_wheeler(text).is_empty(), "{text:?}");
        }
    }

    #[test]
    fn is_registered() {
        let name = "Burrows-Wheeler Transform";
        assert_eq!(get_decoder_by_name(name).components.len(), 1);
        assert!(DECODER_MAP.contains_key(name));
    }
}
