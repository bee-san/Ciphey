//! Base85 that lost characters to the formatting of a chat.
//!
//! `**`, `__`, `~~`, `||` and backticks are formatting on Discord and other chats, which don't show
//! them, so Base85 that somebody copied from a message lacks some of its characters. Every group of
//! five after a missing one is off by one, and nothing comes out.
//!
//! [`repair`] cuts the text into groups again, by dynamic programming. A group is five characters, or
//! four or three and the ones that it lost. What decides is how much likelier the bytes are in this
//! text than by chance, going by the groups that are whole, less what each repair costs.

use super::{decode_base85, digit_value};
use crate::checkers::english::is_word;
use crate::decoders::evidence::evidence;

/// The characters that chats take for formatting. The alphabet has no backslash.
const LOST: &[u8] = b"*_~|`";

/// So many whole groups in a row have to be text, or nothing is tried. In random characters one in
/// six million places has them.
const WHOLE_IN_A_ROW: usize = 4;

/// Longer texts aren't repaired: it takes time.
const MOST_CHARACTERS: usize = 4_000;

/// What one missing character in a group costs, as a power of ten: 25 ways to put one back, and few
/// groups lack any.
const COST_OF_ONE: f64 = 2.7;

/// The same for two: 250 ways.
const COST_OF_TWO: f64 = 5.0;

/// At most one in this many groups may have been repaired, or one of them all.
const GROUPS_PER_REPAIR: usize = 3;

/// How much likelier the bytes have to be than chance, as a power of ten.
const LEAST: f64 = 12.0;

/// With less [`evidence`] the text isn't English, and its letters say nothing about each other.
const ENGLISH: f64 = 3.0;

/// What speaks against a reading for each of its words that isn't one, as a power of ten.
const UNKNOWN_WORD: f64 = 2.0;

/// A text whose missing characters are back.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Repaired {
    /// What it decodes to.
    pub(super) text: String,
    /// The missing characters, each with its place in the Base85, counted from 1.
    pub(super) lost: Vec<(usize, char)>,
}

impl Repaired {
    /// What was put back, as the key of the decoder.
    pub(super) fn key(&self) -> String {
        let lost: Vec<String> = self
            .lost
            .iter()
            .map(|(place, c)| format!("{c} at {place}"))
            .collect();
        format!("lost characters put back: {}", lost.join(", "))
    }
}

/// A group with its missing characters.
#[derive(Debug, Clone)]
struct Group {
    /// How many characters of the text it has.
    length: usize,
    /// The characters that were missing, with their places in the group.
    lost: Vec<(usize, u8)>,
    /// What it decodes to.
    bytes: Vec<u8>,
    /// What speaks for it, as a power of ten.
    score: f64,
}

/// The bytes of a `group`.
fn bytes_of(group: &[u8]) -> Option<Vec<u8>> {
    decode_base85(std::str::from_utf8(group).ok()?)
}

/// Whether text has this byte.
fn is_text(byte: u8) -> bool {
    byte.is_ascii_graphic() || matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

/// How much likelier each byte is than one in 256, as a power of ten.
struct Bytes([f64; 256]);

impl Bytes {
    /// Going by the groups of `text` that are whole. `None` if too few are.
    fn of(text: &[u8]) -> Option<Bytes> {
        let mut counts = [0.0; 256];
        let mut longest = 0;
        for offset in 0..5 {
            let mut row: Vec<u8> = Vec::new();
            for group in text[offset.min(text.len())..].chunks(5) {
                let bytes = bytes_of(group)
                    .filter(|bytes| group.len() == 5 && bytes.iter().copied().all(is_text));
                match bytes {
                    Some(bytes) => row.extend(bytes),
                    None => {
                        longest = longest.max(row.len() / 4);
                        if row.len() / 4 < WHOLE_IN_A_ROW - 1 {
                            row.clear();
                        }
                        row.drain(..).for_each(|b| counts[usize::from(b)] += 1.0);
                    }
                }
            }
            longest = longest.max(row.len() / 4);
            if row.len() / 4 >= WHOLE_IN_A_ROW - 1 {
                row.drain(..).for_each(|b| counts[usize::from(b)] += 1.0);
            }
        }
        if longest < WHOLE_IN_A_ROW {
            return None;
        }
        // Characters of a kind that the text has are likelier than others
        let kind = |byte: u8| match byte {
            b'a'..=b'z' => (0, 26.0),
            b'A'..=b'Z' => (1, 26.0),
            b'0'..=b'9' => (2, 10.0),
            b' ' => (3, 1.0),
            b'\t' | b'\r' | b'\n' => (5, 3.0),
            _ => (4, 32.0),
        };
        let total: f64 = counts.iter().sum();
        let mut kinds = [0.0; 6];
        for byte in (0..=255).filter(|&byte| is_text(byte)) {
            kinds[kind(byte).0] += counts[usize::from(byte)];
        }
        Some(Bytes(std::array::from_fn(|byte| {
            let byte = byte as u8;
            if !is_text(byte) {
                return f64::NEG_INFINITY;
            }
            let (index, size) = kind(byte);
            let unseen = if index == 5 { 0.05 } else { 0.5 };
            let usual = (kinds[index] + unseen) / (total + 2.55) / size;
            let share = (counts[usize::from(byte)] + 10.0 * usual) / (total + 10.0);
            (256.0 * share).log10()
        })))
    }

    /// What speaks for `bytes`.
    fn score(&self, bytes: &[u8]) -> f64 {
        bytes.iter().map(|&byte| self.0[usize::from(byte)]).sum()
    }
}

/// Every group that has `lost` more characters than `present`, and is text.
fn repairs(present: &[u8], lost: usize, bytes: &Bytes, found: &mut Vec<Group>) {
    /// Puts `lost` characters into `group` from place `from` on.
    fn put_back(
        group: &mut Vec<u8>,
        from: usize,
        lost: usize,
        put: &mut Vec<(usize, u8)>,
        found: &mut impl FnMut(&[u8], &[(usize, u8)]),
    ) {
        if lost == 0 {
            found(group, put);
            return;
        }
        for place in from..=group.len() {
            for &c in LOST {
                group.insert(place, c);
                put.push((place, c));
                put_back(group, place + 1, lost - 1, put, found);
                put.pop();
                group.remove(place);
            }
        }
    }
    let cost = match lost {
        0 => 0.0,
        1 => COST_OF_ONE,
        _ => COST_OF_TWO,
    };
    let mut keep = |group: &[u8], put: &[(usize, u8)]| {
        let Some(decoded) = bytes_of(group) else {
            return;
        };
        let score = bytes.score(&decoded) - cost;
        if score.is_finite() {
            found.push(Group {
                length: present.len(),
                lost: put.to_vec(),
                bytes: decoded,
                score,
            });
        }
    };
    put_back(&mut present.to_vec(), 0, lost, &mut Vec::new(), &mut keep);
}

/// The groups that `text` can start with. Only the last one is shorter than five characters.
fn first_groups(text: &[u8], bytes: &Bytes) -> Vec<Group> {
    let mut found = Vec::new();
    for lost in 0..=2 {
        if let Some(present) = text.get(..5 - lost) {
            repairs(present, lost, bytes, &mut found);
        }
    }
    if text.len() < 5 {
        for lost in 0..=1 {
            if (2..5).contains(&(text.len() + lost)) {
                repairs(text, lost, bytes, &mut found);
            }
        }
    }
    found
}

/// Puts back what `text`, Base85 with the RFC 1924 alphabet, lost. `None` if it lost nothing, or
/// if what comes out could be chance.
pub(super) fn repair(text: &str) -> Option<Repaired> {
    let text = text.as_bytes();
    if text.len() > MOST_CHARACTERS || !text.iter().all(|&byte| digit_value(byte).is_some()) {
        return None;
    }
    let bytes = Bytes::of(text)?;

    // The best way to cut what is left from each place on, last place first
    let mut best: Vec<Option<(f64, Group)>> = vec![None; text.len()];
    for start in (0..text.len()).rev() {
        let mut here: Option<(f64, Group)> = None;
        for group in first_groups(&text[start..], &bytes) {
            let rest = match best.get(start + group.length) {
                Some(Some((score, _))) => *score,
                Some(None) => continue,
                None => 0.0,
            };
            let score = group.score + rest;
            if here.as_ref().is_none_or(|(most, _)| score > *most) {
                here = Some((score, group));
            }
        }
        best[start] = here;
    }

    let (score, _) = best.first()?.as_ref()?;
    if *score < LEAST {
        return None;
    }
    let mut groups = Vec::new();
    let mut start = 0;
    while let Some(Some((_, group))) = best.get(start) {
        groups.push(group.clone());
        start += group.length;
    }
    choose_by_neighbours(text, &bytes, &mut groups);
    let repaired = groups.iter().filter(|group| !group.lost.is_empty()).count();
    if repaired == 0 || repaired > (groups.len() / GROUPS_PER_REPAIR).max(1) {
        return None;
    }

    let mut lost = Vec::new();
    let mut place = 1;
    for group in &groups {
        let put = group.lost.iter();
        lost.extend(put.map(|&(at, c)| (place + at, char::from(c))));
        place += group.length + group.lost.len();
    }
    let decoded = groups.iter().flat_map(|group| group.bytes.iter());
    Some(Repaired {
        text: decoded.map(|&byte| char::from(byte)).collect(),
        lost,
    })
}

/// Several characters may give text in the same place. In English the letters around it tell which.
fn choose_by_neighbours(text: &[u8], bytes: &Bytes, groups: &mut [Group]) {
    let whole: String = groups
        .iter()
        .flat_map(|group| group.bytes.iter().map(|&byte| char::from(byte)))
        .collect();
    if evidence(&whole) < ENGLISH {
        return;
    }
    let mut start = 0;
    for index in 0..groups.len() {
        let length = groups[index].length;
        // The last group may be short because it is the end, or because it lost something
        let is_tail = length < 5 && index + 1 == groups.len();
        if !groups[index].lost.is_empty() || is_tail {
            let before = &groups[index.saturating_sub(4)..index];
            let after = &groups[index + 1..groups.len().min(index + 5)];
            let around = |groups: &[Group]| -> Vec<u8> {
                groups
                    .iter()
                    .flat_map(|group| group.bytes.clone())
                    .collect()
            };
            let (before, after) = (around(before), around(after));
            let mut options = Vec::new();
            let present = &text[start..start + length];
            if is_tail {
                for lost in (0..=1).filter(|lost| (2..=5).contains(&(length + lost))) {
                    repairs(present, lost, bytes, &mut options);
                }
            } else {
                repairs(present, groups[index].lost.len(), bytes, &mut options);
            }
            let score = |group: &Group| {
                let read = [&before[..], &group.bytes, &after].concat();
                // Of a longer end there is more to like
                let more = group.bytes.len() as f64 * 256f64.log10();
                let cost = if is_tail && !group.lost.is_empty() {
                    COST_OF_ONE
                } else {
                    0.0
                };
                as_english(&read, bytes) + more - cost
            };
            let options = options.into_iter().map(|group| (score(&group), group));
            if let Some((_, group)) = options.max_by(|a, b| a.0.total_cmp(&b.0)) {
                groups[index] = group;
            }
        }
        start += length;
    }
}

/// How likely `text` is in English, as a power of ten.
fn as_english(text: &[u8], bytes: &Bytes) -> f64 {
    let read: String = text.iter().map(|&byte| char::from(byte)).collect();
    let mut before = b' ';
    // The evidence reads across spaces: a word and half of the next one can make another
    let words = read.split(|c: char| !c.is_ascii_alphabetic() && c != '\'');
    let unknown = words.filter(|word| !word.is_empty() && !is_word(&word.to_ascii_lowercase()));
    let mut score = evidence(&read) - UNKNOWN_WORD * unknown.count() as f64;
    for &byte in text {
        score += if byte.is_ascii_alphabetic() {
            // The evidence is how much likelier it is than this
            -26f64.log10()
        } else {
            bytes.score(&[byte]) - 256f64.log10()
        };
        let is_odd = before.is_ascii_lowercase() && byte.is_ascii_uppercase()
            || before.is_ascii_alphabetic() && byte.is_ascii_digit()
            || before.is_ascii_digit() && byte.is_ascii_alphabetic()
            || before == b' ' && matches!(byte, b' ' | b'.' | b',' | b';' | b'!' | b'?');
        score -= if is_odd { 1.5 } else { 0.0 };
        before = byte;
    }
    score
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "The quick brown fox jumps over the lazy dog, and nobody asked why it did." in Base85, by
    /// Python's `base64.b85encode`.
    const FOX: &str = "RA^-&adl~9Yan8BZ+C7WW^Z^PYISXJb0BYaWpW^NXk{R5VS0HWWN&9IAYpD~AZ~ABZ)ABOVRLI`WFU8Fc_3+YAY^G|E&";

    #[test]
    fn a_missing_character_is_put_back() {
        for (place, c) in FOX.char_indices().filter(|(_, c)| "*_~|`".contains(*c)) {
            let input = format!("{}{}", &FOX[..place], &FOX[place + 1..]);
            let repaired = repair(&input).unwrap_or_else(|| panic!("without {c} at {place}"));
            assert_eq!(repaired.lost.len(), 1, "{repaired:?}");
            assert_eq!(repaired.text.len(), 73, "{repaired:?}");
            assert!(repaired.key().starts_with("lost characters put back: "));
        }
    }

    #[test]
    fn nothing_is_put_into_text_that_lacks_nothing() {
        assert_eq!(repair(FOX), None);
        assert_eq!(repair(""), None);
        assert_eq!(repair("VPa!s"), None);
        assert_eq!(repair("not Base85, it has spaces"), None);
    }

    #[test]
    fn random_characters_are_not_repaired() {
        let mut state = 0x2545_F491_4F6C_DD1D_u64;
        let alphabet = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";
        for length in (20..2_000).step_by(7) {
            let text: String = (0..length)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    char::from(alphabet[(state >> 20) as usize % alphabet.len()])
                })
                .collect();
            assert_eq!(repair(&text), None, "{text}");
        }
    }
}
