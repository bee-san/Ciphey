//! Finds the key of a Vigenère or Beaufort cipher whose plaintext is a rail fence.
//!
//! The crackers of those ciphers look for keys that give English letter pairs, and the letters of a
//! fence aren't next to their neighbours. So this tries every fence of the rail fence decoder with
//! every key length, and looks at the letters that would be neighbours once the fence is undone.
//! For each it starts with the key that gives the most English letters, and changes one letter of
//! the key at a time while the pairs get better. The keys with the most evidence come back, for the
//! rail fence decoder to go on with.

use super::beaufort_decoder::{self, BeaufortDecoder};
use super::crack_results::{CandidateKeys, CrackResult};
use super::interface::{Crack, Decoder};
use super::periodic_key::{log10_keys, Alphabets, Evidence};
use super::railfence_decoder::{plaintext_positions, MAX_RAILS};
use super::trithemius_decoder::could_be_polyalphabetic;
use super::vigenere_decoder::{self, key_string, VigenereDecoder, MAX_COINCIDENCE};
use crate::storage::ngrams::BIGRAMS;
use crate::storage::ENGLISH_FREQS;

/// The names of the decoders whose keys this finds.
pub(crate) const CIPHERS: &[&str] = &["Vigenere", "Beaufort"];

/// Shortest key. One letter is a Caesar shift or Atbash and a shift, which other decoders undo.
const MIN_PERIOD: usize = 2;

/// Longest key.
const MAX_PERIOD: usize = 12;

/// A key needs this many letters of text for each of its own.
const LETTERS_PER_SHIFT: usize = 5;

/// Only this many characters at the start are scored.
const SCORED_CHARS: usize = 200;

/// Most times the search goes through the key.
const ROUNDS: usize = 8;

/// How many keys are improved with letter quadgrams.
const REFINED: usize = 4;

/// A key and the fence it goes with.
#[derive(Debug, Clone)]
struct Reading {
    /// The shift for each letter of the key.
    shifts: Vec<u8>,
    /// Which characters of the ciphertext follow each other in the plaintext.
    fence: usize,
    /// log10 of how much likelier the plaintext is in English than at random, less the number of keys.
    evidence: f64,
}

/// The letters of a text, in the order they have once a fence is undone.
struct Fence {
    /// The index of each letter in the ciphertext's letters.
    order: Vec<usize>,
    /// The pairs of indexes of letters that are next to each other.
    pairs: Vec<(usize, usize)>,
}

/// What the decoder called `name` makes of `text` with the likeliest keys, if it is one of
/// [`CIPHERS`]: rail fences, not plaintext.
pub(crate) fn first_layer(name: &str, text: &str) -> Option<CrackResult> {
    let (mut result, alphabets, decrypt): (_, _, fn(&str, &str) -> String) = match name {
        "Vigenere" => (
            CrackResult::new(&Decoder::<VigenereDecoder>::new(), text.to_string()),
            &*vigenere_decoder::ALPHABETS,
            vigenere_decoder::decrypt,
        ),
        "Beaufort" => (
            CrackResult::new(&Decoder::<BeaufortDecoder>::new(), text.to_string()),
            &*beaufort_decoder::ALPHABETS,
            beaufort_decoder::decrypt,
        ),
        _ => return None,
    };
    if could_be_polyalphabetic(text, MAX_COINCIDENCE) {
        let keys = keys_under_fence(alphabets, text);
        let keys: Vec<String> = keys.iter().map(|shifts| key_string(shifts)).collect();
        let texts = keys.iter().map(|key| decrypt(text, key)).collect();
        result.unencrypted_text = Some(texts);
        result.candidate_keys = CandidateKeys::Listed(keys);
    }
    Some(result)
}

/// The best keys for `text`, shifts of `alphabets`.
fn keys_under_fence(alphabets: &Alphabets<26>, text: &str) -> Vec<Vec<u8>> {
    let chars: Vec<char> = text.chars().take(SCORED_CHARS).collect();
    let whole = text.chars().nth(SCORED_CHARS).is_none();
    let letters: Vec<u8> = chars
        .iter()
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_lowercase() as u8 - b'a')
        .collect();
    if !whole {
        // A fence needs all of its text
        return Vec::new();
    }
    let fences = fences(&chars);
    let longest = MAX_PERIOD.min(letters.len() / LETTERS_PER_SHIFT);
    let mut readings: Vec<Reading> = Vec::new();
    for period in MIN_PERIOD..=longest {
        let start = most_english_letters(alphabets, &letters, period);
        for (fence, order) in fences.iter().enumerate() {
            let shifts = climb(alphabets, &letters, order, start.clone());
            let evidence = evidence(alphabets, &letters, order, &shifts);
            readings.push(Reading {
                shifts,
                fence,
                evidence,
            });
        }
    }
    readings.sort_by(|a, b| b.evidence.total_cmp(&a.evidence));
    readings.truncate(REFINED);
    for reading in &mut readings {
        refine(alphabets, &letters, &fences[reading.fence], reading);
    }
    readings.sort_by(|a, b| b.evidence.total_cmp(&a.evidence));
    let mut keys: Vec<Vec<u8>> = Vec::new();
    for reading in readings {
        if !keys.contains(&reading.shifts) {
            keys.push(reading.shifts);
        }
    }
    keys
}

/// Every fence that the rail fence decoder tries, for a ciphertext of `chars`.
fn fences(chars: &[char]) -> Vec<Fence> {
    let mut letter = 0;
    let index_of: Vec<Option<usize>> = chars
        .iter()
        .map(|c| {
            c.is_ascii_alphabetic().then(|| {
                letter += 1;
                letter - 1
            })
        })
        .collect();
    (2..=MAX_RAILS)
        .flat_map(|rails| (0..=rails * 2 - 3).map(move |offset| (rails, offset)))
        .map(|(rails, offset)| {
            let mut plaintext = vec![None; chars.len()];
            for (index, position) in plaintext_positions(chars.len(), rails, offset)
                .into_iter()
                .enumerate()
            {
                plaintext[position] = index_of[index];
            }
            Fence {
                order: plaintext.iter().copied().flatten().collect(),
                pairs: plaintext
                    .windows(2)
                    .filter_map(|pair| Some((pair[0]?, pair[1]?)))
                    .collect(),
            }
        })
        .collect()
}

/// The key of `period` shifts that makes the letters as frequent as in English.
fn most_english_letters(alphabets: &Alphabets<26>, letters: &[u8], period: usize) -> Vec<u8> {
    (0..period)
        .map(|place| {
            let score = |shift: u8| -> f64 {
                letters
                    .iter()
                    .skip(place)
                    .step_by(period)
                    .map(|&letter| {
                        ENGLISH_FREQS[usize::from(alphabets.decrypt(letter, shift))].log10()
                    })
                    .sum()
            };
            let best = (0..26u8).map(|shift| (score(shift), shift));
            best.max_by(|a, b| a.0.total_cmp(&b.0))
                .map_or(0, |(_, shift)| shift)
        })
        .collect()
}

/// Changes one of the `shifts` at a time while the pairs of `fence` get more English.
fn climb(alphabets: &Alphabets<26>, letters: &[u8], fence: &Fence, mut shifts: Vec<u8>) -> Vec<u8> {
    let period = shifts.len();
    for _ in 0..ROUNDS {
        let before = shifts.clone();
        for place in 0..period {
            let mut scores = [0.0f64; 26];
            for &(first, second) in &fence.pairs {
                let here = (first % period == place, second % period == place);
                if here == (false, false) {
                    continue;
                }
                for (shift, score) in (0u8..).zip(&mut scores) {
                    let a = if here.0 {
                        shift
                    } else {
                        shifts[first % period]
                    };
                    let b = if here.1 {
                        shift
                    } else {
                        shifts[second % period]
                    };
                    let a = alphabets.decrypt(letters[first], a);
                    let b = alphabets.decrypt(letters[second], b);
                    *score += BIGRAMS[usize::from(a)][usize::from(b)];
                }
            }
            let current = usize::from(shifts[place]);
            let best = (0..26).fold(current, |best, shift| {
                if scores[shift] > scores[best] {
                    shift
                } else {
                    best
                }
            });
            shifts[place] = best as u8;
        }
        if shifts == before {
            break;
        }
    }
    shifts
}

/// How much likelier the plaintext with `shifts` is in English than at random, less the number of
/// keys of that length.
fn evidence(alphabets: &Alphabets<26>, letters: &[u8], fence: &Fence, shifts: &[u8]) -> f64 {
    let mut run = Evidence::default();
    for &index in &fence.order {
        run.push(alphabets.decrypt(letters[index], shifts[index % shifts.len()]));
    }
    run.total - log10_keys::<26>(shifts.len())
}

/// Improves the key of `reading` by its evidence, one shift at a time.
fn refine(alphabets: &Alphabets<26>, letters: &[u8], fence: &Fence, reading: &mut Reading) {
    for _ in 0..ROUNDS {
        let before = reading.evidence;
        for place in 0..reading.shifts.len() {
            for shift in 0..26 {
                let mut shifts = reading.shifts.clone();
                shifts[place] = shift;
                let evidence = evidence(alphabets, letters, fence, &shifts);
                if evidence > reading.evidence {
                    reading.shifts = shifts;
                    reading.evidence = evidence;
                }
            }
        }
        if reading.evidence <= before {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `plaintext` on a fence of `rails` rails, and then in Vigenère with `key`.
    fn fenced(plaintext: &str, rails: usize, key: &str) -> String {
        let chars: Vec<char> = plaintext.chars().collect();
        let fence: Vec<char> = plaintext_positions(chars.len(), rails, 0)
            .into_iter()
            .map(|position| chars[position])
            .collect();
        let mut key = key.bytes().map(|b| b - b'A').cycle();
        let encrypt = |c: char| match c {
            'a'..='z' => char::from((c as u8 - b'a' + key.next().unwrap()) % 26 + b'a'),
            _ => c,
        };
        fence.into_iter().map(encrypt).collect()
    }

    const PLAINTEXT: &str = "therewasnothingleftforhimtodobutwaitinthedarkuntilthemorningcame";

    #[test]
    fn finds_the_key_of_a_fence() {
        for (rails, key) in [(2, "LEMON"), (3, "LEMON"), (5, "KEY"), (4, "CIPHER")] {
            let text = fenced(PLAINTEXT, rails, key);
            let result = first_layer("Vigenere", &text).unwrap();
            let CandidateKeys::Listed(keys) = &result.candidate_keys else {
                panic!("no keys");
            };
            assert!(
                keys.iter().any(|found| found == key),
                "{rails} {key}: {keys:?}"
            );
            assert_eq!(result.unencrypted_text.unwrap().len(), keys.len());
            assert!(!result.success);
        }
    }

    #[test]
    fn only_its_ciphers_have_a_first_layer() {
        for name in CIPHERS {
            assert!(first_layer(name, "too short").is_some());
        }
        assert!(first_layer("railfence", PLAINTEXT).is_none());
    }

    #[test]
    fn a_text_without_enough_letters_has_no_keys() {
        for text in ["", "abc", "1234 5678 9012 3456 7890", &"ab".repeat(200)] {
            let result = first_layer("Vigenere", text).unwrap();
            assert!(
                result.unencrypted_text.unwrap_or_default().is_empty(),
                "{text}"
            );
        }
    }

    #[test]
    fn a_fence_puts_the_letters_back_in_order() {
        // WECRLTEERDSOEEFEAOCAIVDEN is `wearediscoveredfleeatonce` on three rails
        let chars: Vec<char> = "wecrlteerdsoeefeaocaivden".chars().collect();
        let all = fences(&chars);
        let read = |fence: &Fence| fence.order.iter().map(|&i| chars[i]).collect::<String>();
        assert!(all
            .iter()
            .any(|fence| read(fence) == "wearediscoveredfleeatonce"));
        assert_eq!(all[0].pairs.len(), chars.len() - 1);
        // Pairs don't go across a space
        assert_eq!(fences(&['a', ' ', 'b', 'c'])[0].order.len(), 3);
    }
}
