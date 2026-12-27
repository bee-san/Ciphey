//! The deep pass: what the search does with the time that is left when it has found nothing.
//!
//! The first pass follows no path with two ciphers in it, apart from a few pairs that go together
//! ([`too_free`]): two ciphers show the checkers so many readings of a text that says nothing that
//! some of them pass. That also ends the search early, with most of its time unused. The deep pass
//! uses it to try the pairs that people do stack, a [`Stage`] at a time, the common and quick ones
//! first.
//!
//! What it finds has to be better than what the first pass asks for: the letters have to be 100,000
//! times likelier in English than all the keys on the way explain
//! ([`margin_over_choices`](crate::decoders::freedom::margin_over_choices), [`MIN_MARGIN`]). The
//! checkers accept a piece of a sentence with a few letters in the wrong places too, such as the
//! right rail fence with the wrong offset, so a stage is searched to its end, and the reading with
//! the most evidence is the answer.
//!
//! It never runs with a crib or a wordlist, with which the first pass leaves nothing out.
//! `docs/benchmark-e2e.md` has the numbers.

use crate::checkers::checker_type::{Check, Checker};
use crate::checkers::{default_checker::DefaultChecker, CheckerTypes};
use crate::decoders::fenced_key;
use crate::decoders::freedom::{
    freedom, is_dead_end, margin_over_choices, too_free, Freedom, SUBSTITUTION,
};
use crate::decoders::interface::Crack;
use crate::detection::CheckerKind;
use crate::CrackResult;

/// The least margin of evidence over the number of keys, as a power of ten. The pairs, the texts
/// that encodings make of the input, and the readings of each that the crackers don't count are
/// worth 2 of it. None of 4,430 texts without a plaintext got to more than 0.6.
pub(super) const MIN_MARGIN: f64 = 5.0;

/// The fewest letters and digits in a text that the deep pass starts from. A sentence of fewer
/// letters doesn't have enough evidence.
const MIN_CHARS: usize = 16;

/// The most texts that the deep pass starts from, in the order in which the first pass got to them.
pub(super) const MAX_STARTS: usize = 40;

/// The ciphers that turn a text round.
const REVERSALS: &[&str] = &["Reverse", "Reverse each word"];

/// The crackers of ciphers that change letters, for texts whose letters are in the right order.
const LETTER_CIPHERS: &[&str] = &["Affine", "Vigenere", "Beaufort"];

/// The ciphers that change every letter in the same way, with few keys.
const ONE_ALPHABET: &[&str] = &["caesar", "atbash", "Affine"];

/// The crackers of ciphers that change the order of the letters. They look at how frequent the
/// letters are first, which only fits with the right alphabet, so a wrong one costs them nothing.
const TRANSPOSITIONS: &[&str] = &[
    "Route Transposition",
    "Skip",
    "Columnar Transposition",
    "Redefence",
];

/// A quick cracker that the first pass tries behind a [reversal](REVERSALS) already.
const SINGLE_BYTE_XOR: &[&str] = &["Single-byte XOR"];

/// The other quick crackers, under a millisecond for a sentence.
const QUICK: &[&str] = &[
    "Porta",
    "Vigenere Autokey",
    "Trithemius",
    "Hill",
    "Polybius Square",
    "Pollux",
    "Keyboard shift",
    "Keyboard layout",
    "ASCII shift",
    "Repeating-key XOR",
];

/// The slow ones, up to a third of a second each.
const SLOW: &[&str] = &[
    SUBSTITUTION,
    "Playfair",
    "Bifid",
    "Trifid",
    "Two-square",
    "Four-square",
    "Nihilist Substitution",
    "Fractionated Morse",
    "Double Transposition",
    "ADFGX / ADFGVX",
    "Morbit",
];

/// The crackers besides [`LETTER_CIPHERS`] that are tried on each of the 72 readings of a rail
/// fence.
const UNDER_FENCE: &[&str] = &[
    SUBSTITUTION,
    "Porta",
    "Vigenere Autokey",
    "Trithemius",
    "Hill",
    "Bifid",
];

/// Pairs of ciphers that are tried together.
struct Stage {
    /// Ciphers right behind each other, in the order that undoes them: any decoder of the first
    /// list, then any of the second and so on.
    chains: &'static [&'static [&'static [&'static str]]],
    /// The crackers that are tried on what an encoding made of the output of another cipher, as in
    /// `caesar → Base64 → Vigenere`.
    behind_encodings: &'static [&'static [&'static str]],
}

/// The stages, in the order they are searched in. The readings of a stage compete with each other,
/// so ciphers that can stand in for one another are in the same one: a skip of 51 in 53 letters is
/// a skip of 2 backwards.
const STAGES: &[Stage] = &[
    Stage {
        chains: &[
            &[REVERSALS, TRANSPOSITIONS],
            &[REVERSALS, QUICK],
            &[&["railfence"], LETTER_CIPHERS],
            // The letters under a fence are in the wrong order for the crackers of these two, see
            // `fenced_key`
            &[fenced_key::CIPHERS, &["railfence"]],
            &[ONE_ALPHABET, TRANSPOSITIONS],
            &[&["Reverse"], &["railfence"], LETTER_CIPHERS],
            &[&["Reverse"], &["railfence"], ONE_ALPHABET],
            &[&["Reverse"], fenced_key::CIPHERS, &["railfence"]],
            &[&["Reverse"], ONE_ALPHABET, TRANSPOSITIONS],
        ],
        behind_encodings: &[LETTER_CIPHERS, TRANSPOSITIONS, QUICK, SINGLE_BYTE_XOR],
    },
    Stage {
        chains: &[
            // The first pass only has a quick look for these
            &[&[SUBSTITUTION]],
            &[REVERSALS, SLOW],
        ],
        behind_encodings: &[SLOW],
    },
    Stage {
        chains: &[&[&["railfence"], UNDER_FENCE]],
        behind_encodings: &[],
    },
];

/// Which part of the search is running. It decides which decoders may follow which.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Pass {
    /// Everything but the paths that are [`too_free`].
    First,
    /// The deep pass, at the stage with this index in [`STAGES`].
    Deep(usize),
}

impl Pass {
    /// What to search after this, if there is anything.
    pub(super) fn next(self) -> Option<Pass> {
        let stage = match self {
            Pass::First => 0,
            Pass::Deep(stage) => stage + 1,
        };
        (stage < STAGES.len()).then_some(Pass::Deep(stage))
    }

    /// Whether the decoder `next` is tried on what the decoders of `path` made.
    pub(super) fn allows(self, path: &[&str], next: &str) -> bool {
        let Pass::Deep(stage) = self else {
            return !too_free(&[path, &[next]].concat());
        };
        let stage = &STAGES[stage];
        if is_behind_encoding(path) {
            // Unless the first pass has tried it already
            return stage
                .behind_encodings
                .iter()
                .any(|list| list.contains(&next))
                && too_free(&[path, &[next]].concat());
        }
        let ciphers = ciphers_at_the_end(path);
        stage
            .chains
            .iter()
            .any(|chain| goes_on(chain, ciphers) && chain[ciphers.len()].contains(&next))
    }

    /// Whether nothing can follow the decoders of `path`, of which this pass allowed each.
    pub(super) fn is_dead_end(self, path: &[&str]) -> bool {
        match self {
            Pass::First => is_dead_end(path),
            Pass::Deep(stage) => {
                let ciphers = ciphers_at_the_end(path);
                let mut chains = STAGES[stage].chains.iter();
                is_behind_encoding(&path[..path.len().saturating_sub(1)])
                    || !chains.any(|chain| goes_on(chain, ciphers))
            }
        }
    }

    /// A number for what may follow the decoders of `path`, the same for paths that the same
    /// decoders may follow. 0 in the first pass.
    ///
    /// In the deep pass a text isn't done with when it was reached before: Vigenère with the key
    /// `JJ` makes the same one as Caesar, but only a rail fence is tried behind Vigenère.
    pub(super) fn followers(self, path: &[&str]) -> u64 {
        let Pass::Deep(stage) = self else {
            return 0;
        };
        if is_behind_encoding(path) {
            return u64::MAX;
        }
        let chains = STAGES[stage].chains.iter().enumerate();
        chains
            .filter(|(_, chain)| goes_on(chain, ciphers_at_the_end(path)))
            .map(|(index, _)| 1 << index)
            .sum()
    }
}

/// Whether `ciphers` are the start of `chain`, and not all of it.
fn goes_on(chain: &[&[&str]], ciphers: &[&str]) -> bool {
    chain.len() > ciphers.len()
        && ciphers
            .iter()
            .zip(chain)
            .all(|(cipher, list)| list.contains(cipher))
}

/// The ciphers that `path` ends with, after its last encoding.
fn ciphers_at_the_end<'s, 'a>(path: &'s [&'a str]) -> &'s [&'a str] {
    let is_encoding = |name: &&str| freedom(name) == Freedom::Fixed;
    let start = path
        .iter()
        .rposition(is_encoding)
        .map_or(0, |last| last + 1);
    &path[start..]
}

/// Whether `path` is a cipher and then one or more encodings.
fn is_behind_encoding(path: &[&str]) -> bool {
    let is_cipher = |name: &&str| freedom(name) != Freedom::Fixed;
    path.iter().any(is_cipher) && path.last().is_some_and(|name| !is_cipher(name))
}

/// Whether the deep pass starts from `text`, which the first pass got to by `path`: the input, what
/// encodings make of it, and what they make of the output of one cipher.
///
/// Pig Latin has one reading like an encoding, but it makes words of words. What it makes of the
/// letters of another cipher is the same text with a few of them moved.
pub(super) fn is_start(path: &[&str], text: &str) -> bool {
    if path.last() == Some(&"Pig Latin") {
        return false;
    }
    let ciphers = path.iter().filter(|name| freedom(name) != Freedom::Fixed);
    let is_one = match ciphers.count() {
        0 => true,
        1 => is_behind_encoding(path),
        _ => false,
    };
    is_one
        && text
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .nth(MIN_CHARS - 1)
            .is_some()
}

/// Whether the pair of ciphers `first` and then `second` is tried by one of the passes, the time
/// permitting.
pub(super) fn tries(first: &str, second: &str) -> bool {
    let deep =
        |stage| Pass::Deep(stage).allows(&[], first) && Pass::Deep(stage).allows(&[first], second);
    !too_free(&[first, second]) || (0..STAGES.len()).any(deep)
}

/// Whether the deep pass is what found `text` at the end of `path`: the first pass doesn't look
/// there, no crib or wordlist accepted it, and it has the evidence that the deep pass asks for.
pub(crate) fn found(path: &[CrackResult], text: &str) -> bool {
    let names: Vec<&str> = path.iter().map(|step| step.decoder).collect();
    let checker = path.last().map(|step| step.checker_name.parse());
    !matches!(
        checker,
        None | Some(Ok(CheckerKind::Regex | CheckerKind::Wordlist))
    ) && too_free(&names)
        && margin_over_choices(path, text) >= MIN_MARGIN
}

/// Runs the decoder of the first of two ciphers on `text`. What it makes isn't English yet, so it is
/// all returned, and nothing is checked.
pub(super) fn first_layer(decoder: &(dyn Crack + Sync), text: &str) -> CrackResult {
    let nothing = CheckerTypes::CheckNothing(Checker::<DefaultChecker>::new());
    fenced_key::first_layer(decoder.get_name(), text)
        .unwrap_or_else(|| decoder.crack(text, &nothing))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoders::list_decoders;
    use std::collections::HashSet;

    #[test]
    fn every_listed_name_is_a_cipher() {
        let decoders = list_decoders();
        let names: HashSet<&str> = decoders.iter().map(|info| info.name).collect();
        for stage in STAGES {
            let lists = stage.chains.iter().copied().flatten();
            for name in lists.chain(stage.behind_encodings).copied().flatten() {
                assert!(names.contains(name), "{name} isn't a decoder");
                assert_ne!(freedom(name), Freedom::Fixed, "{name}");
            }
        }
    }

    #[test]
    fn no_pair_is_tried_twice() {
        let mut seen = HashSet::new();
        for chain in STAGES.iter().flat_map(|stage| stage.chains) {
            let [firsts, seconds] = chain else {
                continue;
            };
            for pair in firsts
                .iter()
                .flat_map(|a| seconds.iter().map(move |b| (*a, *b)))
            {
                assert!(too_free(&[pair.0, pair.1]), "the first pass tries {pair:?}");
                assert!(seen.insert(pair), "{pair:?} is listed twice");
            }
        }
    }

    #[test]
    fn no_chain_is_the_start_of_another() {
        // Otherwise its last decoder would have to look for plaintext and go on as well
        for stage in STAGES {
            for chain in stage.chains {
                let ends = |other: &&[&[&str]]| {
                    let lists = chain.iter().zip(other.iter());
                    let mut shared = lists.map(|(a, b)| a.iter().any(|name| b.contains(name)));
                    other.len() > chain.len() && shared.all(|is_shared| is_shared)
                };
                let longer = stage.chains.iter().copied().find(ends);
                assert_eq!(longer, None, "{chain:?}");
            }
        }
    }

    #[test]
    fn a_text_is_seen_again_if_something_else_may_follow() {
        let pass = Pass::Deep(0);
        assert_ne!(pass.followers(&["Vigenere"]), pass.followers(&["caesar"]));
        assert_eq!(pass.followers(&["Affine"]), pass.followers(&["caesar"]));
        assert_eq!(
            pass.followers(&["Base64", "Affine"]),
            pass.followers(&["caesar"])
        );
        assert_ne!(
            pass.followers(&["Reverse", "caesar"]),
            pass.followers(&["caesar"])
        );
        assert_eq!(
            Pass::First.followers(&["Vigenere"]),
            Pass::First.followers(&["caesar"])
        );
    }

    #[test]
    fn the_passes_follow_each_other() {
        let mut pass = Pass::First;
        for stage in 0..STAGES.len() {
            pass = pass.next().unwrap();
            assert_eq!(pass, Pass::Deep(stage));
        }
        assert_eq!(pass.next(), None);
    }

    #[test]
    fn a_stage_allows_its_chains_only() {
        let pass = Pass::Deep(0);
        for (path, next) in [
            (&[][..], "railfence"),
            (&["Base64"], "Vigenere"),
            (&["railfence"], "Affine"),
            (&["Vigenere"], "railfence"),
            (&["Base64", "caesar"], "Columnar Transposition"),
            (&["Reverse"], "Porta"),
            (&["Reverse", "railfence"], "Affine"),
            // Behind an encoding, with a cipher in front of it
            (&["caesar", "Base64"], "Vigenere"),
            (&["rot47", "Base32", "Base64"], "Columnar Transposition"),
            (&["caesar", "Base64"], "Single-byte XOR"),
        ] {
            assert!(pass.allows(path, next), "{path:?} {next}");
        }
        for (path, next) in [
            (&[][..], "Base64"),
            (&[], "Porta"),
            (&["railfence"], "caesar"),
            (&["railfence"], "Porta"),
            (&["Reverse"], "Bifid"),
            (&["railfence", "Affine"], "railfence"),
            (&["caesar"], "Base64"),
            // The first pass tries these
            (&["Reverse", "Base64"], "Vigenere"),
            (&["Reverse"], "Single-byte XOR"),
            (&["Reverse", "Base64"], "Single-byte XOR"),
            (&["caesar", "Base64"], "railfence"),
        ] {
            assert!(!pass.allows(path, next), "{path:?} {next}");
        }
        assert!(Pass::Deep(1).allows(&["Reverse"], "Bifid"));
        assert!(!Pass::Deep(1).allows(&["Reverse"], "Porta"));
        assert!(Pass::Deep(2).allows(&["railfence"], "Porta"));
    }

    #[test]
    fn a_chain_ends_with_its_last_cipher() {
        assert!(!Pass::Deep(0).is_dead_end(&["Base64", "railfence"]));
        assert!(Pass::Deep(0).is_dead_end(&["Base64", "railfence", "Affine"]));
        assert!(Pass::Deep(0).is_dead_end(&["caesar", "Base64", "Vigenere"]));
        assert!(!Pass::Deep(0).is_dead_end(&["Reverse", "railfence"]));
        assert!(Pass::Deep(0).is_dead_end(&["Reverse", "railfence", "Affine"]));
        assert!(Pass::Deep(1).is_dead_end(&["Reverse", "Bifid"]));
        assert!(!Pass::First.is_dead_end(&["railfence"]));
        assert!(Pass::First.is_dead_end(&["Vigenere", "Reverse"]));
    }

    #[test]
    fn the_deep_pass_starts_from_texts_without_a_cipher_at_the_end() {
        let text = "xtmhoacpmgscmacaptpfapxsfmcxf";
        for path in [
            &[][..],
            &["Base64"],
            &["caesar", "Base64"],
            &["rot47", "Base64", "Base32"],
        ] {
            assert!(is_start(path, text), "{path:?}");
        }
        for path in [
            &["caesar"][..],
            &["Base64", "caesar"],
            &["Reverse", "Base64", "caesar", "Base64"],
            &["Pig Latin"],
            &["caesar", "Pig Latin"],
        ] {
            assert!(!is_start(path, text), "{path:?}");
        }
        assert!(!is_start(&[], "too short a text"));
        assert!(is_start(&[], "just as long as it needs"));
    }

    #[test]
    fn pairs_are_tried_by_one_of_the_passes() {
        assert!(tries("Reverse", "Affine"));
        assert!(tries("railfence", "Affine"));
        assert!(tries("Vigenere", "railfence"));
        assert!(tries("Reverse", "Monoalphabetic Substitution"));
        assert!(tries("railfence", "Monoalphabetic Substitution"));
        assert!(!tries("Porta", "railfence"));
        assert!(!tries("Vigenere", "Vigenere"));
    }
}
