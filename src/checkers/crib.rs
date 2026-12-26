//! Whether a text that a crib matches is an answer, or a match that chance explains.
//!
//! A search shows the crib hundreds of thousands of texts. `(?i)the` is in one of 63 texts of 280
//! random capital letters, so it is soon found in one that says nothing. Two things speak for a
//! text that a crib matches:
//!
//! * the match. [`Crib::log10_chance`] is how likely the crib is to match a text of this length
//!   whose characters are drawn at random, each as often as the text has it. An anchored crib, or
//!   one of eight characters, is hardly ever found by chance; a word of three letters is;
//! * the text around it, if it reads as English ([`evidence`]) or as one of the other languages that
//!   Ciphey has letter statistics of ([`another_language`]).
//!
//! They have to outweigh the number of texts that the search had to choose from on this path: the
//! [`Stakes`]. A text that Ciphey would take without a crib is an answer as well.
//!
//! Only the search asks this. A single decoder and `detect_plaintext` do what they are told: there
//! a text is plaintext if the crib matches it.

use std::cell::RefCell;
use std::sync::{Arc, Mutex};

use regex::Regex;
use regex_syntax::hir::{Class, Hir, HirKind, Look};

use crate::decoders::evidence::evidence;
use crate::decoders::other_languages::{another_language, layout};
use crate::searchers::near_misses::Evidence;
use crate::storage::ngrams::LetterRun;

/// By how much, as a power of ten, a match has to outweigh the number of texts tried.
pub(crate) const MARGIN: f64 = 1.5;

/// The most that a match counts, as a power of ten. More makes no difference.
const MOST: f64 = 30.0;

/// Matches are measured up to this many characters. A longer one is as unlikely.
const LONGEST: usize = 128;

/// How many characters at the start of a text say how often it has each.
const SAMPLE: usize = 2_000;

/// How many characters' worth the usual shares of small letters, capitals, digits and so on have
/// against those that the text has.
const USUAL_KINDS: f64 = 5.0;

/// The same for how often a character is there against the others of its kind. A short text doesn't
/// say much about the characters that it doesn't have.
const USUAL_CHARACTERS: f64 = 10.0;

/// About how many characters outside ASCII a text could have instead of another one.
const OTHER_CHARACTERS: f64 = 2_000.0;

/// How much, as a power of ten, speaks against a text with characters that writing doesn't have.
const NOT_WRITING: f64 = 2.0;

/// log10 of how many languages a text can be in by chance.
const LANGUAGES: f64 = 1.0;

/// A text with fewer letters than this is short enough to ask for its [`evidence`] right away.
const FEW_LETTERS: usize = 40;

/// A kind of characters: a test, how many there are, and their usual share.
type Kind = (fn(char) -> bool, f64, f64);

/// The kinds of characters.
const KINDS: [Kind; 5] = [
    (|c| c.is_ascii_lowercase(), 26.0, 0.26),
    (|c| c.is_ascii_uppercase(), 26.0, 0.26),
    (|c| c.is_ascii_digit(), 10.0, 0.10),
    (
        |c| c.is_ascii() && !c.is_ascii_alphanumeric() && !is_control(c),
        33.0,
        0.33,
    ),
    (|c| !c.is_ascii() || is_control(c), OTHER_CHARACTERS, 0.05),
];

/// Whether `c` is a control character that writing doesn't have.
fn is_control(c: char) -> bool {
    c.is_control() && !matches!(c, '\t' | '\r' | '\n')
}

/// A crib, as far as chance goes.
#[derive(Debug, Clone)]
pub(crate) struct Crib {
    /// What may match, one or another.
    branches: Vec<Branch>,
}

/// One of the alternatives of a [`Crib`].
#[derive(Debug, Clone)]
struct Branch {
    /// What it looks for.
    pattern: Pattern,
    /// Whether it has to be at the start of the text.
    at_start: bool,
    /// Whether it has to be at the end.
    at_end: bool,
}

/// A piece of a regular expression.
#[derive(Debug, Clone)]
enum Pattern {
    /// One character out of these ranges.
    Character(Vec<(char, char)>),
    /// One after another. None of them is nothing at all, such as a word boundary: how likely that
    /// is isn't counted, so the crib seems more likely than it is.
    Sequence(Vec<Pattern>),
    /// One of them.
    Either(Vec<Pattern>),
    /// Again and again.
    Repeat {
        /// What.
        part: Box<Pattern>,
        /// At least this often.
        min: usize,
        /// At most this often.
        max: Option<usize>,
    },
}

impl Pattern {
    /// `hir` without its anchors.
    fn new(hir: &Hir) -> Pattern {
        match hir.kind() {
            HirKind::Empty | HirKind::Look(_) => Pattern::Sequence(Vec::new()),
            HirKind::Literal(literal) => Pattern::Sequence(
                String::from_utf8_lossy(&literal.0)
                    .chars()
                    .map(|c| Pattern::Character(vec![(c, c)]))
                    .collect(),
            ),
            HirKind::Class(Class::Unicode(class)) => {
                Pattern::Character(class.iter().map(|r| (r.start(), r.end())).collect())
            }
            HirKind::Class(Class::Bytes(class)) => Pattern::Character(
                class
                    .iter()
                    .map(|r| (char::from(r.start()), char::from(r.end())))
                    .collect(),
            ),
            HirKind::Repetition(repetition) => Pattern::Repeat {
                part: Box::new(Pattern::new(&repetition.sub)),
                min: repetition.min as usize,
                max: repetition.max.map(|max| max as usize),
            },
            HirKind::Capture(capture) => Pattern::new(&capture.sub),
            HirKind::Concat(parts) => Pattern::Sequence(parts.iter().map(Pattern::new).collect()),
            HirKind::Alternation(parts) => {
                Pattern::Either(parts.iter().map(Pattern::new).collect())
            }
        }
    }

    /// Leaves out what may be missing at the end, or with `at_front` at the front: `flag.*` is found
    /// wherever `flag` is.
    fn trim(&mut self, at_front: bool) {
        match self {
            Pattern::Character(_) => {}
            Pattern::Repeat { min, max, .. } => *max = Some(*min),
            Pattern::Either(parts) => parts.iter_mut().for_each(|part| part.trim(at_front)),
            Pattern::Sequence(parts) => {
                while let Some(last) = if at_front {
                    parts.first_mut()
                } else {
                    parts.last_mut()
                } {
                    last.trim(at_front);
                    if !last.is_nothing() {
                        break;
                    }
                    if at_front {
                        parts.remove(0);
                    } else {
                        parts.pop();
                    }
                }
            }
        }
    }

    /// Whether it only matches nothing.
    fn is_nothing(&self) -> bool {
        match self {
            Pattern::Character(_) => false,
            Pattern::Sequence(parts) => parts.iter().all(Pattern::is_nothing),
            Pattern::Either(parts) => parts.iter().all(Pattern::is_nothing),
            Pattern::Repeat { part, max, .. } => *max == Some(0) || part.is_nothing(),
        }
    }

    /// For each number of characters up to `longest`, how likely it is that as many random
    /// `characters` match, or a little more than that.
    fn lengths(&self, characters: &Characters, longest: usize) -> Vec<f64> {
        let nothing = || {
            let mut lengths = vec![0.0; longest + 1];
            lengths[0] = 1.0;
            lengths
        };
        match self {
            Pattern::Character(ranges) => {
                let mut lengths = vec![0.0; longest + 1];
                if let Some(one) = lengths.get_mut(1) {
                    *one = characters.share_of(ranges);
                }
                lengths
            }
            Pattern::Sequence(parts) => parts.iter().fold(nothing(), |before, part| {
                one_after_another(&before, &part.lengths(characters, longest))
            }),
            Pattern::Either(parts) => {
                parts
                    .iter()
                    .fold(vec![0.0; longest + 1], |mut either, part| {
                        for (sum, length) in
                            either.iter_mut().zip(part.lengths(characters, longest))
                        {
                            *sum = f64::min(*sum + length, 1.0);
                        }
                        either
                    })
            }
            Pattern::Repeat { part, min, max } => {
                let once = part.lengths(characters, longest);
                let min = (*min).min(longest);
                let least = (0..min).fold(nothing(), |before, _| one_after_another(&before, &once));
                let more = max.map_or(longest, |max| max.saturating_sub(min).min(longest));
                one_after_another(&least, &again(&once, more))
            }
        }
    }
}

/// The lengths that are possible, with how likely each is.
fn possible(lengths: &[f64]) -> Vec<(usize, f64)> {
    let lengths = lengths.iter().copied().enumerate();
    lengths.filter(|&(_, chance)| chance > 0.0).collect()
}

/// The [lengths](Pattern::lengths) of a match that is one of `first` and then one of `second`.
fn one_after_another(first: &[f64], second: &[f64]) -> Vec<f64> {
    let mut both = vec![0.0; first.len()];
    let second = possible(second);
    for (start, a) in possible(first) {
        for &(length, b) in &second {
            if let Some(sum) = both.get_mut(start + length) {
                *sum = f64::min(*sum + a * b, 1.0);
            }
        }
    }
    both
}

/// The [lengths](Pattern::lengths) of up to `most` matches in a row that are each one of `once`.
fn again(once: &[f64], most: usize) -> Vec<f64> {
    let mut rows = vec![0.0; once.len()];
    rows[0] = 1.0;
    // A match of nothing adds nothing
    let once: Vec<(usize, f64)> = possible(once);
    let once = once.iter().filter(|&&(length, _)| length > 0);
    if most + 1 < rows.len() {
        for _ in 0..most {
            let mut next = vec![0.0; rows.len()];
            next[0] = 1.0;
            for (start, a) in possible(&rows) {
                for &(length, b) in once.clone() {
                    if let Some(sum) = next.get_mut(start + length) {
                        *sum = f64::min(*sum + a * b, 1.0);
                    }
                }
            }
            rows = next;
        }
        return rows;
    }
    // Any number of them: a shorter row and one more
    for end in 1..rows.len() {
        let shorter = once.clone().filter(|&&(length, _)| length <= end);
        let chance: f64 = shorter.map(|&(length, b)| rows[end - length] * b).sum();
        rows[end] = chance.min(1.0);
    }
    rows
}

/// How often a text has each character.
struct Characters {
    /// The share of each ASCII character.
    ascii: [f64; 128],
    /// That of any other one.
    other: f64,
}

impl Characters {
    /// Those of a text that has as many of each character as `text`.
    fn of(text: impl Iterator<Item = char>) -> Characters {
        let mut counts = [0.0; 128];
        let mut kinds = [0.0; KINDS.len()];
        let mut total = 0.0;
        for c in text.take(SAMPLE) {
            if let Some(count) = counts.get_mut(c as usize) {
                *count += 1.0;
            }
            if let Some(kind) = KINDS.iter().position(|(is_kind, ..)| is_kind(c)) {
                kinds[kind] += 1.0;
            }
            total += 1.0;
        }
        // The share of one character of a kind that isn't in the text
        let usual: [f64; KINDS.len()] = std::array::from_fn(|kind| {
            let (_, size, share) = KINDS[kind];
            (kinds[kind] + USUAL_KINDS * share) / (total + USUAL_KINDS) / size
        });
        let share = |count: f64, usual: f64| {
            (count + USUAL_CHARACTERS * usual) / (total + USUAL_CHARACTERS)
        };
        Characters {
            ascii: std::array::from_fn(|index| {
                let c = char::from(index as u8);
                let kind = KINDS.iter().position(|(is_kind, ..)| is_kind(c));
                share(counts[index], kind.map_or(0.0, |kind| usual[kind]))
            }),
            other: share(kinds[4] / OTHER_CHARACTERS, usual[4]),
        }
    }

    /// The share of the characters in `ranges`.
    fn share_of(&self, ranges: &[(char, char)]) -> f64 {
        let share = |&(start, end): &(char, char)| {
            let (start, end) = (start as usize, end as usize);
            let ascii: f64 = (start..=end.min(127)).map(|index| self.ascii[index]).sum();
            let others = (end + 1).saturating_sub(start.max(128)) as f64;
            ascii + others.min(OTHER_CHARACTERS) * self.other
        };
        ranges.iter().map(share).sum::<f64>().min(1.0)
    }

    /// The share of an ASCII `letter`, small or capital.
    fn share_of_letter(&self, letter: u8) -> f64 {
        let share = |letter: u8| self.ascii[usize::from(letter)];
        share(letter.to_ascii_lowercase()) + share(letter.to_ascii_uppercase())
    }
}

impl Crib {
    /// The crib that is this `pattern`. `None` if it isn't a regular expression.
    pub(crate) fn new(pattern: &str) -> Option<Crib> {
        let hir = regex_syntax::parse(pattern).ok()?;
        let mut whole = &hir;
        while let HirKind::Capture(capture) = whole.kind() {
            whole = &capture.sub;
        }
        let branches = match whole.kind() {
            HirKind::Alternation(branches) => branches.iter().map(Branch::new).collect(),
            _ => vec![Branch::new(whole)],
        };
        Some(Crib { branches })
    }

    /// log10 of how likely the crib is to match a text that is as long as `text` and has its
    /// characters in any order, at most 0.
    ///
    /// What the crib matched, at the bytes `found`, isn't counted among those characters: `x`, `q`
    /// and `z` are no more likely in a text because the crib asks for them.
    ///
    /// If `is_fitted`, a cracker chose the key that gives the most English letters. Then `the` is
    /// more likely than its letters are.
    fn log10_chance(&self, text: &str, found: std::ops::Range<usize>, is_fitted: bool) -> f64 {
        let around = text[..found.start].chars().chain(text[found.end..].chars());
        let characters = Characters::of(around);
        let length = text.chars().count();
        let chance: f64 = self
            .branches
            .iter()
            .map(|branch| branch.chance(&characters, length))
            .sum();
        let mut log10 = chance.log10().clamp(-MOST, 0.0);
        if is_fitted {
            let mut run = LetterRun::default();
            let letters = text[found].bytes().filter(u8::is_ascii_alphabetic);
            let more: f64 = letters
                .map(|letter| run.push(letter) - characters.share_of_letter(letter).log10())
                .sum();
            log10 = (log10 + more.max(0.0)).min(0.0);
        }
        log10
    }
}

impl Branch {
    /// The alternative `hir`.
    fn new(hir: &Hir) -> Branch {
        let mut hir = hir;
        while let HirKind::Capture(capture) = hir.kind() {
            hir = &capture.sub;
        }
        let ends = match hir.kind() {
            HirKind::Concat(parts) => (parts.first(), parts.last()),
            _ => (Some(hir), Some(hir)),
        };
        let is = |hir: Option<&Hir>, look: Look| {
            hir.is_some_and(|hir| matches!(hir.kind(), HirKind::Look(at) if *at == look))
        };
        let (at_start, at_end) = (is(ends.0, Look::Start), is(ends.1, Look::End));
        let mut pattern = Pattern::new(hir);
        if !at_start {
            pattern.trim(true);
        }
        if !at_end {
            pattern.trim(false);
        }
        Branch {
            pattern,
            at_start,
            at_end,
        }
    }

    /// How likely it is to be found in a text of `length` random `characters`.
    fn chance(&self, characters: &Characters, length: usize) -> f64 {
        let longest = length.min(LONGEST);
        let lengths = self.pattern.lengths(characters, longest);
        let chance: f64 = if self.at_start && self.at_end {
            lengths[longest]
        } else {
            let places = |matched: usize| {
                if self.at_start || self.at_end {
                    1.0
                } else {
                    (length + 1 - matched) as f64
                }
            };
            let lengths = lengths.iter().enumerate();
            lengths
                .map(|(matched, chance)| places(matched) * chance)
                .sum()
        };
        chance.min(1.0)
    }
}

/// How many texts a search had to choose from on its way to the one that a crib matches, as powers
/// of ten, and the ones that didn't outweigh that.
#[derive(Debug, Default)]
pub(crate) struct Stakes {
    /// How many texts the crib was shown on paths like this one.
    pub(crate) shown: f64,
    /// How many keys the decoders tried, most of which the crib wasn't shown.
    pub(crate) keys: f64,
    /// Whether one of the decoders looked for the key that gives the most English letters.
    pub(crate) is_fitted: bool,
    /// The texts that the crib matched and that [aren't enough](Stakes::weigh).
    pub(crate) weak: Mutex<Vec<String>>,
}

/// What speaks for a text that a crib matches, see [`Stakes::weigh`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Weight {
    /// log10 of how likely the crib is to match such a text by chance.
    pub(crate) log10_chance: f64,
    /// By how much the match and the text around it outweigh the texts tried, as a power of ten. An
    /// answer has [`MARGIN`] or more.
    pub(crate) surplus: f64,
}

impl Weight {
    /// Whether that is enough for an answer.
    pub(crate) fn is_enough(&self) -> bool {
        self.surplus >= MARGIN
    }
}

impl Stakes {
    /// Whether it counts that `checker_name` takes a text without the crib. The crackers that look for
    /// the most English key ask for proof of it, but not with a crib, and with a key of 24 letters they
    /// make words of any 80. What reads as English after them has to [outweigh the keys](Self::weigh).
    pub(crate) fn counts(&self, checker_name: &str) -> bool {
        !self.is_fitted || checker_name != "English Checker"
    }

    /// What speaks for `text`, in which `regex` has found something. Either the match outweighs the
    /// texts that it was looked for in, or the match and the English around it together outweigh all
    /// the keys that were tried.
    pub(crate) fn weigh(&self, crib: &Crib, regex: &Regex, text: &str) -> Weight {
        // A decoder can have shown the crib a part of its text only
        let found = regex.find(text).map_or(0..0, |found| found.range());
        let log10_chance = crib.log10_chance(text, found.clone(), self.is_fitted);
        // Writing has no control characters. What a wrong decoding makes of binary data does
        let is_binary = text.contains(|c| is_control(c) || c == char::REPLACEMENT_CHARACTER);
        let handicap = if is_binary { NOT_WRITING } else { 0.0 };
        let foreign =
            another_language(text).map(|(_, evidence)| evidence + layout(text) - LANGUAGES);
        // The evidence takes a while, so letters that aren't English are left out first
        let letters = text.bytes().filter(u8::is_ascii_alphabetic).count();
        let english = (letters < FEW_LETTERS || Evidence::of(text).is_some()).then(|| {
            let around = [&text[..found.start], &text[found.end..]];
            let around: f64 = around.map(|text| evidence(text).max(0.0)).iter().sum();
            evidence(text).max(around - log10_chance)
        });
        let readable = foreign
            .into_iter()
            .chain(english)
            .fold(f64::NEG_INFINITY, f64::max);
        Weight {
            log10_chance,
            surplus: (-log10_chance - self.shown).max(readable - self.keys) - handicap,
        }
    }
}

thread_local! {
    /// The stakes of the decoder that runs on this thread, `None` outside of a search.
    static STAKES: RefCell<Option<Arc<Stakes>>> = const { RefCell::new(None) };
}

/// The stakes that the crib is checked with on this thread.
pub(crate) fn stakes() -> Option<Arc<Stakes>> {
    STAKES.with(|stakes| stakes.borrow().clone())
}

/// Runs `f` with these `stakes` on this thread.
pub(crate) fn with_stakes<T>(stakes: Option<Arc<Stakes>>, f: impl FnOnce() -> T) -> T {
    /// Puts the stakes before `with_stakes` back when dropped, even if `f` panics.
    struct Restore(Option<Arc<Stakes>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            STAKES.with(|stakes| *stakes.borrow_mut() = self.0.take());
        }
    }
    let _restore = Restore(STAKES.with(|current| current.replace(stakes)));
    f()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 340 characters that say nothing: each digit of Base85 four times. So `the` is in one of 1,800
    /// texts like it, 85^3 / 338.
    static JUNK: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~"
            .repeat(4)
    });

    /// What speaks for `text`, which `pattern` matches, if the search showed the crib `10^shown` texts.
    fn weigh(pattern: &str, text: &str, shown: f64) -> Weight {
        let stakes = Stakes {
            shown,
            keys: shown,
            ..Stakes::default()
        };
        stakes.weigh(
            &Crib::new(pattern).unwrap(),
            &Regex::new(pattern).unwrap(),
            text,
        )
    }

    /// log10 of the chance that `pattern` is in a text like `text`.
    fn chance(pattern: &str, text: &str) -> f64 {
        Crib::new(pattern).unwrap().log10_chance(text, 0..0, false)
    }

    #[test]
    fn longer_and_anchored_cribs_are_rarer() {
        let chances = [
            ".*",
            "[a-z]",
            "(?i)the",
            "the",
            "(?i)flag",
            "^flag",
            r"^flag\{",
            r"^flag\{[0-9a-f]{32}\}$",
        ]
        .map(|pattern| chance(pattern, &JUNK));
        assert_eq!(chances[0], 0.0);
        assert!(chances.is_sorted_by(|a, b| a >= b), "{chances:?}");
        assert!((-3.0..-1.0).contains(&chances[2]), "{chances:?}");
        assert!((chances[3] + 3.26).abs() < 0.1, "{chances:?}");
        assert!(chances[6] < -8.0, "{chances:?}");
    }

    #[test]
    fn what_may_be_missing_adds_nothing() {
        for (long, short) in [
            ("flag.*", "flag"),
            (".*flag.*", "flag"),
            ("x?flag", "flag"),
            ("(flag)", "flag"),
            ("^(?:flag)+", "^flag"),
            (r"\bflag\b", "flag"),
        ] {
            let (long_chance, short_chance) = (chance(long, &JUNK), chance(short, &JUNK));
            assert!((long_chance - short_chance).abs() < 1e-6, "{long}");
        }
        assert!(chance("flag|key", &JUNK) > chance("key", &JUNK));
        assert!(chance("flag|key", &JUNK) < chance("key", &JUNK) + 0.1);
    }

    #[test]
    fn the_estimate_is_near_the_count() {
        // Three letters in random small letters: 1 - (1 - 26^-3)^n
        let text: String = ('a'..='z').cycle().take(26 * 20).collect();
        let expected = (518.0 / 26f64.powi(3)).log10();
        assert!((chance("qzx", &text) - expected).abs() < 0.1);
    }

    #[test]
    fn a_crib_that_takes_long_to_match_is_measured_soon() {
        let start = std::time::Instant::now();
        for pattern in [
            r"(?:\w+\s?)+$",
            "(?:a|b|ab)*c{5,100}",
            ".{0,1000}x.{0,1000}",
        ] {
            assert!(chance(pattern, &JUNK) <= 0.0, "{pattern}");
        }
        assert!(start.elapsed().as_secs() < 5);
    }

    #[test]
    fn a_match_needs_more_than_the_texts_tried() {
        let junk = format!("{}the{}", &JUNK[..140], &JUNK[140..]);
        assert!(!weigh("the", &junk, 2.4).is_enough());
        let sentence = "the fishermen came back to the harbour before the storm";
        assert!(weigh("the", sentence, 2.4).is_enough());
        let german = "Der Schatz liegt hinter dem dritten Stein neben der Mauer.";
        assert!(weigh("der", german, 2.4).is_enough());
        let flag = format!("AXO-{{{}}}", &JUNK[..20]);
        assert!(weigh(r"^AXO-\{", &flag, 3.5).is_enough());
        // The same word between control characters
        let binary = "\u{1}\u{7f}\u{2}flag\u{5}\u{fffd}\u{6}";
        assert!(weigh("flag", binary, 2.4).surplus < weigh("flag", "%#$flag&+(", 2.4).surplus);
    }

    #[test]
    fn stakes_end_with_the_closure() {
        assert!(stakes().is_none());
        with_stakes(Some(Arc::default()), || {
            assert!(stakes().is_some());
            with_stakes(None, || assert!(stakes().is_none()));
            assert!(stakes().is_some());
        });
        assert!(stakes().is_none());
        let panicked = std::panic::catch_unwind(|| {
            with_stakes(Some(Arc::default()), || panic!("on purpose"));
        });
        assert!(panicked.is_err());
        assert!(stakes().is_none());
    }
}
