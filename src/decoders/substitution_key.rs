//! Finds the key of a simple substitution, any permutation of the alphabet, from about 35 letters
//! on, with or without the spaces between the words.
//!
//! In a short text many keys make letters that look like English: the likeliest letter quadgrams
//! of 50 letters are often nonsense such as `ntoblerstheconsofhehasmonstiprom`. The words tell
//! which key is right, but they don't lead to it, because one wrong letter spoils most of them.
//! There are 26! ≈ 4·10²⁶ keys, so the search uses both:
//!
//! 1. Several chains start at random keys and swap two letters of the key at a time. Quadgrams
//!    alone lead a chain to a key that makes sense here and there ([`Search::settle`]).
//! 2. From there a swap has to do for the words that the plaintext splits into as well
//!    ([`Search::explore`]). Nine in ten swaps make no sense to the quadgrams, and are dropped
//!    before the words are looked at, which takes ten times as long.
//! 3. The best keys are improved with all that is known about words: how frequent they are, which
//!    ones follow each other, and a longer list of rare ones ([`Search::refine`]).
//!
//! The result is a probability, not a score: how likely it is that English has these letters
//! ([`Language::sentence`]). So it can be compared with the number of keys and with chance
//! ([`Readings::evidence`]), and with the other keys ([`Readings::wrong`]): `collar` and `dollar`
//! may both do. A key is only [sure](Readings::is_sure) if neither leaves much doubt.

use super::evidence::repeated;
use super::playfair_decoder::Rng;
use super::soundex_decoder::{probability, RAREST_PAIR, WORDS_FILE};
use crate::checkers::english::is_word;
use crate::parallel::*;
use crate::storage::ngrams::{LetterRun, QUADGRAM_SCALE, QUADGRAM_TABLE};
use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::ops::RangeInclusive;

/// Plaintext letter of each cipher letter, all 0 to 25.
pub(super) type Key = [u8; 26];

/// Least [`Readings::evidence`] of a sure key. Of 3,600 random, transposed, polyalphabetic and
/// repeated texts and texts in 15 other languages, one had more: French that is nearly English
/// (`liberteplusgrandeconsiderant`). The others had at most 3.3. Of 50 letters of English, 98% have
/// more with the right key, of 40 letters 84%.
const MIN_EVIDENCE: f64 = 5.0;

/// Largest [`Readings::wrong`] of a sure key: one letter in 1,000. In a text of 50 letters, the other
/// keys have to have less than a twentieth of the probability if they change one letter. With 0.002,
/// 5 in 100 texts more had an answer, and one of them a wrong letter.
const MAX_WRONG: f64 = 0.001;

/// How many letters the quadgrams and words are looked up for in a long text. More don't help to
/// find the key.
pub(super) const SEARCH_LETTERS: usize = 250;

/// Steps of a chain by quadgrams alone.
const SETTLE: u32 = 5_000;

/// Their first temperature for each letter of the text, as a power of ten. It falls to 0.
const SETTLE_TEMPERATURE: f64 = 0.06;

/// Steps of a chain by quadgrams and words, for a text of one letter. They get fewer with the
/// square of the length, because quadgrams alone find the key of a long text, and a step takes
/// longer.
const EXPLORE: usize = 50_000_000;

/// The most steps of that kind.
const MAX_EXPLORE: usize = 20_000;

/// The temperature of the quadgrams in these steps, as a power of ten.
const QUADGRAM_TEMPERATURE: f64 = 4.0;

/// The first and the last temperature of the words.
const WORD_TEMPERATURES: (f64, f64) = (4.0, 1.2);

/// How many of the best keys are refined after each round of chains...
const REFINED: usize = 3;

/// ...if their words are at most this much less likely than the best key's, as a power of ten.
const REFINED_MARGIN: f32 = 10.0;

/// A swap that makes the quadgrams less likely than this isn't tried when a key is refined.
const REFINED_COST: i32 = 8 * QUADGRAM_SCALE as i32;

/// How many ways to move three letters are tried when no swap of two improves a key.
const CYCLES: usize = 100;

/// The most readings that are returned.
const MAX_READINGS: usize = 3;

/// The probability that a word isn't in a list.
const UNKNOWN: f64 = 0.03;

/// The probability that such a word goes on after a letter.
const UNKNOWN_GOES_ON: f64 = 0.85;

/// Names have letters that other words never have there: the K of `Kollywood`. So this share of the
/// letters of such words are any letter, half of them by how frequent it is and half at random.
const ODD_LETTERS: f64 = 0.1;

/// The probability that a word is one of the rare ones that only [`is_word`] knows...
const RARE: f64 = 0.2;

/// ...which are about this many...
const RARE_WORDS: f64 = 100_000.0;

/// ...if they have this many letters. Nearly half of all pairs of letters are in its list.
const RARE_LETTERS: RangeInclusive<usize> = 4..=16;

/// A word that only [`is_word`] knows isn't looked for behind a quadgram with this cost in
/// [`QUADGRAM_TABLE`] or more: the books that the table was made of don't have it.
const NEVER_SEEN: u8 = 215;

/// How much the word before counts for the next. The rest is how frequent it is anywhere.
const PAIR_WEIGHT: f64 = 0.5;

/// How much is done to find a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Effort {
    /// A few chains, on this thread. From 100 letters on it solves nine in ten of the texts that
    /// [`Effort::Full`] solves, and gives 19 in 20 of those up after 10 ms that aren't a
    /// substitution.
    Quick,
    /// Up to 48 chains, on all threads. A quarter of a second of work for 50 letters.
    Full,
}

impl Effort {
    /// How it is spent.
    fn plan(self) -> Plan {
        match self {
            Effort::Quick => Plan {
                chains: 4,
                rounds: 3,
                patience: 1,
                agreeing: 2,
                least: 0.0,
            },
            Effort::Full => Plan {
                chains: 8,
                rounds: 6,
                patience: 3,
                agreeing: 3,
                least: -0.15,
            },
        }
    }
}

/// How a search goes about it.
struct Plan {
    /// How many chains there are in a round.
    chains: u64,
    /// The most rounds.
    rounds: u64,
    /// After how many of them the search ends if no key was good enough to be refined.
    patience: u64,
    /// How many chains have to agree on the best key to end the search early.
    agreeing: u32,
    /// The least [evidence](Readings::evidence) of a key that is refined, for each letter and by its
    /// words alone. Refining adds about 0.1.
    least: f64,
}

/// A run of letters that words start with, in a tree of all of them.
#[derive(Debug, Clone, Copy, Default)]
struct Node {
    /// The letters it goes on with, a bit for each.
    letters: u32,
    /// The node with the first of them. The others follow.
    first: u32,
    /// The rank of the word that ends here, 0 if none does.
    word: u16,
}

/// The words of English, and how likely they are.
struct Language {
    /// The tree of the frequent words, the root first.
    nodes: Vec<Node>,
    /// log10 of the [`probability`] of each frequent word, by its rank.
    frequencies: Vec<f32>,
    /// The words that often follow each word, sorted, with the log10 of their probability there:
    /// `pairs[starts[word]..starts[word + 1]]`.
    pairs: Vec<(u16, f32)>,
    /// See `pairs`.
    starts: Vec<usize>,
}

/// Read when the first text comes in.
static LANGUAGE: Lazy<Language> = Lazy::new(|| Language::parse(WORDS_FILE));

/// The words that can end after each letter of a text, each with the log10 of the probability of
/// the best way to split the text up to there. Rank 0 is a word that isn't frequent, or the start.
type Ends = Vec<Vec<(u16, f32)>>;

/// The best probability among `words`.
fn best_of(words: &[(u16, f32)]) -> f32 {
    let scores = words.iter().map(|&(_, score)| score);
    scores.fold(f32::NEG_INFINITY, f32::max)
}

impl Language {
    /// Reads lines of a word and the words that often follow it, both the most frequent first.
    fn parse(file: &str) -> Language {
        let lines = || file.lines().filter(|line| !line.starts_with('#'));
        let words = lines().filter_map(|line| line.split(' ').next());
        let ranks: HashMap<&str, u16> = words.zip(0..).collect();

        let (mut pairs, mut starts) = (Vec::new(), vec![0]);
        for (first, line) in lines().enumerate() {
            let followers = line.split(' ').skip(1);
            let followers: Vec<u16> = followers.filter_map(|w| ranks.get(w).copied()).collect();
            let start = pairs.len();
            pairs.extend((1u32..).zip(&followers).map(|(place, &second)| {
                // By Zipf's law, the first of n is n times as frequent as the last, which is about
                // as frequent as the rarest pair of all
                let share = RAREST_PAIR * followers.len() as f64 / f64::from(place);
                let here = (share / probability(first)).min(1.0);
                let anywhere = probability(usize::from(second));
                let mixed = PAIR_WEIGHT * here + (1.0 - PAIR_WEIGHT) * anywhere;
                (second, mixed.log10() as f32)
            }));
            pairs[start..].sort_unstable_by_key(|&(second, _)| second);
            starts.push(pairs.len());
        }

        // Without apostrophes. Of `its` and `it's` the tree has the more frequent one
        let mut words: Vec<(Vec<u8>, u16)> = ranks
            .iter()
            .filter(|&(_, &rank)| rank != 0)
            .map(|(word, &rank)| (letters_of(word), rank))
            .collect();
        words.sort_unstable();
        let frequencies = 0..ranks.len();
        Language {
            nodes: tree(&words),
            frequencies: frequencies
                .map(|rank| probability(rank).log10() as f32)
                .collect(),
            pairs,
            starts,
        }
    }

    /// Calls `found` with the rank and the end of each frequent word that starts at `start`.
    #[inline(always)]
    fn words_from(
        &self,
        text: &Text,
        plain: &[u8],
        start: usize,
        mut found: impl FnMut(u16, usize),
    ) {
        let mut node = self.nodes[0];
        for end in start + 1..=text.piece_ends[start] {
            let letter = 1u32 << plain[end - 1];
            if node.letters & letter == 0 {
                return;
            }
            let before = (node.letters & (letter - 1)).count_ones();
            node = self.nodes[(node.first + before) as usize];
            if node.word != 0 && text.is_word_end(end) {
                found(node.word, end);
            }
        }
    }

    /// log10 of the probability of `plain` by the likeliest way to split it into frequent words and
    /// runs of other letters. Which words follow each other doesn't count. `best` is a buffer.
    fn split(&self, text: &Text, plain: &[u8], best: &mut Vec<f32>) -> f32 {
        let costs = &*COSTS;
        best.clear();
        best.resize(plain.len() + 1, f32::NEG_INFINITY);
        best[0] = 0.0;
        let mut unknown = UnknownWord::default();
        for start in 0..plain.len() {
            let here = best[start];
            self.words_from(text, plain, start, |word, end| {
                let score = here + costs.known + self.frequencies[usize::from(word)];
                best[end] = best[end].max(score);
            });
            if let Some(score) = unknown.push(text, plain, start, here) {
                best[start + 1] = best[start + 1].max(score);
            }
        }
        best[plain.len()]
    }

    /// The same, but it matters which words follow each other, and the words that only [`is_word`]
    /// knows count. `ends` is a buffer.
    fn sentence(&self, text: &Text, plain: &[u8], ends: &mut Ends) -> f32 {
        let costs = &*COSTS;
        let letters: Vec<u8> = plain.iter().map(|letter| b'a' + letter).collect();
        let letters = std::str::from_utf8(&letters).unwrap_or_default();
        ends.resize_with(ends.len().max(plain.len() + 1), Vec::new);
        ends.iter_mut().for_each(Vec::clear);
        ends[0].push((0, 0.0));
        let mut unknown = UnknownWord::default();
        for start in 0..plain.len() {
            let before = std::mem::take(&mut ends[start]);
            let here = best_of(&before);
            // The lengths of the frequent words from here, a bit for each
            let mut frequent = 0u32;
            self.words_from(text, plain, start, |word, end| {
                let after = |&(previous, score): &(u16, f32)| {
                    (0, score + self.after(previous, start > 0, word))
                };
                let scores: Vec<(u16, f32)> = before.iter().map(after).collect();
                ends[end].push((word, best_of(&scores) + costs.known));
                frequent |= 1 << (end - start).min(31);
            });
            let longest = text.piece_ends[start].min(start + RARE_LETTERS.end());
            for end in start + RARE_LETTERS.start()..=longest {
                if quadgram_cost(&plain[end - 4..end]) >= NEVER_SEEN {
                    break;
                }
                if frequent >> (end - start) & 1 == 0
                    && text.is_word_end(end)
                    && is_word(&letters[start..end])
                {
                    ends[end].push((0, here + costs.rare));
                }
            }
            if let Some(score) = unknown.push(text, plain, start, here) {
                ends[start + 1].push((0, score));
            }
            // Gives the buffer back
            ends[start] = before;
        }
        best_of(&ends[plain.len()])
    }

    /// log10 of the probability of `word` after the word `previous`, which is the start of the text
    /// or, if it `is_inside` it, a word that isn't frequent if its rank is 0.
    #[inline(always)]
    fn after(&self, previous: u16, is_inside: bool, word: u16) -> f32 {
        let anywhere = self.frequencies[usize::from(word)];
        if previous == 0 && is_inside {
            return anywhere;
        }
        let previous = usize::from(previous);
        let pairs = &self.pairs[self.starts[previous]..self.starts[previous + 1]];
        match pairs.binary_search_by_key(&word, |&(second, _)| second) {
            Ok(index) => pairs[index].1,
            Err(_) => anywhere + COSTS.no_pair,
        }
    }
}

/// The ASCII letters of `text` as 0 to 25.
fn letters_of(text: &str) -> Vec<u8> {
    text.bytes()
        .filter(u8::is_ascii_alphabetic)
        .map(|byte| byte.to_ascii_uppercase() - b'A')
        .collect()
}

/// The tree of the sorted `words`, each with its rank.
fn tree(words: &[(Vec<u8>, u16)]) -> Vec<Node> {
    let mut nodes = vec![Node::default()];
    // The words that start with the letters of each node, and how many letters that are
    let mut starting = vec![(words, 0)];
    let mut index = 0;
    while let Some(&(words, depth)) = starting.get(index) {
        let ending = words.partition_point(|(word, _)| word.len() == depth);
        nodes[index].word = words[..ending].first().map_or(0, |&(_, rank)| rank);
        nodes[index].first = nodes.len() as u32;
        for group in words[ending..].chunk_by(|a, b| a.0[depth] == b.0[depth]) {
            nodes[index].letters |= 1 << group[0].0[depth];
            nodes.push(Node::default());
            starting.push((group, depth + 1));
        }
        index += 1;
    }
    nodes
}

/// log10 probabilities of the kinds of words.
struct Costs {
    /// A frequent word, to be added to that of the word itself.
    known: f32,
    /// A frequent word that seldom follows the one before it.
    no_pair: f32,
    /// A certain word of those that only [`is_word`] knows.
    rare: f32,
    /// A word in no list, to be added to those of its letters.
    unknown: f32,
    /// Such a word goes on.
    goes_on: f32,
    /// Such a word ends.
    ends: f32,
    /// The least for a letter in such a word, see [`ODD_LETTERS`].
    letters: [f32; 26],
}

/// They are the same for every text.
static COSTS: Lazy<Costs> = Lazy::new(|| Costs {
    known: (1.0 - UNKNOWN - RARE).log10() as f32,
    no_pair: (1.0 - PAIR_WEIGHT).log10() as f32,
    rare: (RARE / RARE_WORDS).log10() as f32,
    unknown: UNKNOWN.log10() as f32,
    goes_on: UNKNOWN_GOES_ON.log10() as f32,
    ends: (1.0 - UNKNOWN_GOES_ON).log10() as f32,
    letters: std::array::from_fn(|letter| {
        let frequency = 10f64.powf(LetterRun::default().push(b'A' + letter as u8));
        (ODD_LETTERS * (frequency + 1.0 / 26.0) / 2.0).log10() as f32
    }),
});

/// The likeliest word in no list that goes on at a place of a text, a name for example. Its letters
/// are as likely as they are after the three before them anywhere in English, or [a little
/// likelier](ODD_LETTERS).
struct UnknownWord {
    /// The letters before.
    run: LetterRun,
    /// log10 of the probability of the text up to here, if the last letter is in such a word.
    score: f32,
}

impl Default for UnknownWord {
    fn default() -> Self {
        UnknownWord {
            run: LetterRun::default(),
            score: f32::NEG_INFINITY,
        }
    }
}

impl UnknownWord {
    /// Adds the letter at `start`. `here` is log10 of the probability of the text before it, if a
    /// word ends there. Returns the same for the end of this letter, if one can end there.
    #[inline(always)]
    fn push(&mut self, text: &Text, plain: &[u8], start: usize, here: f32) -> Option<f32> {
        let costs = &*COSTS;
        let letter = self.run.push(b'A' + plain[start]) as f32;
        let letter = letter.max(costs.letters[usize::from(plain[start])]);
        self.score = (here + costs.unknown).max(self.score + costs.goes_on) + letter;
        let end = text
            .is_word_end(start + 1)
            .then_some(self.score + costs.ends);
        if text.piece_ends[start] == start + 1 {
            self.score = f32::NEG_INFINITY;
        }
        end
    }
}

/// The cost of four plaintext letters in [`QUADGRAM_TABLE`].
#[inline(always)]
fn quadgram_cost(run: &[u8]) -> u8 {
    let index = run
        .iter()
        .fold(0, |index, &letter| index * 26 + usize::from(letter));
    QUADGRAM_TABLE[index]
}

/// The same for four cipher letters decrypted with `key`.
#[inline(always)]
fn encrypted_cost(run: &[u8], key: &Key) -> u8 {
    let plain: [u8; 4] = std::array::from_fn(|index| key[usize::from(run[index])]);
    quadgram_cost(&plain)
}

/// The letters of a ciphertext.
#[derive(Debug, PartialEq)]
pub(super) struct Text {
    /// The letters, 0 to 25.
    letters: Vec<u8>,
    /// Where the piece that each letter is in ends.
    piece_ends: Vec<usize>,
    /// Whether each piece is a word. If not, it is any number of them.
    has_spaces: bool,
    /// The letters that occur.
    present: Vec<u8>,
    /// The places of the quadgrams that each letter is in.
    quadgrams: [Vec<u16>; 26],
}

impl Text {
    /// A text of `pieces` of letters from 0 to 25: words if it `has_spaces`, and otherwise
    /// stretches of text with none.
    pub(super) fn new(pieces: &[&[u8]], has_spaces: bool) -> Text {
        let letters = pieces.concat();
        let mut piece_ends = Vec::with_capacity(letters.len());
        for piece in pieces {
            let end = piece_ends.len() + piece.len();
            piece_ends.resize(end, end);
        }
        let places = |letter: u8| {
            let quadgrams = letters.windows(4).enumerate();
            let with_letter = quadgrams.filter(|(_, quadgram)| quadgram.contains(&letter));
            with_letter.map(|(place, _)| place as u16).collect()
        };
        Text {
            present: (0..26).filter(|letter| letters.contains(letter)).collect(),
            quadgrams: std::array::from_fn(|letter| places(letter as u8)),
            has_spaces,
            piece_ends,
            letters,
        }
    }

    /// Whether a word can end after the first `end` letters.
    #[inline(always)]
    fn is_word_end(&self, end: usize) -> bool {
        !self.has_spaces || self.piece_ends[end - 1] == end
    }

    /// Writes its letters, decrypted with `key`, to `plain`.
    fn decrypt(&self, key: &Key, plain: &mut Vec<u8>) {
        plain.clear();
        plain.extend(self.letters.iter().map(|&letter| key[usize::from(letter)]));
    }

    /// Every pair of cipher letters of which at least one occurs, that one first.
    fn swaps(&self) -> Vec<(u8, u8)> {
        let is_new = |a: u8, b: u8| b > a || !self.present.contains(&b);
        let pairs = |&a: &u8| (0..26).filter(move |&b| b != a).map(move |b| (a, b));
        let pairs = self.present.iter().flat_map(pairs);
        pairs.filter(|&(a, b)| is_new(a, b)).collect()
    }

    /// log10 of how many keys there are that decrypt it in different ways.
    fn log10_keys(&self) -> f64 {
        let choices = (0..self.present.len()).map(|used| 26.0 - used as f64);
        choices.map(f64::log10).sum()
    }

    /// log10 of the probability of its letters if they say nothing, for the likeliest reason: they
    /// are random, some are more frequent than others, or they repeat what came before them. It is
    /// the same with every key.
    fn chance(&self) -> f64 {
        let random = -26f64.log10() * self.letters.len() as f64;
        let repeated = (0..=2).map(|before| repeated(&self.letters, before));
        repeated.fold(random, f64::max)
    }
}

/// A key, with the cost of each quadgram that it makes of a text.
struct State<'t> {
    /// The text.
    text: &'t Text,
    /// The key.
    key: Key,
    /// The cost of each quadgram of the plaintext, see [`QUADGRAM_TABLE`].
    costs: Vec<u8>,
    /// Their sum.
    cost: i32,
    /// The places and new costs of the quadgrams that the last [`State::try_swap`] changed.
    changed: Vec<(u16, u8)>,
}

impl State<'_> {
    /// `text` decrypted with `key`.
    fn new(text: &Text, key: Key) -> State<'_> {
        let quadgrams = text.letters.windows(4);
        let costs: Vec<u8> = quadgrams.map(|run| encrypted_cost(run, &key)).collect();
        State {
            text,
            key,
            cost: costs.iter().map(|&cost| i32::from(cost)).sum(),
            changed: Vec::with_capacity(costs.len()),
            costs,
        }
    }

    /// How much the cost grows if the cipher letters `a` and `b` swap their plaintext letters.
    /// [`State::swap`] makes them.
    #[inline]
    fn try_swap(&mut self, a: u8, b: u8) -> i32 {
        let key = swapped(&self.key, a, b);
        self.changed.clear();
        let mut growth = 0;
        for (letter, counted) in [(a, None), (b, Some(a))] {
            for &place in &self.text.quadgrams[usize::from(letter)] {
                let start = usize::from(place);
                let run = &self.text.letters[start..start + 4];
                if counted.is_some_and(|counted| run.contains(&counted)) {
                    continue;
                }
                let cost = encrypted_cost(run, &key);
                growth += i32::from(cost) - i32::from(self.costs[start]);
                self.changed.push((place, cost));
            }
        }
        growth
    }

    /// Makes the swap that [`State::try_swap`] tried last, which returned `growth`.
    fn swap(&mut self, a: u8, b: u8, growth: i32) {
        self.key = swapped(&self.key, a, b);
        for &(place, cost) in &self.changed {
            self.costs[usize::from(place)] = cost;
        }
        self.cost += growth;
    }
}

/// `key` after the cipher letters `a` and `b` swapped their plaintext letters.
#[inline(always)]
fn swapped(key: &Key, a: u8, b: u8) -> Key {
    let mut key = *key;
    key.swap(usize::from(a), usize::from(b));
    key
}

/// The most that a step may cost at temperature 1: more than x with a probability of e^-x.
#[inline(always)]
fn allowance(random: &mut Rng) -> f64 {
    -(1.0 - random.unit()).ln()
}

/// What the search found.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Readings {
    /// The likeliest keys, the best first, at most [`MAX_READINGS`]. They decrypt the text in
    /// different ways.
    pub(super) keys: Vec<Key>,
    /// How much likelier the text is as English encrypted with some key than by chance, as a power
    /// of ten: with the best key, less the number of keys there are.
    pub(super) evidence: f64,
    /// The share of its letters that the best key is likely to have wrong, by the probability of
    /// the other keys that were tried.
    pub(super) wrong: f64,
}

impl Readings {
    /// There are none that make sense.
    const NONE: Readings = Readings {
        keys: Vec::new(),
        evidence: f64::NEG_INFINITY,
        wrong: 1.0,
    };

    /// Whether the best key is right beyond reasonable doubt.
    pub(super) fn is_sure(&self) -> bool {
        self.evidence >= MIN_EVIDENCE && self.wrong <= MAX_WRONG
    }

    /// Whether the text is likelier to be English under this cipher than not.
    pub(super) fn is_likely(&self) -> bool {
        self.evidence >= 0.0
    }
}

/// The search for the key of a text.
pub(super) struct Search<'t> {
    /// The text, with four letters or more.
    text: &'t Text,
    /// The words of English.
    language: &'static Language,
}

impl<'t> Search<'t> {
    /// A search for the key of `text`, which has four letters or more.
    pub(super) fn new(text: &'t Text) -> Search<'t> {
        let language = &*LANGUAGE;
        Search { text, language }
    }

    /// The likeliest keys.
    pub(super) fn readings(&self, effort: Effort) -> Readings {
        let plan = effort.plan();
        let least = plan.least * self.text.letters.len() as f64;
        let mut ends = Ends::new();
        let mut found: Vec<Found> = Vec::new();
        let mut refined: Vec<(Key, f32)> = Vec::new();
        for round in 0..plan.rounds {
            let seeds: Vec<u64> = (round * plan.chains..(round + 1) * plan.chains).collect();
            let keys: Vec<(Key, f32)> = match effort {
                Effort::Quick => seeds.iter().map(|&seed| self.chain(seed)).collect(),
                Effort::Full => seeds.par_iter().map(|&seed| self.chain(seed)).collect(),
            };
            for (key, words) in keys {
                self.count(&mut found, key, words);
            }
            let best = found[0].words;
            for found in found.iter_mut().take(REFINED) {
                let is_good =
                    found.words >= best - REFINED_MARGIN && self.evidence(found.words) >= least;
                if is_good && !found.is_refined {
                    found.is_refined = true;
                    let (key, score) = self.refine(found.key, &mut ends);
                    if !refined.iter().any(|(other, _)| self.is_same(other, &key)) {
                        refined.push((key, score));
                    }
                }
            }
            let is_hopeless = refined.is_empty() && round + 1 >= plan.patience;
            if is_hopeless || found[0].chains >= plan.agreeing {
                break;
            }
        }
        self.compare(refined, &mut ends)
    }

    /// Adds a `key` that a chain ended with to `found`, which is sorted by the score of the `words`.
    fn count(&self, found: &mut Vec<Found>, key: Key, words: f32) {
        if let Some(known) = found
            .iter_mut()
            .find(|known| self.is_same(&known.key, &key))
        {
            known.chains += 1;
            return;
        }
        let place = found.partition_point(|known| known.words >= words);
        let new = Found {
            key,
            words,
            chains: 1,
            is_refined: false,
        };
        found.insert(place, new);
    }

    /// Looks at the keys near the best of `refined`, and compares them all.
    fn compare(&self, mut refined: Vec<(Key, f32)>, ends: &mut Ends) -> Readings {
        refined.sort_by(|a, b| b.1.total_cmp(&a.1));
        let Some(&(best, score)) = refined.first() else {
            return Readings::NONE;
        };
        let mut state = State::new(self.text, best);
        for (a, b) in self.text.swaps() {
            if state.try_swap(a, b) <= REFINED_COST {
                let key = swapped(&best, a, b);
                if !refined.iter().any(|(other, _)| self.is_same(other, &key)) {
                    refined.push((key, self.sentence(&key, ends)));
                }
            }
        }
        // Stable, so the best one stays first
        refined.sort_by(|a, b| b.1.total_cmp(&a.1));
        let letters = &self.text.letters;
        let (mut all, mut wrong) = (0.0, 0.0);
        for (key, other) in &refined {
            let probability = 10f64.powf(f64::from(other - score));
            let is_wrong = |&&letter: &&u8| key[usize::from(letter)] != best[usize::from(letter)];
            all += probability;
            wrong += probability * letters.iter().filter(is_wrong).count() as f64;
        }
        refined.truncate(MAX_READINGS);
        Readings {
            keys: refined.into_iter().map(|(key, _)| key).collect(),
            evidence: self.evidence(score),
            wrong: wrong / all / letters.len() as f64,
        }
    }

    /// The [`Readings::evidence`] for a key with this [`Language::sentence`].
    fn evidence(&self, score: f32) -> f64 {
        f64::from(score) - self.text.log10_keys() - self.text.chance()
    }

    /// The [`Language::sentence`] of the plaintext with `key`.
    fn sentence(&self, key: &Key, ends: &mut Ends) -> f32 {
        let mut plain = Vec::with_capacity(self.text.letters.len());
        self.text.decrypt(key, &mut plain);
        self.language.sentence(self.text, &plain, ends)
    }

    /// Whether two keys decrypt the text in the same way.
    fn is_same(&self, a: &Key, b: &Key) -> bool {
        let mut present = self.text.present.iter().map(|&letter| usize::from(letter));
        present.all(|letter| a[letter] == b[letter])
    }

    /// Two different cipher letters, of which the first occurs: swapping two that don't changes
    /// nothing.
    #[inline(always)]
    fn pair(&self, random: &mut Rng) -> (u8, u8) {
        let a = self.text.present[random.below(self.text.present.len())];
        let b = random.below(25) as u8;
        (a, b + u8::from(b >= a))
    }

    /// The key with the likeliest words on the way from a random one, and its [`Language::split`].
    fn chain(&self, seed: u64) -> (Key, f32) {
        let mut random = Rng::new(seed);
        let mut key: Key = std::array::from_fn(|letter| letter as u8);
        for letter in (1..key.len()).rev() {
            key.swap(letter, random.below(letter + 1));
        }
        let mut state = State::new(self.text, key);
        self.settle(&mut state, &mut random);
        self.explore(&mut state, &mut random)
    }

    /// Simulated annealing by the quadgrams.
    fn settle(&self, state: &mut State, random: &mut Rng) {
        let hottest = SETTLE_TEMPERATURE * self.text.letters.len() as f64;
        for left in (1..=SETTLE).rev() {
            let temperature = hottest * f64::from(left) / f64::from(SETTLE);
            let (a, b) = self.pair(random);
            let growth = state.try_swap(a, b);
            if f64::from(growth) <= allowance(random) * temperature * QUADGRAM_SCALE {
                state.swap(a, b, growth);
            }
        }
    }

    /// A walk among the keys that do for both the quadgrams and the words. Returns the one with the
    /// likeliest words, and their [`Language::split`].
    fn explore(&self, state: &mut State, random: &mut Rng) -> (Key, f32) {
        let (mut plain, mut buffer) = (Vec::new(), Vec::new());
        self.text.decrypt(&state.key, &mut plain);
        let mut words = self.language.split(self.text, &plain, &mut buffer);
        let mut best = (state.key, words);
        let (hot, cold) = WORD_TEMPERATURES;
        let steps = MAX_EXPLORE.min(EXPLORE / self.text.letters.len().pow(2));
        for step in 0..steps {
            let (a, b) = self.pair(random);
            let growth = state.try_swap(a, b);
            if f64::from(growth) > allowance(random) * QUADGRAM_TEMPERATURE * QUADGRAM_SCALE {
                continue;
            }
            let key = swapped(&state.key, a, b);
            self.text.decrypt(&key, &mut plain);
            let new = self.language.split(self.text, &plain, &mut buffer);
            let temperature = hot + (cold - hot) * step as f64 / steps as f64;
            if f64::from(words - new) <= allowance(random) * temperature {
                state.swap(a, b, growth);
                words = new;
                if words > best.1 {
                    best = (key, words);
                }
            }
        }
        best
    }

    /// Improves `key` until no swap of two letters and none of the likeliest ways to move three
    /// make the sentence likelier. Returns its [`Language::sentence`] too.
    fn refine(&self, key: Key, ends: &mut Ends) -> (Key, f32) {
        let swaps = self.text.swaps();
        let mut state = State::new(self.text, key);
        let mut score = self.sentence(&key, ends);
        loop {
            let before = score;
            for &(a, b) in &swaps {
                let growth = state.try_swap(a, b);
                if growth > REFINED_COST {
                    continue;
                }
                let new = self.sentence(&swapped(&state.key, a, b), ends);
                if new > score {
                    state.swap(a, b, growth);
                    score = new;
                }
            }
            if score > before {
                continue;
            }
            let keys = self.cycles(&mut state).into_iter();
            let mut scored = keys.map(|key| (key, self.sentence(&key, ends)));
            match scored.find(|&(_, new)| new > score) {
                Some((key, new)) => {
                    state = State::new(self.text, key);
                    score = new;
                }
                None => return (state.key, score),
            }
        }
    }

    /// The keys that differ from that of `state` in three letters and have the likeliest quadgrams,
    /// at most [`CYCLES`]. Leaves the state as it was.
    fn cycles(&self, state: &mut State) -> Vec<Key> {
        let present = &self.text.present;
        let (key, cost) = (state.key, state.cost);
        let mut keys: Vec<(i32, Key)> = Vec::new();
        for &a in present {
            for b in (0..26).filter(|&b| b != a) {
                let growth = state.try_swap(a, b);
                state.swap(a, b, growth);
                for &c in present.iter().filter(|&&c| c != a && c != b) {
                    let growth = state.try_swap(b, c) + state.cost - cost;
                    if growth <= REFINED_COST {
                        keys.push((growth, swapped(&state.key, b, c)));
                    }
                }
                let growth = state.try_swap(a, b);
                state.swap(a, b, growth);
            }
        }
        debug_assert_eq!((key, cost), (state.key, state.cost));
        keys.sort_unstable();
        keys.truncate(CYCLES);
        keys.into_iter().map(|(_, key)| key).collect()
    }

    /// Improves the letters of `key` that aren't in `known`, a text that was searched before, until
    /// no swap of two of them makes the sentence likelier.
    pub(super) fn complete(&self, mut key: Key, known: &Text) -> Key {
        let is_free = |letter: &u8| !known.present.contains(letter);
        let mut swaps = self.text.swaps();
        swaps.retain(|(a, b)| is_free(a) && is_free(b));
        let mut ends = Ends::new();
        let mut score = self.sentence(&key, &mut ends);
        loop {
            let before = score;
            for &(a, b) in &swaps {
                let other = swapped(&key, a, b);
                let new = self.sentence(&other, &mut ends);
                if new > score {
                    (key, score) = (other, new);
                }
            }
            if score == before {
                return key;
            }
        }
    }
}

/// A key that chains ended with.
struct Found {
    /// The key.
    key: Key,
    /// Its [`Language::split`].
    words: f32,
    /// How many chains ended with it.
    chains: u32,
    /// Whether it was refined.
    is_refined: bool,
}
