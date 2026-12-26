//! What a search that found no plaintext can still say: which rejected texts came nearest to
//! English, which ciphers it left out, how it ended.
//!
//! The search offers [`NearMisses`] every text its decoders make. They only watch: nothing here
//! changes what the search does next or what it accepts.
//!
//! When the search ends with nothing, [`NearMisses::add_guesses`] also asks the crackers that
//! guess a key when they accept none (Vigenère, Beaufort, Porta and autokey) for their best keys
//! on the input, so a text that one of them rejected still says how close it came.

use once_cell::sync::Lazy;
use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::time::Duration;

use super::deep_pass;
use crate::checkers::crib::Weight;
use crate::checkers::failure_message::is_failure_message;
use crate::checkers::regex_checker::weigh;
use crate::decoders::freedom::{freedom, log10_keys, stakes, Freedom, SUBSTITUTION};
use crate::decoders::outer_layers::OuterLayers;
use crate::decoders::DECODER_MAP;
use crate::storage::ngrams::LetterRun;
use crate::{CrackResult, DecoderResult};

/// The most near misses a search keeps.
pub(crate) const MAX_NEAR_MISSES: usize = 5;

/// The least [`Evidence::log10`] of a near miss, above that of the input.
pub(crate) const MIN_EVIDENCE: f64 = 3.0;

/// The fewest letters a near miss has.
const MIN_LETTERS: usize = 10;

/// How many other characters than letters and spaces it can have, one in so many. Sentences have
/// about one in twenty.
const OTHERS_ONE_IN: usize = 6;

/// How many letters are read. More would only say the same, and cost time on long texts.
const MAX_LETTERS: usize = 200;

/// The most that one letter counts against a text. Names and typing errors have letters that
/// English never has there: without this bound `kiryuschikcen` outweighs the sentence around it.
/// Of 20,000 strings of 50 random letters none gets more than 0 with it, while sentences of 40 to
/// 60 letters have 16 to 39.
const MAX_PENALTY: f64 = 0.7;

/// Letters after which a text that reads like noise in both directions is given up on...
const PROBE_LETTERS: usize = 20;

/// ...because its evidence is under this. The first 20 letters of sentences have 5 or more.
const MIN_PROBE_EVIDENCE: f64 = -4.0;

/// How much of an English text's letters says that it is English, on average, as a power of ten
/// for each letter: what [`Evidence::score`] is measured against.
const ENGLISH_PER_LETTER: f64 = 0.55;

/// How English a text's letters are, read from the direction that makes more sense.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Evidence {
    /// How much likelier they are as English than as random letters, as a power of ten.
    pub(crate) log10: f64,
    /// How many letters that is about.
    pub(crate) letters: usize,
    /// Whether they were read from the last to the first.
    pub(crate) backwards: bool,
}

impl Evidence {
    /// The evidence in `text`, or `None` if it has none to speak of: few letters, more other
    /// characters than a sentence has, or letters that make no sense in either direction.
    pub(crate) fn of(text: &str) -> Option<Evidence> {
        if !has_likely_letters(text) {
            return None;
        }
        let (mut letters, mut others) = (Vec::new(), 0);
        for byte in text.bytes() {
            if byte.is_ascii_alphabetic() {
                letters.push(byte.to_ascii_lowercase());
                if letters.len() == MAX_LETTERS {
                    break;
                }
            } else if !byte.is_ascii_whitespace() {
                others += 1;
            }
        }
        let enough = letters.len() >= MIN_LETTERS && others * OTHERS_ONE_IN <= letters.len();
        if !enough || is_monotonous(&letters) {
            return None;
        }
        let forwards = letter_evidence(letters.iter());
        let backwards = letter_evidence(letters.iter().rev());
        let log10 = forwards.max(backwards);
        (log10 > f64::NEG_INFINITY).then_some(Evidence {
            log10,
            letters: letters.len(),
            backwards: backwards > forwards,
        })
    }

    /// The evidence as a share of what an English text of this length has, from 0 to 1.
    pub(crate) fn score(&self) -> f64 {
        (self.log10 / (self.letters as f64 * ENGLISH_PER_LETTER)).clamp(0.0, 1.0)
    }
}

/// What each byte says about a text by itself, in thousandths: a letter its [`letter_evidence`],
/// whitespace nothing, and anything else that the text is no sentence.
static BYTES: Lazy<[i32; 256]> = Lazy::new(|| {
    std::array::from_fn(|byte| match byte as u8 {
        letter if letter.is_ascii_alphabetic() => {
            (letter_evidence([letter.to_ascii_lowercase()].iter()) * 1000.0) as i32
        }
        space if space.is_ascii_whitespace() => 0,
        _ => -350,
    })
});

/// Whether `text` has more of the letters that are frequent in English than chance gives. The
/// search asks this of every text it makes, so it is only a sum, and it leaves few to look at: 2
/// in 100 texts under a wrong Caesar or ROT47 key pass, and 99.7 in 100 sentences.
fn has_likely_letters(text: &str) -> bool {
    let bytes = text.bytes().take(MAX_LETTERS);
    bytes.map(|byte| BYTES[usize::from(byte)]).sum::<i32>() > 0
}

/// Whether two of `letters` are the same far more often than in English, as in `EDDEDEEDDE` or
/// `aaaaaaa`. The letters of such a text are likely ones, but it says nothing.
fn is_monotonous(letters: &[u8]) -> bool {
    let mut counts = [0usize; 26];
    for letter in letters {
        counts[usize::from(letter - b'a')] += 1;
    }
    let total = letters.len() as f64;
    let pairs: usize = counts.iter().map(|&n| n * n.saturating_sub(1)).sum();
    pairs as f64 / (total * (total - 1.0)) > 0.12 + 1.0 / total
}

/// How much likelier `letters` are in English, by the three before each, than at random, as a
/// power of ten. Negative infinity if the first [`PROBE_LETTERS`] make no sense.
fn letter_evidence<'a>(letters: impl Iterator<Item = &'a u8>) -> f64 {
    let random = 26f64.log10();
    let mut run = LetterRun::default();
    let mut evidence = 0.0;
    for (index, &letter) in letters.enumerate() {
        evidence += (run.push(letter) + random).max(-MAX_PENALTY);
        if index + 1 == PROBE_LETTERS && evidence < MIN_PROBE_EVIDENCE {
            return f64::NEG_INFINITY;
        }
    }
    evidence
}

/// A text the search made and didn't accept.
#[derive(Debug, Clone)]
pub(crate) struct NearMiss {
    /// The text.
    pub(crate) text: String,
    /// The decoders that made it, in order.
    pub(crate) path: Vec<CrackResult>,
    /// How English it is, less the number of keys that the decoders had to choose from.
    pub(crate) evidence: Evidence,
}

impl NearMiss {
    /// `text`, made by the decoders in `path` and then `last`, if it is as English as a near
    /// miss has to be and more than `floor`.
    pub(crate) fn new(
        text: &str,
        path: &[CrackResult],
        last: impl FnOnce() -> CrackResult,
        floor: f64,
    ) -> Option<NearMiss> {
        let mut evidence = Evidence::of(text)?;
        if evidence.log10 <= floor || is_failure_message(text) {
            return None;
        }
        let mut path = path.to_vec();
        path.push(last());
        evidence.log10 -= path.iter().map(log10_keys).sum::<f64>();
        (evidence.log10 > floor).then(|| NearMiss {
            text: text.to_string(),
            path,
            evidence,
        })
    }

    /// `result`, which a checker accepted and the search then rejected, if it is one.
    pub(crate) fn of_result(result: &DecoderResult) -> Option<NearMiss> {
        let (last, path) = result.path.split_last()?;
        NearMiss::new(result.text.first()?, path, || last.clone(), 0.0)
    }

    /// The ciphertext, if it is one of the guesses that the substitution cracker made at it.
    fn guess_at(&self) -> Option<&str> {
        let last = self.path.last()?;
        (last.decoder == SUBSTITUTION).then_some(last.encrypted_text.as_str())
    }

    /// Gives `guesses`, the ones of the substitution cracker at one text, the evidence of the most
    /// English one. The cracker knows better than their letters which is the likeliest, so they
    /// have to stay in its order.
    pub(crate) fn level(guesses: &mut [NearMiss]) {
        let evidence = guesses.iter().map(|miss| miss.evidence.log10);
        let most = evidence.fold(f64::NEG_INFINITY, f64::max);
        for miss in guesses {
            miss.evidence.log10 = most;
        }
    }

    /// Whether it is `other` again, perhaps turned round, or with up to a fifth of the characters
    /// changed: a decoder with nearly the right key makes `whatareth_names` of `whatarethenames`.
    /// The substitution cracker's guesses at one text only differ in a few letters, but those are
    /// what it couldn't decide.
    fn is_like(&self, other: &NearMiss) -> bool {
        let read = |miss: &NearMiss| {
            let mut text: Vec<char> = miss.text.to_lowercase().chars().collect();
            if miss.evidence.backwards {
                text.reverse();
            }
            text
        };
        let (a, b) = (read(self), read(other));
        let same = a.iter().zip(&b).filter(|(a, b)| a == b).count();
        let are_guesses = self.guess_at().is_some() && self.guess_at() == other.guess_at();
        let least = if are_guesses { 5 } else { 4 };
        a.len() == b.len() && same * 5 >= a.len() * least
    }

    /// The order near misses are listed in: the most English first, then the shortest path.
    fn order(&self, other: &NearMiss) -> Ordering {
        let evidence = other.evidence.log10.total_cmp(&self.evidence.log10);
        evidence.then_with(|| self.path.len().cmp(&other.path.len()))
    }
}

/// The most texts that a search keeps because the crib matched them.
const MAX_CRIB_MATCHES: usize = 3;

/// A crib that matches random texts more often than this, as a power of ten, says nothing about any.
const LIKELY_BY_CHANCE: f64 = -0.3;

/// A text that the crib matched and that wasn't accepted, because chance explains the match.
#[derive(Debug, Clone)]
pub(crate) struct CribMatch {
    /// The text.
    pub(crate) text: String,
    /// The decoders that made it, in order.
    pub(crate) path: Vec<CrackResult>,
    /// What speaks for it.
    pub(crate) weight: Weight,
}

impl CribMatch {
    /// `text`, which the crib matched, made by the decoders in `path` and then `last`.
    pub(crate) fn new(text: &str, path: &[CrackResult], last: CrackResult) -> Option<CribMatch> {
        let path: Vec<CrackResult> = path.iter().cloned().chain([last]).collect();
        let weight = weigh(text, &stakes(&path, None))?;
        (weight.log10_chance < LIKELY_BY_CHANCE).then(|| CribMatch {
            text: text.to_string(),
            path,
            weight,
        })
    }

    /// `result`, which the search rejected, if the crib had accepted it.
    pub(crate) fn of_result(result: &DecoderResult) -> Option<CribMatch> {
        let (last, path) = result.path.split_last()?;
        CribMatch::new(result.text.first()?, path, last.clone())
    }
}

/// The crackers that say which keys they would have tried when they accept none, in the order
/// they are asked. Each one's best keys are near misses of a search that found nothing.
const GUESSERS: &[&str] = &["Beaufort", "Vigenere", "Vigenere Autokey", "Porta"];

/// The best keys of [`GUESSERS`] for `input`, as near misses: what the crackers would have
/// decrypted the text with if they had been sure of it. Only those with more evidence than
/// `floor` are kept, as for any other near miss.
fn guesses(input: &str, floor: f64) -> Vec<NearMiss> {
    let mut misses = Vec::new();
    for &name in GUESSERS {
        let decoder = DECODER_MAP[name].get::<()>();
        for (text, key) in decoder.best_guesses(input) {
            let last = || {
                let mut step = CrackResult::new(&crate::Decoder::default(), input.to_string());
                step.decoder = name;
                step.key = Some(key.clone());
                step
            };
            if let Some(miss) = NearMiss::new(&text, &[], last, floor) {
                misses.push(miss);
            }
        }
    }
    misses
}

/// The texts of a search that came nearest to English, the best first.
#[derive(Debug)]
pub(crate) struct NearMisses {
    /// The evidence that a near miss has to have more of: what the input has as it is, and
    /// [`MIN_EVIDENCE`]. Its words in another order are no news.
    least: f64,
    /// At most [`MAX_NEAR_MISSES`], none [like](NearMiss::is_like) another.
    best: Vec<NearMiss>,
    /// What only the crib spoke for, the best first, at most [`MAX_CRIB_MATCHES`].
    crib_matches: Vec<CribMatch>,
    /// The layers that are certainly right.
    outer_layers: Option<OuterLayers>,
    /// The text the search started from, for [`NearMisses::add_guesses`].
    input: String,
}

impl NearMisses {
    /// None yet, for a search in `input`.
    pub(crate) fn new(input: &str) -> NearMisses {
        let letters: Vec<u8> = input
            .bytes()
            .filter(u8::is_ascii_alphabetic)
            .map(|letter| letter.to_ascii_lowercase())
            .collect();
        // A decoder may turn the end of a long input to the front
        let parts = letters.chunks(MAX_LETTERS);
        let most = parts.map(|part| letter_evidence(part.iter()));
        NearMisses {
            least: most.fold(0.0, f64::max) + MIN_EVIDENCE,
            best: Vec::new(),
            crib_matches: Vec::new(),
            outer_layers: None,
            input: input.to_string(),
        }
    }

    /// Adds the best keys that the crackers of [`GUESSERS`] would try for the input, as near
    /// misses. A short text that a cracker rejected has none of its readings in the search, so
    /// this is what says how near it came.
    pub(crate) fn add_guesses(&mut self) {
        let misses = guesses(&self.input, self.floor());
        self.extend(misses);
    }

    /// Adds those of `matches`, in the order the search made them, that chance explains least.
    pub(crate) fn add_crib_matches(&mut self, matches: impl IntoIterator<Item = CribMatch>) {
        for found in matches {
            if self
                .crib_matches
                .iter()
                .any(|known| known.text == found.text)
            {
                continue;
            }
            self.crib_matches.push(found);
            // Stable, so of equals the one found first stays first
            self.crib_matches
                .sort_by(|a, b| b.weight.surplus.total_cmp(&a.weight.surplus));
            self.crib_matches.truncate(MAX_CRIB_MATCHES);
        }
    }

    /// Keeps `layers` if they say more than the ones known.
    pub(crate) fn add_outer_layers(&mut self, layers: OuterLayers) {
        let known = self.outer_layers.as_ref();
        if known.is_none_or(|known| layers.is_better_than(known)) {
            self.outer_layers = Some(layers);
        }
    }

    /// The near misses, the best first.
    #[cfg(test)]
    pub(crate) fn best(&self) -> &[NearMiss] {
        &self.best
    }

    /// How much evidence a text needs to become one.
    pub(crate) fn floor(&self) -> f64 {
        match self.best.get(MAX_NEAR_MISSES - 1) {
            Some(last) => last.evidence.log10,
            None => self.least,
        }
    }

    /// Adds those of `misses`, in the order the search made them, that are good enough.
    pub(crate) fn extend(&mut self, misses: impl IntoIterator<Item = NearMiss>) {
        for miss in misses {
            if miss.evidence.log10 <= self.least {
                continue;
            }
            match self.best.iter_mut().find(|known| known.is_like(&miss)) {
                Some(known) if miss.order(known) == Ordering::Less => *known = miss,
                Some(_) => continue,
                None => self.best.push(miss),
            }
            // Stable, so of equals the one found first stays first
            self.best.sort_by(NearMiss::order);
            self.best.truncate(MAX_NEAR_MISSES);
        }
    }
}

/// How a search ended that found nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ending {
    /// There was nothing left to try.
    Finished,
    /// It ran out of time.
    TimedOut,
}

/// What a search did, for the answer when it found nothing: see
/// [`DecodeOutput::or_report`](crate::agent::DecodeOutput::or_report).
#[derive(Debug, Clone, Default)]
pub struct SearchReport {
    /// How it ended, `None` if it found something or didn't run.
    pub(crate) ending: Option<Ending>,
    /// How long it ran.
    pub(crate) elapsed: Duration,
    /// The rejected texts that came nearest to English, the best first.
    pub(crate) near_misses: Vec<NearMiss>,
    /// The texts that only the crib spoke for, the best first.
    pub(crate) crib_matches: Vec<CribMatch>,
    /// The layers that are certainly right, though nothing readable was inside.
    pub(crate) outer_layers: Option<OuterLayers>,
    /// Pairs of ciphers that it would have tried if it had known what to look for.
    pub(crate) skipped: Vec<(&'static str, &'static str)>,
}

impl SearchReport {
    /// The report of a search that ended with `ending` after `elapsed`, whose near misses are
    /// `near_misses`, and that tried every decoder behind each of `first_ciphers` but those that
    /// neither of its passes tries there.
    pub(crate) fn new(
        ending: Ending,
        elapsed: Duration,
        near_misses: NearMisses,
        first_ciphers: &BTreeSet<&'static str>,
    ) -> SearchReport {
        SearchReport {
            ending: Some(ending),
            elapsed,
            near_misses: near_misses.best,
            crib_matches: near_misses.crib_matches,
            outer_layers: near_misses.outer_layers,
            skipped: COMMON_PAIRS
                .iter()
                .copied()
                .filter(|(first, second)| {
                    first_ciphers.contains(first) && !deep_pass::tries(first, second)
                })
                .collect(),
        }
    }
}

/// Two ciphers that people may use one after the other, in the order that undoes them, the most
/// common first. The deep pass has most of the common ones, these are what it leaves out.
const COMMON_PAIRS: &[(&str, &str)] = &[
    ("Vigenere", "Columnar Transposition"),
    ("Affine", "Vigenere"),
    ("railfence", "Columnar Transposition"),
    ("railfence", "Playfair"),
    ("caesar", "Playfair"),
];

/// The first cipher in `path`, if there is one.
pub(crate) fn first_cipher(path: &[CrackResult]) -> Option<&'static str> {
    path.iter()
        .map(|step| step.decoder)
        .find(|name| freedom(name) != Freedom::Fixed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAINTEXT: &str = "whatarethenamesofkiryuschikcenandichibanscrawfish";

    /// A step of the decoder `name` with `key`.
    fn step(name: &'static str, key: &str) -> CrackResult {
        let mut step = CrackResult::new(&crate::Decoder::default(), String::new());
        step.decoder = name;
        step.key = Some(key.to_string());
        step
    }

    fn miss(text: &str, path: &[&'static str]) -> NearMiss {
        let (last, path) = path.split_last().unwrap();
        let path: Vec<CrackResult> = path.iter().map(|name| step(name, "")).collect();
        NearMiss::new(text, &path, || step(last, ""), 0.0).unwrap()
    }

    #[test]
    fn evidence_is_found_in_both_directions() {
        let forwards = Evidence::of(PLAINTEXT).unwrap();
        assert!(forwards.log10 > 8.0 && !forwards.backwards, "{forwards:?}");
        let reversed: String = PLAINTEXT.chars().rev().collect();
        let backwards = Evidence::of(&reversed).unwrap();
        assert!(backwards.backwards);
        assert_eq!(backwards.log10, forwards.log10);

        let sentence = Evidence::of("The names of the brothers were on the door.").unwrap();
        assert!(sentence.score() > 0.8, "{sentence:?}");
        assert!(Evidence::of("helloworld").unwrap().log10 > MIN_EVIDENCE);
    }

    #[test]
    fn text_that_says_nothing_has_no_evidence() {
        for text in [
            "",
            "the cat",
            "aaaaaaaaaaaaaaaaaaaa",
            "EDDEDDEEEDEDDDEDDEEDEEEEDEDDDEEDDDEEDDEDEEDEEDDDDEEDEDDEDEEE",
            "D^EcIf^GH_Iefac^b`eadD`EDH^IHe]aD]ceIfe^",
            "189a860f408ba1bfe3f7483516498a2bc19a6e1f",
        ] {
            assert_eq!(Evidence::of(text), None, "{text:?}");
        }
        for text in ["qzxjvkwpfmdhgtlbnrcysa", "ztqkvbnmwoeirutyalskdjfhg"] {
            let evidence = Evidence::of(text).map_or(0.0, |evidence| evidence.log10);
            assert!(evidence <= 0.0, "{text:?}: {evidence}");
        }
    }

    #[test]
    fn keys_count_against_a_near_miss() {
        let evidence = |decoder, key: &str| {
            let miss = NearMiss::new(PLAINTEXT, &[], || step(decoder, key), 0.0);
            miss.map(|miss| miss.evidence.log10)
        };
        let base64 = evidence("Base64", "").unwrap();
        assert_eq!(base64, Evidence::of(PLAINTEXT).unwrap().log10);
        assert!(evidence("Affine", "a=25, b=6").unwrap() < base64);
        assert!(evidence("Vigenere", "KEY").unwrap() < evidence("Affine", "a=25, b=6").unwrap());
        // As many keys as this say nothing about 49 letters
        assert_eq!(evidence("Vigenere", "ABCDEFGHIJKLM"), None);
    }

    #[test]
    fn the_nearest_come_first_and_only_once() {
        let mut misses = NearMisses::new("zoybkgpeotgfyzeydtgtcewyzeomipywbsocugtczncpgngzk");
        assert_eq!(misses.floor(), MIN_EVIDENCE);
        let reversed: String = PLAINTEXT.chars().rev().collect();
        let sentence = "the names of the brothers were on the door of the house";
        misses.extend([
            miss(&reversed, &["Reverse", "Affine"]),
            miss(&reversed, &["Affine"]),
            miss(PLAINTEXT, &["Affine", "Reverse"]),
            miss(
                &reversed.replace('w', "_"),
                &["atbash", "caesar", "ASCII shift"],
            ),
            miss(sentence, &["caesar"]),
        ]);
        let texts: Vec<&str> = misses.best.iter().map(|miss| miss.text.as_str()).collect();
        assert_eq!(texts, [sentence, &reversed]);
        assert_eq!(misses.best[1].path.len(), 1, "the shortest path is kept");
    }

    #[test]
    fn guesses_at_one_text_stay_in_their_order() {
        let texts =
            ["collar", "dollar", "follar"].map(|word| format!("{word}twentythebeatingheat"));
        let guesses = || {
            texts
                .iter()
                .map(|text| miss(text, &[SUBSTITUTION]))
                .collect()
        };
        let mut leveled: Vec<NearMiss> = guesses();
        NearMiss::level(&mut leveled);
        let mut misses = NearMisses::new("");
        misses.extend(leveled);
        misses.extend(guesses());
        let kept: Vec<&str> = misses.best.iter().map(|miss| miss.text.as_str()).collect();
        assert_eq!(kept, texts);
        // Those of another decoder are the same reading
        let mut misses = NearMisses::new("");
        misses.extend(texts.iter().map(|text| miss(text, &["Affine"])));
        assert_eq!(misses.best.len(), 1);
    }

    #[test]
    fn a_cracker_that_accepts_no_key_still_gives_a_near_miss() {
        // Beaufort with the key LEMON. The cracker rejects it at this length, and the search
        // finds nothing, so the guess is the only thing that says how near it came.
        let input = "wnmqkxryvultcaisxmvziwyuvzez";
        let mut misses = NearMisses::new(input);
        assert!(misses.best.is_empty());
        misses.add_guesses();
        let nearest = &misses.best[0];
        assert_eq!(nearest.text, "praydonottalkofthatodiousman");
        assert_eq!(nearest.path.len(), 1);
        assert_eq!(nearest.path[0].decoder, "Beaufort");
        assert_eq!(nearest.path[0].key.as_deref(), Some("LEMON"));
        let score = nearest.evidence.score();
        assert!(score > 0.2, "{score}");
    }

    #[test]
    fn guesses_of_the_search_and_of_the_crackers_stay_side_by_side() {
        let mut misses = NearMisses::new("wnmqkxryvultcaisxmvziwyuvzez");
        let texts = ["collar", "dollar"].map(|word| format!("{word}twentythebeatingheat"));
        misses.extend(texts.iter().map(|text| miss(text, &[SUBSTITUTION])));
        misses.add_guesses();
        let decoders: Vec<&str> = misses
            .best
            .iter()
            .map(|miss| miss.path[0].decoder)
            .collect();
        let count = |name| decoders.iter().filter(|&&decoder| decoder == name).count();
        assert_eq!(count(SUBSTITUTION), 2, "{decoders:?}");
        assert_eq!(count("Beaufort"), 1, "{decoders:?}");
    }

    #[test]
    fn every_guesser_is_a_decoder() {
        for name in GUESSERS {
            assert!(DECODER_MAP.contains_key(name), "{name}");
        }
    }

    #[test]
    fn guesses_are_no_near_misses_for_text_without_a_plaintext() {
        for text in ["qzxjvkwpfmdhgtlbnrcysa", "ztqkvbnmwoeirutyalskdjfhg"] {
            let mut misses = NearMisses::new(text);
            misses.add_guesses();
            assert!(misses.best.is_empty(), "{text:?}: {:?}", misses.best);
        }
    }

    #[test]
    fn near_misses_are_more_english_than_the_input() {
        let nearly = "wovalkilloby fithecryos hethewo wheasen";
        let mut misses = NearMisses::new(nearly);
        assert!(misses.floor() > MIN_EVIDENCE);
        misses.extend([miss("WOVALKILLOB? FITHECR?OS HETHEWO WHEASEN", &["rot47"])]);
        assert!(misses.best.is_empty());
        misses.extend([miss(
            "the names of the brothers were on the door",
            &["caesar"],
        )]);
        assert_eq!(misses.best.len(), 1);
    }

    #[test]
    fn skipped_pairs_follow_the_rule_of_the_search() {
        let report = |ciphers: &[&'static str]| {
            let ciphers = ciphers.iter().copied().collect();
            SearchReport::new(
                Ending::Finished,
                Duration::ZERO,
                NearMisses::new(""),
                &ciphers,
            )
        };
        assert!(report(&[]).skipped.is_empty());
        let skipped = report(&["railfence", "atbash"]).skipped;
        assert!(!skipped.is_empty());
        for (first, second) in skipped {
            assert_eq!(first, "railfence");
            assert!(!deep_pass::tries(first, second));
        }
        // A renamed decoder would never be listed again
        for name in COMMON_PAIRS
            .iter()
            .flat_map(|&(first, second)| [first, second])
        {
            assert_ne!(freedom(name), Freedom::Fixed, "{name}");
        }
    }
}
