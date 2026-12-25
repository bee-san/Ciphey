//! Cracks the ADFGX and ADFGVX ciphers, the fractionating ciphers of the First World War.
//!
//! ADFGX (5×5) and ADFGVX (6×6) write each character as a pair of coordinates in a keyed
//! Polybius square, using only the letters `A D F G X` (and `V` for the 6×6 square), and
//! then encipher the pairs with a columnar transposition. The Wikipedia example:
//!
//! ```text
//! plaintext   A T T A C K A T 1 2 0 0 A M
//! square      n a 1 c 3 h 8 t b 2 o m e 5 w r p d 4 f 6 g 7 i 9 j 0 k l q s u v x y z
//! pairs       DG DD DA GD DG AF AD DF DA DV DV FA AD VX
//! transposed  DGDD DAGD DGAF ADDF DADV DVFA ADVX     (key PRIVACY)
//! ```
//!
//! Only text made of the coordinate letters, with an even number of them, is tried, so
//! every other text is turned away in one pass over its bytes. The cipher is cracked in
//! two layers:
//!
//! 1. The column order. For each key length from 2 to 10, the coordinates are read back
//!    with every column order (all of them up to length 7, hill-climbing above that) and
//!    scored by how uneven the pair symbols are: the right order makes them a
//!    monoalphabetic substitution of English, whose index of coincidence is about 0.066,
//!    while a wrong order mixes the coordinates and gives about 1/25 or 1/36.
//! 2. The square. The standard 5×5 and 6×6 squares and the squares of the published
//!    examples (Wikipedia's ADFGVX example and pycipher's defaults) are tried first, with
//!    every column order up to length 7. If none of them fits and the text has 60
//!    characters or more, the Monoalphabetic Substitution cracker looks for the square:
//!    with the pairs in the right order they are a simple substitution of the plaintext.
//!    That gives a readable plaintext, sometimes with a few rare letters swapped, for
//!    about a third of the texts of 60 characters and nine in ten of those of 200.
//!    Shorter texts are too little for statistics.
//!
//! There are so many keys that one of them turns almost any short text into something the
//! English checker accepts. An answer therefore also has to look more like English the
//! shorter it is (see [`Bar`]); without that, most random texts of 60 pairs had an answer.
//!
//! The key is reported as `square=<square>; key=<keyword>`. The keyword is the canonical
//! one: column `c` gets the letter of its rank, so `DECFABG` sorts to the same column
//! order as the Wikipedia example's `PRIVACY`. The square is the recovered one; cells the
//! plaintext doesn't use are filled with the remaining characters in alphabetical order.
//!
//! References: <https://en.wikipedia.org/wiki/ADFGVX_cipher>,
//! <https://www.dcode.fr/adfgvx-cipher> and pycipher's `ADFGX`.

use crate::checkers::human_checker::without_prompts;
use crate::checkers::CheckerTypes;
use crate::config::get_config;
use crate::decoders::interface::{Crack, Decoder};
use crate::decoders::monoalphabetic_substitution_decoder::crack_quickly;
use crate::decoders::vigenere_autokey_decoder::QUADGRAMS;
use gibberish_or_not::Sensitivity;
use log::{debug, trace};

use super::crack_results::CrackResult;

/// Fewest plaintext characters worth trying.
const MIN_PAIRS: usize = 4;

/// Fewest distinct coordinate letters. With two, only four cells can be reached.
const MIN_COORDINATE_LETTERS: u32 = 3;

/// Fewest distinct pairs: one pair repeated is a single repeated letter.
const MIN_DISTINCT_PAIRS: usize = 2;

/// The substitution cracker is asked from this many pairs on: it is, for each order of the columns.
const MIN_PAIRS_TO_CRACK: usize = 60;

/// Longest transposition key tried.
const MAX_KEY_LEN: usize = 10;

/// Key lengths up to this are searched exhaustively; longer ones by hill-climbing.
const EXHAUSTIVE_KEY_LEN: usize = 7;

/// Texts with fewer pairs than this are too short for the Monoalphabetic Substitution
/// cracker, which needs 60 letters.
const SHORT_PAIRS: usize = 60;

/// Most column orders of each key length kept for the square solvers.
const ORDERS_PER_KEY: usize = 3;

/// Most column orders handed to the square solvers for a long text.
const MAX_ORDERS: usize = 12;

/// Most candidates returned to the search when the checker accepts none.
const MAX_CANDIDATES: usize = 3;

/// Hill-climbing restarts for each key length above [`EXHAUSTIVE_KEY_LEN`].
const HILL_RESTARTS: usize = 16;

/// Weight of the coincidence of consecutive pairs in the column-order score. The index of
/// coincidence of single pairs is the main signal; this breaks ties between orders that
/// permute the columns of the same pairs, which leave the single-pair counts unchanged.
const BIGRAM_WEIGHT: f64 = 0.05;

/// log10 probability given to a quadgram with a digit in it when scoring a 6×6
/// decryption: between English (about -4.3) and random letters (-7).
const DIGIT_QUADGRAM: f32 = -5.0;

/// How English a plaintext of `n` characters has to look, as the mean log10 probability of
/// its quadgrams: `base + per_length / n`. English is about -4.1 and random letters -5.7.
/// The best of many wrong keys looks more like English the shorter the text is.
struct Bar {
    /// The bar for a very long text.
    base: f32,
    /// How much a short text has to exceed it.
    per_length: f32,
}

impl Bar {
    /// Whether `candidate` looks enough like English for its length.
    fn passes(&self, candidate: &Candidate) -> bool {
        candidate.score >= self.base + self.per_length / candidate.plaintext.len() as f32
    }
}

/// The bar for the published squares, where only the column order is searched. Of 1,913
/// random texts of 6 to 50 pairs, 9 are above it and 123 pass the English checker alone.
const PUBLISHED_BAR: Bar = Bar {
    base: -5.0,
    per_length: 8.0,
};

/// The bar for a square found by the Monoalphabetic Substitution cracker, which has far more
/// keys to choose from. Of 480 random texts of 60 to 400 pairs, none is above it and 163
/// pass the English checker alone.
const SUBSTITUTION_BAR: Bar = Bar {
    base: -4.9,
    per_length: 45.0,
};

/// The standard 5×5 square, without J.
const STANDARD_5: &str = "ABCDEFGHIKLMNOPQRSTUVWXYZ";

/// pycipher's default ADFGX square.
const PYCIPHER_5: &str = "PHQGMEAYLNOFDXKRCVSZWBUTI";

/// pycipher's default Polybius square, which its ADFGX example also uses.
const PYCIPHER_POLYBIUS_5: &str = "PHQGIUMEAYLNOFDXKRCVSTZWB";

/// The standard 6×6 square, A–Z then 0–9.
const STANDARD_6: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// The square of Wikipedia's ADFGVX example.
const WIKIPEDIA_6: &str = "NA1C3H8TB2OME5WRPD4F6G7I9J0KLQSUVXYZ";

/// The published 5×5 squares, tried for short texts.
const SQUARES_5: [&str; 3] = [STANDARD_5, PYCIPHER_5, PYCIPHER_POLYBIUS_5];

/// The published 6×6 squares, tried for short texts.
const SQUARES_6: [&str; 2] = [STANDARD_6, WIKIPEDIA_6];

/// The ADFGX / ADFGVX cracker. Call:
/// `let decoder = Decoder::<AdfgxDecoder>::new()` to create one,
/// and `decoder.crack(text, &checker)` to crack `text`.
/// ```
/// use ciphey::checkers::{athena::Athena, checker_type::{Check, Checker}, CheckerTypes};
/// use ciphey::decoders::interface::{Crack, Decoder};
/// use ciphey::decoders::adfgx_decoder::AdfgxDecoder;
///
/// let decoder = Decoder::<AdfgxDecoder>::new();
/// let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
///
/// // The Wikipedia ADFGVX example: square na1c3h8tb2ome5wrpd4f6g7i9j0klqsuvxyz, key PRIVACY
/// let result = decoder.crack("DGDDDAGDDGAFADDFDADVDVFAADVX", &checker);
/// assert_eq!(result.unencrypted_text.unwrap()[0], "ATTACKAT1200AM");
/// assert!(result
///     .key
///     .unwrap()
///     .starts_with("square=NA1C3H8TB2OME5WRPD4F6G7I9J0KLQSUVXYZ; key=DECFABG"));
///
/// // pycipher's ADFGX example: its default square, key GERMAN
/// let result = decoder.crack(
///     "FFDGDFADDFAGAGGDAGAFDXDXDFDGDAXDDAGGDGDFAGDADDGDDADXDXGX",
///     &checker,
/// );
/// assert!(result.success);
/// assert_eq!(result.unencrypted_text.unwrap()[0], "DEFENDTHEEASTWALLOFTHECASTLE");
/// assert_eq!(
///     result.key.unwrap(),
///     "square=PHQGMEAYLNOFDXKRCVSZWBUTI; key=CBFDAE"
/// );
/// ```
pub struct AdfgxDecoder;

impl Crack for Decoder<AdfgxDecoder> {
    fn new() -> Decoder<AdfgxDecoder> {
        Decoder {
            name: "ADFGX / ADFGVX",
            description: "ADFGX and ADFGVX: each character is written as a pair of the letters ADFGX (5x5 square) or ADFGVX (6x6 square), then the pairs are transposed with a columnar key. Recovers the column order by index of coincidence and the square with the Monoalphabetic Substitution cracker, or with the standard and published squares for short texts.",
            link: "https://en.wikipedia.org/wiki/ADFGVX_cipher",
            tags: vec![
                "adfgx",
                "adfgvx",
                "fractionating",
                "transposition",
                "substitution",
                "classic",
                "cracker",
            ],
            popularity: 0.5,
            phantom: std::marker::PhantomData,
        }
    }

    /// Cracks the ciphertext. On success the plaintext is the only element of
    /// `unencrypted_text`, and `key` holds the square and the canonical keyword. When the
    /// checker accepts none of the candidates, the best ones are returned unconfirmed for
    /// the search to keep exploring.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying ADFGX / ADFGVX with text {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());

        let Some(scan) = scan(text) else {
            debug!("Failed to decode ADFGX / ADFGVX: the text isn't coordinate letters");
            return results;
        };
        let checker = checker.with_sensitivity(Sensitivity::Low);
        // The published squares first: with the right square, the substitution cracker often
        // finds one that differs in a rare letter and scores a little better.
        let candidates = published_square_candidates(&scan);
        if confirm(&mut results, &candidates, &PUBLISHED_BAR, &checker) {
            return results;
        }
        if scan.coords.len() / 2 >= SHORT_PAIRS {
            let solved = substitution_candidates(&scan, &checker);
            if confirm(&mut results, &solved, &SUBSTITUTION_BAR, &checker) {
                return results;
            }
        }

        if !candidates.is_empty() {
            results.unencrypted_text =
                Some(candidates.iter().map(|c| c.plaintext.clone()).collect());
            results.key = Some(
                candidates
                    .iter()
                    .map(|c| c.key.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
            );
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
    /// Gets the popularity for this decoder
    fn get_popularity(&self) -> f32 {
        self.popularity
    }
    /// Gets the description for this decoder
    fn get_description(&self) -> &str {
        self.description
    }
    /// Gets the link for this decoder
    fn get_link(&self) -> &str {
        self.link
    }
}

/// Asks the checker about the candidates that pass `bar`, best first, and puts the first one
/// it identifies into `results`. A plaintext that matches the user's own regex needs no
/// other evidence. Returns whether there was one.
fn confirm(
    results: &mut CrackResult,
    candidates: &[Candidate],
    bar: &Bar,
    checker: &CheckerTypes,
) -> bool {
    let crib = get_config().regex.is_some();
    for candidate in candidates.iter().filter(|c| crib || bar.passes(c)) {
        let check = checker.check(&candidate.plaintext);
        if check.is_identified {
            debug!("ADFGX / ADFGVX found {}", candidate.key);
            results.unencrypted_text = Some(vec![candidate.plaintext.clone()]);
            results.key = Some(candidate.key.clone());
            results.update_checker(&check);
            return true;
        }
    }
    false
}

/// An input that passed the pre-checks.
struct Scan {
    /// The coordinate of each letter: 0 to 4 for A D F G X, or 0 to 5 for A D F G V X.
    coords: Vec<u8>,
    /// 5 for ADFGX, 6 for ADFGVX.
    width: usize,
}

/// The pre-checks: one pass over the input, without allocating, that stops at the first
/// byte that rules it out. Returns the coordinates, or `None` if the text isn't ADFGX or
/// ADFGVX ciphertext.
fn scan(text: &str) -> Option<Scan> {
    let mut letters = 0usize;
    // Bit `coordinate` is set for every coordinate letter seen.
    let mut seen = 0u32;
    let mut has_v = false;
    for byte in text.bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        let bit: u32 = match byte.to_ascii_uppercase() {
            b'A' => 0,
            b'D' => 1,
            b'F' => 2,
            b'G' => 3,
            b'X' => 4,
            b'V' => {
                has_v = true;
                5
            }
            _ => return None,
        };
        seen |= 1 << bit;
        letters += 1;
    }
    if !letters.is_multiple_of(2)
        || letters < 2 * MIN_PAIRS
        || seen.count_ones() < MIN_COORDINATE_LETTERS
    {
        return None;
    }

    let width = if has_v { 6 } else { 5 };
    let mut coords = Vec::with_capacity(letters);
    let mut pair_seen = [false; 36];
    let mut distinct_pairs = 0usize;
    let mut row: Option<u8> = None;
    for byte in text.bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        let index = coordinate(byte, width)?;
        coords.push(index);
        if let Some(first) = row.take() {
            let pair = usize::from(first) * width + usize::from(index);
            if !pair_seen[pair] {
                pair_seen[pair] = true;
                distinct_pairs += 1;
            }
        } else {
            row = Some(index);
        }
    }
    if distinct_pairs < MIN_DISTINCT_PAIRS {
        return None;
    }
    Some(Scan { coords, width })
}

/// The coordinate of a letter: 0 for A, 1 for D, 2 for F, 3 for G, then V and X for the
/// 6×6 square or X alone for the 5×5 one, in either case. `None` for anything else.
fn coordinate(byte: u8, width: usize) -> Option<u8> {
    match byte.to_ascii_uppercase() {
        b'A' => Some(0),
        b'D' => Some(1),
        b'F' => Some(2),
        b'G' => Some(3),
        b'V' if width == 6 => Some(4),
        b'X' => Some(width as u8 - 1),
        _ => None,
    }
}

/// Reads the coordinates back with `order` as the column order: `order[c]` is the rank of
/// column `c`, so the ciphertext's chunks are the columns in rank order.
fn undo(coords: &[u8], order: &[usize], out: &mut Vec<u8>) {
    let k = order.len();
    let length = coords.len();
    let (q, r) = (length / k, length % k);
    // Where each column starts in the ciphertext.
    let mut starts = [0usize; MAX_KEY_LEN];
    let mut position = 0;
    for rank in 0..k {
        let column = order
            .iter()
            .position(|&rank_of| rank_of == rank)
            .unwrap_or(0);
        starts[column] = position;
        position += q + usize::from(column < r);
    }
    out.clear();
    out.reserve(length);
    for row in 0..=q {
        for column in 0..k {
            if row < q + usize::from(column < r) {
                out.push(coords[starts[column] + row]);
            }
        }
    }
}

/// The pair symbols of a coordinate stream: `out[i] = stream[2i] * width + stream[2i + 1]`.
fn pairs_of(stream: &[u8], width: usize, out: &mut Vec<u8>) {
    out.clear();
    let (pairs, _) = stream.as_chunks::<2>();
    for &[first, second] in pairs {
        out.push(first * width as u8 + second);
    }
}

/// The score of a pair stream for the column-order search: the index of coincidence of
/// the pair symbols, plus [`BIGRAM_WEIGHT`] on the coincidence of consecutive pairs. The
/// right order makes the pairs a substitution of English (about 0.066); a wrong one mixes
/// coordinates (about 1/25 or 1/36).
fn order_score(pairs: &[u8], width: usize) -> f64 {
    let n = pairs.len();
    if n < 2 {
        return 0.0;
    }
    let alphabet = width * width;
    let mut counts = [0u32; 36];
    for &pair in pairs {
        counts[usize::from(pair)] += 1;
    }
    let mut unigrams = 0u64;
    for &count in &counts[..alphabet] {
        unigrams += u64::from(count) * u64::from(count.saturating_sub(1));
    }
    let mut bigrams = 0u64;
    let mut seen = [0u32; 1296];
    for window in pairs.windows(2) {
        let index = usize::from(window[0]) * alphabet + usize::from(window[1]);
        let count = &mut seen[index];
        bigrams += u64::from(*count);
        *count += 1;
    }
    let total = (n * (n - 1) / 2) as f64;
    let unigram = unigrams as f64 / total * alphabet as f64;
    let bigram = bigrams as f64 / total * (alphabet * alphabet) as f64;
    unigram + BIGRAM_WEIGHT * bigram
}

/// The mean log10 probability of the quadgrams of `text`, with [`DIGIT_QUADGRAM`] for a
/// quadgram that has a digit in it. `None` if `text` has fewer than four characters.
fn plaintext_score(text: &str) -> Option<f32> {
    let bytes = text.as_bytes();
    if bytes.len() < 4 {
        return None;
    }
    let mut sum = 0.0f32;
    for window in bytes.windows(4) {
        if window.iter().all(|b| b.is_ascii_uppercase()) {
            let index = window
                .iter()
                .fold(0usize, |index, &b| index * 26 + usize::from(b - b'A'));
            sum += QUADGRAMS[index];
        } else {
            sum += DIGIT_QUADGRAM;
        }
    }
    Some(sum / (bytes.len() - 3) as f32)
}

/// Decodes a pair stream with `square`: `square[symbol]` is the plaintext character.
fn decode(pairs: &[u8], square: &[u8]) -> String {
    pairs
        .iter()
        .map(|&pair| char::from(square[usize::from(pair)]))
        .collect()
}

/// The key reported for a decryption: the square and the canonical keyword, whose letters
/// are the column ranks (`order[c]` is the rank of column `c`).
fn key_string(square: &[u8], order: &[usize]) -> String {
    let keyword: String = order
        .iter()
        .map(|&rank| char::from(b'A' + rank as u8))
        .collect();
    format!(
        "square={}; key={}",
        String::from_utf8_lossy(square),
        keyword
    )
}

/// A candidate decryption, with its score and key.
#[derive(Clone)]
struct Candidate {
    /// How English the plaintext looks: the mean log10 probability of its quadgrams.
    score: f32,
    /// The decrypted text.
    plaintext: String,
    /// The square and the keyword.
    key: String,
}

/// Adds `candidate` to `candidates`, keeping the best [`MAX_CANDIDATES`] distinct
/// plaintexts, best first.
fn push_candidate(candidates: &mut Vec<Candidate>, candidate: Candidate) {
    if let Some(existing) = candidates
        .iter_mut()
        .find(|c| c.plaintext == candidate.plaintext)
    {
        if candidate.score > existing.score {
            *existing = candidate;
        }
    } else {
        candidates.push(candidate);
    }
    candidates.sort_by(|a, b| b.score.total_cmp(&a.score));
    candidates.truncate(MAX_CANDIDATES);
}

/// A column order and how well it scores.
struct Order {
    /// The index of coincidence of the pairs it gives.
    score: f64,
    /// `order[c]` is the rank of column `c`.
    order: Vec<usize>,
}

/// Finds the best column orders for `coords`: every order for key lengths up to
/// [`EXHAUSTIVE_KEY_LEN`], hill-climbing above that. Keeps the best [`ORDERS_PER_KEY`] of
/// each key length, and returns the best [`MAX_ORDERS`] of those, best first.
fn best_orders(coords: &[u8], width: usize) -> Vec<Order> {
    let pairs_count = coords.len() / 2;
    let max_len = MAX_KEY_LEN.min(pairs_count);
    let mut stream = Vec::with_capacity(coords.len());
    let mut pairs = Vec::with_capacity(pairs_count);
    let mut found: Vec<Order> = Vec::new();
    for key_len in 2..=max_len {
        let mut orders: Vec<Order> = Vec::new();
        if key_len <= EXHAUSTIVE_KEY_LEN {
            let mut order: Vec<usize> = (0..key_len).collect();
            loop {
                undo(coords, &order, &mut stream);
                pairs_of(&stream, width, &mut pairs);
                orders.push(Order {
                    score: order_score(&pairs, width),
                    order: order.clone(),
                });
                if !next_permutation(&mut order) {
                    break;
                }
            }
        } else {
            for order in hill_climb(coords, width, key_len) {
                undo(coords, &order, &mut stream);
                pairs_of(&stream, width, &mut pairs);
                orders.push(Order {
                    score: order_score(&pairs, width),
                    order,
                });
            }
        }
        orders.sort_by(|a, b| b.score.total_cmp(&a.score));
        orders.truncate(ORDERS_PER_KEY);
        found.extend(orders);
    }
    found.sort_by(|a, b| b.score.total_cmp(&a.score));
    found.truncate(MAX_ORDERS);
    found
}

/// Advances `order` to the next permutation in lexicographic order, or returns `false`
/// if it was the last.
fn next_permutation(order: &mut [usize]) -> bool {
    let n = order.len();
    if n < 2 {
        return false;
    }
    let mut i = n - 1;
    while i > 0 && order[i - 1] >= order[i] {
        i -= 1;
    }
    if i == 0 {
        return false;
    }
    let mut j = n - 1;
    while order[j] <= order[i - 1] {
        j -= 1;
    }
    order.swap(i - 1, j);
    order[i..].reverse();
    true
}

/// A small xorshift generator, so the hill-climbing is deterministic and needs no crate.
struct Rng(u64);

impl Rng {
    /// A generator from `seed`, which is never zero.
    fn new(seed: u64) -> Self {
        Rng(seed | 1)
    }

    /// The next number of the sequence.
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }

    /// A number from 0 to `n - 1`.
    fn below(&mut self, n: usize) -> usize {
        (((self.next() >> 32) * n as u64) >> 32) as usize
    }
}

/// Hill-climbs the column order of `key_len` columns from [`HILL_RESTARTS`] random starts,
/// maximising [`order_score`]. Returns the best order of each start, best first.
fn hill_climb(coords: &[u8], width: usize, key_len: usize) -> Vec<Vec<usize>> {
    let mut rng = Rng::new(0x9E37_79B9_7F4A_7C15 ^ key_len as u64);
    let mut stream = Vec::with_capacity(coords.len());
    let mut pairs = Vec::with_capacity(coords.len() / 2);
    let mut best: Vec<(f64, Vec<usize>)> = Vec::new();
    for _ in 0..HILL_RESTARTS {
        let mut order: Vec<usize> = (0..key_len).collect();
        for i in (1..key_len).rev() {
            let j = rng.below(i + 1);
            order.swap(i, j);
        }
        let mut score = score_order(coords, &order, width, &mut stream, &mut pairs);
        loop {
            let mut improved = false;
            'search: for i in 0..key_len {
                for j in 0..key_len {
                    if i == j {
                        continue;
                    }
                    let mut candidate = order.clone();
                    candidate.swap(i, j);
                    let s = score_order(coords, &candidate, width, &mut stream, &mut pairs);
                    if s > score + 1e-12 {
                        order = candidate;
                        score = s;
                        improved = true;
                        break 'search;
                    }
                    let mut candidate = order.clone();
                    let moved = candidate.remove(i);
                    candidate.insert(j, moved);
                    let s = score_order(coords, &candidate, width, &mut stream, &mut pairs);
                    if s > score + 1e-12 {
                        order = candidate;
                        score = s;
                        improved = true;
                        break 'search;
                    }
                }
            }
            if !improved {
                break;
            }
        }
        if !best.iter().any(|(_, found)| *found == order) {
            best.push((score, order));
        }
    }
    best.sort_by(|a, b| b.0.total_cmp(&a.0));
    best.into_iter().map(|(_, order)| order).collect()
}

/// [`order_score`] of `coords` read back with `order`.
fn score_order(
    coords: &[u8],
    order: &[usize],
    width: usize,
    stream: &mut Vec<u8>,
    pairs: &mut Vec<u8>,
) -> f64 {
    undo(coords, order, stream);
    pairs_of(stream, width, pairs);
    order_score(pairs, width)
}

/// Tries the published squares with every column order: all of them up to
/// [`EXHAUSTIVE_KEY_LEN`], hill-climbing above that. Returns the best candidates, best
/// first.
fn published_square_candidates(scan: &Scan) -> Vec<Candidate> {
    let mut candidates: Vec<Candidate> = Vec::new();
    let width = scan.width;
    let squares: &[&str] = if width == 5 { &SQUARES_5 } else { &SQUARES_6 };
    let pairs_count = scan.coords.len() / 2;
    let max_len = MAX_KEY_LEN.min(pairs_count);
    let mut stream = Vec::with_capacity(scan.coords.len());
    let mut pairs = Vec::with_capacity(pairs_count);
    let mut try_order = |order: &[usize], stream: &mut Vec<u8>, pairs: &mut Vec<u8>| {
        undo(&scan.coords, order, stream);
        pairs_of(stream, width, pairs);
        for &square in squares {
            let plaintext = decode(pairs, square.as_bytes());
            if let Some(score) = plaintext_score(&plaintext) {
                push_candidate(
                    &mut candidates,
                    Candidate {
                        score,
                        plaintext,
                        key: key_string(square.as_bytes(), order),
                    },
                );
            }
        }
    };
    for key_len in 2..=max_len {
        if key_len <= EXHAUSTIVE_KEY_LEN {
            let mut order: Vec<usize> = (0..key_len).collect();
            loop {
                try_order(&order, &mut stream, &mut pairs);
                if !next_permutation(&mut order) {
                    break;
                }
            }
        } else {
            for order in hill_climb(&scan.coords, width, key_len) {
                try_order(&order, &mut stream, &mut pairs);
            }
        }
    }
    candidates
}

/// Solves the square with the Monoalphabetic Substitution cracker for the best column
/// orders. Returns the best candidates, best first.
fn substitution_candidates(scan: &Scan, checker: &CheckerTypes) -> Vec<Candidate> {
    let mut candidates: Vec<Candidate> = Vec::new();
    let width = scan.width;
    let pairs_count = scan.coords.len() / 2;
    let mut stream = Vec::with_capacity(scan.coords.len());
    let mut pairs = Vec::with_capacity(pairs_count);
    for found in best_orders(&scan.coords, width) {
        undo(&scan.coords, &found.order, &mut stream);
        pairs_of(&stream, width, &mut pairs);
        if let Some(candidate) = substitution_candidate(&pairs, width, &found.order, checker) {
            push_candidate(&mut candidates, candidate);
        }
    }
    candidates
}

/// Solves the square of a pair stream as a monoalphabetic substitution, using the
/// Monoalphabetic Substitution cracker on the pairs renamed to letters. Returns the
/// plaintext and the square, or `None` if the cracker finds nothing or the pairs use more
/// than 26 symbols (a 6×6 plaintext with digits).
fn substitution_candidate(
    pairs: &[u8],
    width: usize,
    order: &[usize],
    checker: &CheckerTypes,
) -> Option<Candidate> {
    let mut present = [false; 36];
    let mut used: Vec<u8> = Vec::new();
    for &pair in pairs {
        if !present[usize::from(pair)] {
            present[usize::from(pair)] = true;
            used.push(pair);
        }
    }
    if used.len() > 26 {
        return None;
    }
    used.sort_unstable();
    let mut letter_of = [0u8; 36];
    for (i, &symbol) in used.iter().enumerate() {
        letter_of[usize::from(symbol)] = b'A' + i as u8;
    }
    let mapped: String = pairs
        .iter()
        .map(|&pair| char::from(letter_of[usize::from(pair)]))
        .collect();
    // Without asking the user about every column order: `confirm` asks about the best answer
    let result = without_prompts(|| crack_quickly(&mapped, checker, MIN_PAIRS_TO_CRACK))?;
    let plaintext = result.unencrypted_text?.into_iter().next()?;
    if plaintext.len() != pairs.len() {
        return None;
    }
    let score = plaintext_score(&plaintext)?;
    let square = square_from_key(result.key.as_deref(), &used, width);
    Some(Candidate {
        score,
        plaintext,
        key: key_string(square.as_bytes(), order),
    })
}

/// Rebuilds the square from the substitution cracker's key: `key[p]` is the letter that
/// plaintext letter `p` was written as. Cells the plaintext doesn't use get the remaining
/// characters of the square's alphabet, in order.
fn square_from_key(key: Option<&str>, used: &[u8], width: usize) -> String {
    let alphabet: &[u8] = if width == 5 {
        b"ABCDEFGHIKLMNOPQRSTUVWXYZ"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    };
    let mut square = vec![0u8; width * width];
    let mut filled = [false; 36];
    if let Some(key) = key {
        for (plain_index, cipher) in key.bytes().enumerate() {
            if cipher == b'?' {
                continue;
            }
            let mapped_index = usize::from(cipher - b'A');
            if let Some(&symbol) = used.get(mapped_index) {
                square[usize::from(symbol)] = b'A' + plain_index as u8;
                filled[usize::from(symbol)] = true;
            }
        }
    }
    let remaining: Vec<u8> = alphabet
        .iter()
        .copied()
        .filter(|c| !square.contains(c))
        .collect();
    let mut remaining = remaining.into_iter();
    for (cell, slot) in square.iter_mut().enumerate() {
        if !filled[cell] {
            *slot = remaining.next().unwrap_or(b'?');
        }
    }
    String::from_utf8(square).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkers::athena::Athena;
    use crate::checkers::checker_type::{Check, Checker};

    /// The Wikipedia ADFGVX example: square na1c3h8tb2ome5wrpd4f6g7i9j0klqsuvxyz, key PRIVACY.
    const WIKIPEDIA: &str = "DGDDDAGDDGAFADDFDADVDVFAADVX";

    /// pycipher's ADFGX example: its default square, key GERMAN.
    const PYCIPHER: &str = "FFDGDFADDFAGAGGDAGAFDXDXDFDGDAXDDAGGDGDFAGDADDGDDADXDXGX";

    // helper for tests
    fn get_athena_checker() -> CheckerTypes {
        let athena_checker = Checker::<Athena>::new();
        CheckerTypes::CheckAthena(athena_checker)
    }

    /// Runs the decoder with the Athena checker
    fn crack(text: &str) -> CrackResult {
        Decoder::<AdfgxDecoder>::new().crack(text, &get_athena_checker())
    }

    /// The first candidate, whether or not the checker identified it.
    fn first(text: &str) -> String {
        let result = crack(text);
        result
            .unencrypted_text
            .unwrap_or_else(|| panic!("{text:?} returned no candidates"))[0]
            .clone()
    }

    #[test]
    fn cracks_the_wikipedia_example() {
        // The checker doesn't take ATTACKAT1200AM for English (digits, no spaces), so the
        // decryption is returned unconfirmed for the search.
        let result = crack(WIKIPEDIA);
        let candidates = result.unencrypted_text.as_deref().unwrap_or_default();
        assert_eq!(candidates[0], "ATTACKAT1200AM");
        let key = result.key.as_deref().unwrap_or_default();
        assert!(
            key.starts_with("square=NA1C3H8TB2OME5WRPD4F6G7I9J0KLQSUVXYZ; key=DECFABG"),
            "{result:?}"
        );
    }

    #[test]
    fn cracks_the_pycipher_example() {
        let result = crack(PYCIPHER);
        assert!(result.success, "{result:?}");
        assert_eq!(
            result.unencrypted_text,
            Some(vec!["DEFENDTHEEASTWALLOFTHECASTLE".to_string()])
        );
        assert_eq!(
            result.key.as_deref(),
            Some("square=PHQGMEAYLNOFDXKRCVSZWBUTI; key=CBFDAE")
        );
        assert!(!result.checker_name.is_empty());
    }

    #[test]
    fn spaces_between_groups_are_ignored() {
        // Wikipedia writes the ciphertext in groups of four
        assert_eq!(
            first("DGDD DAGD DGAF ADDF DADV DVFA ADVX"),
            "ATTACKAT1200AM"
        );
        assert_eq!(first("dgddd agdd gafaddfdadvdvfaadvx"), "ATTACKAT1200AM");
    }

    #[test]
    fn empty_emoji_and_english_fail() {
        for text in ["", "   ", "😀😀😀😀", "hello world", "ATTACK AT 1200 AM"] {
            let result = crack(text);
            assert!(!result.success, "{text:?}");
            assert!(result.unencrypted_text.is_none(), "{text:?}: {result:?}");
            assert!(result.key.is_none(), "{text:?}");
        }
    }

    #[test]
    fn near_misses_are_rejected() {
        // Odd number of coordinates, too few coordinates, too few distinct letters, one
        // pair repeated, and letters outside the alphabet
        for text in [
            "DGDDDAGDDGAFADDFDADVDVFAADV",
            "DGDD",
            "DDDDDDDD",
            "ADADADAD",
            "DGDDDAGDDGAFADDFDADVDVFAADVY",
        ] {
            let result = crack(text);
            assert!(!result.success, "{text:?}");
            assert!(result.unencrypted_text.is_none(), "{text:?}: {result:?}");
        }
    }

    #[test]
    fn random_coordinates_have_no_confirmed_answer() {
        // The checker alone accepts a wrong key's plaintext for most texts of these lengths
        let mut rng = Rng::new(1013);
        for pairs in [20, 60, 60] {
            let text: String = (0..2 * pairs)
                .map(|_| char::from(b"ADFGX"[rng.below(5)]))
                .collect();
            let result = crack(&text);
            assert!(!result.success, "{text:?}: {result:?}");
        }
    }

    #[test]
    fn a_long_text_with_a_keyword_square_is_cracked() {
        // 463 letters of English, enciphered with the square of the keyword LIGHTHOUSE
        // (a 5×5 square that isn't one of the published ones) and the key PRIVACY
        let plaintext = "CIPHEYISANAUTOMATEDDECODINGTOOLYOUGIVEITENCRYPTEDORENCODEDTEXTANDITTRIESTOWORKOUTWHATWASDONETOITWITHOUTYOUHAVINGTOKNOWTHEKEYOREVENTHECIPHERITSEARCHESTHROUGHMANYPOSSIBLEDECODINGSCHECKSEACHCANDIDATETOSEEWHETHERITLOOKSLIKEXENGLISHORMATCHESAKNOWNPATTERNSUCHASANEMAILADDRESSANDSTOPSWHENITFINDSOMETHINGTHATREADSLIKEPLAINTEXTMOSTOFTHETIMETHISTAKESLESSTHANASECONDWHICHMAKESITHANDYFORCAPTURETHEFLAGCHALLENGESPUZZLEHUNTSANDFORANYONEWHOSTUMBLESACROSSASTRANGESTRINGINALOGFILE";
        let square = "LIGHTOUSEABCDFKMNPQRVWXYZ";
        let ciphertext = encipher(plaintext, square, "PRIVACY");
        let result = crack(&ciphertext);
        assert!(result.success, "{result:?}");
        assert_eq!(result.unencrypted_text, Some(vec![plaintext.to_string()]));
    }

    #[test]
    fn a_published_square_is_tried_at_any_length() {
        // 66 letters of English, enciphered with the standard 5×5 square and the key
        // GERMAN: the column-order search alone doesn't rank the right order first at
        // this length, so the published squares are tried with every order.
        let plaintext = "MEETMEATTHEOLDLIGHTHOUSEAFTERMIDNIGHTANDBRINGTHEMAPTHEKEYANDATORCH";
        let square = "ABCDEFGHIKLMNOPQRSTUVWXYZ";
        let ciphertext = encipher(plaintext, square, "GERMAN");
        let result = crack(&ciphertext);
        assert!(result.success, "{result:?}");
        assert_eq!(result.unencrypted_text, Some(vec![plaintext.to_string()]));
    }

    /// Enciphers `plaintext` with `square` (row by row) and the columnar key `keyword`.
    fn encipher(plaintext: &str, square: &str, keyword: &str) -> String {
        let coords = b"ADFGX";
        let pairs: Vec<u8> = plaintext
            .bytes()
            .flat_map(|letter| {
                let index = square
                    .find(char::from(letter))
                    .unwrap_or_else(|| panic!("{letter} isn't in the square"));
                [coords[index / 5], coords[index % 5]]
            })
            .collect();
        let k = keyword.len();
        // Columns in rank order: the order of the key's letters
        let mut ranked: Vec<usize> = (0..k).collect();
        ranked.sort_by_key(|&column| keyword.as_bytes()[column]);
        let mut ciphertext = String::new();
        for &column in &ranked {
            ciphertext.extend(pairs.iter().skip(column).step_by(k).map(|&b| char::from(b)));
        }
        ciphertext
    }
}
