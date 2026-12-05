//! Vigenère cipher decoder with automated key detection
//! Uses Index of Coincidence (IoC) for key length detection and frequency analysis for key discovery
//! Returns `Option<String>` with the decrypted text if successful
//! Uses Low sensitivity (the strictest) for gibberish detection: the key search maximises
//! letter-pair fitness, which is what the English checker looks at, so near-misses pass at
//! Medium.

use super::crack_results::CrackResult;
use super::interface::{Crack, Decoder};
use crate::checkers::athena::Athena;
use crate::checkers::checker_result::CheckResult;
use crate::checkers::checker_type::{Check, Checker};
use crate::checkers::english::has_mostly_words;
use crate::checkers::json_checker::is_json_object_or_array;
use crate::checkers::lemmeknow_checker::{is_marked_ctf_flag, is_unmarked_ctf_flag};
use crate::checkers::CheckerTypes;
use crate::config::get_config;
use gibberish_or_not::Sensitivity;
use log::{debug, trace};
use once_cell::sync::Lazy;

/// Vigenere square where the first index is ciphertext and the second index
/// is the key
static VIGENERE_SQUARE: Lazy<Vec<Vec<char>>> = Lazy::new(|| {
    let mut square = vec![vec![' '; 26]; 26];
    for (i, row) in square.iter_mut().enumerate() {
        for (j, element) in row.iter_mut().enumerate() {
            *element = (((((i as i32) - (j as i32) + 26) % 26) as u8) + b'A') as char;
        }
    }
    square
});

/// English bigrams for determining fitness
static ENGLISH_BIGRAMS: Lazy<Vec<Vec<i64>>> = Lazy::new(|| {
    let mut bigrams_vec = vec![vec![0; 26]; 26];

    // Built into the binary. It used to be read at run time from the source directory,
    // which only exists on the machine that compiled Ciphey: where a prebuilt release
    // binary runs, and on WebAssembly, every bigram scored 0.
    let content_lines = include_str!("../storage/ngrams/english_bigrams.txt").split('\n');
    for line in content_lines {
        if line.is_empty() {
            continue;
        }
        let line_split: Vec<&str> = line.split_ascii_whitespace().collect();
        if line_split.is_empty() {
            continue;
        }
        let mut chars_itr = line_split[0].chars();
        let char1: char = chars_itr
            .next()
            .expect("Could not retrieve first char")
            .to_ascii_uppercase();
        let char2: char = chars_itr
            .next()
            .expect("Could not retrieve second char")
            .to_ascii_uppercase();

        let fitness = line_split[1]
            .parse::<i64>()
            .expect("Could not parse fitness value");

        bigrams_vec[(char1 as u8 - b'A') as usize][(char2 as u8 - b'A') as usize] = fitness;
    }

    bigrams_vec
});

/// Lookup tables for [`break_vigenere_letters`], built once from [`VIGENERE_SQUARE`] and
/// [`ENGLISH_BIGRAMS`] so the key search does flat array reads instead of going through
/// two `Vec<Vec<_>>` tables (and two `Lazy` checks) per scored bigram.
struct KeySearchTables {
    /// `plain[c][k]`: the plaintext letter (0..26) for ciphertext letter `c` under key letter `k`.
    plain: [[usize; 26]; 26],
    /// Bigram scores arranged so one slice scores a bigram under all 26 second key letters:
    /// `scores[p][26 - c + k]` is the score of plaintext letter `p` followed by ciphertext
    /// letter `c` decrypted with key letter `k`, so `scores[p][26 - c..52 - c]` covers
    /// `k` = 0..26. This works because `VIGENERE_SQUARE[c][k]` only depends on `c - k`.
    scores: [[i64; 52]; 26],
}

/// See [`KeySearchTables`].
static KEY_SEARCH_TABLES: Lazy<KeySearchTables> = Lazy::new(|| {
    let mut plain = [[0; 26]; 26];
    for (c, row) in plain.iter_mut().enumerate() {
        for (k, letter) in row.iter_mut().enumerate() {
            *letter = (VIGENERE_SQUARE[c][k] as u8 - b'A') as usize;
        }
    }
    let mut scores = [[0; 52]; 26];
    for (p, row) in scores.iter_mut().enumerate() {
        for (c, plain_row) in plain.iter().enumerate() {
            for (k, &second) in plain_row.iter().enumerate() {
                row[26 - c + k] = ENGLISH_BIGRAMS[p][second];
            }
        }
    }
    KeySearchTables { plain, scores }
});

/// A candidate with spaces is only checked if at least this share of its words are
/// English words. In the #1031 harness the right key's output never scores
/// below 0.78 and a wrong key's that the checker accepted never above 0.62; a near miss in
/// the #1031 end-to-end cases (`1HE TREASURE IS BURIED ... [W MPG [OZEQF`) scores 0.73.
const MIN_WORD_RATIO: f64 = 0.75;

/// Keys are only tried if the text has at least this many letters per key letter. With
/// fewer, the key search found the right key for 22 of about 4,150 texts in the benchmark
/// (benches/plaintext.rs) and wrong plaintext for 20, and on inputs with no plaintext its
/// output ended searches on junk such as `afirsadineof` and `cendinheihale`.
const MIN_LETTERS_PER_KEY_LETTER: usize = 5;

/// How many letters the key search reads, from the start of the text: over 690 for each
/// letter of the longest key (29), far more than the key search needs.
const MAX_KEY_SEARCH_LETTERS: usize = 20_000;

/// The Vigenère decoder struct
pub struct VigenereDecoder;

impl Crack for Decoder<VigenereDecoder> {
    fn new() -> Decoder<VigenereDecoder> {
        Decoder {
            name: "Vigenere",
            description: "A polyalphabetic substitution cipher using a keyword to shift each letter. This implementation automatically detects the key length and breaks the cipher. Uses Low sensitivity for gibberish detection.",
            link: "https://en.wikipedia.org/wiki/Vigen%C3%A8re_cipher",
            tags: vec!["substitution", "classical"],
            popularity: 0.6,
            phantom: std::marker::PhantomData,
        }
    }

    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Attempting Vigenère decryption on text: {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());

        // Clean the input text (remove non-alphabetic characters)
        let clean_text: String = text.chars().filter(|c| c.is_ascii_alphabetic()).collect();

        if clean_text.is_empty() {
            debug!("No valid characters found in input text");
            return results;
        }

        let checker_with_sensitivity = checker.with_sensitivity(Sensitivity::Low);
        let mut checker_result = CheckResult::new(&Checker::<Athena>::new());

        let crib = get_config().regex.is_some();
        if !crib && is_json_object_or_array(text) {
            // Vigenère keeps JSON's shape, so every key would pass as JSON
            return results;
        }
        let letters = cipher_letters(text);
        // A key needs enough ciphertext under each of its letters to be broken: with a
        // key nearly as long as the text, the key search can make the text say almost
        // anything, and its junk ended searches (`sheonooninto`, `hathinthethasbec`)
        let max_key_length = (letters.len() / MIN_LETTERS_PER_KEY_LETTER).min(29);
        // The key is found from the start of the text and the whole text decrypted with
        // it: searching every letter of 1 MB took 6.7 s, past the search's timeout (#1138)
        let sample = &letters[..letters.len().min(MAX_KEY_SEARCH_LETTERS)];
        for key_length in 3..=max_key_length {
            let key = break_vigenere_letters(sample, key_length);
            let key_str = key.as_str().trim();
            if key_str.is_empty() {
                continue;
            }
            let decode_attempt = decrypt(text, key_str);
            // The key search maximises letter-pair fitness, so even wrong keys give text
            // the statistical checks accept; only words tell them apart. Skipping these
            // before the checker also keeps them away from the human checker. With a
            // crib, the crib decides.
            if !crib
                && !is_marked_ctf_flag(&decode_attempt)
                && (!has_mostly_words(&decode_attempt, MIN_WORD_RATIO)
                    || is_unmarked_ctf_flag(&decode_attempt))
            {
                continue;
            }
            checker_result = checker_with_sensitivity.check(&decode_attempt);
            if checker_result.is_identified {
                results.unencrypted_text = Some(vec![decode_attempt]);
                results.update_checker(&checker_result);
                results.key = Some(key);
                return results;
            }
        }

        results.unencrypted_text = Some(vec![String::new()]);
        results.update_checker(&checker_result);
        results
    }

    fn get_tags(&self) -> &Vec<&str> {
        &self.tags
    }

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

/// Ported from the PHP implementation shown in https://www.guballa.de/bits-and-bytes/implementierung-des-vigenere-solvers
/// Attempts to break the Vigenere cipher using bigrams
#[cfg(test)]
fn break_vigenere(text: &str, key_length: usize) -> String {
    break_vigenere_letters(&cipher_letters(text), key_length)
}

/// The ASCII letters of `text` as 0..26, which is what the key search works on.
pub(crate) fn cipher_letters(text: &str) -> Vec<usize> {
    // Must be ASCII: `is_alphabetic` also accepts e.g. 'À', whose
    // `to_ascii_uppercase() as u8 - b'A'` lands outside the 26-entry
    // VIGENERE_SQUARE and panics. `decrypt` below uses the same filter.
    // Bytes of multi-byte characters are never ASCII, so filtering bytes is the same
    // as filtering chars.
    text.bytes()
        .filter(u8::is_ascii_alphabetic)
        .map(|c| (c.to_ascii_uppercase() - b'A') as usize)
        .collect()
}

/// [`break_vigenere`] on text already reduced to letters by [`cipher_letters`].
///
/// For each key position this scores every pair of adjacent key letters (`key_ch1`,
/// `key_ch2`) by summing the English bigram scores of the bigrams they decrypt, and keeps
/// the first best pair in `key_ch1`-major order. All 26 `key_ch2` scores for one
/// `key_ch1` are summed together, one bigram at a time, from a slice of
/// [`KeySearchTables::scores`]. The sums are exact integers, so the scores and the key
/// are the same as summing each pair separately.
pub(crate) fn break_vigenere_letters(cipher_text: &[usize], key_length: usize) -> String {
    let tables = &*KEY_SEARCH_TABLES;
    // (first, second) ciphertext letters of the bigrams scored at one key position.
    let mut bigrams: Vec<(usize, usize)> = Vec::with_capacity(cipher_text.len() / key_length + 1);

    let mut best_fitness = 0;
    let mut best_key_ch2 = ' ';
    let mut best_score_0 = 0;
    let mut best_key_ch1_0 = ' ';
    let mut prev_best_score = 0;
    let mut prev_best_key_ch2 = ' ';

    let mut key = vec![' '; key_length];
    for (key_idx, key_char) in key.iter_mut().enumerate().take(key_length) {
        let mut best_key_ch1 = ' ';
        best_fitness = 0;

        bigrams.clear();
        bigrams.extend(
            (key_idx..(cipher_text.len() - 1))
                .step_by(key_length)
                .map(|text_idx| (cipher_text[text_idx], cipher_text[text_idx + 1])),
        );

        for key_ch1 in 0..26 {
            // fitness[key_ch2] for this key_ch1
            let mut fitness = [0i64; 26];
            for &(first, second) in &bigrams {
                let clear_ch1 = tables.plain[first][key_ch1];
                let scores: &[i64; 26] = tables.scores[clear_ch1][26 - second..52 - second]
                    .try_into()
                    .expect("slice of 26 scores");
                for (total, score) in fitness.iter_mut().zip(scores) {
                    *total += score;
                }
            }
            for (key_ch2, &fitness) in fitness.iter().enumerate() {
                if fitness > best_fitness {
                    best_fitness = fitness;
                    best_key_ch1 = ((key_ch1 as u8) + b'A') as char;
                    best_key_ch2 = ((key_ch2 as u8) + b'A') as char;
                }
            }
        }
        if key_idx == 0 {
            best_score_0 = best_fitness;
            best_key_ch1_0 = best_key_ch1;
        } else {
            *key_char = if prev_best_score > best_fitness {
                prev_best_key_ch2
            } else {
                best_key_ch1
            };
        }
        prev_best_score = best_fitness;
        prev_best_key_ch2 = best_key_ch2
    }
    key[0] = if best_fitness > best_score_0 {
        best_key_ch2
    } else {
        best_key_ch1_0
    };
    key.into_iter().collect()
}

/// Decrypt text using the found key
pub(crate) fn decrypt(text: &str, key: &str) -> String {
    let key_bytes: Vec<u8> = key.bytes().collect();
    let mut result = String::with_capacity(text.len());
    let mut key_idx = 0;

    for c in text.chars() {
        if c.is_ascii_alphabetic() {
            let shift = (key_bytes[key_idx % key_bytes.len()] - b'A') as i8;
            let base = if c.is_ascii_uppercase() { b'A' } else { b'a' };
            let pos = ((c as u8) - base) as i8;
            let new_pos = ((pos - shift + 26) % 26) as u8;
            result.push((base + new_pos) as char);
            key_idx += 1;
        } else {
            result.push(c);
        }
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkers::{
        athena::Athena,
        checker_type::{Check, Checker},
        CheckerTypes,
    };

    fn get_athena_checker() -> CheckerTypes {
        let athena_checker = Checker::<Athena>::new();
        CheckerTypes::CheckAthena(athena_checker)
    }

    #[test]
    fn short_texts_get_no_key_longer_than_a_fifth_of_them() {
        // On 12 to 20 letters of junk the key search could make almost anything; these
        // were all accepted as plaintext from searches of inputs with no plaintext
        let vigenere_decoder = Decoder::<VigenereDecoder>::new();
        for junk in [
            "sheonooninto",
            "afirsadineof",
            "cendinheihale",
            "hHeREoUtHo",
        ] {
            let result = vigenere_decoder.crack(junk, &get_athena_checker());
            assert!(!result.success, "{junk}");
        }
    }

    #[test]
    fn texts_longer_than_the_key_search_sample_decrypt_whole() {
        let paragraph = "It was the best of times, it was the worst of times, it was the age of \
            wisdom, it was the age of foolishness, it was the epoch of belief, it was the \
            epoch of incredulity. ";
        let plaintext = paragraph.repeat(MAX_KEY_SEARCH_LETTERS / 100 + 50);
        assert!(cipher_letters(&plaintext).len() > MAX_KEY_SEARCH_LETTERS);
        let options = crate::agent::encode::EncodeOptions::with_key("LEMON");
        let encrypted = crate::agent::encode::encode("vigenere", &plaintext, &options).unwrap();
        let result =
            Decoder::<VigenereDecoder>::new().crack(&encrypted.text, &get_athena_checker());
        assert_eq!(result.key.as_deref(), Some("LEMON"));
        assert_eq!(result.unencrypted_text.unwrap()[0], plaintext);
    }

    #[test]
    fn test_vigenere_decoding_long() {
        let vigenere_decoder = Decoder::<VigenereDecoder>::new();
        let result = vigenere_decoder
            .crack(
                "eznwxg kce yjmwuckgrttta ucixkb ceb sxkwfv tpkqwwj rnima qw ccvwlgu mg xvktpnixl bgor, xgktwugcz (jcv emi equkkcs mw) Jcjc64, Wxfifvaxfit, Erchtz kkgftk, ZWV13, LPA xvkqugcz, ivf dycr uwtv. Gi namu rbktvkgu yazwzkkfbl ivf ycjkqavzah mw qfvlibng vyc tgkwfzlv mgxg rls txxnp rwx ixrimekqivv btvwlkee bxbpqu, mummv jrlseqvi dsamqxnv jprmzu fd tgkwfzlv tcbqdyibkincw.",
                &get_athena_checker(),
            )
            .unencrypted_text.expect("No unencrypted text for Vigenere decoder");

        let decoded_text = result
            .first()
            .expect("No unencrypted text for Vigenere decoder");

        assert_eq!(decoded_text, "ciphey can automatically detect and decode various types of encoded or encrypted text, including (but not limited to) Base64, Hexadecimal, Caesar cipher, ROT13, URL encoding, and many more. It uses advanced algorithms and heuristics to identify the encoding type and apply the appropriate decoding method, often handling multiple layers of encoding automatically.");
    }

    #[test]
    fn test_vigenere_decoding_long_correct_key() {
        let vigenere_decoder = Decoder::<VigenereDecoder>::new();
        let result = vigenere_decoder
            .crack(
                "eznwxg kce yjmwuckgrttta ucixkb ceb sxkwfv tpkqwwj rnima qw ccvwlgu mg xvktpnixl bgor, xgktwugcz (jcv emi equkkcs mw) Jcjc64, Wxfifvaxfit, Erchtz kkgftk, ZWV13, LPA xvkqugcz, ivf dycr uwtv. Gi namu rbktvkgu yazwzkkfbl ivf ycjkqavzah mw qfvlibng vyc tgkwfzlv mgxg rls txxnp rwx ixrimekqivv btvwlkee bxbpqu, mummv jrlseqvi dsamqxnv jprmzu fd tgkwfzlv tcbqdyibkincw.",
                &get_athena_checker(),
            )
            .key.expect("No key for Vigenere decoder");

        assert_eq!(result, "CRYPTII");
    }

    #[test]
    fn test_vigenere_decoding_special_chars() {
        let vigenere_decoder = Decoder::<VigenereDecoder>::new();
        let result = vigenere_decoder
            .crack(
                "Ck jdp tqiyr, p vib'u gsebta gonpgl bq tmkxz uqjr dy bpg vvehamf jsgyikg fd xma mavq. Iam lqdchmqk err wta zckftk xwqi adewz xzqxhv ipu mceg byf rnima qw adgm kgcjh, hxbkdgoxl nqi qtgaqvztxmg bq sjjx ivf pcaewekjf vkmmp; zrh tjqnzrn mw lkjrxgockjf qxbegvl gxl ipu egxmv kj jxfqbgu.",
                &get_athena_checker(),
            )
            .unencrypted_text.expect("No unencrypted text for Vigenere decoder");

        let decoded_text = result
            .first()
            .expect("No unencrypted text for Vigenere decoder");

        assert_eq!(decoded_text, "At low light, a cat's pupils expand to cover most of the exposed surface of its eyes. The domestic cat has rather poor color vision and only two types of cone cells, optimized for sensitivity to blue and yellowish green; its ability to distinguish between red and green is limited.");
    }

    #[test]
    fn test_vigenere_decoding_special_chars_correct_key() {
        let vigenere_decoder = Decoder::<VigenereDecoder>::new();
        let result = vigenere_decoder
            .crack(
                "Ck jdp tqiyr, p vib'u gsebta gonpgl bq tmkxz uqjr dy bpg vvehamf jsgyikg fd xma mavq. Iam lqdchmqk err wta zckftk xwqi adewz xzqxhv ipu mceg byf rnima qw adgm kgcjh, hxbkdgoxl nqi qtgaqvztxmg bq sjjx ivf pcaewekjf vkmmp; zrh tjqnzrn mw lkjrxgockjf qxbegvl gxl ipu egxmv kj jxfqbgu.",
                &get_athena_checker(),
            )
            .key.expect("No key for Vigenere decoder");

        assert_eq!(result, "CRYPTII");
    }

    #[test]
    fn test_vigenere_cat_wikipedia() {
        let vigenere_decoder = Decoder::<VigenereDecoder>::new();
        let result = vigenere_decoder
            .crack(
                "Err xgbmncgvxvkg zq toqlger xg bpgzp puqtkkw ih ilcgr, axizp kfghcoj fzhxzdckgdg, ivf jmaom xtfzaxua, yzrw kmagrpra apqngcz bpgp ndlamuj qikwvi dcbhzqgj, cmaqjkk ltnzwrcyhmqkkkw, pgl lkjnatg kqxlxmqdg jixeta efketzidcc ih i gqllv vpqnu. Apm kwodscbkivzmc bvknlbtl umqngcz, xctigcz, bzkcjxgo, pkjqxgo, otfuabvo, iiscmqvi, rls uwla cyczciiv. Gi viv jvyg lwcpuq ihw nczli hz bqf fxzp qp wptjcmptw uhz pwdyc xizu, jsra ia vymhx uifv zn luinc kpfuinj. Gi lmktvrtl ivf gcgvmqxvq eamzqdmcxa. ",
                &get_athena_checker(),
            )
            .unencrypted_text
            .expect("No unencrypted text for Vigenere decoder");

        let decoded_text = result
            .first()
            .expect("No unencrypted text for Vigenere decoder");

        assert_eq!(decoded_text, "Cat intelligence is evident in their ability to adapt, learn through observation, and solve problems, with research showing they possess strong memories, exhibit neuroplasticity, and display cognitive skills comparable to a young child. Cat communication includes meowing, purring, trilling, hissing, growling, grunting, and body language. It can hear sounds too faint or too high in frequency for human ears, such as those made by small mammals. It secretes and perceives pheromones. ");
    }

    #[test]
    fn test_vigenere_cat_wikipedia_correct_key() {
        let vigenere_decoder = Decoder::<VigenereDecoder>::new();
        let result = vigenere_decoder
            .crack(
                "Err xgbmncgvxvkg zq toqlger xg bpgzp puqtkkw ih ilcgr, axizp kfghcoj fzhxzdckgdg, ivf jmaom xtfzaxua, yzrw kmagrpra apqngcz bpgp ndlamuj qikwvi dcbhzqgj, cmaqjkk ltnzwrcyhmqkkkw, pgl lkjnatg kqxlxmqdg jixeta efketzidcc ih i gqllv vpqnu. Apm kwodscbkivzmc bvknlbtl umqngcz, xctigcz, bzkcjxgo, pkjqxgo, otfuabvo, iiscmqvi, rls uwla cyczciiv. Gi viv jvyg lwcpuq ihw nczli hz bqf fxzp qp wptjcmptw uhz pwdyc xizu, jsra ia vymhx uifv zn luinc kpfuinj. Gi lmktvrtl ivf gcgvmqxvq eamzqdmcxa. ",
                &get_athena_checker(),
            )
            .key.expect("No key for Vigenere decoder");

        assert_eq!(result, "CRYPTII");
    }

    #[test]
    fn test_vigenere_easy_short() {
        let vigenere_decoder = Decoder::<VigenereDecoder>::new();
        let result = vigenere_decoder
            .crack(
                "Altd hlbe tg lrncmwxpo kpxs evl ztrsuicp qptspf. Ivplyprr th pw clhoic pozc",
                &get_athena_checker(),
            )
            .unencrypted_text
            .expect("No unencrypted text for Vigenere decoder");

        let decoded_text = result
            .first()
            .expect("No unencrypted text for Vigenere decoder");

        assert_eq!(
            decoded_text,
            "This text is encrypted with the vigenere cipher. Breaking it is rather easy"
        );
    }

    #[test]
    fn test_vigenere_easy_short_correct_key() {
        let vigenere_decoder = Decoder::<VigenereDecoder>::new();
        let result = vigenere_decoder
            .crack(
                "Altd hlbe tg lrncmwxpo kpxs evl ztrsuicp qptspf. Ivplyprr th pw clhoic pozc",
                &get_athena_checker(),
            )
            .key
            .expect("No key for Vigenere decoder");

        assert_eq!(result, "HELLO");
    }

    #[test]
    fn test_empty_input() {
        let vigenere_decoder = Decoder::<VigenereDecoder>::new();
        let result = vigenere_decoder
            .crack("", &get_athena_checker())
            .unencrypted_text;
        assert!(result.is_none());
    }

    #[test]
    fn test_non_alphabetic_input() {
        let vigenere_decoder = Decoder::<VigenereDecoder>::new();
        let result = vigenere_decoder
            .crack("12345!@#$%", &get_athena_checker())
            .unencrypted_text;
        assert!(result.is_none());
    }

    #[test]
    fn test_hex_decoded_latin1_input_does_not_panic() {
        // Regression test for https://github.com/bee-san/ciphey/issues/908
        // `ciphey -t "Mjc1NjI2ZDY1N2U2ZjU1NjY3OTY2Ng=="` base64 decodes to
        // "275626d657e6f556679666", which the hexadecimal decoder turns into this string.
        // 'Ö' (U+00D6) used to become index 149 into VIGENERE_SQUARE and panic.
        let vigenere_decoder = Decoder::<VigenereDecoder>::new();
        let result = vigenere_decoder.crack("'V&ÖWæõVg\u{96}f", &get_athena_checker());
        assert!(result.unencrypted_text.is_some());
    }

    #[test]
    fn test_non_ascii_letters_are_ignored_when_breaking_key() {
        // Regression test for https://github.com/bee-san/ciphey/issues/908 and #902
        // Non-ASCII letters are not part of the Vigenère alphabet. They used to be fed
        // into the key search, indexing past VIGENERE_SQUARE ('Ö' -> 149, 'ż' -> 59) or
        // underflowing ('Ā', 'Ж'). They must be skipped like `decrypt` skips them, so
        // they neither panic nor shift the key alignment.
        let text =
            "Altd hlbe Ö tg lrncmwxpo kpxs ż evl ztrsuicp Ā qptspf. Ivplyprr Ж th pw clhoic pozc";
        let key = break_vigenere(text, 5);
        assert_eq!(key, "HELLO");
        assert_eq!(
            decrypt(text, &key),
            "This text Ö is encrypted with ż the vigenere Ā cipher. Breaking Ж it is rather easy"
        );
    }

    #[test]
    fn test_vigenere_decoding_with_non_ascii_letters() {
        // Regression test for https://github.com/bee-san/ciphey/issues/902
        // The whole `crack` must still recover the key and plaintext when the
        // ciphertext contains a non-ASCII letter, which is passed through unchanged
        // without using up a key character.
        let vigenere_decoder = Decoder::<VigenereDecoder>::new();
        let result = vigenere_decoder.crack(
            "Altd hlbe tg lrncmwxpo kpxs evl Ztrsuèvp nwwlpc. Pyilvwuk eswz md coalpc shwj",
            &get_athena_checker(),
        );

        let decoded_text = result
            .unencrypted_text
            .expect("No unencrypted text for Vigenere decoder");
        assert_eq!(
            decoded_text
                .first()
                .expect("No unencrypted text for Vigenere decoder"),
            "This text is encrypted with the Vigenère cipher. Breaking this is rather easy"
        );
        assert_eq!(result.key.expect("No key for Vigenere decoder"), "HELLO");
    }

    #[test]
    fn test_vigenere_square_aa() {
        assert_eq!(VIGENERE_SQUARE[0][0], 'A');
    }

    #[test]
    fn test_vigenere_square_az() {
        assert_eq!(VIGENERE_SQUARE[0][25], 'B');
    }

    #[test]
    fn test_vigenere_square_za() {
        assert_eq!(VIGENERE_SQUARE[25][0], 'Z');
    }

    #[test]
    fn test_vigenere_square_zz() {
        assert_eq!(VIGENERE_SQUARE[25][25], 'A');
    }

    #[test]
    fn test_vigenere_square_mt() {
        assert_eq!(VIGENERE_SQUARE[12][19], 'T');
    }

    /// The key search as it was before it used `KEY_SEARCH_TABLES`, kept to check
    /// that the faster version picks exactly the same keys. Kept as it was, so its loops
    /// index by key letter.
    #[allow(clippy::needless_range_loop)]
    fn break_vigenere_reference(text: &str, key_length: usize) -> String {
        let mut cipher_text: Vec<usize> = Vec::new();
        for c in text.chars() {
            if c.is_ascii_alphabetic() {
                cipher_text.push(((c.to_ascii_uppercase() as u8) - b'A') as usize);
            }
        }

        let mut best_fitness = 0;
        let mut best_key_ch2 = ' ';
        let mut best_score_0 = 0;
        let mut best_key_ch1_0 = ' ';
        let mut prev_best_score = 0;
        let mut prev_best_key_ch2 = ' ';

        let mut key = vec![' '; key_length];
        for (key_idx, key_char) in key.iter_mut().enumerate().take(key_length) {
            let mut best_key_ch1 = ' ';
            best_fitness = 0;

            for key_ch1 in 0..26 {
                for key_ch2 in 0..26 {
                    let mut fitness = 0;
                    for text_idx in (key_idx..(cipher_text.len() - 1)).step_by(key_length) {
                        let clear_ch1 =
                            (VIGENERE_SQUARE[cipher_text[text_idx]][key_ch1] as u8) - b'A';
                        let clear_ch2 =
                            (VIGENERE_SQUARE[cipher_text[text_idx + 1]][key_ch2] as u8) - b'A';
                        fitness += ENGLISH_BIGRAMS[clear_ch1 as usize][clear_ch2 as usize];
                    }
                    if fitness > best_fitness {
                        best_fitness = fitness;
                        best_key_ch1 = ((key_ch1 as u8) + b'A') as char;
                        best_key_ch2 = ((key_ch2 as u8) + b'A') as char;
                    }
                }
            }
            if key_idx == 0 {
                best_score_0 = best_fitness;
                best_key_ch1_0 = best_key_ch1;
            } else {
                *key_char = if prev_best_score > best_fitness {
                    prev_best_key_ch2
                } else {
                    best_key_ch1
                };
            }
            prev_best_score = best_fitness;
            prev_best_key_ch2 = best_key_ch2
        }
        key[0] = if best_fitness > best_score_0 {
            best_key_ch2
        } else {
            best_key_ch1_0
        };
        key.into_iter().collect()
    }

    #[test]
    fn test_key_search_matches_reference() {
        // Deterministic pseudo-random texts of many lengths, including texts shorter than
        // the key (empty key positions), repeated letters (tied scores), non-letters and
        // non-ASCII letters, plus the real ciphertexts from the tests above.
        let alphabet: Vec<char> =
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ .,'!0123456789éÖ"
                .chars()
                .collect();
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut texts: Vec<String> = vec![
            "a".into(),
            "ab".into(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz".into(),
            "Altd hlbe tg lrncmwxpo kpxs evl ztrsuicp qptspf. Ivplyprr th pw clhoic pozc".into(),
            "Altd hlbe Ö tg lrncmwxpo kpxs ż evl ztrsuicp Ā qptspf. Ivplyprr Ж th pw clhoic pozc"
                .into(),
            "Ck jdp tqiyr, p vib'u gsebta gonpgl bq tmkxz uqjr dy bpg vvehamf jsgyikg fd xma mavq."
                .into(),
        ];
        for len in (1..40).chain([57, 83, 128, 200]) {
            let text = (0..len)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    alphabet[(seed % alphabet.len() as u64) as usize]
                })
                .collect();
            texts.push(text);
        }
        for text in &texts {
            if cipher_letters(text).is_empty() {
                continue;
            }
            // 3..30 is what `crack` uses; 1 and 2 cover a key position per letter or so.
            for key_length in [1, 2, 3, 4, 5, 6, 7, 9, 11, 13, 17, 23, 29] {
                assert_eq!(
                    break_vigenere(text, key_length),
                    break_vigenere_reference(text, key_length),
                    "key length {key_length} on {text:?}"
                );
            }
        }
    }
}
