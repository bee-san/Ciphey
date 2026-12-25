//! Cracks the Vigenère cipher, finding the key length and the key itself.
//!
//! The letters of the key take turns to shift the letters of the text, `A` by none and `Z` by 25.
//! Only ASCII letters change and use up key letters.
//!
//! The key search is the one Porta uses, see [`periodic_key`](super::periodic_key): for every key
//! length it finds the key that gives the most English letter pairs, and improves the best few with
//! letter quadgrams. The checker sees the plaintext with the most evidence, if it has enough and
//! enough of its words are known: the key search makes letters look English, so wrong keys give
//! text that the checker takes, and only the number of letters for each letter of the key and
//! the words tell them apart.

use super::crack_results::CrackResult;
use super::interface::{Crack, Decoder};
use super::periodic_key::{repetition, Alphabets, KeySearch};
use super::trithemius_decoder::could_be_polyalphabetic;
use crate::checkers::english::has_mostly_words;
use crate::checkers::lemmeknow_checker::{is_marked_ctf_flag, is_unmarked_ctf_flag};
use crate::checkers::CheckerTypes;
use crate::config::get_config;
use gibberish_or_not::Sensitivity;
use log::{debug, trace};
use once_cell::sync::Lazy;

/// The 26 alphabets.
pub(super) static ALPHABETS: Lazy<Alphabets<26>> =
    Lazy::new(|| Alphabets::new(|letter, shift| (letter + 26 - shift) % 26));

/// Only this many letters at the start are searched, ten for each letter of the longest key.
const SEARCH_LETTERS: usize = 290;

/// Highest index of coincidence of a long ciphertext, see [`could_be_polyalphabetic`].
pub(super) const MAX_COINCIDENCE: f64 = 0.062;

/// Shortest key. One letter is a Caesar shift, which the Caesar decoder cracks.
const MIN_PERIOD: usize = 2;

/// Longest key.
const MAX_PERIOD: usize = 29;

/// A key needs this many letters of text for each of its own.
const LETTERS_PER_SHIFT: usize = 3;

/// How many key lengths are refined.
const REFINED: usize = 3;

/// Least evidence for a plaintext to be shown to the checker.
const MIN_EVIDENCE: f64 = 3.0;

/// The same for a flag with a flag word in front of the braces, which is evidence of its own.
const MIN_EVIDENCE_FOR_FLAG: f64 = 0.0;

/// A candidate with spaces is only checked if at least this share of its words are
/// English words. In the #1031 harness the right key's output never scores
/// below 0.78 and a wrong key's that the checker accepted never above 0.62; a near miss in
/// the #1031 end-to-end cases (`1HE TREASURE IS BURIED ... [W MPG [OZEQF`) scores 0.73.
const MIN_WORD_RATIO: f64 = 0.75;

/// The Vigenère decoder struct
pub struct VigenereDecoder;

impl Crack for Decoder<VigenereDecoder> {
    fn new() -> Decoder<VigenereDecoder> {
        Decoder {
            name: "Vigenere",
            description: "A polyalphabetic substitution cipher using a keyword to shift each letter. This implementation automatically detects the key length and breaks the cipher. Uses Low sensitivity for gibberish detection.",
            link: "https://en.wikipedia.org/wiki/Vigen%C3%A8re_cipher",
            tags: vec!["polyalphabetic", "substitution", "classical"],
            popularity: 0.6,
            phantom: std::marker::PhantomData,
        }
    }

    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Attempting Vigenère decryption on text: {:?}", text);
        let mut results = CrackResult::new(self, text.to_string());
        // With a crib, the crib alone decides which of the keys is right
        let crib = get_config().regex.is_some();
        if !crib && !could_be_polyalphabetic(text, MAX_COINCIDENCE) {
            return results;
        }
        let letters: Vec<u8> = letter_values(text).take(SEARCH_LETTERS).collect();
        let longest = MAX_PERIOD.min(letters.len() / LETTERS_PER_SHIFT);
        let search = KeySearch {
            alphabets: &*ALPHABETS,
            letters: &letters,
        };
        let keys = search.ranked(
            MIN_PERIOD..=longest,
            if crib { MAX_PERIOD } else { REFINED },
        );
        let checker = checker.with_sensitivity(Sensitivity::Low);
        let repetition = repetition(&letters);
        for candidate in keys {
            if candidate.shifts.len() < MIN_PERIOD {
                continue;
            }
            let key = key_string(&candidate.shifts);
            let plaintext = decrypt(text, &key);
            if !crib && !is_proven(&plaintext, candidate.evidence - repetition) {
                continue;
            }
            let check = checker.check(&plaintext);
            if check.is_identified {
                debug!(
                    "Vigenère found key {key}, evidence {:.1}",
                    candidate.evidence
                );
                results.unencrypted_text = Some(vec![plaintext]);
                results.update_checker(&check);
                results.key = Some(key);
                break;
            }
        }
        results
    }

    fn best_guesses(&self, text: &str) -> Vec<(String, String)> {
        if !could_be_polyalphabetic(text, MAX_COINCIDENCE) {
            return Vec::new();
        }
        let keys = guess_keys(text, &ALPHABETS).into_iter();
        keys.map(|key| (decrypt(text, &key), key)).collect()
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

/// The best keys for `text` with these `alphabets`, in capitals, see [`KeySearch::guesses`].
pub(super) fn guess_keys(text: &str, alphabets: &Alphabets<26>) -> Vec<String> {
    let letters: Vec<u8> = letter_values(text).take(SEARCH_LETTERS).collect();
    let search = KeySearch {
        alphabets,
        letters: &letters,
    };
    let keys = search.guesses().into_iter();
    keys.map(|key| key_string(&key.shifts)).collect()
}

/// The ASCII letters of `text` as 0 to 25. Other letters aren't part of the cipher's alphabet, and
/// [`decrypt`] skips them too.
pub(super) fn letter_values(text: &str) -> impl Iterator<Item = u8> + '_ {
    text.bytes()
        .filter(u8::is_ascii_alphabetic)
        .map(|c| c.to_ascii_uppercase() - b'A')
}

/// Whether `evidence` for its key (see [`periodic_key`](super::periodic_key)) and its words tell
/// `plaintext` from what a wrong key makes. The Beaufort decoder asks the same of its keys.
pub(super) fn is_proven(plaintext: &str, evidence: f64) -> bool {
    if is_marked_ctf_flag(plaintext) {
        return evidence >= MIN_EVIDENCE_FOR_FLAG;
    }
    evidence >= MIN_EVIDENCE
        && has_mostly_words(plaintext, MIN_WORD_RATIO)
        && !is_unmarked_ctf_flag(plaintext)
}

/// The key with these shifts, in capitals.
pub(super) fn key_string(shifts: &[u8]) -> String {
    shifts
        .iter()
        .map(|shift| char::from(b'A' + shift))
        .collect()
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
        let plaintext = paragraph.repeat(200);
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
        // 'Ö' (U+00D6) used to be taken for a letter of the alphabet and panic.
        let vigenere_decoder = Decoder::<VigenereDecoder>::new();
        let result = vigenere_decoder.crack("'V&ÖWæõVg\u{96}f", &get_athena_checker());
        assert!(!result.success);
    }

    #[test]
    fn test_non_ascii_letters_are_ignored_when_breaking_key() {
        // Regression test for https://github.com/bee-san/ciphey/issues/908 and #902
        // Non-ASCII letters are not part of the Vigenère alphabet. The key search must
        // skip them like `decrypt` skips them, so they neither panic nor shift the key
        // alignment.
        let text =
            "Altd hlbe Ö tg lrncmwxpo kpxs ż evl ztrsuicp Ā qptspf. Ivplyprr Ж th pw clhoic pozc";
        let letters: Vec<u8> = letter_values(text).collect();
        let search = KeySearch {
            alphabets: &*ALPHABETS,
            letters: &letters,
        };
        let shifts = search.ranked(MIN_PERIOD..=10, REFINED).remove(0).shifts;
        let key = key_string(&shifts);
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

    /// Asserts that `crack` finds `plaintext` with `key`.
    #[track_caller]
    fn assert_cracks(ciphertext: &str, plaintext: &str, key: &str) {
        let result = Decoder::<VigenereDecoder>::new().crack(ciphertext, &get_athena_checker());
        assert!(result.success, "{ciphertext:?} wasn't cracked");
        assert_eq!(result.unencrypted_text.unwrap(), [plaintext]);
        assert_eq!(result.key.as_deref(), Some(key));
    }

    #[test]
    fn cracks_short_sentences() {
        // https://github.com/bee-san/Ciphey/issues/1254
        assert_cracks(
            "Elq hepeeiep me phcmqr hyhqf gsi azq zew hepi zsnc xts etzqf oj xts ocmpur",
            "The treasure is buried under the old oak tree near the river by the bridge",
            "LEMON",
        );
        // Without spaces
        assert_cracks(
            "ELQHEPEEIEPMEPHCMQRHYHQFGSIAZQZEWHEPIZSNCXTSETZQFOJXTSOCMPUR",
            "THETREASUREISBURIEDUNDERTHEOLDOAKTREENEARTHERIVERBYTHEBRIDGE",
            "LEMON",
        );
    }

    #[test]
    fn cracks_flags() {
        assert_cracks(
            "htpn{rvxmg_yilum_p_zlftb_zlc_wqz_p_ssei_utzwrim}",
            "flag{never_reuse_a_short_key_for_a_long_message}",
            "CIPHER",
        );
    }

    #[test]
    fn leaves_other_text_alone() {
        for text in [
            "",
            "The treasure is buried under the old oak tree near the river by the bridge",
            // ROT13, which the Caesar decoder cracks
            "Gur gernfher vf ohevrq haqre gur byq bnx gerr arne gur evire ol gur oevqtr",
            // Random letters, and a pattern that a key of its length turns into words
            "QEOTFMBKNIXDWPLGAZRUVHSCQJTYOWFMZKUEGBXLPIDNRAHVCSQTWZ",
            "pgceasyv pgceasyv pgceasyv pgceasyv ",
            "{\"greeting\": \"Elq hepeeiep me phcmqr hyhqf gsi azq zew hepi\"}",
        ] {
            let result = Decoder::<VigenereDecoder>::new().crack(text, &get_athena_checker());
            assert!(!result.success, "{text:?}: {:?}", result.unencrypted_text);
        }
    }
}
