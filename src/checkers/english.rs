use crate::checkers::checker_result::CheckResult;
use crate::checkers::failure_message::is_failure_message;
use crate::checkers::lemmeknow_checker::{has_control_characters, is_ctf_flag_shaped};
use crate::decoders::core_socialist_values_decoder::is_core_socialist_values;
use crate::decoders::evidence::{evidence, repetition_per_letter};
use crate::decoders::nato_phonetic_decoder::decode_nato;
use crate::decoders::other_languages::is_in_disorder;
use crate::decoders::pig_latin_decoder::is_pig_latin;
use crate::decoders::xxencode_decoder::is_xxencoded_file;
use crate::decoders::zalgo_text_decoder::is_zalgo;
use crate::storage::ngrams::{is_short_word, quadgram_score, quadgram_score_and_letters};
use crate::CipheyError;
use gibberish_or_not::{Detector, Lang, Pack, Sensitivity};
use once_cell::sync::{Lazy, OnceCell};
use pywhat::Identifier;

use crate::checkers::checker_type::{Check, Checker};

/// Checks English plaintext, and text in the other languages Ciphey's
/// [gibberish-or-not](https://crates.io/crates/gibberish-or-not) packs know.
///
/// gibberish-or-not 6 decides whether a text is natural language, with or without spaces.
/// On top of it, the checker has the rules a search needs: it asks about tens of
/// thousands of short candidates, nearly all of them junk, and junk that happens to be
/// language (a common word, two short words) is still junk there. The full list of rules,
/// what each is measured to do, and the benchmark, are in `docs/plaintext-detection.md`.
///
/// 1. **Decoder output is rejected first**: control characters, words cased like
///    `hHeREoUtHo`, mostly symbols such as `!%TOO(NO`, unbalanced brackets, NATO code
///    words (`looks_like_decoder_output`, `is_spelled_with_code_words`), and Pig Latin
///    (`is_pig_latin`).
/// 2. **Space-less letters** (no whitespace, at least [`SPACELESS_MIN_LETTERS`] letters, at
///    least 90% letters), the usual output of Caesar, railfence and other classical
///    ciphers: gibberish-or-not decides, unless the quadgram score is far from English
///    ([`quadgram_veto`]) or a known language's letters are in no order ([`is_in_disorder`]).
///    It is unsure of short ones, so what it rejects still passes if it is words run together,
///    like `ilikecats` ([`is_run_of_words`]).
/// 3. **Mostly known words**: two or more words, at least one of three or more letters, of
///    which more than 80% are English words, counting the common one to three letter
///    words (`a`, `is`, `me` ...) and leaving numbers out. So `call me` and `meet me at
///    noon` pass, but not decoder output like `I A`. Without whitespace the words must be
///    separated by writing's punctuation.
/// 4. **Other text without whitespace** (digits or symbols mixed in, like
///    `ThI2THAtThE2THe0`), **one or two words**: only a single dictionary word passes, of
///    five or more letters at Low, or without spaces words run together, like `crackme`.
/// 5. **Everything else**: rejected if its letters' quadgram score is below
///    `quadgram_veto`, far from English (wrong Caesar shifts such as
///    `Max mkxtlnkx bl unkbxw ngwxk`), if no word is English, or if fewer than
///    `min_known_ratio` of the words are and it isn't in another language (reversed text,
///    wrong railfence keys, partly decrypted Vigenère); otherwise gibberish-or-not decides.
///
/// Text the English rules reject is still accepted if gibberish-or-not finds it is
/// another language Ciphey has a pack for ([`Detectors::others`]), and reported as that
/// language: `Words (French)`.
pub struct EnglishChecker;

/// Space-less text with at least this many letters is gibberish-or-not's to decide.
/// Shorter words are looked up in the dictionary instead.
const SPACELESS_MIN_LETTERS: usize = 8;

/// A space-less candidate from a cipher whose key search games letter statistics (see
/// [`has_mostly_words`]) needs at least this share of its letters inside known words.
/// Real space-less sentences in the #1031 corpora are covered 94% of the time at this
/// level, Vigenère's wrong keys in the search 4%.
const SPACELESS_MIN_WORD_COVERAGE: f64 = 0.85;

/// [`has_mostly_words`] doesn't split space-less text whose mean quadgram score is below
/// this into words: nothing that low is English, and splitting costs a dictionary lookup
/// per letter and word length.
const SPACELESS_SPLIT_MIN_SCORE: f64 = -5.6;

/// Text that scores below this is rejected before its words are looked up or
/// gibberish-or-not is asked: space-less text, and text with spaces of at least
/// [`QUADGRAM_VETO_MIN_LETTERS`] letters. Wrong Caesar shifts such as `Max mkxtlnkx bl
/// unkbxw ngwxk`, reversed text and most wrong railfence keys score below. English, even
/// ALL CAPS, names and code, scores above -5.3 in the #1031 corpora. With gibberish-or-not 6
/// the veto changes no verdict on the benchmark's data set (the rules after it reject the
/// same texts); it is kept because it is much cheaper than they are, and almost everything a
/// search checks is junk. High, the most lenient sensitivity, only vetoes text further away.
///
/// The veto says nothing about other languages, so their packs are still asked: half of
/// Polish text scores below -6.5, and one in seven Dutch and Turkish texts.
fn quadgram_veto(sensitivity: Sensitivity) -> f64 {
    match sensitivity {
        Sensitivity::Low | Sensitivity::Medium => -6.5,
        Sensitivity::High => -7.5,
    }
}

/// Fewer letters give too few quadgrams for the veto to be reliable.
const QUADGRAM_VETO_MIN_LETTERS: usize = 12;

/// gibberish-or-not with the languages Ciphey knows, at its most lenient sensitivity:
/// [`language`] compares the score with the sensitivity asked for.
struct Detectors {
    /// Every language
    all: Detector,
    /// Only English
    english: Detector,
    /// Every language but English. Which ones Ciphey has is decided by measurement, their recall
    /// against the false positives they add on junk (`docs/plaintext-detection.md`, "Languages")
    others: Detector,
}

impl Detectors {
    /// The detectors for the languages of `all`.
    fn new(all: Detector) -> Self {
        let all = all.sensitivity(Sensitivity::High);
        let others: Vec<Lang> = all.enabled().filter(|&lang| lang != Lang::En).collect();
        Detectors {
            english: all.clone().languages(&[Lang::En]),
            others: all.clone().languages(&others),
            all,
        }
    }

    /// These detectors with the languages of `packs` as well, the way they are when compiled in:
    /// on a tie, gibberish-or-not takes the earlier pack, so their order counts.
    fn with_packs(&self, mut packs: Vec<Pack>) -> Self {
        packs.sort_by_key(Pack::lang);
        Self::new(
            packs
                .into_iter()
                .fold(self.all.clone(), Detector::with_pack),
        )
    }

    /// Whether English is all there is.
    fn is_english_only(&self) -> bool {
        self.others.enabled().next().is_none()
    }
}

/// The languages Ciphey compiles in: all of them, or with `--no-default-features` only English.
static BUILT_IN: Lazy<Detectors> = Lazy::new(|| Detectors::new(Detector::new()));

/// Those and the ones [`add_language_packs`] added.
static WITH_ADDED: OnceCell<Detectors> = OnceCell::new();

/// The languages Ciphey knows now.
fn detectors() -> &'static Detectors {
    WITH_ADDED.get().unwrap_or(&BUILT_IN)
}

/// See [`add_language_packs`](crate::detection::add_language_packs).
pub(crate) fn add_language_packs(bytes: &[u8]) -> Result<(), CipheyError> {
    let packs = read_packs(bytes).map_err(CipheyError::InvalidLanguagePacks)?;
    WITH_ADDED
        .set(BUILT_IN.with_packs(packs))
        .map_err(|_| CipheyError::InvalidLanguagePacks("packs were added before".to_string()))
}

/// The packs in `bytes`: for each one its length, 4 bytes with the lowest first, and then the pack as
/// [`Pack::from_bytes`] reads it. `wasm/build.sh` writes them.
fn read_packs(mut bytes: &[u8]) -> Result<Vec<Pack>, String> {
    let mut packs = Vec::new();
    while let Some((length, rest)) = bytes.split_first_chunk() {
        let (pack, rest) = usize::try_from(u32::from_le_bytes(*length))
            .ok()
            .and_then(|length| rest.split_at_checked(length))
            .ok_or("the last pack is cut off")?;
        packs.push(Pack::from_bytes(pack).map_err(|error| error.to_string())?);
        bytes = rest;
    }
    if packs.is_empty() || !bytes.is_empty() {
        return Err("not a file of language packs".to_string());
    }
    Ok(packs)
}

/// The language `detector` finds `text` to be at `sensitivity`, if any.
fn language(detector: &Detector, text: &str, sensitivity: Sensitivity) -> Option<Lang> {
    // A detector without languages accepts nothing, but would still analyse the text
    detector.enabled().next()?;
    let found = detector.detect(text);
    if found.score >= sensitivity.min_score() {
        found.language
    } else {
        None
    }
}

/// Which of the language packs Ciphey has to ask.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Packs {
    /// All of them
    All,
    /// Only English
    English,
    /// All but English
    Others,
}

/// The language that `packs` find `text` to be at `sensitivity`, if any.
fn ask_packs(packs: Packs, text: &str, sensitivity: Sensitivity) -> Option<Lang> {
    let known = detectors();
    let detector = match packs {
        Packs::All => &known.all,
        // It is all of them, which are asked first
        Packs::English if known.is_english_only() => return None,
        Packs::English => &known.english,
        Packs::Others => &known.others,
    };
    language(detector, text, sensitivity)
        .filter(|&found| found == Lang::En || is_plausible_in_another_language(text, sensitivity))
        .filter(|_| !is_likelier_backwards(detector, text))
}

/// Whether `detector` is surer of `text` from right to left. The packs take some reversed text for
/// language (`elkilnisekteveteve`), and the search would stop there instead of turning it
/// round. Of 35,200 texts in 13 languages that the checker accepts at Medium, this rejects 8, and
/// of 684 that it accepts backwards, 87 are left.
fn is_likelier_backwards(detector: &Detector, text: &str) -> bool {
    let backwards: String = text.chars().rev().collect();
    detector.detect(&backwards).score > detector.detect(text).score
}

/// Whether `text`, which a pack of another language accepts, can be an answer. With twelve
/// more languages, more of what a search asks about is language by chance:
///
/// * **Short text.** Of the 311 affine keys of a text of 8 to 11 letters, one or more makes
///   German, Polish ... of one text in seven, and from 12 letters on of one in 500. So Low, what
///   the ciphers check with, asks for [`OTHER_LANGUAGE_MIN_LETTERS_LOW`] letters, and the others
///   for [`OTHER_LANGUAGE_MIN_LETTERS`]. A Chinese, Japanese or Korean character counts as two.
/// * **Repetitions**: patterns and text of a few different letters (`nneeneenenneeneneneenn`),
///   see [`repetition_per_letter`]. Morse code with the wrong symbols gives a few letters too
///   (`METEM'MEO`), see [`has_few_letters`].
/// * **Encodings that are words**: the twelve Core Socialist Values are Chinese, Zalgo text is
///   words with marks on them, and a domain name with an `xn--` label has other labels.
fn is_plausible_in_another_language(text: &str, sensitivity: Sensitivity) -> bool {
    let letters: usize = text
        .chars()
        .filter(|c| c.is_alphabetic())
        .map(|c| if is_cjk(c) { 2 } else { 1 })
        .sum();
    let least = match sensitivity {
        Sensitivity::Low => OTHER_LANGUAGE_MIN_LETTERS_LOW,
        Sensitivity::Medium | Sensitivity::High => OTHER_LANGUAGE_MIN_LETTERS,
    };
    letters >= least
        && !has_few_letters(text)
        && repetition_per_letter(text) <= OTHER_LANGUAGE_MAX_REPETITION
        && !is_zalgo(text)
        && !is_core_socialist_values(text)
        && !has_punycode_label(text)
}

/// See [`is_plausible_in_another_language`].
const OTHER_LANGUAGE_MIN_LETTERS: usize = 8;

/// See [`is_plausible_in_another_language`].
const OTHER_LANGUAGE_MIN_LETTERS_LOW: usize = 12;

/// Between writing (0.31 at most) and patterns (0.6 at least), see [`repetition_per_letter`].
const OTHER_LANGUAGE_MAX_REPETITION: f64 = 0.4;

/// Whether `text` has fewer different letters than writing: under 5, or under 6 from 12 letters on.
/// Of 26,000 texts in 12 languages 7 do (`Relaja la raja`). A Chinese, Japanese or Korean text can
/// have 4 characters in all, so they don't count.
fn has_few_letters(text: &str) -> bool {
    let mut letters: Vec<char> = Vec::new();
    let mut count = 0;
    for c in text.chars().filter(|c| c.is_alphabetic()) {
        if is_cjk(c) {
            return false;
        }
        count += 1;
        for c in c.to_lowercase() {
            if !letters.contains(&c) {
                letters.push(c);
            }
        }
        if letters.len() >= 6 {
            return false;
        }
    }
    letters.len() < if count < 12 { 5 } else { 6 }
}

/// Whether `c` is a Han character, kana or Hangul syllable.
fn is_cjk(c: char) -> bool {
    matches!(c, '\u{3040}'..='\u{30FF}' | '\u{3400}'..='\u{9FFF}' | '\u{AC00}'..='\u{D7AF}' | '\u{F900}'..='\u{FAFF}' | '\u{20000}'..='\u{3FFFF}')
}

/// Whether a label of a domain name in `text` starts with `xn--`: it is Punycode to decode.
fn has_punycode_label(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .any(|label| {
            label
                .get(..4)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("xn--"))
        })
}

/// What the checker reports text in `language` as: `Words` for English, `Words (French)`
/// for another language.
pub(crate) fn words_in(language: Lang) -> String {
    if language == Lang::En {
        "Words".to_string()
    } else {
        format!("Words ({})", language.name())
    }
}

/// Whether `description`, of a checker's result, is that of text in another language than
/// English, see [`words_in`].
pub(crate) fn is_in_another_language(description: &str) -> bool {
    description.starts_with("Words (")
}

/// given an input, check every item in the array and return true if any of them match
impl Check for Checker<EnglishChecker> {
    fn new() -> Self {
        Checker {
            name: "English Checker",
            description: "Uses gibberish detection to check if text is meaningful English",
            link: "https://crates.io/crates/gibberish-or-not",
            tags: vec!["english", "nlp"],
            expected_runtime: 0.01,
            popularity: 1.0,
            lemmeknow_config: Identifier::default(),
            sensitivity: Sensitivity::Medium, // Default to Medium sensitivity
            _phantom: std::marker::PhantomData,
        }
    }

    fn check(&self, text: &str) -> CheckResult {
        let language = identify(text, self.sensitivity);
        CheckResult {
            is_identified: language.is_some(),
            // The text as given, not the normalised copy: this is what the human checker
            // asks about and what top results lists.
            text: text.to_string(),
            checker_name: self.name,
            checker_description: self.description,
            description: words_in(language.unwrap_or(Lang::En)),
            link: self.link,
        }
    }

    fn with_sensitivity(mut self, sensitivity: Sensitivity) -> Self {
        self.sensitivity = sensitivity;
        self
    }

    fn get_sensitivity(&self) -> Sensitivity {
        self.sensitivity
    }
}

/// The language `text` is written in at `sensitivity`, if it is natural language: see
/// [`EnglishChecker`]. What Ciphey says when it finds nothing isn't an answer, however English
/// it is.
pub(crate) fn identify(text: &str, sensitivity: Sensitivity) -> Option<Lang> {
    identify_with(text, sensitivity, |packs, text| {
        ask_packs(packs, text, sensitivity)
    })
    .filter(|_| !is_failure_message(text))
}

/// [`identify`], with `ask` for what the language packs say of a text.
fn identify_with(
    text: &str,
    sensitivity: Sensitivity,
    ask: impl Fn(Packs, &str) -> Option<Lang>,
) -> Option<Lang> {
    // Control characters (other than tabs and line breaks) are decoder bytes, not writing:
    // `hello\u{17}world` is a wrong decoding of `hello world`
    if has_control_characters(text) {
        return None;
    }
    // Before the data is skipped as a secret, which leaves `begin`, a file name and `end`
    if is_xxencoded_file(text) {
        return None;
    }
    let without_opaque = without_opaque_tokens(text);
    let text = without_opaque.as_ref();
    let normalised = normalise_string(text);
    if normalised.is_empty() {
        return None;
    }
    let trimmed = text.trim();
    if looks_like_decoder_output(trimmed)
        || is_spelled_with_code_words(trimmed)
        || is_pig_latin(trimmed)
    {
        return None;
    }
    let spaceless = !trimmed.contains(char::is_whitespace);
    if spaceless && is_mostly_letters(trimmed) {
        // Cheapest first, as for text with spaces below: gibberish-or-not's English pack takes
        // nothing this far from English, and scoring space-less text costs it a few
        // microseconds. What the English rules reject, here and below, may still be another
        // language.
        if quadgram_score(trimmed).is_some_and(|score| score < quadgram_veto(sensitivity)) {
            return ask(Packs::Others, text);
        }
        // A word that English shares with another language (`restaurant`) is English here
        return match ask(Packs::All, trimmed).filter(|_| !is_in_disorder(trimmed)) {
            Some(language) if language != Lang::En && is_word(trimmed) => Some(Lang::En),
            None if is_run_of_words(trimmed, sensitivity) => Some(Lang::En),
            language => language,
        };
    }

    let words: Vec<&str> = normalised.split(' ').collect();
    // Numbers are neither English nor not: `number 1 1 number 2 0 operation` is three
    // English words
    let alpha_words: Vec<&str> = words
        .iter()
        .copied()
        .filter(|word| word.chars().any(char::is_alphabetic))
        .collect();
    // Without spaces, words must be separated the way writing separates them
    // (`Hello,world!How`), and numbers count against them: `9=inn@on` and
    // `SO[\OTSTONTNOTTR` are junk
    let candidates: &[&str] = if spaceless { &words } else { &alpha_words };
    // Cheapest first: a quadgram score far from English rejects text with spaces before its
    // words are looked up
    if !spaceless {
        let (score, letters) = quadgram_score_and_letters(trimmed);
        if letters >= QUADGRAM_VETO_MIN_LETTERS
            && score.is_some_and(|score| score < quadgram_veto(sensitivity))
        {
            return ask(Packs::Others, text);
        }
    }
    let known = known_words(candidates, min_known_ratio(sensitivity));
    if candidates.len() >= 2
        && known == Known::Mostly
        && (!spaceless || is_separated_like_writing(trimmed))
        && candidates.iter().any(|word| word.chars().count() >= 3)
    {
        return Some(Lang::En);
    }
    let english = |accepted: bool| {
        if accepted {
            Some(Lang::En)
        } else {
            ask(Packs::Others, text)
        }
    };
    if spaceless {
        return english(
            words.len() == 1
                && (is_single_word(words[0], sensitivity)
                    || is_run_of_words(words[0], sensitivity)),
        );
    }
    // Two words that aren't both words, like `terces pot` (reversed) or `peg knioge` (a
    // wrong railfence key). One word passes on its own, but not as the label of a number
    // longer than itself: `flag = 50937517511040843800...` is a number to decode.
    if alpha_words.len() <= 2 {
        return english(
            alpha_words.len() == 1
                && is_single_word(alpha_words[0], sensitivity)
                && count_bytes(trimmed, u8::is_ascii_digit)
                    <= count_bytes(trimmed, u8::is_ascii_alphabetic),
        );
    }
    if known == Known::None || (known == Known::Few && !is_other_language(&alpha_words)) {
        return ask(Packs::Others, text);
    }
    // gibberish-or-not reads the text as written: it splits words at punctuation itself
    ask(Packs::All, text).or_else(|| {
        // The pack whose letters fit a long text best also decides for the packs after it. With
        // the Spanish one, `Zoë and Björn met at the Straße café in München.` was gibberish
        (known == Known::Enough)
            .then(|| ask(Packs::English, text))
            .flatten()
    })
}

/// How many bytes of `text` `matches` accepts.
fn count_bytes(text: &str, matches: fn(&u8) -> bool) -> usize {
    text.bytes().filter(matches).count()
}

/// `text` without the CTF flags and secrets in it, when it has other words too: the
/// `IW{N0_0ne_can_st0p_y0u}` of `Well done! Flag: IW{N0_0ne_can_st0p_y0u}`, or the
/// password of `The password is IFukwKGsFW8MOq3IRFqrxE1hxTNEbUPR` (see [`is_secret`]).
///
/// These tokens are neither English nor not, like numbers: a flag's contents are
/// leetspeak, hex or random letters by design, and a password, key or hash is random.
/// Counting them as words rejected the text, so the search went on and changed them
/// (Leetspeak turned the flag into `IW{No_one_can_stop_you}`), or found nothing. A text
/// that is only a flag is LemmeKnow's to identify, and one that is only a secret is
/// decoder output to decode further. Secrets need two other words, flags one.
fn without_opaque_tokens(text: &str) -> std::borrow::Cow<'_, str> {
    let has_brace = text.contains('{');
    // 0 for a word, 1 for a flag, 2 for a secret
    let kind = |token: &str| {
        let token = token.trim_matches(|c: char| WRITING_PUNCTUATION.contains(c));
        if has_brace && is_ctf_flag_shaped(token) {
            1
        } else if is_secret(token) {
            2
        } else {
            0
        }
    };
    let (mut flags, mut secrets, mut alpha_words) = (0usize, 0usize, 0usize);
    for token in text.split_whitespace() {
        match kind(token) {
            1 => flags += 1,
            2 => secrets += 1,
            _ => alpha_words += usize::from(token.contains(char::is_alphabetic)),
        }
    }
    let needed = if secrets > 0 { 2 } else { 1 };
    if flags + secrets == 0 || alpha_words < needed {
        return text.into();
    }
    text.split_whitespace()
        .filter(|token| kind(token) == 0)
        .collect::<Vec<_>>()
        .join(" ")
        .into()
}

/// Secrets are at least this long.
const SECRET_MIN_CHARS: usize = 16;

/// Whether `token` looks like a password, key, token or hash: at least
/// [`SECRET_MIN_CHARS`] letters, digits and `+/=_-`, with both letters and digits in it,
/// such as `IFukwKGsFW8MOq3IRFqrxE1hxTNEbUPR` or `5f4dcc3b5aa765d61d8327deb882cf99`.
fn is_secret(token: &str) -> bool {
    token.len() >= SECRET_MIN_CHARS
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=_-".contains(&b))
        && token.bytes().any(|b| b.is_ascii_digit())
        && token.bytes().any(|b| b.is_ascii_alphabetic())
}

/// Whether `text` is spelled out with the code words of the NATO phonetic alphabet, like
/// `Hotel-Echo-Lima-Lima-Oscar Whiskey-Oscar-Romeo-Lima-Delta`: they are English words,
/// but the text is `hello world` to decode. Code words that only spell digits (`one two
/// three`) are left to the other rules.
fn is_spelled_with_code_words(text: &str) -> bool {
    decode_nato(text).is_some_and(|decoded| decoded.bytes().any(|b| b.is_ascii_alphabetic()))
}

/// Text with spaces needs at least this share of English words (one to three letter words
/// included), unless it is in another language (see [`is_other_language`]). In the
/// benchmark's English (benches/plaintext.rs) under 1% of sentences fall below half, and
/// almost all reversed text, wrong railfence keys and partly decrypted Vigenère do.
fn min_known_ratio(sensitivity: Sensitivity) -> f64 {
    match sensitivity {
        Sensitivity::Low | Sensitivity::Medium => 0.5,
        Sensitivity::High => 0.35,
    }
}

/// Whether `word` (lower case) is a common short word of French, German, Spanish,
/// Italian, Portuguese or Dutch that is not an English word. Ciphey doesn't claim to
/// recognise these languages, but gibberish-or-not accepts some of their sentences, and
/// two of these words keep text out of [`min_known_ratio`].
fn is_other_language_word(word: &str) -> bool {
    matches!(
        word,
        "aux"
            | "avec"
            | "ce"
            | "ces"
            | "cette"
            | "dans"
            | "des"
            | "du"
            | "est"
            | "il"
            | "je"
            | "la"
            | "le"
            | "les"
            | "mais"
            | "ne"
            | "nous"
            | "pas"
            | "pour"
            | "que"
            | "qui"
            | "sur"
            | "une"
            | "vous"
            | "das"
            | "dem"
            | "der"
            | "dich"
            | "ein"
            | "eine"
            | "für"
            | "ich"
            | "ist"
            | "mit"
            | "nicht"
            | "sehr"
            | "sie"
            | "uns"
            | "und"
            | "wir"
            | "zu"
            | "con"
            | "del"
            | "el"
            | "está"
            | "las"
            | "los"
            | "muy"
            | "por"
            | "una"
            | "di"
            | "che"
            | "non"
            | "per"
            | "sono"
            | "não"
            | "com"
            | "para"
            | "um"
            | "uma"
            | "een"
            | "het"
            | "niet"
            | "van"
    )
}

/// Whether at least two different words of `words` (lower case) are other languages'
/// words: see [`is_other_language_word`].
fn is_other_language(words: &[&str]) -> bool {
    let mut found: Option<&str> = None;
    for word in words {
        if is_other_language_word(word) {
            match found {
                Some(first) if first != *word => return true,
                _ => found = Some(word),
            }
        }
    }
    false
}

/// Whether `text` has the case, symbols or brackets of decoder output rather than of
/// writing:
///
/// * **case**: Caesar, Vigenère, Atbash and the like only change letters, so on mixed-case
///   input (Base64, random characters) they give words like `hHeREoUtHo`, `baLL` or
///   `NoNeININ` (see [`has_word_case`]). Rejected when more than a third of the words, or
///   any of three words or fewer, are cased like that.
/// * **symbols**: more than a third of the characters (spaces aside) are symbols and one of
///   them is in [`DECODER_SYMBOLS`], like `!%TOO(NO` or `%{DINe}.`. Code has symbols too,
///   but fewer: `x = [i * i for i in range(5)]` is a fifth.
/// * **brackets**: square or curly brackets that don't balance. Writing closes them; junk
///   such as `[bede 'cab'  'ea` doesn't.
///
/// One pass over the text: almost every text a search checks is rejected, and rejecting
/// it early is what keeps checking fast.
fn looks_like_decoder_output(text: &str) -> bool {
    let (mut words, mut odd_case) = (0usize, 0usize);
    let (mut chars, mut symbols, mut decoder_symbol) = (0usize, 0usize, false);
    let (mut square, mut curly) = (0i32, 0i32);
    let mut token_start: Option<usize> = None;
    let bytes = text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b.is_ascii_alphabetic() {
            token_start.get_or_insert(i);
        } else if let Some(start) = token_start.take() {
            words += 1;
            odd_case += usize::from(!has_word_case(&bytes[start..i]));
        }
        if b.is_ascii_whitespace() {
            continue;
        }
        // Count characters, not bytes: only the first byte of a UTF-8 sequence
        if b & 0xC0 != 0x80 {
            chars += 1;
        }
        if b.is_ascii_punctuation() {
            symbols += 1;
            decoder_symbol |= DECODER_SYMBOLS.as_bytes().contains(&b);
        } else if b >= 0x80 && b & 0xC0 != 0x80 {
            // A non-ASCII character that isn't a letter (`©`, `«`) counts as a symbol
            let c = text[i..].chars().next().unwrap_or_default();
            symbols += usize::from(!c.is_alphanumeric());
        }
        match b {
            b'[' => square += 1,
            b']' => square -= 1,
            b'{' => curly += 1,
            b'}' => curly -= 1,
            _ => {}
        }
    }
    if let Some(start) = token_start {
        words += 1;
        odd_case += usize::from(!has_word_case(&bytes[start..]));
    }
    (odd_case > 0 && (odd_case * 3 > words || words <= 3))
        || (decoder_symbol && symbols * 3 > chars)
        || square != 0
        || curly != 0
}

/// Whether a run of ASCII letters is cased the way written words are: all lower case, all
/// upper case, capitalised, capitalised words run together (`GitHub`, `iPhone`,
/// `McDonald`, `URLs`), or long runs of words in alternating case
/// (see [`has_alternating_word_case`]).
fn has_word_case(token: &[u8]) -> bool {
    let upper = token.iter().filter(|c| c.is_ascii_uppercase()).count();
    if token.len() < 2 || upper == 0 || upper == token.len() {
        return true;
    }
    // An acronym's plural
    if token.ends_with(b"s") && upper == token.len() - 1 {
        return true;
    }
    // Otherwise every capital starts a lower case run: `GitHub`, not `HuB` or `aLL`
    token
        .iter()
        .zip(token.iter().skip(1).map(Some).chain(std::iter::once(None)))
        .all(|(c, next)| !c.is_ascii_uppercase() || next.is_some_and(u8::is_ascii_lowercase))
        || has_alternating_word_case(token)
}

/// Whether `token`, at least [`ALTERNATING_CASE_MIN_LETTERS`] ASCII letters, changes case
/// only between runs of two letters or more, like the CTF flag text
/// `hiTHEREwelcomeTOlinearALGEBRA`: words run together, each in one case. Caesar and
/// Vigenère keep the random case of the Base64 they are wrongly applied to, which changes
/// every letter or two (`hHeREoUtHo`), and a long token of random case almost never has no
/// run of one letter. The quadgram score still has to say the letters are English.
fn has_alternating_word_case(token: &[u8]) -> bool {
    token.len() >= ALTERNATING_CASE_MIN_LETTERS
        && token
            .chunk_by(|a, b| a.is_ascii_uppercase() == b.is_ascii_uppercase())
            .all(|run| run.len() >= 2)
}

/// See [`has_alternating_word_case`].
const ALTERNATING_CASE_MIN_LETTERS: usize = 12;

/// Punctuation that separates words in writing, and the `_` of `snake_case` and CTF flag
/// contents (`beware_the_ides_of_march`).
const WRITING_PUNCTUATION: &str = ".,!?;:'\"-()_";

/// Whether every character of `text` that isn't a letter or digit is
/// [`WRITING_PUNCTUATION`].
fn is_separated_like_writing(text: &str) -> bool {
    text.chars()
        .all(|c| c.is_alphanumeric() || WRITING_PUNCTUATION.contains(c))
}

/// Symbols that decoders put in their output but writing hardly uses. `#`, `$`, `@`, `&`,
/// `/` and `_` are left out: `#42`, `$5`, `@name`, `and/or`, `snake_case`.
const DECODER_SYMBOLS: &str = "\\^[]{}|~=<>%*+`";

/// Whether `word` (lower case) is plaintext on its own: a dictionary word, of at least
/// [`LOW_MIN_WORD_LETTERS`] letters at Low sensitivity.
///
/// Low is what Caesar, ROT47, railfence and Vigenère check with. One in 150 strings of four
/// letters is in the dictionary, and those ciphers ask about the most English-looking of
/// their keys, so wrong keys find four-letter words often: `SHAG`, `MEAN`, `scut` and `AdEn`
/// ended searches of inputs with no plaintext. One in 2,000 strings of five letters is a
/// word.
fn is_single_word(word: &str, sensitivity: Sensitivity) -> bool {
    (sensitivity != Sensitivity::Low || word.chars().count() >= LOW_MIN_WORD_LETTERS)
        && is_dictionary_word(word)
}

/// See [`is_single_word`].
const LOW_MIN_WORD_LETTERS: usize = 5;

/// Whether `text` is English words run together, like `crackme` or `ilikecats`: nothing but
/// ASCII letters, [`RUN_OF_WORDS_MIN_LETTERS`] or more, that split into known words without a
/// letter left over.
///
/// gibberish-or-not isn't asked about texts under [`SPACELESS_MIN_LETTERS`] and rejects a few of
/// the others. Random letters split into words too (`soexpo`), so these must also be likelier as
/// English than by chance, see [`evidence`], and by more at Low: the ciphers that check with it
/// show the checker many readings of one text. One short word over and over (`andandanda`) is what
/// they make of any pattern, so it doesn't count.
pub(crate) fn is_run_of_words(text: &str, sensitivity: Sensitivity) -> bool {
    if text.len() < RUN_OF_WORDS_MIN_LETTERS || !text.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    let least = match sensitivity {
        Sensitivity::Low => RUN_OF_WORDS_MIN_EVIDENCE_LOW,
        Sensitivity::Medium | Sensitivity::High => RUN_OF_WORDS_MIN_EVIDENCE,
    };
    // Cheapest first
    quadgram_score(text).is_some_and(|score| score >= quadgram_veto(sensitivity))
        && !is_repetition(text.as_bytes())
        && splits_into_words(&text.to_ascii_lowercase())
        && evidence(text) >= least
}

/// Whether `text` is its first half or less over and over, the last time maybe cut off.
fn is_repetition(text: &[u8]) -> bool {
    (1..=text.len() / 2).any(|period| text[period..] == text[..text.len() - period])
}

/// See [`is_run_of_words`].
const RUN_OF_WORDS_MIN_LETTERS: usize = 6;

/// See [`is_run_of_words`]: 8 times likelier than by chance.
const RUN_OF_WORDS_MIN_EVIDENCE: f64 = 0.9;

/// See [`is_run_of_words`]: 300 times, about as many as Affine has keys.
const RUN_OF_WORDS_MIN_EVIDENCE_LOW: f64 = 2.5;

/// At least [`SPACELESS_MIN_LETTERS`] ASCII letters, at least 90% of the characters, and
/// nothing but ASCII. A non-ASCII character among ASCII letters is a decoder's: ROT47
/// shifts the ASCII and leaves the rest, so `0-447è?7:4,` became `HELLOèWORLD`.
fn is_mostly_letters(text: &str) -> bool {
    if !text.is_ascii() {
        return false;
    }
    let letters = text.bytes().filter(u8::is_ascii_alphabetic).count();
    letters >= SPACELESS_MIN_LETTERS && letters * 10 >= text.len() * 9
}

/// Whether at least `min_ratio` of the words in `text` are English words, counting the
/// common one to three letter words. Text without whitespace that is mostly letters must
/// instead have at least [`SPACELESS_MIN_WORD_COVERAGE`] of its letters inside known
/// words; other text without whitespace (flags, URLs ...) passes.
///
/// For decoders whose key search maximises the very letter statistics the English checker
/// scores, like Vigenère: their wrong keys give text such as
/// `She sehls sea ohells xy the saa shora` or `theththttrictirm` that passes those checks,
/// but most of its "words" aren't words.
pub(crate) fn has_mostly_words(text: &str, min_ratio: f64) -> bool {
    let trimmed = text.trim();
    if !trimmed.contains(char::is_whitespace) {
        // The English checker rejects these anyway, and splitting long text into words
        // costs a dictionary lookup per letter and word length
        if !is_mostly_letters(trimmed)
            || quadgram_score(trimmed).is_none_or(|score| score < SPACELESS_SPLIT_MIN_SCORE)
        {
            return true;
        }
        let letters: String = trimmed
            .chars()
            .filter(char::is_ascii_alphabetic)
            .map(|c| c.to_ascii_lowercase())
            .collect();
        return word_coverage(&letters, 1) >= SPACELESS_MIN_WORD_COVERAGE;
    }
    let normalised = normalise_string(text);
    let words: Vec<&str> = normalised.split(' ').collect();
    let known = words.iter().filter(|word| is_known_word(word)).count();
    known as f64 >= min_ratio * words.len() as f64
}

/// Whether `text` is a plaintext too short for [`EnglishChecker`]: a common word of two or
/// three letters (`dog`, `Run.`, `OK`), or a phrase of such words (`go on`, `I am`).
///
/// Random letters are such a word far too often for a text that a cipher made. The search
/// asks this only of what encodings alone lead to, and answers with it only if it finds
/// nothing else.
pub(crate) fn is_short_plaintext(text: &str) -> bool {
    let mut longest = 0;
    for word in text.trim().split(' ') {
        let letters = word.trim_end_matches(['.', ',', '!', '?']).as_bytes();
        // `dog`, `Dog` or `DOG`, but not `dOg`
        let same_case = |rest: &[u8]| {
            rest.iter().all(u8::is_ascii_lowercase) || letters.iter().all(u8::is_ascii_uppercase)
        };
        let is_word = (1..=3).contains(&letters.len())
            && word.len() <= letters.len() + 3
            && letters.iter().all(u8::is_ascii_alphabetic)
            && same_case(&letters[1..])
            && is_short_word(&word[..letters.len()].to_ascii_lowercase());
        if !is_word {
            return false;
        }
        longest = longest.max(letters.len());
    }
    longest >= 2
}

/// The [`EnglishChecker`]'s result for `text`, a [short plaintext](is_short_plaintext) the
/// search answers with. It is reported as a `Short word`, not as `Words`, because it is weaker
/// evidence.
pub(crate) fn short_plaintext(text: &str) -> CheckResult {
    CheckResult {
        is_identified: true,
        text: text.to_string(),
        description: "Short word".to_string(),
        ..CheckResult::new(&Checker::<EnglishChecker>::new())
    }
}

/// Letters that the known words of three letters or more in a [convincing](is_convincing)
/// text have between them.
const CONVINCING_LETTERS: usize = 6;

/// The share of a [convincing](is_convincing) sentence without spaces that known words of
/// three letters or more cover. Of the benchmark's plaintexts without their spaces 86%
/// reach it. With the shorter words, which fit in anywhere, random letters do too.
const CONVINCING_COVERAGE: f64 = 0.75;

/// Whether `text` has so much English in it that chance is no explanation, though many
/// readings of the input were tried: at least 60% of its words are known, and those of
/// three letters or more have [`CONVINCING_LETTERS`] letters or more between them.
///
/// The English checker accepts more than that, such as `K\u{1ef2}`, `tend` or `NNOONNONON`.
/// The search asks this of answers behind several ciphers (see
/// [`crate::decoders::freedom`]), which find such text in most inputs without a plaintext.
pub(crate) fn is_convincing(text: &str) -> bool {
    let normalised = normalise_string(text);
    let (mut words, mut known, mut letters) = (0, 0, 0);
    for word in normalised.split(' ') {
        words += 1;
        let is_sentence = || {
            word.len() >= SPACELESS_MIN_LETTERS
                && word.bytes().all(|b| b.is_ascii_lowercase())
                && word_coverage(word, 3) >= CONVINCING_COVERAGE
        };
        if is_known_word(word) || is_sentence() {
            known += 1;
            let length = word.chars().count();
            if length >= 3 {
                letters += length;
            }
        }
    }
    known * 10 >= words * 6 && letters >= CONVINCING_LETTERS
}

/// The share of `text`'s letters that are in known words of three letters or more, from 0 to 1.
/// Text without spaces is split into words.
pub(crate) fn known_share(text: &str) -> f64 {
    let (mut known, mut all) = (0.0, 0.0);
    for word in normalise_string(text).split(' ') {
        let letters = word.chars().count() as f64;
        all += letters;
        known += if is_known_word(word) {
            letters
        } else if word.bytes().all(|b| b.is_ascii_lowercase()) {
            letters * word_coverage(word, 3)
        } else {
            0.0
        };
    }
    if all == 0.0 {
        0.0
    } else {
        known / all
    }
}

/// The largest share of `letters` (lower case ASCII letters) that a split into English
/// words of `min_length` letters or more and leftover letters can put inside words: 1.0 for
/// `meetmeatnoon`.
fn word_coverage(letters: &str, min_length: usize) -> f64 {
    if letters.is_empty() {
        return 0.0;
    }
    // uncovered[i]: fewest letters of letters[..i] left outside words
    let mut uncovered = vec![usize::MAX; letters.len() + 1];
    uncovered[0] = 0;
    for start in 0..letters.len() {
        let here = uncovered[start];
        if here == usize::MAX {
            continue;
        }
        uncovered[start + 1] = uncovered[start + 1].min(here + 1);
        for end in start + min_length..=(start + 9).min(letters.len()) {
            if uncovered[end] > here && is_known_word(&letters[start..end]) {
                uncovered[end] = here;
            }
        }
    }
    1.0 - uncovered[letters.len()] as f64 / letters.len() as f64
}

/// Whether `word`, in any case, is in gibberish-or-not's English word list. Its own `is_word`
/// looks in the list of every language compiled in, where `maet` and `dias` are words too.
pub(crate) fn is_word(word: &str) -> bool {
    BUILT_IN.english.word_language(word).is_some()
}

/// Whether `letters` (lower case ASCII letters) is a run of English words, such as
/// `meetmeatnoon`.
fn splits_into_words(letters: &str) -> bool {
    // reachable[i]: letters[..i] splits into words
    let mut reachable = vec![false; letters.len() + 1];
    reachable[0] = true;
    for start in 0..letters.len() {
        if !reachable[start] {
            continue;
        }
        // Words of up to 9 letters, as in `word_coverage`
        for end in start + 1..=(start + 9).min(letters.len()) {
            if !reachable[end] && is_known_word(&letters[start..end]) {
                reachable[end] = true;
            }
        }
    }
    reachable[letters.len()]
}

/// How many of a text's words are English words, as far as [`known_words`] needs to know.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Known {
    /// More than 80%
    Mostly,
    /// At least the floor, but not more than 80%
    Enough,
    /// Some, but fewer than the floor
    Few,
    /// None at all
    None,
}

/// How many of `words` (lower case) are English words: more than 80%, at least `floor`
/// (a share), fewer, or none. Stops looking words up as soon as the answer is clear:
/// every lookup is a dictionary search, and long texts have many words.
fn known_words(words: &[&str], floor: f64) -> Known {
    let n = words.len();
    let need = (floor * n as f64).ceil() as usize;
    let (mut known, mut unknown) = (0usize, 0usize);
    for (i, word) in words.iter().enumerate() {
        if is_known_word(word) {
            known += 1;
        } else {
            unknown += 1;
        }
        // known > 80% of words <=> unknown < 20% of words
        if unknown * 5 >= n {
            let left = n - i - 1;
            if known >= need.max(1) {
                return Known::Enough;
            }
            // Without a known word yet, keep looking: none at all is a stronger answer
            if known > 0 && known + left < need {
                return Known::Few;
            }
        }
    }
    match (known, unknown) {
        (0, _) => Known::None,
        (_, unknown) if unknown * 5 < n => Known::Mostly,
        (known, _) if known >= need => Known::Enough,
        _ => Known::Few,
    }
}

/// Whether `word` (lower case, letters and apostrophes) is an English word: one of the
/// common one to three letter words (`a`, `is`, `me`, `i'm`), a word in
/// gibberish-or-not's English word list, or a long word that reads like English (see
/// [`is_long_word`]).
pub(crate) fn is_known_word(word: &str) -> bool {
    if !word.chars().all(|c| c.is_alphabetic() || c == '\'') {
        return false;
    }
    match word.chars().count() {
        0 => false,
        // gibberish-or-not's list has many more short "words": 246 of the 676 strings of
        // two letters (`bk`, `cx`), which wrong keys make all the time
        1..=3 => is_short_word(word),
        4..=9 => is_dictionary_word(word),
        _ => is_word(word) || is_long_word(word),
    }
}

/// Whether `word`, 10 letters or more, reads as English though gibberish-or-not's word list
/// doesn't have it (`decompresses`): it splits into words (`understanding`, `throughout`)
/// or its quadgrams are very English (`congratulations`). Wrong keys make long strings of
/// English letters (`otstontnottr`, `hegifidded`) that a looser score let through.
fn is_long_word(word: &str) -> bool {
    quadgram_score(word).is_some_and(|score| {
        (score >= LONG_WORD_MIN_SCORE && has_varied_letters(word))
            || (score >= LONG_WORD_SPLIT_MIN_SCORE
                && word.bytes().all(|b| b.is_ascii_lowercase())
                && splits_into_words(word))
    })
}

/// Words of 10 or more letters that don't split into words must score at least this. Of
/// the long words in the benchmark's plaintext 93% split or reach it (`photography`
/// doesn't), of those in its near misses 6%.
const LONG_WORD_MIN_SCORE: f64 = -4.6;

/// Whether a word has as many different letters as words of its length do: at least 45%
/// up to 16 letters. Wrong keys on digit strings use a handful of letters
/// (`otstontnottr`); `mississippi` is a rare word that doesn't pass.
fn has_varied_letters(word: &str) -> bool {
    let letters = word.chars().count();
    if letters > 16 {
        return true;
    }
    let mut seen = [false; 128];
    let mut distinct = 0usize;
    for b in word.bytes().filter(u8::is_ascii) {
        if !seen[usize::from(b)] {
            seen[usize::from(b)] = true;
            distinct += 1;
        }
    }
    distinct * 20 >= letters * 9
}

/// Long words scoring below this aren't split into words at all: splitting costs a
/// dictionary lookup per letter and word length, and nothing that low is English.
const LONG_WORD_SPLIT_MIN_SCORE: f64 = -5.6;

/// Whether `word` (lower case), 4 to 9 bytes long, is in gibberish-or-not's English word
/// list. gibberish-or-not 5's dictionary only answered for those lengths; the limit stays
/// for [`is_single_word`], because single words of other lengths ended searches of inputs
/// with no plaintext (measured with gibberish-or-not 6: 256 and 259 of the benchmark's 296
/// end-to-end searches right without the limit, 270 and 272 with it;
/// `docs/plaintext-detection.md`).
fn is_dictionary_word(word: &str) -> bool {
    (4..10).contains(&word.len()) && is_word(word)
}

/// Strings look funny, they might have commas, be uppercase etc
/// This normalises the string so English checker can work on it
/// In particular it:
/// * lowercases the string,
/// * turns punctuation into spaces, so `Hello,world!How` is three words and not
///   `helloworldhow`, except for apostrophes inside a word (`don't`, `o'clock`), which
///   the dictionary spells with them,
/// * and collapses runs of whitespace into one space, trimming both ends.
fn normalise_string(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut normalised = String::with_capacity(input.len());
    for (i, &c) in chars.iter().enumerate() {
        let in_word_apostrophe = c == '\''
            && i > 0
            && chars[i - 1].is_alphabetic()
            && chars.get(i + 1).is_some_and(|next| next.is_alphabetic());
        let c = if (c.is_ascii_punctuation() && !in_word_apostrophe) || c.is_whitespace() {
            ' '
        } else {
            c.to_ascii_lowercase()
        };
        // No leading space and no runs of spaces
        if c != ' ' || (!normalised.is_empty() && !normalised.ends_with(' ')) {
            normalised.push(c);
        }
    }
    if normalised.ends_with(' ') {
        normalised.pop();
    }
    normalised
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkers::{
        checker_type::{Check, Checker},
        english::EnglishChecker,
    };
    // Import Sensitivity directly
    use gibberish_or_not::Sensitivity;

    fn english(text: &str, sensitivity: Sensitivity) -> bool {
        Checker::<EnglishChecker>::new()
            .with_sensitivity(sensitivity)
            .check(text)
            .is_identified
    }

    #[test]
    fn test_check_basic() {
        let checker = Checker::<EnglishChecker>::new();
        assert!(checker.check("preinterview").is_identified);
    }

    #[test]
    fn test_check_basic2() {
        let checker = Checker::<EnglishChecker>::new();
        assert!(checker.check("exuberant").is_identified);
    }

    #[test]
    fn test_check_multiple_words() {
        let checker = Checker::<EnglishChecker>::new();
        assert!(
            checker
                .check("this is a valid english sentence")
                .is_identified
        );
    }

    #[test]
    fn test_check_non_dictionary_word() {
        let checker = Checker::<EnglishChecker>::new();
        assert!(
            !checker
                .check("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaBabyShark")
                .is_identified
        );
    }

    #[test]
    fn test_check_multiple_words2() {
        let checker = Checker::<EnglishChecker>::new();
        assert!(checker.check("preinterview hello dog").is_identified);
    }
    #[test]
    fn test_check_normalise_string_works_with_lowercasing() {
        let x = normalise_string("Hello Dear");
        assert_eq!(x, "hello dear")
    }
    #[test]
    fn test_check_normalise_string_works_with_puncuation() {
        let x = normalise_string("Hello, Dear");
        assert_eq!(x, "hello dear")
    }
    #[test]
    fn test_check_normalise_string_works_with_messy_puncuation() {
        // Punctuation separates words instead of being deleted
        let x = normalise_string(".He/ll?O, Dea!r");
        assert_eq!(x, "he ll o dea r")
    }

    #[test]
    fn normalise_string_keeps_apostrophes_inside_words() {
        assert_eq!(normalise_string("Don't stop!"), "don't stop");
        assert_eq!(
            normalise_string("Rock'n'roll isn't dead"),
            "rock'n'roll isn't dead"
        );
        assert_eq!(
            normalise_string("Item #42: 'fragile' - handle"),
            "item 42 fragile handle"
        );
        assert_eq!(
            normalise_string("Hello,world!How are\tyou?"),
            "hello world how are you"
        );
        assert_eq!(normalise_string("  ?!  "), "");
    }

    #[test]
    fn test_checker_works_with_puncuation_and_lowercase() {
        // Punctuation separates words (it used to be deleted, which made
        // `Prei?nterview He!llo` read as `preinterview hello`)
        let checker = Checker::<EnglishChecker>::new();
        assert!(checker.check("Preinterview? Hello, Dog!").is_identified);
    }

    #[test]
    fn test_check_result_has_the_original_text() {
        // The text is normalised for detection only. Returning the normalised copy made the
        // human checker ask about "hello world" when the candidate was "Hello, World!".
        let checker = Checker::<EnglishChecker>::new();
        let result = checker.check("Hello, World!");
        assert!(result.is_identified);
        assert_eq!(result.text, "Hello, World!");
    }

    #[test]
    fn test_check_fail_single_puncuation_char() {
        let checker = Checker::<EnglishChecker>::new();
        assert!(!checker.check("#").is_identified);
        assert!(!checker.check("").is_identified);
    }

    #[test]
    fn short_phrases_with_one_and_two_letter_words() {
        // gibberish-or-not's dictionary has no words shorter than three letters, and
        // text under 10 characters had to be a single dictionary word
        for phrase in [
            "call me",
            "hi there",
            "is it in the box",
            "meet me at noon",
            "I'm here",
        ] {
            assert!(english(phrase, Sensitivity::Low), "{phrase}");
        }
        // One word must still be a real word of four or more letters, and a few one and
        // two letter words aren't enough
        for not_english in [
            "yes",
            "an",
            "xq zv",
            "BYFFIQILFX",
            "I A",
            "a i a i",
            "is it",
        ] {
            assert!(!english(not_english, Sensitivity::Medium), "{not_english}");
        }
    }

    #[test]
    fn punctuation_separates_words() {
        assert!(english("Wait... what?!", Sensitivity::Low));
        assert!(english("Hello,world!How are you?", Sensitivity::Low));
        assert!(english("Don't stop believing!", Sensitivity::Low));
    }

    #[test]
    fn spaceless_text_is_decided_by_gibberish_or_not() {
        for text in [
            "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG",
            "WEAREDISCOVEREDFLEEATONCE",
            "HELLOWORLD",
            "attackatdawn",
        ] {
            assert!(english(text, Sensitivity::Low), "{text}");
        }
        for junk in [
            "WKHTXLFNEURZQIRAMXPSVRYHUWKHODCBGRJ", // Caesar +3
            "WECRLTEERDSOEEFEAOCAIVDEN",           // railfence, 3 rails
            "BYFFIQILFX",                          // a wrong Caesar shift of HELLOWORLD
            "TISUYYOQVTHERBMEITHAATNMONOERETOHTH",
            // Wrong railfence keys: English letters and quadgrams, but no words
            "HWORLDELLO",
            "KATWANTATCAD",
            "MORGINGOOND",
        ] {
            assert!(!english(junk, Sensitivity::Medium), "{junk}");
        }
    }

    #[test]
    fn short_spaceless_text() {
        assert!(english("EXPERIENCE", Sensitivity::Low));
        assert!(english("MEETMEATNOON", Sensitivity::Low));
        assert!(
            !english("ECNOTAEELFDEREVOCSIDERAEW", Sensitivity::Low),
            "reversed"
        );
    }

    #[test]
    fn words_run_together_are_english() {
        for text in [
            "youcrackedme",
            "goodjob",
            "ilikecats",
            "SolveMe",
            "youhave",
            "YOUWIN",
            "youwin!",
        ] {
            assert!(english(text, Sensitivity::Low), "{text}");
            assert!(english(text, Sensitivity::Medium), "{text}");
        }
        // Too little evidence for a cipher with many keys, but enough for an encoding
        for text in ["crackme", "decodeme", "dontpanic", "tooeasy"] {
            assert!(!english(text, Sensitivity::Low), "{text}");
            assert!(english(text, Sensitivity::Medium), "{text}");
        }
        for junk in [
            "",
            "tobe",   // too short
            "soexpq", // a letter left over
            // Random letters and patterns that split into words
            "monkam",
            "ongrog",
            "ourourour",
            "athathathathath",
            "thethethethe",
            "andanda",
            // Caesar +9 and backwards
            "pfltirtbvudv",
            "emdekcarcuoy",
        ] {
            for sensitivity in [Sensitivity::Low, Sensitivity::Medium, Sensitivity::High] {
                assert!(!english(junk, sensitivity), "{junk}");
            }
        }
        // Only ASCII letters are looked at
        for text in ["cr\u{e4}ckme", "crack me", "crackme1", "\u{1F600}\u{1F600}"] {
            assert!(!is_run_of_words(text, Sensitivity::High), "{text}");
        }
        // Repeated words are a pattern, however long
        for text in ["meetmeatnoon".repeat(500), "zq".repeat(5000)] {
            assert!(!is_run_of_words(&text, Sensitivity::High));
        }
    }

    #[test]
    fn spaceless_decoder_junk_with_digits_is_not_english() {
        // Vigenere and Reverse outputs on base64 input that used to be accepted
        for junk in [
            "ThI2THAtThE2THe0",
            "==FRiERthI2N",
            "nthaNANHfilES020ERUErI0ntt1=hHHe",
            "ToEterNth2EtkoLhALNhE2NheHIoNAE1NGDttHriNHmeSR==",
            "==EatIThiThowXmEwfINoNos",
        ] {
            assert!(!english(junk, Sensitivity::Medium), "{junk}");
        }
        // A single word with punctuation is still a word
        assert!(english("Hello!", Sensitivity::Low));
    }

    #[test]
    fn spaced_text_far_from_english_is_not_english() {
        // Accepted by gibberish-or-not at Medium; a wrong Caesar shift and a Reverse ->
        // Caesar output from the #1031 end-to-end cases
        for junk in [
            "Max mkxtlnkx bl unkbxw ngwxk max hew htd mkxx gxtk max kboxk",
            "gjebrd him yd ufoit him rcho xetw lto fop xhv ufwnw gfbrwe tb etxttetw faT",
            // No English word in it at all
            "Boa rsnerW f  gahfnmemuftirenon h",
        ] {
            assert!(!english(junk, Sensitivity::Medium), "{junk}");
        }
        // Other languages are not English either, but are far enough from junk to pass
        // where gibberish-or-not accepts them
        assert!(english(
            "Je ne sais pas ce que tu veux dire",
            Sensitivity::Medium
        ));
    }

    #[test]
    fn has_mostly_words_counts_known_words() {
        // Wrong-key Vigenère outputs from the #1031 harness
        assert!(!has_mostly_words(
            "She sehls sea ohells xy the saa shora every oummer iorninc",
            0.7
        ));
        assert!(!has_mostly_words(
            "Attask the nerth gaje at damn and held the rridge kntil neon",
            0.7
        ));
        assert!(has_mostly_words(
            "She sells sea shells by the sea shore every summer morning",
            0.7
        ));
        // 11 of 15 words: a near miss from the search
        assert!(!has_mostly_words(
            "1HE TREASURE IS BURIED UNDER THE OLD OAK TREE NEAR THE RIVER [W MPG [OZEQF",
            0.75
        ));
        // Without spaces, the share of letters inside words counts
        assert!(has_mostly_words("THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG", 0.7));
        assert!(!has_mostly_words("theththttrictirm", 0.7));
        assert!(!has_mostly_words("QTHEDTHINTHEHYTHRYATATHV", 0.7));
        assert!(
            has_mostly_words("picoCTF{b4s3_64_1s_fun}", 0.7),
            "not mostly letters"
        );
        assert!((word_coverage("meetmeatnoon", 1) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn convincing_text_has_known_words() {
        for text in [
            "hello world",
            "attack at dawn",
            "darling of my",
            "He repeated what he had already said.",
            "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG",
            "meetmeattheoldlighthouseaftermidnight",
        ] {
            assert!(is_convincing(text), "{text}");
        }
        // Answers of the search to random text, Morse code, digits and shuffled words
        for junk in [
            "",
            "K\u{1ef2}",
            "tend",
            "OONNOONOOOOOOOOONNONNONNNNNOONOOONNNNOONNNNNNOONONNNNOOOONOON",
            "A A AASA A AS A A AS A A A SA SHA",
            "GUNWANCHEGOSOURACEWNWISH",
            "net i shtrhtprsutr teri oct oe oaekfaheshebre ade reue",
            "4492837777 a lory we",
        ] {
            assert!(!is_convincing(junk), "{junk}");
        }
    }

    /// gibberish-or-not's English pack under another language's code: a stand-in for a
    /// language pack, while gibberish-or-not ships English only.
    fn relabelled_english_pack(code: &[u8; 2]) -> gibberish_or_not::Pack {
        // `packs` isn't a stable API of gibberish-or-not; it's only used to get the
        // English pack's bytes here
        let english = Detector::new().languages(&[Lang::En]);
        let mut blob = english.packs()[0].to_bytes();
        // The container is `GONP`, the model's length and the model, whose header is
        // `GONM`, a version and the language code
        assert_eq!(&blob[8..12], b"GONM");
        blob[14..16].copy_from_slice(code);
        gibberish_or_not::Pack::from_bytes(&blob).unwrap()
    }

    #[test]
    fn other_languages_are_reported() {
        let detector = Detector::empty()
            .with_pack(relabelled_english_pack(b"fr"))
            .sensitivity(Sensitivity::High);
        assert_eq!(detector.enabled().collect::<Vec<_>>(), [Lang::Fr]);
        let french = |text: &str| language(&detector, text, Sensitivity::Medium);
        // What gibberish-or-not decides is labelled with its language
        assert_eq!(
            identify_with(
                "Ciphey decompresses lzma files too",
                Sensitivity::Medium,
                |_, text| french(text)
            ),
            Some(Lang::Fr)
        );
        // Text the English rules reject (two words that aren't both words) is still the
        // other language's if its pack takes it
        assert_eq!(
            identify_with("Ciphey rocks", Sensitivity::Medium, |_, _| None),
            None
        );
        assert_eq!(
            identify_with("Ciphey rocks", Sensitivity::Medium, |packs, text| {
                (packs == Packs::Others).then(|| french(text)).flatten()
            }),
            Some(Lang::Fr)
        );
        // Without other languages, what the English rules reject stays rejected
        assert_eq!(
            identify_with(
                "rood eht nepo ,edistuo m'i",
                Sensitivity::Medium,
                |packs, text| (packs != Packs::Others).then(|| french(text)).flatten()
            ),
            None
        );
        // What the English rules accept on their own is English
        assert_eq!(
            identify_with("hello there general", Sensitivity::Low, |_, text| french(
                text
            )),
            Some(Lang::En)
        );
        assert_eq!(words_in(Lang::Fr), "Words (French)");
        assert_eq!(words_in(Lang::En), "Words");
        let english = Checker::<EnglishChecker>::new().check("hello there general");
        assert_eq!(english.description, "Words");
    }

    /// The plaintexts of the `language` cases in benches/data/e2e/corpus-v1.tsv.
    #[test]
    fn the_packs_know_their_languages() {
        for (language, text) in [
            (
                Lang::De,
                "Das Wetter ist heute schön, deshalb gehen wir in den Park.",
            ),
            (Lang::De, "Wir treffen uns morgen um acht Uhr am Bahnhof."),
            (
                Lang::Fr,
                "Nous allons au marché pour acheter des fruits et du pain.",
            ),
            (
                Lang::Fr,
                "Le petit chat dort sur le canapé depuis ce matin.",
            ),
            (Lang::Es, "La biblioteca cierra a las ocho de la noche."),
            (Lang::Es, "Mañana vamos a la playa con nuestros amigos."),
            (Lang::It, "Il treno per Roma parte alle nove e mezza."),
            (Lang::It, "Questa sera andiamo a cena da mia nonna."),
            (Lang::Pt, "Amanhã vou visitar os meus avós no campo."),
            (Lang::Pt, "O comboio para Lisboa sai às nove horas."),
            (Lang::Nl, "De winkel op de hoek verkoopt heerlijk brood."),
            (Lang::Nl, "Morgen gaan we met de fiets naar het strand."),
            (Lang::Pl, "Mój brat lubi czytać książki o historii."),
            (Lang::Pl, "Jutro rano jedziemy pociągiem do Krakowa."),
            (Lang::Tr, "Bu akşam arkadaşlarımla sinemaya gideceğim."),
            (Lang::Tr, "Yarın sabah erkenden işe gitmem gerekiyor."),
            (Lang::Ru, "Моя сестра любит читать книги по вечерам."),
            (Lang::Ru, "Завтра утром мы поедем на поезде в Москву."),
            (Lang::Zh, "今天天气很好，我们去公园散步吧。"),
            (Lang::Zh, "我们明天早上八点在火车站见面。"),
            (
                Lang::Ja,
                "この本はとても面白いので、毎晩少しずつ読んでいます。",
            ),
            (Lang::Ja, "明日の朝、駅で友達に会います。"),
            (Lang::Ko, "오늘은 날씨가 좋아서 공원에 산책하러 갑니다."),
            (Lang::Ko, "내일 아침에 기차역에서 친구를 만날 거예요."),
        ] {
            if detectors().others.enabled().any(|other| other == language) {
                assert_eq!(
                    identify(text, Sensitivity::Medium),
                    Some(language),
                    "{text}"
                );
            }
        }
    }

    /// The website adds the packs to a module that has English only (`web/README.md`).
    #[cfg(feature = "languages")]
    #[test]
    fn added_packs_are_like_compiled_in_ones() {
        // In another order, which doesn't count
        let file: Vec<u8> = BUILT_IN
            .others
            .packs()
            .iter()
            .rev()
            .flat_map(|pack| {
                let pack = pack.to_bytes();
                [&(pack.len() as u32).to_le_bytes(), pack.as_slice()].concat()
            })
            .collect();
        let english = Detectors::new(Detector::new().languages(&[Lang::En]));
        assert!(english.is_english_only());
        let added = english.with_packs(read_packs(&file).unwrap());
        assert!(added.all.enabled().eq(BUILT_IN.all.enabled()));
        for text in [
            "Morgen gaan we met de fiets naar het strand.",
            "Amanhã vou visitar os meus avós no campo.",
            "gentil de m'inviter",
            "computer",
            "Завтра утром мы поедем на поезде в Москву.",
            "明日の朝、駅で友達に会います。",
            "hello there general",
            "Wkh txlfn eurzq ira",
        ] {
            assert_eq!(added.all.detect(text), BUILT_IN.all.detect(text), "{text}");
        }

        let cut = &file[..file.len() - 1];
        for damaged in [
            cut,
            &file[1..],
            b"",
            b"\x01",
            b"<!doctype html><title>Log in",
        ] {
            assert!(read_packs(damaged).is_err());
        }
    }

    #[test]
    fn junk_is_not_another_language() {
        let plausible = |text| is_plausible_in_another_language(text, Sensitivity::Medium);
        for text in [
            "Hallo Welt",
            "Dzień dobry",
            "Questa sera andiamo a cena da mia nonna.",
            "questaseraandiamoacenadamianonna",
            "Завтра утром мы поедем на поезде в Москву.",
            "明日の朝、駅で友達に会います。",
            "여보세요",
        ] {
            assert!(plausible(text), "{text}");
        }
        for text in [
            // Too short
            "",
            "E EEN",
            "otra",
            "si sus",
            "日本",
            // Repetitions, and few different letters
            "lezepnmalezepnmalezepnmalezepnmalez",
            "nneeneenenneeneneneenn",
            "aimalamillalalliiaimlllaliilmamalimmmiialiilim",
            "METEM'MEO",
            "EI O E T E TEAI E A T T",
            // Encodings
            "hello.xn--mller-kva.example.com",
            "h\u{34c}e\u{32c}l\u{32b}l\u{36c}o\u{36a} \u{32e}w\u{34e}o\u{359}r\u{342}l\u{327}d\u{353}",
            "公正爱国公正平等公正友善公正公正友善公正公正诚信平等文明富强法治法治公正诚信平等法治文明公正诚信文明公正自由",
        ] {
            assert!(!plausible(text), "{text}");
        }
        // The ciphers check with Low, and make short words of any text with one of their keys
        for text in ["DVONCAYRIM", "don ieeb der"] {
            assert!(plausible(text), "{text}");
            assert!(
                !is_plausible_in_another_language(text, Sensitivity::Low),
                "{text}"
            );
        }
    }

    #[test]
    fn reversed_text_is_no_language() {
        for text in [
            "How he lived, I know not.",
            "Wir treffen uns morgen um acht Uhr am Bahnhof.",
            "evetevetkesinlikle",
            "Завтра утром мы поедем на поезде в Москву.",
        ] {
            let backwards: String = text.chars().rev().collect();
            let packs = |text: &str| ask_packs(Packs::All, text, Sensitivity::Medium);
            assert_eq!(packs(&backwards), None, "{backwards}");
            if packs(text).is_none() {
                assert!(detectors().is_english_only(), "{text}");
            }
        }
    }

    #[test]
    fn words_are_looked_up_in_english_only() {
        for word in ["team", "Said", "RESTAURANT"] {
            assert!(is_word(word), "{word}");
        }
        // Dutch, Spanish and German
        for word in ["maet", "dias", "wenk", "bahnhof"] {
            assert!(!is_word(word), "{word}");
        }
        // English written backwards
        for text in ["dias eh", "maet"] {
            assert!(!english(text, Sensitivity::Medium), "{text}");
        }
        for word in ["restaurant", "question", "envelope"] {
            assert_eq!(
                identify(word, Sensitivity::Medium),
                Some(Lang::En),
                "{word}"
            );
        }
    }

    #[test]
    fn every_language_reaches_its_pack() {
        let ask = |text, sensitivity| {
            identify_with(text, sensitivity, |packs, _| {
                (packs == Packs::Others).then_some(Lang::Pl)
            })
        };
        for text in [
            // The quadgram score of these is under -7.5, like that of a wrong Caesar shift
            "Przepraszam, gdzie jest dworzec?",
            "PRZEPRASZAMGDZIEJESTDWORZEC",
            "Köpeğim bütün gün uyuyor.",
            "Hij zegt dat zij zich vergist.",
            // One word, two words, no English word
            "Dziękuję",
            "Dzień dobry",
            "Завтра утром мы поедем на поезде в Москву.",
            "我们明天早上八点在火车站见面。",
            "明日の朝、駅で友達に会います。",
            "내일 아침에 기차역에서 친구를 만날 거예요.",
        ] {
            for sensitivity in [Sensitivity::Low, Sensitivity::Medium, Sensitivity::High] {
                assert_eq!(ask(text, sensitivity), Some(Lang::Pl), "{text}");
            }
        }
        // Decoder output is rejected in every language
        for text in ["dzień\u{17}dobry", "hHeREoUtHo", "[dzień dobry"] {
            assert_eq!(ask(text, Sensitivity::High), None, "{text:?}");
        }
    }

    #[test]
    fn another_languages_pack_does_not_reject_english() {
        // Together the packs reject all of these; the English one takes them all
        let ask = |text| {
            identify_with(text, Sensitivity::Medium, |packs, _| {
                (packs == Packs::English).then_some(Lang::En)
            })
        };
        // Six of nine words are English
        assert_eq!(
            ask("Zoë and Björn met at the Straße café in München."),
            Some(Lang::En)
        );
        // Under half, so it's for the other languages' packs
        assert_eq!(
            ask("Das Wetter ist heute schön, deshalb gehen wir in den Park."),
            None
        );
    }

    #[test]
    fn test_default_sensitivity_is_medium() {
        let checker = Checker::<EnglishChecker>::new();
        assert!(matches!(checker.get_sensitivity(), Sensitivity::Medium));
    }

    #[test]
    fn test_with_sensitivity_changes_sensitivity() {
        let checker = Checker::<EnglishChecker>::new().with_sensitivity(Sensitivity::Low);
        assert!(matches!(checker.get_sensitivity(), Sensitivity::Low));

        let checker = Checker::<EnglishChecker>::new().with_sensitivity(Sensitivity::High);
        assert!(matches!(checker.get_sensitivity(), Sensitivity::High));
    }

    #[test]
    fn test_sensitivity_affects_gibberish_detection() {
        // A Vigenère decryption with one key letter wrong: most of its words are words.
        // High, the most lenient sensitivity, still takes it.
        let text = "can you pibk up some mhlk on the wzy back";
        assert!(!english(text, Sensitivity::Low));
        assert!(!english(text, Sensitivity::Medium));
        assert!(english(text, Sensitivity::High));
        // Junk with one English word in it is rejected at every sensitivity
        let junk = "Rcl maocr otmwi lit dnoen oehc 13 iron seah.";
        for sensitivity in [Sensitivity::Low, Sensitivity::Medium, Sensitivity::High] {
            assert!(!english(junk, sensitivity), "{sensitivity:?}");
        }
    }

    #[test]
    fn decoder_case_is_not_english() {
        // Caesar, Vigenère and the like keep the case of mixed-case input
        for junk in [
            "hHeREoUtHo",
            "baLL^^",
            "NoNeININ",
            "EnDTHEMEtALtInv",
            "doRa-(mE",
            "uoY era",
        ] {
            assert!(!english(junk, Sensitivity::Medium), "{junk}");
        }
        for text in [
            "GitHub is down again",
            "my iPhone died",
            "McDonald's is open late",
            "Use HTTPS URLs for the API",
            "TheQuickBrownFox",
        ] {
            assert!(english(text, Sensitivity::Medium), "{text}");
        }
    }

    #[test]
    fn symbol_junk_is_not_english() {
        for junk in [
            "!%TOO(NO",
            "%{DINe}.",
            "9=inn@on",
            "SO[\\OTSTONTNOTTR",
            "[bede 'cab'  'ea",
        ] {
            assert!(!english(junk, Sensitivity::Medium), "{junk}");
        }
        for text in [
            "The cost is $5.99 - a bargain!",
            "Item #42: 'fragile' - handle with care.",
            "Hello,world!How are you?",
            "meet at 221 Baker Street at 7",
        ] {
            assert!(english(text, Sensitivity::Medium), "{text}");
        }
    }

    #[test]
    fn most_words_must_be_words() {
        // Reversed text, wrong railfence keys and partly decrypted Vigenère
        for junk in [
            "terces pot",
            "peg knioge",
            ".gnidoced peek ,resolc gnitteg era uoY",
            "where zre you? ve're wahting ottside",
            "so otstontnottr",
            "_hegifidded  if ",
        ] {
            assert!(!english(junk, Sensitivity::Medium), "{junk}");
        }
        for text in [
            "Sherlock Holmes",
            "hello world",
            "Congratulations on the new job!!",
            "understanding cryptography takes time",
        ] {
            assert!(english(text, Sensitivity::Medium), "{text}");
        }
    }

    #[test]
    fn single_words_need_five_letters_at_low() {
        // Low is what Caesar, ROT47, railfence and Vigenère check with
        assert!(!english("SHAG", Sensitivity::Low));
        assert!(english("SHAG", Sensitivity::Medium));
        assert!(english("attack", Sensitivity::Low));
        assert!(english("Hello!", Sensitivity::Low));
    }

    #[test]
    fn control_characters_are_not_writing() {
        // A wrong Base100 decoding of `hello world`
        for sensitivity in [Sensitivity::Low, Sensitivity::Medium, Sensitivity::High] {
            assert!(!english("hello\u{17}world", sensitivity));
            assert!(english("hello world", sensitivity));
            assert!(english("hello\tworld, how are\r\nyou?", sensitivity));
        }
    }

    #[test]
    fn nato_code_words_are_not_english() {
        // They are words, but the text is `hello world` to decode
        for text in [
            "Hotel-Echo-Lima-Lima-Oscar Whiskey-Oscar-Romeo-Lima-Delta",
            "Hotel Echo Lima Lima Oscar  Whiskey Oscar Romeo Lima Delta",
            "Hotel/Echo/Lima/Lima/Oscar  Whiskey/Oscar/Romeo/Lima/Delta",
        ] {
            assert!(!english(text, Sensitivity::Medium), "{text}");
        }
        // Words that only spell digits are left to the other rules
        assert!(english("one two three four", Sensitivity::Medium));
    }

    #[test]
    fn pig_latin_is_not_english() {
        for text in [
            // Written by dCode, which leaves words of two letters alone
            "It is a amily-fay adition-tray",
            "Atthay ouldway ebay ethay eatestgray isfortunemay ofway allway",
        ] {
            assert!(!english(text, Sensitivity::Medium), "{text}");
        }
        assert!(english("okay, today is my birthday", Sensitivity::Medium));
    }

    #[test]
    fn an_xxencoded_file_is_not_english() {
        // `Sphinx of black quartz, judge my vow.` to decode
        let file = "begin 644 message.txt\n\
                    ZIr-cOKts64xa647gMKBf653pML7oSWkUObJYNqIUPLYURaxr9U++\n+\nend\n";
        assert!(!english(file, Sensitivity::High));
        // Without the mode it isn't a file, but a secret between words
        assert!(english(&file.replace(" 644 ", " "), Sensitivity::Low));
    }

    #[test]
    fn flags_and_secrets_inside_english_are_skipped() {
        for text in [
            "Well done!\n\nFlag: IW{N0_0ne_can_st0p_y0u}\n",
            "Welcome to HSCTF! This is your flag: hsctf{w0w_th1s_1s_my_f1rst_crypt0_chall3ng3?}",
            "The password is IFukwKGsFW8MOq3IRFqrxE1hxTNEbUPR\n",
            "the md5 hash is 5f4dcc3b5aa765d61d8327deb882cf99",
        ] {
            assert!(english(text, Sensitivity::Low), "{text:?}");
        }
        // Not on their own, and a secret needs two other words
        for text in [
            "IFukwKGsFW8MOq3IRFqrxE1hxTNEbUPR",
            "password IFukwKGsFW8MOq3IRFqrxE1hxTNEbUPR",
            "IW{N0_0ne_can_st0p_y0u}",
        ] {
            assert!(!english(text, Sensitivity::Medium), "{text:?}");
        }
        assert!(is_secret("IFukwKGsFW8MOq3IRFqrxE1hxTNEbUPR"));
        assert!(!is_secret("understandingly"));
        assert!(!is_secret("SGVsbG8gV29ybGQ"), "no digits");
        assert!(!is_secret("2024-10-28"), "too short");
    }

    #[test]
    fn snake_case_words_are_english() {
        // A CTF flag's contents, without the flag around them
        assert!(english("beware_the_ides_of_march", Sensitivity::Low));
        assert!(english("this_is_the_flag", Sensitivity::Low));
        assert!(!english("tuoroughth_ksl_qpw", Sensitivity::Low));
    }

    #[test]
    fn words_in_alternating_case_run_together_are_english() {
        // JerseyCTF III "jack-and-jill": the Hill decryption keeps the ciphertext's case
        assert!(english("hiTHEREwelcomeTOlinearALGEBRAZ", Sensitivity::Low));
        assert!(has_alternating_word_case(b"hiTHEREwelcomeTOlinearALGEBRAZ"));
        // Caesar of Base64 changes case every letter or two
        assert!(!has_alternating_word_case(b"hHeREoUtHoTHEreWASaLLoNe"));
        assert!(!english("hHeREoUtHoTHEreWASaLLoNe", Sensitivity::High));
        // Too short to tell
        assert!(!has_alternating_word_case(b"heLLOthere"));
    }

    #[test]
    fn spaceless_text_with_non_ascii_letters_is_not_scored() {
        // ROT47 of `0-447è?7:4,` shifts the ASCII and leaves the è
        assert!(!english("HELLOèWORLD", Sensitivity::High));
        assert!(english("HELLOWORLD", Sensitivity::Low));
    }

    #[test]
    fn one_word_labelling_a_long_number_is_not_english() {
        // The number is what's left to decode (Big integer)
        let rsa = "flag = 50937517511040843800057610630687734629648772740622533002167079526478786571835272839786109";
        for sensitivity in [Sensitivity::Low, Sensitivity::Medium, Sensitivity::High] {
            assert!(!english(rsa, sensitivity), "{sensitivity:?}");
        }
        assert!(english("Flag 2024", Sensitivity::Medium));
    }

    #[test]
    fn short_plaintexts_are_common_short_words() {
        for text in [
            "dog", "Run.", "yes", "OK", "Hi!", "go on", "I am", "dog\n", "No, no.", "hi mom",
        ] {
            assert!(is_short_plaintext(text), "{text:?}");
        }
        for text in [
            "", " ", "a", "I", "I a", "xq", "zzz", "dOg", "oK", "d.o.g", "go  on", "no 1", ".ok",
            "ok.....", "word", "the word", "dög",
        ] {
            assert!(!is_short_plaintext(text), "{text:?}");
        }
        // The checker leaves the words alone to the search
        for text in ["dog", "OK", "go on"] {
            assert!(!english(text, Sensitivity::High), "{text:?}");
        }
        assert!(english("hi mom", Sensitivity::Low));
    }
}
