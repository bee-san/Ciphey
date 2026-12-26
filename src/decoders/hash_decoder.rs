//! Identifies hashes, and cracks an unsalted password hash with a wordlist (a dictionary
//! attack).
//!
//! [Name That Hash](https://github.com/bee-san/Name-That-Hash) says which hash types the
//! input can be ([`identify_hash`]). Of those, the ones Ciphey can compute (MD5, NTLM, MD4,
//! SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512) are cracked: every candidate word is hashed
//! until one matches. A match is proof, so the word is returned as plaintext without asking a
//! plaintext checker, unless a regex crib is set: then the word has to match it. The hash
//! types are reported whether or not a word matches, in [`CrackResult::hash_candidates`].
//!
//! 32 hex digits can be an MD5, an NTLM hash (the MD4 of a Windows password in UTF-16LE) or an
//! MD4. Nothing in them says which, so each word is hashed all three ways, and the one that
//! matches is the key.
//!
//! The candidate words are a small built-in list of common passwords, followed by the
//! wordlist the user chose (`--wordlist`,
//! [`Config::wordlist`](crate::config::Config::wordlist)) if there is one. Only the literal
//! word is tried: no rules, case changes or mangling.
//!
//! Hashes are unkeyed, so unlike the ciphers there is nothing to recover but the
//! preimage; a hash whose word isn't in the list can't be cracked here. If the search decoded
//! the hash from something else, the hash itself is the answer then ([`hash_behind_encoding`]).

use crate::checkers::checker_result::CheckResult;
use crate::checkers::checker_type::Checker;
use crate::checkers::{is_blank, CheckerTypes};
use crate::config::get_config;
use data_encoding::{HEXLOWER, HEXLOWER_PERMISSIVE, HEXUPPER};
use gibberish_or_not::Sensitivity;
use log::{debug, trace};
use md4::Md4;
use md5::{Digest, Md5};
use name_that_hash::hash_info::is_popular;
use name_that_hash::hashes::{HashInfo, Hashcat};
use name_that_hash::runner::{compute_hashes_for_api, Args};
use pywhat::Identifier;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};
use std::collections::HashSet;
use std::marker::PhantomData;

use super::crack_results::CrackResult;
use super::interface::Crack;
use super::interface::Decoder;

/// The built-in fallback wordlist, one candidate per line (see the file for the format).
static COMMON_PASSWORDS: &str = include_str!("../storage/common_passwords.txt");

/// The hash cracker. Create one with `Decoder::<HashDecoder>::new()`.
/// ```
/// use ciphey::decoders::hash_decoder::HashDecoder;
/// use ciphey::decoders::interface::{Crack, Decoder};
/// use ciphey::checkers::{athena::Athena, CheckerTypes, checker_type::{Check, Checker}};
///
/// let decoder = Decoder::<HashDecoder>::new();
/// let checker = CheckerTypes::CheckAthena(Checker::<Athena>::new());
///
/// // MD5 of "password"
/// let result = decoder.crack("5f4dcc3b5aa765d61d8327deb882cf99", &checker);
/// assert!(result.success);
/// assert_eq!(result.unencrypted_text.unwrap()[0], "password");
/// assert_eq!(result.key.unwrap(), "MD5");
/// assert_eq!(result.hash_candidates[0].name, "MD5");
///
/// // The NTLM hash of "password"
/// let result = decoder.crack("8846f7eaee8fb117ad06bdd830b7586c", &checker);
/// assert_eq!(result.unencrypted_text.unwrap()[0], "password");
/// assert_eq!(result.key.unwrap(), "NTLM");
/// ```
pub struct HashDecoder;

/// A hash type a text can be, from Name That Hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
#[non_exhaustive]
pub struct HashCandidate {
    /// The hash type's name, such as `MD5` or `bcrypt`.
    pub name: String,
    /// Its hashcat mode (`hashcat -m`), if hashcat has one.
    pub hashcat: Option<u32>,
    /// Its John the Ripper format (`john --format`), if John has one.
    pub john: Option<String>,
    /// What the hash is or where it is used, for the types that need explaining.
    pub description: Option<String>,
    /// Whether it is one of the hash types people meet most often.
    pub popular: bool,
    /// Whether Name That Hash marks it as an extended type: a rarer variant, such as
    /// `md5(md5(md5($pass)))`.
    pub extended: bool,
}

impl From<&HashInfo> for HashCandidate {
    fn from(info: &HashInfo) -> Self {
        HashCandidate {
            name: info.name.to_string(),
            hashcat: match info.hashcat {
                Some(Hashcat::Mode(mode)) => Some(mode),
                // A note that hashcat has no mode for it (yescrypt)
                Some(Hashcat::Text(_)) | None => None,
            },
            john: info.john.map(str::to_string),
            description: info.description.map(str::to_string),
            popular: is_popular(info.name),
            extended: info.extended,
        }
    }
}

/// The name and what cracks it: `MD5 (hashcat mode 0, john format raw-md5)`.
impl std::fmt::Display for HashCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.name)?;
        match (self.hashcat, &self.john) {
            (Some(mode), Some(john)) => write!(f, " (hashcat mode {mode}, john format {john})"),
            (Some(mode), None) => write!(f, " (hashcat mode {mode})"),
            (None, Some(john)) => write!(f, " (john format {john})"),
            (None, None) => Ok(()),
        }
    }
}

/// Every hash type `text` can be, the popular ones first, or none if it doesn't look like a
/// hash. Nothing is cracked: many types share a format (32 hex digits are an MD5, an NTLM
/// or 80 other hashes), so these are possibilities to choose from.
///
/// ```
/// // MD5 of "password"
/// let candidates = ciphey::identify_hash("5f4dcc3b5aa765d61d8327deb882cf99");
/// assert_eq!(candidates[0].name, "MD5");
/// assert_eq!(candidates[0].hashcat, Some(0));
/// assert_eq!(candidates[0].john.as_deref(), Some("raw-md5"));
/// assert!(candidates[0].popular);
/// assert!(candidates.iter().any(|candidate| candidate.name == "NTLM"));
///
/// assert!(ciphey::identify_hash("not a hash").is_empty());
/// ```
pub fn identify_hash(text: &str) -> Vec<HashCandidate> {
    compute_hashes_for_api([text], Args::default())
        .iter()
        .flat_map(|hash| &hash.prototypes)
        .map(HashCandidate::from)
        .collect()
}

/// Cracks `text` for the search: `None` if no word in the lists has this hash. The words come
/// before the hash types here, because hashing the built-in list takes microseconds, but the
/// first lookup of the types compiles regexes for up to 0.3 s, which every text written in hex
/// would have to wait for.
pub(crate) fn crack_listed(text: &str, checker: &CheckerTypes) -> Option<CrackResult> {
    let found = find_word(text)?;
    Some(Decoder::<HashDecoder>::new().report(text, Some(found), checker))
}

/// A hash algorithm the decoder can crack.
#[derive(Clone, Copy)]
enum HashAlgorithm {
    /// MD5
    Md5,
    /// NTLM (the NT hash): MD4 of the word in UTF-16LE
    Ntlm,
    /// MD4
    Md4,
    /// SHA-1
    Sha1,
    /// SHA-224
    Sha224,
    /// SHA-256
    Sha256,
    /// SHA-384
    Sha384,
    /// SHA-512
    Sha512,
}

impl HashAlgorithm {
    /// Every algorithm the decoder can crack.
    const ALL: [Self; 8] = [
        Self::Md5,
        Self::Ntlm,
        Self::Md4,
        Self::Sha1,
        Self::Sha224,
        Self::Sha256,
        Self::Sha384,
        Self::Sha512,
    ];

    /// Name That Hash's name for it, which is also the crack's key, e.g. `"MD5"`.
    fn name(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Ntlm => "NTLM",
            Self::Md4 => "MD4",
            Self::Sha1 => "SHA-1",
            Self::Sha224 => "SHA-224",
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
        }
    }

    /// How many bytes its hashes have.
    fn digest_len(self) -> usize {
        match self {
            Self::Md5 => <Md5 as Digest>::output_size(),
            Self::Ntlm | Self::Md4 => <Md4 as Digest>::output_size(),
            Self::Sha1 => <Sha1 as Digest>::output_size(),
            Self::Sha224 => <Sha224 as Digest>::output_size(),
            Self::Sha256 => <Sha256 as Digest>::output_size(),
            Self::Sha384 => <Sha384 as Digest>::output_size(),
            Self::Sha512 => <Sha512 as Digest>::output_size(),
        }
    }

    /// Whether `target` is the hash of `word`. A wordlist can have millions of words, so this
    /// allocates nothing.
    fn matches(self, word: &str, target: &[u8]) -> bool {
        match self {
            Self::Md5 => is_digest::<Md5>([word], target),
            Self::Ntlm => is_digest::<Md4>(word.encode_utf16().map(u16::to_le_bytes), target),
            Self::Md4 => is_digest::<Md4>([word], target),
            Self::Sha1 => is_digest::<Sha1>([word], target),
            Self::Sha224 => is_digest::<Sha224>([word], target),
            Self::Sha256 => is_digest::<Sha256>([word], target),
            Self::Sha384 => is_digest::<Sha384>([word], target),
            Self::Sha512 => is_digest::<Sha512>([word], target),
        }
    }
}

/// Whether `target` is the digest `D` of `parts`, one after the other.
fn is_digest<D: Digest>(parts: impl IntoIterator<Item = impl AsRef<[u8]>>, target: &[u8]) -> bool {
    let mut hasher = D::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize()[..] == *target
}

/// The word whose hash is `text`, and the algorithm that gives that hash, or `None` if `text`
/// isn't a hash the decoder can crack or no word matches.
///
/// The built-in list comes first so the cracker works without a wordlist; the user's list
/// extends it, without any blank word in it: the hash of an empty text has no plaintext to show. Each word is hashed with every algorithm whose hashes are as long as `text`
/// before the next word is tried, so that a long wordlist is gone through only once.
fn find_word(text: &str) -> Option<(HashAlgorithm, String)> {
    let text = text.trim();
    let algorithms: Vec<HashAlgorithm> = HashAlgorithm::ALL
        .into_iter()
        .filter(|algorithm| 2 * algorithm.digest_len() == text.len())
        .collect();
    if algorithms.is_empty() {
        return None;
    }
    let target = HEXLOWER_PERMISSIVE.decode(text.as_bytes()).ok()?;

    let builtin = COMMON_PASSWORDS
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let wordlist = get_config().wordlist.iter().flatten().map(String::as_str);
    builtin.chain(wordlist).find_map(|word| {
        let algorithm = algorithms.iter().find(|a| a.matches(word, &target))?;
        (!is_blank(word)).then(|| (*algorithm, word.to_string()))
    })
}

/// The fewest different digits a hash has. Of random strings of 32 digits, 1 in 30 million has
/// fewer; `00000000000000000000000000000001` and `abababab...` do.
const MIN_DIFFERENT_DIGITS: usize = 8;

/// The usual algorithm whose hashes look like `text`, or `None` if it isn't written like one of
/// those Ciphey can compute: as many hexadecimal digits, all in one case, with letters and
/// numerals among them, that aren't the bytes of a text. Whitespace around it doesn't count.
fn look_of_a_hash(text: &str) -> Option<HashAlgorithm> {
    let digits = text.trim().as_bytes();
    let algorithm = HashAlgorithm::ALL
        .into_iter()
        .find(|algorithm| 2 * algorithm.digest_len() == digits.len())?;
    let lower = HEXLOWER.decode(digits);
    let bytes = lower.or_else(|_| HEXUPPER.decode(digits)).ok()?;
    let different: HashSet<&u8> = digits.iter().collect();
    let is_mixed =
        digits.iter().any(u8::is_ascii_digit) && digits.iter().any(u8::is_ascii_alphabetic);
    let is_text = std::str::from_utf8(&bytes)
        .is_ok_and(|text| text.chars().all(|c| !c.is_control() || c.is_whitespace()));
    (is_mixed && different.len() >= MIN_DIFFERENT_DIGITS && !is_text).then_some(algorithm)
}

/// The first of `candidates`, which one decoder made of `input`, that is written like a hash,
/// while `input` isn't that hash already.
///
/// The search asks this of encodings. Almost nothing else they decode looks like that, so such a
/// text says that every layer before it was read right, even though no checker can read it.
pub(crate) fn hash_behind_encoding<'a>(input: &str, candidates: &'a [String]) -> Option<&'a str> {
    candidates
        .iter()
        .find(|text| {
            look_of_a_hash(text).is_some() && !text.trim().eq_ignore_ascii_case(input.trim())
        })
        .map(String::as_str)
}

impl Decoder<HashDecoder> {
    /// The result for `text`: the hash types it can be, and the word with that hash if one was
    /// `found`.
    fn report(
        &self,
        text: &str,
        found: Option<(HashAlgorithm, String)>,
        checker: &CheckerTypes,
    ) -> CrackResult {
        let mut result = CrackResult::new(self, text.to_string());
        result.hash_candidates = identify_hash(text);
        let Some((algorithm, word)) = found else {
            if !result.hash_candidates.is_empty() {
                let names = result.hash_candidates.iter().map(|c| c.name.as_str());
                debug!(
                    "Can't crack this hash with the wordlist. It can be: {}",
                    names.collect::<Vec<_>>().join(", ")
                );
            }
            return result;
        };

        // A matching hash is proof the word is the preimage, so it is accepted directly
        // rather than run through a plaintext checker (a password rarely looks English).
        // With a crib the checker decides: only text that matches it may end the search.
        let check_result = if get_config().regex.is_some() {
            checker.check(&word)
        } else {
            let mut proof = CheckResult::new(&hash_match_checker());
            proof.is_identified = true;
            proof.text = word.clone();
            proof.description = format!("{} hash cracked with a wordlist", algorithm.name());
            proof
        };
        result.update_checker(&check_result);
        result.unencrypted_text = Some(vec![word]);
        result.key = Some(algorithm.name().to_string());
        result
    }
}

impl Crack for Decoder<HashDecoder> {
    fn new() -> Decoder<HashDecoder> {
        Decoder {
            name: "Hash",
            description: "Cracks an unsalted MD5, NTLM, MD4, SHA-1, SHA-224, SHA-256, SHA-384 or SHA-512 hash by hashing each word of a wordlist and comparing. Name That Hash works out which hash types the text can be, and all of them are reported even if no word matches. A built-in list of common passwords is tried first, then the wordlist from --wordlist if one is set. The cracked word is the plaintext and the algorithm is the key.",
            link: "https://en.wikipedia.org/wiki/Dictionary_attack",
            tags: vec!["hash", "cracker", "wordlist", "md5", "ntlm", "sha1", "sha256"],
            popularity: 0.6,
            phantom: std::marker::PhantomData,
        }
    }

    /// Lists the hash types the text can be, and cracks it with the wordlist if it is a hash
    /// of an algorithm the decoder knows.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying hash cracker with text {:?}", text);
        self.report(text, find_word(text), checker)
    }

    /// Gets all tags for this decoder
    fn get_tags(&self) -> &Vec<&str> {
        &self.tags
    }
    /// Gets the name for the current decoder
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

/// Marker type for [`hash_match_checker`]
pub(crate) struct HashMatch;

/// The checker named on results the hash cracker accepted: a wordlist entry whose hash
/// equals the input. It is registered in `CHECKER_MAP` so cached results can be read back.
pub(crate) fn hash_match_checker() -> Checker<HashMatch> {
    Checker {
        name: "Hash Match",
        description: "A wordlist entry whose hash equals the input hash",
        link: "https://en.wikipedia.org/wiki/Dictionary_attack",
        tags: vec!["hash", "cracker"],
        expected_runtime: 0.0,
        popularity: 1.0,
        lemmeknow_config: Identifier::default(),
        sensitivity: Sensitivity::Medium,
        _phantom: PhantomData,
    }
}

/// Marker type for [`hash_shape_checker`]
pub(crate) struct HashShape;

/// The checker named on a hash that the search answers with, see [`hash_behind_encoding`]. It is
/// registered in `CHECKER_MAP` so cached results can be read back.
pub(crate) fn hash_shape_checker() -> Checker<HashShape> {
    Checker {
        name: "Hash Shape",
        description: "Hexadecimal digits written like a hash, which an encoding led to",
        link: "https://en.wikipedia.org/wiki/Cryptographic_hash_function",
        tags: vec!["hash", "hexadecimal"],
        expected_runtime: 0.0,
        popularity: 0.5,
        lemmeknow_config: Identifier::default(),
        sensitivity: Sensitivity::Medium,
        _phantom: PhantomData,
    }
}

/// The result for `text`, a [hash](hash_behind_encoding) that the search answers with, such as
/// `Hash with 64 digits, like SHA-256`. Many types share a length, so it names the usual one.
pub(crate) fn hash_shape_result(text: &str) -> CheckResult {
    let mut result = CheckResult::new(&hash_shape_checker());
    if let Some(algorithm) = look_of_a_hash(text) {
        result.is_identified = true;
        result.description = format!(
            "Hash with {} digits, like {}",
            2 * algorithm.digest_len(),
            algorithm.name()
        );
    }
    result.text = text.to_string();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkers::{
        athena::Athena,
        checker_type::{Check, Checker},
    };
    use crate::config::Config;

    fn get_athena_checker() -> CheckerTypes {
        CheckerTypes::CheckAthena(Checker::<Athena>::new())
    }

    fn crack(text: &str) -> CrackResult {
        Decoder::<HashDecoder>::new().crack(text, &get_athena_checker())
    }

    #[test]
    fn cracks_every_supported_algorithm() {
        // (digest, the word it is of and which is in the built-in list, algorithm name)
        let cases = [
            ("5f4dcc3b5aa765d61d8327deb882cf99", "password", "MD5"),
            // The same hash in upper case: the input is matched case-insensitively
            ("5F4DCC3B5AA765D61D8327DEB882CF99", "password", "MD5"),
            ("b7a875fc1ea228b9061041b7cec4bd3c52ab3ce3", "letmein", "SHA-1"),
            (
                "8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918",
                "admin",
                "SHA-256",
            ),
            // SHA-1 and SHA-256 of "password"
            (
                "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8",
                "password",
                "SHA-1",
            ),
            (
                "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
                "password",
                "SHA-256",
            ),
            (
                "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01",
                "password",
                "SHA-224",
            ),
            (
                "a8b64babd0aca91a59bdbb7761b421d4f2bb38280d3a75ba0f21f2bebc45583d446c598660c94ce680c47d19c30783a7",
                "password",
                "SHA-384",
            ),
            (
                "bd2b1aaf7ef4f09be9f52ce2d8d599674d81aa9d6a4421696dc4d93dd0619d682ce56b4d64a9ef097761ced99e0f67265b5f76085e5b0ee7ca4696b2ad6fe2b2",
                "secret",
                "SHA-512",
            ),
        ];
        for (digest, word, algorithm) in cases {
            let result = crack(digest);
            assert!(result.success, "{digest}");
            assert_eq!(
                result.unencrypted_text.as_deref().unwrap()[0],
                word,
                "{digest}"
            );
            assert_eq!(result.key.as_deref(), Some(algorithm), "{digest}");
            assert_eq!(result.hash_candidates[0].name, algorithm, "{digest}");
        }
    }

    #[test]
    fn the_match_tells_the_hashes_with_32_digits_apart() {
        // (digest, the word it is of, algorithm name)
        let cases = [
            ("5f4dcc3b5aa765d61d8327deb882cf99", "password", "MD5"),
            // passlib 1.7.4: nthash.hash("password")
            ("8846f7eaee8fb117ad06bdd830b7586c", "password", "NTLM"),
            // Windows tools print NTLM hashes in upper case
            ("8846F7EAEE8FB117AD06BDD830B7586C", "password", "NTLM"),
            // The end-to-end benchmark's NTLM hashes (benches/data/e2e/corpus-v1.tsv)
            ("f7eb9c06fafaa23c4bcf22ba6781c1e2", "dragon", "NTLM"),
            ("becedb42ec3c5c7f965255338be4453c", "letmein", "NTLM"),
            ("31c72c210ecc03d1eae94fa496069448", "sunshine", "NTLM"),
            // OpenSSL: printf password | openssl dgst -md4 -provider legacy
            ("8a9d093f14f8701df17732b2bb182c74", "password", "MD4"),
        ];
        for (digest, word, algorithm) in cases {
            let result = crack(digest);
            assert!(result.success, "{digest}");
            assert_eq!(result.unencrypted_text.unwrap(), [word], "{digest}");
            assert_eq!(result.key.as_deref(), Some(algorithm), "{digest}");
            // Name That Hash lists all three for each
            for name in ["MD5", "NTLM", "MD4"] {
                let names = result.hash_candidates.iter().map(|c| &c.name);
                assert_eq!(names.filter(|n| *n == name).count(), 1, "{digest}: {name}");
            }
        }
    }

    #[test]
    fn ntlm_hashes_are_of_utf_16() {
        let cases = [
            // RFC 1320's digest of nothing, which is the NTLM hash of an empty password
            ("", "31d6cfe0d16ae931b73c59d7e0c089c0"),
            // printf pässwörd | iconv -t UTF-16LE | openssl dgst -md4 -provider legacy
            ("pässwörd", "0553152250ac01adb4213cb9938663e4"),
            // The same for a surrogate pair
            ("🔑", "5f7b3ff474e4237afd6a078f3c4d8632"),
        ];
        for (word, hash) in cases {
            let target = HEXLOWER_PERMISSIVE.decode(hash.as_bytes()).unwrap();
            assert!(HashAlgorithm::Ntlm.matches(word, &target), "{word}");
        }
    }

    #[test]
    fn surrounding_whitespace_is_trimmed() {
        let result = crack("  5f4dcc3b5aa765d61d8327deb882cf99\n");
        assert!(result.success);
        assert_eq!(result.unencrypted_text.unwrap()[0], "password");
    }

    #[test]
    fn hashes_that_do_not_crack_still_list_their_types() {
        // (hash, a type it can be, its hashcat mode)
        let cases = [
            // SHA-256 of "no wordlist has this"
            (
                "9bead712463ab613db2d82d8d7cf5c0adea734275c54df0ff14345659407ed9a",
                "SHA-256",
                1400,
            ),
            // The MD5 of a word in no wordlist, which could be an NTLM hash too
            ("e2fc714c4727ee9395f324cd2e7f331f", "NTLM", 1000),
            // Not a hash the decoder can crack: hashcat's bcrypt example
            (
                concat!(
                    "$2a$05$LhayLxezLhK1LhWvKxCyLOj0j1u",
                    ".Kj0jZ0pEmm134uzrQlFvQJLF6"
                ),
                "bcrypt",
                3200,
            ),
        ];
        for (hash, name, mode) in cases {
            let result = crack(hash);
            assert!(!result.success, "{hash}");
            assert!(result.unencrypted_text.is_none(), "{hash}");
            let candidate = result.hash_candidates.iter().find(|c| c.name == name);
            assert_eq!(candidate.unwrap().hashcat, Some(mode), "{hash}");
        }
    }

    #[test]
    fn non_hashes_have_no_types() {
        for input in [
            "hello world",
            "not a hash",
            "The quick brown fox jumps over the lazy dog",
            "😂😂😂",
            // 32 bytes, as many as an MD5 has digits
            "🔑🔑🔑🔑🔑🔑🔑🔑",
            "",
        ] {
            let result = crack(input);
            assert!(!result.success, "{input:?}");
            assert!(result.unencrypted_text.is_none(), "{input:?}");
            assert_eq!(result.hash_candidates, [], "{input:?}");
        }
    }

    #[test]
    fn a_hash_of_no_listed_word_fails_quickly() {
        // 16 random bytes
        let hash = "9f3c1d7ab2e84056c1f09e7d3b5a6248";
        // The first lookup of the hash types compiles regexes, which is slow in a debug build
        let types = identify_hash(hash);
        let start = std::time::Instant::now();
        let result = crack(hash);
        assert!(start.elapsed().as_secs() < u64::from(Config::default().timeout));
        assert!(!result.success);
        assert!(result.unencrypted_text.is_none());
        assert_eq!(result.key, None);
        assert_eq!(result.hash_candidates, types);
    }

    #[test]
    fn the_search_gets_a_result_only_for_hashes_of_listed_words() {
        let checker = get_athena_checker();
        // MD5, NTLM and SHA-1 of "password"
        for hash in [
            " 5F4DCC3B5AA765D61D8327DEB882CF99\n",
            "8846f7eaee8fb117ad06bdd830b7586c",
            "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8",
        ] {
            let result = crack_listed(hash, &checker).unwrap();
            assert!(result.success, "{hash:?}");
            assert_eq!(result.unencrypted_text.unwrap(), ["password"], "{hash:?}");
            assert!(!result.hash_candidates.is_empty(), "{hash:?}");
        }
        for text in [
            // SHA-256 of "no wordlist has this"
            "9bead712463ab613db2d82d8d7cf5c0adea734275c54df0ff14345659407ed9a",
            // "a sixteen letter" in hex
            "61207369787465656e206c6574746572",
            // MD5 of "password" with a letter that isn't a hex digit, and with one digit less
            "5f4dcc3b5aa765d61d8327deb882cf9g",
            "5f4dcc3b5aa765d61d8327deb882cf9",
            "password",
            "",
        ] {
            assert!(crack_listed(text, &checker).is_none(), "{text:?}");
        }
    }

    #[test]
    fn hashes_are_told_by_their_look() {
        let of_length = |length: usize| {
            let digits =
                "9bc33b88eb5e31f11417ed34210798aaca133965852a4de49eaa6e662984f2da".repeat(2);
            digits[..length].to_string()
        };
        for (length, name) in [
            (32, "MD5"),
            (40, "SHA-1"),
            (56, "SHA-224"),
            (64, "SHA-256"),
            (96, "SHA-384"),
            (128, "SHA-512"),
        ] {
            let hash = of_length(length);
            for text in [hash.clone(), hash.to_uppercase(), format!(" {hash}\r\n")] {
                let found = look_of_a_hash(&text).map(HashAlgorithm::name);
                assert_eq!(found, Some(name), "{text:?}");
            }
        }
        let description = hash_shape_result(&of_length(64)).description;
        assert_eq!(description, "Hash with 64 digits, like SHA-256");
        assert!(!hash_shape_result("hello").is_identified);

        for text in [
            "",
            "hello",
            &of_length(63),
            &of_length(65),
            &of_length(48),
            // One digit isn't hexadecimal, or the cases are mixed
            "9bc33b88ej5e31f11417ed34210798aaca133965852a4de49eaa6e662984f2da",
            "9BC33b88eb5e31f11417ed34210798aaca133965852a4de49eaa6e662984f2da",
            // Only numerals, only letters, and too regular
            "31415926535897932384626433832795",
            "abcdefabcdeffedcbaabcdeffeedccba",
            "00000000000000000000000000000001",
            "deadbeefdeadbeefdeadbeefdeadbeef",
            // `hello there, you` and `Привет ж` are texts
            "68656c6c6f2074686572652c20796f75",
            "d09fd180d0b8d0b2d0b5d18220d0b621",
            // As many bytes, but not as many digits
            "9bc33b88eb5e31f11417ed34210798\u{e9}",
        ] {
            assert!(look_of_a_hash(text).is_none(), "{text:?}");
        }
    }

    #[test]
    fn only_a_decoding_leads_to_a_hash() {
        let hash = "9bc33b88eb5e31f11417ed34210798aa";
        let candidates = ["junk".to_string(), hash.to_string()];
        assert_eq!(hash_behind_encoding("input", &candidates), Some(hash));
        assert_eq!(hash_behind_encoding("input", &candidates[..1]), None);
        // The decoder left it as it was, or only changed its case
        assert_eq!(hash_behind_encoding(hash, &candidates), None);
        let upper = format!("{}\n", hash.to_uppercase());
        assert_eq!(hash_behind_encoding(&upper, &candidates), None);
    }

    #[test]
    fn the_decoder_is_registered_once() {
        let decoders = crate::filtration_system::get_decoder_by_name("Hash");
        let names: Vec<&str> = decoders.components.iter().map(|d| d.get_name()).collect();
        assert_eq!(names, ["Hash"]);
    }

    #[test]
    fn results_keep_their_hash_types_in_json() {
        // The cache stores results as JSON
        let result = crack("5f4dcc3b5aa765d61d8327deb882cf99");
        let read: CrackResult = serde_json::from_str(&result.get_json().unwrap()).unwrap();
        assert!(!read.hash_candidates.is_empty());
        assert_eq!(read.hash_candidates, result.hash_candidates);
    }
}
