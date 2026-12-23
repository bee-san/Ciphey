//! Identifies hashes, and cracks an unsalted password hash with a wordlist (a dictionary
//! attack).
//!
//! [Name That Hash](https://github.com/bee-san/Name-That-Hash) says which hash types the
//! input can be ([`identify_hash`]). Of those, the ones Ciphey can compute (MD5, SHA-1,
//! SHA-224, SHA-256, SHA-384 and SHA-512) are cracked: every candidate word is hashed until
//! one matches. A match is proof, so the word is returned as plaintext without asking a
//! plaintext checker, unless a regex crib is set: then the word has to match it. The hash
//! types are reported whether or not a word matches, in [`CrackResult::hash_candidates`].
//!
//! The candidate words are a small built-in list of common passwords, followed by the
//! wordlist the user chose (`--wordlist`,
//! [`Config::wordlist`](crate::config::Config::wordlist)) if there is one. Only the literal
//! word is tried: no rules, case changes or mangling.
//!
//! Hashes are unkeyed, so unlike the ciphers there is nothing to recover but the
//! preimage; a hash whose word isn't in the list can't be cracked here.

use crate::checkers::checker_result::CheckResult;
use crate::checkers::checker_type::Checker;
use crate::checkers::CheckerTypes;
use crate::config::get_config;
use data_encoding::HEXLOWER;
use gibberish_or_not::Sensitivity;
use lemmeknow::Identifier;
use log::{debug, trace};
use md5::{Digest, Md5};
use name_that_hash::hash_info::is_popular;
use name_that_hash::hashes::{HashInfo, Hashcat};
use name_that_hash::runner::{compute_hashes_for_api, Args};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};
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

/// Whether a word in the lists has the hash `text`. The search asks this before it runs the
/// decoder: hashing the words takes microseconds, but the first lookup of the hash types
/// compiles regexes for up to 0.3 s, which every text written in hex would have to wait for.
pub(crate) fn is_crackable(text: &str) -> bool {
    if !may_be_crackable(text) {
        return false;
    }
    let target = text.trim().to_ascii_lowercase();
    HashAlgorithm::ALL
        .into_iter()
        .any(|algorithm| algorithm.crack(&target).is_some())
}

/// Whether `text` could be a digest the decoder can crack: hex digits, no more than the
/// longest digest has.
fn may_be_crackable(text: &str) -> bool {
    let text = text.trim();
    (MD5_HEX_LEN..=SHA512_HEX_LEN).contains(&text.len())
        && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Hex digits in an MD5 digest, the shortest that can be cracked.
const MD5_HEX_LEN: usize = 32;
/// Hex digits in a SHA-512 digest, the longest that can be cracked.
const SHA512_HEX_LEN: usize = 128;

/// A hash algorithm the decoder can crack.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HashAlgorithm {
    /// MD5
    Md5,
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
    const ALL: [Self; 6] = [
        Self::Md5,
        Self::Sha1,
        Self::Sha224,
        Self::Sha256,
        Self::Sha384,
        Self::Sha512,
    ];

    /// The algorithm of the hash type `candidate`, if the decoder can crack it.
    fn of(candidate: &HashCandidate) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|algorithm| algorithm.name() == candidate.name)
    }

    /// Name That Hash's name for it, which is also the crack's key, e.g. `"MD5"`.
    fn name(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA-1",
            Self::Sha224 => "SHA-224",
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
        }
    }

    /// The word in the candidate list whose digest, under this algorithm, is `target`
    /// (a lower-case hex string), or `None` if no candidate matches.
    fn crack(self, target: &str) -> Option<String> {
        match self {
            Self::Md5 => crack_with::<Md5>(target),
            Self::Sha1 => crack_with::<Sha1>(target),
            Self::Sha224 => crack_with::<Sha224>(target),
            Self::Sha256 => crack_with::<Sha256>(target),
            Self::Sha384 => crack_with::<Sha384>(target),
            Self::Sha512 => crack_with::<Sha512>(target),
        }
    }
}

/// The lower-case hex digest of `word` under the digest `D`.
fn digest<D: Digest>(word: &str) -> String {
    let mut hasher = D::new();
    hasher.update(word.as_bytes());
    HEXLOWER.encode(&hasher.finalize())
}

/// Tries the built-in list and then the configured wordlist, returning the first word
/// whose `D` digest equals `target`. The built-in list comes first so the cracker works
/// without a wordlist; the user's list extends it.
fn crack_with<D: Digest>(target: &str) -> Option<String> {
    // Two hex digits a byte: no word has a digest of another length
    if target.len() != 2 * <D as Digest>::output_size() {
        return None;
    }
    let builtin = COMMON_PASSWORDS
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    for word in builtin {
        if digest::<D>(word) == target {
            return Some(word.to_string());
        }
    }
    if let Some(wordlist) = &get_config().wordlist {
        for word in wordlist {
            if digest::<D>(word) == target {
                return Some(word.clone());
            }
        }
    }
    None
}

impl Crack for Decoder<HashDecoder> {
    fn new() -> Decoder<HashDecoder> {
        Decoder {
            name: "Hash",
            description: "Cracks an unsalted MD5, SHA-1, SHA-224, SHA-256, SHA-384 or SHA-512 hash by hashing each word of a wordlist and comparing. Name That Hash works out which hash types the text can be, and all of them are reported even if no word matches. A built-in list of common passwords is tried first, then the wordlist from --wordlist if one is set. The cracked word is the plaintext and the algorithm is the key.",
            link: "https://en.wikipedia.org/wiki/Dictionary_attack",
            tags: vec!["hash", "cracker", "wordlist", "md5", "sha1", "sha256"],
            popularity: 0.6,
            phantom: std::marker::PhantomData,
        }
    }

    /// Lists the hash types the text can be, and cracks it with the wordlist if it is a
    /// digest of an algorithm the decoder knows.
    fn crack(&self, text: &str, checker: &CheckerTypes) -> CrackResult {
        trace!("Trying hash cracker with text {:?}", text);
        let mut result = CrackResult::new(self, text.to_string());
        result.hash_candidates = identify_hash(text);
        if !may_be_crackable(text) {
            return result;
        }

        let target = text.trim().to_ascii_lowercase();
        let cracked = result
            .hash_candidates
            .iter()
            .filter_map(HashAlgorithm::of)
            .find_map(|algorithm| Some((algorithm, algorithm.crack(&target)?)));
        let Some((algorithm, word)) = cracked else {
            let names = result.hash_candidates.iter().map(|c| c.name.as_str());
            debug!(
                "No word in the wordlist has this hash. It can be: {}",
                names.collect::<Vec<_>>().join(", ")
            );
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkers::{
        athena::Athena,
        checker_type::{Check, Checker},
    };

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
        for input in ["hello world", "not a hash", ""] {
            let result = crack(input);
            assert!(!result.success, "{input:?}");
            assert!(result.unencrypted_text.is_none(), "{input:?}");
            assert_eq!(result.hash_candidates, [], "{input:?}");
        }
    }

    #[test]
    fn only_digests_may_be_crackable() {
        assert!(may_be_crackable(" 5F4DCC3B5AA765D61D8327DEB882CF99\n"));
        assert!(may_be_crackable(&"a".repeat(SHA512_HEX_LEN)));
        assert!(!may_be_crackable(&"a".repeat(SHA512_HEX_LEN + 1)));
        assert!(!may_be_crackable("deadbeef"));
        assert!(!may_be_crackable("5f4dcc3b5aa765d61d8327deb882cf9g"));
    }

    #[test]
    fn only_hashes_of_listed_words_are_crackable() {
        // MD5 and SHA-1 of "password"
        assert!(is_crackable(" 5F4DCC3B5AA765D61D8327DEB882CF99\n"));
        assert!(is_crackable("5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"));
        // SHA-256 of "no wordlist has this", and "a sixteen letter" in hex
        let unknown = "9bead712463ab613db2d82d8d7cf5c0adea734275c54df0ff14345659407ed9a";
        for text in [unknown, "61207369787465656e206c6574746572", "password", ""] {
            assert!(!is_crackable(text), "{text}");
        }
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
