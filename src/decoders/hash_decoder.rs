//! Cracks an unsalted password hash with a wordlist (a dictionary attack).
//!
//! The input is a hex digest. Its length picks the algorithm (MD5, SHA-1, SHA-224,
//! SHA-256, SHA-384 or SHA-512), and every candidate word is hashed with that algorithm
//! until one matches. A match is proof, so the word is returned as plaintext without
//! asking a plaintext checker.
//!
//! The candidates are a small built-in list of common passwords, followed by the wordlist
//! the user chose (`--wordlist`, [`Config::wordlist`](crate::config::Config::wordlist)) if
//! there is one. Only the literal word is tried: no rules, case changes or mangling.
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
use log::trace;
use md5::{Digest, Md5};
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
/// ```
pub struct HashDecoder;

/// A supported hash algorithm, chosen by the length of the hex digest.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HashAlgorithm {
    /// MD5, 128-bit (32 hex characters)
    Md5,
    /// SHA-1, 160-bit (40 hex characters)
    Sha1,
    /// SHA-224, 224-bit (56 hex characters)
    Sha224,
    /// SHA-256, 256-bit (64 hex characters)
    Sha256,
    /// SHA-384, 384-bit (96 hex characters)
    Sha384,
    /// SHA-512, 512-bit (128 hex characters)
    Sha512,
}

impl HashAlgorithm {
    /// The algorithm whose digest is `hex_len` hex characters long, if any is. Several
    /// algorithms can share a length (MD5 and NTLM are both 32), so this is a best guess;
    /// only MD5 is tried at 32.
    fn from_hex_len(hex_len: usize) -> Option<Self> {
        match hex_len {
            32 => Some(Self::Md5),
            40 => Some(Self::Sha1),
            56 => Some(Self::Sha224),
            64 => Some(Self::Sha256),
            96 => Some(Self::Sha384),
            128 => Some(Self::Sha512),
            _ => None,
        }
    }

    /// The name reported as the crack's key, e.g. `"MD5"`.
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
            description: "Cracks an unsalted MD5, SHA-1, SHA-224, SHA-256, SHA-384 or SHA-512 hash by hashing each word of a wordlist and comparing. The algorithm is picked from the digest's length. A built-in list of common passwords is tried first, then the wordlist from --wordlist if one is set. The cracked word is the plaintext and the algorithm is the key.",
            link: "https://en.wikipedia.org/wiki/Dictionary_attack",
            tags: vec!["hash", "cracker", "wordlist", "md5", "sha1", "sha256"],
            popularity: 0.6,
            phantom: std::marker::PhantomData,
        }
    }

    /// Cracks a hex hash with the wordlist. Text that isn't a hex digest of a supported
    /// length is rejected at once, so the decoder costs the search next to nothing on
    /// anything that isn't a hash.
    fn crack(&self, text: &str, _checker: &CheckerTypes) -> CrackResult {
        trace!("Trying hash cracker with text {:?}", text);
        let mut result = CrackResult::new(self, text.to_string());

        let target = text.trim();
        let Some(algorithm) = HashAlgorithm::from_hex_len(target.len()) else {
            return result;
        };
        if !target.bytes().all(|b| b.is_ascii_hexdigit()) {
            return result;
        }
        let target = target.to_ascii_lowercase();

        let Some(word) = algorithm.crack(&target) else {
            trace!("No wordlist entry matched the {} hash", algorithm.name());
            return result;
        };

        // A matching hash is proof the word is the preimage, so it is accepted directly
        // rather than run through a plaintext checker (a password rarely looks English).
        let mut check_result = CheckResult::new(&hash_match_checker());
        check_result.is_identified = true;
        check_result.text = word.clone();
        check_result.description = format!("{} hash cracked with a wordlist", algorithm.name());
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
    fn cracks_md5() {
        // MD5 of "password"
        let result = crack("5f4dcc3b5aa765d61d8327deb882cf99");
        assert!(result.success);
        assert_eq!(result.unencrypted_text.unwrap()[0], "password");
        assert_eq!(result.key.unwrap(), "MD5");
    }

    #[test]
    fn cracks_md5_uppercase() {
        // The same hash in upper case
        let result = crack("5F4DCC3B5AA765D61D8327DEB882CF99");
        assert!(result.success);
        assert_eq!(result.unencrypted_text.unwrap()[0], "password");
    }

    #[test]
    fn cracks_md5_with_surrounding_whitespace() {
        let result = crack("  5f4dcc3b5aa765d61d8327deb882cf99\n");
        assert!(result.success);
        assert_eq!(result.unencrypted_text.unwrap()[0], "password");
    }

    #[test]
    fn cracks_sha1() {
        // SHA-1 of "letmein"
        let result = crack("b7a875fc1ea228b9061041b7cec4bd3c52ab3ce3");
        assert!(result.success);
        assert_eq!(result.unencrypted_text.unwrap()[0], "letmein");
        assert_eq!(result.key.unwrap(), "SHA-1");
    }

    #[test]
    fn cracks_sha256() {
        // SHA-256 of "admin"
        let result = crack("8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918");
        assert!(result.success);
        assert_eq!(result.unencrypted_text.unwrap()[0], "admin");
        assert_eq!(result.key.unwrap(), "SHA-256");
    }

    #[test]
    fn cracks_sha512() {
        // SHA-512 of "secret"
        let result = crack(
            "bd2b1aaf7ef4f09be9f52ce2d8d599674d81aa9d6a4421696dc4d93dd0619d682ce56b4d64a9ef097761ced99e0f67265b5f76085e5b0ee7ca4696b2ad6fe2b2",
        );
        assert!(result.success);
        assert_eq!(result.unencrypted_text.unwrap()[0], "secret");
        assert_eq!(result.key.unwrap(), "SHA-512");
    }

    #[test]
    fn unknown_hash_is_not_cracked() {
        // MD5 of a string that is in no wordlist here
        let result = crack("e2fc714c4727ee9395f324cd2e7f331f");
        assert!(!result.success);
        assert!(result.unencrypted_text.is_none());
    }

    #[test]
    fn non_hash_text_is_rejected() {
        let result = crack("hello world");
        assert!(!result.success);
        assert!(result.unencrypted_text.is_none());
    }

    #[test]
    fn hex_of_unsupported_length_is_rejected() {
        // Valid hex, but not the length of any supported digest
        let result = crack("deadbeef");
        assert!(!result.success);
        assert!(result.unencrypted_text.is_none());
    }

    #[test]
    fn empty_string_is_rejected() {
        let result = crack("");
        assert!(!result.success);
        assert!(result.unencrypted_text.is_none());
    }
}
