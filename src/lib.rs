//! ciphey is an automatic decoding and cracking tool. <https://github.com/bee-san/ciphey>
//!
//! The library has three parts:
//!
//! * [`perform_cracking`] runs the whole search: give it text and it works out which
//!   decoders, in which order, turn it into plaintext.
//! * [`decoders`] runs one decoder: a function per decoder such as
//!   [`decoders::base64`] or [`decoders::caesar`], [`decode_with`] to pick one by name,
//!   and [`list_decoders`]. [`identify_hash`] lists the hash types a text can be.
//! * [`detection`] says whether a text is plaintext and what it is:
//!   [`detect_plaintext`] and [`is_plaintext`].
//! * [`search`] runs the search a step at a time, with its own options, and reports the
//!   search tree as it grows: [`Search`].
//! * [`graph_svg`] draws how a text was decoded, as an SVG picture.
//!
//! ```
//! let decoded = ciphey::decoders::hexadecimal("3139322e3136382e302e31");
//! let plaintext = decoded.plaintext().unwrap();
//! assert_eq!(plaintext.text, "192.168.0.1");
//!
//! let detection = plaintext.detection.as_ref().unwrap();
//! assert_eq!(detection.description, "Internet Protocol (IP) Address Version 4");
//! ```
//!
//! The library is written to build for WebAssembly with its default features and no flags
//! (`cargo build --lib --target wasm32-unknown-unknown`). On WebAssembly the
//! search runs on the caller's thread and stops at the timeout by itself, there is no
//! cache, the human checker never asks, and the CLI, the config file and wordlist files
//! aren't available. See `docs/wasm.md` in the repository.
// Warns in case we forget to include documentation
#![warn(
    missing_docs,
    clippy::missing_docs_in_private_items,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc
)]

/// Answers for AI agents and scripts: `ciphey --json` and the `ciphey-mcp` tools
pub mod agent;
/// The main crate for the ciphey project.
/// This provides the library API interface for ciphey.
mod api_library_input_struct;
/// Checkers is a module that contains the functions that check if the input is plaintext
pub mod checkers;
/// CLI Arg Parsing library
#[cfg(not(target_family = "wasm"))]
pub mod cli;
/// CLI Input Parser parses the input from the CLI and returns a struct.
mod cli_input_parser;
/// CLI Pretty Printing module for consistent output formatting
///
/// # Examples
/// ```
/// use ciphey::cli_pretty_printing::{success, warning};
///
/// // Print a success message
/// let success_msg = success("Operation completed successfully");
/// assert!(!success_msg.is_empty());
///
/// // Print a warning message
/// let warning_msg = warning("Please check your input");
/// assert!(!warning_msg.is_empty());
/// ```
pub mod cli_pretty_printing;
/// The clock the search's timeout and the decoders' time limits are measured with
mod clock;
/// The Config module enables a configuration module
/// Like a global API to access config details
pub mod config;
/// Decoders are the functions that actually perform the decodings.
pub mod decoders;
/// Plaintext detection: run Ciphey's plaintext checkers on a text.
pub mod detection;
/// The error type returned by the library API.
mod error;
/// The filtration system builds what decoders to use at runtime
/// By default it will use them all.
mod filtration_system;
/// Draws how a text was decoded, as an SVG picture.
pub mod graph_svg;
/// rayon's parallel iterators on native targets, sequential ones on WebAssembly
mod parallel;
/// Ciphey's search, a step at a time, with its own options: for showing the search as it
/// runs, as a web page does.
pub mod search;
/// The searcher is the thing which searches for the plaintext
/// It is the core of the program.
mod searchers;
/// Storage module for dictionaries and invisible characters
pub mod storage;
/// Timer for internal use
#[cfg(not(target_family = "wasm"))]
mod timer;

use checkers::{
    athena::Athena,
    checker_result::CheckResult,
    checker_type::{Check, Checker},
    wait_athena::WaitAthena,
};
use log::debug;
#[cfg(not(target_family = "wasm"))]
use std::time::SystemTime;

use crate::{
    config::{get_config, Config},
    decoders::interface::Decoder,
};

use self::decoders::crack_results::CrackResult;
pub use decoders::{
    decode_with, decoder_info, identify_hash, list_decoders, Candidate, DecodeOptions, Decoded,
    DecoderInfo, HashCandidate,
};
pub use detection::{detect_plaintext, is_plaintext, DetectOptions, Detection};
pub use error::CipheyError;
pub use search::{Search, SearchOptions};
pub use searchers::SearchReport;

/// The version of this library, such as `0.12.1`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The main function to call which performs the cracking.
/// ```rust
/// use ciphey::perform_cracking;
/// use ciphey::config::Config;
/// let mut config = Config::default();
/// # let _test_db = ciphey::TestDatabase::default();
/// # ciphey::set_test_db_path();
/// // You can set the config to your liking using the Config struct
/// // Just edit the data like below if you want:
/// config.timeout = 5;
/// config.human_checker_on = false;
/// config.verbose = 0;
/// let result = perform_cracking("VGhlIG1haW4gZnVuY3Rpb24gdG8gY2FsbCB3aGljaCBwZXJmb3JtcyB0aGUgY3JhY2tpbmcu", config);
/// assert!(true);
/// // The result is a Result<Option<DecoderResult>, CipheyError> so we need to unwrap it twice
/// // The DecoderResult contains the text and the path
/// // The path is a vector of CrackResults which contains the decoder used and the keys used
/// // The text is a vector of strings because some decoders return more than 1 text (Caesar)
/// // Because the program has returned True, the first result is the plaintext (and it will only have 1 result).
/// // This is some tech debt we need to clean up https://github.com/bee-san/ciphey/issues/130
/// assert!(result.unwrap().unwrap().text[0] == "The main function to call which performs the cracking.");
/// ```
/// The human checker defaults to off in the config, but it returns the first thing it finds currently.
/// We have an issue for that here <https://github.com/bee-san/ciphey/issues/129>
/// ```rust
/// use ciphey::perform_cracking;
/// use ciphey::config::Config;
/// let mut config = Config::default();
/// # let _test_db = ciphey::TestDatabase::default();
/// # ciphey::set_test_db_path();
/// // If the search finishes without finding plaintext it will return Ok(None).
/// let result = perform_cracking("", config);
/// assert!(true);
/// assert!(result.unwrap().is_none());
/// ```
/// An invalid regex is an error rather than a panic:
/// ```rust
/// use ciphey::{perform_cracking, CipheyError};
/// use ciphey::config::Config;
/// let mut config = Config::default();
/// # let _test_db = ciphey::TestDatabase::default();
/// # ciphey::set_test_db_path();
/// config.regex = Some("(unclosed".to_string());
/// let result = perform_cracking("aGVsbG8=", config);
/// assert!(matches!(result, Err(CipheyError::InvalidRegex(_))));
/// ```
///
/// # Errors
///
/// * [`CipheyError::InvalidRegex`] if `config.regex` does not compile.
/// * [`CipheyError::Timeout`] if `config.timeout` expires before the search finishes.
///   Never returned in `top_results` mode, which always runs until the timeout.
pub fn perform_cracking(text: &str, config: Config) -> Result<Option<DecoderResult>, CipheyError> {
    perform_cracking_with_alternatives(text, config).map(|found| found.map(|(result, _)| result))
}

/// [`perform_cracking`], with the other plaintexts the checkers accepted in the step of the
/// search that found the answer, best first, at most five. They are other readings of the
/// input worth a look when the answer is wrong. There are none when the answer comes from
/// the cache or the input is already plaintext, or in `top_results` mode, which keeps every
/// result in [`storage::wait_athena_storage`] instead.
///
/// [`agent::DecodeOutput::from_crack`] turns what this returns into the answer that
/// `ciphey --json` prints and the `decode` tool of `ciphey-mcp` returns.
///
/// # Errors
///
/// As [`perform_cracking`].
pub fn perform_cracking_with_alternatives(
    text: &str,
    config: Config,
) -> Result<Option<(DecoderResult, Vec<DecoderResult>)>, CipheyError> {
    perform_cracking_with_report(text, config, &mut SearchReport::default())
}

/// [`perform_cracking_with_alternatives`], which also puts in `report` what the search did if it
/// found nothing: why it stopped, what came near, what it left out.
/// [`agent::DecodeOutput::or_report`] adds that to an answer.
///
/// # Errors
///
/// As [`perform_cracking`].
pub fn perform_cracking_with_report(
    text: &str,
    config: Config,
    report: &mut SearchReport,
) -> Result<Option<(DecoderResult, Vec<DecoderResult>)>, CipheyError> {
    #[cfg(not(target_family = "wasm"))]
    let start_time = SystemTime::now();
    // A `Search` may have left its own config in place
    config::use_global_config();

    // Reject a bad regex here instead of panicking in the regex checker later.
    if let Some(pattern) = &config.regex {
        regex::Regex::new(pattern).map_err(CipheyError::InvalidRegex)?;
    }

    // If top_results is enabled, ensure human_checker_on is disabled
    let mut modified_config = config;
    if modified_config.top_results {
        modified_config.human_checker_on = false;
        // Clear any previous results when starting a new cracking session
        storage::wait_athena_storage::clear_plaintext_results();
    }

    // The cache maps an input to the plaintext the default checkers accepted. Skip it:
    // * with a regex crib: a cached plaintext may not match the crib, and a crib match
    //   (which can be an intermediate encoding) isn't the answer for other runs
    // * in top_results mode: every candidate has to be found by searching, and the one
    //   returned is just the first candidate, not a confirmed plaintext
    // WebAssembly builds have no cache: it is a SQLite database in the home directory.
    // * without a database: `DB_PATH` set to `None` (ciphey-mcp's workers and `ciphey --json`)
    // * in the library's unit tests: storage's tests count the rows of the database they
    //   share with every other test, so searches running alongside mustn't add any
    #[cfg(not(target_family = "wasm"))]
    let use_cache = modified_config.regex.is_none()
        && !modified_config.top_results
        && !matches!(storage::database::DB_PATH.get(), Some(None))
        && !cfg!(test);

    // The search runs for this call's timeout; the rest of the config is the process's,
    // which the first call sets
    let timeout = modified_config.timeout;
    config::set_global_config(modified_config);
    let text = text.to_string();

    /* Initializing database */
    #[cfg(not(target_family = "wasm"))]
    let db_result = storage::database::setup_database();
    #[cfg(not(target_family = "wasm"))]
    match db_result {
        Ok(_) => (),
        Err(e) => {
            cli_pretty_printing::warning(&format!(
                "DEBUG: lib.rs - SQLite database failed to initialize. Encountered error: {}",
                e
            ));
        }
    };

    // A cached plaintext is checked again before it is returned, like a new candidate
    // would be: the checkers that accepted it may have been wrong (and are stricter now),
    // and with the human checker on, the user gets asked. A cached answer that fails is
    // forgotten and the input is searched again.
    #[cfg(not(target_family = "wasm"))]
    let cache_result = if use_cache {
        storage::database::read_cache(&text)
    } else {
        Ok(None)
    };
    #[cfg(not(target_family = "wasm"))]
    match cache_result {
        Ok(Some(row)) => {
            log::debug!("Cache hit for text: {}", text);
            if let Some(result) = cached_result(&text, row) {
                return Ok(Some((result, Vec::new())));
            }
            if let Err(e) = storage::database::delete_cache(&text) {
                log::warn!("Could not remove a rejected plaintext from the cache: {e}");
            }
        }
        Ok(None) => log::debug!("Did not find text {:?} in cache", text),
        Err(e) => log::warn!("Could not read the cache: {e}"),
    }

    let initial_check_for_plaintext = check_if_input_text_is_plaintext(&text);
    if initial_check_for_plaintext.is_identified {
        debug!(
            "The input text provided to the program {} is the plaintext. Returning early.",
            text
        );
        cli_pretty_printing::return_early_because_input_text_is_plaintext();

        let output = plaintext_input(&text, &initial_check_for_plaintext);

        #[cfg(not(target_family = "wasm"))]
        if use_cache {
            let cache_result = success_result_to_cache(&text, start_time, &output);
            match cache_result {
                Ok(_) => (),
                Err(e) => {
                    cli_pretty_printing::warning(&format!(
                        "DEBUG: lib.rs - Error inserting decoder result into cache table: {}",
                        e
                    ));
                }
            };
        }

        return Ok(Some((output, Vec::new())));
    }

    // Build a new search tree
    // This starts us with a node with no parents
    // let search_tree = searchers::Tree::new(text.to_string());
    cli_pretty_printing::success(&format!(
        "DEBUG: lib.rs - Calling search_with_alternatives with text: {}",
        text
    ));
    // Perform the search algorithm
    // It will either return a failure or success.
    let found = searchers::search_with_alternatives(text.clone(), timeout, report)?;
    let result = found.as_ref().map(|(result, _)| result);
    cli_pretty_printing::success(&format!(
        "DEBUG: lib.rs - Result from search_with_alternatives: {:?}",
        result.is_some()
    ));
    if let Some(res) = result {
        cli_pretty_printing::success(&format!(
            "DEBUG: lib.rs - Result has {} decoders in path",
            res.path.len()
        ));
    }

    #[cfg(not(target_family = "wasm"))]
    if let Some(output) = result {
        if use_cache {
            let cache_result = success_result_to_cache(&text, start_time, output);
            match cache_result {
                Ok(_) => (),
                Err(e) => {
                    cli_pretty_printing::warning(&format!(
                        "DEBUG: lib.rs - Error inserting decoder result into cache table: {}",
                        e
                    ));
                }
            };
        }
    }

    Ok(found)
}

/// The result stored in the cache row of `text`, if its plaintext still passes the checkers (and
/// the human checker, if it is on).
#[cfg(not(target_family = "wasm"))]
fn cached_result(text: &str, row: storage::database::CacheRow) -> Option<DecoderResult> {
    let path: Vec<CrackResult> = row
        .path
        .iter()
        .map(|crack_json| serde_json::from_str(crack_json))
        .collect::<Result<_, _>>()
        .map_err(|e| log::warn!("Error deserializing cache result: {e}"))
        .ok()?;
    // Earlier versions took a token with words around it for English
    let token = decoders::tokens::only_token(text);
    if token.is_some_and(|token| path.iter().all(|step| step.decoder != token.decoder)) {
        log::debug!("The cached answer isn't what the token says");
        return None;
    }
    if !check_plaintext(&row.decoded_text).is_identified {
        log::debug!(
            "Cached plaintext {:?} is not accepted any more",
            row.decoded_text
        );
        return None;
    }
    Some(DecoderResult {
        text: vec![row.decoded_text],
        path,
    })
}

/// Checks if the given input is plaintext or not
/// Used at the start of the program to not waste CPU cycles
///
/// A CTF flag whose prefix has no flag word (`SEKAI{...}`) isn't taken as plaintext here:
/// input shaped like that is far more likely a Caesar shift or Atbash of a flag
/// (`FRXNV{...}`), which keeps the shape, than a flag someone wants decoded.
fn check_if_input_text_is_plaintext(text: &str) -> CheckResult {
    check_input(text, gibberish_or_not::Sensitivity::Medium)
}

/// [`check_if_input_text_is_plaintext`] with the English checker at `sensitivity`. A text about a
/// [token](decoders::tokens) isn't plaintext either, whatever the words around it say.
pub(crate) fn check_input(text: &str, sensitivity: gibberish_or_not::Sensitivity) -> CheckResult {
    let has_more_to_say = || {
        checkers::lemmeknow_checker::is_unmarked_ctf_flag(text)
            || decoders::tokens::only_token(text).is_some()
    };
    if get_config().regex.is_none() && has_more_to_say() {
        return CheckResult::new(&Checker::<Athena>::new());
    }
    check_plaintext_at(text, sensitivity)
}

/// The result for an input `text` that already is plaintext, as `check` found: no decoder ran.
pub(crate) fn plaintext_input(text: &str, check: &CheckResult) -> DecoderResult {
    let mut crack_result = CrackResult::new(&Decoder::default(), text.to_string());
    crack_result.checker_name = check.checker_name;
    DecoderResult {
        text: vec![text.to_string()],
        path: vec![crack_result],
    }
}

/// Runs the checkers on `text` the way the search does: Athena, or WaitAthena in
/// `top_results` mode.
#[cfg(not(target_family = "wasm"))]
fn check_plaintext(text: &str) -> CheckResult {
    check_plaintext_at(text, gibberish_or_not::Sensitivity::Medium)
}

/// [`check_plaintext`] with the English checker at `sensitivity`.
fn check_plaintext_at(text: &str, sensitivity: gibberish_or_not::Sensitivity) -> CheckResult {
    let config = get_config();

    if config.top_results {
        let wait_athena_checker = Checker::<WaitAthena>::new().with_sensitivity(sensitivity);
        wait_athena_checker.check(text)
    } else {
        let athena_checker = Checker::<Athena>::new().with_sensitivity(sensitivity);
        // `.*` matches the input too, but so would nearly every other crib of a letter or two
        let stakes = Some(std::sync::Arc::default());
        checkers::crib::with_stakes(stakes, || athena_checker.check(text))
    }
}

/// Stores a successful DecoderResult into the cache table
#[cfg(not(target_family = "wasm"))]
fn success_result_to_cache(
    text: &String,
    start_time: SystemTime,
    result: &DecoderResult,
) -> Result<usize, rusqlite::Error> {
    let stop_time = SystemTime::now();
    let execution_time_ms: i64 = match stop_time.duration_since(start_time) {
        Ok(duration) => duration.as_millis().try_into().unwrap_or(-2),
        Err(_) => {
            cli_pretty_printing::warning(
                "Stop time is less than start time. Clock may have gone backwards.",
            );
            -1
        }
    };
    let cache_entry = storage::database::CacheEntry {
        uuid: uuid::Uuid::new_v4(),
        encoded_text: String::from(text),
        decoded_text: match result.text.last() {
            Some(d_text) => String::from(d_text),
            None => String::new(),
        },
        path: result.path.clone(),
        execution_time_ms,
    };
    storage::database::insert_cache(&cache_entry)
}

/// DecoderResult is the result of decoders
#[derive(Debug, Clone)]
pub struct DecoderResult {
    /// The text we have from the decoder, as a vector
    /// because the decoder might return more than 1 text (caesar)
    pub text: Vec<String>,
    /// The list of decoders we have so far
    /// The CrackResult contains more than just each decoder, such as the keys used
    /// or the checkers used.
    pub path: Vec<CrackResult>,
}

/// Creates a default DecoderResult with Default as the text / path
impl Default for DecoderResult {
    fn default() -> Self {
        DecoderResult {
            text: vec!["Default".to_string()],
            path: vec![CrackResult::new(&Decoder::default(), "Default".to_string())],
        }
    }
}

/// Lets us create a new decoderResult with given text
impl DecoderResult {
    /// It's only used in tests so it thinks its dead code
    fn _new(text: &str) -> Self {
        DecoderResult {
            text: vec![text.to_string()],
            path: vec![CrackResult::new(&Decoder::default(), "Default".to_string())],
        }
    }
}

/// Clears the decoder success statistics the A* search keeps for the life of the
/// process, so the next search starts the way it would in a fresh `ciphey` process.
/// Benchmarks use it to make repeated searches comparable.
#[doc(hidden)]
pub fn reset_decoder_stats() {
    searchers::reset_decoder_stats();
}

/// Gets the test directory path
#[doc(hidden)]
#[cfg(not(target_family = "wasm"))]
pub fn get_test_dir_path() -> std::path::PathBuf {
    let mut path = dirs::home_dir().expect("Could not find home directory");
    path.push(".ciphey");
    path.push("test");
    path
}

/// Sets the global database path
#[doc(hidden)]
#[cfg(not(target_family = "wasm"))]
pub fn set_test_db_path() {
    // The library's own unit tests share the in-memory database of `storage::database`'s
    // tests: a file that another test's `TestDatabase` deletes could vanish mid-test
    if cfg!(test) {
        let path = std::path::PathBuf::from(storage::database::TEST_DB_PATH);
        let _ = crate::storage::database::DB_PATH.set(Some(path));
        return;
    }
    let mut path = get_test_dir_path();
    std::fs::create_dir_all(&path).expect("Could not create .ciphey directory");
    path.push("database.sqlite");
    let _ = crate::storage::database::DB_PATH.set(Some(path));
}

/// Helper struct for testing database
#[doc(hidden)]
#[cfg(not(target_family = "wasm"))]
pub struct TestDatabase {
    /// PathBuf to database file
    pub path: std::path::PathBuf,
}

#[doc(hidden)]
#[cfg(not(target_family = "wasm"))]
impl Default for TestDatabase {
    fn default() -> Self {
        *LIVE_TEST_DATABASES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) += 1;
        TestDatabase {
            path: get_test_dir_path(),
        }
    }
}

/// How many [`TestDatabase`]s are alive. Tests running in parallel share the one database
/// file, so only the last to finish removes it: removing it under another test failed that
/// test's [`set_test_db_path`] (the directory vanished while it was being created).
#[cfg(not(target_family = "wasm"))]
static LIVE_TEST_DATABASES: std::sync::Mutex<usize> = std::sync::Mutex::new(0);

#[doc(hidden)]
#[cfg(not(target_family = "wasm"))]
impl Drop for TestDatabase {
    fn drop(&mut self) {
        let mut live = LIVE_TEST_DATABASES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *live = live.saturating_sub(1);
        if *live > 0 {
            return;
        }
        let mut db_file_path = self.path.as_path().to_path_buf();
        db_file_path.push("database.sqlite");
        let _ = std::fs::remove_file(&db_file_path);
        let _ = std::fs::remove_dir(&self.path);
    }
}

#[cfg(test)]
#[serial_test::parallel]
mod tests {
    use super::perform_cracking;
    use crate::config::Config;
    use crate::{set_test_db_path, TestDatabase};

    #[test]
    fn test_perform_cracking_returns() {
        let _test_db = TestDatabase::default();
        set_test_db_path();

        let config = Config::default();
        perform_cracking("SGVscCBJIG5lZWQgc29tZWJvZHkh", config).unwrap();
    }

    #[test]
    fn test_perform_cracking_returns_failure() {
        let _test_db = TestDatabase::default();
        set_test_db_path();

        let config = Config::default();
        let result = perform_cracking("", config).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_perform_cracking_returns_successful_base64_reverse() {
        let _test_db = TestDatabase::default();
        set_test_db_path();

        let config = Config::default();
        let result = perform_cracking("aGVsbG8gdGhlcmUgZ2VuZXJhbA==", config).unwrap();
        assert!(result.is_some());
        assert!(result.unwrap().text[0] == "hello there general")
    }

    #[test]
    fn test_perform_cracking_decodes_long_base64() {
        // 966 characters of plaintext. Text between 821 and 5,000 characters used to be
        // rejected as a result, so this ran into the timeout.
        let _test_db = TestDatabase::default();
        set_test_db_path();

        let plaintext = "It was the best of times, it was the worst of times, it was the age of \
            wisdom, it was the age of foolishness, it was the epoch of belief. "
            .repeat(7);
        assert!(plaintext.len() > 900);
        let encoded = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(&plaintext)
        };
        let config = Config {
            // Unoptimised builds need a while for the first search step on this much text
            timeout: 60,
            ..Config::default()
        };
        let result = perform_cracking(&encoded, config).unwrap();
        let result = result.expect("the long Base64 should be decoded");
        assert_eq!(result.text[0], plaintext);
        assert_eq!(result.path.last().unwrap().decoder, "Base64");
    }

    #[test]
    fn test_perform_cracking_early_exit_if_input_is_plaintext() {
        let _test_db = TestDatabase::default();
        set_test_db_path();

        let config = Config::default();
        let result = perform_cracking("192.168.0.1", config).unwrap();
        // Since we are exiting early the path should be of length 1, which is 1 check (the Athena check)
        assert!(result.unwrap().path.len() == 1);
    }

    #[test]
    // Previously this would decode to `Fchohs as 13 dzoqsg!` because the English checker
    // wasn't that good, and Caesar returned the first shift it accepted
    fn test_perform_cracking_successfully_decode_caesar() {
        let _test_db = TestDatabase::default();
        set_test_db_path();

        let config = Config::default();
        let result = perform_cracking("Ebgngr zr 13 cynprf!", config).unwrap();
        // We return None since the input is the plaintext
        assert!(result.unwrap().text[0] == "Rotate me 13 places!");
    }

    #[test]
    fn test_perform_cracking_successfully_inputted_plaintext() {
        let _test_db = TestDatabase::default();
        set_test_db_path();

        let config = Config::default();
        let result = perform_cracking("Hello, World!", config).unwrap();
        // We return None since the input is the plaintext
        let res_unwrapped = result.unwrap();
        assert!(&res_unwrapped.text[0] == "Hello, World!");
        // Since our input is the plaintext we did not decode it
        // Therefore we return with the default decoder
        assert!(res_unwrapped.path[0].decoder == "Default decoder");
    }
}
