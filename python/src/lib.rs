//! Ciphey for Python: the extension module `ciphey._ciphey` of the Python package `ciphey`.
//!
//! Its functions are the tools of `ciphey-mcp`, and answer with the same JSON as Python
//! dictionaries. `docs/python.md` has the API, and how the package is built and released.
//!
//! The library's settings (the crib, the timeout) are the process's, so calls take turns: a
//! call waits for the one that another thread is running. Python's global lock is free while
//! Ciphey works.

use std::any::Any;
use std::ffi::OsString;
use std::io::Write;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Mutex, MutexGuard, OnceLock, TryLockError};
use std::time::Duration;

use ciphey::agent::encode::EncodeOptions;
use ciphey::agent::extract::ExtractOptions;
use ciphey::agent::guard::GuardOptions;
use ciphey::agent::verify::ClaimedStep;
use ciphey::agent::{DecodeWithOutput, DecoderList, DetectOutput};
use ciphey::config::Config;
use ciphey::detection::{CheckerKind, DetectOptions, Sensitivity};
use ciphey::search::SearchState;
use ciphey::{CipheyError, DecodeOptions, Search, SearchOptions};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use serde::Serialize;

/// How long `decode` searches before it lets Python handle signals, such as Ctrl-C.
const STEP: Duration = Duration::from_millis(50);

/// How long a call sleeps before it looks again whether it is its turn.
const TURN_POLL: Duration = Duration::from_millis(5);

/// Waits until no other call runs. The next call can start once the guard is dropped.
///
/// It never blocks while it holds Python's global lock: the call that is running needs that
/// lock to finish.
fn turn(py: Python<'_>) -> PyResult<MutexGuard<'static, ()>> {
    /// Held by the call that is running.
    static RUNNING: Mutex<()> = Mutex::new(());
    /// The process that used Ciphey first.
    static OWNER: OnceLock<u32> = OnceLock::new();

    let process = std::process::id();
    let owner = *OWNER.get_or_init(|| {
        // No cache in ~/.ciphey, and nothing is printed or asked
        let _ = ciphey::storage::database::DB_PATH.set(None);
        ciphey::config::set_global_config(Config {
            api_mode: true,
            human_checker_on: false,
            ..Config::default()
        });
        process
    });
    if owner != process {
        return Err(PyRuntimeError::new_err(
            "ciphey was used before this process was forked, and its threads don't survive a \
             fork. Start processes with multiprocessing.get_context(\"spawn\"), or use ciphey \
             only in the child processes",
        ));
    }
    loop {
        match RUNNING.try_lock() {
            Ok(guard) => return Ok(guard),
            // It guards no data that a panic could have left broken
            Err(TryLockError::Poisoned(poisoned)) => return Ok(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => {
                py.detach(|| std::thread::sleep(TURN_POLL));
                py.check_signals()?;
            }
        }
    }
}

/// Runs `work` without Python's global lock. A panic, a bug in a decoder, is a
/// `RuntimeError`.
fn detached<T: Send>(py: Python<'_>, work: impl FnOnce() -> T + Send) -> PyResult<T> {
    py.detach(|| catch_unwind(AssertUnwindSafe(work)))
        .map_err(|panic| {
            PyRuntimeError::new_err(format!("ciphey crashed: {}", panic_message(&*panic)))
        })
}

/// What a panic said.
fn panic_message(panic: &(dyn Any + Send)) -> &str {
    if let Some(message) = panic.downcast_ref::<String>() {
        message
    } else {
        panic.downcast_ref::<&str>().copied().unwrap_or("panic")
    }
}

/// Runs `work` with `options` as the settings of the decoders and their checks, like a new
/// `ciphey` process, and returns its answer as Python objects.
fn answer<'py, T: Serialize + Send>(
    py: Python<'py>,
    options: SearchOptions,
    work: impl FnOnce(&Search) -> Result<T, CipheyError> + Send,
) -> PyResult<Bound<'py, PyAny>> {
    let _turn = turn(py)?;
    // A new search puts its options in place and forgets what earlier calls worked out. This
    // one never runs
    let output = detached(py, || work(&Search::new("", options)?))?.map_err(invalid)?;
    to_python(py, &output)
}

/// The options of a call with the crib `regex`.
fn with_crib(regex: Option<&str>) -> PyResult<SearchOptions> {
    let options = SearchOptions::new();
    match regex {
        Some(pattern) => options.regex(pattern).map_err(invalid),
        None => Ok(options),
    }
}

/// The error for an argument Ciphey can't use: an unknown decoder, a bad key or regex, ...
fn invalid(error: CipheyError) -> PyErr {
    PyValueError::new_err(error.to_string())
}

/// `value` as Python objects, by way of JSON.
fn to_python<'py>(py: Python<'py>, value: &impl Serialize) -> PyResult<Bound<'py, PyAny>> {
    let json = serde_json::to_string(value)
        .map_err(|error| PyRuntimeError::new_err(format!("ciphey's answer: {error}")))?;
    py.import("json")?.call_method1("loads", (json,))
}

/// A key: text, or a number such as a Caesar shift.
#[derive(FromPyObject)]
enum Key {
    /// `"LEMON"` or `"13"`
    #[pyo3(transparent, annotation = "str")]
    Text(String),
    /// `13`
    #[pyo3(transparent, annotation = "int")]
    Number(i64),
}

impl From<Key> for String {
    fn from(key: Key) -> Self {
        match key {
            Key::Text(text) => text,
            Key::Number(number) => number.to_string(),
        }
    }
}

/// A step of the path that `verify` checks: a dictionary, such as a step of `decode`'s `path`.
#[derive(FromPyObject)]
#[pyo3(from_item_all)]
struct Step {
    /// The decoder's name.
    decoder: String,
    /// Its key, for a cipher.
    #[pyo3(default)]
    key: Option<Key>,
}

/// Decodes or decrypts text when you don't know how it was encoded.
///
/// Searches chains of decoders for up to timeout_secs seconds and returns the answer: its
/// status is "decoded", "not_found" or "timed_out", and plaintext is None unless it is
/// "decoded". Without a plaintext, near_misses has readings that were rejected and next_steps
/// has calls that may find it. With regex, a crib such as r"flag\{", only text it matches is
/// plaintext.
#[pyfunction]
#[pyo3(signature = (text, *, timeout_secs = 10, regex = None))]
fn decode(
    py: Python<'_>,
    text: String,
    timeout_secs: u32,
    regex: Option<String>,
) -> PyResult<Bound<'_, PyAny>> {
    let options = with_crib(regex.as_deref())?
        .timeout(Duration::from_secs(timeout_secs.into()))
        // The search tree isn't reported
        .preview_chars(0);
    let _turn = turn(py)?;
    let mut search = detached(py, || Search::new(&text, options))?.map_err(invalid)?;
    while search.state() == SearchState::Running {
        detached(py, || search.step(STEP))?;
        py.check_signals()?;
    }
    let output = detached(py, || search.into_answer())?;
    to_python(py, &output)
}

/// Runs one decoder, chosen by its id, name or alias (see list_decoders).
///
/// Without a key it decodes the text, or cracks the cipher; with one it decrypts. Returns
/// every candidate decoding, and which of them passes the plaintext checks.
#[pyfunction]
#[pyo3(signature = (decoder, text, *, key = None, regex = None))]
fn decode_with(
    py: Python<'_>,
    decoder: String,
    text: String,
    key: Option<Key>,
    regex: Option<String>,
) -> PyResult<Bound<'_, PyAny>> {
    let options = match key {
        Some(key) => DecodeOptions::with_key(key),
        None => DecodeOptions::default().best_guesses(true),
    };
    answer(py, with_crib(regex.as_deref())?, move |search| {
        search
            .run_decoder_with(&decoder, &text, &options)
            .map(DecodeWithOutput::from_decoded)
    })
}

/// Says whether text already is plaintext, and what it is, without decoding it.
///
/// checkers are any of "lemmeknow", "json", "password", "english" and "code", by default all
/// of them. sensitivity is the English checker's: "low" (the strictest), "medium" or "high".
/// A regex on its own is the only check.
#[pyfunction]
#[pyo3(signature = (text, *, checkers = None, sensitivity = "medium".to_string(), regex = None), text_signature = "(text, *, checkers=None, sensitivity=\"medium\", regex=None)")]
fn detect_plaintext(
    py: Python<'_>,
    text: String,
    checkers: Option<Vec<String>>,
    sensitivity: String,
    regex: Option<String>,
) -> PyResult<Bound<'_, PyAny>> {
    let sensitivity = match sensitivity.as_str() {
        "low" => Sensitivity::Low,
        "medium" => Sensitivity::Medium,
        "high" => Sensitivity::High,
        other => {
            return Err(PyValueError::new_err(format!(
                "sensitivity must be \"low\", \"medium\" or \"high\", not {other:?}"
            )))
        }
    };
    let mut options = DetectOptions::new().sensitivity(sensitivity);
    let crib = regex.as_ref().map(|_| CheckerKind::Regex);
    if let Some(pattern) = &regex {
        options = options.regex(pattern).map_err(invalid)?;
    }
    if let Some(names) = checkers {
        let chosen = names
            .iter()
            .map(|name| name.parse())
            .collect::<Result<Vec<CheckerKind>, _>>()
            .map_err(invalid)?;
        options = options.checkers(crib.into_iter().chain(chosen));
    }
    answer(py, SearchOptions::new(), move |_| {
        Ok(DetectOutput::new(&text, &options))
    })
}

/// Lists the decoders, each with the id and aliases that decode_with takes and, for a cipher,
/// how to write its key.
#[pyfunction]
fn list_decoders(py: Python<'_>) -> PyResult<Bound<'_, PyAny>> {
    to_python(py, &DecoderList::all().decoders)
}

/// Says what a string is, without decoding it: ranked guesses that it is an encoding, a hash,
/// a format, a cipher or random, each with a confidence and the evidence.
#[pyfunction]
fn identify(py: Python<'_>, text: String) -> PyResult<Bound<'_, PyAny>> {
    answer(py, SearchOptions::new(), move |_| {
        Ok(ciphey::agent::identify::identify(&text))
    })
}

/// Finds the encoded parts of a longer text, such as a log or an email, and decodes each one.
///
/// timeout_secs is for all the searches together. With decode=False it only finds the parts.
#[pyfunction]
#[pyo3(signature = (text, *, max_spans = 20, decode = true, timeout_secs = 10))]
fn extract(
    py: Python<'_>,
    text: String,
    max_spans: usize,
    decode: bool,
    timeout_secs: u32,
) -> PyResult<Bound<'_, PyAny>> {
    let mut options = ExtractOptions::default();
    options.max_spans = max_spans;
    options.decode = decode;
    options.search_budget = Duration::from_secs(timeout_secs.into());
    answer(py, SearchOptions::new(), move |_| {
        Ok(ciphey::agent::extract::extract(&text, &options))
    })
}

/// Checks a whole message that you don't trust: decodes everything hidden in it, and flags
/// instructions to an AI model, secrets, shell commands, URLs and IP addresses.
///
/// timeout_secs is for all the searches together. With redact_secrets=True the answer has the
/// message without its secrets, as redacted.
#[pyfunction]
#[pyo3(signature = (text, *, redact_secrets = false, max_spans = 100, timeout_secs = 10))]
fn guard(
    py: Python<'_>,
    text: String,
    redact_secrets: bool,
    max_spans: usize,
    timeout_secs: u32,
) -> PyResult<Bound<'_, PyAny>> {
    let mut options = GuardOptions::default();
    options.redact_secrets = redact_secrets;
    options.max_spans = max_spans;
    options.search_budget = Duration::from_secs(timeout_secs.into());
    answer(py, SearchOptions::new(), move |_| {
        Ok(ciphey::agent::guard::guard(&text, &options))
    })
}

/// Takes a structured string apart: a JSON Web Token, a Chrome origin trial token, a URL, a
/// UUID, a Unix timestamp, an IP address, or Base64 or hex of a file. Any text gets statistics, such as its entropy.
#[pyfunction]
fn explain(py: Python<'_>, text: String) -> PyResult<Bound<'_, PyAny>> {
    answer(py, SearchOptions::new(), move |_| {
        Ok(ciphey::agent::explain::explain(&text))
    })
}

/// Encodes or encrypts text: the reverse of decode_with, with the same decoders and keys.
#[pyfunction]
#[pyo3(signature = (decoder, text, *, key = None))]
fn encode(
    py: Python<'_>,
    decoder: String,
    text: String,
    key: Option<Key>,
) -> PyResult<Bound<'_, PyAny>> {
    let options = match key {
        Some(key) => EncodeOptions::with_key(key),
        None => EncodeOptions::default(),
    };
    answer(py, SearchOptions::new(), move |_| {
        ciphey::agent::encode::encode(&decoder, &text, &options)
    })
}

/// Checks a decoding: replays path, a list of {"decoder": ..., "key": ...} such as the path of
/// decode's answer, on text, and compares the result with plaintext if you give one.
#[pyfunction]
#[pyo3(signature = (text, path, *, plaintext = None))]
fn verify(
    py: Python<'_>,
    text: String,
    path: Vec<Step>,
    plaintext: Option<String>,
) -> PyResult<Bound<'_, PyAny>> {
    let path: Vec<ClaimedStep> = path
        .into_iter()
        .map(|step| ClaimedStep {
            decoder: step.decoder,
            key: step.key.map(String::from),
        })
        .collect();
    answer(py, SearchOptions::new(), move |_| {
        Ok(ciphey::agent::verify::verify(
            &text,
            &path,
            plaintext.as_deref(),
        ))
    })
}

/// Runs the ciphey command with args, the program's name first, and returns its exit code.
#[pyfunction]
fn run_cli(py: Python<'_>, args: Vec<OsString>) -> i32 {
    py.detach(|| {
        let code = ciphey::cli::run(args);
        // Rust flushes its stdout when a Rust program ends, and this one is Python
        let _ = std::io::stdout().flush();
        code
    })
}

/// The extension module.
#[pymodule]
mod _ciphey {
    #[pymodule_export]
    use super::{
        decode, decode_with, detect_plaintext, encode, explain, extract, guard, identify,
        list_decoders, run_cli, verify,
    };

    /// The version of the Python package.
    #[pymodule_export]
    #[allow(non_upper_case_globals)]
    const __version__: &str = env!("CARGO_PKG_VERSION");

    /// The version of the Rust crate it is built from.
    #[pymodule_export]
    #[allow(non_upper_case_globals)]
    const crate_version: &str = ciphey::VERSION;
}
