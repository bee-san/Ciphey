//! End-to-end tests that run the `ciphey` binary.
//!
//! Every test gets its own temporary home directory containing a ciphey config file,
//! so the interactive first-run setup is skipped and the cache starts out empty.
//!
//! On Windows `dirs::home_dir()` ignores `HOME`, so ciphey can't be pointed at a
//! temporary home directory there and these tests only run on Unix.
#![cfg(unix)]

use std::fmt;
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// How long a single ciphey run may take before the test fails.
/// Generous because CI runners are slow; the timeouts used below are 1-2 seconds.
const DEADLINE: Duration = Duration::from_secs(60);

/// A temporary home directory with a ciphey config file, removed when dropped.
struct TempHome {
    /// Path to the temporary home directory
    path: PathBuf,
}

impl TempHome {
    /// Creates a home directory whose `.ciphey/config.toml` is empty, so every setting
    /// has its default value.
    fn new(name: &str) -> Self {
        Self::with_config(name, "")
    }

    /// Creates a home directory whose `.ciphey/config.toml` contains `config`.
    /// It lives in Cargo's scratch directory for integration tests (`target/tmp`).
    fn with_config(name: &str, config: &str) -> Self {
        let home = Self::without_config(name);
        fs::create_dir_all(home.path.join(".ciphey")).expect("Could not create temporary home");
        fs::write(home.path.join(".ciphey").join("config.toml"), config)
            .expect("Could not create config file");
        home
    }

    /// Creates an empty home directory, as on ciphey's first run.
    fn without_config(name: &str) -> Self {
        let dir_name = format!("ciphey-cli-{}-{}", name, std::process::id());
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(dir_name);
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("Could not create temporary home");
        TempHome { path }
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// What a finished ciphey run printed.
struct Output {
    /// Exit code, or None if ciphey was killed by a signal
    code: Option<i32>,
    /// Everything printed to stdout
    stdout: String,
    /// Everything printed to stderr
    stderr: String,
}

impl fmt::Display for Output {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "exit code: {:?}\n--- stdout ---\n{}\n--- stderr ---\n{}",
            self.code, self.stdout, self.stderr
        )
    }
}

/// Reads a pipe to the end on another thread, so ciphey never blocks on a full pipe.
fn read_in_background(mut pipe: impl Read + Send + 'static) -> thread::JoinHandle<String> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = pipe.read_to_end(&mut bytes);
        String::from_utf8_lossy(&bytes).into_owned()
    })
}

/// Runs ciphey with `args` and no stdin, failing the test if it doesn't exit within
/// [`DEADLINE`].
fn run(home: &TempHome, args: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ciphey"))
        .args(args)
        .env("HOME", &home.path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Could not run ciphey");
    let stdout = read_in_background(child.stdout.take().expect("stdout is piped"));
    let stderr = read_in_background(child.stderr.take().expect("stderr is piped"));

    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("Could not wait for ciphey") {
            break status;
        }
        if started.elapsed() > DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            panic!("ciphey {args:?} was still running after {DEADLINE:?}");
        }
        thread::sleep(Duration::from_millis(20));
    };

    Output {
        code: status.code(),
        stdout: stdout.join().expect("stdout reader panicked"),
        stderr: stderr.join().expect("stderr reader panicked"),
    }
}

#[test]
fn top_results_mode_exits_when_the_timer_expires() {
    // Used to hang forever: the search thread blocked sending a result into a full
    // channel while the main thread waited for it to finish.
    let home = TempHome::new("top-results-exits");
    let output = run(
        &home,
        &["--top-results", "-c", "1", "-t", "SGVsbG8sIFdvcmxkIQ=="],
    );
    assert_eq!(output.code, Some(0), "{output}");
    assert!(
        output.stdout.contains("List of Possible Plaintexts"),
        "{output}"
    );
    assert!(output.stdout.contains("Hello, World!"), "{output}");
}

/// Two hashes from Discord, for which ciphey only said that it couldn't decode them.
#[test]
fn a_hash_is_named_when_nothing_decodes() {
    let home = TempHome::new("names-hashes");
    for (hash, best) in [
        (
            "1e743ed952f1091ef677b8ffad29ef46",
            "  MD5 (hashcat mode 0, john format raw-md5)\n",
        ),
        (
            "lbyjpfdh38hec",
            "  DES(Unix) (hashcat mode 1500, john format descrypt)\n",
        ),
    ] {
        let output = run(&home, &["-d", "-t", hash]);
        assert_eq!(output.code, Some(0), "{output}");
        // Scripts know a failure by this line, so the hash comes after it
        let failed = "ciphey has failed to decode the text.\nIt could be a hash:\n";
        assert!(output.stdout.contains(failed), "{output}");
        assert!(output.stdout.contains(best), "{output}");
        assert!(!output.stdout.contains("The plaintext is"), "{output}");

        // API mode prints nothing, as before
        let output = run(&home, &["-d", "-a", "true", "-t", hash]);
        assert_eq!(output.stdout, "", "{output}");
    }

    // No hash is an emoji
    let output = run(&home, &["-d", "-c", "1", "-t", "🔑🔑🔑"]);
    assert!(
        output.stdout.contains("failed to decode the text"),
        "{output}"
    );
    assert!(!output.stdout.contains("could be a hash"), "{output}");
}

#[test]
fn cli_options_apply_with_enhanced_detection() {
    // --enable-enhanced-detection prints a message before the config is set, which used
    // to lock in the default config so every other CLI option was silently ignored.
    let home = TempHome::new("api-mode-enhanced-detection");
    let output = run(
        &home,
        &[
            "-a",
            "true",
            "-d",
            "--enable-enhanced-detection",
            "-t",
            "aGVsbG8gd29ybGQ=",
        ],
    );
    assert_eq!(output.code, Some(0), "{output}");
    assert_eq!(
        output.stdout, "",
        "API mode must not print to stdout\n{output}"
    );
}

#[test]
fn cli_options_apply_with_unknown_config_keys() {
    // Same bug, triggered by the warning about an unknown key in config.toml
    let home = TempHome::with_config("api-mode-unknown-key", "not_a_real_key = 1\n");
    let output = run(&home, &["-a", "true", "-d", "-t", "aGVsbG8gd29ybGQ="]);
    assert_eq!(output.code, Some(0), "{output}");
    assert!(output.stderr.contains("not_a_real_key"), "{output}");
    assert_eq!(
        output.stdout, "",
        "API mode must not print to stdout\n{output}"
    );
}

/// A crib no decoding of `hello world` matches, even by chance.
const CRIB_NOTHING_MATCHES: &str = "^xyzzy plugh$";

#[test]
fn regex_crib_is_respected() {
    // The simplesubstitution decoder used to declare success without asking the checker,
    // so the search returned junk like "W T" even though it doesn't match the crib. The
    // crib is long: a short one like `^xyz` is matched by some junk candidate of a fast
    // enough search (`xyzB2kBB9Ns8Jbk=` from railfence -> Keyboard layout -> caesar).
    let home = TempHome::new("regex-crib");
    let output = run(
        &home,
        &[
            "-d",
            "-c",
            "2",
            "--regex",
            CRIB_NOTHING_MATCHES,
            "-t",
            "aGVsbG8gd29ybGQ=",
        ],
    );
    assert_eq!(output.code, Some(0), "{output}");
    assert!(!output.stdout.contains("The plaintext is"), "{output}");
    assert!(output.stdout.contains("failed to decode"), "{output}");
}

#[test]
fn first_run_without_a_terminal_uses_the_defaults() {
    // stdin isn't a terminal, so the first-run setup can't ask its questions. It used to
    // ask anyway, and at the end of stdin asked again until the stack overflowed.
    let home = TempHome::without_config("first-run-no-terminal");
    for _ in 0..2 {
        let output = run(
            &home,
            &["-d", "-c", "5", "-t", "aGVsbG8gdGhlcmUgZ2VuZXJhbA=="],
        );
        assert_eq!(output.code, Some(0), "{output}");
        assert!(output.stdout.contains("hello there general"), "{output}");
        assert!(!output.stdout.contains("first time"), "{output}");
        // Nothing is saved, so a run from a terminal still asks
        assert!(!home.path.join(".ciphey").join("config.toml").exists());
    }
}

#[test]
fn human_checker_rejection_is_final() {
    // stdin is empty, so every prompt is answered "no". Caesar finds the plaintext first
    // and it's rejected; when Vigenere found the same text later the human checker used
    // to accept it without asking, because that prompt had already been shown.
    let home = TempHome::new("human-checker-rejection");
    let output = run(
        &home,
        &[
            "-c",
            "2",
            "-t",
            "Uryyb jbeyq, guvf vf n grfg bs gur uhzna purpxre",
        ],
    );
    assert_eq!(output.code, Some(0), "{output}");
    assert!(output.stdout.contains("Possible plaintext"), "{output}");
    assert!(!output.stdout.contains("The plaintext is"), "{output}");
}

#[test]
fn json_output_to_a_closed_pipe_is_not_a_crash() {
    let home = TempHome::new("closed-pipe");
    for args in [
        &["--json", "-c", "2", "--text", "aGVsbG8gd29ybGQ="][..],
        &["--explain", "--text", "1700000000"][..],
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ciphey"))
            .args(args)
            .env("HOME", &home.path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("Could not run ciphey");
        // The reader goes away before ciphey prints, like `ciphey --json ... | head -c 0`
        drop(child.stdout.take());
        let stderr = read_in_background(child.stderr.take().expect("stderr is piped"));
        let status = child.wait().expect("Could not wait for ciphey");
        let stderr = stderr.join().expect("stderr reader panicked");
        assert!(!stderr.contains("panicked"), "{args:?}: {stderr}");
        assert_ne!(status.code(), Some(101), "{args:?}: {stderr}");
    }
}

#[test]
fn missing_input_is_a_usage_error() {
    // Used to panic ("Error. No input was provided") and exit with 101
    let home = TempHome::new("missing-input");
    let output = run(&home, &[]);
    assert_eq!(output.code, Some(2), "{output}");
    assert!(output.stderr.contains("--text"), "{output}");
    assert!(!output.stderr.contains("panicked"), "{output}");
}

#[test]
fn usage_errors_are_json_in_json_mode() {
    let home = TempHome::new("json-usage-error");
    for args in [
        &["--json"][..],
        &["--json", "--no-such-flag", "-t", "x"][..],
        &["--extract", "-t", "x", "-f", "y"][..],
    ] {
        let output = run(&home, args);
        assert_eq!(output.code, Some(2), "{args:?}: {output}");
        let answer: serde_json::Value = serde_json::from_str(output.stdout.trim())
            .unwrap_or_else(|error| panic!("{args:?}: not JSON ({error}): {output}"));
        let message = answer["error"].as_str().unwrap_or_default();
        assert!(
            !message.is_empty() && !message.contains('\n'),
            "{args:?}: {output}"
        );
    }
    // Without JSON, clap's own message
    let output = run(&home, &["--no-such-flag", "-t", "x"]);
    assert_eq!(output.code, Some(2), "{output}");
    assert!(output.stdout.is_empty(), "{output}");
    assert!(output.stderr.contains("--no-such-flag"), "{output}");
}

#[test]
fn text_may_start_with_a_hyphen() {
    // Morse code does; it used to be taken for an unknown option
    let home = TempHome::new("hyphen-text");
    let output = run(&home, &["--json", "-c", "5", "-t", "-- --- .-. ... ."]);
    assert_eq!(output.code, Some(0), "{output}");
    assert!(
        output.stdout.contains("\"plaintext\":\"MORSE\""),
        "{output}"
    );
}

/// From Discord: every character of Base58 once, so there is nothing to decode.
#[test]
fn an_alphabet_is_named_when_nothing_decodes() {
    let home = TempHome::new("names-alphabets");
    let alphabet = "Jf2Pk7UqCZvHe1Nj6TpBYuGdzMi5SoAXtFcyLh4Rn9WsEbxKg3Qm8VrDaw";
    let output = run(&home, &["-d", "-t", alphabet]);
    assert_eq!(output.code, Some(0), "{output}");
    // Scripts know a failure by this line
    let failed = "ciphey has failed to decode the text.\n";
    assert!(output.stdout.contains(failed), "{output}");
    let named = "This is the Base58 alphabet in another order: every 21st character of the usual order, starting at J.";
    assert!(output.stdout.contains(named), "{output}");

    // API mode prints nothing, as before
    let output = run(&home, &["-d", "-a", "true", "-t", alphabet]);
    assert_eq!(output.stdout, "", "{output}");
}

/// From Discord: reversed Base85 around letters and digits that nobody can read.
#[test]
fn outer_layers_and_weak_matches_are_printed() {
    let home = TempHome::new("outer-layers");
    let input = include_str!("data/reversed_base85.txt");
    let output = run(&home, &["-d", "-c", "8", "-r", "(?i)the", "-t", input]);
    assert_eq!(output.code, Some(0), "{output}");
    let failed = "ciphey has failed to decode the text.\n";
    assert!(output.stdout.contains(failed), "{output}");
    let layers = "The outer layers are certain: Reverse, then Base85.";
    assert!(output.stdout.contains(layers), "{output}");
    let inside = include_str!("data/reversed_base85_inside.txt");
    assert!(output.stdout.contains(inside), "{output}");
    let rejected = "Rejected, though it matches the crib";
    assert!(output.stdout.contains(rejected), "{output}");
}

#[test]
fn version_is_printed() {
    let home = TempHome::new("version");
    let output = run(&home, &["--version"]);
    assert_eq!(output.code, Some(0), "{output}");
    assert!(output.stdout.starts_with("ciphey "), "{output}");
}

#[test]
fn malformed_config_file_falls_back_to_defaults() {
    // A value of the wrong type in config.toml used to panic at startup
    let home = TempHome::with_config("malformed-config", "timeout = \"ten\"\n");
    let output = run(&home, &["-d", "-t", "aGVsbG8gd29ybGQ="]);
    assert_eq!(output.code, Some(0), "{output}");
    assert!(
        output.stderr.contains("Error parsing config file"),
        "{output}"
    );
    assert!(!output.stderr.contains("panicked"), "{output}");
    assert!(output.stdout.contains("hello world"), "{output}");
}

#[test]
fn wordlist_words_after_a_line_that_is_not_utf8_are_used() {
    // Loading a wordlist used to stop at the first line that isn't UTF-8 (rockyou.txt
    // has some), silently dropping every word after it. This word is only identified
    // as plaintext through the wordlist.
    let home = TempHome::new("wordlist-not-utf8");
    let wordlist = home.path.join("wordlist.txt");
    fs::write(&wordlist, b"\xe9t\xe9\nzqxjvkwpfb\n").expect("Could not write wordlist");
    let wordlist = wordlist.to_str().expect("temporary path is UTF-8");

    // "zqxjvkwpfb" in Base64
    let output = run(
        &home,
        &[
            "-d",
            "-c",
            "2",
            "--wordlist",
            wordlist,
            "-t",
            "enF4anZrd3BmYg==",
        ],
    );
    assert_eq!(output.code, Some(0), "{output}");
    assert!(output.stdout.contains("zqxjvkwpfb"), "{output}");
}

#[test]
fn top_results_can_be_set_in_the_config_file() {
    // The CLI used to overwrite the config file's top_results with the --top-results
    // flag, so `top_results = true` (what the first-run setup offers) had no effect.
    let home = TempHome::with_config("top-results-config", "top_results = true\n");
    let output = run(&home, &["-c", "1", "-t", "SGVsbG8sIFdvcmxkIQ=="]);
    assert_eq!(output.code, Some(0), "{output}");
    assert!(
        output.stdout.contains("List of Possible Plaintexts"),
        "{output}"
    );
}

#[test]
fn top_results_mode_lists_results_when_the_input_is_cached() {
    let home = TempHome::new("top-results-cached");
    // Decode normally first so the plaintext is in the cache
    let first = run(&home, &["-d", "-t", "SGVsbG8sIFdvcmxkIQ=="]);
    assert!(first.stdout.contains("Hello, World!"), "{first}");

    // Used to return the cached result straight away, and as top results mode only
    // prints when the search timer expires, nothing at all was printed
    let second = run(
        &home,
        &["--top-results", "-c", "1", "-t", "SGVsbG8sIFdvcmxkIQ=="],
    );
    assert_eq!(second.code, Some(0), "{second}");
    assert!(
        second.stdout.contains("List of Possible Plaintexts"),
        "{second}"
    );
    assert!(second.stdout.contains("Hello, World!"), "{second}");
}

#[test]
fn cached_plaintext_must_match_the_regex_crib() {
    let home = TempHome::new("regex-crib-cached");
    // Decode normally first so the plaintext is in the cache
    let first = run(&home, &["-d", "-t", "aGVsbG8gd29ybGQ="]);
    assert!(first.stdout.contains("hello world"), "{first}");

    // "hello world" doesn't match the crib, but used to be returned from the cache
    let second = run(
        &home,
        &[
            "-d",
            "-c",
            "1",
            "--regex",
            CRIB_NOTHING_MATCHES,
            "-t",
            "aGVsbG8gd29ybGQ=",
        ],
    );
    assert_eq!(second.code, Some(0), "{second}");
    assert!(!second.stdout.contains("The plaintext is"), "{second}");
}

#[test]
fn ascii85_issue_example_is_cracked_with_a_crib() {
    // The example from https://github.com/bee-san/Ciphey/issues/926. Athena doesn't
    // recognise this pangram as English, so the crib is what identifies the plaintext.
    let home = TempHome::new("ascii85-crib");
    let output = run(
        &home,
        &[
            "-d",
            "--regex",
            "^Sphinx",
            "-t",
            r#"<~;fHDaDKm:BAftQ!@:O'qEHP]1FF#J\C3='"AKYi8+Eh[I/c~>"#,
        ],
    );
    assert_eq!(output.code, Some(0), "{output}");
    assert!(
        output
            .stdout
            .contains("Sphinx of black quartz, judge my vow."),
        "{output}"
    );
    assert!(output.stdout.contains("Ascii85"), "{output}");
}

/// The example token from jwt.io
const JWT_IO_TOKEN: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

#[test]
fn regex_crib_is_checked_against_jwt_claims() {
    // A crib anchored to a claim doesn't match the whole payload, so the JWT decoder
    // checks the crib against the payload's string values too
    let home = TempHome::new("jwt-regex-crib-claim");
    let output = run(
        &home,
        &[
            "-d",
            "-c",
            "2",
            "--regex",
            r"^flag\{.*\}$",
            "-t",
            // {"alg":"none","typ":"JWT"} . {"flag":"flag{jwt_is_not_encryption}"} .
            "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJmbGFnIjoiZmxhZ3tqd3RfaXNfbm90X2VuY3J5cHRpb259In0.",
        ],
    );
    assert_eq!(output.code, Some(0), "{output}");
    assert!(output.stdout.contains("The plaintext is"), "{output}");
    assert!(
        output
            .stdout
            .contains(r#"{"flag":"flag{jwt_is_not_encryption}"}"#),
        "{output}"
    );
}

#[test]
fn jwt_does_not_bypass_the_regex_crib() {
    // Without a crib a well-formed JWT is accepted on its structure. With one, only a
    // match may end the search.
    let home = TempHome::new("jwt-regex-crib-respected");
    let output = run(
        &home,
        &["-d", "-c", "1", "--regex", "^xyz", "-t", JWT_IO_TOKEN],
    );
    assert_eq!(output.code, Some(0), "{output}");
    assert!(!output.stdout.contains("The plaintext is"), "{output}");
}

#[test]
fn human_checker_is_asked_about_the_decoded_jwt() {
    // stdin is empty, so the prompt is answered "no". The human is asked about the whole
    // payload as a JSON Web Token, not about the claim "1234567890" (which the LemmeKnow
    // checker takes for a phone number).
    let home = TempHome::new("jwt-human-checker");
    let output = run(&home, &["-c", "1", "-t", JWT_IO_TOKEN]);
    assert_eq!(output.code, Some(0), "{output}");
    assert!(output.stdout.contains("JSON Web Token"), "{output}");
    assert!(
        output
            .stdout
            .contains(r#"{"sub":"1234567890","name":"John Doe","iat":1516239022}"#),
        "{output}"
    );
    assert!(!output.stdout.contains("Phone Number"), "{output}");
}
