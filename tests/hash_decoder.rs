//! End-to-end tests for the wordlist hash cracker: the whole search, as the CLI runs it,
//! has to crack a hash down to its preimage, both from the built-in common-password list
//! and from a wordlist the user supplies with `--wordlist`.
//!
//! The in-process tests run one at a time: every search uses all cores, and side by side
//! on a slow CI runner they would slow each other down. They also share one global
//! `Config` (it is set once per process), so the `--wordlist` case, which needs a
//! different config, runs the `ciphey` binary instead.

use ciphey::config::Config;
use ciphey::perform_cracking;
use ciphey::storage::database::DB_PATH;
use ciphey::DecoderResult;
use serial_test::serial;

/// Runs the whole search on `text` with only the built-in wordlist and returns what it
/// found.
fn crack(text: &str) -> DecoderResult {
    // A fresh in-memory database each time, so the cache in ~/.ciphey can't stand in for
    // the search under test (see the gzip tests).
    let _ = DB_PATH.set(None);
    ciphey::reset_decoder_stats();
    let config = Config {
        timeout: 30,
        ..Config::default()
    };
    perform_cracking(text, config)
        .unwrap_or_else(|error| panic!("searching {text:?} failed: {error}"))
        .unwrap_or_else(|| panic!("the search found nothing for {text:?}"))
}

/// The names of the decoders the search used, in order.
fn path(result: &DecoderResult) -> Vec<&str> {
    result.path.iter().map(|step| step.decoder).collect()
}

#[test]
#[serial]
fn md5_from_builtin_list_is_cracked() {
    // MD5 of "password"
    let result = crack("5f4dcc3b5aa765d61d8327deb882cf99");
    assert_eq!(result.text[0], "password");
    assert_eq!(path(&result), ["Hash"]);
    assert_eq!(result.path[0].key.as_deref(), Some("MD5"));
}

#[test]
#[serial]
fn sha1_from_builtin_list_is_cracked() {
    // SHA-1 of "letmein"
    let result = crack("b7a875fc1ea228b9061041b7cec4bd3c52ab3ce3");
    assert_eq!(result.text[0], "letmein");
    assert_eq!(path(&result), ["Hash"]);
    assert_eq!(result.path[0].key.as_deref(), Some("SHA-1"));
}

#[test]
#[serial]
fn sha256_from_builtin_list_is_cracked() {
    // SHA-256 of "admin"
    let result = crack("8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918");
    assert_eq!(result.text[0], "admin");
    assert_eq!(path(&result), ["Hash"]);
    assert_eq!(result.path[0].key.as_deref(), Some("SHA-256"));
}

#[test]
#[serial]
#[cfg(unix)] // ciphey can't be given a temporary home directory on Windows
fn md5_from_user_wordlist_is_cracked() {
    // MD5 of a word that is only in the supplied wordlist, not the built-in list. The
    // config is global to a process, so this runs the ciphey binary to give the search a
    // --wordlist the in-process tests above don't set.
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("ciphey-hash-{}", std::process::id()));
    std::fs::create_dir_all(dir.join(".ciphey")).unwrap();
    // An empty config file skips the first-run setup
    std::fs::write(dir.join(".ciphey").join("config.toml"), "").unwrap();
    let wordlist = dir.join("wordlist.txt");
    std::fs::write(&wordlist, "nope\ncorrecthorsebatterystaple\nalso-nope\n").unwrap();

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ciphey"))
        .args(["-d", "--wordlist"])
        .arg(&wordlist)
        .arg("-t")
        // MD5 of "correcthorsebatterystaple"
        .arg("e9f5bd2bae1c70770ff8c6e6cf2d7b76")
        .env("HOME", &dir)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("could not run ciphey");
    let _ = std::fs::remove_dir_all(&dir);

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}");
    assert!(stdout.contains("correcthorsebatterystaple"), "{stdout}");
    assert!(stdout.contains("Hash"), "{stdout}");
}
