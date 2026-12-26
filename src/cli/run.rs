//! What the `ciphey` command does: the binary runs it, and so does the `ciphey` command of the
//! Python package.

use std::ffi::OsString;

use super::{exit_with_json_error, parse_cli_from, print_json_line, AgentTool};
use crate::agent::decode::hash_types;
use crate::agent::{explain, extract, guard, identify, DecodeOutput, DecodeStatus};
use crate::cli_pretty_printing::{
    failed_to_decode, failed_to_decode_hash, program_exiting_successful_decoding, success,
};
use crate::config::{set_global_config, Config};
use crate::{perform_cracking_with_report, CipheyError, SearchReport};

/// Runs the `ciphey` command with `args`, the program's name first, and returns its exit code.
///
/// It is the whole program: a usage error, `--help` and an unreadable file end the process, and
/// the options are the process's config, so call it once.
pub fn run(args: impl IntoIterator<Item = OsString>) -> i32 {
    // Turn CLI arguments into a library object
    let request = parse_cli_from(args);
    if request.json {
        // No database path: the cache is an empty in-memory database, so ~/.ciphey isn't
        // touched and the answer doesn't depend on earlier runs.
        let _ = crate::storage::database::DB_PATH.set(None);
        return match request.tool {
            Some(tool) => print_tool(tool, &request.text, request.config),
            None => print_json(&request.text, request.config),
        };
    }
    let (text, config) = (request.text, request.config);
    let api_mode = config.api_mode;
    let timeout = config.timeout;
    let mut report = SearchReport::default();
    let result = perform_cracking_with_report(&text, config, &mut report);
    let is_unsolved = matches!(result, Ok(None) | Err(CipheyError::Timeout { .. }));
    success(&format!(
        "DEBUG: run.rs - Result from perform_cracking: {:?}",
        result.as_ref().map(Option::is_some)
    ));
    match result {
        // TODO: As result have array of CrackResult used,
        // we can print in better way with more info
        Ok(Some((result, _))) => {
            success(&format!(
                "DEBUG: run.rs - Got successful result with {} decoders in path",
                result.path.len()
            ));
            program_exiting_successful_decoding(result);
        }
        Ok(None) => {
            success("DEBUG: run.rs - Got None result, calling nothing_found");
            nothing_found(&text, api_mode);
        }
        Err(CipheyError::Timeout { secs }) => {
            nothing_found(&text, api_mode);
            if !api_mode {
                eprintln!("Timed out after {secs}s, try a longer --cracking-timeout");
            }
        }
        Err(e) => {
            eprintln!("Error: {e}");
            return 1;
        }
    }
    if is_unsolved {
        crate::cli_pretty_printing::name_alphabet(&text);
        let answer = DecodeOutput::without_plaintext(DecodeStatus::NotFound, timeout);
        crate::cli_pretty_printing::what_was_found(&answer.or_report(&report, &text));
    }
    0
}

/// Says that no plaintext was found for `text`, and which hash it could be if it has the form of
/// one. Prints nothing in API mode.
fn nothing_found(text: &str, api_mode: bool) {
    if api_mode {
        return;
    }
    let hashes = hash_types(text);
    if hashes.is_empty() {
        failed_to_decode();
    } else {
        failed_to_decode_hash(&hashes);
    }
}

/// `ciphey --json`: decodes `text`, prints the answer as one line of JSON and returns the
/// exit code.
fn print_json(text: &str, config: Config) -> i32 {
    let timeout_secs = config.timeout;
    let mut report = SearchReport::default();
    let found = perform_cracking_with_report(text, config, &mut report);
    match DecodeOutput::from_crack(found, timeout_secs) {
        Ok(answer) => {
            let answer = answer.or_hash_types(text).or_report(&report, text);
            print_answer(&answer);
            answer.status.exit_code()
        }
        Err(message) => exit_with_json_error(&message),
    }
}

/// `ciphey --identify`, `--explain`, `--extract` or `--guard`: runs `tool` on `text`, prints
/// its answer as one line of JSON and returns the exit code.
fn print_tool(tool: AgentTool, text: &str, config: Config) -> i32 {
    let timeout = config.timeout;
    set_global_config(config);
    match tool {
        AgentTool::Identify => print_answer(&identify::identify(text)),
        AgentTool::Explain => print_answer(&explain::explain(text)),
        AgentTool::Extract => {
            // The timeout is the budget of all the searches; each span gets a short one
            let mut options = extract::ExtractOptions::default();
            options.search_budget = std::time::Duration::from_secs(u64::from(timeout));
            options.search_timeout_secs = options.search_timeout_secs.min(timeout);
            print_answer(&extract::extract(text, &options));
        }
        AgentTool::Guard { redact_secrets } => {
            let mut options = guard::GuardOptions::default();
            options.redact_secrets = redact_secrets;
            options.search_budget = std::time::Duration::from_secs(u64::from(timeout));
            options.search_timeout_secs = options.search_timeout_secs.min(timeout);
            print_answer(&guard::guard(text, &options));
        }
    }
    0
}

/// Prints `answer` as one line of JSON, or exits with an error if it can't be encoded.
fn print_answer<T: serde::Serialize>(answer: &T) {
    match serde_json::to_string(answer) {
        Ok(line) => print_json_line(&line),
        Err(error) => exit_with_json_error(&error.to_string()),
    }
}
