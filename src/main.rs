#[cfg(not(target_family = "wasm"))]
use ciphey::cli::parse_cli;
#[cfg(not(target_family = "wasm"))]
use ciphey::cli_pretty_printing::{program_exiting_successful_decoding, success};
#[cfg(not(target_family = "wasm"))]
use ciphey::{perform_cracking, CipheyError};

#[cfg(not(target_family = "wasm"))]
fn main() {
    // Turn CLI arguments into a library object
    let request = parse_cli();
    if request.json {
        let code = match request.tool {
            Some(tool) => print_tool(tool, &request.text, request.config),
            None => print_json(&request.text, request.config),
        };
        std::process::exit(code);
    }
    let (text, config) = (request.text, request.config);
    let api_mode = config.api_mode;
    let result = perform_cracking(&text, config);
    success(&format!(
        "DEBUG: main.rs - Result from perform_cracking: {:?}",
        result.as_ref().map(Option::is_some)
    ));
    match result {
        // TODO: As result have array of CrackResult used,
        // we can print in better way with more info
        Ok(Some(result)) => {
            success(&format!(
                "DEBUG: main.rs - Got successful result with {} decoders in path",
                result.path.len()
            ));
            program_exiting_successful_decoding(result);
        }
        Ok(None) => {
            success("DEBUG: main.rs - Got None result, calling failed_to_decode");
            ciphey::cli_pretty_printing::failed_to_decode()
        }
        Err(CipheyError::Timeout { secs }) => {
            ciphey::cli_pretty_printing::failed_to_decode();
            if !api_mode {
                eprintln!("Timed out after {secs}s, try a longer --cracking-timeout");
            }
        }
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
    }
}

/// `ciphey --json`: decodes `text`, prints the answer as one line of JSON and returns the
/// exit code.
#[cfg(not(target_family = "wasm"))]
fn print_json(text: &str, config: ciphey::config::Config) -> i32 {
    use ciphey::agent::DecodeOutput;
    // No database path: the cache is an empty in-memory database, so ~/.ciphey isn't
    // touched and the answer doesn't depend on earlier runs.
    let _ = ciphey::storage::database::DB_PATH.set(None);
    let timeout_secs = config.timeout;
    let found = ciphey::perform_cracking_with_alternatives(text, config);
    match DecodeOutput::from_crack(found, timeout_secs) {
        Ok(answer) => match serde_json::to_string(&answer) {
            Ok(line) => {
                ciphey::cli::print_json_line(&line);
                answer.status.exit_code()
            }
            Err(error) => ciphey::cli::exit_with_json_error(&error.to_string()),
        },
        Err(message) => ciphey::cli::exit_with_json_error(&message),
    }
}

/// `ciphey --identify`, `--explain` or `--extract`: runs `tool` on `text`, prints its
/// answer as one line of JSON and returns the exit code.
#[cfg(not(target_family = "wasm"))]
fn print_tool(tool: ciphey::cli::AgentTool, text: &str, config: ciphey::config::Config) -> i32 {
    use ciphey::agent::{explain, extract, identify};
    use ciphey::cli::AgentTool;
    let _ = ciphey::storage::database::DB_PATH.set(None);
    let answer = match tool {
        AgentTool::Identify => {
            ciphey::config::set_global_config(config);
            serde_json::to_string(&identify::identify(text))
        }
        AgentTool::Explain => {
            ciphey::config::set_global_config(config);
            serde_json::to_string(&explain::explain(text))
        }
        AgentTool::Extract => {
            // The timeout is the budget of all the searches; each span gets a short one
            let mut options = extract::ExtractOptions::default();
            options.search_budget = std::time::Duration::from_secs(u64::from(config.timeout));
            let span_timeout = options.search_timeout_secs.min(config.timeout).max(1);
            ciphey::config::set_global_config(ciphey::config::Config {
                timeout: span_timeout,
                ..config
            });
            serde_json::to_string(&extract::extract(text, &options))
        }
        _ => ciphey::cli::exit_with_json_error("this tool isn't supported"),
    };
    match answer {
        Ok(line) => {
            ciphey::cli::print_json_line(&line);
            0
        }
        Err(error) => ciphey::cli::exit_with_json_error(&error.to_string()),
    }
}

/// The command-line tool needs a terminal, files and threads. On WebAssembly the library
/// is all of Ciphey (docs/wasm.md); this binary only exists so that
/// `cargo build --target wasm32-unknown-unknown` builds.
#[cfg(target_family = "wasm")]
fn main() {
    eprintln!("ciphey: the command-line tool doesn't run on WebAssembly; use the ciphey library");
}
