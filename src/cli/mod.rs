// First-run configuration module
mod first_run;
pub use first_run::run_first_time_setup;
// The command itself
mod run;
pub use run::run;

use std::{ffi::OsString, fs::File, io::Read};

use crate::cli_pretty_printing;
use crate::config::{get_config_file_into_struct, load_wordlist, Config};
/// This doc string acts as a help message when the uses run '--help' in CLI mode
/// as do all doc strings on fields
use clap::{ArgGroup, Parser};
use log::trace;

/// The struct for Clap CLI arguments
#[derive(Parser)]
#[command(author = "Bee <bee@skerritt.blog>", version, about, long_about = None)]
// Exactly one of --text and --file is required
#[command(group(ArgGroup::new("input").required(true).args(["text", "file"])))]
// At most one of the agent tools, which print JSON like --json
#[command(group(
    ArgGroup::new("agent_tool")
        .args(["identify", "explain", "extract", "guard"])
        .conflicts_with_all(["top_results", "api_mode"])
))]
pub struct Opts {
    /// The text to decode. Use either this or `--file`. It may start with `-`, as Morse
    /// code does
    #[arg(short, long, allow_hyphen_values = true)]
    text: Option<String>,

    /// A level of verbosity, and can be used multiple times
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,

    /// Turn off human checker, perfect for APIs where you don't want input from humans
    #[arg(short, long)]
    disable_human_checker: bool,

    /// Set timeout, if it is not decrypted after this time, it will return an error.
    /// Default is 5 seconds.
    // If we want to call it `timeout`, the short argument contends with the one for Text `ciphey -t`.
    // I propose we just call it `cracking_timeout`.
    #[arg(short, long)]
    cracking_timeout: Option<u32>,
    /// Run in API mode, this will return the results instead of printing them.
    /// Default is false
    #[arg(short, long)]
    api_mode: Option<bool>,
    /// Opens a file for decoding
    /// Use instead of `--text`
    #[arg(short, long)]
    file: Option<String>,
    /// If you have a crib (you know a piece of information in the plaintext)
    /// Or you want to create a custom regex to check against, you can use the Regex checker below.
    /// This turns off other checkers (English, LemmeKnow)
    #[arg(short, long)]
    regex: Option<String>,
    /// Path to a wordlist file containing newline-separated words
    /// The checker will match input against these words exactly
    /// Takes precedence over config file if both specify a wordlist
    #[arg(
        long,
        help = "Path to a wordlist file with newline-separated words for exact matching"
    )]
    wordlist: Option<String>,
    /// Show all potential plaintexts found instead of exiting after the first one
    /// Automatically disables the human checker
    #[arg(long)]
    top_results: bool,
    /// Does nothing. Enhanced detection never loaded a model and was removed; the flag is
    /// still accepted so existing scripts keep working.
    #[arg(long, hide = true)]
    enable_enhanced_detection: bool,
    /// Print the answer as one JSON object, for scripts and AI agents: the answer the
    /// `decode` tool of ciphey-mcp gives. Implies --disable-human-checker, prints nothing
    /// else, and neither reads nor writes ~/.ciphey (no config file, cache or first-run
    /// setup). Exit code: 0 decoded, 1 nothing found, 2 error, 3 timed out
    #[arg(long, conflicts_with_all = ["top_results", "api_mode"])]
    json: bool,
    /// Say what the text is instead of decoding it: ranked guesses at its encoding, hash
    /// type or format, with the evidence for each, as JSON (the `identify` tool of
    /// ciphey-mcp). Implies --json
    #[arg(long)]
    identify: bool,
    /// Take a JWT, Chrome origin trial token, URL, UUID, Unix timestamp or IP address apart,
    /// with the entropy and character classes of any text, as JSON (the `explain` tool of
    /// ciphey-mcp). Implies --json
    #[arg(long)]
    explain: bool,
    /// Find the encoded parts of a longer text, such as a log or an email, and decode each
    /// one, as JSON (the `extract` tool of ciphey-mcp). --cracking-timeout is how long all
    /// the searches may take together. Implies --json
    #[arg(long)]
    extract: bool,
    /// Check a whole message for what is hidden in it: decode every encoded part and flag
    /// instructions to an AI model, secrets, shell commands, URLs and IP addresses, as JSON
    /// (the `guard` tool of ciphey-mcp). --cracking-timeout is how long all the searches may
    /// take together. Implies --json
    #[arg(long)]
    guard: bool,
    /// With --guard: also print the message with its secrets replaced, as `redacted`, and
    /// leave them out of the rest
    // clap doesn't ask for --guard if there is another tool, which it can't be used with
    #[arg(long, requires = "guard", conflicts_with_all = ["identify", "explain", "extract"])]
    redact_secrets: bool,
}

/// A tool of [`crate::agent`] the command line can run instead of decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AgentTool {
    /// `--identify`: [`crate::agent::identify::identify`].
    Identify,
    /// `--explain`: [`crate::agent::explain::explain`].
    Explain,
    /// `--extract`: [`crate::agent::extract::extract`].
    Extract,
    /// `--guard`: [`crate::agent::guard::guard`].
    Guard {
        /// `--redact-secrets`.
        redact_secrets: bool,
    },
}

/// What the command line asks for, see [`parse_cli`].
#[non_exhaustive]
pub struct CliRequest {
    /// The text to decode.
    pub text: String,
    /// The settings to decode it with.
    pub config: Config,
    /// `--json`: print the answer as JSON, see [`crate::agent::DecodeOutput`]. Also set by
    /// the agent tools.
    pub json: bool,
    /// `--identify`, `--explain`, `--extract` or `--guard`: run that tool instead of decoding.
    pub tool: Option<AgentTool>,
}

/// Exit code of `ciphey --json` for an error, such as a file it can't read.
pub const JSON_ERROR_EXIT_CODE: i32 = 2;

/// Prints `{"error": message}` and exits with [`JSON_ERROR_EXIT_CODE`], for `--json`.
pub fn exit_with_json_error(message: &str) -> ! {
    print_json_line(&serde_json::json!({ "error": message }).to_string());
    std::process::exit(JSON_ERROR_EXIT_CODE);
}

/// Prints one line of `--json` output. A reader that stopped reading (`ciphey --json ... |
/// head -c 1`) is no error: the exit code still says how it went. Any other failure to
/// write is reported on stderr, and ciphey exits with [`JSON_ERROR_EXIT_CODE`].
pub fn print_json_line(line: &str) {
    use std::io::Write;
    let mut stdout = std::io::stdout().lock();
    if let Err(error) = writeln!(stdout, "{line}").and_then(|()| stdout.flush()) {
        if error.kind() != std::io::ErrorKind::BrokenPipe {
            eprintln!("ciphey: could not print the answer: {error}");
            std::process::exit(JSON_ERROR_EXIT_CODE);
        }
    }
}

/// Parse CLI Arguments turns a Clap Opts struct, seen above
/// Into a library Struct for use within the program
/// The library struct can be found in the [config](../config) folder.
///
/// Exits with a usage error unless exactly one of `--text` and `--file` is given.
pub fn parse_cli_args() -> (String, Config) {
    let request = parse_cli();
    (request.text, request.config)
}

/// Parses the command line into the text, the settings and whether to print JSON.
///
/// With `--json` the config is the defaults and the command-line options: the config file
/// is not read or created, and errors are printed as JSON.
pub fn parse_cli() -> CliRequest {
    parse_cli_from(std::env::args_os())
}

/// [`parse_cli`] for the command line `args`, the program's name first.
pub fn parse_cli_from(args: impl IntoIterator<Item = OsString>) -> CliRequest {
    let args: Vec<OsString> = args.into_iter().collect();
    let mut opts = Opts::try_parse_from(&args).unwrap_or_else(|error| {
        // A caller that asked for JSON reads only JSON, errors included
        let wants_json = args.iter().any(|arg| {
            matches!(
                arg.to_str(),
                Some("--json" | "--identify" | "--explain" | "--extract" | "--guard")
            )
        });
        if wants_json && error.use_stderr() {
            exit_with_json_error(&usage_error_message(&error.to_string()))
        }
        error.exit()
    });
    let min_log_level = match opts.verbose {
        0 => "Warn",
        1 => "Info",
        2 => "Debug",
        _ => "Trace",
    };
    env_logger::init_from_env(
        env_logger::Env::default().filter_or(env_logger::DEFAULT_FILTER_ENV, min_log_level),
    );

    let tool = if opts.identify {
        Some(AgentTool::Identify)
    } else if opts.explain {
        Some(AgentTool::Explain)
    } else if opts.extract {
        Some(AgentTool::Extract)
    } else if opts.guard {
        Some(AgentTool::Guard {
            redact_secrets: opts.redact_secrets,
        })
    } else {
        None
    };
    let json = opts.json || tool.is_some();
    // clap has already checked that exactly one of these was given
    let input_text: String = match opts.file.take() {
        Some(file) if json => read_file(&file).unwrap_or_else(|error| exit_with_json_error(&error)),
        Some(file) => read_and_parse_file(file),
        None => opts.text.take().unwrap_or_default(),
    };

    trace!("Program was called with CLI 😉");
    trace!("Parsed the arguments");
    trace!("The inputted text is {}", input_text);

    let (text, config) = if json {
        json_config(opts, input_text)
    } else {
        cli_args_into_config_struct(opts, input_text)
    };
    CliRequest {
        text,
        config,
        json,
        tool,
    }
}

/// A usage error of clap's as one line: its message, without the usage and the advice
/// after it.
fn usage_error_message(rendered: &str) -> String {
    rendered
        .split("\n\n")
        .next()
        .unwrap_or_default()
        .trim_start_matches("error: ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The contents of the file at `file_path`, without the line breaks at its end, or why it
/// can't be read. On Unix a file's last line ends in a line break
/// (<https://stackoverflow.com/a/729795>), which isn't part of the text to decode.
fn read_file(file_path: &str) -> Result<String, String> {
    let mut file =
        File::open(file_path).map_err(|err| format!("Cannot open file '{file_path}': {err}"))?;
    let mut contents = String::new();
    file.read_to_string(&mut contents)
        .map_err(|err| format!("Cannot read file '{file_path}': {err}"))?;
    Ok(contents.trim_end_matches(['\n', '\r']).to_owned())
}

/// The config for `--json`: the defaults and the command-line options, quiet and without
/// the human checker. The config file isn't read, so the answer only depends on the
/// command line (and is the answer of ciphey-mcp's `decode` for the same input).
fn json_config(opts: Opts, text: String) -> (String, Config) {
    let mut config = Config {
        api_mode: true,
        human_checker_on: false,
        verbose: opts.verbose,
        ..Config::default()
    };
    if let Some(timeout) = opts.cracking_timeout {
        config.timeout = timeout;
    }
    config.regex = opts.regex;
    if let Some(wordlist_path) = opts.wordlist {
        match load_wordlist(&wordlist_path) {
            Ok(wordlist) => {
                config.wordlist = Some(wordlist);
                config.wordlist_path = Some(wordlist_path);
            }
            Err(e) => {
                exit_with_json_error(&format!("Can't load wordlist at '{wordlist_path}': {e}"))
            }
        }
    }
    (text, config)
}

/// When the CLI is called with `-f` to open a file
/// this function opens it
pub fn read_and_parse_file(file_path: String) -> String {
    read_file(&file_path).unwrap_or_else(|error| {
        eprintln!("Error: {error}");
        std::process::exit(1);
    })
}

/// Turns our CLI arguments into a config struct
fn cli_args_into_config_struct(opts: Opts, text: String) -> (String, Config) {
    // Get configuration from file first
    let mut config = get_config_file_into_struct();

    // Update config with CLI arguments when they're explicitly set
    config.verbose = opts.verbose;
    config.human_checker_on = !opts.disable_human_checker;

    if let Some(timeout) = opts.cracking_timeout {
        config.timeout = timeout;
    }

    if let Some(api_mode) = opts.api_mode {
        config.api_mode = api_mode;
    }

    if let Some(regex) = opts.regex {
        config.regex = Some(regex);
    }

    // Handle wordlist if provided via CLI (takes precedence over config file)
    if let Some(wordlist_path) = opts.wordlist {
        config.wordlist_path = Some(wordlist_path.clone());

        // Load the wordlist here in the CLI layer
        match load_wordlist(&wordlist_path) {
            Ok(wordlist) => {
                config.wordlist = Some(wordlist);
            }
            Err(e) => {
                // Critical error - exit if wordlist is specified but can't be loaded
                eprintln!("Can't load wordlist at '{}': {}", wordlist_path, e);
                std::process::exit(1);
            }
        }
    }

    // --top-results turns top results mode on; without it the config file decides
    if opts.top_results {
        config.top_results = true;
    }

    // If top_results is enabled, automatically disable the human checker
    if config.top_results {
        config.human_checker_on = false;
    }

    if opts.enable_enhanced_detection && !config.api_mode {
        eprintln!(
            "{}",
            cli_pretty_printing::warning(
                "--enable-enhanced-detection does nothing and will be removed: ciphey never \
                 loaded a model for it (https://github.com/bee-san/Ciphey/issues/1031)."
            )
        );
    }

    (text, config)
}

#[cfg(test)]
mod tests {
    use super::Opts;
    use clap::error::ErrorKind;
    use clap::{CommandFactory, Parser};

    #[test]
    fn cli_definition_is_valid() {
        Opts::command().debug_assert();
    }

    #[test]
    fn missing_input_is_a_usage_error() {
        // Used to panic with "Error. No input was provided"
        let error = Opts::try_parse_from(["ciphey"])
            .err()
            .expect("no input should be rejected");
        assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn text_and_file_together_is_a_usage_error() {
        // Used to panic with "Failed -- both file and text were provided"
        let error = Opts::try_parse_from(["ciphey", "-t", "aGVsbG8=", "-f", "input.txt"])
            .err()
            .expect("--text with --file should be rejected");
        assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn enhanced_detection_flag_is_still_accepted_but_hidden() {
        assert!(
            Opts::try_parse_from(["ciphey", "--enable-enhanced-detection", "-t", "aGVsbG8="])
                .is_ok()
        );
        let help = Opts::command().render_help().to_string();
        assert!(!help.contains("enhanced"), "{help}");
    }

    #[test]
    fn json_is_accepted_but_not_with_top_results() {
        let opts = Opts::try_parse_from(["ciphey", "--json", "-t", "aGVsbG8="]).unwrap();
        assert!(opts.json);
        let error = Opts::try_parse_from(["ciphey", "--json", "--top-results", "-t", "aGVsbG8="])
            .err()
            .expect("--json with --top-results should be rejected");
        assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn json_config_is_quiet_and_ignores_the_config_file() {
        let opts = Opts::try_parse_from(["ciphey", "--json", "-c", "7", "-r", "^flag", "-t", "x"])
            .unwrap();
        let (text, config) = super::json_config(opts, "x".to_string());
        assert_eq!(text, "x");
        assert!(config.api_mode);
        assert!(!config.human_checker_on);
        assert_eq!(config.timeout, 7);
        assert_eq!(config.regex.as_deref(), Some("^flag"));
        assert!(!config.top_results);
    }

    #[test]
    fn agent_tools_are_exclusive_and_refuse_top_results() {
        let opts = Opts::try_parse_from(["ciphey", "--identify", "-t", "x"]).unwrap();
        assert!(opts.identify && !opts.json);
        assert!(Opts::try_parse_from(["ciphey", "--extract", "--json", "-t", "x"]).is_ok());
        for args in [
            ["ciphey", "--identify", "--explain", "-t", "x"],
            ["ciphey", "--extract", "--top-results", "-t", "x"],
        ] {
            let error = Opts::try_parse_from(args)
                .err()
                .expect("should be rejected");
            assert_eq!(error.kind(), ErrorKind::ArgumentConflict, "{args:?}");
        }
    }

    #[test]
    fn redact_secrets_needs_guard() {
        let opts =
            Opts::try_parse_from(["ciphey", "--guard", "--redact-secrets", "-t", "x"]).unwrap();
        assert!(opts.guard && opts.redact_secrets);
        for args in [
            &["ciphey", "--redact-secrets", "-t", "x"][..],
            &["ciphey", "--extract", "--redact-secrets", "-t", "x"][..],
        ] {
            assert!(Opts::try_parse_from(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn text_or_file_alone_is_accepted() {
        assert!(Opts::try_parse_from(["ciphey", "-t", "aGVsbG8="]).is_ok());
        assert!(Opts::try_parse_from(["ciphey", "-f", "input.txt"]).is_ok());
    }
}
