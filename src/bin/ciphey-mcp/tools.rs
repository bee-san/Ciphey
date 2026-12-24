//! The `identify`, `extract`, `guard`, `explain`, `encode` and `verify` tools: their
//! arguments, the requests sent to a worker, and what the worker runs, all from [`ciphey::agent`].

use std::time::Duration;

use ciphey::agent::encode::EncodeOptions;
use ciphey::agent::extract::{ExtractOptions, MAX_SPANS};
use ciphey::agent::guard::GuardOptions;
use ciphey::agent::verify::ClaimedStep;
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::decode_with::{string_or_number, MAX_DECODER_NAME_CHARS};
use crate::server::{
    check_length, checked_text, checked_timeout, MAX_INPUT_CHARS, MAX_TIMEOUT_SECS,
};

/// Longest `key` that `encode` and `verify` accept, in characters, as for `decode_with`.
pub const MAX_KEY_CHARS: usize = MAX_INPUT_CHARS;
/// Most steps a `verify` path may have.
pub const MAX_PATH_STEPS: usize = 20;

/// Arguments of the `identify` tool.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct IdentifyParams {
    /// The string to identify (at most 65536 characters), such as a hash, a token or text in
    /// an unknown encoding. It is identified as it is: nothing is decoded first.
    #[schemars(length(min = 1, max = MAX_INPUT_CHARS))]
    pub text: String,
}

/// Arguments of the `explain` tool.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct ExplainParams {
    /// The string to take apart (at most 65536 characters): a JWT, a URL, a UUID, a Unix
    /// timestamp, an IP address, Base64 or hex of a file, or any text.
    #[schemars(length(min = 1, max = MAX_INPUT_CHARS))]
    pub text: String,
}

/// Arguments of the `extract` tool.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct ExtractParams {
    /// The longer text to search (at most 65536 characters): a log, an email, an HTML page,
    /// a script, a packet capture as text, ...
    #[schemars(length(min = 1, max = MAX_INPUT_CHARS))]
    pub text: String,
    /// The most spans to return, 1 to 100, default 20. The first ones in the text win.
    #[schemars(range(min = 1, max = MAX_SPANS))]
    pub max_spans: Option<usize>,
    /// Whether to decode the spans, default true. Without it only their places and kinds
    /// are found, which is fast.
    pub decode: Option<bool>,
    /// Seconds all the spans' searches may take together: 1 to 30, default 10. Spans not
    /// searched in time have a null `decoded`; a span that decodes in one step always has
    /// one.
    #[schemars(range(min = 1, max = MAX_TIMEOUT_SECS))]
    pub timeout_secs: Option<u32>,
}

/// Arguments of the `guard` tool.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct GuardParams {
    /// The whole message to check (at most 65536 characters), as it came in: an email, a
    /// chat message, a web page, a document, a tool's output, ...
    #[schemars(length(min = 1, max = MAX_INPUT_CHARS))]
    pub text: String,
    /// Whether to replace secrets with `[REDACTED: ...]`, default false: in `redacted`, which
    /// is then the whole message, and in the spans.
    pub redact_secrets: Option<bool>,
    /// The most spans to return, 1 to 100, default 100. If there are more, `complete` is
    /// false.
    #[schemars(range(min = 1, max = MAX_SPANS))]
    pub max_spans: Option<usize>,
    /// Seconds all the searches may take together: 1 to 30, default 10. Parts that decode in
    /// one step are decoded whatever it is. If it runs out, `complete` is false.
    #[schemars(range(min = 1, max = MAX_TIMEOUT_SECS))]
    pub timeout_secs: Option<u32>,
}

/// Arguments of the `encode` tool.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct EncodeParams {
    /// The encoding or cipher: an `id`, name or alias from `list_decoders`, as for
    /// `decode_with`, such as `base64`, `hexadecimal`, `morse`, `caesar` or `vigenere`.
    #[schemars(length(min = 1, max = MAX_DECODER_NAME_CHARS))]
    pub decoder: String,
    /// The text to encode (at most 65536 characters).
    #[schemars(length(max = MAX_INPUT_CHARS))]
    pub text: String,
    /// The key, written as `list_decoders` gives the decoder's `key_format`: the key
    /// `decode_with` would decrypt the result with. Ciphers need one, except `caesar`
    /// (default 13) and `rot47`; encodings take none.
    #[serde(default, deserialize_with = "string_or_number")]
    #[schemars(with = "Option<String>", length(max = MAX_KEY_CHARS))]
    pub key: Option<String>,
}

/// Arguments of the `verify` tool.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct VerifyParams {
    /// The encoded text the path starts from (at most 65536 characters).
    #[schemars(length(min = 1, max = MAX_INPUT_CHARS))]
    pub text: String,
    /// The claimed decoding, in order (at most 20 steps): each a `decoder` as `decode_with`
    /// takes it (or as a `decode` path names it) and, for a cipher, its `key`. A cipher
    /// without a key is cracked, and its readings are followed.
    #[schemars(length(max = MAX_PATH_STEPS))]
    pub path: Vec<StepParam>,
    /// The plaintext you expect, if you have one. Without it the answer says what the path
    /// gives and whether the plaintext checks accept it.
    #[schemars(length(max = MAX_INPUT_CHARS))]
    pub plaintext: Option<String>,
}

/// One step of the path `verify` checks.
#[derive(Debug, Clone, Default, Deserialize, schemars::JsonSchema)]
pub struct StepParam {
    /// The decoder: an `id`, name or alias from `list_decoders`, or the `decoder` of a step
    /// of a `decode` path, such as `Base64` or `caesar`.
    #[schemars(length(min = 1, max = MAX_DECODER_NAME_CHARS))]
    pub decoder: String,
    /// Its key, written as `list_decoders` gives the decoder's `key_format`, such as `13`
    /// for caesar or `LEMON` for vigenere. Leave it out to crack the cipher.
    #[serde(default, deserialize_with = "string_or_number")]
    #[schemars(with = "Option<String>", length(max = MAX_KEY_CHARS))]
    pub key: Option<String>,
}

/// `decoder`, trimmed, checked: not empty (else the error is `if_empty`), and at most
/// [`MAX_DECODER_NAME_CHARS`].
fn checked_decoder(decoder: &str, if_empty: &str) -> Result<String, String> {
    let decoder = decoder.trim();
    if decoder.is_empty() {
        return Err(if_empty.to_string());
    }
    check_length("decoder", decoder, MAX_DECODER_NAME_CHARS)?;
    Ok(decoder.to_string())
}

/// `key`, if it isn't empty (clients often send "" for an optional argument they don't
/// use), checked against [`MAX_KEY_CHARS`].
fn checked_key(key: Option<String>, name: &str) -> Result<Option<String>, String> {
    let Some(key) = key.filter(|key| !key.is_empty()) else {
        return Ok(None);
    };
    check_length(name, &key, MAX_KEY_CHARS)?;
    Ok(Some(key))
}

impl IdentifyParams {
    /// Checks the input limits. An `Err` tells the caller what to fix.
    pub fn into_job(self) -> Result<ToolJob, String> {
        Ok(ToolJob::Identify {
            text: checked_text(self.text, "string to identify")?,
        })
    }
}

impl ExplainParams {
    /// Checks the input limits. An `Err` tells the caller what to fix.
    pub fn into_job(self) -> Result<ToolJob, String> {
        Ok(ToolJob::Explain {
            text: checked_text(self.text, "string to take apart")?,
        })
    }
}

/// `max_spans`, or `default`, checked against [`MAX_SPANS`].
fn checked_spans(max_spans: Option<usize>, default: usize) -> Result<usize, String> {
    let max_spans = max_spans.unwrap_or(default);
    if !(1..=MAX_SPANS).contains(&max_spans) {
        return Err(format!(
            "`max_spans` must be between 1 and {MAX_SPANS}, got {max_spans}"
        ));
    }
    Ok(max_spans)
}

impl GuardParams {
    /// Checks the input limits and fills in defaults. An `Err` tells the caller what to fix.
    pub fn into_job(self) -> Result<ToolJob, String> {
        Ok(ToolJob::Guard {
            text: checked_text(self.text, "message to check")?,
            redact_secrets: self.redact_secrets.unwrap_or(false),
            max_spans: checked_spans(self.max_spans, MAX_SPANS)?,
            timeout_secs: checked_timeout(self.timeout_secs)?,
        })
    }
}

impl ExtractParams {
    /// Checks the input limits and fills in defaults. An `Err` tells the caller what to fix.
    pub fn into_job(self) -> Result<ToolJob, String> {
        Ok(ToolJob::Extract {
            text: checked_text(self.text, "text to search for encoded parts")?,
            max_spans: checked_spans(self.max_spans, 20)?,
            decode: self.decode.unwrap_or(true),
            timeout_secs: checked_timeout(self.timeout_secs)?,
        })
    }
}

impl EncodeParams {
    /// Checks the input limits. An `Err` tells the caller what to fix.
    pub fn into_job(self) -> Result<ToolJob, String> {
        let decoder = checked_decoder(
            &self.decoder,
            "`decoder` is empty: pass an encoding or cipher, such as `base64` (see \
             `list_decoders`)",
        )?;
        check_length("text", &self.text, MAX_INPUT_CHARS)?;
        Ok(ToolJob::Encode {
            decoder,
            text: self.text,
            key: checked_key(self.key, "key")?,
        })
    }
}

impl VerifyParams {
    /// Checks the input limits. An `Err` tells the caller what to fix.
    pub fn into_job(self) -> Result<ToolJob, String> {
        let text = checked_text(self.text, "encoded text the path starts from")?;
        if self.path.len() > MAX_PATH_STEPS {
            return Err(format!(
                "`path` has {} steps; the limit is {MAX_PATH_STEPS}",
                self.path.len()
            ));
        }
        let path = self
            .path
            .into_iter()
            .map(|step| {
                Ok(ClaimedStep {
                    decoder: checked_decoder(&step.decoder, "a step of `path` has no `decoder`")?,
                    key: checked_key(step.key, "key")?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        if let Some(plaintext) = &self.plaintext {
            check_length("plaintext", plaintext, MAX_INPUT_CHARS)?;
        }
        Ok(ToolJob::Verify {
            text,
            path,
            plaintext: self.plaintext,
        })
    }
}

/// A validated call of one of these tools, sent from the server to a worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tool", rename_all = "snake_case")]
pub enum ToolJob {
    /// `identify`.
    Identify {
        /// The string.
        text: String,
    },
    /// `extract`.
    Extract {
        /// The longer text.
        text: String,
        /// The most spans to return.
        max_spans: usize,
        /// Whether to decode them.
        decode: bool,
        /// Seconds all the searches may take together.
        timeout_secs: u32,
    },
    /// `guard`.
    Guard {
        /// The message.
        text: String,
        /// Whether to redact its secrets.
        redact_secrets: bool,
        /// The most spans to return.
        max_spans: usize,
        /// Seconds all the searches may take together.
        timeout_secs: u32,
    },
    /// `explain`.
    Explain {
        /// The string.
        text: String,
    },
    /// `encode`.
    Encode {
        /// The decoder whose encoding to apply.
        decoder: String,
        /// The text.
        text: String,
        /// Its key.
        key: Option<String>,
    },
    /// `verify`.
    Verify {
        /// The encoded text.
        text: String,
        /// The claimed path.
        path: Vec<ClaimedStep>,
        /// The claimed plaintext.
        plaintext: Option<String>,
    },
}

impl ToolJob {
    /// The tool, for messages.
    pub fn tool(&self) -> &'static str {
        match self {
            ToolJob::Identify { .. } => "identify",
            ToolJob::Extract { .. } => "extract",
            ToolJob::Guard { .. } => "guard",
            ToolJob::Explain { .. } => "explain",
            ToolJob::Encode { .. } => "encode",
            ToolJob::Verify { .. } => "verify",
        }
    }

    /// How long the worker may run it.
    pub fn time_limit(&self) -> Duration {
        match self {
            // The searches, plus the one-step decodes of every span
            ToolJob::Extract { timeout_secs, .. } | ToolJob::Guard { timeout_secs, .. } => {
                Duration::from_secs(u64::from(*timeout_secs) + 10)
            }
            // The crackers on each reading, as `decode_with` runs them
            ToolJob::Identify { .. } | ToolJob::Verify { .. } => Duration::from_secs(30),
            ToolJob::Explain { .. } | ToolJob::Encode { .. } => Duration::from_secs(10),
        }
    }

    /// Whether it searches, and so takes a decode's slot and memory.
    pub fn searches(&self) -> bool {
        matches!(
            self,
            ToolJob::Extract { decode: true, .. } | ToolJob::Guard { .. }
        )
    }

    /// Runs the job, in a worker whose config is already set.
    pub fn run(self) -> Result<Value, String> {
        fn json<T: Serialize>(value: &T) -> Result<Value, String> {
            serde_json::to_value(value).map_err(|error| format!("could not encode: {error}"))
        }
        match self {
            ToolJob::Identify { text } => json(&ciphey::agent::identify::identify(&text)),
            ToolJob::Explain { text } => json(&ciphey::agent::explain::explain(&text)),
            ToolJob::Extract {
                text,
                max_spans,
                decode,
                timeout_secs,
            } => {
                let mut options = ExtractOptions::default();
                options.max_spans = max_spans;
                options.decode = decode;
                options.search_budget = Duration::from_secs(u64::from(timeout_secs));
                json(&ciphey::agent::extract::extract(&text, &options))
            }
            ToolJob::Guard {
                text,
                redact_secrets,
                max_spans,
                timeout_secs,
            } => {
                let mut options = GuardOptions::default();
                options.redact_secrets = redact_secrets;
                options.max_spans = max_spans;
                options.search_budget = Duration::from_secs(u64::from(timeout_secs));
                json(&ciphey::agent::guard::guard(&text, &options))
            }
            ToolJob::Encode { decoder, text, key } => {
                let options = match key {
                    Some(key) => EncodeOptions::with_key(key),
                    None => EncodeOptions::default(),
                };
                let encoded = ciphey::agent::encode::encode(&decoder, &text, &options)
                    .map_err(|error| error.to_string())?;
                json(&encoded)
            }
            ToolJob::Verify {
                text,
                path,
                plaintext,
            } => json(&ciphey::agent::verify::verify(
                &text,
                &path,
                plaintext.as_deref(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::DEFAULT_TIMEOUT_SECS;

    #[test]
    fn empty_and_long_text_is_refused() {
        let empty = IdentifyParams {
            text: "  ".to_string(),
        };
        assert!(empty.into_job().unwrap_err().contains("`text` is empty"));
        let long = ExplainParams {
            text: "a".repeat(MAX_INPUT_CHARS + 1),
        };
        assert!(long.into_job().unwrap_err().contains("the limit is 65536"));
    }

    #[test]
    fn extract_fills_in_defaults_and_checks_limits() {
        let job = ExtractParams {
            text: "x".to_string(),
            ..ExtractParams::default()
        }
        .into_job()
        .unwrap();
        assert_eq!(
            job,
            ToolJob::Extract {
                text: "x".to_string(),
                max_spans: 20,
                decode: true,
                timeout_secs: DEFAULT_TIMEOUT_SECS,
            }
        );
        assert!(job.searches());
        let error = ExtractParams {
            text: "x".to_string(),
            max_spans: Some(0),
            ..ExtractParams::default()
        }
        .into_job()
        .unwrap_err();
        assert!(
            error.contains("`max_spans` must be between 1 and 100"),
            "{error}"
        );
        let error = ExtractParams {
            text: "x".to_string(),
            timeout_secs: Some(31),
            ..ExtractParams::default()
        }
        .into_job()
        .unwrap_err();
        assert!(
            error.contains("`timeout_secs` must be between 1 and 30"),
            "{error}"
        );
    }

    #[test]
    fn guard_fills_in_defaults_and_checks_limits() {
        let job = GuardParams {
            text: "x".to_string(),
            ..GuardParams::default()
        }
        .into_job()
        .unwrap();
        assert_eq!(
            job,
            ToolJob::Guard {
                text: "x".to_string(),
                redact_secrets: false,
                max_spans: 100,
                timeout_secs: DEFAULT_TIMEOUT_SECS,
            }
        );
        assert!(job.searches());
        let error = GuardParams {
            text: "x".to_string(),
            max_spans: Some(101),
            ..GuardParams::default()
        }
        .into_job()
        .unwrap_err();
        assert!(error.contains("got 101"), "{error}");
    }

    #[test]
    fn encode_ignores_an_empty_key_and_needs_a_decoder() {
        let job = EncodeParams {
            decoder: " base64 ".to_string(),
            text: "hi".to_string(),
            key: Some(String::new()),
        }
        .into_job()
        .unwrap();
        assert_eq!(
            job,
            ToolJob::Encode {
                decoder: "base64".to_string(),
                text: "hi".to_string(),
                key: None,
            }
        );
        let error = EncodeParams::default().into_job().unwrap_err();
        assert!(error.contains("`decoder` is empty"), "{error}");
    }

    #[test]
    fn verify_limits_the_path() {
        let error = VerifyParams {
            text: "aGk=".to_string(),
            path: vec![
                StepParam {
                    decoder: "base64".to_string(),
                    key: None,
                };
                MAX_PATH_STEPS + 1
            ],
            plaintext: None,
        }
        .into_job()
        .unwrap_err();
        assert!(error.contains("the limit is 20"), "{error}");
    }

    #[test]
    fn keys_may_be_numbers() {
        let params: EncodeParams =
            serde_json::from_value(serde_json::json!({"decoder": "caesar", "text": "a", "key": 3}))
                .unwrap();
        assert_eq!(params.key.as_deref(), Some("3"));
        let params: VerifyParams = serde_json::from_value(serde_json::json!({
            "text": "d",
            "path": [{"decoder": "caesar", "key": 3}],
        }))
        .unwrap();
        let ToolJob::Verify { path, .. } = params.into_job().unwrap() else {
            panic!("not a verify job");
        };
        assert_eq!(path, [ClaimedStep::with_key("caesar", "3")]);
    }

    #[test]
    fn jobs_run_the_library() {
        let encoded = ToolJob::Encode {
            decoder: "base64".to_string(),
            text: "hello".to_string(),
            key: None,
        }
        .run()
        .unwrap();
        assert_eq!(encoded["text"], "aGVsbG8=");
        let error = ToolJob::Encode {
            decoder: "no such thing".to_string(),
            text: "hello".to_string(),
            key: None,
        }
        .run()
        .unwrap_err();
        assert!(error.contains("no such thing"), "{error}");
        let explained = ToolJob::Explain {
            text: "1700000000".to_string(),
        }
        .run()
        .unwrap();
        assert!(explained["timestamp"].is_object(), "{explained}");
    }

    #[test]
    fn jobs_are_tagged_with_their_tool() {
        let job = ToolJob::Verify {
            text: "aGk=".to_string(),
            path: vec![ClaimedStep::new("base64")],
            plaintext: Some("hi".to_string()),
        };
        let value = serde_json::to_value(&job).unwrap();
        assert_eq!(value["tool"], "verify");
        assert_eq!(serde_json::from_value::<ToolJob>(value).unwrap(), job);
    }
}
