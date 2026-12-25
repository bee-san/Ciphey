//! The `decode_with` tool: runs the decoders that the caller chose by name, all in one call, with
//! [`ciphey::decode_with`], and ranks what they give in one list.

use std::sync::mpsc;
use std::time::{Duration, Instant};

use ciphey::agent::{
    CandidateOutput, DecodeWithOutput, DecodeWithStatus, DecoderRun, FailedDecoder,
};
use ciphey::graph_svg::DecodeGraph;
use ciphey::{DecodeOptions, Decoded};
use rmcp::schemars;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::decoders::{matching, tagged};
use crate::graph::{self, HistoryStep, PictureChoice, MAX_HISTORY_STEPS};
use crate::server::{check_length, check_regex, MAX_INPUT_CHARS, MAX_REGEX_CHARS};

/// Longest `decoder` that `decode_with` accepts, in characters. The longest name is far
/// shorter.
pub const MAX_DECODER_NAME_CHARS: usize = 100;
/// Most decoders that one call runs. The largest group that makes sense, the ciphers on letters,
/// has fewer.
const MAX_DECODERS: usize = 40;
/// Most candidates a `decode_with` result can list. The ROT47 cracker returns the most, 93.
pub const MAX_CANDIDATES: usize = 100;
/// How many candidates that no check accepted a result lists unless the caller asks for more. They
/// are sorted by how English they are, so the right one is nearly always among the first.
const DEFAULT_CANDIDATES: usize = 5;
/// Most characters of candidate text in a `decode_with` result, all candidates together, as
/// they are written in JSON (see [`json_chars`]). Without a limit, cracking ROT47 on 65,536
/// characters would return 6 million.
pub const MAX_OUTPUT_CHARS: usize = 65_536;
/// How long several decoders may take together. Those that are done by then make the answer.
const SEVERAL_TIME_LIMIT: Duration = Duration::from_secs(20);

/// Arguments of the `decode_with` tool.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct DecodeWithParams {
    /// The decoder, by id, name or alias: `base64`, `rot13`, `vigenere`, `railfence`, ... Or
    /// several, which run at once: a list, or a tag such as `transposition`, `polyalphabetic` or
    /// `base` for every decoder with it.
    #[serde(deserialize_with = "names")]
    #[schemars(with = "Names")]
    pub decoder: Vec<String>,
    /// The text to decode, decrypt or crack.
    #[schemars(length(min = 1, max = MAX_INPUT_CHARS))]
    pub text: String,
    /// Decrypt with this key: `13` for caesar, `LEMON` for vigenere, `a=5, b=8` for affine,
    /// `rails=3, offset=1` for railfence, `0x58` for xor_single_byte (`list_decoders` has one for
    /// each cipher). Leave it out to crack the cipher or to decode an encoding.
    #[serde(default, deserialize_with = "string_or_number")]
    #[schemars(with = "Option<String>", length(max = MAX_INPUT_CHARS))]
    pub key: Option<String>,
    /// Also run them on the text from right to left. Default: true for several decoders.
    pub try_reversed: Option<bool>,
    /// A regex or crib that the plaintext has to match, such as `flag\{`. Common words match junk.
    #[schemars(length(max = MAX_REGEX_CHARS))]
    pub regex: Option<String>,
    /// How many rejected candidates to list, 1 to 100, default 5.
    #[schemars(range(min = 1, max = MAX_CANDIDATES))]
    pub max_candidates: Option<usize>,
    /// Only for the picture, if you take off one layer at a time: the original text, then each
    /// step with the text it gave, such as
    /// `[{"text": "NjE="}, {"decoder": "base64", "text": "61"}]`.
    #[schemars(length(max = MAX_HISTORY_STEPS))]
    pub history: Option<Vec<HistoryStep>>,
    /// A plaintext comes with a picture of the steps (PNG). `true` adds it as an SVG file, and
    /// draws rejected candidates too; `false` leaves it out.
    pub include_svg: Option<bool>,
}

/// The schema of `decoder`: a name or a list of them.
#[derive(schemars::JsonSchema)]
#[schemars(untagged, inline)]
#[allow(dead_code)] // Only its schema is used: see `names`
enum Names {
    One(String),
    Several(Vec<String>),
}

/// Reads one name or a list of them. Models also send a list as a string: as JSON, or with
/// commas.
fn names<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    let value = Value::deserialize(deserializer)?;
    let list = match &value {
        Value::String(text) => match serde_json::from_str(text) {
            Ok(Value::Array(names)) => names,
            Ok(Value::String(name)) => vec![Value::String(name)],
            _ if ciphey::decoder_info(text).is_some() => vec![value],
            _ => text.split(',').map(Value::from).collect(),
        },
        Value::Array(names) => names.clone(),
        _ => vec![value],
    };
    list.into_iter()
        .map(|name| match name {
            Value::String(name) => Ok(name),
            other => Err(serde::de::Error::custom(format!(
                "`decoder` must be a name such as \"base64\", or a list of names, not {other}"
            ))),
        })
        .collect()
}

/// Reads an optional key given as a string or, as models often send a Caesar shift, as a
/// number (`13`).
pub fn string_or_number<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    match Option::<Value>::deserialize(deserializer)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(key)) => Ok(Some(key)),
        Some(Value::Number(key)) => Ok(Some(key.to_string())),
        Some(other) => Err(serde::de::Error::custom(format!(
            "`key` must be a string, such as \"13\" or \"LEMON\", not {other}"
        ))),
    }
}

impl DecodeWithParams {
    /// Checks the input limits, finds the decoders and checks that they take the key, if there
    /// is one. An `Err` tells the caller what to fix.
    pub fn into_request(self) -> Result<DecodeWithRequest, String> {
        // Clients often send "" for an optional argument they don't use.
        let key = self.key.filter(|key| !key.is_empty());
        let (decoders, left_out) = find_decoders(&self.decoder, key.is_some())?;
        if self.text.is_empty() {
            return Err("`text` is empty: pass the text to decode".to_string());
        }
        check_length("text", &self.text, MAX_INPUT_CHARS)?;
        if let Some(key) = &key {
            check_length("key", key, MAX_INPUT_CHARS)?;
        }
        let max_candidates = self.max_candidates.unwrap_or(DEFAULT_CANDIDATES);
        if !(1..=MAX_CANDIDATES).contains(&max_candidates) {
            return Err(format!(
                "`max_candidates` must be between 1 and {MAX_CANDIDATES}, got {max_candidates}"
            ));
        }
        let graph = graph::chain(&self.history.unwrap_or_default(), &self.text)?;
        let picture = PictureChoice::from_argument(self.include_svg);
        Ok(DecodeWithRequest {
            try_reversed: self.try_reversed.unwrap_or(decoders.len() > 1),
            decoders,
            left_out,
            text: self.text,
            key,
            regex: check_regex(self.regex)?,
            max_candidates,
            graph: (picture != PictureChoice::None).then_some(graph),
            draws_rejected: picture == PictureChoice::WithSvg,
        })
    }
}

/// The ids of the decoders that `names` stand for (ids, names, aliases and tags), and the names
/// that can't run: those that no decoder has and, if there is a key, decoders that take none. If
/// that is all of them, the first one's error.
fn find_decoders(
    names: &[String],
    has_key: bool,
) -> Result<(Vec<String>, Vec<FailedDecoder>), String> {
    let mut ids: Vec<&'static str> = Vec::new();
    let mut left_out = Vec::new();
    let names = names.iter().map(|name| name.trim());
    for name in names.filter(|name| !name.is_empty()) {
        check_length("decoder", name, MAX_DECODER_NAME_CHARS)?;
        let one = ciphey::decoder_info(name);
        let found: Vec<&ciphey::DecoderInfo> = match one {
            Some(info) => vec![info],
            None => tagged(name).collect(),
        };
        let usable = found.iter().filter(|info| !has_key || info.accepts_key());
        let usable: Vec<&str> = usable.map(|info| info.function).collect();
        if usable.is_empty() {
            left_out.push(FailedDecoder {
                decoder: name.to_string(),
                error: match found.first() {
                    Some(info) => takes_no_key(info),
                    None => unknown_decoder(name),
                },
            });
        }
        for id in usable {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
    }
    if ids.len() > MAX_DECODERS {
        return Err(format!(
            "`decoder` stands for {} decoders; the limit is {MAX_DECODERS}. To try everything, \
             use `decode`",
            ids.len()
        ));
    }
    if !ids.is_empty() {
        return Ok((ids.into_iter().map(str::to_string).collect(), left_out));
    }
    Err(match left_out.into_iter().next() {
        Some(failed) => failed.error,
        None => "`decoder` is empty: pass a decoder, such as `base64` or `caesar`".to_string(),
    })
}

/// The error for a key passed to `info`, which takes none.
fn takes_no_key(info: &ciphey::DecoderInfo) -> String {
    let keyed = ciphey::list_decoders().iter().filter(|i| i.accepts_key());
    format!(
        "{} doesn't take a key: leave `key` out to decode or crack the text. These decoders take \
         one: {}",
        info.name,
        ids_of(keyed)
    )
}

/// The error for a `name` that no decoder has, with those that it may stand for.
fn unknown_decoder(name: &str) -> String {
    // The words of `rail fence cipher` that no decoder has don't matter
    let words = name.split(|c: char| !c.is_alphanumeric());
    let similar = words
        .filter(|word| word.len() > 2)
        .map(matching)
        .filter(|found| (1..=12).contains(&found.len()))
        .min_by_key(Vec::len);
    let hint = similar.map_or(String::new(), |found| {
        format!("These come near: {}. ", ids_of(found.into_iter()))
    });
    format!("no decoder is called {name:?}. {hint}`list_decoders` has the names")
}

/// The ids of `decoders`, for messages.
fn ids_of(decoders: impl Iterator<Item = &'static ciphey::DecoderInfo>) -> String {
    let ids: Vec<&str> = decoders.map(|info| info.function).collect();
    ids.join(", ")
}

/// A validated `decode_with` call, sent from the server to a worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodeWithRequest {
    /// The ids of the decoders, as [`ciphey::decode_with`] takes them.
    pub decoders: Vec<String>,
    /// What the caller asked for as well, but can't run.
    pub left_out: Vec<FailedDecoder>,
    /// The text to decode.
    pub text: String,
    /// Decrypt with this key instead of cracking.
    pub key: Option<String>,
    /// Whether to run them on the text turned round as well.
    pub try_reversed: bool,
    /// Only accept plaintext that matches this regex. The worker puts it in the library's
    /// config, which the decoders' checks follow.
    pub regex: Option<String>,
    /// How many candidates that no check accepted to list.
    pub max_candidates: usize,
    /// The graph up to `text`, to draw with what the decoders make of it. `None` for no
    /// picture.
    pub graph: Option<DecodeGraph>,
    /// Whether to draw it even if no check accepted anything.
    pub draws_rejected: bool,
}

impl DecodeWithRequest {
    /// Whether it runs more than one decoder, and so takes as much time and memory as a search.
    pub fn runs_several(&self) -> bool {
        self.decoders.len() > 1
    }
}

/// Runs the decoders `request` asks for. Called in a worker, which has put `request.regex`
/// in the library's config. Returns the graph with the new step as well, if there is one.
pub fn run(request: DecodeWithRequest) -> Result<(DecodeWithOutput, Option<DecodeGraph>), String> {
    let mut runs = run_all(&request);
    let mut output = if runs.len() == 1 {
        DecodeWithOutput::from_decoded(runs.remove(0).result?)
    } else {
        DecodeWithOutput::from_runs(runs)
    };
    output.failed.extend(request.left_out);
    let found = output.status == DecodeWithStatus::PlaintextFound;
    if found {
        output.no_candidates_from.clear();
    } else if output.candidates.is_empty() && output.no_candidates_from.is_empty() {
        // None of them could run: the caller can fix a key that none of them takes
        if !output.failed.is_empty() {
            return Err(output.failed.swap_remove(0).error);
        }
    }
    output.candidates = limit_candidates(output.candidates, request.max_candidates);
    let is_drawn = found || request.draws_rejected && !output.candidates.is_empty();
    let graph = request.graph.filter(|_| is_drawn).map(|mut graph| {
        graph::add_candidates(&mut graph, &request.text, &output);
        graph
    });
    Ok((output, graph))
}

/// Runs each decoder on each reading of the text, side by side. Those that aren't done after
/// [`SEVERAL_TIME_LIMIT`] have an error.
fn run_all(request: &DecodeWithRequest) -> Vec<DecoderRun> {
    let options = match &request.key {
        Some(key) => DecodeOptions::with_key(key.clone()),
        None => DecodeOptions::default().best_guesses(true),
    };
    let turned = graph::turned_round(&request.text);
    let reads_both_ways = request.try_reversed && turned != request.text;
    let mut texts = vec![(false, request.text.clone())];
    texts.extend(reads_both_ways.then_some((true, turned)));
    let jobs: Vec<(&String, bool, &String)> = request
        .decoders
        .iter()
        .flat_map(|decoder| {
            texts
                .iter()
                .map(move |(turned, text)| (decoder, *turned, text))
        })
        .collect();
    let decode = |decoder: &str, text: &str, options: &DecodeOptions| -> Result<Decoded, String> {
        ciphey::decode_with(decoder, text, options).map_err(|error| error.to_string())
    };
    if let [(decoder, input_reversed, text)] = jobs[..] {
        return vec![DecoderRun {
            decoder: decoder.clone(),
            text: text.clone(),
            input_reversed,
            result: decode(decoder, text, &options),
        }];
    }
    let deadline = Instant::now() + SEVERAL_TIME_LIMIT;
    let (sender, finished) = mpsc::channel();
    for (index, (decoder, _, text)) in jobs.iter().enumerate() {
        let (sender, options) = (sender.clone(), options.clone());
        let (decoder, text) = (decoder.to_string(), text.to_string());
        rayon::spawn(move || {
            // Nobody listens after the deadline
            let _ = sender.send((index, decode(&decoder, &text, &options)));
        });
    }
    drop(sender);
    let mut results: Vec<Option<Result<Decoded, String>>> = vec![None; jobs.len()];
    while let Ok((index, result)) =
        finished.recv_timeout(deadline.saturating_duration_since(Instant::now()))
    {
        results[index] = Some(result);
    }
    let named = |id: &str| {
        ciphey::decoder_info(id)
            .map_or(id, |info| info.name)
            .to_string()
    };
    let runs = jobs.iter().zip(results);
    runs.map(|((decoder, input_reversed, text), result)| DecoderRun {
        decoder: named(decoder),
        text: text.to_string(),
        input_reversed: *input_reversed,
        result: result.unwrap_or_else(|| {
            Err(format!(
                "not done after {} s: run it alone",
                SEVERAL_TIME_LIMIT.as_secs()
            ))
        }),
    })
    .collect()
}

/// The candidates that go into a result: those that a check accepted and, if there are none,
/// `max_rejected` of the others; at most [`MAX_CANDIDATES`], with at most [`MAX_OUTPUT_CHARS`]
/// characters of text between them, counted as [`json_chars`] does. The candidate that crosses the
/// character limit is cut short, and the ones after it are left out.
fn limit_candidates(candidates: Vec<CandidateOutput>, max_rejected: usize) -> Vec<CandidateOutput> {
    let accepted = candidates.iter().filter(|c| c.is_plaintext).count();
    let most = if accepted > 0 { accepted } else { max_rejected };
    let mut budget = MAX_OUTPUT_CHARS;
    let mut kept = Vec::new();
    for mut candidate in candidates.into_iter().take(most.min(MAX_CANDIDATES)) {
        let mut used = 0;
        let cut = candidate.text.char_indices().find_map(|(index, c)| {
            used += json_chars(c);
            (used > budget).then_some(index)
        });
        match cut {
            // Not even its first character fits.
            Some(0) => break,
            Some(cut) => {
                candidate.text.truncate(cut);
                candidate.truncated = true;
                kept.push(candidate);
                break;
            }
            None => {
                budget -= used;
                kept.push(candidate);
            }
        }
    }
    kept
}

/// How many characters `c` takes in the JSON of a result, as serde_json writes it: 2 for
/// `\"`, `\\` and the short escapes such as `\n`, 6 for other control characters (`\u0001`),
/// and 1 for anything else. Binary decodings are full of control characters, so counting
/// them as one each would let a result grow to six times the limit.
fn json_chars(c: char) -> usize {
    match c {
        '"' | '\\' | '\u{8}' | '\u{c}' | '\n' | '\r' | '\t' => 2,
        '\0'..='\u{1f}' => 6,
        _ => 1,
    }
}

/// `output` as the tool returns it: without the fields of a candidate that say nothing, such as
/// `"key": null` and `"flags": []`. They would be a third of a long list.
pub fn compact(output: &DecodeWithOutput) -> serde_json::Result<Value> {
    let mut output = serde_json::to_value(output)?;
    let candidates = output["candidates"].as_array_mut();
    for candidate in candidates.into_iter().flatten() {
        if let Some(fields) = candidate.as_object_mut() {
            fields.retain(|name, value| match value {
                Value::Null => false,
                Value::Bool(value) => *value || name == "is_plaintext",
                Value::Array(items) => !items.is_empty(),
                _ => true,
            });
        }
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn params(decoder: &str, text: &str) -> DecodeWithParams {
        DecodeWithParams {
            decoder: vec![decoder.to_string()],
            text: text.to_string(),
            ..DecodeWithParams::default()
        }
    }

    fn with_key(decoder: &str, text: &str, key: &str) -> DecodeWithParams {
        DecodeWithParams {
            key: Some(key.to_string()),
            ..params(decoder, text)
        }
    }

    fn candidate(text: &str) -> CandidateOutput {
        CandidateOutput {
            text: text.to_string(),
            truncated: false,
            decoder: None,
            input_reversed: false,
            key: None,
            is_plaintext: false,
            score: None,
            known_words: None,
            reads_backwards: false,
            reversed: None,
            detection: None,
            flags: Vec::new(),
        }
    }

    /// Runs `params` as a worker would, in this process. The tests don't set the library's
    /// config, so there is no crib.
    fn decode(params: DecodeWithParams) -> DecodeWithOutput {
        run(params.into_request().unwrap()).unwrap().0
    }

    #[test]
    fn into_request_resolves_names_and_aliases_to_ids() {
        for (name, id) in [
            ("base64", "base64"),
            ("Base64", "base64"),
            ("b64", "base64"),
            (" ROT13 ", "caesar"),
            ("Vigenère", "vigenere"),
            ("Single-byte XOR", "xor_single_byte"),
        ] {
            let request = params(name, "aGk=").into_request().unwrap();
            assert_eq!(request.decoders, [id], "{name}");
            assert!(!request.try_reversed);
        }
    }

    #[test]
    fn into_request_finds_several_decoders() {
        let request = |decoder: Value| {
            let params = json!({ "decoder": decoder, "text": "x" });
            let params: DecodeWithParams = serde_json::from_value(params).unwrap();
            params.into_request().unwrap()
        };
        // As a list, and as models send one that they think has to be a string
        let list = json!(["Vigenère", "beaufort", "vigenere"]);
        for decoder in [
            list.clone(),
            json!(list.to_string()),
            json!("vigenere, beaufort"),
            json!("vigenere, beaufort, gronsfeld"),
        ] {
            let request = request(decoder);
            assert_eq!(request.decoders, ["vigenere", "beaufort"]);
            assert!(request.try_reversed);
        }

        assert_eq!(request(json!("\"base64\"")).decoders, ["base64"]);

        // A tag stands for its decoders
        let request = request(json!(["base64", "transposition"]));
        assert_eq!(request.decoders[0], "base64");
        for id in ["railfence", "columnar_transposition", "skip"] {
            assert!(request.decoders.iter().any(|found| found == id), "{id}");
        }
        let classic = params("classic", "x").into_request().unwrap();
        assert!(classic.decoders.len() > 20, "{:?}", classic.decoders);

        // With a key, only those that take one
        let keyed = with_key("transposition", "x", "3").into_request().unwrap();
        assert_eq!(keyed.decoders, ["railfence"]);

        assert!(keyed.left_out.is_empty(), "{:?}", keyed.left_out);

        // One that can't run doesn't stop the others
        let some = DecodeWithParams {
            decoder: ["base64", "caesar", "gronsfeld"].map(str::to_string).into(),
            ..with_key("", "x", "3")
        };
        let some = some.into_request().unwrap();
        assert_eq!(some.decoders, ["caesar"]);
        assert_eq!(some.left_out.len(), 2);
        assert!(some.left_out[0].error.contains("doesn't take a key"));
        assert!(some.left_out[1].error.contains("no decoder is called"));
        assert_eq!(run(some).unwrap().0.failed.len(), 2);

        let error = params("decoder", "x").into_request().unwrap_err();
        assert!(error.contains("the limit is 40"), "{error}");
        let error = serde_json::from_value::<DecodeWithParams>(json!({
            "decoder": ["base64", 13],
            "text": "x",
        }))
        .unwrap_err();
        assert!(error.to_string().contains("or a list of names"), "{error}");
    }

    #[test]
    fn into_request_rejects_unknown_decoders_and_names_similar_ones() {
        let error = params("rot1300", "hi").into_request().unwrap_err();
        assert!(
            error.starts_with(r#"no decoder is called "rot1300""#),
            "{error}"
        );
        assert!(error.contains("`list_decoders`"), "{error}");
        let error = params("the rail-fence cipher", "hi")
            .into_request()
            .unwrap_err();
        assert!(error.contains("railfence"), "{error}");
        assert!(error.len() < 400, "{error}");

        let error = params("  ", "hi").into_request().unwrap_err();
        assert!(error.contains("`decoder` is empty"), "{error}");

        let error = params(&"x".repeat(MAX_DECODER_NAME_CHARS + 1), "hi")
            .into_request()
            .unwrap_err();
        assert!(error.contains("the limit is 100"), "{error}");
    }

    #[test]
    fn into_request_checks_text_and_regex() {
        let error = params("base64", "").into_request().unwrap_err();
        assert!(error.contains("`text` is empty"), "{error}");

        assert!(params("base64", &"A".repeat(MAX_INPUT_CHARS))
            .into_request()
            .is_ok());
        let error = params("base64", &"A".repeat(MAX_INPUT_CHARS + 1))
            .into_request()
            .unwrap_err();
        assert!(error.contains("the limit is 65536"), "{error}");

        let request = DecodeWithParams {
            regex: Some(String::new()),
            ..params("base64", "aGk=")
        };
        assert_eq!(request.into_request().unwrap().regex, None);
        let error = DecodeWithParams {
            regex: Some("(unclosed".to_string()),
            ..params("base64", "aGk=")
        }
        .into_request()
        .unwrap_err();
        assert!(error.contains("not a valid regular expression"), "{error}");
    }

    #[test]
    fn into_request_only_passes_keys_to_decoders_that_take_them() {
        let request = with_key("caesar", "Uryyb", "13").into_request().unwrap();
        assert_eq!(request.key.as_deref(), Some("13"));

        // "" means no key.
        let request = with_key("base64", "aGk=", "").into_request().unwrap();
        assert_eq!(request.key, None);

        let error = with_key("base64", "aGk=", "13").into_request().unwrap_err();
        assert!(error.starts_with("Base64 doesn't take a key"), "{error}");
        assert!(error.contains("caesar"), "{error}");
        assert!(!error.contains("base64"), "{error}");
    }

    #[test]
    fn keys_can_be_numbers() {
        let params: DecodeWithParams = serde_json::from_value(serde_json::json!({
            "decoder": "caesar",
            "text": "Khoor zruog",
            "key": 23,
        }))
        .unwrap();
        assert_eq!(params.key.as_deref(), Some("23"));

        let params: DecodeWithParams =
            serde_json::from_value(serde_json::json!({ "decoder": "caesar", "text": "x" }))
                .unwrap();
        assert_eq!(params.key, None);

        let error = serde_json::from_value::<DecodeWithParams>(serde_json::json!({
            "decoder": "caesar",
            "text": "x",
            "key": [1, 2],
        }))
        .unwrap_err();
        assert!(
            error.to_string().contains("`key` must be a string"),
            "{error}"
        );
    }

    #[test]
    fn cracks_ciphers_and_decodes_encodings() {
        let output = decode(params("rot13", "Uryyb jbeyq"));
        assert_eq!(output.decoder.as_deref(), Some("caesar"));
        assert_eq!(output.status, DecodeWithStatus::PlaintextFound);
        assert_eq!(output.total_candidates, 1);
        let plaintext = &output.candidates[0];
        assert_eq!(plaintext.text, "Hello world");
        assert_eq!(plaintext.key.as_deref(), Some("13"));
        assert!(plaintext.is_plaintext);
        assert_eq!(plaintext.detection.as_ref().unwrap().checker, "english");

        let output = decode(params("hexadecimal", "3139322e3136382e302e31"));
        assert_eq!(output.status, DecodeWithStatus::PlaintextFound);
        let detection = output.candidates[0].detection.as_ref().unwrap();
        assert_eq!(
            detection.description,
            "Internet Protocol (IP) Address Version 4"
        );
        assert_eq!(detection.confidence, Some(0.7));
    }

    #[test]
    fn hashes_list_their_types_cracked_or_not() {
        // MD5 of "password"
        let output = decode(params("hash", "5f4dcc3b5aa765d61d8327deb882cf99"));
        assert_eq!(output.status, DecodeWithStatus::PlaintextFound);
        assert_eq!(output.candidates[0].text, "password");
        assert_eq!(output.hash_candidates[0].name, "MD5");
        assert_eq!(output.hash_candidates[0].hashcat, Some(0));

        // hashcat's example NTLM hash, of a word that isn't in the built-in list ("hashcat")
        let output = decode(params("hash", "b4b9b02e6f09a9bd760f388b67351e2b"));
        assert_eq!(output.status, DecodeWithStatus::NoCandidates);
        assert!(output
            .hash_candidates
            .iter()
            .any(|hash| hash.name == "NTLM"));

        let output = decode(params("hash", "not a hash"));
        assert!(output.hash_candidates.is_empty());
    }

    #[test]
    fn decrypts_with_a_key() {
        let output = decode(with_key("vigenere", "Rijvs uyvjn", "key"));
        assert_eq!(output.candidates[0].text, "Hello world");
        assert_eq!(output.candidates[0].key.as_deref(), Some("KEY"));

        let output = decode(with_key("affine", "IHHWVC SWFRCP", "a=5, b=8"));
        assert_eq!(output.candidates[0].text, "AFFINE CIPHER");

        let error = run(with_key("affine", "IHHWVC", "a=2, b=8")
            .into_request()
            .unwrap())
        .unwrap_err();
        assert!(error.starts_with("invalid key for Affine"), "{error}");
    }

    #[test]
    fn reports_candidates_no_check_accepted() {
        let output = decode(params("caesar", "xqzjv kplmw"));
        assert_eq!(output.status, DecodeWithStatus::NoPlaintext);
        assert_eq!(output.total_candidates, 25);
        assert_eq!(output.candidates.len(), DEFAULT_CANDIDATES);
        let all = DecodeWithParams {
            max_candidates: Some(100),
            ..params("caesar", "xqzjv kplmw")
        };
        assert_eq!(decode(all).candidates.len(), 25);
        assert!(output
            .candidates
            .iter()
            .all(|candidate| !candidate.is_plaintext && candidate.detection.is_none()));

        let output = decode(params("base64", "!!!"));
        assert_eq!(output.status, DecodeWithStatus::NoCandidates);
        assert!(output.candidates.is_empty());
    }

    #[test]
    fn several_decoders_share_one_list() {
        // Beaufort with the key LEMON, and Atbash of the text from right to left
        let several = |text: &str| {
            decode(DecodeWithParams {
                decoder: vec!["polyalphabetic", "vigenere", "beaufort", "atbash", "base64"]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
                text: text.to_string(),
                ..DecodeWithParams::default()
            })
        };
        let output = several("Lltolb et lnpr, thj hricp pwbd ahjix vha sw lxsebh");
        assert_eq!(output.status, DecodeWithStatus::PlaintextFound);
        assert_eq!(output.decoder, None);
        let best = &output.candidates[0];
        assert_eq!(best.decoder.as_deref(), Some("Beaufort"), "{output:?}");
        assert_eq!(best.key.as_deref(), Some("LEMON"));
        // Rejected candidates say nothing next to a plaintext
        assert!(output.candidates.iter().all(|c| c.is_plaintext));
        assert!(output.total_candidates > output.candidates.len());

        let output = several("vhfls vsg ul kvghillw vsg ml vivd hivsgliy vsg");
        let best = &output.candidates[0];
        assert_eq!(best.text, "the brothers were on the doorstep of the house");
        assert_eq!(best.decoder.as_deref(), Some("atbash"), "{output:?}");
        assert!(best.input_reversed);
    }

    #[test]
    fn several_decoders_need_only_one_that_takes_the_key() {
        let output = decode(DecodeWithParams {
            decoder: vec!["caesar".to_string(), "vigenere".to_string()],
            ..with_key("", "Rijvs uyvjn", "key")
        });
        assert_eq!(output.candidates[0].text, "Hello world");
        assert_eq!(output.failed.len(), 1, "{:?}", output.failed);
        assert_eq!(output.failed[0].decoder, "caesar");

        let shifts = DecodeWithParams {
            decoder: vec!["caesar".to_string(), "rot47".to_string()],
            ..with_key("", "Rijvs", "key")
        };
        let error = run(shifts.into_request().unwrap()).unwrap_err();
        assert!(error.contains("isn't a whole number"), "{error}");
    }

    #[test]
    fn draws_the_steps_to_a_plaintext() {
        let request = |include_svg| {
            let history = json!([
                { "text": "VXJ5eWIgamJleXE=" },
                { "decoder": "b64", "text": "Uryyb jbeyq" },
            ]);
            let params = DecodeWithParams {
                history: serde_json::from_value(history).unwrap(),
                include_svg,
                ..params("rot13", "Uryyb jbeyq")
            };
            params.into_request().unwrap()
        };
        for include_svg in [None, Some(true)] {
            let graph = run(request(include_svg)).unwrap().1.unwrap();
            assert_eq!(graph.nodes.len(), 3);
            let svg = graph::svg(&graph);
            assert!(svg.contains("Input → Base64 → Caesar (key 13)"), "{svg}");
        }
        assert_eq!(run(request(Some(false))).unwrap().1, None);

        // Rejected candidates are only drawn on request
        let rejected = |include_svg| {
            let params = DecodeWithParams {
                include_svg,
                ..params("caesar", "xqzjv kplmw")
            };
            run(params.into_request().unwrap()).unwrap().1
        };
        assert_eq!(rejected(None), None);
        assert_eq!(rejected(Some(true)).unwrap().nodes.len(), 6);

        // The decoder made nothing of the text, so there is no step to draw
        let nothing = DecodeWithParams {
            include_svg: Some(true),
            ..params("base64", "!!!")
        };
        assert_eq!(run(nothing.into_request().unwrap()).unwrap().1, None);
    }

    #[test]
    fn compact_answers_leave_out_what_says_nothing() {
        let output = compact(&decode(params("rot13", "Uryyb jbeyq"))).unwrap();
        let candidate = json!({
            "text": "Hello world",
            "key": "13",
            "is_plaintext": true,
            "score": 0.76,
            "known_words": 1.0,
            "detection": { "checker": "english", "description": "Words", "confidence": null },
        });
        assert_eq!(output["candidates"], json!([candidate]));
        let output = compact(&decode(params("caesar", "xqzjv"))).unwrap();
        let candidate = output["candidates"][0].as_object().unwrap();
        let fields: Vec<&String> = candidate.keys().collect();
        assert_eq!(fields.len(), 3, "{fields:?}");
        assert_eq!(candidate["is_plaintext"], false);
    }

    #[test]
    fn into_request_checks_the_history_even_without_a_picture() {
        let history = vec![HistoryStep::default(), HistoryStep::default()];
        let error = DecodeWithParams {
            history: Some(history),
            include_svg: Some(false),
            ..params("base64", "aGk=")
        }
        .into_request()
        .unwrap_err();
        assert!(
            error.starts_with("`history[1].decoder` is missing"),
            "{error}"
        );
    }

    #[test]
    fn limit_candidates_keeps_whole_candidates_under_the_limits() {
        let half = "a".repeat(MAX_OUTPUT_CHARS / 2);
        let kept = limit_candidates(
            vec![candidate(&half), candidate(&half), candidate("b")],
            100,
        );
        // The second one uses up the budget exactly, so the third is left out.
        assert_eq!(kept.len(), 2);
        assert!(kept.iter().all(|candidate| !candidate.truncated));

        let many = || (0..MAX_CANDIDATES + 10).map(|_| candidate("x")).collect();
        assert_eq!(limit_candidates(many(), 100).len(), MAX_CANDIDATES);
        assert_eq!(limit_candidates(many(), 5).len(), 5);
        // Next to a plaintext, the rejected ones say nothing
        let mut found: Vec<CandidateOutput> = many();
        found[0].is_plaintext = true;
        assert_eq!(limit_candidates(found, 5).len(), 1);
    }

    #[test]
    fn limit_candidates_cuts_the_one_that_crosses_the_limit() {
        // Multi-byte characters count once and are never split.
        let long = "é".repeat(MAX_OUTPUT_CHARS - 10);
        let kept = limit_candidates(
            vec![candidate(&long), candidate(&"ü".repeat(50)), candidate("z")],
            100,
        );

        assert_eq!(kept.len(), 2);
        assert!(!kept[0].truncated);
        assert!(kept[1].truncated);
        assert_eq!(kept[1].text, "ü".repeat(10));
        let chars: usize = kept.iter().map(|c| c.text.chars().count()).sum();
        assert_eq!(chars, MAX_OUTPUT_CHARS);

        let huge = limit_candidates(vec![candidate(&"q".repeat(MAX_OUTPUT_CHARS * 3))], 100);
        assert_eq!(huge[0].text.len(), MAX_OUTPUT_CHARS);
        assert!(huge[0].truncated);
    }

    #[test]
    fn limit_candidates_counts_characters_as_json_writes_them() {
        // Binary decodings are full of control characters, which JSON writes as `\u0001`.
        let binary = "\u{1}".repeat(20_000);
        let kept = limit_candidates(vec![candidate(&binary), candidate("next")], 100);

        assert_eq!(kept.len(), 1);
        assert!(kept[0].truncated);
        assert_eq!(kept[0].text.chars().count(), MAX_OUTPUT_CHARS / 6);
        assert!(json_len(&kept[0].text) <= MAX_OUTPUT_CHARS);

        assert_eq!(json_chars('a'), 1);
        assert_eq!(json_chars('é'), 1);
        assert_eq!(json_chars('"'), 2);
        assert_eq!(json_chars('\n'), 2);
        assert_eq!(json_chars('\u{7}'), 6);
        for c in ['"', '\\', '\n', '\t', '\u{0}', '\u{1f}', '\u{7f}', 'x'] {
            assert_eq!(json_chars(c), json_len(&c.to_string()), "{c:?}");
        }
    }

    /// How many characters `text` takes in JSON, without the quotes. For ASCII text only:
    /// it counts bytes.
    fn json_len(text: &str) -> usize {
        serde_json::to_string(text).unwrap().len() - 2
    }

    #[test]
    fn large_results_are_limited() {
        // ROT47 cracking returns 93 candidates of 1,000 characters each.
        let text: String = "Gur dhvpx oebja sbk whzcf bire gur ynml qbt. "
            .chars()
            .cycle()
            .take(1_000)
            .collect();
        let output = decode(DecodeWithParams {
            max_candidates: Some(100),
            ..params("rot47", &text)
        });
        assert_eq!(output.total_candidates, 93);
        let (last, whole) = output.candidates.split_last().unwrap();
        assert!(whole.len() > 60, "{}", whole.len());
        assert!(whole.iter().all(|candidate| !candidate.truncated));
        assert!(last.truncated);
        // Some rotations contain `"` and `\`, which JSON escapes.
        let chars: usize = output.candidates.iter().map(|c| json_len(&c.text)).sum();
        assert!(
            (MAX_OUTPUT_CHARS - 1..=MAX_OUTPUT_CHARS).contains(&chars),
            "{chars}"
        );
    }
}
