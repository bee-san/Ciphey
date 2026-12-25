//! The `list_decoders` tool: the decoders, few words about each, and all there is to know about
//! those that a caller asks for. Also finds decoders by words, for the errors of `decode_with`.

use ciphey::agent::DecoderInfo;
use rmcp::schemars;
use serde::{Deserialize, Serialize};

use crate::server::check_length;

/// Longest `query` that `list_decoders` accepts, in characters.
const MAX_QUERY_CHARS: usize = 100;

/// Arguments of the `list_decoders` tool.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct ListParams {
    /// Only those with these words in their names, tags or description, such as `transposition`,
    /// `polybius`, `morse`, `compression`, `base58`.
    #[schemars(length(max = MAX_QUERY_CHARS))]
    pub query: Option<String>,
    /// Also the description, tags, key format and a link of each. Default false: all of them are
    /// 60,000 characters, so pass a `query` too.
    pub details: Option<bool>,
}

/// Result of the `list_decoders` tool.
#[derive(Debug, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DecoderList {
    /// The decoders, sorted by `id`.
    pub decoders: Vec<ListedDecoder>,
}

/// A decoder. Without `details` it has only the first three fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ListedDecoder {
    /// What to pass as `decoder`, such as `base64` or `caesar`.
    pub id: String,
    /// Other names that work, such as `b64` or `rot13`. Left out if there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    /// An example of a `key`, such as `a=5, b=8`. Left out if the decoder takes no key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// The name in answers, such as `Base64`. It works as `decoder` too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// What the decoder handles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// How to write a key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_format: Option<String>,
    /// Categories such as `base`, `substitution` or `transposition`. `decode_with` takes one as
    /// `decoder` too, for every decoder in it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Where to read more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
}

impl ListedDecoder {
    /// `info` with all its fields.
    fn detailed(info: &ciphey::DecoderInfo) -> Self {
        let info = DecoderInfo::from(info);
        Self {
            id: info.id,
            aliases: info.aliases,
            key: info.key_example,
            name: Some(info.name),
            description: Some(info.description),
            key_format: info.key_format,
            tags: info.tags,
            link: Some(info.link),
        }
    }

    /// `info` in few words.
    fn short(info: &ciphey::DecoderInfo) -> Self {
        Self {
            name: None,
            description: None,
            key_format: None,
            tags: Vec::new(),
            link: None,
            ..Self::detailed(info)
        }
    }
}

impl ListParams {
    /// The list. An `Err` tells the caller what to fix.
    pub fn list(self) -> Result<DecoderList, String> {
        let query = self.query.unwrap_or_default();
        check_length("query", &query, MAX_QUERY_CHARS)?;
        let found = matching(&query);
        if found.is_empty() {
            return Err(format!(
                "no decoder has {:?} in its names, tags or description. Try another word, or leave \
                 `query` out for all {}",
                query.trim(),
                ciphey::list_decoders().len()
            ));
        }
        let entry = if self.details.unwrap_or(false) {
            ListedDecoder::detailed
        } else {
            ListedDecoder::short
        };
        Ok(DecoderList {
            decoders: found.into_iter().map(entry).collect(),
        })
    }
}

/// The decoders that have every word of `query` in their names, tags or description: all of them
/// for an empty one.
pub fn matching(query: &str) -> Vec<&'static ciphey::DecoderInfo> {
    let words: Vec<String> = query.split_whitespace().map(normalised).collect();
    let decoders = ciphey::list_decoders().iter();
    decoders
        .filter(|info| {
            let texts = [info.function, info.name, info.description].into_iter();
            let texts = texts.chain(info.aliases.iter().copied());
            let texts = texts.chain(info.tags.iter().copied());
            let text = texts.map(normalised).collect::<Vec<_>>().join("\n");
            words.iter().all(|word| text.contains(word))
        })
        .collect()
}

/// The decoders with the tag `tag`.
pub fn tagged(tag: &str) -> impl Iterator<Item = &'static ciphey::DecoderInfo> {
    let wanted = tag_name(tag);
    ciphey::list_decoders()
        .iter()
        .filter(move |info| info.tags.iter().any(|tag| tag_name(tag) == wanted))
}

/// `tag` as [`tagged`] compares it. Half of the old ciphers are `classic`, the others `classical`.
fn tag_name(tag: &str) -> String {
    let tag = normalised(tag);
    if tag == "classical" {
        return "classic".to_string();
    }
    tag
}

/// `name` in lower case without spaces, hyphens and underscores, as `decode_with` compares names.
fn normalised(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, ' ' | '-' | '_'))
        .flat_map(char::to_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(query: &str, details: Option<bool>) -> Vec<ListedDecoder> {
        let query = Some(query.to_string());
        ListParams { query, details }.list().unwrap().decoders
    }

    fn ids(query: &str) -> Vec<String> {
        let decoders = list(query, None);
        decoders.into_iter().map(|decoder| decoder.id).collect()
    }

    #[test]
    fn the_whole_list_is_short() {
        let list = ListParams::default().list().unwrap();
        assert_eq!(list.decoders.len(), ciphey::list_decoders().len());
        let json = serde_json::to_string(&list).unwrap();
        // Clients cut long answers, and a model reads all of it
        assert!(json.len() < 8_000, "{} characters", json.len());

        let find = |id: &str| list.decoders.iter().find(|d| d.id == id).unwrap();
        let caesar = serde_json::to_value(find("caesar")).unwrap();
        let expected = serde_json::json!({ "id": "caesar", "aliases": ["rot13"], "key": "13" });
        assert_eq!(caesar, expected);
        let morse = serde_json::to_value(find("morse")).unwrap();
        assert_eq!(morse, serde_json::json!({ "id": "morse" }));
        assert!(list.decoders.is_sorted_by_key(|decoder| &decoder.id));
    }

    #[test]
    fn details_have_everything_about_a_decoder() {
        let affine = &list("affine", Some(true))[0];
        assert_eq!(affine.name.as_deref(), Some("Affine"));
        assert_eq!(affine.key.as_deref(), Some("a=5, b=8"));
        let format = affine.key_format.as_deref().unwrap();
        assert!(format.contains("coprime with 26"), "{format}");
        assert!(affine.description.is_some() && affine.link.is_some());
        assert!(affine.tags.iter().any(|tag| tag == "substitution"));
    }

    #[test]
    fn queries_look_at_names_tags_and_descriptions() {
        let transpositions = ids("Transposition");
        for id in ["columnar_transposition", "railfence", "redefence", "skip"] {
            assert!(transpositions.iter().any(|found| found == id), "{id}");
        }
        assert!(!transpositions.iter().any(|found| found == "vigenere"));
        assert_eq!(ids("b64"), ["base64"]);
        assert_eq!(ids("single-byte xor"), ["xor_single_byte"]);
        assert!(ids("minecraft").contains(&"standard_galactic_alphabet".to_string()));

        let nothing = ListParams {
            query: Some("enigma machine".to_string()),
            details: None,
        };
        let error = nothing.list().unwrap_err();
        assert!(error.contains(r#""enigma machine""#), "{error}");
        let long = ListParams {
            query: Some("x".repeat(MAX_QUERY_CHARS + 1)),
            details: None,
        };
        assert!(long.list().unwrap_err().contains("the limit is 100"));
    }

    #[test]
    fn tags_name_groups() {
        let classic: Vec<&str> = tagged("classical").map(|info| info.function).collect();
        for id in ["vigenere", "playfair", "railfence"] {
            assert!(classic.contains(&id), "{id} in {classic:?}");
        }
        let polyalphabetic: Vec<&str> = tagged("polyalphabetic").map(|i| i.function).collect();
        for id in ["vigenere", "beaufort", "vigenere_autokey", "porta"] {
            assert!(polyalphabetic.contains(&id), "{id} in {polyalphabetic:?}");
        }
        // A Caesar text under this tag without Caesar came back as nearly right ASCII shifts
        assert!(tagged("substitution").any(|info| info.function == "caesar"));
        assert_eq!(tagged("no such tag").count(), 0);
    }
}
