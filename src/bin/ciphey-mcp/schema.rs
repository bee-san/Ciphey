//! Shorter JSON schemas for the arguments of the tools. A model reads them with every request, so
//! what they leave out saves tokens each time.

use rmcp::model::JsonObject;
use serde_json::Value;

/// `schema` without what a model has no use for: the dialect, number formats, and that an optional
/// argument can be null (the server accepts null anyway). Line breaks in descriptions become
/// spaces.
pub fn short(schema: &JsonObject) -> JsonObject {
    let mut schema = schema.clone();
    schema.remove("$schema");
    if let Some(Value::Object(arguments)) = schema.get_mut("properties") {
        arguments.values_mut().for_each(shorten);
    }
    schema
}

/// Shortens the schema of one argument, and those of its parts.
fn shorten(schema: &mut Value) {
    let Value::Object(fields) = schema else {
        return;
    };
    fields.remove("format");
    if fields.get("default").is_some_and(Value::is_null) {
        fields.remove("default");
    }
    if let Some(Value::Array(types)) = fields.get_mut("type") {
        types.retain(|name| name != "null");
        if let [only] = &types[..] {
            let only = only.clone();
            fields.insert("type".to_string(), only);
        }
    }
    if let Some(Value::Array(values)) = fields.get_mut("enum") {
        values.retain(|value| !value.is_null());
    }
    if let Some(Value::String(text)) = fields.get_mut("description") {
        *text = text.replace('\n', " ");
    }
    if let Some(Value::Object(properties)) = fields.get_mut("properties") {
        properties.values_mut().for_each(shorten);
    }
    if let Some(items) = fields.get_mut("items") {
        shorten(items);
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn schemas_keep_what_a_model_needs() {
        let schema = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["steps"],
            "properties": {
                "seconds": {
                    "description": "How long,\nat most.",
                    "type": ["integer", "null"],
                    "format": "uint32",
                    "maximum": 30,
                },
                "level": { "type": ["string", "null"], "enum": ["low", "high", null] },
                "steps": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": { "format": { "type": ["string", "null"], "default": null } },
                    },
                },
            },
        });
        let Value::Object(schema) = schema else {
            unreachable!()
        };
        let expected = json!({
            "type": "object",
            "required": ["steps"],
            "properties": {
                "seconds": {
                    "description": "How long, at most.",
                    "type": "integer",
                    "maximum": 30,
                },
                "level": { "type": "string", "enum": ["low", "high"] },
                "steps": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        // An argument called `format` stays
                        "properties": { "format": { "type": "string" } },
                    },
                },
            },
        });
        assert_eq!(Value::Object(short(&schema)), expected);
    }
}
