//! The interactive view of the decode graph, for clients that support
//! [MCP Apps](https://modelcontextprotocol.io/extensions/apps/overview): graph.html, which
//! they show next to an answer of `decode` or `decode_with`. It draws the SVG that the answer
//! links to, to zoom, move and save. Other clients ignore it.

use rmcp::model::{ExtensionCapabilities, MetaObject, Resource, ResourceContents};
use serde_json::{json, Value};

/// The name of the extension, which both sides have to announce.
const EXTENSION: &str = "io.modelcontextprotocol/ui";
/// Where the view is, for the tools that have it.
pub const URI: &str = "ui://ciphey/graph.html";
/// The media type of the views of MCP Apps.
const MIME_TYPE: &str = "text/html;profile=mcp-app";
/// The view: one page that loads nothing.
const HTML: &str = include_str!("graph.html");

/// The extensions that the server announces.
pub fn extensions() -> ExtensionCapabilities {
    ExtensionCapabilities::from([(EXTENSION.to_string(), rmcp::model::JsonObject::new())])
}

/// The `_meta` of a tool whose answers the view shows.
pub fn tool_meta() -> MetaObject {
    ui_meta(json!({ "resourceUri": URI }))
}

/// The view, as `resources/list` lists it.
pub fn resource() -> Resource {
    Resource::new(URI, "decode-graph")
        .with_title("Decode graph")
        .with_description("Shows the graph of a decode or decode_with answer, to zoom and save.")
        .with_mime_type(MIME_TYPE)
        .with_meta(resource_meta())
}

/// The view itself, as `resources/read` returns it.
pub fn contents() -> ResourceContents {
    ResourceContents::text(HTML, URI)
        .with_mime_type(MIME_TYPE)
        .with_meta(resource_meta())
}

/// The `_meta` of the view. It names no origins, so clients let it load nothing.
fn resource_meta() -> MetaObject {
    ui_meta(json!({ "prefersBorder": true }))
}

/// A `_meta` with the fields of MCP Apps.
fn ui_meta(fields: Value) -> MetaObject {
    let mut meta = MetaObject::new();
    meta.0.insert("ui".to_string(), fields);
    meta
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use ciphey::graph_svg::{DecodeGraph, GraphNode};

    use super::*;

    #[test]
    fn view_loads_nothing() {
        assert!(HTML.starts_with("<!doctype html>"));
        for loads in ["src=", "href=\"", "url(", "@import", "import(", "fetch("] {
            assert!(!HTML.contains(loads), "{loads}");
        }
        assert_eq!(HTML.matches("<script").count(), 1);
    }

    #[test]
    fn view_has_a_dark_color_for_every_color_of_the_graph() {
        // An answer, a step, texts off the path, and a group of them
        let mut graph = DecodeGraph::new("a")
            .step("Base64", None, "b")
            .step("caesar", Some("13"), "c")
            .answer("English Checker");
        for (id, decoder) in [(10, "Reverse"), (11, "rot47"), (12, "rot47"), (13, "rot47")] {
            graph.nodes.push(GraphNode {
                id,
                parent: Some(0),
                decoder: Some(decoder.to_string()),
                ..GraphNode::default()
            });
        }
        let svg = crate::graph::svg(&graph);
        let colors = regex::Regex::new(r##"(?:fill|stroke)="(#[0-9a-f]{6})""##).unwrap();
        let colors = colors.captures_iter(&svg).map(|found| found[1].to_string());
        let colors: BTreeSet<String> = colors.collect();
        assert_eq!(colors.len(), 7, "{colors:?}");
        for color in colors {
            assert!(HTML.contains(&format!(r#"["{color}", "#)), "{color}");
        }
    }
}
