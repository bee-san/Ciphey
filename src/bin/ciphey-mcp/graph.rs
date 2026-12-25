//! The picture of the decode graph in the answers of `decode` and `decode_with`: a box per
//! text, drawn by [`ciphey::graph_svg`] as an SVG, and as a PNG for the many clients that
//! show images but not SVGs. The interactive view of the same SVG is in [`crate::app`].
//!
//! Models read what is in an answer. With one to three steps, the PNG costs them 350 to 500 tokens
//! and the SVG another 800 to 1,300. So an answer has the PNG and a link to the SVG, which
//! [`Graphs`] keeps for a while, and the SVG itself only if the caller asks for it.

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ciphey::agent::DecodeWithOutput;
use ciphey::detection::CheckerKind;
use ciphey::graph_svg::{render_svg, DecodeGraph, GraphNode, SvgOptions};
use resvg::tiny_skia::{Pixmap, Transform};
use resvg::usvg::{self, fontdb, FontData, FontKey, FontResolver, FontdbResolver};
use rmcp::model::{
    Annotations, CallToolResult, ContentBlock, EmbeddedResource, Resource, ResourceContents, Role,
};
use rmcp::schemars;
use serde::{Deserialize, Serialize};

use crate::decode_with::{string_or_number, MAX_DECODER_NAME_CHARS};
use crate::server::{check_length, MAX_INPUT_CHARS};

/// Most steps in a `history`.
pub const MAX_HISTORY_STEPS: usize = 30;
/// How many characters of its text a box of the SVG has in its tooltip. Fewer than on the
/// website, because the SVG may end up in the model's context.
const TEXT_CHARS: usize = 500;
/// The widest PNG, in pixels. Claude scales wider images down, which blurs the text.
const PNG_WIDTH: f32 = 1568.0;
/// How far a small graph is scaled up, for sharp text on screens with a high resolution.
const PNG_SCALE: f32 = 2.0;
/// The most boxes from left to right in the PNG: with more, the text would be too small to
/// read. The SVG has them all.
const PNG_BOXES: usize = 7;
/// After this many characters that no font has, the system's fonts are no longer searched.
/// With many fonts installed, each search takes a while.
const MAX_FONT_MISSES: usize = 8;
/// The media type of the SVG.
const SVG_TYPE: &str = "image/svg+xml";
/// How many SVGs [`Graphs`] keeps. Each has a few kilobytes.
const KEPT_GRAPHS: usize = 50;

/// What the `include_svg` argument asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PictureChoice {
    /// No picture: `false`.
    None,
    /// A PNG with the plaintext, and a link to the SVG: the default.
    Png,
    /// The SVG in the answer as well: `true`.
    WithSvg,
}

impl PictureChoice {
    /// What `include_svg` stands for.
    pub fn from_argument(include_svg: Option<bool>) -> Self {
        match include_svg {
            Some(false) => PictureChoice::None,
            None => PictureChoice::Png,
            Some(true) => PictureChoice::WithSvg,
        }
    }
}

/// A step.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[schemars(inline)]
pub struct HistoryStep {
    /// Left out for the original text.
    #[schemars(length(max = MAX_DECODER_NAME_CHARS))]
    pub decoder: Option<String>,
    /// Its key, if any.
    #[serde(default, deserialize_with = "string_or_number")]
    #[schemars(with = "Option<String>", length(max = MAX_INPUT_CHARS))]
    pub key: Option<String>,
    /// The text after it. The start of a long one is enough.
    #[schemars(length(max = MAX_INPUT_CHARS))]
    pub text: String,
}

/// The graph of the steps in `history` and of `text`, which they led to and which is about
/// to be decoded. An `Err` tells the caller what to fix.
pub fn chain(history: &[HistoryStep], text: &str) -> Result<DecodeGraph, String> {
    if history.len() > MAX_HISTORY_STEPS {
        return Err(format!(
            "`history` has {} steps; the limit is {MAX_HISTORY_STEPS}",
            history.len()
        ));
    }
    let mut graph = DecodeGraph::default();
    for (i, step) in history.iter().enumerate() {
        let argument = |field: &str| format!("history[{i}].{field}");
        let decoder = step.decoder.as_deref().unwrap_or_default().trim();
        let key = step.key.as_deref().unwrap_or_default();
        check_length(&argument("decoder"), decoder, MAX_DECODER_NAME_CHARS)?;
        check_length(&argument("key"), key, MAX_INPUT_CHARS)?;
        check_length(&argument("text"), &step.text, MAX_INPUT_CHARS)?;
        if decoder.is_empty() && i > 0 {
            return Err(format!(
                "`{}` is missing: only the first step, the original text, has none",
                argument("decoder")
            ));
        }
        let name = ciphey::decoder_info(decoder).map_or(decoder, |info| info.name);
        add_step(
            &mut graph,
            GraphNode {
                decoder: (!name.is_empty()).then(|| name.to_string()),
                key: step.key.clone(),
                ..start_of(&step.text)
            },
        );
    }
    match (history.last(), graph.nodes.last_mut()) {
        // The last step gave `text`, or the start of it
        (Some(step), Some(node)) if text.starts_with(step.text.trim_end()) => {
            let start = start_of(text);
            node.text = start.text;
            node.length = start.length;
        }
        // The caller changed the text after the last step, by taking a part of it for example
        (Some(_), _) => add_step(
            &mut graph,
            GraphNode {
                decoder: Some("Edited".to_string()),
                ..start_of(text)
            },
        ),
        (None, _) => add_step(&mut graph, start_of(text)),
    }
    Ok(graph)
}

/// `text` from right to left.
pub fn turned_round(text: &str) -> String {
    text.chars().rev().collect()
}

/// Adds what decoders made of `text`, the last one in `graph`. The only candidate is on the path,
/// and so is plaintext. Of several candidates that aren't, none is: the caller has yet to
/// choose.
pub fn add_candidates(graph: &mut DecodeGraph, text: &str, decoded: &DecodeWithOutput) {
    let last = graph.nodes.last().map(|node| node.id);
    let mut reversed = None;
    for candidate in &decoded.candidates {
        let found = candidate.detection.as_ref();
        let checker = found.and_then(|found| found.checker.parse::<CheckerKind>().ok());
        let parent = if candidate.input_reversed {
            // One box for all that were decoded from it
            *reversed.get_or_insert_with(|| {
                let id = next_id(graph);
                graph.nodes.push(GraphNode {
                    id,
                    parent: last,
                    decoder: Some("Reverse".to_string()),
                    ..start_of(&turned_round(text))
                });
                Some(id)
            })
        } else {
            last
        };
        graph.nodes.push(GraphNode {
            id: next_id(graph),
            parent,
            decoder: candidate.decoder.clone().or(decoded.decoder.clone()),
            key: candidate.key.clone(),
            on_path: decoded.candidates.len() == 1,
            checker: checker.map(|checker| checker.name().to_string()),
            ..start_of(&candidate.text)
        });
    }
}

/// Adds `node` to the end of the path.
fn add_step(graph: &mut DecodeGraph, node: GraphNode) {
    graph.nodes.push(GraphNode {
        id: next_id(graph),
        parent: graph.nodes.last().map(|last| last.id),
        on_path: true,
        ..node
    });
}

/// The id of the next node in `graph`.
fn next_id(graph: &DecodeGraph) -> u64 {
    graph.nodes.len() as u64
}

/// A node with as much of `text` as the picture shows.
fn start_of(text: &str) -> GraphNode {
    GraphNode {
        text: text.chars().take(TEXT_CHARS).collect(),
        length: Some(text.chars().count()),
        ..GraphNode::default()
    }
}

/// Draws `graph` as an SVG.
pub fn svg(graph: &DecodeGraph) -> String {
    render_svg(graph, &SvgOptions::new().text_chars(TEXT_CHARS))
}

/// Draws `graph` as a PNG, in Base64. `None` if that fails, which it shouldn't.
///
/// It is the picture that [`svg`] draws, except that steps in the middle of a long path are
/// left out.
pub fn png(graph: &DecodeGraph) -> Option<String> {
    let steps = graph.nodes.iter().filter(|node| node.on_path).count();
    let svg = if steps > PNG_BOXES {
        render_svg(graph, &SvgOptions::new().max_boxes(PNG_BOXES))
    } else {
        svg(graph)
    };
    let fonts = Fonts::new();
    let resolvers = usvg::Resolvers {
        font: &fonts,
        ..usvg::Resolvers::default()
    };
    let tree = usvg::Tree::from_str(&svg, &usvg::Options::default(), &resolvers).ok()?;
    let (width, height) = (tree.size().width(), tree.size().height());
    let scale = (PNG_WIDTH / width).min(PNG_SCALE);
    let pixels = |length: f32| (length * scale).round() as u32;
    let mut pixmap = Pixmap::new(pixels(width), pixels(height))?;
    let transform = Transform::from_scale(scale, scale);
    resvg::render(&tree, transform, &mut pixmap.as_mut());
    Some(BASE64.encode(encode_png(&pixmap)?))
}

/// Encodes `pixmap`, which has to be opaque, with a palette: that makes the file half as
/// large. A picture with too many colors for one (emoji, say) is encoded without.
fn encode_png(pixmap: &Pixmap) -> Option<Vec<u8>> {
    let Some((palette, indexes)) = with_palette(pixmap) else {
        return pixmap.encode_png().ok();
    };
    let mut file = Vec::new();
    let mut encoder = png::Encoder::new(&mut file, pixmap.width(), pixmap.height());
    encoder.set_color(png::ColorType::Indexed);
    encoder.set_palette(palette);
    encoder.set_compression(png::Compression::High);
    let mut writer = encoder.write_header().ok()?;
    writer.write_image_data(&indexes).ok()?;
    writer.finish().ok()?;
    Some(file)
}

/// The colors of `pixmap`, without those that are nearly the same, and the index of each
/// pixel's color among them.
/// `None` if there are more than 256.
fn with_palette(pixmap: &Pixmap) -> Option<(Vec<u8>, Vec<u8>)> {
    // The edges of text have hundreds of shades: those too close to tell apart become one,
    // the first of them, so the background keeps its exact color
    let round = |channel: u8| (channel / 5) * 5;
    let mut colors: HashMap<[u8; 3], u8> = HashMap::new();
    let mut palette = Vec::new();
    let mut indexes = Vec::with_capacity(pixmap.pixels().len());
    for pixel in pixmap.pixels() {
        let color = [pixel.red(), pixel.green(), pixel.blue()];
        let group = color.map(round);
        let index = match colors.get(&group) {
            Some(&index) => index,
            None => {
                let index = u8::try_from(colors.len()).ok()?;
                colors.insert(group, index);
                palette.extend(color);
                index
            }
        };
        indexes.push(index);
    }
    Some((palette, indexes))
}

/// The fonts of the PNG: those in this program, and the system's for characters that they
/// lack. The system's are only loaded when one is needed, because that takes a while.
struct Fonts {
    /// The fonts in this program
    bundled: FontdbResolver,
    /// The same fonts, with the same keys, followed by the system's
    all: FontdbResolver,
    /// How many characters no font had
    misses: AtomicUsize,
}

impl Fonts {
    /// The fonts, none of them loaded yet.
    fn new() -> Self {
        Fonts {
            bundled: FontdbResolver::new(bundled_fonts),
            all: FontdbResolver::new(|| {
                let mut fonts = bundled_fonts();
                fonts.load_system_fonts();
                fonts
            }),
            misses: AtomicUsize::new(0),
        }
    }
}

/// The fonts in this program (fonts/README.md).
fn bundled_fonts() -> fontdb::Database {
    let mut fonts = fontdb::Database::new();
    fonts.load_font_data(include_bytes!("fonts/NotoSans-Regular.ttf").to_vec());
    fonts.load_font_data(include_bytes!("fonts/NotoSans-Bold.ttf").to_vec());
    fonts.load_font_data(include_bytes!("fonts/DejaVuSansMono.ttf").to_vec());
    fonts
}

impl FontResolver for Fonts {
    fn select_font(&self, font: &usvg::Font) -> Option<FontKey> {
        self.bundled.select_font(font)
    }

    fn select_fallback(&self, c: char, font: &usvg::Font, used: &[FontKey]) -> Option<FontKey> {
        let bundled = self.bundled.select_fallback(c, font, used);
        let give_up = c.is_control() || self.misses.load(Ordering::Relaxed) >= MAX_FONT_MISSES;
        if bundled.is_some() || give_up {
            return bundled;
        }
        let found = self.all.select_fallback(c, font, used);
        if found.is_none() {
            self.misses.fetch_add(1, Ordering::Relaxed);
        }
        found
    }

    fn load(&self, key: FontKey) -> Option<FontData> {
        self.bundled.load(key).or_else(|| self.all.load(key))
    }
}

/// What a worker made of a `decode` or `decode_with` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer<T> {
    /// The structured output.
    pub output: T,
    /// Its graph as an SVG, if there is one.
    pub svg: Option<String>,
    /// The PNG of the same graph, in Base64.
    pub png: Option<String>,
}

impl<T: Serialize> Answer<T> {
    /// The answer as clients get it: the output, and the picture as an image and as a link to the
    /// SVG in `graphs`, or the SVG itself if `embeds_svg`.
    ///
    /// The text block has the output as JSON for clients that don't read structured output. It is
    /// the same JSON: clients that pass both on to the model leave out one of them then.
    pub fn into_result(self, graphs: &Graphs, embeds_svg: bool) -> Result<CallToolResult, String> {
        let output = serde_json::to_value(&self.output)
            .map_err(|error| format!("could not encode the answer: {error}"))?;
        let mut result = CallToolResult::structured(output);
        let png = self.png.map(|png| ContentBlock::image(png, "image/png"));
        result.content.extend(png);
        if let Some(svg) = self.svg {
            let for_the_user = Annotations::default().with_audience(vec![Role::User]);
            let uri = graphs.keep(&svg);
            result.content.push(if embeds_svg {
                let file = ResourceContents::text(svg, uri).with_mime_type(SVG_TYPE);
                ContentBlock::Resource(EmbeddedResource::new(file).with_annotations(for_the_user))
            } else {
                let mut link = Resource::new(uri, "decode-graph.svg").with_mime_type(SVG_TYPE);
                link.annotations = Some(for_the_user);
                ContentBlock::resource_link(link)
            });
        }
        Ok(result)
    }
}

/// The SVGs of the last answers, by their URIs, for clients and views that follow the link in an
/// answer. They are only in memory.
#[derive(Debug, Clone, Default)]
pub struct Graphs(Arc<Mutex<VecDeque<(String, String)>>>);

impl Graphs {
    /// Keeps `svg`, and returns its URI.
    fn keep(&self, svg: &str) -> String {
        let mut hasher = DefaultHasher::new();
        svg.hash(&mut hasher);
        let uri = format!("ciphey://graph/{:016x}.svg", hasher.finish());
        let mut graphs = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        graphs.retain(|(known, _)| *known != uri);
        graphs.push_back((uri.clone(), svg.to_string()));
        if graphs.len() > KEPT_GRAPHS {
            graphs.pop_front();
        }
        uri
    }

    /// The SVG at `uri`, if it is still there.
    pub fn read(&self, uri: &str) -> Option<ResourceContents> {
        let graphs = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (uri, svg) = graphs.iter().find(|(known, _)| known == uri)?;
        Some(ResourceContents::text(svg, uri).with_mime_type(SVG_TYPE))
    }
}

#[cfg(test)]
mod tests {
    use ciphey::{decode_with, DecodeOptions};
    use serde_json::{json, Value};

    use super::*;

    /// A step of a history. An empty `decoder` stands for the original text.
    fn step(decoder: &str, text: &str) -> HistoryStep {
        HistoryStep {
            decoder: Some(decoder.to_string()),
            key: None,
            text: text.to_string(),
        }
    }

    /// What each node was decoded with, and its text.
    fn steps(graph: &DecodeGraph) -> Vec<(&str, &str)> {
        let nodes = graph.nodes.iter();
        nodes
            .map(|node| (node.decoder.as_deref().unwrap_or("Input"), &*node.text))
            .collect()
    }

    /// `history` and `text`, decoded with `decoder`.
    fn decoded(history: &[HistoryStep], text: &str, decoder: &str) -> DecodeGraph {
        let mut graph = chain(history, text).unwrap();
        let candidates = decode_with(decoder, text, &DecodeOptions::default()).unwrap();
        add_candidates(
            &mut graph,
            text,
            &DecodeWithOutput::from_decoded(candidates),
        );
        graph
    }

    /// The header of a PNG in Base64, and its pixels.
    fn read_png(png: &str) -> (png::OutputInfo, Vec<u8>) {
        let file = std::io::Cursor::new(BASE64.decode(png).unwrap());
        let mut decoder = png::Decoder::new(file);
        decoder.set_transformations(png::Transformations::EXPAND);
        let mut reader = decoder.read_info().unwrap();
        let mut pixels = vec![0; reader.output_buffer_size().unwrap()];
        let info = reader.next_frame(&mut pixels).unwrap();
        (info, pixels)
    }

    #[test]
    fn chain_ends_with_the_text_to_decode() {
        assert_eq!(steps(&chain(&[], "aGk=").unwrap()), [("Input", "aGk=")]);

        let history = [
            step("", "NjE0NzZi\n"),
            HistoryStep {
                key: Some("13".to_string()),
                ..step("rot13", "61476b")
            },
        ];
        let graph = chain(&history, "61476b").unwrap();
        // Aliases become the names that `decode` uses
        assert_eq!(
            steps(&graph),
            [("Input", "NjE0NzZi\n"), ("caesar", "61476b")]
        );
        assert_eq!(graph.nodes[1].parent, Some(graph.nodes[0].id));
        assert_eq!(graph.nodes[1].key.as_deref(), Some("13"));
        assert!(graph.nodes.iter().all(|node| node.on_path));
    }

    #[test]
    fn chain_accepts_the_start_of_the_text_as_the_last_step() {
        for last in ["6147", "61476b3d", "61476b3d\n"] {
            let graph = chain(&[step("", "x"), step("hex", last)], "61476b3d").unwrap();
            assert_eq!(steps(&graph)[1..], [("Hexadecimal", "61476b3d")], "{last}");
        }
        // Any other text isn't what the last step gave
        let graph = chain(&[step("", "flag: 6869")], "6869").unwrap();
        assert_eq!(steps(&graph), [("Input", "flag: 6869"), ("Edited", "6869")]);
    }

    #[test]
    fn chain_limits_the_history() {
        let long = "a".repeat(MAX_INPUT_CHARS + 1);
        let key = HistoryStep {
            key: Some(long.clone()),
            ..step("caesar", "x")
        };
        let many = (0..=MAX_HISTORY_STEPS).map(|_| step("hex", "x")).collect();
        for (history, expected) in [
            (many, "`history` has 31 steps; the limit is 30"),
            (
                vec![step("", "x"), step("hex", &long)],
                "`history[1].text` is 65537 characters long; the limit is 65536",
            ),
            (
                vec![key],
                "`history[0].key` is 65537 characters long; the limit is 65536",
            ),
            (
                vec![step(&long[..101], "x")],
                "`history[0].decoder` is 101 characters long; the limit is 100",
            ),
            (
                vec![step("", "x"), step(" ", "y")],
                "`history[1].decoder` is missing: only the first step, the original text, has none",
            ),
        ] {
            assert_eq!(chain(&history, "x"), Err(expected.to_string()));
        }
        let most: Vec<_> = (0..MAX_HISTORY_STEPS).map(|_| step("hex", "x")).collect();
        assert_eq!(chain(&most, "x").unwrap().nodes.len(), MAX_HISTORY_STEPS);
    }

    #[test]
    fn long_texts_are_cut_and_counted() {
        let graph = chain(&[], &"é".repeat(TEXT_CHARS + 1)).unwrap();
        assert_eq!(graph.nodes[0].text, "é".repeat(TEXT_CHARS));
        assert_eq!(graph.nodes[0].length, Some(TEXT_CHARS + 1));
        assert!(svg(&graph).contains("(the first 500 of 501 characters)"));
    }

    #[test]
    fn candidates_follow_the_text() {
        // Plaintext is the answer
        let svg_of = |graph: &DecodeGraph| svg(graph);
        let graph = decoded(&[], "Uryyb jbeyq", "caesar");
        assert_eq!(steps(&graph)[1..], [("caesar", "Hello world")]);
        assert!(svg_of(&graph).contains("Accepted by English Checker"));

        // The only candidate is the next step
        let graph = decoded(&[step("", "x")], "YUdWc2JHOD0=", "base64");
        assert_eq!(steps(&graph)[2..], [("Base64", "aGVsbG8=")]);
        assert!(graph.nodes[2].on_path && graph.nodes[2].checker.is_none());

        // Several are left to choose from
        let graph = decoded(&[], "xqzjv kplmw", "caesar");
        assert_eq!(graph.nodes.len(), 26);
        assert!(graph.nodes[1..].iter().all(|node| !node.on_path));
        assert!(svg_of(&graph).contains("×25"));
    }

    #[test]
    fn png_shows_the_graph() {
        let graph = decoded(&[], "Uryyb jbeyq", "caesar");
        let picture = png(&graph).unwrap();
        let (info, pixels) = read_png(&picture);
        assert_eq!((info.width, info.height), (936, 236));
        // The canvas of the graph, #eaeef8
        assert_eq!(pixels[..3], [234, 238, 248]);
        assert!(picture.len() < 25_000, "{}", picture.len());

        // The text is drawn: another text of the same length gives another picture
        let mut other = graph;
        other.nodes[1].text = "Jello world".to_string();
        assert_ne!(png(&other).unwrap(), picture);
    }

    #[test]
    fn png_of_a_long_path_stays_readable() {
        let history: Vec<_> = (0..20).map(|i| step("hex", &format!("{i}"))).collect();
        let graph = chain(&history, "x").unwrap();
        assert_eq!(svg(&graph).matches("<g>").count(), 21);

        let (info, _) = read_png(&png(&graph).unwrap());
        // Seven boxes, at nearly their full size
        assert_eq!((info.width, info.height), (1568, 113));
    }

    #[test]
    fn png_draws_characters_that_no_font_has() {
        // A private use character, a control character and more letters than MAX_FONT_MISSES
        let odd: String = ('\u{10fff0}'..'\u{10fffd}').collect();
        for text in ["\u{e000}", "\u{85}", &odd] {
            assert!(png(&chain(&[], text).unwrap()).is_some(), "{text:?}");
        }
    }

    #[test]
    fn pictures_with_many_colors_are_encoded_without_a_palette() {
        let mut pixmap = Pixmap::new(64, 64).unwrap();
        for (i, pixel) in pixmap.data_mut().chunks_mut(4).enumerate() {
            pixel.copy_from_slice(&[(i % 64 * 4) as u8, (i / 64 * 4) as u8, 0, 255]);
        }
        assert!(with_palette(&pixmap).is_none());
        let (info, pixels) = read_png(&BASE64.encode(encode_png(&pixmap).unwrap()));
        assert_eq!((info.width, info.height), (64, 64));
        assert_eq!(pixels, pixmap.data());
    }

    #[test]
    fn texts_turned_round_have_a_box() {
        use ciphey::agent::DecoderRun;

        let runs = ["base64", "atbash"].map(|decoder| DecoderRun {
            decoder: decoder.to_string(),
            text: "svool gsviv".to_string(),
            input_reversed: true,
            result: Ok(decode_with(decoder, "svool gsviv", &DecodeOptions::default()).unwrap()),
        });
        let mut graph = chain(&[], "vivsg loovs").unwrap();
        add_candidates(
            &mut graph,
            "vivsg loovs",
            &DecodeWithOutput::from_runs(runs.into()),
        );
        let expected = [
            ("Input", "vivsg loovs"),
            ("Reverse", "svool gsviv"),
            ("atbash", "hello there"),
        ];
        assert_eq!(steps(&graph), expected);
        assert!(svg(&graph).contains("Input → Reverse → Atbash"));
    }

    /// An answer with a picture.
    fn drawn() -> Answer<Value> {
        Answer {
            output: json!({ "status": "decoded" }),
            svg: Some("<svg/>".to_string()),
            png: Some("cG5n".to_string()),
        }
    }

    #[test]
    fn answers_have_the_picture_as_image_and_link() {
        let graphs = Graphs::default();
        let result = drawn().into_result(&graphs, false).unwrap();
        let result = serde_json::to_value(result).unwrap();

        assert_eq!(result["structuredContent"], json!({ "status": "decoded" }));
        let content = result["content"].as_array().unwrap();
        assert_eq!(content[0]["text"], r#"{"status":"decoded"}"#);
        assert_eq!(
            content[1],
            json!({ "type": "image", "data": "cG5n", "mimeType": "image/png" })
        );
        let uri = content[2]["uri"].as_str().unwrap();
        assert_eq!(
            content[2],
            json!({
                "type": "resource_link",
                "uri": uri,
                "name": "decode-graph.svg",
                "mimeType": "image/svg+xml",
                "annotations": { "audience": ["user"] },
            })
        );
        let file = serde_json::to_value(graphs.read(uri).unwrap()).unwrap();
        let expected = json!({ "uri": uri, "mimeType": "image/svg+xml", "text": "<svg/>" });
        assert_eq!(file, expected);

        // The file itself, if the caller asked for it
        let result = drawn().into_result(&graphs, true).unwrap();
        let result = serde_json::to_value(result).unwrap();
        assert_eq!(result["structuredContent"], json!({ "status": "decoded" }));
        assert_eq!(
            result["content"][2],
            json!({
                "type": "resource",
                "resource": expected,
                "annotations": { "audience": ["user"] },
            })
        );
    }

    #[test]
    fn answers_without_a_picture_are_one_block() {
        let answer = Answer {
            output: json!({ "status": "not_found" }),
            svg: None,
            png: None,
        };
        let result = answer.into_result(&Graphs::default(), true).unwrap();
        assert_eq!(result.content.len(), 1);
    }

    #[test]
    fn only_the_last_graphs_are_kept() {
        let graphs = Graphs::default();
        let first = graphs.keep("<svg>0</svg>");
        let second = graphs.keep("<svg>1</svg>");
        // The same picture again is the newest one
        assert_eq!(graphs.keep("<svg>0</svg>"), first);
        for i in 2..=KEPT_GRAPHS {
            graphs.keep(&format!("<svg>{i}</svg>"));
        }
        assert!(graphs.read(&first).is_some());
        assert!(graphs.read(&second).is_none());
        assert!(graphs.read("ciphey://graph/0.svg").is_none());
    }
}
