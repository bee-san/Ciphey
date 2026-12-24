//! Draws how a text was decoded, as an SVG picture.
//!
//! [`render_svg`] turns a [`DecodeGraph`] into one self-contained SVG: a box per text, the
//! input at the left, joined by lines, like the "Steps" graph on Ciphey's website. The
//! website and the MCP server both draw with it, so they show the same picture.
//!
//! ```
//! use ciphey::graph_svg::{render_svg, DecodeGraph, SvgOptions};
//!
//! let graph = DecodeGraph::new("dXJ5eWIgamJleXE=")
//!     .step("Base64", None, "uryyb jbeyq")
//!     .step("caesar", Some("13"), "hello world")
//!     .answer("English Checker");
//! let svg = render_svg(&graph, &SvgOptions::default());
//! assert!(svg.starts_with("<svg ") && svg.contains("Accepted by English Checker"));
//! ```
//!
//! [`DecodeGraph::from_result`] makes the graph of what
//! [`perform_cracking`](crate::perform_cracking) found. To show the other texts a search
//! tried, add them to [`DecodeGraph::nodes`], each with the text it was decoded from as its
//! parent.
//!
//! The SVG has no scripts, styles, links or fonts to load, and no `id`s, so it can be saved,
//! or put into a page as it is. Text is escaped. Its size is bounded whatever the graph:
//! [`SvgOptions`] has the limits.

use std::collections::HashMap;
use std::fmt::{self, Display, Write};

use serde::{Deserialize, Serialize};

use crate::decoders::interface::{Decoder, DefaultDecoder};
use crate::DecoderResult;

// Sizes, in pixels. The boxes are those of the website: `BOX` in web/src/lib/layout.ts, and
// `.box` in web/src/styles/app.css
/// A box's width
const BOX_WIDTH: usize = 198;
/// A box's height
const BOX_HEIGHT: usize = 54;
/// The gap between two columns, where the lines bend
const GAP_X: usize = 36;
/// The gap between two rows, where an answer's checker is named
const GAP_Y: usize = 18;
/// The space around the graph
const MARGIN: usize = 18;
/// The space between a box's edge and its text
const PADDING: usize = 9;
/// The width there is for text in a box
const INSIDE: f32 = (BOX_WIDTH - 2 * PADDING) as f32;
/// The width that the footer needs
const MIN_WIDTH: usize = 324;
/// The font size of a box's name
const NAME_SIZE: f32 = 15.0;
/// The font size of a box's tag and text
const TEXT_SIZE: f32 = 13.0;
/// The font size below the boxes
const SMALL_SIZE: f32 = 11.0;

/// This many texts from one decoder and one parent (Caesar's 25 shifts) become one box:
/// `GROUP_AT` in web/src/lib/layout.ts
const GROUP_AT: usize = 3;
/// The most characters a label shows, however narrow they are (some have no width at all)
const MAX_LABEL_CHARS: usize = 60;
/// The most characters of the answer that the picture's description quotes
const MAX_DESCRIPTION_CHARS: usize = 200;
/// The fewest and the most boxes that [`SvgOptions::max_boxes`] can ask for. A path that is
/// too long needs three: its first text, what is left out, and its last text
const BOX_LIMITS: (usize, usize) = (3, 1000);

/// The fonts of names and tags: the website's, then what the system has
const SANS: &str =
    "'Noto Sans', system-ui, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif";
/// The fonts of texts
const MONO: &str = "Hack, ui-monospace, Menlo, 'DejaVu Sans Mono', Consolas, monospace";

// The website's default theme, Light: its colours in web/src/styles/base.css, and the shapes of
// its steps in web/src/styles/default.css and app.css
/// `--surface-sunken`, the steps' canvas
const CANVAS: &str = "#eaeef8";
/// `--surface`, a box
const BOX_FILL: &str = "#ffffff";
/// `--border-strong` and `--edge`
const BORDER: &str = "#7580a2";
/// `--accent-border` and `--line-strong`
const PATH: &str = "#17389b";
/// `--text`
const TEXT: &str = "#101a3a";
/// `--text-muted`
const MUTED: &str = "#4b5576";
/// `--success`
const SUCCESS: &str = "#11693a";
/// `--accent`, the plaintext's box
const ACCENT: &str = "#17389b";
/// `--on-accent`, the plaintext's text
const ON_ACCENT: &str = "#ffffff";
/// `--radius`, a box's corners
const RADIUS: f32 = 10.0;
/// The width of the path's lines, `.graph__line--path`
const PATH_WIDTH: f32 = 2.5;

/// The texts to draw, and what was decoded from what.
///
/// As JSON, which is how the browser API takes it, the fields are in camel case and only
/// `id` and `text` are required.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecodeGraph {
    /// The input first, and every other text after the one it was decoded from. A node whose
    /// parent isn't before it, or whose id is taken, isn't drawn.
    pub nodes: Vec<GraphNode>,
}

/// A text in a [`DecodeGraph`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GraphNode {
    /// Unique in the graph.
    pub id: u64,
    /// The id of the text it was decoded from, `None` for the input.
    pub parent: Option<u64>,
    /// The decoder that made it, such as `Base64`, `None` for the input.
    pub decoder: Option<String>,
    /// The key it was decoded with, if there is one.
    pub key: Option<String>,
    /// The text, or the start of it.
    pub text: String,
    /// How many characters the whole text has, if `text` is only the start of it.
    pub length: Option<usize>,
    /// Whether it is on the path to highlight. The texts it was decoded from are then on the
    /// path as well, so the last one is enough.
    #[serde(default)]
    pub on_path: bool,
    /// The checker that accepted it as plaintext, such as `English Checker`. This marks it
    /// as the answer, and puts it on the path.
    pub checker: Option<String>,
}

impl DecodeGraph {
    /// The graph of `input`, before any decoder.
    pub fn new(input: impl Into<String>) -> Self {
        DecodeGraph {
            nodes: vec![GraphNode {
                text: input.into(),
                on_path: true,
                ..GraphNode::default()
            }],
        }
    }

    /// Adds a decoder to the end of the path, with the key it used and the text it made.
    pub fn step(
        mut self,
        decoder: impl Into<String>,
        key: Option<&str>,
        text: impl Into<String>,
    ) -> Self {
        let parent = self.path_end().map(|node| node.id);
        let id = self
            .nodes
            .iter()
            .map(|node| node.id.saturating_add(1))
            .max();
        self.nodes.push(GraphNode {
            id: id.unwrap_or(0),
            parent,
            decoder: Some(decoder.into()),
            key: key.map(str::to_string),
            text: text.into(),
            on_path: true,
            ..GraphNode::default()
        });
        self
    }

    /// Marks the end of the path as the answer, which `checker` accepted.
    pub fn answer(mut self, checker: impl Into<String>) -> Self {
        if let Some(node) = self.path_end() {
            node.checker = Some(checker.into());
        }
        self
    }

    /// The graph of what [`perform_cracking`](crate::perform_cracking) found for `input`:
    /// the path alone, because it doesn't keep the other texts it tried.
    pub fn from_result(input: &str, result: &DecoderResult) -> Self {
        // If the input is plaintext already, its path is one step by the default decoder
        let no_decoder = Decoder::<DefaultDecoder>::default().name;
        let steps = result.path.iter().filter(|step| step.decoder != no_decoder);
        let graph = steps.fold(DecodeGraph::new(input), |graph, step| {
            let texts = step.unencrypted_text.as_deref().unwrap_or_default();
            let text = texts.first().map_or("", String::as_str);
            graph.step(step.decoder, step.key.as_deref(), text)
        });
        match result.path.last() {
            Some(step) if !step.checker_name.is_empty() => graph.answer(step.checker_name),
            _ => graph,
        }
    }

    /// The last node on the path.
    fn path_end(&mut self) -> Option<&mut GraphNode> {
        self.nodes.iter_mut().rfind(|node| node.on_path)
    }
}

/// Limits on the size of the picture.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SvgOptions {
    /// The most boxes to draw, from 3 to 1,000. 60 by default. The path comes first, then
    /// the other texts in order. The picture says how many it leaves out.
    pub max_boxes: usize,
    /// How many characters of its text a box's tooltip (`<title>`) has. 1,000 by default.
    /// The box itself shows about 20.
    pub text_chars: usize,
}

impl Default for SvgOptions {
    fn default() -> Self {
        SvgOptions {
            max_boxes: 60,
            text_chars: 1000,
        }
    }
}

impl SvgOptions {
    /// The default options.
    pub fn new() -> Self {
        SvgOptions::default()
    }

    /// Sets [`SvgOptions::max_boxes`].
    pub fn max_boxes(mut self, boxes: usize) -> Self {
        self.max_boxes = boxes;
        self
    }

    /// Sets [`SvgOptions::text_chars`].
    pub fn text_chars(mut self, chars: usize) -> Self {
        self.text_chars = chars;
        self
    }
}

/// Draws `graph` as an SVG document (see the [module documentation](self)).
///
/// Every box is a `<g>`, and nothing else is.
pub fn render_svg(graph: &DecodeGraph, options: &SvgOptions) -> String {
    let tree = Tree::new(graph);
    let picture = Picture::new(&tree, options);
    let mut svg = String::new();
    // Writing to a String can't fail
    let _ = picture.write(&mut svg, options.text_chars);
    svg
}

/// The nodes of a graph that can be drawn, by index: a parent comes before its children.
struct Tree<'a> {
    /// The nodes
    nodes: Vec<&'a GraphNode>,
    /// Each node's parent, `None` for the first only
    parents: Vec<Option<usize>>,
    /// Whether each node is on the path
    on_path: Vec<bool>,
}

impl<'a> Tree<'a> {
    /// The nodes of `graph`, without those that hang from nothing.
    fn new(graph: &'a DecodeGraph) -> Self {
        let mut tree = Tree {
            nodes: Vec::new(),
            parents: Vec::new(),
            on_path: Vec::new(),
        };
        let mut index: HashMap<u64, usize> = HashMap::new();
        for node in &graph.nodes {
            let parent = node.parent.and_then(|id| index.get(&id).copied());
            let is_input = tree.nodes.is_empty();
            if index.contains_key(&node.id) || (parent.is_none() && !is_input) {
                continue;
            }
            index.insert(node.id, tree.nodes.len());
            tree.nodes.push(node);
            tree.parents.push(parent);
            tree.on_path
                .push(is_input || node.on_path || node.checker.is_some());
        }
        for i in (0..tree.nodes.len()).rev() {
            if let (true, Some(parent)) = (tree.on_path[i], tree.parents[i]) {
                tree.on_path[parent] = true;
            }
        }
        tree
    }

    /// The nodes from the input to the first answer, or to the end of the path if there is
    /// no answer.
    fn main_path(&self) -> Vec<usize> {
        let answer = self.nodes.iter().position(|node| node.checker.is_some());
        let end = answer.or_else(|| self.on_path.iter().rposition(|&on_path| on_path));
        let mut path: Vec<usize> = std::iter::successors(end, |&node| self.parents[node]).collect();
        path.reverse();
        path
    }
}

/// What a box shows.
enum Content<'a> {
    /// A text
    Text(&'a GraphNode),
    /// Several texts from one decoder: its name, and how many there are
    Group(&'a str, usize),
    /// This many steps in the middle of a path that is too long
    Gap(usize),
}

/// A box in the picture.
struct Tile<'a> {
    /// What it shows
    content: Content<'a>,
    /// The box at the other end of the line to its left
    parent: Option<usize>,
    /// Whether it is on the path
    on_path: bool,
    /// Its column, from the left
    column: usize,
    /// Its row, from the top
    row: usize,
}

impl Tile<'_> {
    /// The left edge
    fn x(&self) -> usize {
        MARGIN + self.column * (BOX_WIDTH + GAP_X)
    }

    /// The top edge
    fn y(&self) -> usize {
        MARGIN + self.row * (BOX_HEIGHT + GAP_Y)
    }
}

/// The boxes, each in its place.
struct Picture<'a> {
    /// The boxes: a parent comes before its children
    tiles: Vec<Tile<'a>>,
    /// The boxes from the input to the answer, or to the end of the path
    main_path: usize,
    /// How many texts aren't in any box
    left_out: usize,
}

impl<'a> Picture<'a> {
    /// Chooses what of `tree` to draw, and places it.
    fn new(tree: &Tree<'a>, options: &SvgOptions) -> Self {
        let max_boxes = options.max_boxes.clamp(BOX_LIMITS.0, BOX_LIMITS.1);
        let mut picture = Picture {
            tiles: Vec::new(),
            main_path: 0,
            left_out: 0,
        };
        // The box of each node that has one of its own
        let mut tile_of: Vec<Option<usize>> = vec![None; tree.nodes.len()];
        picture.add_main_path(tree, max_boxes, &mut tile_of);
        for on_path in [true, false] {
            picture.add_others(tree, on_path, max_boxes, &mut tile_of);
        }
        let drawn: usize = picture
            .tiles
            .iter()
            .map(|tile| match tile.content {
                Content::Text(_) => 1,
                Content::Group(_, count) | Content::Gap(count) => count,
            })
            .sum();
        picture.left_out = tree.nodes.len() - drawn;

        let mut children = vec![Vec::new(); picture.tiles.len()];
        for (i, tile) in picture.tiles.iter().enumerate() {
            if let Some(parent) = tile.parent {
                children[parent].push(i);
            }
        }
        if !picture.tiles.is_empty() {
            place(&mut picture.tiles, &children, 0, 0, &mut 0);
        }
        picture
    }

    /// Adds a box, and returns its index.
    fn add(&mut self, content: Content<'a>, parent: Option<usize>, on_path: bool) -> usize {
        self.tiles.push(Tile {
            content,
            parent,
            on_path,
            column: 0,
            row: 0,
        });
        self.tiles.len() - 1
    }

    /// Adds the path to the answer. If it has too many steps, one box stands for those
    /// before the last.
    fn add_main_path(&mut self, tree: &Tree<'a>, max_boxes: usize, tile_of: &mut [Option<usize>]) {
        let path = tree.main_path();
        let gap = if path.len() > max_boxes {
            max_boxes - 2..path.len() - 1
        } else {
            0..0
        };
        let mut last = None;
        for (i, &node) in path.iter().enumerate() {
            if i == gap.start && !gap.is_empty() {
                last = Some(self.add(Content::Gap(gap.len()), last, true));
            }
            if !gap.contains(&i) {
                last = Some(self.add(Content::Text(tree.nodes[node]), last, true));
                tile_of[node] = last;
            }
        }
        self.main_path = self.tiles.len();
    }

    /// Adds the other nodes, those on the path or those off it, while there is room. Texts
    /// off the path that one decoder made from one text share a box if there are many.
    fn add_others(
        &mut self,
        tree: &Tree<'a>,
        on_path: bool,
        max_boxes: usize,
        tile_of: &mut [Option<usize>],
    ) {
        let decoder = |node: usize| tree.nodes[node].decoder.as_deref().unwrap_or_default();
        let nodes: Vec<(usize, usize)> = (0..tree.nodes.len())
            .filter(|&node| tree.on_path[node] == on_path && tile_of[node].is_none())
            .filter_map(|node| Some((node, tree.parents[node]?)))
            .collect();
        let mut siblings: HashMap<(usize, &str), usize> = HashMap::new();
        if !on_path {
            for &(node, parent) in &nodes {
                *siblings.entry((parent, decoder(node))).or_default() += 1;
            }
        }
        for (node, parent) in nodes {
            if self.tiles.len() >= max_boxes {
                break;
            }
            let Some(parent_tile) = tile_of[parent] else {
                continue;
            };
            // A group's box is added for its first text; the count is then taken
            match siblings.get_mut(&(parent, decoder(node))) {
                Some(0) => {}
                Some(count) if *count >= GROUP_AT => {
                    let group = Content::Group(decoder(node), std::mem::take(count));
                    self.add(group, Some(parent_tile), on_path);
                }
                _ => {
                    let text = Content::Text(tree.nodes[node]);
                    tile_of[node] = Some(self.add(text, Some(parent_tile), on_path));
                }
            }
        }
    }

    /// Writes the whole SVG.
    fn write(&self, svg: &mut String, text_chars: usize) -> fmt::Result {
        let columns = self.tiles.iter().map(|tile| tile.column + 1).max();
        let rows = self.tiles.iter().map(|tile| tile.row + 1).max();
        let graph_width = columns.unwrap_or(0) * (BOX_WIDTH + GAP_X) + 2 * MARGIN;
        let width = graph_width.saturating_sub(GAP_X).max(MIN_WIDTH);
        let bottom = MARGIN + rows.unwrap_or(0) * (BOX_HEIGHT + GAP_Y);
        let note_height = if self.left_out > 0 { 16 } else { 0 };
        let footer = bottom + note_height + 14;
        let height = footer + 14;

        write!(
            svg,
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" font-family="{SANS}" font-size="{NAME_SIZE}" fill="{TEXT}">"#
        )?;
        self.write_description(svg)?;
        writeln!(
            svg,
            r#"<rect width="{width}" height="{height}" fill="{CANVAS}"/>"#
        )?;
        self.write_lines(svg)?;
        for tile in &self.tiles {
            write_tile(svg, tile, text_chars)?;
        }
        if self.left_out > 0 {
            writeln!(
                svg,
                r#"<text x="{MARGIN}" y="{}" font-size="{SMALL_SIZE}" fill="{MUTED}">{} not shown</text>"#,
                footer - note_height,
                count(self.left_out, "more text")
            )?;
        }
        writeln!(
            svg,
            r#"<text x="{MARGIN}" y="{footer}" font-size="{SMALL_SIZE}" fill="{MUTED}">Decoded with Ciphey · github.com/bee-san/Ciphey</text>"#
        )?;
        svg.push_str("</svg>\n");
        Ok(())
    }

    /// Writes the title, and the path in words.
    fn write_description(&self, svg: &mut String) -> fmt::Result {
        let path = &self.tiles[..self.main_path];
        let end = path.last().and_then(|tile| match tile.content {
            Content::Text(node) => Some(node),
            _ => None,
        });
        let title = match end {
            Some(node) if node.checker.is_some() => match path.len() {
                1 => "The input is plaintext",
                _ => "How Ciphey decoded this text",
            },
            _ => "Decoding steps",
        };
        write!(svg, "\n<title>{title}</title>\n<desc>")?;
        for (i, tile) in path.iter().enumerate() {
            let arrow = if i > 0 { " → " } else { "" };
            match tile.content {
                Content::Text(node) => write!(svg, "{arrow}{}", Escaped(&heading(node)))?,
                Content::Group(_, more) | Content::Gap(more) => {
                    write!(svg, "{arrow}{}", count(more, "more step"))?;
                }
            }
        }
        if let Some(checker) = end.and_then(|node| node.checker.as_deref()) {
            write!(svg, ". Accepted by {}", Escaped(&label(checker)))?;
        }
        if let Some(node) = end {
            let start = Start::of(node, MAX_DESCRIPTION_CHARS);
            let dots = if start.is_all() { "" } else { "…" };
            write!(svg, ": {}{dots}", Escaped(start.text))?;
        }
        svg.push_str("</desc>\n");
        Ok(())
    }

    /// Writes the lines between the boxes, those off the path first, below the others:
    /// `edges` in web/src/lib/layout.ts.
    fn write_lines(&self, svg: &mut String) -> fmt::Result {
        for (on_path, color, width) in [(false, BORDER, 1.0), (true, PATH, PATH_WIDTH)] {
            let mut line = String::new();
            for tile in self.tiles.iter().filter(|tile| tile.on_path == on_path) {
                let Some(parent) = tile.parent.map(|parent| &self.tiles[parent]) else {
                    continue;
                };
                let (x1, x2) = (parent.x() + BOX_WIDTH, tile.x());
                let (y1, y2) = (parent.y() + BOX_HEIGHT / 2, tile.y() + BOX_HEIGHT / 2);
                let bend = x1 + GAP_X / 2;
                write!(line, "M{x1} {y1}")?;
                if y1 != y2 {
                    let (left, right, above, below) = (bend - 8, bend + 8, y2 - 8, y1 + 8);
                    write!(line, "H{left}Q{bend} {y1} {bend} {below}")?;
                    write!(line, "V{above}Q{bend} {y2} {right} {y2}")?;
                }
                write!(line, "H{x2}")?;
            }
            if !line.is_empty() {
                writeln!(
                    svg,
                    r#"<path d="{line}" fill="none" stroke="{color}" stroke-width="{width}"/>"#
                )?;
            }
        }
        Ok(())
    }
}

/// Places the box `at` in `column` and `*row`, and what was decoded from it to its right.
/// The first child is in its parent's row, so the path, which comes first, is a straight
/// line. `*row` ends at the last row used.
fn place(
    tiles: &mut [Tile<'_>],
    children: &[Vec<usize>],
    at: usize,
    column: usize,
    row: &mut usize,
) {
    tiles[at].column = column;
    tiles[at].row = *row;
    for (i, &child) in children[at].iter().enumerate() {
        if i > 0 {
            *row += 1;
        }
        place(tiles, children, child, column + 1, row);
    }
}

/// How a box looks.
struct Look<'a> {
    /// At its top left
    name: &'a str,
    /// At its top right
    tag: String,
    /// Below the name, already cut to fit
    text: String,
    /// The fonts of `text`
    text_font: &'static str,
    /// The background
    fill: &'static str,
    /// The color of the frame
    frame: &'static str,
    /// The color of the name, and of what the box inherits
    ink: &'static str,
    /// The color of the tag
    tag_ink: &'static str,
    /// The color of the text
    text_ink: &'static str,
    /// The attribute that dashes the frame, or nothing
    dashes: &'static str,
    /// The checker that accepted the text, if it is an answer
    checker: Option<&'a str>,
}

impl<'a> Look<'a> {
    /// How `tile` looks.
    fn of(tile: &Tile<'a>) -> Self {
        let frame = if tile.on_path { PATH } else { BORDER };
        match tile.content {
            Content::Text(node) => {
                let start = Start::of(node, MAX_LABEL_CHARS);
                let answer = node.checker.is_some();
                // The plaintext's box is filled with the accent, its text on-accent, as on the
                // website (`.box--answer` in web/src/styles/default.css)
                Look {
                    name: name(node),
                    tag: tag(node),
                    text: fit(start.text, !start.is_all(), INSIDE / TEXT_SIZE, mono_width),
                    text_font: MONO,
                    fill: if answer { ACCENT } else { BOX_FILL },
                    frame: if answer { ACCENT } else { frame },
                    ink: if answer { ON_ACCENT } else { TEXT },
                    tag_ink: if answer { ON_ACCENT } else { MUTED },
                    text_ink: if answer { ON_ACCENT } else { MUTED },
                    dashes: "",
                    checker: node.checker.as_deref(),
                }
            }
            Content::Group(decoder, texts) => {
                Look::of_several(display_name(decoder), texts, "other texts", frame)
            }
            Content::Gap(steps) => Look::of_several("…", steps, "more steps", frame),
        }
    }

    /// How a box looks that stands for `count` texts: its frame is dashed.
    fn of_several(name: &'a str, count: usize, text: &str, frame: &'static str) -> Self {
        Look {
            name,
            tag: format!("×{}", thousands(count)),
            text: text.to_string(),
            text_font: SANS,
            fill: BOX_FILL,
            frame,
            ink: TEXT,
            tag_ink: MUTED,
            text_ink: MUTED,
            dashes: r#" stroke-dasharray="4 3""#,
            checker: None,
        }
    }
}

/// Writes one box, with its tooltip.
fn write_tile(svg: &mut String, tile: &Tile<'_>, text_chars: usize) -> fmt::Result {
    let (x, y) = (tile.x(), tile.y());
    let look = Look::of(tile);
    svg.push_str("<g><title>");
    match tile.content {
        Content::Text(node) => write_tooltip(svg, node, text_chars)?,
        Content::Group(_, texts) => {
            write!(
                svg,
                "{}: {}",
                Escaped(&label(look.name)),
                count(texts, "text")
            )?;
        }
        Content::Gap(steps) => svg.push_str(&count(steps, "more step")),
    }

    // The border is inside the box. The inner <svg> clips labels that turn out wider than
    // expected in the reader's fonts
    let border = if tile.on_path { 2 } else { 1 };
    let inset = border as f32 / 2.0;
    let (width, height) = (BOX_WIDTH - border, BOX_HEIGHT - border);
    // The stroke's middle is this far inside the box's edge
    let radius = RADIUS - inset;
    let (fill, frame, dashes) = (look.fill, look.frame, look.dashes);
    write!(
        svg,
        r#"</title><svg x="{x}" y="{y}" width="{BOX_WIDTH}" height="{BOX_HEIGHT}" fill="{}"><rect x="{inset}" y="{inset}" width="{width}" height="{height}" rx="{radius}" fill="{fill}" stroke="{frame}" stroke-width="{border}"{dashes}/>"#,
        look.ink
    )?;

    let tag = fit(&look.tag, false, INSIDE * 0.6 / TEXT_SIZE, sans_width);
    let tag_width = tag.chars().map(sans_width).sum::<f32>() * TEXT_SIZE;
    let name = fit(
        look.name,
        false,
        (INSIDE - tag_width - 6.0) / NAME_SIZE,
        sans_width,
    );
    write!(
        svg,
        r#"<text x="{PADDING}" y="23">{}</text>"#,
        Escaped(&name)
    )?;
    if !tag.is_empty() {
        let weight = if look.checker.is_some() {
            "bold"
        } else {
            "normal"
        };
        write!(
            svg,
            r#"<text x="{}" y="23" text-anchor="end" font-size="{TEXT_SIZE}" font-weight="{weight}" fill="{}">{}</text>"#,
            BOX_WIDTH - PADDING,
            look.tag_ink,
            Escaped(&tag)
        )?;
    }
    write!(
        svg,
        r#"<text x="{PADDING}" y="42" font-family="{}" font-size="{TEXT_SIZE}" fill="{}">{}</text></svg>"#,
        look.text_font,
        look.text_ink,
        Escaped(&look.text)
    )?;
    if let Some(checker) = look.checker {
        let line = format!("Accepted by {checker}");
        let line = fit(&line, false, BOX_WIDTH as f32 / SMALL_SIZE, sans_width);
        write!(
            svg,
            r#"<text x="{x}" y="{}" font-size="{SMALL_SIZE}" fill="{SUCCESS}">{}</text>"#,
            y + BOX_HEIGHT + 13,
            Escaped(&line)
        )?;
    }
    svg.push_str("</g>\n");
    Ok(())
}

/// Writes a box's tooltip: how the text was made, and the text.
fn write_tooltip(svg: &mut String, node: &GraphNode, text_chars: usize) -> fmt::Result {
    let start = Start::of(node, text_chars);
    write!(svg, "{}\n{}", Escaped(&heading(node)), Escaped(start.text))?;
    if !start.is_all() {
        let (shown, all) = (thousands(start.chars), count(start.all_chars, "character"));
        write!(svg, "…\n(the first {shown} of {all})")?;
    }
    Ok(())
}

/// What is at the top right of a text's box: `tag` in web/src/decode/graph.ts, but an answer
/// keeps its key.
fn tag(node: &GraphNode) -> String {
    let key = node.key.as_deref().filter(|key| !key.is_empty());
    let key = key.map(|key| format!("key {}", fit(key, false, 8.0, |_| 1.0)));
    match (&node.checker, key) {
        (Some(_), Some(key)) => format!("✓ {key}"),
        (Some(_), None) if node.decoder.is_none() => "✓ Identified".to_string(),
        (Some(_), None) => "✓ Decoded".to_string(),
        (None, key) => key.unwrap_or_default(),
    }
}

/// The name of a text's box: its decoder, or `Input`.
fn name(node: &GraphNode) -> &str {
    node.decoder.as_deref().map_or("Input", display_name)
}

/// A text's decoder and key in words: `Caesar (key 13)`, or `Input`.
fn heading(node: &GraphNode) -> String {
    let name = label(name(node));
    match node.key.as_deref() {
        Some(key) if !key.is_empty() => format!("{name} (key {})", label(key)),
        _ => name,
    }
}

/// A decoder's name as the website shows it: `NAMES` in web/src/lib/names.ts.
fn display_name(decoder: &str) -> &str {
    match decoder {
        "a1z26" => "A1Z26",
        "atbash" => "Atbash",
        "caesar" => "Caesar",
        "railfence" => "Rail fence",
        "rot18" => "ROT18",
        "rot47" => "ROT47",
        "simplesubstitution" => "Simple substitution",
        "Vigenere" => "Vigenère",
        "Vigenere Autokey" => "Vigenère autokey",
        _ => decoder,
    }
}

/// The start of a node's text.
struct Start<'a> {
    /// The start
    text: &'a str,
    /// How many characters `text` has
    chars: usize,
    /// How many characters the node's whole text has
    all_chars: usize,
}

impl<'a> Start<'a> {
    /// The first `max` characters of `node`'s text.
    fn of(node: &'a GraphNode, max: usize) -> Self {
        let end = node.text.char_indices().nth(max).map(|(end, _)| end);
        let text = &node.text[..end.unwrap_or(node.text.len())];
        let given = node.text.chars().count();
        Start {
            text,
            chars: text.chars().count(),
            all_chars: node.length.unwrap_or(given).max(given),
        }
    }

    /// Whether it is the whole text.
    fn is_all(&self) -> bool {
        self.chars == self.all_chars
    }
}

/// `text` on one line, cut to the length of a label.
fn label(text: &str) -> String {
    fit(text, false, f32::INFINITY, |_| 1.0)
}

/// `text` on one line, cut with an ellipsis so that its characters, each as wide as
/// `char_width` says, fit in `width`. If `is_cut`, it ends with an ellipsis anyway. Line
/// breaks and tabs show as `↵` and `→`, as in `preview` in web/src/lib/format.ts.
fn fit(text: &str, is_cut: bool, width: f32, char_width: impl Fn(char) -> f32) -> String {
    let ellipsis = char_width('…');
    let mut shown = String::new();
    let mut used = 0.0;
    // How much of `shown` leaves room for an ellipsis
    let mut end = 0;
    let mut chars = text.chars().peekable();
    let mut shown_chars = 0;
    while let Some(c) = chars.next() {
        let c = match c {
            '\r' if chars.peek() == Some(&'\n') => continue,
            '\r' | '\n' => '↵',
            '\t' => '→',
            c => c,
        };
        used += char_width(c);
        shown_chars += 1;
        if used > width || shown_chars > MAX_LABEL_CHARS {
            shown.truncate(end);
            shown.push('…');
            return shown;
        }
        shown.push(c);
        if used + ellipsis <= width {
            end = shown.len();
        }
    }
    if is_cut {
        shown.truncate(end);
        shown.push('…');
    }
    shown
}

/// How wide `c` is in a monospaced font, as a part of the font size.
fn mono_width(c: char) -> f32 {
    0.602 * columns(c)
}

/// How wide `c` is in a sans-serif font, as a part of the font size: on the wide side,
/// because the font is the reader's.
fn sans_width(c: char) -> f32 {
    match c {
        'i' | 'j' | 'l' | 't' | 'f' | 'r' | 'I' | ' ' | '.' | ',' | ':' | '(' | ')' | '\'' => 0.33,
        'm' | 'w' | 'M' | 'W' | '…' | '✓' => 0.95,
        'A'..='Z' => 0.68,
        c => 0.55 * columns(c),
    }
}

/// How many columns of a terminal `c` takes: none for a mark on the character before it, two
/// for Chinese, Japanese, Korean and emoji. The replacement character `\u{fffd}`, common in
/// what isn't text, counts as wide too: few monospaced fonts have it.
fn columns(c: char) -> f32 {
    match u32::from(c) {
        0x0300..=0x036F | 0x200B..=0x200D | 0x20D0..=0x20FF | 0x2060 => 0.0,
        0xFE00..=0xFE0F | 0xFEFF | 0xE0000..=0xE01EF => 0.0,
        0x1100..=0x115F | 0x2E80..=0xA4CF | 0xAC00..=0xD7A3 | 0xF900..=0xFAFF => 2.0,
        0xFE30..=0xFE4F | 0xFF00..=0xFF60 | 0xFFE0..=0xFFE6 | 0xFFFD => 2.0,
        0x2600..=0x27BF | 0x1F000..=0x1FAFF | 0x20000..=0x3FFFD => 2.0,
        _ => 1.0,
    }
}

/// `1 step`, `2,345 steps`
fn count(n: usize, what: &str) -> String {
    let s = if n == 1 { "" } else { "s" };
    format!("{} {what}{s}", thousands(n))
}

/// `2,345`
fn thousands(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// Text to put into XML, between tags or in a quoted attribute. What XML can't hold, and
/// what would reorder the text around it, shows as `·`, as in `printable` in
/// web/src/shell/dom.ts.
struct Escaped<'a>(&'a str);

impl Display for Escaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in self.0.chars() {
            match c {
                '&' => f.write_str("&amp;")?,
                '<' => f.write_str("&lt;")?,
                '>' => f.write_str("&gt;")?,
                '"' => f.write_str("&quot;")?,
                '\'' => f.write_str("&#39;")?,
                // XML would turn it into a line feed
                '\r' => f.write_str("&#13;")?,
                '\t' | '\n' => f.write_char(c)?,
                '\u{0}'..='\u{1f}' | '\u{7f}'..='\u{9f}' => f.write_char('·')?,
                '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' => f.write_char('·')?,
                '\u{2066}'..='\u{2069}' | '\u{fffe}' | '\u{ffff}' => f.write_char('·')?,
                c => f.write_char(c)?,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoders::crack_results::CrackResult;
    use roxmltree::{Document, Node};

    /// The website's Morse code example
    const MORSE: &str = "-.-. .. .--. .... . -.-- / -.. . -.-. --- -.. . ... / -- --- .-. ... . / -.-. --- -.. . / .- ... / .-- . .-.. .-..";

    /// The picture of `graph` with the default options.
    fn draw(graph: &DecodeGraph) -> String {
        render_svg(graph, &SvgOptions::default())
    }

    /// `svg` parsed, which fails if it isn't well-formed XML.
    fn parse(svg: &str) -> Document<'_> {
        let document = Document::parse(svg).unwrap_or_else(|error| panic!("{error}: {svg}"));
        assert_eq!(document.root_element().tag_name().name(), "svg");
        document
    }

    /// The boxes of `document`: each one's tooltip, then its labels.
    fn boxes<'a>(document: &'a Document) -> Vec<Vec<&'a str>> {
        let labels = |g: Node<'a, 'a>| {
            g.descendants()
                .filter(Node::is_text)
                .filter_map(|n| n.text())
                .collect()
        };
        document
            .descendants()
            .filter(|n| n.has_tag_name("g"))
            .map(labels)
            .collect()
    }

    /// The text of the first `tag` in `document`.
    fn text_of<'a>(document: &'a Document, tag: &str) -> &'a str {
        let node = document
            .descendants()
            .find(|n| n.tag_name().name() == tag)
            .unwrap();
        node.text().unwrap()
    }

    /// A text that `decoder` made from the text `parent`, off the path.
    fn other(id: u64, parent: u64, decoder: &str) -> GraphNode {
        GraphNode {
            id,
            parent: Some(parent),
            decoder: Some(decoder.to_string()),
            text: format!("text {id}"),
            ..GraphNode::default()
        }
    }

    /// Fails if the picture changes. `UPDATE_GRAPH_SVG=1 cargo test graph_svg` accepts the
    /// change: look at tests/data/graph_svg_morse.svg in a browser before committing it.
    #[test]
    fn morse_example_looks_as_before() {
        let graph = DecodeGraph::new(MORSE)
            .step("Morse Code", None, "CIPHEY DECODES MORSE CODE AS WELL")
            .answer("English Checker");
        let svg = draw(&graph);
        parse(&svg);
        if std::env::var_os("UPDATE_GRAPH_SVG").is_some() {
            let path = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/data/graph_svg_morse.svg"
            );
            std::fs::write(path, &svg).unwrap();
            return;
        }
        // Git may check the file out with Windows line ends
        let before = include_str!("../tests/data/graph_svg_morse.svg").replace("\r\n", "\n");
        assert_eq!(svg, before);
    }

    #[test]
    fn a_path_is_a_row_of_boxes_that_ends_in_the_answer() {
        let graph = DecodeGraph::new("NTA3")
            .step("Base64", None, "507")
            .step("Hexadecimal", None, "Pvcurl")
            .step("caesar", Some("13"), "Ciphey")
            .answer("English Checker");
        let svg = draw(&graph);
        let document = parse(&svg);
        assert_eq!(
            boxes(&document),
            [
                vec!["Input\nNTA3", "Input", "NTA3"],
                vec!["Base64\n507", "Base64", "507"],
                vec!["Hexadecimal\nPvcurl", "Hexadecimal", "Pvcurl"],
                vec![
                    "Caesar (key 13)\nCiphey",
                    "Caesar",
                    "✓ key 13",
                    "Ciphey",
                    "Accepted by English Checker"
                ],
            ]
        );
        assert_eq!(text_of(&document, "title"), "How Ciphey decoded this text");
        assert_eq!(
            text_of(&document, "desc"),
            "Input → Base64 → Hexadecimal → Caesar (key 13). Accepted by English Checker: Ciphey"
        );
        assert!(svg.contains("Decoded with Ciphey · github.com/bee-san/Ciphey"));
        // One straight line through all the boxes, in the highlight's color
        let lines: Vec<_> = document
            .descendants()
            .filter(|n| n.has_tag_name("path"))
            .collect();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].attribute("stroke"), Some(PATH));
        assert_eq!(
            lines[0].attribute("d"),
            Some("M216 45H252M450 45H486M684 45H720")
        );
        // The answer's box is the only one filled with the accent
        let fills: Vec<_> = document
            .descendants()
            .filter(|n| n.has_tag_name("rect"))
            .map(|n| n.attribute("fill").unwrap())
            .collect();
        assert_eq!(fills.iter().filter(|&&fill| fill == ACCENT).count(), 1);
    }

    #[test]
    fn plaintext_input_is_one_box() {
        let graph = DecodeGraph::new("hello world").answer("English Checker");
        let svg = draw(&graph);
        let document = parse(&svg);
        assert_eq!(
            boxes(&document),
            [[
                "Input\nhello world",
                "Input",
                "✓ Identified",
                "hello world",
                "Accepted by English Checker"
            ]]
        );
        assert_eq!(text_of(&document, "title"), "The input is plaintext");
        assert!(!svg.contains("<path"));
    }

    #[test]
    fn a_path_without_an_answer_is_drawn() {
        let graph = DecodeGraph::new("NTA3").step("Base64", None, "507");
        let svg = draw(&graph);
        let document = parse(&svg);
        assert_eq!(boxes(&document).len(), 2);
        assert_eq!(text_of(&document, "title"), "Decoding steps");
        assert_eq!(text_of(&document, "desc"), "Input → Base64: 507");
        assert!(!svg.contains("Accepted") && !svg.contains(SUCCESS));
    }

    #[test]
    fn text_is_escaped() {
        let nasty =
            "</title><script>alert(\"1 & 2\")</script>'\u{0}\u{1b}\u{202e}\u{ffff}\r\n\t]]>";
        let graph = DecodeGraph::new(nasty)
            .step(nasty, Some(nasty), nasty)
            .answer(nasty);
        let svg = draw(&graph);
        let document = parse(&svg);
        assert!(!svg.contains("<script"));
        assert!(document
            .descendants()
            .all(|n| !n.is_element() || n.tag_name().name() != "script"));
        let shown = "</title><script>alert(\"1 & 2\")</script>'····\r\n\t]]>";
        assert_eq!(boxes(&document)[0][0], format!("Input\n{shown}"));
        assert!(boxes(&document)[1][0].ends_with(shown));
    }

    #[test]
    fn long_text_is_cut() {
        let long = "é".repeat(50_000);
        let graph = DecodeGraph::new(long.as_str())
            .step(long.as_str(), Some(&long), long.as_str())
            .answer(long.as_str());
        let svg = draw(&graph);
        assert!(svg.len() < 10_000, "{} bytes", svg.len());
        let document = parse(&svg);
        let input = &boxes(&document)[0];
        assert_eq!(
            input[0],
            format!(
                "Input\n{}…\n(the first 1,000 of 50,000 characters)",
                "é".repeat(1000)
            )
        );
        assert_eq!(input[2], format!("{}…", "é".repeat(22)));

        // Characters without a width don't get more of it
        let graph = DecodeGraph::new("\u{200b}".repeat(50_000));
        assert!(draw(&graph).len() < 7_000);

        // Text that was cut before it got here
        let mut graph = DecodeGraph::new("short");
        graph.nodes[0].length = Some(1234);
        let svg = render_svg(&graph, &SvgOptions::new().text_chars(3));
        let document = parse(&svg);
        assert_eq!(
            boxes(&document)[0],
            [
                "Input\nsho…\n(the first 3 of 1,234 characters)",
                "Input",
                "short…"
            ]
        );
        assert!(text_of(&document, "desc").ends_with(": short…"));
    }

    #[test]
    fn other_texts_hang_below_the_path() {
        let mut graph = DecodeGraph::new("NTA3")
            .step("Base64", None, "507")
            .answer("English Checker");
        graph.nodes.push(other(2, 0, "Reverse"));
        graph.nodes.push(other(3, 2, "atbash"));
        graph.nodes.extend((4..29).map(|id| other(id, 0, "caesar")));
        // Two aren't enough for a group
        graph
            .nodes
            .extend((29..31).map(|id| other(id, 0, "Vigenere")));
        // Its parent is in a group
        graph.nodes.push(other(31, 5, "Reverse"));
        let svg = draw(&graph);
        let document = parse(&svg);
        let tooltips: Vec<&str> = boxes(&document).iter().map(|b| b[0]).collect();
        assert_eq!(
            tooltips,
            [
                "Input\nNTA3",
                "Base64\n507",
                "Reverse\ntext 2",
                "Atbash\ntext 3",
                "Caesar: 25 texts",
                "Vigenère\ntext 29",
                "Vigenère\ntext 30",
            ]
        );
        assert_eq!(boxes(&document)[4][1..], ["Caesar", "×25", "other texts"]);
        assert!(svg.contains(">1 more text not shown<"));
        // The path's line is drawn last, over the others
        let colors: Vec<_> = document
            .descendants()
            .filter(|n| n.has_tag_name("path"))
            .map(|n| n.attribute("stroke").unwrap())
            .collect();
        assert_eq!(colors, [BORDER, PATH]);
    }

    #[test]
    fn boxes_are_apart_and_inside_the_picture() {
        let mut graph = DecodeGraph::new("a").step("Base64", None, "b");
        for id in 2..40 {
            graph
                .nodes
                .push(other(id, id / 3, &format!("decoder {id}")));
        }
        let svg = draw(&graph);
        let document = parse(&svg);
        let number = |n: &Node, name| n.attribute(name).unwrap().parse::<usize>().unwrap();
        let picture = document.root_element();
        let (width, height) = (number(&picture, "width"), number(&picture, "height"));
        let corners: Vec<(usize, usize)> = picture
            .descendants()
            .filter(|n| n.has_tag_name("svg") && *n != picture)
            .map(|n| (number(&n, "x"), number(&n, "y")))
            .collect();
        assert_eq!(corners.len(), 40);
        for (i, &(x, y)) in corners.iter().enumerate() {
            assert!(x + BOX_WIDTH + MARGIN <= width && y + BOX_HEIGHT + MARGIN <= height);
            assert!(corners[..i]
                .iter()
                .all(|&(x2, y2)| x.abs_diff(x2) >= BOX_WIDTH || y.abs_diff(y2) >= BOX_HEIGHT));
        }
    }

    #[test]
    fn big_graphs_are_cut() {
        let mut graph = DecodeGraph::new("a")
            .step("Base64", None, "b")
            .answer("English Checker");
        for id in 2..10_000 {
            graph.nodes.push(other(id, 0, &format!("decoder {id}")));
        }
        let svg = draw(&graph);
        assert_eq!(boxes(&parse(&svg)).len(), 60);
        assert!(svg.contains(">9,940 more texts not shown<"));
        assert!(svg.len() < 50_000, "{} bytes", svg.len());

        // A long path keeps its start and its end, even if one box is asked for
        let path = (1..5000).fold(DecodeGraph::new("0"), |graph, i| {
            graph.step("Base64", None, i.to_string())
        });
        let path = path.answer("English Checker");
        let svg = render_svg(&path, &SvgOptions::new().max_boxes(0));
        let document = parse(&svg);
        assert_eq!(
            boxes(&document),
            [
                vec!["Input\n0", "Input", "0"],
                vec!["4,998 more steps", "…", "×4,998", "more steps"],
                vec![
                    "Base64\n4999",
                    "Base64",
                    "✓ Decoded",
                    "4999",
                    "Accepted by English Checker"
                ],
            ]
        );
        let all = render_svg(&path, &SvgOptions::new().max_boxes(usize::MAX));
        assert_eq!(boxes(&parse(&all)).len(), 1000);
    }

    #[test]
    fn nodes_that_hang_from_nothing_are_left_out() {
        assert!(boxes(&parse(&draw(&DecodeGraph::default()))).is_empty());
        let mut graph = DecodeGraph::new("a");
        graph.nodes.push(other(1, 2, "not there yet"));
        graph.nodes.push(other(2, 0, "Base64"));
        graph.nodes.push(other(2, 0, "the same id"));
        graph.nodes.push(other(3, 3, "its own parent"));
        graph.nodes.push(GraphNode {
            id: 4,
            ..GraphNode::default()
        });
        assert_eq!(boxes(&parse(&draw(&graph))).len(), 2);
    }

    #[test]
    fn a_marked_text_marks_the_way_to_it() {
        let json = r#"{"nodes": [
            {"id": 0, "text": "a"},
            {"id": 7, "parent": 0, "decoder": "Base64", "key": null, "text": "b", "length": 1},
            {"id": 9, "parent": 7, "decoder": "caesar", "key": "13", "text": "c", "onPath": true}
        ]}"#;
        let graph: DecodeGraph = serde_json::from_str(json).unwrap();
        let svg = draw(&graph);
        assert!(svg.contains(PATH) && !svg.contains(BORDER));
        assert!(text_of(&parse(&svg), "desc").starts_with("Input → Base64 → Caesar (key 13)"));
        assert!(serde_json::from_str::<DecodeGraph>(r#"{"nodes": [{"text": "a"}]}"#).is_err());
        let unknown = r#"{"nodes": [{"id": 0, "text": "a", "txt": "b"}]}"#;
        assert!(serde_json::from_str::<DecodeGraph>(unknown).is_err());
    }

    #[test]
    fn a_search_result_becomes_a_graph() {
        let step = |decoder, text: &str, key: Option<&str>, checker_name| CrackResult {
            decoder,
            unencrypted_text: Some(vec![text.to_string()]),
            key: key.map(str::to_string),
            checker_name,
            ..CrackResult::new(&Decoder::<DefaultDecoder>::default(), String::new())
        };
        let result = DecoderResult {
            text: vec!["hello world".to_string()],
            path: vec![
                step("Base64", "uryyb jbeyq", None, ""),
                step("caesar", "hello world", Some("13"), "English Checker"),
            ],
        };
        assert_eq!(
            DecodeGraph::from_result("dXJ5eWIgamJleXE=", &result),
            DecodeGraph::new("dXJ5eWIgamJleXE=")
                .step("Base64", None, "uryyb jbeyq")
                .step("caesar", Some("13"), "hello world")
                .answer("English Checker")
        );

        // How `perform_cracking` says that the input is plaintext
        let mut step = CrackResult::new(&Decoder::<DefaultDecoder>::default(), String::new());
        step.checker_name = "English Checker";
        let result = DecoderResult {
            text: vec!["hello world".to_string()],
            path: vec![step],
        };
        assert_eq!(
            DecodeGraph::from_result("hello world", &result),
            DecodeGraph::new("hello world").answer("English Checker")
        );
    }
}
