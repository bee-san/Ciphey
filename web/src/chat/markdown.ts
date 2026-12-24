// The Markdown models write, read into plain data: paragraphs, headings, lists, tables, quotes
// and code, with bold, italic, struck out, code and links in them. HTML in it is text like any
// other. It's read again with every piece of an answer that arrives, so what isn't closed yet
// (a code block, say) counts as going on to the end.

export type Inline =
  | { kind: "text" | "code"; text: string }
  | { kind: "strong" | "em" | "del"; of: Inline[] }
  | { kind: "link"; href: string; of: Inline[] }
  | { kind: "break" };

export type Align = "left" | "center" | "right" | null;

export type Block =
  | { kind: "paragraph"; of: Inline[] }
  | { kind: "heading"; level: number; of: Inline[] }
  /** `items` have blocks of their own: a list in a list is one. */
  | { kind: "list"; ordered: boolean; start: number; items: Block[][] }
  | { kind: "quote"; of: Block[] }
  | { kind: "code"; language: string; text: string }
  | { kind: "table"; align: Align[]; head: Inline[][]; rows: Inline[][][] }
  | { kind: "rule" };

/** Lists and quotes inside each other: a hostile text of a thousand `>` mustn't use up the stack. */
const MAX_DEPTH = 8;

const FENCE = /^ {0,3}(`{3,}|~{3,})\s*([^\s`]*)[^`]*$/;
const HEADING = /^ {0,3}(#{1,6})\s+(.*?)\s*#*\s*$/;
const RULE = /^ {0,3}([-*_])(?:\s*\1){2,}\s*$/;
const ITEM = /^( {0,3})([-*+]|\d{1,9}[.)])(\s+|$)/;
const QUOTE = /^ {0,3}>\s?/;
const DELIMITERS = /^ {0,3}\|?\s*:?-+:?\s*(?:\|\s*:?-+:?\s*)*\|?\s*$/;

const isBlank = (line: string | undefined): boolean => line === undefined || !line.trim();
/** Whether a line can't be the next one of a paragraph. */
const startsBlock = (line: string): boolean => FENCE.test(line) || HEADING.test(line) || RULE.test(line) || QUOTE.test(line) || ITEM.test(line);

/** The cells of a table's row; `\|` is a bar in one, and so is a bar in code. */
function cells(line: string): string[] {
  const out = [""];
  let code = false;
  const row = line.trim().replace(/^\|/, "").replace(/(?<!\\)\|$/, "");
  for (let i = 0; i < row.length; i++) {
    const c = row[i] as string;
    if (c === "\\" && row[i + 1] === "|") {
      out[out.length - 1] += "|";
      i++;
    } else if (c === "|" && !code) out.push("");
    else {
      if (c === "`") code = !code;
      out[out.length - 1] += c;
    }
  }
  return out.map((cell) => cell.trim());
}

const alignOf = (cell: string): Align => (/^:.*:$/.test(cell) ? "center" : cell.endsWith(":") ? "right" : cell.startsWith(":") ? "left" : null);

export function parseMarkdown(text: string, depth = 0): Block[] {
  const lines = text.replace(/\r\n?/g, "\n").replace(/\t/g, "    ").split("\n");
  const out: Block[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i] as string;
    if (isBlank(line)) {
      i++;
      continue;
    }
    const fence = FENCE.exec(line);
    if (fence) {
      const [, mark = "", language = ""] = fence;
      const end = new RegExp(`^ {0,3}${mark[0]}{${mark.length},}\\s*$`);
      const body: string[] = [];
      for (i++; i < lines.length && !end.test(lines[i] as string); i++) body.push(lines[i] as string);
      i++;
      out.push({ kind: "code", language, text: body.join("\n") });
      continue;
    }
    const heading = HEADING.exec(line);
    if (heading) {
      out.push({ kind: "heading", level: (heading[1] as string).length, of: parseInline(heading[2] as string) });
      i++;
      continue;
    }
    if (RULE.test(line)) {
      out.push({ kind: "rule" });
      i++;
      continue;
    }
    if (depth < MAX_DEPTH && QUOTE.test(line)) {
      const body: string[] = [];
      for (; i < lines.length && !isBlank(lines[i]) && (QUOTE.test(lines[i] as string) || !startsBlock(lines[i] as string)); i++) body.push((lines[i] as string).replace(QUOTE, ""));
      out.push({ kind: "quote", of: parseMarkdown(body.join("\n"), depth + 1) });
      continue;
    }
    if (depth < MAX_DEPTH && ITEM.test(line)) {
      const { list, next } = parseList(lines, i, depth);
      out.push(list);
      i = next;
      continue;
    }
    if (line.includes("|") && DELIMITERS.test(lines[i + 1] ?? "") && cells(line).length === cells(lines[i + 1] as string).length) {
      const head = cells(line);
      const align = cells(lines[i + 1] as string).map(alignOf);
      const rows: Inline[][][] = [];
      for (i += 2; i < lines.length && !isBlank(lines[i]) && (lines[i] as string).includes("|"); i++) {
        const row = cells(lines[i] as string);
        rows.push(head.map((_, n) => parseInline(row[n] ?? "")));
      }
      out.push({ kind: "table", align, head: head.map((c) => parseInline(c)), rows });
      continue;
    }
    const body = [line];
    for (i++; i < lines.length && !isBlank(lines[i]) && !startsBlock(lines[i] as string); i++) body.push(lines[i] as string);
    out.push({ kind: "paragraph", of: parseInline(body.map((l) => l.trimStart()).join("\n").trimEnd()) });
  }
  return out;
}

function parseList(lines: readonly string[], from: number, depth: number): { list: Block; next: number } {
  const [, , mark = ""] = ITEM.exec(lines[from] as string) as RegExpExecArray;
  const ordered = /\d/.test(mark);
  /** Another marker begins another list. */
  const same = (m: string) => (ordered ? /\d/.test(m) && m.at(-1) === mark.at(-1) : m === mark);
  const items: string[][] = [];
  let i = from;
  let indent = 0;
  while (i < lines.length) {
    const line = lines[i] as string;
    const item = ITEM.exec(line);
    const depthOf = line.length - line.trimStart().length;
    if (item && (items.length === 0 || depthOf < indent) && same(item[2] as string) && !RULE.test(line)) {
      const lead = item[0].length;
      indent = Math.min(lead, (item[1] as string).length + (item[2] as string).length + 1);
      items.push([line.slice(indent)]);
    } else if (isBlank(line)) {
      // A blank line ends the list, unless what follows is in it
      const after = lines.slice(i).find((l) => !isBlank(l));
      const next = after === undefined ? null : ITEM.exec(after);
      const inside = after !== undefined && after.length - after.trimStart().length >= indent;
      if (!inside && !(next && same(next[2] as string))) break;
      items.at(-1)?.push("");
    } else if (depthOf >= indent) items.at(-1)?.push(line.slice(indent));
    else if (!isBlank(lines[i - 1]) && !startsBlock(line)) items.at(-1)?.push(line.trimStart());
    else break;
    i++;
  }
  return { list: { kind: "list", ordered, start: ordered ? Number.parseInt(mark, 10) : 1, items: items.map((item) => parseMarkdown(item.join("\n"), depth + 1)) }, next: i };
}

/** The address of a link that may be opened, or null. */
function linkable(href: string): string | null {
  try {
    const url = new URL(href);
    return url.protocol === "https:" || url.protocol === "http:" ? url.href : null;
  } catch {
    return null;
  }
}

/** What marks a part of a line. Each pattern is tried where a character could begin it. */
const MARKS: ReadonlyArray<{ on: string; pattern: RegExp; kind: "strong" | "em" | "del" }> = [
  { on: "*", pattern: /\*\*(?=\S)([^]*?\S)\*\*(?!\*)/y, kind: "strong" },
  { on: "_", pattern: /__(?=\S)([^]*?\S)__(?![\p{L}\p{N}_])/uy, kind: "strong" },
  { on: "~", pattern: /~~(?=\S)([^]*?\S)~~/y, kind: "del" },
  { on: "*", pattern: /\*(?=[^\s*])((?:[^*]|\*\*[^*]+\*\*)*?[^\s*])\*(?!\*)/y, kind: "em" },
  { on: "_", pattern: /_(?=[^\s_])([^_]*?[^\s_])_(?![\p{L}\p{N}_])/uy, kind: "em" },
];
const LINK = /\[([^[\]]*)\]\(\s*<?([^\s<>()]*(?:\([^\s<>()]*\)[^\s<>()]*)*)>?(?:\s+["'(][^"')]*["')])?\s*\)/y;
const BARE = /https?:\/\/[^\s<>"'`]+/y;
/** Characters of a line that are looked at for marks: the patterns above take long for a text of only `*`. */
const MAX_MARKED = 8_000;

export function parseInline(source: string, depth = 0): Inline[] {
  const out: Inline[] = [];
  let plain = "";
  const push = (...more: Inline[]) => {
    if (plain) out.push({ kind: "text", text: plain });
    plain = "";
    out.push(...more);
  };
  const at = (pattern: RegExp, i: number): RegExpExecArray | null => {
    pattern.lastIndex = i;
    return pattern.exec(source);
  };
  let i = 0;
  if (source.length > MAX_MARKED || depth > MAX_DEPTH) return [{ kind: "text", text: source }];
  scan: while (i < source.length) {
    const c = source[i] as string;
    if (c === "\\" && /[!-/:-@[-`{-~]/.test(source[i + 1] ?? "")) {
      plain += source[i + 1];
      i += 2;
      continue;
    }
    if (c === "`") {
      const ticks = (at(/`+/y, i) as RegExpExecArray)[0];
      const end = at(new RegExp(`${ticks}([^]*?[^\`])${ticks}(?!\`)`, "y"), i);
      if (end) {
        const inside = (end[1] as string).replaceAll("\n", " ");
        push({ kind: "code", text: /^ .*[^ ].* $/.test(inside) ? inside.slice(1, -1) : inside });
        i += end[0].length;
      } else {
        plain += ticks;
        i += ticks.length;
      }
      continue;
    }
    // `_` in the middle of a word is part of it: snake_case
    const inWord = c === "_" && /[\p{L}\p{N}]/u.test(source[i - 1] ?? "");
    if (!inWord) {
      for (const { on, pattern, kind } of MARKS) {
        const m = on === c ? at(pattern, i) : null;
        if (!m) continue;
        push({ kind, of: parseInline(m[1] as string, depth + 1) });
        i += m[0].length;
        continue scan;
      }
    }
    if (c === "[" || (c === "!" && source[i + 1] === "[")) {
      // A picture would be asked for from another site, so it's a link to it
      const m = at(LINK, c === "!" ? i + 1 : i);
      const href = m && linkable(m[2] as string);
      if (m && href) {
        push({ kind: "link", href, of: m[1] ? parseInline(m[1], depth + 1) : [{ kind: "text", text: href }] });
        i = LINK.lastIndex;
        continue;
      }
    }
    if (c === "h" && !/[\p{L}\p{N}]/u.test(source[i - 1] ?? "")) {
      const m = at(BARE, i);
      const address = m?.[0].replace(/[).,;:!?*_~]+$/, "");
      const href = address && linkable(address);
      if (address && href) {
        push({ kind: "link", href, of: [{ kind: "text", text: address }] });
        i += address.length;
        continue;
      }
    }
    if (c === "\n") {
      // Two spaces at the end of a line break it, and so does what models mean by a new line
      plain = plain.trimEnd();
      push({ kind: "break" });
      i++;
      while (source[i] === " ") i++;
      continue;
    }
    plain += c;
    i++;
  }
  push();
  return out;
}

const said = (of: readonly Inline[]): string => of.map((x) => (x.kind === "break" ? " " : "of" in x ? said(x.of) : x.text)).join("");

/** What Markdown says, without its marks: for a screen reader, or a line in a list. */
export function spokenMarkdown(blocks: readonly Block[]): string {
  return blocks
    .map((b): string => {
      switch (b.kind) {
        case "code":
          return b.text;
        case "rule":
          return "";
        case "list":
          return b.items.map(spokenMarkdown).join("; ");
        case "quote":
          return spokenMarkdown(b.of);
        case "table":
          return [b.head, ...b.rows].map((row) => row.map(said).join(", ")).join("; ");
        default:
          return said(b.of);
      }
    })
    .filter(Boolean)
    .join(" ");
}
