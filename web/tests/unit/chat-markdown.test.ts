import { describe, expect, it } from "vitest";
import { type Block, type Inline, parseInline, parseMarkdown, spokenMarkdown } from "../../src/chat/markdown";

/** Marks as short text: `strong(a) b`. */
const flat = (of: readonly Inline[]): string => of.map(one).join("");
function one(x: Inline): string {
  if (x.kind === "break") return "⏎";
  if (x.kind === "link") return `link(${flat(x.of)} ${x.href})`;
  if ("of" in x) return `${x.kind}(${flat(x.of)})`;
  return x.kind === "code" ? `code(${x.text})` : x.text;
}
const inline = (text: string) => flat(parseInline(text));
const shape = (b: Block): unknown => {
  switch (b.kind) {
    case "list":
      return [b.ordered ? `ol${b.start}` : "ul", ...b.items.map((i) => i.map(shape))];
    case "quote":
      return ["quote", ...b.of.map(shape)];
    case "code":
      return ["code", b.language, b.text];
    case "table":
      return ["table", b.align, b.head.map(flat), ...b.rows.map((r) => r.map(flat))];
    case "rule":
      return "rule";
    case "heading":
      return `h${b.level} ${flat(b.of)}`;
    default:
      return flat(b.of);
  }
};
const read = (text: string) => parseMarkdown(text).map(shape);

describe("a line of Markdown", () => {
  it("has bold, italic, struck out and code in it", () => {
    expect(inline("**a** *b* __c__ _d_ ~~e~~ `f`")).toBe("strong(a) em(b) strong(c) em(d) del(e) code(f)");
    expect(inline("**a *b* `c*`** ***d***")).toBe("strong(a em(b) code(c*)) strong(em(d))");
    expect(inline("``a`b`` ` x `")).toBe("code(a`b) code(x)");
  });
  it("leaves alone what only looks like it", () => {
    for (const text of ["snake_case_name", "2 * 3 * 4", "a ** b", "**open", "`open", "* ", "_", "[a](b", "5*", "<b>x</b>", "&amp;"]) expect(inline(text), text).toBe(text);
    expect(inline("\\*a\\* \\`")).toBe("*a* `");
  });
  it("links only to the web, and never shows a picture", () => {
    expect(inline("[a](https://x.example/y) https://z.example/a_b. (https://q.example)")).toBe("link(a https://x.example/y) link(https://z.example/a_b https://z.example/a_b). (link(https://q.example https://q.example/))");
    expect(inline("![pic](https://x.example/p.png)")).toBe("link(pic https://x.example/p.png)");
    for (const text of ["[a](javascript:alert(1))", "[a](data:text/html,x)", "[a](/x)"]) expect(inline(text), text).toBe(text);
  });
  it("breaks where the model did", () => {
    expect(inline("a  \nb\nc")).toBe("a⏎b⏎c");
  });
});

describe("Markdown", () => {
  it("has paragraphs, headings, rules, quotes and code", () => {
    expect(read("a\nb\n\n## c ##\n---\n> d\n> - e\n\n```py x\n**f**\n\n```\ng")).toEqual(["a⏎b", "h2 c", "rule", ["quote", "d", ["ul", ["e"]]], ["code", "py", "**f**\n"], "g"]);
  });
  it("has lists in lists, with paragraphs and code in them", () => {
    expect(read("1. a\n   - b\n   - c\n\n   d\n2. e\n   ```\n   f\n   ```\n\nafter")).toEqual([["ol1", ["a", ["ul", ["b"], ["c"]], "d"], ["e", ["code", "", "f"]]], "after"]);
    expect(read("3) a\n4) b")).toEqual([["ol3", ["a"], ["b"]]]);
    expect(read("- a\n\n- b\n\nc")).toEqual([["ul", ["a"], ["b"]], "c"]);
    expect(read("text\n- a\nlazy")).toEqual(["text", ["ul", ["a⏎lazy"]]]);
  });
  it("has tables, whose rows are as long as their head", () => {
    expect(read("| a | b |\n|:-:|--:|\n| 1 | `x|y` | 3 |\n| \\| |\nafter")).toEqual([["table", ["center", "right"], ["a", "b"], ["1", "code(x|y)"], ["|", ""]], "after"]);
    expect(read("a | b")).toEqual(["a | b"]);
  });
  it("can end anywhere, as it does while it’s written", () => {
    const all = "Two **steps**:\n\n1. `a`\n   - b\n\n| x | y |\n|---|---|\n| 1 | 2 |\n\n```js\nlet x;\n```\n> q [l](https://x.example)";
    for (let n = 0; n <= all.length; n++) expect(() => parseMarkdown(all.slice(0, n))).not.toThrow();
    expect(read("```js\nlet x")).toEqual([["code", "js", "let x"]]);
  });
  it("doesn’t take long, or run out of stack, for a hostile text", () => {
    const start = performance.now();
    for (const text of [">".repeat(50_000), "- ".repeat(20_000), "*a ".repeat(20_000), "**a ".repeat(2_000), "_a".repeat(4_000), "[".repeat(8_000), "`a".repeat(4_000), "[a](".repeat(2_000), "|".repeat(20_000), "~~a ".repeat(2_000), "1. a\n".repeat(5_000)]) parseMarkdown(text);
    expect(performance.now() - start).toBeLessThan(4_000);
  });
  it("is said without its marks", () => {
    expect(spokenMarkdown(parseMarkdown("It’s **hi**.\n\n- a\n- `b`\n\n| x | y |\n|--|--|\n| 1 | 2 |"))).toBe("It’s hi. a; b x, y; 1, 2");
  });
});
