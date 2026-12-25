// Markdown on the page. Every character of it is text: nothing goes in as HTML.

import { copyButton, h } from "../shell/dom";
import { type Block, type Inline, parseMarkdown } from "./markdown";

function inline(of: readonly Inline[]): Array<Node | string> {
  return of.map((x) => {
    switch (x.kind) {
      case "text":
        return x.text;
      case "break":
        return h("br");
      case "code":
        return h("code", {}, x.text);
      case "link":
        return link(x.href, inline(x.of));
      default:
        return h(x.kind, {}, ...inline(x.of));
    }
  });
}

/** The site a link leads to is said, since the model wrote both, perhaps after a text that told it to. */
function link(href: string, of: Array<Node | string>): HTMLElement {
  const { host } = new URL(href);
  const a = h("a", { href, target: "_blank", rel: "noopener noreferrer" }, ...of);
  const says = a.textContent ?? "";
  return h("span", { class: "md__link" }, a, says.includes(host) ? null : ` (${host})`, h("span", { class: "visually-hidden" }, " (opens in a new tab)"));
}

/** A block of code with its language, and a button that copies it. */
function code(language: string, text: string): HTMLElement {
  const copy = copyButton("Copy", () => text, { spoken: "Code copied" });
  copy.classList.add("button--flat");
  return h(
    "div",
    { class: "md__code" },
    h("div", { class: "md__bar" }, h("span", {}, language || "text"), copy),
    h("pre", { tabindex: 0, role: "region", "aria-label": `Code, ${language || "text"}` }, h("code", {}, text)),
  );
}

function block(b: Block): HTMLElement {
  switch (b.kind) {
    case "paragraph":
      return h("p", {}, ...inline(b.of));
    case "heading":
      // Under the answer's own level 2, whatever level the model began at
      return h("h3", { class: b.level > 2 ? "md__minor" : null }, ...inline(b.of));
    case "quote":
      return h("blockquote", {}, ...b.of.map(block));
    case "rule":
      return h("hr");
    case "code":
      return code(b.language, b.text);
    case "list": {
      // One paragraph is the item's own text
      const items = b.items.map((item) => h("li", {}, ...item.flatMap((x): Array<Node | string> => (x.kind === "paragraph" && item[0] === x ? inline(x.of) : [block(x)]))));
      return b.ordered ? h("ol", { start: b.start === 1 ? null : b.start }, ...items) : h("ul", {}, ...items);
    }
    case "table": {
      const cell = (tag: "th" | "td", of: Inline[], n: number) => h(tag, { class: b.align[n] ? `md--${b.align[n]}` : null, scope: tag === "th" ? "col" : null }, ...inline(of));
      return h(
        "div",
        { class: "md__table", tabindex: 0, role: "region", "aria-label": "Table" },
        h("table", {}, h("thead", {}, h("tr", {}, ...b.head.map((c, n) => cell("th", c, n)))), h("tbody", {}, ...b.rows.map((row) => h("tr", {}, ...row.map((c, n) => cell("td", c, n)))))),
      );
    }
  }
}

export const drawMarkdown = (text: string): HTMLElement[] => parseMarkdown(text).map(block);

