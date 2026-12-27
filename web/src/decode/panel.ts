// The panel beside the tree: how the selected text was made, what it is, and what to do with
// it next. It opens when a box is selected and its × closes it.

import { nameHash, hashList } from "../lib/hashes";
import { count, plural, preview } from "../lib/format";
import { pairs, rule } from "../lib/how";
import { safeHref } from "../lib/markup";
import { decoderName } from "../lib/names";
import type { DecodeOptions, DecoderInfo, Decoding } from "../lib/protocol";
import { answerOf, type SessionNode, type Tree } from "../lib/session";
import type { Settings } from "../lib/settings";
import { button, h, icon, printable } from "../shell/dom";
import type { Bench, Identifier } from "./engines";

export interface PanelHost {
  bench: Bench;
  identifier: Identifier;
  decoders(): readonly DecoderInfo[];
  settings(): Settings;
  options(): DecodeOptions;
  /** The whole of a node's text, or null if it can't be made again. */
  whole(tree: Tree, node: SessionNode): Promise<string | null>;
  close(): void;
  /** Opens everything known about the box; `opener` gets the focus back. */
  details(node: SessionNode, opener: HTMLElement): void;
  /** Whether a search is running. */
  busy(): boolean;
  run(node: SessionNode): void;
  decodeAs(node: SessionNode, decoder: string, made: Decoding): void;
  remove(node: SessionNode): void;
}

/** pyWhat's names shown before "and 3 more". */
const MAX_FORMATS = 4;
/** Texts of one decoder listed when it makes several. */
const MAX_TEXTS = 60;

/** Where a box is in its tree, and what its text was found to be. */
export function whereIs(tree: Tree, node: SessionNode): string {
  if (node.parent === null) {
    const what = node.plain ?? tree.session.identity?.label;
    return `${tree.session.file ? `From ${tree.session.file}` : "The original text"}${what ? `. Identified: ${what}` : ""}`;
  }
  const step = tree.pathTo(node.id).length - 1;
  return `Step ${step}${node.byHand ? ", added by hand" : ""}${node.plain ? `. ${node.weak ? "Possible answer" : "Decoded"}: ${node.plain}` : ""}`;
}

export class Panel {
  /** Counts the times something else was shown, so late answers can tell. */
  private shown = 0;
  private runButton: HTMLButtonElement | null = null;
  private note: HTMLElement | null = null;

  constructor(
    private readonly el: HTMLElement,
    private readonly host: PanelHost,
  ) {}

  hide(): void {
    this.shown++;
    this.host.bench.stopTrying();
    this.el.hidden = true;
    this.el.replaceChildren();
  }

  /** What happened to the search started from here, under its button. */
  say(message: string): void {
    if (!this.note) return;
    this.note.textContent = message;
    this.note.hidden = message === "";
  }

  /** Follows whether a search is running. */
  sync(): void {
    if (this.runButton) this.runButton.disabled = this.host.busy();
  }

  async show(tree: Tree, node: SessionNode): Promise<void> {
    this.host.bench.stopTrying();
    const turn = ++this.shown;
    const parent = node.parent === null ? undefined : tree.get(node.parent);
    const name = node.decoder === null ? "Input" : decoderName(node.decoder);
    const after = h("div", { class: "sample", tabindex: 0, role: "group", "aria-label": "Text" }, node.text);
    const before = h("div", { class: "sample", tabindex: 0, role: "group", "aria-label": "Text before" }, parent?.text ?? "");
    const how = h("section", { class: "how" });
    const formats = h("dd", {}, "…");
    const hash = h("dd", {}, "…");
    const decodeAs = h("div", { class: "ways" });
    const find = h("input", { type: "search", id: "find-decoder", placeholder: "Search decoders…", autocomplete: "off" });
    this.note = h("p", { class: "muted", role: "status", hidden: true });
    this.runButton = button("Continue From Here", "run", { class: "button button--primary", onclick: () => this.host.run(node) });
    this.sync();
    const details = button("Details", "info", { id: "panel-details", "aria-haspopup": "dialog", onclick: () => this.host.details(node, details) });

    this.el.replaceChildren(
      h(
        "div",
        {},
        h(
          "div",
          { class: "inspector__head" },
          h("h2", { id: "panel-title" }, node.key ? `${name}, key ${preview(node.key, 60)}` : name),
          h("button", { type: "button", class: "icon-button", "aria-label": "Close", "data-tip": "Close", "data-tip-at": "left", "aria-keyshortcuts": "Escape", onclick: () => this.host.close() }, icon("x")),
        ),
        h("p", { class: "muted" }, whereIs(tree, node)),
      ),
      details,
      parent ? h("div", {}, h("h3", {}, `Before (${plural(parent.length, "character")})`), before) : "",
      h("div", {}, h("h3", {}, parent ? `After (${plural(node.length, "character")})` : `Text (${plural(node.length, "character")})`), after),
      parent ? how : "",
      h("dl", { class: "facts" }, h("dt", {}, "Format:"), formats, h("dt", {}, "Hash:"), hash),
      this.runButton,
      this.note,
      h("div", { class: "field" }, h("label", { for: "find-decoder" }, "Decode as:"), find, decodeAs),
      node.byHand ? button("Remove Branch", "x", { onclick: () => this.host.remove(node) }, "danger") : "",
    );
    this.el.hidden = false;
    if (parent) this.explain(how, node, parent.text, node.text);

    const [whole, wholeParent] = await Promise.all([this.host.whole(tree, node), parent ? this.host.whole(tree, parent) : null]);
    if (turn !== this.shown) return;
    if (whole === null) {
      after.textContent = `${node.text}…`;
      after.after(h("p", { class: "muted" }, "Only the start of this text was kept, so it can’t be decoded further."));
      this.runButton.disabled = true;
      this.runButton = null;
      formats.textContent = hash.textContent = "Unknown";
      return;
    }
    after.textContent = whole;
    if (parent) {
      before.textContent = wholeParent ?? `${parent.text}…`;
      this.explain(how, node, wholeParent ?? parent.text, whole);
    }
    const hashes = nameHash(whole, !parent && !answerOf(tree.session));
    hash.textContent = hashes.length ? hashList(hashes) : "Not a hash";
    this.listWays(decodeAs, find, node, whole, turn);
    const { matches } = (await this.host.identifier.identify(whole, this.host.settings())) ?? { matches: [] };
    if (turn !== this.shown) return;
    const t = whole.trim();
    const names = [...new Set([...matches].sort((a, b) => Number(b.matched.trim() === t) - Number(a.matched.trim() === t) || b.rarity - a.rarity).map((m) => m.name))];
    formats.textContent = names.length ? names.slice(0, MAX_FORMATS).join(", ") + (names.length > MAX_FORMATS ? ` and ${count(names.length - MAX_FORMATS)} more` : "") : "No known format";
  }

  /** The rule, the first pieces matched up, and where to read more. */
  private explain(el: HTMLElement, node: SessionNode, before: string, after: string): void {
    const decoder = node.decoder ?? "";
    const info = this.host.decoders().find((d) => d.name === decoder);
    const matched = pairs(decoder, before, after);
    const link = info ? safeHref(info.link) : null;
    const how = rule(decoder, node.key) ?? info?.description;
    el.hidden = !how && !matched.length && !link;
    el.replaceChildren(
      h("h3", {}, "How It Was Decoded"),
      how ? h("p", {}, how) : "",
      matched.length
        ? h("div", { class: "pairs" }, ...matched.map((p) => h("div", {}, h("span", {}, p.from), h("span", { class: "muted", "aria-label": "becomes" }, "→"), h("span", {}, p.to))))
        : "",
      link ? h("a", { href: link, target: "_blank", rel: "noopener noreferrer" }, `Read more about ${decoderName(decoder)}`) : "",
    );
  }

  /** Every decoder that can read the text, with what it makes of it. */
  private listWays(el: HTMLElement, find: HTMLInputElement, node: SessionNode, text: string, turn: number): void {
    const decoders = this.host.decoders();
    const list = h("div", { class: "ways__list" });
    const cannot: string[] = [];
    const rest = h("p", { class: "muted ways__rest" }, "Trying every decoder…");
    el.replaceChildren(list, rest);
    const filter = () => {
      const q = find.value.trim().toLowerCase();
      for (const row of list.children as HTMLCollectionOf<HTMLElement>) row.hidden = !(row.dataset.name ?? "").includes(q);
    };
    find.addEventListener("input", filter);
    if (!decoders.length) {
      rest.textContent = "The decoders are still loading.";
      return;
    }
    this.host.bench.tryAll(text, decoders, this.host.options(), (decoder, made, last) => {
      if (turn !== this.shown) return;
      if (made.length === 0) cannot.push(decoderName(decoder));
      else {
        const row = this.way(node, decoder, made);
        // Plaintext first
        if (made.some((m) => m.checker)) list.prepend(row);
        else list.append(row);
        filter();
      }
      if (last) {
        rest.replaceWith(
          cannot.length
            ? h("details", { class: "muted ways__rest" }, h("summary", {}, `${plural(cannot.length, "decoder")} can’t read this text`), h("p", {}, cannot.join(", ")))
            : "",
        );
      }
    });
  }

  private way(node: SessionNode, decoder: string, made: Decoding[]): HTMLElement {
    const name = decoderName(decoder);
    const button = (title: string, m: Decoding) =>
      h(
        "button",
        { type: "button", class: "way", onclick: () => this.host.decodeAs(node, decoder, m) },
        h("span", { class: "way__name" }, title, m.checker ? h("span", { class: "badge badge--success" }, "✓ Answer") : null),
        h("span", { class: "way__text" }, printable(preview(m.text, 80))),
      );
    const label = (m: Decoding) => (m.key ? `key ${preview(m.key, 30)}` : "");
    const first = made[0] as Decoding;
    const row =
      made.length === 1
        ? h("div", {}, button([name, label(first)].filter(Boolean).join(", "), first))
        : h(
            "details",
            {},
            h("summary", { class: "way" }, h("span", { class: "way__name" }, name), h("span", { class: "way__text" }, `${plural(made.length, "possible text")}`)),
            h("div", { class: "way__texts" }, ...made.slice(0, MAX_TEXTS).map((m, i) => button(label(m) || `Text ${i + 1}`, m))),
          );
    row.dataset.name = `${name} ${decoder}`.toLowerCase();
    return row;
  }
}
