// The details dialog: everything known about one box, and buttons that copy or share it. What
// it says is worked out in lib/details.ts.

import { describe, type Detail, type Fact, type Known, type Section, sections, toJson, toMarkdown } from "../lib/details";
import { safeHref } from "../lib/markup";
import { decoderName } from "../lib/names";
import type { Identified } from "../lib/protocol";
import type { SessionNode, Tree } from "../lib/session";
import { copyButton, h, icon } from "../shell/dom";
import { whereIs } from "./panel";

export interface DetailsHost {
  /** What the page knows about a box without asking an engine. */
  known(tree: Tree, node: SessionNode): Omit<Known, "tree" | "node" | "text" | "before" | "found">;
  /** The whole of a node's text, or null if it can't be made again. */
  whole(tree: Tree, node: SessionNode): Promise<string | null>;
  identify(text: string): Promise<Identified | null>;
  /** New buttons that save and copy the steps as a picture. */
  picture(): HTMLElement[];
  /** A new Share… button. */
  share(): HTMLElement;
  closed(): void;
}

/** A value longer than this gets a box that scrolls. */
const LONG = 200;

export class DetailsDialog {
  /** Counts the times something else was shown, so late answers can tell. */
  private shown = 0;
  private opener: HTMLElement | null = null;

  constructor(
    private readonly el: HTMLDialogElement,
    private readonly host: DetailsHost,
  ) {
    // Escape closes it too: the browser does that, and then says so here
    el.addEventListener("close", () => this.closed());
  }

  /** Opens it for `node`. Closing it puts the focus back on `opener`. */
  async show(tree: Tree, node: SessionNode, opener: HTMLElement): Promise<void> {
    const turn = ++this.shown;
    this.opener = opener;
    const known = { ...this.host.known(tree, node), tree, node };
    let detail = describe({ ...known, text: null, before: null, found: undefined });
    const body = h("div", { class: "details__body", "aria-busy": "true" }, ...content(detail));
    // They copy all of it, so they wait until all of it is known
    const copies = [
      copyButton("Copy Details", () => toMarkdown(detail), { spoken: "Details copied", icon: "details" }),
      copyButton("Copy JSON", () => toJson(detail), { spoken: "JSON copied", icon: "json" }),
      copyButton("Copy Text", () => detail.text.value, { spoken: "Text copied" }),
    ];
    for (const b of copies) b.disabled = true;
    const title = h("h2", { id: "details-title", tabindex: -1 }, `Details: ${node.decoder === null ? "Input" : decoderName(node.decoder)}`);
    this.el.replaceChildren(
      h(
        "div",
        { class: "details__head" },
        title,
        h("button", { type: "button", class: "icon-button", "aria-label": "Close", "data-tip": "Close", "data-tip-at": "left", "aria-keyshortcuts": "Escape", onclick: () => this.el.close() }, icon("x")),
      ),
      h("p", { class: "muted", id: "details-where" }, whereIs(tree, node)),
      h("div", { class: "details__actions" }, ...copies, ...this.host.picture(), this.host.share()),
      body,
      // What announce() says while the dialog is open: the page behind it can't be heard
      h("p", { class: "visually-hidden", role: "status" }),
    );
    this.el.showModal();
    title.focus();

    const parent = node.parent === null ? undefined : tree.get(node.parent);
    const [text, before] = await Promise.all([this.host.whole(tree, node), parent ? this.host.whole(tree, parent) : null]);
    const found = text === null ? null : await this.host.identify(text);
    if (turn !== this.shown) return;
    detail = describe({ ...known, text, before, found });
    body.replaceChildren(...content(detail));
    body.setAttribute("aria-busy", "false");
    for (const b of copies) b.disabled = false;
  }

  private closed(): void {
    this.shown++;
    this.el.replaceChildren();
    // The answer may have been drawn again meanwhile, with a new button
    const back = this.opener?.isConnected ? this.opener : document.getElementById(this.opener?.id ?? "");
    this.opener = null;
    this.host.closed();
    back?.focus({ preventScroll: true });
  }
}

const content = (d: Detail): HTMLElement[] => [
  ...sections(d).map(section),
  h("section", {}, h("h3", {}, "Raw Data"), h("pre", { class: "sample details__raw", tabindex: 0, role: "group", "aria-label": "Raw data" }, toJson(d))),
];

function section(s: Section): HTMLElement {
  return h(
    "section",
    {},
    h("h3", {}, s.title),
    ...s.blocks.map((b) => {
      if (b.kind === "note") return h("p", {}, b.text);
      if (b.kind === "facts") return factList(b.facts);
      const box = sample(b.text, b.label);
      return b.label === "Text" ? box : h("div", {}, h("h4", {}, b.label), box);
    }),
    ...(s.parts ?? []).map((p) => h("div", {}, h("h4", {}, p.title), factList(p.facts))),
  );
}

/** A box for a text, which scrolls if it's long. */
const sample = (text: string, label: string): HTMLElement => h("div", { class: "sample", tabindex: 0, role: "group", "aria-label": label }, text);

function factList(facts: readonly Fact[]): HTMLElement {
  return h(
    "dl",
    { class: "facts" },
    ...facts.flatMap(({ label, value, code, link }) => [
      h("dt", {}, `${label}:`),
      ...[value].flat().map((v) => {
        const href = link ? safeHref(v) : null;
        if (href) return h("dd", {}, h("a", { href, target: "_blank", rel: "noopener noreferrer" }, v));
        return h("dd", {}, !code ? v : v.length > LONG || v.includes("\n") ? sample(v, label) : h("code", {}, v));
      }),
    ]),
  );
}
