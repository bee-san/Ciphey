// The list of steps, the rail that draws their branches, and the panel of the selected one: at
// the side of the list on a wide window, and in the step itself on a narrow one. A row that says
// the same as before stays as it is, so the focus and what is being read aren't lost while the
// AI goes on.

import { pairs, rule } from "../lib/how";
import { preview } from "../lib/format";
import { safeHref } from "../lib/markup";
import { decoderName } from "../lib/names";
import type { DecoderInfo } from "../lib/protocol";
import type { SessionNode } from "../lib/session";
import { byId, characterCount, h, icon, printable } from "../shell/dom";
import { findDecoder } from "./search";
import { lanes, type Step, type Steps } from "./steps";

const SVG = "http://www.w3.org/2000/svg";
/** The width of a lane, and where the first one and a row's dot are. */
const LANE = 18;
const FIRST = 14;
const DOT = 17;
/** Branches with a lane of their own. Any more share the last one, so that the rail fits a phone. */
const MAX_LANE = 5;
/** Characters of a text on its row. */
const ROW_CHARS = 300;
/** Characters of the AI's thoughts that are shown while it thinks: the last ones. */
const THOUGHT_CHARS = 240;

const wide = window.matchMedia("(min-width: 960px)");

/** A row's place in the rail. */
interface Place {
  lane: number;
  /** The row it hangs from; null for the text to decode. */
  from: number | null;
  onPath: boolean;
  answer: boolean;
}

export interface Shown {
  steps: Steps;
  /** The number of the plaintext in the tree, if there is one. */
  answer: number | null;
  /** Whether the AI is still at it. */
  running: boolean;
  /** Whether no way led anywhere, so none is marked. */
  gaveUp: boolean;
}

export class StepsView {
  private readonly list = byId("steps");
  private readonly panel = byId("panel");
  private readonly pathOnly = byId("path-only");
  private readonly side = this.panel.parentElement as HTMLElement;
  private readonly rail = document.createElementNS(SVG, "svg");
  private readonly thinking = h("p", { class: "step__why" });
  private readonly waiting = h("li", { class: "step step--waiting" }, h("span", { class: "spinner", "aria-hidden": "true" }), h("p", {}, "Choosing the next step…"), this.thinking);
  private rows = new Map<string, { says: string; el: HTMLElement; place: Place | null }>();
  private shown: Shown | null = null;
  private selected: number | null = null;
  private onlyPath = false;
  /** What the panel is about, to leave it alone while that stays the same. */
  private panelSays = "";
  private panelOf: Steps | null = null;

  constructor(private readonly decoders: () => readonly DecoderInfo[]) {
    this.rail.setAttribute("class", "steps__rail");
    this.rail.setAttribute("aria-hidden", "true");
    this.list.addEventListener("click", (e) => {
      const target = e.target as Element;
      const row = target.closest<HTMLElement>("[data-step]");
      // A drag over a text selects it
      if (!row || target.closest(".ai__panel") || getSelection()?.isCollapsed === false) return;
      const n = Number(row.dataset.step);
      this.selected = !wide.matches && this.selected === n ? null : n;
      this.draw();
    });
    this.pathOnly.addEventListener("click", () => {
      this.onlyPath = !this.onlyPath;
      this.draw();
    });
    wide.addEventListener("change", () => this.draw());
    new ResizeObserver(() => this.drawRail()).observe(this.list);
  }

  show(shown: Shown): void {
    if (shown.steps !== this.shown?.steps) {
      this.selected = null;
      this.onlyPath = false;
      this.rows.clear();
      this.think("");
    }
    this.shown = shown;
    this.follow(() => this.draw());
  }

  /** Whether the end of the list is on the screen: then the page scrolls along with a run. */
  get endInView(): boolean {
    return this.list.getBoundingClientRect().bottom <= window.innerHeight;
  }

  private follow(change: () => void): void {
    const follows = this.shown?.running && this.endInView;
    change();
    if (follows && !this.endInView) window.scrollBy(0, this.list.getBoundingClientRect().bottom - window.innerHeight);
  }

  /** The end of what the model has thought so far, until its next step replaces it. */
  think(thoughts: string): void {
    const text = thoughts.trim().replace(/\s+/g, " ");
    const end = Array.from(text).slice(-THOUGHT_CHARS).join("");
    this.follow(() => {
      this.thinking.textContent = end && `“${end === text ? "" : "…"}${end}…”`;
      this.thinking.hidden = !end;
    });
  }

  // --- The rows ---------------------------------------------------------------------------------

  private draw(): void {
    const { shown } = this;
    if (!shown) return;
    const { steps, answer, running, gaveUp } = shown;
    const numbered = steps.numbered;
    const last = numbered.length;
    const answered = answer === null ? null : steps.maker(answer);
    const path = steps.pathTo(gaveUp ? 0 : (answered ?? last));
    const lane = lanes(numbered, path).map((l) => Math.min(l, MAX_LANE));
    // Beside the list the panel follows the AI; in the list it opens when a step is pressed
    const current = this.selected ?? (wide.matches ? (answered ?? last) : null);

    const rows = new Map<string, { says: string; el: HTMLElement; place: Place | null }>();
    const put = (id: string, model: RowModel, place: Place | null) => {
      const says = JSON.stringify(model);
      const old = this.rows.get(id);
      const kept = old?.says === says;
      const row = kept ? { ...old, place } : { says, place, el: drawRow(model) };
      if (old && !kept) this.replace(old.el, row.el);
      rows.set(id, row);
    };

    const { tree } = steps.search;
    const input = tree.get(0) as SessionNode;
    put(
      "0",
      {
        n: 0,
        title: "Text",
        from: null,
        why: "",
        note: null,
        text: oneLine(input),
        mark: answered === 0 ? "answer" : steps.wrong.has(0) ? "wrong" : null,
        aside: characterCount(input.text),
        off: false,
        shown: current === 0,
        busy: false,
      },
      { lane: 0, from: null, onPath: true, answer: answered === 0 },
    );
    steps.list.forEach((step, i) => {
      const { n } = step;
      const onPath = n !== null && path.includes(n);
      if (this.onlyPath && !onPath) return;
      const next = onPath ? this.nextText(steps, path, n, answer) : null;
      const isAnswer = n !== null && n === answered;
      const { note, text } = steps.outcome(step, next, isAnswer);
      const off = n !== null && !onPath;
      const accepted = step.of === 1 && steps.search.factsOf(step.made?.[0] as number)?.accepted;
      const wrong = Boolean(step.made?.some((id) => steps.wrong.has(id) && steps.maker(id) === n));
      put(
        n === null ? `read ${i}` : String(n),
        {
          n,
          title: steps.title(step),
          from: steps.strayed(step) ? `from ${steps.place(step)}` : null,
          why: step.action.why,
          note,
          text: text && oneLine(text),
          mark: isAnswer ? "answer" : wrong ? "wrong" : null,
          aside: accepted ? `✓ ${accepted}` : off && step.made ? "dead end" : "",
          off,
          shown: n !== null && n === current,
          busy: step.made === null,
        },
        n === null ? null : { lane: lane[n] as number, from: step.from, onPath, answer: isAnswer },
      );
    });
    this.rows = rows;

    this.list.style.setProperty("--lanes", String(Math.max(...[...rows.values()].map((r) => r.place?.lane ?? 0)) + 1));
    this.arrange([this.rail, ...[...rows.values()].map((r) => r.el), ...(running && !steps.current ? [this.waiting] : [])]);
    this.pathOnly.replaceChildren(icon(this.onlyPath ? "tree" : "filter"), this.onlyPath ? "Show All Steps" : "Show Path Only");
    this.pathOnly.hidden = path.length === last + 1;
    this.drawPanel(steps, current);
    this.drawRail();
  }

  /** The text of a step that the way goes on with: the next step's, or the plaintext. */
  private nextText(steps: Steps, path: readonly number[], n: number, answer: number | null): number | null {
    const next = path[path.indexOf(n) + 1];
    return next === undefined ? (answer !== null && steps.maker(answer) === n ? answer : null) : (steps.numbered[next - 1]?.action.text ?? null);
  }

  /** Puts `el` in the place of `old`, with the panel and the focus if it had them. */
  private replace(old: HTMLElement, el: HTMLElement): void {
    const focused = document.activeElement?.classList.contains("step__name") && old.contains(document.activeElement);
    if (old.contains(this.panel)) el.append(this.panel);
    old.replaceWith(el);
    if (focused) el.querySelector<HTMLElement>(".step__name")?.focus({ preventScroll: true });
  }

  /** Makes `wanted` the list's children, without moving the ones that are in place. */
  private arrange(wanted: readonly Element[]): void {
    // A row that goes must not take the panel with it
    const inRow = this.panel.closest("li");
    if (inRow && !wanted.includes(inRow)) this.side.append(this.panel);
    let at = this.list.firstElementChild;
    for (const el of wanted) {
      if (at === el) at = at.nextElementSibling;
      else this.list.insertBefore(el, at);
    }
    while (at) {
      const next = at.nextElementSibling;
      at.remove();
      at = next;
    }
  }

  private drawRail(): void {
    const at = new Map<number, Place & { x: number; y: number }>();
    for (const [id, { el, place }] of this.rows) if (place) at.set(Number(id), { ...place, x: FIRST + LANE * place.lane, y: el.offsetTop + DOT });
    const lines = { off: "", on: "" };
    const dots: SVGElement[] = [];
    for (const { x, y, from: parent, onPath, answer } of at.values()) {
      const from = parent === null ? undefined : at.get(parent);
      if (from) lines[onPath ? "on" : "off"] += from.x === x ? `M${x} ${from.y}V${y}` : `M${from.x} ${from.y}H${x - 6}Q${x} ${from.y} ${x} ${from.y + 6}V${y}`;
      dots.push(svg("circle", { class: `steps__dot${answer ? " steps__dot--answer" : onPath ? " steps__dot--path" : ""}`, cx: x, cy: y, r: 4.5 }));
    }
    this.rail.replaceChildren(svg("path", { class: "steps__line", d: lines.off }), svg("path", { class: "steps__line steps__line--path", d: lines.on }), ...dots);
  }

  // --- The panel --------------------------------------------------------------------------------

  private drawPanel(steps: Steps, n: number | null): void {
    const step = n ? steps.numbered[n - 1] : undefined;
    this.panel.hidden = n === null;
    if (n === null) return;
    const home = wide.matches ? this.side : this.rows.get(String(n))?.el;
    if (home && this.panel.parentElement !== home) home.append(this.panel);
    const says = JSON.stringify([n, step, this.decoders().length]);
    if (says === this.panelSays && steps === this.panelOf) return;
    this.panelSays = says;
    this.panelOf = steps;
    this.panel.replaceChildren(...(step ? this.about(steps, step) : aboutInput(steps)));
  }

  private about(steps: Steps, step: Step): HTMLElement[] {
    const { tree } = steps.search;
    const before = tree.get(step.action.text);
    const { note } = steps.outcome(step, null, false);
    const made = (step.made ?? []).flatMap((id) => tree.get(id) ?? []);
    const only = step.of === 1 ? made[0] : undefined;
    return [
      h("div", {}, h("h2", { id: "panel-title" }, steps.title(step)), h("p", { class: "muted" }, `Step ${step.n}, from ${steps.place(step)}`)),
      ...(before ? [sample("Before", before)] : []),
      ...(only ? [sample("After", only)] : []),
      ...(step.of > 1 ? [several(steps, step, made)] : []),
      ...(note && step.of < 2 ? [h("p", {}, note)] : []),
      ...(step.action.tool === "run_decoder" ? this.how(step.action, before, only) : []),
      ...(only ? [checks(steps, only.id)] : []),
    ];
  }

  /** The rule, the first pieces matched up, and where to read more, as on the home page. */
  private how({ decoder, key }: Extract<Step["action"], { tool: "run_decoder" }>, before: SessionNode | undefined, after: SessionNode | undefined): HTMLElement[] {
    const info = findDecoder(decoder, this.decoders());
    if (!info) return [];
    const link = safeHref(info.link);
    const matched = before && after ? pairs(info.name, before.text, after.text) : [];
    return [
      h(
        "div",
        { class: "how" },
        h("h3", {}, "How It’s Decoded"),
        h("p", {}, rule(info.name, after?.key ?? key, key !== null) ?? info.description),
        matched.length ? h("div", { class: "pairs" }, ...matched.map((p) => h("div", {}, h("span", {}, p.from), h("span", { class: "muted", "aria-label": "becomes" }, "→"), h("span", {}, p.to)))) : null,
        link ? h("a", { href: link, target: "_blank", rel: "noopener noreferrer" }, `Read more about ${decoderName(info.name)}`) : null,
      ),
    ];
  }
}

interface RowModel {
  n: number | null;
  title: string;
  from: string | null;
  why: string;
  note: string | null;
  text: string | null;
  mark: "answer" | "wrong" | null;
  aside: string;
  off: boolean;
  shown: boolean;
  busy: boolean;
}

/** One author to a line: what was done, in the site's words; why, in the AI's, in quotation marks; and what a decoder made, in the fixed-width font. */
function drawRow({ n, title, from, why, note, text, mark, aside, off, shown, busy }: RowModel): HTMLElement {
  const name = n ? `${n}. ${title}` : title;
  const state = [off && "off", mark === "answer" && "answer", shown && "shown", n === null && "read"].filter(Boolean).map((s) => ` step--${s}`);
  const good = mark === "answer" || aside.startsWith("✓");
  const says = mark === "answer" ? "✓ Answer" : mark === "wrong" ? "not the plaintext" : aside;
  return h(
    "li",
    { class: `step${state.join("")}`, "data-step": n },
    h(
      "div",
      { class: "step__head" },
      n === null ? h("span", { class: "step__name" }, name) : h("button", { type: "button", class: "step__name", "aria-pressed": String(shown) }, name),
      from ? h("span", { class: "step__from" }, from) : null,
      says ? h("span", { class: `step__mark${good ? " step__mark--good" : ""}` }, says) : null,
    ),
    why ? h("p", { class: "step__why" }, `“${why}”`) : null,
    note ? h("p", { class: "step__none" }, note) : null,
    text ? h("p", { class: "step__text" }, text) : null,
    busy ? h("p", { class: "step__busy" }, h("span", { class: "spinner", "aria-hidden": "true" }), "Decoding…") : null,
  );
}

const oneLine = (node: SessionNode): string => printable(preview(node.text, ROW_CHARS));

function svg(tag: string, attrs: Record<string, string | number>): SVGElement {
  const el = document.createElementNS(SVG, tag);
  for (const [name, value] of Object.entries(attrs)) el.setAttribute(name, String(value));
  return el;
}

function sample(title: string, node: SessionNode): HTMLElement {
  return h("div", {}, h("h3", {}, `${title} (${node.length.toLocaleString("en")} ${node.length === 1 ? "character" : "characters"})`), h("div", { class: "sample", tabindex: 0, role: "group", "aria-label": title }, node.text));
}

function aboutInput(steps: Steps): HTMLElement[] {
  return [h("div", {}, h("h2", { id: "panel-title" }, "Text"), h("p", { class: "muted" }, "The original text")), sample("Text", steps.search.tree.get(0) as SessionNode)];
}

/** The texts of a step that made several, with what tells them apart. */
function several(steps: Steps, step: Step, made: readonly SessionNode[]): HTMLElement {
  const title = made.length < step.of ? `After (${made.length} of ${step.of.toLocaleString("en")} texts)` : `After (${made.length} texts)`;
  const item = (node: SessionNode, i: number) => {
    const { accepted } = steps.search.factsOf(node.id) ?? {};
    return h("li", {}, h("span", { class: "muted" }, steps.label(step, node.id) || `text ${i + 1}`, accepted ? h("strong", {}, ` ✓ ${accepted}`) : null), h("code", {}, oneLine(node)));
  };
  return h("div", {}, h("h3", {}, title), h("ul", { class: "texts", tabindex: 0, "aria-label": "Texts" }, ...made.map((node, i) => item(node, i))));
}

function checks(steps: Steps, id: number): HTMLElement {
  const { checker, language } = steps.checked(id);
  return h("dl", { class: "facts" }, h("dt", {}, "Checker:"), h("dd", {}, checker), h("dt", {}, "Language:"), h("dd", {}, language));
}
