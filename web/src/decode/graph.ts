// Draws a session's tree as boxes joined by lines, in a pane that scrolls, drags and zooms. A
// narrow window has no room for that, so there the same boxes are a list, from top to bottom.
// Boxes are kept from one drawing to the next, so a search can redraw it many times a second.

import { count, preview } from "../lib/format";
import { BOX, type Box, edges, layout, type Layout, nodeKey } from "../lib/layout";
import { decoderName } from "../lib/names";
import type { SessionNode, Tree } from "../lib/session";
import { type Row, stepList } from "../lib/step-list";
import { drawToggle, h, printable } from "../shell/dom";

const FIRST_CAP = 60;
const MORE = 100;
const PAD = 18;
const MIN_ZOOM = 0.2;
const MAX_ZOOM = 2;
/** Below this the boxes only show names, larger. */
const FAR = 0.6;

const SVG = "http://www.w3.org/2000/svg";

/** Not even three boxes fit beside each other: the steps are a list. */
const narrow = window.matchMedia("(max-width: 640px)");

export interface GraphControls {
  pathOnly: HTMLButtonElement;
  /** The buttons below, which the list has no use for. */
  zoom: HTMLElement;
  zoomIn: HTMLButtonElement;
  zoomOut: HTMLButtonElement;
  zoomReset: HTMLButtonElement;
  zoomFit: HTMLButtonElement;
  hint: HTMLElement;
}

export class Graph {
  private tree: Tree | null = null;
  private drawn: Layout = { boxes: [], width: 0, height: 0, left: 0 };
  private readonly buttons = new Map<string, HTMLButtonElement>();
  private readonly open = new Set<string>();
  private cap = FIRST_CAP;
  private zoom = 1;
  /** Whether only the way to a plaintext is drawn; null until the reader says so. */
  private pathOnly: boolean | null = null;
  private selected: number | null = null;
  /** The box Tab goes to; the arrow keys move it. */
  private current = nodeKey(0);
  private queued = false;

  private readonly sizer = h("div", { class: "graph__sizer" });
  private readonly canvas = h("div", { class: "graph__canvas" });
  private readonly svg = document.createElementNS(SVG, "svg");
  private readonly otherLines = document.createElementNS(SVG, "path");
  private readonly pathLines = document.createElementNS(SVG, "path");

  // The list (Safari doesn't take one without markers for a list, unless it's told)
  private readonly path = h("ol", { role: "list" });
  private readonly othersTitle = h("h3", {}, "Other Texts Tried");
  private readonly others = h("ul", { role: "list" });
  /** Its boxes, from top to bottom. */
  private listed: Box[] = [];

  constructor(
    private readonly pane: HTMLElement,
    private readonly controls: GraphControls,
    private readonly onSelect: (id: number) => void,
  ) {
    this.svg.setAttribute("aria-hidden", "true");
    this.otherLines.setAttribute("class", "graph__line");
    this.pathLines.setAttribute("class", "graph__line graph__line--path");
    this.svg.append(this.otherLines, this.pathLines);
    this.canvas.append(this.svg);
    this.sizer.append(this.canvas);
    pane.append(this.sizer, this.path, this.othersTitle, this.others);

    controls.zoomIn.addEventListener("click", () => this.zoomTo(this.zoom * 1.25));
    controls.zoomOut.addEventListener("click", () => this.zoomTo(this.zoom / 1.25));
    controls.zoomReset.addEventListener("click", () => this.zoomTo(1));
    controls.zoomFit.addEventListener("click", () => this.fit());
    controls.pathOnly.addEventListener("click", () => {
      this.pathOnly = !this.onlyPath();
      this.draw();
    });
    // Ctrl or Cmd with the wheel, which is also how browsers report a trackpad pinch
    pane.addEventListener(
      "wheel",
      (e) => {
        // Over the list it's the browser's own zoom
        if ((!e.ctrlKey && !e.metaKey) || narrow.matches) return;
        e.preventDefault();
        const at = pane.getBoundingClientRect();
        this.zoomTo(this.zoom * Math.exp(-Math.max(-60, Math.min(60, e.deltaY)) * 0.006), e.clientX - at.left, e.clientY - at.top);
      },
      { passive: false },
    );
    pane.addEventListener("pointerdown", (e) => this.drag(e));
    pane.addEventListener("keydown", (e) => this.move(e));
    this.showZoom();
    narrow.addEventListener("change", () => {
      const focused = pane.contains(document.activeElement);
      this.arrange();
      this.draw();
      if (focused) this.buttons.get(this.current)?.focus();
    });
    this.arrange();
  }

  /** Makes the pane ready for the tree or for the list, whose boxes are then drawn from new. */
  private arrange(): void {
    this.clear();
    const list = narrow.matches;
    this.pane.className = list ? "step-list" : "graph";
    this.controls.zoom.hidden = list;
    this.sizer.hidden = list;
    this.path.hidden = !list;
    this.others.hidden = this.othersTitle.hidden = true;
  }

  private clear(): void {
    for (const b of this.buttons.values()) (b.closest("li") ?? b).remove();
    this.buttons.clear();
  }

  /** The list starts with the way to a plaintext alone, once there is one: the rest is a long scroll. */
  private onlyPath(): boolean {
    return this.pathOnly ?? (narrow.matches && this.tree !== null && this.tree.session.nodes.some((n) => n.onPath && n.parent !== null));
  }

  /** Shows another session's tree, from its start. */
  show(tree: Tree): void {
    this.tree = tree;
    this.cap = FIRST_CAP;
    this.open.clear();
    this.selected = null;
    this.current = nodeKey(0);
    this.clear();
    this.draw();
    this.pane.scrollTo(0, 0);
  }

  select(id: number | null): void {
    this.selected = id;
    if (id !== null) this.current = nodeKey(id);
    this.draw();
  }

  /** Draws the tree's changes at the next frame. */
  refresh(): void {
    if (this.queued) return;
    this.queued = true;
    requestAnimationFrame(() => {
      this.queued = false;
      this.draw();
    });
  }

  /** Scrolls the pane so that box `id` is in it. */
  reveal(id: number): void {
    const b = this.drawn.boxes.find((x) => x.key === nodeKey(id));
    if (!b || narrow.matches) return;
    const { clientWidth, clientHeight, scrollLeft, scrollTop } = this.pane;
    const fit = (at: number, size: number, scroll: number, room: number) =>
      at < scroll ? at - PAD : at + size + 2 * PAD > scroll + room ? at + size + 2 * PAD - room : scroll;
    this.pane.scrollTo(fit(b.x * this.zoom, BOX.width * this.zoom, scrollLeft, clientWidth), fit(b.y * this.zoom, BOX.height * this.zoom, scrollTop, clientHeight));
  }

  focus(id: number): void {
    this.buttons.get(nodeKey(id))?.focus();
  }

  private draw(): void {
    if (!this.tree) return;
    const pathOnly = this.onlyPath();
    const l = layout(this.tree, 0, { cap: this.cap, pathOnly, open: this.open });
    this.drawn = l;
    drawToggle(this.controls.pathOnly, "Show Path Only", "filter", pathOnly);
    this.hint(l);
    const keep = new Set(l.boxes.map((b) => b.key));
    let lostFocus = false;
    for (const [key, button] of this.buttons) {
      if (keep.has(key)) continue;
      lostFocus ||= button === document.activeElement;
      (button.closest("li") ?? button).remove();
      this.buttons.delete(key);
    }
    if (!keep.has(this.current)) this.current = nodeKey(0);
    if (narrow.matches) {
      // A row that moves to its place loses the focus on the way
      lostFocus ||= this.pane.contains(document.activeElement);
      const { path, others } = stepList(l.boxes);
      this.listed = [...path, ...others].map((r) => r.box);
      this.fill(this.path, path);
      this.fill(this.others, others);
      this.others.hidden = this.othersTitle.hidden = others.length === 0;
    } else {
      for (const b of l.boxes) this.box(b);
    }
    if (lostFocus) this.buttons.get(this.current)?.focus({ preventScroll: narrow.matches });
    if (narrow.matches) return;
    const lines = edges(l.boxes);
    this.otherLines.setAttribute("d", lines.other);
    this.pathLines.setAttribute("d", lines.onPath);
    this.svg.setAttribute("width", String(l.width));
    this.svg.setAttribute("height", String(l.height));
    this.resize();
  }

  /** Puts `rows` in a list, and moves only those that aren't in their place yet. */
  private fill(list: HTMLElement, rows: readonly Row[]): void {
    rows.forEach((row, i) => {
      const button = this.box(row.box, row);
      const li = button.closest("li") ?? h("li", {}, button);
      // A line joins it to the row above, which it was made from
      li.classList.toggle("is-next", row.number !== null && row.from === null);
      if (list.children[i] !== li) list.insertBefore(li, list.children[i] ?? null);
    });
  }

  private hint(l: Layout): void {
    const more = l.left && !this.onlyPath();
    this.controls.hint.replaceChildren(`Select a ${narrow.matches ? "step" : "box"} to see how it was made, or to continue from it.`);
    if (more) {
      this.controls.hint.append(
        ` ${count(l.left)} more tried.`,
        h(
          "button",
          {
            type: "button",
            class: "link-button",
            onclick: () => {
              this.cap += MORE;
              this.draw();
            },
          },
          "Show More",
        ),
      );
    }
  }

  /** Draws a box in its place in the tree, or as a row of the list, which says more. */
  private box(b: Box, row?: Row): HTMLButtonElement {
    let button = this.buttons.get(b.key);
    if (!button) {
      button = h(
        "button",
        { type: "button", class: "box" },
        row && h("span", { class: "box__number" }),
        h("span", { class: "box__head" }, h("span", { class: "box__name" }), h("span", { class: "box__tag" })),
        h("span", { class: "box__text" }),
        row && h("span", { class: "box__go", "aria-hidden": "true" }),
      );
      button.addEventListener("click", () => this.press(b.key));
      this.buttons.set(b.key, button);
      if (!row) this.canvas.append(button);
    }
    const { node, group } = b;
    const name = node ? (node.decoder === null ? "Input" : decoderName(node.decoder)) : decoderName(group?.decoder ?? "");
    const tag = node ? this.tag(node) : `×${count(group?.count ?? 0)}`;
    const text = node ? printable(preview(node.text, 60)) : "Show all";
    const say = (part: string, words: string) => setText(button?.querySelector(`.box__${part}`) as HTMLElement, words);
    say("name", name);
    say("tag", [tag, row?.from].filter(Boolean).join(", "));
    say("text", text);
    if (row) say("number", row.number === null ? "" : String(row.number));
    const answer = node !== null && this.isAnswer(node);
    button.className = `box${b.onPath ? " box--path" : ""}${answer ? " box--answer" : ""}${group ? " box--group" : ""}`;
    if (node) button.setAttribute("aria-pressed", String(node.id === this.selected));
    button.tabIndex = b.key === this.current ? 0 : -1;
    if (!row) {
      button.style.left = `${b.x}px`;
      button.style.top = `${b.y}px`;
    }
    return button;
  }

  private isAnswer(n: SessionNode): boolean {
    return n.plain !== undefined || (n.parent === null && this.tree?.session.identity?.kind === "sure");
  }

  private tag(n: SessionNode): string {
    if (n.parent === null) return this.isAnswer(n) || this.tree?.session.identity ? "✓ Identified" : "";
    if (n.weak) return "Possible";
    if (n.plain !== undefined) return "✓ Decoded";
    if (n.key) return `key ${preview(n.key, 8)}`;
    return n.byHand ? "by hand" : "";
  }

  private press(key: string): void {
    const box = this.drawn.boxes.find((b) => b.key === key);
    if (!box) return;
    this.current = key;
    if (box.node) {
      this.onSelect(box.node.id);
      return;
    }
    // Opening a group makes room for all of its texts
    this.open.add(key);
    this.cap += box.group?.count ?? 0;
    const first = this.tree?.children(Number(/^g(\d+):/.exec(key)?.[1])).find((n) => !n.onPath && n.decoder === box.group?.decoder);
    this.draw();
    if (first) this.go(nodeKey(first.id));
  }

  /** Arrow keys: left to the parent, right to the first child, up and down in the column or the list. */
  private move(e: KeyboardEvent): void {
    const at = this.drawn.boxes.find((b) => b.key === this.current);
    if (!at || e.altKey || e.ctrlKey || e.metaKey || !(e.target as Element).closest(".box")) return;
    const column = narrow.matches ? this.listed : this.drawn.boxes.filter((b) => b.x === at.x).sort((a, b) => a.y - b.y);
    const i = column.indexOf(at);
    const to = {
      ArrowLeft: () => this.drawn.boxes.find((b) => b.key === at.parent),
      ArrowRight: () => this.drawn.boxes.find((b) => b.parent === at.key),
      ArrowUp: () => column[i - 1],
      ArrowDown: () => column[i + 1],
    }[e.key];
    if (!to) return;
    e.preventDefault();
    const next = to();
    if (next) this.go(next.key);
  }

  private go(key: string): void {
    const from = this.buttons.get(this.current);
    if (from) from.tabIndex = -1;
    this.current = key;
    const button = this.buttons.get(key);
    if (!button) return;
    button.tabIndex = 0;
    button.focus();
  }

  // --- Zoom and pan --------------------------------------------------------------------------

  private resize(): void {
    this.sizer.style.width = `${this.drawn.width * this.zoom}px`;
    this.sizer.style.height = `${this.drawn.height * this.zoom}px`;
    this.canvas.style.width = `${this.drawn.width}px`;
    this.canvas.style.height = `${this.drawn.height}px`;
    this.canvas.style.transform = `scale(${this.zoom})`;
    this.pane.classList.toggle("graph--far", this.zoom < FAR);
  }

  private showZoom(): void {
    const percent = `${Math.round(this.zoom * 100)}%`;
    this.controls.zoomReset.textContent = percent;
    this.controls.zoomReset.setAttribute("aria-label", `Zoom: ${percent}. Reset Zoom`);
  }

  /** Zooms to `z`, keeping the point (`x`, `y`) of the pane where it is. */
  private zoomTo(z: number, x = this.pane.clientWidth / 2, y = this.pane.clientHeight / 2): void {
    const old = this.zoom;
    this.zoom = Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, z));
    if (this.zoom === old) return;
    const scale = this.zoom / old;
    const left = (this.pane.scrollLeft + x - PAD) * scale - x + PAD;
    const top = (this.pane.scrollTop + y - PAD) * scale - y + PAD;
    this.resize();
    this.showZoom();
    this.pane.scrollTo(left, top);
  }

  private fit(): void {
    const { width, height } = this.drawn;
    this.zoomTo(Math.min(1, (this.pane.clientWidth - 2 * PAD) / width, (this.pane.clientHeight - 2 * PAD) / height));
    this.pane.scrollTo(0, 0);
  }

  private drag(e: PointerEvent): void {
    // A finger already scrolls the pane
    if (narrow.matches || e.button !== 0 || e.pointerType === "touch" || (e.target as Element).closest("button")) return;
    // The scroll bars are the pane's own
    const box = this.pane.getBoundingClientRect();
    if (e.clientX - box.left > this.pane.clientWidth || e.clientY - box.top > this.pane.clientHeight) return;
    const x = e.clientX + this.pane.scrollLeft;
    const y = e.clientY + this.pane.scrollTop;
    this.pane.setPointerCapture(e.pointerId);
    this.pane.classList.add("is-dragging");
    const move = (m: PointerEvent) => this.pane.scrollTo(x - m.clientX, y - m.clientY);
    const end = () => {
      this.pane.removeEventListener("pointermove", move);
      this.pane.classList.remove("is-dragging");
    };
    this.pane.addEventListener("pointermove", move);
    this.pane.addEventListener("pointerup", end, { once: true });
    this.pane.addEventListener("pointercancel", end, { once: true });
  }
}

function setText(el: HTMLElement, text: string): void {
  if (el.textContent !== text) el.textContent = text;
}
