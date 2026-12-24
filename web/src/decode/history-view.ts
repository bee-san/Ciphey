// The sidebar's list of earlier texts, and keeping it in this browser.

import { preview } from "../lib/format";
import { capped, groupByDay, HISTORY_KEY, parseHistory, type Session, summary, trimmed } from "../lib/session";
import { forget, load, save } from "../lib/store";
import { byId, h, icon, notify, printable } from "../shell/dom";

const time = new Intl.DateTimeFormat(undefined, { hour: "numeric", minute: "2-digit" });
const date = new Intl.DateTimeFormat(undefined, { day: "numeric", month: "short" });

export class HistoryView {
  private sessions: Session[] = parseHistory(load(HISTORY_KEY));
  private current: string | null = null;
  private readonly query = byId<HTMLInputElement>("find");

  constructor(
    private readonly onOpen: (s: Session) => void,
    private readonly onRemoved: (id: string) => void,
  ) {
    this.query.addEventListener("input", () => this.draw());
    // Another tab changed it. The session shown here stays this tab's own, as it may be growing
    window.addEventListener("storage", (e) => {
      if (e.key !== HISTORY_KEY && e.key !== null) return;
      const mine = new Map(this.sessions.map((s) => [s.id, s]));
      this.sessions = parseHistory(load(HISTORY_KEY)).map((s) => (s.id === this.current ? (mine.get(s.id) ?? s) : s));
      this.draw();
    });
    this.draw();
  }

  get size(): number {
    return this.sessions.length;
  }

  find(id: string): Session | undefined {
    return this.sessions.find((s) => s.id === id);
  }

  add(s: Session): void {
    this.sessions.unshift(s);
    this.save();
  }

  /** Marks the session shown in the page. */
  mark(id: string | null): void {
    this.current = id;
    this.draw();
  }

  /** Empties the history, and returns what puts it back. */
  clear(): () => void {
    const was = this.sessions;
    this.sessions = [];
    forget(HISTORY_KEY);
    this.draw();
    return () => {
      const ids = new Set(this.sessions.map((s) => s.id));
      this.sessions = [...this.sessions, ...was.filter((s) => !ids.has(s.id))];
      this.save();
    };
  }

  /** Saves the list, without the oldest texts if the browser has no room for all of them. */
  save(): void {
    this.sessions = capped(this.sessions);
    let kept = this.sessions.map(trimmed);
    while (kept.length && !save(HISTORY_KEY, kept)) kept = kept.slice(0, Math.floor(kept.length / 2));
    if (!kept.length) forget(HISTORY_KEY);
    this.draw();
  }

  private draw(): void {
    // The first visit's introduction goes once there is a history
    document.documentElement.classList.toggle("has-history", this.sessions.length > 0);
    byId("history-find").hidden = this.sessions.length === 0;
    if (this.sessions.length === 0) this.query.value = "";
    const now = new Date();
    const groups = groupByDay(this.sessions, now, this.query.value);
    byId("history-list").replaceChildren(
      ...groups.map((g) =>
        h("section", { "aria-label": g.label }, h("h2", {}, g.label), h("ul", {}, ...g.sessions.map((s) => this.row(s, g.label === "Earlier" ? date : time)))),
      ),
    );
    if (!groups.length && this.sessions.length) byId("history-list").append(h("p", { class: "muted" }, "No matches."));
  }

  private row(s: Session, when: Intl.DateTimeFormat): HTMLElement {
    const { title, detail } = summary(s);
    const name = printable(preview(title, 80));
    const at = new Date(s.at);
    return h(
      "li",
      { class: "history__item" },
      h(
        "button",
        { type: "button", class: "history__open", "aria-current": s.id === this.current ? "true" : null, onclick: () => this.onOpen(s) },
        h("span", { class: "history__title" }, name),
        h("span", { class: "history__meta" }, h("span", {}, detail), h("time", { datetime: at.toISOString(), title: at.toLocaleString() }, when.format(at))),
      ),
      h(
        "button",
        {
          type: "button",
          class: "icon-button history__remove",
          "aria-label": `Remove ${name} from the history`,
          "data-tip": "Remove",
          "data-tip-at": "left",
          onclick: () => {
            const at = this.sessions.indexOf(s);
            this.sessions = this.sessions.filter((x) => x !== s);
            this.save();
            this.onRemoved(s.id);
            byId("new").focus();
            notify("Removed from the history.", () => {
              if (this.sessions.includes(s)) return;
              this.sessions.splice(Math.min(at, this.sessions.length), 0, s);
              this.save();
            });
          },
        },
        icon("x", "danger"),
      ),
    );
  }
}
