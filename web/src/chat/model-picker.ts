// The model's name at the top of the chat, and the list it opens: the service's models, how long
// they think, and the way to the connection's settings.

import type { Connection } from "../ai/connection";
import type { Effort } from "../ai/settings";
import { byId, h, icon } from "../shell/dom";
import { place } from "../shell/menu";

/** Models in the list at once: OpenRouter has over 300. */
const MAX_SHOWN = 60;

/** `anthropic/claude-x` without who made it. */
const short = (model: string): string => model.slice(model.lastIndexOf("/") + 1) || model;

/** The models a search finds: those that have all its words. */
export function matching(models: readonly string[], find: string): string[] {
  const words = find.toLowerCase().split(/\s+/).filter(Boolean);
  return models.filter((m) => words.every((w) => m.toLowerCase().includes(w)));
}

export class ModelPicker {
  private readonly button = byId<HTMLButtonElement>("model-button");
  private readonly box = byId("picker");
  private readonly find = byId<HTMLInputElement>("model-find");
  private readonly list = byId("model-list");
  private readonly effort = byId<HTMLSelectElement>("quick-effort");
  private models: string[] = [];
  private shown: string[] = [];
  private chosen = 0;
  private pressedOpen = false;

  constructor(
    private readonly connection: Connection,
    private readonly onChosen: () => void,
  ) {
    const { button, box, find, effort } = this;
    button.addEventListener("pointerdown", () => void (this.pressedOpen = box.matches(":popover-open")));
    button.addEventListener("click", (e) => {
      // The press that closed it
      if (e.detail > 0 && this.pressedOpen) return void (this.pressedOpen = false);
      if (connection.missing().length) connection.ready();
      else void this.open();
    });
    box.addEventListener("toggle", (e) => button.setAttribute("aria-expanded", String((e as ToggleEvent).newState === "open")));
    find.addEventListener("input", () => this.draw());
    find.addEventListener("keydown", (e) => {
      const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
      if (step && this.shown.length) this.choose((this.chosen + step + this.shown.length) % this.shown.length);
      const model = this.shown[this.chosen];
      if (e.key === "Enter" && !e.isComposing && model) this.use(model);
      if (step || e.key === "Enter") e.preventDefault();
    });
    effort.addEventListener("change", () => connection.choose({ effort: effort.value as Effort }));
    byId("open-connection").addEventListener("click", () => {
      box.hidePopover();
      connection.goTo("model");
    });
  }

  /** Shows which model is asked. Without one, the full "Set Up Connection" is the button over the box. */
  sync(): void {
    const { model } = this.connection.settings;
    const ready = !this.connection.missing().length;
    byId("model-name").textContent = ready ? short(model) : "Connection";
    this.button.setAttribute("aria-label", ready ? `Model: ${model}` : "Connection: not set up");
    this.button.setAttribute("aria-haspopup", "dialog");
  }

  private async open(): Promise<void> {
    const { connection, box, find } = this;
    find.value = "";
    this.effort.value = connection.settings.effort;
    box.showPopover();
    this.draw("Asking for the models…");
    place(box, this.button);
    find.focus();
    this.models = await connection.models();
    if (!box.matches(":popover-open")) return;
    this.draw(this.models.length ? "" : `${connection.host} doesn’t list its models. Type a name, and press Enter.`);
    place(box, this.button);
  }

  private draw(note = ""): void {
    const { model: now } = this.connection.settings;
    const typed = this.find.value.trim();
    const all = this.models.includes(now) || !now ? this.models : [now, ...this.models];
    // The one in use is first
    const found = matching([...all].sort((a, b) => Number(b === now) - Number(a === now)), typed);
    // Any name can be used: not every service lists all of its models
    this.shown = found.slice(0, MAX_SHOWN);
    if (typed && !found.includes(typed)) this.shown.push(typed);
    this.list.replaceChildren(
      ...this.shown.map((m, i) =>
        h(
          "div",
          { role: "option", id: `pick-${i}`, class: "picker__item", onmousedown: (e) => e.preventDefault(), onmousemove: () => this.choose(i, false), onclick: () => this.use(m) },
          h("span", { class: "picker__name" }, all.includes(m) ? m : `Use “${m}”`),
          m === now ? icon("check", "good") : null,
          m === now ? h("span", { class: "visually-hidden" }, "in use") : null,
        ),
      ),
    );
    const more = found.length - MAX_SHOWN;
    byId("model-note").textContent = note || (more > 0 ? `${more} more. Search to see them.` : "");
    if (this.shown.length) this.choose(0);
    else this.find.removeAttribute("aria-activedescendant");
  }

  private choose(i: number, scroll = true): void {
    this.chosen = i;
    [...this.list.children].forEach((el, n) => el.setAttribute("aria-selected", String(n === i)));
    if (scroll) this.list.children[i]?.scrollIntoView({ block: "nearest" });
    this.find.setAttribute("aria-activedescendant", `pick-${i}`);
  }

  private use(model: string): void {
    this.connection.choose({ model });
    this.box.hidePopover();
    this.onChosen();
  }
}
