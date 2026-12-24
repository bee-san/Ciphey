// How the conversation looks: the reader's messages with the text in them set apart, and Ciphey's
// answers, each with the steps it took, a card for the plaintext, and what the model wrote.

import { explain } from "../ai/connection";
import { serviceAt } from "../ai/services";
import { drawRow } from "../ai/step-row";
import { trouble } from "../ai/words";
import { identifies } from "../decode/keys";
import { plural } from "../lib/format";
import { announce, button, copyButton, copyText, h, icon, type IconName, showBlocks } from "../shell/dom";
import { handOff, handOffSteps } from "../shell/handoff";
import { followUps } from "./commands";
import { fileChip, grow } from "./composer";
import { type Answer, type CipheyTurn, type End, errorOf, type Other, type ReaderTurn } from "./conversation";
import { parseMarkdown, spokenMarkdown } from "./markdown";
import { drawMarkdown } from "./markdown-view";
import { wordsOf } from "./message";

/** What can be pressed in a turn. */
export interface Actions {
  /** Goes on with a run that ended early. */
  again: (turn: CipheyTurn) => void;
  /** Answers the message anew. */
  regenerate: (turn: CipheyTurn) => void;
  /** Opens Connection where something is missing or wrong. */
  connect: (turn: CipheyTurn) => void;
  /** Asks a busy service again at once. */
  tryNow: () => void;
  /** Sends a message that was changed, in place of the one it was. */
  resend: (turn: ReaderTurn, message: string) => void;
  /** Removes a message with its answer. */
  remove: (turn: ReaderTurn) => void;
  ask: (message: string) => void;
}

const time = new Intl.DateTimeFormat(undefined, { hour: "numeric", minute: "2-digit" });
const full = new Intl.DateTimeFormat(undefined, { dateStyle: "long", timeStyle: "short" });

const when = (ms: number): HTMLElement | null => (ms ? h("time", { datetime: new Date(ms).toISOString(), title: full.format(ms) }, time.format(ms)) : null);

/** A button that is only an icon, in the row under a turn. `tip` says what it does in few words, since a tooltip near the edge of a phone has little room. */
const small = (label: string, tip: string, name: IconName, act: () => void, at = "start"): HTMLButtonElement =>
  h("button", { type: "button", class: "icon-button", "aria-label": label, "data-tip": tip, "data-tip-at": at, "data-does": tip.toLowerCase(), onclick: act }, icon(name));

/** One that copies, and shows that it did. */
function copies(label: string, get: () => string, at?: string): HTMLButtonElement {
  let timer = 0;
  const el = small(
    label,
    "Copy",
    "copy",
    async () => {
      const ok = await copyText(get());
      announce(ok ? "Copied" : "Couldn’t copy to the clipboard");
      el.replaceChildren(icon(ok ? "check" : "no", ok ? "good" : "danger"));
      el.dataset.tip = ok ? "Copied" : "Couldn’t copy";
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        el.replaceChildren(icon("copy"));
        el.dataset.tip = "Copy";
      }, 2000);
    },
    at,
  );
  return el;
}

export class ReaderTurnView {
  readonly el: HTMLElement;

  constructor(
    readonly turn: ReaderTurn,
    private readonly actions: Actions,
  ) {
    this.el = h("article", { class: "turn turn--reader", "aria-label": "Message" });
    this.draw();
  }

  draw(): void {
    const { turn, actions } = this;
    const { message, at, file } = turn;
    const [from, to] = at ?? [0, 0];
    const said = file && at ? this.withFile(file) : [message.slice(0, from), at ? h("code", {}, message.slice(from, to)) : null, message.slice(to)];
    this.el.replaceChildren(
      h("div", { class: "turn__message", tabindex: 0, role: "group", "aria-label": "What was asked" }, ...said),
      h(
        "div",
        { class: "turn__tools" },
        when(turn.time),
        copies("Copy Message", () => message, "end"),
        small("Edit Message", "Edit", "edit", () => this.edit(), "end"),
        small("Delete Message and Answer", "Delete", "trash", () => actions.remove(turn), "end"),
      ),
    );
  }

  /** The file is shown by its name, and opens. */
  private withFile(name: string): Array<HTMLElement | string> {
    const { message, at } = this.turn;
    const text = message.slice(...(at as [number, number]));
    const words = wordsOf(message, at);
    return [...(words ? [h("p", {}, words)] : []), h("details", { class: "turn__file" }, h("summary", {}, fileChip(name, text)), h("pre", { tabindex: 0, role: "region", "aria-label": name }, text))];
  }

  /** Puts a box with the message in its place. Sending it answers it anew, and drops what came after. */
  edit(): void {
    const { turn, actions } = this;
    const { at, file } = turn;
    const box = h("textarea", { class: "turn__edit", "aria-label": "Edit the message", spellcheck: "false", autocomplete: "off", rows: 1 });
    // A file stays as it is
    box.value = file ? wordsOf(turn.message, at) : turn.message;
    const cancel = () => {
      this.draw();
      this.el.querySelector<HTMLElement>("[data-does=edit]")?.focus();
    };
    const send = () => {
      const said = box.value.trim();
      if (!said && !file) return box.focus();
      actions.resend(turn, box.value);
    };
    box.addEventListener("input", () => grow(box));
    box.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !e.isComposing) {
        e.preventDefault();
        e.stopPropagation();
        cancel();
      } else if (identifies(e, true)) {
        e.preventDefault();
        send();
      }
    });
    const form = h(
      "form",
      { class: "turn__editor", novalidate: true },
      file && at ? fileChip(file, turn.message.slice(...at)) : null,
      box,
      h("div", { class: "actions" }, button("Cancel", "x", { onclick: cancel }), h("button", { type: "submit", class: "button button--primary" }, icon("send"), "Send")),
    );
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      send();
    });
    this.el.replaceChildren(form);
    grow(box);
    box.focus();
    box.setSelectionRange(box.value.length, box.value.length);
  }
}

/** One of Ciphey's turns. It's drawn again as its run goes on, and what says the same stays as it is. */
export class CipheyTurnView {
  private readonly rows = h("ol", { class: "steps" });
  private readonly count = h("span", { class: "disclosure__summary" });
  private readonly steps = h("details", { class: "disclosure turn__steps", open: true }, h("summary", {}, "Steps", this.count), this.rows);
  private readonly says = h("p", {}, "Reading the message…");
  private readonly tryNow: HTMLButtonElement;
  private readonly status: HTMLElement;
  private readonly thoughts = h("p", { class: "step__why turn__thoughts", hidden: true });
  private readonly card = h("div", { class: "turn__card" });
  private readonly text = h("div", { class: "md" });
  private readonly end = h("div", { class: "turn__end" });
  private readonly foot = h("div", { class: "turn__foot" });
  readonly el: HTMLElement;
  private drawn: { answer: Answer | null; end: End | null; last: boolean; said: string } = { answer: null, end: null, last: false, said: "" };

  constructor(
    readonly turn: CipheyTurn,
    private readonly actions: Actions,
  ) {
    this.tryNow = button("Try Now", "again", { hidden: true, onclick: actions.tryNow });
    this.status = h("div", { class: "turn__status" }, h("span", { class: "typing", "aria-hidden": "true" }, h("i"), h("i"), h("i")), this.says, this.tryNow);
    this.el = h("article", { class: "turn turn--ciphey", "aria-label": "Answer", tabindex: -1 }, h("h2", { class: "visually-hidden" }, "Ciphey’s Answer"), this.steps, this.card, this.text, this.status, this.thoughts, this.end, this.foot);
  }

  /** `last`: nothing was said after it, so it can still be gone on with. */
  draw(last: boolean): void {
    const { turn, drawn } = this;
    const { end, rows, answer, said } = turn;
    this.el.dataset.state = end?.kind ?? "running";
    this.el.setAttribute("aria-busy", String(end === null));
    this.status.hidden = end !== null || said !== "";
    if (answer !== drawn.answer) this.card.replaceChildren(...(answer ? [answerCard(answer)] : []));
    // The steps are the way to what is under them. Without that they're all there is
    if (answer !== drawn.answer || end !== drawn.end) this.steps.open = !(answer || (end && (said || end.kind === "error")));
    this.write();
    if (end !== drawn.end || last !== drawn.last) {
      this.end.replaceChildren(...(end ? this.ending(end, last) : []));
      this.foot.replaceChildren(...(end ? this.tools(end, last) : []));
    }
    Object.assign(drawn, { answer, end, last });
    if (end || said) this.think("");
    this.steps.hidden = !rows.length;
    this.count.textContent = plural(rows.length, "step");
    showBlocks(this.rows, rows.map((row) => drawRow(row, false)), true);
  }

  /** Shows what the model has written so far. The blocks that are finished stay as they are. */
  write(): void {
    const { said, end } = this.turn;
    this.text.hidden = !said;
    this.text.classList.toggle("md--writing", end === null);
    if (said === this.drawn.said) return;
    this.drawn.said = said;
    this.status.hidden = end !== null || said !== "";
    if (said) this.think("");
    showBlocks(this.text, drawMarkdown(said), true);
  }

  /** Where the answer on the page begins, after the steps. */
  start(): HTMLElement | null {
    return this.drawn.answer ? this.card : this.drawn.said ? this.text : null;
  }

  say(text: string, waits: boolean): void {
    if (this.says.textContent !== text) this.says.textContent = text;
    this.tryNow.hidden = !waits;
  }

  think(thoughts: string): void {
    this.thoughts.textContent = thoughts;
    this.thoughts.hidden = !thoughts;
  }

  /** What to copy of it: the plaintext, or what was written. */
  static copied({ answer, said }: CipheyTurn): string {
    return answer?.plaintext ?? said;
  }

  private ending(end: End, last: boolean): HTMLElement[] {
    const { turn, actions } = this;
    const again = (label: "Continue" | "Try Again", primary = true) =>
      last ? button(label, label === "Try Again" ? "again" : "run", { class: `button${primary ? " button--primary" : ""}`, onclick: () => actions.again(turn) }) : null;
    const others = turn.answer ? [] : othersPart("It Could Be", turn.others, "h3");
    const row = (text: string) => h("div", { class: "turn__stopped" }, h("p", {}, text), again("Continue"));
    switch (end.kind) {
      case "error":
        return [...others, errorCard(turn, end, last, actions, again)];
      case "stopped":
        return [...others, row("Stopped.")];
      case "out_of_steps":
        return [...others, row(`Stopped after ${plural(turn.asked, "request")}, the limit set under Connection.`)];
      case "said":
        return [...others, ...(end.cut ? [row("The answer reached the model’s limit, and stops here.")] : [])];
    }
  }

  private tools(end: End, last: boolean): HTMLElement[] {
    const { turn, actions } = this;
    const { said, answer, model, text, rows } = turn;
    const next = last ? followUps(turn) : [];
    const search = !answer && text !== null && rows.length && end.kind === "said" ? h("a", { class: "chip", href: "../", onclick: () => handOff(text) }, "Search without the AI") : null;
    return [
      h(
        "div",
        { class: "turn__tools" },
        said || answer ? copies(said ? "Copy Answer" : "Copy Plaintext", () => said || (answer?.plaintext ?? "")) : null,
        last && end.kind !== "error" ? small("Answer Again", "Again", "again", () => actions.regenerate(turn)) : null,
        h("span", { class: "turn__model" }, model),
        when(turn.time),
      ),
      ...(next.length || (last && search) ? [h("div", { class: "chips turn__next", role: "group", "aria-label": "What to ask next" }, ...next.map((f) => h("button", { type: "button", class: "chip", onclick: () => actions.ask(f.message) }, f.label)), last ? search : null)] : []),
    ];
  }
}

/** What an answer says to a screen reader, once it's whole. */
export const spokenAnswer = ({ answer, said }: CipheyTurn): string =>
  [answer && `${answer.accepted ? "Plaintext found" : "Probable plaintext"}: ${answer.plaintext}`, spokenMarkdown(parseMarkdown(said))].filter(Boolean).join(". ");

const title = (text: string, cls = "answer__title"): HTMLElement => h("h3", { class: cls }, text);

function answerCard(answer: Answer): HTMLElement {
  const { plaintext, reading, accepted, language, sure, why, path, others, session } = answer;
  const fact = (name: string, value: string) => [h("dt", {}, name), h("dd", {}, value)];
  return h(
    "div",
    { class: accepted ? "answer__card" : "answer__none" },
    accepted ? icon("ok", "good") : icon("info"),
    h(
      "div",
      { class: "answer__main" },
      title(accepted ? "Plaintext Found" : "Probable Plaintext"),
      h("pre", { class: "answer__text", tabindex: 0, role: "region", "aria-label": "Plaintext" }, plaintext),
      h(
        "dl",
        { class: "evidence" },
        ...(reading ? fact("Read as:", `“${reading}”`) : []),
        ...fact("Checker:", accepted ?? "Doesn’t recognise it"),
        ...fact("Language:", language),
        ...fact("AI:", `${sure} confidence.${why ? ` “${why}”` : ""}`),
      ),
      h(
        "div",
        { class: "actions" },
        copyButton("Copy", () => plaintext, { spoken: "Copied" }),
        // The home page has these steps too, with every text the decoders made
        h("a", { class: "button", href: "../", onclick: () => handOffSteps(session) }, icon("tree"), "Open on Home Page"),
      ),
      part(
        "How It Was Decoded",
        "h4",
        path.length ? h("ol", { class: "way-list" }, ...path.map((s) => h("li", {}, h("strong", {}, s.title), h("span", {}, s.how), h("code", {}, s.text)))) : h("p", {}, "It wasn’t encoded: this is the text itself."),
      ),
      ...othersPart("It Could Also Be", others, "h4"),
    ),
  );
}

const part = (name: string, level: "h3" | "h4", body: HTMLElement): HTMLElement => h("section", { class: "turn__part" }, h(level, {}, name), body);

/** Other texts that read as language, with their decoders. */
const othersPart = (name: string, others: readonly Other[], level: "h3" | "h4"): HTMLElement[] =>
  others.length ? [part(name, level, h("ul", { class: "way-list" }, ...others.map((o) => h("li", {}, h("code", {}, o.text), h("span", {}, o.chain)))))] : [];

function errorCard(turn: CipheyTurn, { error }: Extract<End, { kind: "error" }>, last: boolean, actions: Actions, again: (label: "Try Again", primary?: boolean) => HTMLElement | null): HTMLElement {
  const about = trouble(errorOf(error), turn.host, serviceAt(turn.baseUrl));
  const setUp = last && about.field ? button(error.kind === "settings" ? "Set Up Connection" : "Change Connection", "settings", { class: "button button--primary", onclick: () => actions.connect(turn) }) : null;
  return h(
    "div",
    { class: "notice notice--error", role: "alert" },
    title(about.title, "notice__title"),
    ...explain(about, error.detail, turn.host),
    last ? h("div", { class: "actions" }, setUp, again("Try Again", !setUp)) : null,
  );
}
