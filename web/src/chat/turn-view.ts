// How the conversation looks: the reader's messages with the text in them set apart, and Ciphey's
// turns, each a card with what came of the run, over the steps it took.

import { explain } from "../ai/connection";
import { serviceAt } from "../ai/services";
import { drawRow } from "../ai/step-row";
import { ending, trouble } from "../ai/words";
import { plural } from "../lib/format";
import { button, copyButton, h, icon, showBlocks } from "../shell/dom";
import { handOff, handOffSteps } from "../shell/handoff";
import { type Answer, type CipheyTurn, type End, errorOf, type Other, type ReaderTurn } from "./conversation";

/** What can be pressed in a turn. */
export interface Actions {
  /** Goes on with a run that ended early. */
  again: (turn: CipheyTurn) => void;
  /** Opens Connection where something is missing or wrong. */
  connect: (turn: CipheyTurn) => void;
  /** Asks a busy service again at once. */
  tryNow: () => void;
}

export function readerTurn({ message, at }: ReaderTurn): HTMLElement {
  const [from, to] = at ?? [0, 0];
  return h(
    "article",
    { class: "turn turn--reader", "aria-label": "Message" },
    h("p", { class: "turn__message", tabindex: 0 }, message.slice(0, from), at ? h("code", {}, message.slice(from, to)) : null, message.slice(to)),
  );
}

/** One of Ciphey's turns. It's drawn again as its run goes on, and what says the same stays as it is. */
export class CipheyTurnView {
  private readonly end = h("div", { class: "turn__end" });
  private readonly says = h("p", {}, "Reading the message…");
  private readonly tryNow: HTMLButtonElement;
  private readonly status: HTMLElement;
  private readonly rows = h("ol", { class: "steps" });
  private readonly count = h("span", { class: "disclosure__summary" });
  private readonly steps = h("details", { class: "disclosure turn__steps", open: true }, h("summary", {}, "Steps", this.count), this.rows);
  private readonly thoughts = h("p", { class: "step__why turn__thoughts", hidden: true });
  readonly el: HTMLElement;
  private ended: End | null = null;
  private wasLast = true;

  constructor(
    private readonly turn: CipheyTurn,
    private readonly actions: Actions,
  ) {
    this.tryNow = button("Try Now", "again", { hidden: true, onclick: actions.tryNow });
    this.status = h("div", { class: "progress turn__status" }, h("span", { class: "spinner", "aria-hidden": "true" }), this.says, this.tryNow);
    this.el = h("article", { class: "turn turn--ciphey", "aria-label": "Ciphey" }, this.end, this.status, this.thoughts, this.steps);
  }

  /** `last`: nothing was said after it, so it can still be gone on with. */
  draw(last: boolean): void {
    const { turn } = this;
    const { end, rows } = turn;
    this.status.hidden = end !== null;
    if (end !== this.ended || last !== this.wasLast) {
      this.end.replaceChildren(...(end ? [card(turn, end, last, this.actions)] : []));
      // The steps are the way to an answer that is over them. Without one they're all there is
      if (end !== this.ended) this.steps.open = end?.kind !== "plaintext" && end?.kind !== "error";
      this.ended = end;
      this.wasLast = last;
    }
    if (end) this.think("");
    this.steps.hidden = !rows.length;
    this.count.textContent = plural(rows.length, "step");
    showBlocks(this.rows, rows.map((row) => drawRow(row, false)), true);
  }

  say(text: string, waits: boolean): void {
    if (this.says.textContent !== text) this.says.textContent = text;
    this.tryNow.hidden = !waits;
  }

  think(thoughts: string): void {
    this.thoughts.textContent = thoughts;
    this.thoughts.hidden = !thoughts;
  }

  /** Puts the focus on what the card says. */
  focus(): void {
    this.end.querySelector<HTMLElement>("h2")?.focus({ preventScroll: true });
  }
}

const title = (text: string, cls = "answer__title"): HTMLElement => h("h2", { class: cls, tabindex: -1 }, text);

function card(turn: CipheyTurn, end: End, last: boolean, actions: Actions): HTMLElement {
  const again = (label: string, primary = true) => (last ? button(label, label === "Try Again" ? "again" : "run", { class: `button${primary ? " button--primary" : ""}`, onclick: () => actions.again(turn) }) : null);
  switch (end.kind) {
    case "plaintext":
      return answerCard(end);
    case "error":
      return errorCard(turn, end, last, actions, again);
    case "no_text":
      return plainCard("No Text to Decode", [h("p", {}, "Nothing in the message looks encoded. Put the text on a line of its own, or between backticks: ", h("code", {}, "`text`"), ".")]);
    case "gave_up": {
      const search = turn.text === null ? null : h("a", { class: "button", href: "../", onclick: () => handOff(turn.text ?? "") }, icon("search"), "Search Without the AI");
      return plainCard("No Plaintext Found", [h("p", {}, end.why ? `“${end.why}”` : "The AI gave no reason."), h("p", {}, "A hint helps: where the text is from, a word in it, or a key to try."), ...othersPart("It Could Be", end.others)], search);
    }
    default: {
      const { title, text } = ending(end, turn.asked, 0);
      return plainCard(title, [h("p", {}, text)], again("Continue"));
    }
  }
}

function plainCard(name: string, says: HTMLElement[], ...actions: Array<HTMLElement | null>): HTMLElement {
  return h(
    "div",
    { class: "answer__none" },
    icon("info"),
    h("div", { class: "answer__main" }, title(name), ...says, actions.some(Boolean) ? h("div", { class: "actions" }, ...actions) : null),
  );
}

function answerCard(end: Answer): HTMLElement {
  const { plaintext, reading, accepted, language, sure, why, path, others, session } = end;
  const fact = (name: string, value: string) => [h("dt", {}, name), h("dd", {}, value)];
  return h(
    "div",
    { class: accepted ? "answer__card" : "answer__none" },
    accepted ? icon("ok", "good") : icon("info"),
    h(
      "div",
      { class: "answer__main" },
      title(accepted ? "Plaintext Found" : "Probable Plaintext"),
      h("pre", { class: "answer__text", tabindex: 0, "aria-label": "Plaintext" }, plaintext),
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
      part("How It Was Decoded", path.length ? h("ol", { class: "way-list" }, ...path.map((s) => h("li", {}, h("strong", {}, s.title), h("span", {}, s.how), h("code", {}, s.text)))) : h("p", {}, "It wasn’t encoded: this is the text itself.")),
      ...othersPart("It Could Also Be", others),
    ),
  );
}

const part = (name: string, body: HTMLElement): HTMLElement => h("section", { class: "turn__part" }, h("h3", {}, name), body);

/** Other texts that read as language, with their decoders. */
const othersPart = (name: string, others: readonly Other[]): HTMLElement[] =>
  others.length ? [part(name, h("ul", { class: "way-list" }, ...others.map((o) => h("li", {}, h("code", {}, o.text), h("span", {}, o.chain)))))] : [];

function errorCard(turn: CipheyTurn, { error }: Extract<End, { kind: "error" }>, last: boolean, actions: Actions, again: (label: string, primary?: boolean) => HTMLElement | null): HTMLElement {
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
