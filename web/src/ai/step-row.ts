// A step as one row of a list: what it says, as plain data that can be kept, and how it's drawn.

import { preview } from "../lib/format";
import type { SessionNode } from "../lib/session";
import { h, printable } from "../shell/dom";
import type { Step, Steps } from "./steps";

/** Characters of a text on its row. */
const ROW_CHARS = 300;

export interface RowModel {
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

/** The start of a text, on one line. */
export const oneLine = (node: Pick<SessionNode, "text">): string => printable(preview(node.text, ROW_CHARS));

/** The way that is marked in the list: to the answer or, before there is one, to the last step. */
export function markedPath(steps: Steps, answer: number | null, gaveUp: boolean): number[] {
  return steps.pathTo(gaveUp ? 0 : answer === null ? steps.numbered.length : steps.maker(answer));
}

/** The text of step `n` that the way goes on with: the next step's, or the plaintext. */
function nextText(steps: Steps, path: readonly number[], n: number, answer: number | null): number | null {
  const next = path[path.indexOf(n) + 1];
  return next === undefined ? (answer !== null && steps.maker(answer) === n ? answer : null) : (steps.numbered[next - 1]?.action.text ?? null);
}

/** What the row of `step` says. `answer` is the plaintext's number in the tree, and `path` the marked way. */
export function rowOf(steps: Steps, step: Step, path: readonly number[], answer: number | null): RowModel {
  const { n } = step;
  const onPath = n !== null && path.includes(n);
  const isAnswer = n !== null && answer !== null && n === steps.maker(answer);
  const { note, text } = steps.outcome(step, onPath ? nextText(steps, path, n, answer) : null, isAnswer);
  const off = n !== null && !onPath;
  const accepted = step.of === 1 && steps.search.factsOf(step.made?.[0] as number)?.accepted;
  const wrong = Boolean(step.made?.some((id) => steps.wrong.has(id) && steps.maker(id) === n));
  return {
    n,
    title: steps.title(step),
    from: steps.strayed(step) ? `from ${steps.place(step)}` : null,
    why: step.action.why,
    note,
    text: text && oneLine(text),
    mark: isAnswer ? "answer" : wrong ? "wrong" : null,
    aside: accepted ? `✓ ${accepted}` : off && step.made ? "dead end" : "",
    off,
    shown: false,
    busy: step.made === null,
  };
}

/**
 * One author to a line: what was done, in the site's words; why, in the AI's, in quotation marks;
 * and what a decoder made, in the fixed-width font. With `press`, the step's name is a button.
 */
export function drawRow({ n, title, from, why, note, text, mark, aside, off, shown, busy }: RowModel, press = true): HTMLElement {
  const name = n ? `${n}. ${title}` : title;
  const state = [off && "off", mark === "answer" && "answer", shown && "shown", n === null && "read"].filter(Boolean).map((s) => ` step--${s}`);
  const good = mark === "answer" || aside.startsWith("✓");
  const says = mark === "answer" ? "✓ Answer" : mark === "wrong" ? "not the plaintext" : aside;
  return h(
    "li",
    { class: `step${state.join("")}`, "data-step": press ? n : null },
    h(
      "div",
      { class: "step__head" },
      n === null || !press ? h("span", { class: "step__name" }, name) : h("button", { type: "button", class: "step__name", "aria-pressed": String(shown) }, name),
      from ? h("span", { class: "step__from" }, from) : null,
      says ? h("span", { class: `step__mark${good ? " step__mark--good" : ""}` }, says) : null,
    ),
    why ? h("p", { class: "step__why" }, `“${why}”`) : null,
    note ? h("p", { class: "step__none" }, note) : null,
    text ? h("p", { class: "step__text" }, text) : null,
    busy ? h("p", { class: "step__busy" }, h("span", { class: "spinner", "aria-hidden": "true" }), "Decoding…") : null,
  );
}

/** Characters of the model's thoughts that are shown while it thinks: the last ones. */
const THOUGHT_CHARS = 240;

/** The end of what the model has thought so far, in quotation marks, or nothing. */
export function lastThoughts(thoughts: string): string {
  const text = thoughts.trim().replace(/\s+/g, " ");
  const end = Array.from(text).slice(-THOUGHT_CHARS).join("");
  return end && `“${end === text ? "" : "…"}${end}…”`;
}
