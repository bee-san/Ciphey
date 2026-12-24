// The AI's steps as the page lists them: what each did and what came of it, which step it went
// on from, and the lane its branch is drawn in. Kept apart from the DOM so it can be tested.

import { languageName } from "../lib/language";
import { count, plural, preview } from "../lib/format";
import { decoderName } from "../lib/names";
import type { DecoderInfo } from "../lib/protocol";
import type { SessionNode } from "../lib/session";
import type { AiEvent } from "./run";
import { type AiSearch, type Doing, findDecoder } from "./search";

type Result = Extract<AiEvent, { type: "result" }>;

export interface Step {
  /** Its number, from 1. A text the AI only read makes no text, so it has none. */
  n: number | null;
  action: Doing;
  /** The step that made the text it worked on; 0 is the text to decode. */
  from: number;
  /** The texts it made, by their numbers in the tree, the likeliest first; null while it's at work. */
  made: readonly number[] | null;
  /** How many it made in all. The tree doesn't have more than 25 of them. */
  of: number;
  /** Why the decoder didn't get through, if it didn't. */
  failed: string | null;
}

/** A step that decoded something, or is about to. */
export type Numbered = Step & { n: number };
const isNumbered = (s: Step): s is Numbered => s.n !== null;

export class Steps {
  /** Every step, in order. */
  list: Step[] = [];
  /** Texts that were taken for the plaintext, and weren't. */
  readonly wrong = new Set<number>();
  /** The step that first made each text, which is also the one the tree has it under. */
  private readonly makers = new Map<number, number>([[0, 0]]);

  constructor(
    readonly search: AiSearch,
    /** Ciphey's decoders, once they've loaded. */
    private readonly decoders: () => readonly DecoderInfo[],
  ) {}

  get numbered(): Numbered[] {
    return this.list.filter(isNumbered);
  }

  /** The step at work, if one is. */
  get current(): Step | null {
    const last = this.list.at(-1);
    return last?.made === null ? last : null;
  }

  begin(action: Doing): Step {
    this.drop();
    const n = action.tool === "inspect_text" ? null : this.numbered.length + 1;
    const step: Step = { n, action, from: this.maker(action.text), made: null, of: 0, failed: null };
    this.list.push(step);
    return step;
  }

  /** The end of the step at work. A call that made no sense isn't a step: it's only in the log. */
  end({ made, of, error, failed }: Result): void {
    const step = this.current;
    if (!step) return;
    if (error !== null && !failed) return this.drop();
    Object.assign(step, { made, of, failed: error });
    if (step.n !== null) for (const id of made) if (!this.makers.has(id)) this.makers.set(id, step.n);
  }

  /** Leaves out the step at work: it was stopped, or never made sense. */
  drop(): void {
    if (this.current) this.list = this.list.slice(0, -1);
  }

  /** The step that made text `id`. */
  maker(id: number): number {
    return this.makers.get(id) ?? 0;
  }

  /** The steps from the text down to step `n`, the text itself (0) first. */
  pathTo(n: number): number[] {
    const steps = this.numbered;
    const path = [n];
    for (let at = n; at > 0; path.unshift(at)) at = steps[at - 1]?.from ?? 0;
    return path;
  }

  /** `Caesar, key 19`; for a text of a step that made several, that text's own decoder and key. */
  title(step: Step): string {
    const { action } = step;
    if (action.tool === "inspect_text") return `Read ${step.from ? `the text of ${this.place(step)}` : "the text"} in full`;
    if (action.tool === "try_every_decoder") return "Every decoder";
    const only = step.of === 1 ? this.search.tree.get(step.made?.[0] as number) : undefined;
    // A text that was there already has the name of what made it first
    const key = action.key ?? (only && this.maker(only.id) === step.n ? only.key : null);
    return withKey(findDecoder(action.decoder, this.decoders())?.name ?? action.decoder, key);
  }

  /** The step whose text it worked on and, if that made several, which of them: `step 1, Base64`. */
  place({ from, action }: Step): string {
    if (from === 0) return "the text";
    const maker = this.numbered[from - 1];
    const which = maker && maker.of > 1 ? this.label(maker, action.text) : "";
    return `step ${from}${which && `, ${which}`}`;
  }

  /** Whether that has to be said, because it isn't simply the step before. */
  strayed(step: Step): boolean {
    return step.n !== null && (step.from !== step.n - 1 || (this.numbered[step.from - 1]?.of ?? 1) > 1);
  }

  /** What tells one text of a step from its others: the decoder, or the key. */
  label({ action }: Step, id: number): string {
    const node = this.search.tree.get(id);
    if (!node) return "";
    const one = action.tool === "run_decoder" ? findDecoder(action.decoder, this.decoders())?.name : null;
    // A text has the name of what made it first, which can be another decoder, or of another text
    if (node.parent !== action.text || (one && one !== node.decoder)) return this.maker(id) ? `as in step ${this.maker(id)}` : "the original text";
    return one ? (node.key ? `key ${preview(node.key, 30)}` : "") : withKey(node.decoder ?? "", node.key);
  }

  /** What came of a step, in words, and the text to show under them. `next` is the text of it that was gone on with, `answer` whether that is the plaintext. */
  outcome(step: Step, next: number | null, answer: boolean): { note: string | null; text: SessionNode | null } {
    const { made, of, n, action } = step;
    const { tree } = this.search;
    const says = (note: string | null, id?: number) => ({ note, text: id === undefined ? null : (tree.get(id) ?? null) });
    if (step.failed) return says(step.failed);
    if (made === null || action.tool === "inspect_text") return says(null);
    const every = action.tool === "try_every_decoder";
    if (!made.length) {
      if (every) return says("No decoder can read this text.");
      return says(action.key ? "It can’t read this text with that key." : "It can’t read this text.");
    }
    const first = made[0] as number;
    if (of === 1) {
      const maker = this.maker(first);
      return says(maker === n ? null : maker ? `The same text as step ${maker}.` : "The original text again.", first);
    }
    const all = every ? `${plural(of, "decoder")} made a text.` : `${plural(of, "text")}.`;
    if (next !== null) {
      const which = this.label(step, next) || "this one";
      return says(`${all} ${answer ? "The answer is" : "The AI went on with"} ${which}:`, next);
    }
    const good = made.filter((id) => this.reads(id)).length;
    return says(`${all} ${good ? `${count(good)} ${good === 1 ? "reads" : "read"}` : "None reads"} as language.`);
  }

  /** Whether a text was taken for language, or for a format one of Ciphey's checkers knows. */
  reads(id: number): boolean {
    const facts = this.search.factsOf(id);
    return Boolean(facts?.accepted || facts?.verdict?.isLanguage);
  }

  /** What the checkers said of a text. */
  checked(id: number): { checker: string; language: string } {
    const facts = this.search.factsOf(id);
    const { isLanguage, language, score } = facts?.verdict ?? {};
    const name = isLanguage ? (language ? languageName(language) : "Yes") : "None";
    return {
      checker: facts?.accepted ?? "Doesn’t recognise it as language or a known format",
      language: score === undefined ? "Unknown" : `${name}, with a score of ${score.toFixed(2)} out of 1`,
    };
  }

  /** The decoders on the way to a text: `Base64 → Caesar, key 19`. */
  chain(id: number): string {
    const steps = this.search.tree.pathTo(id).slice(1);
    return steps.map((s) => withKey(s.decoder ?? "", s.key)).join(" → ") || "None: it’s the text itself";
  }
}

export const withKey = (decoder: string, key: string | null): string => `${decoderName(decoder)}${key ? `, key ${preview(key, 60)}` : ""}`;

/**
 * The lane of each step in the rail beside the list: 0 for the ones on `path`, and for every
 * other the first lane that is free from the row of the step it went on from down to its own.
 */
export function lanes(steps: ReadonlyArray<{ from: number }>, path: readonly number[]): number[] {
  const lane = [0];
  const taken: Array<{ lane: number; from: number; to: number }> = [];
  steps.forEach(({ from }, i) => {
    const n = i + 1;
    if (path.includes(n)) {
      lane[n] = 0;
      return;
    }
    const free = (l: number) => !taken.some((t) => t.lane === l && t.from < n && from < t.to);
    let l = Math.max(1, lane[from] as number);
    while (!free(l)) l++;
    lane[n] = l;
    taken.push({ lane: l, from, to: n });
  });
  return lane;
}
