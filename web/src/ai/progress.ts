// Where a run is, followed from its events: the sentence about it, its bar, and what a screen
// reader is told. The AI page and the chat show the same.

import type { AiEvent } from "./run";
import type { Steps } from "./steps";
import { type Progress, status } from "./words";

/** What an event changes on the page: everything, the status, the model's thoughts, or nothing. */
export type Changed = "all" | "status" | "thoughts" | null;

export class RunProgress {
  /** The request it's at, 0 while Ciphey loads. */
  asked = 0;
  /** The most requests there can be. */
  of = 0;
  /** Which model at which service, as it was when the run went on last. */
  model = "";
  host = "";
  baseUrl = "";
  /** What the model has thought or said since it was asked. */
  thoughts = "";
  private tokens = 0;
  /** When the model was asked (performance.now()). */
  private since = 0;
  private decoding: string | null = null;
  private waiting: { error: Extract<AiEvent, { type: "waiting" }>["error"]; from: number; ms: number; now: () => void } | null = null;

  constructor(
    public steps: Steps,
    /** Puts where the run is in a sentence. */
    private readonly says: typeof status = status,
  ) {}

  /** The run starts, or goes on. */
  begin(to: Pick<RunProgress, "of" | "model" | "host" | "baseUrl">): void {
    Object.assign(this, to, { asked: 0, decoding: null, waiting: null, thoughts: "" });
  }

  /** Takes in an event, for the steps too. `say` is for a screen reader. */
  take(event: AiEvent): { changed: Changed; say?: string } {
    const { steps } = this;
    switch (event.type) {
      case "step":
        Object.assign(this, { asked: event.step, since: performance.now(), decoding: null, waiting: null, thoughts: "" });
        break;
      case "thinking":
      case "text":
        this.thoughts += event.text;
        this.waiting = null;
        return { changed: "thoughts" };
      case "waiting":
        Object.assign(this, { waiting: { error: event.error, from: performance.now(), ms: event.ms, now: event.now }, thoughts: "" });
        break;
      case "usage":
        this.tokens += event.input + event.output;
        return { changed: "status" };
      case "action":
        if (event.action.tool === "declare_plaintext" || event.action.tool === "give_up") return { changed: null };
        this.decoding = `Running ${steps.title(steps.begin(event.action))}.`;
        break;
      case "progress":
        this.decoding = `Trying every decoder: ${event.done} of ${event.of}.`;
        return { changed: "status" };
      case "result": {
        const step = steps.current;
        steps.end(event);
        this.decoding = null;
        if (step?.made && step.n !== null) return { changed: "all", say: `Step ${step.n}, ${steps.title(step)}${steps.strayed(step) ? `, from ${steps.place(step)}` : ""}` };
        break;
      }
      case "misstep":
        break;
    }
    return { changed: "all" };
  }

  /** What to show now: the sentence, and how full the bar is. `waits` while a busy service is given time. */
  look(now = performance.now()): { text: string; waits: boolean; part: number } {
    const { asked, of, decoding, tokens, waiting, model, host } = this;
    const left = waiting ? waiting.from + waiting.ms - now : 0;
    // Once the wait is over it's asked again
    if (waiting && left <= 0) Object.assign(this, { waiting: null, since: now });
    const waits = waiting !== null && left > 0;
    const progress: Progress = {
      asked,
      of,
      decoding,
      tokens,
      seconds: Math.floor((now - this.since) / 1000),
      waiting: waits ? { kind: waiting.error.kind, seconds: Math.ceil(left / 1000) } : null,
    };
    return { text: this.says(progress, model, host), waits, part: waits ? 1 - left / waiting.ms : asked && (asked - 1) / of };
  }

  /** Asks a busy service again at once. Whether it was waiting for one. */
  tryNow(): boolean {
    const { waiting } = this;
    if (!waiting) return false;
    Object.assign(this, { waiting: null, since: performance.now() });
    waiting.now();
    return true;
  }
}
