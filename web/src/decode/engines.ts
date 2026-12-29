// Two engines that answer questions: pyWhat (what is this text?), and a second Ciphey worker
// that runs single decoders for the panel and draws the steps as an SVG. The search has a
// worker of its own in main.ts.

import type { DecodeEvent, DecodeOptions, DecoderInfo, DecodeRequest, Decoding, Identified, IdentifyEvent, IdentifyRequest, PictureNode, ReplayStep } from "../lib/protocol";
import type { Settings } from "../lib/settings";
import { EngineClient } from "../shell/engine";
import { languages } from "../shell/languages";

/** A worker that runs Ciphey. It only knows English until the page has the other languages. */
export function cipheyWorker(): Worker {
  const worker = new Worker(new URL("../workers/decode.worker.ts", import.meta.url), { type: "module", name: "ciphey" });
  languages.give(worker);
  return worker;
}

/** pyWhat, one text after another. */
export class Identifier {
  private readonly client = new EngineClient<IdentifyRequest, IdentifyEvent>(
    () => new Worker(new URL("../workers/identify.worker.ts", import.meta.url), { type: "module", name: "pywhat" }),
    "pyWhat",
  );
  private readonly waiting = new Map<number, (found: Identified | null) => void>();
  private nextId = 1;
  /** pyWhat's tags, once it has loaded. */
  tags: string[] = [];

  constructor() {
    this.client.on((event) => {
      if (event.type === "ready") this.tags = event.tags;
      else if (event.type === "identified") this.settle(event.id, event);
      else if (event.id !== null && !event.crashed) this.settle(event.id, null);
      else {
        // It didn't load, or it crashed: the page goes on without its answers
        for (const id of [...this.waiting.keys()]) this.settle(id, null);
        this.client.stop();
      }
    });
  }

  start(): void {
    this.client.start();
  }

  private settle(id: number, found: Identified | null): void {
    this.waiting.get(id)?.(found);
    this.waiting.delete(id);
  }

  /** The formats pyWhat finds in `text`, or null if it can't run. */
  identify(text: string, settings: Settings): Promise<Identified | null> {
    const id = this.nextId++;
    return new Promise((resolve) => {
      this.waiting.set(id, resolve);
      this.client.post({
        type: "identify",
        id,
        text,
        options: { minRarity: settings.minRarity, maxRarity: 1, include: [], exclude: settings.ignore, boundaryless: true },
      });
    });
  }
}

/** Ciphey's decoders one at a time, and its pictures. */
export class Bench {
  private readonly client = new EngineClient<DecodeRequest, DecodeEvent>(cipheyWorker, "Ciphey");
  private readonly answers = new Map<number, (event: DecodeEvent | null) => void>();
  private nextId = 1;
  private trying: { id: number; onEach: (decoder: string, decodings: Decoding[], last: boolean) => void } | null = null;

  constructor() {
    this.client.on((event) => {
      if (event.type === "tried") {
        if (event.id === this.trying?.id) this.trying.onEach(event.decoder, event.decodings, event.last);
      } else if (event.type === "replayed" || event.type === "drawn" || event.type === "crib-checked" || (event.type === "error" && event.id !== null && !event.kind)) {
        this.settle(event.id as number, event);
      } else if (event.type === "error") {
        this.stop();
      }
    });
  }

  private settle(id: number, event: DecodeEvent | null): void {
    this.answers.get(id)?.(event);
    this.answers.delete(id);
  }

  private ask(request: DecodeRequest): Promise<DecodeEvent | null> {
    return new Promise((resolve) => {
      this.answers.set(request.id, resolve);
      this.client.post(request);
    });
  }

  /**
   * Runs `decoders` on `text`; `onEach` gets each one's texts as they come. A new call replaces this one.
   * It waits for the languages, or an answer in one of them wouldn't be marked as one.
   */
  tryAll(text: string, decoders: readonly DecoderInfo[], options: DecodeOptions, onEach: (decoder: string, decodings: Decoding[], last: boolean) => void): void {
    const id = this.nextId++;
    this.trying = { id, onEach };
    void languages.load().then(() => {
      if (this.trying?.id === id) this.client.post({ type: "try", id, text, decoders: decoders.map((d) => d.name), options });
    });
  }

  /** Forgets the last `tryAll`, and stops the worker if nothing else waits for it: a slow decoder may still be running. */
  stopTrying(): void {
    if (!this.trying) return;
    this.trying = null;
    if (this.answers.size === 0) this.client.stop();
  }

  /** The whole text at the end of `steps`, or null if they don't lead there. */
  async replay(input: string, steps: ReplayStep[], options: DecodeOptions): Promise<string | null> {
    const answer = await this.ask({ type: "replay", id: this.nextId++, input, steps, options });
    return answer?.type === "replayed" ? answer.text : null;
  }

  /** The SVG of `nodes`, or null if it can't be drawn. */
  async draw(nodes: PictureNode[]): Promise<string | null> {
    const answer = await this.ask({ type: "draw", id: this.nextId++, nodes });
    return answer?.type === "drawn" ? answer.svg : null;
  }

  /** Whether Ciphey can read `regex`; null if it can't say. */
  async cribIsValid(regex: string): Promise<boolean | null> {
    const answer = await this.ask({ type: "check-crib", id: this.nextId++, regex });
    return answer?.type === "crib-checked" ? answer.ok : null;
  }

  private stop(): void {
    this.trying = null;
    for (const id of [...this.answers.keys()]) this.settle(id, null);
    this.client.stop();
  }
}
