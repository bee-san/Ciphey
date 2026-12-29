// What the engine needs of Ciphey, and the two workers that do it: the home page's, which runs
// the decoders, and the language page's, which says how much a text looks like a language.

import { cipheyWorker } from "../decode/engines";
import type { DecodeEvent, DecoderInfo, DecodeRequest, LanguageEvent, LanguageRequest, LanguageVerdict, Made } from "../lib/protocol";
import { DEFAULTS } from "../lib/settings";
import { EngineClient } from "../shell/engine";
import { languages, type Languages } from "../shell/languages";

/**
 * A decoder that can't do what was asked, in words for the model. `fatal` if Ciphey can't run at
 * all, `failed` if the decoder was at work and didn't get through.
 */
export class BenchError extends Error {
  constructor(
    message: string,
    readonly fatal = false,
    readonly failed = false,
  ) {
    super(message);
    this.name = "BenchError";
  }
}

export interface RunOptions {
  key?: string | null;
  /** A regular expression: only text it matches is accepted. */
  mustMatch?: string;
  /** The longest it may take. */
  timeoutMs: number;
  signal: AbortSignal;
}

export interface Workbench {
  decoders(): Promise<readonly DecoderInfo[]>;
  /** Every text `decoder` makes of `text`, or the one Ciphey accepts. Throws a `BenchError`. One at a time. */
  run(text: string, decoder: string, options: RunOptions): Promise<Made[]>;
  /** Null if it can't say. */
  score(text: string): Promise<LanguageVerdict | null>;
  /** Ends the workers; the next question starts them again. */
  stop(): void;
}

const languageWorker = (): Worker => new Worker(new URL("../workers/language.worker.ts", import.meta.url), { type: "module", name: "gibberish-or-not" });

export class CipheyBench implements Workbench {
  private readonly ciphey: EngineClient<DecodeRequest, DecodeEvent>;
  private readonly language: EngineClient<LanguageRequest, LanguageEvent>;
  private nextId = 1;
  private loaded: { decoders: Promise<readonly DecoderInfo[]>; settle: (d: readonly DecoderInfo[] | BenchError) => void } | null = null;
  private running: { id: number; settle: (made: Made[] | null, error?: unknown) => void } | null = null;
  private readonly scoring = new Map<number, (verdict: LanguageVerdict | null) => void>();

  constructor(
    ciphey: () => Worker = cipheyWorker,
    language: () => Worker = languageWorker,
    private readonly others: Pick<Languages, "load"> = languages,
  ) {
    this.ciphey = new EngineClient(ciphey, "Ciphey");
    this.language = new EngineClient(language, "gibberish-or-not");
    this.ciphey.on((event) => {
      if (event.type === "ready") {
        this.loaded?.settle(event.decoders);
        void this.others.load();
      } else if (event.type === "ran" && event.id === this.running?.id) this.running.settle(event.made);
      else if (event.type === "error") {
        // Without an id it didn't load; with a kind, the module aborted
        const error = new BenchError(event.message, event.id === null, event.kind === "crash" || event.kind === "memory");
        const { loaded, running } = this;
        if (event.id === null || event.kind) this.drop();
        loaded?.settle(error);
        running?.settle(null, error);
      }
    });
    this.language.on((event) => {
      if (event.type === "detected") this.scored(event.id, event.verdict);
      else if (event.type === "error" && event.id !== null && !event.crashed) this.scored(event.id, null);
      else if (event.type === "error") {
        // Scores only help to choose: the search goes on without them
        for (const id of [...this.scoring.keys()]) this.scored(id, null);
        this.language.stop();
      }
    });
  }

  decoders(): Promise<readonly DecoderInfo[]> {
    if (!this.loaded) {
      let settle!: (d: readonly DecoderInfo[] | BenchError) => void;
      const decoders = new Promise<readonly DecoderInfo[]>((resolve, reject) => {
        settle = (d) => (d instanceof BenchError ? reject(d) : resolve(d));
      });
      this.loaded = { decoders, settle };
      this.ciphey.start();
    }
    return this.loaded.decoders;
  }

  async run(text: string, decoder: string, { key = null, mustMatch = "", timeoutMs, signal }: RunOptions): Promise<Made[]> {
    // The time it takes to load isn't the decoder's. Without the other languages, an answer in one of
    // them would be missed
    await this.decoders();
    await this.others.load();
    signal.throwIfAborted();
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const settle = (made: Made[] | null, error?: unknown) => {
        clearTimeout(timer);
        signal.removeEventListener("abort", stopped);
        this.running = null;
        if (made) resolve(made);
        else reject(error);
      };
      // A decoder can't be interrupted, only dropped with its worker
      const timer = setTimeout(() => {
        this.drop();
        settle(null, new BenchError(`It took longer than ${Math.round(timeoutMs / 1000)} seconds and was stopped.`, false, true));
      }, timeoutMs);
      const stopped = () => {
        this.drop();
        settle(null, signal.reason);
      };
      signal.addEventListener("abort", stopped, { once: true });
      this.running = { id, settle };
      const options = { timeout: DEFAULTS.timeout, topResults: false, sensitivity: DEFAULTS.sensitivity, wordlist: [], regex: mustMatch };
      this.ciphey.post({ type: "run", id, text, decoder, key, options });
    });
  }

  score(text: string): Promise<LanguageVerdict | null> {
    const id = this.nextId++;
    return new Promise((resolve) => {
      this.scoring.set(id, resolve);
      this.language.post({ type: "detect", id, text, sensitivity: DEFAULTS.sensitivity });
    });
  }

  stop(): void {
    const { running } = this;
    this.drop();
    running?.settle(null, new BenchError("Ciphey was stopped."));
    for (const id of [...this.scoring.keys()]) this.scored(id, null);
    this.language.stop();
  }

  private scored(id: number, verdict: LanguageVerdict | null): void {
    this.scoring.get(id)?.(verdict);
    this.scoring.delete(id);
  }

  private drop(): void {
    this.ciphey.stop();
    this.loaded = null;
  }
}
