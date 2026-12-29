// The home page's worker: loads Ciphey's WebAssembly module (the ciphey-wasm crate, see
// docs/wasm.md) and runs a search a step at a time, posting the tree's new nodes after each
// step, so the page draws the search as it happens and stays responsive. Between steps it
// reads its messages, so a "cancel" stops the search; the page terminates the worker if a
// step takes too long to get there. A second worker of the same kind runs single decoders for
// the panel beside the tree, and draws the steps as an SVG, so neither waits for a search.
// The module only knows English at first: the page sends the other languages once it has them
// (src/shell/languages.ts), and starts a search again that was running.

import init, { addLanguagePacks, cipheyVersion, detectPlaintext, listDecoders, renderGraphSvg, Search, type SearchOptions, type SearchProgress, type SearchResult } from "../wasm/decode/ciphey_wasm.js";
import wasmUrl from "../wasm/decode/ciphey_wasm_bg.wasm?url";
import { aboutDecoder } from "../lib/how";
import {
  type DecodeErrorKind,
  type DecodeEvent,
  type DecodeOptions,
  type DecodeRequest,
  type DecodeResult,
  type DecoderInfo,
  type Decoding,
  type Made,
  NOTHING_ACCEPTED,
  PREVIEW_CHARS,
  type ReplayStep,
  type TreeNode,
} from "../lib/protocol";

declare const self: DedicatedWorkerGlobalScope;

/** Why the module didn't load, in words for the page. */
function loadFailure(error: unknown, name: string): string {
  return error instanceof WebAssembly.CompileError
    ? `This browser can’t run ${name}. Try a recent Chrome, Firefox or Safari.`
    : `Couldn’t download ${name}. Check the connection, then press Try Again.`;
}
const post = (event: DecodeEvent) => self.postMessage(event);

/** How long one step searches before it reports back: about 25 updates a second. */
const STEP_MS = 40;
/** If the page gives no budget (it always does), the desktop one. */
const DEFAULT_MEMORY_LIMIT = 2 * 1024 ** 3;

type Decode = Extract<DecodeRequest, { type: "decode" }>;

let current: { id: number; search: Search; texts: Map<number, { parent: number | null; text: string }> } | null = null;
let memory: WebAssembly.Memory | null = null;
let dead = false;
/** Searches cancelled before they started (the page doesn't send these, but be safe). */
const cancelled = new Set<number>();

const memoryBytes = () => memory?.buffer.byteLength ?? 0;

// Ciphey's panic hook writes "ciphey: panicked at ..." to the console before the module
// aborts. A failed allocation aborts without a word. So an abort after that line is a bug,
// and one without it is the module running out of memory.
let panicked = false;
const consoleError = console.error.bind(console);
console.error = (...args: unknown[]) => {
  if (args.some((a) => /panicked/.test(String(a)))) panicked = true;
  consoleError(...args);
};

function describe(error: unknown): { message: string; kind?: DecodeErrorKind } {
  const text = error instanceof Error ? error.message : String(error);
  // An abort throws a RuntimeError ("unreachable"), and the instance is unusable from then on
  if (error instanceof WebAssembly.RuntimeError || /unreachable|out of memory/i.test(text)) {
    dead = true;
    if (panicked) {
      return {
        message: "Ciphey crashed on this input. That’s a bug in Ciphey: please report it, with the input, at github.com/bee-san/Ciphey/issues.",
        kind: "crash",
      };
    }
    return { message: "Ciphey ran out of memory. Try a shorter time limit, or give it a part of the answer.", kind: "memory" };
  }
  return { message: text };
}

const ready = init({ module_or_path: wasmUrl })
  .then((output) => {
    memory = output.memory;
    const decoders = (listDecoders() as DecoderInfo[]).map((d) => ({ name: d.name, tags: d.tags, description: aboutDecoder(d.description), link: d.link, aliases: d.aliases, keyFormat: d.keyFormat }));
    post({ type: "ready", version: cipheyVersion(), decoders, live: true, reusable: true });
    return true;
  })
  .catch((error: unknown) => {
    // The detail (a URL, a status) is for the console; the page says what to do
    console.error(error);
    post({ type: "error", id: null, message: loadFailure(error, "Ciphey") });
    return false;
  });

const searchOptions = (o: DecodeOptions): SearchOptions => ({
  timeout: o.timeout,
  regex: o.regex === "" ? undefined : o.regex,
  topResults: o.topResults,
  sensitivity: o.sensitivity,
  wordlist: o.wordlist.length ? o.wordlist : undefined,
  previewChars: PREVIEW_CHARS,
});

// --- Single decoders ----------------------------------------------------------------------

const pause = () => new Promise((resolve) => setTimeout(resolve, 0));
/** The newest "try": an older one stops at its next decoder. */
let trying = 0;

async function tryDecoders(request: Extract<DecodeRequest, { type: "try" }>): Promise<void> {
  const { id, text, decoders, options } = request;
  trying = id;
  const search = new Search("", searchOptions(options));
  try {
    for (const [i, decoder] of decoders.entries()) {
      const decodings = search
        .runDecoder(decoder, text)
        .filter((d) => d.text !== text)
        .map((d): Decoding => {
          const chars = Array.from(d.text);
          return {
            key: d.key,
            text: chars.slice(0, PREVIEW_CHARS).join(""),
            length: chars.length,
            checker: d.checker,
            checkerName: d.checkerName,
            description: d.description,
          };
        });
      post({ type: "tried", id, decoder, decodings, last: i === decoders.length - 1 });
      await pause();
      if (trying !== id) return;
    }
  } finally {
    if (!dead) search.free();
  }
}

/** The whole text at the end of `steps`, or null if the decoders don't make those texts (any more). */
function replay(input: string, steps: readonly ReplayStep[], options: DecodeOptions): string | null {
  let text = input;
  for (const step of steps) {
    let next: string | undefined;
    for (const regex of [options.regex, NOTHING_ACCEPTED]) {
      const search = new Search("", searchOptions({ ...options, regex }));
      try {
        next = search.runDecoder(step.decoder, text).find((d) => d.text.startsWith(step.text) && Array.from(d.text).length === step.length)?.text;
      } finally {
        if (!dead) search.free();
      }
      if (next !== undefined) break;
    }
    if (next === undefined) return null;
    text = next;
  }
  return text;
}

/** Every whole text one decoder makes of `text`. Throws what Ciphey says of a decoder or key it can't use. */
function runOne({ text, decoder, key, options }: Extract<DecodeRequest, { type: "run" }>): Made[] {
  const search = new Search("", searchOptions(options));
  try {
    return search
      .runDecoder(decoder, text, key)
      .filter((d) => d.text !== text)
      .map((d) => ({ key: d.key, text: d.text, checker: d.checker, checkerName: d.checkerName, description: d.description }));
  } finally {
    if (!dead) search.free();
  }
}

function cribIsValid(regex: string): boolean {
  try {
    detectPlaintext("", { regex });
    return true;
  } catch {
    return false;
  }
}

/** The output of each step of a result's path, from the nodes on its branch. */
function withStepTexts(r: SearchResult, texts: Map<number, { parent: number | null; text: string }>): DecodeResult {
  // The branch from the input down to the node the plaintext was decoded from: node i on it
  // is the output of step i (node 0 is the input), and the last step's output is the plaintext
  const branch: string[] = [];
  for (let id = r.nodeId; id !== null && texts.has(id); id = texts.get(id)?.parent ?? null) {
    branch.unshift(texts.get(id)?.text ?? "");
  }
  const path = r.path.map((step, i) => ({
    decoder: step.decoder,
    key: step.key,
    text: i === r.path.length - 1 ? r.plaintext : (branch[i + 1] ?? null),
    checker: step.checker,
    checkerName: step.checkerName,
    description: step.description,
    confidence: step.confidence,
  }));
  return {
    plaintext: r.plaintext,
    path,
    checker: r.checker,
    checkerName: r.checkerName,
    description: r.description,
    confidence: r.confidence,
    deepPass: r.deepPass,
    elapsedMs: r.elapsedMs,
    nodeId: r.nodeId,
  };
}

async function run(request: Decode): Promise<void> {
  const { id, input, options } = request;
  const budget = request.memoryLimit || DEFAULT_MEMORY_LIMIT;
  let search: Search;
  try {
    search = new Search(input, searchOptions(options));
  } catch (error) {
    const d = describe(error);
    // Options Ciphey rejects: with a crib set, a crib that doesn't compile
    const kind = d.kind ?? (options.regex && /regex/i.test(d.message) ? "crib" : undefined);
    post({ type: "error", id, message: d.message, kind });
    return;
  }
  const texts = new Map<number, { parent: number | null; text: string }>();
  // Whether report() has used the search up, so there is nothing left to free
  let spent = false;
  // The most one step has grown the memory: the next may grow it as much
  let stepGrowth = 0;
  current = { id, search, texts };
  try {
    for (;;) {
      const before = memoryBytes();
      const p: SearchProgress = search.step(STEP_MS);
      if (current?.search !== search) return; // cancelled or replaced while stepping
      stepGrowth = Math.max(stepGrowth, memoryBytes() - before);
      // Stop before the module runs out of memory, if the next step could take it past the
      // budget (it can't give memory back: the page starts a new worker for the next search)
      const full = p.status === "running" && memoryBytes() + stepGrowth > budget;
      const nodes: TreeNode[] = p.nodes.map((n) => ({
        id: n.id,
        parent: n.parent,
        depth: n.depth,
        decoder: n.decoder,
        key: n.key,
        text: n.text,
        length: n.length,
        cost: n.cost,
        queuedChildren: n.children,
      }));
      for (const n of nodes) texts.set(n.id, { parent: n.parent, text: n.text });
      spent = p.status !== "running";
      const report = spent ? search.report() : undefined;
      post({
        type: "update",
        id,
        update: {
          status: full ? "memory_full" : p.status,
          elapsedMs: p.elapsedMs,
          expanded: p.expanded,
          queued: p.queued,
          seen: p.seen,
          depth: p.depth,
          nodes,
          results: p.results.map((r) => withStepTexts(r, texts)),
          report,
          memoryBytes: memoryBytes(),
        },
      });
      if (p.status !== "running" || full) break;
      // Let a "cancel" (or a new search) in between two steps
      await new Promise((resolve) => setTimeout(resolve, 0));
      if (current?.search !== search) return;
    }
  } catch (error) {
    const d = describe(error);
    post({ type: "error", id, message: d.message, kind: d.kind });
  } finally {
    if (!dead && !spent) search.free();
    if (current?.search === search) current = null;
  }
}

function fail(id: number, error: unknown): void {
  const d = describe(error);
  post({ type: "error", id, message: d.message, kind: d.kind });
}

self.onmessage = async (event: MessageEvent<DecodeRequest>) => {
  const message = event.data;
  if (message.type === "cancel") {
    if (current?.id === message.id) current = null; // run() frees it after its step
    else cancelled.add(message.id);
    post({ type: "cancelled", id: message.id });
    return;
  }
  if (!(await ready)) return;
  if (dead) {
    post({ type: "error", id: message.id, message: "Ciphey has to restart after a crash." });
    return;
  }
  switch (message.type) {
    case "decode":
      if (cancelled.delete(message.id)) return;
      current = null;
      void run(message);
      return;
    case "try":
      tryDecoders(message).catch((error: unknown) => fail(message.id, error));
      return;
    case "replay":
      try {
        post({ type: "replayed", id: message.id, text: replay(message.input, message.steps, message.options) });
      } catch (error) {
        fail(message.id, error);
      }
      return;
    case "run":
      try {
        post({ type: "ran", id: message.id, made: runOne(message) });
      } catch (error) {
        fail(message.id, error);
      }
      return;
    case "draw":
      try {
        post({ type: "drawn", id: message.id, svg: renderGraphSvg({ nodes: message.nodes }) });
      } catch (error) {
        fail(message.id, error);
      }
      return;
    case "languages":
      try {
        addLanguagePacks(new Uint8Array(message.packs));
      } catch (error) {
        console.error(error);
        post({ type: "languages-refused" });
      }
      return;
    case "check-crib":
      post({ type: "crib-checked", id: message.id, ok: cribIsValid(message.regex) });
      return;
  }
};
