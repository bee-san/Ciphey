// The AI page's own logic: the steps as it lists them, the lanes of their branches, what it says
// about a run, and the services it knows.
import { describe, expect, it } from "vitest";
import { AiError, type AiErrorKind, type ToolCall } from "../../src/ai/client";
import { AiSearch, type Doing } from "../../src/ai/search";
import { hostOf, serviceAt, SERVICES } from "../../src/ai/services";
import { endpoint } from "../../src/ai/settings";
import { lanes, Steps } from "../../src/ai/steps";
import { parseCall } from "../../src/ai/tools";
import { confidence, ending, type Progress, status, trouble } from "../../src/ai/words";
import { BenchError } from "../../src/ai/workbench";
import { FakeBench, INPUT, PLAIN, shift } from "./fake-bench";

const signal = new AbortController().signal;

/** Does what the model called for, as a run does, and returns the step it made. */
async function act(steps: Steps, name: Doing["tool"], args: Record<string, unknown>) {
  const action = parseCall({ id: "", type: "function", function: { name, arguments: JSON.stringify({ why: "Because.", ...args }) } } as ToolCall) as Doing;
  const step = steps.begin(action);
  try {
    const { made, of } = await steps.search.act(action, signal);
    steps.end({ type: "result", action, made, of, error: null, failed: false });
  } catch (error) {
    const { message, failed } = error as BenchError;
    steps.end({ type: "result", action, made: [], of: 0, error: message, failed });
  }
  return step;
}
function begin(input = INPUT, bench = new FakeBench()) {
  const steps = new Steps(new AiSearch(input, bench, 0), () => bench.list);
  return { steps, bench, run: (text: number, decoder: string, more = {}) => act(steps, "run_decoder", { text_name: `T${text}`, decoder, ...more }) };
}
const outcome = (steps: Steps, step: Parameters<Steps["outcome"]>[0], next: number | null = null, answer = false) => {
  const { note, text } = steps.outcome(step, next, answer);
  return [note, text?.text ?? null];
};

describe("the steps", () => {
  it("are numbered, named as the site names decoders, and know what they went on from", async () => {
    const { steps, run } = begin();
    const base64 = await run(0, "b64");
    const caesar = await run(1, "rot13");
    expect(steps.list.map((s) => [s.n, steps.title(s), s.from, s.made])).toEqual([[1, "Base64", 0, [1]], [2, "Caesar, key 13", 1, [2]]]);
    expect([base64, caesar].map((s) => steps.strayed(s))).toEqual([false, false]);
    expect(steps.pathTo(2)).toEqual([0, 1, 2]);
    expect(outcome(steps, caesar)).toEqual([null, PLAIN]);
    expect(steps.chain(2)).toBe("Base64 → Caesar, key 13");
    expect(steps.chain(0)).toMatch(/^None/);
  });
  it("say where they went back to", async () => {
    const { steps, run } = begin();
    await run(0, "Reverse");
    const base64 = await run(0, "Base64");
    await run(2, "Reverse");
    const caesar = await run(2, "caesar");
    expect([steps.strayed(base64), steps.place(base64)]).toEqual([true, "the text"]);
    expect([steps.strayed(caesar), steps.place(caesar)]).toEqual([true, "step 2"]);
    expect(steps.pathTo(4)).toEqual([0, 2, 4]);
  });
  it("with many texts say how many, and which one was gone on with", async () => {
    const { steps, run } = begin(shift(PLAIN, 13));
    const all = await run(0, "caesar", { all: true });
    expect(all.of).toBe(25);
    expect(steps.title(all)).toBe("Caesar");
    expect(outcome(steps, all)).toEqual(["25 texts. 1 reads as language.", null]);
    const plain = steps.search.tree.session.nodes.find((n) => n.text === PLAIN)?.id as number;
    expect(outcome(steps, all, plain, true)).toEqual(["25 texts. The answer is key 13:", PLAIN]);
    const next = await run(plain, "Reverse");
    expect([steps.strayed(next), steps.place(next)]).toEqual([true, "step 1, key 13"]);
    expect(outcome(steps, all, plain)[0]).toBe("25 texts. The AI went on with key 13:");
  });
  it("tell the decoders of a run of them all apart", async () => {
    const { steps, run } = begin();
    const every = await act(steps, "try_every_decoder", { text_name: "T0" });
    expect(steps.title(every)).toBe("Every decoder");
    expect(outcome(steps, every)).toEqual([`${every.of} decoders made a text. None reads as language.`, null]);
    const base64 = steps.search.tree.session.nodes.find((n) => n.decoder === "Base64")?.id as number;
    const next = await run(base64, "caesar");
    expect(steps.place(next)).toBe("step 1, Base64");
    // The same text again, now by itself: the way still goes through the step that made it first
    const again = await run(0, "Base64");
    expect(outcome(steps, again)[0]).toBe("The same text as step 1.");
    expect(steps.maker(base64)).toBe(1);
    expect(steps.label(again, base64)).toBe("");
    expect(steps.label({ ...again, action: { ...next.action } }, base64)).toBe("as in step 1");
  });
  it("say when nothing came of them", async () => {
    const { steps, bench, run } = begin("not base64!");
    expect(outcome(steps, await run(0, "Base64"))).toEqual(["It can’t read this text.", null]);
    const reversed = await run(0, "Reverse");
    expect(outcome(steps, await run(reversed.made?.[0] as number, "Reverse"))).toEqual(["The original text again.", "not base64!"]);
    bench.slow.add("caesar");
    expect(outcome(steps, await run(0, "caesar"))).toEqual(["It took longer than 4 seconds and was stopped.", null]);
    bench.list = [];
    expect(outcome(steps, await act(steps, "try_every_decoder", { text_name: "T0" }))).toEqual(["No decoder can read this text.", null]);
  });
  it("leave out calls that made no sense, and one that was stopped", async () => {
    const { steps, run } = begin();
    await run(0, "Enigma");
    await run(9, "Base64");
    await run(0, "Base64", { key: "x" });
    expect(steps.list).toEqual([]);
    const { action } = await run(0, "Base64");
    steps.begin(action);
    expect(steps.current).toMatchObject({ n: 2, made: null });
    steps.drop();
    expect([steps.current, steps.list.length]).toEqual([null, 1]);
    steps.drop(); // one that has ended stays
    expect(steps.list).toHaveLength(1);
  });
  it("have a line without a number for a text that was only read", async () => {
    const { steps, run } = begin();
    await run(0, "Base64");
    const first = await act(steps, "inspect_text", { text_name: "T1" });
    const input = await act(steps, "inspect_text", { text_name: "T0" });
    await run(1, "caesar");
    expect(steps.list.map((s) => s.n)).toEqual([1, null, null, 2]);
    expect([steps.title(first), steps.title(input)]).toEqual(["Read the text of step 1 in full", "Read the text in full"]);
    expect([steps.strayed(first), outcome(steps, first)]).toEqual([false, [null, null]]);
  });
  it("have the checkers’ word on a text", async () => {
    const { steps, run } = begin();
    await run(0, "Base64");
    await run(1, "caesar");
    expect(steps.checked(2)).toEqual({ checker: "English words", language: "English, with a score of 0.97 out of 1" });
    expect(steps.checked(1)).toEqual({ checker: expect.stringMatching(/^Doesn’t recognise/), language: "None, with a score of 0.02 out of 1" });
    expect(steps.checked(99).language).toBe("Unknown");
  });
});

describe("lanes", () => {
  it("puts the way in the first lane, and each branch beside it", () => {
    // Step 3 and 4 both go on from 2, and 4 leads to the answer
    expect(lanes([{ from: 0 }, { from: 1 }, { from: 2 }, { from: 2 }, { from: 4 }], [0, 1, 2, 4, 5])).toEqual([0, 0, 0, 1, 0, 0]);
    // Two branches at once need a lane each; one that starts after another ended can have its lane
    expect(lanes([{ from: 0 }, { from: 0 }, { from: 1 }, { from: 3 }], [0, 1])).toEqual([0, 0, 1, 2, 2]);
    expect(lanes([{ from: 0 }, { from: 1 }, { from: 1 }, { from: 3 }], [0, 1, 3])).toEqual([0, 0, 1, 0, 1]);
    expect(lanes([{ from: 0 }, { from: 0 }, { from: 0 }], [0])).toEqual([0, 1, 2, 3]);
  });
  it("never lets two branches share a lane at the same row", () => {
    let seed = 7;
    const random = (n: number) => (seed = (seed * 48271) % 2147483647) % n;
    for (let run = 0; run < 5000; run++) {
      const steps = Array.from({ length: 1 + random(25) }, (_, i) => ({ from: random(i + 1) }));
      const path = [0];
      for (let n = random(steps.length + 1); n > 0; n = (steps[n - 1] as { from: number }).from) path.push(n);
      const lane = lanes(steps, path);
      const lines = steps.map(({ from }, i) => ({ from, to: i + 1, lane: lane[i + 1] as number })).filter((l) => !path.includes(l.to));
      for (const a of lines) {
        expect(a.lane).toBeGreaterThan(0);
        for (const b of lines) if (a !== b && a.lane === b.lane) expect(a.to <= b.from || b.to <= a.from, JSON.stringify({ steps, path, a, b })).toBe(true);
      }
    }
  });
});

describe("the services", () => {
  it("all have an address that a request can go to, and are found by it", () => {
    for (const s of SERVICES) {
      expect(endpoint(s.baseUrl), s.name).toHaveProperty("url");
      expect(serviceAt(s.baseUrl)?.name).toBe(s.name);
    }
    expect(serviceAt("https://openrouter.ai/api/v1/chat/completions/")?.name).toBe("OpenRouter");
    expect(serviceAt("https://openrouter.ai/api/v2")).toBeUndefined();
    expect(serviceAt("nowhere")).toBeUndefined();
  });
  it("are named by their host, with a port", () => {
    expect(hostOf("https://openrouter.ai/api/v1")).toBe("openrouter.ai");
    expect(hostOf("http://localhost:11434/v1")).toBe("localhost:11434");
    expect(hostOf("localhost")).toBeNull();
  });
});

describe("what the page says", () => {
  const at: Progress = { asked: 4, of: 20, decoding: null, seconds: 0, tokens: 0, waiting: null };
  const says = (p: Partial<Progress>) => status({ ...at, ...p }, "some-model", "ai.example");

  it("tells where a run is", () => {
    expect(says({ asked: 0 })).toBe("Loading Ciphey…");
    expect(says({})).toBe("Request 4 of up to 20. Waiting for some-model.");
    expect(says({ seconds: 1, tokens: 12345 })).toBe("Request 4 of up to 20. Waiting for some-model, 1 second. 12,345 tokens so far.");
    expect(says({ decoding: "Running Base64.", seconds: 9 })).toBe("Request 4 of up to 20. Running Base64.");
    expect(says({ waiting: { kind: "rate_limited", seconds: 8 } })).toBe("ai.example is limiting requests. Trying again in 8 seconds.");
    expect(says({ waiting: { kind: "server", seconds: 1 } })).toBe("ai.example had an error. Trying again in 1 second.");
    expect(says({ waiting: { kind: "unreachable", seconds: 2 } })).toMatch(/^The connection to ai\.example was lost\./);
  });
  it("sends the reader to the field an error is about", () => {
    const about = (kind: AiErrorKind) => trouble(new AiError(kind, "What happened."), "ai.example", undefined);
    expect(["key", "credit", "not_found", "no_tools", "settings", "server"].map((k) => about(k as AiErrorKind).field)).toEqual(["key", "key", "model", "model", "address", null]);
    expect(about("key")).toEqual({ title: "ai.example Refused the Key", text: "What happened.", tips: [], field: "key", again: "Continue" });
    expect(about("server").again).toBe("Try Again");
  });
  it("lists what usually keeps a page from a model on the device", () => {
    const error = new AiError("unreachable", "Couldn’t be reached.");
    const ollama = trouble(error, "localhost:11434", serviceAt("http://localhost:11434/v1"));
    expect(ollama.text).toMatch(/For Ollama/);
    expect(ollama.tips.map((t) => t.code).filter(Boolean)).toEqual(["OLLAMA_ORIGINS=https://bee-san.github.io ollama serve"]);
    expect(trouble(error, "openrouter.ai", serviceAt("https://openrouter.ai/api/v1"))).toMatchObject({ text: "Couldn’t be reached.", tips: [] });
    expect(trouble(new AiError("timeout", "Too slow."), "localhost:11434", serviceAt("http://localhost:11434/v1")).tips).toEqual([]);
  });
  it("puts the model’s confidence in a word", () => {
    expect([1, 0.8, 0.79, 0.5, 0.49, 0].map(confidence)).toEqual(["High", "High", "Medium", "Medium", "Low", "Low"]);
  });
  it("says how a run without an answer ended", () => {
    expect(ending({ kind: "stopped" }, 3, 20)).toMatchObject({ title: "Stopped", again: "Continue" });
    expect(ending({ kind: "out_of_steps" }, 20, 30)).toMatchObject({ title: "Stopped After 20 Requests", again: "Continue for 30 More" });
    expect(ending({ kind: "out_of_steps" }, 1, 1).title).toBe("Stopped After 1 Request");
  });
});
