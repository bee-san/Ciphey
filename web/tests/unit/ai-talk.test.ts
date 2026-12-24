// The chat's loop with a scripted model: words, calls, and how a turn ends.
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ChatMessage } from "../../src/ai/client";
import type { AiEvent } from "../../src/ai/run";
import { AiSearch } from "../../src/ai/search";
import { AI_DEFAULTS, type AiSettings } from "../../src/ai/settings";
import { type Plaintext, type TalkOptions, talk } from "../../src/ai/talk";
import { FakeBench, INPUT, PLAIN } from "./fake-bench";

const SETTINGS: AiSettings = { ...AI_DEFAULTS, baseUrl: "https://ai.example/v1", model: "some-model", maxSteps: 6 };

type Said = { content?: string; calls?: Array<[name: string, args: unknown]>; finish?: string };
interface Sent {
  messages: ChatMessage[];
  tools: Array<{ function: { name: string } }>;
  reasoning_effort?: string;
}

/** A model that answers with `script`, one reply after another (the last one again and again). */
function model(...script: Array<Said | Response>) {
  const sent: Sent[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (_url: string, init: RequestInit) => {
      sent.push(JSON.parse(init.body as string) as Sent);
      const said = script[Math.min(sent.length, script.length) - 1] as Said | Response;
      if (said instanceof Response) return said;
      const tool_calls = said.calls?.map(([name, args], i) => ({ id: `id${sent.length}-${i}`, type: "function", function: { name, arguments: JSON.stringify(args) } }));
      const message = { role: "assistant", content: said.content ?? null, ...(tool_calls && { tool_calls }) };
      return new Response(JSON.stringify({ choices: [{ message, finish_reason: said.finish ?? "stop" }] }), { headers: { "content-type": "application/json" } });
    }),
  );
  return sent;
}

async function answer(more: Partial<TalkOptions> = {}, text: string | null = INPUT) {
  const bench = new FakeBench();
  const events: AiEvent[] = [];
  const found: Plaintext[] = [];
  const end = await talk({
    bench,
    search: text === null ? null : new AiSearch(text, bench, 0),
    take: () => null,
    settings: SETTINGS,
    signal: new AbortController().signal,
    before: [],
    message: "What is it?",
    known: "",
    said: "",
    onEvent: (e) => events.push(e),
    onAnswer: (a) => found.push(a),
    ...more,
  });
  const said = events.flatMap((e) => (e.type === "text" ? [e.text] : [])).join("");
  return { end, events, found, said };
}
const run = (text_name: string, decoder: string): [string, unknown] => ["run_decoder", { text_name, decoder, why: "Try it." }];
const declare = (text_name: string): [string, unknown] => ["declare_plaintext", { text_name, begins: PLAIN.slice(0, 10), confidence: 0.9, why: "English." }];
const names = (sent: Sent | undefined) => sent?.tools.map((t) => t.function.name);
const refusal = (status: number, message: string) => new Response(JSON.stringify({ error: { message } }), { status });

afterEach(() => vi.unstubAllGlobals());

describe("a turn of the chat", () => {
  it("runs decoders, shows the plaintext, and ends with what the model writes about it", async () => {
    const sent = model({ calls: [run("T0", "Base64")] }, { calls: [run("T1", "caesar")] }, { calls: [declare("T2")] }, { content: "It was **ROT13** in Base64." });
    const { end, found, said } = await answer({ known: "It starts with hello." });
    expect(end).toEqual({ kind: "said", cut: false });
    expect(found).toMatchObject([{ node: 2, plaintext: PLAIN }]);
    expect(said).toBe("It was **ROT13** in Base64.");
    const first = String(sent[0]?.messages[1]?.content);
    expect(first).toMatch(/^What is it\?\n\n\(/);
    expect(first).toContain("T0");
    expect(first).toContain("(It starts with hello.)");
    // Giving up is said in words, so there's no function for it
    expect(names(sent[0])).toEqual(["try_every_decoder", "run_decoder", "inspect_text", "declare_plaintext"]);
    expect(JSON.stringify(sent[3]?.messages)).toContain("The search so far:");
    expect(sent[3]?.messages.some((m) => m.role === "tool" && /now sees this text in a card/.test(String(m.content)))).toBe(true);
  });
  it("answers a question in words, and only offers to take a text if there is none", async () => {
    const sent = model({ content: "A Caesar cipher shifts letters." });
    const { end, said } = await answer({ before: [{ role: "user", content: "Hi" }, { role: "assistant", content: "Hello." }] }, null);
    expect([end.kind, said]).toEqual(["said", "A Caesar cipher shifts letters."]);
    expect(names(sent[0])).toEqual(["take_text"]);
    expect(sent[0]?.messages.slice(1, 4).map((m) => m.role)).toEqual(["user", "assistant", "user"]);
  });
  it("takes a text of the message, but not one that isn’t in it", async () => {
    const sent = model({ calls: [["take_text", { text: "made up" }]] }, { calls: [run("T0", "Base64")] }, { calls: [["take_text", { text: INPUT }]] }, { calls: [run("T0", "Base64")] }, { content: "Done." });
    const bench = new FakeBench();
    const take = vi.fn((text: string) => (text === INPUT ? new AiSearch(INPUT, bench, 0) : null));
    const { events } = await answer({ take, bench }, null);
    expect(take.mock.calls).toEqual([["made up"], [INPUT]]);
    expect(events.filter((e) => e.type === "misstep")).toHaveLength(2);
    expect(names(sent[3])).toContain("run_decoder");
    expect(bench.runs).toHaveLength(1);
  });
  it("goes on from what was written before it was stopped", async () => {
    const sent = model({ content: " the rest." });
    await answer({ said: "Here is" });
    expect(sent[0]?.messages[2]).toMatchObject({ role: "assistant", content: "Here is" });
    expect(String(sent[0]?.messages[3]?.content)).toMatch(/Continue it from exactly where it stops/);
  });
  it("says when the service cut the answer", async () => {
    model({ content: "Half of", finish: "length" });
    expect((await answer()).end).toEqual({ kind: "said", cut: true });
  });
  it("ends at the limit, when it’s stopped, and with an error, and never throws", async () => {
    model({ calls: [run("T0", "Base64")] });
    expect((await answer({ settings: { ...SETTINGS, maxSteps: 3 } })).end).toEqual({ kind: "out_of_steps" });
    const stop = new AbortController();
    stop.abort();
    expect((await answer({ signal: stop.signal })).end).toEqual({ kind: "stopped" });
    model(refusal(401, "Bad key"));
    expect((await answer()).end).toMatchObject({ kind: "error", error: { kind: "key" } });
    model({});
    expect((await answer()).end).toMatchObject({ kind: "error", error: { kind: "bad_reply" } });
  });
  it("may have nothing to add to a card", async () => {
    model({ calls: [run("T0", "Base64")] }, { calls: [run("T1", "caesar"), declare("T2")] }, {});
    const { end, found } = await answer();
    expect([end.kind, found.length]).toEqual(["said", 1]);
  });
  it("says how long to think only if that was set, and explains a model that refuses", async () => {
    const sent = model({ content: "Yes." });
    await answer();
    await answer({ settings: { ...SETTINGS, effort: "high" } });
    expect(sent.map((s) => s.reasoning_effort)).toEqual([undefined, "high"]);
    model(refusal(400, "Unrecognized parameter: reasoning_effort"));
    expect((await answer({ settings: { ...SETTINGS, effort: "high" } })).end).toMatchObject({ kind: "error", error: { kind: "effort" } });
  });
});
