// The conversation: what a run is told of it, how a run's outcome is kept, and what is read back.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AiError } from "../../src/ai/client";
import type { Outcome } from "../../src/ai/run";
import { AiSearch } from "../../src/ai/search";
import { markedPath, rowOf } from "../../src/ai/step-row";
import { Steps } from "../../src/ai/steps";
import { parseCall } from "../../src/ai/tools";
import { CHAT_KEY, type CipheyTurn, cribOf, type End, endOf, hintOf, keep, lastText, loadTurns, parseTurns, type Turn } from "../../src/chat/conversation";
import { PROMPTS } from "../../src/chat/examples";
import { readMessage } from "../../src/chat/message";
import type { Doing } from "../../src/ai/search";
import { handOffSteps, pickUpSteps } from "../../src/shell/handoff";
import { FakeBench, INPUT, PLAIN, shift } from "./fake-bench";

const signal = new AbortController().signal;

/** Does what the model called for, as a run does. */
async function act(steps: Steps, name: Doing["tool"], args: Record<string, unknown>): Promise<void> {
  const action = parseCall({ id: "", type: "function", function: { name, arguments: JSON.stringify({ why: "Because.", ...args }) } }) as Doing;
  steps.begin(action);
  const { made, of } = await steps.search.act(action, signal);
  steps.end({ type: "result", action, made, of, error: null, failed: false });
}
const found = (search: AiSearch, node: number): Outcome => ({ kind: "plaintext", node, plaintext: search.answer(node, "the AI’s answer").text, reading: null, confidence: 0.9, why: "It’s a greeting." });

/** The end of a run that got from INPUT to PLAIN. */
async function solved(): Promise<{ end: Extract<End, { kind: "plaintext" }>; steps: Steps; bench: FakeBench }> {
  const bench = new FakeBench();
  const steps = new Steps(new AiSearch(INPUT, bench, 0), () => bench.list);
  await act(steps, "run_decoder", { text_name: "T0", decoder: "Reverse" });
  await act(steps, "run_decoder", { text_name: "T0", decoder: "Base64" });
  await act(steps, "run_decoder", { text_name: "T2", decoder: "caesar" });
  return { end: endOf(found(steps.search, 3), steps, bench.list, "a") as Extract<End, { kind: "plaintext" }>, steps, bench };
}

const reader = (message: string, again = false): Turn => ({ who: "reader", id: message, message, at: readMessage(message, again).at });
const ciphey = (text: string | null, end: End | null): CipheyTurn => ({ who: "ciphey", id: "c", text, crib: "", rows: [], asked: 1, host: "", baseUrl: "", end });

/** A sessionStorage with room for `room` characters. */
function storage(room = Infinity) {
  const kept = new Map<string, string>();
  return {
    getItem: (key: string) => kept.get(key) ?? null,
    setItem: (key: string, value: string) => {
      if (value.length > room) throw new Error("QuotaExceededError");
      kept.set(key, value);
    },
    removeItem: (key: string) => void kept.delete(key),
  };
}
beforeEach(() => vi.stubGlobal("sessionStorage", storage()));
afterEach(() => vi.unstubAllGlobals());

describe("the end of a run", () => {
  it("has the plaintext, whose word it is, and every decoder on the way with what it did and made", async () => {
    const { end } = await solved();
    expect(end).toMatchObject({ plaintext: PLAIN, sure: "High", accepted: "English words", language: "English, with a score of 0.97 out of 1" });
    expect(end.path.map((s) => [s.title, s.text])).toEqual([["Base64", shift(PLAIN, 13)], ["Caesar, key 13", PLAIN]]);
    expect(end.path[0]?.how).toMatch(/^Every 4 Base64 characters/);
    expect(end.path[1]?.how).toMatch(/Ciphey tried all 25 keys/);
    expect(end.others).toEqual([]);
  });
  it("goes to the home page with its tree and its answer", async () => {
    const { end } = await solved();
    handOffSteps(end.session);
    const s = pickUpSteps();
    expect(s).toMatchObject({ id: "chat-a", input: INPUT, answers: [3], ending: "found" });
    expect(s?.nodes.map((n) => [n.decoder, n.plain ?? null, Boolean(n.onPath)])).toEqual([[null, null, true], ["Reverse", null, false], ["Base64", null, true], ["caesar", "English words", true]]);
    // Once
    expect(pickUpSteps()).toBeNull();
  });
  it("names another text that reads as language", async () => {
    const { steps, bench } = await solved();
    expect(endOf(found(steps.search, 1), steps, bench.list, "a")).toMatchObject({ accepted: null, others: [{ text: PLAIN, chain: "Base64 → Caesar, key 13" }] });
    expect(endOf({ kind: "gave_up", why: "No." }, steps, bench.list, "a")).toEqual({ kind: "gave_up", why: "No.", others: [{ text: PLAIN, chain: "Base64 → Caesar, key 13" }] });
  });
  it("keeps what an error says, as plain data", async () => {
    const { steps, bench } = await solved();
    expect(endOf({ kind: "error", error: new AiError("key", "Refused.", "Bad key") }, steps, bench.list, "a")).toEqual({ kind: "error", error: { kind: "key", message: "Refused.", detail: "Bad key" } });
  });
});

describe("what a run is told", () => {
  it("is what was said of the text, and the pattern in it", () => {
    const turns = [reader("It’s a flag that starts with HTCE: U1ZSRFJYdGlZWE5sTmpSOQ==")];
    expect(cribOf(turns)).toBe("(?i)^HTCE");
    expect(hintOf(turns)).toBe('The person who asked said: "It’s a flag that starts with HTCE".\nSo the plaintext should match the regular expression (?i)^HTCE');
    expect(hintOf([reader(INPUT)])).toBe("");
  });
  it("has the earlier answers, and what was replied to them", async () => {
    const { end } = await solved();
    const turns = [reader(`Decode this: ${INPUT}`), ciphey(INPUT, end), reader("no, it’s a name", true)];
    expect(hintOf(turns).split("\n")).toEqual([
      'The person who asked said: "Decode this".',
      `An earlier search took "${PLAIN}" for the plaintext, by Base64, then Caesar, key 13.`,
      'To that, the person who asked said: "no, it’s a name".',
      "Find the plaintext that fits what was said since. It can be the same one again, if that fits.",
    ]);
    expect(lastText(turns)).toBe(INPUT);
  });
  it("starts over with another text, but not with the first one", () => {
    const first = [reader("it starts with abc"), ciphey(null, { kind: "no_text" }), reader(INPUT)];
    expect(cribOf(first)).toBe("(?i)^abc");
    const next = [...first, ciphey(INPUT, { kind: "gave_up", why: "", others: [] }), reader("now decode this: aGVsbG8gdGhlcmU=", true)];
    expect(cribOf(next)).toBe("");
    expect(hintOf(next)).toBe('The person who asked said: "now decode this".');
  });
  it("makes the reader’s pattern the checker’s, unless the model has one for a decoder", async () => {
    const bench = new FakeBench();
    const steps = new Steps(new AiSearch(INPUT, bench, 0, "(?i)^hello"), () => bench.list);
    await act(steps, "run_decoder", { text_name: "T0", decoder: "Base64" });
    await act(steps, "run_decoder", { text_name: "T0", decoder: "Base64", must_match: "x" });
    await act(steps, "try_every_decoder", { text_name: "T1" });
    expect(bench.runs.map((r) => r.mustMatch)).toEqual(["(?i)^hello", "x", "(?i)^hello", "(?i)^hello", "(?i)^hello"]);
  });
});

describe("the conversation in storage", () => {
  it("is the same when it’s read back, and a run that was going on has stopped", async () => {
    const { end, steps } = await solved();
    const rows = steps.list.map((s) => rowOf(steps, s, markedPath(steps, 3, false), 3));
    const turns: Turn[] = [reader(`Decode this: ${INPUT}`), { ...ciphey(INPUT, end), rows }, reader("again", true), ciphey(INPUT, null)];
    keep(turns);
    const back = loadTurns();
    // The input is kept once, and is in the tree again when it's read back
    const nodes = end.session.nodes.map((n) => ({ ...n, text: n.text || INPUT, onPath: n.onPath || undefined }));
    expect(back.slice(0, 3)).toEqual([turns[0], { ...turns[1], end: { ...end, session: { ...end.session, nodes } } }, turns[2]]);
    expect(back[3]).toMatchObject({ end: { kind: "stopped" } });
    keep([]);
    expect(sessionStorage.getItem(CHAT_KEY)).toBeNull();
  });
  it("loses its oldest turns when there’s no room", () => {
    vi.stubGlobal("sessionStorage", storage(400));
    keep(["a", "b", "c", "d"].map((x) => reader(x.repeat(150))));
    expect(loadTurns().map((t) => t.id[0])).toEqual(["c", "d"].slice(-loadTurns().length));
    expect(loadTurns().length).toBeGreaterThan(0);
  });
  it("can be anything: what isn’t a turn is left out", () => {
    expect(parseTurns("x")).toEqual([]);
    expect(parseTurns([null, 1, { who: "reader", id: "a" }, { who: "nobody", id: "b" }])).toEqual([]);
    expect(parseTurns([{ who: "reader", id: "a", message: "abc", at: [2, 9] }])).toEqual([{ who: "reader", id: "a", message: "abc", at: null }]);
    for (const end of [{ kind: "plaintext", plaintext: "x" }, { kind: "error", error: { kind: "toString" } }, { kind: "?" }, 5]) {
      expect(parseTurns([{ who: "ciphey", id: "a", end }])[0]).toMatchObject({ text: null, rows: [], end: { kind: "stopped" } });
    }
  });
});

describe("the examples", () => {
  const base64 = (s: string) => Buffer.from(s, "base64").toString();
  const caesar = (s: string, by: number) => s.replace(/[a-z]/gi, (c) => String.fromCharCode(((c.charCodeAt(0) - (c < "a" ? 65 : 97) + by) % 26) + (c < "a" ? 65 : 97)));
  const decode: Record<string, (s: string) => string> = {
    base64,
    caesar: (s) => caesar(s, 23),
    flag: (s) => caesar(base64(s), 13),
    jwt: (s) => base64(s.split(".")[1] as string),
    unknown: (s) => Buffer.from(s.replaceAll(" ", ""), "hex").toString(),
  };
  it.each(PROMPTS)("$id has a text that is found in it, and says $plaintext", ({ id, message, plaintext }) => {
    const { at } = readMessage(message);
    expect(at).not.toBeNull();
    expect(decode[id]?.(message.slice(...(at as [number, number])))).toBe(plaintext);
  });
});
