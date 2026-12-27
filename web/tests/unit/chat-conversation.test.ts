// The conversation: what a run is told of it, how an answer is kept, and what is read back.
import { describe, expect, it } from "vitest";
import { AiError } from "../../src/ai/client";
import { AiSearch, type Doing } from "../../src/ai/search";
import { markedPath, rowOf } from "../../src/ai/step-row";
import { Steps } from "../../src/ai/steps";
import type { Plaintext } from "../../src/ai/talk";
import { parseCall } from "../../src/ai/tools";
import { type Answer, answerOf, beforeOf, type CipheyTurn, cribOf, endOf, knownOf, lastText, messageOf, othersOf, parseTurns, type ReaderTurn, type Turn } from "../../src/chat/conversation";
import { PROMPTS } from "../../src/chat/examples";
import { readMessage } from "../../src/chat/message";
import { FakeBench, INPUT, PLAIN, shift } from "./fake-bench";

const signal = new AbortController().signal;

/** Does what the model called for, as a run does. */
async function act(steps: Steps, name: Doing["tool"], args: Record<string, unknown>): Promise<void> {
  const action = parseCall({ id: "", type: "function", function: { name, arguments: JSON.stringify({ why: "Because.", ...args }) } }) as Doing;
  steps.begin(action);
  const { made, of } = await steps.search.act(action, signal);
  steps.end({ type: "result", action, made, of, error: null, failed: false });
}
const found = (search: AiSearch, node: number): Plaintext => ({ kind: "plaintext", node, plaintext: search.answer(node, "the AI’s answer").text, reading: null, confidence: 0.9, why: "It’s a greeting." });

/** The answer of a run that got from INPUT to PLAIN. */
async function solved(): Promise<{ answer: Answer; steps: Steps; bench: FakeBench }> {
  const bench = new FakeBench();
  const steps = new Steps(new AiSearch(INPUT, bench, 0), () => bench.list);
  await act(steps, "run_decoder", { text_name: "T0", decoder: "Reverse" });
  await act(steps, "run_decoder", { text_name: "T0", decoder: "Base64" });
  await act(steps, "run_decoder", { text_name: "T2", decoder: "caesar" });
  return { answer: answerOf(found(steps.search, 3), steps, bench.list, "a"), steps, bench };
}

const reader = (message: string, again = false): ReaderTurn => ({ who: "reader", id: message, time: 1, message, at: readMessage(message, again).at, file: null });
const ciphey = (more: Partial<CipheyTurn> = {}): CipheyTurn => ({
  who: "ciphey",
  id: "c",
  time: 2,
  text: null,
  crib: "",
  rows: [],
  asked: 1,
  model: "m",
  host: "",
  baseUrl: "",
  answer: null,
  others: [],
  said: "",
  end: { kind: "said", cut: false },
  ...more,
});

describe("an answer", () => {
  it("has the plaintext, whose word it is, and every decoder on the way with what it did and made", async () => {
    const { answer } = await solved();
    expect(answer).toMatchObject({ plaintext: PLAIN, sure: "High", accepted: "English words", language: "English, with a score of 0.97 out of 1" });
    expect(answer.path.map((s) => [s.title, s.text])).toEqual([["Base64", shift(PLAIN, 13)], ["Caesar, key 13", PLAIN]]);
    expect(answer.path[0]?.how).toMatch(/^Every 4 Base64 characters/);
    expect(answer.path[1]?.how).toMatch(/^Every letter moves on \d+ places? in the alphabet\.$/);
    expect(answer.others).toEqual([]);
  });
  it("has its tree and its answer for the home page", async () => {
    const { session: s } = (await solved()).answer;
    expect(s).toMatchObject({ id: "chat-a", input: INPUT, answers: [3], ending: "found" });
    expect(s.nodes.map((n) => [n.decoder, n.plain ?? null, Boolean(n.onPath)])).toEqual([[null, null, true], ["Reverse", null, false], ["Base64", null, true], ["caesar", "English words", true]]);
  });
  it("names another text that reads as language", async () => {
    const { steps, bench } = await solved();
    const other = { text: PLAIN, chain: "Base64 → Caesar, key 13" };
    expect(answerOf(found(steps.search, 1), steps, bench.list, "a")).toMatchObject({ accepted: null, others: [other] });
    expect(othersOf(steps)).toEqual([other]);
  });
  it("ends with an error as plain data", () => {
    expect(endOf({ kind: "error", error: new AiError("key", "Refused.", "Bad key") })).toEqual({ kind: "error", error: { kind: "key", message: "Refused.", detail: "Bad key" } });
    expect(endOf({ kind: "said", cut: true })).toEqual({ kind: "said", cut: true });
  });
});

describe("what a run is told", () => {
  it("is the pattern in what was said of the text", () => {
    const turns = [reader("It’s a flag that starts with HTCE: U1ZSRFJYdGlZWE5sTmpSOQ==")];
    expect(cribOf(turns)).toBe("(?i)^HTCE");
    expect(knownOf(turns)).toBe("By what was said, the plaintext should match the regular expression (?i)^HTCE");
    expect(knownOf([reader(INPUT)])).toBe("");
  });
  it("has the earlier cards, with what each decoder made", async () => {
    const { answer } = await solved();
    const turns = [reader(`Decode this: ${INPUT}`), ciphey({ text: INPUT, answer }), reader("no, it’s a name", true)];
    expect(knownOf(turns)).toBe(`An earlier card showed "${PLAIN}" as the plaintext: Base64 made "${shift(PLAIN, 13)}", then Caesar, key 13 made "${PLAIN}".`);
    expect(lastText(turns)).toBe(INPUT);
  });
  it("starts over with another text, but not with the first one", () => {
    const first = [reader("it starts with abc"), ciphey(), reader(INPUT)];
    expect(cribOf(first)).toBe("(?i)^abc");
    const next = [...first, ciphey({ text: INPUT }), reader("now decode this: aGVsbG8gdGhlcmU=", true)];
    expect(cribOf(next)).toBe("");
  });
  it("makes the reader’s pattern the checker’s, unless the model has one for a decoder", async () => {
    const bench = new FakeBench();
    const steps = new Steps(new AiSearch(INPUT, bench, 0, "(?i)^hello"), () => bench.list);
    await act(steps, "run_decoder", { text_name: "T0", decoder: "Base64" });
    await act(steps, "run_decoder", { text_name: "T0", decoder: "Base64", must_match: "x" });
    await act(steps, "try_every_decoder", { text_name: "T1" });
    expect(bench.runs.map((r) => r.mustMatch)).toEqual(["(?i)^hello", "x", "(?i)^hello", "(?i)^hello", "(?i)^hello"]);
  });
  it("is the conversation before, by turns and never two of one side in a row", async () => {
    const { answer } = await solved();
    const roles = (turns: Turn[]) => beforeOf(turns).map((m) => `${m.role}: ${m.content}`);
    expect(roles([reader("one"), ciphey({ said: "First." }), reader("two"), ciphey({ answer })])).toEqual(["user: one", "assistant: First.", "user: two", "assistant: (I showed the plaintext in a card.)"]);
    // An answer that was deleted, or never came
    expect(roles([reader("one"), reader("two")])).toEqual(["user: one\n\ntwo", "assistant: (I was interrupted.)"]);
    expect(roles([ciphey({ said: "Lost." }), reader("one"), ciphey({ end: { kind: "stopped" } })])).toEqual(["user: one", "assistant: (I was interrupted.)"]);
  });
  it("leaves out the oldest of a long conversation, and names a long text instead of repeating it", () => {
    const long = Array.from({ length: 40 }, (_, i) => [reader(`${i} ${"words ".repeat(200)}`), ciphey({ said: "Yes." })]).flat();
    const kept = beforeOf(long);
    expect(kept.length).toBeLessThan(80);
    expect(kept[0]?.role).toBe("user");
    expect(kept.at(-2)?.content).toMatch(/^39 /);
    const file: ReaderTurn = { ...reader("x"), message: `What is it?\n\n${"A".repeat(9000)}`, at: [13, 9013], file: "a.txt" };
    expect(messageOf(file)).toBe('What is it?\n\n(the file "a.txt")');
    expect(messageOf({ ...file, file: null })).toBe("What is it?\n\n(a text of 9000 characters)");
  });
});

describe("the conversation read back", () => {
  it("is the same, and a run that was going on has stopped", async () => {
    const { answer, steps } = await solved();
    const rows = steps.list.map((s) => rowOf(steps, s, markedPath(steps, 3, false), 3));
    const turns: Turn[] = [{ ...reader(`Decode this: ${INPUT}`), file: "a.txt" }, ciphey({ text: INPUT, answer, rows, said: "**Yes.**" }), reader("again", true), ciphey({ text: INPUT, end: null, said: "It" })];
    const back = parseTurns(JSON.parse(JSON.stringify(turns)));
    // The input is kept once, and is in the tree again when it's read back
    const nodes = answer.session.nodes.map((n) => ({ ...n, text: n.text || INPUT, onPath: n.onPath || undefined }));
    expect(back.slice(0, 3)).toEqual([turns[0], { ...turns[1], answer: { ...answer, session: { ...answer.session, nodes } } }, turns[2]]);
    expect(back[3]).toMatchObject({ said: "It", end: { kind: "stopped" } });
  });
  it("has today’s words for an answer that was kept with the old ones", async () => {
    const { answer } = await solved();
    const old = { rows: [{ aside: "✓ matches the required text" }], answer: { ...answer, accepted: "matches the required text" } };
    const kept = (crib: string) => parseTurns([{ who: "ciphey", id: "a", crib, ...old }])[0];
    expect(kept("(?i)hello")).toMatchObject({ rows: [{ aside: "✓ contains the known text" }], answer: { accepted: "contains the known text" } });
    expect(kept("(?i)^hello")).toMatchObject({ rows: [{ aside: "✓ matches the known pattern" }], answer: { accepted: "matches the known pattern" } });
  });
  it("can be anything: what isn’t a turn is left out", () => {
    expect(parseTurns("x")).toEqual([]);
    expect(parseTurns([null, 1, { who: "reader", id: "a" }, { who: "nobody", id: "b" }])).toEqual([]);
    expect(parseTurns([{ who: "reader", id: "a", message: "abc", at: [2, 9], time: 1e99, file: "f" }])).toEqual([{ who: "reader", id: "a", time: 0, message: "abc", at: null, file: null }]);
    for (const end of [{ kind: "plaintext" }, { kind: "error", error: { kind: "toString" } }, { kind: "?" }, 5]) {
      expect(parseTurns([{ who: "ciphey", id: "a", end, answer: { plaintext: "x" } }])[0]).toMatchObject({ text: null, rows: [], answer: null, end: { kind: "stopped" } });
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
