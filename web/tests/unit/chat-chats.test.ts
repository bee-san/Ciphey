// The chats in the browser's storage, the commands, and a chat as a file and as a link.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { type Chat, Chats, CHATS_KEY, capped, grouped, newChat, OPEN_KEY, TEMPORARY_KEY, titleOf } from "../../src/chat/chats";
import { COMMANDS, commandsFor, expanded, followUps } from "../../src/chat/commands";
import type { CipheyTurn, ReaderTurn, Turn } from "../../src/chat/conversation";
import { fileName, fromFragment, toFragment, toMarkdown } from "../../src/chat/export";
import { readMessage } from "../../src/chat/message";
import { newSession } from "../../src/lib/session";

/** A storage with room for `room` characters. */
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
beforeEach(() => {
  vi.stubGlobal("sessionStorage", storage());
  vi.stubGlobal("localStorage", storage());
});
afterEach(() => vi.unstubAllGlobals());

const reader = (message: string, more: Partial<ReaderTurn> = {}): ReaderTurn => ({ who: "reader", id: `r-${message.slice(0, 20)}`, time: 5, message, at: null, file: null, ...more });
const session = { ...newSession("chat-x", 1, "aGk=", null), answers: [1], ending: "found" as const };
session.nodes.push({ id: 1, parent: 0, decoder: "Base64", key: null, text: "hi", length: 2, onPath: true, plain: "English words" }, { id: 2, parent: 0, decoder: "Reverse", key: null, text: "=kGa", length: 4 });
const answered: CipheyTurn = {
  who: "ciphey",
  id: "c",
  time: 6,
  text: "aGk=",
  crib: "",
  rows: [{ n: 1, title: "Base64", from: null, why: "", note: null, text: "hi", mark: "answer", aside: "", off: false, shown: false, busy: false }],
  asked: 2,
  model: "some/model",
  host: "h",
  baseUrl: "b",
  answer: { plaintext: "hi", reading: null, sure: "High", why: "Short.", accepted: "English words", language: "English", path: [{ title: "Base64", how: "Every 4.", text: "hi" }], others: [], session },
  others: [],
  said: "It says **hi**.",
  end: { kind: "said", cut: false },
};
const chat = (id: string, time: number, turns: Turn[] = [reader(id)], more: Partial<Chat> = {}): Chat => ({ ...newChat(false, id, time), turns, ...more });

describe("the chats", () => {
  it("are kept, opened again in this tab, and removed with a way back", () => {
    const a = chat("a", 1);
    expect(new Chats().put(a)).toBe(true);
    new Chats().put(chat("b", 2));
    const chats = new Chats();
    expect(chats.list.map((c) => c.id)).toEqual(["b", "a"]);
    expect(chats.reopen()?.id).toBe("b");
    const undo = chats.remove("b");
    expect(new Chats().list.map((c) => c.id)).toEqual(["a"]);
    undo();
    undo();
    expect(new Chats().list.map((c) => c.id)).toEqual(["b", "a"]);
    const back = chats.clear();
    expect(localStorage.getItem(CHATS_KEY)).toBeNull();
    back();
    expect(new Chats().list).toHaveLength(2);
    chats.leave();
    expect(chats.reopen()).toBeNull();
  });
  it("keep what another tab added meanwhile", () => {
    const mine = new Chats();
    new Chats().put(chat("theirs", 3));
    mine.put(chat("mine", 1));
    expect(new Chats().list.map((c) => c.id).sort()).toEqual(["mine", "theirs"]);
  });
  it("don’t have a temporary one, which only this tab has", () => {
    const chats = new Chats();
    const it_ = chat("t", 1, [reader("secret")], { temporary: true });
    chats.put(it_);
    expect(localStorage.getItem(CHATS_KEY)).toBeNull();
    expect(chats.reopen()).toEqual(it_);
    it_.temporary = false;
    chats.put(it_);
    expect(sessionStorage.getItem(TEMPORARY_KEY)).toBeNull();
    expect(new Chats().list.map((c) => c.id)).toEqual(["t"]);
    expect(sessionStorage.getItem(OPEN_KEY)).toBe('"t"');
  });
  it("make room by dropping the oldest, but not the open one or those that are pinned", () => {
    const many = [chat("old", 1, [reader("x".repeat(500))]), chat("pinned", 2, [reader("x".repeat(500))], { pinned: true }), chat("new", 9, [reader("x".repeat(500))]), chat("open", 0, [reader("x".repeat(500))])];
    expect(capped(many, "open", 2100).map((c) => c.id)).toEqual(["open", "pinned", "new"]);
    vi.stubGlobal("localStorage", storage(900));
    const chats = new Chats();
    chats.put(chat("a", 1, [reader("x".repeat(300))]));
    expect(chats.put(chat("b", 0, [reader("y".repeat(300))]))).toBe(true);
    expect(new Chats().list.map((c) => c.id)).toEqual(["b"]);
    expect(chats.put(chat("c", 5, [reader("z".repeat(2000))]))).toBe(false);
  });
  it("can be anything in storage", () => {
    localStorage.setItem(CHATS_KEY, JSON.stringify([null, { id: 1 }, { id: "empty", turns: [] }, { id: "ok", time: "x", name: "  ", pinned: 1, turns: [reader("hi")] }]));
    expect(new Chats().list).toEqual([{ id: "ok", name: null, time: 0, pinned: false, temporary: false, linked: false, turns: [reader("hi")] }]);
    localStorage.setItem(CHATS_KEY, "{");
    expect(new Chats().list).toEqual([]);
  });
  it("are named after their first message, or the file in it", () => {
    expect(titleOf(chat("x", 1, [reader("  Decode\n this ")]))).toBe("Decode this");
    expect(titleOf(chat("x", 1, [reader("a".repeat(80))]))).toBe(`${"a".repeat(60)}…`);
    expect(titleOf(chat("x", 1, [reader("SGk=", { at: [0, 4], file: "a.txt" })]))).toBe("a.txt");
    expect(titleOf(chat("x", 1, [], { name: "Mine" }))).toBe("Mine");
    expect(titleOf(chat("x", 1, []))).toBe("New Chat");
  });
  it("are listed by day, the pinned ones first, and found by what was said in them", () => {
    const now = new Date(2026, 11, 24, 12);
    const ago = (days: number) => new Date(2026, 11, 24 - days, 9).getTime();
    const all = [chat("today", ago(0)), chat("yesterday", ago(1)), chat("week", ago(5)), chat("month", ago(30), [reader("month"), answered]), chat("pinned", ago(90), undefined, { pinned: true })];
    expect(grouped(all, now).map((g) => [g.label, g.chats.map((c) => c.id).join()])).toEqual([["Pinned", "pinned"], ["Today", "today"], ["Yesterday", "yesterday"], ["Previous 7 Days", "week"], ["Earlier", "month"]]);
    expect(grouped(all, now, " SAYS **hi").flatMap((g) => g.chats.map((c) => c.id))).toEqual(["month"]);
    expect(grouped(all, now, "nothing")).toEqual([]);
  });
});

describe("the commands", () => {
  it("are listed from the slash on, until there’s more", () => {
    expect(commandsFor("/")).toHaveLength(COMMANDS.length);
    expect(commandsFor("/De").map((c) => c.name)).toEqual(["decode"]);
    for (const typed of ["", "a/", "/decode ", "/decode x", "/nope", "//"]) expect(commandsFor(typed), typed).toEqual([]);
  });
  it("are words when they’re sent", () => {
    expect(expanded("/decode aGk=\nx")).toBe("Decode this: aGk=\nx");
    expect(expanded("/HARDER")).toMatch(/^Try harder: /);
    expect(expanded("/explain please")).toMatch(/gave it away\. please$/);
    for (const other of ["/etc/passwd", "/nope x", "decode"]) expect(expanded(other)).toBe(other);
  });
  it("say something about the text there is, and don’t bring one", () => {
    const sent = [...COMMANDS.filter((c) => !c.message.endsWith(" ")).map((c) => c.message), ...[{ ...answered, answer: null }, answered, { ...answered, answer: null, rows: [] }].flatMap((t) => followUps(t).map((f) => f.message))];
    for (const message of sent) expect(readMessage(message, true).at, message).toBeNull();
    for (const { message } of followUps({ ...answered, answer: null, text: null })) expect(readMessage(message).at, message).toBeNull();
    expect(followUps({ ...answered, end: { kind: "stopped" } })).toEqual([]);
  });
});

describe("a chat as a file", () => {
  it("has the messages, the card and what was written, and texts can’t end their code blocks", () => {
    const md = toMarkdown(chat("x", 1, [reader("What is this? ```x", { at: [14, 18] }), answered]), "en");
    expect(md).toContain("# What is this? \\`\\`\\`x\n");
    expect(md).toContain("What is this?\n\n````text\n```x\n````");
    expect(md).toContain("**Plaintext:**\n\n```text\nhi\n```");
    expect(md).toContain("1. **Base64**: Every 4.");
    expect(md).toContain("## Ciphey, with some/model (");
    expect(md).toContain("It says **hi**.");
    expect(fileName(chat("x", 1, [reader("What is this?!")]))).toBe("ciphey-what-is-this.md");
    expect(fileName(chat("x", 1, [reader("これ")]))).toBe("ciphey-chat.md");
  });
});

describe("a chat as a link", () => {
  it("opens as a copy that isn’t in the history, with the card and without the steps", async () => {
    const fragment = await toFragment(chat("x", 1, [reader("What is this? aGk=", { at: [14, 18] }), answered], { name: "Mine" }));
    expect(fragment).toMatch(/^chat=[\w-]+$/);
    const back = await fromFragment(`#${fragment}`);
    expect(back).toMatchObject({ name: "Mine", temporary: true, linked: true, turns: [{ message: "What is this? aGk=", at: [14, 18] }, { said: "It says **hi**.", rows: [], answer: { plaintext: "hi" } }] });
    expect(back?.id).not.toBe("x");
    // Only the way to the plaintext
    expect((back?.turns[1] as CipheyTurn).answer?.session.nodes.map((n) => n.decoder)).toEqual([null, "Base64"]);
  });
  it("isn’t made of a chat that is too long, and a broken one opens nothing", async () => {
    let seed = 1;
    const next = () => (seed = (seed * 48271) % 2147483647);
    const noise = Array.from({ length: 30_000 }, () => String.fromCharCode(33 + (next() % 90))).join("");
    expect(await toFragment(chat("x", 1, [reader(noise)]))).toBeNull();
    for (const bad of ["#input=x", "#chat=", "#chat=!!", "#chat=AAAA", "#chat=a"]) expect(await fromFragment(bad), bad).toBeNull();
  });
  it("doesn’t unpack more than a chat can be", async () => {
    const bomb = await toFragment(chat("x", 1, [reader("a".repeat(3_000_000))]));
    expect(bomb).not.toBeNull();
    expect(await fromFragment(`#${bomb}`)).toBeNull();
  });
});
