import { readdirSync, readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";
import { identifies } from "../../src/decode/keys";
import { nameAlphabet } from "../../src/lib/alphabets";
import { toRegex } from "../../src/lib/crib";
import { hashList, nameHash } from "../../src/lib/hashes";
import { aboutDecoder, pairs, rule } from "../../src/lib/how";
import { acceptedAs, explain, identifyByFormat, identifyLocally, insideMatches } from "../../src/lib/identity";
import { BOX, edges, layout } from "../../src/lib/layout";
import type { DecodeResult, IdentifyMatch } from "../../src/lib/protocol";
import { answerOf, capped, chainTo, forgetAnswers, Graft, groupByDay, MAX_SESSIONS, newSession, parseHistory, type Session, summary, Tree, trimmed } from "../../src/lib/session";
import { activeWords, addWords, DEFAULTS, loadSettings, parseLists, parseSettings, parseTags, saveSettings, takeOldCrib, wordsOf } from "../../src/lib/settings";
import { stepList } from "../../src/lib/step-list";

const match = (name: string, matched: string, rarity: number): IdentifyMatch => ({
  id: 0, name, matched, rarity, description: null, tags: [], link: null, exploit: null, fragment: false,
});
const result = (part: Partial<DecodeResult>): DecodeResult => ({
  plaintext: "", nodeId: null, path: [], checker: "english", checkerName: "English Checker", description: "Words", confidence: null, deepPass: false, elapsedMs: 1, ...part,
});
const step = (decoder: string, text: string, key: string | null = null) => ({ decoder, key, text, checker: null, checkerName: null, description: null, confidence: null });

describe("identifies", () => {
  const press = (part: Partial<Parameters<typeof identifies>[0]>, inBox = true) =>
    identifies({ key: "Enter", shiftKey: false, ctrlKey: false, metaKey: false, altKey: false, isComposing: false, keyCode: 13, ...part }, inBox);
  it("takes Enter in the box, but not Shift+Enter or another key", () => {
    expect(press({})).toBe(true);
    expect(press({ shiftKey: true })).toBe(false);
    expect(press({ altKey: true })).toBe(false);
    expect(press({ key: "a", keyCode: 65 })).toBe(false);
  });
  it("takes Ctrl+Enter and ⌘+Enter anywhere, and Enter only in the box", () => {
    expect(press({ ctrlKey: true }, false)).toBe(true);
    expect(press({ metaKey: true }, false)).toBe(true);
    expect(press({}, false)).toBe(false);
  });
  it("leaves the Enter that picks a word to the input method", () => {
    expect(press({ isComposing: true, keyCode: 229 })).toBe(false);
    expect(press({ keyCode: 229 })).toBe(false); // Safari
  });
});

describe("nameHash", () => {
  const names = (t: string) => nameHash(t).map((h) => h.name);
  it("names hashes by length and prefix, the likeliest first", () => {
    expect(names("5f4dcc3b5aa765d61d8327deb882cf99")).toEqual(["MD5", "NTLM", "MD4", "LM"]);
    expect(names("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8")[0]).toBe("SHA-1");
    expect(names("5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8")[0]).toBe("SHA-256");
    expect(names("$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW")).toEqual(["bcrypt"]);
    expect(names("*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19")).toEqual(["MySQL 4.1 or later"]);
  });
  it("doesn’t take encoded text, mixed case or padding for a hash", () => {
    expect(names(Buffer.from("sixteen letters!").toString("hex"))).toEqual([]);
    expect(names("5f4DCC3b5aa765d61d8327deb882cf99")).toEqual([]);
    expect(names("0".repeat(32))).toEqual([]);
    expect(names("hello")).toEqual([]);
  });
  it("names a DES hash only for a text nothing was found in", () => {
    // From Discord, and hashcat’s example
    for (const des of ["lbyjpfdh38hec", " 48c/R8JAv757A\n"]) {
      expect(names(des)).toEqual([]);
      expect(nameHash(des, true)).toEqual([{ name: "DES (Unix)", mode: 1500 }]);
    }
    expect(nameHash("1e743ed952f1091ef677b8ffad29ef46", true)[0]).toEqual({ name: "MD5", mode: 0 });
    // Bits left over in the last character, 12 and 14 characters, another alphabet, and a password
    for (const other of ["lbyjpfdh38hed", "lbyjpfdh38he", "lbyjpfdh38hecc", "lbyjpfdh3-hec", "ccccccccccccc", "x4ivygA51F", ""]) {
      expect(nameHash(other, true), other).toEqual([]);
    }
  });
  it("lists hashcat’s modes", () => {
    expect(hashList(nameHash("5f4dcc3b5aa765d61d8327deb882cf99").slice(0, 2))).toBe("MD5 (hashcat 0), NTLM (hashcat 1000)");
  });
});

describe("nameAlphabet", () => {
  // The same cases as in src/agent/alphabet.rs
  const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  const BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const FROM_DISCORD = "Jf2Pk7UqCZvHe1Nj6TpBYuGdzMi5SoAXtFcyLh4Rn9WsEbxKg3Qm8VrDaw";
  const stepped = (order: string, start: number, step: number) => Array.from(order, (_, i) => order[(start + i * step) % order.length]).join("");
  it("knows the one from Discord, and says so instead of decoding it", () => {
    expect(stepped(BASE58, 17, 21)).toBe(FROM_DISCORD);
    expect(identifyLocally(` ${FROM_DISCORD}\n`)).toEqual({
      label: "Base58 alphabet in another order",
      kind: "sure",
      about: "It is every 21st character of the usual order, starting at J. It has each character once, so it isn’t an encoded message but the key to messages written with it.",
    });
  });
  it("names known orders and rules", () => {
    expect(nameAlphabet(BASE58)).toEqual({ name: "Base58 alphabet", order: "the usual order" });
    expect(nameAlphabet("rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz")?.order).toBe("Ripple’s order");
    expect(nameAlphabet(`${BASE64}=`)?.name).toBe("Base64 alphabet");
    expect(nameAlphabet("abcdefghijklmnopqrstuvwxyz234567")?.name).toBe("Base32 alphabet");
    const order = (start: number, step: number) => nameAlphabet(stepped(BASE64, start, step))?.order;
    expect(order(26, 1)).toBe("the usual order, starting at a");
    expect(order(63, 63)).toBe("the usual order backwards, starting at /");
    expect(order(1, 11)).toBe("every 11th character of the usual order, starting at B");
    expect(order(0, 61)).toBe("every 3rd character of the usual order backwards, starting at A");
    expect(nameAlphabet(BASE64.replace("AB", "BA"))).toEqual({ name: "Base64 alphabet in another order", order: null });
  });
  it("takes nothing else for one", () => {
    const others = ["", "=", "é", FROM_DISCORD.slice(1), FROM_DISCORD.replace("aw", "ww"), FROM_DISCORD.repeat(2), "🔑".repeat(16), "5f4dcc3b5aa765d61d8327deb882cf99"];
    for (const other of others) expect(nameAlphabet(other), other).toBeNull();
  });
});

describe("identity", () => {
  it("knows nothing about words", () => {
    expect(identifyLocally("just words")).toBeNull();
  });
  it("knows a Chrome origin trial token by its layout, and when it expires", () => {
    const token = "A7vZI3v+Gz7JfuRolKNM4Aff6zaGuT7X0mf3wtoZTnKv6497cVMnhy03KDqX7kBz/q/iidW7srW31oQbBt4VhgoAAACUeyJvcmlnaW4iOiJodHRwczovL3d3dy5nb29nbGUuY29tOjQ0MyIsImZlYXR1cmUiOiJEaXNhYmxlVGhpcmRQYXJ0eVN0b3JhZ2VQYXJ0aXRpb25pbmczIiwiZXhwaXJ5IjoxNzU3OTgwODAwLCJpc1N1YmRvbWFpbiI6dHJ1ZSwiaXNUaGlyZFBhcnR5Ijp0cnVlfQ==";
    expect(identifyLocally(token)).toMatchObject({ label: "Origin Trial Token", kind: "text" });
    expect(identifyLocally(token)?.about).toContain("This one expired on 16 September 2025.");
    expect(identifyLocally(`${token}\n\nCan u decode this`)).toEqual(identifyLocally(token));
  });
  it("lets only a rare format of the whole text settle what it is", () => {
    const key = "AKIAIOSFODNN7EXAMPLE";
    expect(identifyByFormat(` ${key}\n`, [match("Amazon Web Services Access Key", key, 1)])?.kind).toBe("sure");
    expect(identifyByFormat(key, [match("Auth0 OAuth Client Secret", key, 0.8)])).toBeNull();
    expect(identifyByFormat(`x ${key}`, [match("Amazon Web Services Access Key", key, 1)])).toBeNull();
  });
  it("lists what’s inside a text once, without vague formats and parts of others", () => {
    const text = "mail sam@example.com and 10.0.0.7";
    const found = insideMatches(text, [
      match("Email Address", "sam@example.com", 0.5),
      match("Email Address", "sam@example.com", 0.5),
      match("URL", "example.com", 0.7),
      match("IPv4", "10.0.0.7", 0.7),
      match("Phone Number", "10", 0.2),
    ]);
    expect(found.map((m) => m.name)).toEqual(["Email Address", "IPv4"]);
  });
  it("explains flags and says what accepted a plaintext", () => {
    expect(explain("TryHackMe Flag Format")).toMatch(/hacking competition/);
    expect(explain("Something else", "About it")).toBe("About it");
    expect(explain("Hash with 64 digits, like SHA-256")).toMatch(/fingerprint of some text/);
    expect(acceptedAs({ checker: "english", checkerName: "English Checker", description: "Words" })).toBe("English words");
    const crib = (description: string | null) => acceptedAs({ checker: "regex", checkerName: "Regex Checker", description });
    expect(crib(`Regex matched: ${toRegex({ text: "flag{", isRegex: false })}`)).toBe("contains the known text");
    for (const regex of ["Regex matched: f.ag\\{", "Regex matched: (?i)^THIS", null]) expect(crib(regex)).toBe("matches the known pattern");
    expect(acceptedAs({ checker: "hash_match", checkerName: "Hash Match", description: "A wordlist entry whose hash equals the input hash" })).toBe("the text behind the hash");
    expect(acceptedAs({ checker: "hex_digits", checkerName: "Hex Digits", description: "Hexadecimal digits" })).toBe("Hexadecimal digits");
    expect(acceptedAs({ checker: "hash_shape", checkerName: "Hash Shape", description: "Hash with 32 digits, like MD5" })).toBe("Hash with 32 digits, like MD5");
    expect(acceptedAs({ checker: "lemmeknow", checkerName: "LemmeKnow Checker", description: "Email Address" })).toBe("Email Address");
    expect(acceptedAs({ checker: null, checkerName: "Shiny Checker", description: null })).toBe("Shiny");
  });
});

describe("how a step was decoded", () => {
  it("gives a rule, with the key where there is one", () => {
    expect(rule("caesar", "13")).toBe("Every letter moves on 13 places in the alphabet.");
    expect(rule("caesar", "1")).toMatch(/on 1 place /);
    expect(rule("Binary", null)).toMatch(/8 bits are one byte/);
    expect(rule("Binary", "4 bits")).toMatch(/4 bits are one hexadecimal digit/);
    expect(rule("Hill", null)).toBeNull();
  });
  it("leaves how Ciphey finds a key out of the engine’s descriptions", () => {
    expect(aboutDecoder("Beaufort cipher, P = K − C. Finds the key length and key automatically. Uses Low sensitivity for gibberish detection.")).toBe("Beaufort cipher, P = K − C.");
    expect(aboutDecoder("ROT5 rotates digits by 5; also tries ROT5 with the best-fitting Caesar shift. Uses Low sensitivity for gibberish detection.")).toBe("ROT5 rotates digits by 5.");
    const dir = new URL("../../../src/decoders/", import.meta.url);
    const descriptions = readdirSync(dir).filter((f) => f.endsWith(".rs")).flatMap((file) =>
      [...readFileSync(new URL(file, dir), "utf8").matchAll(/\bdescription: "((?:[^"\\]|\\.)*)"/g)].map((m) => (m[1] as string).replace(/\\\n\s*/g, "")),
    );
    expect(descriptions.length).toBeGreaterThan(100);
    // One that fails here has a new way to say how Ciphey finds the key: add its first words to INSIDE in src/lib/how.ts
    const inside = /sensitivity|cracker\b|quadgram|statistics|annealing|\bchecks the\b|--?wordlist|\bCiphey (tries|finds|reads)/;
    expect(descriptions.map(aboutDecoder).filter((d) => inside.test(d))).toEqual([]);
    expect(descriptions.filter((d) => d !== "" && aboutDecoder(d) === "")).toEqual([]);
  });
  it("matches up the first pieces", () => {
    expect(pairs("Base64", "Q2lwaGV5", "Ciphey")).toEqual([{ from: "Q2lw", to: "Cip" }, { from: "aGV5", to: "hey" }]);
    expect(pairs("Hexadecimal", "0x68 0x69", "hi")).toEqual([{ from: "68", to: "h" }, { from: "69", to: "i" }]);
    expect(pairs("Binary", "01101000 01101001", "hi")).toEqual([{ from: "01101000", to: "h" }, { from: "01101001", to: "i" }]);
    expect(pairs("Binary", "1011 1001 1010", "B9A")).toEqual([{ from: "1011", to: "B" }, { from: "1001", to: "9" }, { from: "1010", to: "A" }]);
    expect(pairs("Morse Code", ".... .. / ....", "HI H")).toEqual([{ from: "....", to: "H" }, { from: "..", to: "I" }]);
    expect(pairs("caesar", "uryyb", "hello").slice(0, 2)).toEqual([{ from: "u", to: "h" }, { from: "r", to: "e" }]);
    expect(pairs("URL", "a%20b%C3%A9", "a bé")).toEqual([{ from: "%20", to: "space" }, { from: "%C3%A9", to: "é" }]);
  });
  it("shows none when they don’t line up", () => {
    expect(pairs("Base64", Buffer.from("héllo wörld").toString("base64"), "héllo wörld")).toEqual([]);
    expect(pairs("URL", "%FF", "?")).toEqual([]);
    expect(pairs("Vigenere", "abc", "xyz")).toEqual([]);
  });
});

/** A session whose search went input → Base64 → Caesar, with other texts tried. */
function searched(): { session: Session; tree: Tree } {
  const session = newSession("s", 1, "aW5wdXQ=", null);
  const tree = new Tree(session);
  const graft = new Graft(tree, 0);
  graft.add([
    { id: 0, parent: null, depth: 0, decoder: null, key: null, text: "aW5wdXQ=", length: 8 },
    { id: 4, parent: 0, depth: 1, decoder: "Reverse", key: null, text: "=QXdw5Wa", length: 8 },
    { id: 7, parent: 0, depth: 1, decoder: "Base64", key: null, text: "vachg", length: 5 },
    ...[1, 2, 3, 4].map((k) => ({ id: 10 + k, parent: 4, depth: 2, decoder: "caesar", key: String(k), text: `t${k}`, length: 2 })),
  ]);
  graft.addResult(result({ plaintext: "input", nodeId: 7, path: [step("Base64", "vachg"), step("caesar", "input", "13")] }), "English words");
  return { session, tree };
}

describe("Session", () => {
  it("puts a search’s texts and its plaintext in one tree", () => {
    const { session, tree } = searched();
    const answer = answerOf(session);
    expect(answer?.text).toBe("input");
    expect(tree.pathTo(answer?.id ?? -1).map((n) => n.decoder)).toEqual([null, "Base64", "caesar"]);
    expect(session.nodes.filter((n) => n.onPath)).toHaveLength(3);
    expect(chainTo(session, answer?.id ?? -1)).toBe("Base64 → Caesar");
    expect(summary(session)).toEqual({ title: "input", detail: "Base64 → Caesar" });
  });
  it("counts a decoder that is used again and again, instead of repeating its name", () => {
    const session = newSession("x", 0, "layers", null);
    const tree = new Tree(session);
    let at = 0;
    for (const decoder of ["Base64", "Base64", "Base64", "caesar", "Base64"]) at = tree.add(at, { decoder, key: null, text: `t${at}`, length: 2 }).id;
    expect(chainTo(session, at)).toBe("Base64 ×3 → Caesar → Base64");
  });
  it("grafts a search run from a box under it, without repeating a text", () => {
    const { session, tree } = searched();
    const from = session.nodes.find((n) => n.decoder === "Reverse")?.id ?? -1;
    const before = session.nodes.length;
    const graft = new Graft(tree, from);
    graft.add([
      { id: 0, parent: null, depth: 0, decoder: null, key: null, text: "=QXdw5Wa", length: 8 },
      { id: 1, parent: 0, depth: 1, decoder: "caesar", key: "1", text: "t1", length: 2 },
      { id: 2, parent: 1, depth: 2, decoder: "Reverse", key: null, text: "1t", length: 2 },
      { id: 9, parent: 8, depth: 2, decoder: "Reverse", key: null, text: "orphan", length: 6 },
    ]);
    expect(session.nodes).toHaveLength(before + 1);
    expect(tree.pathTo(session.nodes.at(-1)?.id ?? -1).map((n) => n.text)).toEqual(["aW5wdXQ=", "=QXdw5Wa", "t1", "1t"]);
    // Already plaintext: the box it was run from is the answer
    expect(graft.addResult(result({ plaintext: "=QXdw5Wa" }), "English words").id).toBe(from);
  });
  it("removes a branch with everything under it, and its marks", () => {
    const { session, tree } = searched();
    const base64 = session.nodes.find((n) => n.decoder === "Base64")?.id ?? -1;
    tree.remove(base64);
    expect(session.answers).toEqual([]);
    expect(tree.get(base64)).toBeUndefined();
    expect(session.nodes.filter((n) => n.onPath).map((n) => n.id)).toEqual([0]);
  });
});

describe("a search without its crib", () => {
  it("starts from the same texts, and none of the answers", () => {
    const { session, tree } = searched();
    const texts = session.nodes.map((n) => n.text);
    session.ending = "found";
    session.possible = [{ text: "a", chain: "b" }];
    forgetAnswers(tree);
    expect(session).toMatchObject({ answers: [], possible: [], ending: null, identity: null });
    expect(session.nodes.map((n) => n.text)).toEqual(texts);
    expect(session.nodes.some((n) => n.plain !== undefined || (n.onPath && n.parent !== null))).toBe(false);
  });
});

describe("history", () => {
  it("comes back from storage as it was", () => {
    const { session } = searched();
    session.ending = "found";
    session.identity = { label: "JSON Web Token", kind: "text", about: "x" };
    const [back] = parseHistory(JSON.parse(JSON.stringify([trimmed(session)])));
    expect(back).toEqual(session);
  });
  it("has the row's words for an answer that was kept with the setting's", () => {
    const plain = (crib?: string) => {
      const nodes = [{ id: 0, parent: null }, { id: 1, parent: 0, decoder: "Base64", text: "flag{a}", length: 7, plain: "matches the required text" }];
      return parseHistory([{ id: "a", at: 1, input: "ZmxhZ3thfQ==", nodes, answers: [1], crib }])[0]?.nodes[1]?.plain;
    };
    expect(plain("(?i)flag\\{")).toBe("contains the known text");
    expect(plain("flag\\{")).toBe("matches the known pattern");
    // From the time of the setting, which was always a regular expression and wasn't kept
    expect(plain()).toBe("matches the known pattern");
  });
  it("keeps the crib, a possible answer and the texts that could be one", () => {
    const { session } = searched();
    session.ending = "found";
    session.crib = "(?i)in";
    session.possible = [{ text: "xinx", chain: "Caesar → Reverse" }];
    session.englishOnly = [0];
    const answer = answerOf(session);
    if (answer) answer.weak = true;
    const [back] = parseHistory(JSON.parse(JSON.stringify([trimmed(session)])));
    expect(back).toEqual(session);
    expect(back && answerOf(back)?.weak).toBe(true);
    // From before there were any, and what isn't one
    const [old] = parseHistory([{ id: "a", at: 1, input: "x", nodes: [], possible: [{ text: 1 }, null, { text: "a", chain: "b" }], crib: 5, englishOnly: ["0", 7] }]);
    expect(old).toMatchObject({ crib: "", possible: [{ text: "a", chain: "b" }], englishOnly: [] });
  });
  it("keeps every path and a few of the other texts, cut short", () => {
    const session = newSession("s", 1, "x", null);
    const tree = new Tree(session);
    for (let i = 0; i < 500; i++) tree.add(0, { decoder: "caesar", key: String(i), text: "t", length: 1 });
    const deep = tree.add(tree.add(0, { decoder: "a", key: null, text: "a", length: 1 }).id, { decoder: "b", key: null, text: "y".repeat(5000), length: 5000 });
    tree.markPath(deep.id);
    const kept = trimmed(session);
    expect(kept.nodes).toHaveLength(43);
    expect(kept.nodes.at(-1)?.text).toHaveLength(160);
    expect(session.nodes).toHaveLength(503);
  });
  it("ignores what isn’t a session", () => {
    expect(parseHistory("x")).toEqual([]);
    expect(parseHistory([null, 3, { id: "a" }, { id: "a", at: "now", input: "x", nodes: [] }])).toEqual([]);
    const [s] = parseHistory([{ id: "a", at: 1, input: "x", ending: "odd", answers: [9, 1], identity: { label: 1 }, nodes: [{ id: 2, parent: 2, decoder: "a", text: "", length: 0 }, { id: 1, parent: 0, decoder: "a", text: "t", length: 1 }] }]);
    expect(s?.nodes.map((n) => n.id)).toEqual([0, 1]);
    expect(s?.answers).toEqual([1]);
    expect(s?.ending).toBe("stopped");
    expect(s?.identity).toBeNull();
  });
  it("drops the oldest over the limits", () => {
    const many = Array.from({ length: 150 }, (_, i) => newSession(`s${i}`, i, "x", null));
    expect(capped(many)).toHaveLength(MAX_SESSIONS);
    expect(capped(many)[0]?.id).toBe("s149");
    expect(capped([newSession("a", 1, "x".repeat(1_500_000), null), newSession("b", 2, "x".repeat(1_500_000), null)]).map((s) => s.id)).toEqual(["b"]);
  });
  it("groups by day in local time, and finds by title, chain or input", () => {
    const now = new Date(2026, 11, 22, 0, 30);
    const at = (d: number, h: number) => new Date(2026, 11, d, h).getTime();
    const list = [newSession("a", at(22, 0), "today", null), newSession("b", at(21, 23), "late", null), newSession("c", at(20, 12), "before", "notes.txt")];
    expect(groupByDay(list, now).map((g) => [g.label, g.sessions.map((s) => s.id)])).toEqual([["Today", ["a"]], ["Yesterday", ["b"]], ["Earlier", ["c"]]]);
    expect(groupByDay(list, now, " NOTES ").map((g) => g.label)).toEqual(["Earlier"]);
    expect(groupByDay(list, now, "nothing like it")).toEqual([]);
  });
});

describe("layout", () => {
  const options = { cap: 60, pathOnly: false, open: new Set<string>() };
  it("draws the way to a plaintext as one row, and folds many texts of one decoder", () => {
    const { tree } = searched();
    const l = layout(tree, 0, options);
    expect(l.boxes.filter((b) => b.onPath).map((b) => [b.x, b.y])).toEqual([[0, 0], [BOX.width + BOX.gapX, 0], [2 * (BOX.width + BOX.gapX), 0]]);
    expect(l.boxes.filter((b) => b.group).map((b) => b.group)).toEqual([{ decoder: "caesar", count: 4 }]);
    const places = l.boxes.map((b) => `${b.x},${b.y}`);
    expect(new Set(places).size).toBe(places.length);
  });
  it("opens a group, draws the path only, and stops at the cap", () => {
    const { tree } = searched();
    const key = layout(tree, 0, options).boxes.find((b) => b.group)?.key ?? "";
    expect(layout(tree, 0, { ...options, open: new Set([key]) }).boxes).toHaveLength(8);
    expect(layout(tree, 0, { ...options, pathOnly: true }).boxes).toHaveLength(3);
    const few = layout(tree, 0, { ...options, cap: 1 });
    expect(few.boxes).toHaveLength(4);
    expect(few.left).toBeGreaterThan(0);
  });
  it("joins each box to its parent", () => {
    const { tree } = searched();
    const lines = edges(layout(tree, 0, options).boxes);
    expect(lines.onPath.match(/M/g)).toHaveLength(2);
    expect(lines.other.match(/M/g)).toHaveLength(2);
  });
});

describe("stepList", () => {
  const options = { cap: 60, pathOnly: false, open: new Set<string>() };
  const rows = (tree: Tree) => {
    const { path, others } = stepList(layout(tree, 0, options).boxes);
    return { path: path.map((r) => [r.number, r.box.node?.decoder, r.from]), others: others.map((r) => [r.number, r.box.node?.decoder ?? r.box.group?.decoder, r.from]) };
  };
  it("numbers the way to a plaintext, and says where the other texts are from", () => {
    const { tree } = searched();
    expect(rows(tree)).toEqual({
      path: [[null, null, null], [1, "Base64", null], [2, "caesar", null]],
      others: [[null, "Reverse", "from the input"], [null, "caesar", "from Reverse"]],
    });
  });
  it("says so when a step wasn’t made from the row above it", () => {
    const { tree } = searched();
    const base64 = tree.children(0).find((n) => n.decoder === "Base64")?.id ?? -1;
    const made = tree.add(base64, { decoder: "atbash", key: null, text: "ezxst", length: 5, byHand: true });
    tree.markPath(made.id);
    expect(rows(tree).path).toEqual([[null, null, null], [1, "Base64", null], [2, "caesar", null], [3, "atbash", "from step 1"]]);
  });
});

describe("settings", () => {
  afterEach(() => vi.unstubAllGlobals());
  it("takes only values that make sense from storage", () => {
    expect(parseSettings(null)).toEqual(DEFAULTS);
    expect(parseSettings({ timeout: 900, sensitivity: "max", minRarity: "1", ignore: ["URL", 3], keepHistory: false, regex: 4 })).toEqual({ ...DEFAULTS, ignore: ["URL"], keepHistory: false });
    expect(parseLists([{ name: "a", words: ["x", 1] }, { name: "empty", words: [] }, 7])).toEqual([{ name: "a", typed: false, on: true, words: ["x"] }]);
  });
  it("hands the required text over to the row once, and not before", () => {
    const kept = new Map<string, string>();
    vi.stubGlobal("localStorage", { getItem: (k: string) => kept.get(k) ?? null, setItem: (k: string, v: string) => void kept.set(k, v) });
    expect(takeOldCrib()).toBe("");
    expect(kept.size).toBe(0);
    kept.set("ciphey-settings", JSON.stringify({ timeout: 9, regex: "flag\\{" }));
    // A shared link was opened first, and a setting changed: it's still to be handed over
    saveSettings({ ...loadSettings(), timeout: 8 });
    expect(takeOldCrib()).toBe("flag\\{");
    expect(takeOldCrib()).toBe("");
    expect(loadSettings()).toEqual({ ...DEFAULTS, timeout: 8 });
    expect(JSON.parse(kept.get("ciphey-settings") ?? "")).not.toHaveProperty("regex");
  });
  it("reads word lists line by line and adds them up", () => {
    expect(wordsOf(" one \r\ntwo\n\none\n")).toEqual(["one", "two"]);
    const typed = addWords(addWords([], ["a"], null), ["a", "b"], null);
    expect(typed).toEqual([{ name: "My words", typed: true, on: true, words: ["a", "b"] }]);
    const both = addWords(addWords(typed, ["x"], "list.txt"), ["b", "y"], "list.txt");
    expect(both).toHaveLength(2);
    expect(activeWords(both)).toEqual(["a", "b", "y"]);
    expect(activeWords(both.map((l) => ({ ...l, on: l.typed })))).toEqual(["a", "b"]);
  });
  it("spells tags as pyWhat does, and says which it doesn’t have", () => {
    expect(parseTags("url, credit card,, Nope", ["URL", "Credit Card"])).toEqual({ tags: ["URL", "Credit Card"], unknown: ["Nope"] });
    expect(parseTags("anything", [])).toEqual({ tags: ["anything"], unknown: [] });
  });
});
