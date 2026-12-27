import { afterEach, describe, expect, it, vi } from "vitest";
import { DetailsDialog, type DetailsHost } from "../../src/decode/details-dialog";
import { describe as details, type Detail, fenced, inlineCode, type Known, sections, toJson, toMarkdown } from "../../src/lib/details";
import type { Identified, IdentifyMatch } from "../../src/lib/protocol";
import { newSession, type SessionNode, Tree } from "../../src/lib/session";

const match = (part: Partial<IdentifyMatch>): IdentifyMatch => ({
  id: 0, name: "Email Address", matched: "sam@example.com", rarity: 0.5, description: null, tags: [], link: null, exploit: null, fragment: false, ...part,
});
const found = (...matches: IdentifyMatch[]): Identified => ({ matches, regexes: new Map(matches.map((m) => [m.name, `^(${m.name})$`])), capped: false });

/** notes.txt → Base64 → Caesar 13, with other texts tried, and one decoded further by hand. */
function known(part: Partial<Known> = {}): Known {
  const session = newSession("s", Date.UTC(2026, 11, 22, 12), "Zm56QHJrbnpjeXIucGJ6", "notes.txt");
  const tree = new Tree(session);
  const base64 = tree.add(0, { decoder: "Base64", key: null, text: "fnz@rknzcyr.pbz", length: 15 });
  for (const decoder of ["Reverse", "atbash"]) tree.add(0, { decoder, key: null, text: decoder, length: decoder.length });
  const node = tree.add(base64.id, { decoder: "caesar", key: "13", text: "sam@example.com", length: 15 });
  tree.add(base64.id, { decoder: "caesar", key: "1", text: "emy", length: 3 });
  node.plain = "Email Address";
  tree.add(node.id, { decoder: "rot47", key: "47", text: "D2>o6I2>A=6]4@>", length: 15, byHand: true });
  tree.markPath(node.id);
  session.answers = [node.id];
  session.ending = "found";
  session.inside = [{ name: "Auth0 OAuth Client Secret", matched: "Zm56QHJrbnpjeXIucGJ6" }];
  return {
    url: "https://bee-san.github.io/Ciphey/",
    result: "Decoded: Email Address",
    tree,
    node,
    text: node.text,
    before: base64.text,
    decoder: { name: "caesar", tags: ["caesar", "shift"], description: "Shifts every letter.", link: "https://en.wikipedia.org/wiki/Caesar_cipher", aliases: ["rot13"], keyFormat: null },
    accepted: { checker: "lemmeknow", checkerName: "LemmeKnow Checker", description: "Email Address", confidence: 0.5, deepPass: false, elapsedMs: 1234 },
    found: {
      ...found(
        match({ id: 0, name: "Uniform Resource Locator (URL)", matched: "example.com", rarity: 0.7, tags: ["Identifiers", "URL"], link: "https://look.example/example.com", fragment: true }),
        match({ id: 1, description: "An [link=https://a.example/]address[/link]", tags: ["Credentials"], exploit: "Run this:\n  $ mail sam\n" }),
      ),
    },
    search: {
      running: false, from: 0, timeout: 7, sensitivity: "high", regex: "sam@", topResults: true, elapsedMs: 2345, tried: 42, note: "The time limit of 7 seconds ended the search.",
      wordLists: [{ name: "names.txt", words: Array.from({ length: 30 }, (_, i) => `name${i}`) }],
    },
    filters: { minRarity: 0.2, maxRarity: 1, ignored: ["Phone Number"] },
    ...part,
  };
}

/** A text of its own: nothing found out about it but `part`. */
function lone(input: string, part: Partial<Known> = {}): Known {
  const tree = new Tree(newSession("s", 0, input, null));
  return known({ tree, node: tree.get(0) as SessionNode, text: input, before: null, decoder: undefined, accepted: undefined, found: found(), search: null, ...part });
}

/** The values of the facts called `label`, wherever they are. */
const values = (d: Detail, label: string) =>
  sections(d)
    .flatMap((s) => [...s.blocks.flatMap((b) => (b.kind === "facts" ? b.facts : [])), ...(s.parts ?? []).flatMap((p) => p.facts)])
    .filter((f) => f.label === label)
    .flatMap((f) => f.value);

/** The content of the code blocks in `markdown`, read as CommonMark does. */
function codeBlocks(markdown: string): string[] {
  const blocks: string[] = [];
  let open: { fence: string; lines: string[] } | null = null;
  for (const line of markdown.split("\n")) {
    if (open) {
      const close = /^(`{3,}) *$/.exec(line);
      if (close && (close[1] as string).length >= open.fence.length) {
        blocks.push(open.lines.join("\n"));
        open = null;
      } else open.lines.push(line);
    } else {
      const start = /^(`{3,})[^`]*$/.exec(line);
      if (start) open = { fence: start[1] as string, lines: [] };
    }
  }
  expect(open).toBeNull();
  return blocks;
}

describe("everything about a box", () => {
  it("has every field, in the words of the page", () => {
    const d = details(known());
    const expected: Record<string, string[]> = {
      "UTF-8 bytes": ["15"],
      "Cut short in the session": ["No"],
      Decoder: ["Caesar"],
      "Decoder’s internal name": ["caesar"],
      Key: ["13"],
      Step: ["2"],
      Rule: ["Every letter moves on 13 places in the alphabet. Ciphey tried all 25 keys."],
      "About the decoder": ["Shifts every letter."],
      "Decoder’s tags": ["caesar, shift"],
      "Read more": ["https://en.wikipedia.org/wiki/Caesar_cipher"],
      "First pieces": ["f → s", "n → a", "z → m", "r → e", "k → x", "c → p"],
      "Decoded further by hand": ["ROT47, key 47: D2>o6I2>A=6]4@>"],
      "Accepted as an answer": ["Email Address"],
      "Accepted by": ["LemmeKnow Checker"],
      Confidence: ["0.50"],
      "Found after": ["1.2 seconds"],
      // The match of the whole text first, although a rarer one is inside it
      "Matched text": ["sam@example.com", "example.com"],
      "Part of a longer word or match": ["No", "Yes"],
      Description: ["An address", "None"],
      Rarity: ["0.50", "0.70"],
      Tags: ["Credentials", "Identifiers, URL"],
      Link: ["None", "https://look.example/example.com"],
      "How to use or check it": ["Run this:\n  $ mail sam", "Unknown"],
      "Regular expression": ["^(Email Address)$", "^(Uniform Resource Locator (URL))$"],
      "Other texts tried at this step": ["2", "1"],
      Note: ["The time limit of 7 seconds ended the search."],
      "Started from": ["The input"],
      "Time used": ["2.3 seconds"],
      "Time limit": ["7 seconds"],
      "Texts tried": ["42"],
      Sensitivity: ["High"],
      "Must match the regular expression": ["sam@"],
      "Find every answer": ["On"],
      "Word lists": [`names.txt (30 words): ${Array.from({ length: 20 }, (_, i) => `name${i}`).join(", ")}, …`],
      "Rarity range of formats": ["0.2 to 1"],
      "Ignored kinds of formats": ["Phone Number"],
      "Formats inside the input": ["Auth0 OAuth Client Secret: Zm56QHJrbnpjeXIucGJ6"],
    };
    for (const [label, want] of Object.entries(expected)) expect(values(d, label), label).toEqual(want);
    expect(sections(d).map((s) => s.title)).toEqual(["Answer", "How It Was Made", "What It Is", "Hash", "Steps", "Search"]);
  });

  it("names the file of an input, and what it was identified as", () => {
    const k = known();
    k.tree.session.identity = { label: "Something", kind: "sure", about: "See [link=https://a.example/]this[/link]." };
    const d = details({ ...k, node: k.tree.get(0) as SessionNode, text: k.tree.session.input, before: null });
    expect(d.made).toBeNull();
    expect(values(d, "File")).toEqual(["notes.txt"]);
    expect(values(d, "Identified as")).toEqual(["Something"]);
    expect(values(d, "About")).toEqual(["See this."]);
  });

  it("lists every hash it could be, with hashcat’s modes", () => {
    const hash = sections(details(lone("5f4dcc3b5aa765d61d8327deb882cf99"))).find((s) => s.title === "Hash");
    expect(hash?.blocks[1]).toEqual({ kind: "facts", facts: [["MD5", 0], ["NTLM", 1000], ["MD4", 900], ["LM", 3000]].map(([label, mode]) => ({ label, value: `Hashcat mode ${mode}` })) });
    expect(toMarkdown(details(lone("hello")))).toContain("## Hash\n\nNot a hash.");
    // A form that ordinary text has too, and here nothing else was found
    expect(toMarkdown(details(lone("lbyjpfdh38hec")))).toContain("DES (Unix)");
  });

  it("says what isn’t known instead of guessing", () => {
    const tree = new Tree(newSession("s", 0, "x", null));
    const node = tree.add(0, { decoder: "Base64", key: null, text: "é".repeat(160), length: 2000 });
    node.plain = "English words";
    const d = details(lone("x", { tree, node, text: null, found: null }));
    expect(values(d, "Characters")[0]).toBe("2,000");
    expect(values(d, "UTF-8 bytes")).toEqual(["Unknown"]);
    expect(values(d, "Cut short in the session")).toEqual(["Yes: only the first 160 characters are kept"]);
    expect(values(d, "Accepted by")).toEqual(["Unknown: the history doesn’t keep it"]);
    const md = toMarkdown(d);
    expect(md).toContain(`${"é".repeat(160)}…`);
    expect(md).toContain("Only the start of this text was kept, so its formats are unknown.");
    expect(values(details(lone("x")), "Search")).toEqual(["Not started"]);
    tree.session.ending = "found";
    expect(values(details(lone("x", { tree })), "Search")).toEqual(["Its settings and time are unknown: the history doesn’t keep them"]);
    expect(toMarkdown(details(lone("x", { found: null })))).toContain("Ciphey couldn’t look for known formats.");
  });

  it("says when only the deep pass found an answer", () => {
    const accepted = (deepPass: boolean) => ({ checker: "english", checkerName: "English Checker", description: "Words", confidence: null, deepPass, elapsedMs: 5 });
    expect(values(details(known({ accepted: accepted(true) })), "Found by")).toEqual(["The deep pass, which tries many pairs of ciphers. Check that it makes sense"]);
    expect(values(details(known({ accepted: accepted(false) })), "Found by")).toEqual([]);
  });

  it("writes out 100 formats and each regular expression once; the JSON has all of them", () => {
    const many = found(...Array.from({ length: 150 }, (_, id) => match({ id, matched: `a${id}@example.com` })));
    const d = details(lone("a long text", { found: many }));
    expect(values(d, "Regular expression").slice(0, 3)).toEqual(["^(Email Address)$", "The same as number 1", "The same as number 1"]);
    expect(values(d, "Matched text")).toHaveLength(100);
    expect(toMarkdown(d)).toContain("150 known formats found. The first 100 are listed here, and Copy JSON has the rest.");
    expect(JSON.parse(toJson(d)).formats).toHaveLength(150);
  });
});

describe("copied as Markdown", () => {
  it("stands on its own: a header, the input, the answer, the steps and every field", () => {
    const d = details(known());
    const md = toMarkdown(d);
    expect(md).toMatch(/^# Ciphey web result\n\nCiphey \(https:\/\/bee-san\.github\.io\/Ciphey\/\)/);
    expect(md).toContain("- **Result:** Decoded: Email Address\n- **Steps:** Base64 → Caesar, key 13");
    expect(md).toContain("## Input\n\n```text\nZm56QHJrbnpjeXIucGJ6\n```\n\n## Answer\n\n```text\nsam@example.com\n```");
    for (const s of sections(d)) {
      expect(md).toContain(`\n## ${s.title}\n`);
      const facts = [...s.blocks.flatMap((b) => (b.kind === "facts" ? b.facts : [])), ...(s.parts ?? []).flatMap((p) => p.facts)];
      for (const f of facts) {
        expect(md).toContain(`**${f.label}:**`);
        for (const v of [f.value].flat()) expect(md, f.label).toContain(v);
      }
    }
  });

  it("gives the answer as well when it’s about another box", () => {
    const k = known();
    const md = toMarkdown(details({ ...k, node: k.tree.get(1) as SessionNode, text: k.before, before: k.tree.session.input }));
    expect(md).toContain("## Answer\n\n```text\nsam@example.com\n```\n\n## Text\n\n```text\nfnz@rknzcyr.pbz\n```");
    // The input is written once
    expect(md).toContain("**Before (20 characters):**\n\nThe same as the input above.");
    expect(toMarkdown(details(lone("zzz")))).toContain("## Answer\n\nNone was found.");
  });

  it("keeps backticks, line breaks and Markdown in a text from getting out of its code block", () => {
    const nasty = "```\n# Not a heading\n````text\n\n\n- `x`\n\n";
    const md = toMarkdown(details(lone(nasty)));
    expect(codeBlocks(md)[0]).toBe(nasty);
    expect(md.split("\n").filter((l) => l.startsWith("# "))).toEqual(["# Ciphey web result", "# Not a heading"]);

    const tree = new Tree(newSession("s", 0, "x", "a`b.txt"));
    const node = tree.add(0, { decoder: "Vigenere", key: "k`e``y", text: nasty, length: nasty.length });
    const decoded = toMarkdown(details(lone("x", { tree, node, text: nasty, before: "x", found: found(match({ matched: "a\n```\nb", description: "*bold* <b>\n# x" })) })));
    expect(codeBlocks(decoded)).toEqual(expect.arrayContaining([nasty, "a\n```\nb"]));
    expect(decoded).toContain("- **Key:** ```k`e``y```");
    expect(decoded).toContain("- **Description:** \\*bold\\* \\<b\\> # x");
  });

  it("fences text with more backticks than it has", () => {
    expect(fenced("a")).toBe("```text\na\n```");
    expect(fenced("a ```` b", "json")).toBe("`````json\na ```` b\n`````");
    expect(inlineCode("plain")).toBe("`plain`");
    expect(inlineCode("`a``")).toBe("``` `a`` ```");
    expect(inlineCode(" a ")).toBe("`  a  `");
    expect(inlineCode("  ")).toBe("`  `");
    expect(inlineCode("")).toBe("(empty)");
  });
});

describe("copied as JSON", () => {
  it("has the same, the matches and the session as they are, and any text unharmed", () => {
    const text = 'a "quoted" `text`\n\\ \u0000 é 🙂';
    const back = JSON.parse(toJson(details(lone(text))));
    expect(back.input).toBe(text);
    expect(back.text).toEqual({ value: text, whole: true, characters: Array.from(text).length, utf8Bytes: Buffer.byteLength(text) });

    const k = known();
    const d = JSON.parse(toJson(details(k)));
    expect(d.source).toBe("Ciphey web result");
    expect(d.answer.value).toBe("sam@example.com");
    expect(d.made).toMatchObject({ decoder: "caesar", name: "Caesar", key: "13", byHand: false, tags: ["caesar", "shift"], before: { value: "fnz@rknzcyr.pbz" } });
    expect(d.formats).toEqual([...(k.found?.matches ?? [])].reverse());
    expect(d.regexes["Email Address"]).toBe("^(Email Address)$");
    expect(d.hashes).toEqual([]);
    expect(d.path.map((p: { name: string; othersTried: number | null }) => [p.name, p.othersTried])).toEqual([["Input", null], ["Base64", 2], ["Caesar", 1]]);
    expect(d.branchesByHand).toHaveLength(1);
    expect(d.accepted).toMatchObject({ as: "Email Address", checker: "lemmeknow", elapsedMs: 1234 });
    // A list can be 1.5 million characters long, so only its first words are there
    expect(d.search).toMatchObject({ timeout: 7, sensitivity: "high", regex: "sam@", topResults: true, tried: 42, wordLists: [{ name: "names.txt", words: 30 }] });
    expect(d.search.wordLists[0].first).toHaveLength(20);
    expect(d.filters).toEqual({ minRarity: 0.2, maxRarity: 1, ignored: ["Phone Number"] });
    expect(d.session).toMatchObject({ id: "s", file: "notes.txt", ending: "found" });
    expect(d.session.nodes).toHaveLength(k.tree.session.nodes.length);
  });
});

// --- The dialog -------------------------------------------------------------------------------

/** As much of the DOM as the dialog uses: these tests run without one. */
class El extends EventTarget {
  children: Array<El | string> = [];
  readonly attrs = new Map<string, string>();
  parent: El | null = null;
  disabled = false;
  open = false;
  constructor(readonly tag: string) {
    super();
  }
  get id(): string {
    return this.attrs.get("id") ?? "";
  }
  get content() {
    return { firstElementChild: new El("svg") };
  }
  get childNodes() {
    return this.children;
  }
  /** Only the dialog's live region is looked for so. */
  querySelector(): El | null {
    return this.all.find((e) => e.attrs.get("role") === "status") ?? null;
  }
  setAttribute(name: string, value: string): void {
    this.attrs.set(name, value);
  }
  append(...nodes: Array<El | string>): void {
    for (const n of nodes) if (typeof n !== "string") n.parent = this;
    this.children.push(...nodes);
  }
  replaceChildren(...nodes: Array<El | string>): void {
    for (const c of this.children) if (typeof c !== "string") c.parent = null;
    this.children = [];
    this.append(...nodes);
  }
  get all(): El[] {
    return this.children.flatMap((c) => (typeof c === "string" ? [] : [c, ...c.all]));
  }
  get textContent(): string {
    return this.children.map((c) => (typeof c === "string" ? c : c.textContent)).join("");
  }
  set textContent(text: string) {
    this.replaceChildren(text);
  }
  get isConnected(): boolean {
    return this === page || (this.parent?.isConnected ?? false);
  }
  focus(): void {
    if (this.isConnected) focused = this;
  }
  click(): void {
    if (!this.disabled) this.dispatchEvent(new Event("click"));
  }
  showModal(): void {
    this.open = true;
  }
  close(): void {
    this.open = false;
    this.dispatchEvent(new Event("close"));
  }
}
let page = new El("body");
let focused: El | null = null;

describe("the details dialog", () => {
  function setUp(whole: DetailsHost["whole"] = async (_, n) => n.text) {
    page = new El("body");
    focused = null;
    const [dialog, opener] = [new El("dialog"), new El("button")];
    opener.setAttribute("id", "details-open");
    page.append(opener, dialog);
    const written: string[] = [];
    vi.stubGlobal("window", globalThis);
    vi.stubGlobal("navigator", { clipboard: { writeText: async (t: string) => void written.push(t) } });
    vi.stubGlobal("document", {
      createElement: (tag: string) => new El(tag),
      createTextNode: (t: string) => t,
      getElementById: (id: string) => page.all.find((e) => e.id === id) ?? null,
      querySelectorAll: () => (dialog.open ? [dialog] : []), // "dialog[open]"
    });
    const k = known();
    const closed = vi.fn();
    const host: DetailsHost = { known: () => k, whole, identify: async () => k.found as Identified, picture: () => [], share: () => new El("button") as unknown as HTMLElement, closed };
    const view = new DetailsDialog(dialog as unknown as HTMLDialogElement, host);
    const show = () => view.show(k.tree, k.node, opener as unknown as HTMLElement);
    const button = (label: string) => dialog.all.find((e) => e.tag === "button" && (e.textContent === label || e.attrs.get("aria-label") === label)) as El;
    return { k, dialog, opener, written, closed, show, button };
  }
  afterEach(() => vi.unstubAllGlobals());

  it("opens on its heading, and copies once everything is known", async () => {
    const { dialog, written, show, button, k } = setUp();
    const done = show();
    expect(dialog.open).toBe(true);
    expect(focused?.textContent).toBe("Details: Caesar");
    expect(dialog.textContent).toContain("Step 2. Decoded: Email Address");
    expect(dialog.textContent).toContain("Looking for known formats…");
    const copies = ["Copy Details", "Copy JSON", "Copy Text"].map(button);
    expect(copies.map((b) => b.disabled)).toEqual([true, true, true]);
    await done;
    const d = details(k);
    for (const s of sections(d)) expect(dialog.all.some((e) => e.tag === "h3" && e.textContent === s.title), s.title).toBe(true);
    expect(dialog.all.find((e) => e.tag === "pre")?.textContent).toBe(toJson(d));
    for (const b of copies) b.click();
    await vi.waitFor(() => expect(written).toEqual([toMarkdown(d), toJson(d), "sam@example.com"]));
    // Said inside the dialog: a screen reader can't hear the page behind it
    await vi.waitFor(() => expect(dialog.querySelector()?.textContent).toBe("Text copied"));
  });

  it("closes with its button or Escape, and puts the focus back", async () => {
    const { dialog, opener, closed, show, button } = setUp();
    await show();
    button("Close").click();
    expect([dialog.open, dialog.children.length, closed.mock.calls.length]).toEqual([false, 0, 1]);
    expect(focused).toBe(opener);
    // The answer was drawn again while the dialog was open: its new button gets the focus
    await show();
    const again = new El("button");
    again.setAttribute("id", "details-open");
    page.replaceChildren(again, dialog);
    dialog.close(); // as the browser does for Escape
    expect(focused).toBe(again);
  });

  it("drops an answer that comes after it was closed", async () => {
    const waiting: Array<(text: string) => void> = [];
    const { dialog, show } = setUp(() => new Promise((r) => waiting.push(r)));
    const done = show();
    dialog.close();
    for (const answer of waiting) answer("late");
    await done;
    expect(dialog.children).toEqual([]);
  });
});
