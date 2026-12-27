import { afterEach, describe, expect, it, vi } from "vitest";
import { mainPath, noPicture, pictureName, pictureOf } from "../../src/lib/picture";
import { newSession, parseHistory, type Session, type SessionNode, Tree, trimmed } from "../../src/lib/session";
import { copyText } from "../../src/shell/dom";

const made = (decoder: string, text: string, key: string | null = null) => ({ decoder, key, text, length: Array.from(text).length });
const accept = (tree: Tree, node: SessionNode, as = "English words") => {
  node.plain = as;
  tree.markPath(node.id);
  tree.session.answers.push(node.id);
};
const english = () => "English Checker";
/** Its boxes, as `Base64 < Input`, with a tick at the answers. */
const drawn = (tree: Tree) => {
  const nodes = pictureOf(tree, english);
  const name = (id: number | null) => nodes.find((n) => n.id === id)?.decoder ?? "Input";
  return nodes.map((n) => `${n.checker ? "✓ " : ""}${n.parent === null ? "Input" : `${n.decoder} < ${name(n.parent)}`}`);
};

/** Base64, then Caesar 13, with other texts tried before each. */
function twoSteps(): Tree {
  const tree = new Tree(newSession("s", 0, "dXJ5eWIgamJleXE=", null));
  tree.add(0, made("Reverse", "=EXelJmagIWe5JXd"));
  const base64 = tree.add(0, made("Base64", "uryyb jbeyq"));
  tree.add(base64.id, made("caesar", "vszzc kcfzr", "1"));
  accept(tree, tree.add(base64.id, made("caesar", "hello world", "13")));
  tree.session.ending = "found";
  return tree;
}

describe("the picture of the steps", () => {
  it("has the way to the answer first, then every other text tried", () => {
    const tree = twoSteps();
    expect(pictureOf(tree, english)).toEqual([
      { id: 0, parent: null, decoder: null, key: null, text: "dXJ5eWIgamJleXE=", length: 16, onPath: true, checker: null },
      { id: 2, parent: 0, decoder: "Base64", key: null, text: "uryyb jbeyq", length: 11, onPath: true, checker: null },
      { id: 4, parent: 2, decoder: "caesar", key: "13", text: "hello world", length: 11, onPath: true, checker: "English Checker" },
      { id: 1, parent: 0, decoder: "Reverse", key: null, text: "=EXelJmagIWe5JXd", length: 16, onPath: false, checker: null },
      { id: 3, parent: 2, decoder: "caesar", key: "1", text: "vszzc kcfzr", length: 11, onPath: false, checker: null },
    ]);
  });

  it("has the page’s main answer before one found earlier", () => {
    const tree = twoSteps();
    const byHand = tree.add(0, { ...made("Base32", "an answer"), byHand: true });
    accept(tree, byHand);
    tree.session.answers.reverse();
    expect(drawn(tree)).toEqual(["Input", "✓ Base32 < Input", "Reverse < Input", "Base64 < Input", "caesar < Base64", "✓ caesar < Base64"]);
  });

  it("puts every text after the one it was made from", () => {
    const tree = twoSteps();
    // A later answer, under a text that was tried early
    accept(tree, tree.add(1, made("Base64", "another answer")));
    tree.session.answers.reverse();
    const ids = pictureOf(tree, english).map((n) => n.id);
    expect(ids).toHaveLength(tree.session.nodes.length);
    for (const n of tree.session.nodes) if (n.parent !== null) expect(ids.indexOf(n.parent)).toBeLessThan(ids.indexOf(n.id));
  });

  it("is one box for a text that wasn’t decoded, ticked if it was accepted", () => {
    const plain = new Tree(newSession("s", 0, "hello there", null));
    accept(plain, plain.get(0) as SessionNode);
    expect(drawn(plain)).toEqual(["✓ Input"]);
    const identified = (kind: "sure" | "hash" | "text") => {
      const tree = new Tree(newSession("s", 0, "some text", null));
      tree.session.identity = { label: "It", kind, about: "" };
      return pictureOf(tree, english).map((n) => n.checker);
    };
    expect(identified("sure")).toEqual(["pyWhat"]);
    // The page knows alphabets by itself
    const alphabet = new Tree(newSession("s", 0, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", null));
    alphabet.session.identity = { label: "Base32 alphabet", kind: "sure", about: "" };
    expect(pictureOf(alphabet, english)[0]?.checker).toBe("Ciphey");
    // A hash is no plaintext, and a token's contents are the answer
    expect(identified("hash")).toEqual([null]);
    expect(identified("text")).toEqual([null]);
  });

  it("has the start of a long text, without cutting an emoji in half", () => {
    const tree = new Tree(newSession("s", 0, "🔑".repeat(1500), null));
    const [input] = pictureOf(tree, english);
    expect(input?.text).toBe("🔑".repeat(1000));
    expect(input?.length).toBe(1500);
  });

  it("can be drawn of a text from the history, which doesn’t say who accepted it", () => {
    const [kept] = parseHistory(JSON.parse(JSON.stringify([trimmed(twoSteps().session)])));
    const nodes = pictureOf(new Tree(kept as Session), () => undefined);
    expect(nodes.map((n) => n.text)).toEqual(pictureOf(twoSteps(), english).map((n) => n.text));
    expect(nodes.map((n) => n.checker)).toEqual([null, null, "Ciphey", null, null]);
  });

  it("leads to what was decoded by hand if there is no answer", () => {
    const tree = new Tree(newSession("s", 0, "abc", null));
    tree.add(0, made("Reverse", "cba"));
    expect(mainPath(tree).map((n) => n.id)).toEqual([0]);
    tree.markPath(tree.add(0, { ...made("atbash", "zyx"), byHand: true }).id);
    expect(mainPath(tree).map((n) => n.decoder)).toEqual([null, "atbash"]);
  });
});

describe("noPicture", () => {
  it("says why when nothing was found", () => {
    const { session } = new Tree(newSession("s", 0, "abc", null));
    expect(noPicture(session, true)).toBe("No answer yet");
    expect(noPicture(session, false)).toBe("No answer was found");
  });

  it("is null for an answer, what the text is, or a step by hand", () => {
    expect(noPicture(twoSteps().session, false)).toBeNull();
    // With Find every answer, the search goes on after the first
    expect(noPicture(twoSteps().session, true)).toBeNull();
    const identified = newSession("s", 0, "abc", null);
    identified.identity = { label: "It", kind: "hash", about: "" };
    expect(noPicture(identified, false)).toBeNull();
    const byHand = new Tree(newSession("s", 0, "abc", null));
    byHand.add(0, { ...made("Reverse", "cba"), byHand: true });
    expect(noPicture(byHand.session, false)).toBeNull();
  });
});

describe("pictureName", () => {
  const named = (answer: string) => {
    const tree = new Tree(newSession("s", new Date(2026, 11, 23, 9, 5, 0).getTime(), "x", null));
    accept(tree, tree.add(0, made("Base64", answer)));
    return pictureName(tree.session);
  };

  it("has the first words of the answer", () => {
    expect(named("CIPHEY DECODES MORSE CODE AS WELL")).toBe("ciphey-ciphey-decodes-morse-code-as-well.svg");
    expect(named("the quick brown fox jumps over the lazy dog, twice")).toBe("ciphey-the-quick-brown-fox-jumps-over-the-lazy.svg");
    expect(named("Привет, мир!")).toBe("ciphey-привет-мир.svg");
    expect(named("a".repeat(100))).toBe(`ciphey-${"a".repeat(40)}.svg`);
  });

  it("has nothing in it that a file’s name can’t have", () => {
    expect(named('../../etc/passwd\0 <a:b|c?*"\\>\r\n')).toBe("ciphey-etc-passwd-a-b-c.svg");
  });

  it("has the time if there is no answer, or no word in it", () => {
    expect(named("?!")).toBe("ciphey-2026-12-23-09-05-00.svg");
    const { session } = new Tree(newSession("s", new Date(2026, 0, 2, 13, 4, 5).getTime(), "AKIA", null));
    expect(pictureName(session)).toBe("ciphey-2026-01-02-13-04-05.svg");
  });
});

describe("copyText with a text that is still being made", () => {
  afterEach(() => vi.unstubAllGlobals());
  const stub = () => {
    const written: Array<Record<string, Promise<Blob>>> = [];
    vi.stubGlobal("ClipboardItem", class { constructor(readonly data: Record<string, Promise<Blob>>) {} });
    vi.stubGlobal("navigator", {
      clipboard: {
        write: async ([item]: Array<{ data: Record<string, Promise<Blob>> }>) => {
          written.push(item?.data ?? {});
          await item?.data["text/plain"];
        },
      },
    });
    return written;
  };

  it("asks for the clipboard at once, as Safari wants", async () => {
    const written = stub();
    let finish = (_: string): void => {};
    const done = copyText(new Promise<string>((r) => (finish = r)));
    expect(written).toHaveLength(1);
    finish("<svg/>");
    expect(await done).toBe(true);
    expect(await (await written[0]?.["text/plain"])?.text()).toBe("<svg/>");
  });

  it("says so if the text can’t be made", async () => {
    stub();
    expect(await copyText(Promise.reject(new Error("no")))).toBe(false);
  });
});
