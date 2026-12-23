import { afterEach, describe, expect, it, vi } from "vitest";
import { COMMON_LISTS } from "../../src/decode/common-lists";
import { fetchWords, fitting, type GithubFile, githubFile, listName, MAX_READ_CHARS } from "../../src/decode/github";
import { activeWords, addWords, MAX_LIST_CHARS, parseLists, roomFor, wordChars } from "../../src/lib/settings";

const RAW = "https://raw.githubusercontent.com";
const NAMES: GithubFile = { url: `${RAW}/danielmiessler/SecLists/master/Usernames/Names/names.txt`, from: "danielmiessler/SecLists/Usernames/Names/names.txt" };

/** Answers the next fetch, and returns the mock to see what was asked for. */
function answer(body: BodyInit | null, init: ResponseInit = {}) {
  const mock = vi.fn(async (_url: string, _init?: RequestInit) => new Response(body, { headers: { "content-type": "text/plain; charset=utf-8" }, ...init }));
  vi.stubGlobal("fetch", mock);
  return mock;
}
const errorOf = async (file = NAMES) => {
  const got = await fetchWords(file);
  return "error" in got ? got.error : `no error: ${got.words.length} words`;
};

afterEach(() => vi.unstubAllGlobals());

describe("githubFile", () => {
  it("takes a file’s page, its Raw button’s link and the raw file for the same file", () => {
    for (const link of [
      "https://github.com/danielmiessler/SecLists/blob/master/Usernames/Names/names.txt",
      "https://github.com/danielmiessler/SecLists/raw/master/Usernames/Names/names.txt",
      "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Usernames/Names/names.txt",
      "  https://github.com/danielmiessler/SecLists/blob/master/Usernames/Names/names.txt?plain=1#L10-L20\n",
    ]) {
      expect(githubFile(link), link).toEqual({ file: NAMES });
    }
  });
  it("reads a branch or tag written in full, as the Raw button writes it", () => {
    const from = "o/r/dir/words.txt";
    expect(githubFile("https://github.com/o/r/raw/refs/heads/main/dir/words.txt")).toEqual({ file: { url: `${RAW}/o/r/refs/heads/main/dir/words.txt`, from } });
    expect(githubFile(`${RAW}/o/r/refs/tags/v1/dir/words.txt`)).toEqual({ file: { url: `${RAW}/o/r/refs/tags/v1/dir/words.txt`, from } });
  });
  it("keeps an escaped path in the address, and shows it unescaped", () => {
    expect(githubFile("https://github.com/o/r/blob/main/my%20words%23.txt")).toEqual({ file: { url: `${RAW}/o/r/main/my%20words%23.txt`, from: "o/r/my words#.txt" } });
    expect(githubFile("https://github.com/o/r/blob/main/100%.txt")).toEqual({ file: { url: `${RAW}/o/r/main/100%.txt`, from: "o/r/100%.txt" } });
  });
  it("refuses anything that isn’t an https link to GitHub", () => {
    for (const link of [
      "",
      "names.txt",
      "github.com/o/r/blob/main/a.txt",
      "http://github.com/o/r/blob/main/a.txt",
      "https://example.com/o/r/blob/main/a.txt",
      "https://github.com.example.com/o/r/blob/main/a.txt",
      "https://github.com@example.com/o/r/blob/main/a.txt",
      "https://github.com:8443/o/r/blob/main/a.txt",
      "https://gist.github.com/o/0123456789",
      "javascript:alert(1)//https://github.com/o/r/blob/main/a.txt",
    ]) {
      expect(githubFile(link), link).toEqual({ error: expect.stringMatching(/starts with https:\/\/github\.com\//) });
    }
  });
  it("says so when the link is to something other than a file", () => {
    for (const link of [
      "https://github.com/danielmiessler/SecLists",
      "https://github.com/danielmiessler/SecLists/tree/master/Usernames",
      "https://github.com/danielmiessler/SecLists/blob/master/",
      "https://github.com/danielmiessler",
      `${RAW}/danielmiessler/SecLists/master`,
      `${RAW}/danielmiessler/SecLists/refs/heads/master`,
    ]) {
      expect(githubFile(link), link).toEqual({ error: expect.stringMatching(/isn’t to a file/) });
    }
  });
});

describe("fetchWords", () => {
  it("fetches the raw file without credentials, and reads its lines as words once each", async () => {
    const mock = answer("\uFEFFroot\r\n admin \n\nroot\ntest\n");
    expect(await fetchWords(NAMES)).toEqual({ words: ["root", "admin", "test"], whole: true });
    expect(mock).toHaveBeenCalledTimes(1);
    expect(mock.mock.calls[0]?.[0]).toBe(NAMES.url);
    expect(mock.mock.calls[0]?.[1]).toMatchObject({ credentials: "omit" });
  });
  it("puts a character cut in half between two chunks back together", async () => {
    const [a, b] = [new TextEncoder().encode("aar\u00f3n\nzo\u00eb").slice(0, 4), new TextEncoder().encode("aar\u00f3n\nzo\u00eb").slice(4)];
    answer(new ReadableStream({
      start(c) {
        c.enqueue(a);
        c.enqueue(b);
        c.close();
      },
    }));
    expect(await fetchWords(NAMES)).toEqual({ words: ["aar\u00f3n", "zo\u00eb"], whole: true });
  });
  it("explains what GitHub answered instead", async () => {
    answer("404: Not Found", { status: 404 });
    expect(await errorOf()).toMatch(/no file called names\.txt at this link/);
    answer("slow down", { status: 429 });
    expect(await errorOf()).toBe("GitHub answered with an error (429). Try again later.");
    answer("oops", { status: 503 });
    expect(await errorOf()).toMatch(/\(503\)/);
  });
  it("explains a connection that fails, before the answer or in the middle of it", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));
    expect(await errorOf()).toMatch(/couldn’t be reached/);
    answer(new ReadableStream({
      pull(c) {
        c.error(new TypeError("network error"));
      },
    }));
    expect(await errorOf()).toMatch(/couldn’t be reached/);
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new DOMException("signal timed out", "TimeoutError")));
    expect(await errorOf()).toMatch(/took too long/);
  });
  it("refuses an empty file, a web page and a binary file", async () => {
    answer("");
    expect(await errorOf()).toBe("names.txt has no words in it.");
    answer(" \n\r\n\t\n");
    expect(await errorOf()).toBe("names.txt has no words in it.");
    answer("<p>Sign in</p>", { headers: { "content-type": "text/html; charset=utf-8" } });
    expect(await errorOf()).toMatch(/is a web page/);
    // GitHub serves every raw text as text/plain, HTML included
    answer("\n<!DOCTYPE html>\n<html><body>Not found</body></html>");
    expect(await errorOf()).toMatch(/is a web page/);
    answer(new Uint8Array([0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3]));
    expect(await errorOf()).toMatch(/doesn’t look like text/);
  });
  it("stops reading a huge file, at the end of a line", async () => {
    let sent = 0;
    let cancelled = false;
    // Lines of 100 characters, 100,000 at a time, for as long as anybody reads
    const chunk = new TextEncoder().encode(Array.from({ length: 1000 }, (_, i) => String(i).padStart(99, "x")).join("\n") + "\n");
    answer(new ReadableStream({
      pull(c) {
        sent += chunk.length;
        c.enqueue(chunk);
      },
      cancel() {
        cancelled = true;
      },
    }));
    const got = await fetchWords(NAMES);
    expect(got).toMatchObject({ whole: false });
    expect("words" in got && got.words.every((w) => w.length === 99)).toBe(true);
    expect(cancelled).toBe(true);
    expect(sent).toBeLessThan(MAX_READ_CHARS + 5 * chunk.length);
  });
});

describe("importing into the lists", () => {
  it("counts the room left, without the list a new one replaces", () => {
    const lists = addWords(addWords([], ["12345"], null), ["1234567"], "SecLists/names.txt", NAMES.from);
    expect(roomFor(lists, "another.txt")).toBe(MAX_LIST_CHARS - 6 - 8);
    expect(roomFor(lists, "SecLists/names.txt")).toBe(MAX_LIST_CHARS - 6);
    // The typed list is added to, never replaced
    expect(roomFor(lists, "My words")).toBe(MAX_LIST_CHARS - 6 - 8);
  });
  it("takes the first words that fit", () => {
    const words = ["abc", "de", "f"];
    expect(wordChars(words)).toBe(9);
    expect(fitting(words, 9)).toEqual(words);
    expect(fitting(words, 8)).toEqual(["abc", "de"]);
    expect(fitting(words, 3)).toEqual([]);
    expect(fitting(words, 0)).toEqual([]);
  });
  it("names a list after its file, and tells files of the same name apart", () => {
    const file = (path: string): GithubFile => ({ url: "", from: `danielmiessler/SecLists/${path}` });
    const add = (lists: ReturnType<typeof addWords>, f: GithubFile, word: string) => addWords(lists, [word], listName(f, lists), f.from);
    const [pub, priv] = [file("Schools/public/Texas.txt"), file("Schools/private/Texas.txt")];
    const both = add(add([], pub, "a"), priv, "b");
    expect(both.map((l) => l.name)).toEqual(["SecLists/Texas.txt", "SecLists/private/Texas.txt"]);
    // The same file again replaces its own list, even when a shorter name is free by then
    expect(add(both, priv, "c").map((l) => [l.name, l.words])).toEqual([["SecLists/Texas.txt", ["a"]], ["SecLists/private/Texas.txt", ["c"]]]);
    expect(add(both.slice(1), priv, "c").map((l) => l.name)).toEqual(["SecLists/private/Texas.txt"]);
    expect(activeWords(both)).toEqual(["a", "b"]);
  });
  it("remembers where a list came from", () => {
    const lists = addWords([], ["a"], "SecLists/names.txt", NAMES.from);
    expect(parseLists(JSON.parse(JSON.stringify(lists)))).toEqual(lists);
    expect(parseLists([{ name: "a", words: ["x"], from: 3 }])).toEqual([{ name: "a", typed: false, on: true, words: ["x"] }]);
  });
  it("offers common lists that fit, each a file the pasted link would find too", () => {
    for (const { file, bytes } of COMMON_LISTS) {
      expect(githubFile(file.url)).toEqual({ file });
      expect(bytes).toBeLessThan(MAX_LIST_CHARS);
    }
    expect(COMMON_LISTS.reduce((n, l) => n + l.bytes, 0)).toBeLessThan(MAX_LIST_CHARS);
  });
});
