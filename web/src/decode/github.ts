// Word lists from GitHub: the file a pasted link points to, and the words in it. The browser
// fetches the file itself, from the one host the page's policy lets it reach besides the site.

import { type WordList, wordsOf } from "../lib/settings";
import { looksBinary } from "../shell/dom";

const RAW = "https://raw.githubusercontent.com";

export interface GithubFile {
  /** Where its text is, on raw.githubusercontent.com. */
  url: string;
  /** `owner/repository/path`: the same file whichever branch, tag or commit the link names. */
  from: string;
}

/**
 * The file a link points to: its page on GitHub (`/blob/`), that page's Raw button (`/raw/`),
 * or the raw file itself.
 */
export function githubFile(link: string): { file: GithubFile } | { error: string } {
  let url: URL | null = null;
  try {
    url = new URL(link.trim());
  } catch {
    // Not a link at all
  }
  if (url?.origin !== RAW && url?.origin !== "https://github.com") {
    return { error: "Paste a link that starts with https://github.com/ or https://raw.githubusercontent.com/." };
  }
  const [owner = "", repo = "", ...rest] = url.pathname.split("/").filter(Boolean);
  const isFile = url.origin === RAW || ["blob", "raw"].includes(rest.shift() ?? "");
  // A branch or tag can be written in full: refs/heads/main
  const ref = rest.splice(0, rest[0] === "refs" ? 3 : 1);
  if (!isFile || !rest.length) return { error: "This link isn’t to a file. Open the word list on GitHub, and copy the link of that page." };
  return { file: { url: [RAW, owner, repo, ...ref, ...rest].join("/"), from: decoded([owner, repo, ...rest].join("/")) } };
}

function decoded(path: string): string {
  try {
    return decodeURIComponent(path);
  } catch {
    return path; // a stray % in the link
  }
}

/** The last part of a file's path. */
const fileName = (file: GithubFile): string => file.from.slice(file.from.lastIndexOf("/") + 1);

/**
 * What to call a file's list: `SecLists/names.txt`, with more of the path if a list from
 * another file already has that name. A file imported before keeps its list's name.
 */
export function listName(file: GithubFile, lists: readonly WordList[]): string {
  const before = lists.find((l) => l.from === file.from);
  if (before) return before.name;
  const [, repo, ...path] = file.from.split("/");
  const names = path.map((_, i) => [repo, ...path.slice(-1 - i)].join("/"));
  return names.find((name) => !lists.some((l) => l.name === name)) ?? file.from;
}

/** The most of a file that is read, in characters: over three times what the lists can hold. */
export const MAX_READ_CHARS = 5_000_000;
const TIMEOUT_MS = 60_000;

/** The words of a file on GitHub; `whole` is false if it was too long to read to its end. */
export async function fetchWords(file: GithubFile): Promise<{ words: string[]; whole: boolean } | { error: string }> {
  let response: Response;
  let read: { text: string; whole: boolean };
  try {
    response = await fetch(file.url, { credentials: "omit", signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (response.status === 404) return { error: `GitHub has no file called ${fileName(file)} at this link, or its repository is private.` };
    if (!response.ok) return { error: `GitHub answered with an error (${response.status}). Try again later.` };
    read = await readStart(response);
  } catch (e) {
    const slow = e instanceof DOMException && e.name === "TimeoutError";
    return { error: slow ? "GitHub took too long to answer. Try again later." : "GitHub couldn’t be reached. Check the connection, and try again." };
  }
  const { text, whole } = read;
  if (/^text\/html\b/i.test(response.headers.get("content-type") ?? "") || /^\s*<(!doctype\s+html|html)\b/i.test(text)) {
    return { error: `${fileName(file)} is a web page, not a word list.` };
  }
  if (looksBinary(text)) return { error: `${fileName(file)} doesn’t look like text. Choose a text file, such as a .txt file.` };
  const words = wordsOf(text);
  return words.length ? { words, whole } : { error: `${fileName(file)} has no words in it.` };
}

/** A response's text, up to the last whole line within MAX_READ_CHARS. */
async function readStart(response: Response): Promise<{ text: string; whole: boolean }> {
  const reader = response.body?.getReader();
  const decoder = new TextDecoder();
  let text = "";
  while (reader) {
    const { done, value } = await reader.read();
    if (done) break;
    text += decoder.decode(value, { stream: true });
    if (text.length > MAX_READ_CHARS) {
      void reader.cancel();
      const end = text.lastIndexOf("\n", MAX_READ_CHARS);
      return { text: text.slice(0, end > 0 ? end : MAX_READ_CHARS), whole: false };
    }
  }
  return { text: text + decoder.decode(), whole: true };
}

/** The first of `words` that fit in `room` characters. */
export function fitting(words: readonly string[], room: number): string[] {
  let used = 0;
  const end = words.findIndex((w) => (used += w.length + 1) > room);
  return words.slice(0, end < 0 ? undefined : end);
}
