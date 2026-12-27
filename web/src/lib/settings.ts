// The settings page's values, kept in this browser. Whatever storage holds is checked field by
// field, so a value from another version or another page can't break the search.

import { MAX_CRIB_CHARS } from "./crib";
import { type DecodeOptions, SENSITIVITIES } from "./protocol";
import { load, save } from "./store";

export interface Settings extends Omit<DecodeOptions, "wordlist" | "regex"> {
  /** pyWhat formats with a lower rarity aren't shown. */
  minRarity: number;
  /** pyWhat tags (or format names) that aren't shown. */
  ignore: string[];
  /** Whether texts are kept in the history. */
  keepHistory: boolean;
}

export const DEFAULTS: Readonly<Settings> = {
  // A search that has to go on with pairs of ciphers takes up to 5 s on one thread, and longer on a phone
  timeout: 10,
  sensitivity: "medium",
  topResults: false,
  minRarity: 0.1,
  ignore: [],
  keepHistory: true,
};

export interface WordList {
  name: string;
  /** The list the page's own field adds to, not a file. */
  typed: boolean;
  on: boolean;
  words: string[];
  /** The file on GitHub it was imported from: `owner/repository/path`. */
  from?: string;
}

const SETTINGS_KEY = "ciphey-settings";
const LISTS_KEY = "ciphey-word-lists";
/** Characters of all the word lists together: localStorage holds about 5 million for the whole origin. */
export const MAX_LIST_CHARS = 1_500_000;

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((s): s is string => typeof s === "string") : []);

export function parseSettings(raw: unknown): Settings {
  const v = isRecord(raw) ? raw : {};
  const within = (x: unknown, min: number, max: number, fallback: number) => (typeof x === "number" && x >= min && x <= max ? x : fallback);
  return {
    timeout: Math.round(within(v.timeout, 1, 60, DEFAULTS.timeout)),
    sensitivity: SENSITIVITIES.find((s) => s === v.sensitivity) ?? DEFAULTS.sensitivity,
    topResults: v.topResults === true,
    minRarity: within(v.minRarity, 0, 1, DEFAULTS.minRarity),
    ignore: strings(v.ignore).slice(0, 200),
    keepHistory: v.keepHistory !== false,
  };
}

export function parseLists(raw: unknown): WordList[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter(isRecord).flatMap((l) => {
    const words = strings(l.words);
    if (typeof l.name !== "string" || !words.length) return [];
    return [{ name: l.name, typed: l.typed === true, on: l.on !== false, words, ...(typeof l.from === "string" && { from: l.from }) }];
  });
}

export const loadSettings = (): Settings => parseSettings(load(SETTINGS_KEY));
export function saveSettings(s: Settings): boolean {
  const regex = oldCrib();
  return save(SETTINGS_KEY, regex ? { ...s, regex } : s);
}

/** The required text of the time when it was one of the settings, until takeOldCrib(). */
function oldCrib(): string {
  const v = load(SETTINGS_KEY);
  return isRecord(v) && typeof v.regex === "string" ? v.regex.slice(0, MAX_CRIB_CHARS) : "";
}

/** The same, once: from then on it's in the row under the box, and no longer in the settings. */
export function takeOldCrib(): string {
  const regex = oldCrib();
  if (regex) save(SETTINGS_KEY, loadSettings());
  return regex;
}
export const loadLists = (): WordList[] => parseLists(load(LISTS_KEY));
export const saveLists = (lists: readonly WordList[]): boolean => save(LISTS_KEY, lists);

/** The words of a list: its lines, trimmed, without empty or repeated ones (as `ciphey --wordlist` reads a file). */
export function wordsOf(text: string): string[] {
  return [...new Set(text.split(/\r?\n/).map((w) => w.trim()).filter(Boolean))];
}

/**
 * `lists` with `words` added: typed ones to the typed list, a file's as a list of its own
 * (replacing one of the same name). `from` is the file's place on GitHub, if it came from there.
 */
export function addWords(lists: readonly WordList[], words: readonly string[], file: string | null, from?: string): WordList[] {
  if (file !== null) {
    const added: WordList = { name: file, typed: false, on: true, words: [...words], ...(from !== undefined && { from }) };
    const at = lists.findIndex((l) => !l.typed && l.name === file);
    return at < 0 ? [...lists, added] : lists.map((l, i) => (i === at ? added : l));
  }
  if (!lists.some((l) => l.typed)) return [...lists, { name: "My words", typed: true, on: true, words: [...words] }];
  return lists.map((l) => (l.typed ? { ...l, words: [...new Set([...l.words, ...words])] } : l));
}

/** The characters `words` take up, each with its line break. */
export const wordChars = (words: readonly string[]): number => words.reduce((n, w) => n + w.length + 1, 0);
export const listChars = (lists: readonly WordList[]): number => lists.reduce((n, l) => n + wordChars(l.words), 0);
/** The characters left for a file's list called `name`, which replaces one of the same name. */
export const roomFor = (lists: readonly WordList[], name: string): number => MAX_LIST_CHARS - listChars(lists.filter((l) => l.typed || l.name !== name));

/** Every word of the lists that are on. */
export const activeWords = (lists: readonly WordList[]): string[] => [...new Set(lists.filter((l) => l.on).flatMap((l) => l.words))];

/**
 * The tags typed in a comma-separated field, spelt as pyWhat spells them, and the ones it
 * doesn't have (none while its list is still unknown).
 */
export function parseTags(typed: string, known: readonly string[]): { tags: string[]; unknown: string[] } {
  const spelt = new Map(known.map((t) => [t.toLowerCase(), t]));
  const tags: string[] = [];
  const unknown: string[] = [];
  for (const t of new Set(typed.split(",").map((x) => x.trim()).filter(Boolean))) {
    const tag = spelt.get(t.toLowerCase());
    if (tag) tags.push(tag);
    else if (known.length) unknown.push(t);
    else tags.push(t);
  }
  return { tags: [...new Set(tags)], unknown };
}
