// The limits of a search, and the page's sentences about how one ended, kept apart from the
// DOM so they can be tested.

import { fromRegex } from "../lib/crib";
import { duration, preview } from "../lib/format";
import { hashList, type HashName } from "../lib/hashes";
import type { Ending } from "../lib/session";

/** What the row says when Ciphey can't read its regular expression. */
export const CRIB_INVALID = "This regular expression has a mistake in it, such as a bracket that isn’t closed. To look for exactly what is typed, clear the “Regular expression” checkbox.";
export const CRIB_TOO_LONG = "This is too long. A shorter part of the answer does as well.";
/** Under an answer that nothing but the crib speaks for. */
export const WEAK_ANSWER = "Only the text asked for speaks for this answer, and short text turns up by chance. Check that it makes sense, or ask for a longer part of the answer.";
/** Over the texts that the crib matched and the search rejected. */
export const POSSIBLE_ANSWERS = "These match, but nothing else speaks for them, and short text turns up by chance. One is right only if all of it makes sense.";

/** The most characters Ciphey's search takes here (the MCP server's limit too). */
export const MAX_INPUT_CHARS = 65_536;
/**
 * On a device with a small memory budget, less: one step of the search on a 65,536-character
 * input can grow the module by 0.5 to 0.8 GiB, more than such a budget; 16,000 characters
 * overshoot it by under 50 MiB (audit-ciphey-web-b, F14).
 */
export const SMALL_DEVICE_INPUT_CHARS = 16_000;

const GIB = 1024 ** 3;

/**
 * The WebAssembly memory a search may use before the worker stops it: a quarter of the
 * device's memory where the browser says (Chromium's `navigator.deviceMemory`, at most 8 GB),
 * between 512 MiB and 2 GiB; else 2 GiB on desktops and 512 MiB on phones and tablets.
 * iPadOS Safari says it's a Mac, but a Mac has no touch screen.
 */
export function memoryBudget(nav: { deviceMemory?: number; userAgent: string; maxTouchPoints?: number }): number {
  if (nav.deviceMemory) return Math.min(2 * GIB, Math.max(GIB / 2, (nav.deviceMemory * GIB) / 4));
  const tablet = /Macintosh/.test(nav.userAgent) && (nav.maxTouchPoints ?? 0) > 1;
  return /Mobi|Android|iPhone|iPad/.test(nav.userAgent) || tablet ? GIB / 2 : 2 * GIB;
}

/** The input limit for a memory budget. */
export function inputLimit(budget: number): number {
  return budget <= GIB ? SMALL_DEVICE_INPUT_CHARS : MAX_INPUT_CHARS;
}

export type InputCheck = { ok: true } | { ok: false; message: string };

export function checkInput(text: string, max = MAX_INPUT_CHARS): InputCheck {
  // Programs in Whitespace are made of spaces, tabs and line breaks. This is how they print.
  if (text.trim() === "" && !text.includes("\t\n ")) return { ok: false, message: "Paste some text or open a file first." };
  const n = Array.from(text).length;
  if (n > max) {
    const where =
      max < MAX_INPUT_CHARS
        ? `On this device Ciphey takes up to ${max.toLocaleString("en")}; a computer takes up to ${MAX_INPUT_CHARS.toLocaleString("en")}.`
        : `Ciphey takes up to ${max.toLocaleString("en")} here.`;
    return { ok: false, message: `That’s ${n.toLocaleString("en")} characters. ${where}` };
  }
  return { ok: true };
}

/** What a search that found no plaintext says, and what to try next. `hashes` are those the text could be. */
export function nothingFound(ending: Ending, o: { timeout: number; crib: boolean; possible: boolean; elapsedMs: number; hashes: readonly HashName[] }): { title: string; tips: string[] } {
  const tips: string[] = [];
  const answer = o.possible ? "certain answer" : o.crib ? "matching answer" : "answer";
  let title: string;
  switch (ending) {
    case "stopped":
      return { title: "The search was stopped before it found an answer.", tips };
    case "memory":
      title = `Ciphey stopped after ${duration(o.elapsedMs)}, before the browser ran out of memory. It had found no ${answer}.`;
      break;
    case "timed_out":
      title = `No ${answer} found in ${o.timeout} ${o.timeout === 1 ? "second" : "seconds"}.`;
      if (o.timeout < 60) tips.push("Give it more time in Settings.");
      break;
    default:
      title = `Ciphey tried everything it knows and found no ${answer}.`;
  }
  const likeliest = o.hashes[0];
  if (likeliest) {
    title += ` This could be a hash: ${likeliest.name}.`;
    tips.push(`A hash can’t be decoded, only cracked: by hashing guesses until one matches. It could be ${hashList(o.hashes)}.`);
  }
  tips.push(
    o.possible
      ? "Ask for a longer part of the answer to tell the possible ones apart."
      : o.crib
        ? "Check the spelling, or search without it to see any answer."
        : "Add a known part of the answer, such as flag{. That helps most when the answer isn’t English.",
  );
  tips.push("Or select a box below and choose a decoder by hand.");
  return { title, tips };
}

/** What the page says under a token's contents if the crib isn't in them. `elsewhere`: it's in a text made from them. */
export function cribMissing(regex: string, elsewhere: boolean): string {
  const { text, isRegex } = fromRegex(regex);
  const missing = isRegex ? `Nothing in these contents matches ${preview(text, 40)}.` : `“${preview(text, 40)}” isn’t in these contents.`;
  return `${missing}${elsewhere ? " It’s in a text decoded from them, listed under Other Answers." : ""}`;
}

/** Under what a search came to that only knew English, while the other languages load. */
export const ENGLISH_SO_FAR = "Only English was looked for so far. When the other languages have loaded, this text is searched again.";

/**
 * What the page says when the search with every language changed something: it has another
 * answer than the one for English only, or none. `before`: there was an answer.
 */
export function nowInEveryLanguage(found: boolean, before: boolean): string {
  if (!found) return "This answer was found while Ciphey only knew English. With every language, it found none.";
  return `This answer was found once the other languages had loaded.${before ? " The one before it is under Other Answers." : ""}`;
}

export function checkTimeout(raw: string): { ok: true; value: number } | { ok: false; message: string } {
  if (!/^\s*\d+\s*$/.test(raw)) return { ok: false, message: "The time limit is a whole number of seconds, from 1 to 60." };
  const value = Number(raw);
  if (value < 1 || value > 60) return { ok: false, message: "The time limit is from 1 to 60 seconds." };
  return { ok: true, value };
}
