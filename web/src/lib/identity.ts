// What a text is, for the answer at the top of the page: a hash, a token, a format pyWhat
// knows, or what Ciphey's own checkers accepted, with a sentence that explains it.

import { aboutAlphabet, nameAlphabet } from "./alphabets";
import { nameHash } from "./hashes";
import type { DecodeResult, IdentifyMatch } from "./protocol";

export interface Identity {
  /** What it is: "JSON Web Token". */
  label: string;
  /** `hash`: a digest, which can't be decoded. `sure`: nothing to search for. */
  kind: "hash" | "sure" | "text";
  /** What to know about it, in Rich markup (lib/markup.ts), or "". */
  about: string;
}

/**
 * pyWhat's rarity from which a match of the whole text settles what it is. Below it, a format
 * is loose enough to match encoded text: Auth0's client secret (0.8) matches much Base64.
 */
const SURE = 0.9;
/** pyWhat's rarity from which a format is worth naming as a possibility. */
export const LIKELY = 0.5;

const CTF = "Capture The Flag (CTF) is a hacking competition. The flag is the hidden text handed in to prove a challenge was solved.";
const HASH = "A hash is a fingerprint of some text. It can’t be decoded, only cracked: by hashing guesses until one matches.";
/** For pyWhat's formats that come without a description. */
const ABOUT: Readonly<Record<string, string>> = {
  "Capture The Flag (CTF) Flag": CTF,
  "Uniform Resource Locator (URL)": "A web address. Check where it goes before opening it.",
  "Email Address": "An address that email can be sent to.",
  "Internet Protocol (IP) Address Version 4": "The number that identifies a device or server on a network.",
  "Internet Protocol (IP) Address Version 6": "The number that identifies a device or server on a network.",
  "JSON Web Token":
    "A signed token that a site gives out at login. Anyone who has it may be able to use the account until it expires, so don’t share it.",
  "Origin Trial Token":
    "A pass that lets a site use a Chrome feature that is still being tested. Sites send it to every visitor, so it isn’t a secret.",
  "Amazon Web Services Access Key":
    "The public half of a key pair for Amazon Web Services. The secret half is stored separately.",
  "Google Cloud Platform API Key":
    "A key that apps send with their requests to Google’s services. What they use is billed to the project the key belongs to.",
};

/** What a format is, from pyWhat's description of it or the page's own. */
export function explain(label: string, description: string | null = null): string {
  const own = ABOUT[label];
  if (own) return own;
  if (label.startsWith("Hash with ")) return HASH;
  if (/\bflag\b/i.test(label) && !/country/i.test(label)) return description ? `${CTF} ${description}${/[.!?]$/.test(description) ? "" : "."}` : CTF;
  return description ?? "";
}

/** Whether `text` is a JSON Web Token: three Base64url parts, the first a JSON header with an `alg`. */
export function isJwt(text: string): boolean {
  const parts = text.trim().split(".");
  if (parts.length !== 3 || !parts.slice(0, 2).every((p) => /^[\w-]{4,}$/.test(p)) || !/^[\w-]*$/.test(parts[2] as string)) return false;
  try {
    const header: unknown = JSON.parse(atob((parts[0] as string).replace(/-/g, "+").replace(/_/g, "/")));
    return typeof header === "object" && header !== null && "alg" in header;
  } catch {
    return false;
  }
}

/**
 * When a Chrome origin trial token expires, or null if `text` isn't one: Base64 of a version (2 or 3),
 * a signature of 64 bytes, the length of the rest and a JSON object. Ciphey reads the JSON, with
 * more checks (src/decoders/origin_trial_decoder.rs).
 */
export function originTrialExpiry(text: string): Date | null {
  const token = text.trim();
  if (!/^A[g-z\d+/_-][\w+/-]{90,}={0,2}$/.test(token) || token.length > 6144) return null;
  try {
    const bytes = Uint8Array.from(atob(token.replace(/=+$/, "").replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
    if (new DataView(bytes.buffer).getUint32(65) !== bytes.length - 69) return null;
    const json: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(69)));
    if (typeof json !== "object" || json === null || !("origin" in json && "feature" in json && "expiry" in json)) return null;
    const { origin, feature, expiry } = json;
    if (typeof origin !== "string" || typeof feature !== "string" || !Number.isInteger(expiry)) return null;
    const seconds = expiry as number;
    return seconds > 0 && seconds < 2 ** 31 ? new Date(seconds * 1000) : null;
  } catch {
    return null;
  }
}

/** What the page can tell about a text without an engine: a token or a hash. */
export function identifyLocally(text: string): Identity | null {
  if (isJwt(text)) return { label: "JSON Web Token", kind: "text", about: explain("JSON Web Token") };
  const expiry = originTrialExpiry(text);
  if (expiry) {
    const label = "Origin Trial Token";
    const day = expiry.toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
    return { label, kind: "text", about: `${explain(label)} This one ${expiry.getTime() <= Date.now() ? "expired on" : "is valid until"} ${day}.` };
  }
  const hash = nameHash(text)[0];
  if (hash) {
    return {
      label: `Possible ${hash.name} hash`,
      kind: "hash",
      about: HASH,
    };
  }
  const alphabet = nameAlphabet(text);
  return alphabet && { label: alphabet.name, kind: "sure", about: aboutAlphabet(alphabet) };
}

/** pyWhat's matches that are the whole of `text`, the most specific first. */
export function wholeMatches(text: string, matches: readonly IdentifyMatch[]): IdentifyMatch[] {
  const t = text.trim();
  return matches.filter((m) => m.matched.trim() === t).sort((a, b) => b.rarity - a.rarity);
}

/** The format that settles what `text` is, if pyWhat has one. */
export function identifyByFormat(text: string, matches: readonly IdentifyMatch[]): Identity | null {
  const best = wholeMatches(text, matches)[0];
  if (!best || best.rarity < SURE) return null;
  return { label: best.name, kind: "sure", about: explain(best.name, best.description) };
}

/** The formats inside a longer text worth listing: likely ones, without those inside another match. */
export function insideMatches(text: string, matches: readonly IdentifyMatch[]): IdentifyMatch[] {
  const t = text.trim();
  const likely = matches.filter((m) => m.rarity >= LIKELY && m.matched.trim() !== t && m.matched.trim() !== "");
  const seen = new Set<string>();
  return likely.filter((m) => {
    if (likely.some((o) => o.matched.length > m.matched.length && o.matched.includes(m.matched))) return false;
    const key = `${m.name}\n${m.matched}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/** What a checker took a plaintext for, as the page says it: "English words", "your crib". */
export function acceptedAs(r: Pick<DecodeResult, "checker" | "checkerName" | "description">): string {
  if (r.checker === "regex") return "matches the required text";
  if (r.checker === "wordlist") return "in the word lists";
  if (r.checker === "hash_match") return "the text behind the hash";
  if (r.checker === "english" && (!r.description || r.description === "Words")) return "English words";
  return r.description || (r.checkerName ?? "").replace(/ Checker$/, "") || "readable text";
}
