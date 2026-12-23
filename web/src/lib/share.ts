// A share link leads to a small server, which has a preview of the text for chat apps and sends
// people on to this site, with the text in the URL's fragment (#input=...). Browsers never send
// a fragment to a server, so the site's own server doesn't get the text, but the preview's does,
// when the link is opened. Links are opt-in: the page only makes one when asked, and drops the
// fragment from the address bar once the input changes, so a secret doesn't linger in the URL.

import type { Sensitivity } from "./protocol";

/** Longer inputs don't make a usable link (chat apps and some browsers cut long URLs). The server refuses them too. */
export const MAX_SHARE_CHARS = 16_000;

/** The previews' server, which gets the text in the query string and stores nothing. */
const PREVIEWS = "https://ciphey.characterdictionary.tokyo/s";
/** A preview shows at most 210 characters of the plaintext: more would only make the link longer. */
const MAX_PLAIN_CHARS = 300;

/** The options of a search that a link carries, where they aren't the usual ones. */
export interface SharedOptions {
  timeout?: number | null;
  sensitivity?: Sensitivity | null;
  /** Find every answer. */
  all?: boolean;
  crib?: string | null;
}

/** UTF-8 in base64 with - and _, which a URL can hold as they are. */
function base64url(text: string): string {
  const bytes = Array.from(new TextEncoder().encode(text), (b) => String.fromCharCode(b)).join("");
  return btoa(bytes).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

/** A link to `text` with a preview that shows it, and what it decodes to if that's known. */
export function shareUrl(text: string, plain: string | null, { timeout, sensitivity, all, crib }: SharedOptions = {}): string {
  const fields = new URLSearchParams({ i: base64url(text) });
  if (plain) fields.set("p", base64url(Array.from(plain).slice(0, MAX_PLAIN_CHARS).join("")));
  if (timeout) fields.set("timeout", String(timeout));
  if (sensitivity) fields.set("sensitivity", sensitivity);
  if (all) fields.set("all", "1");
  if (crib) fields.set("c", base64url(crib));
  return `${PREVIEWS}?${fields}`;
}

/** The fields of a `#a=1&b=2` fragment (with or without the `#`). */
export function decodeHash(hash: string): Map<string, string> {
  const params = new URLSearchParams(hash.startsWith("#") ? hash.slice(1) : hash);
  return new Map(params.entries());
}

/** A number from a share link, if it is an integer within `[min, max]`. */
export function intField(fields: Map<string, string>, key: string, min: number, max: number): number | undefined {
  const raw = fields.get(key);
  if (raw === undefined || !/^\d+$/.test(raw)) return undefined;
  const n = Number(raw);
  return n >= min && n <= max ? n : undefined;
}

/** One of `choices` from a share link. */
export function choiceField<T extends string>(fields: Map<string, string>, key: string, choices: readonly T[]): T | undefined {
  const raw = fields.get(key);
  return choices.find((c) => c === raw);
}
