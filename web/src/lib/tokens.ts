// Tokens that only have to be read: JSON Web Tokens and Chrome's origin trial tokens, also with words
// around them or line breaks inside. The page reads them itself, so what they say is there at once,
// whatever the settings ask a search for. The rules are those of Ciphey's src/decoders/tokens.rs,
// and both have the same tests: change them together.

export interface Token {
  /** What it is: "JSON Web Token". */
  label: string;
  /** Ciphey's decoder for it, and the key that one gives: the header of a JSON Web Token. */
  decoder: string;
  key: string | null;
  /** The JSON in it, as it was encoded. */
  contents: string;
  /** When an origin trial token expires. */
  expiry: Date | null;
}

/** A token in a text, and where it is. */
interface Found extends Token {
  start: number;
  end: number;
  /** Its characters, without the whitespace in it. */
  length: number;
}

const BASE64 = /[\w+/-]/;
/** The Base64 characters of an origin trial token before its JSON, and their bytes. */
const HEAD_CHARS = 92;
const HEAD_BYTES = 69;
/** Chromium refuses longer JSON than this in an origin trial token. */
const MAX_TRIAL_JSON = 4096;
/** How many places of a text are tried as the start of a JSON Web Token. */
const MAX_JWT_STARTS = 64;
/** Lines that are shorter than this weren't broken by a program. */
const MIN_LINE = 40;
/** The marks that a token can be between, each with the one that ends it: quotes, brackets and the tags of HTML. */
const MARKS = ['""', "''", "``", "“”", "‘’", "()", "[]", "<>", "><"];

/** The bytes of Base64 in either alphabet, or null. The `=` at its end may be missing. */
function bytesOf(base64: string): Uint8Array | null {
  try {
    const digits = /^[\w+/-]*/.exec(base64)?.[0] ?? "";
    if (!/^=*$/.test(base64.slice(digits.length))) return null;
    return Uint8Array.from(atob(digits.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
}

/** The JSON object in `bytes`, as it is written and as a value. */
function jsonObject(bytes: Uint8Array | null): { json: string; fields: Record<string, unknown> } | null {
  if (!bytes) return null;
  try {
    const json = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    const fields: unknown = JSON.parse(json);
    return typeof fields === "object" && fields !== null && !Array.isArray(fields) ? { json, fields: fields as Record<string, unknown> } : null;
  } catch {
    return null;
  }
}

/** `text` from `start`, without whitespace: up to `most` characters that `allowed` matches, and where they end. */
function visible(text: string, start: number, allowed: RegExp, most: number): { chars: string; end: number } {
  let chars = "";
  let end = start;
  for (let at = start; at < text.length && chars.length < most; at++) {
    const c = text[at] as string;
    if (/\s/.test(c)) continue;
    if (!allowed.test(c)) break;
    chars += c;
    end = at + 1;
  }
  return { chars, end };
}

/** The origin trial token at `start`: Base64 of a version, a signature of 64 bytes, a length and a JSON object. */
function trialAt(text: string, start: number): Found | null {
  const head = bytesOf(visible(text, start, BASE64, HEAD_CHARS).chars);
  if (head?.length !== HEAD_BYTES || (head[0] !== 2 && head[0] !== 3)) return null;
  const length = new DataView(head.buffer).getUint32(HEAD_BYTES - 4);
  if (length < 2 || length > MAX_TRIAL_JSON) return null;
  // It says how long it is, so words behind it aren't taken for a part of it
  const most = Math.ceil(((HEAD_BYTES + length) * 4) / 3);
  const { chars, end } = visible(text, start, BASE64, most);
  if (chars.length < most || BASE64.test(text[end] ?? "")) return null;
  const found = jsonObject(bytesOf(chars)?.subarray(HEAD_BYTES) ?? null);
  if (!found) return null;
  const { origin, feature, expiry } = found.fields;
  if (typeof origin !== "string" || !origin.includes("://") || typeof feature !== "string" || !feature) return null;
  if (typeof expiry !== "number" || !Number.isInteger(expiry) || expiry <= 0 || expiry >= 2 ** 31) return null;
  return {
    label: "Origin Trial Token",
    decoder: "Origin Trial Token",
    key: null,
    // As Ciphey does: these say nothing, and can hide something
    contents: found.json.replace(/[^\P{Cc}\t\n\r]/gu, ""),
    expiry: new Date(expiry * 1000),
    start,
    end: end + (/^={1,2}/.exec(text.slice(end, end + 2))?.[0].length ?? 0),
    length: chars.length,
  };
}

/** Whether `mark` ends what a mark in `before` began, as the second quote does. */
const closes = (before: string, mark: string) => MARKS.some(([open, close]) => close === mark && before.includes(open as string));

/** The signature at `from`, of the token of `whole` at `start`. It goes on after a line break if a program broke the line, not if a word follows. */
function signatureOf(whole: string, start: number, from: number): string {
  const text = whole.slice(from);
  let signature = /^[\w=-]*/.exec(text)?.[0] ?? "";
  let line = from - Math.max(start, whole.lastIndexOf("\n", from - 1) + 1) + signature.length;
  while (line >= MIN_LINE) {
    const next = /^\r?\n([\w=-]*)/.exec(text.slice(signature.length));
    if (!next || /^[A-Za-z]?[a-z]*$/.test(next[1] as string)) break;
    const after = text[signature.length + next[0].length] ?? "";
    if (after.trim() && !closes(whole.slice(0, start), after)) break;
    signature += next[0];
    line = (next[1] as string).length;
  }
  return signature;
}

/** The JSON Web Token at `start`: a header and claims, both Base64 of a JSON object, and a signature. */
function jwtAt(text: string, start: number): Found | null {
  const part = (from: number) => {
    const { chars, end } = visible(text, from, /[\w=-]/, Infinity);
    const dot = /^\s*\./.exec(text.slice(end));
    return dot && { object: jsonObject(bytesOf(chars)), length: chars.length, end: end + dot[0].length };
  };
  const header = part(start);
  if (typeof header?.object?.fields.alg !== "string") return null;
  const claims = part(header.end);
  if (!claims?.object) return null;
  const signature = signatureOf(text, start, claims.end);
  const end = claims.end + signature.length;
  // Not a part of something else, such as the five parts of an encrypted token
  if (/^(\.[\w-]|[\w+/-])/.test(text.slice(end, end + 2))) return null;
  return {
    label: "JSON Web Token",
    decoder: "JWT",
    key: header.object.json,
    contents: claims.object.json,
    expiry: null,
    start,
    end,
    length: header.length + claims.length + signature.replace(/\s/g, "").length + 2,
  };
}

function find(text: string): Found[] {
  const found: Found[] = [];
  // Base64 of `{"`, which both kinds have in them
  if (!/e\s*y\s*J/.test(text)) return found;
  let jwtStarts = 0;
  const starts = /A|e\s*y\s*J/g;
  for (let m = starts.exec(text); m; m = starts.exec(text)) {
    const before = text[m.index - 1] ?? "";
    let token: Found | null = null;
    if (!BASE64.test(before)) {
      if (m[0] === "A") token = trialAt(text, m.index);
      else if (before !== "." && jwtStarts++ < MAX_JWT_STARTS) token = jwtAt(text, m.index);
    }
    if (token) found.push(token);
    starts.lastIndex = token ? token.end : m.index + 1;
  }
  return found;
}

/** A header can begin with whitespace, and then its Base64 begins otherwise. */
function jwtWithSpaces(text: string): Found | null {
  const token = text.trim();
  return /^[CDI][\w=-]*\.[\w=-]+\.[\w=-]*$/.test(token) ? jwtAt(token, 0) : null;
}

/**
 * The token that `text` is about: the only one in it, if everything around it is no longer than it is.
 * In a longer text a token is one thing among others.
 */
export function readToken(text: string): Token | null {
  const [token, ...others] = find(text);
  if (!token) return jwtWithSpaces(text);
  const around = (text.slice(0, token.start) + text.slice(token.end)).replace(/\s/g, "");
  return others.length || Array.from(around).length > token.length ? null : token;
}

/** `json` with a line for each value. It only adds whitespace, so long numbers and repeated names stay as they are. */
export function indented(json: string): string {
  let depth = 0;
  const line = () => `\n${"  ".repeat(depth)}`;
  return json.trim().replace(/"(?:[^"\\]|\\.)*"|\s+|[[{]\s*[\]}]|[[\]{},:]/gs, (part) => {
    if (part.startsWith('"')) return part;
    if (!part.trim()) return "";
    if (part.length > 1) return part.replace(/\s+/g, "");
    if (part === ":") return ": ";
    if (part === ",") return `,${line()}`;
    if (part === "{" || part === "[") {
      depth++;
      return part + line();
    }
    depth = Math.max(0, depth - 1);
    return line() + part;
  });
}
