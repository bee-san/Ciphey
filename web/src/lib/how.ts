// How a decoder turned one text into the next: a one-line rule for the common ones (the
// others use the engine's own description), and the first few pieces matched up.

/** The key of a Binary step that read groups of four bits as hexadecimal digits */
const HEX_DIGITS = "4 bits";

const RULES: Readonly<Record<string, (key: string | null) => string>> = {
  Base64: () => "Every 4 Base64 characters hold 3 bytes of text.",
  Base32: () => "Every 8 Base32 characters hold 5 bytes of text.",
  Hexadecimal: () => "Every 2 hex digits are one byte.",
  Binary: (key) => (key === HEX_DIGITS ? "Every 4 bits are one hexadecimal digit." : "Every 8 bits are one byte."),
  "Morse Code": () => "Each group of dots and dashes is one letter. A slash is a space.",
  URL: () => "Each % and the 2 hex digits after it are one byte.",
  Decimal: () => "Each number is one character code.",
  a1z26: () => "Each number is a letter’s place in the alphabet.",
  caesar: (key) =>
    key && /^\d+$/.test(key) ? `Every letter moves on ${key} ${key === "1" ? "place" : "places"} in the alphabet.` : "Every letter moves the same number of places in the alphabet.",
  atbash: () => "The alphabet is flipped, so A swaps with Z and B with Y.",
  Reverse: () => "The text is read backwards, so the last character comes first.",
  rot47: () => "Every printable character moves the same number of places along the ASCII table.",
  "Origin Trial Token": () =>
    "Every 4 Base64 characters hold 3 bytes. The first 69 bytes are the version, a signature, which isn’t checked here, and a length. The rest is this text.",
  "JSON after binary": () => "The first bytes aren’t text, such as a signature or a length, so they’re left out. The rest is this text.",
  JWT: () => "The middle part of the token is Base64 for its contents. The last part is a signature, which isn’t checked here.",
};

/** The rule in a sentence, or null for a decoder without one here. */
export function rule(decoder: string, key: string | null): string | null {
  return RULES[decoder]?.(key) ?? null;
}

/** How the engine's sentences about Ciphey's search for a key begin, unlike those about the cipher. */
const INSIDE = [
  "Uses Low sensitivity", "Uses Medium sensitivity", "Uses High sensitivity",
  "Tries ", "Finds ", "Recovers ", "Reads transforms ", "Ciphey finds ", "Ciphey reads ", "Ciphey tries ",
  "This decoder ", "This implementation ", "The cracker ", "It only takes a key ", "Only the shift whose ", "Only works end to end ",
  "The key is recovered ", "Name That Hash ", "A built-in list ", "A crib recovers ", "With a crib ", "Words are looked up ", "The English words that ",
];
/** What one of them has in it, however it begins. */
const INSIDE_WORDS = ["so the cracker", "so this cracker", "is worked out from the text"];
const isInside = (sentence: string): boolean => INSIDE.some((start) => sentence.startsWith(start)) || INSIDE_WORDS.some((words) => sentence.includes(words));

/** The engine's description of a decoder without how Ciphey finds its key, which is for the docs. */
export const aboutDecoder = (description: string): string =>
  description
    .split(/(?<=[.!?]) (?=[A-Z])/)
    .filter((sentence) => !isInside(sentence))
    .join(" ")
    .replace(/; (also tries|the decoder picks) [^.]*(?=\.|$)/, "");

export interface Pair {
  from: string;
  to: string;
}
const MAX_PAIRS = 6;

/** The first distinct pieces of a step: what went in and what it became. Empty if they don't line up. */
export function pairs(decoder: string, before: string, after: string): Pair[] {
  const out: Pair[] = [];
  const to = Array.from(after);
  const put = (from: string | undefined, became: string | undefined) => {
    if (out.length < MAX_PAIRS && from && became && !out.some((p) => p.from === from)) out.push({ from, to: became === " " ? "space" : became });
  };
  // Fixed-size blocks line up only while every byte is one character
  const blocks = (text: string, size: number, bytes: number) => {
    if (!/^[\x20-\x7e]*$/.test(after.slice(0, MAX_PAIRS * 8 * bytes))) return;
    for (let i = 0; i * size < text.length && i < MAX_PAIRS * 8; i++) put(text.slice(i * size, (i + 1) * size), after.slice(i * bytes, (i + 1) * bytes));
  };
  const packed = before.replace(/\s/g, "");
  switch (decoder) {
    case "Base64":
      blocks(packed, 4, 3);
      break;
    case "Base32":
      blocks(packed, 8, 5);
      break;
    case "Binary":
      if (/^[01]+$/.test(packed)) blocks(packed, packed.length === after.length * 4 ? 4 : 8, 1);
      break;
    case "Hexadecimal": {
      const digits = before.replace(/0x|\\x|[\s:]/gi, "");
      if (/^[0-9a-f]+$/i.test(digits)) blocks(digits, 2, 1);
      break;
    }
    case "Morse Code": {
      const letters = to.filter((c) => !/\s/.test(c));
      before.trim().split(/\s+/).filter((c) => /^[.\-−–·]+$/.test(c)).forEach((c, i) => put(c, letters[i]));
      break;
    }
    case "Decimal":
      if (/^[\d\s,]+$/.test(before)) before.trim().split(/[\s,]+/).forEach((n, i) => put(n, to[i]));
      break;
    case "URL":
      for (const code of before.match(/(?:%[0-9a-f]{2})+/gi) ?? []) {
        try {
          put(code, decodeURIComponent(code));
        } catch {
          // Not UTF-8: nothing to show for it
        }
      }
      break;
    case "caesar":
    case "atbash":
    case "rot47":
    case "rot18":
      Array.from(before).slice(0, 400).forEach((c, i) => c !== to[i] && put(c, to[i]));
      break;
  }
  return out;
}
