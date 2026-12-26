// Whether a text is the alphabet of an encoding, rather than something encoded with it. The
// command line has the same rules in src/agent/alphabet.rs.

const DIGITS = "0123456789";
const CAPITALS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const SMALL = CAPITALS.toLowerCase();
const USUAL = "the usual order";

/** Encodings, and the orders their characters are known in, each with its name. */
const FAMILIES: ReadonlyArray<readonly [string, ReadonlyArray<readonly [string, string]>]> = [
  ["Base32", [[USUAL, `${CAPITALS}234567`]]],
  ["Base36", [[USUAL, DIGITS + CAPITALS]]],
  [
    "Base58",
    [
      [USUAL, "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"],
      ["Flickr’s order", "123456789abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ"],
      ["Ripple’s order", "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"],
    ],
  ],
  ["Base62", [[USUAL, DIGITS + CAPITALS + SMALL], ["the order with small letters first", DIGITS + SMALL + CAPITALS]]],
  ["Base64", [[USUAL, `${CAPITALS}${SMALL}${DIGITS}+/`]]],
  ["Base64url", [[USUAL, `${CAPITALS}${SMALL}${DIGITS}-_`]]],
];

export interface Alphabet {
  /** "Base58 alphabet in another order" */
  name: string;
  /** "every 21st character of the usual order, starting at J", or null if there is no simple rule. */
  order: string | null;
}

/** The alphabet that `text` is: each character of an encoding exactly once, and nothing else. */
export function nameAlphabet(text: string): Alphabet | null {
  const t = text.trim().replace(/=$/, "");
  for (const [encoding, orders] of FAMILIES) {
    const usual = orders[0]?.[1] ?? "";
    if (t.length !== usual.length) continue;
    const characters = /[A-Z]/.test(t) || /[a-z]/.test(usual) ? t : t.toUpperCase();
    // As long as the alphabet and nothing missing: each character is there once
    if (!Array.from(usual).every((c) => characters.includes(c))) continue;
    const known = orders.find(([, order]) => order === characters)?.[0];
    const order = known ?? orders.map(([name, from]) => steps(characters, name, from)).find((found) => found !== null) ?? null;
    return { name: `${encoding} alphabet${order === USUAL ? "" : " in another order"}`, order };
  }
  return null;
}

/** What an alphabet is for, in a sentence or two. */
export function aboutAlphabet({ order }: Alphabet): string {
  const rule = order === USUAL ? "" : order ? `It is ${order}. ` : "The order follows no simple rule. ";
  return `${rule}It has each character once, so it isn’t an encoded message but the key to messages written with it.`;
}

/** How `characters` are taken from `order` at a constant distance, going round at its ends; null if they aren't. */
function steps(characters: string, name: string, order: string): string | null {
  const n = order.length;
  const places = Array.from(characters, (c) => order.indexOf(c));
  const distances = new Set(places.slice(1).map((to, i) => (to + n - (places[i] as number)) % n));
  if (distances.size !== 1) return null;
  const [distance = 1] = distances;
  const backwards = distance > n / 2;
  const step = backwards ? n - distance : distance;
  return `${step === 1 ? "" : `every ${ordinal(step)} character of `}${name}${backwards ? " backwards" : ""}, starting at ${characters[0]}`;
}

/** `21st` for 21. */
function ordinal(n: number): string {
  const ending = Math.floor(n / 10) === 1 ? "th" : (["th", "st", "nd", "rd"][n % 10] ?? "th");
  return `${n}${ending}`;
}
