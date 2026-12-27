// Which hash a text could be, by its length, alphabet and prefix, as Name That Hash does for
// the command line. The table is this site's own: the formats hashcat documents
// (https://hashcat.net/wiki/doku.php?id=example_hashes), the most common first, with their
// hashcat modes.

export interface HashName {
  name: string;
  /** Its number in hashcat's -m option, if hashcat has one. */
  mode: number | null;
}

const hex = (length: number) => new RegExp(`^[0-9a-f]{${length}}$|^[0-9A-F]{${length}}$`);

const TABLE: ReadonlyArray<readonly [RegExp, ReadonlyArray<readonly [string, number | null]>]> = [
  [hex(32), [["MD5", 0], ["NTLM", 1000], ["MD4", 900], ["LM", 3000]]],
  [hex(40), [["SHA-1", 100], ["RIPEMD-160", 6000]]],
  [hex(56), [["SHA-224", 1300], ["SHA3-224", 17300]]],
  [hex(64), [["SHA-256", 1400], ["SHA3-256", 17400], ["Keccak-256", 17800], ["BLAKE2s-256", null]]],
  [hex(96), [["SHA-384", 10800], ["SHA3-384", 17500]]],
  [hex(128), [["SHA-512", 1700], ["SHA3-512", 17600], ["Whirlpool", 6100], ["BLAKE2b-512", null]]],
  [/^\*[0-9A-Fa-f]{40}$/, [["MySQL 4.1 or later", 300]]],
  [/^\$2[abxy]\$\d\d\$[./A-Za-z0-9]{53}$/, [["bcrypt", 3200]]],
  [/^\$argon2(?:i|d|id)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$/, [["Argon2", 34000]]],
  [/^\$1\$[^$]{0,8}\$[./A-Za-z0-9]{22}$/, [["md5crypt", 500]]],
  [/^\$apr1\$[^$]{0,8}\$[./A-Za-z0-9]{22}$/, [["Apache apr1", 1600]]],
  [/^\$5\$(?:rounds=\d+\$)?[^$]{0,16}\$[./A-Za-z0-9]{43}$/, [["sha256crypt", 7400]]],
  [/^\$6\$(?:rounds=\d+\$)?[^$]{0,16}\$[./A-Za-z0-9]{86}$/, [["sha512crypt", 1800]]],
  [/^\$y\$[./A-Za-z0-9]+\$[./A-Za-z0-9]{0,86}\$[./A-Za-z0-9]{43}$/, [["yescrypt", null]]],
  [/^\$[PH]\$[./A-Za-z0-9]{31}$/, [["phpass (WordPress, phpBB)", 400]]],
  [/^\$S\$[./A-Za-z0-9]{52}$/, [["Drupal 7", 7900]]],
  [/^pbkdf2_sha256\$\d+\$[^$]+\$[A-Za-z0-9+/]{43}=$/, [["Django PBKDF2-SHA256", 10000]]],
  [/^[^\s:$]{1,64}::[^\s:]{0,64}:[0-9a-fA-F]{16}:[0-9a-fA-F]{32}:[0-9a-fA-F]+$/, [["NetNTLMv2", 5600]]],
];

/** Hashes without a prefix or an alphabet of their own: one in four words of 13 letters and digits has the form of a DES one. */
const LOOSE: typeof TABLE = [
  // Two characters of salt, and 64 bits in eleven of 6 bits: the last one ends in two zero bits
  [/^[./0-9A-Za-z]{12}[.26AEIMQUYcgkosw]$/, [["DES (Unix)", 1500]]],
];

/** Whether hex digits are the bytes of ordinary ASCII text, so encoded text and not a digest. */
function isHexText(text: string): boolean {
  if (!/^(?:[0-9a-fA-F]{2})+$/.test(text)) return false;
  return (text.match(/../g) as string[]).every((pair) => {
    const byte = parseInt(pair, 16);
    return (byte >= 0x20 && byte < 0x7f) || byte === 9 || byte === 10 || byte === 13;
  });
}

/**
 * The hashes `text` could be, the likeliest first; none if it doesn't look like one. With
 * `unsolved`, for a text nothing was found in, also those whose form ordinary text can have.
 */
export function nameHash(text: string, unsolved = false): HashName[] {
  const t = text.trim();
  // Hex of readable text is an encoding, and one repeated character is padding
  if (t.length > 1024 || isHexText(t) || /^(.)\1*$/.test(t)) return [];
  const found = (unsolved ? [...TABLE, ...LOOSE] : TABLE).find(([shape]) => shape.test(t));
  return found ? found[1].map(([name, mode]) => ({ name, mode })) : [];
}

/** `MD5 (hashcat 0), NTLM (hashcat 1000)` */
export function hashList(hashes: readonly HashName[]): string {
  return hashes.map((h) => (h.mode === null ? h.name : `${h.name} (hashcat ${h.mode})`)).join(", ");
}
