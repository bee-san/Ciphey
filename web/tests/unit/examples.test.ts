// Every example on the home page is made here again with Node's own Buffer and crypto, so an
// edit to examples.ts that breaks one fails here, not only in the browser.
// scripts/make-examples.py does the same in Python.
import { createHash } from "node:crypto";
import { deflateSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { EXAMPLES } from "../../src/decode/examples";
import { explain, identifyLocally } from "../../src/lib/identity";

const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");
const b64url = (s: string) => Buffer.from(s, "utf8").toString("base64url");
const MORSE: Record<string, string> = {
  A: ".-", B: "-...", C: "-.-.", D: "-..", E: ".", F: "..-.", G: "--.", H: "....", I: "..", J: ".---", K: "-.-", L: ".-..", M: "--",
  N: "-.", O: "---", P: ".--.", Q: "--.-", R: ".-.", S: "...", T: "-", U: "..-", V: "...-", W: ".--", X: "-..-", Y: "-.--", Z: "--..",
};
const morse = (s: string) =>
  s
    .toUpperCase()
    .split(" ")
    .map((w) => [...w].map((c) => MORSE[c]).join(" "))
    .join(" / ");
const BRAILLE = "⠁⠃⠉⠙⠑⠋⠛⠓⠊⠚⠅⠇⠍⠝⠕⠏⠟⠗⠎⠞⠥⠧⠺⠭⠽⠵";
const braille = (s: string) => s.replace(/[a-z]/g, (c) => BRAILLE[c.charCodeAt(0) - 97] as string).replaceAll(" ", "\u2800");
/** An emoji for every byte: https://github.com/AdamNiederer/base100 */
const base100 = (s: string) => String.fromCodePoint(...[...Buffer.from(s)].map((b) => 0x1f3f7 + b));
const base32 = (s: string) => {
  const bits = [...Buffer.from(s)].map((b) => b.toString(2).padStart(8, "0")).join("");
  const digits = (bits.match(/.{1,5}/g) ?? []).map((five) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[Number.parseInt(five.padEnd(5, "0"), 2)]);
  return digits.join("").padEnd(Math.ceil(digits.length / 8) * 8, "=");
};

const make: Record<string, (plaintext: string) => string> = {
  jwt: (p) => [b64url('{"alg":"HS256"}'), b64url(p), b64url("signature-goes-here")].join("."),
  md5: (p) => createHash("md5").update(p).digest("hex"),
  aws: () => "AKIAIOSFODNN7EXAMPLE",
  gcp: () => "AIza" + "SyEXAMPLE-KEY-THAT-OPENS-NOTHING-00",
  "ctf-flag": (p) => b64(Buffer.from(p).toString("hex")),
  morse,
  base64x3: (p) => b64(b64(b64(p))),
  base64x5: (p) => b64(b64(b64(b64(b64(p))))),
  chain: (p) => base32(base100(deflateSync(Buffer.from(braille(p)).toString("hex"), { level: 9 }).toString("base64"))),
};

describe("the home page’s examples", () => {
  it("have a check each", () => {
    expect(EXAMPLES.map((e) => e.id).sort()).toEqual(Object.keys(make).sort());
  });
  for (const example of EXAMPLES) {
    it(`${example.label}: the input is what the label says`, () => {
      expect((make[example.id] as (p: string) => string)(example.plaintext ?? "")).toBe(example.input);
      expect(example.plaintext ?? example.identity).toBeTruthy();
    });
  }
  it("say what an identified text is, not only its name", () => {
    for (const { identity } of EXAMPLES) if (identity) expect(explain(identity), identity).not.toBe("");
  });
  it("name the token and the hash without an engine", () => {
    const label = (id: string) => identifyLocally(EXAMPLES.find((e) => e.id === id)?.input ?? "")?.label;
    expect(label("jwt")).toBe("JSON Web Token");
    expect(label("md5")).toBe("Possible MD5 hash");
  });
});
