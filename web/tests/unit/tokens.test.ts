// The same cases as the tests of src/decoders/tokens.rs, so the page and Ciphey read the same tokens.

import { describe, expect, it } from "vitest";
import { indented, readToken } from "../../src/lib/tokens";

const signature = (bytes: number) => Buffer.from(Array.from({ length: bytes }, (_, i) => ((i * 73) & 255) ^ 0xa5));

/** An origin trial token with a made-up signature. */
function trial(json: string, version = 3): string {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(Buffer.byteLength(json));
  return Buffer.concat([Buffer.from([version]), signature(64), length, Buffer.from(json)]).toString("base64");
}

/** Their JSON gives two, one and no `=` at the end. */
const TRIALS = ["A", "AB", "ABC"].map((name) => `{"origin":"https://a.example","feature":"${name}","expiry":1}`);
const CLAIMS = '{"user":"sam","role":"admin"}';
const url = (text: string | Buffer) => Buffer.from(text).toString("base64url");
const jwt = (bytes: number, header = '{"alg":"HS256"}', claims = CLAIMS) => `${url(header)}.${url(claims)}.${url(signature(bytes))}`;

const TOKENS: Array<[token: string, contents: string]> = [...TRIALS.map((json): [string, string] => [trial(json), json]), [jwt(32), CLAIMS], [jwt(255), CLAIMS], [jwt(0), CLAIMS]];
const wrapped = (text: string, width: number) => (text.match(new RegExp(`.{1,${width}}`, "g")) as string[]).join("\n");
const contents = (text: string) => readToken(text)?.contents ?? null;

describe("tokens", () => {
  it("are read with what they are, their header and when they expire", () => {
    expect(readToken(jwt(32))).toMatchObject({ label: "JSON Web Token", decoder: "JWT", key: '{"alg":"HS256"}', contents: CLAIMS, expiry: null });
    expect(readToken(trial(TRIALS[0] as string))).toMatchObject({ label: "Origin Trial Token", decoder: "Origin Trial Token", key: null, expiry: new Date(1000) });
    expect(contents(trial(TRIALS[0] as string, 2))).toBe(TRIALS[0]);
    expect(contents(jwt(32, ' {"alg":"none"}'))).toBe(CLAIMS);
    expect(contents(jwt(32, undefined, '{"name":"Zoë 🔑"}'))).toBe('{"name":"Zoë 🔑"}');
    const token = trial(TRIALS[1] as string);
    expect(contents(token.replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_"))).toBe(TRIALS[1]);
  });
  it("are found between words", () => {
    for (const [token, json] of TOKENS) {
      for (const text of [
        ` ${token}\n`,
        `${token}\n\nCan u decode this`,
        `Can u decode this ${token}`,
        `Can u decode this\r\n\r\n${token}\r\n`,
        `As Alice says: "${token}".`,
        `\`${token}\``,
        `Origin-Trial: ${token}`,
        `Authorization: Bearer ${token}`,
        `<meta http-equiv="origin-trial" content="${token}">`,
        `token=${token}&x=1`,
        `🔑 ${token} 🔑`,
      ]) {
        expect(contents(text), text).toBe(json);
      }
    }
  });
  it("are found with whitespace in them", () => {
    for (const [token, json] of TOKENS) {
      for (const width of [64, 76]) {
        const lines = wrapped(token, width);
        for (const text of [lines, lines.replace(/\n/g, "\r\n"), `${lines}\n\nCan u decode this`, `Can u decode this\n${lines}\nthanks`]) expect(contents(text), text).toBe(json);
      }
      const last = token.startsWith("A") ? token.replace(/=+$/, "").length : token.lastIndexOf(".");
      for (let at = 1; at < last; at++) expect(contents(`${token.slice(0, at)}\n${token.slice(at)}`), `at ${at}`).toBe(json);
    }
  });
  it("are found between marks with a line break in their signature", () => {
    for (const token of [jwt(32), jwt(64), jwt(255)]) {
      for (let at = token.lastIndexOf(".") + 1; at < token.length; at++) {
        // A few letters in a line of their own could be a word
        if (/^[A-Za-z]?[a-z]*$/.test(token.slice(at))) continue;
        for (const lineBreak of ["\n", "\r\n"]) {
          const lines = token.slice(0, at) + lineBreak + token.slice(at);
          for (const text of [
            `"${lines}"`,
            `'${lines}'`,
            `\`${lines}\``,
            `“${lines}”`,
            `‘${lines}’`,
            `(${lines})`,
            `[${lines}]`,
            `<${lines}>`,
            `<jwt>${lines}</jwt>`,
            `As Alice says: "${lines}".`,
            `"Authorization: Bearer ${lines}"`,
            `"${lines}"\n\nCan u decode this`,
          ]) {
            expect(readToken(text), text).toMatchObject({ contents: CLAIMS, length: token.length });
          }
        }
      }
      for (const width of [64, 76]) expect(contents(`"${wrapped(token, width)}"`)).toBe(CLAIMS);
    }
  });
  it("don’t have what follows them in their signature", () => {
    const token = jwt(32);
    for (const text of [`${token}\nUser-1: sam`, `${token}\nUser-1"`, `"${token}\nUser-1: sam"`, `"${token}"\nUser-1"`, `"${token}\nthanks"`]) {
      expect(readToken(text), text).toMatchObject({ contents: CLAIMS, length: token.length });
    }
  });
  it("among other things aren’t what a text is about", () => {
    const token = jwt(32);
    expect(readToken(`${"The gateway wrote this to its log before it stopped. ".repeat(6)}${token}`)).toBeNull();
    expect(readToken(`${token}, ${trial(TRIALS[0] as string)}`)).toBeNull();
  });
  it("aren’t found where there are none", () => {
    const token = trial(TRIALS[0] as string);
    const others = [
      "",
      "eyJ",
      "eyJ.eyJ.eyJ",
      "www.example.com",
      "As far as Alice knows, all of eyJ is about Base64.",
      `x${token}`,
      `${trial(TRIALS[2] as string)}AAAA`,
      `${jwt(32)}/x`,
      `${jwt(32)}.c2ln.c2ln`,
      token.slice(0, -8),
      trial(TRIALS[0] as string, 4),
      `A7${"A".repeat(200)}`,
      jwt(32, '{"x":1}'), // no alg
      jwt(32, undefined, "[1]"),
      trial('{"origin":"a.example","feature":"F","expiry":1}'),
      trial('{"origin":"https://a.example","feature":"F","expiry":0}'),
      "eyJ ".repeat(50_000),
      `eyJ${"=".repeat(60_000)}x.eyJ`,
      `${"Az ".repeat(50_000)}eyJ`,
    ];
    for (const other of others) expect(readToken(other), other.slice(0, 80)).toBeNull();
  });
});

describe("indented JSON", () => {
  it("has a line for each value, and nothing else changes", () => {
    expect(indented('{"a":1,"b":{"c":[true,"x, {y}: \\"z\\""]},"d":{},"e":[ ]}')).toBe('{\n  "a": 1,\n  "b": {\n    "c": [\n      true,\n      "x, {y}: \\"z\\""\n    ]\n  },\n  "d": {},\n  "e": []\n}');
    // JSON.parse would round the first and drop one of the others
    expect(indented('{"id":12345678901234567890,"a":1,"a":2}')).toBe('{\n  "id": 12345678901234567890,\n  "a": 1,\n  "a": 2\n}');
    expect(indented(indented(CLAIMS))).toBe(indented(CLAIMS));
  });
});
