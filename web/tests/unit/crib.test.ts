import { describe, expect, it } from "vitest";
import { fromRegex, NO_CRIB, toRegex } from "../../src/lib/crib";

const plain = (text: string) => ({ text, isRegex: false });
const regex = (text: string) => ({ text, isRegex: true });

describe("what the row asks a search for", () => {
  it("is what was typed, in capitals or not", () => {
    expect(toRegex(plain("flag{"))).toBe("(?i)flag\\{");
    expect(toRegex(plain("a.b*c+d?e(f)g[h]i|j^k$l\\m}"))).toBe("(?i)a\\.b\\*c\\+d\\?e\\(f\\)g\\[h\\]i\\|j\\^k\\$l\\\\m\\}");
    // Not symbols of a regular expression in Rust, where some escapes mean something else
    expect(toRegex(plain("AXO-{ é/#&~<>"))).toBe("(?i)AXO-\\{ é/#&~<>");
  });
  it("is nothing for an empty row, and has no space from a phone’s keyboard", () => {
    for (const crib of [NO_CRIB, plain("  "), regex(""), regex("  ")]) expect(toRegex(crib)).toBe("");
    expect(toRegex(plain(" flag{ "))).toBe("(?i)flag\\{");
  });
  it("is a regular expression as it was typed", () => {
    expect(toRegex(regex("^flag\\{ "))).toBe("^flag\\{ ");
  });
});

describe("a search’s regular expression in the row", () => {
  it("is what was typed", () => {
    for (const text of ["flag{", "a.b*c+d?e(f)g[h]i|j^k$l\\m}", "AXO-{ é", "\\n", "\\\\", "(?i)x"]) expect(fromRegex(toRegex(plain(text)))).toEqual(plain(text));
    for (const text of ["flag\\{", "^a$", "(?i)a.c", "(?i)\\d+", "(?i)a\\-b", "(?i)"]) expect(fromRegex(toRegex(regex(text)))).toEqual(regex(text));
    expect(fromRegex("")).toEqual(NO_CRIB);
  });
});
