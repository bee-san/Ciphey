// What a chat message says: the text in it, what is said about that, and the pattern this gives.
import { describe, expect, it } from "vitest";
import { cribIn, readMessage, wordsOf } from "../../src/chat/message";

/** The text found in a message, what is left of it, and whether that is certain. */
function read(message: string, again = false) {
  const { at, sure } = readMessage(message, again);
  return { text: at && message.slice(...at), words: wordsOf(message, at), sure };
}

describe("the text in a first message", () => {
  it.each([
    ["aGVsbG8gdGhlcmU=", "aGVsbG8gdGhlcmU=", ""],
    ["Decode this: aGVsbG8gdGhlcmU=", "aGVsbG8gdGhlcmU=", "Decode this"],
    ["What is this? 01101000 01101001 00100001", "01101000 01101001 00100001", "What is this?"],
    ["Decode SGVsbG8gdGhlcmU=, it’s from my friend.", "SGVsbG8gdGhlcmU=", "Decode , it’s from my friend."],
    ["it's a flag, I think it starts with HTCE: U1ZSRFJYdGlZWE5sTmpSOQ==", "U1ZSRFJYdGlZWE5sTmpSOQ==", "it's a flag, I think it starts with HTCE"],
    ["U1ZSRFJYdGlZWE5sTmpSOQ== is a flag that starts with HTCE", "U1ZSRFJYdGlZWE5sTmpSOQ==", "is a flag that starts with HTCE"],
    ["This came out of a JWT\neyJ1c2VyIjoiYmVlIn0", "eyJ1c2VyIjoiYmVlIn0", "This came out of a JWT"],
    ["synt{uryyb_gurer} is a flag", "synt{uryyb_gurer}", "is a flag"],
    ["68 65 6c 6c 6f is hex I think", "68 65 6c 6c 6f", "is hex I think"],
    ["please read .... . .-.. .-.. ---", ".... . .-.. .-.. ---", "please read"],
    ["Try a shift of 3 on `khoor`", "khoor", "Try a shift of 3 on"],
    ["The key is a fruit\n```\nLXFOPV EFRNHR\nABCDEF\n```", "LXFOPV EFRNHR\nABCDEF", "The key is a fruit"],
    ["Decode this: 3xpl01ted wkh txlfn", "3xpl01ted wkh txlfn", "Decode this"],
    // Said to be a code, so it is one, whatever it looks like
    ["Decode this: the cat sat on the mat", "the cat sat on the mat", "Decode this"],
  ])("%s", (message, text, words) => {
    expect(read(message)).toEqual({ text, words, sure: true });
  });

  it.each([
    ["Wkh txlfn eurzq ira mxpsv", "Wkh txlfn eurzq ira mxpsv", ""],
    ["What is wkh txlfn eurzq ira?", "wkh txlfn eurzq ira", "What is ?"],
    ["it’s a caesar cipher\nWkh txlfn eurzq ira", "Wkh txlfn eurzq ira", "it’s a caesar cipher"],
    ["what does “dlrow olleh” say", "dlrow olleh", "what does say"],
    ["I got this on a postcard near Whitby Abbey", "postcard near Whitby Abbey", "I got this on a"],
  ])("%s: a checker has to look at it", (message, text, words) => {
    expect(read(message)).toEqual({ text, words, sure: false });
  });

  it.each(["", "  ", "decode this", "it’s a flag, I think it starts with HTCE", "The key is LEMON42ab", "hello"])("isn’t there: %s", (message) => {
    expect(read(message).text).toBeNull();
  });
});

it("doesn’t take long over a long text without a space, or with nothing else", () => {
  const start = performance.now();
  for (const text of [`${".".repeat(60_000)}x`, `x${"-".repeat(60_000)}x`, `${" ".repeat(60_000)}x`, "{".repeat(60_000), "aB".repeat(30_000), "ab ".repeat(20_000)]) wordsOf(text, readMessage(`decode ${text}`).at);
  expect(performance.now() - start).toBeLessThan(2_000);
});

describe("a message after the first", () => {
  it.each(["it’s a flag", "try Caesar with a shift of 3", "the key is a fruit", "it starts with HTCE{", "the key is: LEMON", "hint: it names a lighthouse in Cornwall", "try `rot13`", "no, the key is LEMON42ab", "the answer has “bridge” in it", "HTCE"])(
    "is about the same text: %s",
    (message) => {
      expect(read(message, true)).toMatchObject({ text: null, words: message });
    },
  );
  it.each([
    ["now decode this: Wkh txlfn eurzq ira", "Wkh txlfn eurzq ira"],
    ["aGVsbG8gdGhlcmU=", "aGVsbG8gdGhlcmU="],
    ["and what about aGVsbG8gdGhlcmU= then", "aGVsbG8gdGhlcmU="],
  ])("can bring another: %s", (message, text) => {
    expect(read(message, true)).toMatchObject({ text, sure: true });
  });
});

describe("the pattern in what is said", () => {
  it.each([
    ["it’s a flag, I think it starts with HTCE", "(?i)^HTCE"],
    ["It begins with the word “meet me”.", "(?i)^meet me"],
    ["it starts with the letters abc, I think", "(?i)^abc"],
    ["the format is picoCTF{...}", "(?i)picoCTF\\{"],
    ["it starts with HTCE{", "(?i)HTCE\\{"],
    ["it contains the word bridge", "(?i)bridge"],
    ["it contains “a.b”", "(?i)a\\.b"],
    ["it ends with kenobi!", "(?i)kenobi$"],
    ["it starts with THE", "(?i)^THE"],
  ])("%s", (words, crib) => {
    expect(cribIn(words)).toBe(crib);
  });
  it.each(["it’s a flag", "it starts with a letter", "it contains coordinates", "it has something to do with trains", "the key is a fruit", ""])("isn’t there: %s", (words) => {
    expect(cribIn(words)).toBeNull();
  });
});
