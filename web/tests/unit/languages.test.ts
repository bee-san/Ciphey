import { describe, expect, it, vi } from "vitest";
import { nowInEveryLanguage } from "../../src/decode/words";
import { Languages } from "../../src/shell/languages";

/** A worker that keeps what it's sent, and can say that it's no use. */
class FakeWorker extends EventTarget {
  readonly posted: unknown[] = [];
  postMessage(message: unknown) {
    this.posted.push(message);
  }
  refuse() {
    this.dispatchEvent(new MessageEvent("message", { data: { type: "languages-refused" } }));
  }
}
const worker = () => new FakeWorker() as FakeWorker & Worker;
const packs = new ArrayBuffer(8);
const message = { type: "languages", id: 0, packs };

describe("Languages", () => {
  it("are downloaded once, for the workers there are and for later ones", async () => {
    const get = vi.fn(() => Promise.resolve(packs));
    const languages = new Languages(get);
    const heard = vi.fn();
    languages.on(heard);
    const first = worker();
    languages.give(first);
    expect(get).not.toHaveBeenCalled();
    expect(first.posted).toEqual([]);
    await Promise.all([languages.load(), languages.load()]);
    const later = worker();
    languages.give(later);
    await languages.load();
    expect(get).toHaveBeenCalledTimes(1);
    expect(heard).toHaveBeenCalledTimes(1);
    expect(first.posted).toEqual([message]);
    expect(later.posted).toEqual([message]);
    expect(languages).toMatchObject({ packs, failed: false });
  });
  it("can fail to load, which ends the wait, and are there after another try", async () => {
    let online = false;
    const languages = new Languages(() => (online ? Promise.resolve(packs) : Promise.reject(new Error("offline"))));
    const w = worker();
    languages.give(w);
    await languages.load();
    expect(languages).toMatchObject({ packs: null, failed: true });
    expect(w.posted).toEqual([]);
    online = true;
    languages.retry();
    expect(languages.failed).toBe(false);
    await languages.load();
    expect(languages).toMatchObject({ packs, failed: false });
    expect(w.posted).toEqual([message]);
    // With nothing missing there's nothing to try
    languages.retry();
    expect(languages.packs).toBe(packs);
  });
  it("count as missing when a worker says that the file is something else", async () => {
    const languages = new Languages(() => Promise.resolve(packs));
    const w = worker();
    languages.give(w);
    await languages.load();
    w.refuse();
    expect(languages).toMatchObject({ packs: null, failed: true });
    languages.retry();
    await languages.load();
    expect(w.posted).toEqual([message, message]);
    expect(languages.failed).toBe(false);
  });
});

describe("nowInEveryLanguage", () => {
  it("says what became of the answer for English only", () => {
    expect(nowInEveryLanguage(true, false)).toBe("This answer was found once the other languages had loaded.");
    expect(nowInEveryLanguage(true, true)).toMatch(/The one before it is under Other Answers\.$/);
    expect(nowInEveryLanguage(false, true)).toMatch(/only knew English\. With every language, it found none\.$/);
  });
});
