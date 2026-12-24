import { describe, expect, it } from "vitest";
import { thock, types } from "../../src/shell/key-sounds";

describe("types", () => {
  const press = (key: string, part: { repeat?: boolean; ctrlKey?: boolean; metaKey?: boolean; altGr?: boolean } = {}) =>
    types({ key, repeat: false, ctrlKey: false, metaKey: false, getModifierState: (name: string) => name === "AltGraph" && part.altGr === true, ...part });
  it("takes characters, and the keys that delete or start a line", () => {
    for (const key of ["a", "A", "é", "あ", "😀", " ", "Enter", "Backspace", "Delete"]) expect(press(key), key).toBe(true);
  });
  it("takes dead keys, input methods and the keyboards of phones, which don’t name the key", () => {
    for (const key of ["Dead", "Process", "Unidentified"]) expect(press(key), key).toBe(true);
  });
  it("leaves out modifiers, Escape and the keys that only move", () => {
    for (const key of ["Shift", "Control", "Alt", "AltGraph", "Meta", "CapsLock", "Escape", "Tab", "ArrowLeft", "Home", "PageDown", "F5"]) expect(press(key), key).toBe(false);
  });
  it("leaves out a key held down, and shortcuts such as a paste", () => {
    expect(press("a", { repeat: true })).toBe(false);
    expect(press("v", { ctrlKey: true })).toBe(false);
    expect(press("v", { metaKey: true })).toBe(false);
  });
  it("takes a character typed with AltGr, which some systems send as Ctrl+Alt", () => {
    expect(press("@", { ctrlKey: true, altGr: true })).toBe(true);
  });
  it("leaves out the events without a key that filling in a form sends", () => {
    expect(press(undefined as unknown as string)).toBe(false);
  });
});

describe("thock", () => {
  const RATE = 48_000;
  /** The share of the sound's energy below `hertz`. */
  const below = (samples: Float32Array, hertz: number): number => {
    let low = 0;
    let all = 0;
    for (let f = 10; f < 12_000; f += 20) {
      let re = 0;
      let im = 0;
      samples.forEach((s, i) => {
        re += s * Math.cos((2 * Math.PI * f * i) / RATE);
        im += s * Math.sin((2 * Math.PI * f * i) / RATE);
      });
      all += re * re + im * im;
      if (f < hertz) low += re * re + im * im;
    }
    return low / all;
  };
  /** The same "random" numbers in every run (a linear congruential generator). */
  const seeded = (seed: number) => () => {
    seed = (seed * 48_271) % 2_147_483_647;
    return seed / 2_147_483_647;
  };

  it("is 60 ms long, begins and ends in silence, and peaks at 1", () => {
    const samples = thock(RATE, seeded(1));
    expect(samples.length).toBe(RATE * 0.06);
    expect(Math.abs(samples[0] as number)).toBe(0);
    expect(Math.abs(samples.at(-1) as number)).toBeLessThan(0.001);
    expect(samples.reduce((m, s) => Math.max(m, Math.abs(s)), 0)).toBeCloseTo(1, 5);
  });
  it("is deep, not a click, whatever the noise in it", () => {
    for (let seed = 1; seed <= 5; seed++) {
      const samples = thock(RATE, seeded(seed * 7919));
      expect(below(samples, 600), `seed ${seed}`).toBeGreaterThan(0.9);
      expect(below(samples, 1600), `seed ${seed}`).toBeGreaterThan(0.98);
    }
  });
});
