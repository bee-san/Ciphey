import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { activates, Presses, TOUCH_MS, types } from "../../src/shell/presses";
import { buttonSoundsOn, setButtonSounds, setTypingSounds, typingSoundsOn } from "../../src/shell/sounds";

describe("Presses", () => {
  /** What the keys did, each with its number: `1 down`. */
  let heard: string[] = [];
  let presses: Presses;
  beforeEach(() => {
    vi.useFakeTimers();
    heard = [];
    let keys = 0;
    presses = new Presses(() => {
      const n = ++keys;
      return { down: () => heard.push(`${n} down`), up: () => heard.push(`${n} up`), drop: () => heard.push(`${n} dropped`) };
    });
  });
  afterEach(() => void vi.useRealTimers());

  it("has the same key go down with a press and come up with its release", () => {
    presses.down("pointer", "a button");
    expect(heard).toEqual(["1 down"]);
    presses.up("pointer", "a button");
    expect(heard).toEqual(["1 down", "1 up"]);
  });
  it("makes no second sound when a press is let go elsewhere, or called off", () => {
    presses.down("pointer", "a button");
    presses.up("pointer", "another");
    presses.down("pointer", "a button");
    presses.up("pointer", null);
    presses.down("pointer", "a button");
    presses.cancel("pointer");
    presses.up("pointer", "a button");
    expect(heard).toEqual(["1 down", "1 dropped", "2 down", "2 dropped", "3 down", "3 dropped"]);
  });
  it("makes no sound for a release without a press", () => {
    presses.up("pointer", "a button");
    expect(heard).toEqual([]);
  });
  it("waits with a touch, so the start of a scroll is silent", () => {
    presses.down("pointer", "a button", TOUCH_MS);
    vi.advanceTimersByTime(TOUCH_MS - 1);
    presses.cancel("pointer");
    vi.advanceTimersByTime(1000);
    expect(heard).toEqual(["1 dropped"]);
  });
  it("hears a touch that stays, and a tap that is over before the wait is", () => {
    presses.down("pointer", "a button", TOUCH_MS);
    vi.advanceTimersByTime(TOUCH_MS);
    expect(heard).toEqual(["1 down"]);
    presses.lift("pointer");
    presses.up("pointer", "a button");
    presses.down("pointer", "a button", TOUCH_MS);
    presses.lift("pointer");
    presses.up("pointer", "a button");
    vi.advanceTimersByTime(1000);
    // (coming up has a key go down first)
    expect(heard).toEqual(["1 down", "1 up", "2 up"]);
  });
  it("makes no sound for a touch that was no tap, such as one that stops a scroll", () => {
    presses.down("pointer", "a button", Infinity);
    vi.advanceTimersByTime(1000);
    presses.lift("pointer");
    presses.down("pointer", "a button", TOUCH_MS);
    presses.lift("pointer");
    vi.advanceTimersByTime(1000);
    expect(heard).toEqual(["1 dropped"]);
  });
  it("keeps keys apart that are held at the same time, and lets go of all of them", () => {
    presses.down("KeyA");
    presses.down("KeyB");
    presses.up("KeyA");
    expect(heard).toEqual(["1 down", "2 down", "1 up"]);
    presses.down("KeyC");
    presses.cancelAll();
    presses.up("KeyB");
    expect(heard.slice(3)).toEqual(["3 down", "2 dropped", "3 dropped"]);
  });
});

describe("activates", () => {
  const press = (key: string, control: "link" | "tick" | "other", part = {}) => activates({ key, ctrlKey: false, metaKey: false, altKey: false, ...part }, control);
  it("takes Enter and Space on a button", () => {
    expect(press("Enter", "other")).toBe(true);
    expect(press(" ", "other")).toBe(true);
  });
  it("leaves out Space on a link and Enter on a box to tick, which do nothing", () => {
    expect([press("Enter", "link"), press(" ", "link")]).toEqual([true, false]);
    expect([press("Enter", "tick"), press(" ", "tick")]).toEqual([false, true]);
  });
  it("leaves out other keys and shortcuts", () => {
    for (const key of ["a", "Tab", "Escape", "ArrowDown"]) expect(press(key, "other"), key).toBe(false);
    expect(press("Enter", "other", { ctrlKey: true })).toBe(false);
  });
});

describe("types", () => {
  const press = (key: string, part: { ctrlKey?: boolean; metaKey?: boolean; altGr?: boolean } = {}) =>
    types({ key, ctrlKey: false, metaKey: false, getModifierState: (name: string) => name === "AltGraph" && part.altGr === true, ...part });
  it("takes characters, and the keys that delete or start a line", () => {
    for (const key of ["a", "A", "é", "あ", "😀", " ", "Enter", "Backspace", "Delete"]) expect(press(key), key).toBe(true);
  });
  it("takes dead keys, input methods and the keyboards of phones, which don’t name the key", () => {
    for (const key of ["Dead", "Process", "Unidentified"]) expect(press(key), key).toBe(true);
  });
  it("leaves out modifiers, Escape and the keys that only move", () => {
    for (const key of ["Shift", "Control", "Alt", "AltGraph", "Meta", "CapsLock", "Escape", "Tab", "ArrowLeft", "Home", "PageDown", "F5"]) expect(press(key), key).toBe(false);
  });
  it("leaves out shortcuts such as a paste", () => {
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

describe("the switches", () => {
  let stored: Map<string, string>;
  beforeEach(() => {
    stored = new Map();
    vi.stubGlobal("localStorage", { getItem: (k: string) => stored.get(k) ?? null, setItem: (k: string, v: string) => void stored.set(k, v) });
  });
  afterEach(() => void vi.unstubAllGlobals());

  it("has buttons on and typing off at first", () => {
    expect([buttonSoundsOn(), typingSoundsOn()]).toEqual([true, false]);
  });
  it("keeps the silence of someone who switched the old sound off", () => {
    stored.set("ciphey-key-sounds", "false");
    expect([buttonSoundsOn(), typingSoundsOn()]).toEqual([false, false]);
  });
  it("doesn’t take the old switch for the one of typing", () => {
    stored.set("ciphey-key-sounds", "true");
    expect([buttonSoundsOn(), typingSoundsOn()]).toEqual([true, false]);
  });
  it("remembers each choice, also over the old one, and goes on without audio", () => {
    stored.set("ciphey-key-sounds", "false");
    setButtonSounds(true);
    expect([buttonSoundsOn(), typingSoundsOn()]).toEqual([true, false]);
    setTypingSounds(true);
    setButtonSounds(false);
    expect([buttonSoundsOn(), typingSoundsOn()]).toEqual([false, true]);
    expect(Object.fromEntries(stored)).toEqual({ "ciphey-key-sounds": "false", "ciphey-button-sounds": "false", "ciphey-typing-sounds": "true" });
  });
  it("uses a choice the browser can’t save until the page is closed", () => {
    const { setItem } = localStorage;
    localStorage.setItem = () => {
      throw new Error("full");
    };
    setButtonSounds(false);
    expect(buttonSoundsOn()).toBe(false);
    localStorage.setItem = setItem;
    setButtonSounds(true);
    expect(buttonSoundsOn()).toBe(true);
  });
});
