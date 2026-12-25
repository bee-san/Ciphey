// The sound of a mechanical keyboard, a Hi75, at every button of the site, and while typing for who
// wants that. Seven keys were recorded, each going down and coming up (Josh Comeau's button-sounds,
// MIT). Settings has the switches; the choices are remembered (localStorage, on this device only).
//
// One listener hears the whole page, so a new button needs nothing. No sound is ever waited for:
// without audio, or before the recordings are here, a press is silent.

import { load, save } from "../lib/store";
import { activates, type Key, Presses, TOUCH_MS, types } from "./presses";

// --- The switches -----------------------------------------------------------------------------

const BUTTONS = "ciphey-button-sounds";
const TYPING = "ciphey-typing-sounds";
/** The one switch there was before these two. Whoever turned it off wants silence. */
const BEFORE = "ciphey-key-sounds";
/** The choices the browser didn't save: they last until the page is closed. */
const unsaved = new Map<string, boolean>();

const choice = (key: string): unknown => unsaved.get(key) ?? load(key);

function choose(key: string, on: boolean): void {
  if (save(key, on)) unsaved.delete(key);
  else unsaved.set(key, on);
}

export function buttonSoundsOn(): boolean {
  const chosen = choice(BUTTONS);
  return typeof chosen === "boolean" ? chosen : load(BEFORE) !== false;
}

export const typingSoundsOn = (): boolean => choice(TYPING) === true;

export function setButtonSounds(on: boolean): void {
  choose(BUTTONS, on);
  if (on) demonstrate();
}

export function setTypingSounds(on: boolean): void {
  choose(TYPING, on);
  // (the switch itself has clicked already, if buttons do)
  if (on && !buttonSoundsOn()) demonstrate();
}

// --- The recordings ---------------------------------------------------------------------------

/** `hi75.flac` has the seven keys going down, then the same seven coming up, one every `SLOT` seconds. */
const KEYS = 7;
const SLOT = 0.14;
const LENGTH = 0.13;
const VOLUME = 0.315;
/** The least time between a key's two sounds, in seconds: a quick tap still sounds like down and up. */
const APART = 0.06;
/** A sound that would come later than this after its press, in ms, isn't made. */
const LATE_MS = 250;
/** After this long without a sound, the sound card is let go. */
const IDLE_MS = 30_000;

let recordings: Promise<AudioBuffer | null> | null = null;

/** Fetches the recordings once. They are decoded without the sound card, which a page may only use after a press. */
function fetchRecordings(): Promise<AudioBuffer | null> {
  recordings ??= (async () => {
    try {
      const response = await fetch(new URL("./sounds/hi75.flac", import.meta.url), { priority: "low" });
      if (!response.ok) return null;
      return await new OfflineAudioContext(1, 1, 48_000).decodeAudioData(await response.arrayBuffer());
    } catch {
      // The connection was lost, or this browser can't play it
      return null;
    }
  })();
  return recordings;
}

let audio: { context: AudioContext; out: GainNode } | null = null;
let idle = 0;

/** Has the browser's audio running, which it only allows at a press. */
async function wake(): Promise<void> {
  if (!audio) {
    const context = new AudioContext({ latencyHint: "interactive" });
    const out = new GainNode(context, { gain: VOLUME });
    out.connect(context.destination);
    audio = { context, out };
  }
  const { context } = audio;
  window.clearTimeout(idle);
  idle = window.setTimeout(() => void context.suspend().catch(() => {}), IDLE_MS);
  if (context.state !== "running") await context.resume();
}

/** Calls `play` once a sound can be made, unless that takes too long. */
async function whenReady(play: (context: AudioContext, out: GainNode, keys: AudioBuffer) => void, late = LATE_MS): Promise<void> {
  const asked = performance.now();
  try {
    const [keys] = await Promise.all([fetchRecordings(), wake()]);
    if (keys && audio && performance.now() - asked < late) play(audio.context, audio.out, keys);
  } catch {
    // No audio in this browser: the page goes on without it
  }
}

/** One of the seven keys, by chance, and a little higher or lower each time. */
class Hi75Key implements Key {
  private readonly slot = Math.floor(Math.random() * KEYS);
  private readonly rate = 0.97 + Math.random() * 0.06;
  /** When it went down, in the audio's time. */
  private struck: number | null = null;
  private dropped = false;

  constructor(private readonly late?: number) {}

  down(): void {
    void whenReady((context, out, keys) => {
      if (!this.dropped) this.strike(context, out, keys);
    }, this.late);
  }

  up(): void {
    void whenReady((context, out, keys) => {
      const struck = this.strike(context, out, keys);
      this.play(context, out, keys, KEYS + this.slot, Math.max(context.currentTime, struck + APART));
    }, this.late);
  }

  drop(): void {
    this.dropped = true;
  }

  private strike(context: AudioContext, out: GainNode, keys: AudioBuffer): number {
    if (this.struck === null) {
      this.struck = context.currentTime;
      this.play(context, out, keys, this.slot, this.struck);
    }
    return this.struck;
  }

  private play(context: AudioContext, out: GainNode, buffer: AudioBuffer, slot: number, at: number): void {
    const source = new AudioBufferSourceNode(context, { buffer, playbackRate: this.rate });
    source.connect(out);
    source.start(at, slot * SLOT, LENGTH);
  }
}

/** Lets a switch that was just turned on be heard, also if the recordings are still to come. */
function demonstrate(): void {
  const key = new Hi75Key(2000);
  key.down();
  key.up();
}

// --- The page ---------------------------------------------------------------------------------

const TICK = "input:is([type=checkbox], [type=radio])";
/** What clicks: all that looks like a button, but not a link in a text. */
const CONTROLS = `button, summary, select, ${TICK}, input:is([type=button], [type=submit], [type=reset]), :is([role=button], [role=tab], [role=switch], [role=option], [role=menuitem]), a:is(.button, .icon-button, .chip), nav a`;

/** The control that a press on `target` presses, if it's one that clicks. */
function controlAt(target: EventTarget | null): Element | null {
  if (!(target instanceof Element)) return null;
  let at: Element | null = target.closest(`a, label, input, textarea, ${CONTROLS}`);
  // A press on the label of a box or a switch is one on the box
  if (at instanceof HTMLLabelElement) at = at.control?.matches(TICK) ? at.control : null;
  return at?.matches(CONTROLS) && !at.matches(':disabled, [aria-disabled="true"]') ? at : null;
}

const POINTER = "pointer";
/** A finger that comes this soon after the page moved, in ms, may only be there to stop it. */
const SCROLLING_MS = 100;
/** The least time between two typed keys that are heard, in ms. */
const GAP_MS = 30;

/** Has every button of the page sound like a keyboard, and every text box if that's switched on. */
export function initSounds(): void {
  const presses = new Presses(() => new Hi75Key());
  const visible = () => document.visibilityState === "visible";
  const listen = <K extends keyof WindowEventMap>(type: K, on: (e: WindowEventMap[K]) => void) => window.addEventListener(type, on, { capture: true, passive: true });

  let scrolled = -Infinity;
  listen("scroll", () => void (scrolled = performance.now()));
  listen("pointerdown", (e) => {
    if (!e.isPrimary || e.button !== 0) return;
    const control = controlAt(e.target);
    if (!control || !visible() || !buttonSoundsOn()) return;
    const wait = performance.now() - scrolled < SCROLLING_MS ? Infinity : TOUCH_MS;
    presses.down(POINTER, control, e.pointerType === "mouse" ? 0 : wait);
  });
  listen("pointerup", (e) => {
    if (!e.isPrimary || e.button !== 0) return;
    if (e.pointerType !== "mouse") presses.lift(POINTER);
    else presses.up(POINTER, controlAt(e.target));
  });
  // The browser says with a click that a touch, or a pen's, was a tap. The mouse's key has come up already
  listen("click", (e) => {
    if (e.isTrusted) presses.up(POINTER, controlAt(e.target));
  });
  // The page scrolls, or a link is dragged away
  listen("pointercancel", (e) => {
    if (e.isPrimary) presses.cancel(POINTER);
  });

  let typed = -Infinity;
  listen("keydown", (e) => {
    if (e.repeat || !(e.target instanceof Element) || !visible()) return;
    // The click of a key is not that of a touch before it
    presses.cancel(POINTER);
    // (:read-write is a field that can be typed in, so no button, slider or link to copy)
    if (e.target.matches(":read-write")) {
      if (!types(e) || e.timeStamp - typed < GAP_MS || !typingSoundsOn()) return;
      typed = e.timeStamp;
      return presses.down(e.code);
    }
    const control = controlAt(e.target);
    if (!control || !activates(e, control.matches("a") ? "link" : control.matches(TICK) ? "tick" : "other") || !buttonSoundsOn()) return;
    // Enter acts at once and may take the focus elsewhere. Space acts when it's let go, if the focus is still there
    presses.down(e.code, e.key === " " ? control : null);
  });
  listen("keyup", (e) => presses.up(e.code, controlAt(e.target)));
  // What is let go in another window isn't heard here
  window.addEventListener("blur", () => presses.cancelAll());

  // The recordings are fetched once the page has all it needs, and only if they're going to be used
  const fetchSoon = () => {
    if (!buttonSoundsOn() && !typingSoundsOn()) return;
    if ("requestIdleCallback" in window) window.requestIdleCallback(() => void fetchRecordings(), { timeout: 3000 });
    else setTimeout(() => void fetchRecordings(), 500);
  };
  if (document.readyState === "complete") fetchSoon();
  else window.addEventListener("load", fetchSoon, { once: true });
}
