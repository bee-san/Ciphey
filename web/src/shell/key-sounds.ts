// The sound of a soft mechanical keyboard while typing in a text box: a deep, muted "thock" for
// each key. It's computed here, so there is no file to download. Settings has the switch; the
// choice is remembered (localStorage, on this device only).

import { load, save } from "../lib/store";

const KEY = "ciphey-key-sounds";
/** The choice, if the browser didn't save it: it lasts until the page is closed. */
let unsaved: boolean | null = null;

export const keySoundsOn = (): boolean => unsaved ?? load(KEY) !== false;

export function setKeySounds(on: boolean): void {
  unsaved = save(KEY, on) ? null : on;
}

const SECONDS = 0.06;

/** One thock, as samples that peak at 1: a thump that falls in pitch, and the muffled tap of the key landing. */
export function thock(rate: number, random: () => number = Math.random): Float32Array<ArrayBuffer> {
  const samples = new Float32Array(Math.round(rate * SECONDS));
  // Two low-pass filters in a row at 600 Hz take the click out of the tap
  const pass = 1 - Math.exp((-2 * Math.PI * 600) / rate);
  let once = 0;
  let twice = 0;
  let turn = 0;
  let peak = 0;
  for (let i = 0; i < samples.length; i++) {
    const t = i / rate;
    turn += (2 * Math.PI * (170 + 130 * Math.exp(-t / 0.012))) / rate;
    once += pass * (random() * 2 - 1 - once);
    twice += pass * (once - twice);
    // It swells for 2 ms, and has faded to nothing by the end
    const shape = Math.min(1, t / 0.002) * (1 - t / SECONDS);
    const sample = shape * (Math.sin(turn) * Math.exp(-t / 0.014) + 4 * twice * Math.exp(-t / 0.008));
    samples[i] = sample;
    peak = Math.max(peak, Math.abs(sample));
  }
  return samples.map((s) => s / peak);
}

/** Keys that type or delete, besides those that are a character. The last three are a dead key, an input method's and a phone's. */
const TYPING = new Set(["Enter", "Backspace", "Delete", "Dead", "Process", "Unidentified"]);
/** The wide keys sound deeper. */
const WIDE = new Set([" ", "Enter", "Backspace"]);

type Press = Pick<KeyboardEvent, "key" | "repeat" | "ctrlKey" | "metaKey" | "getModifierState">;

/** Whether a press types something: not a shortcut (a paste is one), a modifier, or a key held down. */
export function types(e: Press): boolean {
  // (when a browser fills in a form, it sends events without a key)
  if (e.repeat || !e.key) return false;
  // AltGr counts as Ctrl on some systems, and types characters
  if ((e.ctrlKey || e.metaKey) && !e.getModifierState("AltGraph")) return false;
  return [...e.key].length === 1 || TYPING.has(e.key);
}

const VOLUME = 0.35;
/** The least time between two sounds, in ms. */
const GAP_MS = 30;
/** After this long without a key, the sound card is let go. */
const IDLE_MS = 30_000;

let audio: AudioContext | null = null;
let takes: AudioBuffer[] = [];
let lastPress = -Infinity;
let queuedAt = -1;
let idle = 0;

function play(key: string): void {
  if (!audio) {
    audio = new AudioContext({ latencyHint: "interactive" });
    const { sampleRate } = audio;
    // A few of them, since the same tap over and over sounds like a machine
    takes = Array.from({ length: 4 }, () => {
      const samples = thock(sampleRate);
      const take = new AudioBuffer({ length: samples.length, sampleRate });
      take.copyToChannel(samples, 0);
      return take;
    });
  }
  const context = audio;
  window.clearTimeout(idle);
  idle = window.setTimeout(() => void context.suspend().catch(() => {}), IDLE_MS);
  if (context.state !== "running") {
    void context.resume().catch(() => {});
    // Its clock stands still until it runs: one sound waits for that, not every key's at once
    if (queuedAt === context.currentTime) return;
    queuedAt = context.currentTime;
  }
  const vary = (by: number) => 1 + by * (Math.random() * 2 - 1);
  const source = new AudioBufferSourceNode(context, {
    buffer: takes[Math.floor(Math.random() * takes.length)] ?? null,
    playbackRate: (WIDE.has(key) ? 0.85 : 1) * vary(0.03),
  });
  source.connect(new GainNode(context, { gain: VOLUME * vary(0.15) })).connect(context.destination);
  source.start();
}

/** Has every text box of the page sound like a keyboard. The browser's audio is first asked for at a press. */
export function initKeySounds(): void {
  document.addEventListener(
    "keydown",
    (e) => {
      // (:read-write is a field that can be typed in, so no button, slider or link to copy)
      if (!types(e) || !(e.target as Element).matches(":read-write") || document.visibilityState !== "visible" || !keySoundsOn()) return;
      if (e.timeStamp - lastPress < GAP_MS) return;
      lastPress = e.timeStamp;
      try {
        play(e.key);
      } catch {
        // No audio in this browser: typing goes on without it
      }
    },
    { capture: true, passive: true },
  );
}
