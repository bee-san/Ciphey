// Hands text from one tool to another, through sessionStorage: it stays in this tab and is
// never in a URL, so it doesn't end up in the browser's history or a server's logs.

import { parseHistory, type Session, trimmed } from "../lib/session";
import { forget, load, save } from "../lib/store";

const KEY = "ciphey-handoff";
/** A text with its steps, for the home page to open. */
const STEPS_KEY = "ciphey-handoff-steps";

/** What another page left under `key`, once: it's removed as it's read. */
function take(key: string): unknown {
  const left = load(key, "sessionStorage");
  forget(key, "sessionStorage");
  return left;
}

/** Leaves `text` for the next page this tab opens to pick up. If storage is blocked, that one starts empty. */
export function handOff(text: string): void {
  save(KEY, text, "sessionStorage");
}

/** The text another page left for this one. */
export function pickUp(): string | null {
  const text = take(KEY);
  return typeof text === "string" ? text : null;
}

/** Leaves a text with the steps to its plaintext for the home page. */
export function handOffSteps(session: Session): void {
  save(STEPS_KEY, trimmed(session), "sessionStorage");
}

/** The text with its steps that another page left for the home page. */
export function pickUpSteps(): Session | null {
  return parseHistory([take(STEPS_KEY)])[0] ?? null;
}
