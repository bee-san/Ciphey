// Which presses are heard, and when: a key goes down with the press and comes up when it's let go
// over the same control. A press that is called off never comes up. Nothing here knows about audio
// or the page, so the unit tests cover it.

/** A key that makes the sounds. */
export interface Key {
  down(): void;
  /** Also has it go down first, if it hasn't yet. */
  up(): void;
  /** It won't be let go: a sound still to come isn't made. */
  drop(): void;
}

/** A finger may be about to scroll: until it has been there this long, or was a tap, it isn't heard. */
export const TOUCH_MS = 70;

interface Held {
  key: Key;
  control: unknown;
  timer?: ReturnType<typeof setTimeout>;
}

export class Presses {
  private readonly held = new Map<string, Held>();

  constructor(private readonly newKey: () => Key) {}

  /**
   * `id` is the key or the pointer that pressed; `control` what has to be under it when it's let go,
   * or null for anything. The key goes down `wait` ms later, or if that's Infinity only when it's let go.
   */
  down(id: string, control: unknown = null, wait = 0): void {
    this.cancel(id);
    const key = this.newKey();
    const held: Held = { key, control };
    if (wait === 0) key.down();
    else if (wait < Infinity) held.timer = setTimeout(() => key.down(), wait);
    this.held.set(id, held);
  }

  /** A finger was lifted. Whether that was a tap, only a click after it tells. */
  lift(id: string): void {
    clearTimeout(this.held.get(id)?.timer);
  }

  up(id: string, control: unknown = null): void {
    const held = this.held.get(id);
    if (!held) return;
    if (held.control !== null && held.control !== control) return this.cancel(id);
    clearTimeout(held.timer);
    this.held.delete(id);
    held.key.up();
  }

  cancel(id: string): void {
    const held = this.held.get(id);
    if (!held) return;
    clearTimeout(held.timer);
    this.held.delete(id);
    held.key.drop();
  }

  cancelAll(): void {
    for (const id of [...this.held.keys()]) this.cancel(id);
  }
}

type KeyPress = Pick<KeyboardEvent, "key" | "ctrlKey" | "metaKey" | "altKey">;

/** Whether a key pressed on a control presses the control too: Enter doesn't tick a box, and Space doesn't follow a link. */
export function activates(e: KeyPress, control: "link" | "tick" | "other"): boolean {
  if (e.ctrlKey || e.metaKey || e.altKey) return false;
  return (e.key === "Enter" && control !== "tick") || (e.key === " " && control !== "link");
}

/** Keys that type or delete, besides those that are a character. The last three are a dead key, an input method's and a phone's. */
const TYPING = new Set(["Enter", "Backspace", "Delete", "Dead", "Process", "Unidentified"]);

type Typed = Pick<KeyboardEvent, "key" | "ctrlKey" | "metaKey" | "getModifierState">;

/** Whether a key pressed in a text box types something: not a shortcut (a paste is one) or a modifier. */
export function types(e: Typed): boolean {
  // (when a browser fills in a form, it sends events without a key)
  if (!e.key) return false;
  // AltGr counts as Ctrl on some systems, and types characters
  if ((e.ctrlKey || e.metaKey) && !e.getModifierState("AltGraph")) return false;
  return [...e.key].length === 1 || TYPING.has(e.key);
}
