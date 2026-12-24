// localStorage and sessionStorage, which can be blocked, full, or hold anything: the page works
// without them.

/** `localStorage` keeps things in this browser, `sessionStorage` until the tab is closed. */
type Place = "localStorage" | "sessionStorage";

export function load(key: string, place: Place = "localStorage"): unknown {
  try {
    const raw = globalThis[place].getItem(key);
    return raw === null ? null : (JSON.parse(raw) as unknown);
  } catch {
    return null;
  }
}

/** Whether it was saved. */
export function save(key: string, value: unknown, place: Place = "localStorage"): boolean {
  try {
    globalThis[place].setItem(key, JSON.stringify(value));
    return true;
  } catch {
    return false;
  }
}

export function forget(key: string, place: Place = "localStorage"): void {
  try {
    globalThis[place].removeItem(key);
  } catch {
    // Storage blocked: there was nothing to forget
  }
}
