// Small DOM helpers shared by the pages. Text always goes in through textContent (h() and
// text nodes), never as HTML: everything the engines return is data.

type Child = Node | string | null | undefined | false;
type Attrs = Record<string, string | number | boolean | null | undefined | EventListener>;

/** An element: `h("a", { href, class: "x" }, "text", child)`. `on…` attributes add listeners. */
export function h<K extends keyof HTMLElementTagNameMap>(tag: K, attrs: Attrs = {}, ...children: Child[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [name, value] of Object.entries(attrs)) {
    if (value === null || value === undefined || value === false) continue;
    if (typeof value === "function") el.addEventListener(name.slice(2).toLowerCase(), value);
    else if (value === true) el.setAttribute(name, "");
    else el.setAttribute(name, String(value));
  }
  append(el, ...children);
  return el;
}

export function append(parent: Element, ...children: Child[]): void {
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    parent.append(typeof c === "string" ? document.createTextNode(c) : c);
  }
}

/**
 * Shows `blocks` in `box` instead of what it has. With `keep`, the first ones that say the same
 * as the blocks already there stay as they are, with their focus and a press on their buttons.
 */
export function showBlocks(box: Element, blocks: readonly Element[], keep: boolean): void {
  const old = [...box.children];
  let kept = 0;
  while (keep && kept < blocks.length && old[kept]?.isEqualNode(blocks[kept] as Element)) kept++;
  // (moving an element takes its focus away, so the ones that stay aren't touched)
  for (const block of old.slice(kept)) block.remove();
  box.append(...blocks.slice(kept));
}

/** Shows what is wrong with a field, in the element its aria-describedby names, or nothing. */
export function setError(field: HTMLElement, error: HTMLElement, message: string | null): void {
  error.textContent = message ?? "";
  error.hidden = message === null;
  if (message === null) field.removeAttribute("aria-invalid");
  else field.setAttribute("aria-invalid", "true");
}

/** The element with `id`, or an error naming it (the HTML and the code disagree). */
export function byId<T extends HTMLElement = HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`#${id} is missing from the page`);
  return el as T;
}

/**
 * Inline SVG icons in Breeze's style: a 16-unit grid and one-pixel lines in the text's
 * colour, whatever size they are shown at.
 */
const ICONS = {
  // A page with lines, and a pair of braces
  details: '<path d="M3.5 2.5h9v11h-9zM5.5 5.5h5M5.5 8h5M5.5 10.5h3"/>',
  json: '<path d="M6.5 2.5h-1a1 1 0 0 0-1 1v3L3 8l1.5 1.5v3a1 1 0 0 0 1 1h1M9.5 2.5h1a1 1 0 0 1 1 1v3L13 8l-1.5 1.5v3a1 1 0 0 1-1 1h-1"/>',
  copy: '<path d="M5.5 5.5h8v8h-8z"/><path d="M10.5 5.5v-3h-8v8h3"/>',
  check: '<path d="m3 8.5 3.5 3.5L13 4.5"/>',
  link: '<path d="M6.5 9.5a2.8 2.8 0 0 0 4 0l2-2a2.8 2.8 0 0 0-4-4l-.7.7"/><path d="M9.5 6.5a2.8 2.8 0 0 0-4 0l-2 2a2.8 2.8 0 0 0 4 4l.7-.7"/>',
  // A speech bubble, and a paper plane
  chat: '<path d="M2.5 3.5h11v7h-6l-3 3v-3h-2z"/>',
  send: '<path d="M2.5 3 14 8 2.5 13l1.5-5zM4 8h5"/>',
  share: '<circle cx="12" cy="3.5" r="1.5"/><circle cx="4" cy="8" r="1.5"/><circle cx="12" cy="12.5" r="1.5"/><path d="m5.3 7.3 5.4-3M5.3 8.7l5.4 3"/>',
  external: '<path d="M9.5 2.5h4v4M13.5 2.5l-6 6M6.5 3.5h-4v10h10v-4"/>',
  x: '<path d="m4 4 8 8M12 4l-8 8"/>',
  trash: '<path d="M2.5 4.5h11M6.5 4.5v-2h3v2M4 4.5l.5 9h7l.5-9M6.5 7v4M9.5 7v4"/>',
  ok: '<circle cx="8" cy="8" r="5.5"/><path d="m5.5 8.2 1.8 1.8 3.2-3.6"/>',
  no: '<circle cx="8" cy="8" r="5.5"/><path d="m6 6 4 4M10 6l-4 4"/>',
  info: '<circle cx="8" cy="8" r="5.5"/><path d="M8 7.5V11M8 5v.5"/>',
  warning: '<path d="M8 2.5l6 11H2zM8 6.5V10M8 11.5v.5"/>',
  arrow: '<path d="M8 3v10M4.5 9.5 8 13l3.5-3.5"/>',
  // A chevron, a house, three dots, three lines, a pencil, a pin, a speech bubble that isn't quite there, and a keyboard
  expand: '<path d="m4.5 6.5 3.5 3.5 3.5-3.5"/>',
  home: '<path d="M2 8l6-5 6 5M4 6.5v7h8v-7"/>',
  more: '<circle cx="3.5" cy="8" r=".75"/><circle cx="8" cy="8" r=".75"/><circle cx="12.5" cy="8" r=".75"/>',
  menu: '<path d="M2.5 4.5h11M2.5 8h11M2.5 11.5h11"/>',
  edit: '<path d="M3 13l.7-3L10.5 3.2l2.3 2.3L6 12.3zM9 4.7 11.3 7"/>',
  pin: '<path d="M5.5 2.5h5l-.7 4.5 2.2 2.5H4L6.2 7zM8 9.5v4"/>',
  temporary: '<path stroke-dasharray="2 1.6" d="M2.5 3.5h11v7h-6l-3 3v-3h-2z"/>',
  keyboard: '<path d="M1.5 4.5h13v7h-13zM4 7h.5M6.5 7H7M9 7h.5M11.5 7h.5M5 9.5h6"/>',
  slash: '<path d="M2.5 2.5h11v11h-11zM9.5 5l-3 6"/>',
  search: '<circle cx="7" cy="7" r="4.5"/><path d="m10.5 10.5 3.5 3.5"/>',
  add: '<path d="M8 3v10M3 8h10"/>',
  open: '<path d="M2.5 12.5v-9h4l1.5 2h5.5v7z"/>',
  // A globe
  languages: '<circle cx="8" cy="8" r="5.5"/><path d="M2.5 8h11M8 2.5c-3.6 3.4-3.6 7.6 0 11M8 2.5c3.6 3.4 3.6 7.6 0 11"/>',
  // A framed landscape
  picture: '<path d="M2.5 3.5h11v9h-11zM2.5 11l3-3.5 3 3 2-2 3 2.5"/><circle cx="10.5" cy="6" r=".5"/>',
  download: '<path d="M8 2.5v8M4.5 7 8 10.5 11.5 7M2.5 13.5h11"/>',
  settings: '<path d="M2 4.5h7M12 4.5h2M2 11.5h2M7 11.5h7"/><circle cx="10.5" cy="4.5" r="1.5"/><circle cx="5.5" cy="11.5" r="1.5"/>',
  run: '<path d="M4.5 3l8 5-8 5z"/>',
  pause: '<path d="M5.5 3.5v9M10.5 3.5v9"/>',
  stop: '<path d="M4.5 4.5h7v7h-7z"/>',
  "zoom-in": '<circle cx="7" cy="7" r="4.5"/><path d="m10.5 10.5 3.5 3.5M5 7h4M7 5v4"/>',
  "zoom-out": '<circle cx="7" cy="7" r="4.5"/><path d="m10.5 10.5 3.5 3.5M5 7h4"/>',
  fit: '<path d="M2.5 6V2.5H6M10 2.5h3.5V6M13.5 10v3.5H10M6 13.5H2.5V10"/>',
  back: '<path d="M9.5 3.5 5 8l4.5 4.5"/>',
  undo: '<path d="M3 6.5h6.5a3.5 3.5 0 0 1 0 7H6M5.5 4 3 6.5 5.5 9"/>',
  history: '<circle cx="8" cy="8" r="5.5"/><path d="M8 4.5V8l2.5 1.5"/>',
  again: '<path d="M13 8a5 5 0 1 1-1.5-3.5M12.5 2v3h-3"/>',
  filter: '<path d="M2.5 3.5h11l-4 5v4l-3 1v-5z"/>',
  eye: '<path d="M1.5 8S4 3.5 8 3.5 14.5 8 14.5 8 12 12.5 8 12.5 1.5 8 1.5 8z"/><circle cx="8" cy="8" r="2"/>',
  "eye-off": '<path d="M1.5 8S4 3.5 8 3.5 14.5 8 14.5 8 12 12.5 8 12.5 1.5 8 1.5 8zM3 13 13 3"/><circle cx="8" cy="8" r="2"/>',
  tree: '<path d="M2.5 6.5h4v3h-4zM9.5 2.5h4v3h-4zM9.5 10.5h4v3h-4zM6.5 8H8M9.5 4H8v8h1.5"/>',
} as const;
export type IconName = keyof typeof ICONS;

/** An icon; `tone` colours it: red for what removes or destroys, green for success. */
export function icon(name: IconName, tone?: "danger" | "good" | "warn"): SVGSVGElement {
  const tpl = document.createElement("template");
  // A fixed string from ICONS above, never data
  tpl.innerHTML = `<svg class="icon${tone ? ` icon--${tone}` : ""}" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true" focusable="false">${ICONS[name]}</svg>`;
  return tpl.content.firstElementChild as SVGSVGElement;
}

/** Gives the page's own buttons the icons their `data-icon` (and `data-icon-tone`) names. */
export function drawIcons(root: ParentNode = document): void {
  for (const el of root.querySelectorAll<HTMLElement>("[data-icon]")) {
    const name = el.dataset.icon as string;
    if (name in ICONS && !el.querySelector(":scope > svg.icon")) el.prepend(icon(name as IconName, el.dataset.iconTone as "danger" | undefined));
  }
}

/** A button with an icon before its label. */
export function button(label: string, name: IconName, attrs: Attrs = {}, tone?: "danger"): HTMLButtonElement {
  return h("button", { type: "button", class: "button", ...attrs }, icon(name, tone), label);
}

/**
 * Draws a button that stays pressed. Its label is the same either way: `aria-pressed`, a fill
 * (components.css) and a tick in place of its icon `off` say that it's on.
 */
export function drawToggle(el: HTMLElement, label: string, off: IconName, on: boolean): void {
  if (el.getAttribute("aria-pressed") === String(on)) return;
  el.setAttribute("aria-pressed", String(on));
  el.replaceChildren(icon(on ? "check" : off), label);
}

/** The dialog in front, if one is open. What is behind it can't be focused, pressed or heard. */
const openDialog = (): Element | undefined => [...document.querySelectorAll("dialog[open]")].at(-1);

/**
 * Says `message` through the page's polite live region, or the one of the dialog in front. Repeating the same message still
 * announces it: the region is emptied first.
 */
let pending = 0;

export function announce(message: string): void {
  const region = openDialog()?.querySelector("[role=status]") ?? document.getElementById("announcer");
  if (!region) return;
  // A newer message replaces one still waiting to be said
  window.clearTimeout(pending);
  region.textContent = "";
  pending = window.setTimeout(() => {
    region.textContent = message;
  }, 50);
}

/** How long a notification stays, unless the pointer or the focus is on it. */
const TOAST_MS = 10_000;
let toastTimer = 0;
let undoLast: (() => void) | null = null;

/**
 * A passive notification at the bottom of the page: what just happened, and a way to undo
 * it (also Ctrl+Z, outside a text field). A new one replaces the one before.
 */
export function notify(message: string, undo?: () => void): void {
  closeToast();
  const act = undo
    ? () => {
        closeToast();
        undo();
      }
    : null;
  undoLast = act;
  const toast = h(
    "div",
    { class: "toast", id: "toast", role: "region", "aria-label": "Notification" },
    h("p", {}, message),
    act ? button("Undo", "undo", { id: "undo", onclick: act, "aria-keyshortcuts": "Control+Z Meta+Z" }) : null,
    h("button", { type: "button", class: "icon-button", "aria-label": "Close", "data-tip": "Close", "data-tip-at": "left", onclick: closeToast }, icon("x")),
  );
  const wait = () => {
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => (toast.matches(":hover, :focus-within") ? wait() : closeToast()), TOAST_MS);
  };
  (openDialog() ?? document.body).append(toast);
  wait();
  announce(act ? `${message} Press Control+Z to undo.` : message);
}

function closeToast(): void {
  window.clearTimeout(toastTimer);
  undoLast = null;
  const toast = document.getElementById("toast");
  if (!toast) return;
  const next = toast.contains(document.activeElement) && (toast.closest("dialog")?.querySelector<HTMLElement>("h2") ?? document.getElementById("main"));
  toast.remove();
  if (next) next.focus({ preventScroll: true });
}

// (the unit tests load this file without a page)
globalThis.document?.addEventListener("keydown", (e) => {
  if (e.key.toLowerCase() !== "z" || !(e.ctrlKey || e.metaKey) || e.shiftKey || e.altKey || !undoLast) return;
  // A text field has its own undo
  if ((e.target as Element).closest("input, textarea")) return;
  e.preventDefault();
  undoLast();
});

/**
 * Copies `text`, with the old way as a fallback where the Clipboard API isn't allowed. Text
 * that isn't there yet goes in as a promise, since Safari only lets the press itself copy.
 */
export async function copyText(text: string | Promise<string>): Promise<boolean> {
  try {
    if (typeof text === "string") await navigator.clipboard.writeText(text);
    else await navigator.clipboard.write([new ClipboardItem({ "text/plain": text.then((t) => new Blob([t], { type: "text/plain" })) })]);
    return true;
  } catch {
    const value = await Promise.resolve(text).catch(() => null);
    if (value === null) return false;
    const area = h("textarea", { class: "visually-hidden", "aria-hidden": "true", tabindex: -1 });
    area.value = value;
    (openDialog() ?? document.body).append(area);
    area.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch {
      ok = false;
    }
    area.remove();
    return ok;
  }
}

/**
 * A label that narrow screens show shorter: `short` below 480 px, `long` otherwise. The
 * element it goes in should carry `long` as its accessible name.
 */
export function responsiveLabel(long: string, short?: string): HTMLElement {
  if (!short || short === long) return h("span", {}, long);
  return h("span", {}, h("span", { class: "label-long" }, long), h("span", { class: "label-short", "aria-hidden": "true" }, short));
}

/**
 * A button that copies what `get()` returns and says so on itself for a moment. `spoken` is
 * what a screen reader hears after a copy ("Plaintext copied"); `short` a label for narrow
 * screens.
 */
export function copyButton(label: string, get: () => string | Promise<string>, options: { spoken?: string; short?: string; icon?: IconName } = {}): HTMLButtonElement {
  const text = responsiveLabel(label, options.short);
  const el = h("button", { type: "button", class: "button", "aria-label": options.short ? label : null }, icon(options.icon ?? "copy"), text);
  const saved = [...text.childNodes];
  let timer = 0;
  el.addEventListener("click", async () => {
    const ok = await copyText(get());
    text.replaceChildren(ok ? "Copied" : "Couldn’t copy");
    announce(ok ? (options.spoken ?? `${label}: copied`) : "Couldn’t copy to the clipboard");
    window.clearTimeout(timer);
    timer = window.setTimeout(() => text.replaceChildren(...saved), 2000);
  });
  return el;
}

/** Has the browser save `text` as a file. It's made here, so nothing is sent anywhere. */
export function saveFile(name: string, text: string, type: string): void {
  const url = URL.createObjectURL(new Blob([text], { type }));
  h("a", { href: url, download: name }).click();
  // The browser reads it after the click
  window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

/** Whether what was read as UTF-8 isn't text: it has a NUL, or many bytes that aren't UTF-8. */
export function looksBinary(text: string): boolean {
  return text.includes("\u0000") || (text.match(/\uFFFD/g)?.length ?? 0) > text.length / 20;
}

/**
 * Reads a file as UTF-8 text of at most `maxChars` characters (as the text fields count them).
 * A file over 4 bytes per allowed character can't fit, so it isn't read at all.
 */
export async function readTextFile(file: File, maxChars: number): Promise<{ text: string } | { error: string }> {
  const tooLong = (n: string) =>
    `${file.name} has ${n} characters: files up to ${maxChars.toLocaleString("en")} characters can be read here. Open a smaller file, or paste part of it.`;
  const notText = { error: `${file.name} doesn’t look like text. Open a text file, such as a .txt file.` };
  // A photo is refused as not text, whatever its size: look at its start first
  const decoder = new TextDecoder("utf-8", { fatal: false });
  if (looksBinary(decoder.decode(await file.slice(0, 4096).arrayBuffer()))) return notText;
  if (file.size > maxChars * 4) return { error: tooLong(`over ${maxChars.toLocaleString("en")}`) };
  const text = decoder.decode(await file.arrayBuffer());
  if (looksBinary(text)) return notText;
  const chars = Array.from(text).length;
  if (chars > maxChars) return { error: tooLong(chars.toLocaleString("en")) };
  return { text };
}

/**
 * Makes `zone` accept dropped files and `button` open the file picker `input`; `onFile` gets
 * the chosen file. Dropping is a shortcut: the button does the same with a click or a key.
 */
export function wireFileInput(zone: HTMLElement, input: HTMLInputElement, button: HTMLElement, onFile: (file: File) => void): void {
  button.addEventListener("click", () => input.click());
  input.addEventListener("change", () => {
    const file = input.files?.[0];
    if (file) onFile(file);
    input.value = "";
  });
  let depth = 0;
  const hasFiles = (e: DragEvent) => Array.from(e.dataTransfer?.types ?? []).includes("Files");
  zone.addEventListener("dragenter", (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    depth++;
    zone.classList.add("is-dragging");
  });
  zone.addEventListener("dragover", (e) => {
    if (hasFiles(e)) e.preventDefault();
  });
  zone.addEventListener("dragleave", () => {
    depth = Math.max(0, depth - 1);
    if (depth === 0) zone.classList.remove("is-dragging");
  });
  zone.addEventListener("drop", (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    depth = 0;
    zone.classList.remove("is-dragging");
    const file = e.dataTransfer?.files[0];
    if (file) onFile(file);
  });
}

/** `0 characters`, `1 character`, `1,234 characters` (code points, as Ciphey counts). */
export function characterCount(text: string): string {
  let n = 0;
  for (const _ of text) n++;
  return `${n.toLocaleString("en")} ${n === 1 ? "character" : "characters"}`;
}

/**
 * Text for a one-line preview: control characters, and the characters that reorder text
 * (bidirectional overrides and isolates), show as "·", so decoder junk can't garble the row.
 */
export function printable(text: string): string {
  return text.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "·");
}
