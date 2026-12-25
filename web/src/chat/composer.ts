// The box a message is written in: it grows with its text, takes a file or a long paste as an
// attachment, and lists its commands after a slash.

import { identifies } from "../decode/keys";
import { checkInput } from "../decode/words";
import { count } from "../lib/format";
import { announce, byId, characterCount, h, icon, readTextFile, setError, wireFileInput } from "../shell/dom";
import { type Command, commandsFor } from "./commands";
import type { ReaderTurn } from "./conversation";

/** What a message says, before it's a turn. */
export type Draft = Pick<ReaderTurn, "message" | "at" | "file">;

/** A paste as long as this is attached: it's a text to decode, and nobody edits that in a small box. */
const LONG_PASTE = 2_000;

/** A message with a file is its words, then all of the file. */
export function withFile(words: string, file: { name: string; text: string }): Draft {
  const lead = words.trim() ? `${words.trim()}\n\n` : "";
  return { message: lead + file.text, at: [lead.length, lead.length + file.text.length], file: file.name };
}

/** Makes a box as tall as its text, up to the limit in the stylesheet. */
export function grow(box: HTMLTextAreaElement): void {
  box.style.height = "auto";
  box.style.height = `${box.scrollHeight + box.offsetHeight - box.clientHeight}px`;
}

export class Composer {
  readonly box = byId<HTMLTextAreaElement>("message");
  private readonly error = byId("message-error");
  private readonly list = byId("commands");
  private readonly attached = byId("attached");
  private file: { name: string; text: string } | null = null;
  private commands: Command[] = [];
  private chosen = 0;

  constructor(
    /** Characters of a text that Ciphey takes on this device. */
    private readonly limit: number,
    private readonly actions: { send: () => void; /** ArrowUp in an empty box. */ editLast: () => void },
  ) {
    const { box } = this;
    box.addEventListener("input", () => this.changed());
    box.addEventListener("keydown", (e) => this.key(e));
    box.addEventListener("blur", () => this.showCommands([]));
    box.addEventListener("paste", (e) => {
      const file = e.clipboardData?.files[0];
      const text = e.clipboardData?.getData("text/plain") ?? "";
      if (!file && text.length < LONG_PASTE) return;
      e.preventDefault();
      if (file && !text) void this.open(file);
      else this.attach("Pasted text", text);
    });
    wireFileInput(byId("composer"), byId<HTMLInputElement>("file"), byId("open-file"), (file) => void this.open(file));
    byId("composer").addEventListener("submit", (e) => {
      e.preventDefault();
      actions.send();
    });
    byId("open-commands").addEventListener("click", () => {
      if (!box.value.trim()) this.set("/");
      box.focus();
      if (box.value !== "/") announce("Commands are for an empty box.");
    });
    window.addEventListener("resize", () => grow(box));
    this.changed();
  }

  get isEmpty(): boolean {
    return !this.box.value.trim() && !this.file;
  }

  /** What is in it, or null if that can't be sent, which it says. */
  take(): Draft | null {
    const { value } = this.box;
    const draft: Draft = this.file ? withFile(value, this.file) : { message: value, at: null, file: null };
    const problem = this.isEmpty ? ({ ok: false, message: "Write a message first." } as const) : checkInput(draft.message, this.limit);
    if (problem.ok) return draft;
    this.fail(problem.message);
    this.box.focus();
    return null;
  }

  /** Replaces what is in it. */
  set(text: string): void {
    this.box.value = text;
    this.changed();
  }

  clear(): void {
    this.detach();
    this.set("");
  }

  /** Closes the list of commands. Whether it was open. */
  closeCommands(): boolean {
    const open = this.commands.length > 0;
    this.showCommands([]);
    return open;
  }

  private fail(message: string): void {
    setError(this.box, this.error, message);
    announce(message);
  }

  private changed(): void {
    const { box } = this;
    setError(box, this.error, null);
    grow(box);
    byId("count").textContent = box.value ? characterCount(box.value) : "";
    this.showCommands(document.activeElement === box || box.value === "/" ? commandsFor(box.value) : []);
  }

  private key(e: KeyboardEvent): void {
    const { box, commands } = this;
    if (commands.length && !e.isComposing) {
      const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
      const pick = e.key === "Enter" || e.key === "Tab";
      if (step) this.choose((this.chosen + step + commands.length) % commands.length);
      if (pick && !e.shiftKey) this.use(commands[this.chosen] as Command);
      if (step || (pick && !e.shiftKey)) return e.preventDefault();
    }
    if (e.key === "ArrowUp" && this.isEmpty && !e.shiftKey && !e.altKey && !e.ctrlKey && !e.metaKey) {
      e.preventDefault();
      this.actions.editLast();
      return;
    }
    if (!identifies(e, true)) return;
    e.preventDefault();
    if (!e.repeat) this.actions.send();
    else box.focus();
  }

  // --- Commands ---------------------------------------------------------------------------------

  private showCommands(commands: Command[]): void {
    const { box, list } = this;
    const before = this.commands;
    this.commands = commands;
    list.hidden = !commands.length;
    if (!commands.length) {
      box.removeAttribute("aria-activedescendant");
      return;
    }
    list.replaceChildren(
      ...commands.map((c, i) =>
        h(
          "div",
          {
            role: "option",
            id: `command-${c.name}`,
            class: "commands__item",
            // The box keeps the focus
            onmousedown: (e) => e.preventDefault(),
            onmousemove: () => this.choose(i),
            onclick: () => this.use(c),
          },
          h("span", { class: "commands__name" }, `/${c.name}`),
          h("span", { class: "commands__about" }, c.about),
        ),
      ),
    );
    this.choose(0);
    if (before.length !== commands.length) announce(`${count(commands.length)} ${commands.length === 1 ? "command" : "commands"}. The arrow keys choose one, and Enter uses it.`);
  }

  private choose(i: number): void {
    this.chosen = i;
    [...this.list.children].forEach((el, n) => el.setAttribute("aria-selected", String(n === i)));
    const el = this.list.children[i];
    el?.scrollIntoView({ block: "nearest" });
    if (el) this.box.setAttribute("aria-activedescendant", el.id);
  }

  private use(c: Command): void {
    this.set(c.message);
    this.box.focus();
    this.box.setSelectionRange(c.message.length, c.message.length);
  }

  // --- A file -----------------------------------------------------------------------------------

  private async open(file: File): Promise<void> {
    const read = await readTextFile(file, this.limit);
    if ("error" in read) this.fail(read.error);
    else if (!read.text) this.fail(`${file.name} is empty.`);
    else this.attach(file.name, read.text);
  }

  private attach(name: string, text: string): void {
    this.file = { name, text };
    setError(this.box, this.error, null);
    this.attached.hidden = false;
    this.attached.replaceChildren(
      fileChip(name, text),
      h(
        "button",
        {
          type: "button",
          class: "icon-button",
          "aria-label": `Remove ${name}`,
          "data-tip": "Remove",
          "data-tip-at": "right",
          onclick: () => {
            this.detach();
            this.box.focus();
          },
        },
        icon("x"),
      ),
    );
    announce(`${name} attached, ${characterCount(text)}.`);
    this.box.focus();
  }

  private detach(): void {
    this.file = null;
    this.attached.hidden = true;
    this.attached.replaceChildren();
  }
}

/** A file's name and size. */
export const fileChip = (name: string, text: string): HTMLElement => h("span", { class: "file-chip" }, icon("details"), h("span", { class: "file-chip__name" }, name), h("span", { class: "muted" }, characterCount(text)));
