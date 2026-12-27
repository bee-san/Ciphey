// The Settings view: every change is saved as it's made, and used from the next text on.

import { checkCrib, checkTimeout, CRIB_INVALID } from "./words";
import type { Bench, Identifier } from "./engines";
import { COMMON_LISTS } from "./common-lists";
import { fetchWords, fitting, type GithubFile, githubFile, listName, MAX_READ_CHARS } from "./github";
import { bytes, count, plural } from "../lib/format";
import { SENSITIVITIES } from "../lib/protocol";
import { addWords, DEFAULTS, listChars, loadLists, loadSettings, MAX_LIST_CHARS, parseTags, roomFor, saveLists, saveSettings, type Settings, type WordList, wordChars, wordsOf } from "../lib/settings";
import { announce, byId, h, icon, notify, readTextFile, setError, wireFileInput } from "../shell/dom";
import { buttonSoundsOn, setButtonSounds, setTypingSounds, typingSoundsOn } from "../shell/sounds";
import { chosenTheme, setTheme, systemTheme, THEMES } from "../shell/theme";

const FULL = "The browser has no room to save this list. Remove another one first.";

export interface SettingsHost {
  bench: Bench;
  identifier: Identifier;
  /** Empties the history, and returns what puts it back. */
  clearHistory(): () => void;
}

export class SettingsView {
  settings: Settings = loadSettings();
  lists: WordList[] = loadLists();

  private readonly buttonSounds = byId<HTMLInputElement>("button-sounds");
  private readonly typingSounds = byId<HTMLInputElement>("typing-sounds");
  private readonly timeout = byId<HTMLInputElement>("timeout");
  private readonly topResults = byId<HTMLInputElement>("top-results");
  private readonly regex = byId<HTMLInputElement>("regex");
  private readonly regexError = byId("regex-error");
  private readonly rarity = byId<HTMLInputElement>("rarity");
  private readonly ignore = byId<HTMLInputElement>("ignore");
  private readonly ignoreError = byId("ignore-error");
  private readonly keep = byId<HTMLInputElement>("keep-history");
  private readonly words = byId<HTMLTextAreaElement>("words");
  private readonly wordsError = byId("words-error");
  private readonly link = byId<HTMLInputElement>("github-link");
  private readonly importLink = byId<HTMLButtonElement>("github-import");
  private readonly githubError = byId("github-error");
  private readonly importPart = byId<HTMLButtonElement>("github-part");
  private readonly common = COMMON_LISTS.map((list) => ({ ...list, button: h("button", { type: "button", class: "icon-button", "data-tip-at": "left" }) }));
  /** The buttons whose file is on its way. */
  private readonly loading = new Set<HTMLButtonElement>();
  private readonly clear = byId<HTMLButtonElement>("clear-history");

  constructor(private readonly host: SettingsHost) {
    this.buttonSounds.addEventListener("change", () => setButtonSounds(this.buttonSounds.checked));
    this.typingSounds.addEventListener("change", () => setTypingSounds(this.typingSounds.checked));
    this.timeout.addEventListener("change", () => {
      const t = checkTimeout(this.timeout.value);
      // A number out of range goes to the nearest one that's allowed
      const n = Math.round(Number(this.timeout.value));
      this.change({ timeout: t.ok ? t.value : Number.isFinite(n) && this.timeout.value !== "" ? Math.min(60, Math.max(1, n)) : this.settings.timeout });
      this.timeout.value = String(this.settings.timeout);
    });
    for (const s of SENSITIVITIES) byId(`sens-${s}`).addEventListener("change", () => this.change({ sensitivity: s }));
    this.topResults.addEventListener("change", () => this.change({ topResults: this.topResults.checked }));
    this.regex.addEventListener("input", () => void this.saveCrib());
    this.rarity.addEventListener("input", () => {
      this.change({ minRarity: Number(this.rarity.value) });
      this.showRarity();
    });
    this.ignore.addEventListener("change", () => this.saveIgnored());
    this.keep.addEventListener("change", () => this.change({ keepHistory: this.keep.checked }));
    this.clear.addEventListener("click", () => notify("History cleared.", host.clearHistory()));
    byId("reset").addEventListener("click", () => {
      const was = this.settings;
      this.change({ ...DEFAULTS, keepHistory: was.keepHistory });
      this.fill();
      notify("Defaults restored.", () => {
        this.change({ ...was, keepHistory: this.settings.keepHistory });
        this.fill();
      });
    });

    byId("add-words").addEventListener("click", () => {
      if (this.add(wordsOf(this.words.value), null, "Enter at least one word first.")) this.words.value = "";
    });
    wireFileInput(byId("words-zone"), byId<HTMLInputElement>("words-file"), byId("open-words"), async (file) => {
      const read = await readTextFile(file, MAX_LIST_CHARS);
      if ("error" in read) this.listError(read.error);
      else this.add(wordsOf(read.text), file.name, `${file.name} has no words in it.`);
    });

    byId("github-form").addEventListener("submit", (e) => {
      e.preventDefault();
      void this.importTyped();
    });
    byId("common-lists").replaceChildren(
      ...this.common.map(({ label, words, bytes: size, file, button }) => {
        button.addEventListener("click", () => {
          if (!this.lists.some((l) => l.from === file.from)) void this.importFile(file, button);
        });
        return h("div", { class: "lists__row" }, h("span", { class: "lists__name" }, label, " ", h("span", { class: "muted" }, `(${plural(words, "word")}, ${bytes(size)})`)), button);
      }),
    );
  }

  /** Puts the saved values in the fields. */
  fill(): void {
    const s = this.settings;
    this.buttonSounds.checked = buttonSoundsOn();
    this.typingSounds.checked = typingSoundsOn();
    this.timeout.value = String(s.timeout);
    byId<HTMLInputElement>(`sens-${s.sensitivity}`).checked = true;
    this.topResults.checked = s.topResults;
    this.regex.value = s.regex;
    this.rarity.value = String(s.minRarity);
    this.ignore.value = s.ignore.join(", ");
    this.keep.checked = s.keepHistory;
    setError(this.regex, this.regexError, null);
    setError(this.ignore, this.ignoreError, null);
    this.showRarity();
    this.drawThemes();
    this.drawLists();
  }

  private change(part: Partial<Settings>): void {
    this.settings = { ...this.settings, ...part };
    saveSettings(this.settings);
  }

  /** Clears the required text if it's `regex` (a shared link has its own), and returns what undoes that. */
  clearCrib(regex: string): () => void {
    if (this.settings.regex !== regex) return () => {};
    const set = (to: string) => {
      this.change({ regex: to });
      this.fill();
    };
    set("");
    return () => set(regex);
  }

  private showRarity(): void {
    const r = this.settings.minRarity;
    byId("rarity-value").textContent = r === 0 ? "Off" : `Below ${r.toFixed(1)}`;
    // The Tron themes light the slider up to its value
    this.rarity.style.setProperty("--tr-value", String(r));
  }

  /** Only a crib Ciphey can read is saved, so a search never fails because of it. */
  private async saveCrib(): Promise<void> {
    const regex = this.regex.value;
    const length = checkCrib(regex);
    if (!length.ok) return setError(this.regex, this.regexError, length.message);
    const ok = regex === "" || (await this.host.bench.cribIsValid(regex));
    if (this.regex.value !== regex) return;
    setError(this.regex, this.regexError, ok === false ? CRIB_INVALID : null);
    if (ok !== false) this.change({ regex });
  }

  private saveIgnored(): void {
    const { tags, unknown } = parseTags(this.ignore.value, this.host.identifier.tags);
    this.change({ ignore: tags });
    const names = unknown.join(", ");
    setError(this.ignore, this.ignoreError, unknown.length ? `There is no ${unknown.length === 1 ? "tag" : "tags"} called ${names}.` : null);
  }

  private drawThemes(): void {
    const chosen = chosenTheme();
    byId("themes").replaceChildren(
      ...[{ id: null, name: "Match Device" }, ...THEMES].map((t) => {
        const radio = h("input", { type: "radio", name: "theme", value: t.id ?? "", checked: t.id === chosen });
        radio.addEventListener("change", () => setTheme(t.id));
        return h("label", { class: "theme" }, radio, h("span", { class: "theme__sample", "data-theme": t.id ?? systemTheme(), "aria-hidden": "true" }, h("span"), h("span"), h("span")), t.name);
      }),
    );
  }

  // --- Word lists ----------------------------------------------------------------------------

  private listError(message: string | null): void {
    setError(this.words, this.wordsError, message);
    if (message) announce(message);
  }

  private add(words: string[], file: string | null, empty: string): boolean {
    if (!words.length) {
      this.listError(empty);
      return false;
    }
    if (!this.setLists(addWords(this.lists, words, file))) return false;
    announce(`Added ${plural(words.length, "word")}`);
    return true;
  }

  private setLists(lists: WordList[], fail = (message: string) => this.listError(message)): boolean {
    if (listChars(lists) > MAX_LIST_CHARS || !saveLists(lists)) {
      fail(FULL);
      return false;
    }
    this.listError(null);
    this.importError(null);
    this.lists = lists;
    this.drawLists();
    return true;
  }

  /** What went wrong with an import; `part` is what to import instead, if some of the list fits. */
  private importError(message: string | null, part?: { words: string[]; add: () => void }): void {
    this.githubError.textContent = message ?? "";
    this.githubError.hidden = message === null;
    this.link.removeAttribute("aria-invalid");
    this.importPart.hidden = !part;
    this.importPart.replaceChildren(...(part ? [icon("arrow"), `Import First ${count(part.words.length)} Words`] : []));
    this.importPart.onclick = part?.add ?? null;
    if (message) announce(message);
  }

  private async importTyped(): Promise<void> {
    if (this.loading.has(this.importLink)) return;
    const typed = this.link.value;
    const found = githubFile(typed);
    if ("error" in found) {
      this.importError(found.error);
      this.link.setAttribute("aria-invalid", "true");
    } else if ((await this.importFile(found.file, this.importLink)) && this.link.value === typed) this.link.value = "";
  }

  /** Fetches a file and adds its words as a list; `button` shows it's on its way, and does nothing until then. */
  private async importFile(file: GithubFile, button: HTMLButtonElement): Promise<boolean> {
    if (this.loading.has(button)) return false;
    this.importError(null);
    this.loading.add(button);
    this.drawImports();
    announce("Importing…");
    const got = await fetchWords(file);
    this.loading.delete(button);
    this.drawImports();
    if ("error" in got) {
      this.importError(got.error);
      return false;
    }
    const name = listName(file, this.lists);
    const room = roomFor(this.lists, name);
    const words = fitting(got.words, room);
    if (got.whole && words.length === got.words.length) return this.addImported(words, name, file);
    const size = got.whole ? count(wordChars(got.words)) : `over ${count(MAX_READ_CHARS)}`;
    const tooBig = `${name} is too big: it has ${size} characters, and there is room for ${count(room)}.`;
    const add = () => {
      if (this.addImported(words, name, file)) this.link.focus();
    };
    this.importError(tooBig, words.length ? { words, add } : undefined);
    return false;
  }

  private addImported(words: string[], name: string, file: GithubFile): boolean {
    const old = this.lists.find((l) => l.from === file.from);
    const top = this.link.getBoundingClientRect().top;
    if (!this.setLists(addWords(this.lists, words, name, file.from), (message) => this.importError(message))) return false;
    // The saved lists above got longer: scroll along, so the next press lands where it's aimed
    window.scrollBy(0, this.link.getBoundingClientRect().top - top);
    // Only this list is undone: others may have changed since
    notify(`${name} added, with ${plural(words.length, "word")}.`, () => this.setLists(this.lists.flatMap((l) => (l.from !== file.from ? [l] : old ? [old] : []))));
    return true;
  }

  /** The import buttons: ready, waiting for their file, or done. */
  private drawImports(): void {
    const draw = (button: HTMLButtonElement, done: boolean, ...content: (Node | string)[]) => {
      const busy = this.loading.has(button);
      button.setAttribute("aria-disabled", String(busy || done));
      button.setAttribute("aria-busy", String(busy));
      button.replaceChildren(...(busy ? [h("span", { class: "spinner", "aria-hidden": "true" })] : []), ...content);
    };
    const busy = this.loading.has(this.importLink);
    draw(this.importLink, false, ...(busy ? ["Importing…"] : [icon("download"), "Import"]));
    for (const { label, file, button } of this.common) {
      const added = this.lists.some((l) => l.from === file.from);
      const loading = this.loading.has(button);
      draw(button, added, ...(loading ? [] : [added ? icon("check", "good") : icon("add")]));
      button.setAttribute("aria-label", loading ? `Importing ${label}` : added ? `${label}: added` : `Add ${label}`);
      button.dataset.tip = loading ? "Importing…" : added ? "Added" : "Add";
    }
  }

  private drawLists(): void {
    this.drawImports();
    byId("lists").replaceChildren(
      ...this.lists.map((list, i) => {
        const on = h("input", { type: "checkbox", role: "switch", class: "switch", id: `list-${i}`, checked: list.on });
        on.addEventListener("change", () => {
          list.on = on.checked;
          saveLists(this.lists);
        });
        return h(
          "div",
          { class: "lists__row" },
          h("label", { for: `list-${i}` }, on, h("span", {}, list.name, " ", h("span", { class: "muted" }, `(${plural(list.words.length, "word")})`))),
          h(
            "button",
            {
              type: "button",
              class: "icon-button",
              "aria-label": `Remove ${list.name}`,
              "data-tip": "Remove",
              "data-tip-at": "left",
              onclick: () => {
                const was = this.lists;
                if (!this.setLists(this.lists.filter((l) => l !== list))) return;
                this.words.focus();
                notify(`${list.name} removed.`, () => this.setLists(was));
              },
            },
            icon("x", "danger"),
          ),
        );
      }),
    );
  }
}
