// The Settings view: every change is saved as it's made, and used from the next text on.

import { checkCrib, checkTimeout, CRIB_INVALID } from "./words";
import type { Bench, Identifier } from "./engines";
import { plural } from "../lib/format";
import { SENSITIVITIES } from "../lib/protocol";
import { addWords, DEFAULTS, listChars, loadLists, loadSettings, MAX_LIST_CHARS, parseTags, saveLists, saveSettings, type Settings, type WordList, wordsOf } from "../lib/settings";
import { announce, byId, h, readTextFile, wireFileInput } from "../shell/dom";
import { chosenTheme, setTheme, systemTheme, THEMES } from "../shell/theme";

const FULL = "Your browser has no room to save this list. Remove another one first.";

export interface SettingsHost {
  bench: Bench;
  identifier: Identifier;
  clearHistory(): void;
}

export class SettingsView {
  settings: Settings = loadSettings();
  lists: WordList[] = loadLists();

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
  private readonly clear = byId<HTMLButtonElement>("clear-history");

  constructor(private readonly host: SettingsHost) {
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
    this.clear.addEventListener("click", () => {
      if (this.clear.dataset.sure === undefined) {
        this.clear.dataset.sure = "";
        this.clear.textContent = "Clear all of it?";
        announce("Press again to clear the whole history");
        return;
      }
      this.notSure();
      host.clearHistory();
      announce("History cleared");
    });
    this.clear.addEventListener("blur", () => this.notSure());
    byId("reset").addEventListener("click", () => {
      this.change({ ...DEFAULTS, keepHistory: this.settings.keepHistory });
      this.fill();
      announce("Search and identification are back to how they started");
    });

    byId("add-words").addEventListener("click", () => {
      if (this.add(wordsOf(this.words.value), null, "Type at least one word first.")) this.words.value = "";
    });
    wireFileInput(byId("words-zone"), byId<HTMLInputElement>("words-file"), byId("open-words"), async (file) => {
      const read = await readTextFile(file, MAX_LIST_CHARS);
      if ("error" in read) this.listError(read.error);
      else this.add(wordsOf(read.text), file.name, `${file.name} has no words in it.`);
    });
  }

  /** Puts the saved values in the fields. */
  fill(): void {
    const s = this.settings;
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

  private notSure(): void {
    delete this.clear.dataset.sure;
    this.clear.textContent = "Clear history";
  }

  private showRarity(): void {
    const r = this.settings.minRarity;
    byId("rarity-value").textContent = r === 0 ? "Show everything" : `Below ${r.toFixed(1)}`;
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
    setError(this.ignore, this.ignoreError, unknown.length ? `pyWhat has no ${unknown.length === 1 ? "tag" : "tags"} called ${names}.` : null);
  }

  private drawThemes(): void {
    const chosen = chosenTheme();
    byId("themes").replaceChildren(
      ...[{ id: null, name: "Match device" }, ...THEMES].map((t) =>
        h(
          "button",
          {
            type: "button",
            class: "theme",
            "aria-pressed": String(t.id === chosen),
            onclick: (e) => {
              setTheme(t.id);
              for (const b of byId("themes").children) b.setAttribute("aria-pressed", String(b === e.currentTarget));
            },
          },
          h("span", { class: "theme__sample", "data-theme": t.id ?? systemTheme(), "aria-hidden": "true" }, h("span"), h("span"), h("span")),
          t.name,
        ),
      ),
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

  private setLists(lists: WordList[]): boolean {
    if (listChars(lists) > MAX_LIST_CHARS || !saveLists(lists)) {
      this.listError(FULL);
      return false;
    }
    this.listError(null);
    this.lists = lists;
    this.drawLists();
    return true;
  }

  private drawLists(): void {
    byId("lists").replaceChildren(
      ...this.lists.map((list, i) => {
        const on = h("input", { type: "checkbox", id: `list-${i}`, checked: list.on });
        on.addEventListener("change", () => {
          list.on = on.checked;
          saveLists(this.lists);
        });
        return h(
          "div",
          { class: "lists__row" },
          h("label", { for: `list-${i}` }, on, h("span", {}, h("strong", {}, list.name), " ", h("span", { class: "muted" }, plural(list.words.length, "word")))),
          h(
            "button",
            {
              type: "button",
              class: "button button--small",
              "aria-label": `Remove ${list.name}`,
              onclick: () => {
                this.setLists(this.lists.filter((l) => l !== list));
                this.words.focus();
              },
            },
            "Remove",
          ),
        );
      }),
    );
  }
}

export function setError(field: HTMLElement, error: HTMLElement, message: string | null): void {
  error.textContent = message ?? "";
  error.hidden = message === null;
  if (message === null) field.removeAttribute("aria-invalid");
  else field.setAttribute("aria-invalid", "true");
}
