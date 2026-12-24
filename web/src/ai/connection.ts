// The form under Connection: which service, with whose key, and which of its models. Every
// change is kept for the next visit, the key only if it's to be remembered.

import { byId, h, icon, setError } from "../shell/dom";
import { duration } from "../lib/format";
import { AiError, listModels, tryOut } from "./client";
import { hostOf, serviceAt, SERVICES } from "./services";
import { type AiSettings, checkAiSettings, type Effort, loadAiSettings, saveAiSettings } from "./settings";
import { ENDING_TOOLS } from "./tools";
import { type Field, type Trouble, trouble } from "./words";

const OTHER = "Other";

/** What the form is in: the AI page's section that opens, or the chat's dialog. */
export interface Holder {
  open(): void;
  close(): void;
  /** Something in the form changed. */
  changed?(): void;
}

/** The AI page's. */
function section(): Holder {
  const box = byId<HTMLDetailsElement>("connection");
  return { open: () => void (box.open = true), close: () => void (box.open = false) };
}

export class Connection {
  private readonly service = byId<HTMLSelectElement>("service");
  private readonly remember = byId<HTMLInputElement>("remember");
  private readonly checked = byId("checked");
  private readonly fields: Readonly<Record<Exclude<Field, "effort">, HTMLInputElement> & { effort: HTMLSelectElement }> = {
    address: byId<HTMLInputElement>("address"),
    key: byId<HTMLInputElement>("key"),
    model: byId<HTMLInputElement>("model"),
    effort: byId<HTMLSelectElement>("effort"),
    limit: byId<HTMLInputElement>("limit"),
  };
  /** What was typed for each service: a key must not go to another one, and a model's name means nothing there. */
  private readonly typed = new Map<string | null, { key: string; model: string }>();
  /** The service the key and the model on the page belong to. */
  private at: string | null;
  private checking: AbortController | null = null;
  /** The service's models, and what they were asked of. */
  private listed: { of: string; models: Promise<string[]> } | null = null;

  constructor(private readonly holder: Holder = section()) {
    const { address, key, model, effort, limit } = this.fields;
    const saved = loadAiSettings();
    const group = (label: string, local: boolean) => h("optgroup", { label }, ...SERVICES.filter((s) => Boolean(s.local) === local).map((s) => h("option", {}, s.name)));
    this.service.append(group("Online", false), group("On This Device", true), h("option", {}, OTHER));
    address.value = saved.baseUrl;
    key.value = saved.apiKey;
    model.value = saved.model;
    effort.value = saved.effort;
    limit.value = String(saved.maxSteps);
    this.remember.checked = saved.remember;
    this.at = hostOf(saved.baseUrl);
    this.showKey(false);
    this.sync();

    this.service.addEventListener("change", () => {
      const chosen = SERVICES.find((s) => s.name === this.service.value);
      address.value = chosen?.baseUrl ?? "";
      this.changed();
      // The other addresses are nowhere to be chosen from
      if (!chosen) address.focus();
    });
    const form = byId<HTMLFormElement>("connection-form");
    form.addEventListener("input", (e) => {
      const field = (Object.keys(this.fields) as Field[]).find((f) => this.fields[f] === e.target);
      if (field) this.say(field, null);
      this.forgetCheck();
    });
    form.addEventListener("change", () => this.changed());
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      void this.tryIt();
    });
    byId("show-key").addEventListener("click", () => this.showKey(key.type === "password"));
    model.addEventListener("focus", async () => {
      const names = await this.models();
      byId("models").replaceChildren(...names.map((value) => h("option", { value })));
    });
  }

  /** What a run would use now. */
  get settings(): AiSettings {
    const { address, key, model, effort, limit } = this.fields;
    return { baseUrl: address.value.trim(), apiKey: key.value.trim(), remember: this.remember.checked, model: model.value.trim(), maxSteps: Number(limit.value), effort: effort.value as Effort };
  }

  get host(): string {
    return hostOf(this.fields.address.value) ?? "the service";
  }

  /** Whether a run can start. If not, says why at each field and goes to the first of them. */
  ready(): boolean {
    this.changed();
    const wrong = Object.entries(this.wrong()) as Array<[Field, string]>;
    for (const [field, message] of wrong) this.say(field, message);
    const first = wrong[0]?.[0];
    if (first) this.goTo(first);
    return !first;
  }

  /** What keeps a run from starting, without showing it in the form. */
  missing(): string[] {
    return Object.values(this.wrong());
  }

  /** Shows what is wrong with a field, for when the form is opened. */
  note(field: Field, message: string): void {
    this.say(field, message);
  }

  /** Shows what a service said about a field, and opens the form. */
  blame(field: Field, message: string): void {
    this.note(field, message);
    this.holder.open();
  }

  goTo(field: Field): void {
    this.holder.open();
    this.fields[field].focus();
  }

  close(): void {
    this.holder.close();
  }

  /** Changes what is asked, from outside the form. */
  choose({ model, effort }: Partial<Pick<AiSettings, "model" | "effort">>): void {
    if (model !== undefined) {
      this.fields.model.value = model;
      this.say("model", null);
    }
    if (effort !== undefined) {
      this.fields.effort.value = effort;
      this.say("effort", null);
    }
    this.forgetCheck();
    this.changed();
  }

  /** The names of the service's models, asked for once for each service and key. Empty without the key, since tabbing past the field must not contact the service. */
  async models(): Promise<string[]> {
    const { settings } = this;
    const of = `${settings.baseUrl} ${settings.apiKey}`;
    const { address, key } = this.wrong();
    if (address || key) return [];
    if (this.listed?.of !== of) {
      const mine = { of, models: listModels(settings, AbortSignal.timeout(20_000)) };
      this.listed = mine;
      // One that didn't come is asked for again the next time
      void mine.models.then((models) => {
        if (!models.length && this.listed === mine) this.listed = null;
      });
    }
    return this.listed?.models ?? [];
  }

  /** What is wrong with the settings, by field, in the form's order. */
  private wrong(): Partial<Record<Field, string>> {
    const s = this.settings;
    const { baseUrl, apiKey, model, maxSteps } = checkAiSettings(s);
    const service = serviceAt(s.baseUrl);
    const missing = service && !service.local && !s.apiKey ? `Enter an API key from ${service.name}.` : undefined;
    const all = { address: baseUrl, key: apiKey ?? missing, model, limit: maxSteps };
    return Object.fromEntries(Object.entries(all).filter(([, message]) => message));
  }

  private say(field: Field, message: string | null): void {
    setError(this.fields[field], byId(`${field}-error`), message);
  }

  private changed(): void {
    const { address, key, model } = this.fields;
    const host = hostOf(address.value);
    if (host !== this.at) {
      this.typed.set(this.at, { key: key.value, model: model.value });
      const before = this.typed.get(host);
      key.value = before?.key ?? "";
      model.value = before?.model ?? "";
      this.at = host;
      for (const field of ["address", "key", "model"] as const) this.say(field, null);
      this.forgetCheck();
    }
    saveAiSettings(this.settings);
    this.sync();
    this.holder.changed?.();
  }

  /** Puts what follows from the fields on the page. */
  private sync(): void {
    const { address, model } = this.fields;
    const service = serviceAt(address.value);
    const host = hostOf(address.value);
    this.service.value = service?.name ?? OTHER;
    const wrong = this.wrong();
    const onlyKey = wrong.key && Object.keys(wrong).length === 1;
    const summary = document.getElementById("connection-summary");
    if (summary) summary.textContent = onlyKey ? `${model.value} at ${host}, without a key` : Object.keys(wrong).length ? "Not set up" : `${model.value} at ${host}`;
    for (const el of document.querySelectorAll("[data-host]")) el.textContent = host ?? "the service above";
    const kept = this.remember.checked ? "Kept in this browser until the switch below is off." : "Forgotten when this page is closed or reloaded.";
    byId("key-hint").textContent = service?.local ? `${service.name} needs none.` : `Sent only to ${host ?? "the address above"}. ${kept}`;
  }

  private showKey(show: boolean): void {
    const button = byId("show-key");
    const label = show ? "Hide Key" : "Show Key";
    this.fields.key.type = show ? "text" : "password";
    button.setAttribute("aria-label", label);
    button.dataset.tip = label;
    button.replaceChildren(icon(show ? "eye-off" : "eye"));
  }


  // --- Check Connection -------------------------------------------------------------------------

  private forgetCheck(): void {
    this.checking?.abort();
    this.checking = null;
    byId("check").removeAttribute("aria-disabled");
    this.checked.replaceChildren();
  }

  private async tryIt(): Promise<void> {
    if (this.checking || !this.ready()) return;
    const checking = new AbortController();
    this.checking = checking;
    byId("check").setAttribute("aria-disabled", "true");
    this.checked.replaceChildren(h("p", { class: "muted" }, "Asking the model…"));
    const { host, settings } = this;
    let said: HTMLElement[];
    try {
      said = [h("p", {}, `The model answered in ${duration(await tryOut(settings, ENDING_TOOLS, checking.signal))}.`)];
    } catch (error) {
      if (this.checking !== checking) return;
      const about = trouble(asAiError(error), host, serviceAt(settings.baseUrl));
      if (about.field) this.say(about.field, says(asAiError(error).detail, host) ?? about.text);
      said = [h("p", { class: "field__error" }, about.title), ...(about.field ? [] : explain(about, asAiError(error).detail, host))];
    }
    if (this.checking !== checking) return;
    this.checking = null;
    byId("check").removeAttribute("aria-disabled");
    this.checked.replaceChildren(...said);
  }
}

const asAiError = (error: unknown): AiError => (error instanceof AiError ? error : new AiError("unreachable", "The model couldn’t be asked."));

/** The service's own words about an error, if it had any. */
export const says = (detail: string | null, host: string): string | null => (detail ? `${host} says: “${detail}”` : null);

/** What to say about an error under its title: what happened, what it usually is, and the service's own words. */
export function explain({ text, tips }: Trouble, detail: string | null, host: string): HTMLElement[] {
  const own = says(detail, host);
  return [
    h("p", {}, text),
    ...(tips.length ? [h("ul", {}, ...tips.map((t) => h("li", {}, t.text, t.code ? " " : null, t.code ? h("code", {}, t.code) : null)))] : []),
    ...(own ? [h("p", {}, own)] : []),
  ];
}
