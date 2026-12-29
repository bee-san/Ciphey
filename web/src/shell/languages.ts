// The languages that Ciphey knows besides English. They are more than half of what the page needs, so
// they load once Ciphey is ready and can already look for English. One download is for every
// worker of the page, also for those that start later.

import { announce, button, h } from "./dom";

type Listener = () => void;

async function download(): Promise<ArrayBuffer> {
  const response = await fetch(new URL("../wasm/decode/ciphey_languages.bin", import.meta.url));
  if (!response.ok) throw new Error(`the languages: HTTP ${response.status}`);
  return response.arrayBuffer();
}

export class Languages {
  /** What a worker needs to know them; null until they are there. */
  packs: ArrayBuffer | null = null;
  /** Whether they couldn't be had. */
  failed = false;
  private loading: Promise<void> | null = null;
  /** The workers that don't have them yet. */
  private readonly without = new Set<Worker>();
  private readonly listeners = new Set<Listener>();

  constructor(private readonly get = download) {}

  /** Loads them, the first time it's called. It ends when they are there, and also if they can't be had. */
  load(): Promise<void> {
    this.loading ??= this.get().then(
      (packs) => {
        this.packs = packs;
        for (const worker of this.without) this.post(worker, packs);
        this.without.clear();
        globalThis.performance.mark("ciphey-languages");
        this.changed();
      },
      () => this.fail(),
    );
    return this.loading;
  }

  /** Tries again after a failure. */
  retry(): void {
    if (!this.failed) return;
    this.failed = false;
    this.loading = null;
    this.changed();
    void this.load();
  }

  /** Has `worker` know them before anything that is asked of it later, or as soon as they are there. */
  give(worker: Worker): void {
    worker.addEventListener("message", (e: MessageEvent<{ type: string }>) => {
      // Not what it should be: the sign-in page of a network, for example
      if (e.data.type !== "languages-refused") return;
      this.without.add(worker);
      this.fail();
    });
    if (this.packs) this.post(worker, this.packs);
    else this.without.add(worker);
  }

  on(listener: Listener): void {
    this.listeners.add(listener);
  }

  private post(worker: Worker, packs: ArrayBuffer): void {
    worker.postMessage({ type: "languages", id: 0, packs });
  }

  private fail(): void {
    this.packs = null;
    this.failed = true;
    this.changed();
  }

  private changed(): void {
    for (const listener of this.listeners) listener();
  }
}

export const languages = new Languages();
globalThis.window?.addEventListener("online", () => languages.retry());

/** What is missing without them, in a sentence. */
export const ENGLISH_ONLY = "Only answers in English can be found.";

/** Says that only English can be found, with a button to try again. `then` moves the focus on, since the button goes. */
export function missingLanguages(then: () => void): HTMLElement {
  return h(
    "div",
    { class: "notice notice--warning notice--row", id: "english-only" },
    h("p", {}, `${ENGLISH_ONLY} The other languages, such as Spanish, Russian, and Chinese, didn’t load. Check the internet connection, then press Load Languages.`),
    button("Load Languages", "languages", {
      onclick: () => {
        languages.retry();
        then();
      },
    }),
  );
}

/** Keeps that notice over `box` for as long as they are missing. */
export function watchLanguages(box: HTMLElement, then: () => void): void {
  languages.on(() => {
    document.getElementById("english-only")?.remove();
    if (!languages.failed) return;
    box.before(missingLanguages(then));
    announce(ENGLISH_ONLY);
  });
}
