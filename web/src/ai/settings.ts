// Which model to ask, and with whose key. The key is kept in this browser, for as long as the
// tab is open unless it's to be remembered, and goes nowhere but the server it belongs to, in a
// header (client.ts).

import { forget, load, save } from "../lib/store";

export interface AiSettings {
  /** The address of an OpenAI-compatible API, up to its version: `https://api.openai.com/v1`. */
  baseUrl: string;
  /** Empty for a server that needs none, such as Ollama. */
  apiKey: string;
  /** Keep the key in localStorage, where the other sites of this origin can read it. Else it's gone with the tab. */
  remember: boolean;
  model: string;
  /** How many times the model may be asked before it has to answer. */
  maxSteps: number;
}

export const AI_KEY = "ciphey-ai";
export const MAX_STEPS = 100;
export const AI_DEFAULTS: Readonly<AiSettings> = { baseUrl: "https://api.openai.com/v1", apiKey: "", remember: false, model: "", maxSteps: 20 };

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** The settings in what storage held, checked field by field. */
export function parseAiSettings(raw: unknown): AiSettings {
  const v = isRecord(raw) ? raw : {};
  const text = (x: unknown, fallback: string, max: number) => (typeof x === "string" ? x.trim().slice(0, max) : fallback);
  const steps = v.maxSteps;
  return {
    baseUrl: text(v.baseUrl, AI_DEFAULTS.baseUrl, 500),
    apiKey: text(v.apiKey, "", 1000),
    remember: v.remember === true,
    model: text(v.model, "", 200),
    maxSteps: typeof steps === "number" && steps >= 1 && steps <= MAX_STEPS ? Math.round(steps) : AI_DEFAULTS.maxSteps,
  };
}

/** The tab's own storage, for a key that isn't to be remembered. It can be blocked, as localStorage can (lib/store.ts). */
function tabKey(change?: string | null): string | null {
  try {
    if (change) sessionStorage.setItem(AI_KEY, change);
    else if (change !== undefined) sessionStorage.removeItem(AI_KEY);
    return sessionStorage.getItem(AI_KEY);
  } catch {
    return null;
  }
}

export function loadAiSettings(): AiSettings {
  const kept = parseAiSettings(load(AI_KEY));
  return kept.remember ? kept : { ...kept, apiKey: tabKey() ?? "" };
}

/** Whether they were saved. */
export function saveAiSettings(s: AiSettings): boolean {
  const saved = save(AI_KEY, s.remember ? s : { ...s, apiKey: "" });
  const key = s.remember ? null : s.apiKey || null;
  return tabKey(key) === key && saved;
}

/** Removes the key, and everything else, from this browser. */
export function forgetAiSettings(): void {
  forget(AI_KEY);
  tabKey(null);
}

const LOCAL = /^(localhost|127(\.\d+){3}|\[::1\])$/;

/**
 * Where to send the requests, or what is wrong with the address. A key must not travel
 * unencrypted, so `http:` is only for this computer (browsers block the rest from an https page
 * anyway), and must not end up in an address, so there is no place for one in it.
 */
export function endpoint(baseUrl: string): { url: string } | { error: string } {
  let url: URL;
  try {
    url = new URL(baseUrl.trim());
  } catch {
    return { error: "This isn’t an address. It starts with https://, such as https://api.openai.com/v1." };
  }
  if (url.protocol !== "https:" && !(url.protocol === "http:" && LOCAL.test(url.hostname))) {
    return { error: "The address has to start with https://. Only a server on this computer can use http://, such as http://localhost:11434/v1." };
  }
  if (url.username || url.password || url.search || url.hash) {
    return { error: "The address can’t have a user name, a ? or a # in it. The API key has a field of its own." };
  }
  // The whole address, copied from a provider's example, works too
  const path = url.pathname.split("/").filter(Boolean).join("/");
  const base = path === "chat/completions" || path.endsWith("/chat/completions") ? path.slice(0, -"/chat/completions".length) : path;
  return { url: `${url.origin}${base && "/"}${base}/chat/completions` };
}

/** What is wrong with the settings, by field; empty if a run can start. */
export function checkAiSettings(s: AiSettings): Partial<Record<keyof AiSettings, string>> {
  const at = endpoint(s.baseUrl);
  return {
    ...("error" in at && { baseUrl: at.error }),
    // A header can't hold anything else, and fetch's own complaint would quote the key
    ...(/[^\x21-\x7e]/.test(s.apiKey) && { apiKey: "The API key has a character in it that no key has. Copy it again." }),
    ...(!s.model.trim() && { model: "Enter the name of a model that can use tools." }),
    ...(!(Number.isInteger(s.maxSteps) && s.maxSteps >= 1 && s.maxSteps <= MAX_STEPS) && { maxSteps: `The number of steps is from 1 to ${MAX_STEPS}.` }),
  };
}
