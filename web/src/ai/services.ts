// The services in the list under Connection. Any other address that speaks OpenAI's API can be
// typed. web/design/ai/README.md has what a browser may do with each, as it was measured.

import { endpoint } from "./settings";

export interface Service {
  name: string;
  /** The API's address, up to its version. */
  baseUrl: string;
  /** A program on this device, which needs no key. */
  local?: true;
  /** Why it can't be reached, usually. `code` is what to type. */
  tips?: ReadonlyArray<{ text: string; code?: string }>;
}

const REFUSED = { text: "The browser asked whether this site may reach other apps on this device, and that was refused." };

export const SERVICES: readonly Service[] = [
  { name: "OpenRouter", baseUrl: "https://openrouter.ai/api/v1" },
  { name: "OpenAI", baseUrl: "https://api.openai.com/v1" },
  { name: "Anthropic", baseUrl: "https://api.anthropic.com/v1" },
  { name: "Google Gemini", baseUrl: "https://generativelanguage.googleapis.com/v1beta/openai" },
  { name: "DeepSeek", baseUrl: "https://api.deepseek.com/v1" },
  { name: "Groq", baseUrl: "https://api.groq.com/openai/v1" },
  { name: "Mistral", baseUrl: "https://api.mistral.ai/v1" },
  { name: "xAI", baseUrl: "https://api.x.ai/v1" },
  {
    name: "Ollama",
    baseUrl: "http://localhost:11434/v1",
    local: true,
    tips: [{ text: "Ollama isn’t running." }, { text: "Ollama doesn’t accept this site yet. Start it with:", code: "OLLAMA_ORIGINS=https://bee-san.github.io ollama serve" }, REFUSED],
  },
  {
    name: "LM Studio",
    baseUrl: "http://localhost:1234/v1",
    local: true,
    tips: [{ text: "LM Studio’s server isn’t running." }, { text: "CORS is off in the server’s settings." }, REFUSED],
  },
];

/** The host of an address, with its port, or null if it isn't one a request can go to. */
export function hostOf(baseUrl: string): string | null {
  const at = endpoint(baseUrl);
  return "error" in at ? null : new URL(at.url).host;
}

/** The service at an address, however the address is written; undefined for one that isn't in the list. */
export function serviceAt(baseUrl: string): Service | undefined {
  const at = endpoint(baseUrl);
  return "error" in at ? undefined : SERVICES.find((s) => (endpoint(s.baseUrl) as { url: string }).url === at.url);
}
