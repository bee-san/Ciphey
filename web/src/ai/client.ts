// One question to an OpenAI-compatible chat completions API, and the model's reply as it comes.
// The API key is in the Authorization header and nowhere else: not in the address, not in an
// error's words, not in the console.

import { type AiSettings, endpoint } from "./settings";

export interface ToolCall {
  id: string;
  type: "function";
  /** `arguments` is JSON. */
  function: { name: string; arguments: string };
  /** What a server adds and wants back with the next request, such as Gemini's `extra_content`. */
  [extra: string]: unknown;
}

export interface Reply {
  role: "assistant";
  content: string | null;
  tool_calls?: ToolCall[];
  /** The model's reasoning, under the server's own names. */
  [extra: string]: unknown;
}

export type ChatMessage = { role: "system" | "user"; content: string } | Reply | { role: "tool"; tool_call_id: string; content: string };

/** A function the model can call, with its arguments as a JSON schema. */
export interface Tool {
  type: "function";
  function: { name: string; description: string; parameters: Record<string, unknown> };
}

export type AiErrorKind =
  /** The key is wrong, missing or not allowed to do this. */
  | "key"
  | "credit"
  | "rate_limited"
  /** No such model, or no API at this address. */
  | "not_found"
  /** The model can't call tools, or doesn't. */
  | "no_tools"
  /** More than the model can read at once. */
  | "too_long"
  /** The model can't be told how long to think. */
  | "effort"
  /** Refused for another reason; `detail` says which. */
  | "rejected"
  | "server"
  /** No connection, or the server doesn't let web pages ask it. */
  | "unreachable"
  | "timeout"
  | "bad_reply"
  /** The settings can't be used. */
  | "settings"
  /** Ciphey itself didn't load. */
  | "engine";

/** Why a run ended early: `message` is for the page, `detail` is the server's own words, if it said something. */
export class AiError extends Error {
  constructor(
    readonly kind: AiErrorKind,
    message: string,
    readonly detail: string | null = null,
    /** When the server wants to be asked again (ms). */
    readonly retryAfterMs: number | null = null,
  ) {
    super(message);
    this.name = "AiError";
  }
}

export interface Question {
  settings: AiSettings;
  messages: readonly ChatMessage[];
  tools: readonly Tool[];
}

export interface Usage {
  input: number;
  output: number;
}

export interface AskOptions {
  /** Stops the request. */
  signal: AbortSignal;
  /** More of the reply: what the model thinks, or says. */
  onPart?: (kind: "thinking" | "text", more: string) => void;
  /** The tokens read and written for this reply, if the server counts them. */
  onUsage?: (usage: Usage) => void;
  /** The reply is longer than the service or the model allows, and stops in the middle. */
  onCut?: () => void;
  /** The longest silence, before the reply or in the middle of it. Local models can take minutes to start. */
  timeoutMs?: number;
}

const TIMEOUT_MS = 180_000;
/** A reply longer than this is a model repeating itself. */
const MAX_REPLY_CHARS = 200_000;
const MAX_DETAIL_CHARS = 300;
const LAST_WORDS_MS = 1_000;

type Json = Record<string, unknown>;
const isRecord = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string => (typeof v === "string" ? v : "");

/** What every request to the service has: the key in a header, and nothing about this browser. */
function common(settings: AiSettings, url: string): RequestInit & { headers: Record<string, string> } {
  const headers: Record<string, string> = {};
  if (settings.apiKey) headers.authorization = `Bearer ${settings.apiKey}`;
  // Anthropic only answers web pages that say they know the key is in a browser
  if (new URL(url).hostname === "api.anthropic.com") headers["anthropic-dangerous-direct-browser-access"] = "true";
  return {
    headers,
    credentials: "omit",
    referrerPolicy: "no-referrer",
    cache: "no-store",
    // The key is for this address, not for wherever it forwards to
    redirect: "error",
  };
}

export function buildRequest({ settings, messages, tools }: Question): { url: string; init: RequestInit } {
  const at = endpoint(settings.baseUrl);
  if ("error" in at) throw new AiError("settings", at.error);
  const { headers, ...rest } = common(settings, at.url);
  // Only what every server knows. Temperature and token limits have names and values that some
  // refuse, and so does the effort, which is sent only if the reader has set one
  const thinking = settings.effort === "default" ? {} : { reasoning_effort: settings.effort };
  const body = JSON.stringify({ model: settings.model, messages, tools, stream: true, ...thinking });
  return { url: at.url, init: { ...rest, method: "POST", headers: { ...headers, "content-type": "application/json" }, body } };
}

/** The names of the service's models: the ones that can call tools, if it says which can. Empty if it doesn't tell. */
export async function listModels(settings: AiSettings, signal: AbortSignal): Promise<string[]> {
  const at = endpoint(settings.baseUrl);
  if ("error" in at) return [];
  const url = at.url.replace(/chat\/completions$/, "models");
  try {
    const response = await fetch(url, { ...common(settings, url), signal });
    const body: unknown = response.ok ? await response.json() : null;
    const models = isRecord(body) && Array.isArray(body.data) ? body.data.filter(isRecord) : [];
    const able = models.filter((m) => !Array.isArray(m.supported_parameters) || m.supported_parameters.includes("tools"));
    return able.map((m) => str(m.id)).filter(Boolean).sort((a, b) => a.localeCompare(b, "en"));
  } catch {
    // The name can be typed as well
    return [];
  }
}

/**
 * Whether a run could start: asks the model for a word, with tools to call, and hangs up when
 * its reply begins. Returns how long that took (ms), or throws an `AiError` as a run would.
 */
export async function tryOut(settings: AiSettings, tools: readonly Tool[], signal: AbortSignal): Promise<number> {
  const enough = new AbortController();
  const start = performance.now();
  try {
    await ask({ settings, messages: [{ role: "user", content: "Say OK." }], tools }, { signal: AbortSignal.any([signal, enough.signal]), onPart: () => enough.abort() });
  } catch (error) {
    if (!enough.signal.aborted) throw error;
  }
  return performance.now() - start;
}

/** Asks once. Throws an `AiError`, or whatever `signal` was stopped with. */
export async function ask(question: Question, { signal, onPart, onUsage, onCut, timeoutMs = TIMEOUT_MS }: AskOptions): Promise<Reply> {
  const { settings } = question;
  const { url, init } = buildRequest(question);
  const host = new URL(url).host;
  signal.throwIfAborted();

  const stop = new AbortController();
  const stopped = () => stop.abort(signal.reason);
  signal.addEventListener("abort", stopped, { once: true });
  let silent = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const heard = () => {
    clearTimeout(timer);
    timer = setTimeout(() => {
      silent = true;
      stop.abort();
    }, timeoutMs);
  };
  heard();
  try {
    const response = await fetch(url, { ...init, signal: stop.signal });
    heard();
    if (!response.ok) throw failure(response.status, await response.text(), settings, host, retryAfter(response.headers.get("retry-after")));
    return await readReply(response, settings, host, heard, { onPart, onUsage, onCut });
  } catch (error) {
    signal.throwIfAborted();
    if (silent) throw new AiError("timeout", `${host} took too long to answer. Try again, or choose a faster model.`);
    if (error instanceof AiError) throw error;
    // fetch says no more than "Failed to fetch", whether there's no server or it doesn't allow this page
    const local = url.startsWith("http:") ? " It also has to allow requests from this site: Ollama does when OLLAMA_ORIGINS names it, and LM Studio when CORS is on." : "";
    throw new AiError("unreachable", `${host} couldn’t be reached. Check the address and the connection.${local}`);
  } finally {
    clearTimeout(timer);
    signal.removeEventListener("abort", stopped);
  }
}

// --- The reply ----------------------------------------------------------------------------------

async function readReply(response: Response, settings: AiSettings, host: string, heard: () => void, { onPart, onUsage, onCut }: Pick<AskOptions, "onPart" | "onUsage" | "onCut">): Promise<Reply> {
  const reply = new Assembler(onPart);
  const notChat = () => new AiError("bad_reply", `${host} answered with something that isn’t a chat completion. Check the address.`);
  /** Whether that was the end of the reply. */
  const take = (data: string): boolean => {
    let chunk: unknown;
    try {
      chunk = JSON.parse(data);
    } catch {
      throw notChat();
    }
    if (!isRecord(chunk)) throw notChat();
    // An error after the reply has begun can only be in the stream, under a status of 200
    if (chunk.error) throw failure(Number(isRecord(chunk.error) ? chunk.error.code : NaN) || 500, data, settings, host, null);
    const { usage } = chunk;
    if (isRecord(usage) && typeof usage.prompt_tokens === "number" && typeof usage.completion_tokens === "number") {
      onUsage?.({ input: usage.prompt_tokens, output: usage.completion_tokens });
    }
    const choice: unknown = Array.isArray(chunk.choices) ? chunk.choices[0] : undefined;
    if (!isRecord(choice)) return false; // the tokens used, say
    const part = choice.delta ?? choice.message;
    if (isRecord(part)) reply.add(part);
    const tooLong = reply.length > MAX_REPLY_CHARS;
    if (choice.finish_reason === "length" || tooLong) onCut?.();
    return Boolean(choice.finish_reason) || tooLong;
  };

  if (!/^text\/event-stream\b/i.test(response.headers.get("content-type") ?? "")) {
    // A server that doesn't stream answers all at once
    take(await response.text());
    if (!reply.begun) throw notChat();
    return reply.message();
  }
  const reader = response.body?.getReader();
  const decoder = new TextDecoder();
  let rest = "";
  /** The reply is whole. What can still come is the count of its tokens, and [DONE]. */
  let ended = false;
  let closed = false;
  while (reader && !closed) {
    const { done, value } = await (ended ? Promise.race([reader.read(), nothing(LAST_WORDS_MS)]) : reader.read());
    heard();
    rest += done ? `${decoder.decode()}\n` : decoder.decode(value, { stream: true });
    const lines = rest.split(/\r\n|\n|\r(?!$)/);
    rest = lines.pop() ?? "";
    for (const line of lines) {
      // Other lines are comments that keep the connection open, and the names of events
      const data = line.startsWith("data:") ? line.slice(5).trim() : "";
      if (data === "[DONE]") closed = ended = true;
      else if (data && take(data)) ended = true;
    }
    closed ||= done || reply.length > MAX_REPLY_CHARS;
  }
  void reader?.cancel().catch(() => undefined);
  if (!ended) throw new AiError("unreachable", `The connection to ${host} was lost in the middle of an answer.`);
  return reply.message();
}

/** The end of a stream that has said all that matters, after `ms`. */
const nothing = (ms: number): Promise<{ done: true; value: undefined }> => new Promise((resolve) => setTimeout(() => resolve({ done: true, value: undefined }), ms));

/** The fields servers put the model's reasoning in. Some want it back with the results of its tool calls. */
const REASONING = ["reasoning_content", "reasoning"] as const;

/** Puts a reply together from its pieces; a reply that comes whole is one piece. */
class Assembler {
  length = 0;
  /** Whether there was a reply at all. One can be empty. */
  begun = false;
  private text = "";
  private readonly thoughts: Partial<Record<(typeof REASONING)[number], string>> = {};
  private readonly details: Json[] = [];
  private readonly calls: Array<{ index: unknown; call: ToolCall }> = [];

  constructor(private readonly onPart: AskOptions["onPart"]) {}

  add(part: Json): void {
    this.begun = true;
    let said = false;
    for (const field of REASONING) {
      const more = str(part[field]);
      if (!more) continue;
      this.thoughts[field] = (this.thoughts[field] ?? "") + more;
      this.length += more.length;
      // Some servers send the same thought under both names
      if (!said) this.onPart?.("thinking", more);
      said = true;
    }
    if (Array.isArray(part.reasoning_details)) for (const d of part.reasoning_details.filter(isRecord)) this.addDetail(d);
    // Mistral's reasoning models answer in parts
    const text = Array.isArray(part.content) ? part.content.map((p) => (isRecord(p) ? str(p.text) : "")).join("") : str(part.content);
    if (text) {
      this.text += text;
      this.length += text.length;
      this.onPart?.("text", text);
    }
    if (Array.isArray(part.tool_calls)) for (const c of part.tool_calls.filter(isRecord)) this.addCall(c);
  }

  /** OpenRouter's reasoning blocks: pieces with one index are one block. */
  private addDetail(d: Json): void {
    const block = d.index === undefined ? undefined : this.details.find((b) => b.index === d.index && b.type === d.type);
    if (!block) {
      this.details.push({ ...d });
      return;
    }
    for (const [name, value] of Object.entries(d)) {
      const joined = (name === "text" || name === "summary") && typeof block[name] === "string" && typeof value === "string";
      if (value !== null) block[name] = joined ? (block[name] as string) + value : value;
    }
  }

  private addCall({ index, id, type: _type, function: f, ...extra }: Json): void {
    const fn = isRecord(f) ? f : {};
    // A piece belongs to the call with its id or, without one, its index. Some servers number
    // every call 0, so another id is another call
    let at = id ? this.calls.find((c) => c.call.id === id) : (this.calls.findLast((c) => c.index === index) ?? this.calls.at(-1));
    if (!at) {
      at = { index, call: { id: str(id), type: "function", function: { name: "", arguments: "" } } };
      this.calls.push(at);
    }
    const { call } = at;
    call.function.name ||= str(fn.name);
    // Some servers send the arguments as an object
    const args = isRecord(fn.arguments) ? JSON.stringify(fn.arguments) : str(fn.arguments);
    call.function.arguments += args;
    this.length += args.length;
    for (const [name, value] of Object.entries(extra)) if (value !== null) call[name] = value;
  }

  message(): Reply {
    const calls = this.calls.map(({ call }, i) => ({ ...call, id: call.id || `call_${i}` })).filter((c) => c.function.name);
    return {
      role: "assistant",
      content: this.text || null,
      ...this.thoughts,
      ...(this.details.length && { reasoning_details: this.details }),
      ...(calls.length && { tool_calls: calls }),
    };
  }
}

// --- Errors -------------------------------------------------------------------------------------

/** Milliseconds from a Retry-After header: seconds, or a date. */
function retryAfter(header: string | null): number | null {
  if (!header) return null;
  const seconds = Number(header);
  const ms = Number.isFinite(seconds) ? seconds * 1000 : Date.parse(header) - Date.now();
  return Number.isFinite(ms) ? Math.max(0, ms) : null;
}

/** The code and the words in an error's body. Servers agree on little: `{error: {code, message}}`, that in an array, `{error: "..."}`, `{detail: "..."}`. */
function reason(body: string): { code: string; said: string } {
  let v: unknown;
  try {
    v = JSON.parse(body);
  } catch {
    return { code: "", said: "" }; // a proxy's web page
  }
  const top = Array.isArray(v) ? v[0] : v;
  if (!isRecord(top)) return { code: "", said: "" };
  const e = isRecord(top.error) ? top.error : top;
  return { code: `${str(e.code)} ${str(e.type)}`, said: str(e.message) || str(e.error) || str(e.detail) };
}

function failure(status: number, body: string, settings: AiSettings, host: string, retryAfterMs: number | null): AiError {
  const { code, said } = reason(body);
  const all = `${code} ${said}`;
  const { apiKey, model } = settings;
  // Servers repeat the key they refuse, whole or as sk-ab***yz
  const words = (apiKey ? said.replaceAll(apiKey, "…") : said).split(" ").map((w) => (w.includes("**") ? "…" : w));
  const detail = words.join(" ").slice(0, MAX_DETAIL_CHARS) || null;
  const is = (kind: AiErrorKind, message: string) => new AiError(kind, message, detail, retryAfterMs);

  if (status === 402 || /insufficient_(quota|balance|credit)/i.test(code)) return is("credit", `The account of this API key has no credit left at ${host}.`);
  // Gemini and xAI answer a wrong key with 400
  if (status === 401 || (status === 400 && /api[ _-]?key/i.test(all))) {
    return is("key", apiKey ? `${host} didn’t accept the API key. Check that it’s whole, and that it belongs to this address.` : `${host} needs an API key.`);
  }
  if (status === 403) return is("key", `${host} doesn’t allow this with this API key.`);
  if (status === 429) return is("rate_limited", `${host} limits how often it can be asked, and that limit is reached. Try again later.`);
  if (status < 500 && /\b(tools?|function)\b.*\bsupport|support.*\b(tools?|function)\b/i.test(said)) return is("no_tools", `${model} can’t use tools, so it can’t work with Ciphey. Choose a model that can.`);
  if (status === 400 && settings.effort !== "default" && /reasoning|effort|thinking/i.test(said)) return is("effort", `${model} can’t be told how long to think. Set Thinking to Default.`);
  if (status === 413 || /context_length|context (length|window|size)|maximum context|too many tokens/i.test(all)) return is("too_long", `The search is longer than ${model} can read at once. Choose a model that takes more, or fewer steps.`);
  if (status === 404) return is("not_found", `${host} has no model called ${model}, or the address is wrong.`);
  if (status === 408 || status >= 500) return is("server", `${host} had an error (${status}). Try again later.`);
  return is("rejected", `${host} refused the request (${status}).`);
}

// --- Asking again -------------------------------------------------------------------------------

/** How long to wait before each new try, when the server doesn't say. */
export const RETRY_MS: readonly number[] = [2_000, 5_000, 15_000, 30_000];
/** A server that wants a longer break than this (a daily limit, say) isn't waited for. */
const MAX_WAIT_MS = 60_000;

export interface PatientOptions extends AskOptions {
  /** Whether this server has answered before, so a lost connection is worth another try. */
  known: boolean;
  /** It will be asked again in `ms`, or at once if `now` is called. Whatever came of its reply so far is void. */
  onWait?: (ms: number, error: AiError, now: () => void) => void;
}

/** Asks, and asks again when the server is busy or the connection drops. */
export async function askPatiently(question: Question, options: PatientOptions): Promise<Reply> {
  for (let tries = 0; ; tries++) {
    try {
      return await ask(question, options);
    } catch (error) {
      if (!(error instanceof AiError)) throw error;
      const passing = error.kind === "rate_limited" || error.kind === "server" || (error.kind === "unreachable" && options.known);
      const ms = error.retryAfterMs ?? RETRY_MS[tries] ?? 0;
      if (!passing || tries >= RETRY_MS.length || ms > MAX_WAIT_MS) throw error;
      await pause(ms, options.signal, (now) => options.onWait?.(ms, error, now));
    }
  }
}

/** Waits `ms`, or until what it gives `started` is called. */
function pause(ms: number, signal: AbortSignal, started: (now: () => void) => void): Promise<void> {
  return new Promise((resolve, reject) => {
    const end = () => {
      clearTimeout(timer);
      signal.removeEventListener("abort", stopped);
      resolve();
    };
    const stopped = () => {
      clearTimeout(timer);
      reject(signal.reason);
    };
    const timer = setTimeout(end, ms);
    signal.addEventListener("abort", stopped, { once: true });
    started(end);
  });
}
