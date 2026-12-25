import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AiError, ask, askPatiently, buildRequest, listModels, type Question, type Reply, RETRY_MS, tryOut } from "../../src/ai/client";
import { AI_DEFAULTS, type AiSettings, checkAiSettings, endpoint, forgetAiSettings, loadAiSettings, parseAiSettings, saveAiSettings } from "../../src/ai/settings";
import { TOOLS } from "../../src/ai/tools";

const KEY = "sk-test-0123456789abcdef";
const SETTINGS: AiSettings = { baseUrl: "https://ai.example/v1", apiKey: KEY, remember: true, model: "some-model", maxSteps: 5, effort: "default" };
const QUESTION: Question = { settings: SETTINGS, messages: [{ role: "user", content: "hello" }], tools: TOOLS };

type Fetch = (url: string, init: RequestInit) => Promise<Response>;
function stubFetch(...answers: Array<Response | Error | Fetch>) {
  let i = 0;
  const mock = vi.fn<Fetch>(async (url, init) => {
    const a = answers[Math.min(i++, answers.length - 1)] as Response | Error | Fetch;
    if (a instanceof Error) throw a;
    return typeof a === "function" ? a(url, init) : a;
  });
  vi.stubGlobal("fetch", mock);
  return mock;
}
const json = (body: unknown, status = 200, headers: Record<string, string> = {}) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
/** A stream that arrives in the given pieces. */
const stream = (...pieces: string[]) =>
  new Response(
    new ReadableStream({
      start(c) {
        for (const p of pieces) c.enqueue(new TextEncoder().encode(p));
        c.close();
      },
    }),
    { headers: { "content-type": "text/event-stream; charset=utf-8" } },
  );
const chunk = (delta: unknown, finish: string | null = null) => `data: ${JSON.stringify({ choices: [{ index: 0, delta, finish_reason: finish }] })}\n\n`;
const DONE = "data: [DONE]\n\n";
const signal = () => new AbortController().signal;
const failed = async (promise: Promise<unknown>): Promise<AiError> => {
  const error = await promise.then(
    () => null,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(AiError);
  return error as AiError;
};

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("the settings", () => {
  it("find the address of the API, however it's written", () => {
    for (const [typed, url] of [
      ["https://api.openai.com/v1", "https://api.openai.com/v1/chat/completions"],
      [" https://openrouter.ai/api/v1/ ", "https://openrouter.ai/api/v1/chat/completions"],
      ["https://api.deepseek.com", "https://api.deepseek.com/chat/completions"],
      ["https://api.openai.com/v1/chat/completions", "https://api.openai.com/v1/chat/completions"],
      ["https://ai.example/chat/completions/", "https://ai.example/chat/completions"],
      ["http://localhost:11434/v1", "http://localhost:11434/v1/chat/completions"],
      ["http://127.0.0.1:1234/v1", "http://127.0.0.1:1234/v1/chat/completions"],
      ["http://[::1]:8080/v1", "http://[::1]:8080/v1/chat/completions"],
    ] as const) {
      expect(endpoint(typed), typed).toEqual({ url });
    }
  });
  it("refuse an address that would send the key unencrypted, or has it in it", () => {
    for (const typed of ["http://api.openai.com/v1", "http://192.168.1.5:11434/v1", "http://localhost.example.com/v1", "http://127.0.0.1.example.com/v1", "ftp://ai.example/v1", "javascript:alert(1)"]) {
      expect(endpoint(typed), typed).toEqual({ error: expect.stringMatching(/start with https/) });
    }
    for (const typed of [`https://ai.example/v1?key=${KEY}`, `https://ai.example/v1#${KEY}`, `https://me:${KEY}@ai.example/v1`]) {
      const got = endpoint(typed);
      expect(got, typed).toEqual({ error: expect.stringMatching(/API key has a field/) });
      expect(JSON.stringify(got)).not.toContain(KEY);
    }
    for (const typed of ["", "api.openai.com/v1", "sk-123"]) expect(endpoint(typed), typed).toHaveProperty("error");
  });
  it("say what's missing, by field", () => {
    expect(checkAiSettings(SETTINGS)).toEqual({});
    expect(checkAiSettings({ ...SETTINGS, apiKey: "" })).toEqual({}); // a local server needs none
    expect(Object.keys(checkAiSettings({ baseUrl: "x", apiKey: "sk-“quoted”", remember: false, model: " ", maxSteps: 0, effort: "default" }))).toEqual(["baseUrl", "apiKey", "model", "maxSteps"]);
    expect(checkAiSettings({ ...SETTINGS, maxSteps: 2.5 })).toHaveProperty("maxSteps");
  });
  it("are checked field by field when they're read back", () => {
    expect(parseAiSettings(null)).toEqual(AI_DEFAULTS);
    expect(parseAiSettings("sk-123")).toEqual(AI_DEFAULTS);
    expect(parseAiSettings({ baseUrl: 3, apiKey: ["a"], model: {}, maxSteps: "9" })).toEqual(AI_DEFAULTS);
    expect(parseAiSettings({ ...SETTINGS, apiKey: ` ${KEY}\n`, maxSteps: 1000 })).toEqual({ ...SETTINGS, maxSteps: AI_DEFAULTS.maxSteps });
  });
  it("are kept in this browser, the key only if it’s to be remembered", () => {
    const kept = new Map<string, string>();
    const tab = { setItem: vi.fn() };
    vi.stubGlobal("localStorage", { getItem: (k: string) => kept.get(k) ?? null, setItem: (k: string, v: string) => kept.set(k, v), removeItem: (k: string) => kept.delete(k) });
    vi.stubGlobal("sessionStorage", tab);
    const forNow = { ...SETTINGS, remember: false };
    expect(saveAiSettings(forNow)).toBe(true);
    expect([...kept.keys()]).toEqual(["ciphey-ai"]);
    expect([...kept.values()].join()).not.toContain(KEY);
    expect(loadAiSettings()).toEqual({ ...forNow, apiKey: "" });

    expect(saveAiSettings(SETTINGS)).toBe(true);
    expect(loadAiSettings()).toEqual(SETTINGS);
    // Switched off again, it's gone
    saveAiSettings(forNow);
    expect([...kept.values()].join()).not.toContain(KEY);

    saveAiSettings(SETTINGS);
    forgetAiSettings();
    expect(kept.size).toBe(0);
    expect(tab.setItem).not.toHaveBeenCalled();
  });
  it("say so when they can’t be kept", () => {
    vi.stubGlobal("localStorage", undefined);
    expect(saveAiSettings(SETTINGS)).toBe(false);
    expect(loadAiSettings()).toEqual(AI_DEFAULTS);
  });
});

describe("buildRequest", () => {
  it("sends the model, the messages and the tools", () => {
    const { url, init } = buildRequest(QUESTION);
    expect(url).toBe("https://ai.example/v1/chat/completions");
    expect(init.method).toBe("POST");
    expect(JSON.parse(init.body as string)).toEqual({ model: "some-model", messages: QUESTION.messages, tools: JSON.parse(JSON.stringify(TOOLS)), stream: true });
  });
  it("has the key in one header, and nowhere else", () => {
    const { url, init } = buildRequest(QUESTION);
    const { authorization, ...headers } = init.headers as Record<string, string>;
    expect(authorization).toBe(`Bearer ${KEY}`);
    expect(url + JSON.stringify(headers) + (init.body as string)).not.toContain(KEY);
  });
  it("doesn't follow a redirect, or send cookies or where it came from", () => {
    expect(buildRequest(QUESTION).init).toMatchObject({ redirect: "error", credentials: "omit", referrerPolicy: "no-referrer" });
  });
  it("sends no Authorization header without a key", () => {
    expect(buildRequest({ ...QUESTION, settings: { ...SETTINGS, apiKey: "" } }).init.headers).toEqual({ "content-type": "application/json" });
  });
  it("tells Anthropic, and only Anthropic, that this is a web page", () => {
    const name = "anthropic-dangerous-direct-browser-access";
    expect(buildRequest({ ...QUESTION, settings: { ...SETTINGS, baseUrl: "https://api.anthropic.com/v1" } }).init.headers).toHaveProperty(name, "true");
    expect(buildRequest(QUESTION).init.headers).not.toHaveProperty(name);
  });
  it("doesn't start with settings that can't work", async () => {
    const mock = stubFetch(json({}));
    const error = await failed(ask({ ...QUESTION, settings: { ...SETTINGS, baseUrl: "http://ai.example/v1" } }, { signal: signal() }));
    expect(error.kind).toBe("settings");
    expect(mock).not.toHaveBeenCalled();
  });
});

describe("a reply", () => {
  const CALL = { id: "call_1", type: "function", function: { name: "run_decoder", arguments: '{"text":0,"decoder":"Base64","why":"Padding."}' } };

  it("is put together from a stream, wherever the pieces are cut", async () => {
    const whole =
      ": OPENROUTER PROCESSING\n\n" +
      chunk({ role: "assistant", content: "" }) +
      chunk({ reasoning_content: "It ends " }) +
      chunk({ reasoning_content: "with =." }) +
      chunk({ content: "Base64, é" }) +
      chunk({ content: "videmment." }) +
      chunk({ tool_calls: [{ index: 0, id: "call_1", type: "function", function: { name: "run_decoder", arguments: "" } }] }) +
      chunk({ tool_calls: [{ index: 0, function: { arguments: '{"text":0,"decoder":' } }] }) +
      chunk({ tool_calls: [{ index: 0, function: { arguments: '"Base64","why":"Padding."}' } }] }) +
      chunk({}, "tool_calls") +
      DONE;
    const bytes = new TextEncoder().encode(whole);
    const want: Reply = { role: "assistant", content: "Base64, évidemment.", reasoning_content: "It ends with =.", tool_calls: [CALL] as Reply["tool_calls"] };
    for (const size of [1, 7, 64, bytes.length]) {
      const body = new ReadableStream({
        start(c) {
          for (let i = 0; i < bytes.length; i += size) c.enqueue(bytes.slice(i, i + size));
          c.close();
        },
      });
      stubFetch(new Response(body, { headers: { "content-type": "text/event-stream" } }));
      const heard = { thinking: "", text: "" };
      expect(await ask(QUESTION, { signal: signal(), onPart: (kind, more) => (heard[kind] += more) }), `${size} bytes at a time`).toEqual(want);
      expect(heard).toEqual({ thinking: "It ends with =.", text: "Base64, évidemment." });
    }
  });
  it("can have line ends of any kind, and no [DONE]", async () => {
    stubFetch(stream((chunk({ content: "a" }) + chunk({ content: "b" }, "stop")).replaceAll("\n", "\r\n")));
    expect((await ask(QUESTION, { signal: signal() })).content).toBe("ab");
  });
  it("can come all at once from a server that doesn't stream", async () => {
    stubFetch(json({ choices: [{ message: { role: "assistant", content: null, tool_calls: [CALL] }, finish_reason: "tool_calls" }] }));
    expect(await ask(QUESTION, { signal: signal() })).toEqual({ role: "assistant", content: null, tool_calls: [CALL] });
  });
  it("can ask for several things at once, numbered or not", async () => {
    const call = (id: string, name: string, index?: number) => ({ index, id, type: "function", function: { name, arguments: "{}" } });
    const names = async (...deltas: unknown[]) => {
      stubFetch(stream(...deltas.map((d) => chunk({ tool_calls: [d] })), DONE));
      return (await ask(QUESTION, { signal: signal() })).tool_calls?.map((c) => [c.id, c.function.name, c.function.arguments]);
    };
    const want = [["a", "x", "{}"], ["b", "y", "{}"]];
    expect(await names(call("a", "x", 0), call("b", "y", 1))).toEqual(want);
    // Every call numbered 0, or not numbered
    expect(await names(call("a", "x", 0), call("b", "y", 0))).toEqual(want);
    expect(await names(call("a", "x"), call("b", "y"))).toEqual(want);
    // The id and the name repeated with every piece
    expect(await names({ index: 0, id: "a", function: { name: "x", arguments: "{" } }, { index: 0, id: "a", function: { name: "x", arguments: "}" } })).toEqual([["a", "x", "{}"]]);
    // Pieces of two calls, mixed
    expect(await names({ index: 0, id: "a", function: { name: "x", arguments: "[" } }, { index: 1, id: "b", function: { name: "y", arguments: "{" } }, { index: 0, function: { arguments: "]" } }, { index: 1, function: { arguments: "}" } })).toEqual([["a", "x", "[]"], ["b", "y", "{}"]]);
  });
  it("gets ids where the server gives none, and arguments as text where it gives an object", async () => {
    stubFetch(json({ choices: [{ message: { tool_calls: [{ function: { name: "x", arguments: { text: 0 } } }] } }] }));
    expect((await ask(QUESTION, { signal: signal() })).tool_calls).toEqual([{ id: "call_0", type: "function", function: { name: "x", arguments: '{"text":0}' } }]);
  });
  it("keeps what a server wants back: Gemini's signatures, OpenRouter's reasoning", async () => {
    const extra = { google: { thought_signature: "c2ln" } };
    stubFetch(
      stream(
        chunk({ reasoning: "One ", reasoning_details: [{ type: "reasoning.text", index: 0, text: "One " }] }),
        chunk({ reasoning: "two.", reasoning_details: [{ type: "reasoning.text", index: 0, text: "two.", signature: "s" }] }),
        chunk({ tool_calls: [{ index: 0, id: "a", extra_content: extra, function: { name: "x", arguments: "{}" } }] }),
        DONE,
      ),
    );
    expect(await ask(QUESTION, { signal: signal() })).toEqual({
      role: "assistant",
      content: null,
      reasoning: "One two.",
      reasoning_details: [{ type: "reasoning.text", index: 0, text: "One two.", signature: "s" }],
      tool_calls: [{ id: "a", type: "function", extra_content: extra, function: { name: "x", arguments: "{}" } }],
    });
  });
  it("counts its tokens, where the server does, before the end or after it", async () => {
    const usage = { prompt_tokens: 1200, completion_tokens: 34, total_tokens: 1234 };
    const count = async (response: Response) => {
      stubFetch(response);
      const seen: unknown[] = [];
      expect((await ask(QUESTION, { signal: signal(), onUsage: (u) => seen.push(u) })).content).toBe("hi");
      return seen;
    };
    const want = [{ input: 1200, output: 34 }];
    expect(await count(json({ choices: [{ message: { content: "hi" }, finish_reason: "stop" }], usage }))).toEqual(want);
    expect(await count(stream(chunk({ content: "hi" }, "stop"), `data: ${JSON.stringify({ choices: [], usage })}\n\n`, DONE))).toEqual(want);
    expect(await count(stream(chunk({ content: "hi" }, "stop"), DONE))).toEqual([]);
  });
  it("doesn’t wait for a server that says nothing more and doesn’t hang up", async () => {
    vi.useFakeTimers();
    stubFetch(new Response(new ReadableStream({ start: (c) => c.enqueue(new TextEncoder().encode(chunk({ content: "hi" }, "stop"))) }), { headers: { "content-type": "text/event-stream" } }));
    const asked = ask(QUESTION, { signal: signal() });
    await vi.advanceTimersByTimeAsync(1_100);
    expect((await asked).content).toBe("hi");
  });
  it("is cut off when a model goes on and on", async () => {
    let cancelled = false;
    let sent = 0;
    const body = new ReadableStream({
      pull(c) {
        sent++;
        c.enqueue(new TextEncoder().encode(chunk({ content: "la ".repeat(5000) })));
      },
      cancel() {
        cancelled = true;
      },
    });
    stubFetch(new Response(body, { headers: { "content-type": "text/event-stream" } }));
    await ask(QUESTION, { signal: signal() });
    expect(cancelled).toBe(true);
    expect(sent).toBeLessThan(30);
  });
});

describe("what goes wrong", () => {
  // Real answers, of December 2026, to a wrong key and the like
  it.each([
    ["OpenAI", 401, { error: { message: `Incorrect API key provided: ${KEY.slice(0, 8)}***cdef.`, type: "invalid_request_error", code: "invalid_api_key" } }, "key"],
    ["OpenRouter", 401, { error: { message: "Missing Authentication header", code: 401 } }, "key"],
    ["Mistral", 401, { detail: "Invalid API Key" }, "key"],
    ["Gemini", 400, [{ error: { code: 400, message: "Please pass a valid API key", status: "INVALID_ARGUMENT" } }], "key"],
    ["xAI", 400, { code: "invalid-argument", error: "Incorrect API key provided. You can obtain an API key from https://console.x.ai." }, "key"],
    ["a forbidden model", 403, { error: { message: "Project has no access to it" } }, "key"],
    ["no credit at OpenRouter", 402, { error: { message: "Insufficient credits", code: 402 } }, "credit"],
    ["no credit at OpenAI", 429, { error: { message: "You exceeded your current quota", type: "insufficient_quota", code: "insufficient_quota" } }, "credit"],
    ["a rate limit", 429, { error: { message: "Rate limit reached", code: "rate_limit_exceeded" } }, "rate_limited"],
    ["an unknown model", 404, { error: { message: "The model `x` does not exist", code: "model_not_found" } }, "not_found"],
    ["Ollama without tools", 400, { error: { message: "registry.ollama.ai/library/gemma:2b does not support tools", type: "api_error" } }, "no_tools"],
    ["OpenRouter without tools", 404, { error: { message: "No endpoints found that support tool use.", code: 404 } }, "no_tools"],
    ["too much to read", 400, { error: { message: "This model's maximum context length is 8192 tokens", code: "context_length_exceeded" } }, "too_long"],
    ["something else", 422, { detail: [{ msg: "field required" }] }, "rejected"],
    ["a broken server", 503, "<html>Bad gateway</html>", "server"],
  ])("%s", async (_name, status, body, kind) => {
    stubFetch(json(body, status));
    const error = await failed(ask(QUESTION, { signal: signal() }));
    expect(error.kind).toBe(kind);
    expect(error.message).toMatch(/ai\.example|some-model/);
  });
  it("never repeats the key, whole or in part", async () => {
    stubFetch(json({ error: { message: `Incorrect API key provided: ${KEY.slice(0, 8)}***cdef. Find it at https://ai.example.` } }, 401), json({ error: { message: `Bad request by ${KEY}, sorry` } }, 422));
    expect((await failed(ask(QUESTION, { signal: signal() }))).detail).toBe("Incorrect API key provided: … Find it at https://ai.example.");
    const error = await failed(ask(QUESTION, { signal: signal() }));
    expect(error.detail).toBe("Bad request by …, sorry");
    expect(JSON.stringify([error, error.message, error.stack])).not.toContain(KEY);
  });
  it("says a key is needed when there is none", async () => {
    stubFetch(json({}, 401));
    expect((await failed(ask({ ...QUESTION, settings: { ...SETTINGS, apiKey: "" } }, { signal: signal() }))).message).toBe("ai.example needs an API key.");
  });
  it("finds an error in the middle of a stream", async () => {
    stubFetch(stream(chunk({ content: "Hm" }), `data: ${JSON.stringify({ error: { code: 429, message: "Slow down" }, choices: [{ delta: {}, finish_reason: "error" }] })}\n\n`));
    expect(await failed(ask(QUESTION, { signal: signal() }))).toMatchObject({ kind: "rate_limited", detail: "Slow down" });
  });
  it("notices when a stream ends too soon", async () => {
    stubFetch(stream(chunk({ content: "Hm" })));
    expect((await failed(ask(QUESTION, { signal: signal() }))).kind).toBe("unreachable");
  });
  it("notices an address that isn't an API", async () => {
    stubFetch(new Response("<!doctype html><p>Welcome", { headers: { "content-type": "text/html" } }), json({ hello: "there" }), json([1]));
    for (let i = 0; i < 3; i++) expect((await failed(ask(QUESTION, { signal: signal() }))).kind).toBe("bad_reply");
  });
  it("explains a server that can't be reached, and what one on this computer needs", async () => {
    stubFetch(new TypeError("Failed to fetch"));
    const far = await failed(ask(QUESTION, { signal: signal() }));
    expect(far).toMatchObject({ kind: "unreachable", message: expect.not.stringMatching(/Ollama/) });
    const near = await failed(ask({ ...QUESTION, settings: { ...SETTINGS, baseUrl: "http://localhost:11434/v1" } }, { signal: signal() }));
    expect(near).toMatchObject({ kind: "unreachable", message: expect.stringMatching(/OLLAMA_ORIGINS/) });
  });
  it("gives up on a silent server, but not on a slow one", async () => {
    vi.useFakeTimers();
    const never: Fetch = (_url, init) => new Promise((_, reject) => init.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError"))));
    stubFetch(never);
    const silent = failed(ask(QUESTION, { signal: signal(), timeoutMs: 1000 }));
    await vi.advanceTimersByTimeAsync(1001);
    expect((await silent).kind).toBe("timeout");

    // A word every 0.9 seconds
    const words = ["one ", "two ", "three ", "four"];
    const body = new ReadableStream({
      async pull(c) {
        await new Promise((r) => setTimeout(r, 900));
        const word = words.shift();
        c.enqueue(new TextEncoder().encode(word ? chunk({ content: word }) : DONE));
      },
    });
    stubFetch(new Response(body, { headers: { "content-type": "text/event-stream" } }));
    const slow = ask(QUESTION, { signal: signal(), timeoutMs: 1000 });
    await vi.advanceTimersByTimeAsync(10_000);
    expect((await slow).content).toBe("one two three four");
  });
  it("stops at once when it's told to", async () => {
    const stop = new AbortController();
    stubFetch((_url, init) => new Promise((_, reject) => init.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")))));
    const asked = ask(QUESTION, { signal: stop.signal });
    stop.abort(new Error("stopped by hand"));
    await expect(asked).rejects.toThrow("stopped by hand");
  });
});

describe("asking again", () => {
  const good = () => json({ choices: [{ message: { content: "hi" }, finish_reason: "stop" }] });
  beforeEach(() => vi.useFakeTimers());

  it("waits as long as a busy server says, and tells", async () => {
    const mock = stubFetch(json({}, 429, { "retry-after": "7" }), good());
    const waits: Array<[number, string]> = [];
    const asked = askPatiently(QUESTION, { signal: signal(), known: false, onWait: (ms, e) => waits.push([ms, e.kind]) });
    await vi.advanceTimersByTimeAsync(6_900);
    expect(mock).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(200);
    expect((await asked).content).toBe("hi");
    expect(waits).toEqual([[7000, "rate_limited"]]);
  });
  it("waits longer each time when the server doesn't say, and not for ever", async () => {
    const mock = stubFetch(async () => json({}, 503));
    const waits: number[] = [];
    const asked = failed(askPatiently(QUESTION, { signal: signal(), known: false, onWait: (ms) => waits.push(ms) }));
    await vi.runAllTimersAsync();
    expect((await asked).kind).toBe("server");
    expect(waits).toEqual(RETRY_MS);
    expect(mock).toHaveBeenCalledTimes(RETRY_MS.length + 1);
  });
  it("doesn't wait any longer when it's told to go on", async () => {
    const mock = stubFetch(json({}, 503), good());
    const asked = askPatiently(QUESTION, { signal: signal(), known: false, onWait: (_ms, _error, now) => queueMicrotask(now) });
    await vi.advanceTimersByTimeAsync(10);
    expect((await asked).content).toBe("hi");
    await vi.runAllTimersAsync();
    expect(mock).toHaveBeenCalledTimes(2);
  });
  it("doesn't wait hours for a daily limit", async () => {
    const mock = stubFetch(json({}, 429, { "retry-after": "43200" }));
    expect((await failed(askPatiently(QUESTION, { signal: signal(), known: true }))).kind).toBe("rate_limited");
    expect(mock).toHaveBeenCalledTimes(1);
  });
  it("doesn't repeat what would fail again", async () => {
    for (const [status, body] of [[401, {}], [404, {}], [402, {}], [429, { error: { code: "insufficient_quota" } }]] as const) {
      const mock = stubFetch(json(body, status));
      await failed(askPatiently(QUESTION, { signal: signal(), known: true }));
      expect(mock, String(status)).toHaveBeenCalledTimes(1);
    }
  });
  it("tries a lost connection again only if it worked before", async () => {
    let mock = stubFetch(new TypeError("Failed to fetch"));
    expect((await failed(askPatiently(QUESTION, { signal: signal(), known: false }))).kind).toBe("unreachable");
    expect(mock).toHaveBeenCalledTimes(1);
    mock = stubFetch(new TypeError("Failed to fetch"), good());
    const asked = askPatiently(QUESTION, { signal: signal(), known: true });
    await vi.runAllTimersAsync();
    expect((await asked).content).toBe("hi");
    expect(mock).toHaveBeenCalledTimes(2);
  });
  it("stops while it waits", async () => {
    const stop = new AbortController();
    const mock = stubFetch(json({}, 503));
    const asked = askPatiently(QUESTION, { signal: stop.signal, known: true, onWait: () => queueMicrotask(() => stop.abort(new Error("stopped by hand"))) });
    await expect(asked).rejects.toThrow("stopped by hand");
    await vi.runAllTimersAsync();
    expect(mock).toHaveBeenCalledTimes(1);
  });
});

describe("the list of models", () => {
  it("has the ones that can call tools, or all where the service doesn’t say", async () => {
    const mock = stubFetch(json({ data: [{ id: "b/tools", supported_parameters: ["tools"] }, { id: "a/none", supported_parameters: ["top_p"] }, { id: "a/unknown" }, { name: "no id" }, null] }));
    expect(await listModels(SETTINGS, signal())).toEqual(["a/unknown", "b/tools"]);
    const [url, init] = mock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe("https://ai.example/v1/models");
    expect(init).toMatchObject({ headers: { authorization: `Bearer ${KEY}` }, redirect: "error", credentials: "omit", referrerPolicy: "no-referrer" });
    expect(init.body).toBeUndefined();
  });
  it("is empty if it can’t be had", async () => {
    stubFetch(json({ error: {} }, 401), new TypeError("Failed to fetch"), json([1]), new Response("<p>"));
    for (let i = 0; i < 4; i++) expect(await listModels(SETTINGS, signal())).toEqual([]);
    const mock = stubFetch(json({}));
    expect(await listModels({ ...SETTINGS, baseUrl: "x" }, signal())).toEqual([]);
    expect(mock).not.toHaveBeenCalled();
  });
});

describe("checking a connection", () => {
  it("hangs up at the first word", async () => {
    let hungUp = false;
    const mock = stubFetch((_url, init) => {
      init.signal?.addEventListener("abort", () => (hungUp = true));
      return Promise.resolve(stream(chunk({ content: "O" }), chunk({ content: "K" }), chunk({}, "stop"), DONE));
    });
    expect(await tryOut(SETTINGS, TOOLS, signal())).toBeGreaterThanOrEqual(0);
    expect(hungUp).toBe(true);
    expect(JSON.parse(mock.mock.calls[0]?.[1].body as string)).toMatchObject({ model: "some-model", tools: expect.arrayContaining([expect.anything()]) });
  });
  it("is content with a reply without words, and passes on what went wrong", async () => {
    stubFetch(stream(chunk({ tool_calls: [{ index: 0, id: "a", function: { name: "give_up", arguments: "{}" } }] }), chunk({}, "tool_calls"), DONE));
    expect(await tryOut(SETTINGS, TOOLS, signal())).toBeGreaterThanOrEqual(0);
    stubFetch(json({ error: { message: "No endpoints found that support tool use.", code: 404 } }, 404));
    expect((await failed(tryOut(SETTINGS, TOOLS, signal()))).kind).toBe("no_tools");
    const stop = new AbortController();
    stop.abort(new Error("changed"));
    await expect(tryOut(SETTINGS, TOOLS, stop.signal)).rejects.toThrow("changed");
  });
});
