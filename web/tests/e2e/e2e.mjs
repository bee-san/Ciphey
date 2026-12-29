#!/usr/bin/env node
// End-to-end test of the site in headless Chrome (puppeteer-core):
//
//   CHROME=/path/to/chrome node tests/e2e/e2e.mjs                 # serves dist/ locally
//   CHROME=... node tests/e2e/e2e.mjs --only axe,identify         # only checks that start so
//   CHROME=... node tests/e2e/e2e.mjs --url https://bee-san.github.io/Ciphey/
//
// Home: every example is identified or decoded; the tree grows while a search runs; a search
// can be stopped, and one with no plaintext ends with advice; a selected box says how it was
// made and can be decoded further; the answer's card opens everything known about it, to copy
// or share; the steps can be saved as an SVG; the history, the word lists and the themes are kept; the
// row under the box takes a part of the answer, as text or as a regular expression; Share makes a link with a preview, and the link that one leads
// to opens and runs its search; every button clicks like a key of a
// keyboard, unless that is switched off, and typing does if it's switched on.
// Before the languages besides English have loaded, and if they can't be, English is found, the page
// says what is missing, and what was searched is searched again once they're there.
// Identify: a few strings are identified and highlighted, and the filters and sorting work. Is it language?: a sentence
// is language, a keyboard mash isn't. The AI page and the chat: a scripted model steers the real decoders to
// a plaintext, the chat streams, keeps and edits its conversations, and what can go wrong with a service is explained. On every page: axe-core finds no WCAG 2.2 A/AA or
// best-practice violations, in every theme, at desktop and phone widths; keyboard focus is
// visible; nothing is requested from another origin, but for the word lists a test imports from
// GitHub and the service of the chat and the AI page (which this test answers itself); no CSP violations or
// console errors.
// Prints PASS/FAIL per check; exits 1 if any failed.
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import puppeteer from "puppeteer-core";
import { COMMON_LISTS } from "../../src/decode/common-lists.ts";
import { EXAMPLES } from "../../src/decode/examples.ts";
import { serve } from "../../scripts/serve.mjs";
// The policy, written out: a test that imported it from scripts/shell.ts would follow a
// weakened one. Only the home page, for word lists from GitHub, the chat and the AI page may fetch
// from another site
const RAW_GITHUB = "https://raw.githubusercontent.com";
const policy = (connect, media = "") =>
  `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; ${media}connect-src ${connect}; worker-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'`;
const CSP = {
  "": policy(`'self' ${RAW_GITHUB}`, "media-src 'self'; "),
  "identify/": policy("'self'"),
  "language/": policy("'self'"),
  // These ask the service the reader names, or a model on this device
  "chat/": policy("'self' https: http://localhost:* http://127.0.0.1:*"),
  "ai/": policy("'self' https: http://localhost:* http://127.0.0.1:*"),
  "privacy.html": policy("'self'"),
};

// A shared link, written out too: the server that makes its preview reads just this
const base64url = (text) => Buffer.from(text).toString("base64url");
const previewUrl = (text, plain) => `https://ciphey.characterdictionary.tokyo/s?i=${base64url(text)}${plain ? `&p=${base64url(plain)}` : ""}`;

const require = createRequire(import.meta.url);
const AXE = readFileSync(require.resolve("axe-core/axe.min.js"), "utf8");
const AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"];

const args = process.argv.slice(2);
const urlArg = args.includes("--url") ? args[args.indexOf("--url") + 1] : null;
if (urlArg !== null) {
  // The test fetches this URL: only the live site or a local server
  const live = urlArg.startsWith("https://bee-san.github.io/");
  const local = urlArg.startsWith("http://127.0.0.1:") || urlArg.startsWith("http://localhost:");
  if (!live && !local) {
    console.error(`e2e: --url must be https://bee-san.github.io/... or http://127.0.0.1:<port>/..., got ${urlArg}`);
    process.exit(2);
  }
}
const only = args.includes("--only") ? args[args.indexOf("--only") + 1].split(",") : null;
const chrome = process.env.CHROME;
if (!chrome) {
  console.error("e2e: set CHROME to a Chrome or Chromium binary");
  process.exit(2);
}

let server = null;
let base = urlArg;
if (!base) {
  // The base path the site was built for (vite.config.ts reads the same variable)
  const path = process.env.BASE_PATH ?? "/Ciphey/";
  server = await serve({ port: 0, root: new URL("../../dist", import.meta.url).pathname, base: path });
  base = `http://127.0.0.1:${server.address().port}${path}`;
}
if (!base.endsWith("/")) base += "/";
const origin = new URL(base).origin;

const browser = await puppeteer.launch({
  executablePath: chrome,
  headless: true,
  args: ["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"],
});

const results = [];
const problems = { foreign: new Set(), console: [], csp: [] };
let failed = 0;

function report(name, ok, detail = "") {
  results.push({ name, ok, detail });
  if (!ok) failed++;
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${detail ? ` (${detail})` : ""}`);
}

async function check(name, fn) {
  if (only && !only.some((o) => name.startsWith(o))) return;
  const t0 = Date.now();
  try {
    const detail = await fn();
    report(name, true, [detail, `${Date.now() - t0} ms`].filter(Boolean).join(", "));
  } catch (error) {
    report(name, false, String(error?.message ?? error).split("\n")[0]);
  }
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

/**
 * Runs in the page, before its scripts: writes down each sound it plays in `__heard` (which of the
 * recording's seven keys, whether it goes down or comes up, and how fast), its AudioContexts in
 * `__audio`, and in `__decoded` how many recordings are ready. `__peak()` is the loudest sample that
 * went to the speakers in the last 0.7 seconds.
 */
function listen() {
  window.__heard = [];
  window.__audio = [];
  const start = AudioBufferSourceNode.prototype.start;
  AudioBufferSourceNode.prototype.start = function (when, offset, duration) {
    const slot = Math.round(offset / 0.14);
    window.__heard.push({ key: slot % 7, up: slot >= 7, rate: this.playbackRate.value });
    return start.call(this, when, offset, duration);
  };
  window.AudioContext = class extends AudioContext {
    constructor(...rest) {
      super(...rest);
      window.__audio.push(this);
    }
  };
  const decode = BaseAudioContext.prototype.decodeAudioData;
  BaseAudioContext.prototype.decodeAudioData = async function (data) {
    const decoded = await decode.call(this, data);
    window.__decoded = (window.__decoded ?? 0) + 1;
    return decoded;
  };
  const connect = AudioNode.prototype.connect;
  AudioNode.prototype.connect = function (to, ...rest) {
    if (to instanceof AudioDestinationNode) {
      const tap = new AnalyserNode(to.context, { fftSize: 32768 });
      connect.call(this, tap);
      window.__peak = () => {
        const samples = new Float32Array(tap.fftSize);
        tap.getFloatTimeDomainData(samples);
        return samples.reduce((m, x) => Math.max(m, Math.abs(x)), 0);
      };
    }
    return connect.call(this, to, ...rest);
  };
}

/**
 * A fresh page (own cache and storage), recording requests, console errors and CSP violations.
 * `github` answers the page's requests to GitHub: raw URLs and what to respond, or a function
 * of the request that returns it. A request to any other URL there counts as one that left the
 * site. The AI page's requests to its service are answered the same way.
 * `theme` is the device's, and `saved` one picked in the settings before. `stored` is what else
 * localStorage has. `budget` replaces the memory budget, in MiB, that the page gives its searches;
 * `window.__budgets` has the page's own. With `audio`, what is played is written down (see listen());
 * `without` names something this browser doesn't have. `languages` gets the request for the file of
 * languages, to answer it. With `quiet`, what the console says about a failed download is expected.
 */
async function open(path, { width = 1280, height = 900, theme = "light", saved, stored, reducedMotion = false, deviceMemory, budget, userAgent, on = browser, github, audio, without, languages, quiet = false } = {}) {
  const context = await on.createBrowserContext();
  const page = await context.newPage();
  if (userAgent) await page.setUserAgent(userAgent);
  // The page reads navigator.deviceMemory to size a search's memory budget
  if (deviceMemory !== undefined) {
    await page.evaluateOnNewDocument((m) => Object.defineProperty(Navigator.prototype, "deviceMemory", { get: () => m ?? undefined }), deviceMemory);
  }
  if (budget !== undefined) {
    await page.evaluateOnNewDocument((mib) => {
      window.__budgets = [];
      const post = Worker.prototype.postMessage;
      Worker.prototype.postMessage = function (message, ...rest) {
        if (!message?.memoryLimit) return post.call(this, message, ...rest);
        window.__budgets.push(message.memoryLimit / 2 ** 20);
        return post.call(this, { ...message, memoryLimit: mib * 2 ** 20 }, ...rest);
      };
    }, budget);
  }
  if (audio) await page.evaluateOnNewDocument(listen);
  if (without) await page.evaluateOnNewDocument((name) => delete window[name], without);
  if (saved) await page.evaluateOnNewDocument((t) => localStorage.setItem("ciphey-theme", t), saved);
  if (stored) await page.evaluateOnNewDocument((s) => Object.entries(s).forEach(([k, v]) => localStorage.setItem(k, JSON.stringify(v))), stored);
  await page.setViewport({ width, height, deviceScaleFactor: 1 });
  await page.emulateMediaFeatures([
    { name: "prefers-color-scheme", value: theme },
    { name: "prefers-reduced-motion", value: reducedMotion ? "reduce" : "no-preference" },
  ]);
  page.on("request", (r) => {
    const u = r.url();
    if (!u.startsWith("data:") && !u.startsWith("blob:") && new URL(u).origin !== origin && !(github && u in github)) problems.foreign.add(u);
  });
  if (github || languages) {
    await page.setRequestInterception(true);
    page.on("request", async (r) => {
      if (languages && r.url().endsWith(".bin")) return languages(r);
      const reply = github?.[r.url()];
      if (reply === undefined) return r.continue();
      const headers = { "access-control-allow-origin": "*", "access-control-allow-headers": "authorization,content-type" };
      // The browser asks first whether it may send the headers
      if (r.method() === "OPTIONS") return r.respond({ status: 204, headers });
      const { status = 200, body = "", type = "text/plain; charset=utf-8", fail = false, silent = false } = typeof reply === "function" ? await reply(r) : reply;
      if (silent) return;
      if (fail) return r.abort("failed");
      return r.respond({ status, contentType: type, headers, body }).catch(() => {});
    });
  }
  // WebSockets aren't requests to puppeteer: watch for them in the page and in every worker
  const watchSockets = async (session) => {
    await session.send("Network.enable").catch(() => {});
    session.on("Network.webSocketCreated", (e) => problems.foreign.add(`WebSocket ${e.url}`));
  };
  await watchSockets(await page.createCDPSession());
  page.on("workercreated", (worker) => void watchSockets(worker.client));
  page.on("console", (m) => {
    if (m.type() === "error" && !quiet) problems.console.push(`${path}: ${m.text()}`);
  });
  page.on("pageerror", (e) => problems.console.push(`${path}: ${e.message}`));
  await page.evaluateOnNewDocument(() => {
    window.__csp = [];
    document.addEventListener("securitypolicyviolation", (e) => window.__csp.push(`${e.violatedDirective} ${e.blockedURI}`));
  });
  page.closeAll = async () => {
    const csp = await page.evaluate(() => window.__csp).catch(() => []);
    problems.csp.push(...csp.map((c) => `${path}: ${c}`));
    await context.close();
  };
  await page.goto(base + path, { waitUntil: "load" });
  return page;
}

/** A page's HTML as the server sent it, before any script ran. */
async function sourceHtml(path) {
  const context = await browser.createBrowserContext();
  const page = await context.newPage();
  try {
    const response = await page.goto(base + path, { waitUntil: "load" });
    assert(response, `no response for ${path || "home"}`);
    return await response.text();
  } finally {
    await context.close();
  }
}

/**
 * Waits for the page's engine, which every page marks as ready, and where that is Ciphey, for the
 * languages besides English, which load after it.
 */
async function engineReady(page, timeout = 60_000) {
  await page.waitForFunction(
    () => {
      const has = (mark) => performance.getEntriesByName(mark).length > 0;
      return has("ciphey-ready") && (/\/(identify|language)\/$/.test(location.pathname) || has("ciphey-languages"));
    },
    { timeout },
  );
}

async function setValue(page, selector, value) {
  await page.$eval(
    selector,
    (el, v) => {
      el.value = v;
      el.dispatchEvent(new Event("input", { bubbles: true }));
    },
    value,
  );
}

const text = (page, selector) => page.$eval(selector, (el) => el.textContent.trim());
const texts = (page, selector) => page.$$eval(selector, (els) => els.map((el) => el.textContent.trim()));

/** Fills in the row under the box: with plain text, or with a regular expression. */
async function setCrib(page, value, isRegex = false) {
  await page.$eval("#crib-regex", (el, on) => el.checked !== on && el.click(), isRegex);
  await setValue(page, "#crib", value);
}

/** Fills in the box, and the row if there is a regular expression for it, and presses Identify. */
async function submit(page, value, crib) {
  await page.click("#new");
  await setValue(page, "#input", value);
  if (crib) await setCrib(page, crib, true);
  await page.click("#identify");
}

/** What the page says once its search has ended. */
async function decodeResult(page, timeout = 40_000) {
  await page.waitForFunction(
    () => {
      const view = document.getElementById("view-result");
      return view && !view.hidden && document.getElementById("progress").hidden && document.getElementById("answer").childElementCount > 0;
    },
    { timeout },
  );
  // The tree is drawn at the next frame
  await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
  return page.evaluate(() => ({
    plaintext: document.querySelector("#answer .answer__text")?.textContent ?? null,
    title: document.querySelector("#answer .answer__title, #answer .notice__title")?.textContent ?? null,
    path: [...document.querySelectorAll("#graph .box--path .box__name")].map((el) => el.textContent).join(" > "),
  }));
}

/** Waits for the details dialog to have everything. */
const detailsReady = (page) => page.waitForSelector('#details[open] .details__body[aria-busy="false"]', { timeout: 30_000 });

/** Changes settings through the Settings view, and goes back to the box. */
async function settings(page, { timeout, every, keep }) {
  await page.click("#open-settings");
  const set = async (selector, value) => {
    await setValue(page, selector, value);
    await page.$eval(selector, (el) => el.dispatchEvent(new Event("change", { bubbles: true })));
  };
  const tick = (selector, on) => page.$eval(selector, (el, v) => el.checked !== v && el.click(), on);
  if (timeout !== undefined) await set("#timeout", String(timeout));
  if (every !== undefined) await tick("#top-results", every);
  if (keep !== undefined) await tick("#keep-history", keep);
  await page.click("#new");
}

/** Whether a new Ciphey worker starts within `ms`. */
async function restartsWithin(page, ms) {
  let started = false;
  const seen = (w) => {
    if (w.url().includes("decode.worker")) started = true;
  };
  page.on("workercreated", seen);
  await new Promise((r) => setTimeout(r, ms));
  page.off("workercreated", seen);
  return started;
}

/** Waits until the search says it has tried a text. */
const tried = (page, timeout = 30_000) => page.waitForFunction(() => / tried/.test(document.getElementById("progress-text").textContent), { timeout });

async function axe(page, label) {
  await page.evaluate(AXE);
  // Contrast is that of what has arrived, not of what is still fading in
  await page.evaluate(() => Promise.all(document.getAnimations().filter((a) => a.effect?.getComputedTiming().endTime !== Infinity).map((a) => a.finished.catch(() => {}))));
  const found = await page.evaluate(async (tags) => {
    const r = await window.axe.run(document, { runOnly: { type: "tag", values: tags }, resultTypes: ["violations"] });
    return r.violations.map((v) => `${v.id} [${v.impact}] ${v.nodes.map((n) => n.target.join(" ")).slice(0, 4).join(" | ")}`);
  }, AXE_TAGS);
  assert(found.length === 0, `${label}: ${found.join("; ")}`);
  return found.length;
}

/** How far the page scrolls sideways, and the elements that stick out (for the message). */
async function sideways(page) {
  return page.evaluate(() => {
    const w = window.innerWidth;
    const overflow = document.documentElement.scrollWidth - w;
    const out = [...document.querySelectorAll("body *")]
      .filter((el) => el.getBoundingClientRect().right > w + 0.5)
      // Only the outermost: an element whose parent sticks out is covered by its parent
      .filter((el) => !(el.parentElement && el.parentElement.getBoundingClientRect().right > w + 0.5))
      .slice(0, 4)
      .map((el) => `${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ""}${el.classList.length ? `.${[...el.classList].join(".")}` : ""}`);
    return { overflow, out: out.join(", ") };
  });
}

let axeRuns = 0;
async function axeEverywhere(name, path, prepare) {
  for (const theme of ["light", "dark"]) {
    for (const [width, height] of [
      [1280, 900],
      [390, 844],
    ]) {
      await check(`axe ${name} ${theme} ${width}px`, async () => {
        const page = await open(path, { theme, width, height });
        try {
          await prepare(page);
          await axe(page, `${name} ${theme} ${width}`);
          axeRuns++;
          const { overflow, out } = await sideways(page);
          assert(overflow <= 0, `the page scrolls sideways by ${overflow} px (${out})`);
          return "0 violations";
        } finally {
          await page.closeAll();
        }
      });
    }
  }
}

// --- Home -----------------------------------------------------------------------------------

const b64 = (t) => Buffer.from(t).toString("base64");
const HARD = "SGVsbG8gZnJvbSB0aGUgb3RoZXIgc2lkZSBvZiB0aGUgd29ybGQ=XqZ7";
const NEVER = "^ZZZZ-no-such-plaintext$";
/** Base64 of a sentence without a flag. */
const SENTENCE = b64("Meet me at the old bridge at nine");
/** 65,536 characters: one step on them takes seconds. */
const LONG = "aGVsbG8gdGhlcmUgZ2VuZXJhbA".repeat(2521).slice(0, 65536);

const decode = await open("");
await check("home: Ciphey loads, and a first visit gets the introduction", async () => {
  await engineReady(decode);
  const first = await decode.evaluate(() => [document.querySelector("#new-title").innerText, document.getElementById("history-find").hidden]);
  assert(first[0] === "Identify Any Text" && first[1], `got ${first}`);
  return first[0];
});

// The sidebar holds what leads somewhere, in one group, and only the box has a main button
for (const [width, height, saved] of [[390, 844], [320, 700], [1280, 900], [390, 844, "tron-legacy"], [390, 844, "barbie"]]) {
  await check(`home: the controls at ${width} px${saved ? `, ${saved}` : ""}`, async () => {
    const page = await open("", { width, height, saved });
    try {
      const look = () =>
        page.evaluate(() => {
          const seen = [...document.querySelectorAll("a, button, summary, textarea, input")].filter((el) => el.checkVisibility() && !el.matches(".skip-link"));
          const name = (el) => el.innerText.trim() || el.id || el.className;
          const at = (el) => el.getBoundingClientRect();
          const nav = [...document.querySelectorAll(".sidebar__logo, .sidebar__item")].filter((el) => el.checkVisibility()).map(at);
          return {
            // A link in a sentence is as tall as its line, and a checkbox is pressed on its label too
            short: seen.filter((el) => getComputedStyle(el).display !== "inline" && at(el.closest("label") ?? el).height < 44).map((el) => `${name(el)} ${at(el).height}`),
            gap: Math.max(...nav.slice(1).map((r, i) => r.top - nav[i].bottom)),
            main: seen.filter((el) => el.matches(".button--primary")).map(name).join(),
            current: [...document.querySelectorAll('.sidebar__item[aria-current="page"]')].map(name).join(),
          };
        });
      const first = await look();
      if (width <= 760) assert(first.short.length === 0, `less than 44 px tall: ${first.short.join(", ")}`);
      assert(first.gap <= 100, `a gap of ${first.gap} px in the sidebar`);
      assert(first.main === "Identify", `main buttons: ${first.main}`);
      assert(first.current === "New Scan", `current: ${first.current}`);
      const { overflow, out } = await sideways(page);
      assert(overflow <= 0, `the page scrolls sideways by ${overflow} px (${out})`);
      await page.click("#open-settings");
      assert((await look()).current === "Settings", "Settings isn't marked");
      await page.click("#new");
      assert((await look()).current === "New Scan", "New Scan isn't marked again");
      return width <= 760 ? "" : `gap ${Math.round(first.gap)} px`;
    } finally {
      await page.closeAll();
    }
  });
}

for (const example of EXAMPLES) {
  await check(`home example: ${example.label}`, async () => {
    await decode.click("#new");
    // An example runs as soon as it is pressed
    await decode.click(`#examples [data-example="${example.id}"]`);
    const want = example.plaintext ?? example.input;
    // pyWhat and Ciphey answer on their own time: wait for the answer both lead to
    await decode.waitForFunction(
      (t, label) => {
        const at = document.querySelector("#answer .answer__text")?.textContent;
        // A token's contents get a line for each value
        const same = at === t || (at?.startsWith("{") && at.replace(/\s/g, "") === t);
        return document.getElementById("progress").hidden && same && (!label || document.querySelector(".answer__title").textContent.includes(label));
      },
      { timeout: 40_000 },
      want,
      example.identity ?? null,
    ).catch(async () => assert(false, JSON.stringify(await decodeResult(decode, 5000))));
    const r = await decodeResult(decode);
    const boxes = await decode.$$eval("#graph .box--answer", (els) => els.length);
    if (example.plaintext) assert(boxes === 1, `${boxes} boxes marked as plaintext`);
    return `${r.title}; ${r.path}`;
  });
}

await check("home: the path shows each layer’s output, in one straight row", async () => {
  const example = EXAMPLES.find((e) => e.id === "base64x3");
  await submit(decode, example.input);
  await decodeResult(decode);
  const layers = await decode.$$eval("#graph .box--path", (els) =>
    els.map((el) => ({ text: el.querySelector(".box__text").textContent, left: parseFloat(el.style.left), top: el.style.top })).sort((a, b) => a.left - b.left),
  );
  const want = [example.input, b64(b64(example.plaintext)), b64(example.plaintext), example.plaintext];
  assert(layers.length === 4, `${layers.length} layers`);
  layers.forEach((l, i) => assert(want[i].startsWith(l.text.replace(/…$/, "")), `layer ${i}: ${l.text}`));
  assert(new Set(layers.map((l) => l.top)).size === 1, "the path isn’t one row");
  return `${layers.length} layers`;
});

await check("home: a selected box says how it was made, and its × closes the panel", async () => {
  assert(await decode.$eval("#panel", (el) => el.hidden), "the panel is open before a box is selected");
  await decode.click("#graph .box--answer");
  await decode.waitForFunction(() => /can’t read this text/.test(document.getElementById("panel").textContent), { timeout: 30_000 });
  const said = await decode.$eval("#panel", (el) => el.innerText);
  const plaintext = EXAMPLES.find((e) => e.id === "base64x3").plaintext;
  for (const part of ["Base64", "Step 3", b64(plaintext), plaintext, "Every 4 Base64 characters hold 3 bytes of text", "Q2lw", "Cip", "Not a hash"]) {
    assert(said.includes(part), `the panel doesn’t say ${part}`);
  }
  await decode.click('#panel button[aria-label="Close"]');
  const after = await decode.evaluate(() => [document.getElementById("panel").hidden, document.activeElement.classList.contains("box--answer")]);
  assert(after[0] && after[1], `closed, focus back on the box: ${after}`);
  return "explained, closed";
});

await check("home: the answer’s card opens everything known about it, to copy and share", async () => {
  const page = await open("");
  try {
    await page.browserContext().overridePermissions(origin, ["clipboard-read", "clipboard-sanitized-write"]);
    await page.bringToFront();
    await engineReady(page);
    const { input, plaintext } = EXAMPLES.find((e) => e.id === "morse");
    await submit(page, input);
    await decodeResult(page);
    const steps = () => page.$eval("#graph", (el) => JSON.stringify([el.getBoundingClientRect(), el.scrollLeft, el.scrollTop, window.scrollY]));
    const state = () => page.evaluate(() => [document.getElementById("details").open, document.activeElement.id, document.querySelectorAll('#graph .box[aria-pressed="true"]').length].join());
    const before = await steps();

    await page.click("#answer .answer__title");
    await detailsReady(page);
    assert((await steps()) === before, "the steps moved");
    assert((await page.$eval('#graph .box[aria-pressed="true"]', (el) => el.textContent)).includes("Morse Code"), "the answer’s box isn’t the selected one");
    const said = await page.$eval("#details", (el) => el.innerText);
    const want = ["Details: Morse Code", "Step 1. Decoded: English words", "Answer", plaintext, "How It Was Made", "Each group of dots and dashes is one letter", "-.-. → C", input, "What It Is", "No known format.", "Hash", "Not a hash.", "Steps", "Other texts tried at this step:", "Search", "Sensitivity:", "Time limit:", "Must contain:", "Word lists:", "Rarity range of formats:", "Raw Data"];
    for (const part of want) assert(said.includes(part), `the details don’t say ${part}`);

    // A copy, once its button says so
    const copied = async (label) => {
      const [button] = await page.$$(`xpath/.//dialog[@id='details']//button[normalize-space()='${label}']`);
      await button.click();
      await page.waitForFunction((el) => el.textContent === "Copied", { timeout: 5_000 }, button);
      await page.waitForFunction(() => /copied/.test(document.querySelector("#details [role=status]").textContent), { timeout: 5_000 });
      return page.evaluate(() => navigator.clipboard.readText());
    };
    const md = await copied("Copy Details");
    assert(md.startsWith("# Ciphey web result\n"), `Markdown starts ${md.slice(0, 40)}`);
    const labels = await texts(page, "#details dt");
    for (const part of ["```text\n" + input + "\n```", "```text\n" + plaintext + "\n```", ...labels.map((l) => `**${l}**`)]) assert(md.includes(part), `the Markdown has no ${part}`);
    const json = await copied("Copy JSON");
    const data = JSON.parse(json);
    assert(json === (await text(page, "#details pre")) && data.input === input && data.answer.value === plaintext && data.search.sensitivity === "medium", "the JSON isn’t the raw data");
    assert((await copied("Copy Text")) === plaintext, "Copy Text copied something else");

    // Sharing opens over it, and Escape closes one at a time
    await page.evaluate(() => [...document.querySelectorAll("#details button")].find((b) => b.textContent === "Share…").click());
    const url = await page.$eval("#share-url", (el) => el.value);
    assert(url === previewUrl(input, plaintext), `link ${url}`);
    await page.click("#share-copy");
    await page.waitForSelector("#details > #toast", { timeout: 5_000 });
    assert((await page.evaluate(() => navigator.clipboard.readText())) === url, "the link wasn’t copied");
    await page.keyboard.press("Escape");
    await page.waitForFunction(() => document.activeElement.id === "details-open", { timeout: 5_000 });
    assert((await state()) === "false,details-open,0" && (await steps()) === before, `after Escape: ${await state()}`);

    // The keyboard does the same, and the card shows where the focus is
    const ring = await page.$eval(".answer__card", (el) => [getComputedStyle(el).outlineStyle, parseFloat(getComputedStyle(el).outlineWidth)]);
    assert(ring[0] === "solid" && ring[1] >= 2, `the card’s focus ring: ${ring}`);
    await page.keyboard.press("Enter");
    await detailsReady(page);
    await page.click('#details button[aria-label="Close"]');
    await page.waitForFunction(() => document.activeElement.id === "details-open", { timeout: 5_000 });

    // A drag selects some of the text instead
    const { x, y, height } = await (await page.$("#plaintext")).boundingBox();
    await page.mouse.move(x + 2, y + height / 2);
    await page.mouse.down();
    await page.mouse.move(x + 60, y + height / 2, { steps: 4 });
    await page.mouse.up();
    const dragged = await page.evaluate(() => [String(getSelection()), document.getElementById("details").open]);
    assert(dragged[0] !== "" && plaintext.startsWith(dragged[0]) && !dragged[1], `after a drag: ${dragged}`);
    return `${labels.length} fields, ${md.length} characters of Markdown, ${json.length} of JSON`;
  } finally {
    await page.closeAll();
  }
});

/** Opens an SVG file by itself, as from a folder: what it says, box by box, and its size. */
async function openSvg(file) {
  const context = await browser.createBrowserContext();
  try {
    const page = await context.newPage();
    const asked = [];
    page.on("request", (r) => asked.push(r.url()));
    await page.goto(pathToFileURL(file).href, { waitUntil: "load" });
    const svg = await page.evaluate(() => ({
      root: document.documentElement.nodeName,
      error: document.querySelector("parsererror")?.textContent ?? null,
      about: document.querySelector("svg > desc")?.textContent,
      boxes: [...document.querySelectorAll("svg > g")].map((g) => ({ name: g.querySelector("text").textContent, tooltip: g.querySelector("title").textContent, all: g.textContent })),
      width: document.documentElement.getBoundingClientRect().width,
    }));
    assert(svg.root === "svg" && svg.error === null && svg.width > 300, `not a picture: ${JSON.stringify(svg).slice(0, 200)}`);
    assert(asked.length === 1, `the file asked for ${asked}`);
    return svg;
  } finally {
    await context.close();
  }
}

await check("home: the steps can be kept as an SVG, which opens by itself and has the answer", async () => {
  const page = await open("");
  const dir = mkdtempSync(join(tmpdir(), "ciphey-svg-"));
  try {
    await page.browserContext().overridePermissions(origin, ["clipboard-read", "clipboard-sanitized-write"]);
    const client = await page.createCDPSession();
    await client.send("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: dir, browserContextId: page.browserContext().id });
    await page.bringToFront();
    await engineReady(page);
    const run = async (input, crib) => {
      await submit(page, input, crib);
      return decodeResult(page);
    };
    const download = async (where, name) => {
      const file = join(dir, name);
      await page.click(`${where} [data-picture="download"]`);
      const end = Date.now() + 30_000;
      // Chrome writes it under another name first
      while (!existsSync(file) && Date.now() < end) await new Promise((r) => setTimeout(r, 50));
      assert(existsSync(file), `no ${name}, but ${readdirSync(dir)}`);
      return file;
    };
    const copy = async (where) => {
      const button = await page.waitForSelector(`${where} [data-picture="copy"]:not(:disabled)`);
      await button.click();
      await page.waitForFunction((el) => el.textContent === "Copied", { timeout: 30_000 }, button);
      return page.evaluate(() => navigator.clipboard.readText());
    };
    const example = (id) => EXAMPLES.find((e) => e.id === id);

    // One step
    const morse = example("morse");
    await run(morse.input);
    const file = await download(".graph-tools", "ciphey-ciphey-decodes-morse-code-as-well.svg");
    await page.waitForFunction(() => document.getElementById("announcer").textContent === "SVG downloaded", { timeout: 5_000 });
    const one = await openSvg(file);
    assert(one.boxes[0].tooltip === `Input\n${morse.input}` && one.boxes[1].tooltip === `Morse Code\n${morse.plaintext}`, `boxes ${JSON.stringify(one.boxes.slice(0, 2))}`);
    assert(one.boxes[1].all.includes("✓ Decoded") && one.boxes[1].all.includes("Accepted by English Checker"), `the answer’s box says ${one.boxes[1].all}`);
    const source = readFileSync(file, "utf8");
    assert((await copy(".graph-tools")) === source, "Copy SVG copied something else");

    // The same from the details
    await page.click("#details-open");
    await detailsReady(page);
    assert((await copy("#details")) === source, "Copy SVG in the details copied something else");
    await page.waitForFunction(() => document.querySelector("#details [role=status]").textContent === "SVG copied", { timeout: 5_000 });
    rmSync(file);
    assert(readFileSync(await download("#details", "ciphey-ciphey-decodes-morse-code-as-well.svg"), "utf8") === source, "the details download something else");
    await page.keyboard.press("Escape");

    // Three steps, then none
    const { path } = await run(example("base64x3").input);
    const three = await openSvg(await download(".graph-tools", "ciphey-ciphey-peels-back-every-layer-of.svg"));
    assert(three.boxes.slice(0, 4).map((b) => b.name).join(" > ") === path && three.boxes[3].tooltip === `Base64\n${example("base64x3").plaintext}`, `the way is ${JSON.stringify(three.boxes.slice(0, 4))}`);
    await run("hello there general kenobi");
    const none = await openSvg(await download(".graph-tools", "ciphey-hello-there-general-kenobi.svg"));
    assert(none.boxes[0].all.includes("✓ Identified") && /^Input\. Accepted by .+: hello there general kenobi$/.test(none.about), `plaintext: ${none.about}`);

    // Nothing found
    await settings(page, { timeout: 1 });
    await run(HARD, NEVER);
    const off = await page.$$eval("[data-picture]", (els) => els.map((el) => `${el.dataset.picture}: ${el.disabled}, ${el.dataset.tip}`));
    assert(off.join("; ") === ["download", "copy"].map((b) => `${b}: true, No answer was found`).join("; "), `with no answer: ${off}`);
    return `${one.boxes.length}, ${three.boxes.length} and ${none.boxes.length} boxes, ${source.length} characters for the first`;
  } finally {
    rmSync(dir, { recursive: true, force: true });
    await page.closeAll();
  }
});

await check("home: any box has its details, with every format found and its regular expression", async () => {
  const page = await open("");
  try {
    await engineReady(page);
    const input = "Server log: 10.0.0.7 sent mail to sam@example.com yesterday evening";
    await submit(page, input);
    await decodeResult(page);
    await page.click("#graph .box");
    await page.click("#panel-details");
    await detailsReady(page);
    const said = await page.$eval("#details", (el) => el.innerText);
    for (const part of ["Details: Input", "The original text", "Email Address", "Internet Protocol (IP) Address Version 4", "https://www.shodan.io/host/10.0.0.7", "25[0-5]"]) assert(said.includes(part), `the details don’t say ${part}`);
    // The home page promises that no text leaves it: a lookup link is there to read, not to press
    assert((await page.$$eval("#details a", (els) => els.length)) === 0, "a link in the details");
    await page.keyboard.press("Escape");
    await page.waitForFunction(() => document.activeElement.id === "panel-details", { timeout: 5_000 });
    const after = await page.evaluate(() => [document.getElementById("panel").hidden, document.querySelectorAll('#graph .box[aria-pressed="true"]').length]);
    assert(!after[0] && after[1] === 1, `the panel closed too: ${after}`);
    return `${(said.match(/Regular expression:/g) ?? []).length} formats`;
  } finally {
    await page.closeAll();
  }
});

await check("home: a box can be decoded by hand, run from, and its branch removed", async () => {
  await submit(decode, "hello there general kenobi");
  await decodeResult(decode);
  await decode.click("#graph .box");
  await decode.waitForSelector(".way", { timeout: 30_000 });
  await decode.type("#find-decoder", "atbash");
  await decode.waitForFunction(() => [...document.querySelectorAll(".ways__list > div")].filter((d) => !d.hidden).length === 1, { timeout: 30_000 });
  await decode.click(".ways__list > div:not([hidden]) .way");
  await decode.waitForFunction(() => /added by hand/.test(document.getElementById("panel").textContent));
  const made = await decode.$eval("#panel", (el) => el.innerText);
  assert(made.includes("svool gsviv tvmvizo pvmlyr"), `made ${made.slice(0, 200)}`);
  await decode.evaluate(() => [...document.querySelectorAll("#panel button")].find((b) => b.textContent === "Continue From Here").click());
  const r = await decodeResult(decode);
  assert(r.plaintext === "hello there general kenobi", `from the box: ${r.plaintext ?? r.title}`);
  const deep = await decode.$$eval("#graph .box--answer", (els) => Math.max(...els.map((el) => parseFloat(el.style.left))));
  assert(deep > 300, "the plaintext isn’t under the box it was run from");
  await decode.evaluate(() => [...document.querySelectorAll("#panel button")].find((b) => b.textContent === "Remove Branch").click());
  await new Promise((r) => setTimeout(r, 200));
  const left = await decode.$$eval("#graph .box--path", (els) => els.length);
  assert(left === 1, `${left} boxes left on the path`);
  await decode.click("#undo");
  await new Promise((r) => setTimeout(r, 200));
  const back = await decode.$$eval("#graph .box--path", (els) => els.length);
  assert(back === 3, `Undo brought back ${back} boxes on the path`);
  await decode.evaluate(() => [...document.querySelectorAll("#panel button")].find((b) => b.textContent === "Remove Branch").click());
  await decode.keyboard.press("Escape");
  await decode.keyboard.down("Control");
  await decode.keyboard.press("z");
  await decode.keyboard.up("Control");
  await new Promise((r) => setTimeout(r, 200));
  assert((await decode.$$eval("#graph .box--path", (els) => els.length)) === 3, "Ctrl+Z didn’t undo the removal");
  assert((await decode.$("#toast")) === null, "the notification stayed after its undo");
  return "Atbash by hand, back with Ciphey, removed, undone twice";
});

await check("home: decoded HTML is shown as text, never run", async () => {
  const html = '<img src=x onerror="window.__xss=1"><b>Hello</b> there, this decoded text is plain English and harmless';
  await submit(decode, b64(html));
  const r = await decodeResult(decode);
  await decode.click("#graph .box--answer");
  await decode.waitForSelector(".way", { timeout: 30_000 });
  const state = await decode.evaluate(() => ({
    xss: window.__xss,
    elements: document.querySelector("#answer .answer__text")?.children.length,
    images: document.querySelectorAll("#view-result img, #panel img, #history img").length,
  }));
  assert(r.plaintext === html, `got ${r.plaintext ?? r.title}`);
  assert(state.xss === undefined && state.elements === 0 && state.images === 0, JSON.stringify(state));
  return "shown as text";
});

await check("home: the tree grows while searching, then advice when nothing is found", async () => {
  await settings(decode, { timeout: 3 });
  await submit(decode, HARD, NEVER);
  // (the first regular expression is checked first, which loads a worker)
  await decode.waitForSelector("#view-result:not([hidden])", { timeout: 30_000 });
  // At least 1.5 s in, and the tree has grown (up to 2.5 s on a slow machine)
  await new Promise((r) => setTimeout(r, 1500));
  await decode.waitForFunction(() => document.querySelectorAll("#graph .box").length > 10, { timeout: 1000 }).catch(() => {});
  const midway = await decode.evaluate(() => ({
    nodes: document.querySelectorAll("#graph .box").length,
    stats: document.getElementById("progress-text").textContent,
    searching: !document.getElementById("progress").hidden,
  }));
  assert(midway.searching, "the search ended before 1.5 s");
  assert(midway.nodes > 10, `only ${midway.nodes} boxes after 1.5 s`);
  assert(/texts tried/.test(midway.stats), `no counters: ${midway.stats}`);
  const r = await decodeResult(decode, 15_000);
  assert(/No matching answer found in 3 seconds|tried everything/.test(r.title ?? ""), `got ${r.title}`);
  const tips = await texts(decode, "#answer li");
  assert(tips.length >= 2, "no advice");
  return `${midway.nodes} boxes drawn at 1.5 s; "${r.title}"`;
});

await check("home: a hash that can’t be cracked is named", async () => {
  // Both from Discord. Hex is known by its form; a DES hash looks like any other word until nothing is found
  await settings(decode, { timeout: 10 });
  await submit(decode, "1e743ed952f1091ef677b8ffad29ef46");
  const md5 = await decodeResult(decode);
  assert(md5.title === "Possible MD5 hash", `got ${md5.title}`);
  await submit(decode, "lbyjpfdh38hec");
  const des = await decodeResult(decode);
  assert(/This could be a hash: DES \(Unix\)\.$/.test(des.title ?? ""), `got ${des.title}`);
  const tips = (await texts(decode, "#answer li")).join(" ");
  assert(/hashcat 1500/.test(tips), `no hashcat mode: ${tips}`);
  await settings(decode, { timeout: 3 });
  return `"${md5.title}"; "${des.title}"`;
});

await check("home: the tree draws at most 60 boxes, and more when asked", async () => {
  // Leetspeak and hex digits: many decoders can read it
  await submit(decode, "5f4dcc3b5aa765d61d8327deb882cf99zz!!", NEVER);
  await decodeResult(decode);
  const drawn = () => decode.$$eval("#graph .box", (els) => els.length);
  const before = await drawn();
  assert(before <= 61, `${before} boxes drawn`);
  await decode.click("#path-hint button");
  const after = await drawn();
  assert(after > before, `still ${after} after Show more`);
  const toggle = () => decode.$eval("#path-only", (el) => `${el.textContent}, ${el.getAttribute("aria-pressed")}`);
  const off = await toggle();
  await decode.click("#path-only");
  const path = await drawn();
  const on = await toggle();
  await decode.click("#path-only");
  assert(path === 1, `Show Path Only draws ${path}`);
  assert(off === "Show Path Only, false" && on === "Show Path Only, true" && (await toggle()) === off, `the button says ${off}, then ${on}`);
  return `${before}, then ${after}`;
});

await check("home: on a phone the steps are a list that shows every one, and all of it is big enough to press", async () => {
  const example = EXAMPLES.find((e) => e.id === "base64x5");
  const page = await open("", { width: 390, height: 844 });
  try {
    await engineReady(page);
    await submit(page, example.input);
    await decodeResult(page);
    assert((await text(page, ".answer__chain")) === "Base64 ×5 → English words", `the card says ${await text(page, ".answer__chain")}`);
    const look = () =>
      page.evaluate(() => {
        const list = document.getElementById("graph");
        const seen = (el) => el.getClientRects().length > 0;
        const size = (el) => el.getBoundingClientRect();
        return {
          rows: [...list.querySelectorAll(".box")].map((el) => [".box__number", ".box__name", ".box__tag"].map((part) => el.querySelector(part).textContent).join("|")),
          out: [...list.querySelectorAll(".box, .box__name, .box__text")].filter((el) => size(el).left < 0 || size(el).right > innerWidth).length,
          scrolls: list.scrollWidth > list.clientWidth || list.scrollHeight > list.clientHeight,
          small: [...document.querySelectorAll("#view-result button")].filter(seen).filter((el) => size(el).height < 44 || size(el).width < 44).map((el) => `${el.textContent} ${size(el).width}x${size(el).height}`),
          zoom: seen(document.getElementById("zoom")),
          pressed: document.getElementById("path-only").getAttribute("aria-pressed"),
        };
      });
    const path = await look();
    assert(path.rows.join() === ["|Input|", "1|Base64|", "2|Base64|", "3|Base64|", "4|Base64|", "5|Base64|✓ Decoded"].join(), `the rows are ${path.rows}`);
    assert(path.out === 0 && !path.scrolls && !path.zoom && path.pressed === "true", JSON.stringify(path));
    assert(path.small.length === 0, `too small to press: ${path.small.join("; ")}`);

    // The other texts come after the steps
    await page.click("#path-only");
    const all = await look();
    assert(all.rows.length > 6 && all.rows.slice(0, 6).join() === path.rows.join() && all.rows.slice(6).every((r) => /from (the input|step \d|\S)/.test(r)), `with the others: ${all.rows}`);
    assert(all.out === 0 && !all.scrolls && all.pressed === "false", JSON.stringify(all));

    // Zooming the browser over the list doesn't zoom the tree that isn't there
    const zooms = await page.$eval("#graph", (el) => !el.dispatchEvent(new WheelEvent("wheel", { deltaY: 400, ctrlKey: true, bubbles: true, cancelable: true })) || el.className !== "step-list");
    assert(!zooms, "Ctrl and the wheel zoom the list");

    // One Tab stop, and the arrow keys go down the list
    await page.focus('#graph .box[tabindex="0"]');
    for (let i = 0; i < 6; i++) await page.keyboard.press("ArrowDown");
    const at = await page.evaluate(() => [...document.querySelectorAll("#graph .box")].indexOf(document.activeElement));
    assert(at === 6 && (await page.$$eval('#graph .box[tabindex="0"]', (els) => els.length)) === 1, `six rows down is row ${at}`);
    await page.click("#graph .box--answer");
    assert((await text(page, "#panel-title")).length > 0, "a step doesn’t open its panel");

    // Turned on its side, or a window made wider: the tree
    await page.setViewport({ width: 1024, height: 844 });
    await page.waitForSelector("#graph.graph .graph__sizer .box--answer");
    const wide = await page.evaluate(() => [document.querySelectorAll("#graph .box").length, document.querySelectorAll("#graph li").length, document.getElementById("zoom").hidden, document.querySelectorAll('#graph .box[aria-pressed="true"]').length].join());
    assert(wide === `${all.rows.length},0,false,1`, `in a wide window: ${wide}`);
    return `${path.rows.length} rows, ${all.rows.length} with the others`;
  } finally {
    await page.closeAll();
  }
});

await check("home: zoom, fit and the arrow keys", async () => {
  await decode.click("#zoom-out");
  await decode.click("#zoom-out");
  await decode.click("#zoom-out");
  const out = await text(decode, "#zoom-reset");
  assert(out === "51%", `zoomed to ${out}`);
  await decode.click("#zoom-fit");
  const fits = await decode.$eval("#graph", (el) => [el.scrollWidth <= el.clientWidth, el.scrollHeight <= el.clientHeight, document.getElementById("zoom-reset").textContent]);
  assert(fits[0] && (fits[1] || fits[2] === "20%"), `after Fit: ${fits}`);
  await decode.click("#zoom-reset");
  await decode.focus('#graph .box[tabindex="0"]');
  await decode.keyboard.press("ArrowRight");
  const right = await decode.evaluate(() => [document.activeElement.className, document.activeElement.style.left]);
  assert(/box/.test(right[0]) && right[1] === "234px", `ArrowRight went to ${right}`);
  await decode.keyboard.press("ArrowLeft");
  assert((await decode.evaluate(() => document.activeElement.style.left)) === "0px", "ArrowLeft didn’t go back");
  assert((await decode.$$eval('#graph .box[tabindex="0"]', (els) => els.length)) === 1, "more than one Tab stop in the tree");
  return `${out}, fit ${fits[2]}`;
});

await check("home: a stop reaches the worker (no restart), and a stuck step gets a new worker", async () => {
  await settings(decode, { timeout: 30 });
  await submit(decode, HARD, NEVER);
  await tried(decode);
  const watching = restartsWithin(decode, 1200);
  await decode.keyboard.press("Escape");
  assert(!(await watching), "a stop between steps restarted the worker (the stop didn’t reach it)");
  // One step takes seconds, so the stop can't get in
  await submit(decode, LONG, NEVER);
  // Right after the first step's update the worker is in its second long step
  await tried(decode);
  const restarting = restartsWithin(decode, 1500);
  await decode.keyboard.press("Escape");
  assert(await restarting, "a stop during a long step didn’t replace the worker");
  return "between steps: same worker; during a long step: new worker";
});

await check("home: Escape stops a search, and the next search runs", async () => {
  await submit(decode, HARD, NEVER);
  await new Promise((r) => setTimeout(r, 1000));
  await decode.keyboard.press("Escape");
  const r = await decodeResult(decode, 5_000);
  assert(/The search was stopped/.test(r.title ?? ""), `got ${r.title}`);
  await settings(decode, { timeout: 10 });
  const example = EXAMPLES.find((e) => e.id === "base64x3");
  await submit(decode, example.input);
  const next = await decodeResult(decode);
  assert(next.plaintext === example.plaintext, `then got ${next.plaintext ?? next.title}`);
  return r.title;
});

await check("home: a text file opens into the box, and a binary file is refused", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ciphey-e2e-"));
  const textFile = join(dir, "secret.txt");
  writeFileSync(textFile, "aGVsbG8gdGhlcmUgZ2VuZXJhbA==\n");
  const binary = join(dir, "photo.png");
  writeFileSync(binary, Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52, 0, 0, 1, 0]));
  await decode.click("#new");
  const input = await decode.$("#file");
  await input.uploadFile(textFile);
  await decode.waitForFunction(() => document.getElementById("input").value === "aGVsbG8gdGhlcmUgZ2VuZXJhbA==", { timeout: 5_000 });
  const note = await text(decode, "#file-note");
  assert(note === "Opened secret.txt", `the note says ${note}`);
  await input.uploadFile(binary);
  await decode.waitForFunction(() => !document.getElementById("input-error").hidden, { timeout: 5_000 });
  const message = await text(decode, "#input-error");
  assert(/doesn’t look like text/.test(message), `got ${message}`);
  return message;
});

// --- Home: what the answer contains ---------------------------------------------------------

const FLAG = b64("flag{you_found_the_crib}");
/** The row, and what the result page says of it. */
const cribState = (page) =>
  page.evaluate(() => ({
    text: document.getElementById("crib").value,
    isRegex: document.getElementById("crib-regex").checked,
    error: document.getElementById("crib-error").hidden ? null : document.getElementById("crib-error").textContent,
    invalid: document.getElementById("crib").getAttribute("aria-invalid"),
    must: document.querySelector("#must p")?.textContent ?? null,
    view: ["new", "result", "settings"].find((v) => !document.getElementById(`view-${v}`).hidden),
  }));
const pressMust = (page, label) => page.$$eval("#must button", (els, l) => els.find((el) => el.textContent === l).click(), label);
async function onHome(fn, options, path = "") {
  const page = await open(path, options);
  try {
    if (!options?.early) await engineReady(page);
    return await fn(page);
  } finally {
    await page.closeAll();
  }
}

await check("home: the crib is typed as it is, Enter starts Identify, and New Scan clears it", () =>
  onHome(async (page) => {
    assert((await page.$$eval(".button--primary", (els) => els.filter((el) => el.getClientRects().length).map((el) => el.textContent.trim()))).join() === "Identify", "Identify isn’t the only filled button");
    await page.type("#input", SENTENCE);
    // Only the keyboard: the row is the next stop, then its checkbox, then the buttons
    await page.keyboard.press("Tab");
    await page.keyboard.type("flag{");
    const stops = [];
    for (let i = 0; i < 3; i++) {
      stops.push(await page.evaluate(() => document.activeElement.id));
      await page.keyboard.press("Tab");
    }
    assert(stops.join() === "crib,crib-regex,open-file", `the Tab stops are ${stops}`);
    await page.focus("#crib");
    await settings(page, { timeout: 2 });
    assert((await cribState(page)).text === "", "New Scan left the crib");

    // A sentence that Ciphey finds without it isn't an answer with it
    await setValue(page, "#input", SENTENCE);
    await page.type("#crib", "flag{");
    await page.keyboard.press("Enter");
    const none = await decodeResult(page);
    assert(none.plaintext === null && /^No matching answer found in 2 seconds\.$|found no matching answer/.test(none.title), `got ${none.plaintext ?? none.title}`);
    assert((await cribState(page)).must === "Must contain: flag{", `it says ${(await cribState(page)).must}`);
    assert(/Check the spelling, or search without it/.test((await texts(page, "#answer li")).join(" ")), "no tip about the crib");
    assert((await page.$$eval("#crib-missing, #must", (els) => els.length)) === 1, "not one line about it");
  }));

await check("home: plain text ignores capitals and isn’t a regular expression; with the box ticked it’s one, and exact", () =>
  onHome(async (page) => {
    const search = async (input, crib, isRegex) => {
      await page.click("#new");
      await setValue(page, "#input", input);
      await setCrib(page, crib, isRegex);
      await page.click("#identify");
      return decodeResult(page);
    };
    await settings(page, { timeout: 2 });
    const upper = b64("FLAG{YOU_FOUND_THE_CRIB}");
    assert((await search(upper, "flag{", false)).plaintext === "FLAG{YOU_FOUND_THE_CRIB}", "flag{ didn’t find FLAG{");
    assert((await search(FLAG, "f.ag", false)).plaintext === null, "a dot matched any character");
    const plain = await search(FLAG, "flag{", false);
    assert(plain.title === "Decoded: contains the known text", `plain text: ${plain.title}`);
    const exact = await search(FLAG, "f.ag\\{", true);
    assert(exact.plaintext === "flag{you_found_the_crib}", "the regular expression didn’t match");
    assert(exact.title === "Decoded: matches the known pattern", `a regular expression: ${exact.title}`);
    assert((await cribState(page)).must === "Must match: f.ag\\{", `it says ${(await cribState(page)).must}`);
    assert((await search(upper, "flag\\{", true)).plaintext === null, "a regular expression ignored capitals");
  }));

await check("home: Ciphey’s hard flag is found with its crib (Reverse, Base64 and XOR)", () =>
  onHome(async (page) => {
    await page.type("#input", "c9GY1hWd+NHZpFHaipFDulHY");
    await page.type("#crib", "AXO-{");
    await page.keyboard.press("Enter");
    const r = await decodeResult(page, 60_000);
    assert(r.plaintext === "AXO-{CIPHER_TITAN}", `got ${r.plaintext ?? r.title}`);
    return r.path;
  }));

await check("home: a mistake in a regular expression is explained under the row, and nothing is searched", async () => {
  // While Ciphey is still loading: two workers that download it at once can abort each other
  await onHome(async (page) => {
    const loads = [];
    page.on("workercreated", (w) => w.url().includes("decode.worker") && loads.push(w.url()));
    await setValue(page, "#input", FLAG);
    await setCrib(page, "flag{", true);
    await page.click("#identify");
    await page.waitForSelector("#crib-error:not([hidden])", { timeout: 60_000 });
    const s = await cribState(page);
    assert(s.view === "new" && s.invalid === "true", JSON.stringify(s));
    assert(/mistake/.test(s.error) && /clear the “Regular expression” checkbox/.test(s.error) && !/regex|parse/i.test(s.error), `it says ${s.error}`);
    assert((await page.evaluate(() => document.activeElement.id)) === "crib", "the focus isn’t on the row");
    assert((await page.evaluate(() => localStorage.getItem("ciphey-history"))) === null, "it was searched");
    // The advice works
    await page.click("#crib-regex");
    assert((await cribState(page)).error === null, "the error stayed");
    await page.click("#identify");
    assert((await decodeResult(page)).plaintext === "flag{you_found_the_crib}", "not found after clearing the checkbox");
  }, { early: true });
});

await check("home: Change goes back to the text and its crib, and Search Without It finds the answer", () =>
  onHome(async (page) => {
    await settings(page, { timeout: 2 });
    await setValue(page, "#input", SENTENCE);
    await page.type("#crib", "flag{");
    await page.keyboard.press("Enter");
    await decodeResult(page);
    await pressMust(page, "Change");
    const back = await cribState(page);
    assert(back.view === "new" && back.text === "flag{" && !back.isRegex, JSON.stringify(back));
    assert((await page.$eval("#input", (el) => el.value)) === SENTENCE, "the text is gone");
    assert((await page.evaluate(() => document.activeElement.id)) === "crib", "the focus isn’t on the row");
    await page.keyboard.type("bridge");
    await page.keyboard.press("Enter");
    const found = await decodeResult(page);
    assert(found.plaintext === "Meet me at the old bridge at nine", `with another crib: ${found.plaintext ?? found.title}`);
    assert((await cribState(page)).must === "Must contain: bridge", "a result doesn’t say what it had to contain");

    await submit(page, SENTENCE, "flag\\{");
    await decodeResult(page);
    const before = await page.$$eval(".history__open", (els) => els.length);
    await pressMust(page, "Search Without It");
    const without = await decodeResult(page);
    assert(without.plaintext === "Meet me at the old bridge at nine", `without it: ${without.plaintext ?? without.title}`);
    assert((await cribState(page)).must === null && (await page.$$eval(".history__open", (els) => els.length)) === before, "it’s another search in the history");
  }));

await check("home: the examples ignore the crib, and the history keeps it", () =>
  onHome(async (page) => {
    await settings(page, { timeout: 2 });
    await page.type("#crib", "flag{");
    const example = EXAMPLES.find((e) => e.id === "base64x3");
    await page.click(`[data-example="${example.id}"]`);
    const shown = await decodeResult(page);
    assert(shown.plaintext === example.plaintext && (await cribState(page)).must === null, `the example gave ${shown.plaintext ?? shown.title}`);

    await page.click("#new");
    await setValue(page, "#input", SENTENCE);
    await page.type("#crib", "flag{");
    await page.keyboard.press("Enter");
    await decodeResult(page);
    await page.reload({ waitUntil: "load" });
    await engineReady(page);
    assert((await cribState(page)).text === "", "a new visit starts with a crib");
    await page.click(".history__open");
    assert((await cribState(page)).must === "Must contain: flag{", `from the history: ${(await cribState(page)).must}`);
    await page.$$eval("#answer .answer__actions button", (els) => els.find((el) => el.textContent === "Search Again").click());
    const again = await decodeResult(page);
    assert(again.plaintext === null, `Search Again forgot the crib: ${again.plaintext}`);
  }));

await check("home: what was the required text in Settings is in the row once, as a regular expression", () =>
  onHome(async (page) => {
    const first = await cribState(page);
    assert(first.text === "^flag\\{" && first.isRegex, JSON.stringify(first));
    await page.click("#open-settings");
    assert(!/required text/i.test(await text(page, "#view-settings")), "Settings still has it");
    await page.evaluate(() => (window.__kept = localStorage.getItem("ciphey-settings")));
    const kept = await page.evaluate(() => JSON.parse(window.__kept));
    assert(kept.regex === undefined && kept.timeout === 9, `the settings are ${JSON.stringify(kept)}`);
    await page.click("#new");
    assert((await cribState(page)).text === "", "it came back");
  }, { stored: { "ciphey-settings": { timeout: 9, regex: "^flag\\{" } } }));

await check("home: text that only the crib speaks for is a possible answer, never the answer", () =>
  onHome(async (page) => {
    await settings(page, { timeout: 3 });
    await setValue(page, "#input", Buffer.from("x7Gk9Qz2Lm").toString("hex"));
    await page.type("#crib", "x7");
    await page.keyboard.press("Enter");
    const weak = await decodeResult(page);
    assert(weak.plaintext === "x7Gk9Qz2Lm" && /^Possible answer: /.test(weak.title), `got ${weak.title} ${weak.plaintext}`);
    assert(/turns up by chance/.test(await text(page, "#answer")) && !(await texts(page, "#graph .box__tag")).includes("✓ Decoded"), "it’s shown as certain");

    await page.click("#new");
    await setValue(page, "#input", "qzxjvkwpfmdhgtlbnrcysa");
    await page.type("#crib", "the");
    await page.keyboard.press("Enter");
    const none = await decodeResult(page);
    assert(none.plaintext === null && /no certain answer/i.test(none.title), `got ${none.title} ${none.plaintext}`);
    const rows = await texts(page, "#possible li code");
    assert(rows.length > 0 && rows.every((r) => /the/i.test(r)), `the possible ones: ${rows}`);
    await axe(page, "home (possible answers)");
    return `${rows.length} possible`;
  }));

await check("home: a shared link carries the crib there and back", () =>
  onHome(async (page) => {
    await page.type("#input", FLAG);
    await page.type("#crib", "flag{");
    await page.keyboard.press("Enter");
    await decodeResult(page);
    await page.click("#share");
    const link = new URL(await page.$eval("#share-url", (el) => el.value));
    const [input, crib] = ["i", "c"].map((k) => Buffer.from(link.searchParams.get(k), "base64url").toString());
    assert(input === FLAG && crib === "(?i)flag\\{", `the link has ${input} and ${crib}`);
    // What the previews' server sends people on to
    return onHome(async (other) => {
      const r = await decodeResult(other, 60_000);
      const s = await cribState(other);
      assert(r.plaintext === "flag{you_found_the_crib}" && s.must === "Must contain: flag{", `opened: ${r.title}, ${s.must}`);
      await pressMust(other, "Change");
      const row = await cribState(other);
      assert(row.text === "flag{" && !row.isRegex, JSON.stringify(row));
      return s.must;
    }, {}, `#input=${encodeURIComponent(input)}&crib=${encodeURIComponent(crib)}`);
  }));

for (const theme of ["light", "tron-legacy", "nerv", "lumon"]) {
  await check(`home: the row fits in ${theme} with a long crib, on a phone and with text twice as large`, () =>
    onHome(async (page) => {
      await setValue(page, "#input", SENTENCE);
      await setCrib(page, `the quick brown fox and flag{${"0123456789".repeat(20)}`);
      const measured = [];
      for (const [width, zoom] of [[1280, 1], [390, 1], [320, 1], [1280, 2], [390, 2]]) {
        await page.setViewport({ width, height: 844 });
        const m = await page.evaluate((z) => {
          const root = document.documentElement;
          root.style.fontSize = "";
          if (z > 1) root.style.fontSize = `${z * parseFloat(getComputedStyle(root).fontSize)}px`;
          const size = (s) => document.querySelector(s).getBoundingClientRect();
          return { sideways: root.scrollWidth - innerWidth, heights: ["#crib", ".crib > label", ".crib-regex"].map((s) => size(s).height), width: size("#crib").width, out: size(".crib-row").right > innerWidth };
        }, zoom);
        assert(m.sideways <= 0 && !m.out, `${width} px at ${zoom}x scrolls sideways by ${m.sideways}`);
        assert(m.heights.every((h) => h >= 44) && m.width >= 100, `${width} px at ${zoom}x: ${JSON.stringify(m)}`);
        measured.push(Math.round(m.width));
      }
      return `the field is ${measured.join(", ")} px wide`;
    }, { saved: theme === "light" ? undefined : theme }));
}

// A token that google.com sends to every visitor. It expired in 2025
const TRIAL = "A7vZI3v+Gz7JfuRolKNM4Aff6zaGuT7X0mf3wtoZTnKv6497cVMnhy03KDqX7kBz/q/iidW7srW31oQbBt4VhgoAAACUeyJvcmlnaW4iOiJodHRwczovL3d3dy5nb29nbGUuY29tOjQ0MyIsImZlYXR1cmUiOiJEaXNhYmxlVGhpcmRQYXJ0eVN0b3JhZ2VQYXJ0aXRpb25pbmczIiwiZXhwaXJ5IjoxNzU3OTgwODAwLCJpc1N1YmRvbWFpbiI6dHJ1ZSwiaXNUaGlyZFBhcnR5Ijp0cnVlfQ==";

await check("home: a token’s contents are at the top, whatever the settings say", async () => {
  const page = await open("");
  try {
    await engineReady(page);
    const contents = async (text, crib) => {
      await submit(page, text, crib);
      const r = await decodeResult(page);
      assert(r.title === "Identified: Origin Trial Token. Its contents:", `for ${text.slice(0, 30)}… the title is ${r.title}`);
      assert(JSON.parse(r.plaintext).feature === "DisableThirdPartyStoragePartitioning3" && r.plaintext.includes('\n  "expiry": 1757980800,'), `the contents are ${r.plaintext}`);
      assert(r.path === "Input > Origin Trial Token", `the path is ${r.path}`);
      return page.$$eval("#answer > *", (els) => els.length);
    };
    const lines = TRIAL.match(/.{1,76}/g).join("\n");
    for (const text of [TRIAL, `${TRIAL}\n\nCan u decode this`, `Can u decode this ${TRIAL}`, `"${TRIAL}"`, lines, `${lines}\n\nCan u decode this`]) {
      const blocks = await contents(text);
      assert(blocks === 1, `${blocks} blocks, not only the answer`);
      const boxes = await page.$$eval("#graph .box", (els) => els.length);
      assert(boxes === 2, `${boxes} steps for a token`);
    }

    // A crib that is in the contents: the card, and what they had to contain
    assert((await contents(TRIAL, "google")) === 2 && (await page.$("#crib-missing")) === null, "it complains about text that is there");

    // And that isn't: the contents are there at once, and stay
    await settings(page, { timeout: 60 });
    await page.click("#new");
    await setValue(page, "#input", TRIAL);
    await setCrib(page, "flag{");
    await page.click("#identify");
    const early = await page.evaluate(() => [document.getElementById("progress").hidden, document.getElementById("plaintext")?.textContent.includes("StoragePartitioning3")]);
    assert(early[0] === false && early[1] === true, `right after pressing Identify: ${early}`);
    const started = Date.now();
    const r = await decodeResult(page);
    const seconds = (Date.now() - started) / 1000;
    assert(seconds < 15, `it looked for the crib for ${seconds} s`);
    assert(r.plaintext?.includes('"origin": "https://www.google.com:443"'), `then the contents were gone: ${r.plaintext}`);
    assert(!/known (text|pattern)/.test(r.title), `it was called a match: ${r.title}`);
    assert((await page.$$eval("#must, #answer .answer__none", (els) => els.length)) === 0, "a second notice about the crib");
    const said = await text(page, "#crib-missing p");
    assert(said === "“flag{” isn’t in these contents.", `it says ${said}`);
    await axe(page, "home (the crib isn’t in a token)");

    // One press clears it, and Undo brings it back
    const kept = () => page.evaluate(() => [document.getElementById("crib").value, JSON.parse(localStorage.getItem("ciphey-history"))[0].crib].join());
    assert((await kept()) === "flag{,(?i)flag\\{", `before: ${await kept()}`);
    await page.click("#crib-missing button");
    assert((await kept()) === "," && !(await page.$("#crib-missing")), `Clear left ${await kept()}`);
    await page.click("#undo");
    assert((await kept()) === "flag{,(?i)flag\\{" && (await page.$("#crib-missing")) !== null, `Undo left ${await kept()}`);
    await page.click("#crib-missing button");
    return `${seconds.toFixed(1)} s until the notice`;
  } finally {
    await page.closeAll();
  }
});

await check("home: a crib behind a token’s contents is another answer", async () => {
  const page = await open("");
  try {
    await engineReady(page);
    await settings(page, { timeout: 60 });
    // {"data":"synt{wjg_vf_abg_rapelcgvba}"}, whose value is in ROT13
    await submit(page, `${b64('{"alg":"none"}').replace(/=/g, "")}.${b64('{"data":"synt{wjg_vf_abg_rapelcgvba}"}').replace(/=/g, "")}.`, "flag\\{");
    const r = await decodeResult(page);
    assert(r.title === "Identified: JSON Web Token. Its contents:" && r.plaintext.includes("synt{"), `the answer is ${r.title} ${r.plaintext}`);
    const other = await text(page, ".others");
    assert(other.includes("flag{jwt_is_not_encryption}"), `the other answers: ${other}`);
    assert(/listed under Other Answers/.test(await text(page, "#crib-missing p")), "the notice doesn’t lead there");
  } finally {
    await page.closeAll();
  }
});

await check("home: an encoding’s alphabet is identified, not decoded", async () => {
  // From Discord: the Base58 alphabet, every 21st character
  const alphabet = "Jf2Pk7UqCZvHe1Nj6TpBYuGdzMi5SoAXtFcyLh4Rn9WsEbxKg3Qm8VrDaw";
  await submit(decode, alphabet);
  const r = await decodeResult(decode);
  assert(r.title === "Identified: Base58 alphabet in another order", `got ${r.title}`);
  const about = await decode.$eval("#answer", (el) => el.textContent);
  assert(/every 21st character of the usual order, starting at J/.test(about), `got ${about}`);
  return r.title;
});

await check("home: text that is already plaintext says so, and a log’s contents are listed", async () => {
  await submit(decode, "hello there general kenobi");
  const r = await decodeResult(decode);
  assert(r.plaintext === "hello there general kenobi" && /^Identified: English/.test(r.title), `got ${r.title}: ${r.plaintext}`);
  await submit(decode, "Server log: 10.0.0.7 sent mail to sam@example.com yesterday evening");
  await decode.waitForSelector("#answer .inside li", { timeout: 20_000 });
  const inside = (await texts(decode, "#answer .inside li")).join("; ");
  assert(/10\.0\.0\.7/.test(inside) && /sam@example\.com/.test(inside), `inside: ${inside}`);
  return inside;
});

await check("home: Find every plaintext lists more than one", async () => {
  await settings(decode, { timeout: 2, every: true });
  await submit(decode, "aGVsbG8gdGhlcmUgZ2VuZXJhbA==");
  const r = await decodeResult(decode, 20_000);
  const more = await decode.$$eval("#answer .others li", (els) => els.length);
  await settings(decode, { timeout: 10, every: false });
  assert(r.plaintext === "hello there general", `first ${r.plaintext ?? r.title}`);
  assert(more >= 1, "only one plaintext listed");
  return `${more + 1} plaintexts`;
});

await check("settings: a word list makes its words plaintext, and is kept", async () => {
  await submit(decode, b64("zxqvkjwp"));
  const without = await decodeResult(decode);
  assert(without.plaintext !== "zxqvkjwp", "accepted without the list");
  await decode.click("#open-settings");
  await setValue(decode, "#words", "zxqvkjwp\nanother\n");
  await decode.click("#add-words");
  const row = await text(decode, "#lists .lists__row label");
  assert(/My words\s+\(2 words\)/.test(row), `the list shows ${row}`);
  await submit(decode, b64("zxqvkjwp"));
  const r = await decodeResult(decode);
  assert(r.plaintext === "zxqvkjwp" && /word lists/.test(r.title), `got ${r.title}: ${r.plaintext}`);
  await decode.reload({ waitUntil: "load" });
  await engineReady(decode);
  await decode.click("#open-settings");
  assert((await decode.$$eval("#lists .lists__row", (els) => els.length)) === 1, "the list is gone after a reload");
  await decode.click("#lists .lists__row button");
  assert((await decode.$$eval("#lists .lists__row", (els) => els.length)) === 0, "Remove didn’t remove it");
  return r.title;
});

await check("settings: a word list from GitHub is imported once, used, and kept", async () => {
  const url = `${RAW_GITHUB}/someone/lists/main/deep/top%201000.txt`;
  let asked = 0;
  let send;
  const sent = new Promise((r) => (send = r));
  const github = {
    [url]: async () => {
      asked++;
      await sent;
      return { body: "zxqvkjwp\r\n\n another \nzxqvkjwp\n" };
    },
  };
  const page = await open("", { github });
  try {
    await engineReady(page);
    await page.click("#open-settings");
    assert(asked === 0, "a request before anything was imported");
    await setValue(page, "#github-link", "https://github.com/someone/lists/blob/main/deep/top%201000.txt");
    await page.click("#github-import", { count: 2 });
    await page.focus("#github-link");
    await page.keyboard.press("Enter");
    const waiting = await page.$eval("#github-import", (el) => [el.textContent, el.getAttribute("aria-disabled"), el.querySelectorAll(".spinner").length]);
    assert(String(waiting) === "Importing…,true,1", `while it loads the button says ${waiting}`);
    await axe(page, "importing");
    axeRuns++;
    send();
    await page.waitForSelector("#lists .lists__row");
    const rows = await texts(page, "#lists .lists__row label");
    assert(rows.length === 1 && rows[0] === "lists/top 1000.txt (2 words)", `the lists show ${rows}`);
    assert(asked === 1, `${asked} requests`);
    const after = await page.evaluate(() => [document.getElementById("github-link").value, document.getElementById("github-import").textContent, document.querySelector("#toast p").textContent]);
    assert(String(after) === ",Import,lists/top 1000.txt added, with 2 words.", `afterwards: ${after}`);

    await submit(page, b64("zxqvkjwp"));
    const r = await decodeResult(page);
    assert(r.plaintext === "zxqvkjwp" && /word lists/.test(r.title), `got ${r.title}: ${r.plaintext}`);
    // Off, its words are only letters again
    await page.click("#open-settings");
    await page.click("#lists .switch");
    await submit(page, b64("zxqvkjwp"));
    assert((await decodeResult(page)).plaintext !== "zxqvkjwp", "used although it’s off");
    await page.reload({ waitUntil: "load" });
    await page.click("#open-settings");
    const kept = await page.$$eval("#lists .switch", (els) => els.map((el) => el.checked));
    assert(String(kept) === "false", `after a reload: ${kept}`);
    await page.click("#lists .lists__row button");
    assert((await page.$$eval("#lists .lists__row", (els) => els.length)) === 0, "Remove didn’t remove it");
    return r.title;
  } finally {
    await page.closeAll();
  }
});

await check("settings: a common list is one click, and shows it’s added until it’s removed", async () => {
  const github = { [COMMON_LISTS[0].file.url]: { body: "123456\nadmin\n" } };
  const page = await open("", { github });
  try {
    await engineReady(page);
    await page.click("#open-settings");
    const offered = await texts(page, "#common-lists .lists__name");
    assert(offered.length === COMMON_LISTS.length && offered[1] === "Top 1,000 passwords (999 words, 7 KB)", `offered: ${offered.join("; ")}`);
    const button = "#common-lists .lists__row:first-child button";
    const label = () => page.$eval(button, (el) => [el.getAttribute("aria-label"), el.getAttribute("aria-disabled"), document.activeElement === el]);
    await page.click(button);
    await page.waitForSelector("#lists .lists__row");
    const added = await label();
    assert(String(added) === "Most used passwords of 2025: added,true,true", `once added: ${added}`);
    await axe(page, "a common list added");
    axeRuns++;
    await page.click("#undo");
    const undone = await label();
    assert(undone[0] === "Add Most used passwords of 2025" && undone[1] === "false", `after Undo: ${undone}`);
    assert((await page.$$eval("#lists .lists__row", (els) => els.length)) === 0, "Undo didn’t remove it");
    return offered.join("; ");
  } finally {
    await page.closeAll();
  }
});

await check("settings: the common lists stay under the pointer while the lists above them grow", async () => {
  const github = Object.fromEntries(COMMON_LISTS.map((l) => [l.file.url, { body: "123456\nadmin\n" }]));
  const moved = [];
  // With the saved lists in view, and scrolled past them (where the browser may hold the page itself)
  for (const above of [300, 5]) {
    const page = await open("", { github, height: 700 });
    try {
      await engineReady(page);
      await page.click("#open-settings");
      await page.$eval("#common-lists", (el, y) => window.scrollBy(0, el.getBoundingClientRect().top - y), above);
      const top = () => page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(() => r(document.getElementById("common-lists").getBoundingClientRect().top)))));
      for (let i = 0; i < 3; i++) {
        const before = await top();
        await page.$eval(`#common-lists .lists__row:nth-child(${i + 1}) button`, (el) => el.click());
        await page.waitForFunction((n) => document.querySelectorAll("#lists .lists__row").length === n, {}, i + 1);
        moved.push(Math.round((await top()) - before));
      }
    } finally {
      await page.closeAll();
    }
  }
  assert(moved.every((d) => Math.abs(d) <= 1), `moved by ${moved.join(", ")} px`);
  return `${moved.length} lists added`;
});

await check("settings: an import that can’t work says why, and a list too big offers the part that fits", async () => {
  const at = (name) => `${RAW_GITHUB}/o/r/main/${name}`;
  const line = (i) => String(i).padStart(9, "w");
  const github = {
    [at("gone.txt")]: { status: 404, body: "404: Not Found" },
    [at("offline.txt")]: { fail: true },
    [at("big.txt")]: { body: Array.from({ length: 200_000 }, (_, i) => line(i)).join("\n") },
  };
  const page = await open("", { github });
  const seen = problems.console.length;
  try {
    await engineReady(page);
    await page.click("#open-settings");
    const attempt = async (link) => {
      await setValue(page, "#github-link", link);
      await page.click("#github-import");
      await page.waitForFunction(() => !document.getElementById("github-error").hidden && document.getElementById("github-import").textContent === "Import");
      const message = await text(page, "#github-error");
      await page.waitForFunction((m) => document.getElementById("announcer").textContent === m, { timeout: 5000 }, message);
      return message;
    };
    const wrong = await attempt("https://example.com/names.txt");
    assert(/starts with https:\/\/github\.com\//.test(wrong), `not GitHub: ${wrong}`);
    assert((await page.$eval("#github-link", (el) => el.getAttribute("aria-invalid"))) === "true", "the link isn’t marked invalid");
    const gone = await attempt(at("gone.txt"));
    assert(/no file called gone\.txt/.test(gone), `404: ${gone}`);
    const offline = await attempt(at("offline.txt"));
    assert(/couldn’t be reached/.test(offline), `offline: ${offline}`);
    const big = await attempt(at("big.txt"));
    assert(big === "r/big.txt is too big: it has 2,000,000 characters, and there is room for 1,500,000.", `too big: ${big}`);
    assert((await page.$$eval("#lists .lists__row", (els) => els.length)) === 0, "something was added");
    assert((await text(page, "#github-part")) === "Import First 150,000 Words", `offered: ${await text(page, "#github-part")}`);
    await axe(page, "a list too big");
    axeRuns++;
    await page.click("#github-part");
    assert((await text(page, "#lists .lists__row label")) === "r/big.txt (150,000 words)", "the part wasn’t added");
    const left = await page.evaluate(() => [document.getElementById("github-error").hidden, document.getElementById("github-part").hidden, document.activeElement.id]);
    assert(String(left) === "true,true,github-link", `afterwards: ${left}`);
    return big;
  } finally {
    // Chrome logs the 404 and the failed request themselves; anything else is a problem
    const logged = problems.console.splice(seen);
    problems.console.push(...logged.filter((m) => !/Failed to load resource/.test(m)));
    await page.closeAll();
  }
});

await check("settings: every theme changes the colours, and the choice is remembered", async () => {
  await decode.click("#open-settings");
  const seen = new Set();
  for (const button of await decode.$$("#themes .theme")) {
    await button.click();
    seen.add(await decode.evaluate(() => getComputedStyle(document.body).backgroundColor));
  }
  assert(seen.size === 13, `${seen.size} different backgrounds (Match device is Light here)`);
  await decode.reload({ waitUntil: "load" });
  const kept = await decode.evaluate(() => document.documentElement.dataset.theme);
  assert(kept === "lumon", `after a reload: ${kept}`);
  await decode.click("#open-settings");
  await decode.click("#themes .theme");
  assert((await decode.evaluate(() => document.documentElement.dataset.theme)) === undefined, "Match device keeps a theme");
  return `${seen.size} themes`;
});

await check("history: kept over a reload, searched, opened again, removed", async () => {
  await submit(decode, "aGVsbG8gdGhlcmUgZ2VuZXJhbA==");
  await decodeResult(decode);
  await decode.reload({ waitUntil: "load" });
  await engineReady(decode);
  const intro = await decode.evaluate(() => document.querySelector("#new-title").getClientRects().length);
  assert(intro === 0, "a return visit still shows the introduction");
  await setValue(decode, "#find", "base64");
  const found = await decode.$$eval(".history__open", (els) => els.map((el) => el.innerText.replace(/\s+/g, " ")));
  assert(found.length >= 1 && /^hello there general Base64 \d/.test(found[0]), `found ${found[0]}`);
  await setValue(decode, "#find", "no such thing");
  assert(/No matches/.test(await text(decode, "#history-list")), "no message when nothing matches");
  await setValue(decode, "#find", "");
  await decode.click(".history__open");
  const r = await decodeResult(decode);
  assert(r.plaintext === "hello there general" && r.path === "Input > Base64", `opened ${JSON.stringify(r)}`);
  const before = await decode.$$eval(".history__open", (els) => els.length);
  // The remove button is there without hovering
  await decode.click(".history__remove");
  const after = await decode.evaluate(() => [document.querySelectorAll(".history__open").length, document.getElementById("view-new").hidden]);
  assert(after[0] === before - 1 && after[1] === false, `after removing: ${after}`);
  await decode.click("#undo");
  const undone = await decode.evaluate(() => [document.querySelectorAll(".history__open").length, JSON.parse(localStorage.getItem("ciphey-history")).length]);
  assert(undone[0] === before && undone[1] === before, `after Undo: ${undone}`);
  await decode.click(".history__remove");
  return found[0];
});

await check("history: a long plaintext is whole again when it’s opened", async () => {
  const long = "the quick brown fox jumps over the lazy dog and runs away ".repeat(60).trim();
  await submit(decode, b64(long));
  await decodeResult(decode);
  await decode.reload({ waitUntil: "load" });
  await engineReady(decode);
  const stored = await decode.evaluate(() => JSON.parse(localStorage.getItem("ciphey-history"))[0].nodes.at(-1).text.length);
  assert(stored <= 160, `${stored} characters stored`);
  await decode.click(".history__open");
  await decode.waitForFunction((n) => document.querySelector("#answer .answer__text")?.textContent.length === n, { timeout: 30_000 }, long.length);
  return `${stored} characters kept, ${long.length} shown`;
});

/** A page that decoded the flag and then the Morse code: the history lists the Morse code first. */
async function twoTexts() {
  const page = await open("");
  await engineReady(page);
  for (const id of ["ctf-flag", "morse"]) {
    await page.click("#new");
    await page.click(`#examples [data-example="${id}"]`);
    await decodeResult(page);
  }
  const [flag, morse] = ["ctf-flag", "morse"].map((id) => EXAMPLES.find((e) => e.id === id).plaintext);
  const openText = (n) => page.evaluate((i) => document.querySelectorAll(".history__open")[i].click(), n);
  const answers = async () => (await texts(page, "#answer .answer__text")).join(" + ");
  return { page, flag, morse, openText, answers };
}

await check("history: opening another text leaves nothing of the last one on the page", async () => {
  const { page, flag, morse, openText, answers } = await twoTexts();
  try {
    assert((await answers()) === morse, `after a second text: ${await answers()}`);
    // Decode the Morse code's input by hand, and remove that again
    await page.click("#graph .box");
    const reverse = await page.waitForSelector('.ways__list > div[data-name~="reverse"] .way', { timeout: 30_000 });
    await reverse.evaluate((el) => el.click());
    await page.waitForFunction(() => /added by hand/.test(document.getElementById("panel").textContent));
    await page.evaluate(() => [...document.querySelectorAll("#panel button")].find((b) => b.textContent === "Remove Branch").click());
    assert(!(await page.$eval("#panel", (el) => el.hidden)), "no box is selected");
    await openText(1);
    assert((await answers()) === flag, `the flag opened: ${await answers()}`);
    // Its buttons would decode the Morse code into the flag's tree
    assert(await page.$eval("#panel", (el) => el.hidden), "the panel still shows the last text’s box");
    await openText(0);
    assert((await answers()) === morse, `the Morse code opened again: ${await answers()}`);
    const path = () => page.$$eval("#graph .box--path", (els) => els.length);
    const before = await path();
    await page.click("#undo");
    assert((await path()) === before + 1, `Undo after coming back: ${await path()} boxes on the path, ${before} before`);
    return "one answer, no panel, and Undo still works";
  } finally {
    await page.closeAll();
  }
});

await check("history: a text left while it’s identified goes on, and is there when it’s opened again", async () => {
  const { page, flag, openText, answers } = await twoTexts();
  try {
    // Hold pyWhat's answer back, as a slow machine does
    await page.evaluate(() => {
      const post = Worker.prototype.postMessage;
      Worker.prototype.postMessage = function (message, ...rest) {
        if (message?.type === "identify") setTimeout(() => post.call(this, message, ...rest), 1500);
        else post.call(this, message, ...rest);
      };
    });
    await submit(page, "aGVsbG8gdGhlcmUgZ2VuZXJhbA==");
    const progress = () => page.$eval("#progress", (el) => (el.hidden ? "" : el.querySelector("#progress-text").textContent));
    const blocks = () => page.$eval("#answer", (el) => el.childElementCount);
    assert((await blocks()) === 0 && (await progress()) === "Identifying…", `${await blocks()} blocks of the last text while identifying`);
    await openText(2);
    assert((await answers()) === flag && (await progress()) === "", `the flag opened: ${await answers()}, ${await progress()}`);
    await openText(0);
    assert((await blocks()) === 0 && (await progress()) === "Identifying…", `opened again: ${await text(page, "#answer")}, ${await progress()}`);
    const r = await decodeResult(page);
    assert(r.plaintext === "hello there general", `then ${r.plaintext ?? r.title}`);
    return r.path;
  } finally {
    await page.closeAll();
  }
});

await check("history: off means nothing is stored, and Clear History can be undone", async () => {
  await decode.click("#open-settings");
  const had = await decode.$$eval(".history__open", (els) => els.length);
  await decode.click("#clear-history");
  assert((await decode.$$eval(".history__open", (els) => els.length)) === 0 && had > 0, "not cleared");
  await decode.click("#undo");
  assert((await decode.$$eval(".history__open", (els) => els.length)) === had, "Undo didn’t bring the history back");
  await decode.click("#clear-history");
  assert((await decode.evaluate(() => localStorage.getItem("ciphey-history"))) === null, "something is still stored");
  await settings(decode, { keep: false });
  await submit(decode, "aGVsbG8gdGhlcmUgZ2VuZXJhbA==");
  const r = await decodeResult(decode);
  const kept = await decode.evaluate(() => [localStorage.getItem("ciphey-history"), document.querySelectorAll(".history__open").length]);
  await settings(decode, { keep: true });
  assert(r.plaintext === "hello there general" && kept[0] === null && kept[1] === 0, `kept ${kept}`);
  return "nothing stored";
});

await check("home: pyWhat goes first, and Ciphey only searches what pyWhat doesn’t know", async () => {
  const page = await open("");
  try {
    await engineReady(page);
    // Count the searches Ciphey is asked for, and hold pyWhat's answer back as a slow machine does
    await page.evaluate(() => {
      window.__searches = 0;
      const post = Worker.prototype.postMessage;
      Worker.prototype.postMessage = function (message, ...rest) {
        if (message?.type === "decode") window.__searches++;
        if (message?.type === "identify") setTimeout(() => post.call(this, message, ...rest), 1500);
        else post.call(this, message, ...rest);
      };
    });
    await page.click('#examples [data-example="aws"]');
    await page.waitForFunction(() => document.getElementById("progress-text").textContent === "Identifying…" && !document.getElementById("progress").hidden, { timeout: 5_000 });
    const known = await decodeResult(page);
    const searches = await page.evaluate(() => window.__searches);
    assert(/Amazon Web Services/.test(known.title) && searches === 0, `${known.title}; Ciphey was asked ${searches} times`);
    await submit(page, "Server log: 10.0.0.7 sent mail to sam@example.com yesterday evening");
    await new Promise((r) => setTimeout(r, 700));
    const early = await page.evaluate(() => [window.__searches, document.getElementById("progress-text").textContent]);
    assert(early[0] === 0 && early[1] === "Identifying…", `before pyWhat answered: ${early}`);
    await decodeResult(page);
    await page.waitForSelector("#answer .inside", { timeout: 30_000 });
    assert((await page.evaluate(() => window.__searches)) === 1, "Ciphey didn’t search what pyWhat didn’t know");
    // Later redraws leave the answer's buttons, and the focus, where they are
    const share = await page.$("#share");
    await share.focus();
    await page.click("#path-only");
    await share.focus();
    await new Promise((r) => setTimeout(r, 300));
    const state = await share.evaluate((el) => [el.isConnected, document.activeElement === el]);
    assert(state[0] && state[1], `still on the page, still focused: ${state}`);
    // Stop works while pyWhat is still looking
    await submit(page, "kq8vZ2mXw!9tLr# zz");
    await page.click("#stop");
    const stopped = await decodeResult(page, 5_000);
    assert(/The search was stopped/.test(stopped.title ?? ""), `after Stop: ${stopped.title}`);
    await new Promise((r) => setTimeout(r, 1800));
    assert((await page.evaluate(() => window.__searches)) === 1, "a stopped text was searched anyway");
    return "a known format isn’t searched; the rest is, after pyWhat";
  } finally {
    await page.closeAll();
  }
});

await check("home: Enter identifies, and Shift+Enter makes a new line", async () => {
  const shift = async () => {
    await decode.keyboard.down("Shift");
    await decode.keyboard.press("Enter");
    await decode.keyboard.up("Shift");
  };
  const box = () => decode.evaluate(() => [document.getElementById("input").value, document.getElementById("view-new").hidden]);
  // New puts the focus in the box
  await decode.click("#new");
  await decode.keyboard.type("The quick brown fox");
  await shift();
  await decode.keyboard.type("jumps over the lazy dog");
  const typed = await box();
  assert(typed[0] === "The quick brown fox\njumps over the lazy dog" && !typed[1], `after Shift+Enter: ${JSON.stringify(typed)}`);
  await decode.keyboard.press("Enter");
  const sent = await box();
  assert(sent[0] === typed[0] && sent[1], `after Enter: ${JSON.stringify(sent)}`);
  const r = await decodeResult(decode);
  assert(r.plaintext === typed[0], `got ${JSON.stringify(r.plaintext ?? r.title)}`);
  // Enter in an empty box says what is missing, as the button does
  await decode.click("#new");
  await decode.keyboard.press("Enter");
  const empty = await box();
  assert(empty[0] === "" && !empty[1] && /Paste some text/.test(await text(decode, "#input-error")), `Enter in an empty box: ${JSON.stringify(empty)}`);
  return "one new line, then a search";
});

await check("home: Ctrl+Enter identifies, and the share dialog warns and links", async () => {
  await decode.click("#new");
  await setValue(decode, "#input", "aGVsbG8gdGhlcmUgZ2VuZXJhbA==");
  await decode.focus("#input");
  await decode.keyboard.down("Control");
  await decode.keyboard.press("Enter");
  await decode.keyboard.up("Control");
  const r = await decodeResult(decode);
  assert(r.plaintext === "hello there general", `got ${r.plaintext ?? r.title}`);
  await decode.click("#share");
  await decode.waitForSelector("#share-dialog[open]");
  const url = await decode.$eval("#share-url", (el) => el.value);
  assert(url === previewUrl("aGVsbG8gdGhlcmUgZ2VuZXJhbA==", "hello there general"), `link ${url}`);
  const warning = await text(decode, "#share-warning");
  assert(/secrets/.test(warning), "no warning about secrets");
  assert(/sent to Ciphey’s preview server/.test(warning), "it doesn’t say that the text is sent to a server");
  const display = await decode.$eval("#share-warning", (el) => getComputedStyle(el).display);
  assert(display === "block", `the warning is laid out as ${display} (one paragraph is block)`);
  await decode.keyboard.press("Escape");
  await decode.waitForFunction(() => !document.getElementById("share-dialog").open);
  // Text that is its own answer has no plaintext to show
  await submit(decode, "The weather in Edinburgh is lovely at this time of year.");
  await decodeResult(decode);
  await decode.click("#share");
  const own = await decode.$eval("#share-url", (el) => el.value);
  assert(own === previewUrl("The weather in Edinburgh is lovely at this time of year."), `link to plaintext ${own}`);
  await decode.keyboard.press("Escape");
  await decode.waitForFunction(() => !document.getElementById("share-dialog").open);
  return url;
});

await check("home: See every match hands the text over through sessionStorage, not the URL", async () => {
  const log = "Server log: 10.0.0.7 sent mail to sam@example.com yesterday evening";
  await submit(decode, log);
  await decodeResult(decode);
  const link = await decode.waitForSelector('#answer .inside a[href="identify/"]', { timeout: 20_000 });
  await Promise.all([decode.waitForNavigation({ waitUntil: "load" }), link.click()]);
  await engineReady(decode);
  const state = await decode.evaluate(() => ({
    url: location.href,
    text: document.getElementById("text").value,
    stored: sessionStorage.getItem("ciphey-handoff"),
  }));
  assert(state.text === log, `Identify has ${state.text}`);
  assert(!state.url.includes("Server") && !state.url.includes("#"), `the URL carries it: ${state.url}`);
  assert(state.stored === null, "the hand-off stayed in sessionStorage");
  // And back: decode it with Ciphey, offered when nothing is found, fills in the box
  await setValue(decode, "#text", "zzzz");
  await decode.waitForSelector("#matches-none:not([hidden])", { timeout: 20_000 });
  await Promise.all([decode.waitForNavigation({ waitUntil: "load" }), decode.click("#decode-link")]);
  const back = await decode.$eval("#input", (el) => el.value);
  assert(back === "zzzz", `the box has ${back}`);
  return "handed over both ways, then removed";
});
await decode.closeAll();

await check("home: a share link opens, runs its search, and leaves the address bar with New", async () => {
  const example = EXAMPLES.find((e) => e.id === "ctf-flag");
  const page = await open(`#input=${encodeURIComponent(example.input)}&timeout=7&crib=${encodeURIComponent("flag\\{")}`);
  try {
    const r = await decodeResult(page, 60_000);
    assert(r.plaintext === example.plaintext, `got ${r.plaintext ?? r.title}`);
    assert(r.title === "Decoded: matches the known pattern", `its crib wasn’t used: ${r.title}`);
    // Shared again, the link has the same options
    await page.click("#share");
    const url = await page.$eval("#share-url", (el) => el.value);
    assert(url === `${previewUrl(example.input, example.plaintext)}&timeout=7&c=${base64url("flag\\{")}`, `link ${url}`);
    await page.click("#share-close");
    // Its options are its own: they don't become this browser's settings
    const mine = await page.evaluate(() => localStorage.getItem("ciphey-settings"));
    assert(mine === null, `settings saved: ${mine}`);
    await page.click("#new");
    const hash = await page.evaluate(() => location.hash);
    assert(hash === "", `the hash stayed: ${hash.slice(0, 40)}`);
    return r.path;
  } finally {
    await page.closeAll();
  }
});

await check("home: a share link with an encrypted sentence that was reversed is solved in the default time", async () => {
  // Affine (a = 25, b = 6), then reversed: names, a typing mistake and no spaces
  const page = await open("#input=zoybkgpeotgfyzeydtgtcewyzeomipywbsocugtczncpgngzk");
  try {
    const r = await decodeResult(page, 60_000);
    assert(r.plaintext === "whatarethenamesofkiryuschikcenandichibanscrawfish", `got ${r.plaintext ?? r.title}`);
    assert(/Reverse > Affine/.test(r.path), `by ${r.path}`);
    return r.path;
  } finally {
    await page.closeAll();
  }
});

await check("home: a pair of ciphers is solved in the deep pass, and the details say so", async () => {
  // A rail fence, then Affine. More than the default time, for a busy machine
  const page = await open("#input=crhdememuemrfzncahbfrmmggutmasdmzbrdmgtmq&timeout=40");
  try {
    const r = await decodeResult(page, 60_000);
    assert(r.plaintext === "maybeevenifyouhaventbeenthereforalongtime", `got ${r.plaintext ?? r.title}`);
    assert(/Rail fence > Affine/.test(r.path), `by ${r.path}`);
    await page.click("#details-open");
    await detailsReady(page);
    const details = await page.evaluate(() => document.getElementById("details").textContent);
    assert(details.includes("Not certain. Check that it makes sense"), "the details don't say that it isn't certain");
    return r.path;
  } finally {
    await page.closeAll();
  }
});

await check("home: the clock waits for Ciphey to load (a share link on a slow connection)", async () => {
  const context = await browser.createBrowserContext();
  const page = await context.newPage();
  try {
    const cdp = await page.createCDPSession();
    await cdp.send("Network.enable");
    await cdp.send("Network.emulateNetworkConditions", { offline: false, latency: 60, downloadThroughput: (6e6 / 8) | 0, uploadThroughput: (1e6 / 8) | 0 });
    const example = EXAMPLES.find((e) => e.id === "base64x3");
    await page.goto(`${base}#input=${encodeURIComponent(example.input)}&timeout=3`, { waitUntil: "load" });
    const seen = new Set();
    let firstAfterLoad = null;
    // The module is about 3 MB: 5 s
    for (let i = 0; i < 600; i++) {
      const s = await page.evaluate(() => {
        const bar = document.getElementById("progress-bar");
        const searching = !document.getElementById("progress").hidden;
        return [document.getElementById("progress-text").textContent, document.querySelector("#answer .answer__text") !== null, searching && !bar.hidden ? bar.value : null, searching && bar.hidden === document.getElementById("progress-wait").hidden];
      });
      seen.add(s[0].replace(/[\d,]+ texts?/, "N texts"));
      // The bar is the part of the 3 seconds that is used
      const at = s[2] === null ? null : s[2] * 3;
      if (at !== null && firstAfterLoad === null) firstAfterLoad = at;
      assert(!s[3], "the spinner and the bar are shown together, or neither is");
      if (s[1]) break;
      await new Promise((r) => setTimeout(r, 50));
    }
    assert([...seen].some((x) => /Loading Ciphey…/.test(x)), `never said it was loading: ${[...seen].join(" | ")}`);
    // Once loaded, the clock starts from nothing: its first reading is well under the limit
    assert(firstAfterLoad !== null && firstAfterLoad < 1.5, `first reading after loading: ${firstAfterLoad} s`);
    const r = await page.evaluate(() => document.querySelector("#answer .answer__text")?.textContent);
    assert(r === example.plaintext, `got ${r}`);
    return [...seen].join(" | ").slice(0, 120);
  } finally {
    await context.close();
  }
});

// --- The languages besides English ----------------------------------------------------------
// They load after Ciphey (src/shell/languages.ts). `languages` in open() stands between the page and
// their file

const inBase64 = (plain) => Buffer.from(plain).toString("base64");
/** With English only, Ciphey reads this as "Mob aid a sodot". */
const PORTUGUESE = "Bom dia a todos";
/** With English only, nothing. */
const RUSSIAN = "Завтра утром мы поедем на поезде в Москву.";
const SIGN_IN = "<!doctype html><title>Sign in to this network</title>";
/** The file of languages, held back until `now()`. */
function late() {
  let now;
  const until = new Promise((resolve) => (now = resolve));
  return { now, languages: async (r) => (await until, r.continue()) };
}
/** Opens `path` when only Ciphey itself has loaded. */
async function onEnglish(languages, fn, path = "", options = {}) {
  const page = await open(path, { ...options, languages });
  try {
    await page.waitForFunction(() => performance.getEntriesByName("ciphey-ready").length > 0, { timeout: 60_000 });
    return await fn(page);
  } finally {
    await page.closeAll();
  }
}
const under = (page) =>
  page.evaluate(() => ({
    languages: document.querySelector("#english-only")?.textContent ?? null,
    note: document.querySelector("#early")?.textContent ?? null,
    others: [...document.querySelectorAll(".others__item code")].map((el) => el.textContent),
  }));
/** Waits until nothing is left to search in the other languages. */
async function inEveryLanguage(page) {
  await page.waitForFunction(() => performance.getEntriesByName("ciphey-languages").length > 0 && !document.querySelector("#english-only") && document.getElementById("progress").hidden, { timeout: 40_000 });
  return { ...(await decodeResult(page)), ...(await under(page)) };
}
const loadLanguages = (page) => page.$$eval("#english-only button", (els) => els.find((el) => el.textContent === "Load Languages").click());

await check("languages: Ciphey finds English before they’re there, and says that it only looked for that", () => {
  const { now, languages } = late();
  return onEnglish(languages, async (page) => {
    await submit(page, inBase64("hello there general"));
    const first = await decodeResult(page);
    const said = await under(page);
    assert(first.plaintext === "hello there general", `got ${first.plaintext ?? first.title}`);
    assert(/^Only English was looked for so far/.test(said.languages), `says ${said.languages}`);
    now();
    const r = await inEveryLanguage(page);
    assert(r.plaintext === first.plaintext && r.note === null && r.others.length === 0, `then ${JSON.stringify(r)}`);
    return first.path;
  });
});

await check("languages: a shared link gets another answer once they’re there, and the page says so", () => {
  const { now, languages } = late();
  return onEnglish(
    languages,
    async (page) => {
      const first = await decodeResult(page);
      assert(first.plaintext === "Mob aid a sodot" && (await under(page)).languages, `at first ${first.plaintext ?? first.title}`);
      now();
      const r = await inEveryLanguage(page);
      assert(r.plaintext === PORTUGUESE && r.title === "Decoded: Words (Portuguese)", `then ${r.title}: ${r.plaintext}`);
      assert(/^This answer was found once the other languages had loaded\. The one before it is under Other Answers\.$/.test(r.note), `says ${r.note}`);
      assert(r.others.includes(first.plaintext), `others: ${r.others}`);
      return r.note;
    },
    `#input=${encodeURIComponent(inBase64(PORTUGUESE))}`,
  );
});

await check("languages: a search that is running when they come starts again with them", () => {
  const { now, languages } = late();
  return onEnglish(
    languages,
    async (page) => {
      await settings(page, { timeout: 60 });
      await submit(page, inBase64(RUSSIAN), NEVER);
      await tried(page);
      now();
      await page.waitForFunction(() => window.__budgets.length === 2, { timeout: 30_000 });
      await page.keyboard.press("Escape");
      await decodeResult(page);
      // Whoever stops it doesn't want it to start once more
      await new Promise((r) => setTimeout(r, 500));
      const searches = await page.evaluate(() => window.__budgets.length);
      assert(searches === 2 && (await under(page)).languages === null, `${searches} searches`);
      return `${searches} searches`;
    },
    "",
    { budget: 512 },
  );
});

await check("languages: an answer that a running search had already shown is kept, and the new one announced", () => {
  const { now, languages } = late();
  return onEnglish(languages, async (page) => {
    await settings(page, { timeout: 60, every: true });
    await submit(page, inBase64(PORTUGUESE));
    const answer = (plain) => page.waitForFunction((p) => document.querySelector("#answer .answer__text")?.textContent === p, { timeout: 30_000 }, plain);
    await answer("Mob aid a sodot");
    now();
    await answer(PORTUGUESE);
    await page.keyboard.press("Escape");
    const r = { ...(await decodeResult(page)), ...(await under(page)) };
    assert(r.plaintext === PORTUGUESE && /once the other languages had loaded/.test(r.note) && r.others.includes("Mob aid a sodot"), `then ${JSON.stringify(r)}`);
    return r.note;
  });
});

await check("languages: without them English still works, the page says what is missing, and Load Languages brings them", async () => {
  // Not to be had, and then a network's sign-in page in their place
  let answer = (r) => r.abort("failed");
  return onEnglish(
    (r) => answer(r),
    async (page) => {
      await submit(page, inBase64("hello there general"));
      const english = await decodeResult(page);
      assert(english.plaintext === "hello there general", `got ${english.plaintext ?? english.title}`);
      await submit(page, inBase64(RUSSIAN));
      const none = await decodeResult(page);
      const missing = (await under(page)).languages;
      assert(none.plaintext === null && /^Only answers in English can be found\. The other languages, .* didn’t load\./.test(missing), `says ${missing}`);
      await axe(page, "the languages are missing");
      const { overflow, out } = await sideways(page);
      assert(overflow <= 0, `the page scrolls sideways by ${overflow} px (${out})`);

      answer = (r) => r.respond({ status: 200, contentType: "text/html", body: SIGN_IN });
      await loadLanguages(page);
      const focus = await page.evaluate(() => document.activeElement.id);
      assert(focus === "result-title", `the focus is on ${focus}`);
      await page.waitForFunction(() => document.getElementById("progress").hidden && document.querySelector("#english-only button"), { timeout: 40_000 });

      answer = (r) => r.continue();
      await loadLanguages(page);
      const r = await inEveryLanguage(page);
      assert(r.plaintext === RUSSIAN && /once the other languages had loaded/.test(r.note), `then ${JSON.stringify(r)}`);
      return missing;
    },
    "",
    { width: 390, height: 844, quiet: true },
  );
});

await check("languages: a text from the history that was only searched for English is searched again", () => {
  let there = false;
  return onEnglish(
    (r) => (there ? r.continue() : r.abort("failed")),
    async (page) => {
      await submit(page, inBase64(RUSSIAN));
      await decodeResult(page);
      there = true;
      await page.reload({ waitUntil: "load" });
      await engineReady(page);
      await page.click("#history-list button");
      const r = await inEveryLanguage(page);
      assert(r.plaintext === RUSSIAN, `got ${r.plaintext ?? r.title}`);
      return r.title;
    },
    "",
    { quiet: true },
  );
});

await check("languages: once they’re there, a search and the panel need no connection", () =>
  onHome(
    async (page) => {
      const missed = [];
      page.on("requestfailed", (r) => missed.push(r.url()));
      await page.setOfflineMode(true);
      await submit(page, inBase64(RUSSIAN));
      const r = await decodeResult(page);
      assert(r.plaintext === RUSSIAN, `got ${r.plaintext ?? r.title}`);
      await page.$eval("#graph .box", (el) => el.click());
      await page.waitForFunction((plain) => document.getElementById("panel").textContent.includes(plain), { timeout: 30_000 }, RUSSIAN.slice(0, 20));
      // The tab's icon and what is only for show may be missing
      const needed = missed.filter((url) => /\.(js|wasm|bin|css)$/.test(url));
      assert(needed.length === 0, `it asked for ${needed}`);
      return r.title;
    },
    { quiet: true },
  ),
);

await check("languages: the panel’s decoders wait for them", () => {
  const { now, languages } = late();
  return onEnglish(languages, async (page) => {
    await submit(page, inBase64(RUSSIAN), NEVER);
    await page.waitForSelector("#graph .box");
    await page.keyboard.press("Escape");
    await decodeResult(page);
    await page.$eval("#graph .box", (el) => el.click());
    now();
    await page.waitForFunction((plain) => document.getElementById("panel").textContent.includes(plain), { timeout: 60_000 }, RUSSIAN.slice(0, 20));
    return "found in the panel";
  });
});

await check("home: a failed download says so, offers Try again, and recovers", async () => {
  const context = await browser.createBrowserContext();
  const page = await context.newPage();
  try {
    // The worker's requests go through the page's interception too
    let block = true;
    await page.setRequestInterception(true);
    page.on("request", (r) => (block && r.url().endsWith(".wasm") ? r.abort("failed") : r.continue()));
    await page.goto(base, { waitUntil: "load" });
    await submit(page, "aGVsbG8gdGhlcmUgZ2VuZXJhbA==");
    await page.waitForFunction(() => /didn’t load/.test(document.querySelector("#answer .notice__title")?.textContent ?? ""), { timeout: 20_000 });
    const status = await text(page, "#answer .notice");
    assert(/Couldn’t download Ciphey/.test(status), `status: ${status}`);
    assert(/Try Again/.test(status), `status: ${status}`);
    block = false;
    const [again] = await page.$$("xpath/.//div[@id='answer']//button[contains(., 'Try Again')]");
    assert(again, "no Try again in the result");
    await again.click();
    const r = await decodeResult(page, 30_000);
    assert(r.plaintext === "hello there general", `after Try again: ${r.plaintext ?? r.title}`);
    return status.replace(/\s+/g, " ").slice(0, 80);
  } finally {
    await context.close();
  }
});

/**
 * Tabs through `path` from the skip link, and checks that every stop looks different focused
 * (a ring of 2 px or more, or another change) from how it looks unfocused.
 */
async function keyboardPass(path, tabs, saved) {
  const page = await open(path, { saved });
  try {
    await engineReady(page);
    await page.keyboard.press("Tab");
    const first = await page.evaluate(() => document.activeElement?.className);
    assert(first === "skip-link", `first stop is ${first}`);
    await page.keyboard.press("Enter");
    const stops = [];
    for (let i = 0; i < tabs; i++) {
      await page.keyboard.press("Tab");
      stops.push(
        await page.evaluate(() => {
          const el = document.activeElement;
          const look = (s) => [s.outlineStyle, s.outlineWidth, s.outlineColor, s.boxShadow, s.borderColor].join("|");
          const focused = getComputedStyle(el);
          const ring = focused.outlineStyle !== "none" && parseFloat(focused.outlineWidth) >= 2;
          const label = el.id || el.dataset.example || el.textContent.trim().slice(0, 20) || el.tagName;
          const on = look(focused);
          // A segmented radio shows its ring on its label, and the text to decode and the crib on their boxes
          const holder = el.matches(".segmented input") ? el.nextElementSibling : el.matches("textarea") ? el.closest(".composer, .ai__composer") : el.matches("#crib") ? el.closest(".crib") : null;
          const shown = holder && getComputedStyle(holder);
          const labelRing = shown ? shown.outlineStyle !== "none" && parseFloat(shown.outlineWidth) >= 2 : false;
          el.blur();
          const off = look(getComputedStyle(el));
          el.focus({ focusVisible: true });
          return { label, visible: (ring && on !== off) || labelRing };
        }),
      );
    }
    const invisible = stops.filter((s) => !s.visible).map((s) => s.label);
    assert(invisible.length === 0, `no visible focus on ${invisible.join(", ")}`);
    return stops.map((s) => s.label);
  } finally {
    await page.closeAll();
  }
}

await check("home: a search started while a step is stuck runs on the new worker", async () => {
  const page = await open("");
  try {
    await engineReady(page);
    await submit(page, LONG);
    await tried(page);
    // The worker is in a long step: this search waits behind it until the page replaces it
    await submit(page, "aGVsbG8gdGhlcmUgZ2VuZXJhbA==");
    const r = await decodeResult(page, 30_000);
    assert(r.plaintext === "hello there general", `got ${r.plaintext ?? r.title}`);
    return r.path;
  } finally {
    await page.closeAll();
  }
});

/**
 * A search that goes on until it has used the memory it may: a crib that never matches, a long
 * limit. What waits in its queue is capped at 256 MiB, under the smallest budget the page gives,
 * so these checks lower the budget to reach it.
 */
async function memorySearch(page, input = "kq8vZ2mXw!9tLr#", every = false) {
  await engineReady(page);
  await settings(page, every ? { timeout: 60, every } : { timeout: 60 });
  await submit(page, input, every ? undefined : NEVER);
}

await check("home: on a small device the search stops on memory, keeps what it found, and gets a fresh worker", async () => {
  const page = await open("", { deviceMemory: 2, budget: 192 });
  try {
    const t0 = Date.now();
    await memorySearch(page, "aGVsbG8gdGhlcmUgZ2VuZXJhbA==", true);
    const watching = restartsWithin(page, 40_000);
    const r = await decodeResult(page, 40_000);
    const secs = (Date.now() - t0) / 1000;
    const hint = await page.$eval("#answer", (el) => el.querySelector("#early")?.textContent ?? "");
    assert(r.plaintext === "hello there general", `the plaintext found is gone: ${r.plaintext ?? r.title}`);
    assert(/to stay within the browser’s memory/.test(hint), `it didn’t stop on memory: ${hint}`);
    const [asked] = await page.evaluate(() => window.__budgets);
    assert(asked === 512, `a 2 GB device got a budget of ${asked} MiB`);
    assert(secs < 35, `took ${secs} s`);
    assert(await watching, "no fresh worker after the memory stop");
    return `${hint.slice(0, 70)} (${secs.toFixed(1)} s)`;
  } finally {
    await page.closeAll();
  }
});

await check("home: a phone with no deviceMemory gets the small budget", async () => {
  const iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1";
  const page = await open("", { deviceMemory: null, budget: 192, userAgent: iphone, width: 390, height: 844 });
  try {
    const hint = await text(page, "#file-note");
    assert(/up to 16,000 characters/.test(hint), `input limit shown as ${hint}`);
    await memorySearch(page);
    const r = await decodeResult(page, 40_000);
    assert(/before the browser ran out of memory/.test(r.title ?? ""), `got ${r.title}`);
    const [asked] = await page.evaluate(() => window.__budgets);
    assert(asked === 512, `a phone got a budget of ${asked} MiB`);
    return r.title;
  } finally {
    await page.closeAll();
  }
});

await check("home: when the browser refuses memory, it says so (not a crib, not a bug) and keeps the plaintexts", async () => {
  // V8 lets the module grow to 192 MiB only, under the page's 2 GiB budget
  const small = await puppeteer.launch({
    executablePath: chrome,
    headless: true,
    args: ["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--js-flags=--wasm-max-mem-pages=3072"],
  });
  try {
    const page = await open("", { on: small, deviceMemory: 8 });
    try {
      await memorySearch(page, "aGVsbG8gdGhlcmUgZ2VuZXJhbA==", true);
      const r = await decodeResult(page, 60_000);
      const said = await page.evaluate(() => [...document.querySelectorAll("#early, #answer .notice")].map((e) => e.textContent).join(" | "));
      assert(r.plaintext === "hello there general", `the plaintexts are gone: ${said}`);
      assert(/ran out of memory/.test(said), `it says ${said}`);
      assert(!/crib/i.test(said), "it blamed the crib");
      return said.slice(0, 100);
    } finally {
      await page.closeAll();
    }
  } finally {
    await small.close();
  }
});

await check("home: keyboard focus is visible on every stop, skip link first", async () => {
  const order = await keyboardPass("", 14);
  const want = ["input", "crib", "crib-regex", "open-file", "identify", "jwt", "base64x3"];
  for (const id of want) assert(order.includes(id), `${id} isn’t reachable: ${order.join(" > ")}`);
  assert(want.every((id, i) => i === 0 || order.indexOf(want[i - 1]) < order.indexOf(id)), `order ${order.join(" > ")}`);
  return order.join(" > ");
});

await check("identify and language: keyboard focus is visible on every stop", async () => {
  const a = await keyboardPass("identify/", 12);
  const b = await keyboardPass("language/", 10);
  for (const id of ["text", "open-file"]) assert(a.includes(id), `identify: ${id} isn’t reachable: ${a.join(" > ")}`);
  assert(b.includes("text") && b.includes("sens-medium"), `language: ${b.join(" > ")}`);
  return `${a.length} + ${b.length} stops`;
});

await check("ai: keyboard focus is visible on every stop", async () => {
  const stops = await keyboardPass("ai/", 14);
  for (const id of ["service", "key", "show-key", "model", "check", "input", "start"]) assert(stops.includes(id), `${id} isn’t reachable: ${stops.join(" > ")}`);
  return stops.join(" > ");
});

await check("chat: keyboard focus is visible on every stop", async () => {
  const stops = await keyboardPass("chat/", 16);
  for (const id of ["model-button", "temporary", "more", "message", "open-file", "open-commands", "send", "base64", "unknown"]) assert(stops.includes(id), `${id} isn’t reachable: ${stops.join(" > ")}`);
  return stops.join(" > ");
});

const EVANGELION = ["evangelion", "nerv"];
for (const theme of ["tron-legacy", ...EVANGELION, "miku", "barbie", "lumon"]) {
  await check(`${theme}: keyboard focus is visible on every stop`, async () => {
    const stops = [];
    for (const path of ["", "identify/", "language/"]) stops.push(...(await keyboardPass(path, 10, theme)));
    return `${stops.length} stops`;
  });
}

await check("default: its fonts are on every page, no flags on the identify page, and only the shapes in the command line’s themes", async () => {
  const seen = [];
  for (const [saved, ours] of [[undefined, true], ["dark", true], ["darcula", false], ["miku", null]]) {
    const page = await open("", { saved });
    try {
      await engineReady(page);
      const look = () =>
        page.evaluate(async () => {
          await document.fonts.ready;
          const before = getComputedStyle(document.getElementById("view-new"), "::before");
          return {
            fonts: performance.getEntriesByType("resource").filter((r) => r.name.includes("atkinson")).length,
            text: getComputedStyle(document.body).fontFamily.includes("Atkinson Hyperlegible Next") && getComputedStyle(document.getElementById("input")).fontFamily.includes("Atkinson Hyperlegible Mono"),
            flags: before.content !== "none",
          };
        });
      const home = await look();
      const themed = ours !== null;
      assert(home.text === themed && home.fonts === (themed ? 2 : 0) && (ours === null || !home.flags), `${saved ?? "match device"}: ${JSON.stringify(home)}`);
      seen.push(`${saved ?? "match device"}`);
      if (ours !== true) continue;
      // Not on a phone either, before or after a first visit
      await page.setViewport({ width: 390, height: 844, deviceScaleFactor: 1 });
      assert(!(await look()).flags, "flags on a phone");
      await submit(page, EXAMPLES.find((x) => x.id === "morse").input);
      await decodeResult(page, 30_000);
      await page.click("#new");
      assert(!(await look()).flags, "the flags are back after the first visit");
    } finally {
      await page.closeAll();
    }
  }
  return seen.join(", ");
});

await check("tron: picked in the settings, it’s on every page and after a reload, and its fonts load only then", async () => {
  const page = await open("");
  const look = () =>
    page.evaluate(async () => {
      await document.fonts.ready;
      return {
        theme: document.documentElement.dataset.theme,
        font: getComputedStyle(document.body).fontFamily.includes("Chakra Petch"),
        scanlines: getComputedStyle(document.body, "::after").content !== "none",
        grid: getComputedStyle(document.body, "::before").content !== "none",
        files: performance.getEntriesByType("resource").filter((r) => /chakra-petch|share-tech-mono/.test(r.name)).length,
      };
    });
  const isTron = (s) => s.theme === "tron-legacy" && s.font && s.scanlines && s.grid && s.files > 0;
  try {
    await engineReady(page);
    await page.click("#open-settings");
    // The samples of the Tron themes are on the page now
    const plain = await look();
    assert(!plain.theme && !plain.font && !plain.scanlines && !plain.grid && plain.files === 0, `before: ${JSON.stringify(plain)}`);
    await page.click('#themes input[value="tron-legacy"]');
    const picked = await look();
    assert(isTron(picked), `picked: ${JSON.stringify(picked)}`);
    for (const path of ["", "identify/", "language/"]) {
      await page.goto(base + path, { waitUntil: "load" });
      const s = await look();
      assert(isTron(s), `${path || "home"}: ${JSON.stringify(s)}`);
    }
    await page.goto(base, { waitUntil: "load" });
    await page.click("#open-settings");
    await page.click('#themes input[value="dark"]');
    const after = await look();
    assert(after.theme === "dark" && !after.font && !after.scanlines && !after.grid, `Dark after it: ${JSON.stringify(after)}`);
    return `${picked.files} font files`;
  } finally {
    await page.closeAll();
  }
});

await check("evangelion: picked in the settings, both are on every page and after a reload, and their font loads only then", async () => {
  const page = await open("");
  const look = () =>
    page.evaluate(async () => {
      await document.fonts.ready;
      const top = document.querySelector(".sidebar, .site-header");
      return {
        theme: document.documentElement.dataset.theme,
        titles: getComputedStyle(document.querySelector("h1")).fontFamily.includes("Noto Serif ExtraCondensed"),
        stripes: getComputedStyle(top).backgroundImage.includes("repeating-linear-gradient"),
        honeycomb: getComputedStyle(document.body, "::before").backgroundImage.includes("hexagons"),
        font: performance.getEntriesByType("resource").some((r) => r.name.includes("noto-serif")),
      };
    });
  const is = (s, theme) => s.theme === theme && s.titles && s.font && s.stripes === (theme === "evangelion") && s.honeycomb === (theme === "evangelion");
  try {
    await engineReady(page);
    await page.click("#open-settings");
    // The samples of both are on the page now
    const plain = await look();
    assert(!plain.theme && !plain.titles && !plain.stripes && !plain.honeycomb && !plain.font, `before: ${JSON.stringify(plain)}`);
    for (const theme of EVANGELION) {
      await page.goto(base, { waitUntil: "load" });
      await page.click("#open-settings");
      await page.click(`#themes input[value="${theme}"]`);
      const picked = await look();
      assert(is(picked, theme), `picked: ${JSON.stringify(picked)}`);
      for (const path of ["", "identify/", "language/", "privacy.html"]) {
        await page.goto(base + path, { waitUntil: "load" });
        const s = await look();
        assert(is(s, theme), `${path || "home"}: ${JSON.stringify(s)}`);
      }
    }
    return EVANGELION.join(", ");
  } finally {
    await page.closeAll();
  }
});

await check("miku: picked in the settings, it’s on every page and after a reload, its fonts load only then, and the steps are on a piano roll", async () => {
  const page = await open("");
  const look = () =>
    page.evaluate(async () => {
      await document.fonts.ready;
      const tail = document.querySelector("#view-new, .chat--new .chat, .page");
      return {
        theme: document.documentElement.dataset.theme,
        font: getComputedStyle(document.body).fontFamily.includes("M PLUS Rounded 1c"),
        tails: ["::before", "::after"].filter((side) => getComputedStyle(tail, side).backgroundImage.includes("tail")).length,
        files: performance.getEntriesByType("resource").filter((r) => r.name.includes("m-plus-rounded")).length,
      };
    });
  const is = (s) => s.theme === "miku" && s.font && s.tails === 2 && s.files > 0;
  try {
    await page.setViewport({ width: 1600, height: 900 });
    await engineReady(page);
    await page.click("#open-settings");
    // The theme's sample is on the page now
    const plain = await look();
    assert(!plain.theme && !plain.font && !plain.tails && !plain.files, `before: ${JSON.stringify(plain)}`);
    await page.click('#themes input[value="miku"]');
    const picked = await look();
    assert(is(picked), `picked: ${JSON.stringify(picked)}`);
    for (const path of ["", "chat/", "identify/", "language/", "ai/", "privacy.html"]) {
      await page.goto(base + path, { waitUntil: "load" });
      const s = await look();
      assert(is(s), `${path || "home"}: ${JSON.stringify(s)}`);
      const { overflow } = await sideways(page);
      assert(overflow <= 0, `${path || "home"}: the tails make it scroll sideways by ${overflow} px`);
    }

    // The steps, in a window that's too small for them: the keyboard stays where it is
    await page.goto(base, { waitUntil: "load" });
    await page.setViewport({ width: 700, height: 700 });
    await engineReady(page);
    await submit(page, EXAMPLES.find((e) => e.id === "base64x3").input);
    await decodeResult(page);
    const keyboard = await page.evaluate(() => {
      const graph = document.getElementById("graph");
      const sizer = graph.querySelector(".graph__sizer");
      const keys = getComputedStyle(sizer, "::before");
      graph.scrollTo(0, 0);
      const { scrollWidth, scrollHeight } = graph;
      return {
        roll: getComputedStyle(graph).backgroundImage.includes("roll"),
        sticky: keys.position === "sticky" && keys.backgroundImage.includes("keys"),
        // It covers the roll from top to bottom, and doesn't make the pane scroll further
        fits: Math.abs(parseFloat(keys.height) - (sizer.offsetHeight + 36)) < 1 && scrollHeight <= Math.max(graph.clientHeight, sizer.offsetHeight + 36) && scrollWidth <= Math.max(graph.clientWidth, sizer.offsetWidth + 36),
      };
    });
    assert(keyboard.roll && keyboard.sticky && keyboard.fits, `the steps: ${JSON.stringify(keyboard)}`);
    return `${picked.files} font files`;
  } finally {
    await page.closeAll();
  }
});

await check("barbie: picked in the settings, it’s on every page and after a reload, its fonts load only then, and the box is a mirror", async () => {
  const page = await open("", { theme: "dark" });
  const look = () =>
    page.evaluate(async () => {
      await document.fonts.ready;
      const side = document.querySelector("#view-new, .chat--new .chat, .page");
      return {
        theme: document.documentElement.dataset.theme,
        fonts: getComputedStyle(document.body).fontFamily.includes("Figtree") && getComputedStyle(document.querySelector("h1")).fontFamily.includes("Pacifico"),
        charms: ["::before", "::after"].filter((s) => getComputedStyle(side, s).backgroundImage.includes("charms")).length,
        files: performance.getEntriesByType("resource").filter((r) => /figtree|pacifico/.test(r.name)).length,
      };
    });
  const is = (s) => s.theme === "barbie" && s.fonts && s.charms === 2 && s.files === 2;
  const frame = () => page.$eval("#input", (el) => [getComputedStyle(el).borderImageSource, getComputedStyle(el).borderTopColor]);
  try {
    await page.setViewport({ width: 1600, height: 900 });
    await engineReady(page);
    await page.click("#open-settings");
    // The theme's sample is on the page now
    const plain = await look();
    assert(!plain.theme && !plain.fonts && !plain.charms && !plain.files, `before: ${JSON.stringify(plain)}`);
    await page.click('#themes input[value="barbie"]');
    const picked = await look();
    assert(is(picked), `picked: ${JSON.stringify(picked)}`);
    for (const path of ["", "chat/", "identify/", "language/", "ai/", "privacy.html"]) {
      await page.goto(base + path, { waitUntil: "load" });
      const s = await look();
      assert(is(s), `${path || "home"}: ${JSON.stringify(s)}`);
      const { overflow } = await sideways(page);
      assert(overflow <= 0, `${path || "home"}: the charms make it scroll sideways by ${overflow} px`);
    }

    // The mirror's frame gives way to a red one when there's nothing to identify
    await page.goto(base, { waitUntil: "load" });
    await engineReady(page);
    assert(/mirror/.test((await frame())[0]), `the box’s frame: ${await frame()}`);
    await page.click("#identify");
    await page.waitForFunction(() => getComputedStyle(document.getElementById("input")).borderTopColor === "rgb(196, 0, 47)", { timeout: 5_000 });
    assert((await frame())[0] === "none", `an empty box’s frame: ${await frame()}`);

    // It's a light theme, so the button on the other pages offers the dark one
    await page.goto(`${base}identify/`, { waitUntil: "load" });
    const dark = () => page.$eval("#theme-toggle", (el) => el.getAttribute("aria-pressed"));
    assert((await dark()) === "false", "the button says the theme is dark");
    await page.click("#theme-toggle");
    assert((await dark()) === "true" && (await page.evaluate(() => getComputedStyle(document.documentElement).backgroundColor)) === "rgb(12, 19, 48)", "the button doesn’t switch to dark");
    return `${picked.files} font files`;
  } finally {
    await page.closeAll();
  }
});

await check("lumon: picked in the settings, it’s on every page and after a reload, its fonts load only then, and the theme button knows it’s light", async () => {
  const page = await open("");
  const look = () =>
    page.evaluate(async () => {
      await document.fonts.ready;
      const colour = (selector) => getComputedStyle(document.querySelector(selector)).backgroundColor;
      const title = ".view--new > .intro, .page-intro, .ai__intro";
      return {
        theme: document.documentElement.dataset.theme,
        font: getComputedStyle(document.body).fontFamily.includes("Archivo"),
        numbers: getComputedStyle(document.querySelector(title), "::before").backgroundImage.includes("numbers"),
        // The page, the partition and a screen
        colours: new Set([colour("body"), colour(".sidebar, .site-header"), colour(title)]).size,
        files: performance.getEntriesByType("resource").filter((r) => r.name.includes("archivo")).length,
        // The button that switches between light and dark, on the pages that have it
        dark: document.getElementById("theme-toggle")?.getAttribute("aria-pressed") ?? "false",
      };
    });
  const is = (s) => s.theme === "lumon" && s.font && s.numbers && s.colours === 3 && s.files > 0 && s.dark === "false";
  try {
    await engineReady(page);
    await page.click("#open-settings");
    // The theme's sample is on the page now
    const plain = await look();
    assert(!plain.theme && !plain.font && !plain.numbers && !plain.files, `before: ${JSON.stringify(plain)}`);
    await page.click('#themes input[value="lumon"]');
    const picked = await look();
    assert(is(picked), `picked: ${JSON.stringify(picked)}`);
    for (const path of ["", "chat/", "identify/", "language/", "ai/", "privacy.html"]) {
      await page.goto(base + path, { waitUntil: "load" });
      const s = await look();
      assert(is(s), `${path || "home"}: ${JSON.stringify(s)}`);
    }

    // The steps are on a screen, with the four tempers under them
    await page.goto(base, { waitUntil: "load" });
    await engineReady(page);
    await submit(page, EXAMPLES.find((e) => e.id === "base64x3").input);
    await decodeResult(page);
    const steps = await page.evaluate(() => {
      const graph = document.getElementById("graph");
      return {
        numbers: getComputedStyle(graph).backgroundImage.includes("grid"),
        tempers: getComputedStyle(graph.parentElement, "::after").backgroundImage.includes("tempers"),
      };
    });
    assert(steps.numbers && steps.tempers, `the steps: ${JSON.stringify(steps)}`);
    return `${picked.files} font files`;
  } finally {
    await page.closeAll();
  }
});

await check("theme: the button switches theme and the choice is remembered", async () => {
  const page = await open("identify/", { theme: "light" });
  try {
    await page.click("#theme-toggle");
    const after = await page.evaluate(() => [document.documentElement.dataset.theme, document.getElementById("theme-toggle").getAttribute("aria-pressed")]);
    assert(after[0] === "dark" && after[1] === "true", `after click ${after}`);
    await page.reload({ waitUntil: "load" });
    const kept = await page.evaluate(() => [document.documentElement.dataset.theme, getComputedStyle(document.body).backgroundColor]);
    assert(kept[0] === "dark", `after reload ${kept}`);
    return kept[1];
  } finally {
    await page.closeAll();
  }
});

// --- The sounds -----------------------------------------------------------------------------

/** What the page had the browser play since it was last asked: `["3 down", "3 up"]`. */
async function heard(page, act) {
  await page.evaluate(() => void (window.__heard = []));
  await act();
  // As long as a sound may take to come, and more than the 60 ms between a key's two
  await new Promise((r) => setTimeout(r, 300));
  return page.evaluate(() => window.__heard.map((s) => `${s.key} ${s.up ? "up" : "down"}`));
}

/** One key that went down and came up again. */
const pair = (sounds) => sounds.length === 2 && /^\d down$/.test(sounds[0]) && sounds[1] === sounds[0].replace("down", "up");
const assertPair = (sounds, what) => assert(pair(sounds), `${what} played [${sounds}], not a key going down and up`);
const assertSilent = (sounds, what) => assert(sounds.length === 0, `${what} played [${sounds}]`);
const recordingsReady = (page) => page.waitForFunction(() => window.__decoded === 1, { timeout: 30_000 });
const middle = (page, selector) =>
  page.$eval(selector, (el) => {
    el.scrollIntoView({ block: "center" });
    const r = el.getBoundingClientRect();
    return [r.x + r.width / 2, r.y + r.height / 2];
  });

for (const [path, selector] of [["", "#open-settings"], ["identify/", "#theme-toggle"], ["language/", 'label[for="sens-low"]'], ["chat/", "#theme-toggle"], ["ai/", "#theme-toggle"], ["privacy.html", "#theme-toggle"]]) {
  await check(`sound: a button on ${path || "home"} clicks, and it reaches the speakers`, async () => {
    const page = await open(path, { audio: true });
    try {
      await recordingsReady(page);
      assert((await page.evaluate(() => window.__audio.length)) === 0, "the browser’s audio was asked for before a press");
      assertPair(await heard(page, () => page.click(selector)), "the first press");
      assertPair(await heard(page, () => page.click(selector)), "the second press");
      const { rates, contexts, state, peak } = await page.evaluate(() => ({ rates: window.__heard.map((s) => s.rate), contexts: window.__audio.length, state: window.__audio[0].state, peak: window.__peak() }));
      assert(rates[0] === rates[1] && rates[0] >= 0.97 && rates[0] <= 1.03, `played at ${rates}`);
      assert(contexts === 1 && state === "running", `${contexts} AudioContexts, ${state}`);
      // (the recordings peak at 0.25 to 0.57, and are played at 0.315)
      assert(peak > 0.05 && peak < 0.5, `what is played peaks at ${peak}`);
      return `peak ${peak.toFixed(2)}`;
    } finally {
      await page.closeAll();
    }
  });
}

await check("sound: a press lets go once, over its own control, with the mouse and the keyboard", async () => {
  const page = await open("", { audio: true });
  try {
    await recordingsReady(page);
    const { mouse, keyboard } = page;
    const press = (selector) => heard(page, () => page.click(selector));
    const example = await middle(page, "#examples button");

    const away = await heard(page, async () => {
      await mouse.move(...example);
      await mouse.down();
      await mouse.move(5, 5);
      await mouse.up();
    });
    assert(away.length === 1 && away[0].endsWith("down"), `a press that slid away played [${away}]`);
    assertSilent(await heard(page, () => mouse.click(...example, { button: "right" })), "the right button");
    assertSilent(await press("#new-title"), "a heading");
    assertSilent(await press("#input"), "a text box");
    assertSilent(await heard(page, () => page.$eval("#open-settings", (el) => el.click())), "a click made by code");
    assertPair(await press("#settings-done"), "Back");
    await page.$eval("#open-file", (el) => (el.disabled = true));
    assertSilent(await press("#open-file"), "a disabled button");
    await page.$eval("#open-file", (el) => {
      el.disabled = false;
      el.setAttribute("aria-disabled", "true");
      el.addEventListener("click", (e) => e.stopImmediatePropagation(), { capture: true });
    });
    assertSilent(await press("#open-file"), "a button that says it’s disabled");
    await middle(page, ".home-footer summary");
    assertPair(await press(".home-footer summary"), "a summary");
    assertSilent(
      await heard(page, async () => {
        await page.$eval(".home-footer p a", (el) => el.addEventListener("click", (e) => e.preventDefault()));
        await page.click(".home-footer p a");
      }),
      "a link in a text",
    );

    for (const key of ["Enter", "Space"]) {
      await page.focus("#open-settings");
      assertPair(await heard(page, () => keyboard.press(key)), `${key} on Settings`);
      assert(await page.$eval("#view-settings", (el) => !el.hidden), `${key} didn’t open the settings`);
      await page.focus("#settings-done");
      assertPair(await heard(page, () => keyboard.press(key)), `${key} on Back`);
    }
    await page.focus("#open-settings");
    const held = await heard(page, async () => {
      await keyboard.down("Space");
      for (let i = 0; i < 3; i++) await keyboard.down("Space");
      await keyboard.up("Space");
    });
    assertPair(held, "a key held down");
    assertSilent(await heard(page, () => keyboard.press("Tab")), "Tab");

    // A box and its label are one control, and so are a theme and its picture
    for (const selector of ['label[for="top-results"]', "#top-results", 'label[for="sens-high"]', "#themes label:nth-child(3)"]) {
      await middle(page, selector);
      const before = await page.$eval(selector, (el) => (el.control ?? el).checked);
      assertPair(await press(selector), selector);
      assert((await page.$eval(selector, (el) => (el.control ?? el).checked)) !== before, `${selector} didn’t change`);
    }
    assertSilent(await press('label[for="timeout"]'), "the label of a text box");
    await page.focus("#top-results");
    assertPair(await heard(page, () => keyboard.press("Space")), "Space on a switch");
    assertSilent(await heard(page, () => keyboard.press("Enter")), "Enter on a switch");
    return "one press, one key";
  } finally {
    await page.closeAll();
  }
});

await check("sound: a tap clicks, and a scroll that begins on a button is silent", async () => {
  const page = await open("", { audio: true, width: 390, height: 600 });
  try {
    await recordingsReady(page);
    await page.setViewport({ width: 390, height: 600, deviceScaleFactor: 1, hasTouch: true, isMobile: true });
    const cdp = await page.createCDPSession();
    const top = () => page.evaluate(() => window.scrollY);
    /** Waits until the page has stopped: a tap before that only stops it. */
    const still = () =>
      page.waitForFunction(
        () =>
          new Promise((r) => {
            const at = window.scrollY;
            setTimeout(() => r(window.scrollY === at), 200);
          }),
      );
    /** Drags an example up with a finger that first rests on it for `rest` ms. */
    const scroll = async (rest) => {
      const [x, y] = await middle(page, "#examples button:nth-child(2)");
      await still();
      const before = await top();
      const touch = (type, touchPoints) => cdp.send("Input.dispatchTouchEvent", { type, touchPoints });
      const sounds = await heard(page, async () => {
        await touch("touchStart", [{ x, y }]);
        await new Promise((r) => setTimeout(r, rest));
        for (let i = 1; i <= 8; i++) await touch("touchMove", [{ x, y: y - 18 * i }]);
        await touch("touchEnd", []);
      });
      assert((await top()) > before, "the page didn’t scroll");
      return sounds;
    };
    assertSilent(await scroll(0), "a scroll");
    await still();
    await middle(page, "#open-settings");
    await still();
    assertPair(await heard(page, () => page.tap("#open-settings")), "the first tap");
    assert(await page.$eval("#view-settings", (el) => !el.hidden), "the tap didn’t open the settings");
    assertPair(await heard(page, () => page.tap("#settings-done")), "the second tap");
    assertSilent(await scroll(0), "a scroll, once audio is on");
    await still();
    const rested = await scroll(200);
    assert(rested.length === 1 && rested[0].endsWith("down"), `a press that became a scroll played [${rested}]`);
    return "a tap is heard, a scroll isn’t";
  } finally {
    await page.closeAll();
  }
});

await check("sound: a link that looks like a button clicks, and opens its page at once", async () => {
  const page = await open("identify/", { audio: true });
  try {
    await recordingsReady(page);
    const [x, y] = await middle(page, '.tools-nav a[href$="language/"]');
    const down = await heard(page, async () => {
      await page.mouse.move(x, y);
      await page.mouse.down();
    });
    assert(down.length === 1 && down[0].endsWith("down"), `played [${down}]`);
    await Promise.all([page.waitForNavigation({ waitUntil: "load" }), page.mouse.up()]);
    assert(page.url().endsWith("/language/"), page.url());
    await page.goto(`${base}identify/`, { waitUntil: "load" });
    await recordingsReady(page);
    const chosen = await heard(page, () => page.click("#sort"));
    assert(chosen.length > 0 && chosen[0].endsWith("down"), `a select played [${chosen}]`);
    return "down before it leaves";
  } finally {
    await page.closeAll();
  }
});

/** What makes no sound in a text box. */
const QUIET = {
  "Shift, Control, Alt and Meta": async (k) => {
    for (const key of ["Shift", "Control", "Alt", "Meta"]) await k.press(key);
  },
  Escape: (k) => k.press("Escape"),
  "an arrow key": (k) => k.press("ArrowLeft"),
  "a paste": async (k) => {
    await k.down("Control");
    await k.press("v");
    await k.up("Control");
  },
};

for (const [path, box] of [["", "#input"], ["identify/", "#text"], ["language/", "#text"], ["chat/", "#message"], ["ai/", "#input"]]) {
  await check(`sound: typing on ${path || "home"} is silent, unless it’s switched on`, async () => {
    for (const on of [false, true]) {
      const page = await open(path, { audio: true, stored: on ? { "ciphey-typing-sounds": true } : {} });
      try {
        await recordingsReady(page);
        const type = (act) => heard(page, () => act(page.keyboard));
        await page.click(box);
        for (const key of ["a", "Space", "Backspace"]) {
          const sounds = await type((k) => k.press(key));
          if (on) assertPair(sounds, key);
          else assertSilent(sounds, key);
        }
        const held = await type(async (k) => {
          for (let i = 0; i < 4; i++) await k.down("c");
          await k.up("c");
        });
        if (on) assertPair(held, "a key held down");
        for (const [what, act] of Object.entries(QUIET)) assertSilent(await type(act), what);
      } finally {
        await page.closeAll();
      }
    }
    return "one key each";
  });
}

await check("sound: both switches work at once, on every page and after a reload", async () => {
  const page = await open("", { audio: true });
  try {
    const { keyboard } = page;
    const switches = () => page.evaluate(() => ["button-sounds", "typing-sounds"].map((id) => document.getElementById(id).checked).join());
    const type = async (box) => {
      await page.focus(box);
      return heard(page, () => keyboard.press("a"));
    };
    await recordingsReady(page);
    await page.click("#open-settings");
    assert((await switches()) === "true,false", `at first ${await switches()}`);
    await page.click("#typing-sounds");
    assertPair(await type("#words"), "a key, once typing is on");
    await page.click('label[for="button-sounds"]');
    assertSilent(await heard(page, () => page.click("#settings-done")), "a button, once buttons are off");
    await page.reload({ waitUntil: "load" });
    await recordingsReady(page);
    assertSilent(await heard(page, () => page.click("#open-settings")), "a button after a reload");
    assertPair(await type("#words"), "a key after a reload");
    assert((await switches()) === "false,true", `after a reload ${await switches()}`);
    await page.click("#typing-sounds");
    await page.goto(`${base}language/`, { waitUntil: "load" });
    assertSilent(await heard(page, () => page.click("#theme-toggle")), "a button on another page");
    assertSilent(await type("#text"), "a key on another page");
    // Everything is off, so nothing was fetched
    await new Promise((r) => setTimeout(r, 3500));
    assert(await page.evaluate(() => !window.__decoded && !performance.getEntriesByType("resource").some((r) => r.name.endsWith(".flac"))), "the recordings were fetched for nothing");
    await page.goto(base, { waitUntil: "load" });
    await page.click("#open-settings");
    const again = await heard(page, async () => {
      await page.click("#button-sounds");
      await recordingsReady(page);
    });
    assertPair(again, "the switch, when it’s turned on");
    assertPair(await heard(page, () => page.click("#settings-done")), "a button, once buttons are on again");
    return "kept";
  } finally {
    await page.closeAll();
  }
});

await check("sound: someone who switched the old sound off keeps their silence", async () => {
  const page = await open("", { audio: true, stored: { "ciphey-key-sounds": false } });
  try {
    assertSilent(await heard(page, () => page.click("#open-settings")), "a button");
    assert(await page.evaluate(() => !document.getElementById("button-sounds").checked && !document.getElementById("typing-sounds").checked), "a switch is on");
    await page.focus("#words");
    assertSilent(await heard(page, () => page.keyboard.press("a")), "a key");
    assert((await page.evaluate(() => window.__audio.length)) === 0, "the browser’s audio was asked for");
    return "silent";
  } finally {
    await page.closeAll();
  }
});

await check("sound: without audio, or without the recordings, every button still works", async () => {
  for (const without of ["AudioContext", "OfflineAudioContext"]) {
    const page = await open("", { without });
    try {
      await page.click("#open-settings");
      assert(await page.$eval("#view-settings", (el) => !el.hidden), `Settings didn’t open without ${without}`);
      await page.click("#top-results");
      assert(await page.$eval("#top-results", (el) => el.checked), `a switch didn’t change without ${without}`);
    } finally {
      await page.closeAll();
    }
  }
  return "silent";
});

await check("reduced motion: no animation", async () => {
  const page = await open("", { reducedMotion: true });
  try {
    const d = await page.$eval(".spinner", (el) => parseFloat(getComputedStyle(el).animationDuration));
    assert(d < 0.01, `spinner animates for ${d} s`);
    return `${d}s`;
  } finally {
    await page.closeAll();
  }
});

// --- The first visit's clip -----------------------------------------------------------------

/** What is fetched of the clip: "webp" for its picture, "mp4" or "webm" for the clip itself. */
const clipFiles = (page) => page.evaluate(() => performance.getEntriesByType("resource").flatMap((r) => /first-visit.*\.(webp|mp4|webm)$/.exec(r.name)?.[1] ?? []));
const clipShown = (page) => page.$eval("#clip", (el) => el.getClientRects().length > 0);
const clipPlays = (page) => page.waitForFunction(() => document.getElementById("clip-video").currentTime > 0.3 && document.getElementById("clip-toggle").textContent === "Pause", { timeout: 15_000 });

await check("clip: a first visit sees it play under the box, without sound, and can pause it", async () => {
  const seen = [];
  for (const [width, height] of [[1280, 900], [390, 844]]) {
    const page = await open("", { width, height });
    try {
      await clipPlays(page);
      const at = await page.evaluate(() => {
        const box = document.getElementById("input").getBoundingClientRect();
        const video = document.getElementById("clip-video");
        return { inside: box.top >= 0 && document.getElementById("identify").getBoundingClientRect().bottom <= innerHeight, under: video.getBoundingClientRect().top > box.bottom, muted: video.muted, loop: video.loop, error: video.error?.message };
      });
      assert(at.inside && at.under && at.muted && at.loop && !at.error, `${width} px: ${JSON.stringify(at)}`);
      await page.click("#clip-toggle");
      await page.waitForFunction(() => document.getElementById("clip-video").paused && document.getElementById("clip-toggle").textContent === "Play");
      await page.focus("#clip-toggle");
      await page.keyboard.press("Space");
      await page.waitForFunction(() => !document.getElementById("clip-video").paused);
      // Only one of the two formats is fetched
      const files = new Set(await clipFiles(page));
      assert(files.size === 2 && files.has("webp"), [...files].join());
      seen.push([...files].join(" + "));
    } finally {
      await page.closeAll();
    }
  }
  return seen.join(", ");
});

await check("clip: Hide is remembered, can be undone, and goes by keyboard", async () => {
  const page = await open("");
  try {
    await clipPlays(page);
    await page.focus("#clip-hide");
    await page.keyboard.press("Enter");
    assert(!(await clipShown(page)), "still there");
    assert((await page.evaluate(() => document.activeElement.id)) === "main", "the focus is lost");
    await page.click("#undo");
    assert(await clipShown(page), "Undo doesn’t bring it back");
    assert((await page.evaluate(() => localStorage.getItem("ciphey-first-visit-clip"))) === null, "Undo left the choice stored");
    await clipPlays(page);
    await page.click("#clip-hide");
    await page.reload({ waitUntil: "load" });
    await engineReady(page);
    assert(!(await clipShown(page)), "it’s back after a reload");
    assert((await page.$eval(".intro", (el) => el.getClientRects().length)) > 0, "the introduction went with it");
    const files = await clipFiles(page);
    assert(files.length === 0, `fetched although it’s hidden: ${files}`);
    return "hidden, back, hidden for good";
  } finally {
    await page.closeAll();
  }
});

await check("clip: with less motion it waits for Play, and after the first visit it’s gone", async () => {
  const page = await open("", { reducedMotion: true });
  try {
    await engineReady(page);
    await new Promise((r) => setTimeout(r, 1000));
    const files = await clipFiles(page);
    assert(files.join() === "webp", `fetched ${files}`);
    assert((await text(page, "#clip-toggle")) === "Play", "it doesn’t offer to play");
    await page.click("#clip-toggle");
    await clipPlays(page);
    await submit(page, EXAMPLES.find((x) => x.id === "morse").input);
    await decodeResult(page);
    assert(await page.$eval("#clip-video", (el) => el.paused), "it goes on behind the result");
    await page.click("#new");
    assert(!(await clipShown(page)), "still there after the first visit");
  } finally {
    await page.closeAll();
  }
  // A shared link opens at its result, so the clip is first seen after New. Without a history it's still a first visit
  const shared = await open(`#input=${encodeURIComponent(b64("hello there, general"))}`, { reducedMotion: true, stored: { "ciphey-settings": { keepHistory: false } } });
  try {
    await decodeResult(shared);
    assert((await clipFiles(shared)).length === 0, "fetched behind a shared link’s result");
    await shared.click("#new");
    await shared.waitForFunction(() => document.getElementById("clip-video").poster);
    return "picture, then the clip, then neither";
  } finally {
    await shared.closeAll();
  }
});

// --- Identify -------------------------------------------------------------------------------

const identify = await open("identify/");
await check("identify: pyWhat loads", async () => {
  await engineReady(identify);
  assert((await text(identify, "#engine-status")) === "", "it still says that pyWhat is loading");
});

async function identifyText(value) {
  await setValue(identify, "#text", value);
  // The panel is busy from the edit until pyWhat's answer for this text is drawn
  await identify.waitForFunction(
    (v) => {
      const busy = document.getElementById("matches-panel").getAttribute("aria-busy") === "true";
      const list = document.getElementById("matches");
      const none = document.getElementById("matches-none");
      return document.getElementById("text").value === v && !busy && (!list.hidden || !none.hidden);
    },
    { timeout: 20_000 },
    value,
  );
  return {
    names: await texts(identify, "#matches .match__name"),
    marks: await texts(identify, "#backdrop mark"),
  };
}

const IDENTIFY = [
  ["Email bee@skerritt.blog from 192.168.0.1", ["Email Address", "Internet Protocol (IP) Address Version 4"], ["bee@skerritt.blog", "192.168.0.1"]],
  ["HTB{this is a flag}", ["HackTheBox Flag Format"], ["HTB{this is a flag}"]],
  ["1KFHE7w8BhaENAswwryaoccDb6qcT6DbYY", ["Bitcoin (₿) Wallet Address"], ["1KFHE7w8BhaENAswwryaoccDb6qcT6DbYY"]],
  ["https://github.com/bee-san/pyWhat", ["Uniform Resource Locator (URL)"], ["https://github.com/bee-san/pyWhat"]],
];
for (const [input, names, marked] of IDENTIFY) {
  await check(`identify: ${input.slice(0, 40)}`, async () => {
    const r = await identifyText(input);
    for (const n of names) assert(r.names.includes(n), `no ${n} in ${r.names.join(", ")}`);
    const joined = r.marks.join("");
    for (const m of marked) assert(joined.includes(m), `${m} isn’t highlighted (marks: ${r.marks.join(" | ")})`);
    return r.names.join(", ");
  });
}

await check("identify: a format with many matches gets one card", async () => {
  const r = await identifyText("10.0.0.1 10.0.0.2 10.0.0.3 10.0.0.4 10.0.0.5 and bee@skerritt.blog");
  const cards = await identify.$$eval("#matches .match", (els) =>
    els.map((el) => [el.querySelector(".match__name")?.textContent, el.querySelectorAll(".match__chips code").length]),
  );
  const ip = cards.find((c) => /Address Version 4/.test(c[0]));
  assert(ip && /· 5$/.test(ip[0]) && ip[1] === 5, `cards: ${JSON.stringify(cards)}`);
  // Its chips link to Shodan: the card says so on screen, and each link's name says where
  const said = await identify.$$eval("#matches .match", (els) => {
    const card = els.find((el) => /Address Version 4/.test(el.querySelector(".match__name")?.textContent ?? ""));
    return [card?.textContent ?? "", card?.querySelector(".match__chips a")?.textContent ?? ""];
  });
  assert(/links to shodan\.io/.test(said[0]), "the card doesn’t name the site its chips open");
  assert(/opens shodan\.io/.test(said[1]), `a chip link is named ${said[1]}`);
  assert(r.marks.filter((m) => /^10\.0\.0\.\d$/.test(m)).length === 5, `marks: ${r.marks.join(" | ")}`);
  return cards.map((c) => c[0]).join("; ");
});

await check("identify: 100,000 dense characters stop at 5,000 matches, and say so", async () => {
  // 12,000 addresses in 96,000 characters: more than the cap
  const dense = "1.1.1.1 ".repeat(12_000);
  await setValue(identify, "#text", dense);
  await identify.waitForFunction(() => document.getElementById("matches-panel").getAttribute("aria-busy") === "false", { timeout: 60_000 });
  const state = await identify.evaluate(() => [document.getElementById("match-count").textContent, document.querySelector("#matches .notice")?.textContent ?? ""]);
  assert(state[0] === "5,000", `count ${state[0]}`);
  assert(/stopped at 5,000 matches/.test(state[1]), `notice: ${state[1]}`);
  return state[0];
});

await check("identify: credentials in a busy format get no lookup links", async () => {
  const tokens = Array.from({ length: 5 }, (_, i) => `12345678901234${i}|AbCdEfGhIjKlMnOpQrStUvWxYz${i}`).join(" ");
  await identifyText(tokens);
  const links = await identify.$$eval("#matches .match", (els) =>
    els.filter((el) => /Facebook/.test(el.querySelector(".match__name")?.textContent ?? "")).map((el) => el.querySelectorAll("a[target=_blank]").length),
  );
  assert(links.length > 0, "no Facebook card");
  assert(links.every((n) => n === 0), `links on credential cards: ${links}`);
  return `${links.length} card(s), no links`;
});

await check("identify: the limit counts characters, not UTF-16 units", async () => {
  await setValue(identify, "#text", "🙂".repeat(60_000));
  await identify.waitForFunction(() => document.getElementById("matches-panel").getAttribute("aria-busy") === "false", { timeout: 60_000 });
  const emoji = await identify.evaluate(() => document.getElementById("text-error").hidden);
  await setValue(identify, "#text", "a".repeat(100_001));
  await identify.waitForFunction(() => !document.getElementById("text-error").hidden, { timeout: 10_000 });
  assert(emoji, "60,000 emoji (120,000 UTF-16 units) were refused");
  return "60,000 emoji taken, 100,001 characters refused";
});

await check("identify: typing is announced once it pauses", async () => {
  await setValue(identify, "#text", "");
  await identify.evaluate(() => {
    window.__said = [];
    new MutationObserver(() => {
      const t = document.getElementById("announcer").textContent;
      if (t) window.__said.push(t);
    }).observe(document.getElementById("announcer"), { childList: true, characterData: true, subtree: true });
  });
  await identify.focus("#text");
  await identify.keyboard.type("mail bee@skerritt.blog now", { delay: 120 });
  await new Promise((r) => setTimeout(r, 2000));
  const said = await identify.evaluate(() => window.__said);
  assert(said.length >= 1 && said.length <= 2, `said ${said.length} times: ${said.join(" | ")}`);
  return said.join(" | ");
});

await check("identify: the default sort puts the most specific first", async () => {
  const page = await open("identify/");
  try {
    await engineReady(page);
    await setValue(page, "#text", "Email bee@skerritt.blog from 192.168.0.1");
    await page.waitForSelector("#matches:not([hidden]) .match", { timeout: 20_000 });
    const rarities = await page.$$eval("#matches .rarity", (els) => els.map((el) => Number(el.textContent.replace(/[^\d.]/g, ""))));
    assert(rarities.length > 1 && rarities.every((r, i) => i === 0 || r <= rarities[i - 1]), `rarities ${rarities}`);
    return rarities.join(" ≥ ");
  } finally {
    await page.closeAll();
  }
});

await check("identify: rarity, exclude and sorting", async () => {
  await identifyText("Email bee@skerritt.blog from 192.168.0.1 about https://github.com/bee-san/pyWhat");
  await identify.click("#filters summary");
  await setValue(identify, "#min-rarity", "0.6");
  await identify.waitForFunction(() => ![...document.querySelectorAll("#matches .match__name")].some((n) => n.textContent === "Email Address"), { timeout: 10_000 });
  await identify.type("#exclude-input", "URL");
  await identify.keyboard.press("Enter");
  await identify.waitForFunction(() => ![...document.querySelectorAll("#matches .match__name")].some((n) => /URL/.test(n.textContent)), { timeout: 10_000 });
  const left = await texts(identify, "#matches .match__name");
  assert(left.length === 1 && left[0] === "Internet Protocol (IP) Address Version 4", `left ${left}`);
  await identify.click("#reset-filters");
  await identify.select("#sort", "name");
  await identify.waitForFunction(() => document.querySelectorAll("#matches .match").length >= 4, { timeout: 10_000 });
  const sorted = await texts(identify, "#matches .match__name");
  const expected = [...sorted].sort((a, b) => a.localeCompare(b, "en", { sensitivity: "base" }));
  assert(JSON.stringify(sorted) === JSON.stringify(expected), `not sorted: ${sorted}`);
  return `${left[0]} at 0.6 without URL; sorted ${sorted.length}`;
});

await check("identify: lookup links name their site, and credentials get none", async () => {
  await identifyText("192.168.0.1 123456789012345|AbCdEfGhIjKlMnOpQrStUvWxYz0");
  const links = await identify.$$eval("#matches .match", (els) =>
    els.map((el) => [el.querySelector(".match__name")?.textContent, el.querySelector(".match__actions a")?.textContent ?? null]),
  );
  const ip = links.find((l) => /Address Version 4/.test(l[0]));
  assert(ip && /^Look it up on shodan\.io/.test(ip[1]), `IP: ${JSON.stringify(ip)}`);
  const token = links.find((l) => /Facebook/.test(l[0]));
  assert(!token || token[1] === null, `token: ${JSON.stringify(token)}`);
  return links.map((l) => `${l[0]}: ${l[1] ?? "no link"}`).join("; ");
});

await check("identify: hostile text stays text", async () => {
  await identifyText('<img src=x onerror="window.__xss=1"> bee@skerritt.blog <script>window.__xss=2</script> [link=javascript:alert(1)]x[/link]');
  const state = await identify.evaluate(() => ({
    xss: window.__xss,
    injected: document.querySelectorAll("#matches img, #matches script, #backdrop img, #backdrop script, #backdrop *:not(mark)").length,
    jsLinks: [...document.querySelectorAll("a")].filter((a) => !/^https?:/.test(a.href)).length,
  }));
  assert(state.xss === undefined && state.injected === 0 && state.jsLinks === 0, JSON.stringify(state));
  return "no markup, no script";
});

await check("identify: results for a text that was cleared never come back", async () => {
  const big = "Email bee@skerritt.blog from 192.168.0.1 about https://github.com/bee-san/pyWhat\n".repeat(1100);
  await setValue(identify, "#text", big);
  await new Promise((r) => setTimeout(r, 300));
  await setValue(identify, "#text", "");
  await new Promise((r) => setTimeout(r, 4000));
  const state = await identify.evaluate(() => ({
    cards: document.querySelectorAll("#matches .match").length,
    listHidden: document.getElementById("matches").hidden,
    marks: document.querySelectorAll("#backdrop mark").length,
  }));
  assert(state.cards === 0 || state.listHidden, `stale results: ${JSON.stringify(state)}`);
  assert(state.marks === 0, `${state.marks} stale highlights`);
  return JSON.stringify(state);
});

await check("identify: an unknown tag is explained, not a crash", async () => {
  await identifyText("bee@skerritt.blog");
  await identify.$eval("#filters", (d) => (d.open = true));
  await identify.type("#include-input", "NoSuchTagAtAll");
  await identify.keyboard.press("Enter");
  await identify.waitForFunction(() => !document.getElementById("filters-error").hidden, { timeout: 10_000 });
  const message = await text(identify, "#filters-error");
  await identify.click("#reset-filters");
  return message;
});
await identify.closeAll();

await check("identify: an identify/#text= link opens its text, which leaves the address bar on edit", async () => {
  const page = await open(`identify/#text=${encodeURIComponent("bee@skerritt.blog")}`);
  try {
    await engineReady(page);
    await page.waitForSelector("#matches:not([hidden]) .match", { timeout: 20_000 });
    await page.type("#text", " ");
    const hash = await page.evaluate(() => location.hash);
    assert(hash === "", `the hash stayed: ${hash}`);
    return "text opened, hash gone";
  } finally {
    await page.closeAll();
  }
});

await check("hostile text in the language panel stays text", async () => {
  const page = await open("language/");
  try {
    await engineReady(page);
    await setValue(page, "#text", '<img src=x onerror="window.__xss=1"><script>window.__xss=2</script> hello there');
    await page.waitForFunction(() => document.getElementById("verdict-title").textContent !== "Type some text");
    const xss = await page.evaluate(() => [typeof window.__xss, document.querySelectorAll("main img, main script").length]);
    assert(xss[0] === "undefined" && xss[1] === 0, JSON.stringify(xss));
    return "no markup, no script";
  } finally {
    await page.closeAll();
  }
});

// --- Is it language? -----------------------------------------------------------------------

const language = await open("language/");
await check("language: gibberish-or-not loads", async () => {
  await engineReady(language);
  assert((await text(language, "#engine-status")) === "", "it still says that gibberish-or-not is loading");
});
await check("tools: nothing moves when the engine has loaded", async () => {
  const note = (html) => /id="languages-note">([^<]*)</.exec(html)?.[1];
  assert(note(await sourceHtml("language/")) === (await text(language, "#languages-note")), "the languages in language/index.html aren't the module's");
  for (const path of ["identify/", "language/"]) {
    const page = await open(path);
    try {
      await engineReady(page);
      for (const width of [390, 768, 820, 1280]) {
        await page.setViewport({ width, height: 900 });
        const [loading, loaded] = await page.evaluate(() => {
          const status = document.getElementById("engine-status");
          const tops = () => [".panel--output", ".site-footer"].map((s) => document.querySelector(s).getBoundingClientRect().top + scrollY);
          const after = tops();
          status.append(Object.assign(document.createElement("span"), { className: "spinner" }), "Loading…");
          return [tops(), after];
        });
        await page.evaluate(() => document.getElementById("engine-status").replaceChildren());
        assert(loading.every((y, i) => Math.abs(y - loaded[i]) < 1), `${path} at ${width} px: ${loading} while loading, then ${loaded}`);
      }
    } finally {
      await page.closeAll();
    }
  }
});
for (const [input, verdict] of [
  ["The quick brown fox jumps over the lazy dog", "Language"],
  ["asdkj qweoiu zxcmnb lkjqwe", "Not language"],
  ["Wkh txlfn eurzq ira mxpsv ryhu wkh odcb grj", "Not language"],
]) {
  await check(`language: ${input.slice(0, 30)}`, async () => {
    await setValue(language, "#text", input);
    await language.waitForFunction((v) => document.getElementById("verdict-title").textContent === v, { timeout: 10_000 }, verdict);
    return `${verdict}, ${await text(language, "#verdict-detail")}, score ${await text(language, "#score-value")}`;
  });
}
await check("language: over 10,000 characters it says only the first are checked", async () => {
  await setValue(language, "#text", "The quick brown fox jumps over the lazy dog. ".repeat(230));
  const hint = await text(language, "#text-hint");
  assert(/Only the first 10,000 characters are checked/.test(hint), `hint: ${hint}`);
  return hint;
});

await check("language: the verdict follows the sensitivity", async () => {
  // Scores 0.845: language at High (0.5) and Medium (0.75), not at Low (0.9)
  await setValue(language, "#text", "quick brown fx");
  const at = async (level) => {
    await language.click(`label[for="sens-${level}"]`);
    await new Promise((r) => setTimeout(r, 200));
    return [await text(language, "#verdict-title"), await text(language, "#verdict-detail")];
  };
  const high = await at("high");
  const low = await at("low");
  assert(high[0] === "Language" && low[0] === "Not language", `High: ${high}; Low: ${low}`);
  assert(/High and Medium sensitivity, not at Low/.test(low[1]), `Low says ${low[1]}`);
  await at("medium");
  return `High: ${high[0]}; Low: ${low[1]}`;
});
await language.closeAll();

// --- The AI page ----------------------------------------------------------------------------

// A script stands in for the model: a test must not depend on one, or pay for it. The decoders
// are the real ones
const SERVICE = "https://openrouter.ai/api/v1";
const AI_KEY = "not-a-real-key";
const CONNECTED = { baseUrl: SERVICE, apiKey: AI_KEY, remember: true, model: "some/model", maxSteps: 20 };
/** "Meet me at the old lighthouse at midnight", shifted, reversed, in hex and in Base64. */
const LAYERS = "NjE2ZjZlNzA3NTZiNzA3NDIwNjE2ODIwNmM3YTYyNzY2ZjYxNmY2ZTcwNzMyMDZiNzM3NjIwNmM2ZjYxMjA2MTY4MjA2Yzc0MjA2MTZjNmM1NA==";
const LIGHTHOUSE_TEXT = "Meet me at the old lighthouse at midnight";
const runs = (text_name, decoder, more) => ["run_decoder", { text_name, decoder, why: `Try ${decoder}.`, ...more }];
const declares = (text_name, begins, more) => ["declare_plaintext", { text_name, begins, confidence: 0.96, why: "A sentence.", ...more }];
/** The name of the text that `decoder` made, as the model is told it. */
const madeBy = (decoder) => (told) => new RegExp(`(T\\d+) by ${decoder}`).exec(told)?.[1];
/** A model's replies: calls, or a function of what it's told that returns them. */
const LIGHTHOUSE = [
  { calls: [runs("T0", "Base64")] },
  { calls: [runs("T1", "Hexadecimal")] },
  { think: "The spaces are intact.", calls: [runs("T2", "caesar", { all: true })] },
  // One call that makes no sense, and two that do
  { calls: [runs("T2", "Enigma"), ["inspect_text", { text_name: "T2", why: "Look closer." }], runs("T2", "Reverse")] },
  (told) => ({ calls: [runs(madeBy("Reverse")(told), "rot13")] }),
  { calls: [declares("T0", "Meet me at")] },
];

/** The AI page, or the one at `options.path`, with a model that follows `script`. `page.asked` has every request to it. */
async function openAi(script, options = {}, connection = CONNECTED) {
  const asked = [];
  const chunk = (delta, finish_reason = null) => `data: ${JSON.stringify({ choices: [{ index: 0, delta, finish_reason }] })}\n\n`;
  const reply = (r) => {
    const body = JSON.parse(r.postData());
    const next = script[Math.min(asked.length, script.length - 1)];
    asked.push({ headers: r.headers(), url: r.url(), raw: r.postData(), body });
    const { think, say, finish, calls = [], error, ...rest } = typeof next === "function" ? next(body.messages.at(-1).content) : next;
    // Some services put an error in an answer of status 200. Chrome doesn't log those itself
    if (error) return { type: "application/json", body: JSON.stringify({ error: { code: error[0], message: error[1] } }) };
    const tool_calls = calls.map(([name, args], index) => ({ index, id: `call-${asked.length}-${index}`, type: "function", function: { name, arguments: JSON.stringify(args) } }));
    const usage = { choices: [], usage: { prompt_tokens: 1000, completion_tokens: 10 } };
    return { type: "text/event-stream", body: `${think ? chunk({ reasoning: think }) : ""}${say ? chunk({ content: say }, finish ?? "stop") : chunk({ tool_calls }, "tool_calls")}data: ${JSON.stringify(usage)}\n\ndata: [DONE]\n\n`, ...rest };
  };
  let listed = 0;
  const list = () => {
    listed++;
    return { type: "application/json", body: JSON.stringify({ data: [{ id: "some/model", supported_parameters: ["tools"] }, { id: "no/tools", supported_parameters: [] }] }) };
  };
  const page = await open(options.path ?? "ai/", { ...options, github: { [`${SERVICE}/chat/completions`]: reply, [`${SERVICE}/models`]: list, ...options.github }, stored: connection && { "ciphey-ai": connection } });
  page.asked = asked;
  page.listed = () => listed;
  // Without the languages, the notice about them says that Ciphey is ready
  if (options.languages) await page.waitForSelector("#english-only", { timeout: 60_000 });
  else await engineReady(page);
  return page;
}
async function steer(page, input, hint = "") {
  await setValue(page, "#input", input);
  await setValue(page, "#hint", hint);
  await page.click("#start");
}
/** Waits for the end of the run, and returns its title. */
async function steered(page) {
  await page.waitForFunction(() => document.getElementById("status").hidden && document.getElementById("verdict").childElementCount > 0, { timeout: 60_000 });
  return text(page, "#verdict :is(.answer__title, .notice__title)");
}
/** The steps as they're listed: `4. Reverse | from step 2 | | Tlla tl`. */
const listed = (page) =>
  page.$$eval("#steps > .step:not(.step--waiting)", (rows) => rows.map((r) => ["name", "from", "mark", "none", "text"].map((part) => r.querySelector(`.step__${part}`)?.textContent ?? "").join(" | ")));
async function onAi(script, options, connection, fn) {
  const page = await openAi(script, options, connection);
  try {
    return await fn(page);
  } finally {
    await page.closeAll();
  }
}

await check("ai: no page links to it, and it asks not to be listed", async () => {
  for (const path of ["", "chat/", "identify/", "language/", "privacy.html"]) {
    const page = await open(path);
    try {
      const links = await page.$$eval("[href]", (els) => els.map((el) => new URL(el.getAttribute("href"), location.href).href));
      assert(links.length > 5 && !links.some((l) => l.startsWith(`${base}ai`)), `${path || "home"} links to it`);
    } finally {
      await page.closeAll();
    }
  }
  assert(/<meta name="robots" content="noindex">/.test(await sourceHtml("ai/")), "no noindex");
  return "5 pages";
});

await check("ai: a first visit asks for a service, and Start names the first field that’s missing", () =>
  onAi(LIGHTHOUSE, {}, null, async (page) => {
    const first = await page.evaluate(() => [document.getElementById("connection").open, document.getElementById("connection-summary").textContent, document.getElementById("address").value]);
    assert(String(first) === `true,Not set up,${SERVICE}`, `first visit: ${first}`);
    await page.click("#start");
    assert((await text(page, "#input-error")) === "Paste some text or open a file first.", "no text wasn’t refused");
    await steer(page, LAYERS);
    const missing = await page.evaluate(() => [document.activeElement.id, document.getElementById("key-error").textContent, document.getElementById("model-error").textContent]);
    assert(missing[0] === "key" && /from OpenRouter/.test(missing[1]) && missing[2], `missing: ${missing}`);
    await page.focus("#model");
    await new Promise((r) => setTimeout(r, 200));
    assert(!page.listed(), "the service was asked for its models without a key");
    await page.type("#key", AI_KEY);
    await page.type("#model", "some/model");
    await page.waitForFunction(() => document.querySelectorAll("#models option").length === 1);
    assert(page.listed() === 1, `asked for the models ${page.listed()} times`);
    await page.click("#check");
    await page.waitForFunction(() => /^The model answered in/.test(document.getElementById("checked").textContent));
    assert(page.asked.length === 1, `${page.asked.length} requests`);
    assert((await text(page, "#connection-summary")) === "some/model at openrouter.ai", "the summary");
    return missing[1];
  }),
);

await check("ai: a run goes from the text to the plaintext, each step with its reason", () =>
  onAi(LIGHTHOUSE, {}, CONNECTED, async (page) => {
    await steer(page, LAYERS, "It is about a place.");
    assert((await steered(page)) === "Plaintext Found", await text(page, "#verdict"));
    assert((await text(page, "#plaintext")) === LIGHTHOUSE_TEXT, await text(page, "#plaintext"));
    assert((await texts(page, ".evidence dd")).join("; ") === "Base64 → Hexadecimal → Reverse → Caesar, key 19; English words; High confidence. “A sentence.”", (await texts(page, ".evidence dd")).join("; "));
    const steps = await listed(page);
    assert(steps.map((s) => s.split(" | ").slice(0, 3).join(" | ")).join("\n") === ["Text |  | 112 characters", "1. Base64 |  | ", "2. Hexadecimal |  | ", "3. Caesar |  | dead end", "Read the text of step 2 in full |  | ", "4. Reverse | from step 2 | ", "5. Caesar, key 19 |  | ✓ Answer"].join("\n"), steps.join("\n"));
    assert(/25 texts\. None reads as language\./.test(steps[3]), steps[3]);
    assert((await texts(page, ".step__why")).slice(0, 2).join(" ") === "“Try Base64.” “Try Hexadecimal.”", "the reasons");
    // What was sent, and what wasn't
    const { asked } = page;
    assert(asked.length === 6 && asked[0].body.messages[1].content.includes("It is about a place."), `${asked.length} requests, or no hint`);
    for (const a of asked) {
      assert(a.headers.authorization === `Bearer ${AI_KEY}` && !a.headers.referer && !a.headers.cookie, "headers");
      assert(!a.raw.includes(AI_KEY) && !a.url.includes(AI_KEY), "the key is in a body or an address");
    }
    return `${steps.length} rows, ${asked.length} requests`;
  }),
);

await check("ai: a step shows its texts, the path can be shown alone, and the log and the picture can be taken away", () =>
  onAi(LIGHTHOUSE, {}, CONNECTED, async (page) => {
    await steer(page, LAYERS);
    await steered(page);
    assert((await text(page, "#panel-title")) === "Caesar, key 19", "the panel isn’t about the answer");
    await page.click('[data-step="3"]');
    assert((await page.$$eval("#panel .texts li", (els) => els.length)) === 25 && /Step 3, from step 2/.test(await text(page, "#panel")), await text(page, "#panel"));
    await page.click("#path-only");
    assert((await listed(page)).length === 5 && (await page.$eval("#path-only", (el) => el.getAttribute("aria-pressed"))) === "true", (await listed(page)).join("\n"));
    await page.evaluate(() => {
      window.__copied = [];
      navigator.clipboard.writeText = async (t) => void window.__copied.push(t);
      const { createObjectURL } = URL;
      URL.createObjectURL = (blob) => ((window.__file = blob.text()), createObjectURL.call(URL, blob));
    });
    const press = (label) => page.evaluate((l) => [...document.querySelectorAll("#verdict button")].find((b) => b.textContent === l).click(), label);
    await press("Copy");
    await press("Copy Log");
    await press("Download SVG");
    await page.waitForFunction(() => window.__file && window.__copied.length === 2, { timeout: 30_000 });
    const [[plaintext, log], svg] = await page.evaluate(async () => [window.__copied, await window.__file]);
    assert(plaintext === LIGHTHOUSE_TEXT, `copied ${plaintext}`);
    const { model, messages } = JSON.parse(log);
    assert(model === "some/model" && messages.length === 15 && !log.includes(AI_KEY), `the log: ${messages.length} messages`);
    assert(svg.startsWith("<svg") && svg.includes("lighthouse"), `the picture: ${svg.slice(0, 80)}`);
    return `${messages.length} messages, ${svg.length} characters of SVG`;
  }),
);

await check("ai: Keep Looking goes on from an answer that was wrong, with a hint", () => {
  const script = [{ calls: [runs("T0", "Base64"), declares("T1", "grid", { confidence: 0.6, reading: "Grid 52.0 N, 4.3 E" })] }, { calls: [["give_up", { why: "Nothing else fits." }]] }];
  return onAi(script, {}, CONNECTED, async (page) => {
    await steer(page, "Z3JpZCA1Mi4wIE4gNC4zIEU=");
    assert((await steered(page)) === "Probable Plaintext", await text(page, "#verdict"));
    const facts = await texts(page, ".evidence dd");
    assert(facts[0] === "“Grid 52.0 N, 4.3 E”" && /^Doesn’t recognise it/.test(facts[2]) && /^Medium/.test(facts[3]), facts.join("; "));
    await page.click("#keep-looking");
    await page.keyboard.type("It names a town.");
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => /^No Plaintext/.test(document.querySelector(".answer__title")?.textContent ?? ""));
    const told = page.asked[1].body.messages[1].content;
    assert(/T1 was taken for the plaintext before, and that was wrong\./.test(told) && /It names a town\./.test(told), told);
    assert(/not the plaintext/.test((await listed(page))[1]), (await listed(page)).join("\n"));
    assert(/“Nothing else fits\.”/.test(await text(page, "#verdict")), "its reason");
    return facts[3];
  });
});

await check("ai: Escape stops it, it can go on from there, and New can be undone", () => {
  let hang = true;
  const script = [LIGHTHOUSE[0], () => (hang ? { silent: true } : LIGHTHOUSE[1]), () => (hang ? { silent: true } : LIGHTHOUSE[1]), { calls: [["give_up", { why: "Enough." }]] }];
  return onAi(script, {}, CONNECTED, async (page) => {
    await steer(page, LAYERS);
    await page.waitForFunction(() => /^Request 2 of up to 20\. Waiting for some\/model.*1,010 tokens so far\.$/.test(document.getElementById("status-text").textContent));
    await page.keyboard.press("Escape");
    assert((await steered(page)) === "Stopped" && (await listed(page)).length === 2, (await listed(page)).join("\n"));
    hang = false;
    await page.click("#new");
    assert(await page.evaluate(() => document.getElementById("run").hidden && document.activeElement.id === "input" && document.getElementById("input").value === ""), "New didn’t clear the page");
    await page.click("#undo");
    assert((await listed(page)).length === 2, "the run wasn’t brought back");
    await page.click("#verdict form button");
    assert((await steered(page)) === "No Plaintext Found" && (await listed(page)).length === 3, (await listed(page)).join("\n"));
    return `${page.asked.length} requests`;
  });
});

await check("ai: a busy service is asked again at a press, and a run ends at its limit", () =>
  onAi([{ error: [429, "Slow down"] }, ...LIGHTHOUSE], {}, { ...CONNECTED, maxSteps: 1 }, async (page) => {
    await steer(page, LAYERS);
    await page.waitForSelector("#try-now:not([hidden])");
    const waiting = await text(page, "#status-text");
    assert(/^openrouter\.ai is limiting requests\. Trying again in \d seconds?\.$/.test(waiting), waiting);
    await page.click("#try-now");
    assert((await steered(page)) === "Stopped After 1 Request", await text(page, "#verdict"));
    assert((await text(page, "#verdict form button")) === "Continue for 1 More", await text(page, "#verdict form"));
    return waiting;
  }),
);

await check("ai: a refused key opens Connection at the key, and what was done is kept", () =>
  onAi([LIGHTHOUSE[0], { error: [401, `No such key: ${AI_KEY}`] }], {}, CONNECTED, async (page) => {
    await steer(page, LAYERS);
    assert((await steered(page)) === "openrouter.ai Refused the Key", await text(page, "#verdict"));
    const field = await page.evaluate(() => [document.getElementById("connection").open, document.getElementById("key").getAttribute("aria-invalid"), document.getElementById("key-error").textContent]);
    assert(field[0] && field[1] === "true" && field[2] === "openrouter.ai says: “No such key: …”", field.join("; "));
    assert((await listed(page)).length === 2, "the steps are gone");
    return field[2];
  }),
);

await check("ai: a model on the device that can’t be reached comes with the usual reasons", async () => {
  const seen = problems.console.length;
  try {
    const local = "http://localhost:11434/v1";
    return await onAi([], { github: { [`${local}/chat/completions`]: { fail: true } } }, { ...CONNECTED, baseUrl: local, apiKey: "" }, async (page) => {
      await steer(page, LAYERS);
      assert((await steered(page)) === "Couldn’t Reach localhost:11434", await text(page, "#verdict"));
      const tips = await texts(page, "#verdict li");
      assert(tips.length === 3 && /OLLAMA_ORIGINS=https:\/\/bee-san\.github\.io ollama serve/.test(tips[1]), tips.join("; "));
      return tips[1];
    });
  } finally {
    // Chrome logs the failed request itself; anything else is a problem
    problems.console.push(...problems.console.splice(seen).filter((m) => !/Failed to load resource/.test(m)));
  }
});

await check("ai: a key is for one service, and only stored when it’s to be remembered", () =>
  onAi([], {}, null, async (page) => {
    const stored = () => page.evaluate(() => Object.values(localStorage).concat(Object.values(sessionStorage)).join());
    await page.type("#key", AI_KEY);
    await page.type("#model", "some/model");
    await page.select("#service", "OpenAI");
    const there = await page.evaluate(() => [document.getElementById("address").value, document.getElementById("key").value, document.getElementById("model").value]);
    assert(there.join() === "https://api.openai.com/v1,,", `at OpenAI: ${there}`);
    await page.select("#service", "OpenRouter");
    const back = await page.evaluate(() => [document.getElementById("key").value, document.getElementById("model").value]);
    assert(back.join() === `${AI_KEY},some/model`, `back at OpenRouter: ${back}`);
    assert(/some\/model/.test(await stored()) && !(await stored()).includes(AI_KEY), "the key was stored");
    await page.click("#remember");
    assert((await stored()).includes(AI_KEY), "the key wasn’t remembered");
    await page.reload({ waitUntil: "load" });
    assert((await page.$eval("#key", (el) => el.value)) === AI_KEY, "gone after a reload");
    await page.click("#connection summary");
    await page.click("#remember");
    assert(!(await stored()).includes(AI_KEY), "it’s still stored");
    return "one service, not stored, stored, removed";
  }),
);

await check("ai: hostile text, from the decoders or the model, stays text", () => {
  const evil = '<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>';
  return onAi([{ think: evil, calls: [runs("T0", "Base64", { why: evil }), declares("T1", evil, { reading: evil, why: evil })] }], {}, CONNECTED, async (page) => {
    await steer(page, b64(evil));
    await steered(page);
    const state = await page.evaluate(() => [typeof window.__xss, document.querySelectorAll("#run img, #run script").length, document.getElementById("plaintext").textContent]);
    assert(state[0] === "undefined" && state[1] === 0 && state[2] === evil, JSON.stringify(state));
    return "no markup, no script";
  });
});

// --- The chat ---------------------------------------------------------------------------------

/** The chat with a model that follows `script`, as openAi() has it. */
async function onChat(script, options, connection, fn) {
  const page = await openAi(script, { path: "chat/", ...options }, connection);
  try {
    return await fn(page);
  } finally {
    await page.closeAll();
  }
}
/** Writes a message and sends it with Enter. */
async function say(page, message) {
  await setValue(page, "#message", message);
  await page.focus("#message");
  await page.keyboard.press("Enter");
}
/** Waits for the end of the last answer. Returns the title of its card or its error, or how it ended if it has none. */
async function answered(page, turns = 1) {
  await page.waitForFunction((n) => document.getElementById("stop").hidden && document.querySelectorAll(".turn--ciphey").length === n && document.querySelector(".turn--ciphey:last-child").dataset.state !== "running", { timeout: 60_000 }, turns);
  return page.$eval(".turn--ciphey:last-child", (el) => (el.querySelector(".notice__title, .answer__title") ?? { textContent: el.dataset.state }).textContent);
}
const pressButton = (page, selector, label) => page.evaluate((s, l) => [...document.querySelectorAll(`${s} :is(button, a)`)].find((b) => b.textContent === l || b.getAttribute("aria-label") === l).click(), selector, label);
const chatRows = (page) => page.$$eval(".turn--ciphey:last-child .step", (rows) => rows.map((r) => r.querySelector(".step__name").textContent));
const written = (page) => page.$eval(".turn--ciphey:last-child .md", (el) => el.textContent);
const chatTitles = (page) => page.$$eval("#chats-list .history__title", (els) => els.map((el) => el.textContent));
/** Opens the menu at a button, and presses an item of it. */
async function choose(page, button, item) {
  await page.click(button);
  await page.waitForSelector(".menu[role=menu]");
  await pressButton(page, ".menu[role=menu]", item);
}
const keepCopies = (page) =>
  page.evaluate(() => {
    window.__copied = [];
    navigator.clipboard.writeText = async (t) => void window.__copied.push(t);
  });
const chord = async (page, keys, key) => {
  for (const k of keys) await page.keyboard.down(k);
  await page.keyboard.press(key);
  for (const k of keys) await page.keyboard.up(k);
};
const FOUND = [...LIGHTHOUSE, { say: "It’s a **sentence** in English." }];

for (const path of ["chat/", "ai/"]) {
  await check(`languages: without them ${path} says what is missing, and still finds English`, async () => {
    let there = false;
    const page = await openAi(LIGHTHOUSE.concat({ say: "A sentence." }), { path, width: 390, height: 844, quiet: true, languages: (r) => (there ? r.continue() : r.abort("failed")) });
    try {
      const missing = await page.waitForSelector("#english-only").then(() => text(page, "#english-only p"));
      assert(/^Only answers in English can be found\./.test(missing), `says ${missing}`);
      await axe(page, `${path} without languages`);
      const { overflow, out } = await sideways(page);
      assert(overflow <= 0, `the page scrolls sideways by ${overflow} px (${out})`);
      if (path === "ai/") await steer(page, LAYERS);
      else await say(page, `What is this? \`${LAYERS}\``);
      const title = path === "ai/" ? await steered(page) : await answered(page);
      assert(title === "Plaintext Found", `the run ended with ${title}`);
      assert(await page.evaluate((plain) => document.querySelector("main").textContent.includes(plain), LIGHTHOUSE_TEXT), "no plaintext");
      there = true;
      await loadLanguages(page);
      await page.waitForFunction(() => performance.getEntriesByName("ciphey-languages").length > 0 && !document.querySelector("#english-only"), { timeout: 30_000 });
      return title;
    } finally {
      await page.closeAll();
    }
  });
}

await check("chat: every page links to it, and it can be listed", async () => {
  for (const path of ["", "chat/", "identify/", "language/", "ai/", "privacy.html"]) {
    const page = await open(path);
    try {
      const links = await page.$$eval("header a[href]", (els) => els.map((el) => [el.href, el.textContent.trim(), el.getAttribute("aria-current")]));
      const link = links.find(([href]) => href === `${base}chat/`);
      assert(link?.[1] === "Chat" && link[2] === (path === "chat/" ? "page" : null), `${path || "home"}: ${JSON.stringify(links)}`);
      await Promise.all([page.waitForNavigation({ waitUntil: "load" }), page.evaluate((href) => [...document.querySelectorAll("header a")].find((a) => a.href === href).click(), link[0])]);
      assert((await page.title()) === "Chat — Ciphey", `${path || "home"} leads to ${page.url()}`);
    } finally {
      await page.closeAll();
    }
  }
  assert(!/noindex/.test(await sourceHtml("chat/")), "it’s noindex");
  return "6 pages";
});

await check("chat: an example fills the box, and without a connection it says what is missing and goes on once that is set up", () =>
  onChat(FOUND, {}, null, async (page) => {
    const first = await page.evaluate(() => [document.getElementById("connection").open, document.getElementById("examples").hidden, document.getElementById("setup").hidden]);
    assert(first.join() === "false,false,false", `first view: ${first}`);
    await page.click('[data-example="flag"]');
    const filled = await page.$eval("#message", (el) => [el.value, document.activeElement === el]);
    assert(/starts with HTCE/.test(filled[0]) && filled[1], `the box has ${filled}`);
    await say(page, `Decode this: ${LAYERS}`);
    assert((await answered(page)) === "The Connection Isn’t Set Up", await text(page, "#turns"));
    assert(/Enter an API key from OpenRouter\./.test(await text(page, ".turn .notice")) && page.asked.length === 0, await text(page, ".turn .notice"));
    await pressButton(page, ".turn", "Set Up Connection");
    assert((await page.evaluate(() => [document.getElementById("connection").open, document.activeElement.id].join())) === "true,key", "the dialog isn’t open at the key");
    await page.type("#key", AI_KEY);
    await page.type("#model", "some/model");
    await page.click("#connection-done");
    await page.waitForSelector(".turn .turn__card > *");
    assert((await answered(page)) === "Plaintext Found", await text(page, "#turns"));
    assert(await page.$eval("#setup", (el) => el.hidden), "it still asks for a connection");
    const stored = await page.evaluate(() => Object.values(localStorage).concat(Object.values(sessionStorage)).join());
    assert(stored.includes(LIGHTHOUSE_TEXT) && !stored.includes(AI_KEY), "the conversation isn’t kept, or the key is");
    return `${page.asked.length} requests`;
  }),
);

await check("chat: an answer has the plaintext, the decoders on the way, words, and a link that opens it all on the home page", () =>
  onChat(FOUND, {}, CONNECTED, async (page) => {
    await say(page, `This came out of a novel: ${LAYERS}`);
    assert((await answered(page)) === "Plaintext Found", await text(page, "#turns"));
    assert((await text(page, ".turn__message code")) === LAYERS, "the text isn’t set apart in the message");
    assert((await text(page, ".turn .answer__text")) === LIGHTHOUSE_TEXT, await text(page, ".turn .answer__text"));
    assert((await page.$eval(".turn .md", (el) => el.innerHTML)) === "<p>It’s a <strong>sentence</strong> in English.</p>", await page.$eval(".turn .md", (el) => el.innerHTML));
    const facts = (await texts(page, ".evidence dd")).join("; ");
    assert(/^English words; English, with a score of \d\.\d\d out of 1; High confidence\. “A sentence\.”$/.test(facts), facts);
    const way = await page.$$eval(".way-list li", (els) => els.map((el) => [...el.children].map((c) => c.textContent)));
    assert(way.map(([name]) => name).join() === "Base64,Hexadecimal,Reverse,Caesar, key 19" && way.every((s) => s.length === 3 && s.every(Boolean)) && way[3][2] === LIGHTHOUSE_TEXT, JSON.stringify(way));
    assert((await chatRows(page)).length === 6 && !(await page.$eval(".turn__steps", (el) => el.open)), "the steps");
    const { messages } = page.asked[0].body;
    assert(messages[1].content.includes("This came out of a novel") && messages[1].content.includes(LAYERS), messages[1].content);
    await keepCopies(page);
    await pressButton(page, ".turn__card", "Copy");
    await chord(page, ["Control", "Shift"], "c");
    assert((await page.evaluate(() => window.__copied.join("|"))) === `${LIGHTHOUSE_TEXT}|${LIGHTHOUSE_TEXT}`, "Copy");
    // Twice: the history has it once
    for (const visit of [1, 2]) {
      await Promise.all([page.waitForNavigation({ waitUntil: "load" }), pressButton(page, ".turn", "Open on Home Page")]);
      const r = await decodeResult(page);
      assert(page.url() === base && r.plaintext === LIGHTHOUSE_TEXT && r.path === "Input > Base64 > Hexadecimal > Reverse > Caesar", JSON.stringify(r));
      assert((await page.$$eval(".history__item", (els) => els.length)) === 1, `visit ${visit}: the history`);
      await page.goBack({ waitUntil: "load" });
      assert((await text(page, ".turn .answer__text")) === LIGHTHOUSE_TEXT, "the conversation is gone after going back");
    }
    return way.map(([name]) => name).join(" > ");
  }),
);

await check("chat: a reply is about the same text, a question needs none, and the model can point out a text the page missed", () => {
  const found = { calls: [runs("T0", "Base64"), declares("T1", "guvf", { confidence: 0.6 })] };
  const better = { calls: [runs("T0", "Base64"), runs("T1", "caesar"), declares("T2", "this", { confidence: 0.9 })] };
  const words = { say: "There." };
  const asks = [found, words, better, words, { say: "Which text?" }, { calls: [["take_text", { text: "not in it" }]] }, { calls: [["take_text", { text: "uryyb gurer" }]] }, { calls: [runs("T0", "rot13")] }, words];
  // Base64 of "guvf vf abg n synt", ROT13 of "this is not a flag"
  return onChat(asks, {}, CONNECTED, async (page) => {
    await say(page, `what is this? ${b64("guvf vf abg n synt")}`);
    assert((await answered(page)) === "Probable Plaintext", await text(page, "#turns"));
    await say(page, "try a Caesar cipher, it starts with THIS");
    assert((await answered(page, 2)) === "Plaintext Found", await text(page, "#turns"));
    assert((await texts(page, ".answer__text")).join("; ") === "guvf vf abg n synt; this is not a flag", (await texts(page, ".answer__text")).join("; "));
    // What was asked for is what the checker goes by
    assert((await texts(page, ".turn--ciphey:last-child .evidence dd"))[0] === "matches the known pattern", (await texts(page, ".turn--ciphey:last-child .evidence dd")).join("; "));
    const { messages } = page.asked[2].body;
    const told = messages[3].content;
    assert(messages.slice(0, 4).map((m) => m.role).join() === "system,user,assistant,user" && /what is this\?/.test(messages[1].content), JSON.stringify(messages.slice(1, 4)));
    assert(told.includes(b64("guvf vf abg n synt")) && /An earlier card showed "guvf vf abg n synt" as the plaintext: Base64 made/.test(told) && /try a Caesar cipher/.test(told) && told.includes("(?i)^THIS"), told);
    // No text in it, and none before
    await page.click("#new");
    await say(page, "it’s a flag");
    assert((await answered(page)) === "said" && (await written(page)) === "Which text?", await text(page, "#turns"));
    assert(page.asked[4].body.tools.map((t) => t.function.name).join() === "take_text", JSON.stringify(page.asked[4].body.tools));
    // These read as words to the rules
    await say(page, "my friend wrote uryyb gurer to me");
    await answered(page, 2);
    assert((await texts(page, ".turn__message code")).join() === "uryyb gurer" && (await chatRows(page)).some((r) => /Caesar|rot13/i.test(r)), `${await texts(page, ".turn__message code")} | ${await chatRows(page)}`);
    return `${page.asked.length} requests`;
  });
});

/** A service that really streams, a word at a time: interception can only answer in one piece. */
async function streaming(words, ms) {
  const seen = { asked: 0, closed: 0, sent: 0 };
  const cors = { "access-control-allow-origin": "*", "access-control-allow-headers": "authorization,content-type" };
  const service = createServer(async (request, response) => {
    if (request.method === "OPTIONS") return response.writeHead(204, cors).end();
    request.resume();
    seen.asked++;
    response.writeHead(200, { ...cors, "content-type": "text/event-stream" });
    response.on("close", () => void (seen.closed += response.writableFinished ? 0 : 1));
    for (const content of words) {
      await new Promise((done) => setTimeout(done, ms));
      if (response.destroyed) return;
      response.write(`data: ${JSON.stringify({ choices: [{ index: 0, delta: { content }, finish_reason: null }] })}\n\n`);
      seen.sent++;
    }
    response.end(`data: ${JSON.stringify({ choices: [{ index: 0, delta: {}, finish_reason: "stop" }] })}\n\ndata: [DONE]\n\n`);
  });
  await new Promise((ready) => service.listen(0, "127.0.0.1", ready));
  const baseUrl = `http://127.0.0.1:${service.address().port}/v1`;
  return {
    seen,
    connection: { ...CONNECTED, baseUrl, apiKey: "" },
    // Known to the check for foreign requests, and not answered by it
    github: { [`${baseUrl}/chat/completions`]: undefined, [`${baseUrl}/models`]: undefined },
    close: () => {
      service.closeAllConnections();
      service.close();
    },
  };
}

await check("chat: an answer appears while it’s written, the page follows it only from its end, and Stop ends the request", async () => {
  const service = await streaming(Array.from({ length: 400 }, (_, i) => (i % 8 === 7 ? `w${i}.\n\n` : `w${i} `)), 15);
  try {
    return await onChat([], { github: service.github, height: 600 }, service.connection, async (page) => {
      await say(page, "how does a Caesar cipher work?");
      await page.waitForSelector(".turn__status:not([hidden]) .typing");
      const lengths = [];
      for (const n of [5, 30, 60]) {
        await page.waitForFunction((w) => document.querySelector(".md")?.textContent.includes(`w${w} `), {}, n);
        lengths.push((await written(page)).length);
        assert(service.seen.sent < 400 && (await page.$eval(".turn--ciphey", (el) => el.getAttribute("aria-busy"))) === "true", "it was written at once");
      }
      assert(lengths[0] < lengths[1] && lengths[1] < lengths[2], lengths.join());
      assert(await page.$eval(".turn__status", (el) => el.hidden), "the typing indicator is still there");
      // The start of a long answer stays, and a way to its end is offered
      await page.waitForSelector("#latest:not([hidden])", { timeout: 20_000 });
      const at = await page.evaluate(() => scrollY);
      const before = (await written(page)).length;
      await page.waitForFunction((n) => document.querySelector(".md").textContent.length > n + 100, {}, before);
      assert((await page.evaluate(() => scrollY)) === at, "the page moved while it was read");
      await page.click("#stop");
      assert((await answered(page)) === "stopped", "Stop");
      await new Promise((done) => setTimeout(done, 200));
      const { sent, closed } = service.seen;
      assert(sent < 400 && closed === 1, `${sent} words sent, ${closed} requests ended early`);
      const kept = await written(page);
      await page.click("#latest");
      await page.waitForSelector("#latest[hidden]");
      await pressButton(page, ".turn", "Continue");
      await answered(page);
      const all = await written(page);
      assert(all.startsWith(kept.trimEnd().slice(0, 200)) && all.length > kept.length && service.seen.asked === 2, "Continue didn’t add to it");
      // Leaving in the middle of an answer keeps what there is of it, and ends the request
      await chord(page, ["Control"], "k");
      await say(page, "and Vigenère?");
      await page.waitForFunction(() => document.querySelector(".md")?.textContent.includes("w20 "));
      await chord(page, ["Control"], "k");
      assert(!(await page.$(".turn")), "Ctrl+K during an answer");
      await page.click("#chats-list .history__open");
      assert((await answered(page)) === "stopped" && (await written(page)).includes("w20 "), "what was written is lost");
      // A temporary chat that is left can be brought back
      await page.click("#new");
      await page.click("#temporary");
      await say(page, "a secret");
      await page.waitForFunction(() => document.querySelector(".md")?.textContent.includes("w5 "));
      await page.click("#stop");
      await answered(page);
      await page.click("#chats-list .history__open");
      await page.click("#undo");
      assert((await text(page, ".turn__message")) === "a secret" && !(await page.$eval("#strip", (el) => el.hidden)), "Undo didn’t bring the temporary chat back");
      return `${lengths.join(", ")} characters, stopped after ${sent} of 400 words`;
    });
  } finally {
    service.close();
  }
});

await check("chat: Escape stops a run and keeps its steps, it can go on, and a reload keeps it all", () => {
  let hang = true;
  const later = () => (hang ? { silent: true } : { say: "Nothing found." });
  return onChat([LIGHTHOUSE[0], later, later], {}, CONNECTED, async (page) => {
    await say(page, LAYERS);
    await page.waitForFunction(() => document.querySelectorAll(".turn .step").length === 1 && /^Thinking/.test(document.querySelector(".turn__status p")?.textContent ?? ""));
    // Enter doesn't send while it's at work, and what is written stays
    await page.type("#message", "wait");
    await page.keyboard.press("Enter");
    assert((await page.$$(".turn")).length === 2 && (await page.$eval("#message", (el) => el.value)) === "wait", "a message was sent during a run");
    await page.keyboard.press("Escape");
    assert((await answered(page)) === "stopped" && (await chatRows(page)).join() === "1. Base64", await text(page, "#turns"));
    assert((await page.evaluate(() => document.activeElement.id)) === "message", "the focus was taken from what is being written");
    await page.reload({ waitUntil: "load" });
    await engineReady(page);
    assert((await answered(page)) === "stopped" && (await chatRows(page)).join() === "1. Base64", "after a reload");
    hang = false;
    await pressButton(page, ".turn", "Continue");
    assert((await answered(page)) === "said" && (await written(page)) === "Nothing found.", await text(page, "#turns"));
    return `${page.asked.length} requests`;
  });
});

await check("chat: a message can be edited, answered again, copied and deleted, with Undo", () => {
  let n = 0;
  return onChat([() => ({ say: `Answer ${++n}` })], {}, CONNECTED, async (page) => {
    const turns = () => page.$$eval(".turn", (els) => els.map((el) => el.querySelector(".turn__message, .md").textContent));
    await say(page, "first question");
    await answered(page);
    await say(page, "second question");
    await answered(page, 2);
    await pressButton(page, ".turn--ciphey:last-child", "Answer Again");
    await page.waitForFunction(() => document.querySelector(".turn--ciphey:last-child .md").textContent === "Answer 3");
    await answered(page, 2);
    // Only the last answer can be made again
    assert((await page.$$('[aria-label="Answer Again"]')).length === 1, "more than one Answer Again");
    await page.click("#undo");
    assert((await turns()).join() === "first question,Answer 1,second question,Answer 2", (await turns()).join());
    // ArrowUp in an empty box
    await page.focus("#message");
    await page.keyboard.press("ArrowUp");
    assert((await page.$eval(".turn__edit", (el) => [el.value, el === document.activeElement].join())) === "second question,true", "ArrowUp");
    await page.keyboard.press("Escape");
    assert((await page.$(".turn__edit")) === null, "Escape didn’t cancel");
    await pressButton(page, ".turn--reader:first-child", "Edit Message");
    await page.keyboard.type(", changed");
    await page.keyboard.press("Enter");
    await answered(page);
    assert((await turns()).join() === "first question, changed,Answer 4", (await turns()).join());
    await page.click("#undo");
    assert((await turns()).length === 4, "Undo of an edit");
    await keepCopies(page);
    await pressButton(page, ".turn--reader:first-child", "Copy Message");
    await pressButton(page, ".turn--ciphey:last-child", "Copy Answer");
    assert((await page.evaluate(() => window.__copied.join())) === "first question,Answer 2", "Copy");
    await pressButton(page, ".turn--reader:first-child", "Delete Message and Answer");
    assert((await turns()).join() === "second question,Answer 2", (await turns()).join());
    await page.reload({ waitUntil: "load" });
    assert((await turns()).join() === "second question,Answer 2", "after a reload");
    return `${n} answers`;
  });
});

await check("chat: the chats are listed, and can be opened, found, renamed, pinned and deleted, with Undo", () =>
  onChat([{ say: "The one about pigpen." }, { say: "Yes." }], {}, CONNECTED, async (page) => {
    await say(page, "first question");
    await answered(page);
    await chord(page, ["Control"], "k");
    assert(await page.evaluate(() => !document.querySelector(".turn") && !document.getElementById("examples").hidden && document.activeElement.id === "message"), "Ctrl+K didn’t start a new chat");
    await say(page, "second question");
    await answered(page);
    assert((await chatTitles(page)).join() === "second question,first question", (await chatTitles(page)).join());
    await page.type("#find", "PIGPEN");
    assert((await chatTitles(page)).join() === "first question", "the search");
    await page.click("#chats-list .history__open");
    assert((await written(page)) === "The one about pigpen." && (await page.title()) === "first question — Ciphey", await page.title());
    await setValue(page, "#find", "");
    const row = (name) => `#chats-list [aria-label="More for ${name}"]`;
    await choose(page, row("first question"), "Rename…");
    await page.keyboard.type("Pigpen");
    await page.keyboard.press("Enter");
    await choose(page, row("second question"), "Pin");
    assert((await texts(page, "#chats-list h2")).join() === "Pinned,Today" && (await chatTitles(page)).join() === "second question,Pigpen", `${await texts(page, "#chats-list h2")}: ${await chatTitles(page)}`);
    await page.reload({ waitUntil: "load" });
    assert((await chatTitles(page)).join() === "second question,Pigpen" && (await page.title()) === "Pigpen — Ciphey", "after a reload");
    await choose(page, row("Pigpen"), "Delete");
    assert((await chatTitles(page)).join() === "second question" && !(await page.$(".turn")), "Delete");
    await page.click("#undo");
    assert((await chatTitles(page)).length === 2 && (await written(page)) === "The one about pigpen.", "Undo");
    await choose(page, "#more", "Delete All Chats");
    assert((await chatTitles(page)).length === 0 && (await page.evaluate(() => localStorage.getItem("ciphey-chats"))) === null, "Delete All Chats");
    await page.click("#undo");
    assert((await chatTitles(page)).length === 2, "Undo of Delete All Chats");
    return "2 chats";
  }),
);

await check("chat: a temporary chat isn’t in the history, a link opens a copy of a chat, and it can be saved as a file", () =>
  onChat(FOUND, {}, CONNECTED, async (page) => {
    await page.click("#temporary");
    await say(page, `Decode this: ${LAYERS}`);
    await answered(page);
    const kept = () => page.evaluate(() => [localStorage.getItem("ciphey-chats"), document.getElementById("strip").hidden].join());
    assert((await kept()) === ",false", await kept());
    await page.reload({ waitUntil: "load" });
    assert((await text(page, ".turn .answer__text")) === LIGHTHOUSE_TEXT, "a reload lost it");
    await page.evaluate(() => {
      const make = URL.createObjectURL;
      URL.createObjectURL = (blob) => {
        void blob.text().then((t) => void (window.__file = t));
        return make(blob);
      };
    });
    await choose(page, "#more", "Export as Markdown");
    await page.waitForFunction(() => window.__file);
    const file = await page.evaluate(() => window.__file);
    assert(file.includes(LIGHTHOUSE_TEXT) && file.includes("1. **Base64**") && file.includes("It’s a **sentence** in English."), file.slice(0, 300));
    await choose(page, "#more", "Share…");
    await page.waitForSelector("#share-dialog[open]");
    const link = await page.$eval("#share-url", (el) => el.value);
    assert(link.startsWith(`${base}chat/#chat=`) && /anyone who gets it can read/.test(await text(page, "#share-warning")), link.slice(0, 100));
    const other = await open(link.slice(base.length));
    try {
      await other.waitForSelector(".turn .answer__text");
      const copy = await other.evaluate(() => [document.querySelector(".turn .answer__text").textContent, location.hash, localStorage.getItem("ciphey-chats"), document.getElementById("strip").hidden].join("|"));
      assert(copy === `${LIGHTHOUSE_TEXT}|||false`, copy);
      await other.click("#save-chat");
      assert((await chatTitles(other)).length === 1, "Save in History");
    } finally {
      await other.closeAll();
    }
    return `${link.length} characters`;
  }),
);

await check("chat: the box takes a file, a long paste and commands", () =>
  onChat([{ say: "Yes." }], {}, CONNECTED, async (page) => {
    const attach = (name, content) =>
      page.evaluate(
        (n, c) => {
          const data = new DataTransfer();
          data.items.add(new File([c], n, { type: "text/plain" }));
          const input = document.getElementById("file");
          input.files = data.files;
          input.dispatchEvent(new Event("change", { bubbles: true }));
        },
        name,
        content,
      );
    await attach("notes.txt", LAYERS);
    await page.waitForSelector("#attached:not([hidden])");
    await say(page, "what is in it?");
    await answered(page);
    assert((await page.$eval(".turn__file", (el) => [el.open, el.querySelector("pre").textContent].join())) === `false,${LAYERS}` && (await page.$eval("#attached", (el) => el.hidden)), "the file");
    const told = page.asked[0].body.messages[1].content;
    assert(/what is in it\?/.test(told) && /the file "notes\.txt"/.test(told) && told.includes(LAYERS), told);
    await page.evaluate((t) => {
      const data = new DataTransfer();
      data.setData("text/plain", t);
      document.getElementById("message").dispatchEvent(new ClipboardEvent("paste", { clipboardData: data, bubbles: true, cancelable: true }));
    }, "QUJD".repeat(600));
    assert(/Pasted text.*2,400 characters/.test(await text(page, "#attached")) && (await page.$eval("#message", (el) => el.value)) === "", await text(page, "#attached"));
    await page.click('#attached [aria-label="Remove Pasted text"]');
    await attach("big.txt", "A".repeat(200_000));
    await page.waitForSelector("#message-error:not([hidden])");
    const refused = await text(page, "#message-error");
    assert(/big\.txt|characters/.test(refused), refused);
    await page.focus("#message");
    await page.keyboard.type("/");
    const all = await page.$$eval("#commands [role=option]", (els) => els.length);
    await page.keyboard.type("ha");
    assert(all >= 4 && (await texts(page, "#commands .commands__name")).join() === "/harder", (await texts(page, "#commands .commands__name")).join());
    await page.keyboard.press("Enter");
    const filled = await page.evaluate(() => [document.getElementById("message").value.slice(0, 11), document.getElementById("commands").hidden, document.querySelectorAll(".turn").length].join());
    assert(filled === "Try harder:,true,2", filled);
    assert(/^\d+ characters$/.test(await text(page, "#count")), await text(page, "#count"));
    return `${all} commands`;
  }),
);

await check("chat: the model and how long it thinks are chosen at the top, and the service isn’t asked before", () =>
  onChat([{ say: "Yes." }], {}, CONNECTED, async (page) => {
    assert(page.listed() === 0 && (await text(page, "#model-name")) === "model", await text(page, "#model-name"));
    await page.click("#model-button");
    await page.waitForFunction(() => document.querySelectorAll("#model-list [role=option]").length > 0 && !document.getElementById("model-note").textContent);
    await page.select("#quick-effort", "high");
    await page.focus("#model-find");
    await page.keyboard.type("another/one");
    await page.keyboard.press("Enter");
    assert((await text(page, "#model-name")) === "one" && !(await page.$("#picker:popover-open")), await text(page, "#model-name"));
    await say(page, "hello there");
    await answered(page);
    const { model, reasoning_effort } = page.asked[0].body;
    assert(model === "another/one" && reasoning_effort === "high" && page.listed() === 1, `${model}, ${reasoning_effort}`);
    await chord(page, ["Control"], "/");
    assert(await page.$eval("#shortcuts", (el) => el.open && el.querySelectorAll("dt").length === el.querySelectorAll("dd").length), "the shortcuts");
    await page.keyboard.press("Escape");
    // Without a network there's a line that says so
    await page.setOfflineMode(true);
    await page.waitForSelector("#offline:not([hidden])");
    await page.setOfflineMode(false);
    await page.waitForSelector("#offline[hidden]");
    return `${model}, ${reasoning_effort}`;
  }),
);

await check("chat: on a phone the chats are a drawer, and what is behind it can’t be reached", () =>
  onChat([{ say: "Yes." }], { width: 375, height: 700 }, CONNECTED, async (page) => {
    await say(page, "first question");
    await answered(page);
    const state = () => page.evaluate(() => [getComputedStyle(document.getElementById("sidebar")).visibility, document.getElementById("stage").inert, document.activeElement.id].join());
    assert((await state()).startsWith("hidden,false"), await state());
    await page.click("#open-chats");
    assert((await state()) === "visible,true,close-chats", await state());
    await page.keyboard.press("Escape");
    await page.waitForFunction(() => getComputedStyle(document.getElementById("sidebar")).visibility === "hidden");
    assert((await state()) === "hidden,false,open-chats", await state());
    await page.click("#open-chats");
    await page.waitForFunction(() => document.getElementById("sidebar").getBoundingClientRect().left === 0);
    await page.click("#new");
    assert(!(await page.$(".turn")) && !(await page.$eval("#stage", (el) => el.inert)), "New Chat left the drawer open");
    return "opens, closes";
  }),
);

await check("chat: a new chat has its box at the bottom of a phone and under the title elsewhere, with whole labels and examples", async () => {
  const look = (page) =>
    page.evaluate(() => {
      const at = (id) => document.getElementById(id).getBoundingClientRect();
      const label = document.getElementById("model-name");
      const stops = [...document.querySelectorAll("#main :is(button, textarea, a, summary)")].filter((el) => el.checkVisibility());
      const place = (id) => stops.findIndex((el) => el.closest(`#${id}`));
      const small = [...document.querySelectorAll("#bar button")].filter((b) => b.checkVisibility() && Math.min(b.offsetWidth, b.offsetHeight) < 44);
      const lines = document.createRange();
      lines.selectNodeContents(label);
      return {
        dock: Math.round(at("dock").bottom - innerHeight),
        order: ["setup", "examples", "composer"].sort((a, b) => place(a) - place(b)).join(),
        seen: ["setup", "examples", "composer"].sort((a, b) => at(a).top - at(b).top).join(),
        small: small.map((b) => b.id).join(),
        label: `${label.textContent} ${lines.getClientRects().length} ${label.scrollWidth <= label.clientWidth}`,
        cut: [...document.querySelectorAll(".example__text")].filter((el) => el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1).length,
        note: parseFloat(getComputedStyle(document.getElementById("message-note")).fontSize) >= 14,
      };
    });
  const whole = { small: "", label: "Connection 1 true", cut: 0, note: true };
  const same = (a, b, what) => assert(Object.entries(b).every(([k, v]) => a[k] === v), `${what}: ${JSON.stringify(a)}`);
  for (const saved of ["light", "tron-legacy", "miku", "lumon"]) {
    for (const [width, height] of [[390, 844], [320, 640]]) {
      await onChat(FOUND, { width, height, saved }, null, async (page) => {
        same(await look(page), { ...whole, dock: 0, order: "setup,examples,composer" }, `${saved} ${width}`);
      });
    }
  }
  await onChat(FOUND, { width: 390, height: 844 }, null, async (page) => {
    await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
    assert((await look(page)).dock === 0, "the box isn’t at the bottom at the page’s end");
    // The commands are over the box, in the window
    await page.focus("#message");
    await page.keyboard.type("/");
    const over = await page.evaluate(() => [document.getElementById("commands").getBoundingClientRect(), document.getElementById("message").getBoundingClientRect()].map((r) => r.top));
    assert(over[0] >= 0 && over[0] < over[1], `the commands are at ${over}`);
    // A wider window: what is written and the focus stay
    await page.setViewport({ width: 1280, height: 900 });
    await page.waitForFunction(() => document.getElementById("setup").parentElement.id === "dock");
    const wide = await look(page);
    same(wide, { ...whole, order: "setup,composer,examples", seen: "setup,composer,examples" }, "1280");
    assert((await page.evaluate(() => [document.activeElement.id, document.activeElement.value].join())) === "message,/", "the focus or the text was lost");
  });
  for (const path of ["ai/", "identify/"]) {
    const page = await open(path, { width: 390, height: 844 });
    try {
      const sizes = await page.$$eval(".site-header__actions > *", (els) => els.map((el) => Math.min(el.offsetWidth, el.offsetHeight)));
      assert(sizes.length === 2 && sizes.every((s) => s >= 44), `${path}: ${sizes}`);
    } finally {
      await page.closeAll();
    }
  }
  return "4 themes";
});

await check("chat: what can go wrong with a service is explained in the conversation", async () => {
  const seen = [];
  for (const [error, title, says, action] of [
    [[401, `No such key: ${AI_KEY}`], "openrouter.ai Refused the Key", /Check that it’s whole.*openrouter\.ai says: “No such key: …”/, "Change Connection"],
    [[402, "Pay first"], "No Credit Left at openrouter.ai", /has no credit left/, "Change Connection"],
    [[404, "No such model"], "openrouter.ai Doesn’t Know This Model", /no model called some\/model/, "Change Connection"],
    [[400, "This model does not support tools"], "This Model Can’t Use Tools", /Choose a model that can/, "Change Connection"],
    [[400, "maximum context length is 10"], "Too Long for This Model", /Choose a model that takes more/, "Change Connection"],
    [[400, "Nope"], "openrouter.ai Refused the Request", /says: “Nope”/, "Try Again"],
  ]) {
    await onChat([{ error }], {}, CONNECTED, async (page) => {
      await say(page, LAYERS);
      assert((await answered(page)) === title, `${error}: ${await text(page, "#turns")}`);
      const notice = await page.$eval(".turn .notice", (el) => [el.getAttribute("role"), el.textContent, [...el.querySelectorAll("button")].map((b) => b.textContent).join()]);
      assert(notice[0] === "alert" && says.test(notice[1]) && notice[2].startsWith(action) && notice[2].endsWith("Try Again"), notice.join(" | "));
      seen.push(title);
    });
  }
  await onChat([{ error: [429, "Slow down"] }, { say: "Here." }], {}, CONNECTED, async (page) => {
    await say(page, LAYERS);
    await page.waitForFunction(() => /^openrouter\.ai is limiting requests\. Trying again in \d+ seconds?\.$/.test(document.querySelector(".turn__status p")?.textContent ?? ""));
    await pressButton(page, ".turn", "Try Now");
    assert((await answered(page)) === "said", "Try Now");
  });
  await onChat([{ say: "Half of", finish: "length" }, { say: " it all." }], {}, CONNECTED, async (page) => {
    await say(page, "explain it");
    await answered(page);
    assert(/reached the model’s limit/.test(await text(page, ".turn__end")), await text(page, ".turn__end"));
    await pressButton(page, ".turn", "Continue");
    await answered(page);
    assert((await written(page)) === "Half of it all.", await written(page));
  });
  return `${seen.length + 1} errors, and a cut answer`;
});

await check("chat: Shift+Enter makes a line, the box grows up to a limit and stays in the window, and an answer is said", () =>
  onChat(FOUND, { width: 375, height: 700 }, CONNECTED, async (page) => {
    const box = () => page.$eval("#message", (el) => ({ height: el.offsetHeight, scrolls: el.scrollHeight > el.clientHeight + 1, bottom: document.getElementById("dock").getBoundingClientRect().bottom, value: el.value }));
    await page.focus("#message");
    const one = await box();
    assert(one.bottom <= 701, `the box ends at ${one.bottom}`);
    await page.keyboard.type("Decode this:");
    await chord(page, ["Shift"], "Enter");
    await chord(page, ["Shift"], "Enter");
    const three = await box();
    assert(three.value === "Decode this:\n\n" && three.height > one.height && !three.scrolls, JSON.stringify([one, three]));
    await setValue(page, "#message", "line\n".repeat(60));
    const many = await box();
    assert(many.scrolls && many.height < 300, JSON.stringify(many));
    await page.evaluate(() => {
      window.__said = [];
      new MutationObserver(() => window.__said.push(document.getElementById("announcer").textContent)).observe(document.getElementById("announcer"), { childList: true });
    });
    await say(page, `Decode this:\n${LAYERS}`);
    assert((await answered(page)) === "Plaintext Found", await text(page, "#turns"));
    // The whole answer once it's there, and not each word of it
    await page.waitForFunction((t) => window.__said.includes(`Plaintext found: ${t}. It’s a sentence in English.`), { timeout: 5_000 }, LIGHTHOUSE_TEXT);
    const now = await page.evaluate(() => {
      const { top } = document.querySelector(".turn__card").getBoundingClientRect();
      const bar = document.getElementById("bar").getBoundingClientRect().bottom;
      return { focused: document.activeElement.id, seen: top >= bar && top < 350, live: [document.getElementById("log").getAttribute("role"), document.getElementById("turns").getAttribute("aria-live")].join(), top };
    });
    assert(now.focused === "message" && now.seen && now.live === "log,off", JSON.stringify(now));
    const after = await box();
    assert(after.height === one.height && after.bottom <= 701, `the box didn’t shrink again: ${JSON.stringify(after)}`);
    return `${one.height}, ${three.height} and ${many.height} px`;
  }),
);

await check("chat: Markdown is drawn, and hostile text from the reader, the decoders, the model or a link stays text", () => {
  const evil = '<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>';
  const md = `${evil}\n\n| a | b |\n|---|---|\n| ${evil} | 2 |\n\n\`\`\`py\n${evil}\n\`\`\`\n\n[ok](https://good.example/x) [bad](javascript:window.__xss=3) ![pic](https://pic.example/p.png)`;
  return onChat([{ think: evil, calls: [runs("T0", "Base64", { why: evil }), declares("T1", evil, { reading: evil, why: evil })] }, { say: md }], {}, CONNECTED, async (page) => {
    await say(page, `${evil} is what it says, I think: \`${b64(evil)}\``);
    await answered(page);
    const look = () =>
      page.evaluate(() => ({
        xss: typeof window.__xss,
        made: document.querySelectorAll("#turns img, #turns script, #sidebar li img").length,
        said: document.querySelector(".turn__message").textContent.includes("<img"),
        plain: document.querySelector(".turn .answer__text")?.textContent,
        code: document.querySelector(".md__code pre")?.textContent,
        cells: document.querySelectorAll(".md td").length,
        links: [...document.querySelectorAll(".md a")].map((a) => `${a.href} ${a.target} ${a.rel}`).join(),
      }));
    const want = JSON.stringify({ xss: "undefined", made: 0, said: true, plain: evil, code: evil, cells: 2, links: "https://good.example/x _blank noopener noreferrer,https://pic.example/p.png _blank noopener noreferrer" });
    assert(JSON.stringify(await look()) === want, JSON.stringify(await look()));
    await page.reload({ waitUntil: "load" });
    assert(JSON.stringify(await look()) === want, `after a reload: ${JSON.stringify(await look())}`);
    return "no markup, no script";
  });
});

// --- The pages' policy ----------------------------------------------------------------------

for (const path of Object.keys(CSP)) {
  await check(`csp: ${path || "home"} carries exactly the policy, as its first element after the charset`, async () => {
    const html = await sourceHtml(path);
    const head = html.slice(0, html.indexOf("</head>"));
    const tags = [...head.matchAll(/<(meta|script|link|style|title|base)\b[^>]*>/gi)].map((m) => m[0]);
    assert(/^<meta charset=/i.test(tags[0] ?? ""), `first tag ${tags[0]}`);
    assert(tags[1] === `<meta http-equiv="Content-Security-Policy" content="${CSP[path]}">`, `second tag ${tags[1]}`);
    assert(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), "an inline script");
    assert(!/<style\b|\sstyle=|\son[a-z]+=/i.test(html), "an inline style or handler");
    assert((html.match(/Content-Security-Policy/g) ?? []).length === 1, "more than one policy");
    return "exact, first";
  });
}

await check("home: a 20 s search with no plaintext ends without a crash", async () => {
  const page = await open("");
  try {
    await engineReady(page);
    await settings(page, { timeout: 20 });
    await submit(page, "kq8vZ2mXw!9tLr#", NEVER);
    const r = await decodeResult(page, 60_000);
    assert(/No matching answer found in 20 seconds|tried everything|before the browser ran out of memory/.test(r.title ?? ""), `got ${r.title}`);
    return r.title;
  } finally {
    await page.closeAll();
  }
});

// --- Accessibility --------------------------------------------------------------------------

await axeEverywhere("home (first visit)", "", async (page) => {
  await engineReady(page);
});
await axeEverywhere("home (result, box selected)", "", async (page) => {
  await engineReady(page);
  await submit(page, EXAMPLES.find((e) => e.id === "base64x3").input);
  await decodeResult(page);
  await page.click("#graph .box--answer");
  await page.waitForFunction(() => /can’t read this text/.test(document.getElementById("panel").textContent), { timeout: 30_000 });
});
await axeEverywhere("home (details)", "", async (page) => {
  await engineReady(page);
  await submit(page, "sam@example.com");
  await decodeResult(page);
  await page.click("#details-open");
  await detailsReady(page);
});
await axeEverywhere("home (searching)", "", async (page) => {
  await engineReady(page);
  await submit(page, HARD, NEVER);
  await new Promise((r) => setTimeout(r, 1200));
});
await axeEverywhere("home (nothing found)", "", async (page) => {
  await engineReady(page);
  await settings(page, { timeout: 1 });
  await submit(page, "kq8vZ2mXw!9tLr#");
  await decodeResult(page);
});
await axeEverywhere("home (settings)", "", async (page) => {
  await engineReady(page);
  await page.click("#open-settings");
  await setValue(page, "#words", "one\ntwo");
  await page.click("#add-words");
  await setValue(page, "#github-link", "https://example.com/names.txt");
  await page.click("#github-import");
});
await axeEverywhere("home (a mistake in the crib)", "", async (page) => {
  await setCrib(page, "flag{", true);
  await page.waitForSelector("#crib-error:not([hidden])", { timeout: 60_000 });
});
await axeEverywhere("home (nothing has the crib)", "", async (page) => {
  await engineReady(page);
  await settings(page, { timeout: 1 });
  await submit(page, SENTENCE, "flag\\{");
  await decodeResult(page);
  assert((await page.$("#must")) !== null, "no line about the crib");
});
await axeEverywhere("home (share dialog)", "", async (page) => {
  await engineReady(page);
  await submit(page, "aGVsbG8gdGhlcmUgZ2VuZXJhbA==");
  await decodeResult(page);
  await page.click("#share");
  await page.waitForSelector("#share-dialog[open]");
});
const TRON = ["tron-legacy", "tron-clu", "tron-encom"];
for (const theme of ["capptucin", "darcula", "girly", ...TRON, ...EVANGELION, "miku", "barbie", "lumon"]) {
  await check(`axe home ${theme}: the box, a result with a box selected, its details, and the settings`, async () => {
    const page = await open("", { saved: theme });
    try {
      await engineReady(page);
      await axe(page, `${theme} box`);
      await submit(page, EXAMPLES.find((e) => e.id === "base64x3").input);
      await decodeResult(page);
      await page.click("#graph .box--answer");
      await page.waitForFunction(() => /can’t read this text/.test(document.getElementById("panel").textContent), { timeout: 30_000 });
      await axe(page, `${theme} result`);
      // The same boxes as a list, which some themes put on another background
      const { width, height } = page.viewport();
      await page.setViewport({ width: 390, height: 844 });
      await page.waitForSelector("#graph.step-list .box--answer");
      await axe(page, `${theme} result on a phone`);
      const { overflow, out } = await sideways(page);
      assert(overflow <= 0, `the page scrolls sideways by ${overflow} px (${out})`);
      await page.setViewport({ width, height });
      await page.click("#panel-details");
      await detailsReady(page);
      await axe(page, `${theme} details`);
      await page.keyboard.press("Escape");
      await page.click("#open-settings");
      await axe(page, `${theme} settings`);
      axeRuns += 5;
      return "0 violations";
    } finally {
      await page.closeAll();
    }
  });
}
// These change more than the colours: the other pages too, and a phone's width
for (const theme of [...TRON, ...EVANGELION, "miku", "barbie", "lumon"]) {
  await check(`axe tools ${theme}: identify with its filters open, language, and no page scrolls sideways at 320 px`, async () => {
    for (const [path, prepare] of [
      ["", async (p) => {
        await submit(p, EXAMPLES.find((e) => e.id === "base64x3").input);
        await decodeResult(p);
        await p.click("#open-settings");
      }],
      ["identify/", async (p) => {
        await p.click("#filters summary");
        await p.click("#examples .chip");
        await p.waitForSelector("#matches:not([hidden]) .match");
      }],
      ["language/", async (p) => {
        await p.click("#examples .chip:nth-child(3)");
        await p.waitForFunction(() => document.getElementById("verdict-title").textContent === "Not language");
      }],
    ]) {
      const page = await open(path, { saved: theme, width: 320, height: 640 });
      try {
        await engineReady(page);
        await prepare(page);
        await axe(page, `${theme} ${path || "home"}`);
        axeRuns++;
        const { overflow, out } = await sideways(page);
        assert(overflow <= 0, `${path || "home"} scrolls sideways by ${overflow} px (${out})`);
      } finally {
        await page.closeAll();
      }
    }
    return "0 violations";
  });
}
await axeEverywhere("identify (matches, filters open)", "identify/", async (page) => {
  await engineReady(page);
  await page.click("#filters summary");
  await page.click("#examples .chip");
  await page.waitForSelector("#matches:not([hidden]) .match");
});
await axeEverywhere("identify (nothing found)", "identify/", async (page) => {
  await engineReady(page);
  await setValue(page, "#text", "zzzz");
  await page.waitForSelector("#matches-none:not([hidden])");
});
await axeEverywhere("language (verdict)", "language/", async (page) => {
  await engineReady(page);
  await page.click("#examples .chip");
  await page.waitForFunction(() => document.getElementById("verdict-title").textContent !== "Type some text");
});
await axeEverywhere("ai (first visit, fields missing)", "ai/", async (page) => {
  await engineReady(page);
  await setValue(page, "#input", "text");
  await page.click("#start");
  await page.waitForFunction(() => document.activeElement.id === "key");
});
for (const [theme, width] of [["light", 1280], ["dark", 390], ["tron-legacy", 320], ["tron-clu", 1280], ["evangelion", 1280], ["nerv", 320], ["miku", 390], ["barbie", 1280], ["lumon", 1280], ["lumon", 320]]) {
  await check(`axe ai ${theme} ${width}px: running, a step selected, an answer, and an error`, async () => {
    const at = { width, ...(["light", "dark"].includes(theme) ? { theme } : { saved: theme }) };
    const look = async (page, state) => {
      await axe(page, `ai ${theme} ${width} ${state}`);
      axeRuns++;
      const { overflow, out } = await sideways(page);
      assert(overflow <= 0, `${state}: the page scrolls sideways by ${overflow} px (${out})`);
    };
    const page = await openAi([...LIGHTHOUSE.slice(0, 3), { silent: true }], at);
    try {
      await steer(page, LAYERS);
      await page.waitForFunction(() => /^Request 4/.test(document.getElementById("status-text").textContent));
      await look(page, "running");
      await page.click("#stop");
      await steered(page);
      await look(page, "stopped");
    } finally {
      await page.closeAll();
    }
    const done = await openAi([...LIGHTHOUSE, { error: [401, "Invalid key"] }], at);
    try {
      await steer(done, LAYERS);
      await steered(done);
      await done.click('[data-step="3"] .step__name');
      await done.click("#keep-looking");
      await look(done, "answer");
      await done.click("#verdict form button");
      await steered(done);
      await look(done, "error");
    } finally {
      await done.closeAll();
    }
    return "0 violations";
  });
}
await axeEverywhere("chat (first visit)", "chat/", engineReady);
for (const [theme, width] of [["light", 1280], ["dark", 1280], ["light", 375], ["dark", 375], ["girly", 1280], ["tron-legacy", 320], ["tron-clu", 1280], ["evangelion", 1280], ["nerv", 320], ["miku", 390], ["barbie", 1280], ["barbie", 320], ["lumon", 1280], ["lumon", 320]]) {
  await check(`axe chat ${theme} ${width}px: running, an answer, its menus and dialogs, one in Markdown, and an error`, async () => {
    // Tall enough for all of it: axe takes a button that is half under the box at the bottom for a small one
    const at = { width, height: 3000, path: "chat/", ...(["light", "dark"].includes(theme) ? { theme } : { saved: theme }) };
    const md = "## Steps\n\n1. **Base64**\n   - `a`\n\n> quoted\n\n| a | b |\n|---|--:|\n| 1 | 2 |\n\n```python\nprint('a rather long line of code that has to scroll inside of its box, not the page')\n```\n\n[A link](https://example.com)";
    const script = [LIGHTHOUSE[0], { silent: true }, { calls: [declares("T1", "616f6e", { reading: "a hex string" })] }, { say: "It’s hexadecimal." }, { say: md }, { error: [401, "Invalid key"] }];
    const page = await openAi(script, at);
    const look = async (state) => {
      await axe(page, `chat ${theme} ${width} ${state}`);
      axeRuns++;
      const { overflow, out } = await sideways(page);
      assert(overflow <= 0, `${state}: the page scrolls sideways by ${overflow} px (${out})`);
    };
    try {
      await say(page, LAYERS);
      await page.waitForFunction(() => document.querySelectorAll(".turn .step").length === 1 && /^Thinking/.test(document.querySelector(".turn__status p")?.textContent ?? ""));
      await look("running");
      await page.click("#stop");
      await answered(page);
      await pressButton(page, ".turn", "Continue");
      await answered(page);
      await page.click(".turn__steps summary");
      await look("answer");
      if (width < 760) {
        await page.click("#open-chats");
        await page.waitForFunction(() => document.getElementById("sidebar").getBoundingClientRect().left === 0);
        await look("the drawer");
      }
      await page.click("#chats-list .history__remove");
      await look("a chat’s menu");
      await page.keyboard.press("Escape");
      if (width < 760) {
        await page.click("#close-chats");
        await page.waitForFunction(() => getComputedStyle(document.getElementById("sidebar")).visibility === "hidden");
      }
      await page.click("#model-button");
      await page.waitForFunction(() => document.querySelectorAll("#model-list [role=option]").length > 0 && !document.getElementById("model-note").textContent);
      await look("the models");
      await page.click("#open-connection");
      await look("the connection");
      await page.click("#connection-done");
      await setValue(page, "#message", "");
      await page.focus("#message");
      await page.keyboard.type("/");
      await look("the commands");
      await say(page, "how does it work, and why?");
      await answered(page, 2);
      await look("Markdown");
      await page.click('.turn--reader:last-of-type [aria-label="Edit Message"], [aria-label="Edit Message"]');
      await look("editing");
      await page.keyboard.press("Escape");
      await say(page, "look again");
      await answered(page, 3);
      await look("error");
    } finally {
      await page.closeAll();
    }
    return "0 violations";
  });
}
await axeEverywhere("privacy policy", "privacy.html", async (page) => {
  await page.waitForFunction(() => /^Privacy Policy$/.test(document.querySelector("h1").textContent));
});

await check("narrow screens: no page scrolls sideways at 320 px", async () => {
  const widths = [];
  for (const [path, fill] of [
    ["", async (p) => {
      await submit(p, EXAMPLES.find((e) => e.id === "base64x3").input);
      await decodeResult(p);
      await p.click("#graph .box--answer");
      await p.waitForSelector(".way", { timeout: 30_000 });
      await p.click("#panel-details");
      await detailsReady(p);
      const wide = await p.$eval("#details", (el) => el.scrollWidth - el.clientWidth);
      assert(wide <= 0, `the details scroll sideways by ${wide} px`);
      await p.keyboard.press("Escape");
      await p.click("#open-settings");
      const { overflow, out } = await sideways(p);
      assert(overflow <= 0, `settings scroll sideways by ${overflow} px (${out})`);
      await p.click("#settings-done");
    }],
    ["identify/", async (p) => {
      await p.click("#examples .chip");
      await p.waitForSelector("#matches:not([hidden]) .match");
    }],
    ["chat/", async (p) => {
      await say(p, `Decode this: ${LAYERS}`);
      await answered(p);
      await p.click("#open-chats");
    }],
    ["language/", async (p) => {
      await p.click("#examples .chip");
      await p.waitForFunction(() => document.getElementById("verdict-title").textContent !== "Type some text");
    }],
  ]) {
    const page = await open(path, { width: 320, height: 640 });
    try {
      await engineReady(page);
      await fill(page);
      const { overflow, out } = await sideways(page);
      assert(overflow <= 0, `${path || "home"} scrolls sideways by ${overflow} px (${out})`);
      widths.push(`${path || "home"} ok`);
    } finally {
      await page.closeAll();
    }
  }
  return widths.join(", ");
});

// --- Link previews --------------------------------------------------------------------------

for (const path of ["", "chat/", "identify/", "language/", "ai/", "privacy.html"]) {
  await check(`preview: a link to ${path || "home"} has its title, a description and the card`, async () => {
    const html = await sourceHtml(path);
    const head = html.slice(0, html.indexOf("</head>"));
    const tags = new Map([...head.matchAll(/<meta (?:property|name)="([^"]+)" content="([^"]*)">/g)].map((m) => [m[1], m[2]]));
    const site = "https://bee-san.github.io/Ciphey/";
    const expected = {
      "og:type": "website",
      "og:site_name": "Ciphey",
      "og:title": /<title>(.*)<\/title>/.exec(head)?.[1],
      "og:url": site + path,
      "og:image": `${site}og.png`,
      "og:image:width": "1200",
      "og:image:height": "630",
      "twitter:card": "summary_large_image",
      "twitter:title": tags.get("og:title"),
      "twitter:description": tags.get("og:description"),
      "twitter:image": `${site}og.png`,
      "theme-color": "#17389b",
    };
    for (const [name, content] of Object.entries(expected)) assert(tags.get(name) === content, `${name} is ${tags.get(name)}, not ${content}`);
    assert(tags.get("og:description") && tags.get("og:image:alt"), "no description, or none of the picture");
    return tags.get("og:description");
  });
}

await check("preview: the card is on the site, 1200 x 630 px", async () => {
  const context = await browser.createBrowserContext();
  try {
    const page = await context.newPage();
    const response = await page.goto(`${base}og.png`, { waitUntil: "load" });
    assert(response?.status() === 200 && response.headers()["content-type"] === "image/png", `${response?.status()}, ${response?.headers()["content-type"]}`);
    // Chrome shows a picture in a page of its own
    const size = await page.$eval("img", (img) => `${img.naturalWidth} x ${img.naturalHeight}`);
    assert(size === "1200 x 630", `it's ${size}`);
    return size;
  } finally {
    await context.close();
  }
});

// --- What the pages asked for ---------------------------------------------------------------

await check("every page’s footer states the privacy promise and its one exception", async () => {
  assert(/Everything runs in the browser\. Text and files are never sent to a server, unless they’re shared with a link\./.test(await sourceHtml("")), "home: the promise");
  const promise = /Pasted text stays on this page, except that opening one of Identify’s lookup links/;
  for (const path of Object.keys(CSP)) {
    const html = await sourceHtml(path);
    assert(html.includes(`href="${new URL(base).pathname}privacy.html"`), `${path || "home"}: no link to the privacy policy`);
    // These pages send their texts away, so they must not say that they stay
    if (["chat/", "ai/"].includes(path)) assert(/texts are sent to the AI service set under Connection, and nowhere else/.test(html) && !promise.test(html), `${path}: footer`);
    else assert(!path || promise.test(html), `${path || "home"}: footer`);
    assert(/Tatoeba/.test(html) && /CC BY-SA 4\.0/.test(html), `${path || "home"}: data credits`);
  }
  return `${Object.keys(CSP).length} pages`;
});

if (!only) {
  report("privacy: no request left the site’s origin, but for the word lists imported and the chat’s and the AI page’s service", problems.foreign.size === 0, [...problems.foreign].slice(0, 5).join(", "));
  report("no CSP violations", problems.csp.length === 0, problems.csp.slice(0, 5).join("; "));
  report("no console errors", problems.console.length === 0, problems.console.slice(0, 5).join("; "));
}

await browser.close();
server?.close();
const passed = results.filter((r) => r.ok).length;
console.log(`\n${passed}/${results.length} checks passed, ${axeRuns} axe runs (${AXE_TAGS.join(", ")}) against ${base}`);
console.log(failed ? "E2E_FAIL" : "E2E_OK");
process.exit(failed ? 1 : 0);
