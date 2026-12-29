#!/usr/bin/env node
// The screenshots in web/screenshots/, for the pull request and the README: the home
// page's first visit, results, settings and themes, Identify's highlights and the language
// panel, at desktop and phone sizes. Viewport shots, at most 1280 px on each side.
//
//   CHROME=/path/to/chrome node scripts/screenshots.mjs        # needs a build in dist/
import { mkdirSync, statSync } from "node:fs";
import puppeteer from "puppeteer-core";
import { serve } from "./serve.mjs";

const out = new URL("../screenshots/", import.meta.url).pathname;
mkdirSync(out, { recursive: true });
const path = process.env.BASE_PATH ?? "/Ciphey/";
const server = await serve({ port: 0, root: new URL("../dist", import.meta.url).pathname, base: path });
const base = `http://127.0.0.1:${server.address().port}${path}`;
const browser = await puppeteer.launch({ executablePath: process.env.CHROME, headless: true, args: ["--no-sandbox", "--disable-gpu"] });

const DESKTOP = { width: 1280, height: 900, deviceScaleFactor: 1 };
// A phone at 2x: 390 x 640 CSS px, 780 x 1280 image px
const PHONE = { width: 390, height: 640, deviceScaleFactor: 2, isMobile: true, hasTouch: true };

/** `theme` is the device's, light or dark, and `saved` one picked in the settings before. */
async function shot(name, path, viewport, theme, prepare, saved) {
  const context = await browser.createBrowserContext();
  const page = await context.newPage();
  if (saved) await page.evaluateOnNewDocument((t) => localStorage.setItem("ciphey-theme", t), saved);
  await page.setViewport(viewport);
  await page.emulateMediaFeatures([{ name: "prefers-color-scheme", value: theme }]);
  await page.goto(base + path, { waitUntil: "load" });
  // The pages with Ciphey then load its other languages, and search again once they're there
  const mark = /^(identify|language)/.test(path) ? "ciphey-ready" : "ciphey-languages";
  await page.waitForFunction((m) => performance.getEntriesByName(m).length > 0, { timeout: 60_000 }, mark);
  await prepare(page);
  // Settle: animations, the tree's last frame
  await new Promise((r) => setTimeout(r, 400));
  const file = `${out}${name}.png`;
  await page.screenshot({ path: file });
  await context.close();
  console.log(`${name}.png ${Math.round(statSync(file).size / 1000)} KB`);
}

const setValue = (page, selector, value) =>
  page.$eval(
    selector,
    (el, v) => {
      el.value = v;
      el.dispatchEvent(new Event("input", { bubbles: true }));
    },
    value,
  );

/** Checks `ids`' examples one after another, so the history has them, and stays at the last. */
const check = async (page, ...ids) => {
  for (const id of ids) {
    await page.click("#new");
    await page.click(`#examples [data-example="${id}"]`);
    await page.waitForFunction(() => document.getElementById("progress").hidden && document.querySelector("#answer .answer__text"), { timeout: 30_000 });
  }
};
const ALL = ["aws", "jwt", "morse", "ctf-flag", "base64x3"];
/** Selects the plaintext's box and waits for the panel to fill. */
const selectAnswer = async (page) => {
  await page.click("#graph .box--answer");
  await page.waitForFunction(() => /can’t read this text/.test(document.getElementById("panel").textContent), { timeout: 30_000 });
};
const pickTheme = async (page, name) => {
  await page.click("#open-settings");
  await page.evaluate((n) => [...document.querySelectorAll("#themes .theme")].find((b) => b.textContent === n).click(), name);
  await page.click("#settings-done");
};

/** The chat, with a model that says what `calls` has, one request after another. */
const chat = async (page, ...messages) => {
  let asked = 0;
  await page.setRequestInterception(true);
  page.on("request", (r) => {
    if (new URL(r.url()).host !== "openrouter.ai") return r.continue();
    const headers = { "access-control-allow-origin": "*", "access-control-allow-headers": "authorization,content-type" };
    if (r.method() === "OPTIONS") return r.respond({ status: 204, headers });
    const [name, args] = CALLS[asked++ % CALLS.length];
    const delta = { tool_calls: [{ index: 0, id: `call-${asked}`, type: "function", function: { name, arguments: JSON.stringify(args) } }] };
    return r.respond({ contentType: "text/event-stream", headers, body: `data: ${JSON.stringify({ choices: [{ index: 0, delta, finish_reason: "tool_calls" }] })}\n\ndata: [DONE]\n\n` });
  });
  await page.evaluate(() => localStorage.setItem("ciphey-ai", JSON.stringify({ baseUrl: "https://openrouter.ai/api/v1", apiKey: "not-a-key", remember: true, model: "some/model", maxSteps: 20 })));
  await page.reload({ waitUntil: "load" });
  for (const message of messages) {
    await setValue(page, "#message", message);
    await page.focus("#message");
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => document.getElementById("stop").hidden && document.querySelector(".turn--ciphey:last-child .turn__end h2"), { timeout: 60_000 });
  }
};
// Base64 of ROT13 of "the flag is hidden under the bridge": the first run stops at the ROT13
const HIDDEN = "Z3VyIHN5bnQgdmYgdXZxcXJhIGhhcXJlIGd1ciBvZXZxdHI=";
const CALLS = [
  ["run_decoder", { text_name: "T0", decoder: "Base64", why: "It ends with an equals sign, as Base64 does." }],
  ["declare_plaintext", { text_name: "T1", begins: "gur synt", confidence: 0.4, why: "It has words, but I can’t read them." }],
  ["run_decoder", { text_name: "T0", decoder: "Base64", why: "It was Base64 before." }],
  ["run_decoder", { text_name: "T1", decoder: "caesar", why: "The hint says that a Caesar cipher is under it." }],
  ["declare_plaintext", { text_name: "T2", begins: "the flag", confidence: 0.98, why: "A sentence in English." }],
];
const CHAT = [`What does this say? ${HIDDEN}`, "That’s not it. Try a Caesar cipher on the result"];
await shot("chat-first-visit", "chat/", DESKTOP, "light", async () => {});
await shot("chat", "chat/", DESKTOP, "light", (p) => chat(p, CHAT[0]));
await shot("chat-reply-dark", "chat/", DESKTOP, "dark", (p) => chat(p, ...CHAT));
await shot("chat-mobile", "chat/", PHONE, "light", (p) => chat(p, ...CHAT));
await shot("home-first-visit", "", DESKTOP, "light", async () => {});
await shot("home-first-visit-mobile", "", PHONE, "light", async () => {});
await shot("home-first-visit-miku", "", DESKTOP, "dark", async () => {}, "miku");
await shot("home-first-visit-barbie", "", DESKTOP, "light", async () => {}, "barbie");
await shot("home-first-visit-lumon", "", DESKTOP, "light", async () => {}, "lumon");
await shot("home-result", "", DESKTOP, "light", async (p) => {
  await check(p, ...ALL);
  await selectAnswer(p);
});
await shot("home-result-dark", "", DESKTOP, "dark", async (p) => {
  await check(p, ...ALL);
  await selectAnswer(p);
});
await shot("home-details", "", DESKTOP, "light", async (p) => {
  await check(p, ...ALL);
  await p.click("#details-open");
  await p.waitForSelector('#details .details__body[aria-busy="false"]');
});
await shot("home-result-mobile", "", PHONE, "dark", (p) => check(p, "ctf-flag"));
// All of the steps on a phone: taller than its screen, so at 1x
await shot("home-steps-mobile", "", { ...PHONE, height: 1240, deviceScaleFactor: 1 }, "light", (p) => check(p, "base64x5"));
await shot("home-hash", "", DESKTOP, "light", (p) => check(p, "md5"));
await shot("home-settings", "", DESKTOP, "light", async (p) => {
  await check(p, "ctf-flag");
  await p.click("#open-settings");
  await setValue(p, "#words", "correct horse\nbattery staple");
  await p.click("#add-words");
});
for (const [id, name] of [["capptucin", "Capptucin"], ["darcula", "Darcula"], ["girly", "Girly Pop"], ["tron-legacy", "Tron Legacy"], ["tron-clu", "Tron CLU"], ["tron-encom", "Tron ENCOM"], ["evangelion", "Evangelion"], ["nerv", "NERV"], ["miku", "Hatsune Miku"], ["barbie", "Barbie"], ["lumon", "Lumon"]]) {
  await shot(`home-theme-${id}`, "", DESKTOP, "dark", async (p) => {
    await check(p, "base64x3");
    await pickTheme(p, name);
  });
}
for (const [name, theme, saved] of [["light", "light"], ["dark", "dark"], ["tron", "dark", "tron-legacy"], ["evangelion", "dark", "evangelion"], ["nerv", "dark", "nerv"], ["miku", "dark", "miku"], ["barbie", "light", "barbie"], ["lumon", "light", "lumon"]]) {
  await shot(`identify-${name}-desktop`, "identify/", DESKTOP, theme, async (p) => {
    await p.click("#examples .chip");
    await p.waitForSelector("#matches:not([hidden]) .match");
    await p.hover("#matches .match:nth-child(3)");
  }, saved);
}
await shot("identify-light-mobile", "identify/", PHONE, "light", async (p) => {
  await p.click("#examples .chip:nth-child(2)");
  await p.waitForSelector("#matches:not([hidden]) .match");
});
for (const [name, theme, saved] of [["dark", "dark"], ["light", "light"], ["tron", "dark", "tron-legacy"], ["evangelion", "dark", "evangelion"], ["nerv", "dark", "nerv"], ["miku", "dark", "miku"], ["barbie", "light", "barbie"], ["lumon", "light", "lumon"]]) {
  await shot(`language-${name}-desktop`, "language/", DESKTOP, theme, async (p) => {
    await p.click(name === "light" ? "#examples .chip:nth-child(2)" : "#examples .chip");
    await p.waitForFunction(() => document.getElementById("verdict-title").textContent !== "Type some text");
  }, saved);
}

await browser.close();
server.close();
