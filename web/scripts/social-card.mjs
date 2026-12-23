#!/usr/bin/env node
// Draws public/og.png, the picture of a link to the site, from design/social-card.html:
//
//   CHROME=/path/to/chrome node scripts/social-card.mjs
import { statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import puppeteer from "puppeteer-core";

const out = fileURLToPath(new URL("../public/og.png", import.meta.url));
const browser = await puppeteer.launch({ executablePath: process.env.CHROME, headless: true, args: ["--no-sandbox", "--disable-gpu"] });
try {
  const page = await browser.newPage();
  await page.setViewport({ width: 1200, height: 630, deviceScaleFactor: 1 });
  await page.goto(new URL("../design/social-card.html", import.meta.url).href, { waitUntil: "load" });
  // Without its fonts, which come from the network, the card would be drawn in others
  const missing = await page.evaluate(async () => {
    const fonts = await Promise.all([...document.fonts].map((font) => font.load().catch(() => font)));
    return fonts.filter((font) => font.status !== "loaded").map((font) => `${font.family} ${font.weight}`);
  });
  if (missing.length) throw new Error(`these fonts didn’t load: ${missing.join(", ")}`);
  await page.screenshot({ path: out });
} finally {
  await browser.close();
}
console.log(`og.png ${Math.round(statSync(out).size / 1000)} KB`);
