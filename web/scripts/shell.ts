// Build-time HTML for the pages: the header and footer Identify, Is it language? and the
// privacy policy share, the home page's smaller footer, the Content Security Policy, and the
// tags for link previews. The pages are plain HTML files with <!--shell:header-->,
// <!--shell:footer-->, <!--shell:home-footer-->, <!--shell:csp-->, <!--shell:social--> and
// <!--shell:connection--> placeholders, so the shell is in the HTML from the first byte (no JavaScript needed to see
// it) and written once, here.

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { Plugin } from "vite";
import { CONNECTION, CONNECTION_FORM } from "./connection.ts";

export type PageId = "decode" | "chat" | "identify" | "language" | "ai" | "privacy";

/** The tools, in the header's order. The AI page isn't one of them: it's a trial, and nothing links to it. */
const PAGES: ReadonlyArray<{ id: PageId; path: string; label: string }> = [
  { id: "decode", path: "", label: "Home" },
  { id: "chat", path: "chat/", label: "Chat" },
  { id: "identify", path: "identify/", label: "Identify" },
  { id: "language", path: "language/", label: "Is It Language?" },
];

/**
 * What a page may fetch besides the site's own files. The home page's settings import word
 * lists from GitHub, whose raw files all come from one host. The chat and the AI page ask the
 * service the reader names, at any address, or a model on this device.
 */
const ANY_SERVICE = " https: http://localhost:* http://127.0.0.1:*";
const CONNECT: Partial<Record<PageId, string>> = {
  decode: " https://raw.githubusercontent.com",
  chat: ANY_SERVICE,
  ai: ANY_SERVICE,
};

/** The home page has a clip of its own, for a first visit. No other page plays anything. */
const MEDIA: Partial<Record<PageId, string>> = { decode: "media-src 'self'" };

/**
 * GitHub Pages can't send headers, so the policy is a <meta> tag (which can't set
 * frame-ancestors or report-uri). Scripts, styles, workers and fetches are same-origin only,
 * and nothing is inline. The exceptions are in CONNECT and MEDIA. WebAssembly runs in the workers, which
 * the page's policy doesn't cover; their code is ours and only fetches its own .wasm file.
 */
export const csp = (page: PageId): string =>
  [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self'",
    "font-src 'self'",
    ...(MEDIA[page] ? [MEDIA[page]] : []),
    `connect-src 'self'${CONNECT[page] ?? ""}`,
    "worker-src 'self'",
    "manifest-src 'self'",
    "base-uri 'none'",
    "form-action 'none'",
  ].join("; ");

/** Where the site lives, whatever a build's base path: link previews need whole addresses. */
const SITE = "https://bee-san.github.io/Ciphey/";

/** Each page's address, and what a link to it says under the page's title. */
const SOCIAL: Record<PageId, { path: string; description: string }> = {
  decode: { path: "", description: "Paste any text to see what it is, and what it says if it’s encoded or encrypted. Runs in the browser." },
  chat: { path: "chat/", description: "Say what a text is, and a language model decodes it with Ciphey. Reply with a hint, and it looks again." },
  identify: { path: "identify/", description: "Find the API keys, IP addresses, web addresses, crypto wallets and CTF flags in a text. Runs in the browser." },
  language: { path: "language/", description: "Real words or a keyboard mash? Type some text to find out. Runs in the browser." },
  ai: { path: "ai/", description: "A language model picks Ciphey’s decoders one at a time, says why, and decides which text is the plaintext." },
  privacy: { path: "privacy.html", description: "What Ciphey stores and sends. It decodes text on the device it runs on, without analytics or cookies." },
};

/** What public/og.png shows (design/social-card.html). */
const CARD_ALT = "Ciphey: decode anything, in your browser. A line of Base64 becomes hexadecimal, which becomes flag{c1ph3y_runs_1n_y0ur_br0ws3r}.";

/**
 * The Open Graph and Twitter Card tags chat apps and social networks make a link's preview
 * from. Discord also draws the preview's edge in the theme colour, the site's highlight.
 * `title` is the page's own, as it is in the HTML (already escaped).
 */
export function social(page: PageId, title: string): string {
  const { path, description } = SOCIAL[page];
  const image = `${SITE}og.png`;
  const property = (name: string, content: string) => `<meta property="og:${name}" content="${content}">`;
  const named = (name: string, content: string) => `<meta name="${name}" content="${content}">`;
  return [
    property("type", "website"),
    property("site_name", "Ciphey"),
    property("title", title),
    property("description", esc(description)),
    property("url", SITE + path),
    property("image", image),
    property("image:type", "image/png"),
    property("image:width", "1200"),
    property("image:height", "630"),
    property("image:alt", esc(CARD_ALT)),
    named("twitter:card", "summary_large_image"),
    named("twitter:title", title),
    named("twitter:description", esc(description)),
    named("twitter:image", image),
    named("twitter:image:alt", esc(CARD_ALT)),
    named("theme-color", "#17389b"),
  ].join("\n");
}

interface Versions {
  ciphey: string;
  pywhat: string;
  gibberish: string;
}

function readVersions(file: string): Versions {
  if (!existsSync(file)) return { ciphey: "dev", pywhat: "dev", gibberish: "dev" };
  return JSON.parse(readFileSync(file, "utf8")) as Versions;
}

const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c] as string);

// Line icons on a 16-unit grid (the .icon class)
const svg = (cls: string, paths: string) => `<svg class="${cls}" viewBox="0 0 16 16" width="22" height="22" aria-hidden="true" focusable="false">${paths}</svg>`;
const SUN = svg("icon icon--sun", '<circle cx="8" cy="8" r="2.5"/><path d="M8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2M3.4 3.4l1.4 1.4M11.2 11.2l1.4 1.4M3.4 12.6l1.4-1.4M11.2 4.8l1.4-1.4"/>');
const MOON = svg("icon icon--moon", '<path d="M13.5 9.5A5.5 5.5 0 0 1 6.5 2.5a5.5 5.5 0 1 0 7 7z"/>');
const CODE = svg("icon", '<path d="M5.5 4.5 2 8l3.5 3.5M10.5 4.5 14 8l-3.5 3.5"/>');

const THEME_TOGGLE = `<button type="button" class="icon-button" id="theme-toggle" aria-pressed="false" data-tip="Dark Theme">${SUN}${MOON}<span class="visually-hidden">Dark theme</span></button>`;

/** The tools at the foot of the chat's sidebar, which has no other header. */
function tools(base: string, page: PageId): string {
  const icons: Partial<Record<PageId, string>> = { decode: "home", chat: "chat", identify: "eye", language: "check" };
  const links = PAGES.map((p) => `<li><a class="button button--flat sidebar__settings" href="${base}${p.path}"${p.id === page ? ' aria-current="page"' : ""} data-icon="${icons[p.id]}">${esc(p.label)}</a></li>`);
  return `<nav class="chats__tools" aria-label="Tools"><ul>${links.join("")}</ul></nav>`;
}

export function header(base: string, page: PageId): string {
  const links = PAGES.map(
    (p) => `<li><a href="${base}${p.path}"${p.id === page ? ' aria-current="page"' : ""}>${esc(p.label)}</a></li>`,
  ).join("");
  return `<a class="skip-link" href="#main">Skip to main content</a>
<header class="site-header">
  <div class="site-header__inner">
    <a class="brand" href="${base}"><img class="brand__mark" src="${base}logo.svg" alt="" width="32" height="32"><span class="brand__name">Ciphey</span></a>
    <nav class="tools-nav" aria-label="Tools"><ul>${links}</ul></nav>
    <div class="site-header__actions">
      ${THEME_TOGGLE}
      <a class="icon-button" href="https://github.com/bee-san/Ciphey" data-tip="Source Code on GitHub" data-tip-at="end">${CODE}<span class="visually-hidden">Source code on GitHub</span></a>
    </div>
  </div>
</header>`;
}

const credits = (base: string): string => `<ul>
        <li>Formats identified with <a href="https://github.com/bee-san/pyWhat">pyWhat</a> (MIT). Some of its regexes are based on <a href="https://regex101.com/library">regex101</a> community library entries, and on Dora (Siddharth Dushantha, MIT) and gf (Tom Hudson, MIT).</li>
        <li>pyWhat’s file signatures come from Wikipedia’s <a href="https://en.wikipedia.org/wiki/List_of_file_signatures">List of file signatures</a> (CC BY-SA 4.0).</li>
        <li>gibberish-or-not’s English model is built from <a href="https://tatoeba.org">Tatoeba</a> sentences (CC BY 2.0 FR, by the Tatoeba contributors), public-domain Project Gutenberg books and the public-domain Moby word lists.</li>
        <li>The rest is in pyWhat’s <a href="https://github.com/bee-san/pyWhat/blob/main/docs/data-sources.md">data sources</a> and gibberish-or-not’s <a href="https://github.com/bee-san/gibberish-or-not/blob/main/NOTICE">NOTICE</a>.</li>
        <li>The pages are in <a href="${base}fonts/OFL-atkinson-hyperlegible-next.txt">Atkinson Hyperlegible Next</a> and <a href="${base}fonts/OFL-atkinson-hyperlegible-mono.txt">Mono</a> (SIL Open Font License).</li>
        <li>The Tron themes are <a href="https://github.com/bee-san/tron-ui">tron-ui</a>’s (MIT), with the typefaces <a href="${base}fonts/OFL-chakra-petch.txt">Chakra Petch</a> and <a href="${base}fonts/OFL-share-tech-mono.txt">Share Tech Mono</a> (SIL Open Font License).</li>
        <li>The Evangelion and NERV themes have titles in <a href="${base}fonts/OFL-noto-serif.txt">Noto Serif</a> (SIL Open Font License).</li>
        <li>The Hatsune Miku theme is in <a href="${base}fonts/OFL-m-plus-rounded-1c.txt">M PLUS Rounded 1c</a> (SIL Open Font License).</li>
        <li>The Barbie theme has titles in <a href="${base}fonts/OFL-pacifico.txt">Pacifico</a> and text in <a href="${base}fonts/OFL-figtree.txt">Figtree</a> (SIL Open Font License).</li>
        <li>The Lumon theme is in <a href="${base}fonts/OFL-archivo.txt">Archivo</a> (SIL Open Font License).</li>
        <li>The buttons sound like <a href="https://buttons.joshwcomeau.com/">button-sounds</a>’ HI-75 soft, by Josh Comeau (<a href="${base}sounds/MIT-button-sounds.txt">MIT</a>).</li>
      </ul>`;

function versionsLine(base: string, v: Versions, commit: string | undefined): string {
  const built = commit
    ? ` · built from <a href="https://github.com/bee-san/Ciphey/commit/${esc(commit)}"><code>${esc(commit.slice(0, 8))}</code></a>`
    : "";
  return `<a href="https://github.com/bee-san/Ciphey">Ciphey</a> ${esc(v.ciphey)} · <a href="https://github.com/bee-san/pyWhat">pyWhat</a> ${esc(v.pywhat)} · <a href="https://github.com/bee-san/gibberish-or-not">gibberish-or-not</a> ${esc(v.gibberish)} · MIT licence${built} · <a href="${base}privacy.html">Privacy Policy</a>`;
}

const PROMISE = "Everything runs in the browser, with no analytics and no cookies. Pasted text stays on this page, except that opening one of Identify’s lookup links sends that match to the site it names.";
/** The chat and the AI page can't promise that. */
const AI_PROMISE = "On this page, texts are sent to the AI service set under Connection, and nowhere else. The decoders run in the browser. No analytics, no cookies.";

export function footer(base: string, v: Versions, commit: string | undefined, page: PageId): string {
  return `<footer class="site-footer">
  <div class="site-footer__inner">
    <p class="site-footer__privacy">${CONNECT[page] === ANY_SERVICE ? AI_PROMISE : PROMISE}</p>
    <p class="site-footer__meta">${versionsLine(base, v, commit)}</p>
    <details class="site-footer__credits">
      <summary>Credits & Data Licences</summary>
      ${credits(base)}
    </details>
  </div>
</footer>`;
}

/** The home page's footer: the other tools, the versions and the credits. */
export function homeFooter(base: string, v: Versions, commit: string | undefined): string {
  return `<footer class="home-footer">
    <p>More tools: <a href="${base}chat/">a chat with a language model</a>, <a href="${base}identify/">every match in a long text</a>, and <a href="${base}language/">is it language?</a></p>
    <p>${versionsLine(base, v, commit)}</p>
    <details>
      <summary>Credits & Data Licences</summary>
      ${credits(base)}
    </details>
  </footer>`;
}

/** The chat's footer, in the home page's shape: it's under the box of a new chat. */
export function chatFooter(base: string, v: Versions, commit: string | undefined): string {
  return `<footer class="home-footer" id="footer">
    <p>${AI_PROMISE}</p>
    <p>${versionsLine(base, v, commit)}</p>
    <details>
      <summary>Credits & Data Licences</summary>
      ${credits(base)}
    </details>
  </footer>`;
}

/** The page at a path in the site: `/chat/index.html` is the chat. */
function pageAt(path: string): PageId {
  if (path.endsWith("/privacy.html")) return "privacy";
  const folder = /\/(chat|identify|language|ai)\//.exec(path)?.[1];
  return (folder as PageId | undefined) ?? "decode";
}

/**
 * Fills the placeholders of each page, and adds the CSP to production builds. `fonts` are the
 * folders of the themes' fonts, each with the licences that must go with them (OFL-*.txt).
 */
export function shell(options: { versionsFile: string; fonts: readonly string[]; commit?: string }): Plugin {
  let base = "/";
  let build = false;
  return {
    name: "ciphey-shell",
    configResolved(config) {
      base = config.base;
      build = config.command === "build";
    },
    generateBundle() {
      for (const dir of options.fonts) {
        for (const name of readdirSync(dir).filter((f) => /^OFL-.*\.txt$/.test(f))) {
          this.emitFile({ type: "asset", fileName: `fonts/${name}`, source: readFileSync(join(dir, name)) });
        }
      }
    },
    transformIndexHtml(html, ctx) {
      const page = pageAt(ctx.path);
      const versions = readVersions(options.versionsFile);
      const title = /<title>(.*?)<\/title>/.exec(html)?.[1];
      if (!title) throw new Error(`${ctx.path} has no <title>`);
      let out = html
        .replace("<!--shell:social-->", social(page, title))
        .replace("<!--shell:header-->", header(base, page))
        .replace("<!--shell:footer-->", footer(base, versions, options.commit, page))
        .replace("<!--shell:connection-->", CONNECTION)
        .replace("<!--shell:connection-form-->", CONNECTION_FORM)
        .replace("<!--shell:theme-toggle-->", THEME_TOGGLE)
        .replace("<!--shell:tools-->", tools(base, page))
        .replace("<!--shell:chat-footer-->", chatFooter(base, versions, options.commit))
        .replace("<!--shell:home-footer-->", homeFooter(base, versions, options.commit));
      // Vite's dev server injects inline scripts, which the policy (rightly) forbids
      if (build) out = out.replace("<!--shell:csp-->", `<meta http-equiv="Content-Security-Policy" content="${csp(page)}">`);
      else out = out.replace("<!--shell:csp-->", "");
      return out;
    },
  };
}
