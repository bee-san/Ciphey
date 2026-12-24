// The default theme, light and dark, and the Evangelion, Hatsune Miku, Barbie and Lumon ones:
// their colours keep WCAG's contrast, and their rules stay off the others.
import { existsSync, readFileSync } from "node:fs";
import postcss, { type AtRule, type Rule } from "postcss";
import { describe, expect, it } from "vitest";

const web = new URL("../../", import.meta.url).pathname;
const read = (path: string) => readFileSync(web + path, "utf8");
const IDS = ["evangelion", "nerv", "miku", "barbie", "lumon"] as const;

/** The colours a theme sets in base.css, by token. */
function tokens(id: string): Record<string, string> {
  const colours: Record<string, string> = {};
  postcss.parse(read("src/styles/base.css")).walkRules(`[data-theme="${id}"]`, (rule) => {
    rule.walkDecls(/^--/, (d) => void (colours[d.prop.slice(2)] = d.value));
  });
  return colours;
}

/** The default theme's, light or dark: base.css has both in one light-dark(). */
function defaults(scheme: "light" | "dark"): Record<string, string> {
  const colours: Record<string, string> = {};
  postcss.parse(read("src/styles/base.css")).walkRules(":root, [data-theme]", (rule) => {
    rule.walkDecls(/^--/, (d) => {
      const [, light = "", dark = ""] = /^light-dark\((#[\da-f]{6}), (#[\da-f]{6})\)$/.exec(d.value) ?? [];
      if (light) colours[d.prop.slice(2)] = scheme === "light" ? light : dark;
    });
  });
  return colours;
}

/** Lumon's tokens for one of the parts that aren't cream, by a selector in its rule's list. */
function lumon(part: string): Record<string, string> {
  const colours: Record<string, string> = {};
  postcss.parse(read("src/styles/lumon.css")).walkRules((rule) => {
    if (rule.selector.includes(part) && rule.some((n) => n.type === "decl" && n.prop === "--bg")) rule.walkDecls(/^--/, (d) => void (colours[d.prop.slice(2)] = d.value));
  });
  return colours;
}

/** WCAG's contrast of two #rrggbb colours. */
function contrast(a: string, b: string): number {
  const luminance = (hex: string) => {
    const [r = 0, g = 0, b = 0] = (hex.match(/[\da-f]{2}/g) ?? []).map((x) => {
      const c = parseInt(x, 16) / 255;
      return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const [light = 0, dark = 0] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (light + 0.05) / (dark + 0.05);
}

const HIGHLIGHTS = ["hl-1", "hl-2", "hl-3", "hl-4", "hl-5", "hl-6"];
const SURFACES = ["bg", "surface", "button", "surface-sunken"];
type Pairs = ReadonlyArray<[string, readonly string[], number]>;
/** What is drawn on what, and the least contrast it needs. */
const PAIRS: Pairs = [
  ["text", [...SURFACES, "surface-hover", "accent-soft", "success-soft", "danger-soft", "warning-soft"], 4.5],
  ["text-muted", [...SURFACES, "surface-hover", "accent-soft", "success-soft"], 4.5],
  ["link", ["bg", "surface", "warning-soft"], 4.5],
  ["on-accent", ["accent", "accent-hover"], 4.5],
  ["accent-text", ["accent-soft"], 4.5],
  ["danger", ["bg", "surface"], 4.5],
  ["success", ["surface", "success-soft"], 4.5],
  ["border-strong", [...SURFACES], 3],
  ["accent-border", [...SURFACES], 3],
  ["focus", [...SURFACES, "surface-hover", "accent-soft", "success-soft"], 3],
  ["edge", ["surface"], 3],
  ["line-strong", ["surface"], 3],
];

/** Identify's matches, which are on a page's own background. */
const MARKED: Pairs = [["text", HIGHLIGHTS, 4.5]];
/** The plaintext's box, filled, among the steps. */
const FILLED: Pairs = [["on-accent", ["success"], 4.5]];

/** The default theme's plaintext, its answer's card and its main buttons are filled with the accent. */
const ACCENT: Pairs = [["accent-border", ["surface-sunken"], 3], ["border-strong", ["surface-sunken"], 3], ["edge", ["surface-sunken"], 3], ["line-strong", ["surface-sunken"], 3], ["link", ["surface-sunken"], 4.5]];

describe.each([
  { name: "light", colours: () => defaults("light"), pairs: [...PAIRS, ...MARKED, ...ACCENT] },
  { name: "dark", colours: () => defaults("dark"), pairs: [...PAIRS, ...MARKED, ...ACCENT] },
  ...IDS.map((id) => ({ name: id, colours: () => tokens(id), pairs: [...PAIRS, ...MARKED, ...(id === "lumon" ? [] : FILLED)] })),
  { name: "lumon's screens", colours: () => lumon(".graph"), pairs: [...PAIRS, ...FILLED] },
  { name: "lumon's sidebar and header", colours: () => lumon(".sidebar"), pairs: PAIRS },
])("$name", ({ colours, pairs }) => {
  it("has the contrast its texts and controls need", () => {
    const t = colours();
    const colour = (name: string) => {
      expect(t[name], name).toMatch(/^#[\da-f]{6}$/);
      return t[name] as string;
    };
    const low = pairs.flatMap(([on, under, least]) =>
      under.map((u) => ({ pair: `${on} on ${u}`, is: contrast(colour(on), colour(u)), least })).filter((p) => p.is < p.least),
    );
    expect(low).toEqual([]);
  });
});

describe.each([
  { file: "default", themes: ["light"], urls: 2, licences: ["OFL-atkinson-hyperlegible-next.txt", "OFL-atkinson-hyperlegible-mono.txt"] },
  { file: "evangelion", themes: ["evangelion", "nerv"], urls: 2, licences: ["OFL-noto-serif.txt"] },
  { file: "miku", themes: ["miku"], urls: 6, licences: ["OFL-m-plus-rounded-1c.txt"] },
  { file: "barbie", themes: ["barbie"], urls: 8, licences: ["OFL-pacifico.txt", "OFL-figtree.txt"] },
  { file: "lumon", themes: ["lumon"], urls: 7, licences: ["OFL-archivo.txt"] },
])("$file.css", ({ file, themes, urls, licences }) => {
  const css = postcss.parse(read(`src/styles/${file}.css`));

  it("only has rules for its own themes", () => {
    const outer: string[] = [];
    css.walkRules((rule) => {
      if ((rule.parent as AtRule).name === "keyframes") return;
      let up = rule.parent;
      while (up && up.type !== "rule") up = up.parent as Rule["parent"];
      if (!up) outer.push(...rule.selectors);
    });
    expect(outer.length).toBeGreaterThan(1);
    expect(outer.filter((s) => !themes.some((id) => s.includes(`[data-theme="${id}"]`)))).toEqual([]);
  });
  it("has the files it names, and its fonts their licences", () => {
    const files = new Set([...css.toString().matchAll(/url\("(\.[^"]+)"\)/g)].map((m) => m[1]));
    expect(files.size).toBe(urls);
    expect([...files].filter((f) => !existsSync(`${web}src/styles/${f}`))).toEqual([]);
    for (const licence of licences) expect(read(`src/styles/${file}/fonts/${licence}`)).toMatch(/SIL Open Font License, Version 1\.1/);
  });
});

it("the default theme's shapes are for the themes that have no stylesheet of their own", () => {
  const all = [...read("src/shell/theme.ts").matchAll(/\{ id: "([\w-]+)"/g)].map((m) => m[1] as string);
  const selector = /^:root:is\(.*\) \{$/m.exec(read("src/styles/default.css"))?.[0] ?? "";
  expect(all.filter((id) => selector.includes(`[data-theme="${id}"]`))).toEqual(all.filter((id) => !id.startsWith("tron-") && !IDS.some((x) => x === id)));
});

describe("what is drawn behind something", () => {
  /** The colours in one of the themes' drawings. */
  const colours = (path: string) => [...new Set(read(`src/styles/${path}`).match(/#[\da-f]{6}/g))];

  it("is a honeycomb that text can be read on, also where it isn't faded", () => {
    const { text = "", link = "", "text-muted": muted = "" } = tokens("evangelion");
    const lines = colours("evangelion/hexagons.svg");
    expect(lines).toHaveLength(1);
    expect([text, link, muted].filter((colour) => lines.some((l) => contrast(colour, l) < 4.5))).toEqual([]);
  });
  it("is a piano roll that boxes and the lines between them can be seen on", () => {
    const { edge = "", "border-strong": frame = "", "line-strong": way = "", success = "" } = tokens("miku");
    // Its rows. The lines between them are thin, and only have to be weaker than the steps'
    const rows = [tokens("miku").surface ?? "", /<path d="[^"]+" fill="(#[\da-f]{6})"/.exec(read("src/styles/miku/roll.svg"))?.[1] ?? ""];
    expect([edge, frame, way, success].filter((colour) => rows.some((r) => contrast(colour, r) < 3))).toEqual([]);
    for (const line of colours("miku/roll.svg")) expect(contrast(line, rows[0] ?? "")).toBeLessThan(contrast(edge, rows[0] ?? ""));
  });
  it("is hearts that boxes and the lines between them can be seen on", () => {
    const { edge = "", "border-strong": frame = "", "line-strong": way = "", accent = "" } = tokens("barbie");
    const hearts = colours("barbie/hearts.svg");
    expect(hearts).toHaveLength(1);
    expect([edge, frame, way, accent].filter((colour) => hearts.some((h) => contrast(colour, h) < 3))).toEqual([]);
  });
  it("is a field of numbers that the steps' lines can be seen on", () => {
    const { edge = "", "line-strong": way = "" } = lumon(".graph");
    const numbers = colours("lumon/grid.svg");
    expect(numbers).toHaveLength(1);
    expect([edge, way].filter((line) => contrast(line, numbers[0] ?? "") < 3)).toEqual([]);
  });
  it("is a hot pink bar that the focus ring can be seen on, and what is chosen in it can be read", () => {
    const { accent = "", focus = "", surface = "", "accent-text": chosen = "", "accent-soft": settings = "" } = tokens("barbie");
    expect(contrast(focus, accent)).toBeGreaterThanOrEqual(3);
    for (const pill of [surface, settings]) expect(contrast(chosen, pill)).toBeGreaterThanOrEqual(4.5);
  });
});

it("theme.ts knows which themes are light", () => {
  const light = new Set<string>();
  postcss.parse(read("src/styles/base.css")).walkDecls("color-scheme", (d) => {
    if (d.value === "light") for (const [, id = ""] of (d.parent as Rule).selector.matchAll(/data-theme="([\w-]+)"/g)) light.add(id);
  });
  expect(/LIGHT[^=]*= \[([^\]]+)\]/.exec(read("src/shell/theme.ts"))?.[1]?.match(/[\w-]+/g)).toEqual([...light]);
});
