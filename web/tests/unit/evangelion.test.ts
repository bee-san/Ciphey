// The Evangelion themes: their colours keep WCAG's contrast, and their rules stay off the others.
import { existsSync, readFileSync } from "node:fs";
import postcss, { type Rule } from "postcss";
import { describe, expect, it } from "vitest";

const web = new URL("../../", import.meta.url).pathname;
const read = (path: string) => readFileSync(web + path, "utf8");
const IDS = ["evangelion", "nerv"] as const;

/** The colours a theme sets in base.css, by token. */
function tokens(id: string): Record<string, string> {
  const colours: Record<string, string> = {};
  postcss.parse(read("src/styles/base.css")).walkRules(`[data-theme="${id}"]`, (rule) => {
    rule.walkDecls(/^--/, (d) => void (colours[d.prop.slice(2)] = d.value));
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
/** What is drawn on what, and the least contrast it needs. */
const PAIRS: ReadonlyArray<[string, readonly string[], number]> = [
  ["text", [...SURFACES, "surface-hover", "accent-soft", "success-soft", "danger-soft", "warning-soft", ...HIGHLIGHTS], 4.5],
  ["text-muted", [...SURFACES, "surface-hover", "accent-soft", "success-soft"], 4.5],
  ["link", ["bg", "surface", "warning-soft"], 4.5],
  ["on-accent", ["accent", "accent-hover", "success"], 4.5],
  ["accent-text", ["accent-soft"], 4.5],
  ["danger", ["bg", "surface"], 4.5],
  ["success", ["surface", "success-soft"], 4.5],
  ["border-strong", [...SURFACES], 3],
  ["accent-border", [...SURFACES], 3],
  ["focus", [...SURFACES, "surface-hover", "accent-soft", "success-soft"], 3],
  ["edge", ["surface"], 3],
  ["line-strong", ["surface"], 3],
];

describe.each(IDS)("%s", (id) => {
  it("has the contrast its texts and controls need", () => {
    const t = tokens(id);
    const colour = (name: string) => {
      expect(t[name], name).toMatch(/^#[\da-f]{6}$/);
      return t[name] as string;
    };
    const low = PAIRS.flatMap(([on, under, least]) =>
      under.map((u) => ({ pair: `${on} on ${u}`, is: contrast(colour(on), colour(u)), least })).filter((p) => p.is < p.least),
    );
    expect(low).toEqual([]);
  });
});

describe("evangelion.css", () => {
  const css = postcss.parse(read("src/styles/evangelion.css"));

  it("only has rules for its two themes", () => {
    const outer: string[] = [];
    css.walkRules((rule) => {
      let up = rule.parent;
      while (up && up.type !== "rule") up = up.parent as Rule["parent"];
      if (!up) outer.push(...rule.selectors);
    });
    expect(outer.length).toBeGreaterThan(3);
    expect(outer.filter((s) => !/\[data-theme="(evangelion|nerv)"\]/.test(s))).toEqual([]);
  });
  it("has a honeycomb that text can be read on, also where it isn't faded", () => {
    const line = /stroke="(#[\da-f]{6})"/.exec(read("src/styles/evangelion/hexagons.svg"))?.[1] ?? "";
    const { text = "", link = "", "text-muted": muted = "" } = tokens("evangelion");
    expect([text, link, muted].filter((colour) => contrast(colour, line) < 4.5)).toEqual([]);
  });
  it("has the files it names, and the font its licence", () => {
    const files = [...css.toString().matchAll(/url\("(\.[^"]+)"\)/g)].map((m) => m[1]);
    expect(files).toHaveLength(2);
    expect(files.filter((f) => !existsSync(`${web}src/styles/${f}`))).toEqual([]);
    expect(read("src/styles/evangelion/fonts/OFL-noto-serif.txt")).toMatch(/SIL Open Font License, Version 1\.1/);
  });
});
