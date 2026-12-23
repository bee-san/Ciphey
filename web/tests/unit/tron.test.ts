// The Tron themes are tron-ui's stylesheet with the site's class names (scripts/tron.ts): the
// names must exist on both sides, and nothing may reach the other themes.
import { readFileSync } from "node:fs";
import postcss, { type AtRule } from "postcss";
import { describe, expect, it } from "vitest";
import { SITE, translate, tronThemes } from "../../scripts/tron.ts";

const web = new URL("../../", import.meta.url).pathname;
const read = (path: string) => readFileSync(web + path, "utf8");
const FILE = `${web}src/styles/tron-ui/tron.css`;
const theirs = read("src/styles/tron-ui/tron.css");
const PAGE = ':where(html)[data-theme^="tron-"] ';

describe("translate", () => {
  it("puts the site's classes in place of tron-ui's, on Tron pages only", () => {
    expect(translate(".tr-node:hover")).toBe(`${PAGE}.box:hover`);
    expect(translate(".tr-root .tr-nav a")).toBe(`${PAGE}.tools-nav a`);
    expect(translate(".tr-btn .tr-icon")).toBe(`${PAGE}:is(.button, .chip, .icon-button) .icon`);
  });
  it("puts the tokens on any element with the theme", () => {
    expect(translate(":root")).toBe('[data-theme^="tron-"]');
    expect(translate('[data-theme="clu"]')).toBe('[data-theme="tron-clu"]');
  });
  it("leaves out what the site doesn't have, also in a list", () => {
    expect(translate(".tr-gauge__arc")).toBeNull();
    expect(translate("[data-tip]")).toBeNull();
    expect(translate(".tr-root *")).toBeNull();
    expect(translate(":where(.tr-badge, .tr-kbd)")).toBe(`${PAGE}:where(:is(.badge, .count-badge))`);
  });
});

describe("the stylesheet", () => {
  const css = postcss([tronThemes()]).process(theirs, { from: FILE }).root;

  it("only has rules for the Tron themes", () => {
    const others: string[] = [];
    css.walkRules((rule) => {
      if ((rule.parent as AtRule).name === "keyframes") return;
      others.push(...rule.selectors.filter((s) => !s.startsWith(PAGE) && !/^\[data-theme\^?="tron-\w*"\]$/.test(s)));
    });
    expect(others).toEqual([]);
    expect(css.toString()).not.toMatch(/\.tr-|\[class/);
  });
  it("has a rule for every name in the table, so tron-ui still calls it that", () => {
    const has = (name: string) => theirs.split(name).slice(1).some((rest) => !/^[\w-]/.test(rest));
    expect(Object.keys(SITE).filter((name) => !has(name))).toEqual([]);
  });
  it("only names classes the site has", () => {
    const styles = ["base", "components", "app", "identify", "language"].map((name) => `src/styles/${name}.css`);
    const site = [...styles, "language/index.html"].map(read).join("\n");
    const classes = Object.values(SITE).flat().flatMap((s) => s.match(/\.[a-z][\w-]*/g) ?? []);
    expect(classes.filter((c) => !new RegExp(`(?<![\\w-])${c.slice(1)}(?![\\w-])`).test(site))).toEqual([]);
  });
});

it("public/theme.js knows every theme the picker has", () => {
  const picker = [...read("src/shell/theme.ts").matchAll(/\{ id: "([\w-]+)"/g)].map((m) => m[1]);
  const saved = /\[([^\]]+)\]\.includes/.exec(read("public/theme.js"))?.[1]?.match(/[\w-]+/g);
  expect(picker.length).toBeGreaterThan(5);
  expect(saved).toEqual(picker);
});
