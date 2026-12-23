// The Tron themes' look is tron-ui's (https://github.com/bee-san/tron-ui), and its stylesheet is
// in src/styles/tron-ui/ as released. This PostCSS plugin puts the site's classes in place of
// tron-ui's, so the pages have one set of markup for every theme, and holds every rule to the
// Tron themes. Rules for what the site doesn't have are left out.
//
// src/styles/tron.css has what's particular to this site, and base.css its tokens.

import type { AtRule, Node, Plugin, Rule } from "postcss";

/** What the site calls tron-ui's classes and states. */
export const SITE: Readonly<Record<string, string | readonly string[]>> = {
  ".tr-crt": "body",
  ".tr-skip": ".skip-link",
  ".tr-brand": ".brand",
  ".tr-nav": ".tools-nav",
  ".tr-icon": ".icon",

  // Controls
  ".tr-btn": [".button", ".chip", ".icon-button"],
  ".tr-btn--primary": ".button--primary",
  ".tr-btn--ghost": [".button--flat", ".icon-button"],
  ".tr-btn--icon": ".icon-button",
  ".tr-btn--s": ".chip",
  ".tr-link-btn": ".link-button",
  ".tr-input": 'input:is([type="text"], [type="password"], [type="number"], [type="search"])',
  ".tr-textarea": "textarea",
  ".tr-select": "select",
  ".tr-checkbox": 'input[type="checkbox"]:not(.switch)',
  ".tr-radio": ".segmented input",
  ".tr-switch": "input.switch",
  ".tr-range": 'input[type="range"]',
  ".tr-field__meta": ".field__meta",
  ".tr-field__hint": ".field__hint",
  ".tr-field__error": ".field__error",
  ".tr-drop__over": ".dropzone__overlay",
  ".tr-tokens": ".token-field",
  ".tr-tokens__input": ".token-field input",
  ".tr-token": ".token",
  ".tr-theme": ".theme",
  ".tr-details": ".disclosure",

  // Messages. The site's own rules lay these out, so a notice only gets the cut corners
  ".tr-cut": [".notice", ".answer__none", ".composer__error"],
  ".tr-dialog": ":where(dialog)",
  ".tr-toast": ".toast",
  ".tr-spinner": ".spinner",
  ".tr-progress-native": "progress",
  ".tr-empty": ".empty",
  ".tr-empty__title": ".empty__title",
  ".tr-badge": [".badge", ".count-badge"],

  // Home
  ".tr-example": ".example",
  ".tr-example__text": ".example__text",
  ".tr-result": ".answer__card",
  ".tr-result__title": ".answer__title",
  ".tr-result__value": ".answer__text",
  ".tr-result__text": ".answer__main > p:not(.answer__title)",
  ".tr-tree__pane": ".graph",
  ".tr-tree__canvas": ".graph__canvas",
  ".tr-tree__line": ".graph__line",
  ".tr-tree__line--path": ".graph__line--path",
  ".tr-node": ".box",
  ".tr-node__head": ".box__head",
  ".tr-node__name": ".box__name",
  ".tr-node__tag": ".box__tag",
  ".tr-node__text": ".box__text",
  ".tr-node--path": ".box--path",
  ".tr-node--answer": ".box--answer",
  ".tr-node--group": ".box--group",
  ".tr-history__item": ".history__item",
  ".tr-history__open": ".history__open",
  ".tr-history__title": ".history__title",
  ".tr-history__meta": ".history__meta",

  // Identify
  ".tr-card": ".panel",
  ".tr-highlighter": ".highlighter",
  ".tr-highlighter__back": ".highlighter__backdrop",
  ".tr-match": ".match",
  ".tr-match__head": ".match__head",
  ".tr-match__name": ".match__name",
  ".tr-mark": [".match__matched code", ".match__chips code"],

  // Is it language?
  ".tr-verdict": ".verdict",
  ".tr-verdict__mark": ".verdict__mark",
  ".tr-verdict__title": ".verdict__title",
  ".tr-verdict__detail": ".verdict__detail",
  ".tr-meter": ".score",
  ".tr-meter__value": ".score__value",
  ".tr-meter__cells": ".score__track::before",
  ".tr-meter__fill": ".score__fill",

  // States
  '[data-active="true"]': ".is-active",
  '[data-state="empty"]': ".verdict--empty",
  '[data-tone="ok"]': [".badge--success", ".verdict--yes", ".score--yes"],
  '[data-tone="danger"]': [".button:has(> .icon--danger)", ".icon-button:has(> .icon--danger)", ".verdict--no"],
  '[data-tone="neutral"]': [".badge:not(.badge--success, .badge--accent)", ".score:not(.score--yes)"],
  '[data-hl="1"]': ".hl-1",
  '[data-hl="2"]': ".hl-2",
  '[data-hl="3"]': ".hl-3",
  '[data-hl="4"]': ".hl-4",
  '[data-hl="5"]': ".hl-5",
  '[data-hl="6"]': ".hl-6",
};

/** The page in a Tron theme. It weighs one class, so a rule beats the site's plain one. */
const PAGE = ':where(html)[data-theme^="tron-"]';
const THEIRS = /\.tr-[\w-]+|\[(?:data-|class)[^\]]*\]/g;

/** A selector with the site's names, or null if a part of it has none. */
function rename(selector: string): string | null {
  let known = true;
  const lists = selector.replace(/:(is|where)\(([^()]*)\)/g, (_, kind: string, list: string) => {
    const kept = list.split(",").map((s) => rename(s.trim())).filter((s) => s !== null);
    known &&= kept.length > 0;
    return `:${kind}(${kept.join(", ")})`;
  });
  const renamed = lists.replace(THEIRS, (part) => {
    const site = SITE[part];
    known &&= site !== undefined;
    return typeof site === "object" ? `:is(${site.join(", ")})` : (site ?? "");
  });
  return known ? renamed : null;
}

/** One of tron-ui's selectors as the site needs it, or null to leave it out. */
export function translate(selector: string): string | null {
  // The tokens go on any element with the theme: Settings draws a sample of each
  if (selector === ":root") return '[data-theme^="tron-"]';
  if (/^\[data-theme="\w+"\]$/.test(selector)) return selector.replace('="', '="tron-');
  const part = selector.replace(/^\.tr-root /, "");
  const renamed = part.match(THEIRS) && rename(part);
  return renamed ? `${PAGE} ${renamed}` : null;
}

const isTheirs = (node: Node): boolean => /[\\/]tron-ui[\\/]tron\.css$/.test(node.source?.input.file ?? "");
const isKeyframe = (rule: Rule): boolean => (rule.parent as AtRule).name === "keyframes";

export function tronThemes(): Plugin {
  return {
    postcssPlugin: "tron-themes",
    Once(root) {
      root.walkRules((rule) => {
        if (!isTheirs(rule) || isKeyframe(rule)) return;
        const selectors = rule.selectors.map(translate).filter((s) => s !== null);
        if (!selectors.length) return void rule.remove();
        rule.selectors = selectors;
        // On this site the pointing hand is for links only
        rule.walkDecls("cursor", (d) => void d.remove());
      });
      let animations = "";
      root.walkDecls("animation", (d) => void (animations += `${d.value} `));
      root.walkAtRules((at) => {
        if (isTheirs(at) && (at.name === "keyframes" ? !animations.includes(`${at.params} `) : at.nodes?.length === 0)) at.remove();
      });
    },
  };
}
