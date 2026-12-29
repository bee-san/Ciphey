// One text and everything found out about it: the tree of texts Ciphey made from it, the ones
// the reader decoded by hand, and what the text is. The history is a list of these.

import { MAX_CRIB_CHARS, renewed } from "./crib";
import { decoderName } from "./names";
import type { Identity } from "./identity";
import { type DecodeResult, PREVIEW_CHARS, type TreeNode } from "./protocol";

export interface SessionNode {
  id: number;
  /** null for the text itself (node 0). */
  parent: number | null;
  decoder: string | null;
  key: string | null;
  /** The start of the text; all of it when it has `length` characters. */
  text: string;
  length: number;
  /** Decoded by hand, not by a search. It is then also `onPath`. */
  byHand?: boolean;
  /** On the way to a plaintext, or chosen by hand. */
  onPath?: boolean;
  /** What a checker accepted it as: "English words". */
  plain?: string;
  /** Only the crib speaks for it, and could be in it by chance: a possible answer. */
  weak?: boolean;
}

/** How the last search ended. */
export type Ending = "found" | "identified" | "nothing" | "timed_out" | "stopped" | "memory" | "error";

/** A text that the crib matches and nothing else speaks for, which the search therefore rejected. */
export interface Possible {
  text: string;
  /** The decoders on the way to it, as chainTo() writes them. */
  chain: string;
}

export interface Session {
  id: string;
  /** When the text was checked (ms since 1970). */
  at: number;
  input: string;
  /** The name of the file it came from. */
  file: string | null;
  identity: Identity | null;
  /** Formats found inside the text, or that it could be. */
  inside: Array<{ name: string; matched: string }>;
  nodes: SessionNode[];
  /** The crib it was searched with, as a regular expression, or "" (lib/crib.ts). */
  crib: string;
  /** The nodes accepted as plaintext, the first found first. */
  answers: number[];
  /** If there is none: what could be one. */
  possible: Possible[];
  ending: Ending | null;
  /** The nodes from which only English was searched for, since the other languages hadn't loaded. */
  englishOnly: number[];
}

const chars = (text: string): number => Array.from(text).length;

export function newSession(id: string, at: number, input: string, file: string | null): Session {
  return {
    id,
    at,
    input,
    file,
    identity: null,
    inside: [],
    nodes: [{ id: 0, parent: null, decoder: null, key: null, text: input, length: chars(input), onPath: true }],
    crib: "",
    answers: [],
    possible: [],
    ending: null,
    englishOnly: [],
  };
}

/** Forgets what searches said of the session's texts, for one that asks for something else. The texts stay. */
export function forgetAnswers(tree: Tree): void {
  const { session } = tree;
  for (const n of session.nodes) {
    delete n.plain;
    delete n.weak;
  }
  Object.assign(session, { answers: [], possible: [], inside: [], identity: null, ending: null, englishOnly: [] });
  tree.remarkPaths();
}

/** Whether the node's whole text is known. */
export const isWhole = (n: SessionNode): boolean => chars(n.text) >= n.length;

/** A session's nodes by id and by parent, kept up to date as nodes are added. */
export class Tree {
  private readonly ids = new Map<number, SessionNode>();
  private readonly kids = new Map<number, SessionNode[]>();
  private next = 0;

  constructor(readonly session: Session) {
    for (const n of session.nodes) this.index(n);
  }

  private index(n: SessionNode): void {
    this.ids.set(n.id, n);
    this.next = Math.max(this.next, n.id + 1);
    if (n.parent === null) return;
    const list = this.kids.get(n.parent);
    if (list) list.push(n);
    else this.kids.set(n.parent, [n]);
  }

  get(id: number): SessionNode | undefined {
    return this.ids.get(id);
  }

  children(id: number): readonly SessionNode[] {
    return this.kids.get(id) ?? [];
  }

  /** The nodes from the input down to `id`. */
  pathTo(id: number): SessionNode[] {
    const path: SessionNode[] = [];
    for (let n = this.ids.get(id); n; n = n.parent === null ? undefined : this.ids.get(n.parent)) path.unshift(n);
    return path;
  }

  /** Adds a text under `parent`, or returns the one already there. */
  add(parent: number, made: Omit<SessionNode, "id" | "parent">): SessionNode {
    const same = this.children(parent).find((n) => n.decoder === made.decoder && n.key === made.key && n.length === made.length && startsAlike(n.text, made.text));
    if (same) {
      // Keep the longer text: a result brings all of it, a tree node only the start
      if (made.text.length > same.text.length) same.text = made.text;
      return same;
    }
    const node: SessionNode = { ...made, id: this.next, parent };
    this.session.nodes.push(node);
    this.index(node);
    return node;
  }

  /** Marks `id` and everything above it as the way to a plaintext. */
  markPath(id: number): void {
    for (const n of this.pathTo(id)) n.onPath = true;
  }

  /** Marks the ways to the plaintexts and to what was decoded by hand, and nothing else. */
  remarkPaths(): void {
    const { nodes, answers } = this.session;
    for (const n of nodes) n.onPath = n.parent === null;
    for (const n of nodes) if (n.byHand || answers.includes(n.id)) this.markPath(n.id);
  }

  /** Removes `id` and everything under it. */
  remove(id: number): void {
    const gone = new Set<number>();
    const walk = (n: number) => {
      gone.add(n);
      for (const k of this.children(n)) walk(k.id);
    };
    walk(id);
    const parent = this.ids.get(id)?.parent;
    this.session.nodes = this.session.nodes.filter((n) => !gone.has(n.id));
    this.session.answers = this.session.answers.filter((a) => !gone.has(a));
    for (const g of gone) {
      this.ids.delete(g);
      this.kids.delete(g);
    }
    if (parent !== null && parent !== undefined) {
      this.kids.set(parent, this.children(parent).filter((n) => n.id !== id));
    }
    this.remarkPaths();
  }
}

const startsAlike = (a: string, b: string): boolean => {
  const n = Math.min(a.length, b.length);
  return a.slice(0, n) === b.slice(0, n);
};

/**
 * Puts the nodes of one search into a session's tree. The search counts its own nodes from 0,
 * which is the session's node it started from.
 */
export class Graft {
  private readonly ids = new Map<number, number>();

  constructor(
    private readonly tree: Tree,
    readonly from: number,
  ) {
    this.ids.set(0, from);
  }

  add(nodes: readonly TreeNode[]): void {
    for (const n of nodes) {
      const parent = n.parent === null ? undefined : this.ids.get(n.parent);
      if (n.id === 0 || parent === undefined) continue;
      this.ids.set(n.id, this.tree.add(parent, { decoder: n.decoder, key: n.key, text: n.text, length: n.length }).id);
    }
  }

  /** Adds a plaintext the search found, and returns its node. */
  addResult(result: DecodeResult, label: string): SessionNode {
    const parent = result.nodeId === null ? undefined : this.ids.get(result.nodeId);
    const last = result.path[result.path.length - 1];
    const node =
      parent === undefined || !last
        ? (this.tree.get(this.from) as SessionNode)
        : this.tree.add(parent, { decoder: last.decoder, key: last.key, text: result.plaintext, length: chars(result.plaintext) });
    node.plain = label;
    delete node.weak;
    this.tree.markPath(node.id);
    const { answers } = this.tree.session;
    if (!answers.includes(node.id)) answers.push(node.id);
    return node;
  }
}

/** The session's main plaintext, if it has one. */
export function answerOf(s: Session): SessionNode | null {
  return s.nodes.find((n) => n.id === s.answers[0]) ?? null;
}

/** The decoders on the way to node `id`, as one line: `Hexadecimal → Base64 ×5 → Caesar`. */
export function chainTo(s: Session, id: number): string {
  return chainOf(new Tree(s).pathTo(id).slice(1));
}

export function chainOf(steps: ReadonlyArray<{ decoder: string | null }>): string {
  const runs: Array<{ name: string; times: number }> = [];
  for (const { decoder } of steps) {
    const name = decoderName(decoder ?? "");
    const last = runs.at(-1);
    if (last?.name === name) last.times++;
    else runs.push({ name, times: 1 });
  }
  return runs.map((r) => (r.times > 1 ? `${r.name} ×${r.times}` : r.name)).join(" → ");
}

/** A session's line in the history. */
export function summary(s: Session): { title: string; detail: string } {
  const answer = answerOf(s);
  if (s.identity?.kind === "text") return { title: s.identity.label, detail: "Identified" };
  if (answer && answer.parent !== null) return { title: answer.text, detail: chainTo(s, answer.id) };
  if (s.identity) return { title: s.identity.label, detail: "Identified" };
  return { title: s.input, detail: answer ? "Identified" : "Unknown" };
}

// --- The history ------------------------------------------------------------------------------

export const HISTORY_KEY = "ciphey-history";
export const MAX_SESSIONS = 100;
/** Characters of the history, as JSON. localStorage holds about 5 million for the whole origin. */
export const MAX_HISTORY_CHARS = 2_000_000;
/** Side texts kept with a session, besides the paths and what was decoded by hand. */
export const KEPT_SIDE_NODES = 40;
const KEPT_TEXT = 2_000;

/** A copy of `s` small enough to keep: every path, and the first of the other texts tried. */
export function trimmed(s: Session): Session {
  let side = 0;
  const kept = new Set<number>();
  const nodes = s.nodes.filter((n) => {
    if (n.parent !== null && !kept.has(n.parent)) return false;
    if (!n.onPath && ++side > KEPT_SIDE_NODES) return false;
    kept.add(n.id);
    return true;
  });
  return {
    ...s,
    // The input is kept once, and long texts are worked out again when they're opened
    nodes: nodes.map((n) => (n.parent === null ? { ...n, text: "" } : n.text.length > KEPT_TEXT ? { ...n, text: Array.from(n.text).slice(0, PREVIEW_CHARS).join("") } : n)),
    inside: s.inside.slice(0, 20),
  };
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const text = (v: unknown): string | null => (typeof v === "string" ? v : null);
const ENDINGS: readonly Ending[] = ["found", "identified", "nothing", "timed_out", "stopped", "memory", "error"];

/** The sessions in what storage held; anything that isn't one is left out. */
export function parseHistory(raw: unknown): Session[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter(isRecord).flatMap((v): Session[] => {
    const input = text(v.input);
    if (typeof v.id !== "string" || typeof v.at !== "number" || !Number.isFinite(v.at) || !input || !Array.isArray(v.nodes)) return [];
    const s = newSession(v.id, v.at, input, text(v.file));
    s.crib = (text(v.crib) ?? "").slice(0, MAX_CRIB_CHARS);
    const known = new Set([0]);
    for (const n of v.nodes.filter(isRecord)) {
      if (typeof n.id !== "number") continue;
      const marks = {
        ...(n.byHand === true ? { byHand: true } : {}),
        ...(n.onPath === true ? { onPath: true } : {}),
        ...(typeof n.plain === "string" ? { plain: renewed(n.plain, s.crib) } : {}),
        ...(n.weak === true ? { weak: true } : {}),
      };
      if (n.id === 0) Object.assign(s.nodes[0] as SessionNode, marks);
      // Parents come before children, so the tree has no gaps or loops
      else if (typeof n.parent === "number" && known.has(n.parent) && !known.has(n.id) && typeof n.decoder === "string" && typeof n.text === "string" && typeof n.length === "number") {
        known.add(n.id);
        s.nodes.push({ id: n.id, parent: n.parent, decoder: n.decoder, key: text(n.key), text: n.text, length: n.length, ...marks });
      }
    }
    if (Array.isArray(v.answers)) s.answers = v.answers.filter((a): a is number => typeof a === "number" && known.has(a));
    if (Array.isArray(v.englishOnly)) s.englishOnly = v.englishOnly.filter((n): n is number => typeof n === "number" && known.has(n));
    if (isRecord(v.identity)) {
      const { label, kind, about } = v.identity;
      if (typeof label === "string" && typeof about === "string" && (kind === "hash" || kind === "sure" || kind === "text")) s.identity = { label, kind, about };
    }
    if (Array.isArray(v.inside)) {
      s.inside = v.inside.filter(isRecord).flatMap((i) => (typeof i.name === "string" && typeof i.matched === "string" ? [{ name: i.name, matched: i.matched }] : []));
    }
    if (Array.isArray(v.possible)) {
      s.possible = v.possible.filter(isRecord).flatMap((p) => (typeof p.text === "string" && typeof p.chain === "string" ? [{ text: p.text, chain: p.chain }] : []));
    }
    s.ending = ENDINGS.find((e) => e === v.ending) ?? "stopped";
    return [s];
  });
}

/** The newest sessions first, as many as are kept. */
export function capped(sessions: readonly Session[]): Session[] {
  const out: Session[] = [];
  let size = 0;
  for (const s of [...sessions].sort((a, b) => b.at - a.at).slice(0, MAX_SESSIONS)) {
    size += JSON.stringify(s).length;
    if (size > MAX_HISTORY_CHARS && out.length) break;
    out.push(s);
  }
  return out;
}

export interface Group {
  label: "Today" | "Yesterday" | "Earlier";
  sessions: Session[];
}

/** The sessions a search finds, by day, the newest first. */
export function groupByDay(sessions: readonly Session[], now: Date, find = ""): Group[] {
  const q = find.trim().toLowerCase();
  const day = (d: Date) => new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  const today = day(now);
  const yesterday = day(new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1));
  const groups: Group[] = [
    { label: "Today", sessions: [] },
    { label: "Yesterday", sessions: [] },
    { label: "Earlier", sessions: [] },
  ];
  for (const s of [...sessions].sort((a, b) => b.at - a.at)) {
    const { title, detail } = summary(s);
    if (q && ![title, detail, s.input, s.file ?? "", s.identity?.label ?? ""].some((t) => t.toLowerCase().includes(q))) continue;
    const d = day(new Date(s.at));
    (groups[d >= today ? 0 : d === yesterday ? 1 : 2] as Group).sessions.push(s);
  }
  return groups.filter((g) => g.sessions.length);
}
