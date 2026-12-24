// The conversation as plain data: what the reader wrote, and what came of each run. It's kept in
// sessionStorage, so a reload doesn't lose it and closing the tab does. No key is in it.

import { AiError, type AiErrorKind } from "../ai/client";
import type { Outcome } from "../ai/run";
import type { RowModel } from "../ai/step-row";
import { oneLine } from "../ai/step-row";
import { type Steps, withKey } from "../ai/steps";
import { confidence, isErrorKind } from "../ai/words";
import { preview } from "../lib/format";
import { rule } from "../lib/how";
import type { DecoderInfo } from "../lib/protocol";
import { parseHistory, type Session, trimmed } from "../lib/session";
import { forget, load, save } from "../lib/store";
import { cribIn, wordsOf } from "./message";

/** What the reader wrote. */
export interface ReaderTurn {
  who: "reader";
  id: string;
  message: string;
  /** The part of it that was taken for the text to decode. */
  at: readonly [number, number] | null;
}

/** One decoder on the way to the plaintext. */
export interface PathStep {
  title: string;
  /** What the decoder does. */
  how: string;
  /** What it made, on one line. */
  text: string;
}

/** Another text that could be the plaintext, and the decoders on the way to it. */
export interface Other {
  text: string;
  chain: string;
}

export interface Answer {
  kind: "plaintext";
  plaintext: string;
  /** The model's own rendering, with spaces and punctuation. */
  reading: string | null;
  /** How sure the model says it is, in a word. */
  sure: string;
  why: string;
  /** What a checker of Ciphey's took it for. */
  accepted: string | null;
  language: string;
  path: PathStep[];
  others: Other[];
  /** The texts and the way to the plaintext, for the home page. */
  session: Session;
}

export type End =
  | Answer
  | { kind: "gave_up"; why: string; others: Other[] }
  | { kind: "out_of_steps" }
  | { kind: "stopped" }
  /** There was nothing to decode in what the reader wrote. */
  | { kind: "no_text" }
  | { kind: "error"; error: { kind: AiErrorKind; message: string; detail: string | null } };

/** What Ciphey did about a message. */
export interface CipheyTurn {
  who: "ciphey";
  id: string;
  /** The text to decode; null if there is none. */
  text: string | null;
  /** The pattern the plaintext has to match, if the reader named a part of it. */
  crib: string;
  rows: RowModel[];
  /** The requests made, of a run that ended at its limit. */
  asked: number;
  host: string;
  baseUrl: string;
  /** Null while it runs. */
  end: End | null;
}

export type Turn = ReaderTurn | CipheyTurn;

// --- What a run is told ---------------------------------------------------------------------------

/** The turns about the text that the last message is about, from the first that said something of it. */
function about(turns: readonly Turn[]): readonly Turn[] {
  let from = turns.findLastIndex((t) => t.who === "reader" && t.at !== null);
  // What was said before there was a text is about the first one
  const before = turns.slice(0, Math.max(0, from));
  if (!before.some((t) => t.who === "ciphey" && t.text !== null)) from = 0;
  return turns.slice(Math.max(0, from));
}

/** The text a new message is about, if it doesn't bring one. */
export const lastText = (turns: readonly Turn[]): string | null => turns.findLast((t): t is CipheyTurn => t.who === "ciphey" && t.text !== null)?.text ?? null;

/** What the reader said of the text last that gives a pattern for the plaintext. */
export function cribOf(turns: readonly Turn[]): string {
  const said = about(turns).flatMap((t) => (t.who === "reader" ? (cribIn(wordsOf(t.message, t.at)) ?? []) : []));
  return said.at(-1) ?? "";
}

/** Characters of an earlier plaintext in the hint. */
const EARLIER_CHARS = 200;

/** The hint for the model: what the reader said of the text, and what earlier runs made of it. */
export function hintOf(turns: readonly Turn[]): string {
  const lines: string[] = [];
  let found = false;
  for (const t of about(turns)) {
    if (t.who === "reader") {
      const words = wordsOf(t.message, t.at);
      if (words) lines.push(`${found ? "To that, the person who asked said" : "The person who asked said"}: ${JSON.stringify(words)}.`);
    } else if (t.end?.kind === "plaintext") {
      const { plaintext, path } = t.end;
      found = true;
      lines.push(`An earlier search took ${JSON.stringify(preview(plaintext, EARLIER_CHARS))} for the plaintext, by ${path.map((s) => s.title).join(", then ") || "no decoder"}.`);
    } else if (t.end?.kind === "gave_up") lines.push("An earlier search found nothing.");
  }
  if (found) lines.push("Find the plaintext that fits what was said since. It can be the same one again, if that fits.");
  const crib = cribOf(turns);
  if (crib) lines.push(`So the plaintext should match the regular expression ${crib}`);
  return lines.join("\n");
}

// --- What came of a run ---------------------------------------------------------------------------

const MAX_OTHERS = 3;

/** The likeliest texts that aren't the plaintext, or on the way to it. `node` is 0, the input, if there is none. */
function othersOf(steps: Steps, node: number): Other[] {
  const { tree } = steps.search;
  const answer = tree.get(node)?.text;
  const onWay = new Set(tree.pathTo(node).map((n) => n.id));
  const score = (id: number) => steps.search.factsOf(id)?.verdict?.score ?? 0;
  const accepted = (id: number) => Number(Boolean(steps.search.factsOf(id)?.accepted));
  return tree.session.nodes
    .filter((n) => !onWay.has(n.id) && n.text !== answer && steps.reads(n.id))
    .sort((a, b) => accepted(b.id) - accepted(a.id) || score(b.id) - score(a.id))
    .slice(0, MAX_OTHERS)
    .map((n) => ({ text: oneLine(n), chain: steps.chain(n.id) }));
}

/** An outcome as it's shown and kept. `id` is the turn's. */
export function endOf(outcome: Outcome, steps: Steps, decoders: readonly DecoderInfo[], id: string): End {
  if (outcome.kind === "error") {
    const { kind, message, detail } = outcome.error;
    return { kind: "error", error: { kind, message, detail } };
  }
  if (outcome.kind === "gave_up") return { ...outcome, others: othersOf(steps, 0) };
  if (outcome.kind !== "plaintext") return outcome;
  const { search } = steps;
  const { node, plaintext, reading, why } = outcome;
  const accepted = search.factsOf(node)?.accepted ?? null;
  const path = search.tree.pathTo(node).slice(1).map((n): PathStep => {
    const decoder = n.decoder ?? "";
    const action = steps.numbered[steps.maker(n.id) - 1]?.action;
    const given = action?.tool === "run_decoder" && action.key !== null;
    return { title: withKey(decoder, n.key), how: rule(decoder, n.key, given) ?? decoders.find((d) => d.name === decoder)?.description ?? "", text: oneLine(n) };
  });
  const session = trimmed(search.tree.session);
  const nodes = session.nodes.map((n) => (n.id === node ? { ...n, plain: accepted ?? "the AI’s answer" } : n));
  return {
    kind: "plaintext",
    plaintext,
    reading,
    sure: confidence(outcome.confidence),
    why,
    accepted,
    language: steps.checked(node).language,
    path,
    others: othersOf(steps, node),
    session: { ...session, id: `chat-${id}`, nodes },
  };
}

/** The error again, for the words about it. */
export const errorOf = ({ kind, message, detail }: Extract<End, { kind: "error" }>["error"]): AiError => new AiError(kind, message, detail);

// --- Keeping it -----------------------------------------------------------------------------------

export const CHAT_KEY = "ciphey-chat";

/** Keeps the conversation, without its oldest turns if the browser has no room for them all. */
export function keep(turns: readonly Turn[]): void {
  let kept = turns;
  while (kept.length && !save(CHAT_KEY, kept, "sessionStorage")) kept = kept.slice(Math.ceil(kept.length / 2));
  if (!kept.length) forget(CHAT_KEY, "sessionStorage");
}

type Raw = Record<string, unknown>;
const isRecord = (v: unknown): v is Raw => typeof v === "object" && v !== null && !Array.isArray(v);
const list = (v: unknown): Raw[] => (Array.isArray(v) ? v.filter(isRecord) : []);
const text = (v: unknown): string => (typeof v === "string" ? v : "");
const orNull = (v: unknown): string | null => (typeof v === "string" ? v : null);
const whole = (v: unknown): number => (Number.isInteger(v) && (v as number) >= 0 ? (v as number) : 0);

function parseRow(v: Raw): RowModel {
  return {
    n: v.n === null ? null : whole(v.n),
    title: text(v.title),
    from: orNull(v.from),
    why: text(v.why),
    note: orNull(v.note),
    text: orNull(v.text),
    mark: v.mark === "answer" || v.mark === "wrong" ? v.mark : null,
    aside: text(v.aside),
    off: v.off === true,
    shown: false,
    busy: false,
  };
}

const parseOthers = (v: unknown): Other[] => list(v).map((o) => ({ text: text(o.text), chain: text(o.chain) }));

/** A run that was going on when the page was left has stopped. */
function parseEnd(v: unknown): End {
  const stopped: End = { kind: "stopped" };
  if (!isRecord(v)) return stopped;
  switch (v.kind) {
    case "plaintext": {
      const [session] = parseHistory([v.session]);
      if (!session || typeof v.plaintext !== "string") return stopped;
      return {
        kind: "plaintext",
        plaintext: v.plaintext,
        reading: orNull(v.reading),
        sure: text(v.sure),
        why: text(v.why),
        accepted: orNull(v.accepted),
        language: text(v.language),
        path: list(v.path).map((s) => ({ title: text(s.title), how: text(s.how), text: text(s.text) })),
        others: parseOthers(v.others),
        session,
      };
    }
    case "gave_up":
      return { kind: "gave_up", why: text(v.why), others: parseOthers(v.others) };
    case "error":
      return isRecord(v.error) && isErrorKind(v.error.kind) ? { kind: "error", error: { kind: v.error.kind, message: text(v.error.message), detail: orNull(v.error.detail) } } : stopped;
    case "out_of_steps":
    case "no_text":
      return { kind: v.kind };
    default:
      return stopped;
  }
}

/** The turns in what storage held; anything that isn't one is left out. */
export function parseTurns(raw: unknown): Turn[] {
  return list(raw).flatMap((v): Turn[] => {
    if (typeof v.id !== "string") return [];
    if (v.who === "reader" && typeof v.message === "string") {
      const [from, to] = Array.isArray(v.at) ? v.at.map(whole) : [];
      const at = from !== undefined && to !== undefined && from < to && to <= v.message.length ? ([from, to] as const) : null;
      return [{ who: "reader", id: v.id, message: v.message, at }];
    }
    if (v.who !== "ciphey") return [];
    return [{ who: "ciphey", id: v.id, text: orNull(v.text), crib: text(v.crib), rows: list(v.rows).map(parseRow), asked: whole(v.asked), host: text(v.host), baseUrl: text(v.baseUrl), end: parseEnd(v.end) }];
  });
}

export const loadTurns = (): Turn[] => parseTurns(load(CHAT_KEY, "sessionStorage"));
