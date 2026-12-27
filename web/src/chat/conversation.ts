// The conversation as plain data: what the reader wrote, and what Ciphey answered. chats.ts keeps
// it. No key is in it.

import { AiError, type AiErrorKind, type ChatMessage } from "../ai/client";
import type { RowModel } from "../ai/step-row";
import { oneLine } from "../ai/step-row";
import { type Steps, withKey } from "../ai/steps";
import type { Plaintext, TalkEnd } from "../ai/talk";
import { confidence, isErrorKind } from "../ai/words";
import { renewed } from "../lib/crib";
import { preview } from "../lib/format";
import { rule } from "../lib/how";
import type { DecoderInfo } from "../lib/protocol";
import { parseHistory, type Session, trimmed } from "../lib/session";
import { cribIn, wordsOf } from "./message";

type Span = readonly [number, number];

/** What the reader wrote. */
export interface ReaderTurn {
  who: "reader";
  id: string;
  /** When it was sent (ms since 1970). */
  time: number;
  message: string;
  /** The part of it that was taken for the text to decode. */
  at: Span | null;
  /** The name of the file that part came from. */
  file: string | null;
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

/** What the card about a plaintext has. */
export interface Answer {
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
  /** `cut`: the answer stops in the middle, because it got too long. */
  | { kind: "said"; cut: boolean }
  | { kind: "out_of_steps" }
  | { kind: "stopped" }
  | { kind: "error"; error: { kind: AiErrorKind; message: string; detail: string | null } };

/** Ciphey's answer to a message. */
export interface CipheyTurn {
  who: "ciphey";
  id: string;
  /** When it ended, or began. */
  time: number;
  /** The text to decode; null if there is none. */
  text: string | null;
  /** The pattern the plaintext has to match, if the reader named a part of it. */
  crib: string;
  rows: RowModel[];
  /** The requests made, of a run that ended at its limit. */
  asked: number;
  model: string;
  host: string;
  baseUrl: string;
  /** The plaintext, if one was found. */
  answer: Answer | null;
  /** What could be it, if none was. */
  others: Other[];
  /** What the model wrote, in Markdown. */
  said: string;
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

/** Characters of a text where it's only mentioned. */
const MENTIONED = 200;

/** What the page knows of the text and the conversation doesn't say: the cards shown before, and the pattern. */
export function knownOf(turns: readonly Turn[]): string {
  const lines: string[] = [];
  for (const t of about(turns)) {
    if (t.who !== "ciphey" || !t.answer) continue;
    const { plaintext, path } = t.answer;
    const way = path.map((s) => `${s.title} made ${JSON.stringify(preview(s.text, MENTIONED))}`).join(", then ");
    lines.push(`An earlier card showed ${JSON.stringify(preview(plaintext, MENTIONED))} as the plaintext: ${way || "no decoder was needed"}.`);
  }
  const crib = cribOf(turns);
  if (crib) lines.push(`By what was said, the plaintext should match the regular expression ${crib}`);
  return lines.join("\n");
}

/** Characters of the conversation that are sent along, the newest first, and of one message in it. */
const MAX_BEFORE = 24_000;
const MAX_MESSAGE = 4_000;
const clipped = (text: string): string => (text.length > MAX_MESSAGE ? `${text.slice(0, MAX_MESSAGE)}… (${text.length - MAX_MESSAGE} more characters)` : text);

/** What the model is told a message says. A long text or a file is described on its own, and is only named here. */
export function messageOf({ message, at, file }: ReaderTurn): string {
  if (!at || (!file && at[1] - at[0] <= MAX_MESSAGE)) return clipped(message);
  const name = file ? `(the file ${JSON.stringify(file)})` : `(a text of ${at[1] - at[0]} characters)`;
  return `${clipped(message.slice(0, at[0]))}${name}${clipped(message.slice(at[1]))}`;
}

/** The conversation so far as messages: one of the reader's, one of the model's, and so on. Some services refuse any other order. */
export function beforeOf(turns: readonly Turn[]): ChatMessage[] {
  const out: Array<{ role: "user" | "assistant"; content: string }> = [];
  let room = MAX_BEFORE;
  for (const t of [...turns].reverse()) {
    const role = t.who === "reader" ? "user" : "assistant";
    const content = t.who === "reader" ? messageOf(t) : clipped(t.said) || (t.answer ? "(I showed the plaintext in a card.)" : "(I was interrupted.)");
    room -= content.length;
    if (room < 0) break;
    const next = out[0];
    if (next?.role === role) next.content = `${content}\n\n${next.content}`;
    else out.unshift({ role, content });
  }
  if (out[0]?.role === "assistant") out.shift();
  // The message that is answered now comes next
  if (out.at(-1)?.role === "user") out.push({ role: "assistant", content: "(I was interrupted.)" });
  return out;
}

// --- What came of a run ---------------------------------------------------------------------------

const MAX_OTHERS = 3;

/** The likeliest texts that aren't the plaintext, or on the way to it. `node` is 0, the input, if there is none. */
export function othersOf(steps: Steps, node = 0): Other[] {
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

/** A plaintext as its card shows it. `id` is the turn's. */
export function answerOf({ node, plaintext, reading, why, confidence: sure }: Plaintext, steps: Steps, decoders: readonly DecoderInfo[], id: string): Answer {
  const { search } = steps;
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
    plaintext,
    reading,
    sure: confidence(sure),
    why,
    accepted,
    language: steps.checked(node).language,
    path,
    others: othersOf(steps, node),
    session: { ...session, id: `chat-${id}`, nodes },
  };
}

/** How a run ended, as it's kept. */
export function endOf(end: TalkEnd): End {
  if (end.kind !== "error") return end;
  const { kind, message, detail } = end.error;
  return { kind: "error", error: { kind, message, detail } };
}

/** The error again, for the words about it. */
export const errorOf = ({ kind, message, detail }: Extract<End, { kind: "error" }>["error"]): AiError => new AiError(kind, message, detail);

// --- Reading it back ------------------------------------------------------------------------------

type Raw = Record<string, unknown>;
const isRecord = (v: unknown): v is Raw => typeof v === "object" && v !== null && !Array.isArray(v);
const list = (v: unknown): Raw[] => (Array.isArray(v) ? v.filter(isRecord) : []);
const text = (v: unknown): string => (typeof v === "string" ? v : "");
const orNull = (v: unknown): string | null => (typeof v === "string" ? v : null);
const whole = (v: unknown): number => (Number.isInteger(v) && (v as number) >= 0 ? (v as number) : 0);
/** A time a `Date` can have. */
export const timeIn = (v: unknown): number => (typeof v === "number" && v >= 0 && v < 8.64e15 ? v : 0);

function parseRow(v: Raw, crib: string): RowModel {
  return {
    n: v.n === null ? null : whole(v.n),
    title: text(v.title),
    from: orNull(v.from),
    why: text(v.why),
    note: orNull(v.note),
    text: orNull(v.text),
    mark: v.mark === "answer" || v.mark === "wrong" ? v.mark : null,
    aside: renewed(text(v.aside), crib),
    off: v.off === true,
    shown: false,
    busy: false,
  };
}

const parseOthers = (v: unknown): Other[] => list(v).map((o) => ({ text: text(o.text), chain: text(o.chain) }));

function parseAnswer(v: unknown, crib: string): Answer | null {
  if (!isRecord(v) || typeof v.plaintext !== "string") return null;
  const [session] = parseHistory([v.session]);
  if (!session) return null;
  return {
    plaintext: v.plaintext,
    reading: orNull(v.reading),
    sure: text(v.sure),
    why: text(v.why),
    accepted: typeof v.accepted === "string" ? renewed(v.accepted, crib) : null,
    language: text(v.language),
    path: list(v.path).map((s) => ({ title: text(s.title), how: text(s.how), text: text(s.text) })),
    others: parseOthers(v.others),
    session,
  };
}

/** A run that was going on when the page was left has stopped. */
function parseEnd(v: unknown): End {
  const stopped: End = { kind: "stopped" };
  if (!isRecord(v)) return stopped;
  if (v.kind === "said") return { kind: "said", cut: v.cut === true };
  if (v.kind === "out_of_steps") return { kind: "out_of_steps" };
  if (v.kind === "error" && isRecord(v.error) && isErrorKind(v.error.kind)) return { kind: "error", error: { kind: v.error.kind, message: text(v.error.message), detail: orNull(v.error.detail) } };
  return stopped;
}

/** The turns in what storage or a link held; anything that isn't one is left out. */
export function parseTurns(raw: unknown): Turn[] {
  return list(raw).flatMap((v): Turn[] => {
    if (typeof v.id !== "string") return [];
    if (v.who === "reader" && typeof v.message === "string") {
      const [from, to] = Array.isArray(v.at) ? v.at.map(whole) : [];
      const at = from !== undefined && to !== undefined && from < to && to <= v.message.length ? ([from, to] as const) : null;
      return [{ who: "reader", id: v.id, time: timeIn(v.time), message: v.message, at, file: at && orNull(v.file) }];
    }
    if (v.who !== "ciphey") return [];
    const crib = text(v.crib);
    return [
      {
        who: "ciphey",
        id: v.id,
        time: timeIn(v.time),
        text: orNull(v.text),
        crib,
        rows: list(v.rows).map((row) => parseRow(row, crib)),
        asked: whole(v.asked),
        model: text(v.model),
        host: text(v.host),
        baseUrl: text(v.baseUrl),
        answer: parseAnswer(v.answer, crib),
        others: parseOthers(v.others),
        said: text(v.said),
        end: parseEnd(v.end),
      },
    ];
  });
}
