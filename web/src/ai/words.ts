// What the AI page says about a run: where it is, how it ended, and what to do about an error.

import { count } from "../lib/format";
import type { AiError, AiErrorKind } from "./client";
import type { Outcome } from "./run";
import type { Service } from "./services";

/** The field under Connection that an error is about. */
export type Field = "address" | "key" | "model" | "effort" | "limit";

export interface Trouble {
  title: string;
  /** What happened, in a sentence or two. */
  text: string;
  tips: NonNullable<Service["tips"]>;
  field: Field | null;
  /** What the button that goes on with the run says. */
  again: "Continue" | "Try Again";
}

const TROUBLE: Readonly<Record<AiErrorKind, { title: (host: string) => string; field?: Field }>> = {
  key: { title: (host) => `${host} Refused the Key`, field: "key" },
  credit: { title: (host) => `No Credit Left at ${host}`, field: "key" },
  rate_limited: { title: (host) => `${host} Is Limiting Requests` },
  not_found: { title: (host) => `${host} Doesn’t Know This Model`, field: "model" },
  no_tools: { title: () => "This Model Can’t Use Tools", field: "model" },
  too_long: { title: () => "Too Long for This Model", field: "model" },
  effort: { title: () => "This Model Can’t Be Told How Long to Think", field: "effort" },
  rejected: { title: (host) => `${host} Refused the Request` },
  server: { title: (host) => `${host} Had an Error` },
  unreachable: { title: (host) => `Couldn’t Reach ${host}` },
  timeout: { title: (host) => `${host} Took Too Long` },
  bad_reply: { title: (host) => `Unexpected Answer From ${host}`, field: "address" },
  settings: { title: () => "The Connection Isn’t Set Up", field: "address" },
  engine: { title: () => "Ciphey Stopped" },
};

/** Whether `kind` is one of the errors a run can end with. */
export const isErrorKind = (kind: unknown): kind is AiErrorKind => typeof kind === "string" && Object.hasOwn(TROUBLE, kind);

/** How to put an error to the reader. `service` is the one at the address, if it's in the list. */
export function trouble({ kind, message }: AiError, host: string, service: Service | undefined): Trouble {
  const { title, field = null } = TROUBLE[kind];
  const tips = (kind === "unreachable" && service?.tips) || [];
  return {
    title: title(host),
    text: tips.length ? `The browser doesn’t say why. For ${service?.name}, it’s usually one of these:` : message,
    tips,
    field,
    again: field ? "Continue" : "Try Again",
  };
}

/** Where a run is. */
export interface Progress {
  /** The request it's at, 0 while Ciphey loads, of `of` at most. */
  asked: number;
  of: number;
  /** What a decoder is doing, or null while the model is asked. */
  decoding: string | null;
  /** Seconds since the model was asked. */
  seconds: number;
  tokens: number;
  /** Why it waits, and for how many seconds more. */
  waiting: { kind: AiErrorKind; seconds: number } | null;
}

const seconds = (n: number): string => `${count(n)} ${n === 1 ? "second" : "seconds"}`;

export function status({ asked, of, decoding, seconds: waited, tokens, waiting }: Progress, model: string, host: string): string {
  if (!asked) return "Loading Ciphey…";
  if (waiting) {
    const why = waiting.kind === "rate_limited" ? `${host} is limiting requests.` : waiting.kind === "server" ? `${host} had an error.` : `The connection to ${host} was lost.`;
    return `${why} Trying again in ${seconds(waiting.seconds)}.`;
  }
  const now = decoding ?? `Waiting for ${model}${waited ? `, ${seconds(waited)}` : ""}.`;
  return `Request ${asked} of up to ${of}. ${now}${tokens ? ` ${count(tokens)} tokens so far.` : ""}`;
}

/** The same in the chat, where a reply is waited for and not a run watched. */
export function chatStatus(p: Progress, model: string, host: string): string {
  if (p.asked && p.waiting) return status(p, model, host);
  return p.decoding ?? (p.seconds < 5 ? "Thinking…" : `Thinking for ${seconds(p.seconds)}…`);
}

/** The model's number as a word: it isn't measured, and two decimals would say that it is. */
export const confidence = (x: number): "High" | "Medium" | "Low" => (x >= 0.8 ? "High" : x >= 0.5 ? "Medium" : "Low");

/** A run that ended without an answer or an error: what to say, and the button that goes on. */
export function ending({ kind }: Outcome, asked: number, limit: number): { title: string; text: string; again: string } {
  if (kind !== "out_of_steps") return { title: "Stopped", text: "The steps are kept, and the AI can go on from them.", again: "Continue" };
  return {
    title: `Stopped After ${asked} ${asked === 1 ? "Request" : "Requests"}`,
    text: "The limit was reached before the AI decided. The steps are kept, and the AI can go on from them.",
    again: `Continue for ${limit} More`,
  };
}
