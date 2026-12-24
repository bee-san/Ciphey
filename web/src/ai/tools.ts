// What the model can do: the functions it's offered, and its calls read back. Models write
// numbers as strings, leave things out and make names up, so every argument is checked.

import type { Tool, ToolCall } from "./client";

export type Action =
  /** Runs every decoder on a text, and lists the best of what they make. */
  | { tool: "try_every_decoder"; text: number; skip: number; why: string }
  /** Runs one decoder, with a key or without. */
  | { tool: "run_decoder"; text: number; decoder: string; key: string | null; mustMatch: string; all: boolean; skip: number; why: string }
  /** Reads a whole text, with its language score. */
  | { tool: "inspect_text"; text: number; from: number; why: string }
  /** Ends the search: this text is the plaintext. */
  | { tool: "declare_plaintext"; text: number; begins: string; confidence: number; reading: string | null; why: string }
  /** Ends the search without one. */
  | { tool: "give_up"; why: string };

/**
 * How every tool is told which text. Neither a number nor called `text`: a small model took the
 * 56 of "T0, 56 characters" for the number, and wrote the whole text where `text` was asked for.
 */
const TEXT = { type: "string", description: "Which text, by its name: T0 is the text to decode." };
const WHY = { type: "string", description: "The reason, in one short sentence for the person watching." };
const SKIP = { type: "integer", description: "How many results to leave out, to see the ones after them. 0 at first." };

function tool(name: Action["tool"] | "take_text", description: string, properties: Record<string, unknown>, required: string[]): Tool {
  return {
    type: "function",
    function: { name, description, parameters: { type: "object", properties: { ...properties, why: WHY }, required: [...required, "why"], additionalProperties: false } },
  };
}

/** The two that end the search. They're all there is on the last step. */
export const ENDING_TOOLS: readonly Tool[] = [
  tool(
    "declare_plaintext",
    "Ends the search: this text is the plaintext.",
    {
      text_name: TEXT,
      begins: { type: "string", description: "The first few words of that text, copied exactly." },
      confidence: { type: "number", description: "How sure this is, from 0 to 1." },
      reading: { type: "string", description: "Only if the text is hard to read as it is: the same text with its spaces and punctuation put back. Never a translation or a guess at missing parts." },
    },
    ["text_name", "begins", "confidence"],
  ),
  tool("give_up", "Ends the search without a plaintext, when every sensible way has led nowhere.", {}, []),
];

/** The chat's own, for a message whose text to decode the rules in src/chat/message.ts didn't find. */
export const TAKE_TEXT: Tool = tool(
  "take_text",
  "Makes a part of the person's last message T0, the text to decode. The other functions work once there is a T0.",
  { text: { type: "string", description: "That part of the message, copied exactly." } },
  ["text"],
);

export const TOOLS: readonly Tool[] = [
  tool("try_every_decoder", "Runs every decoder on a text without a key, and lists the best text each one made, the likeliest first.", { text_name: TEXT, skip: SKIP }, ["text_name"]),
  tool(
    "run_decoder",
    "Runs one decoder on a text. Without a key it decodes, or tries every key it can; if Ciphey accepts one of the results as plaintext, only that one is listed.",
    {
      text_name: TEXT,
      decoder: { type: "string", description: "A decoder's name from the list." },
      key: { type: "string", description: "The key to decrypt with, if it's known or worth a guess, written as the list says. Leave it out to try them all." },
      must_match: { type: "string", description: "A regular expression that the plaintext has to match, such as flag\\{. Leave it out if nothing is known of the plaintext." },
      all: { type: "boolean", description: "True to list every result, not only the one Ciphey accepts." },
      skip: SKIP,
    },
    ["text_name", "decoder"],
  ),
  tool("inspect_text", "Shows a text in full, up to 4,000 characters at a time, with its language score, its alphabet and its commonest characters.", { text_name: TEXT, from: { type: "integer", description: "The character to start at. 0 at first." } }, ["text_name"]),
  ...ENDING_TOOLS,
];

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** What a call asks for, or what is wrong with it, for the model to put right. */
export function parseCall({ function: { name, arguments: json } }: ToolCall): Action | { error: string } {
  const noSuch = { error: `There is no function called ${JSON.stringify(name.slice(0, 60))}. There are: ${TOOLS.map((t) => t.function.name).join(", ")}.` };
  if (!TOOLS.some((t) => t.function.name === name)) return noSuch;
  let args: unknown;
  try {
    args = json.trim() ? JSON.parse(json) : {};
  } catch {
    return { error: "The arguments aren't valid JSON." };
  }
  if (!isRecord(args)) return { error: "The arguments have to be a JSON object." };
  const a = args;
  const string = (field: string): string => (typeof a[field] === "string" ? a[field] : typeof a[field] === "number" ? String(a[field]) : "");
  const why = string("why").trim();
  /** A whole number from 0, or NaN: 3, "3" and "T3" are all 3. */
  const whole = (field: string, fallback = NaN): number => {
    const v = a[field];
    if (v === undefined || v === null || v === "") return fallback;
    const n = Number(typeof v === "string" ? v.trim().replace(/^T/i, "") : v);
    return Number.isInteger(n) && n >= 0 ? n : NaN;
  };
  const text = whole(a.text_name === undefined ? "text" : "text_name");
  if (name !== "give_up" && Number.isNaN(text)) return { error: "`text_name` has to be the name of a text, such as T0." };

  switch (name) {
    case "try_every_decoder":
      return { tool: name, text, skip: whole("skip", 0) || 0, why };
    case "run_decoder": {
      const decoder = string("decoder").trim();
      if (!decoder) return { error: "`decoder` has to be the name of a decoder." };
      return { tool: name, text, decoder, key: string("key") || null, mustMatch: string("must_match"), all: a.all === true || a.all === "true", skip: whole("skip", 0) || 0, why };
    }
    case "inspect_text":
      return { tool: name, text, from: whole("from", 0) || 0, why };
    case "declare_plaintext": {
      const said = Number(a.confidence);
      // Some say 95 for 0.95
      const confidence = said > 1 && said <= 100 ? said / 100 : said;
      if (a.confidence === undefined || a.confidence === null || !(confidence >= 0 && confidence <= 1)) return { error: "`confidence` has to be a number from 0 to 1." };
      return { tool: name, text, begins: string("begins"), confidence, reading: string("reading").trim() || null, why };
    }
    case "give_up":
      return { tool: name, why };
    default:
      return noSuch;
  }
}
