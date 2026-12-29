// The messages between the pages and their engine workers. Everything WebAssembly runs in a
// worker, so the page stays responsive while Ciphey searches or pyWhat scans a large text.

export type Sensitivity = "low" | "medium" | "high";
export const SENSITIVITIES: readonly Sensitivity[] = ["low", "medium", "high"];

// --- Decode (Ciphey) ---------------------------------------------------------------------

/** Characters of each text of the search tree the worker reports. */
export const PREVIEW_CHARS = 160;

/** A crib nothing matches, so a decoder returns every text it makes and not one it accepted. */
export const NOTHING_ACCEPTED = "[^\\s\\S]";

export interface DecodeOptions {
  /** Seconds the search may take. */
  timeout: number;
  /** A crib: only plaintext this regular expression (Rust syntax) matches is accepted. */
  regex: string;
  /** Keep searching after the first plaintext, until the timeout. */
  topResults: boolean;
  /** How lenient the English checker is (Low is the strictest). */
  sensitivity: Sensitivity;
  /** Text that is exactly one of these is plaintext too, unless there is a crib. */
  wordlist: string[];
}

/** One decoder of a path. */
export interface Step {
  decoder: string;
  key: string | null;
  /** The start of this step's output. */
  text: string | null;
  /** The id of the checker that accepted this step's output ("english", "lemmeknow", ...), for the last step. */
  checker: string | null;
  /** Its name, such as "English Checker". */
  checkerName: string | null;
  /** What that checker took the text for: "Words", "Email Address", ... */
  description: string | null;
  /** How sure it is, in [0, 1], if the checker measures it (pyWhat's rarity). */
  confidence: number | null;
}

export interface DecodeResult {
  plaintext: string;
  /** The decoders from the input to the plaintext, in order. */
  path: Step[];
  /** The id of the checker that accepted it, and its name. */
  checker: string | null;
  checkerName: string | null;
  description: string | null;
  confidence: number | null;
  /** Whether only the search's last pass found it, over pairs of ciphers. */
  deepPass: boolean;
  /** When the search found it. */
  elapsedMs: number;
  /** The tree node it came from, if the engine reports the tree. */
  nodeId: number | null;
}

/** A decoder on the way to a text of a `SearchReport`. */
export interface ReportStep {
  decoder: string;
  key: string | null;
}

/** A text the search rejected: a clue, not an answer. */
export interface NearMiss {
  /** Cut to 120 characters, or to 1,000 for the best one that the crib matches. */
  text: string;
  /** Whether the crib matches it. Nothing else speaks for it, and it could match by chance. */
  matchesCrib: boolean;
  readsBackwards: boolean;
  /** The text turned round, if it reads backwards. */
  reversed: string | null;
  path: ReportStep[];
  /** How English it is, from 0 (chance) to 1 (like a sentence). */
  score: number;
  rejectedBecause: string;
}

/** What a search that is over says besides its results (docs/wasm.md). */
export interface SearchReport {
  /** Whether the crib is all that speaks for the first result, and could be in it by chance. */
  onlyCrib: boolean;
  /** Without a result: the texts that the crib matches first, then the most English ones. */
  nearMisses: NearMiss[];
  /** Without a result: layers that are certainly right, though what is inside couldn't be read. */
  outerLayers: { path: ReportStep[]; text: string; truncated: boolean; explanation: string } | null;
}

/** A node of the search tree: the input (id 0) or the output of a decoder. */
export interface TreeNode {
  id: number;
  parent: number | null;
  depth: number;
  decoder: string | null;
  key: string | null;
  /** The start of the node's text. */
  text: string;
  /** The length of the whole text, in characters. */
  length: number;
  /** The search's priority for it (f = g + h, lowest first), if the engine reports it. */
  cost?: number;
  /** How many children expanding it queued. */
  queuedChildren?: number;
}

/**
 * Where a search is. Ciphey reports the first four; "memory_full" is the page's own: the
 * worker stopped the search before it ran out of WebAssembly memory (see the worker).
 */
export type SearchStatus = "running" | "decoded" | "not_found" | "timed_out" | "memory_full";

export interface SearchUpdate {
  status: SearchStatus;
  elapsedMs: number;
  /** Nodes expanded (run through every decoder) so far. */
  expanded: number;
  /** Nodes waiting to be expanded. */
  queued: number;
  /** Texts seen (none is searched twice). */
  seen?: number;
  /** Decoders in the deepest node expanded so far. */
  depth?: number;
  /** Nodes new since the last update, parents first. */
  nodes: TreeNode[];
  /** Plaintexts new since the last update. */
  results: DecodeResult[];
  /** With the last update, if the search came to its end. */
  report?: SearchReport;
  /** The bytes of WebAssembly memory the module holds (it never gives any back). */
  memoryBytes?: number;
}

export interface DecoderInfo {
  name: string;
  tags: string[];
  /** What it decodes, in a sentence or two, and where to read more. */
  description: string;
  link: string;
  /** Other names it goes by, such as "rot13" for caesar. */
  aliases: string[];
  /** The key it can decrypt with and how to write it, or null if it takes none. */
  keyFormat: string | null;
}

/** What a checker said of a text it accepted, and when the search got there (null if none did). */
export type Accepted = Pick<DecodeResult, "checker" | "checkerName" | "description" | "confidence" | "deepPass"> & { elapsedMs: number | null };

/** What one decoder made of a text. */
export interface Decoding {
  key: string | null;
  /** The start of the text, and the length of all of it, in characters. */
  text: string;
  length: number;
  /** The checker that accepted it as plaintext, if one did. */
  checker: string | null;
  checkerName: string | null;
  description: string | null;
}

/** A whole text one decoder made. */
export type Made = Pick<Decoding, "key" | "text" | "checker" | "checkerName" | "description">;

/** A decoder to run again, and which of its texts to take. */
export type ReplayStep = Pick<Decoding, "key" | "text" | "length"> & { decoder: string };

/** A text in the picture of the steps, as the module's `renderGraphSvg` takes it (docs/wasm.md). */
export interface PictureNode {
  id: number;
  parent: number | null;
  decoder: string | null;
  key: string | null;
  /** The start of the text, and the length of all of it, in characters. */
  text: string;
  length: number;
  onPath: boolean;
  /** Who accepted it as an answer. */
  checker: string | null;
}

export type DecodeRequest =
  /** `memoryLimit`: the bytes of WebAssembly memory the search may use (the page decides, see words.ts). */
  | { type: "decode"; id: number; input: string; options: DecodeOptions; memoryLimit: number }
  | { type: "cancel"; id: number }
  /** Runs each of `decoders` on `text`, for the list of ways to decode it. A newer one replaces it. */
  | { type: "try"; id: number; text: string; decoders: string[]; options: DecodeOptions }
  /** Runs `steps` one after another from `input`, for the whole of a text the page has the start of. */
  | { type: "replay"; id: number; input: string; steps: ReplayStep[]; options: DecodeOptions }
  /** Runs one decoder on `text`, with `key` if there is one, for every whole text it makes (src/ai/). */
  | { type: "run"; id: number; text: string; decoder: string; key: string | null; options: DecodeOptions }
  /** Draws the texts as an SVG: the input first, and every other text after its parent. */
  | { type: "draw"; id: number; nodes: PictureNode[] }
  /** Whether Ciphey can read `regex` as a regular expression. */
  | { type: "check-crib"; id: number; regex: string }
  /** The languages besides English, for all that is asked from now on. */
  | { type: "languages"; id: number; packs: ArrayBuffer };

/** Why a search failed: a crib that isn't a regex, a panic in Ciphey, or memory running out. */
export type DecodeErrorKind = "crib" | "crash" | "memory";

export type DecodeEvent =
  | {
      type: "ready";
      version: string;
      decoders: DecoderInfo[];
      /** Whether the engine streams the tree as it searches (else only the result's path). */
      live: boolean;
      /** Whether the worker can run another search (else the page starts a new worker). */
      reusable: boolean;
    }
  | { type: "update"; id: number; update: SearchUpdate }
  | { type: "cancelled"; id: number }
  /** One decoder's answer to a "try"; `decodings` is empty if it can't read the text. */
  | { type: "tried"; id: number; decoder: string; decodings: Decoding[]; last: boolean }
  | { type: "replayed"; id: number; text: string | null }
  | { type: "ran"; id: number; made: Made[] }
  | { type: "drawn"; id: number; svg: string }
  | { type: "crib-checked"; id: number; ok: boolean }
  /** The "languages" that came aren't any, so Ciphey still only knows English. */
  | { type: "languages-refused" }
  | { type: "error"; id: number | null; message: string; kind?: DecodeErrorKind };

// --- Identify (pyWhat) -------------------------------------------------------------------

export interface IdentifyOptions {
  minRarity: number;
  maxRarity: number;
  /** Only regexes with one of these tags (or names); empty for all. */
  include: string[];
  /** No regexes with any of these tags (or names). */
  exclude: string[];
  /** Find matches inside longer text, not only whole lines. */
  boundaryless: boolean;
}

export interface IdentifyMatch {
  /** The match's index in the results, for highlights. */
  id: number;
  matched: string;
  name: string;
  /** Rich markup: see lib/markup.ts. */
  description: string | null;
  rarity: number;
  tags: string[];
  /** Where to look the match up, if the format has a place. */
  link: string | null;
  /** How to use or check it (a command), if the format has one. */
  exploit: string | null;
  /** Part of a longer word or match. */
  fragment: boolean;
}

/** pyWhat's answer about one text. */
export interface Identified {
  matches: IdentifyMatch[];
  /** The regular expression of each format in `matches`, by its name: too long to repeat in every match. */
  regexes: ReadonlyMap<string, string>;
  /** pyWhat stopped at MAX_MATCHES (lib/pieces.ts): the text has more. */
  capped: boolean;
}

export type IdentifyRequest = { type: "identify"; id: number; text: string; options: IdentifyOptions };

export type IdentifyEvent =
  | { type: "ready"; version: string; tags: string[] }
  | ({ type: "identified"; id: number; elapsedMs: number } & Identified)
  /** `crashed`: the module aborted, and the page must start a new worker. */
  | { type: "error"; id: number | null; message: string; crashed?: boolean };

// --- Is it language? (gibberish-or-not) ---------------------------------------------------

export interface LanguageVerdict {
  isLanguage: boolean;
  /** ISO 639-1 code, when it is language. */
  language: string | null;
  /** Calibrated score in [0, 1]. */
  score: number;
  isPassword: boolean;
}

export type LanguageRequest = { type: "detect"; id: number; text: string; sensitivity: Sensitivity };

export type LanguageEvent =
  | { type: "ready"; languages: string[] }
  | { type: "detected"; id: number; verdict: LanguageVerdict }
  | { type: "error"; id: number | null; message: string; crashed?: boolean };
