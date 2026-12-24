// The search the model steers: the tree of texts made so far, what is known of each, and what
// every one of its actions does to them, told in words for the model. The tree is the same as
// a search's or the reader's own (lib/session.ts), so a page can draw it with what it has.

import { decoderName } from "../lib/names";
import { acceptedAs } from "../lib/identity";
import { languageName } from "../lib/language";
import { type DecoderInfo, type LanguageVerdict, type Made, NOTHING_ACCEPTED } from "../lib/protocol";
import { newSession, type SessionNode, Tree } from "../lib/session";
import type { Action } from "./tools";
import { BenchError, type Workbench } from "./workbench";

/** What is known of a text. */
export interface Facts {
  /** gibberish-or-not's verdict, if it could say. */
  verdict: LanguageVerdict | null;
  /** What one of Ciphey's checkers took it for: "English words". */
  accepted: string | null;
  /** The share of its characters that can be read, in [0, 1]. */
  readable: number;
}

/** What was done to a text. */
interface Try {
  /** "every decoder", or one, with its key. */
  how: string;
  made: number[];
}

export type Doing = Exclude<Action, { tool: "declare_plaintext" | "give_up" }>;

/** The longest text kept whole, and so the longest that can be decoded further (as on the home page). */
export const MAX_TEXT_CHARS = 65_536;
/** Results in one answer: a Caesar cipher's 25 shifts fit. */
export const PAGE = 25;
const PREVIEW = 160;
const INSPECT_CHARS = 4_000;
/** The start of a text is enough to tell its language, and quicker. */
const SCORED_CHARS = 2_000;
const ONE_DECODER_MS = 15_000;
/** While trying them all, each gets less, and the whole of it no more than this. */
const EACH_MS = 4_000;
const ALL_MS = 25_000;
/** Texts drawn in the summary of the search. */
const MAP_TEXTS = 40;

const chars = (text: string): string[] => Array.from(text);
const plain = (name: string): string => name.toLowerCase().replace(/[\s_-]/g, "");

/** The start of a text in quotes, with line breaks and control characters escaped, so that no text can look like the words around it. */
const quoted = (text: string, max: number): string => {
  const all = chars(text);
  return JSON.stringify(all.slice(0, max).join("")) + (all.length > max ? "…" : "");
};

/** The decoder a model means: by its name or one of its other names, however they're written. */
export function findDecoder(name: string, decoders: readonly DecoderInfo[]): DecoderInfo | undefined {
  const wanted = plain(name);
  return decoders.find((d) => plain(d.name) === wanted || plain(decoderName(d.name)) === wanted) ?? decoders.find((d) => d.aliases.some((a) => plain(a) === wanted));
}

/** The decoders' names for the model, with how to write a key for those that take one. */
export const decoderList = (decoders: readonly DecoderInfo[]): string => decoders.map((d) => (d.keyFormat ? `${d.name} (key: ${d.keyFormat})` : d.name)).join("; ");

/** What came of an action: in words for the model, the texts in the tree, and how many there are of them in all. */
export interface Did {
  said: string;
  made: number[];
  of: number;
}

/** Letters and digits alone, for comparing what a model copied. */
const letters = (text: string): string => text.normalize("NFKC").toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");

function readableShare(text: string): number {
  const all = chars(text.slice(0, SCORED_CHARS));
  return all.length ? all.filter((c) => !/[\p{C}\uFFFD]/u.test(c) || /[\n\r\t]/.test(c)).length / all.length : 0;
}

type Candidate = Facts & { made: Made; decoder: string; /** How many texts the decoder made. */ of: number };

/** The likeliest plaintext first; then what reads best; then the shortest, since an encoding makes a text longer. */
function byPromise(a: Candidate, b: Candidate): number {
  const score = (c: Candidate) => ((c.verdict?.score ?? 0) >= 0.5 ? (c.verdict?.score ?? 0) : 0);
  const tenths = (c: Candidate) => Math.round(c.readable * 10);
  return Number(Boolean(b.accepted)) - Number(Boolean(a.accepted)) || score(b) - score(a) || tenths(b) - tenths(a) || a.made.text.length - b.made.text.length;
}

export class AiSearch {
  readonly tree: Tree;
  private readonly known = new Map<string, number>();
  private readonly facts = new Map<number, Facts>();
  private readonly tries = new Map<number, Try[]>();
  /** Texts that were taken for the plaintext, and weren't. */
  private readonly wrong = new Set<number>();
  /** What every decoder made of a text, for the model that asks for more. */
  private readonly ranked = new Map<number, { all: Candidate[]; unfinished: string[] }>();

  constructor(
    readonly input: string,
    private readonly bench: Workbench,
    at = Date.now(),
    /** A regular expression that the plaintext has to match, from the reader. The model can give another for one decoder. */
    private readonly mustMatch = "",
  ) {
    this.tree = new Tree(newSession(`ai-${at}`, at, input, null));
    this.known.set(input, 0);
  }

  /** What is known of text `id`. */
  factsOf(id: number): Facts | undefined {
    return this.facts.get(id);
  }

  /** The texts the model worked on, in the order it first did. */
  get visited(): number[] {
    return [...this.tries.keys()];
  }

  /** What to say of a text that isn't there: which ones are. */
  noSuch(id: number): string {
    const last = this.tree.session.nodes.length - 1;
    return `There is no T${id}. ${last ? `The texts are T0 to T${last}` : "The only text so far is T0"}.`;
  }

  /**
   * The text a model means by the plaintext: the one it names, if that begins as it says, or
   * else the only one that does. Small models find the plaintext and then name another text.
   */
  meant(id: number, begins: string): { id: number } | { error: string } {
    const node = this.tree.get(id);
    const start = letters(begins).slice(0, 24);
    if (node && letters(node.text).startsWith(start)) return { id };
    const others = start.length < 6 ? [] : this.tree.session.nodes.filter((n) => letters(n.text).startsWith(start));
    if (others.length === 1) return { id: (others[0] as SessionNode).id };
    return { error: node ? `T${id} begins with ${quoted(node.text, 40)}, not with ${quoted(begins, 40)}. Name the text that is the plaintext, and copy its first words.` : this.noSuch(id) };
  }

  /** Marks text `id` as the answer, and the way to it. */
  answer(id: number, label: string): SessionNode {
    const node = this.tree.get(id) as SessionNode;
    node.plain = label;
    this.tree.session.answers = [id];
    this.tree.session.ending = "found";
    this.tree.remarkPaths();
    return node;
  }

  /** Takes back the answer, for a search that goes on after it, and returns every text that was one. */
  reject(): number[] {
    const { session } = this.tree;
    for (const id of session.answers) {
      delete this.tree.get(id)?.plain;
      this.wrong.add(id);
    }
    session.answers = [];
    session.ending = null;
    this.tree.remarkPaths();
    return [...this.wrong];
  }

  /** The first message: the text, and what can be done with it. */
  async start(): Promise<{ decoders: string; text: string }> {
    const decoders = await this.bench.decoders();
    await this.learn(0, this.input, null);
    return { decoders: decoderList(decoders), text: `T0, the text to decode: ${this.describe(this.tree.get(0) as SessionNode, INSPECT_CHARS)}` };
  }

  /** Does what the model asked, and says what came of it. `onProgress` follows a run of every decoder. */
  async act(action: Doing, signal: AbortSignal, onProgress: (done: number, of: number) => void = () => undefined): Promise<Did> {
    const node = this.tree.get(action.text);
    if (!node) throw new BenchError(this.noSuch(action.text));
    if (action.tool === "inspect_text") return { said: this.inspect(node, action.from), made: [], of: 0 };
    if (chars(node.text).length < node.length) throw new BenchError(`T${node.id} is too long to decode further.`);
    return action.tool === "run_decoder" ? this.runOne(node, action, signal) : this.runAll(node, action.skip, signal, onProgress);
  }

  // --- The actions ------------------------------------------------------------------------------

  private async runOne(node: SessionNode, action: Extract<Action, { tool: "run_decoder" }>, signal: AbortSignal): Promise<Did> {
    const decoder = await this.find(action.decoder);
    const made = await this.bench.run(node.text, decoder.name, {
      key: action.key,
      mustMatch: action.all ? NOTHING_ACCEPTED : action.mustMatch || this.mustMatch,
      timeoutMs: ONE_DECODER_MS,
      signal,
    });
    const how = `${decoderName(decoder.name)}${action.key ? `, key ${action.key}` : ""}`;
    const found = (await this.weigh(decoder.name, made)).sort(byPromise);
    if (!found.length) {
      this.note(node.id, how, []);
      return { said: `${how} makes nothing of T${node.id}.`, made: [], of: 0 };
    }
    const shown = found.slice(action.skip, action.skip + PAGE);
    const ids = shown.map((c) => this.add(node.id, c));
    this.note(node.id, how, ids);
    const left = found.length - action.skip - shown.length;
    const lines = [`${how} made ${found.length === 1 ? "one text" : `${found.length} texts`} of T${node.id}:`, ...ids.map((id) => this.line(id, node.id))];
    if (left > 0) lines.push(`${left} more: set skip to ${action.skip + PAGE} to see the next.`);
    if (found.length === 1 && found[0]?.accepted && !action.key && !action.all) lines.push("Ciphey accepted this one. Set all to true to see the decoder's other results, if it has any.");
    return { said: lines.join("\n"), made: ids, of: found.length };
  }

  private async runAll(node: SessionNode, skip: number, signal: AbortSignal, onProgress: (done: number, of: number) => void): Promise<Did> {
    let results = this.ranked.get(node.id);
    if (!results) {
      results = await this.tryAll(node, signal, onProgress);
      this.ranked.set(node.id, results);
    }
    const { all, unfinished } = results;
    const shown = all.slice(skip, skip + PAGE);
    const ids = shown.map((c) => this.add(node.id, c));
    this.note(node.id, "every decoder", ids);
    const lines = [all.length ? `The decoders made these of T${node.id}, the best of each and the likeliest first:` : `No decoder makes anything of T${node.id}.`];
    shown.forEach((c, i) => lines.push(`${this.line(ids[i] as number, node.id)}${c.of > 1 ? ` (one of ${c.of} by this decoder)` : ""}`));
    const left = all.length - skip - shown.length;
    if (left > 0) lines.push(`${left} more: set skip to ${skip + PAGE} to see the next.`);
    if (unfinished.length) lines.push(`Not finished in time, run them on their own if they seem likely: ${unfinished.join(", ")}.`);
    return { said: lines.join("\n"), made: ids, of: all.length };
  }

  private async tryAll(node: SessionNode, signal: AbortSignal, onProgress: (done: number, of: number) => void): Promise<{ all: Candidate[]; unfinished: string[] }> {
    const decoders = await this.bench.decoders();
    const all: Candidate[] = [];
    const unfinished: string[] = [];
    const end = Date.now() + ALL_MS;
    for (const [i, { name }] of decoders.entries()) {
      onProgress(i, decoders.length);
      const left = end - Date.now();
      if (left <= 0) {
        unfinished.push(name);
        continue;
      }
      try {
        const made = await this.bench.run(node.text, name, { mustMatch: this.mustMatch, timeoutMs: Math.min(EACH_MS, left), signal });
        const best = (await this.weigh(name, made)).sort(byPromise)[0];
        if (best) all.push(best);
      } catch (error) {
        if (!(error instanceof BenchError) || error.fatal) throw error;
        unfinished.push(name);
      }
    }
    onProgress(decoders.length, decoders.length);
    // Two decoders can make the same text: ROT13 is one of Caesar's shifts, and of Affine's
    const seen = new Set<string>();
    return { all: all.sort(byPromise).filter((c) => !seen.has(c.made.text) && seen.add(c.made.text)), unfinished };
  }

  private inspect(node: SessionNode, from: number): string {
    const all = chars(node.text);
    const part = all.slice(from, from + INSPECT_CHARS);
    const counts = new Map<string, number>();
    for (const c of all) counts.set(c, (counts.get(c) ?? 0) + 1);
    const common = [...counts].sort((a, b) => b[1] - a[1]).slice(0, 10);
    const kinds = [/[A-Z]/, /[a-z]/, /[0-9]/, /\s/].map((r) => all.filter((c) => r.test(c)).length);
    return [
      `T${node.id}, ${this.describe(node, 0)}`,
      `${kinds[0]} capitals, ${kinds[1]} small letters, ${kinds[2]} digits, ${kinds[3]} spaces and line breaks, ${counts.size} different characters.`,
      `Commonest: ${common.map(([c, n]) => `${JSON.stringify(c)} ${n}`).join(", ")}.`,
      `Characters ${from} to ${from + part.length} of ${node.length}: ${JSON.stringify(part.join(""))}`,
    ].join("\n");
  }

  // --- The texts --------------------------------------------------------------------------------

  private async find(name: string): Promise<DecoderInfo> {
    const found = findDecoder(name, await this.bench.decoders());
    if (!found) throw new BenchError(`There is no decoder called ${quoted(name, 60)}. Their names are in the first message.`);
    return found;
  }

  private async weigh(decoder: string, made: readonly Made[]): Promise<Candidate[]> {
    const texts = made.filter((m) => m.text.trim());
    const verdicts = await Promise.all(texts.map((m) => this.bench.score(m.text.slice(0, SCORED_CHARS))));
    return texts.map((m, i) => ({
      made: m,
      decoder,
      of: texts.length,
      verdict: verdicts[i] ?? null,
      accepted: m.checker ? acceptedAs(m) : null,
      readable: readableShare(m.text),
    }));
  }

  private async learn(id: number, text: string, accepted: string | null): Promise<void> {
    this.facts.set(id, { verdict: await this.bench.score(text.slice(0, SCORED_CHARS)), accepted, readable: readableShare(text) });
  }

  /** Puts a text in the tree, unless it's there already, and returns its number. */
  private add(parent: number, { made, decoder, verdict, accepted, readable }: Candidate): number {
    const before = this.known.get(made.text);
    if (before !== undefined) return before;
    const all = chars(made.text);
    const node = this.tree.add(parent, { decoder, key: made.key, text: all.length > MAX_TEXT_CHARS ? all.slice(0, MAX_TEXT_CHARS).join("") : made.text, length: all.length });
    this.known.set(made.text, node.id);
    this.facts.set(node.id, { verdict, accepted, readable });
    return node.id;
  }

  private note(id: number, how: string, made: number[]): void {
    const tries = this.tries.get(id) ?? [];
    this.tries.set(id, tries);
    const same = tries.find((t) => t.how === how);
    if (same) same.made = [...new Set([...same.made, ...made])];
    else tries.push({ how, made });
  }

  // --- In words ---------------------------------------------------------------------------------

  /** `34 characters, language score 0.97 (English), accepted by Ciphey as English words: "hello there"` */
  private describe(node: SessionNode, max = PREVIEW): string {
    const f = this.facts.get(node.id);
    const parts = [`${node.length} ${node.length === 1 ? "character" : "characters"}`];
    if (f?.verdict) parts.push(`language score ${f.verdict.score.toFixed(2)}${f.verdict.isLanguage && f.verdict.language ? ` (${languageName(f.verdict.language)})` : ""}`);
    if (f && f.readable < 0.995) parts.push(`${Math.round(f.readable * 100)}% readable`);
    if (f?.accepted) parts.push(`accepted by Ciphey as ${f.accepted}`);
    return parts.join(", ") + (max ? `: ${quoted(node.text, max)}` : "");
  }

  private made(node: SessionNode): string {
    return node.decoder === null ? "the input" : `${decoderName(node.decoder)}${node.key ? `, key ${quoted(node.key, 60)}` : ""}`;
  }

  /** A text on one line. One that was there already is somewhere else in the tree. */
  private line(id: number, parent: number): string {
    const node = this.tree.get(id) as SessionNode;
    if (node.parent !== parent) return `T${id} again (${this.made(node)}${node.parent === null ? "" : ` from T${node.parent}`})`;
    return `T${id} by ${this.made(node)}: ${this.describe(node)}`;
  }

  /**
   * The whole search so far, as a tree: every text the model worked on with what it tried, the
   * way there, and the most promising of the texts it hasn't looked at yet.
   */
  map(): string {
    const nodes = this.tree.session.nodes;
    const shown = new Set<number>();
    for (const id of this.tries.keys()) for (const n of this.tree.pathTo(id)) shown.add(n.id);
    const promising = nodes.filter((n) => !shown.has(n.id)).map((n) => ({ id: n.id, f: this.facts.get(n.id) }));
    promising.sort((a, b) => Number(Boolean(b.f?.accepted)) - Number(Boolean(a.f?.accepted)) || (b.f?.verdict?.score ?? 0) - (a.f?.verdict?.score ?? 0));
    for (const { id } of promising.slice(0, Math.max(0, MAP_TEXTS - shown.size))) shown.add(id);

    const lines: string[] = [];
    const walk = (node: SessionNode, depth: number) => {
      const tries = this.tries.get(node.id) ?? [];
      const tried = tries.length ? ` Tried: ${tries.map((t) => (t.made.length ? t.how : `${t.how} (nothing)`)).join("; ")}.` : "";
      lines.push(`${"  ".repeat(depth)}T${node.id}${node.parent === null ? "" : ` by ${this.made(node)}`}: ${this.describe(node, 60)}${tried}`);
      for (const kid of this.tree.children(node.id)) if (shown.has(kid.id)) walk(kid, depth + 1);
    };
    walk(this.tree.get(0) as SessionNode, 0);
    const hidden = nodes.length - lines.length;
    if (hidden > 0) lines.push(`(${hidden} less likely texts aren't shown here)`);
    return lines.join("\n");
  }
}
