// Ciphey for the unit tests of the AI page: three decoders in place of the WebAssembly module.
import { BenchError, type RunOptions, type Workbench } from "../../src/ai/workbench";
import { type DecoderInfo, type Made, NOTHING_ACCEPTED } from "../../src/lib/protocol";

export const PLAIN = "hello there general kenobi";
export const shift = (text: string, by: number) => text.replace(/[a-z]/g, (c) => String.fromCharCode(((c.charCodeAt(0) - 97 + by + 26) % 26) + 97));
/** Base64 of ROT13 of PLAIN. */
export const INPUT = btoa(shift(PLAIN, 13));

export const made = (text: string, key: string | null = null, plain = false): Made => ({ text, key, checker: plain ? "english" : null, checkerName: plain ? "English Checker" : null, description: plain ? "Words" : null });
export const info = (name: string, aliases: string[] = [], keyFormat: string | null = null): DecoderInfo => ({ name, tags: [], description: "", link: "", aliases, keyFormat });

/** Three decoders, and a checker that knows one sentence. */
export class FakeBench implements Workbench {
  readonly runs: Array<{ text: string; decoder: string } & RunOptions> = [];
  list = [info("Base64", ["b64"]), info("caesar", ["rot13"], "A whole number."), info("Reverse")];
  slow = new Set<string>();
  decoders() {
    return Promise.resolve(this.list);
  }
  async run(text: string, decoder: string, options: RunOptions): Promise<Made[]> {
    this.runs.push({ text, decoder, ...options });
    options.signal.throwIfAborted();
    if (this.slow.has(decoder)) throw new BenchError("It took longer than 4 seconds and was stopped.", false, true);
    const { key, mustMatch } = options;
    if (decoder === "Reverse") return [made([...text].reverse().join(""))];
    if (decoder === "Base64") {
      if (key) throw new BenchError("The Base64 decoder doesn’t take a key.");
      if (!/^[A-Za-z0-9+/]+=*$/.test(text) || text.length % 4) return [];
      return [made(atob(text))];
    }
    const all = (key ? [Number(key)] : Array.from({ length: 25 }, (_, i) => i + 1)).map((k) => made(shift(text, k), String(k), mustMatch !== NOTHING_ACCEPTED && shift(text, k) === PLAIN));
    const accepted = all.find((m) => m.checker);
    return accepted ? [accepted] : all;
  }
  score(text: string) {
    const isLanguage = text === PLAIN;
    return Promise.resolve({ isLanguage, language: isLanguage ? "en" : null, score: isLanguage ? 0.97 : 0.02, isPassword: false });
  }
  stop() {}
}
