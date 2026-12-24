// A chat as a Markdown file, and as a link that has all of it.

import { fenced } from "../lib/details";
import { type Chat, newChat, parseChat, titleOf } from "./chats";
import type { Answer, CipheyTurn, ReaderTurn, Turn } from "./conversation";
import { wordsOf } from "./message";

/** Words on one line, with nothing in them that Markdown would read as its own. */
const plain = (text: string): string => text.trim().replace(/\s+/g, " ").replace(/[\\`*[\]<>&#|]|\b_|_\b/g, "\\$&");

function readerPart({ message, at, file }: ReaderTurn): string {
  if (!at) return plain(message);
  const words = wordsOf(message, at);
  return [words && plain(words), file && `File: ${plain(file)}`, fenced(message.slice(...at))].filter(Boolean).join("\n\n");
}

function answerPart({ plaintext, path, reading, accepted, sure }: Answer): string {
  const steps = path.map((s, i) => `${i + 1}. **${plain(s.title)}**: ${plain(s.how)}\n\n${fenced(s.text).replace(/^/gm, "   ")}`);
  return [
    `**${accepted ? "Plaintext" : "Probable plaintext"}:**`,
    fenced(plaintext),
    reading && `Read as: ${plain(reading)}`,
    `Checker: ${plain(accepted ?? "doesn’t recognise it")}. Confidence of the model: ${sure.toLowerCase()}.`,
    steps.length > 0 && `**How it was decoded:**\n\n${steps.join("\n\n")}`,
  ]
    .filter(Boolean)
    .join("\n\n");
}

const cipheyPart = ({ answer, said }: CipheyTurn): string => [answer && answerPart(answer), said.trim()].filter(Boolean).join("\n\n") || "(No answer.)";

export function toMarkdown(chat: Pick<Chat, "name" | "turns">, locale?: string): string {
  const when = (t: Turn) => (t.time ? ` (${new Date(t.time).toLocaleString(locale)})` : "");
  const parts = chat.turns.map((t) => (t.who === "reader" ? `## Message${when(t)}\n\n${readerPart(t)}` : `## Ciphey${t.model ? `, with ${plain(t.model)}` : ""}${when(t)}\n\n${cipheyPart(t)}`));
  return `${[`# ${plain(titleOf(chat))}`, ...parts, "From [Ciphey’s chat](https://bee-san.github.io/Ciphey/chat/)."].join("\n\n")}\n`;
}

/** `ciphey-decode-this.md` */
export const fileName = (chat: Pick<Chat, "name" | "turns">): string =>
  `ciphey-${
    titleOf(chat)
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .slice(0, 40)
      .replace(/^-|-$/g, "") || "chat"
  }.md`;

// --- A link ---------------------------------------------------------------------------------------

/** Longer links are cut by chat apps. */
export const MAX_LINK_CHARS = 16_000;
/** What a link may unpack to: one of a few characters can hold gigabytes. */
const MAX_UNPACKED = 2_000_000;

/** What a link needs of a chat: not the steps, nor the texts that led nowhere, nor the address of the sender's service. */
function slim(chat: Chat): Pick<Chat, "id" | "name" | "turns"> {
  const turns = chat.turns.map((t): Turn => {
    if (t.who === "reader") return t;
    const less = { ...t, rows: [], host: "", baseUrl: "" };
    if (!t.answer) return less;
    const { session } = t.answer;
    return { ...less, answer: { ...t.answer, session: { ...session, nodes: session.nodes.filter((n) => n.onPath) } } };
  });
  return { id: chat.id, name: chat.name, turns };
}

const through = (bytes: Uint8Array<ArrayBuffer>, stream: CompressionStream | DecompressionStream): ReadableStream<Uint8Array> => new Blob([bytes]).stream().pipeThrough(stream);

/** The fragment of a link that opens a copy of the chat, `chat=...`, or null if it would be too long. */
export async function toFragment(chat: Chat): Promise<string | null> {
  const bytes = new Uint8Array(await new Response(through(new TextEncoder().encode(JSON.stringify(slim(chat))), new CompressionStream("deflate-raw"))).arrayBuffer());
  if (bytes.length * 1.34 > MAX_LINK_CHARS) return null;
  const base64 = btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join(""));
  return `chat=${base64.replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "")}`;
}

/** The chat in a link's fragment, as a new one that isn't in the history, or null if there's none. */
export async function fromFragment(fragment: string): Promise<Chat | null> {
  const packed = /^#?chat=([\w-]+)$/.exec(fragment)?.[1];
  if (!packed) return null;
  try {
    const bytes = Uint8Array.from(atob(packed.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
    const reader = through(bytes, new DecompressionStream("deflate-raw")).getReader();
    const decoder = new TextDecoder();
    let json = "";
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      json += decoder.decode(value, { stream: true });
      if (json.length > MAX_UNPACKED) return null;
    }
    const chat = parseChat(JSON.parse(json + decoder.decode()));
    return chat && { ...newChat(true), linked: true, name: chat.name, turns: chat.turns };
  } catch {
    return null;
  }
}
