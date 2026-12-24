// What can be asked with a word: the commands of the box (typed after a slash), and what is
// offered after an answer.

import type { CipheyTurn } from "./conversation";

export interface Command {
  name: string;
  /** What it's for, in the list. */
  about: string;
  /** What it puts in the box. One that ends in a space waits for more. */
  message: string;
}

const HARDER = "Try harder: run every decoder on each text that looks promising, and guess likely keys.";
const EXPLAIN = "Explain each step: what the decoder does, and what in the text gave it away.";

export const COMMANDS: readonly Command[] = [
  { name: "decode", about: "Decode a text", message: "Decode this: " },
  { name: "identify", about: "Name the encoding or cipher, without decoding it all", message: "Which encoding or cipher is this, and what gives it away? " },
  { name: "explain", about: "Explain the steps of the last answer", message: EXPLAIN },
  { name: "harder", about: "Look again, more thoroughly", message: HARDER },
  { name: "key", about: "Give the key", message: "The key is " },
  { name: "contains", about: "Give a word of the plaintext", message: "The plaintext contains the word " },
];

/** The commands that what is in the box could be the start of. None once there is more than one word. */
export function commandsFor(typed: string): Command[] {
  const word = /^\/([a-z]*)$/i.exec(typed)?.[1]?.toLowerCase();
  return word === undefined ? [] : COMMANDS.filter((c) => c.name.startsWith(word));
}

/** A message that begins with a command, in words: `/decode aGk=` is `Decode this: aGk=`. */
export function expanded(message: string): string {
  const [, name, rest = ""] = /^\/([a-z]+)(?:\s+([^]*))?$/i.exec(message.trim()) ?? [];
  const command = name && COMMANDS.find((c) => c.name === name.toLowerCase());
  if (!command) return message;
  return `${command.message}${command.message.endsWith(" ") || !rest ? "" : " "}${rest}`.trim();
}

export interface FollowUp {
  label: string;
  message: string;
}

/** What could be asked next. */
export function followUps({ answer, text, end, rows }: Pick<CipheyTurn, "answer" | "text" | "end" | "rows">): FollowUp[] {
  if (end?.kind !== "said" || end.cut) return [];
  const same = (label: string): FollowUp => ({ label, message: label });
  const other = (label: string): FollowUp => ({ label, message: "That’s not it. Look for another plaintext." });
  if (answer) return [...(answer.path.length ? [{ label: "Explain the steps", message: EXPLAIN }] : []), other("That’s not it, look again")];
  // It was a question about what was found before
  if (text !== null && !rows.length) return [same("How sure is that?"), other("Look for another plaintext")];
  if (text !== null) return [{ label: "Try harder", message: HARDER }, same("What if it’s a Caesar cipher?"), same("Which cipher does it look like?")];
  return [same("What can Ciphey decode?"), same("How can a Caesar cipher be told from Vigenère?")];
}
