// What the answer has to have in it, a crib. The row under the home page's box takes plain text, or
// a regular expression with its box ticked. Everything behind the row (a search's options, the
// history, share links) has one regular expression in Rust's syntax, which is what Ciphey takes.

export interface Crib {
  text: string;
  isRegex: boolean;
}

export const NO_CRIB: Readonly<Crib> = { text: "", isRegex: false };

/** The longest regular expression a search takes here. The previews' server passes on no longer one either. */
export const MAX_CRIB_CHARS = 1000;

/** What starts the regular expression of plain text: it's found in capitals and in small letters. */
const ANY_CASE = "(?i)";

/** The regular expression for `crib`, or "" if there is none. */
export function toRegex({ text, isRegex }: Crib): string {
  // (a phone's keyboard puts a space after a word it completes)
  const plain = text.trim();
  if (isRegex) return plain && text;
  return plain && ANY_CASE + plain.replace(/[\\.+*?()|[\]{}^$]/g, "\\$&");
}

/** `regex` as the row has it: as plain text if it's what toRegex() makes of one. */
export function fromRegex(regex: string): Crib {
  if (regex.startsWith(ANY_CASE)) {
    const crib = { text: regex.slice(ANY_CASE.length).replace(/\\([^\w\s])/g, "$1"), isRegex: false };
    if (toRegex(crib) === regex) return crib;
  }
  return { text: regex, isRegex: regex !== "" };
}
