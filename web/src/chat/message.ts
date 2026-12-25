// What a message in the chat says: which part of it is the text to decode, and what the rest says
// about that text. It's done here, by rules, so that the reader sees at once what was taken for the
// text, and no request is paid for to find out. What the rules can't tell for sure, a checker
// decides (`sure`): a part that reads as language isn't something to decode.

export interface Reading {
  /** Where the text to decode is in the message, or null if there is none. */
  at: readonly [number, number] | null;
  /** Whether that's certain: it was marked, or has the look of a code. */
  sure: boolean;
}

/** The words people talk about a text with. They're told apart from the text by not being in it. */
const TALK = new Set(
  `a about above actually after again all alphabet also an and another answer any anybody anyone anything are as ask at attached away back be because been before begin beginning begins being below
  between bit both but by called can can't cannot challenge character characters check cipher ciphered ciphers ciphertext clue code coded codes come comes contain containing contains correct could crack cracked ctf data
  decipher decode decoded decoder decodes decoding decrypt decrypted dictionary did didn't different do does doesn't don't done each either else email encode encoded encoding encodings encrypt encrypted encryption end ending ends english
  every everything example exactly fairly file find first flag flags following follows for format found french friend from fruit game gave german get give given go good got guess had has have haven't he hello help her here hers hey hi hidden hint his
  how i i'd i'll i'm i've idea if in include includes inside instead into is isn't it it's its just key keyed keyword know language last layer layered layers least left length letter letters like likely line list little long look looks lot made
  make makes many match matches may maybe me mean means meant message might more most must my name named need needs new next no not note nothing now number numbers of off ok okay on once one only or original other our out over own page part password
  people perhaps phrase place plain plaintext please possibly prefix probably problem puzzle read reads really received reverse reversed right rot said same say says secret see seems sent sentence she shift shifted short should show shows
  similar simple so solve some somebody someone something sort spanish spell start starting starts step still string stuff such sure text than thank thanks that that's the their them then there there's these they thing things think this those
  though three through times to token told too translate tried try trying turn two type typed under unknown until up us use used uses using very want was wasn't way we web website well went were what what's when where whether which while who whose why will with
  without word words work works would write writes writing written wrong wrote yes yet you your
  ascii atbash autokey base bacon baconian base16 base32 base58 base64 base85 bifid binary braille brainfuck caesar cyberchef decimal github gzip hackthebox hash hex hexadecimal html javascript json jwt keyboard md5 morse octal picoctf playfair porta
  python railfence rot13 rot47 rsa sha1 sha256 substitution transposition tryhackme unicode url utf vigenere vigenère xor youtube zlib`.split(/\s+/),
);

interface Token {
  text: string;
  from: number;
  to: number;
}

const tokensOf = (message: string, from = 0, to = message.length): Token[] =>
  [...message.slice(from, to).matchAll(/\S+/g)].map((m) => ({ text: m[0], from: from + m.index, to: from + m.index + m[0].length }));

/** A word without the punctuation around it. */
const bare = (word: string): string => word.replace(/^[^\p{L}\p{N}]+|[^\p{L}\p{N}]+$/gu, "");

/** No word is longer. Rules that look at a whole word would take too long for a text without spaces. */
const MAX_WORD = 60;

/** Whether a word is one people talk about a text with. */
function isTalk({ text }: Token): boolean {
  if (text.length > MAX_WORD) return false;
  const word = bare(text).toLowerCase().replaceAll("’", "'");
  // A small number is a key or a count, and a dash between words is punctuation
  return word === "" ? /^[-–—&…]$/.test(text) : /^\d{1,3}$/.test(word) || word.split(/[-/]/).every((w) => TALK.has(w));
}

const share = (tokens: readonly Token[]): number => (tokens.length ? tokens.filter(isTalk).length / tokens.length : 0);

/** What says that the next word belongs to the talk, even if it looks odd: "it starts with HTCE". */
const CUE = /\b(?:(?:starts?|starting|begins?|beginning|ends?|ending) (?:with|in)|keys?|keyword|words?|contain(?:s|ing)?|includes?|like|format|password|prefix|shift(?: of)?|called|named)(?: is| are| be|:| =)*\s*["“'`]?$/i;
const isCued = (message: string, from: number): boolean => CUE.test(message.slice(Math.max(0, from - 60), from));

/** Whether a word can't be one of a language. */
function isCode({ text }: Token): boolean {
  if (/^https?:\/\//i.test(text) && !/%[0-9a-f]{2}/i.test(text)) return false;
  if (text.length > MAX_WORD) return true;
  const word = text.replace(/^["“'‘(]+|["”'’),.;:!?]+$/gu, "");
  return (
    /^[01]{8,}$/.test(word) ||
    /^[\w+/-]{3,}={1,2}$/.test(word) ||
    // A flag, coded or not, but not the way one is written: HTB{...}
    /\w\{[^{}]*[^{}.…\s][^{}]*\}?/.test(word) ||
    /^[A-Z2-7]{16,}$/.test(word) ||
    word.length >= 20 ||
    (word.length >= 8 && ((/\d/.test(word) && /\p{L}/u.test(word)) || /\p{Ll}\p{Lu}.*\p{Ll}\p{Lu}|\p{Lu}{2}\p{Ll}/u.test(word) || /%[0-9a-f]{2}|&#|\\[xu]/i.test(word)))
  );
}

/** Numbers, hex digits, or dots and dashes: a code if there are several in a row. */
const isPiece = ({ text }: Token): boolean => /^(?:0x|\\x)?[0-9a-f]{2,4}[,;]?$/i.test(text) || /^\d+[,;]?$/.test(text) || /^[.\-·−–_/|]+$/.test(text) || /^\p{Extended_Pictographic}+$/u.test(text);
const MIN_PIECES = 3;

/** The runs of coded words, with nothing said between them. */
function codedRuns(message: string, tokens: readonly Token[]): Token[][] {
  const code = tokens.map((t) => isCode(t) && !isTalk(t) && !isCued(message, t.from));
  for (let i = 0; i < tokens.length; ) {
    let end = i;
    while (end < tokens.length && isPiece(tokens[end] as Token)) end++;
    if (end - i >= MIN_PIECES) code.fill(true, i, end);
    i = Math.max(end, i + 1);
  }
  const runs: Token[][] = [];
  let run: Token[] = [];
  let loose: Token[] = [];
  tokens.forEach((t, i) => {
    if (code[i]) {
      run.push(...loose, t);
      loose = [];
    } else if (isTalk(t)) {
      if (run.length) runs.push(run);
      run = [];
      loose = [];
    } else if (run.length) loose.push(t);
  });
  if (run.length) runs.push(run);
  return runs;
}

const span = (tokens: readonly Token[]): [number, number] => [(tokens[0] as Token).from, (tokens.at(-1) as Token).to];
const longest = (spans: ReadonlyArray<readonly [number, number]>): readonly [number, number] | undefined => [...spans].sort((a, b) => b[1] - b[0] - (a[1] - a[0]))[0];

/** Leaves out the quotation marks around a part of the message, and a full stop or comma after it. */
function unwrapped(message: string, [from, to]: readonly [number, number]): readonly [number, number] {
  let start = from;
  let end = to;
  while (start < end && `"“'‘(`.includes(message[start] as string)) start++;
  while (start < end && `"”'’),.;:!?`.includes(message[end - 1] as string)) end--;
  return start < end ? [start, end] : [from, to];
}

/** Characters a new text has at least, after the first one: a shorter code is a key, or a part of the answer. */
const MIN_NEXT = 12;
/** Says that what comes after the colon is to be decoded. */
const ORDER = /\b(?:decode|decrypt|decipher|crack|solve|translate|read|try|now|next|instead|another|new|text|message|ciphertext|string)\b/i;
const ABOUT = /\b(?:key|keyword|hint|clue|password|words?|format|shift|prefix|answer|starts?|begins?|ends?|contains?)\b[^:]*$/i;

/** Finds the text to decode in a message. `again` if there is one already, so that this message is more likely about it. */
export function readMessage(message: string, again = false): Reading {
  const none: Reading = { at: null, sure: true };
  const tokens = tokensOf(message);
  if (!tokens.length) return none;

  // It was marked
  const fence = /```(?:[\w-]*\n)?([\s\S]*?)\n?```/.exec(message);
  if (fence?.[1]?.trim()) return { at: at(fence), sure: true };
  const ticks = [...message.matchAll(/`([^`\n]+)`/g)].filter((m) => !isCued(message, m.index) && (m[1] as string).length >= (again ? MIN_NEXT : 3) && share(tokensOf(m[1] as string)) < 1);
  const marked = longest(ticks.map(at));
  if (marked) return { at: marked, sure: true };

  // Nothing is said about it
  if (!tokens.some(isTalk) && !tokens.some((t) => isCued(message, t.from))) {
    const sure = codedRuns(message, tokens).length > 0;
    const whole = span(tokens);
    if (!again || whole[1] - whole[0] >= MIN_NEXT) return { at: whole, sure };
    return none;
  }

  // "Decode this: ..."
  const runs = codedRuns(message, tokens).map((run) => unwrapped(message, span(run)));
  const colon = /^([^\n:]{1,160}):\s+(?=\S)/.exec(message);
  if (colon) {
    const [, lead = ""] = colon;
    const rest = tokensOf(message, colon[0].length);
    const ordered = ORDER.test(lead) && !ABOUT.test(lead);
    if (share(tokensOf(lead)) >= 0.6 && (again ? ordered : !ABOUT.test(lead)) && (share(rest) < 0.34 || (ordered && !runs.length))) return { at: span(rest), sure: ordered || runs.length > 0 };
  }

  const coded = longest(runs);
  if (coded && (!again || coded[1] - coded[0] >= MIN_NEXT)) return { at: coded, sure: true };

  // Lines of its own
  const lines = [...message.matchAll(/[^\n]+/g)].map((m) => tokensOf(message, m.index, m.index + m[0].length)).filter((line) => line.length);
  const blocks: Token[][] = [];
  let open = false;
  for (const line of lines) {
    const talk = share(line) >= 0.6;
    if (!talk && open) blocks.at(-1)?.push(...line);
    else if (!talk) blocks.push([...line]);
    open = !talk;
  }
  const block = lines.length > 1 ? longest(blocks.map(span)) : undefined;
  if (block && blocks.flat().length < tokens.length) return { at: block, sure: false };

  const quoted = longest([...message.matchAll(/["“]([^"“”\n]{8,})["”]/g)].filter((m) => !isCued(message, m.index)).map(at));
  if (quoted && (!again || quoted[1] - quoted[0] >= MIN_NEXT)) return { at: quoted, sure: false };
  if (again) return none;

  // "What is wkh txlfn eurzq ira?"
  const lead = tokens.findIndex((t) => !isTalk(t));
  if (lead < 0) return none;
  const last = tokens.findLastIndex((t) => !isTalk(t));
  const rest = tokens.slice(lead >= 2 ? lead : 0, tokens.length - 1 - last >= 3 ? last + 1 : undefined);
  return share(rest) < 0.5 && !isCued(message, (rest[0] as Token).from) ? { at: unwrapped(message, span(rest)), sure: false } : none;
}

/** Where the first group of a match is. */
function at(m: RegExpExecArray | RegExpMatchArray): [number, number] {
  const inside = m[1] as string;
  const from = (m.index as number) + m[0].indexOf(inside);
  return [from, from + inside.length];
}

/** Characters kept of what is said about a text, as in the AI page's field for a hint. */
const MAX_WORDS_CHARS = 1000;

/** What a message says besides its text, on one line. */
export function wordsOf(message: string, part: Reading["at"]): string {
  const rest = part ? `${message.slice(0, part[0])} ${message.slice(part[1])}` : message;
  return rest
    .replace(/\s+/g, " ")
    .replace(/```(?:[\w-]*)|` `|“ ”|" "/g, " ")
    .replace(/ +/g, " ")
    .slice(0, MAX_WORDS_CHARS)
    .replace(/^[\s:,.;–—-]+|[\s:–—-]+$/g, "");
}

const escaped = (text: string): string => text.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&");
const QUOTED = `["“'‘\`]([^"”'’\`]{2,80})["”'’\`]`;
const WORD = "([^\\s\"“”'‘’`]{3,80})";

/**
 * The pattern the plaintext has to match, if a message names a part of it: "it starts with HTCE",
 * "the format is HTB{...}", "it contains the word bridge". Only what is written out counts: "it's
 * a flag" would fit every shift of a Caesar cipher. A capital or not makes no difference.
 */
export function cribIn(words: string): string | null {
  const flag = /(?:^|[\s"“'‘`(])([A-Za-z0-9_]{2,20})\{(?:[.…*x\s]*\})?(?=$|[\s"”'’`),.;!?])/.exec(words);
  if (flag) return `(?i)${escaped(`${flag[1]}{`)}`;
  const named = (before: string): string | null => {
    const quoted = new RegExp(`${before}\\s+(?:the\\s+)?(?:words?|letters?|characters?|text)?\\s*${QUOTED}`, "i").exec(words);
    if (quoted) return quoted[1] as string;
    const plain = new RegExp(`${before}\\s+(the\\s+(?:words?|letters?|characters?)\\s+)?${WORD}`, "i").exec(words);
    const word = plain?.[2]?.replace(/[),.;:!?]+$/, "") ?? "";
    // "It starts with a letter" doesn't name one, but "it starts with THE" does
    return word.length >= 3 && (plain?.[1] || /^[^a-z]*[A-Z][^a-z]*$/.test(word) || !isTalk({ text: word, from: 0, to: 0 })) ? word : null;
  };
  const start = named("\\b(?:starts?|starting|begins?|beginning)\\s+with");
  if (start) return `(?i)^${escaped(start)}`;
  const end = named("\\b(?:ends?|ending)\\s+(?:with|in)");
  if (end) return `(?i)${escaped(end)}$`;
  const part = named("\\b(?:contain(?:s|ing)?|includes?|has|mentions?)");
  // Without quotation marks or "the word", it says what it's about: "it contains coordinates"
  return part && /["“'‘`]|\bthe\s+(?:words?|letters?|characters?)\s/i.test(words) ? `(?i)${escaped(part)}` : null;
}
