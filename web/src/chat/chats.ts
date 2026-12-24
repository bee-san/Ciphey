// The chats in this browser: which there are, and keeping them. They're in localStorage, except
// for a temporary one, which only this tab has (sessionStorage).

import { preview } from "../lib/format";
import { forget, load, save } from "../lib/store";
import { parseTurns, type Turn, timeIn } from "./conversation";
import { wordsOf } from "./message";

export interface Chat {
  id: string;
  /** Its name, if the reader gave it one. */
  name: string | null;
  /** When something was last said in it (ms since 1970). */
  time: number;
  pinned: boolean;
  /** Not kept in the history. */
  temporary: boolean;
  /** Opened from a link: whoever made that wrote what is in it. */
  linked: boolean;
  turns: Turn[];
}

export const CHATS_KEY = "ciphey-chats";
/** This tab's: the temporary chat, and which one is open. */
export const TEMPORARY_KEY = "ciphey-chat";
export const OPEN_KEY = "ciphey-chat-open";

export const MAX_CHATS = 100;
/** Characters of them all, as JSON. localStorage holds about 5 million for the whole origin, and the home page's history may have 2 million. */
export const MAX_CHATS_CHARS = 1_500_000;

export const newChat = (temporary = false, id: string = crypto.randomUUID(), time = Date.now()): Chat => ({ id, name: null, time, pinned: false, temporary, linked: false, turns: [] });

const MAX_TITLE = 60;

/** A chat's name in the list: the reader's own, or the start of the first message. */
export function titleOf({ name, turns }: Pick<Chat, "name" | "turns">): string {
  if (name) return name;
  const first = turns.find((t) => t.who === "reader");
  if (!first) return "New Chat";
  // What is said about a file says more than what is in it
  const said = first.file ? wordsOf(first.message, first.at) || first.file : first.message;
  return preview(said.trim().replace(/\s+/g, " "), MAX_TITLE);
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** A chat in what storage held, or null if it isn't one. */
export function parseChat(v: unknown): Chat | null {
  if (!isRecord(v) || typeof v.id !== "string") return null;
  const turns = parseTurns(v.turns);
  if (!turns.length) return null;
  return { id: v.id, name: typeof v.name === "string" && v.name.trim() ? v.name.trim().slice(0, 200) : null, time: timeIn(v.time), pinned: v.pinned === true, temporary: v.temporary === true, linked: v.linked === true, turns };
}

const parseChats = (raw: unknown): Chat[] => (Array.isArray(raw) ? raw : []).flatMap((v) => parseChat(v) ?? []).map((c) => ({ ...c, temporary: false }));

/** The pinned ones, then the newest, as many as there's room for. `keep` is the open one's id, which always stays. */
export function capped(chats: readonly Chat[], keep: string | null, max = MAX_CHATS_CHARS): Chat[] {
  const rank = (c: Chat) => (c.id === keep ? 2 : Number(c.pinned));
  let size = 0;
  return [...chats]
    .sort((a, b) => rank(b) - rank(a) || b.time - a.time)
    .slice(0, MAX_CHATS)
    .filter((c, i) => (size += JSON.stringify(c).length) <= max || i === 0);
}

export class Chats {
  list: Chat[] = parseChats(load(CHATS_KEY));

  /** Reads the list again, which another tab may have changed. */
  refresh(): void {
    this.list = parseChats(load(CHATS_KEY));
  }

  find(id: string | null): Chat | undefined {
    return this.list.find((c) => c.id === id);
  }

  /** Keeps a chat as it is now. The others stay as they are in storage. Whether there was room for it. */
  put(chat: Chat): boolean {
    save(OPEN_KEY, chat.id, "sessionStorage");
    if (chat.temporary) return save(TEMPORARY_KEY, chat, "sessionStorage");
    forget(TEMPORARY_KEY, "sessionStorage");
    this.refresh();
    return this.write([chat, ...this.list.filter((c) => c.id !== chat.id)], chat.id);
  }

  /** Keeps a chat of the list after a change to it. */
  change(chat: Chat): void {
    this.write([chat, ...this.list.filter((c) => c.id !== chat.id)], null);
  }

  /** Removes a chat, and returns what puts it back. */
  remove(id: string): () => void {
    this.refresh();
    const gone = this.find(id);
    this.write(this.list.filter((c) => c.id !== id), null);
    return () => {
      if (!gone) return;
      this.refresh();
      if (!this.find(id)) this.write([gone, ...this.list], null);
    };
  }

  /** Removes them all, and returns what puts them back. */
  clear(): () => void {
    this.refresh();
    const gone = this.list;
    this.write([], null);
    return () => {
      this.refresh();
      this.write([...this.list, ...gone.filter((c) => !this.find(c.id))], null);
    };
  }

  /** The chat this tab had open, or null. */
  reopen(): Chat | null {
    const id = load(OPEN_KEY, "sessionStorage");
    const temporary = parseChat(load(TEMPORARY_KEY, "sessionStorage"));
    if (temporary && temporary.id === id) return { ...temporary, temporary: true };
    return (typeof id === "string" && this.find(id)) || null;
  }

  /** This tab shows a new chat now. */
  leave(): void {
    forget(OPEN_KEY, "sessionStorage");
    forget(TEMPORARY_KEY, "sessionStorage");
  }

  private write(chats: readonly Chat[], keep: string | null): boolean {
    let kept = capped(chats, keep);
    while (kept.length && !save(CHATS_KEY, kept)) kept = kept.slice(0, Math.floor(kept.length / 2));
    if (!kept.length) forget(CHATS_KEY);
    this.list = kept;
    return keep === null || kept.some((c) => c.id === keep);
  }
}

export interface Group {
  label: string;
  chats: Chat[];
}

/** The chats a search finds: the pinned ones, then the others by day, the newest first. */
export function grouped(chats: readonly Chat[], now: Date, find = ""): Group[] {
  const q = find.trim().toLowerCase();
  const daysAgo = (n: number) => new Date(now.getFullYear(), now.getMonth(), now.getDate() - n).getTime();
  const says = (t: Turn): string => (t.who === "reader" ? t.message : `${t.said} ${t.answer?.plaintext ?? ""}`);
  const labels: Array<[string, (c: Chat) => boolean]> = [
    ["Pinned", (c) => c.pinned],
    ["Today", (c) => c.time >= daysAgo(0)],
    ["Yesterday", (c) => c.time >= daysAgo(1)],
    ["Previous 7 Days", (c) => c.time >= daysAgo(7)],
    ["Earlier", () => true],
  ];
  const groups = labels.map(([label]): Group => ({ label, chats: [] }));
  for (const c of [...chats].sort((a, b) => b.time - a.time)) {
    if (q && ![titleOf(c), ...c.turns.map(says)].some((t) => t.toLowerCase().includes(q))) continue;
    groups[labels.findIndex(([, is]) => is(c))]?.chats.push(c);
  }
  return groups.filter((g) => g.chats.length);
}
