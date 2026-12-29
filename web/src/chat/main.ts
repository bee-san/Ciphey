// The chat: the reader says what a text is or asks about it, and a language model answers, with
// Ciphey's decoders to find out what the text says. The engine is src/ai/talk.ts.

import "../styles/main.css";
import "../styles/app.css";
import "../styles/ai.css";
import "../styles/chat.css";
import { Connection } from "../ai/connection";
import { RunProgress } from "../ai/progress";
import { AiSearch } from "../ai/search";
import { lastThoughts, markedPath, rowOf } from "../ai/step-row";
import { Steps } from "../ai/steps";
import { talk } from "../ai/talk";
import { serviceAt } from "../ai/services";
import { chatStatus, trouble } from "../ai/words";
import { CipheyBench } from "../ai/workbench";
import { identifies } from "../decode/keys";
import { inputLimit, memoryBudget } from "../decode/words";
import { preview } from "../lib/format";
import type { DecoderInfo } from "../lib/protocol";
import { loadSettings } from "../lib/settings";
import { announce, byId, copyText, drawIcons, h, icon, notify, saveFile } from "../shell/dom";
import { watchLanguages } from "../shell/languages";
import { menuButton } from "../shell/menu";
import { initPage } from "../shell/page";
import { type Chat, Chats, newChat, titleOf } from "./chats";
import { ChatsView } from "./chats-view";
import { expanded } from "./commands";
import { Composer, type Draft, withFile } from "./composer";
import { answerOf, beforeOf, type CipheyTurn, cribOf, type End, endOf, errorOf, knownOf, lastText, messageOf, othersOf, type ReaderTurn, type Turn } from "./conversation";
import { PROMPTS } from "./examples";
import { fileName, fromFragment, toFragment, toMarkdown } from "./export";
import { readMessage } from "./message";
import { ModelPicker } from "./model-picker";
import { type Actions, CipheyTurnView, ReaderTurnView, spokenAnswer } from "./turn-view";

initPage();
drawIcons();

/** The bottom of the window, with the box on it. */
const dock = byId("dock");
const list = byId("turns");
const bar = byId("bar");
const INPUT_LIMIT = inputLimit(memoryBudget(navigator as Navigator & { deviceMemory?: number }));
/** Here the box is at the bottom of the window from the start, in reach of a thumb (chat.css). */
const phone = window.matchMedia("(max-width: 640px)");
/** A finger brings up a keyboard that covers half of the answer. */
const touch = window.matchMedia("(pointer: coarse)");

const bench = new CipheyBench();
let decoders: readonly DecoderInfo[] = [];

/** Ciphey loads with the page, so that it's there when a message is sent. If it can't, a run says so. */
const load = (): Promise<void> =>
  bench.decoders().then(
    (all) => {
      decoders = all;
      performance.mark("ciphey-ready");
    },
    () => undefined,
  );
void load();

// --- The connection -----------------------------------------------------------------------------

const dialog = byId<HTMLDialogElement>("connection");
/** The turn whose error the dialog was opened from: it's tried again once that is put right. */
let mending: { turn: CipheyTurn; was: string } | null = null;

const connection = new Connection({
  open: () => {
    if (!dialog.open) dialog.showModal();
  },
  close: () => dialog.close(),
  changed: () => drawConnection(),
});
const picker = new ModelPicker(connection, () => toComposer());

function drawConnection(): void {
  picker.sync();
  byId("setup").hidden = connection.missing().length === 0;
}

byId("set-up").addEventListener("click", () => connection.ready());
byId("connection-done").addEventListener("click", () => {
  if (connection.ready()) dialog.close();
});
dialog.addEventListener("close", () => {
  drawConnection();
  const { turn, was } = mending ?? {};
  mending = null;
  if (!turn || turn !== chat.turns.at(-1) || connection.missing().length || was === JSON.stringify(connection.settings)) return;
  actions.again(turn);
});

// --- The chat on the page -----------------------------------------------------------------------

const chats = new Chats();
/** Chats aren't kept if the home page's settings say that nothing is. */
const keepsHistory = (): boolean => loadSettings().keepHistory;
let chat: Chat = newChat(!keepsHistory());
const views = new Map<string, CipheyTurnView | ReaderTurnView>();

/** What a run knows that isn't kept after a reload: with it, a run goes on from where it ended. */
interface Work {
  steps: Steps;
  progress: RunProgress;
}
const works = new Map<string, Work>();

/** The run that is going on. */
let running: { turn: CipheyTurn; stop: AbortController; work: Work | null } | null = null;

const actions: Actions = {
  again: (turn) => {
    if (running) return;
    turn.end = null;
    void run(turn);
  },
  regenerate: (turn) => {
    const at = chat.turns.indexOf(turn);
    if (running || at < 0) return;
    const before = chat.turns;
    works.delete(turn.id);
    const next = freshTurn(turn.text);
    showTurns([...before.slice(0, at), next]);
    offerUndo("The answer is being replaced.", before);
    void run(next);
  },
  connect: (turn) => {
    const error = turn.end?.kind === "error" ? errorOf(turn.end.error) : null;
    const field = error && error.kind !== "settings" ? trouble(error, turn.host, undefined).field : null;
    mending = { turn, was: JSON.stringify(connection.settings) };
    // Without a field of its own, each one that is missing says so
    if (field) connection.goTo(field);
    else if (connection.ready()) connection.goTo("model");
  },
  tryNow: () => {
    if (!running?.work?.progress.tryNow()) return;
    byId("stop").focus();
    drawStatus();
  },
  resend: (turn, message) => {
    const at = chat.turns.indexOf(turn);
    if (at < 0) return;
    const before = chat.turns;
    const draft: Draft = turn.file && turn.at ? withFile(message, { name: turn.file, text: turn.message.slice(...turn.at) }) : { message, at: null, file: null };
    halt();
    showTurns(before.slice(0, at));
    if (before.length > at + 2) offerUndo("The messages after it were removed.", before);
    void ask(draft);
  },
  remove: (turn) => {
    const at = chat.turns.indexOf(turn);
    if (at < 0) return;
    halt();
    const before = chat.turns;
    const answered = before[at + 1]?.who === "ciphey";
    showTurns(before.filter((_, i) => i !== at && !(answered && i === at + 1)));
    keep();
    byId("composer").querySelector("textarea")?.focus({ preventScroll: true });
    offerUndo("The message and its answer were deleted.", before);
  },
  ask: (message) => void ask({ message, at: null, file: null }),
};

/** Offers to go back to what the chat was. */
function offerUndo(message: string, before: Turn[]): void {
  const { id } = chat;
  notify(message, () => {
    if (chat.id !== id) return;
    halt();
    showTurns(before);
    keep();
    toComposer();
  });
}

const freshTurn = (text: string | null): CipheyTurn => ({
  who: "ciphey",
  id: crypto.randomUUID(),
  time: Date.now(),
  text,
  crib: "",
  rows: [],
  asked: 0,
  model: "",
  host: "",
  baseUrl: "",
  answer: null,
  others: [],
  said: "",
  end: null,
});

/** Keeps the chat, if there is something in it. */
function keep(): void {
  if (chat.turns.length) {
    if (!chats.put(chat) && !full) notify("This browser has no room to keep the chat. Export it, or delete older ones.");
    full = !chat.temporary && !chats.find(chat.id);
  } else {
    if (chats.find(chat.id)) chats.remove(chat.id);
    chats.leave();
  }
  sidebar.mark(chat.id);
}
/** That there's no room was said. */
let full = false;

/** Stops the run that is going on, without waiting for it to say so. */
function halt(): void {
  if (!running) return;
  const { turn, stop, work } = running;
  running = null;
  stop.abort();
  turn.end = { kind: "stopped" };
  work?.steps.drop();
}

function show(turn: Turn): void {
  const view = turn.who === "reader" ? new ReaderTurnView(turn, actions) : new CipheyTurnView(turn, actions);
  views.set(turn.id, view);
  list.append(view.el);
}

/** Puts turns on the page in place of the ones there. The ones that stay aren't touched. */
function showTurns(turns: Turn[]): void {
  const was = chat.turns;
  let same = 0;
  while (same < turns.length && turns[same] === was[same] && views.has((turns[same] as Turn).id)) same++;
  for (const turn of was.slice(same)) {
    views.get(turn.id)?.el.remove();
    views.delete(turn.id);
  }
  chat.turns = turns;
  for (const turn of turns.slice(same)) show(turn);
  draw();
}

/** Opens a chat, or a new one. */
function open(next: Chat): void {
  // What was written so far stays in the one that is left
  if (running) {
    halt();
    keep();
  }
  works.clear();
  views.clear();
  list.replaceChildren();
  full = false;
  const { turns } = next;
  chat = next;
  chat.turns = [];
  showTurns(turns);
  sidebar.mark(chat.id);
  if (turns.length) toEnd();
  else window.scrollTo(0, 0);
}

function draw(): void {
  const { turns, temporary, linked } = chat;
  const started = turns.length > 0;
  document.body.classList.toggle("chat--new", !started);
  byId("intro").hidden = byId("examples").hidden = byId("footer").hidden = started;
  byId("chat-title").hidden = !started;
  byId("chat-title").textContent = started ? titleOf(chat) : "Chat";
  document.title = started ? `${titleOf(chat)} — Ciphey` : "Chat — Ciphey";
  byId("send").hidden = running !== null;
  byId("stop").hidden = running === null;
  composer.box.placeholder = started ? "Reply, or paste a new text" : "Paste a text to decode";
  // A chat is made temporary before it begins
  byId("temporary").hidden = started || temporary;
  byId("strip").hidden = !temporary && !linked;
  byId("save-chat").hidden = !temporary || !keepsHistory();
  const gone = keepsHistory()
    ? "This chat is temporary: it isn’t in the history, and it’s gone when this tab is closed."
    : "This chat is gone when this tab is closed, since the history is off in the home page’s settings.";
  // It looks like Ciphey's own words, and can say anything
  const from = "This chat came from a link. Whoever made the link could write anything in it, the answers included.";
  byId("strip-text").textContent = [linked && from, temporary && gone].filter(Boolean).join(" ");
  const last = turns.at(-1);
  for (const turn of turns) {
    const view = views.get(turn.id);
    if (view instanceof CipheyTurnView) view.draw(turn === last);
  }
  arrange();
  drawLatest();
}

/**
 * Puts what belongs to a new chat around the box: under it, or over it on a phone, where the box is
 * at the bottom. The elements move, not only their places, so that the Tab key goes the way the eye does.
 */
function arrange(): void {
  const over = phone.matches && chat.turns.length === 0;
  const setup = byId("setup");
  // Moving what has the focus would lose it
  if (over === (setup.parentElement !== dock)) return;
  if (over) dock.before(setup, byId("examples"), byId("footer"));
  else {
    byId("offline").before(setup);
    dock.after(byId("examples"), byId("footer"));
  }
}
phone.addEventListener("change", arrange);

const viewOf = (turn: CipheyTurn): CipheyTurnView | null => {
  const view = views.get(turn.id);
  return view instanceof CipheyTurnView ? view : null;
};

/** The end of the conversation is on the page: then the page scrolls along with a run. */
const endInView = (): boolean => list.getBoundingClientRect().bottom <= dock.getBoundingClientRect().top + 24;

/** Pixels under the bar that an answer's start is given. */
const GAP = 12;

/** Scrolls to the end of the conversation, but by `most` pixels at most; back up, if that is less than none. */
function toEnd(behavior: ScrollBehavior = "auto", most = Infinity): void {
  const below = list.getBoundingClientRect().bottom - dock.getBoundingClientRect().top;
  const top = most < 0 ? most : Math.max(0, Math.min(below, most));
  if (top) window.scrollBy({ top, behavior });
  drawLatest();
}

/**
 * Changes the page, and keeps the end of the conversation in view if it was. An answer longer than
 * the window stops at its start, where the reader is, and Jump to Latest leads on from there.
 */
function follow(change: () => void): void {
  const follows = endInView();
  const last = chat.turns.at(-1);
  const view = last?.who === "ciphey" ? viewOf(last) : null;
  const top = (el: HTMLElement) => el.getBoundingClientRect().top;
  const under = bar.getBoundingClientRect().bottom + GAP;
  const begun = view?.start() ?? null;
  // The reader went on to its end
  const passed = begun !== null && top(begun) < under - 1;
  const read = begun ?? view?.el;
  const was = read ? top(read) : 0;
  change();
  if (!follows) {
    // What is being read stays where it is when the steps over it close
    if (read?.isConnected) window.scrollBy(0, top(read) - was);
    return drawLatest();
  }
  const start = view?.start();
  toEnd("auto", start && !passed ? top(start) - under : Infinity);
}

function drawLatest(): void {
  byId("latest").hidden = chat.turns.length === 0 || endInView();
}

/** Where the next message is written, except on a touch screen, whose keyboard would cover the answer. */
function toComposer(): void {
  if (!touch.matches) composer.box.focus({ preventScroll: true });
}

// --- A message ----------------------------------------------------------------------------------

function send(): void {
  if (running) {
    announce("Ciphey is still answering. Escape stops it.");
    return;
  }
  const draft = composer.take();
  if (!draft) return;
  composer.clear();
  void ask(draft.file ? draft : { ...draft, message: expanded(draft.message) });
}

/** Adds a message to the chat, and answers it. */
async function ask({ message, at, file }: Draft): Promise<void> {
  if (running) return;
  const before = lastText(chat.turns);
  const read = at ? { at, sure: true } : readMessage(message, before !== null);
  const reader: ReaderTurn = { who: "reader", id: crypto.randomUUID(), time: Date.now(), message, at: read.at, file };
  const turn = freshTurn(before);
  chat.time = reader.time;
  showTurns([...chat.turns, reader, turn]);
  const stop = new AbortController();
  const mine = { turn, stop, work: null };
  running = mine;
  draw();
  if (touch.matches) composer.box.blur();
  else toComposer();
  toEnd();
  keep();
  // What reads as language isn't a text to decode, but more about one
  if (read.at && !read.sure && (await bench.score(message.slice(...read.at)))?.isLanguage) {
    reader.at = null;
    (views.get(reader.id) as ReaderTurnView | undefined)?.draw();
  }
  // The chat was left meanwhile
  if (running !== mine) return;
  running = null;
  if (reader.at) turn.text = message.slice(...reader.at);
  if (stop.signal.aborted) finish(turn, { kind: "stopped" });
  else await run(turn);
}

/** Finds a text the model copied in the message, whatever it did to the spaces. */
function partOf(message: string, text: string): [number, number] | null {
  const at = message.indexOf(text);
  if (at >= 0) return [at, at + text.length];
  const words = text.split(/\s+/).map((w) => w.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&"));
  const found = new RegExp(words.join("\\s+")).exec(message);
  return found && [found.index, found.index + found[0].length];
}

/** Answers a message: from the start, or on from where the turn's last run ended. */
async function run(turn: CipheyTurn): Promise<void> {
  const at = chat.turns.indexOf(turn);
  const reader = chat.turns[at - 1];
  if (running || reader?.who !== "reader") return;
  const { settings, host } = connection;
  Object.assign(turn, { host, model: settings.model, baseUrl: settings.baseUrl });
  const missing = connection.missing();
  if (missing.length) {
    finish(turn, { kind: "error", error: { kind: "settings", message: ["A language model answers, at a service of choice or on this device.", ...missing].join(" "), detail: null } });
    return;
  }
  if (!decoders.length) void load();
  turn.crib = cribOf(chat.turns.slice(0, at));
  const stepsOn = (text: string) => new Steps(new AiSearch(text, bench, Date.now(), turn.crib), () => decoders);
  let work = works.get(turn.id);
  if (!work) {
    const steps = stepsOn(turn.text ?? "");
    work = { steps, progress: new RunProgress(steps, chatStatus) };
    works.set(turn.id, work);
  }
  const mine = { turn, stop: new AbortController(), work };
  running = mine;
  const { progress } = work;
  progress.begin({ of: settings.maxSteps, model: settings.model, host, baseUrl: settings.baseUrl });
  draw();
  drawStatus();
  toEnd();
  announce("Ciphey is answering");

  const drawRows = () => {
    const { steps } = mine.work;
    const node = steps.search.tree.session.answers[0] ?? null;
    turn.rows = steps.list.map((step) => rowOf(steps, step, markedPath(steps, node, false), node));
  };
  /** What was written before it was stopped or cut stays, and what is written now goes after it. */
  const before = turn.said;
  const end = await talk({
    bench,
    search: turn.text === null ? null : work.steps.search,
    take: (text) => {
      const part = partOf(reader.message, text);
      if (!part || running !== mine) return null;
      reader.at = part;
      turn.text = reader.message.slice(...part);
      turn.crib = cribOf(chat.turns.slice(0, at));
      mine.work.steps = progress.steps = stepsOn(turn.text);
      (views.get(reader.id) as ReaderTurnView | undefined)?.draw();
      return mine.work.steps.search;
    },
    settings,
    signal: mine.stop.signal,
    before: beforeOf(chat.turns.slice(0, at - 1)),
    message: messageOf(reader),
    known: knownOf(chat.turns.slice(0, at)),
    said: before,
    onAnswer: (found) => {
      if (running !== mine) return;
      turn.answer = answerOf(found, mine.work.steps, decoders, turn.id);
      drawRows();
      announce(`${turn.answer.accepted ? "Plaintext found" : "Probable plaintext"}: ${preview(found.plaintext, 300)}`);
      follow(draw);
      keep();
    },
    onEvent: (event) => {
      if (running !== mine) return;
      const { changed, say } = progress.take(event);
      if (say) announce(say);
      if (event.type === "text") {
        turn.said += event.text;
        write();
        return;
      }
      // What was written on the way to a step was about that step
      if (event.type !== "thinking" && event.type !== "usage" && event.type !== "progress" && turn.said !== before) {
        turn.said = before;
        write();
      }
      if (changed === "all") {
        drawRows();
        follow(draw);
      }
      if (changed === "thoughts") think();
      else if (changed) drawStatus();
    },
  });
  // The chat was left meanwhile
  if (running !== mine) return;
  running = null;
  mine.work.steps.drop();
  turn.asked = progress.asked;
  drawRows();
  turn.others = turn.answer || turn.text === null ? [] : othersOf(mine.work.steps);
  if (end.kind === "error") {
    const { field, title } = trouble(end.error, host, undefined);
    if (field) connection.note(field, `${title}.`);
  }
  finish(turn, endOf(end));
}

/** The end of an answer: it's kept, and said. The focus stays where the next message is written. */
function finish(turn: CipheyTurn, end: End): void {
  turn.end = end;
  turn.time = chat.time = Date.now();
  const active = document.activeElement;
  // The button that had the focus is gone
  const lost = active === null || active === document.body || active === byId("stop") || !active.isConnected;
  follow(draw);
  keep();
  const view = viewOf(turn);
  if (!view) return;
  if (lost && touch.matches) view.el.focus({ preventScroll: true });
  else if (lost) toComposer();
  // An error is an alert, which a screen reader says by itself
  if (end.kind === "error") return;
  const says = { said: "", stopped: "Stopped.", out_of_steps: "Stopped at the limit of requests." }[end.kind];
  announce(preview([says, spokenAnswer(turn)].filter(Boolean).join(" "), 1500));
}

// --- The run's status ---------------------------------------------------------------------------

let clock = 0;
/** The sentence about where the run is, which counts the seconds. */
function drawStatus(): void {
  window.clearTimeout(clock);
  if (!running?.work) return;
  clock = window.setTimeout(drawStatus, 250);
  const { text, waits } = running.work.progress.look();
  viewOf(running.turn)?.say(running.stop.signal.aborted ? "Stopping…" : text, waits);
}

/** Does `act` at most once a frame. */
function framed(act: () => void): () => void {
  let frame = 0;
  return () => {
    frame ||= requestAnimationFrame(() => {
      frame = 0;
      act();
    });
  };
}
const think = framed(() => {
  const { turn, work } = running ?? {};
  if (turn && work && !turn.said) follow(() => viewOf(turn)?.think(lastThoughts(work.progress.thoughts)));
});
const write = framed(() => {
  const { turn } = running ?? {};
  if (turn) follow(() => viewOf(turn)?.write());
});

// --- The sidebar --------------------------------------------------------------------------------

/** A temporary chat that was left is nowhere else: the others are in the history. */
function offerBack(before: Chat): void {
  if (!before.temporary || !before.turns.length) return;
  notify("The temporary chat was cleared.", () => {
    open(before);
    keep();
    toComposer();
  });
}

function startNew(): void {
  const before = chat;
  open(newChat(!keepsHistory()));
  chats.leave();
  sidebar.drawer(false, false);
  composer.box.focus({ preventScroll: true });
  offerBack(before);
}

/** Changes something about a chat in the list, which can be the one on the page. */
function change(of: Chat, how: Partial<Pick<Chat, "name" | "pinned">>): void {
  const it = of.id === chat.id ? chat : of;
  Object.assign(it, how);
  chats.refresh();
  if (it === chat) keep();
  else {
    const at = chats.find(it.id);
    if (at) chats.change(Object.assign(at, how));
  }
  sidebar.draw();
  draw();
}

function removeChat(gone: Chat): void {
  const open_ = gone.id === chat.id;
  if (open_) halt();
  const undo = chats.remove(gone.id);
  const before = chat;
  if (open_) {
    open(newChat(!keepsHistory()));
    chats.leave();
  }
  sidebar.draw();
  byId("new").focus();
  notify("The chat was deleted.", () => {
    undo();
    if (open_ && !chat.turns.length) {
      open(before);
      keep();
    }
    sidebar.draw();
  });
}

const exportChat = (of: Chat) => saveFile(fileName(of), toMarkdown(of), "text/markdown");

const sidebar = new ChatsView(chats, {
  open: (next) => {
    if (next.id === chat.id) return;
    const before = chat;
    chats.refresh();
    open(chats.find(next.id) ?? next);
    keep();
    toComposer();
    offerBack(before);
  },
  rename: (of, name) => change(of, { name }),
  pin: (of) => change(of, { pinned: !of.pinned }),
  export: (of) => exportChat(of.id === chat.id ? chat : of),
  remove: removeChat,
});

byId("new").addEventListener("click", startNew);
function clearChats(): void {
  halt();
  const undo = chats.clear();
  const before = chat;
  if (!chat.temporary) {
    open(newChat(!keepsHistory()));
    chats.leave();
  }
  sidebar.draw();
  byId("new").focus();
  notify("All chats were deleted.", () => {
    undo();
    if (before !== chat && !chat.turns.length) open(before);
    sidebar.mark(chat.id);
  });
}

// --- The bar ------------------------------------------------------------------------------------

byId("temporary").addEventListener("click", () => {
  chat.temporary = true;
  draw();
  announce("This chat is temporary.");
  composer.box.focus({ preventScroll: true });
});
byId("save-chat").addEventListener("click", () => {
  chat.temporary = false;
  keep();
  draw();
  announce(chat.turns.length ? "The chat is in the history now." : "This chat will be in the history.");
  composer.box.focus({ preventScroll: true });
});

const mac = /Mac|iPhone|iPad/.test(navigator.userAgent);
const mod = mac ? "⌘" : "Ctrl+";
const shift = mac ? "⇧" : "Shift+";

menuButton(byId("more"), "More", () => [
  ...(chat.turns.length
    ? ([
        { label: "Share…", icon: "share", act: () => void share() },
        { label: "Export as Markdown", icon: "download", act: () => exportChat(chat) },
      ] as const)
    : []),
  { label: "Keyboard Shortcuts", icon: "keyboard", keys: `${mod}/`, act: () => shortcuts.showModal() },
  ...(chats.list.length ? [{ label: "Delete All Chats", icon: "trash", danger: true, act: clearChats } as const] : []),
]);

const shareDialog = byId<HTMLDialogElement>("share-dialog");
async function share(): Promise<void> {
  const fragment = await toFragment(chat);
  const url = new URL(location.href);
  url.search = "";
  url.hash = fragment ?? "";
  byId<HTMLInputElement>("share-url").value = url.href;
  byId("share-field").hidden = byId("share-warning").hidden = byId("share-copy").hidden = fragment === null;
  byId("share-long").hidden = byId("share-export").hidden = fragment !== null;
  shareDialog.showModal();
  byId(fragment === null ? "share-export" : "share-copy").focus();
}
byId("share-copy").addEventListener("click", async () => {
  const ok = await copyText(byId<HTMLInputElement>("share-url").value);
  if (!ok) return announce("Couldn’t copy the link. Select it, and copy it from there.");
  shareDialog.close();
  notify("The link was copied.");
});
byId("share-url").addEventListener("focus", () => byId<HTMLInputElement>("share-url").select());
byId("share-export").addEventListener("click", () => {
  exportChat(chat);
  shareDialog.close();
});
byId("share-close").addEventListener("click", () => shareDialog.close());

// --- The keyboard -------------------------------------------------------------------------------

const shortcuts = byId<HTMLDialogElement>("shortcuts");
byId("shortcuts-close").addEventListener("click", () => shortcuts.close());
byId("shortcuts-list").append(
  ...(
    [
      ["Send the message", "Enter"],
      ["New line", `${shift}Enter`],
      ["Stop the answer", "Esc"],
      ["Edit the last message, from an empty box", "↑"],
      ["Commands, from an empty box", "/"],
      ["New chat", `${mod}K`],
      ["Copy the last answer", `${mod}${shift}C`],
      ["Keyboard shortcuts", `${mod}/`],
    ] as const
  ).flatMap(([does, keys]) => [h("dt", {}, does), h("dd", {}, h("kbd", {}, keys))]),
);

function copyLast(): void {
  const last = chat.turns.findLast((t): t is CipheyTurn => t.who === "ciphey" && CipheyTurnView.copied(t) !== "");
  if (!last) return announce("There is no answer to copy yet.");
  void copyText(CipheyTurnView.copied(last)).then((ok) => notify(ok ? (last.answer ? "The plaintext was copied." : "The answer was copied.") : "Couldn’t copy to the clipboard."));
}

/** Something lies over the page, and has the keys. */
const covered = (): boolean => document.querySelector("dialog[open], :popover-open") !== null;

document.addEventListener("keydown", (e) => {
  if (e.defaultPrevented || e.isComposing || covered()) return;
  const command = (e.ctrlKey || e.metaKey) && !e.altKey;
  const key = e.key.toLowerCase();
  if (command && key === "k" && !e.shiftKey) startNew();
  else if (command && e.shiftKey && key === "c") copyLast();
  else if (command && key === "/") shortcuts.showModal();
  else if (identifies(e, false)) send();
  else if (e.key === "Escape") {
    // What is in front goes first
    if (composer.closeCommands()) announce("Commands closed");
    else if (sidebar.isOpen) sidebar.drawer(false);
    else if (running) stop();
    else return;
  } else {
    // Typing on the page is typing in the box
    const free = document.activeElement === document.body || document.activeElement === byId("main");
    if (free && !command && !e.altKey && e.key.length === 1 && e.key !== " ") composer.box.focus();
    return;
  }
  e.preventDefault();
});

function stop(): void {
  if (!running) return;
  running.stop.abort();
  drawStatus();
}
byId("stop").addEventListener("click", (e) => {
  // The second press of a double click on Send lands here
  if (e.detail < 2) stop();
});

// --- The box, and what is around it -------------------------------------------------------------

const composer = new Composer(INPUT_LIMIT, {
  send,
  editLast: () => {
    const last = chat.turns.findLast((t) => t.who === "reader");
    const view = last && views.get(last.id);
    if (view instanceof ReaderTurnView) view.edit();
  },
});

byId("latest").addEventListener("click", () => {
  toEnd(window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth");
  toComposer();
});
window.addEventListener("scroll", framed(drawLatest), { passive: true });
window.addEventListener("resize", framed(drawLatest));

byId("examples-list").append(
  ...PROMPTS.map((p) =>
    h(
      "button",
      {
        type: "button",
        class: "example",
        "data-example": p.id,
        onclick: () => {
          composer.set(p.message);
          composer.box.focus();
        },
      },
      h("span", { class: "example__name" }, p.label),
      h("span", { class: "example__text" }, p.preview ?? p.message),
    ),
  ),
);

/** A model on this device answers without a network. */
function drawOffline(): void {
  byId("offline").hidden = navigator.onLine || Boolean(serviceAt(connection.settings.baseUrl)?.local);
}
window.addEventListener("online", drawOffline);
window.addEventListener("offline", drawOffline);

// What gets the focus isn't under the box, and neither is a notification
new ResizeObserver(() => document.documentElement.style.setProperty("--dock", `${dock.offsetHeight}px`)).observe(dock);
// A run that is going on is kept as far as it got
window.addEventListener("pagehide", () => {
  if (running) keep();
});

// --- The first chat -----------------------------------------------------------------------------

drawConnection();
drawOffline();
watchLanguages(byId("composer"), toComposer);
byId("model-button").append(icon("expand"));
const left = chats.reopen();
if (left) open(left);
else open(chat);

/** A link that has a chat opens a copy of it, which isn't in the history. */
async function openLink(): Promise<void> {
  if (!location.hash.startsWith("#chat=")) return;
  const shared = await fromFragment(location.hash);
  history.replaceState(null, "", location.pathname + location.search);
  if (!shared) return notify("The link’s chat can’t be read. Part of the link may be missing.");
  open(shared);
  keep();
  announce(`Shared chat: ${titleOf(shared)}`);
}
void openLink();
window.addEventListener("hashchange", () => void openLink());
