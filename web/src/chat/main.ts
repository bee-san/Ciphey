// The chat: the reader says what a text is, a language model steers Ciphey's decoders to what it
// says, and a reply is a hint for the next run. The engine is the AI page's (src/ai/).

import "../styles/main.css";
import "../styles/app.css";
import "../styles/ai.css";
import "../styles/chat.css";
import { Connection } from "../ai/connection";
import { RunProgress } from "../ai/progress";
import { decodeWithAi } from "../ai/run";
import { AiSearch } from "../ai/search";
import { lastThoughts, markedPath, rowOf } from "../ai/step-row";
import { Steps } from "../ai/steps";
import { ending, trouble } from "../ai/words";
import { CipheyBench } from "../ai/workbench";
import { identifies } from "../decode/keys";
import { checkInput, inputLimit, memoryBudget } from "../decode/words";
import { preview } from "../lib/format";
import type { DecoderInfo } from "../lib/protocol";
import { announce, byId, drawIcons, h, notify, setError } from "../shell/dom";
import { initPage } from "../shell/page";
import { type CipheyTurn, cribOf, type End, endOf, errorOf, hintOf, keep, lastText, loadTurns, type ReaderTurn, type Turn } from "./conversation";
import { PROMPTS } from "./examples";
import { readMessage } from "./message";
import { type Actions, CipheyTurnView, readerTurn } from "./turn-view";

initPage();
drawIcons();

const message = byId<HTMLTextAreaElement>("message");
const messageError = byId("message-error");
const composer = byId<HTMLFormElement>("composer");
/** The bottom of the window, with the box on it. */
const dock = byId("dock");
const list = byId("turns");
const INPUT_LIMIT = inputLimit(memoryBudget(navigator as Navigator & { deviceMemory?: number }));

const bench = new CipheyBench();
const connection = new Connection(false);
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

// --- The conversation ---------------------------------------------------------------------------

let turns: Turn[] = [];
const views = new Map<string, CipheyTurnView>();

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
  connect: (turn) => {
    const error = turn.end?.kind === "error" ? errorOf(turn.end.error) : null;
    const field = error && error.kind !== "settings" ? trouble(error, turn.host, undefined).field : null;
    // Without a field of its own, each one that is missing says so
    if (field) connection.goTo(field);
    else if (connection.ready()) connection.goTo("model");
  },
  tryNow: () => {
    if (!running?.work?.progress.tryNow()) return;
    byId("stop").focus();
    drawStatus();
  },
};

function add(turn: Turn): void {
  turns.push(turn);
  show(turn);
}

function show(turn: Turn): void {
  if (turn.who === "reader") {
    list.append(readerTurn(turn));
    return;
  }
  const view = new CipheyTurnView(turn, actions);
  views.set(turn.id, view);
  list.append(view.el);
}

/** Puts the whole conversation on the page. */
function showAll(all: Turn[]): void {
  turns = all;
  views.clear();
  list.replaceChildren();
  for (const turn of turns) show(turn);
  draw();
}

function draw(): void {
  const started = turns.length > 0;
  byId("intro").hidden = byId("examples").hidden = started;
  byId("new").hidden = byId("chat-title").hidden = !started;
  byId("send").hidden = running !== null;
  byId("stop").hidden = running === null;
  message.placeholder = started ? "Reply with a hint or a new text" : "Paste a text to decode";
  const last = turns.at(-1);
  for (const turn of turns) if (turn.who === "ciphey") views.get(turn.id)?.draw(turn === last);
}

/** The end of the conversation is on the page: then the page scrolls along with a run. */
const endInView = (): boolean => list.getBoundingClientRect().bottom <= dock.getBoundingClientRect().top + 1;

function toEnd(): void {
  const below = list.getBoundingClientRect().bottom - dock.getBoundingClientRect().top;
  if (below > 0) window.scrollBy(0, below);
}

/** Changes the page, and keeps the end of the conversation in view if it was. */
function follow(change: () => void): void {
  const follows = endInView();
  change();
  if (follows) toEnd();
}

// --- A message ----------------------------------------------------------------------------------

async function send(): Promise<void> {
  if (running) {
    announce("Ciphey is still at work. Escape stops it.");
    return;
  }
  const said = message.value;
  const problem = said.trim() ? checkInput(said, INPUT_LIMIT) : ({ ok: false, message: "Write a message first." } as const);
  setError(message, messageError, problem.ok ? null : problem.message);
  if (!problem.ok) {
    announce(problem.message);
    message.focus();
    return;
  }
  const before = lastText(turns);
  const { at, sure } = readMessage(said, before !== null);
  setMessage("");
  // (to see a box that is on the page already, a browser may scroll to the footer)
  message.focus({ preventScroll: true });
  const reader: ReaderTurn = { who: "reader", id: crypto.randomUUID(), message: said, at };
  const turn: CipheyTurn = { who: "ciphey", id: crypto.randomUUID(), text: before, crib: "", rows: [], asked: 0, host: "", baseUrl: "", end: null };
  add(reader);
  add(turn);
  const stop = new AbortController();
  const mine = { turn, stop, work: null };
  running = mine;
  draw();
  toEnd();
  // What reads as language isn't a text to decode, but more about one
  if (at && !sure && (await bench.score(said.slice(...at)))?.isLanguage) {
    reader.at = null;
    views.get(turn.id)?.el.previousElementSibling?.replaceWith(readerTurn(reader));
  }
  // The conversation was cleared meanwhile
  if (running !== mine) return;
  running = null;
  if (reader.at) turn.text = said.slice(...reader.at);
  turn.crib = cribOf(turns);
  if (stop.signal.aborted) finish(turn, { kind: "stopped" });
  else if (turn.text === null) finish(turn, { kind: "no_text" });
  else await run(turn);
}

/** Lets the AI steer: from the start, or on from where the turn's last run ended. */
async function run(turn: CipheyTurn): Promise<void> {
  const text = turn.text;
  if (running || text === null) return;
  const { settings, host } = connection;
  Object.assign(turn, { host, baseUrl: settings.baseUrl });
  const missing = connection.missing();
  if (missing.length) {
    finish(turn, { kind: "error", error: { kind: "settings", message: ["A language model does the decoding, at a service of choice or on this device.", ...missing].join(" "), detail: null } });
    return;
  }
  connection.close();
  if (!decoders.length) void load();
  let work = works.get(turn.id);
  if (!work) {
    const steps = new Steps(new AiSearch(text, bench, Date.now(), turn.crib), () => decoders);
    work = { steps, progress: new RunProgress(steps) };
    works.set(turn.id, work);
  }
  const { steps, progress } = work;
  const stop = new AbortController();
  const mine = { turn, stop, work };
  running = mine;
  progress.begin({ of: settings.maxSteps, model: settings.model, host, baseUrl: settings.baseUrl });
  draw();
  drawStatus();
  toEnd();
  announce("Started");
  const rows = () => {
    turn.rows = steps.list.map((step) => rowOf(steps, step, markedPath(steps, null, false), null));
  };
  const outcome = await decodeWithAi({
    search: steps.search,
    settings,
    signal: stop.signal,
    hint: hintOf(turns.slice(0, turns.indexOf(turn))),
    onEvent: (event) => {
      const { changed, say } = progress.take(event);
      if (running !== mine) return;
      if (say) announce(say);
      if (changed === "all") {
        rows();
        keep(turns);
        follow(draw);
      }
      if (changed === "thoughts") think();
      else if (changed) drawStatus();
    },
  });
  // The conversation was cleared meanwhile
  if (running !== mine) return;
  running = null;
  steps.drop();
  turn.asked = progress.asked;
  const node = outcome.kind === "plaintext" ? outcome.node : null;
  const path = markedPath(steps, node, outcome.kind === "gave_up");
  turn.rows = steps.list.map((step) => rowOf(steps, step, path, node));
  if (outcome.kind === "error") {
    const { field, title } = trouble(outcome.error, host, undefined);
    if (field) connection.note(field, `${title}.`);
  }
  finish(turn, endOf(outcome, steps, decoders, turn.id));
}

/** Pixels over a card that is scrolled to. */
const GAP = 12;

/** The end of a turn: its card, said and focused. */
function finish(turn: CipheyTurn, end: End): void {
  turn.end = end;
  // Someone who is writing, or reading something else, isn't taken away from it
  const active = document.activeElement;
  const free = active === document.body || active === byId("stop") || active === byId("send") || (active === message && !message.value) || (active !== null && !active.isConnected);
  const watched = endInView();
  draw();
  keep(turns);
  const view = views.get(turn.id);
  if (!view) return;
  if (free) view.focus();
  if (free || watched) {
    toEnd();
    // From its start, if all of it doesn't fit over the box
    const { top } = view.el.getBoundingClientRect();
    if (top < 0) window.scrollBy(0, top - GAP);
  }
  // An error is an alert, which a screen reader says by itself
  if (end.kind !== "error") announce(spoken(turn, end));
}

function spoken(turn: CipheyTurn, end: End): string {
  switch (end.kind) {
    case "plaintext":
      return `${end.accepted ? "Plaintext found" : "Probable plaintext"}: ${preview(end.plaintext, 300)}`;
    case "gave_up":
      return `No plaintext found. ${end.why}`;
    case "no_text":
      return "No text to decode in the message.";
    default:
      return end.kind === "error" ? end.error.message : ending(end, turn.asked, 0).title;
  }
}

// --- The run's status ---------------------------------------------------------------------------

let clock = 0;
/** The sentence about where the run is, which counts the seconds. */
function drawStatus(): void {
  window.clearTimeout(clock);
  if (!running?.work) return;
  clock = window.setTimeout(drawStatus, 250);
  const { text, waits } = running.work.progress.look();
  views.get(running.turn.id)?.say(running.stop.signal.aborted ? "Stopping…" : text, waits);
}

let thinkFrame = 0;
/** Shows the model's thoughts, at most once a frame. */
function think(): void {
  thinkFrame ||= requestAnimationFrame(() => {
    thinkFrame = 0;
    const { turn, work } = running ?? {};
    if (turn && work) follow(() => views.get(turn.id)?.think(lastThoughts(work.progress.thoughts)));
  });
}

// --- What can be pressed ------------------------------------------------------------------------

/** The box is as tall as its text, up to the limit in the stylesheet. */
function grow(): void {
  message.style.height = "auto";
  message.style.height = `${message.scrollHeight + message.offsetHeight - message.clientHeight}px`;
}

function setMessage(text: string): void {
  message.value = text;
  grow();
}

message.addEventListener("input", () => {
  setError(message, messageError, null);
  grow();
});
message.addEventListener("keydown", (e) => {
  if (!identifies(e, true)) return;
  e.preventDefault();
  if (!e.repeat) void send();
});
composer.addEventListener("submit", (e) => {
  e.preventDefault();
  void send();
});

const stop = () => {
  if (!running) return;
  running.stop.abort();
  drawStatus();
};
byId("stop").addEventListener("click", (e) => {
  // The second press of a double click on Send lands here
  if (e.detail < 2) stop();
});
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape" || !running) return;
  e.preventDefault();
  stop();
});

byId("new").addEventListener("click", () => {
  const before = turns;
  // A run that is left out of the page has ended, as far as Undo is concerned
  if (running) {
    running.stop.abort();
    running.turn.end = { kind: "stopped" };
    running.work?.steps.drop();
    running = null;
  }
  showAll([]);
  keep(turns);
  message.focus();
  notify("The chat was cleared.", () => {
    if (running) return;
    showAll([...before, ...turns]);
    keep(turns);
    message.focus();
  });
});

byId("examples-list").append(
  ...PROMPTS.map((p) =>
    h(
      "button",
      {
        type: "button",
        class: "example",
        "data-example": p.id,
        onclick: () => {
          setMessage(p.message);
          setError(message, messageError, null);
          message.focus();
        },
      },
      h("span", { class: "example__name" }, p.label),
      h("span", { class: "example__text" }, p.message),
    ),
  ),
);

// What gets the focus isn't under the box, and neither is a notification
new ResizeObserver(() => document.documentElement.style.setProperty("--dock", `${dock.offsetHeight}px`)).observe(dock);
window.addEventListener("resize", grow);

showAll(loadTurns());
grow();
if (turns.length) toEnd();
