// The page where a language model drives Ciphey: the text and its hint, the run with its status
// and steps, and the verdict. web/design/ai/README.md says why it looks the way it does.

import "../styles/main.css";
import "../styles/app.css";
import "../styles/ai.css";
import { identifies } from "../decode/keys";
import { Bench } from "../decode/engines";
import { pictureButtons } from "../decode/picture-buttons";
import { checkInput, inputLimit, memoryBudget } from "../decode/words";
import { preview } from "../lib/format";
import { noPicture, pictureName, pictureOf } from "../lib/picture";
import type { DecoderInfo } from "../lib/protocol";
import { announce, button, byId, copyButton, drawIcons, h, icon, notify, readTextFile, setError, wireFileInput } from "../shell/dom";
import { handOff } from "../shell/handoff";
import { initPage } from "../shell/page";
import type { ChatMessage } from "./client";
import { Connection, explain, says } from "./connection";
import { type AiEvent, decodeWithAi, type Outcome } from "./run";
import { AiSearch } from "./search";
import { serviceAt } from "./services";
import { Steps } from "./steps";
import { StepsView } from "./steps-view";
import { confidence, ending, type Progress, status, trouble } from "./words";
import { CipheyBench } from "./workbench";

initPage();
drawIcons();

const input = byId<HTMLTextAreaElement>("input");
const inputError = byId("input-error");
const hint = byId<HTMLInputElement>("hint");
const statusBar = byId<HTMLProgressElement>("status-bar");
const verdict = byId("verdict");
const INPUT_LIMIT = inputLimit(memoryBudget(navigator as Navigator & { deviceMemory?: number }));

const bench = new CipheyBench();
/** Draws the steps as an SVG, in a worker of its own that starts with the first one. */
const drawing = new Bench();
let decoders: readonly DecoderInfo[] = [];

// --- A run --------------------------------------------------------------------------------------

/** One text, and everything the AI did with it. */
interface Run {
  search: AiSearch;
  steps: Steps;
  /** Every message to and from the model. */
  log: ChatMessage[];
  /** Stops it; null when it isn't running. */
  stop: AbortController | null;
  outcome: Outcome | null;
  /** Which model at which service, as it was when the run went on last. */
  model: string;
  host: string;
  baseUrl: string;
  asked: number;
  of: number;
  /** When the model was asked (performance.now()). */
  since: number;
  decoding: string | null;
  tokens: number;
  waiting: { error: Extract<AiEvent, { type: "waiting" }>["error"]; from: number; ms: number; now: () => void } | null;
  thoughts: string;
}

let run: Run | null = null;
const connection = new Connection();
const view = new StepsView(() => decoders);

/** Ciphey loads with the page, so that it's there when Start is pressed. If it can't, a run says so. */
const load = (): Promise<void> =>
  bench.decoders().then(
    (all) => {
      decoders = all;
      performance.mark("ciphey-ready");
    },
    () => undefined,
  );
void load();

function start(): void {
  const check = checkInput(input.value, INPUT_LIMIT);
  setError(input, inputError, check.ok ? null : check.message);
  if (!check.ok) {
    announce(check.message);
    input.focus();
    return;
  }
  if (!connection.ready()) return;
  const search = new AiSearch(input.value, bench);
  run = { search, steps: new Steps(search, () => decoders), log: [], stop: null, outcome: null, model: "", host: "", baseUrl: "", asked: 0, of: 0, since: 0, decoding: null, tokens: 0, waiting: null, thoughts: "" };
  void goOn(run, hint.value);
}

/** Lets the AI steer: from the start, or on from where it was. */
async function goOn(r: Run, known: string): Promise<void> {
  if (r.stop || !connection.ready()) return;
  const { settings, host } = connection;
  connection.close();
  if (!decoders.length) void load();
  // An answer it isn't to stop at was wrong
  if (r.outcome?.kind === "plaintext") r.steps.wrong.add(r.outcome.node);
  const stop = new AbortController();
  Object.assign(r, { stop, outcome: null, model: settings.model, host, baseUrl: settings.baseUrl, asked: 0, of: settings.maxSteps, decoding: null, waiting: null, thoughts: "" });
  draw();
  byId("run-title").focus({ preventScroll: true });
  announce("Started");
  const outcome = await decodeWithAi({ search: r.search, settings, signal: stop.signal, hint: known, log: r.log, onEvent: (event) => take(r, event) });
  const watched = view.endInView;
  r.steps.drop();
  Object.assign(r, { stop: null, outcome });
  if (r !== run) return;
  if (outcome.kind === "error") blame(r, outcome);
  draw();
  // The verdict is over the steps: who watched their end would miss it
  if (watched) byId("run").scrollIntoView({ block: "nearest" });
  sayOutcome(r, outcome);
}

function take(r: Run, event: AiEvent): void {
  const { steps } = r;
  switch (event.type) {
    case "step":
      Object.assign(r, { asked: event.step, since: performance.now(), decoding: null, waiting: null, thoughts: "" });
      break;
    case "thinking":
    case "text":
      r.thoughts += event.text;
      r.waiting = null;
      think();
      return;
    case "waiting":
      Object.assign(r, { waiting: { error: event.error, from: performance.now(), ms: event.ms, now: event.now }, thoughts: "" });
      break;
    case "usage":
      r.tokens += event.input + event.output;
      break;
    case "action":
      if (event.action.tool === "declare_plaintext" || event.action.tool === "give_up") return;
      r.decoding = `Running ${steps.title(steps.begin(event.action))}.`;
      break;
    case "progress":
      r.decoding = `Trying every decoder: ${event.done} of ${event.of}.`;
      break;
    case "result": {
      const step = steps.current;
      steps.end(event);
      r.decoding = null;
      if (r === run && step?.made && step.n !== null) announce(`Step ${step.n}, ${steps.title(step)}${steps.strayed(step) ? `, from ${steps.place(step)}` : ""}`);
      break;
    }
    case "misstep":
      break;
  }
  if (r !== run) return;
  if (event.type === "usage" || event.type === "progress") drawStatus();
  else draw();
}

/** Puts what went wrong at the field it's about, if there is one. */
function blame({ host, baseUrl }: Run, { error }: Extract<Outcome, { kind: "error" }>): void {
  const { field, title } = trouble(error, host, serviceAt(baseUrl));
  if (field) connection.blame(field, says(error.detail, host) ?? `${title}.`);
}

function sayOutcome({ search }: Run, outcome: Outcome): void {
  // An error is an alert, which a screen reader says by itself
  if (outcome.kind === "error") return;
  if (outcome.kind === "plaintext") announce(`${accepted(search, outcome.node) ? "Plaintext found" : "Probable plaintext"}: ${preview(outcome.plaintext, 300)}`);
  else if (outcome.kind === "gave_up") announce(`No plaintext found. ${outcome.why}`);
  else if (run) announce(ending(outcome, run.asked, run.of).title);
}

// --- What the page shows ------------------------------------------------------------------------

function draw(): void {
  byId("intro").hidden = byId("composer").hidden = run !== null;
  byId("run").hidden = byId("new").hidden = run === null;
  drawStatus();
  if (!run) return;
  const { steps, outcome, stop } = run;
  const box = stop || !outcome ? null : card(run, outcome);
  verdict.replaceChildren(...(box ? [box] : []));
  view.show({ steps, answer: outcome?.kind === "plaintext" ? outcome.node : null, running: stop !== null, gaveUp: outcome?.kind === "gave_up" });
}

let thinkFrame = 0;
/** Shows the model's thoughts, at most once a frame. */
function think(): void {
  thinkFrame ||= requestAnimationFrame(() => {
    thinkFrame = 0;
    view.think(run?.stop ? run.thoughts : "");
  });
}

let clock = 0;
/** The sentence about where the run is, which counts the seconds. */
function drawStatus(): void {
  const running = run?.stop ? run : null;
  byId("status").hidden = !running;
  window.clearTimeout(clock);
  if (!running) return;
  clock = window.setTimeout(drawStatus, 250);
  const { asked, of, decoding, since, tokens, waiting, model, host, stop } = running;
  const now = performance.now();
  // Once the wait is over it's asked again
  const left = waiting ? waiting.from + waiting.ms - now : 0;
  if (waiting && left <= 0) Object.assign(running, { waiting: null, since: now });
  const progress: Progress = { asked, of, decoding, tokens, seconds: Math.floor((now - since) / 1000), waiting: waiting && left > 0 ? { kind: waiting.error.kind, seconds: Math.ceil(left / 1000) } : null };
  const text = stop?.signal.aborted ? "Stopping…" : status(progress, model, host);
  const line = byId("status-text");
  if (line.textContent !== text) line.textContent = text;
  byId("status-wait").hidden = asked > 0;
  statusBar.hidden = asked === 0;
  statusBar.setAttribute("aria-label", progress.waiting ? "Time until the next try" : "Requests used");
  statusBar.value = progress.waiting && waiting ? 1 - left / waiting.ms : (asked - 1) / of;
  byId("try-now").hidden = !progress.waiting;
}

const accepted = (search: AiSearch, node: number): string | null => search.factsOf(node)?.accepted ?? null;

/** The verdict, or why there is none. Whose word each part is stands beside it. */
function card(r: Run, outcome: Outcome): HTMLElement {
  if (outcome.kind === "plaintext") return answerCard(r, outcome);
  if (outcome.kind === "error") return errorCard(r, outcome);
  if (outcome.kind === "gave_up") {
    const search = h("a", { class: "button", href: "../", onclick: () => handOff(r.search.input) }, icon("search"), "Search With Ciphey");
    return plainCard("No Plaintext Found", h("p", {}, outcome.why ? `“${outcome.why}”` : "The AI gave no reason."), h("div", { class: "actions" }, logButton(r), search), hintForm(r, "Continue"));
  }
  const { title, text, again } = ending(outcome, r.asked, connection.settings.maxSteps || r.of);
  return plainCard(title, h("p", {}, text), hintForm(r, again));
}

function plainCard(title: string, ...body: HTMLElement[]): HTMLElement {
  return h("div", { class: "answer__none" }, icon("info"), h("div", { class: "answer__main" }, h("p", { class: "answer__title" }, title), ...body));
}

function answerCard(r: Run, { node, plaintext, reading, confidence: sure, why }: Extract<Outcome, { kind: "plaintext" }>): HTMLElement {
  const { search, steps } = r;
  const checker = accepted(search, node);
  const fact = (name: string, value: string) => [h("dt", {}, name), h("dd", {}, value)];
  const picture = {
    missing: () => noPicture(search.tree.session, false),
    name: () => pictureName(search.tree.session),
    draw: async () => {
      const svg = await drawing.draw(pictureOf(search.tree, (n) => (accepted(search, n.id) ? "Ciphey" : "the AI")));
      if (svg === null) throw new Error("the steps couldn’t be drawn");
      return svg;
    },
  };
  const [download] = pictureButtons(picture);
  const more = button("Keep Looking…", "again", {
    id: "keep-looking",
    onclick: () => {
      const form = hintForm(r, "Continue");
      more.parentElement?.after(form);
      more.remove();
      form.querySelector("input")?.focus();
    },
  });
  return h(
    "div",
    { class: checker ? "answer__card" : "answer__none" },
    checker ? icon("ok", "good") : icon("info"),
    h(
      "div",
      { class: "answer__main" },
      h("p", { class: "answer__title" }, checker ? "Plaintext Found" : "Probable Plaintext"),
      h("pre", { class: "answer__text", id: "plaintext", tabindex: 0, "aria-label": "Plaintext" }, plaintext),
      h(
        "dl",
        { class: "evidence" },
        ...(reading ? fact("Read as:", `“${reading}”`) : []),
        ...fact("Steps:", steps.chain(node)),
        ...fact("Checker:", checker ?? "Doesn’t recognise it as language or a known format"),
        ...fact("AI:", `${confidence(sure)} confidence.${why ? ` “${why}”` : ""}`),
      ),
      h("div", { class: "actions" }, copyButton("Copy", () => plaintext, { spoken: "Copied" }), download, logButton(r), more),
    ),
  );
}

function errorCard(r: Run, { error }: Extract<Outcome, { kind: "error" }>): HTMLElement {
  const about = trouble(error, r.host, serviceAt(r.baseUrl));
  const kept = r.steps.list.length ? " Nothing is lost." : "";
  return h(
    "div",
    { class: "notice notice--error", role: "alert" },
    h("p", { class: "notice__title" }, about.title),
    // The field has the service's own words under it
    ...explain(about, about.field ? null : error.detail, r.host),
    about.field ? h("p", {}, `Change it under Connection, then continue.${kept}`) : null,
    h("div", { class: "actions" }, button(about.again, about.again === "Continue" ? "run" : "again", { class: "button button--primary", onclick: () => void goOn(r, "") }), r.log.length ? logButton(r) : null),
  );
}

/** The whole exchange with the model, for a closer look. The key isn't in it. */
function logButton({ log, model, baseUrl, outcome }: Run): HTMLElement {
  return copyButton("Copy Log", () => JSON.stringify({ model, address: baseUrl, outcome, messages: log }, null, 2), { spoken: "Log copied", icon: "json" });
}

function hintForm(r: Run, label: string): HTMLFormElement {
  const field = h("input", { type: "text", id: "more", autocomplete: "off", maxlength: 1000, placeholder: "What to try, or what is wrong with the answer…" });
  return h(
    "form",
    {
      class: "hint",
      novalidate: true,
      onsubmit: (e) => {
        e.preventDefault();
        void goOn(r, field.value);
      },
    },
    h("label", { for: "more" }, "Hint for the AI (optional):"),
    h("div", { class: "hint__row" }, field, h("button", { type: "submit", class: "button button--primary" }, icon("run"), label)),
  );
}

// --- What can be pressed ------------------------------------------------------------------------

byId<HTMLFormElement>("composer").addEventListener("submit", (e) => {
  e.preventDefault();
  start();
});
input.addEventListener("input", () => setError(input, inputError, null));
wireFileInput(byId("composer"), byId<HTMLInputElement>("file"), byId("open-file"), async (file) => {
  const read = await readTextFile(file, INPUT_LIMIT);
  const problem = "error" in read ? read.error : null;
  setError(input, inputError, problem);
  if ("text" in read) input.value = read.text.replace(/\r?\n$/, "");
  announce(problem ?? `Opened ${file.name}`);
  input.focus();
});

const stop = () => {
  run?.stop?.abort();
  drawStatus();
};
byId("stop").addEventListener("click", stop);
byId("try-now").addEventListener("click", () => {
  const waiting = run?.waiting;
  if (!run || !waiting) return;
  Object.assign(run, { waiting: null, since: performance.now() });
  waiting.now();
  byId("stop").focus();
  drawStatus();
});

byId("new").addEventListener("click", () => {
  const last = run;
  if (!last) return;
  last.stop?.abort();
  run = null;
  input.value = hint.value = "";
  draw();
  input.focus();
  // Runs aren't kept anywhere yet, and they cost money
  notify("The run was closed.", () => {
    run = last;
    draw();
    byId("run-title").focus({ preventScroll: true });
  });
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && run?.stop) {
    e.preventDefault();
    stop();
  } else if (!run && !byId("connection").contains(e.target as Node) && identifies(e, e.target === input)) {
    e.preventDefault();
    // A key still held from pressing New isn't meant for the box
    if (!e.repeat) start();
  }
});
