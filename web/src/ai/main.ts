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
import { watchLanguages } from "../shell/languages";
import { initPage } from "../shell/page";
import type { ChatMessage } from "./client";
import { Connection, explain, says } from "./connection";
import { RunProgress } from "./progress";
import { type AiEvent, decodeWithAi, type Outcome } from "./run";
import { AiSearch } from "./search";
import { serviceAt } from "./services";
import { Steps } from "./steps";
import { StepsView } from "./steps-view";
import { confidence, ending, trouble } from "./words";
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
  progress: RunProgress;
}

let run: Run | null = null;
const connection = new Connection();
// On a first visit the form is open
byId<HTMLDetailsElement>("connection").open = connection.missing().length > 0;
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
watchLanguages(byId("composer"), () => byId(run ? "run-title" : "input").focus({ preventScroll: true }));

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
  const steps = new Steps(search, () => decoders);
  run = { search, steps, log: [], stop: null, outcome: null, progress: new RunProgress(steps) };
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
  Object.assign(r, { stop, outcome: null });
  r.progress.begin({ of: settings.maxSteps, model: settings.model, host, baseUrl: settings.baseUrl });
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
  if (watched) verdict.scrollIntoView({ block: "nearest" });
  sayOutcome(r, outcome);
}

function take(r: Run, event: AiEvent): void {
  const { changed, say } = r.progress.take(event);
  if (r !== run) return;
  if (say) announce(say);
  if (changed === "all") draw();
  else if (changed === "status") drawStatus();
  else if (changed === "thoughts") think();
}

/** Puts what went wrong at the field it's about, if there is one. */
function blame({ progress: { host, baseUrl } }: Run, { error }: Extract<Outcome, { kind: "error" }>): void {
  const { field, title } = trouble(error, host, serviceAt(baseUrl));
  if (field) connection.blame(field, says(error.detail, host) ?? `${title}.`);
}

function sayOutcome({ search }: Run, outcome: Outcome): void {
  // An error is an alert, which a screen reader says by itself
  if (outcome.kind === "error") return;
  if (outcome.kind === "plaintext") announce(`${accepted(search, outcome.node) ? "Plaintext found" : "Probable plaintext"}: ${preview(outcome.plaintext, 300)}`);
  else if (outcome.kind === "gave_up") announce(`No plaintext found. ${outcome.why}`);
  else if (run) announce(ending(outcome, run.progress.asked, run.progress.of).title);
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
    view.think(run?.stop ? run.progress.thoughts : "");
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
  const { text: says, waits, part } = running.progress.look();
  const { asked } = running.progress;
  const line = byId("status-text");
  const text = running.stop?.signal.aborted ? "Stopping…" : says;
  if (line.textContent !== text) line.textContent = text;
  byId("status-wait").hidden = asked > 0;
  statusBar.hidden = asked === 0;
  statusBar.setAttribute("aria-label", waits ? "Time until the next try" : "Requests used");
  statusBar.value = part;
  byId("try-now").hidden = !waits;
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
  const { title, text, again } = ending(outcome, r.progress.asked, connection.settings.maxSteps || r.progress.of);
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
  const about = trouble(error, r.progress.host, serviceAt(r.progress.baseUrl));
  const kept = r.steps.list.length ? " Nothing is lost." : "";
  return h(
    "div",
    { class: "notice notice--error", role: "alert" },
    h("p", { class: "notice__title" }, about.title),
    // The field has the service's own words under it
    ...explain(about, about.field ? null : error.detail, r.progress.host),
    about.field ? h("p", {}, `Change it under Connection, then continue.${kept}`) : null,
    h("div", { class: "actions" }, button(about.again, about.again === "Continue" ? "run" : "again", { class: "button button--primary", onclick: () => void goOn(r, "") }), r.log.length ? logButton(r) : null),
  );
}

/** The whole exchange with the model, for a closer look. The key isn't in it. */
function logButton({ log, progress: { model, baseUrl }, outcome }: Run): HTMLElement {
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
  if (!run?.progress.tryNow()) return;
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
