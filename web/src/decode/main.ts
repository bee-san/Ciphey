import "../styles/main.css";
import "../styles/app.css";
import { fromRegex, MAX_CRIB_CHARS } from "../lib/crib";
import type { SearchFacts } from "../lib/details";
import { duration, plural, preview } from "../lib/format";
import { hashList, nameHash } from "../lib/hashes";
import { acceptedAs, explain, type Identity, identifyByFormat, identifyLocally, insideMatches, LIKELY, wholeMatches } from "../lib/identity";
import { mainPath, noPicture, pictureName, pictureOf } from "../lib/picture";
import type { Accepted, DecodeErrorKind, DecodeEvent, DecodeOptions, DecodeRequest, DecoderInfo, Decoding, SearchReport, SearchUpdate } from "../lib/protocol";
import { SENSITIVITIES } from "../lib/protocol";
import { activeWords, DEFAULTS, takeOldCrib } from "../lib/settings";
import { answerOf, chainOf, chainTo, type Ending, forgetAnswers, Graft, isWhole, newSession, type Session, type SessionNode, Tree } from "../lib/session";
import { choiceField, decodeHash, intField, MAX_SHARE_CHARS, shareUrl } from "../lib/share";
import { indented, readToken } from "../lib/tokens";
import { announce, button, byId, copyButton, copyText, drawIcons, h, icon, notify, printable, readTextFile, setError, showBlocks, wireFileInput } from "../shell/dom";
import { EngineClient } from "../shell/engine";
import { handOff, pickUp, pickUpSteps } from "../shell/handoff";
import { ENGLISH_ONLY, languages, missingLanguages } from "../shell/languages";
import { initSounds } from "../shell/sounds";
import { Clip } from "./clip";
import { CribRow } from "./crib-row";
import { DetailsDialog } from "./details-dialog";
import { Bench, cipheyWorker, Identifier } from "./engines";
import { EXAMPLES } from "./examples";
import { Graph } from "./graph";
import { HistoryView } from "./history-view";
import { identifies } from "./keys";
import { Panel } from "./panel";
import { type PictureHost, pictureButtons, syncPictureButtons } from "./picture-buttons";
import { SettingsView } from "./settings-view";
import { checkInput, CRIB_INVALID, cribMissing, ENGLISH_SO_FAR, inputLimit, MAX_INPUT_CHARS, memoryBudget, nothingFound, nowInEveryLanguage, POSSIBLE_ANSWERS, WEAK_ANSWER } from "./words";

initSounds();

const input = byId<HTMLTextAreaElement>("input");
const inputError = byId("input-error");
const fileNote = byId("file-note");
const answerBox = byId("answer");
const progressBox = byId("progress");
const progressText = byId("progress-text");
const progressBar = byId<HTMLProgressElement>("progress-bar");
const progressWait = byId("progress-wait");
const shareDialog = byId<HTMLDialogElement>("share-dialog");
const shareInput = byId<HTMLInputElement>("share-url");

/** This device's memory budget for a search, and the input it can take (words.ts). */
const MEMORY_BUDGET = memoryBudget(navigator as Navigator & { deviceMemory?: number });
const INPUT_LIMIT = inputLimit(MEMORY_BUDGET);
/**
 * After a search that left the module holding more than this, the worker is replaced:
 * WebAssembly memory is never given back, and a phone may close a tab that holds too much.
 */
const FRESH_WORKER_ABOVE = 512 * 1024 ** 2;
/** Other plaintexts listed under the answer. */
const MAX_OTHERS = 20;
/** The most seconds to look for the crib in what is encoded inside a token. */
const TOKEN_SECONDS = 3;

const clip = new Clip();
const bench = new Bench();
const identifier = new Identifier();
/** Settled once the search's worker has loaded Ciphey, or couldn't. */
let settleLoad = (): void => {};
const loaded = new Promise<void>((resolve) => {
  settleLoad = resolve;
});
const cribRow = new CribRow(async (regex) => {
  // The bench's worker needs the same file. Two workers that download it at once cost a phone twice
  // the data, and Chrome may abort one of the downloads
  await loaded;
  return bench.cribIsValid(regex);
});
const settingsView = new SettingsView({
  identifier,
  clearHistory: () => {
    const was = shown;
    const undo = past.clear();
    shown = null;
    return () => {
      undo();
      // Unless another text was checked meanwhile
      shown ??= was;
    };
  },
});
const past = new HistoryView(
  (s) => open(s),
  (id) => {
    if (shown?.session.id === id) startNew();
  },
);

/** The lists that the words of a search are from, for its details. */
const listsOf = new WeakMap<string[], SearchFacts["wordLists"]>();
function currentWords(): string[] {
  const { lists } = settingsView;
  const words = activeWords(lists);
  listsOf.set(words, lists.filter((l) => l.on).map((l) => ({ name: l.name, words: l.words })));
  return words;
}

/** The settings' options for a search, with the crib `regex`. */
const currentOptions = (regex = ""): DecodeOptions => {
  const { timeout, sensitivity, topResults } = settingsView.settings;
  return { timeout, sensitivity, topResults, regex, wordlist: currentWords() };
};

// --- What the page shows ----------------------------------------------------------------------

interface Shown {
  session: Session;
  tree: Tree;
  /** What its searches use: the settings, or a shared link's. */
  options: DecodeOptions;
  /** The last search's error, in words. */
  error: { message: string; kind: DecodeErrorKind | undefined; load: boolean } | null;
  elapsedMs: number;
  /** Why the last search ended early although it had found something, or that it changed the answer by itself. */
  note: string | null;
  /** Whether the crib isn't in the contents of the token. */
  missing: boolean;
}

const newShown = (session: Session, options: DecodeOptions): Shown => ({ session, tree: new Tree(session), options, error: null, elapsedMs: 0, note: null, missing: false });

type View = "new" | "result" | "settings";
let view: View = "new";
let shown: Shown | null = null;
/** The text pyWhat is looking at, before Ciphey is asked. */
let identifying: Shown | null = null;
let selected: number | null = null;

const graph = new Graph(
  byId("graph"),
  {
    pathOnly: byId<HTMLButtonElement>("path-only"),
    zoom: byId("zoom"),
    zoomIn: byId<HTMLButtonElement>("zoom-in"),
    zoomOut: byId<HTMLButtonElement>("zoom-out"),
    zoomReset: byId<HTMLButtonElement>("zoom-reset"),
    zoomFit: byId<HTMLButtonElement>("zoom-fit"),
    hint: byId("path-hint"),
  },
  (id) => select(id),
);

const panelBox = byId("panel");
const panel = new Panel(panelBox, {
  bench,
  identifier,
  decoders: () => decoders,
  settings: () => settingsView.settings,
  options: () => shown?.options ?? currentOptions(),
  whole,
  close: closePanel,
  details: openDetails,
  busy: () => search !== null,
  run: (node) => void runFrom(node),
  decodeAs,
  remove: (node) => {
    const s = shown;
    if (!s) return;
    const { nodes, answers } = s.session;
    s.tree.remove(node.id);
    select(node.parent as number);
    drawResult();
    persist();
    notify("Branch removed.", () => {
      s.session.nodes = nodes;
      s.session.answers = answers;
      // The text may have been left and opened again since
      const now = shown?.session === s.session ? shown : s;
      now.tree = new Tree(s.session);
      now.tree.remarkPaths();
      persist();
      if (shown !== now) return;
      graph.show(now.tree);
      drawResult();
      if (view === "result") select(node.id);
    });
  },
});

/** The steps of the text on the page, as an SVG. */
const picture: PictureHost = {
  missing: () => shown && noPicture(shown.session, search?.shown === shown || identifying === shown),
  name: () => pictureName((shown as Shown).session),
  draw: async () => {
    const { tree } = shown as Shown;
    // The page may only have the start of the texts on the way
    for (const node of mainPath(tree)) await whole(tree, node);
    const svg = await bench.draw(pictureOf(tree, (node) => accepted.get(node)?.checkerName));
    if (svg === null) throw new Error("the steps couldn’t be drawn");
    return svg;
  },
};
byId("path-only").after(...pictureButtons(picture, "button button--flat"));

const details = new DetailsDialog(byId<HTMLDialogElement>("details"), {
  known: (tree, node) => {
    const s = shown as Shown;
    const { minRarity, ignore } = settingsView.settings;
    return {
      url: location.origin + location.pathname,
      // On the card, "Its contents:" leads to the text under it
      result: headline(s).title.replace(" Its contents:", "") || "Not known yet",
      decoder: decoders.find((d) => d.name === node.decoder),
      accepted: accepted.get(node),
      search: searchFacts(s),
      filters: { minRarity, maxRarity: 1, ignored: ignore },
    };
  },
  whole,
  identify: (text) => identifier.identify(text, settingsView.settings),
  picture: () => pictureButtons(picture),
  share: () => shareButton(shown as Shown),
  // The box in the panel is the selected one again, if there is one
  closed: () => graph.select(selected),
});

const TITLES: Record<View, string> = { new: document.title, result: "Result — Ciphey", settings: "Settings — Ciphey" };

function show(next: View): void {
  view = next;
  document.title = TITLES[next];
  for (const v of ["new", "result", "settings"] as const) byId(`view-${v}`).hidden = v !== next;
  // An answer isn't one of these: it's marked in the history
  for (const [id, of] of [["new", "new"], ["open-settings", "settings"]] as const) {
    if (next === of) byId(id).setAttribute("aria-current", "page");
    else byId(id).removeAttribute("aria-current");
  }
  // The panel is about a box of the text that was on the page
  selected = null;
  panel.hide();
  past.mark(next === "result" ? (shown?.session.id ?? null) : null);
  document.body.classList.remove("history-open");
  byId("history-toggle").setAttribute("aria-expanded", "false");
  window.scrollTo(0, 0);
}

function startNew(): void {
  shown = null;
  input.value = "";
  file = null;
  inputChanged();
  cribRow.clear();
  show("new");
  input.focus();
}

/** Back to the box with the text on the page and its crib, to search for something else in it. */
function changeCrib(s: Shown): void {
  dropSharedHash();
  shown = null;
  input.value = s.session.input;
  file = s.session.file;
  inputChanged();
  cribRow.set(fromRegex(s.options.regex));
  void cribRow.check();
  show("new");
  cribRow.field.select();
  cribRow.field.focus();
}

function open(s: Session): void {
  dropSharedHash();
  // The session being identified or searched keeps its own state
  const busy = [identifying, search?.shown].find((x) => x?.session === s);
  if (busy) shown = busy;
  else if (shown?.session !== s) {
    shown = newShown(s, currentOptions(s.crib));
    // An older version may have kept it without its contents
    shown.missing = showContents(shown) && s.crib !== "" && answerOf(s)?.plain === CONTENTS;
  }
  showResult();
  if (shown) void searchTheRest(shown);
}

function showResult(): void {
  if (!shown) return;
  graph.show(shown.tree);
  show("result");
  drawResult();
  byId("result-title").focus({ preventScroll: true });
}

byId("new").addEventListener("click", () => {
  dropSharedHash();
  startNew();
});
byId("open-settings").addEventListener("click", () => {
  settingsView.fill();
  identifier.start(); // for its tags
  show("settings");
  byId("settings-title").focus({ preventScroll: true });
});
byId("settings-done").addEventListener("click", () => {
  if (shown) showResult();
  else {
    show("new");
    input.focus();
  }
});
byId("history-toggle").addEventListener("click", () => {
  const opened = document.body.classList.toggle("history-open");
  byId("history-toggle").setAttribute("aria-expanded", String(opened));
});

// --- The box ----------------------------------------------------------------------------------

let file: string | null = null;
const FILE_NOTE = `Text files, up to ${INPUT_LIMIT.toLocaleString("en")} characters`;

function inputChanged(): void {
  setError(input, inputError, null);
  fileNote.textContent = file ? `Opened ${file}` : FILE_NOTE;
}
input.addEventListener("input", () => {
  file = null;
  inputChanged();
});

wireFileInput(byId("text-form"), byId<HTMLInputElement>("file"), byId("open-file"), async (f) => {
  const read = await readTextFile(f, INPUT_LIMIT);
  if ("error" in read) {
    setError(input, inputError, read.error);
    announce(read.error);
    return;
  }
  input.value = read.text.replace(/\r?\n$/, "");
  file = f.name;
  inputChanged();
  announce(`Opened ${f.name}`);
  input.focus();
});

byId("examples").append(
  ...EXAMPLES.map((x) =>
    h(
      "button",
      {
        type: "button",
        class: "example",
        "data-example": x.id,
        "data-input": x.input,
        onclick: () => {
          input.value = x.input;
          file = null;
          inputChanged();
          // What the row has is for a text of the reader's own
          submit(currentOptions());
        },
      },
      h("span", { class: "example__name" }, x.label),
      h("span", { class: "example__text" }, x.input),
    ),
  ),
);

byId<HTMLFormElement>("text-form").addEventListener("submit", (e) => {
  e.preventDefault();
  void identifyBox();
});

document.addEventListener("keydown", (e) => {
  if (document.querySelector("dialog[open]")) return;
  if (view === "new" && identifies(e, e.target === input || e.target === cribRow.field)) {
    e.preventDefault();
    // A key still held from pressing New or Done isn't meant for the box
    if (!e.repeat) void identifyBox();
  } else if (e.key === "Escape") {
    if (view === "result" && shown && (search?.shown === shown || identifying === shown)) {
      e.preventDefault();
      stop();
    } else if (selected !== null) closePanel();
  }
});

/** Whether the box has a text that can be searched. Says what is wrong if not. */
function inputIsUsable(): boolean {
  const check = checkInput(input.value, INPUT_LIMIT);
  if (check.ok) return true;
  setError(input, inputError, check.message);
  announce(check.message);
  input.focus();
  return false;
}

/** Identifies the text in the box, with what the row under it has, unless that can't be used. */
async function identifyBox(): Promise<void> {
  if (!inputIsUsable()) return;
  if (cribRow.isRegex) {
    // Only Ciphey can read it, which may still be loading
    const slow = window.setTimeout(() => {
      fileNote.textContent = "Checking the regular expression…";
      announce(fileNote.textContent);
    }, 300);
    let read: string;
    do {
      read = cribRow.regex;
      await cribRow.check();
    } while (read !== cribRow.regex);
    window.clearTimeout(slow);
    inputChanged();
    // New Scan, an example or a second press of Identify came first
    if (view !== "new" || !input.value) return;
  } else void cribRow.check();
  if (cribRow.problem) {
    announce(cribRow.problem);
    cribRow.field.focus();
    return;
  }
  submit(currentOptions(cribRow.regex));
}

function submit(options: DecodeOptions): void {
  if (!inputIsUsable()) return;
  const session = newSession(crypto.randomUUID(), Date.now(), input.value, file);
  if (settingsView.settings.keepHistory) past.add(session);
  begin(newShown(session, options));
}

/** Searches the text again as if it was new, without its crib. */
function searchWithoutCrib(s: Shown): void {
  if (cribRow.regex === s.options.regex) cribRow.clear();
  forgetAnswers(s.tree);
  searches.delete(s.session);
  begin(newShown(s.session, { ...s.options, regex: "", wordlist: currentWords() }));
}

/** Says what the text is, or starts to look for it. */
function begin(s: Shown): void {
  shown = s;
  const { session, options } = s;
  const text = session.input;
  session.crib = options.regex;
  const known = identifyLocally(text);
  // With a crib set, the reader is after something else than what the text looks like
  session.identity = known?.kind === "sure" && options.regex ? null : known;
  if (showContents(shown)) {
    session.ending = "identified";
    persist();
    if (options.regex) lookInToken(shown);
    showResult();
    announce(headline(shown).title);
    return;
  }
  // Alphabets and salted hashes such as bcrypt say what they are; plain hex could still be encoded bytes
  if (session.identity?.kind === "sure" || (session.identity?.kind === "hash" && !/^\s*[0-9a-f]+\s*$/i.test(text))) {
    session.ending = "identified";
    persist();
  } else {
    void identifyThenSearch(shown);
  }
  showResult();
  announce(session.ending ? headline(shown).title : "Identifying…");
}

/** What a token's contents are, until a search finds the crib in them. */
const CONTENTS = "contents of the token";

/**
 * If the text is a token, makes what it says the answer and returns true. Nothing has to be searched
 * for, and no setting can hide it.
 */
function showContents({ session, tree }: Shown): boolean {
  const token = readToken(session.input);
  if (!token) return false;
  session.identity = identifyLocally(session.input);
  // The words around it don't count
  delete (tree.get(0) as SessionNode).plain;
  const node = tree.add(0, { decoder: token.decoder, key: token.key, text: token.contents, length: Array.from(token.contents).length });
  node.plain ??= CONTENTS;
  session.answers = [node.id, ...session.answers.filter((id) => id !== node.id && id !== 0)];
  tree.remarkPaths();
  if (!accepted.has(node)) accepted.set(node, { checker: null, checkerName: "The token’s own layout", description: null, confidence: null, deepPass: false, elapsedMs: null });
  return true;
}

/** Looks for the crib in the contents of a token, and for a short time in what is encoded in them. */
function lookInToken(s: Shown): void {
  // A text still waiting for pyWhat is left as it is: stopped
  if (identifying) identifying.session.ending = "stopped";
  identifying = null;
  start(s, 0, s.session.input, Math.min(s.options.timeout, TOKEN_SECONDS));
}

/**
 * pyWhat goes first. Ciphey searches only if pyWhat doesn't know what the text is: a text
 * with a known form isn't there to be decoded.
 */
async function identifyThenSearch(s: Shown): Promise<void> {
  // A text still waiting for pyWhat is left as it is: stopped
  if (identifying) identifying.session.ending = "stopped";
  if (search) cancel(false);
  identifying = s;
  await identify(s);
  if (identifying !== s) return;
  identifying = null;
  if (s.session.ending !== "identified") start(s, 0, s.session.input);
  if (s === shown) drawResult();
}

/** Stops what the Stop button and Escape stop: pyWhat's look, or Ciphey's search. */
function stop(): void {
  if (identifying && identifying === shown) {
    const s = identifying;
    identifying = null;
    s.session.ending = "stopped";
    drawResult();
    byId("result-title").focus({ preventScroll: true });
    announce(headline(s).title);
    persist();
  } else cancel();
}

/** What pyWhat says about the text. */
async function identify(s: Shown): Promise<void> {
  const { session, options } = s;
  const { matches } = (await identifier.identify(session.input, settingsView.settings)) ?? { matches: [] };
  if (!session.identity) {
    const sure = identifyByFormat(session.input, matches);
    // With a crib set, the reader is after something else than what the text looks like
    if (sure && !options.regex) {
      session.identity = sure;
      // It's no accident that it has this form, so a "plaintext" found by decoding it is one
      for (const id of session.answers) {
        const n = s.tree.get(id);
        if (n?.parent !== null) delete n?.plain;
      }
      session.answers = session.answers.filter((id) => id === 0);
      s.tree.remarkPaths();
      session.ending = "identified";
      if (s === shown) announce(`${headline(s).title}. ${sure.about}`);
    } else {
      const could = wholeMatches(session.input, matches).filter((m) => m.rarity >= LIKELY);
      session.inside = [...could, ...insideMatches(session.input, matches)].map((m) => ({ name: m.name, matched: m.matched }));
    }
  }
  if (s === shown) drawResult();
  persist();
}

function persist(): void {
  past.save();
}

// --- The result -------------------------------------------------------------------------------

interface Headline {
  title: string;
  text: string;
  about: string;
  /** Green: an answer. Otherwise a message. */
  good: boolean;
}

function headline(s: Shown): Headline {
  const { session, tree } = s;
  const id: Identity | null = session.identity;
  const answer = answerOf(session);
  if (id?.kind === "sure") return { title: `Identified: ${id.label}`, text: session.input, about: id.about, good: true };
  const token = id?.kind === "text" ? readToken(session.input) : null;
  if (id && token) return { title: `Identified: ${id.label}. Its contents:`, text: indented(token.contents), about: id.about, good: true };
  if (answer) {
    const label = answer.plain ?? "";
    const own = answer.parent === null;
    const title = answer.weak ? `Possible answer: ${label}` : !own ? `Decoded: ${label}` : `Identified: ${label}`;
    return { title, text: answer.text, about: answer.weak ? WEAK_ANSWER : explain(label), good: true };
  }
  if (id?.kind === "hash") return { title: id.label, text: session.input, about: `${id.about} It could be ${hashList(nameHash(session.input))}.`, good: true };
  if (id) return { title: `Identified: ${id.label}`, text: session.input, about: id.about, good: true };
  if (search?.shown === s || identifying === s) return { title: "", text: "", about: "", good: false };
  const { title } = nothing(s);
  return { title, text: tree.session.input, about: "", good: false };
}

/** What the page says of a search without an answer. */
function nothing({ session, options, elapsedMs }: Shown, ending: Ending = session.ending ?? "stopped"): ReturnType<typeof nothingFound> {
  return nothingFound(ending, { timeout: options.timeout, crib: options.regex !== "", possible: session.possible.length > 0, elapsedMs, hashes: nameHash(session.input, true) });
}

/** The text whose result is on the page. */
let drawn: Shown | null = null;

function drawResult(): void {
  if (!shown) return;
  const s = shown;
  const { session, tree } = s;
  const head = headline(s);
  const searching = search?.shown === s || identifying === s;
  const blocks: HTMLElement[] = [];
  if (head.good) {
    const answer = answerOf(session);
    const isToken = session.identity?.kind === "text";
    const text = h("pre", { class: `answer__text${isToken ? " answer__text--data" : ""}`, id: "plaintext", tabindex: 0, "aria-label": "Answer" }, head.text);
    const node = answer && head.text === answer.text ? answer : null;
    // How the text was decoded, in a line: the steps have the rest. The title names a token already
    const chain = node && node.parent !== null && !isToken ? `${chainTo(session, node.id)} → ${node.plain}` : null;
    const open = button("Details", "info", { id: "details-open", "aria-haspopup": "dialog", onclick: () => openDetails(cardNode(s), open) });
    // A long plaintext from the history was kept in part: make the rest again
    if (node && !isWhole(node)) void whole(tree, node).then((t) => t !== null && shown === s && (text.textContent = t));
    blocks.push(
      h(
        "div",
        {
          class: "answer__card",
          // The whole card does what its Details button does, but for its other buttons, and a
          // drag over the text, which selects it
          onclick: (e) => {
            if (!(e.target as Element).closest("button") && getSelection()?.isCollapsed !== false) open.click();
          },
        },
        node?.weak ? icon("info") : icon("ok", "good"),
        h("div", { class: "answer__main" }, h("p", { class: "answer__title" }, head.title), chain ? h("p", { class: "answer__chain" }, chain) : null, text, head.about ? h("p", {}, head.about) : null),
        h("div", { class: "answer__actions" }, copyButton("Copy", () => text.textContent ?? "", { spoken: "Copied" }), open, shareButton(s, "share")),
      ),
    );
    if (isToken && s.error) blocks.push(errorNotice(s));
    if (s.missing) blocks.push(missingNotice(s));
    else if (!searching && s.options.regex) blocks.push(mustContain(s));
  } else if (s.error) {
    blocks.push(errorNotice(s));
    if (s.options.regex) blocks.push(mustContain(s));
  } else if (!searching) {
    const { title, tips } = nothing(s);
    blocks.push(
      h(
        "div",
        { class: "answer__none" },
        icon("info"),
        h("div", { class: "answer__main" }, h("p", { class: "answer__title" }, title), s.options.regex ? mustContain(s) : null, tips.length ? h("ul", {}, ...tips.map((t) => h("li", {}, t))) : null),
        h(
          "div",
          { class: "answer__actions" },
          s.options.regex ? null : button("Add Known Text", "edit", { id: "add-crib", onclick: () => changeCrib(s) }),
          button("Search Again", "again", { onclick: () => again(s) }),
          shareButton(s, "share"),
        ),
      ),
    );
    if (session.possible.length) blocks.push(possibleList(session));
  }
  if (s.note) blocks.push(h("p", { class: "muted", id: "early" }, s.note));
  if (session.englishOnly.length && !searching) {
    blocks.push(languages.failed ? missingLanguages(() => byId("result-title").focus({ preventScroll: true })) : h("p", { class: "muted", id: "english-only" }, ENGLISH_SO_FAR));
  }
  const others = otherAnswers(session);
  if (others) blocks.push(others);
  // Not when the answer already says what all of the text is
  const answer = answerOf(session);
  if (session.inside.length && !session.identity && (!answer || (answer.parent === null && answer.plain === "English words"))) blocks.push(insideList(session));
  // A block that says the same stays as it is: a press on its buttons, and the focus, aren't
  // lost when pyWhat's answer or a search's update redraws the result. Another text's blocks
  // all go, since their buttons are for that text
  showBlocks(answerBox, blocks, drawn === s);
  drawn = s;
  progressBox.hidden = !searching;
  if (identifying === s) {
    progressWait.hidden = false;
    progressBar.hidden = true;
    progressText.textContent = "Identifying…";
  }
  graph.refresh();
  panel.sync();
  syncPictureButtons(picture);
}

function again(s: Shown): void {
  s.options = currentOptions(s.options.regex);
  start(s, 0, s.session.input);
  drawResult();
  announce("Identifying…");
}

function errorNotice(s: Shown): HTMLElement {
  const e = s.error as NonNullable<Shown["error"]>;
  if (e.kind === "crib") {
    return h("div", { class: "notice notice--error", role: "alert" }, h("p", { class: "notice__title" }, "Ciphey can’t read the regular expression."), h("p", {}, CRIB_INVALID));
  }
  return h(
    "div",
    { class: "notice notice--error", role: "alert" },
    h("p", { class: "notice__title" }, e.load ? "Ciphey didn’t load, so it couldn’t search." : "Ciphey couldn’t search this text."),
    h("p", {}, e.message),
    e.load ? h("div", {}, button("Try Again", "again", { onclick: () => again(s) })) : null,
  );
}

/** What the answer had to have in it, and how to ask for something else. */
function mustContain(s: Shown): HTMLElement {
  const { text, isRegex } = fromRegex(s.options.regex);
  return h(
    "div",
    { class: "must", id: "must" },
    h("p", {}, isRegex ? "Must match: " : "Must contain: ", h("code", {}, printable(preview(text, 120)))),
    button("Change", "edit", { onclick: () => changeCrib(s) }),
    button("Search Without It", "x", { onclick: () => searchWithoutCrib(s) }),
  );
}

/** The texts that the crib matches and nothing else speaks for. None of them is the answer until the reader says so. */
function possibleList({ possible }: Session): HTMLElement {
  return h(
    "div",
    { class: "inside", id: "possible" },
    h("h2", {}, "Possible Answers"),
    h("p", { class: "muted" }, POSSIBLE_ANSWERS),
    h("ul", {}, ...possible.map((p) => h("li", {}, h("code", {}, printable(p.text)), " ", h("span", { class: "muted" }, p.chain)))),
  );
}

/** Says that the crib isn't in the contents of the token, which are shown all the same. */
function missingNotice(s: Shown): HTMLElement {
  const { regex } = s.options;
  const clear = () => {
    const inRow = cribRow.regex === regex;
    const set = (to: string) => {
      s.options = { ...s.options, regex: to };
      s.session.crib = to;
      s.missing = to !== "";
      if (inRow) cribRow.set(fromRegex(to));
      persist();
      if (shown === s) drawResult();
    };
    set("");
    byId("result-title").focus({ preventScroll: true });
    notify("“Answer contains” cleared.", () => set(regex));
  };
  return h(
    "div",
    { class: "notice notice--row", id: "crib-missing" },
    h("p", {}, cribMissing(regex, s.session.answers.length > 1)),
    button("Clear “Answer Contains”", "x", { onclick: clear }),
  );
}

/** The other texts Ciphey's checkers accepted ("Find every plaintext"). */
function otherAnswers(session: Session): HTMLElement | null {
  const rest = session.answers.slice(1).flatMap((id) => session.nodes.find((n) => n.id === id) ?? []);
  if (!rest.length) return null;
  return h(
    "div",
    { class: "others" },
    h("h2", {}, "Other Answers"),
    h(
      "ul",
      {},
      ...rest.slice(0, MAX_OTHERS).map((n) =>
        h("li", {}, h("button", { type: "button", class: "others__item", onclick: () => select(n.id) }, h("code", {}, printable(preview(n.text, 80))), h("span", { class: "muted" }, n.plain ?? ""))),
      ),
    ),
    rest.length > MAX_OTHERS ? h("p", { class: "muted" }, `${rest.length - MAX_OTHERS} more are marked in the steps.`) : null,
  );
}

/** The formats pyWhat found, and the page that lists them all. */
function insideList(session: Session): HTMLElement {
  const t = session.input.trim();
  return h(
    "div",
    { class: "inside" },
    h("h2", {}, "Found in the Text"),
    h(
      "ul",
      {},
      ...session.inside.slice(0, 6).map((m) => h("li", {}, h("strong", {}, m.name), " ", m.matched.trim() === t ? h("span", { class: "muted" }, "could be the whole text") : h("code", {}, printable(preview(m.matched, 60))))),
    ),
    h("a", { href: "identify/", onclick: () => handOff(session.input) }, "See every match on the Identify page"),
  );
}

// --- The selected box -------------------------------------------------------------------------

function select(id: number): void {
  const node = shown?.tree.get(id);
  if (!shown || !node) return;
  selected = id;
  graph.select(id);
  void panel.show(shown.tree, node);
  // The panel takes some of the tree's width
  graph.reveal(id);
  panelBox.focus({ preventScroll: true });
  // On a narrow screen the panel is under the tree
  if (window.matchMedia("(max-width: 1023px)").matches) panelBox.scrollIntoView({ block: "start" });
}

/** The box the answer's card is about: the plaintext, or the text itself if that is what was identified. */
function cardNode({ session, tree }: Shown): SessionNode {
  return ((session.identity?.kind !== "sure" && answerOf(session)) || tree.get(0)) as SessionNode;
}

/** Opens the dialog with everything known about a box, and marks the box in the tree meanwhile. */
function openDetails(node: SessionNode, opener: HTMLElement): void {
  if (!shown) return;
  graph.select(node.id);
  void details.show(shown.tree, node, opener);
}

function closePanel(): void {
  const id = selected;
  selected = null;
  panel.hide();
  graph.select(null);
  if (id !== null) graph.focus(id);
}

async function whole(tree: Tree, node: SessionNode): Promise<string | null> {
  if (isWhole(node)) return node.text;
  // Decode again from the last text on the way that is whole; the input always is
  const path = tree.pathTo(node.id);
  let from = path.length - 1;
  while (from > 0 && !isWhole(path[from] as SessionNode)) from--;
  const start = path[from] as SessionNode;
  const steps = path.slice(from + 1).map((n) => ({ decoder: n.decoder ?? "", key: n.key, text: n.text, length: n.length }));
  const text = await bench.replay(start.text, steps, shown?.options ?? currentOptions());
  if (text !== null) node.text = text;
  return text;
}

function decodeAs(node: SessionNode, decoder: string, made: Decoding): void {
  if (!shown) return;
  const { tree, session } = shown;
  const child = tree.add(node.id, { decoder, key: made.key, text: made.text, length: made.length });
  if (!child.onPath) child.byHand = true;
  tree.markPath(child.id);
  if (made.checker) {
    child.plain = acceptedAs(made);
    accepted.set(child, { checker: made.checker, checkerName: made.checkerName, description: made.description, confidence: null, deepPass: false, elapsedMs: null });
    putFirst(session, child.id);
  }
  drawResult();
  select(child.id);
  announce(made.checker ? `Decoded: ${preview(made.text, 140)}` : `Added ${preview(made.text, 80)}`);
  persist();
}

/** Makes `id` the main answer. Only the contents of a token stay before it. */
function putFirst(session: Session, id: number): void {
  const first = session.identity?.kind === "text" ? session.answers.slice(0, 1) : [];
  session.answers = [...new Set([...first, id, ...session.answers])];
}

async function runFrom(node: SessionNode): Promise<void> {
  const s = shown;
  if (!s || search) return;
  const text = await whole(s.tree, node);
  if (text === null || search || s !== shown) return;
  if (Array.from(text).length > INPUT_LIMIT) {
    panel.say(`This text is too long: Ciphey takes up to ${INPUT_LIMIT.toLocaleString("en")} characters.`);
    return;
  }
  s.options = { ...s.options, wordlist: currentWords() };
  start(s, node.id, text);
  panel.say("Decoding…");
  drawResult();
}

// --- Searching --------------------------------------------------------------------------------

interface Search {
  id: number;
  shown: Shown;
  graft: Graft;
  request: Extract<DecodeRequest, { type: "decode" }>;
  started: number;
  expanded: number;
  memoryBytes: number;
  frame: number;
  found: SessionNode[];
  /** What Ciphey said at the search's end, if it got there. */
  report: SearchReport | null;
  /** The seconds it may take. */
  timeout: number;
  /** If the page started it, since the last one only knew English: the answer that one had. */
  again: { was: SessionNode | null } | null;
}

/** Each text's last search, and who accepted each answer, for the details. The history doesn't keep them. */
const searches = new WeakMap<Session, SearchFacts>();
const accepted = new WeakMap<SessionNode, Accepted>();

function searchFacts({ session }: Shown): SearchFacts | null {
  const last = searches.get(session);
  if (!last) return null;
  if (search?.shown.session !== session) return last;
  return { ...last, running: true, elapsedMs: performance.now() - search.started, tried: search.expanded };
}

const engine = new EngineClient<DecodeRequest, DecodeEvent>(cipheyWorker, "Ciphey");
let decoders: DecoderInfo[] = [];
let ready = false;
/** Whether Ciphey was ready before: a new worker says so again. */
let started = false;
let loadError: string | null = null;
let search: Search | null = null;
/** Whether the search waits for Ciphey to load. */
let waiting = false;
let nextId = 1;
/** A search told to stop, and the timer that restarts the worker if it doesn't answer. */
let cancelling: number | null = null;
let cancelTimer = 0;

engine.on((event) => {
  switch (event.type) {
    case "ready":
      ready = true;
      loadError = null;
      settleLoad();
      decoders = event.decoders;
      performance.mark("ciphey-ready");
      if (!started) clip.start();
      void languages.load();
      started = true;
      if (search && waiting) {
        waiting = false;
        // The time limit starts when Ciphey starts searching, not while it downloads
        search.started = performance.now();
        engine.post(search.request);
      }
      return;
    case "update":
      if (search && event.id === search.id) onUpdate(search, event.update);
      return;
    case "cancelled":
      if (event.id === cancelling) {
        window.clearTimeout(cancelTimer);
        cancelling = null;
      }
      return;
    case "error":
      if (event.id === null && !ready) {
        loadError = event.message;
        settleLoad();
        waiting = false;
        if (search) finish("error", { message: event.message, kind: event.kind, load: true });
      } else if (search && (event.id === search.id || event.id === null)) {
        finish("error", { message: event.message, kind: event.kind, load: false });
      }
      return;
  }
});
engine.start();
languages.on(() => {
  // A search that is running has judged some texts for English only. One that waits hasn't begun
  if (languages.packs && search && !waiting) {
    const { shown: s, graft, request, timeout, again, found } = search;
    start(s, graft.from, request.input, timeout, again ?? (found[0] ? { was: found[0] } : null));
  }
  if (!shown) return;
  if (view === "result") {
    drawResult();
    // A search that is still running says so at its end
    if (languages.failed && shown.session.englishOnly.length && !search) announce(ENGLISH_ONLY);
  }
  void searchTheRest(shown);
});
// pyWhat answers first, so it loads with the page too
identifier.start();

function start(s: Shown, from: number, text: string, timeout = s.options.timeout, again: Search["again"] = null): void {
  if (search) cancel(false);
  s.error = null;
  s.note = null;
  s.missing = false;
  s.session.possible = [];
  s.session.ending = null;
  const request: Search["request"] = { type: "decode", id: nextId++, input: text, options: { ...s.options, timeout }, memoryLimit: MEMORY_BUDGET };
  search = { id: request.id, shown: s, graft: new Graft(s.tree, from), request, started: performance.now(), expanded: 0, memoryBytes: 0, frame: 0, found: [], report: null, timeout, again };
  const { wordlist, ...options } = s.options;
  searches.set(s.session, { ...options, timeout, wordLists: listsOf.get(wordlist) ?? [], from, running: false, elapsedMs: 0, tried: 0, note: null });
  waiting = !ready;
  if (ready) engine.post(request);
  else if (loadError) restartEngine();
  tick();
}

/** Searches in every language what was only searched for English, unless something else is going on. */
async function searchTheRest(s: Shown): Promise<void> {
  const { session, tree } = s;
  const node = session.englishOnly.map((id) => tree.get(id)).find((n) => n !== undefined);
  if (!node || !languages.packs) return;
  const text = await whole(tree, node);
  if (text === null) session.englishOnly = session.englishOnly.filter((id) => id !== node.id);
  if (text === null || search || identifying || s !== shown || !session.englishOnly.includes(node.id)) return;
  const inToken = session.identity?.kind === "text" && node.id === 0;
  start(s, node.id, text, inToken ? Math.min(s.options.timeout, TOKEN_SECONDS) : undefined, { was: answerOf(session) });
  drawResult();
}

/** Moves the clock on while the search runs. */
function tick(): void {
  if (!search) return;
  const { timeout } = search;
  const elapsed = performance.now() - search.started;
  // A decoder that has started finishes even if the time limit passes meanwhile
  const late = elapsed >= timeout * 1000;
  // The end of the wait for Ciphey isn't known; the end of the search is
  progressWait.hidden = !waiting;
  progressBar.hidden = waiting;
  const part = Math.min(1, elapsed / (timeout * 1000));
  // Twenty steps, so a screen reader isn't told of every frame
  if (!waiting) progressBar.value = Math.round(part * 20) / 20;
  const doing = search.again ? "Searching in every language…" : "Decoding…";
  const tried = search.expanded ? `${doing} ${plural(search.expanded, "text")} tried` : doing;
  const text = waiting ? "Loading Ciphey…" : late ? "Finishing the last step…" : tried;
  if (progressText.textContent !== text) progressText.textContent = text;
  search.frame = requestAnimationFrame(tick);
}

function onUpdate(s: Search, update: SearchUpdate): void {
  s.expanded = update.expanded;
  s.memoryBytes = update.memoryBytes ?? s.memoryBytes;
  s.report = update.report ?? null;
  s.graft.add(update.nodes);
  for (const r of update.results) {
    const node = s.graft.addResult(r, acceptedAs(r));
    accepted.set(node, { checker: r.checker, checkerName: r.checkerName, description: r.description, confidence: r.confidence, deepPass: r.deepPass, elapsedMs: r.elapsedMs });
    // What the reader asked for now goes before an older answer
    if (s.found.length === 0) putFirst(s.shown.session, node.id);
    if (!s.found.includes(node)) s.found.push(node);
  }
  if (s.report?.onlyCrib && s.found[0]) s.found[0].weak = true;
  if (s.shown === shown) {
    if (update.results.length) drawResult();
    else if (update.nodes.length) graph.refresh();
  }
  if (update.status === "running") return;
  finish(({ decoded: "found", not_found: "nothing", timed_out: "timed_out", memory_full: "memory" } as const)[update.status]);
}

/**
 * Stops the search. The worker stops between two steps; a step can run long (a slow
 * decoder on a big input), so if the worker hasn't answered in 300 ms it's restarted.
 */
function cancel(say = true): void {
  if (!search) return;
  const { id } = search;
  if (!waiting && ready) {
    cancelling = id;
    engine.post({ type: "cancel", id });
    window.clearTimeout(cancelTimer);
    cancelTimer = window.setTimeout(() => {
      if (cancelling === id) restartEngine();
    }, 300);
  }
  waiting = false;
  finish("stopped", null, say);
}

/** Starts a fresh worker. A search the old one hadn't got to starts again on the new one. */
function restartEngine(): void {
  ready = false;
  loadError = null;
  cancelling = null;
  window.clearTimeout(cancelTimer);
  waiting = search !== null;
  engine.restart();
}

function finish(ending: Ending, error: Shown["error"] = null, speak = true): void {
  const s = search;
  if (!s) return;
  cancelAnimationFrame(s.frame);
  search = null;
  const hadFocus = document.activeElement === byId("stop");
  const { session } = s.shown;
  const contents = session.identity?.kind === "text" ? answerOf(session) : null;
  const elapsed = performance.now() - s.started;
  session.ending = s.found.length ? "found" : contents ? "identified" : ending;
  // Under a token's contents, one line about the crib is enough
  if (!contents) session.possible = (s.report?.nearMisses ?? []).filter((m) => m.matchesCrib).map((m) => ({ text: m.text, chain: chainOf(m.path) }));
  // Its first step reads the token, so after that it is known
  s.shown.missing = contents !== null && s.graft.from === 0 && s.expanded > 0 && !s.found.includes(contents);
  s.shown.error = s.found.length ? null : error;
  s.shown.elapsedMs = elapsed;
  const early = {
    stopped: `The search was stopped after ${duration(elapsed)}.`,
    memory: `Ciphey stopped after ${duration(elapsed)} to stay within the browser’s memory.`,
    timed_out: `The time limit of ${plural(s.timeout, "second")} ended the search.`,
    error: error?.message ?? null,
  };
  s.shown.note = s.found.length && ending in early ? early[ending as keyof typeof early] : null;
  const first = s.found[0];
  const was = s.again?.was ?? null;
  // The line about the crib says what changed for a token
  const same = s.again !== null && (contents !== null || (first ?? null) === was);
  // (one that was stopped may still have found it)
  if (s.again && !same && (first || ending !== "stopped")) s.shown.note = [nowInEveryLanguage(first !== undefined, was !== null), s.shown.note].filter(Boolean).join(" ");
  // Whoever stops a search doesn't want it again
  if (ending === "stopped") session.englishOnly = speak ? [] : session.englishOnly;
  else {
    const rest = session.englishOnly.filter((id) => id !== s.graft.from);
    session.englishOnly = languages.packs || error ? rest : [...rest, s.graft.from];
  }
  searches.set(session, { ...(searches.get(session) as SearchFacts), elapsedMs: elapsed, tried: s.expanded, note: s.shown.note ?? error?.message ?? null, ...(s.report && { report: s.report }) });

  // A crashed module can't search again, and one that grew its memory can't give it back:
  // start a fresh one for the next search
  if (error?.kind === "crash" || error?.kind === "memory" || ending === "memory" || s.memoryBytes > FRESH_WORKER_ABOVE) restartEngine();

  if (s.shown === shown) {
    drawResult();
    if (hadFocus) byId("result-title").focus({ preventScroll: true });
    const { title } = nothing(s.shown, ending);
    const from = s.graft.from;
    const found = first ? (first.id === from ? `Nothing left to decode: ${first.plain}.` : `Decoded: ${preview(first.text, 140)}`) : title;
    if (from !== 0) panel.say(error?.message ?? found);
    // An error notice is an alert, which a screen reader says by itself
    if (speak && !error && !same) {
      const missing = languages.failed && session.englishOnly.length ? ` ${ENGLISH_ONLY}` : "";
      const answer = (first ? `${headline(s.shown).title}: ${preview(first.text, 140)}` : title) + missing;
      if (s.shown.missing) announce(cribMissing(s.shown.options.regex, session.answers.length > 1));
      // The contents of a token were announced before its search
      else if (!contents || from !== 0) announce(answer);
    }
  }
  persist();
  if (shown) void searchTheRest(shown);
}

byId("stop").addEventListener("click", () => stop());

// --- Sharing ----------------------------------------------------------------------------------

function shareButton(s: Shown, id?: string): HTMLElement {
  const { input: text } = s.session;
  const tooLong = Array.from(text).length > MAX_SHARE_CHARS;
  return h(
    "button",
    {
      type: "button",
      class: "button",
      id,
      disabled: tooLong,
      "data-tip": tooLong ? `Texts over ${MAX_SHARE_CHARS.toLocaleString("en")} characters are too long for a link` : null,
      onclick: () => {
        const { timeout, regex, sensitivity, topResults } = s.options;
        const answer = cardNode(s);
        shareInput.value = shareUrl(text, answer.parent === null ? null : answer.text, {
          timeout: timeout === DEFAULTS.timeout ? null : timeout,
          sensitivity: sensitivity === "medium" ? null : sensitivity,
          all: topResults,
          crib: regex,
        });
        shareDialog.showModal();
        shareInput.select();
        // Its start says where the link leads
        shareInput.scrollLeft = 0;
      },
    },
    icon("share"),
    "Share…",
  );
}

byId("share-close").addEventListener("click", () => shareDialog.close());
byId("share-copy").addEventListener("click", async () => {
  const ok = await copyText(shareInput.value);
  if (ok) shareDialog.close();
  if (ok) notify("Link copied.");
  else announce("Couldn’t copy the link");
});

/** A shared text stays in the address bar only while it's on the page. */
function dropSharedHash(): void {
  if (location.hash.length > 1) history.replaceState(null, "", location.pathname + location.search);
}

/** Opens a shared link, if this is one: its options are for this text only. */
function openShared(): boolean {
  const fields = decodeHash(location.hash);
  const shared = fields.get("input");
  if (!shared) return false;
  input.value = shared.slice(0, MAX_INPUT_CHARS);
  submit({
    timeout: intField(fields, "timeout", 1, 60) ?? DEFAULTS.timeout,
    regex: fields.get("crib")?.slice(0, MAX_CRIB_CHARS) ?? "",
    sensitivity: choiceField(fields, "sensitivity", SENSITIVITIES) ?? "medium",
    topResults: fields.get("all") === "1",
    wordlist: currentWords(),
  });
  return true;
}

/** Opens a text that the chat decoded, with its steps. It's in the history once, however often it's opened. */
function openSteps(s: Session): void {
  const kept = past.find(s.id);
  if (!kept && settingsView.settings.keepHistory) past.add(s);
  open(kept ?? s);
}

drawIcons();
const handedOver = pickUp();
if (handedOver) input.value = handedOver.slice(0, MAX_INPUT_CHARS);
inputChanged();
const steps = pickUpSteps();
if (steps) openSteps(steps);
else if (!openShared()) {
  // It was one of the settings before it had this row
  const old = takeOldCrib();
  if (old) cribRow.set({ text: old, isRegex: true });
}
