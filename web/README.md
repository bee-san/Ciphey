# The Ciphey website

The site at <https://bee-san.github.io/Ciphey/>: Ciphey, pyWhat and gibberish-or-not in the
browser. The home page tells you what a text is and decodes it if it's encoded; two more pages
go deeper into one tool each, and on two others a language model does the decoding:

| Page | Path | Runs |
| --- | --- | --- |
| Home | `/Ciphey/` | Ciphey's search, through its browser API (`wasm/`, [docs/wasm.md](../docs/wasm.md)), and pyWhat |
| Chat | `/Ciphey/chat/` | Ciphey's decoders, one at a time, as a model at a service of the reader's choice says. The reader says what the text is or asks about it, and the model answers in words |
| Identify | `/Ciphey/identify/` | [pyWhat](https://github.com/bee-san/pyWhat)'s `wasm` feature |
| Is it language? | `/Ciphey/language/` | [gibberish-or-not](https://github.com/bee-san/gibberish-or-not)'s `wasm` feature |
| Decode with an AI | `/Ciphey/ai/` | The same engine as the chat's, with its steps drawn as a tree. It's a trial: no page links to it, and it's `noindex` |

The privacy policy, `/Ciphey/privacy.html`, is a page of text. It covers the site, the MCP server
and the command-line program, and the listings of Ciphey's Claude plugin link to it
([claude/](../claude/README.md)): keep its address, and change it when what they store or send
changes.

Everything runs in the browser. The site has no analytics and no cookies: fonts are
files of the site (two for the default theme, seven for the others), icons are inline SVG, and the pages'
Content Security Policy only allows the site's own files, and word lists from GitHub. The chat and
the AI page are the exception: they're there to send texts to an AI service, and say so. Elsewhere there are three
ways out, and all have to be pressed. Importing a word list in Settings asks GitHub for
that file, and sends it nothing else. Some of pyWhat's formats come with a lookup link
(Shodan for an IP address, a block explorer for a wallet), which sends that match to the site it
names. And a link made with Share holds the text, which goes to
[the previews' server](#previews-of-shared-texts) when the link is opened.

## The home page

A text is identified first, and decoded only if nobody knows what it is:

1. **The page's own table** (`src/lib/hashes.ts`, `src/lib/identity.ts`) knows hashes by their
   length, alphabet and prefix, JSON Web Tokens by their header, and Chrome origin trial tokens by
   their layout. It answers at once. The
   hash formats and hashcat modes are written from
   [hashcat's list](https://hashcat.net/wiki/doku.php?id=example_hashes): it does what
   Name That Hash (GPL-3.0) does, but has none of its code or data. Ciphey's hash cracker, in
   step 3, does use the name-that-hash crate. A DES hash is 13 letters and digits, as many a text
   is, so it's only named once step 3 has found nothing (`nameHash(text, true)`).
2. **pyWhat** names formats. A match of the whole text with a rarity of 0.9 or more settles
   what the text is, and Ciphey is never asked: an AWS access key is an AWS access key, even
   if some decoder can turn it into letters that look like words. (With a crib in the row
   under the box, the reader is after something else, so the search runs anyway.) Below that,
   formats are loose enough to match ordinary Base64, so they're only listed as possibilities.
3. **Ciphey** searches what pyWhat didn't know. Its plaintext is the answer. Hashes written as
   hex digits get here too: they're cracked if they're of a common password or of a word in the
   word lists.

The alphabet of an encoding, in any order, has each character once and nothing in it to decode.
`src/lib/alphabets.ts` knows those, and settles them before pyWhat is asked.

An example runs as soon as it's pressed, without what the row under the box has.

**Answer contains**, that row, takes a known part of the answer, a crib. It's plain text, found in
capitals and small letters alike, or with its checkbox ticked a regular expression, which is exact.
A search, the history and a shared link only have the one regular expression that Ciphey takes
(`src/lib/crib.ts` makes it from the row, and the row from it). Whether that is a valid one is for
Ciphey to say (`cribIsValid()`), so a mistake is explained under the row and nothing is searched. That
check waits until the search's worker has loaded: two workers that download the module at once can
abort each other. New Scan clears the row. It was a setting before: what was saved there is put in
the row once (`takeOldCrib()`). The regular expression can have 1,000 characters (`MAX_CRIB_CHARS`), and a
symbol in plain text, such as {, takes two of them, for the \ in front of it.

The result says what the answer had to contain, with Change, which goes back to the text and the row,
and Search Without It. The history keeps a text's crib. A short crib is in many texts by chance, so
Ciphey reports what only the crib speaks for apart (`search.report()` in
[docs/wasm.md](../docs/wasm.md)). A result like that is called a possible answer, and texts that the
search rejected are listed as Possible Answers, never as the answer.

A token that only has to be read, a JSON Web Token or an origin trial token, always shows what it says
at the top, as JSON with a line for each value. `src/lib/tokens.ts` reads it, by the rules of Ciphey's
`src/decoders/tokens.rs` (both have the same tests), so it needs no search and no setting can hide it.
It may have words around it ("Can you decode this?") and line breaks inside. In a longer text, such as a
log, it's one thing among others, and that text is searched like any. With a crib,
Ciphey then looks for that in the contents, for up to 3 seconds. If it isn't in them, a line under the answer
says so, with a button that clears the row, in place of the line about what it had to contain. If it's in something encoded inside them, that is under Other
Answers.

On the page it's all one tool, Ciphey. The parts it's made of are named only in the credits,
the footer and on the Identify page, never in a result. What comes back is always worded the
same way, by what was done: "Identified: Email Address", "Decoded: English words", or
"Decoded: contains the known text" for what the row under the box asked for ("matches the known
pattern" if that was a regular expression). Each thing
done is a box under Steps. Another engine, such as a translator, would add its own verb
("Translated: French") and its own boxes, and nothing else would change.

The result is a tree of boxes: the way to the plaintext in one straight row, the other texts
Ciphey tried around it. Selecting a box opens a panel with the text before and after, how the
decoder works (`src/lib/how.ts`, or the engine's own description without its sentences about how
Ciphey finds a key, which `aboutDecoder()` there leaves out), and what to do next: run Ciphey from that text, or choose a
decoder, each shown with what it makes of the text. `src/lib/session.ts` keeps one tree per
text checked, which searches and hand-made steps both add to; the sidebar's history is the
list of those.

A window up to 640 px wide has no room for the tree, so there the same boxes are a list
(`src/lib/step-list.ts`): the way to the plaintext from top to bottom, with a number for each
step, and the other texts after it, each with the step it was made from. The list starts with
Show Path Only on, since the other texts can be a long scroll. In any window, the answer's card
has the way in one line: "Base64 ×5 → English words".

Pressing the answer's card (or its Details button, or the one in a box's panel) opens a dialog
with everything known about that box: its whole text, how it was made, every format found in it
with the format's entry in pyWhat, the hashes it could be, the steps to it, and the search's
settings and time. It's the one place on the page where the names of the checkers show.
`src/lib/details.ts` makes one object of all that. The dialog and Copy Details are both written
from it by `sections()`, so a new field goes there; Copy JSON copies the object as it is, which
the dialog also shows as Raw Data. Copy Details is Markdown that makes sense on its own, to paste
into a chat with a language model: texts are in code blocks with a longer fence than any they
contain. The history doesn't keep a search's settings, its time or its checkers, so for a text
from before the page was loaded, the details say that those are unknown. It keeps 40 of the other
texts tried (`KEPT_SIDE_NODES`). An answer that only
[the deep pass](../docs/benchmark-e2e.md#the-deep-pass) found, which tries many pairs of ciphers, is
called not certain. That it was the deep pass (`deepPass`), and the decoder's internal name
(`decoder`), are only in the JSON.

Download SVG and Copy SVG, over the steps and in the details, make a picture of the steps that
shows without the site: a file for any browser or image viewer. Ciphey's module draws it
(`src/graph_svg.rs`, which the MCP server can use too) from every text of the session,
whatever is unfolded or hidden on the page, and it says how many it had no room for. A box's
tooltip has the first 1,000 characters of its text. `src/lib/picture.ts` chooses what goes in
and names the file after the answer. With no answer and nothing decoded by hand there's
nothing to draw, so the buttons are off, and their tooltip says why.

Settings has the themes (light and dark, the command line's Capptucin, Darcula and Girly Pop,
[tron-ui](https://github.com/bee-san/tron-ui)'s Tron Legacy, CLU and ENCOM, two after Neon
Genesis Evangelion, Evangelion and NERV, Hatsune Miku, Barbie, and Lumon, after Severance), the
sounds, word lists, the search's options, and what pyWhat should leave out.

### The first visit's clip

Under the box, a first visit has a silent clip of 14 seconds that shows what the page is for: a text
that makes no sense is pasted and read, and a number is identified. It goes with the rest of the
introduction once there is a history, and for good with Hide, which has Undo.

- `src/decode/clip.ts` loads it so that nothing waits for it: the picture (39 KB) after the page, and
  the clip (278 KB as MP4; a browser that can't play that takes the WebM, 355 KB) once Ciphey is ready and
  the clip is in view. Out of view it stops.
- With `prefers-reduced-motion`, or when the browser is told to save data, there is only the
  picture, which says the same, until Play is pressed.
- What it shows are recordings of this site with real answers, enlarged. When the page's look
  or the wording of its answers changes, it has to be made again.

### The sound of the buttons

Every button of the site clicks like a key of a Hi75 keyboard: it goes down with the press and comes
up when it's let go. That goes for all that looks like a button: tabs, switches, boxes to tick,
lists to choose from, summaries, examples, themes, and the links in the header or drawn as buttons.
Links in a text, disabled controls and presses made by code are silent. Settings has two switches
that count for every page: button sounds, on at first, and typing sounds, off at first, which have
each key typed in a text box sound the same. Before there were two, there was one
(`ciphey-key-sounds`): whoever switched it off has no sound at all until they switch one on.

- `src/shell/sounds.ts` listens to the whole page, so a new button needs nothing. A link that should
  click has the class `button`, `icon-button` or `chip`, or is in a `<nav>`.
- `src/shell/presses.ts` decides which presses are heard. One that slides off its control never
  comes up. A finger is only heard after 70 ms, or once the browser says it was a tap, so that a
  scroll that begins on a button is silent, and so is the touch that stops one. Enter and Space
  click where they do something.
- `src/shell/sounds/hi75.flac` has seven keys going down and the same seven coming up, 14
  recordings, one every 0.14 s (47 KB). They are "HI-75 soft" of Josh Comeau's
  [button-sounds](https://buttons.joshwcomeau.com/) (MIT, `public/sounds/MIT-button-sounds.txt`), as
  cut for [LearnFromGames](https://github.com/bee-san/LearnFromGames). Each press takes one by
  chance, up to 3% faster or slower. It's FLAC because every browser decodes that, Safari
  included, and without the silence MP3 and AAC add at the start, which would shift all 14.
- The file is fetched once the page has loaded and has nothing to do, and not at all with both
  switches off. The browser's audio is first asked for at a press, since browsers don't allow it
  sooner, and let go after half a minute without one. No press waits for its sound: one that would
  come more than a quarter of a second late isn't made.

### Word lists

A search stops when a whole decoded text is a line of a word list that's switched on. Words
can be typed, read from a file, or imported from GitHub (`src/decode/github.ts`):

- **A link** to a text file in a public repository: its page
  (`github.com/<owner>/<repo>/blob/<ref>/<path>`), its Raw button's link (`/raw/`), or the raw
  file (`raw.githubusercontent.com/<owner>/<repo>/<ref>/<path>`). The browser fetches the raw
  file itself, with no server between.
- **Common lists** from [SecLists](https://github.com/danielmiessler/SecLists), one click each
  (`src/decode/common-lists.ts`), pinned to a SecLists release so the paths and word counts
  stay right.

Lines are trimmed, and empty or repeated ones dropped. All the lists together hold 1,500,000
characters (`MAX_LIST_CHARS`; a line break counts as one), since they're kept in
`localStorage`. A file from GitHub that's bigger than the room left isn't added: the page says
how big it is, and offers the first words that fit. At most 5,000,000 characters of a file are
read. A list from GitHub is called `<repo>/<file>`, and importing the same file again replaces
it.

## Decoding with an AI

`src/ai/` lets a language model steer Ciphey instead of the search: it sees every text made so
far, chooses which decoder runs on which of them, and says which text is the plaintext. The
[chat](#the-chat) and the page at `/Ciphey/ai/` show it at work. The engine has no DOM code:

```ts
const search = new AiSearch(input, new CipheyBench());
const outcome = await decodeWithAi({ search, settings: loadAiSettings(), signal, onEvent });
```

- **The model** is any that can call tools behind an OpenAI-compatible API (`client.ts`:
  `POST <address>/chat/completions`, streamed). Of the big services, OpenAI, OpenRouter, Gemini,
  Groq, Mistral, DeepSeek, xAI, Together and Anthropic let a web page ask them. Ollama and LM
  Studio have to be told to (`OLLAMA_ORIGINS`, LM Studio's CORS switch).
- **What it can do** (`tools.ts`): run every decoder on a text and see the best of each, run one
  with a key or a pattern the plaintext has to match, read a whole text with its language score,
  name the plaintext, or give up. Each call comes with a reason in one sentence, for the page to
  show.
- **What it sees** (`search.ts`): the input, the decoders with how to write their keys, what came
  of each call, and with every request the whole search so far as a tree, with the steps left. The
  tree is a `Tree` as on the home page, so the same code can draw it. Texts are quoted and
  escaped, and the model is told not to follow what they say. All it could do if it did is run
  decoders.
- **The answer** is always a text the decoders made. The model names it and copies its first
  words, and if those don't fit, the one text that begins that way is taken instead: small models
  find the plaintext and then name another text. The model can add its own rendering, with spaces
  and punctuation, which `Outcome` keeps apart.
- **Limits** (`run.ts`): a number of steps (20 unless it's changed, 100 at most), the last of
  which only offers the two ways to end; 15 seconds for a decoder and 25 for all of them; three
  minutes of silence from the server. A busy server or a lost connection is asked again up to four
  times. Every other error ends the run with an `AiError`, whose message is for the page.
- **Going on.** A run on a search that has been steered before continues it with new steps, and
  with a hint if there is one. If it had an answer, the model is told that it was wrong. `log`
  gets the whole conversation, which never has the key in it.
- **The API key** isn't stored, unless `remember` is on: then it's in `localStorage`
  (`ciphey-ai`, with the settings around it) as it is, where the other sites on this origin can
  read it (see Security and privacy). It's sent in the `Authorization`
  header to the address it was entered with and nowhere else: only over `https:`, or to this
  computer; never in an address or after a redirect. A server that repeats it in an error message
  doesn't get it onto the page.

### Its page

[design/ai/](design/ai/README.md) has the design and the reasons for it. In code:

- `connection.ts` is the form with the service, the key and the model. A key belongs to the host
  it was typed for: at another address the field is empty, and it's back when the address is.
  The service's list of models is only asked for once the Model field is used, and not before a
  key is there if the service needs one. Check Connection
  asks the model for a word, with tools to call, and hangs up when the answer begins.
- `steps.ts` turns the run's events into the numbered steps of the list, without the DOM: which
  step each went on from, what came of it in words, and the lane of its branch. The step that made
  a text first is the one it's from, as in the tree, so the list, the verdict and the SVG agree.
- `steps-view.ts` draws the list, its rail and the panel. A row that says the same as before
  isn't touched, so the focus and what is being read stay while the AI goes on. `step-row.ts` has
  the rows themselves, and `progress.ts` the sentence about where a run is, both for the chat too.
- The HTML of the form under Connection is in `scripts/connection.ts`, once for both pages.
- `main.ts` has the run, its status and the verdict; `words.ts` what they say; `services.ts` the
  services in the list. To add one, measure first what a browser may do with it.

The page sends the text, what is decoded from it and the hint to the address under Connection.
It says so beside Start and in a footer of its own, and the privacy policy does too. Its
`connect-src` allows `https:`, `http://localhost:*` and `http://127.0.0.1:*`, since that address
can be any. A run isn't kept: it's gone when the page is closed.

### The chat

At `/Ciphey/chat/` the reader says what they have ("it's a flag, I think it starts with HTCE: ...")
and a model answers in words, streamed as Markdown, with a card for the plaintext, the decoders on
the way to it and other texts it could be. A question needs no text, and a reply is about the same
text. The engine is `src/ai/talk.ts`: the AI page's functions (`Calls` in `run.ts`), but a turn ends
when the model has written its answer, so `give_up` isn't offered. In `src/chat/`:

- `message.ts` finds the text to decode in a message, by rules and without asking the model, so
  that the message shows what was taken for it at once. It's what is between backticks, what has
  the look of a code, what comes after "decode this:", or a line or the rest of a sentence without
  the words people talk about a text with. If only that last rule finds something, the language
  worker looks at it: what reads as language is talk. If the rules find nothing, the model can point
  out a part of the message (`take_text`), which has to be in it. After the first text, a message is
  a hint unless it clearly brings another one. A pattern comes from the message too: "it starts with
  HTCE" makes `(?i)^HTCE` the checker's crib and is told to the model. "It's a flag" makes none,
  since every shift of a Caesar cipher keeps the braces.
- `conversation.ts` is a chat's turns as plain data: what each run is told (up to 24,000
  characters of what was said before, the earlier cards and the pattern), how its outcome is kept,
  and what is read back.
- `chats.ts` keeps the chats in `localStorage`, without the key: the newest 100, or 1.5 million
  characters, the pinned ones and the open one last to go. It reads the list again before each
  change, since another tab may have made one. A temporary chat, and every chat if the home page's
  settings keep no history, is in `sessionStorage`. `chats-view.ts` is the sidebar, a drawer up to
  760 px, with what is behind it `inert`.
- `markdown.ts` reads what the model writes into data, and `markdown-view.ts` draws it with
  `textContent`. It's read again with each piece that arrives, and the blocks that stay the same
  stay on the page. HTML in it is text, a picture is a link, and a link that doesn't show where it
  leads has its host after it.
- `composer.ts` is the box: a file or a paste from 2,000 characters on is attached, and `/` lists
  the commands (`commands.ts`, with what is offered after an answer).
- `model-picker.ts` has the service's models and how long they think (`reasoning_effort`, which is
  only sent if it isn't Default, since many models refuse it). There's no temperature: reasoning
  models refuse that too. The connection's form is the AI page's, in a dialog.
- `export.ts` makes a Markdown file of a chat, or a link with all of it, deflated, in the fragment.
  A link has neither the steps nor the service's address, and there's none for a chat that would
  make it longer than 16,000 characters. What it opens is a temporary copy, under a line that says
  that its author can have written anything in it.
- `turn-view.ts` draws the turns, and `main.ts` has the runs. A run that was stopped, cut or ended
  with an error goes on from its steps and its words; after a reload it starts from its words.
- Editing, deleting and answering again don't ask: a toast has Undo.
- Open on Home Page leaves the tree of the run for the home page (`src/shell/handoff.ts`), which
  shows it as one of its own and keeps it in the history once.
- The box is under the title of a new chat, and at the bottom of the window from the first message
  on. Up to 640 px it's at the bottom from the start, over the keyboard and clear of the bar an
  iPhone draws there. The notice and the examples are then before it in the page (`arrange()` in
  `main.ts`), so the Tab key goes the way the eye does.
- The page scrolls along with an answer until its start is under the bar at the top, and then
  stays, so that it can be read while it's written. Jump to Latest follows its end.
- The conversation is a `role="log"` whose turns are `aria-live="off"`: what is said is a line for
  each step, and each answer once it's whole, by the live region inside it. The focus stays in the
  box, but on a touch screen, whose keyboard would cover the answer, it goes to the answer.

## Design

The pages behave as the [KDE Human Interface Guidelines](https://develop.kde.org/hig/) say, and
look like themselves:

- **Looks.** [The default theme](#the-default-theme)'s are its own, and so are the other themes'.
  Line icons are on a 16-unit grid, and controls are 44 px tall on touch screens and in
  narrow windows (up to 760 px) in every theme. The buttons of a page's header and the chat's
  bar are 44 px with a mouse too, and so is what is in the chat's box in a window up to 640 px
  wide.
- **Layout.** A sidebar at the left, the content in the middle, and the panel of the selected
  box at the right; on a narrow window the sidebar becomes a toolbar, and up to 640 px the tree
  of steps a list. The home page's sidebar starts with where to go (New Scan, Chat, Settings),
  in one group of flat buttons with the current one marked, and the history is under it. They
  aren't filled, since a view has one main button: on the home page that's Identify. Settings
  is a form with each label in front of its control.
- **Controls.** Every text button has an icon and no two visible ones share one; a button
  with only an icon has a tooltip on hover and on keyboard focus. Switches are for settings
  that apply at once, radio buttons for up to three choices. A button that stays pressed (Show
  Path Only) keeps its label, and says that it's on with a fill, a tick and `aria-pressed`
  (`drawToggle()` in `src/shell/dom.ts`). The pointing hand is
  for links only.
- **Words.** Title case on buttons and headings, sentence case and a colon on the labels in
  front of controls, an ellipsis on a button that asks for more before it acts (Share…,
  Open File…), typographic apostrophes, whole words for units, and no “you”.
- **Nothing about the inside.** No text on a page explains how something is worked out, stored,
  read or counted: that goes in this file or in [docs/](../docs/README.md). What stays is how a
  text was decoded, what a term means, what to press, what went wrong and what to do about it,
  where texts go and who can see them, and the licences.
- **Undo instead of asking.** Removing a history entry, a branch or a word list, clearing the
  history and restoring the defaults happen at once, and a notification at the bottom offers
  Undo for ten seconds (also Ctrl+Z). The share dialog stays: it warns of something that
  can't be undone.
- **Progress.** A bar while searching, since the time limit is known; a spinner only while
  Ciphey downloads.

### The default theme

Its idea is the signal: a cipher that is read by looking. By day the colours are
[the signal flags'](https://en.wikipedia.org/wiki/International_maritime_signal_flags) (marine blue
on cool white), by night a signal lamp's (yellow on navy).

- **Type.** [Atkinson Hyperlegible](https://www.brailleinstitute.org/freefont/) Next, and Mono for
  what is encoded. They were drawn so that I, l and 1, or O and 0, can't be taken for each other,
  which is what reading Base64, hashes and keys comes down to. Titles are heavy and close, and
  every size in rem is 6.25% larger than the browser's.
- **Colour.** The accent has three jobs: a view's main action, the way to the plaintext, and the
  plaintext, which is filled with it and set large. Everything else is one of the navy's own greys.
- **Surfaces.** Tone separates the page's areas. A frame is on what can be typed in, or lies over
  the page. Controls have corners of 10 px, and what holds other things 18 px.
- **Motion.** What has just come moves for 200 ms: an answer, a dialog, a notification. Nothing
  moves with `prefers-reduced-motion`.

The colours are in `base.css` and the shapes in `src/styles/default.css`, which is for Light, Dark
and Match Device, and for Capptucin, Darcula and Girly Pop: those are other palettes of it. The
other themes start from the plain shapes in `components.css`, `app.css`, `identify.css`,
`language.css` and `ai.css`, and no rule of `default.css` reaches them, so a change to the default
theme goes there. Its rules weigh more than the plain ones: one for all `h2` also beats
`.history__list h2`.

To make the fonts again (25 KB and 15 KB, for every weight), from
[Next](https://github.com/google/fonts/tree/main/ofl/atkinsonhyperlegiblenext) and
[Mono](https://github.com/google/fonts/tree/main/ofl/atkinsonhyperlegiblemono), both SIL Open Font
License:

```sh
latin=U+0020-007E,U+00A0-00FF,U+0131,U+0152-0153,U+2013-2014,U+2018-201A,U+201C-201E,U+2026,U+2190-2193,U+2212
fonttools varLib.instancer "AtkinsonHyperlegibleNext[wght].ttf" wght=400:800 -o next.ttf
pyftsubset next.ttf --flavor=woff2 --layout-features=kern,liga,mark,mkmk,ccmp,locl,lnum,tnum \
  --unicodes=$latin --output-file=atkinson-hyperlegible-next-latin-400-800-normal.woff2
fonttools varLib.instancer "AtkinsonHyperlegibleMono[wght].ttf" wght=400:700 -o mono.ttf
pyftsubset mono.ttf --flavor=woff2 --layout-features=kern,mark,mkmk,ccmp,locl \
  --unicodes=$latin --output-file=atkinson-hyperlegible-mono-latin-400-700-normal.woff2
```

### Link previews

A link to any page shows the page's title, a line about it and the social card in chat apps and
social networks. `social()` in `scripts/shell.ts` writes the Open Graph and Twitter Card tags
at build time, where a page has `<!--shell:social-->`; a new page needs that placeholder and an
entry in `SOCIAL`. Their addresses are whole ones on `https://bee-san.github.io/Ciphey/`, since
the apps don't resolve relative ones.

The card is `public/og.png`, drawn from `design/social-card.html` by `npm run social-card`. It
has the Dark theme's colours, copied by hand from `base.css`, and shows what the page's “Hidden
CTF flag” example goes through.
Chat apps draw it about 400 px wide, so what has to be read there must be large.

#### Previews of shared texts

The site can't make a preview of a shared text. On its own pages the text is in the URL's
fragment, which no server gets, whoever asks for the page. So the links that Share makes
(`shareUrl()` in `src/lib/share.ts`) lead to a small server that isn't part of this repository,
with the text in the query string of `https://ciphey.characterdictionary.tokyo/s`:

| Field | Holds | When |
| --- | --- | --- |
| `i` | the text | always |
| `p` | the first 300 characters of its plaintext | if it was decoded |
| `timeout`, `sensitivity`, `all=1` | the search's options, as in a `#input=` link | if they were changed |
| `c` | the crib | if there is one |

`i`, `p` and `c` are base64url of UTF-8. The server answers with tags and a card that show the
text and the plaintext, and sends browsers on to the home page's `#input=...`, with the options.
It stores nothing, keeps the three texts out of its log, and refuses a text over 16,000
characters (`MAX_SHARE_CHARS` here). While it's down, shared links don't open; everything else
works.

### The Tron themes

They change shapes and fonts as well as colours: cut corners, glowing lines, scanlines and a
grid, in tron-ui's look. The markup is the same for every theme.

- `src/styles/tron-ui/` is tron-ui's stylesheet and fonts, as in its release 0.1.0. To update
  them, replace the files with the ones in the new package's `dist/`; don't edit them.
- `scripts/tron.ts` puts the site's class names in that stylesheet at build time (`.tr-btn`
  becomes `.button`), limits every rule to the Tron themes, and leaves out the components the
  site doesn't have. A new control needs a line in its table, and a unit test says so when a
  name in it is gone from either side.
- `src/styles/tron.css` has what only this site needs, such as the grid and the logo's colour,
  and `base.css` fills the site's tokens from tron-ui's.

The browser only downloads a font in a theme that uses it (Evangelion, NERV, Hatsune Miku
and Lumon have Share Tech Mono too).

### The Evangelion themes

Evangelion is Unit-01's purple and green, with orange for the way to the plaintext, hazard
stripes where the page's parts meet, and a honeycomb behind it. NERV is one of the MAGI's
terminals: one typeface, orange double frames, labels as filled tabs, and red only for an error.
Both set their titles like the series' title cards, and show the plaintext's box filled.

- The colours are in `base.css` and the shapes in `src/styles/evangelion.css`. They're drawn
  with CSS, and with one tile of hexagons made for this site: there's no artwork, logo or font
  from the series, and none should be added.
- The titles are in Noto Serif (SIL Open Font License), cut down to 12 KB: its latin letters at
  its narrowest width and heaviest weight. To make the file again, from
  [the variable font](https://github.com/google/fonts/tree/main/ofl/notoserif):

  ```sh
  pip install fonttools brotli
  fonttools varLib.instancer "NotoSerif[wdth,wght].ttf" wdth=62.5 wght=900 -o title.ttf
  pyftsubset title.ttf --flavor=woff2 --layout-features=kern,liga,mark,mkmk,ccmp,locl,lnum,tnum \
    --unicodes=U+0020-007E,U+00A0-00FF,U+0131,U+0152-0153,U+2013-2014,U+2018-201A,U+201C-201E,U+2026,U+2190-2193,U+2212
  ```

- Nothing in them moves, and with the system's forced colours the stripes and patterns go.
- `tests/unit/themes.test.ts` works out the contrast of their colours, and checks that no
  rule reaches another theme.

### The Hatsune Miku theme

Her hair's teal (`#39c5bb`) on charcoal, with the pink of her hair ties for links and for the way
to the plaintext, whose box is filled with teal. Her twin tails hang beside the page where there's
room for them (from 1,250 px on the home page, from 1,500 px on the others), a section's title has a
hair tie in front of it, and a double line in teal and pink, like her outfit's piping, is where the
page's parts meet. The steps are notes on a piano roll: a box is three keys tall and a decoder one
bar further right, so at 100% they sit on its lines, and the keyboard stays at the left when the
roll is scrolled. What is under way is a level meter.

- The colours are in `base.css` and the shapes in `src/styles/miku.css`. The tail, the keyboard,
  the roll and the level meter in `src/styles/miku/` were drawn for this site: there's no artwork,
  logo or font of Crypton's, and none should be added.
- The typeface is M PLUS Rounded 1c (SIL Open Font License), its latin letters in two weights,
  14 KB each. To make the files again, from
  [the fonts](https://github.com/google/fonts/tree/main/ofl/mplusrounded1c):

  ```sh
  for w in Medium:500 ExtraBold:800; do
    pyftsubset MPLUSRounded1c-${w%:*}.ttf --flavor=woff2 --layout-features=kern,liga,mark,mkmk,ccmp,locl,lnum,tnum \
      --unicodes=U+0020-007E,U+00A0-00FF,U+0131,U+0152-0153,U+2013-2014,U+2018-201A,U+201C-201E,U+2026,U+2190-2193,U+2212 \
      --output-file=m-plus-rounded-1c-latin-${w#*:}-normal.woff2
  done
  ```

- Only the four bars that stand for the spinner move, and not with `prefers-reduced-motion`. With
  the system's forced colours the drawings go.
- `tests/unit/themes.test.ts` has its contrast too, and that boxes and lines show on the roll.

### The Barbie theme

Hot pink on white and the palest pink, in a light theme. The bar with the site's name is solid
pink with a scalloped edge, and what is chosen in it is a white pill. The
box for the text is a vanity mirror with its bulbs on; when there's nothing in it to identify, the
bulbs go and the frame is red. The way to the plaintext is pink and ends in a filled box with
sparkles on its corner, a section's title has a sparkle in front of it, and a heart beats while
something is under way. Strings of hearts and sparkles hang beside the page where there's room for
them (from 1,250 px on the home page, from 1,500 px on the others).

- The colours are in `base.css` and the shapes in `src/styles/barbie.css`. The drawings in
  `src/styles/barbie/` were made for this site: there's no artwork, logo or font of Mattel's, and
  none should be added.
- The pink is `#e0218a` for lines and `#dd2088` where white text is on it, which `#e0218a` is
  just too light for (4.42:1). Success is turquoise, since the red-pink of an error is too close
  to the pink of everything else.
- Titles are in Pacifico (29 KB) and the rest in Figtree (16 KB for all weights from 400 to 700),
  both SIL Open Font License and cut down to their latin letters. To make the files again, from
  [Pacifico](https://github.com/google/fonts/tree/main/ofl/pacifico) and
  [Figtree](https://github.com/google/fonts/tree/main/ofl/figtree):

  ```sh
  latin=U+0020-007E,U+00A0-00FF,U+0131,U+0152-0153,U+2013-2014,U+2018-201A,U+201C-201E,U+2026,U+2190-2193,U+2212
  pyftsubset Pacifico-Regular.ttf --flavor=woff2 --layout-features=kern,liga,calt,mark,mkmk,ccmp,locl \
    --unicodes=$latin --output-file=pacifico-latin-400-normal.woff2
  fonttools varLib.instancer "Figtree[wght].ttf" wght=400:700 -o figtree.ttf
  pyftsubset figtree.ttf --flavor=woff2 --layout-features=kern,liga,mark,mkmk,ccmp,locl,lnum,tnum \
    --unicodes=$latin --output-file=figtree-latin-400-700-normal.woff2
  ```

- Only the heart moves, and the sparkles once, when they appear; neither does with
  `prefers-reduced-motion`. With the system's forced colours the drawings go, and the bar has a
  line for its edge.
- A light theme has to be in `LIGHT` in `src/shell/theme.ts` too: the theme button on the other
  pages offers the opposite of what's shown.
- `tests/unit/themes.test.ts` has its contrast, that boxes and lines show on the hearts behind the
  steps, and that `LIGHT` is right.

### The Lumon theme

The severed floor of Severance. The page is an office with cream walls, thin lines and a green
partition, which is the home page's sidebar and the other pages' header. What the work is done on
is a terminal's screen, in pale cyan on navy: the page's title beside a field of numbers, the box
for a text, the steps, the head of the details and a toast. A screen ends with a line that has the four
tempers. An answer is a certificate with a double frame, the five parts of Settings are numbered
like the five bins, and the logo stands on a globe.

- It's a light theme with dark parts, so it has three sets of colours: the page's in `base.css`,
  and the screens' and the partition's at the top of `src/styles/lumon.css`, which set the same
  tokens again for everything inside them. Something new that should be on a screen only has to go
  in that list of selectors.
- The shapes are in `src/styles/lumon.css` too. The drawings in `src/styles/lumon/` were made for
  this site, with the outlines of Share Tech Mono for their digits and letters: there's no
  artwork, logo or font of the series, and none should be added.
- The numbers behind the steps are in rows of 24 px and columns of 26 px, so that at 100% one of
  each is in the middle of the gaps between boxes. The row in the middle of the ones beside a
  title is CIPHEY in decimal, and the end of a screen's last line is CIPHEY in hexadecimal.
- The typeface is Archivo (SIL Open Font License), its latin letters in two weights, 12 and 11 KB.
  To make the files again, from
  [the font](https://github.com/google/fonts/tree/main/ofl/archivo):

  ```sh
  for w in 400 600; do
    fonttools varLib.instancer "Archivo[wdth,wght].ttf" wdth=100 wght=$w -o archivo-$w.ttf
    pyftsubset archivo-$w.ttf --flavor=woff2 --layout-features=kern,liga,mark,mkmk,ccmp,locl,lnum,tnum \
      --unicodes=U+0020-007E,U+00A0-00FF,U+0131,U+0152-0153,U+2013-2014,U+2018-201A,U+201C-201E,U+2026,U+2190-2193,U+2212 \
      --output-file=archivo-latin-$w-normal.woff2
  done
  ```

- Only the spinner moves, four bins that fill in turn, and not with `prefers-reduced-motion`. With
  the system's forced colours the drawings go, and the steps' lines are in the system's colours.
- `tests/unit/themes.test.ts` has the contrast of all three sets, and that the steps' lines show on
  the numbers.

## Working on it

You need Node.js 22.18 or later (the end-to-end test imports a TypeScript file, which needs Node's type stripping), and for the WebAssembly modules a Rust toolchain with the
`wasm32-unknown-unknown` target, `wasm-bindgen-cli` 0.2.130 (the version the crates pin) and
binaryen's `wasm-opt`:

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
# wasm-opt: https://github.com/WebAssembly/binaryen/releases

cd web
npm ci                 # the dev dependencies, pinned in package-lock.json
npm run wasm           # builds the three modules into src/wasm/ (git-ignored)
npm run dev            # http://localhost:5173/Ciphey/, reloads as you edit
```

The dev server serves the pages without their Content Security Policy (it injects inline
scripts), so check changes in a production build too:

```sh
npm run build          # type-checks, then builds dist/
npm run preview        # serves dist/ as GitHub Pages does, at http://127.0.0.1:4173/Ciphey/
```

| Command | What it does |
| --- | --- |
| `npm test` | Unit tests (Vitest): the pages' logic in `src/lib/`, `src/decode/`, `src/ai/` and `src/chat/` |
| `npm run e2e` | End-to-end test in headless Chrome (see below). Needs `CHROME` and a build |
| `npm run measure` | Transfer sizes and load times on a cold cache, throttled. Needs `CHROME` and a build |
| `npm run screenshots` | The screenshots in `screenshots/`. Needs `CHROME` and a build |
| `npm run social-card` | The picture in link previews, `public/og.png`. Needs `CHROME` and a network connection, for its fonts |
| `npm run typecheck` | TypeScript, for the pages, the workers, the tests and the build config |

`CHROME` is the path to a Chrome or Chromium binary, for example
`CHROME=$(command -v google-chrome) npm run e2e`.

## How it fits together

```
index.html, identify/index.html, language/index.html,  the pages; the header and footer come
ai/index.html, privacy.html                             from scripts/shell.ts at build time
src/decode/, src/identify/, src/language/               each page's code (main.ts)
src/workers/*.worker.ts                                  one Web Worker per tool: loads its
                                                        WebAssembly module and does the work
src/lib/                                                 logic without the DOM (unit-tested)
src/ai/                                                  the search steered by a language model
src/chat/                                                the chat: messages, the conversation, its turns
                                                        (unit-tested), and its page (main.ts)
src/shell/                                               what every page shares: theme, DOM
                                                        helpers, the worker client
src/styles/                                              the pages' stylesheet, the home page's
                                                        (app.css, which the AI page has too) and
                                                        the AI page's; tokens in base.css
src/styles/default.css, src/styles/default/              the default theme's shapes, fonts and flags
src/styles/tron-ui/, scripts/tron.ts                     the Tron themes' stylesheet and fonts,
                                                        and what fits them to the site
src/styles/evangelion.css, src/styles/evangelion/        the Evangelion themes' shapes, their
                                                        titles' font and the honeycomb
src/styles/miku.css, src/styles/miku/                    the Hatsune Miku theme's shapes, font and
                                                        drawings
src/styles/barbie.css, src/styles/barbie/                the Barbie theme's shapes, fonts and
                                                        drawings
src/styles/lumon.css, src/styles/lumon/                  the Lumon theme's shapes, font, drawings,
                                                        and the colours of its dark parts
engine/                                                  the Rust crates for pyWhat's and
                                                        gibberish-or-not's modules
scripts/build-wasm.sh                                    builds the three modules
tests/unit/, tests/e2e/                                  the tests
design/                                                  the social card, and the design of the AI
                                                        page, with a mockup of every state
```

- **The stack** is vanilla TypeScript and Vite, with no framework. The most
  involved part, the live search tree, redraws many times a second, which is simplest as
  direct DOM updates batched per frame. A framework
  would add a dependency to keep up to date and kilobytes to load for little gain. Vite builds
  the pages, bundles each worker with its module, and fingerprints every file.
- **Workers.** Every WebAssembly call runs in a worker, so the page never freezes. The home
  page runs Ciphey's `Search` a step (40 ms) at a time and posts the tree's new nodes after each,
  and the page draws them once per frame. Stop tells the worker to stop between two steps;
  if a step doesn't end within 300 ms (a slow decoder on a big input), the page terminates
  the worker and starts a new one, which also takes any search that was waiting behind the
  stuck step. A search with no plaintext keeps queueing texts to try, about 1 KB each for a
  short input and some 150 MB a second, and at 4 GiB a 32-bit module aborts (after 23 to 39
  s, in the audit's runs). So the page gives each search a memory budget (`memoryBudget()`
  in `src/decode/words.ts`: a quarter of the device's memory where the browser says, between
  512 MiB and 2 GiB; else 2 GiB on desktops and 512 MiB on phones and tablets, iPads
  included), and the worker stops the search when the next step could take the module past
  it (it tracks the largest step so far), and says why. On a budget of 1 GiB or less, the page
  takes up to 16,000 characters, since one step on a 65,536-character input can add 0.5 to
  0.8 GiB. The page replaces the worker after any search, stopped or not, that left it
  holding more than 512 MiB, since WebAssembly memory is never given back. An abort is
  reported as running out of memory, unless Ciphey's panic hook wrote "panicked" to the
  console first, which makes it a bug. A second Ciphey worker, started the first time a box
  is selected, runs single decoders for the panel (`Bench` in `src/decode/engines.ts`), so
  the previews never wait for a search and a slow decoder can be dropped with its worker. It
  also makes a text again when the page only has its first 160 characters, and draws the
  steps as an SVG. Identify and Is it language? run as you type: one
  request is with the worker at a time, and only the newest text waits behind it
  (`LatestRequest` in `src/shell/engine.ts`); a text that crashes their module isn't sent
  again until it changes. pyWhat's output repeats each format's whole entry for every match
  (about 11 KB of JSON per match, 41 KB per URL), so Identify sends a long text to pyWhat in
  pieces of about 10,000 characters (`src/lib/pieces.ts`: cut at line ends, else at spaces
  or punctuation, never inside a PEM or PGP block), and stops at 5,000 matches; it takes up
  to 100,000 characters.
- **One module per tool.** The home page loads Ciphey's and pyWhat's right away; the others load
  their own. Measured with `wasm-opt -Oz`:

  | File | Raw | gzip -9 |
  | --- | ---: | ---: |
  | Home, chat and AI page (Ciphey) | 6,897,628 B | 3,223,592 B |
  | The same pages' other 12 languages | 4,882,306 B | 4,548,840 B |
  | Identify (pyWhat) | 1,527,397 B | 525,566 B |
  | Is it language? (gibberish-or-not) | 6,146,184 B | 5,608,751 B |

  `scripts/build-wasm.sh` writes the source paths the modules embed (in panic messages)
  relative to the cargo home, the repository and the target directory, so a build is the same
  on every machine with the same toolchain: GitHub's runner builds these three byte for byte.

  With one module, Identify would load over 8 MB instead of 0.5 MB, and every page would wait
  for the biggest one. Separate modules cost a visitor who opens all three pages about
  5 MB more in total, because the language packs come twice.
- **The other languages come after Ciphey.** The language packs besides English hardly compress, so
  they aren't in Ciphey's module, which only knows English at first. `src/shell/languages.ts` fetches
  them once Ciphey is ready, and gives them to every Ciphey worker of the page
  (`addLanguagePacks()`, [docs/wasm.md](../docs/wasm.md#languages-in-a-file-of-their-own)). On a cold
  cache at 12 Mbit/s the home page is ready after 3.1 s, and has every language after 6.6 s. With all
  in one module, it was ready after 6.2 s (`npm run measure` on a GitHub runner, 2026-12-29).
  - With English only, a search can give another answer: it reads the Base64 of "Bom dia a todos" as
    "Mob aid a sodot". So the page says under such a result that only English was looked for, and
    searches again once the languages are there. A search that is running then starts again. If the
    answer is another one, a line under it says so, and the one before is under Other Answers.
    `englishOnly` in a session has the texts this is still to be done for, so it's done for one from
    the history too.
  - The panel's decoders, the chat and the AI page wait for the languages before they run a decoder.
  - If they can't be loaded, all of it works for English. The page says what is missing, with a
    button to try again, and tries by itself when the device is online again.
- **The search tree.** Ciphey reports the nodes it *expands* (runs every decoder on), each
  with its parent, so the tree is always connected. The page draws the first 60 (more
  when asked) and every node on the way to a plaintext, folds a parent's outputs from one decoder (Caesar's 25
  shifts) into a group once there are three, and counts what it leaves out. `src/lib/layout.ts`
  places the boxes, and is tested without a DOM.
- **Highlights.** pyWhat returns each match's text but not where it is, so the page finds it
  again (`src/lib/spans.ts`). Its n-th match of a text gets the text's n-th occurrence, and
  a match pyWhat found after dropping control characters (as its Python version does) is
  mapped back across them. The marks sit in a layer behind the textarea, laid out exactly
  like it.
- **Share links** lead to [the previews' server](#previews-of-shared-texts), which gets the text
  when a link is opened. It sends people on to the home page with the text in the URL's fragment
  (`#input=...`), which browsers don't send to a server. The page only makes a link when asked,
  with a warning about secrets and that server, and removes the fragment from the address bar as
  soon as another text is shown. A link's options are used for its text only: they don't become
  settings.
  Identify reads `identify/#text=...` links the same way (it makes none itself). Moving text
  between the tools (See every match, decode it with Ciphey) goes through
  `sessionStorage`, never the URL.

## Security and privacy

- The production pages carry this policy (in a `<meta>` tag: GitHub Pages can't send
  headers):
  `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'`.
  On the home page there is also `media-src 'self'`, for the first visit's clip, and
  `connect-src` also has `https://raw.githubusercontent.com`, for importing word lists, and in the
  chat and on the AI page `https: http://localhost:* http://127.0.0.1:*`,
  for the service the reader names. There are no inline scripts or styles (`public/theme.js`, which applies the saved
  theme before the first paint, is a file for this reason), and the pages can't send anything
  anywhere but the site itself, which only serves static files, and that one host, which gets
  the address of the file asked for, without cookies or a referrer. (The chat and the AI page can, and do:
  see [Its page](#its-page).) A `<meta>` policy doesn't
  reach into the workers, which do the WebAssembly work: their own code is what keeps them on
  the site (they fetch only their `.wasm` file), and the end-to-end test checks it.
- Everything the engines return is data: the pages insert it with `textContent`, never as
  HTML. pyWhat's descriptions are Rich markup (`[link=...]`), parsed in `src/lib/markup.ts`,
  where only `http(s)` links become links. The links in pyWhat's results open in a new tab
  with `rel="noopener noreferrer"`, and every page sets `referrer: no-referrer`.
- What the site stores, all of it in this browser: in `localStorage`, `ciphey-theme`,
  `ciphey-button-sounds`, `ciphey-typing-sounds`, `ciphey-settings`, `ciphey-word-lists`, `ciphey-history` and `ciphey-first-visit-clip` (only once the clip is hidden), from the chat `ciphey-chats`, and from the chat and the AI page `ciphey-ai`,
  their connection, with the key only if it's to be remembered; in `sessionStorage`, which is gone
  when the tab is closed, the hand-off between tools, `ciphey-chat-open`, which chat the tab shows, and `ciphey-chat`, a temporary one. The history holds the texts checked, their plaintexts and the start
  of the other texts tried, for the newest 100 texts or 2 million characters. Each can be
  removed on its own, Settings clears them all, and "Keep a history in this browser" turns it
  off. A word list from GitHub is kept with the repository and path it came from. Whatever is read back is checked field by field (`parseHistory`, `parseSettings`, `parseTurns`).
- Identify's lookup links say which site they open and that the match goes there, and
  formats tagged as credentials, tokens or keys get none. The home page's details show the same
  links as text only, since that page promises that a text only leaves it through Share.
- The site shares its origin, `https://bee-san.github.io`, with bee-san's other Pages sites:
  they can read this site's storage, the history included. A meta policy
  can't set `frame-ancestors` and Pages sends no framing headers, so any site can frame these
  pages; there's no account or action to take over. A custom domain would give the site an
  origin of its own.
- The data inside the modules: pyWhat's file signatures come from Wikipedia (CC BY-SA 4.0),
  credited in every page's footer; pyWhat's
  [data sources](https://github.com/bee-san/pyWhat/blob/main/docs/data-sources.md) and
  gibberish-or-not's NOTICE have the rest.
- The end-to-end test fails if any request (WebSockets included, from the pages or the
  workers) leaves the site's origin, but for the word lists it imports and the chat's and the AI
  page's service (it answers those itself, so it never asks either), if a built page's policy isn't exactly this one and its
  first element, if the policy blocks anything, if hostile input becomes markup, or if the
  console shows an error.

## Accessibility

The target is WCAG 2.2 AA.

- Every control has a label; hints and errors are tied to their fields with
  `aria-describedby` and `aria-invalid`. Results, errors and status changes are announced
  through a polite live region; the Identify panel is `aria-busy` while a newer text is on
  its way.
- Keyboard: a skip link, a visible focus ring on everything (2 px), Enter in the box to
  identify and Shift+Enter for a new line (Ctrl+Enter, or ⌘+Enter, identifies too), Escape to
  stop a search or close the panel, and Ctrl+Z (⌘+Z) to undo a removal. An Enter that picks a
  word in an input method, such as a Japanese one, doesn't identify. The tree is one Tab stop: arrow keys move between its boxes, and closing the panel
  puts focus back on the box. The details and the share dialog are native `<dialog>`s: Escape
  closes the one in front, and the focus goes back to the button that opened it. What is
  announced while the details are open is said by a live region inside them, since the page
  behind a dialog can't be heard. In the chat, Ctrl+K (⌘+K) starts a new one, the up arrow in an
  empty box edits the last message, Ctrl+Shift+C copies the last answer, and Ctrl+/ lists the
  shortcuts. A press anywhere on the answer's card opens its details, but
  the keyboard has one stop for it, the Details button, and the card has a focus ring with it.
- Colour: the tokens are in `src/styles/base.css`. Text is at least 4.5:1 on every surface
  it's used on, and the frames of fields and focus rings at least 3:1, in every theme (the default
  theme's buttons are filled, without a frame, but for those on the answer's card and over the steps, whose
  frames are 3:1 too).
  Colour is never the only sign: a plaintext has a tick, what removes something a red ×:

  | Pair | Light | Dark | Capptucin | Darcula | Girly Pop | Tron Legacy | Tron CLU | Tron ENCOM | Evangelion | NERV | Hatsune Miku | Barbie | Lumon | Its screens | Its sidebar |
  | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
  | text on window, view, button | 15.7, 17.0, 13.8 | 16.1, 14.3, 10.6 | 10.8, 9.9, 7.5 | 14.8, 13.3, 11.0 | 13.5, 12.7, 11.1 | 19.0, 18.2, 16.7 | 18.6, 17.9, 16.8 | 17.8, 17.1, 15.2 | 16.6, 14.6, 12.6 | 8.6, 8.2, 7.9 | 16.6, 14.8, 12.5 | 16.4, 18.0, 18.0 | 12.7, 14.0, 13.5 | 14.6, 14.6, 12.5 | 7.3, 8.6, 8.6 |
  | muted text on window, view, button | 6.7, 7.3, 5.9 | 9.7, 8.6, 6.3 | 7.8, 7.1, 5.4 | 8.0, 7.2, 6.0 | 8.7, 8.1, 7.1 | 8.5, 8.1, 7.4 | 8.0, 7.7, 7.3 | 7.9, 7.5, 6.7 | 8.8, 7.7, 6.7 | 6.6, 6.2, 6.0 | 9.2, 8.2, 6.9 | 7.1, 7.8, 7.8 | 5.9, 6.5, 6.3 | 9.1, 9.1, 7.8 | 5.5, 6.4, 6.4 |
  | links on window, view | 9.3, 10.1 | 10.1, 9.0 | 12.2, 11.1 | 11.4, 10.2 | 9.0, 8.5 | 15.7, 15.0 | 9.5, 9.2 | 14.8, 14.2 | 8.5, 7.5 | 12.4, 11.8 | 8.3, 7.4 | 5.8, 6.4 | 5.0, 5.5 | 10.0, 10.0 | 5.8, 6.8 |
  | text on highlights (lowest of six) | 12.1 | 7.6 | 5.8 | 8.0 | 6.4 | 8.8 | 8.6 | 5.7 | 6.3 | 4.8 | 6.1 | 12.0 | 9.3 | – | – |
  | text on a selected item, the plaintext | 11.7, 10.1 | 8.2, 11.8 | 6.5, 7.3 | 8.8, 10.2 | 8.8, 9.6 | 14.3, 15.7 | 9.2, 15.5 | 13.5, 14.9 | 9.5, 10.8 | 6.8, 6.7 | 9.5, 11.9 | 13.3, 15.7 | 11.1, 11.9 | 8.1, 10.0 | 12.7, 12.7 |
  | muted text on a hovered item, the plaintext | 5.3, 10.1 | 5.2, 11.8 | 5.0, 5.3 | 4.8, 5.5 | 6.0, 6.1 | 6.8, 7.0 | 6.8, 6.7 | 6.3, 6.6 | 5.9, 5.7 | 5.7, 5.1 | 5.5, 6.6 | 6.5, 6.8 | 5.4, 5.5 | 6.2, 6.3 | 8.4, 9.5 |
  | red and green text and icons on view | 6.5 | 7.5 | 5.9 | 7.0 | 12.4 | 8.1 | 6.9 | 19.1 | 4.6 | 5.1 | 5.6 | 6.1 | 5.2 | 8.1 | 5.7 |
  | green text on view, the plaintext | 6.7, 5.7 | 8.9, 6.8 | 9.1, 6.8 | 10.3, 7.9 | 12.7, 9.6 | 16.2, 14.0 | 15.6, 13.4 | 14.2, 12.4 | 13.9, 10.3 | 11.1, 9.1 | 7.3, 5.9 | 5.4, 4.7 | 5.8, 4.9 | 10.0, 6.8 | 5.7, 8.4 |
  | control frames on window, view | 3.6, 3.9 | 5.4, 4.8 | 5.2, 4.8 | 5.2, 4.7 | 5.1, 4.8 | 4.4, 4.3 | 3.8, 3.7 | 4.6, 4.4 | 5.0, 4.4 | 4.0, 3.8 | 5.3, 4.7 | 3.7, 4.1 | 3.4, 3.7 | 4.9, 4.9 | 3.7, 4.3 |
  | highlight frames on window, view, button | 9.3, 10.1, 8.2 | 11.8, 10.5, 7.8 | 11.1, 10.2, 7.7 | 14.1, 12.7, 10.5 | 7.7, 7.2, 6.3 | 15.7, 15.0, 13.8 | 9.5, 9.2, 8.6 | 14.8, 14.2, 12.6 | 15.8, 13.9, 12.0 | 6.8, 6.5, 6.2 | 8.2, 7.3, 6.1 | 4.0, 4.4, 4.4 | 5.0, 5.5, 5.3 | 10.0, 10.0, 8.5 | 4.8, 5.7, 5.7 |
  | focus ring on window, view, button | 9.3, 10.1, 8.2 | 16.1, 14.3, 10.6 | 10.8, 9.9, 7.5 | 11.4, 10.2, 8.5 | 13.2, 12.4, 10.8 | 19.0, 18.2, 16.7 | 18.6, 17.9, 16.8 | 17.8, 17.1, 15.2 | 16.6, 14.6, 12.6 | 16.7, 15.9, 15.3 | 16.6, 14.8, 12.5 | 16.4, 18.0, 18.0 | 5.0, 5.5, 5.3 | 15.1, 15.1, 12.9 | 7.3, 8.6, 8.6 |

- `prefers-reduced-motion` turns animation off, and the layout works from 320 px wide.
- The end-to-end test runs axe-core with the WCAG 2.0 to 2.2 A and AA rules and the best
  practices, on every page and state it reaches (first visit, searching, results with the
  panel open, the details, nothing found, settings, the share dialog, the filters), in light and dark, at 1280 and 390 px wide, and fails on any
  violation; the other eleven themes get the home page's main states, and the Tron, Evangelion,
  Hatsune Miku, Barbie and Lumon ones all three pages at 320 px too. It also tabs through the pages and checks each stop has a visible focus.

## The end-to-end test

`tests/e2e/e2e.mjs` serves `dist/` the way GitHub Pages does (or tests a live copy with
`--url https://bee-san.github.io/Ciphey/`) and checks that:

- every example on the home page is identified or decoded as `src/decode/examples.ts` says,
  and the path shows each layer in one row;
- on the home page every control is at least 44 px tall at 390 and 320 px, but for links in a
  sentence, the sidebar has no gap in it, Identify is the only main button, and New Scan or Settings
  is marked as the current one;
- a selected box explains its step, can be decoded by hand and searched from, and its branch
  can be removed; zoom, Fit, Show Path Only and the arrow keys work;
- on a phone the steps are a list with every step in it, nothing sticks out, and every button of the
  result is at least 44 px wide and tall; in a window made wider it's the tree again;
- the answer's card opens its details with the mouse and the keyboard, without moving the steps;
  the Markdown has every field, the JSON is the raw data, a link can be shared from there, and
  a drag over the answer still selects it; any other box has its details too;
- the steps download as an SVG that opens by itself and has the answer in it, and Copy SVG
  copies the same, for several steps, one, or none; when nothing was found, both are off;
- the history survives a reload, can be searched, opened, removed and turned off, opening a
  text leaves nothing of the last one on the page, and a long text it kept in part is whole
  again when opened; word lists, themes and settings are kept,
  and a required text from the time when it was a setting is in the row, once;
- the row under the box takes plain text as it is, in capitals or not, and a regular expression that is
  exact; one with a mistake is explained and not searched, also while Ciphey loads; Enter in it
  identifies, New Scan clears it, the examples ignore it, and the history and a shared link keep it;
  Change and Search Without It work; what only the crib speaks for is a possible answer; and a long
  one fits at 320 px and with text twice as large;
- a button on every page plays one key going down and coming up, and it reaches the speakers; so do
  Enter and Space, a label with its box, and a tap; a press that slides away only goes down, and a
  scroll, a disabled button, a link in a text and a click made by code are silent; no audio is asked
  for before the first press; typing is silent until it's switched on; both switches count for
  every page and after a reload, and so does the old one, if it was off; and without audio every
  button still works;
- the default theme's two fonts are on the page and the name in flags is on the home page, not in the
  command line's themes, which have only its shapes, and none of it in a theme with its own;
- a first visit gets the clip under the box: it plays by itself without sound, can be paused, stays
  hidden after a reload once it's hidden, and has Undo; with less motion it isn't even fetched
  until Play is pressed, and after the first visit it's neither shown nor fetched;
- a Tron theme picked in Settings is on all three pages and after a reload, and its fonts,
  grid and scanlines aren't there in the other themes; the same for Evangelion and NERV, with
  their titles' font, stripes and honeycomb, and for Hatsune Miku, with its font, twin tails
  and piano roll, for Barbie, with its fonts, strings of charms and mirror, and for Lumon, with
  its font, screens, numbers and tempers;
- a word list from GitHub is imported once however often Import is pressed, used by the next
  search, switched off and removed; a missing file, a lost connection and a list too big say
  so, and the part that fits can be imported;
- the memory budget: a search on a small device stops on memory, keeps what it found and gets
  a fresh worker; a phone without `deviceMemory` gets the small budget; and when the browser
  refuses memory below the budget (V8's `--wasm-max-mem-pages`), the page says Ciphey ran out
  of memory, not that the crib or Ciphey is wrong;
- before the languages besides English are there, English is found and the page says that only that
  was looked for; then the text is searched again, also one from the history or a shared link and one
  whose search is still running, and another answer is announced as one; without them, or with a
  network's sign-in page in their place, the home page, the chat and the AI page say what is missing,
  and Load Languages brings them; and with them, the page works without a connection;
- the tree grows while a search runs, a search without a plaintext ends with advice,
  Escape stops it, Enter and Ctrl+Enter identify and Shift+Enter makes a new line, Share
  makes a link with the text, its plaintext and the options that were changed, the link that the
  preview leads to opens and runs its search, a text file
  opens and a binary one is refused, text that is already plaintext says so, and Find every
  plaintext lists several;
- Identify finds and highlights an email address, an IP address, a CTF flag, a Bitcoin
  wallet and a URL; a busy format gets one card whose chips say where they link, and
  credentials get no links; 96,000 dense characters stop at 5,000 matches and say so; the
  limit counts characters; typing is announced once it pauses; and its filters, sorting and
  `#text=` links work;
- Is it language? says a sentence is language and a keyboard mash and a Caesar shift aren't;
- nothing on Identify and Is it language? moves when their engines have loaded;
- on the AI page, a scripted model steers the real decoders to a plaintext, and every step is
  listed with its reason and its branch; it can be stopped, gone on with after a wrong answer or
  at the limit, and brought back after New; a refused key, a busy service and a model that can't be
  reached are explained where they can be put right; the key is only in one header, goes to one
  service, and isn't stored unless it's to be remembered; and no other page links to it;
- in the chat, the same model finds a plaintext from a message with words around the text, the
  answer has each decoder on the way and what the model wrote, and its link opens the steps on the
  home page; a reply is about the same text, and a question needs none; a service that streams shows
  the answer while it's written, the page stays where it's read, and Stop ends the request; a
  message can be edited, deleted and answered again, with Undo; the chats can be opened, found,
  renamed, pinned and deleted, and survive a reload; a temporary one isn't kept, a link opens a copy
  and a file has it all; the box takes a file, a long paste and commands, grows and sends with
  Enter; the model and its thinking are chosen at the top; on a phone the chats are a drawer, the box
  is at the bottom from the start, and the bar's buttons are 44 px with their whole labels; every
  error of a service is explained in the conversation; and hostile Markdown stays text;
- every page has its tags for link previews, and the picture they name is on the site;
- and the accessibility and privacy checks above pass.

The examples' inputs were made without Ciphey (`python3 scripts/make-examples.py` makes
them with Python's standard library and checks `examples.ts`), and a unit test recomputes
each one in JavaScript.

## Deploying

`.github/workflows/pages.yml` builds the site, runs the unit and end-to-end tests, and on a
push to `master` deploys it to GitHub Pages. It runs when `web/`, `wasm/`, Ciphey's sources
or its manifests change, and on pull requests that change them (build and test only).

To update a module: pyWhat's and gibberish-or-not's versions are in `engine/Cargo.toml`
(then `cargo update --manifest-path engine/Cargo.toml`); Ciphey's is the repository itself.
