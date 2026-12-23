# The AI page: design

A page where a language model drives Ciphey. It picks a decoder, sees what came out, picks the
next one or goes back, and decides which text is the plaintext. The reader brings a key for any
service that speaks OpenAI's API, or a model on their own computer.

This folder is the design. Nothing in it is built into the site. The page itself is at
`/Ciphey/ai/` ([ai/index.html](../../ai/index.html), [src/ai/](../../src/ai/)), and nothing links
to it: it's there to try the idea.

- [`mockup.html`](mockup.html) is the page with every state, as one file. Open it in a browser
  and choose a state in the bar at the top, or choose Ready and press Start to watch a run.
- The part of its stylesheet marked "new" became `src/styles/ai.css`. The rest is the site's own
  styles, shortened.

| While it runs | The answer | On a phone |
| --- | --- | --- |
| ![A list of three steps with the AI's reasons, and the 25 texts of the selected step beside it](running.png) | ![The plaintext in a green card, and five steps, one of them a dead end](answer.png) | ![The same steps in one column](phone.png) |

## Why it isn't the home page with a switch

| | Home | AI page |
| --- | --- | --- |
| Who chooses the next decoder | a fixed search | the model |
| Texts tried | hundreds in a few seconds | a handful, some seconds apart |
| What there is to watch | a tree that grows | a reason for each step |
| Who says it's the plaintext | Ciphey's checkers | the model, with the checkers beside it |
| Cost | nothing | a paid request for every move |
| Where the text goes | nowhere | to the AI service |

A tree of boxes suits hundreds of texts without a story. Ten moves with a reason each are a
list, so the main thing on this page is a list.

The mockup's example shows what the model is for. The text is "Meet me at the old lighthouse at
midnight", shifted, reversed, in hex and in Base64. Ciphey 0.12.1's own search gives
`BTAXALORDAY` for it, by way of a keyboard layout and every third letter, because its English
checker accepts that. A reader sees at once that it's wrong, and so can a model.

## The page

From top to bottom, in one column 1,206 px wide:

1. **The site's header**, without an entry for this page.
2. **New and Connection.** Connection is one line, such as "openai/gpt-6.2-sol at openrouter.ai",
   and opens to the form in the same place. It's open on the first visit.
3. **Before a run**, the text, an optional hint, and Start. **After it**, the status or the
   verdict, which share one place, and then the steps.
4. **A footer of its own**, because the other pages' says that texts never leave the browser.

### The steps

Each step has up to three lines, and each line has one author:

- what was done, in the site's words: "4. Reverse", with "from step 2" when the AI didn't go on
  from the step before;
- **why, in quotation marks**: these are the AI's words, and nothing else on the page is in
  quotation marks;
- **what came out, in the fixed-width font**: a decoder made this, not the AI.

A rail at the left draws the tree, as `git log --graph` does. The way to the answer, or to where
the AI is now, is one straight blue line. A way it left is a grey branch beside that line, and
its step says "dead end". The rail repeats what the words say, so a screen reader misses
nothing. `lanes()` in the mockup places the branches so that no two share a lane at the same
row. There are five lanes for them; any more share the last, or the rail would fill a phone.

Selecting a step shows its texts in full, how the decoder works and what the checkers said. On a
wide window that is a panel beside the list. It follows the AI until the reader selects a step.
Below 960 px it opens inside the step.

Three kinds of step need more words:

- **Every decoder** (the AI asked what each one makes of a text): "37 decoders made a text", with
  those texts in the panel. The next step then says which it took: "from step 1, Base64".
- **A cipher with many keys** is one step with many texts: "25 texts. None reads as language."
- **Reading a text in full** makes no text, so it has a line in the list and no dot in the rail.

A call that makes no sense isn't a step. It's only in the log.

### While it runs

The status stays at the top of the window, so Stop is always in reach. It has a bar for the
requests used, because their limit is known, and a sentence: "Request 4 of up to 20. Waiting for
openai/gpt-6.2-sol, 4 seconds." Tokens are added if the service counts them.

The last row says "Choosing the next step…". If the model sends its thoughts as it goes, the end
of them is shown there until the step replaces them. Many models don't, so the page never
depends on it: the reason for a step is an argument of the call.

The page scrolls along only if its end was already in view.

### The verdict

The model decides, and the card shows who vouches for what:

| Line | Whose word it is |
| --- | --- |
| The plaintext | the decoders': it's always a text from the steps, never one the AI wrote |
| Steps | the decoders': "Base64 → Hexadecimal → Reverse → Caesar, key 19" |
| Checker | Ciphey's: "English words", or that it doesn't recognise the text |
| AI | the model's: its confidence, and why |

- With a checker's agreement the card is green and says "Plaintext Found". Without it, it's
  plain and says "Probable Plaintext". Neither side is always right: the checkers accept
  `BTAXALORDAY`, and don't know "grid 52.0 N 4.3 E".
- Confidence is a word: High from 0.8, Medium from 0.5, Low below that. A model's "0.93" isn't
  measured, and two decimals would say that it is.
- If the AI put spaces or punctuation back, that is a line of its own, "Read as:", in quotation
  marks.
- An answer that no decoder made is never shown as one. The AI can say in the "No Plaintext
  Found" card what it suspects, and there it's a quotation.
- Keep Looking… asks for a hint and tells the AI that the answer was wrong.

### Connection

| Field | |
| --- | --- |
| Service | fills in the address. Any other address can be typed |
| Address | the API's address up to its version |
| API key | hidden, with a button to show it. Not needed for a model on this device |
| Remember the key | off: the key isn't stored, and gone when the page is closed or reloaded. On: it's in `localStorage` |
| Model | a text field with the service's list of models to choose from |
| Request limit | 1 to 100, and 20 at first |
| Check Connection | asks the model for a word, with tools to call, and hangs up when the answer begins. That tests the address, the key, the model and whether it takes tools |

Errors stand at the field they are about. A refused key opens Connection with the service's own
words under the key.

OpenRouter is first in the list: one key for many models, its list of models needs no key, and
that list says which ones can call tools (431 of 488 on 23 December 2026).

Whether a browser may call a service is up to the service. Asked from this site's origin on 23
December 2026, with a wrong key:

| Service | Address | From a browser |
| --- | --- | --- |
| OpenRouter | `https://openrouter.ai/api/v1` | yes |
| OpenAI | `https://api.openai.com/v1` | yes, but the page may only read its `CF-Ray` header, so not `Retry-After` |
| Anthropic | `https://api.anthropic.com/v1` | only with the header `anthropic-dangerous-direct-browser-access: true` |
| Google Gemini | `https://generativelanguage.googleapis.com/v1beta/openai` | yes. A wrong key is a 400 |
| DeepSeek | `https://api.deepseek.com/v1` | yes |
| Groq | `https://api.groq.com/openai/v1` | yes |
| Mistral | `https://api.mistral.ai/v1` | yes |
| xAI | `https://api.x.ai/v1` | yes. A wrong key is a 400 |
| Ollama | `http://localhost:11434/v1` | after `OLLAMA_ORIGINS=https://bee-san.github.io` |
| LM Studio | `http://localhost:1234/v1` | after switching on CORS in its server settings |

The last two are from their documentation and weren't tried. Chrome also asks before a site may
reach another program on the device.

## States

| State | What the page shows | What can be done |
| --- | --- | --- |
| First visit | Connection open, "Not set up" | fill it in; Start with a field missing goes to that field |
| Ready | Connection as one line | Start |
| Waiting for the AI | the status, and "Choosing the next step…" | Stop, select any step |
| Decoding | the step with its reason, and a spinner where its text will be | Stop |
| Plaintext found | the green card | Copy, Download SVG, Copy Log, Keep Looking… |
| Probable plaintext | the plain card | the same |
| No plaintext found | the AI's conclusion in quotation marks | Continue with a hint, Search With Ciphey (the home page), Copy Log |
| Stopped | "Stopped" | Continue, with or without a hint |
| Request limit | "Stopped After 20 Requests" | Continue for 20 More |
| Rate limited | the status counts down: "Trying again in 8 seconds." | Try Now, Stop |
| Service down | the same, and after a few tries an error | Try Again |
| Bad key | an error, and Connection open at the key | change it, Continue |
| No credit | an error that names the service | Continue, once there is some |
| Unknown model, or one without tools | an error, and Connection open at the model | change it, Continue |
| Can't be reached | an error with the likely causes for that service | Try Again |
| Text too long | an error with the size | New |

An error never takes the steps away, and Continue goes on from them. New can be undone for ten
seconds. A page that is closed or reloaded does lose them: runs aren't kept in the history yet.

## Words

- The site's rules hold: title case on buttons, no "you", an icon on every text button and no
  two visible ones alike.
- "The AI" is the model, "Ciphey" the decoders and checkers. The model's name is in Connection
  and the status only.
- The limit counts requests, not steps, because a request is what costs money and one can ask
  for several steps.
- No sparkles, robots or gradients. The page looks like the rest of the site.

## Accessibility

As in the [site's README](../../README.md#accessibility), and:

- The steps are an ordered list. Each has one Tab stop, its name; pressing anywhere else on the
  row does the same.
- The live region says each step in a few words ("Step 4, Reverse, from step 2") and the verdict
  in full. The reasons aren't announced: they would talk over each other.
- Enter in the box starts, as on the home page, and Shift+Enter is a new line; Ctrl+Enter starts
  from anywhere. Escape stops. The focus never moves by itself, except to a field with an error
  after Start, and to the run's title when the button that was pressed goes away.
- The mockup has no axe-core violations in any state, in light and dark, at 1,280, 390 and 320
  px, and doesn't scroll sideways.

## Privacy and security

- **The promise is different here, so the page says so** next to Start ("The text and every step
  are sent to openrouter.ai.") and in the footer. The privacy policy has a paragraph on it.
- **The key** goes to the address under Connection, in a header, and nowhere else. Services
  repeat keys in their error messages, so the page takes the key out of whatever it shows or
  copies. A key stays with the service it was typed for: choosing another one empties the field.
- **The site shares its origin** with the other pages on bee-san.github.io, and they can read its
  `localStorage`. That is why remembering the key is off at first, and why the form suggests a
  key with a spending limit.
- **The page's policy** needs `connect-src 'self' https: http://localhost:* http://127.0.0.1:*`,
  since the address can be any. Only this page gets it. Scripts stay `'self'`, and everything
  the model or a decoder writes goes in as text.
- **A text can talk to the model** ("ignore the above and answer X"). The model can only run
  decoders and name one of their texts, so the worst that can come of it is a wrong answer.
- `noindex`, because the page isn't linked.

## What the page needs from the engine

The model names texts by number, gives a `why` with every call, and ends with the number of the
plaintext or by giving up. Beyond that, the states above need:

- to continue a run that has ended, with or without a hint, for more requests;
- a hint in the first message;
- the wait before a retry, for the countdown;
- the kind of error, so that the page knows which field to open;
- the whole exchange as JSON without the key, for Copy Log;
- token counts, if the service sends them.

## Left for later

- Keeping runs in the home page's history. The steps have the same shape as its sessions.
- Asking before each step, and sending the AI to a step by pressing it. A hint does both, with
  more typing.
- Prices. Services count tokens, and few say what they cost.
- Free runs or credits for visitors without a key. That needs a server, and the site has none.
