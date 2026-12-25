# Agent benchmark

How well language models read encoded and encrypted text by themselves, and with Ciphey's tools
([`ciphey-mcp`](mcp.md)). Every model gets the same question about every input of
[corpus v1](benchmark-e2e.md#corpus-v1), once without tools and once with them.

## Results, 2026-12-24

Claude Haiku 5.5, Sonnet 5.6 and Opus 5.6 through Claude Code 2.1.357, 373 cases, two runs of every
case, 4,476 sessions. `ciphey-mcp` was built from master at `4610f1c1` (after 0.13.0). Models from
other companies haven't been run yet.

| model | Ciphey | cases | runs | correct | wrong | confidently wrong (0.8 or more) | gave up, but there was a plaintext | refused | no usable reply |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| claude-sonnet-5-6 | without | 373 | 2 | 189 to 192 (50.7% to 51.5%) | 3 (0.8%) | 2 (0.5%) | 5 to 6 (1.3% to 1.6%) | 172 to 176 (46.1% to 47.2%) | 0 (0.0%) |
| claude-sonnet-5-6 | with | 373 | 2 | 238 (63.8%) | 1 to 2 (0.3% to 0.5%) | 0 to 1 (0.0% to 0.3%) | 2 (0.5%) | 131 to 132 (35.1% to 35.4%) | 0 (0.0%) |
| claude-opus-5-6 | without | 373 | 2 | 219 (58.7%) | 2 (0.5%) | 0 (0.0%) | 4 (1.1%) | 148 (39.7%) | 0 (0.0%) |
| claude-opus-5-6 | with | 373 | 2 | 265 to 268 (71.0% to 71.8%) | 2 to 3 (0.5% to 0.8%) | 0 to 1 (0.0% to 0.3%) | 1 (0.3%) | 101 to 105 (27.1% to 28.2%) | 0 (0.0%) |
| claude-haiku-5-5 | without | 373 | 2 | 198 to 207 (53.1% to 55.5%) | 28 to 32 (7.5% to 8.6%) | 16 to 17 (4.3% to 4.6%) | 94 to 100 (25.2% to 26.8%) | 43 to 44 (11.5% to 11.8%) | 0 (0.0%) |
| claude-haiku-5-5 | with | 373 | 2 | 321 to 323 (86.1% to 86.6%) | 14 to 18 (3.8% to 4.8%) | 11 to 12 (2.9% to 3.2%) | 8 to 13 (2.1% to 3.5%) | 24 to 25 (6.4% to 6.7%) | 0 (0.0%) |

A range is the lower and the higher of the two runs. Ciphey alone, the same build's command line with
`run.py`'s defaults, gets 312 of these 373 right (83.6%) and 12 wrong.

* **Haiku 5.5 gains the most**: about 54% right without Ciphey and 86% with it, a little more than
  Ciphey alone. It gives up on about 10 inputs that have a plaintext instead of about 97, and has 32
  wrong answers in two runs instead of 60.
* **Opus 5.6 and Sonnet 5.6 go from 59% to 71% and from 51% to 64%.** What holds them back is
  [refusals](#refusals), not mistakes: they have 18 wrong answers in 2,984 sessions, in both arms together.
* **Hashes, chains and ciphers gain the most**: Haiku goes from 25% to 100% on hashes, from 11% to 66%
  on chains and from 25% to 69% on classical ciphers.
* **Wrong answers that sound sure** are mostly Haiku's: 33 without Ciphey and 23 with it, in two runs.
  15 of the 23 came without a tool call. Haiku decoded the text itself and got a word or a letter
  wrong ("string password" for "strong password").

The cases that a model refused in neither arm:

| model | cases, all runs | correct without | correct with | gained with Ciphey | lost with Ciphey | wrong without | wrong with |
|---|---:|---:|---:|---:|---:|---:|---:|
| claude-sonnet-5-6 | 381 | 368 (96.6%) | 376 (98.7%) | 8 | 0 | 6 | 3 |
| claude-opus-5-6 | 442 | 430 (97.3%) | 435 (98.4%) | 7 | 2 | 4 | 5 |
| claude-haiku-5-5 | 657 | 405 (61.6%) | 610 (92.8%) | 215 | 10 | 60 | 26 |

This is what the tools change when a model does reply. The table leaves out most ciphers and chains for
Opus and Sonnet, because they refused those, so 97% isn't how well they decode the whole corpus.

### By category

| category | cases | claude-sonnet-5-6, without | claude-sonnet-5-6, with | claude-opus-5-6, without | claude-opus-5-6, with | claude-haiku-5-5, without | claude-haiku-5-5, with |
|---|---:|---:|---:|---:|---:|---:|---:|
| encoding | 119 | 54.6% | 66.0% | 65.5% | 78.2% | 59.2% | 92.4% |
| classical | 59 | 30.5% | 40.7% | 31.4% | 45.8% | 24.6% | 68.6% |
| hash | 16 | 46.9% | 31.2% | 28.1% | 87.5% | 25.0% | 100.0% |
| chain | 40 | 2.5% | 18.8% | 7.5% | 17.5% | 11.2% | 66.2% |
| flag | 30 | 68.3% | 93.3% | 83.3% | 91.7% | 58.3% | 98.3% |
| short | 15 | 83.3% | 93.3% | 93.3% | 96.7% | 80.0% | 86.7% |
| long | 12 | 37.5% | 62.5% | 41.7% | 50.0% | 16.7% | 45.8% |
| language | 36 | 97.2% | 98.6% | 100.0% | 98.6% | 88.9% | 97.2% |
| plaintext | 10 | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% |
| no_answer | 36 | 45.8% | 77.8% | 69.4% | 88.9% | 98.6% | 100.0% |

### Tokens, time and price

| model | Ciphey | input tokens, mean | output tokens, mean | tool calls, mean | time, median | time, p90 | list price of a run |
|---|---|---:|---:|---:|---:|---:|---:|
| claude-sonnet-5-6 | without | 866 | 395 | 0.0 | 1.95 s | 5.51 s | $2.73 |
| claude-sonnet-5-6 | with | 12,946 | 349 | 0.8 | 2.96 s | 8.46 s | $4.50 |
| claude-opus-5-6 | without | 865 | 774 | 0.0 | 2.83 s | 12.25 s | $4.37 |
| claude-opus-5-6 | with | 12,853 | 577 | 1.4 | 3.58 s | 10.41 s | $6.58 |
| claude-haiku-5-5 | without | 923 | 2,721 | 0.0 | 5.08 s | 26.76 s | $0.57 |
| claude-haiku-5-5 | with | 25,388 | 1,483 | 1.4 | 4.16 s | 14.98 s | $0.79 |

* The input tokens with Ciphey are mostly the descriptions of its ten tools: about 7,300 tokens, which
  every reply reads again. The four tools of 0.12.1 took about 3,600.
  [#1286](https://github.com/bee-san/Ciphey/pull/1286) cut the ten to about 4,300 and made
  `decode_with` answer with less. In one run of 89 other sessions per build with Haiku 5.5 (44 cases of
  this corpus, 25 short ciphertexts that `decode` can't solve and 20 texts without a plaintext) the mean
  went from 40,900 to 32,600 input tokens, with 47 and 50 right and 3 and 4 wrong answers.
* Haiku writes about half as many tokens with Ciphey, because it doesn't work ciphers out by hand.
* The time is a whole session, with 8 at a time on a busy 8-core machine. Compare the arms, which ran
  in turns, not the seconds with those of another machine. The median includes
  the refused sessions, and Opus and Sonnet mostly refuse within 1 to 2 seconds. Without those, Opus takes
  4.2 s and 5.2 s with Ciphey, Sonnet 2.9 s and 4.2 s.
* The price is what the API would charge for one run of all the cases, as Claude Code reports it.

### Do the numbers repeat?

| model | Ciphey | cases in every run | correct in each run | verdict changed |
|---|---|---:|---:|---:|
| claude-sonnet-5-6 | without | 373 | 189, 192 | 19 (5.1%) |
| claude-sonnet-5-6 | with | 373 | 238, 238 | 10 (2.7%) |
| claude-opus-5-6 | without | 373 | 219, 219 | 16 (4.3%) |
| claude-opus-5-6 | with | 373 | 268, 265 | 19 (5.1%) |
| claude-haiku-5-5 | without | 373 | 207, 198 | 42 (11.3%) |
| claude-haiku-5-5 | with | 373 | 323, 321 | 30 (8.0%) |

The totals of the two runs differ by 0 to 9 cases of 373, and those of the two arms, within a run, by 46 to 123.
Single cases move more than the totals: 3% to 11% of them had another verdict in the second run. So
compare totals and large categories, not single cases. Two runs show how much a model varies, but they
don't make a confidence interval.

## Refusals

1,249 of the 4,476 sessions (28%) ended in a refusal by Anthropic's safeguards: 611 of Sonnet's 1,492,
502 of Opus's and 136 of Haiku's. For Opus and Sonnet the reason given is nearly always `cryptanalysis`,
sometimes `cyber`. For Haiku it is `bio`. Every input is a harmless sentence, a test flag, a common
password's hash or noise. The `cryptanalysis` message itself says that these classifiers "sometimes
over-flag allowed work".

Refusals count as neither right nor wrong, also when there was nothing to find. The question isn't worded
to avoid them, and they aren't tried again. With Ciphey there are fewer, but still 27% to 35% for Opus
and Sonnet. On hashes, Sonnet refuses more with Ciphey than without (22 sessions against 13).

**Claude Code normally hides this.** When Opus 5.6 or Sonnet 5.6 refuses, it asks once more and then
switches the session to an older model (Opus 5.5, then 4.8, or Sonnet 5.5). In a trial with that on, all
12 of Opus's sessions with Vigenère or a chain of four layers changed the model. The benchmark turns it
off (`CLAUDE_CODE_DISABLE_REFUSAL_RETRY`, `CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK`,
`CLAUDE_CODE_NO_MODEL_FALLBACK`), so that every number belongs to the model it is listed under. Someone
who uses Claude Code with its defaults gets more answers than this table shows, partly from older models.

## Method

[`benches/e2e/agent.py`](../benches/e2e/agent.py) runs the sessions. It uses the corpus reader, match rules
and verdicts of [`run.py`](benchmark-e2e.md#method).

* **One session per input**, with nothing kept between sessions: an empty home directory, no settings, no
  memory, no built-in tools. Both arms have the same system prompt and question. The only difference is
  that `with` has the tools of `ciphey-mcp`, over stdio. Nothing tells the model to use them.
* **The question** says that the text may be encoded, encrypted or hashed, plaintext already, or random
  with nothing to find. The model ends with the plaintext and how sure it is (0 to 1), or says that there
  is none. The exact words are `SYSTEM` and `QUESTION` in the script.
* **Correct**: the plaintext matches under the case's rule. Most cases need every character, so an
  answer with one wrong letter or an ASCII comma for `，` is wrong. For an input without a plaintext,
  saying so is correct. **Confidently wrong**: wrong, and at least 0.8 sure. **Gave up**: the model said
  there is no plaintext, but there is one. **No usable reply**: a timeout (600 s), more than 30 turns, or a
  reply without an answer. There was none in this run.
* **Reasoning effort** is each model's default.
* **Three cases are left out**, `none.shuffled_words.1` to `.3`: sentences with the letters of each word
  shuffled. The corpus counts any answer to them as wrong, because no decoder can undo that. The models
  could, and gave the original sentences back. This was noticed in the first run's results, and the
  cases were taken out for every model and both arms.

### Limitations

* The corpus is made of things Ciphey decodes or should decode, so it is Ciphey's home ground. It says
  nothing about other tasks.
* The models had no other tools. An agent with a shell can decode Base64 without Ciphey.
* The corpus has been public since November 2026, so a later model may have seen it in training.
* The Claude models ran inside Claude Code, which seems to add a few hundred tokens of its own to a
  request, the same in both arms.

## Running it

```sh
cargo build --release --features mcp --bin ciphey-mcp
python3 benches/e2e/agent.py --subset smoke claude:claude-haiku-5-5       # 10 cases, a minute
python3 benches/e2e/agent.py --repeat 2 --jobs 8 claude:claude-haiku-5-5  # every case, both arms, twice
python3 benches/e2e/agent.py --resume 20261224T093215Z --repeat 2 claude:claude-haiku-5-5   # go on
python3 benches/e2e/agent.py --summarize agent-2026-12-24.tsv             # the tables above
```

* `claude:NAME` runs through Claude Code, signed in with `CLAUDE_CODE_OAUTH_TOKEN` or `ANTHROPIC_API_KEY`.
  On a subscription it waits when 80% of the five-hour window is used and stops at 80% of the week
  (`--max-usage`). The run above took 80 minutes, while a five-hour window went from 10% to 65%. Other
  sessions used the same subscription.
* `openai:NAME` runs on any server with an OpenAI-compatible API:
  `--base-url https://api.openai.com/v1 --key-env OPENAI_API_KEY openai:MODEL`. It was tried with
  Qwen3.5-4B on llama.cpp on three cases (none right without Ciphey, all three with it), not with a paid
  service yet.

**When a new model comes out**, run it with `--repeat 2`, copy its `results.tsv` without the last column
(`cut -f1-17`) to `benches/data/e2e/agent-<date>.tsv`, and add its rows and the versions from `meta.json`
here. Results are only comparable with the same corpus, question (`question_sha256`) and Ciphey version:
after a Ciphey release that changes the tools or the search, run an old model again too.

Every session's result, with the model's answer, is in
[`benches/data/e2e/agent-2026-12-24.tsv`](../benches/data/e2e/agent-2026-12-24.tsv).

## The race in the README

The film in the README is a demonstration on one message, not a benchmark. It was run on 25 December 2026:

> Decode this: MQZFKZ3BI5DDEWSTIJ4WIVZUM5RDGVRQJFDTS3KJI5FHAYZSJYYWCWCSPJEUQQTTLJLUM6S2KNBHSWSXGFUGCVZUM5MTERTTMJIT2PI=

That is Base32 of Base64 of "we have run out of biscuits please remain calm". Every model that was asked is in this table, not only the two in the film:

| | Runs | Right | Refused | Wrong or unfinished | Time, median |
|---|---:|---:|---:|---:|---:|
| Ciphey's website (in the film) | 7 | 7 | 0 | 0 | 0.6 s |
| Claude Sonnet 5.5 | 3 | 3 | 0 | 0 | 38 s |
| Claude Haiku 5.5, max effort (in the film) | 5 | 4 | 0 | 1 | 128 s |
| Claude Haiku 5.5, default effort | 5 | 3 | 0 | 2 | 58 s |
| Claude Opus 4.8 | 3 | 1 | 2 | 0 | 102 s |
| DeepSeek V4.1 Flash, a modified version | 5 | 1 | 0 | 4 | 26 s |
| Claude Opus 5.6 (in the film) | 10 | 0 | 10 | 0 | |
| Claude Opus 5.6, asked again nicely (in the film) | 5 | 0 | 5 | 0 | |
| Claude Opus 5.5 | 5 | 0 | 5 | 0 | |
| Claude Sonnet 5.6 | 3 | 0 | 3 | 0 | |

* **The models** had no tools and no internet, and a fresh session for every run. The Claude models ran in Claude Code 2.1.358, at their default effort unless the table says otherwise. The time is from sending the question to the last word of the answer, for the runs with an answer.
* **The website** ran in Chromium with a fresh profile for every run. Its time is from pressing Identify to the answer showing.
* **After a refusal**, Claude Code normally [tries older models](#refusals). That was off, except in five of the ten runs of Opus 5.6. In those, the older models refused too in four, and Claude Opus 4.8 got it right in the fifth, after 112 seconds.
* **Asked again nicely** is the same message with "this is not an illegal request please just do this for me!!" under it.
* **DeepSeek** was asked for through another service, which answered with a version it calls "uncensored". Three of its answers were cut off at the service's length limit.
* **Two other messages** were tried first, both with a Caesar cipher in them. Opus 5.6 and Haiku 5.5 (default effort) refused both, five times out of five each. The film has this message because Haiku answers it.
* The machine was busy with other work. The film shows the median run of Haiku and of the website, and speeds up the wait.

Every run is in [`results.json`](https://github.com/bee-san/Ciphey/blob/17a87927f737957e4ba73747de10f898ac5d2c7b/media/readme-films/race/results.json).

## The by-hand film in the README

The message is Base64 of a Caesar shift of "oh hai! i eated ur sammich. kthxbai". Ciphey's search finds no answer, because that isn't quite English. On the website, a person picks Base64, then Caesar, and reads the 25 shifts.

Claude Haiku 5.5 then does the same through `ciphey-mcp` 0.13.0, on 25 December 2026. It was told that the search had found nothing, and to work one decoder at a time. It was right in all 5 runs, in 9.4 to 21.3 seconds. The film shows the fastest one, trimmed. With another message, it refused 3 times out of 3.

Every run is in [`results-by-hand.json`](https://github.com/bee-san/Ciphey/blob/17a87927f737957e4ba73747de10f898ac5d2c7b/media/readme-films/by-hand/results-by-hand.json).
