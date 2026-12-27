# End-to-end benchmark

How well and how fast the `ciphey` binary decodes, measured on a frozen corpus, with the same
corpus run through ciphey 0.12.0 (the last release before the baseline), Python Ciphey 5.14.0 and CyberChef's
Magic. Decoder PRs use its quick subset to show they don't make Ciphey slower or worse
([benches/README.md](../benches/README.md#end-to-end-benchmark-the-check-for-decoder-prs)).
[agent-benchmark.md](agent-benchmark.md) runs language models on the same corpus.

| Path | What |
|---|---|
| [`benches/e2e/run.py`](../benches/e2e/run.py) | the runner: one tool, or two interleaved (A/B); standard library only |
| [`benches/e2e/corpus.py`](../benches/e2e/corpus.py) | generates the corpus from the plaintexts and a fixed seed, `--check`s and `--verify`s it |
| [`benches/data/e2e/corpus-v1.tsv`](../benches/data/e2e/corpus-v1.tsv) | corpus v1, 376 cases (frozen) |
| [`benches/data/e2e/plaintexts.tsv`](../benches/data/e2e/plaintexts.tsv) | the plaintexts, with their sources |
| [`benches/e2e/setup.sh`](../benches/e2e/setup.sh) | installs ciphey 0.12.0, Python Ciphey, CyberChef and the generator's packages, pinned |
| `benches/e2e/python_ciphey.py`, `cyberchef.mjs`, `cyberchef.py` | the Python Ciphey and CyberChef adapters |
| `benches/e2e/verify.py` | `corpus.py --verify`: decodes the corpus again with other implementations |

## Running it

```sh
cargo build --release
python3 benches/e2e/run.py target/release/ciphey                        # every case, ~1-6 minutes
python3 benches/e2e/run.py --subset quick OLD/ciphey target/release/ciphey   # A/B, ~1 minute
python3 benches/e2e/run.py --ids 'chain5.*' target/release/ciphey      # ids by substring or glob
benches/e2e/setup.sh                                                    # the other tools, in .tools/
python3 benches/e2e/run.py v0.12.0=.tools/ciphey-0.12.0/bin/ciphey
python3 benches/e2e/run.py python-ciphey:.tools/pyciphey/bin/python
python3 benches/e2e/run.py cyberchef:.tools/node cyberchef-intensive:.tools/node
python3 benches/e2e/run.py --summarize target/e2e/*/results.tsv          # one table from saved runs
python3 benches/e2e/run.py --selftest           # the output parsers and verdict rules, no binary
python3 benches/e2e/run.py --category no_answer --check --allowed-failures 4 target/release/ciphey   # the release gate
```

A tool is `[name=][adapter:]path`, the adapter one of `ciphey` (the default: any ciphey
binary), `python-ciphey` (the Python of a venv with Python Ciphey), `cyberchef` and
`cyberchef-intensive` (a directory inside the repository with `node_modules/cyberchef`). Every run writes
`results.tsv` (one line per case and tool: status, verdict, seconds, decoder path, answer),
`summary.md` and `meta.json` (versions, sha256 of the binary and the corpus, timeout,
threads, `uptime` before and after) to `target/e2e/<UTC time>/`. `--corpus` picks a corpus
from `benches/data/e2e/` and `--summarize` reads runs from `target/e2e/` and the baselines
in `benches/data/e2e/`; the runner takes no other paths.

## Method

Every run of a case:

* gets a fresh `HOME` with the default `~/.ciphey/config.toml`
  ([`benches/data/config.toml`](../benches/data/config.toml)), so nothing is cached and the
  first-run setup doesn't start;
* is `ciphey -d -c 5 --text=INPUT`: no human checker, a 5 second search timeout (Ciphey's
  default), the input on the command line, stdin from `/dev/null`, `RAYON_NUM_THREADS=4`;
* is killed after 6 seconds of wall-clock time (any tool), and its time is the wall-clock time
  of the whole process.

Cases run one at a time. With two tools, each case runs on both back to back, A first on even
cases and B first on odd ones, so the host's load affects both alike. The A/B report lists
every case whose verdict differs and the geometric mean of the per-case time ratios B/A, with
a 95% confidence interval from Student's t on the log ratios.

**Verdicts.** A case's answer is the text after `The plaintext is:`, up to the last "the
decoder(s) used" line. It is **correct** if it equals the expected plaintext after the case's
match rule, **wrong** if it doesn't (a false positive), and **nothing** if the tool found no
plaintext ("ciphey has failed to decode the text."), ran out of time or crashed. Output with
neither an answer nor that message counts as an error, so a broken binary isn't credited with
giving up. For an input with no plaintext (`no_answer`) giving up is correct and any answer
is wrong, including "Your input text is the plaintext". `run.py --selftest` checks these rules
and the parsers on canned output of master, 0.12.0, Python Ciphey and CyberChef. The match
rules, in the `match` column, are:

| Rule | Compares | Used for |
|---|---|---|
| `exact` | the text, trailing whitespace ignored | most cases |
| `fold` | case-folded, runs of whitespace as one space | encodings that lose case (Morse, Braille, T9, Baudot, ...) |
| `letters` | letters and digits only, case-folded | encodings that also lose spaces (A1Z26, Baconian, Polybius, tap code, Playfair, Hill, ...) |
| `json` | the parsed JSON | JWT payloads |

**Determinism.** Accuracy doesn't depend on the run, except for cases that finish close to the
timeout. `--repeat N`, or an A/B run of a binary against itself, lists every case whose
verdict changed. The baseline's own check is under [Determinism](#determinism).

### The other tools

They run on the same corpus, timeout and machine, and each is reported only on the cases it
is **comparable** on (the `tools` column): the cases whose every layer it has a decoder for.

* **ciphey 0.12.0**, `cargo install ciphey --version 0.12.0 --locked`, run exactly like
  master. Every case.
* **Python Ciphey 5.14.0** (the latest on PyPI, 2021-06-06), on CPython 3.9.25 because
  `cipheycore` has no wheels for later versions. [`python_ciphey.py`](../benches/e2e/python_ciphey.py)
  does what `ciphey -q -t TEXT` does (verbosity below zero turns its human checker off) and
  also prints the decoder path. Its decoders are the 37 modules it registers: no A1Z26,
  Base58 Flickr, URL-safe Base64, Base65536, Z85, DNA, DTMF, railfence or substitution (the
  files of the first seven exist but aren't imported), an ASCII shift within 0 to 127 only,
  and only an English checker, so it isn't compared on other languages. Its hash cracker
  (`hash.py`, which looked hashes up on web sites) isn't registered either, so hashes aren't
  compared. Its ~0.85 s start-up is in its times.
* **CyberChef 11.5.0** (npm `cyberchef`, Node.js API), the Magic operation with its default
  settings: depth 3, no intensive mode, no extensive language support, no crib. Magic
  doesn't give one answer but a ranked list; its answer here is its first suggestion, baked
  on the whole input (Magic keeps only the first 100 characters of each). When nothing ranks
  above the input itself, it counts as "nothing", which is correct for plaintext input.
  `cyberchef-intensive` is the same with intensive mode on, which also brute-forces
  single-byte XOR, bit rotations and 152 text encodings on the first 100 bytes. Magic only
  tries an operation when one of its detection patterns matches the data (46 of CyberChef's
  505 operations have one), so it has no Caesar, ROT13, Vigenère, Atbash or reversed text.
  A case is comparable on CyberChef when, at every layer, the operation that undoes it is
  among those Magic's own detection (`findMatchingInputOps`) picks for the data at that layer,
  and the case has at most 3 layers, the most a recipe gets at the default depth. In
  intensive mode a layer can also be one of the brute-forces. So zero-padded octal (`040`),
  inputs shorter than a pattern's minimum length and the 20 chains of 4 or 5 layers don't
  count against it. Both modes run in one warm Node process: CyberChef's 1.6 s start-up
  isn't in its times, and a worker that dies only costs its case. The summary also says how
  often the answer was among Magic's first five suggestions.

## Corpus v1

376 cases, generated by `corpus.py` with seed 20261104 and frozen: re-running the generator
with the tools `setup.sh` installs reproduces the file byte for byte (`corpus.py --check`).
A change to the cases makes a corpus v2 next to it, so that results stay comparable; the
runner records the corpus's sha256 (v1: `5ea4362e4939…`).

| Category | Cases | What | Python Ciphey | CyberChef (intensive) |
|---|---:|---|---:|---:|
| `encoding` | 119 | one layer (a few with Base64 or hex outside) of each of 87 encodings Ciphey decoded when the corpus was made, some in two formats, and of 27 it got decoders for later | 31 | 40 (46) |
| `classical` | 59 | 42 ciphers and keys Ciphey cracked when the corpus was made (Caesar, ROT13, ROT47, ROT18, Atbash, affine, Vigenère, Beaufort, autokey, railfence, route, substitution, Playfair, Hill, single-byte and repeating-key XOR, ASCII shift, reversed text) and 12 it got crackers for later | 26 | 0 (3) |
| `hash` | 16 | MD5, SHA-1, SHA-256 and NTLM of four common passwords | - | - |
| `chain` | 40 | 2 to 5 layers, ten of each: half only base encodings, half with a classical cipher inside | 40 | 9 (9) |
| `flag` | 30 | CTF flags in 12 formats under 30 encodings and chains, 7 of them with random hex inside | 28 | 15 (16) |
| `short` | 15 | 2 to 11 characters (`go`, `yes`, `hi mom`) | 15 | 6 (6) |
| `long` | 12 | 713 to 2,445 characters of public-domain prose | 10 | 5 (5) |
| `language` | 36 | German, French, Spanish, Italian, Portuguese, Dutch, Polish, Turkish, Russian, Chinese, Japanese and Korean, as Base64, hex and plaintext | - | 36 (36) |
| `plaintext` | 10 | input that already is the plaintext: sentences, a URL, an email address, an IP address, JSON, a shell command, a flag, code | 10 | 10 (10) |
| `no_answer` | 39 | random letters, digits, hex and Base64 of random bytes, keyboard mashing, English letter-bigram gibberish, sentences with each word's letters shuffled, CJK, emoji, symbols | 39 | 39 (39) |

101 cases are comparable on all four tools: 62 with an answer and the 39 without one.

**Expected failures.** The `xfail` column marks cases Ciphey couldn't decode when the
corpus was made, so that the decoder PRs' gains show up: 39 encodings and ciphers it had no
decoder for, each tagged with its issue from [#1030](https://github.com/bee-san/Ciphey/issues/1030)
(Base45 #923, Base62 #924, Bech32 #931, Modhex #932, xxencode #934, Bubble Babble #936,
UTF-7 #942, EBCDIC #944, Cisco type 7 #949, base-N codes #953, Chuck Norris #954, Manchester
#955, DNA 2-bit #967, upside-down #970, Zalgo #972, runes #974, Kenny #979, Pig Latin #980,
reversed words #983, Brainfuck dialects #985, Whitespace #986, ROT8000 #993, Trithemius #995,
skip #998, Redefence #999, Porta #1004, four-square #1008, Bifid #1009, Nihilist #1012,
ADFGX/ADFGVX #1013, columnar #1014, double transposition #1015, fractionated Morse #1016, bit
rotation #1019, Zstandard #1025, LZ4 #1026, LZ-String #1027), the hashes (#1029), and the other
languages (gibberish-or-not 6). All of those decoders and the hash cracker are on master now; the
corpus is frozen, so the marks stay. The summary counts them on their own for Ciphey.

**How the ciphertexts were made.** Never with Ciphey's decoders, always with something
independent: Python's standard library (Base64/32/16/85, Ascii85, binascii, quopri,
email.header, idna, utf-7, cp037, gzip, zlib, bz2, lzma, hashlib, hmac), PyPI references
(base45, base58, base65536, base91, base92, pybase62, pycipher, lz4, zstandard, lzstring,
cipheydists's galactic table), CyberChef's encoders (Citrix CTX1,
ROT8000, A1Z26, Bacon), the npm `jsfuck` reference encoder, or a few lines written from the
published definition and cited in the code (MD4 for NTLM from RFC 1320, Z85 from ZeroMQ RFC 32, Bech32 from BIP-173,
Bubble Babble, Monero's Base58, ITA2, the standard genetic code, AAEncode ported from
Hasegawa's encoder, Delastelle's four-square, ...). `corpus.py` checks known answers of the
hand-written ones when it starts (`selftest`), and `corpus.py --verify` decodes the corpus
again with a second implementation, mostly CyberChef's decoders, plus PyPI and the standard
library, Node.js `eval` for JSFuck and AAEncode, and a Brainfuck interpreter: 267 of the 315
cases with layers check out and none disagree. The other 48 use one of 47 layers nothing
else here decodes (keypad and tap codes, NATO, Polybius, Pollux, 01248, DNA codons,
Baudot, keyboard shifts, Hill, Nihilist, ...).

**Plaintexts.** Written for this benchmark (sentences, short texts, the other languages, flag
contents, the plaintext inputs), and five paragraphs of public-domain books from Project
Gutenberg chosen to be outside both Ciphey's quadgram table and gibberish-or-not 6's training
books (its `en_test` list):

| Ebook | Title | sha256 of the file used |
|---|---|---|
| 1250 | Anthem | `73057e044f9d2b7db1904c55bcfc2233344fd497facb82092be3cf76ceb83f20` |
| 26184 | Simple Sabotage Field Manual | `c009a5c1f171ca1952456d477d328dfc4e4007c1bd05f17590bec37ee1d5b488` |
| 161 | Sense and Sensibility | `7bcd77c45cb32fb8d9f89402561270cc6a911c0a4e20667176d5be779fc3974a` |
| 67098 | Winnie-the-Pooh | `4bef0cc815e2c9f3188c3a0f992c817d1829139d77bbfaffb07b815d6175976c` |

## Baseline, 2026-11-04

On the Ciphey program's shared build host: an AMD EPYC 9R14 KVM guest with 64 vCPUs, Amazon
Linux 2023, kernel 6.12, with a load average of 44 to 54 from other jobs during every run.
Corpus v1, timeout 5 s, `RAYON_NUM_THREADS=4`.

| Tool | Version | Runs (UTC) |
|---|---|---|
| ciphey master | 9350174d, `cargo build --release --locked`, rustc 1.99.1 | with 0.12.0, interleaved: 18:07 to 18:22 |
| ciphey 0.12.0 | crates.io, `cargo install --locked` | see master |
| Python Ciphey | 5.14.0 on CPython 3.9.25 | 18:22 to 18:32 |
| CyberChef Magic | npm `cyberchef` 11.5.0 on Node.js 24.21.0 | 18:32, intensive 18:32 to 18:38 |

The per-case results are in [`benches/data/e2e/baseline-2026-11-04.tsv`](../benches/data/e2e/baseline-2026-11-04.tsv),
without the answers and with decoder paths cut to 100 characters;
`python3 benches/e2e/run.py --summarize benches/data/e2e/baseline-2026-11-04.tsv` prints
every table below. The commands, with master's release binary copied to
`.tools/ciphey-master-9350174d/` and the other tools installed by `setup.sh`:

```sh
python3 benches/e2e/run.py master=.tools/ciphey-master-9350174d/ciphey v0.12.0=.tools/ciphey-0.12.0/bin/ciphey
python3 benches/e2e/run.py python-ciphey:.tools/pyciphey/bin/python
python3 benches/e2e/run.py cyberchef:.tools/node
python3 benches/e2e/run.py cyberchef-intensive:.tools/node
python3 benches/e2e/run.py master=.tools/ciphey-master-9350174d/ciphey master=.tools/ciphey-master-9350174d/ciphey
```

### Accuracy

Correct answers of the cases each tool ran (for `no_answer`, giving up). The tools ran
different cases, the ones they are comparable on, so compare tools in the
[head-to-head table](#head-to-head) and read this one down its columns.

| Category | master | 0.12.0 | Python Ciphey 5.14.0 | CyberChef | CyberChef, intensive |
|---|---:|---:|---:|---:|---:|
| encoding | 87/119 (73%) | 25/119 (21%) | 27/31 (87%) | 37/40 (92%) | 36/46 (78%) |
| classical | 44/59 (75%) | 11/59 (19%) | 18/26 (69%) | - | 3/3 |
| hash | 0/16 | 0/16 | - | - | - |
| chain | 25/40 (62%) | 1/40 (2%) | 21/40 (52%) | 9/9 | 8/9 |
| flag | 28/30 (93%) | 7/30 (23%) | 17/28 (61%) | 11/15 (73%) | 0/16 (0%) |
| short | 9/15 (60%) | 9/15 (60%) | 7/15 (47%) | 5/6 | 2/6 |
| long | 11/12 (92%) | 4/12 (33%) | 7/10 (70%) | 4/5 | 3/5 |
| language | 8/36 (22%) | 11/36 (31%) | - | 36/36 (100%) | 34/36 (94%) |
| plaintext | 10/10 (100%) | 9/10 (90%) | 9/10 (90%) | 9/10 (90%) | 3/10 (30%) |
| no_answer | 12/39 (31%) | 2/39 (5%) | 37/39 (95%)¹ | 35/39 (90%) | 6/39 (15%) |
| **all** | **234/376 (62.2%)** | **79/376 (21.0%)** | **143/199 (71.9%)** | **146/160 (91.2%)** | **95/170 (55.9%)** |

¹ 33 of Python Ciphey's 37 are runs killed at 6 s; it gave up by itself, within 1.2 s, only on
the two CJK strings, the emoji and the symbols.

Without the 92 expected failures (no decoder yet, hashes, other languages), master gets
226 of 284 cases right (79.6%) and 0.12.0 68 (23.9%): encodings 87/92 against 25/92,
classical ciphers 44/47 against 11/47, flags 28/29 against 7/29. 8 of master's expected
failures pass already, all of them other languages (French and Spanish in every form, German
and Italian as hex), and 11 of 0.12.0's.

#### Head to head

The 101 cases every tool is comparable on: 62 with an answer (18 encodings, 9 chains of base
encodings, 14 flags, 6 short and 5 long texts, 10 plaintext inputs) and the 39 without.

| Tool | Correct of 62 | Wrong | Nothing | False positives of 39 | Median time | p90 time |
|---|---:|---:|---:|---:|---:|---:|
| master | 57 (91.9%) | 3 | 2 | 27 (69%) | 61 ms | 5.43 s |
| 0.12.0 | 31 (50.0%) | 20 | 11 | 37 (95%) | 0.14 s | 5.09 s |
| Python Ciphey 5.14.0 | 52 (83.9%) | 8 | 2 | 2 (5%)¹ | 1.30 s | 6.04 s |
| CyberChef | 55 (88.7%) | 6 | 1 | 4 (10%) | 4 ms | 19 ms |
| CyberChef, intensive | 31 (50.0%) | 24 | 7 | 33 (85%) | 1.28 s | 4.16 s |

### Time

| Tool | All cases: median / p90 / p99 | Correct answers: median / p90 | No answer: time to give up, median |
|---|---|---|---|
| master | 61 ms / 5.51 s / 5.66 s | 49 ms / 78 ms (222) | 5.54 s (its 5 s timeout) |
| 0.12.0 | 0.15 s / 5.11 s / 6.03 s | 75 ms / 0.14 s (77) | 5.21 s |
| Python Ciphey 5.14.0 | 1.64 s / 6.04 s / 6.05 s | 1.22 s / 2.19 s (106) | 6.04 s (33 of its 37 killed at 6 s) |
| CyberChef | 4 ms / 12 ms / 88 ms | 4 ms / 12 ms (111) | 2 ms |
| CyberChef, intensive | 1.77 s / 4.10 s / 6.21 s | 1.88 s / 3.97 s (89) | 0.13 s |

Ciphey's and Python Ciphey's times are whole processes, start-up included (under 50 ms for
Ciphey, about 0.85 s for Python Ciphey); CyberChef's are calls into a warm process.

### Determinism

Master against itself over the whole corpus, interleaved (`run.py master=… master=…`, 18:38
to 18:52 UTC), gave the same 234/376 in both runs and in the baseline run, with no verdict
different in any of the three; the time ratio of the pair was 0.999 (95% confidence interval
0.984 to 1.015). Earlier runs of the same binaries on the same inputs (before the CyberChef
tags were redone) differed in one or two expected failures each, found as junk answers close
to the 5 s timeout (`lang.ru.base64`, `hash.sha1.3`), and 0.12.0 differed in four of its own
near the timeout (net 0). On the quick subset (76 cases), master against itself took 54 s,
changed no verdict and had a time ratio of 0.991 (0.956 to 1.027); master against 0.12.0
lists 43 changed verdicts there and `--check` fails, as it should.

### What stands out

* Where it has decoders, master is far ahead of 0.12.0 (79.6% against 23.9%), mostly because
  0.12.0 accepts junk: 230 of its 297 misses are wrong answers, typically from long chains of
  Vigenère, railfence and ROT47.
* On the cases all tools can do, master answers 57 of 62 right, ahead of CyberChef (55) and
  Python Ciphey (52), and about 20 times faster than Python Ciphey (median 61 ms against
  1.30 s). CyberChef answers in a few milliseconds but only within its detection patterns and
  three layers; master also solves 7 of the 20 chains of 4 and 5 layers that Magic's default
  depth can't reach (Python Ciphey 9).
* Master's weak spot is **inputs with no answer**: it returns junk for 27 of 39 (all six
  English-like letter strings, the four keyboard mashings, the three shuffled sentences, the
  three digit strings and 11 of the other 23 random strings), where CyberChef gives up on 35
  and Python Ciphey on 37, 33 of them by running out of time.
* Chains get harder with depth: master solves 9, 9, 5 and 2 of the ten chains of 2, 3, 4 and
  5 layers (Python Ciphey 5, 7, 5, 4).
* Hashes (0/16, #1029), other languages (8/36, gibberish-or-not 6) and short texts (9/15) are
  the other gaps. Of the 92 single encodings Ciphey has decoders for, master missed 5: Base58
  Monero (its decoder uses bs58's `MONERO` alphabet, which is Bitcoin's, and reads the text as
  one number instead of Monero's 8-byte blocks), binary written with X and Y separated by
  spaces (`simplesubstitution` sees three symbols), T9 with a word outside its dictionary, and
  the zero-width and acrostic texts, where it takes the cover text for the plaintext. Of the 47
  classical ciphers it missed a substitution (one letter wrong), a Playfair and a Hill cipher
  of 18 letters.
* CyberChef's intensive mode makes Magic worse at first suggestions: its text-encoding
  brute force ranks CJK readings of Base64 above the right answer.

## Current numbers, 2026-12-23

Master at `8e072cb4` (0.13.0), `cargo build --release --locked` with rustc 1.100.1, on a GitHub
Actions runner with 4 logical CPUs (AMD EPYC 9V74, load average 1.5 to 2.9). Corpus v1 and
`run.py`'s defaults, as in the baseline. Four runs of every case gave the same verdicts.

| Category | Baseline, 2026-11-04 | Now | Wrong | Nothing |
|---|---:|---:|---:|---:|
| encoding | 87/119 (73%) | 109/119 (92%) | 7 | 3 |
| classical | 44/59 (75%) | 54/59 (92%) | 0 | 5 |
| hash | 0/16 | 12/16 (75%) | 0 | 4 |
| chain | 25/40 (62%) | 30/40 (75%) | 3 | 7 |
| flag | 28/30 (93%) | 29/30 (97%) | 0 | 1 |
| short | 9/15 (60%) | 9/15 (60%) | 0 | 6 |
| long | 11/12 (92%) | 11/12 (92%) | 0 | 1 |
| language | 8/36 (22%) | 10/36 (28%) | 0 | 26 |
| plaintext | 10/10 (100%) | 10/10 (100%) | 0 | 0 |
| no_answer | 12/39 (31%) | 37/39 (95%) | 2 | 0 |
| **all** | **234/376 (62.2%)** | **311/376 (82.7%)** | **12** | **53** |

Without the 92 expected failures it is 256 of 284 (90.1%), against 226 (79.6%). 55 of the 92
pass now: 32 of the 39 encodings and ciphers that had no decoder, 12 of the 16 hashes, 10 of the
36 texts in other languages, and a flag.

A case takes 77 ms at the median and 0.30 s at p90, all 376 together 63 s. An input without a
plaintext is given up after 0.24 s at the median. The baseline ran on another machine, so its
times don't compare.

**Still missed**, by category:

* `hash`: the four NTLM hashes. [#1251](https://github.com/bee-san/Ciphey/pull/1251), merged after
  this run, cracks them: 16 of 16.
* `language`: German, French and Italian pass in every form, Spanish only as hex, the other eight
  languages not at all ([#1161](https://github.com/bee-san/Ciphey/issues/1161)).
* `short`: the same six cases as in the baseline. [#1270](https://github.com/bee-san/Ciphey/pull/1270),
  merged after this run, finds five of them: 14 of 15. The sixth is `go` in a Caesar cipher. It
  also solves three of the encodings below, which have short plaintexts: Chuck Norris (`hi mom`),
  Pikalang (`dog`) and Whitespace (`Run.`).
* `flag` and `long`: a flag under Vigenère, and a long text in Base64 inside hex.
* `chain`: 9, 10, 8 and 3 of the ten chains of 2, 3, 4 and 5 layers are solved.
* `no_answer`: random capitals (Hill) and English-like letters (Baconian behind ROT47). Neither has
  an answer since [#1256](https://github.com/bee-san/Ciphey/issues/1256), see below.
* `encoding` and `classical`: five encodings from the expected failures (UTF-7, Chuck Norris,
  Manchester, Pikalang, Whitespace), T9 with a word outside its dictionary, two zero-width texts
  and the acrostic (the cover text is taken for the plaintext), the 26-letter Baconian (read as
  Four-square), ADFGX and ADFGVX, and one substitution, one Playfair and one Hill cipher.

Four cases that the baseline solved are lost: `enc.bacon26.1`, `enc.zero_width_sep.1`,
`lang.es.base64` and `lang.es.plain`. The corpus also doesn't show what the rule below cost on
plain Vigenère in that version.

## Inputs with no answer: the release gate

Without the rule below, Ciphey answers most of the inputs that have no plaintext, with gibberish.
An agent reading `ciphey --json` or the MCP server can't tell such an answer from a real one, so it
matters more there than at a terminal.

**What the junk has in common.** Nearly all of it comes through two or more decoders that can bend
their input freely: a *transform* (Caesar, ROT47, reversing, the rail fence, keyboard shifts, ...: a
few dozen readings of any text) or a *key-fitting* cracker (Vigenère, substitution, XOR, T9, ...: a
key chosen to make the output read well). Encodings are *fixed*: their input has one reading.
[`src/decoders/freedom.rs`](../src/decoders/freedom.rs) sorts the decoders. Unless a crib
(`--regex`) or a wordlist accepted the plaintext, or `--top-results` asked for all of them:

* Behind one free step, an English answer needs four letters. The checker also takes a letter or two
  with an accent, which Base91 makes of random text. Text without spaces also has to be likelier in
  English than by chance, by more than the number of keys that were tried. So do the answers of four
  decoders that made English of random text alone
  ([#1256](https://github.com/bee-san/Ciphey/issues/1256)): Hill (157,248 keys of 2×2), and by a
  margin of their own the null cipher, T9, and Baconian in the letter case of a text behind another
  cipher.
* Behind two, both must be transforms that people stack (Caesar, ROT47, ROT18, Atbash, Reverse,
  Reverse each word, the rail fence), or Reverse or Reverse each word and then Affine, Beaufort,
  Vigenère or single-byte XOR. The answer has to be 1,000 times likelier in English than the number
  of readings explains. Behind two transforms, or a reversal and Vigenère, known words will do
  instead: at least 60% of them, with six letters or more in those of three letters and up. So will a
  CTF flag with a flag word in its prefix behind two transforms, and any CTF flag that the flag
  checker takes behind a reversal and single-byte XOR, which changes the braces too.
* Other paths are left to [the deep pass](#the-deep-pass), if there is time for it. A final Reverse
  right after a key-fitting step doesn't count as a step: "repeating-key XOR, then reverse" is a real
  layering.

**Result** on corpus v1 (2026-12-23, `run.py` with its defaults, both builds in one run on a GitHub
Actions runner with 4 logical CPUs; "before" is master at `4936513e`):

| | before | with the rule |
|---|---:|---:|
| `no_answer` answered (false positives) | 29/39 | 2/39 |
| all cases correct | 274/376 | 310/376 |
| wrong answers | 75 | 12 |
| cases right before that are now wrong or missing | | 0 |
| run time of all cases | 275 s | 38 s |

**On other inputs.** The corpus has few inputs with two ciphers and 39 without a plaintext, so the
rule was measured on more: 390 inputs without one (the corpus's generator with ten other seeds), and
256 held-out Gutenberg sentences and phrases behind 16 pairs of ciphers, some with Base64 or hex in
between (ROT13 and Reverse, ROT47 around Base64, Vigenère and Reverse, ...).

| | before | rejecting any two free steps | with the rule |
|---|---:|---:|---:|
| inputs without a plaintext answered | 238/390 | 10/390 | 6/390 |
| pairs of ciphers solved | 221/256 | 30/256 | 216/256 |
| pairs of ciphers with a wrong answer | 18 | 9 | 5 |

The middle column is an earlier version of the rule, in an earlier build. What the rule gave up was
Vigenère under Reverse, which was found 6 times in 32 before: behind another cipher the key-fitting
crackers make English of random letters too often.

**Vigenère** ([#1254](https://github.com/bee-san/Ciphey/issues/1254)). The rule cost plain Vigenère too,
which these inputs don't cover. Atbash and then Beaufort undoes Vigenère, and Beaufort's key search was
the better one, so the search found many keys that way. Now the Vigenère cracker finds them itself: it
looks for the key with the most English letter pairs, improves it with quadgrams, and only answers if
the plaintext is 1,000 times likelier in English than the number of keys explains. That is enough to
allow it behind a reversal. 100 held-out sentences of 30 to 79 letters under `KEY`, `LEMON`, `CIPHER`,
`SECRET` and `CRYPTO` (2026-12-24, 5 s timeout, no crib):

| | before the rule (`4936513e`) | with the rule (`b77524e0`) | with the new key search |
|---|---:|---:|---:|
| Vigenère: right | 58 | 31 | 94 |
| ... of them via `Vigenere` / `atbash → Beaufort` | 31 / 27 | 31 / 0 | 94 / 0 |
| Vigenère, then reversed: right | 58 | 0 | 94 |
| wrong answers, both sets (200 inputs) | 34 | 2 | 0 |
| inputs without a plaintext answered | | 6/390 | 6/390 |
| pairs of ciphers solved | | 216/256 | 232/256 |

The six that are missing have 30 to 41 letters, too few for a key of five or six. The corpus v1 verdicts
are the same with the new key search as without it.

**Behind one free step** (2026-12-24, both builds in one run on a GitHub Actions runner; "before" is
master at `b77524e0`):

| | before | with the evidence |
|---|---:|---:|
| `no_answer` answered (false positives) | 2/39 | 0/39 |
| all cases correct | 315/376 | 317/376 |
| the 390 inputs without a plaintext answered | 6/390 | 1/390 |
| pairs of ciphers solved | 216/256 | 217/256 |
| Hill, held-out text of 20 to 60 letters, right / wrong | 136 / 3 of 150 | 135 / 1 of 150 |
| T9, first 2 to 10 words of held-out sentences, right / wrong | 80 / 52 of 150 | 77 / 52 of 150 |

The answer that is left is the input itself, which the English checker accepts: `uerous am the e
whered be s men ttomullyseasththeveve pe of`. The rule loses one Hill plaintext of 20 letters, and
T9 pairs of three-letter words such as `288 968` (`but you`): one in five random pairs of three
digits from 2 to 9 reads as two words as well.

**Behind a reversal** (2026-12-24, both builds in one run on a GitHub Actions runner; "before" is
master at `ed7c5a25`). The rule had also stopped the search from finding Affine and Beaufort under
Reverse, which builds from October to December did, such as
`zoybkgpeotgfyzeydtgtcewyzeomipywbsocugtczncpgngzk`. And its test for known words turned down
sentences with a few names or typing mistakes in them. Now the evidence for the whole answer is
compared with the number of readings (`src/decoders/evidence.rs`). 100 held-out sentences of 40 to 80
letters for each row and column, right / wrong:

| encrypted with | no spaces, before | no spaces, now | as written, before | as written, now |
|---|---:|---:|---:|---:|
| Affine, then reversed | 0 / 20 | 100 / 0 | 0 / 0 | 100 / 0 |
| reversed, then Affine | 0 / 19 | 100 / 0 | 0 / 0 | 100 / 0 |
| Atbash, Caesar, then reversed | 0 / 23 | 100 / 0 | 0 / 1 | 100 / 0 |
| Beaufort, then reversed | 0 / 1 | 99 / 0 | 0 / 1 | 76 / 0 |
| Vigenère, then reversed | 100 / 0 | 100 / 0 | 99 / 0 | 99 / 0 |
| Caesar, then reversed | 85 / 15 | 100 / 0 | 100 / 0 | 100 / 0 |
| Atbash, then reversed | 77 / 23 | 100 / 0 | 99 / 1 | 99 / 1 |
| ROT47, then reversed | 87 / 13 | 100 / 0 | 100 / 0 | 100 / 0 |
| rail fence, then reversed | 41 / 59 | 73 / 27 | 100 / 0 | 100 / 0 |
| Affine, Caesar, Atbash or Beaufort alone | 400 / 0 | 400 / 0 | 376 / 0 | 376 / 0 |

Of all 4,400 inputs of that test, which has other pairs too, 3,735 are solved instead of 2,569, with
43 wrong answers instead of 248, and none that was right before is lost. Most of the wrong ones left are
a rail fence read with a letter or two at the wrong end. A substitution under Reverse, and Affine under
a rail fence, are for the deep pass.

| | before | now |
|---|---:|---:|
| `no_answer` answered (false positives) | 0/39 | 0/39 |
| all cases correct | 325/376 | 329/376 |
| wrong answers | 10 | 6 |
| the 390 inputs without a plaintext answered | 1/390 | 1/390 |
| 2,700 others without one (patterns, few letters, shuffled letters, one-time pads, ...) answered | 416 | 154 |
| run time per case, geometric mean | 1 | 1.02 |

**Giving up early.** Most of the search space of an input without a plaintext is paths that the rule
leaves out, so the search runs out of them and answers "not found" instead of running to the timeout:
0.16 s at the median for the `no_answer` cases above, instead of 5.34 s (later 0.28 s, and 0.34 s with the deep pass).

### The deep pass

The search used to end there, a second into a budget of 5, 10 or 30. Now it goes on with the pairs of
ciphers that people do stack and that the rule above leaves out
([`src/searchers/deep_pass.rs`](../src/searchers/deep_pass.rs)), in three stages:

1. Reverse and then a transposition or one of the quick crackers; a rail fence and then Affine,
   Vigenère or Beaufort, and the other way round; Caesar, Atbash or Affine and then a transposition; and
   most of these under Reverse too.
2. A substitution by itself, for which the first pass only takes a quick look at texts of 100 letters or
   more, and Reverse and then one of the slow crackers (substitution, Bifid, four-square, ...).
3. A rail fence and then a substitution, Porta, Autokey, Trithemius, Hill or Bifid.

It starts from the input, from what encodings make of it, and from what encodings make of the output of
one cipher (`rot47 → Base64 → Vigenère`).

So many readings need more evidence. The letters of an answer have to be 100,000 times likelier in English
than the number of keys on its path explains (`margin_over_choices` in `freedom.rs`), however good its words
are. The checkers also accept a sentence with a few letters at the wrong end, so a stage is searched to its
end and its best reading is the answer, with a preference for the usual keys: a rail fence without an
offset, a small skip. It doesn't depend on the number of threads.

The Vigenère and Beaufort crackers go by letter pairs, and under a rail fence the letters aren't next to their
neighbours. [`fenced_key.rs`](../src/decoders/fenced_key.rs) looks for the key and the fence together.

**Result** (2026-12-24, both builds in one run on GitHub Actions runners with 4 logical CPUs, 30 s timeout;
"before" is master at `7a105428`). 11,800 sentences of 40 to 80 letters from four novels that Ciphey's tables
weren't made from, behind 59 stacks of two or three ciphers; three sentences each where a substitution is one
of them. Right / wrong of 100:

| encrypted with | no spaces, before | no spaces, now | as written, before | as written, now |
|---|---:|---:|---:|---:|
| rail fence, then Affine | 0 / 0 | 99 / 1 | 0 / 1 | 98 / 1 |
| rail fence, then Vigenère | 0 / 1 | 94 / 1 | 0 / 0 | 96 / 0 |
| Vigenère, then rail fence | 0 / 0 | 94 / 1 | 0 / 0 | 98 / 0 |
| rail fence, Affine, then reversed | 0 / 1 | 99 / 1 | 0 / 0 | 100 / 0 |
| substitution, then reversed | 0 / 0 | 85 / 14 | 0 / 0 | 92 / 8 |
| columnar transposition, then reversed | 0 / 16 | 80 / 19 | 4 / 1 | 98 / 2 |
| columnar transposition, then Caesar | 0 / 0 | 95 / 4 | 0 / 0 | 100 / 0 |
| Porta, then reversed | 0 / 0 | 99 / 0 | 0 / 0 | 98 / 0 |
| Bifid, then reversed | 0 / 1 | 95 / 1 | 0 / 1 | 97 / 1 |
| Vigenère, Base64, then ROT47 | 0 / 0 | 95 / 0 | 0 / 0 | 95 / 0 |
| rail fence, Vigenère, then Base64 | 0 / 0 | 94 / 0 | 0 / 0 | 92 / 0 |
| skip cipher, then reversed | 0 / 99 | 1 / 99 | 93 / 6 | 93 / 7 |
| Playfair, then rail fence | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| columnar transposition, then Vigenère | 0 / 1 | 0 / 1 | 0 / 0 | 0 / 0 |

| | before | now |
|---|---:|---:|
| all 11,800: right / wrong / nothing | 1,343 / 237 / 10,220 | 10,115 / 375 / 1,310 |
| 4,430 texts without a plaintext (random, shuffled, one-time pads, patterns, ...) answered | 255 | 255 |
| corpus v1: right / wrong of 376 | 329 / 6 | 329 / 6 |
| `no_answer` answered (false positives) | 0/39 | 0/39 |
| time for a short text without a plaintext, mean | 0.41 s | 0.65 s |
| time per case of corpus v1 that both solve, geometric mean | 1 | 1.03 |

Nothing that was right before is lost. The deep pass gave 9,141 of the answers, and 8,992 (98%) are the
plaintext to the letter. Of the 149 others, 100 have six letters or fewer wrong (`fordan` for `jordan`: a
substitution of a text with one J) and 32 have a few letters at the wrong end. None is gibberish. In these
inputs every text has a plaintext, so the `confidence` of such an answer is a more careful 0.8.

Of the texts without a plaintext, the one that came nearest had 4 times the evidence that its number of keys
explains, not 100,000 times. Of the 1,685 wrong or missing answers, 1,000 are pairs that no stage has: Playfair
under a rail fence, and Vigenère with a columnar transposition or a scytale, which need a key search of their
own, as the rail fence did. A skip cipher under Reverse is found by the first pass, which starts reading at
the wrong letter.

It is on everywhere, without an option: it runs only if there is no answer yet, and it is quick. For a text
without a plaintext it adds a quarter of a second to a sentence, and 0.3 to 0.9 s on average to 100 to 800
letters (252 texts, the slowest search took 3.1 s). On one thread a sentence takes 1.0 s instead of 0.6 s and
300 letters 2.5 s instead of 1.6 s. The website's WebAssembly is slower: seven answers of the deep pass took
1.4 to 4.5 s of CPU there and nine texts without a plaintext 0.9 to 5.1 s (Node 26 on a shared server), so its
default time limit is 10 s, not 5.
With `--regex`, `--wordlist` or `--top-results` the first pass leaves nothing out, so there is no deep pass.

### Short substitutions

A substitution has 26! keys, and in 50 letters without spaces many of them make something that looks like
English. The cracker used to go by letter quadgrams alone. It left texts under 60 letters out, and of longer
ones it often took a wrong key for the right one. Now the words that the plaintext splits into, and which of
them follow each other, decide between the keys
([`src/decoders/substitution_key.rs`](../src/decoders/substitution_key.rs)). Their probability in English can
be compared with chance and with the other keys, so the cracker knows how sure it is:

* It answers if the text is 100,000 times likelier as English under this key than the number of keys and
  chance explain, and the other keys leave less than one letter in 1,000 in doubt.
* Otherwise the likeliest keys are near misses. `collar`, `dollar` and `follar twenty the relentless beating
  heat was beginning to` are three readings of one text, and nothing in it says which is right.

**Result** (2026-12-25, both builds on one busy 8-CPU host, 20 s timeout; "before" is master at `66261d5d`).
Texts from three novels that Ciphey's tables weren't made from and from Simple English Wikipedia, under a random
key each. Right / wrong in %, the rest had no answer:

| letters | no spaces, before | no spaces, now | then reversed, before | then reversed, now |
|---:|---:|---:|---:|---:|
| 40 | 0 / 1 | 24 / 1 | 0 / 2 | 20 / 2 |
| 50 | 0 / 1 | 39 / 2 | 0 / 0 | 36 / 2 |
| 60 | 21 / 20 | 52 / 0 | 22 / 10 | 48 / 0 |
| 80 | 34 / 30 | 61 / 1 | 38 / 22 | 64 / 2 |
| 100 | 33 / 28 | 73 / 4 | 36 / 22 | 72 / 4 |
| 150 | 53 / 25 | 77 / 2 | 56 / 22 | 74 / 2 |

100 texts for each length, and 50 reversed ones. Seven of the texts without spaces ran into the timeout while
the host was busy, and count by a second run with 60 s. The cracker was tuned on other texts from the same
sources, and 377 of these 600 share a passage with one of them. It isn't better on those: 51% right and 2%
wrong, and 57% and 1% on the other 223.

With their spaces, 135 of 300 texts of 30 to 150 letters are right and 6 wrong, instead of 96 and 58. In all
these sets 22 answers are wrong. Six are other decoders' and the same before. The other 16 are mostly a letter
or two off, often in a name (`danbig` for `danzig`).

Of the 262 texts without spaces that had no answer, 141 have the plaintext among the near misses (for those over
120 letters, its start, which is what a near miss shows).

| | before | now |
|---|---:|---:|
| 144 texts in Base64 or a rail fence as well, or in ADFGX: right / wrong | 38 / 33 | 64 / 10 |
| 460 texts in Caesar, Affine, Vigenère, a rail fence and others: right / wrong | 419 / 2 | 419 / 2 |
| 256 pairs of ciphers: right / wrong | 234 / 3 | 234 / 3 |
| 390 inputs without a plaintext answered | 1 | 1 |
| corpus v1: right / wrong of 376 | 328 / 6 | 329 / 6 |
| CPU time for random letters without a plaintext | 1 | 1.07 |

The price is that a text has no answer any more if one of its letters is in doubt. Of the 351 substitutions and
ADFGX texts that were right before, 47 aren't now: 34 have no answer, 6 have a letter or two wrong, and 7 ran into
the timeout on the busy host.

The first pass takes a quick look at texts of 100 letters or more, 8 ms on average for one that isn't a
substitution. Everything else waits for the second stage of the deep pass, so no other answer waits for it:
Caesar, Affine and Vigenère take the CPU time they took before.

**The gate.** Before a release is created, `.github/workflows/release.yml` builds `ciphey` and runs

```sh
python3 benches/e2e/run.py --category no_answer --check --allowed-failures 4 target/release/ciphey
```

which fails if more than 4 of the 39 get an answer.

## Other languages

The 36 `language` cases: two sentences in each of 12 languages, one of them as plaintext and
Base64, the other as hex (2026-12-23, `run.py` with its defaults on a GitHub Actions runner).
"Perfect packs" is a build whose checker accepts exactly these 24 sentences, so it shows how
many of the cases Ciphey's own rules let a language pack answer.

| language | baseline (2026-11-04) | 0.13.0 | 0.13.0, perfect packs | now, perfect packs | now, gibberish-or-not's packs |
|---|---:|---:|---:|---:|---:|
| German | 1/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| French | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| Spanish | 3/3 | 1/3 | 3/3 | 3/3 | 3/3 |
| Italian | 1/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| Portuguese | 0/3 | 0/3 | 3/3 | 3/3 | 3/3 |
| Dutch | 0/3 | 0/3 | 3/3 | 3/3 | 3/3 |
| Polish | 0/3 | 0/3 | 0/3 | 3/3 | 3/3 |
| Turkish | 0/3 | 0/3 | 3/3 | 3/3 | 3/3 |
| Russian | 0/3 | 0/3 | 1/3 | 3/3 | 3/3 |
| Chinese | 0/3 | 0/3 | 1/3 | 3/3 | 3/3 |
| Japanese | 0/3 | 0/3 | 1/3 | 3/3 | 3/3 |
| Korean | 0/3 | 0/3 | 2/3 | 3/3 | 3/3 |
| **all** | **8/36** | **10/36** | **26/36** | **36/36** | **36/36** |

Without packs the answers are 0.13.0's: gibberish-or-not 6.0 has only an English one, which
takes some French, German, Italian and Spanish text. With the 12 packs of gibberish-or-not 6.1 (2026-12-27) the
whole corpus went from 337 to 363 of 376 right, and no other case changed. Results on more text, and
what a new pack has to show, are in
[plaintext-detection.md](plaintext-detection.md#what-the-packs-change).

### Transpositions of other languages

The transposition crackers used to rank and accept readings by English letter statistics only. Now they
also try [the languages that the letters are frequent in](plaintext-detection.md#other-languages-behind-a-transposition).

**Result** (2026-12-26, both builds on GitHub Actions runners with 4 logical CPUs, 10 s timeout, no crib;
"before" is master at `6e59cfdb`). Passages of 40 to 300 letters, 148 for each language, from books that the
letter statistics weren't made from: half of them capitals without spaces or accents, half as written. Right /
wrong, the rest had no answer:

| language | before | now |
|---|---:|---:|
| Catalan | 2 / 7 | 134 / 2 |
| Spanish | 5 / 5 | 133 / 4 |
| French | 13 / 4 | 139 / 1 |
| Italian | 12 / 2 | 139 / 3 |
| Portuguese | 1 / 6 | 131 / 2 |
| German | 2 / 2 | 139 / 0 |
| Dutch | 1 / 1 | 136 / 1 |
| **these seven, of 1,036** | **36 / 27** | **951 / 13** |
| English | 141 / 4 | 141 / 4 |

The same without the English ones, by cipher:

| cipher | texts | before | now |
|---|---:|---:|---:|
| columnar, 3 to 9 columns | 140 | 3 / 2 | 130 / 1 |
| columnar, 10 to 12 columns | 112 | 0 / 2 | 93 / 1 |
| columnar, padded with X | 140 | 3 / 4 | 134 / 1 |
| double columnar, 3 to 6 columns twice | 84 | 0 / 2 | 71 / 5 |
| rail fence | 140 | 10 / 5 | 136 / 0 |
| redefence | 140 | 7 / 5 | 122 / 2 |
| scytale | 140 | 8 / 5 | 135 / 1 |
| skip | 140 | 5 / 2 | 130 / 2 |

No text that was right before is lost, and the answers to the English ones are the same. Most of the wrong
answers have the plaintext with a letter or a few at the wrong end. Of the 168 texts of 40 letters 130 are
right, of the 448 of 200 and 300 letters 444.

| | before | now |
|---|---:|---:|
| corpus v1: right / wrong of 376 | 337 / 6 | 337 / 6 |
| `no_answer` answered (false positives) | 0/39 | 0/39 |
| 630 texts in these languages, shuffled or in 18 to 25 columns, answered | 8 | 2 |
| run time per case of corpus v1, geometric mean | 1 | 0.99 (95% CI 0.97 to 1.02) |
| CPU time per case on one thread, every third case, geometric mean | 1 | 1.02 (95% CI 1.00 to 1.04) |

The CPU time is that of six of the 126 cases, which are in another language or short enough to look like it,
and take 0.06 to 0.22 s longer.

## Limitations

* One machine, shared and busy. Accuracy repeats (see [Determinism](#determinism)); times
  move with the load, so compare times only within an A/B run.
* Python Ciphey and CyberChef are reported on the cases they have decoders for, and "has a
  decoder" was decided from their source (registered modules, Magic's patterns), not from
  their results.
* CyberChef Magic suggests, it doesn't answer: counting only its first suggestion is strict.
  How often the answer was among its first five is in the summary (117 of 121 cases with an
  answer, 111 first).
* CyberChef's comparable cases come from Magic's detection, layer by layer. `flag.28` (ROT13
  over Base64) isn't counted for it, although Magic solves it with its ROT13'd-Base64 preset:
  one operation for two layers. Three tagged cases are ones Magic can't answer although it
  picks the right operation: `enc.unicode_escape.1` in default mode (CyberChef keeps the
  unescaped accented text as Latin-1 bytes, and Magic's pruning drops a result that isn't
  UTF-8; intensive mode adds an Encode text step and gets it), `enc.unicode_plus.1` in both
  modes (Unescape Unicode Characters keeps the spaces between the codes) and `enc.utf7.1` in
  intensive mode (the same pruning). They count as CyberChef's misses; corpus v2 should leave
  them out.
* The corpus has one or two cases per encoding, so a single case moving is a large change in
  a small category. Categories, not single encodings, are the unit to compare.
* Corpus v1's plaintexts are English apart from the `language` category; most are one
  sentence.
