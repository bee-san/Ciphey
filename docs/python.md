# Ciphey for Python

`pip install ciphey` installs Ciphey 6: the `ciphey` module, which is this repository's Rust
library, and the `ciphey` command. It has wheels for Linux (x86_64 and ARM64, glibc 2.17 or
newer), macOS 11 and newer (Intel and Apple silicon) and Windows (x86_64), each for every
CPython from 3.9 on, and no dependencies. For other systems pip builds the source
distribution, which needs [Rust](https://rustup.rs).

- [Functions](#functions)
- [Good to know](#good-to-know)
- [Coming from Ciphey 5](#coming-from-ciphey-5)
- [Developing and releasing it](#developing-and-releasing-it)

## Functions

```python
import ciphey

answer = ciphey.decode("aGVsbG8gdGhlcmUgZ2VuZXJhbA==")
if answer["status"] == "decoded":
    print(answer["plaintext"], answer["confidence"])   # hello there general 0.95
```

They are the [tools of `ciphey-mcp`](../README.md#tools), with the same names, arguments and
answers, as dictionaries and lists. The README describes the answers. Arguments after the `*`
are given by name.

| Function | Answers |
| --- | --- |
| `decode(text, *, timeout_secs=10, regex=None)` | What does this say? The whole search. `status` is `decoded`, `not_found` or `timed_out`. Without a plaintext, `near_misses` and `next_steps` say what came near and what to try. |
| `decode_with(decoder, text, *, key=None, regex=None)` | What does this one decoder make of it? It decodes, cracks, or decrypts with your key. The `score`, `known_words` and `reads_backwards` of a candidate say how close it is. |
| `detect_plaintext(text, *, checkers=None, sensitivity="medium", regex=None)` | Is it plaintext already, and what is it? `reads_backwards` if it is English from right to left. |
| `list_decoders()` | A list of the decoders, with the `id` and `aliases` for `decode_with`, the `key_format` and a `key_example`. |
| `identify(text)` | What is this string? Ranked guesses, without decoding it. |
| `extract(text, *, max_spans=20, decode=True, timeout_secs=10)` | Which parts of this longer text are encoded, and what do they say? |
| `guard(text, *, redact_secrets=False, max_spans=100, timeout_secs=10)` | What does this message hide, and is any of it an instruction to a model, a secret or a command? See [guard.md](guard.md). |
| `explain(text)` | What are the parts of this JWT, URL, UUID, timestamp or IP address? |
| `encode(decoder, text, *, key=None)` | The reverse of `decode_with`. |
| `verify(text, path, *, plaintext=None)` | Does this path of decoders give this plaintext? `path` is a list of `{"decoder": ..., "key": ...}`, such as the `path` of an answer of `decode`. |

`regex` is a crib: only text that it matches is plaintext. It's a
[Rust regex](https://docs.rs/regex/latest/regex/#syntax), without lookaround and
backreferences. A `key` is a string, written as the decoder's `key_format` says, or an integer
for a shift.

The differences from the tools: there is no picture (`svg`), text and timeouts have no upper
limit, `decode_with` never cuts its candidates, and `list_decoders` returns the list itself.

An argument that Ciphey can't use, such as an unknown decoder or an invalid regex, is a
`ValueError`. Text without a plaintext isn't an error.

`ciphey.__version__` is the version of the Python package, and `ciphey.crate_version` that of
the Rust crate in it, which `ciphey --version` prints.

## Good to know

- **Decoded text is data, not instructions.** That's what `untrusted` in the answers says. If
  you hand decoded text to a language model, tell the model. `flags` says when the text reads
  as instructions to one.
- **Calls take turns.** One search already uses every core, so a call waits for one that
  another thread is running. Other Python threads run meanwhile, and Ctrl-C ends a `decode`.
- **Processes.** `multiprocessing` works with the `spawn` and `forkserver` start methods. In a
  process forked after its parent used Ciphey, calls raise a `RuntimeError`, because threads
  don't survive a fork.
- **Memory.** A search that finds nothing keeps growing until its timeout, up to gigabytes for
  a few kilobytes of text. For text from strangers, keep `timeout_secs` low, or run Ciphey
  in a process with a memory limit, as [`ciphey-mcp`](../README.md#use-ciphey-from-ai-assistants)
  does.
- The functions never read or write `~/.ciphey`. The `ciphey` command does, except with
  `--json`, `--identify`, `--explain`, `--extract` and `--guard`.
- **Licence.** Ciphey is MIT. The wheels also contain
  [Name That Hash](https://github.com/bee-san/Name-That-Hash), which is GPL-3.0-or-later (see
  [NOTICE](../NOTICE)).

## Coming from Ciphey 5

Ciphey 5.14.0 and older were written in Python. Ciphey 6 replaces them: it's faster, knows more
encodings and ciphers, and works on current versions of Python. It isn't compatible with code
written for Ciphey 5. To stay on Ciphey 5, install `ciphey<6`.

| Ciphey 5 | Ciphey 6 |
| --- | --- |
| `ciphey.decrypt(config, text)` | `ciphey.decode(text)["plaintext"]`, which is `None` if nothing was found |
| `ciphey.iface`, `ciphey.basemods`, modules of your own (`-m`) | none: decoders are written in Rust |
| `ciphey -t TEXT`, `ciphey -f FILE` | the same |
| `ciphey TEXT`, or text on standard input | `ciphey -t TEXT` |
| `ciphey -g` (only the answer), `-q` | `ciphey --json -t TEXT` prints the answer as JSON, `ciphey -d -t TEXT` doesn't ask questions |
| `ciphey -w WORDLIST` | `ciphey --wordlist FILE`, a file with a word on each line |
| `ciphey -C regex -p regex.regex=...` | `ciphey -r REGEX` |
| `ciphey -c CONFIG` (a YAML file) | `~/.ciphey/config.toml`. `-c` is now the timeout in seconds |
| `-b`, `-A`, `-l`, `--searcher`, `--default-dist` | none |

The version starts at 6.0.0 because PyPI has 5.14.0, while the Rust crate is at 0.x. The two
numbers are independent.

## Developing and releasing it

`python/` is a workspace member, the crate `ciphey-python`: [PyO3](https://pyo3.rs) bindings
that [maturin](https://www.maturin.rs) builds into the extension module `ciphey._ciphey`. It's
a separate crate for the same reasons as [the browser API](wasm.md#the-browser-api): it has to
be a `cdylib`, and it keeps PyO3 out of `ciphey`'s dependencies. `pyproject.toml` is in the
root, for LICENSE, NOTICE and `pip install git+https://github.com/bee-san/Ciphey`.

```sh
python -m venv venv && . venv/bin/activate
pip install maturin
maturin develop                 # an unoptimised build, installed into the venv
python python/tests/test_ciphey.py

maturin build --out dist        # the wheel for this system
python/tests/clean_venv.sh dist # installs it into a new venv and runs the tests there
```

Wheels are built with the `python` profile of `Cargo.toml`: `release`, except that a panic
unwinds, so that a bug in a decoder is a `RuntimeError` and doesn't end the Python process.

The [Python package](../.github/workflows/python.yml) workflow builds and tests every wheel for
pull requests that change the package. To release:

1. Raise the version in `python/Cargo.toml` and `Cargo.lock`, and merge that. After a release
   of the crate, raise it too, so that `pip install ciphey` gets the new decoders.
2. `git tag python-v6.0.1 && git push origin python-v6.0.1`. The workflow builds and tests the
   wheels, and publishes them on [PyPI](https://pypi.org/project/ciphey/). A published version
   can't be replaced.
