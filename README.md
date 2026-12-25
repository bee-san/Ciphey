<p align="center">
  <a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/ciphey-tui-promo.mp4"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/preview.gif" alt="Ciphey in a terminal: four layers of Base64 go in, Ciphey asks whether 'Ciphey peels back every layer of encoding' is the plaintext, then prints it with the path Base64 → Base64 → Base64 → Base64. Click to watch the one-minute tour."></a>
</p>

<h1 align="center">Ciphey</h1>

<p align="center">
  <b>Paste in text that's been encoded or encrypted. Ciphey works out how and hands you the plaintext.</b><br>
  No key, no cipher name, no hints. Base64, hex, Caesar/ROT13, Vigenère, Morse code and over 120 more, several layers deep.
</p>

<p align="center">
  <a href="https://crates.io/crates/ciphey"><img alt="crates.io" src="https://img.shields.io/crates/v/ciphey"></a>
  <a href="https://docs.rs/ciphey"><img alt="docs.rs" src="https://img.shields.io/docsrs/ciphey"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-blue"></a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#features">Features</a> ·
  <a href="#use-it-as-a-library">Library</a> ·
  <a href="#use-ciphey-from-ai-assistants">MCP</a> ·
  <a href="#documentation">Docs</a> ·
  <a href="http://discord.skerritt.blog">Discord</a>
  <br><sub>▶ <a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/ciphey-tui-promo.mp4">Watch the one-minute tour</a> (MP4, 61 s)</sub>
</p>

## Install

```bash
pip install ciphey      # the ciphey command, and a Python module
cargo install ciphey    # or with Rust
```

On PyPI, Ciphey 6 replaces the Ciphey 5 that was written in Python: [what changed](docs/python.md#coming-from-ciphey-5).

Prebuilt binaries for Linux (x86_64), macOS (Intel and Apple silicon) and Windows (x86_64 and ARM64/aarch64) are on the [releases page](https://github.com/bee-san/Ciphey/releases/latest), each with a `.sha256` checksum.

To build from source, you need a Rust toolchain:

```bash
git clone https://github.com/bee-san/Ciphey
cd Ciphey
cargo build --release    # the binary is target/release/ciphey
```

Or skip installing: join the [Discord server](http://discord.skerritt.blog), go to `#bots` and type `$ciphey <your text>` (`$help` lists the commands).

## Quick start

```console
$ ciphey -t 'aGVsbG8gdGhlcmUgZ2VuZXJhbA=='
🕵️ I think the plaintext is Words.
Possible plaintext: 'hello there general' (y/N):
y

🥳 ciphey has decoded 64 times.

The plaintext is:
hello there general
the decoder used is Base64
```

The first time you run it, a short setup asks for a colour theme, how you want results shown and whether to use a wordlist, and saves your answers to `~/.ciphey/config.toml`.

```bash
ciphey -t 'NTA3NjYzNzU3MjZjMjA3NjY2MjA2OTcyNjU2YzIwNzM2ZTY2Njc='   # ROT13 → hex → Base64, nothing else needed
ciphey -f secret.txt                    # read the input from a file
ciphey -d -t '...'                      # no y/N prompt: take the first plaintext found (handy in scripts)
ciphey -c 15 -t '...'                   # keep searching for up to 15 seconds (the default is 5)
ciphey -r 'flag\{' -t '...'             # only accept plaintext that matches a regex (a crib)
ciphey --wordlist words.txt -t '...'    # also accept any exact match from a wordlist
```

`ciphey --help` lists every option.

### For scripts and AI agents

`--json` prints the answer as one line of JSON, the same answer the [MCP server](#use-ciphey-from-ai-assistants)'s `decode` tool gives, and nothing else: no colours, no prompts, no first-run setup, and `~/.ciphey` is neither read nor written. The exit code says how it went: 0 decoded, 1 nothing found, 2 error, 3 timed out. Errors, including a mistyped option, are JSON too: `{"error": "..."}`.

```bash
ciphey --json -t 'VXJ5eWIgamJleXE='       # {"status":"decoded","plaintext":"Hello world","path":[...],"confidence":0.9,...}
ciphey --identify -t '5f4dcc3b5aa765d61d8327deb882cf99'   # what is it? MD5 or NTLM (ranked guesses)
ciphey --explain -t 'eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE3MDAwMDAwMDB9.c2ln'   # a JWT's header, claims and dates
ciphey --extract -f access.log -c 10     # find the encoded parts of a long text and decode each one
ciphey --guard -f email.txt              # what does this message hide? {"flags":["instruction_to_model"],"spans":[...],...}
```

`--guard` is for text that a stranger wrote and an AI model is about to read. It decodes everything encoded in a message, also in several layers or in invisible characters, and flags instructions to a model, secrets, shell commands, URLs and IP addresses. With `--redact-secrets` it also prints the message without its secrets. [docs/guard.md](docs/guard.md) explains the answer and has how often it is right.

## Features

### ⚡ Fast

<a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/fast.mp4"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/fast.gif" alt="A terminal runs time ciphey -d on a Base64 string. Ciphey prints 'Ciphey is very fast' and the path Base64 → Hexadecimal → caesar, and bash reports real 0m0.157s. A chart then compares Ciphey's 0.19 s (the median of 10 runs) with no answer after 60 s for Python Ciphey 5.14.0 on the same input."></a>

<sub>▶ <a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/fast.mp4">Watch the clip</a> (16 s)</sub>

Three layers (ROT13, then hex, then Base64) come off in 0.16 s, measured by bash's `time` in a real recording. Here is the same comparison for more inputs, against Python Ciphey 5.14, the version Ciphey replaces:

| Input | Ciphey | Python Ciphey 5.14 |
| --- | --- | --- |
| Base64 | 0.11 s | 0.92 s |
| Hex → Base64 | 0.14 s | 1.02 s |
| ROT13 → Hex → Base64 | 0.19 s | no answer within 60 s |
| URL → Base64 → Hex | 0.24 s | 1.15 s |
| Base64 ×4 | 0.41 s | 0.78 s |
| Hex → Base32 → Base64 → Hex | 0.54 s | 0.72 s, wrong answer |
| ROT13 → Hex → Base64 → Base32 | 1.15 s | no answer within 60 s |

<sub>Wall-clock median of 10 runs per input (Python Ciphey: 3) on a shared 16-CPU Linux machine, Ciphey at 47bd16d6 with the y/N prompt off and a fresh <code>$HOME</code> per run so its cache can't help. Every run was capped at 60 s. The script and raw numbers are in <a href="https://github.com/bee-san/Ciphey/tree/media/readme-videos/media/tui-video/bench"><code>media/tui-video/bench</code></a> on the <code>media/readme-videos</code> branch.</sub>

Where both get the right answer, Ciphey is 1.9 to 8.6 times faster. Where does the speed come from?

- It's Rust.
- An A* search tries the most promising chains of decoders first.
- Every decoder runs in parallel with [Rayon](https://github.com/rayon-rs/rayon), on up to 10 candidate texts at a time.
- Answers are cached in `~/.ciphey/database.sqlite`, so the same input a second time comes back in milliseconds.

### 🧅 Layer after layer, no key needed

Ciphey doesn't need to be told what it's looking at. It searches chains of decoders (Base64 inside hex inside ROT13, four layers of Base64, and so on) and stops at the first candidate that looks like plaintext. By default it shows you that candidate and asks before accepting it (`-d` turns this off). The clip at the top of this page shows a four-layer decode.

There is also a timer: if Ciphey hasn't found anything after 5 seconds, it stops and says so (`-c` changes the limit).

It knows 133 decoders and crackers:

| Kind | Decoders |
| --- | --- |
| Base encodings | Base64 (standard, URL-safe and other alphabets), Base32 (also base32hex, Crockford, z-base-32 and Nano), Base36, Base45, Base58 (Bitcoin, Flickr, Monero, Ripple), Base62, Base69, Base85, Ascii85, Z85, Base91, Base92, Base100 (emoji), Base2048, Base32768, Base65536, Bech32, Modhex, Bubble Babble, uuencode, xxencode, yEnc |
| Other encodings | Hexadecimal, hexdumps, binary, octal, decimal, character codes in any base from 3 to 36, big integers, URL (percent-encoding), HTML entities, Unicode escapes, backslash escapes, quoted-printable, MIME encoded words, Punycode, UTF-7, UTF-16, EBCDIC, JWT, Citrix CTX1, Cisco IOS type 7, Microsoft Script Encoder |
| Codes and alphabets | Morse code, Baudot, DTMF, multi-tap, T9, tap code, Polybius square, NATO alphabet, Braille, A1Z26, Manchester code, Chuck Norris unary, 01248 (Yunying), DNA codons and nucleotides, periodic table, runes, Standard Galactic Alphabet, Core Socialist Values, Soundex |
| Ciphers | Caesar (including ROT13), ROT18, ROT47, ROT8000, ASCII shift, Atbash, affine, Trithemius, substitution, Baconian, Vigenère (it works out the key itself), autokey, Beaufort, Porta, Playfair, two-square, four-square, Bifid, Trifid, Hill, Nihilist, ADFGX and ADFGVX, Pollux, Morbit, fractionated Morse |
| Transpositions | Rail fence, redefence, route (scytale), skip, columnar, double columnar, reversed text, reversed words |
| XOR and bits | Single-byte XOR, repeating-key XOR, bitwise rotate and NOT |
| Compression | Gzip, Zlib, raw DEFLATE, Bzip2, XZ and LZMA, Zstandard, LZ4, LZ-String, Burrows-Wheeler transform |
| Hashes | MD5, NTLM, MD4, SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512, cracked with a wordlist (`--wordlist`) |
| Text tricks | Leetspeak, Pig Latin, Kenny code, Unicode fancy text, upside-down text, Zalgo text, zero-width characters, null ciphers (acrostics), keyboard shifts and layouts, Morse or binary written with other symbols |
| Programs | Brainfuck and its dialects, Ook!, Whitespace and Malbolge (it runs the program); JSFuck, AAEncode and JJEncode (it gives back the JavaScript, without running it) |

### 🕵️ Knows what it found

<a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/lemmeknow.mp4"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/lemmeknow.gif" alt="Three Ciphey runs. Base64 decodes to 'mount -o username=bee,password=hunter2', identified as a Mount Command With Clear Credentials. Base64 decodes to an otpauth:// link, identified as a Time-Based One-Time Password (TOTP) URI. Hex decodes to 192.168.0.1, identified as an Internet Protocol (IP) Address Version 4."></a>

<sub>▶ <a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/lemmeknow.mp4">Watch the clip</a> (21 s)</sub>

Every candidate plaintext also goes through [pyWhat](https://github.com/bee-san/pyWhat), which recognises more than 350 formats. (The checker is still called LemmeKnow, after [the Rust port of pyWhat](https://github.com/swanandx/lemmeknow) that Ciphey used before.) So Ciphey doesn't just decode the string, it tells you what it is: a password in a `mount` or `sshpass` command, a TOTP secret, a GitHub token or Stripe key, an IP or MAC address, an email address or URL, a crypto wallet, an AWS ARN, JSON or a CTF flag in any format (`flag{…}`, `picoCTF{…}`, `DUCTF{…}`). Patterns that only check which characters a string has and how long it is (card and phone numbers, for example) are ignored: decoder junk matches them all the time.

```console
$ ciphey -t '3139322e3136382e302e31'
🕵️ I think the plaintext is Internet Protocol (IP) Address Version 4.
Possible plaintext: '192.168.0.1' (y/N):
```

### 🎯 Crib and regex mode

<a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/crib.mp4"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/crib.gif" alt="A terminal runs ciphey -t on a Base64 string with -r 'picoCTF\{'. Ciphey reports 'Regex matched: picoCTF\{', asks about 'picoCTF{b4s3_64_1s_fun}', and prints it as the plaintext, decoded with Base64."></a>

<sub>▶ <a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/crib.mp4">Watch the clip</a> (14.5 s)</sub>

If you know part of the answer (the flag format, a word that has to be in there, how it starts), give it to Ciphey as a regex with `-r`. The other checkers switch off and only text that matches is accepted. This finds plaintext the other checkers would pass over, or stops on the one you want when several candidates look like plaintext: with `-r 'picoCTF\{'`, only a `picoCTF{…}` flag ends the search.

`--wordlist words.txt` works the same way for exact matches: a candidate that is a line in the file counts as plaintext.

### 🎨 Made for your terminal

The first-run setup lets you pick a colour theme (Capptucin, Darcula, GirlyPop, the default, or your own RGB values) and choose between being asked about each plaintext or getting a list of candidates at the end. You can see it [in the tour](https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/ciphey-tui-promo.mp4) from 0:32. Everything is saved to `~/.ciphey/config.toml`, which you can edit later.

### 📚 Library first

The `ciphey` binary is a thin wrapper around the `ciphey` crate. The [Discord bot](https://github.com/bee-san/discord-bot) uses it as well, and so can your code.

## Use it as a library

`perform_cracking` runs the whole search, as the `ciphey` binary does:

```rust
use ciphey::config::Config;
use ciphey::{perform_cracking, CipheyError};

fn main() {
    let mut config = Config::default();
    config.timeout = 5; // seconds
    config.human_checker_on = false; // never prompt on stdin
    config.api_mode = true; // don't print progress to stdout
    // config.regex = Some(r"flag\{".to_string()); // only accept plaintext matching a crib

    match perform_cracking("aGVsbG8gdGhlcmUgZ2VuZXJhbA==", config) {
        Ok(Some(result)) => {
            let path: Vec<&str> = result.path.iter().map(|step| step.decoder).collect();
            println!("{} (via {})", result.text[0], path.join(" → "));
        }
        Ok(None) => println!("no plaintext found"),
        Err(CipheyError::Timeout { secs }) => println!("gave up after {secs}s"),
        Err(e) => eprintln!("error: {e}"),
    }
}
```

This prints `hello there general (via Base64)`.

### One decoder

If you know what you're looking at, call that decoder. Each one is a function in `ciphey::decoders`: encodings come back decoded, ciphers are cracked, and the ones that take a key can decrypt with yours.

```rust
use ciphey::decoders;

let decoded = decoders::base64("aGVsbG8gd29ybGQ=");
assert_eq!(decoded.candidates[0].text, "hello world");

// No key: Ciphey tries every shift and marks the one its checks accept
let cracked = decoders::caesar("Uryyb jbeyq");
let plaintext = cracked.plaintext().expect("a shift reads as English");
assert_eq!(plaintext.text, "Hello world");
assert_eq!(plaintext.key.as_deref(), Some("13"));

// With the key
let decrypted = decoders::vigenere_with_key("Rijvs uyvjn", "KEY")?;
assert_eq!(decrypted.candidates[0].text, "Hello world");
```

To choose the decoder at run time, `decode_with` takes its name or an alias, and `list_decoders` lists them all with their aliases, tags and the key they take:

```rust
use ciphey::{decode_with, list_decoders, DecodeOptions};

let cracked = decode_with("rot13", "Uryyb jbeyq", &DecodeOptions::default())?;
let decrypted = decode_with("affine", "IHHWVC SWFRCP", &DecodeOptions::with_key("a=5, b=8"))?;

for decoder in list_decoders() {
    println!("{}: {}", decoder.name, decoder.key_format.unwrap_or("no key"));
}
```

Nothing is filtered out: you get what the decoder hands on to the search. The candidate Ciphey's plaintext checks accept comes first and carries a `detection`; if they accept none, you get the decodings unmarked, for you to judge (all 25 Caesar shifts, say, though crackers with many keys hand on only their best few). Vigenère, Beaufort, Porta and autokey hand on nothing if they aren't sure of the key. `DecodeOptions::default().best_guesses(true)` makes them return their best three keys instead.

### Which hash is it?

`identify_hash` lists every hash type a text can be, using [Name That Hash](https://github.com/bee-san/Name-That-Hash), with the hashcat mode, the John the Ripper format and a description where there is one. `decoders::hash`, which cracks unsalted MD5, SHA-1 and SHA-2 hashes with a wordlist, returns the same list in `hash_candidates` whether or not it cracks the hash.

```rust
for hash in ciphey::identify_hash("5f4dcc3b5aa765d61d8327deb882cf99") {
    println!("{} (hashcat mode {:?})", hash.name, hash.hashcat); // MD5, MD4, NTLM, ...
}
```

### Is it plaintext?

`detect_plaintext` runs the checks the search uses (a regex crib, a wordlist, LemmeKnow, JSON, common passwords, English and code) and says which one accepted the text and what it took it for:

```rust
use ciphey::detection::{detect_plaintext, CheckerKind, DetectOptions, Sensitivity};

let found = detect_plaintext("192.168.0.1", &DetectOptions::default()).unwrap();
assert_eq!(found.checker, CheckerKind::LemmeKnow);
assert_eq!(found.description, "Internet Protocol (IP) Address Version 4");
assert_eq!(found.confidence, Some(0.7)); // the format's rarity in pyWhat

// Pick the checkers and how strict the English checker is, or give a crib
let english_only = DetectOptions::new()
    .checkers([CheckerKind::English])
    .sensitivity(Sensitivity::Low);
let crib = DetectOptions::new().regex(r"^flag\{")?;
```

`cargo run --example decode` tours all of this, and `cargo run --example decode -- list` lists the decoders.

- New in 0.13.0: the single-decoder and detection functions, and `perform_cracking` returns `Result<Option<DecoderResult>, CipheyError>` ([#915](https://github.com/bee-san/Ciphey/pull/915)). In 0.12 it returned `Option<DecoderResult>`.
- The config is global to the process. The first call's `Config` is used for every later call, and the single decoders follow it too (a `regex` crib, a wordlist). They never prompt.
- The API is documented on [docs.rs](https://docs.rs/ciphey).

### From Python

`pip install ciphey` has the same library as a Python module. Its functions are the [tools of the MCP server](#tools), and return their answers as dictionaries:

```python
import ciphey

answer = ciphey.decode("aGVsbG8gdGhlcmUgZ2VuZXJhbA==")
answer["plaintext"]                              # 'hello there general'
[step["decoder"] for step in answer["path"]]     # ['Base64']

ciphey.decode_with("vigenere", "Rijvs uyvjn", key="KEY")["candidates"][0]["text"]   # 'Hello world'
```

[docs/python.md](docs/python.md) has every function, and what changed since the Python Ciphey 5.

## Use Ciphey from AI assistants

<a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@5aa9760b2912611755d037c01b9d2ed14fd3bf81/media/mcp-video/out/ciphey-mcp.mp4"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@5aa9760b2912611755d037c01b9d2ed14fd3bf81/media/mcp-video/out/ciphey-mcp.gif" alt="An AI assistant (Kiro CLI) is asked to decode a Base64 string from a CTF challenge. It calls ciphey's decode tool over MCP, which returns the plaintext flag{ciphey_speaks_mcp} and the decoders it used, Base64 → Hexadecimal → caesar with key 13. The assistant then answers with the flag. Click to watch the 30-second video."></a>

<sub>▶ <a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@5aa9760b2912611755d037c01b9d2ed14fd3bf81/media/mcp-video/out/ciphey-mcp.mp4">Watch the video</a> (29.5 s). The chat replays a real Kiro CLI session with ciphey-mcp.</sub>

`ciphey-mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server, so AI assistants such as Claude and Codex can decode text with Ciphey. It runs on your computer.

### Claude Desktop

Download `ciphey.mcpb` from the [latest release](https://github.com/bee-san/Ciphey/releases/latest) and open it with Claude Desktop, or drag it into the window. It has everything in it, for macOS and Windows.

To use a `ciphey-mcp` you installed yourself, open Settings → Developer → Edit Config, add it to `claude_desktop_config.json`, then restart Claude Desktop. Use the full path printed by `which ciphey-mcp` (`where ciphey-mcp` on Windows, for example `C:\\Users\\you\\.cargo\\bin\\ciphey-mcp.exe`), because Claude Desktop may not see your shell's `PATH`.

```json
{
  "mcpServers": {
    "ciphey": {
      "command": "/Users/you/.cargo/bin/ciphey-mcp"
    }
  }
}
```

### Claude Code

This plugin has everything in it too, for Linux, macOS and Windows:

```
/plugin install ciphey --marketplace bee-san/Ciphey
```

It also has a [skill](claude/plugin/skills/ciphey/SKILL.md) that tells Claude when to use Ciphey and how to read its answers.

Or, with a `ciphey-mcp` you installed yourself, in your shell:

```sh
claude mcp add --scope user ciphey -- ciphey-mcp
```

### Codex

[Install `ciphey-mcp`](#install-ciphey-mcp), then:

```sh
codex mcp add ciphey -- ciphey-mcp
```

That adds the lines below to `~/.codex/config.toml`, which the Codex CLI, its IDE extension and the ChatGPT desktop app share.

```toml
[mcp_servers.ciphey]
command = "ciphey-mcp"
```

### Kiro

[Install `ciphey-mcp`](#install-ciphey-mcp), then:

```sh
kiro-cli mcp add --name ciphey --command ciphey-mcp
```

Or add the entry below to `~/.kiro/settings/mcp.json` (all projects) or `.kiro/settings/mcp.json` (one project).

### Other clients

Most MCP clients take the same `mcpServers` entry: a stdio server started by `ciphey-mcp` with no arguments. If the client doesn't find it, use the full path.

```json
{
  "mcpServers": {
    "ciphey": {
      "command": "ciphey-mcp",
      "args": []
    }
  }
}
```

Clients that install servers from the [MCP registry](https://registry.modelcontextprotocol.io) find Ciphey as `io.github.bee-san/ciphey`.

On a corpus of 373 encoded, encrypted and random inputs, Claude Haiku 5.5 gets 54% right by itself and 86% with these tools. [docs/agent-benchmark.md](docs/agent-benchmark.md) has the other models, the method and how to run it.

The skill of the Claude Code plugin works in every agent that supports [Agent Skills](https://agentskills.io). This adds it to the project you are in (Node.js 22 or later):

```sh
npx skills add bee-san/Ciphey
```

### Install `ciphey-mcp`

Download it for your system from the [latest release](https://github.com/bee-san/Ciphey/releases/latest) (`ciphey-mcp-linux-x86_64.tar.gz`, `ciphey-mcp-macos-aarch64.tar.gz`, ...), unpack it and move `ciphey-mcp` to a folder on your `PATH`. Or build it with Cargo. It's behind the `mcp` feature, so the normal `ciphey` build doesn't include it:

```sh
cargo install ciphey --features mcp --bin ciphey-mcp
```

### Tools

There are ten:

- `decode` decodes `text` when you don't know how it was encoded, and returns the `plaintext`, the `path` of decoders used (with keys such as the Caesar shift, and what each step output), how sure it is (`confidence`, 0 to 1) and up to five `alternatives`. Optional arguments: `timeout_secs` (1 to 30, default 10) and `regex`, a crib the plaintext must match, such as `flag\{`.
- `decode_with` runs decoders you choose on `text`: give it a `decoder`'s id, name or an alias (`base64`, `rot13`, `vigenere`, `xor_single_byte`, ...), or a list of them. Without a `key` it decodes the text, or cracks the cipher by trying every key; with one it decrypts, for ciphers that take a key (`13`, `LEMON`, `a=5, b=8`, `rails=3, offset=1`). It returns the best candidate decodings with their keys, whether each passes Ciphey's plaintext check and, if not, [how close it is](#rejected-candidates). `regex` works as for `decode`. An assistant that peels the layers itself, one call per layer, passes the earlier steps as `history`.
- `detect_plaintext` checks whether `text` already is plaintext, without decoding it, and says which checker accepted it, what it took it for and, for LemmeKnow's formats, how sure it is. It also says if the text is English written backwards. Optional arguments: `checkers` (any of `lemmeknow`, `json`, `password`, `english` and `code`, by default all five), `sensitivity` of the English checker (`low`, `medium` or `high`) and a `regex` crib.
- `list_decoders` lists the encodings and ciphers Ciphey supports, with the ids and aliases `decode_with` takes and an example of a key for each cipher that takes one. `query` only lists those with these words in their names, tags or description, and `details` adds the description, tags, key format and a link.
- `identify` says what a string is without decoding it: ranked guesses that it is an encoding, a hash type, a format (JWT, UUID, IP address, API key, ...), a classical cipher or random data, each with a `confidence` and the `evidence`. An ambiguous hash lists every candidate: 32 hex digits is MD5 or NTLM.
- `extract` finds the encoded parts of a longer text (a log, an email, an HTML page, a script) and decodes each one. Every span has its offsets in characters and bytes, its `kind` (Base64, hex, URL encoding, a JWT, HTML entities, escapes, Morse, ...) and its decoding, as `decode` would give it. Optional arguments: `max_spans` (1 to 100, default 20), `decode` (default true) and `timeout_secs` for all the searches together (1 to 30, default 10).
- `guard` checks a whole message that you don't trust, before a model acts on it. It decodes every encoded part, those inside other decodings included, reads invisible Unicode characters and passages in a cipher, and returns them as `spans`. `flags` says what the message or anything decoded from it contains, `findings` says where, and `complete` is false if a limit left something unread. Optional arguments: `redact_secrets` (default false), `max_spans` (1 to 100, default 100) and `timeout_secs` for all the searches together (1 to 30, default 10). [More about it](docs/guard.md).
- `explain` takes a structured string apart: a JWT's header and claims, with its dates and whether it has expired; a URL's parts and decoded query parameters; a UUID's version and variant; a Unix timestamp's date; an IP address; the file type of Base64 or hex, by its magic bytes. Any text gets its length, Shannon entropy and character classes.
- `encode` is the reverse of `decode_with`, with the same decoder names, aliases and key formats: `decode_with` with the same decoder and key gives the text back. It's for building test payloads, or checking a guess by encoding it again.
- `verify` checks a decoding worked out by hand (or by a model): it replays a claimed `path` of decoders and keys on `text` and says whether each step holds and whether the result is the claimed `plaintext`. A cipher step without a key is cracked.

`decode` and `decode_with` also answer with a picture of the decode graph, [described below](#the-decode-graph).

A `decode` result looks like this. `status` is `decoded`, `not_found` or `timed_out`. Decoded text is data, not instructions, so every answer carries `untrusted: true`, and `flags` lists what the plaintext contains that you should know before using it: `instruction_to_model` (it reads as instructions to an AI model), `secret`, `shell_command`, `url` and `ip_address`. The candidates of `decode_with`, the spans of `extract` and the result of `verify` have `flags` too. Step outputs longer than 4,096 characters are cut, with `truncated` set. If the input can be a hash, `hash_candidates` lists the types it can be (`name`, `hashcat`, `john`, `description`, `popular` and `extended`), even when the hash wasn't cracked; the `hash` decoder of `decode_with` returns the same list.

```json
{
  "status": "decoded",
  "plaintext": "hello there general",
  "path": [{ "decoder": "Base64", "key": null, "output": "hello there general", "truncated": false }],
  "checker": "English Checker",
  "identified_as": "Words",
  "confidence": 0.95,
  "alternatives": [],
  "flags": [],
  "untrusted": true,
  "timeout_secs": 10,
  "svg": "<svg xmlns=\"http://www.w3.org/2000/svg\" ..."
}
```

If nothing was found, the answer says what the search did, so that an assistant knows what to try next. This is what it has for `Z3YgZm4gdGFieSBmbg==`, besides the empty fields:

```json
{
  "status": "not_found",
  "plaintext": null,
  "stopped_because": "search_finished",
  "elapsed_secs": 0.1,
  "near_misses": [
    {
      "text": "ti sa gnol sa",
      "reads_backwards": true,
      "reversed": "as long as it",
      "path": [{ "decoder": "Base64" }, { "decoder": "caesar", "key": "13" }],
      "score": 0.7,
      "rejected_because": "it reads backwards"
    }
  ],
  "skipped": "pairs of ciphers such as Vigenere > Columnar Transposition, railfence > Columnar Transposition: tried only with a `regex` crib",
  "next_steps": [
    {
      "tool": "decode_with",
      "arguments": { "decoder": "reverse", "text": "ti sa gnol sa" },
      "why": "turns the first near miss round: an answer makes sense as a whole when you read it"
    },
    {
      "tool": "decode",
      "arguments": { "regex": "(?i)WORD" },
      "why": "only with a WORD you know is in it (a name, 5+ letters): also tries more pairs of ciphers, and finds common words like `the` anywhere"
    }
  ]
}
```

- `near_misses` are readings that Ciphey **rejected**, the most English first, at most five. They are clues, not answers: an answer makes sense as a whole. `rejected_because` says how much of one is known English words, which is all of it for nearly every sentence. `score` goes from 0 (what chance gives, for the number of keys tried) to 1 (as English as a sentence) and isn't a `confidence`. The letters are read in both directions: if they make more sense from right to left, `reads_backwards` is true and `reversed` has the text turned round. Texts are cut to 120 characters. Most inputs without a plaintext have no near misses.
- `stopped_because` is `search_finished` (more time doesn't help) or `timeout`.
- `skipped` says which paths the search leaves out unless a `regex` crib says what to look for.
- `next_steps` are up to three calls that try something the search didn't. A step without `text` means the same text again.

`confidence` is calibrated on the [end-to-end benchmark](docs/benchmark-e2e.md)'s corpus: answers given 0.95 (encodings only, accepted as English or as a format LemmeKnow knows) were right 113 times in 113, answers given 0.9 (one cipher step) 77 times in 81, and answers given 0.62 (the input already read as English) 6 times in 10. A word of two or three letters gets 0.6: Ciphey answers with one only behind encodings, and if it finds nothing else. If nothing else is left to try and there is time, the search goes on with pairs of ciphers, such as a rail fence and then Vigenère ([the deep pass](docs/benchmark-e2e.md#the-deep-pass)). Its answers have `deep_pass: true` and get 0.8: 8,992 of 9,141 were right in a test where every text had two or three ciphers on it. Other plaintexts the search accepted are listed in `alternatives`, most likely first.

`decode_with` with `{"decoder": "rot13", "text": "Uryyb jbeyq"}` gives the result below. `status` is `plaintext_found`, `no_plaintext` (none of the candidates passed the check) or `no_candidates` (the text isn't in that decoder's format). `total_candidates` says how many there were. If some passed the check, only those are listed. Otherwise the best five are, or as many as `max_candidates` says, up to 100 and 65,536 characters of text; a candidate cut short has `truncated` set.

```json
{
  "decoder": "caesar",
  "status": "plaintext_found",
  "candidates": [
    {
      "text": "Hello world",
      "key": "13",
      "is_plaintext": true,
      "score": 0.76,
      "known_words": 1.0,
      "detection": { "checker": "english", "description": "Words", "confidence": null }
    }
  ],
  "total_candidates": 1
}
```

To try several decoders, pass a list, such as `"decoder": ["vigenere", "beaufort", "affine"]`, or a tag from `list_decoders`, such as `"transposition"`, for all decoders with it (at most 40). They run at the same time, on the text as it is and from right to left (`try_reversed` turns that on or off), and their candidates come back as one list, the best first. Each has the `decoder` that gave it, and `input_reversed: true` if the text was turned round first. `no_candidates_from` names the decoders that gave nothing, and `failed` those that couldn't run, for example because the `key` isn't one of theirs. More decoders find more English by chance, so the search's rule against that applies too: letters that the Null cipher decoder picks out of a text, for example, need more evidence than when it runs alone. After 20 seconds the answer has what is done by then.

<a id="rejected-candidates"></a>If no candidate passes the check, the best ones come first, and each says how close it is. This is the first of the three that `{"decoder": "affine", "text": "zoybkgpeotgfyzeydtgtcewyzeomipywbsocugtczncpgngzk"}` gives, a text that was reversed first:

```json
{
  "text": "hsifwarcsnabihcidnaneckihcsuyrikfosemanehteratahw",
  "key": "a=25, b=6",
  "is_plaintext": false,
  "score": 0.33,
  "known_words": 0.71,
  "reads_backwards": true,
  "reversed": "whatarethenamesofkiryuschikcenandichibanscrawfish"
}
```

- `score` says how English the letters are for the number of keys tried, from 0 (chance) to 1 (like a sentence). It is the same measure for every decoder, and that of `near_misses`. Another encoding or cipher underneath and other languages score 0 too. It is left out if there are fewer than ten letters.
- `known_words` is the share of the letters that are in known English words, if the score is above 0. It is nearly 1 for sentences and about 0.5 for letters that only look like English.
- `reads_backwards` and `reversed` are there if the letters make more sense from right to left.
- Vigenère, Beaufort, Porta and autokey return their best three keys even if they accept none of them.

`detect_plaintext` with `{"text": "192.168.0.1"}` gives:

```json
{
  "is_plaintext": true,
  "detection": {
    "checker": "lemmeknow",
    "description": "Internet Protocol (IP) Address Version 4",
    "confidence": 0.7
  },
  "checkers": ["lemmeknow", "json", "password", "english", "code"]
}
```

For English written backwards it has `"reads_backwards": true` and the text turned round in `reversed`.

Every call except `list_decoders` runs in its own short-lived process. Input is limited to 65,536 characters (keys too) and regexes to 1,000. A `decode`, a `guard`, and an `extract` that decodes, searches for at most 30 seconds and may use 1 GiB of memory; a `decode_with`, `identify` or `verify` call may run for 30 seconds and a `detect_plaintext`, `explain` or `encode` call for 10, with 256 MiB each. At most two searches and four other calls run at once. The server doesn't read or write `~/.ciphey`, so there's no config file and no cache.

### The decode graph

<img src="images/mcp-decode-graph.png" width="702" alt="Three boxes joined by lines: the input in Base64, then Morse code, then the plaintext CIPHEY DECODES MORSE CODE AS WELL, marked as decoded and accepted by the English Checker.">

Every `decode` and `decode_with` answer with a plaintext shows how it was found, with a box for the input and for the text after each decoder. Chat apps differ in what they can display, so the answer has the graph in three forms:

- a PNG image, for apps that show the images in a tool's answer. It is at most 1,568 pixels wide, so a path of more than seven boxes is cut short in the middle.
- a link to an SVG file (`ciphey://graph/<id>.svg`, `image/svg+xml`), which clients read as a resource. The server keeps the last 50. With `"include_svg": true` the file itself is in the answer. Save it as a `.svg` file to keep it. It has every step, and the start of each text in a tooltip.
- an interactive view, for apps that support [MCP Apps](https://modelcontextprotocol.io/extensions/apps/overview). It shows the SVG in the chat, to zoom, move and download. It loads nothing from the internet.

There is no graph when nothing was found, except that `"include_svg": true` draws the rejected candidates of `decode_with`. `"include_svg": false` turns all three off. With one to three steps, Claude Haiku 5.5 reads 350 to 500 tokens for the PNG and 800 to 1,300 more for the SVG file, which is why the file is only there on request.

The picture above comes from this `decode_with` call. `history` has the original text first, then each decoder that was applied (with its `key`, if it had one) and the text it gave, up to 30 steps. The start of a long text is enough.

```json
{
  "decoder": "morse",
  "text": "-.-. .. .--. .... . -.-- / -.. . -.-. --- -.. . ... / -- --- .-. ... . / -.-. --- -.. . / .- ... / .-- . .-.. .-..",
  "history": [
    { "text": "LS4tLiAuLiAuLS0uIC4uLi4gLiAtLi0tIC8gLS4uIC4gLS4tLiAtLS0gLS4uIC4gLi4uIC8gLS0gLS0tIC4tLiAuLi4gLiAvIC0uLS4gLS0tIC0uLiAuIC8gLi0gLi4uIC8gLi0tIC4gLi0uLiAuLS4u" },
    { "decoder": "base64", "text": "-.-. .. .--. .... . -.-- / -.. . -.-. --- -.. . ... / -- --- .-. ... . / -.-. --- -.. . / .- ... / .-- . .-.. .-.." }
  ]
}
```

### Privacy Policy

`ciphey-mcp` makes no network connections, writes no files and collects nothing. The text goes from your assistant to a process on your computer, and the answer goes back. The full [privacy policy](https://bee-san.github.io/Ciphey/privacy.html) also covers the website and the command-line program.

## Good to know

- Plaintext detection isn't perfect. It knows English and, for text of 8 letters or more (12 behind a cipher), Spanish, French, German, Italian, Portuguese, Dutch, Polish, Turkish, Russian, Chinese, Japanese and Korean. A near-miss key (Vigenère in particular) can still produce text that passes for English. [#1031](https://github.com/bee-san/Ciphey/issues/1031) has the evaluation. If you know anything about the answer, a crib (`-r`) or a wordlist helps a lot.
- A flag whose prefix isn't a flag word (`SEKAI{…}` rather than `…CTF{…}` or `flag{…}`) looks the same as its own Caesar shifts, so under Caesar, ROT13 or Atbash Ciphey can't tell which one is right. Give it the format as a crib: `-r 'SEKAI\{'`.
- If a cached answer is wrong, delete `~/.ciphey/database.sqlite` to clear the cache.
- If you're stuck, ask in `#coded-messages` on [Discord](http://discord.skerritt.blog).

## Documentation

- [API docs on docs.rs](https://docs.rs/ciphey), and [Ciphey for Python](docs/python.md)
- [The `docs/` folder](docs/), including an [overview](docs/ares_overview.md), the [architecture](docs/ares_architecture.md), [how the A* search works](docs/astar.md) and [how plaintext is detected](docs/plaintext-detection.md)
- [Ciphey 2 documentation](https://broadleaf-angora-7db.notion.site/Ciphey2-32d5eea5d38b40c5b95a9442b4425710) on Notion
- [Introducing Ares](https://skerritt.blog/introducing-ares/), the blog post about the Rust rewrite (it was called Ares before it became Ciphey)

## Contributing

Bug reports, ideas and pull requests are welcome in [issues](https://github.com/bee-san/Ciphey/issues). A new decoder is a good first contribution. Everything on the [first list of missing decoders](https://github.com/bee-san/Ciphey/issues/1030) is done, so open an issue for one Ciphey doesn't have, with an example ciphertext and its plaintext, and copy the shape of an existing one in [`src/decoders/`](src/decoders/). You can also [sponsor the project](https://github.com/sponsors/bee-san).

<a href="https://github.com/bee-san/Ciphey/graphs/contributors"><img src="https://contrib.rocks/image?repo=bee-san/Ciphey" alt="Avatars of the people who have contributed to Ciphey"></a>

## Credits

- [pyWhat](https://github.com/bee-san/pyWhat) identifies what Ciphey finds (its regexes and their sources are credited in [pyWhat's NOTICE](https://github.com/bee-san/pyWhat/blob/main/NOTICE)), as [LemmeKnow](https://github.com/swanandx/lemmeknow) by [@swanandx](https://github.com/swanandx) did before, and [gibberish-or-not](https://github.com/bee-san/gibberish-or-not) decides whether it's language. [Name That Hash](https://github.com/bee-san/Name-That-Hash) says which hash types a hash can be.
- [Rayon](https://github.com/rayon-rs/rayon) runs the decoders in parallel.
- Ciphey started as a Python project; Python Ciphey 5.x is still on [PyPI](https://pypi.org/project/ciphey/). Thank you to everyone who worked on it.
- The videos are made with [HyperFrames](https://hyperframes.heygen.com/) from real terminal recordings. The source, recordings and build script are in [`media/tui-video`](https://github.com/bee-san/Ciphey/tree/media/readme-videos/media/tui-video) on the `media/readme-videos` branch.

## AI use

We use AI for 2 things:

1. The TUI is entirely vibe coded.
2. I made AI spend hours researching every single CTF challenge out there. It created a list of 15,071 CTFs. It then went through every single CTF and looked for writeups. In those writeups it looked for anything related to encoding / decoding. It then created tests out of those. This enabled us to increase our testing coverage and make sure all CTF encoding / decoding challenges are solvable with this tool.

## License

MIT. See [LICENSE](LICENSE).
