# Use Ciphey as a library

The `ciphey` binary is a thin wrapper around the `ciphey` crate. The [Discord bot](https://github.com/bee-san/discord-bot) uses it as well, and so can your code.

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

## One decoder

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

## Which hash is it?

`identify_hash` lists every hash type a text can be, using [Name That Hash](https://github.com/bee-san/Name-That-Hash), with the hashcat mode, the John the Ripper format and a description where there is one. `decoders::hash`, which cracks unsalted MD5, SHA-1 and SHA-2 hashes with a wordlist, returns the same list in `hash_candidates` whether or not it cracks the hash.

```rust
for hash in ciphey::identify_hash("5f4dcc3b5aa765d61d8327deb882cf99") {
    println!("{} (hashcat mode {:?})", hash.name, hash.hashcat); // MD5, MD4, NTLM, ...
}
```

## Is it plaintext?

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

## From Python

`pip install ciphey` has the same library as a Python module. Its functions are the [tools of the MCP server](mcp-tools.md#tools), and return their answers as dictionaries:

```python
import ciphey

answer = ciphey.decode("aGVsbG8gdGhlcmUgZ2VuZXJhbA==")
answer["plaintext"]                              # 'hello there general'
[step["decoder"] for step in answer["path"]]     # ['Base64']

ciphey.decode_with("vigenere", "Rijvs uyvjn", key="KEY")["candidates"][0]["text"]   # 'Hello world'
```

[docs/python.md](python.md) has every function, and what changed since the Python Ciphey 5.
