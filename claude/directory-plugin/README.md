# Ciphey

Give Claude a piece of encoded or encrypted text and [Ciphey](https://github.com/bee-san/Ciphey) works out what was done to it. It searches through chains of decoders (for example Base64, then hex, then a Caesar shift), breaks classical ciphers without the key, and stops when it finds plaintext. Every answer lists the steps with their keys, and has a picture of them.

## Set up

The plugin starts `ciphey-mcp`, a program that runs on your computer. Install it first:

1. Download `ciphey-mcp` for your system from [Ciphey's latest release](https://github.com/bee-san/Ciphey/releases/latest) and unpack it into a folder on your `PATH`. With Rust installed, `cargo install ciphey --features mcp --bin ciphey-mcp` does the same.
2. Check that `ciphey-mcp --version` prints a version in a new terminal.
3. Install this plugin and restart Claude.

It works in Claude Code, and in Cowork when the session runs on your computer. Chats on claude.ai can't start programs on your computer, so the plugin does nothing there.

## Examples

- "Decode this: `NjggNjUgNmMgNmMgNmYgMjAgNzQgNjggNjUgNzIgNjUgMjAgNjcgNjUgNmUgNjUgNzIgNjEgNmM=`"
- "This is a Vigenère cipher with the key LEMON: `LXFOPV EF RNHR`"
- "Is `192.168.0.1` plaintext already, and what is it?"

## Tools

All four only read the text they are given.

- `decode` searches for the plaintext when nobody knows how the text was encoded.
- `decode_with` runs one decoder chosen by name, with a key or without one.
- `detect_plaintext` says whether a text already is plaintext, and what it is.
- `list_decoders` lists the encodings and ciphers.

## If it doesn't work

- **The server fails to start, or `ciphey-mcp` isn't found:** the program isn't on the `PATH` that Claude sees. Move it to a folder that is, such as `/usr/local/bin`, and restart Claude.
- **`not_found` or `timed_out`:** ask Claude to try again with a longer time limit, or say what the answer should look like ("it starts with `flag{`").
- **Anything else:** open an [issue](https://github.com/bee-san/Ciphey/issues).

## Privacy Policy

`ciphey-mcp` makes no network connections and stores nothing. It gets a text from Claude, decodes it on your computer and gives Claude the answer. The full policy is at <https://bee-san.github.io/Ciphey/privacy.html>.
