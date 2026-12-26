# Ciphey

Give Claude a piece of encoded or encrypted text and [Ciphey](https://github.com/bee-san/Ciphey) works out what was done to it. It searches through chains of decoders (for example Base64, then hex, then a Caesar shift), breaks classical ciphers without the key, and stops when it finds plaintext. Every answer lists the steps with their keys, and has a picture of them.

## Set up

The plugin starts `ciphey-mcp`, a program that runs on your computer. Install it first:

1. Download `ciphey-mcp` for your system from [Ciphey's latest release](https://github.com/bee-san/Ciphey/releases/latest), unpack it and move the program to a folder on your `PATH`. With Rust installed, `cargo install ciphey --features mcp --bin ciphey-mcp` does the same.
2. Check that `ciphey-mcp --version` prints a version in a new terminal.
3. Install this plugin and restart Claude.

It works in Claude Code, and in Cowork when the session runs on your computer. Chats on claude.ai can't start programs on your computer, so the plugin does nothing there.

## Examples

- "I found this in a CTF challenge. What does it say? `G4ZTOOJWMU3TIN3CG44TMZJWMM3TENRVGY3DKZRWMU3TSNZZGVTDMNZXGU3TENLGGZQTMZJWMM2WMNZRGYZDMYJWGE3WI===`"
- "This is a Vigenère cipher, but I lost the key. What does it say? `Ahv nsykpnx iom slee ncpvk tf Uvoizdrz aiiuieh. Plzug kis mznnve duglrj bbx uv nfu hycs aezchv lljf ovfbt kis wyhnxf cz gsae.`"
- "Use Ciphey to decrypt `Xiqh zp ef hup sxr ytkthuzyes` with the Vigenère key LEMON."

## Tools

They only read the text they are given.

- `decode` searches for the plaintext when nobody knows how the text was encoded.
- `decode_with` runs one or more decoders chosen by name, with a key or without one.
- `detect_plaintext` says whether a text already is plaintext, and what it is.
- `identify` says what a string is (an encoding, a hash type, a format, a cipher) without decoding it.
- `extract` finds the encoded parts of a longer text, such as a log or an email, and decodes each one.
- `guard` checks a message you don't trust: it decodes what is hidden in it and flags instructions to an AI, secrets, commands, URLs and IP addresses.
- `explain` takes a JWT, a Chrome origin trial token, a URL, a UUID, a Unix timestamp or an IP address apart.
- `encode` is the reverse of `decode_with`.
- `verify` replays a decoding, step by step, and says whether it gives the claimed plaintext.
- `list_decoders` lists the encodings and ciphers.

The plugin also has a skill, `ciphey`, that tells Claude when to use these tools and how to read their answers.

## If it doesn't work

- **The server fails to start, or `ciphey-mcp` isn't found:** the program isn't on the `PATH` that Claude sees. Move it to a folder that is, such as `/usr/local/bin`, and restart Claude.
- **`not_found` or `timed_out`:** ask Claude to try again with a longer time limit, or say what the answer should look like ("it starts with `flag{`").
- **Anything else:** open an [issue](https://github.com/bee-san/Ciphey/issues).

## Privacy Policy

`ciphey-mcp` makes no network connections and stores nothing. It gets a text from Claude, decodes it on your computer and gives Claude the answer. The full policy is at <https://bee-san.github.io/Ciphey/privacy.html>.
