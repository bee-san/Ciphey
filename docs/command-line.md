# Ciphey on the command line

  <a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/ciphey-tui-promo.mp4"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/preview.gif" alt="Ciphey in a terminal: four layers of Base64 go in, Ciphey asks whether 'Ciphey peels back every layer of encoding' is the plaintext, then prints it with the path Base64 → Base64 → Base64 → Base64. Click to watch the one-minute tour."></a>

<sub>▶ <a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/ciphey-tui-promo.mp4">Watch the one-minute tour</a> (MP4, 61 s)</sub>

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

If nothing decodes and the text has the form of a hash, Ciphey says which one it could be, with the hashcat mode and the John the Ripper format to crack it with:

```console
$ ciphey -t lbyjpfdh38hec
⛔️ ciphey has failed to decode the text.
It could be a hash:
  DES(Unix) (hashcat mode 1500, john format descrypt)
  BigCrypt (john format bcrypt)
  crypt (john format crypt)
A hash can't be decoded, only cracked: by hashing guesses until one matches.
```

Some hashes have no form of their own (a DES hash is 13 letters and digits), so this is a possibility and not a finding.

## For scripts and AI agents

`--json` prints the answer as one line of JSON, the same answer the [MCP server](mcp.md)'s `decode` tool gives, and nothing else: no colours, no prompts, no first-run setup, and `~/.ciphey` is neither read nor written. The exit code says how it went: 0 decoded, 1 nothing found, 2 error, 3 timed out. Errors, including a mistyped option, are JSON too: `{"error": "..."}`.

```bash
ciphey --json -t 'VXJ5eWIgamJleXE='       # {"status":"decoded","plaintext":"Hello world","path":[...],"confidence":0.9,...}
ciphey --identify -t '5f4dcc3b5aa765d61d8327deb882cf99'   # what is it? MD5 or NTLM (ranked guesses)
ciphey --explain -t 'eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE3MDAwMDAwMDB9.c2ln'   # a JWT's header, claims and dates
ciphey --explain -t "$TOKEN"   # a Chrome origin trial token's site, feature and expiry date
ciphey --extract -f access.log -c 10     # find the encoded parts of a long text and decode each one
ciphey --guard -f email.txt              # what does this message hide? {"flags":["instruction_to_model"],"spans":[...],...}
```

`--guard` (Ciphey 0.14 or later) is for text that a stranger wrote and an AI model is about to read. It decodes everything encoded in a message, also in several layers or in invisible characters, and flags instructions to a model, secrets, shell commands, URLs and IP addresses. With `--redact-secrets` it also prints the message without its secrets. [docs/guard.md](guard.md) explains the answer and has how often it is right.

The alphabet of an encoding has every character once and no message in it. Ciphey says so if it gets one, in any order, and `--json` has it as `alphabet`:

```console
$ ciphey -t Jf2Pk7UqCZvHe1Nj6TpBYuGdzMi5SoAXtFcyLh4Rn9WsEbxKg3Qm8VrDaw
⛔️ ciphey has failed to decode the text.
...
This is the Base58 alphabet in another order: every 21st character of the usual order, starting at J. It has each character once, so it isn't an encoded message but the key to messages written with it.
```

## 🎯 Crib and regex mode

<a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/crib.mp4"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/crib.gif" alt="A terminal runs ciphey -t on a Base64 string with -r 'picoCTF\{'. Ciphey reports 'Regex matched: picoCTF\{', asks about 'picoCTF{b4s3_64_1s_fun}', and prints it as the plaintext, decoded with Base64."></a>

<sub>▶ <a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/crib.mp4">Watch the clip</a> (14.5 s)</sub>

If you know part of the answer (the flag format, a word that has to be in there, how it starts), give it to Ciphey as a regex with `-r`. The other checkers switch off and only text that matches is accepted. This finds plaintext the other checkers would pass over, or stops on the one you want when several candidates look like plaintext: with `-r 'picoCTF\{'`, only a `picoCTF{…}` flag ends the search.

A short crib like `the` or `map` turns up by chance in one of the many texts that a search makes of any input. Ciphey therefore weighs a match: how rarely random text of that length has it, how many texts it tried, and whether the rest can be read. A match that chance explains isn't an answer. The search goes on, and if it finds nothing better, the match is shown as a rejected one. The longer the crib, or with a `^` at its start, the better: `^AXO-\{` is enough for text that nobody can read.

`--wordlist words.txt` works the same way for exact matches: a candidate that is a line in the file counts as plaintext.

## 🎨 Made for your terminal

The first-run setup lets you pick a colour theme (Capptucin, Darcula, GirlyPop, the default, or your own RGB values) and choose between being asked about each plaintext or getting a list of candidates at the end. You can see it [in the tour](https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/ciphey-tui-promo.mp4) from 0:32. Everything is saved to `~/.ciphey/config.toml`, which you can edit later.
