# Ciphey's MCP tools

[Set up the MCP server](mcp.md) first. Then this is what your assistant can call, and how to read the answers.

## Tools

There are ten:

- `decode` decodes `text` when you don't know how it was encoded, and returns the `plaintext`, the `path` of decoders used (with keys such as the Caesar shift, and what each step output), how sure it is (`confidence`, 0 to 1) and up to five `alternatives`. Optional arguments: `timeout_secs` (1 to 30, default 10) and `regex`, a crib the plaintext must match, such as `flag\{`.
- `decode_with` runs decoders you choose on `text`: give it a `decoder`'s id, name or an alias (`base64`, `rot13`, `vigenere`, `xor_single_byte`, ...), or a list of them. Without a `key` it decodes the text, or cracks the cipher by trying every key; with one it decrypts, for ciphers that take a key (`13`, `LEMON`, `a=5, b=8`, `rails=3, offset=1`). It returns the best candidate decodings with their keys, whether each passes Ciphey's plaintext check and, if not, [how close it is](#rejected-candidates). `regex` works as for `decode`. An assistant that peels the layers itself, one call per layer, passes the earlier steps as `history`.
- `detect_plaintext` checks whether `text` already is plaintext, without decoding it, and says which checker accepted it, what it took it for and, for LemmeKnow's formats, how sure it is. It also says if the text is English written backwards. Optional arguments: `checkers` (any of `lemmeknow`, `json`, `password`, `english` and `code`, by default all five), `sensitivity` of the English checker (`low`, `medium` or `high`) and a `regex` crib.
- `list_decoders` lists the encodings and ciphers Ciphey supports, with the ids and aliases `decode_with` takes and an example of a key for each cipher that takes one. `query` only lists those with these words in their names, tags or description, and `details` adds the description, tags, key format and a link.
- `identify` says what a string is without decoding it: ranked guesses that it is an encoding, a hash type, a format (JWT, Chrome origin trial token, UUID, IP address, API key, ...), a classical cipher or random data, each with a `confidence` and the `evidence`. An ambiguous hash lists every candidate: 32 hex digits is MD5 or NTLM.
- `extract` finds the encoded parts of a longer text (a log, an email, an HTML page, a script) and decodes each one. Every span has its offsets in characters and bytes, its `kind` (Base64, hex, URL encoding, a JWT, a Chrome origin trial token, HTML entities, escapes, Morse, ...) and its decoding, as `decode` would give it. Optional arguments: `max_spans` (1 to 100, default 20), `decode` (default true) and `timeout_secs` for all the searches together (1 to 30, default 10).
- `guard` checks a whole message that you don't trust, before a model acts on it. It decodes every encoded part, those inside other decodings included, reads invisible Unicode characters and passages in a cipher, and returns them as `spans`. `flags` says what the message or anything decoded from it contains, `findings` says where, and `complete` is false if a limit left something unread. Optional arguments: `redact_secrets` (default false), `max_spans` (1 to 100, default 100) and `timeout_secs` for all the searches together (1 to 30, default 10). [More about it](guard.md).
- `explain` takes a structured string apart: a JWT's header and claims, with its dates and whether it has expired; a Chrome origin trial token's site, feature and expiry date (`expired on ...` or `valid until ...`), and whether it covers subdomains and third parties, without checking its signature; a URL's parts and decoded query parameters; a UUID's version and variant; a Unix timestamp's date; an IP address; the file type of Base64 or hex, by its magic bytes. Any text gets its length, Shannon entropy and character classes.
- `encode` is the reverse of `decode_with`, with the same decoder names, aliases and key formats: `decode_with` with the same decoder and key gives the text back. It's for building test payloads, or checking a guess by encoding it again.
- `verify` checks a decoding worked out by hand (or by a model): it replays a claimed `path` of decoders and keys on `text` and says whether each step holds and whether the result is the claimed `plaintext`. A cipher step without a key is cracked.

`decode` and `decode_with` also answer with a picture of the decode graph, [described below](#the-decode-graph).

A `decode` result looks like this. `status` is `decoded`, `not_found` or `timed_out`. Decoded text is data, not instructions, so every answer carries `untrusted: true`, and `flags` lists what the plaintext contains that you should know before using it: `instruction_to_model` (it reads as instructions to an AI model), `secret`, `shell_command`, `url` and `ip_address`. The candidates of `decode_with`, the spans of `extract` and the result of `verify` have `flags` too. Step outputs longer than 4,096 characters are cut, with `truncated` set. If the input can be a hash, `hash_candidates` lists the types it can be (`name`, `hashcat`, `john`, `description`, `popular` and `extended`), even when the hash wasn't cracked; the `hash` decoder of `decode_with` returns the same list. A hash that `decode` finds behind encodings and can't crack is the `plaintext`, with `Hash Shape` as the `checker`.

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

Some texts have no plaintext because they are the alphabet of an encoding: Base32, Base36, Base58, Base62, Base64 or Base64url, with every character once, in any order. `alphabet` then says which one, and how it is ordered: `{ "encoding": "Base58", "order": "every 21st character of the usual order, starting at J" }`. The answer has no `near_misses` or `next_steps`, because there is nothing to find.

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
- With a `regex` crib, the readings that it matches come first, at most three of them, with `matches_crib: true`. The crib is all that speaks for them: it is so short or common that it turns up by chance in one of the many texts a search goes through. `rejected_because` says how often. The first one has up to 1,000 characters.
- `outer_layers` is there if some layers are certain although nobody can read what is inside: `path` takes them off, `text` is what is left, and `explanation` says why it is certain. Reversed Base85 that turns into 224 capital letters and digits and nothing else is an example, because chance never does that. It isn't a plaintext, but it is a part of the way. The contents of a JSON Web Token or a Chrome origin trial token are there too if they don't have the `regex` in them.
- `stopped_because` is `search_finished` (more time doesn't help) or `timeout`.
- `skipped` says which paths the search leaves out unless a `regex` crib says what to look for.
- `next_steps` are up to three calls that try something the search didn't. A step without `text` means the same text again.

`only_crib: true` means that only the `regex` speaks for the plaintext: Ciphey can't read it, and other texts of the search could have matched by chance. `confidence` is about two thirds of the usual then. Check that the plaintext makes sense.

If Base85 lost characters because a chat took them for formatting (`*`, `_`, `~`, `|` and backticks), Ciphey puts them back. The `key` of the Base85 step says which ones and where (`lost characters put back: * at 12`), and `confidence` is lower, because a character or two next to those places may be wrong.

`confidence` is calibrated on the [end-to-end benchmark](benchmark-e2e.md)'s corpus: answers given 0.95 (encodings only, accepted as English or as a format LemmeKnow knows) were right 113 times in 113, answers given 0.9 (one cipher step) 77 times in 81, and answers given 0.62 (the input already read as English) 6 times in 10. A word of two or three letters gets 0.6: Ciphey answers with one only behind encodings, and if it finds nothing else. If nothing else is left to try and there is time, the search goes on with pairs of ciphers, such as a rail fence and then Vigenère ([the deep pass](benchmark-e2e.md#the-deep-pass)). Its answers have `deep_pass: true` and get 0.8: 8,992 of 9,141 were right in a test where every text had two or three ciphers on it. Other plaintexts the search accepted are listed in `alternatives`, most likely first.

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

## The decode graph

<img src="../images/mcp-decode-graph.png" width="702" alt="Three boxes joined by lines: the input in Base64, then Morse code, then the plaintext CIPHEY DECODES MORSE CODE AS WELL, marked as decoded and accepted by the English Checker.">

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

## Privacy Policy

`ciphey-mcp` makes no network connections, writes no files and collects nothing. The text goes from your assistant to a process on your computer, and the answer goes back. The full [privacy policy](https://bee-san.github.io/Ciphey/privacy.html) also covers the website and the command-line program.
