# What Ciphey can read

## 🧅 Layer after layer, no key needed

Ciphey doesn't need to be told what it's looking at. It searches chains of decoders (Base64 inside hex inside ROT13, four layers of Base64, and so on) and stops at the first candidate that looks like plaintext. By default it shows you that candidate and asks before accepting it (`-d` turns this off).

Binary data behind Base64 doesn't stop it: `aGVsbG8=]ÒC` gives `hello`. What follows the Base64 is left out of the answer, but only if it isn't readable: with a word of four or more letters or more Base64 in it, the text counts as something else.

There is also a timer: if Ciphey hasn't found anything after 5 seconds, it stops and says so (`-c` changes the limit).

It knows 136 decoders and crackers:

| Kind | Decoders |
| --- | --- |
| Base encodings | Base64 (standard, URL-safe and other alphabets), Base32 (also base32hex, Crockford, z-base-32 and Nano), Base36, Base45, Base58 (Bitcoin, Flickr, Monero, Ripple), Base62, Base69, Base85, Ascii85, Z85, Base91, Base92, Base100 (emoji), Base2048, Base32768, Base65536, Bech32, Modhex, Twin Hex, Bubble Babble, uuencode, xxencode, yEnc |
| Other encodings | Hexadecimal, hexdumps, binary (also groups of four bits as hex digits), octal, decimal, character codes in any base from 3 to 36, big integers, URL (percent-encoding), HTML entities, Unicode escapes, backslash escapes, quoted-printable, MIME encoded words, Punycode, UTF-7, UTF-16, EBCDIC, JWT, Chrome origin trial tokens, JSON behind binary data (a signature or a length), Citrix CTX1, Cisco IOS type 7, Microsoft Script Encoder |
| Codes and alphabets | Morse code, Baudot, DTMF, multi-tap, T9, tap code, Polybius square, NATO alphabet, Braille, A1Z26, Manchester code, Chuck Norris unary, 01248 (Yunying), DNA codons and nucleotides, periodic table, runes, Standard Galactic Alphabet, Core Socialist Values, Soundex |
| Ciphers | Caesar (including ROT13), ROT18, ROT47, ROT8000, ASCII shift, Atbash, affine, Trithemius, substitution, Baconian, Vigenère (it works out the key itself), autokey, Beaufort, Porta, Playfair, two-square, four-square, Bifid, Trifid, Hill, Nihilist, ADFGX and ADFGVX, Pollux, Morbit, fractionated Morse |
| Transpositions | Rail fence, redefence, route (scytale), skip, columnar, double columnar, reversed text, reversed words |
| XOR and bits | Single-byte XOR, repeating-key XOR, bitwise rotate and NOT |
| Compression | Gzip, Zlib, raw DEFLATE, Bzip2, XZ and LZMA, Zstandard, LZ4, LZ-String, Burrows-Wheeler transform |
| Hashes | MD5, NTLM, MD4, SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512, cracked with a wordlist (`--wordlist`). A hash behind encodings is shown even if it can't be cracked |
| Text tricks | Leetspeak, Pig Latin, Kenny code, Unicode fancy text, upside-down text, Zalgo text, zero-width characters, null ciphers (acrostics), word searches (a grid of letters), keyboard shifts and layouts, Morse or binary written with other symbols |
| Programs | Brainfuck and its dialects, Ook!, Whitespace and Malbolge (it runs the program); JSFuck, AAEncode and JJEncode (it gives back the JavaScript, without running it) |

## 🕵️ Knows what it found

<a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/lemmeknow.mp4"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/lemmeknow.gif" alt="Three Ciphey runs. Base64 decodes to 'mount -o username=bee,password=hunter2', identified as a Mount Command With Clear Credentials. Base64 decodes to an otpauth:// link, identified as a Time-Based One-Time Password (TOTP) URI. Hex decodes to 192.168.0.1, identified as an Internet Protocol (IP) Address Version 4."></a>

<sub>▶ <a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@d41d19946234477346fede14dadf8c351cc469e6/media/tui-video/out/lemmeknow.mp4">Watch the clip</a> (21 s)</sub>

Every candidate plaintext also goes through [pyWhat](https://github.com/bee-san/pyWhat), which recognises more than 350 formats. (The checker is still called LemmeKnow, after [the Rust port of pyWhat](https://github.com/swanandx/lemmeknow) that Ciphey used before.) So Ciphey doesn't just decode the string, it tells you what it is: a password in a `mount` or `sshpass` command, a TOTP secret, a GitHub token or Stripe key, an IP or MAC address, an email address or URL, a crypto wallet, an AWS ARN, JSON or a CTF flag in any format (`flag{…}`, `picoCTF{…}`, `DUCTF{…}`). Patterns that only check which characters a string has and how long it is (card and phone numbers, for example) are ignored: decoder junk matches them all the time.

```console
$ ciphey -t '3139322e3136382e302e31'
🕵️ I think the plaintext is Internet Protocol (IP) Address Version 4.
Possible plaintext: '192.168.0.1' (y/N):
```
