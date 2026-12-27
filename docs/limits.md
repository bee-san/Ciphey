# Good to know

- Plaintext detection isn't perfect. It knows English and, for text of 8 letters or more (12 behind a cipher), Spanish, French, German, Italian, Portuguese, Dutch, Polish, Turkish, Russian, Chinese, Japanese and Korean. A near-miss key (Vigenère in particular) can still produce text that passes for English. [#1031](https://github.com/bee-san/Ciphey/issues/1031) has the evaluation. If you know anything about the answer, a crib (`-r`) or a wordlist helps a lot.
- A flag whose prefix isn't a flag word (`SEKAI{…}` rather than `…CTF{…}` or `flag{…}`) looks the same as its own Caesar shifts, so under Caesar, ROT13 or Atbash Ciphey can't tell which one is right. Give it the format as a crib: `-r 'SEKAI\{'`.
- Text behind binary data (a signature, a length) in Base64 or hex is only found if it is a whole JSON object that ends where the data ends. Other readable text isn't, because a rule for it gives cut-off answers: of 468 English sentences in Windows-1252 with one curly quote or accent, it would have answered 343 with only what comes after that character.
- If a cached answer is wrong, delete `~/.ciphey/database.sqlite` to clear the cache.
- If you're stuck, ask in `#coded-messages` on [Discord](https://characterdictionary.tokyo/discord).
