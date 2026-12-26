<p align="center">
  <a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@17a87927f737957e4ba73747de10f898ac5d2c7b/media/readme-films/penguin/ciphey-penguin-github-v2.mp4"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@17a87927f737957e4ba73747de10f898ac5d2c7b/media/readme-films/penguin/ciphey-penguin-github-v2.gif" width="830" alt="A wall of penguin, koala and boar emoji is pasted into the Ciphey website. Ciphey peels off four layers, Base100, Binary, Base64 and Caesar, and the message is: babe it is not that deep. Then the site identifies two texts that are not codes: 192.168.0.1 as an IP address, and a JSON Web Token with its contents. Click for the 39-second video."></a>
</p>

<h1 align="center">Ciphey</h1>

<p align="center"><b>Paste in text you can't read. Ciphey tells you what it says, or what it is.</b></p>

<p align="center">
  <a href="https://bee-san.github.io/Ciphey/"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@17a87927f737957e4ba73747de10f898ac5d2c7b/media/readme-pictures/out/browser.png" width="400" alt="Use it in your browser. Open the website."></a>
  <a href="https://characterdictionary.tokyo/discord"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@17a87927f737957e4ba73747de10f898ac5d2c7b/media/readme-pictures/out/discord.png" width="400" alt="Use the Discord bot. Join the server, then type $ciphey aGVsbG8= in #bots."></a>
</p>

<p align="center">Nothing to install for either. What you paste on the home page stays in your browser, unless you share it with a link.</p>

<p align="center"><b>Sponsors:</b> want your logo here? Say hi: <a href="mailto:github@skerritt.blog">github@skerritt.blog</a><br><sub>or <a href="https://github.com/sponsors/bee-san">sponsor me on GitHub</a></sub></p>

## Install

```sh
pip install ciphey
```

Then give it something weird:

```sh
ciphey -t 'aGVsbG8gdGhlcmUgZ2VuZXJhbA=='
```

<sub>Not a pip person? [Cargo, binaries and source](docs/install.md).</sub>

## It had a glow-up

Old Ciphey against new Ciphey, on [our own benchmark](docs/benchmark-e2e.md) of 376 texts.

<p align="center">
  <a href="docs/benchmark-e2e.md"><picture><source media="(max-width: 600px)" srcset="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@17a87927f737957e4ba73747de10f898ac5d2c7b/media/readme-pictures/out/glowup-phone.png"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@17a87927f737957e4ba73747de10f898ac5d2c7b/media/readme-pictures/out/glowup.png" width="830" alt="Ciphey 0.12 has 24 decoders and gets 79 of 376 texts right. Ciphey 0.13 has 133 decoders and gets 311 of 376 right. Every text is a square, lit up if Ciphey decoded it right."></picture></a>
</p>

## 136 decoders. Pretty much every one ever.

<p align="center">
  <a href="docs/decoders.md"><picture><source media="(max-width: 600px)" srcset="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@17a87927f737957e4ba73747de10f898ac5d2c7b/media/readme-pictures/out/wall-phone.png"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@17a87927f737957e4ba73747de10f898ac5d2c7b/media/readme-pictures/out/wall.png" width="830" alt="The names of 133 of the decoders. The biggest are Malbolge, Pig Latin, Runic, the Standard Galactic Alphabet from Minecraft, Kenny code from South Park, Base100 which is emoji, Whitespace, Brainfuck, Ook!, Upside-down Text, DNA Codon, Core Socialist Values, Chuck Norris unary and Periodic table. Click for the full list."></picture></a>
</p>

## Opus said no. Haiku had a long think.

<p align="center">
  <a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@17a87927f737957e4ba73747de10f898ac5d2c7b/media/readme-films/race/ciphey-vs-ai-v2.mp4"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@17a87927f737957e4ba73747de10f898ac5d2c7b/media/readme-films/race/ciphey-vs-ai-v2.gif" width="830" alt="One Base32 message, three tries. Claude Opus 5.6 refuses it, and refuses again when asked nicely. Claude Haiku 5.5, on max effort, thinks for 127.7 seconds and gets it right: we have run out of biscuits please remain calm. The Ciphey website had it in 0.6 seconds, which left time for the news, a crossword and a cold cup of tea. Click for the 40-second video."></a>
</p>

<p align="center"><sub><a href="docs/agent-benchmark.md#the-race-in-the-readme">How it was tested, and which models did better</a></sub></p>

<a id="use-ciphey-from-ai-assistants"></a>

## Give it to your AI

Paste this to your AI and let it do the work:

```text
Install the Ciphey MCP server for me:
https://github.com/bee-san/Ciphey/blob/master/docs/mcp.md
```

<p align="center">
  <a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@17a87927f737957e4ba73747de10f898ac5d2c7b/media/readme-films/mcp/ciphey-mcp-v1.mp4"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@17a87927f737957e4ba73747de10f898ac5d2c7b/media/readme-films/mcp/ciphey-mcp-v1.gif" width="830" alt="A flatmate has left a note of gibberish on the fridge. Claude Haiku 5.5 is asked what it says and calls the decode tool of Ciphey, which peels off two layers, Base32 and Base64. The note says: we have run out of biscuits please remain calm. Click for the 30-second video."></a>
</p>

## Do it by hand, ish

Pick a decoder, run it from any step, then let Ciphey carry on. Your AI can do that too, one decoder at a time.

<p align="center">
  <a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@17a87927f737957e4ba73747de10f898ac5d2c7b/media/readme-films/by-hand/ciphey-by-hand-v1.mp4"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@17a87927f737957e4ba73747de10f898ac5d2c7b/media/readme-films/by-hand/ciphey-by-hand-v1.gif" width="830" alt="The Ciphey website finds no answer, so a person takes over: they select a box, pick Base64, carry on from there, then choose the one readable text of 25 Caesar shifts. It says: oh hai! i eated ur sammich. kthxbai. Then Claude Haiku 5.5 does the same through the MCP server of Ciphey, picking Base64, then Caesar, and reading the candidates by eye. Click for the 31-second video."></a>
</p>

Or [talk to Ciphey](https://bee-san.github.io/Ciphey/chat/) and give it hints. Bring your own AI key, or a model on your computer.

## It knows what things are

Not everything weird is a code. And if your password is `password`, its hash won't save you.

<p align="center">
  <a href="https://bee-san.github.io/Ciphey/"><picture><source media="(max-width: 600px)" srcset="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@17a87927f737957e4ba73747de10f898ac5d2c7b/media/readme-pictures/out/identify-phone.png"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@17a87927f737957e4ba73747de10f898ac5d2c7b/media/readme-pictures/out/identify.png" width="830" alt="Four answers from the website. Identified: YouTube Video, a link to Never Gonna Give You Up. Identified: Capture The Flag (CTF) Flag, flag{this_is_fine}. Decoded: the text behind the hash, password. Identified: Bitcoin Wallet Address."></picture></a>
</p>

## It does outfits

<p align="center">
  <a href="https://bee-san.github.io/Ciphey/"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@17a87927f737957e4ba73747de10f898ac5d2c7b/media/readme-pictures/out/themes.png" width="830" alt="The same Ciphey answer in six themes: pastel pink Barbie, purple and lime Evangelion, teal Hatsune Miku, orange terminal NERV, pale Lumon, and hot pink Girly Pop."></a>
</p>

<a id="tools"></a>

## The small print

[Command line](docs/command-line.md) · [Python](docs/python.md) · [Rust](docs/library.md) · [MCP tools](docs/mcp-tools.md) · [All 136 decoders](docs/decoders.md) · [Benchmarks](docs/benchmark-e2e.md) · [Known limits](docs/limits.md) · [Everything else](docs/README.md)

[Contribute](docs/CONTRIBUTING.md) · [Credits](docs/credits.md) · [How we use AI](docs/credits.md#ai-use) · [Privacy](https://bee-san.github.io/Ciphey/privacy.html) · [MIT licence](LICENSE)

<a href="https://github.com/bee-san/Ciphey/graphs/contributors"><img src="https://contrib.rocks/image?repo=bee-san/Ciphey" alt="Avatars of the people who have contributed to Ciphey"></a>
