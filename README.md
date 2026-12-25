<p align="center">
  <a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@67155daedf25deb85bb7f874763a542f64949237/media/readme-films/penguin/ciphey-penguin-github.mp4"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@67155daedf25deb85bb7f874763a542f64949237/media/readme-films/penguin/ciphey-penguin-github.gif" width="830" alt="A wall of penguin, koala and boar emoji is pasted into the Ciphey website. Ciphey peels off four layers, Base100, Binary, Base64 and Caesar, and the message is: babe it is not that deep. Then the site identifies two texts that are not codes: 192.168.0.1 as an IP address, and a JSON Web Token with its contents. Click for the 30-second video."></a>
</p>

<h1 align="center">Ciphey</h1>

<p align="center"><b>Paste in text you can't read. Ciphey tells you what it says, or what it is.</b></p>

<p align="center">
  <a href="https://bee-san.github.io/Ciphey/"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@67155daedf25deb85bb7f874763a542f64949237/media/readme-pictures/out/browser.png" width="400" alt="Use it in your browser. Open the website."></a>
  <a href="http://discord.skerritt.blog"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@67155daedf25deb85bb7f874763a542f64949237/media/readme-pictures/out/discord.png" width="400" alt="Use the Discord bot. Join the server, then type $ciphey aGVsbG8= in #bots."></a>
</p>

<p align="center">Nothing to install for either. On <a href="http://discord.skerritt.blog">Discord</a>, go to <code>#bots</code> and type <code>$ciphey</code> and your text.</p>

## Install

```sh
pip install ciphey
```

Then throw something at it:

```sh
ciphey -t 'aGVsbG8gdGhlcmUgZ2VuZXJhbA=='
```

<sub>Not a pip person? [Cargo, binaries and source](docs/install.md).</sub>

<a id="use-ciphey-from-ai-assistants"></a>

## Give it to your AI

Don't read a setup guide. Paste this to your AI and let it do the work:

```text
Install the Ciphey MCP server for me:
https://github.com/bee-san/Ciphey/blob/master/docs/mcp.md
```

<p align="center">
  <a href="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@5aa9760b2912611755d037c01b9d2ed14fd3bf81/media/mcp-video/out/ciphey-mcp.mp4"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@5aa9760b2912611755d037c01b9d2ed14fd3bf81/media/mcp-video/out/ciphey-mcp.gif" width="830" alt="An AI assistant is asked to decode a Base64 string from a CTF challenge. It calls the decode tool of Ciphey, which returns flag{ciphey_speaks_mcp} and the steps: Base64, Hexadecimal, then Caesar with key 13. The assistant answers with the flag. Click for the 30-second video."></a>
</p>

<p align="center"><sub>A real Kiro CLI session, replayed.</sub></p>

## It peels layers

Base32, hiding emoji, hiding Base100, hiding zlib, hiding hex, hiding braille. Somebody was having a day.

<p align="center">
  <a href="https://bee-san.github.io/Ciphey/"><picture><source media="(max-width: 600px)" srcset="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@67155daedf25deb85bb7f874763a542f64949237/media/readme-pictures/out/layers-phone.png"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@67155daedf25deb85bb7f874763a542f64949237/media/readme-pictures/out/layers.png" width="830" alt="The steps the website found, one box under another: the Base32 input, a row of emoji, Base100, Zlib, then braille from Hexadecimal. The last card says Decoded: English words, not even emoji and braille could hide this sentence for long."></picture></a>
</p>

## It knows what things are

Not everything weird is a code. Sometimes it's just a Bitcoin wallet.

<p align="center">
  <a href="https://bee-san.github.io/Ciphey/"><picture><source media="(max-width: 600px)" srcset="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@67155daedf25deb85bb7f874763a542f64949237/media/readme-pictures/out/identify-phone.png"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@67155daedf25deb85bb7f874763a542f64949237/media/readme-pictures/out/identify.png" width="830" alt="Four answers from the website. Identified: YouTube Video, a youtube.com link. Identified: Capture The Flag (CTF) Flag, flag{this_is_fine}. Identified: Bitcoin Wallet Address. Identified: JSON Web Token, with its contents, user sam and role admin."></picture></a>
</p>

## Your AI said no?

Paste it in here instead.

<p align="center">
  <a href="https://bee-san.github.io/Ciphey/"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@67155daedf25deb85bb7f874763a542f64949237/media/readme-pictures/out/paste.png" width="830" alt="The Ciphey website has decoded a hidden CTF flag, flag{c1ph3y_runs_1n_y0ur_br0ws3r}, and shows the steps from the input through Base64 and Hexadecimal."></a>
</p>

## It does outfits

Barbie, Evangelion, Miku, NERV, Lumon and Girly Pop are all in Settings.

<p align="center">
  <a href="https://bee-san.github.io/Ciphey/"><img src="https://cdn.jsdelivr.net/gh/bee-san/Ciphey@67155daedf25deb85bb7f874763a542f64949237/media/readme-pictures/out/themes.png" width="830" alt="The same Ciphey answer in six themes: pastel pink Barbie, purple and lime Evangelion, teal Hatsune Miku, orange terminal NERV, pale Lumon, and hot pink Girly Pop."></a>
</p>

<a id="tools"></a>

## The small print

[Command line](docs/command-line.md) · [Python](docs/python.md) · [Rust](docs/library.md) · [MCP tools](docs/mcp-tools.md) · [All 133 decoders](docs/decoders.md) · [Benchmarks](docs/benchmarks.md#against-python-ciphey-514) · [Known limits](docs/limits.md) · [Everything else](docs/README.md)

[Contribute](docs/CONTRIBUTING.md) · [Sponsor](https://github.com/sponsors/bee-san) · [Credits](docs/credits.md) · [How we use AI](docs/credits.md#ai-use) · [Privacy](https://bee-san.github.io/Ciphey/privacy.html) · [MIT licence](LICENSE)

<a href="https://github.com/bee-san/Ciphey/graphs/contributors"><img src="https://contrib.rocks/image?repo=bee-san/Ciphey" alt="Avatars of the people who have contributed to Ciphey"></a>
