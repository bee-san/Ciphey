# Credits

- [pyWhat](https://github.com/bee-san/pyWhat) identifies what Ciphey finds (its regexes and their sources are credited in [pyWhat's NOTICE](https://github.com/bee-san/pyWhat/blob/main/NOTICE)), as [LemmeKnow](https://github.com/swanandx/lemmeknow) by [@swanandx](https://github.com/swanandx) did before, and [gibberish-or-not](https://github.com/bee-san/gibberish-or-not) decides whether it's English. [Name That Hash](https://github.com/bee-san/Name-That-Hash) says which hash types a hash can be.
- [Rayon](https://github.com/rayon-rs/rayon) runs the decoders in parallel.
- Ciphey started as a Python project; Python Ciphey 5.x is still on [PyPI](https://pypi.org/project/ciphey/). Thank you to everyone who worked on it.
- The videos are made with [HyperFrames](https://hyperframes.heygen.com/) from real terminal recordings. The source, recordings and build script are in [`media/tui-video`](https://github.com/bee-san/Ciphey/tree/media/readme-videos/media/tui-video) on the `media/readme-videos` branch.
- The website's fonts, sounds and data are credited at the bottom of [every page](https://bee-san.github.io/Ciphey/), under "Credits & Data Licences".
- The pictures in the README are captures of the website. How they were made is in [`media/readme-pictures`](https://github.com/bee-san/Ciphey/tree/media/readme-pictures/media/readme-pictures) on the `media/readme-pictures` branch.

## AI use

We use AI for 2 things:

1. The TUI is entirely vibe coded.
2. I made AI spend hours researching every single CTF challenge out there. It created a list of 15,071 CTFs. It then went through every single CTF and looked for writeups. In those writeups it looked for anything related to encoding / decoding. It then created tests out of those. This enabled us to increase our testing coverage and make sure all CTF encoding / decoding challenges are solvable with this tool.

## Licence

Ciphey is MIT: see [LICENSE](../LICENSE). The Python wheels also contain [Name That Hash](https://github.com/bee-san/Name-That-Hash), which is GPL-3.0-or-later (see [NOTICE](../NOTICE)).
