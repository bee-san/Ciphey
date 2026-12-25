# The pictures in Ciphey's README

Every window and card is a capture of <https://bee-san.github.io/Ciphey/>, taken on 25 December 2026 (Ciphey 0.13.0, build 0b8cb32e) with a fresh browser profile. They are only cropped, scaled, tilted and laid on a flat colour.

- `capture1.mjs` to `capture6.mjs` open the site and save what it shows in `cap/`.
- `pictures.mjs` lays the captures out and writes `out/`. The files with `-phone` in their names are for narrow screens.
- The emoji in `cap/emoji.txt` are the second layer of the site's own "Five different encodings" example, pasted by themselves.
- `themes.png` is one page, captured in six of the site's themes.

The scripts have the paths of the machine they ran on for puppeteer-core and Chromium: change those first.

Fonts: Atkinson Hyperlegible Next and Mono, SIL Open Font License (`fonts/`).

README.md on `master` links to these files through jsDelivr at a fixed commit, so push new pictures as a new commit and then change the commit in the links.

`wall.png` has the 133 names that `ciphey.list_decoders()` gives (`cap/decoders.json`, from the 6.0.0 package on PyPI). In `glowup.png` every square is one of the 376 texts of the end-to-end benchmark (docs/benchmark-e2e.md on `master`): 0.12.0 gets 79 right, 0.13.0 gets 311.
