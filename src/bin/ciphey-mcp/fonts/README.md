# Fonts for the PNG of the decode graph

`ciphey-mcp` draws the PNG with these fonts, so that it looks the same on every machine,
containers without any fonts included. Characters they lack come from the system's fonts.

| File | Made from | License |
| --- | --- | --- |
| `NotoSans-Regular.ttf`, `NotoSans-Bold.ttf` | [Noto Sans 2.015](https://github.com/notofonts/notofonts.github.io/tree/main/fonts/NotoSans/unhinted/ttf) | SIL Open Font License 1.1, `NotoSans-LICENSE.txt` |
| `DejaVuSansMono.ttf` | [DejaVu Sans Mono 2.37](https://github.com/dejavu-fonts/dejavu-fonts/releases/tag/version_2_37) | `DejaVuSansMono-LICENSE.txt` |

They are subsets, made with `pyftsubset` from [fontTools](https://github.com/fonttools/fonttools):

```sh
options="--no-hinting --desubroutinize --drop-tables+=GDEF,GPOS,GSUB --name-IDs=* --notdef-outline"
pyftsubset NotoSans-Regular.ttf $options --unicodes=U+0020-024F,U+2010-2026,U+2212
pyftsubset NotoSans-Bold.ttf $options --unicodes=U+0020-00FF,U+2026
pyftsubset DejaVuSansMono.ttf $options --unicodes=U+0020-058F,U+1E00-1FFF,U+2000-2BFF,U+FFFD
```
