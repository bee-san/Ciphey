#!/usr/bin/env python3
"""Regenerates other_trigrams.bin, the letter statistics of languages other than English.

    python3 src/storage/ngrams/gen_other_trigrams.py

It is counted from the public-domain books in BOOKS (Project Gutenberg plain text), which are
downloaded once into target/gutenberg, as generate.py does. The file has 26^3 bytes for each
language, in the order of BOOKS (and of WORDS in languages.rs): one per letter trigram AAA..ZZZ
(index = (a*26 + b)*26 + c). Byte q stores log10 P(trigram) = -q / 25, rounded.

Accents are dropped (`é` counts as E, `ñ` as N, `ß` as SS, `œ` as OE), because text is usually
written without them before it is encrypted, and so is everything that isn't a letter. The table
holds counts only, no text from the books.

At most BOOK_LETTERS letters of a book are counted, so no long one decides alone. Authors who
wrote after 1820 are used, one book of each, except for Catalan, of which there are few books.
Books of five authors per language were left out, to measure the crackers on.

Only the Python 3 standard library is needed.
"""

import collections
import math
import os
import sys
import unicodedata

from generate import CACHE_DIR, HERE, QUADGRAM_SCALE, fetch, find_marker

# Project Gutenberg ebook numbers
BOOKS = {
    "Catalan": [
        76390, 75409, 76026, 78392, 78279, 77486, 77581, 79083, 30890, 20658, 72925, 75037,
        72794, 74468, 74729, 75328, 75635, 76248, 77233, 35817, 78990, 22296, 34249, 74977,
        73502, 18198, 74410, 72977, 78123, 73457, 77352, 77135, 73278, 77898, 78837, 78712,
        78453, 77439, 24729, 74097, 73161, 14768, 15346, 15347, 27142, 76831, 17410, 18737,
        36231, 17046, 22045, 27536, 73961, 75136, 52409, 77061, 17219, 77084, 79725, 23021,
        25443, 52673, 20253, 75701, 72856, 75945, 73676, 73777, 74795, 75809, 76140, 14816,
        26502, 29944, 75308, 74159,
    ],
    "Spanish": [
        27121, 18005, 16372, 29703, 60376, 73486, 53552, 49660, 47768, 54064, 43950, 60748,
        23239, 53436, 74029, 57225, 62627, 62359, 18166, 36318, 26508, 69058, 59879, 49359,
        73044, 64668, 34565, 54522, 58713, 10825, 59629, 53405, 67354, 38124, 73105, 43400,
        27167, 49013,
    ],
    "French": [
        43441, 36352, 20398, 68821, 70801, 26353, 17691, 74131, 75581, 54089, 17632, 60204,
        79747, 72145, 69982, 74823, 24045, 62581, 60589, 17271, 74499, 39328, 22253, 63137,
        15324, 70989, 74945, 68528, 61075, 50926, 54456, 57262, 73210, 78207, 44356, 71208,
        32297,
    ],
    "Italian": [
        51706, 76199, 57951, 43172, 49231, 48070, 60382, 76695, 43115, 48542, 62038, 26866,
        37054, 46351, 48398, 70932, 77906, 25175, 79683, 60657, 47046, 40917, 22507, 25312,
        75660, 41948, 43175, 71198, 37986, 73587, 77492, 29874, 56943, 24072, 61548, 48609,
        20639, 62987, 76369,
    ],
    "Portuguese": [
        33067, 68121, 31905, 11299, 28928, 20582, 27255, 34963, 30921, 41389, 33057, 71031,
        21290, 63145, 35073, 24824, 27599, 30543, 24919, 30413, 63317, 68541, 23851, 31576,
        68751, 33159, 63488, 29979, 19974, 31657, 30161, 62352, 27545, 34039, 22622,
    ],
    "German": [
        49582, 28279, 73205, 38158, 47054, 71616, 12636, 46713, 77073, 63800, 62825, 53359,
        47713, 51558, 46203, 34374, 31461, 48476, 63744, 75670, 50770, 63410, 37763, 70560,
        33090, 45569, 48853, 44868, 56110, 69066, 63984, 35263, 55301, 72230, 15891, 76515,
        24172, 69133, 34696,
    ],
    "Dutch": [
        19054, 78971, 18235, 30933, 71689, 59119, 62067, 44084, 54227, 41287, 13591, 76913,
        54785, 27486, 17549, 11739, 65164, 27883, 49879, 41240, 45767, 29371, 53926, 17337,
        15974, 28581, 35219, 64987, 24386, 57772, 25258, 28868, 13901, 27994, 76159, 19585,
        29075, 55521,
    ],
}

BOOK_LETTERS = 600_000
UNSEEN_COUNT = 0.05
LIGATURES = str.maketrans({"ß": "ss", "œ": "oe", "Œ": "OE", "æ": "ae", "Æ": "AE", "ĳ": "ij"})


def letters_of(text):
    """The letters of `text` as A to Z, everything else removed."""
    text = unicodedata.normalize("NFD", text.translate(LIGATURES)).upper()
    return "".join(c for c in text if "A" <= c <= "Z")


def body_of(number):
    """The book without Project Gutenberg's header and licence footer."""
    text = fetch(number)
    start, end = find_marker(text, "START"), find_marker(text, "END")
    if start < 0 or end < start:
        sys.exit(f"pg{number}.txt: could not find the Project Gutenberg start/end markers")
    return text[text.index("\n", start) + 1:end]


def table_of(books):
    """The table of a language."""
    counts = collections.Counter()
    for number in books:
        letters = letters_of(body_of(number))[:BOOK_LETTERS]
        counts.update(map("".join, zip(letters, letters[1:], letters[2:])))
        print(f"{number:>6}: {len(letters):,} letters", file=sys.stderr)
    total = sum(counts.values())
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    table = bytearray()
    for trigram in (a + b + c for a in alphabet for b in alphabet for c in alphabet):
        log_p = math.log10((counts[trigram] or UNSEEN_COUNT) / total)
        table.append(min(255, round(-log_p * QUADGRAM_SCALE)))
    return table


def main():
    os.makedirs(CACHE_DIR, exist_ok=True)
    tables = bytearray()
    for language, books in BOOKS.items():
        print(language, file=sys.stderr)
        tables += table_of(books)
    with open(os.path.join(HERE, "other_trigrams.bin"), "wb") as f:
        f.write(tables)


if __name__ == "__main__":
    main()
