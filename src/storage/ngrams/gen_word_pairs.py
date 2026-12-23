#!/usr/bin/env python3
"""Regenerates english_word_pairs.txt, the common English words and what follows them.

    python3 src/storage/ngrams/gen_word_pairs.py

The Soundex cracker reads a text with it: `W300` can be 40 words, and the word before it says
which one is likely. The counts come from two sources with the same weight:

* the public-domain Project Gutenberg books that generate.py lists,
* the English sentences of Tatoeba (https://tatoeba.org, CC BY 2.0 FR), for modern words.

PHRASES are added to them. The file has the WORDS most frequent words, at most
WORDS_PER_CODE for each Soundex code, one per line and the most frequent first. After each word
come the words that follow it, the most frequent first, as far as they are among the PAIRS most
frequent pairs. The first line is for the start of a sentence, written as a full stop.

The file has no counts. The order is enough to estimate them (Zipf's law), and does as well as
the counts themselves.

Only the Python 3 standard library is needed. Downloads are kept in target/gutenberg.
"""

import bz2
import collections
import os
import re
import sys
import urllib.request

import generate

WORDS = 12_000
WORDS_PER_CODE = 10
PAIRS = 30_000
# Names of characters are frequent in one book. A word has to be in this many Tatoeba
# sentences as well.
MIN_TATOEBA_COUNT = 3

TATOEBA_URL = "https://downloads.tatoeba.org/exports/per_language/eng/eng_sentences.tsv.bz2"
# Tatoeba's sentences are about the same few people and places, one in four about Tom.
# Sentences with these aren't counted.
TATOEBA_NAMES = set(
    "algeria berber boston esperanto john kabyle layla mary mennad rima sami skura tatoeba tom "
    "yanni ziri".split()
)

# What people write to try out a cipher, which neither source has much of
PHRASES = [
    "hello world",
    "attack at dawn",
    "meet me at dawn",
    "meet me at midnight",
    "this is a secret message",
    "the secret message is",
    "the password is",
    "the flag is",
    "the key is",
    "the quick brown fox jumps over the lazy dog",
    "welcome to the ctf",
]
# How often each phrase counts, as a share of all words
PHRASE_WEIGHT = 1e-4

START = "."
SOUNDEX_DIGITS = {
    letter: digit
    for letters, digit in (
        ("bfpv", "1"),
        ("cgjkqsxz", "2"),
        ("dt", "3"),
        ("l", "4"),
        ("mn", "5"),
        ("r", "6"),
    )
    for letter in letters
}


def soundex(word):
    """The American Soundex code of a lower-case word."""
    code = word[0]
    last = SOUNDEX_DIGITS.get(word[0])
    for letter in word[1:]:
        digit = SOUNDEX_DIGITS.get(letter)
        if digit and digit != last:
            code += digit
        # Equal digits with an h or w between them count once
        if letter not in "hw'":
            last = digit
    return (code + "000")[:4]


def sentences(text):
    """The words of each sentence in `text`, in lower case."""
    text = text.replace("\u2019", "'").replace("\u201c", '"').replace("\u201d", '"')
    text = text.replace("_", "")
    text = re.sub(r"\b(Mr|Mrs|Dr|St)\.", r"\1", text)
    for sentence in re.split(r'[.!?;:"]|\n\n', text):
        words = [word.lower() for word in generate.WORD.findall(sentence)]
        if words:
            yield words


def tatoeba():
    """The English sentences of Tatoeba."""
    path = os.path.join(generate.CACHE_DIR, "eng_sentences.tsv.bz2")
    if not os.path.exists(path):
        print(f"downloading {TATOEBA_URL}", file=sys.stderr)
        request = urllib.request.Request(
            TATOEBA_URL, headers={"User-Agent": "ciphey ngram generator"}
        )
        with urllib.request.urlopen(request, timeout=300) as response:
            data = response.read()
        with open(path, "wb") as f:
            f.write(data)
    with bz2.open(path, "rt", encoding="utf-8") as f:
        # Number, language, sentence
        return [line.rstrip("\n").split("\t")[2] for line in f]


def count(all_sentences):
    """The share that each word and each pair of words has of all words."""
    words = collections.Counter()
    pairs = collections.Counter()
    for sentence in all_sentences:
        words.update(sentence)
        pairs.update(zip([START] + sentence, sentence))
    total = sum(words.values())
    return (
        {word: n / total for word, n in words.items()},
        {pair: n / total for pair, n in pairs.items()},
    )


def most_frequent(shares):
    """The keys of `shares`, the greatest first. Equal ones are in alphabetical order."""
    return sorted(shares, key=lambda key: (-shares[key], key))


def main():
    os.makedirs(generate.CACHE_DIR, exist_ok=True)
    books = (
        sentence
        for number, _ in generate.BOOKS
        for sentence in sentences(generate.strip_gutenberg(generate.fetch(number), number))
    )
    in_tatoeba = [sentence for text in tatoeba() for sentence in sentences(text)]
    tatoeba_words = collections.Counter(word for sentence in in_tatoeba for word in sentence)
    unbiased = (sentence for sentence in in_tatoeba if TATOEBA_NAMES.isdisjoint(sentence))

    words = collections.Counter()
    pairs = collections.Counter()
    for word_shares, pair_shares in (count(books), count(unbiased)):
        for word, share in word_shares.items():
            words[word] += share / 2
        for pair, share in pair_shares.items():
            pairs[pair] += share / 2
    for phrase in PHRASES:
        phrase = phrase.split()
        for word in phrase:
            words[word] += PHRASE_WEIGHT
        for pair in zip([START] + phrase, phrase):
            pairs[pair] += PHRASE_WEIGHT

    kept = []
    of_code = collections.Counter()
    for word in most_frequent(words):
        if tatoeba_words[word] < MIN_TATOEBA_COUNT or (len(word) == 1 and word not in "aio"):
            continue
        code = soundex(word)
        if of_code[code] < WORDS_PER_CODE and len(kept) < WORDS:
            of_code[code] += 1
            kept.append(word)

    known = {START, *kept}
    kept_pairs = [pair for pair in most_frequent(pairs) if known.issuperset(pair)][:PAIRS]
    followers = collections.defaultdict(list)
    for first, second in kept_pairs:
        followers[first].append(second)

    path = os.path.join(generate.HERE, "english_word_pairs.txt")
    with open(path, "w", newline="\n") as f:
        f.write(
            "# Frequent English words, each with the words that often follow it, written by\n"
            "# gen_word_pairs.py from Project Gutenberg books and Tatoeba sentences\n"
            "# (https://tatoeba.org, CC BY 2.0 FR).\n"
        )
        for word in [START] + kept:
            f.write(" ".join([word] + followers[word]) + "\n")
    print(
        f"{len(kept):,} words with {len(of_code):,} Soundex codes, {len(kept_pairs):,} pairs. "
        f"The last pair is {pairs[kept_pairs[-1]]:.2e} of all pairs (RAREST_PAIR in "
        "soundex_decoder.rs).",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
