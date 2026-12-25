"""make_junk.py N OUT.json: texts without a plaintext, as the search meets them. N of each kind."""
import json, os, random, string, sys

CLONE = os.environ["CLONE"]
sys.argv = [sys.argv[0], sys.argv[1], sys.argv[2]]
n, out = int(sys.argv[1]), sys.argv[2]
r = random.Random(20261224)
rows = [l.rstrip("\n").split("\t") for l in open(CLONE + "/benches/data/plaintext/gutenberg.tsv", encoding="utf-8")
        if l.strip() and not l.startswith("#")]
sents = [t for cat, split, t in rows if split == "train" and t.isascii() and " " in t]
letters = lambda t: "".join(c.lower() for c in t if c.isalpha())
low, up = string.ascii_lowercase, string.ascii_uppercase


def pick(lo=20, hi=80):
    while True:
        t = r.choice(sents)
        if lo <= len(letters(t)) <= hi:
            return t


def shuffled(t):
    c = list(letters(t)); r.shuffle(c); return "".join(c)


def spaced_shuffled(t):
    c = list(shuffled(t)); return "".join(c.pop() if ch.isalpha() else ch for ch in t)


def sub(t, f):
    return "".join(chr(f(ord(c) - 97) % 26 + 97) if c.islower() else chr(f(ord(c) - 65) % 26 + 65) if c.isupper() else c for c in t)


def affine(t):
    a, b = r.choice([3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25]), r.randrange(26)
    return sub(t, lambda x: a * x + b)


def columns(t):
    t = letters(t); k = r.randrange(4, 10); order = list(range(k)); r.shuffle(order)
    return "".join(t[i::k] for i in order)


def longkey(t):
    # a key as long as the text: no periodic cracker can find it
    return "".join(chr((ord(c) - 97 + r.randrange(26)) % 26 + 97) if c.isalpha() else c for c in t.lower())


def perm(t):
    p = list(range(26)); r.shuffle(p); return sub(t, lambda x: p[x])


def pattern():
    w = "".join(r.choice(low) for _ in range(r.randrange(2, 9))); return (w * 40)[: r.randrange(20, 70)]


def few():
    s = r.sample(low, r.randrange(2, 7)); return "".join(r.choice(s) for _ in range(r.randrange(20, 80)))


def markov():
    t = letters(" ".join(r.sample(sents, 5))); i = r.randrange(len(t)); o = [t[i]]
    while len(o) < r.randrange(25, 80):
        nxt = [t[j + 1] for j in range(len(t) - 1) if t[j] == o[-1]] or [r.choice(t)]
        o.append(r.choice(nxt))
    return "".join(o)


KINDS = {
    "rand_low": lambda: "".join(r.choice(low) for _ in range(r.randrange(20, 80))),
    "rand_up": lambda: "".join(r.choice(up) for _ in range(r.randrange(20, 80))),
    "rand_words": lambda: " ".join("".join(r.choice(low) for _ in range(r.randrange(2, 9))) for _ in range(r.randrange(4, 12))),
    "shuffled": lambda: shuffled(pick()),
    "shuffled_spaced": lambda: spaced_shuffled(pick()),
    "affine_shuffled": lambda: affine(shuffled(pick())),
    "affine_columns": lambda: affine(columns(pick())),
    "columns": lambda: columns(pick()),
    "onetime": lambda: longkey(letters(pick())),
    "onetime_spaced": lambda: longkey(pick()),
    "perm_bare": lambda: perm(letters(pick(20, 45))),
    "perm_spaced": lambda: perm(pick(20, 45)),
    "pattern": pattern,
    "few_letters": few,
    "markov": markov,
    "affine_markov": lambda: affine(markov()),
    "base32": lambda: "".join(r.choice(up + "234567") for _ in range(r.randrange(24, 80))),
    "base62": lambda: "".join(r.choice(up + low + string.digits) for _ in range(r.randrange(24, 80))),
    "print": lambda: "".join(r.choice(string.printable[:94]) for _ in range(r.randrange(24, 80))),
}
cases = [{"id": f"{k}.{i}", "input": f(), "expected": None} for k, f in KINDS.items() for i in range(n)]
json.dump(cases, open(out, "w"))
print(len(cases))
