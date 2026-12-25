"""CLONE=... make_forms.py N SEED OUT.json: held-out Gutenberg sentences of 40 to 80 letters behind ciphers.

ids are form.kind.n; kind is `bare` (lower case, no spaces) or `text` (as written). `>` reads in the
order of encryption.
"""
import json, os, random, sys

CLONE = os.environ["CLONE"]
n, seed, out = int(sys.argv[1]), sys.argv[2], sys.argv[3]
only = sys.argv[4].split(",") if len(sys.argv) > 4 else None
rows = [l.rstrip("\n").split("\t") for l in open(CLONE + "/benches/data/plaintext/gutenberg.tsv", encoding="utf-8")
        if l.strip() and not l.startswith("#")]
held = [t for cat, split, t in rows if split.startswith("held") and t.isascii()]
letters = lambda t: "".join(c.lower() for c in t if c.isalpha())
pool = [t for t in held if " " in t and 40 <= len(letters(t)) <= 80 and not any(c.isdigit() for c in t)]
print("pool", len(pool))
A = [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25]
KEYS = ["KEY", "LEMON", "CIPHER", "SECRET", "CRYPTO"]


def sub(t, f):
    return "".join(chr(f(ord(c) - 97) % 26 + 97) if c.islower() else chr(f(ord(c) - 65) % 26 + 65) if c.isupper() else c for c in t)


def periodic(t, key, f):
    o, i = [], 0
    for c in t:
        if c.isalpha():
            k = ord(key[i % len(key)]) - 65
            o.append(sub(c, lambda x: f(x, k))); i += 1
        else:
            o.append(c)
    return "".join(o)


def rail(t, k):
    rows = [[] for _ in range(k)]
    for i, c in enumerate(t):
        p = i % (2 * k - 2)
        rows[min(p, 2 * k - 2 - p)].append(c)
    return "".join("".join(x) for x in rows)


def affine(t, r):
    a = r.choice([x for x in A if x not in (1, 25)])
    b = r.randrange(26)
    return sub(t, lambda x: a * x + b)


def perm(t, r):
    p = list(range(26)); r.shuffle(p)
    return sub(t, lambda x: p[x])


atbash = lambda t, r: sub(t, lambda x: 25 - x)
caesar = lambda t, r, k=None: (lambda k: sub(t, lambda x: x + k))(k or r.randrange(1, 26))
rev = lambda t, r: t[::-1]
words = lambda t, r: " ".join(w[::-1] for w in t.split(" "))
rot47 = lambda t, r: "".join(chr((ord(c) - 33 + 47) % 94 + 33) if 33 <= ord(c) <= 126 else c for c in t)
rail3 = lambda t, r: rail(t, r.choice([2, 3, 4]))
vig = lambda t, r: periodic(t, r.choice(KEYS), lambda x, k: x + k)
beau = lambda t, r: periodic(t, r.choice(KEYS), lambda x, k: k - x)

FORMS = {
    "affine": [affine], "atbash>caesar": [atbash, caesar], "caesar": [caesar], "atbash": [atbash],
    "beaufort": [beau], "vigenere": [vig], "substitution": [perm],
    "reverse>affine": [rev, affine], "affine>reverse": [affine, rev],
    "atbash>caesar>reverse": [atbash, caesar, rev], "reverse>atbash>caesar": [rev, atbash, caesar],
    "caesar>reverse": [caesar, rev], "atbash>reverse": [atbash, rev], "rot47>reverse": [rot47, rev],
    "beaufort>reverse": [beau, rev], "vigenere>reverse": [vig, rev], "substitution>reverse": [perm, rev],
    "words>affine": [words, affine], "words>caesar": [words, caesar],
    "railfence>caesar": [rail3, caesar], "railfence>atbash": [rail3, atbash],
    "railfence>affine": [rail3, affine], "railfence>reverse": [rail3, rev],
}
cases = []
for name, steps in FORMS.items():
    if only and name not in only:
        continue
    for kind in ("bare", "text"):
        if kind == "bare" and name.startswith("words"):
            continue
        r = random.Random(f"{seed}:{name}:{kind}")
        for i, t in enumerate(r.sample(pool, min(n, len(pool)))):
            plain = letters(t) if kind == "bare" else t
            c = plain
            for s in steps:
                c = s(c, r)
            cases.append({"id": f"{name}.{kind}.{i}", "input": c, "expected": plain})
json.dump(cases, open(out, "w"))
print(len(cases))
