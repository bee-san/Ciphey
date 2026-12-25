"""Inputs for measuring a rule of Ciphey's search, written to none.json and pairs.json in the cwd.

  CLONE=/path/to/Ciphey ciphey_search_inputs.py

none.json: 390 inputs without a plaintext (corpus v1's generator, other seeds). pairs.json: 256
held-out sentences and phrases behind two ciphers. Run them with ciphey_search_ab.py.
"""
import base64, json, os, random, sys
CLONE = os.environ["CLONE"]
sys.path.insert(0, CLONE + "/benches/e2e")
import corpus

# 1. no plaintext: corpus v1's generator with other seeds
pools = corpus.load_plaintexts()
none = []
for seed in range(1, 11):
    corpus.rng_for = lambda name, seed=seed: random.Random(f"heldout{seed}:{name}")
    for c in corpus.no_answer_cases(pools):
        none.append({"id": f"{c.id}.s{seed}", "input": c.input, "expected": None})
json.dump(none, open("none.json", "w"))

# 2. two ciphers on held-out sentences and phrases
rows = [l.rstrip("\n").split("\t") for l in open(CLONE + "/benches/data/plaintext/gutenberg.tsv", encoding="utf-8")
        if l.strip() and not l.startswith("#")]
held = [t for cat, split, t in rows if split.startswith("held") and t.isascii()]
r = random.Random(7)
short = [t for t in held if 3 <= len(t.split()) <= 4 and len(t) >= 12]
long = [t for t in held if 6 <= len(t.split()) <= 14]
print(len(rows), len(held), len(short), len(long), sorted({x[1] for x in rows}), sorted({x[0] for x in rows}))


def caesar(t, k):
    return "".join(chr((ord(c) - 65 + k) % 26 + 65) if c.isupper() else chr((ord(c) - 97 + k) % 26 + 97) if c.islower() else c for c in t)


def atbash(t):
    return "".join(chr(155 - ord(c)) if c.isupper() else chr(219 - ord(c)) if c.islower() else c for c in t)


def rot47(t):
    return "".join(chr((ord(c) - 33 + 47) % 94 + 33) if 33 <= ord(c) <= 126 else c for c in t)


def vig(t, key):
    out, i = [], 0
    for c in t:
        if c.isalpha():
            out.append(caesar(c, ord(key[i % len(key)]) - 65)); i += 1
        else:
            out.append(c)
    return "".join(out)


def rail(t, n=3):
    rows = [[] for _ in range(n)]
    for i, c in enumerate(t):
        p = i % (2 * n - 2)
        rows[min(p, 2 * n - 2 - p)].append(c)
    return "".join("".join(x) for x in rows)


rev = lambda t: t[::-1]
words = lambda t: " ".join(w[::-1] for w in t.split(" "))
b64 = lambda t: base64.b64encode(t.encode()).decode()
hx = lambda t: t.encode().hex()
PAIRS = {
    "rot13+reverse": lambda t: rev(caesar(t, 13)),
    "caesar3+reverse": lambda t: rev(caesar(t, 3)),
    "rot13+words": lambda t: words(caesar(t, 13)),
    "atbash+reverse": lambda t: rev(atbash(t)),
    "atbash+words": lambda t: words(atbash(t)),
    "rot47+reverse": lambda t: rev(rot47(t)),
    "rail3+reverse": lambda t: rev(rail(t)),
    "rot13+rail3": lambda t: rail(caesar(t, 13)),
    "rot13+b64+reverse": lambda t: rev(b64(caesar(t, 13))),
    "reverse+b64+rot13": lambda t: caesar(b64(rev(t)), 13),
    "rot13+b64+rot13": lambda t: caesar(b64(caesar(t, 13)), 13),
    "atbash+hex+reverse": lambda t: rev(hx(atbash(t))),
    "rot13+reverse+b64": lambda t: b64(rev(caesar(t, 13))),
    "vigenere+reverse": lambda t: rev(vig(t, "LEMON")),
    "vigenere+b64+reverse": lambda t: rev(b64(vig(t, "LEMON"))),
    "rot47+b64+rot47": lambda t: rot47(b64(rot47(t))),
}
out = []
for name, f in PAIRS.items():
    for kind, pool, n in (("long", long, 10), ("short", short, 6)):
        rr = random.Random(f"{name}{kind}")
        for i, t in enumerate(rr.sample(pool, n)):
            out.append({"id": f"{name}.{kind}.{i}", "input": f(t), "expected": t})
json.dump(out, open("pairs.json", "w"))
print(len(none), len(out))
