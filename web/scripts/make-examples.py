#!/usr/bin/env python3
"""Makes the home page's examples without Ciphey, from Python's standard library, and checks
them against web/src/decode/examples.ts:

    python3 web/scripts/make-examples.py          # prints them; exit 1 if examples.ts differs
"""
import base64
import hashlib
import json
import pathlib
import re
import sys

MORSE = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.", "G": "--.", "H": "....",
    "I": "..", "J": ".---", "K": "-.-", "L": ".-..", "M": "--", "N": "-.", "O": "---", "P": ".--.",
    "Q": "--.-", "R": ".-.", "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
    "Y": "-.--", "Z": "--..",
}


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def morse(text: str) -> str:
    return " / ".join(" ".join(MORSE[c] for c in word) for word in text.upper().split())


def b64url(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


FLAG = "flag{c1ph3y_runs_1n_y0ur_br0ws3r}"

EXAMPLES = {
    "jwt": ".".join(b64url(part) for part in ('{"alg":"HS256"}', '{"user":"sam","role":"admin"}', "signature-goes-here")),
    # The example is an MD5 digest, not a use of MD5 for security
    "md5": hashlib.md5(b"password", usedforsecurity=False).hexdigest(),
    # The access key AWS uses in its own documentation, which opens nothing
    "aws": "AKIAIOSFODNN7EXAMPLE",
    "ctf-flag": b64(FLAG.encode().hex()),
    "morse": morse("Ciphey decodes Morse code as well"),
    "base64x3": b64(b64(b64("Ciphey peels back every layer of encoding"))),
}

if __name__ == "__main__":
    source = (pathlib.Path(__file__).parent.parent / "src/decode/examples.ts").read_text()
    found = dict(re.findall(r'id: "([^"]+)",\s*label: "[^"]*",\s*input:\s*"([^"]*)"', source))
    bad = [k for k, v in EXAMPLES.items() if found.get(k) != v]
    print(json.dumps(EXAMPLES, indent=2, ensure_ascii=False))
    if bad:
        print("examples.ts differs for:", ", ".join(bad), file=sys.stderr)
        sys.exit(1)
    print("examples.ts matches", file=sys.stderr)
