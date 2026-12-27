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
import zlib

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


def braille(text: str) -> str:
    return text.translate(str.maketrans("abcdefghijklmnopqrstuvwxyz ", "⠁⠃⠉⠙⠑⠋⠛⠓⠊⠚⠅⠇⠍⠝⠕⠏⠟⠗⠎⠞⠥⠧⠺⠭⠽⠵⠀"))


def base100(data: bytes) -> str:
    """An emoji for every byte: https://github.com/AdamNiederer/base100"""
    return "".join(chr(0x1F3F7 + b) for b in data)


def b64url(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


FLAG = "flag{c1ph3y_runs_1n_y0ur_br0ws3r}"


def chain(text: str) -> str:
    """Five different encodings: Braille, hex, zlib, Base100 and Base32.

    The length of the input decides how fast Ciphey gets through. Its search drops texts of 821
    to 5,000 bytes, except the input itself. This input is 872 characters, so what the ciphers
    make of it is dropped at once and 32 texts are enough; with one of 800 it ran out of time.
    An answer shorter than a twentieth of the input is dropped too, so it can't be much longer.
    """
    packed = zlib.compress(braille(text).encode().hex().encode(), 9)
    return base64.b32encode(base100(base64.b64encode(packed)).encode()).decode()


EXAMPLES = {
    "jwt": ".".join(b64url(part) for part in ('{"alg":"HS256"}', '{"user":"sam","role":"admin"}', "signature-goes-here")),
    # The example is an MD5 digest, not a use of MD5 for security
    "md5": hashlib.md5(b"password", usedforsecurity=False).hexdigest(),
    # The access key AWS uses in its own documentation, which opens nothing
    "aws": "AKIAIOSFODNN7EXAMPLE",
    # Made up, in the form of Google's API keys (AIza and 35 more). Secret scanners report the
    # one in Google's documentation: https://docs.cloud.google.com/docs/authentication/api-keys
    "gcp": "AIza" + "SyEXAMPLE-KEY-THAT-OPENS-NOTHING-00",
    "ctf-flag": b64(FLAG.encode().hex()),
    "morse": morse("Ciphey decodes Morse code as well"),
    "base64x3": b64(b64(b64("Ciphey peels back every layer of encoding"))),
    "base64x5": b64(b64(b64(b64(b64("Base64 is not encryption, not even five times over"))))),
    "chain": chain("not even emoji and braille could hide this sentence for long"),
}

if __name__ == "__main__":
    source = (pathlib.Path(__file__).parent.parent / "src/decode/examples.ts").read_text()
    # A value can be in two parts (see the Google Cloud key)
    value = r'"([^"]*)"(?: \+ "([^"]*)")?'
    entry = r'id: "([^"]+)",\s*label: "[^"]*",\s*input:\s*' + value
    found = {key: first + rest for key, first, rest in re.findall(entry, source)}
    bad = [k for k, v in EXAMPLES.items() if found.get(k) != v]
    print(json.dumps(EXAMPLES, indent=2, ensure_ascii=False))
    if bad:
        print("examples.ts differs for:", ", ".join(bad), file=sys.stderr)
        sys.exit(1)
    print("examples.ts matches", file=sys.stderr)
