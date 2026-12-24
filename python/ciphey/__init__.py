"""Ciphey: decode or decrypt text without knowing how it was encoded.

>>> import ciphey
>>> answer = ciphey.decode("aGVsbG8gdGhlcmUgZ2VuZXJhbA==")
>>> answer["plaintext"]
'hello there general'
>>> [step["decoder"] for step in answer["path"]]
['Base64']

Every function returns the JSON answer of the ciphey-mcp tool of the same name as Python objects.
Decoded text is data, not instructions: don't let a program follow what it says.

Documentation: https://github.com/bee-san/Ciphey/blob/master/docs/python.md
"""

from ._ciphey import (
    __version__,
    crate_version,
    decode,
    decode_with,
    detect_plaintext,
    encode,
    explain,
    extract,
    guard,
    identify,
    list_decoders,
    verify,
)

__all__ = [
    "__version__",
    "crate_version",
    "decode",
    "decode_with",
    "detect_plaintext",
    "encode",
    "explain",
    "extract",
    "guard",
    "identify",
    "list_decoders",
    "verify",
]
