"""One JSON encoding for everything that is hashed or signed."""

import hashlib
import hmac
import json


def dumps(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def keyed_hash(key: bytes, value) -> str:
    """A keyed hash, so a redacted argument cannot be guessed from the stored hash."""
    return hmac.new(key, dumps(value).encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()
