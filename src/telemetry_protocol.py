import hashlib
import hmac
import json
from pathlib import Path


DEVICES = ("sensor-A", "sensor-B")
FIELDS = ("device", "seq", "sent_at", "temp_c")


def canonical(message):
    fields = {name: message[name] for name in FIELDS}
    return json.dumps(
        fields, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def sign(message, key):
    return hmac.new(key, canonical(message), hashlib.sha256).hexdigest()


def read_key(path):
    key = bytes.fromhex(Path(path).read_text(encoding="ascii").strip())
    if len(key) != 32:
        raise ValueError(f"Expected a 32-byte key in {path}")
    return key
