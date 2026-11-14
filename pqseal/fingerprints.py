"""SHA-256 fingerprints for public keys and combined recipient identities."""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Mapping

from .errors import FormatError

KEY_ORDER = ("mlkem768", "mlkem1024", "x25519")
_FINGERPRINT_DOMAIN = b"pqseal-fingerprint-v1"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def key_fingerprint(data: bytes) -> str:
    return sha256_hex(data)


def combined_fingerprint(keys: Mapping[str, bytes]) -> str:
    digest = hashlib.sha256()
    digest.update(_FINGERPRINT_DOMAIN)
    for name in KEY_ORDER:
        try:
            data = keys[name]
        except KeyError as exc:
            raise FormatError(f"missing public key for combined fingerprint: {name}") from exc
        digest.update(struct.pack(">I", len(data)))
        digest.update(data)
    return digest.hexdigest()


def fingerprint_dict(keys: Mapping[str, bytes]) -> dict[str, str]:
    result = {name: key_fingerprint(keys[name]) for name in KEY_ORDER}
    result["combined"] = combined_fingerprint(keys)
    return result


def _decode_fingerprint(hex_digest: str) -> bytes:
    if isinstance(hex_digest, str):
        hex_digest = hex_digest.replace("-", "").replace(" ", "").strip()
    if not isinstance(hex_digest, str) or len(hex_digest) != 64:
        raise FormatError("fingerprint must be a SHA-256 hex digest")
    try:
        raw = bytes.fromhex(hex_digest)
    except ValueError as exc:
        raise FormatError("fingerprint is not hexadecimal") from exc
    if len(raw) != 32:
        raise FormatError("fingerprint must decode to 32 bytes")
    return raw


def _fingerprint_hex(hex_digest: str) -> str:
    return _decode_fingerprint(hex_digest).hex().upper()


def fingerprint_bytes(hex_digest: str) -> bytes:
    return _decode_fingerprint(hex_digest)


def format_fingerprint(hex_digest: str) -> str:
    upper = _fingerprint_hex(hex_digest)
    return "-".join(upper[i : i + 4] for i in range(0, 64, 4))


def short_fingerprint(hex_digest: str) -> str:
    upper = _fingerprint_hex(hex_digest)
    prefix = upper[:16]
    return "-".join(prefix[i : i + 4] for i in range(0, 16, 4))
