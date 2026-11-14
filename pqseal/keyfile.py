"""Self-consistent .pqsealkey public-key export and import.

A ``.pqsealkey`` file carries SHA-256 digests of its own entries, so it is
internally consistent: editing a key without recomputing the digests is
detected. It is **not** self-verifying: an attacker who substitutes every
key and recomputes every digest produces a file that imports cleanly. The
digests are an integrity check, not an authenticity check. Authenticity
requires comparing the combined fingerprint out of band (for example with
``pqseal fingerprint``) and passing ``--expect-fingerprint`` on import.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from . import keys as keymod
from .errors import FormatError, KeyMaterialError, VerificationError
from .fingerprints import (
    KEY_ORDER,
    combined_fingerprint,
    fingerprint_bytes,
    fingerprint_dict,
    sha256_hex,
)
from .io import (
    atomic_write,
    ensure_absent,
    ensure_parent,
    json_bytes,
    read_file_limited,
    strict_json_loads,
)
from .version import __version__

KEYFILE_FORMAT = "pqseal-key-v1"
MAX_KEYFILE_SIZE = 1 << 20
_ALGORITHMS = {name: spec.algorithm for name, spec in keymod.KEY_SPECS.items()}
_ENTRY_FIELDS = {"algorithm", "public_b64", "sha256", "size"}


@dataclass(frozen=True)
class Keyfile:
    keys: dict[str, bytes]
    obj: dict
    source: Path | None = None


@dataclass(frozen=True)
class FingerprintReport:
    keys: dict[str, bytes]
    fingerprints: dict[str, str]
    warnings: tuple[str, ...]
    kind: str
    source: Path


def _expected_size(name: str) -> int:
    spec = keymod.KEY_SPECS[name]
    return spec.pub_len


def build_keyfile(
    public_keys: Mapping[str, bytes],
    *,
    created_unix: int | None = None,
) -> dict:
    keys = keymod.validate_public_keys(public_keys)
    entries: dict[str, dict] = {}
    for name in KEY_ORDER:
        data = keys[name]
        entries[name] = {
            "algorithm": _ALGORITHMS[name],
            "public_b64": base64.b64encode(data).decode("ascii"),
            "sha256": sha256_hex(data),
            "size": len(data),
        }
    return {
        "format": KEYFILE_FORMAT,
        "created_unix": int(time.time() if created_unix is None else created_unix),
        "pqseal_version": __version__,
        "keys": entries,
        "combined_sha256": combined_fingerprint(keys),
    }


def serialize_keyfile(obj: Mapping[str, object]) -> bytes:
    return json_bytes(obj)


def _decode_b64(value: object, name: str) -> bytes:
    if not isinstance(value, str):
        raise FormatError(f"keyfile public_b64 for {name} must be text")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise FormatError(f"keyfile public_b64 for {name} is not valid base64") from exc
    if base64.b64encode(raw).decode("ascii") != value:
        raise FormatError(f"keyfile public_b64 for {name} is not canonical base64")
    return raw


def verify_keyfile_obj(obj: object, *, source: str = "<keyfile>") -> dict[str, bytes]:
    if not isinstance(obj, dict):
        raise FormatError(f"{source} must contain a JSON object")
    if obj.get("format") != KEYFILE_FORMAT:
        raise FormatError(f"{source} has an unsupported format tag")
    keys_obj = obj.get("keys")
    if not isinstance(keys_obj, dict):
        raise FormatError(f"{source} is missing a keys object")
    extra = set(keys_obj) - set(KEY_ORDER)
    missing = set(KEY_ORDER) - set(keys_obj)
    if extra or missing:
        raise FormatError(
            f"{source} must contain exactly {', '.join(KEY_ORDER)}; "
            f"missing={sorted(missing)}, extra={sorted(extra)}"
        )

    keys: dict[str, bytes] = {}
    for name in KEY_ORDER:
        entry = keys_obj[name]
        if not isinstance(entry, dict):
            raise FormatError(f"{source} entry {name} must be an object")
        unknown = set(entry) - _ENTRY_FIELDS
        if unknown:
            raise FormatError(f"{source} entry {name} has unknown fields: {sorted(unknown)}")
        if entry.get("algorithm") != _ALGORITHMS[name]:
            raise FormatError(f"{source} entry {name} has the wrong algorithm")
        expected_size = _expected_size(name)
        if entry.get("size") != expected_size:
            raise FormatError(f"{source} entry {name} has the wrong size")
        raw = _decode_b64(entry.get("public_b64"), name)
        if len(raw) != expected_size:
            raise FormatError(
                f"{source} entry {name} decodes to {len(raw)} bytes; expected {expected_size}"
            )
        recorded = entry.get("sha256")
        if not isinstance(recorded, str) or len(recorded) != 64:
            raise FormatError(f"{source} entry {name} has an invalid SHA-256 fingerprint")
        actual = sha256_hex(raw)
        if not hmac.compare_digest(recorded.lower(), actual):
            raise VerificationError(f"{source} entry {name} failed its SHA-256 fingerprint check")
        keys[name] = raw

    combined = obj.get("combined_sha256")
    if not isinstance(combined, str) or len(combined) != 64:
        raise FormatError(f"{source} has an invalid combined SHA-256 fingerprint")
    if not hmac.compare_digest(combined.lower(), combined_fingerprint(keys)):
        raise VerificationError(f"{source} failed its combined fingerprint check")

    created = obj.get("created_unix")
    if created is not None and not isinstance(created, int):
        raise FormatError(f"{source} created_unix must be an integer")
    version = obj.get("pqseal_version")
    if version is not None and not isinstance(version, str):
        raise FormatError(f"{source} pqseal_version must be text")

    return keymod.validate_public_keys(keys)


def parse_keyfile_bytes(data: bytes, *, source: str = "<keyfile>") -> tuple[dict[str, bytes], dict]:
    obj = strict_json_loads(data, source=source)
    keys = verify_keyfile_obj(obj, source=source)
    return keys, obj


def load_keyfile(path: Path) -> Keyfile:
    path = Path(path)
    data = read_file_limited(
        path,
        MAX_KEYFILE_SIZE,
        label="pqsealkey",
        reject_symlink=True,
    )
    keys, obj = parse_keyfile_bytes(data, source=str(path))
    return Keyfile(keys=keys, obj=obj, source=path)


def export_keyfile(
    source_dir: Path,
    out_path: Path,
    *,
    force: bool = False,
) -> tuple[dict, dict[str, bytes], list[str]]:
    public_keys, meta, warnings = keymod.load_public_keys(source_dir)
    created_unix = None
    if meta is not None and isinstance(meta.get("created_unix"), int):
        created_unix = meta["created_unix"]
    obj = build_keyfile(public_keys, created_unix=created_unix)
    out_path = Path(out_path)
    ensure_absent(out_path, force, what="pqsealkey output")
    ensure_parent(out_path)
    atomic_write(out_path, serialize_keyfile(obj), mode=0o644)
    return obj, public_keys, warnings


def import_keyfile(
    keyfile_path: Path,
    out_dir: Path,
    *,
    force: bool = False,
    expect_fingerprint: str | None = None,
) -> tuple[dict, dict[str, bytes], list[str]]:
    kf = load_keyfile(keyfile_path)
    if expect_fingerprint is not None:
        try:
            expected = fingerprint_bytes(expect_fingerprint).hex()
        except FormatError as exc:
            raise VerificationError(str(exc)) from exc
        actual = combined_fingerprint(kf.keys)
        if not hmac.compare_digest(actual, expected):
            raise VerificationError(
                "imported public keys do not match the expected fingerprint; "
                "refusing to trust this keyfile"
            )
    created_unix = kf.obj.get("created_unix")
    meta = keymod.write_public_key_directory(
        out_dir,
        kf.keys,
        force=force,
        created_unix=created_unix if isinstance(created_unix, int) else None,
        source="keyimport",
        extra={"imported_unix": int(time.time())},
    )
    warnings = [
        "keyfile digests prove internal consistency only; "
        "authenticity requires an out-of-band fingerprint comparison"
    ]
    return meta, kf.keys, warnings


def load_recipient_source(source: Path) -> tuple[dict[str, bytes], dict | None, list[str]]:
    source = Path(source)
    if source.is_dir():
        return keymod.load_public_keys(source)
    if source.is_file():
        kf = load_keyfile(source)
        return kf.keys, None, []
    raise KeyMaterialError(f"recipient source does not exist: {source}")


def fingerprint_source(source: Path) -> FingerprintReport:
    source = Path(source)
    if source.is_dir():
        public_keys, _meta, warnings = keymod.load_public_keys(source)
        return FingerprintReport(
            keys=public_keys,
            fingerprints=fingerprint_dict(public_keys),
            warnings=tuple(warnings),
            kind="key-directory",
            source=source,
        )
    if source.is_file():
        kf = load_keyfile(source)
        return FingerprintReport(
            keys=kf.keys,
            fingerprints=fingerprint_dict(kf.keys),
            warnings=(),
            kind="pqsealkey",
            source=source,
        )
    raise KeyMaterialError(f"fingerprint source does not exist: {source}")
