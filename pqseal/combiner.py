"""Hybrid ML-KEM + X25519 session-key combiner."""

from __future__ import annotations

import struct
from collections.abc import Mapping
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import DecryptionError, EncryptionError, FormatError, KeyMaterialError
from .fingerprints import fingerprint_bytes
from .keys import (
    KEM_CIPHERTEXT_LEN,
    kem_private_from_seed,
    kem_public_from_bytes,
    normalize_kem,
    validate_public_keys,
)

SESSION_ID_LEN = 16
SHARED_SECRET_LEN = 32
X25519_LEN = 32
_HKDF_INFO_PREFIX = b"pqseal-v1 hybrid"


@dataclass(frozen=True)
class EncapsulationResult:
    ciphertext: bytes
    ephemeral_public: bytes
    session_key: bytes


def _derive_session_key(
    mlkem_secret: bytes,
    x25519_secret: bytes,
    session_id: bytes,
    kem: str,
    recipient_fp: str,
    mlkem_ciphertext: bytes,
    ephemeral_public: bytes,
) -> bytes:
    if len(mlkem_secret) != SHARED_SECRET_LEN or len(x25519_secret) != SHARED_SECRET_LEN:
        raise KeyMaterialError("both shared secrets must be 32 bytes")
    if len(session_id) != SESSION_ID_LEN:
        raise KeyMaterialError("session id must be 16 bytes")
    if x25519_secret == b"\x00" * X25519_LEN:
        raise KeyMaterialError("X25519 produced an all-zero shared secret")
    if len(ephemeral_public) != X25519_LEN:
        raise KeyMaterialError("ephemeral X25519 public key must be 32 bytes")
    canonical = normalize_kem(kem)
    if len(mlkem_ciphertext) != KEM_CIPHERTEXT_LEN[canonical]:
        raise KeyMaterialError(f"{canonical} ciphertext has an unexpected length")
    info = (
        _HKDF_INFO_PREFIX
        + b"\x00"
        + canonical.encode("ascii")
        + b"\x00"
        + fingerprint_bytes(recipient_fp)
        + struct.pack(">I", len(mlkem_ciphertext))
        + mlkem_ciphertext
        + ephemeral_public
    )
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=session_id,
        info=info,
    ).derive(mlkem_secret + x25519_secret)


def encapsulate(
    public_keys: Mapping[str, bytes],
    session_id: bytes,
    kem: str,
    recipient_fp: str,
) -> EncapsulationResult:
    canonical = normalize_kem(kem)
    keys = validate_public_keys(public_keys)
    if len(session_id) != SESSION_ID_LEN:
        raise EncryptionError("session id must be 16 bytes")
    try:
        fingerprint_bytes(recipient_fp)
    except FormatError as exc:
        raise EncryptionError(str(exc)) from exc

    try:
        mlkem_public = kem_public_from_bytes(canonical, keys[canonical.replace("-", "").lower()])
        mlkem_secret, ciphertext = mlkem_public.encapsulate()
    except KeyMaterialError:
        raise
    except Exception as exc:
        raise EncryptionError(f"{canonical} encapsulation failed") from exc

    expected_ct = KEM_CIPHERTEXT_LEN[canonical]
    if len(ciphertext) != expected_ct:
        raise EncryptionError(f"{canonical} produced an unexpected ciphertext length")

    try:
        x25519_public = X25519PublicKey.from_public_bytes(keys["x25519"])
        ephemeral = X25519PrivateKey.generate()
        ephemeral_public = ephemeral.public_key().public_bytes_raw()
        x25519_secret = ephemeral.exchange(x25519_public)
    except Exception as exc:
        raise EncryptionError("X25519 encapsulation failed") from exc

    try:
        session_key = _derive_session_key(
            mlkem_secret,
            x25519_secret,
            session_id,
            canonical,
            recipient_fp,
            ciphertext,
            ephemeral_public,
        )
    except (KeyMaterialError, FormatError) as exc:
        raise EncryptionError(str(exc)) from exc

    return EncapsulationResult(ciphertext, ephemeral_public, session_key)


def decapsulate(
    ciphertext: bytes,
    ephemeral_public: bytes,
    session_id: bytes,
    kem: str,
    mlkem_seed: bytes,
    x25519_secret: bytes,
    recipient_fp: str,
) -> bytes:
    canonical = normalize_kem(kem)
    if len(ciphertext) != KEM_CIPHERTEXT_LEN[canonical]:
        raise DecryptionError(f"invalid {canonical} ciphertext length")
    if len(ephemeral_public) != X25519_LEN:
        raise DecryptionError("invalid X25519 ephemeral public key length")
    if len(session_id) != SESSION_ID_LEN:
        raise DecryptionError("invalid session id length")
    if len(mlkem_seed) != 64:
        raise DecryptionError("invalid ML-KEM seed length")
    if len(x25519_secret) != X25519_LEN:
        raise DecryptionError("invalid X25519 private key length")
    try:
        fingerprint_bytes(recipient_fp)
    except FormatError as exc:
        raise DecryptionError(str(exc)) from exc

    try:
        mlkem_private = kem_private_from_seed(canonical, mlkem_seed)
        mlkem_secret = mlkem_private.decapsulate(ciphertext)
    except KeyMaterialError:
        raise
    except Exception as exc:
        raise DecryptionError(f"{canonical} decapsulation failed") from exc

    try:
        x_private = X25519PrivateKey.from_private_bytes(x25519_secret)
        x_public = X25519PublicKey.from_public_bytes(ephemeral_public)
        x25519_secret_value = x_private.exchange(x_public)
    except Exception as exc:
        raise DecryptionError("X25519 decapsulation failed") from exc

    try:
        return _derive_session_key(
            mlkem_secret,
            x25519_secret_value,
            session_id,
            canonical,
            recipient_fp,
            ciphertext,
            ephemeral_public,
        )
    except (KeyMaterialError, FormatError) as exc:
        raise DecryptionError(str(exc)) from exc
