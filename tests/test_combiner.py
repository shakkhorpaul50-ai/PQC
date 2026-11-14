from __future__ import annotations

import pytest

from pqseal.combiner import decapsulate, encapsulate
from pqseal.errors import DecryptionError, EncryptionError
from pqseal.fingerprints import combined_fingerprint
from pqseal.keys import KEM_CIPHERTEXT_LEN, Identity


def _roundtrip(public_keys: dict[str, bytes], identity: Identity, kem: str) -> bytes:
    session_id = b"S" * 16
    fingerprint = combined_fingerprint(public_keys)
    result = encapsulate(public_keys, session_id, kem, fingerprint)
    assert len(result.session_key) == 32
    assert len(result.ephemeral_public) == 32
    assert len(result.ciphertext) == KEM_CIPHERTEXT_LEN[kem]
    key = decapsulate(
        result.ciphertext,
        result.ephemeral_public,
        session_id,
        kem,
        identity.seeds[kem.replace("-", "").lower()],
        identity.x25519_secret,
        fingerprint,
    )
    assert key == result.session_key
    return result.session_key


def test_mlkem768_hybrid_agreement(public_keys: dict[str, bytes], identity: Identity) -> None:
    _roundtrip(public_keys, identity, "ML-KEM-768")


def test_mlkem1024_hybrid_agreement(public_keys: dict[str, bytes], identity: Identity) -> None:
    _roundtrip(public_keys, identity, "ML-KEM-1024")


def test_fingerprint_is_bound_into_session_key(
    public_keys: dict[str, bytes], identity: Identity
) -> None:
    session_id = b"T" * 16
    fingerprint = combined_fingerprint(public_keys)
    result = encapsulate(public_keys, session_id, "ML-KEM-768", fingerprint)
    other = "0" * 64
    key = decapsulate(
        result.ciphertext,
        result.ephemeral_public,
        session_id,
        "ML-KEM-768",
        identity.seeds["mlkem768"],
        identity.x25519_secret,
        other,
    )
    assert key != result.session_key


def test_tampered_ciphertext_does_not_recover_key(
    public_keys: dict[str, bytes], identity: Identity
) -> None:
    session_id = b"U" * 16
    fingerprint = combined_fingerprint(public_keys)
    result = encapsulate(public_keys, session_id, "ML-KEM-768", fingerprint)
    tampered = bytearray(result.ciphertext)
    tampered[-1] ^= 1
    try:
        key = decapsulate(
            bytes(tampered),
            result.ephemeral_public,
            session_id,
            "ML-KEM-768",
            identity.seeds["mlkem768"],
            identity.x25519_secret,
            fingerprint,
        )
    except DecryptionError:
        return
    assert key != result.session_key


def test_invalid_lengths_are_rejected(public_keys: dict[str, bytes], identity: Identity) -> None:
    fingerprint = combined_fingerprint(public_keys)
    with pytest.raises(DecryptionError):
        decapsulate(b"x", b"y", b"z", "ML-KEM-768", b"seed", b"sk", fingerprint)
    with pytest.raises(EncryptionError):
        encapsulate(public_keys, b"short", "ML-KEM-768", fingerprint)


def test_invalid_fingerprint_is_rejected(public_keys: dict[str, bytes], identity: Identity) -> None:
    with pytest.raises(EncryptionError):
        encapsulate(public_keys, b"V" * 16, "ML-KEM-768", "not-a-fingerprint")
    with pytest.raises(DecryptionError):
        decapsulate(
            b"c" * KEM_CIPHERTEXT_LEN["ML-KEM-768"],
            b"e" * 32,
            b"V" * 16,
            "ML-KEM-768",
            identity.seeds["mlkem768"],
            identity.x25519_secret,
            "not-a-fingerprint",
        )
