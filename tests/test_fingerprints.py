from __future__ import annotations

import hashlib

import pytest

from pqseal.errors import FormatError
from pqseal.fingerprints import (
    combined_fingerprint,
    format_fingerprint,
    key_fingerprint,
    short_fingerprint,
)


def test_format_fingerprint_groups() -> None:
    digest = "0123456789abcdef" * 4
    formatted = format_fingerprint(digest)
    assert formatted.startswith("0123-4567-89AB-CDEF")
    assert formatted.count("-") == 15
    assert formatted.replace("-", "") == digest.upper()


def test_short_fingerprint_is_four_groups() -> None:
    digest = "0123456789abcdef" * 4
    short = short_fingerprint(digest)
    assert short == "0123-4567-89AB-CDEF"
    assert short.count("-") == 3


def test_fingerprint_rejects_non_hex() -> None:
    with pytest.raises(FormatError):
        format_fingerprint("z" * 64)
    with pytest.raises(FormatError):
        short_fingerprint("z" * 64)
    with pytest.raises(FormatError):
        format_fingerprint("00" * 31)
    with pytest.raises(FormatError):
        format_fingerprint("00" * 31 + "  ")
    with pytest.raises(FormatError):
        short_fingerprint("00" * 31 + "  ")


def test_key_fingerprint_matches_sha256() -> None:
    assert key_fingerprint(b"abc") == hashlib.sha256(b"abc").hexdigest()


def test_combined_fingerprint_binds_lengths_and_order() -> None:
    base = {"mlkem768": b"a" * 3, "mlkem1024": b"b" * 4, "x25519": b"c" * 2}
    first = combined_fingerprint(base)
    assert first == combined_fingerprint(dict(base))
    assert first != combined_fingerprint({**base, "mlkem768": b"a" * 4})
    assert first != combined_fingerprint(
        {"mlkem768": b"b" * 4, "mlkem1024": b"a" * 3, "x25519": b"c" * 2}
    )
