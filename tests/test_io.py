from __future__ import annotations

from pathlib import Path

import pytest

from pqseal.errors import FormatError, KeyExistsError, KeyMaterialError
from pqseal.io import (
    atomic_write,
    ensure_absent,
    json_bytes,
    read_exact,
    sanitize_filename,
    strict_json_loads,
)


def test_strict_json_rejects_duplicate_keys() -> None:
    with pytest.raises(FormatError):
        strict_json_loads(b'{"a": 1, "a": 2}', source="duplicate.json")


def test_strict_json_rejects_non_utf8() -> None:
    with pytest.raises(FormatError):
        strict_json_loads(b"\xff", source="bad.json")


def test_strict_json_rejects_nonstandard_constants() -> None:
    with pytest.raises(FormatError):
        strict_json_loads(b'{"value": NaN}', source="nan.json")


def test_strict_json_rejects_deep_nesting() -> None:
    data = b'{"value":' * 3000 + b"1" + b"}" * 3000
    with pytest.raises(FormatError):
        strict_json_loads(data, source="deep.json")


def test_json_bytes_is_sorted_pretty_and_newline_terminated() -> None:
    data = json_bytes({"b": 1, "a": [2]})
    assert data == b'{\n  "a": [\n    2\n  ],\n  "b": 1\n}\n'


def test_sanitize_filename_rejects_paths() -> None:
    for name in ("../secret", "a/b", "a\\b", ".", "..", "", "bad\x00name"):
        with pytest.raises(FormatError):
            sanitize_filename(name)
    assert sanitize_filename("report.txt") == "report.txt"


def test_atomic_write_and_read_exact(tmp_path: Path) -> None:
    path = tmp_path / "data.bin"
    atomic_write(path, b"abc")
    assert read_exact(path, 3) == b"abc"
    with pytest.raises(KeyMaterialError):
        read_exact(path, 2)


def test_ensure_absent(tmp_path: Path) -> None:
    path = tmp_path / "exists"
    path.write_bytes(b"x")
    with pytest.raises(KeyExistsError):
        ensure_absent(path, False, what="output")
    ensure_absent(path, True, what="output")
