from __future__ import annotations

import json
from pathlib import Path

import pytest

from pqseal.errors import FormatError, KeyExistsError, VerificationError
from pqseal.fingerprints import combined_fingerprint
from pqseal.keyfile import (
    build_keyfile,
    export_keyfile,
    fingerprint_source,
    import_keyfile,
    load_keyfile,
    load_recipient_source,
    parse_keyfile_bytes,
)
from pqseal.keys import generate_key_directory, load_public_keys


def _export(key_dir: Path, tmp_path: Path) -> tuple[Path, dict]:
    out = tmp_path / "alice.pqsealkey"
    obj, _keys, _warnings = export_keyfile(key_dir, out)
    return out, obj


def test_export_import_roundtrip(key_dir: Path, tmp_path: Path) -> None:
    path, obj = _export(key_dir, tmp_path)
    original, _meta, _warnings = load_public_keys(key_dir)
    parsed_keys, parsed_obj = parse_keyfile_bytes(path.read_bytes(), source=str(path))
    assert parsed_keys == original
    assert parsed_obj["format"] == "pqseal-key-v1"
    assert set(parsed_obj["keys"]) == {"mlkem768", "mlkem1024", "x25519"}

    destination = tmp_path / "bob"
    meta, imported_keys, warnings = import_keyfile(path, destination)
    assert any("out-of-band" in warning for warning in warnings)
    assert imported_keys == original
    assert meta["public_only"] is True
    loaded, _meta, _warnings = load_public_keys(destination)
    assert loaded == original
    assert obj["combined_sha256"] == parsed_obj["combined_sha256"]


def test_keyfile_contains_no_private_material(key_dir: Path, tmp_path: Path) -> None:
    path, _obj = _export(key_dir, tmp_path)
    obj = json.loads(path.read_text(encoding="utf-8"))
    for name in ("mlkem768", "mlkem1024", "x25519"):
        assert "public_b64" in obj["keys"][name]
        assert "sha256" in obj["keys"][name]
        assert "size" in obj["keys"][name]
        assert "algorithm" in obj["keys"][name]


def test_tampered_public_key_is_rejected(key_dir: Path, tmp_path: Path) -> None:
    path, _obj = _export(key_dir, tmp_path)
    obj = json.loads(path.read_text(encoding="utf-8"))
    current = obj["keys"]["mlkem768"]["public_b64"]
    obj["keys"]["mlkem768"]["public_b64"] = ("A" if current[0] != "A" else "B") + current[1:]
    path.write_text(json.dumps(obj), encoding="utf-8")
    with pytest.raises(VerificationError):
        load_keyfile(path)


def test_substituted_keyfile_with_recomputed_digests_imports(key_dir: Path, tmp_path: Path) -> None:
    """Documented limitation: the unsigned keyfile is only self-consistent.

    Replacing every key and recomputing every digest produces a file that
    imports cleanly. Only an out-of-band fingerprint comparison detects the
    substitution, which is what ``expect_fingerprint`` enforces.
    """
    path, _obj = _export(key_dir, tmp_path)
    original_keys, _meta, _warnings = load_public_keys(key_dir)
    other_dir = tmp_path / "mallory"
    generate_key_directory(other_dir)
    mallory_keys, _meta, _warnings = load_public_keys(other_dir)
    path.write_text(json.dumps(build_keyfile(mallory_keys)), encoding="utf-8")

    _meta, imported, _warnings = import_keyfile(path, tmp_path / "imported")
    assert imported == mallory_keys

    with pytest.raises(VerificationError):
        import_keyfile(
            path,
            tmp_path / "pinned",
            expect_fingerprint=combined_fingerprint(original_keys),
        )


def test_tampered_key_fingerprint_is_rejected(key_dir: Path, tmp_path: Path) -> None:
    path, _obj = _export(key_dir, tmp_path)
    obj = json.loads(path.read_text(encoding="utf-8"))
    obj["keys"]["x25519"]["sha256"] = "0" * 64
    path.write_text(json.dumps(obj), encoding="utf-8")
    with pytest.raises(VerificationError):
        load_keyfile(path)


def test_tampered_combined_fingerprint_is_rejected(key_dir: Path, tmp_path: Path) -> None:
    path, _obj = _export(key_dir, tmp_path)
    obj = json.loads(path.read_text(encoding="utf-8"))
    obj["combined_sha256"] = "1" * 64
    path.write_text(json.dumps(obj), encoding="utf-8")
    with pytest.raises(VerificationError):
        load_keyfile(path)


def test_unknown_key_is_rejected(key_dir: Path, tmp_path: Path) -> None:
    path, _obj = _export(key_dir, tmp_path)
    obj = json.loads(path.read_text(encoding="utf-8"))
    obj["keys"]["rsa"] = obj["keys"]["x25519"]
    path.write_text(json.dumps(obj), encoding="utf-8")
    with pytest.raises(FormatError):
        load_keyfile(path)


def test_import_refuses_nonempty_directory(key_dir: Path, tmp_path: Path) -> None:
    path, _obj = _export(key_dir, tmp_path)
    destination = tmp_path / "bob"
    destination.mkdir()
    (destination / "keep.txt").write_text("x", encoding="utf-8")
    with pytest.raises(KeyExistsError):
        import_keyfile(path, destination)


def test_import_force_replaces_files(key_dir: Path, tmp_path: Path) -> None:
    path, _obj = _export(key_dir, tmp_path)
    destination = tmp_path / "bob"
    destination.mkdir()
    (destination / "keep.txt").write_text("x", encoding="utf-8")
    import_keyfile(path, destination, force=True)
    assert (destination / "mlkem768.pub").exists()


def test_fingerprint_and_recipient_sources(key_dir: Path, tmp_path: Path) -> None:
    path, _obj = _export(key_dir, tmp_path)
    from_dir = fingerprint_source(key_dir)
    from_file = fingerprint_source(path)
    assert from_dir.fingerprints == from_file.fingerprints
    assert from_dir.kind == "key-directory"
    assert from_file.kind == "pqsealkey"

    keys_from_dir, _meta, _warnings = load_recipient_source(key_dir)
    keys_from_file, meta_from_file, _warnings = load_recipient_source(path)
    assert keys_from_dir == keys_from_file
    assert meta_from_file is None


def test_keyfile_created_unix_preserved(key_dir: Path, tmp_path: Path) -> None:
    path, obj = _export(key_dir, tmp_path)
    assert isinstance(obj["created_unix"], int)
    loaded = load_keyfile(path)
    assert loaded.obj["created_unix"] == obj["created_unix"]
