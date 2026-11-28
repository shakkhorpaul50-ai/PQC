from __future__ import annotations

import json
from pathlib import Path

import pytest

from pqseal.errors import KeyExistsError, KeyMaterialError, KeyMismatchError
from pqseal.keys import (
    KEM_CIPHERTEXT_LEN,
    KEM_PUBLIC_LEN,
    KEY_SPECS,
    generate_key_directory,
    generate_signer_keypair,
    load_identity,
    load_public_keys,
    load_signer_keypair,
    normalize_kem,
    write_public_key_directory,
)


def test_keygen_writes_expected_files(key_dir: Path) -> None:
    for spec in KEY_SPECS.values():
        assert (key_dir / spec.pub_file).stat().st_size == spec.pub_len
        assert (key_dir / spec.sk_file).stat().st_size == spec.sk_len
    meta = json.loads((key_dir / "meta.json").read_text(encoding="utf-8"))
    assert meta["format"] == "pqseal-keys-v1"
    assert meta["kems"] == ["ML-KEM-768", "ML-KEM-1024"]
    assert meta["classical"] == "X25519"
    assert "fingerprints" in meta


def test_key_sizes_match_spec() -> None:
    assert KEM_PUBLIC_LEN == {"ML-KEM-768": 1184, "ML-KEM-1024": 1568}
    assert KEM_CIPHERTEXT_LEN == {"ML-KEM-768": 1088, "ML-KEM-1024": 1568}
    assert len(normalize_kem("768")) == len("ML-KEM-768")
    assert normalize_kem("768") == "ML-KEM-768"
    assert normalize_kem("mlkem1024") == "ML-KEM-1024"


def test_keygen_refuses_overwrite(key_dir: Path) -> None:
    with pytest.raises(KeyExistsError):
        generate_key_directory(key_dir)


def test_keygen_force_replaces_identity(tmp_path: Path) -> None:
    path = tmp_path / "keys"
    first = generate_key_directory(path)
    first_public = first.public_keys["x25519"]
    second = generate_key_directory(path, force=True)
    assert second.public_keys["x25519"] != first_public


def test_load_public_keys_and_identity(key_dir: Path) -> None:
    public_keys, meta, warnings = load_public_keys(key_dir)
    assert warnings == []
    assert meta is not None
    assert meta["fingerprints"]["combined"] == meta["fingerprints"]["combined"].lower()
    identity = load_identity(key_dir)
    assert identity.public_keys == public_keys
    assert identity.warnings == ()


def test_tampered_public_key_is_rejected(key_dir_copy: Path) -> None:
    path = key_dir_copy / "mlkem768.pub"
    data = bytearray(path.read_bytes())
    data[0] ^= 1
    path.write_bytes(data)
    with pytest.raises(KeyMismatchError):
        load_public_keys(key_dir_copy)


def test_tampered_private_seed_is_rejected(key_dir_copy: Path) -> None:
    path = key_dir_copy / "mlkem768.sk"
    data = bytearray(path.read_bytes())
    data[0] ^= 1
    path.write_bytes(data)
    with pytest.raises(KeyMismatchError):
        load_identity(key_dir_copy)


def test_legacy_key_directory_warns(key_dir_copy: Path) -> None:
    (key_dir_copy / "meta.json").unlink()
    public_keys, meta, warnings = load_public_keys(key_dir_copy)
    assert meta is None
    assert any("no meta.json" in warning for warning in warnings)
    identity = load_identity(key_dir_copy)
    assert identity.public_keys == public_keys
    assert identity.warnings


def test_missing_public_key_is_rejected(key_dir_copy: Path) -> None:
    (key_dir_copy / "x25519.pub").unlink()
    with pytest.raises(KeyMaterialError):
        load_public_keys(key_dir_copy)


def test_public_only_directory_cannot_decrypt(key_dir: Path, tmp_path: Path) -> None:
    destination = tmp_path / "public"
    public_keys, _meta, _warnings = load_public_keys(key_dir)
    write_public_key_directory(destination, public_keys)
    with pytest.raises(KeyMaterialError):
        load_identity(destination)


def test_public_key_directory_refuses_identity(
    key_dir_copy: Path, public_keys: dict[str, bytes]
) -> None:
    with pytest.raises(KeyMaterialError):
        write_public_key_directory(key_dir_copy, public_keys, force=True)


def test_meta_fingerprint_mismatch_is_rejected(key_dir_copy: Path) -> None:
    meta_path = key_dir_copy / "meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["fingerprints"]["mlkem1024"] = "0" * 64
    meta_path.write_text(json.dumps(meta), encoding="utf-8")
    with pytest.raises(KeyMismatchError):
        load_public_keys(key_dir_copy)


def test_signer_generates_expected_files(tmp_path: Path) -> None:
    out = tmp_path / "signer"
    signer = generate_signer_keypair(out)
    assert signer.directory == out
    assert (out / "ed25519.signer.sk").exists()
    assert (out / "ed25519.signer.pub").exists()
    assert (out / "meta.json").exists()
    assert (out / "ed25519.signer.sk").stat().st_size == 32
    assert (out / "ed25519.signer.pub").stat().st_size == 32
    assert len(signer.public_key) == 32
    assert len(signer.fingerprint) == 64  # hex SHA-256
    # Private key should be 0o600 (not enforced cross-platform, but file exists)


def test_signer_refuses_overwrite(tmp_path: Path) -> None:
    out = tmp_path / "signer"
    generate_signer_keypair(out)
    with pytest.raises(KeyExistsError):
        generate_signer_keypair(out)


def test_signer_force_replaces(tmp_path: Path) -> None:
    out = tmp_path / "signer"
    first = generate_signer_keypair(out)
    second = generate_signer_keypair(out, force=True)
    assert second.public_key != first.public_key
    assert second.fingerprint != first.fingerprint


def test_signer_load_roundtrip(tmp_path: Path) -> None:
    out = tmp_path / "signer"
    original = generate_signer_keypair(out)
    loaded = load_signer_keypair(out)
    assert loaded.public_key == original.public_key
    assert loaded.fingerprint == original.fingerprint
    assert loaded.directory == original.directory
    # Verify the private key can sign
    sig = loaded.private_key.sign(b"test message")
    public_key = loaded.private_key.public_key()
    public_key.verify(sig, b"test message")


def test_signer_tampered_seed_is_rejected(tmp_path: Path) -> None:
    out = tmp_path / "signer"
    generate_signer_keypair(out)
    # Corrupt the seed
    seed_path = out / "ed25519.signer.sk"
    data = bytearray(seed_path.read_bytes())
    data[0] ^= 1
    seed_path.write_bytes(data)
    with pytest.raises(KeyMismatchError):
        load_signer_keypair(out)


def test_signer_tampered_pub_is_rejected(tmp_path: Path) -> None:
    out = tmp_path / "signer"
    generate_signer_keypair(out)
    # Corrupt the public key
    pub_path = out / "ed25519.signer.pub"
    data = bytearray(pub_path.read_bytes())
    data[0] ^= 1
    pub_path.write_bytes(data)
    with pytest.raises(KeyMismatchError):
        load_signer_keypair(out)


def test_signer_meta_fingerprint_mismatch_is_rejected(tmp_path: Path) -> None:
    out = tmp_path / "signer"
    generate_signer_keypair(out)
    meta_path = out / "meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["fingerprint"] = "0" * 64
    meta_path.write_text(json.dumps(meta), encoding="utf-8")
    with pytest.raises(KeyMismatchError):
        load_signer_keypair(out)


def test_signer_legacy_no_meta_warns(tmp_path: Path) -> None:
    out = tmp_path / "signer"
    generate_signer_keypair(out)
    (out / "meta.json").unlink()
    signer = load_signer_keypair(out)
    assert any("no meta.json" in w for w in signer.warnings)
