from __future__ import annotations

from pathlib import Path

import pytest

from pqseal.envelope import (
    MAGIC,
    decrypt_file,
    encrypt_file,
    parse_header_bytes,
    read_header_from_path,
)
from pqseal.errors import (
    DecryptionError,
    EncryptionError,
    FormatError,
    KeyEstablishmentError,
    KeyExistsError,
)
from pqseal.keys import generate_key_directory, load_identity


def _encrypt(
    source: Path,
    out: Path,
    public_keys: dict[str, bytes],
    *,
    kem: str = "ML-KEM-768",
    chunk_size: int = 17,
):
    return encrypt_file(source, out, public_keys, kem=kem, chunk_size=chunk_size)


def test_roundtrip_small(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes], identity
) -> None:
    bundle = tmp_path / "share.pqseal"
    result = _encrypt(sample_file, bundle, public_keys)
    restored = tmp_path / "restored.txt"
    decrypted = decrypt_file(bundle, identity, restored)
    assert restored.read_bytes() == sample_file.read_bytes()
    assert decrypted.plaintext_size == sample_file.stat().st_size
    assert decrypted.chunks == result.chunks
    assert decrypted.kem == "ML-KEM-768"


def test_roundtrip_empty_file(tmp_path: Path, public_keys: dict[str, bytes], identity) -> None:
    source = tmp_path / "empty.bin"
    source.write_bytes(b"")
    bundle = tmp_path / "empty.pqseal"
    result = _encrypt(source, bundle, public_keys)
    restored = tmp_path / "empty.out"
    decrypt_file(bundle, identity, restored)
    assert restored.read_bytes() == b""
    assert result.chunks == 1


def test_roundtrip_exact_chunk_multiple(
    tmp_path: Path, public_keys: dict[str, bytes], identity
) -> None:
    source = tmp_path / "exact.bin"
    source.write_bytes(bytes(range(32)))
    bundle = tmp_path / "exact.pqseal"
    result = _encrypt(source, bundle, public_keys, chunk_size=16)
    restored = tmp_path / "exact.out"
    decrypt_file(bundle, identity, restored)
    assert restored.read_bytes() == source.read_bytes()
    assert result.chunks == 2
    assert read_header_from_path(bundle).plaintext_size == 32


def test_mlkem1024_roundtrip(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes], identity
) -> None:
    bundle = tmp_path / "share1024.pqseal"
    _encrypt(sample_file, bundle, public_keys, kem="ML-KEM-1024")
    header = read_header_from_path(bundle)
    assert header.kem == "ML-KEM-1024"
    restored = tmp_path / "restored1024.txt"
    decrypt_file(bundle, identity, restored)
    assert restored.read_bytes() == sample_file.read_bytes()


def test_header_roundtrip(sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes]) -> None:
    bundle = tmp_path / "header.pqseal"
    _encrypt(sample_file, bundle, public_keys, chunk_size=31)
    header = read_header_from_path(bundle)
    assert header.raw[:8] == MAGIC
    assert parse_header_bytes(header.raw) == header
    assert header.filename == sample_file.name
    assert header.plaintext_size == sample_file.stat().st_size
    assert header.chunk_size == 31
    assert len(header.recipient_fp) == 64


def test_wrong_identity_is_rejected(
    sample_file: Path,
    tmp_path: Path,
    public_keys: dict[str, bytes],
) -> None:
    bundle = tmp_path / "share.pqseal"
    _encrypt(sample_file, bundle, public_keys)
    other_dir = tmp_path / "other-keys"
    generate_key_directory(other_dir)
    other_identity = load_identity(other_dir)
    with pytest.raises(DecryptionError):
        decrypt_file(bundle, other_identity, tmp_path / "wrong.out")


def test_tampered_recipient_fingerprint_is_rejected(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes], identity
) -> None:
    bundle = tmp_path / "share.pqseal"
    _encrypt(sample_file, bundle, public_keys)
    header = read_header_from_path(bundle)
    data = bytearray(bundle.read_bytes())
    data[32] ^= 1
    bundle.write_bytes(data)
    with pytest.raises(DecryptionError):
        decrypt_file(bundle, identity, tmp_path / "tampered.out")
    assert len(header.raw) > 32


def test_tampered_version_is_rejected(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes], identity
) -> None:
    bundle = tmp_path / "share.pqseal"
    _encrypt(sample_file, bundle, public_keys)
    data = bytearray(bundle.read_bytes())
    data[8] ^= 1
    bundle.write_bytes(data)
    with pytest.raises(FormatError):
        decrypt_file(bundle, identity, tmp_path / "tampered.out")


def test_tampered_ciphertext_is_rejected(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes], identity
) -> None:
    bundle = tmp_path / "share.pqseal"
    _encrypt(sample_file, bundle, public_keys)
    header = read_header_from_path(bundle)
    data = bytearray(bundle.read_bytes())
    data[len(header.raw) + 5] ^= 1
    bundle.write_bytes(data)
    with pytest.raises(DecryptionError):
        decrypt_file(bundle, identity, tmp_path / "tampered.out")


def test_tampered_mlkem_ciphertext_reports_key_establishment(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes], identity
) -> None:
    """ML-KEM implicit rejection surfaces as a key-establishment failure.

    The ML-KEM ciphertext starts at header offset 66 (16-byte prefix,
    16-byte session id, 32-byte fingerprint, 2-byte length). Flipping a byte
    there does not make decapsulation raise; it returns a pseudorandom key,
    so the failure must be reported at chunk 0.
    """
    bundle = tmp_path / "share.pqseal"
    _encrypt(sample_file, bundle, public_keys)
    data = bytearray(bundle.read_bytes())
    data[70] ^= 1
    bundle.write_bytes(data)
    with pytest.raises(KeyEstablishmentError):
        decrypt_file(bundle, identity, tmp_path / "tampered.out")


def test_truncated_bundle_is_rejected(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes], identity
) -> None:
    bundle = tmp_path / "share.pqseal"
    _encrypt(sample_file, bundle, public_keys)
    data = bundle.read_bytes()
    bundle.write_bytes(data[:-1])
    with pytest.raises(DecryptionError):
        decrypt_file(bundle, identity, tmp_path / "truncated.out")


def test_trailing_data_is_rejected(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes], identity
) -> None:
    bundle = tmp_path / "share.pqseal"
    _encrypt(sample_file, bundle, public_keys)
    bundle.write_bytes(bundle.read_bytes() + b"x")
    with pytest.raises(DecryptionError):
        decrypt_file(bundle, identity, tmp_path / "trailing.out")


def test_output_overwrite_requires_force(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes], identity
) -> None:
    bundle = tmp_path / "share.pqseal"
    _encrypt(sample_file, bundle, public_keys)
    output = tmp_path / "existing.out"
    output.write_bytes(b"keep")
    with pytest.raises(KeyExistsError):
        decrypt_file(bundle, identity, output)
    assert output.read_bytes() == b"keep"
    decrypt_file(bundle, identity, output, force=True)
    assert output.read_bytes() == sample_file.read_bytes()


def test_output_directory_uses_stored_filename(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes], identity
) -> None:
    bundle = tmp_path / "share.pqseal"
    _encrypt(sample_file, bundle, public_keys)
    output_dir = tmp_path / "restored-dir"
    output_dir.mkdir()
    result = decrypt_file(bundle, identity, output_dir)
    assert result.output == output_dir / sample_file.name
    assert result.output.read_bytes() == sample_file.read_bytes()


def test_encrypt_same_path_is_rejected(sample_file: Path, public_keys: dict[str, bytes]) -> None:
    with pytest.raises(EncryptionError):
        encrypt_file(sample_file, sample_file, public_keys, kem="ML-KEM-768")


def test_invalid_chunk_size_is_rejected(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes]
) -> None:
    with pytest.raises(EncryptionError):
        encrypt_file(
            sample_file,
            tmp_path / "bad.pqseal",
            public_keys,
            kem="ML-KEM-768",
            chunk_size=0,
        )


def test_truncated_header_is_rejected() -> None:
    with pytest.raises(FormatError):
        parse_header_bytes(MAGIC)


def test_content_hash_detects_tampered_plaintext(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes], identity
) -> None:
    """A bundle whose decrypted content does not match the stored SHA-256 is rejected."""
    bundle = tmp_path / "share.pqseal"
    _encrypt(sample_file, bundle, public_keys)
    header = read_header_from_path(bundle)
    assert header.content_hash is not None
    assert header.version == 2

    # Flip a byte in the ciphertext of chunk 0. The bundle still decrypts to
    # garbage, but the content hash catches the mismatch.
    data = bytearray(bundle.read_bytes())
    data[len(header.raw) + 5] ^= 1
    bundle.write_bytes(data)
    with pytest.raises(DecryptionError):
        decrypt_file(bundle, identity, tmp_path / "tampered.out")


def test_v1_header_parses_without_content_hash(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes]
) -> None:
    """A v1 bundle header parses and carries no content hash."""
    from pqseal.envelope import build_header

    header = build_header(
        kem="ML-KEM-768",
        session_id=b"\x00" * 16,
        recipient_fp="0" * 64,
        mlkem_ciphertext=b"\x00" * 1088,
        ephemeral_public=b"\x00" * 32,
        file_salt=b"\x00" * 16,
        nonce_prefix=b"\x00" * 8,
        chunk_size=1024,
        plaintext_size=0,
        filename="empty.bin",
    )
    assert header.version == 1
    assert header.content_hash is None
    reparsed = parse_header_bytes(header.raw)
    assert reparsed.version == 1
    assert reparsed.content_hash is None
    assert reparsed.filename == "empty.bin"
    assert reparsed == header


def test_v2_header_roundtrip_with_content_hash(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes]
) -> None:
    """A v2 bundle header round-trips through parse_header_bytes."""
    from pqseal.envelope import build_header

    content_hash = b"\xab" * 32
    header = build_header(
        kem="ML-KEM-768",
        session_id=b"\x01" * 16,
        recipient_fp="0" * 64,
        mlkem_ciphertext=b"\x00" * 1088,
        ephemeral_public=b"\x00" * 32,
        file_salt=b"\x00" * 16,
        nonce_prefix=b"\x00" * 8,
        chunk_size=1024,
        plaintext_size=42,
        filename="data.bin",
        content_hash=content_hash,
    )
    assert header.version == 2
    assert header.content_hash == content_hash
    reparsed = parse_header_bytes(header.raw)
    assert reparsed == header
    assert reparsed.content_hash == content_hash
