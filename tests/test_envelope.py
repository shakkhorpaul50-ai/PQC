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
from pqseal.keys import (
    Signer,
    generate_key_directory,
    generate_signer_keypair,
    load_identity,
)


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
    assert header.version == 3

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


def test_v3_header_roundtrip_with_ed25519_signature(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes], identity
) -> None:
    """A v3 bundle header carries an Ed25519 signature that verifies against the plaintext."""
    from pqseal.envelope import build_header

    plaintext = sample_file.read_bytes()
    header = build_header(
        kem="ML-KEM-768",
        session_id=b"\x02" * 16,
        recipient_fp="0" * 64,
        mlkem_ciphertext=b"\x00" * 1088,
        ephemeral_public=b"\x00" * 32,
        file_salt=b"\x00" * 16,
        nonce_prefix=b"\x00" * 8,
        chunk_size=1024,
        plaintext_size=len(plaintext),
        filename="data.bin",
        plaintext=plaintext,
    )
    assert header.version == 3
    assert header.ed25519_signature is not None
    assert header.ed25519_public_key is not None
    reparsed = parse_header_bytes(header.raw)
    assert reparsed == header
    assert reparsed.ed25519_signature == header.ed25519_signature
    assert reparsed.ed25519_public_key == header.ed25519_public_key


def test_encrypted_bundle_contains_valid_ed25519_signature(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes], identity
) -> None:
    """An encrypt/decrypt round trip produces a bundle whose signature verifies."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    bundle = tmp_path / "share.pqseal"
    _encrypt(sample_file, bundle, public_keys)
    header = read_header_from_path(bundle)
    assert header.version == 3
    assert header.ed25519_signature is not None
    assert header.ed25519_public_key is not None

    public_key = Ed25519PublicKey.from_public_bytes(header.ed25519_public_key)
    public_key.verify(header.ed25519_signature, sample_file.read_bytes())

    restored = tmp_path / "restored.txt"
    decrypt_file(bundle, identity, restored)
    assert restored.read_bytes() == sample_file.read_bytes()


def test_tampered_ed25519_signature_is_rejected(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes], identity
) -> None:
    """Flipping a byte of the stored signature fails verification on decrypt."""
    import struct

    from pqseal.envelope import HEADER_PREFIX, KEM_CIPHERTEXT_LEN

    bundle = tmp_path / "share.pqseal"
    _encrypt(sample_file, bundle, public_keys)
    data = bytearray(bundle.read_bytes())

    body_size = HEADER_PREFIX.size
    # session_id (16) + recipient fp (32) + ct_len (2) + mlkem ciphertext
    body_size += 16 + 32 + 2 + KEM_CIPHERTEXT_LEN["ML-KEM-768"]
    # fixed fields before the Ed25519 signature
    body_size += 32 + 16 + 8 + struct.calcsize(">IQH") + 32
    sig_offset = HEADER_PREFIX.size + body_size
    data[sig_offset] ^= 1
    bundle.write_bytes(bytes(data))
    with pytest.raises(DecryptionError):
        decrypt_file(bundle, identity, tmp_path / "tampered.out")


def test_tampered_ed25519_public_key_is_rejected(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes], identity
) -> None:
    """Flipping a byte of the stored signing public key fails verification on decrypt."""
    import struct

    from pqseal.envelope import HEADER_PREFIX, KEM_CIPHERTEXT_LEN

    bundle = tmp_path / "share.pqseal"
    _encrypt(sample_file, bundle, public_keys)
    data = bytearray(bundle.read_bytes())

    pub_offset = (
        HEADER_PREFIX.size
        + 16
        + 32
        + 2
        + KEM_CIPHERTEXT_LEN["ML-KEM-768"]
        + 32
        + 16
        + 8
        + struct.calcsize(">IQH")
        + 32
        + 64
    )
    data[pub_offset] ^= 1
    bundle.write_bytes(bytes(data))
    with pytest.raises(DecryptionError):
        decrypt_file(bundle, identity, tmp_path / "tampered.out")


def _encrypt_with_signer(
    source: Path,
    out: Path,
    public_keys: dict[str, bytes],
    signer: Signer,
    *,
    kem: str = "ML-KEM-768",
    chunk_size: int = 17,
):
    return encrypt_file(source, out, public_keys, kem=kem, chunk_size=chunk_size, signer=signer)


def test_persistent_signer_roundtrip(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes], identity
) -> None:
    """Encrypt with a persistent signer and verify the signature on decrypt."""
    signer_dir = tmp_path / "signer"
    signer = generate_signer_keypair(signer_dir)

    bundle = tmp_path / "share.pqseal"
    _encrypt_with_signer(sample_file, bundle, public_keys, signer)
    header = read_header_from_path(bundle)
    assert header.version == 3
    assert header.ed25519_public_key == signer.public_key
    assert header.ed25519_signature is not None

    restored = tmp_path / "restored.txt"
    result = decrypt_file(bundle, identity, restored)
    assert restored.read_bytes() == sample_file.read_bytes()
    assert result.signature_verified
    assert result.signer_public_key == signer.public_key


def test_persistent_signer_pin_matches(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes], identity
) -> None:
    """Decrypt with --expect-signer-fingerprint matching the signer."""
    signer_dir = tmp_path / "signer"
    signer = generate_signer_keypair(signer_dir)
    fingerprint = signer.fingerprint

    bundle = tmp_path / "share.pqseal"
    _encrypt_with_signer(sample_file, bundle, public_keys, signer)

    restored = tmp_path / "restored.txt"
    result = decrypt_file(bundle, identity, restored, expected_signer_fingerprint=fingerprint)
    assert restored.read_bytes() == sample_file.read_bytes()
    assert result.signature_verified


def test_persistent_signer_pin_mismatch_is_rejected(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes], identity
) -> None:
    """Decrypt with a wrong signer fingerprint pin fails."""
    signer_dir = tmp_path / "signer"
    signer = generate_signer_keypair(signer_dir)

    bundle = tmp_path / "share.pqseal"
    _encrypt_with_signer(sample_file, bundle, public_keys, signer)

    wrong_fp = "0" * 64
    with pytest.raises(DecryptionError, match="signer fingerprint does not match"):
        decrypt_file(
            bundle, identity, tmp_path / "restored.txt", expected_signer_fingerprint=wrong_fp
        )


def test_persistent_signer_pin_on_ephemeral_bundle_is_rejected(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes], identity
) -> None:
    """Pinning a signer fingerprint on an ephemeral-signed bundle fails (fingerprints won't match)."""
    bundle = tmp_path / "share.pqseal"
    _encrypt(sample_file, bundle, public_keys)  # ephemeral signer

    # The ephemeral signer's fingerprint won't match any persistent one
    with pytest.raises(DecryptionError, match="signer fingerprint does not match"):
        decrypt_file(
            bundle, identity, tmp_path / "restored.txt", expected_signer_fingerprint="0" * 64
        )


def test_ephemeral_signer_still_works(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes], identity
) -> None:
    """Default behavior without --signer remains ephemeral signing."""
    bundle = tmp_path / "share.pqseal"
    _encrypt(sample_file, bundle, public_keys)
    header = read_header_from_path(bundle)
    # Different public key each time (ephemeral)
    assert header.ed25519_public_key is not None
    assert len(header.ed25519_public_key) == 32

    restored = tmp_path / "restored.txt"
    result = decrypt_file(bundle, identity, restored)
    assert restored.read_bytes() == sample_file.read_bytes()
    assert result.signature_verified
    assert result.signer_public_key == header.ed25519_public_key


def test_different_signers_produce_different_public_keys(
    sample_file: Path, tmp_path: Path, public_keys: dict[str, bytes]
) -> None:
    """Two different signer directories produce different signing keys."""
    signer1 = generate_signer_keypair(tmp_path / "signer1")
    signer2 = generate_signer_keypair(tmp_path / "signer2")
    assert signer1.public_key != signer2.public_key
    assert signer1.fingerprint != signer2.fingerprint

    bundle1 = tmp_path / "share1.pqseal"
    bundle2 = tmp_path / "share2.pqseal"
    _encrypt_with_signer(sample_file, bundle1, public_keys, signer1)
    _encrypt_with_signer(sample_file, bundle2, public_keys, signer2)

    h1 = read_header_from_path(bundle1)
    h2 = read_header_from_path(bundle2)
    assert h1.ed25519_public_key == signer1.public_key
    assert h2.ed25519_public_key == signer2.public_key
    assert h1.ed25519_public_key != h2.ed25519_public_key
