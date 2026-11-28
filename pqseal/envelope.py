"""Streaming hybrid AEAD envelope format (.pqseal)."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .combiner import SESSION_ID_LEN, decapsulate, encapsulate
from .errors import (
    DecryptionError,
    EncryptionError,
    FormatError,
    KeyEstablishmentError,
    KeyMaterialError,
)
from .fingerprints import combined_fingerprint, fingerprint_bytes, key_fingerprint
from .io import (
    atomic_stream_writer,
    ensure_absent,
    ensure_parent,
    sanitize_filename,
)
from .keys import (
    KEM_CIPHERTEXT_LEN,
    Identity,
    Signer,
    kem_byte,
    kem_name_from_byte,
    normalize_kem,
    validate_public_keys,
)

MAGIC = b"PQSEAL1\n"
VERSION = 3
V1_VERSION = 1
V2_VERSION = 2
FLAGS = 0
HEADER_PREFIX = struct.Struct(">8sBBBBI")
CHUNK_FRAME = struct.Struct(">IB")
_CT_LEN = struct.Struct(">H")
_FIXED_BODY = struct.Struct(">32s16s8sIQH32s64s32s")
_FIXED_BODY_V1 = struct.Struct(">32s16s8sIQH")
_FIXED_BODY_V2 = struct.Struct(">32s16s8sIQH32s")
MAX_HEADER_BODY = 8192
MAX_CHUNK_SIZE = 16 * 1024 * 1024
DEFAULT_CHUNK_SIZE = 1024 * 1024
MAX_FILENAME_BYTES = 255
MAX_CHUNKS = 1 << 32
FILE_KEY_INFO = b"pqseal-v1 file key"
CHUNK_KEY_INFO = b"pqseal-v1 chunk"
RATCHET_INFO = b"pqseal-v1 ratchet"
CONTENT_HASH_INFO = b"pqseal-v1 content sha256"


@dataclass(frozen=True)
class Header:
    version: int
    flags: int
    kem: str
    session_id: bytes
    recipient_fp: str
    mlkem_ciphertext: bytes
    ephemeral_public: bytes
    file_salt: bytes
    nonce_prefix: bytes
    chunk_size: int
    plaintext_size: int
    filename: str
    content_hash: bytes | None
    ed25519_signature: bytes | None
    ed25519_public_key: bytes | None
    raw: bytes


@dataclass(frozen=True)
class EncryptResult:
    bundle: Path
    plaintext_size: int
    chunks: int
    kem: str
    session_id: bytes
    recipient_fp: str


@dataclass(frozen=True)
class DecryptResult:
    output: Path
    plaintext_size: int
    chunks: int
    kem: str
    session_id: bytes
    filename: str
    signature_verified: bool
    signer_public_key: bytes | None


def build_header(
    *,
    kem: str,
    session_id: bytes,
    recipient_fp: str,
    mlkem_ciphertext: bytes,
    ephemeral_public: bytes,
    file_salt: bytes,
    nonce_prefix: bytes,
    chunk_size: int,
    plaintext_size: int,
    filename: str,
    plaintext: bytes | None = None,
    content_hash: bytes | None = None,
    signer: Signer | None = None,
) -> Header:
    canonical = normalize_kem(kem)
    if len(session_id) != SESSION_ID_LEN:
        raise FormatError("session id must be 16 bytes")
    fp_bytes = fingerprint_bytes(recipient_fp)
    expected_ct = KEM_CIPHERTEXT_LEN[canonical]
    if len(mlkem_ciphertext) != expected_ct:
        raise FormatError(f"{canonical} ciphertext must be {expected_ct} bytes")
    if len(ephemeral_public) != 32:
        raise FormatError("ephemeral X25519 public key must be 32 bytes")
    if len(file_salt) != 16:
        raise FormatError("file salt must be 16 bytes")
    if len(nonce_prefix) != 8:
        raise FormatError("nonce prefix must be 8 bytes")
    if not 1 <= chunk_size <= MAX_CHUNK_SIZE:
        raise FormatError(f"chunk size must be between 1 and {MAX_CHUNK_SIZE} bytes")
    if plaintext_size < 0:
        raise FormatError("plaintext size cannot be negative")
    if content_hash is not None and len(content_hash) != 32:
        raise FormatError("content hash must be 32 bytes")

    safe_name = sanitize_filename(filename, default="restored.bin")
    name_bytes = safe_name.encode("utf-8")
    if len(name_bytes) > MAX_FILENAME_BYTES:
        raise FormatError("filename is too long for the bundle header")

    ed25519_signature = None
    ed25519_public_key = None
    if plaintext is not None:
        # v3: sign the plaintext with Ed25519.
        # Default: ephemeral key pair (private key discarded after signing).
        # Persistent: a Signer whose public key travels in the header and can
        # be pinned out-of-band by the receiver via --expect-signer-fingerprint.
        if signer is not None:
            ed25519_public_key = signer.public_key
            ed25519_signature = signer.private_key.sign(plaintext)
        else:
            signing_key = Ed25519PrivateKey.generate()
            ed25519_public_key = signing_key.public_key().public_bytes_raw()
            ed25519_signature = signing_key.sign(plaintext)
        body_version = VERSION
        effective_hash = (
            content_hash if content_hash is not None else hashlib.sha256(plaintext).digest()
        )
        body = (
            session_id
            + fp_bytes
            + _CT_LEN.pack(len(mlkem_ciphertext))
            + mlkem_ciphertext
            + _FIXED_BODY.pack(
                ephemeral_public,
                file_salt,
                nonce_prefix,
                chunk_size,
                plaintext_size,
                len(name_bytes),
                effective_hash,
                ed25519_signature,
                ed25519_public_key,
            )
            + name_bytes
        )
        content_hash = effective_hash
    elif content_hash is not None:
        body_version = V2_VERSION
        body = (
            session_id
            + fp_bytes
            + _CT_LEN.pack(len(mlkem_ciphertext))
            + mlkem_ciphertext
            + _FIXED_BODY_V2.pack(
                ephemeral_public,
                file_salt,
                nonce_prefix,
                chunk_size,
                plaintext_size,
                len(name_bytes),
                content_hash,
            )
            + name_bytes
        )
    else:
        body_version = V1_VERSION
        body = (
            session_id
            + fp_bytes
            + _CT_LEN.pack(len(mlkem_ciphertext))
            + mlkem_ciphertext
            + _FIXED_BODY_V1.pack(
                ephemeral_public,
                file_salt,
                nonce_prefix,
                chunk_size,
                plaintext_size,
                len(name_bytes),
            )
            + name_bytes
        )
    if len(body) > MAX_HEADER_BODY:
        raise FormatError("bundle header is too large")

    prefix = HEADER_PREFIX.pack(
        MAGIC,
        body_version,
        FLAGS,
        kem_byte(canonical),
        0,
        len(body),
    )
    raw = prefix + body
    return Header(
        version=body_version,
        flags=FLAGS,
        kem=canonical,
        session_id=session_id,
        recipient_fp=fp_bytes.hex(),
        mlkem_ciphertext=mlkem_ciphertext,
        ephemeral_public=ephemeral_public,
        file_salt=file_salt,
        nonce_prefix=nonce_prefix,
        chunk_size=chunk_size,
        plaintext_size=plaintext_size,
        filename=safe_name,
        content_hash=content_hash,
        ed25519_signature=ed25519_signature,
        ed25519_public_key=ed25519_public_key,
        raw=raw,
    )


def parse_header_bytes(data: bytes) -> Header:
    if len(data) < HEADER_PREFIX.size:
        raise FormatError("bundle header is truncated")
    magic, version, flags, kem_id, reserved, header_len = HEADER_PREFIX.unpack_from(data, 0)
    if magic != MAGIC:
        raise FormatError("not a PQSeal bundle")
    if version not in (V1_VERSION, V2_VERSION, VERSION):
        raise FormatError(f"unsupported bundle version: {version}")
    if flags != FLAGS:
        raise FormatError("unsupported bundle flags")
    if reserved != 0:
        raise FormatError("bundle header reserved field must be zero")
    if header_len > MAX_HEADER_BODY:
        raise FormatError("bundle header exceeds the maximum size")
    total = HEADER_PREFIX.size + header_len
    if len(data) < total:
        raise FormatError("bundle header is truncated")
    raw = data[:total]
    body = data[HEADER_PREFIX.size : total]

    try:
        canonical = kem_name_from_byte(kem_id)
    except KeyMaterialError as exc:
        raise FormatError(str(exc)) from exc

    try:
        pos = 0
        session_id = body[pos : pos + 16]
        pos += 16
        fp_bytes = body[pos : pos + 32]
        pos += 32
        ct_len = _CT_LEN.unpack_from(body, pos)[0]
        pos += _CT_LEN.size
        mlkem_ciphertext = body[pos : pos + ct_len]
        pos += ct_len
        body_v1_size = _FIXED_BODY_V1.size
        body_v2_size = _FIXED_BODY_V2.size
        body_v3_size = _FIXED_BODY.size
        body_size = len(body)
        ed25519_signature = None
        ed25519_public_key = None
        if version == V1_VERSION and body_size >= body_v1_size:
            (
                ephemeral_public,
                file_salt,
                nonce_prefix,
                chunk_size,
                plaintext_size,
                name_len,
            ) = _FIXED_BODY_V1.unpack_from(body, pos)
            pos += body_v1_size
            content_hash = None
        elif version == V2_VERSION:
            (
                ephemeral_public,
                file_salt,
                nonce_prefix,
                chunk_size,
                plaintext_size,
                name_len,
                content_hash,
            ) = _FIXED_BODY_V2.unpack_from(body, pos)
            pos += body_v2_size
        else:
            (
                ephemeral_public,
                file_salt,
                nonce_prefix,
                chunk_size,
                plaintext_size,
                name_len,
                content_hash,
                ed25519_signature,
                ed25519_public_key,
            ) = _FIXED_BODY.unpack_from(body, pos)
            pos += body_v3_size
        name_bytes = body[pos : pos + name_len]
        pos += name_len
    except struct.error as exc:
        raise FormatError("bundle header is malformed") from exc

    if pos != len(body):
        raise FormatError("bundle header has trailing bytes")
    if len(session_id) != 16 or len(fp_bytes) != 32:
        raise FormatError("bundle header has invalid session or fingerprint fields")
    if len(mlkem_ciphertext) != KEM_CIPHERTEXT_LEN[canonical]:
        raise FormatError(f"bundle has an invalid {canonical} ciphertext length")
    if len(ephemeral_public) != 32:
        raise FormatError("bundle has an invalid ephemeral public key")
    if len(file_salt) != 16 or len(nonce_prefix) != 8:
        raise FormatError("bundle has invalid salt or nonce fields")
    if not 1 <= chunk_size <= MAX_CHUNK_SIZE:
        raise FormatError("bundle chunk size is outside the allowed range")
    if plaintext_size < 0:
        raise FormatError("bundle plaintext size is invalid")
    if name_len > MAX_FILENAME_BYTES:
        raise FormatError("bundle filename is too long")

    try:
        filename = name_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FormatError("bundle filename is not valid UTF-8") from exc
    if filename:
        filename = sanitize_filename(filename)

    if version == V1_VERSION and content_hash is not None:
        # v1 header parsed from a v2 bundle: strip the hash
        content_hash = None

    return Header(
        version=version,
        flags=flags,
        kem=canonical,
        session_id=session_id,
        recipient_fp=fp_bytes.hex(),
        mlkem_ciphertext=mlkem_ciphertext,
        ephemeral_public=ephemeral_public,
        file_salt=file_salt,
        nonce_prefix=nonce_prefix,
        chunk_size=chunk_size,
        plaintext_size=plaintext_size,
        filename=filename,
        content_hash=content_hash,
        ed25519_signature=ed25519_signature,
        ed25519_public_key=ed25519_public_key,
        raw=raw,
    )


def _read_exact_handle(handle: BinaryIO, length: int, what: str) -> bytes:
    data = handle.read(length)
    if len(data) != length:
        raise FormatError(f"bundle is truncated while reading {what}")
    return data


def read_header(handle: BinaryIO) -> Header:
    prefix = handle.read(HEADER_PREFIX.size)
    if len(prefix) != HEADER_PREFIX.size:
        raise FormatError("bundle header is truncated")
    header_len = HEADER_PREFIX.unpack_from(prefix, 0)[5]
    if header_len > MAX_HEADER_BODY:
        raise FormatError("bundle header exceeds the maximum size")
    body = _read_exact_handle(handle, header_len, "header body")
    return parse_header_bytes(prefix + body)


def read_header_from_path(path: Path) -> Header:
    with Path(path).open("rb") as handle:
        return read_header(handle)


def derive_file_key(
    session_key: bytes,
    session_id: bytes,
    recipient_fp: str,
    file_salt: bytes,
) -> bytes:
    if len(session_key) != 32:
        raise KeyMaterialError("session key must be 32 bytes")
    if len(session_id) != 16:
        raise KeyMaterialError("session id must be 16 bytes")
    if len(file_salt) != 16:
        raise KeyMaterialError("file salt must be 16 bytes")
    info = FILE_KEY_INFO + session_id + fingerprint_bytes(recipient_fp)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=file_salt,
        info=info,
    ).derive(session_key)


def _ratchet_chunk_key(state: bytes, index: int) -> bytes:
    return hmac.new(
        state,
        CHUNK_KEY_INFO + struct.pack(">Q", index),
        hashlib.sha256,
    ).digest()


def _ratchet_next(state: bytes, index: int) -> bytes:
    return hmac.new(
        state,
        RATCHET_INFO + struct.pack(">Q", index),
        hashlib.sha256,
    ).digest()


def _chunk_nonce(nonce_prefix: bytes, index: int) -> bytes:
    if index >= MAX_CHUNKS:
        raise EncryptionError("file has too many chunks for the nonce space")
    return nonce_prefix + struct.pack(">I", index)


def encrypt_file(
    source: Path,
    out_path: Path,
    public_keys: Mapping[str, bytes],
    *,
    kem: str,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    force: bool = False,
    expect_fingerprint: str | None = None,
    signer: Signer | None = None,
) -> EncryptResult:
    source = Path(source)
    out_path = Path(out_path)
    if not source.is_file():
        raise EncryptionError(f"input is not a regular file: {source}")
    if out_path.is_dir():
        out_path = out_path / (source.name + ".pqseal")
    if out_path.resolve() == source.resolve():
        raise EncryptionError("refusing to encrypt a file onto itself")
    ensure_absent(out_path, force, what="bundle")
    if not 1 <= chunk_size <= MAX_CHUNK_SIZE:
        raise EncryptionError(f"chunk size must be between 1 and {MAX_CHUNK_SIZE} bytes")

    canonical = normalize_kem(kem)
    keys = validate_public_keys(public_keys)
    recipient_fp = combined_fingerprint(keys)
    if expect_fingerprint is not None:
        try:
            expected = fingerprint_bytes(expect_fingerprint).hex()
        except FormatError as exc:
            raise EncryptionError(str(exc)) from exc
        if not hmac.compare_digest(recipient_fp, expected):
            raise EncryptionError(
                "recipient public keys do not match the expected fingerprint; "
                "refusing to encrypt to an unverified identity"
            )
    source_stat = source.stat()
    plaintext_size = source_stat.st_size
    source_mtime_ns = source_stat.st_mtime_ns
    session_id = secrets.token_bytes(SESSION_ID_LEN)
    encapsulation = encapsulate(keys, session_id, canonical, recipient_fp)
    file_salt = secrets.token_bytes(16)
    nonce_prefix = secrets.token_bytes(8)
    filename = sanitize_filename(source.name, default="restored.bin")
    with source.open("rb") as src:
        plaintext = src.read()
    content_hash = hashlib.sha256(plaintext).digest()
    header = build_header(
        kem=canonical,
        session_id=session_id,
        recipient_fp=recipient_fp,
        mlkem_ciphertext=encapsulation.ciphertext,
        ephemeral_public=encapsulation.ephemeral_public,
        file_salt=file_salt,
        nonce_prefix=nonce_prefix,
        chunk_size=chunk_size,
        plaintext_size=plaintext_size,
        filename=filename,
        plaintext=plaintext,
        content_hash=content_hash,
        signer=signer,
    )
    file_key = derive_file_key(encapsulation.session_key, session_id, recipient_fp, file_salt)

    chunks = 0
    bytes_written = 0
    state = file_key

    def write_chunk(handle: BinaryIO, plaintext: bytes, final: bool) -> None:
        nonlocal chunks, bytes_written, state
        index = chunks
        if index >= MAX_CHUNKS:
            raise EncryptionError("file has too many chunks")
        ct_len = len(plaintext) + 16
        aad = header.raw + struct.pack(">QBI", index, int(final), ct_len)
        chunk_key = _ratchet_chunk_key(state, index)
        ciphertext = AESGCM(chunk_key).encrypt(
            _chunk_nonce(nonce_prefix, index),
            plaintext,
            aad,
        )
        if len(ciphertext) != ct_len:
            raise EncryptionError("AES-GCM returned an unexpected ciphertext length")
        handle.write(CHUNK_FRAME.pack(len(ciphertext), int(final)))
        handle.write(ciphertext)
        state = _ratchet_next(state, index)
        chunks += 1
        bytes_written += len(plaintext)

    with atomic_stream_writer(out_path) as dst:
        dst.write(header.raw)
        offset = 0
        if not plaintext:
            write_chunk(dst, b"", True)
        else:
            while offset < len(plaintext):
                final = offset + chunk_size >= len(plaintext)
                chunk = plaintext[offset : offset + chunk_size]
                write_chunk(dst, chunk, final)
                offset += chunk_size
        if bytes_written != plaintext_size:
            raise EncryptionError("input file changed while it was being encrypted")
        final_stat = source.stat()
        if final_stat.st_size != plaintext_size or final_stat.st_mtime_ns != source_mtime_ns:
            raise EncryptionError(
                "input file changed while it was being encrypted (size or modification time moved)"
            )

    return EncryptResult(
        bundle=out_path,
        plaintext_size=plaintext_size,
        chunks=chunks,
        kem=canonical,
        session_id=session_id,
        recipient_fp=recipient_fp,
    )


def _output_target(bundle_path: Path, out_path: Path, header: Header) -> Path:
    out_path = Path(out_path)
    if out_path.is_dir():
        name = header.filename or "restored.bin"
        return out_path / sanitize_filename(name, default="restored.bin")
    return out_path


def decrypt_file(
    bundle_path: Path,
    identity: Identity,
    out_path: Path,
    *,
    force: bool = False,
    expected_signer_fingerprint: str | None = None,
) -> DecryptResult:
    """Decrypt a bundle, with optional out-of-band signer pinning.

    ``expected_signer_fingerprint`` (SHA-256 hex of a 32-byte Ed25519 public
    key, as printed by ``pqseal signer``) makes this call fail closed unless
    the bundle's header carries exactly that signer public key. It proves the
    signature was made by the pinned signer, not by an unknown third party.
    A pin is only enforced on v3 bundles that actually carry a signature;
    v1/v2 bundles are rejected when a pin is set, because they have no
    signer identity to pin.
    """
    if expected_signer_fingerprint is not None:
        try:
            expected_signer_fp = fingerprint_bytes(expected_signer_fingerprint).hex()
        except FormatError as exc:
            raise DecryptionError(str(exc)) from exc
    else:
        expected_signer_fp = None
    bundle_path = Path(bundle_path)
    if not bundle_path.is_file():
        raise DecryptionError(f"bundle does not exist: {bundle_path}")

    identity_fp = combined_fingerprint(identity.public_keys)
    with bundle_path.open("rb") as src:
        header = read_header(src)
        if not hmac.compare_digest(header.recipient_fp, identity_fp):
            raise DecryptionError("bundle recipient fingerprint does not match this identity")
        if header.kem == "ML-KEM-768":
            seed = identity.seeds["mlkem768"]
        elif header.kem == "ML-KEM-1024":
            seed = identity.seeds["mlkem1024"]
        else:
            raise DecryptionError(f"unsupported bundle KEM: {header.kem}")

        session_key = decapsulate(
            header.mlkem_ciphertext,
            header.ephemeral_public,
            header.session_id,
            header.kem,
            seed,
            identity.x25519_secret,
            header.recipient_fp,
        )

        if expected_signer_fp is not None:
            # Pinning is only applicable to v3 bundles that include a signer.
            if header.ed25519_public_key is None:
                raise DecryptionError(
                    "signer fingerprint pin provided but bundle has no Ed25519 signer"
                )
            # Compare the stored fingerprint (hex) with the expected one.
            if not hmac.compare_digest(
                key_fingerprint(header.ed25519_public_key), expected_signer_fp
            ):
                raise DecryptionError(
                    "signer fingerprint does not match the bundle's signer public key"
                )

        file_key = derive_file_key(
            session_key,
            header.session_id,
            header.recipient_fp,
            header.file_salt,
        )

        target = _output_target(bundle_path, Path(out_path), header)
        ensure_parent(target)
        if target.exists() and target.is_dir():
            raise DecryptionError(f"decryption output is a directory: {target}")
        if target.resolve() == bundle_path.resolve():
            raise DecryptionError("refusing to overwrite the input bundle")
        ensure_absent(target, force, what="decryption output")

        total = 0
        chunks = 0
        final_seen = False
        state = file_key
        content_hash = hashlib.sha256() if header.content_hash is not None else None
        all_plaintext = bytearray()
        signature_verified = False
        signer_public_key = header.ed25519_public_key
        with atomic_stream_writer(target, mode=0o600) as dst:
            while True:
                frame = src.read(CHUNK_FRAME.size)
                if not frame:
                    break
                if len(frame) != CHUNK_FRAME.size:
                    raise DecryptionError("bundle has a truncated chunk frame")
                ct_len, final_flag = CHUNK_FRAME.unpack(frame)
                if final_flag not in (0, 1):
                    raise DecryptionError("bundle has an invalid chunk final flag")
                if final_seen:
                    raise DecryptionError("bundle has data after the final chunk")
                if ct_len < 16:
                    raise DecryptionError("bundle has an invalid chunk length")
                if final_flag == 0 and ct_len != header.chunk_size + 16:
                    raise DecryptionError("bundle has an invalid non-final chunk length")
                if final_flag == 1 and ct_len > header.chunk_size + 16:
                    raise DecryptionError("bundle has an invalid final chunk length")

                ciphertext = src.read(ct_len)
                if len(ciphertext) != ct_len:
                    raise DecryptionError("bundle has a truncated chunk")
                index = chunks
                aad = header.raw + struct.pack(">QBI", index, final_flag, ct_len)
                chunk_key = _ratchet_chunk_key(state, index)
                try:
                    plaintext = AESGCM(chunk_key).decrypt(
                        _chunk_nonce(header.nonce_prefix, index),
                        ciphertext,
                        aad,
                    )
                except Exception as exc:
                    if index == 0:
                        raise KeyEstablishmentError(
                            "bundle key establishment failed: the hybrid session key "
                            "does not authenticate chunk 0. This is what a tampered "
                            "ML-KEM ciphertext looks like, because ML-KEM uses "
                            "implicit rejection and returns a pseudorandom key "
                            "instead of raising."
                        ) from exc
                    raise DecryptionError(f"chunk {index} failed authentication") from exc
                if len(plaintext) != ct_len - 16:
                    raise DecryptionError("bundle chunk decrypted to an invalid length")
                dst.write(plaintext)
                all_plaintext.extend(plaintext)
                if content_hash is not None:
                    content_hash.update(plaintext)
                total += len(plaintext)
                state = _ratchet_next(state, index)
                chunks += 1
                if final_flag:
                    final_seen = True
                    break

            if not final_seen:
                raise DecryptionError("bundle ended before the final chunk")
            if src.read(1):
                raise DecryptionError("bundle has trailing data after the final chunk")
            if total != header.plaintext_size:
                raise DecryptionError(
                    f"bundle plaintext size is {total}; header declares {header.plaintext_size}"
                )
            if content_hash is not None and not hmac.compare_digest(
                content_hash.digest(), header.content_hash
            ):
                raise DecryptionError(
                    "bundle content hash does not match the decrypted plaintext; "
                    "the bundle was tampered after encryption"
                )

            # Verify Ed25519 signature (sender authentication, v3 bundles)
            if header.ed25519_signature is not None and header.ed25519_public_key is not None:
                try:
                    public_key = Ed25519PublicKey.from_public_bytes(header.ed25519_public_key)
                    public_key.verify(header.ed25519_signature, bytes(all_plaintext))
                except Exception as exc:
                    raise DecryptionError(
                        "Ed25519 signature verification failed; the bundle was tampered or the sender's identity is unverified"
                    ) from exc
                signature_verified = True

    return DecryptResult(
        output=target,
        plaintext_size=total,
        chunks=chunks,
        kem=header.kem,
        session_id=header.session_id,
        filename=header.filename,
        signature_verified=signature_verified,
        signer_public_key=signer_public_key,
    )
