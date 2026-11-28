"""Key generation and key-directory loading for PQSeal."""

from __future__ import annotations

import contextlib
import hmac
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
    MLKEM1024PrivateKey,
    MLKEM1024PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)

from .errors import FormatError, KeyExistsError, KeyMaterialError, KeyMismatchError
from .fingerprints import KEY_ORDER, combined_fingerprint, fingerprint_dict, key_fingerprint
from .io import (
    atomic_write,
    atomic_write_secret,
    read_exact,
    read_json_limited,
    write_json_atomic,
)
from .version import __version__

META_FORMAT = "pqseal-keys-v1"


@dataclass(frozen=True)
class KeySpec:
    name: str
    algorithm: str
    pub_file: str
    pub_len: int
    sk_file: str
    sk_len: int


KEY_SPECS: dict[str, KeySpec] = {
    "mlkem768": KeySpec("mlkem768", "ML-KEM-768", "mlkem768.pub", 1184, "mlkem768.sk", 64),
    "mlkem1024": KeySpec("mlkem1024", "ML-KEM-1024", "mlkem1024.pub", 1568, "mlkem1024.sk", 64),
    "x25519": KeySpec("x25519", "X25519", "x25519.pub", 32, "x25519.sk", 32),
}

PUBLIC_FILES = {name: spec.pub_file for name, spec in KEY_SPECS.items()}
SECRET_FILES = {name: spec.sk_file for name, spec in KEY_SPECS.items()}
EXPECTED_FILES = tuple(
    filename for spec in KEY_SPECS.values() for filename in (spec.pub_file, spec.sk_file)
)

KEM_BY_NAME = {"ML-KEM-768": 1, "ML-KEM-1024": 2}
KEM_NAME_BY_ID = {value: key for key, value in KEM_BY_NAME.items()}
KEM_CIPHERTEXT_LEN = {"ML-KEM-768": 1088, "ML-KEM-1024": 1568}
KEM_PUBLIC_LEN = {"ML-KEM-768": 1184, "ML-KEM-1024": 1568}
KEM_PRIVATE_SEED_LEN = {"ML-KEM-768": 64, "ML-KEM-1024": 64}

_KEM_ALIASES = {
    "768": "ML-KEM-768",
    "mlkem768": "ML-KEM-768",
    "ml-kem-768": "ML-KEM-768",
    "1024": "ML-KEM-1024",
    "mlkem1024": "ML-KEM-1024",
    "ml-kem-1024": "ML-KEM-1024",
}


def normalize_kem(value: str) -> str:
    if not isinstance(value, str):
        raise KeyMaterialError("KEM identifier must be text")
    text = value.strip()
    if text.upper() in KEM_BY_NAME:
        return text.upper()
    alias = _KEM_ALIASES.get(text.lower())
    if alias is None:
        raise KeyMaterialError(f"unsupported KEM: {value!r}")
    return alias


def kem_byte(kem: str) -> int:
    return KEM_BY_NAME[normalize_kem(kem)]


def kem_name_from_byte(value: int) -> str:
    try:
        return KEM_NAME_BY_ID[value]
    except KeyError as exc:
        raise KeyMaterialError(f"unknown KEM id byte: {value}") from exc


def _mlkem_private_class(kem: str):
    if normalize_kem(kem) == "ML-KEM-768":
        return MLKEM768PrivateKey
    return MLKEM1024PrivateKey


def _mlkem_public_class(kem: str):
    if normalize_kem(kem) == "ML-KEM-768":
        return MLKEM768PublicKey
    return MLKEM1024PublicKey


def kem_private_from_seed(kem: str, seed: bytes) -> object:
    canonical = normalize_kem(kem)
    if len(seed) != KEM_PRIVATE_SEED_LEN[canonical]:
        raise KeyMaterialError(
            f"{canonical} private seed must be {KEM_PRIVATE_SEED_LEN[canonical]} bytes"
        )
    try:
        return _mlkem_private_class(canonical).from_seed_bytes(seed)
    except Exception as exc:
        raise KeyMaterialError(f"could not load {canonical} private seed") from exc


def kem_public_from_bytes(kem: str, data: bytes) -> object:
    canonical = normalize_kem(kem)
    if len(data) != KEM_PUBLIC_LEN[canonical]:
        raise KeyMaterialError(f"{canonical} public key must be {KEM_PUBLIC_LEN[canonical]} bytes")
    try:
        return _mlkem_public_class(canonical).from_public_bytes(data)
    except Exception as exc:
        raise KeyMaterialError(f"could not load {canonical} public key") from exc


@dataclass(frozen=True)
class KeyDirectoryInfo:
    directory: Path
    public_keys: dict[str, bytes]
    meta: dict


@dataclass(frozen=True)
class Identity:
    directory: Path
    public_keys: dict[str, bytes]
    seeds: dict[str, bytes]
    x25519_secret: bytes
    meta: dict | None
    warnings: tuple[str, ...]


def validate_public_keys(keys: Mapping[str, bytes]) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    for name in KEY_ORDER:
        try:
            data = keys[name]
        except KeyError as exc:
            raise KeyMaterialError(f"missing public key: {name}") from exc
        if not isinstance(data, bytes):
            raise KeyMaterialError(f"public key {name} must be bytes")
        expected = KEM_PUBLIC_LEN[KEY_SPECS[name].algorithm] if name != "x25519" else 32
        if len(data) != expected:
            raise KeyMaterialError(f"public key {name} has {len(data)} bytes; expected {expected}")
        result[name] = data
    return result


def _build_meta(
    keys: Mapping[str, bytes],
    *,
    created_unix: int | None = None,
    public_only: bool = False,
    extra: Mapping[str, object] | None = None,
) -> dict:
    meta: dict = {
        "format": META_FORMAT,
        "created_unix": int(time.time() if created_unix is None else created_unix),
        "kems": ["ML-KEM-768", "ML-KEM-1024"],
        "classical": "X25519",
        "pqseal_version": __version__,
        "fingerprints": fingerprint_dict(keys),
    }
    if public_only:
        meta["public_only"] = True
    if extra:
        protected = {"format", "kems", "classical", "pqseal_version", "fingerprints"}
        for key, value in extra.items():
            if key not in protected:
                meta[key] = value
    return meta


def generate_key_directory(out_dir: Path, force: bool = False) -> KeyDirectoryInfo:
    out = Path(out_dir)
    if out.exists() and not out.is_dir():
        raise KeyMaterialError(f"key output is not a directory: {out}")
    expected = [out / name for name in EXPECTED_FILES]
    if any(path.exists() for path in expected) and not force:
        raise KeyExistsError(f"{out} already contains key material (use --force to overwrite)")

    k768 = MLKEM768PrivateKey.generate()
    seed768 = k768.private_bytes_raw()
    pub768 = k768.public_key().public_bytes_raw()

    k1024 = MLKEM1024PrivateKey.generate()
    seed1024 = k1024.private_bytes_raw()
    pub1024 = k1024.public_key().public_bytes_raw()

    xsk = X25519PrivateKey.generate()
    xsk_bytes = xsk.private_bytes_raw()
    xpub = xsk.public_key().public_bytes_raw()

    public_keys = validate_public_keys({"mlkem768": pub768, "mlkem1024": pub1024, "x25519": xpub})
    secrets = {"mlkem768": seed768, "mlkem1024": seed1024}
    if len(seed768) != 64 or len(seed1024) != 64 or len(xsk_bytes) != 32:
        raise KeyMaterialError("generated secret key has an unexpected size")

    out.mkdir(parents=True, exist_ok=True)
    created: list[Path] = []
    try:
        for name in KEY_ORDER:
            pub_path = out / PUBLIC_FILES[name]
            if not pub_path.exists():
                created.append(pub_path)
            atomic_write(pub_path, public_keys[name], mode=0o644)

        for name in ("mlkem768", "mlkem1024"):
            sk_path = out / SECRET_FILES[name]
            if not sk_path.exists():
                created.append(sk_path)
            atomic_write_secret(sk_path, secrets[name])

        xsk_path = out / SECRET_FILES["x25519"]
        if not xsk_path.exists():
            created.append(xsk_path)
        atomic_write_secret(xsk_path, xsk_bytes)

        meta = _build_meta(public_keys)
        meta_path = out / "meta.json"
        if not meta_path.exists():
            created.append(meta_path)
        write_json_atomic(meta_path, meta, mode=0o644)
    except BaseException:
        if not force:
            for path in created:
                with contextlib.suppress(OSError):
                    path.unlink(missing_ok=True)
        raise

    return KeyDirectoryInfo(out, public_keys, meta)


def _verify_meta_fingerprints(
    meta: dict,
    public_keys: Mapping[str, bytes],
    warnings: list[str],
) -> None:
    fingerprints = meta.get("fingerprints")
    if not fingerprints:
        warnings.append("legacy key directory: meta.json has no public-key fingerprints")
        return
    if not isinstance(fingerprints, dict):
        raise FormatError("meta.json fingerprints must be an object")

    for name in KEY_ORDER:
        recorded = fingerprints.get(name)
        if recorded is None:
            warnings.append(f"meta.json has no fingerprint for {name}")
            continue
        if not isinstance(recorded, str):
            raise FormatError(f"meta.json fingerprint for {name} is not text")
        actual = key_fingerprint(public_keys[name])
        if not hmac.compare_digest(recorded.lower(), actual):
            raise KeyMismatchError(
                f"public key {name} does not match the fingerprint recorded in meta.json"
            )

    recorded_combined = fingerprints.get("combined")
    if recorded_combined is None:
        warnings.append("meta.json has no combined fingerprint")
        return
    if not isinstance(recorded_combined, str):
        raise FormatError("meta.json combined fingerprint is not text")
    actual_combined = combined_fingerprint(public_keys)
    if not hmac.compare_digest(recorded_combined.lower(), actual_combined):
        raise KeyMismatchError(
            "combined public-key fingerprint does not match the value recorded in meta.json"
        )


def load_public_keys(directory: Path) -> tuple[dict[str, bytes], dict | None, list[str]]:
    directory = Path(directory)
    if not directory.is_dir():
        raise KeyMaterialError(f"key directory does not exist: {directory}")

    public_keys: dict[str, bytes] = {}
    for name in KEY_ORDER:
        spec = KEY_SPECS[name]
        public_keys[name] = read_exact(
            directory / spec.pub_file,
            spec.pub_len,
            label=f"public key {name}",
        )

    warnings: list[str] = []
    meta_path = directory / "meta.json"
    meta: dict | None = None
    if meta_path.exists() or meta_path.is_symlink():
        raw_meta = read_json_limited(meta_path, max_size=64 * 1024, label="meta.json")
        if not isinstance(raw_meta, dict):
            raise FormatError("meta.json must contain a JSON object")
        meta = raw_meta
        if meta.get("format") != META_FORMAT:
            warnings.append(f"meta.json format is {meta.get('format')!r}; expected {META_FORMAT!r}")
        _verify_meta_fingerprints(meta, public_keys, warnings)
    else:
        warnings.append("key directory has no meta.json; fingerprints were not verified")

    return public_keys, meta, warnings


def load_identity(directory: Path) -> Identity:
    directory = Path(directory)
    public_keys, meta, warnings = load_public_keys(directory)
    if meta is not None and meta.get("public_only") is True:
        raise KeyMaterialError(
            f"{directory} is a public-only key directory and cannot decrypt bundles"
        )

    seeds: dict[str, bytes] = {}
    for name in ("mlkem768", "mlkem1024"):
        spec = KEY_SPECS[name]
        seeds[name] = read_exact(
            directory / spec.sk_file,
            spec.sk_len,
            label=f"private key {name}",
        )

    x25519_secret = read_exact(
        directory / SECRET_FILES["x25519"],
        32,
        label="private key x25519",
    )

    for name in ("mlkem768", "mlkem1024"):
        expected_algorithm = KEY_SPECS[name].algorithm
        derived = kem_private_from_seed(expected_algorithm, seeds[name])
        derived_public = derived.public_key().public_bytes_raw()
        if not hmac.compare_digest(derived_public, public_keys[name]):
            raise KeyMismatchError(
                f"{name} private seed does not match {PUBLIC_FILES[name]}; refusing to decrypt"
            )

    try:
        x_private = X25519PrivateKey.from_private_bytes(x25519_secret)
        derived_x_public = x_private.public_key().public_bytes_raw()
    except Exception as exc:
        raise KeyMaterialError("could not load the X25519 private key") from exc
    if not hmac.compare_digest(derived_x_public, public_keys["x25519"]):
        raise KeyMismatchError("x25519 private key does not match x25519.pub; refusing to decrypt")

    return Identity(
        directory=directory,
        public_keys=public_keys,
        seeds=seeds,
        x25519_secret=x25519_secret,
        meta=meta,
        warnings=tuple(warnings),
    )


def write_public_key_directory(
    out_dir: Path,
    keys: Mapping[str, bytes],
    *,
    force: bool = False,
    created_unix: int | None = None,
    source: str | None = None,
    extra: Mapping[str, object] | None = None,
) -> dict:
    out = Path(out_dir)
    public_keys = validate_public_keys(keys)
    if out.exists() and not out.is_dir():
        raise KeyMaterialError(f"public key output is not a directory: {out}")

    if out.is_dir():
        if any((out / filename).exists() for filename in SECRET_FILES.values()):
            raise KeyMaterialError(
                f"{out} contains private key material; refusing to overwrite an identity"
            )
        if any(out.iterdir()) and not force:
            raise KeyExistsError(f"{out} is not empty (use --force to overwrite public key files)")
    else:
        out.mkdir(parents=True, exist_ok=True)

    for name in KEY_ORDER:
        atomic_write(out / PUBLIC_FILES[name], public_keys[name], mode=0o644)

    metadata_extra: dict[str, object] = {}
    if source is not None:
        metadata_extra["source"] = source
    if extra:
        metadata_extra.update(extra)
    meta = _build_meta(
        public_keys,
        created_unix=created_unix,
        public_only=True,
        extra=metadata_extra,
    )
    write_json_atomic(out / "meta.json", meta, mode=0o644)
    return meta


# --- Persistent Ed25519 signer keypair --------------------------------------
#
# The signer is deliberately kept OUT of the recipient identity: it is not in
# KEY_SPECS, KEY_ORDER, or the combined fingerprint, so adding or replacing a
# signing key never invalidates existing key directories or .pqsealkey files.
# The signer public key travels in the bundle header's 32-byte
# ed25519_public_key field, and receivers pin it out-of-band via
# --expect-signer-fingerprint (SHA-256 of the 32-byte public key).

SIGNER_META_FORMAT = "pqseal-signer-v1"
SIGNER_SEED_LEN = 32
SIGNER_PUB_LEN = 32
SIGNER_SEED_FILE = "ed25519.signer.sk"
SIGNER_PUB_FILE = "ed25519.signer.pub"
SIGNER_META_PATH = "meta.json"


@dataclass(frozen=True)
class Signer:
    directory: Path
    private_key: Ed25519PrivateKey
    public_key: bytes
    fingerprint: str
    warnings: tuple[str, ...]


def generate_signer_keypair(out_dir: Path, force: bool = False) -> Signer:
    """Generate a persistent Ed25519 signer keypair.

    Writes ``ed25519.signer.sk`` (0o600), ``ed25519.signer.pub`` (0o644), and
    ``meta.json`` into ``out_dir``. The fingerprint printed is SHA-256 of the
    32-byte public key: exchange that value out-of-band and pin it on the
    receiver side with ``--expect-signer-fingerprint``.
    """
    out = Path(out_dir)
    if out.exists() and not out.is_dir():
        raise KeyMaterialError(f"signer output is not a directory: {out}")

    files = {
        "seed": out / SIGNER_SEED_FILE,
        "pub": out / SIGNER_PUB_FILE,
        "meta": out / SIGNER_META_PATH,
    }
    if any(path.exists() for path in files.values()) and not force:
        raise KeyExistsError(f"{out} already contains signer material (use --force to overwrite)")

    signing_key = Ed25519PrivateKey.generate()
    seed = signing_key.private_bytes_raw()
    public = signing_key.public_key().public_bytes_raw()
    if len(seed) != SIGNER_SEED_LEN or len(public) != SIGNER_PUB_LEN:
        raise KeyMaterialError("generated Ed25519 signer has an unexpected key size")

    meta = {
        "format": SIGNER_META_FORMAT,
        "created_unix": int(time.time()),
        "algorithm": "Ed25519",
        "fingerprint": key_fingerprint(public),
    }
    out.mkdir(parents=True, exist_ok=True)
    created = [path for path in files.values() if not path.exists()]
    try:
        atomic_write_secret(files["seed"], seed)
        atomic_write(files["pub"], public, mode=0o644)
        write_json_atomic(files["meta"], meta, mode=0o644)
    except BaseException:
        if not force:
            for path in created:
                with contextlib.suppress(OSError):
                    path.unlink(missing_ok=True)
        raise

    return Signer(out, signing_key, public, key_fingerprint(public), ())


def load_signer_keypair(directory: Path) -> Signer:
    """Load a signer directory; fail closed on any inconsistency.

    Verifies that the public key derives from the stored seed and that the
    meta fingerprint (when present) matches. Any mismatch is fatal: a signer
    whose public key does not match its secret would silently change the
    signature attribution of every bundle it produces.
    """
    directory = Path(directory)
    if not directory.is_dir():
        if directory.is_file():
            # User pointed at one of the signer files (.sk / .pub / meta.json)
            # instead of the folder that holds them. Point them at the parent.
            raise KeyMaterialError(
                f"signer path {directory} is a file, not a signer directory; "
                f"pass the folder that contains it ({directory.parent})"
            )
        raise KeyMaterialError(f"signer directory does not exist: {directory}")

    seed = read_exact(directory / SIGNER_SEED_FILE, SIGNER_SEED_LEN, label="signer seed")
    public = read_exact(directory / SIGNER_PUB_FILE, SIGNER_PUB_LEN, label="signer public key")

    warnings: list[str] = []
    try:
        private = Ed25519PrivateKey.from_private_bytes(seed)
        derived = private.public_key().public_bytes_raw()
    except Exception as exc:
        raise KeyMaterialError("could not load the Ed25519 signer private key") from exc
    if not hmac.compare_digest(derived, public):
        raise KeyMismatchError("signer public key does not match its seed; refusing to sign")

    meta_path = directory / SIGNER_META_PATH
    if meta_path.exists() or meta_path.is_symlink():
        meta = read_json_limited(meta_path, max_size=64 * 1024, label="signer meta.json")
        if not isinstance(meta, dict):
            raise FormatError("signer meta.json must contain a JSON object")
        if meta.get("format") != SIGNER_META_FORMAT:
            warnings.append(
                f"signer meta.json format is {meta.get('format')!r}; "
                f"expected {SIGNER_META_FORMAT!r}"
            )
        recorded = meta.get("fingerprint")
        if recorded is None:
            warnings.append("signer meta.json has no fingerprint")
        elif not isinstance(recorded, str):
            raise FormatError("signer meta.json fingerprint is not text")
        elif not hmac.compare_digest(recorded.lower(), key_fingerprint(public)):
            raise KeyMismatchError(
                "signer public key does not match the fingerprint recorded in meta.json"
            )
    else:
        warnings.append("signer directory has no meta.json; fingerprint was not verified")

    return Signer(directory, private, public, key_fingerprint(public), tuple(warnings))
