"""Command-line interface and interactive Windows-friendly menu."""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from .envelope import (
    DEFAULT_CHUNK_SIZE,
    decrypt_file,
    encrypt_file,
    read_header_from_path,
)
from .errors import PQSealError
from .fingerprints import (
    KEY_ORDER,
    fingerprint_dict,
    format_fingerprint,
    key_fingerprint,
    short_fingerprint,
)
from .keyfile import export_keyfile, fingerprint_source, import_keyfile, load_recipient_source
from .keys import (
    KEY_SPECS,
    SIGNER_PUB_FILE,
    generate_key_directory,
    generate_signer_keypair,
    load_identity,
    load_signer_keypair,
    normalize_kem,
)
from .version import __version__


def _print_warnings(warnings: Sequence[str]) -> None:
    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)


def _print_fingerprints(public_keys: dict[str, bytes]) -> None:
    fingerprints = fingerprint_dict(public_keys)
    for name in KEY_ORDER:
        print(f"{name} fingerprint: {format_fingerprint(fingerprints[name])}")
    print(f"combined fingerprint: {format_fingerprint(fingerprints['combined'])}")
    print(f"short fingerprint: {short_fingerprint(fingerprints['combined'])}")


def _resolve_kem(value: str) -> str:
    if value == "auto":
        return "ML-KEM-768"
    return normalize_kem(value)


def cmd_keygen(args: argparse.Namespace) -> int:
    info = generate_key_directory(Path(args.out), force=args.force)
    print(f"key directory: {info.directory.resolve()}")
    for name in KEY_ORDER:
        print(f"{KEY_SPECS[name].pub_file:16s} {len(info.public_keys[name])}")
    _print_fingerprints(info.public_keys)
    print("private files are required for decryption; share only .pub files or a .pqsealkey")
    return 0


def cmd_keyexport(args: argparse.Namespace) -> int:
    obj, public_keys, warnings = export_keyfile(
        Path(args.source),
        Path(args.out),
        force=args.force,
    )
    print(f"pqsealkey: {Path(args.out).resolve()}")
    print(f"created_unix: {obj.get('created_unix')}")
    _print_fingerprints(public_keys)
    _print_warnings(warnings)
    return 0


def cmd_keyimport(args: argparse.Namespace) -> int:
    meta, public_keys, warnings = import_keyfile(
        Path(args.keyfile),
        Path(args.out),
        force=args.force,
        expect_fingerprint=args.expect_fingerprint,
    )
    print(f"public key directory: {Path(args.out).resolve()}")
    print(f"imported_unix: {meta.get('imported_unix')}")
    _print_fingerprints(public_keys)
    _print_warnings(warnings)
    return 0


def cmd_fingerprint(args: argparse.Namespace) -> int:
    report = fingerprint_source(Path(args.source))
    print(f"source: {report.source.resolve()}")
    print(f"kind: {report.kind}")
    for name in KEY_ORDER:
        digest = report.fingerprints[name]
        print(f"{name}: {format_fingerprint(digest)} ({short_fingerprint(digest)})")
    combined = report.fingerprints["combined"]
    print(f"combined: {format_fingerprint(combined)}")
    print(f"short combined: {short_fingerprint(combined)}")
    _print_warnings(report.warnings)
    return 0


def cmd_signer(args: argparse.Namespace) -> int:
    info = generate_signer_keypair(Path(args.out), force=args.force)
    print(f"signer directory: {info.directory.resolve()}")
    print(f"signer public key: {info.public_key.hex()}")
    print(f"signer fingerprint: {format_fingerprint(info.fingerprint)}")
    print(f"signer short fingerprint: {short_fingerprint(info.fingerprint)}")
    print(
        "Share the fingerprint out-of-band; use --expect-signer-fingerprint on decrypt to pin it."
    )
    _print_warnings(info.warnings)
    return 0


def _resolve_signer_path(value: str) -> Path:
    """Accept a signer directory, or one of its files (``*.signer.sk``/``*.signer.pub``/``meta.json``),
    and resolve to the directory that actually holds the keypair.

    Mirrors the ".pqsealkey auto-suffix" behaviour: give the thing you see in
    Explorer and the tool finds the signer home from it.
    """
    path = Path(value)
    if path.is_dir():
        return path
    if path.is_file():
        # Pointing at a signer file (the common case: user typed the .sk they
        # saw in File Manager) — resolve to its parent directory.
        return path.parent
    return path


def _expect_signer_fingerprint_value(value: str) -> str:
    """Accept any of: a signer directory, a ``*.signer.pub`` file, or a raw
    64-character hex fingerprint, and resolve it to the hex fingerprint the
    decrypt pin actually checks.

    This lets a receiver "identify the sender" by pointing at the public key
    file they obtained from the sender out-of-band — no manual hashing needed.
    """
    path = Path(value)
    if path.is_file() or path.is_dir():
        signer_dir = _resolve_signer_path(value)
        pub = signer_dir / SIGNER_PUB_FILE
        if pub.is_file():
            # Compute the fingerprint from the public key file.
            return key_fingerprint(pub.read_bytes())
        # If it's a directory without a signer pub file, fall through and let
        # the hex path raise a clear error.
    # Treat as a raw hex fingerprint (validate length; fingerprint_bytes does
    # the actual validation on the decrypt side).
    return value


def cmd_encrypt(args: argparse.Namespace) -> int:
    recipient_keys, _meta, warnings = load_recipient_source(Path(args.to))
    kem = _resolve_kem(args.kem)
    signer = load_signer_keypair(_resolve_signer_path(args.signer)) if args.signer else None
    result = encrypt_file(
        Path(args.file),
        Path(args.out),
        recipient_keys,
        kem=kem,
        chunk_size=args.chunk_size,
        force=args.force,
        expect_fingerprint=args.expect_fingerprint,
        signer=signer,
    )
    print(f"bundle: {result.bundle.resolve()}")
    print(f"kem: {result.kem}" + (" (auto)" if args.kem == "auto" else ""))
    print(f"plaintext bytes: {result.plaintext_size}")
    print(f"chunks: {result.chunks}")
    print(f"session id: {result.session_id.hex()}")
    print(f"recipient short fingerprint: {short_fingerprint(result.recipient_fp)}")
    if signer:
        print(
            "signed: Ed25519 (persistent signer; "
            f"fingerprint: {short_fingerprint(signer.fingerprint)})"
        )
    else:
        print(
            "signed: Ed25519 (ephemeral per-file signing key; "
            "signature and public key are sealed inside the bundle)"
        )
    _print_warnings(warnings)
    return 0


def cmd_decrypt(args: argparse.Namespace) -> int:
    identity = load_identity(Path(args.identity))
    expect_fp = (
        _expect_signer_fingerprint_value(args.expect_signer_fingerprint)
        if args.expect_signer_fingerprint
        else None
    )
    result = decrypt_file(
        Path(args.bundle),
        identity,
        Path(args.out),
        force=args.force,
        expected_signer_fingerprint=expect_fp,
    )
    print(f"output: {result.output.resolve()}")
    print(f"plaintext bytes: {result.plaintext_size}")
    print(f"chunks: {result.chunks}")
    print(f"kem: {result.kem}")
    print(f"session id: {result.session_id.hex()}")
    print(f"stored filename: {result.filename or '(none)'}")
    if result.signature_verified:
        signer_fp = (
            short_fingerprint(key_fingerprint(result.signer_public_key))
            if result.signer_public_key
            else "unknown"
        )
        print(
            "signature: Ed25519 verified OK "
            f"(signer public key: {result.signer_public_key.hex()[:16]}…, "
            f"fingerprint: {signer_fp})"
        )
        if args.expect_signer_fingerprint:
            print("signer fingerprint pin: MATCHED")
    else:
        print("signature: none (legacy v1/v2 bundle)")
    _print_warnings(identity.warnings)
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    header = read_header_from_path(Path(args.bundle))
    data = {
        "format": f"pqseal-bundle-v{header.version}",
        "magic": "PQSEAL1",
        "version": header.version,
        "flags": header.flags,
        "kem": header.kem,
        "session_id": header.session_id.hex(),
        "recipient_fingerprint": header.recipient_fp,
        "recipient_short_fingerprint": short_fingerprint(header.recipient_fp),
        "mlkem_ciphertext_bytes": len(header.mlkem_ciphertext),
        "ephemeral_public_hex": header.ephemeral_public.hex(),
        "file_salt_hex": header.file_salt.hex(),
        "nonce_prefix_hex": header.nonce_prefix.hex(),
        "chunk_size": header.chunk_size,
        "plaintext_size": header.plaintext_size,
        "filename": header.filename,
        "header_bytes": len(header.raw),
    }
    if header.content_hash is not None:
        data["content_hash"] = header.content_hash.hex()
    if header.ed25519_public_key is not None:
        data["ed25519_signer_public_key"] = header.ed25519_public_key.hex()
        data["ed25519_signer_public_key_short"] = short_fingerprint(header.ed25519_public_key.hex())
    if header.ed25519_signature is not None:
        data["ed25519_signature"] = header.ed25519_signature.hex()
    if args.json:
        print(json.dumps(data, indent=2, sort_keys=True))
        return 0
    print(f"bundle: {Path(args.bundle).resolve()}")
    print(f"version: {data['version']}")
    print(f"kem: {data['kem']}")
    print(f"session id: {data['session_id']}")
    print(f"recipient fingerprint: {data['recipient_fingerprint']}")
    print(f"recipient short: {data['recipient_short_fingerprint']}")
    print(f"mlkem ciphertext bytes: {data['mlkem_ciphertext_bytes']}")
    print(f"ephemeral public: {data['ephemeral_public_hex']}")
    print(f"file salt: {data['file_salt_hex']}")
    print(f"nonce prefix: {data['nonce_prefix_hex']}")
    print(f"chunk size: {data['chunk_size']}")
    print(f"plaintext bytes: {data['plaintext_size']}")
    print(f"stored filename: {data['filename'] or '(none)'}")
    print(f"header bytes: {data['header_bytes']}")
    if header.content_hash is not None:
        print(f"content hash: {data['content_hash']}")
    if header.ed25519_public_key is not None:
        print(f"ed25519 signer public key: {data['ed25519_signer_public_key']}")
        print(f"ed25519 signer short: {data['ed25519_signer_public_key_short']}")
    if header.ed25519_signature is not None:
        print(f"ed25519 signature: {data['ed25519_signature']}")
    return 0


def _prompt(label: str, default: str | None = None) -> str:
    suffix = f" [{default}]" if default else ""
    value = input(f"{label}{suffix}: ").strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1].strip()
    if value:
        return value
    if default is not None:
        return default
    raise ValueError(f"{label} is required")


def _confirm(label: str, *, default: bool = False) -> bool:
    answer = input(f"{label} [{'Y/n' if default else 'y/N'}]: ").strip().lower()
    if not answer:
        return default
    return answer in {"y", "yes"}


def _force_if_exists(paths: Sequence[Path], label: str) -> bool:
    if any(path.exists() or path.is_symlink() for path in paths):
        return _confirm(label, default=False)
    return False


@dataclass(frozen=True)
class MenuOutcome:
    code: int
    warnings: int
    error: str
    note: str = ""


def _run(args: list[str]) -> MenuOutcome:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(args)

    captured_err = stderr.getvalue()
    warnings = sum(line.startswith("warning:") for line in captured_err.splitlines())
    if code == 0:
        note = ""
        for line in stdout.getvalue().splitlines():
            if line.startswith("signed: "):
                note = "Ed25519 signed"
            elif line.startswith("signature: "):
                if "verified OK" in line:
                    note = "Ed25519 signature verified"
                else:
                    note = "no Ed25519 signature (legacy bundle)"
            elif line.startswith("ed25519 signature:"):
                note = "Ed25519 signature present in header"
        return MenuOutcome(0, warnings, "", note)

    error = next(
        (
            line.removeprefix("error:").strip()
            for line in captured_err.splitlines()
            if line.startswith("error:")
        ),
        "",
    )
    if not error:
        output_lines = stdout.getvalue().strip().splitlines()
        error = output_lines[-1] if output_lines else f"command failed with exit code {code}"
    return MenuOutcome(code, warnings, error)


def _menu_keygen() -> MenuOutcome:
    out = _prompt("Key directory", "keys")
    force = _force_if_exists([Path(out)], "Key directory exists; overwrite key files?")
    args = ["keygen", "--out", out]
    if force:
        args.append("--force")
    return _run(args)


def _menu_keyexport() -> MenuOutcome:
    source = _prompt("Source key directory", "keys")
    folder = _prompt("Output folder", ".")
    base = _prompt("Output key name", "alice")
    filename = base if base.endswith(".pqsealkey") else base + ".pqsealkey"
    out = Path(folder) / filename
    force = _force_if_exists([out], "Output exists; overwrite .pqsealkey?")
    args = ["keyexport", "--from", source, "--out", str(out)]
    if force:
        args.append("--force")
    return _run(args)


def _menu_keyimport() -> MenuOutcome:
    keyfile = _prompt("Key file", "alice.pqsealkey")
    out = _prompt("Destination public-key directory", "alice")
    force = _force_if_exists([Path(out)], "Destination exists; overwrite public keys?")
    args = ["keyimport", keyfile, "--out", out]
    if force:
        args.append("--force")
    return _run(args)


def _menu_fingerprint() -> MenuOutcome:
    source = _prompt("Key directory or .pqsealkey", "keys")
    return _run(["fingerprint", source])


def _menu_signer() -> MenuOutcome:
    out = _prompt("Signer directory", "signer")
    force = _force_if_exists([Path(out)], "Signer directory exists; overwrite?")
    args = ["signer", "--out", out]
    if force:
        args.append("--force")
    return _run(args)


def _menu_encrypt() -> MenuOutcome:
    file = _prompt("File to encrypt")
    to = _prompt("Recipient key directory or .pqsealkey", "alice")
    folder = _prompt("Output folder")
    kem = _prompt("KEM (auto/768/1024)", "auto")
    # Optional: persistent signer
    use_signer = _confirm("Use persistent Ed25519 signer?", default=False)
    signer_path = None
    if use_signer:
        signer_path = _prompt("Signer directory", "signer")
    bundle = Path(folder) / (Path(file).name + ".pqseal")
    force = _force_if_exists([bundle], "Bundle exists; overwrite?")
    args = ["encrypt", file, "--to", to, "--out", str(bundle), "--kem", kem]
    if signer_path:
        args.extend(["--signer", signer_path])
    if force:
        args.append("--force")
    return _run(args)


def _menu_decrypt() -> MenuOutcome:
    bundle = _prompt("Bundle to decrypt")
    identity = _prompt("Private key directory", "keys")
    folder = _prompt("Output folder")
    header = read_header_from_path(Path(bundle))
    target = Path(folder) / (header.filename or "restored.bin")
    force = _force_if_exists([target], "Output file exists; overwrite?")
    # Optional: expect-signer-fingerprint pin
    expect_signer = None
    if header.ed25519_public_key is not None:
        pin = _confirm(
            "Pin the sender's signer fingerprint? (requires --expect-signer-fingerprint)",
            default=False,
        )
        if pin:
            expect_signer = _prompt("Signer .pub file, signer folder, or hex fingerprint")
    args = ["decrypt", bundle, "--identity", identity, "--out", str(target)]
    if expect_signer:
        args.extend(["--expect-signer-fingerprint", expect_signer])
    if force:
        args.append("--force")
    return _run(args)


def _menu_inspect() -> MenuOutcome:
    bundle = _prompt("Bundle to inspect")
    return _run(["inspect", bundle])


@dataclass(frozen=True)
class MenuEntry:
    number: str
    label: str
    summary: str = ""
    handler: Callable[[], MenuOutcome] | None = None
    section: str = ""


MENU_ENTRIES = (
    MenuEntry(
        "1",
        "Generate keypairs (ML-KEM + X25519)",
        "Key generation",
        _menu_keygen,
        "KEYS",
    ),
    MenuEntry(
        "2",
        "Export .pqsealkey",
        "Key export",
        _menu_keyexport,
        "KEYS",
    ),
    MenuEntry(
        "3",
        "Import .pqsealkey",
        "Key import",
        _menu_keyimport,
        "KEYS",
    ),
    MenuEntry(
        "4",
        "Verify fingerprints",
        "Fingerprint verification",
        _menu_fingerprint,
        "KEYS",
    ),
    MenuEntry(
        "5",
        "Generate persistent Ed25519 signer",
        "Signer generation",
        _menu_signer,
        "KEYS",
    ),
    MenuEntry(
        "6",
        "Encrypt a file (Ed25519-signed)",
        "Encryption",
        _menu_encrypt,
        "FILES",
    ),
    MenuEntry(
        "7",
        "Decrypt a bundle (verify signature)",
        "Decryption",
        _menu_decrypt,
        "FILES",
    ),
    MenuEntry(
        "8",
        "Inspect bundle header & signature",
        "Header inspection",
        _menu_inspect,
        "FILES",
    ),
    MenuEntry("9", "Exit"),
)
MENU_BY_NUMBER = {entry.number: entry for entry in MENU_ENTRIES}


def _clear_screen() -> None:
    if not sys.stdout.isatty():
        return
    if os.name == "nt":
        os.system("cls")
    else:
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()


def _outcome_status(entry: MenuEntry, outcome: MenuOutcome) -> str:
    if outcome.code != 0:
        return f"{entry.summary} failed: {outcome.error}"
    extras = []
    if outcome.warnings:
        noun = "warning" if outcome.warnings == 1 else "warnings"
        extras.append(f"{outcome.warnings} {noun}")
    if outcome.note:
        extras.append(outcome.note)
    suffix = f" ({', '.join(extras)})" if extras else ""
    return f"{entry.summary} complete{suffix}."


def _render_menu(status: str) -> None:
    _clear_screen()
    title = f"PQSeal {__version__} - post-quantum file sealing"
    print(title)
    print("-" * len(title))
    section = None
    for entry in MENU_ENTRIES:
        if entry.section and entry.section != section:
            section = entry.section
            print()
            print(f"  {section}")
        print(f"    {entry.number}) {entry.label}")
    if status:
        print()
        print(f"  Status: {status}")
    print()


def cmd_menu(_args: argparse.Namespace | None = None) -> int:
    status = ""
    while True:
        _render_menu(status)
        try:
            choice = input("Select option [1-9]: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting.")
            return 0
        if choice in {"9", "q", "quit", "exit"}:
            print("Goodbye.")
            return 0
        entry = MENU_BY_NUMBER.get(choice)
        if entry is None or entry.handler is None:
            status = "Invalid option; choose 1-8."
            continue
        try:
            outcome = entry.handler()
        except (EOFError, KeyboardInterrupt):
            status = f"{entry.summary} cancelled."
        except (PQSealError, OSError, ValueError) as exc:
            status = f"{entry.summary} failed: {exc}"
        else:
            status = _outcome_status(entry, outcome)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqseal",
        description="PQSeal: hybrid ML-KEM + X25519 streaming file sealing.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    keygen = subparsers.add_parser("keygen", help="generate the three keypairs")
    keygen.add_argument("--out", default="keys", help="output key directory (default: keys)")
    keygen.add_argument("--force", action="store_true", help="overwrite existing key files")
    keygen.set_defaults(func=cmd_keygen)

    keyexport = subparsers.add_parser("keyexport", help="export public keys to .pqsealkey")
    keyexport.add_argument("--from", dest="source", required=True, help="source key directory")
    keyexport.add_argument("--out", required=True, help="output .pqsealkey path")
    keyexport.add_argument("--force", action="store_true", help="overwrite output")
    keyexport.set_defaults(func=cmd_keyexport)

    keyimport = subparsers.add_parser("keyimport", help="import and verify a .pqsealkey")
    keyimport.add_argument("keyfile", help=".pqsealkey file")
    keyimport.add_argument("--out", required=True, help="output public-key directory")
    keyimport.add_argument("--force", action="store_true", help="overwrite output")
    keyimport.add_argument(
        "--expect-fingerprint",
        default=None,
        help="abort unless the imported combined fingerprint matches this value",
    )
    keyimport.set_defaults(func=cmd_keyimport)

    fingerprint = subparsers.add_parser("fingerprint", help="print key fingerprints")
    fingerprint.add_argument("source", help="key directory or .pqsealkey")
    fingerprint.set_defaults(func=cmd_fingerprint)

    signer = subparsers.add_parser("signer", help="generate a persistent Ed25519 signer")
    signer.add_argument("--out", default="signer", help="output signer directory (default: signer)")
    signer.add_argument("--force", action="store_true", help="overwrite existing signer files")
    signer.set_defaults(func=cmd_signer)

    encrypt = subparsers.add_parser("encrypt", help="encrypt a file into a .pqseal bundle")
    encrypt.add_argument("file", help="file to encrypt")
    encrypt.add_argument("--to", required=True, help="recipient key directory or .pqsealkey")
    encrypt.add_argument(
        "--out",
        required=True,
        help="output .pqseal bundle path, or an existing folder to derive <file>.pqseal inside",
    )
    encrypt.add_argument(
        "--kem",
        default="auto",
        choices=("auto", "768", "1024", "ML-KEM-768", "ML-KEM-1024"),
        help="ML-KEM variant (default: auto -> ML-KEM-768)",
    )
    encrypt.add_argument(
        "--chunk-size",
        type=int,
        default=DEFAULT_CHUNK_SIZE,
        help=f"plaintext chunk size in bytes (default: {DEFAULT_CHUNK_SIZE})",
    )
    encrypt.add_argument("--force", action="store_true", help="overwrite output bundle")
    encrypt.add_argument(
        "--expect-fingerprint",
        default=None,
        help="abort unless the recipient combined fingerprint matches this value",
    )
    encrypt.add_argument(
        "--signer",
        default=None,
        help="sign with a persistent Ed25519 signer directory instead of an ephemeral key",
    )
    encrypt.set_defaults(func=cmd_encrypt)

    decrypt = subparsers.add_parser("decrypt", help="decrypt a .pqseal bundle")
    decrypt.add_argument("bundle", help=".pqseal bundle")
    decrypt.add_argument("--identity", required=True, help="private identity key directory")
    decrypt.add_argument("--out", required=True, help="output file or directory")
    decrypt.add_argument("--force", action="store_true", help="overwrite output")
    decrypt.add_argument(
        "--expect-signer-fingerprint",
        default=None,
        help=(
            "identify & pin the sender: abort unless the bundle's signer fingerprint matches. "
            "Accepts the signer .pub file (e.g. D:\\keys\\ed25519.signer.pub), the signer "
            "directory, or a raw 64-hex-character fingerprint."
        ),
    )
    decrypt.set_defaults(func=cmd_decrypt)

    inspect = subparsers.add_parser("inspect", help="inspect a bundle header")
    inspect.add_argument("bundle", help=".pqseal bundle")
    inspect.add_argument("--json", action="store_true", help="print JSON")
    inspect.set_defaults(func=cmd_inspect)

    menu = subparsers.add_parser("menu", help="run the interactive menu")
    menu.set_defaults(func=cmd_menu)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        return cmd_menu()
    try:
        return int(args.func(args))
    except PQSealError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
