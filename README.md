# PQSeal

PQSeal is a Windows-friendly research prototype for hybrid post-quantum file
sealing. It combines ML-KEM-768/1024 with X25519, streams files through
AES-256-GCM with per-chunk key ratcheting, and includes self-consistent (but
unsigned) public-key exchange.

> **Research prototype.** PQSeal is not audited, production-ready, or a
> substitute for a vetted cryptographic library or protocol. See
> [Security model](#security-model).

## Highlights

- Hybrid ML-KEM-768/1024 + X25519 key establishment with no classical-only
  fallback.
- Streaming `.pqseal` bundles with chunked AES-256-GCM, per-chunk key
  ratcheting, and authenticated headers.
- Self-consistent `.pqsealkey` files with per-key and combined SHA-256
  fingerprints. These detect corruption, not substitution: authenticity
  requires an out-of-band fingerprint comparison (`--expect-fingerprint`).
- CLI for automation plus a numbered Windows menu for demonstrations.
- Fail-closed handling of tampered keys, bundles, and metadata.

## Requirements

- Windows 10/11 or Linux/macOS
- Python 3.13
- [`uv`](https://docs.astral.sh/uv/) (recommended) or another Python package
  installer

## Setup

Double-click `setup.bat`, or run:

```powershell
uv venv --python 3.13 .venv
uv pip install --python .venv\Scripts\python.exe -e ".[dev]"
```

## Quick start

```powershell
.venv\Scripts\pqseal keygen --out keys
.venv\Scripts\pqseal keyexport --from keys --out alice.pqsealkey
.venv\Scripts\pqseal keyimport alice.pqsealkey --out alice
.venv\Scripts\pqseal encrypt file.txt --to alice --out share.pqseal
.venv\Scripts\pqseal decrypt share.pqseal --identity keys --out restored
.venv\Scripts\pqseal inspect share.pqseal
.venv\Scripts\pqseal fingerprint alice
```

Double-click `PQSeal Menu.bat` for the interactive menu:

| Option | Action |
| --- | --- |
| 1 | Generate keypairs (ML-KEM + X25519) |
| 2 | Export `.pqsealkey` |
| 3 | Import `.pqsealkey` |
| 4 | Verify fingerprints |
| 5 | Encrypt a file |
| 6 | Decrypt a bundle |
| 7 | Inspect bundle header (no authentication) |
| 8 | Exit |

After every menu action the screen clears and the main menu returns with a
one-line status. The menu hides full command output; use the standalone commands
above when you need fingerprint values, header details, or output paths.

Menu encryption asks for an output folder and writes `<source-name>.pqseal`
inside it (`file.txt` becomes `file.txt.pqseal`). Menu decryption asks for an
output folder and restores the original filename stored in the bundle.

## Command reference

| Command | Purpose |
| --- | --- |
| `keygen --out DIR` | Generate ML-KEM-768, ML-KEM-1024, and X25519 keys plus `meta.json`. |
| `keyexport --from DIR --out FILE` | Export public keys to a self-consistent `.pqsealkey`. |
| `keyimport FILE --out DIR` | Verify and import a `.pqsealkey` as a public-only directory. |
| `fingerprint SOURCE` | Print per-key, combined, and short fingerprints. |
| `encrypt FILE --to SOURCE --out PATH` | Encrypt one file into a `.pqseal` bundle. `PATH` may be a file, or an existing folder (the bundle is named `<file>.pqseal`). |
| `decrypt FILE --identity DIR --out PATH` | Decrypt into a file or a directory. |
| `inspect FILE [--json]` | Inspect the authenticated bundle header without decrypting. |
| `bb84 --alice-keys DIR --bob-out DIR --mailbox DIR` | Run the BB84 key-sharing workflow. |
| `menu` | Start the interactive menu. |

Common options:

- `--kem auto|768|1024` selects the ML-KEM variant. `auto` currently selects
  ML-KEM-768.
- `--chunk-size BYTES` sets the plaintext chunk size; the default is 1 MiB and
  the maximum is 16 MiB.
- `--force` allows intentional replacement of existing outputs. Without it,
  PQSeal refuses to overwrite.

Use `--help` on any command for complete argument details.

## Storage formats

### Key directory

A generated identity contains six raw key files and one metadata file:

| File | Size | Contents |
| --- | --- | --- |
| `mlkem768.pub` | 1184 B | ML-KEM-768 public key |
| `mlkem768.sk` | 64 B | FIPS 203 seed |
| `mlkem1024.pub` | 1568 B | ML-KEM-1024 public key |
| `mlkem1024.sk` | 64 B | FIPS 203 seed |
| `x25519.pub` | 32 B | X25519 public key |
| `x25519.sk` | 32 B | X25519 private key |
| `meta.json` | JSON | Format tag, KEM list, version, and SHA-256 fingerprints |

Private files are written with `0o600` permissions where the platform supports
it. On Windows, access control is provided by the containing user-profile ACLs
on a best-effort basis.

### `.pqsealkey`

A compact JSON document containing the three public keys, each key's SHA-256
fingerprint, and a combined ordered fingerprint. Import recomputes every value,
so a corrupted key fails verification. The digests are unkeyed, so they prove
internal consistency only: an attacker who replaces every key and recomputes
every digest produces a file that imports cleanly. Compare the combined
fingerprint out of band and pass `--expect-fingerprint` on `keyimport` or
`encrypt` to pin the expected identity.

### `.pqseal`

A single-file binary streaming format:

- `PQSEAL1` magic and versioned header
- ML-KEM ciphertext and ephemeral X25519 public key
- session identifier, recipient fingerprint, file salt, and nonce prefix
- chunked AES-256-GCM ciphertext with authenticated chunk framing
- stored plaintext size and original filename

The header is visible without decrypting. The recipient fingerprint is bound
into the derived session and file keys, so a bundle for another identity is
rejected before plaintext is released.

## Security model

- **Hybrid, not negotiable.** Encryption requires both the ML-KEM and X25519
  shared secrets. There is no ML-KEM-only or X25519-only fallback.
- **Fail closed.** Invalid lengths, mismatched public/private keys, tampered
  headers, bad chunk authentication, truncation, trailing data, and wrong
  identities produce errors instead of plaintext.
- **Authenticity requires a second channel.** SHA-256 fingerprints are not
  signatures. Compare the short fingerprint out of band, or exchange keys
  through a trusted courier or verified channel.
- **Metadata is public.** KEM choice, recipient fingerprint, sizes, session id,
  and stored filename are readable without decryption.
- **No sender authentication.** A valid bundle proves knowledge of the
  recipient's public key, not the sender's identity.
- **No memory zeroization.** Python cannot guarantee that decrypted bytes or key
  material are erased from memory. Run the prototype on a trusted machine.
- **Windows ACL caveat.** `0o600` is best effort; Windows permissions are
  governed by filesystem ACLs.

## Testing

```powershell
.venv\Scripts\python.exe -m pytest
.venv\Scripts\ruff.exe check .
.venv\Scripts\ruff.exe format --check .
```

The suite covers key generation and tamper detection, key-file verification,
hybrid agreement, envelope round-trips, streaming chunk boundaries, malformed
bundle rejection, and CLI integration.

## Project layout

```text
pqseal/
  cli.py           argparse commands and interactive menu
  combiner.py      ML-KEM + X25519 session-key combiner
  envelope.py      streaming .pqseal format
  errors.py        typed user-facing errors
  fingerprints.py  SHA-256 fingerprint helpers
  io.py            atomic IO, JSON, and filename safety
  keyfile.py       .pqsealkey export/import/verification
  keys.py          key generation and identity loading
  py.typed         PEP 561 typing marker
tests/             automated test suite
setup.bat          Windows environment setup
PQSeal Menu.bat    Windows menu launcher
```

## License

No license is granted. All rights are reserved by the author; this repository
is shared for thesis examination and peer review only. Add an explicit license
file before distributing or reusing the code.
