# Security Policy

PQSeal is a research prototype. It is **not** audited and must not protect
real secrets. See the security model in `README.md` before using it.

## Reporting a vulnerability

Open a private security advisory on the project's repository, or contact the
maintainer directly. Please include:

- the affected version or commit,
- a minimal reproduction,
- the impact you believe it has.

Do not open a public issue for a suspected vulnerability before it has been
triaged.

## Scope

In scope:

- `.pqseal` bundle format: header parsing, chunk framing, authentication.
- Hybrid session-key derivation (ML-KEM + X25519).
- `.pqsealkey` parsing and fingerprint handling.
- Persistent Ed25519 signer keypair generation, loading, and fingerprint verification.

Out of scope by design, and already documented:

- Keyfiles are self-consistent but unsigned. Substitution is only detected
  when a fingerprint is pinned with `--expect-fingerprint`.
- Sender authentication is provided per bundle by an Ed25519 signature of the
  plaintext. Two modes exist:
  - **Ephemeral (default):** fresh signing keypair per file; the public key and
    signature are sealed inside the bundle. This provides per-bundle integrity
    and transit safety but no cross-bundle identity attribution. The receiver
    knows the plaintext was signed before encryption, but cannot link it to a
    known sender without an out-of-band binding.
  - **Persistent (via `--signer`):** a long-lived Ed25519 signing keypair. Its
    public key travels in the bundle and its SHA-256 fingerprint can be pinned
    out-of-band on the receiver side with `--expect-signer-fingerprint`. When
    the pin matches, the receiver knows the signature was made by the specific
    pinned signer — a third party who had access to the plaintext cannot forge
    this.
  There is no forward secrecy across bundles and no memory zeroization.

## Supported versions

Only the current `main` branch is supported. There are no backports.
