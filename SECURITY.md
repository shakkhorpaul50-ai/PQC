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

Out of scope by design, and already documented:

- Keyfiles are self-consistent but unsigned. Substitution is only detected
  when a fingerprint is pinned with `--expect-fingerprint`.
- No sender authentication, no forward secrecy across bundles, and no memory
  zeroization.

## Supported versions

Only the current `main` branch is supported. There are no backports.
