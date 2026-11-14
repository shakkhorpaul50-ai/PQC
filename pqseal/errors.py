"""Typed errors used by the PQSeal prototype."""


class PQSealError(Exception):
    """Base class for expected, user-facing PQSeal failures."""


class FormatError(PQSealError):
    """A file or protocol object has an invalid format."""


class KeyMaterialError(PQSealError):
    """Key material is missing, malformed, or inconsistent."""


class KeyExistsError(PQSealError):
    """An output exists and overwriting was not explicitly requested."""


class KeyMismatchError(KeyMaterialError):
    """Public and private key material do not belong together."""


class VerificationError(PQSealError):
    """A fingerprint or integrity check failed."""


class EncryptionError(PQSealError):
    """Encryption could not be completed safely."""


class DecryptionError(PQSealError):
    """Decryption failed authentication or format checks."""


class KeyEstablishmentError(DecryptionError):
    """The hybrid session key does not authenticate the bundle.

    Raised when the first chunk fails authentication, which is what an
    attacker-tampered ML-KEM ciphertext produces: ML-KEM decapsulation uses
    implicit rejection and returns a pseudorandom key instead of raising, so
    the failure surfaces here rather than inside the KEM.
    """
