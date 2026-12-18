"""Deterministic safety and routing checks for agent skill packs."""

from .provenance import (
    Attestation,
    FileHash,
    ProvenanceVerification,
    build_attestation,
    canonical_content_hash,
    verify_attestation,
)
from .revocation import RevocationEntry, RevocationRegistry, RevocationResult

__version__ = "0.1.0"
__all__ = [
    "Attestation",
    "FileHash",
    "ProvenanceVerification",
    "RevocationEntry",
    "RevocationRegistry",
    "RevocationResult",
    "__version__",
    "build_attestation",
    "canonical_content_hash",
    "verify_attestation",
]
