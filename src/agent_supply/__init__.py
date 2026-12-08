"""agent-supply: static supply-chain audit and HMAC signing for agent skills."""

from __future__ import annotations

from .audit import audit_manifest
from .crypto import (
    Signature,
    SignatureFormatError,
    SigningError,
    VerificationResult,
    create_signature,
    load_signature,
    sign_manifest,
    verify_manifest,
    verify_signature,
)
from .models import (
    AuditFinding,
    AuditReport,
    SkillManifest,
    SkillPermissions,
    compute_manifest_digest,
)
from .parse import (
    ManifestError,
    load_manifest,
    parse_manifest,
    parse_manifest_bytes,
)

__version__ = "0.1.0"

__all__ = [
    "AuditFinding",
    "AuditReport",
    "ManifestError",
    "Signature",
    "SignatureFormatError",
    "SigningError",
    "SkillManifest",
    "SkillPermissions",
    "VerificationResult",
    "__version__",
    "audit_manifest",
    "compute_manifest_digest",
    "create_signature",
    "load_manifest",
    "load_signature",
    "parse_manifest",
    "parse_manifest_bytes",
    "sign_manifest",
    "verify_manifest",
    "verify_signature",
]
