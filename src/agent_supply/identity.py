"""Publisher identity validation for DID-bound signatures."""

from __future__ import annotations

import re
from typing import Any

from .models import PayloadError

_DID_RE = re.compile(r"did:[a-z0-9]+:[A-Za-z0-9._:%-]+(?:/[A-Za-z0-9._~:%-]+)*\Z")
DID_MAX_LENGTH = 512


class PublisherIdentityError(PayloadError):
    """Raised when a publisher DID is malformed."""


def validate_publisher_did(value: Any) -> str:
    """Validate the subset of DID syntax used by agent-supply policies."""

    if not isinstance(value, str):
        raise PublisherIdentityError("publisher_did must be a string")
    if not value or len(value) > DID_MAX_LENGTH:
        raise PublisherIdentityError(f"publisher_did must be 1-{DID_MAX_LENGTH} characters")
    if value != value.strip():
        raise PublisherIdentityError("publisher_did must not have surrounding whitespace")
    if any(ord(character) < 0x21 or ord(character) == 0x7F for character in value):
        raise PublisherIdentityError("publisher_did contains control or whitespace characters")
    if not _DID_RE.fullmatch(value):
        raise PublisherIdentityError("publisher_did must match did:<method>:<identifier>")
    return value
