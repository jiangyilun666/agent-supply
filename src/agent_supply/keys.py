"""Ed25519 key-pair generation and JSON key-file handling."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .ed25519 import PUBLIC_KEY_SIZE, SEED_SIZE, generate_seed, public_key_from_seed
from .util import (
    DuplicateKeyError,
    EncodingError,
    atomic_write_text,
    b64url_decode,
    b64url_encode,
    loads_strict,
    sha256_hex,
)

PRIVATE_KEY_TYPE = "agent-supply-private-key"
PUBLIC_KEY_TYPE = "agent-supply-public-key"
KEY_VERSION = 1
KEY_ALGORITHM = "ed25519"
_PRIVATE_FIELDS = frozenset({"type", "version", "algorithm", "key_id", "public_key", "private_key"})
_PUBLIC_FIELDS = frozenset({"type", "version", "algorithm", "key_id", "public_key"})


class KeyFileError(ValueError):
    """Raised when a key file is missing, malformed, or inconsistent."""


@dataclass(frozen=True)
class PrivateKey:
    seed: bytes
    public_key: bytes
    key_id: str

    def public_identity(self) -> PublicKey:
        return PublicKey(public_key=self.public_key, key_id=self.key_id)


@dataclass(frozen=True)
class PublicKey:
    public_key: bytes
    key_id: str


@dataclass(frozen=True)
class KeyPairResult:
    private_key: PrivateKey
    public_key: PublicKey
    private_key_path: Path
    public_key_path: Path


def key_id_for(public_key: bytes) -> str:
    return "sha256:" + sha256_hex(public_key)


def default_public_key_path(private_key_path: str | Path) -> Path:
    path = Path(private_key_path)
    if path.suffix.lower() == ".key":
        return path.with_suffix(".pub")
    return Path(str(path) + ".pub")


def create_keypair() -> tuple[PrivateKey, PublicKey]:
    seed = generate_seed()
    public_key = public_key_from_seed(seed)
    key_id = key_id_for(public_key)
    private = PrivateKey(seed=seed, public_key=public_key, key_id=key_id)
    return private, PublicKey(public_key=public_key, key_id=key_id)


def _private_payload(key: PrivateKey) -> dict[str, Any]:
    return {
        "type": PRIVATE_KEY_TYPE,
        "version": KEY_VERSION,
        "algorithm": KEY_ALGORITHM,
        "key_id": key.key_id,
        "public_key": b64url_encode(key.public_key),
        "private_key": b64url_encode(key.seed),
    }


def _public_payload(key: PublicKey) -> dict[str, Any]:
    return {
        "type": PUBLIC_KEY_TYPE,
        "version": KEY_VERSION,
        "algorithm": KEY_ALGORITHM,
        "key_id": key.key_id,
        "public_key": b64url_encode(key.public_key),
    }


def _write_json(path: Path, payload: dict[str, Any], *, mode: int) -> None:
    try:
        atomic_write_text(
            path,
            json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            mode=mode,
        )
    except OSError as exc:
        raise KeyFileError(f"cannot write key file {path}: {exc}") from exc


def write_keypair(
    private_key_path: str | Path,
    public_key_path: str | Path | None = None,
    *,
    force: bool = False,
) -> KeyPairResult:
    """Create and persist a new Ed25519 key pair."""

    private_path = Path(private_key_path)
    public_path = (
        Path(public_key_path)
        if public_key_path is not None
        else default_public_key_path(private_path)
    )
    if private_path == public_path:
        raise KeyFileError("private and public key paths must be different")
    if not force and private_path.exists():
        raise KeyFileError(f"refusing to overwrite existing key: {private_path}")
    if not force and public_path.exists():
        raise KeyFileError(f"refusing to overwrite existing key: {public_path}")

    private, public = create_keypair()
    _write_json(private_path, _private_payload(private), mode=0o600)
    try:
        _write_json(public_path, _public_payload(public), mode=0o644)
    except KeyFileError:
        if not force:
            private_path.unlink(missing_ok=True)
        raise
    return KeyPairResult(
        private_key=private,
        public_key=public,
        private_key_path=private_path,
        public_key_path=public_path,
    )


def _read_json(path: Path, kind: str) -> Any:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise KeyFileError(f"cannot read {kind} {path}: {exc}") from exc
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise KeyFileError(f"{path}: {kind} is not valid UTF-8") from exc
    try:
        return loads_strict(text)
    except DuplicateKeyError as exc:
        raise KeyFileError(f"{path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise KeyFileError(
            f"{path}: invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc


def _common_fields(
    data: Any, path: Path, kind: str, expected_type: str, fields: frozenset[str]
) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise KeyFileError(f"{path}: {kind} root must be an object")
    unknown = sorted(set(data) - fields)
    if unknown:
        raise KeyFileError(f"{path}: unknown {kind} field(s): {', '.join(unknown)}")
    missing = sorted(fields - set(data))
    if missing:
        raise KeyFileError(f"{path}: missing {kind} field(s): {', '.join(missing)}")
    if data["type"] != expected_type:
        raise KeyFileError(f"{path}: not an {expected_type} file")
    if type(data["version"]) is not int or data["version"] != KEY_VERSION:
        raise KeyFileError(f"{path}: unsupported key version: {data['version']!r}")
    if data["algorithm"] != KEY_ALGORITHM:
        raise KeyFileError(f"{path}: unsupported key algorithm: {data['algorithm']!r}")
    return data


def _decode_public_field(data: dict[str, Any], path: Path) -> bytes:
    try:
        public_key = b64url_decode(data["public_key"])
    except EncodingError as exc:
        raise KeyFileError(f"{path}: invalid public_key: {exc}") from exc
    if len(public_key) != PUBLIC_KEY_SIZE:
        raise KeyFileError(f"{path}: public key must be {PUBLIC_KEY_SIZE} bytes")
    expected_id = key_id_for(public_key)
    if data["key_id"] != expected_id:
        raise KeyFileError(f"{path}: key_id does not match the public key")
    return public_key


def load_public_key(path: str | Path) -> PublicKey:
    key_path = Path(path)
    data = _common_fields(
        _read_json(key_path, "public key"),
        key_path,
        "public key",
        PUBLIC_KEY_TYPE,
        _PUBLIC_FIELDS,
    )
    public_key = _decode_public_field(data, key_path)
    return PublicKey(public_key=public_key, key_id=key_id_for(public_key))


def load_private_key(path: str | Path) -> PrivateKey:
    key_path = Path(path)
    data = _common_fields(
        _read_json(key_path, "private key"),
        key_path,
        "private key",
        PRIVATE_KEY_TYPE,
        _PRIVATE_FIELDS,
    )
    public_key = _decode_public_field(data, key_path)
    try:
        seed = b64url_decode(data["private_key"])
    except EncodingError as exc:
        raise KeyFileError(f"{key_path}: invalid private_key: {exc}") from exc
    if len(seed) != SEED_SIZE:
        raise KeyFileError(f"{key_path}: private seed must be {SEED_SIZE} bytes")
    derived = public_key_from_seed(seed)
    if derived != public_key:
        raise KeyFileError(f"{key_path}: private key does not match public key")
    return PrivateKey(seed=seed, public_key=public_key, key_id=key_id_for(public_key))
