from __future__ import annotations

import pytest

from agent_supply.ed25519 import (
    _BASE,
    _IDENTITY,
    GROUP_ORDER,
    Ed25519Error,
    _decode_point,
    _encode_point,
    _is_small_order,
    _point_add,
    _point_double,
    _point_equal,
    _scalar_mult,
    _x_recover,
    generate_seed,
    public_key_from_seed,
    sign,
    verify,
)

# RFC 8032, section 7.1, tests 1-3.
RFC_VECTORS = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]


@pytest.mark.parametrize(("seed_hex", "public_hex", "message_hex", "signature_hex"), RFC_VECTORS)
def test_rfc8032_vectors(
    seed_hex: str, public_hex: str, message_hex: str, signature_hex: str
) -> None:
    seed = bytes.fromhex(seed_hex)
    message = bytes.fromhex(message_hex)
    public_key = public_key_from_seed(seed)
    signature = sign(seed, message)
    assert public_key.hex() == public_hex
    assert signature.hex() == signature_hex
    assert verify(public_key, message, signature) is True


def test_signing_is_deterministic() -> None:
    seed = generate_seed()
    message = b"deterministic"
    assert sign(seed, message) == sign(seed, message)


def test_generate_seed_uses_32_random_bytes() -> None:
    first = generate_seed()
    second = generate_seed()
    assert len(first) == 32
    assert first != second


@pytest.mark.parametrize("bad_seed", [b"", b"x" * 31, b"x" * 33, "text", None])
def test_sign_and_public_key_reject_bad_seeds(bad_seed) -> None:
    with pytest.raises(Ed25519Error, match="seed"):
        public_key_from_seed(bad_seed)  # type: ignore[arg-type]
    with pytest.raises(Ed25519Error, match="seed"):
        sign(bad_seed, b"message")  # type: ignore[arg-type]


def test_sign_requires_bytes_message() -> None:
    with pytest.raises(Ed25519Error, match="message"):
        sign(generate_seed(), "message")  # type: ignore[arg-type]


def test_verify_rejects_malformed_types_and_lengths() -> None:
    seed = generate_seed()
    public_key = public_key_from_seed(seed)
    signature = sign(seed, b"message")
    assert verify(b"", b"message", signature) is False
    assert verify(public_key, "message", signature) is False  # type: ignore[arg-type]
    assert verify(public_key, b"message", b"") is False
    assert verify(public_key, b"message", signature[:63]) is False


def test_message_tamper_every_byte_fails() -> None:
    seed = generate_seed()
    public_key = public_key_from_seed(seed)
    message = b"agent-supply-v3!"
    signature = sign(seed, message)
    for index in range(len(message)):
        tampered = bytearray(message)
        tampered[index] ^= 1
        assert verify(public_key, bytes(tampered), signature) is False


def test_signature_tamper_every_byte_fails() -> None:
    seed = generate_seed()
    public_key = public_key_from_seed(seed)
    message = b"tamper test"
    signature = sign(seed, message)
    for index in range(len(signature)):
        tampered = bytearray(signature)
        tampered[index] ^= 1
        assert verify(public_key, message, bytes(tampered)) is False


def test_public_key_tamper_every_byte_fails() -> None:
    seed = generate_seed()
    public_key = public_key_from_seed(seed)
    message = b"tamper public key"
    signature = sign(seed, message)
    for index in range(len(public_key)):
        tampered = bytearray(public_key)
        tampered[index] ^= 1
        assert verify(bytes(tampered), message, signature) is False


def test_noncanonical_s_scalar_is_rejected() -> None:
    seed = generate_seed()
    public_key = public_key_from_seed(seed)
    signature = bytearray(sign(seed, b"message"))
    signature[32:] = GROUP_ORDER.to_bytes(32, "little")
    assert verify(public_key, b"message", bytes(signature)) is False


def test_noncanonical_point_encoding_is_rejected() -> None:
    seed = generate_seed()
    public_key = public_key_from_seed(seed)
    signature = sign(seed, b"message")
    noncanonical_y = (2**255 - 19).to_bytes(32, "little")
    assert verify(noncanonical_y, b"message", signature) is False
    assert verify(public_key, b"message", noncanonical_y + signature[32:]) is False


def test_invalid_curve_point_is_rejected() -> None:
    with pytest.raises(Ed25519Error, match="not on"):
        _x_recover(2)
    invalid = (2).to_bytes(32, "little")
    with pytest.raises(Ed25519Error, match="not on"):
        _decode_point(invalid)


def test_identity_and_small_order_points_are_rejected() -> None:
    identity = _encode_point(_IDENTITY)
    assert _is_small_order(_IDENTITY) is True
    assert _is_small_order(_BASE) is False
    assert verify(identity, b"message", identity + b"\x00" * 32) is False


def test_sign_bit_on_zero_x_is_rejected() -> None:
    encoded = (1 | (1 << 255)).to_bytes(32, "little")
    with pytest.raises(Ed25519Error, match="sign"):
        _decode_point(encoded)


def test_point_arithmetic_helpers() -> None:
    double = _point_double(_BASE)
    added = _point_add(_BASE, _BASE)
    assert _point_equal(double, added)
    assert _point_equal(_scalar_mult(_BASE, 0), _IDENTITY)
    assert _point_equal(_scalar_mult(_BASE, 1), _BASE)
    assert _encode_point(_scalar_mult(_BASE, 3)).hex().startswith("d4b4f578")
    assert _point_equal(_point_add(_IDENTITY, _BASE), _BASE)


def test_decode_point_rejects_wrong_length() -> None:
    with pytest.raises(Ed25519Error, match="32 bytes"):
        _decode_point(b"short")
