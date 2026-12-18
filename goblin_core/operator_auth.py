"""Portable single-owner password primitives for the operator ingress."""

from __future__ import annotations

import hashlib
import hmac
import secrets

SCRYPT_N = 1 << 17
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 256 * 1024 * 1024


def new_operator_password() -> str:
    return secrets.token_urlsafe(24)


def new_session_secret() -> str:
    return secrets.token_urlsafe(48)


def hash_operator_password(password: str, *, salt: bytes | None = None) -> str:
    if len(password) < 16:
        raise ValueError("Operator password must be at least 16 characters")
    if salt is None:
        salt = secrets.token_bytes(32)
    if len(salt) != 32:
        raise ValueError("Operator password salt must be 32 bytes")
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=32,
        maxmem=SCRYPT_MAXMEM,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${digest.hex()}"


def _parsed_hash(encoded: str) -> tuple[bytes, bytes] | None:
    try:
        scheme, n, r, p, salt_hex, digest_hex = encoded.split("$")
        if (scheme, int(n), int(r), int(p)) != ("scrypt", SCRYPT_N, SCRYPT_R, SCRYPT_P):
            return None
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
        if len(salt) != 32 or len(expected) != 32:
            return None
        return salt, expected
    except (ValueError, TypeError):
        return None


def valid_operator_password_hash(encoded: str) -> bool:
    return _parsed_hash(encoded) is not None


def verify_operator_password(password: str, encoded: str) -> bool:
    parsed = _parsed_hash(encoded)
    if parsed is None:
        return False
    salt, expected = parsed
    actual = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=32,
        maxmem=SCRYPT_MAXMEM,
    )
    return hmac.compare_digest(actual, expected)
