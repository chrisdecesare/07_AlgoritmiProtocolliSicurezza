"""Firma RSA-PSS (SHA-256) su un digest di 32 byte."""
from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, utils
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

_ALGORITHM = utils.Prehashed(hashes.SHA256())
_PADDING = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def sign(private_key: RSAPrivateKey, digest: bytes) -> bytes:
    return private_key.sign(digest, _PADDING, _ALGORITHM)


def verify(public_key: RSAPublicKey, digest: bytes, signature: bytes) -> bool:
    try:
        public_key.verify(signature, digest, _PADDING, _ALGORITHM)
    except (InvalidSignature, ValueError):
        return False
    return True
