"""Firma cieca RSA, RFC 9474, variante RSABSSA-SHA384-PSS-Deterministic.

Il firmatario vede solo il messaggio accecato; la firma finale è una normale
RSASSA-PSS, verificata dalla libreria. Limite del prototipo: l'esponenziazione
privata usa l'aritmetica di Python, non a tempo costante.
"""
from __future__ import annotations

import hashlib
import math
import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

HASH_LEN = SALT_LEN = 48


def _mgf1(seme: bytes, lunghezza: int) -> bytes:
    blocchi = (lunghezza + HASH_LEN - 1) // HASH_LEN
    maschera = b"".join(hashlib.sha384(seme + i.to_bytes(4, "big")).digest() for i in range(blocchi))
    return maschera[:lunghezza]


def _pss_encode(messaggio: bytes, em_bits: int) -> bytes:
    """EMSA-PSS-ENCODE (RFC 8017, 9.1.1)."""
    em_len = (em_bits + 7) // 8
    if em_len < HASH_LEN + SALT_LEN + 2:
        raise ValueError("chiave troppo corta")
    sale = secrets.token_bytes(SALT_LEN)
    h = hashlib.sha384(b"\0" * 8 + hashlib.sha384(messaggio).digest() + sale).digest()
    db = b"\0" * (em_len - SALT_LEN - HASH_LEN - 2) + b"\x01" + sale
    mascherato = bytearray(a ^ b for a, b in zip(db, _mgf1(h, len(db))))
    mascherato[0] &= 0xFF >> (8 * em_len - em_bits)
    return bytes(mascherato) + h + b"\xbc"


def blind(public_key: RSAPublicKey, messaggio: bytes) -> tuple[bytes, int]:
    """Lato richiedente: restituisce il messaggio accecato e l'inverso di r."""
    n, e = public_key.public_numbers().n, public_key.public_numbers().e
    k = (n.bit_length() + 7) // 8
    m = int.from_bytes(_pss_encode(messaggio, n.bit_length() - 1), "big")
    if math.gcd(m, n) != 1:
        raise ValueError("messaggio non invertibile modulo n")
    while True:
        r = secrets.randbelow(n - 1) + 1
        if math.gcd(r, n) == 1:
            break
    return (m * pow(r, e, n) % n).to_bytes(k, "big"), pow(r, -1, n)


def blind_sign(private_key: RSAPrivateKey, accecato: bytes) -> bytes:
    """Lato firmatario: opera su un numero che non rivela nulla del messaggio."""
    numeri = private_key.private_numbers()
    n, e = numeri.public_numbers.n, numeri.public_numbers.e
    k = (n.bit_length() + 7) // 8
    m = int.from_bytes(accecato, "big")
    if len(accecato) != k or not 0 < m < n:
        raise ValueError("richiesta di firma non valida")
    s1 = pow(m, numeri.dmp1, numeri.p)
    s2 = pow(m, numeri.dmq1, numeri.q)
    s = s2 + numeri.q * (numeri.iqmp * (s1 - s2) % numeri.p)
    if pow(s, e, n) != m:  # difesa dagli errori di calcolo (RFC 9474, 4.3)
        raise RuntimeError("firma errata")
    return s.to_bytes(k, "big")


def finalize(public_key: RSAPublicKey, messaggio: bytes, firma_cieca: bytes, inverso: int) -> bytes:
    n = public_key.public_numbers().n
    k = (n.bit_length() + 7) // 8
    firma = (int.from_bytes(firma_cieca, "big") * inverso % n).to_bytes(k, "big")
    if not verify(public_key, messaggio, firma):
        raise ValueError("il firmatario ha risposto con una firma non valida")
    return firma


def verify(public_key: RSAPublicKey, messaggio: bytes, firma: bytes) -> bool:
    try:
        public_key.verify(firma, messaggio,
                          padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=SALT_LEN), hashes.SHA384())
    except (InvalidSignature, ValueError):
        return False
    return True
