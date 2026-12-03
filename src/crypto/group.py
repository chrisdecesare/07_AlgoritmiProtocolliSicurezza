"""Il gruppo: sottogruppo di ordine primo q = (p-1)/2 del gruppo MODP a 2048 bit (RFC 3526, gruppo 14).

Il primo non è ricopiato a mano: è calcolato dalla formula dell'RFC
p = 2^2048 - 2^1984 - 1 + 2^64 * (floor(2^1918 * pi) + 124476),
e i test controllano che p e q siano primi.
"""
from __future__ import annotations

import secrets


def _arctan_inverso(x: int, unita: int) -> int:
    termine = totale = unita // x
    n, segno = 1, 1
    while termine:
        termine //= x * x
        n += 2
        segno = -segno
        totale += segno * (termine // n)
    return totale


def _pi_per_potenza_di_due(bit: int, margine: int = 64) -> int:
    unita = 1 << (bit + margine)
    pi = 16 * _arctan_inverso(5, unita) - 4 * _arctan_inverso(239, unita)  # formula di Machin
    return pi >> margine


P = 2**2048 - 2**1984 - 1 + 2**64 * (_pi_per_potenza_di_due(1918) + 124476)
Q = (P - 1) // 2
G = 2
BYTE = 256


def _jacobi(a: int, n: int) -> int:
    a %= n
    risultato = 1
    while a:
        while not a & 1:
            a >>= 1
            if n & 7 in (3, 5):
                risultato = -risultato
        a, n = n, a
        if a & 3 == 3 and n & 3 == 3:
            risultato = -risultato
        a %= n
    return risultato if n == 1 else 0


def is_element(x: int) -> bool:
    """Appartiene al sottogruppo di ordine q (i residui quadratici di p)."""
    return isinstance(x, int) and 0 < x < P and _jacobi(x, P) == 1


def random_exponent() -> int:
    return secrets.randbelow(Q - 1) + 1
