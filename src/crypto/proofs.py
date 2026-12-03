"""Prove a conoscenza zero, rese non interattive con Fiat-Shamir.

La sfida dipende sempre da tutto l'enunciato e dal contesto (elezione,
chiave dell'elettore o del commissario): una prova non è riutilizzabile altrove.
"""
from __future__ import annotations

from src.common.encoding import digest
from src.crypto.group import G, P, Q, is_element, random_exponent


def _sfida(etichetta: str, contesto: bytes, *numeri: int) -> int:
    seme = digest(etichetta, contesto, list(numeri))
    esteso = b"".join(digest("espansione", seme, i) for i in range(9))  # 288 byte > |q|
    return int.from_bytes(esteso, "big") % Q


def _esponenti(*valori) -> bool:
    return all(isinstance(v, int) and 0 <= v < Q for v in valori)


# --- Schnorr: conosco x tale che h = g^x -------------------------------

def prove_knowledge(x: int, contesto: bytes) -> tuple[int, int]:
    w = random_exponent()
    h, t = pow(G, x, P), pow(G, w, P)
    e = _sfida("schnorr", contesto, h, t)
    return e, (w + e * x) % Q


def verify_knowledge(h: int, prova, contesto: bytes) -> bool:
    e, z = prova
    if not (is_element(h) and _esponenti(e, z)):
        return False
    t = pow(G, z, P) * pow(h, -e, P) % P
    return e == _sfida("schnorr", contesto, h, t)


# --- Chaum-Pedersen: log_g(h) = log_a(d) -------------------------------

def prove_equal_log(x: int, a: int, contesto: bytes) -> tuple[int, int]:
    w = random_exponent()
    h, d = pow(G, x, P), pow(a, x, P)
    e = _sfida("chaum-pedersen", contesto, h, a, d, pow(G, w, P), pow(a, w, P))
    return e, (w + e * x) % Q


def verify_equal_log(h: int, a: int, d: int, prova, contesto: bytes) -> bool:
    e, z = prova
    if not (all(map(is_element, (h, a, d))) and _esponenti(e, z)):
        return False
    t1 = pow(G, z, P) * pow(h, -e, P) % P
    t2 = pow(a, z, P) * pow(d, -e, P) % P
    return e == _sfida("chaum-pedersen", contesto, h, a, d, t1, t2)


# --- Disgiuntiva: il cifrato (c1, c2) contiene 0 oppure 1 --------------

def prove_bit(chiave: int, c1: int, c2: int, voto: int, r: int, contesto: bytes) -> tuple[int, ...]:
    if voto not in (0, 1):
        raise ValueError("il voto è 0 oppure 1")
    falso = 1 - voto
    e, z, a, b = [0, 0], [0, 0], [0, 0], [0, 0]
    # ramo falso: simulato
    e[falso], z[falso] = random_exponent(), random_exponent()
    base = c2 * pow(G, -falso, P) % P
    a[falso] = pow(G, z[falso], P) * pow(c1, -e[falso], P) % P
    b[falso] = pow(chiave, z[falso], P) * pow(base, -e[falso], P) % P
    # ramo vero: onesto
    w = random_exponent()
    a[voto], b[voto] = pow(G, w, P), pow(chiave, w, P)
    sfida = _sfida("voto-0-1", contesto, chiave, c1, c2, a[0], b[0], a[1], b[1])
    e[voto] = (sfida - e[falso]) % Q
    z[voto] = (w + e[voto] * r) % Q
    return e[0], z[0], e[1], z[1]


def verify_bit(chiave: int, c1: int, c2: int, prova, contesto: bytes) -> bool:
    if len(prova) != 4 or not (all(map(is_element, (chiave, c1, c2))) and _esponenti(*prova)):
        return False
    e0, z0, e1, z1 = prova
    impegni = []
    for voto, e, z in ((0, e0, z0), (1, e1, z1)):
        base = c2 * pow(G, -voto, P) % P
        impegni.append(pow(G, z, P) * pow(c1, -e, P) % P)
        impegni.append(pow(chiave, z, P) * pow(base, -e, P) % P)
    return (e0 + e1) % Q == _sfida("voto-0-1", contesto, chiave, c1, c2, *impegni)
