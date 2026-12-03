"""ElGamal esponenziale a soglia (t, n).

La chiave privata dell'elezione non viene mai calcolata né ricostruita: ogni
commissario genera un polinomio, distribuisce le quote con gli impegni di
Feldman e alla fine possiede solo la propria parte (Joint-Feldman).
"""
from __future__ import annotations

from src.crypto.group import G, P, Q, is_element, random_exponent
from src.crypto.proofs import prove_knowledge, verify_knowledge


class Dealing:
    """Il contributo di un commissario alla generazione della chiave."""

    def __init__(self, indice: int, soglia: int, contesto: bytes):
        self._coefficienti = [random_exponent() for _ in range(soglia)]
        self.indice = indice
        self.impegni = [pow(G, a, P) for a in self._coefficienti]
        self.prova = prove_knowledge(self._coefficienti[0], contesto + bytes([indice]))

    def quota_per(self, j: int) -> int:
        return sum(a * pow(j, k, Q) for k, a in enumerate(self._coefficienti)) % Q

    def dimentica(self) -> None:
        self._coefficienti = []


def valore_atteso(impegni: list[int], j: int) -> int:
    """g^f(j) calcolato dai soli impegni pubblici."""
    atteso = 1
    for k, c in enumerate(impegni):
        atteso = atteso * pow(c, pow(j, k, Q), P) % P
    return atteso


def verifica_dealing(indice: int, impegni, prova, soglia: int, contesto: bytes) -> bool:
    return (len(impegni) == soglia and all(map(is_element, impegni))
            and verify_knowledge(impegni[0], prova, contesto + bytes([indice])))


def chiave_pubblica(tutti_gli_impegni) -> int:
    h = 1
    for impegni in tutti_gli_impegni:
        h = h * impegni[0] % P
    return h


def chiave_di_verifica(tutti_gli_impegni, j: int) -> int:
    """g^(quota di j): serve a controllare la sua decifratura parziale."""
    h = 1
    for impegni in tutti_gli_impegni:
        h = h * valore_atteso(impegni, j) % P
    return h


def cifra(chiave: int, voto: int, r: int) -> tuple[int, int]:
    return pow(G, r, P), pow(G, voto, P) * pow(chiave, r, P) % P


def somma(cifrati) -> tuple[int, int]:
    """Prodotto componente per componente = cifratura della somma dei voti."""
    c1, c2 = 1, 1
    for a, b in cifrati:
        c1, c2 = c1 * a % P, c2 * b % P
    return c1, c2


def lagrange_in_zero(i: int, indici) -> int:
    numeratore = denominatore = 1
    for j in indici:
        if j != i:
            numeratore = numeratore * j % Q
            denominatore = denominatore * (j - i) % Q
    return numeratore * pow(denominatore, -1, Q) % Q


def combina(c2: int, parziali: dict[int, int], massimo: int) -> int:
    """Dalle decifrature parziali {indice: c1^quota} al totale, cercato in [0, massimo]."""
    fattore = 1
    for i, d in parziali.items():
        fattore = fattore * pow(d, lagrange_in_zero(i, parziali), P) % P
    bersaglio = c2 * pow(fattore, -1, P) % P
    potenza = 1
    for totale in range(massimo + 1):
        if potenza == bersaglio:
            return totale
        potenza = potenza * G % P
    raise ValueError("il totale decifrato è fuori dall'intervallo ammesso")
