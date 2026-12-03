"""Registro pubblico a catena di hash. Ogni anello copre l'intera scheda, firme e prova comprese."""
from __future__ import annotations

from dataclasses import dataclass

from src.common.encoding import digest
from src.common.signing import verify
from src.election.ballot import Scheda


def testa_iniziale(election_id: str, impronta_manifest: bytes) -> bytes:
    return digest("testa-0", election_id, impronta_manifest)


def anello(precedente: bytes, posizione: int, scheda: Scheda) -> bytes:
    return digest("anello", precedente, posizione, scheda.codifica())


@dataclass(frozen=True)
class Voce:
    posizione: int          # da 1
    scheda: Scheda
    testa: bytes


@dataclass(frozen=True)
class TestaFirmata:
    election_id: str
    lunghezza: int
    testa: bytes
    ora: int
    finale: bool
    firma: bytes

    @staticmethod
    def impronta_di(election_id, lunghezza, testa, ora, finale) -> bytes:
        return digest("testa", election_id, lunghezza, testa, ora, int(finale))

    def autentica(self, chiave_bs) -> bool:
        impronta = self.impronta_di(self.election_id, self.lunghezza, self.testa, self.ora, self.finale)
        return verify(chiave_bs, impronta, self.firma)


class BulletinBoard:
    def __init__(self, election_id: str, impronta_manifest: bytes):
        self.iniziale = testa_iniziale(election_id, impronta_manifest)
        self._voci: list[Voce] = []

    @property
    def voci(self) -> tuple[Voce, ...]:
        return tuple(self._voci)

    @property
    def testa(self) -> bytes:
        return self._voci[-1].testa if self._voci else self.iniziale

    def aggiungi(self, scheda: Scheda) -> Voce:
        posizione = len(self._voci) + 1
        voce = Voce(posizione, scheda, anello(self.testa, posizione, scheda))
        self._voci.append(voce)
        return voce


def difetto_catena(voci, iniziale: bytes, teste, chiave_bs, election_id: str) -> str | None:
    """Controlla catena e teste firmate, comprese quelle archiviate dagli osservatori."""
    catena = [iniziale]
    for attesa, voce in enumerate(voci, start=1):
        if voce.posizione != attesa or voce.testa != anello(catena[-1], attesa, voce.scheda):
            return f"catena interrotta alla posizione {attesa}"
        catena.append(voce.testa)
    for t in teste:
        if t.election_id != election_id or not t.autentica(chiave_bs):
            return "testa con firma non valida"
        if t.lunghezza >= len(catena) or catena[t.lunghezza] != t.testa:
            return f"il registro non contiene la testa firmata di lunghezza {t.lunghezza}: è stato riscritto"
    finali = {(t.lunghezza, t.testa) for t in teste if t.finale}
    if finali != {(len(voci), catena[-1])}:
        return "manca una testa finale coerente con il registro"
    return None
