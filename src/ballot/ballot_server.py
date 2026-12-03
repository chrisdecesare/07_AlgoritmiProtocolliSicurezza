"""Ballot Server: accetta le schede valide, le pubblica e rilascia ricevute firmate."""
from __future__ import annotations

from dataclasses import dataclass

from src.bulletin_board.bulletin_board import BulletinBoard, TestaFirmata
from src.common.encoding import digest
from src.common.signing import sign, verify
from src.election.ballot import Scheda, difetto
from src.election.manifest import Manifest


class SchedaRifiutata(Exception):
    pass


@dataclass(frozen=True)
class Ricevuta:
    election_id: str
    posizione: int
    testa: bytes
    tracciante: bytes
    firma: bytes

    @staticmethod
    def impronta_di(election_id, posizione, testa, tracciante) -> bytes:
        return digest("ricevuta", election_id, posizione, testa, tracciante)

    def autentica(self, chiave_bs) -> bool:
        return verify(chiave_bs, self.impronta_di(self.election_id, self.posizione, self.testa, self.tracciante),
                      self.firma)


class BallotServer:
    def __init__(self, manifest: Manifest, chiave):
        self.manifest = manifest
        self._chiave = chiave
        self.registro = BulletinBoard(manifest.election_id, manifest.impronta())
        self._accettate: dict[bytes, tuple[bytes, Ricevuta]] = {}  # chiave elettore -> (tracciante, ricevuta)
        self._cifrati: set[tuple[int, int]] = set()
        self._chiuso = False

    def ricevi(self, scheda: Scheda, ora: int) -> Ricevuta:
        m = self.manifest
        tracciante = scheda.tracciante()
        precedente = self._accettate.get(scheda.chiave_elettore)
        if precedente and precedente[0] == tracciante:
            return precedente[1]  # nuovo invio dopo una risposta persa: stessa ricevuta
        if self._chiuso or not m.apertura <= ora < m.chiusura:
            raise SchedaRifiutata("urne chiuse")
        motivo = difetto(scheda, m)
        if motivo:
            raise SchedaRifiutata(motivo)
        if precedente:
            raise SchedaRifiutata("con questo token è già stata registrata un'altra scheda")
        if (scheda.c1, scheda.c2) in self._cifrati:
            raise SchedaRifiutata("cifrato già presente")
        voce = self.registro.aggiungi(scheda)
        impronta = Ricevuta.impronta_di(m.election_id, voce.posizione, voce.testa, tracciante)
        ricevuta = Ricevuta(m.election_id, voce.posizione, voce.testa, tracciante, sign(self._chiave, impronta))
        self._accettate[scheda.chiave_elettore] = (tracciante, ricevuta)
        self._cifrati.add((scheda.c1, scheda.c2))
        return ricevuta

    def testa_firmata(self, ora: int, finale: bool = False) -> TestaFirmata:
        lunghezza, testa, eid = len(self.registro.voci), self.registro.testa, self.manifest.election_id
        impronta = TestaFirmata.impronta_di(eid, lunghezza, testa, ora, finale)
        return TestaFirmata(eid, lunghezza, testa, ora, finale, sign(self._chiave, impronta))

    def chiudi(self, ora: int) -> TestaFirmata:
        if ora < self.manifest.chiusura:
            raise SchedaRifiutata("la finestra di voto è ancora aperta")
        self._chiuso = True
        return self.testa_firmata(ora, finale=True)
