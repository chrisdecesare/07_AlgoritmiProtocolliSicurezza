"""Il client dell'elettore: chiave usa e getta, token alla cieca, scheda, controllo."""
from __future__ import annotations

from dataclasses import dataclass, replace

from cryptography.hazmat.primitives import serialization

from src.common.keys import generate_rsa_keypair
from src.common.signing import sign
from src.crypto import blind_rsa, proofs, threshold
from src.crypto.group import random_exponent
from src.election.ballot import Scheda, contesto_prova, messaggio_token
from src.election.manifest import Manifest

OPZIONI = {"NO": 0, "SI": 1}


@dataclass(frozen=True)
class Preparata:
    """Scheda pronta ma non inviata: l'elettore sceglie se controllarla o depositarla."""
    scheda: Scheda
    voto: int
    r: int


def controlla_apertura(scheda: Scheda, voto: int, r: int, manifest: Manifest) -> bool:
    """Sfida di Benaloh, da eseguire su un altro dispositivo: il cifrato contiene davvero «voto»?"""
    return threshold.cifra(manifest.chiave_elezione, voto, r) == (scheda.c1, scheda.c2)


class Elettore:
    def __init__(self, manifest: Manifest):
        """Il manifest va verificato (verifica_manifest) prima di usarlo."""
        self.manifest = manifest
        self._chiave = generate_rsa_keypair()
        self.chiave_pubblica = self._chiave.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self._inverso = None
        self.richiesta = None
        self.token = None
        self._aperte: set[tuple[int, int]] = set()

    def prepara_richiesta(self) -> bytes:
        if self.richiesta is None:  # se la risposta si perde, si rimanda la stessa
            messaggio = messaggio_token(self.manifest.election_id, self.chiave_pubblica)
            self.richiesta, self._inverso = blind_rsa.blind(self.manifest.certificato_idp_token.public_key(), messaggio)
        return self.richiesta

    def ricevi_token(self, firma_cieca: bytes) -> None:
        messaggio = messaggio_token(self.manifest.election_id, self.chiave_pubblica)
        self.token = blind_rsa.finalize(self.manifest.certificato_idp_token.public_key(), messaggio,
                                        firma_cieca, self._inverso)

    def prepara_scheda(self, scelta: str) -> Preparata:
        if self.token is None:
            raise RuntimeError("manca il token")
        voto, r = OPZIONI[scelta], random_exponent()
        h = self.manifest.chiave_elezione
        c1, c2 = threshold.cifra(h, voto, r)
        prova = proofs.prove_bit(h, c1, c2, voto, r,
                                 contesto_prova(self.manifest.election_id, self.chiave_pubblica))
        scheda = Scheda(self.manifest.election_id, self.chiave_pubblica, self.token, c1, c2, prova)
        scheda = replace(scheda, firma=sign(self._chiave, scheda.impronta_da_firmare()))
        return Preparata(scheda, voto, r)

    def apri_per_controllo(self, preparata: Preparata) -> tuple[Scheda, int, int]:
        """Rivela voto e casualità. Una scheda aperta non si deposita più."""
        self._aperte.add((preparata.scheda.c1, preparata.scheda.c2))
        return preparata.scheda, preparata.voto, preparata.r

    def deposita(self, preparata: Preparata) -> Scheda:
        if (preparata.scheda.c1, preparata.scheda.c2) in self._aperte:
            raise RuntimeError("scheda già aperta per il controllo: prepararne un'altra")
        return preparata.scheda
