"""La scheda e il controllo pubblico di validità, uguale per chiunque (BS, commissari, osservatori)."""
from __future__ import annotations

from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization

from src.common.encoding import digest, encode
from src.common.signing import verify
from src.crypto import blind_rsa, proofs
from src.election.manifest import Manifest


def messaggio_token(election_id: str, chiave_elettore: bytes) -> bytes:
    """Ciò che l'IdP firma alla cieca: autorizza questa chiave, in questa elezione."""
    return encode("token", election_id, chiave_elettore)


def contesto_prova(election_id: str, chiave_elettore: bytes) -> bytes:
    return digest("prova-scheda", election_id, chiave_elettore)


@dataclass(frozen=True)
class Scheda:
    election_id: str
    chiave_elettore: bytes      # SubjectPublicKeyInfo DER: lo pseudonimo
    token: bytes                # firma dell'IdP su messaggio_token
    c1: int
    c2: int
    prova: tuple                # il cifrato contiene 0 oppure 1
    firma: bytes = b""          # dell'elettore, su tutto il resto

    def impronta_da_firmare(self) -> bytes:
        return digest("scheda", self.election_id, self.chiave_elettore, self.token,
                      self.c1, self.c2, list(self.prova))

    def codifica(self) -> bytes:
        return encode("scheda-firmata", self.election_id, self.chiave_elettore, self.token,
                      self.c1, self.c2, list(self.prova), self.firma)

    def tracciante(self) -> bytes:
        """Il codice che l'elettore conserva e ricerca sul registro."""
        return digest("tracciante", self.codifica())


def difetto(scheda: Scheda, m: Manifest) -> str | None:
    """None se la scheda è valida, altrimenti il primo controllo fallito."""
    try:
        if scheda.election_id != m.election_id:
            return "elezione sbagliata"
        if not blind_rsa.verify(m.certificato_idp_token.public_key(),
                                messaggio_token(m.election_id, scheda.chiave_elettore), scheda.token):
            return "token non valido"
        chiave = serialization.load_der_public_key(scheda.chiave_elettore)
        if getattr(chiave, "key_size", 0) != 2048:
            return "chiave dell'elettore non ammessa"
        if not verify(chiave, scheda.impronta_da_firmare(), scheda.firma):
            return "firma dell'elettore non valida"
        if not proofs.verify_bit(m.chiave_elezione, scheda.c1, scheda.c2, scheda.prova,
                                 contesto_prova(m.election_id, scheda.chiave_elettore)):
            return "prova di validità del voto non valida"
    except (ValueError, TypeError, AttributeError):
        return "scheda malformata"
    return None
