"""Identity Provider: autentica lo studente e firma alla cieca una sola chiave di voto.

Sa chi ha chiesto il token, non quale chiave ha firmato.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

from src.common.encoding import digest
from src.common.signing import sign, verify
from src.crypto import blind_rsa

TENTATIVI_LIBERI = 3
ATTESA_MASSIMA = 300        # secondi: oltre, il blocco diventerebbe un modo di impedire il voto
DURATA_SESSIONE = 600
SCRYPT = {"n": 2**14, "r": 8, "p": 1, "dklen": 32}


class ErroreAutenticazione(Exception):
    pass


class TroppiTentativi(ErroreAutenticazione):
    pass


class TokenGiaRilasciato(Exception):
    pass


class ElezioneChiusa(Exception):
    pass


def _scrypt(password: str, sale: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=sale, **SCRYPT)


@dataclass(frozen=True)
class Partecipazione:
    """Quanti token sono stati rilasciati, firmato dall'IdP.

    I nomi non si pubblicano: il loro hash vincola l'elenco consegnato ai revisori.
    """
    election_id: str
    rilasciati: int
    impronta_elenco: bytes
    firma: bytes

    @staticmethod
    def impronta_di(election_id: str, rilasciati: int, impronta_elenco: bytes) -> bytes:
        return digest("partecipazione", election_id, rilasciati, impronta_elenco)

    def autentica(self, chiave_idp) -> bool:
        impronta = self.impronta_di(self.election_id, self.rilasciati, self.impronta_elenco)
        return verify(chiave_idp, impronta, self.firma)

    def elenco_coerente(self, matricole: list[str]) -> bool:
        """Controllo dei revisori sull'elenco ricevuto dall'IdP."""
        return (len(set(matricole)) == len(matricole) == self.rilasciati
                and impronta_elenco(matricole) == self.impronta_elenco)


def impronta_elenco(matricole) -> bytes:
    return digest("elenco", sorted(matricole))


class IdentityProvider:
    def __init__(self, election_id: str, chiave_token, chiave_firma, apertura: int, chiusura: int):
        self.election_id = election_id
        self.apertura, self.chiusura = apertura, chiusura
        self._chiave_token = chiave_token   # solo firma cieca, nuova a ogni elezione
        self._chiave_firma = chiave_firma
        self._registro: dict[str, tuple[bytes, bytes]] = {}
        self._falliti: dict[str, tuple[int, int]] = {}
        self._sessioni: dict[bytes, tuple[str, int]] = {}
        self._rilasci: dict[str, tuple[bytes, bytes]] = {}  # matricola -> (hash richiesta accecata, risposta)

    def iscrivi(self, matricola: str, password: str) -> None:
        sale = secrets.token_bytes(32)
        self._registro[matricola] = (sale, _scrypt(password, sale))

    @property
    def aventi_diritto(self) -> int:
        return len(self._registro)

    def accedi(self, matricola: str, password: str, ora: int) -> bytes:
        """La password viaggia sul canale TLS autenticato; l'IdP conserva solo l'hash scrypt."""
        errori, ultimo = self._falliti.get(matricola, (0, 0))
        if errori >= TENTATIVI_LIBERI:
            attesa = min(ATTESA_MASSIMA, 2 ** (errori - TENTATIVI_LIBERI + 1))
            if ora < ultimo + attesa:
                raise TroppiTentativi(f"riprovare fra {ultimo + attesa - ora} s")
        sale, atteso = self._registro.get(matricola, (b"\0" * 32, b""))
        if not hmac.compare_digest(_scrypt(password, sale), atteso):
            self._falliti[matricola] = (errori + 1, ora)
            raise ErroreAutenticazione("matricola o password errate")
        self._falliti.pop(matricola, None)
        sessione = secrets.token_bytes(32)
        self._sessioni[sessione] = (matricola, ora + DURATA_SESSIONE)
        return sessione

    def _matricola(self, sessione: bytes, ora: int) -> str:
        matricola, scadenza = self._sessioni.get(sessione, ("", -1))
        if ora > scadenza:
            raise ErroreAutenticazione("sessione assente o scaduta")
        return matricola

    def firma_alla_cieca(self, sessione: bytes, richiesta: bytes, ora: int) -> bytes:
        """Un solo token per matricola. La stessa richiesta ripetuta riceve la stessa risposta."""
        if not self.apertura <= ora < self.chiusura:
            raise ElezioneChiusa("fuori dalla finestra di voto")
        matricola = self._matricola(sessione, ora)
        impronta = hashlib.sha256(richiesta).digest()
        if matricola in self._rilasci:
            precedente, risposta = self._rilasci[matricola]
            if hmac.compare_digest(precedente, impronta):
                return risposta
            raise TokenGiaRilasciato(matricola)
        risposta = blind_rsa.blind_sign(self._chiave_token, richiesta)
        self._rilasci[matricola] = (impronta, risposta)
        return risposta

    def risulta_rilasciato(self, sessione: bytes, ora: int) -> bool:
        """Ogni studente, anche chi si è astenuto, controlla il proprio stato e solo il proprio."""
        return self._matricola(sessione, ora) in self._rilasci

    def partecipazione(self, ora: int) -> Partecipazione:
        if ora < self.chiusura:
            raise ElezioneChiusa("si pubblica solo a urne chiuse")
        quanti, elenco = len(self._rilasci), impronta_elenco(self._rilasci)
        firma = sign(self._chiave_firma, Partecipazione.impronta_di(self.election_id, quanti, elenco))
        return Partecipazione(self.election_id, quanti, elenco, firma)

    def elenco_per_revisori(self, ora: int) -> list[str]:
        if ora < self.chiusura:
            raise ElezioneChiusa("si consegna solo a urne chiuse")
        return sorted(self._rilasci)
