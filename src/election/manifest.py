"""Il manifest: tutti i parametri pubblici dell'elezione, firmati da CA e commissari."""
from __future__ import annotations

from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from src.common.encoding import digest
from src.common.signing import verify
from src.crypto import threshold
from src.election.roles import NOME_BS, NOME_IDP, NOME_IDP_TOKEN, certificato_valido, nome


def _der(certificato) -> bytes:
    return certificato.public_bytes(serialization.Encoding.DER)


@dataclass
class Manifest:
    election_id: str
    quesito: str
    apertura: int          # secondi Unix
    chiusura: int
    aventi_diritto: int
    soglia: int
    certificato_idp: x509.Certificate       # dichiarazioni
    certificato_idp_token: x509.Certificate  # sola firma cieca
    certificato_bs: x509.Certificate
    certificati_commissari: list        # l'indice del commissario i è i+1
    impegni: list                       # impegni di Feldman di ogni commissario
    prove: list                         # prova di conoscenza di ogni commissario
    firme_commissari: list = field(default_factory=list)
    firma_ca: bytes = b""

    @property
    def n(self) -> int:
        return len(self.certificati_commissari)

    @property
    def chiave_elezione(self) -> int:
        return threshold.chiave_pubblica(self.impegni)

    def chiave_di_verifica(self, indice: int) -> int:
        return threshold.chiave_di_verifica(self.impegni, indice)

    def impronta(self) -> bytes:
        return digest(
            "manifest", self.election_id, self.quesito, self.apertura, self.chiusura,
            self.aventi_diritto, self.soglia, _der(self.certificato_idp), _der(self.certificato_idp_token),
            _der(self.certificato_bs),
            [_der(c) for c in self.certificati_commissari],
            [list(i) for i in self.impegni], [list(p) for p in self.prove],
        )


def contesto_dkg(election_id: str) -> bytes:
    return digest("dkg", election_id)


def verifica_manifest(m: Manifest, ca_certificato, crl) -> bool:
    """La radice di fiducia: chi ha il certificato della CA può controllare tutto il resto."""
    if not (m.apertura < m.chiusura and m.aventi_diritto > 0 and 1 <= m.soglia <= m.n):
        return False
    if not (len(m.impegni) == len(m.prove) == len(m.firme_commissari) == m.n):
        return False
    if len({c.serial_number for c in m.certificati_commissari}) != m.n:
        return False
    if not certificato_valido(m.certificato_idp, ca_certificato, crl, m.apertura, NOME_IDP):
        return False
    if not certificato_valido(m.certificato_bs, ca_certificato, crl, m.apertura, NOME_BS):
        return False
    if not certificato_valido(m.certificato_idp_token, ca_certificato, crl, m.apertura, NOME_IDP_TOKEN):
        return False
    chiavi = [c.public_key().public_numbers().n for c in
              (m.certificato_idp, m.certificato_idp_token, m.certificato_bs)]
    if len(set(chiavi)) != 3:
        return False  # chi firma alla cieca non sa cosa firma: quella chiave non fa altro
    contesto = contesto_dkg(m.election_id)
    for i in range(m.n):
        if not threshold.verifica_dealing(i + 1, m.impegni[i], m.prove[i], m.soglia, contesto):
            return False
    impronta = m.impronta()
    for certificato, firma in zip(m.certificati_commissari, m.firme_commissari):
        if not certificato_valido(certificato, ca_certificato, crl, m.apertura, nome(certificato), firma=False):
            return False
        if not verify(certificato.public_key(), impronta, firma):
            return False
    return verify(ca_certificato.public_key(), impronta, m.firma_ca)
