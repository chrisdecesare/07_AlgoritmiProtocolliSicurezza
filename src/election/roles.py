"""Controllo dei certificati degli attori: catena, uso della chiave, nome atteso, revoca."""
from __future__ import annotations

import datetime

from cryptography import x509
from cryptography.x509.oid import NameOID

from src.ca.root_ca import verify_certificate_with_crl

NOME_IDP = "idp-voto.ateneo.it"          # firma le dichiarazioni dell'IdP
NOME_IDP_TOKEN = "idp-token.ateneo.it"   # firma alla cieca, e nient'altro
NOME_BS = "bs-voto.ateneo.it"


def istante(secondi: int) -> datetime.datetime:
    return datetime.datetime.fromtimestamp(secondi, datetime.timezone.utc)


def nome(certificato: x509.Certificate) -> str:
    return certificato.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value


def certificato_valido(certificato, ca_certificato, crl, quando: int, nome_atteso: str, firma: bool = True) -> bool:
    """Valido all'istante «quando»: una revoca successiva non cancella ciò che era già stato firmato."""
    momento = istante(quando)
    if not verify_certificate_with_crl(certificato, ca_certificato, None, now=momento):
        return False
    if nome(certificato) != nome_atteso:
        return False
    if firma:
        uso = certificato.extensions.get_extension_for_class(x509.KeyUsage).value
        if not (uso.digital_signature and uso.content_commitment):
            return False
    if crl is None or not crl.is_signature_valid(ca_certificato.public_key()):
        return False  # senza CRL autentica non si accetta nulla
    revoca = crl.get_revoked_certificate_by_serial_number(certificato.serial_number)
    return revoca is None or revoca.revocation_date_utc > momento
