"""La preparazione dell'elezione: certificati, generazione distribuita della chiave, manifest."""
from __future__ import annotations

from dataclasses import dataclass

from src.ballot.ballot_server import BallotServer
from src.ca.root_ca import EntityRole, UniversityCA
from src.commission.commission import Commissario
from src.common.keys import generate_rsa_keypair
from src.election.manifest import Manifest
from src.election.roles import NOME_BS, NOME_IDP, NOME_IDP_TOKEN
from src.idp.identity_provider import IdentityProvider


@dataclass
class Elezione:
    ca: UniversityCA
    idp: IdentityProvider
    bs: BallotServer
    commissari: list
    manifest: Manifest


def prepara(election_id: str, quesito: str, apertura: int, chiusura: int, registro: dict[str, str],
            n: int = 5, soglia: int = 3) -> Elezione:
    ca = UniversityCA()
    chiave_idp, chiave_token, chiave_bs = generate_rsa_keypair(), generate_rsa_keypair(), generate_rsa_keypair()
    cert_idp = ca.issue_certificate(NOME_IDP, EntityRole.IDP_TOKEN_SIGNING, public_key=chiave_idp.public_key())
    cert_token = ca.issue_certificate(NOME_IDP_TOKEN, EntityRole.IDP_TOKEN_SIGNING, public_key=chiave_token.public_key())
    cert_bs = ca.issue_certificate(NOME_BS, EntityRole.BS_SIGNING, public_key=chiave_bs.public_key())
    idp = IdentityProvider(election_id, chiave_token, chiave_idp, apertura, chiusura)
    for matricola, password in registro.items():
        idp.iscrivi(matricola, password)

    commissari = [Commissario(i, election_id, soglia) for i in range(1, n + 1)]
    certificati = [ca.issue_certificate(f"commissario-{c.indice}.ateneo.it", EntityRole.COMMISSIONER,
                                        public_key=c.chiave_firma.public_key()).certificate for c in commissari]
    impegni = {c.indice: c.impegni for c in commissari}
    # tutte le quote si calcolano prima che qualcuno dimentichi il proprio polinomio
    quote = {j.indice: {i.indice: i.quota_per(j.indice) for i in commissari} for j in commissari}
    for c in commissari:
        c.ricevi_quote(quote[c.indice], impegni)

    manifest = Manifest(election_id, quesito, apertura, chiusura, idp.aventi_diritto, soglia,
                        cert_idp.certificate, cert_token.certificate, cert_bs.certificate, certificati,
                        [c.impegni for c in commissari], [c.prova for c in commissari])
    manifest.firme_commissari = [c.firma_manifest(manifest) for c in commissari]
    manifest.firma_ca = ca.countersign(manifest.impronta())
    return Elezione(ca, idp, BallotServer(manifest, chiave_bs), commissari, manifest)
