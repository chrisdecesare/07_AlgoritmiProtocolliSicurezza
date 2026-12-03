"""Un'elezione già votata e scrutinata, costruita una volta sola: le esponenziazioni costano."""
from __future__ import annotations

import time
from types import SimpleNamespace

import pytest

from src.election.setup import prepara
from src.election.tally import scrutina
from src.voter.client import Elettore

REGISTRO = {f"05225000{i:02d}": f"password-{i}" for i in range(1, 7)}
SCELTE = ["SI", "NO", "SI"]


def nuova_elezione(election_id: str = "test"):
    ora = int(time.time())
    return prepara(election_id, "Approvi?", ora, ora + 3600, REGISTRO), ora + 1


def iscritto(e, indice: int, ora: int) -> Elettore:
    """Un elettore che ha già il suo token."""
    matricola, password = list(REGISTRO.items())[indice]
    elettore = Elettore(e.manifest)
    sessione = e.idp.accedi(matricola, password, ora)
    elettore.ricevi_token(e.idp.firma_alla_cieca(sessione, elettore.prepara_richiesta(), ora))
    return elettore


@pytest.fixture(scope="session")
def chiusa():
    e, ora = nuova_elezione()
    elettori = [iscritto(e, i, ora) for i in range(len(SCELTE))]
    schede = [el.deposita(el.prepara_scheda(s)) for el, s in zip(elettori, SCELTE)]
    teste, ricevute = [], []
    for scheda in schede:
        ricevute.append(e.bs.ricevi(scheda, ora))
        teste.append(e.bs.testa_firmata(ora))
    dopo = e.manifest.chiusura + 1
    teste.append(e.bs.chiudi(dopo))
    voci = e.bs.registro.voci
    parziali = [c.decifra_totale(e.manifest, voci, teste) for c in e.commissari]
    return SimpleNamespace(
        e=e, ora=ora, dopo=dopo, elettori=elettori, schede=schede, ricevute=ricevute, teste=teste, voci=voci,
        parziali=parziali, partecipazione=e.idp.partecipazione(dopo),
        risultato=scrutina(e.manifest, voci, parziali[:3]), crl=e.ca.current_crl(),
    )
