"""Elezione completa: PYTHONPATH=. python -m src.demo_election"""
from __future__ import annotations

import time

from src.election.manifest import verifica_manifest
from src.election.setup import prepara
from src.election.tally import scrutina, verifica_elezione
from src.voter.client import Elettore, controlla_apertura


def main() -> None:
    ora = int(time.time())
    registro = {f"05225000{i:02d}": f"password-di-prova-{i}" for i in range(1, 7)}
    e = prepara("referendum-demo", "Approvi la proposta?", ora, ora + 3600, registro)
    crl = e.ca.current_crl()
    assert verifica_manifest(e.manifest, e.ca.certificate, crl)
    print("Manifest verificato: 5 commissari, soglia 3, chiave privata mai ricostruita.")

    ora += 1
    teste, ricevute = [], []
    scelte = ["SI", "NO", "SI", "SI"]  # due studenti si astengono
    for (matricola, password), scelta in zip(registro.items(), scelte):
        elettore = Elettore(e.manifest)
        sessione = e.idp.accedi(matricola, password, ora)
        elettore.ricevi_token(e.idp.firma_alla_cieca(sessione, elettore.prepara_richiesta(), ora))
        if not ricevute:  # il primo elettore usa la sfida di Benaloh
            aperta = elettore.apri_per_controllo(elettore.prepara_scheda(scelta))
            print("Scheda di controllo coerente:", controlla_apertura(*aperta, e.manifest))
        ricevute.append(e.bs.ricevi(elettore.deposita(elettore.prepara_scheda(scelta)), ora))
        teste.append(e.bs.testa_firmata(ora))
        print(f"  scheda {ricevute[-1].posizione}: tracciante {ricevute[-1].tracciante.hex()[:16]}…")

    dopo = e.manifest.chiusura + 1
    teste.append(e.bs.chiudi(dopo))
    voci = e.bs.registro.voci
    partecipazione = e.idp.partecipazione(dopo)
    parziali = [c.decifra_totale(e.manifest, voci, teste) for c in e.commissari[:3]]
    risultato = scrutina(e.manifest, voci, parziali)
    print(f"Risultato: SI {risultato.si}, NO {risultato.no} su {risultato.schede_contate} schede "
          f"({partecipazione.rilasciati} token, {e.manifest.aventi_diritto} aventi diritto).")
    verifica_elezione(e.manifest, e.ca.certificate, crl, voci, teste, partecipazione, risultato)
    print("Verifica universale superata con i soli dati pubblici.")


if __name__ == "__main__":
    main()
