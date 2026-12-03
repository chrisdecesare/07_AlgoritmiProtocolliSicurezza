"""Costi e dimensioni del protocollo: PYTHONPATH=. python benchmarks/bench_voto.py"""
from __future__ import annotations

import platform
import statistics
import time

from cryptography.hazmat.primitives import serialization

from src.election.ballot import difetto
from src.election.manifest import verifica_manifest
from src.election.setup import prepara
from src.election.tally import scrutina
from src.voter.client import Elettore


def misura(nome: str, funzione, volte: int):
    tempi, risultato = [], None
    for _ in range(volte):
        t = time.perf_counter()
        risultato = funzione()
        tempi.append((time.perf_counter() - t) * 1000)
    scarto = statistics.stdev(tempi) if volte > 1 else 0.0
    print(f"| {nome} | {statistics.mean(tempi):.1f} | {scarto:.1f} | {volte} |")
    return risultato


def main() -> None:
    ora = int(time.time())
    registro = {f"m{i}": f"p{i}" for i in range(30)}
    print(f"Python {platform.python_version()}, {platform.system()} {platform.machine()}\n")
    print("| Operazione | media (ms) | dev. std | n |\n|---|---|---|---|")
    e = misura("preparazione completa (CA, chiavi, DKG, manifest)",
               lambda: prepara("bench", "?", ora, ora + 3600, registro), 3)
    crl = e.ca.current_crl()
    misura("verifica del manifest", lambda: verifica_manifest(e.manifest, e.ca.certificate, crl), 5)
    ora += 1
    elettore = misura("client: generazione chiave RSA-2048", lambda: Elettore(e.manifest), 10)
    sessione = misura("IdP: accesso (scrypt)", lambda: e.idp.accedi("m0", "p0", ora), 10)
    richiesta = misura("client: accecamento", elettore.prepara_richiesta, 1)
    cieca = misura("IdP: firma cieca", lambda: e.idp.firma_alla_cieca(sessione, richiesta, ora), 1)
    elettore.ricevi_token(cieca)
    preparata = misura("client: cifratura, prova e firma", lambda: elettore.prepara_scheda("SI"), 10)
    scheda = preparata.scheda
    misura("verifica di una scheda (BS, commissari, osservatori)", lambda: difetto(scheda, e.manifest), 10)

    schede = []
    for i in range(10):
        el = Elettore(e.manifest)
        s = e.idp.accedi(f"m{i + 1}", f"p{i + 1}", ora)
        el.ricevi_token(e.idp.firma_alla_cieca(s, el.prepara_richiesta(), ora))
        schede.append(el.prepara_scheda("SI" if i % 2 else "NO").scheda)
    for s in schede:
        e.bs.ricevi(s, ora)
    dopo = e.manifest.chiusura + 1
    teste = [e.bs.chiudi(dopo)]
    voci = e.bs.registro.voci
    parziale = misura("commissario: controllo del registro (10 schede) e decifratura parziale",
                      lambda: e.commissari[0].decifra_totale(e.manifest, voci, teste), 3)
    parziali = [parziale] + [c.decifra_totale(e.manifest, voci, teste) for c in e.commissari[1:3]]
    misura("scrutinio verificato (10 schede)", lambda: scrutina(e.manifest, voci, parziali), 3)

    certificato = e.manifest.certificato_idp.public_bytes(serialization.Encoding.DER)
    print(f"\nScheda codificata: {len(scheda.codifica())} byte; token: {len(scheda.token)} byte; "
          f"certificato IdP: {len(certificato)} byte.")


if __name__ == "__main__":
    main()
