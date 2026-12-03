# Referendum elettronico: prototipo riveduto

## Due versioni di questo progetto

| Versione | Quando | Ramo | Etichetta | Cos'è |
|---|---|---|---|---|
| **v1** | settembre 2026 | [`main`](https://github.com/chrisdecesare/07_AlgoritmiProtocolliSicurezza/tree/main) | `v1-consegna-2026-09` | il project work consegnato all'esame |
| **v2** (questa) | dicembre 2026 | [`riprogettazione`](https://github.com/chrisdecesare/07_AlgoritmiProtocolliSicurezza/tree/riprogettazione) | `v2-riprogettazione-2026-12` | protocollo rifatto dopo l'esame: non è ciò che è stato consegnato |


Project work di *Algoritmi e Protocolli per la Sicurezza* (A.A. 2025-2026, Gruppo 7). Su questo ramo, `riprogettazione`, c'è il protocollo **rifatto nel dicembre 2026**; la versione consegnata è su `main`.

- [docs/PROGETTO.md](docs/PROGETTO.md): modello, protocollo, analisi di sicurezza, prestazioni.
- [docs/CORREZIONI.md](docs/CORREZIONI.md): difetti della consegna e come sono stati risolti.

In breve: token a firma cieca, voto cifrato con ElGamal e provato valido, chiave dello scrutinio generata a più mani (3 su 5) e mai ricostruita, si decifra solo il totale e chiunque può controllarlo.

È un prototipo di studio: nessuna rete, nessuna persistenza, aritmetica non a tempo costante. Non va usato per elezioni vere.

## Uso

```
pip install -r requirements.txt
PYTHONPATH=. python -m src.demo_election        # elezione completa
PYTHONPATH=. python -m pytest tests -q          # circa un minuto
PYTHONPATH=. python benchmarks/bench_voto.py
```
