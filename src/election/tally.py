"""Scrutinio e verifica universale: usano solo dati pubblici, quindi chiunque può rifarli."""
from __future__ import annotations

from dataclasses import dataclass

from src.bulletin_board.bulletin_board import difetto_catena, testa_iniziale
from src.commission.commission import Parziale, conteggiabili, contesto_decifratura
from src.crypto import proofs, threshold
from src.election.manifest import Manifest, verifica_manifest


@dataclass(frozen=True)
class Risultato:
    si: int
    no: int
    schede_contate: int
    escluse: tuple
    parziali: tuple


class VerificaFallita(Exception):
    pass


def _parziale_valida(p: Parziale, manifest: Manifest, a: int, testa: bytes) -> bool:
    return (1 <= p.indice <= manifest.n and p.testa == testa
            and proofs.verify_equal_log(manifest.chiave_di_verifica(p.indice), a, p.d, p.prova,
                                        contesto_decifratura(manifest, p.indice, testa)))


def scrutina(manifest: Manifest, voci, parziali) -> Risultato:
    contate, escluse = conteggiabili(voci, manifest)
    if len(contate) < 2:
        raise VerificaFallita("con meno di due schede non si pubblica un totale")
    a, b = threshold.somma((v.scheda.c1, v.scheda.c2) for v in contate)
    valide = {p.indice: p for p in parziali if _parziale_valida(p, manifest, a, voci[-1].testa)}
    if len(valide) < manifest.soglia:
        raise VerificaFallita(f"servono {manifest.soglia} decifrature parziali valide, ce ne sono {len(valide)}")
    usate = [valide[i] for i in sorted(valide)[:manifest.soglia]]
    si = threshold.combina(b, {p.indice: p.d for p in usate}, len(contate))
    return Risultato(si, len(contate) - si, len(contate), tuple(escluse), tuple(usate))


def verifica_elezione(manifest, ca_certificato, crl, voci, teste, partecipazione, risultato) -> None:
    """Solleva VerificaFallita al primo controllo che non torna."""
    if not verifica_manifest(manifest, ca_certificato, crl):
        raise VerificaFallita("manifest non valido")
    problema = difetto_catena(voci, testa_iniziale(manifest.election_id, manifest.impronta()), teste,
                              manifest.certificato_bs.public_key(), manifest.election_id)
    if problema:
        raise VerificaFallita(problema)
    if (partecipazione.election_id != manifest.election_id
            or not partecipazione.autentica(manifest.certificato_idp.public_key())):
        raise VerificaFallita("dichiarazione di partecipazione non autentica")
    if any(t.ora >= manifest.chiusura and t.lunghezza != len(voci) for t in teste):
        raise VerificaFallita("schede aggiunte dopo la chiusura delle urne")
    ricalcolato = scrutina(manifest, voci, risultato.parziali)
    if (ricalcolato.si, ricalcolato.no, ricalcolato.schede_contate, ricalcolato.escluse) != (
            risultato.si, risultato.no, risultato.schede_contate, risultato.escluse):
        raise VerificaFallita("il risultato dichiarato non è quello che esce dal registro")
    if not ricalcolato.schede_contate <= partecipazione.rilasciati <= manifest.aventi_diritto:
        raise VerificaFallita("più schede che token rilasciati, o più token che aventi diritto")
