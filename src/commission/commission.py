"""I commissari: generano insieme la chiave senza mai possederla intera e decifrano solo il totale."""
from __future__ import annotations

from dataclasses import dataclass

from src.bulletin_board.bulletin_board import difetto_catena, testa_iniziale
from src.common.encoding import digest
from src.common.keys import generate_rsa_keypair
from src.common.signing import sign
from src.crypto import proofs, threshold
from src.crypto.group import G, P, Q
from src.election.ballot import difetto
from src.election.manifest import Manifest, contesto_dkg


class CerimoniaFallita(Exception):
    pass


class ScrutinioRifiutato(Exception):
    pass


def conteggiabili(voci, manifest: Manifest) -> tuple[list, list]:
    """Regola unica e pubblica: schede valide, la prima per ogni chiave e per ogni cifrato.

    Restituisce (voci contate, [(posizione, motivo) delle escluse]).
    """
    contate, escluse, chiavi, cifrati = [], [], set(), set()
    for voce in voci:
        s = voce.scheda
        motivo = difetto(s, manifest)
        if motivo is None and s.chiave_elettore in chiavi:
            motivo = "seconda scheda con lo stesso token"
        if motivo is None and (s.c1, s.c2) in cifrati:
            motivo = "cifrato ripetuto"
        if motivo:
            escluse.append((voce.posizione, motivo))
            continue
        chiavi.add(s.chiave_elettore)
        cifrati.add((s.c1, s.c2))
        contate.append(voce)
    return contate, escluse


def contesto_decifratura(manifest: Manifest, indice: int, testa: bytes) -> bytes:
    return digest("decifratura", manifest.impronta(), indice, testa)


@dataclass(frozen=True)
class Parziale:
    indice: int
    testa: bytes            # testa finale del registro su cui è stata calcolata
    d: int                  # c1 del totale elevato alla quota
    prova: tuple


class Commissario:
    def __init__(self, indice: int, election_id: str, soglia: int):
        self.indice = indice
        self.chiave_firma = generate_rsa_keypair()
        self._dealing = threshold.Dealing(indice, soglia, contesto_dkg(election_id))
        self._quota = None

    # --- cerimonia di apertura ------------------------------------------

    @property
    def impegni(self):
        return self._dealing.impegni

    @property
    def prova(self):
        return self._dealing.prova

    def quota_per(self, j: int) -> int:
        """Va consegnata al solo commissario j, su canale cifrato e autenticato."""
        return self._dealing.quota_per(j)

    def ricevi_quote(self, quote: dict[int, int], impegni: dict[int, list]) -> None:
        for mittente, quota in quote.items():
            if pow(G, quota, P) != threshold.valore_atteso(impegni[mittente], self.indice):
                raise CerimoniaFallita(f"quota non coerente dal commissario {mittente}")
        self._quota = sum(quote.values()) % Q
        self._dealing.dimentica()

    def firma_manifest(self, manifest: Manifest) -> bytes:
        i = self.indice - 1
        if manifest.impegni[i] != self.impegni or manifest.chiave_di_verifica(self.indice) != pow(G, self._quota, P):
            raise CerimoniaFallita("il manifest non corrisponde alla mia quota")
        return sign(self.chiave_firma, manifest.impronta())

    # --- scrutinio ------------------------------------------------------

    def decifra_totale(self, manifest: Manifest, voci, teste) -> Parziale:
        """Il commissario ricontrolla il registro e calcola da sé il totale cifrato.

        Non accetta cifrati dall'esterno, quindi non decifra mai una scheda singola.
        """
        problema = difetto_catena(voci, testa_iniziale(manifest.election_id, manifest.impronta()), teste,
                                  manifest.certificato_bs.public_key(), manifest.election_id)
        if problema:
            raise ScrutinioRifiutato(problema)
        contate, _ = conteggiabili(voci, manifest)
        if len(contate) < 2:
            raise ScrutinioRifiutato("con meno di due schede il totale rivelerebbe il voto")
        a, _ = threshold.somma((v.scheda.c1, v.scheda.c2) for v in contate)
        testa = voci[-1].testa
        prova = proofs.prove_equal_log(self._quota, a, contesto_decifratura(manifest, self.indice, testa))
        return Parziale(self.indice, testa, pow(a, self._quota, P), prova)
