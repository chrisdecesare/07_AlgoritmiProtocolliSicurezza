"""Un caso per ciascun difetto corretto e per ciascun attacco che il protocollo dichiara di fermare."""
from dataclasses import replace

import pytest

from tests.conftest import REGISTRO, iscritto, nuova_elezione
from src.ballot.ballot_server import SchedaRifiutata
from src.bulletin_board.bulletin_board import TestaFirmata as Firmata
from src.common.signing import sign
from src.crypto import blind_rsa
from src.bulletin_board.bulletin_board import BulletinBoard, difetto_catena, testa_iniziale as inizio_catena
from src.commission.commission import ScrutinioRifiutato, conteggiabili
from src.election.ballot import difetto
from src.election.manifest import verifica_manifest
from src.election.roles import certificato_valido, NOME_IDP
from src.election.tally import VerificaFallita, scrutina, verifica_elezione
from src.idp.identity_provider import ErroreAutenticazione, TokenGiaRilasciato, TroppiTentativi
from src.voter.client import controlla_apertura


def _verifica(c, **cambi):
    dati = dict(voci=c.voci, teste=c.teste, partecipazione=c.partecipazione, risultato=c.risultato, crl=c.crl)
    dati.update(cambi)
    verifica_elezione(c.e.manifest, c.e.ca.certificate, dati["crl"], dati["voci"], dati["teste"],
                      dati["partecipazione"], dati["risultato"])


def _riscrivi(c, schede):
    registro = BulletinBoard(c.e.manifest.election_id, c.e.manifest.impronta())
    for scheda in schede:
        registro.aggiungi(scheda)
    return registro


def test_percorso_completo(chiusa):
    assert (chiusa.risultato.si, chiusa.risultato.no) == (2, 1)
    _verifica(chiusa)


def test_qualsiasi_terna_di_commissari_da_lo_stesso_totale(chiusa):
    r = scrutina(chiusa.e.manifest, chiusa.voci, chiusa.parziali[2:])
    assert (r.si, r.no) == (2, 1)
    with pytest.raises(VerificaFallita):
        scrutina(chiusa.e.manifest, chiusa.voci, chiusa.parziali[:2])


def test_idp_non_vede_la_chiave_che_firma(chiusa):
    elettore = chiusa.elettori[0]
    visti = [v for coppia in chiusa.e.idp._rilasci.values() for v in coppia]
    assert elettore.chiave_pubblica not in b"".join(visti)
    assert elettore.token not in visti


def test_revoca_dopo_la_chiusura_non_invalida_il_passato():
    e, _ = nuova_elezione("revoca")
    certificato = e.manifest.certificato_idp
    e.ca.revoke_certificate(certificato)          # revocato adesso
    crl = e.ca.current_crl()
    assert certificato_valido(certificato, e.ca.certificate, crl, e.manifest.apertura - 5, NOME_IDP)
    assert not certificato_valido(certificato, e.ca.certificate, crl, e.manifest.apertura + 60, NOME_IDP)
    assert not certificato_valido(certificato, e.ca.certificate, None, e.manifest.apertura, NOME_IDP)


def test_il_certificato_del_bs_non_firma_token(chiusa):
    m = chiusa.e.manifest
    assert not certificato_valido(m.certificato_bs, chiusa.e.ca.certificate, chiusa.crl, m.apertura, NOME_IDP)
    assert not verifica_manifest(replace(m, certificato_idp=m.certificato_bs), chiusa.e.ca.certificate, chiusa.crl)


def test_manifest_modificato(chiusa):
    m = chiusa.e.manifest
    assert verifica_manifest(m, chiusa.e.ca.certificate, chiusa.crl)
    assert not verifica_manifest(replace(m, aventi_diritto=999), chiusa.e.ca.certificate, chiusa.crl)
    assert not verifica_manifest(replace(m, quesito="Altro?"), chiusa.e.ca.certificate, chiusa.crl)


def test_nuovo_invio_identico_riceve_la_stessa_ricevuta(chiusa):
    assert chiusa.e.bs.ricevi(chiusa.schede[0], chiusa.dopo) == chiusa.ricevute[0]
    assert len(chiusa.e.bs.registro.voci) == 3
    assert chiusa.ricevute[0].autentica(chiusa.e.manifest.certificato_bs.public_key())


def test_doppio_voto_manomissione_e_copia():
    e, ora = nuova_elezione("attacchi")
    uno, due = iscritto(e, 0, ora), iscritto(e, 1, ora)
    scheda = uno.deposita(uno.prepara_scheda("SI"))
    e.bs.ricevi(scheda, ora)
    with pytest.raises(SchedaRifiutata, match="un'altra scheda"):
        e.bs.ricevi(uno.deposita(uno.prepara_scheda("NO")), ora)
    seconda = due.deposita(due.prepara_scheda("NO"))
    with pytest.raises(SchedaRifiutata, match="firma"):
        e.bs.ricevi(replace(seconda, c2=scheda.c2), ora)
    with pytest.raises(SchedaRifiutata, match="token"):
        e.bs.ricevi(replace(seconda, token=scheda.token), ora)
    # copia del voto altrui: la prova è legata alla chiave di chi l'ha fatta
    copia = replace(seconda, c1=scheda.c1, c2=scheda.c2, prova=scheda.prova)
    copia = replace(copia, firma=sign(due._chiave, copia.impronta_da_firmare()))
    assert difetto(copia, e.manifest) == "prova di validità del voto non valida"
    with pytest.raises(SchedaRifiutata, match="urne chiuse"):
        e.bs.ricevi(seconda, e.manifest.chiusura)


def test_scheda_di_un_altra_elezione(chiusa):
    altra, _ = nuova_elezione("altra")
    assert difetto(chiusa.schede[0], altra.manifest) == "elezione sbagliata"


def test_sfida_di_benaloh():
    e, ora = nuova_elezione("benaloh")
    elettore = iscritto(e, 0, ora)
    preparata = elettore.prepara_scheda("SI")
    scheda, voto, r = elettore.apri_per_controllo(preparata)
    assert controlla_apertura(scheda, voto, r, e.manifest)
    assert not controlla_apertura(scheda, 1 - voto, r, e.manifest)  # un client che mente viene scoperto
    with pytest.raises(RuntimeError):
        elettore.deposita(preparata)


def test_accesso_e_un_solo_token():
    e, ora = nuova_elezione("idp")
    matricola, password = list(REGISTRO.items())[0]
    for _ in range(3):
        with pytest.raises(ErroreAutenticazione):
            e.idp.accedi(matricola, "sbagliata", ora)
    with pytest.raises(TroppiTentativi):
        e.idp.accedi(matricola, password, ora)
    ora += 10
    sessione = e.idp.accedi(matricola, password, ora)
    from src.voter.client import Elettore
    elettore = Elettore(e.manifest)
    prima = e.idp.firma_alla_cieca(sessione, elettore.prepara_richiesta(), ora)
    assert e.idp.firma_alla_cieca(sessione, elettore.prepara_richiesta(), ora) == prima  # risposta persa
    with pytest.raises(TokenGiaRilasciato):
        e.idp.firma_alla_cieca(sessione, Elettore(e.manifest).prepara_richiesta(), ora)
    assert e.idp.risulta_rilasciato(sessione, ora)


def test_la_catena_copre_firme_e_prova(chiusa):
    m = chiusa.e.manifest
    for cambio in ({"firma": b"x" * 256}, {"token": b"x" * 256}, {"prova": (1, 2, 3, 4)}):
        voci = list(chiusa.voci)
        voci[1] = replace(voci[1], scheda=replace(voci[1].scheda, **cambio))
        problema = difetto_catena(voci, inizio_catena(m.election_id, m.impronta()), chiusa.teste,
                                  m.certificato_bs.public_key(), m.election_id)
        assert problema == "catena interrotta alla posizione 2"


def test_registro_riscritto_o_troncato(chiusa):
    # il BS toglie una scheda e ricostruisce una catena coerente: le teste archiviate lo smascherano
    riscritto = _riscrivi(chiusa, [chiusa.schede[0], chiusa.schede[2]])
    with pytest.raises(VerificaFallita, match="riscritto"):
        _verifica(chiusa, voci=riscritto.voci)
    with pytest.raises(ScrutinioRifiutato):
        chiusa.e.commissari[0].decifra_totale(chiusa.e.manifest, chiusa.voci[:2], chiusa.teste)


def test_risultato_falso(chiusa):
    with pytest.raises(VerificaFallita, match="risultato dichiarato"):
        _verifica(chiusa, risultato=replace(chiusa.risultato, si=3, no=0))


def test_decifratura_parziale_falsa(chiusa):
    finta = replace(chiusa.parziali[0], d=chiusa.parziali[1].d)
    with pytest.raises(VerificaFallita, match="parziali valide"):
        scrutina(chiusa.e.manifest, chiusa.voci, [finta, *chiusa.parziali[1:3]])


def test_piu_schede_che_token(chiusa):
    falsa = replace(chiusa.partecipazione, rilasciati=2)
    with pytest.raises(VerificaFallita, match="non autentica"):
        _verifica(chiusa, partecipazione=falsa)


def test_voci_ripetute_non_contano_due_volte(chiusa):
    registro = _riscrivi(chiusa, [*chiusa.schede, chiusa.schede[0]])
    contate, escluse = conteggiabili(registro.voci, chiusa.e.manifest)
    assert len(contate) == 3 and escluse == [(4, "seconda scheda con lo stesso token")]


def test_con_la_chiave_cieca_non_si_falsifica_la_partecipazione(chiusa):
    """Un elettore può farsi firmare qualunque cosa dalla chiave dei token: non deve valere altrove."""
    m = chiusa.e.manifest
    assert m.certificato_idp.public_key().public_numbers() != m.certificato_idp_token.public_key().public_numbers()
    assert not verifica_manifest(replace(m, certificato_idp_token=m.certificato_idp), chiusa.e.ca.certificate,
                                 chiusa.crl)
    chiave = m.certificato_idp_token.public_key()
    falsa = replace(chiusa.partecipazione, rilasciati=6)
    messaggio = b"dichiarazione falsa"
    accecato, inverso = blind_rsa.blind(chiave, messaggio)
    firma = blind_rsa.finalize(chiave, messaggio, blind_rsa.blind_sign(chiusa.e.idp._chiave_token, accecato), inverso)
    assert not replace(falsa, firma=firma).autentica(m.certificato_idp.public_key())


def test_elenco_per_i_revisori(chiusa):
    elenco = chiusa.e.idp.elenco_per_revisori(chiusa.dopo)
    assert chiusa.partecipazione.elenco_coerente(elenco)
    assert not chiusa.partecipazione.elenco_coerente(elenco[:-1])
    assert not chiusa.partecipazione.elenco_coerente([*elenco[:-1], "0522599999"])


def test_schede_aggiunte_dopo_la_chiusura(chiusa):
    """Un osservatore ha una testa presa a urne chiuse con meno schede: il BS ne ha aggiunte dopo."""
    voci = chiusa.voci
    bs = chiusa.e.bs
    impronta = Firmata.impronta_di(bs.manifest.election_id, 2, voci[1].testa, bs.manifest.chiusura, False)
    testa = Firmata(bs.manifest.election_id, 2, voci[1].testa, bs.manifest.chiusura, False,
                         sign(bs._chiave, impronta))
    with pytest.raises(VerificaFallita, match="dopo la chiusura"):
        _verifica(chiusa, teste=[*chiusa.teste, testa])
