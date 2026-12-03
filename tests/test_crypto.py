import random

from src.common.encoding import encode
from src.common.keys import generate_rsa_keypair
from src.crypto import blind_rsa, proofs, threshold
from src.crypto.group import G, P, Q, is_element, random_exponent


def _primo_probabile(n: int, giri: int = 8) -> bool:
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    for _ in range(giri):
        x = pow(random.randrange(2, n - 2), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def test_gruppo_rfc3526():
    esadecimale = format(P, "X")
    assert P.bit_length() == 2048
    assert esadecimale.startswith("FFFFFFFFFFFFFFFFC90FDAA22168C234")
    assert esadecimale.endswith("FFFFFFFFFFFFFFFF")
    assert _primo_probabile(P) and _primo_probabile(Q)
    assert pow(G, Q, P) == 1 and is_element(G) and not is_element(P - 1)


def test_codifica_senza_ambiguita():
    assert encode("x", b"ab", b"c") != encode("x", b"a", b"bc")
    assert encode("x", 1) != encode("y", 1)


def test_firma_cieca_il_firmatario_non_vede_il_messaggio():
    chiave = generate_rsa_keypair()
    pubblica = chiave.public_key()
    messaggio = b"chiave pubblica dell'elettore"
    accecato1, inv = blind_rsa.blind(pubblica, messaggio)
    accecato2, _ = blind_rsa.blind(pubblica, messaggio)
    assert accecato1 != accecato2 and messaggio not in accecato1
    firma = blind_rsa.finalize(pubblica, messaggio, blind_rsa.blind_sign(chiave, accecato1), inv)
    assert blind_rsa.verify(pubblica, messaggio, firma)
    assert not blind_rsa.verify(pubblica, messaggio + b"!", firma)
    assert firma != blind_rsa.blind_sign(chiave, accecato1)  # ciò che l'IdP ha visto non coincide


def test_prova_del_voto():
    chiave = pow(G, random_exponent(), P)
    for voto in (0, 1):
        r = random_exponent()
        c1, c2 = threshold.cifra(chiave, voto, r)
        prova = proofs.prove_bit(chiave, c1, c2, voto, r, b"contesto")
        assert proofs.verify_bit(chiave, c1, c2, prova, b"contesto")
        assert not proofs.verify_bit(chiave, c1, c2, prova, b"altro contesto")
        assert not proofs.verify_bit(chiave, c1, c2 * G % P, prova, b"contesto")


def test_una_scheda_che_vale_due_non_ha_prova_valida():
    chiave = pow(G, random_exponent(), P)
    r = random_exponent()
    c1, c2 = threshold.cifra(chiave, 2, r)
    falsa = proofs.prove_bit(chiave, c1, c2, 1, r, b"c")
    assert not proofs.verify_bit(chiave, c1, c2, falsa, b"c")


def test_soglia_senza_ricostruire_la_chiave():
    contesto = b"dkg"
    dealing = [threshold.Dealing(i, 3, contesto) for i in range(1, 6)]
    for d in dealing:
        assert threshold.verifica_dealing(d.indice, d.impegni, d.prova, 3, contesto)
    impegni = [d.impegni for d in dealing]
    quote = {j: sum(d.quota_per(j) for d in dealing) % Q for j in range(1, 6)}
    for j, quota in quote.items():
        assert threshold.chiave_di_verifica(impegni, j) == pow(G, quota, P)
    h = threshold.chiave_pubblica(impegni)
    voti = [1, 0, 1, 1]
    a, b = threshold.somma(threshold.cifra(h, v, random_exponent()) for v in voti)
    for gruppo in ((1, 2, 3), (2, 4, 5)):
        assert threshold.combina(b, {j: pow(a, quote[j], P) for j in gruppo}, len(voti)) == 3
    try:
        threshold.combina(b, {j: pow(a, quote[j], P) for j in (1, 2)}, len(voti))
    except ValueError:
        pass
    else:
        raise AssertionError("due commissari non devono bastare")
