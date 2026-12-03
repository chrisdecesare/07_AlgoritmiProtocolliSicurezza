# Cosa è cambiato rispetto alla consegna

Difetti trovati rileggendo documento e codice del ramo `main`, e come sono stati risolti. I riferimenti §, T e F sono quelli del documento consegnato.

## Incoerenze fra proprietà, protocollo e analisi

| Nella consegna | Qui |
|---|---|
| WP1 (C.2): nessuna entità, «nemmeno quelle trusted», deve correlare identità e scheda. WP2: l'IdP conserva `M ↔ pk_voter` e C.2 dipende dal fatto che lo cancelli. | Token a firma cieca: la tabella non esiste. |
| WP1 (V.2): chiunque può verificare l'esattezza dello scrutinio. §3.5.2 e T.4: la correttezza della decifratura non è verificabile. | Somma omomorfica e prove di decifratura: il totale è verificabile da chiunque. |
| §2.4.2: a urne chiuse la chiave dell'IdP viene revocata, e da allora i token si rifiutano. §3.5.2: l'osservatore verifica i token dopo le elezioni. | La revoca vale dall'istante in cui avviene; alla chiusura non si revoca nulla. |
| WP2: la ricevuta firma `H(C ‖ ID_seq)`. §3.3.3: la ricevuta contiene anche `head_i`, che però non è firmata. | La ricevuta firma elezione, posizione, testa e tracciante. |
| §2.6: dopo un timeout si ripete l'invio. §2.7: il token già usato viene scartato, quindi la ricevuta non arriva mai. | La stessa scheda riceve la stessa ricevuta. |

## Difetti di sicurezza

| Nella consegna | Qui |
|---|---|
| La catena del registro copre `C`, `pk`, `token_id`, ma non firma dell'elettore, token e `head_ref`: si potevano cambiare senza romperla. | Ogni anello copre l'intera scheda. |
| Hash di campi concatenati senza lunghezze né etichette. | Codifica canonica con dominio. |
| La chiave privata dello scrutinio esiste intera due volte (generazione e ricostruzione, T.1). | Generazione distribuita; la chiave non esiste mai. |
| Decifratura di ogni singola scheda, poi mescolata a mano dalla commissione. | Si decifra solo il totale. |
| Decodificatore OAEP scritto a mano, a tempo variabile. | Eliminato. |
| L'IdP conserva `H(password ‖ sale)`, che basta per autenticarsi (T.5). | Password su TLS, hash scrypt. |
| Blocco dei tentativi senza tetto: chiunque poteva escludere un elettore. | Attesa limitata a 300 s. |
| Elenco nominativo di chi ha votato pubblicato a tutti (T.6). | Pubblico solo il numero; elenco ai revisori, vincolato da un hash. |
| IdP e BS usano certificati dello stesso profilo: la verifica non controlla a chi appartengono. | Si controlla anche il nome atteso. |
| Un client compromesso non è rilevabile (T.2). | Sfida di Benaloh: rilevabile con la probabilità che la scheda venga aperta. |
| `head_ref` nel cifrato e nel pacchetto, con tolleranza non fissata nel manifest (5 nel codice). | Rimosso: non impediva le omissioni e faceva rifiutare schede oneste. L'ordine è dato dalla catena. |

## Cosa resta aperto

Vendita volontaria del voto, coercizione dal vivo, correlazione tramite metadati di rete, IdP che vota per gli astenuti senza che questi possano provarlo, furto di credenziali, disponibilità dei server. Dettagli in [PROGETTO.md](PROGETTO.md), sezione 3.

## Cosa si perde

- Il client e la verifica costano di più: circa 0,34 s a scheda contro pochi millisecondi.
- Si usano firma cieca, ElGamal a soglia e prove a conoscenza zero, oltre ciò che il corso chiedeva.
- Un quesito con più di due risposte richiederebbe un cifrato e una prova per ogni opzione, più la prova che la somma è 1.
