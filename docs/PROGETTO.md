# Referendum elettronico di Ateneo: progetto riveduto

Riprogettazione, scritta a dicembre 2026, del project work del Gruppo 7 (Salvatore Addeo, Christian De Cesare) per *Algoritmi e Protocolli per la Sicurezza*, A.A. 2025-2026. **Non è il documento consegnato**: quello resta sul ramo `main`. Qui si usano anche strumenti non trattati nel corso. Cosa è cambiato e perché è in [CORREZIONI.md](CORREZIONI.md).

## 1. Modello (WP1)

### 1.1 Scopo

Referendum SI/NO fra gli iscritti. Ogni avente diritto esprime al più un voto, non modificabile.

### 1.2 Attori

| Attore | Cosa fa | Cosa vede |
|---|---|---|
| CA di Ateneo | certifica IdP, Ballot Server e commissari, pubblica la CRL | chiavi pubbliche |
| Elettore e suo client | crea una chiave usa e getta, cifra il voto, verifica | il proprio voto |
| Identity Provider (IdP) | autentica e firma alla cieca un token per studente | chi ha chiesto un token |
| Ballot Server (BS) | controlla e registra le schede | pseudonimi e voti cifrati |
| Registro pubblico | catena di hash con teste firmate | è leggibile da tutti |
| Commissari (5, soglia 3) | generano la chiave e decifrano il solo totale | la propria quota |
| Osservatori | archiviano le teste e rifanno le verifiche | solo dati pubblici |
| Revisori | controllano l'elenco di chi ha ottenuto un token | le matricole, non i voti |

### 1.3 Avversari

Intercettatore di rete (passivo o attivo); elettore disonesto; ladro di credenziali; gestore disonesto di IdP o di BS; IdP e BS in accordo; fino a 2 commissari disonesti; coercitore o compratore di voti; client compromesso.

### 1.4 Proprietà, con il loro limite

Ogni proprietà è enunciata nella forma che il protocollo garantisce davvero.

| | Proprietà | Vale se |
|---|---|---|
| S1 | **Segretezza**: nessuno apprende il voto di una scheda | meno di 3 commissari colludono; client integro; vale l'ipotesi DDH |
| S2 | **Non correlabilità**: scheda e matricola non si collegano con i dati del protocollo, nemmeno unendo IdP e BS | non si incrociano indirizzi di rete e orari |
| S3 | **Nessuna prova consegnata dal sistema**: la ricevuta non dice come si è votato | l'elettore non conserva di proposito la casualità |
| I1 | Solo chi ha un token firmato dall'IdP vota | chiave e IdP non compromessi |
| I2 | Al più una scheda conteggiata per token | verificabile da chiunque |
| I3 | Ogni scheda contiene 0 oppure 1 | verificabile da chiunque |
| I4 | Schede registrate non alterate né tolte di nascosto | almeno un osservatore o elettore conserva teste o ricevute |
| V1 | **Individuale**: la mia scheda è sul registro e contiene ciò che ho scelto | l'elettore usa la sfida e controlla il tracciante |
| V2 | **Universale**: il totale è la somma delle schede valide del registro | verificabile da chiunque, senza fidarsi di nessun attore |
| D1 | Lo scrutinio riesce con 2 commissari assenti | almeno 3 disponibili |

**Priorità quando confliggono:** integrità e verificabilità, poi segretezza, poi disponibilità.

**Non garantito:** resistenza a chi vende volontariamente il voto o è osservato mentre vota; disponibilità contro attacchi alla rete; protezione da chi ruba le credenziali.

### 1.5 Completezza

Se tutti sono onesti, ogni avente diritto ottiene un token, deposita una scheda, riceve una ricevuta, ritrova il proprio tracciante sul registro; tre commissari qualsiasi producono lo stesso totale, che chiunque può ricalcolare.

## 2. Protocollo (WP2)

### 2.1 Primitive

| Uso | Scelta |
|---|---|
| Hash | SHA-256 |
| Codifica di ciò che si firma o si hasha | etichetta di dominio e campi prefissati dalla lunghezza (`common/encoding.py`) |
| Firme di certificati, ricevute, teste, schede | RSA-2048, PSS con SHA-256 |
| Token | firma cieca RSA, RFC 9474, RSABSSA-SHA384-PSS-Deterministic |
| Cifratura del voto | ElGamal esponenziale nel sottogruppo di ordine primo q del gruppo MODP a 2048 bit (RFC 3526) |
| Chiave dello scrutinio | generazione distribuita con impegni di Feldman (Joint-Feldman), soglia 3 su 5 |
| Validità del voto | prova disgiuntiva di Chaum-Pedersen, Fiat-Shamir |
| Correttezza della decifratura | prova di uguaglianza di logaritmi (Chaum-Pedersen), Fiat-Shamir |
| Password | scrypt (n=2^14, r=8, p=1), sale di 32 byte |
| Canali | TLS con server autenticato (assunto, non realizzato) |

La sfida di Fiat-Shamir include sempre l'intero enunciato e il contesto (elezione e chiave dell'elettore, oppure manifest, commissario e testa finale).

### 2.2 Preparazione

1. La CA emette i certificati. L'IdP ne ha **due**: uno per le proprie dichiarazioni e uno per la sola firma cieca. Chi firma alla cieca non sa cosa firma, quindi quella chiave non può servire ad altro ed è nuova a ogni elezione.
2. Ogni commissario sceglie un polinomio di grado 2, pubblica gli impegni e la prova di conoscenza del termine noto, e consegna agli altri le quote su canale cifrato. Ognuno controlla le quote ricevute contro gli impegni; se una non torna la cerimonia si annulla. La quota finale di ciascuno è la somma. La chiave privata dell'elezione **non viene mai calcolata**.
3. Si compone il **manifest**: identificativo, quesito, apertura e chiusura (secondi Unix), numero di aventi diritto, soglia, i tre certificati di IdP e BS, i certificati dei commissari, gli impegni e le prove. La chiave pubblica dell'elezione si ricava dagli impegni.
4. Lo firmano tutti e 5 i commissari (dopo aver controllato che corrisponda alla propria quota) e la CA.

Il client verifica il manifest prima di usarlo. L'unica radice di fiducia da avere in anticipo è il certificato della CA.

### 2.3 Token

1. L'elettore accede all'IdP con matricola e password, sul canale TLS. Dopo 3 errori l'attesa raddoppia a ogni tentativo, fino a 300 s: un blocco illimitato permetterebbe di impedire il voto altrui.
2. Il client genera la coppia RSA dell'elettore `(sk, pk)`, forma `M = encode("token", elezione, pk)` e invia all'IdP `M` accecato.
3. L'IdP firma alla cieca, **una volta per matricola**. Se riceve di nuovo la stessa richiesta restituisce la stessa risposta (risposta persa); una richiesta diversa è rifiutata.
4. Il client toglie l'accecamento e ottiene il token, una normale firma PSS di `M`.

L'IdP conserva la matricola e l'hash della richiesta accecata, che non dice nulla su `pk`. Non esiste quindi una tabella matricola-chiave da proteggere o distruggere.

### 2.4 Scheda

1. Voto `v` in {0, 1}, casualità `r` in [1, q): `c1 = g^r`, `c2 = g^v · h^r`.
2. Prova che `(c1, c2)` cifra 0 oppure 1.
3. Scheda: `(elezione, pk, token, c1, c2, prova)` più la firma dell'elettore su tutto.
4. **Controllare o depositare** (sfida di Benaloh): preparata la scheda, l'elettore può chiedere di aprirla; il client rivela `v` e `r` e un secondo dispositivo ricalcola il cifrato. Una scheda aperta non si deposita: se ne prepara un'altra. Un client che cifra un voto diverso da quello scelto non sa in anticipo se sarà controllato.
5. Depositata la scheda, il client cancella `r` e `sk` e mostra il **tracciante**, l'hash della scheda.

### 2.5 Registrazione

Il BS controlla, in quest'ordine:

1. se per quella chiave ha già accettato **esattamente la stessa scheda**, restituisce la stessa ricevuta;
2. urne aperte;
3. identificativo dell'elezione;
4. token valido per `pk`;
5. chiave RSA di 2048 bit;
6. firma dell'elettore;
7. prova di validità (con appartenenza degli elementi al sottogruppo);
8. nessun'altra scheda accettata per quella chiave;
9. cifrato non già presente.

Accettata la scheda, aggiunge l'anello `H("anello", testa precedente, posizione, intera scheda)` e rilascia la ricevuta firmata `(elezione, posizione, testa, tracciante)`. La prima testa è `H("testa-0", elezione, impronta del manifest)`.

A intervalli regolari il BS pubblica una testa firmata `(elezione, lunghezza, testa, ora, finale)`; gli osservatori la archiviano.

### 2.6 Chiusura e scrutinio

1. Alla chiusura il BS smette di accettare e firma la testa **finale**.
2. L'IdP pubblica il numero firmato dei token rilasciati e l'hash dell'elenco delle matricole; consegna l'elenco ai revisori. Ogni studente, anche astenuto, può chiedere se risulta avere un token.
3. **Voci contate** (regola unica, che chiunque applica): le schede del registro che passano i controlli 3-7, la prima per ogni chiave e per ogni cifrato. Le escluse sono elencate con il motivo.
4. Ogni commissario verifica catena e teste, applica la regola, moltiplica i cifrati delle voci contate `(A, B)` e pubblica `D_i = A^(s_i)` con la prova. Non accetta cifrati dall'esterno, quindi non decifra mai una scheda singola. Con meno di 2 schede non decifra.
5. Con 3 parziali valide: `g^SI = B / Π D_i^(λ_i)`, `λ_i` coefficienti di Lagrange; `SI` si trova per tentativi fra 0 e il numero di schede, `NO` è la differenza.
6. Si pubblicano risultato, voci escluse e parziali usate.

La chiave del token **non viene revocata** alla chiusura: la sua parte privata si distrugge e il certificato scade. La revoca serve solo in caso di compromissione, e conta dall'istante in cui avviene.

### 2.7 Verifica universale

Con soli dati pubblici (`election/tally.py`, `verifica_elezione`):

1. manifest: certificati, firme di commissari e CA, prove della generazione della chiave;
2. catena del registro, teste firmate (anche quelle archiviate), un'unica testa finale;
3. nessuna testa presa dopo la chiusura con meno voci di quella finale;
4. dichiarazione dell'IdP autentica;
5. ricalcolo delle voci contate, del totale cifrato, verifica delle parziali e del risultato;
6. `schede contate ≤ token rilasciati ≤ aventi diritto`.

I revisori controllano inoltre che l'elenco ricevuto abbia l'hash e la lunghezza dichiarati e che le matricole siano aventi diritto.

### 2.8 Voto non modificabile

Scelta esplicita: sostituire il voto aiuterebbe contro la coercizione, ma richiederebbe di collegare più schede dello stesso pseudonimo e di definire quale vale.

## 3. Analisi di sicurezza (WP3)

### 3.1 Segretezza e non correlabilità

- Sulla rete e sul registro il voto è un cifrato ElGamal (IND-CPA sotto DDH). La copia di una scheda altrui, anche rimescolata, non produce una prova valida perché chi copia non conosce `r` e la prova è legata a `pk`.
- La firma cieca è perfettamente nascondente: anche un IdP illimitato non collega la richiesta vista al token comparso.
- **Residuo, metadati.** IdP e BS che incrociano indirizzi e orari possono indovinare il collegamento. Anche l'ordine delle schede e le teste periodiche aiutano. Contromisure: ritiro del token in un momento separato dal voto, invio ritardato, rete anonimizzante. Nessuna è nel prototipo.
- **Residuo, commissari.** Tre commissari disonesti possono decifrare singole schede fuori dalla procedura.
- **Residuo, pochi voti.** Il totale rivela i voti se tutti votano uguale o se le schede sono pochissime. In un'elezione vera la soglia minima andrebbe fissata più alta di 2.

### 3.2 Integrità e verificabilità

| Attacco | Esito |
|---|---|
| BS altera una scheda | firma dell'elettore e catena non tornano |
| BS toglie o riordina schede e riscrive la catena | contraddice una testa o una ricevuta già consegnata |
| BS inserisce schede proprie | non ha token |
| Elettore vota due volte | rifiutato; se il BS la inserisce, la regola di conteggio la esclude |
| Scheda che vale 2 o -1 | nessuna prova valida |
| Commissari pubblicano un totale falso | le prove delle parziali non tornano, anche se disonesti sono tutti e 5 |
| IdP firma token in più | schede oltre il numero dichiarato, oppure elenco consegnato ai revisori più lungo dei votanti reali |
| Client cambia il voto | scoperto con probabilità pari a quella che l'elettore apra la scheda |

**Residuo, IdP.** L'IdP può firmare token per studenti che si astengono, includerli nell'elenco e negare loro il rilascio quando chiedono. Se ne accorge solo chi, astenuto, confronta la propria posizione con i revisori. Senza una chiave personale dello studente l'astenuto non può dimostrare di non aver chiesto il token: è il limite più importante rimasto.

**Residuo, soppressione prima della ricevuta.** Un BS può ignorare una scheda; l'elettore non riceve ricevuta e può riprovare, ma non ha modo di dimostrare il rifiuto.

**Residuo, generazione della chiave.** Joint-Feldman consente a un commissario che parla per ultimo di influenzare la distribuzione della chiave pubblica (Gennaro et al.). Le prove di conoscenza impediscono di annullare i contributi altrui; per un sistema reale si usa la variante di Pedersen.

### 3.3 Autenticazione

Un database dell'IdP rubato contiene solo hash scrypt: per entrare bisogna prima indovinare la password. Il furto della password (phishing, malware) resta non coperto; il legittimo titolare se ne accorge perché il suo token risulta già rilasciato. In produzione l'accesso andrebbe delegato al sistema di Ateneo con secondo fattore.

### 3.4 Coercizione

La ricevuta e il registro non dicono come si è votato. Un elettore che conserva `r` può però dimostrarlo a un compratore, e chi lo osserva mentre vota lo vede. Il protocollo **non** è resistente alla coercizione in senso forte.

### 3.5 Disponibilità

BS e IdP sono singoli punti di guasto. Lo scrutinio tollera 2 commissari assenti; la preparazione richiede tutti e 5. Gli invii ripetuti dopo una risposta persa sono innocui. Chi conosce una matricola può rallentarne l'accesso al massimo di 300 s per tentativo errato.

### 3.6 Assunzioni

1. CA onesta; certificato della CA noto ai client.
2. Almeno 3 commissari onesti per la segretezza, almeno 3 presenti per il risultato.
3. Registro degli aventi diritto corretto; revisori indipendenti dall'IdP.
4. Client integro per la segretezza (per l'integrità del voto c'è la sfida).
5. Almeno un osservatore o elettore onesto che conservi teste o ricevute e le confronti.
6. Canali TLS autenticati, anche fra commissari durante la preparazione.
7. Orologi di IdP, BS e osservatori sincronizzati entro pochi secondi.

## 4. Prototipo e prestazioni (WP4)

### 4.1 Corrispondenza con il codice

| Sezione | Modulo |
|---|---|
| 2.1 | `src/common/`, `src/crypto/` |
| CA e CRL | `src/ca/` |
| 2.2 | `src/election/setup.py`, `manifest.py`, `roles.py`, `src/crypto/threshold.py` |
| 2.3 | `src/idp/`, `src/crypto/blind_rsa.py` |
| 2.4 | `src/voter/`, `src/election/ballot.py`, `src/crypto/proofs.py` |
| 2.5 | `src/ballot/`, `src/bulletin_board/` |
| 2.6, 2.7 | `src/commission/`, `src/election/tally.py` |

**Cosa il prototipo non fa:** niente rete né TLS (gli attori sono oggetti nello stesso processo, anche lo scambio delle quote è una chiamata); niente persistenza; l'orario è un parametro; l'aritmetica di Python non è a tempo costante; la cancellazione di segreti dalla memoria non è garantita dal linguaggio.

### 4.2 Misure

Python 3.13.7, Windows x86-64, un solo processo, 3 dicembre 2026 (`benchmarks/bench_voto.py`).

| Operazione | media (ms) | n |
|---|---|---|
| Preparazione completa (CA, chiavi, DKG, manifest) | 6520 | 3 |
| Verifica del manifest | 423 | 5 |
| Client: chiave RSA-2048 | 69 | 10 |
| IdP: accesso (scrypt) | 122 | 10 |
| IdP: firma cieca | 13 | 1 |
| Client: cifratura, prova e firma | 329 | 10 |
| Verifica di una scheda | 340 | 10 |
| Commissario: controllo di 10 schede e decifratura parziale | 3608 | 3 |
| Scrutinio verificato di 10 schede | 3966 | 3 |

Scheda codificata: 2432 byte; token: 256 byte.

Il costo dominante sono le esponenziazioni a 2048 bit (circa 37 ms l'una in Python puro). Verificare una scheda costa 0,34 s: con 10 000 schede, circa 57 minuti su un core per ciascuno che rifà la verifica, divisibili fra più core perché le schede sono indipendenti. È il prezzo della verificabilità universale; un prototipo su curva ellittica o con una libreria nativa (GMP) lo ridurrebbe di molto.
