# Hypothèses et expériences

Format :
```
## H<n> — <énoncé court>
- Statut : ouverte | confirmée | réfutée
- Fondée sur : traces/<dossier> (lignes / horodatages)
- Autres explications possibles :
- Expérience : … (AUTO via tools/ | EXPÉRIENCE HUMAINE)
- Si vraie : … / Si fausse : …
```

---

# Revue sceptique — J23 (enrôlement natif via FileVault-create / `fv_new_kek` 0x42) : VERDICT = MORT-NÉ — 2026-12-07 (agent sceptique)

> Mission : trancher AVANT de dépenser un « go » d'Albert + reboot. Hypothèse J23 (`docs/native_passcode_fv.md`
> §« Grille d'émission fv_new_kek » + §cible 2 ; grille pour coder : §2/§3) : émettre `fv_new_kek` (TAG fil 0x42) qui
> absorbe NOTRE matériel brut SANS ACM, en espérant que ça « pose » le secret que `verify_secret` (0x21) teste sur le
> keybag (→ faire disparaître le −5). Sources relues (hors-ligne, aucune écriture, aucun code) : `native_passcode_fv.md`,
> `sks_keybag_unlock.md` §4/§5/§6/§7/§9, `native_credential_blob.md`, `messages.md`, `verification_status.md`.

## VERDICT — **MORT-NÉ** (ne vaut PAS un run best-guess ; aller au pivot MATCH-sous-macOS)

Question centrale posée : `fv_new_kek` produit-il une clé de VOLUME (KEK) distincte du secret de keybag que
`verify_secret` lit, ou peut-il faire disparaître le −5 ? **Réponse : KEK ≠ secret keybag, et rien — ni binaire, ni
trace — ne relie 0x42 à l'état « secret posé » que teste 0x21.** Trois constats qui se recoupent (du plus fort au plus
faible), puis l'inconnue honnête qui empêche le « 100 % », et pourquoi elle ne sauve quand même pas J23.

### Raison décisive n°1 — `fv_new_kek` est 0 occurrence dans TOUTE la capture, y compris l'enrôlement RÉUSSI (VU trace)
`fv_new_kek` (0x42) **n'apparaît JAMAIS** dans la trace de référence `20261206-012002` — ni à la création de compte, ni
pendant l'enrôlement Touch ID réussi (`native_passcode_fv.md` §cible 3 + §grille : « 0 occurrence en capture »). Or c'est
dans cette même capture que le **1er `verify_secret` qui RÉUSSIT** (`003319_12_A`, resp TAG 0xa1 PARAM 0x00) opère : il
porte un **credential ACM 16 o** (jeton `PasscodeValidated`), et l'état « secret posé » du keybag vient de la **session
FileVault/ACM** (passcode-set userland), **PAS** d'un `fv_new_kek`. **VU (absence de 0x42) + VU (octets du verify_secret
qui réussit).** → **macOS lui-même ne pose jamais, via 0x42, le secret que `verify_secret` teste.** Émettre 0x42 sur notre
keybag natif n'a donc **aucun appui** dans le seul exemple où −5 devient 0x00.

### Raison décisive n°2 — la sortie de 0x42 est un blob RENDU à l'appelant, pas une écriture dans le keybag (VU kext)
Grille VU (`native_passcode_fv.md` §2, offsets lus dans `__ipc_fv_new_kek` @`0x9973cac`) : 0x42 prend en **entrée** le
matériel brut (+0x70/+0x78) + UUID 16 o + `options`, et rend en **SORTIE** un **KEK enveloppé** (champ `blob`(+0x90/+0x98)
recopié dans l'`aks_fv_data_s` du caller après `blraa` si `w0==0`). Sémantique VU/DÉDUITE : l'AP (CoreStorage/APFS)
**stocke ce KEK sur le disque** ; l'op « fabrique le matériel de chiffrement d'un VOLUME », elle ne mute pas un slot
« secret » du keybag. `verify_secret` (0x21), lui, teste le **secret stocké du keybag** (posé par `change_secret` 0x07).
**Objets de cycles de vie distincts** : un KEK rendu à l'AP vs un secret interne au keybag. **VU (flot de sortie) /
DÉDUIT (rôle).** `native_passcode_fv.md` §6 et §cible 2 le disent net : « aucune des deux [0x40/0x42] ne pose la
passphrase de keybag que teste verify_secret… Rien dans `kernel.macho` ne relie le KEK créé par 0x42 au secret testé par
`verify_secret`. »

### Raison décisive n°3 — l'op DÉDIÉE au secret de keybag existe déjà et est murée ; 0x42 n'est pas « plus proche »
`change_secret` (0x07) est la **seule** op qui écrit un secret de NOTRE choix dans le keybag (grille 4 blobs,
`sks_keybag_unlock.md` §7). Elle a rendu **−13** sur notre keybag SYSTEM (§9, précondition/classe SEPOS). 0x42 n'est pas
un chemin « plus probable » pour poser un secret : c'est une op de **clé de volume** qui se trouve seulement accepter des
octets bruts. Le −5 de `verify_secret` est, de l'avis déjà posé (§9.5, DÉDUIT fort), un **artefact du −13** (« pas de
secret posé »), pas un verrou que 0x42 adresse.

### L'inconnue honnête (VU du périmètre) — et pourquoi elle ne ressuscite pas J23
`native_passcode_fv.md` est explicite : **si** le SEP liait en interne le KEK de 0x42 au secret de keybag, le −5
tomberait — mais ce lien est **SEPOS-interne, INVISIBLE dans `kernel.macho` (INCONNU)**. C'est le seul interstice qui
empêche un « mort-né à 100 % ». Il ne sauve pas J23 pour deux raisons : (a) **aucune preuve positive** ne l'étaie (ni
binaire, ni trace), et il est **contredit** par la raison n°1 (macOS n'utilise pas 0x42 pour ça) ; (b) même en pariant,
**le run ne serait pas discriminant** (voir ci-dessous) — un échec ne dirait pas « KEK ≠ secret » plutôt que « param mal
formé ».

### Pourquoi ce n'est même pas un BON pari (coût d'un « go » + reboot pour un résultat ininterprétable)
`fv_new_kek` n'a **jamais été capturé sur le fil** → la grille est reconstruite du binaire, et **4 dimensions sont
INCONNUES (SEPOS)** avant tout run (`native_passcode_fv.md` §7b) : (1) `uint` classe/type ; (2) `options` (bit 2 masqué) ;
(3) si un `aks_fv_param_s` **sans entrée de volume** est accepté — sinon le callback `tdm_lookup_entry` réclame un volume
APFS et la piste native meurt ; (4) longueur/format du matériel brut ; + la longueur totale du corps DATA, inconnue. Un
run J23 est donc un **balayage à l'aveugle multi-variables** : si `verify_secret` rend encore −5 (ou une autre erreur), on
**ne saura pas** si c'est « KEK ≠ secret » (fondamental), un param mal formé, une mauvaise classe, ou l'absence de volume.
**Aucune condition de succès propre et unique** → ce n'est pas une expérience qui tranche, c'est un coup de dé coûteux
(écriture SEP de classe NEUVE = go Albert + reboot).

### VU vs hypothèse (pour la rigueur)
- **VU (trace)** : 0x42 = 0 occurrence dans toute la capture (création compte + enrôlement réussi) ; le `verify_secret`
  qui réussit porte un credential ACM 16 o, pas une sortie de 0x42.
- **VU (kext)** : sortie de 0x42 = KEK enveloppé **rendu à l'appelant** ; 0x42 produit un matériel de clé de VOLUME ;
  aucun code de `kernel.macho` ne relie ce KEK au secret lu par `verify_secret`.
- **DÉDUIT (fort)** : l'état « secret posé » du keybag vient de `change_secret`/ACM-passcode-set, pas de 0x42 ; le −5 est
  l'aval du −13 (`sks_keybag_unlock.md` §9.5).
- **INCONNU (honnête)** : un lien interne SEPOS KEK→secret-keybag n'est pas lisible dans le binaire — mais sans aucun
  appui et contredit par la trace ; + 4 paramètres de 0x42 non tranchables hors-ligne.
- **Rien n'est `vérifié`** (aucun matériel joué dans cette revue).

## Expérience recommandée — PIVOT : MATCH sous macOS (pas J23)

J23 vise à débloquer l'enrôlement **keystore-direct** en posant un secret ; or (i) le secret se pose par `change_secret`
(0x07, muré −13) ou l'ACM (`PasscodeValidated`, gated « passcode must be set »), pas par 0x42 ; (ii) `sks_keybag_unlock.md`
§8 a **déjà VÉRIFIÉ (n=1)** que notre keybag natif se **déverrouille sans credential** (`change_lock_state` 0x04 cible 0)
— donc tout ce qui ne gate que sur `sls`/déverrouillé **n'a pas besoin du secret**. La question réellement bloquante n'est
pas « poser un secret » mais « l'enrôlement exige-t-il vraiment un credential `PasscodeValidated` ». Le chemin le moins
spéculatif pour la trancher = **capturer un enrôlement/MATCH complet sous macOS** (la fenêtre d'enrôlement `fen.04` de la
capture 13.7.8 a déjà ses OOL 0x12 ; cf. `sks_keybag_unlock.md` §6.6 : l'enrôlement réussi s'est fait **sans** 0x1c,
**sans** 0x18, avec `kc_wrap`/`kc_unwrap` 0x08/0x45 + un `verify_secret` 0x21 OK) : **reverser d'où vient le jeton
d'enrôlement sur les OOL 0x12 de fen.04**, plutôt que parier sur 0x42.

- **Expérience (AUTO via `tools/`, observation pure, 0 risque)** : rejouer/relire les OOL 0x12 de `fen.04` de la capture
  `20261206-012002` et établir, octet près, la chaîne `verify_secret(0x21)+kc_wrap(0x08)/kc_unwrap(0x45)` qui porte le
  jeton d'enrôlement, et **si** ce `verify_secret` conditionne réellement le `kc_wrap`. Résultat attendu si le MATCH
  natif est viable : le jeton d'enrôlement se dérive du credential d'unlock/kc, **pas** d'un secret posé → J23 inutile.
  Si au contraire tout dépend d'un `PasscodeValidated` ACM gated : c'est l'ACM (`acm_token.md`), pas 0x42, qu'il faut
  attaquer — et J23 reste mort-né.
- **Ce que J23 aurait coûté** : 1 « go » Albert + 1 reboot pour un balayage 4-variables non discriminant, sur une piste
  que la trace contredit. **À ne pas lancer.**

Si quelqu'un tient absolument à toucher 0x42 un jour, la SEULE façon d'en faire une expérience qui tranche serait de le
coupler à un **contrôle** : un run `fv_new_kek` puis `verify_secret`, ET un run `verify_secret` seul (déjà fait, J22 →
−5), ET fixer d'abord (hors-ligne/reverse) la classe `uint` et l'acceptation d'un `aks_fv_param_s` sans volume. Tant que
ces 4 inconnues ne sont pas levées, le −5 résiduel reste ininterprétable. Donc : **pas maintenant, pas en best-guess.**

*Sceptique, 2026-12-07. Aucune écriture SEP, aucun code, aucun octet de secret/clé extrait.*

---

# ★ J24 (2026-12-07, analyste) — la voie keystore-directe N'EST PAS murée : kc_wrap keyclass 7 ACCEPTÉ nativement SANS passcode/ACM (VU n=1)

> **Renverse** le verdict J21/J22 (« enrôlement natif keystore-directe muré par passcode/ACM ») **et** le cadrage « pivot
> MATCH-sous-macOS » du bloc J23 ci-dessus. Le run `logs/20261207-163646_j24-native-enroll-kcwrap/` montre que le SEP
> **accepte** l'unique écriture de secret keystore de l'enrôlement (kc_wrap keyclass 7, §10.2) sur NOTRE keybag system
> natif, **déverrouillé sans credential**, **sans passcode ni ACM**. Détail octet-près : `sks_keybag_unlock.md` §11.

- **CLOSE le 2026-12-21 (sceptique)** : kc_wrap accepté = `vérifié` (J24 + J25, n=2, annoncé avant J25) ; kc_unwrap relisible = n=1,
  `hypothèse`. La thèse « c'est la voie de l'enrôlement » est **dépassée** : J41/J42 enrôlent sans kc_wrap émis par l'AP, et c'est
  bien un credential (`0x8c` + scrd) qui a ouvert le `0x03`.
- Statut : **VU n=1 (matériel)** — PAS `vérifié` (pas de prédiction écrite avant, pas de n=2 ni de round-trip).
- Fondé sur : `logs/20261207-163646_j24-native-enroll-kcwrap/kernel.log` + `sks_kc_wrap_request.bin` /
  `sks_kc_wrap_outcome.bin` / `store.txt` ; run raté n=0 (getcap EINVAL, niveau 15 non routé dans `write_iter`) :
  `logs/20261207-162922_…`, fix commit `3cb5ee3`.
- **VU** : chaîne à `allow_sks=15` toute PARAM 0 — getcap RÉPONDU → set_env ACCEPTÉ → create_keybag handle 0x01 →
  copy_keybag → make_system_keybag (system, neg_uid 0xfffffc18) → change_lock_state cible 0 **DÉVERROUILLÉ** (NOTIF
  `< TAG 0x00 DATA 0xfffffc18`) → **kc_wrap** `> TAG 0x08 TYPE 0x07 PARAM 0 DATA 0x00900000` (keyclass 7 @wire+0x64,
  32 o constants 0x5a @+0x6c) → **`< TAG 0x88 PARAM 0 DATA 0x00880000`**, blob **40 o** rendu (B12 len 0x28 @+0x58,
  blob @+0x5c). **Store inchangé (0 SAVE), sbio VIVANT.**
- **DÉDUIT** : 32→40 o = key-wrap RFC3394, **même forme que le scellement d'enrôlement macOS** (§10.2, keybag −502). Que
  le blob 40 o soit « la clé bio scellée » = DÉDUIT ; les offsets/longueurs = VU.
- **Ce que ça réfute** : `change_secret` −13 (§9) et `verify_secret` −5 (§9.5) **ne sont PAS sur la route de
  l'enrôlement** — ils relèvent du monde passcode-utilisateur que l'enrôlement macOS ne joue pas (§10 : 0× 0x07, 0× 0x21
  pendant le doigt, 0× 0x1c). Confirme la thèse §10 (le « jeton » n'est pas forgé) et la correction `acm_token.md` §0.
  **Le bloc J23 ci-dessus reste juste sur 0x42 (mort-né), mais son cadrage « il faut d'abord poser un secret / pivot
  MATCH-sous-macOS » est caduc** : le secret n'était pas requis.
- **PORTÉE / NON prouvé** : (1) matière = 32 o CONSTANTS arbitraires, **pas** un vrai gabarit capteur ; (2) **round-trip
  `kc_unwrap` non testé** (blob 40 o dans `sks_kc_wrap_outcome.bin`) ; (3) réutilisation au MATCH non testée ; (4) **n=1**.
- **Expérience suivante (AUTO/matériel, go Albert)** : **J25 round-trip `kc_unwrap`** (re-run de l'unlock déjà éprouvé +
  kc_unwrap du blob 40 o → attendre nos 32 o @+0x5c) → prouve l'aller-retour natif octet-près **et** confirme n=2. Puis,
  plus cher : matière = vrai gabarit capteur (session doigt). **Le sceptique tranche le passage à `vérifié`.**

---

# Revue sceptique — ESSAI VOIE C n°1 (4 lockers rejoués, sbio annoncé, puis BIFURCATION du SEP) — 2026-11-11 (agent sceptique)

> **RÉVISION 2026-11-11 (fin journée)** : une 1re version de cette section reposait sur un fait FAUX transmis puis corrigé par
> le coordinateur (« l'essai 1 a répondu 0 fois / 0 locker rejoué »). **C'est faux.** Vérifié par moi dans
> `traces/20261111-113919_snew-reel/sep.log` (+ `sep.log.ool/`) : l'essai 1 a bel et bien **rejoué 4 lockers** avant de bifurquer.
> Toute la lecture « sbio vient des seuls tampons » (ancienne HV1) **tombe**. Section réécrite ci-dessous.

Sources : `docs/journal.md` (entrée « ESSAI VOIE C n°1 »), `traces/20261111-120142_xart_replay/xart_replay.log`,
`pending/sep_xart_replay.sh`, et surtout la capture macOS de référence `traces/20261111-113919_snew-reel/sep.log` (+ `.ool`,
lignes 10-117). Aucun hardware lancé, aucune écriture SEP par l'agent.

**Rappel de contrainte** : amorcer/booter le SEP, envoyer un CNTL, rejouer/répondre sur 0x13 = **écriture SEP**. Tout essai
ci-dessous = **script `pending/` + lancé par Albert** (jamais par un agent ni par moi). Les étapes **[LS]** (analyse de logs
déjà capturés) sont faisables tout de suite en observation pure ; celles ci-dessous sont **déjà faites** dans cette revue.

## FAITS (VU)

### Côté macOS — le protocole xART au boot (trace `snew-reel`, [LS] fait)
Les transactions SEP→AP (`<`) sont numérotées en **série** par TAG (0x02, 0x01, 0x03, 0x04, 0x05, 0x06, … 0x12, 0x13, 0x14…).
Deux **types d'opération** distincts, lisibles aux tampons OOL :
- **TYPE=0x05 = FETCH** (le SEP réclame un locker) : au `<`, le tampon **B** contient **16 octets non nuls = l'UUID** du locker
  voulu (ex. L44 TAG=0x05 : `buf=B nz=16`). L'AP répond en **écrivant le locker dans A** (ex. L56-57 : `> A` seq 132, le locker).
  macOS enchaîne **14 FETCH** (TAG 0x05→0x12) pour restaurer tout le coffre.
- **TYPE=0x01 = SAVE/commit** (le SEP rend un blob à stocker) : au `<` (L111 TAG=0x13 TYPE=0x01 PARAM=0x53 DATA=0x89290103), le
  tampon **B** contient **~849 octets** (`nz=849`, seq 219) = un blob frais ; l'AP se contente d'**acquitter** (L113 `> TAG=0x13
  TYPE=0x00 DATA=0x89290100`, octet bas 03→00, **aucun locker rendu en A**). TAG=0x14 TYPE=0x06 est un autre SAVE (B `nz=850`).
- L'annonce des endpoints (sbio/scrd/sse/skdl, via `< TYPE=0x1d`) tombe chez macOS **entre TAG 0x04 et 0x05**, c.-à-d. après les
  4 premières transactions, **avant** la boucle de FETCH.

### Côté m1n1 — ce que l'essai 1 a réellement fait (log + recoupement sep.log)
- BOOT OK (7 endpoints), SECMODE acquitté, 4 CNTL tampons 0x13 acquittés.
- **4 lockers REJOUÉS et envoyés** : transactions TAG 0x02 → 0x01 → 0x03 → 0x04 (tampons A seq **090/092/094/096**).
  **094 = SEP-xART** (TAG 0x03, le blob maître « frais ») et **096 = USER-xART** (TAG 0x04) — soit les 2 blobs variables du coffre.
- Le SEP a **annoncé ses endpoints (dont sbio) au point normal, entre TAG 0x04 et 0x05**, exactement comme macOS.
- **À la 5e transaction, bifurcation** : le SEP a envoyé **TAG=0x05 TYPE=0x01** (macOS : TAG=0x05 **TYPE=0x05**). `grep` confirme
  (coordinateur) : **`TAG=0x05 TYPE=0x01` n'existe nulle part dans la capture macOS** ; TYPE=0x01 n'y apparaît qu'au **TAG=0x13**.
- Donc, sous m1n1, le SEP a **sauté les 14 FETCH (TAG 0x05→0x12)** de macOS et est passé **directement à une opération TYPE=0x01
  (SAVE)**, celle que macOS ne fait qu'au TAG=0x13. Le script, lui, attendait un FETCH (TYPE=0x05) → il a vu « divergence » et
  s'est arrêté **avant d'y répondre**. Puis écoute : **11 endpoints, sbio présent, sks (0x12) ABSENT**.
- Précondition : S_new macOS tournait **juste avant** (reboot matériel → m1n1 → script).

### Fraîcheur FETCH : constante ou variable par boot ? (analyste, 2026-11-12, [LS], 4 boots) — VU
Question décisive voie C, tranchée **côté traces** sur 4 boots macOS avec OOL 0x13 (`c21`, `c23`, `c24`, `snew-reel` ; `c22` avorté).
Détail chiffré + fichiers/SHA dans `docs/messages.md` (section « fraîcheur FETCH : constant vs variable par boot »). Essentiel :
- **UUID d'OS** (réponse op 0x13, tampon A `000092_13_A.bin`, 16 o) = `EFF3C698-A740-4F41-AB86-99C85C0EB880` : **CONSTANT 4/4** (= `apfs-preboot-uuid`).
- **Coffre FETCH = 10 blobs : 8 CONSTANTS octet pour octet, 2 VARIABLES à chaque boot.** Les 2 variables = **SEP-xART maître**
  (`000094`, fetché **avant** l'annonce sbio ; ~846 o/867 changent ; 17 premiers octets (0x00..0x10) = 0 ; **pas de nonce en clair**) et **locker
  Credential Manager** (`000222`, après sbio). **USER-xART est STABLE** sur ces 4 boots (précision vs T-47).
- **Chaînage octet pour octet** : dernier SAVE SEP-xART de c21 = FETCH SEP-xART de c23 → `fetch(N)=save(N-1)` sur le **contenu**.
- **pnon 0x15** non capturé (filtre 0x13) ; aucun 0x15 dans la fenêtre ; le `nonce-seeds 0x203` du hv_uart = écriture NVRAM macOS, pas une valeur du FETCH.
- **Conclusion (VU → statut hypothèse, aucun écrit ne l'a confirmée)** : la fraîcheur que le SEP valide **avant d'accepter** est portée
  par des octets **VARIABLES par boot** (SEP-xART maître), **pas** par des octets constants → **rejeu statique impossible**. Mais ce blob
  variable **est** le dernier SAVE du boot d'avant → la voie C = **relais du dernier SAVE**, pas rejeu figé. **Indécidable en lecture** :
  l'état scellé interne (clé seule, ou **compteur/graine** interne vérifié au FETCH — cf. §8 `nonce_*`/`erase_session_seeds_for_UUID`,
  penche vers B) ; seul un essai **en écriture** tranche. **Renforce HV1(B) et HV2** : un rejeu fidèle sans le bon contexte de fraîcheur
  (variable par boot, invisible) expliquerait le re-scellement (SAVE op 0x01) observé à l'essai 1.

### Fraîcheur SAVE : où vit-elle dans le blob re-scellé ? (Claude Opus 4.8, 2026-11-12, hors ligne, n=1) — VU
Complément **côté SAVE** du point précédent (qui, lui, était côté FETCH). Analyse des 13 tampons B re-scellés par la puce pendant
l'ESSAI B (`traces/20261112-215313_xart_replay/follow_B/`, diff octet par octet). Essentiel :
- Le B re-scellé = **petite structure en tête** (0x00 → au plus 0x264) ; reste des 32 Ko = 0 ; taille croît avec les lockers.
- Entre deux SAVE de **contenu différent**, **toute** la zone non nulle est ré-écrite (re-chiffrée).
- **Fait net : l'op `0x07` (locker-absent) re-scelle sans nouveau contenu et ne change QUE les 16 premiers octets** (0x00–0x0f) ;
  le corps (0x10→0x142, 307 o) est **byte-à-byte identique** au blob d'avant. Ces 16 o sont à **entropie quasi-max** sur les 13 blobs.
- **Interprété (hypothèse)** : le blob porte une **enveloppe de fraîcheur de 16 o en tête** (nonce ou MAC/tag), **distincte** du corps
  scellé, **recalculée à chaque seal même à contenu constant** → signature d'un **anti-rejeu** (la fraîcheur avance à chaque SAVE).
  Côté FETCH on voyait « pas de nonce en clair » (17 o de tête = 0) ; côté SAVE la fraîcheur **est** ces 16 o de tête variables.
  **Aucun compteur en clair** ailleurs → cohérent avec un **compteur scellé interne** ([[voie-c-xart-fraicheur]]), invisible.
- **Réserve** : lecture de tampon, n=1, clé/algo inconnus. On a prouvé « 16 o de tête changent à contenu égal », **pas** « c'est un
  GMAC/IV ». Ne tranche **pas** entre « clé seule » et « compteur scellé » ; **renforce** HV1(B)/HV2 (rejeu figé d'un vieux B = rejeté).
- **MAJ n=2 (2026-11-12 22:38, 2e run `…223837` vs `…215313`, diff croisé) — l'enveloppe 16 o se décompose.** Intra-run : le 0x07 ne
  change **que** les 16 premiers octets (reproduit). **Croisé entre runs** (même capture rejouée) : les 16 premiers octets sont
  **IDENTIQUES d'un run à l'autre** pour les SAVE-**locker** (TYPE 0x06) **et** le 0x07, mais **DIFFÈRENT** pour les SAVE-**xART** (TYPE
  0x01) ; les octets 16+ diffèrent **partout**. Et les 16 o de tête sont **distincts entre lockers** → ce sont des **empreintes
  déterministes de contenu** (locker rejoué à l'identique → même empreinte), **pas** un nonce aléatoire. **Conclusion raffinée** : la
  **fraîcheur variable par boot** vit dans les **blobs xART maîtres** (TYPE 0x01, 16 o de tête variables par boot) + les octets 16+ de
  tout blob ; les lockers portent, eux, une empreinte déterministe en tête. Cohérent avec §9 (matière de session par boot non
  contrôlable par l'AP) et avec « rejeu d'un vieux xART = ne colle pas au nonce du boot courant ». Reste `hypothèse` (n=2, lecture).

## Ce que ces faits changent (par rapport à l'ancienne lecture « tampons seuls »)
- **sbio n'est PAS apparu grâce aux seuls tampons** : il est apparu **à l'intérieur d'un vrai échange xART partiel**, après
  l'acceptation apparente de 4 lockers, **au point exact** où macOS l'annonce. C'est un signe **encourageant** (le rejeu n'a pas
  été rejeté d'entrée), mais `n=1`.
- Les anciens témoins `secmode` / `buffers` **n'isolent plus la bonne question** : la vraie question n'est plus « qui réveille
  sbio » mais **« pourquoi le SEP sous m1n1 saute les FETCH et passe au SAVE dès TAG=0x05 »**.

## HV1 (révisée) — Sous m1n1, le SEP accepte les 4 premiers lockers puis passe en phase SAVE plus tôt que macOS
- Statut : **ouverte** (n=1, divergé).
- VU : 4 lockers rejoués (dont SEP-xART + USER-xART), endpoints annoncés au point normal, puis TYPE=0x01 (SAVE) dès TAG=0x05.
- **Explications concurrentes à départager** (c'est le cœur) :
  - **(A) « moins de lockers à réclamer »** [encourageant] : l'état du SEP sous m1n1 n'a besoin que des 4 premiers blobs ; une fois
    restaurés, il n'a **rien d'autre à réclamer** et passe au SAVE. Les 14 FETCH de macOS correspondraient à des lockers liés à
    une session/état que ce boot n'a pas. Si vrai, la voie C est **vivante**.
  - **(B) « rejet silencieux + re-scellement »** [mauvais] : le SEP a **reçu** les 4 blobs mais les a jugés **invalides**
    (anti-rejeu / clé / contexte), a conclu « pas d'état restaurable » et tente de **re-sceller un état neuf** (le SAVE TYPE=0x01).
    « Transaction passée » = « reçue », pas « acceptée ». Si vrai, le rejeu est **refusé au niveau crypto** malgré l'apparence.
  - **(C) divergence d'environnement** : le SEP sous m1n1 ne lit pas correctement A (stream/IOVA DART), obtient des blobs
    inutilisables et abandonne le FETCH. (Mais sbio annoncé au point normal plaide **contre** un abandon précoce.)
- **Apport désassemblage (2026-11-11, `source: kext`, cf. `kext_sepmanager.md` §8)** : le handler `_handle_sep_driven_msg`
  confirme la sémantique des opérations xART — **op 0x00 = FETCH xART maître**, **op 0x01 = SAVE xART maître**,
  **op 0x05 = FETCH gigalocker (UUID en B)**. Donc la bifurcation = le SEP passe de « restaurer » à « **ré-écrire son xART
  maître** » exactement là où macOS irait chercher les gigalockers. Les 4 transactions rejouées avant la bifurcation étaient
  op 0x0e (fw) / op 0x13 (UUID d'OS) / op 0x00 (SEP-xART) / op 0x00 (USER-xART) : **2 blobs maîtres + UUID + drapeau**, pas 4
  gigalockers. Comme la classe lie l'état à un **UUID d'OS + nonce/graine de session** (symboles `nonce_*`, `setup_OS_UUID`,
  `erase_session_seeds_for_UUID`), un rejeu fidèle des blobs **sans** le bon contexte de fraîcheur explique naturellement un
  **re-scellement (op 0x01)** → **penche vers B**, sans encore le prouver (le choix est interne à SEPOS). Reste `hypothèse`.
- **Ce qui distingue A de B sans rien envoyer de risqué** : le SAVE TYPE=0x01 écrit un blob dans **B** (que l'AP peut **lire**,
  c'est passif). Si ce blob **ressemble** à un re-scellement d'état restauré (et si le SEP a demandé en B, aux TAG 0x02/01/03/04,
  **les mêmes UUID** que macOS) → (A). S'il part d'un état vide/différent → (B). Les blobs sont chiffrés (contenu opaque), mais
  **la taille, l'UUID réclamé, et le point d'annonce des endpoints** sont observables. → Essai A ci-dessous.
- **MAJ MAJEURE (2026-11-18, ESSAI E / SERVE_GL, le VRAI coffre, trace `20261118-082622`)** : la divergence **se reproduit avec le
  coffre réel** (lu sur disque, qui colle à la puce réparée + Touch ID ré-enrôlé), pas seulement avec les vieux blobs de FOLLOW. Flux :
  2 maîtres servis → 5 annonces d'endpoint (0x1d) acquittées → **SAVE op 0x01 à TAG=0x05**, **gl:0** (aucun FETCH gigalocker). Deux
  apports qui **recadrent** A vs B :
  1. **Un SAVE n'est PAS un refus en soi.** Dans la capture macOS (`snew-reel`), le SEP émet aussi des SAVE (op 0x01/0x06) aux TAG
     0x13/0x14/0x15 et **macOS les acquitte** (L113/117/121), puis le boot continue. Donc « le SEP émet un SAVE » ≠ « le SEP refuse ».
  2. **Ce qui diverge, c'est le MOMENT.** macOS : masters → annonces → **FETCH des 14 gigalockers (TAG 0x05→0x12)** → *puis* SAVE.
     Nous : masters → annonces → **SAVE immédiat (TAG 0x05), zéro gigalocker réclamé**. Le SEP **saute toute la phase gigalockers**.
  Le blob re-scellé en B (`follow_B/001_tag05_op01.bin`) = **127 octets non nuls puis du vide** (≈ une petite structure racine/scellée,
  PAS un maître recopié ; ne ressemble à aucune charge de maître du vault). → le SEP re-scelle une mini-structure neuve au lieu de
  continuer. **Lecture** : soit (B) re-scellement par rejet de contexte/fraîcheur **même avec le bon coffre** (penche B / voie C
  fragile), soit **notre EMBALLAGE du maître est faux** (préfixe 0x11 ? mapping sel↔type ? octet-près ?) et corrompt des blobs
  pourtant corrects (→ A/voie C ouverte). **On ne peut PAS trancher offline** : la discrimination définitive exige d'**acquitter le
  SAVE** = écriture risquée (compteur) → **Albert + backup disque** (inexistant à ce jour, cf. [[priorites-risque]]). Donc : NE PAS
  gâcher de runs à deviner ; **lever d'abord offline les doutes d'emballage** (voir TODO sous messages/gigalocker), attendre le backup
  pour le test décisif. Étend [[voie-c-xart-fraicheur]].
- **BUG D'EMBALLAGE TROUVÉ (2026-11-18, offline, tranché par les logs macOS)** : les `hv_uart.log` de macOS écrivent « Fetched
  **SEP**-xART » en réponse au TAG 0x03 (**sel=1**) et « Fetched **USER**-xART » au TAG 0x04 (**sel=0**) — snew-reel L1573-1576,
  c5-ool-boot L1525-1541. Donc **sel=1 → SEP-xART, sel=0 → USER-xART**. Or `serve_from_gl` servait l'INVERSE (sel=1→USER) : **les deux
  maîtres étaient croisés.** Servir au SEP un mauvais maître-racine explique directement le re-scellement précoce (SAVE@TAG05, gl:0),
  en SERVE_GL comme en FOLLOW. **Corrigé** (`mtype = 0x02 if sel==1 else 0x01`), docs corrigées (kext §8 L260, gigalocker.md). **Ceci
  RÉACTIVE l'hypothèse (A)/voie C ouverte** avec un test concret : au prochain run propre, si la puce **réclame ses gigalockers (op
  0x05)** au lieu de SAVE@TAG05 → emballage faux confirmé, voie C vivante ; si elle re-scelle encore → recentre sur (B)/anti-rejeu.
  **Ne plus citer « voie C penche fermée » sans ce test** : la divergence pré-correctif venait au moins en partie d'un bug à nous.
- **RÉSULTAT DU TEST (2026-11-18 08:52, trace `20261118-085250`, maîtres CORRIGÉS)** : correctif **confirmé appliqué** (sel=1→SEP 850 o,
  sel=0→USER 1344 o) **mais le comportement est IDENTIQUE** : 5 annonces 0x1d → **SAVE op 0x01 à TAG=0x05, gl:0**. Donc **l'hypothèse
  « maîtres croisés = cause » est RÉFUTÉE** (n=2 : croisés 08:26 et corrects 08:52 → même SAVE@TAG05). Le contenu/ordre des maîtres
  n'est **pas** le déclencheur. **Ça recentre vers (B)** : la puce re-scelle même avec les **bons** blobs du **bon** coffre → le rejeu
  n'apporte pas le **contexte de fraîcheur** (nonce/graine de session) que la puce exige, cohérent avec les symboles kext (nonce_/
  erase_session_seeds). **(A)/voie C recule** mais **n'est pas prouvée fermée** : il reste (i) le doute **préfixe 0x11** du maître (seul
  emballage encore non testé, non vérifiable offline) et (ii) « SAVE ≠ refus » en général. **Test décisif = acquitter le SAVE** (écriture
  risquée, compteur) → **Albert + backup disque** (inexistant). D'ici là, ne pas gâcher de runs à deviner l'emballage.
- **CLÔTURE (2026-11-18 midi, R1+R2, confiance ÉLEVÉE) : voie C FERMÉE pour le rejeu d'un coffre disque.** Les doutes restants sont levés :
  (i) le **préfixe 0x11** est **prouvé conforme** par désassemblage (kext §8b) ; (ii) **R2 (input pourri)** — servir des maîtres ZÉROS donne
  le MÊME SAVE@TAG05 que le vrai coffre → **la puce n'évalue pas le contenu servi**, elle re-scelle sur son état interne, donc l'emballage
  n'est PAS la cause (n cumulé = 4 runs / 3 inputs). Appuyé par le guide Apple (fraîcheur dans une puce matérielle séparée) + le nonce ROM
  non semable côté AP. **« SAVE ≠ refus » reste vrai mais ne sauve pas la voie C** : la puce re-scelle quoi qu'on serve. Non prouvé à 100 %
  (seul R3/ACK_SAVE tranche, risqué) mais la direction est claire. Détail : journal 2026-11-18 (HANDOFF), [[voie-c-xart-fraicheur]].

## HV2 (révisée) — La bifurcation TAG=0x05 TYPE=0x01 est RÉELLE (pas un ack CNTL décalé, pas un résidu)
- Statut : **ouverte**, mais l'hypothèse « ack retardé / désalignement du script » de la 1re version est **écartée** : `grep`
  montre que TYPE=0x01 sur 0x13 est une **opération SAVE** bien présente côté macOS (au TAG=0x13), et que `TAG=0x05 TYPE=0x01` est
  **absent** de la capture macOS. Le SEP sous m1n1 réclame donc bien une **opération différente** à la 5e transaction. Ce n'est
  pas bénin : c'est une **bifurcation de la machine à états xART**.
- Reste à savoir **ce que** cette opération attend et **si y répondre est sûr** (un SAVE acquitté pourrait faire **avancer le
  compteur anti-rejeu interne** du SEP → périmerait le S_new, voire re-scellerait l'état). → ne PAS y répondre avant d'avoir observé.
- Piste désassemblage (phase 2, autorisé) : la machine à états `xarm` (AppleSEPManager / kext xART) dirait pourquoi le SEP passe
  au SAVE après 4 restaurations. **Notée, pas exigée** ; à faire si l'observation ne tranche pas A/B.

## HV3 (maintenue) — « sbio annoncé » ≠ « sbio fonctionnel » ; sks (0x12) absent = état probablement incomplet
- **CLOSE le 2026-12-21 (sceptique), sans objet** : en route native, sks et sbio sont annoncés ET utilisés (chaîne keybag 5/5, matchs ;
  `verification_status.md`, 2026-12-21 §A). Le texte ci-dessous vaut pour la voie C (rejeu), abandonnée.
- Statut : **ouverte**.
- VU : 11 endpoints annoncés, **sbio présent mais sks (0x12, trousseau) absent**. Dans les boots macOS, sks **est** annoncé, et un
  déverrouillage Touch ID réel (C1) s'accompagne de notifications **SKS** (`<12 -501`, déverrouillage du keybag). Sans sks, même un
  match sbio réussi ne déverrouillerait pas le trousseau → Touch ID **ne se terminerait pas**.
- Renforcé par la révision : le SEP est passé en **phase SAVE** sans jamais annoncer sks → cohérent avec « l'état restauré n'est
  pas complet » (il manque la boucle de FETCH qui, chez macOS, précède sks). HYPOTHÈSE.
- **Autre explication** (sks absent) : sks pourrait exiger ses **propres** tampons CNTL (0x12) non posés par l'essai 1 → ne pas
  conclure « sks absent prouve l'échec du rejeu ».
- **Renfort (2026-11-12, Essai C / FOLLOW, voir plus bas)** : en suivant le SEP (9 SAVE acquittés), sks reste absent — MAIS le
  suivi s'est arrêté prématurément sur une op 0x07 que macOS acquitte. Donc « sks absent » reste **non concluant** ; HV3 ouverte.
- **MAJ (2026-11-12 21:53, Essai C bis v3.1, n=1)** : 0x07 acquitté → la puce avance et **annonce `sks` (0x12)** pour la 1re fois
  sous m1n1 (trace `…215313`). Donc « sks s'annonce bien » quand on suit assez loin. **Mais** « annoncé ≠ fonctionnel » (même
  réserve que sbio) : reste à prouver qu'on peut ouvrir/utiliser le trousseau. HV3 **toujours ouverte**, basculée côté « sks
  atteignable à l'annonce », pas « fonctionnel ».
- **MAJ (2026-11-18, ESSAI E / SERVE_GL, le vrai coffre, n=1, trace `20261118-075343`)** : en servant le **vrai** `.gl` (coffre qui
  colle à la puce réparée), le SEP a pris les **2 maîtres SANS émettre de SAVE**, puis a annoncé sbio + 10 autres endpoints. **sks
  (0x12) de nouveau ABSENT** dans cette liste — MAIS le service s'est **arrêté à tort** sur la 1re annonce (op 0x1d non gérée → faux-
  arrêt, même classe que 0x07, cf. `journal.md` 2026-11-18). Donc « sks absent » **encore non concluant** : le flux a été coupé avant
  la boucle complète. Corrigé (0x1d acquitté) ; à rejouer. HV3 **toujours ouverte**.
- **MAJ (2026-11-18 08:26, ESSAI E avec correctif 0x1d, APRÈS power-cycle, n=1, trace `20261118-082622`)** : flux complet. Après les
  2 maîtres, le SEP a annoncé **sbio/skdl/sse/sks/scrd** (5× TYPE 0x1d, tous acquittés 0x16) — **`sks` nom annoncé ici** — puis a émis
  un **SAVE (op 0x01) à TAG=0x05** (on s'arrête sans acquitter). **gl:0** : aucun FETCH gigalocker (0x05) avant le SAVE, alors que chez
  macOS TAG=0x05 = 1er FETCH gigalocker. **C'est LA divergence réelle de la voie C.** Elle **ne tranche pas** accept/refus (emballage
  faux non concluant OU vrai anti-rejeu). On a désormais le blob re-scellé (`follow_B/001_tag05_op01.bin`, nz=127) et le point exact.
  La liste FD d'endpoints (écoute 10 s) **n'inclut toujours pas 0x12 sks** malgré l'annonce 0x1d de son nom → « nom annoncé ≠ endpoint
  enregistré ». HV3 ouverte. **Prochaine analyse (hors ligne)** : décoder le re-scellé + comparer la divergence au snew-reel ; concevoir
  l'expérience qui sépare « emballage faux » de « anti-rejeu » (la vraie question voie C). Reproduire SAVE@TAG05 (n≥3).
- **Sonde sbio 0x73 SANS doigt (ESSAI D, 2026-11-18, n=1)** : commande 0x73 écrite en A8, envoyée → **aucune réponse** (B8 nul, aucun
  message EP 0x08). Trois causes **non tranchées**, à ne pas confondre : (1) le 0x73 n'a peut-être pas **atteint** sbio (stream/sid
  DART de sbio sous m1n1 inconnu ; le succès du stream xART ne le garantit pas) ; (2) ouverture tardive de sbio insuffisante ;
  (3) l'état restauré n'active pas sbio. **Ne PAS conclure « sbio mort »** sur ce seul silence. Prochaine passe : rejouer avec le
  correctif 0x1d (flux non tronqué) + vérifier le stream DART de A8/B8 avant de dire que la commande est parvenue.
- Expérience « annoncé vs fonctionnel » SANS doigt (point 4), du moins au plus intrusif :
  - **[LS — tout de suite, dès qu'un log imprime tous les messages]** après l'annonce de sbio, le SEP émet-il un **trafic sbio
    spontané** (init type C1 L320-449 : 0x17/0x15/0x16…) ou **seulement son nom** puis silence ? (L'essai 1 n'imprimait pas ces
    messages → amélioration de LECTURE à ajouter au script, cf. Essai A.)
  - **[pending/ + Albert — SANS doigt]** après annonce de sbio, envoyer **une seule** commande sbio **de lecture** (statut /
    énumération, début de l'init C1 0x17/0x15) et comparer à la réponse d'init macOS. Cohérente → sbio vit ; erreur/silence →
    simple nom. Écriture SEP vers 0x08 → `pending/`, décision d'Albert ; **pas** de doigt. (À ne faire qu'après Essai A.)

---

# Revue sceptique — SAVE@TAG05 reproduit (coffre réel, maîtres croisés PUIS corrects) : « penche B » tient-il ? — 2026-11-18 (agent sceptique)

> Mission : attaquer la lecture « corriger les maîtres n'a rien changé (n=2) → pas le contenu → penche B (anti-rejeu) ».
> Sources relues, aucun hardware, aucune écriture : `traces/20261118-082622_xart_replay/xart_replay.log` (maîtres CROISÉS)
> et `…-085250…/xart_replay.log` (maîtres CORRIGÉS), leurs `follow_B/001_tag05_op01.bin`, `…-075343…` (run tronqué),
> `docs/journal.md` (6 entrées 2026-11-18), `docs/gigalocker.md`, `docs/kext_sepmanager.md` §8/§9, `pending/sep_xart_replay.sh`.

## VU (faits bruts des deux logs, vérifiés ligne à ligne)
- **082622 (croisés)** : servi fw-boot(0x0e) → UUID-OS(0x13) → maître **sel=1 type 0x01 USER 1344 o (A=1361)** → maître
  **sel=0 type 0x02 SEP 850 o (A=867)** → 5 annonces 0x1d (sbio/skdl/sse/sks/scrd) acquittées (0x16) → **SAVE op 0x01 à
  TAG=0x05**, B `nz=127` tête `da87a669…`. Arrêt sans acquitter. gl:0. Sonde 0x73 : B8 nul.
- **085250 (corrigés)** : idem mais maître **sel=1 type 0x02 SEP 850 o** / **sel=0 type 0x01 USER 1344 o** (sens inversé,
  = le bon d'après les logs noyau). **Même résultat** : 5 annonces 0x1d → **SAVE op 0x01 à TAG=0x05**, B `nz=126` tête
  `1dad4bb6…`. Arrêt sans acquitter. gl:0. Sonde 0x73 : B8 nul.
- Dans **les deux**, le préfixe maître **0x11** est appliqué (A = charge + 17 = 1361/867). Le `.gl` servi est le **même**
  fichier (lu le 2026-11-17 22:47) dans les deux runs. Le point de bifurcation (TAG=0x05) et l'op (0x01) sont **identiques**.
- Les deux blobs re-scellés sont **petits** (`nz` 126/127 sur 32768) ≠ taille d'un maître (le SEP-xART du `.gl` fait 850 o).

## INTERPRÉTÉ — où le cadrage « penche B » est juste, et où il est SUR-VENDU

**1. Ce que n=2 prouve réellement est plus étroit qu'annoncé.** Les deux runs ne varient **que l'affectation
sel↔maître** (lequel des deux blobs 0x11-préfixés part en sel=1 vs sel=0). Ils **ne varient pas** : le préfixe 0x11, le
cadrage de la charge, la fraîcheur du `.gl`, ni la façon dont le SEP est amorcé. Donc la bonne conclusion est **« l'ordre
SEP/USER des maîtres n'est pas le déclencheur »**, PAS « le contenu des maîtres est hors de cause ». Dire le second, c'est
étendre un contrôle à 1 variable à toutes les variables d'emballage. **Le vrai pilier de « penche B » n'est pas cette trace
n=2 — c'est le désassemblage `kext §9`** (aucun levier de nonce côté AP ; nonce ROM 20 o par boot, non semable, absent de la
NVRAM lisible). C'est lui qui porte l'argument ; la trace n'est qu'une corroboration faible. Donc : **B est bien favorisée,
mais par le kext, pas par le n=2** — ne pas inverser le poids des preuves.

**2. (C) « m1n1 lit mal A (DART stream/IOVA) → blobs inexploitables » — largement RÉFUTÉ pour la voie xART, encore VIVANT
pour sbio.**
- CONTRE (C) sur xART : si le SEP ne lisait pas A, il **buterait au 1er FETCH** (fw-boot/UUID), pas après avoir ingéré
  fw-boot + UUID + 2 maîtres + 5 annonces. Le flux complet jusqu'à TAG=0x05 prouve que la mécanique A/B/DART de l'EP 0x13
  **fonctionne** (les CNTL sont acquittés, les tailles PARAM|DATA0 recalculées sont acceptées, le SEP avance). Le `.gl` est
  donc bien **parvenu** au SEP.
- NUANCE IMPORTANTE (à ne pas sur-vendre dans l'autre sens) : le journal 085250 écrit « têtes différentes **car** maîtres
  servis différents ». **C'est une sur-interprétation.** Un SAVE-xART re-chiffre tout à chaque seal (cf. plus haut, MAJ n=2
  du 2026-11-12 : tête 16 o **et** corps changent run-à-run même à entrée identique, à cause du nonce de boot). Deux têtes
  qui diffèrent entre deux boots **ne prouvent donc PAS** que le SEP a lu des maîtres différents : elles diffèreraient aussi
  avec des maîtres **identiques**. On ne peut pas conclure « le SEP a lu le contenu » depuis la seule différence de tête.
- POUR (C) côté **sbio** uniquement : la sonde 0x73 ne rend **aucune réponse** dans les 3 runs. C'est compatible avec « le
  stream/sid DART de sbio sous m1n1 est faux, la puce ne lit pas A8 ». Mais c'est un **autre** EP (0x08), un **autre** stream
  que xART (0x13) ; le succès de xART ne le garantit pas. → (C) reste à trancher **pour sbio seul**, indépendamment de xART.

**3. Explication SOUS-ESTIMÉE par le cadrage : (B′) « l'amorçage m1n1 n'établit jamais le contexte de session sous lequel
l'état a été scellé ».** C'est une variante de B, mais le mécanisme change la conclusion pratique.
- `pending/sep_boot.sh` fait GET_STATUS / BOOT_TZ0 / BOOT_IMG4 / SET_SHMEM — il **n'invoque pas** `generateROMNonce` ni
  l'échange pnon (0x15) qu'un vrai iBoot/SEPOS ferait (kext §9). Donc le nonce « courant » du SEP après sep_boot est celui
  que la ROM a produit **à ce cold-boot**, sans rapport avec le nonce sous lequel les maîtres du `.gl` ont été scellés.
- Conséquence : le SEP trouvera l'état restauré « non courant » **quelle que soit la fraîcheur du `.gl`** (même le dernier
  état scellé). Ce n'est ni « rollback » (vieux état) ni « emballage faux » : c'est « cérémonie de boot absente ». Et kext §9
  dit qu'il n'existe **aucune API AP pour poser le nonce** → ce trou ne se comble pas côté AP. **Si** B′ est la cause, la voie
  C « faire accepter un rejeu » est **fermée par construction**, indépendamment du backup et de l'emballage.
- Cette lecture explique aussi pourquoi **macOS** réussit à chaque boot sans « rejouer un état figé » : il **restaure puis
  re-scelle** (SAVE aux TAG 0x13-0x15, acquittés) sous le nonce que iBoot vient d'établir. macOS n'a jamais besoin de
  connaître le nonce ; le SEP le gère en interne à travers la session iBoot. m1n1 saute cette session.

**4. « Sous m1n1 la puce re-scelle TOUJOURS quel que soit l'input » — pas distinguable des traces actuelles, mais
distinguable par UN contrôle non risqué (voir point suivant).** Tous nos essais finissent en SAVE ; le run 075343 n'a PAS
SAVé mais il a été **tronqué au 1er 0x1d** (avant TAG=0x05) → il ne prouve pas une acceptation. On n'a donc **jamais** observé
le SEP **ne pas** re-sceller une fois arrivé à TAG=0x05 sous m1n1. Impossible de séparer « toujours re-scelle » de B/B′ sans
un contrôle qui **fait varier la validité de l'input**.

**Verdict sceptique sur le cadrage** : « penche B » est la direction raisonnable, mais (a) l'argument porteur est le kext,
pas le n=2 ; (b) il faut distinguer **B (fraîcheur/compteur lié au disque)** de **B′ (contexte de session de boot absent
sous m1n1)** — car B laisse une chance au « servir le dernier état », B′ non ; (c) (C) reste ouvert **pour sbio**. « voie C
fermée » reste **non prouvé** ; « voie C fragile et probablement fermée pour un rejeu pur » est l'énoncé honnête.

## Point 2 — Reste-t-il un test discriminant SANS matériel / SANS écriture risquée ?

**2a. Comparer les deux blobs re-scellés `follow_B/001_tag05_op01.bin` entre eux : NON, ça ne tranche rien.** Ils sont
chiffrés et un SAVE-xART re-chiffre tout à chaque seal (tête 16 o + corps varient run-à-run même à entrée identique, VU
2026-11-12). Deux blobs qui diffèrent est l'attendu **sous A comme sous B** → aucun pouvoir discriminant. (À acter pour ne
pas regénérer cette analyse en croyant qu'elle tranchera.)

**2b. Comparer le re-scellé à un « xART vierge » : pas de référence disponible, et chiffré de toute façon.** On n'a aucune
capture d'un seal « racine vide » propre à cette puce. Le seul fait exploitable, déjà VU, est **structurel** : le re-scellé
fait ~127 o non nuls, **très en deçà** d'un maître (850 o) → le SEP scelle une **mini-structure racine**, pas une recopie de
maître. Cohérent avec « le SEP conclut qu'il n'a pas d'état restaurable et initialise un xART neuf » (B/B′). Mais ça ne
sépare toujours pas emballage-faux de B/B′.

**2c. Contrôle « input invalide » (hardware, AUTO via `tools/`/`pending/`, NON risqué, fail-closed) — le plus utile.** Un run
qui sert **des maîtres volontairement dégradés** (charges mises à zéro, ou tronquées, ou CRC cassé) et compare le point de
divergence à un run normal. C'est fail-closed (on s'arrête sur le SAVE sans jamais l'acquitter — exactement comme
aujourd'hui, **aucune écriture SEP**). Discrimination :
  - Si maîtres **valides** et maîtres **poubelle** donnent le **même** SAVE@TAG05 au même point → les maîtres ne sont **pas
    évalués** avant le re-scellement → appuie **B′** (« m1n1 re-scelle quoi qu'on serve », contexte de boot) et **affaiblit**
    A (emballage) : un emballage faux et un emballage juste produiraient le même résultat, donc l'emballage n'est pas le
    levier.
  - Si les maîtres poubelle **changent** le comportement (divergence plus tôt, op différente, ou pas de 5 annonces) → le SEP
    **évalue** le contenu des maîtres → l'emballage **compte** → A/voie C reprend de la vigueur, et il faut re-travailler
    l'emballage avant tout verdict.
  C'est le seul test qui attaque « toujours re-scelle » vs « re-scelle parce que l'input ne colle pas », **sans** backup ni
  écriture. À préparer dans `pending/` (nouveau mode `SERVE_GL_GARBAGE=1` ou un flag), Albert lance. **n≥2** (zéros + tronqué).

**2d. Un contrôle « fraîcheur disque » est inutile offline et quasi inutile hardware.** Le `.gl` **est** l'état persistant du
SEP ; macOS le met à jour quand le SEP SAVe. Tant qu'aucun boot macOS n'a eu lieu depuis le dernier SAVE, le `.gl` lu
**est** le dernier état scellé → pas de rollback disque à craindre. Donc re-lire le `.gl` « plus frais » ne changerait rien
**si** le verrou est un nonce de boot non persisté (B′). Ne pas gâcher de run là-dessus ; le point 2c est plus informatif.

## Point 3 — Le doute « préfixe 0x11 » est-il testable offline ?

**Partiellement OUI, et il est moins incertain que le cadrage ne le dit.**
- EMPIRIQUE (déjà VU, `gigalocker.md`) : dans la capture macOS, l'AP écrit en A **0x11 octets nuls puis la charge** (seq
  `000094`/`000096_13_A.bin` de snew-reel, présents sur disque) ; la longueur de réponse **inclut** ce préfixe (0x364 =
  0x11 + 0x353). Notre script fait **exactement** ça. Donc « rejouer 0x11 zéros + charge » **reproduit ce que macOS a fait**,
  sur une vraie capture — ce n'est pas une invention. Le résidu n'est pas « 0x11 est-il la bonne taille » (il colle à la
  capture) mais « ces 17 octets sont-ils don't-care ou porteurs (p.ex. un champ que macOS laissait à zéro ici) ».
- DÉSASSEMBLAGE (offline, phase 2 autorisée, **non encore fait**) : lire le handler **op 0x00 (0x6e8)** — qui écrit le blob
  en A — et **op 0x01 (0x838)** — qui lit le blob en B — dans le kext, pour voir la **structure exacte** du tampon : y a-t-il
  un en-tête de 0x11 octets avec des champs (longueur/CRC/UUID), ou une copie brute précédée d'un remplissage ? Croisé avec
  les octets réels de seq94/96, cela **confirme ou réfute** le préfixe **sans matériel**. C'est le seul doute d'emballage
  qu'on peut encore lever hors ligne ; il devrait être fait **avant** de « dépenser » le test décisif en écriture.
- CE QU'ON NE PEUT PAS faire offline : capturer la puce **actuelle** (hyperviseur 13.5 perdu) pour voir ce qu'elle, elle,
  attend. Le cadrage est juste là-dessus.

## Point 4 — EXPÉRIENCE DÉCISIVE (à faire APRÈS qu'un backup disque existe) — EXPÉRIENCE HUMAINE (Albert)

Objectif : séparer **A/emballage** et **B/B′/anti-rejeu** de façon définitive, ce que l'observation seule ne peut pas.

**Pré-requis absolus (sinon NE PAS lancer) :**
1. **Backup disque complet du Mac existant et vérifié** (restaurable). C'est la seule protection : le pire cas est un état
   SEP incohérent exigeant un **DFU Restore** (qui ré-appaire le SEP et efface) ; le backup protège **Linux + données**, pas
   l'appairage SEP (ré-enrôlement Touch ID = déjà fait une fois, acceptable).
2. **Point 2c (contrôle input invalide) et point 3 (désassemblage 0x11) traités AVANT.** Si 2c montre que l'emballage n'est
   pas évalué (B′), ou si le désassemblage invalide le préfixe, on **corrige/relit d'abord** : inutile de risquer une
   écriture si l'emballage est encore douteux.
3. `.gl` relu **juste avant**, **aucun boot macOS** entre la lecture et le run (garantit qu'on sert le dernier état scellé).

**Ce qu'on envoie (mode FOLLOW sur le vrai coffre, `SERVE_GL=1 FOLLOW=1`) :** servir le `.gl` comme aujourd'hui jusqu'à
TAG=0x05 ; **là où on s'arrête aujourd'hui, ACQUITTER le SAVE** au lieu de stopper : `> EP=0x13 TAG=<req> TYPE=0x00
PARAM=0x00 DATA=(DATA & 0xFFFFFF00)` (gabarit macOS TAG 0x13/0x14/0x15, VU octet-près), **sans** écrire A, puis continuer à
suivre le SEP (acquitter les SAVE suivants, servir les FETCH gigalocker op 0x05 depuis le `.gl`, acquitter 0x07/0x1d),
**dumper chaque B re-scellé** dans `follow_B/`. Budget de SAVE borné (anti-boucle). Après stabilisation : sonde sbio 0x73
(sans doigt) pour « annoncé vs fonctionnel ».

**Ce qu'« acquitter le SAVE » implique concrètement (le risque) :** l'acquittement dit au SEP « ton blob est stocké » → le
SEP **fait avancer son compteur/état scellé interne** vers une nouvelle génération. Comme l'AP **n'écrit pas** ce blob sur le
`.gl` disque, l'état interne du SEP et le `.gl` **divergent** : le SEP est « en avance » sur le disque. Si ensuite macOS boote
nativement, son SEP FETCH le maître du `.gl` (ancien) → en retard sur le compteur avancé → **re-scelle/refuse** →
FileVault/trousseau/Touch ID potentiellement cassés → au pire **DFU Restore** nécessaire. C'est l'écriture que la voie C
évitait ; elle n'est tentable **qu'avec** le backup.

**Lecture des résultats :**
- **A (voie C vivante)** : après avoir acquitté le(s) SAVE, le SEP se met à **FETCH ses gigalockers (op 0x05)** puis atteint
  un état où **sbio répond au 0x73** (gt_packet +0x00=1, +0x14=0x73, cf. §référence c12). Signifierait : le SEP voulait
  seulement **re-sceller son maître sous le nonce courant d'abord**, puis restaurer le reste → un driver Linux devrait
  **persister** ce maître re-scellé et pourrait obtenir une biométrie. (Résultat espéré mais, vu kext §9, **peu probable**.)
- **B/B′ (voie C fermée pour le rejeu pur)** : le SEP **enchaîne des SAVE** sans jamais FETCH de gigalocker ni rendre sbio
  fonctionnel (0x73 muet), **comme l'Essai C bis l'a déjà montré avec de vieux blobs** (13 SAVE, sks annoncé mais jamais
  prouvé fonctionnel). Signifierait : le re-scellement est l'issue par conception, le rejeu d'un état ne « ressuscite » pas
  la biométrie.
- **Discriminateur emballage vs anti-rejeu** (ce que l'acquittement apporte vraiment) : si après acquittement le SEP
  **reprend la séquence macOS** (FETCH 0x05 des bons UUID du `.gl`, dans l'ordre), alors nos maîtres étaient **bien formés**
  (A réfutée) et le blocage était la fraîcheur/le compteur (B). Si le SEP **continue à ignorer les gigalockers** et ne fait
  que re-sceller, c'est B′ (contexte de boot) ou un emballage encore faux — à départager avec le contrôle 2c fait en amont.

**Critère d'arrêt (impératif) :** stopper immédiatement et couper l'alim si (i) le SEP part en boucle de SAVE au-delà du
budget ; (ii) une op **inconnue** apparaît (règle « inconnu → STOP ») ; (iii) le SEP réclame un gigalocker **absent** du
`.gl` ; (iv) tout gel PMU/timeout. Ne **jamais** improviser une réponse non documentée. Après le run, **avant** tout boot
macOS : décider si on persiste l'état re-scellé sur le `.gl` (autre décision Albert, autre risque) ou si on restaure le
backup.

## Ce qui ne change pas
- **Aucune écriture SEP par un agent.** Les points 2c et 4 sont des scripts `pending/` lancés par Albert ; le point 4 exige
  en plus le **backup disque** (inexistant → bloqué). Les points 1/3 (désassemblage, relecture de captures) sont faisables
  **tout de suite** en observation pure.
- Statut voie C : **ouverte mais penchant fermée pour un rejeu pur** (kext §9 porteur). Blocage principal noté : **le test
  décisif exige un backup disque qui n'existe pas** (cf. [[priorites-risque]]). Propositions non bloquantes d'ici là :
  désassembler op 0x00/0x01 (préfixe 0x11), préparer le contrôle « input invalide » (2c).

---

# Prochain essai — autour de LA vraie question : pourquoi le SEP bifurque à TAG=0x05

> Tous ces essais = **écriture SEP** (boot + CNTL + rejeu des 4 lockers). Script `pending/` **lancé par Albert**. L'incrément de
> risque vs l'essai 1 est **nul à faible** : Essai A rejoue exactement les mêmes 4 lockers que l'essai 1 (déjà lancé sans
> incident) et, à la bifurcation, **ne fait que LIRE** (aucune réponse envoyée au SAVE).

## Essai A (priorité 1) — REJEU OBSERVATIONNEL (apprendre l'opération voulue sans y répondre)
- Modif de `pending/sep_xart_replay.sh` : au lieu de s'arrêter net à la divergence, **ne rien envoyer** mais **journaliser
  passivement** pendant ~15-20 s : (i) chaque message SEP→AP sur 0x13 (TAG/TYPE/PARAM/DATA) ; (ii) pour chacun, **lire le tampon
  B** (read-only, comme le tracer) et noter `nz`, `sha`, et les premiers octets ; (iii) tous les autres EP (dont trafic sbio
  spontané, cf. HV3). Puis couper. **Aucune écriture au-delà des 4 lockers déjà rejoués ; aucune réponse au SAVE.**
- Ce que ça tranche :
  - **B à la bifurcation ≈ 849 octets (blob)** comme le TAG=0x13 macOS → confirme que le SEP est en **phase SAVE** (il a sauté les
    FETCH). **B ≈ 16 octets (UUID)** → c'est encore une **FETCH** (et TYPE=0x01 voudrait dire autre chose : à creuser).
  - **UUID réclamés aux TAG 0x02/01/03/04** (lus en B) **== ceux de macOS** → les 4 premières transactions sont bien les mêmes →
    bifurcation **après** restauration (penche vers HV1-A). **UUID différents / B vide** → le SEP ne réclame pas la même chose →
    penche vers HV1-B/C.
  - **Trafic sbio spontané** présent ou non → amorce HV3 (annoncé vs vivant) sans rien envoyer.
- À comparer dans la trace macOS (déjà localisé, [LS] fait) : la transaction **TAG=0x13 TYPE=0x01 PARAM=0x53 DATA=0x89290103**
  (L111-114) : l'AP y **lit B (849 o)** puis **acquitte** `TYPE=0x00 PARAM=0x00 DATA=0x89290100` **sans écrire A**. C'est le gabarit
  d'une réponse à un SAVE — utile **si**, plus tard et avec Albert, on décide de répondre (voir Essai C).

## Essai B (priorité 2) — « moins de lockers » : l'état Linux atteint-il le SAVE plus tôt, sans doigt ni écriture trousseau ?
- Entièrement **inclus dans le log de l'Essai A** (pas de script séparé) : comparer la **liste ordonnée des UUID** que le SEP
  réclame (lus en B) sous m1n1 à la liste macOS (TAG 0x02…0x12). 
  - Sous m1n1 : **exactement les 4 mêmes UUID puis SAVE** → le SEP ne « veut » que 4 lockers = HV1-A (**moins à réclamer**),
    explication **encourageante** et obtenue **sans aucun doigt ni écriture de trousseau** (lecture de B seulement).
  - Sous m1n1 : UUID partiels/différents, ou B vide à la bifurcation → HV1-B/C.
- Pourquoi c'est la bonne façon de tester la piste (2) du coordinateur sans risque : on **n'ajoute pas** de réponse ; on **lit**
  ce que le SEP demande. Répondre à TAG=0x05 (le SAVE) resterait réservé à l'Essai C, décidé séparément.

## Essai C (plus tard, seulement si A/B penchent vers HV1-A) — répondre AU SAVE (acquitter) pour continuer
- **Ne pas faire avant A/B.** Acquitter le SAVE TYPE=0x01 (gabarit macOS TAG=0x13 : lire B, renvoyer `TYPE=0x00 PARAM=0x00` avec
  l'octet bas remis à 0) **ferait avancer** l'état interne du SEP → **risque de périmer le S_new** et de re-sceller. À ne tenter
  qu'après avoir compris le SAVE (A) et **re-capturé un S_new frais** si macOS a rebooté entre-temps. Décision d'Albert.

### RÉSULTAT Essai C = mode FOLLOW (2026-11-12 21:28, Albert a lancé ; trace `20261112-212820_xart_replay`) — n=1
- VU : après les 4 lockers maîtres, le SEP a enchaîné **9 SAVE** (TAG 0x05→0x0d, alternance TYPE 0x01 xART / 0x06 locker ;
  blobs B croissants : nz 126→127→225→321→611), **tous acquittés** (gabarit macOS confirmé). Puis **TAG=0x0e TYPE=0x07**
  (op « locker-absent », PARAM=0x10 DATA=0). Le script (v3) ne gérait que 0x01/0x06 → **s'est arrêté sur ce 0x07**. Ensuite
  **silence** (0 message 0x13 pendant 30 s). Endpoints finaux : **sbio présent, sks (0x12) ABSENT**.
- INTERPRÉTÉ (HYPOTHÈSE) :
  1. **« sks absent » NON concluant ici.** La capture macOS `snew-reel` montre que l'op 0x07 (TAG=0x0b) est **acquittée** par
     macOS (`> TYPE=0x00 PARAM=0x00 DATA=0`, L78→80) et le boot continue. Le suivi s'est donc arrêté **un cran trop tôt**.
  2. Le SEP, après les 4 maîtres, **ne FETCH pas les gigalockers comme macOS** : il **re-scelle 9 fois** puis annonce un
     locker-absent. Cohérent avec « l'état rejoué est jugé non courant → re-scellement » ([[voie-c-xart-fraicheur]], HV1-B).
  3. Les 9 SAVE acquittés = **vraies écritures SEP** (état scellé interne avancé) ; **aucune persistance disque** (l'AP n'a
     pas réécrit le gigalocker) → le SEP « croit » avoir sauvé. Côté Apple déjà cassé ; Linux/données intacts.
- CORRECTIF (v3.1, 2026-11-12) : 0x07 ajouté à `ACKABLE` → on le suit comme macOS ; arrêt seulement sur un **FETCH-locker
  (0x05)** non servi ou une op inconnue ; dump des blobs B re-scellés dans `OUT/follow_B/`.
- PROCHAIN PAS (Essai C bis) : relancer v3.1 (`pending/follow_go.sh`) et regarder **où** le suivi bute : (a) il annonce `sks`
  → signal recherché ; (b) il bute sur un **FETCH-locker (0x05)** → verrou = « le SEP réclame un gigalocker qu'on ne fournit
  pas » → étape suivante = servir ce locker depuis la capture (par UUID lu en B) ; (c) il se tait sans FETCH → autre blocage.
  Écriture SEP → Albert lance. Reproductibilité toujours à faire (n≥3, reboot m1n1 entre chaque, pas de boot macOS).

### RÉSULTAT Essai C bis = v3.1, 0x07 acquitté (2026-11-12 21:53, Albert ; trace `20261112-215313_xart_replay`) — n=1
- VU : mêmes 9 SAVE, **puis le 0x07 acquitté** (correctif v3.1), **puis 3 SAVE de plus** (TAG 0x0f/0x10/0x11), puis la puce
  se tait (timeout, plus de requête). **La liste finale des endpoints inclut `0x12 sks`** — ABSENT au run précédent (21:28).
  13 blobs B re-scellés dumpés dans `follow_B/` (croissance 125→613 o). (La ligne auto « sks ABSENT » était un faux négatif :
  nom d'EP = `"\x00sks"`, test par chaîne cassé → corrigé par test par numéro d'EP.)
- INTERPRÉTÉ (HYPOTHÈSE) : acquitter le 0x07 a laissé la puce avancer jusqu'à **annoncer le trousseau `sks`** — 1re fois
  sous m1n1. C'est le **cas (c) → non**, re-situé : ce n'est ni (a) « il annonce sks puis continue vers un match », ni (b)
  « mur sur FETCH 0x05 » ; la puce **ne redemande rien** après 13 ops et a annoncé tous les endpoints applicatifs par sa
  propre chaîne de re-scellements (pas par la séquence FETCH de macOS).
- RÉSERVES (fortes) : (1) **« sks annoncé » ≠ « trousseau fonctionnel »** — même piège que sbio (HV3) ; aucune preuve qu'on
  puisse l'ouvrir ou faire un match. (2) **n=1**. (3) 13 SAVE = vraies écritures SEP (état scellé avancé), aucune persistance
  disque → la puce « croit » avoir sauvé ; comportement sur un vrai boot suivant inconnu.
- PROCHAIN PAS : (i) **analyser les 13 blobs B** (`follow_B/`) — que re-scelle la puce, y a-t-il un nonce/compteur qui bouge ?
  (ii) une fois sks annoncé, tester **une lecture** côté sks (0x12) ou sbio (0x08) pour « annoncé vs vivant » (script `pending/`,
  Albert) ; (iii) reproductibilité n≥3. Ne PAS écrire « voie C gagnée » : on a franchi « sks annoncé », pas « trousseau ouvert ».

## Reproductibilité — pour dire « le SEP bifurque à TAG=0x05 » = vérifié (point 3)
- Essai 1 = **n=1** → `hypothèse`.
- Seuil : **≥ 3 exécutions de l'Essai A**, **reboot m1n1 entre chaque** (reboot matériel n'avance pas le compteur macOS ;
  **ne pas booter macOS** entre les runs, sinon re-capturer S_new), **même dossier S_new**. Attendu si reproductible : **même point
  de bifurcation (TAG=0x05), même TYPE=0x01, même taille de blob B** à chaque run. Si le point de bifurcation **varie** d'un run à
  l'autre → la séquence est **non déterministe** (timing / état DART / file de messages) : fait important en soi, à documenter.
- Contrôle secondaire (résidu) : **une** exécution de l'Essai A **à froid, sans macOS depuis l'allumage**. Si les 4 lockers sont
  encore acceptés et sbio annoncé → ce n'est pas un résidu du boot macOS précédent. (Priorité basse : l'annonce au point normal
  d'un échange réel rend déjà le résidu peu probable.)

---

## H1 — Le SEP refuse Touch ID en mode de sécurité Permissive
- Statut : **réfutée** (2026-11-07, Albert)
- Fondée sur : `bputil -d` → « Security Mode: Permissive » (coih absent), après `bputil -nkcas` + `csrutil disable`
  sur macos13.5 ; le déverrouillage Touch ID fonctionne (boot **natif** de macOS, pas sous m1n1).
- Limite : ça ne dit rien de Touch ID quand macOS tourne sous l'hyperviseur m1n1 → H2.

## H2 — Touch ID marche encore quand macOS 13.5 démarre sous l'hyperviseur m1n1 (kernel chargé par m1n1)
- Statut : **confirmée (2 essais, 2026-11-07, observation d'Albert)**.
  Essai 2 : traces/20261107_h2-notrace-2/ — après démarrage à froid ; client `run_guest.py` resté connecté
  (aucune déconnexion USB après 03:23:24) ; lock / unlock Touch ID OK. Le 1er essai est gardé ci-dessous pour mémoire.
  Essai 1 : traces/20261107_h2-notrace/ — macOS 13.5 a démarré sous HV (lent), Touch ID fonctionne.
  Réserves : (a) le client Python `run_guest.py` avait perdu la connexion USB (02:53:24) : macOS tournait sous m1n1
  SANS client hôte, ce qui n'est pas la condition d'une capture tracée ; (b) détails (Albert) : déverrouillage depuis
  l'écran verrouillé, 3 essais bon doigt réussis ; essais avec un doigt non enrôlé faits (nombre et résultat non précisés).
  Prochaine étape : rejouer H2 avec le client qui reste connecté jusqu'au bout (puis avec le tracer, SEP_EPS=0x08).
- Statut initial : ouverte. **Toute première expérience, SANS tracer.**
- Pourquoi c'est préalable : si Touch ID casse sous hyperviseur même sans trace, aucune capture de
  déverrouillage n'est possible, et il faut comprendre pourquoi avant tout le reste.
- Autres explications à garder en tête si ça échoue : périphérique SPI/biométrique non passé à l'invité,
  état dérivé de la boot policy du kernel chargé par m1n1, timeouts dus à l'hyperviseur lui-même,
  ou macOS qui n'arrive pas jusqu'à l'écran de connexion.
- Expérience : **EXPÉRIENCE HUMAINE.**
  1. Chainload d'un m1n1 frais, puis démarrage de macOS 13.5 sous `run_guest.py` **sans `-m`** (pas de tracer).
     `tools/boot_and_trace.sh` ne convient pas : il impose un script de trace. Commande manuelle (Albert) :
     ```
     # prérequis une fois : python -m venv --system-site-packages ~/.venvs/m1n1 && ~/.venvs/m1n1/bin/pip install asn1==3.3.0
     cd ~/Desktop/sep-touchid && export M1N1DEVICE=/dev/ttyACM0 && mkdir -p traces/20261107_h2-notrace
     ~/.venvs/m1n1/bin/python m1n1/proxyclient/tools/chainload.py -r m1n1/build/m1n1.bin
     # attendre que /dev/ttyACM0 réapparaisse, puis :
     ~/.venvs/m1n1/bin/python m1n1/proxyclient/tools/run_guest.py macos/kernel.macho -- \
       "debug=0x14e serial=3 apcie=0xfffffffe -enable-kprintf-spam wdt=-1 clpc=0" 2>&1 | tee traces/20261107_h2-notrace/console.log
     # dans un autre pane tmux : stty -F /dev/ttyACM1 raw -echo; cat /dev/ttyACM1 > traces/20261107_h2-notrace/hv_uart.log
     ```
     Bootargs = ceux de la doc Asahi (m1n1-hypervisor), identiques à `MACOS_BOOTARGS` de `tools/env.sh`.
     Ne PAS passer `-n` à chainload.py : par défaut il préserve le SEPFW (sinon le SEP ne peut pas démarrer).
  2. À l'écran de connexion : mot de passe (session ouverte ?), verrouillage, puis tentative Touch ID,
     5 fois avec le doigt enrôlé et 2 fois avec un doigt non enrôlé.
  3. Noter : macOS a-t-il atteint le login ? l'option Touch ID est-elle proposée ? résultat de chaque essai ;
     gels, panics ; sortie de la console proxy et de `/dev/ttyACM1` sauvegardée dans un dossier `traces/`.
- Si vraie : on passe aux captures ci-dessous. Si fausse : pas de trace de déverrouillage possible ;
  documenter le mode d'échec et trancher (périphérique, policy, hyperviseur) avant de tracer.

## Captures prévues après H2 (dans cet ordre)
1. **C1 — Boot complet, filtre large** (AUTO, après décision m1n1 et écriture du tracer filtré) :
   SEP_EPS = tous sauf les plus bavards identifiés au premier essai. But : liste réelle des endpoints (0xFD), init 0x13/0x12.
2. **C2 — Deux boots identiques** (AUTO) : ce qui varie entre les deux = non déterministe (nonces, tags, horodatages).
3. **C3 — Déverrouillage Touch ID réussi**, SEP_EPS=0x08,0x12,0x13 (EXPÉRIENCE HUMAINE).
4. **C4 — Doigt non enrôlé**, même filtre (EXPÉRIENCE HUMAINE).
5. **C5 — Déverrouillage par mot de passe**, même filtre (EXPÉRIENCE HUMAINE).
   > Mise à jour sceptique 2026-11-07 : C3, C4 et C5 sont regroupées en **une seule session** avec marqueurs,
   > tous endpoints (le filtre 0x08,0x12,0x13 ferait perdre 0x0a, 0x17, 0x15, actifs au même moment dans C1).
   > Protocole : section « C3 — Touch ID » en bas de ce fichier.
6. **C6 — Single-user mode** : SKS moins bavard, pour isoler l'init (doc Asahi).
Comparaisons : `analysis/diff_traces.py` C3 vs C5, C3 vs C4, C2a vs C2b.

## Q0 — Question de sortie du jalon 1
- **CLOSE le 2026-12-21 (sceptique) : NON.** Keybag, credential scrd, époque xART et gabarit ont été créés par Linux, et le match
  uid 1000 aboutit après reboot (J41, J42a, J42b sur 2 boots ; relevé indirect). Réserve : l'époque xART servie
  descend du store en production depuis mk27, issu de macOS ; un enrôlement sur une époque née vide n'a pas été joué.
- Statut : ouverte
- L'enrôlement et la vérification Touch ID dépendent-ils d'un état que seul macOS peut créer
  (keybags utilisateur, xART, credentials SCRD) ?
- Expériences prévues :
  1. Trace d'un boot complet (AUTO) → séquence d'init 0xFD / 0x13 / 0x12.
  2. Trace d'un déverrouillage Touch ID réussi (EXPÉRIENCE HUMAINE).
  3. Même chose avec un doigt non enrôlé (EXPÉRIENCE HUMAINE).
  4. Déverrouillage par mot de passe pour comparaison (EXPÉRIENCE HUMAINE).
  5. Single-user mode : SKS beaucoup moins bavard, utile pour isoler l'init (doc Asahi).
- Sous-hypothèse concrète : HD ci-dessous.

---

# Revue sceptique de C1 (2026-11-07, agent sceptique)

Source unique pour tout ce qui suit : `traces/20261107-033436_c1-boot/sep.log` (1865 messages, mode ASYNC,
horodatage = heure du PC, `seen=1865 logged=1865`). **Une seule trace, un seul boot, aucun marqueur horaire.**
Aucune des hypothèses HA..HD ne peut donc dépasser le statut `ouverte`. Les numéros de ligne renvoient à `sep.log`.

Réserves communes à HA..HD :
- `seen=logged` dit seulement que le tracer n'a rien jeté de ce qu'il a vu ; il ne prouve pas que l'hyperviseur a
  piégé tous les accès (ordre INBOX0/INBOX1, accès 32 bits : non vérifiés, voir journal « tracer »).
- Horodatage côté PC en ASYNC : l'ordre relatif est probablement fiable, les écarts de quelques ms ne le sont pas.
- Le contenu des buffers partagés (OOL) est invisible. Tout ce qui « transporte des données » est une inférence.
- Les noms de champs Asahi (TAG/TYPE/PARAM/DATA) sont un découpage de bits, **pas une sémantique** : C1 montre
  qu'ils ne veulent pas dire la même chose d'un endpoint à l'autre (voir HA, point 1).

## HA — Sur EP 0x08 (sbio), TYPE = n° de commande ; TAG 0xfc = requête/réponse simple ; TAG 0xfe/0xfd + DATA=0x000N0000 = transfert fragmenté
- Statut : ouverte
- Fondée sur : C1 l.320-449 (init), 1109-1145, 1224-1247. Pour : chaque `> TAG=0xfc TYPE=X` reçoit `< TAG=0xfc TYPE=X` ;
  la sous-séquence 0x17,0x15,0x16,0x42,0x18,0x5f apparaît deux fois à l'identique (l.323-336 et l.367-380) ;
  TYPE n'est pas monotone et se répète (0x2b, 0x6b, 0x79 reviennent souvent) → ce n'est pas un compteur.
- Autres explications possibles :
  1. **Sur EP 0x12, le même champ TYPE est un compteur** : il s'incrémente de 1 à chaque requête et reboucle
     (l.1020-1035 : 0xfd, 0xfe, 0xff, 0x00, 0x01…), et c'est TAG qui porte la commande, avec le bit 0x80 dans la
     réponse (0x19→0x99, 0x48→0xc8, 0x45→0xc5). Donc « TYPE = commande » n'est pas une propriété du format SEP ;
     sur 0x08 ce peut être un sélecteur, un identifiant d'objet/handle, ou un index de méthode dont la vraie
     commande est dans l'OOL.
  2. TAG 0xfc pourrait être un identifiant de canal/client (le client AP principal), et 0x01..0x04 / 0x26 d'autres
     canaux (notifications), plutôt qu'une « classe de message ».
  3. 0xfe/0xfd : le sens n'est **pas fixe**. SEP envoie 0xfe et l'AP répond 0xfd pour 0x5b (l.355-362), 0x6d
     (l.423-431), 0x65 (l.1113-1116) ; l'AP envoie 0xfe et le SEP répond 0xfd pour 0x5f (l.335-336, l.379-380) et 0x6c
     (l.1230-1233). Pour 0x5f et 0x6c l'échange 0xfe/0xfd vient **après** la réponse 0xfc finale, et 0x6c se termine
     sur un 0xfd sans 0xfc derrière. Ça colle aussi à : poignée de main de propriété d'un buffer partagé (doorbell
     « buffer prêt » / « buffer rendu »), avec N = numéro de génération ou de slot, sans aucune fragmentation.
  4. DATA=0x000N0000 : sur 0x12 les mêmes bits 48-63 portent des valeurs qui ressemblent à des tailles (0x6c, 0x1dc,
     0x678) et les bits 32-47 un statut 0/1. N=1,2,3 sur 0x08 peut donc être un compteur de morceaux, une taille dans une
     unité inconnue, ou un index de buffer.
- Combien de traces : 1. Insuffisant.
- Expérience :
  - (AUTO, C2) Les deux boots identiques doivent donner la même séquence de TYPE à l'init sbio et le même nombre
    d'allers-retours 0xfe/0xfd pour 0x5b/0x6d/0x5f. Un TYPE qui varie entre boots pour la même étape = pas un n° de commande.
  - (EXPÉRIENCE HUMAINE, C3) Trois déverrouillages bon doigt identiques (étapes `fp_good_1..3`) : la séquence de TYPE
    doit être identique trois fois, à l'exception éventuelle d'une branche succès/échec.
  - (AUTO, outillage tracer, observation pure) Tracer en plus `/arm-io/dart-sep` (`hv/trace_dart.py` existe dans m1n1)
    ou les adresses touchées dans la mémoire partagée au moment des 0xfe/0xfd : s'il s'agit de fragments, chaque 0xfe
    correspond à un morceau différent (offset ou mapping différent) ; si c'est un doorbell, c'est le même buffer à chaque fois.
- Si vraie : séquences TYPE reproductibles entre boots et entre actions identiques ; nombre de 0xfe/0xfd lié à la quantité
  de données (ex. plus de morceaux quand il y a plus de doigts enrôlés). Si fausse : TYPE varie pour une même action,
  ou le nombre de 0xfe/0xfd est constant quelle que soit la donnée (→ doorbell / handshake, pas fragmentation).

## HB — DATA=0x1f5 dans les messages sbio SEP→AP spontanés = uid 501 de l'utilisateur
- Statut : ouverte
- Fondée sur : C1 l.428-430, 467, 510, 693, 699, 705, 1042, 1125, 1127 (SEP→AP, TAG 0x01/0x02) ; **et l.509 : c'est
  l'AP qui envoie 0x1f5** (`> TAG=0x26 TYPE=0x00 DATA=0x1f5`), suivi immédiatement d'une notification 0x01/0x11 0x1f5.
- Indice supplémentaire (à ne pas sur-interpréter) : EP 0x12 envoie spontanément `DATA=0xfffffe0b` (l.697, l.1124),
  et 0xfffffe0b = −501 en 32 bits signé. Ces deux messages tombent à moins de 1 ms d'une notification sbio 0x1f5
  (l.699, l.1125). Coïncidence possible ; mais si c'est l'uid, il apparaît sur deux endpoints.
- Autres explications possibles :
  1. Identifiant d'un objet SEP (session, handle de client, identifiant de jeu de gabarits) qui vaut 0x1f5 par hasard
     ou par construction ; un masque de bits (0b1_1111_0101).
  2. C'est bien 501, mais ce n'est pas « l'utilisateur connecté » : c'est le propriétaire des gabarits enrôlés,
     connu dès le boot. **Argument fort** : 0x1f5 apparaît déjà à l.428 (t=922, ~36 s après le début de trace),
     vraisemblablement **avant** le login mot de passe (que je place, sans preuve, vers t=974, voir HD).
  3. Les messages TAG 0x01..0x04 ne portent pas tous 0x1f5 : TAG 0x04 (l.321) et TAG 0x03 (l.1143) ont DATA=0.
     DATA pourrait donc être un argument d'événement qui vaut souvent 501 sans que ce soit sa définition.
- Combien de traces : 1, un seul compte utilisateur. Insuffisant.
- Expérience :
  - (EXPÉRIENCE HUMAINE, simple) Albert lance `id -u` dans Terminal sous macOS (pas de sudo) : 501 attendu.
  - (AUTO, C2) Boots sans login : si 0x1f5 apparaît quand même → pas lié à une session ouverte (alternative 2).
    Si 0xfffffe0b apparaît aussi sans login → idem pour EP 0x12.
  - (EXPÉRIENCE HUMAINE, lourde, plus tard) Second compte macOS (uid 502) avec un doigt enrôlé, login et unlock sur ce
    compte : attendu 0x1f6 et 0xfffffe0a. Modifie l'état du Mac (nouveau compte) : à décider par Albert.
- Si vraie : 0x1f6/0xfffffe0a avec le compte 502 ; 0x1f5 absent des messages liés au compte 502.
  Si fausse : 0x1f5 reste le même avec un autre compte, ou apparaît identique dans des contextes sans utilisateur.

## HC — Les rafales sbio de 03:36:58–03:37:00 et 03:37:15–03:37:16 correspondent au lock et à l'unlock doigt
- Statut : ouverte
- Fondée sur : C1 l.1042-1145 (t=1794019018.3–1020.4) et l.1224-1247 (t=1035.4–1036.3) ; signal d'Albert à
  t≈1040.97 (heure de son message, pas de l'action).
- Ce que les données montrent vraiment : **trois** zones d'activité sbio après l'init, pour **trois** actions humaines
  (login, lock, unlock) : t=973.8–974.8 (l.681-710), t=1018.3–1020.4, t=1035.4–1036.3. Aucun message sbio entre
  t=974.84 et t=1018.3.
- Autres alignements qui collent aussi :
  - A (celui de HC) : 974 = login, 1018–1020 = lock, 1035 = unlock doigt.
  - B : 974 = login ; le lock ne produit **aucun** message sbio ; 1018–1020 = unlock doigt (la commande 0x09 dure 240 ms
    et encadre une notification SEP 0x01/0x08, puis 0x70 dure 190 ms suivi d'un `TAG=0x03` spontané : profil d'une
    capture/comparaison qui attend le capteur) ; 1035 = travail après unlock (ex. mise à jour de gabarit, transfert
    0x6c en 0xfe/0xfd) ou tâche de fond.
  - C : une partie des rafales est de l'activité de fond périodique, sans lien avec l'humain.
  - Observation qui complique : les notifications sbio l.699 et l.1042 suivent chacune **une commande SKS TAG 0x18**
    (l.696-698, l.1040-1041), et l.1124 suit un message SKS spontané. Les « événements » sbio pourraient être déclenchés
    par un changement d'état SKS (keybag), pas par le doigt. De plus, les deux messages SKS 0xfffffe0b ont TYPE=0x01
    (l.697, t=974) puis TYPE=0x00 (l.1124, t=1020) : si TYPE=état (1 = déverrouillé, 0 = verrouillé ?), t=1020 serait le
    **lock** et non l'unlock — mais c'est une interprétation d'un seul bit sur deux messages.
- Combien de traces : 1, sans marqueur. Insuffisant ; l'attribution A/B/C est indécidable sur C1.
- Expérience : C3 avec marqueurs (protocole ci-dessous). Points décisifs : `lock1` suivi de 30 s sans rien toucher
  (sépare lock et unlock), `pw_unlock` (unlock sans doigt), `fp_good_1..3` (répétabilité), `fp_noprompt` (doigt sans demande).
  C2 (AUTO) donne le bruit de fond.
- Si vraie (A) : après chaque `lock_*`, rafale contenant 0x23/0x06/0x65/0x07/0x09/0x70 dans les ~2 s, **avant** que le doigt
  soit posé ; après chaque `fp_good_*`, rafale de type 0x6b/0x79/0x6c/0x37. Si B : après `lock_*` rien (ou presque) sur sbio,
  et la séquence 0x09/0x70 n'apparaît qu'après la pose du doigt. Si C : des rafales du même type apparaissent dans les
  fenêtres `idle*` et dans C2.

## HD (Q0) — Touch ID dépend d'un état créé par le login mot de passe via SKS (0x12)
- **CLOSE le 2026-12-21 (sceptique) : confirmée côté SEP** (issue iii). Sans la chaîne keybag EP 0x12, `0x09` rend le code 1 (mk24 ×2) ;
  avec elle et l'ACK des SAVE, il rend un verdict (mk27 à mk29, logs relus). L'alternative 1 (politique macOS seule) est réfutée.
  Nuance : l'état requis est le keybag ouvert, pas la preuve d'un mot de passe (la chaîne uid 501 se rejoue sans secret).
- Statut : ouverte
- Fondée sur : C1. Avant t≈974, beaucoup de réponses SKS ont PARAM=0xfd et DATA=0 (ex. l.593-633) ; à partir de
  t≈974.6 (l.685-719) elles ont PARAM=0x00 et DATA non nul, avec deux messages SKS spontanés (l.639-641, l.697) et
  des échanges xART 0x13. Les premiers événements sbio « post-login » (l.693, 699, 705) sont collés à ces messages SKS.
  Lecture plausible : keybag verrouillé (0xfd = refus ?) → déverrouillé par le mot de passe. Non prouvé.
- Autres explications possibles :
  1. Dépendance **côté macOS** (politique logicielle : macOS exige le mot de passe après un redémarrage avant
     d'autoriser la biométrie) ; le SEP ferait la comparaison sans aucun état SKS. Pour Linux, ce serait la bonne nouvelle.
  2. Dépendance côté SEP, mais via xART (0x13) ou SCRD (0x0a), pas SKS ; SKS et sbio bougeraient ensemble parce que le
     login touche tout en même temps (corrélation, pas causalité).
  3. Dépendance côté SEP via un contenu OOL que le tracer ne voit pas : on verrait la même séquence mailbox avec un
     résultat différent.
  4. Pas de dépendance du tout : les messages sbio près des messages SKS sont des notifications de changement d'état
     de session diffusées à tous les clients.
- Combien de traces : 1, et un seul ordre d'actions (login → lock → unlock). On n'a jamais tenté le doigt **avant**
  le login. Insuffisant.
- Expérience :
  - (EXPÉRIENCE HUMAINE, C3 étape `fp_prelogin`) Bon doigt à l'écran de connexion, avant tout mot de passe.
    Trois issues : (i) aucun message sbio → macOS n'arme pas le capteur, on ne peut rien conclure sur le SEP ;
    (ii) séquence sbio de comparaison (0x09/0x70 ou ce que C3 montrera pour `fp_good_*`) **identique** à celle d'un bon
    doigt post-login, mais macOS refuse → dépendance côté AP (alternative 1) ; (iii) séquence présente mais **différente**
    (réponse ou notification différente, ou arrêt plus tôt) → dépendance côté SEP.
  - (AUTO, C6 single-user mode) sbio s'initialise-t-il (séquence l.320-449) sans aucune session utilisateur ni SKS bavard ?
  - Le test définitif (envoyer des commandes sbio sans avoir fait le login SKS) est une **écriture vers le SEP** :
    interdit aux agents. À rédiger plus tard dans `pending/` (phase 2+) si les observations ne suffisent pas.
- Si vraie : issue (iii) ; dans C2, sbio ne passe jamais à l'état observé après t≈974 ; l'init sbio ne se termine pas
  pareil en single-user. Si fausse : issue (ii), ou sbio identique avec et sans login.

## Ce que C2 (deux boots identiques sans action humaine) permettra d'éliminer
C2 = C2a et C2b, même m1n1, même kernel, mêmes bootargs, personne ne touche le Mac, arrêt à l'écran de connexion.
- **Champs non déterministes** : toute valeur qui diffère entre C2a et C2b à la même position de séquence est un nonce,
  un compteur, un handle ou un horodatage ; elle ne doit pas être utilisée pour aligner C3 sur C1 (`diff_traces.py` ignore déjà
  TAG/DATA ; vérifier si c'est justifié pour 0x08, où TAG semble constant). Exemples à surveiller : le point de départ du
  compteur TYPE de 0x12, les DATA des messages 0x13 `TYPE=0x01 PARAM=0x9c` (l.1122, 1140, 1243, 1245 : 0x0c5e, 0xb835,
  0x9d10, 0x1f75 — l'AP renvoie la même valeur, ce qui ressemble à un identifiant de requête ou un nonce), les
  `0xce5f3e75`/`0xfffffffa` de 0x12 (l.639-641).
- **HA** : si l'init sbio (l.320-449) est identique dans C2a et C2b (mêmes TYPE, même nombre de 0xfe/0xfd), le
  « TYPE = commande » survit à un premier test ; s'il varie, il tombe.
- **HB** : si 0x1f5 (sbio) ou 0xfffffe0b (SKS) apparaissent sans login, « uid de l'utilisateur connecté » tombe
  (reste possible : uid du propriétaire des gabarits, ou constante).
- **HC, alignement C** : si des rafales sbio du type t=1018–1020 ou t=1035 apparaissent dans C2 sans humain, ce sont
  des tâches de fond ; elles devront être retirées de toute interprétation de C1/C3.
- **HD** : C2 donne l'état SKS « jamais de login » (PARAM=0xfd persistant ?) et l'état sbio correspondant : référence
  pour l'étape `fp_prelogin` de C3.
- **Bruit de fond** : débit par endpoint quand personne ne fait rien (0x0a et 0x12 sont réguliers dans C1) → seuil
  pour dire qu'une rafale de C3 est « causée » par une action.
- C2 n'élimine **rien** sur le login, le lock, l'unlock ou le doigt : il ne contient aucune de ces actions.

## C3 — Touch ID (EXPÉRIENCE HUMAINE)
- Statut : prête, à lancer par Albert. Dépend de `tools/mark.sh` (en cours d'écriture par le tracer) : `./tools/mark.sh <étiquette>`
  écrit `<epoch> <étiquette>` dans `marks.txt` du dossier de capture en cours. Même horloge (PC) que `sep.log` → alignement direct.
- But : départager HA..HD en une seule session de boot, tous endpoints.
- Lancement : `./tools/boot_and_trace.sh c3-touchid --interactive` (SEP_EPS non défini = tous les endpoints).
  `--interactive` évite une coupure au milieu : la séquence dure ~10 min **après** l'écran de connexion, et le boot sous HV
  en prend déjà ~1,5 min. Si on reste en mode AUTO : `TRACE_TIMEOUT=1200`.
- Règles pour toute la session :
  - Le marqueur se pose sur le PC **juste avant** l'action (≤ 2 s avant). Une marque `*_ok` se pose dès que le résultat est visible.
  - Verrouiller **uniquement** au clavier par **Ctrl+Cmd+Q**. Ne jamais *appuyer* sur la touche Touch ID (c'est aussi le
    bouton marche/veille : l'appui verrouille/met en veille et touche le capteur en même temps).
  - Poser le doigt = poser à plat, sans appuyer, ~2 s, puis retirer.
  - Pendant les fenêtres `idle*` : ne toucher **ni** le Mac **ni** son trackpad pendant 30 s. Le PC peut servir (marques).
  - Bon doigt = doigt enrôlé. Mauvais doigt = doigt jamais enrôlé (le même aux deux essais).
  - Noter sur papier, pour chaque étape : ce que macOS affiche, succès/échec, toute anomalie (gel, lenteur, panic).
  - Si macOS passe en « mot de passe requis » plus tôt que prévu, ou si l'écran s'éteint : poser `./tools/mark.sh anomalie`,
    le noter, et continuer à l'étape suivante.
- Étapes :
  1. `./tools/mark.sh loginwin` — dès que l'écran de connexion est affiché. Ne rien toucher. Attendu : rien de spécial.
  2. `./tools/mark.sh idle0` — 30 s sans rien toucher. Attendu : bruit de fond seul (référence, avec C2).
  3. `./tools/mark.sh fp_prelogin` — poser le **bon doigt** à l'écran de connexion, avant le mot de passe ; noter ce que
     macOS affiche. Attendu : test HD (issues i/ii/iii). Probablement « mot de passe requis ».
  4. `./tools/mark.sh idle1` — 30 s sans rien toucher.
  5. `./tools/mark.sh pw_login` — taper le mot de passe + Entrée. `./tools/mark.sh pw_login_ok` dès que le bureau est là.
     Attendu : rafale SKS/xART + notifications sbio comme t≈974 dans C1 (passage PARAM 0xfd → 0x00 sur 0x12).
  6. `./tools/mark.sh idle2` — 30 s sans rien toucher (laisser le login « retomber »).
  7. `./tools/mark.sh lock1` — Ctrl+Cmd+Q. Attendu : signature du lock seul (HC : A = rafale 0x09/0x70 ; B = rien).
  8. `./tools/mark.sh idle3` — 30 s, écran verrouillé, sans rien toucher. Attendu : rien de neuf sur sbio, sinon c'est de l'attente capteur.
  9. `./tools/mark.sh pw_unlock` — mot de passe + Entrée. `./tools/mark.sh pw_unlock_ok` au bureau.
     Attendu : unlock **sans doigt** ; la différence avec les étapes 11-13 = ce qui est propre à Touch ID.
  10. `./tools/mark.sh idle4` — 30 s sans rien toucher.
  11. `./tools/mark.sh lock_f1` — Ctrl+Cmd+Q ; `./tools/mark.sh idle_f1` — 30 s sans rien toucher ;
      `./tools/mark.sh fp_good_1` — bon doigt ; `./tools/mark.sh fp_good_1_ok` au bureau ; `./tools/mark.sh idle_f1b` — 30 s.
  12. Idem avec `lock_f2`, `idle_f2`, `fp_good_2`, `fp_good_2_ok`, `idle_f2b`.
  13. Idem avec `lock_f3`, `idle_f3`, `fp_good_3`, `fp_good_3_ok`, `idle_f3b`.
      Attendu (11-13) : la même séquence sbio trois fois (test HA) ; position du 0x09/0x70 par rapport à `lock_f*` et
      `fp_good_*` (test HC A/B).
  14. `./tools/mark.sh lock_bad` — Ctrl+Cmd+Q ; `./tools/mark.sh idle_bad` — 30 s sans rien toucher.
  15. `./tools/mark.sh fp_bad_1` — **mauvais doigt**, ~2 s, retirer ; attendre 10 s ;
      `./tools/mark.sh fp_bad_2` — mauvais doigt, ~2 s, retirer ; attendre 10 s.
      Attendu : même début de séquence que `fp_good_*`, puis divergence. Si **aucune** différence dans les mots mailbox entre
      bon et mauvais doigt, le résultat de la comparaison passe par l'OOL → limite du tracer actuel, à noter.
  16. `./tools/mark.sh pw_after_bad` — mot de passe + Entrée ; `./tools/mark.sh pw_after_bad_ok` au bureau ;
      `./tools/mark.sh idle5` — 30 s. Attendu : comme l'étape 9, éventuellement + remise à zéro du compteur d'échecs.
  17. `./tools/mark.sh fp_noprompt` — session ouverte, aucune demande d'authentification à l'écran : bon doigt ~2 s, retirer.
      Attendu : si rien sur sbio, le capteur n'est armé que quand macOS le demande ; si une notification sbio arrive, le SEP
      détecte le doigt de lui-même.
  18. `./tools/mark.sh idle6` — 30 s sans rien toucher.
  19. `./tools/mark.sh end` — puis arrêter la capture (Ctrl-C → shell HV → `reboot()` en mode interactif).
- Après la capture : Albert reporte ses notes papier (résultats, messages macOS, anomalies) dans `docs/journal.md` ou les
  dicte à un agent ; `traces/<dossier C3>/` devient en lecture seule.
- Comparaisons prévues (analyste) : fenêtres `fp_good_*` entre elles (répétabilité), `fp_good_*` vs `pw_unlock`,
  `fp_good_*` vs `fp_bad_*`, `lock1` vs `lock_f*`, `fp_prelogin` vs `fp_good_*`, toutes les `idle*` vs C2.
- Ce que C3 ne tranche pas : le contenu OOL ; HB (un seul compte) ; la cause (et non la simple corrélation) de HD.

# Hypothèses issues de C8 (2026-11-08, analyste)

C8 = `traces/20261108-004657_c8-doigt-ool` ; détail et lignes citées : `docs/messages.md` section C8,
`analysis/out/c8_ool_attempts.txt`, `analysis/out/c8_attempts.txt`. C6 = `traces/20261107-043828_c6-doigt-ool`.
> Revue sceptique 2026-11-08 : section « Revue sceptique de C8 » plus bas (artefact `ool_index.py`, HK-HO, protocole C10).
> HI a une alternative concurrente (HO) qui change la lecture de C9.

## HE — Le résultat de la comparaison doigt est dans la réponse OOL de 0x09 (`< B`), pas dans le mot mailbox
- Statut : ouverte
- Fondée sur : C8 `< B 0x09` L1731, L2428, L2999 (succès : `+0x00`=0x1f5, 16 octets `fe6003d8…371b`, `+0x1c`=1,
  `+0x2c..+0xc1f` = réponse 0x54 de l'init L556) vs L3647, L3711, L4247 (échecs : 0xffffffff, zéros) ; C6 5/5 refus
  identiques aux échecs C8. Mot mailbox 0x09 identique (PARAM=0, DATA=0) dans tous les cas.
- Autres explications possibles : le SEP écrit le même contenu pour une autre raison (ex. compte-rendu à destination
  d'un démon, le vrai verdict passant par SKS 0x12 — la notif `TAG=0 DATA=0xfffffe0b` n'apparaît que dans les succès) ;
  l'association A/B ↔ sens reste une hypothèse du tracer.
- Expérience (AUTO, sans humain) : relire chaque future capture doigt avec `analysis/ool_attempts.py` et tester la
  règle « `+0x00`==0x1f5 ⇔ 2× `<01/08` ⇔ UNLOCKED » sur toutes les tentatives (prédiction : 0 exception).
- Expérience (EXPÉRIENCE HUMAINE, décision d'Albert) : enrôler un **second doigt** dans macOS, puis session C8 avec doigt 1,
  doigt 2, mauvais doigt. Si les 16 octets changent avec le doigt → identifiant de gabarit ; s'ils restent égaux →
  identifiant d'utilisateur/de base. Prédiction HE : `+0x00`=0x1f5 pour doigt 1 et doigt 2, -1 pour le mauvais.
- Si vraie : un driver Linux lirait le verdict dans B après `< 0xfc 0x09`. Si fausse : chercher dans SKS (0x12).

## HF — `+0xc24` (u32) de la réponse 0x09 est un code de raison ou un score, pas un booléen
- Statut : ouverte
- Fondée sur : succès 2, 2, 1 (C8) ; mauvais doigt 0x2e ×3 (C8 L3647, L3711, L4247) ; bon doigt refusé 5, 5, 0x1b, 6, 0x1b (C6).
- Autres explications possibles : compteur interne ; valeur qui dépend du temps d'acquisition (C6 = tracer lent).
- Expérience (EXPÉRIENCE HUMAINE) : 3 essais de chaque : bon doigt à plat, bon doigt seulement le bout, bon doigt
  glissé, mauvais doigt, objet non-doigt (gomme). Prédiction « code » : une valeur stable par type d'échec ;
  « score » : valeurs dispersées et ordonnées selon la qualité.

## HG — La réponse 0x07 décide abandon (`22`) ou comparaison (`09`) ; `+0x06..+0x07` = `01 01` si on compare
- Statut : ouverte
- Fondée sur : `01 01` dans 11/11 tentatives suivies de 0x09 (C8 6, C6 5), `00 00` dans 4/4 abandons (C8 L1692, L2369,
  L2393 ; C6 L1791). `+0x02` = 2 dans 4/4 abandons mais aussi 3 dans un cas continué (L2417) : moins net.
- Autres explications possibles : l'AP abandonne pour une autre raison (timeout, doigt retiré) et 0x07 ne fait que
  le refléter. 4 abandons seulement.
- Expérience (EXPÉRIENCE HUMAINE) : toucher le capteur très brièvement (< 0.3 s) 5 fois pour provoquer des abandons ;
  prédiction : `00 00` à chaque `23 06 65 07 22`. AUTO : vérifier sur toutes les captures futures.

## HH — TYPE 0x65 (`> A`, 0x7200 octets) = 12 trames capteur chiffrées ou compressées
- Statut : ouverte (le contenu n'est PAS interprétable ; seule la structure est testée)
- Fondée sur : 12 blocs de 0x980 o, en-tête de 0x17 o constant sauf index de bloc NN et compteur SSSS ; corps 7.99 bits/o,
  ratio zlib 1.001 ; NN continue après un abandon, repart à 0 après une tentative complète ; SSSS saute de +0xd (C8, 6/6)
  ou +0x18 (C6, 4/4) après une tentative complète.
- Autres explications possibles : le corps est du bruit ou des données déjà compressées ; les sauts SSSS viennent de trames
  envoyées ailleurs (autre TYPE, autre buffer) ou consommées par le SEP lui-même.
- Expérience (AUTO, analyse) : chercher dans C8 tout message entre la fin d'une tentative complète et la suivante dont
  le contenu porte des blocs `80 52 .. 80 09 00 00 3a` (expliquerait les sauts). Ne pas tenter de déchiffrer (hors périmètre).

## HI — L'enregistrement 0xbf4 renvoyé par 0x54 à l'init est un état persistant mis à jour après un succès
- Statut : ouverte
- Fondée sur : réponse 0x54 identique dans C5, C6, C7, C8 (aucun succès Touch ID entre C5 et C8 ; C6 = 5 refus) ;
  dans C8, la copie dans la réponse 0x09 est identique pour fp_good_1 et diffère de 20 octets (offsets 0x3a-0x42, 0x8a-0x90,
  0xe4-0xea, 0xbea-0xbef de l'enregistrement) pour fp_good_2 et fp_good_3, après les rafales post-unlock `6b 79 6c 37…`.
- Autres explications possibles : ces 20 octets sont des compteurs/horodatages recalculés à chaque réponse, sans persistance.
- Expérience (AUTO via `tools/boot_and_trace.sh`, sans humain, boot seul comme C7) : prochain boot avec SEP_OOL_EPS=0x08 et
  0x54 dans les types complets ; comparer la réponse 0x54 de l'init à `analysis/out/c8_payloads/L02968_good_outB_09.bin`
  [0x2c:0xc20]. Égale à fp_good_3 → état persistant mis à jour ; égale à C5 → pas de persistance (ou non écrite).
  Ne demande aucune écriture vers le SEP.

## HJ — Les champs `+0x44` et `+0x48` de la requête 0x06 sont fixés par l'AP avant la comparaison
- Statut : ouverte
- Fondée sur : `+0x44` = 4 (6 tentatives lock_g*), 5 (3 tentatives lock_b*), 1 (C6, 6/6) ; `+0x48` = nombre d'abandons
  depuis la dernière tentative complète (15/15) ; `+0x97..+0xa6` (16 o) fixes par verrouillage. Ces valeurs précèdent 0x09 :
  elles ne peuvent pas être le résultat de la tentative en cours.
- Point de vigilance : `+0x44` sépare parfaitement bon et mauvais doigt dans C8 **par coïncidence de calendrier**
  (bons doigts d'abord, mauvais ensuite). Ne pas en faire un indice de succès.
- Expérience (EXPÉRIENCE HUMAINE) : session alternée bon / mauvais / bon / mauvais (un essai par verrouillage) ; si `+0x44`
  suit le temps ou le nombre de déverrouillages et non le doigt, la coïncidence est confirmée.

---

# Revue sceptique de C8 (2026-11-08, agent sceptique)

Sources relues : `traces/20261108-004657_c8-doigt-ool/sep.log` (L1674-1789, L3618-3687, L3826-3871), `marks.txt` ;
`traces/20261107-043828_c6-doigt-ool/sep.log` (lectures A et B à chaque message, L323-357, L1000-2339, L1803-1814) ;
`analysis/out/c8_ool_attempts.txt`, `c8_ool_index.txt`, `c8_uart_align.md` ; `analysis/ool_index.py` ;
`hv/trace_sep_filtered.py` (`_ool_dump`, docstring). Aucune action hardware, aucun binaire Apple lu.
Correspondance avec la demande : 1 = HE + HF, 2 = HK, 3 = HG, 4 = HH, 5 = HL, 6 = HM. Nouvelles : HN, HO.

## Réserves communes à toutes les hypothèses C8
- **Une seule session, un seul ordre** : 3 bons doigts d'abord, puis 2 mauvais (dont 1 après un mot de passe). Tout ce qui
  sépare « bon » de « mauvais » dans C8 sépare aussi « début » de « fin » de session, `+0x44`=4 de `+0x44`=5, « avant » et
  « après » pw_unlock_1, et « attente lock→doigt ~10-25 s » de « ~21-30 s » (marks.txt : lock_b1→fp_bad_1 = 30.4 s).
  Seul C6 (5 refus bon doigt, autre tracer, plus lent) casse en partie cette confusion.
- **Petits effectifs** : 3 succès, 3 échecs mauvais doigt, 4 abandons (C8 3 + C6 1). Une règle « 3/3 » a une chance non
  négligeable d'être une coïncidence si le champ a peu de valeurs possibles (octet 0/1 : 1 chance sur 8 par sens).
- **Instantanés** : `>` lit A avant que m1n1 ne rejoue l'écriture INBOX (le SEP n'a pas encore le message) ; `<` lit B
  **après** le dépilement (le SEP tourne pendant la lecture, docstring du tracer). Une lecture B sur une notification ou sur
  un `<fe` peut tomber en pleine écriture : fp_good_1 L1730 (`<01/08`) voit B **entièrement nul**, fp_good_2/3 voient déjà
  le début de la réponse 0x09. Ne jamais interpréter le contenu B d'un message sans charge propre.
- **Artefact d'outil trouvé (à corriger avant toute nouvelle conclusion)** — `analysis/ool_index.py` L37-61 :
  `last_file` est indexé par buffer seulement, alors que le tracer compare les lectures **par (EP, buffer, longueur)**
  (`key = (ep, name, len(blob))`, tracer L580). Pour une ligne `changed=none`, l'outil rattache donc parfois le .bin d'une
  lecture d'une **autre longueur** et affiche un contenu faux. Deux cas vérifiés dans le log brut :
  - L1684/L1685 `<fe 0x65` : log `sha=4fe7b59a nz=0` (= 0x4000 zéros), l'index affiche `end=0x15 (=001483_08_B.bin)`
    (en-tête 0x06, lecture 0x400). Les « 5× `< B 0xfe/0x65` avec l'en-tête 0x06 précédent » de `docs/messages.md` sont
    cet artefact : B est **vide** (tout à zéro) à ces `<fe`.
  - L3836/L3837 et L3866/L3867 `> 0x70` (pw_unlock_1) : log `sha=fc765c2e`, le **même** sha que L1749 (`> A 0x70` d'un
    essai doigt, `changed=0x14+0x1` depuis l'en-tête 0x0b) : A contient l'en-tête **0x70**, pas 0x21.
  Conséquence : les 7 « exceptions » de l'en-tête (HK) ne sont pas des exceptions ; toute affirmation « B identique au B
  précédent » sur des lignes `changed=none` est à refaire. Test rapide : pour chaque ligne `none`, comparer le `nz` du
  log au `nz` du fichier rattaché ; une différence = rattachement faux. Les charges des tentatives (`c8_payloads/`) ont
  toutes un `file=` propre dans le log (vérifié pour 0x06/0x07/0x09/0x21/0x65 de L1674-1785 et L3621-3686), donc HE..HJ
  ne sont pas touchées sur le fond — à reconfirmer après correction.

## HE (+ HF) — Revue : la réponse 0x09 code le résultat
- Ce qui tient (vérifié dans le log brut) :
  - le contenu est **frais** : la lecture B 0x4000 précédente (`<fc 0x65`, L1713 et L3636) est nulle sauf 2 octets d'en-tête ;
    l'enregistrement 0xbf4 des succès n'est donc pas un reste de la réponse 0x54 de l'init resté dans B ;
  - la lecture `<fc 0x09` est fiable : le SEP poste la réponse après l'avoir écrite, et le B suivant ne change qu'au `> 0x1f` ;
  - la règle tient sur **11/11** tentatives complètes (C8 6, C6 5), dans deux captures, avec deux réglages du tracer.
- Autres explications :
  1. **Conséquence du déverrouillage du keybag, pas du match** : dans les 3 succès, `< EP=0x12 TAG=0 DATA=0xfffffe0b`
     (L1728) arrive **avant** `<fc 0x09` (L1731) dans la même file OUTBOX (ordre fiable). Le SEP pourrait ne remplir
     l'enregistrement que parce que le keybag 501 vient d'être déverrouillé. Pour un driver Linux (pas de SKS), ça change
     tout. C8 ne peut pas séparer les deux : match et déverrouillage vont toujours ensemble.
  2. **« -1 » = « pas de succès », pas « pas de correspondance »** : C6 (bon doigt refusé, tracer lent) donne aussi -1 mais
     `+0xc24` = 5/5/0x1b/6/0x1b, alors que le mauvais doigt donne 0x2e ×3. Le -1 marque l'issue, la cause est ailleurs.
  3. `+0xc24` (HF) : 0x2e **identique 3/3** pour le mauvais doigt plaide pour un **code** (un score de distance varierait
     d'un essai à l'autre) ; succès 1/2 et C6 5/6/0x1b restent compatibles avec code ou score. Confusion à lever : pour les
     succès, 2, 2, 1 suit « au moins un abandon avant dans ce verrouillage » (`+0x48` de 0x06 = 1, 2, 0) — compte de lots de
     trames ou de tentatives plutôt que qualité ? 3 points, non tranchable.
- Combien de traces : C8 + C6 pour la règle -1/0x1f5 ; une seule capture avec des succès OOL.
- Expériences (ordre de coût) :
  - (SANS HARDWARE) tabuler `+0xc24` contre `+0x48`/`+0x07` de 0x06, `+0x02`/`+0x06..07`/`+0x28` de 0x07 et la durée 0x09,
    sur C6 + C8. Si `+0xc24` (succès) = f(`+0x48`) exactement → compteur, pas qualité.
  - (EXPÉRIENCE HUMAINE, C10 étapes `fp_app_good` / `fp_app_bad`) Touch ID **session ouverte** (invite d'authentification,
    keybag déjà déverrouillé). Si vraie (verdict) : B 0x09 = 0x1f5 + identifiant pour `fp_app_good`, -1 pour `fp_app_bad`,
    **sans** `< EP=0x12 TAG=0 DATA=0xfffffe0b`. Si alternative 1 : B = -1 (ou différent) alors que macOS accepte, ou la notif
    -501 réapparaît à chaque succès (→ c'est un « événement d'authentification », pas un changement d'état du keybag).
  - (EXPÉRIENCE HUMAINE, C10 étape `fp_tip_*`) bout du doigt seulement : refus attendus avec des codes ≠ 0x2e si `+0xc24`
    est un code de raison ; un éventail de valeurs ordonnées si c'est un score.

## HK — En-tête OOL commun de 0x1c octets (1, total, offset, 0, 0, TYPE, longueur du morceau)
- Ce qui tient : 480 lectures C8 + C5/C6/C7 ; offsets k·0x3fe4 (= 0x4000 − 0x1c) dans les `0xfd` des deux sens (0x65 A,
  0x5f B, 0x5b/0x6d A, 0x6c B) ; fin du contenu = 0x1c + longueur sans exception. Avec l'artefact corrigé ci-dessus, les
  « exceptions » disparaissent : `<fe` = B **entièrement nul** (pas d'en-tête du tout), `> 0x70` = en-tête 0x70.
  C'est l'hypothèse la mieux soutenue structurellement, et elle réfute l'alternative « doorbell sans fragmentation » de HA
  (point 3) pour 0x65/0x5b/0x6d/0x5f/0x6c : les morceaux successifs ont des contenus différents et un champ offset.
- Ce qui reste fragile : la **sémantique** de `+0x00` (version ? drapeau « contenu présent » ? : il vaut 0 exactement quand
  le buffer a été remis à zéro, ce qui colle mieux à un drapeau) ; `+0x0c`/`+0x10` toujours 0 (statut ? identifiant de
  transaction ? inconnu) ; qui remet les buffers à zéro (AP après lecture ? SEP ?) — C6 montre B nul à **chaque** `>` et A
  remis à zéro seulement autour de 6 notifications (L1000, L1022, L1667, L1880, L2199, L2339).
- Expérience (SANS HARDWARE) : script d'invariants sur C5..C9 : TYPE en-tête = TYPE mot mailbox ; Σ longueurs des morceaux =
  total ; longueur morceau = min(0x3fe4, total − offset) ; `+0x0c`, `+0x10` ≠ 0 au moins une fois ? ; `+0x00` = 0 ⇔ buffer
  tout nul ? Si une seule violation hors `<fe`/notifications → réviser HK. (BOOT SANS HUMAIN) rien de plus à attendre de
  C9/C10 que des effectifs.

## HG — Revue : 0x07 `+0x06..07` = `01 01` → 0x09, `00 00` → abandon
- Confusions écartées (vérifié sur les valeurs publiées) : le drapeau fourni par l'AP `+0x07` de 0x06 (1 si `+0x48`=0) ne
  prédit pas l'abandon (L1674 abandon avec `+0x48`=0, L2375 abandon avec `+0x48`=1, L2968 continué avec `+0x48`=0).
- Autres explications : l'AP abandonne pour une raison qu'il connaît par ailleurs (doigt retiré, signal capteur via AOP) et
  le SEP ne fait que constater ; dans les deux cas l'octet **prédit** l'abandon, mais la causalité n'est pas observable sans
  écrire vers le SEP. Pour un driver, la prédiction suffit si elle tient. 4 abandons, dont 3 « premier essai après lock ».
  `+0x28` = 1 pour le mauvais doigt est confondu avec `+0x44`=5 (fourni par l'AP, recopié dans 0x07 à `+0x48`) : il peut
  dépendre du paramètre de session et non du doigt.
- Expériences : (SANS HARDWARE) C6 + C8, tabuler `+0x02`, `+0x06..07`, flottants `+0x18..` pour abandon vs continué.
  (EXPÉRIENCE HUMAINE, C10 `fp_tap_1..3`) effleurements < 0.3 s : prédiction `00 00` dans chaque `23 06 65 07 22`, `01 01`
  dans chaque tentative qui va jusqu'à 0x09. Une seule exception réfute « `+0x06..07` décide ». C10 cycle 1 (mauvais puis
  bon doigt dans le **même** verrouillage, donc même `+0x44`) : si `+0x28` vaut 1 puis 0 → lié au doigt ; 1 et 1 ou 0 et 0
  → lié au verrouillage.

## HH — Revue : 0x65 = relais AP→SEP de trames capteur chiffrées
- Ce qui tient (C6, lecture des deux buffers) : L1806-1811, au `<fe 0x65` A est **inchangé** (morceau 1) et B nul ; au
  `> 0xfd` suivant A contient le morceau 2. Le morceau 2 apparaît donc entre le dépilement du `<fe` par l'AP et l'écriture
  `> 0xfd` : écrit par l'AP (le SEP n'écrit A dans aucun des 156/162 `< A` de C6). Le sens AP→SEP est bien soutenu.
- Ce qui n'est pas soutenu : « données capteur ». Rien ne relie le contenu au capteur sinon la corrélation temporelle avec
  le doigt et la taille fixe. L'AP pourrait produire lui-même ce contenu (traitement côté noyau, ou paquet chiffré par le
  capteur et seulement relayé : indiscernable ici). Taille 0x7200 **identique** pour abandon et tentative complète : la
  quantité ne dépend pas de la qualité du contact.
- Sur les compteurs : le saut SSSS est **constant** (+0xd, 6/6) alors que la durée de 0x09 varie de 235 à 303 ms et que la
  fin de tentative varie (`<03` à 0-166 ms) → ce n'est pas un compteur de temps à cadence fixe ; plutôt un nombre fixe de
  trames/paquets consommés ailleurs. C6 (+0x18, 4/4) diffère : réglage du tracer, ou paramètre `+0x44` (1 dans C6) ?
- Expériences : (SANS HARDWARE) celle de l'analyste (chercher des blocs `80 52 .. 80 09 00 00 3a` hors 0x65) + vérifier si le
  saut SSSS de C8 dépend de `+0x44` (4 vs 5 : +0xd dans les deux → non) et si celui de C6 dépend de `+0x44`=1.
  Pour relier au capteur il faudrait observer le chemin capteur→AP (AOP/SPI) : outillage à concevoir par le tracer, en
  lecture seule ; hors de portée immédiate. Ne pas tenter d'interpréter le corps (chiffré : hors périmètre).

## HL — « Sending lock change X for handle H value V » ↔ `< EP=0x12 TAG=X TYPE=V DATA=H` ; notif -501 seulement en succès
- Ce qui tient : la concordance **des valeurs** est indépendante de l'horloge : handles 32 bits non triviaux (0xce5f3e75 =
  -832618891 recalculé, 0xfffffffa = -6, 0xfffffe0b = -501) dans C8 29/29, C3 34/34, C1 6/6. C'est l'hypothèse la plus solide.
- Ce qui est en partie **circulaire** : les 29 « lock change » de C8 sont **eux-mêmes** des ancrages de l'alignement
  (`c8_uart_align.md` §1). L'accord d'**ordre** ne prouve donc que la cohérence avec les 69 ancrages xART indépendants
  (0 rejet), ce qui reste un bon signe, pas une preuve. `TYPE = value` repose sur **une** occurrence V=1 par capture (3 au
  total, toutes au login) ; `PARAM=1 = volume` est déduit du type de handle.
- « -501 seulement en succès » : vrai 3/3 vs 0/3, mais la notif apparaît aussi au mot de passe : c'est un marqueur de
  déverrouillage de session, pas du match (voir HE alternative 1). Point important pour Linux : en succès doigt, aucune
  requête `> EP=0x12` propre au succès ne la précède (`> 0x12 TAG=0x48` existe aussi en échec, L3645) → le SEP semble
  déverrouiller de lui-même pendant 0x09. « Non sollicité » ne vaut que pour les EP tracés et les mots mailbox (pas l'OOL
  de 0x12, non lu).
- Expérience (SANS HARDWARE, BOOT SANS HUMAIN C9) : **prédiction préenregistrée** : avant d'ouvrir `hv_uart.log` de C9, écrire
  depuis `sep.log` seul la liste des lignes « Sending lock change X for handle H value V » attendues, puis comparer.
  Si vraie : 100 % ; une seule ligne manquante ou en trop → réviser. (EXPÉRIENCE HUMAINE C10 `fp_app_*`) : présence ou
  absence de la notif -501 quand le keybag est déjà déverrouillé (prédiction HL : **absente**).

## HM — A = AP→SEP, B = SEP→AP (biais de mesure du tracer ?)
- Le biais existe dans C7/C8 (`split_dir=1` : `>` ne lit que A, `<` que B) : un contenu écrit par le SEP dans A, ou par l'AP
  dans B, serait invisible. Mais **C5 et C6 lisaient les deux buffers à chaque message** (journal 2026-11-07 tracer) : `> B`
  nul 71/73 et 141/143, `< A` inchangé 78/78 et 156/162 (les 6 autres = remise à zéro de A, toutes sur des notifications
  SEP, liste ci-dessus). C6 couvre des tentatives doigt complètes (0x65 en morceaux, 0x07, 0x09). L'association tient donc
  pour tout ce que C6 contient.
- Ce qui n'est **pas** couvert : le chemin succès (C6 n'a aucun succès) : 0x6c (B, 3 morceaux après chaque succès), 0x37,
  0x0b ; et la question « qui remet à zéro ». La nomenclature A = CNTL TYPE 2/4, B = 3/5 reste une hypothèse (C4).
- Expérience (BOOT SANS HUMAIN, C10-boot) : `SEP_OOL_SPLIT_DIR=0` sur un boot seul (init 0x5b/0x6d/0x54/0x5f) : coût ~0.2 ms
  par message en plus. Si `> B` est nul et `< A` inchangé partout → HM tient aussi à l'init. Pour le chemin succès : à faire
  plus tard, **pas** dans la session humaine C10 (ne pas changer deux réglages à la fois ; C6 lent = bon doigt refusé).

## HN — Les 16 octets `fe6003d8…371b` sont un UUID v4 (identifiant d'utilisateur macOS ?) et non un identifiant de gabarit
- Statut : ouverte (nouvelle, sceptique)
- Fondée sur : C8 L554 (`> A 0x54` : l'**AP** envoie `f5010000` + ces 16 octets **avant** toute tentative : l'AP les connaît,
  ils ne sortent pas d'un match) ; lus comme UUID : `fe6003d8-cea5-414f-b48a-0338dc7c371b` → quartet de version = 4 et
  variante `b` (10xx), le format d'un UUID aléatoire RFC 4122. Probabilité d'avoir les deux par hasard : 1/64. Indice, pas preuve.
- Autres explications : UUID d'un objet biométrique (jeu de gabarits, « identité » LocalAuthentication) ou du keybag.
- Expérience (EXPÉRIENCE HUMAINE, 30 s, aucune écriture) : dans Terminal sous macOS, `id -u` et
  `dscl . -read /Users/$(id -un) GeneratedUID`. Si l'UUID affiché = `FE6003D8-CEA5-414F-B48A-0338DC7C371B` → identifiant
  d'utilisateur (et `+0x00`=0x1f5 = uid, renforce HB) ; sinon → objet SEP/biométrique (le 2e doigt de HE trancherait alors).

## HO — Alternative à HI : la base de gabarits est stockée par macOS et poussée au SEP à chaque boot
- Statut : ouverte (nouvelle, sceptique)
- Fondée sur : C8 index : à l'init, gros transferts **AP→SEP** `> A 0x5b` (4 morceaux) et `> A 0x6d` (3 morceaux) ;
  après chaque succès, transfert **SEP→AP** `< B 0x6c` (3 morceaux, L1906-1917, L2637-2648, L3224-3235 ; lu tronqué à
  0x400, `trunc=1`) puis `0x37` pendant lequel le noyau écrit 2 « Saving USER-xART » (anti-rejeu). Les 20 octets qui changent
  dans l'enregistrement (HI) n'apparaissent qu'**après** la première rafale `6b 79 6c 37`. Paire de TYPE voisins 0x6c/0x6d.
- Lecture : le SEP exporte une base mise à jour (chiffrée) via 0x6c, macOS la sauve, puis la renvoie au boot via 0x6d/0x5b,
  l'xART empêchant le rejeu d'une vieille version. Si c'est ça, un driver Linux devra **stocker et renvoyer** ce blob.
- Pièges pour C9 : (a) C8 s'est terminé par un `reboot()` de l'hyperviseur (arrêt non propre) ~165 s après le dernier succès :
  une sauvegarde non vidée sur disque donnerait un faux négatif ; (b) tout usage de Touch ID en boot natif entre C8 et C9
  fausserait la comparaison → **demander à Albert** s'il y en a eu.
- Expériences : (SANS HARDWARE, dès maintenant) dans C8, comparer `+0x04` (longueur totale, lisible dans l'en-tête même
  tronqué) des `< B 0x6c` post-succès avec celle de `> A 0x6d` et `> A 0x5b` à l'init. Longueurs égales → fort indice HO.
  (C9, en cours) comparer les `> A 0x5b`/`0x6d` de l'init C9 à ceux de C5/C6/C7/C8 (sha des .bin) en plus de la 0x54 de HI.
  Tableau de décision :
  | 0x54 C9 | 0x5b/0x6d C9 vs C8 init | Conclusion |
  |---|---|---|
  | = fp_good_3 | différents | HO : état stocké par macOS, renvoyé au boot (et mis à jour) |
  | = fp_good_3 | identiques | état persistant côté SEP (xART/stockage SEP), HI sans HO |
  | = C5..C8 | identiques | pas de persistance, ou sauvegarde perdue (piège a) : refaire après un arrêt propre |
  | = C5..C8 | différents | incohérent avec les deux : relire l'outillage avant d'interpréter |
  (C10, réglage) ajouter 0x6c à `SEP_OOL_FULL_TYPES` pour lire le blob exporté en entier et le retrouver (ou non) octet pour
  octet dans le `> A 0x6d`/`0x5b` du boot suivant (C11-boot sans humain).
- **Résultat C9 (analyste, 2026-11-08) : ligne 1 du tableau → HO soutenue, HI à reformuler.** 0x54 C9 = copie 0x21 de
  fp_good_3 (0 octet différent hors 0x06-0x2d) ; `> A 0x5b` C9 = C5..C8 (inchangé) ; `> A 0x6d` C9 **changé** : petit blob
  (0xf4) = export `< B 0x6c` C8 L3250 (même sha 5965c621), gros blob de 0x9317 o = longueur de l'export L3226, 0x3e4 premiers
  octets identiques (seuls lus). Statut : hypothèse (1 boot, export lu tronqué) ; la persistance passe par le stockage côté
  macOS, rien n'indique un stockage propre au SEP. Reste à faire : lecture complète de 0x6c (réglage ci-dessus) et C10/C11.
  Détail : `docs/messages.md`, section « 0x6c / 0x6d / 0x5b / 0x5f ».

## HJ — Revue
- Rien à ajouter sur le fond : la confusion `+0x44` / ordre de session est réelle. Elle contamine aussi `+0x28` et `+0x48`
  de la réponse 0x07 (recopies). C10 cycle 1 (mauvais puis bon doigt dans le même verrouillage) la tranche à moindre coût
  qu'une session entièrement alternée : `+0x44` identique pour les deux doigts → paramètre de verrouillage, pas de doigt.

## Ordre des expériences (du moins cher au plus cher)
1. **SANS HARDWARE (analyste, maintenant)** :
   a. corriger `analysis/ool_index.py` (`last_file` indexé par (buffer, longueur)), régénérer `c8_ool_index.txt`, reconfirmer
      les lignes de `docs/messages.md` qui s'appuient sur des lectures `changed=none` (en-tête « 7 exceptions », notifications) ;
   b. invariants d'en-tête HK sur C5..C8 ;
   c. HO : `+0x04` de `< B 0x6c` vs `> A 0x6d`/`0x5b` (C8) ;
   d. HF/HG : tableau `+0xc24` / 0x07 / 0x06 sur C6 + C8 ;
   e. HL : préparer la liste prédite des « lock change » de C9 depuis `sep.log` avant de lire `hv_uart.log`.
2. **BOOT SANS HUMAIN** : C9 (en cours) → HI + HO (tableau ci-dessus) + HL (prédiction) ; puis C10-boot avec
   `SEP_OOL_SPLIT_DIR=0` (HM à l'init). Avant d'interpréter C9 : Albert confirme l'absence d'usage Touch ID natif depuis C8.
3. **EXPÉRIENCE HUMAINE C10** (une session, ≤ 10 min après l'écran de connexion) — protocole ci-dessous.
4. **Décisions d'Albert (modifient l'état du Mac)** : enrôler un 2e doigt (HE/HN) ; 2e compte (HB). Seulement si HN ne tranche pas.

## C10 — Session doigt « tranchante » (EXPÉRIENCE HUMAINE, ≤ 10 min)
- Réglages capture (tracer) : comme C8 (`SEP_OOL_EPS=0x08`, `SEP_OOL_BYTES=0x400`, `SEP_OOL_SPLIT_DIR=1`), types complets
  = ceux de C8 **+ 0x6c** (lu seulement après un succès, hors chemin requête→réponse). Ne rien changer d'autre.
- Règles C3/C8 inchangées : verrouiller **uniquement** par Ctrl+Cmd+Q ; doigt à plat ~2 s sans appuyer ; jamais d'appui
  sur la touche Touch ID. Au plus 3 refus d'affilée (éviter le passage forcé au mot de passe) ; si macOS exige le mot de passe,
  `./tools/mark.sh anomalie`, taper le mot de passe, continuer.
- Script (même forme que `tools/guide_doigt.sh` : `go <étiquette> "<consigne>"`, `wait_s`, `res`) ; à écrire par le tracer,
  par exemple `tools/guide_doigt_c10.sh` :
  ```
  mark loginwin
  go pw_login        "tape ton MOT DE PASSE + Entrée"                       ; wait_s 25
  # cycle 1 : mauvais PUIS bon doigt dans le même verrouillage (HJ, HG +0x28, ordre inversé vs C8)
  go lock_m1         "Ctrl+Cmd+Q (verrouiller)"                              ; wait_s 15
  go fp_bad_1        "MAUVAIS doigt (non enrôlé)"   ; wait_s 5 ; res fp_bad_1
  go fp_good_1       "BON doigt"                    ; wait_s 5 ; res fp_good_1 ; wait_s 20
  # cycle 2 : effleurements (HG : provoquer des abandons), puis bon doigt
  go lock_m2         "Ctrl+Cmd+Q (verrouiller)"                              ; wait_s 15
  go fp_tap_1        "EFFLEURE le capteur (< 0,3 s) avec le BON doigt" ; wait_s 4
  go fp_tap_2        "EFFLEURE encore (< 0,3 s)"                        ; wait_s 4
  go fp_tap_3        "EFFLEURE encore (< 0,3 s)"                        ; wait_s 4 ; res fp_tap
  go fp_good_2       "BON doigt à plat"             ; wait_s 5 ; res fp_good_2 ; wait_s 20
  # cycle 3 : bout du doigt (HF : codes de refus), puis bon doigt
  go lock_m3         "Ctrl+Cmd+Q (verrouiller)"                              ; wait_s 15
  go fp_tip_1        "BON doigt, SEULEMENT LE BOUT"  ; wait_s 5 ; res fp_tip_1
  go fp_good_3       "BON doigt à plat"             ; wait_s 5 ; res fp_good_3 ; wait_s 20
  # session ouverte (HE alternative 1, HL) : invite Touch ID sans verrouillage
  go fp_app_prompt   "Safari > Réglages > Mots de passe (attends l'invite Touch ID, NE POSE PAS le doigt)" ; wait_s 5
  go fp_app_good     "BON doigt sur l'invite"       ; wait_s 5 ; res fp_app_good   # puis fermer la fenêtre
  go fp_app_prompt2  "rouvre Safari > Réglages > Mots de passe (invite Touch ID)"            ; wait_s 5
  go fp_app_bad      "MAUVAIS doigt sur l'invite, puis Annuler" ; wait_s 5 ; res fp_app_bad
  # HN / HB : lecture seule
  go uid_check       "Terminal : id -u ; dscl . -read /Users/\$(id -un) GeneratedUID  (recopie la sortie)" ; res uid_check
  mark end
  ```
  Si l'invite Safari ne propose pas Touch ID (option « Remplissage automatique » désactivée), utiliser toute autre invite
  qui affiche l'icône Touch ID sans rien modifier, ou sauter ces étapes (`./tools/mark.sh anomalie`). Ne **pas** passer par
  `sudo` ni par un réglage système qui change l'état du Mac.
- Durée estimée : ~1 min login, ~1 min par cycle (×3), ~1,5 min invites, ~0,5 min Terminal → **~6 min** + marge.
- Ce que chaque étape tranche (prédictions des hypothèses actuelles) :
  | Étapes | Hypothèse | Si vraie | Si fausse |
  |---|---|---|---|
  | fp_bad_1 → fp_good_1 (même lock) | HJ, HG `+0x28` | `+0x44` identique aux deux ; `+0x28` 1 puis 0 (doigt) ou égal (verrouillage) | `+0x44` change entre les deux → lié au doigt/à l'essai |
  | fp_bad_1 avant tout succès | HE, réserve « ordre » | B 0x09 = -1, `+0xc24`=0x2e, même en début de session | 0x2e absent / autre valeur → 0x2e lié au moment de session |
  | fp_tap_1..3 | HG | `00 00` dans chaque `23 06 65 07 22` ; `01 01` si 0x09 suit | une exception → `+0x06..07` ne décide pas |
  | fp_tip_1 | HF | refus avec code ≠ 0x2e (ou succès avec 1/2) | 0x2e pour tout refus → booléen « pas de correspondance » |
  | fp_good_1..3 | HE, HO | 0x1f5 + identifiant ; 0x6c lu en entier (pour C11-boot) | — |
  | fp_app_good / fp_app_bad | HE alt. 1, HL | 0x1f5 / -1 dans B **sans** notif `<12 TAG=0 DATA=0xfffffe0b` | B = -1 malgré l'acceptation, ou notif -501 présente → verdict lié au keybag / notif = « événement d'auth » |
  | uid_check | HN, HB | 501 et GeneratedUID = `FE6003D8-CEA5-414F-B48A-0338DC7C371B` | UUID différent → objet biométrique |
- Après C10 : C11-boot sans humain (arrêt **propre** de macOS avant, par Albert, menu Pomme > Éteindre si possible sous HV)
  pour retrouver le blob 0x6c de C10 dans les `> A 0x5b/0x6d` de l'init (HO).

# Verdicts après C11 (2026-11-08, analyste) — une ligne par hypothèse

C11 = `traces/20261108-025802_c11-doigt-tranchant` ; détail : `docs/messages.md` section C11, `analysis/out/c11_attempt_fields.txt`.
« Candidat `vérifié` » = prédiction écrite avant la capture et confirmée par une trace dédiée, sans exception ; la décision
revient au sceptique / à Albert (CLAUDE.md), pas à l'analyste.
- **HE** — tient : 0x09 `+0x00`=0x1f5 + identifiant ⇔ correspondance, 18/18 dans C11 (29/29 avec C6+C8), y compris en session
  ouverte sans notif -501 → alternative 1 (conséquence du déverrouillage keybag) réfutée sur 2 cas. **Candidat `vérifié`.**
- **HF** — « code par type d'échec » réfuté (mauvais doigt = 0x29, 0x2d, 0x2e) ; « score » soutenu (succès 1-4, refus ≥ 5,
  bout 0x1e, mauvais doigt 0x29-0x2e). Reste hypothèse (seuil 4/5 jamais testé de près).
- **HG** — forme forte réfutée : `00 00` suivi 4× de `1e 09` (correspondances). Reste vrai : tout abandon a `00 00` (10/10).
- **HH** — inchangée (structure seulement ; aucun test du contenu).
- **HI** — reformulée par HO : chaîne 0x21(N) = 0x09(N+1) 12/12 + 2/2 (C8), mise à jour à chaque correspondance y compris en
  session ouverte ; 0x54 d'init = dernier état connu (C9 = C10b = C11). Candidat `vérifié` pour la chaîne intra-session.
- **HJ** — soutenue : `+0x44` identique pour mauvais puis bon doigt du même verrouillage (C11 L1903/L1991) ; compteur de session ;
  `+0x28` de 0x07 = 0 dans les 6 refus de C11 → le `+0x28`=1 de C8 n'était pas lié au doigt.
- **HK** — tient : C11 994 lectures, 0 violation I1-I5 (35 restes de morceau précédent, comme C5-C9) ; contrôle sha 0 faux.
- **HL** — valeurs 33/33 dans C11 (ordre 30/33 : un triplet de verrouillage dans un autre ordre que le log noyau) ; prédiction
  « -501 absente en session ouverte » confirmée (L6871). Correspondance des valeurs : candidat `vérifié` ; l'ordre, non.
- **HM** — non testée dans C11 (split_dir=1).
- **HN** — « identifiant = GeneratedUID » **réfuté** (FF7F7F3C-… ≠ FE6003D8-…, notes.txt) ; « 0x1f5 = uid 501 » confirmé par
  `id -u`. Nature de l'identifiant : ouverte (gabarit / jeu de gabarits / objet SEP).
- **HO** — soutenue : `> A 0x6d` inchangé tant qu'il n'y a pas de succès (C9 = C10b = C11), changé après les succès de C8.
  Prédiction préenregistrée pour le prochain boot (C12) : `> A 0x6d` = exports C11 L6959 (0x9245 o, sha 83613e39) et L6983
  (0xf4 o, sha 5e58a78d). Si confirmée en octets complets → candidat `vérifié`.

# Confrontation kext ↔ traces (2026-11-08, sceptique)

Objet : les affirmations `source: kext` de `docs/messages.md` (« SBIO (0x08) — lecture du kext » et « Capteur (Mesa) → 0x65 »)
qui font une prédiction testable sur les traces **déjà capturées**. Aucun hardware, aucun désassemblage, lecture seule de
`traces/` (sep.log, marks.txt, notes.txt) et de `analysis/out/` (c3/c8/c11_lock_cycles, c11_attempt_fields, c8_ool_attempts,
c8_ool_index, c11_transfers). Comptages faits par recherche regex sur les `sep.log` (lignes `^<ts> [<>] EP=0x08 …`).

**Réserve de méthode (circularité).** Les motifs de trace (ordre d'init, `<03`→`>21`, fragments `DATA=k·0x10000`…) étaient
connus de l'analyste **avant** sa lecture du kext ; le kext n'est donc pas une prédiction aveugle pour ces points, c'est une
deuxième source indépendante qui explique un motif déjà vu. Seules les prédictions de la consigne (points 1, 3-7) et les
miennes ci-dessous ont été écrites avant les comptages. Je note honnêtement que j'avais parcouru `c11_lock_cycles.txt` et
C11 L1855-L2079 avant de rédiger les prédictions des points 2-6 ; les comptages globaux (toutes traces) sont postérieurs.

Le présent texte ne change aucun statut dans `docs/messages.md` : il **propose** ; la décision revient à Albert (CLAUDE.md).

## K1 — TAG 0x01 (SEP→AP) = état de verrouillage du keybag (DATA = uid, TYPE + PARAM·0x100 = lockState), pas un verdict biométrique
- Prédictions (avant comptage) : (a) `<01/08` aussi au déverrouillage par mot de passe ; (b) aucun `<01/08` après une
  correspondance en session déjà ouverte (C11 fp_app_good) ; (c) `<01/09` lié à chaque verrouillage.
- Comptages (C3 = `20261107-035930_c3-touchid`, C8, C11 ; tableaux `analysis/out/c{3,8,11}_lock_cycles.txt`) :
  - (c) **24/24** transitions LOCKED hors boot (uart) ont un `<01/09 p2` (0x209) à ±2 s : C3 10/10 (L1362, 2024, 2292, 2510,
    2760, 3176, 3918, 4362, 4608, 5173), C8 5/5 (L1526, 2070, 2675, 3280, 3932), C11 9/9 (L1498, 2401, 2956, 3370, 3668, 3936,
    4348, 5087, 5814). Les 11 `<01/09` restants sont tous un **2e `<01/09` identique 10,6-14,5 s après** un verrouillage resté
    verrouillé (C3 L1464, 3462, 4714 ; C8 L2209, 2840, 3493, 4089 ; C11 L1647, 2552, 4519, 5244) ; absents quand on
    déverrouille avant ce délai (C11 fp_tap, C3 idle_f1). **0 `<01/09` orphelin.**
  - (b) **2/2** correspondances en session ouverte sans aucune notif TAG 0x01 : C11 L6261 (fp_app_prompt, 0x09 = 0x1f5, score 2)
    et L6871 (fp_app_good, 0x1f5, score 1). À l'inverse, **toutes** les correspondances sur écran verrouillé ont ≥ 1 `<01/08`
    (C11 10/10, C8 3/3, C3 8/9 ; exception C3 L5418 : `<01/45` ×3 à la place, après la rafale d'échecs de fp_bad_2).
  - (a) **réfutée telle qu'énoncée** : les 8 déverrouillages par mot de passe ont `<01/28 p2` (0x228) — C3 pw_login L701/707,
    pw_unlock L1677/1690, pw_after_bad L5723/5730 ; C8 pw_login L853/864, pw_unlock_1 L3833/3842, pw_unlock_2 L4383/4392 ;
    C11 pw_login L851/860, pw_unlock_4 L5980 — et `<01/08` n'apparaît que **2/8** fois (C8 L855, C3 L5724, glissé entre deux
    0x228). Aucune correspondance doigt ne produit 0x228. **La phrase de messages.md (§ lecture du kext, « `<01/08` aux succès et
    au déverrouillage mot de passe ») est inexacte et doit être corrigée** : mot de passe → 0x228 (8/8), 0x208 occasionnel.
  - DATA = 0x1f5 dans 100 % des TAG 0x01 (un seul compte : la partie « DATA = uid » n'est pas testée au-delà de 501, cf. HB).
- Autres explications : (i) TAG 0x01 = « événement d'authentification » vu par SKS — réfutée par (b) et par les 0x209 sans
  aucune activité biométrique ; (ii) 0x208/0x228 = mode de déverrouillage (bio / code) — **compatible** avec la lecture
  keybag (un champ de bits d'état : 0x01 verrouillé ?, 0x20 code saisi ?, 0x200 premier déverrouillage depuis le boot ? —
  pure spéculation, `PARAM=0` avant le 1er login : 0x11/0x15/0x55, `PARAM=2` après). (iii) Le 2e 0x209 différé =
  verrouillage effectif des clés de classe après un délai de grâce — plausible, non testé.
- Verdict : **lecture kext confirmée** (pas un verdict biométrique ; suit les transitions de verrouillage) ; sous-prédiction (a)
  fausse dans sa forme, ce qui ne contredit pas le kext mais corrige la doc.
- Proposition : **`vérifié`** pour « `<01/09 p2` accompagne chaque verrouillage » (kext + 3 traces, 24/24, 0 orphelin).
  **Reste `hypothèse`** pour « TAG 0x01 n'est jamais émis par une correspondance en session ouverte » : le cas décisif tient sur
  2 tentatives d'**une seule** trace → expérience K-E1.
- **EXPÉRIENCE HUMAINE K-E1** (≤ 4 min, peut se greffer sur la prochaine session doigt) : session ouverte, 3 invites Touch ID
  bon doigt + 1 mauvais doigt ; puis lock → mot de passe ; lock → bon doigt ; lock → attendre 20 s → bon doigt.
  Si vraie : 0 TAG 0x01 pendant les 4 invites ; 0x209 à chaque lock (+ 2e 0x209 seulement dans le cas « attendre 20 s ») ;
  0x228 au mot de passe ; 0x208 au doigt. Si fausse : un `<01/xx` pendant une invite en session ouverte → TAG 0x01 dépend
  aussi du verdict biométrique.

## K2 — Mot mailbox fabriqué par GT : TAG ∈ {0xfc, 0xfd, 0xfe}, bits 16-47 = commande (TYPE, PARAM = 0), bits 48-63 = compteur
- Prédiction (avant comptage) : sur tout message EP 0x08 à TAG ≥ 0xfc : PARAM = 0, DATA & 0xffff = 0 ; DATA >> 16 = 0 sur
  chaque 0xfc ; compteur croissant 1, 2, 3… sur les fragments d'un même transfert ; aucun TAG 0xff.
- Comptages : **4006/4006** messages TAG 0xfc/0xfd/0xfe des 14 traces ont PARAM = 0 et DATA & 0xffff = 0 ; **0** TAG 0xff
  dans les 7317 lignes EP 0x08. Tous les 0xfc ont DATA = 0. Fragments C11 (55 lignes fd/fe) et C8 (44) :
  - envoi AP fragmenté (0x5b, 0x6d, 0x65) : `>fc`(0) `<fe`(0) `>fd`(1) `<fe`(1) `>fd`(2) `<fe`(2) `>fd`(3) puis `<fc`(0) (C11 L418-432) ;
  - réponse SEP fragmentée (0x5f, 0x6c) : `>fc`(0) requête, `<fc`(0) 1er morceau, `>fe`(**0**) `<fd`(1) `>fe`(1) `<fd`(2)
    (C11 L2363-2373, 10/10 transactions 0x6c de C8+C11, 4/4 0x5f).
- **Exception à la lecture littérale du kext** (« compteur incrémenté à chaque message envoyé dans la transaction, remis à zéro
  au début de chaque transaction ») : l'AP a déjà envoyé `>fc`(0) quand son premier `>fe` vaut encore 0 (10/10), et la réponse
  `<fc` du SEP vaut 0 après ses `<fe`(0..2). Le compteur est donc remis à zéro **à chaque transfert (chaque 0xfc, chaque
  sens)**, pas une fois par couple requête/réponse ; il vaut l'indice du morceau (fd k = morceau k ; fe k = accusé du morceau k).
  Soit la paraphrase du kext est imprécise (« transaction » = un transfert dans un sens), soit l'analyste a mal lu le point de
  remise à zéro. Pour un pilote, la règle observée suffit et ne dépend pas de l'interprétation.
- Verdict : **confirmé sans exception** pour l'encodage (TAG, TYPE = commande, PARAM = 0, DATA = compteur << 16) ;
  **règle du compteur corrigée** (par transfert et par sens), 0 exception à la règle corrigée.
- Proposition : **`vérifié`** pour l'encodage et la règle corrigée — deux sources indépendantes (kext, 14 traces / 4006 messages,
  fragments dans les deux sens) et comportement reproductible d'un boot à l'autre. Réserve : seule une écriture vers le SEP
  (hors de portée, `pending/`) prouverait que le SEP **exige** ce format ; « vérifié » porte ici sur ce que macOS émet.

## K3 — 0x09 : `+0x14` u32 ≠ 0 ⇒ le kext relance (`retryMatchAfterHomeButtonPress` : 0x65/0x06/0x07/0x75/0x09 sans 0x23)
- Prédiction : si un `+0x14` ≠ 0 existe, on voit une séquence de capture sans `> 0x23` en tête, ou un 0x3e / 0x75.
- Comptages : `> 0xfc 0x23` = `> 0xfc 0x65` dans **chaque** trace (C1 1/1, C3 22/22, C6 6/6, C8 9/9, C11 24/24 = 62/62),
  toutes les séquences de `c*_lock_cycles` commencent par `23 06 65` ; **0** message TYPE 0x3e, 0x75, 0x74, 0x0a.
  50 transactions 0x09 (C1 1, C3 20, C6 5, C8 6, C11 18) : **aucune relance**.
- Conséquence si le kext est bien lu : `+0x14` = 0 dans les 50 réponses. Je n'ai pas lu la valeur (fichiers binaires) ;
  `c8_ool_attempts.txt` dit seulement que `+0x14..+0x1b` est **constant** sur les 6 réponses C8 (valeur non imprimée).
- Verdict : **non testable** dans le sens « ≠ 0 ⇒ relance » (jamais déclenché). Test faisable **sans hardware** (analyste) :
  imprimer `+0x14` u32 des 29 réponses 0x09 OOL (C6 5, C8 6, C11 18). Attendu si le kext est bien lu : 0 partout. Une seule
  valeur ≠ 0 sans relance ⇒ lecture du kext fausse sur ce champ.
- Provoquer une relance (« home button » = clic sur la touche Touch ID pendant la capture) : **déconseillé** sous HV (risque de
  veille / extinction, gel). Pas d'EXPÉRIENCE HUMAINE proposée tant que Linux n'en a pas besoin.

## K4 — Toute charge `> 0x65` fait 0x7200 o (12 tranches `sensor96112_slice16_t` de 0x980)
- Prédiction : 62/62 transferts 0x65 en exactement 2 morceaux (tampon 0x4000 : 0x3fe4 + 0x321c) ; total d'en-tête = 0x7200.
- Comptages : **62/62** transferts `> 0x65` des 5 traces ont exactement un `>fd` (compteur 1) et jamais de compteur 2
  (#lignes fc|fd 0x65 = 3 × #transferts dans chaque trace) → total ∈ ]0x3fe4, 0x7fc8], compatible. Octets exacts : **15/62**
  (C6 6 + C8 9, `analysis/slice_crc.py` : 180/180 tranches, CRC-16/ARC). C3 et C1 : pas d'OOL → total illisible.
  C11 (24) : OOL complète (`full=1`, len 0x4000) mais 0x65 absent de `c11_transfers.txt`.
- Verdict : **compatible sans exception, confirmé octet pour octet sur 15/62**. Test sans hardware : `ool_transfers.py --types
  0x65` + `slice_crc.py` sur C11 → attendu 24 × 0x7200 et 288/288 tranches CRC exactes. Après ce test, avec C6 + C8 + C11
  (3 traces, 39 images, trois sessions doigt différentes) : proposition **`vérifié`** pour « taille 0x7200, 12 tranches à
  CRC-16/ARC ». Le contenu chiffré reste `hypothèse` (HH).

## K5 — Notification `< TAG=0x03` ⇒ l'AP envoie `> 0xfc 0x21` (`checkBgOpsResult`)
- Prédiction : autant de `>21` que de `<03`, chacun juste après son `<03` ; jamais de `>21` sans `<03` préalable.
- Comptages : `<03` = `>21` dans chaque trace (C1 1/1, C3 20/20, C6 5/5, C8 6/6, C11 18/18 = **50/50**), et `<03` = nombre
  de 0x09 (50/50 : une notif par comparaison, succès comme échec). **49/50** : le `>21` est le message EP 0x08 suivant de l'AP
  (≤ 15 ms). **Exception** : C3 `<03` L5362 (…102.717) → `>21` L5381 (…103.086, +370 ms), après que l'AP a déjà lancé la
  tentative suivante (L5363 `>23`, L5373 `>09`, L5379 `>22`). Cohérent avec le kext (drapeau `_bgOpsResultReady` + réveil d'un
  fil : le `>21` attend que la tentative en cours libère le verrou), pas avec une réponse synchrone.
- Verdict : **confirmé** (1:1 en nombre, 0 `>21` orphelin) ; « immédiatement » faux une fois sur 50, explication kext cohérente.
- Proposition : **`vérifié`** comme **comportement de macOS** (kext + 5 traces, 50/50). Non testé : que le SEP exige le 0x21
  (ou bloque sinon) — nécessite une omission volontaire = écriture → hors agent.

## K6 — Ordre d'init identique d'un boot à l'autre (C5..C12)
- Prédiction : même suite de TYPE `>fc` à l'init dans tous les boots complets ; ordre des fonctions du kext
  (prepareSession 17 → performKeyExchange 15/16 → initializeSequenceCounter 42/18 → loadPatch 5f…01 → applySensorParams
  5d/5c/6a/6f → getSensorModuleSerialNumberRaw 31/32 → setCalibrationData 61/5b/63).
- Comptages (C5, C6, C7, C8, C9, C10b, C11, C12 = 8 boots complets ; C10 `011515` exclu : 5 lignes EP 0x08) : les **57
  premières commandes sont identiques 8/8** :
  `73 | 17 15 16 42 18 5f 5d 5c 6a 31 32 01 1f 31 32 5b 63 | 19 | 17 15 16 42 18 5f 5d 5c 6a 6f 31 32 01 1f 63 63 |
  7c 6b 79 6d 39 6b 79 6b 79 6d 2b 6b 79 54 2b 33 36 6e 7a 71 28 7c`, puis une queue de 6 commandes de **même multiensemble**
  {2b ×3, 7c, 63 ×2} dans un **ordre variable** (8 ordres différents, ex. C5 `7c 63 2b 2b 2b 63`, C8 `63 7c 63 2b 2b 2b`,
  C11 `2b 7c 2b 63 2b 63`), puis `7d 0b` 8/8. La partie variable est celle des commandes user-client (plusieurs démons
  concurrents) — attendu ; la partie pilotée par le kext est figée.
- **Exceptions à la lecture des séquences du kext** (à relire par l'analyste, rien de bloquant) :
  1. `loadPatch` = « 5f → capteur Patch → GetStatus → 01 » : dans **16/16** passes, 5f et 01 sont séparés par
     `5d 5c 6a [6f] 31 32`. Ou 0x01 n'appartient pas à `loadPatch`, ou `loadPatch` appelle applySensorParams et le numéro de série
     entre le patch et 0x01.
  2. `applySensorParams` (5d 5c 6a 6f) : 0x6f **absent de la 1re passe 8/8, présent dans la 2e 8/8** → branche conditionnelle
     non décrite.
  3. `setCalibrationData` (61, 5b, 63) : **0x61 jamais envoyé** (0/7317) ; 5b uniquement en 1re passe.
  4. 0x19 (`HandleReset`) sépare 8/8 deux passes complètes : la 2e passe refait clé, compteur, patch (2e 0x5f, réponse
     différente : 0x568e puis 0x70ce o en C11) → un reset capteur fait partie de l'init normale.
  5. Jamais vus non plus : 0x48 (`sendDeviceSerialNumberToSbio`), 0x1b, 0x43/0x44, 0x04, 0x67.
- Verdict : **confirmé sans exception** pour « ordre identique » (préfixe de 57, 8/8) ; la correspondance fine
  fonction-kext → sous-séquence a 3 écarts (1-3).
- Proposition : **`vérifié`** pour la suite d'init observée (8 boots, reproductible, noms kext en appui). Les attributions
  `loadPatch`/0x01 et la condition de 0x6f restent `hypothèse` (source: kext) tant que les écarts 1-2 ne sont pas expliqués.

## K7 — 0x27 / 0x25 (`commandStartMatch`) présents quelque part ?
- Prédiction (consigne) : à chercher. La mienne : absents (aucun motif inconnu n'a été signalé dans les séquences).
- Comptage : **0** message EP 0x08 de TYPE 0x27 ou 0x25 (toutes TAG) dans les 15 `sep.log` (7317 lignes EP 0x08), y compris
  les 50 comparaisons (écran verrouillé, session ouverte, mauvais doigt, bout du doigt). Pas de 0x03 (`commandStartEnroll`).
- Verdict : **confirmé : absents**. Conséquence : sur 13.5, le déverrouillage et les invites passent par
  `asyncCaptureHandler`/`handleMatch` (23 06 65 07 [1e] 09) sans `commandStartMatch`. Usage de 0x27/0x25 inconnu (autre mode :
  Apple Pay ? accessoire ? ancienne voie ?) — ne pas l'implémenter sans nouvelle observation.
- Statut proposé : observation `vérifiée` (absence sur 5 traces doigt) ; le rôle de 0x27/0x25 : ouvert.

## EXPÉRIENCE ADT-1 — dump ADT en lecture seule pour localiser le capteur (agent tracer à écrire ; non exécutée)
- But : lire dans l'ADT du j314c le nœud `compatible = biosensor,mesa` et son parent `spi-1,spimc` : nom (`spiN`), `reg`,
  `interrupts`, `function-mesa_pwr`, `function-mesa_pwr1v8`, `function-mesa_reset`, `mesa-spi-freq`, délais d'alim, et
  le nœud gpio cible des phandles. Détail dans `docs/sensor_hw.md`.
- Moyen : un script `tools/dump_adt.sh` (à écrire par **tracer**) qui chainloade m1n1 frais comme `boot_and_trace.sh` et
  écrit l'ADT (`adt.txt` via la lecture proxy de l'arbre, sans HV, sans écriture MMIO, sans SEP) dans un dossier traces/.
  Rien d'autre sur le Mac. Pas d'écriture vers le SEP ; le hardware passe uniquement par tools/*.sh.
- Résultat attendu : tableau contrôleur/IRQ/GPIO fiable. Un seul dump suffit (pas de doigt, pas d'humain).
- Statut : proposée, non lancée. Sans ça, `docs/sensor_hw.md` reste en `hypothèse`.

## Ce qui reste à faire (du moins cher au plus cher)
1. **Analyste, sans hardware** : (a) `+0x14` u32 des 29 réponses 0x09 OOL (K3) ; (b) totaux + CRC des 24 `> 0x65` de C11 (K4) ;
   (c) corriger dans `docs/messages.md` la phrase sur `<01/08` au mot de passe (K1) et la règle du compteur (K2).
2. **Analyste, kext** : expliquer les écarts K6-1 (place de 0x01), K6-2 (condition de 0x6f), K6-3 (0x61 jamais envoyé) et
   relire le point exact de remise à zéro du compteur dans GT (K2).
3. **EXPÉRIENCE HUMAINE K-E1** (≤ 4 min) : invites Touch ID en session ouverte + trois types de déverrouillage (K1).

## SKS-1 — Le SEP refuse-t-il 0x09 tant que le trousseau n'est pas validé ? (2026-11-08, Claude, source: kext = noms de symboles seulement)
> **CLOSE le 2026-12-21 (sceptique) : OUI, le SEP refuse lui-même.** `0x09` envoyé par Linux avec le lockState 501 à 0x0015 (run match #8)
> puis à 0x0011 (mk24 ×2) → TAG 0xff code 1 ; après la chaîne keybag (0x0228) → verdict (mk27 à mk29). « macOS s'abstient » n'est donc
> pas l'explication suffisante. Non établi : que le bit 0x0200 soit la cause, plutôt que le témoin, de l'ouverture.

Aucun désassemblage fait : lecture de `analysis/out/sks_symbols.txt` (396 noms) recoupée avec messages.md §SKS et kext_sepmanager.md §6.
- VU (traces) : chemin doigt = **aucune requête AP→0x12** avant le succès ; le SEP émet seul `< 0x12 TAG=0x00 DATA=-501` pendant le 0x09 puis macOS publie UNLOCKED. Chemin mot de passe = `> 0x12 TAG 0x41` puis `0x18`. lockState (0x0015 au boot, 0x0228 après code) est une notification **SEP→AP** (`<01`).
- Noms (source: kext) : `AppleKeyStore::sep_deliver_msg`, `change_lock_state`, `unlock_the_device`, `verify_password`, `device_state_transition`, `get_device_state`, `notify_change_device_state`, `ep_check_policy`, `IOSEPBiometricService::finalizeSKSStateHandling`. Côté AP, le keystore ne fait que relayer/mettre en cache l'état annoncé par le SEP ; aucun nom ne suggère un « jeton bio » envoyé par l'AP pour autoriser un match.
- HYPOTHÈSE (non vérifiée) : l'état « blocage bio » (0x0015) vient du SEP, donc le SEP l'applique très probablement lui-même ; macOS s'abstient en plus d'offrir Touch ID. Le déverrouillage du trousseau après match est fait par le SEP seul (pas de message AP) → pour Linux, `0x09` suffirait une fois le mot de passe validé via 0x12, mais le mot de passe doit passer par SKS.
- NON TRANCHÉ : « refuse » vs « macOS s'abstient ». Seule expérience qui tranche : envoyer 0x09 (écriture SBIO) à l'état 0x0015 → script dans `pending/`, à lancer par Albert. Expérience passive possible (K-E1 bis) : doigt posé sur l'écran de login juste après boot, vérifier que macOS n'envoie pas 0x09 (confirme l'abstention de macOS, pas le refus du SEP).
- Filtre [cyber] : pas déclenché cette fois (pas de désassemblage). Étude plus profonde du protocole 0x12 (format des TAG 0x18/0x41/0x2f) non faite.

---

# Revue sceptique du 2026-11-09 (agent sceptique)

Sources relues : journal 2026-11-09 (SEP-PEEK, GETRAND, SEP-BOOT), traces/20261109-221029_sep_boot/boot.log, pending/sep_boot.sh,
traces/20261107-033436_c1-boot/sep.log (macOS, référence), verification_status.md, driver_plan.md. Aucun hardware lancé, aucune écriture SEP.
Légende des expériences : [LS] lecture seule faisable par l'agent ; [PEND] écriture, script dans `pending/`, décision d'Albert ;
[LINUX] test sur le 2e Linux (10.0.200.4, tools/linux_ssh.sh, ne touche pas au SEP) ; [HUMAIN] demande Albert.

## (a) « SEPOS n'annonce que 7/12 endpoints car il attend des réponses xART/pnon de l'AP »

**Vu (fait)** : après BOOT OK, 30 s d'écoute, 7 annonces 0xFD (cntl, hdcp, xars, xarm, hibe, pnon, stac) ; manquent sbio 0x08, scrd 0x0a,
sse 0x0c, sks 0x12, skdl 0x17 ; restent non lus : 3 messages EP 0x00 et 1 sur EP 0x13, **contenu jamais affiché** (le script ne les imprime pas).
**Interprété** : « le SEP attend xART/pnon ». C'est une hypothèse de cause, pas un fait.

Ce que la trace macOS C1 (sep.log L15-38, L99-107) apporte, fait nouveau pour cette revue :
- Les MÊMES 7 annonces arrivent dans C1 en 7 ms, juste après BOOT_IMG4, **avant tout message AP** vers ces EP. Donc le 7/12 est le comportement
  normal de la première phase, ce n'est pas une anomalie du boot par m1n1. Le boot sous m1n1 a donc probablement réussi aussi loin que macOS à ce stade.
- Dans C1, les 5 autres arrivent 3,4 s (L106-107, sbio) à 3,8 s (L160, sks) plus tard, après : SECMODE (`>00/0x14`, réponse 3), les cinq
  configurations CNTL (hdcp, stac, xarm), le travail sur hdcp (`>0e/0x28` x14) et stac (`>18 0x0f/0x0b`), puis un échange xART 0x13 (`>13 TAG2` 0x100,
  `<13 0x13`, ... ) et enfin `<13 TYPE 0x1d PARAM 0x6f DATA="sbi..."` JUSTE avant l'annonce de sbio. Corrélation d'ordre, pas preuve de causalité.
- Le fait que l'annonce de sbio suive immédiatement un xART TYPE 0x1d portant le nom de l'EP renforce une dépendance de sbio envers xART,
  mais le facteur déclencheur peut aussi être CNTL ou stac ou hdcp (tous précèdent).

**Explications concurrentes** (toutes compatibles avec les données) :
1. **Délai** : 30 s est largement plus long que les 3,4 s de C1 ; très peu probable que ce soit le seul facteur, SAUF si SEPOS attend un timeout
   plus long (ex. 60 s+) avant d'abandonner xART. Non réfuté, improbable. (dans C1 le SEP n'attendait pas : il a envoyé des demandes dès +3 s).
2. **Annonces conditionnées à CNTL** : l'AP n'a rien envoyé sur EP 0x00 (SECMODE 0x14, configurations 0x04/0x02/0x05/0x03 d'adresses de buffers OOL).
   Sans eux, SEPOS peut ne pas armer ses autres services. Compatible, aussi plausible que xART. Distinguer xART vs CNTL est possible dans C1 : voir [LS]1.
3. **Message(s) en attente sans réponse** : les 3 messages EP 0x00 sont probablement 0x0d (OS actif), 0x29, 0x10 (C1 L34-35, L76) ; celui d'EP 0x13
   ressemble à `<13 TAG2 TYPE 0x0e` (L30). SEPOS peut attendre la réponse à l'un d'eux. En C1 `<00/0x10` (wrapping) arrive APRÈS 14 échanges hdcp : il
   dépend donc d'une action AP, ce qui est un indice que les 3 EP 0x00 ne sont pas tous « initiaux ». On ne sait pas lesquels sont dans la file.
4. **État SEP après un boot précédent** : Mac n'était pas à froid (peek 21:05 : compteurs ≠ 0, ~21:10/22:00 deux reboots m1n1 puis proxy). SEPOS
   a peut-être déjà tourné (iBoot l'a lancé) ; BOOT_IMG4 sur un SEP déjà amorcé peut donner un état dégradé (« BOOT OK » + services partiels).
   Non distinguable avec une seule trace.
5. **Artefact du script** : `_try_recv_msgs()` public est utilisé en sondage ; il peut avoir consommé les messages d'EP 0x00/0x13 dans `sep.msgs`
   (conservés) mais le script n'a imprimé que les compteurs. Rien ne dit que les annonces n'ont pas besoin d'un dépilage régulier des FD TYPE 1
   (tailles OOL) — mais les 7 reçus ont bien été traités.
6. **Taille de shmem** : SET_SHMEM de m1n1 vs 0x580000/0x1c000 de macOS (uart, 1 boot). Un shmem différent pourrait suffire à bloquer des services.

**Nombre de traces** : 1 trace SEP-BOOT (1 seule tentative réussie ; la 1re a planté avant tout envoi). Insuffisant : « hypothèse » forte, non vérifiée.
La partie « macOS aussi voit 7 d'abord » est, elle, soutenue par ≥ 8 boots (C1..C12) : lecture seule.

**Expériences**
- [LS]1 Dans les 8+ boots macOS, calculer pour chaque annonce des 5 EP manquants : quel est le dernier message AP→SEP précédent, et ce qui change entre
  C1 et un boot où l'ordre d'annonce diffère (C7, C9, 3 ordres connus). Prédiction : si « xART conditionne », les 5 suivent toujours un `<13 TYPE 0x1d` ;
  si « CNTL/hdcp/stac », il y a des cas où elles précèdent xART. Coût 0, fait passer ou tue 2 des 6 explications.
- [LS]2 Lister, par boot macOS, les messages SEP→AP émis AVANT le premier message AP (EP 0x00/0x13) : c'est ce que la file de 3+1 contient. Si les 4
  sont `0x0d, 0x29, 0x0e, +1`, alors l'hypothèse « un message sans réponse » est testable sur sa liste précise.
- [PEND] Même script `sep_boot.sh` modifié pour : (i) imprimer et journaliser les 4 messages en attente (pas d'écriture : amélioration de la LECTURE),
  (ii) écoute 120 s au lieu de 30 s. C'est une relance du boot SEP (écriture BOOT_IMG4, déjà faite une fois) : **vu l'incident iCloud, pas sans
  décision d'Albert** ; ce n'est pas indispensable avant [LS]1/[LS]2. Résultat attendu si vrai (« attend l'AP ») : même 7/12 à 120 s, mêmes 4 messages.
  Si c'est un délai : 12/12 vers 60-120 s (très improbable).
- [PEND, plus tard] répondre à un seul message (CNTL SECMODE 0x14 → DATA 3), en le séparant de xART : c'est ce qui distingue CNTL de xART. CNTL ne touche ni
  disque ni trousseau ; xART/pnon oui : donc **commencer par CNTL**, jamais xART d'abord. Écriture vers EP 0x00 = ligne rouge ? (0x00 n'est pas dans
  la liste interdite, mais reste écriture vers le SEP : script pending/ de toute façon).
- [LINUX] aucun test utile pour (a) : le Linux ne démarre pas le SEP lui-même ; il peut seulement tester que l'ADT/DT de ce Linux contient le nœud `sep` (lecture).

## (b) « La reconnexion au compte Apple vient du boot SEP par m1n1 »

**Vu** : Albert a dû se reconnecter à iCloud au démarrage suivant (22:20). Rien d'autre. Touch ID non testé.
**Interprété** : effet de bord du SEP lancé par m1n1. **Une seule observation, aucune expérience** : à garder au rang de « possible », pas de « probable ».

Autres causes (aucune écartée) :
1. **Mode de boot différent** : les ~20 boots précédents étaient des *invités sous hyperviseur* (macOS 13.5 via run_guest) ; ce retour est peut-être le
   1er boot natif depuis longtemps. Si l'ancien chemin gardait une session/jeton et pas le natif (ou l'inverse), c'est le facteur de mode, pas le SEP.
2. **Les reboots brutaux du jour** (21:10 reboot tout seul, 22:00 reboot sur crash m1n1 : arrêts non propres) : ils précèdent le retour sous macOS.
3. **Expiration côté serveur Apple** (jeton, mot de passe changé ailleurs, vérification de sécurité) : indépendante de la machine.
4. **Horloge** : la date/heure du Mac décalée après les reboots ; les jetons iCloud sont sensibles à l'heure (le RTC peut être perdu, l'horloge m1n1 a
   `host_time_time` pour les traces mais l'heure système macOS vient d'ailleurs).
5. **Mise à jour/état du trousseau** : le SEP « perd un état » : plausible, c'est l'hypothèse actuelle. Mécanisme concret non établi : le SEP du Mac
   a redémarré complètement avec le Mac, donc un état volatil du SEPOS lancé par m1n1 n'a pas pu survivre à ce reboot ; seul un état PERSISTANT
   (xART, stockage) aurait pu être changé, et le script n'a répondu à aucun xART. Cela rend l'hypothèse SEP **moins** plausible qu'annoncé, à moins que le reboot
   n'ait pas réinitialisé le SEP (inconnu : le peek du 21:05 montre un SEP déjà actif ; réinitialisation au reboot non établie).
6. **Coïncidence** (reconnexions iCloud sans cause sont courantes).

**Expériences, du moins risqué au plus risqué**
- [HUMAIN, sans risque] Albert regarde dans macOS (Console ou `log show` avec les processus accountsd / akd / cloudd à l'heure du boot) la raison écrite
  de la demande de connexion. Prédiction si SEP : message sur keychain/jeton invalide ; si serveur : « session expirée » ; si horloge : erreur de certificat/date.
  C'est l'expérience la plus informative et ne demande rien d'autre que de lire.
- [HUMAIN, sans risque] Vérifier l'heure système et le fuseau juste après le boot (RTC).
- [HUMAIN] Témoin : redémarrer sous macOS natif DEUX fois de suite sans passer par m1n1/SEP-BOOT : si la reconnexion apparaît encore, ce n'est pas le SEP.
  Si c'est reproduit sous hyperviseur sans SEP-BOOT = pas le SEP non plus.
- [PEND, déconseillé] Refaire exactement SEP-BOOT puis macOS. Seul test direct, mais ne se refait pas tant que (b) n'est pas éclairci : possible perte de
  jetons/trousseau. Albert dit avoir un backup (journal) ; CLAUDE.md : « tant qu'il n'existe pas, aucune action risquée ». À confirmer par Albert si le backup est fait.
- [LS] relire les traces macOS des boots récents : y a-t-il eu une reconnexion iCloud signalée lors d'autres boots hyperviseur ? Pas d'indice dans les journaux : on
  ne peut pas le savoir sans Albert (pas de journal macOS dans le repo).
- [LINUX] sans objet.
**Règle** : ne pas citer « le boot SEP casse iCloud » dans driver_plan.md ni en justification d'une pause générale avant les 2 tests témoins ; la pause xART/pnon reste
justifiée par prudence (disque/trousseau), pas par cette causalité.

## (c) SKS-1 : « le blocage biométrique 0x0015 est probablement appliqué par le SEP »

> **CLOSE le 2026-12-21 (sceptique)** : lecture 2 confirmée (le SEP répond une erreur au `0x09`, code 1). Lecture 3 (match réussi mais
> sans effet) réfutée : aucun verdict n'est rendu. Preuves : voir la clôture de SKS-1 plus haut.

**Vu** : 0x0015 est un état annoncé SEP→AP (`<01`) au boot ; chemin doigt = aucune requête AP→0x12 avant le succès ; le SEP émet seul `<12 -501` pendant 0x09.
**Interprété** : « le SEP applique le blocage ». Ce que les données montrent vraiment : le SEP *connaît et annonce* l'état. Annoncer ≠ imposer.

Hypothèses concurrentes :
1. **AP/userspace** : biometrickitd / LocalAuthentication / AppleKeyStore côté AP s'abstient (le noyau a l'état en cache, c'est le seul qui sait s'il faut offrir
   Touch ID ; aucun 0x09 n'est envoyé). Cohérent avec « 0 requête 0x09 à l'état 0x0015 » (c'est justement l'abstention de macOS).
2. **SEP, au niveau du match** : il répond -1 ou une erreur à 0x09 à l'état 0x0015.
3. **SEP, au niveau du trousseau (le plus probable à mon avis)** : 0x09 renvoie une correspondance, mais le SEP *ne peut pas* déverrouiller les clés de classe sans le
   secret du mot de passe (le match ne remplace pas l'entropie du code après un boot) : un match peut réussir sans effet. Ce cas donne, à l'état 0x0015, « 0x09 OK +
   pas de notif -501 ». Il ne se distingue de 2 qu'avec la réponse de 0x09 ET l'absence de `<12 -501`.
4. **Les deux** (défense en profondeur).

**Nombre de traces** : aucun cas où 0x09 est envoyé à 0x0015 (ni refusé ni accepté). Le support est donc 0 ; seule l'absence est observée (n = quelques boots).
Il y a un risque de confondre « jamais vu » et « interdit » : l'hypothèse n'a aucune observation positive. Statut : `hypothèse` faible. Ne pas la répéter dans driver_plan.md sans cette réserve.

**Expériences**
- [LS] Chercher dans toutes les traces un 0x09 (requête `>08 TYPE 0x09`) émis AVANT le premier `<01/..28` (mot de passe) d'un boot, et un `<01/08` avant tout mot de passe
  (C3 « 8/9 en écran verrouillé ») : s'il existe un cas où macOS demande un match à l'état 0x0015, le comportement du SEP y est directement lisible. Prédiction « AP s'abstient » : 0 cas.
- [LS] Même question pour l'état 0x0045/0x0055 (blocage après échecs) : 0x45 vu 1 fois (C3). Voir si 0x09 a alors été envoyé.
- [HUMAIN, sans écriture] K-E1 bis : doigt posé sur l'écran de login juste après boot, trace sbio : confirme l'abstention de macOS (pas le refus du SEP).
- [PEND] Envoi d'un seul 0x09 à l'état 0x0015 (après tout le préambule 57 commandes + images 0x65 déjà vues) : seule expérience qui distingue 1/2/3.
  Risque : mauvais échantillon 3 fois = verrouillage biométrique à 5 échecs (déjà vu 0x45) → le mot de passe restera accepté. Mais cela demande un hôte qui
  rejoue l'init : étape 6/7 du plan, pas avant.
- [LINUX] aucune : le Linux ne tient pas de sbio.

## C20 — EXPÉRIENCE HUMAINE : doigt posé avec écoute du bus SPI du capteur (2026-11-10, Claude)
- But : voir sur le bus SPI ce qui se passe quand un doigt est posé (interruption, lecture de l'image) et vérifier
  l'hypothèse « l'AP relaie tel quel » : l'image lue sur SPI doit être identique (octet pour octet) à la charge du
  message SEP `> 0x65` (0x7200 o) qui suit.
- Moyen : `TRACE_SCRIPT=hv/trace_sep_spi_dma.py SEP_OOL_EPS=0x08 ./tools/boot_and_trace.sh c20-doigt-spi`, puis
  `./tools/guide_doigt.sh` (mot de passe, 3 bons doigts, 2 mauvais). Écoute seule, rien n'est envoyé.
- Attendu si relais pur : pour chaque essai, une ou plusieurs réceptions SPI dont le sha1 = celui du buffer OOL du 0x65.
  Sinon (contenu différent) : l'AP transforme l'image, hypothèse à revoir.
- Risque : le mode SYNC sur SIO + SEP ralentit macOS ; Touch ID peut échouer ou être lent (à noter, pas grave).

## EXPÉRIENCE HUMAINE — DOIGT-LINUX (2026-11-10) : doigt posé, capteur allumé par Linux seul, sans la puce de sécurité
- Cadre : Linux de test (10.0.200.4), module `driver/linux/mesa_statloop.c` (trames en clair 0x78 et 0x10 seulement). Pas de m1n1, rien vers le SEP.
- Référence sans doigt (faite juste avant, 31 lectures sur 30 s) : 1re lecture `80 20 00 10 000000 09 60 00 00 18 00 00 00 00`,
  puis 30 lectures identiques `… 09 60 00 00 00 00 00 00 00`. État stable au repos ; l'octet 0x18 ne paraît qu'à la 1re lecture.
- Protocole : boucle de 45 s (1 lecture/s). Albert pose le doigt vers 5-10 s, le garde ~15 s, le retire. Il dit ce qu'il a fait.
- PRÉDICTION (écrite avant) : aucun changement de l'état (mêmes 2 formes que la référence), car le logiciel interne du capteur
  n'est chargé que par l'échange chiffré avec le SEP. Si un octet change pendant le doigt : le capteur détecte le doigt
  tout seul, et cet octet devient candidat « doigt présent » (à refaire une 2e fois avant de le dire vérifié).

## EXPÉRIENCE HUMAINE — DOIGT-LINUX-IRQ (2026-11-10) : la broche d'interruption du capteur bouge-t-elle avec le doigt, sans le SEP ?
- Cadre : Linux de test, `driver/linux/mesa_irqwatch.c` (broche gpio0 195 LUE seulement, toutes les 20 ms ; trames 0x78 et 0x10). Rien vers le SEP.
- Étapes : (a) référence sans doigt, 15 s ; (b) 30 s avec lecture d'état chaque seconde, doigt posé ~15 s au milieu ;
  (c) si (b) ne montre rien : 30 s sans aucune lecture d'état (`etat_ms=0`), doigt posé, au cas où lire l'état efface le signal.
- PRÉDICTION (écrite avant) : la broche ne change pas quand le doigt se pose (le capteur n'a pas reçu la configuration chiffrée
  que le SEP lui envoie sous macOS). Elle peut en revanche bouger à l'allumage, au réveil ou autour des lectures d'état (lu à 1 sous m1n1).
  Si elle change au moment du doigt (et pas dans la référence) : le capteur détecte le doigt seul → à refaire pour le dire vérifié.
- Limite : scrutation à 20 ms, une impulsion plus courte est invisible.

## EXPÉRIENCE — E-ENROLL-START (J6) : le SEP accepte-t-il d'entrer en mode enrôlement SANS keybag ? (2026-11-22, agent driver ; source: kext + trace)
- **CLOSE le 2026-12-21 (sceptique)** : le `0x03` à charge nulle est refusé, code 1 (J26). Avec keybag à passcode + `0x8c`, le code 1
  persiste (J38) ; il disparaît avec l'init catacombe `0x2d` (J39) ; le `0x03` est accepté une fois les SAVE acquittés (J40, J41,
  J42a ×2 : n=4, relevé indirect). La question d'origine, « sans keybag ? », n'a jamais été rejouée AVEC `0x2d` : l'exigence du keybag
  et du credential pour le `0x03` reste donc `hypothèse`. Sans intérêt pratique, ne pas la jouer.
- Statut : CODÉE (2026-11-22, variante « avec doigt » décidée par Albert) : `pending/j6a_enroll_start.sh`, noyau
  `allow_sbio_bio=1`, `sbiod --upto enroll-start`. JAMAIS LANCÉE ; 1er run = « go » d'Albert. Charge du 0x03 retenue :
  **68 octets à zéro** (pas `u32[0]=1` : le sens du bit 0 est inconnu). Protocole complet : `docs/j6_enroll_match_protocol.md`.
- Problème : J6 (enrôlement puis match) est bloqué par D2 (ni keybag ni gabarit nativement ; EP 0x12 SKS jamais ouvert),
  par le contenu inconnu de `enroll_indata_v2_t` (0x03, 68 o) et du 0x06 (0xa7 o, nonce par verrouillage). On ne peut donc
  pas émettre un enroll/match fidèle. Avant d'investir dans le reverse de biometrickitd, on veut savoir si l'EP 0x12 est
  INDISPENSABLE pour seulement ENTRER en mode enrôlement.
- Expérience la MOINS CHÈRE qui tranche (SANS doigt, une seule écriture) : après J5c pass2 (capteur au repos final, non
  éteint), catacomb absent/vide, émettre **UN SEUL `0x03`** avec un `enroll_indata_v2_t` minimal (68 o : u32[0]=1 = flag de
  mode, hypothèse ; reste à 0) et **lire la réponse exacte du SEP** ; fail-closed immédiat. Aucune pose de doigt, aucun
  gabarit créé.
- PRÉDICTION (à écrire AVANT le run, à affiner avec le sceptique) : si le SEP exige le keybag, il refuse `0x03` avec un code
  `0xe00000..` (asserts `enrollInit`/`isMesaDeviceAvailable` du kext, `docs/sbio_enroll.md` §4) ou reste muet ; s'il accepte,
  il acquitte (B vide ou petit) et `_commandMode` passe en enrôlement côté SEP (observable par la tolérance d'un 0x23 ensuite).
- CE QUE ÇA TRANCHE : (a) le SEP accepte-t-il le mode enrôlement sans keybag ? (b) quel refus exact sinon ? → dit si l'EP
  0x12 est le vrai mur, et si une session humaine d'enrôlement a un sens.
- CONSIGNES POUR LA SESSION (le jour où E-enroll-start passe, enrôlement réel = SESSION HUMAINE, à préparer alors) :
  1. Ne rien poser tant que le script n'affiche pas « POSEZ LE DOIGT ».
  2. À « POSEZ LE DOIGT » : poser le doigt à plat, bien couvrir le capteur, tenir ~1 s.
  3. À « RETIREZ » : lever le doigt franchement.
  4. Répéter (poser / retirer) tant que le script l'affiche (le SEP décide du nombre, ~10-15 poses ; barre de progression
     via `enrollment_info_t +0x04`), en décalant légèrement le doigt à chaque pose (bords inclus).
  5. Le script s'arrête à « ENRÔLEMENT TERMINÉ » (`enrollment_info_t +0xbfe ≠ 0`) et sauvegarde l'export catacomb (0x6c)
     dans un fichier ; ce fichier devra être re-servi en 0x6d au boot suivant pour qu'un match soit possible.
  6. Si le script dit « REFUS … » : lever le doigt, ne pas insister, noter le code. Power-cycle = Albert.
- **EXPÉRIENCE HUMAINE — J6a (`pending/j6a_enroll_start.sh`), consignes courtes :**
  1. Reboot normal, puis lancer le script en root. Doigt prêt, **ne rien poser** pendant la 2e passe (~1 min).
  2. Après la ligne « ÉCOUTE 90 s », suivre les lignes `>>>>> … <<<<<` : POSEZ à 5 s, RETIREZ à 15 s, REPOSEZ à 25 s,
     puis alternance toutes les 10 s ; doigt à plat, bien couvrir le capteur, tenir jusqu'à la consigne suivante.
  3. À « FIN DE L'ÉCOUTE » : retirer le doigt. Lire la ligne `VERDICT : E-ENROLL-START`. Ctrl-C pour arrêter sepd.
  4. Quelle que soit la réponse (ACK, refus, silence, Halted) : ne pas relancer ; power-cycle (Albert) avant tout autre run.
  5. Journaux : `/var/log/j5-<horodatage>/` (run.log, sbiod.log, kernel.log).

## EXPÉRIENCE HUMAINE — sonde d'enrôlement J18 (`pending/j18_enroll.sh`) — 2026-12-06, agent driver
**CLOSE le 2026-12-21 (sceptique), remplacée par J36 à J41** : ne plus lancer. Le « mur » décrit ci-dessous (charges `0x06`/`0x28` inconnues)
est tombé : 7 poses et « complete » en natif, n=3 (J41, J42a n° 2 et n° 3).
Statut : PRÉPARÉE, JAMAIS LANCÉE. 1er run = « go » d'Albert **+ session humaine (doigt)**. Compatible skill
`sep-session-humaine`. Noyau : `allow_sks=9 allow_sbio_relay=1 allow_sbio_params=3 allow_sbio_bio=1` (garde J18 levée) ;
`sbiod run --upto enroll-start`.

- **Ce que J18 EST** : l'état J17 (identité keybag + capteur initialisé) PLUS l'unique `0x03` commandStartEnroll (charge
  fixe 68 o à zéro, hypothèse) PUIS 90 s d'écoute avec le doigt. C'est une **SONDE / OBSERVATION**, PAS un enrôlement.
- **Ce que J18 N'EST PAS** (mur, honnête) : le pilotage réel de l'enrôlement (`0x23 0x06 0x65×2 0x07 0x28 0x08
  handleEnrollment` ×7, export 0x6c, liaison keybag `kc_wrap`) est **inatteignable** aujourd'hui. La charge `0x06`
  (`_lastImageProcessingParams`, nonce par verrou lié au keybag) et `0x28` (`cacheCaptureData`) sont **inconnues** et
  non reproductibles (`docs/messages.md` §B/§C-bis, `bio.rs`), et le `0x03` est **absent** du fil d'enrôlement macOS
  réel (§8.1) : la porte noyau ne devine jamais ces octets (fail-closed).
- **Ce que ça tranche** : (a) avec un keybag présent (ce que J6a n'avait pas), le SEP répond-il autrement au `0x03` ?
  (b) un doigt posé pendant l'écoute provoque-t-il une activité SEP (mot spontané / notification) ou seulement l'IRQ 195
  du capteur, le SEP ne pilotant rien (= l'enrôlement n'est pas armé par le seul 0x03) ? → oriente le reverse de ce qui
  ARME le mode enroll + de la charge 0x06, sans inventer d'octets.
- **Marqueurs horaires de l'écoute** (affichés par sbiod, 90 s) : POSEZ à t+5 s, RETIREZ à t+15 s, REPOSEZ à t+25 s,
  puis alternance toutes les 10 s (9 invites).
- **CONSIGNES COURTES À ALBERT :**
  1. `touch /etc/sep-touchid/disabled` puis reboot normal ; lancer le script en root. Doigt prêt, **ne rien poser**
     pendant l'identité + les deux passes capteur (~1 à 2 min).
  2. À la ligne « SESSION HUMAINE … » puis les lignes `>>>>> … <<<<<` : poser le doigt à plat (bien couvrir le capteur)
     à « POSEZ », le lever franchement à « RETIREZ », tenir jusqu'à la consigne suivante ; décaler un peu le doigt à
     chaque pose.
  3. À « FIN DE L'ÉCOUTE / RETIREZ LE DOIGT » : retirer le doigt. Lire « VERDICT : E-ENROLL-START … ». Ctrl-C pour
     arrêter sepd.
  4. Quelle que soit la réponse (ACK, refus, silence, Halted) : **ne pas relancer** ; power-cycle (Albert) avant tout
     autre run. Journaux dans `logs/<horodatage>_j18-enroll-probe/`.
  5. Après : si le store a divergé (SAVE), ne pas réactiver le service avant décision ; sinon `rm
     /etc/sep-touchid/disabled` + reboot. ⚠️ L'identité (make_system) peut casser Touch ID macOS + FileVault (macOS
     sacrifiable, acté Albert 2026-11-22).

## EXPÉRIENCE A / J19 — déverrouillage NATIF du keybag (sans FileVault) — 2026-12-06, Claude (orchestration)
Statut : **★ RÉUSSIE (A1) le 2026-12-06 — VÉRIFIÉ.** `change_lock_state`(cible 0, short name, SANS credential) →
NOTIF `< TAG 0x00` DATA 0xfffffc18 = keybag natif déverrouillé SANS FileVault (log `20261206-230223_j19-keybag-unlock`,
journal). A2/change_secret INUTILE. Préalable dur de l'enrôlement natif levé. Détail ci-dessous (conservé pour archive).
Statut initial : **PRÉPARÉE (protocole), CODE À FINIR, JAMAIS LANCÉE.** 1er run = **« go » d'Albert + reboot** (classe neuve :
écriture keystore 0x12 `change_secret`/`change_lock_state`). **Pas de doigt, pas forcément le mot de passe macOS** (le
secret est le NÔTRE). Power-cycle/reboot = Albert. C'est le **préalable dur** de l'enrôlement natif (cf. `acm_token.md`
§6 note, `sks_keybag_unlock.md` §6.5) : prouver qu'on sait amener NOTRE keybag (créé variante 4 « sans secret » en
J15/J16) à l'état **déverrouillé** depuis Linux, sans passer par `fv_unwrap_vek`(0x41) = blobs FileVault du volume
(absents sous Linux).

- **Pourquoi « à refaire »** : une 1re prépa avait été entamée puis interrompue par un reboot avant d'être codée/lancée.
  On repart propre.

- **Découpage en deux sous-expériences, du moins cher au plus cher (fail-closed entre les deux) :**
  - **A1 — `change_lock_state`(0x04, cible 0) SEUL, sur notre keybag J16, sans secret posé.** N'utilise **que des octets
    VU** (grille `sks_keybag_unlock.md` §6.2 : état 0 @+0x54, u64 session @+0x58, handle keybag @+0x60, **cible verrou = 0**
    @+0x64, blob short name @+0x68). Question tranchée : **un keybag natif créé « sans secret » se déverrouille-t-il par
    un simple `0x04` cible 0 (notif unlock `< TAG 0x00 TYPE 0x01`), ou le SEP exige-t-il d'abord un secret ?** C'est la
    sonde la moins chère et **100 % codable depuis du VU** (émetteur `change_lock_state` à ajouter dans `sep-proto`,
    grille connue).
  - **A2 — `change_secret`(0x07, poser un secret S de NOTRE choix) puis `change_lock_state`(0x04, credential dérivé de S).**
    Ne se tente que **si A1 montre qu'un secret est requis**. **DÉPEND du reverse en cours** de la grille d'octets de
    `change_secret`(0x07) (`sks_keybag_unlock.md` §7, agent reverseur 2026-12-06) : tant que cette grille n'est pas VU, on
    **n'émet pas** 0x07 (règle « jamais d'octets inventés »). Point ouvert possible (§6.7) : le credential attendu par le
    `0x04` d'unlock pourrait n'être pas S brut mais un digest/handle dérivé **hors binaire SKS** → à confirmer par le
    reverse ; si c'est le cas, A2 est repoussée et noté comme mur.

- **Ce que A tranche (enjeu projet)** : si A1 **ou** A2 déverrouille notre keybag natif, le **dernier préalable** de
  l'enrôlement natif tombe (il ne resterait que la donnée ACM — en cours de reverse §10 `acm_token.md` — et le doigt).
  Si **ni** A1 **ni** A2 ne déverrouille (SEP exige un chemin FileVault/ACM non reproductible), c'est un **mur dur**
  documenté, et DFU redevient le plan de repli pour l'enrôlement.

- **Filet AVANT run (comme toute écriture SEP)** : image disque OS (`alarm_p5.img`) + backup perso d'Albert + DFU ;
  fail-closed à la 1re incohérence ; `make_system`/écriture keystore peut casser Touch ID macOS + FileVault (macOS
  sacrifiable, acté Albert 2026-11-22). Store sauvegardé avant (SAVE xART possible côté identité).

- **CONSIGNES COURTES À ALBERT (quand le code A1 sera prêt)** :
  1. `touch /etc/sep-touchid/disabled` puis reboot normal ; lancer le script J19 en root. **Aucun doigt, aucune action
     physique** pendant le run.
  2. Lire la réponse : **notif unlock `< TAG 0x00`** = déverrouillé (succès A1) ; **TAG d'erreur** = secret requis
     (bascule A2, à préparer) ; **silence/Halted** = fail-closed.
  3. Quelle que soit la réponse : **ne pas relancer** ; power-cycle (Albert) avant tout autre run. Journaux dans
     `logs/<horodatage>_j19-keybag-unlock/`.
  4. Après : si le store a divergé (SAVE), ne pas réactiver le service avant décision ; sinon `rm
     /etc/sep-touchid/disabled` + reboot.

- **Reste à coder (hors hardware, en cours/à faire)** : émetteur `change_lock_state`(0x04) dans `sep-proto::sks_keybag`
  (grille VU §6.2) + exposition via `sks_setenv`/outil dédié ; garde kmod `sep_native.rs` (valeur `allow_sks` dédiée,
  fail-closed, jamais combinée au relais capteur) ; `pending/j19_keybag_unlock.sh` (en-tête but/risque/résultat).
  L'émetteur `change_secret`(0x07) n'est codé **qu'après** la grille VU du reverse §7. **Aucun octet inventé.**

## 2026-11-22 — agent reverseur (Opus 5.5) — BLOCAGE filtre de sécurité, mission biometrickitd (docs/mission_pc_biometrickit.md)
- La session de reverse de biometrickitd / BiometricSupport (macOS 27.2.1, IPSW public) a été **coupée par le filtre
  de sécurité du modèle** pendant un désassemblage de `__TEXT.__text` de biometrickitd. Conformément à la consigne
  (« si tu es coupé, ne force pas »), l'agent s'est arrêté. Rien d'envoyé au SEP, rien de committé, aucun matériel touché.
- Le livrable `docs/biometrickit_protocol.md` n'a **pas** été écrit. Les résultats partiels obtenus avant la coupure sont
  dans le rapport de l'agent à l'orchestrateur (marqués VU/hypothèse, `source: userland`).
- À reprendre dans une session neuve, de préférence sous **Opus 4.8** (cf. mémoire `cyber-filter-by-model`).

## ⚠️ MISE À JOUR 2026-12-09 (soir) — l'expérience ci-dessous est LARGEMENT RÉPONDUE : enrôlement natif = NON token-less
> **CLOSE le 2026-12-21 (sceptique).** À moitié juste. Le contexte passcode **natif** existe (scrd ContextCreate J37, VerifyPolicy et
> Externalize J38) : la « voie NEUVE » demandée ci-dessous est trouvée, l'enrôlement natif aboutit (J41, J42a), sans rien de macOS. Le signal
> décisif attendu (`TAG 0x02` puis `TAG 0x01` pour l'uid natif) a été VU en J41. L'enrôlement **sans aucun** credential reste non joué
> depuis que `0x2d` est connu : « EXIGE » est donc `hypothèse`. La Route B n'est plus la voie retenue.

Le reverse byte-confirmé de l'enrôlement (journal 2026-12-09) montre que l'ARM `0x03 commandStartEnroll` EXIGE un
CredentialSet 16 o dans une session keystore passcode-validée (prérequis `verify_secret` EP 0x12). Appui matériel :
J26 (0x03 nul → TAG 0xff code=1) + les 3 voies natives de contexte passcode refusées (J20 err94, J27/J28 -13, J29 -11).
⇒ Lancer tel quel un enrôlement natif SANS ce contexte heurterait le mur `0x03` (comme J26). Ne pas coder/lancer le
driver d'enrôlement natif en l'état. La voie réaliste est Route B (réutiliser le credential/enrôlement macOS). Garder
l'expérience ci-dessous seulement si une voie NEUVE de contexte passcode natif apparaît.

## EXPÉRIENCE HUMAINE (préparée 2026-12-09) — Enrôlement bio NATIF token-less → entrée dans le domaine bio du SEP
BUT : trancher le crux unique de la route native (cf. `d2_gating_verdict.md` SYNTHÈSE 2026-12-09) — le SEP enrôle-t-il un gabarit capteur et le lie-t-il à l'uid du keybag NATIF SANS jeton ACM macOS ? C'est ce qui débloque (ou mure) tout : match, bit 2 bio, offre Touch ID.
SIGNAL DÉCISIF (VU côté AP, à provoquer côté SEP) : après un enrôlement natif (session doigt réelle), voir apparaître une notif **`< EP=0x08 TAG=0x02` (nb gabarits) puis `TAG=0x01` (lockState) pour l'uid du keybag natif**. Aujourd'hui (run passif 20261209-195444) le keybag natif n'en reçoit AUCUNE → gabarits=0, hors domaine bio.
PROTOCOLE (à affiner avec l'étape doigt) :
  1. Boot SEPOS natif + ouverture keystore + keybag natif déverrouillé (chaîne déjà éprouvée, J19-A1/D2 run 195444).
  2. Enrôlement bio : séquence sbio d'enrôlement (`handleEnrollment` 0x03/0x08) avec gabarit capteur VIVANT (DOIGT, plusieurs poses) lié à l'uid natif, puis persistance `PrepareSaveCatacomb` 0x6c/`ConfirmSaveCatacomb` 0x37. SANS jeton ACM (matchFlags bit3=0), pour tester la voie token-less.
  3. Observer EP 0x08 : TAG 0x02 pour l'uid natif = ENTRÉE dans le domaine bio = route native viable. Aucune notif = mur (le SEP exige le jeton/une liaison qu'on ne produit pas).
CLASSES & FILET : classe ÉCRITURE SBIO NEUVE (enrôlement) → `pending/` + GO ALBERT + power-cycle Albert ; DOIGT = Albert (EXPÉRIENCE HUMAINE) ; fail-closed ; filet alarm_p5.img + backup + DFU (macOS Touch ID + FileVault sacrifiables, acceptés). Driver : niveau d'enrôlement sbio à coder/builder (classe neuve) AVANT le run — PAS encore écrit.
EXPÉRIENCE SECONDAIRE (seulement APRÈS un enrôlement natif réussi, ou pour isoler le mur SEP) : injecter un `0x09` NU à l'état 0x0015 et lire `match_info_t+0x00` (uid vs 0xffffffff) → distingue refus-SEP de abstention-AP (reverse B). Sans gabarit enrôlé, répondrait 0xffffffff de toute façon → faire l'enrôlement D'ABORD.

---

# EXPÉRIENCE HUMAINE — ÉTAPE 2 Route B : MATCH token-less sur la catacombe uid 501 importée (2026-12-11, c)

**But (une phrase)** : savoir si le SEP natif rend un verdict de match POSITIF pour l'uid 501 quand on lui présente
une image de doigt vivante SANS jeton ACM — c.-à-d. si Touch ID natif marche en réutilisant l'enrôlement macOS, OU si
le mur du jeton ACM (D6/D2) est réel.

## H — Le SEP accepte un match token-less sur un gabarit macOS importé (catacombe uid 501)
- **CLOSE le 2026-12-21 (sceptique) : CONFIRMÉE, `vérifié`.** mk27 01:41 et 02:03, mk28 3/3, mk29 2/2 (`kernel.log` relus), puis mk30 (relevé
  indirect). Le jeton ACM n'est pas exigé. Le code 1 venait de la chaîne keybag 501 manquante, puis le silence des SAVE non acquittés.
  La contre-épreuve « mauvais doigt » (mk27 01:54) est n=1 et étiquetée après coup.
- Statut : **ouverte** (le crux unique de tout le projet). Penchant : « mur ACM PROBABLE (~70 %, reverse B) mais
  potentiellement contournable » — le match a un bypass kext (`commandStartMatch(NULL,0)`) que l'enrôlement `0x03`
  n'a pas, et kc_wrap keyclass 7 nous a déjà surpris en cédant token-less (`native-kcwrap-enroll-open`).
- Fondée sur : journal 2026-12-11 « VERDICT D6 » (D6 = les 16 o de jeton ACM @+0x97, le reste du `0x06` fabricable
  natif ; variante auto-match `matchFlags=0` → `0x06` de 0x97 o sans jeton existe dans le kext) ; `match_pass_sequence.md`
  (passe VU 13.7.8) ; `d2_gating_verdict.md` (bit2 par-uid, jeton = bypass passcode) ; étape 1 réussie ce jour
  (catacombe uid 501 importée, gabarits>0 + notif SEP, bit2=1).
- Autres explications possibles d'un refus : (a) mur ACM réel (il faut le jeton passcode-validé) ; (b) image `0x65`
  native incomplète/mal lue (artefact de capture, PAS un refus SEP) → à distinguer par la forme du `0x09`.

## Pré-requis ACQUIS (pas à refaire)
1. Boot SEPOS natif + époque xART macOS L2 servie (verrou 2, éprouvé) + catacombe uid 501 importée (0x6d ×2 ACK,
   étape 1 de ce jour, `serve_import_L_go.sh`). → gabarits>0 pour l'uid 501, le SEP pousse déjà TAG 0x02/0x01.
2. Init capteur (2 passes : patch 22 Ko + params + calibration via spidev) — marche sur 7.3.7 (étape 1).
3. Unlock keybag natif (NOTRE keybag) — éprouvé (n=8). (NB : ne lève PAS le bit2 de l'uid 501 — par-uid.)

## CE QUE LE RUN FAIT (à bâtir, classe ÉCRITURE SBIO NEUVE = MATCH_PASS)
Sur l'état des pré-requis ci-dessus, dans le MÊME run (rien ne persiste, save_ack=0) :
- Armer `commandStartMatch(NULL, 0)` → `matchFlags=0` (auto-match, PAS de jeton, PAS de `0x25`/`0x27`).
- Émettre la passe, bloc gardé `MATCH_PASS` dédié (NE PAS étendre `RELAY_SEQUENCE` linéaire ; param `allow_sbio_match`) :
  `0x23 (vide) → 0x06 (0x97 o, token-less : tous champs natif, AUCUN octet @+0x97) → 0x65×2 (IMAGE VIVANTE = DOIGT,
  frag fc/fd) → 0x07 → 0x28 → 0x09` puis lire `match_info_t` (0xca2 o) : `+0x00` = uid (501) ou `0xffffffff`,
  `+0x04` = 16 o id de gabarit.
- Messages « connus » bénins à inscrire dans la porte fail-closed (sinon stop sur du bénin) : `0x1f, 0x22, 0x0b, 0x70,
  0x21` + notifs `TAG 0x01/0x03`. Tout AUTRE opcode → Halt (fail-closed).

## PROTOCOLE DOIGT (Albert)
- Albert pose **le doigt enrôlé sous macOS** (uid 501) sur le capteur à l'instant marqué, plusieurs fois si refus
  (une passe = une pose). Marqueurs horaires dans la session.

## VERDICTS
- **`0x09` → `match_info_t +0x00 = 501` (ou id gabarit non nul)** ⇒ **D6/D2 TOMBE : Touch ID natif FONCTIONNE** en
  réutilisant l'enrôlement macOS. C'est l'objectif du projet atteint (à confirmer n≥2 + bon/mauvais doigt).
- **`0x09 = 0xffffffff` systématique (plusieurs poses du BON doigt, image `0x65` pourtant complète)** ⇒ **mur ACM réel** :
  le SEP exige le jeton passcode-validé pour l'uid 501 → Route B murée au match → projet bloqué côté firmware SEP
  (ligne rouge). Distinguer de « image incomplète » : vérifier la taille/fragmentation du `0x65` et la réponse `0x07`
  (image exploitable ?) avant de conclure au refus SEP.
- **Halt avant `0x09`** (image non lisible / opcode dévié) ⇒ problème de CÂBLAGE capteur (lecture image native), PAS un
  verdict SEP → corriger le chemin image et re-run.

## CLASSES & FILET
- Classe ÉCRITURE SBIO NEUVE (`MATCH_PASS`, auto-match) → `pending/` + **GO ALBERT** + **power-cycle = Albert** ;
  **DOIGT = Albert**. Fail-closed partout. Filet : alarm_p5.img + backup perso + DFU (macOS Touch ID + FileVault
  sacrifiables, accepté). Le match ne fait AUCUN SAVE attendu (save_ack=0 ; Halt si SAVE) → époque L2 préservée.
- Driver : bloc `MATCH_PASS` + construction `0x06` token-less + param `allow_sbio_match` à coder/builder AVANT le run
  — **PAS encore écrit**. Maillon technique à valider : lecture de l'image `0x65` vivante nativement (push 22 Ko OK ;
  lecture image ~0x7200 o fragmentée = non prouvée).

---

# Revue sceptique — D2 bit2 (bio-lockout) vs liaison-gabarit : le mur « code 1 » (2026-12-12, agent sceptique)

> **CLOSE le 2026-12-21 (sceptique). Ni (a) ni (b).**
> - (a) bit2 : **réfutée comme cause suffisante**. mk24 00:03 et 00:17 lèvent le bit2 (0x55 → 0x11), le code 1 reste.
> - (b) liaison-gabarit : **réfutée**. Le même gabarit importé matche dès que la chaîne keybag 501 est jouée et les SAVE acquittés (mk27).
> - (c) compteur : réfutée par les mêmes matchs. (d) handle : réfutée, le handle constant donne des matchs.
> - Cause retenue : keybag de l'uid non ouvert. Le témoin est le bit 0x0200 du lockState, présent dans 0x0228. Ma grille du 2026-12-12 ne
>   prévoyait pas cette lecture : sa 1re ligne aurait conclu « liaison-gabarit », à tort.
> - Les affirmations « aucun store servable » et « ne pas booter macOS avant » sont caduques : l'époque vit dans `/var/lib/sepd-epoch`.

**Contexte.** `RUN match #8` (2026-12-11, `logs/20261211-143543_match-probe-L/`) a mené la passe token-less jusqu'au
bord du verdict : image acceptée, `0x07 → +0x06=01 (imageForMatching)`, mais `0x09 → TAG 0xff, code SEP 1`
(`docs/match_code1.md`). Le reverse statique (VU, hors-ligne) **réfute** l'hypothèse « champ `0x06` manquant »
(aucune commande d'armement n'existe en auto-match, §3) et conclut à un **mur interne SEP au niveau du verdict**,
avec deux lectures non distinguées : **(a) D2 bit2 bio-lockout** (`lockState 0x0015` de l'uid 501) ou **(b)
liaison-gabarit** (le SEP n'a pas d'opération de match armée avec un gabarit comparable pour cet uid). Les deux
scripts déjà écrits (`pending/match_probe_go.sh`, `pending/match_after_unlock_go.sh`) et `docs/TODO.md` P0 posent
déjà le levier « lever bit2 via `change_lock_state 0x04` (vérifié n=6) puis rejouer le `0x09` identique ». Cette
revue attaque ce plan avant de le relayer.

## Statut de chaque brique, par la règle du projet (vérifié = expérience dédiée, pas une lecture convaincante)

| affirmation | statut | base |
|---|---|---|
| Le code `1` au `0x09` est une erreur de transaction SEPOS (pas un `noMatchReason`, pas un `0xffffffff`) | **VU** (reverse statique, `match_code1.md` §1) | désassemblage `handleMatch@0x97a2c78` : `w22∉{0,0x56}` ⇒ bail avant lecture de `match_info_t` |
| En auto-match (`matchFlags=0`), aucune commande SEP d'armement n'est sautée/manquante | **VU** (reverse statique, `match_code1.md` §3) | `commandStartMatch(NULL,0)` : les 3 `tbz` qui gardent `0x27`/`0x25` tombent tous à faux |
| Le code `1` est apparu dans un run matériel natif, sur le gabarit catacombe uid 501 | **VU trace, n=1** (un seul run, `RUN match #8`) | **pas reproduit** — insuffisant pour exclure un artefact de run (ex. état capteur/session particulier à ce run) |
| bit2 (bio-lockout) = cause du code 1 | **HYPOTHÈSE** | plausible, non testée matériel ; `d2_gating_verdict.md` lui-même le classe « MUR PROBABLE, pas prouvé » |
| liaison-gabarit (gabarit non armé/comparable) = cause du code 1 | **HYPOTHÈSE** | même niveau de preuve que bit2 — **aucune** des deux lectures n'est favorisée par une trace, seulement par un raisonnement de voisinage/moment (§4 `match_code1.md`, qui le dit lui-même : « non distinguables en lecture seule ») |
| Notre unlock natif (`change_lock_state 0x04`, cible notre keybag) efface le bit2 de l'uid 501 | **INCONNU**, et **probablement FAUX** par construction : bit2 est documenté **par-uid** (`d2_gating_verdict.md` §9/§J1 ; journal 2026-12-11 « verdict de câblage Route B » : « Il ne cible donc PAS l'uid 501 → ne peut pas lever le bit2 de l'uid 501 »). Le plan P0 lui-même note « faible proba » | aucune trace ; déduction d'architecture (par-uid), pas un fait mesuré |
| Le SEP n'émet AUCUNE notif lockState EP 0x08 pour notre keybag natif seul (sans gabarit lié) | **VU trace** (run passif 20261209-195444, `d2_gating_verdict.md` MàJ) | confirmé : 0 notif avant/après unlock, keybag natif sans gabarit = hors du domaine bio Mesa |
| `get_device_state`/`sls` (EP 0x12) = signal du bit2 bio | **RÉFUTÉ** (expérience de corrélation, 19/223 désaccords, cas décisif ts 1796517797.2) | `d2_gating_verdict.md` MàJ 2026-12-09 ; `pending/d2_getlockstate_probe_go.sh` INVALIDÉ, ne pas relancer |
| L'époque xART macOS servie (L2/L3) est périmée dès qu'un boot macOS a eu lieu, indépendamment de SKS | **VÉRIFIÉ** (expérience propre, 1 variable) | journal 2026-12-12 « HYPOTHÈSE SKS RÉFUTÉE... fraîcheur CONFIRMÉE » |

**Donc, au sens strict du projet : D2-bit2-est-le-mur et liaison-gabarit-est-le-mur sont TOUTES LES DEUX des
hypothèses, à égalité de preuve (aucune trace ne les sépare), et le fait même que le code 1 soit un mur « interne »
plutôt qu'un artefact de run n'a qu'un seul témoin (n=1).**

## Autre explication qui colle aussi aux données (que (a)/(b) n'envisagent pas)

Le cadrage actuel est binaire (a) bit2 / (b) liaison-gabarit. Deux lectures supplémentaires collent tout aussi bien
à **un seul** échantillon :
- **(c) Compteur de rejet/cooldown SEPOS**, indépendant de D2 et de la liaison : 8 runs de match consécutifs
  (`match #1`→`#8`, même session macOS sacrifiable, même uid) ont tous échoué avant d'atteindre le verdict, sauf le
  dernier. Si le SEP tient un compteur d'échecs/retries (mécanisme connu ailleurs pour le passcode, `lockState`
  bit4/bit·45 après trop d'échecs, `d2_gating_verdict.md` point 2), le code `1` pourrait être CE compteur plutôt que
  bit2 ou la liaison. Rien ne l'exclut avec un seul run.
- **(d) Objet de session/handle non établi** : le `0x06` pose `handle@+0x40` à une valeur arbitraire non nulle
  (« corrélation, toute valeur non nulle OK » — **hypothèse non vérifiée**, `docs/TODO.md` réserve). Si le SEP attend
  un handle correspondant à un **objet de capture interne réel** (pas une valeur AP libre), le refus de verdict
  serait un problème de **câblage du handle**, pas un mur de politique — un sous-cas de (b) mais avec un remède
  complètement différent (corriger le handle, pas lever un bit ni enrôler).
- Ces deux lectures (c)/(d) ne sont PAS à égalité de vraisemblance avec (a)/(b) — (a)/(b) restent les lectures les
  plus simples — mais elles **collent aussi** aux données actuelles (n=1, pas de contrôle). Un sceptique doit les
  garder ouvertes tant qu'aucune expérience ne les a éliminées.

## (c)/(d) creusées à partir des traces existantes — 2026-12-12 (agent sceptique, aucun hardware lancé)

Relecture chronologique des 8 runs `match-probe-L` du 2026-12-11 (`logs/20261211-115949_…` →
`logs/20261211-143543_…`, `sbiod_run.out` + `sbiod.log` + `kernel.log` de chacun) et du code `driver/rust/sep-proto/
src/sbio_gate.rs` + `driver/rust/sbiod/src/lib.rs` (construction du `0x06`/handle). Conclusion : **les deux pistes
reculent nettement**, pour des raisons différentes et avec un niveau de preuve différent.

### (c) compteur de rejet/cooldown SEPOS — HYPOTHÈSE FORTEMENT AFFAIBLIE (pas réfutée, mais quasi sans appui)

**Le chiffre de départ (« 8 runs avant le code 1 ») est le mauvais chiffre.** Relu run par run (chronologique) :

| run | trace | a atteint `0x65`+image ? | `0x07` | `0x09` envoyé ? | code `0x09` |
|---|---|---|---|---|---|
| #1 `115949` | `sbiod_run.out` L275 | non (Halt au `0x06`, bug buffer) | — | non | — |
| #2 `121333` | id. L8157 | non (pas de doigt, timeout 90 s) | — | non | — |
| #3 `122513` | id. (attente doigt, capteur jamais armé) | non | — | non | — |
| #4 `125551` | id. L297-298 | oui (image relayée) | Halt **noyau** (EIO) sur l'écriture `0x07` — pas une réponse SEP | non | — |
| #5 `131840` | id. L292-298 | oui | `TAG=0xff` « réponse courte » (SEP répond, mais sans résultat) | non (Halt noyau sur `0x28`) | — |
| #6 `133219` | `kernel.log` L469-470 | oui | `TAG=0xff` « réponse courte » (échec, même constat) | **oui — FORCÉ par le code d'alors** (le gating « ne pas émettre 0x09 si 0x07 a échoué » a été ajouté APRÈS ce run, journal 2026-12-11 « ÉTAPE 2 ») | **`0x191`** |
| #7 `140214` | id. L298-299 | oui | `TAG=0xff` « réponse courte » | **non** (gating déjà corrigé : 0x09 sauté) | — |
| #8 `143543` | `kernel.log` L470 | oui | **`TAG=0xfc`, 0xc0 o, `imageForMatching=1` (succès)** | oui | **`1`** |

**Donc le nombre réel de fois où le SEP a reçu un `0x09` (quel que soit le résultat) sur ces 8 runs est de
**2**, pas 8 — et un seul (#8) est une tentative *légitime* (image traitée avec succès avant le verdict) ; l'autre
(#6) est un appel **forcé par un bug de notre propre pilote** (gating pas encore écrit) sur un `0x07` qui avait déjà
échoué, et le SEP l'a d'ailleurs traité différemment : code `0x191` (domaine « pas d'image traitée », cf.
`match_0x191.md`) contre code `1` pour #8 (domaine « verdict », `match_code1.md`). Donc avant le run qui a produit
le code `1`, **zéro** tentative *légitime* de match n'avait jamais abouti à un `0x09` pour cet uid en natif — ni ce
jour-là, ni avant (les seules occurrences antérieures de `handleMatch`/`match_info_t` dans le projet sont des
**captures macOS** sur Mac, pas des tentatives natives, cf. `docs/journal.md` L764-4128, bien avant J31/les runs
natifs). **Un compteur de cooldown a besoin de plusieurs échecs RÉELS pour s'épuiser ; il n'y en a eu aucun avant
le code `1`.** (Le seuil public connu pour le lockout biométrique Apple est de l'ordre de 5 échecs consécutifs —
connaissance générale `source: public`, non spécifique au SEP — très au-dessus de notre n=0 réel.)

**Renfort supplémentaire, VU cette fois (pas supposé) :** chaque run est un **boot SEPOS froid distinct**. Les 8
`kernel.log` montrent chacun `allow_boot=1 : séquence de boot m1n1 (GET_STATUS/TZ0/GET_STATUS/IMG4+SET_SHMEM)` puis
`BOOT_IMG4 ack 0x6A … DATA 0x0 (OK)` (ex. run #1 L13/L24, run #8 L13/L24 — mêmes lignes, sha `.ko`/sepfw différents
à chaque fois). Ce n'est **pas** un simple reboot AP (SMC) : c'est le pilote `sep_native` qui envoie lui-même
`BOOT_IMG4` à **chaque `insmod`**. Donc les « 8 runs » sont en réalité **8 démarrages SEPOS indépendants**, et même
si un compteur de cooldown existait et survivait à un cold-boot SEPOS (ce qui n'est **pas** établi, VU nulle part
dans ce projet pour un tel compteur — seule la valeur de `lockState` **après** saisie de mot de passe, `0x0228`,
est VU comme persistant à travers une session, `d2_gating_verdict.md` L37-40), il n'y aurait eu, au plus, **un seul
essai à compter par boot** — jamais d'accumulation intra-boot.

**Signal de corroboration (faible mais cohérent) :** le projet a lui-même VU, dans une trace macOS réelle (C11), un
`lockState` **`0x0045` « après trop d'échecs »** (`d2_gating_verdict.md` L37-39, source: trace) — donc le mécanisme
public existe bel et bien et laisse une trace observable par l'AP. Dans nos deux envois de `0x09` (runs #6 et #8),
le `lockState` annoncé pour l'uid 501 (notification `< EP=0x08 TAG=0x01`, `kernel.log` L414-416 des deux runs)
reste **identique** : `0x0015` (bit2=1, boot normal), **sans aucune transition vers un état de type `0x0045`**,
ni avant ni après le `0x09`. Ce n'est pas une preuve (une seule tentative peut très bien ne rien déclencher), mais
c'est cohérent avec « aucun compteur de rejet n'a été franchi » plutôt que l'inverse.

**Verdict (c) : HYPOTHÈSE FORTEMENT AFFAIBLIE.** Avec n=0 échec légitime avant le code `1` (et n=1 échec légitime
au total, qui EST le code `1`), l'explication « trop de tentatives » n'a tout simplement pas la matière pour
s'appliquer. Elle n'est pas formellement réfutée (on n'a jamais fait, dans le MÊME boot, plusieurs tentatives
légitimes de suite pour voir si le code change), mais elle **ne doit plus être traitée à égalité avec (a)/(b)** :
c'est désormais la lecture la **moins** soutenue des quatre.
- **Expérience qui la trancherait (AUTO via `tools/`, EXPÉRIENCE HUMAINE pour le doigt, pas de classe neuve)** :
  rejouer `pending/match_probe_go.sh` **tel quel** (script déjà éprouvé) **2-3 fois de suite dans le MÊME boot
  SEPOS** (sans recharger le module, sans power-cycle), doigt posé chaque fois, et comparer le code du `0x09` entre
  la 1re et la 3e tentative. **Si vraie** (cooldown) : le code devrait changer/s'aggraver à la 2e ou 3e tentative
  même si rien d'autre n'a changé. **Si fausse** : le code `1` reste strictement identique à chaque répétition dans
  le même boot (cohérent avec un mur d'état constant D2/liaison-gabarit, pas un compteur qui s'incrémente).

### (d) handle de corrélation mal câblé — QUASI RÉFUTÉ pour le rôle de cause du code `1` (VU trace répété), un gap de journalisation à part

**Le mécanisme du handle est VU, pas supposé, et répété :** `docs/match_capturedata.md` §2bis (reverse kext,
adresses précises : création `mach_absolute_time()` @`0x97833e8`, écriture dans le `0x06` @`0x978648c`) **et**
`docs/match_pass_wire.md` §3-bis (« `+0x44` : recopie du `0x06 +0x40` » — **VU sur 9/9 instances de la capture C8
ET 6/6 instances de C6**, donc **15 occurrences tracées**, pas une lecture isolée) convergent : le handle est un
**horodatage choisi par l'AP**, que le SEP **recopie tel quel** dans la réponse `0x07` à `+0x44`, sans jamais le
valider contre un objet interne. `match_capturedata.md` L124-125 le dit explicitement : « le SEP ne reçoit aucune
autre référence de ce handle que l'écho » — il n'existe, dans tout ce qui a été désassemblé, **aucun point où le
SEP relit ce handle pour le comparer à quoi que ce soit**.

**Notre propre code suit déjà cette lecture** (`driver/rust/sbiod/src/lib.rs` L1177, `MATCH_SESSION_HANDLE: u64 =
1`) : une constante non nulle fixe, choisie précisément parce que la doc dit « toute valeur non nulle convient ».
Le run #8 (le seul où `0x07` a réussi) l'utilise, et `0x07` **a réussi** (`imageForMatching=1`) avec ce `handle=1` :
si le SEP exigeait un handle correspondant à un vrai objet de capture interne (la lecture (d)), une valeur
arbitraire comme `1` aurait dû, a minima, perturber ce traitement — elle ne l'a pas fait.

**Argument plus fort encore, propre à l'endroit où le code `1` apparaît :** le `0x09` (`handleMatch`, celui qui rend
le code `1`) part avec une **charge VIDE** (VU, `match_pass_wire.md` §1/L40 : `in=NULL @0x9795a4c`, confirmé
`match_code1.md` §0 : « charge nulle (`x2=x3=0`) »). **Il n'y a tout simplement aucun handle dans la requête
`0x09`** — rien à « mal câbler » à cette étape précise. Le handle n'existe que dans le `0x06` (en amont, déjà
traité avec succès au `0x07`) ; au moment où le SEP répond `1` au `0x09`, la question du handle est close depuis
deux étapes.

**Le seul point honnêtement NON vérifié (lacune de journalisation, pas un résultat) :** nos logs du run #8
(`sbiod_run.out`/`sbiod.log`/`kernel.log`) tronquent l'affichage de la réponse `0x07` (192 o) aux 8 premiers octets
(`00 00 00 00 00 00 01 01`) — l'octet `+0x44` (où devrait apparaître l'écho de notre `handle=1`) n'est **affiché
dans aucun log de ce run**. On n'a donc pas, pour CE run précis, la confirmation octet-à-octet que le SEP a bien
recopié `1` à `+0x44` (seulement la confirmation, 15/15 ailleurs sur macOS, que c'est le comportement normal). Ce
manque ne ressuscite pas (d) comme cause du code `1` (l'argument « le `0x09` n'a pas de charge » tient quel que
soit le contenu de `+0x44`), mais c'est une case à cocher peu coûteuse pour la prochaine capture : journaliser
`+0x40..+0x48` du `0x07` en entier (ce sont des octets de protocole, pas du biométrique).

**Verdict (d) : QUASI RÉFUTÉ comme explication du code `1`.** Deux arguments indépendants convergent — (1) VU
répété (15 instances tracées + reverse kext adressé) que le SEP ne valide jamais ce handle, et (2) le `0x09` qui
rend le code `1` n'a **structurellement aucun handle à vérifier** (charge vide). Il reste un angle mort mineur
(l'écho octet-à-octet non journalisé pour CE run), sans incidence sur la conclusion.
- **Pas d'expérience à prévoir pour (d)** : la question est tranchée par la lecture du protocole lui-même (le
  `0x09` est vide), pas par une mesure qui manquerait. Seule action utile, non bloquante : ajouter la journalisation
  de `+0x40..+0x48` de la réponse `0x07` dans `sbiod` pour fermer l'angle mort documentaire au prochain run (pas une
  classe d'écriture nouvelle, juste plus de `log()` côté lecture).

### Conséquence sur le classement (a)/(b)/(c)/(d)

Avant cette relecture, le texte ci-dessus classait (c) et (d) « pas à égalité avec (a)/(b), mais collant aussi aux
données ». Après relecture des traces et du code : **(d) est quasi réfuté, (c) est fortement affaibli** (n=0 échec
légitime antérieur, codes sémantiquement distincts et liés à l'état du `0x07` plutôt qu'à un rang de tentative,
8 boots SEPOS froids indépendants). **(a) D2 bit2 et (b) liaison-gabarit restent, à ce jour, les deux seules
lectures qui tiennent la route**, toujours à égalité de preuve entre elles (aucune trace ne les sépare encore) —
ce qui **confirme**, plutôt qu'il ne change, le plan déjà écrit plus bas (lever bit2 puis rejouer le `0x09`
identique, classe neuve → `pending/` + go Albert).

## Le plan actuel (`match_after_unlock_go.sh`) a un défaut d'ordre qui l'empêche de vraiment trancher

Le script (jamais lancé) fait, **dans cet ordre** : (1) sert xART, (2) **unlock natif** (`sks_setenv --unlock`), puis
(3) sbiod : init capteur + **import catacombe** (uid 501, bit2=1 annoncé) + passe de match. **L'unlock a lieu AVANT
que le SEP annonce quoi que ce soit sur l'uid 501.** Il n'y a donc, dans ce run, **aucune possibilité d'observer un
changement de `lockState` pour l'uid 501 autour de l'unlock** — on ne verra qu'UNE seule annonce (bit2=1, après
l'import, après l'unlock), identique à ce qu'on a déjà vu le 2026-12-11 sans unlock. Si le `0x09` final donne encore
le code `1`, l'interprétation « donc c'est la liaison-gabarit » (telle qu'écrite dans le script et `docs/TODO.md`
P0) **n'est pas justifiée par ce run** : on n'aura jamais su si bit2 a bougé ou pas pour l'uid 501, donc on ne peut
pas distinguer « bit2 inchangé → le test n'a rien prouvé sur D2 » de « bit2 aurait changé mais la liaison bloque
quand même ». C'est le même type d'erreur que la sonde `sls` invalidée (lire le mauvais signal) — ici c'est lire le
bon signal au mauvais moment.

**Correction proposée (réordonnancement, pas une classe d'écriture nouvelle) : importer la catacombe AVANT
l'unlock, pas après.**

## Spécification de l'expérience qui tranche (révisée)

But : au lieu d'inférer D2 depuis le seul code du `0x09`, instrumenter le **signal intermédiaire** déjà journalisé
par le pilote (notif `< EP 0x08 TAG 0x01` lockState, aucune ligne de code à ajouter — `d2_probe_design.md` : « le
pilote la REÇOIT et la JOURNALISE déjà ») et le comparer avant/après l'unlock.

**Séquence (un seul boot, un seul run, mêmes portes kmod que `match_after_unlock_go.sh`, réordonnées)** :
1. `insmod sep_native` : mêmes params que le script actuel (`allow_boot=1 allow_xart=1 allow_xart_save_ack=0
   allow_sbio=1 allow_sbio_relay=1 sbio_open=1 allow_sbio_params=3 allow_catacomb=1 allow_sbio_match=1
   allow_sbio_bio=0 allow_sks=20`) — aucun paramètre neuf.
2. `sepd` sert l'époque xART macOS **fraîche** (voir dépendance fraîcheur ci-dessous) — **inchangé**.
3. `sbiod` : init capteur (2 passes + calibration) **puis import des 2 `0x6d`** (uid 0xffffffff, uid 0x1f5) — **ceci
   avant l'unlock, pas après**. **Point de mesure T0** : capturer dans `kernel.log` la (ou les) notif(s) `< EP 0x08
   TAG 0x01 ... DATA 0x000001f5` qui suivent l'import — attendu `lockState=0x0015` (bit2=1), comme le 2026-12-11.
4. **Unlock natif** `sks_setenv --unlock` (chaîne identité + `change_lock_state` cible 0 sur NOTRE keybag, **réplique
   byte-exacte de J19-A1, vérifiée n=6-8** — aucune nouveauté de ce côté). **Point de mesure T1** : juste après la
   NOTIF `< EP 0x12 TAG 0x00` (notre keybag déverrouillé), scanner `kernel.log` pour **toute nouvelle notif** `< EP
   0x08 TAG 0x01 ... DATA 0x000001f5` (uid 501) apparue **entre T0 et maintenant**. Noter : absente, ou présente
   avec quelle valeur de lockState.
5. `sbiod` reprend : passe de match `0x23 → 0x06 (token-less, 0x97 o, inchangé) → 0x65 (image, doigt d'Albert) →
   0x07 → 0x28 → 0x09` → lire le verdict. **Point de mesure T2** : code du `0x09` (`1` / `0x56` / `0` avec
   `match_info_t`) + toute nouvelle notif lockState uid 501 autour du verdict.
6. `0x0b` clôture, capteur coupé. `save_ack=0` partout (aucun SAVE acquitté → aucun dégât, comme les 8 runs
   précédents).

**Grille de verdicts (ce qui distingue (a) de (b) de « inconclusif »)** :

| T1 (notif uid 501 après unlock) | T2 (verdict `0x09`) | lecture |
|---|---|---|
| nouvelle notif, bit2 passé à 0 | code `1` persiste | **inconclusif sur D2** mais confirme un vrai mur distinct (le bit se lève et le verdict refuse quand même) → `d2 bit2 levé mais verdict refuse encore` = pointe fort vers **liaison-gabarit (b)**, cette fois **proprement établi** (bit2 écarté comme cause par observation directe, pas par supposition) |
| nouvelle notif, bit2 passé à 0 | `0x09 → w22=0` + `match_info_t` (même `0xffffffff`) | **(a) CONFIRMÉ** : D2 était le mur, il est levé, le SEP forme enfin un verdict → avancer vers un MATCH réel (bon doigt, n≥2) |
| AUCUNE nouvelle notif (lockState uid 501 inchangé, toujours bit2=1, comme attendu par le modèle « par-uid ») | code `1` persiste | **INCONCLUSIF pour D2** (le modèle par-uid tient : notre unlock ne touche pas l'uid 501, donc le test ne l'a pas vraiment examiné) — **ne pas conclure « liaison-gabarit confirmée »** sur cette seule base ; (b) reste la lecture la plus simple par défaut, mais pas prouvée par CE run |
| AUCUNE nouvelle notif | `0x09 → w22=0` + `match_info_t` | surprenant : le gate ne dépend pas (seulement) du bit2 annoncé pour cet uid précis → remettre en cause le modèle « par-uid strict », chercher un état global (session code-validée) côté SEP |
| Halt avant `0x09` (toute étape) | — | problème de câblage (catacombe/capteur/image), pas un verdict → corriger et re-run, ne compte pas comme un essai |

**Réplication.** Même avec un verdict clair, n=1 reste n=1 : si la grille pointe vers (a) ou (b), prévoir un 2e run
avant de l'écrire `vérifié` dans `messages.md` (règle du projet : une trace ne suffit pas).

## Dépendance à la fraîcheur xART macOS — EXPLICITE, et c'est un blocage distinct, actif MAINTENANT

**Oui, cette expérience dépend entièrement de servir une époque macOS xART fraîche**, et ce n'est pas contournable
sans changer l'expérience elle-même :
- Le gabarit testé (uid 501) vient de la **catacombe macOS**, dont les blobs LTFC partagent le **même UUID xART**
  que le `.gl` servi (`journal 2026-12-11 : « catacombe et xART = même identité »`). Importer cette catacombe avec
  une époque xART **non apparentée** (un store natif à nous, par exemple) n'a pas de sens cryptographique connu —
  jamais testé, et risque probable d'échec d'import ou de résultat non interprétable. Ce n'est donc **pas** un choix
  de script, c'est structurel au fait de rejouer le gabarit macOS.
- **Or, aujourd'hui (2026-12-12), on a confirmé (VÉRIFIÉ, pas hypothèse) que le compteur de fraîcheur xART vit dans
  l'état LIVE du SEP, pas sur le disque** : L2 (servi 13× avec succès le 11/12) et L3 (recapturé le 12/12) sont
  **tous les deux désormais périmés** (Halt SAVE dès `fetch_master`, **avant même** que `sks_setenv`/`sbio` démarrent)
  — y compris avec `allow_sks=0` (confirmé sur `match_probe_go.sh` seul, sans la brique unlock). **Aucun store
  actuellement sur disque ne peut servir à ce run.**
- **Conséquence opérationnelle** (déjà notée J31/12-12, je la relaie en contrainte dure pour CETTE expérience) : il
  faut (1) qu'Albert ne boote PAS macOS avant le run, (2) une capture RO fraîche (`tools/dump_apfs_ro.py`) **juste
  avant** de lancer, (3) reconstruire le store (`mac-store-L4`) et re-pointer le script, (4) lancer **sans aucune
  escale macOS** entre la capture et le run. C'est un **verrou séparé** (confirmé aujourd'hui), indépendant de D2/
  liaison-gabarit, et il bloque concrètement le lancement tant qu'il n'est pas respecté à la lettre — ce n'est pas
  mon sujet à résoudre ici, mais je le signale explicitement pour qu'il ne soit pas mélangé avec le verdict D2.
- **Pas de contournement « tout natif »** pour CETTE question précise (D2 sur le gabarit macOS importé) : une
  variante 100 % native (keybag natif + gabarit natif) existerait seulement si l'enrôlement natif (`0x03`) cessait
  d'être muré (`native-kcwrap-enroll-open`, piste ouverte mais non aboutie, `docs/TODO.md` « routes de secours ») —
  hors scope de cette expérience-ci.

## Classement CLAUDE.md (risque/nouveauté)

- **Chaîne unlock natif** (`change_lock_state 0x04` sur notre keybag) : classe **déjà éprouvée** (n=6-8,
  `sks_keybag_unlock.md` §8, journal J19-A1→J25).
- **Import catacombe + passe `MATCH_PASS` token-less** : classe **déjà testée sur matériel** à 8 reprises
  (`match #1`→`#8`, 2026-12-11), mais **jamais jusqu'à un verdict positif** — reste listée « écriture SEP » au sens
  du projet (SBIO EP 0x08, relais capteur) plutôt tolérée pour re-run, MAIS :
- **Le run proposé ICI combine les deux dans un ORDRE JAMAIS TESTÉ** (import catacombe → unlock → match, alors que
  le seul run combiné existant, jamais lancé, les mettait dans l'ordre inverse) **et nécessite un script modifié**
  (réordonnancement + lecture explicite des notifs T0/T1 dans l'analyse). Par la règle CLAUDE.md « le 1er run d'un
  script neuf = go Albert », **ce run exige un « go » explicite d'Albert + DOIGT (EXPÉRIENCE HUMAINE) +
  power-cycle Albert**, même si ses deux briques sont individuellement connues. Fail-closed partout, `save_ack=0`
  (aucun dégât attendu, comme les 8+6 runs précédents), filet DFU/backup déjà en place.
- **Pas encore lançable en l'état** : (1) il faut d'abord lever le blocage fraîcheur (capture + rebuild store, sans
  boot macOS intercalaire) ; (2) il faut réordonner le script (`pending/match_after_unlock_go.sh` → import avant
  unlock) et ajouter l'étape d'analyse T0/T1/T2 (lecture de logs existants, pas de code noyau neuf) ; (3) après ces
  deux préparations, le script modifié doit être relu par un agent driver/sceptique avant d'être montré à Albert
  pour le « go ».

## EXPÉRIENCE HUMAINE — CAPTURE HV bit2/media-key du boot macOS COURANT (post-DFU) (préparée 2026-12-19, c)

> **CLOSE le 2026-12-21 (sceptique)** : capture faite le 2026-12-19 à 23:12. Le −11 venait d'un argument à 0 (@0x58), donc de notre trame, ni du
> master ni du blob ; le `0x32` corrigé est accepté (mk27 l.537). Il ne lève pas le bit2 (mk25 : 0x55 après lui) et n'est pas requis pour
> matcher (mk24 00:17, mk29). C'est le `0x71` qui lève le bit2.

**But.** Trancher le `-11` de `unwrap_media_key` (0x32, mode 23, run 2026-12-19) : « mur du master »
(objet scellé macOS invérifiable en session native) OU « mauvais blob » (on a injecté la media-key
conteneur-level `tag 7` du media keybag en clair, pas la per-uid attendue). Le reverse (3 agents, 2026-12-19) a
prouvé que c'est **indiscernable hors-ligne** : le keybag conteneur (`nx_keylocker`) est chiffré couche SEP/HW, non
extractible du disque. **Seule source des vrais objets courants = le SEP** → observer le boot macOS qui, lui, lève
bit2 et déverrouille le disque. On capture : la séquence `0x44` (fv_get_size) + `0x32` (unwrap_media_key) qui
**RÉUSSIT** sous macOS (bodies AP→SEP, rejouables), le keybag `0x63`, et la transition lockState uid 501 bit2 1→0.

**Innocuité (VÉRIFIÉE par principe).** HV = **observation pure**, `boot_and_trace.sh` n'envoie RIEN au SEP.
**0 SAVE xART ⇒ 0 risque DFU** (cf. [[dfu-cause-is-save-not-kmutil]] : seul un SAVE casse macOS ; kmutil/HV/
recoveryOS inoffensifs — correction Albert 2026-12-19). Pas une classe d'écriture, pas de « go » SEP requis ;
le seul geste sensible est côté boot (domaine Albert) + le login humain.

**PRÉREQUIS (Albert, domaine boot = ligne rouge, Claude ne lance pas) :**
1. macOS 13.5 doit booter (Albert vérifie — en cours). Si le macOS post-DFU est 13.5 → OK ; sinon il faut un volume 13.5.
2. m1n1 en objet de boot de ce volume macOS (`kmutil`/`csrutil`, domaine Albert) pour booter **sous HV m1n1**.
   ⚠️ C'est la config « capture » (PC pilote le proxy), DIFFÉRENTE de la config « SEP natif ALARM » (DTB `-sep`).

**COMMANDE DE CAPTURE (Albert, sur le PC ; pure lecture) :**
```
SEP_EPS=0x08,0x12 \
SEP_OOL_EPS=0x08,0x12 \
SEP_OOL_BYTES=0x8000 \
SEP_OOL_SPLIT_DIR=1 \
TRACE_TIMEOUT=1800 \
LIVE_EPS=0x08 \
./tools/boot_and_trace.sh hv-13_5-bit2-mediakey-postdfu
```
- `SEP_OOL_BYTES=0x8000` : couvre le keybag 0x63 (~1584 o) ET la catacombe 0x6d (~16 Ko, EP 0x08) en entier.
- `SPLIT_DIR=1` : `>` lit le buffer A (requête AP→SEP = ce qu'on veut rejouer), `<` lit B.
- Laisser booter **jusqu'au bureau** puis **login (passcode)**. bit2 tombe au BOOT (unwrap media-key auto, FileVault
  OFF) — AVANT le login ; le login ajoute verify_secret 0x7c + contexte keybag. Marqueurs utiles via `tools/mark.sh`
  (`boot_done`, `login_done`). Fin : `./tools/stop_capture.sh`.

**⚠️ CONTRAINTE DE COHÉRENCE (leçon L6/E7, catacombe-epoque-coherence) — la capture HV est AUSSI une capture d'époque+catacombe fraîches :**
Un boot macOS, **même sous HV**, re-scelle/avance l'xART → `state/store` (12-17) devient **périmé** dès ce boot (sinon
`HALTED SAVE xART` au replay natif). Les bodies `0x32` sont **époque-couplés** (reverse 12-19) → se rejouent sous
l'époque de LEUR boot. Donc la session HV doit produire le **trio cohérent du même boot B_hv** :
- **(i) trace media-key/keybag** (ci-dessous) ;
- **(ii) les `.cat`** : pendant la session macOS HV, copier `/Library/Catacomb/<UUID>/*.cat` → **EFI p8** (méthode 12-17) ;
- **(iii) l'époque xART** : après **arrêt PROPRE** de macOS (Pomme → Éteindre, **0 reboot macOS ensuite**), boot ALARM
  (m1n1 `-sep.dtb`) → `sudo tools/dump_apfs_ro.py` (RO) → `state/epoch-<B_hv>`.
Puis `build_epoch_store --catacomb` → nouveaux `state/store` + `state/catacomb` appariés à B_hv. **0 boot/seal macOS entre
(ii)/(iii) et le serve.** (NB config : la capture HV = m1n1 host/proxy ; le replay natif = m1n1 `-sep.dtb` ALARM — 2 configs
m1n1 distinctes, bascule = domaine Albert.)

**CÔTÉ CLAUDE (après rapatriement de la capture) — hardware-free :**
1. Extraire les **bodies de REQUÊTE** (sens `>`, buffer A) de `0x44`/`0x32`/`0x63` via `analysis/ool_view.py`.
2. ⚠️ **LIGNE ROUGE SECRET** : ne PERSISTER que les bodies de **requête** (ce que macOS envoie). Les buffers de
   **réponse** EP 0x12 (`<`, B) peuvent contenir la media-key **en clair** → on ne les copie pas dans `docs/`/`driver/`/
   le store ; on les ignore/efface. Discipline « aucun secret extrait » respectée : on rejoue, on n'extrait pas la clé.
3. Re-pointer le replay (mode 22/23) sur le **vrai 0x32 de B_hv** + le **nouveau** `state/store` (époque B_hv), `save_ack=0`.
4. **RUN (classe neuve = go Albert + power-cycle Albert)** → observer lockState uid 501 : T0 (0x15/0x55, bit2=1) vs
   T1 après 0x32. **bit2→0x11 = piste tranchée (c'était « mauvais blob », bit2 natif ACQUIS)** ; **encore -11 =
   mur du master confirmé** (objet macOS invérifiable natif) → acter, pivoter.

**Décision en attente (Albert) :** feu vert pour la config boot HV + la capture, une fois macOS 13.5 confirmé bootable.

## H-ACK (2026-12-20, sceptique) — Le `0x09` rend un verdict dès que les SAVE xART sont acquittés (mk27)

> **CLOSE le 2026-12-21 (sceptique) : CONFIRMÉE.** mk27 01:41 : 3 SAVE au login (857 / 127 / 857 o), `0x09`, SAVE USER 1138 o, ACK, verdict uid 501,
> comme prédit au point 4 ; reproduit à 01:54, 02:03, mk28, mk29 (`kernel.log` relus), puis mk30, J41, J42b (relevé indirect).
> - Le passage du délai de 6 s à 60 s entre mk26 et mk27 n'explique rien : le verdict tombe en 2 s au plus.
> - E3 (jeton ACM exigé) : **réfutée**. E1 et E2 : **toujours non séparées**, sans effet pratique (acquitter tout dans l'ordre suffit).
> - « Exige l'ACK » ne repose que sur un témoin négatif (mk26). Nuance J41 : les 2e et 3e `0x09` ont rendu un verdict sans aucun SAVE ; un
>   SAVE par match n'est donc pas une règle.
> - Sous-hypothèse HRLB : **oui**, le HRLB d'une session est accepté au `0x71` suivant (mk28, mk29, J42b ×2).
> - Sous-hypothèse catacombe : **oui**, elle reste valable après avance des masters tant qu'aucun `0x37` n'est envoyé (mk28 à mk30 ; J42b n° 3).

Détail, sources et session HV reportée : `docs/besoins_avant_ack.md`. Statut : `hypothèse`.

1. **Autres explications du silence de mk26** : (E1) le `0x09` émet son propre SAVE USER-xART, bloqué derrière le SAVE
   n° 1 non acquitté ; (E2) fil xART du SEP bloqué ; (E3) jeton ACM exigé, masqué par le blocage. « Match > 6 s » est peu
   crédible (220-245 ms sous macOS).
2. **Traces qui soutiennent** : sous macOS 13.5, tout `0x09` à verdict contient un SAVE USER entre requête et réponse
   (`~/hv-capture-l6/sep.log` L2632-2638 ; C20 L1721-1728 et 5 autres ; C8 6/6 ; C3 19/20). Le SAVE du déverrouillage
   existe aussi sous macOS, même taille 857 o, en triple master / locker / master (L6 L1070-1082). Côté natif : n=1
   (mk26).
3. **Expérience** : mk27 = mk26 + ACK, fenêtre d'ACK ouverte seulement après lockState `0x0228`. EXPÉRIENCE HUMAINE
   (doigt, reboot avant). Écriture SEP à état réel : go d'Albert.
4. **Attendu si vraie** : 3 SAVE après le `0x18`, puis ~140 ms après `> 0x09` un SAVE USER, puis `< fc 0x09` 0xca2
   (uid 501 ou `0xffffffff`). **Si fausse** : SAVE tous acquittés et `TAG 0xff` (code à noter) ou silence sans SAVE →
   E3, mur ACM. E1 et E2 ne sont pas séparés par ce run.

Sous-hypothèses ouvertes pour le boot suivant : le HRLB d'avant match est-il encore accepté par `0x71` (INCONNU) ; la
catacombe B_hv reste valable tant qu'aucun `0x37` n'est envoyé (DÉDUIT : `.cat` identique du 17/12 au 19/12 malgré
l'avance des masters). Expérience : le run natif suivant mk27, lecture de l'ACK `0x6d` et de la notif `0x11`.

---

# Revue sceptique — J42 : que prouvent les 6 matchs et le refus ? (2026-12-21, agent sceptique)

Statuts et preuves ligne par ligne : `verification_status.md`, section du 2026-12-21. Les logs J35 à J42 sont sur le Mac : tout ce qui suit
s'appuie sur le journal (**relevé indirect**). Rien n'a été lancé.

**Ce que la contre-épreuve prouve** : la chaîne ne répond pas « match » à n'importe quelle image exploitable. Le bon doigt, reconnu juste
après dans la même session, exclut un capteur ou un SEP bloqué.
**Ce qu'elle ne prouve pas** : un taux de faux accept, le refus d'un autre doigt ou d'une autre personne, ni la raison du `0xffffffff`.
**L'uid rendu (1000) n'est pas une identification** : le `0x06` porte déjà l'uid 1000 et c'est le seul enrôlé.

## D1 — Le SEP refuse tout doigt non enrôlé (uid 1000)
- Statut : ouverte. Traces : 1 seul refus (J42b n° 1, passe 3), annoncé avant. **Insuffisant.**
- Autres explications du refus : mauvaise pose ou qualité faible (l'image avait pourtant passé le `0x07`) ; refus d'autorisation rendu sous
  la même forme `0xffffffff` (peu crédible : bon doigt accepté à la passe suivante, même état).
- Autres explications des 6 matchs : seuil permissif (ce que le refus n=1 n'exclut pas) ; un seul doigt, une seule personne.
- **EXPÉRIENCE HUMAINE E1** (`pending/sepd_go.sh`, aucune modification). Le script pointe désormais sur les binaires j43, jamais chargés :
  à greffer sur leur 1er run, donc **go d'Albert** pour ce run-là, rien de plus ensuite.
  1. Ordre fixé et écrit avant : A1, bon, A2, bon, A3, bon, puis une 2e fois. A1 à A3 = trois doigts non enrôlés, si possible un d'une
     autre personne. Annoncer le doigt AVANT chaque `verify`.
  2. **Toujours un bon doigt entre deux mauvais** : à 3 refus d'affilée `sepd` se verrouille, et le verrou survit au reboot. Si le bon doigt
     échoue juste après un mauvais (2 refus d'affilée), arrêter la série : un 3e refus verrouillerait.
  3. 12 passes = 27 SAVE, sous le maximum déjà vu dans un boot (37). Relever aussi les codes retour de `sepctl`, jamais notés.
- Si vraie : 6 refus sur 6, 6 matchs sur 6. Sur deux boots, 0 faux accept sur 12 borne le taux à 22 % (à 95 %) : cela valide le
  comportement, pas la sécurité annoncée par Apple. Si fausse : un seul match d'un autre doigt suffit ; retirer aussitôt PAM / hyprlock.

## D2 — Le gabarit reconnu vient de nos fichiers (`0x6d`), pas d'un état gardé par le SEP
- Statut : ouverte, probable. Traces : 2 boots, toujours AVEC les fichiers. Aucune sans.
- Autre explication : un gabarit gardé côté SEP / xART. Contre elle : SEP remis en ROM au reboot ; export de 11 Ko, alors que les SAVE font
  1138 o au plus ; notifications de l'uid dès l'import (attendu d'après 2F).
- Expérience la moins chère, **sans run** (AUTO, lecture des logs J42b sur le Mac) : la notification `< TAG 0x02` pour l'uid 1000 arrive-t-elle
  APRÈS le 2e `0x6d`, et jamais avant ? Si vraie : le SEP apprend l'existence du gabarit par le fichier. Si elle précède : D2 tombe.
- **MAJ 2026-12-21, relecture des logs par l'agent du Mac** : une seule notification `TAG 0x02` pour l'uid 1000 par boot, 2 boots sur 2,
  entre l'envoi du 2e `0x6d` et son acquittement, jamais avant. D2 **fortement soutenue** : le SEP apprend le gabarit par notre fichier.
- Omettre le `0x6d(1000)` trancherait, mais demande un script neuf (go) sur l'unique époque : gain faible, **déconseillé**.

## D3 — La catacombe système (`0x6d(−1)`) est nécessaire et doit correspondre à l'xART
- Statut : ouverte. Pour la cohérence : en décembre, des catacombes macOS désaccordées ont été refusées (TAG 0xff), les appariées
  acceptées. Contre une règle simple : une catacombe L6 servie avec le store L6 a aussi été refusée. Règle exacte inconnue.
- En natif, elle n'a jamais été omise ni désaccordée. « mk30 est cassé depuis J42a » est donc **DÉDUIT**, pas mesuré.
- Expérience : aucune ne vaut son risque. Servir une vieille catacombe, ou `prev/`, sur l'unique époque est à proscrire. Conduite :
  traiter la règle comme vraie.

## D4 — Le HRLB (`0x71`) est nécessaire au match uid 1000
- Statut : ouverte. Vu : il lève le bit2 (mk24) ; il a été rejoué à chaque boot rechargé.
- Contre la nécessité absolue : en J41, 3 matchs dans la session d'enrôlement, dont la porte exclut `0x71` après le `0x03`. À confirmer dans
  `kernel.log` J41 : aucun `0x71` avant non plus. L'état y est différent (`0x2d`, pas d'import).
- **MAJ 2026-12-21, relecture des logs par l'agent du Mac** : aucun `0x71` ni `0x6d` dans tout le log J41 jusqu'au 3e match, lockState `0x0015`
  relu sous l'étiquette « uid 501 ». Donc le `0x71` **n'est pas exigé** pour matcher dans la session d'enrôlement. Au boot rechargé : inconnu.
- 0x7e contre 0x69 o : sens inconnu. « Un enregistrement par utilisateur » n'est pas soutenu (un seul uid en natif, forme longue).
- Expérience : lecture du log J41 (AUTO). L'omission au boot demanderait un script neuf : inutile, le service l'envoie toujours.

## D5 — Les 2 SAVE pendant le `0x37(−1)` scellent la catacombe système
- Statut : ouverte. Vu : 2 SAVE dans cette fenêtre en ENR, C11 et natif (J42a n° 2 et n° 3). Le **moment** est solide, le **contenu** est DÉDUIT.
- Autres explications : simple avance de compteur ; SAVE retardés du `0x6c(−1)`, livrés au pas suivant (ils arrivent, dit le journal, « entre
  l'export système et la réponse du `0x37` »).
- Expérience (AUTO, logs J42a sur le Mac) : le 1er des 2 SAVE arrive-t-il avant ou après l'envoi du `0x37(−1)` ? Avant : c'est l'export qui
  le déclenche, et le tableau des pannes de `native_enroll_j42.md` §2.3 est à revoir. Après : le `0x37` le déclenche.

- **MAJ 2026-12-21, relecture des logs par l'agent du Mac** : dans les deux runs, le 1er SAVE arrive environ 115 ms **après** l'envoi du `0x37(−1)`, et
  sa réponse n'arrive qu'après l'ACK du 2e. C'est donc le `0x37` qui les déclenche, pas l'export. Le contenu scellé reste DÉDUIT.

## D6 — Le SEPOS natif est un 13.5 ; l'écart avec macOS 13.7.8 est expliqué
- Statut : ouverte. Pour 13.5 : `asahi,os-fw-version`, et aucun SAVE au `0x6c(−1)` ni au `0x70`, comme C11. Contre : HRLB de 0x7e o, forme vue
  seulement en 13.7.8.
- Autres explications : la forme du HRLB dépend de l'histoire de l'enrôlement et non du firmware ; les SAVE d'ENR dépendent d'un état (1er
  enrôlement après `0x2d`, autre utilisateur présent) et non de la version. L'enrôlement 13.5 n'a jamais été capturé sous macOS :
  **version et contexte sont confondus** dans toutes nos comparaisons.
- Expérience la moins chère (AUTO, hors SEP) : sha256 de l'image sepfw réellement chargée, comparé à celui du sepfw des IPSW publics 13.5 et
  13.7.8. Si vraie : égal au 13.5, l'écart vient du contexte. Si fausse : relire toutes les conclusions « comme C11 ».

- **MAJ 2026-12-21, relecture des logs par l'agent du Mac** : sha impossible sans root, mais zone `sep-firmware` = 0x60c000 o. L'im4p
  public 13.5 pour J314c fait 6 326 510 o ; avec un manifeste de quelques Ko, arrondi à 16 Kio, on tombe exactement sur 0x60c000. Avant le DFU en 13.5, la
  zone faisait 0x5b0000. D6 **soutenue** ; pas exclusive, la taille du 13.7.8 n'est pas connue ici.

## D7 — Le compteur de refus ne casse rien à travers un reboot
- Statut : ouverte. Vu : un HRLB rendu après refus PUIS match se recharge. Jamais : un arrêt sur un refus non soldé.
- **EXPÉRIENCE HUMAINE E2** (même script, à la fin de E1) : un seul mauvais doigt, attendre « fin de passe », Ctrl-C, reboot, relancer, puis bon doigt.
- Si vraie : init OK, `failures` à 1 au départ, match, retour à 0. Si fausse : `0x71` refusé ou lockState verrouillé ; arrêter et lire les logs.
- Risque : un refus isolé, loin du verrou. Teste aussi l'arrêt propre de `sepd`, écrit mais jamais joué.

## Les trois plus utiles, dans l'ordre
1. **E1** (D1) : le seul doute qui touche la sécurité d'usage.
2. **Relecture des logs J41 et J42 et sha du sepfw** (D2, D4, D5, D6) : aucun run, lève aussi la réserve « relevé indirect ».
3. **E2** (D7) : cas réel certain en usage quotidien, enchaîné sur E1.

## J44-E1 — L'enrôlement actuel survit à un enrôlement interrompu avant `0x37(−1)`
- Statut : ouverte, DÉDUIT du code, JAMAIS TESTÉ. Doute : un 2e keybag uid 1000 créé dans la même époque.
- **EXPÉRIENCE HUMAINE** : `pending/j44_enroll.sh` sans poser le doigt ; reboot ; `pending/j44_serve.sh ancien` ; bon doigt.
  Partir d'un compteur de refus à 0. Détail : `docs/passcode_reel_plan.md` §7.
- Si vraie : init OK et match. Si fausse : `0x6d` ou chaîne de login refusés, ou pas de match : il faudra ré-enrôler.
- Risque : 3 SAVE acquittés de plus ; perte possible de l'enrôlement actuel, pas du mot de passe ni de Linux.
