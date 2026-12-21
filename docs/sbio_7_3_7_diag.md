# Diagnostic : l'ouverture sbio (EP 0x08) échoue sur noyau 7.3.7

Date : 2026-12-09. Auteur : agent reverse (analyse sur dossier, aucun matériel, aucun build).
But : trouver POURQUOI l'ouverture sbio échoue en 7.3.7 (blocage J31, D2 + Route B) et proposer un fix driver minimal.
**Note 2026-12-21** : la cause « noyau 7.3.7 » est contredite. Les logs J14 et J17 du 2026-12-06, en 7.3.7 d'après le journal,
contiennent l'annonce 0x1d, et le paquet noyau ne fournit pas le firmware SEP. Cause inconnue. Voir `docs/noyau_7_3_9_plan.md`.
Statut : tout ce qui suit est **VU** (lu dans les logs cités) ou **hypothèse** (interprété). Rien n'est `vérifié`.

Fichiers lus :
- Driver : `driver/rust/kmod/sep_native.rs` (flot sbio + keystore).
- 7.2.x (MARCHAIT) : `logs/20261207-163646_j24-native-enroll-kcwrap/kernel.log`,
  `logs/20261207-172341_j25-native-enroll-roundtrip/kernel.log`.
- 7.3.7 (ÉCHOUE) : `logs/20261209-154749_d2-lockstate-probe/kernel.log` (run1),
  `logs/20261209-160558_d2-lockstate-probe/kernel.log` (run2),
  `logs/20261209-134025_serve-macos-epoch/kernel.log` (J30, même noyau 7.3.7, allow_sbio=0).

---

## 1. Rappel du mécanisme driver (VU dans sep_native.rs)

Le SEP annonce ses endpoints « tardifs » (sbio 0x08, skdl 0x17, sks 0x12, scrd 0x0a) de DEUX façons distinctes :

- **0xFD « découverte »** sur l'EP de découverte (EP 0x00, handler `handle_running`, `EP_DISCOVERY` TYPE 0x00
  pour le nom + TYPE 0x01 pour les tailles). Fire-and-forget : l'AP n'ACK pas. Produit les lignes
  `découverte : EP 0x08 = 'sbio'` puis `découverte : EP 0x08 tailles 0x01010101` (sep_native.rs l.1510-1527).
- **0x1d « EP-announce »** livré comme une REQUÊTE xART sur EP 0x13 (snew-reel). L'AP doit RÉPONDRE (ACK TYPE 0x16).
  Produit la ligne `xarm < seq N TYPE 0x1d PARAM 0x6f DATA 0x00736269` (nom « sbio » = DATA 'sbi' + PARAM 'o').

Le driver câble ses deux « portes de disponibilité » sur l'**ACK du 0x1d**, PAS sur la découverte 0xFD :

- **Ouverture précoce sbio** (`sbio_open=1`, défaut) : `run_sbio` → `sbio_wait(quiet=false)` attend
  `core.sbio_ack_sent` (sep_native.rs l.2433). Ce drapeau n'est mis qu'en l.6015-6016, au moment où l'AP
  **répond** au 0x1d 'sbio'. Timeout `SBIO_WAIT_MAX_MS` = 120 000 ms (l.359).
- **Ouverture keystore** (`run_keystore` → `ks_wait`, l.2591) : exige `core.ks_acked[i]` (l.2610), mis seulement
  en l.6007-6008 quand l'AP répond au 0x1d de l'EP keystore. Sinon `ks_wait` renvoie `Ok(false)` (NON PRÊT) après
  `KS_WAIT_MS` = 30 000 ms et `run_keystore` casse la boucle (l.2642) → sks 0x12 jamais ouvert.

La voie « calme xART » (`sbio_open=0`) n'utilise PAS le 0x1d : `sbio_wait(quiet=true)` rend la main dès que
`core.xart_quiet()` (aucune requête 0x13 en attente, aucun trafic 0x13 depuis 2 s, l.1336) et que sbio est dans
la table (donc découvert par 0xFD). MAIS le probe interdit `sbio_open=0` dès `allow_sks>=1` (l.7033,
`param_sbio_open() != 1`). Et même en `sbio_open=0`, `ks_wait` resterait bloqué sur `ks_acked` (0x1d).

---

## 2. Comparaison ligne à ligne 7.2.x vs 7.3.7 (VU)

### 7.2.x — J24 (kernel.log, extraits)

```
41  xarm < seq 1 TAG 0x02 TYPE 0x0e ...
67  xarm < seq 2 TAG 0x01 TYPE 0x13 ...            -> xarm > (A 16 o)
70  xarm < seq 3 TAG 0x03 TYPE 0x00 DATA 0x00000100 -> xarm > PARAM 0xb5 (A 437 o)  [master servi]
73  xarm < seq 4 TAG 0x04 TYPE 0x00 ...            -> xarm > PARAM 0x11 (A 17 o)
76  xarm < seq 5 TAG 0x00 TYPE 0x1d PARAM 0x6f DATA 0x00736269   <-- ANNONCE 0x1d 'sbio'
77  découverte : EP 0x08 = 'sbio'                               <-- ET AUSSI 0xFD
81  xarm > seq 5 TYPE 0x16 ... (A 0 o)                          <-- ACK du 0x1d -> sbio_ack_sent
82  annonce 0x1d 'sbio' acquittée (déclencheur de l'ouverture précoce)
83  sbio : ouverture PRÉCOCE (ack 0x1d 'sbio' envoyé) ...
91  xarm < seq 6 TYPE 0x1d PARAM 0x6c (skdl)  ...  98 annonce 0x1d 'skdl' acquittée
109 xarm < seq 7 TYPE 0x1d (sse) ; 112 (sks) ; 115 (scrd) ; 118/121 acquittées
```
- Master de 437 o accepté (**0 SAVE**). Puis le SEP **pousse** chaque EP tardif en 0x1d (seq 5-9), chacun acquitté.
- J25 identique : `grep -c "TYPE 0x1d"` = 5, sbio 0x1d à seq 5, « ouverture PRÉCOCE », VERDICT sbio VIVANT.

### 7.3.7 — D2 run1 (15:47, allow_sks, sbio_open=1)

```
44  xarm < seq 1 TYPE 0x0e ...
66  xarm < seq 2 TYPE 0x13  -> (A 16 o)
69  xarm < seq 3 TYPE 0x00 DATA 0x00000100 -> PARAM 0xb5 (A 437 o)  [MÊME master de 437 o]
72  xarm < seq 4 TYPE 0x00 -> PARAM 0x11 (A 17 o)
75  découverte : EP 0x08 = 'sbio'          <-- 0xFD SEULEMENT
77  découverte : EP 0x08 tailles 0x01010101
78  découverte : EP 0x17 'skdl' (l.79 tailles) ; 80 'sse' ; 82 'scrd' (tailles présentes)
84  xarm < seq 5 TYPE 0x01 PARAM 0x7f ...  -> SAVE acquitté #1   <-- RAFALE DE SAVE (master rejeté)
... seq 6-11 : SAVE #2..#6 + une op TYPE 0x07 (locker-absent)
111 découverte : EP 0x12 = 'sks' (l.112 tailles 0x02010201)     <-- 0xFD SEULEMENT
--- plus AUCUN trafic xART pendant 2 min ---
113 sbio : ack de l'annonce 0x1d 'sbio' pas vu après 120000 ms : rien de plus envoyé à sbio
114 sbio : arrêt ETIMEDOUT
```
- `grep "TYPE 0x1d"` = **0 occurrence**. Aucune annonce 0x1d, ni sbio ni keystore.
- Tous les EP tardifs (sbio, skdl, sse, scrd, sks) découverts par **0xFD AVEC tailles** (donc `ks_wait` passerait
  son contrôle nom@EP + `check_pages`, il ne lui manque QUE `ks_acked`).

### 7.3.7 — D2 run2 (16:06) et J30 (13:40)

- **D2 run2** : même schéma, mais seq 5 est un **FETCH** (TYPE 0x05, A 90 o) et non un SAVE — contenu xART différent.
  Toujours **0 annonce 0x1d**, sbio/sks découverts par 0xFD + tailles, puis timeout 120 s sur l'ack 0x1d 'sbio'.
- **J30** (même noyau 7.3.7, master macOS de 970 o servi) : master **accepté, 0 SAVE**, longue rafale de FETCH
  (seq 5-19+, lockers de 1137/84/111/441 o…), SEP parfaitement sain. Et pourtant : `grep "TYPE 0x1d"` = **0**.
  sbio/skdl/scrd découverts par 0xFD uniquement (l.77-85). (allow_sbio=0 ici, donc pas d'ouverture tentée, mais
  cela ne change rien à ce que le SEP ÉMET.)

**Fait central VU :** sur les TROIS runs 7.3.7 — qu'il y ait rejet+SAVE (D2 run1), FETCH court (D2 run2) ou accept
macOS propre (J30) — le SEP n'émet **jamais** d'annonce 0x1d sur xART. Il n'utilise que la découverte 0xFD (avec
tailles). Sur les deux runs 7.2.x, il émet 0x1d ET 0xFD.

---

## 3. Cause classée

- **(a) le 0x1d dépend d'un état xART non réuni en 7.3.7** → **RÉFUTÉ**. J30 (7.3.7) sert proprement le master macOS
  (0 SAVE, FETCH complet, keystore sain) et n'émet toujours aucun 0x1d. L'état xART (accepté vs rejeté, 437 o vs
  970 o, FETCH vs SAVE) varie entre les trois runs 7.3.7 ; l'absence de 0x1d, elle, est constante. Donc le 0x1d
  n'est pas conditionné par l'état xART.
- **(b) le 0x1d est émis mais mal détecté/acké par le driver en 7.3.7** → **peu probable**. Le driver journalise
  CHAQUE requête xART reçue (`xarm < seq N …`, l.? handler running) ; aucune des lignes `xarm <` des runs 7.3.7
  n'a TYPE 0x1d. Le message n'est pas sur le fil, ce n'est pas un défaut de parsing. (Réserve honnête ci-dessous.)
- **(c) le 0x1d-sur-xART n'est pas émis en natif par le SEP de l'environnement 7.3.7 ; l'early-open 7.2.x reposait
  dessus** → **RETENUE (hypothèse la plus soutenue par les octets)**. En 7.2.x le SEP « pousse » les EP tardifs via
  0x1d (snew-reel, ACK requis) ; en 7.3.7 il ne les expose que par la découverte passive 0xFD. Le driver a câblé
  `sbio_ack_sent` (early-open) ET `ks_acked` (keystore) sur l'ACK du 0x1d → ces deux portes ne s'ouvrent jamais.

**Interprétation (hypothèse) du « pourquoi 7.3.7 » :** le firmware SEP (sepfw) est fourni avec le paquet noyau
(cf. mémoire `boot-sepfw-kernel-hazard` : un `-Syu` casse/alie le sepfw). Le passage 7.2.x → 7.3.7 a
vraisemblablement embarqué un sepfw différent, dont la séquence de découverte n'émet plus le 0x1d-sur-xART. Je ne
peux PAS lire la version du sepfw dans ces logs — cela reste une hypothèse (voir § Inconnus).

---

## 4. Conséquence exacte sur le blocage J31 (VU)

Deux verrous, tous deux enracinés dans l'absence du 0x1d :

1. **sbio** : `sbio_open=1` attend `sbio_ack_sent` (0x1d) → ETIMEDOUT 120 s (symptôme signalé).
2. **keystore** : même si sbio s'ouvrait, `ks_wait` exige `ks_acked[i]` (0x1d) → NON PRÊT en 30 s → sks 0x12 jamais
   ouvert → la sonde D2 (getcap/lockstate) ne tourne pas.

Donc **relâcher seulement le probe pour autoriser `sbio_open=0` NE SUFFIT PAS** : la voie « calme xART » ouvrirait
bien sbio (elle n'a besoin que du 0xFD + xART calme, confirmé possible : en D2 run1 l'xART est muet pendant 2 min
après seq 11), mais `run_keystore`/`ks_wait` resterait bloqué sur `ks_acked`. Il faut corriger la porte keystore
dans tous les cas.

---

## 5. Fix driver minimal proposé (à coder par Albert/c9 ; non codé ici)

**Principe : utiliser la découverte 0xFD (nom à l'EP attendu + tailles validées) comme DÉCLENCHEUR de
disponibilité, et rendre l'ACK du 0x1d OPTIONNEL (accélérateur quand il existe, en 7.2.x) au lieu d'obligatoire.**
La validation nom→EP + `check_pages` du 0xFD reste en place : le fail-closed est préservé.

Deux retouches ciblées, rien d'autre :

1. **`ks_wait` (sep_native.rs ~l.2610)** — aujourd'hui `if core.ks_acked[i] { return Ok(true); }` DANS la branche
   « tailles 0xFD présentes et validées ». Rendre `Ok(true)` dès que le 0xFD nom@EP + tailles est validé, sans
   exiger `ks_acked[i]`. (Le contrôle nom@EP l.2598-2602 et `check_pages` l.2606 restent la garde.) `ks_acked`
   devient un simple accélérateur de réveil.
2. **Ouverture précoce sbio (`sbio_wait`, ~l.2433)** — pour la branche `!quiet` (early), accepter le réveil sur
   `core.sbio_ack_sent` **OU** « sbio découvert en 0xFD à l'EP 0x08 avec tailles » (`ep_by_name(b"sbio")==Some(EP_SBIO)`
   ET `sizes_raw.is_some()` pour cet EP, cf. `EpInfo.sizes_raw` l.1510/1527). En 7.3.7 ce 0xFD arrive tôt (D2 run1
   l.75, avant la rafale), donc le timing « précoce » est conservé ; en 7.2.x le 0xFD sbio arrive aussi (J24 l.77),
   le comportement ne régresse pas.

Avec ces deux retouches, `sbio_open=1` (défaut) continue de marcher en 7.2.x ET fonctionne en 7.3.7 ; le probe
D2/Route B peut rester tel quel (pas besoin de relâcher `sbio_open`). Penser à réveiller le `CondVar` (notify_all)
aussi à la réception du 0xFD avec tailles pour ne pas attendre un poll de 250 ms (`SBIO_POLL_MS`).

**Variante encore plus petite si on ne veut toucher qu'UNE porte à la fois :** garder le fix #1 (keystore, obligatoire)
et, pour sbio, relâcher le probe (l.7033 : retirer `param_sbio_open() != 1`, garder `allow_sbio=1`/relay=0) pour
permettre `sbio_open=0` (calme-xART). Mais le fix #2 ci-dessus est préférable : il garde le défaut `sbio_open=1` et
l'ouverture précoce. Dans les deux cas le fix #1 (ks_wait) est INDISPENSABLE.

---

## 6. Ce qui reste INCONNU / à vérifier au prochain run

- **Version sepfw** : je ne peux pas lire dans ces logs si le sepfw a changé en 7.3.7. L'hypothèse (c) « firmware qui
  n'émet plus le 0x1d » est l'explication la plus simple des octets, mais non prouvée. À confirmer (ex. version SEPOS,
  ou re-booter un 7.2.x pour revoir le 0x1d).
- **Réserve sur (b)** : les `.ko` 7.2.x (J24/J25) et le `.ko` réutilisé en D2 (J5) proviennent du même
  `sep_native.rs`, donc même décodage du 0x1d ; mais je n'ai pas diffé les deux sources. Un diff rapide
  (handler `xarm <` et décodage TYPE 0x1d) lèverait le dernier doute que le 0x1d soit présent-mais-non-journalisé.
  Le fait que J30 (7.3.7) n'ait aucun 0x1d non plus rend (b) très improbable.
- **Après le fix** : non vérifié que, sbio + keystore ouverts via le déclencheur 0xFD, le getcap sks 0x12 réponde
  correctement en 7.3.7 (c'est le vrai but de D2). À lire au prochain run.
- **Séparé du bug sbio — persistance xART** : en D2 run1 le master natif de 437 o est REJETÉ (rafale de 6 SAVE,
  « mur du dual-boot », cf. `docs/j3_sbio_open.md`). Cela n'empêche PAS l'ouverture sbio (le 0xFD sbio arrive avant la
  rafale), mais le keystore est re-scellé/neuf. Pour que la sonde D2 soit interprétable, servir un store cohérent
  (comme J30 l'a fait avec l'époque macOS, 0 SAVE) est un point ouvert distinct.

---

*Toutes les lignes de log citées sont VU dans les fichiers nommés. Les numéros de ligne de `sep_native.rs` sont ceux
de la version lue le 2026-12-09. Protocole uniquement ; aucune clé ni secret extrait.*
