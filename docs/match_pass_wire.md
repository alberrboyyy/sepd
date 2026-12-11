# match_pass_wire.md — la passe de match EP 0x08 au niveau FIL (tailles, bornes, structures) pour une porte fail-closed + un parseur de verdict

2026-12-11 — reverseur (Opus 4.8). **But : SYNTHÈSE de l'existant** (`match_pass_sequence.md`, `sbio_match.md`,
`sbio_match_trace.md`, `messages.md` §SBIO l.579/1093/§SKS, `sensor_hw.md`, `native_enroll_sensor.md` §1.3/§3) pour
coder (a) un **validateur fail-closed** qui refuse tout message EP 0x08 malformé AVANT le SEP et (b) un **parseur de
réponse** — sans deviner une seule taille. **Protocole / séquence / format UNIQUEMENT.** Aucune clé, aucun secret,
aucun jeton, aucune donnée biométrique, aucun octet d'image ni d'identifiant reproduit ici : **offsets, tailles,
ordre, rôles seulement**. Lecture seule (binaire + traces). Rien ici n'est `vérifié` au sens matériel.

## Convention de statut
- **VU** = lu directement dans une trace (fichier `sep.log`/buffer OOL + offset) ou dans le désassemblage (adresse).
- **DÉDUIT** = interprété par recoupement.
- **INCONNU** = non déterminable depuis les sources du repo.
- Chaque fait porte **`source: kext`** (désassemblage `macos/kernel.macho`) ou **`source: trace`** (capture HV).
- `source: trace` renvoie à : **ENR** = `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll` (SEP **13.7.8**, source
  primaire = version pilotée en natif), **C8** = `traces/20261108-…_c8` / **C11** = `…c11-doigt-tranchant` /
  **C20** = `traces/20261110-003201_c20-doigt-spi` (SEP **13.5**, recoupement historique).

> **Avertissement version.** Le SEP visé en natif est **13.7.8** → les bornes 13.7.8 (ENR) font foi quand elles
> diffèrent de 13.5 (C8/C11). Les écarts connus sont signalés (0x06 taille, 0x70 taille, `0x1e`, uid 0x1f6 vs 0x1f5).

---

## 1. TAILLES ET BORNES — le cœur de la porte fail-closed

Rappel cadre fil (`vérifié` ailleurs, non ré-ouvert) : une commande EP 0x08 = transaction mailbox `EP=0x08 TAG=0xfc`,
**opcode dans le champ TYPE** du mot mailbox (ET recopié à `+0x14` de l'en-tête OOL `gt_packet_t`, 0x1c o). Buffer **A**
= AP→SEP, buffer **B** = SEP→AP. `total` = `+0x04` de l'en-tête = **taille de charge réelle** (hors en-tête 0x1c).
Un morceau OOL ≤ **0x3fe4** o (= 0x4000 − 0x1c) ; au-delà → fragmentation `0xfc`/`0xfd`, SEP demande la suite par `0xfe`.

Table des bornes par opcode de la passe (longueur de **charge**, pas du buffer 0x4000). `source: trace` sauf mention.

| op (TYPE) | sens | charge A (AP→SEP) — borne EXACTE | réponse B (SEP→AP) — borne | statut / notes |
|---|---|---|---|---|
| **0x23** | `>` | **0** (vide) | **0** (ACK) | VU (ENR, C8, C11) ; `source: kext` inLen=0 @`0x977948c` |
| **0x06** | `>` | **0x97** (sans bloc ACM de fin) **ou 0xa7** (avec jeton 16 o à +0x97) | **0** (ACK) | VU ; voir §2. **13.7.8 unlock observé = 0xa7** ; **13.5 C8/C11 = 0xa7** ; une sonde **auto-match sans jeton = 0x97**. **Rejeter toute autre taille.** |
| **0x65** | `>` | **0x7200 total** (image), en **2 fragments** : `0xfc` **0x3fe4** o + `0xfd` **0x321c** o | — (pas de charge B ; ACK `0xfc`, B nul) | VU (C8 9/9, ENR) ; voir §4. **Borner `total` à exactement 0x7200.** |
| **0x07** | `>` | **0** (vide) | **0xc0** (`image_processing_result_full`) | VU (C8 9/9 + C6 6/6, ENR) ; voir champs §3-bis |
| **0x28** | `>` | **0** (vide) | **petite, réponse `TAG=0xff`** (code 0x16, bénin) ; **taille exacte INCONNUE** (non relevée octet-près) | VU présence (ENR, native_enroll §1.3) ; `TAG=0xff` = cas GT « à part », **ne pas confondre avec erreur** |
| **0x09** | `>` | **0** (vide) | **0xca2** (`match_info_t`) | VU (ENR, C8 6/6, C11 18/18) ; `source: kext` in=NULL @`0x9795a4c`. Voir §3 (parseur) |
| **0x1f** | `>` | **0** (vide) | **2** o (valeur fixe `05 05`) | VU (C8 6/6, ENR) |
| **0x22** | `>` | **0** (vide) | **0** | VU (C8, ENR) ; `source: kext` inLen=0 @`0x977a650` |
| **0x0b** | `>` | **0** (vide) | **0** | VU (ENR) ; **1× par OPÉRATION** (pas par tentative) — voir §5 |
| **0x70** | `>` | **0** (vide) | **0x7e** (13.7.8) / **0x69** (13.5 C8) — blob magic `HRLB` | VU ; **écart de version** : borner **0x7e** pour le SEP 13.7.8 visé, tolérer 0x69 si 13.5. Blob à persister côté AP |
| **0x21** | `>` | **0** (vide) | **0xc8e** | VU (C8 6/6, ENR) ; récap de fin de tentative, déclenché par notif `< TAG=0x03` |

**Opcodes hors passe à connaître (fail-closed) :**
- **0x2b** `cacheProtectedConfig` : A **4** o → B **0x20** o. Bruit de fond pré-passe (VU). À tolérer.
- **0x1e** : A **0** (13.5 C11 uniquement) — apparaît entre `0x07` et `0x09` sur 4 tentatives C11 ; **absent en 13.7.8**.
  Garder dans les « connus », **ne pas émettre** par défaut.
- **0x27 / 0x25** (`commandStartMatch`, armement acmContext) : A **0x3c** / **0x44** o (`source: kext` @`0x9783e08`/
  `0x9783f08`). **ABSENTS d'un unlock** (VU négatif 3/3 ENR + C3 13.5). Leur présence dans un unlock = **ANOMALIE → STOP**.

Règle de porte : pour chaque opcode émis par l'AP, la charge doit faire **exactement** la taille de la colonne « A »
(0 quand « vide ») ; toute réponse B dont la taille sort des bornes ci-dessus → **STOP fail-closed**. Un opcode absent
de cette table (ou 0x27/0x25 dans un unlock) → **STOP**.

---

## 2. STRUCTURE du `0x06` (`_lastImageProcessingParams`) — prouver qu'une SONDE ne porte AUCUN contexte d'autorisation

Source : `messages.md` l.1093 (`source: kext` 13.7.8, construit par `asyncCaptureHandler@0x9785f10`), recoupé
`messages.md` l.579 (C8 13.5, VU trace), `native_enroll_sensor.md` §3. Offsets dans la **charge** (buffer A, après l'en-tête 0x1c).

| offset | taille | rôle | valeur attendue pour une SONDE SANS autorisation |
|---|---|---|---|
| `+0x00` | u32 | **matchFlags** | drapeau ; **0x89** VU en unlock macOS (bit0, bit3, bit7). **Sonde auto-match = bit3 à 0** (pas de jeton) ; `source: kext` « auto-match → matchFlags=0, pas de jeton » |
| `+0x04` | u8 | **postpone** | drapeau, dépend de la session |
| `+0x05` | u8 | **chargerOn** | drapeau, dépend de la session |
| `+0x07` | u8 | **firstImage** | drapeau (C8 : =1 ssi `+0x48`/compteur d'abandons =0) |
| `+0x08` | u8 | **lastImageEnroll** | drapeau (enrôlement) |
| `+0x09` | u8 | **lastImageMatch** | drapeau (match) |
| `+0x01..+0x3f` (hors drapeaux ci-dessus) | — | octets de remplissage / réservés | **nuls en l'absence de contexte** (VU : seuls les champs nommés non nuls) |
| `+0x40` | u64 | **handle / champ de session** | **dépend de la session** : VU 13.5 variable par tentative, **recopié dans la réponse 0x07 à +0x44** ; **PAS** un contexte d'autorisation |
| `+0x48` | — | **assessment** / compteur d'abandons | dépend de la session (C8 : nb d'abandons depuis la dernière tentative complète) |
| `+0x4c..+0x92` | — | zone réservée entre handle et champ ACM | **nul en l'absence de contexte d'autorisation** (DÉDUIT : non décrite côté kext ; `native_enroll` §3 l'englobe dans « contexte ACM / nonce par-verrou » +0x4c..+0xa6) |
| `+0x93` | u32 | **longueur du contexte ACM** | **0** pour une sonde sans autorisation (⇒ pas de bloc à +0x97) |
| `+0x97..+0xa6` | 16 o | **jeton ACM** (contexte d'autorisation) | **ABSENT** pour une sonde : si `+0x93`=0 et total=0x97, il n'y a **pas** ces 16 o |

**Règle de porte pour une sonde « sans autorisation » (ce que tu veux PROUVER, pas fabriquer) :**
1. `total` (en-tête `+0x04`) = **0x97** exactement (⇒ **pas** de bloc optionnel de 16 o en fin ; `0xa7` = avec jeton).
2. `+0x93` (u32 longueur ACM) = **0**.
3. zone `+0x4c..+0x96` = **tout à zéro** (aucun nonce / contexte d'autorisation embarqué).
4. `matchFlags +0x00` bit3 = **0**.

Si ces 4 conditions tiennent, la sonde **ne transporte aucun contexte d'autorisation** (VU/DÉDUIT). Inversement, une
charge **0xa7** (ou `+0x93`≠0, ou `+0x4c..` non nul) **porte** un jeton ACM 16 o → la porte la classe « avec contexte ».

> **Honnêteté version (important).** Le `0x06` d'un unlock macOS **réel** observé (ENR 13.7.8 et C8/C11 13.5) fait
> **0xa7** et porte un bloc 16 o à `+0x97` (nonce par-verrou, DÉDUIT = contexte ACM rechargé par `0x27`). Donc une
> sonde **0x97** est une forme **différente** (chemin auto-match sans jeton, `source: kext`) de ce que macOS a émis en
> trace. La porte doit accepter **les deux tailles** (0x97 et 0xa7) comme « bien formées » ; c'est la **propriété
> `+0x4c..+0x96`=0 ET `+0x93`=0 ET total=0x97** qui prouve l'ABSENCE de contexte, pas la seule validité de taille.
> **D6 reste ouvert** : l'origine/remplissage du bloc ACM (+0x97) n'est pas lue ; on sait le **détecter**, pas le forger.

---

## 3. STRUCTURE de la réponse `match_info_t` (réponse du `0x09`) — le PARSEUR de verdict

Buffer B, total **0xca2** o (VU : ENR, C8 6/6, C11 18/18). Offsets dans la charge. Seuls les champs ci-dessous sont à
lire ; le reste (~3200 o de métadonnées d'image) **ne doit PAS être décodé**.

| offset | taille | rôle | classification |
|---|---|---|---|
| `+0x00` | u32 LE | **uid du match** | **match** : uid **positif** (ENR = 0x000001f6 = uid 502 ; C8 = 0x1f5 = uid 501) ; **pas de match** : **0xffffffff** |
| `+0x04` | 16 o | **identifiant de gabarit** | **match** : non-nul (identifie le doigt) ; **pas de match** : **tout à zéro** |

Repères secondaires VU (pour détecter une réponse NON CONFORME, pas pour le verdict) :
- **pas de match** (VU C8 3/3 + C6 5/5) : `+0x04..+0x1f`=0, `+0x24` u16 = 0xffff, `+0x40..+0xbff` entièrement nul.
- **communs aux deux** : `+0x20` u32 = `0x00040c08` ; `+0xc20` u32 = 0xffffffff ; `+0xc8e` u32 = uid (0x1f5/0x1f6).
- `+0xc24` u32 = **score/distance** (DÉDUIT : succès 1–4, mauvais doigt ≥0x29 ; **pas** un booléen).

**Règle de parseur (classer en 3 états) :**
1. B n'a **pas** exactement **0xca2** o → **réponse NON CONFORME → STOP**.
2. `+0x00` = **0xffffffff** ET `+0x04..+0x13` = 0 → **PAS DE MATCH**.
3. `+0x00` = **uid positif** (non 0xffffffff) ET `+0x04` non-nul → **MATCH** (uid = `+0x00`).
4. Tout autre mélange (ex. uid positif mais `+0x04` nul, ou inverse) → **NON CONFORME → STOP** (fail-closed).

Ne **jamais** s'appuyer sur `+0xc24` pour décider match/no-match (c'est un score, pas le verdict).

---

## 3-bis. Réponse du `0x07` (`image_processing_result_full`, 0xc0 o) — utile au pilotage, pas au verdict

Buffer B, **0xc0** o (VU C8 9/9 + C6 6/6). Champs VU utiles :
- `+0x02` u16 : = 2 dans les abandons, 0 sinon (C8).
- `+0x06..+0x07` : **`01 01` = image exploitable** (→ passe au `0x09`) ; **`00 00` = acquisition insuffisante**
  (→ l'AP abandonne la tentative **ou**, 13.5 C11, émet `0x1e` puis continue). VU.
- `+0x44` : recopie du `0x06 +0x40` (handle/session).
Pour le natif 13.7.8 : lire `+0x06..+0x07` ; `01 01` → émettre `0x09`, `00 00` → relancer une tentative (`0x23`).

---

## 4. TRANSFERT DE L'IMAGE : lecture capteur (SPI) → relais `0x65` (AP→SEP)

Deux segments distincts (ne pas confondre), `source: trace` (C20, **vérifié macOS 7/7**) + `sensor_hw.md` l.95-97/§Trames,
`messages.md` l.580, `sbio_match.md` §4.

### 4.1 Capteur → AP (bus SPI)
- **Octet d'état (réponse à la trame `0x20`)** : les 9 octets qui suivent `80 20 00 10 00 00 00`. **1er octet = état** :
  `00` repos, **`07` = réponse prête**, `11` balayage/armé, `13` doigt détecté. **Longueur en attente = octets 5-6**
  (petit-boutiste). Quand une image est prête : état commence par `07`, longueur = **0x7200**. VU C20.
- **En-tête d'émission SPI générique** : `80 <cmd> <longueur 16 bits GROS-boutiste> 00 00 00` puis la charge.
  Commande d'état = `80 10 …` (7 o), demande de N octets = `80 13 …` (0x0b o, N en 32 bits petit-boutiste).
- **Lecture de l'image** : l'état annonce 0x7200 → l'AP émet `0x13` (longueur 0x7200) → reçoit 0x7200 o en **12 tranches
  de 0x980** (12 × 0x980 = 0x7200). Chaque tranche = **0x17 o d'en-tête** `80 52 NN 80 09 00 00 3a 80 00…00 22 33 15
  06 SS SS 00 09 57` + **0x969 o de corps** (chiffré capteur↔SEP, non interprété). `NN` = index de bloc, `SSSS`
  (gros-boutiste) = compteur +1 par bloc. VU C20 (messages.md l.580, 12 blocs 9/9).
- Note : 27 images lues pour 7 relayées au SEP sous macOS ; **seule la 1re image de la pose part dans `0x65`** (VU C20).

### 4.2 AP → SEP (mailbox EP 0x08, opcode `0x65`)
- L'image lue est relayée **telle quelle** par `sepTransact(opcode=0x65, ptr, longueur)` (`source: kext` @`0x9779604`,
  longueur **dynamique** = taille rendue par le capteur, **pas** une constante codée) via le cadre OOL `gt_packet_t`.
- **Total = 0x7200** o → dépasse 0x3fe4 → **2 fragments** : `TAG=0xfc` (0x3fe4 o) puis `TAG=0xfd` (0x321c o) ;
  le SEP accuse la demande du fragment suivant par `< TAG=0xfe` (B nul). ACK final `TAG=0xfc`. VU (messages.md l.580 :
  « 0x7200 en 2 morceaux 0x3fe4 + 0x321c »).
- **Relais = pur transport**, aucune crypto AP (VU, `native_enroll` §4.1). Même mécanique de fragmentation que `0x5b`.

**Règle de porte** : borner le `total` du `0x65` à **exactement 0x7200** ; refuser tout fragment dont l'offset+longueur
dépasse 0x7200, et toute longueur de morceau > 0x3fe4.

> Réserve matérielle (`sensor_hw.md`, `sbio_match.md` §4/§5) : canaux DMA SIO (0x18 émission / 0x19 réception) et
> faisabilité PIO/FIFO du contrôleur `spi2`/`spi4` sur t6001 **non vérifiés** sur ce Mac (hérités de m1n1/M1). Hors
> scope porte (c'est le segment capteur→AP), mais à savoir pour le pilote de capture.

---

## 5. ORDRE EXACT d'une passe — liste blanche ordonnée + mots spontanés bénins

### 5.1 SUCCÈS (VU ENR fen. `06_touchid_unlock`, uid 502 ; recoupe C8/C11 13.5)
```
[doigt posé]
0x23  →  0x06  →  0x65(fc) →⟨< fe⟩→ 0x65(fd) →⟨< fc ACK⟩
     →  0x07(B 0xc0 ; +0x06..07 = 01 01)  →  0x28(< TAG=0xff)
     →  0x09(B 0xca2 ; +0x00 = uid, +0x04 = id gabarit)      ← VERDICT
     →  [< EP=0x12 TAG=0x00 fffffe0a : keybag -502 OUVERT par le succès]
     →  0x1f(B 2 = 05 05)  →  0x22  →  0x0b(fin d'OPÉRATION)  →  0x70(B 0x7e, blob HRLB)
     →  [< EP=0x08 TAG=0x03 : template list]  →  0x21(B 0xc8e)
```

### 5.2 REFUS (VU ENR fen. `07_touchid_refus`, 5 tentatives)
```
une tentative :
0x23 → 0x06 → 0x65(fc)→⟨fe⟩→0x65(fd) → 0x07 → 0x28 → 0x09(B +0x00 = 0xffffffff) → 0x1f → 0x22 → 0x70 → 0x21
  (répéter depuis 0x23 ; N tentatives décidées par le SEP, 5 ici)
après la dernière : rafale < TAG=0x01 (lockState) puis  > 0x0b (commandCancel, fin d'OPÉRATION, 1×)
  AUCUNE notif keybag < TAG=0x00 fffffe0a (le keybag reste FERMÉ).
```

Différences d'ordre à coder (VU) :
- **0x0b = 1× par OPÉRATION**, jamais par tentative (succès : juste après le verdict ; refus : seulement à la toute fin).
- **0x70 + 0x21** = **à chaque tentative** (succès comme refus).
- **Succès = 1 verdict `0x09`** ; **refus = N verdicts `0x09`** (retries décidés par le SEP, pas un compteur AP).
- **13.5 (C11)** : un `0x1e` peut s'intercaler entre `0x07` et `0x09` (4 tentatives) ; **absent en 13.7.8**.

### 5.3 Mots spontanés SEP→AP BÉNINS à tolérer (ne JAMAIS traiter en « inconnu → STOP »)
| mot | EP | moment | rôle | statut |
|---|---|---|---|---|
| `< TAG=0xfe` (sur 0x65) | 0x08 | pendant l'image | « envoie le fragment suivant » (mécanique GT), B nul | VU |
| `< TAG=0x01` lockState | 0x08 et 0x12 | avant/pendant/fin | état de verrou keybag (`+0x00 userID`, `+0x04 u16 lockState` ; **bit2 = blocage bio**, `source: kext` l.1087) ; **état, pas erreur** | VU |
| `< TAG=0x02` nb gabarits | 0x08 | autour de la passe | nombre de gabarits bio de l'uid (`source: kext` l.1088) | VU |
| `< TAG=0x03` template list | 0x08 | après `0x70` | réveille `0x21` ; pose `[this+0x1e4c]=1` (`source: kext` l.1089) | VU |
| `< TAG=0x00 DATA=0xfffffe0a` | **0x12** | après `0x09` succès | **ouverture du keybag -502** (déclenchée par le verdict positif) ; **absente au refus** | VU |

### 5.4 Pré-passe / négatifs (fail-closed)
- Toléré en bruit de fond : `> 0x2b` (`cacheProtectedConfig`, A 4 → B 0x20).
- **Anomalie → STOP** : `0x27`/`0x25` (armement acmContext) dans un unlock — **VU négatif 3/3 ENR + C3 13.5** ; le match
  d'unlock est le chemin **auto-match** (sans acmContext sur le fil).
- Tout opcode EP 0x08 **hors** des §1/§5 (+ `0x1e` 13.5) → **STOP**. Toute réponse B hors des bornes §1 → **STOP**.

---

## Points ouverts (honnêtes)
1. **0x28** : taille de réponse exacte **INCONNUE** (jamais relevée octet-près) ; VU = présence + `TAG=0xff` bénin.
   Pour la porte : accepter une réponse **courte** à `TAG=0xff`, ne pas exiger une taille précise, mais logguer.
2. **0x70** : écart de version **0x7e (13.7.8) / 0x69 (13.5)** — borner 0x7e pour le SEP visé ; les deux portent `HRLB`.
3. **D6 — bloc ACM du 0x06 (+0x97, 16 o ; total 0xa7)** : on sait le **détecter** (§2), pas le forger ; origine non lue.
   Une sonde « sans autorisation » (§2, 4 conditions) est **détectable** mais **non prouvée acceptée** par le SEP.
4. **D2 — gating keybag** : l'unlock part keybag **verrouillé** et c'est le verdict positif qui l'ouvre (VU) ; non
   tranché si le SEP accepterait un `0x09` injecté nativement sans gabarit lié (lecture seule n'en dit rien).
5. **Image 0x65** : 0x7200 = **observation** C20 (12×0x980), pas une constante codée (le kext prend la longueur dynamique
   du capteur). La porte borne à 0x7200 car c'est la seule taille VU ; si un capteur rendait une autre taille, revoir.
6. Rien n'est `vérifié` natif : la passe entière reste à prouver sur matériel (doigt + D6 + D2), via `pending/` + Albert.
