# Enrôlement CAPTEUR (EP 0x08) — séquence octet/ordre & PLAN natif pour une session doigt

2026-12-07 — agent reverseur (ALARM, Opus 4.8, hors-ligne, lecture seule). **But** : cartographier la moitié
« capteur » de l'enrôlement Touch ID (la moitié « keystore » est déjà prouvée nativement, `sks_keybag_unlock.md`
§10/§11), pour préparer son câblage natif + une future session doigt. **Portée : protocole / séquence / format
uniquement. Aucune clé, aucun secret, aucun gabarit, aucune image, aucun octet de credential extrait.** Rien n'a été
envoyé au SEP, aucun code `driver/` modifié.

**Ceci est une SYNTHÈSE de l'existant** (directive Albert « ne pas réinventer ») + quelques faits re-VU directement
dans la trace pour ancrer les chiffres. Sources :
- **trace** : `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll` (HV macOS 13.7.8, compte neuf uid 502, 1er doigt
  enrôlé avec SUCCÈS). Recoupée : `…015145…-2nd-finger`, matchs C20/C11/C8/C3/C6. `source: trace`.
- **kext** : `macos/kernel.macho` (= le kernel de la trace), bundles `AppleMesaSEPDriver`, `AppleSEPKeyStore`,
  `AppleSEPGenericTransfer`. `source: kext`.
- **docs** : `sbio_enroll.md` §10, `biometrickit_protocol.md`, `j6_enroll_match_protocol.md`, `sks_keybag_unlock.md`
  §6/§10/§11, `pivot_match_macos.md`, `messages.md` §SBIO.

Convention : **VU** = lu dans la trace (octet/offset/ordre) ou le désassemblage (adresse/immédiat) ; **DÉDUIT** =
interprété ; **INCONNU** = non tranché par ce binaire/cette trace. **Rien n'est `vérifié`** (aucun enroll capteur n'a
tourné hors macOS).

---

## 1. Séquence complète d'un enrôlement capteur réussi (EP 0x08) — VU (trace fen.04)

Cadre fil EP 0x08 : transaction mailbox `TAG=0xfc` (data) / `0xfd` (fragment suivant) / `0xff` (erreur GT) ;
**l'opcode est dans le champ TYPE** du mot mailbox (et recopié à +0x14 du `gt_packet_t`, payload à +0x1c).
`source: kext` (`AppleSEPGenericTransfer`, `biometrickit_protocol.md §c`).

### 1.1 Horodatages de la fenêtre (VU `marks.txt`)
- `04_touchid_enroll` = **1796517240.01** → `04_touchid_enroll_done` = **1796517297.68** (durée ≈ **57,7 s**).
- `0x03 commandStartEnroll` émis **AVANT** la fenêtre, à **1796517205.01** (≈ 35 s avant la 1re pose, dans la fenêtre 03
  « login compte neuf »), **ACCEPTÉ** (réponse `TAG=0xfc`, pas `0xff`). OOL requête = `003329_08_A.bin`. VU.

### 1.2 Armement (une fois, hors fenêtre doigt) — `0x03 commandStartEnroll`, VU octets
Charge `enroll_indata_v2_t` (0x44 = 68 o), lue directement dans `003329_08_A.bin` (payload à file +0x1c ; champs
« changed » du traceur = `0x20+0x2, 0x28+0x1, 0x2c+0x10`). Octets re-VU par moi (non-secrets uniquement) :

| offset struct | valeur VUE | champ |
|---|---|---|
| +0x00 | `00 00 00 00` | flags (bit 0 = seul bit lu par le kext, §kext) |
| +0x04 | `f6 01 00 00` = **502** | **userID** (= le compte neuf) |
| +0x08 | `00 00 00 00` = **0** | **usingAuthToken = 0 → CredentialSet** (PAS un AuthToken) |
| +0x0c | `10 00 00 00` = **16** | **tokenLength = 16** |
| +0x10 | 16 o **non nuls** (NON extraits) | **CredentialSet 16 o** (credential d'autorisation) |
| +0x14..+0x43 | 0 | reste (deviceGroup/uuid non peuplés ici) |

→ Le « jeton 32 o » de la struct (`token[32]`) est, **dans cet enrôlement réel**, un **CredentialSet de 16 o**
(`tokenLength=16`), pas 32. **VU.** Le kext ne lit que le bit 0 de +0x00 ; les 68 o sont relayés tels quels au SEP
(`commandStartEnroll` = pur relais, `sbio_enroll.md §4`). **source: kext.**

### 1.3 La boucle de poses (dans la fenêtre doigt) — VU (comptages re-VU par moi)
Comptage des opcodes AP→SEP (`>`) sur EP 0x08 dans `[1796517240,0 ; 1796517297,7]` :

| opcode (TYPE) | n | rôle | 
|---|---|---|
| 0x23 asyncCapture | **13** | début de tentative de capture |
| 0x06 params (`_lastImageProcessingParams`) | **13** | paramètres image + **contexte ACM** (§3) |
| 0x65 image | **26** | l'image (2 frags `fc`/`fd` de 0x7200 = 13 images) |
| 0x07 résultat image | **13** | image exploitable ? |
| 0x28 GetLoggingType | **13** | logging bénin, répond `TAG 0xff` code 0x16, **non bloquant** (§kext 10.4) |
| 0x22 fin de tentative | **13** | |
| **0x08 handleEnrollment** | **7** | **plie l'image dans le gabarit** (seulement 7/13 captures acceptées) |
| 0x6c PrepareSaveCatacomb | **7** | export du sous-gabarit (blob LTFC, §4) |
| 0x70 SaveBioLockoutRecord | **7** | lockout à persister |
| 0x37 ConfirmSaveCatacomb | 6 | |
| 0x09 handleMatch (auto-vérif) | 6 | le SEP re-matche le doigt frais (verdict uid 502) |
| 0x1f cacheMatchPolicy | 6 | |
| 0x27 **commandStartMatch** | **1** | **ré-arme le contexte ACM** à la frontière 6/7 (§3) |
| 0x6b/0x79/0x2b/0x39/0x33/0x36/0x54/0x7d/0x0b | 1–3 | état catacomb / topologie / finalisation |

**RÉCONCILIATION d'un écart des docs** : `sks_keybag_unlock.md §8.1` disait « 7 passes », `sbio_enroll.md §10.1`
disait « 13× ». **Les deux sont vrais mais comptent des choses différentes** : **13 tentatives de capture** (0x23…0x22),
dont **7 ont produit un sous-gabarit accepté** (`0x08 handleEnrollment`). La micro-séquence par capture est
`0x23 → 0x06 → 0x65(×2 frags) → 0x07 → 0x28 → [0x08 SI image exploitable] → 0x22` ; `0x08` n'est atteint que si
`0x07` juge l'image bonne. **Le nombre de poses N'EST PAS fixé par l'AP** : le SEP boucle jusqu'à ce que
`enrollment_info_t.+0xbfe` (drapeau « complete ») passe ≠ 0 (`sbio_enroll.md §7`, VU kext). **VU.**

### 1.4 Message de progression / fin — VU
- Chaque `0x08` accepté rend `enrollment_info_t` (0xc98 = 3224 o) : `+0x02` u16 = code erreur (0=OK), `+0x04` u16 =
  **progression** (barre), `+0xbfe` u32 = **COMPLETE**, `+0xc02` 16 o = identifiant d'identité. `source: kext`
  (`sbio_enroll.md §5`). Le gabarit lui-même **reste dans le SEP** ; l'AP ne reçoit que progression + code + un id.
- La **7e passe (complétante)** ne répond pas par un simple `0xfc` : rafale de notifs SEP→AP
  `< TAG 0x01/0x02 TYPE 0x04/0x01/0x15/0x00/0x08` (état keybag), puis **finalisation** :
  `0x2b 0x39 0x22 → 0x54 RequestTopologyOfTemplate → 0x6b 0x79 → 0x6c export → 0x37 0x33 0x36 → 0x70 → …` puis
  **6× auto-vérif `0x09`** (le SEP re-matche le doigt frais, verdict uid 502). `source: trace` (VU, `sbio_enroll.md §8.1`).

---

## 2. Le « jeton » : CredentialSet (0x03) vs clé keyclass 7 (kc_wrap) — DEUX objets distincts

Question centrale de la mission (« le jeton 32 o de +0x10 est-il LA clé keyclass 7 scellée par kc_wrap ? »).
**Réponse : NON — ce sont deux objets différents, à deux moments différents, sur deux endpoints différents.** VU.

| | CredentialSet du `0x03` | clé keyclass 7 du `kc_wrap` |
|---|---|---|
| endpoint | **EP 0x08** (sbio) | **EP 0x12** (SKS keystore) |
| moment | **AVANT** la 1re pose (armement) | **APRÈS** la complétion (scellement) |
| offset/op | `enroll_indata_v2_t +0x10` | `kc_wrap(0x08)` blob#1, keyclass `0x07` |
| taille | **16 o** (`tokenLength=16`, VU trace) | **32 o clair → 40 o enveloppé** (VU trace, §10.2 sks) |
| rôle | **autorisation** de démarrer l'enrôlement | **matière bio scellée** dans le keybag utilisateur |
| producteur | couche d'auth userland (ACM/LocalAuth), **validé par le SEP** | §3 ci-dessous |

- **Le CredentialSet (16 o, EP 0x08)** autorise l'entrée en mode enroll. Produit par le **processus client authentifié**
  (LocalAuthentication/ACM), **pas** par biometrickitd ni par Mesa (`biometrickit_protocol.md §A`, VU linkage). Un `0x03`
  à jeton nul est refusé `TAG 0xff` (J6a). `source: kext/userland`.
- **La clé keyclass 7 (32 o, EP 0x12)** est l'**unique écriture de secret keystore de l'enrôlement** : à la fin,
  `kc_wrap(0x08)` l'enveloppe (32→40 o) sous le keybag −502, `kc_unwrap(0x45)` la relit — **aller-retour prouvé
  octet-près** dans la trace (`sks_keybag_unlock.md §10.2`, VU). **Aucun `authentication_token_create` (0x1c) n'est
  émis dans toute la capture** → le jeton d'enrôlement **n'est PAS forgé par SKS 0x1c** (réfute `acm_token.md §0` sur ce
  matériel). `source: trace`.

**DÉDUIT (fort)** : le « jeton » côté keystore n'est pas un objet forgé ; c'est **l'emballage kc_wrap de la clé bio dans
le keybag déverrouillé** (sa seule précondition keystore = « keybag déverrouillé, classe compatible keyclass 7 »,
`sks_keybag_unlock.md §10.5`).

---

## 3. Où/comment le gabarit est scellé, et la liaison keybag — VU + DÉDUIT

Le gabarit enrôlé persiste par **deux véhicules distincts, tous deux scellés par le SEP** (`pivot_match_macos.md §2`) :

1. **Catacomb LTFC (sbio EP 0x08, 0x6c / 0x6d)** : à chaque sous-gabarit, `0x6c PrepareSaveCatacomb` **exporte** un
   blob `LTFC` **chiffré par uid**, stocké **par le démon userspace** (pas le kext), ré-importé au boot par
   `0x6d LoadCatacomb`. Tête de blob VU : magic `4c 54 46 43` « LTFC », u32 version `0x0a`, u32 uid `0x1f6`, puis haute
   entropie ; uid 502 → `0x2cb4` o, uid `0xffffffff` → `0x11c` o (catacomb global). `source: trace` + `source: kext`
   (`sks_keybag_unlock.md §8.3`, `messages.md §0x6c/0x6d`). C'est **le blob que l'AP doit persister** et re-servir en
   `0x6d` au boot.
2. **Lockers xART (EP 0x13)** : la **liaison gabarit↔keybag** (le kc_wrap keyclass 7) et le keybag utilisateur vivent
   dans l'état xART persistant ; chaque sous-gabarit déclenche un **SAVE xART** (`sbio_enroll.md §10.5`, VU trace :
   « Saving xART » TAG 0x29→0x2f à la frontière 6/7). `source: trace/kext`.

**La liaison keybag** = le `kc_wrap(keyclass 7)` de §2 : la clé bio 32 o est enveloppée **sous le keybag utilisateur
−502**, donc le déblocage bio est lié à l'ouverture du keybag. VU (`sks_keybag_unlock.md §10.2/§8.4`).

**Qui produit la clé keyclass 7 (32 o) ?** — **INCONNU / DÉDUIT.** Sur le fil EP 0x12, les 32 o **arrivent côté AP comme
entrée du `kc_wrap`** ; le kext `kc_wrap_data` est un wrapper mince qui recopie ptr/len verbatim et soumet au SEP, sans
rien générer (VU, `sks_keybag_unlock.md §10.6`). Donc la source des 32 o n'est **pas visible dans `kernel.macho`**.
DÉDUIT (par recoupement) : c'est une **clé liée à la matière bio** produite en fin d'enrôlement (sensor/SEP) et remise à
la couche keystore cliente pour scellement. **Fait matériel natif (J24, `sks_keybag_unlock.md §11`, n=1)** : en natif,
l'AP a fourni **32 o arbitraires (0x5a)** et le SEP les a **acceptés et enveloppés** (PARAM 0) sur notre keybag SYSTEM
déverrouillé SANS passcode → **le SEP ne vérifie pas la provenance des 32 o au `kc_wrap`** ; donc **l'AP/keystore-client
contrôle ces octets sur le fil**. Reste INCONNU : quelle valeur un **vrai** gabarit exige, et si le match ultérieur
dépend d'une valeur précise. `source: trace`.

**Qui produit le contexte ACM du `0x06` ?** — le `0x06` (`_lastImageProcessingParams`) est **100 % construit par l'AP**
(membre driver `[this+0x1dc8]`), mais sa partie variable (+0x4c..+0xa6, « nonce par-verrou ») est le **contexte ACM**
rechargé par `0x27 commandStartMatch` depuis l'userspace (ACM/coreauthd), **validé par le keystore SEP** (ACL liée à
`bio_catacomb_uuid` / `bio_database_hash`, anti-rejeu). Triangulation VU : le bloc est constant passes 0→6, bascule
**exactement** sur l'unique `0x27` à la frontière 6/7, re-constant 7→12 (`sbio_enroll.md §10.3`). `source: kext` + VU.

---

## 4. Côté AP natif : briques existantes vs ce qui manque

### 4.1 Déjà prouvé matériel (briques réutilisables)
| brique | statut | source |
|---|---|---|
| Boot SEPOS natif, 7 EP, store xART (ABSENT/FETCH/SAVE/ACK) | `vérifié` (n≥2) | `pivot_match_macos.md §3`, `xart_native_policy.md` |
| Chaînage cross-reboot (servir le store, 0 SAVE) | `vérifié` n=2 | `handoff.md` J7b |
| sbio 0x08 VIVANT (0x73) après seal/chaînage | `vérifié` | `verification_status.md` |
| **Init capteur complète** (0x17→0x15/0x16→0x42/0x18→patch 0x5f→params→calib 0x5b→0x63→2e passe) | `vérifié` n≥2 | `handoff.md` J5b/J5c |
| Relais capteur = **pur transport** (aucune crypto AP) | VU | `sbio_keyexchange.md §0` |
| Verdict `0x09 match_info_t` (uid à +0x00, id gabarit +0x04) parsé | `vérifié` (côté macOS) | `verification_status.md` |
| **Keybag natif maison + unlock SANS FileVault/credential** | `vérifié` n=8 | `sks_keybag_unlock.md §8/§11.1` |
| **`kc_wrap` keyclass 7 natif ACCEPTÉ** (keybag sans passcode) | `source: trace` n=1 | `sks_keybag_unlock.md §11` |
| **round-trip `kc_wrap`→`kc_unwrap` natif** (32 o rendus) | `source: trace` (commit dc19e95) | journal J25 |

### 4.2 Le relais est-il « pur transport » comme le match ?
**En partie seulement — VU.** Les opcodes de **capture** (0x23/0x65/0x07) et le **verdict** (0x09) sont du pur transport
(l'AP relaie des octets, aucune crypto AP). **MAIS l'enrôlement exige que l'AP CONSTRUISE deux champs** que le match
d'unlock n'a pas :
- le `0x03 commandStartEnroll` et ses 68 o `enroll_indata_v2_t` (userID + CredentialSet 16 o) — `commandStartEnroll`
  est un relais côté kext, mais **le contenu vient de l'userspace authentifié** (biometrickit §A) ;
- le `0x06` et le `0x27 commandStartMatch` qui recharge le **contexte ACM** (§3). Le match d'**unlock** observé est
  auto-match **sans** 0x27 (`pivot_match_macos.md §1`) ; **l'enrôlement, lui, émet un 0x27** (frontière 6/7).

Donc : **le match d'unlock = transport quasi pur ; l'enrôlement = transport + 2 champs d'autorisation à obtenir**
(CredentialSet 0x03, contexte ACM 0x06/0x27). **VU.**

### 4.3 Ce qui manque pour émettre `commandStartEnroll` et piloter les passes
1. **Un CredentialSet 16 o valide à `0x03 +0x10`** (sinon `TAG 0xff`, J6a). Produit par la couche ACM/LocalAuth après
   keybag déverrouillé. **INCONNU** : dérivable sur l'AP, ou exige l'ACM userland macOS ? (`biometrickit_protocol.md §A`,
   `acm_token.md`).
2. **Un contexte ACM** pour le `0x06`/`0x27` (ACL bio, anti-rejeu). Même source, même INCONNU.
3. **Câbler l'export catacomb `0x6c`** (persister le blob LTFC côté AP) et **router les SAVE xART** à chaque sous-gabarit
   (EP 0x13, route native déjà éprouvée) + `0x70` lockout. Protocole VU, **pas encore câblé natif** pour l'enroll.
4. **Un doigt réel** (impossible à simuler : l'image 0x65 de 0x7200 o est une empreinte vivante).

**Nuance importante levée par J24/J25** (`sks_keybag_unlock.md §11`) : la moitié **keystore** (unlock natif + kc_wrap
keyclass 7 + round-trip) est **déjà faite sans passcode ni ACM**. Le mur n'est donc **pas** le scellement keystore de la
clé bio. Le mur résiduel est : **(a)** le CredentialSet/ACM qui autorise le `0x03`/`0x06` côté **sbio**, et **(b)** le
fait qu'aucun enroll capteur n'a jamais tourné hors macOS.

---

## 5. PLAN natif pour la session doigt (DÉDUIT du protocole VU — à valider au matériel)

Prérequis (déjà `vérifié` natif) : SEPOS booté + xART frais/chaîné + **init capteur complète** + **keybag natif
déverrouillé** (§4.1).

Séquence candidate (chaque **1er run = classe neuve → go d'Albert**) :
1. **[keystore, DÉJÀ ouvert]** getcap → create_keybag → copy → make_system_keybag → `change_lock_state(0x04, cible 0)`
   → keybag déverrouillé (n=8). `vérifié`.
2. **[sbio, NEUF] `0x03 commandStartEnroll`** : `enroll_indata_v2_t` 68 o = { +0x04 userID (le nôtre), +0x08
   usingAuthToken=0, +0x0c tokenLength, +0x10 **CredentialSet** }. ⚠️ **INCONNU n°1** : d'où vient le CredentialSet en
   natif (le J6a nul → `0xff`). Premier probe possible **sans doigt** : émettre `0x03` et lire la réponse exacte
   (ack `0xfc` ? erreur `0xff` code à OOL+0x10 ?) — tranche si le SEP exige un credential pour entrer en mode enroll.
3. **[sbio, NEUF] `0x27 commandStartMatch`** pour peupler `_lastImageProcessingParams` (contexte ACM). ⚠️ **INCONNU n°2**.
4. **[DOIGT HUMAIN] boucle de poses**, ~**13 captures attendues pour ~7 sous-gabarits acceptés** (le SEP décide, pas
   l'AP) : `0x23 → 0x06 → 0x65(image réelle) → 0x07 → 0x28(bénin) → 0x08 → 0x22`, **jusqu'à `enrollment_info_t.+0xbfe =
   complete`**. Fail-closed sur tout opcode/retour hors table.
5. **[à chaque sous-gabarit]** persister catacomb (`0x6c`/`0x37`), SAVE xART (EP 0x13, éprouvé), lockout (`0x70`).
6. **[fin] kc_wrap(0x08, keyclass 7, clé bio 32 o)** sous notre keybag → **DÉJÀ prouvé accepté natif** (J24, mais avec
   32 o arbitraires, pas un vrai gabarit) + persistance catacomb LTFC finale.

### Classes neuves à prévoir (go Albert)
- **`0x03 commandStartEnroll` natif** (jamais émis accepté hors macOS) — probe sans doigt d'abord.
- **`0x27 commandStartMatch` natif** (contexte ACM).
- **Boucle de poses avec doigt** (`0x23…0x08`) — session humaine.
- **Câblage catacomb 0x6c/0x6d + SAVE xART enroll** (persistance par sous-gabarit).

### INCONNUS restants à trancher par un run
1. **Le CredentialSet 16 o du `0x03`** : dérivable sur l'AP natif, ou exige l'ACM/LocalAuth userland macOS ? **INCONNU**
   (dérivation hors EP 0x08/0x12, `biometrickit_protocol.md §A`). **C'est le verrou n°1.**
2. **Le contexte ACM du `0x06`/`0x27`** : même source, même INCONNU (verrou n°2, lié au n°1).
3. **Le SEP accepte-t-il d'entrer en mode enroll** (`0x03`) sous keybag natif, et **avec quel refus exact** si credential
   manquant ? — probe sans doigt (le moins cher). **INCONNU.**
4. **La clé bio 32 o** du kc_wrap final : une valeur arbitraire suffit-elle au **scellement** (J24 : OUI pour kc_wrap),
   mais un **match** ultérieur exige-t-il une valeur précise issue du capteur ? **INCONNU.**
5. **Persistance/chaînage** : l'état xART + catacomb produit par un enroll natif survit-il à un reboot et re-arme-t-il
   sbio ? **INCONNU** (jamais fait).

---

## 6. Points ouverts (honnêtes)
- Verrou dominant = **l'autorisation (CredentialSet/ACM)** côté sbio, PAS le transport ni le scellement keystore (ce
  dernier est désormais `source: trace` n=1 natif, §4). La dérivation du credential est **userland, hors EP 0x08/0x12** →
  non tranchable en lecture seule.
- Nombre de poses = **décidé par le SEP** (`+0xbfe`), pas par l'AP ; ~13 captures / ~7 folds observés (1 doigt, 1 run) —
  **n=1**, pas une loi.
- Le `0x1c authentication_token_create` est **absent** de toute la capture → le modèle « forge de jeton » est écarté
  sur ce matériel (VU).
- **Rien ici n'est `vérifié`** côté enroll capteur : tout est `source: trace` / `source: kext` + VU/DÉDUIT/INCONNU
  explicites. Aucun octet de secret/clé/credential/image extrait.

*Reverseur, 2026-12-07. Trace `20261206-012002`, kernel `macos/kernel.macho`. Protocole/forme uniquement.*

---

## 7. (2026-12-08) Que vaut l'erreur `code=1` du `0x03` (probe J26) — chaîne GenericTransfer décompilée

2026-12-08 — reverseur (ALARM, Opus 4.8, hors-ligne, lecture seule). But borné : décoder l'erreur `code=0x00000001`
renvoyée sur le probe J26 (`0x03 commandStartEnroll` natif, trace `logs/20261208-013915_j26-native-enroll-probe/`,
réponse `TAG 0xff TYPE 0x03`, OOL B8 +0x10 = `01 00 00 00`). `source: kext` = `macos/kernel.macho`.

### 7.1 D'où sort exactement le « 1 » — chaîne VU (décisive)
La valeur `1` est le **champ status de l'en-tête `gt_packet`** de la trame d'erreur, **renvoyé VERBATIM** par la couche
`AppleSEPGenericTransfer`, **sans aucun remappage par le kext**. Chaîne VU :
- `commandStartEnroll` (0xfffffe0009790a30) : `cbnz w0, …d1c` — si `sepTransact` (slot vtable `+0x9e0`, disc. PAC
  `0x3d75`) retourne ≠ 0, échec immédiat ; log `%s -> err:0x%x`, **retourne ce code tel quel**. **VU.**
- `transact` (0xfffffe0009947410) : après envoi (tag attendu `0xfc`), attend la réponse (`0x9948b20`, timeout 0x2710) ;
  son code retour vient du dispatch de trame. **VU.**
- `sepMessageHandler`→`0x9945880` : **table de saut sur `(tag_bits8_15 - 0xfc)`** → `0xfc`=data, `0xfd`=fragment,
  `0xfe`, **`0xff`=erreur → `0x99457cc`**. **VU.**
- `0x99457cc` (handler trame erreur) : assert `oolBufferSize > 0x1c`, puis **`ldr w0, [oolBuffer, #0x10]` → return**.
  C.-à-d. **le code = u32 lu à OOL+0x10**, inchangé. **VU.**

→ **`code=1` est la valeur d'erreur brute du firmware SEP (SEPOS/Mesa)**, pas une constante du kext. Son **nom
symbolique n'existe PAS dans `kernel.macho`** (le firmware SEP n'est pas dans ce binaire ; grep enum `kMesaError*`/
`kBioErr*` = 0 résultat). Les codes `0xe00002xx` du kext sont des **asserts locaux AVANT envoi** (device absent,
inLength>max…) — **autre espace** ; ici la trame `0xff` prouve que **le SEP a reçu le `0x03` et l'a REFUSÉ lui-même**.
(Comparaison VU : §10.4, le `0x28 GetLoggingType` reçoit pareillement `TAG 0xff` code `0x16` à OOL+0x10, toléré.)

### 7.2 `commandStartEnroll` ne teste PAS `usingAuthToken` — relais pur confirmé (VU)
Décompilé (0x9790a30) : lit **seulement** le u32 flags `+0x00` (`ldr w8,[x20]`, garde `w8&1`), puis
`sepTransact(op=3, in=struct, inLen=0x44, out=0, flag=1)`. **Aucune lecture de `+0x08 usingAuthToken` ni du token.**
Le refus `code=1` est donc **100 % une décision de politique du SEP**, pas un gating kext. **VU.**
Note format : les asserts `extEnroll->auth.tokenLength <= 32` et `!tokenLength || (tokenLength == 16)` (dans
`commandStartMatch` 0x9790d8c, voie ForExtendEnroll) **VU** imposent `tokenLength ∈ {0,16}` ; notre probe (16) **passe
la forme** → le refus n'est PAS un refus de longueur.

### 7.3 Lecture de l'erreur (INTERPRÉTÉ, honnête)
Notre probe différait de l'enroll macOS réel sur **deux** points, pas un : (i) **valeur** du CredentialSet bidon
(`J26-PROBE-NOTACM`, pas une valeur ACM-validée) ; (ii) **aucun état d'autorisation côté SEP** (pas de `verify_secret`
passcode seq~3319, pas de contexte ACM via `0x27`/`0x06` — le probe n'émet qu'un `0x03` après l'init capteur).
→ **Interprétation la plus probable : `code=1` = refus de politique d'autorisation de l'enroll-gate** (« pas de session
ACM/passcode-validée liée à cet userID pour entrer en mode enroll »), PAS un refus de forme (longueur/structure OK) ni
un gating kext. Candidat alternatif non écarté hors-ligne : un refus d'**état bio** (bio bloqué, lockState boot `0x0015`).
**Impossible de trancher `token requis` vs `token invalide` vs `état` depuis `kernel.macho` seul** : le sens de `1` est
interne au firmware SEP. INTERPRÉTÉ.

### 7.4 Conséquence pour la voie native
Le mur confirmé = **l'autorisation côté SEP du `0x03`**, forgée dans macOS par la pile ACM/keystore
(`verify_secret` passcode + contexte ACM), **absente de notre probe**. Le précédent J24 (kc_wrap keyclass 7 accepté
sans passcode, EP 0x12) montre qu'un gate PEUT céder hors ACM, mais c'était EP 0x12, **pas** l'enroll-gate sbio `0x03` —
qui, lui, a refusé (`code=1`). Prochain test utile (classe neuve → go Albert) : **re-tenter `0x03` APRÈS avoir établi un
contexte ACM/`verify_secret` côté SEP** (voir `acm_token.md` §11-§12), pour voir si `0xff code=1` → `0xfc`. **Rien ici
n'est `vérifié`.**

*Reverseur, 2026-12-08. `source: kext` = `macos/kernel.macho` (chaîne GenericTransfer décompilée). Protocole
uniquement, aucun octet de credential/secret extrait.*
