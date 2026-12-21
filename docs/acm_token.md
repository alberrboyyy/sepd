# Jeton d'enrôlement Touch ID (AuthToken / CredentialSet) — fabrication et vérification (source: kext + userland)

2026-11-23 — agent reverseur (session ALARM, Opus 4.8, capstone). **Cible** : comprendre, octet/format près, comment
est fabriqué le **jeton** que le SEP exige dans `commandStartEnroll` (sbio 0x03, 32 o à +0x10 de `enroll_indata_v2_t`),
et si un hôte Linux peut le produire. **Portée protocole/format uniquement. Aucune clé, aucun secret, aucune donnée
cryptographique extraite. Aucun code Apple copié.** Désassemblage hors-ligne, rien lancé, rien passé en `vérifié`.

**Convention** : **VU** = lu au désassemblage (adresse/symbole/immédiat) ou dans une chaîne ; **DÉDUIT** = interprété
d'après noms/structure ; **INCONNU** = non déterminé. `source: kext` (kernelcache 27.2.1
`macos/kc/26B131__MacBookPro18,4/kernelcache.release.*`, bundle `com.apple.driver.AppleSEPKeyStore`) /
`source: userland` (`biometrickitd` extrait + chaînes ; cache dyld non re-disassemblé cette session, cf. §Limites).

Réf. croisées : `docs/biometrickit_protocol.md` (§a/§A : la struct 0x03 et « biometrickitd ne fait que relayer »),
`docs/sks_protocol.md` §2 (DER, `acmh`) / §5 (chemin ACM), `docs/j6_enroll_match_protocol.md` (0x03, J6a jeton nul → `0xff`).

---

## 0. Résultat central (VU, décisif)

> ⚠️ **CORRIGÉ (2026-12-07) — ne pas s'appuyer sur la thèse ci-dessous pour le chemin d'enrôlement réel.** Voir §7 de ce
> fichier et `docs/sks_keybag_unlock.md` §10 : dans l'enrôlement RÉELLEMENT capturé (trace 20261206-012002), `authentication_token_create`
> (TAG fil 0x1c) est **absent de toute la trace** (0 occurrence). L'enrôlement côté keystore = `kc_wrap`/`kc_unwrap` scellant la
> clé bio (32 o → 40 o) dans le keybag utilisateur **déjà déverrouillé** (keyclass 7), **pas** une forge de jeton SEP. La §0 ci-dessous
> reste valable, au mieux, comme mécanisme *existant* dans le keystore, mais il n'est **pas** sur le chemin de cet enrôlement.

**Le jeton n'est PAS calculé par l'AP : il est FORGÉ PAR LE SEP.** Le keystore du noyau expose une opération IPC
dédiée `authentication_token_create` : l'AP fournit des entrées (handle de keybag + un secret), le **SEP** renvoie le
jeton (un blob opaque). Le même keystore expose `authentication_token_verify` (le SEP sait aussi **vérifier** un jeton).
→ Le jeton porte une garantie tenue par une clé que **seul le SEP détient** : il n'est **pas fabricable côté AP/Linux**.
Un hôte Linux ne peut que **le demander au SEP** après un déverrouillage keybag réussi — pas le forger hors-ligne.

Symboles VU (kernelcache 27.2.1) :
- `AppleKeyStore::authentication_token_create(unsigned long long, unsigned int, int, OSData*, OSData**)` @0xfffffe0009cc709c
- `AppleKeyStore::authentication_token_verify(unsigned long long, unsigned int, int, OSData*, unsigned int*)` @0xfffffe0009cc71f0
- builders `__ipc_authentication_token_create` @0xfffffe0009cfb52c / `__ipc_authentication_token_verify` @0xfffffe0009cdc67c
- codecs OOL `_code_ipc_authentication_token_create` @0xfffffe0009ce2644 / `_code_ipc_authentication_token_verify` @0xfffffe0009ce283c

---

## 1. Format du jeton (Q1)

### 1.1 Côté AP : un blob opaque — VU
La méthode C++ @0xcc709c (VU, désassemblée) :
1. prend l'OSData d'entrée `in` (arg4), lit `getBytesNoCopy`/`getLength` (slots vtable +0x198/+0x160) → (ptr, len) ;
2. appelle `__ipc_authentication_token_create(aks, 0, arg1_u64, arg2_u32, arg3_int, ptr, len, &outPtr, &outLen)` ;
3. au retour, enveloppe `(outPtr,outLen)` en **OSData** (via `OSData::withBytes`, @0xfffffe0009d0231c) et le pose dans
   `*arg5`. → **le jeton = ce blob de sortie `out`** ; l'AP ne lit JAMAIS sa structure interne (il le relaie tel quel).
**Donc le contenu interne du jeton (champs, nonce, horodatage, MAC) est INCONNU côté binaire AP — il est interne au SEP.**

### 1.2 Les 32 octets à +0x10 du 0x03 — VU (userland) + DÉDUIT
`biometrickit_protocol.md` §A.1 (chaîne ObjC VU) : `{?="usingAuthToken"I"tokenLength"I"token"[32C]}`. Le blob `out` de
§1.1 est posé dans ce champ `token` (≤ 32 o, longueur réelle dans `tokenLength`). **Le SEP consommateur (sbio 0x03) le
recoupe avec son état interne** : un 0x03 à jeton nul est refusé (`TAG 0xff`, J6a VU, `biometrickit_protocol.md` §c).

### 1.3 Grammaire du message OOL `authentication_token_create` — VU (codec @0xce2644)
Le codec (générique encode `w0=0` / décode `w0=1`) écrit/lit, dans le tampon OOL, via les primitives VU
`__ipc_header` (0x50 o), `__ipc_msg_process_extended_header`, `__word` (u32 LE), `__lword` (u64 LE),
`__blob` (ptr+longueur). Disposition du corps après l'en-tête IPC (offsets dans la struct contexte, VU) :

| offset ctx | primitive | rôle (hypothèse) | statut |
|---|---|---|---|
| en-tête | `__ipc_header`+ext | en-tête IPC négocié (= même que `get_capabilities`/`set_env`, `sks_protocol.md` §1.6) | VU |
| +0x50 | `__word` | **état** — doit valoir **0** pour continuer (`ldur w8,[x21,#0x50]; cbz`) | VU |
| +0x58 | `__lword` | u64 (sens INCONNU ; plausible sélecteur/version, comme ailleurs = 1) | VU (champ) |
| +0x60 | `__word` | u32 | VU (champ) |
| +0x64 | `__word` | u32 | VU (champ) |
| +0x68 / +0x70 | `__blob` | blob {ptr,len} #1 | VU (champ) |
| +0x78 / +0x80 | `__blob` | blob {ptr,len} #2 (branche d'itération) | VU (champ) |

→ Le **jeton rendu** est l'un de ces blobs (extrait par le builder, posé dans `out`). **Le sens exact de +0x58/+0x60/
+0x64 et la ventilation des deux blobs (jeton vs données annexes) restent INCONNU** (pas de capture OOL 0x12 ; les noms
ne sont pas symbolisés).

### 1.4 Codec `authentication_token_verify` — VU (@0xce283c), confirme le modèle crée/vérifie
Mêmes primitives ; corps = état(+0x50, must=0) + u64(+0x58) + u32(+0x60) + u32(+0x64) + **blob(+0x68/+0x70) = le jeton à
vérifier** + **u32(+0x74) = résultat**. → le SEP reçoit un jeton et rend un verdict. **Ceci prouve que le jeton est une
valeur contrôlée par le SEP** (il la régénère/recompare en interne), pas une structure que l'AP valide.

---

## 2. Production du jeton (Q2)

### 2.1 Qui appelle, avec quoi — VU (dispatch userclient)
`authentication_token_create` (C++) est atteint **uniquement** par le dispatch `external method` de
`AppleKeyStoreUserClient` (fonction @0xfffffe0009cd0844, site d'appel @0xfffffe0009cd26a0 — `callers` VU). Au site :
- **Entitlement exigé (VU)** : la branche vérifie la chaîne **`com.apple.keystore.auth-token`**
  (@0xfffffe000770e2dc, via `copyClientEntitlement`-like @0xfffffe0009ccba00) **avant** de router vers cette op.
  → **seul un process portant `com.apple.keystore.auth-token` peut faire forger un AuthToken** (= coreauthd, DÉDUIT).
Signature VU : `authentication_token_create(this, u64 arg1, u32 arg2, int arg3, OSData* arg4, OSData** arg5)` (le `this`
n'est pas utilisé : l'objet keystore vient d'un singleton global, VU @0xcc70d0). Affectation des args au site de dispatch
(VU, désassemblé) :
- **arg2 (u32) = le handle de keybag du process appelant** : résolu par
  `AppleKeyStoreUserClient::effective_bag_handle_actual(uint,int,int*)` @0xfffffe0009ccfd20 (VU ; appelé avec le
  sélecteur `0x26` et `input[0]`, écrit le handle dans une variable, relue en `w2`). → le jeton est **rattaché à un
  keybag** ; sa création présuppose un keybag chargé pour le process (DÉDUIT : et déverrouillé, le SEP étant seul juge —
  cf. §3).
- **arg4 (OSData) = un SECRET** : construit par `AppleKeyStoreHelper::secretFromInput(u64,u64)` @0xfffffe0009cedd30
  (VU) à partir du blob d'entrée userspace (`input+0x10` ptr, `input+0x18` len), borné (copie ≤ 0x1000 o, VU). → l'AP
  passe au SEP **un credential/secret** (dérivé du code côté userland), pas le jeton tout fait.
- arg1 (u64) = une valeur sauvée plus haut dans le dispatch (`[sp+0xc8]` ; session/contexte — sens précis INCONNU) ;
  arg3 (int) = `input[8]` (sélecteur/flag du client, sens précis INCONNU).

### 2.2 D'où vient le secret : la couche ACM/LocalAuthentication (userland) — VU (linkage) + DÉDUIT
`biometrickitd` ne parle pas au keystore (VU, `biometrickit_protocol.md` §A.3). Le process qui tient l'entitlement
`com.apple.keystore.auth-token` et un contexte d'auth est **coreauthd** (LocalAuthentication / CoreAuthentication). Il :
1. obtient un **credential passcode** (saisie de code) et déverrouille le keybag (EP 0x12, `sks_protocol.md` §4) ;
2. appelle le userclient keystore `authentication_token_create` → le **SEP** forge l'AuthToken ;
3. le remet au client qui le place dans `BKOptionEnrollWithAuthToken` → `biometrickitd` relaie dans `enroll_indata_v2_t`.

### 2.3 Rôle du handle `acmh` (Q2) — VU (vocabulaire) + DÉDUIT
`acmh` (acm_handle, DER code §2 de `sks_protocol.md`) est le **handle d'un contexte ACM** (Access Control Manager). Le
noyau héberge le sous-système **AppleCredentialManager** (symboles VU : `_LibCall_ACMContextCreate`,
`…CreateWithExternalForm`, `…LoadFromImage`, `_Exec_ACMContextCredentialGetProperty`, `ACMRMIOState`) — un pont RMIO
vers coreauthd. Le contexte ACM porte un **ACL** dont la grammaire DER est VU (constantes `___acm_der_key_*`
@0xfffffe00074511c0…) :
- **contraintes** : `policy, kofn, user_passcode, user_passcode_not_set, bio, access_groups, payment_pin, btn, watch,
  capture, secure_state, idv, ap, key_ref, sip` ;
- **paramètres** : `credential_max_age, global_credential_max_age, kofn(_optional), credential_max_usage_count,
  max_operation_count, bio_apps, bio_catacomb_uuid, bio_database_hash, bio_uuids, bio_type, require_passcode,
  btn_max_prearm_age, sec_lvl, bio_continuity_unlock_max_age, up_offwrist(_acc), idv_access` ;
- **ops** : `op_default_acl, op_osgn, op_ocdg, op_oacl`.

DÉDUIT : dans un `perform_operation` keychain, `acmh` dit au SEP « cet appel est couvert par ce contexte ACM », et le
SEP évalue l'ACL (passcode/bio). Pour l'**enrôlement**, le même socle d'auth (keybag déverrouillé + credential) est ce
qui autorise `authentication_token_create`.

---

## 3. Comment le SEP vérifie (Q3)

- **Signé/vérifié par le SEP — VU (structure)** : l'existence conjointe de `authentication_token_create` **et**
  `authentication_token_verify` (deux ops IPC SEP, VU) montre que le jeton est une valeur dont **le SEP tient la clé** :
  il la forge et la revérifie. Un AP/Linux ne peut pas reproduire la valeur sans cette clé → **non forgeable hors SEP**.
  (La nature exacte — MAC symétrique scellé vs signature — est INCONNUE : interne au SEP, hors binaire AP.)
- **Liaison / anti-rejeu — DÉDUIT (depuis le vocabulaire ACL VU)** : les paramètres ACL
  `credential_max_age` / `global_credential_max_age` (fraîcheur, borne temporelle), `credential_max_usage_count` /
  `max_operation_count` (nombre d'usages), et surtout `bio_catacomb_uuid` + `bio_database_hash` + `bio_uuids`
  (liaison à **une base biométrique précise**) indiquent qu'un jeton/credential est **borné dans le temps, en usage, et
  lié à l'état de la base bio**. → un jeton capturé est **vraisemblablement non rejouable** (expire ; lié au catacomb/
  hash de la base enrôlée). Détail octet : INCONNU (pas de capture OOL 0x12 ; ACL évaluée dans le SEP).
- **Côté sbio** : le SEP refuse un 0x03 à jeton nul/invalide (`TAG 0xff`, J6a VU) — il valide avant d'entrer en enroll.

---

## 4. CredentialSet (Q4) — l'autre forme acceptée

- **VU (userland)** : `usingAuthToken=0` sélectionne un **CredentialSet** ; chaînes `forCredentialSet`,
  `!operation.forCredentialSet`, options `BKOptionEnrollWithCredentialSet` / `BKOptionAuthWithCredentialSet` /
  `BKOptionMatchCredentialSetForExtendEnrollment` (VU, `biometrickit_protocol.md` §A.2). Entitlements keybag de
  biometrickitd : `com.apple.keystore.sik.access`, `com.apple.keystore.device`.
- **DÉDUIT** : le CredentialSet est du **matériel de credential du keybag/keystore** (ensemble de credentials ACM d'une
  session authentifiée), alternative à l'AuthToken. Il **n'est pas plus simple à produire** : il dépend du même socle
  (keybag déverrouillé + credential passcode). Il n'allège donc **pas** le mur.
- **INCONNU** : sa construction octet-près (coreauthd/LocalAuthentication, non re-disassemblés cette session) et s'il
  est, lui aussi, scellé par le SEP ou simplement une collection de credentials transmise au SEP pour évaluation.

---

## 5. VERDICT (Q5) — un hôte Linux peut-il produire un 0x03 acceptable ?

**NON en local (forge hors-ligne impossible) ; OUI seulement en le FAISANT FORGER PAR LE SEP, ce qui exige d'abord le
déverrouillage keybag.** Le mur, précis :

1. **Le jeton est forgé et scellé par le SEP** (`authentication_token_create`, VU) avec une clé que seul le SEP détient,
   et vérifié par le SEP (`authentication_token_verify`, VU). → **aucun octet de jeton valide ne peut être calculé sur
   l'AP/Linux.** (C'est le mur dur, différent d'un simple format à remplir.)
2. **La forge exige en entrée** (VU) : (a) l'entitlement `com.apple.keystore.auth-token` sur le chemin userclient ;
   (b) un **handle de keybag** du process (`effective_bag_handle_actual`) — donc un **keybag chargé/déverrouillé** ;
   (c) un **secret/credential** (`secretFromInput`) dérivé d'une **saisie de code** côté ACM/LocalAuthentication.
3. **Anti-rejeu probable** (DÉDUIT, §3) : fraîcheur (`credential_max_age`) + liaison à la base bio
   (`bio_catacomb_uuid`/`bio_database_hash`) → on ne peut pas capturer un jeton macOS et le rejouer indéfiniment sur un
   autre état.

**Ordre logique imposé pour Linux (confirme `sks_protocol.md` §5) :**
`ouvrir EP 0x12 (sks)` → `négocier l'en-tête IPC (get_capabilities)` → `déverrouiller / créer un keybag (verify_secret /
fv_unwrap_vek, le passcode)` → `faire forger un AuthToken par le SEP via authentication_token_create` → **seulement
alors** `sbio 0x03` avec ce jeton. **Le préalable bloquant est le déverrouillage du keybag du lot keystore** — la route
native n'a jamais ouvert 0x12 en écriture. Le jeton n'est donc pas « un format à deviner » : c'est **une sortie du SEP
conditionnée à un unlock keybag réussi**.

**INCERTAIN** (à trancher seulement sur matériel, jamais en lecture seule) : si l'op `authentication_token_create` peut
être émise **brute sur EP 0x12** (son OOL utilise le **même en-tête IPC négocié** que `get_capabilities` — le mur
d'en-tête de `sks_protocol.md` §1.6), ou si elle dépend d'états ACM internes posés uniquement par le chemin
userclient/coreauthd. Les entrées exactes (arg2/arg3, forme du secret) ne sont pas capturées (pas de trace OOL 0x12).

---

## 6. Points ouverts / Limites honnêtes

- **TAG fil (EP 0x12) de create/verify = INCONNU.** Table d'ops IPC VU (base `0xfffffe0008295290`, stride `0x50`,
  `_get_process_table` @0xfffffe0009cde074) ; create (0xce2644) et verify (0xce283c) **ne sont pas** des codecs de code
  top-level de cette table (dispatch via une op générique ou sous-dispatch non résolu). Pas de capture OOL 0x12 non plus.
- **Structure interne du jeton = INCONNU** (opaque côté AP ; interne SEP). Sens de +0x58/+0x60/+0x64 et des deux blobs
  du codec = INCONNU.
- **Userland profond non re-disassemblé cette session** : `coreauthd` / `CoreAuthentication` / `LocalAuthentication`
  sont dans le **cache dyld compressé** (`macos/extract/dsc/**`, type decmpfs) ; `apfs-fuse` et `ipsw` ont été **effacés
  au reboot** (scratchpad volatil) et n'ont pas été reconstruits ici. Le linkage userland est donc repris de
  `biometrickit_protocol.md` §A (VU) + chaînes de `biometrickitd` (VU) ; la fabrication octet-près du secret/ACL côté
  coreauthd reste à faire (remonter apfs-fuse/ipsw).
- **Nonce/session exacts = INCONNU** : l'anti-rejeu est DÉDUIT du vocabulaire ACL, pas lu dans un flux.
- Rien ici n'est `vérifié` (statut matériel) : tout fait binaire est `source: kext`/`source: userland`.

---

## 7. (2026-12-06) Recoupement OOL capturé : token+ACM tels qu'émis — corrige §0 (source: kext + VU trace)

2026-12-06 — reverseur (Opus 4.8, capstone). **Nouveauté décisive** : la trace
`traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll` a **capturé l'OOL EP 0x08 ET EP 0x12** (répertoire
`sep.log.ool/`, fichiers `<seq>_<ep>_<A|B>.bin` ; `seq` = n° du message mailbox = index(0-based)+1). **C'est la première
fois que le contenu OOL 0x12 est lisible** (les §0-6 et `sks_protocol.md` disaient « OOL 0x12 jamais capturé »). J'ai donc
pu recouper, octet près, ce que §0 ne faisait que déduire — et le résultat **corrige la thèse « le token est forgé par le
SEP via `authentication_token_create` »** pour le chemin réellement emprunté par cet enrôlement.
**Portée : FORME uniquement. Tout blob sensible (token, secret, clé, UUID, contexte ACM) est masqué (seul un hash
tronqué/une longueur est noté). Aucun octet de secret extrait.** Convention VU/INTERPRÉTÉ/INCONNU.

### 7.1 Ce qui N'EST PAS émis — VU (trace entière)
- **`authentication_token_create` (TAG fil 0x1c) est ABSENT de toute la trace** (0 occurrence de `EP=0x12 TAG=0x1c`,
  tous marks confondus : login, création de compte, enroll, unlock, refus). Le mapping TAG 0x1c = `authentication_token_create`
  est VU (table `_get_process_table`, `sks_ipc_negotiation.md` §2). → **Le chemin CredentialSet (`usingAuthToken=0`,
  le cas réel de cet enrôlement) ne fait PAS forger de jeton par le keystore.** La thèse §0 vaut, au mieux, pour le
  chemin `usingAuthToken=1` (non exercé ici) ; elle ne décrit pas la production du CredentialSet.
- **`ACMContextCreate` n'est PAS une op EP 0x12.** Désassemblage de `_LibCall_ACMContextCreate`
  (@0xfffffe00092fabc8, bundle **`com.apple.driver.AppleCredentialManager`**, VU) : il invoque un transport RMIO
  (`blraa x24,x17` disc `0xc82`, sélecteur `w1=0x24`) et renvoie un `ACMHandleWithPayload` (chaîne VU). C'est donc une
  op du **SEP endpoint `scrd` (EP 0x0a)**, pas du keystore `sks` (EP 0x12). Son OOL **n'a pas été capturé** (tracer
  `ool=on(eps=0x08,0x12)`) → **forme octet du contexte ACM = toujours INCONNUE côté fil.** Ce qui est VU : les ops
  `scrd` encadrent l'enroll (TAG mailbox `0x01`, TYPE = sélecteur RMIO) ; 212 requêtes `scrd` TAG 0x01 sur la trace.

### 7.2 D'où vient réellement le CredentialSet (le token 16 o du 0x03) — VU (trace, recoupement d'octets)
Le token 16 o de `enroll_indata_v2_t` (+0x10, sbio 0x03, seq 3329, userID 502, `usingAuthToken=0`, `tokenLength=16`) a
été recherché (par **égalité d'octets**, jamais imprimé) dans tout l'OOL capturé. **Il apparaît exactement là** (VU) :

| seq | ts | EP | op | offset | rôle |
|---|---|---|---|---|---|
| 3319 | 1796517204.9 | 0x12 | **`verify_secret` (TAG 0x21)**, requête | +0x74 | **blob #2 de la requête verify_secret** |
| 3329 | 1796517205.0 | 0x08 | **`commandStartEnroll` (0x03)** | +0x2c (=gt +0x1c+0x10) | champ `token`/CredentialSet |
| 3536 | 1796517271.1 | 0x08 | **`commandStartMatch` (0x27)** | +0x38 | dans le **contexte ACM** passé par 0x27 |
| 3556,3576,3596,… | enroll | 0x08 | **0x06** (`_lastImageProcessingParams`) | +0xb3 | dans le **bloc contexte ACM** (+0x4c.., cf. `sbio_enroll.md` §10.3) |

→ **Il n'y a qu'UN seul credential de 16 o**, et c'est l'AP (coreauthd/ACM) qui le détient : il est **présenté au
keystore** (blob #2 de `verify_secret`), **recopié tel quel** dans le CredentialSet du 0x03, et **embarqué dans le
contexte ACM** véhiculé par 0x27 puis 0x06. **Du point de vue du keystore (EP 0x12), c'est une ENTRÉE, pas une sortie** :
il n'apparaît dans **aucune réponse** `<` (la réponse de `verify_secret`, seq 3320, = en-tête + état, 0x60 o, sans token).
Son origine amont (scrd/`ACMCredentialCreate` @0x92fc690, ou génération locale coreauthd) **n'est pas tracée** (OOL scrd
absent) → **INTERPRÉTÉ** ; ce qui est **VU** = c'est un input AP commun à verify_secret + 0x03 + contexte ACM.

### 7.3 `verify_secret` (TAG 0x21) — forme VU (le vrai point d'unlock+credential)
Requête seq 3319 (`DATA=0x008c…`, 0x8c o), corps après l'en-tête IPC générique de 0x54 o (en-tête v2 ; digest/ts/proc
masqués) — **VU** :

| offset | champ | valeur VUE | statut |
|---|---|---|---|
| +0x54 | champ d'op | **1** (≠ l'état 0 des autres ops ; sens op-propre) | VU |
| +0x58 | u64 session/req-id | `0x2db5b3bb_4fa8e8d9` (octets hauts constants dans la session, octets bas **monotones** par requête) | VU valeur ; INTERPRÉTÉ = handle de session + compteur |
| +0x60 | u32 handle keybag | **`0xfffffe0a` = −502** (keybag de session de l'userID 502) | VU |
| +0x64 | blob #1 | **len 0x6 (6 o)**, MASQUÉ = **secret à vérifier** (dérivé du code/passcode — INTERPRÉTÉ) | VU forme |
| +0x70 | blob #2 | **len 0x10 (16 o)**, MASQUÉ = **le credential/token** (= CredentialSet du 0x03) | VU forme |
| +0x84 | u32 ×2 | 0, 0 | VU |

Réponse seq 3320 (0x60 o) = en-tête + champ d'op (1) + zéros → **acceptation, aucun token rendu**. **VU.**

### 7.4 Le reste du trafic EP 0x12 de l'enroll = session trousseau (keychain) — forme VU
Toutes ces ops partagent le préfixe de corps `{+0x54 état 0 ; +0x58 u64 session ; +0x60 handle keybag −502}`
puis des champs propres (VU) :

| op (TAG) | requête (forme VU) | réponse (forme VU) | lecture |
|---|---|---|---|
| `copy_keybag_uuid` (0x06) | préfixe seul | blob[0x10] = **UUID keybag** (constant `d9aa16a0…` sur toute la trace, MASQUÉ) | identité du keybag user (16 o), ≠ le token |
| `kc_wrap` (0x08) | +0x64 u32 classe=**7** + blob[0x20]=clé 32 o (MASQUÉ) + blob[0] vide | blob[0x28]=**40 o enveloppés** + u32 classe=7 | wrap AES (32→40) d'items trousseau sous le keybag user |
| `kc_unwrap` (0x45) | +0x64 blob[0x7]=contexte 7 o (MASQUÉ) + blob ~0x28=blob enveloppé | blob[0x20]=clé 32 o + blob[0x10]=16 o annexes (MASQUÉS) | unwrap inverse (40→32) |
| `get_device_state` (0x19) | préfixe court (0x68) | 0xd8 (état keybag/verrou) | polling d'état, le plus fréquent |

→ Ce bloc est l'**activité trousseau normale de securityd/coreauthd** qui accompagne la création du credential bio
**après** l'unlock keybag ; ce n'est **pas** une forge de jeton.

### 7.5 Séquence ORDONNÉE réelle (AP→SEP) pour obtenir l'autorisation d'enroll — VU (trace)
```
  (keybag déjà déverrouillé : prérequis, cf. l'autre reverse ; passcode credential posé AVANT)
  EP 0x12  get_device_state (0x19)                     poll d'état
  EP 0x12  verify_secret (0x21)   req{ handle=-502, secret[6o], credential[16o] }  → resp état-only   [VU]
  EP 0x0a  scrd RMIO (TAG 0x01)   (ACMContextCreate/…, OOL NON capturé)            → ACMHandleWithPayload [VU présence]
  EP 0x08  sbio 0x03 commandStartEnroll  enroll_indata{ userID=502, usingAuthToken=0, tokenLength=16, token=credential[16o] }  [VU]
  EP 0x08  sbio 0x27 commandStartMatch   matchInit.acmContext (contient le credential[16o])            [VU]
  … boucle de poses : 0x23→0x06(acmContext)→0x65→0x07→0x28→0x08→0x22 …
```

### 7.6 Ce qu'un driver natif doit fournir / ce que le SEP rend — synthèse
- **À fournir (entrées AP)** : (a) un **handle keybag de session** (ici −502, attribué par le SEP à l'unlock — **non
  reproductible en dur**) ; (b) un **u64 de session/req-id** (idem, attribué à l'ouverture de session) ; (c) le **secret
  6 o** (dérivé du passcode) pour `verify_secret` ; (d) **le credential 16 o** (CredentialSet), que l'AP détient depuis
  la couche ACM/coreauthd (origine scrd/local — opaque ici), à placer **identiquement** dans `verify_secret` blob #2, le
  CredentialSet du 0x03, et le contexte ACM des 0x27/0x06.
- **Ce que le SEP rend d'exploitable** : sur EP 0x12, **rien de neuf** pour le token — `verify_secret` ne renvoie qu'un
  **état** (accepté). L'UUID keybag (0x06) et les wraps (0x08/0x45) sont du trousseau. **Le contexte ACM externe** est
  rendu par **scrd (EP 0x0a)**, forme non capturée.
- **Correspondance 0x03/0x27** : le même credential 16 o VU dans `verify_secret` = le `token` du 0x03 = le fragment
  intégré au contexte ACM des 0x27/0x06. **Un seul objet à obtenir**, pas deux (pas de jeton + ACM séparés sur 0x12).

### 7.7 VU vs INTERPRÉTÉ vs opaque (honnêteté)
- **VU (trace)** : absence totale de 0x1c ; le credential 16 o = input partagé verify_secret↔0x03↔ACM ; formes
  de `verify_secret`/`kc_wrap`/`kc_unwrap`/`copy_keybag_uuid`/`get_device_state` ; handle keybag −502 ; u64 session.
- **VU (kext)** : `ACMContextCreate`/`ACMCredentialCreate` vivent dans `AppleCredentialManager` (transport RMIO, EP 0x0a
  `scrd`), pas dans le keystore.
- **INTERPRÉTÉ** : rôle secret-6o = passcode ; u64 = session+compteur ; origine amont du credential 16 o (scrd/coreauthd).
- **OPAQUE / pilotable** : la **forme octet du contexte ACM** (OOL scrd non capturé) et la **fabrication du credential
  16 o** restent opaques — mais **pilotables** une fois la session keystore ouverte et le keybag déverrouillé (prérequis
  traité par l'autre reverse). Le mur n'est donc **pas** « forger un jeton SEP » (il n'y en a pas sur 0x12 pour ce
  chemin) ; c'est **obtenir le credential 16 o de la couche ACM et ouvrir une session keystore déverrouillée**.
- **INCONNU** : capter l'OOL `scrd` (EP 0x0a) trancherait la forme du contexte ACM ; une trace avec `eps=…,0x0a` le
  donnerait (lecture seule). Rien ici n'est `vérifié` (binaire + trace hors-ligne).

*Reverseur, 2026-12-06. `source: kext` = `macos/kernel.macho` ; VU trace = `20261206-012002_…-enroll` (OOL inclus).
Aucune clé/secret/credential/UUID/octet de contexte ACM extrait — formes et hashes tronqués uniquement.*

---

## 8. (2026-12-06) libACM désassemblé : construction credential + forme ACM + protocole scrd — le DFU n'est PAS requis pour la FORME (source: kext)

2026-12-06 — reverseur (Opus 4.8, capstone). **Cible** : coreauthd / `AppleCredentialManager`. Le journal 2026-12-06
concluait « forme octet du contexte ACM inconnue → DFU + capture OOL scrd obligatoire ». **Ce reverse corrige ce point** :
le code **libACM est entièrement présent et symbolisé dans `macos/kernel.macho`** (kext `com.apple.driver.AppleCredentialManager` :
les `_LibCall_*` = côté AP/client, les `_Exec_*`/`ProcessRawCommand` = côté SEP/serveur, les `_LibSer_*` = codec fil ;
la lib est partagée AP↔SEP, donc les deux faces sont lisibles). coreauthd (`macos/extract/daemons_27.2.1/coreauthd`,
slice arm64e) embarque **statiquement** cette lib (chaînes `AppleCredentialManager_ClientLibs/common/LibSerialization.c`,
`LibCallBlock.c`, `CommonUtil.c`) mais est strippé — la logique haute (origine du credential) est dans le cache dyld
(`LocalAuthenticationCredentialServices`), non désassemblée ici. **Portée FORME uniquement ; aucun octet de secret/
credential/clé/entropie extrait.** Convention VU/INTERPRÉTÉ/INCONNU. `source: kext` = `macos/kernel.macho`.
⚠️ Version : kernel = 26B131 (cache dyld même build) ; capture = 13.7.8 ; la STRUCTURE libACM est stable mais à revérifier.

### 8.1 Credential 16 o — construit LOCALEMENT par l'AP (VU, décisif pour Q1)
- `_LibCall_ACMCredentialCreate` @0xfffffe00092fc690 = **stub local** (`bti c ; b 0xfffffe00092c57ec` = tail-call vers un
  allocateur) — **aucun aller-retour SEP** (pas de `blraa`/RMIO). Le credential est un **objet mémoire AP**.
- `_LibCall_ACMCredentialSetProperty` @0xfffffe00092fc6f8 (VU) : dispatch sur l'ID de propriété (w1). Branche
  **propriété `0x64`** : exige **longueur = 0x10 (16 o)** (`cmp x20,#0x10 ; b.ne err`), lit un **type** à `[cred+0]`
  (valeurs 1/3/8), pose `len=0x10` à `[cred+0x64]` et **copie les 16 octets bruts à `[cred+0x68]`** — **aucune
  dérivation/crypto** dans le setter ; les 16 o viennent **verbatim de l'appelant**. **VU.**
- Donc : le credential 16 o est **100 % côté AP** (objet créé + valeur posée localement) ; il n'apparaît dans **aucune
  réponse SEP** (recoupe §7.2 : c'est une ENTRÉE). Types VU (chaînes coreauthd) : `ACMCredentialDataAP`,
  `…PasscodeValidated`, `…PasscodeValidated2`, `…BiometryMatched`, `…Signature` ; primitives `generateRandom`,
  `crypto_generateRandomSaltLazily`.
- **VERDICT Q1 — AP OUI.** La valeur 16 o est détenue/posée par l'AP, **jamais forgée par le SEP**. Son origine exacte
  (nonce aléatoire local vs valeur liée à la validation passcode) est **INTERPRÉTÉE** (type `…DataAP`/`…PasscodeValidated`
  + présence de `generateRandom` ⇒ très probablement un **identifiant de session généré par l'AP**, distinct du secret
  6 o passcode de `verify_secret` blob#1, cf. §7.3) ; la preuve octet de l'origine est dans
  `LocalAuthenticationCredentialServices` (cache dyld, non désassemblé). Dans TOUS les cas de figure, l'AP peut produire
  cette valeur — rien ne la conditionne à une sortie SEP.

### 8.2 Contexte ACM — handle MINTÉ PAR LE SEP via scrd, forme externe SÉRIALISÉE PAR L'AP (VU, Q2)
- `_LibCall_ACMContextCreate` @0xfffffe00092fabc8 (VU) : fait un **appel RMIO** au transport (`blraa x24,x17`,
  **sélecteur `w1=0x24`**, PAC disc `0xc82` ; `w4=0`, pas d'entrée), **fallback sélecteur `w1=1`** si le premier rend
  `kACMErrorBadParameter`. La **réponse** (taille vérifiée = 0x15=21 o pour sel 0x24, 0x11=17 o pour sel 1) est un
  **`ACMHandleWithPayload`** : **16 octets de handle** (`ldr q0,[resp+0] ; str q0,[handle]`) **+ u32** (`ldur w8,[resp+0x11]
  ; str w8,[handle+0x10]`) + 1 octet d'état. Soit un **handle opaque de 20 o (0x14)**. → **le contexte est créé DANS le
  SEP ; l'AP reçoit seulement un handle.** VU (asserts `*outSize >= sizeof(ACMCmdResponse_ContextCreate)`,
  `inDataSize == sizeof(ACMHandle)`).
- `_LibCall_ACMContexAddCredentialWithScope` @0xfffffe00092fb578 (VU) : **sérialise le credential** (via `0x92e303c`/
  `0x92e3164`, buffer `<data>`) puis **appel RMIO sélecteur `w1=5`** avec ce blob → **le SEP reçoit la valeur 16 o du
  credential** (liée au handle de contexte). VU.
- `ACMContextGetExternalForm` : **n'est PAS un `_LibCall` kernel** (absente de la table RMIO) → c'est une fonction
  **userland/libACM locale** qui **sérialise** le contexte en « forme externe » portable. Primitives voisines VU dans
  coreauthd : `crypto_deriveKeyAndEncryptData` / `…Decrypt`, `ACMContextUnloadToImage`. → **la forme externe
  (~91 o, le bloc +0x4c.. du 0x06/0x27, §7/§sbio_enroll 10.3) est FABRIQUÉE PAR L'AP** (sérialisation locale, segment
  haut-entropie +0x97.. = très probablement chiffré/MAC via clé dérivée — INTERPRÉTÉ), **mais elle encapsule un handle
  minté par le SEP** (scrd) et le credential 16 o AP.
- **VERDICT Q2 — fabriqué-par : HYBRIDE.** Sérialisation = AP ; **handle de contexte = SEP (scrd obligatoire)**. L'AP ne
  peut pas inventer le handle 16 o+u32 : il faut piloter scrd. Structure (VU) : handle = 16 o + u32 ; en-tête commande =
  « SCRD » (§8.3) ; ACL = DER (constantes `___acm_der_key_*`, §2). **INCONNU** (cache dyld) : disposition exacte des ~91 o
  de la forme externe et la clé de chiffrement de `crypto_deriveKeyAndEncryptData`.

### 8.3 Protocole scrd (EP 0x0a) — format fil exploitable (VU, Q3)
- **Endpoint** : `AppleCredentialManager::getSEPEndpoint` @0xfffffe00092f3c9c matche **`'sep-endpoint,scrd'`** sur
  `AppleSEPManager` (VU) ; pont `ACMBridgeKernelService` avec `_sendBuf`/`_recvBuf`/`_sepContext.responseDataBuffer` (OOL).
  → confirme le nom **scrd** (= EP 0x0a des docs/traces).
- **Cadre commande** (`_LibCall_BuildCommand` @0xfffffe00092fa9c0, VU ; validé côté SEP par `ProcessRawCommand` :
  `command->header == 'SCRD'`, `size >= sizeof(acm_command_t)`) — en-tête **8 octets** :
  | offset | champ | VU |
  |---|---|---|
  | +0x00 | u32 magic **`'SCRD'`** (`0x53435244`) | VU |
  | +0x04 | u8 catégorie (arg0) | VU |
  | +0x05 | u8 commande (arg1) | VU |
  | +0x06 | u8 sous-commande (arg2) | VU |
  | +0x07 | u8 version = **1** | VU |
  | +0x08.. | payload sérialisé (`_LibSer_*`) | VU |
- **Appel transport RMIO** (VU) : `transport(x0=session, w1=sélecteur, w2=flags(=0), x3=inBuf, x4=inLen, x5=outBuf,
  x6=&ioOutLen)`, PAC disc **`0xc82`** via `blraa`. **Sélecteurs VU** : **0x24** = ContextCreate (resp
  `ACMCmdResponse_ContextCreate`, 21 o), **1** = ContextCreate fallback (17 o), **5** = AddCredentialWithScope.
  Autres réponses VU : `…ContextCreateWithTracking`, `…QueryHandleExists(WithTracking)`.
- **Codec** `_LibSer_*` (sérialise/désérialise/getsize par op) : `ContextCredentialGetProperty`, `RemoveCredentialByType`,
  `DeleteContext`, `StorageSetData`/`StorageGetData`, `GetAclAuthMethod`… → format **plat/structuré** (LibSerialization.c),
  pas un DER global (le DER n'est que l'ACL interne). → **assez pour qu'un driver natif construise/pilote scrd.**

### 8.4 VERDICT STRATÉGIQUE (Q4) — enrôlement natif SANS DFU
**OUI, atteignable sans DFU** — rien dans le chemin n'exige de rebooter macOS ni de capturer l'OOL scrd : **tout le
protocole ACM/scrd est lisible dans `macos/kernel.macho`** (libACM symbolisé, les deux faces). Le DFU planifié (journal
2026-12-06) n'apporterait qu'une **vérification octet** de la forme externe/clé de chiffrement (§8.2 INCONNU), pas un
déblocage. Chemin natif concret (tout sur des endpoints déjà pilotés AP : scrd 0x0a, sks 0x12, sbio 0x08) :
1. **scrd ContextCreate** (sel 0x24, fallback 1) → récupérer le **handle 20 o** minté par le SEP.
2. **AP local** : `ACMCredentialCreate` + `SetProperty(0x64, 16 o)` → credential (valeur AP, §8.1).
3. **sks `verify_secret` (0x21)** : { handle keybag, secret 6 o = passcode (DOIGT/HUMAIN), credential 16 o } → valide le
   passcode et enregistre le credential (§7.3).
4. **scrd AddCredentialWithScope** (sel 5) → lier le credential 16 o au contexte SEP.
5. **AP local** : `ACMContextGetExternalForm` → le blob acmContext ~91 o (§8.2).
6. **sbio** `0x03` (credential=token) → `0x27` (acmContext) → boucle poses `0x23/0x06/0x65/0x07/0x28/0x08/0x22` →
   persistance catacomb 0x6c/0x37 + SAVE xART EP 0x13 (route éprouvée) + lockout 0x70 (cf. sbio_enroll §10).

**Recours / verrous restants (honnête)** : (a) la **sérialisation octet exacte** de la forme externe et sa **clé de
chiffrement** (`crypto_deriveKeyAndEncryptData`) sont INCONNUES ici (logique dans `LocalAuthenticationCredentialServices`,
cache dyld — désassemblable **sans DFU**, prochaine cible) ; si la clé dérive d'un état keybag/SEP, la forme reste
productible par l'AP qui détient libACM, mais à confirmer. (b) Le **passcode réel** (secret 6 o) = saisie humaine. (c) Le
**déverrouillage keybag natif** (sks, jamais fait en écriture) reste le préalable dur (cf. journal, expérience A). (d)
Écart de version 26B131↔13.7.8 à revérifier. → **Le DFU n'est donc PAS le seul recours** : la donnée manquante est
atteignable par désassemblage du cache dyld (hors-ligne) + pilotage natif de scrd/sks (écriture SEP = `pending/` + go).
**Rien ici n'est `vérifié`** (lecture binaire hors-ligne).

*Reverseur, 2026-12-06. Protocole/forme uniquement. Aucun octet de credential/clé/secret/entropie/contexte ACM extrait.
`source: kext` = `macos/kernel.macho` (bundle `com.apple.driver.AppleCredentialManager`).*

---

## 9. (2026-12-06) `LocalAuthenticationCredentialServices` désassemblé (cache dyld) — `ACMContextGetExternalForm` N'EST PAS un blob chiffré ~91 o : c'est un HANDLE 16 o ; CORRIGE §8.2 (source: dyld)

2026-12-06 — reverseur (Opus 4.8, capstone). **Cible** : le framework **`LocalAuthenticationCredentialServices`**
(libACM côté client, complet et symbolisé — 867 symboles, LC_SYMTAB non strippé) extrait du **cache dyld déjà présent**
`macos/ipsw27/out/26B131__MacBookPro18,2/dyld_shared_cache_arm64e*`. Image mach-o @ unslid `0x2963D4000` (mapping global
reconstruit depuis les 84 sous-caches). **Portée FORME/schéma uniquement ; aucun octet de clé/seed/credential/entropie
extrait** — seules structures, tailles, sélecteurs et labels KDF (chaînes de constante, pas des secrets). Convention
VU/INTERPRÉTÉ/INCONNU. `source: dyld` = ce cache. ⚠️ **Écart de version majeur** : cache = **build 26B131 (macOS 26.x)**,
capture = **13.7.8**, kexts = 27.2.1 → l'**API `ACMContext*` est historiquement stable**, mais sélecteurs/offsets/format
ci-dessous sont lus sur macOS 26 et **à revérifier sur 13.7.8** avant usage octet.

### 9.1 Ce que fait réellement `ACMContextGetExternalForm` — VU (décisif, corrige §8.2)
`_ACMContextGetExternalForm` @`0x2963e00d8` (VU, désassemblé) **ne sérialise rien localement et n'appelle aucun crypto** :
1. `_init` (ouverture transport IOKit vers le kext `AppleCredentialManager`), puis
2. `_performCommand(x0=ctx, w1=0x13, w2=0, x3=ctx, w4=0x10, …)` — `_performCommand` @`0x2963e8de0` construit une commande
   **`'SCRD'`** via `_LibCall_BuildCommand` et l'envoie par `_ioKitTransport` au kext (recoupe §8.3) ;
3. au retour, invoque le bloc de sortie du client avec une **longueur = `0x10` (16 octets)** (`mov w2,#0x10 ; blraa x9,x8`).
→ **La « forme externe » d'un contexte ACM = un HANDLE opaque de 16 octets** (une référence), **PAS** un bloc sérialisé
~91 o, **PAS** un blob chiffré. **VU.**

Confirmation par l'inverse (côté kext, `macos/kernel.macho`) : `_LibCall_ACMContextCreateWithExternalForm`
@`0xfffffe00092faf78` **exige une entrée de 16 o** (`cmp x24,#0x10 ; b.ne err`) et fait un **RMIO vers le SEP**
(`mov w1,#0x25 ; mov x17,#0xc82 ; blraa x21,x17`, réponse taille 9) → le handle 16 o est **présenté au SEP** pour
ré-attacher le contexte. **VU.** Donc la forme externe est une **référence mintée/validée par le SEP/kext**, non forgeable
en dur par l'AP, mais **obtenue via scrd (EP 0x0a) qu'on pilote** — ce n'est pas un mur crypto, c'est un handle de session.

> **Correction de §8.2** : l'hypothèse « `ACMContextGetExternalForm` sérialise ~91 o, probablement chiffrés via
> `crypto_deriveKeyAndEncryptData` » est **FAUSSE pour cette fonction**. Les ~91 o observés en sbio 0x27/0x06 (§7, §sbio_enroll
> 10.3) **ne sont pas** la forme externe libACM ; voir §9.3.

### 9.2 Où vit réellement `crypto_deriveKeyAndEncryptData` — VU (xrefs)
`_crypto_deriveKeyAndEncryptData` @`0x2963e6ecc` → `_crypto_encryptText` → **AES-GCM** (`_ccaes_gcm_encrypt_mode`,
import VU) avec une clé **dérivée par KDF** (`_crypto_generateKeyFromSharedInfo`, label « shared info » constant
**`"acm_transport"`** @`0x2963f0c42`, VU). **Seuls appelants (scan de xrefs, VU)** : `_ACMEncryptData`/`_ACMEncryptDataEx`
(et symétrique `_ACMDecryptData*`). Ces wrappers **tail-call** `crypto_deriveKeyAndEncryptData` en **passant la clé de
base comme ARGUMENT de l'appelant** (`ACMEncryptData` ne va chercher aucune clé : elle réordonne juste ses args, VU). →
`crypto_deriveKeyAndEncryptData` est une primitive **« protéger des données sous une clé fournie par l'appelant »**, pas
un sceau interne. **Elle n'est PAS utilisée par `ACMContextGetExternalForm`.** **VU.**

### 9.3 Le vrai producteur du bloc chiffré (candidat aux ~91 o sbio) : le chemin LACS `externalize` — VU + INTERPRÉTÉ
`-[LACSUnmanagedContext externalize]` @`0x2963d6328` (couche LocalAuthentication, au-dessus de libACM) mène à
`-[… _encryptData:seed:externalizedContext:error:]` @`0x2963d6510`, qui **appelle `_ACMEncryptDataEx`** (donc
AES-GCM, label `"acm_transport"`). **La CLÉ = le `seed`**, produit par `-[… _encryptionSeedForContext:error:]`
@`0x2963d632c` = **`_ACMContextGetData(ctx, propriété 0xd)`** (VU). Or `ACMContextGetData` → `…GetDataEx` →
**`_LibCall_ACMContextGetData`** @`0x2963ecf60` = **roundtrip kext/SEP** (VU), pas un calcul local.
→ **INTERPRÉTÉ** : le bloc ACM auto-portant (~91 o) véhiculé vers le SEP en sbio 0x27/0x06 est ce **« contexte externalisé »
LACS** : `AES-GCM( clé = KDF("acm_transport", seed), données = contexte sérialisé )`. **VU** : le chiffrement AES-GCM est
exécuté **par l'AP** (CommonCrypto en process), et la clé **dérive d'un `seed` (prop 0xd) LU dans le contexte ACM** via un
roundtrip kext/SEP. **INCONNU/non prouvé ici** : (a) l'égalité octet « bloc LACS externalize == ~91 o de sbio 0x27 » (pas
de capture OOL scrd/LA ; taille et rôle concordent, c'est de l'INTERPRÉTÉ) ; (b) l'**origine exacte de la prop 0xd** —
valeur posée par l'AP et stockée dans le contexte, ou graine scellée côté SEP liée à l'état authentifié du contexte.

### 9.4 VERDICT (Q de la session) — chiffré O/N, clé d'où, constructible-AP O/N
- **Structure de la « forme externe » `ACMContextGetExternalForm`** : **handle opaque de 16 octets** (référence de
  contexte), rendu par roundtrip SCRD cmd `0x13` ; ré-importé via RMIO SEP sel `0x25` (entrée 16 o). **PAS de champs
  sérialisés ~91 o, PAS de chiffrement.** **VU.**
- **Chiffré ? Origine de la clé ?** Le **chiffrement AES-GCM existe mais ailleurs** : (i) API `ACMEncryptData` (clé =
  argument de l'appelant, label `"acm_transport"`) ; (ii) chemin LACS `externalize` (clé = KDF du `seed` = prop 0xd lue
  dans le contexte via roundtrip kext/SEP). **Aucune clé n'est en dur dans libACM** ; aucune primitive ne scelle sous une
  clé purement locale constante. **VU** pour le mécanisme ; **INTERPRÉTÉ/INCONNU** pour savoir si le `seed` (prop 0xd) est
  rejouable/obtenable hors d'un contexte authentifié.
- **Constructible côté AP ?** **Le handle 16 o : NON en dur, OUI via scrd** (il faut le faire minter par le SEP — endpoint
  qu'on pilote ; ce n'est pas un mur crypto). **Le bloc chiffré LACS : OUI si l'AP obtient le `seed`** — l'AES-GCM
  (CommonCrypto + KDF `"acm_transport"`) est 100 % reproductible côté AP/Linux ; le seul intrant non-local est le `seed`
  (prop 0xd), **lisible via scrd `ACMContextGetData` sur un contexte vivant** (ce que coreauthd fait en process). → **Pas
  de clé SEP-scellée non-reproductible dans le chemin userland libACM** : la « clé » est un `seed` de contexte récupéré
  sur scrd (pilotable). **VERDICT : constructible-AP = OUI**, à condition de piloter scrd pour (a) créer/peupler le
  contexte, (b) lire la prop 0xd, puis reproduire localement KDF+AES-GCM. **Le mur n'est donc PAS « une clé de chiffrement
  SEP »** ; c'est le **préalable déjà connu** (keybag déverrouillé + état de contexte autorisé) qui conditionne la
  délivrance du `seed`/handle. Rien de NOUVEAU comme verrou crypto. **INTERPRÉTÉ** (non tranché matériel).
- **Écart de version 26B131 ↔ 13.7.8** : sélecteurs (0x13/0x25), prop 0xd, label `"acm_transport"`, taille handle 16 o
  sont lus sur **macOS 26** → **à revérifier sur 13.7.8** (l'API est stable mais les sélecteurs/offsets ont pu bouger).

### 9.5 Points ouverts honnêtes
- Égalité octet « bloc LACS externalize == ~91 o du sbio 0x27 » = **non prouvée** (INTERPRÉTÉ ; demanderait une capture
  OOL scrd/LA ou le désassemblage de `biometrickitd`/`LocalAuthentication` côté assembleur du contexte sbio).
- **Origine de la prop 0xd (le `seed`)** = **INCONNU** : AP-posée vs SEP-scellée. Trancher cela confirmerait/infirmerait
  définitivement « constructible-AP ». Prochaine cible lisible hors-ligne : xrefs de `ACMContextSetData`/`_Exec_ACMContextGetData`
  (dans `macos/kernel.macho`) pour voir si 0xd est produite par le SEP.
- Rien ici n'est `vérifié` (lecture binaire hors-ligne). Tout fait est `source: dyld` (ce cache) ou `source: kext`
  (`macos/kernel.macho`), VU ou INTERPRÉTÉ comme marqué.

*Reverseur, 2026-12-06. Forme/schéma uniquement. Aucun octet de seed/clé/credential/entropie/contexte ACM extrait
(uniquement sélecteurs, tailles, et le label KDF constant `"acm_transport"`). `source: dyld` =
`macos/ipsw27/out/26B131__MacBookPro18,2/dyld_shared_cache_arm64e*` (image `LocalAuthenticationCredentialServices`).*

---

## 2026-12-06 — §10 : prop 0xd tranchée + revérif 13.7.8

2026-12-06 — reverseur (Opus 4.8, capstone). **Cible** : les handlers **SEP-side** de la propriété ACM (le `seed`
lu par le chemin LACS `externalize`, §9.3) dans `macos/kernel.macho`, pour trancher le point ouvert §9.5
(« origine de la prop 0xd = AP-posée vs SEP-scellée »), et revérifier sur **13.7.8** les constantes lues en §9 sur
le cache 26B131. **Portée FORME/sélecteurs/labels uniquement. Aucun octet de seed/clé/credential/entropie/contexte
ACM extrait.** Convention **VU** (lu au désassemblage) / **INTERPRÉTÉ** / **INCONNU**. `source: kext` =
`macos/kernel.macho`. **Version confirmée VU** : `@(#)VERSION: Darwin Kernel Version 22.6.0 … root:xnu-8796.141.3.713.2~2
RELEASE_ARM64_T6000` = **macOS 13.7.8** (c'est bien le kernel de la capture ; les §8/§9 qui écrivaient « kernel.macho =
26B131 » se trompaient d'étiquette — le 26B131 était seulement le cache dyld). libACM est partagé AP↔SEP, donc les
fonctions `_Exec_*` (face SEP/serveur) sont lisibles **dans ce binaire AP**. Rien n'est `vérifié` (lecture hors-ligne).

### 10.0 VERDICT Q1 (en tête)

**La propriété/`data` 0xd (le `seed`) = AP-posée / AP-lisible — PAS SEP-scellée. Aucun mur crypto à ce point.** Le
handler SEP de lecture `_Exec_ACMContextGetData` est une **simple lecture de storage** (il renvoie les octets stockés
verbatim) : **aucun KDF, aucun dérivateur crypto, aucun générateur d'aléa, aucune clé scellée** sur le chemin de
lecture (VU). Le seul écrivain générique du store de `data` (`_Storage_SetData`) est **atteignable par l'AP** via le
handler `_Exec_ACMContextSetData` (RMIO sel 0x28), **sans ACL ni filtre read-only par-propriété** sur le chemin
d'écriture (VU) ; et **aucun chemin interne SEP n'écrit la prop 0xd** (le seul écrivain interne de `_Storage_SetData`
pose la prop **8**, pas 0xd — VU). L'aléa SEP qui existe (`Util_GenerateRandom`→`_read_random`) ne sert qu'à l'**ID de
credential-set** (16 o, `CreateCredentialSet`) et à un **défi key_ref** (32 o, `verifyConstraintKeyRef`), **ni l'un ni
l'autre n'est écrit comme `data`-prop 0xd** (VU). → Même dans l'hypothèse où une valeur 0xd serait initialisée côté
setup, **elle est rendue en clair à l'AP par le roundtrip scrd GetData** (lecture de storage, sans sceau) → l'AES-GCM
de la « forme externalisée » LACS reste **reproductible côté AP**.

**⇒ Le dernier verrou crypto tombe : enrôlement natif constructible-AP confirmé. Reste le préalable keybag déverrouillé
(exp. A / J19) + le passcode humain** — c'est le seul gardien (la lecture de 0xd peut être soumise à l'ACL du contexte,
cf. 10.2, = l'« état authentifié » déjà connu, pas un secret SEP non-exportable).

*Honnêteté : je n'ai pas isolé l'instruction qui écrit la première fois `data[0xd]`. Ce qui est **VU** = (a) la lecture
ne fait aucun crypto/sceau, (b) le store de `data` est écrit par l'AP sans filtre et aucun chemin interne n'y pose 0xd.
L'origine exacte (AP-posée au setup vs importée via `LoadFromImage`/forme externe) reste **INTERPRÉTÉE** ; dans tous les
cas, 0xd n'est **pas** un secret scellé minté par une clé SEP — il est AP-lisible/AP-contrôlable. Verdict non `vérifié`
(hors-ligne).*

### 10.1 Chaîne de lecture — `_Exec_ACMContextGetData` = lecture de storage pure (VU, décisif)

- `_Exec_ACMContextGetData` @`0xfffffe00092a3a28` (VU) : désérialise la requête (`_LibSer_StorageGetData_Deserialize`
  @`0xfffffe00092e5410`), résout le contexte (`_Storage_GetForContext` @`0xfffffe00092e7678`), puis appelle le cœur
  `_Storage_GetDataProperty` @`0xfffffe00092e8554`.
- `_Storage_GetDataProperty` (VU) : `_findSlot` @`0xfffffe00092e8120` → `_Storage_GetDataPropertyAddress`
  @`0xfffffe00092e7d8c` → **`memmove`-like** (`0xfffffe00083f0a30`) qui **recopie les octets stockés** vers le tampon de
  sortie. Chaîne de log VU : `'%s: %s: CS[%u] get data[%u|prop=%u] len=%u <%s>.\n'` (et variante `<sensitive>`). →
  **lecture indexée (credential-set, data-index, prop) d'un blob stocké ; aucun appel crypto/KDF/RNG/clé scellée.** VU.
- Côté AP, l'appel client `_LibCall_ACMContextGetData` @`0xfffffe00092fff30` fait un **roundtrip RMIO vers le SEP**
  (`mov w1,#0x29 ; mov x17,#0xc82 ; blraa`) → **sélecteur SEP 0x29**. VU. C'est ce roundtrip que `_encryptionSeedForContext`
  (§9.3) emprunte pour obtenir le `seed` ; il reçoit donc **les octets de storage en clair**.

### 10.2 Écriture — `_Storage_SetData` est l'unique écrivain, et il est AP-facing (VU)

- `_Storage_SetData` @`0xfffffe00092e8930` (VU) : logs `'CS[%u] set data[%u] len=%u <%s>'` / `'clear data[%u]'` /
  `'set data[%u] <sensitive>'`. **Aucun `verifyACL`, aucun filtre read-only par-prop** sur ce chemin (VU).
- `callers(_Storage_SetData)` (VU) = exactement **deux** sites : `_Exec_ACMContextSetData` @`0xfffffe00092a3d04`
  (handler AP, RMIO client `_LibCall_ACMContextSetData` @`0xfffffe00092ffb98` → **sélecteur SEP 0x28**), et
  `verifyConstraintKeyRef` @`0xfffffe00092bbca8` **avec `w2=#8`** (pose la prop **8**, liée au défi key_ref — pas 0xd).
  → **le store de `data` (dont 0xd) est peuplé par l'AP ; aucun chemin interne SEP n'y écrit 0xd.** VU.
- `_Storage_GetDataPropertyAddress` contient une branche **`verifyACL`** (chaîne VU @`0xfffffe0007311d9e`) prise quand
  le champ « prop » haut de la requête vaut 0 → **la lecture d'une propriété peut exiger que l'ACL du contexte soit
  satisfaite** (état authentifié). **INTERPRÉTÉ** : c'est le gardien « contexte autorisé / keybag déverrouillé » déjà
  connu, pas un chiffrement du `seed`.

### 10.3 L'aléa SEP existe mais ne nourrit pas 0xd (VU)

- `Util_GenerateRandom` @`0xfffffe00092bfea0` → `_read_random` (`0xfffffe000855d12c`). `callers` (VU) :
  `CreateCredentialSet` @`0xfffffe00092aea10` **×2 avec `w1=#0x10` (16 o)** et `verifyConstraintKeyRef` **`w1=#0x20`
  (32 o)**.
- `CreateCredentialSet` / `setupNewCredentialSet` (VU) : le 16 o aléatoire est un **identifiant unique de credential-set**
  (régénéré jusqu'à non-collision via `memcmp` contre 2 sentinelles + lookup table), **stocké dans le champ de structure
  du CS** (`ldur q0,[sp+0x68] ; stur q0,[sp+0x48]`), **pas** via `_Storage_SetData` → **ce n'est pas la `data`-prop 0xd**.
  → l'entropie SEP sert l'identité du CS, non le `seed` lu par LACS. VU.

### 10.4 Revérif 13.7.8 (Q2)

| point (lu §9 sur 26B131) | 13.7.8 — `macos/kernel.macho` | statut |
|---|---|---|
| sel `ContextCreate` = **0x24** | `_LibCall_ACMContextCreate` @`0x92fabc8` : `mov w1,#0x24` (resp 0x15=21 o), **fallback `mov w1,#0x14`** (resp 0x11=17 o) après `kACMErrorBadParameter` | **VU 0x24** (fallback = **0x14** sur 13.7.8, pas 0x1 comme noté §8.1/§9) |
| sel `CreateWithExternalForm` = **0x25**, entrée **16 o** | `_LibCall_ACMContextCreateWithExternalForm` @`0x92faf78` : `cmp x24,#0x10 ; b.ne err` puis `mov w1,#0x25 ; mov x17,#0xc82 ; blraa` (+ 2e RMIO `w1=0x12`) | **VU** (16 o + sel 0x25) |
| sel `GetData` (roundtrip seed) | `_LibCall_ACMContextGetData` @`0x92fff30` : **`mov w1,#0x29`** RMIO | **VU** = sel **0x29** (le n° kernel RMIO ; distinct du n° de commande SCRD userland) |
| sel `SetData` | `_LibCall_ACMContextSetData` @`0x92ffb98` : **`mov w1,#0x28`** RMIO | **VU** = sel **0x28** |
| sel SCRD **0x13** = GetExternalForm (roundtrip) | `ACMContextGetExternalForm` **n'est pas un `_LibCall` kernel** (userland libACM/LACS) ; les sel RMIO kernel sont un **autre espace** (0x24/0x25/0x28/0x29) | **INCONNU sur ce binaire** (0x13 = commande SCRD côté userland, non lisible dans kernel.macho) |
| ID de propriété **0xd** du seed | les handlers kernel Get/Set sont **génériques** (la prop vient du fil, pas d'immédiat `0xd` en dur) | **INCONNU sur ce binaire** (0xd = constante userland LACS/libACM ; VUE seulement sur le cache 26B131 §9.3) |
| label KDF **`"acm_transport"`** | **absent** de `macos/kernel.macho` (grep chaînes = 0) ; le KDF→`ccaes_gcm_encrypt` est dans le userland CommonCrypto, pas le kernel | **INCONNU sur ce binaire** (confirmé userland-only ; VU sur 26B131 §9.2) |
| taille handle « forme externe » = **16 o** | `cmp x24,#0x10 ; b.ne` dans `CreateWithExternalForm` @`0x92faf78` | **VU** = 16 o |

### 10.5 Ce que je n'ai PAS pu trancher (honnête)

- **Instruction exacte qui écrit `data[0xd]` la 1re fois** : non isolée. VU = aucun chemin interne SEP ne pose 0xd via
  `_Storage_SetData`, et la lecture ne fait aucun crypto ; donc 0xd est AP-lisible/non-scellé — mais « AP-posée au setup »
  vs « importée via forme externe/`LoadFromImage` » reste **INTERPRÉTÉ**.
- **0x13 / 0xd / `"acm_transport"`** ne sont pas revérifiables sur `macos/kernel.macho` (ce sont des constantes
  **userland** LACS/libACM) : leur revérif 13.7.8 exigerait le cache dyld **13.7.8** (pas celui en 26B131 déjà extrait).
- Rien ici n'est `vérifié` (binaire hors-ligne) ; tout fait est `source: kext` (`macos/kernel.macho`), VU/INTERPRÉTÉ/INCONNU.

*Reverseur, 2026-12-06. Forme/sélecteurs/labels uniquement. Aucun octet de seed/clé/credential/entropie/contexte ACM
extrait. `source: kext` = `macos/kernel.macho` (bundle `com.apple.driver.AppleCredentialManager`, macOS 13.7.8 /
xnu-8796.141.3).*

---

## 11. (2026-12-06) scrd (EP 0x0a) : payload octet de ContextCreate (0x24) + GetData (0x29)

2026-12-06 — reverseur (Opus 4.8, capstone). **Cible** : la forme OCTET-PAR-OCTET des 2 commandes scrd que le kmod doit
émettre pour créer puis peupler/lire un contexte ACM. Reverse 100 % hors-ligne sur `macos/kernel.macho` (bundle
`com.apple.driver.AppleCredentialManager`, 13.7.8). **Portée FORME/octets uniquement. Aucun octet de credential/clé/
seed/entropie extrait** (les champs « credential » et « seed » sont des zones de données variables, jamais lues).
Convention **VU** (lu au désassemblage) / **INTERPRÉTÉ** (déduit, cohérent) / **INCONNU** (pas tranchable ici).
`source: kext` = `macos/kernel.macho`. Rien n'est `vérifié` (lecture binaire).

### 11.0 Architecture tranchée : le cadre 'SCRD' est bâti par `ACMKernelTransport`, catégorie = sélecteur RMIO (VU, décisif)

Point corrigé vs §8/§10 : les `_LibCall_ACMContext*` ne construisent **pas** eux-mêmes le cadre 'SCRD' ; ils font un
appel RMIO générique `transport(x0=session, w1=sélecteur, w2=flags, x3=inBuf, x4=inLen, x5=outBuf, x6=&outLen)` (PAC
disc `0xc82`). Ce `transport` est **`ACMKernelTransport` @`0xfffffe00092fa444`** (VU). Son corps (VU) :

- il appelle **`_LibCall_BuildCommand` @`0xfffffe00092fa9c0`** avec `x0 = sélecteur` (le w1 reçu), **`w1 (command) = 0`**,
  **`w2 (subcommand) = 0`**, `x3 = inBuf`, `x4 = inLen` (`0xfffffe00092fa594`: `mov x0,x24 ; mov w1,#0 ; mov w2,#0 ; mov x3,x23 ; mov x4,x20`).
- `_LibCall_BuildCommand` (VU) alloue `inLen + 8` et écrit l'en-tête **8 octets** puis recopie le payload :
  `str w8,[x19]` avec `w8 = 0x53435244` ('SCRD'), `strb category,[x19,#4]`, `strb command,[x19,#5]`,
  `strb subcommand,[x19,#6]`, `strb #1,[x19,#7]` (version), puis `memmove(x19+8, inBuf, inLen)`.

⇒ **catégorie (octet +4) = le sélecteur RMIO**, et **command = subcommand = 0 pour TOUTES les commandes passées par
ce transport** (câblés en dur). **VU.** Côté SEP, **`_ProcessRawCommand` @`0xfffffe00092ad604`** (VU) valide
`len > 7`, `*(u32)buf == 0x53435244`, puis **dispatch par la catégorie `buf[4]`** (`sub w16,cat,#1 ; cmp #0x2e ;
table @`0xfffffe00092ae954`), payload à `buf+8`, `payloadLen = len-8`. **VU.**

> En-tête 8 o (VU, `_LibCall_BuildCommand` + `_ProcessRawCommand`) :
> | off | taille | champ | valeur |
> |---|---|---|---|
> | +0x00 | u32 | magic | **`0x53435244`** écrit en u32 little-endian → octets sur le fil **`44 52 43 53`** (le symbole Apple est `'SCRD'` ; en ASCII brut les 4 octets se lisent « DRCS ». Un driver natif doit écrire le **u32 LE 0x53435244**). VU |
> | +0x04 | u8 | catégorie | = **sélecteur RMIO** (0x24 / 0x29 / 5 …). VU |
> | +0x05 | u8 | command | **0** (câblé par `ACMKernelTransport`). VU |
> | +0x06 | u8 | subcommand | **0** (câblé). VU |
> | +0x07 | u8 | version | **1**. VU |
> | +0x08.. | | payload sérialisé | (selon l'op). VU |

### 11.1 Grille octet — ContextCreate (catégorie 0x24, fallback 0x01)

`_LibCall_ACMContextCreate` @`0xfffffe00092fabc8` (VU). **Aucun sérialiseur, aucun payload** : l'appel RMIO est fait
avec `x3 (inBuf) = 0` et `x4 (inLen) = 0` (`0xfffffe00092facb4`: `mov x3,#0 ; mov x4,#0`). Il n'existe ni `_Exec_ACMContextCreate`
ni `_LibSer_*ContextCreate` dans le binaire (cohérent : rien à sérialiser). **VU.**

**Commande à émettre (8 octets, pas de payload) — VU :**
```
44 52 43 53   ; magic 'SCRD' (u32 LE 0x53435244)
24            ; catégorie = 0x24  (ContextCreate)
00            ; command    = 0
00            ; subcommand = 0
01            ; version    = 1
              ; (aucun octet de payload)
```
- **Entrée (flags/scope) ?** **NON — payload vide. VU.** (La seule « entrée » du `_LibCall` est l'arg `w23` qui choisit
  entre sélecteur **0x24** et le **fallback**, cf. ci-dessous ; elle ne produit aucun octet sur le fil.)
- **Fallback** : si la réponse 0x24 rend `kACMErrorBadParameter` (ou si `w23==0` à l'entrée), le code refait l'appel avec
  **sélecteur 1** (`0xfffffe00092fadd8`: `mov w1,#1`) → **catégorie 0x01**, reste identique, réponse attendue **17 o**.
  **VU.** → **correction de §10.4** qui notait « fallback = 0x14 » : l'instruction réelle est `mov w1,#1`, donc **la
  catégorie de repli est 0x01**, pas 0x14. (Les §8.1/§9 disaient déjà 1 ; §10.4 s'était trompé.)

**Réponse — `ACMCmdResponse_ContextCreate`, 21 octets (0x15) pour 0x24 / 17 o (0x11) pour le fallback — VU :**
```
+0x00 : 16 o  handle de contexte (ACMHandle)          ; ldr q0,[resp] ; str q0,[handle]
+0x10 :  1 o  octet d'état/status                      ; ldrb [resp+0x10] -> arg optionnel séparé
+0x11 :  4 o  u32 "payload"                            ; ldur w8,[resp+0x11] -> handle+0x10   (présent seulement dans la réponse 21 o ; = 0 pour le fallback 17 o)
```
- L'AP range le résultat en **structure handle de 20 octets** : `{16 o handle}{u32 payload}` (l'octet d'état est
  renvoyé à part, pas stocké dans la structure handle). **VU** (`0xfffffe00092fae00..fae20`).
- **Où lire le handle à réutiliser** : les **16 premiers octets** de la réponse = l'`ACMHandle` que GetData/
  AddCredentialWithScope renvoient dans leur payload (cf. 11.2 / 11.3). **VU** pour les 16 o ; le fait que le u32 +0x11
  soit une annotation AP non renvoyée sur le fil = **INTERPRÉTÉ** (GetData ne sérialise que 16 o du handle).

**Confiance ContextCreate : codable tel quel, sans rien inventer.** 8 octets fixes, 0 payload, réponse 21 o dont on
extrait un handle de 16 o. Aucun champ INCONNU.

### 11.2 Grille octet — ContextGetData (catégorie 0x29) : le « seed » prop 0xd

`_LibCall_ACMContextGetData` @`0xfffffe00092fff30` (VU) : sérialise une requête via **`_LibSer_StorageGetData_Serialize`
@`0xfffffe00092e51f8`**, puis RMIO **sélecteur 0x29** (`0xfffffe0009300044`: `mov w1,#0x29`) avec `x3 = payload`,
`x4 = payloadLen`, `x5 = outBuf` du caller, `x6 = &outLen`. → **catégorie 0x29**, payload = requête StorageGetData.

**Layout du payload (requête StorageGetData) — VU** (recoupé serializer `0x92e51f8`, getsize `0x92e5130`, et le
désérialiseur SEP `_LibSer_StorageGetData_Deserialize` @`0xfffffe00092e5410` qui vérifie
`size >= sizeof(ACMHandle)+sizeof(ACMContextDataType)+sizeof(uint8_t)` = 16+4+1) :

| off | taille | champ | notes |
|---|---|---|---|
| +0x00 | 16 | **ACMHandle** (les 16 o du handle rendu par ContextCreate) | VU (`ldr q0,[handle] ; str q0,[buf]`) |
| +0x10 | u32 | **dataType** (ACMContextDataType) ; doit être **≠ 0** (`!= kACMContextDataTypeUnknown`) | VU (contrainte) ; **valeur `0xd` pour le seed = INTERPRÉTÉ** (lu côté dyld §9.3/§10, pas en dur dans ce binaire) |
| +0x14 | u8 | **getSizeOnly** (bool : 0 = renvoie les données ; ≠0 = renvoie seulement la taille) | VU (assert `handle && dataType && getSizeOnly`, `cset ne`) |
| +0x15 | u32 | **count** = nombre de paramètres optionnels | VU (primitive `serializeParameters` @`0x92dfa4c`) |
| +0x19 | … | **paramètres** : pour chaque, `{u32 type, u32 len, octets[len]}` | VU (format plat) |

- Pour lire le seed : **dataType = 0xd, getSizeOnly = 0, count = 0** → payload = **25 octets (0x19)** exactement, pas de
  paramètre. Les valeurs `0xd` et `count=0` sont **INTERPRÉTÉES** (dataType=0xd vient du reverse dyld §9.3 ; count=0 =
  cas « lecture simple sans qualificateur », cohérent avec le handler `_Exec_ACMContextGetData` = lecture de storage §10.1).

**Commande à émettre (seed, hypothèse dataType=0xd / getSizeOnly=0 / count=0) — en-tête VU, valeur dataType INTERPRÉTÉE :**
```
44 52 43 53            ; 'SCRD'
29 00 00 01            ; cat=0x29, cmd=0, sub=0, ver=1
<16 o>                 ; ACMHandle (de ContextCreate)
0D 00 00 00            ; dataType = 0x0d  (INTERPRÉTÉ : le "seed" §9.3)
00                     ; getSizeOnly = 0
00 00 00 00            ; count = 0
```
Total = 8 (en-tête) + 25 (payload) = **33 octets**.

**Réponse — structure INCONNUE en wrapping exact ici.** Le `_LibCall` renvoie le `outBuf` du caller **brut** (il
n'appelle PAS de désérialiseur) ; côté SEP, `_Exec_ACMContextGetData` (§10.1) est une **lecture de storage pure**
(`_Storage_GetDataProperty` → `memmove` des octets stockés) dont le log est `'… get data[%u|prop=%u] len=%u <%s>'`.
→ **VU** : la réponse contient **une longueur + les octets stockés** (le seed) ; **INCONNU** : l'encapsulation octet
exacte de la réponse (offset de la longueur, padding) — elle demanderait le désérialiseur de réponse côté userland
LACS (cache dyld) ou une capture OOL. **Aucun octet de seed n'est lu ici** (portée forme).

**Confiance GetData : en-tête + layout de requête = codables sans rien inventer.** Restent **1 valeur INTERPRÉTÉE**
(dataType = 0xd, à confirmer sur 13.7.8 / capture) et **1 zone INCONNUE** (le wrapping octet exact de la *réponse*, pas
bloquant pour construire/envoyer la requête).

### 11.3 (bonus) AddCredentialWithScope (catégorie 5) — layout payload (VU)

`_LibCall_ACMContexAddCredentialWithScope` @`0xfffffe00092fb578` (VU) : RMIO **sélecteur 5** (→ catégorie 5),
`x5=x6=0` (pas de buffer de sortie). Payload sérialisé par `0x92e3164` (getsize `0x92e303c`) — **VU** :

| off | taille | champ | notes |
|---|---|---|---|
| +0x00 | 16 | **ACMHandle** (contexte) ; **16 o à zéro** si `scope == kACMScopeGlobal (=2)` et contexte nul | VU (`ldr q0,[ctx];str` sinon `memset 0,0x10`) |
| +0x10 | L | **credential sérialisé** (blob imbriqué type+valeur, produit par `0x92e2350`) | VU pour l'emplacement ; contenu = zone variable **non extraite** (c'est la valeur 16 o §8.1, posée par l'AP) |
| +0x10+L | u32 | **scope** (kACMScopeGlobal = 2 ; autres valeurs non énumérées ici) | VU |

Total = 16 + L + 4 (= `credSize + 0x14`). **VU.** Contrainte d'entrée : `context || scope == kACMScopeGlobal` et
`credential != 0` (asserts VU). **INCONNU** : la grille interne du blob credential (sérialiseur `0x92e2350` non
dépiauté — et hors-périmètre, c'est la zone « valeur credential »).

### 11.4 Niveau de confiance global

- **ContextCreate (0x24)** : **codable à 100 % sans rien inventer** — 8 octets, payload vide, réponse 21 o → handle 16 o.
  Fallback catégorie **0x01** (correction de §10.4). Tout **VU**.
- **GetData (0x29)** : **en-tête + requête codables** (layout VU). Deux réserves honnêtes : `dataType = 0x0d`
  (**INTERPRÉTÉ**, source dyld §9/§10, à revérifier) et **le wrapping octet de la réponse = INCONNU** (non bloquant
  pour émettre ; bloquant pour *parser* le retour sans tâtonner — il faudra soit lire le désérialiseur LACS côté dyld,
  soit faire une capture).
- **AddCredentialWithScope (5)** : layout externe **VU** (handle 16 o + blob credential + scope u32=2) ; blob credential
  interne **INCONNU** (hors-périmètre).
- **Écart de version** : tout ci-dessus est lu sur **13.7.8** (`macos/kernel.macho`) sauf la constante `dataType=0xd`
  (dyld 26B131). Rien n'est `vérifié` (hors-ligne).

*Reverseur, 2026-12-06. Forme/octets uniquement. Aucun octet de credential/clé/seed/entropie extrait.
`source: kext` = `macos/kernel.macho` (bundle `com.apple.driver.AppleCredentialManager`, macOS 13.7.8 / xnu-8796.141.3).*

---

## 12. (2026-12-06) Enveloppe mailbox+OOL d'une requête scrd (pourquoi ContextCreate a eu SILENCE)

2026-12-06 — reverseur (Opus 4.8, capstone). **Cible** : la couche qui transforme le cadre 'SCRD' en **mot mailbox**
+ **OOL** réellement posés sur l'endpoint scrd (EP 0x0a). Reverse 100 % hors-ligne sur `macos/kernel.macho` (bundle
`com.apple.driver.AppleCredentialManager`, 13.7.8). **Portée FORME/octets uniquement. Aucun octet de secret/credential/
seed extrait.** Convention **VU** (lu au désassemblage) / **INTERPRÉTÉ** / **INCONNU**. `source: kext` = `macos/kernel.macho`.
Rien n'est `vérifié` (lecture binaire). **Ce reverse corrige un point laissé implicite en §8/§11 : `ACMKernelTransport`
ne pose PAS le mailbox ; il délègue, et la vraie composition du mot est 2 couches plus bas.**

### 12.0 VERDICT (en tête) — pourquoi B0a est resté à zéro

L'enveloppe refusée côté matériel (« EP 0x0a TAG 0x01, TYPE=compteur, DATA=len<<16, cadre 8 o brut en OOL A ») était
fausse sur **trois points VU**, chacun suffisant à produire le SILENCE :

1. **La longueur était dans le MAUVAIS champ.** Le mot scrd porte la longueur OOL dans les **bits 16-31** (u16), **pas**
   dans DATA (bits 32-63). En posant `DATA = len<<16`, le champ longueur réel (bits 16-31) valait **0** → le SEP a lu
   **0 octet d'OOL** → aucun cadre 'SCRD' reçu → rien à dispatcher → pas de réponse. **VU.**
2. **Le TAG (bits 8-15) devait être 3, pas 1.** Une commande qui attend une réponse (ContextCreate rend 21 o) est émise
   par macOS avec **TAG = 3** (« commande avec sortie ») ; **TAG = 1** = « commande sans sortie » (fire-and-forget). Avec
   TAG=1, l'endpoint ne renvoie pas de données. **VU.**
3. **L'init scrd obligatoire (une seule fois) n'avait jamais été envoyé** (cf. 12.3). **VU** (flag `+0x179`).

Et il n'y a **AUCUN compteur de transaction dans le mot** (le « TYPE=compteur » supposé est faux) : le champ DATA
(bits 32-63) = **0** pour toutes les commandes ACM. L'anti-rejeu requestId/responseId existe mais vit **dans l'OOL /
le contexte interne**, pas dans le mot mailbox composé par l'AP (12.5). **VU.**
Point 1 (longueur) est à lui seul l'explication dominante du silence.

### 12.1 La chaîne réelle d'envoi (VU) — `ACMKernelTransport` délègue, il ne poste pas

`ACMKernelTransport` @`0xfffffe00092fa444` (le `transport` appelé par les `_LibCall_ACMContext*`) **ne touche pas au
mailbox**. Il (VU) : (a) bâtit le cadre 'SCRD' via `_LibCall_BuildCommand` (§11.0), puis (b) fait
`callPlatformFunction("performCommand", waitForFunction=1, param1=cmdData, param2=outData, param3=&outLen,
param4=&flags)` sur le service **AppleCredentialManager** (`blraa`, vtable +0x6e8, PAC disc 0x988). La vraie
composition du mailbox est **2 couches plus bas** :

```
_LibCall_ACMContext*  →  ACMKernelTransport @0x92fa444  (construit 'SCRD', délègue)
   → callPlatformFunction("performCommand")  →  performCommandGated @0x92effd8  (mappe l'IOMemoryDescriptor d'entrée)
      → _performCommand @0x92f0e2c            (envoie l'INIT 1x puis la commande)
         → sendSEPCommand @0x92f1364          (écrit l'OOL via writeToSEPBuffer, pose messageCode)
            → sendSEPMessage @0x92f3830        (COMPOSE le mot mailbox, appelle l'endpoint scrd)
               → _sepEndpoint->send (vtable +0x1e8, disc 0xab08)   [objet 'sep-endpoint,scrd' d'AppleSEPManager]
```
Toutes adresses **VU**. L'endpoint scrd est obtenu par `getSEPEndpoint` @`0x92f3c9c` (matche `'sep-endpoint,scrd'` sur
`AppleSEPManager`) et rangé à `this+0x138` ; l'OOL d'émission `_sendBuf` (md) est à `this+0x140`, le contexte
`_sepContext` à `this+0x150`. **VU.**

### 12.2 Le MOT MAILBOX exact (VU, décisif)

`sendSEPMessage` @`0x92f3830` compose une structure de 8 octets (sur la pile `sp+0x28`) puis la passe à la méthode
d'envoi de l'endpoint scrd (`add x1,sp,#0x28 ; … ; blraa x8` vtable +0x1e8). Écriture VU :
`str xzr,[sp,#0x28]` (zéro), `strb request,[sp,#0x29]`, `strh length,[sp,#0x2a]`, `str info,[sp,#0x2c]`.

| octets du mot (LE) | champ | valeur | statut |
|---|---|---|---|
| [0] bits 0-7 | **endpoint** | **0x0a** (octet laissé à 0 par le composeur ; rempli par l'objet endpoint scrd) | VU (=0 ici) ; endpoint=0x0a **INTERPRÉTÉ** (objet 'sep-endpoint,scrd', non désassemblé dans AppleSEPManager) |
| [1] bits 8-15 | **request = TAG** | 1 ou 3 (cf. 12.4) | VU |
| [2..3] bits 16-31 | **length** (u16) | nb d'octets d'OOL dans `_sendBuf` | VU |
| [4..7] bits 32-63 | **info = DATA** | **0** pour toutes les commandes ACM | VU |

**Confirmation par le chemin retour** (symétrie décisive) : `handleSEPMessage` @`0x92f2fc8` décode le mot entrant `w`
(VU) : `endpoint = w & 0xff` (asserté **== 10**), `request = bits 8-15` (`ubfx #8,#8`), `length = bits 16-31`
(`ubfx #0x10,#0x10`, comparé à `responseDataBufferSize`), `info = bits 32-63` (`lsr #0x20`). Le format de log le nomme
mot pour mot : `request = %d, info = %d, length = %d`. → **La disposition {endpoint | TAG | length16 | info32} est
confirmée dans les deux sens. VU.**

> ⚠️ **Différence avec sks (EP 0x12).** Ce n'est PAS la convention sks (`TAG=opcode, TYPE=compteur, DATA=len<<16`). Le
> même mot 64-bit de l'enveloppe SEP est interprété **par endpoint** : le driver ACM (scrd) met la **longueur en bits
> 16-31** et **DATA=0**, sans compteur dans le mot. Ne pas réutiliser la grille sks pour scrd. **VU.**

### 12.3 L'OOL (tampon A) : cadre 'SCRD' BRUT, PAS d'enveloppe IPC v2, PAS de digest (VU, tranche Q2)

`writeToSEPBuffer` @`0x92f3464` (VU) : récupère le pointeur de `_sendBuf`, vérifie la capacité (`>= len1+len2`), puis
**`memmove(buf, data1, len1)` ; `memmove(buf+len1, data2, len2)`** (`0x83f0a30` = memmove) et renvoie `len1+len2`.
→ **l'OOL est la concaténation BRUTE des données d'entrée dans un tampon partagé pré-enregistré** (`_sendBuf`). **Aucun
en-tête IPC v2 de 0x54 o, aucun digest SHA-256/16** — contrairement au chemin sks (0x12). **VU.**

→ **L'hypothèse de l'échec « il fallait envelopper le cadre dans l'IPC v2 » est RÉFUTÉE.** Le cadre 'SCRD' part **brut**.
Le problème n'était pas l'OOL, c'était le **mot** (longueur dans le mauvais champ + TAG + init manquant, 12.0).
Forme OOL d'une requête scrd = **exactement le cadre 'SCRD' de §11** (8 o d'en-tête + payload), copié verbatim.

### 12.4 Les TAG (request) — VU

> ⚠️ **(2026-12-21, J37) Contredit par la trace.** Dans `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll`, les 212
> commandes scrd de macOS portent **toutes TAG 1** (DATA 0), y compris les 46 ContextCreate (12 o → réponse 21 o, info 0) ;
> aucun TAG 3. La condition du `csinc` ci-dessous n'est donc pas « tampon de sortie présent ». J20-A (TAG 3 → erreur 94)
> n'a pas utilisé l'enveloppe de macOS. Détail : `docs/native_enroll_gate_j37.md` §2.3.

`_performCommand` @`0x92f0e2c` émet la commande utile avec (VU) : `cmp w24,#0 ; mov w8,#3 ; csinc w1,w8,wzr,ne` →
**request = 3 si un tampon de sortie est présent (ne), sinon 1**. `info (w2) = 0`. OOL = le cadre 'SCRD' (x3=inData,
x4=inLen). → **ContextCreate attend une réponse de 21 o ⇒ tampon de sortie présent ⇒ TAG = 3.** VU (mécanisme) ;
TAG=3 pour ContextCreate = VU (sortie présente). Valeurs de TAG observées dans le binaire : **1** (sans sortie / init),
**3** (avec sortie), **4** (chemin « descripteur md » séparé, `cmp w20,#4` dans `sendSEPCommand`, hors ACMContext*).

### 12.5 L'INIT scrd obligatoire (une seule fois par vie du driver) — VU

Avant la **toute première** commande, `_performCommand` teste le flag `this+0x179` (`ldrb ; cbnz skip`). S'il est 0, il
envoie un message d'init puis pose le flag à 1 (`strb w27,[x22,#0x179]`). Le message d'init (VU) :
- OOL (8 o) bâti sur pile : `str 0x53435244,[sp+0x38]` ('SCRD'), `strb 0x0a,[sp+0x3c]` (**catégorie = 0x0a**),
  `strb [this+0x178],[sp+0x3d]` (**commande = 0x28**, `this+0x178` initialisé à **0x28** par le reset @`0x92ee204`,
  `mov w8,#0x28 ; strh w8,[x19,#0x178]`), puis `+0x3e=0` (sous-commande), `+0x3f=0` (**version = 0**, ≠ 1 des cadres
  normaux).
- mailbox : `sendSEPCommand(request=1, info=0, OOL, len=8, out=0)` → **TAG=1, length=8, DATA=0**.

```
INIT scrd (1x, AVANT toute commande) — VU :
  mailbox : endpoint 0x0a | TAG 1 | length 8 | DATA 0
  OOL (8 o) : 44 52 43 53  0A 28 00 00      ; 'SCRD', cat=0x0a, cmd=0x28, sub=0, ver=0
```
Sens de cat 0x0a / cmd 0x28 = **INTERPRÉTÉ** (annonce/connexion scrd ; valeurs, pas constantes nommées ici). Fait VU :
**une commande scrd envoyée sans cet init préalable n'est pas précédée du message que macOS envoie toujours en premier.**

### 12.6 Grilles octet exploitables (ContextCreate 0x24)

```
(0) INIT scrd — une seule fois — VU
    mailbox word (LE 64b) : 0x0000_0008_0100_000A
       endpoint=0x0A  TAG=0x01  length=0x0008  DATA=0x00000000
    OOL (_sendBuf, 8 o)   : 44 52 43 53 0A 28 00 00

(1) ContextCreate — VU (sauf endpoint-fill INTERPRÉTÉ)
    mailbox word (LE 64b) : 0x0000_0008_0300_000A
       endpoint=0x0A  TAG=0x03  length=0x0008  DATA=0x00000000
    OOL (_sendBuf, 8 o)   : 44 52 43 53 24 00 00 01   ('SCRD', cat=0x24, cmd=0, sub=0, ver=1)

    Réponse attendue (VU §11 + handleSEPMessage) :
    mailbox word : endpoint=0x0A  TAG=0x03 (écho)  length=0x0015 (21 o)  info=status
    OOL (responseDataBuffer, 21 o) : [16 o ACMHandle][1 o status][4 o payload]
```
Fallback ContextCreate (si BadParameter) : **catégorie OOL = 0x01**, réponse 17 o (§11.1). Le mot mailbox reste identique
(TAG=3, length=8, DATA=0) ; seul l'octet +4 du cadre OOL passe de 0x24 à 0x01.

### 12.7 Réponse et appariement (VU)

`handleSEPMessage` (VU) : exige `endpoint == 0x0a`, lit `length` (bits 16-31), copie `length` octets depuis la zone SEP
vers `responseDataBuffer` (`readFromSEP == m.call.length` asserté), range `info`/`request` dans le contexte. Puis
`sendSEPCommand` vérifie **`_sepContext.messageCode == request`** (le TAG rendu doit égaler le TAG envoyé) et
**`requestId == responseId`** (appariement VU, valeurs dans le contexte/OOL, **pas** dans le mot) avant d'accepter la
réponse. → Pour un driver natif : attendre un mot `endpoint=0x0a, TAG=<écho du TAG envoyé>`, lire `length` octets d'OOL.

### 12.8 Verdict de codabilité

- **Mot mailbox** : **codable à 100 % sans rien inventer.** `{endpoint 0x0a | TAG | length16 | DATA=0}`. Pour une
  commande à réponse (ContextCreate, GetData…) : **TAG=3** ; sans réponse : TAG=1. `length` = taille du cadre 'SCRD'
  dans l'OOL. **DATA=0.** Tout VU.
- **OOL** : **codable à 100 %** = cadre 'SCRD' **brut** (§11), aucune enveloppe IPC v2, aucun digest. VU.
- **Init préalable** : **codable** — un message unique `TAG=1, length=8, OOL=44 52 43 53 0A 28 00 00` **avant** toute
  commande. VU (mécanisme/octets) ; sémantique INTERPRÉTÉE (non bloquant pour l'émettre à l'identique).
- **Diagnostic de l'échec** : la requête ContextCreate testée a eu SILENCE parce que (i) la longueur était dans DATA au
  lieu des bits 16-31 (SEP a lu 0 octet d'OOL), (ii) TAG=1 au lieu de 3, (iii) pas d'init scrd préalable. Les trois sont
  corrigés ci-dessus. **VU.**

### 12.9 INCONNU / réserves honnêtes

- La méthode d'envoi de l'objet endpoint scrd (`_sepEndpoint`, vtable +0x1e8, dans **AppleSEPManager** — autre bundle,
  non désassemblé ici) : le **remplissage de l'octet endpoint à 0x0a** et la **liaison exacte `_sendBuf`→OOL** sont
  **INTERPRÉTÉS** (fortement étayés par la symétrie avec `handleSEPMessage` qui asserte `endpoint==10`, et par
  l'enregistrement de `_sendBuf`/`responseDataBuffer` dans `getSEPEndpoint`), pas lus dans cette méthode. À confirmer en
  désassemblant la classe d'endpoint d'AppleSEPManager, ou par une capture OOL EP 0x0a.
- Sens exact de l'init (cat 0x0a / cmd 0x28) et du champ `info` au-delà de « =0 à l'émission » : INTERPRÉTÉ.
- Rien n'est `vérifié` (binaire hors-ligne). Tout fait est `source: kext` (`macos/kernel.macho`), VU/INTERPRÉTÉ/INCONNU
  comme marqué.

*Reverseur, 2026-12-06. Forme/octets du mot mailbox et de l'OOL uniquement. Aucun octet de credential/clé/seed/secret
extrait. `source: kext` = `macos/kernel.macho` (bundle `com.apple.driver.AppleCredentialManager`, macOS 13.7.8 /
xnu-8796.141.3).*

---

## 13. (2026-12-07) scrd ContextCreate : réponse J20-A décodée (= ERREUR) + le payload UID manquant — corrige §11.1/§12.6

2026-12-07 — reverseur (Opus 4.8, capstone). **Cible** : la réponse matérielle réelle du SEP à notre ContextCreate
(run J20-A, EP 0x0a scrd), décodée depuis les deux faces de la lib ACM dans `macos/kernel.macho` (bundle
`com.apple.driver.AppleCredentialManager`, 13.7.8). **Portée FORME/octets/sélecteurs uniquement. Aucun octet de
credential/clé/seed/secret/UID extrait.** Convention **VU** (lu au désassemblage) / **DÉDUIT** (interprété, cohérent) /
**INCONNU** (pas tranchable sur ce binaire). `source: kext` = `macos/kernel.macho`. Rien n'est `vérifié` (hors-ligne).

### 13.0 VERDICT (en tête) — ContextCreate J20-A a ÉCHOUÉ (erreur SEP), et notre cadre était incomplet

Deux faits VU, chacun décisif :

1. **Le mot de réponse `0x0000005e4000030a` est une RÉPONSE D'ERREUR, pas un handle.** Le champ **info** (bits 32-63 du
   mot) = **`0x5e` = 94** est le **code de retour/erreur du SEP** : `handleSEPMessage` (VU) teste `info != 0` et, si vrai,
   journalise **« SEP returned error, request=%d, info=%d, length=%d »** et **renvoie `info` comme `err`**. `info == 0`
   = succès ; `info != 0` = **échec, code = info**. Donc **ContextCreate a renvoyé l'erreur SEP 94** ; **aucun handle,
   aucune forme externe** n'a été produit — ce qui explique l'OOL B0a entièrement à zéro.
2. **Notre cadre ContextCreate était incomplet** : le handler SEP de cat 0x24 (`CreateCredentialSet`, VU) **exige un
   payload d'au moins 4 octets contenant un UID** (`uid = *(u32 LE)inData`). Notre cadre J20-A ne portait **que l'en-tête
   8 o** (`44 52 43 53 24 00 00 01`), **sans UID**. → Cadre **malformé** pour ce handler.

**⇒ Corrige §11.1 et §12.6** qui affirmaient « ContextCreate = payload VIDE, 8 octets ». **FAUX** : le payload doit
porter l'UID (voir 13.2). Le modèle « handle 16 o dans un OOL de 21 o » (§11/§12) **reste correct pour le cas SUCCÈS**
(13.3) ; J20-A ne l'a pas réfuté — J20-A a simplement **échoué** (pas de succès ⇒ pas d'OOL ⇒ pas de « longueur 0x15 »).

### 13.1 Décodage du mot de réponse scrd — VU (`handleSEPMessage` @`0xfffffe00092f2fc8`)

Le handler d'entrée décode le mot 64-bit `w` reçu du SEP (VU, instructions) :
`endpoint = w & 0xff` (asserté **== 10**) ; `request(TAG) = bits 8-15` ; **`info = bits 32-63`** (`lsr #0x20`) ;
**`length = bits 16-31`** (`ubfx #0x10,#0x10`). Puis : `str info,[ctx+0]`, `strb TAG,[ctx+4]` ; **`cbz info` → si
`info != 0`, log « SEP returned error »** ; enfin `length` octets d'OOL sont copiés dans `responseDataBuffer` (assert
`length <= responseDataBufferSize`), et la fonction **retourne `err = info`** (`info==0 → 0`, sinon `info`). **VU.**

| octets du mot (LE) | champ | J20-A `0a 03 00 40 5e 00 00 00` | sens | statut |
|---|---|---|---|---|
| [0] bits 0-7 | endpoint | `0x0a` | scrd | VU |
| [1] bits 8-15 | request / **TAG** | `0x03` | écho de notre TAG=3 | VU |
| [2..3] bits 16-31 | **length16** | `0x4000` | nb d'octets d'OOL annoncé | VU |
| [4..7] bits 32-63 | **info** | `0x0000005e = 94` | **code de retour SEP** (0=succès, ≠0=erreur) | VU |

- **L'octet `0x40` (byte [3]) N'EST PAS un flag/param** : c'est le **poids fort de `length16`** (`length = 0x4000`).
  Il n'y a **pas** de champ « type/param » séparé pour scrd (≠ convention sks) — bits 16-31 = une seule longueur u16,
  bits 32-63 = info. **VU** (cf. §12.2, re-confirmé ici sur `handleSEPMessage`). → **`0x40` n'est pas un bit
  « données disponibles / appeler GetData ».**
- **`info = 94` = code d'erreur SEP**, **pas** un handle court, **pas** une longueur de forme externe à venir. **VU**
  (chemin « SEP returned error » + `err = info`).
- `length = 0x4000` sur une réponse d'erreur = **non significatif** (= exactement la taille du tampon OOL B que notre
  driver avait déclarée ; probable écho/reliquat). **DÉDUIT** ; sur succès, `length` vaudrait `0x15` (21) — cf. 13.3.

### 13.2 Ce que `ContextCreate` (cat 0x24) exige vraiment — VU (`CreateCredentialSet` @`0xfffffe00092aea10`)

Côté SEP, `_ProcessRawCommand` (@`0xfffffe00092ad604`, VU) dispatche sur `buf[4]` (catégorie) via table
@`0xfffffe00092ae954`. **cat 0x24 → `CreateCredentialSet` @`0xfffffe00092aea10`** (VU) — le « contexte ACM » **est** un
credential-set keyé par UID. Ce handler (VU) :

- `cmp *outSize, #0x14 ; b.ls err` → **exige un tampon de réponse > 0x14 (≥ 21 o)** (sinon erreur, assert
  `*outSize >= sizeof(ACMCmdResponse_ContextCreateWithTracking)`). **VU.**
- `cbz inData,err ; cmp inSize,#3 ; b.ls err` → **exige `inData != 0` ET `inSize ≥ 4`** (sinon renvoie
  **`kACMErrorBadParameter` = −3**, assert `inData && inSize >= sizeof(uid_t)`). **VU.**
- **`ldr w24, [inData]`** → lit **`uid = *(u32 LE) du payload`** ; journal **« Got session UID = 0x%lx (%ld) »**. **VU.**
- puis `Util_GenerateRandom(…, 0x10)` → un **ID de credential-set aléatoire 16 o** (= le handle rendu, cf. §10.3). **VU.**

> **Cadre ContextCreate CORRECT (corrige §11.1/§12.6) — en-tête VU, UID DÉDUIT du handler :**
> ```
>   mailbox word (LE 64b) : endpoint=0x0A | TAG=0x03 | length16=0x000C | DATA=0x00000000
>   OOL (_sendBuf, 12 o)  : 44 52 43 53  24 00 00 01  <uid u32 LE>
>                           'SCRD'       cat ver       UID (ex. 502 = F6 01 00 00)
> ```
> Total OOL = 8 (en-tête) + 4 (UID) = **12 octets** ; `length16 = 0x0C`. **VU** pour l'en-tête et l'exigence `inSize≥4` +
> `uid=*(u32)inData` ; **DÉDUIT** = l'UID à poser = l'UID de session de l'utilisateur (ex. 502, cf. keybag −502 §7.3).

- **Le client noyau `LibCall_ACMContextCreate` (@`0x92fabc8`) envoie `inBuf=0,inLen=0` (VU)** — donc **lui** produirait
  `inSize=0` → l'erreur −3 du handler. C'est un **point de gap** : la création de contexte d'enrôlement de macOS
  n'emprunte **pas** ce `LibCall` nu (il créerait un contexte sans UID, refusé). L'entrée réelle qui porte l'UID vit
  **au-dessus** (couche LocalAuthentication/coreauthd, cache dyld userland — **non désassemblée ici**). **VU** (le
  `LibCall` nu n'a pas d'UID) ; **INCONNU** = quelle fonction userland préfixe l'UID (hors `macos/kernel.macho`).
- **Fallback cat 0x01** (si −3) : appelle **le même `CreateCredentialSet`** (VU @`0x92ad84c`), exige `*outSize>0x10`
  (≥ 17), réponse **17 o** = `{16 o handle}{1 o status}` (sans u32 payload). **Il exige aussi l'UID** (même handler) →
  le repli ne sauve pas un cadre sans UID.

### 13.3 Réponse ContextCreate en cas de SUCCÈS — handle DANS l'OOL (confirme §11/§12), VU

Sur succès (`info == 0`), `CreateCredentialSet` écrit la réponse dans le tampon OOL (arg `response`) ; `handleSEPMessage`
la recopie dans `responseDataBuffer` (= OOL B) et `sendSEPCommand` (@`0x92f1364`, VU) la `memmove` vers le tampon de
sortie de l'appelant. Disposition **VU** (cf. §11.1 + écriture `str q0,[resp]`, `strb status,[resp+0x10]`,
`str payload,[resp+0x11]`) :

```
mot de réponse : endpoint=0x0A | TAG=0x03 (écho) | length16=0x0015 (21) | info=0x00000000 (succès)
OOL B (21 o)   : [+0x00] 16 o  handle de contexte (ACMHandle = l'ID credential-set aléatoire 16 o)
                 [+0x10]  1 o  status/tracking
                 [+0x11]  4 o  u32 payload (variante « WithTracking » ; 17 o / absent pour le fallback cat 0x01)
```

→ **Confirme** : sur succès, le **handle 16 o EST dans l'OOL** (21 o), le mot ne porte que `TAG + length + info=0`.
J20-A a vu l'OOL B à zéro **uniquement parce que info=94 (erreur)** : aucune réponse n'a été écrite. **VU.**
→ Le modèle §11/§12 n'est donc **pas** réfuté pour le succès ; il manquait l'**UID** dans la requête.

### 13.4 Identité du code 94 — VU partiel + INCONNU honnête

- **VU** : 94 est bien un **code d'erreur SEP** (chemin « SEP returned error », renvoyé comme `err`). Ce **n'est pas**
  `−3` (`kACMErrorBadParameter`, l'erreur du handler cat 0x24 si `inSize<4`), **ni** `−1` (le code de refus de
  `Permissions_VerifyCaller` @`0x92bff7c`, qui renvoie `csetm` = `0xFFFF…FFFF` si `caller & required == 0`). 94 est un
  **petit entier positif**, distinct de ces deux-là.
- **INCONNU** : le nom/sens exact de 94 n'est **pas** un littéral de `macos/kernel.macho`. Les seules erreurs ACM
  nommées présentes sont `kACMErrorSuccess`, `kACMErrorBadParameter`, `kACMErrorNotFound` (strrefs, VU) ; aucune n'a la
  valeur 94. Le code 94 est **produit à l'intérieur du SEP** (le firmware SEPOS a sa propre numérotation/chemin) et n'est
  pas reconstituable depuis ce binaire AP. **DÉDUIT** (plausible, non prouvé) : un refus de **précondition de session/
  gating** du serveur ACM du SEP (p.ex. cadre/session pas dans l'état attendu), ou la réaction du SEP à un cadre
  ContextCreate **sans UID**. **À trancher uniquement matériel** : réémettre ContextCreate **avec** le payload UID (13.2)
  et observer `info` (0 = succès + handle en OOL ; sinon nouveau code à décoder).

### 13.5 Suite GetData (cat 0x29) — frame inchangé, mais BLOQUÉ tant que ContextCreate n'a pas rendu un handle

- **Toujours valable (VU, §11.2 + `_ProcessRawCommand` case cat 0x29 @`0x92aded0`)** : GetData est la **catégorie 0x29**,
  en-tête `44 52 43 53 29 00 00 01`, payload `{16 o ACMHandle}{u32 dataType}{u8 getSizeOnly}{u32 count}{params…}` ; pour
  le « seed » : `dataType=0x0d` (DÉDUIT, dyld §9.3), `getSizeOnly=0`, `count=0` → 25 o de payload, 33 o d'OOL total ;
  mailbox `{ep0a, TAG3, length16=0x21, DATA=0}`. La réponse (octets de storage) atterrit dans **OOL B** (lecture pure
  `_Exec_ACMContextGetData`, §10.1).
- **Dépendance dure** : le champ `ACMHandle` (16 o) de GetData = **les 16 premiers octets rendus par un ContextCreate
  RÉUSSI** (13.3). Tant que ContextCreate renvoie `info≠0`, **il n'existe aucun handle** → GetData est **prématuré**.
  **VU** (GetData désérialise `size >= sizeof(ACMHandle)+…` et le handle doit être celui d'un contexte vivant).
- **Étape obligatoire entre ContextCreate et GetData** (Q D) : pour lire une **propriété utile** (seed 0xd), le contexte
  doit d'abord être **peuplé/autorisé** — `AddCredentialWithScope` (cat 5, §11.3) puis éventuellement `SetData` (cat
  0x28). Mais **la toute première marche est de réussir ContextCreate (UID)** ; le reste (§8.4) suit. **DÉDUIT** (ordre
  des selectors §8.4) ; **VU** = la seule contrainte octet de GetData est un handle valide + `dataType≠0`.

### 13.6 Réponses directes aux questions A-D

- **A.** Octet `0x40` = **poids fort de `length16`** (length=0x4000), **pas** un flag ni un bit « data available ».
  `DATA = 0x5e = 94` = **code d'erreur/statut du SEP** (champ `info`, bits 32-63 ; 0=succès). **Pas** un handle, **pas**
  une longueur de forme externe. → **ContextCreate a échoué (erreur 94).** VU.
- **B.** GetData = **cat 0x29**, frame et payload **VU** (13.5 / §11.2) ; le handle y est **réinjecté** (16 o du
  ContextCreate réussi), **pas** le couple 0x40/0x5e (qui n'est ni un handle ni réutilisable). Réponse = octets de
  storage dans **OOL B**. Mais **inexploitable avant un ContextCreate réussi**.
- **C.** **Corrigé** : ContextCreate **ne renvoie rien en OOL uniquement parce qu'il a ÉCHOUÉ** (info=94). En **succès**,
  il renvoie **21 o en OOL** (handle 16 o + status + u32), `info=0`, `length=0x15`. La donnée n'est **pas** « récupérée
  en 2e temps » : le handle est **dans la réponse OOL de ContextCreate lui-même**. **VU.** Ce qu'on a raté = **le payload
  UID** (13.2).
- **D.** **Étape obligatoire manquée AVANT tout** : fournir l'**UID (4 o)** dans le payload de ContextCreate (sinon −3 /
  échec). Ensuite, pour une forme/seed exploitable : ContextCreate(UID) → (credential AP local) → `AddCredentialWithScope`
  (cat 5) → [`SetData` cat 0x28 si besoin] → `GetData` (cat 0x29). **DÉDUIT** (§8.4) sur l'ordre ; **VU** sur l'exigence UID.

### 13.7 Points ouverts honnêtes

- **Nom exact de l'erreur 94** = **INCONNU** (SEP-interne, absent de `kernel.macho`). À trancher matériel en réémettant
  ContextCreate **avec** l'UID.
- **Quelle fonction userland préfixe l'UID** au cadre ContextCreate (coreauthd/LocalAuthentication, cache dyld) =
  **INCONNU ici** ; VU seulement que le `LibCall_ACMContextCreate` noyau **n'envoie pas** d'UID. Le fait **VU** utilisable :
  le **handler SEP lit `*(u32)inData` comme UID** — c'est ce que notre driver natif doit fournir.
- **length=0x4000 sur erreur** = **DÉDUIT** non significatif (écho probable de la taille OOL B déclarée).
- Rien n'est `vérifié` (binaire hors-ligne). Tout fait est `source: kext` (`macos/kernel.macho`, 13.7.8 /
  xnu-8796.141.3), VU/DÉDUIT/INCONNU comme marqué.

*Reverseur, 2026-12-07. Forme/octets/sélecteurs uniquement. Aucun octet de credential/clé/seed/secret/UID extrait.
`source: kext` = `macos/kernel.macho` (bundle `com.apple.driver.AppleCredentialManager`, macOS 13.7.8 /
xnu-8796.141.3). Symboles clés VU : `handleSEPMessage` @0x92f2fc8, `sendSEPCommand` @0x92f1364,
`LibCall_ACMContextCreate` @0x92fabc8, `ACMKernelTransport` @0x92fa444, `_ProcessRawCommand` @0x92ad604,
`CreateCredentialSet` @0x92aea10, `Permissions_VerifyCaller` @0x92bff7c.*

---

## 14. (2026-12-07) Erreur ACM 94 sur ContextCreate(UID valide) : précondition manquante (reverse)

2026-12-07 — reverseur (Opus 4.8, capstone). **Nouveau fait MATÉRIEL** (run J20-A, 07:35) : ContextCreate réémis
**avec** le payload UID corrigé — OOL 12 o = `44 52 43 53 24 00 00 01` + **UID 1000 (u32 LE `E8 03 00 00`)**, mot
`{ep 0x0a, TAG 3, length16=0x0C, DATA 0}`, précédé de l'« INIT » cat 0x0a/cmd 0x28 (ACK `0x…010a`, TAG 1) — rend
**EXACTEMENT la même erreur** : mot `0x0000005e4000030a` → **`info = 94` (0x5e)**, OOL B0a vide. Donc l'UID 1000 **passe
le test syntaxique** (`inData≠0`, `inSize≥4` ⇒ pas de −3) mais ContextCreate renvoie quand même 94 : **94 n'est PAS
« UID manquant », c'est une précondition** qui tient avec un UID valide. **Cible de ce reverse** : trancher l'origine de
94 et la précondition, 100 % hors-ligne sur `macos/kernel.macho` (bundle `com.apple.driver.AppleCredentialManager`,
13.7.8). **Portée FORME/sélecteurs/codes uniquement ; aucun octet de secret/credential/UID extrait.** Convention
**VU** / **DÉDUIT** / **INCONNU**. `source: kext` = `macos/kernel.macho`. Rien n'est `vérifié`.

### 14.0 VERDICT (en tête)

- **(A) 94 n'est produit NULLE PART dans le code ACM de l'AP.** Scan exhaustif VU : `_ProcessRawCommand` ne contient
  **aucun** immédiat `#0x5e`/`#94` ; le handler cat 0x24 `CreateCredentialSet` ne renvoie que **−3 / −4 / −5** (ou propage
  −3 de ses callees de collection) ; le portillon de permissions renvoie **−1**. → **94 est un code INTERNE au firmware
  SEP (SEPOS)**, non reconstructible depuis le binaire AP. **VU** (absence) ; nom/sens = **INCONNU**.
- **(B) La précondition qui échoue n'est PAS dans la couche commande ACM visible côté AP.** `CreateCredentialSet` **crée
  un credential-set À LA DEMANDE** keyé par l'UID : il **ne vérifie l'UID contre rien**, **n'exige aucune session
  préalable**, et ne consulte **ni keybag ni keystore** sur le chemin lisible. → la précondition vit **en aval, dans le
  SEP** (couche SEPOS de `CreateCredentialSet` et/ou RMIO/keystore). **DÉDUIT** (forte, voir 14.3) : un **état keystore/
  keybag du SEP pour cet UID** — le verrou dur déjà connu du projet (déverrouillage keybag, exp. A / J19), **pas** une
  commande scrd manquante.
- **(C) Notre « INIT » (cat 0x0a / cmd 0x28) N'EST PAS une ouverture de session : c'est `SetACMLoggingLevel(0x28)`.**
  **VU, décisif** (14.2). Il pose seulement le niveau de log ACM et renvoie vide. Il n'enregistre **ni session ni UID**.
  Il n'existe **aucune** commande scrd « connect/open session » dans le dispatch ACM : **ContextCreate (cat 0x24) EST le
  créateur de contexte**. Donc la « vraie séquence » n'est pas « enregistrer une session puis ContextCreate » ; la marche
  manquante est **l'état SEP keystore/keybag de l'UID** (cross-endpoint EP 0x12), pas un selector scrd oublié.

### 14.1 (A) 94 est absent du code ACM de l'AP — VU (scan exhaustif)

- `_ProcessRawCommand` @`0xfffffe00092ad604` : **0 occurrence** de `#0x5e`/`#94` (grep sur tout le corps, VU). La valeur
  d'erreur renvoyée (`w21`) provient du handler de catégorie ; les seuls codes propres au cadre sont les kACMError
  négatifs et le −1 du portillon.
- `CreateCredentialSet` @`0xfffffe00092aea10` (cat 0x24) — **tous** les chemins de retour VU :
  | retour | condition VU |
  |---|---|
  | **−3** (`mov w20,#-3`) | `inData==0` **ou** `inSize<4` (assert `inData && inSize >= sizeof(uid_t)`) |
  | **−5** (`mov w20,#-5`) | credential-set déjà présent pour l'id généré (assert `!credSet`) |
  | **−4** (`mov w20,#-4`) | allocation `CredSetEntry` nulle (assert `credSet`) |
  | **propagé** (`mov x20,x0`) | depuis `CredSet_FindCredSetEntry` @`0x92e9808` (renvoie **−3** si params nuls), `Util_GenerateRandom` @`0x92bfea0`, `deleteCredentialSetEntry` @`0x92bc624`, ou l'init de l'entrée |
  | **0** (succès) | credential-set créé + réponse 21 o écrite |
  Aucun de ces chemins ne vaut **+94**. Les callees de collection (`CredSet_FindCredSetEntry`, etc.) renvoient 0 /
  −3, pas 94. **VU.**
- Chemin retour SEP→AP (VU §13.1) : `handleSEPMessage` lit `info` **verbatim** (pas de remappage) ; côté SEP le
  composeur met l'`err` du handler dans `info`. Un `err=−3` donnerait `info=0xFFFFFFFD`, **pas** 94. → **94 ne peut pas
  être un −3/−4/−5 remappé** ; c'est un **code positif distinct**, émis **avant/au-dessus** de ce `CreateCredentialSet`
  côté SEP. **VU** (raisonnement sur le chemin).

### 14.2 (C) L'« INIT » cat 0x0a = `SetACMLoggingLevel` — VU (décisif)

Table de dispatch (@`0x92ae954`) : **cat 0x0a → `0x92ad9b8`**. Corps VU :
```
0xad9bc: ldrb w20, [x24, #5]     ; w20 = buf[5] = le "cmd" du cadre (= 0x28 dans notre INIT)
0xad9f0: strb w20, [x26]         ; x26 = 0xb887c18 (niveau de verbosité ACM global) ← buf[5]
0xad9f4: str wzr, [x19]          ; *outSize = 0   (aucune réponse OOL)
0xad9f8: mov w20, #0x0a ; ...    ; err=0, TAG réponse
```
Journal de la fonction : **`'SetACMLoggingLevel'`** (`0xfffffe00073032ed`, VU). → **cat 0x0a = `SetACMLoggingLevel`** ;
notre « INIT » `44 52 43 53 0A 28 00 00` **règle le niveau de log ACM = 0x28** et renvoie vide (TAG 1). **Il ne touche
NI à une table de sessions, NI à l'UID, NI au keystore.** **VU.** (macOS envoie le même message en tête — §12.5 — donc
macOS non plus n'« ouvre » pas de session par là : la logging-level est l'« init » cosmétique du driver.)

→ **Réponse C** : notre INIT **n'enregistre aucune session**. Ce n'est pas lui qui conditionne l'UID. Et il n'y a pas de
selector scrd « connecter/enregistrer session » à ajouter : **ContextCreate crée le contexte lui-même**. La précondition
manquante est **ailleurs** (14.3).

### 14.3 (B/D) La précondition manquante — DÉDUIT (cross-endpoint keystore/keybag), INCONNU exact

Faits **VU** qui **cadrent** la précondition (par élimination) :
- `CreateCredentialSet` ne valide pas l'UID, n'exige pas de session, ne lit ni keybag ni keystore sur le chemin lisible.
- `SetACMLoggingLevel` (notre INIT) n'a aucun effet d'état.
- Aucun selector scrd AP n'est une « ouverture de session ».
→ Donc **94 vient d'une couche SEP (SEPOS) non présente dans le binaire AP** : soit la version SEPOS de
`CreateCredentialSet` porte des contrôles supplémentaires (liaison au keystore/keybag de l'UID), soit la couche RMIO/
endpoint du SEP gate la commande selon un **état sécurisé**.

**DÉDUIT (plausible, cohérent avec le projet, NON prouvé par le binaire)** : le SEP refuse de créer un credential-set
pour l'UID tant que **le keystore/keybag de cet UID n'est pas présent/déverrouillé dans le SEP** (EP 0x12 sks). C'est
**exactement le verrou dur déjà identifié** (keybag déverrouillé = prérequis, §5/§7.3, exp. A / J19) : un ContextCreate
sans ce socle renverrait un refus — ici matérialisé par le code **94**. L'UID 1000 que nous avons envoyé **n'a
vraisemblablement aucun keybag/session keystore ouvert** côté SEP pour notre lot natif. **INCONNU** : la preuve octet
(code 94 ↔ keystore) n'est pas dans `kernel.macho` ; 94 pourrait aussi être une erreur AKS/keystore **remontée** à
travers l'ACM côté SEP (petit entier positif, cohérent avec un code AKS), mais **non vérifiable hors-ligne**.

**Ordre complet DÉDUIT (depuis un transport neuf jusqu'à ContextCreate info=0)** — chaque octet VU/ DÉDUIT marqué :
1. **(PRÉREQUIS, EP 0x12 sks)** keybag de l'UID **chargé + déverrouillé** dans le SEP (verify_secret 0x21, etc., §7.3). —
   **DÉDUIT** = c'est ce qui lève le 94 ; **VU** côté sks que ce socle existe (autre reverse).
2. (scrd, optionnel) `SetACMLoggingLevel` cat 0x0a — cosmétique. **VU**.
3. (scrd) **ContextCreate cat 0x24** + payload **UID (4 o)** → attendu `info=0`, OOL 21 o (handle 16 o). En-tête **VU** ;
   UID **VU** (exigé) ; que `info` passe à 0 **une fois (1) satisfait = DÉDUIT**.
4. (AP local) `ACMCredentialCreate` + `SetProperty(0x64, 16 o)` → credential. **VU** (§8.1).
5. (scrd) **AddCredentialWithScope cat 5** (handle + credential + scope). **VU** (§11.3).
6. (scrd) **SetData cat 0x28 / GetData cat 0x29** selon besoin (seed/forme). **VU** (§11.2/§10).

### 14.4 Ce que J20-A a tranché / ce qui reste — honnêteté

- **Tranché (VU)** : (a) notre INIT = `SetACMLoggingLevel`, sans effet de session ; (b) 94 n'est émis par **aucun** chemin
  ACM de l'AP (ni `_ProcessRawCommand`, ni `CreateCredentialSet`, ni le portillon) ; (c) l'UID valide passe le contrôle
  syntaxique → l'échec n'est **pas** le format du cadre.
- **Non tranché (INCONNU)** : le **nom/valeur exacte** de 94 (SEP-interne, hors binaire AP) et la **preuve** que la
  précondition = keystore/keybag de l'UID. **DÉDUIT** seulement (fortement étayé par l'élimination + le prérequis keybag
  connu).
- **Expérience qui tranche (matériel, pas lecture seule)** : réémettre ContextCreate(UID) **après** avoir déverrouillé
  le keybag de cet UID côté SEP (EP 0x12) — ou, à l'inverse, tester un UID dont le keybag est déjà ouvert. Si `info`
  passe à 0 (+ 21 o d'OOL), la précondition keybag est **confirmée**. **Écriture SEP (scrd ContextCreate = cadre neuf) =
  go d'Albert** ; le déverrouillage keybag natif (EP 0x12 en écriture) reste le préalable dur (jamais fait).
- Rien n'est `vérifié` (lecture binaire hors-ligne). Tout fait = `source: kext` (`macos/kernel.macho`, 13.7.8 /
  xnu-8796.141.3), VU / DÉDUIT / INCONNU comme marqué.

*Reverseur, 2026-12-07. Forme/sélecteurs/codes uniquement. Aucun octet de secret/credential/clé/seed/UID extrait.
`source: kext` = `macos/kernel.macho` (bundle `com.apple.driver.AppleCredentialManager`). Symboles VU :
`_ProcessRawCommand` @0x92ad604 (cat 0x0a → `SetACMLoggingLevel` @0x92ad9b8 ; cat 0x24 → `CreateCredentialSet`
@0x92aea10), `CredSet_FindCredSetEntry` @0x92e9808, `deleteCredentialSetEntry` @0x92bc624, `Permissions_VerifyCaller`
@0x92bff7c.*

---

## 15. (2026-12-07) Lien keystore↔ACM : quel keybag/état d'UID fait accepter ContextCreate

2026-12-07 — reverseur (Opus 4.8, capstone). **Nouveau fait MATÉRIEL** (J20-A) : juste avant ContextCreate, le keybag
déverrouillé était un **keybag SYSTEM** (`make_system_keybag`, classe system, handle = `neg_uid 0xfffffc18` = **−1000**,
unlock confirmé matériel NOTIF < TAG 0x00, n=5). **ContextCreate(uid 1000) renvoie quand même 94.** Donc la déduction
§14 « il faut le keybag de l'UID déverrouillé » est **insuffisante** : un keybag **SYSTEM** ne suffit pas. **Cible** :
`AppleSEPKeyStore` (EP 0x12, côté AP, dans `macos/kernel.macho`) et son lien avec l'ACM. **Portée FORME/classes/
sélecteurs uniquement ; aucun octet de clé/keybag/secret extrait.** Convention **VU** / **DÉDUIT** / **INCONNU**.
`source: kext` = `macos/kernel.macho`. Rien n'est `vérifié`.

### 15.0 VERDICT (en tête)

- **(A) La classe du keybag compte — un keybag SYSTEM n'est pas une SESSION per-UID.** Le keystore distingue des
  **classes** de keybag (device, volume, backup, **system**, **session** per-uid, persona — symboles VU) et suit des
  **sessions keyées par UID** (chaînes VU « Loaded identity … as session %d », « unexpected session: %d uid: %d requested
  by … », « Handle 0 … redirect »). L'enrôlement macOS tournait sur une **session per-uid** (handle = **−uid**, ex. −502
  §7.3), établie par le login (chargement de l'identité « as session »). Notre `make_system_keybag` crée un bag
  **SYSTEM** (device-wide), pas la **session** de l'uid 1000. **VU** (modèle de classes/sessions) ; **DÉDUIT** = l'ACM
  veut la session per-uid, pas le system bag.
- **(B) L'UID devient « connu » via une SESSION keystore, pas via `make_system_keybag`.** La résolution
  `effective_bag_handle_actual(selector,…)` @`0xfffffe0009964288` (VU) mappe (sélecteur, handle fourni) → keybag effectif
  **en validant la session/uid** (c'est elle qui émet « unexpected session: %d uid: %d »). L'ACM keystore-token y entre
  avec le **sélecteur 0x26** (§2.1, VU). → le monde credential est indexé par **session↔uid**, posée par le chargement
  d'identité/keybag de session — **pas** par un system keybag. **VU** (mécanisme) ; l'op précise qui enregistre la
  session ACM de l'uid = **DÉDUIT/INCONNU** (voir 15.3).
- **(C) 94 n'est NULLE PART dans le binaire AP** (ni AppleSEPKeyStore ni AppleCredentialManager) comme code keystore/AKS.
  Scan VU : la seule occurrence de `0x5e` dans le keystore est un **offset de table de saut** (`add x17,#0x5e8`), pas un
  code d'erreur ; aucun enum/table errno-like ACM/AKS ne contient 94. → **94 reste SEPOS-interne, INCONNU hors-ligne.**
- **(D) Action la plus prometteuse (DÉDUIT)** : **ne pas** s'appuyer sur `make_system_keybag` pour l'ACM ; **établir une
  SESSION per-uid** pour l'uid cible (charger l'identité/keybag **user** → « Loaded … as session », puis déverrouiller),
  **ou** viser un uid qui a déjà une session vivante. Caveat honnête : si la liaison ACM↔session est posée par
  **coreauthd/userland** (dyld cache, non désassemblé), aucune op keystore seule ne fera passer 94→0 — **INCONNU
  hors-ligne**.

### 15.1 (A) Classes de keybag et sessions per-UID — VU

Symboles/chaînes VU dans `AppleSEPKeyStore` :
- **Classes de keybag** (ops dédiées) : `set_device_keybag` @`0x995b05c`, `set_volume_keybag` @`0x995bfb4`,
  `set_backup_keybag` @`0x995cb54`, `make_system_keybag` (ipc `0x996e9e8`), **`unload_session_keybags(uid)`**
  @`0x9959760`, `keybag_persona_create_with_flags` @`0x995b148`. → au moins **6 classes** : device, volume, backup,
  **system**, **session (per-uid)**, persona. **VU.**
- **Sessions per-uid** (chaînes VU) : « Loading identity %s to handle %d », « **Loaded identity %s as session %d** »,
  « **unexpected session: %d uid: %d requested by: %s (%d)** », « Handle 0 used by pid=%d (%s) for sel=%d - redirect to »,
  « invalid handle %d (_device_keybag_access: %d) ». → une **identité** est chargée **comme une session** et le keystore
  **valide (session, uid)** à chaque résolution de handle. **VU.**
- **Côté ACM** : `ACMKeybagKernelService` (AP) surveille l'état du **DEVICE keybag** via `AKSKernelServices`
  (`_currentDeviceStateFromDeviceKeybag` @`0x92d9c30` interroge le service AKS global ; notifications lock/unlock,
  `_onKeybagStateChanged`/`_onLockStateChanged`). → l'ACM se cale sur l'état de **verrou device**, et (côté crédential)
  sur des **sessions per-uid** — **ni l'un ni l'autre n'est un keybag SYSTEM arbitraire**. **VU.**

→ **Un `make_system_keybag` (handle −1000) n'est pas la SESSION de l'uid 1000.** Le handle « −uid » est juste une
convention d'adressage (le system bag et la session peuvent tous deux s'exposer en handle négatif) ; la **classe** et le
**fait d'être enregistré comme session de l'uid** diffèrent. Empiriquement (J20-A), le system bag déverrouillé **ne lève
pas** le 94. **VU (classes/sessions) + DÉDUIT (c'est la session per-uid qu'il faut)**.

### 15.2 (C) 94 absent du binaire AP — VU (scan)

- `_ProcessRawCommand` / `CreateCredentialSet` (AppleCredentialManager) : **aucun** `#94`/`#0x5e` (scan §14.1).
- `AppleSEPKeyStore` : la seule occurrence de `0x5e` (dans `effective_bag_handle_actual`) est `add x17, x17, #0x5e8`
  = **base d'une table de saut**, **pas** un code d'erreur. Aucun autre `#94`/`#0x5e`. Aucun nom d'erreur `kAKSReturn*`/
  `AKS_*` présent en chaîne.
→ **94 n'est pas un code keystore/AKS exposé dans le binaire AP.** C'est un statut **interne au firmware SEP (SEPOS)**,
non reconstructible hors-ligne (et on ne cherche aucun firmware SEPOS leaké). **VU (absence)** ; valeur/sens = **INCONNU**.

### 15.3 (B/D) Ce qui enregistre l'UID et ce qu'il faut changer — VU + DÉDUIT

- **VU** : le keystore résout un handle effectif **par (sélecteur, session, uid)** (`effective_bag_handle_actual`), et
  émet « unexpected session: uid » quand (session,uid) ne correspond pas à une session connue. Donc un credential/ACM op
  pour l'uid X exige une **session keystore reconnue pour X**. **VU.**
- **VU (recoupe §7.3/§7.5)** : l'enrôlement macOS tournait sur un **handle keybag −502 (= −uid 502)** issu d'une session
  (login), avec `verify_secret`/`get_device_state`/`copy_keybag_uuid` sur **cette session** — pas sur un system bag.
- **DÉDUIT (action)** : pour que ContextCreate(uid 1000) passe de 94 à 0, il faut vraisemblablement que **l'uid 1000 ait
  une SESSION keystore établie et déverrouillée** (identité/keybag **user** chargé « as session »), **au lieu** d'un
  `make_system_keybag`. Pistes concrètes, par ordre de vraisemblance (toutes **DÉDUIT**) :
  1. **Charger un keybag user comme session** pour l'uid cible (op keystore `load_keybag` / établissement de session),
     puis déverrouiller — de sorte que le keystore enregistre « session N / uid 1000 ». **DÉDUIT.**
  2. **Cibler un uid qui a déjà une session vivante** sur la machine (plutôt qu'un uid synthétique 1000). **DÉDUIT.**
  3. **Ne pas** utiliser `make_system_keybag` pour ce chemin (classe inadaptée). **DÉDUIT** (le system bag n'a pas levé 94).
- **INCONNU / caveat honnête** : la liaison **ACM↔session** (le fait que coreauthd « attache » une session d'auth à
  l'uid côté SEP avant ContextCreate) est très probablement posée par **coreauthd / LocalAuthentication (userland, dyld
  cache)** — **non désassemblé ici**. Si c'est le cas, **aucune op keystore EP 0x12 seule** ne suffira à lever le 94 sans
  reproduire ce handshake userland. **INCONNU hors-ligne** ; à confirmer en désassemblant `coreauthd`/
  `LocalAuthenticationCredentialServices` (cache dyld, cible hors-ligne possible) ou par capture OOL scrd/EP 0x12 d'une
  session réussie.

### 15.4 Réponses directes A-D

- **A.** Classes distinctes VU (device/volume/backup/**system**/**session per-uid**/persona). L'ACM credential se rattache
  à une **session per-uid** (et l'état lock du **device keybag**), **pas** à un keybag **SYSTEM**. Un system bag ne
  suffit pas. **VU (classes) + DÉDUIT (session requise).** L'endroit où la classe/session est testée : `effective_bag_handle_actual`
  (validation (session,uid) ; « unexpected session: uid »). **VU.**
- **B.** L'uid devient « connu » par une **session keystore** (identité chargée « as session », indexée uid) — pas par
  `make_system_keybag`. L'op qui l'enregistre côté pur-keystore = `load_keybag`/établissement de session (**DÉDUIT**) ;
  la couche qui lie cette session à l'ACM pour l'enrôlement = probablement **coreauthd userland** (**INCONNU** hors-ligne).
- **C.** **Non** : aucun code 94/0x5e keystore/AKS dans le binaire AP (seule occurrence = offset de table de saut). 94 =
  **SEPOS-interne, INCONNU hors-ligne**. **VU (absence).**
- **D.** Le plus susceptible de faire passer 94→0 (DÉDUIT) : **remplacer `make_system_keybag` par l'établissement d'une
  SESSION per-uid** (keybag user chargé « as session » + unlock) pour l'uid visé, ou viser un uid déjà en session.
  **Caveat VU/INCONNU** : si la liaison ACM↔session est faite en userland (coreauthd), le pur keystore ne suffira pas —
  cible hors-ligne suivante = `coreauthd`/`LocalAuthentication` dans le cache dyld.

### 15.5 Points ouverts honnêtes

- **Preuve octet « session per-uid ⇒ ContextCreate=0 »** = non faite (DÉDUIT par élimination + recoupement §7.3). À
  trancher matériel (session user réelle vs system bag) ou en désassemblant coreauthd.
- **Valeur/sens de 94** = INCONNU (SEPOS-interne, hors binaire AP).
- **Op exacte qui enregistre la session ACM de l'uid** = INCONNU hors-ligne (probablement userland coreauthd).
- Rien n'est `vérifié` (binaire hors-ligne). Tout fait = `source: kext` (`macos/kernel.macho`, 13.7.8 /
  xnu-8796.141.3), VU / DÉDUIT / INCONNU comme marqué.

*Reverseur, 2026-12-07. Classes/sessions/sélecteurs uniquement. Aucun octet de clé/keybag/secret/credential extrait.
`source: kext` = `macos/kernel.macho`. Symboles VU : `effective_bag_handle_actual` @0x9964288, `set_device_keybag`
@0x995b05c, `unload_session_keybags` @0x9959760, `make_system_keybag` ipc @0x996e9e8, `ACMKeybagKernelService` /
`_currentDeviceStateFromDeviceKeybag` @0x92d9c30 (AppleCredentialManager). Aucun code 94/0x5e trouvé comme erreur dans
le binaire AP.*

---

## 16. (2026-12-07) coreauthd 13.7.8 : la vraie séquence session↔ACM avant ContextCreate

2026-12-07 — reverseur (Opus 4.8, capstone). **Cible** : `macos/extract/13.7.8/coreauthd.arm64e` (+ `biometrickitd.arm64e`),
binaires ObjC arm64e **de l'install d'Albert** (montage RO, **pas** de leak). But : trouver la séquence qui établit la
« session per-uid » que le SEP exige pour accepter `ACM ContextCreate` (scrd cat 0x24, EP 0x0a) — la pièce laissée
INCONNUE en §15. **Portée FORME/sélecteurs/architecture ; aucun octet de clé/secret extrait.** Convention **VU** /
**DÉDUIT** / **INCONNU**. `source: userland` = ces deux binaires. Rien n'est `vérifié` (lecture binaire).
Outillage : imports (`llvm-objdump --chained-fixups --bind`), métadonnées ObjC (parser maison des method-lists à
fixups chaînés), désassemblage annoté (stubs).

### 16.0 VERDICT (en tête, décisif)

**NI coreauthd NI biometrickitd ne créent le contexte ACM.** C'est le **processus CLIENT** (l'app/UI qui tient un
`LAContext`, via `LocalAuthentication`/`libACM`) qui émet `ACMContextCreate` — avec **son propre uid Unix** et **dans sa
session d'audit**. Preuves VU :
- **coreauthd** n'importe **aucun** `ACMContextCreate` ; il importe seulement `_ACMContextGetDataEx`, `_ACMContextSetDataEx`,
  `_ACMContextGetDataProperty`, `_ACMGetEnvironmentVariable`, `_ACMSetEnvironmentVariableWithAccessPolicy` (VU) — tous
  opèrent sur un contexte **déjà existant**. Son entrée est `_connectToExistingContext:…userId:auditSessionId:auditToken:…`
  (il **se connecte** à un contexte, il ne le crée pas) et il récupère la **forme externalisée depuis le LAContext du
  client** (chaînes VU « Failed to get externalized context from LAContext », « No externalized context », « Invalid
  acmContext. »). **VU.**
- **biometrickitd** n'importe **AUCUN** symbole ACM/keybag/keystore (VU) : il ne fait que **relayer** le blob acmContext
  (recoupe `biometrickit_protocol.md` §A.3 et §7.2). **VU.**

⇒ **La séquence qui « ouvre la session » n'est pas une commande scrd/keystore isolée que l'on aurait sautée** : c'est
l'**ouverture de session de login macOS** (loginwindow/securityd) qui pose (a) la **session d'audit** du process client
et (b) la **session keystore per-uid** (keybag user chargé « as session », §15). Notre run natif (uid 1000 brut, aucun
process client, aucune session d'audit, un simple `make_system_keybag`) ne reproduit **aucune** des deux → 94. **VU
(architecture) + DÉDUIT (c'est le login qui pose les 2 sessions).**
**La construction octet du cadre ContextCreate (origine exacte de l'uid) vit dans `LocalAuthentication`/`libACM` du
cache dyld — PAS dans coreauthd/biometrickitd. C'est la pièce qui reste INCONNUE hors-ligne sans ce binaire** (cf. §9,
cache dyld `LocalAuthenticationCredentialServices`, non re-désassemblé ce tour).

### 16.1 (A) Le champ « session UID » du cadre ContextCreate — DÉDUIT (uid Unix du client), origine exacte INCONNUE ici

- **VU** : coreauthd raisonne en **uid Unix** : `UIDFromUserName:`, `uid`, « Invalid uid: (%u) », « cannot get user name
  for matched uid », résolution via **OpenDirectory** (`kODAttributeTypeGUID`, `UserUUID`/`GroupUUID`, `kODSessionDefault`),
  et `_connectToExistingContext:…**userId:**auditSessionId:auditToken:`. Donc l'identité manipulée = **l'uid Unix du
  compte** (ex. 501/502), pas une valeur dérivée exotique.
- **DÉDUIT** : l'uid posé dans les 4 o du cadre ContextCreate (VU côté SEP, §13.2 `uid=*(u32)inData`) = **l'uid Unix du
  processus client** (très probablement l'uid du **jeton d'audit** du process, pas un uid arbitraire). **Notre uid 1000
  n'est pas une mauvaise *grandeur* en soi** (c'est bien un uid), mais c'est un uid **sans session** (voir B/C) → le
  problème n'est pas « 1000 au lieu de 501 » tout court, c'est « 1000 **sans session reconnue** ».
- **INCONNU hors-ligne** : l'instruction qui écrit l'uid dans le cadre (getuid/audit-token → payload) est dans
  `libACM`/`LocalAuthentication` (cache dyld), **pas** dans coreauthd. Non tranché ce tour.

### 16.2 (B) L'ordre réel des appels — VU (rôles) + DÉDUIT (préalables login)

Ce que coreauthd fait (VU), sur un contexte **déjà créé par le client** :
- `_acmContextForUUID:failureHandler:` → récupère le contexte ACM (par UUID) **externalisé par le client**.
- `_setVariable:value:contextUUID:` → **`_ACMSetEnvironmentVariableWithAccessPolicy`** (pose des **variables
  d'environnement ACM** sur le contexte). `_variable:withContextUUID:` → `_ACMGetEnvironmentVariable`.
- `_setProtectedData:acl:contextUUID:` → `_ACMContextSetDataEx` ; `_protectedDataWithBundleId:contextUUID:` →
  `_ACMContextGetDataEx` ; `aclForKey:contextUUID:` → `_ACMContextGetDataProperty`. (Tous **VU**, call-sites @0xf26c/
  0xf6dc/0xf928/0xfbbc/0xfe08.)
- Keybag : coreauthd **observe** seulement l'état de verrou (`_MKBGetDeviceLockState` MobileKeyBag, `KeyBagLockStatusObserver
  initWithUserId:`, notif `com.apple.mobile.keybagd.lock_status`). Il **ne déverrouille pas** et **ne charge pas** de
  keybag. **VU.**

→ **L'ordre « zéro → ContextCreate réussi » n'est donc PAS une liste de selectors scrd émis par coreauthd.** La
préséquence vit **avant/ailleurs** (DÉDUIT) : (1) **login** (loginwindow) → securityd **charge+déverrouille le keybag
user « as session »** pour l'uid → le keystore enregistre une **session per-uid** (§15) ; (2) le **process client**
ouvre un `LAContext` → `libACM` fait **ContextCreate(uid)** dans cette session (réussit → handle) ; (3) le client
**externalise** le contexte et le passe à coreauthd (`_connectToExistingContext`) et/ou à biometrickitd. **Notre chaîne
native saute (1) et (2).**

### 16.3 (C) Nature de la session — DEUX sessions, dont une exige un vrai login (VU indices + DÉDUIT)

- **Session d'audit** (securityd/kernel) : `_connectToExistingContext:…auditSessionId:auditToken:` + `_auditToken`/
  `_auditSessionId` (VU). Le SEP/keystore lie les opérations credential au **jeton d'audit** du process. **Reproductible
  hors login macOS = NON** (un `audit_token_t` valide vient du noyau pour un vrai process de session). **VU (champ) +
  DÉDUIT (non falsifiable facilement).**
- **Session keystore per-uid** : keybag user chargé « as session » (§15), **pas** un `make_system_keybag`. **DÉDUIT**
  (recoupe §15 + « unexpected session: uid »).
- **État device-unlocked** : observé (`_MKBGetDeviceLockState`). **VU** (observation ; l'ACM se cale dessus).
- **Franc** : la **session d'audit** et la **session keystore per-uid** sont posées par **loginwindow/securityd** lors d'un
  login réel ; **toutes deux ne sont pas reproductibles par de simples commandes scrd/EP 0x12** sans rejouer la couche
  login/securityd. C'est la limite honnête.

### 16.4 (D) L'erreur 94 côté userland — pas de handler, mais la « session-state » confirmée (VU)

- **VU** : coreauthd ne contient **aucun** chemin qui teste/mappe `94`/`0x5e` (1 seul immédiat `0x5e` dans tout le
  binaire, non lié à une erreur ACM). Aucun `kLAError`/`ACMError` de valeur 94. (coreauthd utilise `LAErrorDomain` /
  `kLAError*`, numérotation LA distincte.)
- **VU, indice fort** : coreauthd manipule une variable **`ignore-session-state`** (cstring @`0x10005015c`, référencée
  @`0x10003a3d0`) — posée via le monde ACM env-var. → **le SEP/ACM a bien un gate « session-state »** qu'une variable
  peut demander d'ignorer. Cela **confirme** que l'échec 94 est un **refus de précondition de session** (et non un
  format). **VU (présence du levier) ; DÉDUIT** = `ignore-session-state` relâche précisément ce gate — **mais** elle est
  posée **sur un contexte déjà créé** (`SetEnvironmentVariable` après ContextCreate), donc **elle n'aide pas** à franchir
  le ContextCreate initial. **La valeur/sens exact de 94 reste SEPOS-interne, INCONNU** (cf. §14/§15).

### 16.5 (E) Verdict actionnable — modif minimale la plus prometteuse

- **VU** : ContextCreate n'est émis **ni par coreauthd ni par biometrickitd** → pour le chemin natif, **il faut
  reproduire ce que fait `libACM` du client**, qui exige (a) un **uid avec session keystore vivante** et (b) une
  **session d'audit**. 
- **DÉDUIT (par ordre de vraisemblance)** :
  1. **Cibler l'uid d'un compte réellement ouvert** (session login existante), **pas** un uid synthétique 1000, **et**
     poser cet uid dans le cadre ContextCreate — après avoir, côté keystore, la **session per-uid** de ce compte (keybag
     user « as session », §15) **au lieu** de `make_system_keybag`. 
  2. Si l'on ne peut pas obtenir de **jeton d'audit** valide pour cet uid (hors login), **ContextCreate restera refusé**
     (94) : la session d'audit est posée par securityd/loginwindow. **DÉDUIT** (c'est le mur le plus dur).
- **INCONNU / franc** : la **preuve octet** que « session per-uid + audit ⇒ ContextCreate=0 », et **l'origine exacte de
  l'uid** dans le cadre, sont dans **`LocalAuthentication`/`libACM` (cache dyld)** — **à désassembler** pour finir (cible
  du prochain tour : l'image `LocalAuthentication`/`LocalAuthenticationCredentialServices` du cache dyld 13.7.8, §9).
  **biometrickitd n'apportera rien de plus** (0 import ACM) — **pas besoin d'un §17 biometrickitd**.

### 16.6 Points ouverts honnêtes

- **Origine octet de l'uid du cadre ContextCreate** + **preuve session⇒succès** = dans le **cache dyld libACM/LA**, pas
  dans coreauthd/biometrickitd → **INCONNU hors-ligne tant que ce binaire n'est pas désassemblé**.
- **Reproductibilité hors login** : la **session d'audit** (audit_token) et la **session keystore per-uid** proviennent
  de **loginwindow/securityd** — probablement **non reproductibles** par scrd/EP 0x12 seuls. À confirmer (expérience
  matériel : tenter ContextCreate avec l'uid d'une session ouverte + keybag user « as session »).
- **`ignore-session-state`** : levier ACM env-var confirmé, mais posé **après** ContextCreate → ne débloque pas la
  création initiale. Sens précis = **INCONNU**.
- Valeur/sens de 94 = **INCONNU** (SEPOS-interne, §14/§15).
- Rien n'est `vérifié` (lecture binaire). `source: userland` = `macos/extract/13.7.8/{coreauthd,biometrickitd}.arm64e`
  (binaires d'Albert, pas de leak). VU / DÉDUIT / INCONNU comme marqué.

*Reverseur, 2026-12-07. Architecture/sélecteurs/imports uniquement ; aucun octet de clé/secret/credential/uid extrait.
Faits VU clés : coreauthd importe `_ACMContextGetDataEx/SetDataEx/GetDataProperty` + `_ACM{Get,Set}EnvironmentVariable*`
mais **pas** `_ACMContextCreate` ; `_connectToExistingContext:…userId:auditSessionId:auditToken:` @0x10001b6c0 ;
SecureStorage `_setVariable…`→`_ACMSetEnvironmentVariableWithAccessPolicy` @0xf6dc, `_setProtectedData…`→`_ACMContextSetDataEx`
@0xfbbc, `_protectedDataWithBundleId…`→`_ACMContextGetDataEx` @0xfe08 ; `_MKBGetDeviceLockState` (observe) ; biometrickitd
= 0 import ACM/keybag. `source: userland` (install 13.7.8 d'Albert).*

---

## 17. (2026-12-07) match-pour-déverrouillage : l'acmContext est-il validé par le SEP ?

2026-12-07 — reverseur (Opus 4.8, capstone). **Cible** : `AppleMesaSEPDriver::commandStartMatch` @`0xfffffe0009790d8c`
(EP 0x08 sbio) dans `macos/kernel.macho` (13.7.8), pour trancher la question laissée en `sbio_match.md` §D2 : un match
**kMatchingFlagMatchForUnlock** exige-t-il un acmContext valide (→ mur ACM §16), ou l'acmContext est-il
optionnel/non-bloquant côté AP quand le keybag est déjà déverrouillé ? **Portée FORME/flux uniquement ; aucun octet de
template/jeton/clé extrait.** Convention **VU** / **DÉDUIT** / **INCONNU**. `source: kext` = `macos/kernel.macho`. Rien
n'est `vérifié`. ⚠️ Les adresses de `sbio_match.md` (0x9783c0c…) étaient d'une autre tranche ; symboles re-résolus ici :
`commandStartMatch` @`0x9790d8c`, `handleMatch` @`0x97a1f98`, `isEnabledForUnlock` @`0xa449240`, `getLockState`
@`0xa447044` (IOBiometricService/CachedUserContext).

### 17.0 VERDICT (en tête)

- **(A) Côté AP, le match-arm tolère un acmContext de longueur 0 — il émet quand même la commande au SEP.** Dans la
  branche qui porte le 0x27 (famille **unlock/extend-enrollment**), le test VU `cbz w2, <emit>` (`w2` = longueur de
  l'acmContext) **saute la copie et va directement au `sepTransact(0x27)`** quand la longueur vaut 0. Idem dans la
  branche 0x25 (credential-set). → **l'AP ne bloque PAS sur un acmContext absent/0** ; il n'y a **aucune branche
  "unlock" qui exige un acmContext non nul avant d'armer**. **VU.**
- **(B) Le jeton 16 o de l'acmContext = le handle de contexte ACM** (= l'ID de credential-set 16 o aléatoire rendu par
  `ContextCreate`/`CreateCredentialSet`, §13.3). Chemin rapide 16 o (`ldr q0`/`str q0`) sinon `memcpy` ≤ 0x20 o depuis
  `matchInit+0x24` (0x27) / `matchInit+0x14` (0x25) vers `this+0x1d8c`. **VU** (forme) ; **DÉDUIT** (= handle ACM, recoupe
  §13 : 16 o = ID credential-set). Son origine amont = la couche ACM du **client** (loginwindow pour l'unlock), §16.
- **(C) Le gate keybag/unlock est côté AP, dans le CALLER (IOBiometricService), pas dans commandStartMatch.** Le seul
  pré-gate de `commandStartMatch` lui-même est `isMesaDeviceAvailable` @`0x97a55f8` (capteur présent). Le gate
  `isEnabledForUnlock` / `getLockState` est dans `IOBiometricService` (il **arme ou s'abstient** selon l'état verrou,
  `sbio_match.md` §D2). → une fois le keybag déverrouillé (ce qu'on sait faire, `change_lock_state` n=5),
  `isEnabledForUnlock` devient vrai et l'AP **arme le 0x27 → capture → 0x09**. **VU (structure) + DÉDUIT (enchaînement).**
- **(D) La vérification native SANS session ACM de login est PLAUSIBLE — à un seul inconnu près : la validation de
  l'acmContext par le SEP.** Le kext **ne valide pas** l'acmContext pour l'unlock (il l'émet même vide) ; **si le SEP non
  plus** (pour le flag unlock), alors un match natif est atteignable avec keybag déverrouillé + acmContext **nul/omis**.
  **Ce "si" n'est pas tranchable depuis `macos/kernel.macho`** (code SEPOS) — c'est l'unique gate à lever
  expérimentalement. **VU (AP) + INCONNU (SEP).**

### 17.1 La tolérance acmContext=0 — VU (branche 0x27, unlock/extend)

`commandStartMatch` charge `_matchFlags` depuis `matchInit[0]` (`ldr d0,[x20]; str d0,[this+0x1d70]`, VU) puis dispatche
par bits. Branche **0x27** (prise par `tbz w8,#1,…` → **bit 1 posé**) :
```
0x9790ef0: tbnz w8,#0, <invalid>     ; bit0 aussi posé -> "Invalid match flag combination
                                        kMatchingFlagMatchForUnlock | kMatchingFlagMatchForExtendEnrollment"
0x9790ef4: cbz x20, <assert>         ; matchInit nul -> assert
   ...
0x9790f2c: cbz w2, 0x9790f64         ; *** longueur acmContext == 0  -> saute la copie, va EMETTRE ***
0x9790f30: cmp w2,#0x10 ; b.ne …     ; sinon chemin rapide 16 o / memcpy (<0x21)
0x9790f64: … mov w1,#0x27 ; mov w3,#0x3c ; blraa  (sepTransact 0x27, 60 o)
```
→ **La longueur 0 de l'acmContext mène droit au `sepTransact(0x27)`** sans copie ni assert : **le 0x27 part au SEP même
sans acmContext**. **VU.** (La même structure `cbz w2,<emit>` existe dans la branche 0x25 à `0x9791024`.) L'assert
`matchInit && matchInit->data.acmContext.length && (…<=32)` (@`0x9791608`) n'est atteint **que** par `matchInit` nul ou
combinaison de flags invalide — **pas** par `acmContext.length==0` sur le chemin d'émission. **VU.**

### 17.2 Mapping flag→commande (VU indices)

- **0x27 = famille unlock / extend-enrollment** : la seule combinaison invalide testée dans cette branche est
  `kMatchingFlagMatchForUnlock | kMatchingFlagMatchForExtendEnrollment` (string VU @`0x9791624`) → les deux bits de cette
  branche (bit1 + bit0) **sont** Unlock et ExtendEnrollment. → **MatchForUnlock passe par le 0x27**. **VU (string) +
  DÉDUIT (bit1/bit0 = {unlock, extend}, l'un des deux = unlock).**
- **0x25 = credential-set** : combinaison invalide `kMatchingFlagMatchForCredentialSet | kMatchingFlagMatchForExtendEnrollment`
  (string VU @`0x979166c`) dans la branche bit3/bit4. **VU.**
- Masques de flags VU : `_matchFlags & {0x01,0x02,0x08,0x10,0x80}` (asserts). Le bit exact (0x01 vs 0x02) de
  `kMatchingFlagMatchForUnlock` n'est pas nommé numériquement dans ce binaire → valeur exacte = **INCONNU** (dans
  l'enum BiometricKit/IOBiometricService ; non bloquant : la famille 0x27 est identifiée).

### 17.3 Couplage keybag↔match — VU (gate dans le caller)

- `commandStartMatch` ne teste **que** `isMesaDeviceAvailable` (capteur) avant d'armer ; il **ne consulte pas**
  `isEnabledForUnlock`/`getLockState`. **VU.**
- Le gate verrou est dans `IOBiometricService` (`isEnabledForUnlock` @`0xa449240`, lit `CachedUserContext::getLockState`
  @`0xa447044`) : s'il est faux, l'AP **s'abstient** (répond "noMatch" localement, n'émet jamais 0x09) ; s'il est vrai,
  il arme. (Recoupe `sbio_match.md` §D2.) **VU.**
- → **Une fois le keybag déverrouillé nativement** (`change_lock_state`, VU n=5, `keybag_native_path.md`),
  `isEnabledForUnlock` **devrait** devenir vrai et le chemin `0x27 → 0x8001(capture) → 0x09(verdict)` être armé par l'AP.
  **DÉDUIT** (la lecture du kext montre le couplage ; le passage à "vrai" après notre unlock reste à confirmer matériel).

### 17.4 Ce que le kext NE peut PAS dire (honnête) — la validation SEP

- **Le kext ne valide pas l'acmContext** pour l'unlock (il émet le 0x27 même vide, 17.1). **Que le SEP le valide ou non
  pour le flag unlock = INCONNU** (code SEPOS, hors `macos/kernel.macho`). C'est exactement l'hypothèse §D2 de
  `sbio_match.md`, ici **précisée** : le couplage éventuel "acmContext valide requis" serait **purement côté SEP**, car
  l'AP, lui, laisse passer un acmContext nul. **VU (AP) / INCONNU (SEP).**
- Recoup §16 : pour un unlock macOS réel, l'acmContext 16 o = le handle du contexte ACM du **client loginwindow** (créé
  par `ContextCreate` dans sa session). Si le SEP exige ce handle valide même pour l'unlock, on retombe sur le mur ACM
  (§16). Si le SEP se contente du **keybag déverrouillé** (et ignore un acmContext nul), l'unlock natif est libre.

### 17.5 (D) Verdict actionnable — vérification native sans session ACM de login

- **Atteignable : OUI, sous une condition unique à tester** (le SEP doit tolérer un acmContext nul pour le flag unlock).
  **VU** : rien côté AP n'impose un acmContext valide pour armer un match unlock ; le seul gate AP (keybag/unlock) est
  franchi par notre `change_lock_state` déjà éprouvé. **INCONNU** : la validation SEP de l'acmContext.
- **Séquence native minimale (DÉDUIT, à partir du VU) :**
  1. **EP 0x12** : déverrouiller le keybag de l'utilisateur enrôlé (`change_lock_state`, route éprouvée n=5) → vise à
     rendre `isEnabledForUnlock` vrai.
  2. **EP 0x08** : `commandStartMatch` avec `_matchFlags = kMatchingFlagMatchForUnlock` (famille 0x27) et **acmContext de
     longueur 0** (omis) — permis par l'AP (17.1). Payload 0x27 = 0x3c o (début de `match_init_v1_t`+8, acmContext vide).
  3. **EP 0x08** : laisser `handleMatch` dérouler `0x8001` (capture) → sous-résultats → **`0x09`** (verdict).
  4. Lire le verdict 0x09 (`match_info_t`, +0x00 = 0x1f5 succès / 0xffffffff échec, déjà `vérifié` §13c de `sbio_match.md`).
  - **VU** : étapes 2-4 sont la séquence d'armement/verdict du kext. **DÉDUIT** : que le SEP rende un 0x09 exploitable
    avec acmContext nul (le point à trancher). **Écriture SEP (0x27 sans acmContext = cadre neuf) = go d'Albert.**
- **Si le test échoue** (SEP refuse / 0x09 absent ou erreur) ⇒ le SEP **exige** un acmContext valide même pour l'unlock
  ⇒ retour au mur ACM §16 (il faudrait le handle d'un `ContextCreate` réussi, donc une session). Dans ce cas, la pièce
  manquante est dans **libACM/LocalAuthentication (cache dyld)** — déjà noté §16 comme prochaine cible. **Mais tant que
  ce test n'est pas fait, la vérification native reste la voie la plus proche d'un succès** (contrairement à
  l'enrôlement, muré §16).

### 17.6 Points ouverts honnêtes

- **Validation SEP de l'acmContext pour l'unlock** = **INCONNU** (SEPOS). Seul un test matériel (0x27 acmContext nul,
  keybag déverrouillé) tranche. C'est l'expérience décisive.
- **Valeur numérique exacte** de `kMatchingFlagMatchForUnlock` (0x01 vs 0x02) = INCONNU ici (enum BiometricKit) ; la
  famille 0x27 est identifiée (VU).
- **Passage de `isEnabledForUnlock` à vrai** après notre `change_lock_state` natif = **DÉDUIT**, à confirmer (lecture
  d'état, non destructif).
- Rien n'est `vérifié` (binaire hors-ligne). `source: kext` = `macos/kernel.macho` (AppleMesaSEPDriver, 13.7.8).

*Reverseur, 2026-12-07. Flux/flags uniquement ; aucun octet de template/jeton/clé extrait. Faits VU : `commandStartMatch`
@0x9790d8c émet 0x27 (famille unlock/extend, 0x3c o) / 0x25 (credential-set, 0x44 o) ; `cbz w2,<emit>` (acmContext len 0
toléré, 0x27 @0x9790f2c, 0x25 @0x9791024) ; pré-gate = `isMesaDeviceAvailable` @0x97a55f8 ; gate verrou dans
IOBiometricService (`isEnabledForUnlock` @0xa449240, `getLockState` @0xa447044). Validation SEP de l'acmContext = INCONNU
(hors binaire AP).*

---

## 18. (2026-12-07) enrôlement natif : le jeton 16 o est-il validé par le SEP, ou liable via verify_secret(0x21) sur notre keybag ?

2026-12-07 — reverseur (Opus 4.8, capstone). **Cible** : `AppleSEPKeyStore` (`verify_secret` 0x21) + `AppleMesaSEPDriver`
(`commandStartEnroll` 0x03 / `enroll_indata_v2_t`) dans `macos/kernel.macho` (13.7.8), pour trancher si le **jeton 16 o**
d'enrôlement est **validé par le SEP** (→ mur ACM §16) ou simplement **lié au keybag/session** via `verify_secret` (→
atteignable nativement). **Portée FORME/flux uniquement ; aucun octet de secret/template/jeton extrait.** Convention
**VU** / **DÉDUIT** / **INCONNU**. `source: kext` = `macos/kernel.macho`. Rien n'est `vérifié`.

### 18.0 VERDICT (en tête)

- **(A/B) Toute la VALIDATION du jeton 16 o et du secret est SEPOS-interne — invisible dans `kernel.macho`.**
  `verify_secret` (0x21) est **packagé puis envoyé au SEP** : `__ipc_verify_secret_v1` @`0x9970c7c` n'appelle que
  `_gen_ipc_header` @`0x9982cb0` + le codec `_code_ipc_verify_secret` @`0x997b0c4` (primitives `__word`/`__blob`), **aucun
  appel ACM**, et `secretFromInput` @`0x994da00` se contente de **copier** le blob d'entrée (borné 0x1000). Côté sbio,
  `commandStartEnroll` ne fait que **transmettre** `enroll_indata_v2_t` au SEP. → **le kext AP ne valide ni le secret ni
  le jeton** ; il relaie des valeurs **choisies par l'AP**. Ce que le SEP en fait (valider vs lier) **n'est pas
  reconstructible hors-ligne**. **VU (AP ne valide pas) / INCONNU (SEP).**
- **(C) Le jeton 16 o est CHOISI PAR L'AP (VU, §8.1) — pas minté par le SEP.** `ACMCredentialSetProperty(0x64, 16 o)`
  **recopie les 16 o verbatim**, sans crypto ; le jeton n'apparaît dans **aucun** buffer SEP→AP (VU §7.2/§8.1). → **rien
  n'empêche, côté format, d'enrôler avec un jeton 16 o de notre choix** lié à **notre** keybag natif. Le **seul** verrou
  possible restant est une **validation SEPOS** (le SEP exigerait que ce jeton soit un credential **pré-enregistré dans
  un credential-set ACM** créé par `ContextCreate`+`AddCredentialWithScope`). **Cette exigence n'est ni confirmée ni
  infirmée par `kernel.macho`.** **DÉDUIT (plausible : liaison keystore, pas ACM) / INCONNU (à trancher au doigt).**
- **(D) Séquence native d'enrôlement = déductible et cohérente** (18.3), avec **un seul inconnu** : la validation SEPOS
  du jeton. C'est l'expérience au doigt qui tranche (comme §17 pour l'unlock).

### 18.1 (A) `verify_secret` (0x21) — ce qui est VU vs SEPOS-interne

- **VU (flux AP)** : requête `verify_secret` = `{ handle keybag, secret[6 o] (blob#1), credential[16 o] (blob#2) }`
  (forme §7.3), **sérialisée** par `_code_ipc_verify_secret` (`__word`/`__blob`) dans un en-tête IPC
  (`_gen_ipc_header`) et **envoyée au SEP**. `__ipc_verify_secret_v1` **ne touche à rien d'ACM** (aucun `bl` vers
  AppleCredentialManager ; seuls `gen_ipc_header` + une allocation). `secretFromInput` **copie** le secret d'entrée tel
  quel. → **l'AP ne vérifie pas** la provenance du credential 16 o ; il le transmet. **VU.**
- **INCONNU (SEP)** : si le SEP **valide** le credential 16 o (contre un credential-set ACM / une ACL) ou s'il le **lie**
  simplement (enregistre un jeton de preuve attaché au keybag déverrouillé) **n'est pas dans ce binaire** — le handler
  `verify_secret` s'exécute dans **SEPOS**. **DÉDUIT (modèle AKS + §8.1)** : le SEP traite le credential comme une
  **preuve opaque bornée à la session keybag authentifiée** (il la régénère/compare en interne, §1.4), **pas** comme un
  objet dont il vérifie l'origine — donc **n'importe quelle valeur consistante** devrait convenir **tant que le secret
  (passcode) est bon et le keybag déverrouillé**. **Non prouvable hors-ligne.**

### 18.2 (B) `0x03 commandStartEnroll` — couplage keystore (verify_secret↔enroll), pas ACM visible

- **VU** : `commandStartEnroll` @`0x9790a30` (AP) valide l'environnement (`isMesaDeviceAvailable`, `!_mesaDisabled`) puis
  **transmet** `enroll_indata_v2_t` au SEP et lance la capture (`0x8001`). Le champ jeton = `{usingAuthToken, tokenLength
  ≤ 32, token[32]}` (§A.1). Le chemin de la trace = **`usingAuthToken = 0`** (CredentialSet) + `tokenLength = 0x10` +
  `token` = le **même 16 o** que `verify_secret` blob#2 (VU trace §7.2). **Aucun contrôle AP** du token contre un
  `ContextCreate`/credential-set. **VU.**
- **DÉDUIT** : le couplage réel est **keystore** — `verify_secret` **enregistre** le credential 16 o contre le keybag
  authentifié, et l'enrôlement 0x03 **présente le même** credential (cohérence par-session). Le fait que ce soit la
  **même valeur** dans `verify_secret`, `0x03` et le `0x27` d'auto-vérif (VU trace) **est un couplage par identité de
  valeur**, pas une preuve d'une validation ACM. **DÉDUIT / INCONNU** = si le SEP exige en plus que ce 16 o ait été
  **lié à un credential-set ACM** (`ContextCreate`+`AddCredentialWithScope`, §8.2) avant de l'accepter → alors mur §16.
  **Non visible dans `kernel.macho`.**

> **Distinction clé (VU, recoupe §13 vs §8.1)** : il existe **deux** objets 16 o dans l'univers ACM —
> (i) le **credential** (valeur **AP-choisie**, `ACMCredentialSetProperty`, §8.1) = **le jeton d'enrôlement** de la trace ;
> (ii) le **handle de credential-set** (16 o **aléatoire minté par le SEP** dans `CreateCredentialSet`/`ContextCreate`,
> §13.3). **Le jeton d'enrôlement est (i), pas (ii)** → il n'est **pas** intrinsèquement un objet SEP-minté. C'est ce qui
> rend l'enrôlement natif **envisageable** sans `ContextCreate`, **si** le SEP ne réclame pas la liaison (i)↔credential-set.

### 18.3 (D) Séquence native minimale d'enrôlement — VU vs DÉDUIT

```
1. EP 0x12  create_keybag + change_lock_state (unlock)   [VU acquis, n=5 — keybag natif créé+déverrouillé]
2. EP 0x12  verify_secret (0x21) :
      { handle = notre keybag (neg_uid), secret[6 o] = dérivé de NOTRE passcode (posé via change_secret),
        credential[16 o] = CHOISI PAR NOUS }                [VU forme ; DÉDUIT : enregistre notre jeton]
3. EP 0x08  0x03 commandStartEnroll :
      enroll_indata_v2_t{ uid = notre uid, usingAuthToken = 0, tokenLength = 0x10, token = notre 16 o } [VU forme]
4. EP 0x08  poses du doigt (HUMAIN) → handleEnrollment : 0x8001 (capture) × N → sous-résultats          [VU flux]
5. EP 0x08  0x6c (persistance catacomb) → 0x27 (auto-vérif, acmContext = notre 16 o) → 0x09 (verdict)    [VU flux]
      + SAVE xART EP 0x13 (route éprouvée)                                                                [VU acquis]
```
- **VU** : la forme de chaque message (verify_secret, 0x03, 0x8001/0x6c/0x27/0x09), et le fait que le jeton est AP-choisi
  (§8.1) et relayé sans contrôle AP (18.1/18.2).
- **DÉDUIT** : que `verify_secret` **enregistre** notre jeton sur notre keybag et que `0x03` l'accepte parce qu'il
  **correspond** (couplage keystore), sans exiger de `ContextCreate` ACM.
- **secret 6 o (passcode)** : **VU** `secretFromInput` ne fait que copier le blob ; le SEP le compare au keybag. → le
  secret à présenter = **celui que nous avons posé** (notre `change_secret`, cf. `keybag_native_path.md` / change_secret
  0x07). La **forme exacte** du 6 o (PIN brut vs dérivé) = **INTERPRÉTÉ** (§7.3) ; mais elle doit être **la nôtre**, pas
  celle d'un compte macOS. **DÉDUIT** (cohérent : on contrôle le secret puisqu'on a fait `change_secret`).

### 18.4 L'unique inconnu décisif (honnête)

- **La validation SEPOS du jeton 16 o** (A/B) : le SEP **lie**-t-il simplement notre credential au keybag (→ enrôlement
  natif **OK**), ou **exige**-t-il qu'il provienne d'un credential-set ACM créé par `ContextCreate` (→ mur §16) ?
  **Impossible à trancher depuis `kernel.macho`** (handlers `verify_secret`/enroll dans SEPOS). **Tous les indices VU
  convergent vers "liaison keystore, jeton AP-choisi"** (§8.1 AP-choisi/no-crypto ; AP ne valide pas ; §1.4 le SEP
  régénère/compare en interne = cohérent avec une preuve bornée-session), **mais ce n'est pas une preuve**.
- **Second inconnu** (mineur) : l'auto-vérif `0x27` de fin d'enrôlement porte un acmContext (= notre 16 o) ; comme pour
  l'unlock (§17), l'AP **tolère** cet acmContext et la **validation SEP est l'inconnue** — ici la valeur est notre jeton,
  déjà enregistré en 2, donc cohérente.
- **Expérience qui tranche (au doigt, écriture SEP = cadre neuf → go d'Albert)** : sur notre keybag natif déverrouillé,
  `verify_secret` avec **notre** secret + un jeton 16 o **arbitraire mais consistant**, puis `0x03` avec le même jeton,
  puis poser le doigt. Si l'enrôlement progresse (captures acceptées, `0x6c`/`0x09` OK) → **le jeton n'est PAS validé
  contre l'ACM** → enrôlement natif **acquis**. S'il est refusé tôt (verify_secret ou 0x03 renvoie une erreur) → le SEP
  exige la liaison credential-set ACM → retour au mur §16 (il faudrait `ContextCreate`, donc la session, §16).

### 18.5 Verdict synthétique

- **Peut-on enrôler avec un jeton 16 o CHOISI PAR NOUS, sur NOTRE keybag natif, sans ACM `ContextCreate` ?**
  **DÉDUIT : OUI, probablement** — le jeton est AP-choisi (VU), l'AP ne le valide pas (VU), et le couplage observé est
  keystore (verify_secret↔enroll, DÉDUIT). **Condition / inconnu unique** : que le SEP ne réclame pas, en interne, que ce
  jeton soit un credential d'un credential-set ACM (INCONNU SEPOS). C'est **le seul test au doigt** qui sépare
  « enrôlement natif acquis » de « mur ACM §16 ». Contrairement à l'enrôlement *via la couche ACM de login* (muré §16),
  **la voie keystore-directe (verify_secret → 0x03) est, côté AP, entièrement ouverte et pilotable**.
- Rien n'est `vérifié` (binaire hors-ligne). `source: kext` = `macos/kernel.macho` (AppleSEPKeyStore + AppleMesaSEPDriver,
  13.7.8).

*Reverseur, 2026-12-07. Flux/forme uniquement ; aucun octet de secret/jeton/template extrait. Faits VU :
`__ipc_verify_secret_v1` @0x9970c7c = `gen_ipc_header`+codec, **aucun ACM** ; `secretFromInput` @0x994da00 = copie bornée ;
`_code_ipc_verify_secret` @0x997b0c4 sérialise `{handle, secret[6], credential[16]}` ; `commandStartEnroll` @0x9790a30
relaie `enroll_indata_v2_t` (token usingAuthToken=0/len 0x10) ; jeton 16 o = AP-choisi (§8.1), ≠ handle credential-set
SEP-minté (§13.3). Validation SEPOS du jeton = INCONNU (hors binaire AP).*
