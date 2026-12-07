# CredentialSet 16 o du `commandStartEnroll` (sbio 0x03) — structure, dérivation, et VERDICT A/B/C pour l'enrôlement natif

2026-12-07 — agent reverseur (ALARM, Opus 4.8, **hors-ligne, lecture seule**). **Question décisive** : le CredentialSet
de 16 o porté par `enroll_indata_v2_t +0x10` (`usingAuthToken=0`, `tokenLength=16`) qui AUTORISE l'enrôlement — l'AP
(Linux natif) peut-il le **fabriquer/dériver** lui-même, ou est-il **irréductiblement scellé** par l'ACM/LocalAuth
userland macOS ? **Portée FORME / dérivation uniquement. Aucun octet de credential/secret/clé/UUID/contexte ACM extrait**
(seuls les offsets structurels non-secrets et les longueurs sont lus). Rien envoyé au SEP, aucun code `driver/` modifié,
rien passé en `vérifié`.

**Ceci est une SYNTHÈSE de l'existant** (directive Albert « ne pas réinventer ») + une re-VU directe de la structure dans
la trace. Sources : `docs/native_enroll_sensor.md` §1.2/§2/§4, `docs/acm_token.md` §7 (recoupement OOL) / §8.1 (libACM
credential) / §9-§12 (contexte ACM, scrd), `docs/sks_keybag_unlock.md` §8 (unlock natif VÉRIFIÉ) / §10 / §11 (J24
kc_wrap) / §12 (round-trip J25), `docs/native_credential_blob.md` (blob keystore = brut), `docs/biometrickit_protocol.md`
§A/§c, `docs/sks_unlock_token.md`, mémoire `acm-wall-verification-pivot`, `native-kcwrap-enroll-open`.

Convention : **VU** = lu dans la trace (octet/offset) ou au désassemblage (adresse/immédiat) ; **DÉDUIT** = interprété ;
**INCONNU** = non tranché par ce binaire/cette trace. `source: trace` = `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll`
(enrôlement réel réussi, uid 502, OOL inclus) ; `source: kext` = `macos/kernel.macho` (13.7.8, bundles
`AppleSEPKeyStore`, `AppleCredentialManager`). **Rien n'est `vérifié`** (aucun enroll natif n'a tourné).

---

## VERDICT (en tête) — **B** : valeur dérivable côté AP, mais acceptation de l'enroll-gate à tester (J26)

> **(B) Le SEP accepte peut-être un credential faible.** La **valeur** 16 o du CredentialSet est **100 % fabricable par
> l'AP** (objet mémoire local, octets verbatim, aucune forge SEP, aucune clé SEP qui la vérifie dans un chemin
> AP-lisible, aucun format imposé par le keystore) → **ce n'est PAS (C) un objet irréductiblement scellé userland.**
> **MAIS** dans le chemin macOS réel, ce credential n'est **pas évalué seul** : il est présenté **conjointement** à un
> secret passcode-dérivé (`verify_secret` 0x21 blob#1, 6 o) et embarqué dans un **contexte ACM** (ACL passcode/bio,
> handle minté par scrd côté SEP). **Savoir si l'enroll-gate du SEP accepte une valeur 16 o AP-choisie SANS cet état ACM
> passcode-validé est SEP-interne, non lisible hors-ligne.** → ce n'est donc **pas (A) acquis** : c'est **exactement ce
> que J26 doit trancher** par un probe `0x03` sans doigt (cf. §5).

**Raison décisive** : aucun chemin AP-lisible (ni keystore EP 0x12, ni libACM `AppleCredentialManager`) ne montre les
16 o comme un **MAC/signature sous une clé SEP** ni comme une **sortie du SEP** ; au contraire ils sont **posés verbatim
par l'AP** (`_LibCall_ACMCredentialSetProperty`, prop 0x64, VU) et n'apparaissent que comme **ENTRÉE** sur le fil
(`verify_secret` blob#2, `0x03` token, contexte ACM 0x27/0x06 — jamais dans une réponse SEP, VU trace). Le mur n'est donc
pas crypto-scellé ; il est **politique SEP** (le gate `verify_secret`+ACL passcode), analogue au mur J21/J22 (−13/−5) —
et la surprise J24 (kc_wrap keyclass 7 accepté sans passcode) montre que ce gate peut céder de façon non prédictible
hors-ligne. D'où **B**, pas A ni C.

---

## 1. STRUCTURE du CredentialSet 16 o (Q1) — grammaire octet-près

### 1.1 Sur le fil sbio 0x03 : une valeur opaque brute de 16 o, SANS en-tête — VU (trace)
Re-VU directe dans `sep.log.ool/003329_08_A.bin` (seq 3329, EP 0x08, requête `commandStartEnroll`). Payload
`enroll_indata_v2_t` à **file +0x1c** (gt_packet : +0x14 = `03 00 00 00` opcode, +0x18 = `44 00 00 00` len 0x44). Octets
structurels non-secrets lus :

| offset struct (file) | octets VUS | champ |
|---|---|---|
| +0x00 (0x1c) | `00 00 00 00` | flags |
| +0x04 (0x20) | `f6 01 00 00` = **502** | userID |
| +0x08 (0x24) | `00 00 00 00` = **0** | **usingAuthToken = 0 → CredentialSet** |
| +0x0c (0x28) | `10 00 00 00` = **16** | **tokenLength = 16** |
| +0x10 (0x2c) | 16 o (NON extraits) | **CredentialSet : valeur opaque brute** |

→ **Sur le fil, le CredentialSet = 16 octets bruts, point.** Pas de type, pas de longueur-magic, pas de préfixe DER, pas
de MAC distinguable dans la trame. La grammaire ObjC VU côté userland est `{?="usingAuthToken"I"tokenLength"I"token"[32C]}`
(`biometrickit_protocol.md` §A.1) : un buffer de 32 o dont seuls `tokenLength` (=16) sont significatifs. **VU.**

### 1.2 Côté AP (libACM) : objet {type, valeur 16 o} — le TYPE ne voyage PAS sur le fil sbio — VU (kext)
`_LibCall_ACMCredentialSetProperty` @`0x92fc6f8` (VU, `acm_token.md` §8.1), branche **propriété 0x64** : exige
**len == 0x10**, lit un **type** à `[cred+0]` (valeurs **1 / 3 / 8**), pose `len=0x10` à `[cred+0x64]` et **copie les
16 octets bruts à `[cred+0x68]`**, **sans aucune dérivation ni crypto**. Les types nommés (chaînes coreauthd, VU) :
`ACMCredentialDataAP`, `…PasscodeValidated`, `…PasscodeValidated2`, `…BiometryMatched`, `…Signature`.

→ La grammaire **complète** côté AP est un couple `{type (1/3/8), valeur[16]}`. Mais le **type reste côté AP** (dans
l'objet ACM) ; vers le capteur il est **inclus dans la sérialisation ACM** (`AddCredentialWithScope`, type+valeur,
`acm_token.md` §11.3), tandis que sur le fil **sbio 0x03** seule la **valeur 16 o** est recopiée. **VU.**

### 1.3 Donc, parmi les 4 hypothèses de la mission :
- **type+length+valeur ?** OUI côté AP (objet ACM), **NON sur le fil 0x03** (valeur nue). **VU.**
- **handle/référence ?** NON — le credential n'est pas un handle SEP (le handle de *contexte* ACM, lui, est minté par
  scrd, 20 o = 16+u32, `acm_token.md` §11.1 — objet DIFFÉRENT). **VU.**
- **MAC / signature sous clé SEP ?** **NON visible** : aucun chemin AP-lisible ne calcule ni ne vérifie ce credential
  sous une clé SEP ; le setter est une recopie verbatim ; il n'y a **aucun** `authentication_token_create`/`verify`
  (TAG 0x1c) dans TOUTE la trace (0 occurrence, VU, `acm_token.md` §7.1) → le modèle « jeton forgé/signé par le SEP »
  est **réfuté sur ce matériel** pour ce chemin. **VU.**
- **blob ACM DER ?** NON sur le fil 0x03 (valeur nue). L'ACL *du contexte* est en DER (`acm_token.md` §2), mais c'est un
  objet séparé ; le CredentialSet lui-même est une valeur plate. **VU.**

**→ Réponse Q1 : le CredentialSet sur le fil = une valeur opaque de 16 o (le « value » d'un credential ACM de type 0x64).
Pas un T-L-V, pas un handle, pas un MAC/signature AP-lisible, pas un DER.** `source: trace` + `source: kext`.

---

## 2. FABRICATION (Q2) — qui le produit, comment

### 2.1 Produit LOCALEMENT par l'AP — VU (kext)
- `_LibCall_ACMCredentialCreate` @`0x92fc690` = **stub local** (tail-call vers un allocateur, **aucun** aller-retour SEP,
  pas de `blraa`/RMIO) → le credential est un **objet mémoire AP**. **VU** (`acm_token.md` §8.1).
- `SetProperty(0x64, 16 o)` = recopie verbatim des 16 o fournis par l'appelant, **aucune crypto**. **VU.**
- Les 16 o n'apparaissent dans **aucune réponse SEP** ; c'est une **ENTRÉE** commune à `verify_secret` 0x21 blob#2
  (seq 3319), au `token` du `0x03` (seq 3329), et au contexte ACM des `0x27`/`0x06` — **un seul objet**, pas deux. **VU**
  (`acm_token.md` §7.2).

### 2.2 Nature exacte de la valeur — (a)/(b)/(c)/(d) ?
- **PAS (c) signature sous clé SEP** ni **(d) référence vers un contexte ACM côté SEP** : le credential est une valeur,
  pas le handle de contexte (§1.2). **VU.**
- **(a) valeur statique** ou **(b) jeton de session** : **DÉDUIT** = plutôt (b). Les types `…DataAP`/`…PasscodeValidated`
  + la présence des primitives `generateRandom` / `crypto_generateRandomSaltLazily` dans coreauthd (chaînes VU) ⇒ très
  probablement un **identifiant de session généré par l'AP** après validation passcode/login, distinct du **secret 6 o**
  (passcode-dérivé) véhiculé par `verify_secret` blob#1 (`acm_token.md` §7.3, §8.1). **DÉDUIT.** La preuve octet de
  l'origine est dans `LocalAuthenticationCredentialServices` (cache dyld) — non tranchée ici. **INCONNU (précis).**

**→ Réponse Q2 : fabriqué par l'AP (coreauthd/LocalAuth), localement, après validation passcode/login ; très
probablement un jeton de session AP (b), jamais forgé ni signé par le SEP.** `source: kext` + DÉDUIT.

---

## 3. L'AP PEUT-IL LE DÉRIVER (Q3) — oui pour la valeur ; le gate reste la question

### 3.1 Rien ne scelle la valeur — VU
- **Keystore (EP 0x12) n'impose aucun format** : `verify_secret`/`change_lock_state`/`change_secret` recopient le blob
  credential `{ptr,len}` **verbatim**, **sans `cmp #0x10`, sans magic, sans digest/KDF/wrap** (`native_credential_blob.md`
  Q1, VU). Le « 16 » est une **convention ACM** (prop 0x64), **pas** une exigence keystore. → l'AP peut mettre **ses
  octets, longueur libre**. **VU.**
- **Aucune clé SEP** ne vérifie ce credential dans un chemin AP-lisible (§1.3, §2.1). **VU.**
- **Analogie J24 (VÉRIFIÉ n=1)** : sur notre keybag SYSTEM natif déverrouillé **SANS passcode**, le SEP a **accepté** un
  `kc_wrap` keyclass 7 avec 32 o **arbitraires** (`sks_keybag_unlock.md` §11) → le SEP **ne vérifie pas la provenance** de
  ces octets-là. Précédent fort que l'enroll-gate puisse céder sans ACM — mais c'est kc_wrap (EP 0x12), **pas** l'enroll
  sbio 0x03. `source: trace`.

### 3.2 Ce qui reste SEP-interne (le vrai verrou) — INCONNU
Le CredentialSet n'est pas évalué isolément pour autoriser l'enroll. Dans macOS il arrive **lié** à :
1. un **secret 6 o passcode-dérivé** (`verify_secret` 0x21 blob#1, INTERPRÉTÉ passcode) — `verify_secret` valide le
   passcode **avant** l'enroll (seq 3319, PARAM 0, VU) ;
2. un **contexte ACM** (ACL `user_passcode`/`bio_catacomb_uuid`/`bio_database_hash`…) dont le **handle est minté par scrd
   côté SEP** (`acm_token.md` §11.1) et porté par `0x27`/`0x06`.

**Savoir si l'enroll-gate du SEP (`0x03`) accepte une valeur 16 o AP-choisie SANS cet état ACM passcode-validé** est
**SEP-interne, non lisible dans `kernel.macho`** (les wrappers soumettent au SEP sans tester, `sks_keybag_unlock.md`
§10.6). **INCONNU.** C'est le point que §5 confie à J26.

**→ Réponse Q3 : la VALEUR est dérivable côté AP (OUI) ; l'ACCEPTATION par l'enroll-gate sans ACM passcode-validé est
INCONNUE → à tester.** VU (dérivabilité) + INCONNU (gate).

---

## 4. LIEN avec notre unlock natif (Q4) — l'unlock N'est PAS un credential, mais c'est le préalable qui a déjà cédé

- Notre `change_lock_state(0x04, cible 0)` **sans credential** déverrouille notre keybag natif — **VÉRIFIÉ n=8**
  (`sks_keybag_unlock.md` §8/§11.1). Il **ne produit PAS** de CredentialSet et **ne s'y substitue pas** : ce sont deux
  objets distincts (l'unlock pose un état de verrou ; le CredentialSet est une valeur d'autorisation présentée au gate).
  **VU/DÉDUIT.**
- **MAIS** : dans macOS, l'enroll **réutilise l'état d'unlock** plutôt qu'il ne reforge un secret — l'enrôlement RÉEL
  n'émet **aucun** nouveau credential ni `0x1c` pendant le doigt ; la clé bio est juste scellée par `kc_wrap` keyclass 7
  **dans le keybag −502 déjà déverrouillé** (`sks_keybag_unlock.md` §10.5, VU). Le CredentialSet du `0x03` est posé **une
  fois, au login/armement** (seq 3329, AVANT la 1re pose), **le même** que celui validé par `verify_secret` au login.
- → Chemin natif plausible : **(i)** unlock natif (déjà acquis sans passcode) **(ii)** poser un CredentialSet AP-choisi
  **(iii)** probe `0x03`. La moitié keystore de l'enrôlement (unlock + kc_wrap keyclass 7 + round-trip) est **déjà faite
  nativement sans passcode ni ACM** (J19/J24/J25) ; le seul résidu est l'**autorisation sbio** (`0x03`/`0x06`/`0x27`).
  **DÉDUIT.**

**→ Réponse Q4 : l'unlock natif ne remplace pas le CredentialSet, mais c'est le préalable dur — et il a déjà cédé sans
passcode. L'enroll réutilise l'état d'unlock (pas de credential frais pendant le doigt). Reste à savoir si le gate 0x03
accepte un CredentialSet AP-choisi sur ce keybag sans-passcode.** VU + DÉDUIT.

---

## 5. Ce que J26 doit tester précisément (puisque verdict = B)

Probe le **moins cher**, **sans doigt**, sur notre keybag natif déjà déverrouillé (classe neuve → **go d'Albert**) :
1. Poser un **CredentialSet 16 o AP-choisi** (nos octets ; type ACM `DataAP` côté objet si on passe par libACM, ou
   directement la valeur nue dans `enroll_indata_v2_t +0x10`).
2. Émettre `0x03 commandStartEnroll` { userID=le nôtre, usingAuthToken=0, tokenLength=16, token=notre valeur } et **lire
   la réponse exacte** :
   - **`TAG 0xfc`** (ack) → **le gate accepte un credential AP-choisi sans ACM passcode-validé → verdict glisse vers A** :
     enrôlement natif possible, enchaîner `0x27`/`0x06`/boucle de poses (session doigt, autre run).
   - **`TAG 0xff`** → lire le **code d'erreur** (OOL+0x10) : refus de **forme** (longueur/type) vs refus de **politique**
     (credential non lié à un ACM passcode-validé). Si politique → tester la voie `verify_secret`+contexte ACM scrd
     (`acm_token.md` §11-§12, cadre 'SCRD' octet déjà reversé) ; si ce mur tient, **verdict glisse vers C** (DFU + pivot
     Route B).
3. **Fail-closed** sur tout opcode/retour hors table (règle « inconnu → stop », liste des connus = `native_enroll_sensor.md`
   §1.3). Aucun doigt requis pour ce probe.

**Le probe 0x03 sans doigt est LE run qui transforme B en A ou en C.**

---

## 6. Points ouverts (honnêtes)
- **Origine octet des 16 o** (nonce aléatoire local vs valeur liée à la validation passcode) : **INTERPRÉTÉ** ; preuve
  dans `LocalAuthenticationCredentialServices` (cache dyld), non tranchée ici.
- **Acceptation de l'enroll-gate `0x03`** sous keybag natif sans passcode, avec credential AP-choisi : **INCONNU**
  (SEP-interne) → probe J26.
- **Lien credential↔contexte ACM pour le gate** : la forme externe du contexte ACM est un **handle 16 o** (pas un blob
  chiffré ~91 o, `acm_token.md` §9.1) obtenu via scrd (EP 0x0a, cadre 'SCRD' octet reversé §11-§12) ; reste à savoir si
  `0x03` l'exige en plus du CredentialSet ou s'en contente. **INCONNU.**
- **Écart de version** : trace 13.7.8, kernel 13.7.8, certaines constantes libACM (type 0x64, dataType 0xd) lues sur le
  cache dyld 26B131 → à revérifier. **INCONNU (précis).**
- **Rien ici n'est `vérifié`** : tout est `source: trace` / `source: kext` + VU/DÉDUIT/INCONNU explicites. Aucun octet de
  credential/secret/clé/UUID/contexte ACM extrait.

*Reverseur, 2026-12-07. Trace `20261206-012002` (OOL inclus), kernel `macos/kernel.macho` (13.7.8). FORME / dérivation
uniquement.*
