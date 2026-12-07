# Pose native d'un passcode/credential sur un keybag — SANS la machinerie FileVault ?

Rédigé le 2026-12-07 (agent reverseur, ALARM, Opus 4.8, capstone, **hors-ligne, lecture seule**). **Portée stricte :
FORME / FLUX / PROTOCOLE.** Aucun octet de secret / passcode / clé / VEK / credential extrait (aucun n'est
d'ailleurs présent dans un binaire statique — ce sont des pointeurs/longueurs d'exécution). Les octets de credential
vus dans la trace sont **rédigés** (jamais recopiés). Le **short name** (identifiant de compte, non secret) est déjà
documenté ailleurs dans le repo, donc cité en tant qu'étiquette.

**Sources.** `source: kext` = `macos/kernel.macho` (fileset, build **13.7.8**, kexts 27.2.1). `source: trace` =
`traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll/` (sep.log + sep.log.ool ; `meta.txt kernel: macos/kernel.macho`
→ le binaire de référence correspond exactement à la trace). **Convention** : **VU** = lu au désassemblage
(adresse/symbole/immédiat/registre) ou dans la trace (octets/tailles) ; **DÉDUIT** = interprété d'après noms/flot ;
**INCONNU** = non tranché par ces sources. Rien n'est `vérifié` (aucun matériel joué dans cette session).

**Question.** Notre keybag natif frais (`create_keybag` + `make_system_keybag`, déverrouillé n=6, §8 de
`sks_keybag_unlock.md`) n'a aucun secret ; `verify_secret` rend −5 et `change_secret` a rendu −13 (§9 idem). Existe-t-il
un chemin **natif** pour **inscrire un passcode/credential CHOISI PAR NOUS** sur un keybag, **sans** blobs APFS/FileVault
de volume ? (NE re-démontre PAS le mur `fv_unwrap_vek`/VEK de volume déjà établi en §4/§5 de `sks_keybag_unlock.md`.)

---

## VERDICT (en tête)

**NON drivable comme une simple « pose de passcode » : il n'existe AUCUNE opération fil, dans toute la famille
keystore/FDE/ACM observée, que macOS utilise pour inscrire un passcode choisi sur un keybag indépendamment de la
machinerie FileVault/ACM.** Plus précisément, trois constats qui se recoupent :

1. **La grammaire existe mais macOS ne l'emprunte jamais.** `change_secret` (TAG fil **0x07**) transporte bien des
   octets bruts **de notre choix** (grille §7 de `sks_keybag_unlock.md`, VU statique) — mais **0x07 n'apparaît ZÉRO fois
   dans toute la capture** (y compris création de compte neuf ET enrôlement Touch ID réussi), et il a rendu **−13** sur
   notre keybag SYSTEM (§9 idem). Donc même byte-codable, ce n'est pas le chemin réel et le SEP le refuse sur notre
   classe de keybag. **VU (absence trace) + VU (−13 matériel antérieur).**

2. **Le seul « credential » que le keystore accepte est un jeton ACM `kACMCredentialTypePasscodeValidated`, produit par
   l'ACM (AppleCredentialManager) APRÈS validation d'un passcode déjà posé.** VU (chaînes `kernel.macho`) : le SEP/ACM
   journalise `kACMCredentialTypePasscodeValidated ignored, passcode must be set.` et `… keybag UUID does not match.`
   → un credential « passcode validé » est **rejeté si aucun passcode n'est set sur le keybag** et si l'UUID ne
   correspond pas. C'est exactement la situation de notre keybag natif. **VU (strings) / DÉDUIT (politique).**

3. **`AppleFDEKeyStore::setPassphrase` / `_aks_setPassphrase` ne posent RIEN sur un keybag SEP** : ce sont un **cache
   AP local** (liste chaînée en mémoire noyau) gardé par des entitlements FileVault. Et les ops `fv_*` (0x40/0x41/0x42)
   sont **toutes orientées volume** (VEK/KEK) : elles exigent le matériel de clé du volume APFS, non un passcode séparable.

**Donc le mur n'est pas le TRANSPORT (byte-codable) mais la POLITIQUE SEPOS/ACM** : poser puis faire reconnaître un
passcode « à nous » sur un keybag natif suppose soit (a) `change_secret` 0x07 accepté sur la bonne classe de keybag
(refusé −13 jusqu'ici), soit (b) un jeton ACM `PasscodeValidated` — qui lui-même exige qu'un passcode soit **déjà** set.
**Chicken-and-egg non tranchable hors-ligne → test matériel (go Albert).**

---

## Cible 1 — `_aks_setPassphrase` / `AppleFDEKeyStore::setPassphrase` / `ACMCredentialDataPassphraseEntered`

### 1a. `setPassphrase` est un CACHE AP local, pas une op fil keybag — VU
Les symboles passphrase sont dans le bundle **`com.apple.driver.AppleFDEKeyStore`** (pas AppleSEPKeyStore) :
- `AppleFDEKeyStore::setPassphrase(u8*, const void*, uint)` @`0xfffffe00094565b8`
- `AppleFDEKeyStore::setPassphraseWithUserID(u8* userID, const void* pass, uint len, bool)` @`0xfffffe00094565c4`
- `setPassphraseGetUUID` @`0x9456700`, `getPassphrase` @`0x945689c`, `deletePassphrase` @`0x9456a28`
- `_aks_setPassphrase`/`_aks_getPassphrase`/`_aks_setPassphraseGetUUID`/`_aks_deletePassphrase` = **pointeurs GOT**
  @`0xfffffe000b88ecd0…ece8` (zone data, pas du code — les entrées libaks pour ces méthodes).

Désassemblage de `setPassphraseWithUserID` (@`0x94565c4`, VU) : prend un verrou (`[x20+0x88]`), **parcourt une liste
chaînée** à `[x20+0x98]` (nœuds de 0x28 o : `+0x10` = userID u32, `+0x18`/`+0x20` = data/next), cherche un nœud au
userID donné, sinon **alloue un nœud** (`kalloc_type_view_568`), **recopie les octets de passphrase** (`ptr=x21`,
`len=x22`) dans un tampon via `OSData::withBytes`-like (@`0x83f0a30`), puis l'insère en tête de liste et libère le
verrou. **Aucun `blraa`/submit, aucun mot mailbox, aucun DER, aucune IPC vers le SEP.** → `setPassphrase` **met en
cache le passcode côté AP**, indexé par userID ; il ne pose rien sur un keybag SEP. **VU.**

### 1b. Qui l'appelle et pour quoi — VU
Pas de `bl` direct : les méthodes sont servies par **dispatch userclient** (table de sélecteurs VU à `0x9455f58` :
`setPassphrase | getPassphrase | setPassphraseGetUUID | deletePassphrase | setKey | setKeyGetUUID | getKey | deleteKey |
unwrapVolumeKeyGetUUID | setStashKey`), gardées par les entitlements **`com.apple.private.applefdekeystore.readpassphrase`
/ `.deletepassphrase`** et **`com.apple.private.securityd.stash`** (strings VU @`0x9459874`). → c'est la **plomberie
FileVault/CoreStorage** : `securityd` dépose le code dans ce cache ; plus tard `unwrapVolumeKeyGetUUID` l'utilise pour
déverrouiller un **volume**. **DÉDUIT (noms + entitlements).**

### 1c. `ACMCredentialDataPassphraseEntered` = couche ACM, pas keystore — VU
Le monde credential vit dans **`com.apple.driver.AppleCredentialManager`** (ACM in-kernel). Symboles VU :
`_AddCredential` @`0x92a98a0`, `ACMSecContextAddCredential` @`0x92ebe30`, `ACMKernContextAddCredentialWithScope`
@`0x93021d4`, `_ReplacePassphraseCredential` @`0x92ab150`, `_findPassphraseCredentialWithPurpose` @`0x92bd504`,
`_SerializeAddCredential` @`0x92e3164`. Les types de credential (strings VU @`0x2ff…`) incluent
`kACMCredentialTypePasscodeValidated`/`…Validated2`. → `ACMCredentialDataPassphraseEntered` représente « l'utilisateur a
saisi une passphrase » ; l'ACM **sérialise** ça en credential (le jeton 16 o de `verify_secret`, §6.3 de
`sks_keybag_unlock.md`). **C'est un composant AP distinct du keystore**, relié au keystore via le champ DER `acmh`
(§2 de `sks_protocol.md`). **VU (symboles/strings).**

**Conclusion cible 1 :** aucun de ces symboles n'est une op « set credential sur keybag » drivable avec nos octets.
`setPassphrase` = cache FileVault AP ; `ACMCredential…` = construction de jeton ACM (gating passcode-déjà-set). **VU.**

---

## Cible 2 — `aks_fv_param_s` / `aks_fv_data_s` : quel blob porte le credential vs le volume ?

### 2a. Signatures VU (démanglées)
- `AppleKeyStore::fv_unwrap_vek_with_acm(u64 handle, aks_fv_param_s*, uint, aks_fv_data_s*, aks_fv_data_s*,
  aks_fv_data_s*, aks_fv_key_s*)` @`0xfffffe0009960e2c`
- `pf_fv_unwrap_vek(aks_fv_param_s*, aks_fv_data_s*, aks_fv_data_s*, aks_fv_data_s*, aks_fv_key_s*)` @`0x99584e0`
- `pf_fv_new_vek(aks_fv_param_s*, aks_fv_data_s*, aks_fv_data_s*, u8*, aks_fv_data_s*, aks_fv_key_s*)` @`0x995845c`
- `pf_fv_new_kek(aks_fv_param_s*, uint, aks_fv_data_s*, u8*, aks_fv_data_s*)` @`0x9958560`
- `pf_fv_get_blob_state(aks_fv_param_s*, aks_fv_data_s*, aks_fv_blob_state_s*)` @`0x995887c`

`aks_fv_param_s` = **descripteur de volume** (le contexte « quel volume/keybag », cf. callers `AppleAPFSContainer`/
`CoreStorageFamily`/`apfs_keybag_*`, §2 de `sks_keybag_unlock.md`). `aks_fv_data_s` = un **blob `{ptr,len}`**. **VU.**

### 2b. Où est le passcode dans fv_unwrap_vek — DÉDUIT (recoupe trace)
Le corps `001704_12_A` (TAG **0x41**, req **0x1c8 o**, VU trace) porte, après l'en-tête IPC : un DER `aks_params`
(SET/SEQ), le **short name** (ASCII), puis **deux enregistrements de clé enveloppés** (offsets fil ~0x80 (0x59 o),
~0x138, ~0x189 (0x3a o) — structures DER `30 81 …`). Ce sont les **VEK/KEK du volume APFS**, scellés, **lus du disque**
(secrets — rédigés). **Il n'y a PAS de « blob passcode » séparable** : le passcode est **déjà fondu** dans ces
enregistrements enveloppés (la dérivation code→KEK est faite **userland** par APFS/CoreStorage, hors 0x12). **VU
(tailles/offsets trace) / DÉDUIT (rôle, recoupe §6.3 de `sks_keybag_unlock.md`).**

### 2c. Peut-on appeler 0x41 avec UNIQUEMENT un credential et des blobs volume VIDES ? — DÉDUIT : NON
Les `aks_fv_data_s` **SONT** le matériel de volume (VEK/KEK enveloppés) ; c'est **ce que l'op désenveloppe**. Sans eux,
`fv_unwrap_vek` n'a **rien à déballer** (il rend un `aks_fv_key_s`, le VEK déchiffré). Il n'y a pas de variante « porte
seulement le credential » : le credential **est** le moyen de déballer, pas une donnée indépendante. → **0x41 n'est pas
repurposable en « pose de credential sur keybag ».** **DÉDUIT (structure + sémantique VU).** (Le gating « il faut
déverrouiller d'abord » ne s'applique de toute façon pas à notre keybag natif : §8 de `sks_keybag_unlock.md` l'unlock
SANS 0x41.)

---

## Cible 3 — Siblings de `fv_unwrap_vek` dans le même dispatch : une op « enregistre ce credential » plus simple ?

### 3a. La famille fv_* et leurs sélecteurs fil — VU
Sélecteurs relevés sur le `mov w1,#0x..` précédant le submit authentifié `blraa x,x17` (`x17=#0x392e`) dans les
builders `__ipc_fv_*` (bundle AppleSEPKeyStore) :

| op | symbole builder | sélecteur fil | blobs |
|---|---|---|---|
| fv_new_vek | `__ipc_fv_new_vek` @`0x99738d8` | **0x40** | param + data_s (crée un VEK neuf) |
| fv_unwrap_vek | `__ipc_fv_unwrap_vek` @`0x9973ad8` | **0x41** | param + 3× data_s (déballe le VEK) |
| fv_new_kek | `__ipc_fv_new_kek` @`0x9973cac` | **0x42** | param + uint + data_s (crée un KEK depuis matériel) |
| fv_set_protection | `__ipc_fv_set_protection` @`0x9974460` | **0x47** (VU table) | param + data_s |
| fv_get_blob_state | `__ipc_fv_get_blob_state` @`0x9974620` | **0x48** | param + data_s |

**Toutes exigent `aks_fv_param_s` (contexte volume).** `fv_new_kek` (0x42) est le plus proche d'un « pose credential »
(il crée un KEK à partir d'un matériel d'entrée — typiquement dérivé du passcode à l'activation FileVault) — **mais** il
**produit un blob KEK enveloppé destiné à être stocké sur le volume**, et prend le contexte volume. Ce n'est **pas**
« pose ce passcode sur ce keybag » : c'est « fabrique le matériel de chiffrement d'un volume ». **VU (signatures) /
DÉDUIT (rôle).**

### 3b. Les vrais candidats « credential/keybag » et leur statut — VU
- **`change_secret` (0x07)** : la seule op qui pose un secret brut **de notre choix** sur un keybag (grille 4 blobs §7
  de `sks_keybag_unlock.md`, VU statique). Refusé **−13** sur notre keybag SYSTEM (§9). **Jamais utilisé par macOS.**
- **`verify_secret` (0x21)** : vérifie un secret + credential 16 o (ACM). Rend **−5** sans secret posé (§9).
- **`create_keybag` (0x01)** : `create_keybag(u64 handle, uint type, u8* b1, uint l1, u8* b2, uint l2, int* out, int)`
  @`0x99595c0` → `__ipc_create_keybag_v1` @`0x996d764` (submit 0x01). Le **`type` (w2)** sélectionne la **classe** et
  `b1`/`b2` **pourraient** porter un secret — **mais** dans la trace (001759) le create **ne porte AUCUN secret** (§
  cible 4). Valeurs de `type` user-porteur-de-passcode = **SEPOS-défini, INCONNU hors-ligne.**
- **`authentication_token_create` (0x1c)** : **ABSENT de toute la capture** (0 occurrence, confirme §6.6 de
  `sks_keybag_unlock.md`). Le jeton d'enrôlement ne vient PAS de là sur ce matériel.
- **`make_system_keybag` (0x0d)** : crée un keybag SYSTEM sans passcode (notre cas) → hors-classe pour `change_secret`.

→ **Aucun sibling « enregistre ce credential sur ce keybag » plus simple que `change_secret` 0x07.** Et 0x07 est
refusé sur notre classe. **VU.**

---

## Cible 4 — Ancrage capture : keybag neuf (compte neuf) — que fait macOS pour qu'un secret « existe » ?

Trace `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll/`, fenêtre du **compte neuf** (handle **−502** =
`0xfffffe0a`). Séquence EP 0x12 **VU** (seq global / TAG / tailles) :

| seq | fichier OOL A | TAG op | req (fil) | corps (offsets `changed`, VU) | note |
|---|---|---|---|---|---|
| 1704 | `001704_12_A` | **0x41** fv_unwrap_vek | 0x1c8 | DER params + short name + **2 enreg. clé enveloppés** (0x80/0x138/0x189) | **matériel VOLUME (VEK/KEK), du disque** |
| …1709-1757 | — | 0x48 fv_get_blob_state, 0x04 change_lock_state | 0x1dc/0x6c | — | polls + chevauchements de session |
| 1759 | `001759_12_A` | **0x01** create_keybag | 0x78 | `0x54`(disc=1) `0x60`(+4) `0x68`(+1) `0x6c`(+6=short name) | **AUCUN secret posé** |
| 1763 | `001763_12_A` | 0x02 copy_keybag | 0x64 → resp **0x5dc** | — | rend le blob keybag |
| 1765 | `001765_12_A` | 0x0d make_system_keybag | 0x6c | `0x64`(+4) | keybag SYSTEM |
| 1769 | `001769_12_A` | **0x04** change_lock_state | 0x74 | `0x64`(+5) `0x6c`(+6=short name) | **cible unlock** |
| → notif | — | **< TAG 0x00 TYPE 0x01 DATA 0xfffffe0a** | — | — | **UNLOCK du keybag −502**, SANS credential |

**Faits VU décisifs :**
- **`change_secret` (0x07) = 0 occurrence** dans toute la capture. **`authentication_token_create` (0x1c) = 0.**
- Le `create_keybag` du **−502 ne porte AUCUN secret** (corps = discriminant + petits scalaires + short name 6 o).
- **Aucune op keystore ne « pose » le passcode du compte neuf sur son keybag.** Le seul lien au secret est
  `fv_unwrap_vek` (0x41, seq 1704) qui porte le **matériel de volume** (dérivé du code côté APFS/CoreStorage userland).
- Le **1er `verify_secret` qui RÉUSSIT en portant un credential 16 o** est celui de l'enrôlement
  (`003319_12_A`, TAG 0x21, corps `0x54`(disc=1) `0x68`(+6 short name) `0x74`(+**0x10** = **credential 16 o, rédigé**)
  → resp TAG 0xa1 **PARAM 0x00** = OK, 0x60 o). Ce credential est un **jeton ACM `PasscodeValidated`** (cible 1c), pas
  un octet posé via une op keystore visible sur 0x12. **VU (octets/tailles trace).**

→ **Ce que la capture montre pour −502 :** macOS **n'inscrit jamais** un passcode choisi sur le keybag via le keystore.
Le « secret » du compte provient de la **session FileVault/ACM** (volume + jeton ACM dérivés userland). Notre keybag
natif, créé pareillement **sans secret**, n'a donc pas de passcode à opposer à `verify_secret`. **VU + DÉDUIT.**

---

## Séquence native recommandée (s'il y en a une) et tests matériel restants

**Il n'y a pas de séquence « pose de passcode sans FileVault » prouvée.** La piste la moins spéculative, **à tester sur
matériel** (chaque 1er run = cadre neuf → **go Albert**), par ordre de préférence :

1. **Contourner totalement le passcode pour l'unlock** (déjà VÉRIFIÉ n=6, §8 de `sks_keybag_unlock.md`) : notre keybag
   natif se déverrouille par `change_lock_state` (0x04) cible 0 **sans credential**. → pour tout ce qui ne gate que sur
   l'état `sls`/déverrouillé, **aucun passcode n'est requis**. **C'est la voie à privilégier** ; n'invoquer un passcode
   que si une op aval l'exige explicitement.

2. **Si une op aval (enrôlement) exige un credential `PasscodeValidated`** : deux sous-pistes, toutes deux SEPOS/ACM-
   gated, donc **matériel** :
   - (a) **`create_keybag(type = <classe porteuse de passcode>, b1/b2 = passcode)`** au lieu de `make_system_keybag`,
     puis `verify_secret(ce passcode)`. **Balayer `type`** (valeurs SEPOS-définies, INCONNU) et le rôle de b1/b2.
   - (b) **`change_secret(0x07)`** sur un keybag de la bonne classe, avec `generation_option` cohérent « nouveau secret
     fourni » (`arg1 != 0` **ou** `gen_opt & ~4 == 0`, §9.2 de `sks_keybag_unlock.md`) et en testant les blobs
     auxiliaires #3/#4. Le −13 observé = précondition/classe refusée ; non tranchable hors-ligne.

3. **Monter un jeton ACM nativement** (ACMKernContextAddCredentialWithScope + un
   `kACMCredentialTypePasscodeValidated`) : **bloqué par la politique** `passcode must be set` + `keybag UUID match`
   (cible 1c) tant qu'aucun passcode n'est réellement set → dépend de (2). **INCONNU, matériel.**

**Ce qui reste strictement SEPOS/ACM-interne (non trancheable par `kernel.macho`) :**
- Le sens exact de **−13** (`change_secret`) et **−5** (`verify_secret`) — renvoyés par le SEP, pas par l'AP (§9).
- **Quelle classe** de keybag accepte `change_secret`/`verify_secret` ; les **valeurs de `type`** de `create_keybag`.
- Si le SEP accepte un **credential brut auto-choisi** (comparaison octet à octet) ou impose un format ACM.
- Si le jeton `PasscodeValidated` est **forgeable nativement** sans qu'un passcode soit déjà set (chicken-and-egg).

---

## fv_new_vek / côté CRÉATION : peut-on poser NOTRE secret nativement ?

*Ajout 2026-12-07 (même agent, hors-ligne, lecture seule). On démonte ici le côté ACTIVATION de FileVault (créer
le VEK/KEK de zéro), par opposition au côté DÉVERROUILLAGE (`fv_unwrap_vek`, muré §2/§3). Question : ce côté
laisse-t-il **l'AP choisir en octets BRUTS** un secret, et poser quelque chose que `verify_secret` (0x21) accepterait
sur notre keybag natif, **sans** blobs de volume macOS ni credential ACM ?*

### VERDICT : **INCERTAIN (à trancher matériel)** — MAIS une avancée nette de PROTOCOLE
Le **mode d'entrée du passcode change côté création** : `fv_new_vek` (0x40) et `fv_new_kek` (0x42) prennent leur
matériel en **octets BRUTS fournis par l'AP** — **AUCUN credential ACM** n'entre dans ces ops (contrairement à
`fv_unwrap_vek` 0x41 qui, lui, exige un blob ACM). **VU.** Donc, côté transport, **le mur ACM du §2/§3 n'existe PAS côté
création.** Deux réserves empêchent de conclure OUI :
1. ces ops fabriquent la **hiérarchie de clés d'un VOLUME (VEK/KEK)**, pas la **passphrase de keybag** que teste
   `verify_secret`. Rien dans `kernel.macho` ne montre `fv_new_*` posant un secret de keybag (objets distincts). **VU/DÉDUIT.**
2. toutes exigent un **`aks_fv_param_s` (contexte volume)** ; qu'un contexte minimal/natif (UUID de NOTRE keybag, sans
   volume APFS) soit accepté par le **SEP** est **SEPOS-interne = INCONNU**. Le transport « octets bruts » est
   **nécessaire mais pas suffisant** sur la seule preuve `kernel.macho`.

→ En une phrase : **poser un secret via FileVault-create se code en octets bruts (pas d'ACM), mais ça pose un KEK de
volume, pas la passphrase de keybag de `verify_secret` ; le lien create→keybag-secret et l'acceptation d'un param sans
volume ne sont trancheables que sur matériel.**

### Point d'entrée unique VU : `AppleKeyStoreUserClient::handle_filevault`
`handle_filevault(u64, uint sel, IOExternalMethodArguments*)` @`0xfffffe000996ba54` (bundle AppleSEPKeyStore) est le
dispatch userland de TOUTE la famille FileVault. **Faits VU décisifs :**
- Garde d'entrée : entitlement **`com.apple.keystore.filevault`** (string @`0x74a612d`, check @`0x9961894`). C'est une
  garde **AP-userland** (pas SEP) ; un pilote natif qui parle directement au SEP ne la rencontre pas. **VU.**
- **Toutes les entrées viennent de `IOExternalMethodArguments`** : `scalarInput` (`[x21+0x20]`), blobs OOL
  (parse `0x9985078`, 1 par appel), descripteur `aks_fv_param_s` (parse `0x9985118` → `[x29-0x70]`), et **un item
  fixe de 16 octets** (parse `0xb21a3bc` index 4, longueur contrôlée `== 0x10`). **VU.**
- **`handle_filevault` ne contient AUCUNE référence `acm` / `credential` / `passcode`** (grep du corps complet). Le
  seul branchement qui lit un **blob OOL supplémentaire = credential ACM** est **`fv_unwrap_vek_with_acm`** (voir 1→4
  ci-dessous). **VU (absence).**

### Cible 1 — `fv_new_vek` (sélecteur fil **0x40**)
- `AppleKeyStore::fv_new_vek(u64, aks_fv_param_s*, aks_fv_data_s*, aks_fv_data_s*, u8*, aks_fv_data_s*, aks_fv_key_s*)`
  @`0xfffffe000996057c` → `__ipc_fv_new_vek` @`0x99738d8` (submit **w1=0x40**, `blraa x20,x17` x17=#0x392e, VU).
  `pf_fv_new_vek` @`0x995845c` = simple trampoline per-CPU vers `0x996057c`. **VU.**
- Branche dispatch @`0x996bb00` : **`scalarInputCount == 2`** ; **2 blobs OOL en entrée** (→ `sp+0x90`, `sp+0x80`,
  parse `0x9985078`) ; **1 item 16 o** (`0xb21a3bc`, `len==0x10`) passé en **`u8*` (5e arg)** ; les 2 derniers args
  (`x29-0x80` data_s, `x29-0x98` key_s) sont des **SORTIES** (recopiées au retour). **VU.**
- **Mode passcode : BRUT, pas ACM.** Aucun blob credential lu dans cette branche. Le 16 o ressemble à un **UUID**
  (identifiant volume/keybag, non secret) ; un VEK frais est généré **dans le SEP** (aléatoire), il n'« absorbe » pas de
  clé d'entrée. **VU (flot) / DÉDUIT (rôle 16 o).**

### Cible 2 — `fv_new_kek` (sélecteur fil **0x42**) — le plus proche d'une « pose de matériel choisi »
- `AppleKeyStore::fv_new_kek(u64, aks_fv_param_s*, uint, aks_fv_data_s*, u8*, aks_fv_data_s*)` @`0xfffffe0009960820`
  → `__ipc_fv_new_kek` @`0x9973cac` (submit **w1=0x42**, VU). `pf_fv_new_kek` @`0x9958560`. **VU.**
- Branche dispatch @`0x996c088` : **`scalarInputCount == 3`** ; **1er scalaire = `uint`** (type/classe du KEK, passé
  `x2`) ; **1 blob OOL en entrée** (`sp+0x90`) = **le MATÉRIEL DE CLÉ à envelopper** ; **1 item 16 o** (`u8*`, UUID) ;
  1 data_s en **sortie** (`x29-0x80`, le KEK enveloppé). **VU.**
- **C'est le point d'entrée « octets bruts choisis par l'AP » :** le matériel qui devient le KEK (à l'activation
  FileVault, c'est le dérivé du passcode calculé **en userland** par CoreStorage/APFS) **entre en clair comme blob OOL**,
  **sans ACM**. Un pilote natif peut donc y mettre **NOTRE matériel**. **VU (transport) / DÉDUIT (sémantique « dérivé du
  passcode », recoupe §2b).** **Mais** la sortie est un **KEK de VOLUME enveloppé**, destiné au disque — **pas** une
  passphrase posée sur le keybag. **VU (rôle) / DÉDUIT.**

### Cible 3 — `fv_set_protection` (0x47) et les siblings de création
- `fv_set_protection(u64, aks_fv_param_s*, uint class, u64, aks_fv_data_s* ×4)` @`0xfffffe0009955118` →
  `__ipc_fv_set_protection` @`0x9974460` (submit **w1=0x47**, VU). C'est un **composite** : `fv_get_blob_state`
  (0x48) puis `__ipc_fv_set_protection`, avec rollback (`'failed to undo %d'` @`0x74a50f0`). Appelé en interne avec
  **`class = 0x14` / `0x15`** (@`0x9954fdc` / `0x9955704`) et depuis `handle_filevault` @`0x996c800`. **VU.** → change la
  **classe de protection d'un blob de volume existant** ; **ne pose aucun secret**. **DÉDUIT.**
- `fv_new_sibling_vek` @`0x9960cf4` (sel via dispatch, `scalarInputCount==2`, même forme que 0x40) : crée un VEK frère ;
  **pas de secret, pas d'ACM.** `fv_rewrap_kek` @`0x99609c4`, `fv_new_media_key` @`0x99586c4`, `fv_import` @`0x99612ec`,
  `stash_create` @`0x995992c` : tous orientés **volume/stash**, aucun n'est une « pose de passphrase keybag ». **VU (sigs).**

### Cible 4 — chemin passcode : création (brut) vs déverrouillage (ACM), c'est DIFFÉRENT — VU
- **Déverrouillage** `fv_unwrap_vek_with_acm` @`0xfffffe0009960e2c` → `__ipc_fv_unwrap_vek` @`0x9973ad8` (submit
  **w1=0x41**). Branche dispatch @`0x996be3c` : **`scalarInputCount==3`**, garde optionnelle entitlement
  **`com.apple.keystore.domain.select`** (@`0x74a614a`), et surtout **parse QUATRE blobs OOL** (`sp+0x90/0x80/0x70/0x60`)
  dont **le 4e (`sp+0x60`) = le credential ACM** absent des branches de création. **VU.** → c'est là qu'entre la preuve
  de passcode, via ACM.
- **Création** (0x40/0x42) : **aucun 4e blob, aucun ACM.** La string ACM pertinente ici,
  `kACMCredentialTypePassphraseEntered ignored, credPurpose=%u does not match purpose=%u` (@`0x300511`) et
  `dataLength == sizeof(ACMCredentialDataPassphraseEntered)` (@`0x30cca8`) sont des contrôles côté **consommation** du
  credential (unwrap/verify), **pas** côté création. **VU (strings) / DÉDUIT (rôle).**
- Donc **le chemin passcode de `fv_new_vek` n'est PAS le même que `fv_unwrap` : création = octets bruts (userland dérive,
  SEP enveloppe) ; déverrouillage = credential ACM.** **VU.**

### Séquence native recommandée SI on tente la piste création (chaque 1er run = go Albert)
Pré-requis honnête : **non prouvée** ; la poser revient à parier que le SEP lie le KEK créé au secret de keybag — non
visible dans `kernel.macho`. Ordre de test :
1. `create_keybag` (0x01) de NOTRE keybag (déjà fait), récupérer son **UUID**.
2. **`fv_new_kek(uint=<classe>, key_material=<NOTRE matériel brut>, uuid=<UUID keybag>)`** (sel **0x42**) avec un
   **`aks_fv_param_s` minimal** pointant NOTRE keybag (sans volume APFS). **Balayer** : la valeur `uint` de classe
   (INCONNU, SEPOS), la forme minimale acceptable de `aks_fv_param_s`, le rôle exact du 16 o (UUID keybag vs volume).
   Résultat attendu si la piste est vivante : le SEP accepte sans exiger de blobs de volume macOS (puisqu'aucun ACM et
   aucun enreg. de clé scellé n'est requis en entrée de 0x42). **INCONNU → matériel.**
3. Tester ensuite **`verify_secret` (0x21)** sur ce keybag. Si 0x42 a bien lié un secret, `verify_secret` doit cesser de
   rendre −5. **C'est LE test qui tranche le verdict.** **matériel, go Albert.**

**Ce qui reste strictement SEPOS-interne (non trancheable par `kernel.macho`) :** (a) si `fv_new_kek` lie quoi que ce
soit au secret que `verify_secret` teste ; (b) si un `aks_fv_param_s` sans volume APFS est accepté ; (c) la valeur
`uint` de classe à passer ; (d) le format exact du matériel de clé brut attendu (longueur/alignement). Rien de secret
n'est extrait : ce sont des **formes/sélecteurs/flots**, aucun octet de clé.

---

## Points ouverts (honnêtes)
- **Côté création `fv_new_*` (0x40/0x42) = octets bruts sans ACM (VU)**, mais produit un **KEK/VEK de volume**, pas une
  passphrase de keybag ; le lien create→`verify_secret` est **SEPOS-interne, non prouvé** (matériel).
- `change_secret` (0x07) / `authentication_token_create` (0x1c) : **jamais émis par macOS** (VU trace) → aucune
  référence octet « sur le fil ». Toute inscription native serait non guidée par la trace.
- La politique ACM `kACMCredentialTypePasscodeValidated` (« passcode must be set », « keybag UUID ») : **VU en strings**,
  logique exacte **INCONNUE** (interne ACM/SEPOS).
- `create_keybag` `type` porteur de passcode + rôle de b1/b2 : **INCONNU** (SEPOS).
- Rien ici n'est `vérifié` : tout est **`source: kext`** (VU statique) + **`source: trace`** (VU octets) + DÉDUIT/INCONNU
  explicites. Aucun octet de secret extrait.

*Reverseur, 2026-12-07. Forme/flux uniquement.*

---

## Grille d'émission fv_new_kek (0x42) — pour coder J23

*Ajout 2026-12-07 (même agent, hors-ligne, lecture seule, capstone). `source: kext` = `macos/kernel.macho`
(fileset, build 13.7.8, bundle `com.apple.driver.AppleSEPKeyStore`). **fv_new_kek n'a JAMAIS été capturé sur le
fil** → la STRUCTURE est reconstruite du binaire (VU = immédiat/offset/registre lus ; DÉDUIT = rôle interprété ;
INCONNU = tranché seulement par le SEP). Aucun octet de secret/clé extrait : ce sont des offsets/primitives/sélecteurs.*

Fonctions lues : `handle_filevault` @`0x996ba54` (branche 0x42 @`0x996c088`), wrapper
`AppleKeyStore::fv_new_kek` @`0x9960820`, builder `__ipc_fv_new_kek` @`0x9973cac`, codec `_code_ipc_fv_new_kek`
@`0x997ff50`, en-tête `_gen_ipc_header` @`0x9982cb0`, sérialiseur param `0x998593c`, contexte volume
`tdm_fillup_callback_context` @`0x995eb20` + `tdm_lookup_entry` @`0x995ec38`.

### 0. Chemin complet VU (du userclient au submit)
`handle_filevault(sel=0x42)` @`0x996c088` : **`scalarInputCount == 3`** (VU, `ldr w8,[x21,#0x28]; cmp w8,#3`),
`structInputSize == 0` (VU, `[x21+0x50]` nul), puis :
- **scalarInput[1],[2]** → `0x994da00` → objet session/keybag (= le **handle** `u64`, x22). **VU.**
- **scalarInput[0]** → `w23` = **le `uint` de classe/type**, lu tel quel, **AUCUN `cmp`/table côté AP**. **VU (pas de contrainte AP) / INCONNU (valeurs valides = SEPOS).**
- OOL #0 mappé (`0xb21a5bc`) ; **`aks_fv_param_s`** parsé (`0x9985118` → `x29-0x70`) ; **1 blob OOL** (`0x9985078`, `w2=1` → `sp+0x90`) = **matériel de clé** ; **item index 4** (`0xb21a3bc` → `sp+0xa0`) avec **`len == 0x10` obligatoire** (VU, `ccmp x8,#0x10`). **VU.**
- Appel `fv_new_kek(this/handle=x22, param=x29-0x70, uint=w23, keymat=sp+0x90, uuid16=x0, out=x29-0x80)` @`0x996c19c`. **VU.**

Le wrapper `fv_new_kek` @`0x9960820` sérialise, le builder `__ipc_fv_new_kek` pose le descripteur puis **`blraa` avec `w1=0x42`** (sélecteur fil, VU `mov w1,#0x42` @`0x9973d94`/`0x9973dc0`, modif. PAC `x17=#0x392e`).

### 1. En-tête IPC — même gabarit v2 que les autres ops 0x12 — VU
`_gen_ipc_header` @`0x9982cb0` (w0 = version/classe) remet à zéro ~0x50 o puis écrit :
`+0x10` = **version/classe** (= `[param+0x10]` si param non nul, sinon défaut global `[0xb8b5468]`) ; `+0x14` =
**u64 compteur/id** (`0x996d180`) ; `+0x28` = mot lié au `proc` appelant ; `+0x34` = **cdhash tronqué 0x14 o (16+4)**
posé seulement si version∈{1,2}. → **confirme l'en-tête v2 (version + compteur + cdhash) des autres 0x12.** **VU.**

### 2. Corps (descripteur hôte, base B = sp+0x10 dans `__ipc_fv_new_kek`), offset par offset

| off(B) | taille | primitive (codec) | champ | valeur à poser | statut |
|---|---|---|---|---|---|
| 0x00 | 0x50 | en-tête (`gen_ipc_header`) | en-tête IPC v2 | version@+0x10, compteur@+0x14, proc@+0x28, cdhash 20o@+0x34 | **VU** |
| 0x50 | 4 | `__word` (`0x99829e8`) | réservé | **0** | **VU** |
| 0x58 | 8 | handle (`0x9982b9c`) | handle keybag | résolu de scalarInput[1..2] (`0x994da00`) | **VU** / rôle DÉDUIT |
| 0x60 | 8 | `__blob` ptr (`0x9982a44`, ptr+len) | **param DER** | DER `{ "options": <u64> }` (voir §3) | **VU** |
| 0x68 | 4 | len du blob param | longueur DER | = longueur de l'encodage `options` | **VU** |
| 0x6c | 4 | `__word` (`0x99829e8`) | **`uint` classe/type** | scalarInput[0], libre côté AP | **VU** (transport) / **INCONNU** (valeurs) |
| 0x70 | 8 | `__blob` ptr (`0x9982bf8`, ptr+len@+8) | **matériel de clé à envelopper** | **NOS octets bruts** | **VU** (entrée brute, pas d'ACM) |
| 0x78 | 8 | len | longueur matériel | aucune contrainte vue côté AP | **VU (absence de check)** / INCONNU (SEP) |
| 0x80 | 8 | `__blob` ptr (`0x9982a44`, ptr+len) | **UUID 16 o** | item index 4, **len==0x10** | **VU** / rôle (UUID keybag/volume) DÉDUIT |
| 0x88 | 4 | len | =0x10 | **VU** |
| 0x90 | 8 | `__blob` ptr SORTIE (`0x9982bf8`) | **KEK enveloppé** | rempli par le SEP (OOL B) | **VU** (sortie) |
| 0x98 | 8 | len SORTIE | longueur KEK | rempli par le SEP | **VU** |

Taille du **descripteur hôte** = **0xa0 o** (VU, `memset 0xa0` final @`0x9973dfc`). Ce n'est **pas** la longueur fil :
le codec `_code_ipc_fv_new_kek` sérialise ces champs en **TLV** (séquence) ; la longueur fil est **variable**.

**Ordre des champs sur le fil** (lu dans `_code_ipc_fv_new_kek`, pass requête) :
en-tête → `word`(+0x50) → `handle`(+0x58) → `blob param-DER`(+0x60/+0x68) → `word uint`(+0x6c) →
`blob matériel`(+0x70/+0x78) → `blob uuid-16`(+0x80/+0x88). Pass réponse → `blob KEK`(+0x90/+0x98). **VU.**

### 3. `aks_fv_param_s` : sur le fil il se réduit à `{options: u64}` — VU (point clé)
Le wrapper `fv_new_kek` NE sérialise du `aks_fv_param_s` **qu'un seul u64** = `[param+8]` (les « flags »), encodé
en DER sous le label **`"options"`** (VU : string `0xfffffe00074a6a09` = `'options'`, encodeur `0x998593c`,
largeur 8 o). Le bit 2 de ce u64 est **masqué** (`and …,#0xfffffffffffffffb` @`0x99608d0`) quand il était posé —
VU, sémantique INCONNUE. Structure `aks_fv_param_s` observée : `[+0]` = pointeur/flag (testé non nul), `[+8]` =
flags u64 (→ `options`), `[+0x10]` = version de l'en-tête. **VU (offsets).**

Le **reste** de `aks_fv_param_s` (identification de VOLUME) n'entre **PAS** sur le fil : il sert au **callback AP**
`tdm_fillup_callback_context` @`0x995eb20` qui installe `tdm_lookup_entry` @`0x995ec38`. Ce callback marche une
**liste chaînée d'entrées de volume** (`[ctx+0x198]`, compare `[entry+8]` à la clé fournie par le SEP) : c'est la
**résolution paresseuse de volume** que le SEP déclenche *pendant* l'op **s'il en a besoin**. **VU (flot).**

→ **`aks_fv_param_s` MINIMAL pour le fil = `{options: <u64>}`** (un seul entier DER). Les champs de volume (table
`[+0x198]`) peuvent rester **vides**. Si le SEP n'exige pas d'entrée de volume pour 0x42, le callback n'est jamais
appelé → **pas besoin de volume APFS**. **Que le SEP accepte un param sans entrée de volume = INCONNU (SEPOS).**

### 4. Sélecteur fil / mot mailbox — VU (sélecteur) / DÉDUIT (forme TYPE/DATA)
- **TAG fil = 0x42** (VU, `w1=0x42` au submit). Requête : `> EP 0x12 TAG 0x42 TYPE <txn> DATA <len<<16>`.
- **TYPE = compteur de transaction**, **DATA = longueur du corps <<16** : **forme DÉDUITE** du gabarit commun des
  autres ops 0x12 (cf. `kext_sepmanager.md` §8) — **jamais observée pour 0x42** (0 occurrence en capture).
- **Longueur totale du corps (DATA) : INCONNUE (non capturée)**, car variable = en-tête (~0x54 o) + TLV{handle 8,
  param-DER ~ qq o, uint 4, matériel = |keymat|, uuid 16}. On ne peut pas donner un nombre fixe sans un run.

### 5. Réponse attendue — DÉDUIT
- **TAG réponse = 0x42|0x80 = 0xc2** (DÉDUIT du motif requête→réponse `0x21→0xa1` de `verify_secret`, VU trace §4).
- **PARAM = statut** (0x00 attendu = OK, comme `verify_secret` resp PARAM 0x00). **DÉDUIT.**
- Le **KEK enveloppé** revient en **OOL B** (champ sortie `blob`(+0x90/+0x98) recopié dans l'`aks_fv_data_s` du
  caller après `blraa` si `w0==0`, VU `0x9973da8`). Le noyau juge RÉPONDU si `w0==0` + blob non nul ; REFUS si
  `w0!=0` (code d'erreur SEP). **VU (flot de retour) / DÉDUIT (jugement).**

### 6. fv_new_vek (0x40) — grille brève pour comparer — VU
Wrapper `fv_new_vek` @`0x996057c`, builder `__ipc_fv_new_vek` @`0x99738d8` (submit **`w1=0x40`**, VU), dispatch
`scalarInputCount == 2` (VU, §cible 1 ci-dessus). Corps (base sp+0x20) : `word`(+0x50=0), `handle`(+0x58) + mot
(+0x60), `word`(+0x68), `blob`(+0x70/+0x78), `blob`(+0x80/+0x88), `word`(+0x90/+0x98), puis **DEUX sorties** :
`data_s`(+0xa0, 16 o depuis x27) et une structure plus large (+0xb0, 24 o depuis x26 = `aks_fv_key_s` = le **VEK
déchiffré en sortie**). **VU.** → 0x40 **GÉNÈRE un VEK frais dans le SEP** (aléatoire) et le rend ; il n'**absorbe
pas** de matériel d'entrée comme clé. 0x42, lui, **enveloppe le matériel fourni**. **VU (sorties) / DÉDUIT (rôle).**

**Tranche binaire « poser un secret » :** pour **inscrire NOS octets**, c'est **fv_new_kek (0x42)** qui prend un
**blob de matériel en entrée** (0x40 ne fait que générer de l'aléa). **MAIS** : aucune des deux ne pose la
**passphrase de keybag** que teste `verify_secret` — les deux produisent du **matériel de clé de VOLUME (KEK/VEK)**,
objet distinct du secret de keybag. **Rien dans `kernel.macho` ne relie le KEK créé par 0x42 au secret testé par
`verify_secret`.** Le binaire ne tranche donc PAS « 0x42 pose un secret de keybag » — il tranche seulement « 0x42 est
la seule des deux à accepter NOS octets bruts ». **VU / DÉDUIT.**

### 7. Récapitulatif pour coder J23

**(a) Longueur du corps (DATA) :** **INCONNUE** (variable, jamais capturée) = en-tête v2 (~0x54 o) + TLV{handle 8 o,
param-DER `options`, uint 4 o, matériel |keymat|, uuid 16 o}. À **relever au 1er run** (mot `>` émis).

**(b) Champs VU vs à BALAYER au matériel :**
- **VU (posables sans ambiguïté)** : sélecteur **0x42** ; en-tête v2 ; `scalarInputCount=3` ; UUID **16 o exacts** ;
  matériel de clé = **nos octets bruts** en blob OOL (aucun ACM) ; param = DER **`{options: u64}`**.
- **À BALAYER (INCONNU, SEPOS)** :
  1. **`uint` classe/type** (scalarInput[0]) : non contraint côté AP → balayer. Candidats vus ailleurs =
     classes de protection FileVault **0x14 / 0x15** (VU dans `fv_set_protection`, §3a) ; sinon petites valeurs.
  2. **`options` (u64 du param)** : valeur minimale (0 ?) ; tester le rôle du **bit 2** (masqué par l'AP).
  3. **forme minimale de `aks_fv_param_s`** : table de volume `[+0x198]` **vide** → pari « pas de volume APFS ».
     Vérifier que le SEP n'exige pas le callback `tdm_lookup_entry` (sinon la piste native meurt sans volume).
  4. **rôle du 16 o** : UUID de NOTRE keybag vs UUID de volume (DÉDUIT UUID ; à confirmer que le SEP l'accepte comme
     clé de keybag).
  5. **format/longueur du matériel brut** : aucune contrainte côté AP (VU absence) ; longueur/alignement attendus =
     INCONNU (SEP).

**(c) Séquence native J23 recommandée (chaque 1er run = go Albert ; rien `vérifié`) :**
1. `create_keybag` (0x01) de NOTRE keybag → récupérer son **UUID** (VU chemin, §cible 4).
2. **`fv_new_kek`** (sel **0x42**, `scalarInput=[classe, handle_lo, handle_hi]`, param DER `{options:0}`,
   `aks_fv_param_s` **sans entrée de volume**, matériel = **NOS octets bruts**, uuid = **UUID keybag**). Attendu si la
   piste est vivante : réponse **TAG 0xc2 PARAM 0x00** + KEK en OOL B, **sans** exiger de blob de volume ni d'ACM
   (DÉDUIT du fait que 0x42 ne lit ni ACM ni enreg. de clé scellé en entrée). Balayer §(b)1-5. **INCONNU → matériel.**
3. **`verify_secret`** (0x21) sur ce keybag. **C'est LE test qui tranche** : si 0x42 a lié un secret, `verify_secret`
   cesse de rendre −5. Sinon, la piste création/0x42 est fausse pour la passphrase de keybag. **matériel, go Albert.**

**Honnêteté :** la séquence **n'est pas prouvée** — elle parie que le SEP lie le KEK de 0x42 au secret testé par
`verify_secret`, lien **non visible dans `kernel.macho`**. Seul (c)3 au matériel peut valider ou tuer la piste.
Aucun octet de secret/clé n'a été extrait : seulement offsets, primitives, sélecteurs, labels.

*Reverseur, 2026-12-07. Grille d'émission fv_new_kek. Forme/flux uniquement.*
