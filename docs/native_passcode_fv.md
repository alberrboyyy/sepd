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

## Points ouverts (honnêtes)
- `change_secret` (0x07) / `authentication_token_create` (0x1c) : **jamais émis par macOS** (VU trace) → aucune
  référence octet « sur le fil ». Toute inscription native serait non guidée par la trace.
- La politique ACM `kACMCredentialTypePasscodeValidated` (« passcode must be set », « keybag UUID ») : **VU en strings**,
  logique exacte **INCONNUE** (interne ACM/SEPOS).
- `create_keybag` `type` porteur de passcode + rôle de b1/b2 : **INCONNU** (SEPOS).
- Rien ici n'est `vérifié` : tout est **`source: kext`** (VU statique) + **`source: trace`** (VU octets) + DÉDUIT/INCONNU
  explicites. Aucun octet de secret extrait.

*Reverseur, 2026-12-07. Forme/flux uniquement.*
