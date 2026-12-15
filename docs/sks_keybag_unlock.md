# SKS — chaîne « keystore → keybag déverrouillé » pour un OS sans keybag macOS (Linux natif)

Rédigé le 2026-11-23 (agent reverseur, ALARM, Opus 4.8, capstone, hors-ligne). **Cible** : les transactions de
bring-up qui, sur macOS chaîné, mènent au déverrouillage — `unwrap_media_key` (0x32), `fv_get_blob_state` (0x48),
`fv_unwrap_vek` (0x41), `device_state_transition` (0x18) — plus la création d'un keybag neuf
(`create_keybag` / `make_system_keybag`). **But** : savoir si un OS Linux SANS keybag/volume macOS peut atteindre un
keybag déverrouillé. **Aucun octet de clé, de secret, de passcode ou de dérivation extrait** (protocole uniquement).

**Source binaire** : kernelcache `macos/kc/26B131__MacBookPro18,4/kernelcache.release.*` (27.2.1 = version installée),
bundle `com.apple.driver.AppleSEPKeyStore`. **`source: kext` (27.2.1)**. Convention : **VU** = lu au désassemblage
(adresse/symbole/immédiat) ; **DÉDUIT** = interprété d'après noms/flot ; **INCONNU** = non tranché par ce binaire.
Rien de `vérifié` (aucun matériel). Tous les symboles C++ `AppleKeyStore::*` sont présents en 27.2.1 (contrairement à
13.5), ce qui a permis d'aller plus loin que `sks_protocol.md` §3.

---

## 0. Correction de prémisse — 0x32 / 0x48 / 0x41 / 0x18 ne sont PAS des `perform_operation` DER — VU

Ces quatre TAG **ne portent AUCUN champ `o` ni dictionnaire DER `aks_params`** (le SET 0x31 / paires SEQUENCE de
`sks_protocol.md` §2 est réservé à `perform_operation`, TAG **0x22**, seul). Chacun est une **opération IPC dédiée**
avec son propre codeur `_code_ipc_<op>` qui sérialise une **structure C plate** via les **mêmes primitives** que
`get_capabilities`/`set_env` (en-tête IPC 0x54 o puis champs `__word`/`__lword`/`__blob`). VU :

| TAG fil (VU trace) | op IPC (symbole VU) | codeur `_code_ipc_*` | sélecteur passé au submit (VU `mov w1,#…`) | builder noyau `__ipc_*` |
|---|---|---|---|---|
| 0x32 | `unwrap_media_key` | 0xce5640 | `w1=#0x32` @0xcfc6d4 | `__ipc_unwrap_media_key` 0xcfc5ec |
| 0x48 | `fv_get_blob_state` | 0xce87b0 | `w1=#0x48` @0xcfde24/0xcfde44 | `__ipc_fv_get_blob_state` 0xcfdda4 |
| 0x41 | `fv_unwrap_vek` | 0xce7848 | `w1=#0x41` @0xcfd6a0 | `__ipc_fv_unwrap_vek[_v1]` 0xcfd478/0xcfd5cc |
| 0x18 | `device_state_transition` | 0xce1da0 | `w1=#0x18` @0xcfb108 | `__ipc_device_state_transition` 0xcfb078 |

Le sélecteur `w1` est passé à l'appel indirect authentifié `blraa x<obj>, x17` (x17=`#0x392e`), c.-à-d. la vmethod de
soumission de l'instance endpoint. **Le sélecteur numérique = le TAG fil** (VU, recoupe la trace c12). → Pour ces
opérations il n'y a **ni `o`, ni paires DER, ni `rk`, ni `acmh`** : les arguments sont des **scalaires + blobs OOL
positionnels** dans la structure. (Corrige la question posée en termes de « opération `o` et paires DER ».)

---

## 1. `unwrap_media_key` (TAG 0x32) — VU / DÉDUIT

- **Builder** `__ipc_unwrap_media_key` (0xcfc5ec, VU) : construit une structure sur la pile et y copie, depuis les
  arguments, **deux couples {blob, longueur}** (une **clé média enveloppée** en entrée + un contexte) et un petit mot ;
  puis `blraa` sélecteur **0x32**. En retour il recopie des champs de sortie (la clé brute résultante) vers les
  tampons de l'appelant. → `unwrap_media_key` **DÉSENVELOPPE un blob fourni** : il **porte des données** (une clé média
  *wrapped*), il **n'est pas** une requête d'état vide. (VU structure ; DÉDUIT = « unwrap d'un blob disque ».)
- **Qui l'appelle** (VU, symboles) : `AppleKeyStore::unwrap_media_key` (0xcf6640) et la famille
  `fs_unwrap_media_key_from_uid` (0xcf1354) / `fs_unwrap_media_key_from_class` (0xcf1414) /
  `fs_migrate_media_key_to_class` / `fv_unwrap_media_key` (0xcf2c0c). Ces fonctions reçoivent un `aks_wrapped_key_s`
  (la clé média enveloppée) et rendent un `aks_raw_key_s`. **La source du blob est la couche fichiers/volume**
  (`fs_*`/`fv_*` = FileSystem / FileVault), c.-à-d. **du disque APFS macOS** (cf. §2, callers communs). VU noms,
  DÉDUIT source.
- **`rk`/`acmh` ?** Non (ce n'est pas un `perform_operation`). Il porte un **blob de clé média enveloppée**, pas un
  `rk` DER. Pour l'*opération d'identité* au tout début de boot, cf. `sks_protocol.md` §2.3 (famille 0x22).
- **Reproductible à froid depuis Linux ?** **NON tel quel** : l'entrée est une clé média **scellée par le SEP** pour
  ce volume (blob disque macOS). Un OS Linux n'en a pas. Le **corps (DER req 0x30 = 48 o au bring-up)** n'est pas
  « décodable en DER » : ce n'est pas du DER, c'est en-tête IPC + struct ; les 48 o utiles portent le blob wrapped,
  dont le **contenu est INCONNU** (OOL 0x12 jamais capturé) et serait de toute façon un secret (non extrait).

## 2. `fv_get_blob_state` (TAG 0x48) — VU / DÉDUIT

- **Ce qu'il fait** (VU, `AppleKeyStore::fv_get_blob_state` 0xcf569c → `fv_get_blob_state_der` 0xcf5ea8 → codeur
  0xce87b0) : met à zéro une structure `aks_fv_blob_state_s`, puis **interroge le SEP** et **remplit un état** —
  champs sérialisés aux offsets 0x50 (mot d'état, testé `cbz`), 0x58, 0x60/0x68, 0x70, puis 0x80/0x88 (couples
  `__blob`). La réponse fil fait **0x110 o** (trace c12). C'est une **requête de LECTURE d'état** du blob FileVault
  détenu par le SEP (présence/version/paramètres d'un VEK/keybag de volume). (VU disposition ; DÉDUIT sémantique.)
- **D'où vient le blob FileVault** (VU, callers hors bundle) : la famille `fv_*`/`pf_fv_*` est une **KPI** appelée par
  la couche stockage :
  - `AppleAPFSContainer::volumeCacheKey` (0xb8816a0), `AppleAPFSContainer::volumeUnlockRecord` (0xb8930c4),
  - `CoreStorageFamily::unlockVEKs` (0xa361808),
  - `get_vek_from_placeholder_data` (0xb8848fc), `apfs_keybag_unlock_with_placeholder_data`, `_CreateVEK`,
    `_media_keybag_operation` (0xb866e3c).
  → Le blob est l'**enregistrement de déverrouillage / le VEK enveloppé du volume APFS macOS**, lu **du disque** par
  APFS/CoreStorage et passé au SEP. **`source: kext`**, VU par les signatures (`aks_fv_param_s`, `aks_fv_data_s`,
  `crypto_state`).
- **OS sans ce blob (Linux)** : il n'y a **pas de volume APFS FileVault**, donc rien à passer. En protocole,
  `fv_get_blob_state` zéroie sa sortie et branche « rien » quand les tampons/handles sont nuls (VU : plusieurs `cbz`
  en entrée de `fv_get_blob_state_der` sautent au remplissage minimal). → l'« absence » est **gérée** au sens où la
  requête rend un **état vide/non-présent** (DÉDUIT ; la valeur exacte « absent » dans l'OOL B est INCONNUE, jamais
  capturée). Mais surtout : **pour un OS Linux cette requête n'a pas d'objet** — elle sonde l'état d'un volume macOS.

## 3. Création d'un keybag neuf — VU / DÉDUIT / INCONNU

Deux chemins existent (symboles VU) ; **aucun** n'apparaît dans les 13 transactions déterministes du bring-up (§ trace).

### 3.1 `create_keybag` (op **0x01**, « create with data ») — VU
- `AppleKeyStore::create_keybag` (0xcc6904) → `__ipc_create_keybag_v4` (0xcf9a34) → submit sélecteur **`w1=1`** (VU).
- **Entrées** (VU struct) : un **blob de données de keybag** {ptr, len} (le contenu du keybag), plus des scalaires
  (type/`bag_type`, options, version, un couple d'identifiants 16 o = probable **uuid**), un champ de sortie = le
  **handle** attribué. → c'est **« créer À PARTIR de données »** : le keybag n'est pas fabriqué ex nihilo, il est
  **importé depuis un blob** fourni par l'appelant.
- **Qui l'appelle** (VU, `callers`) : **uniquement** le userclient `kAppleKeyStoreKeyBagCreateWithData` (0xcd0844),
  gardé par l'entitlement **`com.apple.keystore.keybag.create`** (string VU) et un sélecteur CoreAnalytics
  `com.apple.applekeystore.selector.keybag_create`. → **piloté par l'userland privilégié**, pas par le boot du kext.

### 3.2 `make_system_keybag` (op **0x0d**) — VU
- `__ipc_make_system_keybag_v1` (0xcdbce4) → submit sélecteur **`w1=0xd`** (VU). Construit une struct 0x80 o
  (une constante 8 o de `__const` + scalaires x22..x26 = paramètres de session/type), **pas de blob secret visible**.
- **Qui l'appelle** (VU, `callers`) : `AppleKeyStore::identity_load` (0xcf79a8) et
  `AppleKeyStore::set_device_keybag` (0xcc7c4c). → c'est l'étape **IDENTITÉ / keybag d'appareil** (famille
  `identity_create`/`identity_load`/`identity_verify`/`identity_migrate`, strings VU), pas FileVault. Le **« system
  keybag »** est le keybag d'appareil que le SEP fabrique lui-même (clé interne), par opposition au keybag utilisateur.
- **Entrées** : des scalaires (type, génération, flags) — **aucun passcode/seed en clair visible** côté AP (le
  matériel de clé est interne au SEP). (VU absence de blob secret ; DÉDUIT = keybag fabriqué par le SEP.)

### 3.3 Scellement / persistance — INCONNU (partiel)
- Le kext expose `escrow_stash_*`, `com.apple.keystore.stash.persist`, et `aks_fv_stash_commit` (0xcb72d28, symbole
  VU) : il existe un **mécanisme de stash/escrow** — DÉDUIT : un keybag/identité peut être **persisté** (vraisem­blable­ment
  via le xART 0x13 / gigalocker, cohérent avec la route native qui ACK les SAVE xART). **Le lien exact create/`make_system`
  → SAVE xART n'est PAS tracé dans ce kext** (la persistance est côté endpoint/SEPManager, hors bundle). → **INCONNU** si
  `create_keybag`/`make_system_keybag` déclenche un SAVE, et si le résultat survit à un reboot sans re-scellement.
- **Rejouable depuis Linux ?** `create_keybag` exige un **blob de keybag existant** (import) + l'entitlement : un OS
  Linux devrait **fabriquer un blob de keybag valide** (format INCONNU, jamais capturé) — mur. `make_system_keybag`
  fabrique un keybag interne mais via le chemin **identité d'appareil** (entitlements, état SEP) : faisabilité et effet
  sur le gating bio **INCONNU**.

## 4. Déverrouillage par mot de passe — `fv_unwrap_vek` (0x41) puis `device_state_transition` (0x18) — VU / DÉDUIT / INCONNU

- **0x41 = `fv_unwrap_vek`** (VU) : `pf_fv_unwrap_vek` (0xcc5768) → `fv_unwrap_vek_with_acm` (0xcf5ba4) →
  `__ipc_fv_unwrap_vek_v1` (0xcfd5cc), submit sélecteur **0x41**. **Signature VU** :
  `fv_unwrap_vek_with_acm(unsigned long long handle, aks_fv_param_s*, unsigned, aks_fv_data_s* ×3, aks_fv_key_s*, …)`.
  - Il **désenveloppe le VEK** (Volume Encryption Key) d'un volume FileVault à partir de : le **handle de keybag**
    (1er scalaire `y`, = `bh`), plusieurs **blobs OOL** (le **VEK enveloppé** + un **KEK** + l'enregistrement de
    déverrouillage, tous `{ptr,len}` lus du disque APFS, mêmes callers qu'au §2) et un **contexte d'auth / credential**.
  - **Le passcode** : le kext tente d'en **extraire** une valeur (string VU `"Failed to extract passcode f…"` dans
    `fv_unwrap_vek_with_acm`, helper 0xcf4fa4) depuis un **blob de credential / ACM** fourni (un des `aks_fv_data_s`).
    → Le passcode **n'est pas un champ texte à part** : il arrive **dans un blob OOL** (credential ACM ou matériel
    pré-dérivé). **Clair vs dérivé côté AP : INCONNU** au niveau octet (OOL 0x12 jamais capturé) — **non extrait**
    (règle « aucun secret »). Indices symboles : `_aks_setPassphrase`, `ACMCredentialDataPassphraseEntered` (cf.
    `sks_protocol.md` §4/§5). DÉDUIT : la logique de dérivation/vérification est **dans le SEP** ; l'AP transporte le
    secret (ou un pré-dérivé) sans détenir la clé finale.
  - **Ce que rend le SEP** : un `aks_fv_key_s` (le **VEK déchiffré**, secret — non extrait) + code d'état. Au bring-up
    c12, `0x41` req 0x240 → resp 0xa0 (VU trace). Ce n'est PAS l'état `sls`/`ss` directement : c'est la clé de volume.
- **0x18 = `device_state_transition`** (VU) : `AppleKeyStore::device_state_transition` (0xcc3b44) →
  `__ipc_device_state_transition` (0xcfb078), submit sélecteur **0x18**. Prend un **handle** + des scalaires d'état,
  rend deux mots d'état (`stp x9,x8`). → **DÉDUIT** : fait **transiter l'état de verrouillage** du keybag/appareil
  (c'est l'étape qui, combinée au VEK désenveloppé, **bascule le keybag en déverrouillé** et émet la notif `TAG 0x00`
  « unlock, DATA=handle »). L'état déverrouillé se relit ensuite dans `ss`/**`sls`** (clé du gating bio, `sks_protocol.md`
  §2). Octets exacts de 0x18 : INCONNU (jamais capturé).
- **Quel `bh`** : le **handle de keybag** passé en 1er scalaire (`y`), pas un champ DER. Au boot macOS, c'est le
  keybag de volume (-6) puis l'utilisateur (-501) (VU notifs, `messages.md`). DÉDUIT.

---

## 5. VERDICT — un keybag déverrouillé est-il atteignable depuis Linux natif ?

**INCERTAIN, et la voie 0x32/0x48/0x41/0x18 telle quelle est un cul-de-sac pour Linux.** Détail :

1. **La chaîne 0x32 → 0x48 → 0x41 → 0x18 est le déverrouillage d'un VOLUME FileVault APFS macOS, pas « le keybag »
   abstrait.** VU : tous ses blobs (clé média enveloppée, enregistrement de déverrouillage, VEK/KEK enveloppés) sont
   lus **du disque APFS macOS** par `AppleAPFSContainer`/`CoreStorageFamily`/`apfs_keybag_*` et passés au SEP. **Un OS
   Linux n'a aucun de ces blobs** → il **ne peut pas rejouer** 0x32/0x41, et 0x48 **n'a pas d'objet** (il sonde l'état
   d'un volume qui n'existe pas). **MUR dur** : blobs scellés propres au volume macOS + passcode de l'utilisateur macOS,
   tous deux absents et non fabricables hors-ligne (et secrets — non extraits).

2. **Mais ces 4 opcodes sont très probablement CONTOURNABLES pour Touch ID.** Ils servent à monter le **volume de
   données macOS**, pas à ouvrir la session biométrique. Ce qui gate sbio, c'est l'**état `sls`/verrouillage d'un
   keybag** connu du SEP — pas le VEK du volume. En **seal frais** (route native), « rien à déverrouiller → sbio répond
   direct » (`sks_sequence_c12.md`) : la pile FileVault n'y est jamais jouée. Donc **sauter 0x32/0x48/0x41/0x18**
   est cohérent avec ce qui est déjà observé. **À instruire** : vérifier que le SEP accepte le reste du bring-up sans
   eux (classe neuve → go d'Albert) — c'est la piste la moins chère (déjà notée `sks_protocol.md` §2.3.6).

3. **La vraie question = « poser un keybag déverrouillé que le SEP relie au gating bio ».** Deux leviers VU :
   - `create_keybag` (op 0x01) : **importe un blob de keybag** → nécessite de **fabriquer un blob valide** (format
     INCONNU, jamais capturé) + entitlement `keybag.create`. **Mur : format du blob + entitlement.**
   - `make_system_keybag` (op 0x0d) via le chemin **identité d'appareil** : le SEP fabrique le keybag lui-même (pas de
     secret AP) — **le plus prometteur** (pas de blob à inventer), mais **effet sur le gating bio INCONNU** et
     **persistance/scellement xART INCONNU** (hors bundle).

4. **Le mot de passe** (0x41) n'est **pas** un champ clair séparé : il voyage **dans un blob OOL de credential/ACM** ;
   clair vs dérivé côté AP = **INCONNU** (non extrait). De toute façon, sur Linux il n'y a **pas** de credential ACM
   macOS à présenter.

**Conclusion opérationnelle.** Atteindre « keybag déverrouillé » en **copiant la séquence macOS** (0x32/0x48/0x41/0x18) :
**NON** (dépend de blobs/passcode du volume macOS, absents et secrets). Atteindre un **état keystore qui ungate sbio**
sur Linux : **INCERTAIN, mais pas via FileVault** — la piste réaliste est (a) **ne pas jouer** la pile FileVault et
tester si le reste du bring-up suffit, puis (b) **`make_system_keybag`/identité d'appareil** pour poser un keybag que
le SEP déverrouille. Les deux murs restants sont **non tranchables par ce binaire** : (i) le **gating bio est une
politique interne au SEP** (le kext ne lit jamais, à la réception, un verdict du SEP liant un keybag précis au bio) ;
(ii) la **persistance xART** d'un keybag créé est côté endpoint/SEPManager, hors AppleSEPKeyStore. → À trancher sur
**matériel** (classe neuve → go d'Albert), pas au désassemblage.

### Points ouverts (honnêtes)
- Contenu octet des OOL 0x32/0x48/0x41/0x18 : **jamais capturé** (seules les tailles/sélecteurs sont VU). → **LEVÉ 2026-12-06** (OOL 0x12 enfin capturé, §6).
- Valeur « absent » rendue par `fv_get_blob_state` : INCONNU.
- Format du blob d'entrée de `create_keybag` : INCONNU. → **PRÉCISÉ 2026-12-06** (§6.4 : variante 1 porte un **secret/passcode**).
- `make_system_keybag` déclenche-t-il un SAVE xART ? survit-il à un reboot ? INCONNU (hors bundle).
- Le SEP ungate-t-il sbio sur un keybag créé par Linux, ou exige-t-il le keybag d'identité d'appareil d'origine ? INCONNU.
- 0x32/0x48/0x41/0x18 réellement contournables au bring-up (le SEP accepte-t-il la suite sans eux) ? À tester (go d'Albert).

---

## 6. 2026-12-06 — OOL 0x12 CAPTURÉ : séquence de déverrouillage décodée **sur le fil** (`source: kext` + VU trace)

Agent reverseur (ALARM, Opus 4.8, capstone, hors-ligne, lecture seule). **Nouveauté majeure** : la capture
`traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll/` a **enfin dumpé les tampons OOL A/B de l'EP 0x12**
(`sep.log.ool/*_12_A.bin` = requête AP→SEP, `*_12_B.bin` = réponse). Tous les `INCONNU « OOL 0x12 jamais capturé »`
des sessions précédentes sont donc **tranchés au niveau octet**. Trace sous **hyperviseur macOS 13.x**
(`meta.txt kernel: macos/kernel.macho`) → le binaire de référence `macos/kernel.macho` **correspond exactement** à la
trace, ce qui fiabilise tous les recoupements. Convention : **VU** = lu dans la trace (octets) ou au désassemblage ;
**DÉDUIT** = interprété ; **INCONNU** = non tranché. **Aucun secret extrait** : les octets de credential/clé vus dans
les corps sont **rédigés** (jamais recopiés ici) ; le **short name** de compte (identifiant, non secret) est, lui,
déjà documenté ailleurs dans le repo (`messages.md` §A) donc cité tel quel.

> **Auto-correction honnête** : un premier jet de cette section lisait le blob ASCII des corps keybag comme « le
> passcode » → **FAUX**. Recoupé avec l'analyse existante (`messages.md` §A, `applekeystored_identity.md`) : ce blob
> ASCII est le **short name du compte** (identifiant d'utilisateur), **pas** un secret. Le **mot de passe en clair
> n'apparaît JAMAIS sur l'EP 0x12.** La présente version corrige le verdict.

### 6.1 Table TAG fil → opération — VU (table d'ops du binaire)
`_get_process_table` (@0xfffffe00099757b4) → table @0xfffffe0007dc6c18, 0x54 entrées de 0x48 o ; entrée[code]+0x10 =
pointeur (fixup chaîné, rebase `0xfffffe0007004000`) → codeur `_code_ipc_<nom>`. Mapping **VU** (recoupe les tailles de
la trace) :

| TAG | op | TAG | op | TAG | op |
|---|---|---|---|---|---|
| 0x01 | create_keybag | 0x08 | kc_wrap | 0x21 | **verify_secret** |
| 0x02 | copy_keybag | 0x09 | unwrap_pfk_data | 0x22 | perform_operation |
| 0x03 | load_keybag | 0x0a | null_d_key | 0x23 | get_configuration |
| **0x04** | **change_lock_state** | 0x0d | make_system_keybag | 0x24 | set_configuration |
| 0x05 | unload_keybag | 0x10 | new_pfk_data | 0x41 | fv_unwrap_vek |
| 0x06 | copy_keybag_uuid | **0x18** | **device_state_transition** | 0x45 | kc_unwrap |
| 0x07 | **change_secret** | 0x19 | get_device_state | 0x48 | fv_get_blob_state |

(Corrige les incertitudes de `sks_protocol.md` §1.3 : 0x04 = change_lock_state, 0x21 = verify_secret, 0x07 = change_secret.)

### 6.2 Grille des corps keybag (après en-tête IPC 0x54, little-endian) — VU
Offsets **fil**. Le 1er blob `{len,data}` est toujours le **short name** du compte (ASCII, identifiant **non secret**).
Les secrets (quand il y en a) sont des **blobs binaires** séparés (rédigés) :

| offset | create_keybag (0x01, variante 1) | change_lock_state (0x04, unlock) | device_state_transition (0x18, unlock) | verify_secret (0x21) |
|---|---|---|---|---|
| +0x54 | 1 (discriminant variante) | 0 (état) | 0 (état) | 1 (discriminant) |
| +0x58 | u64 session (lot parent) | u64 session | u64 session | u64 session |
| +0x60 | 0 | **handle keybag** (ex. -502) | **handle keybag** (ex. -501) | **handle keybag** (-501/-502) |
| +0x64 | **-1** (alloue neuf) | **cible verrou = 0** (UNLOCK) | **cible = 0** (unlock) | blob#1 len |
| +0x68 | blob#1 = **short name** | blob = **short name** | u64 = 0 (réservé) | blob#1 = **short name** |
| +0x70 | blob#2 len=0 (pas d'import) | — | blob = **short name** | (si présent) blob#2 len=0x10 = **credential 16 o (binaire, rédigé)** |

Recoupe les signatures C++ **symbolisées** (VU) : `change_lock_state(u64 handle,int,int,int*,const void* secret,uint len)`
@0x9958e70, `create_keybag(u64,uint,const u8*,uint,const u8*,uint,int*,int)` @0x99595c0 (**deux** couples `{ptr,len}`),
`unlock_the_device(…,OSData* secret,…)` @0x9954ad0. **NB** : le paramètre nommé `secret` de ces API porte, **dans la
trace**, le **short name** (pas le mot de passe) ; le credential réel entre par un **autre canal** (6.3). La grille
d'octets de 0x18 recoupe celle dérivée à l'aveugle en 27.2.1 (`sks_unlock_token.md` §1.3) — **désormais VU sur le fil**.

### 6.3 OÙ entre le vrai credential — VU (le mot de passe clair n'est JAMAIS sur 0x12)
Les deux déverrouillages observés (keybag existant **et** keybag neuf) sont **précédés et conditionnés** par
`fv_unwrap_vek` (0x41) qui, lui, **porte le matériel de clé FileVault** (VU, corps `001704_12_A`) :
- blob DER `aks_params` (SET/SEQ, clé `options`, OCTET STRING) ;
- le **short name** (ASCII) ;
- **deux enregistrements de clé enveloppés** (DER, ~0xa1 et ~0x8b o, structures `30 81 … 80 01 … 81 20/10 …`) = le
  **VEK/KEK du volume APFS**, **scellés, lus du disque macOS** (secrets — **rédigés**, non recopiés).

→ C'est `fv_unwrap_vek` qui **authentifie la session** (via les blobs de volume dérivés du mot de passe côté
APFS/CoreStorage **userland**, pas sur 0x12). Les `change_lock_state`/`device_state_transition` qui suivent ne portent
**que le short name** et **chevauchent cette session déjà authentifiée** → ils émettent la **notif unlock `< TAG 0x00`**.
Un **credential binaire 16 o** apparaît en plus dans le `verify_secret` d'enrôlement (`003319_12_A`, win04) : c'est un
**secret dérivé** (digest/handle, **rédigé**) calculé **userland (ACM/securityd)** avant d'arriver au keystore — sa
**dérivation n'est PAS visible sur 0x12**.

### 6.4 Les DEUX séquences observées — VU trace
**(A) Keybag EXISTANT (login admin, fen.01, handle -501 = uid 501, DÉDUIT)** :
`fv_unwrap_vek`(0x41, `000547`) → notif unlock volume → `load_keybag`(0x03, `000592`, 0x678 o = blob keybag du disque)
→ `make_system_keybag`(0x0d) → `unload_keybag`(0x05) → `change_lock_state`(0x04) → **`device_state_transition`(0x18,
`000600`)** (handle -501, cible 0, short name) → **notif unlock `< TAG 0x00 TYPE 0x01`**.

**(B) Keybag NEUF (login compte neuf, fen.03, handle -502 = uid 502, DÉDUIT)** :
`fv_unwrap_vek`(0x41, `001704`, porte VEK/KEK du volume partagé) → notif unlock → **`create_keybag`(0x01, `001759`,
variante 1)** (handle -1 = alloue, blob#1 = short name, blob#2 vide — **aucun secret posé dans le create**) → `copy_keybag`
(0x02, resp 0x5dc/0x654 = le blob keybag) → `make_system_keybag`(0x0d, handle -502) → **`change_lock_state`(0x04,
`001769`)** (handle -502, cible 0, short name) → **notif unlock `< TAG 0x00 TYPE 0x01`** + `< TAG 0x04 TYPE 0x01`.

Les deux chemins sont **ancrés sur `fv_unwrap_vek` (FileVault)**. Aucun déverrouillage « passcode direct, sans FileVault »
n'est observé (le Mac de test est FileVault-activé : tout login passe par 0x41).

### 6.5 VERDICT (mission) — nuancé et honnête
- **Le mot de passe en clair n'est JAMAIS sur l'EP 0x12.** Donc l'idée « passer le passcode comme OCTET STRING brut et
  déverrouiller » n'est **pas** ce que fait macOS. Le blob ASCII des corps keybag = **short name** (identifiant
  reproductible, non secret).
- **Rejouer la séquence macOS = NON (confirme et renforce §5).** Le seul chemin de déverrouillage observé
  **passe par `fv_unwrap_vek` (0x41)**, qui porte des **enregistrements de clé FileVault scellés, propres au volume
  APFS macOS, lus du disque** — **absents sous Linux** (pas de volume FileVault) et secrets. Les `0x04`/`0x18` qui
  émettent la notif unlock ne font que **chevaucher la session déjà authentifiée par 0x41** ; isolés, rien ne prouve
  qu'ils déverrouillent.
- **Lien avec SecureToken / secret macOS : partiellement OUI.** Le credential effectif est soit (a) des blobs de volume
  dérivés du mot de passe **côté userland/APFS** (SecureToken/CoreStorage), soit (b) un **credential binaire 16 o dérivé
  userland (ACM)** — **dans les deux cas la dérivation est hors 0x12**, donc **non tranchable par ce binaire** et
  potentiellement liée à un état macOS non reproductible tel quel.
- **Chemin natif alternatif = PLAUSIBLE mais NON DÉMONTRÉ.** La **grammaire** des ops existe pour poser un secret puis
  déverrouiller **sans** FileVault : `change_secret` (**0x07**, VU) pour poser un secret sur notre keybag natif (créé
  variante 4, sans secret), puis `change_lock_state` (**0x04**, cible 0) ou `device_state_transition` (**0x18**) avec le
  credential correspondant. **MAIS** : (i) ce chemin n'est **jamais observé** dans la trace ; (ii) la **forme octet du
  secret** attendu par `change_secret`/l'unlock **sans** FileVault est **INCONNUE** (jamais capturée — le seul secret
  binaire vu, les 16 o du `verify_secret`, vient de l'ACM userland) ; (iii) savoir si ce secret est **dérivable d'un mot
  de passe sur l'AP** ou exige l'**ACM/SecureToken** = **INCONNU** (hors binaire SKS).
- **Donc : unlock natif du keybag REPRODUCTIBLE = INCERTAIN (penche NON par copie, PEUT-ÊTRE par la voie
  `change_secret`+`change_lock_state`).** Reproductible : le **transport 0x12**, les **grilles d'octets**, le **short
  name**, les **TAG/cibles**. **Non reproductible / non tranché** : le **matériel de credential** (blobs FileVault de
  volume = mur dur ; ou credential ACM 16 o = dérivation userland inconnue). Le mur est **le credential, pas le
  transport**.

### 6.6 PROCHAIN VERROU (correction importante) — `authentication_token_create` (0x1c) JAMAIS émis
`authentication_token_create` (**TAG 0x1c**) **n'apparaît nulle part dans toute la capture — y compris pendant
l'enrôlement Touch ID RÉUSSI** (fen.04 : l'EP 0x12 ne voit que `copy_keybag_uuid` 0x06, `kc_wrap` 0x08, `get_device_state`
0x19, `kc_unwrap` 0x45 — **aucun** 0x1c, **aucun** 0x18, et un `verify_secret` 0x21 OK portant le credential 16 o). →
L'hypothèse « enrôlement = faire forger un AuthToken par le SEP via SKS 0x1c » (`acm_token.md`, `sks_unlock_token.md`,
commit « verrou = forge keystore ») est **à REVOIR** : sur ce matériel l'enrôlement s'est fait **sans** 0x1c. Le jeton de
`commandStartEnroll` provient d'un **autre chemin** (probable : le **credential issu du `verify_secret`**/de l'unlock, et
le `kc_wrap`/`kc_unwrap` 0x08/0x45 qui emballe la clé bio dans le keybag — `messages.md` §B). **À instruire sur les OOL
0x12 de la fen.04, désormais disponibles.** C'est le vrai prochain verrou.

### 6.7 Points ouverts (honnêtes)
- Forme octet de `change_secret` (0x07) et d'un unlock **sans FileVault** : **INCONNU** (jamais tracé).
- Le credential binaire 16 o (`verify_secret` win04) : dérivable d'un mot de passe sur l'AP, ou ACM/SecureToken ? **INCONNU** (dérivation userland, hors 0x12).
- `fv_unwrap_vek` (0x41) est-il un **préalable obligatoire** à l'acceptation du keybag utilisateur, ou contournable en seal frais natif ? **INCONNU** (seul chemin observé = via FileVault).
- Le SEP acceptera-t-il `create_keybag`/`change_secret`/unlock **natifs** (hors userclient macOS) ? **matériel** (classe neuve → go d'Albert).
- Jeton d'enrôlement sans 0x1c (6.6) : d'où vient-il ? **À reverser sur les OOL 0x12 fen.04.**
- Rien ici n'est `vérifié` (statut matériel) : tout est `source: kext` + VU trace.

---

## 7. (2026-12-06) change_secret (0x07) : grille d'octets reversée + faisabilité unlock natif

Agent reverseur (ALARM, Opus 4.8, capstone, **hors-ligne, lecture seule**). Cible : `macos/kernel.macho`
(fileset, bundle `com.apple.driver.AppleSEPKeyStore`, build 13.7.8 / kexts 27.2.1). **`source: kext`.**
Convention : **VU** = lu au désassemblage (adresse/symbole/immédiat/registre) ; **INTERPRÉTÉ** = déduit des
noms/types démanglés/flot ; **INCONNU** = non tranché par ce binaire. **Aucun octet de secret/clé/credential
extrait** (aucun n'est d'ailleurs présent dans un binaire statique — ce sont des pointeurs/longueurs d'exécution).
Lève le point ouvert §6.7 « forme octet de change_secret jamais tracée » : la **forme est désormais reversée**
(statiquement), **pas** tracée sur le fil.

### 7.1 Les trois fonctions de change_secret (0x07) — VU (symboles présents en 27.2.1)
| rôle | symbole | adresse | fait VU |
|---|---|---|---|
| métier | `AppleKeyStore::change_password(...)` | 0xfffffe0009958ee4 | **4 couples `{ptr,len}`** dans la signature démanglée |
| builder noyau | `__ipc_change_secret_v1` | 0xfffffe000996e098 | remplit la struct + **submit sélecteur `w1=#7`** (= TAG fil 0x07) |
| codec (sérialiseur) | `_code_ipc_change_secret` | 0xfffffe0009976900 | sérialise la **variante 1** (= 4 blobs), via les mêmes primitives `__word`/`__lword`/`__blob` que §0 |

Signature démanglée (VU, mangle Itanium `__ZN13AppleKeyStore15change_passwordEyiPKhjS1_jS1_jS1_jh17generation_optionPi`) :
`change_password(u64 handle, int, const u8* p1, uint l1, const u8* p2, uint l2, const u8* p3, uint l3, const u8* p4, uint l4, u8, generation_option, int* out)`
→ **UN handle u64 + quatre couples `{ptr,len}` p1..p4** + deux petits scalaires (`u8`, `generation_option`) + un `int*` d'état.
(À comparer : `change_lock_state(u64 handle,int,int,int*,const void* secret,uint len)` = **un seul** blob.)

Il existe aussi `AppleKeyStore::change_secret_epilogue(u64 handle,int,const void* secret,uint len)` @0xfffffe0009962728,
mais c'est un **op compagnon distinct** : il soumet le **sélecteur 0x0e** (VU `mov w3,#0xe`), **pas** 0x07 — à ne pas
confondre avec la grille 0x07 ci-dessous. INTERPRÉTÉ : post-traitement qui re-pousse le nouveau secret dans le keybag système.

### 7.2 Grille d'octets du corps IPC de change_secret (0x07) — VU
Offsets dans la **struct message** (base = struct, discriminant à +0x50), relevés **directement** sur les `str` du
builder `__ipc_change_secret_v1` et recoupés sur les `add x4,x21,#…` du codec `_code_ipc_change_secret`. Little-endian.
La struct est **toujours sérialisée en variante 1** (builder : `mov w8,#1 ; str w8,[sp,#0x70]` → disc=1 → le codec prend
la branche à 4 blobs @0xfffffe0009976a80). Provenance = argument de `change_password` (VU register-tracing).

| offset struct | type (primitive VU) | provenance (arg `change_password`) | rôle | statut |
|---|---|---|---|---|
| +0x50 | u32 `__word` | constante builder | **discriminant = 1** (fixe pour 0x07) | VU (constante) |
| +0x58 | u64 `__lword` (0x…b9c) | `handle` (arg `y`) | **handle keybag** (le nôtre) | VU type + provenance ; nom INTERPRÉTÉ |
| +0x60 | u32 `__word` (0x…9e8) | `int` (arg 2) | flag/type (sous-sélecteur) | VU type ; rôle INTERPRÉTÉ |
| +0x68 / +0x70 | **blob** `{ptr,u32 len}` (0x…a44) | p1 / l1 | **blob#1 = ancien/actuel secret** | VU blob ; rôle INTERPRÉTÉ |
| +0x78 / +0x80 | **blob** `{ptr,u32 len}` | p2 / l2 | **blob#2 = nouveau secret S** | VU blob ; rôle INTERPRÉTÉ |
| +0x88 / +0x90 | **blob** `{ptr,u32 len}` | p3 / l3 | blob#3 = auxiliaire (short name OU credential secondaire) | VU blob ; rôle INCONNU |
| +0x98 / +0xa0 | **blob** `{ptr,u32 len}` | p4 / l4 | blob#4 = auxiliaire (device/ACM) | VU blob ; rôle INCONNU |
| +0xa4 | u32 `__word` | `generation_option`/flags | option de génération | VU type ; valeur INTERPRÉTÉE |
| +0xa8 | u32 `__word` | `u8`/flag | flag | VU type |
| +0xac | u32 `__word` | `*int*` (in/out) | mot d'état (entrée/sortie) | VU type |

Points VU importants :
- **Quatre blobs**, pas deux : l'op porte un **ancien** secret (blob#1) **et** un **nouveau** (blob#2), plus deux
  auxiliaires (blob#3/#4). C'est le schéma classique « change_password(old → new) ».
- **Le kext ne hache / ne dérive PAS les blobs.** `AppleKeyStoreHelper::secretFromInput` (@0xfffffe000994da00, VU) ne fait
  que **marshaller** l'entrée en `OSData` (OSDynamicCast + copie d'octets, `OSData::withBytes`) — **aucun digest/KDF** côté
  AP. Le builder recopie **ptr/len verbatim** dans la struct. → Les octets des blobs secrets **transitent bruts** ; toute
  dérivation éventuelle est **soit userland (ACM/SecureToken), soit interne au SEP** (hors ce binaire).
- **Sur NOTRE keybag** (créé « variante 4, sans secret », J15/J16) : le handle (+0x58) = notre handle ; blob#1
  (ancien secret) = **vide/longueur 0** (pas de secret posé) ; blob#2 (nouveau secret) = **S, octets de NOTRE choix**.
  Les blobs secrets sont donc **nos octets**, pas un secret Apple à extraire.

### 7.3 Confirmation change_lock_state (0x04) sur le binaire — VU
Builder `__ipc_change_lock_state` @0xfffffe000996dcec : submit **sélecteur `w1=#4`** (VU). Même codec-prologue que 0x07
(`_code_ipc_change_lock_state` @0xfffffe0009976258). Stores VU du builder (base struct = sp ici) :

| offset struct | type | provenance | rôle | statut |
|---|---|---|---|---|
| +0x50 | u32 | constante | **état/disc = 0** (branche unlock) | VU |
| +0x58 | u64 | `handle` (arg `y`) | **handle keybag** | VU type+provenance |
| +0x60 | u32 | `int` arg2 | flag/sous-sélecteur | VU type |
| +0x64 | u32 | `int` arg3 | **cible verrou = 0 (UNLOCK)** | VU type ; valeur INTERPRÉTÉE |
| +0x68 / +0x70 | **blob** `{ptr,u32 len}` | `const void* secret, uint len` | **credential présenté** | VU |
| +0x74 | u32 | `*int*` | état | VU |
| +0x78 | u64 | stack | réservé/contexte | VU |

Réponse à la question posée : le paramètre `const void* secret, uint len` de `change_lock_state` @0x9958e70 est un
**blob générique passé tel quel** au +0x68. **Il PEUT porter un vrai credential binaire** — ce n'est pas câblé au short
name. Dans la trace §6.2/§6.4 il **portait le short name** uniquement **parce que** la session était **déjà authentifiée
par `fv_unwrap_vek` (0x41)** en amont (§6.3) : le 0x04 ne faisait que chevaucher cette session. **Pour déverrouiller un
keybag sur lequel on a posé S via 0x07, c'est ce blob +0x68 qui doit porter le credential correspondant à S.** (VU que le
champ accepte un blob arbitraire ; INTERPRÉTÉ que « correspondant à S » suffit — voir verdict.)

> Note de convention d'offsets : la grille §6.2 (lue sur le **fil**) place le handle à +0x60 ; ici (offsets **struct**, lus
> sur les `str` du builder) le handle u64 est à +0x58 et le discriminant à +0x50. C'est la **même disposition** à la
> convention d'offset près (struct vs fil, décalage du mot discriminant) — pas une contradiction. Les **rôles** restent :
> discriminant, handle, flags, cible=0, puis blob(s).

### 7.4 VERDICT — codabilité de l'unlock natif « change_secret(S) → change_lock_state(cible 0, S) »
- **Codable à partir d'octets VU — pour le TRANSPORT et les GRILLES : OUI.** Les deux corps IPC (0x07 et 0x04) sont
  entièrement reversés (types de chaque champ, offsets, discriminant, sélecteurs `w1=#7`/`w1=#4`), et **aucun champ n'est
  un secret Apple** : le handle est le nôtre, les blobs secrets sont **nos octets** (S de notre choix), le kext les
  transporte **bruts, sans dérivation** (`secretFromInput` VU). On peut donc **construire les messages** sans inventer
  d'octet et sans extraire quoi que ce soit.
- **Champ dont la dérivation reste INCONNUE (hors binaire SKS) :** la **relation entre le credential posé (blob#2 de 0x07)
  et le credential présenté (+0x68 de 0x04)**. Deux inconnues qui ne se tranchent PAS dans ce kext :
  1. **Format/dérivation attendu par le SEP** : le SEP accepte-t-il un credential **brut auto-choisi** sur un keybag
     « sans secret », et compare-t-il **octet à octet** (brut == brut), ou exige-t-il un digest/format précis (ex. dérivé
     ACM comme les 16 o du `verify_secret` §6.3) ? Cette politique est **interne au SEP** → **INCONNU**, matériel.
  2. **Rôle exact de blob#3/#4 de 0x07** (auxiliaires) : short name ? contexte ACM/device obligatoire ? **INCONNU**
     (dispatch userclient non reversé ici). S'ils sont requis et doivent venir d'un composant userland (ACM), c'est le
     seul endroit où un octet non-maîtrisé pourrait entrer.
- **En une phrase :** la séquence est **codable au niveau message** à partir d'octets VU (grilles + S = nos octets, pas de
  crypto AP pour *construire* les trames), et le **seul verrou résiduel** est une **question de politique interne au SEP**
  (accepte-t-il un credential brut auto-posé et le compare-t-il tel quel ?) plus le **rôle des blobs auxiliaires #3/#4**,
  tous deux **non tranchables par ce binaire** → à valider sur **matériel** (classe neuve → go d'Albert).

### 7.5 Points ouverts (honnêtes)
- Rôle précis de blob#3/#4 de change_secret (short name vs credential ACM/device obligatoire) : **INCONNU** (dispatch
  userclient `handleUserClientCommandGated` non reversé ici).
- Le SEP accepte-t-il un credential **brut auto-posé** (S de notre choix) et le compare-t-il **tel quel** à l'unlock, ou
  impose-t-il une dérivation/format : **INCONNU** (politique interne SEP, matériel).
- Forme **tracée sur le fil** de 0x07 : toujours **jamais capturée** (ici reversée **statiquement** seulement).
- Rien ici n'est `vérifié` (statut matériel) : tout est **`source: kext`** (VU statique) + INTERPRÉTÉ/INCONNU explicites.

## 8. 2026-12-06 — ★ RÉSULTAT MATÉRIEL : unlock natif SANS FileVault = OUI (VÉRIFIÉ, J19-A1)
`change_lock_state`(TAG fil 0x04, TYPE 0x06, corps 0x74 = replay byte-exact de `001769` : état 0 @0x54, handle_y u64
@0x58, **neg_uid u32 @0x60** = handle keybag, cible **0** @0x64, blob = **short name** @0x68, **AUCUN credential**) émis
sur NOTRE keybag natif (créé variante 1 « sans secret », J15/J16), après la chaîne identité, a produit la **NOTIF
`< TAG 0x00 TYPE 0x01 DATA 0xfffffc18`** (déverrouillage) + réponse appariée `TAG 0x84 PARAM 0`. Log
`logs/20261206-230223_j19-keybag-unlock`, journal 2026-12-06. **VÉRIFIÉ (n=1).**
- → **Le mur « credential » de §6.5 ne s'applique PAS à notre keybag natif** : le SEP déverrouille un keybag *créé par
  nous* (handle = neg_uid) par le simple `0x04` cible 0, **sans `fv_unwrap_vek`(0x41)** et **sans secret/credential**.
  `fv_unwrap_vek` était le chemin *macOS* (keybag lié à un volume FileVault), pas un prérequis du SEP pour notre cas.
- → **§6.7 point « unlock sans FileVault INCONNU » = LEVÉ (OUI)**. `change_secret`(0x07)/§7/A2 = **inutile** pour l'unlock.
- Reste pour l'enrôlement natif : contexte ACM (scrd) + verify_secret + sbio enroll avec doigt (`sks_native_plan.md §J19.5`).

---

## 9. (2026-12-07) change_secret -13 / verify_secret -5 : ce qui manque (reverse)

2026-12-07 — reverseur (Opus 4.8, capstone). **Fait MATÉRIEL J21-phase1** (`allow_sks=13`) : la chaîne
getcap→create→copy→`make_system_keybag`→`change_lock_state(unlock)` **passe** (NOTIF TAG 0x00, n=6), mais
**`change_secret` renvoie PARAM −13** (mot `0x00000000f3068712` : octets LE `12 87 06 f3 …` → ep 0x12, TAG **0x87**,
TYPE **0x06**, **PARAM octet[3]=0xf3 = −13**) et **`verify_secret` renvoie −5** (mot `0x00000001fb08a112`, TAG 0xa1,
TYPE 0x08). Notre keybag = **SYSTEM** (`make_system_keybag`), **créé SANS passcode** ; la capture macOS 13.7.8 avait un
keybag **USER −502 avec passcode** (créé à la création du compte). **Cible** : `AppleSEPKeyStore`
(`change_password`/`__ipc_change_secret_v1`). **Portée FORME/flux ; aucun octet de secret extrait.** Convention
**VU** / **DÉDUIT** / **INCONNU**. `source: kext` = `macos/kernel.macho`. Rien n'est `vérifié`.

### 9.0 VERDICT (en tête)

- **−13 et −5 sont renvoyés par le SEP (SEPOS), pas par le kext AP.** `change_password` @`0x9958ee4` et
  `__ipc_change_secret_v1` @`0x996e098` sont des **wrappers minces** : ils remplissent la struct (codec
  `_code_ipc_change_secret`, §7.2), posent l'en-tête (`_gen_ipc_header`) et **soumettent au SEP** (sélecteur fil 0x07).
  **Aucune branche AP ne renvoie −13/−5** (scan VU : pas d'immédiat `#-0xd`/`#-0x5` ; le seul pré-test local porte sur
  `generation_option`, 9.2). → **la raison exacte de −13/−5 est SEPOS-interne, non lisible dans `kernel.macho`.** **VU
  (l'AP ne produit pas ces codes) / INCONNU (sémantique SEPOS).**
- **Cause DÉDUITE la plus probable : état/classe du keybag — notre SYSTEM keybag sans passcode n'a pas d'« ancien
  secret » ni le rôle « passcode utilisateur » qu'attend `change_secret`.** Recoupe §15 (le monde passcode/credential =
  USER keybag per-uid, pas SYSTEM). **DÉDUIT.**
- **−5 de `verify_secret` est un ARTEFACT du −13** (aucun secret posé ⇒ « pas de secret valide »), **PAS** le mur ACM
  §16. **On ne conclut rien sur l'ACM depuis ce −5.** **DÉDUIT (fort).**

### 9.1 (A) Sens de −13 — SEP-renvoyé ; l'AP ne le produit pas (VU)

- `change_password` (VU) : après le pré-test `generation_option` (9.2), appelle `__ipc_change_secret_v1` @`0x996e098`,
  récupère `w0` et le renvoie. `__ipc_change_secret_v1` (VU) n'appelle que `_gen_ipc_header` @`0x9982cb0` + le codec +
  l'allocation ; **rien d'ACM, aucun calcul de secret** (`secretFromInput`/builder recopient ptr/len verbatim, §7.2). →
  **−13 = statut renvoyé par le SEP** dans le mot de réponse (PARAM octet[3]=0xf3). **VU.**
- **Nom de −13** : **pas** un littéral de `kernel.macho` ; aucun enum `kAKS*`/`kKB*` de valeur 13/0xd n'est exposé en
  chaîne ici. **INCONNU** (code SEPOS). **DÉDUIT** (par recoupement §15 + état keybag) : une **précondition** non
  remplie — keybag de **mauvaise classe** (system, pas user-passcode) et/ou **sans secret existant** à « changer », et/ou
  `generation_option`/blobs inadéquats (9.2/9.3).

### 9.2 (B/`generation_option`) Pré-test local VU + rôle des blobs #3/#4

- **Pré-test VU** (`change_password` tête) sur `generation_option` (`w20`, arg pile `[x29+0x28]`) et `arg1` (`w2`) :
  `w25 = gen_opt & ~4` ; si `arg1 != 0` **ou** `w25 == 0` → chemin direct (secret **fourni**) ; sinon si
  `gen_opt == 3` → **recharge un gen_opt par défaut** depuis `this+0x81e4` ; sinon → chemin **`generation`**
  (`0x9959050`, AppleKeyStore::generation) qui **génère** le secret. **VU.** → `generation_option` **pilote si le
  secret est fourni (blob#2) ou généré** ; une valeur incohérente avec « nouveau secret fourni » peut faire diverger le
  traitement. **Valeurs exactes (0/1/3/4…) = INTERPRÉTÉ.**
- **Blobs (grille §7.2, VU)** : `blob#1` = **ancien secret** (vide chez nous = 0 o), `blob#2` = **nouveau secret** (nos
  6 o), `blob#3`/`blob#4` = **auxiliaires (rôle INCONNU)** — probablement short-name / credential secondaire / contexte
  device. **VU (emplacements) / INCONNU (si requis)**. **DÉDUIT** : pour un **premier** secret (keybag sans secret),
  `blob#1` vide est cohérent ; que `blob#3`/`blob#4` soient **requis** pour poser un secret sur un keybag system = **non
  tranchable ici** (SEPOS). Il est **possible** que le SEP exige un credential (blob auxiliaire) pour autoriser la pose.

### 9.3 (C) Classe de keybag — SYSTEM vs USER (DÉDUIT, recoupe §15)

- **VU (modèle, §15)** : le keystore a des classes distinctes (device/volume/backup/**system**/**session per-uid**/persona)
  et un monde **passcode/credential** rattaché aux **sessions per-uid** (chaînes « as session », « unexpected session:
  uid »). `change_secret`/`verify_secret` = le mécanisme **passcode utilisateur**.
- **DÉDUIT (fort)** : `make_system_keybag` crée un bag **SYSTEM device-wide sans passcode** → `change_secret` (poser un
  passcode utilisateur) y est **hors-classe** ⇒ **−13** (précondition/classe). C'est exactement le point §15 (« le system
  bag n'est pas la session per-uid »).
- **Alternative native (DÉDUIT)** : créer un keybag **qui peut porter un passcode**. `create_keybag` @`0x99595c0`
  (`create_keybag(u64 handle, uint type, u8* b1, uint l1, u8* b2, uint l2, int* out, int)`) = **wrapper mince** vers
  `__ipc_create_keybag_v1` @`0x996d764` (SEP). Le **`type` (w2)** sélectionne la **classe** et `b1`/`b2` portent le
  **matériel** (keybag et/ou secret). **VU (signature/forme)** ; **les valeurs de `type` (user vs system) et le rôle
  exact de b1/b2 = SEPOS-défini, INCONNU ici**. → piste : `create_keybag(type = user)` **avec le passcode en blob**,
  plutôt que `make_system_keybag` + `change_secret`. **DÉDUIT.**

### 9.4 (D) Forme du handle — VU (u64 verbatim, grandeur OK)

- **VU (§7.2)** : le handle est un `u64 __lword` à `+0x58`, **recopié verbatim** depuis l'argument. `change_lock_state`
  (qui a **réussi** l'unlock, n=6) a reçu le **même** handle `neg_uid` et l'a accepté. → **notre
  `0xfffffffffffffc18` (= −1000 en u64) est la bonne grandeur** (le SEP l'a déjà accepté pour l'unlock). **Le handle
  n'est donc PAS la cause du −13.** **VU/DÉDUIT.**

### 9.5 (E) verify_secret −5 — « secret absent/incorrect », pas ACM (DÉDUIT fort)

- **VU** : `verify_secret` (§18.1) est un wrapper qui envoie `{handle, secret[6], credential[16]}` au SEP ; l'AP ne
  valide rien. Le SEP **compare le secret fourni au secret stocké du keybag**.
- **DÉDUIT (fort)** : comme `change_secret` a **échoué**, **aucun secret n'a été stocké** sur notre keybag ⇒
  `verify_secret` **ne peut pas** trouver/valider un secret ⇒ **−5 = « pas de secret valide / incorrect »**, en aval du
  −13. **Ce −5 n'est PAS « jeton 16 o gated ACM »** (§16) ; il ne dit **rien** sur l'ACM. → **ne pas conclure le mur
  §16 depuis ce run.** La question « le SEP valide-t-il le jeton 16 o contre l'ACM ? » (§18.4) **reste à trancher
  séparément**, une fois un secret réellement posé.

### 9.6 (F) Verdict actionnable — poser puis vérifier un secret nativement, sans ACM

- **Le blocage J21 est un problème de KEYBAG (classe/état), pas le mur ACM.** VU : l'AP relaie des valeurs de notre
  choix ; le −13 vient du SEP sur une **précondition**. DÉDUIT : notre **SYSTEM keybag sans passcode** n'accepte pas
  `change_secret`.
- **Pistes (DÉDUIT, par vraisemblance) :**
  1. **Créer un keybag USER porteur de passcode** : `create_keybag` avec `type = user` (valeur à déterminer **au
     matériel** — balayer les `type`) **et le passcode en b1/b2**, au lieu de `make_system_keybag`. Puis `verify_secret`
     avec ce passcode. **DÉDUIT.**
  2. Si l'on reste sur `change_secret` : fournir le **bon `generation_option`** (cohérent « nouveau secret fourni » :
     `arg1 != 0` **ou** `gen_opt & ~4 == 0`, 9.2) **et** tester les **blobs auxiliaires** #3/#4 (short-name / credential)
     — le SEP peut exiger un credential pour autoriser la 1re pose sur ce keybag. **DÉDUIT.**
  3. Vérifier que la **classe** du handle visé est « user/passcode » (pas system). **DÉDUIT (§9.3).**
- **Ce qui reste SEPOS-interne (INCONNU, trancheable seulement au matériel)** : le **sens exact de −13** ; **quelle
  classe** `change_secret`/`verify_secret` acceptent ; les **valeurs de `type`** de `create_keybag` pour un user keybag ;
  si **blob#3/#4** sont requis. **Expérience** : (a) `create_keybag(type=user, passcode)` → `verify_secret(passcode)` ;
  (b) sinon `change_secret` avec `generation_option`/blobs variés. Chaque **1er run = cadre neuf → go d'Albert**.
- **Une fois un secret posé et vérifié**, la voie enrôlement keystore-directe (§18 : verify_secret → 0x03 avec notre
  jeton 16 o) redevient testable — **et c'est là seulement** que la question « jeton validé par l'ACM ? » (§18.4) se
  tranche. Le −5 de J21 **ne la tranche pas**.

*Reverseur, 2026-12-07. Flux/forme uniquement ; aucun octet de secret/clé extrait. Faits VU : `change_password`
@0x9958ee4 + `__ipc_change_secret_v1` @0x996e098 = wrappers minces vers le SEP (sél. 0x07), **aucun −13 local** ;
pré-test `generation_option` (gen_opt==3 → défaut `this+0x81e4`, sinon `generation` @0x9959050) ; grille 4 blobs =
§7.2 ; handle = u64 verbatim @+0x58 (accepté par l'unlock) ; `create_keybag` @0x99595c0 = wrapper → `__ipc_create_keybag_v1`
@0x996d764 (type w2 = classe). −13/−5/classe user = **SEPOS-interne, INCONNU hors-ligne**.*

### 9.6.1 (2026-12-12) create_keybag décompilé octet-près : champ CLASSE + « secret dans le blob de création » = REFUTÉ

Agent reverseur (Opus 5.5, capstone, **hors-ligne, lecture seule**). Cible : la construction AP de `create_keybag`
(op fil **0x01**) dans `com.apple.driver.AppleSEPKeyStore`. **`source: kext`** = `macos/kernel.macho` (= kernel de la
trace `20261206-012002`) ; **`source: VU trace`** = octets lus dans `sep.log.ool/` (structure seule, secrets rédigés).
Convention **VU** / **INTERPRÉTÉ** / **INCONNU**. **Aucun octet de secret/clé/credential extrait.** But : trancher
§9.6(a) — « un `create_keybag` de classe *user* porterait le passcode initial dans son blob, permettant `verify_secret`
SANS `change_secret` ». **Verdict : réfuté — il n'existe aucun champ passcode dans le create ; le blob observé ne porte
qu'un short name + un blob vide.**

**Adresses revérifiées (VU `ksyms`)** : `create_keybag` C++ `@0xfffffe00099595c0` ; `__ipc_create_keybag_v1`
`@0xfffffe000996d764` (confirmé) ; `__ipc_create_keybag_v2` `@0xfffffe000996d8d0` ; codec `_code_ipc_create_keybag`
`@0xfffffe0009975a5c`.

**(1) Le champ CLASSE = `type`, c'est bien w2 (confirme le soupçon du rapport précédent) — VU.**
`AppleKeyStore::create_keybag(u64 handle, uint type, u8* b1, uint l1, u8* b2, uint l2, int* out, int)` : méthode C++
(x0=this), donc `handle`=x1, **`type`=w2**, b1=x3, l1=w4, b2=x5, l2=w6, out=x7, dernier int=pile. Le wrapper passe
`type` à `__ipc_create_keybag_v1`, qui le **stocke en u32 à struct+0x60** (`stp w25,w24,[sp,#0x60]`, w25=type). Le codec
le sérialise comme **`__word`** (`add x4,x21,#0x60 ; bl 0x99829e8`). → **le discriminant de classe = un u32 `type`, offset
fil +0x60**, pas un sous-champ du handle. **VU** (builder `@0x996d764` + codec `@0x9975a5c`).

**(2) Les valeurs de classe — ce que le binaire révèle (VU) et ce qu'il ne révèle pas (INCONNU).**
Les « trois classes » de la mission sont en réalité **trois chemins/ops distincts**, pas trois valeurs d'un même appel :
- **user** (keybag de login macOS) : op fil **0x01**, builder **v1** (disc=1). Le seul appelant de `create_keybag` C++
  est `AppleKeyStoreUserClient::handleUserClientCommandGated` `@0xfffffe000996544c` (+0x4bd0), et il passe `type` depuis
  un **scalaire fourni par l'userland** (registre `x26`, pas une constante) → **la valeur numérique de « user » n'est PAS
  figée dans le kext**. **INCONNU (kext).** **MAIS VU trace** : l'unique `create_keybag` capturé (`001759_12_A.bin`,
  keybag user **−502**) porte **classe `type` = `0x00000000`** (voir (4)). → sur ce matériel, le keybag user a été créé
  avec **`type`=0**. **VU trace (valeur), INTERPRÉTÉ (« 0 = user/défaut »).**
- **device-identity** : chemin **séparé** `AppleKeyStore::identity_create` `@0xfffffe0009962ec8` → builder **v2**
  `@0x996d8d0` (disc=2), appelé avec **`type` = constante `#0x400000`** (VU `callers` : `{'3':'w3,#0x400000'}`). →
  **classe device-identity = 0x400000** (flag/type). **VU (kext, constante).** Ce N'EST PAS le même builder que « user ».
- **system** : encore un autre op, **`make_system_keybag` (op 0x0d)** (`__ipc_make_system_keybag` `@0x996e9e8`), pas un
  `create_keybag`. C'est ce qu'utilise la route native actuelle (J24) → d'où le keybag SYSTEM sans passcode (−13/−5).
- Aucune **chaîne** de type de keybag (« user bag »/« system bag »…) n'est exposée dans le kext (strrefs : seulement
  « Create keybag failed », « create identity », « Volume keybags » — rien qui nomme l'enum). **INCONNU (enum par noms).**

**(3) Le corps create_keybag v1 (op 0x01) — grille octet, VU (builder + codec + octets trace).**
Après l'en-tête IPC, little-endian (offsets **fil**, base = début du corps dans `001759_12_A.bin`) :

| offset fil | champ | type (primitive VU) | valeur observée (001759) | statut |
|---|---|---|---|---|
| +0x54 | discriminant/variant | u32 | **1** | VU (builder `mov w8,#1 ; str [sp,#0x50]`) + VU trace |
| +0x58 | handle / session-lot (arg1 `u64`) | u64 `__lword` | 0x2db5b3bb4fa8e750 (lot, rédigé-neutre) | VU |
| **+0x60** | **CLASSE (`type`, arg2 w2)** | u32 `__word` | **0x00000000** | VU (codec 0x60→`__word`) + VU trace |
| +0x64 | requête de handle / « alloue neuf » (arg8 int) | u32 `__word` | **0xffffffff (−1)** | VU + VU trace |
| +0x68 / +0x6c | **blob#1 {len, data}** (b1) | `__blob` (0x68=len, 0x70=ptr côté struct) | len=6, **« ffffff » = short name** | VU + VU trace |
| +0x72… | **blob#2 {len, data}** (b2) | `__blob` | **len = 0 (VIDE)** | VU + VU trace |

Le codec (branche variant 1 `@0x9975c6c`) sérialise **dans cet ordre** : u64 handle (0x58), word classe (0x60), word
arg8 (0x64), blob b1 (0x68/0x70), blob b2 (0x78/0x80). → **exactement DEUX blobs génériques** (b1, b2), **aucun
troisième champ dédié à un secret**. (À comparer : `change_secret` 0x07 a **4** blobs, §7.2 — grille **différente**, qui
ne couvre donc PAS le create. §7.2 n'a jamais identifié la classe user : elle porte sur une autre op.)

**(4) « Secret/passcode dans le blob de création » = REFUTÉ — VU trace.**
L'**unique** `create_keybag` requête de toute la capture (`001759_12_A.bin`) est celui qui crée le keybag user **−502** :
`type`=0, handle u64 = lot de session, arg8 = −1 (alloue), **b1 = short name « ffffff » (6 o, identifiant NON secret,
déjà documenté §6.2/§10)**, **b2 = VIDE (len 0)**. → **aucun secret/passcode n'est posé dans le create.** Le passcode du
keybag −502 est arrivé **ailleurs** : `verify_secret` (0x21, `003319`) avec un **credential binaire 16 o dérivé ACM**
(§10.4), c.-à-d. **exactement le chemin ACM bloqué nativement** (err 94). `AppleKeyStoreHelper::secretFromInput`
(`@0x994da00`, VU §7.2) ne hache rien : les blobs sont recopiés bruts — mais ici b2 est simplement **vide**.
→ **L'hypothèse §9.6(a) (« un create de classe user porte le secret initial dans son blob, donc verify_secret sans
change_secret ») n'est corroborée NI par le kext NI par la trace** : il n'y a pas de champ passcode dans le create, et
le vrai keybag user a reçu son passcode via `verify_secret`+ACM, pas via `create_keybag`. **REFUTÉ.**

**(5) Recherche côté public (opensource.apple.com) — NON effectuée.** Agent **hors-ligne** (aucun accès réseau, et
règle « rien du projet ne sort ») : la valeur numérique de l'enum `keybag_type`/`bag class` côté userspace (libaks /
MobileKeyBag) **n'a pas été vérifiée dans une source publique ici**. Des enums publics existent (familles MobileKeyBag),
mais **non confirmés** sur ce binaire → laissé **INCONNU (public non vérifié)**, à ne pas inventer.

**(6) Conclusion actionnable (mission).**
- Le **layout octet du create_keybag est désormais VU** (grille (3)) ; le **champ classe est le `type`/w2 = u32 @fil+0x60**.
- **Mais §9.6(a) est un cul-de-sac** : il n'existe **aucun** champ « passcode initial » dans le blob de création
  (b1=short name, b2=vide sur le seul create observé). **On NE peut PAS honnêtement écrire un script `pending/` sur la
  prémisse « create user avec passcode en blob → verify_secret sans change_secret »** : ce champ n'existe pas.
- Ce qu'un script **pourrait** honnêtement tester (grille VU, octets = les nôtres, aucun secret Apple) : rejouer
  `create_keybag` **op 0x01 variant 1** avec **`type`=0** (au lieu de `make_system_keybag` 0x0d) pour voir si un keybag
  « non-system » accepte ensuite `change_secret`/`verify_secret` là où le SYSTEM keybag renvoie −13/−5. **C'est une
  classe neuve → go d'Albert.** Attention : même si `type`=0 reproduit la **trame** du keybag −502, le **binding per-uid
  (−502)** vient du **contexte de session userclient** (`handleUserClientCommandGated`, « unexpected session: uid »,
  VU strings) que la route native (messages SEP bruts) ne reproduit pas forcément → effet **INCONNU (SEPOS/session)**.
- Le mur **passcode = ACM** (verify_secret 16 o dérivé userland) **reste entier** : le create ne le contourne pas.

*Reverseur, 2026-12-12. VU : `create_keybag`@0x99595c0, `__ipc_create_keybag_v1`@0x996d764 (type=w2→u32 struct+0x60),
`__ipc_create_keybag_v2`@0x996d8d0 (identity_create, type=0x400000), codec `_code_ipc_create_keybag`@0x9975a5c (2 blobs).
VU trace `001759_12_A.bin` : classe=0, b1=short name, b2=vide → aucun passcode dans le create. §9.6(a) REFUTÉ. Valeur
enum « user » (kext) et source publique = INCONNU. Rien n'est `vérifié` (statut matériel).*

---

## 10. 2026-12-07 — ★ fen.04 (enrôlement RÉUSSI) décodé octet-près : d'où vient le « jeton » d'enrôlement

Agent reverseur (ALARM, Opus 4.8, capstone, **hors-ligne, lecture seule**). Cible : les tampons OOL de l'EP 0x12 de la
**fenêtre d'enrôlement Touch ID** `fen.04` de la capture `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll`
(enrôlement qui RÉUSSIT). **`source: kext`** (`macos/kernel.macho`, = le kernel de la trace) **+ VU trace** (octets lus
dans `sep.log.ool/`). Convention : **VU** / **DÉDUIT** / **INCONNU**. **Aucun octet de secret/clé/credential extrait** :
seuls offsets, longueurs, classes et états sont cités ; les corps secrets sont **rédigés**. Rien n'est `vérifié`.

### 10.0 Correction de périmètre des fenêtres (VU `marks.txt`)
`marks.txt` : `04_touchid_enroll` = **1796517240.01**, `04_touchid_enroll_done` = **1796517297.68**. Le `verify_secret`
(0x21) « win04 » cité §6.3/§6.6 est en fait la **seq 3319 @1796517204.94** → **avant** le repère enroll, dans la fenêtre
**03 (login du compte neuf)**. **La fenêtre d'enrôlement proprement dite (doigt sur le capteur) ne contient AUCUN
`verify_secret`.** Précision importante (change la lecture §6.6 : le credential 16 o est au LOGIN, pas pendant le doigt).

### 10.1 Inventaire EP 0x12 de fen.04 — VU (ts 1796517240→297)
Toutes les transactions `>` AP→SEP de la fenêtre enroll, par TAG (table §6.1) :

| TAG | op | n | rôle VU | réponse |
|---|---|---|---|---|
| 0x06 | copy_keybag_uuid | 1 | lit l'UUID du keybag **−502** | `0x86` PARAM 0 (OK) |
| 0x19 | get_device_state | 26 | sonde l'état du keybag **−502** (polling verrou/état) | `0x99` PARAM 0 |
| 0x08 | kc_wrap | 14 | **enveloppe** un blob 32 o sous le keybag **−502** | `0x88` PARAM 0 |
| 0x45 | kc_unwrap | 13 | **désenveloppe** le blob 40 o sous **−502** | `0xc5` PARAM 0 |

**ABSENTS de fen.04 (VU)** : `0x1c` authentication_token_create, `0x21` verify_secret, `0x04` change_lock_state,
`0x07` change_secret, `0x18` device_state_transition, `0x41` fv_unwrap_vek. **Tout** se fait sur le **handle −502**
(= `0xfffffe0a` LE, **uid 502** = le compte neuf, DÉDUIT) **déjà déverrouillé** avant l'enrôlement.

### 10.2 Le « jeton » keystore de l'enrôlement = kc_wrap/kc_unwrap sous −502 — VU (octets)
Grille des corps (après en-tête IPC 0x50 o ; base = struct ; little-endian ; offsets VU dans `sep.log.ool`) :

| offset | kc_wrap (0x08, `003704_A`) | kc_unwrap (0x45, `003710_A`) | statut |
|---|---|---|---|
| +0x58 | u64 session (lot) | u64 session | VU |
| +0x60 | **handle = `0xfffffe0a` = −502** | idem −502 | VU |
| +0x64 | **keyclass = `0x07`** (constant sur les 27 appels) | `0x07` | VU (valeur) ; sémantique INTERPRÉTÉ |
| +0x68 | blob#1 len = **0x20 (32 o)** | blob#1 len = **0x28 (40 o)** | VU |
| +0x6c | blob#1 = **matériel clair 32 o** (rédigé) | blob#1 = **blob enveloppé 40 o** (rédigé) | VU (longueur) |

Réponses (VU octets) : kc_wrap `003705_B` rend **40 o** @+0x5c ; kc_unwrap `003711_B` rend **32 o** @+0x5c **+ 16 o**
@+0x78. **Aller-retour prouvé octet-près** : l'entrée 40 o de `003710` (kc_unwrap) est **exactement** la sortie 40 o de
`003705` (kc_wrap) ; et la sortie 32 o de `003711` est **exactement** l'entrée 32 o de `003704`. → **kc_wrap/kc_unwrap =
un couple emballe/désemballe une clé 32 o (la matière bio) sous le keybag −502** ; la forme enveloppée fait 40 o
(32 + 8 o de wrap). **VU.** C'est l'unique « écriture de secret » keystore de l'enrôlement : **le template/clé bio est
scellé dans le keybag utilisateur −502**, pas via un jeton forgé.

### 10.3 Le jeton n'est PAS forgé par SKS 0x1c — VU (réfute acm_token.md §0 sur ce matériel)
**`authentication_token_create` (TAG 0x1c) = 0 occurrence dans TOUTE la capture** (grep VU, pas seulement fen.04). Le
modèle d'`acm_token.md` §0 (« le SEP forge le jeton d'enrôlement via SKS 0x1c, consommé par `commandStartEnroll` sbio
0x03 ») **ne correspond pas** à cet enrôlement macOS réussi. Le « jeton » que `commandStartEnroll` (sbio, EP 0x08) peut
porter **ne provient donc PAS d'un forge 0x1c ici**. Côté EP 0x12, le seul « secret » manipulé est l'**emballage kc_wrap
de la clé bio sous −502** (§10.2). (Où/si un jeton 32 o transite côté sbio 0x08 reste hors périmètre 0x12 : **INCONNU**
dans ce livrable — mais ce n'est **pas** un 0x1c.)

### 10.4 Ce qui a déverrouillé −502 (fenêtre 03, AVANT l'enrôlement) — VU
La pile d'unlock macOS du compte neuf (ts 1796516873→1796517204, **toutes** `PARAM 0`) : `fv_unwrap_vek` (0x41,
FileVault, ×6) → `change_lock_state` (0x04, ×31) → `create_keybag` (0x01) / `make_system_keybag` (0x0d) →
`device_state_transition` (0x18) → **`verify_secret` (0x21, `003319_A`)** portant, grille §6.2 : disc=1 @0x54,
session u64 @0x58, **handle −502 @0x60**, short name 6 o @0x68, **credential binaire 16 o @0x74** (rédigé) →
réponse `0xa1 PARAM 0` = **SUCCÈS** (`003320_B`). → **−502 est un keybag UTILISATEUR à passcode**, déverrouillé par la
cérémonie FileVault/login **+ un credential ACM 16 o (PasscodeValidated)**. **VU.** C'est l'état dont dépendent les
kc_wrap/kc_unwrap de fen.04 (ils ne re-présentent aucun credential : ils **chevauchent** la session déjà ouverte).

### 10.5 CHAÎNE DE DÉRIVATION (réponse Q1/Q2) — VU + DÉDUIT + INCONNU
1. **(login, fen.03)** passcode utilisateur → (userland ACM/SecureToken, hors 0x12) → **credential 16 o** présenté à
   `verify_secret(0x21, −502)` → OK. En parallèle, `fv_unwrap_vek(0x41)` ouvre le volume. → **−502 passe UNLOCKED.**
   **VU** (les ops + PARAM 0) ; la **dérivation** du credential 16 o = **userland, hors 0x12 → INCONNU** (cf. §6.3).
2. **(enroll, fen.04)** le capteur produit la matière bio ; `kc_wrap(0x08, −502, keyclass 7)` la **scelle** (32→40 o) ;
   `kc_unwrap(0x45)` la relit. **AUCUN** nouveau credential, **AUCUN** 0x1c, **AUCUN** verify_secret. **VU.**
3. → **Le « jeton » d'enrôlement, côté keystore, n'est pas un objet forgé : c'est l'EMBALLAGE de la clé bio dans le
   keybag −502 déverrouillé.** Sa seule précondition keystore est **« −502 déverrouillé, classe compatible keyclass 7 »**.
   **DÉDUIT (fort).**

**Réponse Q2 nuancée :**
- **La partie « unlock + kc_wrap/kc_unwrap » est, en soi, atteignable nativement.** §8 a **VÉRIFIÉ (n=1)** qu'un keybag
  **créé par nous** se déverrouille par `change_lock_state(0x04, cible 0)` **sans credential**. Les kc_wrap/kc_unwrap sont
  des wrappers minces (§10.6) : rien de secret dans la **trame** (le handle est le nôtre ; la clé 32 o = notre matière
  bio ; le 40 o enveloppé est rendu par le SEP). → **transport codable à partir d'octets VU.**
- **MAIS la clé bio est scellée en keyclass `0x07` sur un keybag À PASSCODE (−502).** keyclass 7 = classe de protection
  qui **exige le keybag déverrouillé** (INTERPRÉTÉ), et la **politique Touch ID « un passcode doit être posé » n'est PAS
  satisfaite par notre keybag SYSTEM sans passcode** (J21/J22 : `change_secret`→−13, `verify_secret`→−5). → **si le SEP
  exige que le keybag porteur de la clé bio soit un keybag à passcode (classe user), la voie keystore-directe native
  bute sur le mur passcode/ACM — PAS sur un forge de jeton.** **DÉDUIT (fort, converge avec §9/§15).**
- **Ce qui reste INCONNU (SEPOS, non tranchable hors-ligne) :** `kc_wrap` d'une clé **keyclass 7** sur un keybag
  **déverrouillé SANS passcode** (notre cas natif, §8) est-il **accepté** par le SEP, ou **refusé** faute de passcode/ACM ?
  C'est **le** point qui décide « voie native keystore-directe » vs « mur ACM ». Non lisible dans `kernel.macho` (les
  wrappers soumettent au SEP sans tester la classe côté AP, §10.6).

### 10.6 Confirmation kext — kc_wrap/kc_unwrap = wrappers minces, gating SEPOS — VU
- `AppleKeyStore::kc_wrap_data(u64,int,int,const void*,uint,void*,int*,int*)` @`0x995a2bc` (VU) : **ne teste rien** ;
  réarrange ses args et appelle `__ipc_kc_wrap` @`0x996e248` (submit sél. fil **0x08**) puis `0x996d568`. Aucun `cbz` de
  verrou, aucun code d'erreur local. **Idem** `__ipc_kc_unwrap` @`0x997415c` (sél. **0x45**).
- **Seul appelant** de `kc_wrap_data` : le dispatch userclient `handleUserClientCommandGated` @`0x996544c` (celui qui
  porte les entitlements `com.apple.keystore.*`, dont `com.apple.keystore.access-keychain-keys`, `…auth-token`). → la
  politique « classe / passcode / credential requis » est **appliquée par le SEP** (et l'entitlement côté userclient),
  **pas** dans un chemin AP lisible. → le **mur éventuel est SEPOS**, confirmé côté binaire. **VU.**

### 10.7 CONCLUSION opérationnelle (mission)
- **Le jeton d'enrôlement ne se « forge » pas (0x1c absent).** Côté keystore, l'enrôlement = **sceller la clé bio dans le
  keybag utilisateur −502 par kc_wrap/kc_unwrap (keyclass 7)**, le keybag ayant été **déverrouillé en amont** (login :
  FileVault 0x41 + `verify_secret` 0x21 avec un credential ACM 16 o). **VU.**
- **Voie native atteignable ?** La **séquence de transport** est reproductible (unlock natif §8 VÉRIFIÉ + kc_wrap/kc_unwrap
  wrappers minces, trames sans secret). **Le verrou n'est ni le transport ni un jeton forgé** : c'est **si le SEP accepte
  une clé bio keyclass 7 sur un keybag SANS passcode**. Les faits J21/J22 (passcode impossible à poser nativement : −13/−5)
  et la politique Touch ID font **pencher vers : il faut un keybag à passcode → c'est l'ACM (`acm_token.md`, voie
  `verify_secret`/PasscodeValidated) qu'il faut attaquer**, pas un forge de jeton ni `fv_new_kek` (J23 mort-né confirmé).
  **DÉDUIT ; le seul run qui tranche = `kc_wrap` keyclass 7 sur notre keybag natif déverrouillé (classe neuve → go Albert).**
- **Séquence native candidate (DÉDUIT, à valider matériel)** : `create_keybag` → `change_lock_state(0x04, cible 0)` [§8
  OK] → `copy_keybag_uuid(0x06)` → `get_device_state(0x19)` → **`kc_wrap(0x08, handle, keyclass 7, clé bio 32 o)`**. Si
  `kc_wrap` rend `PARAM 0` sur un keybag sans passcode → voie native **ouverte** ; s'il rend un code négatif (classe/
  passcode) → **mur ACM confirmé** → attaquer `verify_secret`/PasscodeValidated.

### 10.9 Confirmation @0x54 + longueur de la trame kc_wrap (VU) — 2026-12-07 (J24 pré-run)
Les deux champs restés **DÉDUIT** dans le codec J24 (`sks_keybag.rs`, `KCW_STATE` @0x54 et `KCW_LEN` 0x8c) sont désormais
**tranchés octet-près** sur un `kc_wrap` RÉEL accepté (`PARAM 0`) de la capture `20261206-012002`, recoupés avec le
builder/codec du kext. **`source: kext`** (`macos/kernel.macho`) **+ VU trace**. Convention VU / DÉDUIT / INCONNU.

**(1) Champ @0x54 = `0x00000000` — VU (était DÉDUIT).** Preuve double :
- **Trace** : les corps `kc_wrap` `003704_12_A.bin`, `003706_12_A.bin`, `003708_12_A.bin` portent tous `0x50 = 00 00 00 00`
  **et** `0x54 = 00 00 00 00` (hexdump VU). Le mot @0x54 (discriminant/état, juste avant la zone VU §10.2 qui démarre
  @0x58) vaut donc **0** pour un `kc_wrap` keyclass 7 accepté.
- **Kext** : le builder `__ipc_kc_wrap` @`0x996e248` (VU) remplit la struct à `sp+0x10` puis `str wzr, [sp,#0x60]`
  (= struct **+0x50**) ; le codec `_code_ipc_kc_wrap` @`0x9976c58` sérialise ce `+0x50` en tête de corps → **wire +0x54 = 0**.
  → le champ @0x54 est le **mot discriminant/état** commun à toutes les ops (create_keybag=1, change_lock_state/make_system/kc_wrap=0) ;
  pour `kc_wrap` il vaut **0**. **Le code (`KCW_STATE = 0`) est CORRECT.** Sémantique « état/op » = INTERPRÉTÉ ; valeur 0 = VU.

**(2) Longueur totale = `0x90` — VU (le code suppose 0x8c → FAUX de 4 octets).** Preuve double :
- **Mot mailbox** : **les 27** requêtes `> EP=0x12 TAG=0x08` de la capture portent **`DATA=0x00900000`** (= longueur
  `0x90`, VU, `sep.log` lignes 1049/1503/2699/3287/3335…), **jamais** `0x008c0000`. La longueur du corps (= `DATA>>16`,
  même convention que create_keybag `0x00780000`→0x78) vaut donc **0x90**, pas 0x8c.
- **Octets** : la matière bio 32 o occupe wire `0x6c..0x8c` (blob#1 len `0x20` @0x68, VU §10.2), **puis un u32 @0x8c**
  ferme la trame à `0x90`. Dans la trace ce mot @0x8c = **`00 00 00 00`** (VU `003704/06/08`, zone `0x8c..0x90`). Le codec
  `_code_ipc_kc_wrap` sérialise bien, **après** le blob bio `{ptr@struct+0x68, len@struct+0x70}`, un **`__word`
  supplémentaire** (struct+0x74, primitive `0x99829e8`) → c'est ce u32 @wire 0x8c. Ce n'est **pas** une longueur de
  blob#2 (primitive `__word`, pas `__blob`) : c'est un **mot de queue = 0**. (Le codec a une 2e variante — blob#2
  `{+0x78,+0x80}` + mot `+0x84` — **non empruntée** par les kc_wrap tracés, qui n'ont qu'un seul blob.)
- → **Il Y A un champ APRÈS la matière @0x6c** : un **u32 @0x8c = 0**. La longueur réelle est **`0x90`**.

**Verdict pour J24 (FORME) :**
- `KCW_STATE = 0` @0x54 → **CONFIRMÉ VU, match le code.**
- `KCW_LEN = 0x8c` → **INCORRECT : doit être `0x90`** (DATA `0x00900000`), avec un **u32 de queue @0x8c = 0** ajouté après
  les 32 o de bio. En l'état le codec enverrait une trame **trop courte de 4 o** par rapport à **tout** `kc_wrap` réel —
  un refus serait un refus de **FORME**, pas de politique. **À corriger dans `sks_keybag.rs` avant le run** (hors périmètre
  de ce livrable : ne pas modifier `driver/`). Offsets/symboles : builder `0x996e248`, codec `0x9976c58`,
  `kc_wrap_data` `0x995a2bc` ; trace `003704_12_A.bin` (seq 3704, `sep.log` ligne 6736) ; mot mailbox `DATA=0x00900000`.
- **Reste INCONNU** : acceptation SEPOS de keyclass 7 sans passcode (le point que J24 veut tester) — inchangé, §10.8.

### 10.8 Points ouverts (honnêtes)
- `kc_wrap` keyclass 7 sur keybag natif **sans passcode** : accepté ou refusé ? **INCONNU** (SEPOS) → test matériel.
- Où transite le jeton 32 o de `commandStartEnroll` côté **sbio 0x08**, et dérive-t-il du credential 16 o du login ?
  **hors périmètre 0x12 / INCONNU** ici (mais **pas** un 0x1c).
- Sémantique exacte de keyclass `0x07` (classe de protection précise, lien passcode) : **INTERPRÉTÉ** (non résolu par un
  enum en chaîne dans `kernel.macho`).
- Dérivation du credential ACM 16 o (userland) : **INCONNU** (hors 0x12, cf. §6.3).
- Rien n'est `vérifié` : tout est **`source: kext`** + **VU trace** / DÉDUIT / INCONNU.

*Reverseur, 2026-12-07. fen.04 = `20261206-012002`. Protocole/forme uniquement ; aucun octet de secret/clé/credential
extrait. Faits VU : fen.04 EP 0x12 = {copy_keybag_uuid 0x06, get_device_state 0x19, kc_wrap 0x08 ×14, kc_unwrap 0x45
×13}, tout sur handle −502, keyclass 7, aller-retour wrap/unwrap octet-identique ; 0x1c = 0 occurrence (capture entière) ;
`verify_secret` 0x21 + credential 16 o = au LOGIN (seq 3319, PARAM 0), pas pendant le doigt ; `kc_wrap_data` @0x995a2bc =
wrapper mince (sél. 0x08), gating SEPOS.*

---

## 11. 2026-12-07 — ★ J24 : kc_wrap keyclass 7 natif ACCEPTÉ (VU n=1) — la voie keystore-directe est OUVERTE

Agent analyste (sur ALARM via c9). **RÉSULTAT MATÉRIEL** (pas de reverse). Convention : **VU** = lu dans la trace
(octets, mots mailbox, VERDICT noyau) ; **DÉDUIT** = interprété ; **INCONNU** = non tranché. **Rien `vérifié`** (n=1 ;
le sceptique tranchera). **Aucun octet de secret extrait** — la matière d'entrée est **nos propres octets** (32 o
constants 0x5a), et le blob rendu est une sortie du SEP. `source: trace` = `logs/20261207-163646_j24-native-enroll-kcwrap/`
(`kernel.log`, `sks_kcwrap.log`, `sks_kc_wrap_request.bin`, `sks_kc_wrap_outcome.bin`, `store.txt`).

**Tranche le point ouvert décisif de §10.5/§10.7/§10.8** (« `kc_wrap` d'une clé keyclass 7 sur un keybag déverrouillé
SANS passcode est-il accepté par le SEP, ou refusé faute de passcode/ACM ? — c'est LE point qui décide voie native vs
mur ACM, non lisible hors-ligne »). **Réponse matérielle : ACCEPTÉ (PARAM 0). La voie native est ouverte.**

### 11.0 Les deux runs (VU)
- **n=0** (`logs/20261207-162922_…`) : échec AP-local au tout premier appel — `get_capabilities` refusé par le noyau,
  « Invalid argument (os error 22) » (`sks_kcwrap.log` l.3). Cause : le niveau `allow_sks=15` n'était pas routé dans le
  `match identity` de `write_iter` (getcap EINVAL). **Rien envoyé au SEP.** Fix = commit `3cb5ee3`.
- **n=1** (`logs/20261207-163646_…`) : après le fix, la chaîne complète passe (ci-dessous).

### 11.1 Chaîne complète à `allow_sks=15` — VU (toutes PARAM 0)
getcap **RÉPONDU** (en-tête v2 négociée, VERDICT l.219) → set_env **ACCEPTÉ** (l.251) → create_keybag **handle 0x01**
(l.284 ; le noyau note l'offset de lecture B+0x58 « DÉDUIT à confirmer matériel ») → copy_keybag **copié** →
make_system_keybag **marqué system** (neg_uid 0xfffffc18, l.342) → change_lock_state cible 0 **DÉVERROUILLÉ**
(NOTIF `< TAG 0x00 TYPE 0x01 DATA 0xfffffc18`, l.347-348). → **unlock natif reproduit** (n=8, cf. §8). Keybag = **SYSTEM**
(`make_system_keybag`), **créé SANS passcode** (`change_secret` jamais joué ici). **VU.**

### 11.2 kc_wrap — requête (VU octets, `sks_kc_wrap_request.bin`, wire 0x90 o)
Mot mailbox : `> EP 0x12 TAG 0x08 TYPE 0x07 PARAM 0 DATA 0x00900000` (= `0x0090000000070812`). Corps après en-tête IPC
0x50 (little-endian, offsets **wire** VU) :

| offset wire | octets | champ | statut |
|---|---|---|---|
| +0x50 / +0x54 | `00000000` / `00000000` | discriminant/état = **0** (= `KCW_STATE`, confirme §10.9) | VU |
| +0x58 | `18 fc ff ff ff ff ff ff` | handle_y u64 = `0xfffffffffffffc18` (= −1000, session) | VU |
| +0x60 | `18 fc ff ff` | neg_uid `0xfffffc18` = **handle keybag** (= −uid, le nôtre) | VU |
| +0x64 | `07 00 00 00` | **keyclass = 7** | VU (valeur) ; sémantique INTERPRÉTÉ (§10.8) |
| +0x68 | `20 00 00 00` | blob#1 len = **0x20 (32 o)** | VU |
| +0x6c..+0x8b | `5a … 5a` (32 o) | **matière bio = 32 o constante 0x5a** (nos octets, PAS un vrai gabarit) | VU |
| +0x8c | `00 00 00 00` | u32 de queue = 0 (le champ que §10.9 avait trouvé manquant → len 0x90, pas 0x8c) | VU |

→ **La correction de forme §10.9 (len 0x90 + mot de queue @0x8c) était la bonne** : la trame a été acceptée (si elle
avait été trop courte de 4 o, le refus aurait été de FORME). **VU.**

### 11.3 kc_wrap — réponse (VU, `kernel.log` hexdump B12 + `sks_kc_wrap_outcome.bin`)
Mot mailbox : `< EP 0x12 TAG 0x88 TYPE 0x07 PARAM 0 DATA 0x00880000` (= `0x0088000000078812` ; op 0x08 txn 0x07 len 0x88
flag 0). **PARAM 0 = succès.** Dans le tampon B12 à la réponse (hexdump VU) :

| offset B12 | valeur | lecture |
|---|---|---|
| +0x58 | `28 00 00 00` | **len = 0x28 = 40 o** du blob enveloppé | VU |
| +0x5c..+0x83 | `87 18 21 d0 …` (+0x7c = `… 97 98 ca e8`) | **blob enveloppé 40 o** (les 4 derniers o @+0x80 non dumpés ; complet dans `sks_kc_wrap_outcome.bin`) | VU (octets dumpés) |

**DÉDUIT** : nos **32 o** d'entrée ressortent en **40 o** enveloppés (overhead 8 o = AES key-wrap RFC3394). C'est
**exactement la forme du scellement d'enrôlement** `kc_wrap(0x08)` sous le keybag −502 de la capture macOS
`20261206-012002` (§10.2 : réponse 40 o @+0x5c, entrée 32 o). Même len @+0x58, même blob @+0x5c. Que ce blob soit « la
clé bio scellée » = **DÉDUIT** (recoupe §10.2) ; les offsets/longueurs eux-mêmes = **VU**.

Aussi VU dans la fenêtre d'écoute, avant la réponse kc_wrap : `< TAG 0x04 TYPE 0x01 DATA 0xfffffc18` (ré-notification
lock-change, étiquetée « autre (jamais vu) ») et `< TAG 0x84 TYPE 0x06 DATA 0x00640001` (réponse RPC appariée du
change_lock_state, 0x04|0x80). Rôle non interprété ; notés pour mémoire.

### 11.4 Innocuité (VU)
**Store inchangé** : les 4 `locker_save_*.bin` + `master_2.bin` de `store.txt` sont datés du 6 déc. 23:02 (identiques
entre n=0 et n=1 au `diff` ; seul `sepd.log` a grossi) → **0 nouveau SAVE keystore**. sbio **VIVANT** après le run. Rien
de cassé.

### 11.5 Ce que ça renverse (honnête)
- **La conclusion J21/J22 « enrôlement natif muré par passcode/ACM sur le chemin keystore-directe » est FAUSSE.** Le
  `kc_wrap` keyclass 7 — **l'unique écriture de secret keystore de l'enrôlement** macOS (§10.2) — est **accepté sur notre
  keybag SYSTEM natif déverrouillé SANS passcode et SANS credential ACM**.
- **`change_secret` −13 (§9, J21) et `verify_secret` −5 (§9.5, J21/J22) n'étaient PAS sur la route de l'enrôlement.** Ils
  relèvent du monde « passcode utilisateur » (§9.3/§15), que l'enrôlement macOS lui-même **ne joue pas** (§10 : 0×
  `change_secret`, 0× `verify_secret` pendant le doigt, 0× `authentication_token_create` 0x1c). → confirme la thèse §10
  (le « jeton » d'enrôlement n'est pas forgé ; c'est l'emballage `kc_wrap`/`kc_unwrap`) **et** la correction
  `acm_token.md` §0.

### 11.6 Portée / ce qui N'EST PAS prouvé (en clair)
- **Matière = 32 o CONSTANTS arbitraires (0x5a)**, **PAS** un vrai gabarit de capteur. On a prouvé que le SEP **accepte et
  enveloppe** une clé keyclass 7, pas qu'un gabarit bio réel passe à l'identique.
- **Round-trip `kc_unwrap` (0x45) NON testé** : le blob 40 o est dans `sks_kc_wrap_outcome.bin`, disponible pour un J25
  (le ré-injecter, attendre les 32 o d'origine @+0x5c + 16 o @+0x78, cf. §10.2).
- **Réutilisation au MATCH non testée** (le scellement sert-il à un match sbio ultérieur ?).
- **n=1** : à confirmer **n=2** (même chaîne, 2e run) avant tout `vérifié`.
- Sémantique exacte de **keyclass 7** et acceptation sur un keybag d'une autre classe : INCONNU / hors périmètre.

### 11.7 Prochaine expérience suggérée (ordre de rentabilité)
1. **J25 round-trip `kc_unwrap`** (le moins cher, re-run de classe déjà éprouvée sur l'unlock + ajout d'un kc_unwrap) :
   réinjecter le blob 40 o de `sks_kc_wrap_outcome.bin` et vérifier qu'on récupère **exactement** nos 32 o d'entrée →
   prouve l'aller-retour natif octet-près (comme §10.2 le montre sous macOS). **+** 2e kc_wrap = **confirme n=2**.
2. **Gabarit capteur** : remplacer la matière 32 o constante par une vraie sortie de capteur (nécessite la session
   doigt + le chemin sbio) — bien plus cher, à cadrer séparément (classe neuve → go Albert).

*Analyste, 2026-12-07. Résultat matériel n=1 ; protocole/forme uniquement, aucun octet de secret extrait (matière = nos
32 o 0x5a). Lien : §10 (d'où vient le « jeton » d'enrôlement) ; §8 (unlock natif) ; §10.9 (fix de forme 0x90).*

---

## 12. 2026-12-07 — ★ J25 : round-trip kc_wrap/kc_unwrap natif (VU) — le scellé keyclass 7 est RELISABLE octet-près

Agent analyste (sur ALARM via c9). **RÉSULTAT MATÉRIEL** (pas de reverse). Convention : **VU** = lu dans la trace
(octets, mots mailbox, VERDICT noyau) ; **DÉDUIT** = interprété ; **INCONNU** = non tranché. **Rien `vérifié`**
(round-trip n=1 ; le sceptique tranchera). **Aucun octet de secret extrait** — la matière d'entrée est **nos propres
octets** (32 o constants 0x5a), le blob enveloppé et la clé rendue sont des sorties du SEP.
`source: trace` = `logs/20261207-172341_j25-native-enroll-roundtrip/` (`kernel.log`, `sks_roundtrip.log`,
`sks_kc_wrap_request.bin`, `sks_roundtrip_outcome.bin`, `store.txt`).

**Tranche le point ouvert §11.6** (« round-trip `kc_unwrap` (0x45) NON testé »). **Réponse matérielle : le blob 40 o
rendu par kc_wrap se désenveloppe en EXACTEMENT les 32 o d'entrée → l'aller-retour natif est octet-près.**

### 12.1 Chaîne complète à `allow_sks=16` — VU (toutes PARAM 0)
Identique à J24 §11.1 : getcap RÉPONDU → set_env ACCEPTÉ → create_keybag **handle 0x01** → copy_keybag copié →
make_system_keybag **marqué system** (neg_uid 0xfffffc18) → change_lock_state cible 0 **DÉVERROUILLÉ** (NOTIF
`< TAG 0x00`, `sks_roundtrip.log` l.60-65). Keybag = **SYSTEM**, créé **SANS passcode** (A1 = unlock sans
`change_secret`). Puis **kc_wrap** (identique J24 §11.2/§11.3 : req mot `0x0090000000070812`, 32 o 0x5a @wire+0x6c ;
rép `< TAG 0x88 PARAM 0 DATA 0x00880000` ; B12 len `0x28`=40 @+0x58 + blob 40 o @+0x5c). **kc_wrap passe donc à n=2
(J24 + J25).** NB : le blob enveloppé 40 o est **différent** de J24 (`e9 30 0e 7e …` vs `87 18 21 d0 …`) — clé de wrap
par passe (cohérent §10.2, où le contenu enveloppé diffère à chaque boot sous macOS). **VU.**

### 12.2 kc_unwrap — requête (VU, blob 40 o chaîné KERNEL-SIDE)
Le noyau ré-injecte **lui-même** le blob 40 o rendu par kc_wrap dans un kc_unwrap, **sans écriture userland** (pas de
fichier re-présenté). Mot mailbox : `> EP 0x12 TAG 0x45 TYPE 0x08 PARAM 0 DATA 0x00980000` (= `0x0098000000084512`,
`kernel.log` l.395-396). A12 = **0x98 o** (keyclass 7 + blob enveloppé 40 o). **VU.**

### 12.3 kc_unwrap — réponse (VU octets, `kernel.log` hexdump B12 l.405-407 + `sks_roundtrip_outcome.bin`)
Mot mailbox : `< EP 0x12 TAG 0xc5 TYPE 0x08 PARAM 0 DATA 0x00940000` (= `0x009400000008c512` ; op 0x45 txn 0x08 len
0x94 flag 0, l.397-398). **PARAM 0 = succès.** Dans le tampon B12 à la réponse (hexdump VU) :

| offset B12 | valeur | lecture | statut |
|---|---|---|---|
| +0x58 | `20 00 00 00` | **len = 0x20 = 32 o** du 1er champ (la clé claire rendue) | VU |
| +0x5c..+0x7b | `5a 5a … 5a` (32 o) | **clé claire 32 o = EXACTEMENT les 32 o d'entrée du kc_wrap (0x5a)** | VU |
| +0x7c | `10 00 00 00` | **2e champ len = 0x10 = 16 o** (recoupe §10.2 : 32 o @+0x5c + 16 o @+0x78) | VU |

Dans `sks_roundtrip_outcome.bin`, le record de réponse kc_unwrap (en-tête `SKG1 … 12 c5 08 00` @0x420) porte aux
offsets `0x490` : `20 00 00 00` (len 32) puis `5a 5a … 5a` (32 o) puis `0x4b4` : `10 00 00 00` (len 16) — **mêmes
octets** que le hexdump noyau. **VU.**

### 12.4 Round-trip OK — VU (double vérification)
La clé claire 32 o rendue par kc_unwrap == **EXACTEMENT** les 32 o d'entrée du kc_wrap (constante 0x5a). Preuve double :
- **Noyau** : VERDICT `kernel.log` l.417 — « ROUND-TRIP OK (PARAM 0 ; TAG 0xc5 ; clé claire 32 o rendue == les 32 o
  d'entrée du kc_wrap) → le scellé natif keyclass 7 est RELISABLE octet-près » (comparaison `sks_kcu_key_match`).
- **Outil** : `sks_roundtrip.log` l.79-80 — « ROUND-TRIP OK … » et `rc=0` (0 = kc_wrap ACCEPTÉ PARAM 0 ET kc_unwrap
  rend EXACTEMENT les 32 o d'entrée).

→ **DÉDUIT** : le scellé keyclass 7 posé nativement (32→40 o, overhead 8 o = forme key-wrap RFC3394, §10.2) est
**relisable octet-près** sur notre keybag SYSTEM natif. L'aller-retour était déjà prouvé octet-près dans la capture
macOS (fen.04, §10.2, sous le keybag −502) ; **ici reproduit NATIVEMENT sur notre keybag SYSTEM sans passcode/ACM**.

### 12.5 Note technique — chaînage dans la même passe (VU)
Le blob enveloppé **ne survit PAS à un reboot** : la clé de wrap est **liée au keybag du run** (recréé à chaque passe
par la chaîne identité create→copy→make_system). D'où le **chaînage kernel-side** : kc_unwrap est alimenté par la
sortie de kc_wrap **dans la même passe**, pas par un fichier re-injecté entre deux runs. (Conséquence : un J-futur qui
voudrait re-désenvelopper devra ré-exécuter kc_wrap d'abord, ou poser un keybag persistant — persistance xART
**INCONNU** ici, cf. §3.3.) **VU (le blob est consommé dans la passe) / DÉDUIT (lien au keybag du run).**

### 12.6 Innocuité (VU)
**Store inchangé** : **0 nouveau SAVE keystore** (`store.txt`) ; sbio **VIVANT** après le run. Rien de cassé.

### 12.7 Portée / ce qui N'EST PAS prouvé (en clair)
- **kc_wrap passe à n=2** (J24 §11 + J25) ; **round-trip kc_unwrap à n=1.** Pas `vérifié` (pas de prédiction écrite
  avant ni de répétition dédiée — le sceptique tranche).
- **Matière = 32 o CONSTANTS arbitraires (0x5a)**, **PAS** un vrai gabarit de capteur. On a prouvé que le scellé est
  relisable octet-près, pas qu'un gabarit bio réel passe l'aller-retour.
- Reste pour un vrai Touch ID : **(1)** vrai gabarit capteur (sbio `commandStartEnroll` 0x03, session doigt) ;
  **(2)** réutilisation au MATCH (le scellé relu sert-il à un match sbio ultérieur ?).

*Analyste, 2026-12-07. Round-trip matériel n=1 ; protocole/forme uniquement, aucun octet de secret extrait (matière =
nos 32 o 0x5a). Liens : §11 (kc_wrap keyclass 7 accepté, n=1) ; §10 / §10.2 (aller-retour wrap/unwrap sous macOS) ;
§8 (unlock natif).*

---

## §13 (2026-12-08) — `create_keybag` 0x01 : table des `type`, et VERDICT « keybag user + secret clair choisi » pour J27

Agent reverseur (ALARM, Opus 4.8, capstone, **hors-ligne, lecture seule**). **Question bornée** : peut-on CRÉER
nativement un keybag « user » (porteur de passcode) avec un **secret EN CLAIR choisi par nous**, tel que
`verify_secret` (0x21) l'accepte (PARAM 0) et enregistre une credential 16 o choisie — **sans blob escrow chiffré et
sans session de login macOS** ? `source: kext` = `macos/kernel.macho` (fileset 13.7.8 / kexts 27.2.1, bundles
`AppleSEPKeyStore` + `AppleCredentialManager`). `source: trace` = `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll`
(déjà reversée §6). **Convention** : **VU** = lu au désassemblage (adresse/symbole/immédiat/registre) ou octet de trace ;
**DÉDUIT** = interprété d'après noms/flot/politique ; **INCONNU** = non tranché par ces sources. Rien `vérifié`, aucun
octet de secret/credential/clé/uuid extrait, rien envoyé au SEP, aucun `driver/` modifié.

### §13.1 Chaîne `create_keybag` → builder → submit — VU
- `AppleKeyStore::create_keybag(u64 y, uint type, const u8* b1, uint l1, const u8* b2, uint l2, int* out, int last)`
  @0xfffffe00099595c0 = **thunk** qui réordonne les args et appelle `__ipc_create_keybag_v1` @0xfffffe000996d764 (VU).
- Builder v1 submit : `mov w1, #1 ; mov x17, #0x392e ; blraa x19, x17` @0xfffffe000996d844 → **TAG fil EP 0x12 = 0x01** (VU).
- Il existe un `__ipc_create_keybag_v2` @0xfffffe000996d8d0 (submit aussi TAG 0x01, mais pose **état=2** et porte **plus
  de champs** : 2e couple de scalaires + 2 blobs décalés). `create_keybag` (C++) n'appelle **que v1** (VU). v2 = variante
  d'un autre chemin (non emprunté par la méthode `create_keybag`).
- Codec `_code_ipc_create_keybag` @0xfffffe0009975a5c (VU) : branche sur le mot d'état `[+0x50]` (0/1/2). La branche
  **état==1** (celle de v1) sérialise **dans l'ordre** : `__lword +0x58`, `__word +0x60`, `__word +0x64`,
  `__blob +0x68/+0x70`, `__blob +0x78/+0x80`, puis `__word +0x84` — **DEUX blobs** (VU @0xfffffe0009975cc8..0xfffffe0009975d00).

### §13.2 Gabarit struct OOL de `create_keybag` v1 (état=1) — VU
En-tête IPC 0x50 o (via `__ipc_msg_process_extended_header`), puis corps :

| off. struct | prim. | champ | valeur captée (compte neuf, trace §6.4-B) | statut |
|---|---|---|---|---|
| +0x50 | word | état/variante | **1** | VU |
| +0x58 | lword | **handle `y`** (session/lot parent) | u64 session | VU champ |
| +0x60 | word | **`type`** (= arg x2 de `create_keybag`) | **0** | VU champ + VU valeur (trace) |
| +0x64 | word | **arg `last`** (= dernier int) | **-1** (= « alloue un handle neuf ») | VU champ + VU valeur |
| +0x68/+0x70 | blob | **blob#1 {ptr,len}** | = **short name** du compte (ASCII, NON secret) | VU |
| +0x78/+0x80 | blob | **blob#2 {ptr,len}** | **vide (len=0)** — aucun import, aucun secret | VU |
| +0x84 | word | `*out` (handle rendu, côté réponse) | handle attribué (ex. -502) | VU |

### §13.3 Table des `type` de `create_keybag` — VU / INCONNU (point dur)
- **`type` est un SCALAIRE fourni par l'userland** (keystored/securityd), pas une constante du kext : au site d'appel
  unique (dispatch userclient @0xfffffe000996a01c) `w2 = [sp+0xa0]`, lu des scalaires de la requête externe (VU). Le kext
  **ne valide ni ne mappe** ce `type` (aucun `switch`, aucune borne) — il le recopie verbatim dans `+0x60` et le soumet
  au SEP. **L'interprétation du `type` est donc 100 % SEP-interne.**
- **Le binaire ne contient AUCUN énum nommé de type de keybag** (pas de `kAppleKeyStoreUserBag`/`…DeviceBag`/`…BackupBag`,
  pas de `kb_type`/`bag_type` en chaîne). → **impossible d'établir VU la correspondance valeur↔classe** (system / device /
  user / backup / recovery). **INCONNU** hors-ligne.
- **Seule valeur VU** : `type = 0` est ce que macOS passe pour le **keybag du compte à l'ouverture de session** (existant
  ET neuf — §6.4). Ce keybag est **ensuite** marqué « system » par un op SÉPARÉ `make_system_keybag` (TAG 0x0d) ; « system »
  n'est donc **pas** une valeur de `type` à la création mais un **marquage a posteriori**. DÉDUIT : `type=0` = le keybag
  « ordinaire » de session/compte ; les autres valeurs ne sont pas observées.
- **Conséquence pour la question « quelle valeur = user porteur de passcode »** : **il n'y a pas de `type` qui, seul, crée
  un keybag user AVEC passcode.** `create_keybag` (toute valeur de `type`) **ne pose JAMAIS de secret** : ses deux blobs
  observés = short name + vide (§13.2). Le secret/credential entre par d'**autres** ops (0x07/0x21/0x41), jamais par 0x01.

### §13.4 Q4 — re-balayage de la table d'ops : y a-t-il un « set initial secret » ? — VU : NON
Liste complète des builders `__ipc_*` de `AppleSEPKeyStore` relevée (ksyms). Côté passcode/secret, il n'existe que :
`create_keybag` v1/v2 (0x01, **pas de secret**), `change_secret_v1` (TAG fil **0x07**, submit `mov w1,#7` @0xfffffe000996e1bc),
`verify_secret_v1` (TAG **0x21**, submit `mov w1,#0x21` @0xfffffe0009970d5c), `change_lock_state` (0x04),
`device_state_transition` (0x18), `authentication_token_create/verify` (**TAG 0x1c / 0x1d** — VU, résout le point ouvert
`acm_token.md` §6). **Aucun op « pose du secret initial » distinct de `change_secret` 0x07.** (Pour info : `kc_wrap`=0x08
confirmé via submit, mais hors sujet secret.)

### §13.5 `verify_secret` (0x21) — gabarit, et condition exacte de PARAM 0 — VU struct / DÉDUIT politique
Builder `__ipc_verify_secret_v1` @0xfffffe0009970c7c (VU). Corps OOL (après en-tête 0x50) :

| off. struct | prim. | champ | statut |
|---|---|---|---|
| +0x50 | word | état = **1** | VU |
| +0x58 | lword | **handle keybag** | VU |
| +0x60 | word | scalaire (option/flags) | VU |
| +0x68/+0x70 | blob | **blob#1 = secret/passcode** {ptr,len} | VU |
| +0x78/+0x80 | blob | **blob#2 = credential 16 o** {ptr,len} | VU |
| +0x88 | lword | scalaire (u64) | VU |
| +0x90 | — | `*out` (recopié en réponse) | VU |

- **Le kext ne vérifie ni longueur ni format** des deux blobs : `verify_password`/`secretFromInput` recopient
  `getBytesNoCopy`/`getLength` **verbatim** (VU, déjà établi `native_credential_blob.md` Q1). → **côté AP, nos octets bruts
  de longueur libre sont acceptés** ; le 16 o n'est imposé que par la couche ACM, pas par le keystore.
- **Condition de PARAM 0 (DÉDUIT, SEP/ACM-interne)** : blob#1 (secret) doit **valider contre le passcode DÉJÀ posé sur le
  keybag** (comparaison/dérivation SEP) ; la credential blob#2 est **posée verbatim par l'AP** et **associée/enregistrée
  SI le secret valide** — elle n'est **pas** confrontée à un objet SEP pré-scellé (aucun chemin AP-lisible ne la traite
  comme MAC/sortie SEP ; cf. `native_credentialset.md` verdict B). Donc réponse à Q3 = **(b) enregistrée verbatim**, pas
  (a) validée — **MAIS sous condition que le secret blob#1 valide**.
- **Preuve du gate « passcode déjà posé »** — VU (chaînes `kernel.macho`, bundle ACM) :
  `kACMCredentialTypePasscodeValidated ignored, passcode must be set.`,
  `… keybag UUID does not match.`, `… kACMPasscodeValidatedFlagDeviceOrSessionKeybag not set.`,
  `… passcode must not be set.` → une credential « passcode validé » est **IGNORÉE** si (i) aucun passcode n'est posé sur
  le keybag, et (ii) l'UUID du keybag ne correspond pas. **VU strings / DÉDUIT politique.**
- **Recoupement matériel (déjà acquis, non re-prouvé)** : sur notre keybag natif SYSTEM **sans passcode**, `verify_secret`
  rend **-5** et `change_secret` rend **-13** (statuts firmware SEP dans le PARAM). Cohérent avec le gate ci-dessus
  (« pas de secret valide » / « veut changer un secret existant »).

### §13.6 VERDICT central (Q2) — secret user AP-fourni-en-clair : **INCERTAIN, penche IMPOSSIBLE sur les classes testées**
**Le mur n'est PAS un escrow cryptographique exigé par le kext** (le kext transporte nos octets bruts, aucun wrap/format —
VU §13.5 & `native_credential_blob.md`). **Le mur est une POLITIQUE SEPOS en œuf-et-poule** :

1. Pour que `verify_secret` rende **PARAM 0**, il faut **un passcode DÉJÀ posé** sur le keybag (VU strings §13.5 ;
   recoupé -5 matériel).
2. `create_keybag` (0x01) **ne pose aucun secret** (blobs = short name + vide, quelle que soit la valeur de `type` — VU
   trace §13.2/§13.3). Il n'existe **aucun op « créer keybag user + passcode » en une étape**.
3. Le seul op qui pose un secret, `change_secret` (0x07), transporte bien **nos octets clairs choisis** (VU grille §7) —
   mais **macOS ne l'emprunte JAMAIS** (0x07 absent de toute la capture) et il a rendu **-13** sur notre classe de keybag
   (macOS pose l'autorité d'unlock via `fv_unwrap_vek` 0x41 = VEK/KEK FileVault **scellés, propres au volume APFS, lus du
   disque** → secrets, absents sous Linux : mur dur §5/§6).

→ **Donc** : un secret « en clair choisi par nous » est **structurellement accepté par le kext**, mais **faire que le SEP
le POSE puis le RECONNAISSE** (acceptation de `change_secret` 0x07 sur la bonne classe de keybag, puis `verify_secret`
PARAM 0) est **SEP-interne et, sur les classes qu'on sait fabriquer nativement, actuellement REFUSÉ (-13/-5)**. Ce n'est
pas (A) acquis, ce n'est pas (C) un mur crypto escrow ; c'est **(B) une barrière de politique, non tranchable hors-ligne**.
La surprise J24 (kc_wrap keyclass 7 accepté sans passcode) montre que ce type de gate **peut céder de façon imprévisible**
→ **seul le matériel tranche** (classe neuve → go d'Albert).

### §13.7 Si « possible » : séquence J27 à tester (NON codée) — pour trancher le point (B)
Objectif : vérifier si `change_secret` 0x07 accepte un secret clair choisi sur un keybag `type=0`, puis si `verify_secret`
0x21 rend PARAM 0 avec ce même secret. **1er run de classe neuve → go Albert ; fail-closed ; filet DFU + backup.**

1. (acquis) `open 0x12` + `get_capabilities` 0x4d + `set_env` 0x2a.
2. **`create_keybag` 0x01** (v1, état=1) : `+0x58`=handle session, `+0x60` **type=0**, `+0x64`=**-1** (alloue),
   `+0x68/+0x70`=blob#1 = **un short name choisi** (ASCII, non secret), `+0x78/+0x80`=**vide**. Lire le handle rendu (`+0x84`).
   → attendu : PARAM 0 + handle (ex. négatif).
3. **`change_secret` 0x07** sur ce handle : poser **nos octets de secret CLAIR choisis** en blob (grille §7 : handle `+0x78`,
   secret courant vide/len0, **nouveau secret** dans le couple blob approprié). → **test décisif n°1** : PARAM 0 (posé) vs
   **-13** (refus de classe) comme sur le keybag SYSTEM.
4. **`verify_secret` 0x21** sur ce handle : blob#1 = **le même secret clair**, blob#2 = **16 o choisis** (ou vides si on
   teste d'abord sans credential). → **test décisif n°2** : PARAM 0 (reconnu, credential enregistrée) vs **-5**.
5. Si 3 et 4 rendent PARAM 0 → le keybag porte un secret clair à nous ⇒ enchaîner `0x03 commandStartEnroll` (EP 0x08)
   et observer si l'enroll-gate cède (J26 rendait TAG 0xff code=1 **sans** contexte credential).

**Variante à tenter en parallèle** si 0x07 refuse (-13) : tester `create_keybag` avec un **`type` ≠ 0** (balayage de petites
valeurs ± ; valeurs INCONNU, le kext ne borne pas) pour voir si une autre classe de keybag accepte `change_secret`.
C'est de la **sonde de politique SEP**, à faire une valeur à la fois, fail-closed.

### §13.8 Points ouverts (honnêtes)
- Correspondance `type`↔classe de keybag (user/device/backup…) : **INCONNU** (aucun énum nommé dans le binaire ;
  seule valeur VU = `type=0` du keybag de session).
- `change_secret` 0x07 accepté sur un keybag `type=0` frais (sans FileVault) : **INCONNU** (jamais testé ; -13 sur SYSTEM).
- `verify_secret` 0x21 PARAM 0 avec secret clair + credential 16 o choisis, hors ACM/FileVault : **INCONNU** (gate
  « passcode must be set » + UUID-match = politique SEP/ACM).
- La credential 16 o est enregistrée verbatim **à condition** que le secret valide (DÉDUIT) — l'acceptation finale reste SEP.

*Reverseur, 2026-12-08. Protocole/forme uniquement ; aucun octet de secret/credential/clé/uuid extrait ; rien `vérifié`
(seul le matériel tranche) ; aucun code Apple copié. Liens : §6 (séquences captées), §7 (grille 0x07), §11/§12 (J24/J25),
`native_credential_blob.md`, `native_credentialset.md`, `native_passcode_fv.md`, `acm_token.md`.*

---

## §14 (2026-12-08) — change_secret 0x07 : init-vs-change tranché au désassemblage + verdict après J27

Agent reverseur (ALARM, Opus 4.8, capstone, **hors-ligne, lecture seule**). **Déclencheur** : J27
(`logs/20261208-025135_j27-native-setpass`) a rendu **-13** (reply `0x00000000f3048712`, TAG 0x87, PARAM octet[3]=0xf3)
sur un keybag **FRAIS `type=0`** (create_keybag seul, **non** marqué system, handle=1), exactement comme J21 sur un keybag
**SYSTEM**. → **frais-vs-system n'était PAS la cause.** `source: kext` = `macos/kernel.macho` (fileset 13.7.8 / kexts
27.2.1). Convention **VU** (lu désassemblage/octet de trace) / **DÉDUIT** / **INCONNU**. Rien `vérifié`, aucun octet de
secret extrait.

### §14.1 (a) Sémantique EXACTE des blobs #1..#4 + generation_option — VU (désassemblage complet)
Désassemblés À FOND : `change_password` @0xfffffe0009958ee4, `__ipc_change_secret_v1` @0xfffffe000996e098,
`generation` @0xfffffe0009959050, le site d'appel unique (dispatch userclient @0xfffffe000996a958).

**Grille struct confirmée octet-près** (re-tracé registre→struct dans `__ipc_change_secret_v1`, corrige l'ordre u8/gen_opt de §7.2) :

| off. struct | champ | provenance (arg `change_password`) | rôle | statut |
|---|---|---|---|---|
| +0x50 | word disc = **1** | constante builder | discriminant (fixe) | VU |
| +0x58 | lword | `handle` (x1) | **handle keybag** | VU |
| +0x60 | word | `arg1` (int, x2) | **flag/sous-sélecteur** (= `w2` du pré-test) | VU type ; rôle INCONNU |
| +0x68/+0x70 | blob | p1/l1 | **blob#1 = ancien/actuel secret** | VU emplacement ; rôle « old » INTERPRÉTÉ par le nom `change_password` |
| +0x78/+0x80 | blob | p2/l2 | **blob#2 = nouveau secret S** | VU |
| +0x88/+0x90 | blob | p3/l3 | **blob#3 = auxiliaire** | VU emplacement ; rôle INCONNU |
| +0x98/+0xa0 | blob | p4/l4 | **blob#4 = auxiliaire** | VU emplacement ; rôle INCONNU |
| +0xa4 | word | `u8` (arg) | flag | VU |
| +0xa8 | word | `generation_option` | option de génération | VU |
| +0xac | word | `*out` (in/out) | mot d'état | VU |

- **Pas de strings "old"/"new"/"aux"/"recovery"/"escrow" côté blobs** : aucun nom symbolique n'attache un rôle aux
  blobs #1..#4 dans `kernel.macho` (grep strrefs du bundle = rien). Le **seul** indice de rôle est le **nom démanglé
  `change_password`** et l'ordre `{old, new}` classique → **blob#1 = ancien, blob#2 = nouveau : DÉDUIT du nom, pas VU
  d'un commentaire.** blob#3/#4 = **INCONNU** (jamais tracés ; macOS n'émet jamais 0x07, §14.3).
- **`generation_option` — rôle EXACT tranché (VU, logique de branchement de `change_password`)** :
  `w25 = gen_opt & ~4` ; puis **(i)** si `arg1 != 0` **OU** `w25 == 0` (gen_opt ∈ {0,4}) → **chemin DIRECT : le secret
  fourni (blob#2) est soumis tel quel** ; **(ii)** si `gen_opt == 3` → recharge un gen_opt par défaut depuis
  `this+0x81e4` puis chemin direct ; **(iii)** sinon (gen_opt&~4 ≠ 0 et ≠ 3, p.ex. **1, 2, 5, 6…**) → appelle d'abord
  `AppleKeyStore::generation` @0x9959050, **qui GÉNÈRE un secret côté SEP**, puis soumet. **VU.**
- **Donc `generation_option` choisit « secret FOURNI (blob#2) » vs « secret GÉNÉRÉ par le SEP » — PAS « init vs
  change ».** **Aucune valeur de `generation_option` ne signifie "pas d'ancien secret requis".** VU : la distinction
  init/change n'existe **pas** au niveau AP ; blob#1 (ancien) est toujours transporté tel quel, vide ou non.
- **`generation()` (VU)** opère sur `der_key_system_key_generation` / `…_state_generation_state` (compteur de
  génération de la **clé système de l'appareil**) ; ses codes de retour sont **0** ou **0x0e0002d8 / 0x0e007c00a**
  (**jamais -13**). → le chemin « généré » **rotationne la clé d'appareil**, ce n'est pas « poser un passcode utilisateur ».

### §14.2 (b) -13 = SEPOS-opaque, PAS une pré-condition AP évitable — VU (confirmé, renforcé)
- `change_password` et `__ipc_change_secret_v1` sont des **wrappers minces** : ils remplissent la struct (`secretFromInput`
  recopie ptr/len **verbatim**, aucun digest/KDF/wrap), posent l'en-tête (`_gen_ipc_header` @0x9982cb0) et **soumettent au
  SEP** (`blraa`, sélecteur `mov w1,#7` = TAG fil 0x07). **Scan VU : aucun immédiat `#-0xd`, aucune branche AP ne renvoie
  -13.** Les seuls retours locaux sont : le code de `generation()` (jamais -13) ou le `w0` **renvoyé par le SEP**.
- → **-13 vient du firmware SEP (SEPOS), dépend de l'état/classe du keybag.** Ce n'est **PAS** un champ AP qu'on
  « remplirait » pour l'éviter de façon garantie. **VU (l'AP ne produit pas -13) / INCONNU (sens SEPOS exact ; aucun énum
  nommé de valeur 13/0xd en chaîne dans le binaire).**
- **Écarte deux causes** (VU) : (i) le **lock state** — J21 a reçu -13 **après** un unlock RÉUSSI (NOTIF TAG 0x00) ; le
  keybag était déverrouillé → « keybag verrouillé » n'est pas la cause ; (ii) la **grandeur du handle** — le même handle
  a été accepté par `change_lock_state`/kc_wrap. **Reste comme cause DÉDUITE : la POLITIQUE SEPOS sur l'état "secret" du
  keybag** (absence d'un secret/structure préexistant à "changer", ou classe inadéquate).

### §14.3 (c) Capture réelle de change_secret 0x07 ? — VU : **NON, 0 occurrence (re-balayage LARGE)**
Re-grep **précis** (`^<ts> > EP=0x12 TAG=0x07`) sur **TOUS** les `*.log` de `traces/` **et** `logs/` (457 fichiers),
toutes fenêtres (boot, login, création de compte **avec mot de passe**, enrôlement, déverrouillage) : **0 requête
change_secret émise par macOS**, et **0 réponse TAG 0x87** (hors nos propres runs natifs J21/J27). Y compris la capture
`20261206-012002` (création d'un **compte neuf AVEC mot de passe** + enrôlement Touch ID réussi). → **macOS n'utilise
JAMAIS 0x07 pour poser un premier passcode.** Le secret d'un keybag de compte est établi par l'**import d'un blob keybag**
(`create_keybag` avec données keybag) et la cérémonie **FileVault `fv_unwrap_vek` 0x41** (VEK/KEK scellés au volume APFS,
dérivés userland du mot de passe) — **jamais** par `change_secret`. **VU (absence sur tout le fil).** → **aucune "forme
qui marche" n'existe dans nos captures.**

### §14.4 (d) Autre op posant un secret sur un keybag frais ? — VU : NON
- Re-balayage de la table d'ops (§6.1, §13.4) + submits `__ipc_*` : **le seul op qui pose un secret est `change_secret`
  0x07** ; `create_keybag` 0x01 ne pose **jamais** de secret (blobs = short name + vide, tout `type` — §13.2/§13.3) ;
  `verify_secret` 0x21 **vérifie** (ne pose pas) ; `change_lock_state` 0x04 / `device_state_transition` 0x18 ne portent
  qu'un credential de session. **Aucun op "set initial secret" distinct.** VU.
- `fv_unwrap_vek` 0x41 : **non**, son entrée (VEK/KEK, enregistrement de déverrouillage) est **lue du volume APFS par
  APFS/CoreStorage** (callers §2/§4), **pas** AP-fournie arbitrairement ; sous Linux (pas de volume FileVault) elle n'a
  pas d'objet. **VU (callers) — réponse "non" confirmée.**

### §14.5 VERDICT TRANCHANT (question unique du projet)
**Poser un passcode natif via `change_secret` 0x07 : penche fortement vers IMPOSSIBLE sur les keybags fabricables
nativement — l'op est, de fait, "change" (old→new), et l'init sur keybag vide est REFUSÉE (-13).** Arguments VU :
1. Sémantique **`change_password(old, new, …)`** (nom démanglé, 4 blobs dont blob#1 = ancien). **DÉDUIT du nom.**
2. **macOS ne pose JAMAIS un 1er passcode par 0x07** (0 occurrence sur tout le fil, §14.3) — il passe par l'import de
   keybag + FileVault. **VU.**
3. Les **deux** classes de keybag qu'on sait fabriquer nativement (SYSTEM J21, frais `type=0` J27), avec
   **blob#1 vide, gen_opt=0, arg1=0**, sont **refusées (-13)** — et ce **indépendamment** du lock state et de la classe.
   **VU (matériel J21/J27).**

**MAIS c'est (B) une barrière de POLITIQUE SEPOS, pas un mur crypto du kext** (le kext transporte nos octets bruts) : non
tranchable à 100 % hors-ligne. **Trois leviers n'ont JAMAIS été variés** (J21=J27 : `blob#1` vide, `generation_option=0`,
`arg1=0`) — tant qu'ils ne le sont pas, « change-only » reste **DÉDUIT**, pas **prouvé**.

**Reframe décisif (déjà acquis, à ne pas perdre de vue)** : §8 (unlock natif, VÉRIFIÉ) + §11/§12 (kc_wrap/kc_unwrap
keyclass 7 natifs ACCEPTÉS, round-trip octet-près) ont montré que **l'unique écriture de secret keystore de l'enrôlement
(kc_wrap) passe SANS passcode**. → **le passcode natif n'est probablement PAS nécessaire pour Touch ID** ; « Route B »
(enrôler sous macOS) n'est à retenir **que si** un verrou passcode-gated apparaît **en aval**, côté **sbio** (le J26
`commandStartEnroll` 0x03 a rendu TAG 0xff code=1 **sans** contexte credential — c'est LÀ que se joue le vrai gate, pas
sur 0x07).

### §14.6 J28 one-shot décisif — discriminer "change-only" vs "paramètre manquant" (NON codé)
**But** : trancher `IMPOSSIBLE (change-only)` vs `param manquant`. **1er run de classe neuve → go d'Albert ; fail-closed ;
filet DFU + backup.** Sur un keybag natif (chaîne identité acquise §8/§11), même handle, en **sondes séparées, une
variable à la fois** :

- **Sonde P1 — blob#1 NON vide (le discriminant le plus propre)** : `change_secret` avec **blob#1 = octets arbitraires
  non vides** (6 o), blob#2 = S, gen_opt=0, arg1=0.
  - Si la réponse **change** (p.ex. -5 « mauvais ancien secret » ≠ -13) → **le SEP CHERCHE un ancien secret → l'op est
    change-only → init IMPOSSIBLE** → Route B (ou passcode inutile, §14.5).
  - Si **toujours -13** → -13 **n'est pas** « old-secret manquant » mais **classe/politique** → P2/P3 ont un sens.
- **Sonde P2 — chemin "généré"** : `change_secret` avec **generation_option = 1** (puis 2) → `change_password` prend le
  chemin `generation()` (secret généré par le SEP, **sans** ancien fourni). PARAM 0 ⇒ **init possible via génération**
  (mais secret = device-généré, pas un passcode AP-choisi).
- **Sonde P3 — flag `arg1 = 1`** : force le chemin direct avec un sous-sélecteur non nul (sens SEPOS INCONNU) ; PARAM 0 ⇒
  le flag était la clé.
- **(Optionnel P4)** blob#3/#4 = short name / credential 16 o (rôle INCONNU) au cas où le SEP exige un auxiliaire.

**Lecture** : P1 **seule** tranche la question du projet (change-only vs non). Si P1 garde -13 et P2/P3 passent → init
possible par un autre levier (à documenter). Si **tout** reste -13 → `change_secret` est inutilisable pour poser un
passcode natif **sur les classes fabricables** → la voie « passcode natif » est fermée, et l'effort retourne vers
**(a)** confirmer que Touch ID n'a pas besoin de passcode (poursuivre kc_wrap→sbio enroll, le gate J26) ou **(b)** Route B.

*Reverseur, 2026-12-08. Flux/forme uniquement ; aucun octet de secret/clé/credential extrait ; aucun code Apple copié ;
rien `vérifié` (seul le matériel tranche). Faits VU : `change_password` @0x9958ee4 + `__ipc_change_secret_v1` @0x996e098 =
wrappers minces (sél. 0x07), **aucun -13 local** ; `generation_option` = fourni(0/4)/défaut(3)/généré(autre), PAS init/change ;
`generation` @0x9959050 = rotation clé système (retours ≠ -13) ; **0 occurrence de 0x07 émis par macOS** sur 457 logs ;
J21 (SYSTEM) et J27 (frais type=0) = -13 avec blob#1 vide / gen_opt=0 / arg1=0 (jamais variés). Liens : §7, §9, §13, §8/§11/§12.*

---

## §15 (2026-12-08) — ★ STABILITÉ CROSS-BOOT des blobs d'import keybag / FileVault : VU byte-exact sur 3 boots

Agent reverseur (ALARM, Opus 4.8, **hors-ligne, lecture seule**). **Question décisive** (piste « rejouer depuis Linux
l'import du VRAI keybag macOS + le vrai mot de passe ») : le blob d'entrée de `load_keybag` (0x03) et les enregistrements
de clé de `fv_unwrap_vek` (0x41) sont-ils **constants d'un boot à l'autre** (escrow disque → rejouable) ou **liés à une
session/nonce** (→ piste morte) ? **TRANCHÉ VU** grâce à **trois captures d'un boot distinct chacune** qui dumpent
enfin l'OOL de l'EP 0x12 : `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll`,
`traces/20261206-015145_hv-13_7_8-2nd-finger`, `traces/20261206-021229_hv-13_7_8-delete-pwd` (3528 / 1589 / 1047
fichiers `_12_`). **`source: trace`** (octets lus) **+ `source: kext`** (recoupe le reverse §4/§6). Convention VU /
DÉDUIT / INCONNU. **Aucun octet de clé/wrapped/secret recopié ici** : seuls offsets, longueurs, structure DER et
cartes de diff sont cités ; les enregistrements de clé enveloppés sont **rédigés**. Rien `vérifié`.

### §15.1 Correction de prémisse — l'« import keybag » = `load_keybag` (0x03), PAS `create_keybag` (0x01) — VU
La mission parlait d'un `create_keybag` en mode IMPORT. **FAUX sur ce matériel** (VU trace, recoupe `keybag_replay_analysis.md` §2) :
- `create_keybag` (0x01) **n'importe JAMAIS de blob** : pour le compte neuf (−502, seq 1759) il porte disc=1 + `type=0`
  + `last=-1` + **short name** + **blob#2 vide** (§13.2). **AUCUN secret, aucun keybag sérialisé.** C'est **exactement**
  notre `create_keybag` natif `type=0` (§11/§12) → rien à importer là.
- **Le VRAI import d'un keybag sérialisé = `load_keybag` (0x03)** : au login admin (keybag existant −501) chaque boot
  émet **un** `load_keybag` de **0x678 o** (seq 592 boot1, 665 boot2, 670 boot3). Son corps est une **structure taguée**
  `DATA/VERS/TYPE/UUID/…` (VU : à wire+0x60 `len=0x614`, puis `"DATA" len 0x5f0`, `"VERS"=5`, `"TYPE"`, `"UUID" 16 o`,
  puis une suite d'entrées de clé enveloppées). → **c'est LUI le « keybag macOS » lu du disque APFS.** **VU.**
- Ce qui porte le lien au passcode n'est donc **ni** dans `create_keybag` **ni** en clair dans `load_keybag`/`fv_unwrap_vek` :
  c'est **fondu** dans les entrées enveloppées (dérivation code→clé faite **userland** par CoreStorage/APFS, hors 0x12,
  déjà établi §6.3). **VU (absence de champ passcode) / DÉDUIT (dérivation userland).**

### §15.2 `fv_unwrap_vek` (0x41) — forme entrée/sortie + où entre le mot de passe — VU
Corps (variante 448 o = `DATA=0x01c00000`, la plus fréquente ; offsets **wire**, en-tête IPC 0x50 o) :

| off. wire | contenu | statut |
|---|---|---|
| +0x00 | `50 00 00 00` = longueur en-tête 0x50 | VU |
| +0x04 (16 o) | **cdhash/condensé du process appelant** (change à CHAQUE message) | VU (per-message) |
| +0x14 | `02 00 00 00` = **version d'en-tête 2** | VU |
| +0x18 (4 o) | **compteur/horodatage** (change à chaque message) | VU (per-message) |
| +0x54 | `00 00 00 00` = état | VU |
| +0x58 (8 o) | **handle u64 de session** (constant DANS un boot, change ENTRE boots) | VU |
| +0x60 | DER `31 15 30 13 0c 07 "options" 04 08 <u64>` = param `{options: u64}` (ici 0) | VU |
| +0x8d… | **enreg. clé enveloppé #1** `30 81 9e 80 01 00 81 20 <32 o rédigés> … 81 10 <16 o>` (VEK) | VU (structure) |
| +0x130… | **enreg. clé enveloppé #2** `30 81 88 80 01 00 81 20 <32 o> … 81 10 <16 o>` (KEK) | VU (structure) |

- **Sortie** : `aks_fv_key_s` (VEK déchiffré, **rédigé**) rendu en OOL B + **notif `< TAG 0x00`** (déverrouillage volume). **VU.**
- **Le mot de passe n'apparaît PAS comme champ vivant dans le corps 0x41.** Sa contribution est **déjà figée** dans les
  deux enregistrements enveloppés (sortie de l'étape userland CoreStorage/APFS qui a déchiffré l'enregistrement de
  déverrouillage du keybag disque **avec** la clé dérivée du passcode). → 0x41 **reçoit l'escrow déjà déverrouillé**, pas
  le passcode. **VU (absence) / DÉDUIT (rôle, recoupe §6.3).**

### §15.3 LE résultat décisif — diff byte-exact CROSS-BOOT (VU)
Diff des corps (zone utile, après troncature du padding `len=0x2000`), **3 boots séparés** :

**(a) `fv_unwrap_vek` 0x41 (enregistrements de clé = escrow VEK/KEK du volume) :**
pour un **même volume** (même jeu d'enreg. enveloppés), entre boots la **seule** différence de CORPS est **+0x58 (8 o
= le handle de session)**. Tout le reste du corps — **DER param + les deux enreg. de clé enveloppés (0x90/0xc1/0xeb/0x119…)**
— est **BYTE-IDENTIQUE sur les 3 boots** (ex. boot1 `000282` ≡ boot2 `000274` ≡ boot3 `000326`, diff corps = `{0x58}`
seul ; un 2e volume boot2 `000286` ≡ boot3 `000299`). Diff HORS corps = en-tête IPC (`0x4` cdhash 16 o, `0x18` compteur
4 o). **VU.** → **AUCUN nonce de session/boot dans les enreg. enveloppés.** L'escrow VEK/KEK est **STABLE entre boots**.

**(b) `load_keybag` 0x03 (keybag sérialisé 0x678 o) :**
boot2 `000665` ≡ boot3 `000670` **byte-identiques** sauf **+0x58 (handle)** → **0x678 o de keybag strictement stables
entre 2 boots.** boot1 `000592` **diffère** (788 o de corps, entrées de clé réécrites) **uniquement parce que boot1 EST
le boot d'enrôlement** (compte neuf + Touch ID enrôlé → la cérémonie modifie le keybag disque) ; une fois l'enrôlement
figé, boot2 et boot3 rechargent **le même keybag octet-près**. **VU.** → le blob keybag est **stable tant que son contenu
sur disque ne change pas** ; il **n'embarque aucun nonce par boot**.

**Conclusion §15.3 (VU, byte-exact) :** les deux blobs d'import (keybag `load_keybag` et escrow VEK/KEK `fv_unwrap_vek`)
sont **CONSTANTS d'un boot à l'autre**. Les **seuls** champs variables sont : (i) **le handle de session @+0x58**
(valeur vivante assignée par le SEP dans la session, **non secret**) et (ii) **l'en-tête IPC** (cdhash @+0x4 + compteur
@+0x18, **reconstructibles, non secrets**, §2/§6). → **Les blobs sont, au niveau transport, REJOUABLES entre boots.**
Ceci **lève** l'`INCONNU « nonce/session-bound ? »` de `keybag_replay_analysis.md` §3-4 et des points ouverts §4/§5 :
**VU = PAS liés à une session.**

### §15.4 Est-ce déjà dans nos captures ? — VU : OUI (requête ET réponse, 3 boots)
On possède **physiquement** les OOL A (requête AP→SEP) **et** B (réponse SEP) complets :
- `load_keybag` 0x03 : `…/000592_12_A.bin`+`000593_12_B.bin` (boot1), `000665_12_A`/`_B` (boot2), `000670_12_A`/`_B` (boot3).
- `fv_unwrap_vek` 0x41 : des dizaines par boot (ex. boot1 `000547/001704/003291/004253…_12_A.bin` + B appariés ;
  boot2 `000274/000286…` ; boot3 `000299/000326…`).
→ **On a le matériel d'import SANS toucher au disque APFS.** Un rejeu « captures seules » est **matériellement possible**
pour le transport. (La lecture APFS resterait utile seulement pour un keybag/volume **non capturé**.) **VU.**

### §15.5 Où entre vraiment le mot de passe — et ce que ça implique
Puisque le passcode **n'est pas un champ vivant** de 0x41/0x03 (§15.2) mais **figé dans l'escrow stable** (§15.3), rejouer
les **corps capturés** revient à rejouer **l'escrow DÉJÀ déverrouillé par le passcode** : la preuve-de-passcode a eu lieu
**userland, avant** la capture, et son résultat est dans les octets qu'on détient. → **DÉDUIT** : rejouer ces corps
pourrait faire déverrouiller le volume/charger le keybag **sans re-présenter le mot de passe** (si le SEP n'exige que sa
clé d'appareil pour désenvelopper, ce que l'invariance cross-boot suggère). **Le mot de passe de session d'Albert n'est
donc PAS nécessaire au niveau 0x12 si on rejoue l'escrow capturé** ; il ne le serait que pour **régénérer** l'escrow à
partir du disque (lecture APFS + dérivation userland). **DÉDUIT (fort) / INCONNU (le SEP peut exiger un contexte de
session en amont).**

### §15.6 Risque xART / anti-rejeu — DÉDUIT
- Les blobs 0x41/0x03 sont de l'**escrow DISQUE APFS** (callers `AppleAPFSContainer`/`CoreStorage`, §2/§4), **pas** le
  store xART du SEP. L'anti-rejeu xART protège l'**état propre du SEP** (master 0x01 / lockers 0x06, `xart_native_policy.md`).
- **Preuve VU contre un rejet par génération xART** : boot3 (boot **postérieur**) a rechargé le **même** keybag 0x678
  octet-près que boot2 et **réussi** (PARAM 0). Si le SEP invalidait un blob disque « rejoué » dès que son xART a avancé,
  boot3 aurait échoué. Il n'a pas échoué. → **DÉDUIT : le rejeu d'un blob disque inchangé entre boots n'est PAS xART-gaté**
  (macOS fait exactement ça à chaque boot).
- **MAIS couplage réel** (VU `handler_0x13.md` §145) : la **création de keybag / l'enrôlement produisent un SAVE 0x01
  (master xART)**. Donc si, en **natif**, on présente un **vieux** keybag macOS alors que notre store xART natif
  (`LINUX_OS_UUID`, master distinct) est **désynchronisé** de celui qui a scellé ce keybag, le SEP **peut** refuser.
  **INCONNU (SEPOS)** — non tranchable hors-ligne ; c'est le vrai risque de la piste.

### §15.7 VERDICT (mission)
- **(a) forme 0x41** : en-tête IPC (per-message) + handle session + DER `{options}` + **2 enreg. de clé enveloppés** (VEK/KEK) ;
  sortie = VEK déchiffré + notif unlock. **Le mot de passe n'y est PAS vivant** — il est figé userland dans l'escrow. **VU.**
- **(b) import** : c'est **`load_keybag` 0x03** (0x678 o, structure `DATA/VERS/TYPE/UUID/entrées`), **pas** `create_keybag`.
  Notre `create_keybag` natif `type=0` est **identique** au `create_keybag` macOS (tous deux sans secret) ; le secret vient
  de l'import keybag + FileVault, jamais de `create_keybag`. **VU.**
- **(c) STABILITÉ cross-boot = OUI, byte-exact (VU, 3 boots).** Keybag et escrow VEK/KEK **constants entre boots** ; seuls
  varient le **handle de session** (vivant, non secret) et l'**en-tête IPC** (reconstructible). **Rejouable au transport.**
- **(d) déjà dans nos captures = OUI** : A+B de `load_keybag` et `fv_unwrap_vek`, sur 3 boots (§15.4). Rejeu possible
  **sans lire l'APFS**.
- **(e) risque xART** : le rejeu d'un blob disque inchangé **n'est pas** auto-invalidé par l'avancée xART (VU boot2≡boot3
  acceptés). **Mais** le keybag est couplé à un SAVE master xART (VU) → un rejeu **natif** avec un master xART désynchronisé
  = **INCONNU**, c'est le vrai verrou.

**→ Piste import-natif = JOUABLE au niveau TRANSPORT (avec les CAPTURES SEULES — on a A+B sur 3 boots, blobs stables
byte-exact ; ni passcode ni lecture APFS requis pour le transport), SOUS DEUX RÉSERVES SEPOS non trancheables
hors-ligne : (1) le SEP accepte-t-il ces blobs disque macOS dans une session NATIVE (hors cérémonie userland macOS) ?
(2) couplage xART master (notre store natif ≠ celui qui a scellé le keybag). ** Et **surtout — reframe honnête** : la
piste est **probablement REDONDANTE** : §8 (unlock natif, VÉRIFIÉ) + §11/§12 (kc_wrap keyclass 7 natif ACCEPTÉ sans
passcode, round-trip octet-près) montrent que **l'unique écriture de secret keystore de l'enrôlement passe DÉJÀ sans
passcode ni keybag importé**. Le vrai verrou restant est **sbio 0x03** (J26 = TAG 0xff code=1, §14.5), pas le keybag.
L'import-natif est un **repli lourd**, pas le chemin court.

### §15.8 Séquence d'un éventuel J29 (NON codée — 1er run de classe neuve → go d'Albert ; fail-closed ; filet DFU+backup)
But : tester si le SEP, en session **native**, accepte le rejeu de l'escrow macOS capturé.
1. (acquis) `open 0x12` → `get_capabilities` 0x4d → `set_env` 0x2a.
2. **`load_keybag` 0x03** : rejouer le corps capturé `000665_12_A.bin` (keybag 0x678 macOS), avec **en-tête IPC reconstruit**
   (version 2 ; cdhash+compteur frais) et **handle @+0x58 = le handle de session natif** (pas celui capturé). Attendu si
   vivant : `< TAG 0x83 PARAM 0` + handle rendu en OOL B.
3. **`fv_unwrap_vek` 0x41** : rejouer un corps capturé (ex. `000274_12_A.bin`), en-tête reconstruit, handle @+0x58 natif.
   Attendu si vivant : `< TAG 0x00` (notif unlock) + VEK en OOL B, **sans** re-présenter de passcode.
4. Sonder l'enroll-gate sbio **0x03** (EP 0x08) et voir s'il cède. Comparer à J26 (TAG 0xff code=1 sans contexte).
**Points de mort de la piste** : si (2) ou (3) rend un code négatif → soit le SEP exige un contexte de session macOS
(ACM/userland) absent en natif, soit le couplage xART master refuse → piste **morte** et retour au chemin court (§8/§11/§12
+ sbio 0x03). **INCONNU → matériel.**

### §15.9 Points ouverts (honnêtes)
- Le SEP accepte-t-il les blobs disque macOS dans une session **native** (hors userland macOS/ACM) ? **INCONNU (SEPOS)**.
- Couplage keybag ↔ master xART : un rejeu natif avec master désynchronisé est-il refusé ? **INCONNU (SEPOS)**.
- Le handle @+0x58 : la grandeur/valeur attendue par `load_keybag`/`fv_unwrap_vek` en natif (session vs keybag) — à relever
  au 1er run. **INCONNU**.
- Rejouer l'escrow = déverrouiller **sans** passcode (§15.5) : **DÉDUIT**, jamais testé natif.
- Rien `vérifié` : tout est **`source: trace`** (diff byte-exact 3 boots) + **`source: kext`** (recoupe §4/§6) ; aucun octet
  de clé/wrapped/secret recopié. La piste import reste un **repli** derrière le chemin court déjà VÉRIFIÉ (§8/§11/§12).

*Reverseur, 2026-12-08. Stabilité cross-boot des blobs d'import keybag/FileVault. Protocole/forme uniquement ; aucun octet
de secret/clé extrait. Faits VU : `load_keybag` 0x03 = import keybag 0x678 (structure DATA/VERS/TYPE/UUID), byte-identique
boot2≡boot3 (hors handle@0x58) ; `fv_unwrap_vek` 0x41 enreg. VEK/KEK byte-identiques sur 3 boots (hors handle@0x58 + en-tête
IPC) ; A+B capturés 3 boots ; `create_keybag` 0x01 ≠ import (sans secret). Liens : §4, §6, §8, §11/§12, §14,
`keybag_replay_analysis.md`, `native_passcode_fv.md`, `xart_native_policy.md`, `handler_0x13.md`.*

---

## §16 (2026-12-08) — ★ load_keybag 0x03 (import) = -11 : handler reversé + verdict ordre-natif vs mur xART/master

Agent reverseur (ALARM, Opus 4.8, capstone, **hors-ligne, lecture seule**). **Déclencheur** : J29
(`logs/20261208-040749_j29-native-import-keybag`) a rejoué VERBATIM le corps capturé de `load_keybag` (import,
keystore TAG 0x03, 0x678 o, keybag disque macOS byte-stable 3 boots) en session native minimale (open 0x12 →
getcap 0x4d → set_env 0x2a), handle d'import = 0, en-tête IPC v2 reconstruit (condensé accepté). Réponse :
**reply TAG 0x83 TYPE 0x03 PARAM 0xf5 = -11** (mot `0x00000000f5038312`). SEP a apparié la réponse (forme OK) mais
**refuse l'import avec -11**. `source: kext` = `macos/kernel.macho` (fileset 13.7.8 / kexts 27.2.1) + `source: trace`
(octets des OOL 0x12). Convention **VU** / **DÉDUIT** / **INCONNU**. Rien `vérifié`, aucun octet de clé/secret extrait.

### §16.0 VERDICT (en tête)
- **-11 est renvoyé par SEPOS, PAS par l'AP** — exactement comme change_secret -13 et verify_secret -5. Le handler AP
  de `load_keybag` (`AppleKeyStore::load_keybag` → `__ipc_load_keybag` → `_code_ipc_load_keybag`) est un **wrapper mince
  sans AUCUNE pré-condition** : il remplit la struct, soumet le sélecteur 0x03 au SEP et **renvoie `w0` verbatim**
  (aucun immédiat -0xb nulle part sur le chemin). **VU.**
- **J29 a sauté/inversé DEUX prérequis natifs-réparables** : (1) l'**ORDRE** — macOS émet **`fv_unwrap_vek` (0x41)
  AVANT** `load_keybag` (notif unlock volume d'abord) ; J29 a envoyé load_keybag **en premier** (fv_unwrap_vek était
  mis en file APRÈS, jamais émis). (2) le **handle @+0x58** — macOS porte un **handle de session NON nul** ; J29 a mis
  **0**. **VU trace.**
- **MAIS le keybag importé est une structure SIGNÉE dont l'intégrité (HMCK/SIGN) est scellée sous la clé d'appareil/état
  du SEP** (VU : le blob se termine par un bloc **`SIGN`** 20 o, et contient **`HMCK`** = clé HMAC **enveloppée**). Si
  cette clé est liée au **master xART macOS** (différent de notre master natif `LINUX_OS_UUID`, cf. §15.6 + SAVE 0x01 à
  la création de keybag, `handler_0x13.md`), la vérification d'intégrité **échoue en session native** → **-11**.
  **DÉDUIT (fort).**
- **→ -11 est PROBABLEMENT un mur (classe de binding qu'on ne reproduit pas nativement), pas un simple ordre manquant** —
  mais l'ordre/handle inversés de J29 empêchent de l'affirmer proprement. **Un seul run J29b (ordre macOS correct +
  handle de session) tranche.** Pronostic honnête : **penche Route B** pour CETTE piste. **Et surtout : la piste import
  est REDONDANTE** (le chemin court natif — §8 unlock VÉRIFIÉ, §11/§12 kc_wrap keyclass 7 natif accepté — pose déjà le
  secret keystore sans keybag macOS ; le vrai verrou est **sbio 0x03**, pas le keybag). L'import est un **repli lourd**.

### §16.1 (a) Handler AP de load_keybag — thin wrapper, aucune pré-condition — VU
Symboles (27.2.1, présents) :
| rôle | symbole | adresse |
|---|---|---|
| métier | `AppleKeyStore::load_keybag(u64 handle, const void* data, uint len, int* out)` | 0xfffffe000995984c |
| builder | `__ipc_load_keybag` | 0xfffffe000996dbbc |
| codec | `_code_ipc_load_keybag` | 0xfffffe0009976030 |

- **Métier** (VU) : décale les args (`x2..x5 ← handle,data,len,out`), charge l'objet-submit global `[[0xb8b5000+0x4d0]+0x148]`,
  met le contexte IPC `x1=0`, et **saute direct** dans `__ipc_load_keybag`. **Zéro test d'état, de device_state, de VEK,
  de keybag courant.** **VU.**
- **Builder** (VU) : canari + un `__assert` de build (objet-submit non nul), zéroie la struct 0x70, remplit l'en-tête IPC
  (`_gen_ipc_header` @0x9982cb0), puis **struct : +0x50 = 0 (état/disc), +0x58 = handle (u64), +0x60 = data ptr,
  +0x68 = len, +0x6c = *out**, puis **submit sélecteur `w1=#3`** (= TAG fil 0x03) via `blraa`. **Au retour : `cbnz w0` —
  si le statut SEP `w0 != 0`, saute l'écriture de *out et REND `w0` tel quel.** → **-11 = `w0` du SEP, verbatim.** **VU.**
- **Scan immédiat** : aucun `#-0xb` / `0xfffffff5` sur le chemin load_keybag (métier/builder/codec) ni dans le dispatch
  userclient autour du site d'appel. **VU : l'AP ne fabrique pas -11.**
- **Dispatch userclient** (`0xfffffe000996544c`, site d'appel `0xfffffe0009965c10`) : passe le **handle (x21) DIRECTEMENT**
  à load_keybag (x1), **sans** passer par le résolveur d'« effective handle » `0x9964288` (celui qui log `invalid handle`,
  `Handle 0 used by pid`, `unexpected session`). → le handle de load_keybag **part brut au SEP** ; le cas « handle 0 »
  n'est **pas** rattrapé côté AP (c'est le SEP qui décide). **VU.**

### §16.2 (b) ORDRE macOS réel autour du 0x03 import — VU trace (recoupe §6.4)
Login admin (keybag EXISTANT -501), même session, séquence EP 0x12 **VU** :
`fv_unwrap_vek`(**0x41**, seq 547/274 selon boot) → **notif `< TAG 0x00`** (unlock volume) → **`load_keybag`(0x03, 0x678)**
→ `make_system_keybag`(0x0d) → `unload_keybag`(0x05) → `change_lock_state`(0x04) → `device_state_transition`(0x18) →
notif unlock utilisateur.
→ **Le 0x03 est TOUJOURS précédé, dans la même session, de `fv_unwrap_vek`(0x41)** (qui déballe le VEK du volume et
émet la notif unlock). **Aucun `change_lock_state`/`device_state_transition` AVANT le 0x03** (ils viennent après).
**Prérequis que J29 a sautés/inversés** : (1) `fv_unwrap_vek`(0x41) **n'a PAS été émis avant** (J29 l'avait mis APRÈS
load_keybag, puis a abandonné) ; (2) **handle @+0x58 = 0** chez nous vs **non nul** chez macOS. **VU.**

### §16.3 (c) Handle @+0x58 — session, non nul chez macOS — VU trace
Octets @wire +0x58 (en-tête IPC 0x50) du même boot2 (`20261206-015145_2nd-finger`) :
- `fv_unwrap_vek` 000274 : `4a af ab 98 5f 06 88 dc` (u64 LE 0xdc88065f98abaf4a)
- `fv_unwrap_vek` 000286 : idem `…af4a`
- `load_keybag`  000665 : `65 b0 ab 98 5f 06 88 dc` (u64 LE 0xdc88065f98abb065)
→ tous partagent la **base de session** `..98 5f 06 88 dc` (haut 48 bits), bas 16 bits variant par transaction. **Le
handle n'est JAMAIS 0 chez macOS.** J29 a mis 0. **VU.** DÉDUIT : handle = identifiant de session/requête vivant assigné
par le SEP ; 0 peut être refusé ou traité « sans session » par le SEP → candidat secondaire à -11 (le principal = §16.4).

### §16.4 (d) Structure du keybag importé — bloc SIGN + HMCK enveloppé = intégrité liée à la clé d'appareil — VU
Tags 4-car **VU** dans le corps 0x678 (format keybag Apple, **public**, aucun secret recopié — seuls offsets/tags) :
`DATA`(+0x64) `VERS`(+0x6c) `TYPE`(+0x78) `UUID`(+0x84) **`HMCK`**(+0x9c) `WRAP` `SALT`(+0xd8) `ITER`(+0xf4) `GRCE` `CFGF`
`TKMT` `GSWO/GSWR/GSWT` `USID` `GRID` puis **≈12 entrées de classe** `UUID/CLAS/WRAP/KTYP/WPKY` (clé de classe enveloppée)
dont un `PBKY`, et **terminaison `SIGN`(+0x65c) = MAC 20 o**.
- **`HMCK`** = clé HMAC du keybag, **enveloppée** (par la clé d'appareil du SEP). **`SIGN`** = MAC du keybag calculé avec
  HMCK. → à l'import, le SEP **déballe HMCK avec sa clé d'appareil** puis **vérifie SIGN**. **VU (structure).**
- **DÉDUIT (fort)** : si la clé qui a enveloppé HMCK / signé ce keybag est **liée à l'état d'appareil scellé xART**
  (master macOS), notre session native (**master distinct `LINUX_OS_UUID`**, §15.6 ; création de keybag = SAVE 0x01 master,
  `handler_0x13.md`) **ne peut pas déballer HMCK / valider SIGN** → **-11 = « keybag non vérifiable / mauvaise intégrité /
  mauvais master »**. Le **nom exact** de -11 n'est **pas** un littéral de `kernel.macho` (code SEPOS) → **INCONNU**.
- **Recoupe §8** : notre unlock natif a marché sur un keybag **créé par nous** (signé sous NOTRE master) ; le keybag
  **macOS** est signé sous le master macOS → -11. Histoire **cohérente** : le SEP n'accepte en natif que les keybags que
  **lui** a scellés dans l'état courant, pas ceux d'un autre OS. **DÉDUIT.**

### §16.5 (e) Comparaison aux autres codes + y a-t-il un -11 réel dans les captures ?
- macOS : **tous** les `load_keybag` capturés (3 boots) **RÉUSSISSENT (PARAM 0)**, précédés de `fv_unwrap_vek`(0x41) et
  avec handle de session non nul (§16.2/§16.3). **Aucun -11 macOS** dans les captures (pas de load_keybag en échec à
  comparer). **VU.**
- -11 ≠ -5 (verify_secret, §9.5 « secret absent/incorrect ») ≠ -13 (change_secret, §9/§14 « pré-condition SEPOS »).
  Trois codes distincts = trois refus SEPOS distincts. Le **nom** de chacun = **INCONNU** (SEPOS, non exposé AP).

### §16.6 VERDICT — rattrapable par ordre/prérequis natif OU mur xART/master ?
**(a) Pré-conditions de load_keybag + sens de -11.** Côté AP : **aucune** (wrapper mince, VU). Côté SEP : l'import
**déballe HMCK (clé d'appareil) et vérifie SIGN**. **-11 = refus SEPOS**, le plus plausiblement une **vérification
d'intégrité/binding d'appareil** (HMCK/SIGN liés au master sous lequel le keybag a été scellé). DÉDUIT (fort) ; nom exact
INCONNU.

**(b) Ordre macOS + prérequis sautés.** Ordre réel : **`fv_unwrap_vek`(0x41) → notif unlock → `load_keybag`(0x03)**.
J29 a **inversé** (0x03 d'abord) et mis **handle 0**. Deux prérequis natifs-réparables sautés : l'**ordre** et le
**handle de session non nul**. VU.

**(c) Rattrapable ou mur ?** **Les deux causes coexistent et J29 ne les sépare pas.** Ordre/handle sont réparables
nativement (cheap). Le binding HMCK/SIGN ↔ master xART **ne l'est PAS** (notre master natif ≠ master macOS). **Pronostic
honnête : même avec l'ordre corrigé, -11 a de fortes chances de persister** parce que le keybag macOS est **signé sous un
état d'appareil qu'on ne détient pas en natif** (c'est précisément le risque nommé §15.6). **DÉDUIT.**

**(d) VERDICT.**
- **« J29b jouable » — UNIQUEMENT comme test décisif (1 run), pas comme solution attendue.** Poser les prérequis exacts :
  respecter l'ordre macOS et un handle de session non nul (séquence §16.7). Résultat **tranche** : PARAM 0 → import juste
  ordre-gaté (piste rouverte) ; -11 persistant (ou fv_unwrap_vek lui-même négatif) → **import muré par le binding
  d'appareil/master → Route B pour cette piste.**
- **« Import muré » — PRONOSTIC le plus probable (FRANC).** Le keybag macOS porte `HMCK` enveloppé + `SIGN` : son
  intégrité est **scellée à la clé/état d'appareil macOS**. Notre session native tourne sous un **master xART distinct**
  (§15.6). → l'import d'un keybag **d'un autre OS** est, selon toute vraisemblance, **refusé par conception** → **Route B**
  pour la piste « rejouer le keybag disque macOS ».
- **ET — reframe décisif (honnête) :** cette piste est **redondante**. Le chemin court natif est **déjà VÉRIFIÉ** (§8
  unlock natif sur NOTRE keybag ; §11/§12 kc_wrap keyclass 7 natif accepté + round-trip). On **n'a pas besoin** d'importer
  le keybag macOS : on crée le nôtre, signé sous NOTRE master, que le SEP accepte. **Le vrai verrou restant = sbio 0x03**
  (J26, TAG 0xff code=1), **pas** le keybag. **-11 confirme seulement qu'on ne peut pas réutiliser le keybag d'un autre
  OS ; il ne ferme AUCUNE porte du chemin court.**

### §16.7 Séquence J29b (NON codée ; 1er run de classe neuve → go d'Albert ; fail-closed ; filet DFU+backup)
But : **séparer ordre/handle du binding master**. Un seul run, décisif.
1. (acquis) open 0x12 → `get_capabilities` 0x4d → `set_env` 0x2a.
2. **`fv_unwrap_vek` 0x41 D'ABORD** (ordre macOS) : rejouer un corps capturé (ex. `000274_12_A.bin`), en-tête v2
   reconstruit, **handle @+0x58 = handle de session natif NON nul** (pas 0). **Lire le PARAM** :
   - PARAM négatif → le SEP ne déballe pas le VEK/KEK scellé au volume/appareil macOS en natif → **binding d'appareil
     confirmé → import muré → Route B** (STOP, lecture décisive).
   - PARAM 0 + notif `< TAG 0x00` → le déballage d'escrow disque marche en natif → continuer.
3. **`load_keybag` 0x03** : rejouer `000665_12_A.bin`, **même handle de session non nul @+0x58**, en-tête reconstruit.
   - PARAM 0 → import **juste** ordre/handle-gaté → piste import rouverte (mais toujours redondante).
   - **-11 persistant** → `HMCK`/`SIGN` liés au master macOS → **import muré → Route B** pour cette piste.
4. Quoi qu'il arrive : **ne pas insister** ; le chemin court (§8/§11/§12 + sbio 0x03) reste la route principale.
**Points de mort** : -11/négatif à l'étape 2 **ou** 3 → import-natif **mort** (binding d'appareil/master non reproductible
hors-ligne) → Route B **pour la seule piste import**, sans impact sur le chemin court.

### §16.8 Points ouverts (honnêtes)
- Nom/sémantique exacte de -11 : **INCONNU** (code SEPOS, pas de littéral AP).
- La clé qui enveloppe `HMCK` / signe `SIGN` est-elle le **UID matériel brut** (indépendant de l'OS) ou **scellée au
  master xART** (par-OS) ? **INCONNU (SEPOS)** — c'est LE point qui décide « muré » vs « rejouable ». J29b ne le lit pas
  directement mais son résultat le **déduit**.
- `fv_unwrap_vek`(0x41) est-il un **prérequis dur** de load_keybag (cookie/mapping volume) ou indépendant ? **INCONNU** —
  tranché par l'étape 2 de J29b.
- Rien `vérifié` : tout est **`source: kext`** (wrapper mince, aucun -11 AP) + **`source: trace`** (ordre, handle,
  structure SIGN/HMCK du keybag) + DÉDUIT/INCONNU explicites. Aucun octet de clé/secret extrait.

*Reverseur, 2026-12-08. load_keybag 0x03 import = -11. Faits VU : handler AP = wrapper mince sans pré-condition, rend le
statut SEP verbatim (aucun -11 AP) ; ordre macOS = fv_unwrap_vek(0x41)→load_keybag(0x03), J29 inversé + handle 0 ;
keybag = struct signée (HMCK enveloppé + SIGN 20 o) → intégrité liée à la clé/état d'appareil. DÉDUIT : -11 = refus
d'intégrité/binding master ; pronostic Route B pour la piste import (redondante avec le chemin court §8/§11/§12).
Liens : §4, §6, §8, §11/§12, §14, §15, `handler_0x13.md`, `xart_native_policy.md`.*

---

## §19 (2026-12-13) — Piste « type=0 ≠ system » pour change_secret : REFUTÉE par l'expérience déjà au dossier (J27)

Agent reverseur (Opus 5.5, capstone, **hors-ligne, lecture seule**). **Déclencheur** : mission « 4e piste jamais
essayée — créer un keybag `create_keybag` `type=0` (classe générique, **sans** `make_system_keybag`) puis `change_secret`,
l'hypothèse étant que le −13 serait **spécifique à la classe SYSTEM** ». **Verdict : la piste est MORTE — elle a déjà été
testée sur matériel (J27, 2026-12-08) et a rendu −13, identique au cas SYSTEM.** `source: kext` = `macos/kernel.macho`
(fileset 13.7.8 / kexts 27.2.1). `source: trace` = `logs/20261208-025135_j27-native-setpass/`,
`logs/20261208-050250_j28-native-setpass-p1/`. Convention **VU** / **DÉDUIT** / **INCONNU**. Aucun octet de secret extrait.

### §19.1 La « 4e piste » a DÉJÀ été jouée — J27 = create_keybag(type=0) SANS make_system → change_secret −13 (VU trace)
Le script `pending/j27_native_setpass.sh` (en-tête VU) fait **exactement** la chaîne de la mission : getcap → set_env →
`create_keybag(type=0)` → `change_secret` → `verify_secret`, **AUCUN `make_system_keybag`**, AUCUN `copy_keybag`, le
`change_secret`/`verify_secret` posés **sur le handle que `create_keybag` a rendu** (keybag **FRAIS, non marqué system**).
Verdicts lus (`sks_setpass.out`, VU) :
- `create_keybag` : **handle=0x00000001, PARAM 0** (keybag `type=0` frais alloué — accepté).
- `change_secret` : **REFUS PARAM −13** (mot `0x00000000f3048712`, TAG 0x87).
- `verify_secret` : **NON ENVOYÉ** (le script ne l'émet que si `change_secret` réussit).

→ **Le −13 N'EST PAS spécifique à la classe SYSTEM.** Un keybag `type=0` **non-system** le reçoit **à l'identique** du
keybag SYSTEM de J21. L'hypothèse « ne pas appeler `make_system_keybag` suffit » (point 3 de la mission) est **réfutée par
l'expérience** : le keybag resté « non marqué system » est refusé pareil. **VU trace (n=1 J27).** (La mission croyait
J27/J28 faits « sur keybag SYSTEM » — **inexact** : les deux runs sont sur un keybag `type=0` frais, cf. en-têtes scripts
+ logs.)

### §19.2 J28 (sonde P1, blob#1 NON vide) → toujours −13 (VU trace) : ce n'est pas « ancien secret manquant »
`logs/20261208-050250_j28-native-setpass-p1/sks_setpass_change_secret_request.bin` (hexdump VU) : corps `change_secret`
de **0x88 o**, deux blobs **packés** après le mot de flag @0x60 = 0 :
- **blob#1 (ancien secret) = `a1 a2 a3 a4 a5 a6` (6 o, NON vide)** @len 0x64 / data 0x68 ;
- **blob#2 (nouveau secret) = « j314S! » (6 o)** @len 0x70 / data 0x74.

Réponse SEP : **−13** (mot `0x00000000f3048712`, TAG 0x87 TYPE 0x04, VU `kernel.log`). → Fournir un **ancien secret
non vide** ne change **rien** : le −13 **n'est donc PAS** « old-secret absent » (la sonde P1 de §14.6 est **tranchée :
NÉGATIVE**). Reste la cause DÉDUITE §14.2/§14.5 : **politique/état SEPOS** (classe de keybag inadéquate pour poser un
passcode utilisateur, indépendamment de `type=0` vs system et de blob#1). **VU trace.**

### §19.3 Aucun contrôle de classe EXPLICITE côté AP — confirmé à mes propres yeux (VU kext)
Désassemblé (VU) :
- `AppleKeyStore::change_password` @`0xfffffe0009958ee4` : pré-test `generation_option` (`w25 = gen_opt & ~4` ; `arg1!=0`
  ou `w25==0` → secret fourni ; `gen_opt==3` → défaut `this+0x81e4` ; sinon → `generation` @`0x9959050`), puis
  `__ipc_change_secret_v1` @`0x996e098`, puis renvoie **w0 (statut SEP)**. **Aucun immédiat `#-0xd`/`#0xf3`/`movn w0`**
  (grep VU des deux fonctions = 0 occurrence). → **L'AP ne produit jamais −13 ; il n'y a AUCUN `if (type==SYSTEM) return
  −13` ni aucun test de classe dans le chemin AP.** Le −13 est **renvoyé par le SEP (SEPOS)**, state/classe-dépendant.
  (Confirme §9.0/§14.2 par un ré-examen indépendant.)
- → **Question 1 de la mission tranchée : le refus ne vient PAS d'une vérification explicite de classe côté kext** (il n'y
  en a aucune) ; **il vient du SEP**, pour une raison SEPOS non lisible dans `kernel.macho`. **Question 2 (quelles valeurs
  de `type` acceptées/refusées par change_secret) : NON tranchable côté kext** — le kext ne borne/nomme aucun `type` ; la
  seule valeur essayée nativement (`type=0`, J27) est **refusée**. **INCONNU (SEPOS).**

### §19.4 Pourquoi change_lock_state passe token-less mais pas change_secret (Question 4) — VU
`AppleKeyStore::change_lock_state` @`0xfffffe0009958e70` (VU) est un wrapper **aussi mince** que `change_password` :
il appelle `__ipc_change_lock_state` @`0x996dcec` (submit sélecteur `w1=#4`), puis `0x996d568`, teste `w0` (statut SEP) et,
si 0, appelle `0x9954464` (post-traitement unlock/notif). **Il n'y a, lui non plus, AUCUN test de classe/état côté AP.**
→ La différence « unlock accepté (§8, VÉRIFIÉ n≥8) vs change_secret refusé (−13) **sur le même keybag** » est donc
**100 % une politique interne SEPOS**, PAS une distinction visible dans le code AP (les deux ops remplissent une struct et
soumettent ; seuls diffèrent le sélecteur fil `w1` et la struct). **DÉDUIT (fort, appuyé VU)** : SEPOS autorise de
**déverrouiller** un keybag frais « sans secret » (rien à vérifier → unlock libre), mais **refuse d'y POSER un passcode
utilisateur** (`change_secret` = op « passcode user » du monde session per-uid, §15) sur une classe qui n'est pas prévue
pour ça. **Non tranchable davantage hors-ligne.**

### §19.5 VERDICT mission — piste `type=0` MORTE ; pas de script j33 honnête
- **La piste `type=0`/non-system pour `change_secret` est MORTE** : J27 l'a jouée exactement (create `type=0`, pas de
  `make_system`) → −13 ; J28 a ajouté un ancien secret non vide → −13. Le −13 n'est **ni** « classe system », **ni**
  « ancien secret manquant » : c'est une **politique SEPOS** sur la classe de keybag fabricable nativement. **Je NE rédige
  PAS de `pending/j33_*`** : ce serait reconstruire J27/J28 sur une prémisse déjà réfutée (même erreur que §9.6.1).
- **Leviers VRAIMENT inexplorés, mais sans valeur attendue** (honnête) : (i) **balayage d'autres `type`** sur `create_keybag`
  op 0x01 v1 — valeurs INCONNU, non nommées dans le kext ; le seul `type` « connu » (0x400000) est un **autre op**
  (`identity_create` v2), pas transposable ; (ii) **`generation_option`≠0** — mais le désassemblage (§14.1) montre que ce
  chemin route vers `generation()` qui **rotationne la clé d'appareil** (retours ≠ −13), **pas** « poser un passcode user » ;
  (iii) **blobs auxiliaires #3/#4** — si requis, ils portent vraisemblablement un **contexte ACM/device**, ce qui **converge
  sur le mur ACM** (err 94) déjà au dossier. Aucun de ces leviers n'est une piste « solide ».
- **Reframe décisif (déjà acquis, à ne pas perdre)** : poser un passcode natif via `change_secret` **n'est probablement
  PAS nécessaire** pour Touch ID — `kc_wrap` keyclass 7 (l'unique écriture de secret keystore de l'enrôlement) est
  **ACCEPTÉ sur un keybag natif SANS passcode** (J24/J25, §11/§12), et le vrai mur natif est l'**AUTORISATION du `0x03`
  commandStartEnroll** côté sbio (credential passcode-validé ACM), **hors EP 0x12 et non reverseable** (journal 2026-12-09).

### §19.6 Points ouverts (honnêtes)
- Sens exact de −13 (SEPOS) et liste des classes de keybag acceptant `change_secret` : **INCONNU** (aucun énum nommé dans
  `kernel.macho` ; SEPOS-interne).
- Balayage d'autres `type` sur `create_keybag` 0x01 v1 : **jamais fait** (valeurs INCONNU) — faisable mais **à faible
  rentabilité** (change_secret probablement hors chemin Touch ID). Si un jour tenté : **classe neuve → go d'Albert**.
- Rien ici n'est `vérifié` (statut matériel) : **`source: kext`** (VU désassemblage indépendant) + **`source: trace`**
  (VU octets J27/J28) ; DÉDUIT/INCONNU explicites.

*Reverseur, 2026-12-13. VU kext : `change_password`@0x9958ee4 + `__ipc_change_secret_v1`@0x996e098 = wrappers minces,
0 immédiat −13 (aucun test de classe AP) ; `change_lock_state`@0x9958e70 = wrapper aussi mince (sél. `w1=#4`) → la
différence unlock-OK/change_secret-−13 est 100 % SEPOS. VU trace : J27 create_keybag(type=0, SANS make_system) → −13 ;
J28 (P1, blob#1=a1a2a3a4a5a6 non vide) → −13. Piste `type=0` REFUTÉE. Pas de j33. Liens : §9, §9.6, §9.6.1, §13.7, §14,
§11/§12 ; journal 2026-12-07 (J24), 2026-12-09 (J31 / mur 0x03).*
