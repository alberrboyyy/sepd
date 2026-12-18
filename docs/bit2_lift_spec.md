# bit2_lift_spec.md — lever le gate bio (lockState bit2) nativement : ops EP 0x12 `0x44`/`0x32`, et le code `1` du `0x09`

2026-12-18 — reverseur (Opus 4.8, capstone, **hors-ligne, lecture seule**). But : trancher ce qui fait passer
`lockState` bit2 de 1→0 pour un uid, quels INPUTS portent les ops EP 0x12 vues au boot dans la fenêtre où bit2 tombe,
si elles sont **rejouables** ou **liées-session/install**, et re-caler le sens du code `0x00000001` du `0x09 handleMatch`.
**Protocole / forme / flux UNIQUEMENT. Aucune clé, aucun secret, aucun octet de blob scellé / media-key / VEK extrait.**
Les « blobs scellés » sont décrits comme artefacts de protocole (ptr+len, rôle), jamais recopiés.

## Convention de statut
- **VU** = lu au désassemblage de cette session (adresse/immédiat/offset/registre) ou dans une capture (octets/tailles).
- **DÉDUIT** = interprété par recoupement de noms/flot/corrélation.
- **INCONNU** = non déterminable depuis `macos/kernel.macho` hors-ligne (SEPOS/ACM-interne).

**Sources.** `source: kext` = `macos/kernel.macho` (fileset 13.7.8, bundle `com.apple.driver.AppleSEPKeyStore` ;
Mesa = `com.apple.driver.AppleMesaSEPDriver`). Adresses en forme longue `0xfffffe00…`. `source: trace` = captures HV
L4/L6 (journal 2026-12-16), run natif 2026-12-17 (`logs/20261217-235821_match-probe-L/`). Rien n'est `vérifié`.

---

## VERDICT (en tête)

### Identification des deux TAG de la « fenêtre bit2 » (CORRIGE la nomenclature du plan)
Le mot « unwrap media-key `0x44`+`0x32` » de la consigne/mémoire recouvre en réalité **DEUX ops EP 0x12 distinctes** —
sélecteurs fil relevés sur le `mov w1,#…` juste avant le submit authentifié `blraa x,x17` (`x17=#0x392e`), **VU** :

| TAG fil | op (symbole VU) | builder (VU) | nature | secret ? |
|---|---|---|---|---|
| **0x44** | **`fv_get_size`** | `__ipc_fv_get_size` @`0x9974018` (`w1=#0x44` @`0x99740d4`/`0x9974100`) | **requête de TAILLE** (FileVault), sortie = un `size_t` | **non** (une taille) |
| **0x32** | **`unwrap_media_key`** | `__ipc_unwrap_media_key_v1` @`0x9972838` (`w1=#0x32` @`0x9972950`) | **désenveloppe** une media-key SCELLÉE → clé brute | **oui** (clé brute en sortie — jamais extraite ici) |

Le `0x44` n'est **pas** « unwrap media-key » : c'est `fv_get_size`, une **sonde de taille** émise ×2 (TYPE 0x1c puis
0x1d = compteurs de transaction, §A) pour dimensionner des tampons avant le `0x32`. L'op substantielle = **`0x32`
unwrap_media_key**. **VU.** (`TYPE 0x1c/0x1d` = compteur de transaction global-au-boot mod 256, **volatile**, pas un
sous-sélecteur — `sks_protocol.md` §1.2.)

### (A) Messages EP 0x12 à CAPTURER en HV pour lever bit2 nativement + rejouabilité

1. **`unwrap_media_key` (TAG 0x32)** — **INDISPENSABLE, et non forgeable**. Son corps porte, après l'en-tête IPC v2,
   un **handle** + des **blobs scellés** (la media-key **enveloppée** par les clés du SEP/keybag de CET install) +
   des mots de **classe/options**. **VU** (§B). Ces blobs sont **liés à l'install/époque** : on ne peut ni les choisir
   ni les inventer. Il faut **les octets de CET install** (capture HV, ou extraction des métadonnées APFS du conteneur
   si elles sont lisibles — **INCONNU** qu'elles le soient natif). **Pas de challenge/nonce du SEP dans le message**
   (tous les champs viennent de l'appelant, aucun champ lu d'une réponse SEP antérieure, **VU**) → **rejouable au
   sens octets** : les **mêmes** blobs re-présentés à **chaque boot** du **même install** sous une **époque xART
   cohérente** doivent se désenvelopper (c'est ainsi que le disque reste lisible après reboot). L'anti-rejeu est
   **au niveau époque/xART**, **pas** un nonce par message. **VU (absence de nonce) / DÉDUIT (stabilité inter-boot).**

2. **`fv_get_size` (TAG 0x44)** — **probablement nécessaire mais RECONSTRUCTIBLE** (pas besoin de capture). Entrées =
   `handle` + `aks_fv_param_s` (contexte VOLUME, résolu par `tdm_fillup_callback_context` @`0x995eb20`) + un `uint`
   de classe ; sortie = un **`size_t`** (aucun secret). **VU** (§C). Lié au volume mais **sans matériel scellé** → on
   peut le **construire** si on connaît le `aks_fv_param_s` du volume et la classe (mêmes INCONNU que la grille
   `fv_new_kek`, `native_passcode_fv.md`). Si le SEP l'exige avant `0x32`, le rejouer ou reconstruire ; sinon
   possiblement omissible. **DÉDUIT (nécessité) / VU (forme).**

3. **(optionnel) `fv_unwrap_vek` (TAG 0x41) de boot** — **PAS requis pour bit2**. En L6, bit2 tombe (0x15→0x11) dans
   la fenêtre `0x44`/`0x32` à ts≈914, **AVANT** `load_keybag` (ts≈978) et `fv_unwrap_vek` ; `fv_unwrap`/`load_keybag`
   ne font que faire évoluer la **valeur** de lockState (0x11→0x28) **sans retoucher bit2** (déjà 0). **VU (trace L6,
   journal 2026-12-16).** ⇒ **`load_keybag` n'a PAS à être chargé AVANT pour que bit2 tombe** (réponse Q2-bis).

**Rejouabilité, résumé :** la **structure** des messages est rejouable, mais **`unwrap_media_key` embarque des octets
scellés liés-install/époque** → **le run natif doit (re)fournir CES octets** (capturés/extraits de CET install), re-posés
dans des mots mailbox **frais** (le `TYPE`=compteur de transaction est volatile, resequencé par notre driver). Rien
dans le message n'est un nonce → pas de « défi/réponse » à satisfaire en live ; le verrou est la **cohérence d'époque**.

### (B) Voie 100 % native (sans capture HV) : **EXCLUE pour `unwrap_media_key`**
- `fv_get_size` (0x44) : reconstructible nativement (c'est une requête de taille). **Plausible.**
- `unwrap_media_key` (0x32) : **EXCLUE** d'un chemin « 100 % natif sans jamais obtenir le matériel de CET install ».
  On ne peut **ni choisir ni forger** la media-key enveloppée (elle est scellée par le SEP/keybag de l'install). Il
  faut **obtenir les octets réels** de CET install — par **capture HV** du boot macOS, **ou** (si lisible) par
  **extraction des métadonnées du conteneur APFS**. Une fois ces octets en main, le **rejeu natif** (hors HV) est
  plausible sous époque cohérente — mais l'acquisition initiale **n'est pas** « 100 % native/synthétique ».
- Conséquence : **lever bit2 nativement = rejouer `unwrap_media_key` avec les blobs media-key de CET install**, pas
  une séquence inventée. C'est cohérent avec « bit2 = bio-lockout posé au boot, levé au **premier déverrouillage**
  du device » (ici le déverrouillage media-key automatique, FileVault OFF). **DÉDUIT.**

### (C) Code `0x00000001` du `0x09 handleMatch` — re-confirmé : erreur de transaction SEP, PAS un « no-match »
Déjà tranché octet-près dans `match_code1.md` (VU, bundle Mesa) et **inchangé** : le `0x09` répond `< TAG 0xff`,
le u32 est lu à **OOL+0x10** par `_gt_read_error` → `w22` ; `handleMatch` ne tolère que `0x56` (soft-retry), tout autre
code non nul (dont `1` et `0x191`) → **bail avant de lire le `match_info_t`** (VU `0x97a2c78`-`0x97a2cdc`). Donc `1` **n'est
pas** un `noMatchReason` (ceux-ci n'existent que sur `w22==0` + `match_info_t 0xca2` dont `+0x00=0xffffffff`), **n'est
pas** « template absent » exprimé en verdict, **n'est pas** un compteur — c'est un **refus/échec de verdict rendu par le
SEPOS**. Son texte exact est **INCONNU** (SEPOS non lisible). Cohérent avec « bio bloquée (bit2=1) » observé au même
instant (`lockState 0x15/0x55`). **VU (canal/bail) / DÉDUIT (cause = bit2) / INCONNU (texte).**

---

## A. Pourquoi `0x44` = `fv_get_size` et `0x32` = `unwrap_media_key` (table des sélecteurs fil, VU)

Scan de tous les `__ipc_*` du bundle AppleSEPKeyStore : pour chacun, l'immédiat `mov w1,#SEL` qui précède immédiatement
le submit `blraa x,x17` (`x17=#0x392e`). Extrait **VU** :

| op | builder | sélecteur fil |
|---|---|---|
| `unwrap_media_key` | `__ipc_unwrap_media_key(_v1)` @`0x997263c`/`0x9972838` | **0x32** |
| `new_media_key` | `__ipc_new_media_key(_v1)` @`0x997216c`/`0x99723cc` | 0x31 |
| `fv_new_vek` | `__ipc_fv_new_vek` @`0x99738d8` | 0x40 |
| `fv_unwrap_vek` | `__ipc_fv_unwrap_vek` @`0x9973ad8` | 0x41 |
| `fv_new_kek` | `__ipc_fv_new_kek` @`0x9973cac` | 0x42 |
| `fv_rewrap_kek` | `__ipc_fv_rewrap_kek` @`0x9973e54` | 0x43 |
| **`fv_get_size`** | `__ipc_fv_get_size` @`0x9974018` | **0x44** |
| `kc_unwrap` | `__ipc_kc_unwrap` @`0x997415c` | 0x45 |
| `fv_set_protection` | `__ipc_fv_set_protection` | 0x47 |
| `fv_get_blob_state` | `__ipc_fv_get_blob_state` | 0x48 |

Cohérent avec la trace : req `0x44`→resp `0xc4` (=0x44|0x80), req `0x32`→resp `0xb2`/`0xb4`. **VU.** Le `TYPE` des
messages (0x1c, 0x1d, 0x1e…) = **compteur de transaction** (`sks_protocol.md` §1.2), **pas** un sous-code : il
s'incrémente d'une transaction à l'autre et **change à chaque boot** → non rejouable verbatim, à resequencer.

## B. `unwrap_media_key` (0x32) — INPUTS, forme fil, nonce ? (VU)

**Wrapper** `AppleKeyStore::unwrap_media_key(wrap_operation_options, int, aks_wrapped_key_s* b3, aks_raw_key_s* b4)`
@`0x9961a6c` (VU) :
- vérifie `b3`/`b4` non nuls ; lit dans l'`aks_wrapped_key_s` d'entrée : `[b3+0]` = **ptr des octets ENVELOPPÉS**,
  `[b3+8]` = **len**, `[b3+0xc]` = u32 (classe/flags, lu seulement si `w22` bit5). **VU.**
- appelle `__ipc_unwrap_media_key_v1` @`0x9972838` ; en sortie remplit l'`aks_raw_key_s` `b4` (+8/+0x10/+0x18) et pose
  le bit « invalider cache » (`[b4+0x1c] |= 1`). **VU.**

**Builder** `__ipc_unwrap_media_key_v1` @`0x9972838` (VU) construit le corps sur pile :
- en-tête IPC via `_gen_ipc_header` @`0x9982cb0` (version@+0x10, compteur@+0x14, proc@+0x28, **cdhash tronqué** — champs
  **contextuels**, reconstruits, non secrets ; cf. `native_passcode_fv.md` §grille, `sks_protocol.md` §1.6) ;
- `+0x50` word=1 ; `+0x58` handle ; `+0x60/+0x68` **blob (ptr+len) = media-key ENVELOPPÉE** ; `+0x6c` word (classe) ;
  `+0x70/+0x78` **blob** ; `+0x80/+0x88` **blob** (blobs auxiliaires scellés) ; `+0x90/+0x94` words. **VU** (codec
  `_code_ipc_unwrap_media_key` @`0x997d954` : primitives `__word`@`0x99829e8`, `handle`@`0x9982b9c`, `__blob`@`0x9982a44`).
- submit `w1=#0x32`, `blraa x21,x17`. **VU.**

**Nonce / défi ?** — **NON.** Tous les champs proviennent des **arguments de l'appelant** ; **aucun** n'est lu d'une
réponse SEP antérieure. Pas de lecture d'un challenge live. **VU (absence).** ⇒ pas de « défi-réponse » par message ;
l'anti-rejeu est l'**époque/xART**, pas un nonce. Les **blobs scellés** sont produits par le SEP (`new_media_key`,
sel 0x31) et stockés (keybag/métadonnées APFS) → **liés install/époque, boot-stables** (le même disque se redéverrouille
chaque boot). **VU (origine) / DÉDUIT (stabilité).**

**Portée (lignes rouges) :** ces blobs sont du **matériel scellé** — on ne les recopie pas ici ; on documente leur
**place** (offsets fil) et **rôle** (entrée à désenvelopper). La **clé brute** rendue par le SEP n'est **pas** extraite.

## C. `fv_get_size` (0x44) — INPUTS, forme, pas de secret (VU)

**Wrapper** `AppleKeyStore::fv_get_size(u64 handle, aks_fv_param_s* b1, uint class, size_t* out)` @`0x9960bd4` (VU) :
- `tdm_fillup_callback_context` @`0x995eb20` **installe le contexte VOLUME** (résolution paresseuse via
  `tdm_lookup_entry`, cf. `native_passcode_fv.md` §3) → op **liée au volume** ;
- sérialise le param en DER `{options:u64}` via `0x998593c` (même encodeur que `fv_new_kek`) ; appelle
  `__ipc_fv_get_size` @`0x9974018` ; **écrit un `size_t`** dans `*out` (`[x19]`) ; **aucun blob secret**. **VU.**

**Builder** `__ipc_fv_get_size` @`0x9974018` : en-tête IPC v2 + word@+0x50 + blob param@+0x70, submit `w1=#0x44` (×2 :
passe requête + passe réponse, même codec `_code_ipc_fv_get_size` @`0x9980454`). Corps court (~0x78 o). **VU.**

⇒ `fv_get_size` = **sonde de dimensionnement** côté volume. **Reconstructible** si on dispose du `aks_fv_param_s` du
volume et de la classe (mêmes INCONNU SEPOS que la grille `fv_new_kek` : forme minimale du param, valeur de classe).
Pas de matériel scellé → **pas besoin de la capturer** en soi. **VU (forme) / DÉDUIT (reconstructibilité).**

## D. Qui/quoi fait tomber bit2 — faisceau VU/DÉDUIT, et ce qui reste INCONNU

- **bit2 = bio-lockout**, exposé sur **EP 0x08** (`lockState`, Mesa), poussé par le SEP. Côté AP, il n'existe **AUCUNE
  op qui écrive/clear bit2** : seulement des **réactions** à la notif SEP — `IOSEPBiometricService::sksLockStateChangeHandler`
  @`0xa455654`, `AppleMesaSEPDriver::sendLockStateToClients(lock_state_data_v1_t)` @`0x97a56c0`,
  `ACMKeybagKernelService::_onDeviceLockStateChanged` @`0x92da600`. **VU.** ⇒ **le clear de bit2 est une décision
  SEPOS-interne**, non pilotable par un message dédié. (`change_lock_state` 0x04 agit sur les bits `sls` 0/1 du
  **keybag**, PAS sur bit2 bio — `d2-sls-not-bio`.)
- **Corrélation (VU trace)** : bit2 tombe exactement dans la fenêtre `fv_get_size(0x44)×2` → `unwrap_media_key(0x32)`
  au boot (L6 : 0x15→0x11 à ts≈914 ; L4 : fenêtre seq 427/429=0x44, 431=0x32). Le **passcode** (`verify_secret` 0x7c)
  vient APRÈS et répond `0xff` (refusé) → ce **n'est pas** lui (FileVault OFF). **VU (trace).**
- **Modèle le plus cohérent (DÉDUIT)** : bit2 (« Touch ID exige le code après redémarrage ») est **levé au PREMIER
  déverrouillage** du device ; FileVault OFF, ce déverrouillage de boot est le **désenveloppement automatique de la
  media-key** (`unwrap_media_key` 0x32, précédé de `fv_get_size` 0x44 pour dimensionner). `fv_unwrap_vek`/`load_keybag`
  suivent et **ne retouchent pas bit2**. ⇒ **déclencheur = la réussite de `unwrap_media_key`** (amenant le device à
  l'état « déverrouillé »), **sans** keybag préchargé. **DÉDUIT, non prouvé (SEPOS illisible).**
- **INCONNU** : (1) le **texte/condition SEPOS** exact qui clear bit2 ; (2) si le SEP exige, en plus de l'unwrap
  réussi, un autre état (époque/device-state) ; (3) si `fv_get_size` est **strictement** requis ou seulement une
  optimisation AP. Seul un run natif (serve époque cohérente + rejeu `0x44`/`0x32` de CET install, `save_ack=0`,
  observer la notif `lockState` bit2→0) tranche. **classe neuve → `pending/` + go Albert.**

---

## E. Points ouverts (honnêtes)
1. **Déclencheur exact de bit2** : DÉDUIT = `unwrap_media_key` réussi (premier déverrouillage de boot) ; non prouvé.
2. **Acquisition des blobs media-key de CET install** : capture HV du boot macOS (sûr) vs extraction APFS native
   (lisibilité des métadonnées conteneur = INCONNU). Les anciennes ops `0x44`/`0x32` de `hv-capture-l6` sont de
   l'install pré-DFU → **caduques** (install changé) : il faut une **nouvelle capture du boot de l'install courant**.
3. **Cohérence d'époque** : le rejeu de `0x32` suppose une **époque xART cohérente** avec les blobs capturés (même mur
   de fraîcheur que `catacombe_0x6d`/route B). Pas de nonce par message, mais l'époque est le verrou.
4. **`fv_get_size` reconstructible** suppose connaître la forme minimale d'`aks_fv_param_s` + la classe (INCONNU SEPOS,
   cf. `native_passcode_fv.md`). À défaut, le capturer aussi.
5. **Code `1` du `0x09`** : texte SEPOS INCONNU ; reste l'hypothèse forte « bit2=1 / autorisation ». Le run §D (bit2→0
   puis rejeu du même `0x09`) est l'expérience qui sépare « mur bit2 » de « mur liaison-gabarit » (cf. `match_code1.md` §5).

*Reverseur, 2026-12-18. Forme/flux/sélecteurs uniquement — aucun octet de clé/blob scellé extrait.*

---

## Piste 1 — extraction DISQUE du blob media-key (VU, 2026-12-18, `tools/dump_apfs_keybag.py` RO)

**Résultat capital : le blob media-key enveloppé est LISIBLE EN CLAIR sur disque, SANS HV ni déchiffrement.**

`sudo tools/dump_apfs_keybag.py` (RO) sur `/dev/nvme0n1p2` (conteneur macOS, NXSB xid 3063, nx_uuid
`f2401a58-73e9-42b5-be14-a3517b7444a7`) sort deux pranges :
- **`nx_mkb_locker`** (@+0x570, paddr 0x15806d) = **media keybag, EN CLAIR** : `obj_phys` type `mkey` ; `kb_locker`
  version **2**, nkeys **1**, nbytes 0x50 ; **1 entrée** : uuid = conteneur, **tag 0x07**, keylen **0x28 = 40 o**,
  keydata = **blob 40 o** (= clé 256 bits wrappée AES-KW ; sha256 `a0ef2dcc…`, **LOCAL, jamais versionné**).
- `nx_keylocker` (@+0x510, paddr 0x158075) = keybag conteneur **chiffré AES-XTS** (enregistrements VEK/FDE) — non
  déchiffré ici (conventions XTS testées KO ; **pas nécessaire** : la media-key est dans le mkb en clair).

**Corrélation avec le corps fil `unwrap_media_key` (0x32), VU sur gabarit `~/hv-capture-l4/000431_12_A.bin`
(pré-DFU, 148 o = DATA 0x0094 ; bytes caducs mais STRUCTURE valide) :**

| offset corps | contenu | rôle |
|---|---|---|
| 0x00–0x2f | en-tête IPC v2 (version=2 @0x10, compteur @0x14, proc/ctx @0x28) | framing, compteur resequencé par notre driver |
| 0x30–0x4b | contexte/handle (0x34=`a1860100`, 20 o @0x38) — **partagé avec le corps 0x44** | handle/contexte — **statique vs lié-session = INCONNU** |
| 0x50–0x5f | words (`+0x54`=1, `+0x58`=1) | options |
| **0x60** | **longueur `0x28`=40** | préfixe du blob |
| **0x64–0x8b** | **blob media-key 40 o** | **= l'entrée tag-7 du media keybag disque** (à substituer) |
| 0x8c | `ffffffff` | |
| 0x90 | word `0x0e` | classe/options |

**⇒ reconstruction du 0x32 courant = gabarit l4 + blob 40 o du disque courant (tag-7) + notre handle de session +
compteur resequencé.** Les 40 o sont la SEULE partie liée-install, et on les a (disque, RO, en clair).

**VERDICT piste 1 (révisé, FAVORABLE)** : extraction APFS **CONFIRMÉE possible** pour la media-key (clair, RO) →
**lever bit2 sans HV ni kmutil est à portée**. Inconnu résiduel = les 20 o de contexte 0x38–0x4b (statique ou établi
par la session keystore de boot). Plan : niveau `.ko` neuf qui, pendant le bring-up keystore, émet `fv_get_size (0x44)`
+ `unwrap_media_key (0x32)` [gabarit + blob disque + notre handle] AVANT la passe de match, puis observe lockState
uid 501 bit2→0. **Classe neuve → `pending/` + go Albert + rebuild .ko.** Si le contexte 0x38 est lié-session et nous
bloque, fallback = capture HV (piste 2).
