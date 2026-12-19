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

---

## §F (2026-12-19) — `unwrap_media_key (0x32)` = -11 : contexte requis ? sens de -11 ? servir le master aide-t-il ?

Agent reverseur (ALARM, Opus 4.8, capstone, **hors-ligne, lecture seule**). **Déclencheur** : run
`logs/20261219-004248_mk23-bit2-probe/` — sous une époque xART macOS servie (sepd, `state/store`), la chaîne
EP 0x12 getcap ✓ / set_env ✓ (PARAM 0) puis `unwrap_media_key` (TAG fil 0x32, corps 0x94, media-key enveloppée 40 o
lue sur disque, en-tête v2 reconstruit) → **le SEP répond TAG 0xb2 PARAM -11 (0xf5)** ; bit2 non levé.
`source: kext` = `macos/kernel.macho` (bundle `AppleSEPKeyStore`). Convention **VU/DÉDUIT/INCONNU**. Rien `vérifié`,
aucun octet de clé/blob scellé extrait. **Lève le « Inconnu résiduel » du VERDICT piste 1** (les 20 o @0x38 sont
tranchés : auto-générés, pas un handle de session).

### §F.0 VERDICT (en tête)
- **Q1 — contexte préalable requis au niveau MESSAGE : NON.** Le corps `0x32` est **auto-suffisant** (VU). Il ne porte
  **aucun handle de keybag** ni jeton rendu par un `load_keybag`/`fv_unwrap_vek` antérieur. Le « handle @0x58 » du
  gabarit = le **mot discriminant fixe `1`** (constante builder), et les « 20 o de contexte @0x38 » = la **zone
  proc/cdhash de l'en-tête IPC** fabriquée par `_gen_ipc_header` (auto-générée : version/compteur/pid/cdhash), **pas**
  la sortie d'un op précédent. **VU.** ⇒ émettre `0x32` juste après getcap/set_env **sans** keybag chargé est
  **LÉGAL côté AP** : le builder de macOS lui-même n'embarque aucun handle de keybag dans ce message.
- **Q2 — sens de -11 : lecture (a) « master mismatch » FORTEMENT favorisée, lecture (b) « contexte manquant » NON
  soutenue.** `-11` est **renvoyé par le SEP** (le builder rend `w0` verbatim, **aucun** immédiat `#-0xb`/`0xfffffff5`
  sur tout le chemin AP — VU). C'est le **MÊME code numérique** que `load_keybag` -11 (§16 de `sks_keybag_unlock.md`),
  et les deux ops opèrent sur un **objet cryptographiquement scellé sous le master d'appareil** (load_keybag : HMCK
  enveloppé + SIGN ; unwrap_media_key : media-key AES-KW **enveloppée sous une clé du SEP**). ⇒ `-11` = « objet scellé
  présenté à une session sous le **mauvais master** → déballage/intégrité échoue ». Chaîner `load_keybag`+`fv_unwrap_vek`
  AVANT `0x32` **n'aiderait pas** : (i) le message `0x32` ne consomme aucun handle qu'ils rendraient (Q1), et (ii)
  `load_keybag` **lui-même** rend -11 sous un master frais (§16, J29) → on bute sur le premier objet scellé, avant même
  d'atteindre `0x32`. **DÉDUIT (fort) / nom exact de -11 = INCONNU (SEPOS).**
- **Q3 — servir le master aide-t-il : NON TRANCHABLE hors-ligne (= verrou 2 de Route B).** Le reverse établit la
  *logique* (si -11 est bien master-binding, alors servir le master macOS **est** le correctif), mais **si le SEP opère
  sous le master SERVI ou re-dérive un master natif indépendant est une décision SEPOS**, illisible dans
  `kernel.macho`. Le -11 du run 2026-12-19 **ne tranche pas** Q3 : rien ne prouve que l'époque servie était **cohérente**
  (le master servi = celui qui a scellé la media-key du disque courant) — c'est précisément le verrou **fraîcheur**
  (verrou 1, `etat_des_lieux.md` §4). **INCONNU — expérience matérielle requise (§F.4).**

### §F.1 (Q1) Le corps `0x32` est auto-suffisant — d'où viennent handle@0x58 et contexte@0x38 — VU
Chaîne AP désassemblée cette session :
- **Wrapper** `AppleKeyStore::unwrap_media_key(wrap_operation_options, int, aks_wrapped_key_s* b3, aks_raw_key_s* b4)`
  @`0x9961a6c` (VU). Il passe au builder : **ipc-context x1 = 0** (`mov x1,#0`), **word x2 = 1** (`mov w2,#1`),
  `x3` = **ptr du blob enveloppé** (`ldr x3,[b3]`), `w4` = **len** (`ldr w4,[b3+8]`), `x5` = l'**`int` arg2**,
  `x6` = **classe** (lue de `[b3+0xc]` **seulement si** `options` bit5 ; sinon 0), `x7` = `b4` (sortie). Le helper
  `0x9959a78` appelé juste avant est **neutralisé** (`w1=0` → retour anticipé, VU) : **aucune pré-condition d'état**.
- **Builder** `__ipc_unwrap_media_key_v1` @`0x9972838` (VU). `_gen_ipc_header` @`0x9982cb0` remplit l'en-tête (0..0x50) :
  version@+0x10, **compteur@+0x14** (`0x996d180`), **proc-context@+0x28** et **cdhash@+0x34** (branches `w20==1||==2`).
  Puis le corps : **+0x50 = 1** (mot), **+0x58 = `1`** (= x26, provenant du `w2=1` du wrapper — **PAS un handle**),
  **+0x60 = ptr blob**, **+0x68 = len**, **+0x6c = l'`int` arg2**, **+0x70 = classe**, puis mots/zéros. Submit
  `mov w1,#0x32 ; blraa x21,x17` (x17=`#0x392e`). **L'objet de soumission x0 = x20 = l'ipc-context = 0** ⇒ **aucun
  objet de session/keybag n'est l'appelé**. **VU.**
- ⇒ **Réconciliation avec la grille fil §B/piste 1** : le « handle @0x58 » du gabarit est en réalité le **mot
  discriminant `1`** ; les « 20 o @0x38 » tombent dans la **zone proc/cdhash de l'en-tête IPC** (sortie
  `_gen_ipc_header`, offsets +0x28/+0x34), donc **auto-générés** (pid/cdhash de l'appelant), **non** un handle
  retourné par `load_keybag`/`fv_unwrap_vek`. **Le run natif a eu raison de les reconstruire plutôt que d'attendre un
  op précédent.** **VU.** (L'inconnu « statique vs lié-session » de la piste 1 est donc tranché : **lié-appelant,
  reconstructible**, pas lié-keybag.)
- **Qui fournit le blob enveloppé** (VU callers) : `fs_unwrap_media_key_from_uid` @`0x99566cc` appelle le wrapper avec
  **options=0, int=-1** (`mov w2,#-1` → explique le `ffffffff` @0x8c du gabarit l4) et **passe `b3` (la media-key
  enveloppée) directement** ; la résolution par-uid est faite **par la couche media-keybag/APFS appelante** (hors du
  message). `fs_unwrap_media_key_from_class` @`0x9956798` passe options=0x20. `fv_unwrap_media_key` @`0x9958798`
  emprunte le builder **non-v1** @`0x997263c` (discriminant @+0x50 = **0**, moins de champs) — lui non plus **ne porte
  pas de handle de keybag**. **VU.** ⇒ dans **tous** les chemins, le keybag/uid sert à **trouver** le blob côté AP, pas
  à paramétrer le message : le `0x32` part avec le **blob seul**.

**Conséquence Q1 (nette)** : il n'y a **pas** de « contexte manquant » réparable en chaînant `load_keybag`/`fv_unwrap`
avant `0x32` — le message n'a pas de champ qui recevrait leur sortie. Reste la question d'un **état interne SEPOS**
(le SEP exige-t-il une session déverrouillée pour accepter d'unwrap ?) : **INCONNU**, mais **sans effet sur le plan**,
car ces préalables butent eux-mêmes sur -11 sous master frais (§F.2).

### §F.2 (Q2) `-11` d'`unwrap_media_key` = refus SEP, même classe que `load_keybag` -11 — VU + DÉDUIT
- **AP ne fabrique pas -11** (VU, scan) : aucun `#-0xb` / `0xfffffff5` / `movn w0,…` dans `unwrap_media_key`@`0x9961a6c`,
  `__ipc_unwrap_media_key_v1`@`0x9972838`, `__ipc_unwrap_media_key`@`0x997263c`, ni le codec `_code_ipc_unwrap_media_key`
  @`0x997d954`. Le builder fait `blraa` puis `cbnz w0` : **si statut SEP ≠ 0, saute le remplissage de sortie et rend
  `w0` tel quel** → **-11 = `w0` du SEP, verbatim.** **VU.** Wrapper identique (thin), même schéma que load_keybag (§16).
- **Même code que load_keybag -11** : les deux opèrent sur un **objet scellé sous le master d'appareil** (HMCK/SIGN
  pour le keybag ; media-key **AES-KW enveloppée** pour `0x32`). Lecture (a) « **master mismatch / unwrap-intégrité
  échoue sous mauvais master** » est la plus cohérente avec l'ensemble du dossier (§16 ; `etat_des_lieux.md` l.133/150).
  **DÉDUIT (fort).**
- **Lecture (b) « pas de keybag/session » RÉFUTÉE au niveau message** : par §F.1 le `0x32` n'a besoin d'aucun handle
  de session ; et à supposer que SEPOS exige quand même une session déverrouillée, l'obtenir passerait par
  `load_keybag`/`fv_unwrap_vek` qui **rendent -11 eux-mêmes** sous master frais (§16). Donc « chaîner le contexte
  d'abord » ne lève pas -11 : on déplacerait juste le -11 un cran plus tôt. **DÉDUIT.**
- Nom/texte exact de -11 : **pas de littéral dans `kernel.macho`** → **INCONNU (SEPOS)**.

### §F.3 (Q3) Servir le master : logique claire, décision SEP INCONNUE — c'est le verrou 2
- **Si** -11 = master-binding (lecture a, favorisée), **alors** servir le **master macOS** (Route B) est *exactement*
  le correctif : la media-key a été enveloppée sous une clé dérivée de ce master ; master servi ⇒ déballage possible.
  C'est le même raisonnement que `etat_des_lieux.md` §4 (« la session native tourne *sous* ce master → l'objet
  redevient vérifiable »). **DÉDUIT.**
- **MAIS le point non tranché** : le SEP opère-t-il **sous le master SERVI** (via le relais xART natif) ou
  **re-dérive-t-il un master natif indépendant** (→ -11 inévitable quoi qu'on serve) ? **Décision SEPOS, illisible
  hors-ligne.** **INCONNU.** = le **verrou 2** de Route B.
- **Le run 2026-12-19 ne tranche PAS Q3** : -11 sous « époque servie » peut venir d'une **incohérence de fraîcheur**
  (le master servi ≠ celui qui a scellé la media-key du disque courant — captures/époques possiblement périmées,
  cf. §E pt 2 et mémoire *catacombe ⇄ époque cohérence*), **pas** nécessairement d'un re-dérivé natif. Tant que
  l'époque servie n'est **pas prouvée cohérente** avec l'objet unwrappé, -11 reste ambigu entre verrou 1 (fraîcheur)
  et verrou 2 (re-dérivation). **DÉDUIT.**

### §F.4 Expérience minimale qui tranche (sans doigt, **save_ack=0**, sans écriture SEP)
Objectif : séparer **verrou 2 (re-dérivation du master)** de **verrou 1 (fraîcheur)**, donc décider si « servir le
master » peut marcher. Pré-requis : une **époque macOS fraîche ET cohérente** — la **dernière scellée**, zéro seal natif
entre capture et test (DFU → réenrôle/boot macOS en dernier → extraction RO → serve). Puis, sous cette époque servie :

1. Sonde **master-pur, sans bio, sans écriture** = rejouer **`load_keybag (0x03)`** VERBATIM (corps keybag macOS 0x678
   capturé) avec le **handle de session non nul** du boot macOS et en-tête reconstruit. C'est la sonde la plus propre
   (déballe HMCK + vérifie SIGN ; **aucun gate doigt/enroll ; aucun SAVE** → `save_ack=0`). Alternative équivalente :
   rejouer `0x32` avec la media-key disque (on l'a déjà), même propriété « objet scellé, pas de doigt ».
   - **PARAM 0** → le SEP opère **sous le master servi** → **verrou 2 OUVERT** → `unwrap_media_key 0x32` passera aussi
     (même classe d'objet) → **bit2 levable par Route B**. Enchaîner `fv_unwrap_vek (0x41)` puis `0x44`/`0x32` et
     observer la notif `lockState` uid 501 **bit2 → 0** (EP 0x08).
   - **-11 persistant** sous époque **prouvée cohérente** → le SEP **re-dérive un master natif** → **verrou 2 FERMÉ**
     → -11 est le **mur de fond** ; servir le master ne suffit pas (il faudrait le vrai master d'appareil, qu'on ne
     détient pas). Arrêt de la piste unwrap native.
2. **Interprétation stricte** : un -11 n'est concluant (verrou 2 fermé) **que** si l'époque servie est **prouvée la
   dernière scellée** (sinon c'est peut-être le verrou 1). D'où l'exigence « zéro seal natif entre capture et serve ».

**Classe neuve (serve époque macOS cohérente + rejeu objet scellé) → `pending/` + go Albert ; fail-closed ; filet
DFU + backup ; power-cycle = Albert.** Le volet Linux (parse `.gl`, serve master/lockers/catacombe cohérents, rejeu
`0x03`/`0x32`) est préparable par Claude.

### §F.5 Points ouverts (honnêtes)
- Un **état interne SEPOS** (session déverrouillée) est-il exigé avant d'accepter `0x32`, en plus du bon master ?
  **INCONNU** — mais sans effet sur le plan (les préalables butent sur le même -11 sous master frais).
- Nom/texte exact de -11 : **INCONNU (SEPOS)**. Qu'il soit **le même** code que `load_keybag` -11 est VU (valeur
  numérique) ; qu'il recouvre **la même cause** (master-binding) est **DÉDUIT**.
- Le SEP opère-t-il sous le master **servi** ou **re-dérivé** (verrou 2) : **INCONNU**, seul §F.4 (époque cohérente)
  le tranche. Le run 2026-12-19, époque non prouvée cohérente, **ne le tranche pas**.
- Rien `vérifié` ; **`source: kext`** (VU désassemblage : wrappers minces, 0 immédiat -11 côté AP, corps `0x32`
  auto-suffisant) + DÉDUIT/INCONNU explicites. Aucun octet de clé/media-key/blob scellé extrait.

*Reverseur, 2026-12-19. VU : `unwrap_media_key`@0x9961a6c / `__ipc_unwrap_media_key_v1`@0x9972838 = wrappers minces,
corps auto-suffisant (handle@0x58 = mot `1` ; 20 o @0x38 = proc/cdhash de `_gen_ipc_header`), aucun handle de keybag,
0 immédiat -11 côté AP (rend w0 SEP verbatim) ; caller `fs_unwrap_media_key_from_uid`@0x99566cc (options=0, int=-1).
DÉDUIT : -11 = refus SEP master-binding (même classe que load_keybag -11, §16) → chaîner load_keybag/fv_unwrap AVANT
n'aide pas. Q3 (servir le master) = verrou 2, INCONNU hors-ligne ; tranché par §F.4 (époque cohérente, save_ack=0,
sans doigt). Liens : §16 `sks_keybag_unlock.md`, `etat_des_lieux.md` §4, mémoire catacombe⇄époque.*

---

## §G (2026-12-19) — Corps fil `unwrap_media_key (0x32)` champ par champ ; -11 = `kIOReturnBadArgument` ; cause probable = u64 @0x58 = 0

Agent reverseur (Opus, capstone, **hors-ligne, lecture seule**, 0 écriture SEP). `source: kext` = `macos/kernel.macho`
(bundle `com.apple.driver.AppleSEPKeyStore`) ; adresses re-contrôlées dans `kernel.macho.13.5-xnu8796.141.3.bak`
quand indiqué. Données comparées : 10 requêtes EP 0x12 macOS de `~/hv-capture-bit2/ool/` (8 × `0x32` + 2 × `0x44`,
toutes acceptées PARAM 0), le corps offline `apfs-keybag-20261218-153900/unwrap_media_key_0x32_body.bin`, et **le corps
réellement émis** `logs/20261219-004248_mk23-bit2-probe/sks_unwrap_media_key_request.bin`. Les 40 o de media-key
enveloppée (@0x64) ne sont ni affichés ni recopiés ici ; seuls offsets/longueurs/constantes. Rien `vérifié`.
**Complète et CORRIGE §F.2** (sens de -11) ; ne réécrit pas §F.

### §G.0 VERDICT (en tête)
1. **0x04-0x13 n'est PAS un MAC** : c'est `SHA-256(OOL[0x14 .. 0x94])` tronqué à 16 o, **sans clé**
   (`__payload_hash` @`0xfffffe0009983560`). **VU deux fois** : au binaire (§1.6.3 de `sks_protocol.md`) **et sur les
   données** — recalcul exact sur les 10 requêtes macOS capturées (10/10 concordent) et sur notre corps émis (concorde).
   Varie à chaque message parce qu'il couvre l'horodatage. **Reconstructible : OUI** (déjà fait correctement).
2. **0x2c n'est pas un handle validé** : c'est `proc_uniqueid(proc_self())` (u64) du processus appelant (VU,
   `_gen_ipc_header` @`0xfffffe0009982cb0` → helper @`0xfffffe0009982d4c` → `_proc_uniqueid`). Les valeurs macOS
   (0x01, 0x65, 0x6d, 0x148, 0x155…) sont des **uniqueid de processus** : même uniqueid ⇒ même cdhash @0x38 dans les
   563 OOL de la capture (VU données). Rien n'indique que le SEP les valide (getcap/set_env natifs acceptés avec 0).
3. **-11 (0xf5) = `kIOReturnBadArgument` (0xe00002c2)** — **VU** : table `_err_sks_to_aks` @`0xfffffe000996d568`
   (table @`0xfffffe00074a6938`, indexée `code+0x25`, codes SEP -37..0), **appelée par le wrapper**
   `AppleKeyStore::unwrap_media_key` @`0xfffffe0009961a6c` juste après le builder (`bl 0x996d568` @`…61b04`). Même
   entrée en 13.5 (`_err_sks_to_aks` @`0xfffffe000995fa58`, table @`0xfffffe00074a1f48` : -11 → 0xe00002c2). Les usages
   AP de -0xb dans le code AKS partagé vont dans le même sens : `_fv_import` (@`…9951c24`, ptr nul / longueur nulle /
   tampon trop petit → -0xb) et `_encode_list_cstr_add_data` (@`…9984aa0`, clé > 0x7f → -0xb). **⇒ -11 = « argument
   invalide », PAS « introuvable » (-3 → `kIOReturnNotFound` 0xe00002f0), PAS « erreur générique » (-1 → 0xe00002bc).**
   Cela **affaiblit la lecture §F.2 « master mismatch »** : un échec d'intégrité/déballage n'a aucune raison d'être
   classé « bad argument » (DÉDUIT ; le code exact émis par SEPOS sur un unwrap raté reste INCONNU).
4. **Cause la plus probable du -11 natif : u64 @0x58 = 0** dans le corps **réellement émis** (macOS : **toujours 1**).
   - VU (binaire) : `ctx+0x58` ← `x2` du builder `__ipc_unwrap_media_key_v1` (@`…9972838`, `stp x26,x25,[sp,#0x58]`),
     et **les deux seuls appelants passent la constante `w2 = #1`** : `unwrap_media_key` @`…61af4` et
     `fv_unwrap_media_key` (via `__ipc_unwrap_media_key` @`…997263c`, site @`…995884c`). Encodé par `__lword`
     (@`…9982b9c`, 8 o) dans `_code_ipc_unwrap_media_key` (@`…997d954`). 13.5 : appelant @`…9953ff0` idem `w2,#1`.
   - VU (données) : 8/8 requêtes `0x32` macOS acceptées ont `u64@0x58 = 1`. Notre requête émise a **0** : `sks_setenv`
     `build_media_unwrap` passe `o.handle_y` brut (défaut 0) à `rebuild_media_header`, **sans** le remappage 0→1 de
     `identity_handle_y` ; `check_media_frame` ne contraint pas @0x58. Le corps **offline** (1 @0x58) n'est donc PAS
     ce qui est parti — la comparaison de la question (offline vs macOS) masquait cette différence.
   - VU (matériel, n=1, J15 journal 2026-12-06) : **même champ, même code** sur `create_keybag` — `handle_y=0` →
     PARAM 0xf5 (-11), `handle_y=1` → PARAM 0. Le §16.3 `load_keybag` -11 avait **aussi** handle 0 (à ré-examiner sous
     cet angle).
   - ⇒ **DÉDUIT (fort)** : le SEP rejette `u64@0x58 = 0` comme argument invalide avant toute opération crypto. Le
     corps natif n'a donc **pas encore testé** la question « master/époque » (§F.3/§F.4) : il a buté sur un argument.
5. **Appel préalable obligatoire au niveau message : aucun trouvé** (confirme §F.1). Le u64@0x58 = 1 est une
   **constante AP**, pas un handle rendu par un op antérieur (contrairement à `perform_operation`/`fv_get_size`, où
   macOS met une valeur de session `0x5b95cd88_0964xxxx` — VU OOL 000165/000338). Séquence macOS VU avant le 1er
   `0x32` (TYPE 6) : getcap, set_env, `perform_operation 0x22` ×2, `null_d_key 0x0a` (PARAM -1), puis `0x32` PARAM 0.
   Un état SEPOS posé par `0x22` reste **INCONNU** (non requis par le format).

### §G.1 Tableau champ → sémantique → reconstructible ?
Offsets = OOL A (tampon requête), LE. « nous » = corps émis le 2026-12-19 (`…mk23-bit2-probe/sks_unwrap_media_key_request.bin`).

| off | taille | sémantique | source / adresse | macOS (capturé) | nous (émis) | reconstructible ? | confiance |
|---|---|---|---|---|---|---|---|
| 0x00 | 4 | longueur d'en-tête = 0x50 | `__ipc_header` @`…99831f8` | 0x50 | 0x50 | oui, constante | VU |
| 0x04 | 16 | SHA-256/16 **sans clé** de OOL[0x14..fin] | `__payload_hash` @`…9983560` | varie | correct | **oui** (pas un MAC) | **VU binaire + VU données 10/10** |
| 0x14 | 4 | version d'en-tête (2) | `_gen_ipc_header` `str w0,[x8,#0x10]` | 2 | 2 | oui | VU |
| 0x18 | 8 | horodatage µs depuis le boot (`_get_usec_time` @`…996d180`) | `stur x0,[x19,#0x14]` | varie (u64, haut nul) | µs monotone | oui (monotone) | VU |
| 0x20 | 4 | drapeaux (bit0 chiffré, bit1 ext.) | §1.7.1 | 0 | 0 | oui | VU |
| 0x24 | 8 | champ ctx+0x20 | — | 0 | 0 | oui | VU |
| 0x2c | 8 | `proc_uniqueid` de l'appelant | helper @`…9982d4c` → `_proc_uniqueid` | 0x1, 0x65, 0x6d, 0x148, 0x155… | 0 | oui, valeur libre (non validée côté AP) | VU (sémantique) ; validation SEP INCONNUE (getcap/set_env acceptés avec 0) |
| 0x34 | 4 | **ID de session d'audit (ASID)**, `cred->cr_audit.as_aia_p->ai_asid` (`ldr x8,[cred,#0x80] ; ldr w8,[x8,#0x24]`) — **pas l'uid** | helper @`…9982d4c` | 100000 (launchd) / 100001 / 100003 / 100014… | **501** (posé comme « uid ») | oui ; viser 100001 par fidélité | VU (chaîne de lecture + valeurs ASID-like) ; offset `ai_asid` = DÉDUIT (struct xnu publique) |
| 0x38 | 20 | cdhash de l'appelant (`_cs_get_cdhash`) ; si pas de proc → SHA-1 des 8 o @0x2c ; si proc sans cdhash → 20 o nuls | @`…9982dc8` + `_ccsha1_di` | par processus | SHA-1(uniqueid 0) | oui | VU |
| 0x4c | 8 | réservé (haché en v2) | — | 0 | 0 | oui | VU |
| 0x54 | 4 | discriminant de disposition = **1** (variante v1 : u64+blob+2 mots) | builder `str w8(=1),[sp,#0x50]` ; codec `cmp w8,#1` @`…997da40` | 1 | 1 | oui, constante | VU |
| **0x58** | **8** | **u64 constant = 1** (rôle SEP INCONNU ; « handle_y » dans notre code) | `x2=#1` aux 2 appelants (@`…61af4`, @`…995884c`) ; `__lword` | **1 (8/8)** | **0** ✗ | **oui → METTRE 1** | **VU** ; 0 ⇒ -11 = DÉDUIT fort (J15) |
| 0x60 | 4 | longueur blob = 0x28 | `__blob` @`…9982a44` | 0x28 | 0x28 | oui | VU |
| 0x64 | 40 | media-key **enveloppée** (opaque, disque) | `[aks_wrapped_key_s+0]` | — | identique | oui (relue disque, verbatim) | VU (identité octet à octet vérifiée, non affichée) |
| 0x8c | 4 | `int` arg2 du wrapper (-1 sur les chemins fs) | `ctx+0x6c` ← w5 | 0xffffffff | 0xffffffff | oui | VU |
| 0x90 | 4 | classe (lue `[wrapped+0xc]` seulement si options bit5, sinon 0) | `ctx+0x70` ← w6 ; wrapper `tbz w22,#5` | 0x0e | 0x0e | oui | VU ; ⇒ macOS passe par le chemin options 0x20 (`fs_unwrap_media_key_from_class`) = DÉDUIT |

### §G.2 Ce que le pilote doit mettre (recommandation)
- **@0x58 : u64 = 1, constant, toujours.** Corriger `build_media_unwrap` (`sks-setenv`) pour ne plus propager
  `--import-handle` défaut 0 (même remappage que `identity_handle_y`), et faire **exiger `== 1`** à `check_media_frame`
  (fail-closed), avec renvoi à ce §G (`source: kext`).
- @0x04 : continuer à recalculer SHA-256/16 sur [0x14..0x94] (déjà correct) — pas de secret, pas de session.
- @0x18 : µs monotones (déjà) ; @0x2c : valeur libre (0 accepté ailleurs) ; @0x38 : forme actuelle (SHA-1 de @0x2c).
- @0x34 : sans conséquence prouvée (501 accepté par getcap/set_env), mais c'est un **ASID**, pas un uid → mettre
  **100001** (ASID de la session console macOS observée) pour coller au fil ; renommer le champ dans `sep-proto`.
- Aucun préalable de format : getcap → set_env → `0x32` reste légal. Si le `0x32` corrigé rend encore -11, essayer
  ensuite la séquence macOS complète (2 × `perform_operation 0x22` + `null_d_key`) avant de conclure.
- Lecture des issues : **PARAM 0** → passer à la notif lockState uid 501 (EP 0x08) ; **-11 persistant avec @0x58=1**
  → autre argument (ASID/uniqueid/cdhash, puis séquence) ; **autre code** (≠ -11) → on atteint enfin le déballage :
  c'est là que §F.3/§F.4 (master/époque) redevient la question.
- Expérience : même script que le run 2026-12-19, **un seul champ changé** (@0x58 = 1), save_ack=0, pas de doigt.
  Classe déjà jouée une fois (0x32 envoyé, PARAM -11, Mac sain) ; décision « re-run vs script neuf » = Albert/appelant.

### §G.3 Points ouverts
- Rôle SEP de u64@0x58 = 1 : INCONNU (aussi 1 dans getcap/set_env/null_d_key ; valeur de session dans perform_operation
  / fv_get_size / load_keybag). Que 0 ⇒ -11 pour `0x32` est DÉDUIT (J15 sur create_keybag), pas encore observé ici.
- Le SEP valide-t-il ASID/uniqueid/cdhash ? INCONNU (aucun verdict lu côté AP ; acceptés pour getcap/set_env).
- Code SEPOS d'un déballage media-key raté : INCONNU (pas dans `kernel.macho`). La table AP donne seulement le
  **nom** de -11 (`kIOReturnBadArgument`), pas la liste des causes côté SEP.
- Effet SEPOS de `perform_operation 0x22` avant `0x32` : INCONNU.

*Reverseur, 2026-12-19. VU : `_err_sks_to_aks`@0x996d568 (-11→0xe00002c2 BadArgument, aussi 13.5) ; en-tête
`_gen_ipc_header`@0x9982cb0 (0x2c=proc_uniqueid, 0x34=ASID via cred+0x80→+0x24, 0x38=cdhash) ; digest sans clé vérifié
10/10 sur la capture ; u64@0x58 = constante 1 aux deux appelants ; corps émis natif avait 0 @0x58.*
