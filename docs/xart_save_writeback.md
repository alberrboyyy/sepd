# SAVE xART cohérent depuis Linux — faisabilité d'un enrôlement natif non destructif

2026-12-19 — documentaliste (Opus 4.8, ALARM, hors-ligne + doc publique). **But** : étayer l'intuition d'Albert
(`xart-advance-is-normal-desync-is-the-break`) : l'anti-rollback xART interdit de **reculer** le compteur, pas de
l'**avancer** ; ce qui casse macOS dans nos runs = la **DÉSYNC** (époque périmée servie, ou write-back partiel),
pas l'avancée. Question dérivée : existe-t-il une voie pour faire un **SAVE cohérent depuis Linux** (persister le
nouveau blob xART rendu par le SEP là où macOS le relit), de sorte que **macOS reste bootable** → enrôlement natif
non destructif.

Conventions : **VU** = lu/parsé directement dans nos traces/dumps/code (reproductible). **public** = doc Asahi /
code m1n1 publié (cité URL ou fichier:ligne). **DÉDUIT** = inférence à partir de VU/public, non testée. **INCONNU** =
non tranché (souvent SEPOS/ROM-interne, hors de portée AP). Rien ici n'est `vérifié` au sens matériel pour le
write-back `.gl` macOS lui-même — c'est précisément ce qui n'a jamais été fait.

Sources relues : `messages.md` (EP 0x13), `handler_0x13.md §6`, `gigalocker.md`, `route_b_xart.md`,
`route_native.md`, `xart_native_policy.md`, `voie_nonce.md`, `incident_voie_c_boot_casse.md`, `public_linux_state.md`
§A-§E ; mémoires `native-gl-read-no-proxy`, `catacombe-epoque-coherence`, `routeb-acceptance-test-ready`,
`xart-advance-is-normal-desync-is-the-break` ; code `m1n1/rust/src/apfs.rs`, `m1n1/proxyclient/m1n1/hw/sep.py`.

---

## 0. La prémisse d'Albert est-elle cohérente avec nos VU ? — OUI, et déjà partiellement observée

L'intuition se décompose en deux affirmations. Les deux sont **soutenues** par nos faits :

- **(i) « macOS avance le compteur à chaque boot et reste bootable. »** — **VU (observation, zéro écriture).**
  `catacombe-epoque-coherence` (J34) : entre l'époque **L4** (14/12) et **L5** (16/12), **un seul boot macOS** a
  **re-scellé l'époque** — diff RO du `.gl` : **5 lockers/9 ont changé + les deux masters**. macOS est resté bootable
  de part et d'autre. ⇒ un boot macOS **avance** régulièrement l'état scellé (nouveaux masters + lockers) **sans se
  casser**. C'est exactement « advance is normal ». De même `handler_0x13 §6.1` (captures HV 13.7.8) : une création
  de compte = **8 SAVE maître + 4 SAVE locker** ; un enrôlement #1 = **9 SAVE maître** ; chaque match OK/KO = 4-10
  SAVE maître — et macOS continue de booter.

- **(ii) « Ce qui casse = la DÉSYNC, pas l'avancée. »** — **DÉDUIT (fort), cohérent avec l'incident voie C.**
  `incident_voie_c_boot_casse.md §1.3/§3` : un boot SEP permissif **nu** (sans engager l'xART) ne casse PAS macOS
  (récupérable par un simple reboot macOS qui re-scelle). Ce qui a cassé macOS = avoir **engagé l'xART sous un
  contexte de fraîcheur qui n'était pas celui des blobs servis**, amenant le SEP à juger l'état « non courant » et à
  vouloir re-sceller → **fork entre l'état interne du SEP et l'état sur disque = désync**. L'avancée seule
  (compteur monotone) est le régime **normal** de macOS (point i) ; c'est le **décalage SEP↔disque** qui est
  pathologique.

**Donc la reformulation d'Albert n'est pas une spéculation gratuite : elle est le modèle qui réconcilie le mieux
(i) « macOS SAVE tout le temps et survit » et (ii) « nos runs cassent macOS ».** Le reste du doc examine si on peut
**produire** cette cohérence depuis Linux.

> Note sur l'exemple « recoveryOS a bumpé master_2 et laissé master_1 » : c'est le **cadrage d'Albert** (mémoire),
> **INCONNU** dans nos traces — on n'a pas de capture isolant un write-back partiel sur un seul des deux masters.
> Il illustre la classe « désync = write-back incohérent » ; à ne pas citer comme VU.

---

## 1. Q1 — Que fait exactement un SAVE xART (EP 0x13) ?

### 1.1 Blob complet, pas un delta — VU

- Le SEP émet le SAVE comme une **requête** `< EP=0x13 TAG=<compteur> TYPE=0x01` (maître) **ou** `TYPE=0x06`
  (locker), et **dépose le NOUVEAU blob scellé complet dans le tampon OOL B** — **pas un delta**. VU :
  - `gigalocker.md §blob RE-SCELLÉ` : le 1er SAVE maître fait **~127 o** (0x7f), **haute entropie, régénéré à chaque
    run** (0 octet constant entre 4 runs), **aucun champ longueur en clair**, aucun lien de taille avec le maître
    servi. La rafale complète alterne SAVE-maître (TYPE 0x01, sans UUID, tailles 127/223/323/419…) et SAVE-locker
    (TYPE 0x06, B **préfixé de l'UUID 16 o** du gigalocker).
  - `handler_0x13 §6.1` (captures HV) : longueurs B observées 103 o / 194 o / 1736 o — toutes `<= 0x8000` (taille
    du buffer OOL de l'EP 0x13). Ce sont des **enregistrements scellés entiers**.
- **Longueur du blob** = `PARAM | (DATA[octet0] << 8)` (codec commun FETCH/SAVE, VU + confirmé kext
  `gigalocker.md §réponse FETCH`). Le **demi-mot haut de DATA porte un CRC-16** (CCITT) du blob (ex. `0x2f21`,
  `0x8c8f`), qui **recoupe** les lignes macOS « Saving SEP-xART with CRC: 0xXXXX » (`gigalocker.md §VU 5`). La
  **longueur n'est pas dans DATA** pour le SAVE (implicite = étendue non nulle du tampon).
- **Le contenu B est OPAQUE** (chiffré/scellé par le SEP sous clé d'appareil). On ne le déchiffre pas ; on ne peut
  que le **capturer octet-près** et le ré-écrire tel quel.

### 1.2 L'ACK que l'AP doit renvoyer (`allow_xart_save_ack`) — VU, identique à macOS

- Forme de l'ACK, **VU et identique entre macOS et notre gate** (`handler_0x13 §6.1`, `xart_native_policy.md`) :
  `> EP=0x13 TAG=<même> TYPE=0x00 (RESP_DONE) PARAM=0x00 DATA = req.data & 0xFFFFFF00`, **tampon A laissé vide**.
  Exemples VU : `< TAG=0x1d TYPE=0x01 PARAM=0x67 DATA=0x98a40006` → `> TAG=0x1d TYPE=0x00 PARAM=0x00 DATA=0x98a40000`.
- C'est exactement ce que `driver/rust/.../sep_native` calcule (`AckSave`) et ce que le gate accepte quand
  `allow_xart_save_ack=1` ; avec `allow_xart_save_ack=0`, tout SAVE → **Halt fail-closed** sans ACK (compteur SEP
  **non avancé**, `sep_native.rs` ~L2174, cf. `routeb-acceptance-test-ready`).
- **L'ACK à 1 mot ne suffit pas pour une session complète** (`j33_savemaster_design.md §3`) : acquitter UN SAVE
  maître passe la réconciliation de login, mais la suite (enrôlement/match) réclame **une SÉQUENCE** de SAVE
  (SEP-maître …0103 puis USER-maître …0007). Un enrôlement = **9 SAVE maître** (VU `handler_0x13 §6.1`). Donc un
  `allow_xart_save_ack=1` d'enrôlement doit couvrir **toute la séquence**, chacune persistée.

### 1.3 Ce qu'il faut persister sur disque (format `.gl`) — VU

Le `.gl` est un tableau de **slots de 0x9000 o** (`gigalocker.md §Structure`, VU sur le dump réel). En-tête d'un slot :

| offset | champ | VU |
|---|---|---|
| +0x00 | 0 réservé | toujours 0 |
| +0x01 | **type** u8 | 0x01 USER-xART (maître), 0x02 SEP-xART (maître), 0x03/0x04 gigalocker |
| +0x02..+0x12 | **UUID** 16 o | **seulement** lockers 0x03/0x04 ; nul pour les maîtres |
| +0x12..+0x16 | **longueur** u32 LE | taille réelle de la charge |
| +0x16..+0x1a | **CRC** u32 LE | **VÉRIFIÉ** = `zlib.crc32` (CRC-32/ISO-HDLC) de la **charge seule** `[0x22:0x22+len]` (12/12 du coffre réel) |
| +0x1a..+0x1c | **u16 LE INCONNU** | présent, varie par locker ; **PAS** un CRC-16 courant ni une longueur ; **rôle non élucidé** |
| +0x1c..+0x22 | 6 o à zéro | VU |
| +0x22.. | **charge** (blob scellé) | = le B du SAVE (locker : **B[16:]** sans l'UUID ; maître : B tel quel) |

**Mapping SAVE→slot** : au SAVE maître (TYPE 0x01), ranger B à +0x22 avec type 0x01/0x02 selon le sélecteur
(`sel = (DATA>>8)&1` : `2=SEP, 1=USER`) ; slot maître dédié (coffre réel : SEP = slot 6, USER = slot 9). Au SAVE
locker (TYPE 0x06), clé = **B[:16]** (= l'UUID vu au FETCH 0x05) → UUID à +0x02, B[16:] à +0x22, type 0x03/0x04.
Recalculer longueur + **CRC32** à chaque écriture.

**Deux trous d'emballage octet-près restants (VU, bloquants pour un write-back *garanti* byte-correct)** :
1. **u16 @ +0x1a** : rôle **INCONNU**, mis à 0 dans notre store natif, explicitement « à confirmer avant un vrai
   SAVE » (`xart_native_policy.md §Ouverts 2`, `gigalocker.md`). Si macOS le lit/vérifie, un 0 faux → rejet.
2. **Appariement maître préfixe 0x11 vs gigalocker sans préfixe** : tranché pour **nos propres** FETCH/SAVE
   (cohérents entre eux, VU n=2), mais l'en-tête exact du tampon A côté maître n'est pas levé octet-près sur les
   captures (`gigalocker.md §Point ENCORE ouvert`). Peu grave en natif pur ; **critique** pour réécrire un `.gl` que
   **macOS** relira.

---

## 2. Q2 — Comment macOS persiste, et qu'est-ce qui rend l'écriture COHÉRENTE ?

### 2.1 Où et quoi — VU + public

- **Où** : un volume APFS de **rôle xART** (`VOL_ROLE_XART = 0x100`, `m1n1/rust/src/apfs.rs:162,330`), nommé `xART`,
  dans le conteneur `iBootSystemContainer` = **`/dev/nvme0n1p1`** (`native-gl-read-no-proxy`, VU). Ce volume contient
  **un** fichier `<UUID>.gl` (6 291 456 o = 0x600000, très creux). Les conteneurs macOS/ALARM/Recovery n'ont **pas**
  de volume xART → l'ancre xART est **unique au niveau appareil**, partagée entre OS.
- **Quoi** : les **2 maîtres** (USER-xART 0x01, SEP-xART 0x02, **sans UUID**, device-globaux) + les **gigalockers**
  (0x03/0x04, **indexés par UUID**). public Asahi (`public_linux_state.md §A/§B`,
  https://asahilinux.org/docs/platform/security/ et .../hw/soc/sep/) : « the SEP generates a Volume Encryption Key
  (VEK) and eXtended Anti-Replay Token (xART) for each APFS volume » ; « The xART prevents replay attacks from
  capturing the VEK » ; 0x13 = « manages xARTs, gigalockers and keybags ».
- **Comment macOS écrit** : `gl_rec_write … type: 2 … at idx 13` (log kext, `gigalocker.md §VU 6`) — macOS écrit un
  **enregistrement complet** (maître type 2 / locker type 4) **à un index de slot**. Un SAVE piloté-SEP → le SEP
  rend le blob → l'AP (macOS) l'écrit dans le slot via **APFS** (le fichier vit dans un volume APFS normal).

### 2.2 Ce qui rend l'écriture cohérente — DÉDUIT

La cohérence a **deux niveaux** :

1. **Phase SEP↔disque (le cœur de l'intuition d'Albert).** Le SEP avance son **compteur/nonce interne** au moment
   du SAVE ; macOS écrit **immédiatement** le blob rendu dans le `.gl`. Au boot suivant, le SEP FETCH, valide CRC +
   fraîcheur, et **s'il reçoit le DERNIER blob scellé (celui dont le compteur = son compteur interne), il charge
   SANS re-sceller** — **VU** pour notre propre époque (`xart_native_policy.md §J3`, chaînage cross-reboot n=2 ;
   `route_b_xart.md §1`). ⇒ « en phase » = le disque porte **exactement** l'époque que le compteur SEP désigne comme
   courante. La **désync** = le disque est **en retard** (compteur SEP ahead → blob disque périmé → re-seal/refus),
   observé en voie C (`incident §1.1`) et au run J31 (`routeb-acceptance-test-ready`, 21:57 : K périmée → SAVE
   reseal-frais).

2. **Atomicité disque (les 2 maîtres + lockers d'une même époque ensemble).** DÉDUIT : une époque est un **tuple
   cohérent** (SEP-xART + USER-xART + lockers + catacombe) — `catacombe-epoque-coherence` (VÉRIFIÉ J34) : servir un
   store xART d'une époque avec une **catacombe d'un autre instantané** → le SEP **rejette** le `0x6d LoadCatacomb`
   (TAG 0xff) → Halt. Un boot macOS re-scelle **l'ensemble** (masters + 5/9 lockers changent ensemble). ⇒ un
   write-back cohérent doit déposer **tout le tuple de la même époque**, pas un sous-ensemble. Un write-back
   **partiel** (ex. un seul maître mis à jour) = la classe « désync » d'Albert → brick probable.
   **L'atomicité exacte du côté macOS (ordre des slots, barrière, transaction APFS) n'est pas observable depuis
   l'AP = INCONNU** ; mais le log `gl_rec_write … at idx` suggère une écriture **par enregistrement complet au slot**
   (pas un patch in-place partiel de la charge).

---

## 3. Q3 — Faisabilité d'un SAVE cohérent écrit sur le `.gl` macOS depuis Linux

### 3.1 Ce qui est DÉJÀ acquis (VU) — le mécanisme marche pour UN OS

- **Capturer le blob B d'un SAVE** : trivial (c'est le tampon OOL B de la requête `< EP=0x13 TYPE=0x01/0x06`).
- **Persister dans un store au format `.gl` et re-servir au boot suivant** : **FAIT et VU pour Linux.** Notre `sepd`
  stocke `master_1.bin`/`master_2.bin` + `locker_<uuid>.bin`, les relit au boot, le SEP **accepte sans re-sceller**
  (**0 SAVE**, chaînage n=2, `xart_native_policy.md §J3`). ⇒ **la boucle « SAVE → persist cohérent → FETCH accepté »
  est prouvée** quand l'OS qui scelle est **aussi** celui qui relit. C'est la démonstration que l'intuition d'Albert
  est **mécaniquement réalisable** (SEP et stockage en phase, en avant, 0 reseal).
- **Lire le `.gl` macOS en RO depuis Linux natif** : **FAIT et VU** (`native-gl-read-no-proxy`, `tools/dump_apfs_ro.py`
  / portage APFS RO) — `O_RDONLY` + `pread` sur `/dev/nvme0n1p1`, parse via `driver/sepreplay/xart.py`. CRC OK.

### 3.2 Les écueils d'un write-back vers le `.gl` MACOS (pour garder macOS bootable)

Écrire dans le `.gl` **que macOS relit** (et pas seulement notre store Linux) ajoute trois obstacles empilés — aucun
n'est « impossible », mais chacun est non-trivial ou non testé :

**(a) Ingénierie APFS en ÉCRITURE — aucun outil public, CoW/fletcher/checkpoint. (DÉDUIT, risque réel.)**
- public : **le code m1n1 ne sait que LIRE le gigalocker** — `rust_read_gigalocker` (`apfs.rs:378`), `get_gigalocker`
  (`proxyutils.py:428`). **Aucun `write_gigalocker`**, aucun writer APFS nulle part dans m1n1/linux-asahi (vérifié).
  `hw/sep.py` (169 lignes) ne gère **que** le boot ROM + la découverte d'endpoints — **zéro** code xART/SAVE.
- APFS est **copy-on-write**, chaque bloc objet porte un **checksum fletcher64**, avec object-map + checkpoints +
  possibles **snapshots**. Un **overwrite in-place** des blocs de données du `.gl` depuis Linux risque : (i) d'être
  **ignoré/écrasé** si macOS CoW le fichier au boot suivant ; (ii) de **corrompre** le conteneur si un bloc est
  partagé (snapshot) ou si les checksums/object-map ne sont pas mis à jour de façon cohérente. Le conteneur `p1`
  héberge aussi la **Boot Policy** → une corruption ≈ le tableau voie C (recovery/1TR morts, `incident §1.4/§3`).
- ⇒ un write-back « propre » exige soit une **transaction APFS complète** (réimplémenter l'écriture APFS : lourd,
  risqué), soit un **overwrite in-place** des extents du `.gl` **si et seulement si** on démontre que les blocs sont
  stables et non partagés — **non vérifié**. C'est de l'ingénierie **neuve**, non outillée publiquement.

**(b) Liaison OS-UUID du scellé maître — INCONNU (SEPOS). (décisif pour le dual-boot.)**
- VU au niveau AP : les maîtres sont **sans UUID** (device-globaux). Mais le SEP reçoit un **OS-UUID** (op 0x13,
  `apfs-preboot-uuid` côté macOS ; `LINUX_OS_UUID` côté nous). **Que le SEP incorpore l'OS-UUID dans le scellé du
  maître = INCONNU** (`route_b_xart.md §6`, `voie_nonce` : interne SEPOS, non observable).
- Si **oui** : un SAVE natif scelle sous `LINUX_OS_UUID` ; macOS, présentant `apfs-preboot-uuid`, pourrait **refuser**
  ce maître même frais → re-seal/désync → casse macOS. Un seul maître partagé ne servirait alors **pas** deux OS à
  UUID différents. (On pourrait présenter l'UUID macOS sous Linux — contrôlable — mais c'est une **config jamais
  testée** et sémantiquement douteuse.)
- public Asahi va dans le sens d'une identité par OS : boot-process-guide « features … (e.g. SEP) might have a
  concept of "currently booted OS identity" » (`incident §1.4`). Apple gère le multi-OS via **LocalPolicy / OS
  identity par OS** ; notre boot **permissif** ne suit pas ce protocole.

**(c) Acceptation par macOS d'une époque scellée par Linux — UNTESTED (symétrique de Route B verrou 2).**
- Route B verrou 2 (SEP accepte une époque **d'origine macOS** servie par un **AP Linux**) = **OUVERT, vérifié n=1**
  (`routeb-acceptance-test-ready`, J30/L : 0 SAVE, fetch macOS-only `c1de4b21`). **Le sens inverse** — macOS, à son
  boot normal, accepte-t-il une époque **scellée sous un boot Linux permissif** et re-persistée dans le `.gl` ? —
  **n'a jamais été testé**, et bute sur (b) + sur la **Boot Policy** détenue par le SEP (`incident §3`). C'est
  précisément le pont que voie C n'a pas franchi.

**(d) Thrash dual-boot. (DÉDUIT.)** Même si (a)-(c) passaient : chaque boot (macOS ou Linux) qui scelle avance le
compteur et re-persiste. À chaque bascule, l'OS entrant doit accepter l'époque scellée par l'OS sortant. Sans le
protocole OS-identity d'Apple, risque de **ré-invalidation mutuelle** → Touch ID Linux fragile (`handler_0x13 §3`).

### 3.3 Le non-dit important : « garder macOS bootable » ≠ « enrôler nativement »

- **Garder macOS bootable est DÉJÀ résolu sans aucun write-back** : c'est le **mode preuve `save_ack=0`** (Route B,
  J30/L). On ne scelle **rien** nativement → compteur inchangé → macOS reste intact (**VU n=1 propre**, L run du
  10/12 : SAVE=0, Touch ID macOS intact). Le write-back cohérent n'est **pas** nécessaire pour simplement **matcher**
  un enrôlement macOS sous Linux (Route B).
- Le write-back cohérent est nécessaire **uniquement pour un ENRÔLEMENT natif non destructif** : enrôler sous Linux
  **exige** un SAVE (VU : enrôlement = 9 SAVE maître) → le compteur avance → si le `.gl` macOS n'est pas mis à jour
  **en phase**, macOS devient périmé → désync → casse. C'est donc l'**unique** cas où la question d'Albert mord.

---

## 4. VERDICT

**L'intuition d'Albert est JUSTE sur le fond (le modèle) et confirmée là où on peut l'observer, mais la mise en
œuvre d'un write-back `.gl` macOS depuis Linux est de FAISABILITÉ FAIBLE-À-INCERTAINE — pas un mur mathématique,
trois obstacles empilés dont deux non testés et un lourd en ingénierie.**

- **Sur le modèle « avance = normal, désync = la casse » : VALIDÉ par nos VU.** macOS avance masters+lockers à
  chaque boot et reste bootable (diff RO L4↔L5) ; nos casses corrèlent avec la désync (voie C, K périmée), pas avec
  l'avancée. La **boucle SAVE→persist cohérent→FETCH-accepté est mécaniquement prouvée pour un OS** (chaînage Linux
  n=2, 0 reseal). Donc « il existe une voie pour avancer le compteur ET rester bootable » est **vrai** — on le fait
  déjà pour Linux.
- **Sur « faire un SAVE cohérent vers le `.gl` que MACOS relit » : non prouvé, et 3 verrous :**
  1. **APFS en écriture (ingénierie, risque brick p1)** — aucun writer public ; CoW/fletcher64/checkpoint/snapshots
     ; overwrite in-place non validé. Le plus concret à lever, mais touche le conteneur de la Boot Policy.
  2. **OS-UUID binding du maître (INCONNU SEPOS, décisif dual-boot)** — si le scellé lie l'OS-UUID, un maître scellé
     sous Linux n'est pas accepté par macOS. Non observable depuis l'AP.
  3. **Acceptation macOS d'une époque Linux-origine (UNTESTED)** — symétrique de Route B verrou 2 (lui OUVERT),
     jamais tenté dans ce sens, + Boot Policy.
- **Pour l'objectif pratique « Touch ID sous Linux sans casser macOS » : le write-back n'est PAS le chemin le moins
  cher.** Route B (`save_ack=0`, enrôler sous macOS → servir l'époque fraîche → matcher sous Linux) garde macOS
  intact **sans aucune écriture xART** et a déjà ouvert verrou 1 (fraîcheur) + verrou 2 (acceptation). Le write-back
  cohérent ne devient indispensable que si l'on veut **enrôler nativement** (SAVE obligatoire) tout en **préservant
  macOS** — un objectif plus ambitieux, et le plus exposé aux 3 verrous.

**En une phrase pour Albert** : *tu as raison — avancer le compteur est le régime normal (macOS le fait à chaque
boot et survit, on l'a vu en RO), et nos casses viennent de la désync ; on sait déjà faire « SAVE → persist cohérent
→ reboot accepté » pour Linux. Mais réécrire le `.gl` de macOS depuis Linux de façon cohérente/atomique se heurte à
trois murs empilés — l'écriture APFS (aucun outil public, risque de corrompre le conteneur de boot policy), le
possible binding OS-UUID du maître (inconnu, interne SEP), et le fait que macOS n'a jamais été testé pour accepter
une époque scellée sous Linux. Faisable « peut-être », garanti « non » ; et pour juste matcher (sans enrôler
nativement), Route B en `save_ack=0` garde macOS intact sans toucher au `.gl`.*

---

## 5. Expérience minimale pour valider — SANS RISQUE d'abord, écriture gatée ensuite

### Étape A — NO-RISK, haute valeur (lecture seule, à faire en premier)
**Diff `.gl` à travers deux boots macOS propres** (confirme « advance = normal » sur CE matériel et cartographie ce
qu'un write-back devrait toucher) :
1. Albert boote macOS normalement, reboote macOS normalement (2 boots propres, aucun run natif entre).
2. RO-lire le `.gl` **avant** et **après** (`tools/dump_apfs_ro.py`, `pread O_RDONLY` sur `/dev/nvme0n1p1` ; déjà
   outillé, `native-gl-read-no-proxy`). SHA de chaque dump.
3. Parser (`driver/sepreplay/xart.py parse_coffre`) et **differ slot par slot** : quels slots changent (les 2
   maîtres ? quels lockers ?), les longueurs, le **u16 @ +0x1a** (évolue-t-il ? corrélé à quoi ?), et vérifier que
   le **CRC32** de chaque charge reste cohérent.
- **Attendu si Albert a raison** : masters + un sous-ensemble de lockers changent à chaque boot, macOS reste
  bootable, CRC32 recalculables. ⇒ confirme le modèle **et** donne la carte exacte (quels slots/atomicité) qu'un
  write-back cohérent devrait reproduire. **Zéro écriture SEP, zéro écriture disque, zéro doigt.**
- **Bonus NO-RISK** : comparer aussi deux époques déjà capturées (L4 vs L5) pour re-confirmer (`catacombe-epoque-coherence`).

### Étape B — NO-RISK (lecture), lever un trou d'emballage
Depuis les dumps A, **déterminer empiriquement le rôle du u16 @ +0x1a** (le seul champ d'en-tête inconnu) : est-il
constant par slot, dérivé de la charge, un compteur ? Sans cela, aucun write-back byte-correct n'est possible.
(Écarte/confirme les variantes déjà testées — `gigalocker.md`.)

### Étape C — GATÉE go-Albert + filet DFU (la seule qui teste vraiment le write-back ; destructive potentielle)
Uniquement si A+B donnent une carte nette, et **après** backup `.gl` (RO) + image LUKS + DFU/IPSW prêts
(`j33_savemaster_design.md §4`) : un run natif **ciblé** `allow_xart_save_ack=1` qui (1) capture le B du SAVE, (2)
l'écrit dans le `.gl` au bon slot (CRC32 + u16 corrects + atomicité du tuple), puis (3) **tentative de boot macOS**.
- **Succès** = macOS boote → **write-back cohérent PROUVÉ** → enrôlement natif non destructif devient plausible.
- **Échec** = macOS ne boote pas → la désync persiste (probablement verrou (a) APFS, (b) OS-UUID, ou (c) acceptation)
  → DFU restore, et on retombe sur Route B `save_ack=0`.
- ⚠️ **Classe d'écriture NEUVE + 1er run neuf → go explicite d'Albert** (ligne rouge « Écriture SEP ») ; power-cycle
  = Albert. L'étape A/B n'a **aucune** de ces contraintes et doit être épuisée d'abord (chercher dans le repo avant
  de « avoir besoin » de capturer : les dumps L4/L5 existent peut-être déjà pour un premier diff).

---

## Sources

**VU (repo)** : `gigalocker.md` (structure `.gl`, blob re-scellé, CRC32 vérifié 12/12) ; `handler_0x13.md §6`
(SAVE à la création/enrôlement, forme requête+ACK) ; `xart_native_policy.md` (politique native, ACK, chaînage J3
n=2) ; `route_b_xart.md` (masters sans UUID, nonce ROM, verrous) ; `incident_voie_c_boot_casse.md` (désync voie C) ;
`j33_savemaster_design.md` (SAVE séquence au match/login) ; mémoires `native-gl-read-no-proxy` (lecture RO `.gl` p1),
`catacombe-epoque-coherence` (époque = tuple cohérent, J34), `routeb-acceptance-test-ready` (J30/L, 0 SAVE,
`save_ack=0`), `xart-advance-is-normal-desync-is-the-break` (cadrage Albert).

**public** : `m1n1/rust/src/apfs.rs:162,330,378` (`VOL_ROLE_XART=0x100`, `rust_read_gigalocker` — **lecture seule**,
pas de writer) ; `m1n1/proxyclient/m1n1/proxyutils.py:428` (`get_gigalocker`) ; `m1n1/proxyclient/m1n1/hw/sep.py`
(boot ROM + découverte seulement, 169 l., zéro xART) ; https://asahilinux.org/docs/platform/security/ (VEK/xART par
volume, « xART prevents replay attacks », KEK/FileVault, « hash recorded in the SEP's Boot Policy ») ;
https://asahilinux.org/docs/hw/soc/sep/ (0x10 xars, 0x13 xarm « manages xARTs, gigalockers and keybags », 0x15 pnon
boot policy) ; https://asahilinux.org/docs/alt/boot-process-guide/ (« currently booted OS identity ») — tous via
`public_linux_state.md §A-§E`. public Asahi **ne documente aucun mécanisme de fraîcheur** (ni compteur monotone, ni
nonce, ni ancre) → la mécanique de désync reste **INCONNUE** côté public.
