# match_relay_spec — la passe de match EP 0x08 « unlock » : spec fil + proposition de Step pour sbio_gate.rs

2026-12-10 — reverseur (Opus 4.8). But : donner au driver la **spec message-par-message** de la passe de match
Touch ID « déverrouillage » (auto-match, sans acmContext), et la **proposition exacte de Step** à ajouter au relais
noyau (`driver/rust/sep-proto/src/sbio_gate.rs`) pour l'émettre — **classe d'écriture NEUVE** ⇒ `pending/` + go Albert.

**Protocole / séquence / format UNIQUEMENT. Aucune clé, aucun secret, aucune donnée biométrique, aucune image, aucun
gabarit extrait. Rien n'est envoyé au matériel ici. Aucune copie de code Apple : le driver se code depuis cette doc.**

## Convention de statut
- **VU** = lu octet-près dans une capture (fichier OOL `…/sep.log.ool/NNNNNN_08_{A,B}.bin`, en-tête `gt_packet` 0x1c
  décodé) ou dans le désassemblage (adresse). Statut le plus fort de ce doc.
- **hypothèse** = interprété. Les **noms d'opérations** sont tous `source: kext` (hypothèse). Le **format fil**,
  l'**ordre** et les **tailles** sont VU en trace.
- **INDÉTERMINÉ** = ne peut pas être levé hors-ligne (nécessite une écriture SEP / un doigt).
- Rien ici n'est `vérifié` au sens matériel (aucune passe de match n'a tourné hors macOS).

## Sources (lecture seule)
- **ENR** = `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll/` (HV macOS **13.7.8** = la version EXACTE du SEP
  piloté en natif ; compte « anjali » uid **502 = 0x1f6**). Fenêtres `marks.txt` : `06_touchid_unlock` (succès, n=30),
  `07_touchid_refus` (5 refus, n=124). **Source primaire, byte-exact** (en-têtes `gt_packet` relus ce jour).
- **kext** = `AppleMesaSEPDriver` (`asyncCaptureHandler` 0x9778d90/0x9785f10, `handleMatch` 0x9794da4,
  `commandStartMatch` 0x9783c0c) + `AppleSEPGenericTransfer` (fragmentation). Détail dans `docs/sbio_match.md`.
- Consolide `docs/match_pass_sequence.md`, `docs/sbio_match.md`, `docs/sbio_sequence.md` §3, `docs/j31_plan.md` §4,
  `driver/rust/sep-proto/src/bio.rs` (modèle offline), `…/sbio_gate.rs` (Step), `…/daemon.rs` (INIT_SEQUENCE).
- Constantes GT (`driver/rust/sep-proto/src/gt.rs`, VU) : `OOL_HDR=0x1c`, `OOL_PAGE=0x4000`,
  `OOL_MAX_CHUNK=0x3fe4`, `SLICE_LEN=0x980`, `TAG_FC/FD/FE/FF=0xfc/0xfd/0xfe/0xff`.

## Rappel format fil (vérifié ailleurs)
Une commande sbio = une transaction mailbox **`EP=0x08 TAG=0xfc`** (PARAM=0, DATA=0). **L'opcode n'est PAS dans le mot
mailbox** : il est dans le champ **TYPE** du mot ET recopié à **`+0x14`** de l'en-tête `gt_packet` (0x1c o) du buffer OOL.
Buffer **A** = AP→SEP, buffer **B** = SEP→AP. En-tête `gt_packet` (VU) : `+0x00 kind=1`, `+0x04 total`, `+0x08 offset`,
`+0x0c flags`, `+0x14 opcode`, `+0x18 len(fragment)`, `+0x1c payload`. Gros transfert : fragmenté `TAG=0xfc` (frag 0,
`DATA=0`) puis `TAG=0xfd` (frag k, `DATA=k<<16`) ; le SEP réclame le fragment suivant par `< TAG=0xfe` (`DATA=(k-1)<<16`).

---

## 1. La passe de match, message par message — VU byte-exact (ENR `06_touchid_unlock`, uid 0x1f6)

Chaque octet de longueur ci-dessous est lu dans l'en-tête `gt_packet` des fichiers OOL cités (relus 2026-12-10).
**Tout opcode est dans TYPE (mot mailbox) ET recopié à `+0x14` de l'en-tête OOL.** Un succès = UNE passe.

| # | sens | TYPE (op) | nom kext (hyp.) | A (AP→SEP) `gt_packet.total` | B (SEP→AP) `total` | fichiers OOL (VU) | statut |
|---|---|---|---|---|---|---|---|
| 1 | `>` | **0x23** | asyncCapture (début tentative) | **0** (vide) | 0 | `004397_08_A` (tot=0,op=0x23,len=0) / `004398_08_B` | VU |
| 2 | `>` | **0x06** | imageProcessingParams | **0xa7** | 0 | `004399_08_A` (tot=0xa7,op=0x06,len=0xa7) / `004400_08_B` (vide) | VU len ; **payload = D6, origine non lue** |
| 3 | `>` | **0x65** | image (frag 0) | **0x7200**, frag `TAG=0xfc`, len frag **0x3fe4** | — | `004401_08_A` (tot=0x7200,op=0x65,off=0,len=0x3fe4) | VU |
| 3a| `<` | 0x65 | SEP réclame la suite | — | `TAG=0xfe` | `004402_08_B` | VU |
| 3b| `>` | **0x65** | image (frag 1) | **0x7200**, frag `TAG=0xfd` (`DATA=1<<16`), len frag **0x321c** | — | `004403_08_A` | VU |
| 3r| `<` | 0x65 | ACK transfert complet | — | `TAG=0xfc` (vide) | `004404_08_B` | VU |
| 4 | `>` | **0x07** | imageResult | **0** (vide) | **0xc0** | `004405_08_A` (tot=0,op=0x07) / `004406_08_B` (tot=0xc0,op=0x07,len=0xc0) | VU |
| 5 | `>` | **0x28** | cacheCaptureData | **0** (vide) | *(spéciale)* | `004407_08_A` (tot=0,op=0x28) / `004408_08_B` : réponse `TAG=0xff`, OOL **dégénéré** (`+0x00 kind=0`, DATA=0x16) | VU |
| 6 | `>` | **0x09** | handleMatch — **VERDICT** | **0** (vide) | **0xca2** | `004409_08_A` (tot=0,op=0x09) ; verdict dans B tot=0xca2 (voir §1bis) | VU |
| — | `<` | notif keybag | ouverture keybag -502 | — (**EP 0x12**) | — | `< EP=0x12 TAG=0x00 … DATA=0xfffffe0a` | VU (déclenché par succès) |
| 7 | `>` | **0x1f** | cacheMatchPolicy | **0** (vide) | **2** (`05 05`) | `004419_08_A` / `004420_08_B` (tot=2) | VU |
| 8 | `>` | **0x22** | kEnableBgOpsUpdate (fin tentative) | **0** (vide) | 0 | `004421_08_A` / `004422_08_B` | VU |
| 9 | `>` | **0x0b** | commandCancel (fin d'**opération**) | **0** (vide) | 0 | `004423_08_A` / `004424_08_B` | VU — **1× par opération** |
| 10| `>` | **0x70** | SaveBioLockoutRecord | **0** (vide) | **0x7e** | `004425_08_A` (tot=0,op=0x70) / `004449_08_B` (tot=0x7e,op=0x70,len=0x7e) — blob `HRLB` à persister côté AP | VU |
| — | `<` | notif template | « template list » | — | — | `< TAG=0x03 TYPE=0x00` → réveille 0x21 | VU |
| 11| `>` | **0x21** | checkBgOpsResult | **0** (vide) | **0xc8e** | `004452_08_A` / `004453_08_B` (tot=0xc8e) | VU |

**Chaîne fil (succès, VU) :**
```
[doigt] 0x23 → 0x06 → 0x65(fc,0x3fe4) →⟨fe⟩→ 0x65(fd,0x321c) →⟨fc⟩ → 0x07 → 0x28 → 0x09(VERDICT uid=0x1f6)
        → [notif EP0x12 TAG=0x00 fffffe0a : keybag OUVERT] → 0x1f → 0x22 → 0x0b → 0x70
        → [notif TAG=0x03 : template list] → 0x21
```
**Avant la fenêtre (bruit de fond, VU) :** `> 0x2b` (cacheProtectedConfig, A=4 → B=0x20, `004267/004268`). **Absents
(VU négatif 3/3) : `0x27`/`0x25`** (commandStartMatch/acmContext) — l'unlock-par-touch est l'**auto-match**, SANS
acmContext. Leur apparition dans un unlock = anomalie (ne pas les émettre). `0x1e` (13.5) absent lui aussi (voir §4).

### 1bis. Où arrive exactement le `match_info_t` (nuance VU à lever sur matériel)
- **Refus (VU `07_touchid_refus`)** : le `match_info_t` (0xca2) arrive **directement** dans la réponse 0x09 :
  `< TAG=0xfc TYPE=0x09 tot=0xca2 verdict=0xffffffff` (`004900/004929/004958/004987_08_B`).
- **Succès (VU `06_touchid_unlock`)** : la réponse 0x09 elle-même est `< TAG=0xfc TYPE=0x09` **vide** (`tot=?`), et le
  `match_info_t` 0xca2 (verdict=**0x1f6**, ident=`6013addaf73f4aca8f8ef4ac38b968d5`) arrive dans une trame voisine que
  l'outil étiquette `< TAG=0x01 TYPE=0x08 tot=0xca2` (`004415_08_B`). **INDÉTERMINÉ (hypothèse)** : au succès le verdict
  semble porté par une **notification** (TAG 0x01) plutôt que par l'ACK 0x09 direct. Le driver doit donc **lire le
  `match_info_t` 0xca2 sur les deux chemins** (réponse 0x09 TAG 0xfc *ou* notif TAG 0x01 qui suit immédiatement le 0x09),
  et classer par `+0x00`. À confirmer sur matériel (quel frame exact porte 0xca2 au succès).

### 1ter. Format du verdict `match_info_t` (0xca2 o, VU ; parser `bio::parse_verdict`)
- `+0x00` u32 = **uid** du compte au **succès** (ici `0x1f6`) / **`0xffffffff`** au **refus**. VU.
- `+0x04` 16 o = **id gabarit** du doigt reconnu au succès (ici `6013…68d5`) / **zéros** au refus. VU.
- Le reste (~0xc8a o) = métadonnées d'image : **non décodé, à NE PAS décoder**. Seuls `+0x00` et `+0x04` sont utiles.
- NB : `bio::UID_MATCH = 0x1f5` (compte natif 501) ; l'ENR montre 0x1f6 (compte 502). Le driver compare à **l'uid natif**
  attendu, pas à une constante figée.

---

## 2. La passe de match — REFUS (VU `07_touchid_refus`, 5 tentatives)

Même capture. **La passe se RÉPÈTE** (5× ici), le **SEP** décidant le nombre de tentatives (pas un compteur AP), puis
`0x0b` clôt l'opération **une seule fois** à la fin.

**Une tentative refusée (VU) :** `0x23 → 0x06 → 0x65(fc) →⟨fe⟩→ 0x65(fd) → [0x07 0x28] → 0x09(verdict=0xffffffff) →
0x1f → 0x22 → 0x70 → 0x21`, puis la tentative suivante repart à `0x23`. Après la 5e : rafale de notifs
`< TAG=0x01` puis **`> 0x0b`** (`005026_08_A`) = fin d'opération. **Aucune** notif keybag `TAG=0x00 fffffe0a` : le
keybag **reste fermé**.

**Différences SUCCÈS vs REFUS (importantes pour le pilotage) :**
- **`0x0b`** = 1× par **opération** (succès : juste après 0x09 ; refus : seulement après la dernière tentative).
- **`0x70` + `0x21`** = à **chaque** tentative (succès comme refus).
- Succès = **1** verdict 0x09 ; refus = **N** verdicts 0x09 (retries décidés par le SEP).
- Au succès le keybag -502 s'ouvre (notif EP 0x12 TAG 0x00) ; au refus, non.

---

## 3. D'où vient l'IMAGE du doigt pour le 0x65 (chemin d'acquisition)

Deux segments, à ne pas confondre (détail `docs/sbio_match.md` §4, `docs/sensor_hw.md`) :

1. **Capteur → AP (SPI/DMA)** : l'image brute est lue sur le bus **SPI** du capteur Touch ID (nœud ADT `biosensor,mesa`,
   enfant d'un contrôleur `spi` de l'AP ; `spi2` sur M1, **non confirmé sur t6001** — candidats spi2/spi4). macOS lit par
   **DMA via le coprocesseur SIO** (canaux **0x18 émission / 0x19 réception**, VU C17-C19). Au doigt posé (VU C20, `vérifié
   macOS` 7/7) : la réponse d'état `0x10` annonce **0x7200 octets** en attente, l'AP les lit par trame `0x13` (puis
   réception de 0x7200 : `80 52 … 3a …`, **12 tranches de 0x980** = `SLICE_LEN`), et pousse **la 1re image de la pose**
   telle quelle au SEP dans `> 0x65`. 27 images lues pour 7 envoyées (les suivantes ne vont pas au SEP).
   **L'image est chiffrée capteur↔SEP, fraîche à chaque capture** ⇒ **pas un rejeu d'octets** : relais vivant obligatoire.
2. **AP → SEP (mailbox EP 0x08, 0x65)** : l'image lue est soumise par `sepTransact(op=0x65, ptr, len)` — passage par le
   cadre OOL `gt_packet`, **PAS de DMA SEP dédié**. 0x7200 > une page OOL ⇒ **fragmentation GT** `fc`/`fd` (VU : 2
   fragments 0x3fe4 + 0x321c ; les 12×0x980 sont le découpage **SPI**, distinct des 0x3fe4 du **transport GT**).

**Déjà vérifié natif (lecture seule / m1n1) :**
- Init capteur + key exchange **n=5** (route native) : `0x73 → 0x17 0x15 0x16 0x42 0x18 0x5f …` acceptés après scellement
  xART frais (`docs/sbio_sequence.md`, `daemon::INIT_SEQUENCE[1..35]`, relais `RELAY_SEQUENCE` builté/éprouvé).
- Allumage capteur + lecture identité (`0x70`) + état (`0x10`) **sans macOS** (`tools/mesa_hello.sh`, vérifié) ; broche
  IRQ gpio0 195 = « donnée prête » (vérifié 3 passes).

**Reste à câbler (INDÉTERMINÉ hors matériel) :**
- La **lecture DMA SIO de l'image** (0x7200) côté Linux (`apple-sio`) : canaux/descripteurs non prouvés sur t6001 ; le
  mode PIO/FIFO suffit-il pour ~0x7200 o/capture (fréquence, taille FIFO non lues) — non tranché.
- Le **0x65 lui-même exige un doigt vivant** (image fraîche chiffrée) = **EXPÉRIENCE HUMAINE**.
- Le **0x06 (D6)** : payload `_lastImageProcessingParams` (0xa7 o) partiellement VU (`+0x00=0x89`, nonce 16 o par-lock à
  `+0x97`) mais **origine non lue** ⇒ on ne sait pas fabriquer un 0x06 valide nativement. **BLOQUEUR.**

---

## 4. Liste « connus » pour la porte fail-closed (sinon stop sur du bénin)

Tous VU (ENR), tous bénins — à inscrire comme « connus » d'une porte fail-closed (règle « protocole complet avant de
répondre ») :

| op / trame | sens | rôle | note fail-closed |
|---|---|---|---|
| **0x1f** | `>` | cacheMatchPolicy (B=2, `05 05`) | après chaque 0x09 |
| **0x22** | `>` | kEnableBgOpsUpdate (vide) | fin de tentative |
| **0x0b** | `>` | commandCancel (vide) | **1× par opération** — ne pas traiter en « inconnu » |
| **0x70** | `>` | SaveBioLockoutRecord (A vide → B=0x7e `HRLB`) | par tentative ; l'AP lit/persiste le blob |
| **0x21** | `>` | checkBgOpsResult (B=0xc8e) | déclenché par la notif `< TAG=0x03` |
| **0x28** | `>` | cacheCaptureData (A **vide** en unlock) | réponse **spéciale `TAG=0xff`**, OOL dégénéré (kind=0) — bénin, ne pas confondre avec erreur |
| notif `< TAG=0x01` | `<` | lockState keybag (EP 0x08 et EP 0x12) | état, pas une erreur |
| notif `< TAG=0x03` | `<` | « template list » | déclenche 0x21 |
| notif `< EP=0x12 TAG=0x00 fffffe0a` | `<` | ouverture keybag (succès) | présent au succès, absent au refus |
| frag `< TAG=0xfe` (sur 0x65) | `<` | « envoie le fragment suivant » | mécanique GT |
| **0x1e** | `>` | handleMatch étape **(13.5 uniquement)** | **garder en « connu », NE PAS émettre** (13.7.8 utilise 0x28, pas 0x1e) |

**Piège de version (VU)** : en **13.7.8** (ENR, la cible native) la passe est `…0x07 → 0x28 → 0x09…` (**pas** de 0x1e) ;
en **13.5** (C11/C20) c'était `…0x07 → [0x1e] → 0x09…`. Piloter selon 13.7.8 ; garder 0x1e « connu » sans l'émettre.

---

## 5. Proposition de changements à `sbio_gate.rs` (classe NEUVE — NON écrit, go Albert requis au run)

### 5.1 Pourquoi un nouveau bloc gardé et PAS une extension linéaire de `RELAY_SEQUENCE`
`RELAY_SEQUENCE` (34 Step = `INIT_SEQUENCE[1..35]`) est une séquence **linéaire, à usage unique, chaque opcode à son
rang**. La passe de match ne rentre pas dans ce moule :
1. elle **boucle** : 1 passe au succès, **N** passes au refus (le SEP décide), avec ré-entrée à `0x23` ;
2. le `0x65` transporte une **image vivante** (longueur dynamique ~0x7200, **opaque** — ni fixe ni épinglable par CRC,
   contrairement au `0x5b`/`0x6d`), donc `frag_in` **sans** `cmd_fixed`/CRC ;
3. le `0x06` a un payload **UNKNOWN (D6)** : il ne peut être ni fixé ni fabriqué aujourd'hui → la porte doit **refuser**
   tant qu'un fournisseur de 0x06 résolu n'existe pas (fail-closed).

⇒ On calque le **modèle `check_catacomb` / `ENROLL_PROBE`** déjà en place : un **tableau `MATCH_PASS: [Step; N]`** + une
**fonction de garde `check_match(...)`** dédiée, sous un **nouveau paramètre noyau `allow_sbio_match`** (exigeant
`allow_sbio_params=3`, `allow_sbio_relay=1`, `allow_sbio_bio=0`, et un gabarit chargé via `allow_catacomb`). Aucune
ligne de `RELAY_SEQUENCE` n'est touchée.

### 5.2 Les Step proposés (per-attempt, ordre strict 13.7.8)
Rappel du type (VU `sbio_gate.rs`) : `Step { op, name, cmd_len, cmd_fixed: Option<&[u8]>, frag_in, reply_min, reply_max }`.
Tailles toutes **VU §1**. `cmd_fixed: Some(&[])` = payload vide épinglé ; `None` = opaque/relayé.

```
// --- MATCH-PASS (allow_sbio_match=1), docs/match_relay_spec.md — CLASSE NEUVE, go Albert au run ---------------
// Une TENTATIVE de match (13.7.8). Émise en boucle : ré-entrée à l'indice 0 tant que l'opération est ouverte ;
// 0x0b clôt l'opération (1×). Le SEP décide succès(1)/refus(N) via le verdict 0x09 (+0x00).
pub static MATCH_PASS: [Step; 9] = [
    //            op    name                 cmd_len  cmd_fixed       frag_in  (reply_min, reply_max)
    step(0x23, "matchStart",          0,      Some(&[]),            (0, 0)),        // VU A=0, B=0
    MATCH_PARAMS_06,   // 0x06 imageProcessingParams : cmd_len 0xa7, cmd_fixed None (D6 UNKNOWN), reply (0,0)
    MATCH_IMAGE_65,    // 0x65 image : frag_in=true, cmd opaque (image vivante ~0x7200), reply (0,0) ACK fc
    step(0x07, "imageResult",         0,      Some(&[]),            (0xc0, 0xc0)),  // VU B=0xc0, lire +0x02 = 01 01
    MATCH_CACHE_28,    // 0x28 cacheCaptureData : cmd_len 0, Some(&[]), réponse SPÉCIALE TAG 0xff (OOL kind=0) — voir note
    step(0x09, "handleMatch",         0,      Some(&[]),            (0xca2, 0xca2)),// VU VERDICT match_info_t
    step(0x1f, "cacheMatchPolicy",    0,      Some(&[]),            (2, 2)),        // VU B=2 (05 05)
    step(0x22, "enableBgOps",         0,      Some(&[]),            (0, 0)),        // VU fin de tentative
    step(0x70, "saveBioLockout",      0,      Some(&[]),            (0x7e, 0x7e)),  // VU B=0x7e blob HRLB (à persister)
];
// Clôture d'opération (1×), et tail déclenché par notif :
//   0x0b "commandCancel"   cmd_len 0, Some(&[]), (0,0)            — émis 1× (après succès, ou après dernier refus)
//   0x21 "checkBgOpsResult" cmd_len 0, Some(&[]), (0xc8e, 0xc8e)  — émis APRÈS la notif < TAG=0x03, pas en aveugle
```
Deux Step « à part » (comme `LOAD_CATACOMB`/`ENROLL_PROBE` le sont déjà), à déclarer en `static` plutôt qu'avec le
constructeur `step()` car ils dérogent au cas général :

- **`MATCH_IMAGE_65`** : `Step { op: 0x65, name: "image", cmd_len: 0 /* inutilisé */, cmd_fixed: None, frag_in: true,
  reply_min: 0, reply_max: 0 }`. Fragmentation AP→SEP **réutilise le chemin prouvé `0x5b`/`0x6d`** (`fragment_header`,
  `cmd_frags`), mais **sans** épinglage CRC : la longueur est celle **relayée du capteur** (bornée `<= MAX_CMD_IN` et
  `<= CALIB_FRAGS` fragments ; 0x7200 ⇒ 2 fragments). Garde dédiée `check_match_image(len)` : refuse si `len == 0`,
  `len > MAX_CMD_IN`, ou nombre de fragments hors borne. **L'opacité est assumée (image vivante, non rejouable).**
- **`MATCH_PARAMS_06`** : `Step { op: 0x06, name: "imageProcessingParams", cmd_len: 0xa7, cmd_fixed: None, frag_in:
  false, reply_min: 0, reply_max: 0 }`. **BLOQUEUR D6** : tant que l'origine de `_lastImageProcessingParams` n'est pas
  résolue, la garde `check_match` **REFUSE** ce Step (pas de payload à épingler, pas de fournisseur fiable) ⇒ la passe
  entière reste **non émissible** (fail-closed). Documenté comme tel ; pas de valeur inventée.
- **`MATCH_CACHE_28`** : `Step { op: 0x28, name: "cacheCaptureData", cmd_len: 0, cmd_fixed: Some(&[]), frag_in: false,
  reply_min: 0, reply_max: 0 }`. Sa réponse est **spéciale** (`< TAG=0xff`, OOL dégénéré `kind=0`) : `check_fragment`
  ne doit pas la traiter comme un fragment GT normal ⇒ un chemin « accepter TAG 0xff vide sur 0x28 » (comme le
  `KIND_SPONT`/snapshot déjà en place), bénin.

### 5.3 La garde `check_match` (esquisse, fail-closed)
Analogue à `check_catacomb` / la branche bio de `check_next` :
- admise **uniquement** quand `limit == LIMIT_PASS2`, 2e passe finie, `allow_sbio_match=1`, et gabarit chargé ;
- suit `MATCH_PASS[pos]` **dans l'ordre** ; `pos` boucle de 0 à 8 puis revient à 0 (nouvelle tentative) tant que
  l'opération est ouverte ; `0x0b` autorisé 1× pour clore ; `0x21` seulement après qu'une notif `< TAG=0x03` a été vue ;
- `op` doit égaler `MATCH_PASS[pos].op` ; longueurs exactes (sauf 0x65/0x06, voir §5.2) ;
- **refuse `0x27`/`0x25`** (anomalie auto-match), **refuse `0x1e`** en émission (connu mais 13.5) ;
- tout opcode/réponse hors liste → **STOP** avant tout envoi.

### 5.4 Côté `sbiod` (userspace) — rappel du flux, pas de code
Pousser chaque Step au bon rang ; pour 0x65, fournir l'image **lue vivante** sur SPI/SIO (pas un rejeu) ; lire le
verdict 0x09 (0xca2) sur les **deux** chemins (§1bis) et classer par `+0x00` ; persister le `HRLB` du 0x70 ; consommer
la notif keybag EP 0x12 `TAG=0x00 fffffe0a` au succès. Garde : à la 1re déviation (fragment/ACK/longueur/opcode) → Halt.

### 5.5 Nouveau paramètre noyau (proposé)
`allow_sbio_match: u32` — `0` (défaut) = rien ; `1` = après la 2e passe + catacombe importée, admettre la boucle
`MATCH_PASS` ci-dessus, chaque opcode à son rang, image 0x65 relayée vivante, **0x06 refusé tant que D6 non résolu**.
Exige `allow_sbio_params=3`, `allow_sbio_relay=1`, `allow_sbio_bio=0`, `allow_catacomb=1`, `allow_sks=0`. Jamais
combiné à un autre niveau bio. **CLASSE NEUVE : 1er run = go Albert ; doigt = session humaine ; power-cycle = Albert.**

---

## 6. Points encore INDÉTERMINÉS (à lever sur matériel)
1. **D6 (`0x06`, 0xa7 o)** — origine `_lastImageProcessingParams` non lue ⇒ on ne sait pas fabriquer un 0x06 valide.
   **Bloqueur absolu** de la passe native. Reverse Mesa plus profond, ou capture d'un 0x06 réutilisable (nonce par-lock ⇒
   probablement non rejouable). **La passe reste non émissible tant que D6 n'est pas levé.**
2. **Image `0x65`** — exige un **doigt vivant** + le capteur configuré par le SEP (dialogue chiffré) ; et la lecture DMA
   SIO de 0x7200 o côté Linux (apple-sio) non prouvée sur t6001. = EXPÉRIENCE HUMAINE + câblage transport.
3. **Frame porteur du verdict au succès (§1bis)** — réponse 0x09 TAG 0xfc vide vs notif TAG 0x01 portant 0xca2. Lire les
   deux ; à confirmer sur matériel.
4. **D2 (gating keybag)** — le match part keybag verrouillé, c'est le verdict positif qui l'ouvre (VU). Le SEP
   accepterait-il un 0x09 injecté sans gabarit lié / keybag autorisé ? Non lisible hors écriture (recadré J31 : vrai
   verrou natif = absence d'enrôlement lié, `gate = bit2=0 ET gabarits>0`). Tranchable par le test actif `j31_plan.md` §5.
5. **Prérequis gabarit** — un match suppose un gabarit chargé (`0x6d LoadCatacomb`) ⇒ enrôlement préalable (Route B =
   catacombe macOS, ou Route native = enrôlement token-less, `j31_plan.md` §1). Hors scope de cette passe.
6. **`match_info_t` au-delà de `+0x00`/`+0x04`** — non décodé, à NE PAS décoder (métadonnées d'image).
