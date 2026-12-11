# match_0x191.md — le code d'erreur 0x191 (401) du verdict 0x09, et pourquoi un 0x06 token-less MINIMAL échoue

2026-12-11 — reverseur (Opus 4.8, capstone, hors-ligne, lecture seule). But : trancher si l'échec de la passe
de match native (0x07 `< TAG 0xff`, 0x09 `< TAG 0xff` code **0x191** à OOL+0x10, pas de `match_info_t`) est
**corrigeable** (0x06 mal peuplé) ou un **mur d'autorisation**. SYNTHÈSE de l'existant + re-VU ciblée.
**Protocole / format / sémantique UNIQUEMENT. Aucune clé, aucun secret, aucun jeton, aucun gabarit, aucun octet
d'image extrait : offsets, tailles, rôles, codes de statut seulement.** Rien ici n'est `vérifié` au sens matériel.

Réf. : `match_pass_wire.md` §2/§3-bis, `messages.md` l.1085-1093, `sbio_match.md` §1/§3, `match_pass_sequence.md`,
`d2_gating_verdict.md`. Binaire : `macos/kernel.macho` (fileset 13.7.8, base VA `0xfffffe0000000000`).
Bundles : `com.apple.driver.AppleMesaSEPDriver`, `com.apple.iokit.AppleSEPGenericTransfer`.

## Convention de statut
- **VU** = lu dans le désassemblage de cette session (adresse donnée) ou dans une capture.
- **DÉDUIT** = interprété par recoupement. **INCONNU** = non déterminable depuis ces sources.
- Tout est **`source: kext`** sauf le résultat matériel du jour, repris de la consigne = **`source: trace` (run natif)**.

---

## 0. Fonctions et adresses VU (13.7.8)

| symbole | VA | rôle |
|---|---|---|
| `AppleMesaSEPDriver::handleMatch(bool,IOMesaCaptureData*,bool,bool*,uchar)` | `0x97a1f98` | émet le verdict `0x09` et traite son code de retour |
| `AppleMesaSEPDriver::asyncCaptureHandler(IOTimerEventSource*)` | `0x9785f10` | construit et émet `0x23/0x06/0x65/0x07` ; **gate** l'entrée dans handleMatch |
| `AppleMesaSEPDriver::commandStartMatch(match_init_v1_t*,ulong)` | `0x9790d8c` | charge `_matchFlags` (`this+0x1d70`) depuis le client ; émet `0x27`/`0x25` |
| `AppleMesaSEPDriver::sepTransact(uint,const void*,ulong,void**,ulong*,bool,uint)` | `0x97a5b60` | primitive d'envoi ; **renvoie le code de retour de la transaction GT** |
| `AppleSEPGenericTransfer::transact(uint,const void*,ulong,void**,ulong*,uint)` | `0x9947410` | la transaction GT ; renvoie `[this+0xa8]` (statut) |
| `_gt_handle_generic_transaction` | `0x9945880` | réception ; table de saut sur `TAG∈{0xfc..0xff}` |
| `_gt_read_error` | `0x99457cc` | **handler de `TAG=0xff`** : lit le code d'erreur à **OOL +0x10** |

---

## 1. D'OÙ VIENT 0x191 — mécanique EXACTE (VU, `source: kext`)

**0x191 n'est PAS un littéral du kext.** Scan exhaustif de tous les bundles : l'unique `0x191` dans
`AppleMesaSEPDriver` est `mov w8,#0x191` @`0x97a9758` dans `AppleMesaAccessory::getHIDSerialNumber` (un capteur HID,
**sans rapport** avec le match). Les 181 autres occurrences dans le fileset sont des tailles de tableaux / index,
aucune dans le chemin biométrique. **Donc 0x191 est un code produit par le SEPOS**, pas par l'AP.

Chaîne de propagation du code (VU) :
1. Le SEP répond au `0x09` par un message mailbox **`TAG=0xff`** (réponse d'erreur « out-of-band » de la couche
   GenericTransfer), charge OOL présente.
2. `_gt_handle_generic_transaction@0x9945880` dispatche sur l'octet TAG (`(w1>>8)&0xff − 0xfc`, table @`0x9945ab4`).
   `TAG=0xfc→fd→fe→ff` = index 0→3. **`TAG=0xff` → `_gt_read_error@0x99457cc`.**
3. `_gt_read_error` (VU @`0x99457ec`) : après avoir vérifié `oolBufferSize > 0x1c` (`sizeof(header)`), exécute
   **`ldr w0, [oolBuffer, #0x10]`** et le renvoie. ⇒ **le code d'erreur est le u32 à OOL +0x10 de la réponse SEP.**
   C'est exactement le `0x00000191` observé en run natif (`source: trace`).
4. Ce code remonte dans `[gt+0xa8]` (VU : `transact` fait `ldr w21,[x19,#0xa8]` @`0x9947540`, puis `mov x0,x21`),
   que `sepTransact` renvoie tel quel, et qui devient **`w22`** dans handleMatch (`mov x22,x0` @`0x97a2c60`).

**Conséquence dans handleMatch (VU @`0x97a2c78`+) :**
```
cmp w22, #0x56        ; le SEUL code non nul toléré (cas spécial : pose [captureData+0xd0c]=1, soft-retry)
b.ne  <suite>
...
cbnz w22, <assert err==0>   ; TOUT autre code non nul (dont 0x191) → assert "err == 0" échoue → BAIL
```
Donc pour `w22 = 0x191` : ni 0 (succès) ni 0x56 (soft) ⇒ handleMatch **abandonne immédiatement**, **sans jamais lire
le `match_info_t`** (le parse `cmp [sp+0x68],#0xca2` @`0x97a2ce8` n'est atteint que si `w22==0`). Cohérent avec
l'observation « PAS de match_info_t ».

### Sens de 0x191 : INCONNU exact, mais DOMAINE identifié (DÉDUIT)
Le texte/enum associé à 0x191 est **INCONNU** depuis l'AP (le kext ne mappe aucun code SEP vers un nom ; les seuls
« noMatchReason » nommés — `0x4b/0x4f/0x50/0x51/0x52/0x53/0x5c` — sont fabriqués **côté AP** par
`checkAutoMatchConditions`/`checkAutoMatchLockoutConditions`, `d2_gating_verdict.md` §5, et **ne sont pas** 0x191).

Ce qui EST VU : l'espace de codes du SEP mesa pour ce chemin est **0x1xx**. `asyncCaptureHandler` compare
explicitement le code de retour de l'image à **`0x130` (304)** et **`0x193` (403)** (@`0x9786924`/`0x978692c`), et le
chemin image lit aussi **`0xc9` (201)** (@`0x978729c`). **0x191 (401) est dans le même voisinage que 0x130/0x193/0xc9**
⇒ c'est **très probablement un code du domaine « traitement d'image / match » du SEP mesa**, PAS un code de la famille
ACM/keybag/credential (qui vit ailleurs : EP 0x12, et les raisons AP ci-dessus). **DÉDUIT**, non prouvé.

Note VU sur le classement des codes 0x1xx par macOS (sens de la correction) : `0x130` est traité **sans assert**
(@`0x9786e68` : `0x978af8c`, re-tentative silencieuse → benign) ; `0x193` déclenche l'opcode `0x17` puis l'assert ;
tout autre code image tombe sur l'assert `err==0`. macOS **connaît** donc 0x130/0x193 mais traite les autres (dont
0x191) comme des échecs « ne devrait pas arriver ».

---

## 2. SÉMANTIQUE des bits de `matchFlags` (`0x06 +0x00`) — VU + INCONNU honnête

`matchFlags` du `0x06` est **recopié tel quel** depuis `_matchFlags` (`this+0x1d70`) : VU @`0x9786258`
(`ldr w8,[x19,#0x1d70] ; str w8,[x24]`). `_matchFlags` est lui-même **fourni par le client** (BiometricKit) :
`commandStartMatch` fait `ldr d0,[matchInit] ; str d0,[this+0x1d70]` (@`0x9790eb8`), i.e. `matchFlags`(u32)+`userID`(u32)
viennent du `match_init_v1_t`. En **auto-match** (`commandStartMatch(NULL,0)`), le `str` est sauté et `_matchFlags`
reste **0** (après `clearMatchingContext@0x97a5494`). ⇒ **auto-match ⇒ matchFlags=0, pas de 0x27/0x25** (recoupe les docs).

Masques VU (asserts de `commandStartMatch`, `source: kext`) et noms (asserts) :
`kMatchingFlagMatchForUnlock`, `kMatchingFlagMatchForCredentialSet` ; masques testés `0x01, 0x02, 0x08, 0x10, 0x80`
(asserts de combinaison mutuellement exclusive `(_matchFlags & 0x0X)==0`) ; masque composite `_matchFlags & 0x109`
(bits 0,3,8, @`0x9786370`/`0x9791334`).

| bit (masque) | rôle VU/DÉDUIT | effet sur le `0x06` |
|---|---|---|
| **bit0 `0x01`** | drapeau de type de match (combinaison, `kMatchingFlag…`) — **nom exact ↔ bit INCONNU** | pas d'effet ACM direct ; entre dans `0x109` (logique `postpone`) |
| **bit1 `0x02`** | variante d'armement (chemin `0x27`, inLen 0x3c) | VU @`0x978639c` : copie un bloc « nonce » à `+0x6b/+0x7b` ET (si `[1dac]≠0`) jeton ACM à `+0x97` (sinon 16 o à `+0x83`) |
| bit2 `0x04` | drapeau dérivé (NON ACM) | VU : `ubfx w9,w8,#2,#1 ; strb [this-ctx+0x1bb]` (`commandStartMatch@0x9790ee4`) ; recopié hors `0x06` |
| **bit3 `0x08`** | **= jeton ACM présent** (DÉDUIT fort) | VU @`0x97863f4` : `tbz w8,#3` → écrit `+0x93`=longueur(`[1dac]`) et copie le jeton ACM `[this+0x1d8c]`→`+0x97`. **Et `0x97861ec` : si bit3 posé mais `[1dac]==0` → chemin d'erreur `0x9787018`.** C'est le bit du `0x89`=unlock qui fait la taille `0xa7`. |
| **bit4 `0x10`** | variante d'armement (chemin `0x25`, inLen 0x44) | VU @`0x9786418` : même famille ACM que bit3 |
| **bit7 `0x80`** | drapeau de type de match (combinaison) — **nom exact ↔ bit INCONNU** | pas d'effet ACM direct VU ; présent dans `0x89` |
| bit8 `0x100` | sélection de chemin interne | VU `tbnz w8,#8` (`commandStartMatch@0x97910b8`) ; entre dans `0x109` |
| bit13/bit14 | données annexes / callback | VU : bit14 ⇒ ajoute `[1dd0]` octets à la taille (@`0x978620c`) |

**Point clé VU pour la question token-less :** **seuls bit1 / bit3 / bit4 déclenchent le bloc ACM** (`+0x93`/`+0x97`) et
l'exigence `[1dac]≠0`. **bit0 et bit7 ne portent AUCUN jeton par eux-mêmes** (aucun `str … +0x93/+0x97` sous `tbz #0`
ou `#7` dans la construction du `0x06`). Donc l'hypothèse de la consigne **`matchFlags=0x81` (= `0x89` sans bit3) est
token-less-safe** : elle ne déclenche pas la copie ACM ni l'erreur « longueur ACM nulle ». **Reste INCONNU** (côté SEP)
si bit0+bit7 **seuls** suffisent au SEP pour exécuter un vrai match sans jeton — le binaire AP ne le dit pas.

---

## 3. POURQUOI `0x07` erre avec un `0x06` tout-à-zéro — les champs que le SEP attend VRAIMENT (VU)

`asyncCaptureHandler` **ne met jamais** le `0x06` entièrement à zéro : il le peuple depuis l'objet de capture vivant
(`IOMesaCaptureData`, registre x22) et l'état du device. Carte VU des écritures (offsets dans la charge `0x06`, x24) :

| offset | taille | source VU (addr) | rôle |
|---|---|---|---|
| `+0x00` | u32 | `[this+0x1d70]` @`0x9786258` | **matchFlags** |
| `+0x04` | u8 | calculé @`0x978637c` | **postpone** (=1 si `(matchFlags&0x109)==0` et flags device en cache) |
| `+0x05` | u8 | `[captureData+0x20]` @`0x97864cc` | **chargerOn** |
| `+0x07` | u8 | slot `+0x148`(captureData)==0 @`0x9786358` | **firstImage** |
| `+0x08` | u8 | slot `+0x148`==4 @`0x9786318` | **lastImageEnroll** |
| `+0x09` | u8 | slot `+0x148`==4 @`0x97862d8` (via slot `+0x150`) | **lastImageMatch** |
| `+0x12`/`+0x13` | u8 | `getOperationDeviceState@0xa4481f4`∈{2,3} @`0x9786540` | drapeau d'état device |
| `+0x40` | u64 | `[captureData+0x18]` @`0x9786490` | **handle / id de session** (recopié dans la réponse `0x07` à `+0x44`) |
| `+0x48` | u32 | slot `+0x148`(captureData) @`0x97864c4` | **assessment** |
| `+0x4c` | u8 | slot `+0x158` @`0x978650c` | drapeau session |
| `+0x4d` | u8 | slot `+0x150` @`0x9786290` | drapeau session |
| `+0x4f…` | — | `bioDeviceFromCaptureData@0x97a1484` @`0x9786550` | **biodevice_v1_t** (identité du device, non secret) |
| `+0x67` | u32 | `[this+0x1d74]` @`0x9786254` | `_matchUserID` |
| `+0x7f` | u32 | `[this+0x1dc0]` @`0x9786458` | champ session |
| `+0x93` | u32 | `[this+0x1dac]` (si bit1/3/4) | longueur ACM (**0** sinon) |
| `+0x97…` | ≤0x20 o | `[this+0x1d8c]` (si bit1/3/4) | **jeton ACM** (ABSENT sinon) |

**Taille (en-tête `+0x04 total`) :** base **0x97** (@`0x9786118`) ; **+`[1dac]`** si bit3 ; **+`[1dd0]`** si bit14.

**Diagnostic du run natif (DÉDUIT à partir du VU ci-dessus + `source: trace`) :** un `0x06` « matchFlags=0, tout le
reste 0 » ne fournit **aucun** de ces champs de session. En particulier **`+0x40 handle=0`, `+0x07 firstImage=0`,
`+0x09 lastImageMatch=0`, `+0x48 assessment=0`, `+0x4f biodevice=0`**. Le SEP a bien **accepté l'image** en `0x65`
(transport pur), mais au moment du **traitement** (`0x07`) il ne dispose d'aucun contexte (pas de handle de session, pas
d'indication « image de match ») → il renvoie `TAG=0xff` au lieu de `0xc0`. **C'est la cause racine la plus probable.**

---

## 4. 0x191 EST-IL EN AVAL de l'échec du `0x07` ? — VU : OUI, structurellement

**VU décisif** : dans macOS, le `0x09` **ne part JAMAIS si le `0x07` n'a pas réussi**. `handleMatch` (donc `0x09`) est
appelé **uniquement** depuis `asyncCaptureHandler@0x97876e0`, et ce site est **gardé par le résultat du `0x07`** :
- après le `0x07`, `asyncCaptureHandler` lit `[rép0x07 +0x02]` (le mode) ; la branche qui mène à handleMatch exige
  `[+0x02] == 2` (`cmp w8,#2` @`0x9787448`) puis `[+0x02]−2 < 2` (@`0x97874c4`) = **imageForMatching**. Le handle de
  session `[captureData+0x18]` est alors rechargé dans `[this+0x1cb8]` et passé à handleMatch (@`0x97874d4`).
- si le `0x07` renvoie un code (≠0), `asyncCaptureHandler` part dans le **classeur d'erreurs image** (0x130 → retry
  silencieux ; 0x193 → `0x17` ; autre → assert) et **ne descend pas** vers handleMatch.

Donc macOS **n'aurait jamais émis le `0x09`** dans l'état du run natif (0x07 en erreur). Le pilote natif a forcé le
`0x09` malgré un `0x07` raté → le SEP, n'ayant **aucune image traitée en attente de match**, répond **0x191**.
**Conclusion (VU pour la garde, DÉDUIT pour la causalité exacte du code) : 0x191 est EN AVAL de l'échec du `0x07`,
pas un refus d'autorisation indépendant.** Le voisinage numérique (domaine image/match 0xc9/0x130/0x191/0x193, §1)
renforce que 0x191 n'est pas un code ACM/credential.

> Réserve honnête : « en aval » est **prouvé pour la logique AP** (le gate 0x07→0x09). Que le **code 0x191 lui-même**
> signifie précisément « pas d'image de match traitée » reste **DÉDUIT** (SEPOS illisible). Il reste concevable, mais
> moins probable, que 0x191 soit un refus que le SEP opposerait aussi à un `0x09` précédé d'un `0x07` réussi.

---

## 5. VERDICT

**Le `0x191` est très probablement CORRIGEABLE (0x06 mal peuplé), PAS un mur d'autorisation ACM — à confirmer par un
run.** Faisceau VU convergent : (a) 0x191 vient du SEP via `_gt_read_error` OOL+0x10 (§1) ; (b) il n'est pas de la
famille ACM/keybag (codes AP distincts ; voisinage image 0x1xx, §1) ; (c) le `0x07` a **lui-même** échoué, et macOS
**gate** `0x09` sur un `0x07` réussi « imageForMatching » (§4) ; (d) le `0x06` du run était **vide de tout le contexte
de session** que le kext remplit normalement (§3) ; (e) un match token-less **n'exige pas** de jeton tant que
bit1/3/4 de matchFlags sont à 0 (§2).

### Plus petite modification du `0x06` à tenter (tout VU / dérivable SANS secret)
Peupler les champs de session que `asyncCaptureHandler` écrit, et **viser d'abord à faire réussir le `0x07`**
(`< 0xc0`, `+0x06/+0x07 = 01 01`, `+0x02 = 2`), AVANT d'émettre le `0x09` :
1. **`+0x09 lastImageMatch = 1`** — déclare l'image « de match » (VU : posé par macOS quand la capture est un match).
2. **`+0x07 firstImage = 1`** — première image de la pose (VU).
3. **`+0x40 handle` = l'id de session** repris **de la réponse capteur / du `0x65`** (le SEP le recopie en `0x07 +0x44`,
   `match_pass_wire.md` §3-bis) — **pas un secret**, un handle de session vivant.
4. **`+0x05 chargerOn`**, **`+0x48 assessment`**, **`+0x4c`/`+0x4d`**, **`+0x67`=userID**, **`+0x4f biodevice`** :
   remplir depuis le contexte de capture (valeurs non secrètes ; à défaut, tester 0 pour les drapeaux purs mais
   **handle `+0x40` et `+0x09` sont prioritaires**).
5. **matchFlags `+0x00`** : garder **0** (auto-match, le chemin natif éprouvé) **ou** tester **`0x81`** (= `0x89` sans
   bit3) — token-less-safe (§2). **Ne JAMAIS** poser bit1/3/4 sans jeton (sinon erreur « longueur ACM nulle »,
   chemin `0x9787018`, VU).
6. **total** = **0x97** exactement (pas de bloc ACM).

### L'expérience qui TRANCHE mur vs corrigeable (classe neuve → `pending/` + go Albert)
Émettre la passe avec ce `0x06` peuplé et **observer le `0x07`** :
- `0x07 → < 0xc0` avec `+0x06/+0x07 = 01 01` **puis** `0x09 → match_info_t (0xca2)` ⇒ **le mur est levé** (c'était le
  `0x06`). Verdict dans `+0x00`/`+0x04`.
- `0x07 → < 0xc0` (01 01) **mais** `0x09 → 0x191` ⇒ **là seulement** c'est un refus au niveau `0x09` (mur d'autorisation
  possible) ; rebascule vers l'enrôlement natif / jeton `noLockout` (`d2_gating_verdict.md`).
- `0x07 → < TAG 0xff` encore ⇒ `0x06` toujours mal peuplé (itérer sur handle/flags).

**En une phrase :** 0x191 est un code **SEP** rendu à OOL+0x10 pour un `0x09` émis **sans image de match traitée** (le
`0x06` tout-à-zéro a fait échouer le `0x07` en amont) ; ce n'est, selon tout ce qui est VU, **pas** un mur ACM — la
correction est de **peupler les champs de session du `0x06` (handle + lastImageMatch + firstImage) et de ne lancer le
`0x09` qu'après un `0x07` réussi**.

---

## 6. Points ouverts (honnêtes)
1. **Sens textuel exact de 0x191** : INCONNU (aucun mapping côté AP ; SEPOS non lisible). Classé « domaine image/match »
   par voisinage (0xc9/0x130/0x193), DÉDUIT.
2. **Causalité stricte** : « 0x191 = pas d'image de match traitée » est DÉDUIT. Le run décisif (§5) le confirme ou non.
3. **matchFlags bit0/bit7 seuls** suffisent-ils au SEP pour un vrai match sans jeton ? INCONNU (côté SEP). La voie la
   plus sûre reste l'auto-match (matchFlags=0) peuplé en champs de session.
4. **D2 (gating keybag)** reste ouvert indépendamment (`d2_gating_verdict.md`) : même avec un `0x06` correct, un `0x09`
   réussi suppose un gabarit lié à l'uid côté SEP (catacombe, `match_pass_sequence.md` §6.4).
5. Rien ici n'est `vérifié` natif : le `0x06` peuplé + `0x09` après `0x07` réussi = **classe neuve → `pending/` + go
   d'Albert** avant tout envoi.
