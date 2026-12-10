# Source du gabarit au MATCH : catacombe LTFC (0x6d) ou master xART ?

2026-12-10 — reverseur (Opus 4.8, ALARM, hors-ligne, lecture seule). **Question unique** : pour un MATCH Touch ID
(pas un enrôlement) après un reboot, l'accès du verdict `0x09` (handleMatch, EP 0x08) au **gabarit enrôlé**
dépend-il d'un **import catacombe `0x6d`** préalable par le démon biométrie, OU le SEP détient-il déjà le gabarit
via l'**état xART chargé** (masters + lockers, EP 0x13) ? Autrement dit : servir l'époque xART SANS la catacombe
LTFC suffit-il pour qu'un match réussisse ?

**Protocole / séquence / format UNIQUEMENT. Aucune clé, aucun secret, aucune donnée biométrique extraite. Aucun code
Apple copié.** Conventions : **VU** = lu directement dans une trace (`source: trace`, fichier+ts/offset) ou au
désassemblage (`source: kext`, adresse) ; **hypothèse**/**DÉDUIT** = interprété ; **INDÉTERMINÉ** = non tranchable
hors-ligne. **Rien ici n'est `vérifié`** au sens matériel (je suis hors-ligne).

Sources : `macos/kernel.macho` (fileset 13.7.8, bundle `AppleMesaSEPDriver`) ; trace HV
`traces/20261206-015145_hv-13_7_8-2nd-finger/` (boot invité frais, compte uid 502 AVEC doigt #1 déjà enrôlé à la
session précédente — c'est le cas « match après reboot » recherché). Recoupe `reuse_enrolement_index.md §Q1`,
`pivot_match_macos.md §2`, `handler_0x13.md §6`, `d2_gating_verdict.md`, `catacombe_0x6c_0x6d.md`.

---

## VERDICT : **catacombe-requise**

Servir l'époque xART (masters + lockers via EP 0x13) **SANS** la catacombe LTFC **ne suffit PAS**. Le gabarit que
`handleMatch`/`0x09` compare à l'image du doigt est **chargé dans le SEP par l'import catacombe `0x6d`** (EP 0x08),
pas restauré par le FETCH xART. Preuve principale = l'**ordre observé au boot** : le FETCH xART complet ne déclenche
**aucune** notification « gabarits présents », tandis que l'import `0x6d` en déclenche une immédiatement.

**Statut : VU (trace + kext), convergent, mais NON `vérifié` matériel.** C'est l'implication critique pour la Route B
de l'époque L : la catacombe L vit sur le volume Data chiffré (illisible depuis Linux) ⇒ sans elle, le master seul ne
rend pas le match jouable (voir §5).

---

## 1. Preuve décisive (trace) — l'ordre au boot sépare xART et catacombe

Boot frais de `…2nd-finger` (ts relatifs, `sep.log`), compte uid 502 avec doigt #1 enrôlé la session d'avant. Deux
phases distinctes, **séparées de ~21 s** :

### Phase A — FETCH xART (EP 0x13), ts 316.7 → 324.9 : AUCUNE notif gabarit
`source: trace` (`…2nd-finger/sep.log`) :
- Le SEP FETCH ses masters (TYPE 0x00) et lockers (TYPE 0x05→0x00), **tous SERVIS non vides** (ex. L `> EP=0x13 TAG=0x03
  TYPE=0x00 PARAM=0x64 DATA=0x103`, lockers `PARAM=0xc9 DATA=0x10a`, etc.). **ZÉRO SAVE 0x01/0x06** → époque jugée
  courante, restaurée telle quelle (chaînage).
- **VU négatif décisif** : sur toute la phase A (et jusqu'à l'import catacombe), **0 occurrence** de
  `< EP=0x08 TAG=0x02` (notif « gabarits ») et **0 occurrence** de `< EP=0x08 TAG=0x01` (lockState par-uid). Le master
  xART est pourtant entièrement chargé.

### Phase B — import catacombe `0x6d` (EP 0x08), ts 345.9 : la notif gabarit apparaît ICI
`source: trace` (`…2nd-finger/sep.log`), gros import `0x6d` multi-fragment :
```
345.907  > EP=0x08 TAG=0xfc TYPE=0x6d PARAM=0x00 DATA=0x00000000   (frag 0, catacombe)
345.911  < EP=0x08 TAG=0xfe TYPE=0x6d ...                          (SEP : envoie la suite)
345.913  > EP=0x08 TAG=0xfd TYPE=0x6d PARAM=0x00 DATA=0x00010000   (frag 1)
345.917  < EP=0x08 TAG=0x01 TYPE=0x15 PARAM=0x00 DATA=0x000001f6   ← lockState uid 502 APPARAÎT
345.919  < EP=0x08 TAG=0x01 TYPE=0x55 PARAM=0x00 DATA=0x000001f6
345.921  < EP=0x08 TAG=0x02 TYPE=0x01 PARAM=0x00 DATA=0x000001f6   ← notif « GABARITS » uid 502 APPARAÎT
345.923  < EP=0x08 TAG=0xfc TYPE=0x6d PARAM=0x00 DATA=0x00000000   (import COMPLET)
345.938  > EP=0x08 TAG=0xfc TYPE=0x54 ...                          (RequestTopologyOfTemplate)
```
- **VU** : l'**unique** `< EP=0x08 TAG=0x02 … DATA=0x000001f6` du boot est émis **à l'intérieur** de l'import `0x6d`
  (entre le frag 1 poussé et l'ACK final), **pas** à la phase A. De même pour le premier `< TAG=0x01` par-uid.
- Le contenu OOL du gros `0x6d` est **VU** = la catacombe : `…2nd-finger/sep.log.ool/000405_08_A.bin` en-tête
  `gt_packet` (`kind=1 total=0x5768 offset=0 opcode=0x6d flen=0x3fe4`) puis à +0x1c magic **`LTFC`**, group `0x0a`,
  **uid `0x1f6` (502)** ; frag 1 `000407` offset 0x3fe4 flen 0x1784 → total 0x5768 complet. (Recoupe
  `catacombe_0x6c_0x6d.md §4`.)
- **VU** : aucun `0x09` (verdict) avant le login — le match n'est tenté qu'après, une fois les gabarits chargés.

### Lecture (DÉDUIT fort)
Le SEP n'« annonce » les gabarits de l'uid 502 (`< TAG=0x02`) et son lockState bio par-uid (`< TAG=0x01`) **qu'après
avoir chargé la catacombe**. Si le gabarit était déjà présent via le master xART (chargé 21 s plus tôt, phase A), le
SEP aurait signalé `TAG=0x02` dès la phase A. Il ne l'a pas fait. ⇒ **c'est l'import `0x6d` qui rend le gabarit
exploitable pour le match**, pas le FETCH xART.

---

## 2. Confirmation kext — deux conteneurs, deux chemins, deux commandes distinctes

`source: kext` (`AppleMesaSEPDriver`).

### a) La catacombe est un conteneur à part, poussé au SEP par `sepTransact(0x6d)`
- `performSpecificCommandGated(bm_cmd_t*, …)` @`0xfffffe000978c04c` est le dispatcher des commandes du démon
  (biometrickitd). Le handler de restauration catacombe fait **`sepTransact(opcode=0x6d, in=cmd_payload, …)`** (site
  `mov w1,#0x6d` @`0xfffffe000978d92c`, slot vtable `+0x9e0`), puis logge **`'Catacomb Restore Complete (size = %lu)'`**
  (@`0xfffffe000978eb04`).
- Juste après l'import, le driver **mémorise** le blob : `ldr x1,[x20,#0x1ce8]` / `ldr x2,[x20,#0x1cf0]`
  (@`0xfffffe000978eb24`) = `_catacombData.data` (ptr) + taille, conservé dans l'objet driver pour le re-pousser (champ
  `_catacombData`, asserts `'!_catacombData.data'`/`'_catacombData.data'` @`0xfffffe000978faa4`+). `source: kext` VU.
- **VU** : la famille de commandes catacombe est **propre** et distincte de xART — `cmd_prepare_save_catacomb`,
  `cmd_complete_save_catacomb`, `cmd_confirm_save_catacomb`, `cmd_get_catacomb_id`, `cmd_get_catacomb_hash`,
  `cmd_get_templates_validity`, `cmd_no_catacomb`, `cmd_remove_template`, `catacomb_header_t`,
  `cmd_get_serialised_templates` (`getSerialisedTemplates` @`0xfffffe000979e328`, keyé par `_serializedTemplateUserID`,
  assert `'request->userID == _serializedTemplateUserID'`). Rien de cela ne passe par l'EP 0x13 (xART) — la catacombe
  transite par l'EP 0x08 (sbio), opcodes `0x6c`/`0x6d`.
- **VU** : `'Template file exists at boot: %u'` (@`0xfffffe000978cc18`) — l'AP vérifie au boot l'existence d'un
  **fichier gabarit** (la catacombe sur disque, fournie par le démon), confirmant que le gabarit vient d'un **fichier**
  (volume Data, via biometrickitd), **pas** de l'état xART.

### b) Le master xART (EP 0x13) ne porte pas le gabarit image
- VU ailleurs (`reuse_enrolement_index.md §Q1`, `handler_0x13.md §6.1`) : l'enrôlement d'un doigt produit **UNIQUEMENT
  des SAVE master `0x01`** (0 SAVE locker), tandis que le gabarit lui-même est **exporté par `0x6c`** (blob `LTFC`
  ~22 Ko). Le master USER-xART (~0x540 o) / SEP-xART (~0x352 o) est **trop petit** pour contenir un gabarit image : il
  porte le **keybag + la liaison gabarit↔keybag (`kc_wrap`)**, pas les données de gabarit. `source: trace`/DÉDUIT.
- **Conséquence** : le master xART est nécessaire pour que le succès de match **ouvre le keybag** (liaison), mais il ne
  **fournit pas** le gabarit à comparer. Les deux conteneurs sont **complémentaires**, pas redondants.

### c) Le gate de match exige « a des gabarits » — posé par la catacombe
- VU (`d2_gating_verdict.md`, `sbio_match.md §3`) : `checkAutoMatchConditions` appelle
  `IOBiometricService::isAtLeastOneWithTemplates` (@`0xfffffe000a449814`) qui teste le champ « nb gabarits » à
  **`[ctx+0x10]`** de `CachedUserContext`. Ce champ (comme le u16 lockState à `[ctx+0x18]`) **n'existe pour un uid que
  si le SEP a poussé `< TAG=0x02` puis `< TAG=0x01` pour lui** — ce qu'il ne fait, au boot, **qu'au moment de l'import
  catacombe `0x6d`** (§1, phase B). Sans catacombe → `[ctx+0x10]=0` → le gate AP **n'arme pas** le match ; et même si
  on forçait `0x09` nativement, un SEP sans gabarit chargé répond `match_info_t +0x00 = 0xffffffff` (DÉDUIT,
  `d2_gating_verdict.md` SYNTHÈSE A).

---

## 3. Chaîne de causalité (consolidée)

```
BOOT
 ├─ EP 0x13 : FETCH masters+lockers (xART)  →  keybag + liaison kc_wrap chargés
 │     └─ AUCUNE notif gabarit (TAG=0x02) ni lockState par-uid (TAG=0x01)   ← VU trace
 │
 ├─ EP 0x08 : import catacombe 0x6d (blob LTFC, uid, ~22 Ko, depuis fichier démon)
 │     ├─ < TAG=0x01 (lockState uid) APPARAÎT
 │     ├─ < TAG=0x02 (GABARITS uid) APPARAÎT   ← VU trace : c'est ICI que le SEP « a » les gabarits
 │     └─ 0x54 RequestTopologyOfTemplate
 │
 └─ (après login/déblocage) MATCH : 0x23→0x06→0x65→0x07→0x28→0x09(verdict)
        gate AP exige isAtLeastOneWithTemplates(ctx+0x10>0) ← vrai seulement grâce au 0x6d
```

---

## 4. Ce qui resterait à trancher sur matériel

1. **Confirmer par l'absence** : servir une époque xART cohérente **sans** câbler l'import `0x6d` et observer qu'aucun
   `< TAG=0x02` n'est émis et qu'un `0x09` (si forcé) répond `0xffffffff`. C'est le test matériel qui passerait ce
   verdict de VU/DÉDUIT à `vérifié`. (Écriture EP 0x08 = classe à cadrer, `pending/` + go Albert.)
2. **Cohérence catacombe↔xART (orthogonal mais nécessaire)** : la catacombe LTFC est scellée-par-uid ; le SEP ne la
   décode probablement que sous l'époque master cohérente. Donc master **ET** catacombe cohérents sont requis
   ensemble ; ni l'un ni l'autre seul. INDÉTERMINÉ hors-ligne (`route_b_xart.md §6`, `pivot_match_macos.md §4.4`).
3. **État RAM du SEP** : qu'« aucun résidu de gabarit » ne subsiste dans le master est **non lisible** (SEPOS). Le
   raisonnement s'appuie sur l'ordre observé et sur la taille du master, pas sur une lecture de la RAM SEP.

---

## 5. Implication pour la Route B de l'époque L (contexte du soir)

- La catacombe de L vit sur le **volume Data chiffré matériel** (illisible depuis Linux — mémoire
  `native-gl-read-no-proxy`). Si le match exige la catacombe (ce doc : **oui**), alors servir **seulement** master+lockers
  de L **ne rend pas** un match-de-L jouable → **mur probable** pour « Route-B-match-de-L » tel quel.
- **Chemin non muré (hors scope de ce reverse, à noter)** : la catacombe d'une époque **peut être CAPTURÉE** à l'import
  `0x6d` sous hyperviseur (c'est exactement ce qu'on a déjà pour les catacombes 13.5/uid 501 et 13.7.8/uid 502,
  `catacombe_0x6c_0x6d.md §4`). Pour L, il faudrait booter macOS sur l'époque L sous HV, capturer le `0x6d` (OOL
  `full_types=…,0x6d`), puis servir **master+lockers+catacombe de L ensemble** à un boot natif — en respectant le verrou
  de fraîcheur (0 scellé natif entre capture et serve). Faisabilité/fraîcheur = autre chantier.

---

## 6. Points ouverts (honnêtes)
- Rien `vérifié` matériel : tout est **VU trace** (ordre au boot `…2nd-finger`) + **VU kext** (chemins catacombe vs
  xART, gate `isAtLeastOneWithTemplates`) + DÉDUIT (le master ne porte pas le gabarit image). Le SEP est une boîte noire ;
  l'inférence repose sur l'ordre observé et la séparation des conteneurs, non sur sa RAM.
- Un seul uid utilisateur observé par trace ; comportement multi-utilisateur non vu.
- Le corps LTFC n'est pas interprété (ligne rouge) ; seuls magic/group/uid de l'en-tête sont lus.
</content>
</invoke>
