# match_code1.md — le code `0x1` du verdict `0x09` (après un `0x07` réussi), mur ou corrigeable ?

2026-12-11 — reverseur (Opus 4.8, capstone, **hors-ligne, lecture seule**). But : trancher le sens du code **`1`**
rendu par le SEP au `0x09` (handleMatch) **maintenant que le `0x07` réussit** (réponse `0xc0`, `+0x06/+0x07 = 01 01`
= image exploitable), alors que `+0x02 = 0`. Décider : (A) il manque l'établissement d'une **opération de match
active**, surmontable SANS jeton ACM ; ou (B) **refus d'autorisation** (mur D2/ACM). SYNTHÈSE + re-VU ciblée.
**Protocole / format / sémantique / codes UNIQUEMENT. Aucune clé, aucun secret, aucun jeton, aucun gabarit, aucun
octet d'image.** Rien ici n'est `vérifié` au sens matériel.

Réf. : `match_0x191.md` (qu'il **CORRIGE** sur 2 points, voir §0.1), `match_capturedata.md` §2/§4, `match_pass_wire.md`
§1/§3/§3-bis, `d2_gating_verdict.md`, `sbio_match_trace.md` §A/§D/§E. Binaire : `macos/kernel.macho` (fileset 13.7.8,
base VA `0xfffffe0000000000` ; adresses en forme courte = préfixe `0xfffffe00` retiré).
Bundles : `com.apple.driver.AppleMesaSEPDriver`, `com.apple.iokit.AppleSEPGenericTransfer`.

## Convention de statut
- **VU** = lu au désassemblage de cette session (adresse donnée) ou dans une capture.
- **DÉDUIT** = interprété par recoupement. **INCONNU** = non déterminable depuis ces sources.
- Tout est **`source: kext`** sauf le résultat du jour, repris de la consigne = **`source: trace` (run natif)**.

---

## 0. Résumé exécutif

- Le code `1` du `0x09` arrive par **le même canal exact que le `0x191`** : réponse mailbox **`TAG=0xff`**, u32 lu à
  **OOL+0x10** par `_gt_read_error`, remonté dans `w22` de `handleMatch`. **Ce n'est pas un littéral du kext** : c'est
  un code **produit par le SEPOS**. (VU, recoupe `match_0x191.md` §1.)
- `handleMatch` traite `w22 = 1` **à l'identique de `0x191`** : ni `0` (succès) ni `0x56` (soft-retry) ⇒ `cbnz w22` →
  assert `err == 0` → **bail immédiat, SANS jamais lire le `match_info_t`**. (VU `0x97a2c78`-`0x97a2cdc`.)
  ⇒ **le code `1` n'est PAS un `noMatchReason` ni un verdict « pas de match »** (ceux-là n'existent que sur `w22==0`).
- **Voisinage (DÉDUIT) :** `0x191` appartenait au **domaine image** du mesa (cluster `0xc9`/`0x130`/`0x193`, §1
  `match_0x191`). Le code `1` est **hors de ce cluster** : une valeur générique de **la couche GT/SEPOS**, rendue au
  **moment du verdict** une fois l'image bien traitée. Le **passage `0x191 → 1`** (l'image est désormais traitée) montre
  qu'on a **franchi la barrière « pas d'image à matcher »** et buté sur une **barrière différente, plus profonde**.
- **Correction majeure** du cadre de la consigne / `match_0x191.md` §4 : **`+0x02` n'est PAS `imageForMatching`, c'est
  `assesment`** ; et **`handleMatch` n'est PAS gardé par `assesment==2`**. (Voir §0.1 + §2.) Donc `assesment=0` **ne
  rend pas le `0x09` malformé** et **n'est pas la cause directe** du code `1`.
- **Verdict (honnête) :** le code `1` est **très probablement un refus de verdict côté SEP** (≈ mur), **PAS** un champ
  manquant du `0x06`. En auto-match il **n'existe aucune commande AP d'armement** à ajouter (VU §3), le `0x06` est déjà
  peuplé, et le `0x09` ne porte pas de handle — donc **rien de protocolaire ne reste à « ajouter »**. Le gate restant est
  **interne au SEP** : gabarit-lié/opération armée avec un gabarit comparable pour l'uid, et/ou **D2** (bit2 bio-lockout,
  `lockState 0x0015`). Ce n'est **pas** le mur « jeton ACM dans le `0x06` » (l'auto-match ne porte aucun jeton). §5.

---

## 0.1 Corrections apportées à `match_0x191.md` (VU cette session)

1. **`+0x02` de la réponse `0x07` = `assesment`, pas `imageForMatching`.** La chaîne de log VU
   (`0x978734c`) est : `kImageProceessed err=%d, imageForEnrolling=%d, imageForMatching=%d, assesment=%d, feedback=%d,
   purpose=%d, contrast=%dmV, …`. Mapping des champs lus sur le buffer `0x07` (`x25`) dans `asyncCaptureHandler`
   (VU `0x9787300`-`0x9787330`) :
   | champ log | offset réponse `0x07` | lecture VU |
   |---|---|---|
   | `err` | `+0x00` (s16) | `ldrsh x9,[x25]` |
   | `imageForEnrolling` | `+0x07` (u8) | `ldrb w10,[x25,#7]` |
   | `imageForMatching` | `+0x06` (u8) | `ldrb w13,[x25,#6]` |
   | **`assesment`** | **`+0x02`** (u32) | `ldur w15,[x25,#2]` |
   | `feedback` | `+0x0e` | `ldur w16,[x25,#0xe]` |
   | `purpose` | `+0x12` | `ldur w17,[x25,#0x12]` |
   ⇒ dans le run natif, **`imageForMatching (+0x06) = 1`** (image exploitable, VU trace) mais **`assesment (+0x02) = 0`**.
   Ce sont **deux champs distincts** : l'image est jugée « utilisable pour un match » tout en ayant `assesment = 0`.
2. **`handleMatch` (le `0x09`) n'est PAS gardé par `assesment==2`.** Le seul gate VU qui mène à l'appel
   `handleMatch@0x97a1f98` (depuis `asyncCaptureHandler@0x97876e0`) est **`getCommandMode() == 2` (Match)**
   (`0x97876b4` : `bl 0xa4481f4 ; cmp w0,#2 ; b.ne`→saut ; sinon → `bl 0x97a1f98`). Les tests sur `assesment`
   (`cmp w8,#2 @0x9787448` ; `sub w9,w8,#2 ; cmp w9,#2 @0x97874c0`) ne gardent **que** le remplissage de l'état de
   corrélation `[this+0x1cb8]` (handle) / `[this+0x1cc0]` (compteur) et un **dispatch de report client** (slot `+0xab0`,
   `w1=#2`). Ni l'un ni l'autre n'entre dans la **requête** `0x09` (charge **vide**, `match_pass_wire.md` §1).
   ⇒ macOS **aurait émis le `0x09` même avec `assesment=0`**, dès lors que le command-mode AP est « Match ».
   Donc **`match_0x191.md` §4 (« la branche vers handleMatch exige `[+0x02]==2` ») est à corriger.** Le `0x191` restait
   néanmoins « en aval » d'un `0x07` **en échec total** (pas de `0xc0` du tout) — ce point-là tient.

---

## 1. D'OÙ VIENT le code `1` — mécanique EXACTE (VU, `source: kext` + `source: trace`)

Chaîne identique au `0x191` (`match_0x191.md` §1), re-confirmée :
1. `handleMatch` émet le verdict `0x09` : slot vtbl `+0x9e0`, **`w1 = #9`**, charge nulle (`x2=x3=0`) — VU `0x97a2c40`.
   Le retour de la transaction GT devient **`w22`** (`mov x22,x0` @`0x97a2c60`).
2. Le SEP répond **`TAG=0xff`** (réponse d'erreur « hors-bande » de la couche GenericTransfer). `_gt_read_error`
   lit le u32 à **OOL+0x10** et le renvoie ; il remonte dans `[gt+0xa8]`, que `sepTransact` renvoie, → `w22`.
   `source: trace` (run natif) : **`w22 = 0x00000001`** (avant : `0x191`).
3. `handleMatch` (VU `0x97a2c78`+) :
   ```
   cmp  w22, #0x56         ; seul code non nul toléré (soft-retry : strb [x25+0xd0c]=1)
   b.ne <0x97a2cd8>
   ...
   0x97a2cd8: cbnz w22, <0x97a2c88>   ; TOUT code non nul != 0x56 (dont 1 et 0x191) → assert "err == 0" → BAIL
   0x97a2cdc: ldr x26,[sp+0x60]       ; (atteint seulement si w22==0) ptr match_info_t
   0x97a2ce4: ldr x8,[sp+0x68] ; cmp x8,#0xca2   ; parse taille match_info_t
   ```
   Pour `w22 = 1` : **bail avant tout parse** ; `handleMatch` **retourne `1`** (VU `0x97a2b8c mov x0,x22`) et logge
   `handleMatch -> err:0x1 (imgConsumed:…)` (VU `0x97a2b18`+, chaîne `-> err:0x%x (imgConsumed:%u)`).
   ⇒ **aucun `match_info_t` n'est lu** (cohérent avec « pas de `match_info_t` » en run).

**Conséquence sémantique (VU) :** un code `1` au `0x09` est une **erreur de transaction**, pas un verdict. Un vrai
« pas de match » (doigt non reconnu) serait `w22 == 0` **avec** un `match_info_t 0xca2` dont `+0x00 = 0xffffffff`
(`match_pass_wire.md` §3). **Le SEP n'a donc même pas produit de `match_info_t` — il refuse/échoue le verdict.**

### Y a-t-il un code `1` nommé dans une enum biométrique ? (VU/INCONNU)
- Côté **AP**, les `noMatchReason` nommés (`0x4b/0x4f/0x50/0x51/0x52/0x53/0x5c`) sont **fabriqués par l'AP**
  (`checkAutoMatch…`, `d2_gating_verdict.md` §5) et **ne sont lus que sur `w22==0`** (chemin `match_info_t`). **`1`
  n'en fait pas partie** et n'est de toute façon pas sur ce chemin. (VU.)
- Côté **SEPOS**, le texte/enum derrière `1` est **INCONNU** (aucun mapping côté AP ; SEPOS non lisible). Ce qui est
  **DÉDUIT** du **canal** (code générique GT/SEPOS, hors du cluster image `0x1xx`) et du **moment** (verdict, image déjà
  traitée) : `1` ressemble à un **statut générique de refus/échec du verdict** (« opération non aboutie / non
  autorisée / pas de gabarit à comparer »), **pas** à un code du domaine image (`0x191`) ni à un « no-match » (qui
  serait un verdict `w22==0`). Ni plausiblement « doigt non reconnu » (ce serait `0xffffffff` sur `w22==0`).

---

## 2. `0x07 +0x02 = 0` (assesment) — ce que ça veut dire, et pourquoi ce n'est PAS le bloqueur du `0x09`

- **`assesment` est un champ calculé par le SEP** dans la réponse `0x07` (`image_processing_result_full`, 0xc0 o).
  L'AP le **lit** (VU §0.1) mais **ne peut pas le poser** : il ne dépend pas d'un champ du `0x06` que l'AP écrirait,
  mais de l'évaluation faite **par le SEP** (image + contexte + état interne). **INCONNU** exact ; **DÉDUIT** : un
  « niveau d'évaluation » distinct de `imageForMatching` (= « cette image POURRAIT servir à un match »).
- **Le run natif a `imageForMatching (+0x06) = 1` ET `assesment (+0x02) = 0` simultanément.** C'est une combinaison
  **inhabituelle** : en unlock macOS réel, quand l'image est bonne pour matcher, `assesment` vaut **2** (la branche
  `[+0x02]∈{2,3}` est prise, VU). Un « split » `imageForMatching=1 / assesment=0` suggère que le SEP **traite** l'image
  mais **ne l'évalue pas « 2 »** — plausiblement faute d'un **référent à comparer** (opération de match armée avec un
  gabarit lié) côté SEP. **DÉDUIT**, non prouvé.
- **Mais `assesment=0` ne malforme pas le `0x09`** : la requête `0x09` est **vide** (VU `match_pass_wire.md` §1) ; le
  handle de corrélation `[this+0x1cb8]` (seul champ que `assesment==2` aurait rafraîchi) **ne sert qu'au report client**
  (slot `+0xab0`, `handleMatch@0x97a24a0`-`0x97a24e0`), **jamais** à la charge `0x09`. Donc **poser/forcer `assesment`
  n'est ni possible ni nécessaire côté `0x09`** — ce n'est pas « le champ à ajouter ».
- `+0x12 = 1` dans le **`0x06`** (device-state « Match ») **ne garantit pas** `assesment = 2` dans le **`0x07`** : ce
  sont deux structures différentes (requête vs réponse), et `assesment` est une **sortie SEP**. (VU : `+0x12` du `0x06`
  = command-mode copié de l'AP, `match_capturedata.md` §4 ; `assesment` = calcul SEP.)

**Réponse Q2 :** `+0x02=assesment=0` = **le SEP a traité l'image mais ne l'a pas classée « prête pour verdict (2) »**,
très probablement parce qu'**aucune opération de match avec gabarit comparable n'est active** pour cet uid côté SEP
(DÉDUIT). Ce n'est **pas** un champ du `0x06` mal posé, et **pas** le déclencheur direct du code `1` (le `0x09` serait
parti pareil côté macOS). La valeur `2` est une **conséquence** d'un état SEP, pas une cause qu'on injecte.

---

## 3. Faut-il « démarrer » une opération de match avant le `0x09`, sans jeton ? — VU : AUCUNE commande à ajouter

- **`commandStartMatch(NULL, 0)` (auto-match) n'émet AUCUNE transaction SEP.** VU dans `commandStartMatch@0x9790d8c` :
  - `cbz x20, …` (x20 = `matchInit`) saute le chargement des flags si NULL (`0x9790e7c`, `0x9790eb4`), et
    `clearMatchingContext@0x97a5494` (appelé `0x9790eb0`) remet **`_matchFlags (this+0x1d70) = 0`**.
  - Les **seules** transactions SEP de la fonction sont l'armement **`0x27`** (`w1=#0x27` @`0x9790f88`) et **`0x25`**
    (`w1=#0x25` @`0x9791088`), **gardés par les bits 1/3/4 de `_matchFlags`** (`tbz w8,#1 @0x9790eec`, `tbz w8,#3
    @0x9790fd0`, `tbz w8,#4 @0x9791008`). Avec `matchFlags=0`, **les trois `tbz` tombent → `0x27` et `0x25` SAUTÉS**.
  - `switchCommandMode@0xa448200` (appelé `0x9791218`) ne fait que **poser l'état command-mode côté AP**
    (`[IOBiometricService+0x150]`), **sans** transaction SEP.
  ⇒ **En auto-match, rien ne part au SEP pour « armer » un match.** Le SEP sait qu'une capture est « pour match »
  **uniquement** via `+0x12/+0x13` du **`0x06`** (par-capture) et la séquence `0x23→0x06→0x65→0x07`. (VU.)
- **Il n'existe donc AUCUN opcode « start match operation » à ajouter** dans le chemin token-less. Le `commandStartMatch`
  avec `acmLen=0` **n'émet rien au SEP** ; il ne « crée » pas d'opération côté SEP. (Réponse Q3.)
- **Ce qui met le SEP en « mode match »**, pour un unlock, est **l'état du keybag + le fait que macOS est en
  command-mode Match** : la passe `0x23…0x09` **est** l'opération de match ; il n'y a pas d'étape SEP préalable.
  (VU côté AP ; `sbio_match_trace.md` §A/§E le confirme sur le fil : unlock = EP 0x08 pur `0x23…0x09`, sans `0x27/0x25`.)

**Réponse Q3 :** non, il n'y a **pas** de commande « démarrer le match » manquante à insérer sans jeton. Le protocole
d'un auto-match est déjà complet avec `0x23→0x06(+0x12=Match)→0x65→0x07→0x09`. Si le SEP refuse le verdict (`code 1`),
**ce n'est pas faute d'une commande AP** — c'est un état/condition **interne au SEP** (gabarit lié / autorisation).

---

## 4. Lien avec D2 (`lockState 0x0015`, bit2 bio-lockout)

- `0x0015 = 0b1_0101` = **bits 0, 2, 4**. Le **bit 2 = blocage bio** (`d2_gating_verdict.md` §9, `hypothèse` corroborée
  par `0x0015 boot → 0x0228 après code`). Le `< EP=0x08 TAG=0x01 lockState=0x0015` observé **après l'import** signifie
  donc **bio verrouillée** pour cet uid. (VU trace ; sémantique du bit = `hypothèse`.)
- **Cohérence avec le code `1` :** oui, **plausible mais NON PROUVÉ**. Deux lectures tiennent, toutes deux « mur » :
  1. **D2 / autorisation :** le SEP refuse de rendre un verdict tant que bit2=1 (bio bloquée) → il échoue le `0x09`
     avec un code générique `1` au lieu de produire un `match_info_t`. Cohérent avec les 4 indices SEP-autoritaires de
     `d2_gating_verdict.md` (le déblocage bio est couplé à une **preuve de code validée par le SEP**).
  2. **Gabarit non lié / opération non armée d'un gabarit :** même sans parler de bit2, si le SEP n'a **aucun gabarit
     comparable lié à cet uid** dans l'état courant, il ne peut **pas** former de `match_info_t` → erreur `1`.
     (`d2_gating_verdict.md` SYNTHÈSE 2026-12-09 : « sans gabarit lié, le `0x09` … » ; là on obtient une **erreur** `1`,
     pas même un `0xffffffff`, ce qui penche pour « aucune opération/gabarit à évaluer » plutôt que « évalué et rejeté ».)
- **Orthogonalité :** ce n'est **pas** un problème de « mode » AP non posé (§3 : rien à poser). Les deux causes
  candidates (bit2 / gabarit-lié) sont **internes au SEP** et **non distinguables en lecture seule**. Le `0x0015` (bit2=1)
  est **la cause probable la plus simple** du code `1`, mais la causalité exacte reste **INCONNUE**.

**Réponse Q4 :** le code `1` est **cohérent** avec un refus SEP sous bit2 bio-lockout (`0x0015`), **et** cohérent avec
« aucun gabarit lié/opération à évaluer ». Il n'est **pas** orthogonal à D2 : il se situe **au niveau verdict**, là où D2
(ou la liaison de gabarit) mord. Il n'est **pas** un problème de mode protocolaire (A réfuté §3).

---

## 5. VERDICT + plus petite action VU

### Verdict : **plutôt MUR (B), mais PAS le mur « jeton ACM dans le 0x06 »**
Le code `1` est **très probablement un refus de verdict côté SEP**, pas un champ `0x06` manquant. Faisceau VU :
1. **Rien de protocolaire ne reste à ajouter côté AP** en auto-match : pas de commande d'armement (`0x27/0x25` sautés,
   §3), `0x06` déjà peuplé (consigne), `0x09` à charge vide (ne porte ni handle ni jeton). (VU.)
2. **`assesment=0` n'est pas une cause corrigeable** : c'est une **sortie SEP**, pas un champ d'entrée ; et elle ne
   malforme pas le `0x09` (§2). (VU.)
3. **Le code a chuté de `0x191` (domaine image) à `1` (générique GT)** quand le `0x07` a réussi : on a franchi la
   barrière image et buté sur une **barrière de verdict différente**. (VU trace + DÉDUIT voisinage.)
4. **`1` est une erreur de transaction, pas un `noMatchReason` ni un `0xffffffff`** : le SEP **ne forme aucun verdict**,
   cohérent avec « pas de gabarit/opération à évaluer » et/ou « bio bloquée ». (VU §1.)

**Nuance importante :** ce mur n'est **PAS** le D6 « jeton ACM à `+0x97` du `0x06` » — l'auto-match **ne porte aucun
jeton** et le run reste sur la voie token-less-safe (total `0x97`). C'est le mur **D2 / liaison-de-gabarit**, celui du
`match-blockers-consolidated` : *le SEP accepte-t-il de rendre un verdict pour l'uid natif, bio bloquée, avec le gabarit
importé de la catacombe ?*

### La valeur exploitable qui RESTE acquise (VU trace)
Le SEP **traite l'image jusqu'au bord du verdict** : `0x07 → 0xc0` avec `imageForMatching=1`. Le facteur
**« présence/traitement du bon capteur jusqu'au verdict »** est donc **atteint nativement** ; seul le **verdict
token-less** est refusé (code `1`). C'est la frontière nette entre « le SEP voit et traite l'image » (OK) et « le SEP
rend le verdict » (refus).

### Plus petite action VU qui TRANCHE D2 vs liaison-de-gabarit (classe neuve → `pending/` + go Albert)
Puisqu'il **n'y a pas de champ/commande protocolaire à ajouter** (A réfuté), la seule expérience qui sépare les deux
murs est **de modifier l'état SEP, pas le message** :
1. **Lever bit2 nativement** : `change_lock_state` (0x04, cible du keybag natif) — `vérifié n=6`
   (`sks_keybag_unlock.md` §8) — pour passer `lockState` sous `0x0015` (bit2=0), **puis ré-émettre le `0x09`
   IDENTIQUE** (même `0x23→0x06→0x65→0x07→0x09`).
   - **code `1` persiste** ⇒ le mur est la **liaison de gabarit** (le SEP n'a pas de gabarit comparable armé pour l'uid),
     **pas** D2 ; viser l'**enrôlement/liaison natif** (`native-kcwrap-enroll-open`), pas le déblocage.
   - **code change** (→ `w22==0` avec `match_info_t`, fût-il `+0x00=0xffffffff`) ⇒ le mur était **D2** (bit2), et le SEP
     **forme désormais un verdict** → la route native avance.
   - **`0x07` cesse de donner `imageForMatching=1`** ⇒ régression de contexte, itérer sur le `0x06`.
2. Ne **JAMAIS** poser bit1/3/4 de `matchFlags` (sinon exigence jeton ACM, erreur « longueur ACM nulle », VU
   `match_0x191.md` §2). Rester total `0x97`.

**En une phrase :** le code `1` est un **code SEP rendu à OOL+0x10 au moment du verdict**, **distinct** du `0x191`
(domaine image) et **non** un « no-match » (qui serait `w22==0 / 0xffffffff`) ; ce **n'est pas** un champ `0x06`
manquant (l'auto-match n'a **aucune** commande d'armement ni jeton à ajouter, VU) — c'est un **refus de verdict interne
au SEP**, le plus simplement expliqué par **bit2 bio-lockout (`0x0015`)** et/ou l'**absence de gabarit lié à l'uid** ; la
seule façon de trancher est de **lever bit2 nativement puis rejouer le même `0x09`** (classe neuve → `pending/` + go Albert).

---

## 6. Points ouverts (honnêtes)

1. **Sens textuel exact de `1`** : INCONNU (SEPOS non lisible). Classé « refus de verdict générique (couche GT/SEPOS) »
   par canal + moment + voisinage (hors cluster image `0x1xx`). DÉDUIT.
2. **D2 vs liaison-de-gabarit** : non distinguables en lecture seule ; `0x0015` (bit2=1) est la cause probable la plus
   simple, mais le gabarit importé (catacombe 0x6d) peut être « non armé/non comparable » côté SEP indépendamment. Seul
   le run §5 tranche.
3. **`assesment` (`+0x02`)** : rôle exact et ce qui le fait passer à `2` = **INCONNU** (sortie SEP). On sait qu'il n'est
   ni posable par l'AP ni requis par le `0x09`. Les valeurs « proceed » VU côté AP sont `{2,3}`.
4. **`0x28`** : le run natif obtient `01` en réponse (macOS : code `0x16` bénin, `match_pass_wire.md` §1). Écart non
   expliqué (rôle du `0x28` = INCONNU ; non gardé par l'AP). À surveiller mais non central au code `1`.
5. **Rien ici n'est `vérifié` natif.** Le `0x09` rejoué après unlock natif = **classe neuve → `pending/` + go d'Albert**.
