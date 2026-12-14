# État des lieux — Touch ID natif sous Linux (2026-12-08)

Carte globale du projet à l'inflexion J29/J28-P1. But : vision d'ensemble pour décider la suite.
Rien de neuf ici : synthèse de ce qui est **VU** (matériel/binaire) et **DÉDUIT**. Détails dans
`sks_keybag_unlock.md` (§8→§16), `route_b_xart.md`, `native_enroll_sensor.md`, `acm_token.md`, `journal.md`.

---

# MISE À JOUR 2026-12-15 — Carte des murs : match / enrôlement natif

> Consolidation des sessions 2026-12-14 (DFU + ré-enrôlement macOS uid 501, runs J32 / match-probe L4 / test uid-501)
> et 2026-12-15 (reverse enrôlement natif + plan rejeu). **Direction décidée par Albert le 2026-12-14 : natif.** La
> synthèse historique §1→§7 (2026-12-08, Route B) reste valable sur le fond (murs *par conception* 2/3/4) ; cette
> section la met à jour là où les runs récents ont précisé la carte.
> Convention : **VU** = lu sur le fil (trace) ou au désassemblage ; **hypothèse** = interprété ; **INCONNU** = non tranché.
> Sources : `journal.md` (entrées 2026-12-14 et 2026-12-15), `match_code1.md`, `d2_gating_verdict.md`, `acm_token.md`,
> mémoires `uid501-unlock-no-biogate` et `native-kcwrap-enroll-open`.

## M1. Ce qui est OUVERT nativement, SANS secret macOS (VU, matériel)

- **Boot SEPOS** (IMG4/sepfw) + reconnexion ; `sepd` **sert l'époque xART L4 fraîche verbatim** (masters t2/t1 + lockers,
  y compris le locker macOS-only). (VU, run J32 `logs/20261214-214358_j32-catacomb-first/`.)
- **Unlock keybag credential-less, n=8** : `create_keybag` → `copy` → `make_system` → `change_lock_state` cible 0
  **sans credential** → NOTIF `< EP 0x12 TAG 0x00` DÉVERROUILLÉ, `sks_setenv rc=0`. Prouvé y compris à l'**uid 501**
  (handle neg_uid `0xfffffe0b`), run `logs/20261214-231404_j32-catacomb-first/` (réfute « keybag uid-501 sans secret refusé »).
- **`kc_wrap` keyclass 7 + round-trip `kc_unwrap`** : acceptés sans passcode ni ACM (J24/J25, n=2, octet-près). C'est
  l'**unique écriture de secret keystore de l'enrôlement** macOS (VU reverse 2026-12-15, trace enrôlement 20261206-012002).
- **Pipeline image capteur complet + `0x07` exploitable** : init 2 passes (patch 0x568e/0x70ce, calib 0x5b/0x63 réf macOS),
  2 imports catacombe `0x6d` ACQUITTÉS, DOIGT lu, image 0x7200, `0x23→0x06→0x65→0x07` → `0x07` = image **exploitable**
  (`imageForMatching=1`), et le verdict `0x09` est **atteint**. (VU, baseline `logs/20261214-223411_match-probe-L/`.)

→ Toute la chaîne jusqu'au **bord du verdict** et toute la moitié **sceau** de l'enrôlement sont à nous nativement.

## M2. Les DEUX murs — même cause racine (VU + hypothèse)

| Mur | Symptôme VU | Run(s) | Gardé par (hypothèse) |
|---|---|---|---|
| **1. MATCH de l'enrôlement macOS 501** | `0x09` **code 1** (refus de verdict, pas un `match_info_t`), 0 SAVE | `match-probe-L` L2 **et** L4 fraîche → **reproduit n=2** | bio-lockout **bit2** de l'uid 501 (`lockState 0x0015`) |
| **2. ENRÔLEMENT natif** | `0x03 commandStartEnroll` → `TAG 0xff` **code=1** (refus de *politique* SEPOS, pas de forme) | J26 | CredentialSet 16 o d'un `verify_secret` passcode-validé |

- **VU (code 1 du match)** : produit par le SEPOS (canal `TAG 0xff`, u32 à OOL+0x10), `handleMatch` bail avant tout parse
  → ce **n'est pas** un « no-match » (qui serait `w22==0` + `match_info_t 0x...ffffffff`) ni un champ `0x06` manquant
  (l'auto-match ne porte **aucune** commande d'armement ni jeton à ajouter — VU `match_code1.md` §3). C'est un **refus de
  verdict interne au SEP**. (`match_code1.md` §1/§5.)
- **VU (cause commune)** : les deux murs exigent un **credential ACM passcode-validé**. (a) **bit2** ne se lève **que** par
  une transition EP 0x12 *preuve-de-code* (macOS : `lockState 0x15→0x228` ~1 ms après la réponse SKS consécutive au
  passcode — VU `d2_gating_verdict.md`) ; (b) le **`0x03`** exige le CredentialSet 16 o issu d'un `verify_secret`
  (même objet d'octets, VU reverse 2026-12-15, trace 20261206-012002).
- **VU (décisif, J32+uid-501)** : un **unlock credential-less, même ciblé sur l'uid 501, NE lève PAS bit2** — aucune
  notif `< EP 0x08` famille `0x02xx` (bit2=0) après l'unlock ; seules les notifs `TYPE 0x15/0x55` (bit2=1) de l'import
  catacombe sont vues. (`logs/20261214-231404…`, mémoire `uid501-unlock-no-biogate`.) ⇒ LEANS NÉGATIF pour « servir
  l'enrôlement macOS 501 ».
- **hypothèse (racine unique)** : code 1 (match, keybag fermé) et SAVE-master+Halt (J32, keybag ouvert) ségrègent sur une
  seule variable = la **liaison gabarit↔keybag réconciliée/persistée**. PLAUSIBLE, renforcée par protocole + traces,
  **jamais prouvée** (aucune chaîne « sceller PUIS atteindre `0x09` » n'a tourné). (Consolidation 5 agents, 2026-12-14.)

## M3. Ce qui est MURÉ nativement (VU)

- **Poser un secret passcode natif** : `change_secret` → **-13** (J27, J28-P1 : persiste même avec ancien secret non vide
  et sur keybag frais type=0) ; `verify_secret` → **-5** (J21). Codes rendus par **SEPOS**, pas par le kext (VU reverse
  2026-12-15) → refus de **politique/classe** : nos keybags natifs (SYSTEM ou type=0 frais) n'ont pas la classe « keybag
  session utilisateur porteur de passcode ». macOS pose toujours le secret par **import escrow FileVault** (`fv_unwrap_vek`
  0x41, scellé au volume APFS), jamais par `0x07`.
- **ACM `ContextCreate`** (scrd) → **err 94** (J20) : exige une **session de login macOS**.
- La logique exacte des gates `0x03` et bit2 vit dans le **firmware SEP** (qu'on n'a pas et qu'on ne cherche pas — ligne
  rouge) → **pas reverse-able plus loin** ; seuls des essais matériels la sondent.

## M4. Pistes / leviers restants et leur statut

- **Rejeu du credential capturé** (plan journalisé 2026-12-15) : rejouer le `verify_secret` capturé (frame
  `traces/20261206-012002…/sep.log.ool/003319_12_A.bin`, seq 3319 — le seul portant secret 6 o + credential 16 o) contre
  le **keybag macOS -502 servi via l'époque**, pour poser le credential passcode-validé nativement.
  - VU (du reverse) : le secret 6 o est **byte-identique sur 3 boots** (fonction du passcode) → **pas d'anti-rejeu par
    nonce au transport EP 0x12** ; un rejeu différé n'est pas défait côté 0x12. Le credential est lié à l'**UUID du
    keybag** → viser -502 (servi), pas notre keybag natif.
  - **INCONNU n°1 (le vrai mur restant, DÉDUIT)** : même si `verify_secret` rend PARAM 0, le `0x03`/clear bit2 pourrait
    exiger EN PLUS un **ACMContext scrd lié à la session d'audit** (mur err 94, non reproductible hors login macOS).
    Le rejeu couvre la brique KEYSTORE du credential, **pas forcément** la brique audit-session.
  - **Statut** : classe d'écriture NEUVE (feed du VRAI credential passcode d'Albert) → **go explicite d'Albert requis** ;
    exécution **bloquée côté outillage par le filtre cyber** → c'est **Albert qui lance**. Filet DFU + `alarm_p5.img`,
    0 seal natif entre capture et serve, power-cycle = Albert.
- **Questions ouvertes en cours de reverse** (non tranchables offline) : le `0x03` est-il (a) *keystore-couplé*
  (atteignable via `verify_secret` sur notre keybag) ou (b) *ACM-couplé* (muré par la session login) ? — indices VU
  penchent (a), **non prouvé**. Et : ce que `kc_wrap` kc7 (sceau ouvert) ouvre réellement **pour le match** (il est en
  **aval** du gate 0x03, il ne l'ouvre pas).
- **Route B / servir l'enrôlement macOS 501** : cul-de-sac pour un **verdict positif** tant que bit2 du 501 reste fermé
  (M2). Le seul chemin non testé = **J33** (login-gated : acquitter la séquence de SAVE master) — **brûle L4**, pari
  **faible** (~75% d'échec prédit : l'unlock natif cible le mauvais uid, bit2 du 501 non touché), prêt dans
  `pending/j33_match_ack_saveseq_go.sh`, go Albert requis.

## M5. Filet / état matériel (VU)

- **L4 intacte** : store xART fraîche `mac-store-L4` + catacombe `mac-catacomb-L4`, vérifiées `sha256sum -c` après chaque
  run (J32, match-probe, test uid-501) → **0 SAVE acquitté, compteur de fraîcheur non avancé**, toujours servable sans
  nouveau DFU.
- **DFU + `alarm_p5.img`** en place ; macOS/disque/FileVault intacts (macOS sacrifiable, accepté 2026-11-22).
- **J33 (brûle L4)** en réserve — à ne lancer que sur décision d'Albert.

---

## 1. Le but, découpé

Touch ID sous Linux = deux sous-problèmes distincts :
- **ENRÔLER** un gabarit (poser l'empreinte dans le SEP).
- **MATCHER** l'empreinte (s'en servir pour déverrouiller).

Le transport des deux (EP 0x08 capteur, EP 0x12 keystore) est pilotable nativement — c'est l'**autorisation**
de l'enrôlement qui bloque.

## 2. Ce qui MARCHE nativement (VU, matériel)

- Boot SEPOS natif (IMG4/sepfw), reconnexion, reboot = retour ROM (n=7).
- xART (EP 0x13) : `sepd` sert le store (masters + lockers), ACK des SAVE.
- Capteur (EP 0x08) : init complète 0x17→0x63 (keyExchange, compteurs, patch ×2, calibration, matchPolicy) — J26.
- Keystore (EP 0x12) : getcap, set_env, create_keybag(type=0), copy, make_system, **déverrouillage** (change_lock_state
  cible 0, sans credential) — §8.
- **`kc_wrap` keyclass 7** (sceller une clé de gabarit) + round-trip `kc_unwrap` : ACCEPTÉS sans passcode/ACM
  (J24/J25, n=2, octet-près). C'est **l'unique écriture de secret keystore de l'enrôlement** — et elle passe.

→ La moitié « **sceau** » de l'enrôlement est à nous. La chaîne jusqu'au gabarit est pilotable.

## 3. Ce qui est MURÉ (VU, matériel) — l'autorisation de l'enrôlement

Le verrou unique = l'**enroll-gate capteur `0x03` (commandStartEnroll)** : sur notre keybag natif déverrouillé,
il refuse (J26 : `TAG 0xff code=1`). Il exige un **contexte passcode/ACM** posé avant (macOS fait un
`verify_secret` portant une credential 16 o juste avant le `0x03`).

Les **trois** voies natives pour poser ce contexte sont mortes :

| Voie | Run | Refus | Nature |
|---|---|---|---|
| Poser un passcode (`change_secret` 0x07) | J27, J28-P1 | `-13` | politique/classe (persiste même avec ancien secret non vide) |
| Importer le keybag macOS (`load_keybag` 0x03) | J29 | `-11` | signature liée au master xART macOS (≠ notre master natif) |
| Créer un contexte ACM (`scrd` ContextCreate) | J20 | `err 94` | exige une session de login macOS |

Points durs :
- `change_secret` est « change-only » / gaté par politique : **aucun op SKS n'initialise un 1er secret** sur un keybag
  frais. macOS pose toujours le secret par **import** (escrow FileVault via `fv_unwrap_vek` 0x41), jamais par 0x07.
- La logique exacte du gate `0x03` vit dans le **firmware du SEP** (qu'on n'a pas, et qu'on ne cherchera pas —
  ligne rouge). Donc **pas reverse-able plus loin** ; seuls des essais matériels la sondent, et on a épuisé les
  leviers raisonnables (les variantes restantes `gen_opt`/`arg1` de change_secret sont à faible valeur).

→ **Conclusion : l'enrôlement natif-PUR est muré à la couche autorisation.** Le `kc_wrap` qui marche est *en aval*
du gate — il ne l'ouvre pas.

## 4. Route B — enrôler sous macOS, matcher sous Linux

Seul chemin restant vers un Touch ID effectif sous Linux. **Réelle mais conditionnelle** (`route_b_xart.md`).

- **Pourquoi ce n'est PAS le mur `-11`** : `-11` = présenter un objet macOS à une session sous master *frais*. Route B
  **sert le master macOS lui-même** → la session native tourne *sous* ce master → le gabarit/keybag redevient
  vérifiable (même silicium → un master scellé par macOS se vérifie à un boot natif ; le master est *servi* par nous,
  pas re-dérivé — VU, chaînage n=2).
- **Les 3 verrous (du plus dur au plus mou)** :
  1. **Fraîcheur (dur, non contournable)** : le compteur anti-rejeu xART est monotone, ROM, sans API de reset.
     L'époque macOS servie doit être **la dernière scellée** → enrôler sous macOS **en dernier**, zéro seal natif après.
     Nos captures macOS actuelles sont **déjà périmées** (runs J4+ ont avancé le compteur).
  2. **Acceptation d'origine (trou décisif, jamais testé)** : le SEP accepte-t-il une époque d'**origine macOS** servie
     par un AP **Linux** ? Plausible (chaînage VU, relais pur, même clé d'appareil), non démontré.
  3. **Ingénierie (mou)** : parser le `.gl` (~6 MiB) + la catacombe, servir master+lockers+catacombe cohérents.
- **Coût** : **DFU** (macOS est cassé par nos écritures ; Route B commence par le réparer), puis réenrôlement sous macOS.
- **Bon point** : le trou décisif (2) se teste **sans doigt et sans écriture SEP** une fois macOS réparé (servir
  l'époque fraîche, observer « 0 SAVE + annonce sbio + keybag présent »).

### 4bis. Reframe utile : matcher l'enrôlement EXISTANT ?

Le Touch ID d'Albert était enrôlé sous macOS **avant** qu'on casse macOS. Si ces gabarits sont intacts sur le disque,
Route B pourrait viser à **matcher l'enrôlement existant** (pas de réenrôlement). MAIS la **fraîcheur** (verrou 1)
s'applique pareil : l'époque de cet enrôlement est périmée (compteur avancé). Donc même reframe, même contrainte DFU +
époque fraîche. À garder en tête mais ça ne contourne pas le verrou dur.

## 5. Options

- **A — Route B** : DFU (mains d'Albert) → réenrôler sous macOS en dernier → extraire l'époque fraîche (read-only) →
  la servir à un boot natif → tester l'acceptation (sans doigt) → si OK, passe de match au doigt. Claude prépare tout
  le volet Linux ; DFU + macOS = Albert.
- **B — Pause native** : s'arrêter sur le natif, garder l'acquis (reverse SEP sérieux, moitié keystore prouvée), ne
  pas toucher au DFU.
- **C — Hail Mary** natifs à faible valeur (change_secret `gen_opt`/`arg1`) : non recommandé (coût reboot > espérance).

## 6. Honnêtetés

- On n'a PAS la preuve que `0x03` est *absolument* inouvrable nativement — on a la preuve que les 3 voies de contexte
  connues sont murées et que la logique du gate est hors de portée (firmware). C'est « muré autant qu'on peut le
  déterminer sans le firmware », pas « mathématiquement impossible ».
- Route B n'est pas garantie : le verrou 2 (acceptation d'origine macOS) est non testé.
- Aucun acquis n'est perdu par un `/clear` : git + mémoire + ce doc tiennent la carte.

## 7. L'espace COMPLET des issues pour Touch ID sous Linux

### A. Voies MURÉES (prouvé, ou par conception)
1. **Enrôlement natif-pur** → mur `0x03` (autorisation). Confirmé J20→J29.
2. **Matching logiciel sur l'AP (lire les images brutes du capteur, façon libfprint)** → MUR PAR CONCEPTION. Le capteur
   est **marié en usine au SEP** (secret d'appariement ; c'est l'« Error 53 » quand on change un capteur). Il
   authentifie le SEP et ne livre ses images que **chiffrées** vers le SEP. Notre AP ne fait que **relayer du
   chiffré** : il ne peut ni se faire passer pour le SEP (pas le secret d'appariement) ni extraire la clé de session
   (elle vit dans le SEP). → le capteur n'est PAS un lecteur générique ; pas de match logiciel côté Linux.
3. **Forger/injecter un gabarit** → gabarit signé (SIGN/HMCK sous clé d'appareil), non falsifiable (classe du `-11`). Mur.
4. **Mode d'enrôlement sans passcode** → n'existe pas (macOS exige un passcode posé avant d'autoriser Touch ID).

### B. Voies CONDITIONNELLES (filets réels)
5. **Route B** : enrôler sous macOS → servir l'époque fraîche → matcher sous Linux. Conditions : **DFU** + fraîcheur +
   acceptation d'origine non testée (§4).
6. **Matcher l'enrôlement EXISTANT** (sous-cas de B, sans réenrôler) → même contrainte fraîcheur/DFU (§4bis).

### C. Leviers natifs restants, FAIBLE valeur
7. `change_secret` `gen_opt`/`arg1` (Hail Mary ; `gen_opt` = rotation clé système d'appareil, pas un passcode).
8. **Poser la chaîne pré-`0x03` complète nativement** (`device_state_transition` 0x18 + reste, jamais tenté) → seul
   levier *expérimental* natif inexploré, mais bute très probablement sur le même `verify_secret`/passcode (muré).

### D. Échappatoire PRAGMATIQUE (hors capteur intégré)
9. **Lecteur d'empreinte USB externe + libfprint** → empreinte sous Linux trivialement. Ce n'est PAS Touch ID (pas le
   capteur du Mac), mais si le but réel est « login par empreinte sur Linux », c'est la voie immédiate et sûre.

### Synthèse
Pour le **vrai** Touch ID intégré : seules B (5/6) sont vivantes, au prix d'un **DFU**. Le natif-pur (1) est muré, et
2/3/4 le sont **par conception** (appariement usine capteur↔SEP, signature des gabarits). 8 est le dernier doute natif
honnête (faible espérance). 9 est la solution si « empreinte sous Linux » suffit sans exiger LE capteur du Mac.
