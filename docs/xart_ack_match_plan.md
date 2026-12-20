# mk27 — acquitter les SAVE xART (époque Linux) jusqu'au verdict `0x09` : protocole AVANT le code

2026-12-20 — driver (hors matériel, aucun run). Règle CLAUDE.md « Protocole AVANT de coder la réponse » : liste de TOUS
les mots que le SEP peut émettre une fois les SAVE acquittés pendant login keybag + match, la réponse de macOS VUE, et ce
que fait notre chaîne noyau (`sep_native`) + `sepd`. Rien ici n'est `vérifié` côté natif : la classe « ACK des SAVE xART »
est éprouvée sur l'époque Linux (J3..J8), jamais sur une époque d'origine macOS (`store-bhv`) ni pendant un match.

Sources : corpus `traces/*/sep.log` + `~/hv-capture-l4`, `~/hv-capture-l6` (13.5, EP 0x13 tracé, catacombe + login + match),
`~/hv-capture-bit2` (pas d'EP 0x13) ; `docs/kext_sepmanager.md` §8/§8b (`source: kext`) ; `sep-proto/src/xart*.rs` ;
`sepd/src/lib.rs` ; run natif `logs/20261220-010429_mk26-savedefer-kbchain/`. Scans reproductibles : tous les `< EP=0x13`
du corpus appariés par TAG avec leur réponse (1341 requêtes, toutes les captures qui tracent l'EP 0x13) ; tous les mots SEP→AP entre `> 0x09` et
`< 0x09` et dans les 5 s qui suivent (87 passes).

## 1. EP 0x13 — inventaire exhaustif du corpus (aucun autre TYPE n'existe dans les captures)

Types SEP→AP vus : `0x00 0x01 0x05 0x06 0x07 0x0e 0x13 0x1d`. Rien d'autre (0 occurrence). Le kext n'a pas d'autre
branche utile (table 0x00–0x0e, 0x13 à part ; « autre » = WARNING + acquittement op 0x16, jamais vu en capture).

| mot SEP→AP | n corpus | réponse macOS VUE | chaîne native aujourd'hui | décision mk27 |
|---|---|---|---|---|
| `0x0e` fw-boot | 36 | `DONE PARAM 0 DATA 0x100`, A vide | sepd, éprouvé | couvert |
| `0x13` OS UUID | 35 | `DONE 0 0`, 16 o en A | sepd (UUID macOS du store), éprouvé | couvert |
| `0x00` FETCH master sel 0 (USER) / sel 1 (SEP) | 35 + 35 | `DONE`, longueur = 0x11 + charge, sélecteur ré-émis | sepd `master_1/2.bin`, éprouvé | couvert ; après un SAVE master la version SAUVÉE est servie (mémoire + disque) |
| `0x05` FETCH locker (UUID 16 o en B) | 601 | `DONE`, longueur du locker, sélecteur ré-émis ; absent = longueur 0 | sepd, éprouvé | couvert ; après un SAVE locker de même UUID : servi `B[16..]` (J7b n=2) |
| `0x07` locker absent/supprimé, `PARAM 0x10 DATA 0x00000000` | 37 | `DONE 0 DATA 0` | sepd `DONE 0 0`, éprouvé (mk26 seq 15/20) | couvert |
| **`0x07` `PARAM 0x10 DATA 0x00000100`** (sel 1) | **2** (l4 L878, l6 L1088 : dernier mot de la rafale de login) | **`DONE PARAM 0 DATA 0x00000100`** = `DATA & 0xffffff00` | sepd répondait `DATA 0`, la porte noyau exigeait `DATA 0` : **mot NON macOS** | **AJOUTÉ** : ACK `0x07` = `req.DATA & 0xffffff00` (sepd + `xart_gate::check_reply`). Identique pour DATA 0. |
| `0x1d` annonce d'EP | 165 | `TYPE 0x16 PARAM 0 DATA & 0xffffff00` | sepd, éprouvé | couvert (au boot seulement) |
| `0x01` SAVE master **sel 1 = SEP-xART** (`…01LL`, ex. `0xc6ab0103` : CRC16 `c6ab`, sel `01`, longueur `0x03<<8 \| PARAM 0x59` = 857 o) | 108 | `DONE PARAM 0 DATA & 0xffffff00`, A intact (108/108) | sepd `save_ack=1` : B → `master_2.bin` (atomique, fsync) PUIS ACK ; éprouvé J3..J8 (époque Linux) | couvert ; **1re fois sur époque macOS** |
| `0x01` SAVE master **sel 0 = USER-xART** (`…00LL`, 13.5 : `…0004`/`…0007`, 1138 à 2051 o) | 231 | idem (231/231) | sepd : B → `master_1.bin` puis ACK | couvert ; **jamais reçu en natif** |
| `0x06` SAVE locker sel 1 (B = UUID 16 o + charge) | 54 | idem (54/54) | sepd : B → `locker_save_<uuid>.bin` puis ACK ; relu `B[16..]` | couvert, **+ correctif** : si un `locker_<uuid>.bin` (format macOS) existe, il GAGNAIT au rechargement du store → locker périmé resservi au run suivant. Désormais renommé `locker_<uuid>.bin.avant-save` à la persistance. |
| `0x06` SAVE locker sel 0 | 2 (création de compte seulement) | idem | idem | couvert (non attendu ici) |
| `0x06` SAVE locker dont l'UUID est **ABSENT du store** (création ; L6 : lockers de 0x150, 0x15d, 0x17f o) | non distinguable dans les traces (B 0x13 jamais tracé) | même ACK (56/56 des 0x06) | sepd : `locker_save_<uuid>.bin` créé (clé = `B[0..16]`), ajouté en mémoire, resservi `B[16..]` au FETCH suivant ; test `native_absent_and_persist` (store vide) | couvert |
| tout autre TYPE | 0 | (kext : WARNING + op 0x16) | noyau `request_b_len` → **Halted** ; sepd s'arrête sans répondre | **Halt assumé** (règle « inconnu → stop ») |
| SAVE de longueur déclarée > 0x8000, B ≠ longueur, budget 48 SAVE | 0 | — | Halted / sepd stop sans ACK | Halt assumé |

### 1.1 Séquence attendue au login keybag (référence macOS = l4 L8xx, l6 L1054-1089, n = 2 ; seules captures « catacombe + login » avec 0x13)

```
< 0x12 notif 0xfffffe0b ; < 0x08 01/28 PARAM 0x02 uid 0x1f5 (lockState 0x0228)
< 0x13 0x07 PARAM 0x10 DATA 0          > DONE 0 0
< 0x13 0x05 sel 1 (×2, même locker 111 o)  > servi 0x6f
   [macOS : > 0x08 0x70 SaveBioLockoutRecord ; EP 0x12 0x18, 0x04, TAG 0x19, TAG 0x1b — NON joués en natif]
< 0x13 0x01 SAVE master SEP  …0103 857 o   > ACK
< 0x13 0x06 SAVE locker sel 1 0x7f = 16 + 111 o  > ACK
< 0x13 0x01 SAVE master SEP  …0103 857 o   > ACK
   [macOS : < 0x08 fc 0x70 (réponse du 0x70 émis AVANT les SAVE) ; < 0x08 01/28]
< 0x13 0x07 PARAM 0x10 DATA 0x100      > DONE 0 DATA 0x100
```
Natif mk26 : les 4 premiers mots (0x07, 0x05, 0x05, SAVE master …0103 857 o) sont IDENTIQUES (seq 20, 21, 22, puis TAG 0x17).
Attendu mk27 après l'ACK : SAVE locker 0x06 (16 + 111 o, UUID = le locker FETCHé juste avant, présent dans le store en
`locker_<uuid>.bin`), 2e SAVE master SEP, `0x07 DATA 0x100`. **Non su** : si les SAVE 2 et 3 dépendent des ops EP 0x12
(TAG 0x19/0x1b) ou du `0x70` que macOS intercale et que nous ne jouons pas. S'ils ne viennent pas : rien à faire (pas de Halt).

### 1.2 Pendant et après le `0x09` (87 passes macOS)

- Entre `> 0x09` et `< 0x09`, sur EP 0x13 : **uniquement** `0x01` SAVE master sel 0 (USER) — **1 par passe en 13.5 (68/68)**,
  0 ou 1 en 13.7.8 (7/19). Aucun FETCH, aucun 0x06, aucun 0x07. Le verdict arrive APRÈS l'ACK (l6 : `> 0x09` 631.006,
  `< SAVE` 631.149, `> ACK` 631.168, `< 01/08` 631.225, `< fc 0x09` 631.228). Latence `> 0x09` → `< 0x09` : 0,10 à 0,40 s.
  ⇒ lecture du silence mk26 : le 0x09 attendait l'ACK d'un SAVE (hypothèse forte, à confirmer par ce run).
- Dans les 5 s après `< 0x09` : sur EP 0x13, uniquement `0x01` SAVE master sel 0 (79, le 2e suit le `0x70` de macOS).
- Natif : tous ces mots passent par la même branche sepd (persistance `master_1.bin` puis ACK). Couvert.

## 2. EP 0x08 — mots SEP→AP autour du verdict

| mot SEP→AP | quand (macOS) | n | chaîne native | décision |
|---|---|---|---|---|
| `< fc 0x09` (0xca2 o, un fragment) | réponse au `> 0x09` | 87/87 | `on_relay` réassemble ; `sbiod` décode | couvert ; **AJOUTÉ** : ligne noyau « VERDICT 0x09 » écrite dans le work dès le dernier fragment (TAG, longueur, uid +0x00, reste = longueur + sha256/8) |
| `< ff 0x09` (code GT à OOL +0x10) | jamais sous macOS ; natif 3× (code 1) | 0 | terminateur brut, code journalisé | couvert ; ligne « VERDICT 0x09 » aussi |
| notif `TAG 0x01` (lockState `08`/`15`/`45`/`09`, PARAM 0x02) | entre `> 0x09` et `< 0x09` (42) et après (41) | 83 | file de notifications, jamais Halted | couvert |
| notif `TAG 0x02` (`01`/`02`) | après le verdict | 4 | idem | couvert |
| notif `TAG 0x03 TYPE 0x00` (« template list ») | après le `0x70` de macOS | 75 | idem (macOS y répond par `> 0x21` ; nous non) | couvert (journalisée, rien envoyé) |
| mot GT (`TAG ≥ 0xfc`) non sollicité | jamais (0/87) | 0 | `on_relay` → Halted « mot inattendu » | **Halt assumé**, mais **le verdict n'est plus perdu** : (a) il est déjà dans dmesg ; (b) en `xart_save_policy=2`, une réponse `0x09` complète reste lisible par `sbiod` même si le noyau est passé Halted juste après. |
| `< EP 0x12` notif `TAG 0x00/0x01` (déverrouillage keybag), `< EP 0x17` `TAG 0x01/0x02` | après verdict (3 / 32) | 35 | `on_keystore` : journal, jamais de réponse ni de Halted (VU mk26 : `0x17 TAG 0x02`) | couvert |

Mots AP→SEP que macOS joue après le verdict et que nous ne jouons PAS : `0x1f` (87/87), `0x22` (87/87), `0x70` (87/87),
`0x21` (75), `0x0b` (45/87 seulement). Notre passe : `0x09 → 0x0b` (éprouvée jusqu'au 0x0b avec code 1), puis le `0x70`
optionnel (§2bis). Avec lui, attendre un 2e SAVE USER (acquitté par sepd) et la notif `TAG 0x03` (journalisée ; macOS y
répond par `0x21`, nous non).

### 1.3 Sélecteur : ne rien épingler sur « …0007 »

Dans DATA, l'octet 1 est le sélecteur (bit 0 : 1 = SEP-xART, 0 = USER-xART), l'octet 0 l'octet haut de la longueur.
« …0004 » (L6, 1138 o), « …0007 » (C8), « …0008 » (C20) sont le même SAVE USER à trois tailles. `sepd` ne teste que
`sel & 1` (`master_type`), le noyau ne teste rien sur ces octets (longueur ≤ 0x8000 seulement). Inchangé.

### 1.4 Fenêtre d'ACK

Un SAVE n'est acquitté qu'APRÈS une notification `< 0x08 TAG 0x01 … PARAM 0x02 DATA 0x1f5` (lockState 0x02xx). Un SAVE
reçu avant (dès `fetch_master`, avant la catacombe ou la chaîne keybag) signifie époque périmée : l'acquitter créerait
une époque neuve où la catacombe serait refusée, et brûlerait macOS pour rien → **Halt SANS ACK** (comme `save_ack=0`).
Codé : `xart_gate::save_window_ok`, drapeau collant `relay.unlocked501`, ligne « FENÊTRE D'ACK OUVERTE ». Ordre VU : la
notif précède le 1er mot 0x13 de la rafale (L6 978.971 puis 978.974 ; mk26 : T3 puis SAVE), et le work traite les mots
dans l'ordre d'arrivée.

### 1.5 Ré-entrance (SAVE pendant qu'une commande sbio attend) — VÉRIFIÉ À LA LECTURE du code, pas sur matériel

Le SAVE USER arrive ~140 ms après `> 0x09` et le verdict ~75 ms après l'ACK : l'EP 0x13 doit être servi pendant que
`relay_cmd` attend la réponse GT. Chemin dans `sep_native.rs` :
1. `relay_cmd` (fil de `sbiod`) dort dans `cv.wait_interruptible_timeout(&mut core, left)` : le verrou `core` est relâché ;
2. le work (`drain` → `handle` → `on_xarm`) prend `core`, copie B13 (`bsnap`, un seul propriétaire `b_owner`), met la
   requête dans `pend` (16 places), puis `cv.notify_all()` ;
3. `sepd`, bloqué dans `read_iter` de `/dev/sep_native` sur la même `cv`, lit l'enregistrement, écrit le fichier
   (tmp + fsync + rename + fsync du dossier), puis `write` → `submit_reply` prend `core` (libre) → `check_reply` →
   `send_running`, dont la branche 0x13 (`core.xarm == Some(ep) && core.xart_open`) ne regarde pas l'état du relais sbio ;
4. le verdict `< fc 0x09` réveille `relay_cmd` ; les réveils intermédiaires rendent le temps restant (`Woken { jiffies }`).
Aucun verrou n'est tenu en dormant hors `cv`. Seul point faible : le délai. 6 s par mot couvrait déjà largement un
fsync (macOS acquitte en 18-36 ms), mais en policy 2 le `0x09` (et le `0x70`) attendent **60 s par mot**. Limite connue :
deux requêtes 0x13 à tampon B simultanément en attente → Halt (« B écrasé ») ; jamais vu (le SEP attend chaque ACK).

## 2bis. `0x70 SaveBioLockoutRecord` après le verdict (PLAY_70, activé par défaut)

Cadrage **VU** (`source: trace`) : requête = `> fc 0x70`, A = en-tête gt {valid 1, total 0, offset 0, op 0x70, len 0}, rien
d'autre (`~/hv-capture-bit2/ool08/000640_08_A.bin`) ; réponse = UN `< fc 0x70`, total 0x69, charge `HRLB` version 1. Preuve
que la charge est directement rejouable au 0x71 : en reconstruisant « en-tête {1, 0x69, 0, 0x70, 0x69} + `state/catacomb-bhv/
biolockout.bin` + zéros » on retrouve le sha `0b27f2a9` du tampon B de la dernière réponse 0x70 de la capture (sep.log
seq 655) — macOS stocke la réponse telle quelle. Sous macOS un SAVE USER est acquitté entre requête et réponse (L6
L2652-2658) : même chemin de ré-entrance que le 0x09.
Natif : `0x09 → 0x0b → 0x70` (macOS : `0x09 0x1f 0x22 0x0b 0x70` ; `0x1f`/`0x22` non joués). Porte noyau : UN `0x70`, charge
vide, seulement en policy 2 + `match_variant` bit5, et seulement après la ligne « VERDICT 0x09 ». `sbiod` vérifie
(0x69 o, `HRLB`, version 1) puis écrit `<store de travail>/biolockout_after.bin` (jamais écrasé, fsync) + sha256.
Échecs : `TAG 0xff` toléré et journalisé (réponse vide → rien écrit) ; réponse non conforme → rien écrit ; silence 60 s →
Halt. Dans tous les cas le verdict est déjà dans dmesg et dans le journal de sbiod. **Jamais émis en natif** ; non su :
si le SEP exige `0x1f`/`0x22` avant, et si un HRLB pris après un match sans jeton est accepté au 0x71 suivant.

## 3. Ce que mk27 change (et rien d'autre)

1. `xart_save_policy=2` (« acquitter, époque Linux ») : seule valeur qui admet `allow_sks=25` + `allow_xart_save_ack=1`
   au probe (0 et 1 inchangés ; 2 hors `allow_sks=25` ou sans `save_ack=1` → refus).
2. Journal noyau par SAVE : à la réception « SAVE xART REÇU #n » (mot, TAG, TYPE, sélecteur, longueur, sha256/8 de B13),
   à l'ACK « SAVE acquitté #n/48 » (mêmes champs + mot d'ACK). Jamais le contenu.
3. `0x09` en policy 2 : attente 60 s par mot (au lieu de 6), message de silence dédié (SAVE acquittés, requêtes 0x13
   encore chez le démon).
4. ACK du `0x07` = `DATA & 0xffffff00` (§1).
5. sepd : sha256 + nom de fichier dans la ligne « PERSISTED » ; locker macOS remplacé par son SAVE (§1).
6. Fenêtre d'ACK (§1.4) ; `0x70` optionnel après le verdict (§2bis, `match_variant` bit5 = 32).
7. Script : store de travail `state/store-linux-<horodatage>/` copié de la source (jamais écrite), scellé en fin de run
   (sepd arrêté après 5 s de calme sur 0x13) ; `FROM_STORE=` pour repartir du store de travail au run suivant ; refus de
   resservir `store-bhv` dès qu'un store de travail existe.

## 4. Incertitudes (à lire sur le run)

- Époque d'origine macOS + ACK natif : jamais fait. Le SEP peut refuser de poursuivre, ré-émettre, ou sceller sous un
  contexte que macOS ne relira pas (attendu : macOS/HV désynchronisés → DFU, accepté le 2026-12-20).
- `0x07 DATA 0x100` : nous ne lisons pas l'UUID (B, 16 o) qu'il désigne et ne supprimons rien du store.
- Un SAVE émis APRÈS l'arrêt de sepd en fin de script n'est ni acquitté ni persisté (précédents J32/mk25/mk26 : un SAVE
  non acquitté laisse l'époque précédente servable — n = 3, non prouvé en général).
- Le 0x06 token-less peut encore être refusé au verdict (mur ACM) : résultat (iii) `TAG 0xff` code N.
