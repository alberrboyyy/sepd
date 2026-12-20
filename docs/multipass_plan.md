# mk28 — plusieurs passes de match dans UNE session SEP native : protocole AVANT le code

2026-12-20 — driver (hors matériel, aucun run). Règle CLAUDE.md « Protocole AVANT de coder la réponse ». Question : que
fait macOS 13.5 entre la fin d'un match (`< fc 0x09`) et le début du suivant (`> fc 0x23`), sur EP 0x08, EP 0x13 et
côté capteur ? Rien ici n'est `vérifié` côté natif : une 2e passe n'a jamais été tentée dans une session Linux.

Outil (nouveau, lecture seule) : `analysis/interpass_scan.py <capture>… [--stats]` — pour chaque verdict `0x09`, la
suite des mots EP 0x08 / EP 0x13 jusqu'au `> 0x09` suivant (ligne + délai), et un tableau de présence match / refus.
Capteur : `analysis/sio_dialog.py traces/20261110-003201_c20-doigt-spi --sep` (seule capture avec le dialogue SPI).

Corpus 13.5 : L6 `~/hv-capture-l6`, C20 `…003201_c20-doigt-spi`, C8 `…004657_c8-doigt-ool`, C11
`…025802_c11-doigt-tranchant`, C6 `…043828_c6-doigt-ool` (verdicts lisibles : 20 match, 16 refus) ; C3, C1, C15, C16, L4
(32 verdicts sans OOL, comptés à part). Total 68 verdicts, 58 suivis d'un autre `0x23` dans le même boot.

## 1. Ce que l'AP envoie après CHAQUE verdict (EP 0x08)

| mot | match (n=20) | refus (n=16) | sans OOL (n=32) | rôle (noms `source: kext`) | statut |
|---|---|---|---|---|---|
| `> 0x1f` (→ 2 o) | 20 | 16 | 32 | cacheMatchPolicy | **systématique 68/68**, 1er mot après le verdict (+0 à 70 ms) |
| `> 0x22` (→ vide) | 20 | 16 | 32 | kEnableBgOpsUpdate, « fin de tentative » | **systématique 68/68**, juste après `0x1f` |
| `> 0x0b` (→ vide) | 20 | 6 | 20 | commandCancel, fin d'**opération** | match : **20/20**, juste après `0x22` ; refus : seulement à la fin de l'opération (dernier refus), jamais entre deux refus |
| `> 0x70` (→ 0x69 o HRLB) | 20 | 16 | 32 | SaveBioLockoutRecord | **systématique 68/68**, après `0x22`/`0x0b` (+10 à 220 ms) ; un SAVE USER-xART est servi pendant qu'il attend |
| `< TAG 0x03 TYPE 0x00` | 20 | 16 | 30 | « template list », résultat des bg ops | quasi systématique (66/68), +50 à 670 ms après le verdict ; arrive AVANT le `0x70` dans au moins 5 cas (C20 L1751, L2785 ; C11 L2736, L4090 ; C6 L1879) → déclenchée par le `0x22`, pas par le `0x70` |
| `> 0x21` (→ 0xc8e o) | 20 | 16 | 29 | checkBgOpsResult | envoyé juste après la notif `TAG 0x03` (jamais sans elle) |
| `> 0x2b` | 18 | 9 | 15 | cacheProtectedConfig (4 o → 0x20 o) | occasionnel (bruit de fond) |
| `> 0x7d` | 19 | 2 | 17 | updateOperationDeviceList | après un match seulement, au re-verrouillage de l'écran (§3) |
| `> 0x6b 0x79 0x6c 0x37 0x33 0x36 0x6c 0x37` | 14 | 0 | 15 | ré-export de la catacombe (gabarit mis à jour) | ≈ 15,3 s après un match, **seulement si aucune pose n'est venue avant** ; 2 SAVE USER de plus |
| `> 0x40`, `> 0x7c` | 6 | 1 | 6 | IsXARTAvailable, état | occasionnel |

Exemples de référence (numéros de ligne de `sep.log`) :
- **match → match, forme la plus courte** : C11 L3139 (verdict) → `0x1f` L3144, `0x22` L3148, `0x0b` L3152, `0x70` L3156,
  SAVE USER L3202, `TAG 0x03` L3208, `0x21` L3210, [`0x2b 0x2b 0x7d` L3234-3264, +9,6 s], `0x23` L3270 (+11,0 s) → match
  L3296. Idem C11 L3296→L3478, L3817→L4046, L4073→L4200, L2719→L3108 ; C20 L1728→L1907 (+4,1 s, le plus rapide).
- **match complet** : L6 L2638 → `0x1f` L2640, `0x22` L2644, `0x0b` L2648, `0x70` L2652, SAVE USER L2656, `TAG 0x03`
  L2660, `0x21` L2662, puis ré-export L2728-2760 (+16,2 s) avec 2 SAVE USER L2762/2764.
- **refus → nouvelle tentative** : C11 L5466 → `0x1f` L5468, `0x22` L5472, `0x70` L5476, SAVE USER L5480, `TAG 0x03`
  L5484, `0x21` L5486, `0x23` L5490. Pas de `0x0b`. Idem C11 L1933, L4781, L5410, L5514 ; C8 L3647 (+1,6 s) ; C6 L1862.
- **dernier refus d'une opération** : C11 L7179 → `0x1f 0x22 0x70 0x21` puis `0x0b` L7241 (+14,5 s) ; C20 L3241 →
  `0x1f 0x22 0x2b 0x70 0x21`, notif `0x0228` L3462, `0x70` ×2, `0x0b` L3499.
- **5e refus** : C3 L5432-5440 — la notif `01/45` (lockState **0x0045**) arrive PENDANT le `0x09`, avant le verdict ;
  macOS envoie `0x1f 0x22 0x0b 0x70 0x21` puis **plus aucun `0x23`** avant le mot de passe (C3, C6 L2163).

Tailles (L6, OOL 001506/1508/1510/1516/1519) : `0x1f` → 2 o, `0x22` → 0, `0x0b` → 0, `0x70` → 0x69, `0x21` → 0xc8e.
Toutes les requêtes sont vides (en-tête gt seul).

**Le `0x70` est donc joué après CHAQUE passe sous macOS** (68/68), pas une fois à la fin.

## 2. EP 0x13 entre deux passes

- Pendant le `0x09` : 1 SAVE master USER (sel 0), 68/68 (déjà dans `xart_ack_match_plan.md` §1.2).
- Pendant le `0x70` d'après verdict : 1 SAVE master USER, 68/68 (`<13:01.s0` dans les 0,13 à 0,34 s).
- Ré-export de catacombe (`0x37`) : 2 SAVE master USER (L6 L2762/2764) — non joué en natif.
- Aucun FETCH, aucun `0x06`, aucun `0x07` entre deux passes. Les SAVE SEP (sel 1) et le `0x06` locker n'apparaissent
  qu'au login (L6 L3134-3138 = autre événement, 94 s après).
- ⇒ **2 SAVE USER par passe**. Natif mk27 : 3 (login) + 2 = 5 par run, conforme. Attendu mk28 : 3 + 2 × passes.

## 3. lockState (notifs `< 0x08 TAG 0x01`, uid 0x1f5)

- Match parti de `0x0209` (écran verrouillé) : notif `0x0208` pendant le `0x09` (15/20) ; l'écran se reverrouille plus
  tard (`0x0209`, EP 0x12 côté macOS) et c'est là que tombent `0x2b 0x2b 0x7d [0x2b]`. Ce groupe suit la notif `0x0209`
  de 0,2 à 0,7 s (C20 L1831→L1845 ; C8 L2070→L2082) : c'est la réaction de Mesa au verrouillage, pas un prérequis SEP.
- Sur tout le corpus (`match_code1_diff.md` §2), 18 `0x09` macOS partent de `0x0208` (déjà déverrouillé) et 4 de `0x0228` : un verdict ne dépend pas du verrouillage
  d'écran. Natif : `0x0228` avant et après le match (aucune notif pendant le `0x09`, 3 runs).
- Après un refus : le plus souvent aucune notif avant la tentative suivante ; parfois `0x0209`/`0x0228` plus tard. Au 5e refus : `0x0045` (bit 0x0200 perdu, bits
  0x40 et 0x04 posés) et macOS cesse les passes.
- Aucune notif `TAG 0x02` entre deux passes (0 dans le corpus).

## 4. Capteur (C20, 6 poses ; `sio_dialog.py --sep`, temps relatifs)

| moment | trame SPI | état lu ensuite | n |
|---|---|---|---|
| avant chaque pose | `80 40 00 07…` (armement) | `11 06 21 00 0c` puis `11 02 21 80 04…` toutes les 0,5 s | 8 (609.151, 618.569, 644.544, 691.347, 748.475, 772.809, 804.221, 825.645) |
| pose | — | `13` (doigt) puis `07 … 00 72` (0x7200 o prêts) ; lecture `80 13 00 0b … 00 72` | 6 |
| pendant / après le `0x09` | **`80 41 00 07…`** : 12 à 15 ms après `> 0x09` (664.157, 769.023, 823.229) ou 7 ms après `0x0b` (712.854) | `10 02 21 00 06` (doigt encore posé, 0,7 à 3,2 s) puis `00 00 21 00 0c 52 33 00 16` (repos) | 4 |
| après le `0x0b` | **`80 30 00 07…`** : 33 à 90 ms après (614.744, 619.192) ; aussi à la clôture d'une opération refusée (784.597, 841.351) | `00 00 01 00 5c 52 33 00 16` (repos immédiat) | 4 |
| images en plus | lectures `0x13` de 0x7200 o tant que l'état est `07` (jusqu'à 10 par pose) ; seule la 1re va au SEP | | 27 lues / 7 envoyées |

- **Réarmement après un refus** : `0x41` pendant le `0x09`, état `10` tant que le doigt reste, puis `00`, et `0x40` 5 ms
  après le retour au repos (772.804 → 772.809), SANS `0x7d` ni autre mot SEP. ⇒ le réarmement est purement capteur.
- **Réarmement après un match** : `0x30` ou `0x41`, repos, puis `0x40` au re-verrouillage de l'écran (2 ms après le
  `0x7d`, 609.151 / 618.569). Le `0x7d` accompagne le verrouillage ; après un refus le `0x40` part sans lui (2/2).
- Entre deux poses, aucune trame chiffrée (0x55/0x72/0x73) et aucun op SEP de la famille capteur (0x5d/0x5c/0x6a/0x31) :
  seulement `0x10` (état), `0x13` (lecture), `0x30`, `0x40`, `0x41` (après t=600 s : 27 lectures `0x13`, 4 `0x30`, 8 `0x40`, 4 `0x41`).
- L'état `0x11` reprend tel quel après chaque `0x40` (mêmes 9 octets qu'à la 1re pose).

## 5. Séquence inter-passes retenue

**Variante par défaut `INTERPASS=macos`** (fidèle, minimale) — après chaque verdict :

```
< fc 0x09 (verdict)
> 0x1f            (réponse attendue 2 o)
> 0x22
> 0x0b            SEULEMENT après un match (après un refus : pas de 0x0b entre deux tentatives)
> 0x70            → HRLB 0x69 o, écrit dans le store de travail (remplace celui de la passe précédente)
                  [SAVE USER acquitté pendant l'attente]
> 0x21            SEULEMENT si la notif < TAG 0x03 est arrivée (le noyau l'attend 2 s ; sinon rien n'est envoyé)
capteur : 0x41 (défaut) ou 0x30 ; lecture/rejet des images en attente ; attente du repos (état 0x00) ; 0x40
[doigt] > 0x23 …  passe suivante
fin de run : > 0x0b si la dernière passe est un refus (clôture d'opération, comme macOS)
```

Ce qui n'est PAS joué, et pourquoi : `0x2b`/`0x7d` (réaction au verrouillage d'écran ; absents après un refus) ;
ré-export de catacombe `0x6b…0x37` (n'a lieu que 15 s après un match sans nouvelle pose ; 6 matchs → match sans lui,
C11 L2719, L3139, L3296, L3817, L4073, C20 L1728) ; `0x40`/`0x7c` (occasionnels).

**Variante `INTERPASS=mk27`** : `0x0b` puis `0x70` après chaque verdict (la fin de passe éprouvée 3 fois en natif),
sans `0x1f`/`0x22`/`0x21`. Elle dit si le SEP exige `0x1f`/`0x22` pour rouvrir une tentative.

Niveau de preuve : macOS VU 68/68 pour `0x1f 0x22 … 0x70` ; natif = jamais joué (`0x1f` éprouvé à l'init seulement,
`0x22` et `0x21` jamais émis en natif). En natif mk27, aucune notif `TAG 0x03` n'est arrivée après le verdict (3 runs,
0 notif) : cohérent avec « c'est le `0x22` qui la déclenche », non prouvé.

**Variante capteur `SENSOR_STOP=41|30`** : `41` (défaut) fait attendre le lever du doigt avant le repos, donc une
nouvelle pose = un nouveau geste ; `30` rend le repos tout de suite (un doigt resté posé est relu aussitôt).
Aucune des deux trames n'a été émise en natif (trames capteur en clair, pas une écriture SEP).

## 6. Mots SEP→AP possibles entre deux passes, et ce que fait la chaîne native

| mot | macOS | natif mk28 |
|---|---|---|
| `< 0x13 0x01` SAVE USER (pendant `0x09`, pendant `0x70`) | ACK | sepd persiste puis ACK (inchangé) ; budget = 8 + 4 × passes (48 si 1 passe) |
| `< 0x13` autre TYPE connu (`0x05`, `0x07`, `0x06`, `0x00`) | servi | servi (inchangé) |
| `< 0x08 TAG 0x01` lockState | lu | journalisé ; si le mot quitte 0x02xx ou porte 0x40/0x04 → plus de passe (dit dans dmesg) |
| `< 0x08 TAG 0x02` | 0 vu | file de notifications |
| `< 0x08 TAG 0x03` | `> 0x21` | autorise UN `0x21` pour la passe courante |
| `< 0x08 TAG 0xff` sur `0x1f`/`0x22`/`0x0b`/`0x70`/`0x21` | jamais | terminateur brut, code journalisé, pas de Halt ; sbiod arrête les passes |
| `< 0x12 TAG 0x00/0x01`, `< 0x17` | lus | journal, jamais de réponse (inchangé) |
| mot GT non sollicité, TYPE 0x13 inconnu | jamais | **Halt** (le verdict déjà journalisé reste acquis) |

## 7. Ce que mk28 change

1. Noyau : `match_passes=N` (défaut 1 = mk27 exact, plafond 8 ; > 1 seulement avec `allow_sks=25` +
   `xart_save_policy=2`) ; `match_variant` bit6 (0x40) = fin de passe macOS (`0x1f 0x22 [0x0b] 0x70 [0x21]`), sinon fin
   mk27 (`0x0b 0x70`). Portes pures dans `sbio_gate` (`check_pass_tail`, `check_next_pass`, `pass_lock_ok`).
   Chaque passe repasse par `check_match_v` (0x06 token-less exact). Une passe de plus est REFUSÉE sans rien envoyer et
   sans Halt (EPERM, ligne « PASSE k/N REFUSÉE ») si : plafond atteint, fin de passe incomplète, lockState hors 0x02xx
   ou avec les bits 0x44. Fenêtre d'ACK des SAVE inchangée (après le 1er 0x02xx).
2. sbiod : `--passes N`, `--max-refus M` (défaut 1, plafond 4), `--interpass macos|mk27`, `--sensor-stop 41|30`,
   `--pass-window S`. Une ligne « PASSE k/N … » par étape ; HRLB réécrit atomiquement après chaque `0x70`.
3. Script `pending/mk28_multipass_go.sh` (modèle mk27, mêmes garde-fous de store).

## 8. Incertitudes (à lire sur le run)

- Le SEP natif accepte-t-il un 2e `0x23` dans la session ? Inconnu : c'est l'objet du run.
- `0x22` puis `TAG 0x03` puis `0x21` : jamais vus en natif. Si la notif ne vient pas, le `0x21` n'est pas émis.
- `0x1f` après un verdict natif : taille de réponse non garantie (bornes larges, journalisée).
- Après un match natif le lockState reste `0x0228` (macOS : `0x0208`). Sans conséquence connue.
- Compteur d'échecs : HRLB opaque. 5 refus ⇒ `0x0045` sous macOS. `MAX_REFUS=1` par défaut ; le compteur de sbiod ne
  connaît pas les refus des boots précédents.
- Capteur : état après une image non relue (macOS lit tout) puis `0x41`/`0x30` : non vu en natif ; délai borné, les
  images en attente sont lues et jetées, sinon arrêt des passes.
- Une passe sans verdict (image non exploitable au `0x07`, erreur GT) termine la série : la reprise `0x22 → 0x23` de
  macOS (C20 L2731) n'est pas codée.
