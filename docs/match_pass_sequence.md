# sbio (EP 0x08) — la PASSE DE MATCH biométrique, message par message (pour le sbiod natif)

2026-12-09 — reverseur (Opus 4.8). But : établir, **message par message**, la passe de match Touch ID
« pour déverrouillage » telle que macOS la pilote sur l'EP 0x08, pour la coder dans le sbiod natif.
**Protocole / séquence / format UNIQUEMENT. Aucune clé, aucun secret, aucune donnée biométrique extraite.**
Lecture seule (traces + kext). Rien ici n'est `vérifié` au sens matériel (aucune passe de match n'a tourné hors macOS).

## Convention de statut
- **VU** = lu directement dans une capture (fichier `sep.log` + ligne, ou buffer OOL + offset) ou dans le
  désassemblage (adresse). C'est le statut le plus fort de ce doc.
- **hypothèse** = interprété. Les **noms d'opérations** sont tous `source: kext` (hypothèse) ;
  le **format fil** (`gt_packet_t`), l'**ordre** et les **tailles** ci-dessous sont **VU en trace**.
- Tout le contenu est `source: kext` ou `source: trace` — jamais `vérifié` natif.

## Sources
- **ENR** = `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll/` (HV macOS **13.7.8**, compte neuf « anjali »
  uid 502, OOL présent pour EP 0x08/0x12). Fenêtres `marks.txt` : `06_touchid_unlock` (succès), `07_touchid_refus`
  (5 refus). **C'est la source primaire** : 13.7.8 = la version EXACTE du SEP piloté en natif (cf. `sbio_match_trace.md`).
- **C11/C20** = `traces/…_c11-doigt-tranchant`, `…_c20-doigt-spi` (macOS **13.5**) — recoupement historique.
- **kext** = `AppleMesaSEPDriver` + `AppleSEPGenericTransfer` (`docs/sbio_match.md`, `kext_sepmanager.md` §12c/§12d/§13,
  `messages.md` §SBIO). Outils : `analysis/enroll_match_seq.py`, `analysis/sbio_gt_packet.py`.
- Recoupe et consolide `sbio_match_trace.md` §A/§A-bis/§D, `sbio_sequence.md` §3, `j6_enroll_match_protocol.md` §1.

## Rappel format fil (vérifié ailleurs, non ré-ouvert ici)
Une commande sbio = une transaction mailbox **`EP=0x08 TAG=0xfc`** (PARAM=0, DATA=0). **L'opcode n'est PAS dans le mot
mailbox** : il est dans le champ **TYPE** du mot ET recopié à **`+0x14`** de l'en-tête `gt_packet_t` (0x1c o) du buffer
OOL. Buffer **A** = AP→SEP (`>`), buffer **B** = SEP→AP (`<`). Gros transfert (image 0x65) : fragmenté `TAG=0xfc` puis
`TAG=0xfd` ; le SEP accuse une demande de fragment suivant par `< TAG=0xfe`. `total` (`+0x04`) = taille de charge réelle.

---

## 1. La passe de match — SUCCÈS (VU, ENR fen. `06_touchid_unlock`, uid 502)

Déclencheur : **doigt posé** (IRQ capteur → l'AP lit l'image sur SPI, puis la relaie). Transactions EP 0x08 dans l'ordre
du fil (`enroll_match_seq.py`, fichiers OOL cités). **Tout opcode est dans TYPE. Un succès = UNE passe.**

| # | sens | TYPE (op) | nom kext (hypothèse) | A (AP→SEP) | B (SEP→AP) | format charge (VU/hyp) | statut |
|---|---|---|---|---|---|---|---|
| 1 | `>` | **0x23** | `asyncCaptureHandler` (début de tentative) | 0 (vide) | 0 | aucune charge | VU |
| 1r| `<` | 0x23 | — (ACK GT) | — | 0 | — | VU |
| 2 | `>` | **0x06** | `asyncCaptureHandler` (params image) | **0xa7** | 0 | `_lastImageProcessingParams` : `+0x00` u32=**0x89**, nonce par-lock à `+0x97..0xa6` (**D6**, origine non lue) | VU (contenu partiel) |
| 2r| `<` | 0x06 | — (ACK) | — | 0 | — | VU |
| 3 | `>` | **0x65** | `asyncCaptureHandler` (image, frag 1) | **0x7200** (`TAG=0xfc`) | — | **l'image du doigt** lue sur SPI, relayée telle quelle (12×0x980, chiffrée capteur↔SEP) | VU |
| 3a| `<` | 0x65 | — (SEP demande la suite) | — | — | réponse `TAG=0xfe` = « envoie le fragment suivant » | VU |
| 3b| `>` | **0x65** | (image, frag 2) | **0x7200** (`TAG=0xfd`) | — | 2e fragment de l'image | VU |
| 3r| `<` | 0x65 | — (ACK, `TAG=0xfc`) | — | — | — | VU |
| 4 | `>` | **0x07** | `asyncCaptureHandler` (résultat image) | 0 (vide) | **0xc0** | `image_processing_result_full` : charge `+0x02`=`01 01` → **image exploitable** (`00 00` → relance/abandon) | VU |
| 5 | `>` | **0x28** | `cacheCaptureData` / `GetLoggingType` | 0 (vide) | (petite) | ACK ; réponse `TAG=0xff` | VU |
| 6 | `>` | **0x09** | `handleMatch` — **LE VERDICT** | **0 (vide)** | **0xca2** | **`match_info_t`** : `+0x00` u32 = **uid** (succès, ici `0x1f6`) / `0xffffffff` (refus) ; `+0x04` 16 o = **id gabarit** (succès) / zéros | **VU (verdict `vérifié` ailleurs)** |
| — | `<` | notif keybag | — (EP **0x12**) | — | — | `< EP=0x12 TAG=0x00 … DATA=0xfffffe0a` = **le keybag -502 s'ouvre** (déclenché par le succès ; VU L8109) | VU |
| 7 | `>` | **0x1f** | `cacheMatchPolicy` | 0 (vide) | **2** | réponse = `05 05` (`match_policy_info_t`, réf macOS) | VU |
| 8 | `>` | **0x22** | `kEnableBgOpsUpdate` (fin de tentative) | 0 (vide) | 0 | aucune charge | VU |
| 9 | `>` | **0x0b** | `commandCancel` (fin de l'opération de match) | 0 (vide) | 0 | aucune charge — **1× par opération** (après le succès) | VU |
| 10| `>` | **0x70** | `SaveBioLockoutRecord` | 0 (vide) | **0x7e** | blob `HRLB` (lockout) à persister côté AP | VU |
| — | `<` | notif template | — | — | — | `< TAG=0x03 TYPE=0x00` = « template list » → réveille `checkBgOpsResult` | VU |
| 11| `>` | **0x21** | `checkBgOpsResult` | 0 (vide) | **0xc8e** | récap (déclenché par la notif `< 03`) | VU |

**Chaîne fil consolidée (succès, VU octet-près ENR) :**
```
[doigt] 0x23 → 0x06 → 0x65(fc) →⟨fe⟩→ 0x65(fd) → 0x07 → 0x28 → 0x09(VERDICT=uid)
        → [notif EP0x12 TAG=0x00 fffffe0a : keybag OUVERT] → 0x1f → 0x22 → 0x0b → 0x70
        → [notif TAG=0x03 : template list] → 0x21
```

---

## 2. La passe de match — REFUS (VU, ENR fen. `07_touchid_refus`, 5 tentatives)

Même capture, le verdict 0x09 renvoie `0xffffffff` + id gabarit = zéros. **La passe se RÉPÈTE** (5× ici) jusqu'à
épuisement, puis `0x0b` clôt l'opération **une seule fois** à la fin.

**Une tentative refusée (VU) :**
```
0x23 → 0x06 → 0x65(fc) →⟨fe⟩→ 0x65(fd) → 0x07 → 0x28 → 0x09(VERDICT=0xffffffff) → 0x1f → 0x22 → 0x70 → 0x21
```
puis la tentative suivante repart à `0x23`. **Après la 5e** : rafale de notifs `< TAG=0x01 TYPE=0x15/0x45` puis
**`> 0x0b`** (commandCancel, L5026) = fin de l'opération. **Aucune** notif keybag `TAG=0x00 fffffe0a` : le keybag
**reste fermé** (VU : seul `< EP=0x12 TAG=0x05 TYPE=0x01 fffffe0a` à t=796.989, autre op, PAS une ouverture).

**Différences SUCCÈS vs REFUS (VU, importantes pour l'ordre) :**
- **0x0b** (commandCancel) = **1× par opération**, pas par tentative. Succès : juste après `0x09` (le succès termine
  l'opération). Refus : seulement après la dernière tentative. → `0x0b` = « l'opération de match est finie ».
- **0x70 + 0x21** apparaissent **à chaque tentative** (succès comme refus), pas seulement à la fin.
- Succès = **1** verdict `0x09` ; refus = **N** verdicts `0x09` (retries décidés par le SEP, pas un compteur AP).

---

## 3. Notifications keybag EP 0x12 autour du match (VU, contexte — pas EP 0x08)

Convention EP 0x12 : `TAG=0x01` = **verrouillage**, `TAG=0x00` = **déverrouillage** ; `DATA=0xfffffe0a` = **-502**
= keybag de l'uid 502. (Recoupe `sbio_match_trace.md` §D, `messages.md` §notifs.)

| moment | notif (VU) | ligne ENR | sens |
|---|---|---|---|
| avant la passe (écran verrouillé) | `< EP=0x12 TAG=0x01 … DATA=0xfffffe0a` | L7831 (succès), L8760 (refus) | keybag **verrouillé** |
| juste après `0x09` succès | `< EP=0x12 TAG=0x00 … DATA=0xfffffe0a` | L8109 | keybag **ouvert** par le succès |
| après refus | *(aucune `TAG=0x00 fffffe0a`)* | — | keybag **reste fermé** |

**Conséquence protocolaire (VU) :** au moment où `0x09` part, le keybag est **verrouillé** ; c'est le **verdict
positif** qui déclenche l'ouverture côté SEP. Le match d'unlock **ne présuppose pas** un keybag déjà ouvert sur le fil.
**Non tranché (hypothèse)** : si un `0x09` injecté nativement sous keybag verrouillé serait quand même **accepté** par
le SEP (lecture seule n'en dit rien). Voir §6.

---

## 4. Messages HORS-SQUELETTE (le squelette donné était `0x23 → 0x06 → 0x65 → 0x07 → 0x28 → 0x09`)

**Risque « inconnu → stop » : ces messages SONT dans la capture et doivent figurer dans la liste des « connus »
d'une porte fail-closed.** Tous VU (ENR), tous bénins.

| op | sens | rôle (kext) | où | note fail-closed |
|---|---|---|---|---|
| **0x1f** | `>` | `cacheMatchPolicy` (réponse `05 05`) | après chaque `0x09` | attendu, réponse 2 o fixe |
| **0x22** | `>` | `kEnableBgOpsUpdate` (fin de tentative) | après `0x1f` | attendu, vide |
| **0x0b** | `>` | `commandCancel` (fin d'**opération**) | 1× (après succès, ou après dernier refus) | attendu ; **ne pas** le traiter en « inconnu » |
| **0x70** | `>` | `SaveBioLockoutRecord` (sortie blob `HRLB` 0x7e o) | par tentative | attendu ; l'AP doit lire/persister le blob |
| **0x21** | `>` | `checkBgOpsResult` (réponse 0xc8e) | après notif `< TAG=0x03` | attendu ; **déclenché par** la notif template |
| notif `< TAG=0x01` | `<` | lockState keybag (SEP→AP, EP 0x08 et EP 0x12) | avant/pendant | attendu ; état, pas une erreur |
| notif `< TAG=0x03` | `<` | « template list » (réveille `0x21`) | après `0x70` | attendu ; déclenche `0x21` |
| notif `< TAG=0x00 fffffe0a` (EP 0x12) | `<` | ouverture keybag (succès) | après `0x09` succès | attendu au succès, absent au refus |
| frag `< TAG=0xfe` (sur `0x65`) | `<` | « envoie le fragment suivant » | pendant l'image | attendu ; mécanique GT |

**Également à connaître (pré-passe, VU juste avant la fenêtre) :** `> 0x2b` (`cacheProtectedConfig`, 4 o → 0x20 o) en
bruit de fond. **Absents du fil de l'unlock (VU négatif, 3/3 cas + C3 13.5) : `0x27`/`0x25`** (`commandStartMatch`,
acmContext) — le match d'unlock est le chemin **auto-match**, **sans acmContext**. `0x27` n'apparaît qu'en
**auto-vérif de fin d'enrôlement** (`sbio_match_trace.md` §C). Si `0x27`/`0x25` apparaissaient dans un unlock → anomalie.

---

## 5. Variante 13.5 (C11/C20) vs 13.7.8 (ENR) — une différence d'ordre à connaître

- **13.7.8 (ENR, source primaire)** : entre `0x07` et `0x09` → **`0x28`** (`cacheCaptureData`). **Pas de `0x1e`** sur le
  fil (VU : 0 occurrence dans les fenêtres unlock/refus).
- **13.5 (C11/C20)** : la sous-séquence documentée était `0x23 06 65 07 [0x1e] 09 1f 22 … 70 03 21`
  (`sbio_sequence.md` §3, `j6…md` §1) — **`0x1e`** (`handleMatch` étape) à la place / en plus de `0x28`, et un `0x03`
  parasite dans la queue de fin. **Hypothèse** : `0x1e` et `0x28` jouent des rôles voisins (étape interne de
  `handleMatch` / cache de capture) ; la différence est une variation de version.
- **Pour le natif** : on pilote un SEP **13.7.8** → suivre le fil **ENR** (`…0x07 → 0x28 → 0x09…`). Garder `0x1e` dans
  la liste des « connus » (fail-closed) au cas où il apparaîtrait, mais **ne pas l'émettre** par défaut.

---

## 6. Points ouverts / incertain (honnête)

1. **D6 — payload du `0x06` (0xa7 o)** : structure partiellement VU (`+0x00`=0x89, nonce 16 o par-lock à `+0x97`),
   mais l'**origine** (`_lastImageProcessingParams`, comment il est rempli) n'est pas lue. Sans la reconstruire, on ne
   sait pas fabriquer un `0x06` valide nativement. `hypothèse` que le SEP le valide strictement. **Bloqueur.**
2. **Image `0x65` (0x7200 o)** : exige un **doigt posé** + le capteur vivant (session humaine). Relais SPI, pas un rejeu
   d'octets (image chiffrée capteur↔SEP, fraîche à chaque capture). Taille 0x7200 = observation (12×0x980), pas une
   constante codée (le kext prend la longueur dynamique renvoyée par le capteur, `sbio_match.md` §1.2).
3. **D2 — gating keybag** : le match d'unlock part **keybag verrouillé** et c'est le verdict positif qui l'ouvre (VU).
   **Non tranché** : le SEP accepterait-il un `0x09` injecté nativement **sans** gabarit lié / keybag ? Le gating macOS
   est côté AP (`checkAutoMatchConditions`, `sbio_match.md` §3), mais un éventuel refus **côté SEP** n'est pas lisible.
   Tranchable seulement par écriture EP 0x08/0x12 (`pending/` + go d'Albert).
4. **Prérequis gabarit — le gabarit vient de la CATACOMBE (`0x6d`), PAS du master xART** (ajout 2026-12-10,
   `match_template_source.md`). VU trace (`…2nd-finger` boot) : le FETCH xART (EP 0x13, masters+lockers) ne déclenche
   **aucune** notif gabarit ; c'est l'import catacombe `0x6d` (EP 0x08, blob `LTFC`) qui, 21 s plus tard, fait émettre
   au SEP `< TAG=0x02` (gabarits uid) + `< TAG=0x01` (lockState uid). VU kext : conteneur catacombe distinct de xART
   (`_catacombData` à `[driver+0x1ce8/+0x1cf0]`, poussé par `sepTransact(0x6d)` @`0x978d92c`, log « Catacomb Restore
   Complete » ; famille `cmd_*_catacomb`), master trop petit pour un gabarit image. ⇒ **servir master+lockers SANS la
   catacombe LTFC ne suffit PAS pour un match** (verdict = catacombe-requise, VU non `vérifié`). Les gabarits macOS sont
   scellés à l'état macOS et **ne se chargent pas** sur un xART frais Linux ⇒ 1er match natif = enrôlement natif (autre
   chantier, `j6…md` §4/§6) ; `0x27`/acmContext = le mur d'enrôlement.
5. **Détail du `match_info_t`** (~3200 o après `+0x00`/`+0x04`) : non décodé et **à ne pas** décoder (métadonnées
   d'image). Seuls le verdict `+0x00` (uid / `0xffffffff`) et l'id gabarit `+0x04` sont utiles au driver.
6. **`0x28` réponse `TAG=0xff`** : la réponse du SEP au `0x28` porte `TAG=0xff` (cas GT « à part », non élucidé,
   `messages.md`) ; bénin en trace, à ne pas confondre avec une erreur.

## 7. Pour le sbiod natif (résumé actionnable)
- Émettre, dans l'ordre : `0x23` (vide) → `0x06` (**payload D6 à résoudre**) → `0x65`×2 (**image = doigt**) → `0x07`
  (lire `+0x02`=`01 01` = exploitable) → `0x28` → `0x09` (vide ; lire le verdict `match_info_t` `+0x00`/`+0x04`).
- Finaliser : `0x1f` → `0x22` → `0x0b` (fin d'opération) → `0x70` (persister le blob `HRLB`) → `0x21` (après notif
  `< TAG=0x03`). Attendre/consommer la notif keybag EP 0x12 `TAG=0x00 fffffe0a` au succès.
- Porte fail-closed : « connus » = tous les opcodes des §1/§2/§4 + `0x1e` (13.5). Tout autre opcode ou toute réponse
  inattendue → **STOP**. `0x27`/`0x25` dans un unlock → anomalie.
- Rien n'est `vérifié` natif : la passe entière reste à prouver sur matériel (doigt + D6 + D2), via `pending/` + Albert.
