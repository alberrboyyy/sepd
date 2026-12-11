# sensor_arm — comment le capteur Mesa passe de repos (0x00) à balayage (0x11)

2026-12-11 — reverseur (Opus 4.8). But : **protocole uniquement** — documenter la séquence qui met le capteur
Touch ID en balayage de fond (état SPI `0x11`), pour que le pilote natif puisse l'armer sans inventer un octet.
Problème concret (matériel, ce jour) : après init capteur + import catacombe, le capteur reste en `0x00` (repos) et
ne passe jamais en `0x11` → poser un doigt ne déclenche aucune capture.

**Aucune clé, aucun secret, aucune donnée biométrique. Rien n'est envoyé au matériel ici (lecture seule).**
Aucune copie de code Apple : le pilote se code depuis cette doc.

## Convention de statut
- **VU** = lu directement cette session, soit dans le désassemblage (adresse VA donnée, `source: kext`), soit dans une
  capture (fichier/ligne, `source: trace`).
- **DÉDUIT** = interprété à partir de faits VU (dit comme tel).
- **INCONNU** = pas tranchable hors-ligne (vtable non résolue, ou nécessite doigt / écriture SEP).
- Rien ici n'est `vérifié` au sens matériel. Les **noms** d'opérations/méthodes sont `source: kext` (hypothèse de rôle),
  les **adresses** et la **structure** sont VU.

Binaire : `macos/kernel.macho` (fileset macOS 13.5), bundle `com.apple.driver.AppleMesaSEPDriver`.
Outils : `analysis/kext/ksyms.py`, `analysis/kext/kdis.py` (venv capstone). Traces citées : C3, C8, C12, C20 (voir
`docs/sensor_hw.md`, `docs/messages.md`, `docs/sbio_sequence.md`).

---

## 0. Réponse courte (le verdict d'abord)

**Le balayage n'est PAS armé par un opcode EP 0x08 unique à charge fixe que le pilote pourrait rejouer.** Il est piloté
par une **machine à états interne au kext**, cadencée par des **timers**, qui appelle une méthode du capteur
(`AppleMesaAccessory::setCommandMode(mode)`), laquelle émet la commande de balayage vers le capteur. Côté capteur (SPI,
VU C20) le passage en balayage se voit **après la trame SPI de contrôle `0x40`** : `0x10 02 21 80 04 …` (armé, attend un
doigt). Les opcodes EP 0x08 vus autour d'un verrouillage (`0x2b 0x2b 0x7d 0x2b`, `0x7c`, `0x40 IsXARTAvailable`) sont du
**ménage** (cache config / liste devices / disponibilité xART), **PAS** le déclencheur du balayage (corrige l'hypothèse
de `messages.md` l.538).

Deux prérequis DURS, sinon pas de `0x11` possible :
1. **Le patch capteur fourni par le SEP doit être chargé** (init `0x5f`→bloc SPI `0x60`). Sans patch, le capteur ne
   sort pas des états à octet-2 = `60` et **n'atteint jamais** `0x11` (VU C20, `sensor_hw.md` l.112/123).
2. **La porte d'auto-match doit être satisfaite** : `checkAutoMatchConditions` exige bio activée pour déverrouillage +
   **au moins un gabarit** + pas de lockout (VU, §3). Sans gabarit lié / sans état keybag autorisant la bio, le kext
   **n'arme pas** la boucle de balayage — ce qui explique précisément le capteur figé en `0x00` côté natif.

---

## 1. La chaîne d'armement dans le kext (VU, adresses)

### 1.1 Fonctions et leur rôle (VU, `source: kext`)

| méthode (symbole) | VA | rôle (hyp. nom) |
|---|---|---|
| `commandStartFdet()` | `0x9791bb0` | passe le mode de commande à **4** (détection de doigt « one-shot » / match) |
| `commandStartBgFdet()` | `0x97920e8` | passe le mode de commande à **5** (**détection de fond** = balayage continu) |
| `IOBiometricService::switchCommandMode(command_mode_t)` | `0xa448200` | applique le mode (appelé par les deux ci-dessus : `w1=4` / `w1=5`) |
| `IOBiometricService::getCommandMode()` | `0xa4481f4` | lit le mode courant |
| `autoMatchConditionsHandler(IOTimerEventSource*)` | `0x9785ce8` | **timer** ; tail-call → `checkAutoMatchConditions(false)` |
| `checkAutoMatchConditions(bool)` | `0x979221c` | **la porte** (gating, §3) |
| `sensorStateHandler(IOTimerEventSource*)` | `0x978848c` | **timer** ; aiguille selon `_sensorState` vers startCapture / idleSensor / pauseCapture / forceNoMatch |
| `startCapture()` | `0x979a6f0` | **démarre le balayage** : commande capteur + `_sensorState=4` + notif clients + publie `ScanningState` |
| `pauseCapture()` | `0x979a944` | met en pause (assert `_sensorState == kSensorCaptureState`) |
| `idleSensor()` | `0x9794308` | **remet au repos** (inverse de startCapture) |
| `updateScanningProperty()` | `0x9789cd4` | publie l'état de balayage dans l'IORegistry (`ScanningState`) — pur rapport |
| `AppleMesaAccessory::setCommandMode(MACommandMode,bool,block)` | `0x97a8500` | **la commande capteur** (via bloc async, cœur dans `_block_invoke` `0x97a8698`) |
| `AppleMesaAccessory::readFingerState(block)` | `0x97a8bd0` | lit l'état doigt du capteur |
| `getSensor()` | `0x9795c30` | renvoie `_sensor` (= l'`AppleMesaAccessory`) à `this+0x1e8` |
| `sepTransact(...)` | `0x97a5b60` | primitive mailbox EP 0x08 (slot virtuel **+0x9e0**) — **PAS** utilisée par le chemin balayage |

### 1.2 Le flux (VU + DÉDUIT)

```
[client bio] commandStartBgFdet()  → switchCommandMode(5)   (ou commandStartFdet → mode 4)   [VU]
timer autoMatchConditionsHandler() → checkAutoMatchConditions(false)  [PORTE, §3]            [VU]
timer sensorStateHandler()  --selon _sensorState-->  startCapture() / idleSensor() / pauseCapture()  [VU]
startCapture():                                                                               [VU]
   si _sensorState ∈ {3,5,6,7}   (test `1<<_sensorState & 0xe8`, VA 0x979a750..0x979a76c)
     getSensor()->setCommandMode(...)   (appel virtuel slot +0x8b0 sur l'AppleMesaAccessory)  [VU appel ; cible DÉDUITE]
     _sensorState = 4                                                                          [VU]
     messageMesaClients(0xe3ff8001, len 0x5a)   (notif userspace, PAS le SEP)                  [VU]
     updateScanningProperty()           (publie ScanningState)                                 [VU]
```

- `startCapture` **ne fait pas de `sepTransact`** (slot +0x9e0) : la commande capteur passe par l'appel virtuel **slot
  +0x8b0** sur `getSensor()` (= `_sensor` à `this+0x1e8`), objet de classe **`AppleMesaAccessory`** (VU : `getSensor`
  lit `[this+0x1e8]`, et les helpers l'appellent `bioDevice`/`MesaSource`). Le `0xe3ff8001` est un **sélecteur de message
  vers les clients userspace** (biometrickitd), **pas** un opcode SEP (VU : appelle `messageMesaClients 0x979facc`). Les
  longueurs `0x5a` (startCapture) / `0x59` (idleSensor) / `0x5b` (pauseCapture) encodent l'événement d'état notifié.
- `idleSensor` et `pauseCapture` suivent le **même motif** : `getSensor()->setCommandMode(...)` → écrit `_sensorState` →
  `messageMesaClients(0xe3ff8001, 0x59/0x5b)` → `updateScanningProperty`. idleSensor est l'inverse exact de startCapture.
- `autoMatchConditionsHandler` appelle d'abord une méthode de file (`[this+0x2bb0]`+0x178) puis **tail-call
  `checkAutoMatchConditions(false)`** (VU 0x9785d9c). C'est le timer qui, périodiquement, re-vérifie la porte et
  (re)lance une tentative/relance le balayage. → le balayage est **cadencé**, ce qui explique les relances périodiques.

### 1.3 La commande capteur elle-même : `AppleMesaAccessory::setCommandMode` (VU partiel)

- `setCommandMode(mode, checkFingerState, block)` (`0x97a8500`) **empile un bloc** (this/args sur la pile) et le dispatche
  (`bl 0x8adb988`) ; le travail réel est dans `setCommandMode_block_invoke` (`0x97a8698`). (VU)
- Dans le `_block_invoke` : lit `commandMode` (`[x0+0x30]`), **`cmp #5`** (le mode 5 = fond est traité à part), l'écrit
  dans `accessory+0xe4`, puis fait une **cascade d'appels virtuels** vers le fournisseur bas niveau, dont un **slot
  +0x890** (VA 0x97a87b4, `ldr x9,[x16,#0x890]`). (VU)
- **INCONNU** : la cible concrète du slot +0x890 (frame SPI exacte, ou transaction mailbox) n'est **pas** résolue
  statiquement (2-3 sauts de vtable sur le fournisseur). C'est **là** que naît, DÉDUIT, la trame SPI `0x40` observée en
  trace (§2). On ne sort donc **aucun octet** de commande d'armement depuis le kext : seule la trace le donne (§2).

**`command_mode_t` / `MACommandMode` (DÉDUIT des appelants)** : `4` = Fdet (via `commandStartFdet`), `5` = BgFdet / fond
(via `commandStartBgFdet`, branche spéciale `cmp #5`). Valeurs 0..3 non énumérées cette session (repos/idle/enroll/capture
probables — INCONNU précis).

---

## 2. Volet SPI : la trame qui déclenche le balayage (VU trace C20)

Source : `docs/sensor_hw.md` §C20 (`traces/20261110-003201_c20-doigt-spi`, `vérifié macOS` 7/7 pour la pose), relu ce jour.
Les octets ci-dessous sont les 9 octets d'état renvoyés par la trame SPI `0x10` (après `80 20 00 10 00 00 00`).

| État SPI (body) | occurrences | moment (VU) | sens (hyp.) |
|---|---|---|---|
| `00 29 01 00 7c 52 33 00 16` / `00 00 21 00 0c …` | 17 | après chargement du patch ; après chaque résultat | **repos, patch chargé** (octet-2 `21`/`01`, dernier `16`) |
| `11 06 21 00 0c 00 00 00 00` | 9 | **après la trame SPI `0x40`** | **balayage qui démarre** |
| `11 02 21 80 04 80 80 80 80` | 218 | **toutes les ~0,5 s en attente** | **armé, attend un doigt** |
| `13 00 21 00 0e 00 00 00 00` | 8 | ~80 ms avant « réponse prête 0x7200 » | **doigt détecté, image en cours** |
| `07 … 8e 00 72 00 00` | 37 | avant chaque lecture de réponse | **réponse prête** ; longueur = octets 5-6 = **0x7200** |
| `10 02 21 00 06 …` | 14 | après un mauvais doigt | attend le lever de doigt |

- **VU** : le passage `repos (00…21/01) → 11 06 (balayage démarre) → 11 02 21 80 04 (armé)` survient **après la trame SPI
  de contrôle `0x40`** (7 octets). La trame SPI `0x30` apparaît **après le résultat** (arrêt / retour repos). (C20,
  `sensor_hw.md` l.81/98/116-117.) ⇒ **`0x40` SPI = reprise/start du balayage ; `0x30` SPI = arrêt.**
- **ATTENTION, deux `0x40` sans rapport** : la **trame SPI `0x40`** (couche capteur, 7 octets) ≠ l'**opcode EP 0x08
  `0x40 IsXARTAvailable`** (couche mailbox SEP, §G). Ne pas les confondre.
- **DÉDUIT** : `0x40`/`0x30` sont des trames **courtes (7 octets)**, de la même classe que les trames en clair
  `0x10`/`0x78`/`0x70` que `tools/mesa_hello.sh` émet nativement **sans le SEP** (VU `sensor_hw.md` §MESA-HELLO).
  Donc `0x40` est **plausiblement émissible en clair par l'AP**. **NON testé** : mesa_hello n'a essayé que `0x78/0x10/0x70`,
  jamais `0x40`. À tranch er par un essai ciblé (lecture/contrôle, pas d'écriture SEP).
- **Est-ce AP-autonome ou relais SEP ?** — **INCONNU tranché.** Le modèle établi (`sensor_hw.md` §interprété) dit que
  chaque **bloc chiffré** (`0x55/0x60/0x73`) suit une commande SEP ; mais les **trames courtes de contrôle** sont générées
  par l'AP. Le kext montre que l'armement part de `AppleMesaAccessory::setCommandMode` (couche AP), ce qui penche
  **AP-autonome** pour `0x40` — mais la cible du slot +0x890 n'étant pas résolue (§1.3), on ne **prouve** pas l'absence
  d'aller-retour SEP. **Statut : DÉDUIT AP-autonome, non prouvé.**
- **Contrainte dure (VU)** : avant le patch (bloc `0x60` venu du SEP, init `0x5f`), le capteur ne montre que des états à
  octet-2 = `60` et **n'atteint jamais** `0x11` (`sensor_hw.md` l.112/123). ⇒ **le patch SEP est un prérequis absolu** ;
  émettre `0x40` sur un capteur nu ne donnera pas `0x11`.

---

## 3. Prérequis d'état côté SEP/kext — la porte `checkAutoMatchConditions` (VU)

Reprend `docs/sbio_match.md` §3 (relu). `checkAutoMatchConditions(bool)` (`0x979221c`) est **la porte AP** : le kext
n'arme la boucle (et donc le balayage de match) **que** si elle passe. Appels VU (symboles résolus) :

| appel (VA) | symbole (VU) | effet si faux |
|---|---|---|
| `0xa43beec` | `IOBiometricService::isEnabledForUnlock(CachedUserContext*)` | **bail** — pas d'armement |
| `0xa43c160` | `IOBiometricService::isAtLeastOneLocked()` | bail |
| `0xa43c280` | `IOBiometricService::isAtLeastOneWithoutPasscodeLockout()` | bail |
| `0xa43c4c0` | `IOBiometricService::isAtLeastOneWithTemplates()` | **bail (pas de gabarit → pas d'armement)** |
| `0xa43ad70` | `IOBiometricService::lockCommandAccess()` | sérialise |

Et `checkAutoMatchLockoutConditions()` (`0x9791998`/`0x9784818`) lit `CachedUserContext::getLockState()` (le u16
lockState des notifs TAG 0x01) et teste ses bits (lockout).

**Conséquence directe pour le bug « figé en 0x00 » :** le chemin natif a chargé la catacombe (`0x6d`) mais, tant que le
SEP/kext ne considère pas qu'il y a **un gabarit lié à l'utilisateur** et que **la bio est autorisée pour déverrouillage**,
`checkAutoMatchConditions` **ne passe pas** → `startCapture` n'est jamais atteint → pas de `setCommandMode` → pas de
`0x40` → capteur reste en repos `0x00`. **C'est le comportement attendu, pas une anomalie de transport.**

### Les requêtes de boot bio : nécessaires à l'armement, ou informatives ? (VU / INCONNU)

De `docs/sbio_sequence.md` §1.3 (C12) et `messages.md` §SBIO — toutes `[SEP]`, charges VU :

| opcode EP 0x08 | nom (kext) | A (AP→SEP) VU | B (SEP→AP) VU | rôle / nécessité à l'armement |
|---|---|---|---|---|
| `0x7c` | GetBioDeviceList | 0 | en-tête 0x1c + **0x2c o** | **informatif** (liste devices, pas de gabarit) — `messages.md` §G |
| `0x6b` | GetCatacombState | 0 | (non relevé octet-près) | informatif (état catacombe) |
| `0x79` | GetCatacombGroupState | 0 | (non relevé octet-près) | informatif |
| `0x54` | RequestTopologyOfTemplate | **0x14** = `f5010000` + **16 o d'id de gabarit** | **0xbf4 o** (enregistrement) | **charge l'enregistrement du gabarit** ; nourrit le match. L'**id 16 o** doit venir du **vrai gabarit enrôlé** (stable entre boots, VU C5-C9) |
| `0x6d` | LoadCatacomb | 0xf4 puis ~0x92xx (frag) | — | **import des gabarits** (prérequis « au moins un gabarit ») |
| `0x2b` | cacheProtectedConfigurationSpecific | **4 o** | **0x20 o** | cache de config ; ménage |
| `0x7d` | updateOperationDeviceList | 0 | — | ménage (rafraîchit la liste d'opérations) |
| `0x40` | IsXARTAvailable | (A non relevé ; query) | (non relevé) | **informatif** : disponibilité xART |

- **Strictement nécessaire à l'armement (DÉDUIT via la porte §3)** : qu'il existe **un gabarit** côté SEP → `0x6d`
  (import) ; et que la bio soit autorisée (état keybag/lockState). `0x54` est nécessaire au **match** (il monte
  l'enregistrement du gabarit), donc à l'étape qui suit le balayage.
- **Informatif (DÉDUIT)** : `0x7c`, `0x6b`, `0x79`, `0x40 IsXARTAvailable` = lectures d'état pour biometrickitd ; pas de
  preuve qu'ils conditionnent l'armement.
- **NON reproductible sans capture dédiée (VU négatif)** : la charge du `0x54` embarque **16 o d'identifiant de gabarit**
  propres à l'enrôlement ; on ne peut pas la fabriquer à l'aveugle. Idem le blob `0x6d` = gabarits macOS (scellés à l'état
  macOS). ⇒ ces trames ne sont pas « inventables » : elles dépendent d'un enrôlement réel.

---

## 4. Comment l'AP sait que l'armement a réussi, et la transition au doigt (VU trace)

- **Confirmation « armé »** — il n'y a **pas** de notification EP 0x08 dédiée « armé » sur le fil. Côté kext, l'état est
  publié dans l'IORegistry (`ScanningState`, via `updateScanningProperty`) et poussé aux clients userspace
  (`messageMesaClients 0xe3ff8001`). **Pour le pilote, le signal fiable = la lecture d'état SPI `0x10`** : `body[0] == 0x11`
  (`11 02 21 80 04 …`, réémis ~toutes les 0,5 s). (VU C20, `sensor_hw.md`.)
- **Broche d'interruption** : gpio0 195 = « donnée prête », active haute, monte quand une réponse est en attente, retombe à
  la lecture d'état `0x10` (VU Linux, 3 passes, `sensor_hw.md` l.128-138). ⇒ le pilote peut attendre la montée au lieu de
  scruter.
- **Transition à la pose du doigt (VU C20, 7/7)** :
  ```
  0x11 02 21 80 04   (armé, attend)
     → 0x13 00 21 00 0e   (doigt détecté, image en cours)      [~80 ms]
     → 0x07 … 8e 00 72 00 00   (réponse prête, longueur = 0x7200)
  ```
  Puis l'AP lit l'image (trame SPI `0x13` → réception de **0x7200** octets, 12 tranches de 0x980) et la pousse au SEP en
  `> EP=0x08 0x65` (cf. `docs/match_relay_spec.md` §1/§3). **C'est l'attente `0x11 → 0x13 → 0x07(0x7200)` que le pilote
  doit guetter** pour savoir qu'un doigt est capturable.

---

## 5. Verdict pour le pilote (la plus petite séquence émissible, et ce qui bloque)

**Il n'existe pas de « petite séquence d'opcodes EP 0x08 à charge VU » qui arme le balayage à elle seule.** L'armement
est un **état** piloté par la machine à états du kext, dont la sortie concrète vers le capteur est
`AppleMesaAccessory::setCommandMode(mode)` (slot +0x890 non résolu) ⇒ **aucun octet d'armement n'est extractible du kext**.
Ce qu'on peut affirmer honnêtement :

1. **Chemin le plus prometteur (DÉDUIT, à tester, sans écriture SEP)** : émettre la **trame SPI de contrôle `0x40`**
   (7 octets, classe « clair » comme `0x78/0x10/0x70` déjà émis par `mesa_hello`) **après que le patch SEP est chargé**,
   puis **lire l'état SPI `0x10`** et vérifier `body[0]==0x11`. Si `0x11` apparaît → l'armement est **AP-autonome** et le
   pilote n'a besoin d'aucune commande SEP supplémentaire pour balayer. **Non prouvé** (mesa_hello n'a pas testé `0x40`).
   Essai = lecture/contrôle capteur, pas une écriture SEP ; reste sous la discipline capteur habituelle.

2. **Prérequis non contournables** (sinon `0x11` impossible, VU) :
   - **patch capteur chargé** (init `0x5f` → bloc SPI `0x60`, venu du SEP) — déjà fait dans la route native d'init ;
   - si l'armement s'avère **non** AP-autonome (cas relais SEP), il faut que la **porte `checkAutoMatchConditions`** soit
     satisfaite côté SEP : **gabarit présent + bio autorisée** → c'est l'enrôlement/catacombe + l'état keybag, pas une
     commande de transport.

3. **Ce qui n'est PAS inventable** (VU négatif) : la charge du `0x54` (id de gabarit 16 o) et le blob `0x6d` (gabarits) —
   ils dépendent d'un enrôlement réel ; et la cible exacte du slot +0x890 (frame d'armement précise si elle diffère de la
   trame SPI `0x40`). Ne pas fabriquer ces octets.

**Synthèse honnête :** le capteur figé en `0x00` côté natif est **cohérent** avec « la boucle d'armement n'a jamais été
lancée » (le pilote rejoue l'init puis s'arrête — il n'émet pas l'équivalent de `startCapture`/`setCommandMode`, et/ou la
porte d'auto-match n'est pas satisfaite). Le prochain pas à **tester** (hors écriture SEP) est la **trame SPI `0x40`**
après patch ; s'il n'arme pas, l'armement passe par la porte SEP (gabarit + bio autorisée), qui relève de l'enrôlement et
de l'état keybag, pas du transport capteur.

---

## 6. Points ouverts (listés honnêtement)

- **INCONNU** : cible concrète du slot virtuel **+0x890** de `AppleMesaAccessory::setCommandMode` (frame SPI exacte ou
  transaction mailbox). Non résolu statiquement (sauts de vtable). ⇒ l'octet d'armement ne vient que de la trace (`0x40`).
- **INCONNU** : `0x40`/`0x30` SPI sont-ils strictement AP-autonomes (clair) ou comportent-ils un aller-retour SEP ?
  Non prouvé. Test `mesa_hello`-like requis.
- **INCONNU** : valeurs exactes de `MACommandMode` 0..3 (seuls 4=Fdet, 5=BgFdet sont rattachés à un appelant).
- **INCONNU** : charges A/B octet-près de `0x6b`, `0x79`, `0x40 IsXARTAvailable` (non relevées cette session).
- **DÉDUIT, non vérifié** : nécessité réelle (vs informatif) des requêtes de boot bio ; tranché seulement par un run natif
  qui les omet une à une.
- **Dépendance enrôlement** : `0x54` (id gabarit) et `0x6d` (gabarits) non reproductibles sans enrôlement réel (scellés à
  l'état macOS pour la Route B) — hors scope de l'armement de transport.
