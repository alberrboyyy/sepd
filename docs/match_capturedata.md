# match_capturedata.md — d'où viennent les champs de CONTEXTE du `0x06` (IOMesaCaptureData), et lesquels manquent au `0x07`

2026-12-11 — reverseur (Opus 4.8, capstone, hors-ligne, lecture seule). **But :** trancher, champ par champ, si le
contexte de capture que `asyncCaptureHandler` met dans le `0x06` est (a) dérivable par l'AP depuis l'image/le capteur,
(b) renvoyé par une réponse SEP antérieure, ou (c) purement interne AP (compteur/horodatage) — afin de construire un
`0x06` de match **correct (pas forgé)** pour que le `0x07` rende `imageForMatching`. SYNTHÈSE + re-VU ciblée.
**Protocole / format / sémantique UNIQUEMENT. Aucune clé, aucun secret, aucun jeton, aucun gabarit, aucun octet
d'image.** Rien ici n'est `vérifié` au sens matériel.

Réf. : `match_0x191.md` §3 (qu'il CORRIGE sur 3 points, voir §0.1), `match_pass_wire.md` §2/§3-bis, `sbio_match.md`
§1-§3, `messages.md` §SBIO (l.285, l.579, l.1085-1093), `sensor_hw.md`. Binaire : `macos/kernel.macho` (fileset
13.7.8, base VA `0xfffffe0000000000` ; adresses ci-dessous en forme courte, préfixe `0xfffffe00` retiré).
Bundles : `com.apple.driver.AppleMesaSEPDriver`, `com.apple.iokit.IOBiometricFamily`.

## Convention de statut
- **VU** = lu dans le désassemblage de cette session (adresse donnée) ou dans une capture.
- **DÉDUIT** = interprété par recoupement. **INCONNU** = non déterminable depuis ces sources.
- Tout est **`source: kext`** sauf le résultat du run natif, repris de la consigne = **`source: trace` (run natif)**.

---

## 0. Fonctions et adresses VU (13.7.8)

| symbole | VA | rôle |
|---|---|---|
| `AppleMesaSEPDriver::asyncCaptureHandler(IOTimerEventSource*)` | `0x9785f10` | **construit** le `0x06`, émet `0x23/0x06/0x65/0x07`, gate `0x09` |
| `AppleMesaSEPDriver::handleCapture(BiometricSensorCapture*)` | `0x97a01d0` | reçoit l'image, **crée** la `IOMesaCaptureData` et appelle `handleCaptureData` |
| `AppleMesaSEPDriver::handleCaptureData(IOMesaCaptureData*)` | `0x97a05d8` | **peuple** les champs de session de la captureData puis l'**enfile** |
| `IOMesaCaptureDataLocal::create(AppleBiometricSensor*, OSData*)` | `0x9783780` | alloue l'objet (capteur **intégré** = sous-classe *Local*) |
| `IOMesaCaptureDataLocal::init(AppleBiometricSensor*, OSData*)` | `0x978386c` | stocke l'OSData image à `+0x28` |
| `IOMesaCaptureData::init(OSObject* source)` (base) | `0x978337c` | `[+0x10]=source`, **`[+0x18]=mach_absolute_time()`** |
| `IOMesaCaptureData(Local)::getSourceType` / `getSource` | `0x978480c` / `0x9784818` | slot vtbl `+0x138` (0/1/2) / `+0x140` (ptr) |
| `…::getCaptureCounter` / `getButtonState` / `getWakeOnMenuPinUsed` / `getDriveVoltage` | `0x9784824` / `0x9784830` / `0x978483c` / `0x9784848` | slots vtbl `+0x148` / `+0x150` / `+0x158` / `+0x160` |
| `AppleMesaSEPDriver::bioDeviceFromCaptureData(biodevice_v1_t*, IOMesaCaptureData*, u64*)` | `0x97a1484` | remplit `biodevice_v1_t` (0x06 `+0x4f`) |
| `IOBiometricService::getCommandMode()` | `0xa4481f4` | renvoie **`[IOBiometricService+0x150]`** (= « getOperationDeviceState » des docs) |
| `IOBiometricService::switchCommandMode(command_mode_t)` | `0xa448200` | **pose** le command mode |
| `_mach_absolute_time` / `_IOMallocZeroData_external` / `_uuid_clear` / `_uuid_copy` | `0x8583188` / `0x8a795e4` / `0x8a511b4` / `0x8a511d0` | — |

### 0.1 Corrections de `match_0x191.md` §3 (VU cette session)
1. **`+0x48` n'est PAS « assessment »** : c'est **`getCaptureCounter()`** (= l'**index d'image** de l'opération). VU
   `0x97864c0` (slot `+0x148`) → `str w0,[x24,#0x48]`. L'« assessment » est un champ de la **réponse** `0x07` (`+0x02`),
   pas du `0x06`.
2. Les « slots » `+0x148/+0x150/+0x158` sont des **méthodes virtuelles** de la captureData, pas des champs de données :
   `+0x148=getCaptureCounter` (`[obj+0x30]`), `+0x150=getButtonState` (`[obj+0x34]`), `+0x158=getWakeOnMenuPinUsed`
   (`[obj+0x35]`). (Discriminateurs PAC VU : `0xc10`, `0xf414`, `0xf700`.)
3. **`+0x08` ET `+0x09` sont posés par la MÊME condition** `getCaptureCounter()==4` (VU `0x9786310`/`0x97862d0`). Le
   distinguo enrôlement/match ne vient PAS de ces deux bits mais du **command mode** (`+0x12`/`+0x13`, §4).

---

## 1. CYCLE DE VIE de l'objet `IOMesaCaptureData` (VU)

`handleCapture@0x97a01d0` : lit l'image du capteur (`getCaptureBufferFromIOMD` → `OSData`), puis
**`IOMesaCaptureDataLocal::create(sensor=[this+0x1e8], captureBuffer=OSData)`** (VU `0x97a02a8`), puis
`handleCaptureData(this, captureData)` (VU `0x97a02bc`). Pour le **capteur intégré**, c'est toujours la sous-classe
**`IOMesaCaptureDataLocal`** (`getSourceType()==1`). L'objet est alloué par `OSObject_typed_operator_new` (zéro-initialisé).

**Champs posés à la CONSTRUCTION** (VU) :
| offset objet | source VU | nature |
|---|---|---|
| `+0x10` | `init(source)` → `str source,[this+0x10]` (`0x97833e0`) | pointeur capteur (`AppleBiometricSensor`) |
| `+0x18` | **`mach_absolute_time()`** → `str x0,[this+0x18]` (`0x97833e8`) | **horodatage AP** (= le « handle ») |
| `+0x28` | `Local::init` → `str OSData,[this+0x28]` (`0x97838bc`) | l'OSData image |

**Champs posés par `handleCaptureData` AVANT l'enfilage** (VU, captureData dynamic-cast *Local* en x21, driver en x19) :
| offset objet | source VU (addr) | valeur |
|---|---|---|
| `+0x20` | `strb wzr,[x20,#0x20]` (`0x97a0b9c`) | **mis à 0** (seule écriture VU ; = `chargerOn` du `0x06`) |
| `+0x30` | `ldr w8,[x19,#0x1c2c] ; str w8,[x21,#0x30]` (`0x97a0bfc`-`c00`) | **compteur AP `[this+0x1c2c]`** (index d'image, voir §2) |
| `+0x34` | calcul device-state (`0x97a0c04`-`c3c`) | `buttonState` (dérivé de `[this+0x204]`, `[this+0x398]`, et deux horloges `[x26+0x30]`/`[x26+0x20]`) |
| `+0x35` | `([this+0x1c2c]==0) ? … ` (`0x97a0ce8`-`cfc`) | `wakeOnMenuPinUsed` (dérivé du compteur) |

Puis `enqueueObject(captureData)` (`0x97a0d40`) **et `[this+0x1c2c] += 1`** (VU `0x97a0d50`-`d58`). Donc le
**compteur d'image est une variable d'état du PILOTE**, incrémentée à chaque capture enfilée, remise à 0 en début
d'opération. **Aucune valeur de la captureData ne provient d'une réponse SEP.**

---

## 2. RÉPONSES AUX QUESTIONS 1 / 2 / 2bis / 3 — tranche (a)/(b)/(c) champ par champ

Le `0x06` (tampon `x24`, **alloué zéro** par `IOMallocZeroData`, VU `0x9786244`) est rempli par `asyncCaptureHandler`.
Voici, pour chaque champ de CONTEXTE, la source VU et le verdict **(a)** dérivable AP depuis image/capteur / **(b)**
d'une réponse SEP / **(c)** interne AP pur.

| `0x06` off | champ | d'où (VU, addr dans `asyncCaptureHandler`) | tranche | reconstructible en natif ? |
|---|---|---|---|---|
| `+0x00` | matchFlags | `[this+0x1d70]` (`0x9786258`), fourni par le client | **(c)** | OUI — constante de l'opération (auto-match = 0) |
| `+0x04` | postpone | `(matchFlags&0x109)==0 && flags device [this+0x21f+0x13f/+0x140]` (`0x978637c`) | **(c)** | OUI (drapeau ; 0 sûr pour un 1er match) |
| `+0x05` | chargerOn | `[captureData+0x20]` **= 0** (posé par handleCaptureData) | **(c)** | OUI = **0** |
| `+0x07` | firstImage | `getCaptureCounter()==0` (`0x9786350`) ⇐ `[this+0x1c2c]` | **(c)** | OUI = **1** pour la 1re image |
| `+0x08` | lastImageEnroll | `getCaptureCounter()==4` (`0x9786310`) | **(c)** | OUI = **0** (1re image) |
| `+0x09` | lastImageMatch | `getCaptureCounter()==4` (`0x97862d0`) | **(c)** | OUI = **0** (1re image, voir §3) |
| `+0x12` | device-state « Match » | `getCommandMode()==2` → 1 (`0x9786530`-`38`) | **(c)** | OUI = **1** en match (§4) |
| `+0x13` | device-state « Enroll » | `getCommandMode()==3` → 1 (`0x9786518`-`20`) | **(c)** | = 0 en match |
| `+0x40` | handle | `[captureData+0x18]` = `mach_absolute_time()` (`0x978648c`) | **(c)** | OUI — horodatage ; **non validé** (§2bis) |
| `+0x48` | **captureCounter / index image** | `getCaptureCounter()` ⇐ `[this+0x1c2c]` (`0x97864c0`) | **(c)** | OUI = **0** (1re image) |
| `+0x4c` | wakeOnMenuPinUsed | `getWakeOnMenuPinUsed()` ⇐ `[captureData+0x35]` (`0x9786508`) | **(c)** | OUI (≈0) |
| `+0x4d` | buttonState | `getButtonState()` ⇐ `[captureData+0x34]` (`0x978628c`) | **(c)** | OUI (0 = pas de bouton, capteur intégré) |
| `+0x4f` | **biodevice_v1_t** | `bioDeviceFromCaptureData()` (`0x9786550`) | **(a)** | OUI — **constante** `{01 00 00 00, 00×16}` (§2 Q2) |
| `+0x67` | userID | `[this+0x1d74]` (`0x9786254`), fourni par le client | **(c)** | OUI (uid, p.ex. 0x1f5) |
| `+0x7f` | champ session | `[this+0x1dc0]` — **seulement si matchFlags bit4** | **(c)** | = absent/0 en token-less |
| `+0x6b/+0x7b/+0x83/+0x93/+0x97` | bloc ACM | copies `[this+0x1d78/1d8c/1db0/1dac]` **seulement si bits 1/3/4** | **(c)** | **ABSENT** en token-less (ne rien poser, §match_0x191 §2) |

**Verdict Q1 : AUCUN champ du `0x06` ne provient d'une réponse SEP (aucun (b)).** Tout le contexte est soit un
**compteur/horodatage interne du pilote** (handle, captureCounter et les trois drapeaux qui en dérivent), soit un
**état de commande/périphérique de l'AP** (command mode, button, charger), soit une **constante** (biodevice intégré),
soit **fourni par le client** (matchFlags, userID). **Donc tout est reconstructible en natif sans secret.**

### Q2 — `biodevice_v1_t` (`+0x4f`) : structure, taille, origine (VU)
`bioDeviceFromCaptureData(out, captureData, u64*)` (VU `0x97a1484`) :
- lit `getSourceType()` (slot `+0x138`) : **0 → `out = {u32 0}`**, **1 (capteur intégré *Local*) → `out = {u32 1}`
  puis `uuid_clear(out+4)`** (16 o mis à 0, VU `0x97a1570`-`78`), **2 (accessoire) → `out = {u32 2}` + `uuid_copy`
  d'un UUID lu dans l'objet accessoire `[accessory+0x98]`** (VU `0x97a1550`) et `[accessory+0x32]` → `u64*`.
- Structure : **`biodevice_v1_t = { u32 deviceType; uuid_t deviceId; }` = 20 o** (occupe `0x06 +0x4f..+0x62`).
- **Pour le Touch ID intégré (Local) : `deviceType = 1`, `deviceId = 0` (uuid_clear). AUCUN numéro de série n'est
  transmis** — seul le chemin **accessoire** (clavier Magic Keyboard) porte un UUID device. ⇒ **`+0x4f` =
  `01 00 00 00` suivi de 16 octets nuls**, constante **reconstructible sans rien lire du capteur ni du SEP**. (VU)

### Q2bis — handle (`+0x40`) : attribué par le SEP ? validé ?
**NON.** `+0x40` = `[captureData+0x18]` = **`mach_absolute_time()`** posé par l'AP à la création (VU `0x97833e8`).
Le SEP **ne l'attribue pas** et **ne le valide pas** : il le **recopie** dans la réponse `0x07` à `+0x44`
(`match_pass_wire.md` §3-bis, VU trace C8 9/9) ; côté AP, `handleMatch` recharge `[captureData+0x18]` dans
`[this+0x1cb8]` pour corréler (`match_0x191.md` §4). **C'est une pure corrélation AP ⇒ toute valeur non nulle convient**
(le `handle=1` du run natif est acceptable ; **ce n'est pas le bloqueur**). (VU + DÉDUIT pour « non validé » : le SEP
ne reçoit aucune autre référence de ce handle que l'écho.)

### Q3 — device-state `+0x12`/`+0x13` : quelle valeur, d'où
`getCommandMode()` renvoie **`[IOBiometricService+0x150]`** (VU `0xa4481f8`), posé par `switchCommandMode()`
(VU `0xa448200`). L'énumération `command_mode_t` (table `0x7f9afe0`, chaînes VU) : **0 None, 1 Idle, 2 Match,
3 Enroll, 4 PresenceDetect, 5 BgPresenceDetect, 6 Count**. Dans le `0x06` : **mode 2 (Match) → `+0x12 = 1`** ;
mode 3 (Enroll) → `+0x13 = 1` ; tout autre → **ni l'un ni l'autre** (VU `0x9786518`-`0x9786544`). ⇒ **Pour un match,
`+0x12 = 1`.** C'est un **état AP** (pas de requête EP 0x08, pas la réponse `0x7c`) : l'AP le connaît parce qu'il a
lui-même basculé en mode Match. En natif, l'AP **sait** qu'il fait un match ⇒ **poser `+0x12 = 1` directement.** (VU)

---

## 3. INCOHÉRENCE du `0x06` du run natif (DÉDUIT à partir du VU §2)

Le run natif a posé **`firstImage=1` (+0x07) ET `lastImageMatch=1` (+0x09)** simultanément. Or ces deux drapeaux
dérivent du **même** compteur `getCaptureCounter()` :
- `+0x07 firstImage = (counter == 0)`
- `+0x09 lastImageMatch = (counter == 4)` **et** `+0x08 lastImageEnroll = (counter == 4)`

`counter` ne peut pas valoir **0 et 4** à la fois. Un `0x06` « firstImage=1 + lastImageMatch=1 » est donc un état que
macOS **n'émet jamais** (VU : les deux conditions sont exclusives, et macOS pose `+0x08` et `+0x09` **ensemble**).
De plus le run laisse `+0x48` (l'index d'image lu par le SEP) implicitement à 0, ce qui **contredit** `lastImageMatch=1`.
**Pour une 1re (et unique) image de match** — c'est le cas de l'unlock en trace, UNE image par tentative
(`match_pass_wire.md` §5.1) — la combinaison cohérente est :
**`+0x07=1, +0x08=0, +0x09=0, +0x48=0`** (counter 0). **Le `lastImageMatch=1` du run est donc à mettre à 0.**

---

## 4. QUESTION 4 — ce que le SEP lit du `0x06` pour produire `imageForMatching`, et pourquoi le `0x07` erre

**Côté AP, VU :** après `0x06`+`0x65`, `asyncCaptureHandler` demande `0x07` **sans charge** (inLen=0) ; il n'y a
**aucune vérification d'un champ du `0x06`** avant le `0x07` dans le kext — le `0x07` est littéralement « donne-moi le
résultat du traitement de l'image que je viens de te livrer ». La réponse normale est **`0xc0` o** avec
`+0x06/+0x07 = 01 01` (`imageForMatching`/`imageForEnrolling`) et `+0x02 = purpose`. Le gate `0x09` exige
`[rép0x07 +0x02] == 2` (`match_0x191.md` §4).

**Côté SEP (INCONNU, non lisible) :** la décision `imageForMatching` dépend de l'image **et** du contexte `0x06`.
Le run natif reçoit `TAG=0xff` (erreur de transaction « hors-bande », pas une réponse `0xc0`) — **pas** un `0xc0` avec
`00 00`. Cela indique que le SEP **n'a pas produit de résultat de traitement** du tout, pas qu'il a jugé l'image
inexploitable. **DÉDUIT** (faisceau convergent, non prouvé) : le SEP ne reconnaît pas la livraison comme une opération
de match exploitable parce que le `0x06` **ne lui déclare aucun mode d'opération** :

1. **`+0x12` (command-mode = Match) manquant** — le run n'a pas peuplé la device-state. Sans elle, le `0x06` ne dit
   pas au SEP « ceci est une image de MATCH ». C'est le **candidat n°1** (le 0x23 `kImageProcessingInit` part avec
   inLen=0 : le mode n'est transmis au SEP QUE par `+0x12`/`+0x13` du `0x06`). (VU pour « 0x23 vide » + « +0x12 seule
   voie du mode » ; DÉDUIT pour la causalité SEP.)
2. **`+0x4f` biodevice manquant** — le SEP ignore de quel capteur vient l'image (type=1 attendu). **Candidat n°2.**
3. **Drapeaux incohérents** (§3) — `firstImage=1`+`lastImageMatch=1` est un état illégal ; le SEP peut le rejeter.

Autrement dit : l'échec du `0x07` est **le plus probablement un CONTEXTE manquant/incohérent dans le `0x06`**
(mode + biodevice + cohérence counter), **pas** un handle/biodevice « irréductiblement interne » qu'on ne saurait
reconstruire — tous ces champs sont (a)/(c), reconstructibles (§2).

---

## 5. VERDICT — le plus petit `0x06` de match correct (tout VU / dérivable, sans secret)

**Aucun champ critique n'est irréductible** : le handle est un horodatage non validé, le biodevice une constante,
le reste des compteurs/états AP. L'obstacle du `0x07` natif est **un `0x06` incomplet et incohérent**, pas un verrou.
Construire le `0x06` (total **0x97**, zéro-rempli, **sans** bloc ACM) ainsi, pour une **1re et unique image de match** :

| off | valeur | justification VU |
|---|---|---|
| `+0x00` matchFlags | **0** (auto-match) — ou 0x81 token-less-safe | `match_0x191.md` §2 ; ne JAMAIS poser bits 1/3/4 sans jeton |
| `+0x04` postpone | **0** | drapeau device, 0 sûr |
| `+0x05` chargerOn | **0** | `[captureData+0x20]`=0 (VU) |
| `+0x07` firstImage | **1** | counter==0 |
| `+0x08` lastImageEnroll | **0** | counter≠4 |
| `+0x09` lastImageMatch | **0** ← *corrige le run (était 1)* | counter≠4 ; macOS ne le pose jamais avec firstImage |
| `+0x12` device-state Match | **1** ← *AJOUT (manquait)* | command mode = 2 (Match), §4 |
| `+0x13` | **0** | pas enrôlement |
| `+0x40` handle | **valeur non nulle** (p.ex. horodatage monotone) | corrélation pure, non validé (§2bis) |
| `+0x48` captureCounter | **0** | index de la 1re image (cohérent avec firstImage) |
| `+0x4c` wakeOnMenuPinUsed | **0** | capteur intégré |
| `+0x4d` buttonState | **0** | pas de bouton |
| `+0x4f` biodevice | **`01 00 00 00` + 16 o nuls** ← *AJOUT (manquait)* | Local : type=1, uuid vide (§2 Q2) |
| `+0x67` userID | **uid** (0x1f5) | fourni client |
| reste `+0x01..+0x96` | **0** | tampon zéro-rempli |

**Différences avec le `0x06` du run natif :** (1) **ajouter `+0x12 = 1`** (device-state Match) ; (2) **ajouter le
biodevice `+0x4f = 01 00 00 00 ..0..`** ; (3) **mettre `+0x09 lastImageMatch = 0`** (il était à 1, état illégal) ;
(4) garder `+0x48 = 0`. Ce sont les trois/quatre champs manquants/erronés.

### Séquence amont (DÉDUIT)
Rien n'oblige à `0x7c GetBioDeviceList` ni à une requête qui « crée » un handle : la captureData et son handle sont
**fabriqués par l'AP** (§1), et le biodevice intégré est une **constante** (§2). La seule précondition d'ordre VU est
la séquence déjà connue **`0x23`(init) → `0x06` → `0x65`(image) → `0x07`** : le `0x23` arme le traitement d'image côté
SEP, le `0x06` fournit le contexte, le `0x65` l'image. **Émettre le `0x06` corrigé, puis `0x65`, puis lire le `0x07`.**

### Ce que tranche le run (classe neuve → `pending/` + go Albert)
- `0x07 → 0xc0` avec `+0x06/+0x07 = 01 01` et `+0x02 = 2` ⇒ **contexte réparé** (c'était bien `+0x12`/biodevice/
  cohérence) ; enchaîner `0x09` et parser `match_info_t` (`match_pass_wire.md` §3).
- `0x07 → TAG 0xff` encore ⇒ itérer (vérifier d'abord `+0x12`, puis biodevice, puis matchFlags/ userID) ; possibilité
  que le SEP exige un `switchCommandMode` **de son côté** non atteignable par le seul `0x06` — **INCONNU** (voir §6).

---

## 6. Points ouverts (honnêtes)
1. **Causalité SEP du `0x07` TAG=0xff** : DÉDUIT (SEPOS illisible). Que `+0x12`/biodevice soient LA cause exacte reste
   à prouver par le run. Le faisceau (contexte manquant + état de drapeaux illégal) est fort mais non prouvé.
2. **Command mode côté SEP** : `+0x12` déclare le mode **dans le `0x06`**. INCONNU si le SEP exige **en plus** un état
   interne établi par une commande AP antérieure (le kext passe par `switchCommandMode` **côté AP** ; aucune commande
   EP 0x08 dédiée « set mode » n'est VU — le mode semble ne voyager que par `+0x12`/`+0x13`). À surveiller si l'ajout
   de `+0x12` ne suffit pas.
3. **`+0x34 buttonState`** : calcul device-state (`[this+0x204]`, `[this+0x398]`, deux horloges) non entièrement
   décomposé ; pour le **capteur intégré sans bouton**, 0 est le cas attendu (DÉDUIT). Sans incidence probable.
4. **D2 (gating keybag)** et **D6 (bloc ACM)** restent ouverts et indépendants (`sbio_match.md` §3, `match_pass_wire.md`
   §Points ouverts) : un `0x06` correct fait réussir le `0x07`, mais le `0x09` suppose encore un gabarit lié à l'uid
   côté SEP.
5. Rien ici n'est `vérifié` natif : le `0x06` corrigé = **classe neuve → `pending/` + go d'Albert** avant tout envoi.
