# Extraction du fichier catacombe depuis macOS — chemin, format, viabilité

2026-12-10 — reverseur (Opus 4.8, ALARM, hors-ligne, lecture seule). **But** : pour servir la catacombe de
l'époque L au SEP natif SANS capture hyperviseur, trouver le/les **fichier(s)** que le démon biométrie lit au
boot et pousse en `0x6d` (EP 0x08), afin qu'Albert les copie depuis macOS vivant vers un support lisible par
Linux (EFI FAT).

**Protocole / chemin / format UNIQUEMENT. Aucune clé, aucun secret, aucune donnée biométrique extraite** : je
décris le CHEMIN et la STRUCTURE d'en-tête, je ne lis AUCUN corps scellé. Pas de dump. Pas de copie de code Apple.
Conventions : **VU** = lu directement (adresse kext, offset trace, chaîne binaire + `source: kext`/`source: trace`/
`source: userspace-bin`) ; **hypothèse**/**DÉDUIT** = interprété ; **INDÉTERMINÉ** = non tranchable hors-ligne.
**Rien ici n'est `vérifié` matériel.**

Sources : `macos/kernel.macho` (fileset 13.7.8, bundle `AppleMesaSEPDriver`) ; **`macos/extract/13.7.8/biometrickitd`**
(démon userspace, binaire universel x86_64+arm64e, extrait de l'IPSW public — c'est LUI qui construit le chemin) ;
traces HV `20261206-015145_hv-13_7_8-2nd-finger`, `20261206-021229_hv-13_7_8-delete-pwd` ; recoupe
`catacombe_0x6c_0x6d.md §3-4`, `match_template_source.md §2`, `driver/rust/sep-proto/src/daemon.rs`,
`/home/albert/mac-catacomb-135/`.

---

## VERDICT (synthèse)

**Approche « copier le fichier catacombe depuis macOS » = PARTIELLE → VIABLE sous 2 conditions.**

- **Chemin** : le répertoire est **`<home de l'utilisateur enrôlé>/Library/Catacomb/`** — pour l'uid utilisateur
  réel (ex. 502), donc **`/Users/<nom>/Library/Catacomb/`**, sur le **volume Data chiffré** (d'où illisible depuis
  Linux en RO, cohérent avec la mémoire `native-gl-read-no-proxy`). Le composant « master/système » (uid
  `0xffffffff`) vit vraisemblablement dans le home de root : **`/var/root/Library/Catacomb/`** (hypothèse, voir §1).
  **Le kext ne contient AUCUN chemin** (il ne logge qu'un booléen `%u`) ; le chemin est **100 % userspace**
  (`biometrickitd`). `source: kext` + `source: userspace-bin`.
- **Format** : les octets scellés que le SEP exporte en `0x6c` / ré-importe en `0x6d` commencent par le magic
  **`LTFC`** (VU trace). `biometrickitd` les stocke **opaques** (il n'interprète jamais `LTFC` : ce mot n'apparaît
  dans aucun littéral du démon). Le fichier sur disque est **encadré par un conteneur NSKeyedArchiver** (clés
  `CatacombVersion`, `CatacombIdentityList`, `CatacombTemplateList`, `CatacombEnrollmentCount`, `CatacombCurrentDate`,
  et `secureData` = le blob scellé). `source: userspace-bin`.
- **Viabilité** : le blob scellé est **autosuffisant pour le MÊME SEP** (scellé par le SEP, rejoué tel quel à chaque
  boot — round-trip `0x6c`→`0x6d` VU), **sans nonce de session** (l'import se fait au boot, AVANT toute ouverture de
  session). Les 2 conditions :
  1. **Extraire `secureData`** du conteneur (décodage bplist/NSKeyedArchiver — niveau protocole, AUCUN déchiffrement) :
     le blob `0x6d` = les octets `secureData` (début `LTFC`). Cette étape est triviale offline ; alternativement, les
     fragments d'import `0x6d` déjà capturés donnent déjà le blob octet-près (`catacombe_0x6c_0x6d.md §4`).
  2. **Cohérence d'époque xART** : le blob est scellé-par-époque ; il faut servir la catacombe de L **avec** le master
     + lockers xART de L (même exigence que pour les catacombes capturées). Copier le fichier **pendant que macOS tourne
     sur l'époque L** garantit cette cohérence.

**Ce qu'Albert copie** : le répertoire **entier** `~/Library/Catacomb/` du compte enrôlé (+ `/var/root/Library/Catacomb/`
s'il existe), vers l'EFI FAT. Commande exacte en §4.

---

## 1. Le chemin n'est PAS dans le kext — il est construit par biometrickitd

### 1.1 Kext : seulement un booléen, pas de chemin — VU (`source: kext`)
- `performSpecificCommandGated` @`0xfffffe000978c04c` logge **`'%s: Template file exists at boot: %u\n'`**
  (chaîne @`0xfffffe00074392e8`, chargée @`0xfffffe000978cc18`). Le `%u` est un **flag/compte** passé par le démon,
  **pas un chemin**. VU.
- L'import se fait via `sepTransact(opcode=0x6d, in=cmd_payload)` (`mov w1,#0x6d` @`0xfffffe000978d92c`), la charge
  `cmd_payload` **venant du démon** (commande `performLoadCatacombCommand`). Le kext conserve le blob en RAM
  (`_catacombData`, `ldr x1,[x20,#0x1ce8]` / `ldr x2,[x20,#0x1cf0]` @`0xfffffe000978eb24`) mais **ne lit aucun
  fichier**. VU.
- Recherche exhaustive de littéraux de chemin dans tout `kernel.macho` : aucun chemin catacombe/template. Les seuls
  `/private/var/db/*` présents sont des règles du **profil sandbox** (biome, fpsd, Sandbox…), sans rapport. VU négatif.

**⇒ Le chemin est userspace (biometrickitd). Le kext ne porte rien.** (Attendu : cf. `mission_pc_biometrickit.md`.)

### 1.2 biometrickitd : `<home utilisateur>/Library/Catacomb/` — VU (`source: userspace-bin`)
Chaînes présentes dans `macos/extract/13.7.8/biometrickitd` (slice arm64e et x86_64, identiques) :
- **`Library/Catacomb`** (CFString constante @ objet `__cfstring` 0x10007eda8 dans la slice arm64e) — le sous-chemin
  relatif au home.
- **`_CFCopyHomeDirectoryURLForUser`** (symbole importé) — résout le home d'un **utilisateur donné** ⇒ le préfixe est
  `/Users/<nom>` du compte enrôlé (le home est **par-utilisateur**, pas global).
- **`createDirectoryAtPath:withIntermediateDirectories:attributes:error:`** — le démon crée le dossier `Library/Catacomb`.
- Source de compilation : `…/Sources/Mesa_NonUI/AthabaskanSnapshot/support/catacomb.c` (VU).

**Chemin utilisateur (confiance HAUTE) :** `/Users/<nom_du_compte_enrôlé>/Library/Catacomb/`.
Ce répertoire est sur le **volume Data** (chiffré FileVault) → lisible seulement depuis **macOS connecté**
(illisible depuis Linux RO), ce qui est précisément le verrou que cette approche contourne.

**Composant master/système (uid `0xffffffff`) — hypothèse :** `biometrickitd` tourne en root et utilise déjà
`/var/root/` pour ses données root (littéral VU **`/var/root/mesa_calibration.bin`**). Le petit blob d'import
uid=`0xffffffff` (importé en premier au boot, `catacombe_0x6c_0x6d.md §3`) correspond au **composant « master »**
(`isMasterComponent` vs `isUserComponent` VU) et vit très probablement dans **`/var/root/Library/Catacomb/`**.
**hypothèse** (le préfixe root n'a pas été relié par désassemblage — voir §5).

---

## 2. Format du fichier : conteneur NSKeyedArchiver autour du blob scellé `LTFC`

`source: userspace-bin` (biometrickitd) + `source: trace`.

- Le blob `0x6c`/`0x6d` est **scellé par le SEP** et commence par le magic **`LTFC`** en clair. VU trace :
  `…2nd-finger/sep.log.ool/000405_08_A.bin` — en-tête `gt_packet` 0x1c o (`kind=1 total=0x5768 offset=0 opcode=0x6d
  flen=0x3fe4`) puis **à +0x1c : `4c 54 46 43` = `LTFC`**, group `0x0a`, uid `0x1f6` (502). (`catacombe_0x6c_0x6d.md §3`.)
- `biometrickitd` **n'interprète pas** ce blob : **aucun littéral `LTFC`** dans le démon ; il le manipule comme donnée
  opaque nommée **`secureData`** (chaîne VU). Méthodes VU :
  `archiveCatacombDataForComponent:toArchiver:`, `unarchiveCatacombDataForComponent:fromUnarchiver:secureData:identities:`,
  `decodeCatacombDataV1:withSize:`, `loadCatacombForComponent:`, `saveCatacombForComponents:`,
  `performLoadCatacombCommand:inData:`, `performPrepareSaveCatacombCommand:outDataSize:`,
  `performCompleteSaveCatacombCommand:outBuffer:`. Classe `NSKeyedUnarchiver` VU (`_OBJC_CLASS_$_NSKeyedUnarchiver`).
- Clés d'archive VU : `CatacombVersion`, `CatacombIdentityList`, `CatacombTemplateList`, `CatacombEnrollmentCount`,
  `CatacombCurrentDate`, plus `secureData` et une liste `identities`. Structures `catacomb_state_v1_t`,
  `catacomb_group_state_v1_t` (asserts VU : `(size % sizeof(catacomb_state_v1_t)) == 0`).
- **Deux composants** (`isMasterComponent` / `isUserComponent`) ⇒ cohérent avec les **deux blobs** d'import observés au
  boot (petit uid=`0xffffffff` puis gros uid utilisateur) : `daemon.rs::import_order()` modélise exactement cet ordre
  (`UID_NONE=0xffffffff` d'abord). `blob_uid()` lit le magic `LTFC` à +0x00 et l'uid à +0x08. VU.

**Conséquence pratique** : le fichier sur disque est un **conteneur keyed-archive** ; le blob `0x6d` utile = la valeur
**`secureData`** à l'intérieur (début `LTFC`). Le décodage du conteneur est **du protocole/bplist, zéro crypto**. S'il
s'avère que `secureData` est écrit dans un **fichier séparé** (l'extension **`.bin`** du répertoire le suggère, et
`secureData` est un **argument distinct** de l'archive dans `unarchive…secureData:identities:`), alors ce fichier `.bin`
est **déjà** le blob brut — identifiable par son magic `LTFC`. Les deux cas sont gérés par « copier tout le dossier »
puis repérer offline le fichier/champ commençant par `LTFC`. **INDÉTERMINÉ** lequel des deux (archive monolithique vs
`.bin` séparé) sans désassemblage plus poussé ; sans effet sur la copie (on copie tout).

---

## 3. Viabilité : blob autosuffisant, pas de nonce de session — DÉDUIT fort

- **Rejouable tel quel** : à chaque boot l'AP ré-importe en `0x6d` **le même** blob que le SEP avait exporté en `0x6c`
  (round-trip, `catacombe_0x6c_0x6d.md §0`). C'est exactement ce que `daemon.rs` modélise (`BlobStore`, stocker puis
  rejouer). VU trace + modèle.
- **Pas de nonce de session dans l'import** : l'import `0x6d` se produit **au boot, AVANT login/déblocage** (les
  notifications `< TAG=0x01`/`< TAG=0x02` et le lockState par-uid n'apparaissent **qu'à l'intérieur** de l'import,
  `match_template_source.md §1`). Aucun secret de session n'entre dans le blob. DÉDUIT fort.
- **Scellé par le SEP, pas par une clé userspace** : `biometrickitd` traite `secureData` comme opaque (il ne possède
  pas de clé pour le lire) ⇒ pas de dépendance à une clé de classe keybag côté AP pour l'**import**. Le déscellement
  est fait **dans le SEP** à l'import. DÉDUIT.
- **Seule dépendance = l'époque xART** : le blob est scellé-par-époque (comme les catacombes capturées). Il faut servir
  la catacombe de L **avec** le master+lockers de L. Copier le fichier **pendant que macOS est sur l'époque L** rend la
  paire cohérente par construction. C'est le **seul** point de fragilité, déjà listé (`catacombe_0x6c_0x6d.md §8.1`,
  `route_b_xart.md §4`). INDÉTERMINÉ hors-ligne au-delà de l'uid.

**⇒ Le fichier copié est utilisable** pour alimenter `0x6d` natif, modulo l'extraction `secureData` (protocole) et la
cohérence d'époque. Pas de wrapping de session qui l'invaliderait après copie.

---

## 4. Ce qu'Albert fait depuis macOS (époque L, session connectée)

> **But** : copier la catacombe de L sans capture HV. **À faire pendant que macOS tourne sur l'époque L**, compte
> enrôlé connecté (volume Data déverrouillé). Lecture seule, aucune écriture SEP. Power-cycle non requis.

1. Depuis une session Terminal macOS du compte enrôlé (ou `sudo` pour le master root) :
   ```sh
   # catacombe utilisateur (volume Data, chiffré → lisible seulement ici)
   ls -la ~/Library/Catacomb/
   # composant master/système (hypothèse ; vérifier l'existence)
   sudo ls -la /var/root/Library/Catacomb/   2>/dev/null
   ```
2. Copier les répertoires ENTIERS vers l'EFI (FAT, lisible par Linux) — préserver les octets tels quels :
   ```sh
   mkdir -p /Volumes/EFI/catacomb_L/user /Volumes/EFI/catacomb_L/root
   ditto ~/Library/Catacomb/            /Volumes/EFI/catacomb_L/user
   sudo ditto /var/root/Library/Catacomb/ /Volumes/EFI/catacomb_L/root   2>/dev/null
   # empreintes pour tracer la provenance (PAS le contenu)
   find /Volumes/EFI/catacomb_L -type f -exec shasum -a 256 {} \;
   ```
   (`ditto` préserve les fichiers binaires à l'octet ; `cp -R` convient aussi.)
3. Côté Linux (offline) : repérer dans les fichiers copiés le blob commençant par le magic **`LTFC`**
   (`4c 54 46 43`). Si le fichier est un conteneur keyed-archive, en extraire la valeur `secureData` (parse bplist —
   protocole, zéro crypto) ; sinon le `.bin` brut EST le blob. Le résultat se range dans le store natif comme
   `catacomb_uid_<n>.bin` (cf. `/home/albert/mac-catacomb-135/`), et `0x6d` se câble via `daemon.rs`/`frag_in`
   (`catacombe_0x6c_0x6d.md §6`).

**Note** : on possède DÉJÀ des catacombes complètes 13.5/uid 501 et 13.7.8/uid 502 (reconstruites depuis les captures
d'import, `catacombe_0x6c_0x6d.md §4`). Cette extraction-fichier n'est utile que pour une époque **non capturée** (ex.
L) ; pour L, vérifier que l'uid/époque du fichier copié correspond au `.gl` xART de L servi en Route B.

---

## 5. Points ouverts (honnêtes)

1. **Nom de fichier exact dans `Library/Catacomb/`** : composé **au runtime** (par composant, via
   `stringByAppendingPathComponent:` / `_CFURLCreateCopyAppendingPathComponent`). Le désassemblage de
   `loadCatacombForComponent:` n'a pas été poussé jusqu'au littéral (dispatch ObjC + tables const ; la passe
   adrp+add n'a pas relié la CFString). **Non bloquant** : copier le dossier entier. L'extension `.bin` est VU
   (fichiers du dossier ; `.bin16`/`.pgm` = images, exclues des bundles diag). **hypothèse** : fichiers `*.bin`.
2. **Préfixe du composant master** (`/var/root/Library/Catacomb/`) : **hypothèse** (déduit de l'usage root
   `/var/root/mesa_calibration.bin` + `isMasterComponent`), non relié par désassemblage. À confirmer en listant le
   disque macOS.
3. **Monolithique vs `.bin` séparé** : `secureData` est un argument distinct de l'archive (`unarchive…secureData:`) —
   possible fichier `.bin` brut à côté d'un conteneur de métadonnées. INDÉTERMINÉ statiquement ; sans effet sur « copier
   tout ».
4. **Cohérence catacombe↔xART de L** : le fichier copié n'est utilisable que si son époque = celle du `.gl` servi. À
   trancher sur matériel (uid + compteurs), pas en lecture seule. (`catacombe_0x6c_0x6d.md §8.1`.)
5. **Corps `LTFC` non interprété** (ligne rouge). On ne sait pas si l'import vérifie une signature interne au-delà de
   l'en-tête — un blob d'une époque X servi à une époque Y pourrait être rejeté même uid-cohérent. hypothèse.
6. **Rien `vérifié` matériel** : tout est VU statique (kext + biometrickitd) + VU trace + DÉDUIT. Le chemin userspace
   `~/Library/Catacomb/` est VU (chaîne) ; sa résolution complète (`/Users/<nom>/…`) et le master root sont hypothèse
   à confirmer en listant le disque macOS.
