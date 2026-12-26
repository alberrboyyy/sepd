# native_enroll_j42.md — J42 : enrôlement natif PERSISTANT, rechargé aux boots suivants

2026-12-21 — driver (PC, Opus 5.5, hors matériel). Protocole uniquement : aucun gabarit, aucun identifiant de gabarit,
aucun contenu de keybag, de catacombe ou de HRLB n'est recopié ici (longueurs, offsets, mots de structure, égalités
calculées par sha256). Légende : **VU** (lu dans une trace / un log), **DÉDUIT**, **JAMAIS TESTÉ**. **MAJ
2026-12-21, 22:52 : J42a et J42b ont réussi.** Ce document garde les prédictions d'origine ; les statuts à jour sont dans
`verification_status.md`.

Sources : ENR = `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll` (1er doigt de l'uid 0x1f6, catacombe système
partie de `0x2d` NoCatacomb, comme en natif) ; 2F = `traces/20261206-015145_hv-13_7_8-2nd-finger` (boot SUIVANT d'ENR :
rechargement du keybag et de la catacombe de l'uid 0x1f6) ; C11 = `traces/20261108-025802_c11-doigt-tranchant` (13.5,
le firmware du SEP natif) ; J41 = `logs/20261221-195902_j41-native-enroll` ; `docs/native_enroll_j41.md`,
`docs/native_keybag_passcode.md`, `docs/catacombe_0x6c_0x6d.md`, `docs/sepd_serve.md`, `sks_keybag.rs` (grille mk25).
Outil : script Python hors dépôt (en-têtes `gt_packet_t`, mots de structure, sha256/8, égalités).

---

## 0. En bref

- **Le keybag natif se persiste tel que le SEP le rend au `copy_keybag`, et se recharge au boot suivant par la chaîne
  de login de macOS** (VU macOS : le blob de la dernière `copy_keybag` d'ENR est, octet pour octet, celui que 2F charge
  au boot suivant, accepté PARAM 0, après l'enrôlement et ses SAVE).
- **La catacombe se persiste par la « routine de sauvegarde » macOS** (`0x6c` export → fichier → `0x37` confirmation),
  pour l'uid puis pour la catacombe système (−1). **Seuls les pas de la catacombe système et le `0x70` déclenchent des
  SAVE xART** (VU ENR et C11) : c'est la catacombe système que le SEP scelle.
- **Conséquence (DÉDUIT) : J42a casse mk30 (uid 501).** Après J42a, l'xART scelle NOTRE catacombe système ; mk30
  importe celle de macOS (`state/catacomb-bhv`) → refus attendu du `0x6d`. Recommandation : **bascule complète vers
  l'uid natif 1000** (§5). QUESTION ALBERT avant tout run.
- Code livré : la couche protocole partagée noyau/userland (`sep-proto`, testée) : porte de finalisation J42a,
  extraction du blob keybag, trames de la chaîne de login native. **Le câblage (noyau niveaux 33/34, sks_setenv,
  sbiod, scripts `pending/`) n'est PAS fait** : il attend les réponses aux questions du §9 (§6).

## 1. Ce que macOS fait — VU

### 1.1 Keybag : `copy_keybag` puis `load_keybag` au boot suivant

Réponse `copy_keybag` (5/5 dans ENR, natif J35-J41) : en-tête IPC 0x54, état @0x54, **longueur du blob u32 @0x58,
blob @0x5c** (magic `DATA`), longueur déclarée = 0x5c + longueur du blob.

| ENR | moment | réponse | blob |
|---|---|---|---|
| L3144 | juste après `create_keybag` (comme notre txn 4) | 0x5dc | 0x580 |
| L3231, L3263, L3271 | après `0x24` set_configuration ×2, unlock, `0x18` | 0x654 | 0x5f8 (3 fois identique) |
| L4635 | après la mise en place de la session (`0x27`/`0x28` EP 0x12…) | 0x670 | 0x614 |
| L6003-L7900 | enrôlement Touch ID, finalisation, phase B | — | **aucune `copy_keybag`** |

- 2F L1074 : `load_keybag` 0x678 o, blob 0x614 @0x64 **= blob d'ENR L4635 (sha égal)**, réponse PARAM 0 (L1076). Le
  keybag sauvé AVANT l'enrôlement se recharge APRÈS l'enrôlement et ses SAVE. 2F (2e doigt) ne fait aucune
  `copy_keybag`. VU n=1.
- Natif J41 : une seule `copy_keybag` (txn 4, juste après le create), réponse 0x5dc → blob 0x580, **caviardée** par le
  noyau (journal : 512 premiers octets lus, sha256/8), jamais remise à l'userland.
- Chaîne de login macOS (grille `check_kbc_frame`, VU 13.5 `~/hv-capture-bit2` et rejouée 5/5 en natif mk25/mk30) :
  `load_keybag`(blob) → `make_system_keybag`(handle rendu, −uid) → `unload_keybag`(handle) →
  `change_lock_state`(−uid, 0xffffffff, 0) → `device_state_transition`(−uid, 0, 0, 0, blob 6 o) → notification
  `< TAG 0x00` = −uid. Le blob 6 o du `0x18` est la même valeur que le blob1 du `create_keybag` et que le secret des
  `verify_secret` (`native_keybag_passcode.md` §2) : c'est le passcode.

### 1.2 Catacombe : finalisation d'un 1er doigt (ENR) et routine de sauvegarde (13.5)

ENR, entre le `0x08` « complete » (L6333) et la phase B (L6439), requête → réponse :

```
0x2b uid → 0x20 | 0x39 ∅ → 0x1c | 0x22 ∅ → ∅ | 0x54 uid+id gabarit → 0xbf4 | 0x6b ∅ → 0x18 | 0x79 ∅ → ∅
0x6c {uid,0×5} → LTFC uid 0x2cb4 | [EP 0x12 copy_keybag_uuid 0x06] | 0x37 {uid,0×5} → ∅ | 0x33 uid → 0x10 | 0x36 uid → 0x20
0x6c {−1,0×5} → [SAVE ×2] LTFC −1 0x11c | 0x37 {−1,0×5} → [SAVE ×2] ∅ | 0x70 ∅ → [SAVE ×1] HRLB 0x7e
2e tour : 0x6c uid | 0x27 (uid, id gabarit, credential) | 0x7d | 0x37 uid | 0x33 | 0x36 | 0x6c −1 | 0x37 −1 [SAVE ×2]
```

- Le `0x22` de fin de la dernière capture n'existe pas : après le `0x08` « complete », macOS enchaîne `0x2b 0x39 0x22`.
- Chaque export rend un blob différent (sha différents entre les deux tours, pour l'uid comme pour −1).
- FIN d'ENR (après la phase B, L6683-L6725) : `0x70`, puis la même routine (`0x6b 0x79 0x6c uid` — 0x510e, 2 fragments
  SEP→AP — `0x37 0x33 0x36 0x6c −1 0x37 −1` [SAVE ×2]).
- **13.5** (C11 L2355-L2415, sauvegarde après un match) : mêmes formes (`0x6c` uid 0x92cc en 3 fragments, −1 0xf4,
  2 SAVE au `0x37` −1, aucun au `0x6c` −1) ; `0x6b` rend 0x10 o au lieu de 0x18. `0x2b`, `0x39`, `0x54` : mêmes formes
  au boot C11 (L526-L584).
- **SAVE xART : jamais pendant un pas de l'uid ; toujours pendant le `0x37` −1 ; pendant le 1er `0x6c` −1 qui suit un
  `0x2d` NoCatacomb ; pendant le `0x70`.** VU ENR (9/9) et C11.

### 1.3 Boot suivant (2F) et analogue natif (mk30)

- 2F boot : `0x6b 0x79 0x6d(−1) 0x39 0x6b 0x79 0x6b 0x79 0x2d 0x2b 0x6b 0x79 0x2b 0x33 0x36 0x6e 0x6d(0x1f6)` ; pendant le
  2e `0x6d` : notifications `< TAG 0x01 TYPE 0x15/0x55` et `< TAG 0x02` pour 0x1f6 (avant le login). Au login :
  `load_keybag` + chaîne `0x18`, lockState 0x1f6 `PARAM 0x02`, puis deux `0x70`.
- mk30 (natif, ~10 boots) fait la version courte : `0x6d(−1)`, `0x6d(501)`, `0x71`(HRLB du store), chaîne de login
  (5 trames) → lockState 501 0x0228 → passes de match. Les requêtes d'état autour des `0x6d` ne sont pas émises.

## 2. Question 1 — J42a : enrôler ET persister

### 2.1 Séquence proposée (allow_sks=33)

1. **J41 à l'identique jusqu'au « complete »** (chaîne J38, fenêtre d'ACK J40, 0x03, poses 0x23 0x06 0x65 0x07 0x28
   [0x08] 0x22).
2. **Export du keybag** : la `copy_keybag` existante (txn 4) ; au niveau 33 seulement, le noyau remet le blob
   (`sks_keybag::copy_keybag_blob`, contrôlé) à `sks_setenv`, qui l'écrit dans `/var/lib/sepd-enroll/keybag-1000.bin`
   (0600, fsync) **avant** de poursuivre la chaîne. Jamais journalisé (longueur + sha256/8).
3. **Finalisation** (`sbio_gate::J42A_FINALIZE`, porte = `J41Gate::new_j42a`) : `0x2b 0x39 0x22 0x54 0x6b 0x79`
   `0x6c(1000)` → écrire `catacomb_uid_1000.bin` → `0x37(1000) 0x33 0x36` `0x6c(−1)` → écrire
   `catacomb_uid_none.bin` → `0x37(−1)` [SAVE ×2] → `0x70` [SAVE] (HRLB → `hrlb.bin` du store d'époque par sepd,
   mécanisme mk30) → **MANIFEST** (sha256 de chaque fichier, génération du store) → `0x0b`.
4. Pas de passe de match dans J42a (J41 l'a montré ; le test qui compte est J42b, au boot suivant).

Charges : toutes construites par `j42a_finalize_payload` et contrôlées octet pour octet par la porte ; le `0x54`
recopie l'id de gabarit rendu par le `0x08` « complete » (`+0xc06`), gardé dans la porte, jamais journalisé.
Réponses : `0x6c` = LTFC de l'uid demandé (sinon seul le `0x0b`), `0x70` = magic HRLB, le reste non lu.

### 2.2 Pourquoi ces choix

| choix | base | statut |
|---|---|---|
| tour 1 + `0x70` de la finalisation ENR | ENR L6337-L6401 (1er doigt, catacombe système partie de `0x2d`, comme nous) ; formes 13.5 C11 | VU 13.7.8 + 13.5 ; JAMAIS TESTÉ en natif |
| pas de `copy_keybag_uuid` (EP 0x12 0x06) | lecture d'un uuid côté AP (DÉDUIT : nom du fichier catacombe de macOS) ; une écriture EP 0x12 de moins après le 0x03 | DÉDUIT |
| pas de 2e tour (`0x27`, `0x7d`, ré-export) | le `0x27` porte le credential scrd que seul le noyau détient ; J41 a matché 3/3 sans `0x27` ; le 2e tour ne fait que ré-exporter après le `0x27` | DÉDUIT ; **1re variante si J42b ne matche pas** |
| keybag de la txn 4 (avant unlock/verify) | ENR : la copie d'avant l'enrôlement se recharge (§1.1) ; nous ne jouons ni `0x24` ni la mise en place de session qui ont fait grossir le keybag macOS | DÉDUIT ; variante : 2e `copy_keybag` en fin de chaîne J38 |
| fichiers écrits AVANT le `0x37` qui les confirme | le `0x37` −1 déclenche les SAVE (le SEP scelle) | VU (SAVE) ; ordre = choix |
| budget de SAVE 24 | attendu 3 (login) + 2 + 2 + 1 = 8 | DÉDUIT |

### 2.3 Stockage et pannes

`/var/lib/sepd-enroll/` (root 0700, à côté de `/var/lib/sepd-epoch`) : `keybag-1000.bin`, `catacomb_uid_1000.bin`,
`catacomb_uid_none.bin` (noms lus par `sbiod --catacomb`), `MANIFEST` écrit en dernier (tmp + fsync + rename). Le
HRLB reste dans le store d'époque (un seul par appareil). La génération précédente va dans `prev/` jusqu'au 1er
J42b réussi. Aucune copie sur le PC.

| panne | état | reprise |
|---|---|---|
| avant le `0x6c(−1)` | xART inchangé côté catacombe | relancer J42a |
| entre les SAVE du `0x6c(−1)` et l'écriture de `catacomb_uid_none.bin` | xART a scellé un export que nous n'avons pas | J42b refuse (pas de MANIFEST) ; relancer J42a : `0x2d` NoCatacomb est admis par le SEP même quand l'xART scelle une catacombe (VU J39-J41 sur l'époque macOS) — DÉDUIT |
| après le `0x37(−1)`, avant MANIFEST | fichiers complets, MANIFEST absent | J42b refuse ; écrire le MANIFEST à la main est interdit (relancer J42a) |

## 3. Question 2 — J42b : boot suivant, mode service

Séquence (allow_sks=34), = mk30 avec nos données à la place de celles de macOS :

1. init capteur (patch, 2 passes) ; `0x6d(−1)` = `catacomb_uid_none.bin` ; `0x6d(1000)` = `catacomb_uid_1000.bin`
   (attendu, d'après 2F : notifications `< TAG 0x01/0x02` pour l'uid 1000 dès l'import) ;
2. `0x71` = `hrlb.bin` du store d'époque (celui du `0x70` de J42a, ou d'une passe suivante) ;
3. chaîne de login native (`sks_keybag::build_native_kbc_frame`, 5 trames) : `load_keybag`(blob de
   `keybag-1000.bin`) → `make_system_keybag`(handle rendu, −1000) → `unload_keybag` → `change_lock_state`(−1000, −1, 0)
   → `device_state_transition`(−1000, passcode) ; attendu : notification `< TAG 0x00` 0xfffffc18 puis lockState uid
   1000 en 0x02xx ;
4. passes de match token-less uid 1000 (forme mk30 / J41), `sepd serve` comme aujourd'hui, uid paramétré.

Le `0x37`/`0x6c` ne sont pas rejoués à chaque match (mk30 ne le fait jamais et matche boot après boot ; macOS le fait
après chaque match). JAMAIS TESTÉ : `load_keybag` d'un blob natif, `0x18` avec notre passcode, `0x6d` de nos exports.
Variante de déverrouillage si le `0x18` échoue : `change_lock_state` forme J35 (cible 0 + passcode, VU natif n≥8 sur un
keybag créé ; jamais sur un keybag chargé).

## 4. Question 3 — passcode

- **Forme** : 6 octets ASCII imprimables (`check_native_passcode`). C'est la seule longueur jamais vue (macOS ENR dans
  les 4 emplacements ; natif J19-J41). Une autre longueur décale les blobs du `verify_secret` : JAMAIS TESTÉ.
- **Où il passe** : `create_keybag` blob1, `change_lock_state` J35, `verify_secret` 0x7c et 0x8c (J42a) ; `0x18`
  (chaque boot, J42b). Le noyau caviarde déjà les corps EP 0x12 dans dmesg.
- **Fuite à corriger avant un vrai passcode** : `sks_setenv` écrit ses requêtes dans le dossier du run. VU J41 :
  `sks_identity_createkeybag_request.bin` et `sks_change_lock_state_request.bin` contiennent le passcode de test en
  clair. Pour un vrai passcode : plus aucune requête EP 0x12 écrite sur disque, passcode lu par `sks_setenv` sur un
  descripteur (tube depuis `read -s` / `systemd-ask-password`), jamais en argument, zéroïsé après envoi.
- **Ce qu'il protège (DÉDUIT)** : le seul keybag uid 1000 du SEP. Aucune donnée Linux n'est chiffrée par ce keybag ;
  il sert de prérequis à l'enrôlement et au match.
- **Fourniture au boot** :
  - (A) saisie au boot (`systemd-ask-password` avant `sepd serve`, comme LUKS) : rien sur disque, une saisie de plus.
  - (B) passcode aléatoire dédié, généré à J42a, stocké 0600 dans `/var/lib/sepd-enroll/` (racine chiffrée LUKS) :
    aucune saisie ; protection = LUKS + root, la même que le keybag et la catacombe posés à côté. **Recommandé**, vu (§4,
    point précédent) qu'il ne protège pas de données.
  - (C) dérivé de la passphrase LUKS mise en cache par systemd-cryptsetup dans le keyring noyau : aucune saisie, rien
    sur disque, mais dépend du cache (durée, présence) : plus fragile.
- **1er essai** : passcode de test `J35PRB` (déjà épinglé par le noyau, chemin J35-J41 inchangé). Changer de passcode
  plus tard = nouveau keybag + nouvel enrôlement (le `change_secret` natif rend −13, J27/J28), soit un J42a de plus.

## 5. Question 4 — coexistence avec mk30 (uid 501)

- J42a scelle dans l'xART l'état de NOTRE catacombe système (SAVE pendant `0x6c(−1)`/`0x37(−1)`, §1.2). mk30 importe la
  catacombe système de macOS : refus attendu du `0x6d(−1)` (règle de cohérence catacombe/xART, mémoire
  `catacombe-epoque-coherence`). **DÉDUIT : après J42a, mk30 ne matche plus**, et rien ne permet de revenir en arrière
  (le store d'époque n'avance que vers l'avant).
- Garder les deux = chemin 2F : importer la catacombe macOS (−1 et 501) et la chaîne keybag 501, puis créer le keybag
  1000 et enrôler PAR-DESSUS, puis exporter −1 (qui couvrirait les deux uid) et 1000. Jamais joué ; deux chaînes keybag
  dans une session ; l'init `0x2d` de J39-J41 disparaît. Nettement plus risqué.
- **Recommandation : bascule complète vers l'uid natif.** Le service n'a plus besoin de `state/catacomb-bhv`, de
  `~/hv-capture-bit2` (chaîne keybag macOS), de l'uid 501 ni des sha macOS de mk30 ; il garde le store d'époque, `sepd
  serve`, le HRLB, `sepctl`/PAM. macOS est déjà probablement désynchronisé (mémoire `save-carte-blanche`).
- Un mk30 de contrôle juste avant J42a dirait si J40/J41 l'ont déjà cassé (non mesuré depuis J40) : utile seulement si
  on veut garder une porte de sortie ; sinon inutile.

## 6. Code

Fait (`driver/rust/sep-proto`, aucun effet sur le `.ko` J41 : aucun niveau ne s'en sert encore) :
- `sbio_gate.rs` : `J42A_LEVEL = 33`, `J42B_LEVEL = 34`, `J42A_FINALIZE` / `J42A_STEPS`, `FinArg`,
  `build_catacomb_arg`, `build_topology_arg`, `j42a_finalize_payload`, `check_j42a_finalize`, `is_j42a_step`,
  `enroll_template_id` ; `J41Gate::new_j42a` (phase `Finalize`, id de gabarit gardé, `exported_user/system`),
  événements `FinStep`, `Exported`, `Hrlb`. J41 inchangé (`J41Gate::new`).
- `sks_keybag.rs` : `copy_keybag_blob`, `check_native_passcode`, `native_kbc_len`, `build_native_kbc_frame` (5 trames
  de la chaîne de login pour l'uid natif, contrôlées par `check_kbc_frame`).
- Tests : `j42a_finalize_sequence_is_enr`, `j42a_full_session`, `j42a_fail_closed`, `j42_copy_keybag_blob`,
  `j42_native_passcode_form`, `j42_native_chain_frames`. sep-proto lib 149 verts ; sbiod 27 + 18, sks-setenv 18 + 4,
  sepd verts ; `tests/replay.rs step5_57` rouge avant ce travail (inchangé). Le module noyau compile avec ce
  `sep-proto` (build de contrôle, `.ko` non copié dans `~/kbuild`).

Fait ensuite (même jour, après les réponses du §9) :
- noyau : 33 et 34 dans **tous** les ensembles et `match` de niveaux (leçon J21). 33 = 32 + `J41Gate::new_j42a` à
  l'ACK du 0x03, `is_j42a_step` dans la tolérance TAG 0xff, délai de réponse 60 s sur les pas de finalisation (SAVE
  acquittés en chemin), événements `FinStep`/`Exported`/`Hrlb` journalisés (longueurs seulement), réponse de
  `copy_keybag` relue en entier et réduite au blob (`copy_keybag_blob`), remise après les 10 enregistrements de
  /dev/sep_sks (u32 longueur + blob). 34 = 25 sur l'uid 1000 (`match_uid()` : lockState suivi, fenêtre d'ACK, porte de
  match, `check_kbc_frame`), 2e 0x6d d'uid 1000, blob du `device_state_transition` épinglé à J35PRB.
  `xart_gate::ack_level` : policy 2 + save_ack=1 exigés à 31-34.
- `sks_setenv` : `--passcode-stdin` (run / check-chain seulement), `--keybag-out FILE` (J38, écrit 0600 + fsync),
  `--native-chain FILE` (5 trames `build_native_kbc_frame`, session y = 1) ; plus aucune requête sur disque, plus de
  description ni de sha d'un corps qui contient le passcode.
- `sbiod` : `Upto::EnrollJ42a`, `enroll_j42a` (0x03, poses J41, puis `j42a_finalize`), `Sep::persist_enroll` ;
  `MATCH_UID` = 1000.
- `sepd` : `sepd enroll` (J42a) et `sepd serve` natif (J42b), dossier `/var/lib/sepd-enroll` (`enroll.rs`) ; détail dans
  `docs/sepd_serve.md` §10.
- Scripts : `pending/j42_enroll.sh` (J42a, allow_sks=33) et `pending/sepd_go.sh` (J42b, allow_sks=34), `--selftest`.
  Binaires `~/kbuild/j42` (`SHA256SUMS.j42`).
- Écart au §2.3 : pas de `prev/` au départ ; ajouté ensuite, un run inachevé y est rangé (commit 5855ed4). `sepd enroll` refuse si un MANIFEST existe (déplacer le dossier à la main pour
  ré-enrôler) et efface les fichiers d'un run sans MANIFEST.

## 7. Lecture des résultats (prévue)

| run | observation | lecture |
|---|---|---|
| J42a | `0x6c(1000)` → LTFC uid 1000, `0x6c(−1)` → LTFC −1, 5 SAVE acquittés, HRLB | finalisation acceptée ; fichiers + MANIFEST |
| J42a | `0x2b`…`0x54` vides (TAG 0xff) | forme 13.7.8 ≠ 13.5 ou ordre ; analyse |
| J42a | `0x6c` vide | export refusé ; rien de scellé si avant le `0x6c(−1)` |
| J42b | `load_keybag` −11 | blob ou u64 @0x58 ; variante : 2e `copy_keybag` en fin de chaîne |
| J42b | `0x6d(−1)` refusé (TAG 0xff) | cohérence xART/catacombe : vérifier la génération du MANIFEST |
| J42b | pas de `< TAG 0x00` au `0x18` | passcode / forme ; variante `change_lock_state` J35 |
| J42b | `0x09` code 1 | uid 1000 pas déverrouillé (comme 501 avant la chaîne) |
| J42b | `NoMatch` ×2 avec image exploitable | gabarit non lié : variante 2e tour (`0x27`) dans un nouveau J42a |
| J42b | `Match { uid: 1000 }` | **Touch ID natif persistant** |

**Résultat J42a (run n°3, 2026-12-21 22:13, `logs/20261221-221332_j42-enroll`)** : 1re ligne du tableau, VU n=1. 13/13 pas,
LTFC uid 0x2cb4 o et système 0x114 o, HRLB 0x7e o, 5 SAVE (3 au login keystore, 2 au `0x37(−1)`, aucun au `0x6c(−1)` ni au
`0x70`), MANIFEST génération 216. J42b reste à jouer. La finalisation, la remise du blob keybag et l'écriture des exports
sortent donc de la liste du §8 ; le rechargement y reste.

**Résultat J42b (1er run, 2026-12-21 22:35, `logs/20261221-223518_j42-serve`)** : dernière ligne du tableau, VU sur un démarrage.
Les deux `0x6d`, le `0x71` de 0x7e o et les 5 trames de la chaîne acceptés, 2 matchs uid 1000 sur 2. Ce que le §8 dit du
rechargement et du match n'est donc plus « jamais testé » ; un autre passcode que `J35PRB` le reste.

## 8. Jamais testé (liste d'avant J42a et J42b)

Reste vrai aujourd'hui : tout passcode autre que `J35PRB`. Le reste a été joué, voir §7.

Les 13 pas de finalisation en natif ; la remise du blob keybag à l'userland ; `load_keybag` d'un keybag natif ;
`device_state_transition` avec un passcode natif ; `0x6d` de catacombes exportées en natif ; le match uid 1000 sur
un gabarit rechargé ; tout passcode autre que `J35PRB`.

## 9. Questions

Réponses d'Albert (2026-12-21) : (1) bascule complète vers l'uid natif 1000 ; (2) 1er essai avec J35PRB, lu dans
`/etc/sepd/passcode` (root 0600) ; le vrai passcode (dérivé de la phrase LUKS) viendra plus tard ; (3) pas de mk30 de
contrôle (sans objet après la bascule) ; intégration dans `sepd` (`sepd enroll`, `sepd serve`).

**J44 (2026-12-23, codé ; service avec l'ancien enrôlement joué le 2026-12-25, enrôlement J44 jamais joué)** : le secret et le MANIFEST changent pour l'enrôlement ; `docs/passcode_reel_plan.md` §7 fait foi.
