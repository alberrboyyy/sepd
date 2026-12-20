# Store xART persistant (étape 2 du plan du démon, côté bibliothèque)

2026-12-20 — driver, hors matériel (aucun run, aucun sudo, rien de commité). Code : `driver/rust/sepd/src/epoch.rs`,
branché dans `driver/rust/sepd/src/lib.rs` (`Store::load`, `Daemon::answer`, `Daemon::commit`) et `src/main.rs`.
Tests : `driver/rust/sepd/tests/store.rs`. Rien ici n'est `vérifié` sur matériel. Référence : `docs/daemon_plan.md` §3.

## 1. Deux sortes de store, choisies par le dossier lui-même

- **Dossier sans `journal`** = le store « copie par run » des scripts mk27/mk28 (`state/store-linux-*`). Comportement
  inchangé : SAVE écrit en place (`write_atomic`) avant l'ACK, locker de coffre remplacé renommé `.avant-save`,
  `sepd.log` dans le store. Pas d'option nouvelle, pas de ligne de log en plus.
- **Dossier avec `journal`** = store persistant (« époque »). Créé uniquement par `sepd store init`.

Pas d'option `--epoch` : un store persistant ne peut pas être servi par erreur en mode copie (et l'inverse), puisque
c'est le contenu du dossier qui décide. Un ancien binaire `sepd` (ex. `~/kbuild/mk28/sepd`) lancé sur un store
persistant l'écrirait sans journal. Au démarrage suivant, le nouveau `sepd` voit des fichiers différents du journal
et refuse de démarrer.

## 2. Disposition (un seul dossier, simplification du §3.2)

```
<store>/                          0700 ; à placer HORS de tout snapshot (ex. /var/lib/sepauthd/epoch)
  master_1.bin master_2.bin       servis (mêmes noms que store-linux-*, Store::load inchangé)
  locker_<uuid>.bin               locker au format coffre (pris à macOS), servi tel quel
  locker_save_<uuid>.bin          B d'un SAVE locker, servi sans son UUID (J7b)
  os_uuid
  prev/<nom>                      génération précédente de chaque fichier remplacé (et le locker coffre supplanté)
  <nom>.next                      nouveau contenu d'un SAVE pas encore basculé (n'existe qu'entre intent et acked)
  journal                         une ligne par événement de SAVE (format ci-dessous) ; rang 0 = lignes init
  recovery                        une ligne par démarrage qui a servi l'ANCIEN candidat d'un SAVE coupé
  hrlb.bin hrlb.prev.bin          HRLB courant et précédent (epoch::put_hrlb)
```

Ligne de journal (texte, ajout + fsync) :
`rank=5 phase=intent type=0x01 sel=0x00 len=1138 file=master_1.bin before=<sha256|-> after=<sha256> super=<locker_<uuid>.bin|->`
Phases : `init` (rang 0, une par fichier repris à l'init), `intent`, puis une seule fin : `acked` (basculé), `old`
(SAVE coupé, l'ancien contenu s'est révélé le bon), `aborted` (coupé avant que le nouveau contenu soit durable).
Génération = nombre de `acked`. Aucun journal de texte dans le store : `sepd` écrit sur stderr (journald).

Écarts au §3.2, voulus : pas de sous-dossiers `epoch/`, `hrlb/`, `backups/` (un seul dossier, `prev/` suffit) ;
catacombe, corps de chaîne keybag et compteur d'échecs ne sont pas dans `sepd` (ils relèvent du démon ou de sbiod).

## 3. Protocole d'un SAVE (§3.3)

1. ligne `intent` au journal (fsync) ;
2. nouveau contenu dans `<nom>.next` (temporaire, fsync, rename, fsync du dossier) ; le fichier servi n'a pas bougé ;
3. réponse remise au noyau par `main` (le noyau envoie l'ACK) ;
4. `Daemon::commit` : copie de l'ancien dans `prev/<nom>`, rename `.next` → `<nom>`, locker coffre supplanté → `prev/`,
   fsync des dossiers, ligne `acked`, mise à jour de ce qui est servi en mémoire.

Le travail avant l'ACK passe de 1 écriture atomique (copie par run) à 1 ajout au journal + 1 écriture atomique.
Si l'écriture de la réponse au noyau échoue, `sepd` s'arrête sans basculer. Si la bascule échoue, il s'arrête aussi
(code 6). Dans les deux cas, la reprise a lieu au démarrage suivant.

## 4. Reprise au démarrage (`Epoch::open`, appelé par `Store::load` AVANT de lire les fichiers)

| Coupure | État disque trouvé | Ce que fait `open` |
|---|---|---|
| avant intent | rien de neuf | rien |
| après intent, avant `.next` durable | `intent` seul (éventuel `.<nom>.next.tmp`) | tmp supprimé, ligne `aborted` : un seul candidat, l'ancien (l'ACK n'est jamais parti) |
| après `.next` / après réponse au noyau | `.next` complet, ancien en place | deux candidats : ancien servi, `.next` gardé, note dans `recovery` |
| pendant la bascule (prev écrit, rename fait, coffre déplacé) | nouveau en place, `.next` absent | bascule défaite (nouveau → `.next`, ancien rendu depuis `prev/`, coffre rendu), puis comme la ligne précédente |
| après `acked` | cohérent | rien |

Ensuite, contrôle strict : chaque fichier servi et `os_uuid` ont le sha256 que dit le journal, et il n'y a ni fichier
en trop, ni fichier manquant. Sinon refus de démarrer (fail-closed). Cela couvre une vieille copie d'un fichier remise
en place. Un retour en arrière du dossier entier (snapshot) n'est pas détecté : le journal recule avec lui (même limite
que `service.md`). Pour cela, `sepd store status` affiche la génération et le `manifest` au même format que
`sep-touchid-boot.sh`. Le garde-fou externe de ce script (`state` hors du store) reste utilisable tel quel.

**Règle des deux candidats (codée, partie simple)** : au 1er démarrage après la coupure, l'ancien est servi (seul
chemin VU, n=3 : un SAVE non acquitté n'empêche pas de resservir l'époque précédente). Le choix est noté dans
`recovery` (`rank=R tried=old file=… new=<sha> at=…`). Dès que le SEP émet un nouveau SAVE dans cette session (donc
après `0x0228`, porte `save_window_ok` du noyau), l'ancien était le bon : ligne `old`, `.next` supprimé, et le
nouveau SAVE suit le protocole normal.

**Partie non codée (documentée seulement)** : si un 2e démarrage trouve le SAVE R toujours ouvert alors que `recovery`
dit déjà « ancien essayé », `sepd` refuse de démarrer (message « Human decision »). Les causes possibles sont un
Halted sur SAVE précoce (le SEP avait avancé), ou un boot qui n'a fait aucun SAVE (init ratée ailleurs, pas de chaîne
keybag). Essayer le nouveau candidat est alors une décision humaine, et le 1er essai demande un go d'Albert (étape 7
du plan). Procédure à la main, démon arrêté : `prev/<nom>` ← `<nom>` ; `<nom>.next` → `<nom>` ; si `super` : locker
coffre → `prev/` ; ajouter au journal la ligne `intent` de R recopiée avec `phase=acked`. Pour réessayer l'ancien, il
suffit de retirer la ligne R de `recovery`. Pas d'outil pour cela : la consigne limite la CLI à init/status/verify, et
le cas n'a jamais été vu.

## 5. Budget de SAVE : 48 par processus, inchangé

`sepd` ne voit que l'EP 0x13 : il ne sait pas où commence ni où finit une passe de match (c'est l'EP 0x08, côté noyau
et sbiod). Un budget par passe dans `sepd` demanderait de lui faire passer cette information : ce n'est pas simple.
Le noyau borne déjà la session (`xart_gate::save_budget(match_passes)` = 8 + 4 par passe, plafonné à 48 ; mk28 :
3 passes → 20). Les 48 de `sepd` restent un second garde-fou. Avec 3 SAVE au déverrouillage + 2 par passe, cela fait
22 passes par boot, assez pour la v0.2.0 relancée à chaque boot. À revoir quand `sepauthd` réunira sbiod et sepd :
le budget par passe y deviendra trivial. `xart_gate.rs` n'est pas modifié.

## 6. Outil (`sepd store …`, sans périphérique ni SEP)

- `sepd store init FROM TO` : FROM = un `state/store-linux-*` **scellé**, lu seulement. Refus si `PROVENANCE.txt` n'a
  pas de ligne `scellé : `, si un fichier ne correspond plus à `SHA256SUMS`, ou si TO existe et n'est pas vide.
  Copie les fichiers servis + `os_uuid`, puis `biolockout_after.bin` → `hrlb.bin` et `biolockout_served.bin` →
  `hrlb.prev.bin`. Ne copie pas `sepd.log`, `PROVENANCE.txt`, `SHA256SUMS*`, `*.avant-save`. Écrit le journal en
  dernier (une coupure pendant l'init laisse un dossier sans journal : le supprimer et relancer). Contrôle à la fin
  que le `manifest` est identique à celui de la source.
- `sepd store status DIR` : rang, génération, nombre de fichiers, manifest, sha des HRLB, SAVE non soldé, notes de
  `recovery`. Lecture seule.
- `sepd store verify DIR` : même affichage, code de sortie 1 si les fichiers diffèrent du journal. Lecture seule.

## 7. Tests hors ligne (`cargo test` dans `driver/rust/sepd`, 6 nouveaux + les 4 anciens, tous verts)

- `mk28_replay_copy_per_run_unchanged` : rejoue les 32 échanges de `logs/20261220-023837_mk28-…/sepd.log` (contenus
  factices aux longueurs réelles) sur un store copie par run. Mot de réponse, longueur de A **et texte de log**
  identiques au run réel (sha256 mis à part) ; aucun fichier nouveau (`journal`, `prev/`, `.next`, `recovery`) ;
  fichiers servis inclus dans ceux du vrai `state/store-linux-20261220-023837`.
- `mk28_replay_epoch_store` : même rejeu sur un store créé par `init`. Mêmes mots sur le fil ; journal = 9 × (intent,
  acked) avec les TYPE et tailles réels (857, 127, 857, 6 × 1138) ; `prev/` = avant-dernière génération ; rechargement
  identique.
- `cut_at_every_step_then_restart` : SAVE master et SAVE locker (qui supplante un locker coffre), coupés avant
  l'intent, après l'intent, après `.next` (= après réponse), après la copie dans `prev/`, après le rename, après le
  déplacement du coffre, après `acked`. Redémarrage dans chaque cas : contenu servi attendu, journal cohérent,
  `recovery` noté, refus au 2e démarrage sans SAVE, résolution `old` par le SAVE suivant.
- `integrity_fail_closed` : vieille copie remise depuis `prev/`, fichier en trop, fichier manquant, journal tronqué →
  refus ; 2e SAVE avant bascule → refus ; budget 48 inchangé.
- `hrlb_current_and_previous`, `init_from_store_linux` (source intacte octet pour octet, refus listés, manifest =
  formule shell de `sep-touchid-boot.sh` recalculée par `sh`).

## 8. Reste à valider sur matériel (étape 2 du plan : 1 reboot, 1 pose, script `pending/` neuf ⇒ go d'Albert)

1. `sepd store init state/store-linux-<dernier> <emplacement hors snapshot>` (Albert, root), puis `store verify`.
2. Script dérivé de mk28 (`PASSES=1`, `BIT2_STEPS=2`, sans `0x32`) qui lance `sepd --store <epoch> --os-uuid-file
   <epoch>/os_uuid` **sans copie de travail**. Le garde-fou de mk28 refuse `/var/lib/sepd*`, donc il faut un script neuf.
   Pour le HRLB : `--biolockout-out` vers un fichier temporaire, puis rotation `hrlb.bin` → `hrlb.prev.bin` → nouveau
   (même logique que `epoch::put_hrlb`), puis servir `hrlb.bin` au `0x71` du boot suivant.
3. À lire : verdict `0x09` ; latence SAVE → ACK dans le journal de `sepd` (lignes `<` / `>`), à comparer aux 3-6 ms
   de mk28, puisqu'il y a un fsync de plus avant l'ACK ; journal = 3 + 2 lignes acked ; `store verify` OK ; génération 5.
4. Puis un 2e boot depuis le même store, sans copie : c'est la preuve que le store unique se chaîne (étape 3, test B).
5. La reprise à deux candidats (coupure réelle entre persistance et ACK) reste à l'étape 7 : risquée, go explicite.

## 9. Compatibilité

- Scripts éprouvés (mk27, mk28, service `sep-touchid-boot.sh`) : ils utilisent les binaires déjà compilés dans
  `~/kbuild/mk27`, `~/kbuild/mk28` et `/usr/local/lib/sep-touchid`, que ce travail ne touche pas. Recompilé, le
  nouveau `sepd` garde exactement le même comportement sur un store sans `journal` : mêmes arguments, mêmes fichiers,
  mêmes lignes de log (test de rejeu mk28), et `"avant-save"` / `"PERSISTED"` restent dans le binaire (contrôles
  `grep` de mk28). `Daemon::commit` ne fait rien sur ce store.
- Rien n'est changé dans `kmod/`, `sbiod/`, `sks-setenv/`, `pending/`, ni dans `sep-proto`.
