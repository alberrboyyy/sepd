# sepd serve : le service Touch ID

> **2026-12-21, J42 : le service est NATIF (uid 1000).** `sepd serve` n'a plus de chemin mk30 (uid 501, catacombe et
> chaîne keybag de macOS) : il exige l'enrôlement natif écrit par `sepd enroll` et lance lui-même `sks_setenv`. Voir
> §10 ; les §1-§9 décrivent mk30 et restent valables pour la boucle de service (socket, refus, délais, plafonds, store).
> Les binaires mk30 restent dans `~/kbuild/mk30` (`pending/mk30_serve_go.sh`), inutilisables après J42a.

2026-12-20, agent driver, hors matériel. Rien de ce document n'est `vérifié` sur matériel. Le service rejoue la
séquence mk29 (`pending/mk29_reduced_go.sh`, matchs natifs reproductibles) sous forme de service.
Plan d'ensemble : `docs/sudo_hyprlock_plan.md`. Script de lancement : `pending/mk30_serve_go.sh` (1er run = go d'Albert).

## 1. Architecture

Un seul processus, `sepd serve`, avec trois rôles :

| rôle | où | comment |
|---|---|---|
| xART (EP 0x13) | fil dédié dans `sepd` | même boucle que `sepd` historique (`xart_loop`), sur le **store persistant** (journal, `docs/store_persistant.md`) |
| sbio (EP 0x08 + capteur) | fil principal | bibliothèque `sbiod` : `sbiod::serve::init` une fois, puis `sbiod::serve::verify` par demande |
| socket | fil principal, séquentiel | `sepd::serve::handle_conn`, une connexion à la fois |

`sks_setenv` (EP 0x12 : getcap, set_env, chaîne keybag) reste **le binaire de mk29 inchangé** (même sha
`a0f68ed5…`), lancé en fond par le script juste après `sepd`, comme en mk29. Raisons : sa logique est dans son `main.rs`
(1600 lignes), c'est un passage unique qui se termine après la chaîne, et c'est le seul chemin qui touche les réponses
EP 0x12 (ligne rouge secret). Le réintégrer dans `sepd` reprendrait beaucoup de code sans rien apporter.

`sbiod` n'est plus lancé comme binaire : `sepd` lie sa bibliothèque (même code de passe que mk29). Ajouts dans
`sbiod` : `serve.rs`, `Mesa::finger_image` (armement signalé, annulation sondée), `load_biolockout` (extrait de
`bit2_match_p`) et la nouvelle règle du `0x07` (§3).

## 2. Socket (contrat avec le shim fprintd et PAM)

- `/run/sepd/sock`, dossier root 0755, socket **root:root 0660**. Clients : `sepctl` via `pam_exec` (sudo, euid 0) et
  le shim D-Bus (root). Aucun utilisateur non root ne peut se connecter.
- JSON, une requête par ligne : `{"op":"verify","timeout_ms":10000}`. `timeout_ms` absent = 10000, borné à
  1000..60000. Clés inconnues ignorées. Requête illisible = `{"result":"unavailable"}`.
- Réponses : `{"ev":"armed"}` **seulement si le capteur s'est armé**, puis une ligne
  `{"result":"match"|"no_match"|"retry"|"timeout"|"unavailable"|"locked"}`. `locked` et `unavailable` immédiats
  arrivent sans `armed`.
- Une demande à la fois : le serveur est séquentiel. Une 2e connexion attend dans la file d'écoute que la 1re finisse
  (pas de `busy`, c'est le plus simple).
- **Fermer la socket = annuler.** `sepd` le détecte par `recv(MSG_PEEK)` pendant l'attente du doigt et juste avant le
  `0x23`. Conséquence : un client ne doit **pas** faire `shutdown(SHUT_WR)` après sa requête, sinon il est vu comme
  parti. Après le `0x23` la passe va toujours au bout (verdict, fin de passe, capteur au repos), même sans client.
- Le résultat est écrit dès le verdict, avant la fin de passe (`0x1f 0x22 [0x0b] 0x70 [0x21]`) et le repos du capteur.
  La demande suivante attend que ces étapes soient finies.

`sepctl verify [--timeout-ms N]` : écrit **une** ligne « Touch ID : posez le doigt » sur stdout à `armed` (flush),
rien d'autre ni sur stdout ni sur stderr. Ne lit pas stdin, chemin de socket en dur, n'utilise pas l'environnement.
Chaque ligne de réponse doit arriver en moins de `timeout_ms + 30 s`, sinon il abandonne. Codes de sortie :

| code | cas |
|---|---|
| 0 | match |
| 1 | no_match |
| 2 | retry |
| 3 | timeout |
| 4 | unavailable |
| 5 | locked |
| 6 | sepd injoignable, réponse illisible, ou délai dépassé |
| 64 | usage |

PAM : `pam_exec` lance la commande avec l'uid réel de l'appelant. Sous sudo l'euid vaut 0, donc l'accès à la socket
0660 passe (droits contrôlés sur l'euid). Ajouter `seteuid` à la ligne PAM ne change rien sous sudo et rend la chose
explicite.

## 3. Image refusée au `0x07` : `retry`, jamais de `0x09`

- Exploitable **seulement** si `+0x02 = 0` **et** `+0x06/+0x07 = 01 01` (`sbio_gate::classify_img_result`, même
  fonction dans `sbiod` et dans le noyau).
- VU macOS 13.5 (15 fois : C3 ×2, C6, C8 ×3, C11 ×6, C16 ×2, C20) : après une image refusée (`+0x02 = 2`,
  `+0x06/+0x07 = 00 00`), l'AP envoie `0x22`, puis la séquence `0x23 0x06 0x65 0x07` d'une nouvelle image. Il
  n'envoie ni `0x28` ni `0x09`. VU natif mk29, passe 3 : un `0x09` forcé dans ce cas donne `TAG 0xff`, code 0x191.
- Notre règle est plus stricte que macOS : macOS envoie aussi le `0x09` après `+0x02 = 2` ou `3` quand les octets
  valent `01 01`. Nous demandons une nouvelle pose. Cela ne coûte rien côté SEP.
- `sepd` envoie `0x22` (forme macOS) et répond `retry`. Le `0x23` suivant n'arrive qu'à la demande suivante : le délai
  entre les deux n'a jamais été vu. Réponse vide au `0x07` (`TAG 0xff`) : `0x0b`, la session est close, réponse
  `unavailable`.
- Noyau (`.ko` mk30) : `0x28`/`0x09` refusés si le `0x07` n'est pas exploitable (`check_match_img`, Halt : seul un bug
  y mène) ; un `0x22` vide admis juste après un `0x07` refusé (`check_retry_bgops`), puis la porte de match repart au
  rang 0 ; le `0x23` qui suit passe par `check_retry_pass` (plafond `match_passes` et lockState, refus EPERM sans Halt).

## 4. Refus : définition figée

Le point de non-retour est l'**envoi du `0x09`**. Juste avant, `sepd` écrit le compteur « en vol » (refus + 1,
autorisation de `reset-failures` consommée) dans `<store>/failures`, de façon atomique avec fsync. Le verdict solde
ensuite ce compteur. Un test unitaire par ligne : `sbiod` `serve_refusal_table_one_case_per_line`.

| cas | compteur | résultat |
|---|---|---|
| verdict uid 0xffffffff | +1 | `no_match` |
| `0x09` envoyé, réponse vide (`TAG 0xff`, code d'erreur comme 0x191) | +1 | `unavailable`, session close |
| `0x09` envoyé, puis Halt, crash ou coupure | +1 (« en vol » déjà écrit) | `unavailable` |
| `0x09` envoyé, réponse hors des cases (autre uid, forme non conforme) | +1 | `unavailable`, session close |
| « en vol » trouvé au démarrage | +1 (c'est la valeur écrite) | — |
| délai sans doigt | 0 | `timeout` |
| image refusée au `0x07` | 0 | `retry` (`0x22`, pas de `0x09`) |
| client parti avant le `0x23` | 0 | (`timeout` écrit à un client absent) |
| `unavailable` (session close, lockState, plafond) | 0 | `unavailable` |
| erreur avant le `0x09` (EPERM au `0x23`, Halt au `0x07`, écriture « en vol » impossible) | 0 | `unavailable` |
| verdict uid 0x1f5 | remis à 0 | `match` |

- Seuil : à 3 refus d'affilée, `locked` **persistant** (survit au reboot). Aucun mot n'est envoyé, ni au capteur ni
  au SEP.
- `sepd reset-failures <store>` (root) : autorise **une** tentative (`grant=1`). Elle est prise en compte au prochain
  démarrage de `sepd serve`, car le processus en cours garde son compteur en mémoire. Si cette tentative est refusée,
  le compteur passe à 4. À 4, `reset-failures` refuse : un refus de plus serait le 5e, qui verrouille la biométrie du
  SEP. On n'envoie donc jamais de 5e refus.
- Écart assumé : entre le `0x23` et le `0x09` (une vingtaine de ms), la passe n'est pas interrompue si le client
  part. Le `0x09` part, et son verdict compte comme dans le tableau.
- Après le 3e refus, `0x0b` de clôture d'opération, comme mk28/mk29 (VU, ACK).

## 5. Délai sans doigt

Le capteur est armé (`0x40`) et l'état est sondé jusqu'au délai. Sans image : `0x30` (repos immédiat), attente de
l'état 0x00, réponse `timeout`. **Aucun mot SEP**, aucune passe consommée, aucun SAVE. Le shim hyprlock peut enchaîner
des demandes de 30 s sans user le budget (test : 50 délais d'affilée, 0 mot SEP). Le `0x30` sur un capteur armé sans
doigt n'a jamais été émis en natif (VU sous macOS à la clôture d'une opération).

## 6. Plafonds

- Passes : `sbio_gate::MATCH_PASSES_MAX` = 10 000 par boot (20 dans mk30, 8 avant). `sepd serve` prend cette valeur ; le
  noyau applique son paramètre `match_passes`, que les scripts mettent aussi à 10000. Une reprise compte comme une
  passe. Au-delà, la réponse est `unavailable` jusqu'au reboot.
- SAVE en service : pas de plafond fixe. Le noyau tient un budget vivant, `xart_gate::save_budget_live` = 8 + 4 par passe
  commencée, et `sepd serve` lève le sien (`max_saves = None`). Un emballement sans passe ouverte reste donc arrêté.
- SAVE ailleurs : `sepd enroll` et `sepd` seul gardent 48 par processus (`MAX_SAVES`) ; pour l'enrôlement, le noyau
  s'arrête avant, à 24 (`J41_MAX_SAVES`, `allow_sks=33`).
- Toute erreur (Halt, capteur, xART arrêté, init ratée) met la session hors service : toute demande reçoit ensuite
  `unavailable`. Jamais de relance : un reboot est nécessaire (Albert).

## 7. Store

- `/var/lib/sepd-epoch` (root 0700). Le 1er run le crée par `sepd store init state/store-linux-20261220-025557 …` (la
  source n'est que lue). Les runs suivants l'utilisent tel quel. Dès sa création, `state/store-linux-*` est périmé.
- Le HRLB servi au `0x71` est `hrlb.bin`. Chaque `0x70` le fait tourner (`epoch::put_hrlb` : courant → `hrlb.prev.bin`).
- `failures` : `refus=N grant=G`. Ce fichier n'est pas servi au SEP et n'est pas dans le journal. Absent = 0.
- Ce que `/var/lib` devient dans les snapshots : à confirmer par Albert (`docs/daemon_plan.md` §3.2).

## 8. Jamais testé sur matériel

Le store persistant, `sepd` unifié (xART dans un fil), la reprise `0x22` et le `0x23` qui la suit, le `0x30` sans
doigt, plus de 8 passes, les délais longs entre deux passes, le `0x0b` au 3e refus en service, `sepctl` sous
`pam_exec`.

## 9. Tests hors ligne

- `sep-proto` : `mk30_image_refused_at_0x07_retry_with_0x22_never_0x09` et budget pour 2..20 passes. 127 tests verts.
  Le test `replay::step5_57_commands_on_all_captures` échouait déjà avant ce travail (23 traces sur 27).
- `sbiod` : 8 tests `serve_*` (match/refus/locked, délai ×50 sans mot SEP, client parti, reprise `0x22`, plafond, EPERM,
  lockState, capteur bloqué, compteur persistant, tableau des refus). 22 + 18 tests verts.
- `sepd` : `tests/serve.rs`, 7 tests (requêtes, réponses, codes de sortie, fichier `failures` et `reset-failures`,
  aller-retour client/serveur pour chaque résultat, requête invalide, fermeture = annulation, `sepd` muet). Les 17 tests
  existants sont aussi verts.

## 10. J42 : enrôlement persistant et service natif (uid 1000)

2026-12-21, agent driver, hors matériel. Protocole : `docs/native_enroll_j42.md`. Rien n'est `vérifié` sur matériel.

### 10.1 Commandes

| commande | noyau | rôle |
|---|---|---|
| `sepd enroll --store DIR --calib FILE [--enroll DIR] [--passcode FILE]` | `allow_sks=33` | J42a : enrôlement d'un doigt puis finalisation (sauvegarde des catacombes), écrit le dossier d'enrôlement. Doigt. Une fois. |
| `sepd serve --store DIR --calib FILE [--enroll DIR] [--passcode FILE]` | `allow_sks=34` | J42b : service natif, à chaque boot |

Défauts : `--enroll /var/lib/sepd-enroll`, `--passcode /etc/sepd/passcode`. `--catacomb` n'existe plus (usage, code 64).
Scripts : `pending/j42_enroll.sh` (insmod 33 puis `sepd enroll`), `pending/sepd_go.sh` (insmod 34 puis `sepd serve`).

### 10.2 Dossier d'enrôlement `/var/lib/sepd-enroll`

Root 0700, fichiers 0600, chaque écriture = fichier temporaire, fsync, rename, fsync du dossier.

| fichier | écrit par | quand |
|---|---|---|
| `keybag-1000.bin` | `sks_setenv --keybag-out` | fin de la chaîne EP 0x12 (avant le 0x03) ; blob de `copy_keybag` remis par le noyau |
| `catacomb_uid_1000.bin` | `sepd` (`Sep::persist_enroll`) | après le `0x6c(1000)`, AVANT le `0x37(1000)` ; refusé si le keybag de ce run est absent |
| `catacomb_uid_none.bin` | `sepd` | après le `0x6c(-1)`, AVANT le `0x37(-1)` (celui qui déclenche les SAVE) |
| `MANIFEST` | `sepd` | EN DERNIER, si la finalisation et le HRLB sont complets : `sepd-enroll v1 uid 1000`, `epoch_generation N`, sha256 des 3 fichiers |

Le HRLB du `0x70` va dans le store d'époque (`hrlb.bin`, `epoch::put_hrlb`), comme mk30. `sepd enroll` refuse si un
MANIFEST existe (ré-enrôler = déplacer le dossier à la main). Les fichiers d'un run sans MANIFEST ne sont pas effacés :
ils passent dans `prev/` (0700, inutilisables, gardés pour diagnostic), qui ne garde que le dernier run inachevé.
`sepd serve` refuse sans MANIFEST, si un sha diffère, si une catacombe n'est pas un LTFC de l'uid attendu, ou si la
génération du store est inférieure à celle du MANIFEST (époque antérieure à l'enrôlement).

### 10.3 Passcode

`/etc/sepd/passcode` : fichier régulier du propriétaire du service (root), aucun droit groupe/autres, 6 octets ASCII
imprimables (fin de ligne admise). Absent ou mal formé : refus avant tout périphérique. `sepd` le passe à `sks_setenv`
par son entrée standard (`--passcode-stdin`), jamais en argument ; il n'apparaît dans aucun journal, aucun fichier de
`logs/`. Le noyau l'épingle à J35PRB (33 : create_keybag, change_lock_state, verify_secret ; 34 : device_state_transition)
: un autre passcode est refusé sans rien envoyer. Brancher le vrai passcode = retirer cet épinglage + nouvel
enrôlement (le `change_secret` natif rend −13).

### 10.4 Déroulé

`sepd enroll` : contrôles (store sans SAVE ouvert, passcode, calibration, dossier, `sks_setenv` à côté de `sepd`), fil
xART, `sks_setenv run --enroll-gate-j38 --uid 1000 --handle-y 1 --cpx 2 --keybag-out … --passcode-stdin`, puis sbio
`Upto::EnrollJ42a` (2 passes, init catacombe J39, 0x03, poses, finalisation, 0x0b), MANIFEST, puis attente du calme EP
0x13 (5 s, au plus 40 s). Code 0 = MANIFEST écrit.

`sepd serve` : contrôles (dont MANIFEST et passcode), fil xART, `sks_setenv run --native-chain keybag-1000.bin
--passcode-stdin --uid 1000`, puis l'init mk30 avec nos imports (`0x6d(-1)`, `0x6d(1000)`), le `0x71` (`hrlb.bin`) ; le
noyau joue la chaîne de login native après le `0x71` ; les passes attendent la chaîne (5 trames PARAM 0) et le
lockState uid 1000 en 0x02xx. Le reste (socket, refus, délais) est inchangé (§2-§7), `MATCH_UID` = 1000.

### 10.5 Jamais testé sur matériel

Tout le §10 : les 13 pas de finalisation, la remise du blob keybag, `load_keybag` d'un keybag natif, le
`device_state_transition` avec notre passcode, les `0x6d` de nos exports, le match uid 1000 au boot suivant, le
lancement de `sks_setenv` par `sepd`.

## 11. Arrêt propre et SAVE ouvert

2026-12-21, agent driver, hors matériel : testé avec le vrai binaire sur un faux périphérique, jamais sur le Mac.
Code : `driver/rust/sepd/src/stop.rs`, `main.rs`. Tests : `driver/rust/sepd/tests/stop.rs`.

### 11.1 SIGTERM, SIGINT et SIGHUP

Entre l'ACK d'un SAVE et la fin de sa bascule (`Daemon::commit`), le SEP est en avance sur le store. `sepd` finit donc
ce qui ne doit pas être coupé, puis sort :

- chaque réponse xART, de `Daemon::answer` à la fin de `commit` ;
- la rotation du HRLB (`put_hrlb`) ;
- les écritures de `sepd` dans le dossier d'enrôlement : rangement dans `prev/`, catacombes, MANIFEST.

Hors de ces écritures, l'arrêt est immédiat, même au milieu d'une passe. Code de sortie 143 (SIGTERM), 130 (SIGINT) ou 129 (SIGHUP, terminal fermé),
dernière ligne `STOP: arrêt propre sur SIGTERM (code 143)`. Le capteur est éteint avant la sortie. Les sorties sur
erreur attendent aussi ces écritures et éteignent le capteur.

- Un SIGINT ignoré par le parent (`sepd &` dans un script) reste ignoré.
- `sks_setenv` reçoit un masque de signaux normal, mais `sepd` ne l'arrête pas quand il est lui-même arrêté.
- La socket reste en place : `sepd serve` refuse de repartir dans le même boot (le SEP est déjà chargé).
- Une ligne de log impossible à écrire (stderr fermé) est ignorée. La bascule d'un SAVE est faite avant les lignes de log
  de la réponse : l'heure de la ligne `>` comprend donc la bascule, pas seulement l'ACK.

Pas couvert : SIGKILL, coupure de courant, panique du noyau. Un arrêt au milieu d'une
passe peut aussi laisser un HRLB en retard d'un SAVE (`daemon_plan.md` §3.5, jamais testé au `0x71`) : mieux vaut
attendre la fin de la demande en cours avant d'envoyer SIGTERM.

### 11.2 SAVE ouvert

`sepd serve` et `sepd enroll` refusent, avant tout périphérique, un store dont le dernier SAVE n'est pas soldé : code 1,
message `SAVE xART non soldé`, rien d'écrit dans le store. La suite est une décision humaine (`store_persistant.md` §4).
`sepd` seul (`sepd --store …`) garde la reprise automatique de `Epoch::open`.

**J44 (2026-12-23, codé, jamais joué)** : le secret et le MANIFEST changent pour le service ; `docs/passcode_reel_plan.md` §7 fait foi.
