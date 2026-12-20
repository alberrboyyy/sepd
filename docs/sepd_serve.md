# sepd serve (mk30) : le service Touch ID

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

- `match_passes=20` (`sbio_gate::MATCH_PASSES_MAX`, 8 avant mk30). Une reprise compte comme une passe. Le budget de
  SAVE vaut `save_budget(20)` = 48 (`MAX_SAVES`) ; attendu au plus 3 + 2 × 20 = 43. `sepd` garde ses 48 par
  processus. Une fois 20 passes faites, la réponse est `unavailable` jusqu'au reboot.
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
