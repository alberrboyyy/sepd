# ÉTAT ACTUEL — 2026-12-21, 22:52

Une page : où en est le projet, quel store servir, ce qu'il ne faut plus lancer. Preuves : `docs/journal.md`, entrées du
2026-12-20 01:41 à la fin. Suite : `docs/file_attente_mac.md` (runs sur le Mac), `docs/TODO.md` (le reste).

**En bref.** Sous Linux natif, le SEP enrôle un doigt, le garde sur disque et **le reconnaît après un reboot**, sans macOS :
J42b, 2 démarrages sur 2, 6 matchs sur 6 poses exploitables du bon doigt, 1 autre doigt refusé.

## Ce qui est acquis

« n » = nombre de runs. VU = observé sur le matériel. Le statut fin de chaque ligne, et ce qui manque
pour `vérifié`, est dans `verification_status.md`, section du 2026-12-21.

| Fait | Essais | Statut |
|---|---|---|
| Match natif du doigt enrôlé sous macOS, uid 501, sans jeton ACM | 01:41 et 02:03, puis mk28 (3 passes), mk29 (2), mk30 | vérifié |
| Un doigt non enrôlé est refusé, uid 501 | n=1 (01:54), doigt déclaré après lecture du verdict | VU |
| `sepd serve` + `sepctl verify`, uid 501 | matchs aux runs mk30 n°4, 5 et 6 ; 20 passes dans un même boot | VU |
| sudo par `pam_exec`, puis hyprlock par le shim fprintd, uid 501 | un run chacun (mk30 n°4 et n°6) | VU |
| Keybag natif créé avec un passcode, passcode reconnu par le SEP | J35, puis repris par J37 à J42a | VU |
| `0x03` commandStartEnroll accepté en natif | n=4 : J40, J41, J42a n°2 et n°3 | VU |
| Enrôlement natif complet, 7 poses, uid 1000 | n=3 : J41, J42a n°2 et n°3 | VU |
| Match uid 1000 dans la session de l'enrôlement | n=1 run (J41), 3 passes sur 3 | VU |
| Finalisation et exports sur disque | n=2 : J42a n°2 et n°3 | VU |
| Enrôlement complet avec HRLB gardé et MANIFEST écrit, génération 216 | **n=1** : J42a n°3 | VU |
| Enrôlement natif rechargé après reboot, puis match uid 1000 | **n=4 démarrages** : J42b ×2, j43, `sepd.service` ; 12 matchs sur 12 au 21/12 23:30 | VU |
| `sepd.service` démarre seul au boot | n=3 démarrages, du 21/12 au 24/12 | VU |
| `sepd.service` s'arrête proprement à l'extinction, au repos, et repart sur le même store | n=1 (24/12 13:17), code 143, génération 335 avant et après | VU |
| Match après un réveil, sans relancer le service | n=5 réveils, 23 et 24/12 ; une demande lancée avant 29 min de veille s'est terminée après | VU |
| sudo uid 1000, attente bornée : doigt, puis repli au mot de passe | n=1 chacun (22/12 00:29) | VU |
| Un doigt non enrôlé est refusé, uid 1000 | n=1 (22:37), uid rendu `0xffffffff` | VU |

## Ce qui est encore une hypothèse

- **Le compteur de refus après un reboot** : jamais testé avec un refus en cours.
- **L'arrêt propre de `sepd` pendant un SAVE** : jamais vu. Au repos, vu à la main et à l'extinction.
- **Coupure brutale pendant une mise en veille, 23/12 23:17** : n=1, cause inconnue. Notre module n'est ni accusé ni écarté.
- **hyprlock avec le service natif** : un match uid 1000 par le shim fprintd, client hyprlock probable mais nom non vu.
- **mk30 ne matche plus après J42a** : déduit, non mesuré. À traiter comme vrai, voir plus bas.
- **Un autre passcode que celui de test** : jamais essayé, et refusé par le noyau installé. Code J44 prêt, jamais joué : `docs/passcode_reel_plan.md` §7.

## Le store à utiliser : un seul

- **`/var/lib/sepd-epoch`**, sur le Mac. C'est l'état scellé vivant. Il avance à chaque login et à chaque passe.
- **Ne jamais servir une copie de ce store en acquittant les SAVE**, ni restaurer une ancienne version : l'état du disque et celui
  du SEP se sépareraient, et la sortie est un DFU. Les copies froides rangées dans `logs/` servent à l'analyse.
- `/var/lib/sepd-enroll` contient l'enrôlement : keybag, deux catacombes, MANIFEST. Ne rien y modifier à la main.
- Tous les `state/store-*` sont **périmés**, y compris `store-linux-20261220-025557` que l'ancienne version de cette page conseillait.

## Ce qu'il ne faut plus lancer

| Script | Pourquoi |
|---|---|
| `pending/mk23_*` à `pending/mk29_*` | ils servent un `state/store-*` périmé ; mk27 à mk29 acquittent en plus les SAVE sur une copie |
| `pending/mk30_serve_go.sh` | importe la catacombe de macOS, uid 501, alors que le SEP a scellé la nôtre |
| `pending/j42_enroll.sh` | enrôlement déjà fait ; il refuse tant que le MANIFEST existe. Ne pas déplacer le MANIFEST pour le forcer |
| `pending/j40_*`, `pending/j41_*` | ils font avancer le store vivant, sans rien enregistrer de l'enrôlement |
| `pending/j2_*` à `pending/j39_*`, `serve_*`, `match_*`, `d2_*` | expériences passées, remplacées par la chaîne J42 ; certaines servent d'anciens stores |

Seul script SEP à lancer aujourd'hui : `pending/sepd_go.sh`, selon `docs/file_attente_mac.md`.

## Règles d'un run

- Un reboot avant chaque run qui touche le SEP. Doigt et reboot = Albert.
- Revenir à macOS ou à l'uid 501 = DFU, accepté par Albert. Procédure : `docs/dfu.md`.
- Compteur de refus : 3 d'affilée et le service se verrouille, même après un reboot. Un match le remet à zéro. Détail :
  `docs/sepd_serve.md` §4.
- **Version installée : `~/kbuild/j43`, `sepd.service` actif au démarrage depuis le 2026-12-21 23:30** ; commit cfea802, arrêt propre ; à la main d'abord, à 23:07.
- Binaires de J42 : `~/kbuild/j42` sur le Mac, `.ko` 34903dd5, `sepd` 7cb67cba. Noyau du Mac figé en 7.3.7.
