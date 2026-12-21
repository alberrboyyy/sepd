# ÉTAT ACTUEL — 2026-12-21, 22:13

Une page : où en est le projet, quel store servir, ce qu'il ne faut plus lancer. Preuves : `docs/journal.md`, entrées du
2026-12-20 01:41 à la fin. Suite : `docs/file_attente_mac.md` (runs sur le Mac), `docs/TODO.md` (le reste).

**En bref.** Sous Linux natif, le SEP enrôle un doigt et le reconnaît, sans macOS. L'enrôlement est écrit sur disque depuis
J42a (22:13). **Personne n'a encore vérifié qu'il se recharge après un reboot : c'est J42b, jamais joué.** Tant que J42b n'a pas
matché, « Touch ID natif persistant » est une hypothèse.

## Ce qui est acquis

« n » = nombre de runs. VU = observé sur le matériel. « Vérifié » reprend le verdict du journal ; `verification_status.md`
n'a pas encore été mis à jour pour ces lignes.

| Fait | Essais | Statut |
|---|---|---|
| Match natif du doigt enrôlé sous macOS, uid 501, sans jeton ACM | 01:41 et 02:03, puis mk28 (3 passes), mk29 (2), mk30 | vérifié |
| Un doigt non enrôlé est refusé, uid 501 | n=1 volontaire (01:54) | vérifié, n=1 |
| `sepd serve` + `sepctl verify`, uid 501 | matchs aux runs mk30 n°4, 5 et 6 ; 20 passes dans un même boot | VU |
| sudo par `pam_exec`, puis hyprlock par le shim fprintd, uid 501 | un run chacun (mk30 n°4 et n°6) | VU |
| Keybag natif créé avec un passcode, passcode reconnu par le SEP | J35, puis repris par J37 à J42a | VU |
| `0x03` commandStartEnroll accepté en natif | n=4 : J40, J41, J42a n°2 et n°3 | VU |
| Enrôlement natif complet, 7 poses, uid 1000 | n=3 : J41, J42a n°2 et n°3 | VU |
| Match uid 1000 dans la session de l'enrôlement | n=1 run (J41), 3 passes sur 3 | VU |
| Finalisation et exports sur disque | n=2 : J42a n°2 et n°3 | VU |
| Enrôlement complet avec HRLB gardé et MANIFEST écrit, génération 216 | **n=1** : J42a n°3 | VU |

## Ce qui est encore une hypothèse

- **J42b, jamais joué** : recharger au boot le keybag natif, les deux catacombes et le HRLB de 0x7e o, déverrouiller avec notre
  passcode, puis matcher l'uid 1000. Script `pending/sepd_go.sh`, 1er run = go d'Albert.
- **Refus d'un doigt non enrôlé avec l'uid 1000** : jamais essayé. La contre-épreuve n'existe que pour l'uid 501.
- **sudo et hyprlock avec le service natif** : même socket et mêmes clients, mais jamais essayés avec l'uid 1000.
- **mk30 ne matche plus après J42a** : déduit, non mesuré. À traiter comme vrai, voir plus bas.
- **Un autre passcode que celui de test** : jamais essayé, et refusé par le noyau actuel.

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
- Binaires de J42 : `~/kbuild/j42` sur le Mac, `.ko` 34903dd5, `sepd` 7cb67cba. Noyau du Mac figé en 7.3.7.
