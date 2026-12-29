# File d'attente du Mac

Tout ce qui attend le Mac, dans l'ordre. Depuis le 2026-12-26, le dev se fait aussi sur le Mac ; Albert dépile la file.
Une ligne n'entre en « prêt » que si le script existe, que son `--selftest` passe et que l'échec est prévu.

Règles de la file :
- Un seul run qui touche le SEP par démarrage : **reboot entre deux lignes marquées SEP**.
- Une ligne échoue : on s'arrête là, on garde le dossier `logs/` du run, on ne passe pas à la suivante si elle en dépend.
- Résultat : l'agent lit le dossier `logs/` du run, puis met à jour cette table et `docs/journal.md`.
- 1er run d'un script neuf = go d'Albert ; doigt et reboot = Albert.

| n° | quoi | SEP | doigt | dépend de | état |
|---|---|---|---|---|---|
| 5 | Relevés en lecture seule, `docs/passcode_reel_plan.md` §2.3 | non | non | seulement si la dérivation LUKS est retenue | en attente de décision |
| 8 | `pending/j44_serve.sh ancien` : code J44, enrôlement actuel | oui | oui | `sepd.service` désactivé, reboot | **réussi le 2026-12-25** ; doigt non enrôlé non essayé |
| 9 | E1 : `pending/j44_enroll.sh` sans poser le doigt, reboot, `j44_serve.sh ancien` | oui | non, puis oui | 8 réussi | go d'Albert |
| 10 | `pending/j44_enroll.sh` avec le doigt, **sans retour**, puis `j44_serve.sh nouveau` sur deux démarrages | oui | oui | 9 réussi | **en pause** : secret sur disque à trancher avec KeePass |
| 11 | X2-A : `pending/x2a_refkey.sh creer`, reboot, puis `relire` ; clé SEP à règle ouverte, `docs/x2_refkey_protocol.md` | oui | non | 8 réussi | **réussi le 2026-12-25, `creer` et `relire`** |
| 12 | X2-B : clé à règle biométrique, trois `od` sans doigt qui doivent être refusés, `docs/x2_refkey_protocol.md` §7 | oui | non | 11 réussi | **joué le 2026-12-25 : trois refus, tous les témoins** |
| 13 | X2-C : la même clé ouverte après un vrai doigt, `docs/x2_refkey_protocol.md` §15 | oui | oui | 14 réussi | **réussi le 2026-12-29, 24 pas sur 24** (4e run) |
| 14 | Départage au service habituel, trois doigts nommés | oui | oui | — | **fait le 2026-12-29** : majeur et annulaire refusés, index reconnu |
| 15 | X2-D : `pending/x2d_refkey.sh creer`, sans doigt, reboot, puis `relire` ; clé `cbio` gardée sur disque et ouverte au doigt, `docs/x2_refkey_protocol.md` §16 | oui | non, puis oui | 13 réussi, reboot | **prêt** ; 1er run = go d'Albert, pour `creer` puis pour `relire` |
| 6 | polkit, puis greetd quelques jours après, `docs/polkit_greetd_plan.md` | oui | oui | — | plan écrit, fichiers à préparer |

## Lancer le service à la main

Inutile quand `sepd.service` est actif : les deux se refusent. Service coupé, après un reboot : `sudo ~/Desktop/sep-touchid/pending/sepd_go.sh`, attendre « init OK », puis dans un 2e terminal :

```
sudo ~/kbuild/j43/sepctl verify; echo $status
```

Codes : 0 reconnu, 1 refus, 2 image à refaire, 3 pas de doigt, 4 indisponible, 5 verrouillé, 6 service injoignable.

Ctrl-C arrête proprement `sepd`, à tout moment. Après un `verify`, attendre la ligne « fin de passe ». Reboot ensuite.

## Fait

| date | quoi | résultat |
|---|---|---|
| 2026-12-21 22:13 | J42a, enrôlement natif persistant | réussi, `logs/20261221-221332_j42-enroll` |
| 2026-12-21 22:35 | n° 1, J42b, bon doigt après reboot | réussi, 2 matchs sur 2, `logs/20261221-223518_j42-serve` |
| 2026-12-21 22:37 | n° 2, doigt non enrôlé puis le bon | refusé, puis reconnu, même dossier |
| 2026-12-21 22:51 | n° 3, 2e démarrage | réussi, 3 matchs, 1 image à refaire, `logs/20261221-225144_j42-serve` |
| 2026-12-21 23:07 | 4a, j43 à la main | réussi, 2 matchs sur 2, arrêt propre code 143, `logs/20261221-230732_j42-serve` |
| 2026-12-21 23:30 | 4b, `sepd.service` au démarrage | réussi, init OK en 5,4 s, 4 matchs sur 4, sudo et shim fprintd compris |
| 2026-12-22 00:28 | 4c, sudo à attente bornée | réussi : doigt en 2 s environ ; sans doigt, mot de passe demandé après 8 s |
| 2026-12-24 13:17 | 4b', arrêt du service au reboot | réussi : arrêt en 30 ms, code 143, store identique à la reprise |
| 2026-12-24 | E0, SAVE d'un enrôlement et d'un login comparés | mêmes fichiers, mêmes tailles, rangs 212 à 227 |
