# File d'attente du Mac

Tout ce qui attend le Mac, dans l'ordre. Le dev avance sur le PC et remplit cette file ; Albert la dépile sur le Mac.
Une ligne n'entre en « prêt » que si le script existe, que son `--selftest` passe et que l'échec est prévu.

Règles de la file :
- Un seul run qui touche le SEP par démarrage : **reboot entre deux lignes marquées SEP**.
- Avant de commencer : `git pull --rebase` dans le dépôt du Mac.
- Une ligne échoue : on s'arrête là, on garde le dossier `logs/` du run, on ne passe pas à la suivante si elle en dépend.
- Résultat : coller la sortie dans la session du PC. L'agent met à jour cette table et `docs/journal.md`.
- 1er run d'un script neuf = go d'Albert ; doigt et reboot = Albert.

| n° | quoi | SEP | doigt | dépend de | état |
|---|---|---|---|---|---|
| 1 | J42b : le service recharge l'enrôlement après reboot, bon doigt | oui | oui | J42a (fait) | **prêt**, jamais joué |
| 2 | Même session que 1 : un doigt NON enrôlé | oui | oui | 1 donne 0 | prêt |
| 3 | J42b une 2e fois, après un nouveau reboot | oui | oui | 1 donne 0 | prêt |
| 4 | Service `sepd` au démarrage | oui | oui | 1 et 3 | en préparation |
| 5 | Relevés en lecture seule pour le vrai passcode | non | non | rien | en préparation |
| 6 | polkit, puis greetd | non | oui | 4 | en préparation |

## 1. J42b, bon doigt

Après un reboot :

```
sudo /home/albert/Desktop/sep-touchid/pending/sepd_go.sh
```

Attendre « init OK », puis dans un 2e terminal, sous fish :

```
sudo ~/kbuild/j42/sepctl verify; echo $status
```

Attendu : 0. Codes : 1 refus, 2 image à refaire, 3 pas de doigt, 4 indisponible, 5 verrouillé, 6 service injoignable.
Bon doigt et 1, ou bien 4, 5, 6 : arrêter et coller les deux sorties. Lecture des échecs : `docs/native_enroll_j42.md` §7.

## 2. Doigt non enrôlé

Même session, même commande `verify`, **une seule fois** avec un autre doigt. Attendu : 1. Refaire ensuite un `verify` avec le
bon doigt, attendu 0 : il remet le compteur de refus à zéro. Sans cette contre-épreuve, un 0 ne prouve pas que le SEP
distingue les doigts.

## 3. Deuxième démarrage

Ctrl-C dans le terminal du service, reboot, refaire le n° 1. Attendu : 0. C'est ce qui montre que l'état avancé par le 1er
démarrage se recharge lui aussi.

## Fait

| date | quoi | résultat |
|---|---|---|
| 2026-12-21 22:13 | J42a, enrôlement natif persistant | réussi, `logs/20261221-221332_j42-enroll` |
