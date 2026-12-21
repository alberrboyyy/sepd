# Tickets à créer sur GitHub

Dépôt `alberrboyyy/J314-sep` uniquement, jamais vers Asahi. En attente : `gh` n'est pas connecté sur le PC, `gh auth login` = Albert.
Une fois les tickets créés, GitHub fait foi et ce fichier disparaît. Les runs matériels restent dans `docs/file_attente_mac.md`.

Étiquettes : `mac` (attend le Mac), `pc` (faisable sans le Mac), `décision` (attend Albert), `idée`.

| # | titre | étiquettes | dépend de | fini quand |
|---|---|---|---|---|
| T1 | J42b : recharger l'enrôlement natif après un reboot | mac | — | bon doigt 0, mauvais doigt 1, sur 2 démarrages |
| T2 | Unité systemd pour `sepd serve` | pc, mac | T1 | service actif au boot, mot de passe intact si le service échoue |
| T3 | polkit par empreinte | pc, mac | T2 | fenêtre polkit validée au doigt, mot de passe toujours possible |
| T4 | greetd par empreinte | pc, mac, décision | T2 | comportement après allumage décidé, puis testé |
| T5 | Remplacer le passcode de test par un vrai | pc, mac, décision | T1 | plus aucun épinglage, nouvel enrôlement réussi |
| T6 | Passer au noyau 7.3.9 | mac, décision | T2 | `.ko` recompilé, DTB à jour, Touch ID revérifié |
| T7 | Accès SSH du PC au Mac pour y déposer les builds | décision | — | `tools/linux_ssh.sh` pointe vers ALARM |
| T8 | Nettoyer les vieux logs J41 qui contiennent le passcode de test | mac, décision | — | fichiers effacés par Albert |
| T9 | Relire `docs/messages.md` avant toute ouverture du dépôt | décision | — | Albert a tranché |
| T11 | Mettre le guide à jour avec l'enrôlement natif | pc | T1 | lecteur-naif et verificateur sans remarque |
| T12 | KeePass scellé par le SEP | idée | T5 | — |
| T13 | Clé FIDO2 virtuelle pour le web | idée | T2 | — |
| T14 | Sceller `/cryptkey.bin` par le SEP | idée | T5 | — |
| T15 | Arrêt propre de `sepd` : aucun arrêt entre l'ACK d'un SAVE et son écriture | pc, mac | — | SIGTERM et Ctrl-C attendent la fin du SAVE, refus au démarrage si SAVE ouvert |
| T16 | sudo : borner l'attente à 12 s si `sepd` est figé, environ 40 s aujourd'hui | pc, mac | T1 | mot de passe demandé en moins de 15 s avec un `sepd` bloqué |
