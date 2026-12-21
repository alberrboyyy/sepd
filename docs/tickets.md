# Tickets à créer sur GitHub

Dépôt `alberrboyyy/J314-sep` uniquement, jamais vers Asahi. En attente : `gh` n'est pas connecté sur le PC, `gh auth login` = Albert.
Une fois les tickets créés, GitHub fait foi et ce fichier disparaît. Les runs matériels restent dans `docs/file_attente_mac.md`.

Étiquettes : `mac` (attend le Mac), `pc` (faisable sans le Mac), `décision` (attend Albert), `idée`.

| # | titre | étiquettes | dépend de | fini quand |
|---|---|---|---|---|
| T2 | Unité systemd pour `sepd serve` | pc, mac | — | service actif au boot, mot de passe intact si le service échoue |
| T3 | polkit par empreinte | pc, mac | T2 | fenêtre polkit validée au doigt, mot de passe toujours possible |
| T4 | greetd par empreinte | pc, mac, décision | T2 | comportement après allumage décidé, puis testé |
| T5 | Remplacer le passcode de test par un vrai | pc, mac, décision | — | plus aucun épinglage, nouvel enrôlement réussi |
| T6 | Passer au noyau 7.3.9 | mac, décision | T2 | `.ko` recompilé, DTB à jour, Touch ID revérifié |
| T7 | Accès SSH du PC au Mac pour y déposer les builds | décision | — | `tools/linux_ssh.sh` pointe vers ALARM |
| T8 | Nettoyer les vieux logs J41 qui contiennent le passcode de test | mac, décision | — | fichiers effacés par Albert |
| T9 | Relire `docs/messages.md` avant toute ouverture du dépôt | décision | — | Albert a tranché |
| T11 | Mettre le guide à jour avec l'enrôlement natif | pc | — | lecteur-naif et verificateur sans remarque |
| T12 | KeePass scellé par le SEP | idée | T5 | — |
| T13 | Clé FIDO2 virtuelle pour le web | idée | T2 | — |
| T14 | Sceller `/cryptkey.bin` par le SEP | idée | T5 | — |
| T15 | Livrer sur le Mac `sepd` à arrêt propre, codé en d2c24cd | mac | — | Ctrl-C pendant un `verify` : arrêt propre, store sans SAVE ouvert |
| T16 | sudo : borner l'attente à 12 s si `sepd` est figé, environ 40 s aujourd'hui | pc, mac | — | mot de passe demandé en moins de 15 s avec un `sepd` bloqué |
| T17 | Déverrouiller Touch ID après 3 refus sans commande ni reboot, par exemple après un mot de passe réussi ; prévoir une issue à 4 refus | pc, mac | — | 3 refus, mot de passe, puis bon doigt reconnu, sans jamais atteindre le 5e refus côté SEP |
| T18 | Veille et réveil avec `sepd.service` actif | mac | — | Touch ID répond après un réveil, ou échoue proprement vers le mot de passe |
