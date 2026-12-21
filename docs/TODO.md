# TODO — Touch ID natif — 2026-12-21

Ce qui reste à faire, par priorité. L'état est dans `docs/ETAT.md`. **Les runs sur le Mac, leur ordre et leurs commandes sont dans
`docs/file_attente_mac.md`**, pas ici. Les tickets à créer sont dans `docs/tickets.md` (numéros T).

Priorités : **P0** = bloque la suite · **P1** = usage réel · **P2** = consommateurs suivants · **P3** = idées.

## P0 — prouver la persistance

- **J42b** : l'enrôlement natif se recharge-t-il après un reboot ? Jamais joué. T1, file d'attente n° 1 à 3, avec la contre-épreuve
  du doigt non enrôlé. Lecture des échecs et variantes prévues : `docs/native_enroll_j42.md` §7.
- Après J42b : faire passer le sceptique sur l'enrôlement et le match natifs, et mettre à jour `docs/verification_status.md`, dont
  la dernière mise à jour date du 2026-12-07.

## P1 — usage réel

- **Service `sepd` au démarrage** : unité systemd. T2, `docs/sepd_service_install.md` (en cours).
- **sudo et hyprlock avec l'uid 1000** : les clients existent et ont marché avec mk30 ; à revoir avec le service natif.
  `docs/sudo_hyprlock_install.md`.
- **Vrai passcode** à la place du passcode de test : retirer l'épinglage du noyau, puis enrôler de nouveau. Décision d'Albert :
  dérivé de la phrase LUKS. T5, `docs/passcode_reel_plan.md` (en cours).
- **polkit, puis greetd** : voulus par Albert. T3 et T4, `docs/polkit_greetd_plan.md` (en cours).
- **Module noyau durable** : le noyau du Mac est figé en 7.3.7. Passer à 7.3.9 = recompiler le `.ko` et refaire le DTB. T6. Usage local
  seulement, rien vers Asahi.
- **Accès du PC au Mac** : `tools/linux_ssh.sh` vise encore l'ancien Linux de test. Adresse et utilisateur : décision d'Albert. T7.

## P2 — au-delà du oui/non

- **Approbation liée à l'action** : aujourd'hui `sepd` répond seulement match ou pas match. Cible : une pose par action, un
  contexte affiché, un défi qui empêche le rejeu. Conception : `docs/secu_archi.md` §8. Le démon y est appelé `sepauthd` ; Albert a
  choisi depuis le nom `sepd`.
- **Clé SSH par empreinte** : au lieu de « pas de clé », une demande d'empreinte. S'appuie sur le point précédent.
- **KeePass par empreinte** : Albert n'accepte qu'un secret scellé par le SEP et rendu après un match, pas une version logicielle.
  `docs/keepass_sep_plan.md` conclut « muré », mais deux de ses raisons sont tombées depuis : un keybag natif à passcode existe
  (J35) et `scrd` ContextCreate passe (J37). **À réexaminer.** T12.

## P3 — idées

- **Clé FIDO2 virtuelle** pour le web, par uhid. T13.
- **Sceller `/cryptkey.bin` par le SEP**, à la manière d'un TPM. T14.
- **Auth par le SEP depuis une autre machine, via SSH** : le capteur est sur le Mac, donc cela prouve une présence devant le Mac, pas
  l'identité de la personne distante. Le verdict doit être lié au défi de la session. `docs/secu_archi.md` §8.

## Hygiène

- Logs de J41 sur le Mac : passcode de test en clair. À effacer par Albert. T8.
- `docs/messages.md` : relecture par Albert avant toute ouverture du dépôt. T9.
- Fichiers du run du 2026-12-19 23:43 (`logs/20261219-234351_mk23-bit2-probe/`) qui contiennent probablement la
  media-key en clair : l'effacement par Albert
  n'est pas confirmé au journal.
- `btrfs filesystem resize max /` sur ALARM, réduit à 50 Go le 2026-12-20 : fait ou non, le journal ne le dit pas.
- Guide : ajouter l'enrôlement natif, après J42b. T11.
- Test `step5_57_commands_on_all_captures` de `sep-proto` : rouge depuis avant mk27, 23 captures sur 27. Cause non cherchée.
