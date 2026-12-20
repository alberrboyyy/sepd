# Journal des DFU — liste unique

Reconstruit le 2026-12-20 depuis `docs/journal.md` et `docs/RECUPERATION_MAC.md`. Avant cette date, les DFU n'étaient
notés qu'au fil du journal, sans liste. **6 DFU. Liste validée par Albert le 2026-12-20.** Procédure : `docs/dfu.md`.

| # | Date | Type | Ce qui s'est passé avant | Cause | Statut de la cause | Source |
|---|---|---|---|---|---|---|
| 1 | 2026-11-16 | Restore | incident « voie C » du 11/11 : rejeu xART au SEP sous m1n1 → macOS, recovery, Startup Options et 1TR en bootloop | désync de l'état scellé du SEP | hypothèse documentée (`incident_voie_c_boot_casse.md`) | journal l.715, `RECUPERATION_MAC.md` |
| 2 | ~2026-11-27 | Restore (macOS 27 encore) | non noté au journal | non notée | DFU **confirmé par Albert (2026-12-20)** ; cause non retrouvée | journal l.4994, Albert |
| 3 | 2026-12-02 | Revive raté puis réinstall 13.5 | partition recovery cassée (manip d'Albert) ; 1er essai échoué à cause d'usbmuxd | pas le SEP | établie (journal) | journal l.3413, l.3430 |
| 4 | 2026-12-10 | Restore 13.5 | 09/12 : journée de runs natifs (sondes D2 avec SAVE xART, serve époque K) ; le soir macOS en bootloop | seals natifs acquittés dans la journée (D2 / `save_ack=1` au run de 13:40 « non écarté ») | hypothèse | journal l.4312-4324 |
| 5 | 2026-12-14 | Restore | 11-12/12 : runs match-probe / match-after-unlock, tous `save_ack=0`, plusieurs Haltés sur SAVE **refusé** ; 13/12 macOS ne boote plus | **non établie** (« lien de cause à effet NON établi », 0 SAVE acquitté dans les logs) | **inconnue** | journal l.4644-4670 |
| 6 | 2026-12-17 | Restore (wipe) | 16/12 : captures HV, copie des `.cat` par recoveryOS, 2 runs Haltés sur SAVE **refusé** (L6, E7) ; le soir, sélecteur de boot planté, 1TR en boucle | d'abord « recoveryOS a écrit l'xART partiellement », puis correction d'Albert (19/12) : « c'est un SAVE » | contestée | journal l.4896-4902, mémoire `dfu-cause-is-save-not-kmutil` |

## Ce que cette liste dit (et ne dit pas)

- **Acquitter un SAVE natif désynchronise macOS** : cohérent avec les n° 1 et 4. Non contredit.
- **« Un SAVE refusé (`save_ack=0`) ne casse rien »** : repose sur UN bon précédent — J32 (14/12 21:44, SAVE master
  refusé), après quoi macOS a booté sous HV le 16/12 et l'époque L4 a été resservie. Mais les n° 5 et 6 sont survenus
  alors que tous les runs précédents étaient en `save_ack=0`. La règle est donc **plausible, pas prouvée**.
- Facteurs jamais isolés : nombre de sessions natives entre deux boots macOS, reboot logiciel vs power-cycle
  physique avant de rebooter macOS, passage par recoveryOS.

## Méthode de remise en état préférée d'Albert

Depuis le n° 3 : **DFU Restore en macOS 13.5** (propre, et c'est la seule version invitée sous l'hyperviseur), puis
**copie `dd` à froid de l'image LUKS d'ALARM sur l'espace libre** (pas de réinstallation, pas de btrfs receive). Les
n° 1 et 2 étaient encore en macOS 27. Un DFU reste la bonne réponse quand c'est la seule issue ; ce n'est pas un échec
à éviter à tout prix.

## À tenir à jour

Chaque nouveau DFU : une ligne ici le jour même, avec le dernier run natif avant la panne (dossier `logs/…`), la valeur
de `save_ack`, le nombre de SAVE reçus/acquittés, et si un power-cycle physique a été fait avant de rebooter macOS.

État au 2026-12-20 01:45 : dernier boot macOS = capture HV du 19/12 23:12. Depuis : 6 sessions natives. À 01:41
(mk27) **5 SAVE xART ACQUITTÉS** (3 au déverrouillage keybag, 1 pendant le match, 1 pendant le 0x70) : l'époque du SEP a
avancé, macOS n'a pas été rebooté depuis et est probablement désynchronisé. Si un DFU suit, c'est la cause à noter.
