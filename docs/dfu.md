# Procédure DFU — remise à zéro du Mac et retour à l'état de travail

Méthode d'Albert (validée le 2026-12-20) : **image LUKS d'ALARM à froid vers le PC, DFU Restore en macOS 13.5,
recopie `dd` de l'image sur l'espace libre**. Historique des DFU : `docs/dfu_log.md`.

Statut des étapes : **[VU]** = déjà faite ainsi, trace dans le journal ; **[À VALIDER]** = commande proposée, à
confirmer ou corriger au prochain DFU (ne pas la tenir pour acquise).

## Qui fait quoi

- **Albert** : la mise en mode DFU (manip clavier), le partitionnement, l'installeur Asahi, tout ce qui touche m1n1 et
  la boot policy, l'assistant macOS, l'enrôlement Touch ID.
- **Claude** : vérifie les sha256, et **a carte blanche pour lancer `pending/dfu_restore.sh` dès que les sha sont bons**
  (décision d'Albert, 2026-12-20). La manip clavier n'est pas une permission : tant qu'Albert ne l'a pas faite, le Mac
  n'est pas en DFU sur l'USB et la restauration est matériellement impossible, quel que soit le script. Claude peut aussi lancer le `dd` de restauration, uniquement vers une partition
  fraîchement créée et vide (règle `dd` de CLAUDE.md).
- Le DFU se lance **depuis le PC** (idevicerestore, câble USB-C direct), pas depuis ALARM.

## 0. Avant : ce qu'on perd, ce qu'on garde

Le DFU Restore efface **tout le disque du Mac** : macOS, ALARM, Fedora, les ESP. Il remet le SEP à neuf : les époques
xART, les catacombes et les captures HV d'avant deviennent périmées pour le rejeu (elles restent des références de
protocole). Le repo est sur GitHub ; pousser avant.

À sauver hors du disque du Mac, en plus de l'image LUKS : rien d'autre n'est requis (le repo est poussé, `~/kbuild` et
`state/` sont dans l'image LUKS).

## 1. Image LUKS à froid vers le PC (depuis Fedora)

« À froid » = ALARM **n'est pas démarré** : on boote **Fedora** (partition `fedora`) pour que la partition LUKS
d'ALARM (`/dev/nvme0n1p5`, étiquette `alarm-luks`, UUID LUKS `123dfd25-0a64-4837-87fe-ec02441992da`) ne soit ni
ouverte ni montée. L'image est alors cohérente à l'octet près.

1. Dans ALARM : `git push`, arrêt propre. Démarrer Fedora (startup options).
2. **[À VALIDER]** Depuis Fedora, vérifier que p5 n'est pas ouverte (`lsblk` : pas de `cryptroot` sous p5), puis :
   ```bash
   sudo dd if=/dev/nvme0n1p5 bs=4M status=progress | ssh albert@<PC> 'cat > ~/mac-dfu/alarm_p5.img'
   sudo sha256sum /dev/nvme0n1p5          # sur le Mac (Fedora)
   sha256sum ~/mac-dfu/alarm_p5.img       # sur le PC
   ```
   Les deux sha256 doivent être identiques. Noter la taille exacte de p5 en octets (`blockdev --getsize64`) : la
   partition recréée après le DFU doit faire **au moins** cette taille.
3. **[VU]** Chaîne « image bloc de p5 → restauration → ALARM reboote » éprouvée le 2026-11-17 (`alarm_p5.img`).

## 2. Vérifications avant de lancer (les « sha bons »)

- IPSW : `~/mac-dfu/UniversalMac_13.5_22G74_Restore.ipsw`, 12 893 195 726 octets, sha256
  `a42a5ba126a4a35bae9f3dcd64565abc2232e9f3954c658cf5cab5bd92f9d191`. **[VU]** (le script le vérifie lui-même.)
- Image LUKS : sha256 du PC = sha256 lu sur le Mac (étape 1).
- Identifiant Apple et mot de passe connus (verrou d'activation possible après la restauration).
- Mac sur secteur, câble USB-C data direct PC ↔ Mac, pas de hub.

Quand ces points sont bons, Claude peut lancer l'étape 4 sans redemander.

## 3. Mettre le Mac en DFU (Albert, manip clavier)

**[VU]** (`docs/RECUPERATION_MAC.md`)
1. Éteindre : maintenir le bouton power ~10 s.
2. Appuyer puis relâcher power ; **immédiatement** maintenir ensemble **Contrôle gauche + Option gauche +
   Maj DROITE + power** ~10 s.
3. Relâcher tout **sauf power** ; garder power encore ~10 s.
L'écran reste **noir**. S'il affiche un logo, ce n'est pas du DFU : recommencer.

## 4. Lancer la restauration (PC)

**[VU]** `pending/dfu_restore.sh` : vérifie l'IPSW (taille + sha256), `idevicerestore`, `usbmuxd`, la présence du Mac
en DFU sur l'USB, puis lance `sudo idevicerestore -e <IPSW>`. Confirmation tapée, ou `YES=1`.
- Piège connu (2026-12-02) : un `usbmuxd` cassé fait échouer l'entrée en restore mode (« Device failed to enter
  restore mode ») ; il faut `usbmuxd-git`. Dans ce cas le disque n'a pas été touché.
- Ne rien débrancher. À la fin le Mac redémarre sur l'assistant de configuration macOS 13.5.

## 5. Après le DFU : remettre l'état de travail

Ordre à respecter : l'enrôlement Touch ID sous macOS se fait **en dernier** côté macOS, et tout boot macOS ultérieur
périme l'époque capturée.

1. **Albert** : assistant macOS 13.5 (identifiant Apple).
2. **Albert** : libérer de l'espace et installer Asahi en **« UEFI only »** (option 5 de l'installeur : m1n1 + U-Boot +
   une ESP neuve, sans OS). **[VU]** 2026-11-17.
3. **Albert** : créer la partition Linux dans l'espace libre, de taille ≥ celle de l'image. (Partitionnement.)
4. **`dd` de l'image sur la partition neuve** — Claude ou Albert, cible **vide** vérifiée avant :
   **[À VALIDER]** depuis un Linux démarré en tethered ou depuis le PC selon le montage du moment :
   ```bash
   ssh albert@<PC> 'cat ~/mac-dfu/alarm_p5.img' | sudo dd of=/dev/nvme0n1pN bs=4M status=progress
   sudo sha256sum /dev/nvme0n1pN    # si la partition a exactement la taille de l'image
   ```
5. **[VU]** Recâbler le boot d'ALARM : `tools/tethered_boot.sh alarm` (noyau envoyé par USB depuis le PC), puis dans
   l'ALARM restauré `pending/recable_boot_image.sh` (corrige l'UUID de l'ESP dans fstab, `grub-install --removable`,
   `grub-mkconfig`, `update-m1n1`). Lancé par Albert (il écrit sur l'ESP et touche m1n1).
6. **Albert** : `sudo DTBS=~/kbuild/<niveau>/t6001-j314c-sep.dtb update-m1n1` puis reboot, pour que m1n1 réserve le
   firmware SEP au boot d'ALARM. **[VU]** 2026-12-17. Le DTB est à refaire à chaque changement de noyau. Contrôle :
   `cat /proc/device-tree/aliases/sep` et `ls /proc/device-tree/reserved-memory | grep -i sep`.
7. **Albert**, sous macOS : enrôler Touch ID (uid 501), copier `/Library/Catacomb/<UUID>/*.cat` vers l'EFI
   « EFI - FEDOR », éteindre, **ne plus booter macOS**.
8. Sous ALARM : `sudo python3 tools/dump_apfs_ro.py`, puis `analysis/build_epoch_store.py --capture … --catacomb …`
   → store et catacombe appariés dans `state/`. **[VU]** 2026-12-17 et 2026-12-19.
9. Si une capture sous hyperviseur est nécessaire : boot object m1n1 sur le volume 13.5 (`bputil -nkcas`,
   `csrutil disable`, `nvram boot-args=-v`, `kmutil configure-boot …`), Albert. **[VU]** 2026-12-16 et 2026-12-19.

## 6. À noter le jour même

Ajouter une ligne à `docs/dfu_log.md` : date, dernier run natif avant la panne, `save_ack`, SAVE reçus et acquittés,
power-cycle physique ou non. Corriger ici toute étape **[À VALIDER]** qui s'est passée autrement.
