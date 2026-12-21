# Passer ALARM du noyau 7.3.7 au 7.3.9

2026-12-21, travail fait sur le PC, rien installé ni testé sur le Mac.
**VU** = lu ou mesuré ici. **HYPOTHÈSE** = déduit.

## Verdict

**Oui, côté compilation et code : aucun changement du pilote, et le DTB `-sep` reste le même octet pour octet.**
Le coût : recompiler les modules, changer leurs empreintes dans les scripts, un `update-m1n1` et un reboot faits par Albert.
Le vrai risque n'est pas le SEP. L'installation remplace le noyau 7.3.7, et le chemin de retour n'est pas prêt aujourd'hui.
Ne pas installer avant l'étape 1.

## Ce qui a été vérifié

- **Paquets** : `linux-asahi` et `linux-asahi-headers` 7.3.9.asahi1-1, signatures valides, clé `12CE 6799 … 97FB 8FEB`.
  C'est la même clé que dans la sauvegarde du Mac de janvier 2026, donc pas seulement celle fournie avec le téléchargement.
- **Arbre** : `~/kbuild/src/linux-asahi-7.3.9`, tag `asahi-7.3.9-1`, commit `8488d50bbc52`, version `7.3.9-1-1-ARCH`.
  Il faut rustc 1.99.1 et bindgen 0.73.2 : ceux du PC. Rien à installer. GCC 16.2.0 ici, 16.1.1 pour le paquet, comme en 7.3.7.
- **Compilation du commit cfea802** : modules, démons, overlays et tests passent tous, sans patch.
- **Code produit** : imports identiques. `sep_native_ovl.ko` et `mesa_ovl.ko` ont le même code machine qu'en 7.3.7.
  `sep_native.ko` n'a qu'une différence, une petite fonction `le64` gardée en double au lieu d'être fusionnée avec sa jumelle.
- **DTB `t6001-j314c`** : une fois décompilé, celui de 7.3.9 ne diffère de notre `-sep.dtb` actuel que par l'alias `sep`.
  Refait depuis le paquet 7.3.9 avec la recette du 2026-12-17, il redonne exactement le sha `8eeaefd6…`.
  Les numéros écrits en dur dans `mesa-spi2-overlay.dts`, 0x13, 0x31 et 0x48, désignent toujours les mêmes nœuds.

## Ce qui change dans le noyau

Fichiers **identiques** : mailbox et rtkit Apple, `sep.rs`, `mailbox.rs`, `dma.rs`, `miscdevice.rs`, `spi-apple`, `spidev`, DART,
`dma-iommu`, `pinctrl-apple-gpio`, pmgr, AIC, `apple-sio`, overlays DT, `nvme/host/apple.c`, tous les DTS Apple.

| Changement | Effet possible chez nous |
|---|---|
| `spi.c` : alimentation du bus SPI mieux comptée quand elle échoue | aucun si tout va bien ; seul le chemin d'erreur change |
| `gpiolib`, `gpiolib-cdev` : drapeaux des lignes modifiés de façon atomique, libération réordonnée | `sbiod` pilote l'alimentation du capteur, ligne 196, et lit l'IRQ 195 par là. Même résultat attendu, **premier point à regarder** |
| `workqueue.c` : correction des files ordonnées | aucun effet attendu sur `sep_native` |
| `kernel/dma` : pools réservés et swiotlb | nos tampons passent par DART ; aucun effet attendu |
| btrfs, 18 fichiers, et `fs/buffer`, `fs/iomap` | le store `/var/lib/sepd-epoch` est sur btrfs. Corrections de bugs, mais c'est la zone à ne pas perdre |
| écran Apple, USB, Thunderbolt | hors SEP, peut changer l'usage quotidien |

**Firmware SEP** : le paquet noyau n'en contient pas. m1n1 prend la région `SEPFW` déjà chargée par Apple, `kboot.c` l.2334.
Changer de noyau ne change donc pas ce firmware. `docs/sbio_7_3_7_diag.md` supposait l'inverse pour expliquer la perte de
l'annonce 0x1d. Or les logs J14 et J17 du 2026-12-06, faits en 7.3.7 d'après le journal, contiennent cette annonce. La cause
n'est donc pas le passage à 7.3.7 ; elle reste inconnue. Le pilote actuel n'en dépend plus.

## Ce qu'il faut changer

Pilote : rien. Seul `tools/cross_build.sh` est à adapter, **patch non appliqué**, essayé dans une copie :

```diff
-KVER=7.3.7; KREL=7.3.7-1-1-ARCH
+KVER=${KVER:-7.3.7}; KREL=$KVER-1-1-ARCH
-OUT=$HOME/kbuild/out/$C
+OUT=$HOME/kbuild/out/$C-$KVER
```

Puis `KVER=7.3.9 tools/cross_build.sh <commit>`. Les sha changent à chaque build : reporter ceux du build livré dans
`pending/sepd_go.sh`, `driver/linux/service/sepd-boot.sh` et le fichier `SHA256SUMS` du dossier livré.
Un module 7.3.7 sur un noyau 7.3.9 est refusé par nos scripts avant tout contact avec le SEP.

## Risques

1. **Plus de noyau de secours.** Le paquet pose son noyau à la place de l'ancien dans `/boot` et pacman retire les modules
   7.3.7. Le paquet 7.3.7 n'est plus dans la release « aarch64 », erreur 404, et il n'est pas sur le PC.
2. **Le secours par câble n'est pas prêt.** `tools/tethered_boot.sh` vise l'ancien disque LUKS `123dfd25…`, alors que
   `docs/dfu.md` donne `1612c7e5…`. `~/alarm-recovery/j2` n'a plus d'initramfs.
3. **Alias `sep` perdu pendant l'installation.** Le hook pacman `95-m1n1-install` relance `update-m1n1` avec le DTB d'origine.
   Linux démarre, mais le SEP natif refuse de se lancer. Déjà vu le 2026-12-06 et le 2026-12-17, réparé par l'étape 4.
4. **`boot.bin.old` devient trompeur.** Après le hook puis l'étape 4, il contient la version sans alias, pas celle d'aujourd'hui.
5. **Autres modules hors noyau** : `linux-apfs-rw-dkms` doit se recompiler. C'est pour cela qu'il faut aussi les headers.

## Étapes, dans l'ordre

1. **Préparer le retour**, sur le Mac :
   - chercher `linux-asahi-7.3.7*` et `linux-asahi-headers-7.3.7*` dans `/var/cache/pacman/pkg`, et en garder une copie sur le PC ;
   - faire un instantané btrfs de la racine. Vérifier qu'il contient bien `/boot` et `/usr/lib/modules` ;
   - copier à part le `m1n1/boot.bin` actuel de la partition EFI et noter son sha256 ;
   - corriger le secours par câble, risque 2, et l'essayer une fois.
2. **Sur le PC** : appliquer le patch de `cross_build.sh`, compiler, reporter les sha, passer les `--selftest`.
3. **Albert, sur le Mac** : arrêter `sepd` proprement, puis installer seulement `linux-asahi` et `linux-asahi-headers` 7.3.9.
   Laisser `m1n1`, `uboot-asahi` et `asahi-scripts` figés. **Ne pas redémarrer tout de suite.**
4. **Albert** : remettre le DTB `-sep` avec la commande qui a marché le 2026-12-17, journal l.4925 :
   `sudo DTBS=/home/albert/kbuild/j34/t6001-j314c-sep.dtb update-m1n1`.
   Vérifier avant que ce fichier a le sha `8eeaefd6…`. Une copie est sur le PC, dans
   `~/mac-dfu/alarm-extras-20261220/kbuild/j34/`.
   Contrôle : si m1n1, U-Boot et `/etc/m1n1.conf` n'ont pas bougé, le nouveau `boot.bin` doit avoir le **même sha qu'à l'étape 1**.
   S'il diffère, comprendre pourquoi avant de redémarrer.
5. **Albert** : redémarrer. Contrôler `uname -r`, l'alias `/proc/device-tree/aliases/sep` et la région SEP dans
   `/proc/device-tree/reserved-memory`.
6. **Premier essai du SEP**, avec le go d'Albert puisque le module est neuf : `sepd_go.sh`, bon doigt, puis mauvais doigt.

## Retour arrière

- **Linux démarre mais pas le SEP** : refaire l'étape 4. Rien n'est perdu.
- **Le 7.3.9 marche mal mais démarre** : réinstaller les deux paquets 7.3.7 gardés à l'étape 1, puis étapes 4 et 5, et remettre
  les binaires et sha 7.3.7. Le même DTB sert aux deux noyaux.
- **Le 7.3.9 ne démarre pas** : depuis Fedora sur le Mac, ou par câble, remettre le `/boot` et les modules de l'instantané.
  Procédure jamais jouée. À écrire et à relire avec Albert avant l'étape 3.
- **À ne jamais faire** : remettre une ancienne copie de `/var/lib/sepd-epoch`. Le SEP a avancé depuis, et la seule issue
  serait un DFU. Ne restaurer que `/boot` et les modules évite aussi de ramener un ancien `/var/lib/sepd-enroll`.

## Pas testé

- Aucun module 7.3.9 chargé, aucun démarrage en 7.3.9, ni SEP, ni capteur, ni doigt.
- Veille et réveil, écran, USB, Wi-Fi en 7.3.9.
- État réel du Mac : cache pacman, instantanés, versions de m1n1 et d'asahi-scripts installées, contenu de `boot.bin`.
  Le comportement du hook est lu dans asahi-scripts 20261212, pas forcément la version du Mac.
- L'égalité des sha de `boot.bin` à l'étape 4 est déduite de la lecture du script.
