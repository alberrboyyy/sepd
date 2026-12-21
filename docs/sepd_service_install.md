# sepd.service : Touch ID natif au démarrage

2026-12-21, agent driver, hors matériel. Ce service n'a jamais tourné sur le Mac.

**À n'installer qu'après un J42b réussi avec les binaires de `~/kbuild/j43`.** Les 2 démarrages réussis du 2026-12-21
utilisaient `~/kbuild/j42`, dont `sepd` ne savait pas s'arrêter proprement : ils ne comptent pas.

`~/kbuild/j43` contient le build croisé du commit cfea802, la calibration et `SHA256SUMS.j43`, soit 10 fichiers. Il est
préparé sur le PC.

Le service remplace le lancement à la main de `pending/sepd_go.sh` : mêmes binaires, mêmes contrôles, même ordre.

| fichier du dépôt | installé dans |
|---|---|
| `driver/linux/service/sepd.service` | `/etc/systemd/system/sepd.service` |
| `driver/linux/service/sepd-boot.sh` | `/usr/local/lib/sepd-serve/` |
| 9 fichiers de `~/kbuild/j43` | `/usr/local/lib/sepd-serve/`, avec un `SHA256SUMS` réduit à ces fichiers |

Le store `/var/lib/sepd-epoch`, l'enrôlement `/var/lib/sepd-enroll` et `/etc/sepd/passcode` restent où ils sont. Ils ne
sont jamais copiés.

## Installer

Commandes pour fish ; en bash, `$?` remplace `$status`.

1. Copier les binaires du PC, depuis le Mac, et les contrôler :
   ```
   scp -rp albert@10.0.0.123:kbuild/j43 ~/kbuild/
   cd ~/kbuild/j43 && sha256sum -c SHA256SUMS.j43
   ```
2. Après un reboot, un run à la main, qui sert de preuve à l'installeur :
   ```
   cd ~/Desktop/sep-touchid && git pull --ff-only
   pending/sepd_go.sh --selftest
   sudo pending/sepd_go.sh                                    # attendre « init OK »
   sudo ~/kbuild/j43/sepctl verify; echo $status              # 2e terminal, doigt enrôlé → 0
   ```
   Attendre la ligne « fin de passe » dans le premier terminal, puis Ctrl-C. Les deux dernières lignes de `sepd` et du
   script attendues : `STOP: arrêt propre sur SIGTERM (code 143)` et `sepd serve terminé rc=143`. Le script transforme
   Ctrl-C en SIGTERM, d'où ce nom.
3. Désactiver l'ancien service, puis installer et redémarrer :
   ```
   sudo systemctl disable sep-touchid.service
   pending/install_sepd_service.sh --selftest                 # ne touche rien
   sudo pending/install_sepd_service.sh --enable              # sans --enable : installe sans activer
   reboot                                                     # 1er boot avec le service = go d'Albert
   ```

**L'ancien `sep-touchid.service` est encore activé sur le Mac**, retenu seulement par `/etc/sep-touchid/disabled`. Les deux
services sont en conflit : au démarrage, systemd pourrait écarter le nouveau. L'installeur refuse donc tant que l'ancien est
activé, avec ou sans `--enable`, et affiche la commande ci-dessus. Il ne la lance pas lui-même.

L'installeur refuse aussi dans ces cas :
- aucun `logs/*_j42-serve` ne contient un match obtenu avec ces mêmes binaires ;
- une constante diffère entre `sepd_go.sh` et `sepd-boot.sh` ;
- un `sepd` tourne, ou le service est déjà installé.

### `sepctl` : deux copies

| chemin | utilisé par | posé par |
|---|---|---|
| `/usr/local/bin/sepctl` | sudo, puis polkit et greetd | à la main : aucun script du dépôt ne le pose |
| `/usr/local/lib/sepd-serve/sepctl` | les essais à la main | l'installeur du service |

L'installeur ne touche pas à `/usr/local/bin/sepctl`, et la désinstallation non plus : sudo garde toujours le même chemin.
Le code de `sepctl` et le protocole de la socket n'ont pas changé depuis mk30, donc l'ancienne copie reste compatible. Pour
aligner les deux : `sudo install -m 0755 /usr/local/lib/sepd-serve/sepctl /usr/local/bin/sepctl`.

La ligne de sudo et le shim hyprlock s'installent à part, voir `docs/sudo_hyprlock_install.md`.

## Vérifier après le reboot

```
systemctl status sepd.service
journalctl -b -u sepd.service        # attendre « init OK », puis « socket /run/sepd/sock »
sudo /usr/local/lib/sepd-serve/sepctl verify; echo $status      # doigt enrôlé → 0
```

`sudo /usr/local/lib/sepd-serve/sepd-boot.sh check` refait les contrôles sans rien envoyer au SEP. À lancer quand `sepd`
ne tourne pas, sinon un SAVE en cours peut le faire échouer.

## Si le service échoue

- Le service sort en erreur et n'est jamais relancé : Touch ID est indisponible jusqu'au reboot. Un `systemctl restart`
  est refusé, car le SEP a déjà été touché.
- Le démarrage de Linux n'attend pas le service. Tant que la socket n'existe pas, `sepctl` sort tout de suite avec le
  code 6 et sudo demande le mot de passe.
- Seul cas lent : un `sepd` vivant mais bloqué. sudo passe au mot de passe après 12 s si sa ligne a été mise à jour par
  `install_sudo_hyprlock.sh --sudo`, après 40 s sinon.
- « SAVE xART non soldé » : ne pas contourner. C'est une décision humaine, voir `docs/store_persistant.md` §4.
- Après une mise à jour du noyau, le service refuse (vermagic) : recompiler, rejouer J42b, réinstaller.

## Revenir en arrière

| but | commande |
|---|---|
| couper dès le prochain boot | `sudo touch /etc/sepd/disabled` |
| couper pour un seul boot | `sep_touchid=off` sur la ligne de commande du noyau (coupe aussi `sep-touchid.service`) |
| désinstaller | `sudo pending/install_sepd_service.sh --uninstall`, puis reboot avant tout `sepd_go.sh` |

## Arrêt de la machine

`sepd` s'arrête proprement sur SIGTERM : il finit l'écriture xART en cours, éteint le capteur, puis sort avec le code 143
(`docs/sepd_serve.md` §11.1). Couper une passe en plein milieu peut quand même laisser un HRLB en retard d'un SAVE, cas
jamais essayé au démarrage suivant. Le script d'arrêt retire donc la socket, laisse finir la demande en cours et celles déjà
en file, puis envoie SIGTERM à `sepd`. Au repos, c'est immédiat. L'attente est bornée à 75 s, et systemd tue tout à 90 s.

Cela ne protège ni d'une coupure de courant, ni d'un `kill -9`, ni d'un `reboot -f`. Après une telle coupure, le démarrage
suivant refuse si le SAVE est resté ouvert.

## Jamais testé

- Tout le service sur le Mac : démarrage à froid, confinement systemd, arrêt réel pendant un SAVE.
- La présence de la mailbox, de la DART et du SPI à ce moment du boot. Le script les attend, puis refuse.
- La mise en veille et le réveil avec `sepd` actif.
- Les binaires de j43 : le module et `sepd` n'ont encore jamais été chargés sur le Mac.
- L'arrêt propre avec le vrai capteur. Sur le PC, il a été essayé avec le vrai `sepd` et un faux périphérique.
