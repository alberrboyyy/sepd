# sepd.service : Touch ID natif au démarrage

2026-12-21, agent driver, hors matériel. **À n'installer qu'après un J42b réussi** (`docs/native_enroll_j42.md` §7).
J42b n'a pas encore été joué, et ce service n'a jamais tourné.

Le service remplace le lancement à la main de `pending/sepd_go.sh` : mêmes binaires, mêmes contrôles, même ordre.

| fichier du dépôt | installé dans |
|---|---|
| `driver/linux/service/sepd.service` | `/etc/systemd/system/sepd.service` |
| `driver/linux/service/sepd-boot.sh` | `/usr/local/lib/sepd-serve/` |
| 9 fichiers de `~/kbuild/j42` | `/usr/local/lib/sepd-serve/`, avec un `SHA256SUMS` réduit à ces fichiers |

Le store `/var/lib/sepd-epoch`, l'enrôlement `/var/lib/sepd-enroll` et `/etc/sepd/passcode` restent où ils sont. Ils ne
sont jamais copiés.

## Installer

Après un reboot, sans lancer `sepd_go.sh` :

```
pending/install_sepd_service.sh --selftest        # ne touche rien
sudo pending/install_sepd_service.sh              # installe, n'active pas
sudo systemctl enable sepd.service                # ou --enable à la ligne précédente
reboot                                            # 1er boot avec le service = go d'Albert
```

L'installeur refuse dans ces cas :
- aucun `logs/*_j42-serve` ne contient un match obtenu avec ces mêmes binaires ;
- une constante diffère entre `sepd_go.sh` et `sepd-boot.sh` ;
- un `sepd` tourne, ou le service est déjà installé ;
- `--enable` est demandé alors que `sep-touchid.service` est activé. Les deux services sont en conflit : faire d'abord
  `sudo systemctl disable sep-touchid.service`.

`sepctl` pour sudo (`/usr/local/bin/sepctl`) et le shim hyprlock s'installent à part (`docs/sudo_hyprlock_install.md`).

## Vérifier après le reboot

```
systemctl status sepd.service
journalctl -b -u sepd.service        # attendre « init OK », puis « socket /run/sepd/sock »
sudo /usr/local/lib/sepd-serve/sepctl verify; echo $?      # doigt enrôlé → 0
```

`sudo /usr/local/lib/sepd-serve/sepd-boot.sh check` refait les contrôles sans rien envoyer au SEP. À lancer quand `sepd`
ne tourne pas, sinon un SAVE en cours peut le faire échouer.

## Si le service échoue

- Le service sort en erreur et n'est jamais relancé : Touch ID est indisponible jusqu'au reboot. Un `systemctl restart`
  est refusé, car le SEP a déjà été touché.
- Le démarrage de Linux n'attend pas le service. Tant que la socket n'existe pas, `sepctl` sort tout de suite avec le
  code 6 et sudo demande le mot de passe.
- Seul cas lent : un `sepd` vivant mais bloqué. `sepctl` attend alors jusqu'à 40 s avant que sudo passe au mot de passe.
- « SAVE xART non soldé » : ne pas contourner. C'est une décision humaine, voir `docs/store_persistant.md` §4.
- Après une mise à jour du noyau, le service refuse (vermagic) : recompiler, rejouer J42b, réinstaller.

## Revenir en arrière

| but | commande |
|---|---|
| couper dès le prochain boot | `sudo touch /etc/sepd/disabled` |
| couper pour un seul boot | `sep_touchid=off` sur la ligne de commande du noyau (coupe aussi `sep-touchid.service`) |
| désinstaller | `sudo pending/install_sepd_service.sh --uninstall`, puis reboot avant tout `sepd_go.sh` |

## Arrêt de la machine

`sepd` ne traite pas SIGTERM : il meurt sur-le-champ. S'il meurt entre l'ACK d'un SAVE xART et la fin de son
enregistrement, le SEP a avancé et le store non. Le script d'arrêt retire donc la socket. Il attend ensuite qu'aucune
demande ne soit en cours et que le journal du store soit clos et immobile depuis 5 s, puis il arrête `sepd`. Au repos,
c'est immédiat. L'attente est bornée à 75 s, et systemd tue tout à 90 s.

Cela ne protège ni d'une coupure de courant, ni d'un `kill -9`, ni d'un `reboot -f`. Il reste aussi quelques
millisecondes entre le dernier contrôle et le signal. Après une telle coupure, le démarrage suivant refuse si le SAVE est
resté ouvert.

## Jamais testé

- Tout le service sur le Mac : démarrage à froid, confinement systemd, arrêt réel pendant un SAVE.
- La présence de la mailbox, de la DART et du SPI à ce moment du boot. Le script les attend, puis refuse.
- La mise en veille et le réveil avec `sepd` actif.
- L'état du capteur après l'arrêt : SIGTERM saute l'extinction prévue par `sepd`, il peut rester alimenté jusqu'au reboot.
