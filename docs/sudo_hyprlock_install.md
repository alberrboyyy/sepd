# sudo + hyprlock sur Touch ID : installation

Plan : `docs/sudo_hyprlock_plan.md`. Ce document couvre la partie client : shim fprintd pour hyprlock, ligne PAM
pour sudo, configuration hyprlock. Le démon `sepd serve` et `sepctl` sont décrits à part.

## Fichiers (`driver/linux/service/`)

| fichier | installé dans | rôle |
|---|---|---|
| `fprintd_shim.py` | `/usr/local/lib/sepd/fprintd_shim.py` | publie `net.reactivated.Fprint` sur le bus système, relaie chaque vérification vers `/run/sepd/sock` |
| `net.reactivated.Fprint.conf` | `/etc/dbus-1/system.d/` | seul root prend le nom ; tout le monde peut appeler |
| `sepd-fprintd-shim.service` | `/etc/systemd/system/` | unité `Type=dbus`, activée au boot, confinée (AF_UNIX seul, système en lecture seule) |
| `install_sudo_hyprlock.sh` | — | installe / met à jour les trois fichiers ci-dessus ; `--uninstall` les retire ; `--sudo` et `--sudo-undo` : ligne PAM de sudo |
| `pam.d-sudo.example` | — | `/etc/pam.d/sudo` tel qu'il doit être après `--sudo` |
| `test/fake_sepd.py`, `test/test_shim.py` | — | test hors ligne (faux sepd + bus de session jetable) |

## Ce qu'hyprlock appelle (sources v0.9.7 et v0.9.8, `src/auth/Fingerprint.cpp`)

`Manager.GetDefaultDevice` (appel synchrone), `Device.Claim("")`, `Device.VerifyStart("any")`, `Device.VerifyStop`
(synchrone, depuis le gestionnaire du signal), `Device.Release` à la sortie. Signaux écoutés : `VerifyStatus(s, b)`,
`VerifyFingerSelected(s)` (journalisé seulement), `PropertiesChanged` sur `finger-present` (affiche `present_message`).
Un signal n'est accepté que si l'émetteur possède `net.reactivated.Fprint` (`isSignalFromService`).

Seule différence entre 0.9.7 et 0.9.8 : en 0.9.8, si `Claim` échoue avec `net.reactivated.Fprint.Error.AlreadyInUse`,
hyprlock réessaie toutes les 500 ms, au plus 10 fois (cas d'une instance précédente pas encore partie). Le shim rend
justement cette erreur. Clés de configuration identiques dans les deux versions (`ConfigManager.cpp`) :
`auth:fingerprint:enabled` (0), `ready_message` (« (Scan fingerprint to unlock) »), `present_message`
(« Scanning fingerprint »), `retry_delay` (250 ms).

## Résultat sepd → statut fprintd → réaction d'hyprlock

| sepd | VerifyStatus émis | hyprlock (`handleVerifyStatus`) |
|---|---|---|
| `match` | `verify-match`, done | `VerifyStop`, déverrouille |
| `no_match` | `verify-no-match`, done | `VerifyStop` ; si `retries < 3` : « Fingerprint did not match », relance `VerifyStart` après `retry_delay` (et `retries++`) ; sinon « Fingerprint auth disabled (too many failed attempts) » |
| `retry` | `verify-retry-scan`, pas done ; le shim redemande lui-même à sepd | invite « Please retry fingerprint scan », vérification toujours active |
| `timeout` | rien ; le shim redemande à sepd tant que la vérification est active | — |
| `locked` | `verify-unknown-error`, done | `VerifyStop`, « Fingerprint auth disabled (unknown error) », plus de relance jusqu'au prochain verrouillage |
| `unavailable`, socket absente, connexion fermée sans résultat | `verify-disconnected`, done | « Fingerprint device disconnected », abandon (pas de `Release` : le shim libère quand hyprlock quitte le bus) |
| réponse illisible ou inconnue | `verify-unknown-error`, done | comme `locked` |

Avec le plafond de sepd à 3 refus : hyprlock relance après chacun des 3 `no_match`, la 4e demande reçoit `locked`, et
hyprlock s'arrête. Le mot de passe reste toujours possible. Un refus d'empreinte passe par `enqueueFail` : le champ de
saisie passe en rouge avec son `fail_text` (d'où `$FAIL` dans le diff ci-dessous, sinon il affiche « Wrong password »).

`VerifyStop` pendant une attente ferme la connexion à sepd (c'est le seul moyen d'annuler prévu par le contrat).
Le shim n'émet jamais `finger-present` (sepd ne le signale pas) : `present_message` ne s'affiche donc jamais.

## sudo : ligne PAM

Posée ou mise à jour par le script, avec un shell root ouvert à côté (`sudo -i`) :

```
sudo driver/linux/service/install_sudo_hyprlock.sh --sudo        # pose la ligne, ou remplace l'ancienne
sudo driver/linux/service/install_sudo_hyprlock.sh --sudo-undo   # remet le fichier précédent
```

La ligne posée, première ligne `auth` de `/etc/pam.d/sudo` (fichier complet : `driver/linux/service/pam.d-sudo.example`) :

```
auth		sufficient	pam_exec.so quiet stdout /usr/bin/timeout -k 1 12 /usr/local/bin/sepctl verify --timeout-ms 8000
```

`timeout` borne l'attente : 8 s sans doigt, 12 s si `sepd` est figé, puis le mot de passe. L'ancienne ligne, sans `timeout`,
faisait attendre 40 s dans ce dernier cas. Le script garde l'ancien fichier dans `/root/sudo.pam.avant`. Il refuse, sans rien
changer, s'il trouve plusieurs lignes `sepctl` ou s'il ne trouve pas `auth include system-auth` après la sienne.

Comportement de `pam_exec` (lu dans `modules/pam_exec/pam_exec.c`, Linux-PAM 1.7.3, version installée) :
- **stdin** : un tube vide (fin de fichier immédiate). `sepctl` ne doit rien lire sur stdin.
- **stdout/stderr** : sans `stdout`, les deux vont à `/dev/null` et l'utilisateur ne voit rien pendant l'attente.
  Avec `stdout`, pam_exec lit la sortie ligne par ligne et la passe à `pam_info` au fil de l'eau ; sudo 1.9.17p2 affiche
  `PAM_TEXT_INFO` sur le terminal (`SUDO_CONV_PREFER_TTY`, `plugins/sudoers/auth/pam.c`). stderr est fusionné dans
  stdout dans ce cas. D'où `stdout` : `sepctl` doit écrire une seule ligne (« Touch ID : posez le doigt ») à la
  réception de `{"ev":"armed"}`, la vider (flush), et ne rien écrire d'autre en fonctionnement normal.
- **`quiet`** : supprime le message « … failed: exit code N » affiché sur échec. La ligne reste dans le journal
  (pas de `quiet_log`).
- **Pas de délai** : pam_exec attend la fin du programme sans limite. C'est `timeout` qui borne l'attente ; `sepctl` seul
  irait jusqu'à son délai + 30 s.
- **Identité** : sans `seteuid`, pam_exec ne change pas d'uid ; `sepctl` hérite de celles de sudo pendant
  l'authentification. Lu dans le code ; quelles uid exactes sudo a à ce moment = non vérifié.
- **Environnement** : seulement la liste PAM (`PAM_USER`, `PAM_RUSER`, `PAM_SERVICE`, `PAM_TTY`, `PAM_TYPE`), sans
  `PATH`. `pam_env` de `system-auth` passe après cette ligne.
- **`setsid`** : le programme est dans sa propre session. Un Ctrl-C pendant l'attente ne lui parvient pas ; s'il tue
  sudo, `sepctl` attend jusqu'à son délai. Non vérifié.
- `sufficient` : code 0 → sudo autorisé sans mot de passe ; autre code → on continue sur `system-auth` (mot de passe).
  Sur un succès par empreinte, `pam_faillock authsucc` n'est pas appelé.
- `sudo -n`, `sudo -S` : non vérifiés avec cette ligne.

Ne **pas** ajouter cette ligne à `/etc/pam.d/hyprlock` : hyprlock lit l'empreinte par D-Bus, pas par PAM, et la
ligne bloquerait la saisie du mot de passe.

## hyprlock : diff de `~/.config/hypr/hyprlock.conf`

Bloc `auth`, `fail_text` qui affiche la raison réelle de l'échec (`$FAIL`), et un label pour `$FPRINTPROMPT`
(invite du capteur : `ready_message`, « Please retry fingerprint scan », « Could not match fingerprint. Try again. »).
Les textes d'hyprlock autres que `ready_message` et `present_message` sont en anglais dans son code.

```diff
--- a/.config/hypr/hyprlock.conf
+++ b/.config/hypr/hyprlock.conf
@@ -20,6 +20,15 @@
     ignore_empty_input = true
 }
 
+# Touch ID via le shim fprintd de sep-touchid (net.reactivated.Fprint -> sepd)
+auth {
+    fingerprint {
+        enabled = true
+        ready_message = Touch ID : posez le doigt
+        retry_delay = 250
+    }
+}
+
 # fond Crêtes légèrement flouté ; couleur de repli si l'image manque
 background {
     monitor =
@@ -71,7 +80,7 @@
     font_family = Adwaita Sans
     check_color = $accent
     fail_color = $red
-    fail_text = <i>Wrong password</i>
+    fail_text = <i>$FAIL</i>
     fade_on_empty = false
     placeholder_text = <i>Password…</i>
     hide_input = false
@@ -80,6 +89,19 @@
     halign = center
     valign = center
 }
+
+# Touch ID : invite du capteur ($FPRINTPROMPT, rafraichie par hyprlock)
+label {
+    monitor =
+    text = $FPRINTPROMPT
+    color = $textDim
+    font_size = 14
+    font_family = Adwaita Sans
+
+    position = 0, -100
+    halign = center
+    valign = center
+}
 
 # batterie et semaine ISO (même numérotation que le calendrier de la barre)
 label {
```

Appliquer : `patch -p1 -d ~ < fichier.diff` (contrôlé avec `--dry-run`).

## Commandes

```
sudo driver/linux/service/install_sudo_hyprlock.sh            # installe / met à jour
systemctl status sepd-fprintd-shim.service
journalctl -u sepd-fprintd-shim.service -f                    # pendant un essai hyprlock
sudo driver/linux/service/install_sudo_hyprlock.sh --uninstall
```

Test hors ligne, sans root ni SEP :

```
dbus-run-session -- python3 driver/linux/service/test/test_shim.py
```
