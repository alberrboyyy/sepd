# Empreinte pour polkit et greetd : plan

Documentaliste, 2026-12-21, sans matériel, rien d'installé. Lecture de toutes les sources web : 2026-12-21.
Suite de `sudo_hyprlock_plan.md` et `sudo_hyprlock_install.md`. Le contrat du socket `/run/sepd/sock` ne change pas.

Marquage : **[public]** source citée ; **[local]** lu sur le PC, x86_64 ; **[testé]** essai sur le PC avec un faux sepd,
§5 ; **[déduit]** notre conclusion. Rien ici n'a été vu sur le Mac.

## 1. Résumé

| | recommandation | quand |
|---|---|---|
| polkit | `pam_exec` + `sepctl` borné par `timeout`, dans un nouveau `/etc/pam.d/polkit-1`. Pas de `pam_fprintd`, pas de drop-in systemd | dès que J42b donne un match |
| greetd | la même ligne dans `/etc/pam.d/greetd` seulement, jamais dans `system-local-login`, `login` ou `system-auth` | en dernier : après l'unité systemd de sepd et quelques jours de polkit sans incident |

La ligne, identique dans les deux fichiers :

```
auth       sufficient   pam_exec.so quiet stdout /usr/bin/timeout -k 1 12 /usr/local/bin/sepctl verify --timeout-ms 8000
```

**Pourquoi `timeout`.** `pam_exec` attend sans limite [public, P1]. `sepctl` se borne seul, mais à `timeout_ms` + 30 s
par ligne de réponse (`CLIENT_MARGIN_MS`, `driver/rust/sepd/src/serve.rs`) : avec un sepd figé, la ligne actuelle de
sudo ferait attendre le mot de passe 40 s. Ici, 12 s au pire, 13 s avec le `-k`. Tuer `sepctl` ferme le socket, ce qui
est l'annulation prévue par le contrat (`sepd_serve.md` §2).

## 2. polkit

### 2.1 Ce qui est établi

- La pile est `/usr/lib/pam.d/polkit-1`, quatre `include system-auth` [local, polkit 128-2]. Un fichier du même nom dans
  `/etc/pam.d/` la remplace [public, `pam.conf(5)`, Linux-PAM 1.7.3]. Aucun fichier de paquet n'est donc modifié.
- ALARM distribue la même version, `polkit-128-2` [public, S1]. Version installée sur le Mac : à lire.
- Depuis polkit 127, l'assistant activé par socket peut tourner sans setuid [public, P2]. Sur Arch, le binaire est en
  0755 : le socket `/run/polkit/agent-helper.socket` est le seul chemin [local].
- L'assistant exige `geteuid() == 0` et appelle PAM avec le service `polkit-1` [public, P3]. L'unité n'a pas de `User=`
  [local] : `sepctl` tourne en root et peut ouvrir le socket root:root 0660 [déduit].

### 2.2 Effet du bac à sable

`polkit-agent-helper@.service`, 128-2 [local] :

| directive | effet sur `pam_exec` + `sepctl` |
|---|---|
| `RestrictAddressFamilies=AF_UNIX`, `PrivateNetwork=yes` | aucun : le socket sepd est un AF_UNIX sur le système de fichiers |
| `ProtectSystem=strict` | aucun : `connect()` marche sur un montage en lecture seule [testé] |
| `NoNewPrivileges`, `SystemCallFilter=@system-service`, `MemoryDenyWriteExecute` | aucun : `pam_exec`, `timeout` et le client passent [testé] |
| `ProtectHome=yes`, `PrivateTmp=yes` | aucun, car `sepctl` est dans `/usr/local/bin` et le socket dans `/run` [déduit] |
| `PrivateDevices=yes`, `DevicePolicy=closed` | bloquerait un accès direct au capteur ou à `/dev/sep_*`. `sepctl` n'en fait pas |

`polkit-agent-helper(8)` prévient que les modules PAM qui touchent un lecteur d'empreintes, `/home` ou un TPM échouent
en silence, et demande un drop-in [local]. Notre architecture évite le cas : seul sepd touche le matériel. **Aucun drop-in.**

### 2.3 Pourquoi pas `pam_fprintd` + notre shim

Le bac à sable le permettrait aussi, le bus D-Bus étant un AF_UNIX. Il est écarté pour d'autres raisons :

- `pam_fprintd.so` vient du paquet `fprintd`, avec lequel `install_sudo_hyprlock.sh` refuse de cohabiter : même nom D-Bus.
- Le shim n'accepte qu'un client à la fois, et sa politique D-Bus laisse tout utilisateur appeler `Claim` : un programme
  quelconque peut occuper le lecteur. `sepctl` parle à un socket réservé à root.
- Le shim émet `VerifyFingerSelected` avant de répondre à `VerifyStart`. `pam_fprintd` 1.94.5 ignore ce signal tant que
  la réponse n'est pas arrivée [public, P4] : l'invite « posez le doigt » ne s'afficherait pas [déduit].
- Une couche de plus pour le même verdict. Son seul avantage réel : il refuse les sessions distantes [public, P4].

### 2.4 Diff

```diff
--- /dev/null
+++ b/etc/pam.d/polkit-1
@@ -0,0 +1,7 @@
+#%PAM-1.0
+
+auth       sufficient   pam_exec.so quiet stdout /usr/bin/timeout -k 1 12 /usr/local/bin/sepctl verify --timeout-ms 8000
+auth       include      system-auth
+account    include      system-auth
+password   include      system-auth
+session    include      system-auth
```

### 2.5 À l'écran, avec hyprpolkitagent 0.2.0

- À « Touch ID : posez le doigt », la fenêtre **cache le champ du mot de passe** ; il revient quand PAM le demande
  [public, P5]. Pour taper son mot de passe, il faut donc attendre jusqu'à 8 s. Échap annule toute la demande.
- Après Échap, l'assistant peut rester en attente du doigt jusqu'à 12 s. Un doigt posé là n'autorise rien : polkit ne
  gagne le droit qu'à la réponse de l'agent, puis oublie le cookie [déduit de P5 et P6].
- **Risque accepté avec sudo, présent ici aussi** : un programme de la session peut provoquer une demande au moment où
  l'on s'attend à poser le doigt. C'est CVE-2024-37408, contesté par l'éditeur [public, P7]. Ici une fenêtre s'affiche,
  sudo n'en a pas. Une option qui exige une confirmation après l'empreinte, `requireConfirmation` dans le code, existe
  dans la branche `main` de hyprpolkitagent mais pas en 0.2.0 [public, P5] : à activer dès qu'elle est distribuée.

### 2.6 Test sur le Mac

Un shell root reste ouvert à côté pendant tout le test (`sudo -i`).

```
pacman -Q polkit ; systemctl is-active polkit-agent-helper.socket ; ls /etc/pam.d/polkit-1   # doit être absent
pgrep -af polkit                                    # quel agent graphique tourne
# créer /etc/pam.d/polkit-1 (§2.4), puis, dans un terminal de la session graphique :
pkexec true ; echo $?                               # 1. bon doigt : 0
pkexec true ; echo $?                               # 2. aucun doigt : mot de passe après 8 s, puis 0
# 3. arrêter sepd proprement : mot de passe immédiat. La session SEP est alors finie jusqu'au reboot : à faire en dernier.
journalctl -b -u 'polkit-agent-helper@*'
```

Le cas « sepd figé » se teste sans toucher au vrai sepd : remplacer dans la ligne `/usr/local/bin/sepctl verify …` par
`/usr/bin/sleep 60`. Le mot de passe doit arriver à 12 s.

### 2.7 Retour arrière

`rm /etc/pam.d/polkit-1` en root. Le fichier du paquet reprend au prochain appel, sans redémarrer de service.
sudo, su, les consoles et la connexion ne lisent pas ce fichier : polkit cassé n'enferme pas dehors.

## 3. greetd

### 3.1 Ce qui est établi

- `/etc/pam.d/greetd` du paquet 0.10.3-2 [public, S2] : `pam_securetty`, `pam_nologin`, puis `include system-local-login`.
- greetd fait PAM en root et transmet les messages à l'écran de connexion [public, P8]. `sepctl` peut donc ouvrir le socket.
- L'écran de connexion lui-même démarre avec le même fichier PAM, sauf si `/etc/pam.d/greetd-greeter` existe, et **sans**
  appeler `pam_authenticate` [public, P8]. Il ne demandera donc pas de doigt pour s'afficher.
- `/etc/pam.d/greetd` n'est lu que par greetd. Les consoles `tty2` et suivantes passent par `login`, SSH par `sshd` [local].

### 3.2 Pourquoi la connexion juste après l'allumage est à part

1. **Règle d'Apple.** Mot de passe exigé après un redémarrage et tant que l'utilisateur n'est pas connecté : R1, R2 et R9
   de `integration_systeme_public.md`, texte exact en B.1. Chez Apple, l'empreinte ne fait que relibérer des clés déjà
   obtenues par mot de passe.
2. **Chez nous, ce rôle est tenu par LUKS.** Albert a tranché le 2026-12-20 (`daemon_plan.md`, « Décisions ») : greetd
   oui, car la phrase LUKS est tapée à chaque boot. Côté SEP, le passcode est relu dans `/etc/sepd/passcode` au
   démarrage (`sepd_serve.md` §10.3) : le SEP est satisfait par un fichier protégé par LUKS, pas par une saisie. Si un
   jour le disque se déverrouille sans phrase, cet argument tombe et la ligne greetd doit partir.
3. **Trousseau.** L'empreinte ne fournit aucun mot de passe à PAM. `pam_gnome_keyring` note « no password is available
   for user » et n'ouvre rien [public, P9]. Avec `sufficient`, les lignes `auth` suivantes ne sont même pas lues. Un
   trousseau gnome-keyring ou KWallet resterait fermé et demanderait son mot de passe plus tard.
4. **sepd peut ne pas être prêt.** Son init a pris 4,45 à 4,76 s (journal 2026-12-20, mk30), et son unité systemd
   est encore un brouillon, `driver/linux/service/sepd.service`, sans lien avec greetd. Tant que le socket n'existe pas, `sepctl` échoue tout de suite et le mot de passe s'affiche. L'unité ne devra
   **jamais** être une condition de greetd : ni `Before=greetd`, ni `RequiredBy=`.

### 3.3 Recommandation

Suivre la décision d'Albert, avec trois conditions : J42b réussi, unité sepd en place, polkit utilisé quelques jours sans
incident. Si un trousseau est ouvert par PAM à la connexion, ne pas mettre la ligne : garder le mot de passe à la
connexion, l'empreinte servant ensuite à hyprlock, sudo et polkit. À vérifier d'abord :
`grep -rE 'keyring|kwallet' /etc/pam.d`.

### 3.4 Diff

Contre le fichier du paquet 0.10.3-2. Comparer d'abord avec celui du Mac.

```diff
--- a/etc/pam.d/greetd
+++ b/etc/pam.d/greetd
@@ -2,6 +2,7 @@
 
 auth       required     pam_securetty.so
 auth       requisite    pam_nologin.so
+auth       sufficient   pam_exec.so quiet stdout /usr/bin/timeout -k 1 12 /usr/local/bin/sepctl verify --timeout-ms 8000
 auth       include      system-local-login
 account    include      system-local-login
 session    include      system-local-login
```

**Piège trouvé pendant l'essai, à ne pas réintroduire.** Limiter la ligne à un utilisateur avec
`auth [success=ignore default=1] pam_succeed_if.so quiet user = albert` empêche l'écran de connexion de démarrer :
`pam_setcred` rend 25, `PAM_IGNORE`, quand `pam_authenticate` n'a pas été appelé [testé], et greetd traite ce code comme
une erreur [public, P8]. Il faudrait `[success=ignore ignore=ignore default=1]` [testé]. Le filtre est laissé de côté :
le seul doigt enrôlé est celui de l'administrateur, qui passe déjà root par sudo.

Conséquence assumée : `sepctl` ne regarde pas `PAM_USER`. Le doigt ouvre aussi une session `root` si on tape ce nom.
À revoir si un deuxième utilisateur ou un deuxième doigt apparaît.

### 3.5 Test sur le Mac

1. `cp -a /etc/pam.d/greetd /root/greetd.pam.avant`.
2. Ouvrir une session **root sur tty2** (Ctrl+Alt+F2, avec Fn selon le réglage du clavier) et la laisser ouverte.
   Vérifier aussi que SSH depuis le PC répond.
3. Mettre d'abord `/usr/bin/false` à la place de `/usr/bin/timeout … 8000`, se déconnecter, se reconnecter au mot de
   passe. Cela valide le fichier et le démarrage de l'écran de connexion sans dépendre de sepd.
4. Mettre la vraie ligne, se déconnecter, se connecter au doigt. Recommencer sans doigt : mot de passe après 8 s.
5. Seulement ensuite, redémarrer : essayer avant que sepd soit prêt, puis après. Contrôler le trousseau s'il y en a un.

### 3.6 Retour arrière depuis une console

Ctrl+Alt+F2, connexion au mot de passe, puis en root :

```
cp -a /root/greetd.pam.avant /etc/pam.d/greetd
systemctl restart greetd        # utile seulement si l'écran de connexion ne s'affiche plus ; ferme la session graphique
```

Sans copie de secours : supprimer la ligne `pam_exec`. Si tty2 ne répond pas : même chose par SSH.

## 4. Le mot de passe marche-t-il toujours ?

| état de sepd | mot de passe demandé après | base |
|---|---|---|
| absent, socket manquant ou orphelin | 0 s | [testé] |
| `locked` | 0 s ; `unavailable` suit le même chemin [déduit] | [testé] |
| `sepctl` absent | 0 s, avec un message d'erreur à l'écran | [testé] |
| doigt refusé | dès le verdict | [testé] |
| aucun doigt | 8 s | [testé] avec 3 s |
| figé, ou occupé par une autre demande | 12 s, 13 s si `sepctl` ignore SIGTERM | [testé] avec 5 s |

La garantie tient à trois choix : `sufficient`, dont l'échec est ignoré ; `timeout`, qui borne l'attente ;
`system-auth` jamais modifié. Elle ne couvre pas une faute de frappe dans le fichier PAM, d'où le shell root ouvert.

## 5. Essai fait sur le PC

Programme C utilisant `pam_start_confdir`, Linux-PAM 1.7.3, dossier de configuration jetable, faux sepd en Python, faux
client à la place de `sepctl`, `system-auth` remplacé par un contrôle de mot de passe factice. Délais raccourcis à 3 s et
5 s. `/etc` et les vrais services n'ont pas été touchés. Pour polkit, la pile a aussi tourné dans une unité
`systemd-run --user` portant les directives de `polkit-agent-helper@.service`, sauf `ProtectHome=yes`, retiré parce que
l'essai vivait dans `/run/user`. Cette unité tournait sous l'utilisateur, pas en root.

## 6. Non confirmé

- **Sur le Mac** : version de polkit installée, agent graphique utilisé, écran de connexion choisi, contenu réel de
  `/etc/pam.d/greetd`, présence d'un trousseau, noms des unités, accès à tty2.
- Le vrai `sepctl` dans la vraie unité root de polkit et sous greetd : jamais lancé.
- Écrans de connexion : ReGreet 0.5.0 et tuigreet 0.9.1 affichent l'invite et continuent seuls [public, P10].
  tuigreet 0.11.2, la version d'ALARM, et agreety n'ont pas été lus.
- polkit antérieur à 127, assistant setuid : l'euid vaut 0, donc le socket devrait s'ouvrir [déduit].
- Le wiki Arch et le GitLab d'Arch ont refusé l'accès (protection anti-robots, non contournée). Le fichier PAM de greetd
  vient donc du paquet lui-même. Ce que le wiki dit de l'empreinte est repris de `integration_systeme_public.md`.

## 7. Sources

- P1 `pam_exec.c`, Linux-PAM v1.7.3 : https://raw.githubusercontent.com/linux-pam/linux-pam/v1.7.3/modules/pam_exec/pam_exec.c
- P2 polkit `NEWS.md`, version 127 du 2025-12-17, « socket-activated polkit-agent-helper can now run without SETUID » :
  https://raw.githubusercontent.com/polkit-org/polkit/main/NEWS.md
- P3 polkit 128 : https://raw.githubusercontent.com/polkit-org/polkit/128/src/polkitagent/polkitagenthelper-pam.c
- P4 fprintd 1.94.5-2, fonctions `verify_finger_selected` et `is_remote`, copie publiée par Debian :
  https://sources.debian.org/data/main/f/fprintd/1.94.5-2/pam/pam_fprintd.c
- P5 hyprpolkitagent v0.2.0, `CDialog::setInfo` et `Config.cpp` :
  https://raw.githubusercontent.com/hyprwm/hyprpolkitagent/v0.2.0/src/ui/Dialog.cpp ; confirmation :
  https://raw.githubusercontent.com/hyprwm/hyprpolkitagent/main/src/core/PolkitListener.cpp
- P6 polkit 128, l.2162-2181 et 3143-3172 :
  https://raw.githubusercontent.com/polkit-org/polkit/128/src/polkitbackend/polkitbackendinteractiveauthority.c
- P7 CVE-2024-37408, marquée « disputed » : https://nvd.nist.gov/vuln/detail/CVE-2024-37408
- P8 greetd 0.10.3 : https://raw.githubusercontent.com/kennylevinsen/greetd/0.10.3/greetd/src/session/worker.rs,
  `context.rs` et `server.rs` dans la même arborescence
- P9 gnome-keyring, `pam_sm_authenticate`, branche master :
  https://raw.githubusercontent.com/GNOME/gnome-keyring/master/pam/gkr-pam-module.c
- P10 https://raw.githubusercontent.com/rharish101/ReGreet/0.5.0/src/gui/model.rs ;
  https://raw.githubusercontent.com/apognu/tuigreet/0.9.1/src/ipc.rs
- S1 base `extra` d'ALARM : http://mirror.archlinuxarm.org/aarch64/extra/extra.db
- S2 paquet Arch `greetd-0.10.3-2-x86_64.pkg.tar.zst`, sha256 `f057e273…fcd25`, miroir theswissbay.ch

## Relevé sur ALARM (2026-12-21 22:32, agent du Mac, lecture seule)

- polkit 128-2, greetd 0.10.3-2, greetd-tuigreet 0.11.2-1 ; `greetd.service` activé. `hyprpolkitagent` non installé : l'agent
  graphique utilisé reste à identifier.
- `/etc/pam.d/greetd` : `auth required pam_securetty`, `auth requisite pam_nologin`, puis `auth`, `account` et `session` en
  `include system-local-login`. `/etc/pam.d/polkit-1` absent, celui du paquet inclut `system-auth`.
- Aucun `keyring` ni `kwallet` dans `/etc/pam.d` : l'exception du trousseau ne s'applique pas à PAM aujourd'hui.
- `sep-touchid.service` est encore activé, retenu seulement par `/etc/sep-touchid/disabled`. À désactiver par Albert avant
  d'activer `sepd.service`, dont l'installateur refuse ce cas.
- Restent ouverts : tty2, SSH, et le vrai `sepctl` sous polkit et greetd.
