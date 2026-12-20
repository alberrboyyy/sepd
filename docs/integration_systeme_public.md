# Intégration système et règles Apple : ce que disent les sources publiques

Agent : documentaliste. Date de lecture de toutes les sources : **2026-12-20**.
Marquage : **[public]** = écrit dans la source citée ; **[déduit]** = conclusion tirée par nous ; **[local]** = lu sur
la machine ALARM (fichiers `/etc/pam.d`, `pacman`) ; **[trace]** = vient de nos docs, pas d'une source publique.
Sources utilisées : pages publiques uniquement (Apple Platform Security, assistance Apple, man pages Linux-PAM,
doc fprint.freedesktop.org, wiki Arch, source publique de hyprlock). Rien d'interne à Apple.

Limite de cette recherche : le dépôt GitLab de libfprint/fprintd (`gitlab.freedesktop.org`) est derrière une
protection anti-robots (Anubis). Je ne l'ai pas contournée. Le code source de libfprint et de fprintd n'a donc **pas
été lu** ; tout ce qui suit sur eux vient de la doc générée (`fprint.freedesktop.org`) et du wiki Arch.

---

## Résumé (à lire d'abord)

**Voie recommandée pour le prototype : `pam_exec.so` dans `/etc/pam.d/sudo` seulement.**
- Une ligne à ajouter, une ligne à retirer pour revenir en arrière ; aucun paquet à installer.
- `sufficient` : si la commande échoue ou expire, on retombe sur le mot de passe (`pam_unix`), rien n'est bloqué.
- `sudo` n'est ni l'écran de connexion (greetd) ni le verrou d'écran (hyprlock) : une erreur ne peut pas enfermer dehors.
- Elle ne demande ni enrôlement ni liste de doigts, ce que nous n'avons pas côté Linux.
- Étape suivante, quand le démon est stable : un petit service D-Bus qui imite `net.reactivated.Fprint`. hyprlock
  (installé ici) et `pam_fprintd` parlent cette interface ; le wiki Arch cite un précédent (`synaspi`).
- Un vrai pilote libfprint est la voie la plus lourde : libfprint ne découvre que des appareils USB, spidev/hidraw ou
  virtuels ; notre « appareil » (SEP derrière un module noyau) n'entre dans aucune case sans modifier libfprint.

**Règles Apple que le démon doit s'attendre à rencontrer** (texte exact en partie B) :

| # | Règle | Vaut pour le Mac ? | Source |
|---|---|---|---|
| R1 | Mot de passe exigé après allumage ou redémarrage | oui | APS « Optic ID, Face ID, Touch ID, passcodes, and passwords » ; HT 105095 |
| R2 | Mot de passe exigé si l'utilisateur est déconnecté ou pas encore connecté | **Mac uniquement** | idem |
| R3 | Mot de passe exigé après plus de 48 h sans déverrouillage | oui | idem ; aide macOS « Use Touch ID on Mac » |
| R4 | Mot de passe non saisi depuis 156 h (6,5 jours) ET pas de déverrouillage biométrique depuis 4 h | liste commune, sans exclusion du Mac | APS (même page) |
| R5 | 5 tentatives biométriques échouées | oui | APS ; HT 105095 ; aide macOS |
| R6 | Verrouillage à distance reçu | liste commune | APS |
| R7 | Sortie de l'écran extinction/SOS (boutons volume + veille) | iPhone/iPad dans les faits (boutons absents du Mac) [déduit] | APS |
| R8 | À chaque mise en veille, l'appareil se verrouille (portable Mac avec Touch ID cité) | oui | APS |
| R9 | Au redémarrage, les clés qui permettent le déverrouillage biométrique sont perdues ; le Secure Enclave les jette dès qu'une condition « mot de passe exigé » est remplie | oui | APS « Uses for Optic ID, Face ID, and Touch ID » |
| R10 | Ajouter/supprimer un doigt, changer le mot de passe : mot de passe exigé ; ce sont des frontières anti-rejeu du SEP | oui | HT 105095 ; APS « The Secure Enclave » |

Point à transmettre au sceptique : R1 et R9 disent qu'après un redémarrage le SEP n'accepte pas l'empreinte sans mot
de passe. Nos runs obtiennent un verdict après reboot en rejouant une chaîne keybag capturée, sans preuve de mot de
passe [trace, `docs/ETAT.md`]. Ce n'est pas forcément une contradiction (R1 décrit le comportement de macOS, pas le
protocole), mais c'est l'écart le plus net entre doc publique et traces. Voir § C.

---

## A. Brancher un lecteur d'empreintes sur Linux

### A.0 État de la machine [local]

- Pas de KDE ni de GNOME : `greetd` 0.10.3 (connexion), `hyprlock` 0.9.7 et `swaylock` 1.8.6 (verrou d'écran).
  `sddm`, `gdm`, `kscreenlocker` : non installés.
- `fprintd` et `libfprint` : non installés. Disponibles dans `extra` pour aarch64 : `fprintd 1.94.5-2`,
  `libfprint 1.94.100-2` (`pacman -Si`).
- `/etc/pam.d/sudo` : `auth include system-auth` puis `account`, `session`.
- `/etc/pam.d/system-auth` (paquet `pambase 20260616-1`), partie `auth` :
  `pam_faillock preauth` (required) → `pam_systemd_home` (`[success=2 default=ignore]`) → `pam_unix`
  (`[success=1 default=bad]`) → `pam_faillock authfail` (`[default=die]`) → `pam_permit` → `pam_env` →
  `pam_faillock authsucc`.
- `/etc/pam.d/greetd` inclut `system-local-login` ; `hyprlock` et `swaylock` incluent `login`.

### A.1 PAM

**Les mots de contrôle** — source : `pam.conf(5)`, https://man.archlinux.org/man/pam.conf.5.en
- [public] `sufficient` = `[success=done new_authtok_reqd=done default=ignore]` : « if such a module succeeds and no
  prior required module has failed » la pile s'arrête avec succès ; « A failure of a sufficient module is ignored ».
- [public] `required` = `[success=ok new_authtok_reqd=ok ignore=ignore default=bad]` ;
  `requisite` = pareil avec `default=die` ; `optional` = `[success=ok new_authtok_reqd=ok default=ignore]`.
- [déduit] Un module d'empreinte placé en `sufficient` **avant** `auth include system-auth` donne : succès → fin ;
  échec → mot de passe comme avant.

**Ce qu'un module PAM doit faire au minimum** — source : `pam_sm_authenticate(3)`,
https://man.archlinux.org/man/pam_sm_authenticate.3.en
- [public] Signature : `int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv);`
  « This function performs the task of authenticating the user. »
- [public] Valeurs de retour documentées : `PAM_SUCCESS`, `PAM_AUTH_ERR` (« Authentication failure »),
  `PAM_AUTHINFO_UNAVAIL` (« The modules were not able to access the authentication information. This might be due to
  a network or hardware failure etc. »), `PAM_CRED_INSUFFICIENT`, `PAM_USER_UNKNOWN`, `PAM_MAXTRIES`.
- [déduit] Pour nous : `PAM_SUCCESS` si le SEP rend l'uid attendu, `PAM_AUTH_ERR` si « pas reconnu »,
  `PAM_AUTHINFO_UNAVAIL` si le démon ou le SEP ne répond pas. Un module d'authentification doit aussi fournir
  `pam_sm_setcred` (non relu ici dans une man page : à vérifier avant d'écrire un module C).

**`pam_fprintd`** — source : `pam_fprintd(8)` (daté 2026-03-27), https://man.archlinux.org/man/pam_fprintd.8.en
- [public] Options : `max-tries=MAX_TRIES` (« The minimum number of tries is 1 while the default is 3 ») ;
  `timeout=TIMEOUT` (« The default timeout is 30 seconds, with 1 second being the minimum ») ; `debug`.
- [public] Limite : « The PAM stack is by design a serialised authentication, so it is not possible for pam_fprintd
  to allow authentication through passwords and fingerprints at the same time. » C'est à l'application de lancer
  deux piles PAM en parallèle (exemple cité : gdm).

**Où on le met sur Arch** — source : wiki Arch « fprint », https://wiki.archlinux.org/title/Fprint
- [public] Connexion : `auth sufficient pam_fprintd.so` en tête de la section auth de
  `/etc/pam.d/system-local-login`, avant `auth include system-login`. « This tries to use fingerprint login first,
  and if it fails or if it finds no fingerprint signatures […] it proceeds to password login. »
- [public] sudo : `auth sufficient pam_fprintd.so max-tries=1 timeout=10` en première ligne de `/etc/pam.d/sudo`.
- [public] Variante `system-auth` (donnée pour KDE Plasma) :
  `-auth [success=3 default=ignore] pam_systemd_home.so` / `auth [success=2 default=ignore] pam_fprintd.so` /
  `auth [success=1 default=bad] pam_unix.so try_first_pass nullok`.
- [public] Mot de passe OU empreinte dans une interface graphique : `auth sufficient pam_unix.so try_first_pass
  likeauth nullok` puis `auth sufficient pam_fprintd.so` ; Entrée sur un champ vide passe à l'empreinte.
- [public] Avertissement du wiki : l'empreinte seule pour su, polkit ou sudo « is a security breach […] as it allows
  background processes to obtain permissions without prompting the user » (CVE-2024-37408).
- [public] Piège : `pam_fprintd.so` en `sufficient` dans un fichier, avec une empreinte présente, ne propose que
  l'empreinte ; « This prevents the use of a password if you cannot Ctrl+c fingerprint authentication ».
- SDDM/KDE (non installés ici, pour mémoire) — source : wiki Arch « SDDM », § « Using a fingerprint reader »,
  https://wiki.archlinux.org/title/SDDM : [public] `auth sufficient pam_fprintd.so` en tête de `/etc/pam.d/sddm` ;
  le verrou d'écran de Plasma 6 a déjà `/etc/pam.d/kde-fingerprint` ; KWallet ne se déverrouille pas à l'empreinte.
- GDM : [public] (wiki fprint) l'empreinte est déjà proposée pour le déverrouillage, pas pour la première connexion.

**`pam_exec.so`** — source : `pam_exec(8)`, https://man.archlinux.org/man/pam_exec.8.en
- [public] « pam_exec is a PAM module that can be used to run an external command. »
- [public] Retours : `PAM_SUCCESS` = « The external command was run successfully. » ; `PAM_SYSTEM_ERR` = « A system
  error occurred or the command to execute failed. » ; `PAM_IGNORE` si `pam_setcred` est appelé ou si `type=` ne
  correspond pas.
- [public] Variables exportées : `PAM_RHOST`, `PAM_RUSER`, `PAM_SERVICE`, `PAM_TTY`, `PAM_USER`, `PAM_TYPE`.
- [public] « Commands called by pam_exec need to be aware of that the user can have control over the environment. »
- [public] Par défaut la commande tourne « with the real user ID of the calling process » ; `seteuid` la fait
  tourner avec l'uid effectif. Autres options : `quiet`, `quiet_log`, `stdout`, `log=file`, `type=`, `expose_authtok`.
- [public] **Aucun délai d'attente** n'est documenté dans la man page.

Limites et précautions pour le prototype [déduit, sauf mention] :
1. **Délai** : puisque `pam_exec` n'en a pas, la commande doit s'arrêter seule (`timeout(1)` de coreutils, ou délai
   dans le client). Sans cela, un démon muet fige `sudo`.
2. **Repli** : `sufficient`, jamais `required`. Un code de sortie non nul donne `PAM_SYSTEM_ERR`, ignoré par
   `sufficient` ; on arrive ensuite à `pam_unix`.
3. **Une seule tentative par appel.** Chaque refus compte dans les 5 échecs du SEP (R5) [trace : `0x45` au 5e refus,
   `docs/messages.md` l.645]. `pam_fprintd` fait 3 essais par défaut ; le wiki met `max-tries=1` pour sudo.
4. **Quel utilisateur** : la commande reçoit `PAM_USER`. Le SEP rend un uid macOS (0x1f5 = 501) [trace]. Le démon
   doit tenir la correspondance utilisateur Linux ↔ uid attendu, et refuser tout autre `PAM_USER`.
5. **Droits** : sous `sudo`, l'uid réel est celui de l'utilisateur. La commande doit donc être un petit client qui
   interroge le démon (socket), pas un programme qui touche au SEP. Ne pas se fier à l'environnement (cité plus haut).
6. **Rejeu / processus en arrière-plan** : c'est l'avertissement CVE-2024-37408 du wiki. Un programme de
   l'utilisateur peut lancer `sudo` au moment où le doigt est posé. À garder en tête ; le prototype ne le règle pas.
7. **Ne pas s'enfermer dehors** : wiki Arch « PAM », https://wiki.archlinux.org/title/PAM — [public] « Erroneous
   changes can result in that no user can log in, or all users being able to log in. » et « Changes are not
   effective for already authenticated users; a way to work with PAM is to login […] keeping the session constantly
   running, while checking the results from another user on another console. » Donc : garder un shell root ouvert
   (`sudo -i` dans un autre terminal ou une console) pendant tout l'essai. Outil de test cité : `pamtester` (AUR).
8. **Ne toucher que `/etc/pam.d/sudo`** au début. `system-auth` et `system-local-login` servent aussi à greetd,
   hyprlock, swaylock, su, sshd.
9. **Verrou d'écran** : hyprlock et swaylock passent par `login`. Tant qu'on n'y touche pas, ils restent au mot
   de passe.
10. **Connexion (greetd)** : à laisser au mot de passe. C'est d'ailleurs la règle Apple R1/R2.

Ligne type (à adapter, non testée) :
`auth  sufficient  pam_exec.so quiet /usr/local/bin/sep-touchid-verify` en première ligne de `/etc/pam.d/sudo`.

### A.2 fprintd et libfprint

**Interface D-Bus de fprintd** — source : https://fprint.freedesktop.org/fprintd-dev/Device.html et `Manager.html`
- [public] Service `net.reactivated.Fprint`, interfaces `net.reactivated.Fprint.Manager` et `.Device`.
- [public] Méthodes de `Device` : `Claim(s username)`, `Release()`, `VerifyStart(s finger_name)`, `VerifyStop()`,
  `EnrollStart(s finger_name)`, `EnrollStop()`, `ListEnrolledFingers(s username) → as`,
  `DeleteEnrolledFingers(s)`, `DeleteEnrolledFingers2()`, `DeleteEnrolledFinger(s)`.
- [public] Signaux : `VerifyStatus(s result, b done)`, `VerifyFingerSelected(s)`, `EnrollStatus(s result, b done)`.
- [public] Propriétés : `name`, `num-enroll-stages`, `scan-type` (`press` ou `swipe`), `finger-present`,
  `finger-needed`.
- [public] Résultats de vérification : `verify-match`, `verify-no-match`, `verify-retry-scan`,
  `verify-swipe-too-short`, `verify-finger-not-centered`, `verify-remove-and-retry`, `verify-disconnected`,
  `verify-unknown-error`.
- [public] `VerifyStart` accepte le nom `any` (« Any finger. This is only used for Device.VerifyStart ») et rend
  `net.reactivated.Fprint.Error.NoEnrolledPrints` « if there are no enrolled prints for the chosen user ».
- [public] Droits polkit : `net.reactivated.fprint.device.verify`, `.enroll`, `.setusername`.
- [public] (wiki Arch) l'enrôlement `fprintd-enroll` crée la signature dans `/var/lib/fprint/`.
- [déduit] fprintd attend donc au moins un doigt enrôlé **chez lui** pour l'utilisateur avant d'accepter une
  vérification. Notre enrôlement se fait sous macOS : il faudrait un enrôlement factice côté fprintd.

**Ce que libfprint attend d'un pilote** — source : https://fprint.freedesktop.org/libfprint-dev/ (pages
`libfprint-2-Internal-FpDevice.html`, `FpDevice.html`, `FpPrint.html`, `libfprint-2-Internal-FpPrint.html`)
- [public] Un pilote remplit `FpDeviceClass` : `id`, `full_name`, `type`, `id_table`, `features`,
  `nr_enroll_stages`, `scan_type`, et les fonctions `probe`, `open`, `close`, `enroll`, `verify`, `identify`,
  `capture`, `list`, `delete`, `clear_storage`, `cancel`, `suspend`, `resume`.
- [public] « If your driver is image based, then you should subclass FpImageDevice instead. » Il existe donc deux
  modèles : le pilote « image » (libfprint compare lui-même) et le pilote `FpDevice` direct.
- [public] « This API is solely intended for drivers. It is purely internal and neither API nor ABI stable. »
- [public] Types d'appareil : `FP_DEVICE_TYPE_USB`, `FP_DEVICE_TYPE_UDEV` (sous-types `SPIDEV`, `HIDRAW`),
  `FP_DEVICE_TYPE_VIRTUAL` (créé par une variable d'environnement).

**Y a-t-il un modèle « match on chip » ? Oui.**
- [public] Drapeaux `FpDeviceFeature` : `FP_DEVICE_FEATURE_STORAGE` (« Device has a persistent storage »),
  `STORAGE_LIST`, `STORAGE_DELETE`, `STORAGE_CLEAR`, `IDENTIFY`, `VERIFY`, `DUPLICATES_CHECK`, `UPDATE_PRINT`
  (« Supports updating an existing print record using new scans »), `ALWAYS_ON`, `CAPTURE`.
- [public] `FpPrint` a la propriété `device-stored` : « Whether the print is a handle for data that is stored on the
  device. » ; côté pilote, `fpi_print_set_device_stored()`.
- [public] `fpi_device_get_identify_data()` sert au pilote « to report the scanned print matching the one in its
  internal storage, if any ».
- [public] La liste des appareils pris en charge contient des « Elan MOC Sensors »
  (https://fprint.freedesktop.org/supported-devices.html). [déduit] MOC = match-on-chip ; c'est le modèle le plus
  proche du nôtre : le verdict vient de la puce, libfprint ne garde qu'une poignée (`FpPrint` `device-stored`).
- Non trouvé (source non lue, cf. limite en tête) : comment fprintd range ses fichiers pour un appareil
  `device-stored`, et s'il accepte une vérification sans fichier local.

**Est-ce réaliste chez nous ?** [déduit]
- Possible sur le papier : `verify`/`identify` demanderaient le verdict au démon ; `list` rendrait le doigt connu ;
  `enroll` rendrait une erreur ou ferait un enrôlement factice (poignée sans données).
- Obstacles : (1) la découverte — notre appareil n'est ni USB, ni spidev/hidraw, donc il faut modifier libfprint ou
  détourner le type virtuel ; (2) l'API pilote n'est pas stable, donc un libfprint patché à reconstruire à chaque
  mise à jour (le wiki Arch liste plusieurs forks AUR dans ce cas) ; (3) `enroll`, `delete`, `clear_storage` sont
  attendus par les interfaces graphiques alors que l'enrôlement reste sous macOS.

**Troisième possibilité : un service qui imite fprintd.**
- [public] Le wiki Arch décrit `synaspi` : « provides a D-Bus service that is compatible with fprintd. pam_fprintd,
  the fprintd-* tools and the desktop settings work unchanged » ; on masque `fprintd.service` et on active le
  service de remplacement.
- [public] hyprlock parle directement à cette interface : son source appelle `GetDefaultDevice`, `Claim`,
  `VerifyStart`, `VerifyStop`, `Release` et écoute `VerifyStatus` sur `net.reactivated.Fprint`
  (https://github.com/hyprwm/hyprlock, `src/auth/Fingerprint.cpp` l.13-15, 137, 150, 240, 264, 287, 300) ; option
  `auth:fingerprint:enabled`, 0 par défaut (`src/config/ConfigManager.cpp` l.255).
- [déduit] Notre démon pourrait exposer lui-même `net.reactivated.Fprint` : pas de libfprint, pas de fork, et
  hyprlock + `pam_fprintd` fonctionnent tels quels. `EnrollStart` répondrait par une erreur ; `ListEnrolledFingers`
  rendrait une liste fixe. C'est la suite logique après le prototype `pam_exec`.

### A.3 Comparaison pour un premier prototype sur Arch

| | `pam_exec` | fprintd + pilote libfprint | service D-Bus compatible fprintd |
|---|---|---|---|
| Paquets | aucun (`pam` 1.7.3 déjà là) | `fprintd`, `libfprint` **patché** (hors dépôt) | `fprintd` seulement pour `pam_fprintd.so` et les outils ; son service masqué |
| Fichiers modifiés | 1 ligne dans `/etc/pam.d/sudo` ; 1 script client | pilote C dans libfprint, paquet à reconstruire, fichiers PAM, enrôlement factice | fichier de service D-Bus + politique, fichiers PAM, `hyprlock.conf` |
| Enrôlement / liste des doigts | non demandés | demandés | demandés par l'interface, réponse fixe possible |
| Marche avec | ce qu'on branche à la main (sudo d'abord) | tout ce qui parle fprintd | pareil (hyprlock, `pam_fprintd`, outils `fprintd-*`) |
| Retour arrière | retirer la ligne | `pacman -Rns fprintd`, remettre le `libfprint` du dépôt, retirer les lignes PAM | arrêter le service, démasquer ou désinstaller fprintd, retirer les lignes |
| Risque de blocage | faible si `sufficient` + délai | moyen (pile plus longue, GUI) | moyen |
| Effort | une soirée | le plus élevé | moyen |

Avant toute modification : copie du fichier (`cp -a /etc/pam.d/sudo /etc/pam.d/sudo.avant`) et shell root ouvert.

---

## B. Règles publiques d'Apple sur Touch ID

Sources :
- **APS-1** : Apple Platform Security, « Optic ID, Face ID, Touch ID, passcodes, and passwords », publié le
  19 décembre 2024 — https://support.apple.com/guide/security/sec9479035f1/web
- **APS-2** : « Biometric security », 19 décembre 2024 — https://support.apple.com/guide/security/sec067eb0c9e/web
- **APS-3** : « Uses for Optic ID, Face ID, and Touch ID », 19 décembre 2024 —
  https://support.apple.com/guide/security/secc5227ff3c/web
- **APS-4** : « The Secure Enclave », 19 décembre 2024 — https://support.apple.com/guide/security/sec59b0b31ff/web
- **APS-5** : « Data Protection classes », 19 décembre 2024 — https://support.apple.com/guide/security/secb010e978a/web
- **APS-6** : « Keybags for Data Protection », 19 décembre 2024 — https://support.apple.com/guide/security/sec6483d5760/web
- **APS-7** : « Passcodes and passwords », 19 décembre 2024 — https://support.apple.com/guide/security/sec20230a10d/web
- **APS-8** : « Keychain data protection », 19 décembre 2024 — https://support.apple.com/guide/security/secb0694df1a/web
- **HT-105095** : « About Touch ID advanced security technology », 15 novembre 2023 — https://support.apple.com/105095
- **MH** : aide macOS, « Use Touch ID on Mac » — https://support.apple.com/guide/mac-help/mchl16fbf90a/mac

### B.1 Quand le mot de passe est exigé à la place de l'empreinte

[public] APS-1, § « When a device passcode or password is required », texte exact :

> A passcode or password is also required if the device is in any of the following states:
> - The device has just been turned on or restarted (doesn't apply to Apple Vision Pro if the "Nearby iPhone Enables Optic ID" feature is turned on).
> - The user has logged out of their Mac account (or hasn't yet logged in).
> - The user hasn't unlocked their device for more than 48 hours.
> - The user hasn't used their passcode or password to unlock their device for 156 hours (six and a half days), and the user hasn't used biometric authentication to unlock their device in four hours.
> - The device has received a remote lock command.
> - The user exited power off/Emergency SOS by pressing and holding either volume button and the Sleep/Wake button simultaneously for two seconds and then pressing Cancel.
> - There were five unsuccessful biometric authentication match attempts (though for usability, the device might offer entering a passcode or password instead of using biometrics after a smaller number of failures).

[public] APS-1, opérations qui demandent **toujours** le mot de passe : « Updating the software », « Erasing the
device », « Viewing or changing passcode settings », « Installing configuration profiles », et sur Mac :
« Unlocking the Privacy & Security pane in System Settings (macOS 13 or later) on Mac », « Unlocking the Users &
Groups pane […] on Mac (if FileVault is turned on) ».

[public] APS-1 : « When Optic ID, Face ID, or Touch ID is enabled on an iPad, iPhone, Mac laptop with Touch ID, or
Apple Vision Pro, the device immediately locks: When the Sleep/Wake button is pressed (if applicable). Every time it
goes to sleep. »

[public] APS-1 : « For additional protection, Optic ID, Face ID, and Touch ID allow only five unsuccessful match
attempts before a passcode or password is required to obtain access to the user's device or account. »

[public] HT-105095 (iPhone, iPad et Mac), texte exact : « You must enter your passcode or password for additional
security validation: after you restart your iPhone, iPad, or Mac; when more than 48 hours have passed from the last
time you unlocked your device; to add or delete a fingerprint to use with Touch ID; to change the iPhone or iPad
passcode or Mac system password, and for other security settings like FileVault on your Mac; when there have been
more than five unrecognized Touch ID authorization attempts in a row; and after you log out of your Mac. »

[public] MH (Mac seulement) : « To use Touch ID for these tasks, you must have logged in to your Mac already by
entering your password. » ; « For security, you need to enter your password when you start your Mac. […] users must
re-enter their password every 48 hours and after five incorrect fingerprint attempts. » ; pour changer
d'utilisateur, « the user you switch to must have logged in to the Mac already by entering a password ».

[public] HT-105095 et MH : sur Mac, trois empreintes par compte au plus, cinq sur la machine.

Mac ou iPhone ?
- Cités pour le Mac en toutes lettres : redémarrage, déconnexion/pas encore connecté, 48 h, 5 échecs, veille.
- La règle 156 h + 4 h et le verrouillage à distance sont dans la liste commune d'APS-1, qui n'exclut pas le Mac.
  Les pages propres au Mac (HT-105095, MH) ne les citent pas. [déduit] Applicables au Mac selon APS-1, mais sans
  confirmation dans une page Mac.
- La règle extinction/SOS décrit des boutons de volume : [déduit] sans objet sur un MacBook.
- Écart de formulation : APS-1 dit « five unsuccessful […] attempts », HT-105095 dit « more than five […] in a
  row ». [trace] Chez nous le signal de verrouillage arrive pendant le 5e refus consécutif (`docs/messages.md` l.645).
- [public] APS-1 : l'appareil « might offer entering a passcode or password […] after a smaller number of failures »
  (choix d'interface, pas une limite du SEP [déduit]).

### B.2 Rôle du Secure Enclave, mise à jour et stockage des gabarits

**Qui compare.** [public] APS-2 : « During matching, the Secure Enclave compares incoming data from the biometric
sensor against the stored templates to determine whether to unlock the device or respond that a match is valid ».

**Qui applique les conditions.** [public] APS-3, § « Unlocking a device or user account » :
> With Optic ID, Face ID, or Touch ID turned on, the keys aren't discarded when the device or account locks; instead, they're wrapped with a key that's given to the Optic ID, Face ID, or Touch ID subsystem inside the Secure Enclave. When a user attempts to unlock the device or account, if the device detects a successful match, it provides the key for unwrapping the Data Protection keys, and the device or account is unlocked.

> When the device restarts, the keys required for Optic ID, Face ID, or Touch ID to unlock the device or account are lost; they're discarded by the Secure Enclave after any condition is met that requires passcode or password entry.

- [déduit] C'est la phrase publique la plus précise : c'est le Secure Enclave qui jette les clés quand une condition
  de B.1 est remplie. Donc redémarrage, 48 h, 156 h + 4 h et 5 échecs sont à attendre **du SEP**, pas de macOS.
- Non trouvé : une phrase disant explicitement que le compteur des 5 échecs ou les minuteries 48 h / 156 h / 4 h
  sont tenus dans le Secure Enclave, ni avec quelle horloge, ni ce qu'ils deviennent quand l'OS n'est pas macOS.
- [public] Pour les **mots de passe** en revanche c'est explicite, APS-7 : « The delays are enforced by the Secure
  Enclave. If the device is restarted during a timed delay, the delay is still enforced, with the timer starting
  over for the current period. » Sur Mac : « when a Mac starts up, no more than 10 password attempts are allowed at
  the Login Window » ; ces limites « aren't enforced after the user has successfully logged in to the Mac, but they
  are reimposed after a restart ». Après épuisement de toutes les tentatives (10 + 10 en recoveryOS + 10 par
  mécanisme de récupération), « the Secure Enclave no longer processes any requests to decrypt the volume or verify
  the password, and the data on the drive becomes unrecoverable ». **À garder en tête si le démon envoie un jour des
  preuves de mot de passe au SEP.**

**Mise à jour des gabarits après un match.**
- [public] HT-105095 : « Touch ID will incrementally update the mathematical representation of enrolled
  fingerprints over time to improve matching accuracy. »
- [public] APS-2 ne dit « after each successful authentication » que pour Optic ID.
- Non trouvé pour Touch ID : à quel moment la mise à jour a lieu (après chaque match réussi ou non), qui l'écrit et
  où. [trace] La taille de notre catacombe change d'une époque à l'autre (`docs/messages.md` l.368) : compatible,
  rien de plus.

**Stockage des gabarits.**
- [public] APS-2 : « During enrollment, the resulting map of nodes is stored in an encrypted format that can be read
  only by the Secure Enclave as a template to compare against for future matches, but without any identity
  information. This data never leaves the device. It's not sent to Apple, nor is it included in device backups. »
- [public] APS-2 : l'image brute « is temporarily stored in encrypted memory within the Secure Enclave and then it's
  discarded » ; l'analyse est « a lossy process ».
- [public] HT-105095 : « Your fingerprint data is encrypted, stored on disk, and protected with a key available only
  to the Secure Enclave. […] It can't be accessed by the OS on your device or by any applications running on it. »
- [public] APS-4 : « sepOS uses the UID to protect device-specific secrets. […] Other protected device-specific
  secrets include Optic ID, Face ID, or Touch ID data. »
- [public] APS-4, services anti-rejeu : ils servent à révoquer des données lors d'événements dont « Passcode
  change », « Turning on, off, or resetting Optic ID, Face ID, or Touch ID », « Adding or removing an eye, face, or
  fingerprint ».
- [déduit] Le gabarit est un fichier chiffré sur le disque, que l'OS transporte sans pouvoir le lire, et lié à
  l'état anti-rejeu du SEP. Cela recoupe ce que nous voyons (catacombe sur disque, cohérence avec l'époque xART).

**Lien capteur ↔ SEP.** [public] APS-2 : « Communication between the Secure Enclave and the built-in Touch ID
sensor takes place over a serial peripheral interface bus. The processor forwards the data to the Secure Enclave but
can't read it. It's encrypted and authenticated with a session key that's negotiated using a shared key provisioned
for each Touch ID sensor and its corresponding Secure Enclave at the factory. […] The session key exchange uses AES
key wrapping […] (using AES-CCM). »

**Ce que l'OS apprend.** [public] APS-3 : avec les API système, « the app is notified only as to whether the
authentication was successful ».

### B.3 Premier déverrouillage après démarrage et classes de protection

[public] APS-2 : « Touch ID doesn't replace the need for a device passcode or user password, which is still
required after device startup, restart, or logout (on a Mac). »

[public] APS-3 : sans biométrie, au verrouillage « the keys for the highest class of Data Protection—which are held
in the Secure Enclave—are discarded ». Avec biométrie, elles sont enveloppées par une clé confiée au sous-système
biométrique du SEP (citation en B.2), et cette clé est perdue au redémarrage.

[public] APS-5, les classes :
- **Classe A, Complete Protection** : « The class key is protected with a key derived from the user passcode or
  password and the device UID. Shortly after the user locks a device (10 seconds, if the Require Password setting is
  Immediately), the decrypted class key is discarded ». Sur macOS : « shortly after the last user is logged out,
  the decrypted class key is discarded, rendering all data in this class inaccessible until a user enters the
  passcode again or logs into the device using Touch ID. »
- **Classe B, Protected Unless Open** : sur macOS, la partie privée « is accessible as long as any users on the
  system are logged in or are authenticated ».
- **Classe C, Protected Until First User Authentication** : « behaves in the same way as Complete Protection, except
  that the decrypted class key isn't removed from memory when the device is locked or the user logged out. […]
  protects data from attacks that involve a reboot. » Note macOS : « macOS uses a volume key to recreate FileVault
  protection characteristics. »
- **Classe D, No Protection** : « This isn't supported in macOS. »

[public] APS-6 : « For devices with the Secure Enclave, it manages the user keybag and can be queried regarding a
device's lock state. » Le keybag utilisateur contient les clés de classe enveloppées ; « when a passcode is entered,
NSFileProtectionComplete is loaded from the user keybag and unwrapped ».

[public] APS-8 : classes du trousseau `kSecAttrAccessibleWhenUnlocked` et `kSecAttrAccessibleAfterFirstUnlock`
(mêmes deux états : « déverrouillé » et « déverrouillé une fois depuis le démarrage »).

[déduit] Pourquoi le SEP veut un état « déverrouillé depuis le boot » : les clés de classe dérivent du mot de passe
et de l'UID. Après un démarrage, rien n'est déballé. L'empreinte ne remplace pas le mot de passe : elle libère une
clé qui ne fait que redéballer des clés **déjà obtenues une fois** par mot de passe. Tant que ce premier
déverrouillage n'a pas eu lieu, il n'y a rien à libérer, donc pas de match utile.
[trace] Cela recoupe notre « code 1 » = uid non déverrouillé depuis le boot (bit lockState 0x0200, `docs/ETAT.md`).

---

## C. Écarts entre doc publique et nos traces (pour le sceptique)

1. **Redémarrage.** Public (R1, R9) : après redémarrage, mot de passe obligatoire ; les clés du déverrouillage
   biométrique sont perdues. Traces : verdict `0x09` obtenu après reboot en rejouant la chaîne keybag capturée, sans
   saisie de mot de passe (`docs/ETAT.md`, runs du 2026-12-20). À trancher : la chaîne rejouée contient-elle la
   preuve de mot de passe d'origine (alors la règle est respectée, par rejeu) ou non ? Et un verdict de match est-il
   la même chose que la libération de la clé de déverrouillage dont parle APS-3 ? La doc publique ne le dit pas.
2. **Minuteries 48 h et 156 h + 4 h.** Aucune de nos expériences ne les a atteintes. Si le SEP les tient, un store
   Linux resté plus de 48 h sans « déverrouillage » pourrait cesser de donner un verdict. Horloge utilisée et effet
   d'un reboot : non trouvés dans les sources publiques. Expérience possible : un run à plus de 48 h du précédent.
3. **5 échecs.** Concordant : public = 5, trace = `0x45` au 5e refus consécutif. Non documenté publiquement : ce
   qui remet le compteur à zéro (un match réussi ? seulement le mot de passe ?). [trace] 1 refus à 01:54 puis un
   match à 02:03 ; remise à zéro non vérifiable (`docs/ETAT.md`).
4. **Mise à jour des gabarits.** Public : « incrementally update […] over time », sans plus. Si le SEP renvoie une
   catacombe modifiée après un match, le démon devra la réécrire sur disque ; rien de public ne le décrit.
