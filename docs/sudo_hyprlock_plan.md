# Plan : sudo + hyprlock sur empreinte (objectif du 2026-12-20 au soir)

Point de départ : mk29 (`pending/mk29_reduced_go.sh`, .ko 8c618c2e) fait des matchs natifs reproductibles.
Store valable = `/var/lib/sepd-epoch`, unique. Les anciens `state/store-linux-*` sont périmés, ne jamais les servir.
Ne plus copier les stores sur le PC.

## Environnement constaté (ALARM)

- hyprlock v0.9.7, `~/.config/hypr/hyprlock.conf` : aucune config empreinte.
- python-dbus 1.5.1 et python-gobject 3.58.1 sont installés. dbus-next et fprintd ne le sont pas.
- `/etc/pam.d/sudo` : `auth include system-auth` (+ account, session, `pam_systemd`).
- `/etc/pam.d/hyprlock` : `auth include login`.
- hyprlock parle directement à fprintd par D-Bus (`net.reactivated.Fprint`), pas par PAM.

## Architecture (code le plus simple possible)

1. **sepd, mode serve** (repris de mk29) : on initialise une seule fois (boot SEPOS, keybag, 0x71), puis on écoute sur
   la socket Unix `/run/sepd/sock`. Protocole JSON, une requête par ligne :
   `{"op":"verify","timeout_ms":10000}` → événement `{"ev":"armed"}`, puis un résultat parmi
   `match | no_match | retry | timeout | unavailable | locked`.
   - Image inutilisable (0x07 +0x02≠0) → `retry` : on redemande la pose, pas de 0x09 envoyé.
   - Au plus 3 refus d'affilée côté sepd (le SEP bloque à 5).
   - Le noyau limite aujourd'hui `match_passes` à 8 : relever ce plafond. Le budget de 48 SAVE donne environ 22 passes
     par boot.
   - Le store persistant (`sepd store init`, journal) remplace la copie par run.
2. **sepctl verify** : client minimal. Code de sortie 0 = match, autre = échec.
3. **sudo** : ajouter en tête de `/etc/pam.d/sudo`
   `auth sufficient pam_exec.so quiet /usr/local/bin/sepctl verify`.
   C'est Albert qui fait l'édition, avec un shell root ouvert à côté.
4. **hyprlock** : petit shim Python qui imite fprintd (dbus-python + GLib) et parle à la socket. Il faut aussi la
   policy D-Bus et `auth { fingerprint { enabled = true } }` dans hyprlock.conf.
5. Script d'installation lancé par Albert avec sudo. Le 1er run de `pending/mk30_serve_go.sh` attend le go d'Albert
   (script neuf).

## Ordre

Les agents A (sepd serve + sepctl + mk30) et B (shim fprintd + PAM + config hyprlock) travaillent en parallèle, sur
des fichiers disjoints. Le protocole de la socket ci-dessus est le contrat entre les deux.
