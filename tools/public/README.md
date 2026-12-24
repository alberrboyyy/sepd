# sepd

Touch ID sous Linux sur un MacBook Pro 14" M1 Max, sans macOS au démarrage. Projet personnel et expérimental.

**État.** Sur une seule machine : enrôlement du doigt sous Linux, reconnaissance après redémarrage, service au
démarrage, `sudo` au doigt avec repli sur le mot de passe. Un seul Mac, un seul doigt enrôlé, peu d'essais.

## À lire avant tout

- **Ce code ne marchera pas tel quel sur une autre machine.** Le numéro de série du capteur et l'empreinte de la
  calibration sont remplacés ici par des valeurs factices. Le code s'arrête quand ils ne correspondent pas : c'est voulu.
- **Risque réel.** Le pilote écrit dans l'état persistant du Secure Enclave. Une erreur, ou la restauration d'une vieille
  copie de cet état, peut casser Touch ID et FileVault côté macOS et imposer une restauration DFU, qui efface le disque.
- **Ce n'est pas une protection éprouvée.** Aucun audit. Le code interne est encore une valeur de test, publique, dans la
  version essayée ; son remplacement par une valeur aléatoire est écrit mais pas encore essayé sur la machine.
- Aucune clé, empreinte, capture ni fichier d'Apple n'est fourni.

## Contenu

| Dossier | Rôle |
|---|---|
| `driver/rust/sep-proto` | Messages échangés avec le SEP. Calcul pur, sans matériel |
| `driver/rust/kmod` | Module noyau. Toute écriture est coupée par défaut, paramètres `allow_*` |
| `driver/rust/sepd` | Service, enrôlement, stockage de l'état du SEP, client `sepctl` |
| `driver/rust/sbiod`, `sks-setenv`, `sks-getcap` | Capteur, puis magasin de clés du SEP |
| `driver/linux` | Device tree, sondes du capteur, unités systemd, PAM, passerelle fprintd |

Tests sans matériel, dans `sep-proto`, `sepd`, `sbiod`, `sks-setenv` ou `sks-getcap` : `cargo test`. Les tests qui
rejouent des captures privées ne sont pas fournis, ou se sautent seuls. Les commentaires citent des notes, des scripts et
des captures (`docs/`, `pending/`, `traces/`, `logs/`) qui ne sont pas publiés.

## Origine

Protocole compris par l'observation de messages sur ma propre machine, la documentation et le code publics, et l'analyse
de binaires macOS pour l'interopérabilité. Aucun code d'Apple n'est copié. Développé avec l'aide d'une IA, Claude.

Projet indépendant, sans lien avec Apple ni avec Asahi Linux. **Ne pas le soumettre à Asahi Linux**, ni en code ni en
documentation : le projet refuse les contributions faites avec une IA, voir https://asahilinux.org/llm-policy/.

## Licence

Indiquée par fichier, SPDX ou `Cargo.toml` : GPL-2.0 pour le noyau, « GPL-2.0-or-later OR MIT » pour le reste.
