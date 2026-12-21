# INDEX — carte de la documentation

Ce fichier dit **où trouver quoi**, pas ce qui est vrai : chaque fait fait foi dans le document pointé.
Dernière mise à jour : **2026-12-21**. Les règles sont dans `CLAUDE.md`, le contexte dans `README.md`, à la racine du dépôt.

Statuts : **à jour** · **référence** (toujours utile, peut avoir du retard) · **dépassé** (la conclusion a été renversée ou la
question tranchée depuis ; gardé pour les détails de protocole) · **historique** · **en cours** (en écriture).

## Par où commencer

1. `ETAT.md` : où on en est, quel store servir, quoi ne plus lancer.
2. `file_attente_mac.md` : les prochains runs sur le Mac.
3. `handoff.md`, bloc du haut : règles d'Albert et passage sur le PC.
4. `journal.md` : les entrées de décembre sont **à la fin** du fichier ; celles de novembre sont surtout en haut.
5. `TODO.md` : le reste à faire. `guide/README.md` : la même matière, expliquée.

## Pilotage

| Fichier | Rôle | Statut |
|---|---|---|
| `ETAT.md` | État du projet en une page | à jour |
| `TODO.md` | Travail restant par priorité | à jour |
| `file_attente_mac.md` | Runs qui attendent le Mac, avec commandes et résultats attendus | à jour |
| `tickets.md` | Tickets GitHub à créer | à jour, provisoire |
| `handoff.md` | Reprise de session ; seul le bloc du haut est courant | à jour (haut), historique (reste) |
| `journal.md` | Chronologie de toutes les observations | référence, fait foi |
| `hypotheses.md` | Hypothèses, revues du sceptique, expériences | référence ; ne couvre pas J35 à J42 |
| `verification_status.md` | Ce qui est `vérifié` ou `hypothèse`, avec preuve | référence, en retard : s'arrête au 2026-12-07 |

## Enrôlement natif, uid 1000

| Fichier | Rôle | Statut |
|---|---|---|
| `native_enroll_j42.md` | J42 : enrôlement persistant et rechargement au boot ; lecture des échecs au §7 | à jour ; J42a réussi n=1, J42b jamais joué |
| `native_enroll_j41.md` | J41 : enrôlement complet puis match dans la même session | joué, réussi |
| `native_enroll_gate_j40.md` | J40 : `0x03` avec les SAVE acquittés | joué, `0x03` accepté |
| `native_enroll_gate_j39.md` | J39 : init catacombe `0x2d` avant le `0x03` | joué, code 1 levé |
| `native_enroll_gate_j38.md` | J38 : VerifyPolicy et ExternalizeContext autour du `0x8c` | joué, `0x8c` accepté |
| `native_enroll_gate_j37.md` | J37 : contexte ACM créé par `scrd` sous TAG 1 | joué, contexte créé |
| `native_enroll_gate_j36.md` | J36 : `verify_secret` avec un credential de test | joué, refusé (−1) |
| `native_keybag_passcode.md` | J35 : keybag natif créé avec un passcode, puis vérifié | joué, réussi |
| `enrolement_reexamen.md` | Pourquoi le « mur ACM » était à retester | dépassé : retesté, tombé (J37 à J40) |
| `native_enroll_plan.md` | Direction « enrôlement 100 % natif » du 2026-12-14 | historique |
| `native_enroll_sensor.md` | Moitié capteur de l'enrôlement, octets et ordre | référence |
| `sbio_enroll.md` | Séquence d'enrôlement sbio lue dans le kext | référence |
| `j6_enroll_match_protocol.md` | Protocole enrôlement puis match, avant tout essai natif | référence, murs dépassés |
| `biometrickit_protocol.md` | Contenu du `0x03` et réponse d'erreur, lus côté macOS | référence |
| `acm_token.md` | Fabrication et vérification du jeton d'enrôlement | référence ; lecture « TAG 3 » contredite par J37 |
| `native_credentialset.md` | Structure du CredentialSet de 16 octets | dépassé sur le verdict |
| `native_credential_blob.md` | Forme brute du credential et du secret | référence |
| `native_passcode_fv.md` | Poser un passcode sans FileVault : conclut non | dépassé par J35 |
| `etat_des_lieux.md` | Carte des murs au 2026-12-08 et au 2026-12-15 | dépassé |

## Match natif

| Fichier | Rôle | Statut |
|---|---|---|
| `xart_ack_match_plan.md` | mk27 : acquitter les SAVE jusqu'au verdict | joué, 1er match natif |
| `multipass_plan.md` | mk28 : plusieurs passes par session | joué, réussi |
| `sequence_minimale.md` | Ce que mk27 envoie, ce qui est nécessaire, plan de réduction | référence ; `0x32` retiré depuis (mk29) |
| `besoins_avant_ack.md` | Que prendre à macOS avant d'acquitter les SAVE | dépassé : décision prise et jouée |
| `match_code1_diff.md` | Passe macOS et passe native comparées ; cause du code 1 | référence, hypothèse du lockState confirmée |
| `match_code1.md` | Première analyse du code 1 | dépassé |
| `match_0x191.md` | Code 0x191 et `0x06` sans jeton | dépassé : image inexploitable (mk29) |
| `match_capturedata.md` | Origine des champs du `0x06` | référence |
| `match_pass_sequence.md` | Passe de match, message par message | référence |
| `match_pass_wire.md` | Tailles, bornes et structures de la passe | référence |
| `match_relay_spec.md` | Spécification du relais noyau de la passe | référence |
| `match_template_source.md` | Le gabarit vient de la catacombe, pas de l'xART | référence |
| `sbio_match.md` | Micro-séquence de match lue dans le kext | référence |
| `sbio_match_trace.md` | Séquence réelle de match et rôle de l'ACM, lus en trace | référence |
| `bit2_lift_spec.md` | Lever le blocage bio (bit 2 du lockState) | dépassé en partie : le `0x71` seul suffit |
| `bit2_native_probe_design.md` | Sonde bit 2 par `0x32` | dépassé : `0x32` inutile |
| `hv_bit2_capture_analyse.md` | Capture macOS bit 2 comparée au run natif mk23 | référence |
| `d2_gating_verdict.md` | Faut-il un passcode après reboot avant un match ? | référence, à lire avec le journal du 2026-12-20 |
| `d2_probe_design.md` | Sonde du lockState après déverrouillage | historique |
| `j31_plan.md` | Plan de la passe de match, Route B | historique |
| `j33_savemaster_design.md` | Franchir le SAVE master du match | dépassé par mk27 |
| `pivot_match_macos.md` | Enrôler sous macOS, matcher sous Linux | dépassé : fait avec mk27, puis remplacé par l'uid 1000 |
| `reuse_enrolement_index.md` | Réutiliser l'enrôlement macOS existant | historique |
| `route_b_xart.md` | Route B face au refus −11 | dépassé |
| `handoff_j30_routeb.md` | J30 : le SEP accepte l'époque macOS servie par Linux | historique, n=1 |

## Service, démon et intégration

| Fichier | Rôle | Statut |
|---|---|---|
| `sepd_serve.md` | Le service `sepd` : socket, refus, délais ; service natif au §10 | à jour, sauf plafond du §6 et `prev/` du §10.2 |
| `store_persistant.md` | Le store xART persistant et sa reprise après coupure | référence ; en service depuis mk30 |
| `daemon_plan.md` | Plan du démon et décisions d'Albert | référence ; le démon s'appelle `sepd` |
| `sudo_hyprlock_install.md` | Installer sudo et hyprlock sur empreinte | référence ; essayé avec mk30, pas avec l'uid 1000 |
| `sudo_hyprlock_plan.md` | Plan sudo et hyprlock | historique ; le store qu'il cite est périmé |
| `integration_systeme_public.md` | PAM, fprintd et règles Apple d'après les sources publiques | référence |
| `secu_archi.md` | Architecture de sécurité ; approbation liée à l'action au §8 | référence, §8 à faire |
| `keepass_sep_plan.md` | Phrase KeePass scellée par le SEP | à réexaminer depuis J35 et J37 |
| `service.md` | Ancien service `sep-touchid`, init du capteur au boot | dépassé par `sepd` |
| `sepd_service_install.md` | Unité systemd de `sepd` | **en cours** |
| `polkit_greetd_plan.md` | polkit et greetd par empreinte | **en cours** |
| `passcode_reel_plan.md` | Remplacer le passcode de test | **en cours** |

## Protocole de référence

| Fichier | Rôle | Statut |
|---|---|---|
| `messages.md` | Table des messages, endpoints, format mailbox | référence |
| `kext_sepmanager.md` | Protocole AP↔SEP lu dans les kexts 13.5 | référence |
| `sources.md` | Faits publics, avec source et date | référence |
| `public_linux_state.md` | État public côté Linux | référence, lu le 2026-11-08 |
| `acm_public_sources.md` | Rien de publié par Apple sur l'ACM et AppleKeyStore | exploration fermée |
| `macos_artefacts.md` | Inventaire des binaires macOS de travail | référence |

## Capteur et sbio, EP 0x08

| Fichier | Rôle | Statut |
|---|---|---|
| `sensor_hw.md` | Matériel du capteur Mesa | référence |
| `sensor_arm.md` | Passer le capteur du repos au balayage | référence |
| `sbio_sequence.md` | Carte ordonnée du `0x73` au match | référence |
| `sbio_keyexchange.md` | Échange de clé AP, SEP et capteur, côté transport | référence |
| `sbio_session.md` | Trames SPI après l'échange de clé | référence |
| `j3_sbio_open.md` | Ouvrir sbio et envoyer le `0x73` | joué, réussi |
| `j5_params_protocol.md` | Paramètres et calibration après le patch | joué, réussi |
| `calib_0x63_field.md` | Un mot de la réponse `0x63` : bénin | référence |
| `sbio_7_3_7_diag.md` | Échec d'ouverture de sbio sur le noyau 7.3.7 | historique |
| `voie_sbio.md` | Pourquoi le `0x73` était muet sous m1n1 | dépassé : tranché par la route native |
| `dma_spi2_design.md` | DMA pour le bus du capteur | non retenu : le PIO suffit |
| `catacombe_0x6c_0x6d.md` | Export et import de la catacombe | référence |
| `catacomb_file_extract.md` | Fichier catacombe côté macOS | référence |

## Keystore, EP 0x12

| Fichier | Rôle | Statut |
|---|---|---|
| `sks_protocol.md` | Protocole des messages SKS | référence |
| `sks_ipc_negotiation.md` | Premier message, `get_capabilities`, et table des opérations | référence |
| `sks_keybag_unlock.md` | Du keystore au keybag déverrouillé ; essais J9 à J29 | référence, murs dépassés par J35 |
| `sks_unlock_token.md` | Corps du `0x18` et création du jeton | référence |
| `sks_native_plan.md` | Transport, inconnues, expériences graduées | historique |
| `sks_sequence_c12.md` | Séquence keystore au boot de macOS | historique ; « sbio exige SKS » réfuté (J7b) |
| `sks_userland_values.md` | Valeurs de la voie keybag côté userland | référence |
| `applekeystored_identity.md` | Création de l'identité keybag par macOS | référence |
| `keybag_native_path.md` | Chemin minimal vers un keybag prêt | historique |
| `keybag_replay_analysis.md` | Rejouer le chargement du keybag macOS | dépassé : rejoué avec succès (mk25) |
| `mission_pc_sks_header.md` | Consigne de mission : en-tête de l'EP 0x12 | historique |
| `mission_pc_biometrickit.md` | Consigne de mission : `0x03` et `0x06` | historique |

## xART, EP 0x13

| Fichier | Rôle | Statut |
|---|---|---|
| `xart_native_policy.md` | Réponses de l'AP natif à chaque message xART | référence |
| `handler_0x13.md` | Conception du handler | référence ; réponse ABSENT remplacée par `xart_native_policy.md` |
| `route_native.md` | Laisser le SEP sceller un état neuf pour Linux | référence, route retenue |
| `gigalocker.md` | Format du fichier coffre de macOS | référence |
| `xart_save_writeback.md` | Réécrire le coffre macOS depuis Linux | exploration : faisabilité faible à incertaine |
| `xart_options.md` | Voies A à E pour débloquer sbio | dépassé par la route native |
| `voie_c_design.md` | Rejouer le coffre de macOS | exploration fermée |
| `voie_nonce.md` | Établir le nonce côté AP | exploration fermée |

## Pilote Linux

| Fichier | Rôle | Statut |
|---|---|---|
| `driver_rust_design.md` | Conception du pilote en Rust | référence ; le code est dans `driver/rust/` |
| `driver_plan.md` | Premier plan d'architecture | historique |
| `linux_roadmap.md` | Feuille de route d'après les sources publiques | historique |
| `sep_reconnect.md` | Faut-il un power-cycle entre deux runs ? Non, un reboot Linux suffit | référence |
| `j2_runbook.md` | Premier boot de SEPOS depuis Linux | historique, réussi |
| `c9_build_brief_j31.md` | Consigne de compilation pour le noyau 7.3.7 | historique |

## Captures macOS, DFU et incidents

| Fichier | Rôle | Statut |
|---|---|---|
| `dfu.md` | Procédure DFU et retour à l'état de travail | référence |
| `dfu_log.md` | Liste des DFU et de leurs causes | à tenir à jour |
| `macos_capture_plan.md` | Que capturer d'un macOS 13.5 vivant | historique |
| `next_capture_catacombe.md` | Capture catacombe et keybag du même boot | historique, faite le 2026-12-16 |
| `agent-macos.md` | Consignes de l'agent dans macOS 13.5 | dépassé : règles de la phase 1 |
| `catch_proxy_diagnostic.md` | Pourquoi le proxy m1n1 n'est pas attrapé | historique |
| `RECUPERATION_MAC.md` | Récupération du Mac de novembre | historique, résolu |
| `incident_voie_c_boot_casse.md` | Cause probable du boot cassé par la voie C | historique, hypothèse |
| `power_sep_options.md` | Le SEP et la décharge en veille | exploration fermée |

## Guide

`guide/` : documentation pédagogique en dix chapitres, glossaire et annexe des sources, avec son `README.md` et son `STYLE.md`.
L'enrôlement natif n'y est pas encore ; prévu après J42b (`tickets.md`, T11).

## Voisinages à connaître

- `sources.md` = faits publics externes ; `guide/annexe-sources.md` = nos traces et montages.
- `ETAT.md`, `handoff.md` et le journal se recouvrent sur l'état courant. En cas d'écart, le journal fait foi.
- Beaucoup de documents disent « rien n'est `vérifié` » parce qu'ils ont été écrits avant leur run. Le résultat est au journal.
