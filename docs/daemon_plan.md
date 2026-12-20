# daemon_plan — le démon Touch ID (`sepauthd`, version visée v0.2.0)

2026-12-20 — architecte (lecture seule : aucun matériel, aucun sudo, rien de commité). Conventions : **VU** = lu dans le code, un log de run ou une capture ; **DÉDUIT** ; **JAMAIS TESTÉ**. Rien de ce plan n'est `vérifié` tant qu'un run ne l'a pas confirmé. Les numéros de ligne renvoient à l'état du dépôt au tag v0.1.0 (chemins complets en fin de document).

## Résumé (10 lignes)

1. Cible : UN processus root, `sepauthd` (nom déjà retenu dans `secu_archi.md` §8), qui réunit les rôles de `sepd`, `sbiod` et `sks_setenv` en trois fils, au-dessus du module `sep_native` inchangé dans son principe (noyau = portes et transport ; espace utilisateur = politique et store).
2. L'init reste la séquence mk27 exacte, déjà VUE trois fois ; on ne la refactore pas. Seule la porte de match du noyau devient une boucle bornée, sous un niveau neuf (les niveaux 0 à 25 restent octet pour octet ce qu'ils sont).
3. Aujourd'hui trois verrous limitent à une passe : `match_next` linéaire, `sb_done`, et le budget de 48 SAVE par session (Halt vers la 23e passe).
4. Entre deux passes, hypothèse minimale à tester en premier : rejouer la passe mk27 telle quelle (`0x23 0x06 0x65 0x07 0x28 0x09 0x0b 0x70`), sans `0x1f/0x22/0x21`. C'est mk28 qui tranche.
5. Capteur : alimenté tout le boot, armé (trame SPI `0x40`) seulement à la demande. Un délai sans doigt ne coûte rien côté SEP (capture d'abord, émission ensuite).
6. Store xART : unique et persistant, hors de tout snapshot. La persistance avant ACK existe déjà ; il manque la génération précédente, un journal d'intention et l'anti-retour (à reprendre de `sep-touchid-boot.sh`).
7. Échecs : plafond local de 3 refus consécutifs, persistant, remis à zéro seulement par un match ; une tentative au verdict inconnu compte comme un refus.
8. Client : socket Unix `/run/sepauthd/sock`, JSON par lignes, une demande à la fois ; réponses match / pas de match / délai / indisponible / verrouillé. Commande `touchid-verify`. PAM et fprintd se brancheront dessus.
9. Démarrage : unité systemd sans relance. Un échec d'init = « indisponible jusqu'au reboot », dit clairement sur la socket ; jamais de boucle. Auto-désactivation après 2 boots ratés de suite.
10. Plus grosses inconnues : 2e passe dans la même session, session SEP de longue durée, veille, délai de 48 h, cohérence store/HRLB après coupure.

## Liste ordonnée des étapes

| # | Étape | Matériel | Go d'Albert |
|---|---|---|---|
| 0 | Préparatifs hors matériel : contrôles hors ligne, store hors snapshot, copie hors machine | non | non |
| 1 | **mk28** : N passes dans une session (autre agent) | 1 reboot + 3 poses | oui (`.ko` et script neufs) |
| 2 | Store persistant + journal + budget de SAVE (bibliothèque sepd), run de type mk27 dessus | 1 reboot + 1 pose | oui (script neuf) |
| 3 | `sepauthd` au premier plan + `touchid-verify`, lancé par un script `pending/` | 2 reboots + 3 à 4 poses | oui (classe neuve) |
| 4 | Endurance : session longue, puis veille | 0 reboot en plus, quelques poses étalées | oui pour la veille |
| 5 | Unité systemd, démarrage automatique | 2 reboots + 1 pose | oui (1er boot) |
| 6 | PAM pour sudo (esquisse seulement ici) | 1 pose | oui |
| 7 | Robustesse, facultatif : coupure entre persistance et ACK ; HRLB d'une génération de retard | 2 reboots chacun | oui, risqué |
| 8 | Façade D-Bus compatible fprintd | non | non |

---

## 1. Architecture cible

### 1.1 Un seul démon, trois fils

Recommandation : **fusionner**. Un crate neuf `driver/rust/sepauthd` qui dépend des trois bibliothèques existantes (elles séparent déjà la logique du `main`) : `sepd/src/lib.rs` (`Store`, `Daemon::answer`), `sbiod/src/lib.rs` (`Mesa`, `run_v`, `match_emit`) et `sks-setenv/src/lib.rs`. Les binaires `sepd`, `sbiod`, `sks_setenv` restent pour les scripts d'expérience de `pending/`.

Pourquoi fusionner plutôt qu'orchestrer :
- L'ordre entre les trois rôles est aujourd'hui tenu par un script bash avec processus en arrière-plan et attentes (`mk27_save_ack_match_go.sh` l.361-383, calme de l'EP 0x13 l.389-403). Un service ne peut pas reposer là-dessus.
- Les écritures sont couplées : store xART, HRLB, journal, compteur d'échecs. Un seul propriétaire, un seul point de scellement.
- Chaque périphérique `/dev/sep_*` n'admet qu'un ouvreur (`open` l.7629, l.7732, l.7856) : le démon les tient tous les trois pour la durée du boot.
- Un seul domaine de panne : si le rôle xART meurt pendant un `0x09`, le relais attend 60 s puis passe Halted (l.7101-7108). Autant que tout tombe ensemble et le dise.

Fils :
- **X (xART)** : la boucle de `sepd/src/main.rs` l.73-95 telle quelle, sur `/dev/sep_native`. Il doit tourner avant le chargement du module et ne jamais attendre un autre fil : le SEP émet un SAVE pendant que le relais attend le verdict (ré-entrance VUE aux trois runs, `xart_ack_match_plan.md` §1.5).
- **E (événements sbio)** : lecture bloquante permanente de `/dev/sep_sbio`, versée dans un canal. Le noyau n'offre pas de `poll`, et la file de notifications n'a que 16 places (`NOTE_LEN` l.471, perte comptée l.2351-2357). Le motif existe déjà dans `SepDev::listen` (`hw.rs` l.272-305) ; il devient permanent, et `SepDev::cmd` (l.315) lit la réponse dans le canal au lieu de lire le périphérique.
- **M (séquenceur)** : init, puis attente des demandes, puis passes. Seul fil qui écrit sur `/dev/sep_sbio`, `/dev/sep_sks` et le bus SPI. **Signaux masqués sur ce fil** : un signal pendant une transaction du relais donne un Halted (l.7120-7123).
- **S (socket)** : accepte les clients, dépose au plus une demande, répond « occupé » aux autres. Reçoit aussi SIGTERM.

### 1.2 Ce qui reste dans le noyau, ce qui passe en espace utilisateur

Rien ne change de côté. Le noyau garde : boot SEPOS, ouverture des EP, portes (`xart_gate::check_reply`, `sbio_gate::check_*`, `ks_gate`), réassemblage GT, caviardage des réponses EP 0x12 (`redact_b12` l.2499), fenêtre d'ACK. L'espace utilisateur garde : store, politique, capteur SPI, compteur d'échecs, interface cliente. C'est le principe déjà écrit dans `driver_rust_design.md` (l.195-260).

Les trois interfaces gardent leur format : enregistrements `RecHdr` (`xart_gate.rs` l.160), commandes et événements de `/dev/sep_sbio` (`encode_cmd`, `EvtHdr`), trames de `/dev/sep_sks`. Pas d'interface noyau neuve pour la v0.2.0 : le démon déduit l'état de son propre flux d'événements et d'un `EIO` (Halted).

### 1.3 De la « séquence unique gardée » à la « machine à états longue durée »

L'init (fil du probe : `run_sbio` l.3079, `run_keystore_deferred` l.3446, `run_keybag_chain` l.3550) reste une séquence unique : elle ne se joue qu'une fois par boot de toute façon. Seule la porte de match change.

Règle de sûreté : **un niveau neuf, pas un assouplissement de 25**. Proposition : `allow_sks=26` (« service »), qui exige exactement la combinaison mk27 (l.118 du script) et ajoute :

| Ajout | Défaut | Rôle |
|---|---|---|
| `max_passes` | 1 | nombre de passes admises dans la session ; à 1, comportement v0.1.0 exact |
| `max_fail` | 2 | refus consécutifs (uid `0xffffffff`) après lesquels un `0x23` est refusé |
| budget de SAVE par passe | 4 | VU : 2 par passe (un pendant `0x09`, un pendant `0x70`) |

Changements de `relay_cmd` (l.6883), au niveau 26 seulement :
- `match_next` revient à 0 quand la passe se clôt (ACK du `0x0b`), tant que `passes < max_passes`. À l'intérieur d'une passe, `check_match_v` (l.902) reste strict et inchangé.
- `sb_done` et `verdict_logged` deviennent des drapeaux **par passe** (remis à zéro à l'admission du `0x23`). On garde « un `0x70` par verdict, seulement après lui ».
- Un `0x23` n'est admis que si la dernière notification lockState de l'uid 501 a le bit `0x0200` posé et le bit2 (`0x04`) à zéro. DÉDUIT de l'ensemble VU sous macOS : 87/87 `0x09` partent à `0x0209`, `0x0208` ou `0x0228` (`match_code1_diff.md` §2). Sinon refus **sans rien envoyer et sans Halted** (`EPERM`), comme le refus de la chaîne keybag incomplète (l.6974-6977).
- Dépassement de `max_passes` ou de `max_fail` : `EPERM`, rien envoyé, pas de Halted.
- Le budget global `MAX_SAVES = 48` (`xart_gate.rs` l.23 ; noyau l.7322 ; sepd l.208) est remplacé, à ce niveau, par le budget par passe. Un emballement (plus de 4 SAVE sans commande du relais entre eux) reste un Halted.

Ce qui ne bouge pas, et qui fait le fail-closed :
- mot inconnu après le boot → Halted (l.1904) ; mot GT non sollicité → Halted (l.2412-2414) ; TYPE 0x13 inconnu → Halted (`request_b_len`) ;
- SAVE avant lockState `0x02xx` → Halted sans ACK (`save_window_ok`, l.2651) ;
- `0x06` toujours token-less, octet pour octet la forme déclarée (`check_match_params_exact` l.889) ;
- une fois le SEP touché, plus de second chargement dans le boot (`TOUCHED`, l.8466).

Conséquence assumée : sur une session longue, tout mot jamais vu arrête Touch ID jusqu'au reboot. C'est le comportement voulu ; l'étape 4 sert à observer ces mots avant de les classer.

### 1.4 Redémarrage du démon dans le même boot

Non pris en charge en v0.2.0. Le noyau saurait reprendre (`/dev/sep_native` redonne les requêtes lues non acquittées, l.7634-7637), mais l'alimentation du capteur est une ligne GPIO tenue par le processus (`Power`, `sbiod/src/main.rs` l.69-83) : si le démon meurt, le capteur perd son correctif, et les deux passes d'init ne se rejouent pas (`relay.next` linéaire). Le démon pose un témoin dans `/run/sepauthd/` au premier mot envoyé au SEP ; s'il le trouve au démarrage (ou si `sep_native` est déjà chargé), il ne touche à rien et répond « indisponible : reboot requis » sur la socket.

## 2. Plusieurs passes par session

### 2.1 Ce qui limite à une passe aujourd'hui

| Où | Verrou | Changement minimal |
|---|---|---|
| `sbio_gate.rs` l.759-784, `sep_native.rs` l.7138 | `MATCH_SEQUENCE` joué une fois ; un 2e `0x23` → « sequence finished » → Halted (l.6994-7000) | remise à zéro de `match_next` à la clôture (§1.3) |
| `sep_native.rs` l.1092, l.7034 ; `sbio_gate.rs` l.628 | `sb_done` : un seul `0x70` par session | drapeau par passe |
| `sep_native.rs` l.6953 | `verdict_logged != 0` ouvre la fenêtre du `0x70` pour toute la session | drapeau par passe |
| `xart_gate.rs` l.23, noyau l.7322, sepd l.208 | 48 SAVE par session | budget par passe |
| `sbiod/src/lib.rs` l.1217-1277 | `bit2_match_v` appelle `match_pass` une fois, puis le processus sort (`main.rs` l.311) et coupe le capteur | boucle sur les demandes ; alimentation gardée |
| `sbiod/src/hw.rs` l.307-313 | `biolockout_after.bin` créé en `create_new` (jamais écrasé) | écriture atomique avec génération précédente (§3) |
| `sbiod/src/lib.rs` l.1177 | attente du doigt de 90 s, messages de session humaine | délai fourni par la demande |

### 2.2 Ce que macOS fait entre deux matchs (VU en capture)

Sources : `match_relay_spec.md` §1, §2 et §4 ; `xart_ack_match_plan.md` §1.2 et §2 ; `besoins_avant_ack.md` §2.

| Mot | Fréquence | Rôle (nom `source: kext`) | En natif |
|---|---|---|---|
| `0x1f` (réponse 2 o) | 87/87, après chaque `0x09` | cacheMatchPolicy | jamais émis |
| `0x22` (vide) | 87/87 | fin de tentative | jamais émis |
| `0x0b` | 45/87 : une fois par **opération** (après un succès ; après le dernier refus) | commandCancel | VU 3 runs, après chaque verdict |
| `0x70` (réponse HRLB 0x69 o) | 87/87, par tentative | SaveBioLockoutRecord | VU 3 runs |
| SAVE USER-xART | 1 pendant chaque `0x09` (13.5 : 68/68), 1 pendant chaque `0x70` | état scellé | VU, acquittés |
| notif `TAG 0x03` puis `0x21` (réponse 0xc8e) | 75 | résultat des opérations de fond | notif reçue, `0x21` jamais émis |
| `0x6c 0x37 0x6c 0x37`, environ 16 s après un succès | L6, C20 | ré-export de la catacombe, 2 SAVE USER | jamais émis |
| notifs `TAG 0x01` (`0x0208`, `0x0209`…), `TAG 0x02`, EP 0x12 `TAG 0x00`, EP 0x17 | variable | état | reçues, sans réponse |

Lecture : macOS ne rejoue ni init capteur, ni catacombe, ni chaîne keybag entre deux matchs. La tentative suivante repart à `0x23`. 18 des 87 `0x09` partent à lockState `0x0208` (déverrouillé) : un match après un match est donc VU côté macOS, avec jeton.

### 2.3 Ce que le démon rejoue entre deux passes

Hypothèse minimale (à tester par mk28) : **rien de plus que la passe mk27 répétée**, `0x23 0x06 [doigt déjà lu] 0x65 0x07 0x28 0x09 0x0b 0x70`.
- `0x70` à chaque passe : c'est ce que fait macOS, et c'est ce qui garde le HRLB à jour pour le boot suivant.
- `0x1f`, `0x22`, `0x21` : DÉDUIT facultatifs (lectures de cache et opérations de fond). À n'ajouter que si mk28 échoue ; ce serait alors une classe de trames neuve.
- `0x6c/0x37` : ne pas émettre tant qu'on ne sait pas persister la catacombe rendue (`besoins_avant_ack.md` §3).
- Champs du `0x06` : inchangés (`build_match_params` l.721 : firstImage 1, handle `+0x40` = 1). La porte laisse le handle libre ; ne le faire varier que si mk28 le demande.

### 2.4 Capteur : armement, attente, ré-armement

Faits : la trame SPI `0x40` (`sensor::CMD_START_SCAN`, `sensor.rs` l.22) arme le capteur en natif (état `0x11` en ~20 ms, VU 3 runs, `arm_scan` l.565). Sous macOS (C20) : état armé relu toutes les ~0,5 s ; trame `0x30` après le résultat, `0x40` avant la pose suivante ; après un mauvais doigt, état `10 02 21 00 06` pendant ~3 s (attente du lever de doigt). `CMD_STOP_SCAN` (`0x30`, l.23) est défini mais **jamais émis en natif**.

Politique du démon :
- **Armer à la demande seulement.** Pas de capteur armé au repos : pas de sondage SPI permanent, et aucun effleurement accidentel ne consomme le compteur d'échecs (le capteur est aussi le bouton d'alimentation).
- Séquence d'une demande : contrôle d'état → `0x40` → attente de l'image (broche gpio0 195 ou sondage à 20 ms comme `read_finger_image` l.501) jusqu'au délai → lecture `0x7200` o → passe SEP.
- **Délai sans doigt** : `0x30`, réponse « délai ». Aucun mot n'est parti vers le SEP (`match_pass` lit l'image avant `match_emit`, l.1268-1276) : pas d'échec compté. Défaut 10 s, maximum 30 s.
- Après un verdict : attendre le lever du doigt, puis `0x30`.
- Alimentation : gpio0 196 tenu tout le boot ; contrôleur SPI en `power/control=on` (script l.355). Consommation au repos non mesurée : à relever à l'étape 4.
- Perte d'alimentation du capteur en cours de session : non récupérable, reboot.

Durée de la passe (VU, run 02:03) : image prête 81 ms après l'armement, verdict ~0,6 s après l'image, `0x70` ~0,2 s de plus. Init complète : ~4 s après l'ouverture de sbio.

## 3. Store xART en service continu

### 3.1 État actuel

- Persistance avant ACK : **déjà le cas**. `Daemon::answer` écrit par `write_atomic` (fichier temporaire, fsync, rename, fsync du dossier ; `sepd/src/lib.rs` l.65-74) avant de rendre la réponse que `main` soumet (l.85-88) ; le noyau n'envoie l'ACK que dans `submit_reply` (l.7287). VU sur 15 SAVE en 3 runs.
- Ce qui manque pour un store unique : (a) la génération précédente (aujourd'hui c'est la copie source du run qui en tient lieu) ; (b) une trace de ce qui a été persisté mais peut-être pas acquitté ; (c) l'anti-retour ; (d) `sepd.log` écrit dans le store avec un fsync par ligne (`main.rs` l.24), sans rotation.

### 3.2 Disposition proposée

```
/var/lib/sepauthd/            (root 0700, HORS de tout sous-volume pris en snapshot)
  epoch/        master_1.bin master_2.bin locker_*.bin locker_save_*.bin os_uuid
  epoch/prev/   génération précédente de chaque fichier remplacé
  epoch/journal une ligne par SAVE : rang, TYPE, sélecteur, longueur, sha256 avant/après, phase
  hrlb/         current.bin, prev.bin
  catacomb/     catacomb_uid_none.bin, catacomb_uid_501.bin, SHA256SUMS   (lecture seule)
  chain/        les 5 corps de la chaîne keybag (0600, jamais dans le dépôt)
  state         génération, empreinte, compteur d'échecs, issue des derniers boots
  backups/      gen-N/, les 10 dernières
```

- Anti-retour : reprendre tel quel le mécanisme de `sep-touchid-boot.sh` (`manifest` l.57, `record` l.67, `verify_state` l.77, `track_store` l.97, `backup_store` l.150), décrit dans `service.md`.
- Entrées fixes (catacombe, corps de chaîne, calibration, binaires, `.ko`) : sha256 épinglés dans un fichier de configuration, comme le script le fait en dur (l.71-97).
- Journaux vers journald ; plus de journal dans le store.

**Limite à dire franchement** : une sauvegarde du store ne vaut que jusqu'au SAVE suivant. Avec 2 SAVE par match, la copie sur le PC est périmée au match d'après. Les sauvegardes couvrent un fichier abîmé entre deux SAVE, rien d'autre. La vraie protection est locale : durabilité, génération précédente, et un emplacement que les snapshots ne ramènent pas en arrière (un retour de `/var/lib` par snapshot ramène store et état ensemble ; le garde-fou ne voit rien, `service.md` « Limite »). Que l'époque d'avant soit réellement morte reste une hypothèse non testée, traitée comme vraie.

### 3.3 Coupure au milieu d'un SAVE

Le disque et le SEP ne valident pas ensemble : une fenêtre d'ambiguïté existe quel que soit l'ordre. Protocole proposé par SAVE :
1. journal « intention » (fsync) ;
2. nouveau contenu écrit à côté (`.next`, fsync) — l'ancien reste en place ;
3. ACK soumis au noyau ;
4. bascule : ancien → `prev/`, `.next` → nom courant, journal « acquitté » (fsync).

Au démarrage, si un `.next` existe ou si la dernière ligne n'est pas « acquitté », il y a deux candidats :

| Cas | Disque | SEP | Appui |
|---|---|---|---|
| coupure avant l'ACK | ancien valable | SAVE émis, non acquitté | **VU n=3** (J32, mk25 00:44, mk26 01:04) : l'ancienne époque est resservie sans problème |
| coupure après l'ACK, avant la bascule | nouveau valable | a avancé | DÉDUIT |
| servir le nouveau alors que le SEP n'a pas avancé | — | — | **JAMAIS TESTÉ** |
| servir l'ancien alors que le SEP a avancé | — | — | DÉDUIT : SAVE précoce → Halted sans ACK |

Règle : essayer un candidat par boot, l'ancien d'abord (seul chemin VU). Si le SEP émet un SAVE avant `0x0228`, le noyau s'arrête sans ACK ; au boot suivant, l'autre candidat, une seule fois. L'ordre et le résultat sont notés dans `state`. Première exécution de cette reprise = go d'Albert (étape 7).

La rafale de login (master SEP, locker, master SEP) est acquittée mot par mot : le journal dit lesquels ; même règle pour le dernier.

### 3.4 SAVE avant lockState 0x0228 (époque périmée)

Inchangé : Halted **sans ACK** (`save_window_ok`). Le démon passe en « indisponible : époque refusée », l'écrit dans `state`, éteint le capteur. Aux boots suivants : s'il reste un candidat non essayé, il l'essaie une fois ; sinon il **ne touche plus au SEP** tant qu'Albert n'a pas rendu la main (`sepauthctl accept-store`, équivalent de `accept-store` dans `sep-touchid-boot.sh`). Jamais de nouvel essai spontané : chaque essai est un boot SEP avec un SAVE laissé sans réponse.

### 3.5 HRLB (0x70 → 0x71 du boot suivant)

- Un `0x70` par passe ; le résultat, contrôlé par `check_biolockout_record` (l.603), remplace `hrlb/current.bin` par écriture atomique, l'ancien passant en `prev.bin`.
- VU : le HRLB d'un run est accepté au `0x71` du boot suivant (2 fois), y compris quand il porte un refus.
- Fenêtre : pendant le `0x70`, le SAVE USER est acquitté **avant** que le HRLB n'arrive. Une coupure entre les deux laisse un HRLB en retard d'un SAVE sur `master_1.bin`. Accepté ou non au `0x71` : **JAMAIS TESTÉ** (`besoins_avant_ack.md` §3). Même question si une passe se termine sans `0x70`.
- Sous macOS, deux `0x70` suivent chaque login (L6 L1060 et L1090), donc un HRLB frais à chaque boot sans match. En natif la porte n'admet le `0x70` qu'après un verdict. À garder comme repli si l'étape 7 montre qu'un HRLB en retard est refusé.

### 3.6 Catacombe et chaîne keybag

- Catacombe : jamais réécrite en natif. VU : `catacomb-bhv` acceptée sur trois époques consécutives, après deux matchs positifs. Lecture seule, sha épinglé. Sur le long terme (gabarit affiné par le SEP, jamais ré-exporté) : JAMAIS TESTÉ.
- Chaîne keybag : corps capturés le 19/12, rejoués trois fois en ~3 h. Validité à plusieurs jours : JAMAIS TESTÉ.
- `0x32` (unwrap_media_key) : **à retirer de l'init du démon** (`BIT2_STEPS=2`). Il n'est pas requis pour lever bit2 (VU, run 00:17), et c'est la seule trame dont la réponse porte une clé en clair. Variante à valider à l'étape 2.

### 3.7 Règles d'exploitation à inscrire dans ETAT.md

Ne booter ni macOS ni recoveryOS : recoveryOS désynchronise l'xART (journal 2026-12-16). Le sélecteur de démarrage et Fedora ne posent pas de problème (VU, 5 boots).

## 4. Compteur d'échecs

Faits : sous macOS, au 5e refus consécutif, lockState passe à `0x0045`, le bit `0x0200` tombe et macOS n'émet plus de `0x09` avant le mot de passe (C3, C6, ENR). En natif : un refus (01:54) puis un match (02:03). Remise à zéro par un match : non lisible (HRLB opaque). Savoir si le rejeu de la chaîne keybag lève un verrouillage : JAMAIS TESTÉ ; on le tient pour non levable.

Politique :
- Compteur local de refus consécutifs, dans `state`, écrit avec fsync.
- **Avant** d'envoyer le `0x09`, le démon note « tentative en vol » ; il la solde au verdict. Une tentative au verdict inconnu (plantage, Halted, coupure) compte comme un refus.
- Seul un verdict `0xffffffff` compte. Un délai sans doigt ne compte pas (rien n'est parti). Une image non exploitable au `0x07` (passe close par `0x0b` sans `0x09`) n'est pas comptée, mais journalisée.
- **Plafond : 3.** Au 3e refus consécutif, état « verrouillé (local) » : toute demande est refusée. Deux essais de marge sous le seuil du SEP.
- Remise à zéro : uniquement par un match positif. Jamais par un reboot (on ne sait pas si le compteur du SEP survit au boot).
- Sortie du verrou local : action root explicite (`sepauthctl reset-failures`), qui autorise **une** tentative. Si elle échoue, verrou définitif côté démon : il n'envoie jamais un 5e refus.
- Une demande = une pose. Pas de nouvelle tentative automatique ; intervalle minimal de 2 s entre deux passes.
- Si une notification lockState de l'uid 501 perd le bit `0x0200` : état « verrouillé (SEP) », plus aucune passe. La porte du noyau le refuse aussi (§1.3), ainsi que `max_fail`.

Contrôle gratuit à faire avant l'étape 1 (hors matériel) : dans C11 (12 matchs, 6 refus, pas de `0x0045` listé) et C8, vérifier l'ordre des verdicts avec `analysis/interpass_scan.py`. Plus de 5 refus cumulés sans verrouillage, séparés par des matchs, appuierait « un match remet à zéro ».

## 5. Interface cliente et sécurité

### 5.1 Socket

`/run/sepauthd/sock`, `SOCK_STREAM`, dossier root 0755, socket `root:touchid` 0660. Une demande par connexion, JSON par lignes.

```
→ {"v":1,"op":"verify","user":"albert","context":"sudo: pacman -Syu","timeout_ms":10000,"nonce":"<32 hex>"}
← {"ev":"armed"}                       le client affiche « Posez le doigt »
← {"ev":"captured"}
← {"result":"match","user":"albert","nonce":"…"}
   | {"result":"no_match","remaining":2}
   | {"result":"timeout"}
   | {"result":"unavailable","reason":"init_failed|halted|reboot_required|busy|disabled|starting"}
   | {"result":"locked","scope":"local|sep"}
→ {"v":1,"op":"status"}    ← état, numéro de passe, refus consécutifs, génération du store
```

- Correspondance d'identité dans `/etc/sepauthd.conf` : utilisateur Linux `albert` ↔ uid SEP 501. « match » exige que l'uid rendu (`match_info_t +0x00`) soit celui de l'utilisateur demandé.
- Une demande à la fois ; les autres reçoivent `busy` tout de suite.
- Fermeture par le client avant la lecture de l'image : annulation (`0x30`), aucun trafic SEP. Après le `0x23` : la passe va **toujours** au bout (`0x0b`, `0x70`, persistance), quel que soit le client.
- `nonce` et `context` : recopiés et journalisés. En v0.2.0 l'attestation est logicielle (le verdict est un booléen, `secu_archi.md` §8), suffisante en local.

### 5.2 Qui a le droit de demander

- Identité du pair par `SO_PEERCRED`. Admis : root, et les membres du groupe `touchid`. Un verrouilleur d'écran fait tourner PAM sous l'utilisateur, d'où le groupe.
- Un non-root ne peut demander que pour son propre compte.
- Modèle de confiance : root. Un root peut de toute façon ouvrir `/dev/sep_sbio`. La chaîne keybag est rejouée sans preuve de mot de passe : le verdict signifie « le SEP a comparé ce doigt au gabarit », pas « le keybag macOS protège quelque chose ».
- Risque d'un membre du groupe : épuiser les tentatives. Parades : plafond local, une pose par demande, intervalle minimal.

### 5.3 Journalisation

journald, une ligne par demande : identifiant, pair (uid, pid, nom), contexte nettoyé et tronqué, résultat, durée, numéro de passe, SAVE (rang, longueur, sha8), HRLB (sha8), lockState.

Jamais : contenu d'une réponse EP 0x12 (le noyau la caviarde déjà ; le démon n'écrit **aucun** fichier de requête ou de réponse, contrairement à `sks_setenv --out-dir`), contenu de SAVE, image, `match_info_t` au-delà de l'uid, corps de la chaîne keybag. À corriger au passage : `sbiod` journalise aujourd'hui les 16 premiers octets du `match_info_t` (uid + début d'identifiant de gabarit) et la tête du HRLB ; dans le démon, uid et sha8 seulement.

### 5.4 `touchid-verify`

`touchid-verify [--user U] [--timeout S] [--context TEXTE]` ; codes de sortie : 0 match, 1 pas de match, 2 délai, 3 indisponible, 4 verrouillé. `touchid-verify status` pour l'état.

### 5.5 PAM (esquisse, non codée)

- `pam_sepauth.so`, petit module : ouvre la socket, envoie `verify` (utilisateur = `PAM_USER`, contexte = service + tty), affiche « Posez le doigt » à l'événement `armed`.
- `match` → `PAM_SUCCESS` ; tout le reste → `PAM_AUTHINFO_UNAVAIL` : la pile continue vers le mot de passe. Ligne type : `auth sufficient pam_sepauth.so` avant `pam_unix`.
- Une seule pose par transaction PAM. Refus si la session n'est pas locale (`PAM_RHOST` posé).
- Périmètre conseillé au départ : sudo, puis déverrouillage d'écran. Pas l'ouverture de session au boot.
- Appui sur le bouton : le capteur est le bouton d'alimentation ; il faut poser sans appuyer. Le réglage logind de la touche d'alimentation est une décision d'Albert.
- Plus tard, façade D-Bus `net.reactivated.Fprint` (vérification seulement, enrôlement refusé) pour les écrans de verrouillage existants ; la socket reste le backend.

## 6. Démarrage et arrêt

### 6.1 Unité

`sepauthd.service`, calquée sur `driver/linux/service/sep-touchid.service` : `Type=notify`, `Restart=no`, `After=local-fs.target systemd-modules-load.service`, conditions `!/etc/sepauthd/disabled` et `!sep_touchid=off` sur la ligne de commande du noyau, `TimeoutStartSec=90`, `TimeoutStopSec=90`, `KillMode=mixed`. Aucune unité ne dépend d'elle : le boot de Linux n'attend jamais Touch ID.

### 6.2 Ordre (dans le démon)

1. Contrôles **sans aucun mot au SEP** : témoin de boot absent, `sep_native` non chargé, vermagic du `.ko` = noyau courant, sha des binaires et des entrées fixes, store complet, génération et empreinte conformes, compteur d'échecs sous le plafond, pas d'auto-désactivation. Un échec ici laisse le SEP intact.
2. Capteur : overlay `mesa_ovl.ko`, liaison `spidev` (`bufsiz=65536`), alimentation (script l.336-356).
3. Fil X prêt, puis overlay `sep_native_ovl.ko`, puis chargement de `sep_native.ko` par le démon lui-même : le SEP émet ses premières requêtes 0x13 dès le boot, le serveur xART doit déjà lire.
4. Trames EP 0x12 (getcap, set_env, chaîne keybag) à la demande du noyau ; init capteur en deux passes ; catacombe `0x6d` ×2 ; `0x71` avec `hrlb/current.bin`.
5. Attente : lockState `0x0228`, trois SAVE acquittés, `0x07 DATA 0x100`, calme de l'EP 0x13.
6. `READY=1`, état « prêt ».

Les overlays et fichiers `.dtbo` sont installés une fois (script `pending/` d'installation, lancé par Albert, sur le modèle de `install_sep_touchid_service.sh`). Rien ne touche à m1n1 ni à la boot policy.

### 6.3 Si l'init échoue

- État « indisponible » avec la raison et l'étape, visible dans `systemctl status` et sur la socket. Le démon **reste en vie** pour répondre tout de suite aux clients (PAM bascule sans attendre).
- Aucun nouvel essai dans le boot. Capteur éteint.
- Compteur de boots ratés consécutifs dans `state` : à 2, le démon se désactive et ne touche plus au SEP avant `sepauthctl rearm`.
- Nouveau noyau sans module recompilé : refus à l'étape 1, SEP intact.

### 6.4 Arrêt propre

SIGTERM (reçu par le fil S) : plus de nouvelles demandes ; la passe en cours se termine ; `0x30` au capteur ; calme de l'EP 0x13 pendant 5 s (comme le script l.392-400) ; scellement (empreinte, génération, sauvegarde tournante) ; extinction du capteur ; sortie. Aucun mot d'adieu au SEP ; le reboot le remet en ROM (VU n=7, `sep_reconnect.md`). Un SAVE émis après l'arrêt reste sans réponse (précédent sans dommage, n=3).

### 6.5 Veille

macOS envoie un CNTL SLEEP avant la veille (`sep_reconnect.md` §3) ; en natif rien n'est prévu, et rien n'a été testé. En v0.2.0 : verrou de délai logind pour finir la passe et désarmer ; au réveil, état « à vérifier » ; la demande suivante relit d'abord l'état SPI du capteur (correctif encore chargé ?). Sinon : indisponible, reboot. Le comportement du SEP au réveil ne se saura qu'à l'étape 4.

## 7. Étapes livrables et testables

**Étape 0 — préparatifs (aucun matériel).**
Contrôle C11/C8 du §4 ; statistiques inter-passes de `analysis/interpass_scan.py` ; déplacer le store vers un emplacement hors snapshot (Albert) ; copie hors machine du store valable `store-linux-20261220-020333` (signalée « à faire » dans le journal).

**Étape 1 — mk28 : N passes dans une session (autre agent).**
C'est l'expérience la moins chère pour la plus grosse inconnue. Exigences : `.ko` neuf (le 4f3ea8fa s'arrête au 2e `0x23`, §2.1) avec les défauts qui gardent le comportement v0.1.0 ; boucle dans `sbiod` ; un fichier HRLB par passe. Test : 1 reboot, 3 poses du doigt enrôlé (pas de mauvais doigt). À lire : 2e `0x23` accepté ? ré-armement `0x40` sans `0x30` ? SAVE par passe ? lockState entre les passes ? `0x70` à chaque passe ?

| Résultat de mk28 | Conséquence sur le plan |
|---|---|
| 3 verdicts corrects, 2 SAVE par passe | plan inchangé ; §2.3 confirmé ; budget par passe = 4 |
| capteur non ré-armé à la 2e passe | ajouter `0x30` après chaque verdict et attente du lever de doigt (déjà prévu, §2.4) ; nouveau run |
| 2e passe refusée par le SEP (`TAG 0xff` sur `0x23`/`0x06`/`0x09`, ou silence) | ajouter `0x1f` et `0x22` après le `0x09`, puis `0x21` après la notif `TAG 0x03` : classe de trames neuve, script et go ; l'étape 3 attend |
| lockState change après un match (ex. `0x0208`) | attendu ; ajuster la porte lockState si une valeur à bit `0x0200` posé apparaît hors de l'ensemble VU |
| plus de 2 SAVE par passe, ou SAVE au repos | revoir le budget et la règle d'emballement avant l'étape 2 |
| une seule passe possible par boot quoi qu'on rejoue | le démon reste utile mais « un match par boot » : revoir l'objectif avec Albert |

**Étape 2 — store persistant.**
Bibliothèque sepd : génération précédente, journal, protocole `.next`, budget par passe ; tests hors ligne dans `sepd/tests/` (coupure simulée à chaque point). Run matériel : séquence mk27 sur `/var/lib/sepauthd/epoch`, sans `0x32` (`BIT2_STEPS=2`). Test : 1 reboot, 1 pose. Succès : verdict, journal complet, génération avancée, empreinte conforme.

**Étape 3 — `sepauthd` au premier plan.**
Lancé par un script `pending/` (root = Albert). Avant le run : comparer hors ligne la suite de mots émise par le démon (tests de rejeu) à `kernel.log` du run 02:03. Test A : 1 reboot ; `touchid-verify` avec doigt (match), une 2e fois (match), une fois sans doigt (délai, aucun mot SEP dans dmesg) ; SIGTERM ; store scellé. Test B : reboot, redémarrage depuis le même store, 1 pose : c'est la preuve que le store unique se chaîne. Facultatif, avec accord : un mauvais doigt pour voir `no_match` et le compteur.

**Étape 4 — endurance.**
Laisser le démon prêt et demander un match à +1 h, +8 h, +24 h, puis au-delà de 48 h. Relever tout mot nouveau (CNTL, EP annoncés, SAVE spontané) et la consommation. Puis une veille courte et un match au réveil (go d'Albert). Chaque Halted est un résultat : le mot en cause est documenté avant d'être classé « connu ».

**Étape 5 — systemd.**
Installation par script `pending/`, unité non activée par défaut. Test : contrôle à blanc (store volontairement refusé → arrêt avant le SEP, boot Linux normal), puis activation, reboot, `systemctl status`, 1 pose. Premier boot avec l'unité = go.

**Étape 6 — PAM sudo.** Après l'étape 5 ; hors de ce plan.

**Étape 7 — robustesse (facultatif, risqué, go explicite, copie hors machine juste avant).**
(a) Arrêt provoqué du démon entre persistance et ACK, puis reprise à deux candidats (§3.3). (b) HRLB d'une génération de retard servi au `0x71` (§3.5). Chaque essai peut coûter l'époque, donc un DFU, un ré-enrôlement sous macOS et une capture.

**Étape 8 — façade fprintd.** Sans matériel nouveau.

## 8. Inconnues et risques

### VU sur matériel
- Init complète jusqu'à lockState `0x0228`, 3 boots consécutifs, époques chaînées macOS → Linux → Linux → Linux.
- Verdict discriminant : doigt enrôlé `0x1f5` (2 fois), autre doigt `0xffffffff` (1 fois). Sans jeton ACM.
- SAVE servi pendant l'attente du `0x09` et du `0x70` ; 5 reçus, 5 persistés, 5 acquittés à chaque run.
- HRLB rendu par `0x70` accepté au `0x71` du boot suivant ; catacombe d'origine acceptée après deux matchs.
- Un SAVE laissé sans ACK n'empêche pas de resservir l'époque précédente (n=3).
- Armement du capteur par la trame SPI `0x40`, image en ~80 ms.
- Un `reboot` normal remet le SEP en ROM (n=7).

### DÉDUIT
- `0x1f/0x22/0x21` facultatifs entre deux passes.
- Un match remet le compteur d'échecs à zéro (comportement public, et captures macOS à recontrôler, étape 0).
- Une époque plus ancienne que le dernier SAVE acquitté est morte.
- Servir une époque en retard provoque un SAVE précoce, donc un arrêt sans ACK.
- Les SAVE du ré-export de catacombe n'arrivent que si l'on envoie `0x37`.
- Une image non exploitable (`0x07`) ne compte pas comme un échec.

### JAMAIS TESTÉ, par gravité décroissante
1. **Deuxième passe dans la même session** (mk28).
2. **Coupure entre persistance et ACK**, et service du contenu « en avance » (§3.3). Probabilité faible, coût maximal.
3. **Retour en arrière du store par snapshot ou restauration** : époque périmée, Touch ID perdu jusqu'à un DFU.
4. **Verrouillage biométrique** : non levable depuis Linux en l'état ; on ne sait pas si le rejeu de la chaîne keybag le lève, ni si le compteur du SEP survit au boot.
5. **Session SEP longue** : mots jamais vus après des heures (tout inconnu donne un Halted), SAVE spontanés, dérive du compteur GT.
6. **Délais Apple** : mot de passe exigé après 48 h sans déverrouillage (comportement public) ; effet sur le bit `0x0200` en session longue inconnu. Repli supposé : reboot.
7. **Veille** : ni CNTL SLEEP ni reprise en natif ; état du capteur et de la mailbox au réveil inconnus.
8. **Validité dans le temps des corps keybag rejoués** (éprouvés sur ~3 h) et de la catacombe non ré-exportée après de nombreux matchs.
9. **HRLB en retard d'un SAVE** au `0x71`.
10. **Trame SPI `0x30`**, jamais émise en natif ; ré-armement après une première image.
11. **Mise à jour du noyau** : module à recompiler ; Touch ID indisponible entre-temps (SEP intact).
12. **Mort du démon en cours de boot** : capteur éteint, indisponible jusqu'au reboot.

### Dépendance de fond (inchangée par ce plan)
L'enrôlement reste fait sous macOS (mur `0x03`/ACM). Perdre l'époque, la catacombe ou la chaîne keybag = DFU, macOS 13.5, ré-enrôlement sous hyperviseur, nouvelle capture (`dfu.md`). Le démon ne doit donc jamais prendre un risque sur le store pour gagner en confort.

### Contraintes projet, rappel d'application
Fail-closed à chaque porte (§1.3). Aucune clé ni secret journalisé (§5.3, `0x32` retiré). Aucun code Apple : tout vient des docs de protocole. Chaque premier run d'une classe neuve (mk28, store persistant, démon, unité, veille, reprise) = script dans `pending/` avec en-tête but/risque/résultat + go d'Albert. `sudo`, reboot et doigt = Albert. Ni m1n1 ni boot policy.

### Fichiers cités (chemins complets)
- /home/albert/Desktop/sep-touchid/driver/rust/kmod/sep_native.rs
- /home/albert/Desktop/sep-touchid/driver/rust/sep-proto/src/sbio_gate.rs
- /home/albert/Desktop/sep-touchid/driver/rust/sep-proto/src/xart_gate.rs
- /home/albert/Desktop/sep-touchid/driver/rust/sep-proto/src/sensor.rs
- /home/albert/Desktop/sep-touchid/driver/rust/sepd/src/lib.rs et /home/albert/Desktop/sep-touchid/driver/rust/sepd/src/main.rs
- /home/albert/Desktop/sep-touchid/driver/rust/sbiod/src/lib.rs, /home/albert/Desktop/sep-touchid/driver/rust/sbiod/src/hw.rs, /home/albert/Desktop/sep-touchid/driver/rust/sbiod/src/main.rs
- /home/albert/Desktop/sep-touchid/driver/rust/sks-setenv/src/lib.rs et /home/albert/Desktop/sep-touchid/driver/rust/sks-setenv/src/main.rs
- /home/albert/Desktop/sep-touchid/pending/mk27_save_ack_match_go.sh
- /home/albert/Desktop/sep-touchid/driver/linux/service/sep-touchid-boot.sh et /home/albert/Desktop/sep-touchid/driver/linux/service/sep-touchid.service
- /home/albert/Desktop/sep-touchid/pending/install_sep_touchid_service.sh
- /home/albert/Desktop/sep-touchid/docs/service.md, /home/albert/Desktop/sep-touchid/docs/secu_archi.md, /home/albert/Desktop/sep-touchid/docs/sensor_arm.md, /home/albert/Desktop/sep-touchid/docs/sensor_hw.md, /home/albert/Desktop/sep-touchid/docs/sep_reconnect.md, /home/albert/Desktop/sep-touchid/docs/match_relay_spec.md, /home/albert/Desktop/sep-touchid/docs/match_code1_diff.md, /home/albert/Desktop/sep-touchid/docs/xart_ack_match_plan.md, /home/albert/Desktop/sep-touchid/docs/besoins_avant_ack.md, /home/albert/Desktop/sep-touchid/docs/driver_rust_design.md, /home/albert/Desktop/sep-touchid/docs/dfu.md
- /home/albert/Desktop/sep-touchid/analysis/interpass_scan.py (non suivi, travail en cours de l'autre agent)

### Critical Files for Implementation
- /home/albert/Desktop/sep-touchid/driver/rust/kmod/sep_native.rs
- /home/albert/Desktop/sep-touchid/driver/rust/sep-proto/src/sbio_gate.rs
- /home/albert/Desktop/sep-touchid/driver/rust/sepd/src/lib.rs
- /home/albert/Desktop/sep-touchid/driver/rust/sbiod/src/lib.rs
- /home/albert/Desktop/sep-touchid/pending/mk27_save_ack_match_go.sh

---

## Décisions d'Albert (2026-12-20, discussion pendant la préparation de mk28)

- **Branchements voulus** : `sudo`, écran de verrouillage (hyprlock) et polkit — `sudo` et hyprlock **en même temps**, pas l'un après l'autre.
- **greetd (connexion au démarrage) : oui aussi.** Raison : la phrase de passe LUKS est déjà saisie à chaque boot (GRUB lit `/boot` dans le LUKS), donc un secret a été tapé avant que l'empreinte soit acceptée. Cela remplace la règle Apple « mot de passe après redémarrage » ; pas de mot de passe Linux supplémentaire exigé par le démon. (Corrige le §5.5, qui déconseillait l'ouverture de session au boot.)
- **Cap à terme : piloter le SEP au maximum**, pas seulement un verdict oui/non. Cas d'usage cité : le mot de passe maître (KeePass) confié une fois après le déverrouillage LUKS, puis rendu sur empreinte. À instruire : (a) version logicielle, le démon garde le secret en mémoire et le rend après un match ; (b) version SEP, le secret est scellé par le SEP et rendu seulement après un match (kc_wrap/kc_unwrap natifs prouvés le 2026-12-07 ; lien avec un match NON établi).
- **Nom** : à choisir, en anglais (propositions faites le 2026-12-20 ; `sepauthd` n'est pas retenu d'office).
- Machine : Hyprland, greetd, hyprlock, polkit ; pas de fprintd installé.
- **Plan du démon : validé** (2026-12-20). Principe directeur ajouté par Albert : **le code le plus simple possible** — retirer tout ce qui est prouvé inutile (le `0x32` d'abord, les temporisations fixes ensuite), un seul programme, pas de couche en trop.
- **Enrôlement natif (`docs/enrolement_reexamen.md`) : d'accord pour le tester, y compris avec des poses de doigt** si le SEP accepte l'entrée en mode enrôlement. Reste un premier run de classe neuve : script `pending/` + go au moment du lancement.
- **Secret rendu sur empreinte : version scellée par le SEP UNIQUEMENT.** Albert écarte toute version où le secret (phrase maître KeePass, 35 caractères) est gardé en mémoire par un logiciel et libéré par un contrôle plus faible (même défaut que les « déverrouillages rapides »). À instruire après le démon : le SEP peut-il conditionner un `kc_unwrap` à un match ? (kc_wrap/kc_unwrap natifs prouvés le 2026-12-07 ; lien avec le match NON établi.)
- **Enrôlement natif : en deux temps, validé** — (1) `0x03` seul, sans pose, annulé aussitôt ; (2) poses si le SEP accepte.
- **Nom (Albert, 2026-12-20) : le démon s'appelle `sepd`.** Le crate `driver/rust/sepd` (serveur xART) devient le démon unifié (absorbe les rôles de sbiod et sks_setenv) ; « sepauthd » dans ce plan = `sepd`. Commande cliente proposée : `sepctl` (`sepctl verify`, `sepctl status`). Les scripts `pending/mk*` gardent leurs binaires figés dans `~/kbuild/mkNN/`.
