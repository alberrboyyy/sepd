# passcode_reel_plan.md — remplacer le passcode de test du keybag natif

2026-12-21 — conception, hors matériel. Rien n'est `vérifié` par ce document.
**2026-12-23 : codé sous le nom J44 (commit 9401a1d, binaires `~/kbuild/j44`). `j44_serve.sh ancien` réussi sur le Mac le 2026-12-25 ; enrôlement J44 jamais joué.** Écarts avec le plan et
ordre des essais : §7, qui remplace le §4.
Légende : **VU** (lu dans le code, un log ou un doc du dépôt), **PUBLIC** (page de manuel ou source publique citée),
**DÉDUIT**, **JAMAIS TESTÉ**, **INCONNU ICI** (dépend du Mac).
Numéros de ligne : arbre au commit `59f94e7`. Ils bougeront : chercher aussi le nom de la fonction.
`J35PRB` est le passcode de TEST, seul nommable. Aucune autre valeur n'est écrite ici.

---

## 0. Recommandation

**Un secret aléatoire de 6 caractères, sans aucun lien avec la phrase LUKS, tiré par `sepd enroll` et rangé en root 0600
dans `/var/lib/sepd-enroll/`, sur la racine chiffrée.** Cela contredit l'idée d'origine (dériver de la phrase LUKS).

1. **Le but est atteint** : rien à taper en plus. Le fichier n'est lisible qu'une fois le disque ouvert, donc après la
   phrase LUKS.
2. **Dériver met la phrase LUKS en danger sans rien protéger de plus.** Un passcode dérivé qui fuit sert à tester des
   phrases LUKS hors ligne (§3.2). Un secret aléatoire qui fuit n'apprend rien sur la phrase.
3. **La phrase n'est probablement même pas disponible.** Les documents du dépôt décrivent une phrase tapée dans GRUB, puis
   une racine rouverte par une clé embarquée (§2.1). Dans ce cas systemd ne voit jamais la phrase.

**Urgence : faible.** Le keybag ne protège aujourd'hui aucune donnée Linux (`native_enroll_j42.md` §4, DÉDUIT). Le gain
immédiat est de ne plus dépendre d'une valeur écrite dans le dépôt et dans d'anciens logs. J42b passe avant.

---

## 1. Inventaire : où le passcode de test est épinglé ou supposé

### 1.1 Noyau, `driver/rust/kmod/sep_native.rs`

| ligne | rôle | niveaux | remplacement |
|---|---|---|---|
| 831 `pinned_pass_level()` | dit si le passcode est épinglé **et** si les réponses EP 0x12 sont caviardées | 26 à 33 | **séparer les deux rôles** (piège ci-dessous) |
| 7544-7550 | `create_keybag`, à l'écriture | 26 à 33 | niveau 33 : contrôle de forme, puis cette valeur devient la référence de la session |
| 7454-7460 | même contrôle dans `sks_submit_keybag` | aucun : la fonction exige `allow_sks=5` | sans effet aujourd'hui ; à retirer ou laisser, rien à remplacer |
| 4874 | `create_keybag`, à l'envoi | 26 à 33 | niveau 33 : égal à la référence |
| 7689-7695 | `change_lock_state`, à l'écriture | 26 à 33 | niveau 33 : égal à la référence |
| 6403 | `change_lock_state`, à l'envoi | 26 à 33 | idem |
| 7622 et 5813 | `verify_secret` 0x7c, écriture et envoi, par `check_j35_vs_against_cls` | 26, 28 à 33 | niveau 33 : égal à la référence |
| 7653 | `verify_secret` 0x8c, écriture, par `check_j36_vs_against_cls` | 27 à 33 | idem ; contrôle du credential inchangé |
| 5819 | `verify_secret` 0x8c, envoi, par `check_vs_cred_against_cls` | 28 à 33 | idem ; contrôle du handle scrd inchangé |
| 5825 | `verify_secret` 0x8c, envoi, J36 | 27 | **ne pas toucher** |
| 7765-7773 | `device_state_transition` | 34 | contrôle de forme ; aucune égalité possible (§1.5) |

**Piège : `pinned_pass_level()` commande aussi le caviardage** (`ep12_snap` 2914, `dump_b12` 2924, lecture du handle
6833). Retirer simplement le niveau 33 de cette fonction laisserait des réponses EP 0x12 partir brutes dans dmesg. Il faut
deux fonctions : une pour le caviardage (26 à 33, inchangée), une pour la règle de passcode.

Textes à corriger sans effet sur la sûreté : 732-735, 746, 804, 829, 5775, 5872, 6086, 6095-6106, 7629, et les messages
« != passcode de test J35PRB » au niveau 33 et 34.

**Reste en mémoire (VU)** : le noyau garde les trames avec passcode dans `sks_ckb_req` (1470), `sks_vs_req` (1616),
`sks_cls_req` (1654) et `kbc_req` (1592) ; aucun effacement trouvé après usage. À ajouter : effacer ces tampons, la
référence de session et la zone de A12 une fois la réponse reçue. `sks_cls_req` sert de référence jusqu'au dernier
`verify_secret` : l'effacer seulement après.

### 1.2 Protocole, `driver/rust/sep-proto/src/sks_keybag.rs`

| ligne | contenu | remplacement |
|---|---|---|
| 1216 `J35_PROBE_PASS`, 1296 `j35_pin` | la valeur et son contrôle | garder pour 26 à 32 |
| 1305-1307 `check_j35_vs_against_cls` | épingle les deux trames, puis compare uid et session | prendre la règle en paramètre (§1.5) |
| 1326 `check_j36_vs_against_cls`, 1343-1345 `check_vs_cred_against_cls` | idem, plus le credential | idem |
| 1068 `VS_SECRET_LEN = 6`, 1113, 1176, 1233, 1269 | longueur 6 imposée dans les `verify_secret` | inchangé tant que la longueur reste 6 |
| 2249 `NATIVE_PASSCODE_LEN`, 2273 `check_native_passcode` | 6 octets ASCII imprimables sans espace | **c'est le contrôle de forme à réutiliser** |
| 78-79, 766-767 | `create_keybag` et `change_lock_state` acceptent déjà 5 à 8 octets | inchangé |
| 2073, 2175-2179 | `device_state_transition` accepte 1 à 8 octets imprimables | inchangé |
| 2305 | `build_native_kbc_frame` contrôle la forme, pas la valeur | inchangé |

Tests sur la valeur : 2987-3077, 3516, 3530-3556. Ils restent, et il en faut de nouveaux pour la règle de session.

### 1.3 Outils utilisateur

| fichier:ligne | contenu | remplacement |
|---|---|---|
| `sks-setenv/src/main.rs:580-582` `passcode()` | **sans `--passcode-stdin`, retombe en silence sur `J35PRB`** | erreur si `--keybag-out` ou `--native-chain` est présent ; le repli reste pour J35 à J41 |
| `sks-setenv/src/main.rs:943` | refuse les autres options de secret | garder ; corriger le texte |
| `sks-setenv/src/main.rs:1340, 1350` | log « passcode de test J35PRB » | 1350 est atteint par J42a : ne plus nommer de valeur |
| `sks-setenv/src/main.rs:1898-1908, 1928-1953, 1976-1988` | contrôles hors ligne J35 à J37 | garder, ils testent les niveaux épinglés |
| `sks-setenv/src/lib.rs:2133` `read_passcode` | forme seulement | inchangé |
| `sepd/src/enroll.rs:18` `PASSCODE_FILE` | `/etc/sepd/passcode` | nouveau défaut `/var/lib/sepd-enroll/passcode-1000` |
| `sepd/src/enroll.rs:159` `load_passcode` | propriétaire, droits et forme | inchangé |
| `sepd/src/enroll.rs:52` `prepare_dir` | range les fichiers d'un run inachevé dans `prev/` | y inclure le fichier passcode |
| `sepd/src/main.rs:395, 486` | lecture du passcode | 395 : tirer le secret au lieu de le lire ; effacer la copie après usage (dans `serve` elle vit aussi longtemps que le service) |

### 1.4 Scripts, tests, documents

- `pending/sepd_go.sh:63` **exige la présence du texte d'épinglage** dans le `.ko` : un module corrigé serait refusé. Lignes
  38, 78, 80 et 91 : chemin du fichier.
- `pending/j42_enroll.sh:27` demande à Albert de poser `J35PRB` : étape à supprimer. Lignes 21, 54, 105-106, 117, 127 :
  chemin et texte.
- Les deux scripts fixent les sha256 des binaires : prendre un **nouveau dossier de binaires et de nouveaux scripts**, sans
  retoucher ceux de J42. Un script neuf demande le go d'Albert.
- Service systemd en cours d'écriture par ailleurs (non commité au 2026-12-21) : `driver/linux/service/sepd-boot.sh:56` exige
  aussi le texte d'épinglage, et 28, 76, 78 le chemin `/etc/sepd/passcode`. `pending/install_sepd_service.sh:39` recopie ces
  variables. Après migration, réinstaller le service avec les nouveaux binaires, sinon il refusera de démarrer.
- `pending/j35_*.sh` à `j41_*.sh` : historiques, ne pas toucher.
- Tests : `sepd/tests/enroll.rs:87-94`, `sks-setenv/tests/j42.rs:14-20`.
- Documents : `sepd_serve.md` §10.2 et §10.3, `native_enroll_j42.md` §4, §8 et §9, `native_keybag_passcode.md` §5,
  `handoff.md`, `ETAT.md`.

### 1.5 Ce qui remplace l'épinglage

L'épinglage donne deux garanties : le vrai mot de passe d'Albert ne peut jamais partir vers le SEP, et toute trame
incohérente est refusée avant l'envoi. Proposition, sans nouveau paramètre de module :

- **26 à 32 : rien ne change**, toujours `J35PRB`.
- **33, enrôlement** : le premier `create_keybag` accepté doit avoir la bonne forme. Sa valeur devient la référence de la
  session. `change_lock_state` et les deux `verify_secret` doivent lui être identiques, à l'écriture **et** à l'envoi. La
  référence ne peut être posée qu'une fois par chargement du module.
- **34, service** : une seule trame porte le passcode. Le noyau contrôle la forme, l'uid, la session et l'ordre. **Il ne peut
  plus savoir si la valeur est la bonne** : c'est la seule perte réelle.

Une règle à deux valeurs, partagée entre noyau et outils, suffit : « épinglé à J35PRB » ou « égal à cette référence ».

Compensations pour le niveau 34 :

1. **Lien entre le secret et son enrôlement.** `sepd enroll` tire un identifiant public aléatoire de 16 octets, écrit dans le
   fichier passcode et dans le MANIFEST. `sepd serve` refuse s'ils diffèrent. **Ne pas mettre le sha256 du passcode dans le
   MANIFEST** : 6 caractères se retrouvent en quelques minutes à partir d'un sha256.
2. **Jamais de nouvel essai automatique.** Un refus est noté sur disque et `sepd serve` ne repart plus sans geste humain.
   Raison : Apple documente que le Secure Enclave impose lui-même les délais après des mots de passe faux (PUBLIC, « Passcodes
   and passwords », Apple Platform Security). L'effet sur notre keybag natif est INCONNU.
3. **Un secret que personne ne tape.** `sepd` le tire lui-même. Le vrai mot de passe d'Albert n'entre donc jamais dans la
   chaîne, ce qui conserve la première garantie par construction.

---

## 2. Obtenir le secret au démarrage

### 2.1 Fait à vérifier d'abord : qui lit la phrase LUKS ?

VU dans le dépôt :
- `daemon_plan.md:409` : la phrase est saisie à chaque boot, GRUB lit `/boot` dans le LUKS ;
- `j2_runbook.md:21` : l'initramfs contient la clé LUKS `/cryptkey.bin` ;
- `tools/tethered_boot.sh:22-25` : `rd.luks.key=…=/cryptkey.bin`, repris du `grub.cfg` d'une sauvegarde.

DÉDUIT : GRUB reçoit la phrase, puis systemd rouvre la racine avec le fichier de clé. La phrase n'arrive jamais à Linux.
L'état actuel du Mac est INCONNU ICI : il a été restauré plusieurs fois depuis.

### 2.2 Les quatre voies

| voie | ce que dit la doc publique | ce qui dépend du Mac | avis |
|---|---|---|---|
| **A. Cache keyring de systemd-cryptsetup** | Une phrase **saisie** est mise dans le keyring utilisateur de root, sous le nom `cryptsetup`, pendant 2,5 min (`crypttab(5)` `password-cache=`, `pam_systemd_loadkey(8)`). Un fichier de clé est essayé avant et évite la saisie (`systemd-cryptsetup(8)`). Un service système a un keyring privé par défaut : il faut `KeyringMode=inherit` ou `shared` (`systemd.exec(5)`). | Phrase saisie dans GRUB ou dans l'initramfs ? Hook `sd-encrypt` ou `encrypt` ? `sepd` démarre-t-il avant 2,5 min ? | **Non.** Sans objet si GRUB lit la phrase. Sinon, fragile, et donne la phrase entière à `sepd`. |
| **B. Credential systemd** | `LoadCredential=` copie un fichier vers un emplacement lisible par le seul service, en mémoire non échangeable si possible. `LoadCredentialEncrypted=` chiffre avec le TPM2 ou avec `/var/lib/systemd/credential.secret` (`systemd.exec(5)`, `systemd-creds(1)`). | TPM2 visible ? Unité `sepd` installée ? (en cours d'écriture) | **Transport, pas source.** Sans TPM2, la clé serait sur la même racine que le secret : aucun gain. Option de confort plus tard. |
| **C. Hook d'initramfs** | `sd-encrypt` lance systemd-cryptsetup dans l'initramfs ; `encrypt` appelle cryptsetup directement (fichiers de `mkinitcpio` lus sur le PC). | Hooks en place, emplacement de `/boot`, présence de `/cryptkey.bin` | **Non.** Même problème si GRUB lit la phrase, et une erreur peut empêcher le démarrage. Ne jamais mettre de secret dans un initramfs rangé hors du LUKS. |
| **D. Fichier aléatoire root 0600 sur la racine chiffrée** | Droits Unix ordinaires ; protection disque éteint = LUKS. | Racine bien sur LUKS ? Instantanés et sauvegardes qui copient ce dossier ? | **Oui.** Le plus simple : `load_passcode` sait déjà le lire. |

Limite de D : un programme qui est déjà root sur la machine allumée lit le fichier. Mais root peut aussi remplacer `sepd` ou
lire la mémoire au démarrage suivant ; A et C ne l'arrêtent pas non plus, ils réduisent seulement le temps d'exposition.

### 2.3 Commandes en lecture seule pour Albert, sur le Mac

Elles n'affichent ni phrase, ni clé, ni passcode. Ne pas les remplacer par `keyctl print`, `keyctl pipe`, `cat` d'un
fichier de clé ou `cat /proc/keys` : ce dernier montre la longueur de la phrase.

```bash
# 1. La racine est-elle sur LUKS, et /boot est-il dedans ?
lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINTS
findmnt -no SOURCE,TARGET /        ; findmnt -no SOURCE,TARGET /boot

# 2. Qui ouvre la racine ? (des chemins de fichiers, pas leur contenu)
tr ' ' '\n' < /proc/cmdline | grep -E '^(rd\.)?luks|^cryptdevice|^cryptkey'
grep -E '^(HOOKS|FILES)=' /etc/mkinitcpio.conf ; grep -hE '^(HOOKS|FILES)=' /etc/mkinitcpio.conf.d/*.conf
sudo awk '!/^#/ && NF {print $1, $3, $4}' /etc/crypttab
sudo lsinitcpio -l /boot/initramfs-linux-asahi.img | grep -iE 'crypt.*\.(bin|key)|crypttab|systemd-cryptsetup'
sudo grep -c cryptomount /boot/grub/grub.cfg

# 3. La phrase passe-t-elle par le cache ? (dans les 2,5 min après le démarrage ; ne dit que présent ou absent)
sudo keyctl search @u user cryptsetup >/dev/null 2>&1 && echo présent || echo absent

# 4. Coût du test d'une phrase par LUKS (paramètres seulement ; mettre la partition LUKS vue en 1)
sudo cryptsetup luksDump /dev/PARTITION | grep -E '^Version|PBKDF|Time cost|Memory|Threads|Iterations'

# 5. TPM2, version de systemd
systemctl --version | head -1 ; systemd-creds has-tpm2

# 6. Droits et copies possibles du dossier
sudo stat -c '%U %a %n' /etc/sepd/passcode /var/lib/sepd-enroll
sudo btrfs subvolume list / | awk '{print $NF}'
```

Lecture : une ligne `rd.luks.key` ou un fichier de clé dans l'initramfs, avec « absent » au point 3, confirme que A et C
n'ont pas la phrase. « absent » seul ne prouve rien, le délai peut être passé. Pour D, seuls les points 1 et 6 comptent.

---

## 3. Dérivation : chiffres, danger, choix

### 3.1 Entropie réelle

Il y a 94 caractères ASCII imprimables sans l'espace. `94^6 ≈ 6,9 × 10^11`, soit **39,3 bits** au maximum, si chaque
caractère est tiré uniformément. Avec lettres et chiffres seuls : 35,7 bits.

- **Hors ligne contre une fonction rapide, c'est faible** : à 10^10 essais par seconde (ordre de grandeur supposé, non
  mesuré), tout est parcouru en 70 s environ. D'où l'interdiction de tout sha256 du passcode, déjà appliquée par `sks_setenv`.
- **À travers le SEP, chaque essai passe par le SEP de ce Mac.** Apple décrit des mots de passe liés à l'identifiant de
  l'appareil et des délais imposés par le Secure Enclave (PUBLIC). Que cela vaille pour notre keybag est DÉDUIT.

### 3.2 Un passcode dérivé qui fuit teste-t-il des phrases LUKS ? Oui

Soit `P = 6 caractères tirés de KDF(phrase, sel)`. Celui qui possède `P` et le sel essaie une phrase, calcule, compare. Une
mauvaise phrase ne passe qu'une fois sur `6,9 × 10^11`.

| entropie de la phrase | phrases restantes après le filtre |
|---|---|
| 39 bits ou moins | en pratique, une seule : la bonne |
| 60 bits | environ 1,7 million, à finir contre LUKS |
| 80 bits | environ 1,8 × 10^12, à finir contre LUKS |

Le danger se découpe ainsi :

- **L'attaquant a déjà l'en-tête LUKS** : il pouvait déjà tester hors ligne. La fuite n'aide que si notre KDF coûte moins
  cher par essai que celle de LUKS.
- **Il n'a pas le disque** (log, trace, sauvegarde partielle) : la fuite lui donne un test qu'il n'avait pas. C'est le vrai
  recul, et ce projet a déjà laissé fuir un passcode : les requêtes de J41 l'écrivaient en clair (`native_enroll_j42.md` §4).
- **Le sel est secret, aléatoire, sur la racine chiffrée** : le test devient impossible sans lui. Mais on a alors un secret
  aléatoire dans un fichier, donc exactement la voie D, avec la phrase en plus dans la chaîne.

Une KDF lente renchérit chaque essai mais ne supprime pas le test. **Un passcode plus long non plus** : il filtre mieux les
mauvaises phrases, donc il confirme mieux la bonne.

### 3.3 Comparaison

| critère | dérivé de la phrase | aléatoire indépendant |
|---|---|---|
| saisie en plus | aucune, si la phrase arrive à Linux | aucune |
| fuite du passcode | permet de tester la phrase LUKS | n'apprend rien sur la phrase |
| root sur machine allumée | pas de fichier à lire, mais secret visible au démarrage | fichier lisible |
| disque éteint volé | protégé par LUKS | protégé par LUKS |
| changement de phrase LUKS | casse le passcode, donc nouvel enrôlement | sans effet |
| plusieurs phrases ou clés LUKS | seule la phrase d'origine marche | sans effet |
| perte du fichier | rien à perdre, sauf le sel | nouvel enrôlement |
| effet sur le démarrage du Mac | touche au déverrouillage du disque | aucun |

Le seul avantage réel de la dérivation est l'absence de fichier au repos. Il ne compense pas le reste. **Choix : aléatoire.**

Tirage : `getrandom`, puis rejet des octets hors du plus grand multiple de 94, pour ne pas biaiser. Fichier créé en 0600 avec
`O_EXCL`, écrit sur disque avant tout contact avec le SEP, jamais affiché.

À revoir si un jour le SEP garde un vrai secret (KeePass, `keepass_sep_plan.md`) : le fichier permet au service d'ouvrir le
keybag sans doigt, à chaque boot. La dérivation aurait le même défaut, puisqu'elle ouvrirait aussi le keybag toute seule.

### 3.4 Autres longueurs : NON TESTÉES, pas impossibles

**VU dans le code : de 5 à 8 octets, aucune trame ne change de taille**, car le champ est complété à 8. Cela nuance
`native_enroll_j42.md` §4, qui dit qu'une autre longueur décale les champs : c'est vrai au-delà de 8 seulement. Seuls les
`verify_secret` et `check_native_passcode` imposent 6 chez nous.

**Expérience proposée.** Chaîne de J35 (`create_keybag` → `copy` → `make_system` → `change_lock_state` → `verify_secret`
0x7c), nouveau niveau noyau, **valeurs de test publiques épinglées**. Comme J35 : copie du store, aucun SAVE acquitté, aucun
doigt, capteur non utilisé. Un run et un reboot par longueur.

Chaque run présente deux secrets, dans cet ordre :
1. le bon secret avec **seul son dernier octet changé** : on attend −5 ;
2. le bon secret : on attend 0. J35 à J39 montrent un SAVE juste après ce succès, donc l'arrêt du pilote à ce moment est normal.

| ordre | longueur | trames |
|---|---|---|
| L1 | 8 imprimables | taille inchangée |
| L2 | 16 imprimables | create 0x80, change_lock_state 0x7c, verify 0x84 (calcul, à contrôler) |
| L3 | 32 imprimables | create 0x90, change_lock_state 0x8c, verify 0x94 (idem) |
| L4 | 32 octets quelconques | idem ; teste la contrainte ASCII |

| résultat | lecture |
|---|---|
| faux −5, bon 0 | longueur acceptée et entièrement comparée |
| **faux 0** | le SEP ignore la fin du secret : longueur inutile |
| `create_keybag` refusé | longueur ou forme refusée à la création |
| bon −5 | création acceptée mais secret non reconnu : à analyser |
| silence ou arrêt avant le 2e secret | rien de conclu |

Commencer par L1 : son échec n'interdit pas L2, car les trames diffèrent. Un succès ne couvre ni `device_state_transition` ni
le `verify_secret` 0x8c à cette longueur : il faudrait encore un enrôlement complet et un reboot.

**À faire seulement si le keybag doit un jour protéger un vrai secret.** La migration n'en a pas besoin.

### 3.5 Changer de passcode sans ré-enrôler : pas exclu

Le dossier retient « `change_secret` rend −13 ». VU (`native_keybag_passcode.md` §4) : J27 a présenté un ancien secret vide,
J28 un ancien secret **différent** de celui de la création. **Le bon ancien secret n'a jamais été présenté.** Un essai sur un
keybag neuf de test trancherait. S'il réussit, il faudra encore prouver que le keybag se ré-exporte, se recharge, et que le
gabarit reste lié. En attendant, on garde la règle « nouveau passcode = nouvel enrôlement ».

---

## 4. Migration

**Point de non-retour : étape 6, pendant la sauvegarde de la catacombe système (`0x37(−1)`).** Avant, l'ancien enrôlement
reste probablement utilisable (DÉDUIT, JAMAIS TESTÉ, §7.3). Après, le SEP a scellé un nouvel état et l'ancien dossier est probablement refusé (DÉDUIT, JAMAIS TESTÉ).

| # | étape | Mac ? | qui | retour arrière |
|---|---|---|---|---|
| 0 | **J42b réussi avec `J35PRB`**, au moins deux boots | oui | Albert : go, reboot, doigt | sans objet |
| 1 | Commandes du §2.3, points 1 et 6 au minimum | oui, lecture seule | Albert | rien n'est modifié |
| 2 | Code des §1.1 à §1.3 et tests hors matériel : secrets différents entre trames refusés, 26 à 32 toujours épinglés, caviardage intact à 33, aucun passcode dans les sorties | non | agent | git |
| 3 | Binaires dans un nouveau dossier, nouveaux scripts, `--selftest` | build seulement | agent | l'ancien dossier `~/kbuild/j42` reste intact |
| 4 | Service systemd désactivé s'il est installé, puis **nouveau module avec l'ANCIEN enrôlement et `J35PRB`** (`--passcode /etc/sepd/passcode`) : prouve le code sans changer de secret | oui, 1er run | Albert : go, reboot, doigt | reprendre les scripts et binaires J42 |
| 5 | Mettre de côté `/var/lib/sepd-enroll` par renommage. **Ne pas toucher `/var/lib/sepd-epoch`** | oui | Albert | renommer dans l'autre sens |
| 6 | `sepd enroll` : tire le secret, l'écrit, crée le keybag, 7 poses environ, MANIFEST en dernier | oui, 1er run | Albert : go, reboot avant, doigt | avant `0x37(−1)` : revenir à 5. Après : voir ci-dessous |
| 7 | Reboot, `sepd serve`, `sepctl verify` : bon doigt accepté, autre doigt refusé | oui | Albert : reboot, doigt | voir ci-dessous |
| 8 | Refaire 7 après un second reboot | oui | Albert | voir ci-dessous |
| 9 | Effacer l'ancien dossier, `/etc/sepd/passcode` et les anciens logs J41 ; mettre à jour les documents | oui | Albert, agent pour les documents | aucun après effacement |

L'enrôlement lié à l'étape 4 n'a pas d'identifiant commun avec son fichier passcode : `sepd serve` doit accepter l'ancien
format de MANIFEST, seulement quand `--passcode` est donné explicitement.

**Retour arrière après l'étape 6** : pas de restauration de fichiers, mais un **nouvel enrôlement**, avec un nouveau secret ou
avec `J35PRB` et les binaires J42. Coût : un reboot, un doigt. Ré-enrôler sur une catacombe déjà scellée a marché une fois
(VU n=1, J42a run n°3). Remettre une ancienne copie de `/var/lib/sepd-epoch` est interdit : désynchronisation du SEP, donc DFU.

Lecture d'un échec à l'étape 7 :
- refus du `device_state_transition` alors que l'étape 4 passait : le secret ou son rechargement est en cause. S'arrêter, ne
  pas réessayer en boucle ;
- refus du `0x6d` : la catacombe ou la fraîcheur, pas le passcode ;
- `NoMatch` : le gabarit, pas le passcode (`native_enroll_j42.md` §7).

En cas d'échec complet, Touch ID est indisponible mais Linux démarre et le mot de passe marche : cette migration ne touche ni
à LUKS, ni à GRUB, ni à l'initramfs.

Le dossier d'enrôlement, copié dans un instantané ou une sauvegarde, emporte le secret avec le keybag. Ce couple devrait être
inutile sans le SEP de ce Mac (DÉDUIT). Le point 6 du §2.3 dit si ces copies existent.

---

## 5. Questions pour Albert

1. **D'accord pour un secret tiré au hasard, sans lien avec ta phrase LUKS ?** Tu ne tapes rien de plus et tu n'as jamais à le
   connaître. S'il se perd, tu réenregistres ton doigt.
2. **Quand ?** Conseil : après un J42b réussi. Il faudra deux premiers lancements avec ton accord, quelques redémarrages et une
   nouvelle série de poses.

Le reste (forme du contrôle, emplacement, tirage) est technique et tranché ici.

---

## 6. Sources publiques

- Pages de manuel systemd 262 lues sur le PC : `crypttab(5)`, `systemd-cryptsetup(8)`, `systemd-cryptsetup-generator(8)`,
  `systemd-ask-password(1)`, `systemd.exec(5)`, `systemd-creds(1)`, `pam_systemd_loadkey(8)`. La version du Mac peut différer.
- systemd, `src/shared/ask-password-api.c` et `src/cryptsetup/cryptsetup.c` : keyring utilisateur, nom `cryptsetup`, délai de
  2,5 min. Le second fichier n'a été lu qu'en partie.
- GRUB, `cryptomount` : phrase demandée par GRUB ; la page ne mentionne aucune transmission au système démarré.
- mkinitcpio : `/usr/lib/initcpio/install/sd-encrypt` et `hooks/encrypt` du PC.
- Apple Platform Security, « Passcodes and passwords ».

---

## 7. J44 : ce qui est codé, et l'ordre des essais (2026-12-23)

### 7.1 Écarts avec le plan

- Le nouvel enrôlement va dans **`/var/lib/sepd-enroll-j44`**. L'ancien dossier et `/etc/sepd/passcode` ne bougent pas.
- Noyau, 33 : la référence est le `create_keybag` de la session (`expected_pass`) ; 34 : forme seule. 26 à 32 inchangés.
  Requêtes et début de A12 effacés à la fin de la chaîne ; restent les copies de pile et une chaîne arrêtée avant `verify_secret`.
- `sepd enroll` tire toujours le secret, sans option `--passcode`. MANIFEST v2 avec `passcode_id` ; v1 servi avec `--passcode` explicite.
- Passcode refusé par le SEP : `sks_setenv` sort en 3, `sepd serve` écrit `passcode-refused` et ne repart plus. Le marqueur
  peut manquer si `sepd` est coupé entre le refus et cette écriture.
- **Fuite corrigée** : `sks_setenv` écrivait le passcode en clair, ligne « voie identité : account », pendant J42a. Seule la
  valeur de test a fui. Ne jamais donner le vrai secret à un `sks_setenv` d'avant J44.

### 7.2 Ordre des essais. Chaque ligne : service coupé avant, reboot avant, go d'Albert la première fois

| # | essai | doigt | ce que ça prouve |
|---|---|---|---|
| E0 | sur le Mac, lire `file=` et `len=` du journal d'époque, rangs 212 à 223 | non | les SAVE d'un enrôlement touchent les mêmes fichiers que ceux d'un login |
| A | `pending/j44_serve.sh ancien` : nouveaux binaires, enrôlement actuel | oui | le code neuf marche sans changer de secret |
| E1 | `pending/j44_enroll.sh` **sans poser le doigt** : fin de fenêtre, `0x0b`, pas de MANIFEST ; reboot, `j44_serve.sh ancien` | non, puis oui | l'enrôlement actuel survit à un enrôlement interrompu |
| B | `pending/j44_enroll.sh` avec le doigt | oui | point de non-retour franchi |
| C | reboot, `pending/j44_serve.sh nouveau`, deux démarrages | oui | rechargement du nouveau secret ; ensuite seulement, le service au boot |

`sepd-boot.sh`, `sepd_go.sh` et l'installeur ne sont **pas** adaptés à j44 : à faire après C, sinon ils refuseront de démarrer.

### 7.3 Échec à mi-chemin : l'enrôlement actuel reste-t-il utilisable ?

Aucun cas VU d'un ancien enrôlement qui matche encore après un enrôlement interrompu. Rien n'est prouvé impossible.

| coupure | ancien utilisable | statut |
|---|---|---|
| avant tout SAVE | très probable | DÉDUIT, époque intacte (J42a n° 1) |
| après les SAVE du login, pendant les poses, après `0x37(1000)` | probable | DÉDUIT ; doute principal : un 2e keybag uid 1000 dans la même époque, JAMAIS TESTÉ. E1 tranche, sauf les poses |
| pendant `0x37(−1)` | inconnu | JAMAIS TESTÉ |
| après `0x37(−1)`, même sans MANIFEST | probablement non | DÉDUIT ; ré-enrôler |
| coupure de courant pendant un SAVE | refus du service | décision humaine, `store_persistant.md` §4 |

Ré-enrôler sur une époque qui scelle déjà notre catacombe a marché une fois (J42a n° 2 puis n° 3). Linux et le mot de passe ne
dépendent d'aucune de ces étapes. Après B, `sepd.service` doit rester désactivé : le service actuel enverrait l'ancienne catacombe.

## 8. Code dérivé de la phrase du disque (2026-12-25, concept, rien de codé)

But : ne plus ranger le passcode du keybag sur le disque. La phrase est saisie sous Linux, dans l'initramfs, puis dérivée.

- VU, 1er essai du 2026-12-24 (`pending/luks_phrase_initramfs.sh`) : saisie réussie, disque ouvert, clé `cryptsetup` absente du trousseau à 64 s.
- VU : l'horloge saute d'environ 44 jours au switch-root, 7 s après la saisie. La RTC rend une heure de 1970 au démarrage.
- Lu dans le noyau (`security/keys/key.c`) : l'expiration d'une clé se compte en heure réelle. Le saut suffit donc à expliquer
  l'absence, DÉDUIT : l'expiration elle-même n'est pas encore observée. La sonde du 2e essai doit trancher.

Conception :
1. Lire la phrase dans l'initramfs, avant le saut. La clé garde toutes les saisies, erreurs comprises : prendre la dernière.
2. argon2id au moins aussi coûteux que LUKS, sel aléatoire. Puis deux valeurs par HKDF : le code, et un contrôle.
3. Contrôle différent : rien n'est envoyé au SEP, pour ne pas consommer un essai.
4. Remise à `sepd` par une clé séparée sans expiration, retirée après lecture. Survie au switch-root à mesurer.
5. Un échec ne bloque jamais le démarrage : Touch ID est indisponible, sans repli sur un fichier.
6. Aucun fichier de clé dans une image de démarrage hors du disque chiffré.

Limites : changer la phrase oblige à réenrôler ; une disposition clavier différente donne une autre phrase ; un démarrage non chiffré
se piège plus facilement avec la machine en main. Pour KeePass, cela aide mais ne remplace pas X2 (`keepass_sep_plan.md` §0).
