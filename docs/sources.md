# sources.md — faits publics utiles (un fait = un énoncé + source exacte + date de lecture)

> Séparé de nos traces. Ici **seulement** ce qui est établi par une source publique autorisée.
> Nos observations (traces/kext) vont dans `docs/journal.md`, `docs/messages.md`, `docs/public_linux_state.md` (§trace/kext).

## Guide « Apple Platform Security » (support.apple.com) — page « Secure Enclave »
URL : `https://support.apple.com/guide/security/secure-enclave-sec59b0b31ff/web` — lu le **2026-11-18**.
Source autorisée par Albert le 2026-11-18 (document de conception public, ni leak ni firmware).

- Le Secure Enclave (A12/S4 et +) est **apparié à un « Secure Storage Component »** matériel pour le stockage
  d'entropie. (Verbatim : « the Secure Enclave is paired with a Secure Storage Component for entropy storage. »)
- SEP ↔ Secure Storage Component : **protocole chiffré+authentifié à accès exclusif**, sur un **bus I2C dédié**
  accessible uniquement par le SEP.
- **Toutes les clés de chiffrement des données utilisateur sont enracinées dans l'entropie du stockage NV du Secure
  Enclave** (« rooted in entropy stored in the Secure Enclave nonvolatile storage »).
- Services **anti-rejeu** du stockage NV = **révocation aux « anti-replay boundaries »** : changement de code,
  on/off/reset de Face/Touch/Optic ID, ajout/retrait biométrie, ajout/retrait carte Apple Pay, EACS. **Le boot n'y
  figure pas.**
- Counter lockbox = salt 128 bits + verifier 128 bits + **compteur 8 bits** + max tentatives → **anti-brute-force de
  code**, pas un compteur de version xART.
- Memory Protection Engine (RAM volatile) : **clé de protection mémoire éphémère régénérée au démarrage** +
  « anti-replay value » par bloc, arbre d'intégrité en SRAM dédiée. (Concerne la RAM, pas le xART persistant.)
- Le guide **n'emploie pas** « xART », « boot nonce », « monotonic counter », et **ne dit pas** que l'état NV périme
  à chaque boot → **ne tranche pas explicitement** compteur-de-version vs nonce-par-boot pour le stockage persistant.

Exploité en détail dans `docs/public_linux_state.md` §H–L (2026-11-18 après-midi).

## Chat communauté Asahi (#asahi-dev, OFTC/Matrix) — TÉMOIGNAGES, non vérifiés par nous
> Logs publics. Ce sont des dires de membres, PAS de la doc officielle : à traiter comme **hypothèse crédible**
> (personnes qui connaissent le hardware), jamais `vérifié`. Cohérents entre eux et avec notre empirique.

### Brick SEP : récupérable vs définitif (2026-11-19, réponse à une question générique d'Albert)
- **« Michael Reeves »** : il existe un Secure Element **séparé du SEP**, nom **« Stockholm »** (comparé à une
  carte à puce Java), qui stocke **une partie de l'état anti-rejeu du SEP**. Le toucher **DIRECTEMENT** → même
  un DFU peut ne pas réparer (**brick définitif possible**). En passant **seulement par le SEP** → « should be
  fine but still risky ». [témoignage] → c'est la voie irréversible que les docs publiques ne nommaient pas ;
  on n'a aucun accès direct au Stockholm, on ne parle qu'au SEP. Voir mémoire `stockholm-se-brick-definitif`.
  > Verbatim (texte exact, fautes incluses) : « If you mess with the "Stockholm"SE (not to be confused with SEP,
  > it's a seperate chip like those in a Java card) which stores some of SEP's anti-replay state, it's possible
  > even DFU can't help fix it. So don't mess with it directly, if you only talk to it through SEP it should be
  > fine but still risky »
- **« chaos_princess »** : casse **volontairement** le gigalocker de façon « réaliste » sur une machine
  sacrificielle (mac mini) ; ça tue une install macOS ou **toutes** (recoveryOS + boot picker comptent comme
  « install macOS »), selon l'action. **« my mac mini is still alive »** après ces essais → la classe
  « gigalocker cassé » (= notre activité SERVE_GL/voie C) est **récupérable** par DFU. [témoignage]
  Question posée (« toujours DFU-récupérable, ou déjà un brick définitif ? ») : réponse en attente au 2026-11-19.
  > Verbatim (texte exact, fautes incluses) : « i have deliberately broke gigalocker in "realistic" ways on a
  > sacrificial machine and it either kills one macos install, or all macos installs depending on what exactly
  > you do. (recoveryos and boot picker count as "macos install") » ; « my mac mini is still alive :P » ;
  > « what'cha trying to do? » ; « right »

## Guide hyperviseur m1n1 (asahilinux.org/docs/sw/m1n1-hypervisor/) — lu le 2026-11-28
Doc publique Asahi (source autorisée). Verbatim entre « ».

- **Invité = kernelcache Mach-O**, pas un volume disque booté : « You can run either a development kernel obtained
  from Apple … or use the stock kernel found in a macOS install. » Le kernelcache est récupéré depuis
  `/System/Volumes/Preboot/[UUID]/boot/[hash]/System/Library/Caches/com.apple.kernelcaches/`, puis extrait en Mach-O
  (`img4tool -e`), et passé à `run_guest.py`.
- **Cibles supportées** : « Currently supported targets are: macOS 13.5 (M1 and M2 series) [;] macOS 14.8.3 (M1-M3 series) ».
  Raison : « As Apple make no ABI compatibility guarantees across versions, we cannot and will not support every single
  macOS version either as reverse engineering targets or as guests of the hypervisor. » (Pas de cible figée pour M4+.)
  → t6001 = M1 Max (M1 series) ⇒ cible 13.5 = la bonne.
- **Comment fournir le 13.5** : on **installe une seconde copie de macOS** dans un volume APFS dédié
  (`diskutil apfs addVolume …`) — recommandé plutôt que surcharger l'install principale, car surcharger
  « makes it difficult to target specific macOS versions without constantly having to DFU restore the entire machine ».
  Récupérer l'installeur : `softwareupdate --fetch-full-installer --full-installer-version 13.5`, **ou** (« Apple does
  not keep macOS installers on the CDN indefinitely ») un **InstallAssistant.pkg archivé** — la doc donne un lien
  archive.org pour « 13.5 Ventura ».
- **Installer m1n1 comme boot object** du volume 13.5 : `bputil -nkcas` (Permissive), `csrutil disable`,
  `kmutil configure-boot -c build/m1n1.bin --raw --entry-point 2048 --lowest-virtual-address 0 -v /Volumes/macOSTest`.
  (⚠️ `bputil`/`csrutil`/`kmutil`/`nvram` = ligne rouge CLAUDE.md : **Albert**, à la main.)
- **ABI instable** : « m1n1's ABI is not stable … It is expected that you will always chainload a build of m1n1 from
  the working tree before attempting to use the hypervisor » (`chainload.py build/m1n1.macho`).
- **SPTM/TXM** (M4/M5 seulement) : « Make sure to use the exact version you have installed on your Mac because the
  kernel will otherwise panic or hang during boot. » → ne s'applique PAS au M1 Max (pas de SPTM en 13.5 sur M1).

## m1n1 code — run_guest.py / hv/__init__.py (clone local, lu le 2026-11-28)
Code public (source autorisée). Décrit comment l'invité est chargé.
- `run_guest.py` : l'argument `payload` est un **Mach-O** (le kernelcache) → `hv.load_macho()` (ligne 159).
- `hv.load_raw()` (`hv/__init__.py:1849-1905`) : lit `self.u.adt["chosen"]["memory-map"].SEPFW` et `.TrustCache`
  **de l'hôte vivant** (ADT de l'iBoot sélectionné), **copie le blob SEPFW de l'hôte** dans la RAM invité
  (`p.memcpy8(... sepfw_start, sepfw_length)`, l.1887-1888) et repointe l'ADT invité dessus (l.1898-1899).
  → **L'invité parle au SEPFW que l'iBoot du boot object sélectionné a chargé** (firmware OS-paired du volume booté),
  pas à un SEPFW fourni séparément. L'ADT invité est dérivé de l'ADT hôte.

## Asahi « Platform introduction » (asahilinux.org/docs/platform/introduction/) — lu le 2026-11-28
Doc publique Asahi. Verbatim entre « ».
- **Firmware OS-paired + firmware system-global** : « each installed OS also brings along with it a large subset of
  system firmware running on coprocessors, as well as the OS loader. This makes it easier to maintain backwards
  compatibility with older OSes; conversely, it also means the firmware ABI for these coprocessors has no stability
  guarantees whatsoever. » Stockage : NOR = « System-global firmware » + « System-global storage (iSC) » incluant
  « Boot policies (Preboot) » et « **SEP secure storage (xARTS)** » ; Preboot (NVMe) = « OS-paired firmware » +
  « **SEP firmware blob** ». → le **blob SEPFW est OS-paired** (par install), mais le **xART (secure storage) est
  system-global** (une seule copie par machine).
- **Versions** : « We expect users wishing to run open OSes to run system firmware corresponding to macOS 12.1 or
  later … (though **they may have older versions of macOS itself installed**). » → cohabitation OS ancien / firmware
  récent explicitement envisagée.
- **SEP au boot** : « The SEP is used during the boot process, but is put to sleep before the OS kernel is booted.
  The OS must re-load the SEP firmware and re-bootstrap it … (the encrypted firmware blob is provided in a memory
  region to the OS by iBoot). »
- **Install hors-ligne** : Reduced Security « allows … any Apple-signed OS version to be installed. **No phoning home
  is required** to install an OS in this mode » ; Permissive « No phoning home is required ». 1TR requis pour installer
  un noyau custom (fuOS).
- **IPSW publics** : « Apple provides all current and past versions of complete system images (firmware and macOS) on
  a well-known, unauthenticated HTTPS CDN ». (Redistribution du firmware : non autorisée par Apple, mais CDN public.)
- **NON TROUVÉ dans ces pages** : aucune mention qu'un firmware system-global 27.x **refuse** d'installer/booter un OS
  OS-paired 13.5 ; aucune mention de l'anti-rollback **du SEP** vs version du blob SEPFW OS-paired ; aucune règle
  « installeur refuse un macOS plus ancien que le firmware courant ». ⇒ interaction 13.5-sur-firmware-27.x = **non
  tranchée par les sources publiques lues**.

### Faisabilité de Touch ID sous Linux (2026-11-19)
Témoins = **membres du board Asahi** (gouvernance, page asahilinux.org/community « Governance ») : chaos_princess
= Sasha Finkelstein ; **James Calligeros** (dev SEP/Apple Silicon). Haute autorité, mais toujours « témoignage ».
- **James Calligeros** : « It's been looked at and is **definitely possible**, it's just not high on anyone's
  priority list and is **extremely involved**. Tracing SEP is excruciatingly slow which makes it a **massive
  time sink**, and as mentioned if you **break gigalocker you earn yourself a dfu restore**. » [témoignage]
  → Retenu : (1) Touch ID sous Linux est **faisable** (confirmé par un expert SEP du board) ; (2) **regardé mais
  pas priorisé** → terrain largement ouvert, pas de duplication d'un effort fini ; (3) **tracer le SEP est LE
  time-sink** (valide la priorité « filtrer le tracer par endpoint » du CLAUDE.md) ; (4) **casser le gigalocker
  = DFU restore** (recoupe chaos_princess + Michael : classe through-SEP = récupérable, pas de brick définitif).

## Boot macOS sous HV m1n1 — panic « rootvp not authenticated » (lu le 2026-12-05)

### xnu bsd_init.c (apple-oss-distributions, tag xnu-8796.141.3 = Darwin 22.6.0 / macOS 13.7.x)
Source : https://raw.githubusercontent.com/apple-oss-distributions/xnu/xnu-8796.141.3/bsd/kern/bsd_init.c
- La panic `panic("rootvp not authenticated after mounting")` (dans `bsd_init()`, après `set_rootvnode()`)
  est gardée par : `if (!bsd_rooted_ramdisk()) { boolean_t require_rootauth = FALSE; ... require_rootauth =
  !imageboot_desired(); if (require_rootauth) { int autherr = VNOP_IOCTL(rootvnode, FSIOC_KERNEL_ROOTAUTH, ...);
  if (autherr) panic("rootvp not authenticated after mounting"); } }`.
- Donc sur Apple Silicon macOS, l'auth du root est **exigée sauf si** (a) le root est un ramdisk (`bsd_rooted_ramdisk()`,
  boot-arg `rd=md0`) **ou** (b) `imageboot_desired()` est vrai. **Aucun boot-arg ne met directement `require_rootauth=FALSE`.**
- `CSR_ALLOW_UNAUTHENTICATED_ROOT`, `authenticated-root`, `apfs_get_root_hash` **n'apparaissent pas** dans cette garde ;
  la seule décision est le code de retour du ioctl `FSIOC_KERNEL_ROOTAUTH` (implémenté dans APFS, closed-source).

### xnu imageboot.c (même tag)
Source : https://raw.githubusercontent.com/apple-oss-distributions/xnu/xnu-8796.141.3/bsd/kern/imageboot.c
- `imageboot_desired()` renvoie vrai **seulement** si un des boot-args `rp0` / `arp0` (si `CONFIG_IMAGEBOOT_IMG4`) /
  `rp` / `IMAGEBOOT_ROOT_ARG` (root-dmg) / `IMAGEBOOT_AUTHROOT_ARG` (auth-root-dmg) est présent **ET** sa valeur commence
  par `file://` (`imageboot_format_is_valid` vs `kIBFilePrefix = "file://"`).
- ⇒ contourner la garde par boot-arg impose de **rerouter le root vers une image disque** (dmg `file://…`) ou un ramdisk,
  pas de « désactiver l'auth » du volume APFS réel. Pour booter le vrai root APFS sans panic, il faut que le volume soit
  **non scellé** (SSV/authenticated-root désactivé dans sa LocalPolicy).

### Asahi doc « m1n1 hypervisor » (asahilinux.org/docs/sw/m1n1-hypervisor/, lu le 2026-12-05)
- Préparation du volume cible (section « Installing m1n1 as the macOS kernel ») : depuis **1TR**, « downgrade the security
  model for that APFS volume to allow running unsigned code » via **`bputil -nkcas <volume-UUID>`** ; « Running `bputil`
  resets SIP, so explicitly disable it by running `csrutil disable` » ; verbose via `nvram boot-args=-v` ; m1n1 installé
  comme boot object custom par `kmutil configure-boot ... -c build/m1n1.bin --raw --entry-point 2048 --lowest-virtual-address 0`.
  Recommande un **second volume APFS** (« Don't make this a system role »).
- Noyau cible (section « Retrieving a kernel ») : copier le `kernelcache` depuis
  `/System/Volumes/Preboot/[UUID]/boot/[hash]/System/Library/Caches/com.apple.kernelcaches/`, puis extraire le Mach-O
  (`img4tool -ep out.im4p kernelcache` puis `img4tool -eo kernelcache.macho out.im4p`).
- Versions supportées : macOS **13.5** (M1/M2) et **14.8.3** (M1–M3).

### bputil (man page Xcode, keith.github.io/xcode-man-pages/bputil.1.html, lu le 2026-12-05)
- `-s --disable-ssv` = désactive l'« intégrité Signed System Volume » (**= authenticated-root / SSV**) ; `-n` = Permissive
  Security (recrée la LocalPolicy à zéro) ; `-k` = kexts tiers ; `-c` = désactive CTRR ; `-a` = lève la restriction boot-args.
  ⇒ dans `bputil -nkcas`, c'est le **`-s`** qui désactive l'auth du root exigée par la garde xnu ci-dessus.

### m1n1 proxyclient (clone local, lu le 2026-12-05) — chemin NON-SPTM (macOS 13.x)
- `run_guest.py` sans `--sptm` → `hv.load_macho()` → `hv.load_raw()` (`hv/__init__.py` l.1849+) : **réutilise l'ADT `/chosen`
  de l'hôte vivant** (l'iBoot qui a chargé m1n1) ; recopie TrustCache/SEPFW de l'hôte et repointe l'ADT invité dessus
  (l.1850-1905). **Le chemin non-SPTM ne touche NI `lp-sip0` NI `manifest-properties.love` (LocalPolicy)** ; ces
  reconstructions n'existent que dans le chemin **SPTM** (`load_macos_sptm`, l.2210-2239, pour M4/SPTM).
  ⇒ Sous HV 13.x, l'état SSV / le root-hash forwardé vus par le noyau invité **viennent de la LocalPolicy du volume dont
  l'iBoot a booté m1n1** — pas d'un réglage posé par run_guest. `--strip-node` (run_guest) retire des *nœuds* ADT par
  sous-chaîne, pas une *propriété* comme un root-hash → pas un levier propre.

### NON TROUVÉ dans les sources publiques lues
- Aucun post/issue/chat public nommant la panic exacte `rootvp not authenticated ... @bsd_init.c` sous HV m1n1
  (moteurs bloqués par challenge anti-bot le 2026-12-05 ; recherche non concluante, pas « absent »).
- Aucune option de run_guest.py / m1n1 documentée pour désactiver l'auth du root volume côté HV.

## apple-oss-distributions (GitHub, miroir opensource.apple.com) — ACM / AppleKeyStore / scrd (lu le 2026-12-13)
Détail complet dans `docs/acm_public_sources.md`. Source autorisée (code open source Apple publié).
- **Aucun dépôt public** pour `AppleKeyStore` (le kext), `AppleCredentialManager` (ACM kernel), `coreauthd`,
  `biometrickitd`, `LocalAuthenticationCredentialServices` — vérifié par absence sur les 509 dépôts de l'organisation
  et les arbres complets de `Security` (17280 fichiers) et `xnu` (6072 fichiers). 0 occurrence de « scrd » dans les deux.
- Les headers privés qui porteraient le format/les codes d'erreur (`libaks.h`, `libaks_acl_cf_keys.h`,
  `Kernel/IOKit/crypto/AppleKeyStoreDefs.h`) sont **absents** de l'arbre `Security`/`xnu` — seulement référencés via
  `#include <...>`/`__has_include` par du code qui, lui, est public (`OSX/utilities/SecAKSWrappers.c`,
  `keychain/securityd/SecKeybagSupport.c`, `apple-oss-distributions/Security`).
- **Confirmation publique indépendante** (hors reverse de kext) du vocabulaire ACL ACM : `SecAccessControlPriv.h` +
  `SecAccessControl.m` (`apple-oss-distributions/Security`, `OSX/sec/Security/`) exposent `CFDataRef catacombUUID` et
  `CFDataRef bioDbHash` comme paramètres publics de `SecAccessConstraintCreateBiometryAny`/`...CurrentSet`, et les
  constantes `kACMKeyAclConstraintPolicy/UserPasscode/Bio/KofN/Watch`, `kACMKeyAclParamBioCatacombUUID/BioDatabaseHash` —
  mêmes noms que `bio_catacomb_uuid`/`bio_database_hash` trouvés en VU dans `kernel.macho` (`acm_token.md` §2.3).
  **Seulement les noms de symboles, jamais les valeurs DER/octet.**
- `SecKeybagSupport.c` : noms des codes `kAKSReturnSuccess/BadArgument/NoPermission/NotPrivileged/NotFound/Error/
  DecodeError/InvalidPersona/PolicyError/BadPassword/PolicyInvalid/InternalError` — **aucune valeur numérique**
  publiée (header privé). Un commentaire du fichier source dit explicitement ne pas vouloir s'appuyer sur ces codes
  même en interne chez Apple. → **impossible de relier -13/-11/94 (nos traces) à un nom connu depuis une source
  publique.**
- **Verdict** : cette piste (chercher un header public donnant le format du `CredentialSet` ou les codes d'erreur)
  est **fermée** — vérifiée par absence exhaustive, pas supposée.

## Revenir au boot macOS natif quand m1n1 est l'objet de boot (lu le 2026-12-16)
Question : Albert a posé m1n1 comme objet de boot de « Macintosh HD » via `kmutil configure-boot ... -c m1n1.macho`
et veut rebooter le VRAI macOS natif, puis éventuellement remettre m1n1.

- **m1n1 user guide** (asahilinux.org/docs/sw/m1n1-user-guide/) :
  - Install stage 1 : `kmutil configure-boot -c m1n1-stage1.bin --raw --entry-point 2048 --lowest-virtual-address 0 -v <OS volume>`
    (forme Mach-O `-c m1n1-stage1.macho` « not recommended »). L'install « is intended to run from **1TR** ».
  - **Aucune procédure de retrait/revert dédiée.** Seule mention : repasser en **Full Security via `csrutil enable`
    (choisir full security) DÉSINSTALLE m1n1** (section backdoor proxy mode). Donc Full Security retire l'objet de boot custom.
  - Pas de boot/chainload macOS par défaut ni après timeout documenté : le fallback de m1n1 est le **proxy mode**
    (pas un boot de macOS natif) ; son « timeout » ne concerne que ses propres payloads.
- **m1n1 hypervisor** (asahilinux.org/docs/sw/m1n1-hypervisor/) : m1n1 ne « chaîne » PAS vers macOS natif — il boote
  XNU comme **invité de son hyperviseur** via `run_guest.py <kernelcache.macho>`. `chainload.py build/m1n1.macho` sert
  à resynchroniser l'ABI, pas à lancer macOS. Recommande un **second volume APFS** pour éviter de poser l'objet de boot
  sur l'install principale. Aucune étape de revert donnée.
- **Asahi platform security** (asahilinux.org/docs/platform/security/) : chaque container APFS a une Boot Policy
  enrôlée dans le SEP ; **1TR** (One True Recovery) ne s'obtient qu'à froid (maintien power → Options) + credentials
  Machine Owner, et la démotion en Permissive Security ne se fait **que depuis 1TR**. Depuis macOS 12, **1TR ouvre le
  snapshot recoveryOS APPAIRÉ du container blessé**, qui **doit rester signé Apple même en Permissive** → le recoveryOS
  boote donc indépendamment de l'objet de boot custom posé sur le volume OS. Pas de procédure de revert détaillée
  (renvoie à open-os-interop / #asahi).
- **Apple support startup options** (support.apple.com/en-us/HT201255) : recoveryOS = maintenir le bouton power au
  démarrage → relâcher à l'écran des options → icône « Options ». L'écran d'options liste les disques de démarrage.
- **Apple Startup Security Utility** (support.apple.com/guide/mac-help/mchl768f7291) : dans Recovery, Utilitaires →
  Utilitaire de sécurité au démarrage → choisir le système → Politique de sécurité → **Full Security / Reduced Security**.
  Full Security = « only your current OS, or signed OS software Apple currently trusts, can run ». Pas de mention de
  bputil/kmutil (outil graphique uniquement).
- **NON TROUVÉ publiquement** : aucune source ne donne la commande exacte `kmutil configure-boot` pour **réinstaller
  le kernelcache macOS** comme objet de boot (restauration), ni ne confirme que l'Utilitaire de disque de démarrage de
  recoveryOS suffit à écraser un objet de boot custom. Le mécanisme documenté pour retirer m1n1 = **repasser en Full
  Security depuis 1TR** (graphique Startup Security Utility, ou `bputil` côté man page Xcode déjà noté l.155-158).

### Complément bputil + Startup Security Utility (lu le 2026-12-16)
- **bputil man page** (keith.github.io/xcode-man-pages/bputil.1.html) :
  - `-f` **Full Security** = « restores the default state with no security downgrades », **aucune exigence
    d'environnement de boot** (peut théoriquement se lancer hors 1TR). Vérifie en ligne au moment install/upgrade.
  - `-g` **Reduced** (signé seulement, versions non-dernières), `-n` **Permissive** (non-signé autorisé) ;
    `-g`/`-n` **recréent la LocalPolicy from scratch**. `-k`(kexts)/`-c`(CTRR)/`-a`(boot-args)/`-s`(SSV) =
    downgrades qui exigent **1TR + recoveryOS appairé** ; `-c`/`-a`/`-s` rétrogradent auto en Permissive.
    `-nkcas` = simple combinaison de ces flags (chacun applique son effet). `-s` impossible si FileVault ON.
  - Auth : **username+password d'un user ayant accès à la clé de signature** (`-u`/`-p` ou prompt). `-v` choisit
    le volume group. **Aucune mention d'effacement de données ni de Touch ID.**
- **Apple Startup Security Utility** (support.apple.com/guide/mac-help/mchl768f7291/mac) : la GUI n'offre que
  **Full** et **Reduced** (PAS Permissive). Étapes : Options→disque→admin+mdp ; si FileVault, Unlock+mdp ;
  Security Policy→niveau→OK→re-auth admin→Restart (effet au redémarrage seulement). **Aucune mention
  d'effacement de données ni de ré-enrôlement Touch ID** sur la page.
- **NON TROUVÉ publiquement** : (1) qu'un changement de politique de boot **bumpe l'xART par lui-même** —
  rien ne le dit ni ne l'infirme ; (2) une commande `kmutil configure-boot` pour **re-pointer le kernelcache
  macOS** comme objet de boot (le mécanisme documenté reste Full Security qui « désinstalle m1n1 »).

### m1n1 public : gigalocker en LECTURE SEULE, pas de writer (lu le 2026-12-19)
- **Fait** : le code public m1n1 ne sait que **LIRE** le fichier gigalocker `.gl` ; il n'existe **aucun writer**.
  - `m1n1/rust/src/apfs.rs:162` `const VOL_ROLE_XART: u16 = 0x100;` ; `:330` filtre sur ce rôle ; `:378`
    `rust_read_gigalocker(...)` (+ `:394` `rust_free_gigalocker`). Seule opération : parse RO du conteneur APFS pour
    localiser et renvoyer le blob brut.
  - `m1n1/proxyclient/m1n1/proxyutils.py:428` `get_gigalocker()` → `proxy.read_gigalocker(...)` (op lecture).
  - `m1n1/proxyclient/m1n1/hw/sep.py` (169 lignes) : gère **uniquement** le boot ROM (GET_STATUS/BOOT_TZ0/BOOT_IMG4/
    SET_SHMEM) et la découverte d'endpoints (EP 0xFD). **Aucun** code xART/gigalocker/SAVE/nonce.
- **Conséquence** : un write-back vers le `.gl` (réécrire un blob scellé que macOS relira) n'a **aucun outil public**
  et exige soit une transaction APFS en écriture (à réimplémenter : CoW + checksums fletcher64 + object-map/
  checkpoint), soit un overwrite in-place non validé. Détaillé dans `docs/xart_save_writeback.md`.
- **Date de lecture** : 2026-12-19. Séparé de nos traces : ceci est du code public, pas un comportement observé du SEP.
