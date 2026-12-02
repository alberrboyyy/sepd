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
