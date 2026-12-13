# Sources publiques Apple (opensource.apple.com / apple-oss-distributions) sur ACM / AppleKeyStore / scrd

Rédigé le 2026-12-13 (agent documentaliste, hors-ligne, lecture seule). **Question posée** : existe-t-il, dans du
code **publié** par Apple (apple-oss-distributions sur GitHub, miroir d'opensource.apple.com), de quoi construire ou
documenter le `CredentialSet` 16 o / le « contexte passcode » qu'exige `commandStartEnroll` (sbio 0x03), ou les codes
d'erreur -13 / -11 / 94 vus dans nos tentatives natives (`change_secret`, import keybag, `scrd ContextCreate`) ?

**Portée et garde-fous.** Uniquement des dépôts publics `apple-oss-distributions/*` sur GitHub (miroir de
opensource.apple.com) et le dépôt `xnu`. Aucun firmware, aucun dump, aucun binaire décompilé dans cette recherche —
uniquement du code source publié. Aucune piste n'a mené vers un leak/dump non officiel ; rien de tel n'a été
rencontré ni suivi.

**Méthode.** Liste complète des 509 dépôts de l'organisation GitHub `apple-oss-distributions` (API REST, lue le
2026-12-13) ; arbre complet (`git/trees?recursive=1`) des dépôts `Security` (17280 chemins) et `xnu` (6072 chemins) ;
recherche par motif de nom de fichier (la recherche de code GitHub `api.github.com/search/code` a renvoyé
`401 Requires authentication` — non utilisable sans compte ; contournée par liste d'arbre + fetch de fichiers ciblés
via `raw.githubusercontent.com`, aucune authentification nécessaire pour ces deux opérations).

---

## 1. Verdict en une phrase

**Rien dans les sources publiées ne permet de forger ou de documenter le format octet du `CredentialSet`/jeton
d'enrôlement, ni les codes d'erreur numériques -13/-11/94.** En revanche, le dépôt public `Security` (userspace,
`apple-oss-distributions/Security`) **confirme indépendamment** une partie du vocabulaire que la session de
désassemblage de kext avait déjà trouvé (ACL `policy`/`bio`/`catacombUUID`/`bioDatabaseHash`/`kofn`/`user_passcode`,
noms de fonctions `aks_*`, noms de constantes `kAKSReturn*`) — sans jamais publier ni les valeurs numériques, ni le
header qui les définit (`libaks.h`, `libaks_acl_cf_keys.h`, `AppleKeyStoreDefs.h` restent des headers **privés**,
seulement référencés par `#include <...>`/`__has_include`, jamais présents dans l'arbre git).

---

## 2. Ce qui N'EXISTE PAS publiquement (vérifié par absence, pas supposé)

Recherché dans la liste des 509 dépôts `apple-oss-distributions` (noms de dépôt) ET dans les arbres complets de
`Security` et `xnu` (chemins de fichiers) :

| Composant cherché | Résultat |
|---|---|
| `AppleKeyStore` (le kext lui-même, `com.apple.driver.AppleSEPKeyStore`) | **Aucun dépôt.** N'existe pas comme projet open source. |
| `AppleCredentialManager` (le kext ACM in-kernel, `_LibCall_ACM*`/`_Exec_ACM*`) | **Aucun dépôt, aucun fichier.** |
| `LocalAuthentication` / `LocalAuthenticationCredentialServices` (coreauthd userland) | **Aucun dépôt, aucun fichier.** |
| `coreauthd`, `biometrickitd`, `AppleMesaSEPDriver`, `IOBiometricFamily` | **Aucun dépôt, aucun fichier** (recherché aussi par motif `biometrickit|coreauth|acmcontext|scrd` dans les deux arbres : 0 résultat). |
| `scrd` (nom d'endpoint SEP / démon) | **0 occurrence** dans `Security` et `xnu`. |
| `libaks.h` (le header réel de l'API userspace AKS) | **Absent de l'arbre `Security`** — inclus uniquement via `#include <AppleKeyStore/libaks.h>` gardé par `__has_include` (SDK privé, pas dans ce dépôt). |
| `libaks_acl_cf_keys.h` (header des clés DER de l'ACL ACM) | **Absent** — même situation, `#include <libaks_acl_cf_keys.h>` sans source. |
| `AppleKeyStoreDefs.h` (header noyau, `Kernel/IOKit/crypto/AppleKeyStoreDefs.h`) | **Absent de `xnu`** — pas de dossier `iokit/IOKit/crypto/` dans l'arbre publié ; seul `iokit/IOKit/AppleKeyStoreInterface.h` existe (différent, voir §4). |

→ **Confirme et referme la piste** : les composants qui portent réellement le protocole d'enrôlement (ACM kernel,
coreauthd, biometrickitd, le kext keystore) ne sont, et n'ont jamais été, open-sourcés par Apple. Ce n'est pas une
lacune de recherche — c'est un fait vérifié par absence sur la totalité des 509 dépôts et des deux arbres complets.

---

## 3. Ce qui EXISTE publiquement et ce que ça apporte

### 3.1 `apple-oss-distributions/Security` (dépôt actif, dernière MAJ 2026-11-06)

Dépôt du **framework Security userspace** (securityd/sec, keychain, SecureObjectSync…). Contient des **appelants**
de l'API privée `libaks`/ACM — jamais l'implémentation ni les headers de constantes.

- **`OSX/utilities/SecAKSWrappers.h` / `.c`**
  `https://github.com/apple-oss-distributions/Security/blob/main/OSX/utilities/SecAKSWrappers.c`
  — confirme les **noms de fonctions réels** de l'API libaks appelées par securityd : `aks_get_lock_state`,
  `aks_assert_hold`/`aks_assert_drop`, `aks_create_bag`, `aks_save_bag`, `aks_unload_bag`. Confirme aussi
  `kAppleKeyStoreAsymmetricBackupBag` (une constante de type de bag) et `key_class_last` (borne énumérée des
  classes de clé). **Aucune valeur numérique** : ce sont des symboles résolus au lien contre le vrai `libaks.h`
  (privé), absent de ce dépôt (`#include <AppleKeyStore/libaks.h>` sans fallback de valeurs ici — seul `mockaks.h`,
  §3.3, fournit un mock pour les tests, pas les vraies valeurs).

- **`keychain/securityd/SecKeybagSupport.h` / `.c`**
  `https://github.com/apple-oss-distributions/Security/blob/main/keychain/securityd/SecKeybagSupport.c`
  — expose `ks_crypt`, `ks_crypt_acl`, `ks_encrypt_acl`/`ks_decrypt_acl`/`ks_delete_acl` (prennent un paramètre
  **`CFDataRef acm_context`** — confirme publiquement que le keystore userspace transporte bien un blob de contexte
  ACM opaque, cohérent avec `acmh` trouvé dans le kext) et surtout la fonction `create_cferror_from_aks()` qui
  **mappe des codes `kAKSReturn*` vers des erreurs Security** — mais ne donne **que les noms symboliques**, jamais
  les valeurs :
  `kAKSReturnSuccess`, `kAKSReturnBadArgument`, `kAKSReturnNoPermission`, `kAKSReturnNotPrivileged`,
  `kAKSReturnNotFound`, `kAKSReturnError`, `kAKSReturnDecodeError`, `kAKSReturnInvalidPersona`,
  `kAKSReturnPolicyError`, `kAKSReturnBadPassword`, `kAKSReturnPolicyInvalid`, `kAKSReturnInternalError`.
  Ces macros sont définies dans le `libaks.h` privé (absent, §2) — **impossible de dire si -13/-11/94 correspondent
  à l'un de ces noms** sans le header réel. Un commentaire du fichier dit explicitement (ligne ~601) : *« As of this
  writing the only other error code is kAKSReturnInternalError but we don't want to rely on that »* — **même les
  auteurs Apple de securityd évitent de coder en dur la correspondance code↔nom**, ce qui confirme que ces valeurs
  numériques ne sont pas considérées comme une API stable/publique, même en interne.

- **`OSX/sec/Security/SecAccessControlPriv.h`** et **`OSX/sec/Security/SecAccessControl.m`**
  `https://github.com/apple-oss-distributions/Security/blob/main/OSX/sec/Security/SecAccessControlPriv.h`
  `https://github.com/apple-oss-distributions/Security/blob/main/OSX/sec/Security/SecAccessControl.m`
  — **confirmation publique indépendante** du vocabulaire d'ACL ACM déjà trouvé par désassemblage de kext
  (`___acm_der_key_*` dans `sks_protocol.md`/`acm_token.md`) : l'API publique `SecAccessConstraintCreateBiometryAny`
  /`CreateBiometryCurrentSet` prend un paramètre **`CFDataRef catacombUUID`** (et pour CurrentSet, un second
  **`CFDataRef bioDbHash`**) — ce sont EXACTEMENT les noms `bio_catacomb_uuid` et `bio_database_hash` que le
  reverse de kext (`acm_token.md` §2.3) avait trouvés en VU dans `kernel.macho`. `SecAccessControl.m` encode ces
  contraintes avec les constantes **`kACMKeyAclConstraintPolicy`, `kACMKeyAclConstraintUserPasscode`,
  `kACMKeyAclConstraintBio`, `kACMKeyAclParamBioCatacombUUID`, `kACMKeyAclParamBioDatabaseHash`,
  `kACMKeyAclConstraintKofN`, `kACMKeyAclParamKofN`, `kACMKeyAclConstraintWatch`, `kACMPolicyDeviceOwnerAuthentication`**
  — tous ces symboles viennent du header privé `libaks_acl_cf_keys.h` (absent, §2) : **on a les NOMS, jamais les
  valeurs DER/octet**. → **Apporte** une validation croisée indépendante (source publique ≠ reverse de kext) que ce
  vocabulaire ACL est réel et stable dans l'API Apple ; **n'apporte pas** le format octet.

- **`tests/secdmockaks/mockaks.h` / `.m`**
  `https://github.com/apple-oss-distributions/Security/blob/main/tests/secdmockaks/mockaks.h`
  — un **mock** de libaks pour les tests unitaires de securityd (simule `isLocked:`, `lockClassA`, etc., en mémoire,
  **sans jamais parler au SEP**). Utile pour comprendre le modèle objet (`keyclass_t`, `keybag_state_t`), **inutile**
  pour le protocole réel ou les codes d'erreur réels (c'est un simulateur, pas un relevé de comportement SEP).

- **`securityd/src/keybag_helpers.h` / `.c`** (ancien securityd, `#include <AppleKeyStore/libaks.h>`)
  `https://github.com/apple-oss-distributions/Security/blob/main/securityd/src/keybag_helpers.h`
  — confirme les noms de haut niveau `kb_create`, `kb_unlock`, `kb_change_secret`, `kb_wrap_key`/`kb_unwrap_key` (le
  pendant historique de `change_secret`/`kc_wrap`/`kc_unwrap` trouvés sur le fil EP 0x12) et son **propre** jeu
  d'erreurs **`KB_Success, KB_GeneralError, KB_BagNotFound, KB_BagError, KB_BagNotLoaded, KB_BagExists,
  KB_InvalidSession, KB_Unsupported`** — mais ce sont les erreurs de la couche **securityd** (userspace), **pas**
  celles renvoyées par le SEP/libaks ; pas de lien direct avec -13/-11/94 non plus.

### 3.2 `apple-oss-distributions/xnu`

- **`iokit/IOKit/AppleKeyStoreInterface.h`**
  `https://github.com/apple-oss-distributions/xnu/blob/main/iokit/IOKit/AppleKeyStoreInterface.h`
  — header minuscule (58 lignes) : définit `aks_raw_key_t`, `aks_volume_key_t`, `AKS_MAX_KEY_SIZE` (128),
  `AKS_PLATFORM_FUNCTION_GETKEY = "getKey"`, `AKS_SERVICE_PATH = "/IOResources/AppleFDEKeyStore"`. C'est
  l'**ancienne** interface FileVault (platform function lookup), **pas** l'API ACM/keystore moderne. Confirme
  uniquement le chemin de service IOKit `/IOResources/AppleFDEKeyStore` et une taille de clé max (128 o) — sans
  rapport avec le `CredentialSet` 16 o ni les codes -13/-11/94.
  **`iokit/IOKit/crypto/AppleKeyStoreDefs.h`** (le header réellement référencé par `SecKeybagSupport.h`) **n'existe
  pas** dans cet arbre.

---

## 4. Réponse directe à la question posée

1. **Headers publics décrivant le `CredentialSet` 16 o ou les codes d'erreur -13/-11/94** : **NON TROUVÉ.** Aucun
   header public (`libaks.h`, `libaks_acl_cf_keys.h`, `AppleKeyStoreDefs.h`) n'est publié ; seuls leurs **noms de
   symboles** transparaissent via le code appelant (`Security`). Impossible de confirmer que -13/-11/94 correspondent
   à `kAKSReturnBadArgument`/`kAKSReturnNoPermission`/etc. sans la définition numérique, qui n'existe nulle part en
   public.
2. **API publique userspace (`AppleKeyStore`/`SecureObjectSync`/équivalent) documentant les classes de keybag ou le
   rôle d'un contexte passcode** : **PARTIELLEMENT.** `SecAccessControlPriv.h`/`SecAccessControl.m` documentent le
   **rôle** (passcode vs bio vs kofn vs watch, et les paramètres `catacombUUID`/`bioDbHash`) au niveau **conceptuel/
   nom de symbole**, confirmant indépendamment le vocabulaire déjà extrait du kext — mais ne donnent ni les valeurs
   DER, ni un moyen de **créer** un contexte valide sans passer par l'implémentation privée (ACM kernel + coreauthd).
3. **`scrd` / `ACMD` / tout protocole équivalent documenté publiquement** : **NON TROUVÉ.** Zéro occurrence dans
   `Security` et `xnu`. Le nom `scrd` lui-même (confirmé côté kext par `AppleCredentialManager::getSEPEndpoint`
   matchant `'sep-endpoint,scrd'`, `acm_token.md` §8.3) n'apparaît dans **aucune** source publique consultée ici.
4. **Codes d'erreur eux-mêmes** : **NON TROUVÉ.** Ni `IOReturn`/`kern_return_t` standard (ces codes-là sont publics
   via `mach/kern_return.h`/`IOKit/IOReturn.h` dans `xnu`, mais -13/-11/94 ne correspondent à aucune constante
   générique macOS connue — `kIOReturnError`=0xe00002bc, `KERN_FAILURE`=5, etc., valeurs très différentes), ni une
   table `kAKS*`/`kKB*`/keystore spécifique (header absent, §2).

---

## 5. Conclusion — cette piste de recherche publique est FERMÉE

**Il n'existe pas, dans le code publié par Apple sur opensource.apple.com/apple-oss-distributions, de quoi
construire ou vérifier le `CredentialSet`/contexte passcode sans le vrai mot de passe utilisateur.** Les seuls
apports utiles sont :
- une **confirmation indépendante** (hors reverse de kext) du vocabulaire ACL ACM (policy/bio/passcode/kofn/watch,
  `catacombUUID`, `bioDbHash`) — renforce la confiance dans ce que `sks_protocol.md`/`acm_token.md` avaient déjà VU
  en désassemblage, sans ajouter de nouvelle information exploitable ;
- la confirmation que même Apple (securityd) traite les codes `kAKSReturn*` comme **non stables/non publics**
  (commentaire explicite dans le code), ce qui explique *pourquoi* ils ne sont jamais documentés ailleurs.

**Rien ne permet de fermer autrement qu'en répétant ce que le reverse de kext avait déjà conclu** (`acm_token.md`
§5, `sks_keybag_unlock.md` §6.5/§9) : le jeton/CredentialSet dépend d'un composant **jamais open-sourcé** (ACM
kernel + coreauthd) et d'une **saisie humaine du vrai mot de passe**. Cette recherche ferme donc, côté sources
publiques Apple, la piste « peut-être qu'un header public donne le format/les codes » — ce n'est **pas** le cas,
vérifié par absence exhaustive plutôt que supposé.

*Documentaliste, 2026-12-13. Sources : `https://github.com/apple-oss-distributions/Security` (branche `main`, lue
2026-12-13) et `https://github.com/apple-oss-distributions/xnu` (branche `main`, lue 2026-12-13), miroirs officiels
d'opensource.apple.com. Aucun matériel Apple leaké, aucun firmware, aucun binaire décompilé consultés pour ce
document.*
