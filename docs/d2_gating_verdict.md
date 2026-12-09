# D2 — Le SEP exige-t-il un déverrouillage par passcode après reboot AVANT un match Touch ID ?

2026-12-09 — reverseur (Opus 4.8, capstone, **hors-ligne, lecture seule**). But : trancher le risque structurant
de J31 — un match biométrique natif « sans passcode » est-il muré par une politique SEP de type « passcode-after-boot »
(biometric-after-boot, BAA) ? **Protocole / politique uniquement. Aucune clé, aucun secret, aucun passcode, aucun
credential extrait. Aucun code Apple copié.**

**Sources.** `source: kext` = `macos/kernel.macho` (fileset build 13.7.8, kexts 27.2.1 ; bundles
`com.apple.driver.AppleMesaSEPDriver`, `com.apple.iokit.IOBiometricFamily`, `com.apple.driver.AppleSEPKeyStore`,
`com.apple.driver.AppleCredentialManager`). `source: trace` = captures hyperviseur (C3/C8/C11 en 13.5 ;
`20261206-012002_hv-13_7_8-newacct-keybag-enroll` = ENR/F2 en 13.7.8). **Convention** : **VU** = lu au désassemblage
(adresse/symbole/immédiat/registre) ou dans la trace (octets) ; **hypothèse** = interprété ; **INCONNU** = non tranché
par ces sources. **Rien ici n'est `vérifié`** au sens matériel sauf mention reprise de `verification_status.md`.

Réf. : `sbio_match.md` §3, `sbio_match_trace.md` §A-E, `kext_sepmanager.md` §6/§D2, `hypotheses.md` §K1/§SKS-1/(c),
`biometrickit_protocol.md` §A, `sks_keybag_unlock.md` §8, `native_passcode_fv.md`, `pivot_match_macos.md`.

---

## Question

Après un reboot (et avant toute saisie de passcode sur ce boot), le **SEP** refuse-t-il de valider un match
biométrique (opcode `0x09`, verdict) ou de rendre l'effet d'un match (ouverture keybag), tant qu'un déverrouillage
par passcode n'a pas eu lieu ? Autrement dit : la « BAA » (Touch ID refusé après reboot jusqu'au code) est-elle une
**politique interne au SEP** (donc un mur pour un match natif sans passcode) ou une simple **abstention de l'AP** (macOS) ?

---

## Ce qui est VÉRIFIÉ (trace) vs VU (kext) vs HYPOTHÈSE

### VÉRIFIÉ / VU trace (comportement observé sur le fil)

1. **L'état de verrouillage est annoncé par le SEP → AP** via la notification `< EP=0x08 TAG=0x01`
   (DATA = userID, u16 `lockState` = TYPE + PARAM·0x100). C'est une **notification SEP→AP**, pas un calcul AP.
   `source: trace` (C1/C3/C11) + `source: kext` (`sendLockStateToClients(lock_state_data_v1_t)` @`0xfffffe00097a56c0`).
   Le sous-point « un `<01` à chaque verrouillage » = **`vérifié`** (24/24, `verification_status.md`).
2. **Valeurs observées** (C11, uid 0x1f5) : **`0x0015` au boot**, `0x0011` avant login, **`0x0228` 3/3 juste après une
   saisie de mot de passe** (login + unlock-pwd), `0x0209/0x0208` verrou/déverrou en session bio-autorisée, `0x0045`
   après trop d'échecs. `source: trace` (C11 L558/L851/L5980 ; C3). Le `0x0228` tombe **1 ms après** la réponse SKS
   `< EP=0x12` (L850/L851) → la transition est pilotée par une réponse **du SEP** (EP 0x12), pas par l'AP.
3. **Un unlock-par-touch réel** (écran verrouillé → doigt, APRÈS le passcode du boot) = **EP 0x08 pur**
   (`0x23 → 0x06 → 0x65 → 0x07 → 0x28 → 0x09 → 0x1f → 0x22 …`), **sans armement `0x27`/`0x25`**, keybag verrouillé
   avant, **ouvert par le succès**. `source: trace` (ENR L8103, F2 L5075 ; 3/3 + C3 13.5).
4. **AUCUN cas capturé** d'un match-par-touch **réussi comme premier déverrouillage après boot** (avant tout passcode).
   À l'état `0x0015`, **0 requête `0x09`** n'est jamais émise. `source: trace` (support = 0 ; `hypotheses.md` §SKS-1).
   → macOS **s'abstient** d'offrir Touch ID tant que le code n'a pas été saisi.

### VU kext (statique, `source: kext`)

5. **Le gate du match est côté AP, en amont de tout envoi SEP.** `checkAutoMatchConditions(bool)`
   (@`0xfffffe000979221c`) et `checkAutoMatchLockoutConditions()` (@`0xfffffe0009791998`) lisent le `lockState`
   (via `CachedUserContext::getLockState` @`0xfffffe000a447044`) et appellent `IOBiometricService::
   isAtLeastOneWithoutBioLockout` (@`0xfffffe000a4496f4`). **VU décisif** : cette fonction itère les contextes
   utilisateur et teste le **bit 2 du u16 `lockState`** stocké à `[ctx+0x18]` (`ldrh w15,[x14,#0x18] ; tbnz w15,#2`
   @`0xfffffe000a4497ac-b0`), avec le champ « a des gabarits » à `[ctx+0x10]` (`ldrh w14,[x14,#0x10]`). Si bio
   bloquée → **bail-out** : le kext **n'arme pas** (`0x27`/`0x25`) et **n'envoie jamais `0x09`** ; il renvoie un
   `noMatchReason` local au client (`messageMesaClients`), **sans aucun `sepTransact`**. → l'absence de `0x09`
   à l'état `0x0015` s'explique **entièrement côté AP**.
6. **Le match armé transporte un AuthToken destiné au SEP — et il existe une variante « bypass biolockout ».**
   `commandStartMatch(match_init_v1_t*, ulong)` (@`0xfffffe0009790d8c`) choisit, selon `_matchFlags` (`[x19,#0x1d70]`),
   l'armement `0x27` (inLen **0x3c**, @`0x9790f88`) **ou** `0x25` (inLen **0x44**, @`0x9791088`) vers le SEP. Les
   asserts (strings VU) exposent **deux** structures d'autorisation portant chacune un jeton :
   `'!extEnroll->auth.tokenLength || (extEnroll->auth.tokenLength == 16)'`, `'extEnroll->auth.tokenLength <= 32'`,
   et **`'!noLockout->auth.tokenLength || (noLockout->auth.tokenLength == 16)'`**, `'noLockout->auth.tokenLength <= 32'`.
   Le `match_init_v1_t` porte aussi un `acmContext` (`'matchInit && matchInit->data.acmContext.length …'`). → la
   variante **`noLockout`** = l'option cliente **`BKOptionMatchAuthTokenToBypassPasscodeBiolockout`**
   (`biometrickit_protocol.md` §A.2/§A.4) : un **AuthToken de 16 o (≤32)**, **dérivé d'une saisie de code**, est
   **transmis au SEP dans l'armement** pour **lever** le blocage bio. `source: kext` (strings + flot).
7. **La lock-state SKS est détenue par le SEP ; l'AP l'interroge.** Le jeu de commandes SEP (table
   `performSpecificCommandGated`, strings VU) inclut **`cmd_get_sks_lock_state_in_v1_t`** (l'AP **lit** l'état du SEP)
   et **`cmd_force_biolockout_in_v1_t`** (forçage). `forceBioLockout`/`forceBioLockoutSpecific` (@`0xfffffe00097a572c`,
   @`0xfffffe000a44b38c`) sont des commandes **vers** le SEP. L'ACM in-kernel réagit à l'état keybag du SEP
   (`ACMKeybagKernelService::_onLockStateChanged` @`0xfffffe00092d9b60`, `checkInitialLockStateOnce`
   @`0xfffffe00092da8ac`). → la source de vérité de `lockState` (dont bit 2 = blocage bio) est **le SEP**.
8. **`passcodeValidated(lock_state_data_v1_t)`** (@`0xfffffe000a455740`) est un **stub vide** (`bti c ; ret`) dans ce
   binaire : l'AP ne « décide » pas le déblocage ; il le **reçoit** du SEP via la notification `lockState`. `source: kext`.

### HYPOTHÈSE / NON TRANCHÉ

9. **Sémantique des bits** du `lockState` (bit 0 = keybag verrouillé, bit 1 = blocage code, **bit 2 = blocage bio**,
   bit 5 = code validé) : **déduite des noms des fonctions qui les testent** (`isAtLeastOneWithoutBioLockout`,
   `isAtLeastOneWithoutPasscodeLockout`, `passcodeValidated`). Fortement corroborée par le comportement (0x0015 boot →
   0x0228 après code), mais **hypothèse** (`verification_status.md` la classe `hypothèse`).
10. **Le SEP refuse-t-il un `0x09` injecté à l'état `0x0015` ?** — **NON TRANCHÉ.** Le kext ne contient **aucun** chemin
    où `0x09` part en blocage bio (l'AP s'abstient), donc **rien à lire côté refus-SEP**. Support trace = 0 (jamais
    envoyé ni refusé ni accepté). `hypotheses.md` §SKS-1 liste les 3 issues possibles (SEP refuse / SEP accepte sans
    effet / SEP accepte et débloque) : seule une écriture SBIO `0x09` à `0x0015` tranche.

---

## Condition SEP exacte (reconstruite — forme, pas secret)

- Le SEP tient, **par utilisateur**, une `lockState` (u16) répliquée côté AP à `CachedUserContext+0x18` (champ
  « a des gabarits » à `+0x10`). **VU.**
- **À chaque boot/reboot, bit 2 (blocage bio) est posé** (`0x0015` = bits 0+2+4). **VU trace.**
- Il n'est **effacé que par une validation de code** (observé : `0x0228` = bits 3/5/9, 1 ms après une réponse EP 0x12
  du SEP). **VU trace.** Aucune notification observée ne lève le bit 2 **sans** passage par le SEP (EP 0x12).
- **Deux leviers protocolaires** mènent à « bio autorisée » pour l'uid cible :
  1. **Validation de passcode** (chemin macOS = `fv_unwrap_vek` 0x41 / credential ACM → EP 0x12) qui fait passer la
     `lockState` à l'état bio-autorisé ; **puis** le match `0x09` nu suffit (c'est ce qu'on voit en trace).
  2. **AuthToken `noLockout`** (16 o, ≤32) **porté dans l'armement `0x27`/`0x25`** et **validé par le SEP**
     (`BKOptionMatchAuthTokenToBypassPasscodeBiolockout`), **lui-même dérivé d'une saisie de code**. **VU.**
- Dans les **deux** cas, le déblocage repose sur une **preuve de code validée par le SEP** (soit en amont via EP 0x12,
  soit en ligne via le jeton `noLockout`). **VU (les deux leviers existent) / hypothèse (le SEP applique le gate au
  `0x09`).**

---

## VERDICT : MUR PROBABLE (non prouvé matériel) — nuancé selon la route

**Pour le pivot « MATCH-sous-macOS » (gabarit enrôlé sous macOS, lié au keybag utilisateur macOS avec passcode) :
MUR PROBABLE.** Quatre indices protocolaires **convergents** (points 1,2,6,7) montrent que le blocage-bio-après-reboot
est un **état SEP-autoritaire** et que son déblocage est **couplé à une preuve de code validée par le SEP** (transition
EP 0x12, ou jeton `noLockout` SEP-validé). Un match natif **sans** cette preuve, servi sur une époque macOS fraîche
(bit 2 posé), serait **très probablement refusé par le SEP** — mais **ce refus n'est pas prouvé** : macOS ne l'exerce
jamais (il s'abstient), donc le binaire ne le montre pas et aucune trace ne l'a testé (point 10).

**Pour une route 100 % native (keybag « maison ») : INCERTAIN, potentiellement PAS UN MUR.** On a **`vérifié` (n=6)**
que notre keybag natif se déverrouille par `change_lock_state` (0x04, cible 0) **sans credential** (`sks_keybag_unlock.md`
§8). **INCONNU décisif** : ce déverrouillage efface-t-il **aussi** le bit 2 (blocage bio) pour un gabarit lié à CE
keybag, ou le bit 2 est-il un gate distinct n'étant levé que par une validation de code ? Si l'unlock maison lève le
bit 2 → **pas un mur** pour la route native ; sinon → mur identique. **Non tranchable hors-ligne** (politique SEPOS).

**En une phrase :** la « BAA » existe et est pilotée par le SEP (VU) ; qu'elle **refuse** activement un `0x09` natif
reste **une hypothèse forte non testée** ; le pivot macOS bute très probablement dessus, la route native **peut-être
pas** — seul un run tranche.

---

## Si mur : contournements plausibles et leur coût

| # | contournement | ce qu'il exige | coût / mur résiduel | statut |
|---|---|---|---|---|
| 1 | **Lever bit 2 par validation de code natif** (EP 0x12) | reproduire la preuve de code que le SEP valide | pour le keybag **macOS** : credential ACM/FileVault (VEK/KEK de volume, lus du disque, secrets) = **mur dur** déjà établi (`native_passcode_fv.md`, `sks_keybag_unlock.md` §4-6) | muré (pivot macOS) |
| 2 | **Porter l'AuthToken `noLockout`** dans l'armement `0x25`/`0x27` | un AuthToken 16 o **valide pour le contexte**, dérivé d'un code, **validé par le SEP** | même famille de mur : jeton SEP-validé, origine passcode/ACM, non forgeable à l'aveugle (`biometrickit_protocol.md` §A.7, `sks_protocol.md` §589 : refus `TAG 0xff` sur jeton nul) | muré sans credential |
| 3 | **Route native : unlock maison (0x04) puis tester le bit 2** | notre keybag + gabarit lié nativement | dépend de l'enrôlement natif (mur ACM à l'enrôlement, `pivot_match_macos.md`) ; **le déblocage bio par 0x04 n'est pas prouvé** | à tester |
| 4 | **Injecter `0x09` nu à l'état `0x0015`** (le test qui tranche) | écriture SBIO EP 0x08 | **classe neuve → `pending/` + go Albert** ; 3 issues possibles (refus / accepté-sans-effet / accepté-débloque) | expérience décisive |

**Le test le moins cher qui tranche D2** (déjà noté `hypotheses.md` §SKS-1 / §(c)) :
- **Passif (sans écriture)** : doigt sur l'écran de login **juste après boot** (état `0x0015`), sous capture ; vérifier
  que macOS **n'émet pas** `0x09`. → confirme l'**abstention AP** (pas le refus SEP). Prédiction : 0 `0x09`.
- **Actif (écriture SBIO, go Albert)** : envoyer **un seul** `0x09` à l'état `0x0015` (après le préambule déjà vu) et
  lire la réponse `match_info_t +0x00` + une éventuelle notif keybag. C'est la **seule** expérience qui distingue
  « le SEP refuse » de « macOS s'abstient ». **classe neuve → `pending/` + go d'Albert.**

---

## Points ouverts (honnêtes)

1. **Refus SEP vs abstention AP** : non tranché ; le kext prouve l'abstention AP (point 5), pas un refus SEP (point 10).
   Les 4 indices SEP-autoritaires (points 1,2,6,7) rendent le refus **probable**, pas certain.
2. **bit 2 ↔ unlock keybag maison** : le déverrouillage natif sans code (0x04, `vérifié` n=6) efface-t-il le blocage bio
   pour un gabarit lié ? **INCONNU** (politique SEPOS) — c'est le pivot entre « mur » et « pas un mur » pour la route native.
3. **Sémantique bit 2** : `hypothèse` (noms de fonctions), corroborée par 0x0015→0x0228, non `vérifiée`.
4. **AuthToken `noLockout`** : format/minage du jeton 16 o = dérivé d'un code côté client ACM/LA (`biometrickit_protocol.md`
   §A), **non reproductible à l'aveugle** ; sa validation exacte par le SEP = interne SEPOS, **INCONNU**.
5. **Rien ici n'est `vérifié`** au sens matériel pour D2 lui-même ; tout est `source: kext` (VU statique) +
   `source: trace` (VU octets) + hypothèse/INCONNU explicites. Aucun octet de secret extrait.
</content>
</invoke>

---
## MISE À JOUR 2026-12-09 — get_device_state (sls) RÉFUTÉ comme signal du blocage bio (hors-ligne, source: trace + kext)
Tentative : trancher D2 par une interrogation active `get_device_state` (SKS, EP 0x12 TAG 0x19) lisant le bit 2 du champ `sls`.
**Résultat : réfuté. `sls` n'est PAS le blocage bio.**
- `get_device_state` est abondamment capturée (13455×) ; réponse normale = state dict DER 216 o (`PARAM=0x00 DATA=0x00d8`). OOL 0x12 présents dans les 3 captures HV 13.7.8 (enroll / 2nd-finger / delete-pwd).
- Champ `sls` (state_lock_state, symbole `___der_key_state_lock_state`) = DER `0c 03 "sls" 02 01 <val>`, **valeurs {0,1,2,7}** = état de verrou du KEYBAG (0 ouvert, 1/2 verrouillé, 7 transitoire). Ce n'est pas un masque de bits.
- **Bit 2 du sls ≠ bit 2 du u16 Mesa EP 0x08** : 19/223 désaccords simultanés (enroll), cas décisif `Mesa=0x45 (bio-lockout, bit2=1) ⇄ sls=1 (bit2=0)` à ts 1796517797.2. Le gate `isAtLeastOneWithoutBioLockout` (§5) lit le u16 Mesa, pas le dict keystore ; la famille `der_key_state` n'a aucun champ bio.
- **Conséquence** : `pending/d2_getlockstate_probe_go.sh` est INVALIDÉ (lirait la mauvaise valeur). Le format de requête byte-confirmé est conservé dans `sks_protocol.md`.
- **D2 reste INCONNU** : les captures (unlock par passcode) ne contiennent aucun unlock natif ; elles ne peuvent pas dire si un unlock natif efface le bit 2 bio. Le seul signal décisif reste la **notif Mesa EP 0x08 TAG 0x01 (bit 2)** pour l'uid du keybag natif, après unlock natif + match — classe neuve, run matériel + doigt + go Albert. Indice ouvert : le keybag natif n'émet aucune notif lockState EP 0x08 (run passif 20261209-195444) → peut-être non câblé au domaine bio.

---
## SYNTHÈSE 2026-12-09 — 3 reverses (A câblage bio / B gate match / C D6) : D2 recadré
`source: kext` (macos/kernel.macho 13.7.8) sauf mention. Rien `vérifié` matériel.

**Recadrage majeur (A)** : le gate bio exige DEUX conditions VU octet-près — `[ctx+0x18] bit2 = 0` **ET** `[ctx+0x10] (nb gabarits) > 0` (`isAtLeastOneWithoutBioLockout@0xa4496f4` + `isAtLeastOneWithTemplates@0xa449814`). Le u16 Mesa d'un uid n'existe que si le SEP pousse `< EP=0x08 TAG=0x02` (gabarits) puis `TAG=0x01` (lockState) pour lui, ce qu'il ne fait QUE pour un uid ayant un gabarit enrôlé lié dans un catacomb chargé. **Le keybag natif a gabarits=0 et aucune notif → inéligible indépendamment du bit 2.** Donc D2 (« le bit 2 est-il un mur ») est en grande partie un FAUX problème pour la route native : le vrai verrou est l'ABSENCE D'ENRÔLEMENT CAPTEUR lié à l'uid natif côté SEP. Même en injectant une fausse notif bit2=0+gabarits>0 depuis notre driver, le `0x09` partirait au SEP qui, sans gabarit lié, répond `match_info_t=0xffffffff`.

**Gate match (B)** : garde AP PROUVÉ (`checkAutoMatchConditions@0x979221c`, 0 sepTransact ; `0x09`@0x97a2c40 = requête nue). Mur SEP PROBABLE ~70 % (SEPOS illisible) ; indice = token noLockout 16 o transmis au SEP dans 0x25/0x27.

**D6 / 0x06 (C)** : fabricable natif SAUF 16 o de jeton ACM @+0x97 (si `matchFlags bit3=1`), d'origine macOS (pas SEP). Variante auto-match (matchFlags=0, 0x06 de 0x97 o SANS jeton) existe → fabricable natif SI le SEP l'accepte.

**Verdict consolidé** : les trois murs candidats (bit2 bio, token de match, token de 0x06) se ramènent à UNE question matérielle unique — **le SEP accepte-t-il d'enrôler un gabarit capteur + de le lier à l'uid du keybag natif SANS jeton ACM macOS ?** Si oui (cohérent avec `native-kcwrap-enroll-open`, kc_wrap keyclass 7 token-less), la route native est viable et le bit 2 se résout tout seul (le SEP poussera TAG 0x02/0x01 pour l'uid natif). Si non, mur confirmé. Non tranchable hors-ligne. Expérience : `docs/hypotheses.md` (EXPÉRIENCE HUMAINE enrôlement natif).
