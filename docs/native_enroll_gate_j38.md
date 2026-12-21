# native_enroll_gate_j38.md — J38 : les deux échanges scrd autour du 0x8c (VerifyPolicy, ExternalizeContext)

2026-12-21 — driver (ALARM, Opus 5.5, hors matériel). Protocole uniquement : aucune valeur de handle, de credential ni de
secret n'est recopiée ici (longueurs, offsets, constantes, noms de commandes). Légende : **VU** (lu dans une trace, un
log ou un binaire), **DÉDUIT** (raisonnement), **INCONNU**, **JAMAIS TESTÉ**. « ENR » =
`traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll`. `source: kext` = `macos/kernel.macho` (13.7.8), bundle
`com.apple.driver.AppleCredentialManager`, qui embarque les deux faces de la lib ACM (client `_LibCall_*` et serveur
`_ProcessRawCommand`/handlers). Rien n'est `vérifié`. Script : `pending/j38_native_enroll_gate.sh` (1er run = go Albert).
Niveau noyau : `allow_sks=29`. Binaires : `~/kbuild/j38` (`SHA256SUMS.j38`).

---

## 1. Verdict (en tête)

| échange ENR | identité | confiance |
|---|---|---|
| `> EP 0x0a TAG 1 longueur 0x18` → `< TAG 1 longueur 0` | **ExternalizeContext** (catégorie SCRD 0x13), charge = handle 16 o du contexte, réponse vide | **forte** |
| `> EP 0x0a TAG 1 longueur 0x33` → `< TAG 1 longueur 0x18` | **VerifyPolicy** (catégorie 3) sur la politique **`TouchIdEnrollment`**, 0 paramètre ; réponse = `satisfied` u32 + exigence sérialisée 20 o | **moyenne-forte** (taille exacte, sélecteur non observé) |

Le fait qui relie J37 à ces échanges : côté serveur ACM, **`handleExists` rend −1 si le contexte n'a pas été
externalisé** (bit 0 de l'état du contexte, posé uniquement par `externalizeContext`). J37 a présenté au 0x8c un handle
fraîchement créé, jamais externalisé, et a reçu **−1 en 14 ms** (refus rapide, compatible avec une recherche qui échoue).
DÉDUIT : le keystore SEP retrouve le contexte ACM du credential par une recherche « handle externalisé » ; sans
ExternalizeContext, le contexte est invisible pour lui. Non prouvé : le firmware SEP peut différer de la copie AP de la
lib (mêmes sources, version non garantie) ; c'est ce que J38 tranche.

## 2. Ce qui est lu, et où

### 2.1 Table des commandes ACM (VU, `source: kext`)

`_cmdTable` @`0xfffffe000b886068` : entrées de 32 o `{u32 opcode, …, char *nom @+8, …, u64 permissions @+0x18}`, indexées
par la catégorie (octet +4 du cadre SCRD, VU `acm_token.md` §11.0). Extraits utiles :

| cat | nom | cat | nom |
|---|---|---|---|
| 0x01 | kCmdContextCreate | 0x12 | kCmdQueryHandleExists |
| 0x02 | kCmdContextDelete | 0x13 | **kCmdExternalizeContext** |
| 0x03 | **kCmdVerifyPolicy** | 0x15 | kCmdGetContextProperty |
| 0x05 | kCmdAddCredential | 0x24 | kCmdContextCreateWithTracking |
| 0x0a | kCmdSetLoggingLevel (= notre INIT) | 0x25 | kCmdQueryHandleExistsWithTracking |
| 0x0e | kCmdSbioEnrollmentStateChanged | 0x29 | kCmdContextGetData |

(0x24 = notre ContextCreate de J37 ; 0x0a = l'INIT, cohérent avec `acm_token.md` §14.2.)

### 2.2 ExternalizeContext (cat 0x13) — VU

- Client : `ACMContextGetExternalForm` émet la catégorie 0x13 avec le handle 16 o pour seule charge (`acm_token.md` §9.1,
  `source: dyld`) et rend ces 16 o comme « forme externe ».
- Serveur (`_ProcessRawCommand`, cas 0x13 → handler @`0xfffffe00092b0490`) : exige `inSize == sizeof(ACMHandle)` (16),
  appelle `externalizeContext` @`0xfffffe00092abec4` qui pose le bit 0 du mot d'état à +0x58 du contexte, puis écrit une
  taille de sortie nulle.
- Cadre : `44 52 43 53 13 00 00 01` + handle 16 o = **24 o = 0x18**, réponse **0 o**. = ENR exactement.
- `handleExists` @`0xfffffe00092abca8` : contexte trouvé mais bit 0 absent → **−1**. Appelé par `HandleExists` et par le
  handler de QueryHandleExists (cat 0x12/0x25, utilisé par `CreateWithExternalForm`). Lecteurs du mot +0x58 dans toute la
  lib : `externalizeContext` (pose bit 0), `handleExists` (teste bit 0), `verifyPolicy` (pose bit 1),
  `GetContextProperty` (lit bit 1).
- Même forme que DeleteContext (cat 2 : 16 o, réponse vide). Écarté : supprimer le contexte 6 ms avant de le présenter au
  0x8c n'a pas de sens, et la paire réapparaît identique après le 0x8c (avant le 0x03 qui utilise le même credential).
  Le compte global ENR (75 × `0x18 → 0` pour 46 ContextCreate) mélange probablement les deux.

### 2.3 VerifyPolicy (cat 3) — forme VU, appariement DÉDUIT

- Sérialiseur `_SerializeVerifyPolicy` @`0xfffffe00092df76c` (taille : `_GetSerializedVerifyPolicySize` @`…df468`) :

  | off (charge) | taille | champ |
  |---|---|---|
  | +0x00 | 16 | handle du contexte |
  | +0x10 | L+1 | nom de politique, NUL compris (`strnlen ≤ 128`) |
  | +0x11+L | 1 | `preflight` (bool) |
  | +0x12+L | 4 | u32 = `maxCredentialUsageCount` (DÉDUIT : le client noyau `GlobalContextVerifyPolicyEx` passe `-1` par défaut ; le log de `_findValidCredential` cite ce nom) |
  | +0x16+L | 4 | nombre de paramètres, puis `{type u32, len u32, data}` par paramètre |

  Taille = 26 + L (+ paramètres). **51 o de cadre = 8 + 43 ⇒ L = 17 sans paramètre.**
- Noms comparés par `verifyPolicy` @`0xfffffe00092a522c` : 31 politiques ; deux font 17 caractères :
  **`TouchIdEnrollment`** et `DoublePressBypass`. Dans une session d'enrôlement Touch ID, `TouchIdEnrollment` est retenu.
- Branche `TouchIdEnrollment` : appelle `verifyPolicyPasscode` (exigence = credential `PasscodeValidated`), puis **pose le
  bit 1** de l'état du contexte (seule politique qui le fait). Si un credential passcode est trouvé : état de l'exigence =
  2 (satisfaite) et, hors preflight, compteur d'usage du credential +1.
- Réponse (handler cas 3) : u32 `satisfied` puis exigence sérialisée (en-tête 16 o `{type, état, ?, longueur données}` +
  données). Exigence simple à 4 o de données → **4 + 20 = 24 o = 0x18**. = ENR.
- INCONNU (OOL scrd non capturé, client userland dans le cache dyld absent du repo) : les valeurs `preflight` et
  `maxCredentialUsageCount` que macOS envoie. J38 met `preflight = 0` (évaluation réelle, comme `evaluatePolicy`) et
  `maxCredentialUsageCount = 0xffffffff` (défaut VU du client noyau). Avant le 0x8c, aucun credential n'existe : ces deux
  valeurs n'y changent rien. Après le 0x8c, `preflight = 0` incrémente le compteur d'usage du credential passcode.

### 2.4 Ordre exact chez macOS (VU, ENR sep.log L5955-L6004 ; scrd L5955-L5960, L5981-L5982, L5991-L5994)

| t (ms, 0 = 0x8c) | mot | identité |
|---|---|---|
| −1 554 | `0x0c → 0x15` | ContextCreate (cat 0x24) |
| −135 | `0x0c → 0x15` | ContextCreate |
| −74 | `0x33 → 0x18` | **VerifyPolicy(TouchIdEnrollment)** |
| −54 … −2 | EP 0x12 TAG 0x19 ×6 | get_device_state (PARAM 0) |
| −6 | `0x18 → 0` | **ExternalizeContext** |
| 0 | EP 0x12 TAG 0x21 `0x008c0000` | verify_secret 0x8c → PARAM 0 (29 ms) |
| +38 | `0x33 → 0x18` | VerifyPolicy (2) |
| +42 | `0x18 → 0` | ExternalizeContext (2) |
| +51, +57 | EP 0x08 0x7c ×2 | GetBioDeviceList |
| +72 | EP 0x08 0x03 | commandStartEnroll |

Lecture DÉDUITE : VerifyPolicy(1) constate « passcode exigé » et marque le contexte (bit 1) ; ExternalizeContext le rend
visible ; le 0x8c (keystore) valide le passcode et lie le credential `PasscodeValidated` à ce contexte ; VerifyPolicy(2)
doit alors rendre `satisfied = 1` ; ExternalizeContext(2) avant la remise du handle à biometrickitd (0x03). Les six
get_device_state macOS ne sont pas rejoués (lectures d'état, déjà absentes de J35-J37).

## 3. J38 : ce que fait le run

Identique à J37 (2 passes capteur, puis chaîne EP 0x12 différée de J35 : keybag uid 1000, passcode de test, 0x7c, attente
du SAVE différé, scrd INIT + ContextCreate uid 1000 sous TAG 1), puis, **seulement avec le handle** de ce ContextCreate :

1. **VerifyPolicy (1)** : mot `0x000000000033010a`, cadre 51 o = `44 52 43 53 03 00 00 01` + handle + `TouchIdEnrollment\0`
   + `00` + `ff ff ff ff` + `00 00 00 00`. Réponse attendue : écho TAG 1, info 0, longueur 0x18.
2. **ExternalizeContext (1)** : mot `0x000000000018010a`, cadre 24 o = `44 52 43 53 13 00 00 01` + handle. Réponse
   attendue : écho TAG 1, info 0, longueur 0.
3. **verify_secret 0x8c** (8e transaction) : passcode de test + handle (substitué par le noyau, = J37).
4. Si PARAM 0 : **VerifyPolicy (2)** puis **ExternalizeContext (2)** (mêmes cadres).
5. Si l'Externalize (2) répond info 0 longueur 0 : **0x03** uid 1000 avec le même handle (= J37), écoute seule.

Portes (fail-closed) :
- Le noyau bâtit chaque cadre lui-même (constantes + handle gardé en mémoire noyau), l'écrit dans A0a, le relit (≠ → arrêt).
  La porte d'envoi EP 0x0a n'admet que le mot exact armé, une fois, budget **6 mots** à ce niveau (INIT, ContextCreate,
  2 × VerifyPolicy, 2 × Externalize ; 2 ailleurs).
- ContextCreate sans handle → plus rien (pas de repli sur le credential de test : J37 a déjà mesuré cette branche).
- Silence d'une opération (10 s) → arrêt avant le 0x8c / le 0x03.
- VerifyPolicy info 0 avec une longueur ≠ 0x18 → arrêt. VerifyPolicy info ≠ 0 → journalisé, la chaîne continue :
  c'est une requête d'évaluation, et la recherche du contexte par le keystore ne dépend que du bit 0 (Externalize).
- Externalize ≠ (info 0, longueur 0) → arrêt.
- Le handle n'est jamais journalisé ni rendu à l'espace utilisateur ; le 10e enregistrement de `/dev/sep_sks` ne porte que
  les mots et les champs non secrets de VerifyPolicy (`satisfied`, type et état de l'exigence, longueur de ses données).
  Les 4 o de données de l'exigence ne sont pas lus.

xART : même filet que J36/J37 (`xart_save_policy=1`, `allow_xart_save_ack=0`, copie servie, store de production lu
seulement avec manifeste avant/après). Le contexte ACM vit en RAM SEP et disparaît au reboot.

Écarts restants avec macOS (JAMAIS TESTÉS) : keybag « system » uid 1000 au lieu d'une session −502 ; un seul
ContextCreate (macOS en fait deux, le 2e 135 ms avant) ; pas de session d'audit ; `preflight`/`maxCredentialUsageCount`
choisis (§2.3) ; get_device_state non rejoués.

## 4. Commande

```
pending/j38_native_enroll_gate.sh --selftest          # ne touche rien
sudo pending/j38_native_enroll_gate.sh                # juste après un reboot, sans mk30 ; go Albert
```
Après le run : reboot (Albert), puis le service comme d'habitude.

## 5. Lecture des résultats (sortie de `sks_setenv`, puis dmesg / sbiod)

`sks_setenv` imprime 4 lignes `J38 scrd …` puis `J38 VERDICT : …`.

| observation | lecture |
|---|---|
| `TRANCHÉ : 0x8c PARAM 0 sur un contexte EXTERNALISÉ` + `VerifyPolicy (2) satisfied 1` + `VERDICT sbio 0x03 … ACCEPTÉ (ack 0xfc)` | **mur J26 levé** : enrôlement natif ouvert ; suite (autre run, go) : poses |
| `TRANCHÉ …` puis 0x03 `REFUSÉ … code=…` | le keystore accepte, sbio veut autre chose (session −502 ? 2e ContextCreate ? valeur preflight ?) |
| `TRANCHÉ …` avec `VerifyPolicy (2) satisfied 0` | le 0x8c ne lie pas le passcode au contexte comme attendu ; lire l'état de l'exigence |
| `0x8c −1 MÊME sur un contexte externalisé` | l'externalisation ne suffit pas : suspects keybag session −502, 2e ContextCreate, session d'audit |
| `ExternalizeContext (1) info N` → `0x8c NON envoyé` | la cat 0x13 est refusée sur ce SEP : lire N (−3 = paramètre refusé ; autre valeur = contexte introuvable ? à analyser) |
| `VerifyPolicy (1) info N` puis la suite | VerifyPolicy refusée (valeurs choisies ?) mais le 0x8c reste mesuré : lire la suite |
| `VerifyPolicy (1) satisfied 0`, exigence type/état | attendu avant le 0x8c (pas encore de passcode validé) |
| silence d'une op | rien à conclure sur le credential ; noter le délai |

Temps à relever (`réponse en N ms`, `VERDICT scrd J38 op …`) : macOS VerifyPolicy 1,3-1,4 ms, Externalize 1,3 ms,
0x8c 29 ms ; J37 0x8c −1 en 14 ms.

## 6. Code (niveau 29)

- `sep-proto/src/scrd.rs` : `CAT_VERIFY_POLICY`, `CAT_EXTERNALIZE_CONTEXT`, `POLICY_TOUCHID_ENROLLMENT`,
  `VP_MAX_USAGE_ANY`, `verify_policy_cmd`, `externalize_cmd`, `parse_vp_reply`, résumé `J38Op`/`encode_j38`/`decode_j38`,
  `ScrdCtxGate::closed_with_budget` (+ tests `j38_*`).
- `sep-proto/src/xart_gate.rs` : `SAVE_DEFER_J38_LEVEL = 29`.
- `kmod/sep_native.rs` : 29 ajouté à `sks_full_identity`, `defer_keystore`, `sks_unlock_level`, `scrd_context_level`,
  `enroll_level`, `pinned_pass_level`, aux `match` de `/dev/sep_sks` (identité, 10 enregistrements, fin de chaîne) et
  aux gardes du probe ; `j37_level()` couvre 28 et 29, `j38_level()` = 29 ; `j38_scrd_op`, `j38_stop`, `j38_finish` ;
  porte EP 0x0a étendue (phase `J38Phase::ReqReady`) ; capture de l'écho TAG 1. Écritures SKS (0x12) et scrd (0x0a)
  derrière `allow_sks=29` (défaut 0) ; aucun ACK xART possible.
- `sks-setenv` : `run --enroll-gate-j38`, `check-j38` (handle synthétique), `j38_verdict`.
- sbiod inchangé (binaire de J37).
- Tests : sep-proto 136, sks-setenv 17 + 4, sbiod 24 + 18, sepd verts ; `tests/replay.rs step5_57` rouge avant ce travail.
  `.ko` `d0f35718…` (vermagic 7.3.7-1-1-ARCH), `sks_setenv` `643e13f7…`.
