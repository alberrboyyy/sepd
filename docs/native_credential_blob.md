# Forme du blob credential natif (change_lock_state 0x04 / verify_secret 0x21 / change_secret 0x07) — brut ou format imposé ?

2026-12-07 — agent reverseur (ALARM, Opus 4.8, capstone, **hors-ligne, lecture seule**). **Cible** : les chemins AP
qui marshalent le *credential* / *secret* avant de le soumettre au SEP sur l'EP 0x12, pour trancher **la FORME d'octets**
exacte à mettre dans le blob credential (pas l'accept/reject matériel, qui reste SEP-interne). **Portée FORME/PROTOCOLE
uniquement. Aucun octet de secret/clé/credential extrait** (aucun n'est présent dans un binaire statique — ce sont des
pointeurs/longueurs d'exécution). `source: kext` = `macos/kernel.macho` (fileset, build 13.7.8 / kexts 27.2.1, bundle
`com.apple.driver.AppleSEPKeyStore`). Convention : **VU** = lu au désassemblage (adresse/symbole/immédiat/registre) ;
**DÉDUIT** = interprété d'après noms/types démanglés/flot ; **INCONNU** = non tranché par ce binaire. **Rien n'est
`vérifié`** (aucun matériel). Ne remplace pas `sks_keybag_unlock.md` §6/§7 (grilles déjà reversées) : ce fichier **lève
les 2 trous de §7.4** (format du credential + rôle des blobs auxiliaires) et répond au lien posé↔présenté.

---

## VERDICT (en tête)

**Le credential auto-choisi est structurellement acceptable côté AP : BRUT, aucun format imposé par le kext.**

- Côté AP (kext), le secret ET le credential sont transportés **tels quels, octets bruts** : pas d'en-tête, pas de type,
  pas de longueur-magic, pas de digest/KDF/wrap avant l'envoi au SEP. **VU** sur les trois chemins :
  `verify_password`→`__ipc_verify_secret_v1` (sel 0x21), `change_lock_state`→`__ipc_change_lock_state` (sel 0x04),
  `change_password`→`__ipc_change_secret_v1` (sel 0x07). Chacun n'extrait que `getBytesNoCopy`/`getLength` de l'OSData et
  recopie le couple **{ptr, len} verbatim** dans la struct message, puis soumet. **Aucune branche ne vérifie une
  longueur de 16, ni un magic, ni un format.**
- La **longueur 16 o** vue dans la trace (`verify_secret` blob#2, `acm_token.md` §7.3) n'est **PAS une exigence du
  keystore** : elle vient de la couche ACM (`ACMCredentialSetProperty` propriété `0x64` impose `len==0x10`,
  `acm_token.md` §8.1). Pour un driver natif qui **n'utilise pas** l'ACM, **le kext accepte un blob de longueur
  quelconque** — le 16 n'est pas câblé côté keystore.
- **#3/#4 de change_secret (0x07) : NON requis au niveau du kext AP.** Ce sont deux blobs supplémentaires marshalés
  verbatim depuis des champs d'entrée fixes ; chacun est **optionnel** (si l'objet d'entrée est absent, le kext passe
  `ptr=NULL, len=0` à `change_password`). Le kext ne les câble **ni** à un short name **ni** à un contexte ACM. S'ils
  sont requis, c'est **le SEP** qui l'exige (SEP-interne).
- **Ce qui reste SEP-interne (go Albert / matériel)** : (a) si le SEP **accepte** un credential brut auto-choisi sur
  notre keybag et **comment** il le compare (octet-exact vs dérivation) ; (b) si le SEP **exige** un blob #3/#4 pour
  autoriser une 1re pose de secret (cause plausible du −13 J21, cf. `sks_keybag_unlock.md` §9). Le kext ne tranche ni
  l'un ni l'autre.

> **Conséquence directe pour coder J22** : on peut mettre **nos octets, bruts, longueur libre** dans le blob credential
> (secret posé par 0x07 blob#2, credential présenté par 0x04 +0x68 ou 0x21 blob#2). Aucune enveloppe à fabriquer côté
> AP. Le seul risque résiduel est une **politique SEP** (format/longueur/aux attendus) — non lisible ici.

---

## Q1 — Format attendu du blob credential/secret : BRUT (aucun wrap/format imposé AVANT l'envoi) — VU

### Q1.1 `secretFromInput` ne fait QUE marshaller — VU
`AppleKeyStoreHelper::secretFromInput(u64, u64)` @`0xfffffe000994da00` (VU, désassemblé) :
1. résout l'objet d'entrée (`bl 0xfffffe0008af61e4`, `w2=2` = cast/lookup) ;
2. **copie bornée** : vmethod `+0x228` avec `w1=#0x1000` (= copie ≤ 4096 o) → objet copié ;
3. `getBytesNoCopy` (vmethod `+0x138`) + `getLength` (vmethod `+0x148`) → `OSData::withBytes(ptr, len)`
   (`bl 0xfffffe0008a0ba0c`) ;
4. si entrée nulle **et** pas de longueur → **OSData vide** (`withCapacity 0`, `bl 0xfffffe0008a0b950`).

→ **Aucun digest, aucun KDF, aucun en-tête ajouté.** Le blob rendu = **copie verbatim** des octets d'entrée (plafonnée
à 4096). C'est un simple transport en `OSData`. **VU.** (Confirme `sks_keybag_unlock.md` §7.2.)

### Q1.2 `verify_secret` (0x21) : les deux blobs passent bruts jusqu'au submit — VU
- `AppleKeyStore::verify_password(u64 handle, int, OSData* secret, OSData* credential)` @`0xfffffe0009959164` (VU) :
  extrait `getBytesNoCopy`(`+0x198`)/`getLength`(`+0x160`) du **secret** (x3) et du **credential** (x4), **sans aucun
  test de longueur/format** (pas de `cmp #0x10`, pas de magic), puis appelle le builder.
- `__ipc_verify_secret_v1` @`0xfffffe0009970c7c` (VU) : construit la struct, `w8=1`@+0x50 (discriminant), pose les
  champs et **stocke les deux couples {ptr,len} verbatim** (blob#1 secret @+0x68/+0x70, blob#2 credential @+0x78/+0x80),
  puis **submit sélecteur `w1=#0x21`** (`blraa x19,x17`, `x17=#0x392e`). **VU.**
- Appel builder direct : `verify_password` @`0x99592c0` → `bl 0xfffffe0009970c7c`. **Rien entre les deux ne reformate le
  blob.** **VU.**

→ **Le credential 16 o de `verify_secret` n'est PAS typé/enveloppé côté keystore** : c'est un blob brut. La contrainte
« 16 o » est **ACM** (`acm_token.md` §8.1), pas keystore. **VU (kext) / DÉDUIT (origine ACM du 16).**

### Q1.3 `change_lock_state` (0x04) : le blob +0x68 est brut — VU
- `AppleKeyStore::change_lock_state(u64 handle,int,int,int*,const void* secret,uint len)` @`0xfffffe0009958e70` (VU) =
  **wrapper mince** : `bl 0xfffffe000996dcec` (`__ipc_change_lock_state`) puis gen-header + submit. **Aucun `cmp`,
  aucune contrainte de longueur, aucun wrap.** **VU.**
- `__ipc_change_lock_state` @`0xfffffe000996dcec` : submit **sélecteur `w1=#4`**, blob `{ptr,len}` recopié verbatim au
  +0x68/+0x70 de la struct (grille `sks_keybag_unlock.md` §7.3). **VU.**
- **Preuve matérielle corroborante** (`sks_keybag_unlock.md` §8, J19-A1, n=1) : un `change_lock_state` cible 0 **sans
  aucun credential** a déverrouillé notre keybag natif → le champ credential est **non structuré et non obligatoire**
  côté keystore pour notre cas. (Statut : `vérifié` dans §8 pour CE cas, cité ici en recoupement.)

### Q1.4 Jusqu'où va l'AP avant de soumettre — VU
Pour les trois ops, le chemin est : `OSData d'entrée → getBytesNoCopy/getLength → {ptr,len} verbatim dans la struct IPC
→ gen_ipc_header → submit sélecteur (0x21/0x04/0x07)`. **Il n'y a aucune étape de wrapping/formatage/dérivation côté AP.**
La **comparaison** du credential (brut==stocké ? dérivation ?) se fait **entièrement dans le SEP** — invisible ici. **VU
(absence de traitement AP) / INCONNU (comparaison SEP).**

---

## Q2 — Rôle des blobs auxiliaires #3/#4 de `change_secret` (0x07) : 4 blobs bruts indépendants, tous optionnels côté kext — VU

### Q2.1 Les 4 blobs viennent de 4 champs d'entrée fixes, chacun via `secretFromInput` — VU
Dans `handleUserClientCommandGated` @`0xfffffe000996544c`, la branche change_secret (@`0xfffffe0009969cb0`, VU) lit la
struct d'entrée userclient (`x8 = [x20+0x20]`) et appelle **`secretFromInput` quatre fois**, sur quatre couples
`(objet, clé)` à offsets fixes :

| blob | source (champ d'entrée) | reg | → param `change_password` |
|---|---|---|---|
| #1 | `[input+0x18]` → `secretFromInput` | x24 | p1 / l1 (**ancien/actuel secret**) |
| #2 | `[input+0x28]` → `secretFromInput` | x23 | p2 / l2 (**nouveau secret S**) |
| #3 | `[input+0x38]` → `secretFromInput` | x22 | p3 / l3 (**auxiliaire**) |
| #4 | `[input+0x48]` → `secretFromInput` | x19 | p4 / l4 (**auxiliaire**) |

(VU : `bl 0xfffffe000994da00` × 4 aux @0x9969cb8/cc8/cd8/ce8 ; `ldp x0,x1,[x8,#0x18/0x28/0x38/0x48]`.)

### Q2.2 Assemblage des arguments `change_password` — VU
Call site @`0xfffffe000996a958` → `change_password` @`0xfffffe0009958ee4`. Le tail @`0x996a7b4`..`0x996a954` (VU)
construit les args. **Point décisif** : chaque blob est **gardé par un `cbz`** — si l'OSData est NULL, le kext stocke
`ptr=0, len=0` et continue :
- p1 : `cbz x24 → p1=NULL,0` (@0x996a7b4) ;
- p2 : `cbz x23 → p2=NULL,0` (@0x996a82c) ;
- p3 : `cbz x22 → p3=NULL,0` (@0x996a8a4) ;
- p4 : `cbz x19 → p4=NULL,0` (@0x996a918).

→ **Côté kext AP, #3 et #4 (comme #1/#2) sont OPTIONNELS** : absents = `{NULL,0}` transmis au SEP. **Le kext n'exige
rien, ne vérifie rien, ne les câble ni au short name ni à un contexte ACM** : ce sont juste **deux blobs bruts
supplémentaires** issus de deux slots d'entrée (`input+0x38`, `input+0x48`). **VU.**

### Q2.3 Ce que le kext ne dit PAS (honnête)
- **Le rôle sémantique** de #3/#4 (short name ? credential secondaire ? contexte device/ACM ?) n'est **pas** visible : le
  kext ne les nomme pas et n'en fait rien localement — il les relaie. **INCONNU (kext).** Le schéma classique
  `change_password` (4 couples + `generation_option`, `sks_keybag_unlock.md` §7.1) **suggère** un old/new + deux
  auxiliaires de contexte, mais c'est **DÉDUIT**.
- **Requis ou non par le SEP** : non tranchable ici. Si le −13 de J21 (`sks_keybag_unlock.md` §9) venait d'un aux
  manquant, **seul le SEP le sait** ; le kext aurait accepté `{NULL,0}` sans broncher. **INCONNU.**
- **Entitlement** : le chemin **userclient** porte des gates (`com.apple.keystore.device`, etc., chaînes VU dans la
  dispatch). **Un driver natif n'y passe PAS** (il émet la trame directement sur l'EP 0x12) → l'entitlement n'est pas un
  verrou pour nous ; il ne borne que la provenance des blobs côté macOS. **VU (gates présents) / DÉDUIT (hors-chemin natif).**

### Q2.4 Attention — ne pas confondre avec l'autre branche « packed items »
Une **autre** branche de la dispatch (@`0x9969d78`, count==3) parse un **tableau d'items packés** via les helpers
`0xfffffe000994db70` (base) + `0xfffffe000994e018` (i-ème item → OSData) et appelle **`0x995bfb4` (→ change_lock_state)**,
PAS `change_password`. **La branche change_secret n'utilise PAS le format packed** : elle lit 4 champs d'entrée séparés
(Q2.1). **VU** (évite une erreur d'attribution de format).

---

## Q3 — Lien posé↔présenté (credential 0x07 blob#2 ↔ 0x04 +0x68 / 0x21 blob#2) — AP-visible seulement

- **Côté AP (VU)** : le secret **posé** (blob#2 de `change_secret` 0x07) et le credential **présenté** (+0x68 de
  `change_lock_state` 0x04, ou blob#2 de `verify_secret` 0x21) sont **trois blobs bruts indépendants**. Le kext ne les
  relie pas, ne les compare pas, ne les dérive pas : il **transporte** les octets qu'on lui donne. **Ce qu'on met dans
  l'un et l'autre est 100 % notre choix.** **VU.**
- **Côté SEP (INCONNU)** : savoir si « présenté == posé octet-à-octet » suffit, ou si le SEP **dérive** (digest/sel/
  compteur) avant de comparer, est **SEP-interne** — aucun chemin du kext ne lit un verdict de comparaison. **INCONNU.**
- **Indice matériel** (recoupement, pas une preuve de dérivation) : en §8 (`sks_keybag_unlock.md`), l'unlock de notre
  keybag natif a réussi **sans aucun credential** (keybag créé sans secret). Donc, **tant qu'aucun secret n'est posé**,
  le SEP n'exige aucun credential pour l'unlock. La question « posé↔présenté identiques ? » ne se pose **qu'une fois un
  secret réellement posé** (ce que J21 n'a pas réussi : −13). **DÉDUIT.**

---

## Forme d'octets exacte à coder pour J22

Pour construire les trames **sans inventer d'octet et sans extraire de secret** (tout est brut côté kext) :

1. **`change_secret` (0x07)** — poser un secret S sur notre keybag :
   - blob#1 (ancien secret) = **vide** (`len=0`) si aucun secret posé ;
   - blob#2 (nouveau secret) = **S, nos octets, longueur libre** (ex. nos 6 o de J21 — le kext n'impose aucune
     longueur) ;
   - blob#3, blob#4 = **essayer `{NULL,0}` d'abord** (le kext l'accepte) ; si le SEP renvoie une précondition (−13),
     **tester** un aux non vide (short name, puis un contexte) — **le SEP seul dira s'ils sont requis** ;
   - `generation_option` cohérent « nouveau secret fourni » (`arg1 != 0` **ou** `gen_opt & ~4 == 0`,
     `sks_keybag_unlock.md` §9.2) ;
   - handle = notre `neg_uid` u64 verbatim (@+0x58, déjà accepté par l'unlock).
2. **`verify_secret` (0x21)** — vérifier S :
   - blob#1 (secret) = **S, nos octets** (même longueur que posée) ;
   - blob#2 (credential) = **nos octets, longueur libre** (le 16 o est une convention ACM, pas une exigence keystore ;
     en natif sans ACM, choisir notre longueur — **le SEP peut néanmoins avoir sa propre attente**).
3. **`change_lock_state` (0x04)** — déverrouiller avec le credential correspondant à S :
   - +0x68 = **le credential, nos octets bruts** (aucune enveloppe) ; cible verrou = 0.

**Aucune enveloppe/typage/magic à fabriquer côté AP.** Les grilles d'offsets sont dans `sks_keybag_unlock.md` §7.2/§7.3
et `acm_token.md` §7.3.

## Ce qui reste SEP-interne / matériel (go Albert)

- **Le SEP accepte-t-il un credential brut auto-choisi, et le compare-t-il octet-exact ou après dérivation ?** INCONNU
  (politique SEPOS). Non lisible dans `kernel.macho`.
- **Le SEP exige-t-il blob#3/#4 (ou un `generation_option`/une classe de keybag précise) pour autoriser la 1re pose ?**
  INCONNU — cause plausible du −13 J21 (`sks_keybag_unlock.md` §9.2/§9.3). Le kext aurait relayé `{NULL,0}` sans erreur.
- **Longueur attendue du secret/credential par le SEP** (le kext n'en impose aucune). INCONNU.
- **Lien posé↔présenté** (identité exacte vs dérivation). INCONNU (Q3).
- Chaque 1er run d'une de ces trames = **classe/cadre neuf → go d'Albert** (règle écriture SEP). **Rien ici n'est
  `vérifié`** : tout est `source: kext` (VU statique) + DÉDUIT/INCONNU explicites.

*Reverseur, 2026-12-07. FORME/PROTOCOLE uniquement ; aucun octet de secret/credential/clé extrait. Faits VU :
`secretFromInput` @0x994da00 = marshalling verbatim OSData (≤0x1000, pas de KDF) ; `verify_password` @0x9959164 →
`__ipc_verify_secret_v1` @0x9970c7c (sel 0x21, blobs bruts, aucun test de longueur) ; `change_lock_state` @0x9958e70 →
`__ipc_change_lock_state` @0x996dcec (sel 0x04, blob +0x68 brut) ; `change_password` @0x9958ee4 ← dispatch
`handleUserClientCommandGated` @0x996544c, branche change_secret @0x9969cb0 (4× secretFromInput sur input+0x18/+0x28/
+0x38/+0x48), call @0x996a958, chaque blob gardé `cbz`→{NULL,0} = tous optionnels côté kext. Comparaison/exigences
SEPOS = INCONNU hors-ligne.*
