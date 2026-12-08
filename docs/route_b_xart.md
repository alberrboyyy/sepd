# Route B (enrôler sous macOS, matcher sous Linux natif) vs le mur -11 de J29 — binding du master xART

2026-12-08 — reverseur (Opus 4.8, ALARM, capstone, hors-ligne). **But** : trancher si la « Route B » (filet de
secours) est **murée par le même binding de master xART** que le refus `-11` de J29 (import keybag macOS en session
native), ou si elle en est **fondamentalement distincte**. Lecture seule : rien envoyé au SEP, aucune clé/secret
extrait, aucun code modifié.

Conventions : **VU** = lu au désassemblage (symbole/chaîne/immédiat) `source: kext` = `macos/kernel.macho` (fileset
13.7.8 / kexts 27.2.1, bundle `com.apple.driver.AppleSEPManager`), ou **VU trace**/**vérifié matériel** quand repris de
`verification_status.md`/`xart_native_policy.md` ; **DÉDUIT** = interprété du flot/noms ; **INCONNU** = non tranché
(souvent SEPOS-interne, hors binaire AP). Rien ici n'est `vérifié` au sens matériel pour la Route B elle-même.

Sources relues : `sks_keybag_unlock.md §16` (le -11), `pivot_match_macos.md`, `handler_0x13.md`,
`xart_native_policy.md`, `gigalocker.md`, `voie_nonce.md` (cité). Binaire : `_determineOsUuidGated`, `setup_OS_UUID`,
`checkInMaster`, `_handle_sep_driven_msg`, `AppleSEPBooter::generateROMNonce`, `lynx_*`, strings xART.

---

## 0. La distinction qu'Albert a raison de poser — et la réponse en une phrase

- **J29 / -11** = on a présenté un **OBJET macOS** (keybag, bloc `HMCK` enveloppé + `SIGN`) à une session SEP qui
  tournait sous un **master xART FRAIS natif** (`LINUX_OS_UUID`) → l'objet est scellé sous le **master macOS**, pas sous
  le master de la session → intégrité invérifiable → **-11** (`sks_keybag_unlock.md §16.4`).
- **Route B** = on **sert au SEP natif le VRAI master macOS post-enrôlement** (les masters + lockers + catacomb de
  l'époque d'enrôlement). Le SEP natif tournerait alors **SOUS le master macOS**, donc le keybag/gabarit macOS
  redevient vérifiable.

**→ Route B n'est PAS murée par le binding de -11. Elle est conçue pour FOURNIR précisément le master que -11 n'avait
pas.** Le -11 était un *mismatch* de master ; Route B supprime le mismatch. Le mur qui reste pour Route B est **AUTRE**
(la **fraîcheur anti-rejeu**), plus étroit, et ce n'est pas un mur cryptographique d'origine — voir §4.

---

## 1. Q1 — Comment le master xART est-il établi au boot ? (fonction du store servi OU infalsifiable ?)

### VU (kext + trace)
- Il y a **deux masters**, device-globaux, **sans UUID** : `USER-xART` (type 0x01) et `SEP-xART` (type 0x02)
  (`gigalocker.md`, strings `_handle_sep_driven_msg` : « Fetched SEP-/USER-xART with CRC », « Saving … »). Les
  **lockers** (0x03/0x04) sont, eux, **indexés par UUID**.
- Au boot, le SEP **FETCH** ces masters (TYPE 0x00) → **l'AP les RESTITUE depuis son stockage** (le `.gl`, ou notre
  `master_N.bin`). Le SEP **valide** le blob (CRC `memcmp(&xart_crc, in_msg_p->b, 2)` VU dans `_handle_sep_driven_msg`
  ; MAC/scellé sous clé d'appareil = DÉDUIT) puis, s'il est **valide et courant**, le **charge SANS re-sceller**
  (0 SAVE). → **Chaînage cross-reboot = vérifié matériel n=2** avec NOTRE propre store (`xart_native_policy.md` J3/J7b,
  `verification_status.md`).
- Le master **n'est donc PAS re-dérivé de zéro à chaque boot** : c'est **le blob servi, validé**. Autrement dit le
  master **EST fonction du store servi** (option (a) d'Albert), **pas** une valeur recalculée indépendante du store.

### VU — l'élément infalsifiable est le NONCE/compteur, pas le master
- Le scellé est **ancré matériel** : `AppleSEPBooter::generateROMNonce` (la **ROM** génère le nonce au boot), bloc
  « Lynx »/« Ocelot » (élément sécurisé de comptage), chaînes « Failed to do counter self test », « SEP Nonce
  invalidated », « Failed to commit hash ». **Aucune API AP `set/seed` du nonce** (`voie_nonce.md §2`, VU). → l'AP
  **ne peut ni fixer ni forger** la fraîcheur.
- Donc l'anti-rejeu protège **l'ÉPOQUE** (compteur monotone / nonce), **pas l'ORIGINE** ni **QUI sert** le blob (l'AP
  est un relais non fiable ; le SEP valide MAC+nonce du blob scellé). `gigalocker.md` 2026-11-23 : « SI le
  compteur/nonce interne n'a pas avancé » → servir le dernier `.gl` marche.

### Réponse Q1 (franc)
Le master est **(a) fonction du store servi** (VU chaînage) **+ (b) gardé par un compteur anti-rejeu matériel**
(VU nonce ROM). Ce n'est **PAS** (b) au sens qu'Albert craignait (« re-dérivé cryptographiquement, indépendant du
store, donc un boot Linux ne peut jamais redevenir le master macOS »). **La clé d'appareil est celle du MÊME silicium**
quel que soit l'OS → le MAC d'un master scellé par macOS **se vérifie** à un boot natif. Le seul verrou est que ce
master soit **l'époque COURANTE** du compteur.

---

## 2. Q2 — D'où vient « LINUX_OS_UUID » ? Peut-on présenter l'UUID macOS ?

### VU (kext)
- `AppleSEPXART::_determineOsUuidGated` lit `/chosen` → propriété **`apfs-preboot-uuid`**. Branches VU : « All-zero OS
  UUID string, so no OS UUID », « OS UUID determined not to exist », « OS UUID is %s ». L'UUID est ensuite **envoyé au
  SEP** par `setup_OS_UUID` (message EP 0x13 TYPE 0x13 : 16 o écrits en A ; `gigalocker.md §OS-UUID`).
- **`LINUX_OS_UUID` est un CHOIX à nous**, pas une contrainte du SEP : en natif on alimente cette valeur via
  `/etc/sepd/os_uuid` (`OS_UUID_MODE=fixed`, valeur `4c494e5558…` = « LINUX ») ; c'est elle qui a scellé notre état
  frais (vérifié n=4, `xart_native_policy.md`). On pourrait tout aussi bien présenter **l'`apfs-preboot-uuid` de macOS**.

### Conséquence
- Au niveau AP, **le master n'est PAS keyé par l'UUID** (VU : masters sans UUID). L'UUID d'OS est une **identité
  séparée** que l'AP transmet. **Que le SEP lie ou non le master à l'UUID d'OS en interne = INCONNU (SEPOS)** — mais
  dans les deux cas la valeur est **sous notre contrôle** (/chosen → /etc/sepd/os_uuid). → l'UUID d'OS **ne crée pas de
  mur infalsifiable** : si Route B exige de présenter l'UUID macOS pour faire coïncider le master, c'est un paramètre
  qu'on règle. (Réserve : servir le master macOS **sous l'UUID macOS** est une **config jamais testée** — notre n=4/n=2
  l'a été sous `LINUX_OS_UUID` avec NOTRE store.)

### Réponse Q2 : **OUI, on peut faire coïncider** l'identité d'OS présentée avec celle de macOS. Rien d'infalsifiable
côté UUID. Ce qu'on **ne contrôle pas**, c'est le **nonce/compteur** (§1, §4).

---

## 3. Q3 — Le MATCH (EP 0x08) d'un gabarit macOS sous Linux natif : jouable ou muré ?

### Où vit le gabarit (VU `pivot_match_macos.md §2`)
Deux véhicules, tous deux **scellés par le SEP** : (1) **catacomb LTFC** (sbio 0x6c/0x6d, blob chiffré par uid, stocké
côté démon, ré-importé au boot) ; (2) **lockers xART** (liaison gabarit↔keybag `kc_wrap` + keybag utilisateur). VU :
l'enrôlement ne produit **que des SAVE master 0x01** (0 locker neuf) → le gabarit/état est scellé **dans le master
partagé** (`handler_0x13.md §6.1/§6.2`).

### Le binding de -11 s'applique-t-il aux GABARITS ?
- **DÉDUIT (fort)** : le gabarit/keybag est scellé **dans l'époque du master** sous laquelle l'enrôlement a eu lieu.
  Le `-11` de J29 = « objet scellé sous master A, présenté à une session sous master B ». **Route B sert le master A
  lui-même** → la session EST sous master A → la même vérification d'intégrité **passe** au lieu d'échouer.
- **→ le match d'un gabarit macOS sous Linux natif est JOUABLE**, à **condition exacte** de servir une **époque macOS
  COHÉRENTE et COURANTE** (master + lockers + catacomb du **même** scellé d'enrôlement). Ce n'est **pas** le mur -11.
- Le **transport du match** est déjà acquis : unlock = **EP 0x08 pur** (0x23→…→0x09), **sans ACM, sans keybag
  pré-ouvert** (VU trace, `pivot_match_macos.md §1`) ; init capteur + key exchange **vérifiés natifs** n=5. L'AP est un
  **pur relais** (aucune crypto AP, VU).

### Réserve honnête
- Que le SEP accepte une époque **d'origine macOS** servie par un AP Linux à un boot natif **sans re-sceller** =
  **plausible** (chaînage-VU de notre époque + relais-pur + même clé d'appareil) mais **jamais démontré pour une
  origine macOS** → **TROU**.
- Sous-risque **« gabarit présent mais keybag non liable »** : si le **catacomb** (scellé-par-uid) et les **lockers
  xART** servis ne sont pas **mutuellement cohérents** avec l'époque du master, le verdict 0x09 peut sortir mais
  l'ouverture keybag rater. **INCONNU** (`pivot_match_macos.md §4.4`).

---

## 4. Q4 — Anti-rejeu : une époque macOS « avancée » est-elle acceptée par un SEP natif ?

- **VU vérifié** : servir au SEP l'époque **qu'il a scellée en DERNIER** → accepté sans re-sceller (chaînage n=2). Servir
  une époque **périmée** (compteur avancé depuis) → le SEP **re-scelle** (SAVE) ou refuse (essai SERVE_GL, `gigalocker.md`).
- **Conséquence dure pour Route B** : toute époque macOS **déjà capturée** (traces c*/13.7.8) est **STALE** — nos scellés
  frais natifs (J4+, « Touch ID macOS invalidé ») ont **avancé le compteur** bien au-delà. La servir **maintenant** =
  refus attendu.
- **Réconciliable ?** OUI mais **sur un fil** : il faut **(1)** enrôler sous macOS **en dernier** (compteur = K courant),
  **(2)** extraire l'époque en lecture seule, **(3)** la servir à un boot natif **AVANT tout nouveau scellé natif**
  (sinon K avance → stale → refus). C'est exactement la contrainte d'ordre de `pivot_match_macos.md §3`.
- **Pas réconciliable par la force** : on ne peut PAS « remonter » le compteur ni revalider une époque stale (nonce ROM,
  pas d'API set/seed — VU §1). La seule époque servable est **la dernière réellement scellée sur le silicium**.

---

## 5. VERDICT (franc)

**(a) Dérivation du master xART** — **fonction du store servi + garde anti-rejeu matériel** (VU chaînage n=2 + VU nonce
ROM). **PAS** infalsifiable au sens « re-dérivé indépendamment du store ». La clé d'appareil = même silicium → un
master scellé par macOS **se vérifie** nativement.

**(b) Faire coïncider le master natif avec celui de macOS** — **OUI / INCERTAIN-mais-contrôlable.** L'UUID d'OS est à
nous (`/chosen`→`/etc/sepd/os_uuid`) : on peut présenter l'UUID macOS. Le seul élément non contrôlable est le
**nonce/compteur**, qui n'interdit pas de coïncider — il impose seulement que l'époque macOS servie soit **la
dernière scellée** (fraîcheur), pas une ancienne.

**(c) Match d'un gabarit macOS sous Linux natif** — **JOUABLE, PAS muré par le binding de -11.** Le -11 venait d'un
*mismatch* de master ; Route B fournit le bon master, donc la vérification d'intégrité du gabarit/keybag **passe** au
lieu d'échouer. Reste deux TROUS non testés (acceptation d'une époque d'origine macOS ; cohérence catacomb↔xART), pas
un mur crypto connu.

**(d) CONCLUSION — Route B = filet RÉEL mais CONDITIONNEL (Albert a tort sur « même mur que -11 », a raison sur
« fragile »).**
- **Pourquoi réel** : Route B ne combat pas le master (comme l'import J29) — elle le **sert**. Le binding `HMCK/SIGN`
  (gabarit/keybag) ↔ master, qui **tue** l'import, est précisément **satisfait** quand on sert le master d'origine.
  C'est la seule des pistes de repli qui attaque le problème par le bon bout.
- **Pourquoi conditionnel (3 verrous, du plus dur au plus mou)** :
  1. **Fraîcheur** (dur, VU) : enrôlement macOS doit être le **dernier scellé** ; **zéro scellé natif après**. Sinon
     stale → refus. Non contournable (nonce ROM).
  2. **Acceptation d'origine macOS** (TROU, DÉCISIF, jamais testé) : le SEP charge-t-il une époque **macOS** servie par
     un AP Linux **sans re-sceller** ? Plausible (chaînage-VU + relais-pur + même clé d'appareil), non démontré.
  3. **Ingénierie + cohérence** (mou) : parser le `.gl` (6 MiB) et le fichier catacomb, servir master+lockers+catacomb
     **cohérents** de la même époque. Tâche d'ingénierie + sous-risque « keybag non liable » si incohérent.

**Ce qui tranche, SANS doigt et SANS écriture SEP** (l'expérience la moins chère, déjà cadrée `pivot_match_macos.md §3
étape 4) : enrôler sous macOS → extraire l'époque courante en RO → la servir à un boot natif → **observer si le SEP
reste idle SANS re-sceller (0 SAVE) et annonce sbio + keybag présent**. **0 SAVE = Route B ouverte** (il ne reste que la
passe de match au doigt). **Re-seal/refus = Route B murée par la fraîcheur** (et il faut repenser hors périmètre). Ce
test lève le verrou 2 sans risque.

**En une ligne pour Albert** : *le mur de -11 ne s'applique PAS à Route B — -11 venait d'avoir le mauvais master, Route
B donne le bon. Le vrai (et seul) verrou de Route B est la **fraîcheur** (enrôler macOS en dernier, zéro scellé natif
après), et une étape jamais testée (le SEP accepte-t-il l'époque macOS servie par Linux ?) qui se tranche par une
simple observation « 0 SAVE », sans doigt ni écriture.*

---

## 6. Points ouverts (honnêtes, non masqués)
- **INCONNU (SEPOS)** : la clé qui enveloppe `HMCK`/signe `SIGN` du keybag/gabarit est-elle liée au **master xART**
  (par-époque) ou au **UID matériel brut** ? Les deux lectures rendent Route B jouable (même silicium), mais seule la
  1ʳᵉ explique proprement le -11 de J29. `sks_keybag_unlock.md §16.8`.
- **INCONNU (SEPOS)** : le SEP incorpore-t-il l'**UUID d'OS** dans le scellé du master ? Si oui, servir le master macOS
  exigera de présenter l'UUID macOS (contrôlable, mais config jamais testée).
- **TROU** : acceptation d'une époque **d'origine macOS** servie par un AP Linux (verrou 2) — jamais testé.
- **TROU** : cohérence **catacomb LTFC ↔ époque xART** ; risque « gabarit présent, keybag non liable ».
- **Ingénierie** : parse du conteneur `.gl` (6 MiB) et du fichier catacomb du démon — non fait.
- Rien `vérifié` matériel pour Route B ; les briques amont (boot SEPOS, xART natif, chaînage n=2, init capteur, relais)
  le sont (`pivot_match_macos.md §3`, `verification_status.md`).

*Reverseur, 2026-12-08. Faits VU : master = blob servi+validé (chaînage n=2), 2 masters sans UUID, nonce ROM
infalsifiable, UUID d'OS lu de /chosen (contrôlable). DÉDUIT : -11 = mismatch de master ; Route B sert le bon master
→ binding satisfait, pas muré. Verrou réel = fraîcheur + une acceptation d'origine macOS non testée, trancheable par
une observation « 0 SAVE » sans doigt. Liens : `sks_keybag_unlock.md §16`, `pivot_match_macos.md`, `handler_0x13.md`,
`xart_native_policy.md`, `gigalocker.md`, `voie_nonce.md`.*
