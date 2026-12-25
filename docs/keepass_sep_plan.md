# keepass_sep_plan.md — phrase maître KeePassXC scellée par le SEP, rendue seulement après un match

2026-12-20 — analyste (ALARM, lecture seule, aucun matériel, aucune écriture SEP). Protocole uniquement : aucun octet
de clé, de jeton ou de corps scellé n'est recopié ici (offsets, longueurs, valeurs de champs de contrôle seulement).
Rien ici n'est `vérifié`. Légende : **VU** (lu dans une trace / un log), **DÉDUIT** (raisonnement), **JAMAIS TESTÉ**.

**Contrainte d'Albert (ferme)** : pas de version logicielle. Le secret est scellé par le SEP, et le SEP ne doit pouvoir
le rendre qu'après un match. Un `sepd` menteur ou compromis, sans doigt, ne doit rien obtenir.
Modèle d'attaquant retenu : root sur ALARM (parle à l'EP 0x12/0x08 via le module, `sepd` remplacé sur disque), sans doigt.

---

## 0. Mise à jour du 2026-12-25 : ce qui change, et la piste retenue

Concept seulement. Rien n'est codé, rien n'est `vérifié`. Cette section l'emporte sur les §1 à §4 là où elles se contredisent.

**Ce qui tombe dans l'ancienne version**
- « Le keybag s'ouvre sans aucun secret » (§1, §2.4) n'est pas démontré, et sans doute faux : le blob de `0x04` et `0x18` est le
  passcode donné à `create_keybag` (VU, `native_keybag_passcode.md` §2). Avec un mauvais secret ou sans blob : JAMAIS TESTÉ.
- `create_keybag` avec secret est accepté (VU, J35) et l'erreur 94 de ContextCreate est levée (VU, J37).

**X1, keybag ouvert par un secret : insuffisant seul (DÉDUIT).** Rangé sur le disque, le secret est lisible par root. Tapé, il peut
être copié par un `sepd` piégé avant la saisie. La classe 7 reste utilisable keybag verrouillé (VU, macOS) : viser la classe 6.

**X2, clé créée dans le SEP avec une règle « biométrie » : piste retenue (DÉDUIT).** EP 0x12, commande `0x22`, opérations `oc` (créer),
`oe` (chiffrer), `od` (déchiffrer). La règle voulue : déchiffrer exige un contexte ACM crédité par un match sur la base
d'empreintes courante. Le code du disque ou le passcode ne doit pas suffire.
- VU dans les captures macOS : `0x22` accepté avec des règles sans biométrie, clé utilisable après reboot.
- JAMAIS VU : une règle biométrique, un refus, ni l'égalité supposée entre les champs de la règle et les réponses sbio 0x33 et 0x36.
- Limites : root déjà actif peut profiter d'un vrai toucher ; la clé est en clair en mémoire après usage ; un keybag recréé perd la
  clé. Toujours garder une deuxième façon d'ouvrir la base KeePass.

**Essais, dans l'ordre.** Octets constants de test, jamais une vraie phrase. Chaque premier run demande un go.

| essai | doigt | question | résultat attendu |
|---|---|---|---|
| X2-A | non | `oc`, `oe`, `od` natifs avec règle ouverte, puis `od` après reboot | acceptés |
| X2-B | non | règle biométrique : `od` sans contexte, avec contexte crédité par passcode, avec règle réécrite | trois refus ; un seul accepté tue X2 |
| X2-C | oui | `od` avec contexte crédité par un match | accepté |

Pas de réenrôlement définitif avant X2-B.

---

## 1. Verdict (en tête)

**Piste principale (classe de clé évincée au verrouillage + déverrouillage par le match) : MURÉE dans le modèle
actuel, par raisonnement (DÉDUIT fort), avant toute expérience.** Cause unique : le keybag uid 501 s'ouvre **sans
aucun secret** à chaque boot (chaîne rejouée `0x03 0x0d 0x05 0x04 0x18` → `0x0228`, §2.4). Tout ce qu'on scelle sous ce
keybag est donc déscellable par root : il reboote (ou attend le prochain boot), rejoue la chaîne comme `sepd` le fait
déjà, puis `kc_unwrap`. Le match n'est jamais le seul chemin vers la clé de classe.

Ce qui reste ouvert : une seule expérience (E1, §5) dit si le mur est **définitif** ou s'il existe une sortie
« keybag à vrai secret » (X1, §4). Le mécanisme « match → le SEP rouvre le keybag tout seul » existe bien sous macOS
(VU, §2.2) ; c'est la porte d'entrée sans secret au boot qui casse la garantie, pas le match.

---

## 2. Faits

### 2.1 kc_wrap / kc_unwrap natifs (VU, mais sur un autre keybag)
- J24/J25 : `kc_wrap` keyclass 7, 32 o → 40 o, accepté PARAM 0 ; `kc_unwrap` rend les 32 o octet-près ; 0 SAVE xART
  (`sks_keybag_unlock.md` §11.1-§11.4 l.806-870, §12.3-§12.6 l.928-962 ; `logs/20261207-172341_j25-native-enroll-roundtrip/`).
- **Portée réelle** : handle `0xfffffc18` (= −1000), keybag SYSTEM **créé neuf à chaque run** sans passcode, pas le
  keybag uid 501 rejoué. Le blob ne survit pas au reboot (§12.5 l.953-958). `kc_wrap` sur −501 en natif : **JAMAIS
  TESTÉ** (aucun `kc_wrap` dans `logs/*/kernel.log` hors J24/J25, handle −1000 seulement).
- Toujours 32 o d'entrée (natif et macOS). Une entrée d'une autre longueur : JAMAIS TESTÉ.

### 2.2 Sous macOS, le match rouvre le keybag côté SEP, sans requête AP (VU, 2 captures, 2 versions)
Séquence complète verrouillage → doigt → déverrouillage :

| étape | 13.7.8 ENR `traces/20261206-012002_…/sep.log` | 13.5 C11 `traces/20261108-025802_…/sep.log` |
|---|---|---|
| écran verrouillé : `> 0x12 0x18 device_state_transition` len 0x74, rép. DATA bit0 = 1 | L7583-7585 | L1496-1497 |
| lockState `0x0209` | L7587 | L1498 |
| ~12-18 s plus tard : `> 0x12 0x2f handle_timer_fire` len 0x60 | L7827 | L1642 |
| `< 0x12 TAG 0x01` ×3 (verrouillage : volume, keybag utilisateur, −6), rép. `0x006c0001` | L7829-7835 (−502) | L1643-1646 (−501) |
| `> 0x08 0x09` (doigt bon, 0x06 avec jeton ACM 16 o) | L8103 | L2011 |
| `< 0x12 TAG 0x00` ×3 (déverrouillage) **sans aucune requête AP 0x12 entre les deux** (seul un SAVE USER-xART EP 0x13 + ACK) | L8107-8111 | L2015-2017 |
| lockState `0x0208`, puis réponse `0x09` | L8113-8115 | L2018 |
| doigt refusé : aucune notif 0x12 | fen. 07 : `0x09` refusés L9032-L9194…, aucune `< TAG 0x00` | L1923 |

- Les notifs de déverrouillage arrivent **avant** la réponse au `0x09` : rien du `match_info_t` (0xca2 o) n'est repassé
  au SEP pour obtenir l'ouverture (VU, ordre des lignes). La liaison match ↔ autorisation est **en amont**, dans le
  jeton ACM 16 o à `0x06 +0x97` (55/55 passes macOS à verdict, `match_code1_diff.md` §4 l.95-110).
- Forme du verrouillage (VU, octets de contrôle) : `0x18` « lock » (`sep.log.ool/004134_12_A.bin`) = handle −502 @+0x60,
  **+0x64 = 1, +0x68 = 1**, pas de blob ; `0x18` « unlock » (`001825_12_A.bin`) = +0x64 = 0, +0x68 = 0, puis le short
  name. `0x2f` (`004271_12_A.bin`) = seul +0x58 = 1. Nom `0x2f` = `handle_timer_fire` (`sks_ipc_negotiation.md` l.96,
  `source: kext`). `0x2f` envoyé trop tôt répond `0x006c0000` sans notif (C8, 2/6, `messages.md` l.765).
- Aucun SAVE xART entre `0x18` lock et `0x2f` (ENR L7570-L7845, VU n=1 fenêtre).

### 2.3 Natif : le match token-less ne change pas l'état du keybag (VU, car déjà ouvert)
mk29 (`logs/20261220-025557_mk29-reduced-p3-macos-kbchain/kernel.log`) : notif `TAG 0x00 DATA 0xfffffe0b` puis
`0x0228` après la chaîne (l.582-590) ; deux verdicts uid 501 (l.686, l.776), lockState reste `0x0228`, aucune notif
EP 0x12 après. Production : `matchFlags = 0` (auto-match, `sbio_gate.rs` l.716-723), `MV=112`
(`pending/mk30_serve_go.sh` l.50) ⇒ la variante ForUnlock (`MV_FOR_UNLOCK`, `sbio_gate.rs` l.823) n'a **jamais** été
envoyée. **JAMAIS TESTÉ** : un match token-less à `0x0209` (keybag évincé) rouvre-t-il le keybag ?

### 2.4 La porte sans secret (VU)
- Chaîne de login macOS rejouée en natif, 5/5 PARAM 0, **aucune preuve de mot de passe** (mk29 l.582-590 ;
  `ETAT.md` l.69).
- Keybag uid 501 **créé** nativement + `change_lock_state` cible 0 sans credential → déverrouillé (J32,
  `logs/20261214-231404_j32-catacomb-first/`).
- Sous macOS, le déverrouillage par mot de passe passe par `fv_unwrap_vek 0x41` (blobs de volume + matière dérivée du
  mot de passe côté userland, dérivation INCONNUE) avant `0x18` (`sks_keybag_unlock.md` §6.3 l.244-257).

### 2.5 Classes de clé (DÉDUIT + VU partiel)
- Classes vues sur `kc_wrap`/`kc_unwrap` macOS (comptage ad hoc sur les OOL A, u32 @+0x64) : ENR, 2F, delete-pwd →
  {6, 7, 8, 10, 11} sur −501/−502, 13 sur handle −1. Classe 9 jamais vue. 6 apparaît 2-5×, uniquement keybag ouvert.
- Public (`apple-oss-distributions/Security`, `tests/secdmockaks/mockaks.m`) : `lockClassA` (verrouillage) marque
  verrouillées `key_class_a, ak, aku, akpu` ; `ck, cku, c` ne le sont qu'avant le 1er déverrouillage (`lockClassA_C`).
  Les valeurs numériques n'y sont pas.
- **DÉDUIT (hypothèse)** : 6 = `ak` (WhenUnlocked), 7 = `ck` (AfterFirstUnlock), 8 = `dk`, 10 = `cku`, 11 = `dku`
  (numérotation trousseau 6-11, cohérente avec l'ensemble vu). Donc **keyclass 7 n'est PAS évincée au verrouillage** ;
  la classe à viser serait **6** (ou 9 `aku`). Aucune chaîne d'énum dans le kext pour le confirmer
  (`sks_keybag_unlock.md` §10.8 l.789-796).
- Indice VU de gating par l'état : `kc_wrap` −502 classes 7 et 10 → **PARAM 0xfe** avant le 1er login du compte neuf
  (ENR L2986, L2990). Classe 6 refusée keybag verrouillé : JAMAIS VU.
- Public APS-3 (`integration_systeme_public.md` l.301, l.356-358) : avec Touch ID, les clés de la classe la plus haute
  ne sont pas jetées au verrouillage mais enveloppées par une clé du sous-système bio, rendue au match ; perdue au reboot.

---

## 3. Pourquoi la piste principale est murée (DÉDUIT)

1. Pour sceller en classe 6 il faut la clé de classe 6 disponible ⇒ keybag ouvert ⇒ en natif, ouvert par la chaîne
   sans secret.
2. Si le SEP l'accepte (E1 = oui), root obtient la même clé à n'importe quel boot par la même chaîne : reboot → chaîne
   → `kc_unwrap`. Aucun doigt. **Mur définitif** pour ce keybag.
3. Si le SEP la refuse (E1 = non : le `0x0228` rejoué n'aurait pas les vraies clés de classe), on ne peut pas sceller
   du tout sous −501 sans le vrai mot de passe → seule sortie : X1.
4. Même sans reboot : si un `0x04`/`0x18` cible 0 sans credential rouvre le keybag après `0x2f` (E4), root n'a pas
   besoin du doigt non plus.
5. Le mécanisme APS « clé bio rendue au match » n'apporte de garantie que si **le seul autre** chemin vers la clé de
   classe exige un secret absent de la machine. Ici, il n'y en a pas.

## 4. Sorties possibles (brèves)

- **X1 — keybag ouvert au boot par un vrai secret tapé** (mot de passe macOS via `fv_unwrap_vek 0x41`, ou keybag natif
  à passcode via `change_secret`). Murée aujourd'hui : `change_secret` natif −13 (§9, §14 de `sks_keybag_unlock.md`),
  `create_keybag` avec secret réfuté (§9.6.1), dérivation userland du credential `0x41` inconnue (§6.3). Si X1 s'ouvrait,
  la séquence de §2.2 (lock → 0x2f → match → `0x0208` → `kc_unwrap` classe 6) deviendrait la bonne, et E2-E5 utiles.
- **X2 — objet ACM lié au match** (le vrai design Apple : clé/élément avec contrainte ACL bio, `kACMKeyAclConstraintBio`,
  `acm_public_sources.md` l.95-99) : le SEP crédite un contexte ACM identifié par le jeton 16 o du `0x06`. Notre match
  est token-less ; `ContextCreate` natif → erreur SEP 94 (`acm_token.md` l.935-966). Murée tant que le mur ACM tient.
- **X3 — autre opcode** : rien dans la table SKS (`sks_ipc_negotiation.md` l.74-103) ne ressemble à « unwrap si match »
  hors ACM ; `perform_operation 0x22`/`generic_operation 0x1a` = DER ACM, même mur. Non instruit.

## 5. Expériences matériel, dans l'ordre (aucune lancée)

| # | but | classe d'écriture SEP | statut → go |
|---|---|---|---|
| **E1** | après la chaîne de boot (éprouvée), `kc_wrap` classe 6 puis 7 sur −501 (32 o constants), puis `kc_unwrap` | `kc_wrap/kc_unwrap` déjà éprouvés (J24/J25, 0 SAVE) mais **handle −501 et classe 6 jamais testés**, script neuf | **go Albert** |
| E2 | verrouiller nativement : `0x18` lock (+0x64 = 1, +0x68 = 1, len 0x74) puis, ≥ 15 s après, `0x2f` ; attendu `< TAG 0x01 DATA 0xfffffe0b` + `0x0209` | **classe neuve** (verrouillage keybag) | go Albert |
| E3 | après E2 : `kc_unwrap` classe 6 (attendu refus) et 7 (attendu OK) | relève de E1 | go (script neuf) |
| E4 | après E2 : `0x04`/`0x18` cible 0 sans credential ; s'il rouvre, mur même sans reboot | classe éprouvée (unlock), contexte neuf | go Albert |
| E5 | après E2, doigt : passe token-less `mf 0x00`, puis variante ForUnlock `mf 0x01` ; observer `< TAG 0x00 −501` + `0x0208`, puis `kc_unwrap` classe 6 | match éprouvé ; à `0x0209` et `mf 0x01` jamais testés | go Albert + doigt |

Ordre : **E1 d'abord**, il suffit à conclure. E1 = accepté → mur définitif (pas besoin de E2-E5 pour la contrainte
d'Albert ; E2/E4/E5 restent instructifs pour le cas « sans reboot »). E1 = refusé → instruire X1 avant E2-E5.
Filet habituel (backup + DFU). Le verrouillage (E2) ne déclenche pas de SAVE sous macOS (§2.2), mais ce n'est pas
prouvé en natif.

## 6. Intégration KeePassXC (si une voie s'ouvre un jour)

- Phrase ~35 caractères > 32 o (seule longueur `kc_wrap` vue) → enveloppe : clé aléatoire K (32 o) scellée par
  `kc_wrap` ; phrase chiffrée AES-256-GCM sous K. Fichiers : `/var/lib/sepd/keepass.kcw` (blob 40 o) +
  `/var/lib/sepd/keepass.enc`, root 0600. Alternative : refaire la base avec un keyfile = K (`--key-file`),
  sans phrase.
- Appel : `sepctl keepass` → `sepd` (match → `kc_unwrap` → K) → déchiffre → écrit la phrase sur un pipe vers
  `keepassxc --pw-stdin <base.kdbx>` (GUI) ou `keepassxc-cli open <base.kdbx>` (lit stdin hors TTY). Jamais en argv
  ni en variable d'environnement.
- En mémoire : K transite par le tampon B12 du noyau (`kc_unwrap`, +0x5c, + 16 o non identifiés @+0x78) puis `sepd`
  (mlock, effacement aussitôt), la phrase claire par le pipe puis dans KeePassXC. Inévitable : la garantie SEP porte
  sur **quand** K sort, pas sur qui le voit une fois sorti.
- Note : sans E1-E5 positifs, ce montage ne serait qu'un verdict booléen de `sepd` → exclu par Albert.
