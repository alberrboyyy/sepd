# native_enroll_gate_j40.md — J40 : le 0x03 de J39 attend-il l'ACK du SAVE master ? (SAVE acquittés, store de production)

2026-12-21 — driver (ALARM, Opus 5.5, hors matériel). Protocole uniquement : aucun handle, credential, secret ni contenu
de SAVE n'est recopié ici (longueurs, comptes, constantes). Légende : **VU**, **DÉDUIT**, **INCONNU**, **JAMAIS TESTÉ**.
Rien n'est `vérifié`. Script : `pending/j40_native_enroll_gate_ack.sh` (1er run = go Albert). Niveau noyau :
`allow_sks=31`. Binaires : `~/kbuild/j40` (`SHA256SUMS.j40`). Décision d'Albert (2026-12-21) : ACK des SAVE autorisé,
**uniquement** de façon cohérente dans le store de production `/var/lib/sepd-epoch` ; l'avance de l'époque Linux et la
persistance du keybag de test uid 1000 sont acceptées.

---

## 1. Point de départ (VU, J39 `logs/20261221-191053_j39-native-enroll-gate`)

- Init catacombe 0x6b/0x2d(−1)/0x6b : catacombe système 0x1 → 0x3 ; chaîne keystore/ACM complète acceptée (0x7c PARAM 0,
  ContextCreate TAG 1, VerifyPolicy 0 → 1, Externalize ×2, 0x8c PARAM 0).
- 1 SAVE master (TYPE 0x01, sélecteur 0x0103, 857 o) **112 ms après le 0x7c**, différé (ni ACK ni réponse) ; aucun autre
  SAVE ensuite. Même SAVE après le 0x7c en J35-J38 (n=5 au total).
- 0x03 : **plus de code 1, mais aucune réponse en 6 s**. Même signature que mk26 (0x09 silencieux derrière un SAVE
  différé). HYPOTHÈSE : le SEP attend l'ACK de ce SAVE avant de répondre au 0x03.

## 2. Ce que change J40 (et rien d'autre)

J39 à l'identique (mêmes `sbiod`, `sks_setenv`, overlays, calibration ; mêmes trames), sauf :

| | J39 (30) | J40 (31) |
|---|---|---|
| paramètres xART | `allow_xart_save_ack=0 xart_save_policy=1` | `allow_xart_save_ack=1 xart_save_policy=2` (imposés au probe) |
| SAVE | différé (jamais d'ACK, jamais remis à sepd) | remis à sepd **dans la fenêtre J40**, persisté **puis** acquitté |
| store servi | copie jetable de `/var/lib/sepd-epoch` | `/var/lib/sepd-epoch` lui-même (store d'époque, journal) |
| 0x03 | dès le 0x8c + Externalize OK | idem, **et** tous les SAVE remis acquittés (attente ≤ 2,5 s ; sinon 0x03 NON envoyé) |
| fin | arrêt après la lecture | écoute 10 s (SAVE toujours acquittés), puis calme EP 0x13 (5 s), puis arrêt de sepd |

### 2.1 Fenêtre et budget d'ACK (`xart_gate::j40_save_admit`)

- **Fermée** depuis le boot jusqu'au verdict « verify_secret **0x7c PARAM 0 sous déverrouillage** » de notre keybag
  (même condition `vs_ok` que celle qui autorise le scrd). Un SAVE avant = `Halted` **sans ACK**, rien remis à sepd,
  store intact. VU J35-J39 : aucun SAVE avant ce point.
- **Ouverte** ensuite jusqu'à la fin de la session, au plus **`J40_MAX_SAVES` = 8** SAVE remis au démon. Le 9e =
  `Halted` sans ACK (budget appliqué à la réception, le 8e ACK ne coupe pas l'écoute). sepd garde son propre plafond (48).
- Justification de 8 : attendu **1** (VU, J35-J39) ; dans la trace macOS d'enrôlement (ENR), **0 SAVE entre le 0x03
  (L6003) et la sauvegarde du gabarit 0x6c/0x37 (1er SAVE à L6383)**, que J40 n'envoie jamais. Les rafales macOS vues
  ailleurs (login ENR L2167-L2193 : 10 SAVE en 1,5 s) ne correspondent à rien que J40 joue. 8 = l'attendu + marge, sans
  ouvrir une boucle.
- La fenêtre « lockState uid 501 0x02xx » de mk27-mk30 (`save_window_ok`) ne s'applique pas au niveau 31 (pas de chaîne
  keybag macOS ici) ; une notification uid 501 éventuelle ne l'ouvre pas.

### 2.2 Persistance avant ACK

`sepd` = le binaire de mk30 (sha `c90577e9…`), mode xART simple (`--store/--os-uuid-file/--dev`) sur un dossier qui a un
`journal`, donc **mode store d'époque** (`docs/store_persistant.md` §3) : ligne `intent` (fsync) → `<nom>.next` durable →
réponse au noyau (le noyau envoie l'ACK) → bascule (`prev/`, rename) → ligne `acked`. Ce chemin de sepd (`xart_loop` +
`Daemon::commit`) est celui de `sepd serve` en mk30 (n ≥ 8 sessions) ; le mode simple sur un store d'époque a été chargé
en J39 (copie, 0 SAVE). Pas de nouveau sepd : aucun code neuf côté store.

### 2.3 Arrêt propre

Après la réponse au 0x03 (ou le silence de 6 s), le script attend 10 s (sepd sert et acquitte toujours), puis exige que
`sepd.log` reste immobile 5 s et ne se termine ni par une requête sans réponse (`< seq`) ni par un `SAVE PERSISTED` pas
encore basculé (`switched`), au plus 40 s ; puis SIGTERM. Un SAVE émis après l'arrêt n'est ni acquitté ni persisté (le
store reste l'image de la dernière époque acquittée ; VU n=3 : un SAVE non acquitté n'empêche pas de resservir l'époque
précédente). Un arrêt sans calme est signalé ; le journal du store règle alors le SAVE ouvert au démarrage suivant
(règle des deux candidats, `store_persistant.md` §4).

### 2.4 Avant / après

- Avant : `sepd store verify` (refus si `SAVE NOT FINISHED` ou si pas `OK: files == journal`), manifeste sha256, **copie
  froide** `logs/<run>/epoch_froid_avant` (root 0700, ignorée par git). Elle sert à **l'analyse** (diff du journal, tailles),
  **jamais à un retour arrière** : après un ACK, resservir cette copie = époque en retard sur le compteur du SEP =
  désynchronisation (cause connue des DFU).
- Après : `sepd store verify`, génération avant → après, manifeste, copie froide `epoch_froid_apres`, lignes de journal
  ajoutées (nom de fichier, longueur, sha256 ; pas de contenu).

## 3. Code (niveau 31)

- `sep-proto/src/xart_gate.rs` : `SAVE_ACK_J40_LEVEL = 31`, `J40_MAX_SAVES = 8`, `J40Save`, `j40_save_admit`,
  `j40_save_params_ok` ; `save_policy_ok` admet la policy 2 à 25 **et 31** ; `sks25_save_ack_ok` couvre 31 (test
  `j40_ack_window_and_budget`).
- `kmod/sep_native.rs` : 31 ajouté à **tous** les ensembles et `match` qui contenaient 30 (`sks_full_identity`,
  `defer_keystore`, `sks_unlock_level`, `scrd_context_level`, `enroll_level`, `j37_level`, `j38_level`, `j39_level` (30|31),
  `pinned_pass_level`, nombre d'enregistrements, `ready` du différé, identité de `write_iter`, message d'outil,
  `j36_enroll_gate`, bio level 3, borne `allow_sks ≤ 31`) — **sauf** la clause « 27..30 exigent policy 1 / save_ack 0 »,
  remplacée pour 31 par `j40_save_params_ok` (policy 2 + save_ack 1 obligatoires). Nouveau : `j40_level`, champ
  `j40_window`, `J40_ACK_SETTLE_MS`, `j40_wait_acked` ; dans `on_xarm`, la porte J40 passe avant `save_action` ; dans
  `j37_chain`, ouverture de la fenêtre au 0x7c PARAM 0 puis attente de l'ACK avant le scrd ; avant le 0x03, attente que
  tous les SAVE remis soient acquittés. Écritures SKS (0x12) et scrd (0x0a) toujours derrière `allow_sks` (défaut 0) ;
  ACK xART derrière `allow_xart_save_ack` (défaut 0).
- Tests : sep-proto lib 139, sbiod 25 + 18, sks-setenv 18 + 4, sepd 7 + 4 + 6 verts ; `tests/replay.rs step5_57` rouge
  avant ce travail (inchangé). `.ko` `c2eef341…` (vermagic 7.3.7-1-1-ARCH).

## 4. Ce que ce run ne fait pas

Aucune pose, aucun doigt, aucun 0x27/0x7d/0x08/0x6c/0x37, aucun 0x6d, aucune catacombe macOS, uid 501 jamais touché,
HRLB du store non touché, aucun 0x70/0x71.

## 5. Commande et lecture des résultats

```
pending/j40_native_enroll_gate_ack.sh --selftest      # ne touche rien
sudo pending/j40_native_enroll_gate_ack.sh            # juste après un reboot, sans mk30, service désactivé ; go Albert
```

| observation | lecture | suite |
|---|---|---|
| `FENÊTRE D'ACK OUVERTE`, `SAVE acquitté #1/8`, puis `VERDICT sbio 0x03 … ACCEPTÉ (ack 0xfc)` | **le 0x03 attendait l'ACK** (n=1) | J41 : 0x7d, poses (doigt = Albert), puis 0x6c/0x37 |
| SAVE acquitté, 0x03 **toujours silencieux** 6 s | l'ACK ne suffit pas ; autre attente (0x18 device_state_transition sur −1000 ?, `native_enroll_gate_j39.md` §2.5) | comparer les mots spontanés des 10 s d'écoute |
| 0x03 → `TAG 0xff` code | nouveau refus : lire le code | analyse |
| `J40 : SAVE xART reçu AVANT le verify_secret` (Halted) | un SAVE plus tôt que J35-J39 : store intact | analyse ; rien n'a été acquitté |
| `0x03 (J40) : NON ENVOYÉ — … acquitté(s)` | sepd n'a pas acquitté à temps (voir `sepd.log`, STOP ?) | lire sepd.log, store verify |
| `budget de SAVE atteint` | > 8 SAVE : comportement neuf | analyse avant tout re-run |
| store : génération +N, `OK: files == journal` | époque avancée de N, cohérente | prochain boot mk30 (§6) |

## 6. Après le run : le service repart du store avancé

Le prochain `sudo pending/mk30_serve_go.sh` (après reboot) sert `/var/lib/sepd-epoch` tel que J40 l'a laissé (génération
+N). C'est voulu : c'est la seule époque cohérente avec le compteur du SEP. Ce qui pourrait casser (INCONNU) : le master
xART contient désormais l'état laissé par le keybag de test uid 1000 ; l'init mk30 (load_keybag macOS uid 501, 0x0228,
match) n'a jamais tourné après un tel état. Comment le voir : boot SEPOS / fetch master refusé (dmesg, Halted au début) ;
`sepd serve: init en ÉCHEC` ; pas de « FENÊTRE D'ACK OUVERTE : lockState uid 501 » ; Halted « SAVE xART reçu AVANT
lockState uid 501 ». Dans ces cas : ne pas resservir la copie froide ; noter, reboot (Albert), analyser ; filet = backup
disque + DFU (macOS sacrifiable, accepté).
