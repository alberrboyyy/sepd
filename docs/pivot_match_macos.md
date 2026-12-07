# Pivot « MATCH-sous-macOS » : enrôler une fois sous macOS, matcher nativement sous Linux

2026-12-07 — reverseur (Opus 4.8). But : trancher si la piste de repli **MATCH-sous-macOS** est viable ou murée,
en séparant STRICTEMENT ce qui est **VU** (lu dans un binaire ou une trace), **hypothèse** (interprété) et **TROU**
(non testé). Synthèse de l'existant — **rien de neuf n'a été envoyé au SEP, aucun code modifié, aucune clé/secret
extrait.** Tout fait binaire = `source: kext` ; tout fait trace = `source: trace`. **Rien ici n'est `vérifié` au sens
matériel** sauf mention explicite reprise de `verification_status.md`.

Idée de la piste (Albert) : enrôler le doigt **une seule fois sous macOS** (gabarit créé/scellé par macOS), puis le
driver Linux natif fait **uniquement le match** (sbio EP 0x08 : key exchange, relais capteur, verdict) — **pas d'ACM,
pas d'enrôlement natif**, pour contourner le mur ACM ContextCreate err 94 (`acm_token.md §15-16`, mémoire
`acm-wall-verification-pivot`).

Sources lues : `docs/sbio_match_trace.md` (2026-12-07, le doc pivot), `sbio_match.md`, `sbio_keyexchange.md`,
`sbio_session.md`, `sbio_enroll.md §10`, `voie_nonce.md`, `keybag_replay_analysis.md`, `xart_native_policy.md`,
`verification_status.md`, `handoff.md`, `messages.md §SBIO 0x6c/0x6d/0x54`, `acm_token.md`, `journal.md`,
logs `20261207-*_j20..j22`.

---

## 1. Q1 — Le match-pour-déverrouillage est-il EP 0x08 pur, sans ACM ni keybag pré-ouvert ?

### VU (trace matérielle 13.7.8 et 13.5 — `sbio_match_trace.md §0/§A/§A-bis/§D/§E`)

- Un **unlock-par-touch réel** sur le fil = **EP 0x08 pur** : `0x23 → 0x06 → 0x65(image) → 0x07 → 0x28 → 0x09(verdict)
  → 0x1f → 0x22 → 0x0b → 0x70 → 0x21`. **AUCUN armement 0x27/0x25** (3/3 cas + C3 13.5) → **aucun acmContext n'est
  transmis au moment du match d'unlock**. `source: trace` (ENR L8103, F2 L5075 ; refus ×5 L9032…).
- **Pas de gating ACM au match** : aucune rafale scrd EP 0x0a n'encadre la capture ; ≥10 s de silence 0x0a avant le
  `0x23`, 1er mot 0x0a seulement **après** le verdict. `source: trace §B/§A-bis`.
- **Keybag VERROUILLÉ avant, OUVERT par le succès** : notif EP 0x12 `TAG=0x01` (verrou) en tête de fenêtre, puis
  `TAG=0x00 DATA=0xfffffe0a` (= keybag -502 ouvert) **juste après** le verdict positif (L8109) ; un refus n'ouvre
  jamais. → le match d'unlock **n'exige PAS un keybag pré-déverrouillé** : c'est le match réussi qui l'ouvre.
  `source: trace §D`.
- Verdict `0x09` : réponse `match_info_t` 0xca2, `+0x00` = uid (0x1f6) + id gabarit au succès, `0xffffffff` au refus.
  Ligne **`vérifié (HE, côté macOS)`** dans `verification_status.md`.
- L'armement `0x27` (acmContext 16 o) n'existe **qu'en auto-vérification de fin d'enrôlement** (et branche « extend
  enroll »), **pas** à l'unlock. `source: trace §C/§A-bis`, recoupé kext `sbio_match.md §1.1`, `sbio_enroll.md §10.3`.

### VU côté kext (`sbio_match.md §3`)

- Le **gate du match est côté AP** (`checkAutoMatchConditions`/`checkAutoMatchLockoutConditions`) : si l'utilisateur
  n'est pas « autorisé au déverrouillage » (lockState), le kext **n'arme pas** et **n'envoie jamais 0x09** — il répond
  localement au client. Donc l'absence de 0x09 en session verrouillée s'explique **entièrement côté AP**.

### Statut matériel (ce qui est prouvé / ce qui reste à prouver)

- **Prouvé sur matériel (natif) — amont du verdict** : init capteur complète (patch `29 01 00 7c`, params, calib,
  2e passe) reproduite en Linux natif, **n=5/4** ; key exchange 0x15/0x16 (trame SPI 0x72) relayé ; compteur 0x42/0x18.
  `verification_status.md` (ROUTE NATIVE, J5b/J5c), `handoff.md`. L'AP est un **pur relais d'octets** (aucune crypto AP,
  VU `sbio_keyexchange.md §0`).
- **PAS encore prouvé matériel** : qu'un `0x09` **natif** (sans 0x27, keybag verrouillé) produise le verdict + l'ouverture
  keybag comme macOS. C'est le point (c) ouvert de `sbio_match_trace.md §E` — **TROU**, trancheable seulement par une
  passe de match native (doigt), qui présuppose un **gabarit présent** (→ Q2).

**Réponse Q1 (honnête)** : sur le fil, **OUI** le match d'unlock est EP 0x08 pur, sans acmContext ni keybag pré-ouvert
(**VU trace, reproductible**). Ce qui reste **à prouver matériel** : que le **SEP** accepte un `0x09` injecté nativement
et ouvre le keybag — non testable en lecture seule ; dépend entièrement de Q2 (un gabarit lié doit déjà être en place).

---

## 2. Q2 — LE TROU CLÉ : un gabarit scellé sous l'état xART macOS est-il utilisable depuis un boot Linux natif ?

### Où vit le gabarit enrôlé (VU)

Le gabarit persiste par **deux véhicules distincts**, tous deux **scellés par le SEP** :

1. **Catacomb LTFC** (sbio EP 0x08) : à chaque sous-gabarit, `0x6c PrepareSaveCatacomb` exporte un blob `LTFC`
   **chiffré par uid**, stocké **par le démon userspace** (pas par le kext), ré-importé au boot par `0x6d LoadCatacomb`.
   `source: trace` (C8/C9 : blobs 0xf4/0x9317 o, « LTFC » + uid, haute entropie) + `source: kext` (`messages.md §0x6c/0x6d`,
   `sbio_enroll.md §10.5`). **`vérifié (HO, côté macOS)`** : macOS réimporte au boot le dernier export (import C12 = export
   C11, sha complet) — `verification_status.md`.
2. **Lockers xART** (EP 0x13) : la **liaison gabarit↔keybag** (kc_wrap) et le **keybag utilisateur** vivent dans l'état
   xART persistant. À chaque sous-gabarit l'enroll déclenche un SAVE xART (`sbio_enroll.md §10.5`). L'état xART est
   **system-global** (`journal.md` 2026-11-28, source publique Asahi).

### Le mur de fraîcheur / anti-rejeu (VU kext + trace)

- Le **nonce de fraîcheur xART est généré par le SEP** (ROM / xART `generate/read/invalidate`, 20 o) ; **aucune API AP
  `set/seed`** ; aucune variable NVRAM graine. → **l'AP n'a aucun levier** pour fixer/reproduire le nonce.
  `source: kext` (`voie_nonce.md §2`, `verification_status.md` MAJ 12/13-11). Conséquence actée : un état scellé sous un
  **ancien** nonce est **« quasi-mort côté AP »** (rejeu stale non refraîchissable).
- **MAIS le chaînage d'un état COURANT marche** : servir au SEP le master/lockers **qu'il a lui-même scellé en dernier**
  → il **accepte SANS re-sceller** (0 SAVE, annonces immédiates), **sbio VIVANT**. **`vérifié` matériel n=2** (boot chaîné
  natif complet, J7b). `xart_native_policy.md`, `verification_status.md` (MAJ 23-11), `handoff.md`.
- L'anti-rejeu porte donc sur la **péremption de l'époque** (compteur monotone), pas sur **QUI sert** les blobs (l'AP est
  un relais non fiable ; le SEP valide le MAC/nonce du blob scellé). C'est **interprété**, cohérent avec chaînage-VU +
  nonce-VU, mais **pas prouvé** pour un état d'une AUTRE origine (macOS).

### Ce que le repo a déjà (VU) et ce qui manque (TROU)

- **On n'a JAMAIS servi l'état macOS à un boot natif.** Tout chaînage natif vérifié l'a été avec **notre propre** store
  Linux (scellé frais par nous en J4, **vide — sans gabarit**). `verification_status.md`, `handoff.md`.
- **L'épistémè macOS capturée est désormais PÉRIMÉE** : la seconde où on a fait les premiers scellés frais natifs (J4,
  12 SAVE), « Touch ID macOS invalidé » — le **compteur anti-rejeu a avancé** bien au-delà de toute époque macOS capturée
  (traces c*/13.7.8). Servir ces blobs **maintenant** = servir du **stale** → refus attendu. `handoff.md`, `journal.md`.
- **Format** : notre `sepd` sert depuis `master_N.bin`+lockers ; l'état macOS vit dans le conteneur `.gl` du volume xART
  (`74980DEE….gl`, 6 MiB, scellé — `journal.md` 2026-11-23) + le fichier catacomb côté démon. Il faut **extraire/parser**
  ces blobs pour les servir. Tâche d'ingénierie, **pas** un mur crypto. (Alternative : rejouer les blobs EP 0x13 + 0x6d
  capturés dans une trace macOS — mais même problème de péremption.)
- `keybag_replay_analysis.md` tranche un point voisin : la séquence **keybag-load EP 0x12 de macOS n'est PAS rejouable**
  (blob keybag de 1656 o = secret disque, OOL 0x12 jamais capturé, en-tête IPC à fraîcheur par message). **MAIS** la piste
  match-unlock **n'a pas besoin** de rejouer `load_keybag` : le keybag utilisateur arrive **dans l'état xART servi**, et
  c'est le **match 0x09** qui l'ouvre (Q1 §D) — pas une séquence EP 0x12 rejouée. C'est l'atout du pivot.

**Réponse Q2 (honnête)** : ce n'est **PAS prouvé mur**, et **PAS prouvé faisable** — c'est **LE trou central non testé**.
Le mur n'est **pas** « servir le bon store » au sens transport (chaînage VU le fait), c'est **la cohérence d'épistémè** :
- (a) il faut une épique macOS **COURANTE** (gabarit enrôlé = dernière chose scellée), **sans aucun scellé frais natif
  après** (sinon stale → refus) ;
- (b) il faut que le **catacomb LTFC** (scellé-par-uid) **et** les **lockers xART** (keybag + liaison) soient servis
  **ensemble et cohérents** ;
- (c) reste l'inconnue de fond : le SEP accepte-t-il une épique scellée par macOS, servie par un AP Linux, à un boot natif,
  **sans re-sceller** ? Chaînage-VU + relais-pur rendent ça **plausible** (hypothèse), jamais démontré pour une origine
  macOS. Sous-risque : si le catacomb est lié à l'épique xART, un désalignement (xART frais vs catacomb macOS) donne un
  gabarit présent mais **keybag non liable** → verdict possible mais ouverture keybag ratée.

---

## 3. Q3 — Briques natives prêtes, et LA prochaine expérience minimale

### Déjà codé / éprouvé côté driver natif (VU / vérifié matériel)

| brique | statut | source |
|---|---|---|
| Boot SEPOS natif (IMG4/SHMEM), 7 EP annoncés | `vérifié` | `handoff.md` J2 |
| Réponses xART EP 0x13 (ABSENT/FETCH/SAVE/ACK), store `sepd` | `vérifié` (n=4 frais ; n=2 chaîné) | `xart_native_policy.md`, `verification_status.md` |
| Chaînage cross-reboot (servir le store, 0 SAVE) | `vérifié` n=2 | `handoff.md` J7b |
| sbio 0x08 VIVANT (0x73) après seal frais ET après chaînage | `vérifié` n=3 / n=2 | `verification_status.md` |
| Init capteur complète native : 0x17→0x15/0x16→0x42/0x18→patch 0x5f→params 0x5d/0x5c/0x6a/0x31→calib 0x5b→0x63→2e passe | `vérifié` matériel n≥2 (PIO noyau, sans DMA) | `handoff.md` J5b/J5c, `sbio_session.md` |
| Relais capteur = pur transport (aucune crypto AP) | VU | `sbio_keyexchange.md §0`, `sbio_session.md §3b` |
| Catacomb `0x6d LoadCatacomb` (import au boot) | protocole VU, **pas encore câblé natif** | `messages.md`, `sbio_enroll.md §10.5` |
| Keybag natif « maison » (getcap→set_env→create→copy→make_system→change_lock_state) + unlock SANS FileVault | `vérifié` n=5 (mais c'est NOTRE keybag, pas celui de macOS) | mémoire `acm-wall`, log J22 |

**Ce qui N'est PAS fait** : servir l'état xART **macOS** (au lieu du nôtre) à un boot natif ; câbler l'import catacomb
`0x6d` avec le blob macOS ; la passe de match elle-même (`0x23…0x09`) native avec un doigt.

### LA prochaine expérience minimale (exacte)

Objectif unique : **prouver qu'une épique macOS COURANTE (avec gabarit) servie à un boot natif est acceptée sans
re-sceller, gabarit+keybag présents** — avant même de parler du doigt.

Ordre **critique** (la contrainte qui tue tout si violée : **aucun scellé frais natif entre l'enrôlement macOS et le test
de chaînage**, sinon le compteur avance → épique macOS stale → refus) :

1. **[Albert + DOIGT + passcode]** Booter **macOS 13.7.8** (présent sur disque, vol=7) et **enrôler un doigt**. macOS scelle
   l'**épique xART courante** + exporte le catacomb + lie le keybag utilisateur. → c'est désormais la **dernière** épique
   scellée (compteur = K, courant).
2. **[Linux, LECTURE SEULE, aucun écrit SEP]** Monter en RO le volume xART (`.gl`) + le fichier catacomb du démon ;
   **identifier/extraire** les blobs à servir (lockers EP 0x13 + blob `0x6d`). Pas de power-cycle qui re-scelle.
3. **[préparation, hors-ligne]** Construire un store `sepd` qui sert **verbatim l'épique macOS** (chaînage, **0 SAVE**,
   fail-closed sur tout opcode/retour hors table ; `xart_native_policy.md` donne les formes exactes FETCH/ABSENT/SAVE).
   Câbler l'import catacomb `0x6d` avec le blob macOS. **Script neuf dans `pending/` → go d'Albert.**
4. **[Albert : go + reboot vers Linux natif]** Boot natif servant l'épique macOS. **Observer (lecture) :** le SEP va-t-il
   `idle` **sans re-sceller** (**0 SAVE** = épique acceptée) ? annonce-t-il **sbio** ? le keybag/catacomb sont-ils présents
   (notifs EP 0x12 d'état keybag, import 0x6d « Catacomb Restore Complete ») ? — **pas de doigt requis à ce stade.**
5. **[seulement si 4 OK — Albert + DOIGT]** Passe de match native `0x23 → 0x06 → 0x65 → 0x07 → 0x28 → 0x09` ; prédire AVANT :
   verdict `match_info_t +0x00` = uid (≠ 0xffffffff) au bon doigt + notif keybag `TAG=0x00 DATA=0xfffffe0a` (ouverture).

**Artefacts** : épique macOS courante (xART `.gl` + catacomb) extraite en RO ; store `sepd` servant cette épique ;
driver natif existant (sbio init déjà vérifiée). **Doigt** : non à l'étape 4, **oui** à l'étape 5 (enrôlement macOS +
match). **Reboot** : oui (macOS→Linux natif = Albert). **Power-cycle physique = Albert.**

Le gain : l'étape 4 **tranche le trou Q2 sans doigt et sans risque d'écriture** (on sert, on observe 0 SAVE vs re-seal).
Si l'étape 4 montre un **re-seal** (SAVE) ou un refus → l'épique macOS n'est pas chaînable nativement → piste murée par la
fraîcheur, et il faut repenser (ex. extraire le gabarit autrement, hors périmètre). Si 0 SAVE + sbio + keybag présents →
la piste est **ouverte** et il ne reste que la passe de match (étape 5).

---

## 4. Points ouverts (honnête)

1. **Q2 = TROU décisif, jamais testé** : le SEP accepte-t-il une épique **macOS** (pas la nôtre) servie par un AP Linux à
   un boot natif, **sans re-sceller** ? Chaînage-VU (notre store) + nonce-VU + relais-pur rendent ça **plausible**
   (hypothèse), pas prouvé pour une origine macOS.
2. **Péremption** : toute épique macOS **déjà capturée** (traces c*/13.7.8) est **stale** (compteur avancé par J4-J23) →
   le test EXIGE une épique macOS **fraîchement enrôlée** et **aucun scellé frais natif après**.
3. **Format `.gl`** : conteneur xART macOS (6 MiB) non parsé ; extraction des lockers servables = ingénierie non faite.
4. **Couplage catacomb↔xART** : le catacomb LTFC est « chiffré par uid » ; s'il est aussi lié à l'épique xART, servir un
   catacomb macOS sur une épique xART non cohérente échoue (gabarit présent, keybag non liable). Non tranché.
5. **`0x09` natif → ouverture keybag** : jamais exécuté nativement ; dépend de 1-4.
6. **Rien ici n'est `vérifié`** au sens matériel pour la piste elle-même ; les briques amont le sont (tableau §3).
</content>
</invoke>
