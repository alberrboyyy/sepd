# Plan de capture d'un macOS 13.5 VIVANT (sous hyperviseur m1n1) — ce qu'il faut espionner

2026-12-02 — agent reverseur/analyste (session PC). **But** : dresser la liste EXHAUSTIVE de tout ce qu'on ne peut
obtenir **que** d'un macOS vivant sous l'hyperviseur (observation pure, lecture seule), tant qu'on dispose de la
ressource précieuse « macOS 13.5 vierge + proxy m1n1 » (coûteuse : DFU + réinstall). **Rien n'est lancé ici, rien
n'est émis au SEP, aucune écriture.** Ce doc est un plan de capture, pas une expérience.

**Pourquoi ce doc existe (contexte déjà établi, NE PAS redécouvrir)** : le mur keybag natif Linux est atteint — les 3
ops `create_keybag` (TAG fil 0x01), `make_system_keybag` (0x0d), `load_keybag` (0x03) butent toutes à **-0xb
(BadArgument)** avec cadre valide (`journal.md` J10b/J11/J12). J13 a prouvé (balayage n=40) que `class`/`field2` ne
sont pas l'argument manquant. Conclusion (`journal.md` J12, `sks_native_plan.md` §5) : **les vraies valeurs/séquence/
état préalable vivent dans SEPOS + le runtime des démons macOS (applekeystored/coreauthd), non reconstructibles
depuis les binaires AP seuls.** Le seul moyen restant = **capturer un macOS vivant qui crée/charge/déverrouille un
keybag, puis enrôle et matche Touch ID.** D'où ce plan.

## Convention de statut
- **VU** = déjà lu dans une trace existante (fichier:ligne) ou un désassemblage (adresse) → on connaît la forme.
- **DÉDUIT** = interprété d'après noms/flot/signature, non confirmé par capture ni matériel.
- **INCONNU** = jamais capturé/jamais tranché → **cible de capture**.
- **SECRET / NON-EXTRACTIBLE** = valeur cryptographique, dérivée ou interne au SEP → on **ne tente pas** de l'extraire
  (ligne rouge « aucune clé/secret »). On peut en observer l'ENVELOPPE/longueur/position, pas le contenu utile.

## Caveat de version (important) — à vérifier dès la 1re capture
La plupart des gabarits d'octets (create_keybag variante 4, offsets de `device_state_transition` 0x18, TAG 0x1c de
`authentication_token_create`) sont **reversés sur le kernelcache 27.2.1** (`sks_unlock_token.md`, `keybag_native_path.md`,
`acm_token.md`). La négociation IPC SKS, elle, est reversée sur **13.5** (`sks_ipc_negotiation.md`) et recoupée trace.
**La capture macOS 13.5 vivant est la VÉRITÉ TERRAIN du SEPOS réellement appairé au SEP qu'on pilotera.** Pour chaque
OOL capturé : recouper avec le gabarit 27.2.1 et **noter toute divergence 13.5↔27.2.1** (offsets, discriminant de
variante, ordre des champs). C'est en soi un livrable de la session.

---

## COMMENT capturer (rappel outillage, pour planifier les runs)

Le tracer `hv/trace_sep_filtered.py` ne lit le **contenu des buffers OOL** que pour les endpoints listés dans
`SEP_OOL_EPS` (défaut vide → **c'est pourquoi aucun OOL 0x12 n'a jamais été capturé**). Variables clés
(`hv/trace_sep_filtered.py` docstring L50-60, `tools/boot_and_trace.sh`) :

- `SEP_OOL_EPS="0x12,0x08,0x13"` — liste des EP dont on lit INBOX (A, requête) et OUTBOX (B, réponse). **ACTIF ⇒
  force le mode SYNC toute la session** (lourd ; peut spammer → cf. repère CLAUDE.md « le tracer spamme au point de
  paniquer »). → **capturer un jeu d'EP étroit par phase**, pas tout à la fois.
- `SEP_OOL_BYTES=0x2000` — octets lus en tête de chaque buffer. Les messages 0x12 (keybag/SKS) font ≤ 0x470 o
  (`sks_sequence_c12.md`), les keybag ~0x80 ; **0x2000 suffit à tout rafler**. (Pour 0x12, `SEP_OOL_FULL_TYPES`
  est inutile car le TYPE 0x12 est un **compteur de transaction**, pas un type de message — `sks_ipc_negotiation.md`
  §2 ; d'où la lecture par `SEP_OOL_BYTES` large.)
- `SEP_OOL_FULL_TYPES="0x65,0x5b,0x5f,0x6d"` (défaut) — pour sbio (0x08), lit en entier l'image/calib/patch/catacomb.
- `SEP_OOL_SPLIT_DIR=1` (défaut) — `>` lit A (requête), `<` lit B (réponse). Garder ainsi.
- `SEP_EPS` (filtre d'affichage/log console) : restreindre pour ne pas paniquer.

Côté noyau macOS, le journal `hv_uart.log` nomme les opérations (`lecteur-logs`) : à capturer EN PARALLÈLE de chaque
`sep.log` pour mettre un nom sur chaque transaction (ex. « create keybag », « unlock », « enroll »).

---

# VOLET 1 — DÉBLOQUER LE MUR KEYBAG (immédiat)

Rappel du mur : les 3 ops rendent **-0xb** avec nos valeurs devinées. Les **gabarits** (offsets/types/ordre) sont VU
par les codecs ; ce qui manque = les **valeurs réelles des champs** + la **séquence/état préalable** que macOS pose.
Tout ceci transite par l'**OOL de l'EP 0x12, jamais capturé**. → `SEP_OOL_EPS=0x12`, `SEP_OOL_BYTES=0x2000`.

### K1. `load_keybag` (TAG fil 0x03) — le corps OOL complet + le handle rendu
- **(a) Ce qu'on cherche** : OOL A requête = en-tête IPC (0x54) + état(+0x50) + **handle_y (+0x58)** + **blob opaque
  {len,data}** dont le **contenu** (le vrai « keybag blob » de 16 o et au-delà : uuid/type sont DEDANS, pas des
  scalaires — `sks_userland_values.md` §1.3). OOL B réponse = **handle attribué par le SEP** (DÉDUIT à +0x6c,
  `keybag_native_path.md` J10.3) + son **offset réel**.
- **(b) Pourquoi** : c'est l'op qui **REND un handle** ; sans elle, `make_system`/`auth_token` n'ont pas de handle
  (tout le « cercle » du mur, `journal.md` J11/J12). On a envoyé un uuid neuf → -0xb ; il faut voir le **vrai blob**
  que macOS charge et **quel handle** revient + à quel offset.
- **(c) Action macOS déclencheuse** : établissement de l'identité d'appareil (démon `applekeystored`) → **premier
  boot / Setup Assistant** ; et au **login/déverrouillage** (chargement des keybags volume -6 / utilisateur -501).
- **(d) Statut** : gabarit **VU** (27.2.1) ; **blob d'entrée = INCONNU** (jamais capturé ; candidats ADT non prouvés
  `keybag_native_path.md` J10.1) ; **handle rendu + offset = DÉDUIT**, à confirmer par OOL B.

### K2. `make_system_keybag` (TAG fil 0x0d) — les 3 scalaires réels
- **(a)** OOL A : état(+0x50=1) + **handle_y (+0x58)** + **loaded handle (+0x60)** (= sortie de K1, lu à l'exécution)
  + **type (+0x64, contrainte VU ≤ -10)** + blob vide + flag(0). On veut les **valeurs** handle_y et type.
- **(b)** Standalone (handle 0) refusé -0xb (`journal.md` J11) → exige le handle de K1 ET le bon type. Capturer la
  **paire ordonnée** K1→K2 donne le chaînage handle + la valeur de type que macOS utilise réellement.
- **(c)** Même déclencheur que K1 (identité d'appareil, premier boot / création de compte).
- **(d)** Gabarit **VU** ; handle_y et type **INCONNU** (posés par `applekeystored`, hors binaire,
  `sks_userland_values.md` §2/§4).

### K3. `create_keybag` (TAG fil 0x01, variante 4) — le blob de données NON vide
- **(a)** OOL A : discriminant(+0x50 = **4**, VU `journal.md` J10b) + handle_y(+0x58) + **class(+0x60)** +
  **field2(+0x64)** + **3 blobs {ptr,len}** + fv_data + u64. Le mur -0xb a été décodé comme « argument requis nul » :
  create_keybag 0x01 = **import-AVEC-données**, il **exige un blob de keybag non vide** (`journal.md` J11 pré-décode).
  → cible = le **contenu byte-exact du/des blob(s)** que macOS fournit, + les vraies valeurs class/field2.
- **(b)** C'est la seule op qui crée « à partir de données ». Si on veut un jour poser un keybag importé, il faut voir
  le blob réel (format INCONNU).
- **(c)** Action macOS : userclient **`kAppleKeyStoreKeyBagCreateWithData`** (entitlement `com.apple.keystore.keybag.create`,
  `sks_native_plan.md` §3.1) — **piloté par userland privilégié**, PAS le boot courant. **INCONNU si/quand ça apparaît**
  dans une session normale (peut n'apparaître qu'à des opérations de sync/escrow/migration). → **à guetter**, pas
  garanti ; si absent de toutes les phases, le noter (⇒ voie create_keybag probablement hors de portée sans ce blob).
- **(d)** Gabarit variante 4 **VU** ; **contenu des blobs + class/field2 réels = INCONNU** ; **présence dans une
  session = INCONNU**.

### K4. Le bring-up SKS complet AUTOUR des ops keybag (la séquence/ordre exacte)
- **(a)** Toutes les transactions 0x12 **avec leur OOL**, dans l'ordre, du boot jusqu'au keybag prêt :
  `get_capabilities` (0x4d), `set_env` (0x2a), **`perform_operation` (TAG 0x22)** — son **corps DER `aks_params`**
  (SET 0x31 / paires SEQUENCE, `rk`, `acmh` — `sks_protocol.md` §2), **`null_d_key` (0x0a)**, `create_d_key` (0x0b),
  et la ~25aine de transactions déterministes (`sks_sequence_c12.md` §2 : tailles VU, **contenus INCONNU**).
- **(b)** Le -0xb peut venir d'une **précondition manquante** : une op (perform_operation identité, system_key,
  null_d_key avec le bon DER…) que macOS joue AVANT le keybag et qu'on saute. **Seule la séquence OOL complète le
  dira.** C'est le point décisif du volet 1 : « quelle op/quel champ pose l'état qui fait passer le keybag de -0xb à
  accepté ».
- **(c)** Action macOS : **chaque boot** (bring-up déterministe) ; la partie keybag/identité au **premier boot /
  création de compte** ; les perform_operation d'identité tôt au boot.
- **(d)** Ordre + tailles **VU** (`sks_sequence_c12.md`) ; **tous les contenus OOL (DER inclus) = INCONNU**.

### K5. Le DER de `perform_operation` (0x22) — format `aks_params` réel
- **(a)** Le corps DER (SET/SEQUENCE, clés `rk`/`acmh`/identité) tel que macOS l'émet au bring-up et à l'identité.
- **(b)** `sks_protocol.md` §2 décrit la grammaire DÉDUITE ; jamais vue en octets. Nécessaire pour tout driver qui
  devra un jour parler identité/déverrouillage.
- **(c)** Boot + opérations d'identité/déverrouillage.
- **(d)** Grammaire **DÉDUITE** (`sks_protocol.md`) ; **octets = INCONNU**.

> **Résumé volet 1** : une seule chose à faire — **capturer l'OOL de l'EP 0x12 sur un premier boot + création de
> compte**, avec `SEP_OOL_EPS=0x12 SEP_OOL_BYTES=0x2000`. Cela livre K1/K2/K4/K5 d'un coup (ordre + corps + handle
> rendu + DER). K3 seulement si create_keybag apparaît. C'est **ce qui transforme -0xb en séquence reproductible**.

---

# VOLET 2 — ANTICIPER LE DOWNSTREAM (à capturer dans la MÊME session, tant qu'on l'a)

### D1. Déverrouillage keybag — `device_state_transition` (TAG fil 0x18)
- **(a)** OOL A : état(+0x50=0) + **handle keybag (+0x58)** + **code d'état cible (+0x60, ≈ -501)** + réservé(+0x64=0)
  + **u64 (+0x68, sens INCONNU)** + **blob passcode (+0x70/+0x78)**. OOL B : **2 mots d'état (+0x80/+0x88) = `sls`/`ss`**
  (`sks_unlock_token.md` §1.3). Cibles capturables = **code (+0x60)** et **u64 (+0x68)** réels.
- **(b)** C'est l'op qui bascule un keybag en **déverrouillé** (gate du bio, `sks_protocol.md` §2). On a les offsets
  (VU) mais pas les valeurs de scalaires ni la preuve que le SEP l'accepte brut.
- **(c)** **Saisie du mot de passe au login / déverrouillage** (reboot puis unlock).
- **(d)** Gabarit **VU** (27.2.1) ; code/u64 **INCONNU** ; **le blob passcode (+0x70/+0x78) = SECRET / NON-EXTRACTIBLE**
  (c'est un **credential/contexte ACM dérivé du passcode**, pas le code en clair — `sks_unlock_token.md` §5.2,
  `sks_userland_values.md` §1.2). → **on observe sa longueur/position, PAS son contenu.** Le passcode d'Albert reste
  fourni à l'exécution, jamais stocké.

### D2. Forge du jeton d'enrôlement — `authentication_token_create` (TAG fil 0x1c)
- **(a)** OOL A : état(0) + **u64 session (+0x58)** + **handle keybag (+0x60)** + **sélecteur (+0x64, = arg3 de
  coreauthd)** + **blob secret (+0x68/+0x70)**. OOL B : **blob jeton (+0x78/+0x80)** (`sks_unlock_token.md` §2.3).
- **(b)** Le jeton (AuthToken) est **exigé par `commandStartEnroll` (sbio 0x03)** aux 32 o de `enroll_indata_v2_t`
  (`acm_token.md` §0/§1.2). Sans lui, enroll refusé (`TAG 0xff`, J6a). C'est la **pièce qui relie SKS ↔ enrôlement**.
- **(c)** **Démarrage de l'enrôlement Touch ID** (Setup Assistant « Configurer Touch ID » ou Réglages).
- **(d)** Gabarit **VU** (TAG 0x1c **VU** submit, non recoupé trace) ; **u64 session (+0x58) = calculé côté noyau, NON
  fournissable par l'AP** (`sks_userland_values.md` §3) ; **sélecteur (+0x64) = INCONNU** (valeur coreauthd, capturable) ;
  **blob secret (+0x68/+0x70) = SECRET** (credential ACM, cf. D1) ; **jeton (+0x78/+0x80) = SECRET / NON-EXTRACTIBLE
  + NON-REJOUABLE** (opaque, forgé ET revérifié par le SEP via `authentication_token_verify`, `acm_token.md` §0/§1.4 :
  il ne se forge pas hors SEP et ne se rejoue pas d'une session à l'autre). → **observer la forme ; comprendre que
  le jeton ne se fabrique pas offline : il faut le demander au SEP, keybag déverrouillé.**

### D3. Enrôlement Touch ID — sbio (EP 0x08), la séquence complète
`SEP_OOL_EPS=0x08` + `SEP_OOL_FULL_TYPES` par défaut. **Aucune trace d'enrôlement n'existe dans le repo** (toutes les
captures doigt sont des MATCHS — `j6_enroll_match_protocol.md`). C'est **la plus grosse lacune.**
- **D3a — `commandStartEnroll` (0x03), `enroll_indata_v2_t` (68 o)** :
  - (a) Les **68 octets byte-exacts** émis par biometrickitd, dont les **32 o de jeton à +0x10** (= D2) et le drapeau
    de mode (bit 0 du 1er u32).
  - (b) **Mur n°1 de l'enrôlement natif** : contenu INCONNU → impossible d'émettre un 0x03 correct sans le voir
    (`j6_enroll_match_protocol.md` §4.1). Un 0x03 à jeton nul est refusé (0xff).
  - (c) **Début d'enrôlement** (1er doigt, Setup Assistant).
  - (d) Longueur **VU** (kext) ; **contenu INCONNU** ; les 32 o de jeton = **SECRET** (cf. D2), mais **capturer la
    structure des 36 autres octets est décisif** (champs non lus par le kext, `j6` §4.1).
- **D3b — `0x06` `_lastImageProcessingParams` (0xa7 o)** :
  - (a) Les 0xa7 o, en particulier le **nonce par-verrouillage à +0x97..0xa6 (16 o)** et les compteurs (+0x40/0x44/0x48).
  - (b) **Mur n°2** (`j6` §4.2) : origine INCONNU, **liée aux événements keybag (lockState)** → on ne sait pas
    construire un 0x06 valide sans keybag. Capturer son contenu + voir à quel événement keybag le nonce change.
  - (c) **Chaque capture** pendant enroll/match (doigt posé).
  - (d) Champs **VU** (position) ; **origine/valeur du nonce = INCONNU** ; nonce = **probablement lié au SEP/keybag,
    DÉDUIT**, à observer (pas forcément secret, mais dérivé de l'état).
- **D3c — boucle d'enrôlement** : `0x23`(asyncCapture) `0x65`(image 0x7200, chiffrée) `0x07`(résultat) `0x1e`(handleMatch)
  **`0x08` `enrollment_info_t` (0xc98 o)** (progression +0x04, COMPLETE +0xbfe, identité +0xc02). (a) la forme du 0x08
  et la **progression** ; (b) savoir combien de poses et le critère COMPLETE ; (c) poses successives ; (d) **VU** kext,
  **INCONNU** en trace (jamais capturé).
- **D3d — key exchange `0x15`/`0x16` (40 o opaques)** : (a) confirmer le relais ; (b) déjà **VU** kext + trace C19
  (`sbio_keyexchange.md`) — l'AP est un **pur relais**, les 40 o sont **SECRET/opaques, frais à chaque boot,
  NON-REJOUABLES** ; (c) chaque bring-up capteur ; (d) mécanisme **VU** → **rien de neuf à extraire**, juste confirmer
  en 13.5. **Ne pas perdre de temps dessus** (opaque par conception).
- **D3e — export catacomb `0x6c` (+ `0x37` ConfirmSave)** après enroll/adaptation : (a) le **blob catacomb** que l'AP
  doit **persister** et re-servir en `0x6d` au boot suivant ; (b) c'est l'état enrôlé à stocker côté Linux
  (`j6` §1 post-succès, `handler_0x13.md` §3) ; (c) fin d'enrôlement + après chaque match adaptatif ; (d) **VU** en
  trace de MATCH (adaptation) ; **jamais vu en fin d'ENROLL** → capturer le 1er export post-enroll. Blob **opaque/scellé**
  (on le stocke tel quel, pas besoin d'en lire le contenu).
- **D3f — `0x70` SaveBioLockoutRecord (`HRLB`)** : blob de sortie à stocker par l'AP ; **VU** (match) ; capturer en enroll.

### D4. Premier MATCH natif + persistance
- **(a)** Séquence match `0x23/0x06/0x65/0x07/0x1e/**0x09**/0x1f/0x22/0x0b/0x21/0x70` ; **verdict 0x09
  `match_info_t` (0xca2 o)** : uid 0x1f5 / 0xffffffff, identité gabarit +0x04, score +0xc24.
- **(b)** Le verdict 0x09 est **déjà `vérifié`** (`verification_status.md`, `j6` §2). Ce qui manque = voir le match
  **juste après un enrôlement natif-capturé** + le **`0x6d` LoadCatacomb** au boot suivant (persistance).
- **(c)** **Poser le doigt** (après enroll) ; puis **reboot + unlock + reposer le doigt** (persistance).
- **(d)** Séquence + verdict **VU/vérifié** ; le **`0x6d` au reboot** et le lien catacomb persisté = à confirmer en bout
  de chaîne.

### D5. xART (EP 0x13) — SAVE/ACK d'un scellement FRAIS
- **(a)** Le **blob SAVE** (tampon B) que macOS scelle à la **création d'un état xART neuf** (master + gigalockers),
  + l'ordre FETCH/absent/SAVE/ACK exact ; en particulier le **u16 à +0x1a** de l'en-tête (rôle INCONNU, mis à 0).
- **(b)** La route native Linux doit, elle aussi, **répondre absent → laisser le SEP sceller du frais → stocker le
  SAVE** (`handler_0x13.md` §0/§2). Voir un vrai SAVE frais (pas un re-scellement) confirme le format à stocker et le
  `+0x1a`. **Clé dual-boot** : observer si macOS scelle un **master partagé** ou **par-OS** (`handler_0x13.md` §3).
- **(c)** **Premier boot du macOS vierge** (il scelle xART à neuf). `SEP_OOL_EPS=0x13`.
- **(d)** Protocole FETCH/SAVE **VU** (`gigalocker.md`) ; **le `+0x1a` et la politique master-partagé-vs-par-OS =
  INCONNU** ; blob **opaque/scellé** (on stocke, on ne décode pas le secret).

### D6. pnon (EP 0x15) — contenu OOL (OPTIONNEL, basse priorité)
- **(a)** Les octets des 44 messages pnon (TAG 0x01, OOL jamais capturé — `voie_nonce.md` §1.2).
- **(b)** Pour **fermer** la piste nonce : vérifier que pnon n'influence pas une décision de fraîcheur ultérieure.
- **(c)** Boot, ~15 s après l'annonce sbio (`voie_nonce.md` §1.3). `SEP_OOL_EPS=0x15`.
- **(d)** Enveloppes **VU**, **contenu INCONNU** ; **mais `voie_nonce.md` conclut : pnon n'est PAS un préalable à la
  restauration/au bio (6/6 boots) → basse priorité.** À prendre seulement si un run « large OOL » est de toute façon
  lancé. Ne pas y consacrer une session dédiée.

### D7. Emballage ACM du secret (contexte/credential) — structure, pas contenu
- **(a)** La **forme external-form** du contexte ACM qui voyage dans les blobs secret de D1/D2 (ACMLib,
  `ACMContextGetExternalForm` — `sks_unlock_token.md` §5.2).
- **(b)** Un hôte Linux ne peut pas passer le passcode brut : il doit **reproduire un credential/contexte ACM**. En
  voir la **structure** (pas le secret) dit quelle pièce reverser (ACMLib) ou capturer.
- **(c)** Saisie passcode → unlock/enroll (D1/D2).
- **(d)** **SECRET pour le contenu** ; **structure/longueur DÉDUIT** (symboles), capturable en forme. **Ne pas extraire
  de matériel de clé.** Marqué ici pour mémoire : c'est un **mur analogue** au jeton SEP-forgé.

---

## TABLEAU DE SYNTHÈSE — VU / DÉDUIT / INCONNU / SECRET

| # | Cible | EP | TAG/TYPE | Statut gabarit | Ce qui manque (à capturer) | Secret ? |
|---|---|---|---|---|---|---|
| K1 | load_keybag | 0x12 | 0x03 | VU | blob d'entrée + handle rendu/offset | non (blob = identifiant) |
| K2 | make_system_keybag | 0x12 | 0x0d | VU | handle_y + type (≤-10) réels | non |
| K3 | create_keybag v4 | 0x12 | 0x01 | VU | blob(s) data + class/field2 ; **présence** | non |
| K4 | bring-up SKS complet | 0x12 | 0x4d/0x2a/0x22/0x0a/0x0b… | ordre VU | **tous les corps OOL** + précondition manquante | non |
| K5 | perform_operation DER | 0x12 | 0x22 | grammaire DÉDUITE | octets DER `aks_params` (rk/acmh) | non |
| D1 | device_state_transition (unlock) | 0x12 | 0x18 | VU | code(+0x60), u64(+0x68) | **passcode blob = ACM/SECRET** |
| D2 | authentication_token_create | 0x12 | 0x1c | VU | sélecteur(+0x64) | **secret(+0x68) + jeton(+0x78) = SECRET, non-rejouable** |
| D3a | commandStartEnroll indata | 0x08 | 0x03 (68 o) | longueur VU | 36 o de champs + drapeau | **32 o jeton = SECRET** |
| D3b | 0x06 nonce capture | 0x08 | 0x06 (0xa7) | positions VU | nonce +0x97, origine | dérivé de l'état (observer) |
| D3c | boucle enroll 0x08/0x07/0x1e | 0x08 | 0x08 (0xc98) | VU kext | progression/COMPLETE en trace | non |
| D3d | key exchange 0x15/0x16 | 0x08 | 0x15/0x16 (40) | VU+trace | — (confirmer 13.5) | **opaque, non-rejouable** |
| D3e | export catacomb 0x6c/0x37 | 0x08 | 0x6c | VU (match) | 1er export post-ENROLL | blob scellé (stocker) |
| D4 | match 0x09 + 0x6d persistance | 0x08 | 0x09 (0xca2) | **vérifié** | 0x6d au reboot | non |
| D5 | xART SAVE frais | 0x13 | 0x01/0x06 | VU | `+0x1a`, master partagé vs par-OS | blob scellé (stocker) |
| D6 | pnon contenu | 0x15 | 0x01 | enveloppes VU | contenu (basse priorité) | — |
| D7 | emballage ACM | — | — | DÉDUIT | structure external-form | **contenu = SECRET** |

**Ce qui est probablement SECRET / NON-EXTRACTIBLE (ne pas y perdre de temps)** : le blob passcode (D1), le secret ACM
et le jeton (D2/D3a/D7), les 40 o de key-exchange (D3d). Pour ceux-là : **observer enveloppe/longueur/position, point.**
Le passcode d'Albert reste fourni **à l'exécution**, jamais extrait/stocké.

---

## ORDRE DE CAPTURE RECOMMANDÉ (tout rafler en un minimum de sessions)

L'enrôlement/déverrouillage exige un humain (doigt, mot de passe) → voir `sep-session-humaine`. Idée directrice :
**avancer dans le Setup Assistant étape par étape, un run tracé par étape**, avec le bon `SEP_OOL_EPS` à chaque fois.
Chaque run = un `tools/boot_and_trace.sh` + marqueurs horaires (`tools/mark.sh`) + `hv_uart.log` en parallèle.

1. **Run A — Premier boot vierge, AVANT toute interaction** (`SEP_OOL_EPS="0x12,0x13"`, `SEP_OOL_BYTES=0x2000`).
   Rafle : **K4/K5** (bring-up SKS complet, OOL), **K1/K2** si l'identité d'appareil s'établit au boot, **D5** (SAVE
   xART frais). → **c'est LE run du volet 1.** Marquer le moment « écran de langue atteint ».
2. **Run B — Création de compte + mot de passe** (`SEP_OOL_EPS=0x12`). Avancer le Setup Assistant jusqu'à définir le
   compte/mot de passe. Rafle : **K1/K2/K3** (si create_keybag apparaît à la création de compte), **D1** (premier
   `device_state_transition` unlock avec le credential du passcode). Marquer « mot de passe saisi ».
3. **Run C — Enrôlement Touch ID** (`SEP_OOL_EPS="0x12,0x08"`, session humaine, doigt). À l'étape « Configurer Touch
   ID » : rafle **D2** (auth_token_create sur 0x12) **+** **D3a/b/c/e/f** (toute la séquence enroll sur 0x08) **+**
   **D3d** (key exchange). Marquer chaque pose de doigt. → **le run le plus riche et le plus coûteux : à ne pas rater.**
4. **Run D — Premier MATCH** (`SEP_OOL_EPS=0x08`, doigt). Juste après l'enrôlement, poser le doigt → **D4** (0x09 +
   contexte), re-vérifier **D3b** (nonce).
5. **Run E — Reboot + déverrouillage + match** (`SEP_OOL_EPS="0x12,0x08,0x13"`). Rebooter, saisir le mot de passe,
   reposer le doigt. Rafle : **D1** (unlock au login, re-confirmé), **D4/0x6d** (LoadCatacomb = persistance), **D5**
   (FETCH des lockers scellés au Run A → confirme restauration). → **boucle complète, prouve la persistance.**
6. **Run F (optionnel) — pnon** (`SEP_OOL_EPS=0x15`) : un boot avec OOL sur 0x15 pour **D6**, uniquement si on veut
   fermer la piste nonce. Basse priorité.

**Garde-fous de capture** (tous les runs) : lecture seule, aucune émission SEP, pas de sudo matériel hors
`tools/*.sh` ; restreindre l'affichage console (`SEP_EPS`) pour ne pas paniquer le tracer ; capturer `hv_uart.log`
en parallèle (nommage des ops) ; `traces/` est **en lecture seule après capture** (analyses dans `docs/`). Le
power-cycle/reboot physique reste **Albert**. Si le Mac ne répond plus : noter, ne pas insister.

**Priorité si une seule session est possible** : **Run A** (débloque le mur keybag, volet 1) puis **Run C**
(enrôlement, irremplaçable car aucune trace d'enroll n'existe). Les autres se refont plus facilement.
