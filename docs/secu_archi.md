# Architecture de sécurité — Touch ID natif sous Linux (ce qu'on demande au SEP)

2026-12-11 — premier jet (c, ALARM, hors-ligne). But : poser, AVANT d'écrire plus de driver, **ce qu'on veut que le
SEP fasse**, **ce que l'AP (pilote Linux) a le droit de faire**, et **les invariants qu'on ne franchit jamais**. Ce
document est la traduction « sécurité » des lignes rouges de `CLAUDE.md` et de ce qu'on a observé du SEP (`d2_gating_verdict.md`,
`sks_keybag_unlock.md`, `route_native.md`, `xart_native_policy.md`). Il CADRE le code : la porte fail-closed du driver
est l'application de ces règles. Rien ici n'invente un comportement du SEP ; les points incertains sont marqués INCONNU.

---

## 0. Principe directeur (la phrase qui gouverne tout le reste)

> **Le SEP reste la racine de confiance. Le pilote Linux est un RELAIS + ORCHESTRATEUR non privilégié.
> Aucune décision de sécurité n'est prise par l'AP ; toutes le sont par le SEP.**

Corollaire : on ne cherche **jamais** à contourner un verrou du SEP en **forgeant** un secret ou un jeton. Face à un
verrou, on a exactement deux droits : (a) le **respecter** (fournir la vraie preuve, ou passer par un chemin que le
SEP ouvre légitimement), ou (b) **constater le mur** par une sonde marquée et s'arrêter. Jamais (c) « fabriquer une
valeur valide à l'aveugle ».

---

## 1. Ce qu'on VEUT que le SEP fasse (ses responsabilités, par phase)

| # | Phase | Comportement demandé au SEP | Qui décide |
|---|---|---|---|
| 1 | **Boot** | Booter SEPOS (IMG4/sepfw), établir un état xART frais, annoncer ses endpoints (sbio 0x08, sks 0x12, xART 0x13…) | SEP seul |
| 2 | **Session capteur** | Échange de clés chiffré avec le capteur Mesa, compteur de séquence, accepter le patch + params + calibration | SEP + capteur |
| 3 | **Détention des gabarits** | Détenir les gabarits biométriques (catacombe LTFC chiffrée par uid), les lier à un uid de keybag | SEP seul |
| 4 | **Match** | Comparer une image capteur **vivante** au(x) gabarit(s), rendre un **verdict** (`match_info_t` : uid ou `0xffffffff`) | **SEP seul** |
| 5 | **Gating déverrouillage** | Sur un match **positif**, et seulement lui, ouvrir le keybag lié ; appliquer le bio-lockout (bit2) et exiger le jeton d'autorisation quand sa politique l'impose | **SEP seul** |
| 6 | **Scellement d'état** | Sceller son état persistant (xART, lockers, catacombe) avec anti-rejeu (compteur monotone en ROM) | SEP seul |
| 7 | **Retour sûr** | Pouvoir revenir en ROM par un reboot matériel (pas de brick logiciel) | SEP (matériel) |

**Ce qu'on NE demande PAS au SEP** (hors périmètre, pour être clair) : gérer le Secure Element « Stockholm » (jamais
touché), remplacer FileVault, ni authentifier autre chose que le doigt pour l'ouverture d'un keybag.

---

## 2. Frontière de confiance AP (Linux) ↔ SEP

| Capacité | AP (pilote Linux) | SEP |
|---|---|---|
| Crypto (clés, scellement, dérivation) | **non** | oui, exclusivement |
| Décision de match | **non** | oui, exclusivement |
| Ouverture du keybag | **non** (il la constate via une notif) | oui |
| Lire l'image capteur sur SPI et la **relayer** telle quelle | oui | — |
| Persister sur disque les blobs **déjà scellés** par le SEP (catacombe, lockers xART) | oui | — |
| Re-servir ces blobs au boot (verbatim) | oui | SEP les valide |
| Orchestrer la séquence de messages | oui | SEP valide chaque message |
| Lire un secret / une clé / un gabarit en **clair** | **jamais** | — |
| **Forger** un jeton d'autorisation valide | **jamais** | — |
| Faire **reculer** le compteur anti-rejeu | **impossible** (ROM) | — |

**Lecture de la frontière** : tout ce que l'AP touche est soit un **octet opaque scellé par le SEP** (qu'on transporte
sans l'interpréter), soit une **image capteur vivante** (relayée), soit de l'**orchestration** (ordre des messages). La
confidentialité et l'intégrité reposent entièrement sur le SEP.

---

## 3. Invariants de sécurité (ce que le driver GARANTIT — non négociable)

1. **Fail-closed** : à la première incohérence (opcode hors liste, longueur inattendue, fragment dévié, SAVE non
   autorisé), le driver **s'arrête AVANT d'agir** (Halt). Jamais « on continue quand même ».
2. **Zéro extraction de secret** : aucune clé, aucun secret, aucun octet de gabarit, aucune image n'est interprété ni
   exfiltré. Les blobs sont transportés/persistés en opaque.
3. **Anti-rejeu respecté** : on ne sert pas au SEP une époque xART **périmée** en prétendant la fraîcheur ; un SAVE
   reçu sans autorisation explicite (`save_ack=0` par défaut) → Halt, le compteur scellé n'avance pas.
4. **Stockholm jamais touché** en direct (brick définitif du Secure Element).
5. **Filet avant toute écriture de classe neuve** : image disque OS (`alarm_p5.img`) + backup perso + DFU en réserve.
6. **Pas de brick logiciel** : aucune action ne doit empêcher le SEP de revenir en ROM par un reboot matériel.
7. **Classe d'écriture neuve = revue + go humain + power-cycle humain** : jamais un premier envoi d'une classe jamais
   testée sans relecture et accord explicite.
8. **Pas de forge d'autorisation** : toute sonde d'un verctrou d'autorisation est **marquée** (ex. credential sonde
   `J26-PROBE-NOTACM`, 0x06 sonde à zone d'autorisation NULLE) — on cherche à **voir le refus**, pas à le contourner.

---

## 4. Les verrous d'autorisation du SEP (on les documente, on ne les forge pas)

| Verrou | Ce qu'il protège | Comment le SEP le lève | Notre position |
|---|---|---|---|
| **Bio-lockout** (bit 2 du `lockState`, **par-uid**) | pas de Touch ID « à froid » après reboot | validation de code → jeton ACM | pour l'uid macOS 501 = **mur** (jeton = passcode macOS, non forgeable). Pour un keybag **natif** (déverrouillé sans passcode) : INCONNU — à mesurer |
| **Jeton ACM de match** (16 o à `+0x97` du `0x06`) | lier un match au passcode | minté par la pile d'autorisation macOS (coreauthd), validé par le keystore SEP | on NE le forge pas ; on teste la variante **auto-match sans jeton** (`matchFlags=0`, 0x06 de 0x97 o) par sonde marquée |
| **Keybag lock** (bit 0) | clés au repos | match positif **ou** `change_lock_state` (notre keybag natif, sans passcode = VÉRIFIÉ) | voie légitime, pas un contournement |
| **Autorisation d'enrôlement** (`0x03` CredentialSet) | lier un gabarit à un uid | session keystore passcode-validée | refusé 3× en natif → route d'enrôlement 100 % natif **murée** ; on réutilise l'enrôlement macOS (Route B) |

---

## 5. Les deux routes vers un Touch ID natif, vues « sécurité »

- **Route native (enrôler nous-mêmes)** : MURÉE à l'autorisation du `0x03` (le SEP exige une session passcode-validée
  qu'on ne produit pas nativement). Statut : abandonnée côté enrôlement.
- **Route B (réutiliser l'enrôlement macOS)** : on importe la catacombe macOS (gabarit uid 501) — fait. Le **match**
  bute sur le jeton ACM (bit2 de l'uid 501). Test en cours : **auto-match token-less** par sonde — si le SEP rend un
  verdict positif, Touch ID natif marche **sans jamais forger de secret** ; sinon le mur est confirmé.

**Point d'honnêteté** : dans les deux cas, on ne « casse » rien du modèle de sécurité du SEP. Soit le SEP ouvre une
voie token-less de lui-même (comme il l'a fait, à notre surprise, pour `kc_wrap` keyclass 7), soit il refuse — et on
respecte le refus.

---

## 6. Modèle de menace (court, honnête)

- **Périmètre** : notre propre MacBook, projet privé de RE. L'« attaquant » modélisé ici n'est pas nous : c'est l'idée
  qu'un **pilote Linux tiers ne doit pas pouvoir affaiblir les garanties du SEP** (sinon un Touch ID « sous Linux »
  serait moins sûr que sous macOS, ce qu'on refuse).
- **Ce que le SEP garantit et qu'on préserve** : même sous un OS AP non-Apple, (a) les clés/gabarits ne quittent jamais
  le SEP en clair, (b) un déverrouillage exige toujours une décision du SEP (match ou preuve de code), (c) l'anti-rejeu
  reste intact.
- **Ce qui change sous Linux** : l'AP (Linux) remplace macOS comme orchestrateur et comme couche de persistance disque.
  Il devient donc responsable de **servir au SEP un état cohérent et frais**, et de **ne pas** réduire les exigences du
  SEP. C'est exactement ce que la porte fail-closed encode.

---

## 7. À trancher / INCONNU (pour la suite)

- Le bio-lockout (bit2) existe-t-il pour un keybag **natif** (non lié au passcode macOS) ? (INCONNU — mesuré par la
  passe de match native.)
- Le SEP accepte-t-il un **match auto token-less** (sans jeton ACM) ? (INCONNU — c'est le test décisif en cours.)
- Un keybag natif est-il **câblé au domaine bio** (pousse-t-il TAG 0x02/0x01) une fois un gabarit lié ? (INCONNU.)

---

## 8. Usage réel : Touch ID comme APPROBATION (décision Albert 2026-12-11)

Objectif produit : le capteur n'est **pas** un simple « facteur de présence » mais une **approbation explicite d'Albert**
— « Albert a approuvé *cette action précise* ». Trois propriétés, à encoder :

1. **Fraîche** : une pose délibérée *par action sensible* (comme le *touch* d'une YubiKey), pas un « déverrouillé N
   minutes ». Cache court toléré pour l'anodin ; pose à chaque fois pour le sensible (politique par consommateur).
2. **Liée à l'action** : chaque demande porte un **contexte** (« sudo X », « SSH vers Y », « ouvrir KeePass Z ») que le
   démon affiche et journalise ; l'approbation vaut pour CE contexte, pas un autre.
3. **Non rejouable** : un **nonce/défi** par demande ; l'approbation est scellée dessus (pas de rejeu d'un « ok » passé).

### Architecture produit (3 couches, un seul backend)
- **`sep_native.ko`** (acquis) : parle au SEP + capteur.
- **`sepauthd`** (à écrire) : démon résident, garde la session SEP + le capteur armé, expose une socket locale
  `approve(contexte, nonce) → {approuvé, uid, sceau_lié_au_nonce}`. **Courtier d'APPROBATION**, pas un simple unlock :
  pose fraîche par défaut, contexte affiché, verdict lié au nonce. Fail-closed.
- **Consommateurs** : `pam_sep` (login/sudo, 1er livrable) → hook keyring/agent (KeePass, clé SSH : « pas de clé » ouvre
  une approbation au lieu d'une erreur) → relais SSH (présence/approbation à distance).

### Degré de scellement = ce que rend le match (à confirmer étage 1)
- Succès `0x09` **ouvre un keybag** côté SEP (VU traces macOS) → on peut signer/HMAC le défi avec une clé du keybag →
  approbation **cryptographique** vérifiable (idéal, même le démon ne peut pas forger).
- Si le match ne rend qu'un **booléen** → le démon atteste en logiciel (lie nonce↔verdict). Suffisant en local (PAM),
  plus faible pour le distant.

### Le cas distant (SSH) — garde-fou
Le capteur est **physiquement sur le Mac** : une approbation distante prouve « quelqu'un est présent au Mac et a posé
le bon doigt », **pas** l'identité d'un opérateur distant. Ne JAMAIS faire transiter un « ok » booléen (rejouable) : lier
le verdict SEP au **défi de la session distante**. C'est un **facteur de présence/approbation**, pas un login distant.
