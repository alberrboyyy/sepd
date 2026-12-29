# x2_refkey_protocol.md — clé symétrique créée dans le SEP (EP 0x12, TAG 0x22) : `oc`, `oe`, `od`

2026-12-25, préparation hors matériel. Rien ici n'est `vérifié` : aucune trame de ce document n'a été jouée par nous.
Codec : `driver/rust/sep-proto/src/sks_refkey.rs`. But et essais : `keepass_sep_plan.md` §0.

- **VU** : lu dans une trace, avec sa ligne.
- **source: kext** : lu dans un binaire macOS 13.7.8 (AppleSEPKeyStore ou AppleCredentialManager).
- **DÉDUIT** : raisonnement, à confirmer. **INCONNU** : jamais vu.

Aucun octet de clé, de blob, de jeton ou d'identifiant n'est recopié : offsets, longueurs et champs de contrôle seulement.

Traces :
- **ENR** = `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll/sep.log`
- **2F** = `traces/20261206-015145_hv-13_7_8-2nd-finger/sep.log` (démarrage suivant, même compte)
- **13.5-a** = `20261209-100247_hv-13_5-enroll5`, **13.5-b** = `20261216-165217_hv-13_5-login-mono`, dans
  `/home/albert/Desktop/sep-touchid-hors-git/traces/`

## 1. Ce qui est vu, en bref

| op | trace | requête | réponse | délai |
|---|---|---|---|---|
| `oc` créer | ENR | L7283, `003982_12_A.bin`, TYPE 0x84, 0xc0 o | L7285, `003983_12_B.bin`, 0x12c o | 3 ms |
| `oe` chiffrer | ENR | L7287, `003984_12_A.bin`, TYPE 0x85, 0x190 o | L7289, `003985_12_B.bin`, 0xd8 o | 3 ms |
| `od` déchiffrer | 2F | L3277, `001823_12_A.bin`, TYPE 0x68, 0x20c o | L3279, `001824_12_B.bin`, 0x80 o | 9 ms |

- VU : `od` rend, après un redémarrage, les 32 octets donnés à `oe`. La clé et la donnée chiffrée sont resservies telles quelles.
  Le test `captures_replay` le recalcule à chaque lancement.
- VU : `od` a la même forme en 13.5-a (L2538) et 13.5-b (L4637), sous le handle −501.
- Nombre de cas : `oc` avec `kt`=0, un seul ; `oe`, un seul ; `od`, trois. Tous sous la règle ouverte.
- JAMAIS VU : une règle biométrique, et un refus. Toutes les réponses 0xa2 de toutes les traces ont PARAM 0 et état 0.

## 2. Requête (OOL A)

Mot : `> EP 0x12 TAG 0x22 TYPE=compteur PARAM 0 DATA=longueur<<16`. Entiers en little-endian.

| offset | taille | champ | valeur | statut |
|---|---|---|---|---|
| 0x00 | 4 | longueur d'en-tête | 0x50 | VU |
| 0x04 | 16 | condensé : SHA-256 tronqué à 16 o, sur 0x14..fin, bourrage compris | contextuel | VU, recalculé |
| 0x14 | 4 | version | 2 | VU |
| 0x18 | 8 | horodatage en µs | contextuel | VU |
| 0x20 | 4 | drapeaux | 0 | VU |
| 0x24 | 8 | zéros | 0 | VU |
| 0x2c | 8 | identifiant unique du processus | contextuel | VU |
| 0x34 | 4 | uid du processus | contextuel | VU |
| 0x38 | 20 | cdhash | contextuel ; nous : zéros ou SHA-1 du champ 0x2c | VU ; forme Linux DÉDUITE |
| 0x4c | 8 | zéros | 0 | VU |
| 0x54 | 4 | mot d'état | 0 | VU |
| 0x58 | 8 | u64 de session | contextuel ; nous : celui de la chaîne keybag | VU ; choix DÉDUIT |
| 0x60 | 4 | handle du keybag | macOS −502 (0xfffffe0a) ou −501 ; nous −1000 (0xfffffc18) | VU ; −1000 jamais testé sur 0x22 |
| 0x64 | 4 | mot « appelant » | 0 pour `oc`, `oe`, `od` | VU ; sens INCONNU |
| 0x68 | 4 | longueur du DER | n | VU |
| 0x6c | n | DER, puis des zéros jusqu'à un multiple de 4 | | VU |

Le mot 0x64 vaut 1 dans d'autres opérations 0x22 portant `ag` avec `kt`=4 (VU), et 3 quand l'appel vient du noyau (source: kext).

### 2.1 DER

Un SET de paires `SEQUENCE { UTF8String nom, valeur }`. Au premier niveau, les noms sont triés (VU). VRAI s'écrit `01 01 01`, pas `01 01 ff` (VU).

**`oc`**, 0x53 o (offsets dans la trame) :

| offset | champ | valeur |
|---|---|---|
| 0x6c | SET, contenu 0x51 o | |
| 0x6e | `acmh` | OCTET STRING 16 o, valeur @0x78 : handle de contexte ACM |
| 0x88 | `bc` | 10 (classe) |
| 0x91 | `ed` | SET { `acl` = SET { `dacl` = VRAI } } |
| 0xad | `kt` | 0 |
| 0xb6 | `o` | `oc` |

**`oe`**, 0x122 o : `acmh` (16 o, la même valeur que dans `oc`), `d` (32 o clairs), `o`=`oe`, `rk` (réponse complète de `oc`, 0xcd o).

**`od`**, 0x1a0 o : `ag` (SEQUENCE de 3 chaînes UTF8 : 19, 16 et 15 caractères), `d` (réponse complète de `oe`, 0x7a o), `o`=`od`,
`rk` (réponse complète de `oc`). **Pas d'`acmh`** (VU, 3 cas sur 3).

### 2.2 Règle biométrique visée (DÉDUIT, jamais vue sur le fil)

`ed = { acl = { od = { cbio = { pbioc = 16 o, pbioh = 32 o } }, odel = VRAI, oe = VRAI } }`, soit 0x77 o pour la valeur de `ed`.

- source: kext : `pbioc` doit faire exactement 16 o et `pbioh` exactement 32 o ; sinon le décodeur côté AP refuse.
- source: kext : leurs noms longs sont `bio_catacomb_uuid` et `bio_database_hash`.
- Source publique Apple (SecAccessControl) : même forme, contrainte sur le déchiffrement, chiffrement et suppression libres.
- L'ordre `od`, `odel`, `oe` est notre choix. Un ordre non trié à cet endroit est accepté et rendu tel quel (VU, règles d'autres clés).
- DÉDUIT : `pbioc` = réponse sbio 0x33 (16 o), `pbioh` = réponse sbio 0x36 (32 o). L'égalité n'a jamais été observée.
- VU : 0x33 est stable d'un démarrage à l'autre. 0x36 change quand on ajoute un doigt et **reprend son ancienne valeur** quand on
  supprime ce doigt.
- VU : sans gabarit, 0x33 rend 16 zéros et 0x36 rend 0 octet. Le codec refuse une valeur toute à zéro.
- `cpo` et `cup` ne sont jamais écrits, et la porte les refuse.

### 2.3 Longueurs de nos trames (calculées, sans `ag`)

| op | ouverte, sans acmh | ouverte, avec acmh | `cbio`, sans acmh | `cbio`, avec acmh |
|---|---|---|---|---|
| `oc` | 0xa8 | 0xc0 | 0x108 | 0x124 |
| `oe` | 0x174 | 0x190 | 0x1d8 | 0x1f4 |
| `od` | 0x1cc | 0x1e8 | 0x230 | 0x24c |

## 3. Réponse (OOL B)

Mot : `< EP 0x12 TAG 0xa2`, même TYPE, PARAM = statut signé, DATA = longueur<<16 | drapeaux.

| offset | taille | champ |
|---|---|---|
| 0x00 | 0x54 | en-tête v2, condensé recalculé avec succès (VU) ; identifiant, uid et cdhash de la requête renvoyés (VU) |
| 0x54 | 4 | **état** |
| 0x58 | 4 | longueur du DER |
| 0x5c | n | DER, puis des zéros jusqu'à un multiple de 4 |

- **`oc`**, 0xcd o : SET { `rk` = SET { `bid` 4 o, `rko` 0, `kt` 0, `wk` 40 o, `bc` 10, `kv` 2, `kid` 16 o, `rkm` 32 o } ; `ed` =
  copie exacte de la règle demandée }. Ordre VU, non trié. Avec `cbio` : 0x12f o, trame de 0x18c o (calculé).
- **`oe`**, 0x7a o : SET { `tag` 16 o, `iv` 16 o, `d` 64 o }. 64 o pour 32 o clairs : la raison est INCONNUE.
- **`od`**, 0x22 o : un OCTET STRING seul, `04 20` puis 32 o clairs.

### 3.1 Où se cache un refus

1. **PARAM ≠ 0** : octet signé du mot. DATA vaut 0 et il n'y a pas de corps (VU sur d'autres commandes de l'EP 0x12).
2. **PARAM 0 mais état @0x54 ≠ 0** : pour 0x22, le code macOS rejette alors la réponse sans lire le DER (source: kext). Jamais vu.
   Attention : sur d'autres commandes, un état non nul est normal (VU : 0x32 rend 1, 0x0f rend 3). La règle ne vaut que pour 0x22.
3. **Drapeaux, bits 0 à 15 de DATA** : le bit 0 demande de vider un cache (source: kext), ce n'est pas un refus. Un autre bit
   n'a jamais été vu sur 0x22 : le codec le déclare anormal.

Le codec rend trois issues : `Accepted`, `Refused(Param | State)`, ou une erreur. **Une erreur (silence, longueur ou condensé faux) ne
compte jamais comme un refus.** Pour `od`, un clair différent des octets de test compte comme une acceptation.

### 3.2 Codes de PARAM

Correspondance avec les erreurs macOS (source: kext, identique en 13.5 et 13.7.8) :

| PARAM | sens côté AP | PARAM | sens côté AP |
|---|---|---|---|
| −1 | erreur générale | −14 | pas prêt |
| −2 | non permis | −17 | plus de mémoire |
| −3 | introuvable | −18 | délai dépassé |
| −5 | illisible | −26 | erreur d'entrée-sortie |
| −11 | mauvais argument | −27 | occupé |
| −12 | mode non géré | −29 | privilège manquant |

Les autres (−4, −6 à −10, −13, −15, −16, −19 à −25, −30 à −37) donnent des codes propres au keystore, sans nom public.
**INCONNU : le code d'un refus par la règle.** Il ne faut donc pas décider d'après le nombre seul, mais d'après les témoins du §6.
VU sur d'autres commandes : −2 pour 0x08 et 0x45 quand le keybag est verrouillé.

## 4. Ce que macOS envoie autour

**ENR**, avant `oc` (EP 0x0a = scrd, TAG 1, TYPE = longueur, contenu non capturé) :

| ligne | message | lecture |
|---|---|---|
| L7277-7278 | scrd 0x0c, réponse 0x15 | ContextCreate (DÉDUIT par les longueurs) ; donne sans doute l'`acmh` |
| L7279-7280 | scrd 0x18, réponse vide | ExternalizeContext (DÉDUIT) |
| L7281-7282 | scrd 0x30, réponse 0x14 | commande de 48 o, INCONNUE ; une vérification de règle est possible |
| L7283-7289 | `oc` puis `oe` | |
| L7291-7292 | scrd 0x18, réponse vide | suppression ou nouvel Externalize, INCONNU |
| L7293 | EP 0x12 TAG 0x19 | lecture d'état |

**2F**, autour de `od` : une lecture d'état 0x19 environ 4 s avant (L3273). Aucun message scrd entre L3184 et `od`. Rien d'autre n'est lié à `od`.

**SAVE xART (EP 0x13)** : aucun autour. ENR : rien entre L6724 et L8105. 2F : rien entre L2493 et L4329. Une règle
biométrique pourrait se comporter autrement : INCONNU.

## 5. Ce qui manque pour jouer X2-A et X2-B chez nous

| manque | X2-A | X2-B | comment l'obtenir |
|---|---|---|---|
| 0x22 sous le handle −1000, uid 1000, cdhash Linux | oui | oui | c'est la question de X2-A |
| `od` sans `ag` : jamais vu | oui | oui | X2-A y répond ; `ag` n'est pas codé, à ajouter si `od` est refusé |
| `oc` et `oe` sans `acmh` avec `kt`=0 : jamais vu | oui | oui | si refus : refaire avec un `acmh` de ContextCreate, forme de macOS |
| keybag natif rechargé et ouvert au démarrage | oui | oui | chaîne 0x03 0x0d 0x05 0x04 0x18 déjà jouée par le service |
| `rk` et la donnée chiffrée gardés sur disque | oui | non | fichiers en mode 600, hors dépôt |
| réponses 0x33 et 0x36 de l'uid 1000 | non | oui | jouées à l'enrôlement seulement, pas en service |
| scrd ouvert dans la même session que le keybag rechargé | non | oui | le niveau 34 n'envoie rien à scrd |
| contexte ACM crédité par le passcode | non | oui | chaîne J38 : ContextCreate, VerifyPolicy, Externalize, 0x8c, VerifyPolicy |
| portes du noyau et script `pending/` | oui | oui | §9 |

Chaque premier run demande le « go » d'Albert : classe d'écriture jamais testée.

## 6. X2-A : règle ouverte

Sous la chaîne keybag du service, passcode natif accepté, aucun doigt :

1. `oc` règle ouverte, sans `acmh`. Attendu : `Accepted`, règle rendue identique.
2. `oe`, 32 octets constants. Attendu : `Accepted`.
3. `od`. Attendu : `Accepted(true)`.
4. Écrire `rk` et la donnée chiffrée sur disque. Reboot par Albert.
5. Même chaîne keybag, puis `od` avec les deux fichiers. Attendu : `Accepted(true)`.

Octets variables : horodatage, identifiant, uid, cdhash, session, condensé, puis `rk` et `d` rendus par le SEP.

| résultat | lecture |
|---|---|
| les 5 pas acceptés | la forme native est bonne ; X2-B a ses témoins |
| pas 1 refusé | rien de prouvé contre X2 : essayer avec `acmh`, puis revoir 0x64 et la session |
| pas 1 et 2 acceptés, pas 3 refusé | suspect n°1 : `ag` absent ; ajouter `ag` au codec et recommencer |
| pas 3 accepté, pas 5 refusé | suspect : keybag rechargé différent de celui du pas 1. Comparer le champ `bid` d'une clé neuve. S'il est le même et que le refus se répète, X2 est **morte** : la clé ne survit pas |
| `Accepted(false)` | anomalie grave : arrêt et analyse |

## 7. X2-B : trois `od` qui doivent être refusés

Tout dans **une seule session**, avec deux clés neuves : `K_o` (règle ouverte) et `K_b` (règle `cbio`). X2-A doit avoir réussi avant.

| pas | trame | attendu | rôle |
|---|---|---|---|
| 1 | sbio 0x33 et 0x36, uid 1000 | 16 o et 32 o non nuls | valeurs de la règle |
| 2 | `K_o` : `oc`, `oe`, `od` | acceptés | **T1** : la forme `od` sans `acmh` est bonne |
| 3 | `K_b` : `oc`, puis `oe` | acceptés, règle rendue identique | **T2** : clé, règle et keybag sont lisibles |
| 4 | `od` `K_o` avec un bit changé dans `tag` | refusé, code noté N1 | code d'une donnée fausse, pour comparer |
| 5 | **(a)** `od` `K_b`, sans `acmh` | refusé | |
| 6 | **(c)** `od` `K_b`, `ed` réécrit en `dacl` | refusé | |
| 7 | `oe` `K_b` avec `ed` réécrit | à noter | la règle est-elle liée à la clé pour toute opération ? |
| 8 | chaîne J38 : contexte crédité par le passcode | 0x8c PARAM 0, puis VerifyPolicy `satisfied`=1 | **T3** : le contexte est crédité |
| 9 | `od` `K_o` avec cet `acmh` | accepté | **T4** : la forme `od` avec `acmh` est bonne |
| 10 | **(b)** `od` `K_b` avec cet `acmh` | refusé | |
| 11 | `od` `K_o`, puis `oe` `K_b` | acceptés | **T5** : keybag et clés toujours sains après les refus |

**Ce qui tue la piste : un seul `od` de (a), (b) ou (c) accepté**, même avec un clair faux. On s'arrête là.

| cas | octets variables (hors en-tête) | trame | ambiguïté | témoin qui la lève |
|---|---|---|---|---|
| (a) | `rk` de `K_b`, `d` de `K_b` | 0x230 o | `acmh` ou `ag` manquant dans la forme, sans rapport avec la règle | T1 : même forme acceptée avec `K_o` ; T2 et T5 : `K_b` lisible |
| (b) | les mêmes, plus `acmh` | 0x24c o | contexte pas crédité, ou `acmh` mal placé | T3 pour le crédit ; T4 pour la forme |
| (c) | `rk` de `K_b` avec `ed` remplacé, `d` de `K_b` | 0x1cc o | blob mal reconstruit | T1 : même longueur et mêmes étiquettes DER que `K_o` ; seules les valeurs opaques changent |

Règles de lecture :
- **Un refus dont le témoin manque ou échoue ne prouve rien** : le pas est noté NON CONCLUANT.
- Un silence, une réponse mal formée ou un SAVE xART non acquitté est aussi NON CONCLUANT.
- (c) peut rendre le même code que N1 : la règle réécrite casse alors l'authentification de la clé. C'est un bon refus.
- (a) ou (b) avec le code N1 est suspect : la donnée ou la clé est peut-être illisible, et non protégée.

## 8. Ce qui peut rendre X2-B non concluant malgré trois refus

1. **La règle est peut-être impossible à satisfaire.** Si 0x33 et 0x36 ne sont pas les bonnes valeurs, le SEP refuse tout le monde.
   Les trois refus arrivent quand même. Seul X2-C (`od` accepté après un vrai doigt) est le témoin positif.
   X2-B peut donc tuer la piste, pas la valider.
2. **T4 est un témoin partiel.** Sous la règle ouverte, le SEP peut ignorer l'`acmh`. T4 prouve que la forme passe, pas que le
   contexte est lu. Le témoin plus fort serait une clé à règle passcode, mais elle demande `cpo` ou `cup`, interdits ici.
3. **Le crédit a peut-être un usage limité.** T3 vaut pour la règle « TouchIdEnrollment », pas pour `od`. Si T4 ou une autre
   commande consomme le contexte, (b) teste un contexte vide. Refaire VerifyPolicy après (b) pour s'en assurer.
4. `oc` de `K_b` refusé : c'est la forme de la règle, pas un résultat. Rien n'est prouvé.
5. `oc` accepté mais règle rendue différente : le codec rend une erreur, arrêt.
6. Un doigt ajouté ou supprimé entre l'enrôlement et l'essai change 0x36. Lire 0x33 et 0x36 dans la même session.
7. Keybag verrouillé pendant l'essai : T5 le montre.

Hors de portée de X2-B, à garder pour la suite : 0x36 reprend son ancienne valeur après suppression d'un doigt ajouté. Un ancien
gabarit remis en place pourrait donc rouvrir la clé (DÉDUIT).

## 9. Portes à changer

X2-A est codé : voir §11. X2-B est codé, hors matériel : voir §12. Cette liste est gardée comme cahier des charges.

**`kmod/sep_native.rs`**
- Inclure `sks_refkey.rs` et ajouter un niveau `allow_sks` neuf, construit sur 34. À reporter dans `defer_keystore`,
  `mk25_level`, `j42b_level`, `match_uid`, la liste `identity` de `write_iter`, et le contrôle des paramètres au `probe`.
- Ajouter une phase après la chaîne keybag, seulement si `kbc_ok == KBC_STEPS`. TYPE continue le compteur : 8, ou 9 si 0x32 a été émis.
- Un `VarWordGate` par trame, nombre de trames fixé d'avance. `check_refkey_request` à l'écriture, puis encore après copie dans A12.
- Session @0x58 : exiger `kbc_y`, celle de la chaîne.
- Réception de TAG 0xa2 : aujourd'hui, l'instantané fait 0x80 o (`sks_ipc::OUT_SNAP`). Il en faut jusqu'à 0x18c pour `oc`.
  Prévoir un tampon séparé plutôt que d'agrandir `OUT_SNAP`.
- Caviardage : `rk`, `acmh` et le clair ne vont jamais au journal. La réponse de `od` tient dans l'instantané brut de 0x80 o :
  sans caviardage, le clair sortirait par `/dev/sep_sks`. `pinned_pass_level` ne couvre pas 34
  (il s'arrête à 26-33) : le nouveau niveau doit y être ajouté, ou avoir son propre caviardage. Rendre le verdict du codec, pas les octets. Effacer A12 et B12 après usage.
- La porte doit retenir le `sha8` de chaque blob rendu par `oc`. Un blob réécrit a la même forme qu'une vraie clé ouverte : sans cette
  mémoire, le noyau ne peut pas dire s'il envoie (c) ou un témoin. Pour X2-A après reboot, la valeur vient du journal du premier run.
- X2-B : ouvrir scrd à ce niveau (`scrd_context_level`, `ScrdCtxGate`, budget `SCRD_MAX_WORDS_J38`) et la chaîne 0x8c. L'`acmh` doit être
  branché par le noyau depuis la réponse de ContextCreate, jamais fourni par l'espace utilisateur.
- SAVE xART pendant la phase : macOS n'en montre aucun, mais **ne jamais l'ignorer ni arrêter le pilote dessus**. Un SAVE sans réponse
  laisse le SEP en avance sur notre store, donc l'époque en danger. Le persister, PUIS l'acquitter avec la politique du niveau 34, ne
  plus envoyer aucune trame 0x22 et noter l'essai NON CONCLUANT. Même règle pour X2-B.

**`ks_gate.rs`** : la porte n'ouvre que les EP et ne laisse passer aucun mot. Elle n'a rien à changer si scrd est ouvert avec les deux autres ;
ses commentaires sont à compléter.

**`sbio_gate.rs`** : 0x33 et 0x36 n'existent que dans `J42A_FINALIZE`. Ajouter une porte à deux pas, charge = uid 1000 exact, réponses de
16 et 32 o exactement, une seule fois, hors passe de match. Leurs valeurs ne vont pas au journal.

## 10. Codec et tests

- Par construction : handle −1000 seul, `bc` 10, `kt` 0, deux règles, donnée constante `REFKEY_TEST_DATA`.
- Requêtes : chaque champ fixe est contrôlé, puis le DER est relu et réécrit ; il doit être identique octet pour octet.
- Rejeu : les trames `oc` et `oe` d'ENR sont reconstruites à l'identique. Pour `od`, `ag` est retiré avant la relecture : la
  trame complète n'est donc pas reconstruite.
- Les trames de macOS sont refusées par notre porte (handle et donnée différents) : c'est voulu.
- Lancer : `cargo test --lib sks_refkey` dans `driver/rust/sep-proto`. Sans les traces, le rejeu est sauté.

## 11. X2-A codé (2026-12-25 ; `creer` puis `relire` après reboot réussis sur matériel le même jour)

| morceau | où |
|---|---|
| ordre des trames, un essai chacune, lecture des réponses | `sep-proto/src/x2a_gate.rs` |
| niveau `allow_sks=35`, `/dev/sep_x2` | `kmod/sep_native.rs` |
| `sepd x2a creer` et `sepd x2a relire` | `sepd/src/x2.rs`, `sepd/src/main.rs` |
| script | `pending/x2a_refkey.sh` |

- **Niveau 35** = niveau 34 jusqu'à la fin de la chaîne keybag. Ensuite, aucune passe de match : seulement les trames de `x2a_mode`,
  soit 1 = `oc`, `oe`, `od` et 2 = `od` seul. Les autres niveaux ne laissent passer aucune trame 0x22. La règle `cbio` est refusée.
- **Avant la 1re trame** : 5 trames keybag acceptées, démon xART présent, 0x13 muet depuis 5 s et tous les SAVE du login acquittés.
- **Clé et donnée** : la porte n'accepte que celles rendues par le SEP dans la session. En mode 2, celles dont les 8 premiers octets de
  sha256 sont donnés au chargement par `x2a_rk_sha8` et `x2a_enc_sha8`.
- **Après chaque réponse** : 2,5 s de guet d'un SAVE, puis la trame suivante. Durée maximale de la phase : 60 s, attente d'une réponse : 10 s.
- **`/dev/sep_x2`**, root seul : une écriture = une trame, une lecture = son verdict, avec la clé enveloppée ou la donnée chiffrée, une seule
  fois. Le clair de `od` ne quitte pas le noyau.
- **Un échec ferme la phase sans arrêter le pilote** : les SAVE restent servis jusqu'à l'arrêt propre de `sepd`.
- Codes de `sepd x2a` : 0 accepté, 10 refus du SEP, 11 non concluant, 1 arrêté avant l'envoi.
- Un SAVE arrivé plus de 2,5 s après la dernière réponse est servi normalement, mais ne change plus le verdict : lire la fin du journal.

## 12. X2-B codé (2026-12-25 ; joué une fois le même jour, résultat au §13)

| morceau | où |
|---|---|
| les 17 pas, ce que chacun doit rendre, la lecture finale | `sep-proto/src/x2b_gate.rs` (`X2B_PLAN`, `X2bGate`, `judge`) |
| les deux lectures sbio | `sep-proto/src/sbio_gate.rs` (`X2B_QUERIES`, `check_x2b_query`) |
| niveau `allow_sks=36` | `kmod/sep_native.rs` (`x2b_*`), `sep-proto/src/xart_gate.rs` |
| `sepd x2b` | `sepd/src/x2b.rs`, `sepd/src/main.rs` |
| script | `pending/x2b_refkey.sh` |
| faux SEP et tests | `sep-proto/tests/x2b.rs`, `sep-proto/tests/x2b_sep/`, `sepd/tests/x2b.rs` |

**Les 17 pas, un essai chacun.** TYPE donné pour une chaîne de login qui finit à 7.

| pas | envoi | TYPE | attendu | rôle |
|---|---|---|---|---|
| 0, 1 | sbio 0x33, 0x36, uid 1000 | | 16 o, 32 o, non nuls | valeurs de la règle |
| 2, 3, 4 | `oc`, `oe`, `od` de `K_o` | 8, 9, 10 | acceptés | T1 |
| 5, 6 | `oc`, `oe` de `K_b` | 11, 12 | acceptés, règle identique | T2 |
| 7 | `od` `K_o`, un bit de `tag` changé | 13 | refusé | N1 |
| 8 | **(a)** | 14 | refusé | |
| 9 | **(c)** | 15 | refusé | |
| 10 | `oe` de `K_b` réécrite | 16 | noté | |
| 11 | scrd INIT, ContextCreate, VerifyPolicy, Externalize ; 0x8c ; VerifyPolicy | 17 | 0x8c PARAM 0, `satisfied`=1 | T3 |
| 12 | `od` `K_o` avec `acmh` | 18 | accepté | T4 |
| 13 | **(b)** | 19 | refusé | |
| 14 | VerifyPolicy | | `satisfied`=1 | T3 tient encore |
| 15, 16 | `od` `K_o`, `oe` `K_b` | 20, 21 | acceptés | T5 |

- **Le noyau bâtit toutes les trames.** `sepd` n'écrit sur `/dev/sep_x2` que le numéro du pas, et ne lit que des codes. Clés, règle,
  `acmh`, passcode et clair ne sortent pas du noyau. Chaque trame est relue dans A12 puis contrôlée : opération, règle, `acmh`, session,
  uid, et `sha8` de chaque blob. Le blob réécrit de (c) est fait par le noyau à la réponse de `oc` `K_b`, avec son propre `sha8`.
- **Arrêt au premier résultat inattendu.** (a), (b) ou (c) accepté, même avec un clair faux : phase fermée, « piste morte ». Témoin absent,
  silence, réponse inconnue : phase fermée, NON CONCLUANT.
- **(a) ou (b) avec le code de N1** : les pas suivants sont joués quand même, le verdict final est NON CONCLUANT (suspect).
- **SAVE xART** : guet de 2,5 s après chaque pas et après le 0x8c, contrôle avant chaque mot 0x22, 0x21 ou scrd. Un SAVE est persisté puis
  acquitté par `sepd` ; plus aucun mot ne part, NON CONCLUANT, le pilote continue de servir. Exception : si (a), (b) ou (c) vient d'être
  accepté, le verdict reste « piste morte », car le SEP a bien déchiffré.
- **Passcode du 0x8c** : celui de la trame 0x18 que le SEP vient d'accepter, gardé dans le noyau jusqu'à l'envoi du 0x8c. Ce n'est donc
  jamais un essai faux. Il est effacé aussi si la phase se ferme ou si `sepd` quitte `/dev/sep_native`.
- **scrd** : 6 mots, soit tout le budget de J38. Le second Externalize de J38 n'est pas rejoué ; le VerifyPolicy du pas 14 prend sa place.
- **sbio** : 0x33 et 0x36 ne partent que du pas 0 et du pas 1. Au niveau 36, toute commande sbio après l'init est refusée sans rien envoyer.
- **Effacement** : A12, B12, A0a, B0a, B8 et le tampon du relais après chaque réponse, le reste à la fermeture. Les copies de pile du
  noyau ne sont pas couvertes, comme en X2-A.
- **Limites** : 10 s par réponse (6 s sur sbio), 180 s pour la phase, une phase par chargement.
- Codes de `sepd x2b` : 0 refus attendus avec tous les témoins, 10 piste morte, 11 non concluant, 1 arrêté avant envoi. Le code 0 **ne valide
  pas** la piste (§8, point 1).
- Un SAVE arrivé plus de 2,5 s après le dernier pas est servi, mais ne change plus le verdict : lire la fin du journal.

**Ce qui reste DÉDUIT ou INCONNU**

| point | statut | si c'est faux |
|---|---|---|
| forme de la règle `cbio` (`od`, `odel`, `oe`, `pbioc`, `pbioh`) | DÉDUIT, jamais vue sur le fil | pas 5 refusé : NON CONCLUANT |
| 0x33 = `pbioc` et 0x36 = `pbioh` | DÉDUIT des longueurs et des noms | trois refus quand même : c'est le §8, point 1 |
| 0x33 et 0x36 en service, après rechargement de la catacombe | jamais joués là | pas 0 ou 1 : NON CONCLUANT |
| `od` avec `acmh` : place et forme | DÉDUIT de `oc` et `oe` de macOS | pas 12 refusé : NON CONCLUANT |
| scrd et 0x8c sur un keybag rechargé, sans 0x7c avant | jamais joués ; l'enrôlement avait un 0x7c avant | pas 11 : NON CONCLUANT |
| SAVE après ce 0x8c | INCONNU ici ; enrôlement du 2026-12-21 : 3 SAVE après le 0x7c, aucun entre le 0x8c et la finalisation 19 s plus tard | NON CONCLUANT au pas 11 ; (a) et (c) sont déjà joués |
| le contexte créé pour « TouchIdEnrollment » vaut pour `od` | INCONNU | (b) refusé pour une autre raison : §8, point 3 |
| code de refus de `od` | INCONNU | noté tel quel, comparé seulement à N1 |
| deux clés créées dans une même session | jamais joué | pas 5 : NON CONCLUANT |

## 13. X2-B joué (2026-12-25, un seul essai) : trois refus, tous les témoins

Relevé de l'agent du Mac, logs non relus par l'agent PC. Code 0, 17 pas sur 17.

| pas | trame | réponse |
|---|---|---|
| 0, 1 | sbio 0x33, 0x36 | 16 o, 32 o |
| 2 à 6 | `oc`, `oe`, `od` `K_o` ; `oc`, `oe` `K_b` | acceptées : la règle `cbio` est admise par le SEP |
| 7 | N1, `tag` modifié | PARAM −6 |
| 8 | (a) sans `acmh` | PARAM −8 |
| 9, 10 | (c) `od` puis `oe`, règle réécrite | PARAM −19 |
| 11, 14 | contexte crédité par le passcode, avant et après (b) | `satisfied` 1 |
| 12 | `od` `K_o` avec `acmh` | acceptée |
| 13 | (b) contexte crédité par le passcode seul | PARAM −8 |
| 15, 16 | `od` `K_o`, `oe` `K_b` | acceptées |

- VU : sans doigt, aucun des trois `od` ne passe, et le passcode seul ne suffit pas. 3 SAVE au login, aucun pendant les 17 pas.
- DÉDUIT, pas prouvé : −6 = donnée fausse, −8 = règle non satisfaite, −19 = clé altérée. Les trois codes sont distincts.
- **Pas prouvé : que la règle puisse être satisfaite.** Si 0x33 et 0x36 ne sont pas les bonnes valeurs, −8 sortirait aussi. Seul X2-C tranche :
  `od` `K_b` accepté après un vrai match, refusé après un doigt non enrôlé.

## 14. X2-C codé (2026-12-25 ; joué, voir §15)

Plan et raisons : `docs/x2c_match_context.md` §4 et §5. Niveau `allow_sks=37` (0 par défaut) : le niveau 34 jusqu'à la fin de la chaîne
keybag, puis 24 pas fixes demandés un par un sur `/dev/sep_x2`. Il exige `match_variant=112`, `match_passes` d'au moins 8 et
`scrd_acm_uid=0`.

| pièce | fichier |
|---|---|
| plan, porte, jugement | `sep-proto/src/x2c_gate.rs` |
| 0x06 de 0xa7 o | `sep-proto/src/sbio_gate.rs` : `with_match_handle`, `check_match_handle` |
| VerifyPolicy biométrique | `sep-proto/src/scrd.rs` : `verify_policy_bio_cmd`, `parse_vp_bio_reply` |
| pilote | `kmod/sep_native.rs`, fonctions `x2c_*` |
| `sepd x2c` | `sepd/src/x2c.rs`, `sepd/src/main.rs` |
| script | `pending/x2c_refkey.sh` |
| faux SEP et tests | `sep-proto/tests/x2c.rs`, `sep-proto/tests/x2c_sep/`, `sepd/tests/x2c.rs` |

**Les 24 pas, un essai chacun.** « n° » = ligne du §4.2 ; TYPE donné pour une chaîne de login qui finit à 7.

| pas | n° | envoi | TYPE | attendu |
|---|---|---|---|---|
| 0, 1 | 1 | sbio 0x33, 0x36, uid 1000 | | 16 o, 32 o, non nuls |
| 2, 3, 4 | 2a | `oc`, `oe`, `od` de `K_o` | 8, 9, 10 | acceptés |
| 5, 6 | 2b | `oc`, `oe` de `K_b` | 11, 12 | acceptés |
| 7 | 3a | scrd INIT, puis ContextCreate C1 | | handle non nul |
| 8 | 3b | VerifyPolicy C1 | | satisfait 0 |
| 9 | 3c | Externalize C1 | | info 0, longueur 0 |
| 10 | 4 | passe 1, doigt non enregistré, 0x06 avec C1 | | refus, 2 SAVE |
| 11 | 5a | VerifyPolicy C1 | | satisfait 0 |
| 12 | 5b | `od` `K_b` avec C1 | 13 | refusé, PARAM −8 |
| 13 | 5c | `od` `K_o` avec C1 | 14 | accepté |
| 14 | 6 | passe 2, doigt enregistré, 0x06 avec C1 | | match uid 1000, 2 SAVE |
| 15 | 7a | VerifyPolicy C1 | | satisfait 1, type 3, état 2, deux comparaisons |
| 16 | 7b | `od` `K_b` avec C1 | 15 | accepté, clair égal |
| 17, 18, 19 | 8a | ContextCreate C2, VerifyPolicy C2, Externalize C2 | | satisfait 0 |
| 20 | 8b | `od` `K_b` avec C2 | 16 | refusé, PARAM −8 |
| 21 | 8c | `od` `K_b` sans contexte | 17 | refusé, PARAM −8 |
| 22, 23 | 9 | `od` `K_b` avec C1, `od` `K_o` | 18, 19 | acceptés |

- **Passe.** `sepd` demande le pas, ce qui ouvre une fenêtre, joue la passe de service (`sbiod::serve::verify`), puis demande la fin.
  Hors fenêtre, toute commande de match est refusée sans rien envoyer et sans arrêter le pilote. Une fenêtre admet un seul verdict et
  4 images au plus ; aucun 0x23 ne part après 300 s.
- **0x06.** `sbiod` donne la trame de service de 0x97 o. Le noyau la contrôle comme en service, pose les quatre différences, relit A8,
  puis efface A8 à la réponse. Si le SEP refuse cette trame, seul le 0x0b de clôture part ensuite : ni 0x09, ni refus compté.
- **scrd** : 9 mots, comptés dans la porte de X2-C. Celle de J38 et de X2-B garde son budget de 6.
- **VerifyPolicy** : rien ne sort sauf satisfait, type, état et « égal / différent » pour `+0x28` et `+0x38`. « Différent » est noté sans
  arrêter l'essai : c'est `od` qui tranche.
- **SAVE** : comptés de l'ouverture à la fin de la fenêtre, après 2,5 s de silence sur 0x13. Exactement 2, tous acquittés. Hors passe,
  guet de 2,5 s après chaque pas ; un SAVE y arrête l'essai, persisté et acquitté. Un SAVE entre l'ouverture de la fenêtre et le premier
  0x23 est traité de même.
- **Temps** : les 8 minutes partent de l'ouverture de la fenêtre de la passe 2, donc avant le match. Au-delà, aucun pas ne commence, et
  un pas fini trop tard ne compte pas. Phase entière : aucun pas ne commence après 15 minutes.
- **Compteur de refus** : `sepd x2c` refuse de démarrer s'il n'est pas à 0. La passe 1 le met à 1, le match le remet à 0. Un essai arrêté
  entre les deux le laisse à 1 : il faut alors un déverrouillage réussi par le service habituel.
- **HRLB** : rangé par le chemin de service. S'il n'a pas été rangé après une passe, l'essai s'arrête.
- Codes : 0 réussi ; 10 piste morte (5b, 8b ou 8c accepté, même avec un clair faux ou un SAVE) ; 12 match réel et contexte satisfait, mais 7b
  refusé, quel que soit le code ; 11 non concluant ; 1 arrêté avant envoi.
- 5b, 8b ou 8c refusé avec un autre code que −8 : NON CONCLUANT, ce n'est pas le refus de la règle vu en X2-B.

**Ce qui reste DÉDUIT ou INCONNU**

| point | statut | si c'est faux |
|---|---|---|
| 0x06 de 0xa7 o accepté en natif | forme VUE sous macOS, jamais jouée ici | pas 10 : NON CONCLUANT, code GT noté |
| matchFlags `0x89` | VU sous macOS ; bit 7 INCONNU | pas 10, ou un comportement de match différent |
| un `0x06` avec handle donne aussi 2 SAVE par passe | DÉDUIT de la passe de service | pas 10 : NON CONCLUANT |
| `UserIdentificationWithBiometrics` | nom DÉDUIT de la longueur 0x42 | pas 8 : NON CONCLUANT |
| offsets de la réponse de 0xb0 o | `source: kext`, jamais lus dans une trace | pas 8, 11, 15 ou 18 : NON CONCLUANT |
| `+0x28` = réponse du 0x33, `+0x38` = réponse du 0x36 | DÉDUIT | « différent » au pas 15 |
| contexte non satisfait : info 0 et 0xb0 o aussi | DÉDUIT | pas 8 : NON CONCLUANT |
| ContextCreate de C2 sans nouvel INIT, deux contextes vivants | jamais joué | pas 17 : NON CONCLUANT |
| crédit valable 10 minutes | `source: kext` | pas 22 refusé : NON CONCLUANT |
| le 0x0b après un 0x06 refusé | admis en service après une erreur au 0x07, jamais vu après le 0x06 | au pire le pilote s'arrête, reboot |

Le module est compilé, les démons aussi ; tout le reste n'est essayé que contre un faux SEP, qui suit notre propre modèle.

## 15. X2-C joué (2026-12-29, 4e run) : le doigt ouvre la clé

Log `logs/20261229-213906_x2c`, code 0, 24 pas sur 24. Les runs 1 à 3 n'avaient pas dépassé la pose 1.

| pas | essai | réponse |
|---|---|---|
| 10 | doigt non enregistré, `0x06` avec `0x89` et handle de C1 | refus |
| 11 | VerifyPolicy C1 | non satisfait |
| 12, 13 | `od` avec C1 : `K_b`, puis `K_o` | PARAM −8, puis acceptée |
| 14 | doigt enregistré, même C1 | match uid 1000 |
| 15 | VerifyPolicy C1 | satisfait, type 3, état 2, catacombe et condensé égaux |
| **16** | **`od` `K_b` avec C1** | **acceptée, clair exact** |
| 20, 21 | `od` `K_b` avec un contexte neuf, puis sans contexte | PARAM −8, deux fois |
| 22, 23 | `od` `K_b` avec C1, `od` `K_o` | acceptées |

- VU : la règle `cbio` peut être satisfaite, avec 0x33 et 0x36 comme `pbioc` et `pbioh`. Le crédit reste dans le contexte nommé par le `0x06`.
- VU : le même contexte peut être crédité après avoir subi un refus.
- Pas prouvé : reproductibilité (n = 1), ouverture après un reboot, refus d'un doigt ajouté plus tard.

## 16. X2-D codé (2026-12-29 ; jamais joué) : la clé survit-elle à un reboot, et le doigt l'ouvre-t-il encore ?

C'est l'usage voulu pour KeePass : une clé créée une fois, gardée sur disque, ouverte au doigt à chaque démarrage. X2-A a montré la
relecture après un reboot avec une règle ouverte, X2-C l'ouverture au doigt dans une seule session. X2-D joint les deux.

Même niveau `allow_sks=37` et même porte que X2-C, avec un plan plus court choisi par `x2d_mode` : 0 = X2-C, 1 = `creer`, 2 = `relire`.
Aucune nouvelle forme de trame.

| `creer`, sans doigt | attendu |
|---|---|
| 0, 1 : sbio 0x33, 0x36 | 16 o, 32 o |
| 2, 3 : `oc`, `oe` de `K_b` | acceptés, rendus à `sepd` |
| 4 : `od` `K_b` sans contexte | PARAM −8 |

| `relire`, après un reboot | attendu |
|---|---|
| 0, 1 : sbio 0x33, 0x36 | 16 o, 32 o |
| 2 : `od` `K_b` sans contexte | PARAM −8 |
| 3, 4, 5 : contexte C1, VerifyPolicy, Externalize | non satisfait |
| 6, 7, 8 : doigt non enregistré, VerifyPolicy, `od` avec C1 | refus, non satisfait, PARAM −8 |
| 9, 10 : doigt enregistré, VerifyPolicy | match uid 1000, satisfait |
| **11 : `od` `K_b` avec C1** | **accepté, clair exact** |
| 12 : `od` `K_b` sans contexte | PARAM −8 |

- Fichiers : `/var/lib/sepd-x2d`, forme de X2-A (0600, MANIFEST lié au keybag, rien d'écrasé). La clé y est enveloppée par le SEP.
- `relire` donne ces octets au noyau avant le premier pas ; ils deviennent les seuls admis dans une trame.
- Le noyau note le sha256 tronqué des réponses 0x33 et 0x36 aux deux runs. S'ils diffèrent et que le pas 11 est refusé, la règle est
  périmée : la catacombe a changé entre les deux démarrages.
- Codes : ceux du §14. `creer` rend 0 seulement si les fichiers sont écrits.
- Pas prouvé par X2-D : le refus d'un doigt ajouté plus tard.
