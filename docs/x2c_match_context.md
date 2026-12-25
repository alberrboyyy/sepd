# x2c_match_context.md : comment un match crédite le contexte présenté à `od`

Étude hors ligne du 2026-12-25, pour l'essai X2-C. Sources : traces, docs et kexts déjà présents. Rien n'a été envoyé au SEP.
Rien ici n'est `vérifié`.

- **VU** : lu dans une trace, avec sa ligne, ou dans un binaire, avec la marque `source: kext`.
- **DÉDUIT** : raisonnement à partir de faits VU.
- **INCONNU** : ni les traces ni le binaire lu ne le disent.

Aucun octet de handle, de jeton ou de clé n'est écrit. Les valeurs de 8 chiffres hexadécimaux sont des sha256 tronqués à 4 octets.

**Limite à garder en tête.** Le code ACM lu est la copie côté AP, dans le kernelcache macOS 13.7.8, bundle
`com.apple.driver.AppleCredentialManager`. Le firmware SEP a sa propre version. Elle peut différer.

## Traces citées

| nom | dossier |
|---|---|
| ENR | `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll` |
| F2 | `traces/20261206-015145_hv-13_7_8-2nd-finger` |
| DEL | `traces/20261206-021229_hv-13_7_8-delete-pwd` |
| A135 | `/home/albert/Desktop/sep-touchid-hors-git/traces/20261209-100247_hv-13_5-enroll5` |
| B135 | `/home/albert/Desktop/sep-touchid-hors-git/traces/20261216-165217_hv-13_5-login-mono` |
| C135 | `/home/albert/Desktop/sep-touchid-hors-git/traces/20261216-200412_hv-13_5-login-catacombe` |

Les numéros `L…` sont des lignes de `sep.log`.

---

## 0. Réponse courte

1. Le `0x06` de 0xa7 o porte à `+0x97` **le handle de 16 o d'un contexte ACM**, celui que rend ContextCreate.
   Statut : VU par égalité pour la même place pendant l'enrôlement, DÉDUIT très fort pour le déverrouillage.
2. Le bit 3 de `matchFlags`, ForCredentialSet, dit au SEP d'utiliser ce contexte. macOS émet `0x89`. Statut : VU.
3. Quand le verdict `0x09` est un match, le SEP ajoute lui-même au contexte un credential « BiometryMatched ».
   L'AP ne l'ajoute pas et n'a pas le droit de le faire. Statut : DÉDUIT, par trois indices indépendants, §2.3.
4. Il faut donc présenter **ce même handle** comme `acmh` dans `od`. Statut : DÉDUIT. **Aucune trace ne montre un `od` avec un
   contexte crédité par un doigt.** X2-C serait la première observation.

Aujourd'hui notre `0x06` a la longueur 0x97, `matchFlags` = 0 et aucun handle. Aucun contexte nommé ne peut donc être crédité.

---

## 1. Les 16 octets à `+0x97`

### 1.1 Égalités trouvées

**VU, pendant l'enrôlement**, `matchFlags` = `0x02`. Une seule valeur circule dans quatre trames différentes :

| trace | valeur | `verify_secret` 0x8c, `+0x74` | `0x03`, `+0x10` | `0x27`, `+0x1c` | `0x06`, `+0x97` |
|---|---|---|---|---|---|
| ENR | `ff38cd2f` | L5987 | L6003 | L6407 | L6443, L6483, L6523, L6563, L6603, L6643 |
| F2 | `7f2f7d40` | L3865 | L3897 | L4383 | L4455 à L4689 |
| A135, doigt 1 | `5024c897` | L3588 | L3614 | L3948 | L4058 à L4310 |
| A135, doigt 2 | `b63c8e36` | L4440 | L4474 | L4818 | L4890 à L5152 |

**VU en natif**, J38, `docs/native_enroll_gate_j38.md`. Nous mettons le handle rendu par ContextCreate à la même place dans le
`0x8c` et dans le `0x03`. Le SEP accepte, et VerifyPolicy sur ce handle répond « satisfait ».
Donc cette place contient bien un handle de contexte ACM.

**VU, pendant un déverrouillage**, `matchFlags` = `0x89` :

| trace | `0x06` | valeur | verdict |
|---|---|---|---|
| ENR | L8083 | `f867edff` | match |
| ENR | L9012, L9066, L9120, L9174, L9228 | `93669d51`, la même cinq fois | cinq refus |
| F2 | L5055 | `d3d6f85b` | match |
| A135 | L5520, L5981, L7082, L7463 | `d0ced903`, `55599f8f`, `c19d11d8`, `589523aa` | quatre matchs |
| C135 | L2616 | `6ea06a3a` | match |

La valeur change à chaque opération. Elle ne change pas entre les cinq essais d'une même opération. Ce n'est donc pas un nonce par
image.

**VU, résultat négatif.** Ces valeurs de déverrouillage ne se trouvent dans aucun autre corps capturé des EP 0x08 et 0x12. En
particulier elles ne sont dans aucun `acmh`.

### 1.2 Ce que l'égalité ne peut pas trancher

- **VU** : le contenu des messages scrd, EP 0x0a, n'est capturé dans **aucune** trace. On n'a que les mots mailbox, donc l'heure, le
  sens et la longueur. La comparaison directe avec la réponse de ContextCreate est impossible.
- **VU** : dans B135, le corps du `0x06` L2444 manque. Les `osgn` L4855 à L4883 ont un `acmh`, `a0305e36`, mais on ne peut pas le
  comparer.

### 1.3 Pourquoi c'est quand même un handle de contexte

**DÉDUIT, très fort**, pour le déverrouillage :

- même champ, même longueur, même préfixe de longueur que dans l'enrôlement, où l'égalité est VU ;
- un contexte est créé, testé puis externalisé juste avant. F2 : ContextCreate L5029, VerifyPolicy L5031, Externalize L5049, puis `0x23`
  L5051 et `0x06` L5055. C135 : ContextCreate L2582 et L2602, VerifyPolicy L2588, Externalize L2604 et L2610, puis `0x06` L2616 ;
- la durée de vie est celle d'une opération, comme un contexte ;
- `source: kext`, `docs/match_relay_spec.md` §8.2 : le bit 3 de `matchFlags` s'appelle ForCredentialSet, et c'est lui qui fait copier le
  bloc de 16 o. « CredentialSet » est le nom interne du contexte ACM.

### 1.4 Forme exacte du `0x06` de 0xa7 o

VU sur les `0x06` de déverrouillage ci-dessus. Tout ce qui n'est pas listé vaut zéro, `+0x04` compris.

| offset | taille | notre trame 0x97 | macOS, déverrouillage 0xa7 | à émettre pour X2-C |
|---|---|---|---|---|
| `+0x00` | u32 | 0 | `0x89` | `0x89` |
| `+0x07` | u8 | 1 | 1 pour la première image, 0 pour les suivantes | 1 |
| `+0x12` | u8 | 1 | 1 | 1 |
| `+0x40` | u64 | corrélation | corrélation | corrélation, comme aujourd'hui |
| `+0x48` | u32 | 0 | 0, puis 1, 2 si l'image est reprise | 0 |
| `+0x4f` | u8 | 1 | 1 | 1 |
| `+0x67` | u32 | 1000 | uid visé ; `0xffffffff` dans C135 | 1000 |
| `+0x93` | u32 | 0 | `0x10` | `0x10` |
| `+0x97` | 16 o | absent | handle | handle de C1, posé par le noyau |

Donc quatre différences : longueur, `+0x00`, `+0x93` et le bloc `+0x97`.

**Ne pas confondre** avec les deux formes d'enrôlement. Capture simple : 0x97 o, `+0x13` = 1 au lieu de `+0x12`, ni uid ni handle.
Deuxième moitié de l'enrôlement : `matchFlags` = `0x02`, uid à `+0x6b` et identifiant de gabarit à `+0x6f`.

**matchFlags.** VU : les seules valeurs avec un handle sont `0x89` et `0x02`. `source: kext` : bit 0 = ForUnlock, bit 3 =
ForCredentialSet. Le nom du bit 7 est INCONNU. `0x08` et `0x09` seuls n'ont jamais été vus. Il faut donc émettre `0x89` et ne pas
inventer une valeur « plus simple ».

**État du keybag.** VU : ENR, F2, A135 et B135 partent de `lockState` 0x0209, écran verrouillé. **C135 part de 0x0228**, notre état de
service, et le match réussit : verdict L2638, puis notification 0x0208. Donc `0x89` marche aussi sur un keybag déjà ouvert. n = 1, en
13.5, avec l'uid `0xffffffff`. **`0x89` n'a jamais été joué en natif.**

---

## 2. Les autres chemins

### 2.1 Ce que les traces écartent

| piste | constat | statut |
|---|---|---|
| `0x25` | 0 occurrence dans les 8 traces avec contenu | VU |
| `0x27` | seulement au milieu d'un enrôlement : ENR 1, F2 1, A135 2 ; jamais au déverrouillage | VU |
| `0x0a`, `0x26` | 0 occurrence | VU |
| `0x09` | requête vide, ne porte aucun handle | VU |
| notification du SEP | porte l'uid et le `lockState`, jamais un handle | VU |
| ajout de credential par l'AP après le match | aucun message scrd entre le verdict et VerifyPolicy | VU |
| Externalize comme geste qui crédite | vient après VerifyPolicy, réponse vide | VU pour l'ordre |

### 2.2 Ordre réel autour d'un match

VU dans ENR :

```
0x23 L8079   0x06 L8083   0x65   0x07   0x28
0x09 L8103   SAVE L8105, ack L8106   lockState 0x0208 L8113   verdict uid 502 L8115
0x1f   0x22   0x0b L8128   0x70 L8132
scrd VerifyPolicy 0x55 -> 0xb0  L8134        premier message scrd après le verdict
scrd 0x18 -> 0                  L8136
SAVE L8138   réponse 0x70 L8174   notification TAG 0x03   0x21
kc_unwrap L8348, L8352
```

| trace | verdict | premier message scrd ensuite | délai |
|---|---|---|---|
| ENR | L8115 | VerifyPolicy L8134 | 35 ms |
| F2 | L5083 | VerifyPolicy L5110 | 45 ms |
| A135 | L6005 | VerifyPolicy L6024 | 28 ms |
| B135 | L2462 | VerifyPolicy L2478 | 0,9 s |
| C135 | L2638 | VerifyPolicy L2654 | 47 ms |

VU aussi :

- aucun message scrd entre le `0x06` et le verdict, sur les 13 passes ;
- après un refus, macOS n'envoie **pas** de VerifyPolicy. ENR L9012 à L9280 : rien, puis un seul Externalize après le 5e refus ;
- VerifyPolicy vient après le `0x0b`. DÉDUIT : le `0x0b` n'efface pas le crédit du contexte, sinon ce VerifyPolicy ne servirait à
  rien.

### 2.3 Qui ajoute le credential

Trois indices :

1. VU : l'AP n'envoie rien qui puisse l'ajouter, §2.1.
2. `source: kext` : ajouter un credential de type 3, BiometryMatched, est réservé aux applications du SEP. Le type 2,
   PassphraseEntered, est ouvert à tous.
3. `source: kext` : la politique biométrique n'a qu'une exigence, de type 3. macOS l'interroge juste après le verdict, avec le contexte
   de l'opération.

**DÉDUIT** : c'est l'application sbio du SEP qui ajoute le credential, dans le contexte nommé par le `0x06`.

**INCONNU** : si un match sans handle crédite un contexte global. Le kext connaît une recherche dans un ensemble global de credentials,
soumise à des drapeaux dont on n'a pas trouvé l'origine. L'étape 8 de §4 couvre ce cas.

### 2.4 Quelle politique interroger

La longueur d'une commande VerifyPolicy vaut 8 + 26 + longueur du nom + paramètres. Un paramètre de 4 o en prend 12.

| commande | réponse | politique, DÉDUITE par la longueur |
|---|---|---|
| 0x33 | 0x18 | `TouchIdEnrollment`, déjà jouée en natif |
| 0x3b | 0xec | `DeviceOwnerAuthentication` |
| **0x42** | 0xb0 | **`UserIdentificationWithBiometrics`, sans paramètre** |
| 0x4e | 0xb0 | la même avec un paramètre de 4 o |
| 0x55 | 0xb0 | `DeviceOwnerAuthenticationWithBiometrics` avec un paramètre de 4 o |

Confirmation forte, `source: kext` : ces deux politiques vont à la même fonction. Son exigence prend 0xac o, plus 4 o d'en-tête =
0xb0. C'est la longueur VUE dans les traces.

Pour X2-C, prendre 0x42 : elle n'a pas de paramètre. Le contenu du paramètre de 0x55 et 0x4e est INCONNU. Les deux derniers champs de
la commande 0x42, préflight et usage maximal, sont INCONNUS chez macOS. Notre forme native J38 utilise 0 et `0xffffffff`.

**La réponse de 0xb0 o.** `source: kext`, offsets DÉDUITS du code, jamais lus dans une trace :

| offset | taille | sens |
|---|---|---|
| `+0x00` | u32 | satisfait, 0 ou 1 |
| `+0x04` | u32 | type d'exigence, 3 |
| `+0x08` | u32 | état, 2 = satisfait |
| `+0x10` | u32 | longueur des données, 0x9c |
| `+0x14` | u32 | drapeaux |
| `+0x18` | 16 o | identité du gabarit |
| `+0x28` | 16 o | **UUID de catacombe** |
| `+0x38` | 32 o | **condensé de la base** |

Les deux dernières lignes donnent un témoin direct pour pbioc et pbioh, §3.

### 2.5 `ag` et le déblocage du trousseau

- VU : les trois `od` de macOS, F2 L3277, A135 L2538 et B135 L4637, ont `ag`, une liste de 3 chaînes. Ils n'ont pas d'`acmh`. Leur clé a
  la règle ouverte `dacl`. Aucun ne suit un match de près : B135 vient 702 s après, les deux autres sont avant tout match de leur trace.
- VU : aucune clé des traces n'a de règle biométrique. Les seules règles sont `dacl` et le groupe `ock`, `odel`, `osgn`, `oa` à vrai.
- VU : ce qui suit un match est `kc_unwrap`, TAG 0x45, sans `acmh`. Exemples : ENR L8348, F2 L5216, A135 L6092. Le trousseau s'ouvre
  donc par l'état du keybag, pas par un contexte.
- **On n'a donc aucune trace d'un item du trousseau protégé par le doigt.**
- `source: kext` : les groupes d'accès ne servent qu'à la contrainte `cag`. Notre règle n'a pas de `cag`.
- VU : nos `od` natifs sans `ag` sont acceptés sur `K_o`.

**DÉDUIT : `ag` n'est pas nécessaire avec `cbio`.** Ne pas l'ajouter.

---

## 3. pbioc et pbioh

**Verdict : les deux valeurs et leur rôle sont confirmés par les noms, les longueurs et le comportement. L'égalité avec ce que porte
un vrai credential reste DÉDUITE.**

| | réponse sbio | nom, `source: kext` | longueur exigée, `source: kext` | comparé à, `source: kext` |
|---|---|---|---|---|
| pbioc | `0x33`, 16 o | GetCatacombId | 16 o exactement | UUID de catacombe du credential |
| pbioh | `0x36`, 32 o | GetCatacombHash | 32 o exactement | condensé de base du credential |

- **Ordre.** `source: kext` : les paramètres sont reconnus par leur nom. L'ordre ne compte pas pour l'évaluation. Les longueurs étant
  différentes, on ne peut pas non plus les intervertir sans refus.
- **Présence.** `source: kext` : `cbio` accepte vrai, ou un ensemble avec au moins un de `pbioa`, `pbioc`, `pbioh`, `pbiou`.

Comportement VU :

| trace, uid | `0x33` | `0x36` |
|---|---|---|
| ENR, F2, DEL, 502 | `083729d6`, constant | `a0ca3866` avec un doigt, `d83f7c9b` avec deux, retour à `a0ca3866` après suppression |
| A135, 501 | `5510e6e2`, constant | `7fb46cce`, `0aa062fb`, puis `7fb46cce` |
| C135, 501 | `f99ae0f7` | `b2b4af77` |

Lignes : F2 L4321, DEL L662 et L2269, A135 L5278. Pour un uid sans doigt, `0x33` rend 16 zéros et `0x36` rend vide.

**VU : un match ne change ni l'un ni l'autre.** ENR L6713 et L8452, A135 L5462 et L6388, C135 L2550 et L2754. La clé `K_b` reste donc
valable après le match. **Ajouter ou retirer un doigt change `0x36`** : `K_b` devient alors inutilisable, ce qui est le but.

**Témoin à ajouter dans X2-C.** Après le match, le noyau compare `+0x28` de la réponse VerifyPolicy avec `0x33`, et `+0x38` avec `0x36`.
Il ne publie que « égal » ou « différent ».

---

## 4. Ordre proposé pour X2-C

### 4.1 Règles de validité du crédit

`source: kext`, à respecter dans l'ordre des pas :

- un credential vaut 10 minutes par défaut. Notre règle ne demande ni un autre âge ni un nombre d'usages ;
- l'uid de session du credential doit être celui du contexte. Créer C1 avec l'uid 1000 ;
- un contrôle de l'UUID du keybag est possible ;
- un test « credential plus récent que le contexte » existe. Il faut créer le contexte **avant** le match.

### 4.2 Pas à pas

C1 et C2 sont deux contextes. Tous les handles, blobs, `pbioc`, `pbioh`, numéros de session et uid sont posés **par le noyau**.
L'espace utilisateur nomme l'étape et reçoit un code.

| n° | action | trame et longueurs | attendu | témoin de quoi |
|---|---|---|---|---|
| 0 | état de départ | chaîne keybag et `0x71` comme en service | `lockState` avec 0x0200, sans 0x0044 ; SAVE du login tous acquittés ; compteur de refus `sepd` à 0 | session saine |
| 1 | sbio `0x33` puis `0x36`, uid 1000 | requête 4 o | 16 o puis 32 o | valeurs de la règle |
| 2a | `oc`, `oe`, `od` sur `K_o`, règle ouverte | `od` sans `acmh` | acceptés | la commande 0x22 marche |
| 2b | `oc`, `oe` sur `K_b`, règle `cbio` | comme X2-B | acceptés | la règle est prise |
| 3a | scrd INIT, puis ContextCreate C1, uid 1000 | 0x08, puis 0x0c → 0x15 | handle rendu | |
| 3b | VerifyPolicy biométrique sur C1 | 0x42 → 0xb0 | **satisfait = 0** | C1 part sans crédit |
| 3c | Externalize C1 | 0x18 → 0 | info 0 | handle présentable ailleurs |
| 4 | **doigt NON enrôlé, une pose** | `0x23`, `0x06` de 0xa7 o avec C1, `0x65`, `0x07`, `0x28`, `0x09` | verdict uid `0xffffffff` | le SEP accepte `0x89` et le handle |
| 4b | fin de passe | `0x1f 0x22 0x70`, puis `0x21` après la notification TAG 0x03 | 2 SAVE persistés puis acquittés ; HRLB rangé | |
| 5a | VerifyPolicy sur C1 | 0x42 → 0xb0 | satisfait = 0 | un mauvais doigt ne crédite pas |
| 5b | `od` `K_b` avec C1 | 0x24c | **refusé, PARAM −8** | témoin négatif principal |
| 5c | `od` `K_o` avec C1 | 0x1e8 | accepté | le refus 5b ne vient ni de la forme ni du handle |
| 6 | **doigt enrôlé, même C1** | comme 4 | verdict uid 1000 | |
| 6b | fin de passe | `0x1f 0x22 0x0b 0x70`, puis `0x21` | 2 SAVE ; HRLB rangé | |
| 7a | VerifyPolicy sur C1 | 0x42 → 0xb0 | satisfait = 1, type 3, état 2 ; `+0x28` et `+0x38` égaux à `0x33` et `0x36` | le doigt a crédité C1 |
| **7b** | **`od` `K_b` avec C1** | 0x24c | **accepté, clair égal aux données de test** | **le résultat cherché** |
| 8a | ContextCreate C2, VerifyPolicy, Externalize, sans match | comme 3 | satisfait = 0 | |
| 8b | `od` `K_b` avec C2 | 0x24c | **refusé, PARAM −8** | le crédit est dans C1, pas global |
| 8c | `od` `K_b` sans `acmh` | 0x230 | refusé, PARAM −8 | même chose sans contexte |
| 9 | `od` `K_b` avec C1, puis `od` `K_o` | 0x24c, puis forme ouverte | acceptés | les refus de 8 viennent du contexte, pas d'une panne |

Les étapes 6 à 9 doivent tenir en moins de 10 minutes après le verdict.

**Pas de passcode sur C1.** X2-B a déjà montré qu'il ne suffit pas. L'ajouter mettrait deux causes possibles dans l'étape 7b.

**Même C1 pour les deux doigts.** VU : macOS garde le même handle sur cinq essais, ENR L9012 à L9228. JAMAIS VU : un match sur un
handle qui a déjà subi un refus. Si 7a rend satisfait = 0, cette différence est une cause possible.

**Le `0x28`.** VU : 13.7.8 l'envoie dans la passe, 13.5 non. Garder la forme de service actuelle, déjà éprouvée.

### 4.3 L'ordre inverse vaut-il mieux ?

**Non.** Mauvais doigt d'abord, bon doigt ensuite :

- C1 garde son crédit environ 10 minutes. Avec le bon doigt en premier, un refus ensuite sur C1 ne voudrait plus rien dire. Il faudrait
  un contexte de plus ;
- le compteur de refus de `sepd` revient à zéro avec le match final. Dans l'ordre inverse, l'essai finirait sur un refus non soldé.
  L'effet au boot suivant est INCONNU, `docs/hypotheses.md` ;
- si `od` est accepté à l'étape 5b, la piste est morte avant d'avoir demandé le bon doigt.

Le défaut de cet ordre : si l'étape 4 échoue par la forme de la trame, on ne sait pas encore si le bon doigt aurait marché. Ce n'est pas
grave, car la trame est la même pour les deux.

### 4.4 Coût d'un refus

- **SAVE xART.** VU : toute passe qui atteint `0x09` coûte **2 SAVE**, réussie ou non. Un pendant `0x09`, un pendant `0x70`. Refus : ENR
  L9034 et L9052, et quatre fois de même. Matchs : ENR L8105 et L8138, F2 L5077 et L5126, C135 L2634 et L2656. X2-C coûte donc **4 SAVE** pour ses
  deux passes, en plus de ceux du login.
- **Verrouillage.** VU : le verrouillage arrive au **5e refus de suite**. ENR L9254, `lockState` 0x0045. Les refus 1 à 4 ne changent pas le
  `lockState`. Un seul refus laisse donc quatre essais.
- **`sepd`.** Il compte +1 par refus et se bloque à 3. Un match le remet à 0.
- **Côté SEP.** La remise à zéro par un match est DÉDUITE, pas mesurée. VU en natif : un HRLB rendu après un refus puis un match se
  recharge au boot suivant, J42b.
- **HRLB.** Le `0x70` le rend après chaque passe : 0x7e o ou 0x69 o. Il faut le ranger avant de continuer, sinon le `0x71` suivant part
  d'une version en retard.
- **Image inutilisable.** Si `0x07` la rejette, il n'y a ni `0x09`, ni refus, ni SAVE. On envoie `0x22` et on redemande la pose. Elle ne
  compte pas comme la pose unique.

**Conséquence pour le script.** X2-B s'arrête à tout SAVE. Pour X2-C la règle devient : deux SAVE attendus par passe, persistés puis
acquittés ; tout SAVE en dehors d'une passe arrête l'essai.

---

## 5. Ce qui rendrait X2-C non concluant

| observation | lecture |
|---|---|
| le SEP refuse le `0x06` de 0xa7 o, `TAG 0xff` | la forme ou `0x89` ne passe pas en natif ; rien n'est dit sur `cbio` |
| 5c refusé | le handle ou la forme de `od` est en cause ; 5b ne vaut plus rien |
| le doigt « non enrôlé » est reconnu | mauvais doigt choisi ; arrêter |
| le bon doigt est refusé | pas de crédit possible ; ne pas insister, une pose de plus au maximum |
| 7a satisfait = 0 après un vrai match | C1 n'est pas crédité : flags, handle, uid de session, ou C1 usé par le refus |
| 7a satisfait = 1, 7b refusé, comparaison « différent » | pbioc ou pbioh n'est pas la bonne valeur |
| 7a satisfait = 1, 7b refusé, comparaison « égal » | autre cause : UUID du keybag, session, ou ACM du SEP différent du kext |
| 8b ou 8c accepté | le crédit est global ; la règle ne lie pas la clé au contexte |
| 9 refusé | le crédit a expiré ou la session est cassée ; les refus de 8 ne prouvent rien |
| plus de 10 minutes entre 6 et 9 | crédit expiré ; refaire |
| doigt ajouté ou retiré entre 1 et 6 | `0x36` a changé ; refaire `K_b` |
| SAVE hors passe, ou silence | arrêt, comme X2-B |

Et une lecture nette dans l'autre sens : **5b accepté tue la piste**, car un `od` passerait sans vrai match.

**Portée d'un succès.** X2-C montrerait que le contexte crédité par un doigt ouvre `K_b`. Il ne montrerait pas qu'un doigt ajouté plus tard
est refusé. Ce serait un autre essai.

## 6. Ce qui manque

**Connaissance**

1. Le contenu des messages scrd. Une capture macOS avec les EP 0x08, 0x12 et 0x0a prouverait l'égalité directement.
2. Une trace macOS d'un item du trousseau protégé par le doigt, avec `od` et `acmh`.
3. Le sens du bit 7 de `matchFlags`.
4. Le préflight et l'usage maximal que macOS met dans la commande 0x42, et le paramètre de 0x55.
5. La version de l'ACM dans le firmware SEP.

Aucun de ces points n'empêche X2-C. Le témoin 7a remplace le point 1 pour la question qui nous intéresse.

**Code à écrire, plus tard et ailleurs**

1. Une porte noyau pour le `0x06` de 0xa7 o. Elle exige la forme de §1.4 octet pour octet, le handle étant posé par le noyau. Les portes
   actuelles de `driver/rust/sep-proto/src/sbio_gate.rs` refusent cette longueur et le bit 3.
2. VerifyPolicy avec le nom biométrique et une réponse de 0xb0 o. Le chemin J38 n'accepte que 0x18 o.
3. Un budget scrd plus grand. L'ordre de §4 demande 9 mots : INIT, deux ContextCreate, quatre VerifyPolicy, deux Externalize. Compter
   11 si l'on refait un Externalize après 5a et 7a, comme macOS après chaque VerifyPolicy. Le plafond actuel est 6.
4. Deux contextes vivants en même temps.
5. Des commandes 0x22 avant, entre et après deux passes de match, dans une même session.
6. La nouvelle règle de SAVE, §4.4.
7. Un journal sans aucun octet de la réponse 0xb0 o : elle contient l'identité du gabarit et le condensé de la base.

**Autorisation.** Un `0x06` avec handle et `0x89` est une trame jamais jouée en natif. Le premier essai demande le « go » d'Albert.
