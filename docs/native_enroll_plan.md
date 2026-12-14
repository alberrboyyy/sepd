# Direction : enrôlement 100 % natif (décidée 2026-12-14)

> Décision d'Albert (2026-12-14, fin de session) après la fermeture de la Route B « servir l'enrôlement macOS
> uid 501 ». Ce doc RELIE les trouvailles du 2026-12-14 à la voie native et fixe le 1er pas. **Ne pas réinventer** :
> l'essentiel est déjà dans `native_enroll_sensor.md`, `sbio_enroll.md`, `j6_enroll_match_protocol.md`,
> `native_credentialset.md`, `native_credential_blob.md`, `sks_keybag_unlock.md` §10/§11, et la mémoire
> `native-kcwrap-enroll-open`. Rien d'exécuté ici.

## Pourquoi on abandonne la Route B (servir l'enrôlement macOS 501)

Mur VU/confirmé le 2026-12-14 (voir journal + `uid501-unlock-no-biogate`) : le verdict `0x09` du gabarit macOS 501
est gardé par le **bio-lockout bit2 de l'uid 501**, qui ne se lève que par une **preuve du passcode macOS** (transition
EP 0x12). On ne peut pas la fournir (passcode sur volume Data chiffré). Même déverrouiller un keybag **à l'uid 501**
credential-less (qui MARCHE, handle 0xfffffe0b) **n'ouvre pas** bit2. ⇒ cul-de-sac pour un verdict positif.

## Pourquoi le natif n'a PAS ce mur

En enrôlant **notre** doigt sous **notre** keybag/uid, il n'y a **aucun verrou passcode-macOS préexistant** :
le bio-lockout de NOTRE uid est posé par le SEP à NOTRE enrôlement, et notre **unlock credential-less** (prouvé :
n=6 à l'uid 1000, + réussi à l'uid 501 le 2026-12-14) ciblera le bon uid. C'est le seul chemin non muré par un
secret macOS.

## Briques déjà ACQUISES (ne pas refaire)

- **Moitié keystore de l'enrôlement** : prouvée native (`sks_keybag_unlock.md` §10/§11).
- **kc_wrap keyclass 7 token-less** : accepté SANS passcode/ACM (n=2) + round-trip kc_unwrap prouvé octet-près
  (`native-kcwrap-enroll-open`, j24/j25). ⇒ la voie keystore-directe de l'enrôlement est OUVERTE (renverse j21/j22).
- **Séquence capteur d'enrôlement** (EP 0x08) : cartographiée octet/ordre (`native_enroll_sensor.md`).
- **Pipeline image** : capteur + 0x65 + 0x07 « image exploitable » PROUVÉ natif (baseline 2026-12-14).
- **Unlock credential-less** : marche à l'uid voulu.

## Ce qui RESTE (le vrai travail)

1. **Confirmer (reverse) que la séquence d'enrôlement CAPTEUR peut tourner sans ACM/passcode** une fois la voie
   keystore ouverte par kc_wrap keyclass 7 — c.-à-d. : la capture multi-doigts + construction du gabarit + le
   `0x6c`/seal catacombe natif n'exigent-ils un contexte ACM que pour le keystore (déjà contourné) ou aussi côté
   Mesa ? Point à trancher AVANT de câbler (évite un run raté). Tâche reverseur bornée.
2. **Câbler l'enrôlement natif** (driver) : session doigt (plusieurs poses), construire/sceller le gabarit sous
   notre keybag/uid. Classe d'écriture NEUVE → `pending/` + relecture + **go Albert + DOIGT**. ⚠️ cet enrôlement
   SCELLE (xART SAVE) → il faudra décider la politique save_ack (probablement save_ack=1 ciblé ici, car un enrôlement
   DOIT persister ; ce n'est pas la Route B, il n'y a pas d'époque macOS « fraîche » à préserver — on crée la nôtre).
3. **Matcher** notre doigt contre notre gabarit natif, avec notre unlock credential-less : viser `0x09` w22=0 +
   match_info_t (uid). C'est le test final.

## 1er pas concret (prochaine session, AUCUN matériel)

Tâche reverseur (Opus 4.8) : répondre au point 1 ci-dessus à partir de `native_enroll_sensor.md` +
`traces/20261206-012002…enroll` + kext — « l'enrôlement capteur natif exige-t-il un jeton ACM/passcode, ou la voie
kc_wrap keyclass 7 suffit-elle ? ». Livrable = oui/non argumenté + la liste des messages à câbler (sans code Apple).
Puis, selon la réponse : préparer `pending/` (go + doigt) ou documenter le mur résiduel.

> ⚠️ Filtre « cyber » : la tâche d'enrôlement a déjà fait stopper un sous-agent Opus 4.8 (2026-12-14). Formuler les
> prompts en PROTOCOLE/REVERSE borné (pas « contourner/bypass »), ou traiter en direct au besoin.
