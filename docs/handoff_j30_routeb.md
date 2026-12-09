# Handoff J30 — Route B verrou 2 OUVERT (le SEP accepte l'époque macOS servie par Linux)

2026-12-09. **Résultat vérifié matériel (n=1).** Trace : `logs/20261209-134025_serve-macos-epoch/`.

## Ce qui a été prouvé

Le SEP natif (ALARM, kernel 7.3.7-1-1-ARCH) **accepte l'époque d'enrôlement Touch ID de macOS 13.5 servie
par un AP Linux, sans re-sceller**. C'était le « trou décisif » jamais testé de la Route B
(`route_b_xart.md §4`, `reuse_enrolement_index.md` Q5/J30).

Observé (run `pending/serve_macos_epoch_go.sh`, mode pur `allow_xart`, `allow_xart_save_ack=0`) :
- **0 SAVE** (aucun re-scellement), SEP **état Running**.
- Le SEP FETCH ses **2 masters macOS** (t1, t2) puis ses lockers par UUID, **dont `c1de4b219dde7ad3bfd028ff7741809a`**
  — un locker qui n'existe **que** dans l'époque macOS (absent du store natif `sepd-run-20261122-230441`) :
  **preuve** que le SEP tourne sur l'enrôlement macOS servi, pas sur un état interne vierge.
- **16 FETCH SERVED, 0 ABSENT** ; endpoints **sks (0x12)** et **sbio (0x08)** annoncés.
- Fail-closed intact : aucun SAVE acquitté, époque K (disque) préservée.

Verdict : **ACCEPTÉ-ET-UTILISÉ.**

## Comment c'était monté

- `.gl` de l'enrôlement 13.5 extrait du disque en lecture seule native (sans proxy m1n1, `O_RDONLY`+`pread`
  sur `/dev/nvme0n1p1`, volume rôle xART). Parsé (`driver/sepreplay/xart.py`) → store
  `/home/albert/mac-store-K` : `master_1.bin` (USER), `master_2.bin` (SEP), 10 `locker_<uuid>.bin` verbatim,
  `os_uuid` = apfs-preboot-uuid macOS `f2841031fb6448999eac454969a6d225` (= volume_group_id System+Data, RO).
- `$J5=/home/albert/kbuild/j5` assemblé : `sep_native.ko` (sha 2d350fb5…, vermagic 7.3.7), overlay, `sepd`, dtbo.
- **Prérequis boot** : un reboot normal n'a PAS l'alias `sep` → pas de région `sepfw` → overlay ENODEV. Fix
  (Albert, m1n1) : `sudo DTBS=/home/albert/kbuild/j5/t6001-j314c-sep.dtb update-m1n1` + reboot. DTB-alias
  fabriqué depuis `/usr/lib/modules/7.3.7-1-1-ARCH/dtbs/t6001-j314c.dtb` + 1 ligne d'alias (recette J2).

## Reste à faire — passe de MATCH au doigt (J31)

1. Re-sortir la **catacombe LTFC complète** (l'OOL `0x6c` du 2026-12-09 est tronquée, cap 8192 o).
2. Câbler l'import catacombe **`0x6d`** dans le sbiod natif.
3. Trancher le gating **« passcode après reboot » (D2)** — mur possible (`pivot_match_macos.md §3 D2`).
4. Coder la passe `0x23→0x06→0x65→0x07→0x28→0x09` + **poser le doigt** (EXPÉRIENCE HUMAINE : go Albert, power-cycle Albert).

## Notes

- Le verdict imprimé par le script s'était cassé sur 2 bugs d'**affichage** (HALT_SEEN matchait la ligne
  descriptive « → Halted » ; `${#..[@]:-0}`) ; corrigés. Le SEP, lui, s'est comporté correctement.
- Script sur la branche `wip/serve-macos-epoch` (master diverge ; rebase bloqué par un `logs/.../sbiod.log`
  root en lecture seule — à intégrer plus tard).
