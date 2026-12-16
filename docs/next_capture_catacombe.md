# Prochaine capture HV — catacombe + keybag cohérents (EXPÉRIENCE HUMAINE)

But : obtenir un **trio cohérent** (catacombe + keybag + époque xART d'un MÊME boot macOS), seul moyen de
passer le Halt 0x6d (catacombe incohérente) et de tenter le vrai match J34 (allow_sks=22). La catacombe est
sur la Data chiffrée (illisible RO, vérifié 2026-12-16) → on la **capture dans la trace** (0x6d, EP 0x08).

## Côté PC (session « Catcher », archlinux 10.0.0.123) — commande armée
```
RUN_GUEST_EXTRA="-C 0234" SKIP_CHAINLOAD=1 SEP_OOL_EPS="0x08,0x12" SEP_OOL_BYTES=0x4000 \
  END_ACTION=none TRACE_TIMEOUT=1800 LIVE_EPS="0x08,0x12" M1N1TIMEOUT=25 \
  ./tools/boot_and_trace.sh hv-13_5-login-catacombe
```
- `-C 0234` = 4 cœurs (choix Albert, fluide) ; **repli `-C 02`** si hang au bringup.
- `SEP_OOL_EPS="0x08,0x12"` = capture **catacombe (0x08/0x6d)** ET **keybag (0x12)**.
- `catch_proxy.sh` (WAIT_S=3600) d'abord : chainload m1n1 frais (ABI instable) → d'où `SKIP_CHAINLOAD=1`.

## Gestes d'Albert
1. **Power-on le Mac** (PAS de 1TR : m1n1 est l'objet de boot persistant de Macintosh HD → retombe en proxy seul).
2. Le PC attrape le port → lance catch_proxy + la commande ci-dessus.
3. **Au login (sous HV), pose le DOIGT enrôlé (uid 501).** (La catacombe 0x6d sort AVANT, au boot ; le keybag au login.)
4. Laisse tourner (timeout 1800 s). ALARM est **offline** pendant la capture ; coordination via la session PC.
5. Après : reboot le Mac dans **ALARM** (Linux) pour reprendre.

## Contrôle en direct (PC, LIVE_EPS)
- Doit voir des **0x6d sur EP 0x08** tôt au boot (catacombe) ET **load_keybag/fv_unwrap sur EP 0x12** au login.
- Si l'un manque → le dire AVANT de rebooter (capture à refaire, pas à moitié).

## Après la capture (côté ALARM, Claude)
1. Rapatrier `traces/<date>_hv-13_5-login-catacombe/` depuis le PC (scp 10.0.0.123) — sep.log + sep.log.ool/.
2. **Extraire la catacombe** des `*_08_*.bin` (0x6d) : réassembler les fragments via les lignes `# ool … seq=…`
   (uid_none + uid_501 ~24 Ko fragmentée + biolockout) → `mac-catacomb-L6/` (format LTFC/HRLB, cf. build_epoch_store).
3. **Extraire le keybag** des `*_12_*.bin` (load_keybag + fv_unwrap), comme pour hv-capture-l4.
4. **Relire l'xART** du disque (tools/dump_apfs_ro.py) → `mac-store-L6` (époque du MÊME boot).
5. Build + ré-épingler `pending/j34_match_import_under_l5.sh` sur L6 (store + catacombe + keybag cohérents),
   selftest, puis run J34 (power-cycle + doigt = Albert).

Note : ce boot remplace L5 (nouvelle époque L6). L5 devient périmé — on repart de L6 pour tout.
