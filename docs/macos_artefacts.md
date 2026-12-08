# Binaires macOS de travail (`macos/`, gitignoré)

`macos/` contient uniquement des binaires Apple tirés d'IPSW **publics**. Ils ne sont jamais commités
(binaires Apple, taille). Cette page sert d'inventaire : elle permet de vérifier ou de refaire chaque fichier.
Outil : `ipsw` (blacktop) v3.1.750.

## Conservé localement (~380 Mo)

| Fichier | sha256 | Usage / origine |
|---|---|---|
| `kernelcache` | `cfe6166a…a0ac07ef` | kernelcache 13.5 (IMG4), hyperviseur m1n1 |
| `kernelcache.13.5.bak` | `8c62bae3…7f160c92` | copie de sécurité |
| `kernel.macho` | `81a614f6…35ea75fa`[^1] | `tools/env.sh` `MACOS_KERNEL` (`img4tool -e`) |
| `kernel.macho.13.5-xnu8796.141.3.bak` | `35695639…538878a3` | copie de sécurité |
| `kc/26B131__MacOS/kernelcache.release.Mac13,1_2_MacBookPro18,1_2_3_4` | `4bf084db6847069542a2a5500d0281676eab753d5170dc1d9c8812700a4bf10f` | kernelcache 27.2.1, cible de tous les reverses `source: kext` |
| `extract/27.2.1/{biometrickitd,coreauthd}` (+ slices `.arm64e`) | `d01f85ab…` / `2b336ba2…` | démons 27.2.1 |
| `extract/13.7.8/{biometrickitd,coreauthd}` (+ slices `.arm64e`) | `56c049d0…` / `21c96008…` | démons 13.7.8 |
| `extract/daemons_27.2.1/applekeystored` | `39a813542ce987a07d8390442bcad2ab520249e6c89b343179564072739d5e21` | démon 27.2.1 |

[^1]: sha256 complets : `sha256sum macos/<fichier>` ; liste complète relevée le 2026-12-08 :
```
cfe6166aa13106d159b6a9fca81218c491e037706e2b15631eacef01a0ac07ef  kernelcache
8c62bae3f3e30789ef6f74c649ce8c53913213fb94381786da326182f7160c92  kernelcache.13.5.bak
81a614f6be8d49914568fc0088a2aca8a682de575b42e83212c1eae535ea75fa  kernel.macho
3569563909b1d416c7407e4959df1621b2db5ae9789eaf87aa9a0280538878a3  kernel.macho.13.5-xnu8796.141.3.bak
4bf084db6847069542a2a5500d0281676eab753d5170dc1d9c8812700a4bf10f  kc/26B131__MacOS/kernelcache.release.Mac13,1_2_MacBookPro18,1_2_3_4
56c049d064bf8187bb71eea4ba22b619531ccde19c4f591d81925ec559cecb56  extract/13.7.8/biometrickitd
a77f77f266ef31b9d78a2c9bbb36b087e2158163790d43abd73007021f98cfae  extract/13.7.8/biometrickitd.arm64e
21c9600837938e67c332e933436f907375854e9730ed5ac0129d76aa87b3c3fd  extract/13.7.8/coreauthd
5fd1e91436ec02fcbd857830a2e45bb2dfab60a5bcc399cbff0dce3d98e48762  extract/13.7.8/coreauthd.arm64e
d01f85ab65ec93ba0c1d7451adff47e40113aa64fcb3470ee2dbf0092313fef6  extract/27.2.1/biometrickitd
815f2b212ed9bb8681e771a8864f3f275c6f885965b7756cf63b9fd56b08ccf9  extract/27.2.1/biometrickitd.arm64e
2b336ba2442890811bc6ddf0743d7274de325ba3cfaf7939d29a694e0f13e6b4  extract/27.2.1/coreauthd
3bce0433b2d13da41e792ab182abdf117e3300a5c82e9557f004f030b38e9717  extract/27.2.1/coreauthd.arm64e
39a813542ce987a07d8390442bcad2ab520249e6c89b343179564072739d5e21  extract/daemons_27.2.1/applekeystored
```

## Supprimé le 2026-12-08 (réduction ALARM à 32 Go) — comment le refaire

| Supprimé | Taille | Refaire |
|---|---|---|
| `ipsw27/out/26B131__MacBookPro18,2/` (cache dyld 27.2.1 + sous-caches) | 8,4 Go | `ipsw extract --remote --dyld --device MacBookPro18,4 <URL IPSW 27.2.1>` (URL via `ipsw download --urls`) ; fichier principal sha256 `15e90b22e9d43a8dfaab3aeb52f66cf5a4fff4772c18ea998ea73ae346dfa7d8` |
| `ipsw27/dsc/` (2ᵉ copie partielle du cache dyld) | 2,4 Go | doublon du précédent |
| `kc/26B131__MacOS/` sauf le fileset MacBookPro18 (13 autres modèles) | 1,5 Go | `ipsw extract --kernel -o macos/kc <ipsw>` |

IPSW source : `UniversalMac_27.2.1_26B131_Restore.ipsw` (public Apple). La copie locale `~/mac-dfu/` n'existe plus sur l'ALARM.
