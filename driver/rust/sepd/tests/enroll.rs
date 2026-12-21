//! J42 : dossier d'enrôlement natif (MANIFEST en dernier, contrôle au service), fichier de passcode, refus avant tout
//! périphérique. Données synthétiques (aucun octet capturé).
use sepd::enroll;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sepd-j42-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}
fn ltfc(uid: u32, n: usize) -> Vec<u8> {
    let mut b = vec![0x5au8; n];
    b[..4].copy_from_slice(b"LTFC");
    b[4..8].copy_from_slice(&0x0au32.to_le_bytes());
    b[8..12].copy_from_slice(&uid.to_le_bytes());
    b
}
fn keybag() -> Vec<u8> {
    let mut b = b"DATA".to_vec();
    b.extend([0x11u8; 0x57c]);
    b
}

#[test]
fn enroll_dir_lifecycle() {
    let d = scratch("dir");
    enroll::prepare_dir(&d).unwrap();
    assert_eq!(std::fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
    // catacombe de l'uid AVANT le keybag de ce run : refus (rien écrit)
    assert!(enroll::persist(&d, enroll::CAT_USER, &ltfc(1000, 0x2cb4)).unwrap_err().contains("keybag"));
    enroll::write_private(&d, enroll::KEYBAG, &keybag()).unwrap();
    assert!(enroll::persist(&d, enroll::CAT_USER, &ltfc(501, 0x2cb4)).is_err(), "autre uid");
    assert!(enroll::persist(&d, enroll::CAT_SYSTEM, &ltfc(1000, 0x11c)).is_err(), "système = 0xffffffff");
    assert!(enroll::persist(&d, "autre.bin", &ltfc(1000, 0x11c)).is_err());
    enroll::persist(&d, enroll::CAT_USER, &ltfc(1000, 0x2cb4)).unwrap();
    enroll::persist(&d, enroll::CAT_SYSTEM, &ltfc(0xffff_ffff, 0x11c)).unwrap();
    for n in enroll::FILES {
        assert_eq!(std::fs::metadata(d.join(n)).unwrap().permissions().mode() & 0o777, 0o600, "{n}");
    }
    // pas de MANIFEST : le service refuse
    assert!(enroll::load(&d).unwrap_err().contains("sepd enroll"));
    let t = enroll::write_manifest(&d, 7).unwrap();
    assert!(t.starts_with("sepd-enroll v1 uid 1000\nepoch_generation 7\n") && t.lines().count() == 5);
    let e = enroll::load(&d).unwrap();
    assert_eq!(e.generation, 7);
    assert_eq!(e.imports, vec![ltfc(0xffff_ffff, 0x11c), ltfc(1000, 0x2cb4)]);
    // MANIFEST présent : un nouvel enrôlement est refusé
    assert!(enroll::prepare_dir(&d).unwrap_err().contains("MANIFEST"));
    // un octet changé : le service refuse
    enroll::write_private(&d, enroll::CAT_USER, &ltfc(1000, 0x2cb3)).unwrap();
    assert!(enroll::load(&d).unwrap_err().contains("sha256"));
    // dossier sans MANIFEST d'un run raté (J42a run n°2 : HRLB refusé) : les fichiers passent dans prev/ au run suivant
    std::fs::remove_file(d.join(enroll::MANIFEST)).unwrap();
    enroll::prepare_dir(&d).unwrap();
    let prev = d.join(enroll::PREV);
    assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1, "seul prev/ reste");
    assert_eq!(std::fs::metadata(&prev).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(std::fs::read(prev.join(enroll::CAT_USER)).unwrap(), ltfc(1000, 0x2cb3));
    assert_eq!(std::fs::read_dir(&prev).unwrap().count(), 3);
    // le nouveau run réécrit tout ; MANIFEST en dernier ; le service ne lit jamais prev/
    assert!(enroll::load(&d).is_err());
    enroll::write_private(&d, enroll::KEYBAG, &keybag()).unwrap();
    enroll::persist(&d, enroll::CAT_USER, &ltfc(1000, 0x2cb4)).unwrap();
    enroll::persist(&d, enroll::CAT_SYSTEM, &ltfc(0xffff_ffff, 0x11c)).unwrap();
    enroll::write_manifest(&d, 8).unwrap();
    assert_eq!(enroll::load(&d).unwrap().imports[1], ltfc(1000, 0x2cb4));
    // 2e run raté (keybag seul) : prev/ ne garde QUE ce run (pas de mélange de deux générations)
    std::fs::remove_file(d.join(enroll::MANIFEST)).unwrap();
    std::fs::remove_file(d.join(enroll::CAT_USER)).unwrap();
    std::fs::remove_file(d.join(enroll::CAT_SYSTEM)).unwrap();
    enroll::prepare_dir(&d).unwrap();
    assert_eq!(std::fs::read_dir(&prev).unwrap().count(), 1);
    assert!(prev.join(enroll::KEYBAG).exists());
    // rien à déplacer : no-op
    enroll::prepare_dir(&d).unwrap();
    assert!(prev.join(enroll::KEYBAG).exists());
}

#[test]
fn passcode_file_rules() {
    let d = scratch("pass");
    std::fs::create_dir_all(&d).unwrap();
    let p = d.join("passcode");
    assert!(enroll::load_passcode(&p).unwrap_err().contains("indisponible"));
    std::fs::write(&p, "J35PRB\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(enroll::load_passcode(&p).unwrap_err().contains("0600"));
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(enroll::load_passcode(&p).unwrap(), b"J35PRB");
    std::fs::write(&p, "Qz7 k!").unwrap();
    let e = enroll::load_passcode(&p).unwrap_err();
    assert!(e.contains("forme") && !e.contains("Qz7"), "{e}");
}

/// serve / enroll : refus avant tout périphérique (store absent, enrôlement absent), usage sans --catacomb.
#[test]
fn serve_and_enroll_refuse_before_any_device() {
    let bin = env!("CARGO_BIN_EXE_sepd");
    let out = Command::new(bin).args(["serve", "--store", "/nonexistent", "--calib", "/nonexistent", "--catacomb", "/x"]).output().unwrap();
    assert_eq!(out.status.code(), Some(64), "{}", String::from_utf8_lossy(&out.stderr));
    for cmd in ["serve", "enroll"] {
        let d = scratch(cmd);
        std::fs::create_dir_all(&d).unwrap();
        let out = Command::new(bin).args([cmd, "--store", d.to_str().unwrap(), "--calib", "/nonexistent", "--enroll", d.join("e").to_str().unwrap()]).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert!(err.contains("not an epoch store"), "{err}");
    }
}
