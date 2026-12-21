//! J42 : passcode lu sur un flux, écriture privée durable, et fuite J41 (aucune requête sur disque) via le binaire.
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

fn scratch(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("sks-j42-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn passcode_form() {
    assert_eq!(sks_setenv::read_passcode(&b"J35PRB\n"[..]).unwrap(), b"J35PRB");
    assert_eq!(sks_setenv::read_passcode(&b"J35PRB"[..]).unwrap(), b"J35PRB");
    for bad in [&b"short\n"[..], b"toolong7", b"has sp", b"", b"\xff\xfe\xfd\xfc\xfb\xfa"] {
        let e = sks_setenv::read_passcode(bad).unwrap_err();
        assert!(!e.contains("short") && !e.contains("toolong") && !e.contains("has sp"), "valeur dans l'erreur : {e}");
    }
}

#[test]
fn write_private_is_0600_and_atomic() {
    let d = scratch("wp");
    let p = d.join("keybag-1000.bin");
    sks_setenv::write_private(&p, b"DATAxxxx").unwrap();
    assert_eq!(std::fs::read(&p).unwrap(), b"DATAxxxx");
    assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
    sks_setenv::write_private(&p, b"DATAyyyy").unwrap();
    assert_eq!(std::fs::read(&p).unwrap(), b"DATAyyyy");
    assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1, "fichier temporaire laissé");
}

/// Chaîne native hors ligne : les 5 trames passent la porte du noyau, et rien de la valeur du passcode ni du blob
/// n'apparaît sur stdout/stderr.
#[test]
fn native_chain_offline_check_prints_no_secret() {
    let d = scratch("chain");
    let kb = d.join("keybag-1000.bin");
    let mut blob = b"DATA".to_vec();
    blob.extend(std::iter::repeat(0x5a).take(0x57c));
    std::fs::write(&kb, &blob).unwrap();
    let mut c = Command::new(env!("CARGO_BIN_EXE_sks_setenv"))
        .args(["check-chain", "--native-chain", kb.to_str().unwrap(), "--passcode-stdin", "--uid", "1000"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(b"Qz7#pK\n").unwrap();
    let out = c.wait_with_output().unwrap();
    let all = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "{all}");
    assert_eq!(all.matches("porte OK").count(), 5, "{all}");
    assert!(!all.contains("Qz7#pK") && !all.contains("ZZZZ"), "{all}");
    // sans --passcode-stdin : refus avant tout
    let out = Command::new(env!("CARGO_BIN_EXE_sks_setenv")).args(["check-chain", "--native-chain", kb.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success());
}
