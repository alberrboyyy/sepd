//! J42, J44 : passcode lu sur un flux, écriture privée durable, et fuite J41 (aucune requête sur disque) via le binaire.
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
        assert_eq!(e, "passcode : forme refusée (une seule ligne, 6 caractères ASCII imprimables sans espace)");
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

/// J44 : `run` sur un fichier ordinaire à la place de /dev/sep_sks. Toutes les écritures passent, puis la lecture du
/// verdict rend ce que le fichier contient après elles. Rend (code, sorties, octets écrits).
fn run_fake(d: &std::path::Path, args: &[&str], pass: &str, recs: &[u8], skip: usize) -> (Option<i32>, String, usize) {
    let dev = d.join("dev");
    let mut content = vec![0u8; skip];
    content.extend_from_slice(recs);
    std::fs::write(&dev, &content).unwrap();
    let mut c = Command::new(env!("CARGO_BIN_EXE_sks_setenv"))
        .args(["run", "--uid", "1000", "--handle-y", "1", "--cpx", "2", "--wait-s", "5", "--dev", dev.to_str().unwrap(), "--passcode-stdin"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(format!("{pass}\n").as_bytes()).unwrap();
    let out = c.wait_with_output().unwrap();
    let all = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    (out.status.code(), all, std::fs::metadata(&dev).unwrap().len() as usize)
}

/// Le chemin J42a entier (toutes les trames écrites) ne journalise ni le passcode ni J35PRB.
#[test]
fn enroll_run_logs_no_passcode() {
    let d = scratch("enrlog");
    let kb = d.join("kb.bin");
    let (code, all, written) = run_fake(&d, &["--enroll-gate-j38", "--keybag-out", kb.to_str().unwrap()], "Qz7#pK", &[], 0);
    assert_eq!(code, Some(2), "aucun verdict à lire : {all}");
    assert!(written > 0 && all.contains("verify_secret 0x7c (J37, 1er temps)") && all.contains("verify_secret (J36)"), "{all}");
    assert!(!all.contains("Qz7#pK") && !all.contains("J35PRB"), "{all}");
    assert!(!all.replace(' ', "").contains("517a3723704b"), "passcode en hexadécimal : {all}");
    assert!(!kb.exists());
}

/// Sans --passcode-stdin, J42a et J42b refusent avant tout périphérique : plus de repli sur le passcode de test.
#[test]
fn no_default_passcode_for_native() {
    let d = scratch("nodef");
    let dev = d.join("dev");
    std::fs::write(&dev, b"").unwrap();
    let kb = d.join("kb.bin");
    std::fs::write(&kb, [b"DATA".to_vec(), vec![0x5a; 0x57c]].concat()).unwrap();
    for args in [&["--enroll-gate-j38", "--keybag-out"][..], &["--native-chain"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_sks_setenv")).args(["run", "--dev", dev.to_str().unwrap()]).args(args).arg(&kb).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{err}");
        assert!(err.contains("--passcode-stdin"), "{err}");
        assert_eq!(std::fs::metadata(&dev).unwrap().len(), 0, "quelque chose a été écrit");
    }
}

/// Code 3 seulement si device_state_transition est refusé par une réponse appariée de PARAM ≠ 0.
#[test]
fn native_chain_exit_code_on_passcode_refusal() {
    use sep_proto::sks_ipc::{encode_outcome, OUT_NOT_SENT, OUT_REPLIED, OUT_SILENCE, OUT_SNAP};
    use sep_proto::{sks_keybag as kb, word::Word};
    let z = [0u8; OUT_SNAP];
    let rep = |idx: usize, param: u8| encode_outcome(OUT_REPLIED, Word::new(0x12, kb::KBC_OPS[idx] | 0x80, 3 + idx as u8, param, 0).encode(), &z);
    let silence = encode_outcome(OUT_SILENCE, 0, &z);
    let not_sent = encode_outcome(OUT_NOT_SENT, 0, &z);
    // mot reçu mais d'un autre TAG : non apparié, donc pas un refus du passcode
    let odd = encode_outcome(OUT_REPLIED, Word::new(0x12, 0x81, 7, 0xfb, 0).encode(), &z);
    let ok4: Vec<u8> = (0..4).flat_map(|i| rep(i, 0)).collect();
    let mid: Vec<u8> = [rep(0, 0), rep(1, 0), rep(2, 0), rep(3, 0xfb), not_sent].concat();
    let cases = [
        ([ok4.clone(), rep(4, 0).to_vec()].concat(), 0),
        ([ok4.clone(), rep(4, 0xfb).to_vec()].concat(), sks_setenv::EXIT_PASSCODE_REFUSED),
        ([ok4.clone(), rep(4, 1).to_vec()].concat(), sks_setenv::EXIT_PASSCODE_REFUSED),
        ([ok4.clone(), silence.to_vec()].concat(), 1),
        ([ok4.clone(), not_sent.to_vec()].concat(), 1),
        ([ok4.clone(), odd.to_vec()].concat(), 1),
        (mid, 1),
    ];
    let d = scratch("rc");
    let blob = d.join("kb.bin");
    std::fs::write(&blob, [b"DATA".to_vec(), vec![0x5a; 0x57c]].concat()).unwrap();
    let args = ["--native-chain", blob.to_str().unwrap()];
    let (code, all, written) = run_fake(&d, &args, "Qz7#pK", &[], 0);
    assert_eq!(code, Some(2), "{all}");
    for (i, (recs, want)) in cases.iter().enumerate() {
        assert_eq!(sks_setenv::chain_rc(recs, true).unwrap(), *want, "cas {i}");
        assert_eq!(sks_setenv::chain_rc(recs, false).unwrap(), (*want).min(1), "cas {i}, chaîne mk25");
        // même chose par le binaire : getcap, set_env, unwrap_media_key (non envoyé), puis les 5 trames
        let gc = encode_outcome(OUT_NOT_SENT, 0, &z);
        let all_recs = [gc.to_vec(), gc.to_vec(), gc.to_vec(), recs.clone()].concat();
        let (code, all, _) = run_fake(&d, &args, "Qz7#pK", &all_recs, written);
        assert_eq!(code, Some(*want), "cas {i} : {all}");
        assert_eq!(all.contains("PASSCODE REFUSÉ"), *want == sks_setenv::EXIT_PASSCODE_REFUSED, "cas {i}");
        assert!(!all.contains("Qz7#pK") && !all.contains("J35PRB"), "{all}");
    }
}
