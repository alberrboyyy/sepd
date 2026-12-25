//! X2-A : fichiers de `/var/lib/sepd-x2` et suite des trames, contre un faux noyau qui passe par la vraie porte
//! (`x2a_gate::X2aGate`). Données synthétiques (aucun octet capturé), aucun périphérique.
use sep_proto::sks_ipc::{frame_digest, EP_SKS, OFF_DIGEST, OFF_STATE};
use sep_proto::sks_refkey::{RefkeyBlob, RefkeyEnc, REFKEY_REPLY_TAG, REFKEY_TEST_DATA};
use sep_proto::word::Word;
use sep_proto::x2a_gate::{X2aGate, X2aMode, X2aVerdict, X2A_PAYLOAD_MAX};
use sepd::x2::{self, End, Saved};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

fn tlv(t: u8, v: &[u8]) -> Vec<u8> {
    let n = v.len();
    let h = if n < 0x80 { vec![t, n as u8] } else { vec![t, 0x81, n as u8] };
    [h, v.to_vec()].concat()
}
fn pair(k: &str, val: Vec<u8>) -> Vec<u8> {
    tlv(0x30, &[tlv(0x0c, k.as_bytes()), val].concat())
}
fn blob() -> Vec<u8> {
    let inner = [
        pair("bid", tlv(4, &[1; 4])),
        pair("rko", tlv(2, &[0])),
        pair("kt", tlv(2, &[0])),
        pair("wk", tlv(4, &[1; 40])),
        pair("bc", tlv(2, &[10])),
        pair("kv", tlv(2, &[2])),
        pair("kid", tlv(4, &[1; 16])),
        pair("rkm", tlv(4, &[1; 32])),
    ]
    .concat();
    let ed = pair("ed", tlv(0x31, &pair("acl", tlv(0x31, &pair("dacl", tlv(1, &[1]))))));
    tlv(0x31, &[pair("rk", tlv(0x31, &inner)), ed].concat())
}
fn enc() -> Vec<u8> {
    tlv(0x31, &[pair("tag", tlv(4, &[2; 16])), pair("iv", tlv(4, &[2; 16])), pair("d", tlv(4, &[2; 64]))].concat())
}
fn saved() -> Saved {
    Saved { rk: RefkeyBlob::parse(&blob()).unwrap(), enc: RefkeyEnc::parse(&enc()).unwrap() }
}

#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    /// Trame de ce rang : PARAM -2.
    Param(usize),
    /// Trame de ce rang : aucune réponse.
    Silence(usize),
    /// Trame de ce rang : acceptée, mais un SAVE xART est arrivé.
    Save(usize),
    /// `od` rend d'autres octets.
    Clear,
    /// SAVE vu avant la trame de ce rang : le noyau refuse l'écriture.
    SaveBefore(usize),
}

struct Kernel {
    gate: X2aGate,
    fault: Fault,
    sent: usize,
}
impl Kernel {
    fn new(mode: X2aMode, fault: Fault) -> Self {
        let pin = |b: [u8; 8]| u64::from_be_bytes(b);
        let (rk, e) = if mode == X2aMode::Reread { (pin(saved().rk.sha8()), pin(saved().enc.sha8())) } else { (0, 0) };
        let mut gate = X2aGate::new();
        gate.open(mode, 1, 7, rk, e).unwrap();
        Kernel { gate, fault, sent: 0 }
    }
}
impl x2::Sep for Kernel {
    fn frame(&mut self, req: &[u8]) -> std::io::Result<Vec<u8>> {
        let errno = std::io::Error::from_raw_os_error;
        let i = self.gate.step();
        if self.fault == Fault::SaveBefore(i) {
            return Err(errno(125));
        }
        self.gate.check(req).map_err(|_| errno(22))?;
        let w = self.gate.arm(req.len()).unwrap();
        assert!(self.gate.admit(&w));
        self.sent += 1;
        let der = match req.len() {
            0xa8 => blob(),
            0x174 => enc(),
            0x1cc => tlv(4, &if self.fault == Fault::Clear { [9; 32] } else { REFKEY_TEST_DATA }),
            n => panic!("trame de {n:#x} o"),
        };
        let mut b = vec![0u8; (0x5c + der.len() + 3) & !3];
        b[0] = 0x50;
        b[0x14] = 2;
        b[0x58..0x5c].copy_from_slice(&(der.len() as u32).to_le_bytes());
        b[0x5c..0x5c + der.len()].copy_from_slice(&der);
        let d = frame_digest(&b, 2, OFF_STATE, b.len()).unwrap();
        b[OFF_DIGEST..OFF_DIGEST + 16].copy_from_slice(&d);
        let mut out = [0u8; X2A_PAYLOAD_MAX];
        let rec = if self.fault == Fault::Silence(i) {
            self.gate.give_up(X2aVerdict::Silence, 0)
        } else if self.fault == Fault::Param(i) {
            self.gate.conclude(&Word::new(EP_SKS, REFKEY_REPLY_TAG, w.ty, 0xfe, 0), &[], &mut out).0
        } else {
            let r = self.gate.conclude(&Word::new(EP_SKS, REFKEY_REPLY_TAG, w.ty, 0, (b.len() as u32) << 16), &b, &mut out).0;
            if self.fault == Fault::Save(i) { self.gate.spoiled_by_save(r, 1) } else { r }
        };
        Ok([&rec.encode()[..], &out[..rec.len]].concat())
    }
}

/// (fin, fichiers rendus, trames parties, journal)
fn run(mode: X2aMode, fault: Fault) -> (End, bool, usize, String) {
    let mut k = Kernel::new(mode, fault);
    let mut log = String::new();
    let mut l = |s: &str| log.push_str(&format!("{s}\n"));
    let mut t = 0u64;
    let mut now = || {
        t += 1;
        t
    };
    let (end, made) = if mode == X2aMode::Create {
        x2::create(&mut k, &mut now, &mut l)
    } else {
        (x2::reread(&mut k, &saved(), &mut now, &mut l), None)
    };
    if let Some(m) = &made {
        assert!(m.rk.as_bytes() == blob() && m.enc.as_bytes() == enc());
    }
    (end, made.is_some(), k.sent, log)
}

#[test]
fn frames_accepted() {
    let (end, made, sent, log) = run(X2aMode::Create, Fault::None);
    assert_eq!((end, made, sent), (End::Ok, true, 3));
    assert_eq!(log.lines().count(), 3);
    // Le journal ne porte que des verdicts : aucune suite d'octets des blobs ni du clair, en hexa ou en tableau.
    assert!(!log.contains("01010101") && !log.contains("02020202") && !log.contains('['), "{log}");
    let (end, _, sent, _) = run(X2aMode::Reread, Fault::None);
    assert_eq!((end.code(), sent), (0, 1));
}

/// Toute autre issue arrête tout : aucune trame de plus, aucun fichier.
#[test]
fn any_fault_stops() {
    for (fault, code, frames) in [
        (Fault::Param(0), 10, 1),
        (Fault::Param(1), 10, 2),
        (Fault::Param(2), 10, 3),
        (Fault::Clear, 10, 3),
        (Fault::Silence(0), 11, 1),
        (Fault::Save(0), 11, 1),
        (Fault::Save(2), 11, 3),
        (Fault::SaveBefore(1), 11, 1),
    ] {
        let (end, made, sent, _) = run(X2aMode::Create, fault);
        assert_eq!((end.code(), made, sent), (code, false, frames), "{}", end.line());
    }
    for (fault, code) in [(Fault::Param(0), 10), (Fault::Clear, 10), (Fault::Silence(0), 11), (Fault::Save(0), 11)] {
        assert_eq!(run(X2aMode::Reread, fault).0.code(), code);
    }
    // Mauvais mode du module : la porte refuse, rien ne part.
    let mut k = Kernel::new(X2aMode::Create, Fault::None);
    let end = x2::reread(&mut k, &saved(), &mut || 1, &mut |_| {});
    assert_eq!((end.code(), k.sent), (1, 0));
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sepd-x2-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[test]
fn files_are_private_and_never_overwritten() {
    let d = scratch("files");
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    x2::prepare(&d).unwrap();
    x2::prepare(&d).unwrap(); // vide : un essai précédent sans résultat ne bloque pas
    assert_eq!(mode(&d), 0o700);
    x2::save(&d, &saved(), b"keybag").unwrap();
    for n in [x2::RK, x2::ENC, x2::MANIFEST] {
        assert_eq!(mode(&d.join(n)), 0o600);
    }
    assert!(x2::prepare(&d).unwrap_err().contains("pas vide"));
    assert!(x2::save(&d, &saved(), b"keybag").is_err(), "O_EXCL");
    assert!(x2::load(&d, b"keybag").unwrap().rk == saved().rk);
    // Les empreintes que le script donne au noyau : 16 premiers chiffres des lignes du MANIFEST.
    let m = std::fs::read_to_string(d.join(x2::MANIFEST)).unwrap();
    let hex = |b: [u8; 8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    assert!(m.lines().nth(2).unwrap().starts_with(&hex(saved().rk.sha8())) && m.lines().nth(3).unwrap().starts_with(&hex(saved().enc.sha8())));
    assert!(x2::load(&d, b"autre keybag").is_err());
    let p = d.join(x2::ENC);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(x2::load(&d, b"keybag").is_err(), "0600 exigé");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&p, [enc(), vec![0]].concat()).unwrap();
    assert!(x2::load(&d, b"keybag").is_err(), "fichier modifié");
    std::fs::remove_file(d.join(x2::MANIFEST)).unwrap();
    assert!(x2::load(&d, b"keybag").is_err() && x2::prepare(&d).is_err(), "essai interrompu : ni relu, ni écrasé");
    std::fs::remove_dir_all(&d).unwrap();
    // Un lien symbolique n'est pas suivi.
    let real = scratch("reel");
    x2::prepare(&real).unwrap();
    std::os::unix::fs::symlink(&real, &d).unwrap();
    assert!(x2::prepare(&d).is_err());
    std::fs::remove_file(&d).unwrap();
    std::fs::remove_dir_all(&real).unwrap();
}

#[test]
fn command_line_refuses_before_any_device() {
    let run = |a: &[&str]| Command::new(env!("CARGO_BIN_EXE_sepd")).args(a).output().unwrap();
    for a in [&["x2a"][..], &["x2a", "autre", "--store", "/x", "--calib", "/x"], &["x2a", "creer", "--store", "/x"]] {
        assert_eq!(run(a).status.code(), Some(64), "{a:?}");
    }
    let o = run(&["x2a", "creer", "--store", "/nonexistent-x2", "--calib", "/x"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("not an epoch store"));
}
