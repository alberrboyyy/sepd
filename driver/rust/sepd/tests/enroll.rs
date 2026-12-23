//! J42, J44 : dossier d'enrôlement natif (MANIFEST en dernier, contrôle au service), fichier de passcode, refus avant tout
//! périphérique. Données synthétiques (aucun octet capturé).
use sepd::enroll;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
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

const ID: &str = "00112233445566778899aabbccddeeff";
/// Passcode synthétique des tests.
const PASS: &str = "Qz7#pK";

fn put(p: &Path, text: &str) {
    std::fs::write(p, text).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}
/// Enrôlement complet, MANIFEST v2 d'identifiant ID.
fn enrolled(d: &Path) {
    enroll::prepare_dir(d).unwrap();
    enroll::write_private(d, enroll::KEYBAG, &keybag()).unwrap();
    enroll::persist(d, enroll::CAT_USER, &ltfc(1000, 0x2cb4)).unwrap();
    enroll::persist(d, enroll::CAT_SYSTEM, &ltfc(0xffff_ffff, 0x11c)).unwrap();
    enroll::write_manifest(d, 0, ID).unwrap();
}
/// Le même en v1, tel que J42a l'a écrit.
fn to_v1(d: &Path) {
    let t = std::fs::read_to_string(d.join(enroll::MANIFEST)).unwrap();
    let t = t.replace("sepd-enroll v2", "sepd-enroll v1").replace(&format!("passcode_id {ID}\n"), "");
    enroll::write_private(d, enroll::MANIFEST, t.as_bytes()).unwrap();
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
    let t = enroll::write_manifest(&d, 7, ID).unwrap();
    assert!(t.starts_with(&format!("sepd-enroll v2 uid 1000\nepoch_generation 7\npasscode_id {ID}\n")) && t.lines().count() == 6);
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
    enroll::write_manifest(&d, 8, ID).unwrap();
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
    let err = || enroll::load_passcode(&p).err().unwrap();
    assert!(err().contains("indisponible"));
    put(&p, "J35PRB\n");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(err().contains("0600"));
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    let v = enroll::load_passcode(&p).unwrap();
    assert!(&v.value[..] == b"J35PRB" && v.id.is_none());
    put(&p, &format!("{PASS}\nid {ID}\n"));
    let v = enroll::load_passcode(&p).unwrap();
    assert!(&v.value[..] == PASS.as_bytes() && v.id.as_deref() == Some(ID));
    // forme refusée : toujours le même message, sans valeur ni longueur
    let form = {
        put(&p, "");
        err()
    };
    let upper = ID.to_uppercase();
    for bad in ["Qz7 k!", "Qz7#p", "Qz7#pKK", "Qz7#pK\n\nid", &format!("Qz7#pK\nid {}", &ID[1..]), &format!("Qz7#pK\nid {upper}"), &format!("Qz7#pK\n{ID}"), &format!("Qz7#pK\nid {ID}\nx"), &"Q".repeat(300)] {
        put(&p, bad);
        assert_eq!(err(), form);
    }
}

/// J44 : `sepd enroll` tire et écrit le secret ; relu par le chargeur de serve ; jamais par-dessus un fichier existant.
#[test]
fn create_passcode_writes_a_new_private_file() {
    let d = scratch("draw");
    enroll::prepare_dir(&d).unwrap();
    let (v, id) = enroll::create_passcode(&d).unwrap();
    let p = d.join(enroll::PASSCODE);
    assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
    let text = std::fs::read(&p).unwrap();
    assert!(text == [&v[..], format!("\nid {id}\n").as_bytes()].concat(), "deux lignes : passcode, id");
    let r = enroll::load_passcode(&p).unwrap();
    assert!(*r.value == *v && r.id.as_deref() == Some(&id[..]));
    // fichier déjà là : refus, fichier intact
    let e = enroll::create_passcode(&d).err().unwrap();
    assert!(e.contains("non enregistré") && std::fs::read(&p).unwrap() == text, "{e}");
    // run inachevé : le passcode suit dans prev/, un autre secret et un autre id sont tirés
    enroll::prepare_dir(&d).unwrap();
    let prev = d.join(enroll::PREV).join(enroll::PASSCODE);
    assert!(!p.exists() && std::fs::read(&prev).unwrap() == text);
    let (v2, id2) = enroll::create_passcode(&d).unwrap();
    assert!(*v2 != *v && id2 != id);
    // prev/ ne garde qu'une génération : un run suivant sans passcode n'y laisse pas l'ancien
    std::fs::remove_file(&p).unwrap();
    enroll::write_private(&d, enroll::KEYBAG, &keybag()).unwrap();
    enroll::prepare_dir(&d).unwrap();
    assert!(!prev.exists() && d.join(enroll::PREV).join(enroll::KEYBAG).exists());
    // écriture impossible : erreur, rien n'est rendu
    assert!(enroll::create_passcode(&d.join("absent")).is_err());
}

/// v2 : fichier du dossier par défaut, id exigé même avec --passcode. v1 : --passcode explicite, fichier sans id.
#[test]
fn manifest_versions_and_passcode_id() {
    let d = scratch("ids");
    enrolled(&d);
    let (own, other, plain) = (d.join(enroll::PASSCODE), d.join("autre"), d.join("simple"));
    put(&own, &format!("{PASS}\nid {ID}\n"));
    put(&other, &format!("{PASS}\nid {}\n", "0".repeat(32)));
    put(&plain, &format!("{PASS}\n"));
    let en = enroll::load(&d).unwrap();
    assert_eq!(en.passcode_id.as_deref(), Some(ID));
    let get = |en: &enroll::Enrolled, p: Option<&Path>| enroll::serve_passcode(&d, en, p).map(|v| v.to_vec());
    assert!(get(&en, None).unwrap() == PASS.as_bytes() && get(&en, Some(&own)).is_ok());
    for p in [&other, &plain] {
        let e = get(&en, Some(p)).unwrap_err();
        assert!(e.contains("identifiant") && !e.contains(PASS), "{e}");
    }
    put(&own, &format!("{PASS}\nid {}\n", "0".repeat(32)));
    assert!(get(&en, None).unwrap_err().contains("identifiant"));
    // MANIFEST : ni le passcode, ni son sha256
    let m = std::fs::read_to_string(d.join(enroll::MANIFEST)).unwrap();
    let sha: String = sep_proto::hash::sha256(PASS.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    assert!(!m.contains(PASS) && !m.contains(&sha[..16]) && !m.contains(enroll::PASSCODE));
    // id absent ou mal formé dans un v2
    enroll::write_private(&d, enroll::MANIFEST, m.replace(ID, "xyz").as_bytes()).unwrap();
    assert!(enroll::load(&d).unwrap_err().contains("passcode_id"));
    enroll::write_private(&d, enroll::MANIFEST, m.replace("v2", "v3").as_bytes()).unwrap();
    assert!(enroll::load(&d).unwrap_err().contains("version"));
    // v1
    enroll::write_private(&d, enroll::MANIFEST, m.as_bytes()).unwrap();
    to_v1(&d);
    let en = enroll::load(&d).unwrap();
    assert!(en.passcode_id.is_none());
    assert!(get(&en, None).unwrap_err().contains("--passcode"));
    assert!(get(&en, Some(&plain)).unwrap() == PASS.as_bytes());
    assert!(get(&en, Some(&other)).unwrap_err().contains("identifiant"));
}

/// Marqueur de refus : seulement pour le code de sks_setenv prévu, privé, sans valeur ; il bloque serve.
#[test]
fn refusal_marker() {
    let d = scratch("refused");
    enroll::prepare_dir(&d).unwrap();
    for code in [None, Some(0), Some(1), Some(2), Some(101)] {
        assert_eq!(enroll::note_refusal(&d, code), Ok(false));
    }
    enroll::check_not_refused(&d).unwrap();
    assert_eq!(enroll::note_refusal(&d, Some(enroll::SKS_PASSCODE_REFUSED)), Ok(true));
    let p = d.join(enroll::REFUSED);
    assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(enroll::check_not_refused(&d).unwrap_err().contains(enroll::REFUSED));
    std::fs::remove_file(&p).unwrap();
    enroll::check_not_refused(&d).unwrap();
    assert!(enroll::note_refusal(&d.join("absent"), Some(enroll::SKS_PASSCODE_REFUSED)).is_err());
    // même valeur des deux côtés (sepd ne dépend pas de la crate sks-setenv)
    let want = format!("pub const EXIT_PASSCODE_REFUSED: i32 = {};", enroll::SKS_PASSCODE_REFUSED);
    assert!(include_str!("../../sks-setenv/src/lib.rs").contains(&want));
}

/// Le binaire, contrôles passés, jusqu'à l'ouverture du périphérique (absent ici) : enroll a écrit le passcode et n'en
/// montre rien ; serve refuse avant tout périphérique (marqueur, v1 sans --passcode, mauvais id). Sauté si un vrai
/// périphérique existe, ou sans la calibration capturée.
#[test]
fn binary_up_to_the_device() {
    let c12 = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../traces/20261108-032454_c12-boot-ho/sep.log.ool");
    if Path::new(sepd::DEFAULT_DEV).exists() || Path::new(sepd::serve::SOCK).exists() || !c12.exists() {
        eprintln!("sauté : périphérique présent ou calibration absente");
        return;
    }
    let t = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("j44-{}", std::process::id()));
    std::fs::create_dir_all(t.join("src")).unwrap();
    std::fs::write(t.join("src/master_1.bin"), [1u8; 1138]).unwrap();
    std::fs::write(t.join("src/master_2.bin"), [2u8; 857]).unwrap();
    std::fs::write(t.join("src/os_uuid"), "00112233-4455-6677-8899-AABBCCDDEEFF").unwrap();
    sepd::epoch::init(&t.join("src"), &t.join("epoch")).unwrap();
    std::fs::write(t.join("calib"), sbiod::calib_from_c12(&c12).unwrap()).unwrap();
    std::fs::hard_link(env!("CARGO_BIN_EXE_sepd"), t.join("sepd")).unwrap(); // un sepd avec un faux sks_setenv à côté
    std::fs::write(t.join("sks_setenv"), "").unwrap(); // présent mais non exécutable
    let run = |cmd: &str, dir: &Path, more: &[&str]| {
        let out = Command::new(t.join("sepd")).arg(cmd).arg("--store").arg(t.join("epoch")).arg("--calib").arg(t.join("calib")).arg("--enroll").arg(dir).args(more).output().unwrap();
        (out.status.code(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
    };
    // enroll : passcode tiré et écrit AVANT l'ouverture du périphérique, absent de la sortie
    let d = t.join("e");
    let (code, all) = run("enroll", &d, &[]);
    assert_eq!(code, Some(2), "{all}");
    assert!(all.contains(sepd::DEFAULT_DEV), "{all}");
    let p = enroll::load_passcode(&d.join(enroll::PASSCODE)).unwrap();
    assert!(!all.contains(std::str::from_utf8(&p.value).unwrap()), "passcode dans la sortie");
    assert!(all.contains(p.id.as_deref().unwrap()) && !d.join(enroll::MANIFEST).exists(), "{all}");
    // serve v2 : passcode du dossier accepté (l'arrêt vient ensuite du HRLB absent)
    let d = t.join("s");
    enrolled(&d);
    put(&d.join(enroll::PASSCODE), &format!("{PASS}\nid {ID}\n"));
    let check = |more: &[&str], want: &str| {
        let (code, all) = run("serve", &d, more);
        assert!(code == Some(1) && all.contains(want) && !all.contains(PASS), "{want} : {all}");
    };
    check(&[], "hrlb.bin");
    let plain = t.join("plain");
    put(&plain, &format!("{PASS}\n"));
    let plain = plain.to_str().unwrap();
    check(&["--passcode", plain], "identifiant");
    enroll::note_refusal(&d, Some(enroll::SKS_PASSCODE_REFUSED)).unwrap();
    check(&[], "aucun nouvel essai automatique");
    std::fs::remove_file(d.join(enroll::REFUSED)).unwrap();
    to_v1(&d);
    check(&[], "--passcode FILE explicite");
    check(&["--passcode", plain], "hrlb.bin");
    std::fs::remove_dir_all(&t).unwrap();
}

/// serve / enroll : refus avant tout périphérique (store absent, enrôlement absent), usage sans --catacomb.
#[test]
fn serve_and_enroll_refuse_before_any_device() {
    let bin = env!("CARGO_BIN_EXE_sepd");
    let out = Command::new(bin).args(["serve", "--store", "/nonexistent", "--calib", "/nonexistent", "--catacomb", "/x"]).output().unwrap();
    assert_eq!(out.status.code(), Some(64), "{}", String::from_utf8_lossy(&out.stderr));
    // J44 : enroll tire le passcode lui-même
    let out = Command::new(bin).args(["enroll", "--store", "/nonexistent", "--calib", "/nonexistent", "--passcode", "/x"]).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.code() == Some(64) && err.contains("usage: sepd enroll") && !err.contains("--passcode"), "{err}");
    for cmd in ["serve", "enroll"] {
        let d = scratch(cmd);
        std::fs::create_dir_all(&d).unwrap();
        let out = Command::new(bin).args([cmd, "--store", d.to_str().unwrap(), "--calib", "/nonexistent", "--enroll", d.join("e").to_str().unwrap()]).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert!(err.contains("not an epoch store"), "{err}");
    }
}
