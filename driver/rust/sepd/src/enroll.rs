//! J42 — the persistent native enrolment of `sepd` (`docs/native_enroll_j42.md`, `docs/sepd_serve.md` §10).
//!
//! `/var/lib/sepd-enroll` (root 0700, files 0600, written tmp + fsync + rename + fsync of the directory):
//!   keybag-1000.bin        blob of copy_keybag (written by `sks_setenv --keybag-out` during `sepd enroll`)
//!   catacomb_uid_1000.bin  export 0x6c of the uid (written BEFORE its 0x37)
//!   catacomb_uid_none.bin  export 0x6c of the system catacomb (written BEFORE its 0x37, which makes the SEP seal it)
//!   passcode-1000          J44: the secret of the keybag, drawn by `sepd enroll` (line 1), and a random PUBLIC id (line 2)
//!   MANIFEST               written LAST, only when the finalisation and the HRLB are complete: sha256 of each file, and
//!                          the id of the passcode file (v2). Never a sha256 nor the length of the passcode: 6
//!                          characters are found back from a sha256 in minutes. v1 = before J44 (test passcode, no id).
//!   passcode-refused       written by `sepd serve` when the SEP refused the passcode: no start until a human removes it
//! The HRLB of the 0x70 lives in the epoch store (`hrlb.bin`, one per device), as in mk30.
//! No MANIFEST = no enrolment: `sepd serve` refuses, `sepd enroll` may run again (the unfinished files go to `prev/`). A MANIFEST = enrolled: `sepd enroll`
//! refuses (moving the directory aside is a human decision). Nothing here is ever logged beyond lengths and sha256/8.
use sep_proto::hash::sha256;
use sep_proto::sbio_gate;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const ENROLL_DIR: &str = "/var/lib/sepd-enroll";
pub const PASSCODE: &str = "passcode-1000";
pub const REFUSED: &str = "passcode-refused";
/// Exit code of `sks_setenv run --native-chain`: the SEP refused the passcode (`sks_setenv::EXIT_PASSCODE_REFUSED`).
pub const SKS_PASSCODE_REFUSED: i32 = 3;
/// The native uid (keybag, catacomb, match). Same value as the kernel (`sbio_gate::J36_ENROLL_UID`).
pub const UID: u32 = sbio_gate::J36_ENROLL_UID;
pub const KEYBAG: &str = "keybag-1000.bin";
pub const CAT_USER: &str = "catacomb_uid_1000.bin";
pub const CAT_SYSTEM: &str = "catacomb_uid_none.bin";
pub const MANIFEST: &str = "MANIFEST";
pub const FILES: [&str; 3] = [KEYBAG, CAT_USER, CAT_SYSTEM];
const HEAD_V1: &str = "sepd-enroll v1 uid 1000";
const HEAD_V2: &str = "sepd-enroll v2 uid 1000";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Durable private write: tmp 0600 in `dir`, fsync, rename, fsync of `dir`.
pub fn write_private(dir: &Path, name: &str, data: &[u8]) -> std::io::Result<()> {
    let tmp = dir.join(format!(".{name}.tmp"));
    {
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, dir.join(name))?;
    std::fs::File::open(dir)?.sync_all()
}

/// Unfinished previous run (files, no MANIFEST): its files are moved to `prev/` (0700), which keeps ONE generation
/// only (its old content is removed first, so `prev/` never mixes two runs). Same filesystem: each move is a rename.
pub const PREV: &str = "prev";

/// `sepd enroll`, before any device: the directory exists (created 0700) or is a private directory WITHOUT a MANIFEST;
/// the files of an unfinished previous run are moved to `prev/` (unusable without a MANIFEST, kept for diagnosis
/// only: they match the xART the SEP sealed during that run). The new run then rewrites every file (tmp + rename),
/// MANIFEST last.
pub fn prepare_dir(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        std::fs::DirBuilder::new().mode(0o700).create(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let md = std::fs::metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !md.is_dir() || md.permissions().mode() & 0o077 != 0 {
        return Err(format!("{} : pas un dossier privé (0700 attendu)", dir.display()));
    }
    if dir.join(MANIFEST).exists() {
        return Err(format!(
            "{} : déjà enrôlé (MANIFEST présent). Un nouvel enrôlement remplacerait la catacombe scellée : déplacer le dossier à la main d'abord",
            dir.display()
        ));
    }
    let files = || FILES.into_iter().chain([PASSCODE]);
    let left: Vec<&str> = files().filter(|n| dir.join(n).exists()).collect();
    if left.is_empty() {
        return Ok(());
    }
    let prev = dir.join(PREV);
    if !prev.exists() {
        std::fs::DirBuilder::new().mode(0o700).create(&prev).map_err(|e| format!("{}: {e}", prev.display()))?;
    }
    for n in files() {
        match std::fs::remove_file(prev.join(n)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", prev.join(n).display())),
        }
    }
    for n in left {
        std::fs::rename(dir.join(n), prev.join(n)).map_err(|e| format!("{} → {}: {e}", dir.join(n).display(), prev.display()))?;
    }
    std::fs::File::open(&prev).and_then(|f| f.sync_all()).map_err(|e| format!("{}: {e}", prev.display()))?;
    std::fs::File::open(dir).and_then(|f| f.sync_all()).map_err(|e| format!("{}: {e}", dir.display()))
}

/// `sepd enroll`, persistence of an export just before its 0x37 (`Sep::persist_enroll`). Only the two catacomb names;
/// the uid one needs the keybag of this run already on disk (written by sks_setenv when the EP 0x12 chain ended).
pub fn persist(dir: &Path, name: &str, data: &[u8]) -> Result<String, String> {
    let want = match name {
        CAT_USER => UID,
        CAT_SYSTEM => sbio_gate::CATACOMB_UID_NONE,
        _ => return Err(format!("{name} : nom inattendu")),
    };
    if sbio_gate::catacomb_uid(data).ok() != Some(want) {
        return Err(format!("{name} : pas un LTFC de l'uid {want:#x}"));
    }
    if name == CAT_USER && std::fs::metadata(dir.join(KEYBAG)).map(|m| m.len()).unwrap_or(0) == 0 {
        return Err(format!("{} absent : le blob keybag de ce run n'est pas sur disque", dir.join(KEYBAG).display()));
    }
    write_private(dir, name, data).map_err(|e| format!("{}: {e}", dir.join(name).display()))?;
    Ok(format!("{} (0600, fsync)", dir.join(name).display()))
}

/// `passcode_id` = None: the v1 text.
fn manifest_text(dir: &Path, generation: u64, passcode_id: Option<&str>) -> Result<String, String> {
    let mut s = match passcode_id {
        Some(id) => format!("{HEAD_V2}\nepoch_generation {generation}\npasscode_id {id}\n"),
        None => format!("{HEAD_V1}\nepoch_generation {generation}\n"),
    };
    for n in FILES {
        let b = std::fs::read(dir.join(n)).map_err(|e| format!("{}: {e}", dir.join(n).display()))?;
        s.push_str(&format!("{}  {n}\n", hex(&sha256(&b))));
    }
    Ok(s)
}

/// `sepd enroll`, LAST step: the MANIFEST v2 (sha256 of the 3 files, epoch generation at that moment, passcode id).
pub fn write_manifest(dir: &Path, generation: u64, passcode_id: &str) -> Result<String, String> {
    let t = manifest_text(dir, generation, Some(passcode_id))?;
    write_private(dir, MANIFEST, t.as_bytes()).map_err(|e| format!("{}: {e}", dir.join(MANIFEST).display()))?;
    Ok(t)
}

/// What `sepd serve` needs from the enrolment.
#[derive(Debug)]
pub struct Enrolled {
    pub keybag: PathBuf,
    /// 0x6d payloads in import order: system (0xffffffff) then uid 1000.
    pub imports: Vec<Vec<u8>>,
    pub generation: u64,
    /// MANIFEST v2: the id that the passcode file must carry. None = v1 (test passcode).
    pub passcode_id: Option<String>,
}

/// `sepd serve`, before any device: the MANIFEST exists and matches the files byte for byte (sha256), the catacombs
/// are LTFC of the expected uid, the keybag starts with its magic.
pub fn load(dir: &Path) -> Result<Enrolled, String> {
    let m = std::fs::read_to_string(dir.join(MANIFEST))
        .map_err(|e| format!("{} : {e} (pas d'enrôlement natif : `sepd enroll` d'abord)", dir.join(MANIFEST).display()))?;
    let generation = m
        .lines()
        .nth(1)
        .and_then(|l| l.strip_prefix("epoch_generation "))
        .and_then(|g| g.parse().ok())
        .ok_or("MANIFEST : ligne epoch_generation illisible")?;
    let passcode_id = match m.lines().next() {
        Some(HEAD_V1) => None,
        Some(HEAD_V2) => Some(m.lines().nth(2).and_then(|l| l.strip_prefix("passcode_id ")).filter(|i| is_id(i)).ok_or("MANIFEST : ligne passcode_id illisible")?.to_string()),
        _ => return Err("MANIFEST : version inconnue".into()),
    };
    if manifest_text(dir, generation, passcode_id.as_deref())? != m {
        return Err(format!("{} : ne correspond pas aux fichiers (sha256) : enrôlement incohérent, rien servi", dir.join(MANIFEST).display()));
    }
    let read = |n: &str| std::fs::read(dir.join(n)).map_err(|e| format!("{}: {e}", dir.join(n).display()));
    let kb = read(KEYBAG)?;
    if kb.len() < 8 || kb[..4] != sep_proto::sks_keybag::KBC_KEYBAG_MAGIC || kb.len() > sep_proto::sks_keybag::NATIVE_KEYBAG_MAX {
        return Err(format!("{KEYBAG} : pas un blob keybag rechargeable"));
    }
    let (sys, user) = (read(CAT_SYSTEM)?, read(CAT_USER)?);
    if sbio_gate::catacomb_uid(&sys).ok() != Some(sbio_gate::CATACOMB_UID_NONE) || sbio_gate::catacomb_uid(&user).ok() != Some(UID) {
        return Err("catacombes : uid inattendu (système puis 1000)".into());
    }
    Ok(Enrolled { keybag: dir.join(KEYBAG), imports: vec![sys, user], generation, passcode_id })
}

/// Secret bytes, wiped when dropped. No Debug: the value must never be printed.
pub struct Wiped(Vec<u8>);
impl Drop for Wiped {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0); // the wipe must not be optimised out
    }
}
impl std::ops::Deref for Wiped {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

/// Content of a passcode file. `id` = its public identifier (None: file of one line, before J44).
pub struct Passcode {
    pub value: Wiped,
    pub id: Option<String>,
}

fn is_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// A passcode file: regular file, owned by the running user (root in service), no access for group/others. Line 1 = 6
/// printable ASCII bytes, optional line 2 = `id <32 hex>`. Absent = unavailable. No error carries the value or its length.
pub fn load_passcode(path: &Path) -> Result<Passcode, String> {
    let md = std::fs::metadata(path).map_err(|e| format!("{} : {e} (passcode indisponible)", path.display()))?;
    // SAFETY: geteuid has no precondition and cannot fail.
    let me = unsafe { geteuid() };
    if !md.is_file() || md.uid() != me || md.permissions().mode() & 0o077 != 0 {
        return Err(format!("{} : fichier privé du propriétaire du service attendu (0600)", path.display()));
    }
    // Capacity above the limit read: the buffer never moves, so no other copy is left behind.
    let mut b = Wiped(Vec::with_capacity(256));
    std::fs::File::open(path).and_then(|f| f.take(128).read_to_end(&mut b.0)).map_err(|e| format!("{}: {e}", path.display()))?;
    while b.last().is_some_and(|c| *c == b'\n' || *c == b'\r') {
        b.0.pop();
    }
    let mut lines = b.splitn(2, |c| *c == b'\n');
    let value = Wiped(lines.next().unwrap_or_default().to_vec());
    let id = lines.next().map(|l| std::str::from_utf8(l).ok().and_then(|l| l.strip_prefix("id ")).filter(|i| is_id(i)).map(String::from));
    if sep_proto::sks_keybag::check_native_passcode(&value).is_err() || id == Some(None) {
        return Err(format!("{} : forme refusée (ligne 1 : 6 caractères ASCII imprimables sans espace ; ligne 2 éventuelle : id et 32 chiffres hexadécimaux)", path.display()));
    }
    Ok(Passcode { value, id: id.flatten() })
}

/// One random byte -> one of the 94 printable ASCII characters without space. Bytes from 188 (2 × 94) up are rejected:
/// every character then has exactly the same chance.
fn pick(byte: u8) -> Option<u8> {
    (byte < 188).then_some(b'!' + byte % 94)
}

fn random(b: &mut [u8]) -> Result<(), String> {
    // SAFETY: `b` is writable over its whole length. Up to 256 bytes, getrandom fills everything or fails.
    let n = unsafe { getrandom(b.as_mut_ptr(), b.len(), 0) };
    if n != b.len() as isize {
        return Err(format!("getrandom : {} : aucun passcode tiré", std::io::Error::last_os_error()));
    }
    Ok(())
}

fn draw() -> Result<Wiped, String> {
    let mut p = Wiped(Vec::with_capacity(sep_proto::sks_keybag::NATIVE_PASSCODE_LEN));
    let mut one = Wiped(vec![0]);
    while p.len() < sep_proto::sks_keybag::NATIVE_PASSCODE_LEN {
        random(&mut one.0)?;
        p.0.extend(pick(one[0]));
    }
    Ok(p)
}

/// `sepd enroll`, after `prepare_dir` and before any device: draws the secret and its public id, writes them in
/// DIR/passcode-1000 (0600, never over an existing file, fsync of the file and of the directory), then reads the file
/// back as `sepd serve` will: what goes to the SEP is what the disk holds. Returns (passcode, id).
pub fn create_passcode(dir: &Path) -> Result<(Wiped, String), String> {
    let path = dir.join(PASSCODE);
    let mut id = [0u8; 16];
    random(&mut id)?;
    let secret = draw()?;
    let mut text = Wiped(Vec::with_capacity(64));
    text.0.extend_from_slice(&secret);
    text.0.extend_from_slice(format!("\nid {}\n", hex(&id)).as_bytes());
    let write = || -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
        f.write_all(&text)?;
        f.sync_all()?;
        std::fs::File::open(dir)?.sync_all()
    };
    write().map_err(|e| format!("{} : {e} (passcode non enregistré)", path.display()))?;
    let p = load_passcode(&path)?;
    match p.id {
        Some(i) if i == hex(&id) && *p.value == *secret => Ok((p.value, i)),
        _ => Err(format!("{} : relu différent de ce qui a été écrit", path.display())),
    }
}

/// `sepd serve`, before any device: the passcode of this enrolment. v2: DIR/passcode-1000 unless `--passcode`, and its
/// id must be the one of the MANIFEST. v1: only with an explicit `--passcode`, a file without id.
pub fn serve_passcode(dir: &Path, en: &Enrolled, explicit: Option<&Path>) -> Result<Wiped, String> {
    let path = match (explicit, &en.passcode_id) {
        (Some(p), _) => p.to_path_buf(),
        (None, Some(_)) => dir.join(PASSCODE),
        (None, None) => return Err(format!("{} : MANIFEST v1 (sans identifiant de passcode) : --passcode FILE explicite exigé", dir.display())),
    };
    let p = load_passcode(&path)?;
    if p.id != en.passcode_id {
        return Err(format!("{} : l'identifiant du passcode n'est pas celui du MANIFEST de {} : rien envoyé", path.display(), dir.display()));
    }
    Ok(p.value)
}

/// `sepd serve`, once `sks_setenv` has ended with `code`: a passcode refused by the SEP is recorded in
/// DIR/passcode-refused (no value in it), whole even if a stop arrives meanwhile. Returns true when recorded.
pub fn note_refusal(dir: &Path, code: Option<i32>) -> Result<bool, String> {
    if code != Some(SKS_PASSCODE_REFUSED) {
        return Ok(false);
    }
    let _section = crate::stop::section();
    write_private(dir, REFUSED, b"device_state_transition refuse par le SEP\n").map_err(|e| format!("{} : {e}", dir.join(REFUSED).display()))?;
    Ok(true)
}

/// `sepd serve`, before any device: no start after a refusal (or if the record cannot be looked up).
pub fn check_not_refused(dir: &Path) -> Result<(), String> {
    let p = dir.join(REFUSED);
    match std::fs::symlink_metadata(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{} : {e}", p.display())),
        Ok(_) => Err(format!(
            "{} présent : le SEP a refusé le passcode à un démarrage précédent. Rien envoyé, aucun nouvel essai automatique ; trouver la cause, puis supprimer ce fichier à la main pour autoriser UN essai",
            p.display()
        )),
    }
}

extern "C" {
    fn geteuid() -> u32;
    fn getrandom(buf: *mut u8, len: usize, flags: u32) -> isize;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Over the 256 values of a byte, each of the 94 characters comes out exactly twice: no bias.
    #[test]
    fn pick_is_unbiased() {
        let mut n = [0u32; 256];
        for c in (0..=255).filter_map(pick) {
            n[usize::from(c)] += 1;
        }
        for c in 0..=255u8 {
            assert_eq!(n[usize::from(c)], if c.is_ascii_graphic() { 2 } else { 0 }, "{c:#04x}");
        }
    }

    /// The real draw: form, all different, and every character seen about as often (6 × 4000 draws, 255 expected each).
    #[test]
    fn draw_form_and_distribution() {
        let mut n = [0u32; 256];
        let mut seen = std::collections::HashSet::new();
        for _ in 0..4000 {
            let p = draw().unwrap();
            assert!(sep_proto::sks_keybag::check_native_passcode(&p).is_ok());
            p.iter().for_each(|c| n[usize::from(*c)] += 1);
            seen.insert(p.to_vec());
        }
        assert!(seen.len() >= 3999, "{} tirages différents", seen.len());
        assert!((b'!'..=b'~').all(|c| (130..380).contains(&n[usize::from(c)])), "{:?}", &n[33..127]);
    }
}
