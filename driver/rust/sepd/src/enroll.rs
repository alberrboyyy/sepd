//! J42 — the persistent native enrolment of `sepd` (`docs/native_enroll_j42.md`, `docs/sepd_serve.md` §10).
//!
//! `/var/lib/sepd-enroll` (root 0700, files 0600, written tmp + fsync + rename + fsync of the directory):
//!   keybag-1000.bin        blob of copy_keybag (written by `sks_setenv --keybag-out` during `sepd enroll`)
//!   catacomb_uid_1000.bin  export 0x6c of the uid (written BEFORE its 0x37)
//!   catacomb_uid_none.bin  export 0x6c of the system catacomb (written BEFORE its 0x37, which makes the SEP seal it)
//!   MANIFEST               written LAST, only when the finalisation and the HRLB are complete: sha256 of each file
//! The HRLB of the 0x70 lives in the epoch store (`hrlb.bin`, one per device), as in mk30.
//! No MANIFEST = no enrolment: `sepd serve` refuses, `sepd enroll` may run again (the unfinished files go to `prev/`). A MANIFEST = enrolled: `sepd enroll`
//! refuses (moving the directory aside is a human decision). Nothing here is ever logged beyond lengths and sha256/8.
use sep_proto::hash::sha256;
use sep_proto::sbio_gate;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const ENROLL_DIR: &str = "/var/lib/sepd-enroll";
pub const PASSCODE_FILE: &str = "/etc/sepd/passcode";
/// The native uid (keybag, catacomb, match). Same value as the kernel (`sbio_gate::J36_ENROLL_UID`).
pub const UID: u32 = sbio_gate::J36_ENROLL_UID;
pub const KEYBAG: &str = "keybag-1000.bin";
pub const CAT_USER: &str = "catacomb_uid_1000.bin";
pub const CAT_SYSTEM: &str = "catacomb_uid_none.bin";
pub const MANIFEST: &str = "MANIFEST";
pub const FILES: [&str; 3] = [KEYBAG, CAT_USER, CAT_SYSTEM];
const MANIFEST_HEAD: &str = "sepd-enroll v1 uid 1000";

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
    let left: Vec<&str> = FILES.iter().copied().filter(|n| dir.join(n).exists()).collect();
    if left.is_empty() {
        return Ok(());
    }
    let prev = dir.join(PREV);
    if !prev.exists() {
        std::fs::DirBuilder::new().mode(0o700).create(&prev).map_err(|e| format!("{}: {e}", prev.display()))?;
    }
    for n in FILES {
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

fn manifest_text(dir: &Path, generation: u64) -> Result<String, String> {
    let mut s = format!("{MANIFEST_HEAD}\nepoch_generation {generation}\n");
    for n in FILES {
        let b = std::fs::read(dir.join(n)).map_err(|e| format!("{}: {e}", dir.join(n).display()))?;
        s.push_str(&format!("{}  {n}\n", hex(&sha256(&b))));
    }
    Ok(s)
}

/// `sepd enroll`, LAST step: the MANIFEST (sha256 of the 3 files, epoch generation at that moment).
pub fn write_manifest(dir: &Path, generation: u64) -> Result<String, String> {
    let t = manifest_text(dir, generation)?;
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
    if m.lines().next() != Some(MANIFEST_HEAD) || manifest_text(dir, generation)? != m {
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
    Ok(Enrolled { keybag: dir.join(KEYBAG), imports: vec![sys, user], generation })
}

/// The native passcode file: regular file, owned by the running user (root in service), no access for group/others,
/// 6 printable ASCII bytes (trailing newline allowed). Absent = unavailable. The value is never part of an error.
pub fn load_passcode(path: &Path) -> Result<Vec<u8>, String> {
    let md = std::fs::metadata(path).map_err(|e| format!("{} : {e} (passcode indisponible)", path.display()))?;
    // SAFETY: geteuid has no precondition and cannot fail.
    let me = unsafe { geteuid() };
    if !md.is_file() || md.uid() != me || md.permissions().mode() & 0o077 != 0 {
        return Err(format!("{} : fichier privé du propriétaire du service attendu (0600)", path.display()));
    }
    let mut b = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    while b.last().is_some_and(|c| *c == b'\n' || *c == b'\r') {
        b.pop();
    }
    sep_proto::sks_keybag::check_native_passcode(&b).map_err(|e| format!("{} : forme refusée ({e})", path.display()))?;
    Ok(b)
}

extern "C" {
    fn geteuid() -> u32;
}
