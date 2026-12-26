//! X2-A (`docs/x2_refkey_protocol.md` §6 and §11): `sepd x2a creer|relire`, kernel allow_sks=35. NEVER PLAYED ON HARDWARE.
//!
//! `/var/lib/sepd-x2` (root 0700, files 0600, each created with O_EXCL + fsync, never overwritten nor removed here):
//!   rk-1000.bin   the key blob returned by `oc` (wrapped by the SEP)
//!   enc-1000.bin  the encrypted data returned by `oe` (the clear is the public constant `REFKEY_TEST_DATA`)
//!   MANIFEST      written LAST: sha256 of both files and of the keybag they belong to
//! `creer` plays `oc`, `oe`, `od` and writes the files only when the three frames are accepted; `relire` (after a reboot)
//! plays `od` alone on the two files. Nothing of these bytes is ever logged.
use crate::enroll::UID;
use crate::sha256_hex;
use sep_proto::sks_ipc::cdhash_no_process;
use sep_proto::sks_keybag::KeybagFields;
use sep_proto::sks_refkey::{encode_create, encode_decrypt, encode_encrypt, RefkeyAcl, RefkeyBlob, RefkeyEnc, RefkeyFrame};
use sep_proto::x2a_gate::{X2aRec, X2aVerdict, X2A_REC_MAX};
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

pub const DIR: &str = "/var/lib/sepd-x2";
pub const DEV: &str = "/dev/sep_x2";
pub const RK: &str = "rk-1000.bin";
pub const ENC: &str = "enc-1000.bin";
pub const MANIFEST: &str = "MANIFEST";
const HEAD: &str = "sepd-x2 v1 uid 1000";
/// u64 @0x58 of the keybag chain (`sks_setenv --native-chain`); the kernel refuses any other value.
const SESSION: u64 = 1;
const ECANCELED: i32 = 125;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Creer,
    Relire,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "creer" => Some(Mode::Creer),
            "relire" => Some(Mode::Relire),
            _ => None,
        }
    }
}

/// The key and the encrypted data kept between the two runs. No Debug: never printed.
pub struct Saved {
    pub rk: RefkeyBlob,
    pub enc: RefkeyEnc,
}

/// How the frames ended. The exit codes of `sepd x2a`, read by `pending/x2a_refkey.sh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// Every frame accepted (0).
    Ok,
    /// The SEP answered, and not what was hoped for: a result (10).
    Negative(String),
    /// Proves nothing (11).
    Inconclusive(String),
    /// Stopped on our side, the frame was not sent (1).
    NotSent(String),
}

impl End {
    pub fn code(&self) -> i32 {
        match self {
            End::Ok => 0,
            End::NotSent(_) => 1,
            End::Negative(_) => 10,
            End::Inconclusive(_) => 11,
        }
    }
    pub fn line(&self) -> String {
        match self {
            End::Ok => "RÉUSSI : toutes les trames acceptées".into(),
            End::Negative(s) => format!("REFUS DU SEP : {s}"),
            End::Inconclusive(s) => format!("NON CONCLUANT : {s}"),
            End::NotSent(s) => format!("ARRÊT avant envoi : {s}"),
        }
    }
}

fn at(p: &Path) -> impl Fn(std::io::Error) -> String + '_ {
    move |e| format!("{}: {e}", p.display())
}

fn private(p: &Path, dir: bool) -> Result<(), String> {
    let md = std::fs::symlink_metadata(p).map_err(at(p))?;
    // SAFETY: geteuid has no precondition and cannot fail.
    let me = unsafe { geteuid() };
    if md.is_dir() != dir || md.is_symlink() || md.uid() != me || md.permissions().mode() & 0o077 != 0 {
        return Err(format!("{} : {} attendu", p.display(), if dir { "dossier privé (root 0700)" } else { "fichier privé (root 0600)" }));
    }
    Ok(())
}

/// `creer`, before any device: the directory exists (created 0700), is private and EMPTY.
pub fn prepare(dir: &Path) -> Result<(), String> {
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(at(dir)(e)),
        _ => {}
    }
    private(dir, true)?;
    if std::fs::read_dir(dir).map_err(at(dir))?.next().is_some() {
        return Err(format!("{} n'est pas vide : rien n'est écrasé ; le déplacer à la main avant un nouveau « creer »", dir.display()));
    }
    Ok(())
}

fn manifest(rk: &[u8], enc: &[u8], keybag: &[u8]) -> String {
    format!("{HEAD}\nkeybag {}\n{}  {RK}\n{}  {ENC}\n", sha256_hex(keybag), sha256_hex(rk), sha256_hex(enc))
}

fn write_new(dir: &Path, name: &str, data: &[u8]) -> Result<(), String> {
    let p = dir.join(name);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&p).map_err(at(&p))?;
    f.write_all(data).and_then(|()| f.sync_all()).map_err(at(&p))?;
    File::open(dir).and_then(|d| d.sync_all()).map_err(at(dir))
}

/// `creer`, once the three frames are accepted. To call in a `stop::section()`.
pub fn save(dir: &Path, s: &Saved, keybag: &[u8]) -> Result<(), String> {
    write_new(dir, RK, s.rk.as_bytes())?;
    write_new(dir, ENC, s.enc.as_bytes())?;
    write_new(dir, MANIFEST, manifest(s.rk.as_bytes(), s.enc.as_bytes(), keybag).as_bytes())
}

/// `relire`, before any device: private files, equal to the MANIFEST, made with the keybag of the current enrolment.
pub fn load(dir: &Path, keybag: &[u8]) -> Result<Saved, String> {
    private(dir, true)?;
    let read = |n: &str| {
        let p = dir.join(n);
        private(&p, false)?;
        std::fs::read(&p).map_err(at(&p))
    };
    let (rk, enc, m) = (read(RK)?, read(ENC)?, read(MANIFEST)?);
    if m != manifest(&rk, &enc, keybag).as_bytes() {
        return Err(format!("{} : fichiers ou keybag différents de ceux de « creer » : rien envoyé", dir.join(MANIFEST).display()));
    }
    Ok(Saved {
        rk: RefkeyBlob::parse(&rk).map_err(|e| format!("{RK} : {e}"))?,
        enc: RefkeyEnc::parse(&enc).map_err(|e| format!("{ENC} : {e}"))?,
    })
}

/// One frame, played to its end by the kernel; returns its record.
pub trait Sep {
    fn frame(&mut self, req: &[u8]) -> std::io::Result<Vec<u8>>;
}

/// `/dev/sep_x2`.
pub struct Dev(pub File);
impl Sep for Dev {
    fn frame(&mut self, req: &[u8]) -> std::io::Result<Vec<u8>> {
        // One write = one frame, never cut nor repeated.
        if self.0.write(req)? != req.len() {
            return Err(std::io::Error::other("écriture partielle"));
        }
        let mut b = vec![0u8; X2A_REC_MAX];
        let n = self.0.read(&mut b)?;
        b.truncate(n);
        Ok(b)
    }
}

/// Sends the frame `step`; its payload if it was accepted, else the end of the run.
fn play(sep: &mut dyn Sep, step: u8, name: &str, frame: sep_proto::Result<RefkeyFrame>, log: &mut dyn FnMut(&str)) -> Result<Vec<u8>, End> {
    let frame = frame.map_err(|e| End::NotSent(format!("{name} : trame non construite ({e})")))?;
    let b = sep.frame(frame.as_bytes()).map_err(|e| match e.raw_os_error() {
        Some(ECANCELED) => End::Inconclusive(format!("SAVE xART avant {name}, trame non envoyée")),
        _ => End::NotSent(format!("{name} : {e} (raison dans dmesg)")),
    })?;
    let (r, payload) = X2aRec::decode(&b).map_err(|e| End::Inconclusive(format!("{name} : résultat du noyau illisible ({e})")))?;
    log(&format!("X2-A #{} {name} : {:?}, TYPE {:#04x}, détail {:#x}, {} o", r.step, r.verdict, r.txn, r.detail, r.len));
    if r.step != step {
        return Err(End::Inconclusive(format!("{name} : résultat d'une autre trame")));
    }
    match r.verdict {
        X2aVerdict::Accepted => Ok(payload.to_vec()),
        X2aVerdict::ClearDiffers => Err(End::Negative(format!("{name} : clair DIFFÉRENT de la donnée de test (anomalie grave)"))),
        X2aVerdict::RefusedParam => Err(End::Negative(format!("{name} : PARAM {}", r.detail as i32))),
        X2aVerdict::RefusedState => Err(End::Negative(format!("{name} : état {:#x}", r.detail))),
        X2aVerdict::Save => Err(End::Inconclusive(format!("{name} : {} SAVE xART pendant l'essai", r.detail))),
        X2aVerdict::Malformed | X2aVerdict::Silence | X2aVerdict::Interrupted => Err(End::Inconclusive(format!("{name} : {:?}", r.verdict))),
    }
}

fn fields(ts_us: u64) -> KeybagFields {
    // As sks_setenv in the login chain: unique id 0, no process behind the request.
    KeybagFields { ts_us, uniqueid: 0, uid: UID, cdhash: cdhash_no_process(0) }
}

/// `creer`: `oc`, `oe`, `od`. Some(files to keep) only when the three are accepted.
pub fn create(sep: &mut dyn Sep, now_us: &mut dyn FnMut() -> u64, log: &mut dyn FnMut(&str)) -> (End, Option<Saved>) {
    let mut run = || -> Result<Saved, End> {
        let bad = |n: &str, e| End::Inconclusive(format!("{n} : octets rendus illisibles ({e})"));
        let b = play(sep, 0, "oc", encode_create(&fields(now_us()), SESSION, &None, &RefkeyAcl::Open), log)?;
        let rk = RefkeyBlob::parse(&b).map_err(|e| bad("oc", e))?;
        let b = play(sep, 1, "oe", encode_encrypt(&fields(now_us()), SESSION, &None, &rk), log)?;
        let enc = RefkeyEnc::parse(&b).map_err(|e| bad("oe", e))?;
        play(sep, 2, "od", encode_decrypt(&fields(now_us()), SESSION, &None, &rk, &enc), log)?;
        Ok(Saved { rk, enc })
    };
    match run() {
        Ok(s) => (End::Ok, Some(s)),
        Err(e) => (e, None),
    }
}

/// `relire`: `od` alone.
pub fn reread(sep: &mut dyn Sep, s: &Saved, now_us: &mut dyn FnMut() -> u64, log: &mut dyn FnMut(&str)) -> End {
    match play(sep, 0, "od", encode_decrypt(&fields(now_us()), SESSION, &None, &s.rk, &s.enc), log) {
        Ok(_) => End::Ok,
        Err(e) => e,
    }
}

#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

/// CLOCK_MONOTONIC in µs, the clock of the frames of `sks_setenv`.
pub fn monotonic_us() -> u64 {
    let mut t = Timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `t` is a valid, writable timespec (64-bit Linux). CLOCK_MONOTONIC (1) always exists.
    unsafe { clock_gettime(1, &mut t) };
    t.tv_sec as u64 * 1_000_000 + t.tv_nsec as u64 / 1000
}

extern "C" {
    fn geteuid() -> u32;
    fn clock_gettime(clk: i32, ts: *mut Timespec) -> i32;
}
