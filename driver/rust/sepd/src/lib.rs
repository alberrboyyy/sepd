//! sepd: policy and store of the xART endpoint (EP 0x13) for `sep_native`. The kernel holds neither: it hands each
//! SEP request (with its copy of buffer B) to this daemon and sends a reply only after checking it with
//! `sep_proto::xart_gate::check_reply`.
//!
//! Policy = `docs/xart_native_policy.md` (authoritative), as run on hardware by `pending/sep_native_persist.sh`:
//! - 0x0e fw-boot      -> ACK, A empty, DATA=0x100
//! - 0x13 OS UUID      -> 16 bytes of UUID in A (UUID from a config file; no file = the daemon refuses to start)
//! - 0x00 FETCH master -> in store: A = 0x11 zeros + payload; else ABSENT = 0x11 zeros (length 0x11)
//! - 0x05 FETCH locker -> UUID read in B; in store (`locker_<uuid>.bin`): served as is; else ABSENT (length 0)
//! - 0x07 absent (SEP) -> ACK, DATA & 0xFFFFFF00 re-emitted (macOS 39/39; DATA is 0 except at the end of the login burst)
//! - 0x1d EP announce  -> ACK TYPE 0x16, DATA & 0xFFFFFF00
//! - 0x01 SAVE master  -> B persisted (`master_1.bin` USER / `master_2.bin` SEP) BEFORE the ACK is returned
//! - 0x06 SAVE locker  -> B persisted (`locker_save_<uuid>.bin`, UUID = B[0..16], verified J3) BEFORE the ACK, and
//!   served back VERBATIM on a later FETCH 0x05 with that UUID (c9, 2026-11-22: on a chained boot, sbio stays unarmed
//!   if lockers are ABSENT; serving form = hypothesis to confirm on hardware)
//!   DEFAULT since 2026-11-23 (`strip_locker_uuid`, VERIFIED n=2, J7b): a locker learnt from a SAVE is served as
//!   B[16..], i.e. WITHOUT its leading UUID; served verbatim (J3b/J3d/J7a) it had the effect of ABSENT. A stored blob
//!   that does not start with the requested UUID = error (fail-closed). `--locker-verbatim` restores the old form.
//!   A SAVE locker whose UUID also exists as `locker_<uuid>.bin` (vault-format store taken from macOS) SUPERSEDES it:
//!   the old file is renamed `locker_<uuid>.bin.avant-save` (not loaded any more), else the stale locker would win at
//!   the next start of the daemon (mk27).
//! - anything else     -> error: the daemon stops WITHOUT replying (fail-closed).
//! Every persisted SAVE is logged with its file name and the sha256 of the bytes written (never the bytes).
//!
//! Two kinds of store, chosen by the directory itself:
//! - no `journal` file: the "copy per run" store of the mk27/mk28 scripts (`state/store-linux-*`), handled exactly as
//!   before (`write_atomic` of the SAVE before the ACK, `.avant-save` for a superseded vault locker);
//! - a `journal` file: the persistent epoch store (`epoch.rs`, `docs/store_persistant.md`): intent journaled, new
//!   content in `<file>.next` before the ACK, switch (`Daemon::commit`) once the reply is in the kernel.
pub mod enroll;
pub mod epoch;
pub mod serve;
pub mod stop;
pub mod x2;
pub mod x2b;
pub mod x2c;

use sep_proto::word::Word;
use sep_proto::xart::*;
use sep_proto::xart_gate::{self, check_reply, declen, MASTER_PREFIX, MAX_SAVES, RESP_ANNOUNCE, RESP_DONE, UUID_LEN};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub const DEFAULT_STORE: &str = "/var/lib/sepd";
pub const DEFAULT_UUID_FILE: &str = "/etc/sepd/os_uuid";
pub const DEFAULT_DEV: &str = "/dev/sep_native";

/// Master type stored for a selector (script: `2 if sel & 1 else 1`; 1 = USER-xART, 2 = SEP-xART).
pub const fn master_type(sel: u8) -> u8 {
    if sel & 1 != 0 { T_SEP_MASTER } else { T_USER_MASTER }
}

/// Parses an OS UUID: 32 hex digits, dashes and surrounding whitespace allowed.
pub fn parse_uuid(s: &str) -> Result<[u8; UUID_LEN], String> {
    let h: String = s.trim().chars().filter(|&c| c != '-').collect();
    if h.len() != 2 * UUID_LEN || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("OS UUID: 32 hex digits expected, got {:?}", s.trim()));
    }
    let mut u = [0u8; UUID_LEN];
    for (i, b) in u.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(u)
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(crate) fn sha256_hex(b: &[u8]) -> String {
    let mut h = sep_proto::hash::Sha256::new();
    h.update(b);
    hex(&h.finalize())
}

/// tmp file + fsync + rename + fsync of the directory: the blob is durable before the function returns.
pub fn write_atomic(dir: &Path, name: &str, data: &[u8]) -> io::Result<()> {
    let tmp = dir.join(format!(".{name}.tmp"));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dir.join(name))?;
    File::open(dir)?.sync_all()
}

/// The persistent xART store of Linux (a directory).
#[derive(Debug, Default)]
pub struct Store {
    pub dir: PathBuf,
    /// type (1 USER / 2 SEP) -> payload served after the 0x11-byte prefix.
    pub masters: BTreeMap<u8, Vec<u8>>,
    /// UUID -> bytes for a locker FETCH (`locker_<uuid>.bin`: served as is; learnt from a SAVE: see `saved`).
    pub lockers: BTreeMap<[u8; UUID_LEN], Vec<u8>>,
    /// UUIDs whose bytes are the B of a SAVE (UUID-prefixed): served as B[16..] unless `--locker-verbatim`.
    pub saved: std::collections::BTreeSet<[u8; UUID_LEN]>,
    /// Some = persistent epoch store (the directory holds a `journal`); None = historic copy-per-run store.
    pub epoch: Option<epoch::Epoch>,
}

impl Store {
    pub fn load(dir: &Path) -> io::Result<Store> {
        fs::create_dir_all(dir)?;
        // Epoch store: journal checked, a cut SAVE resolved, files checked BEFORE they are read (fail-closed).
        let epoch = if epoch::is_epoch(dir) { Some(epoch::Epoch::open(dir).map_err(io::Error::other)?) } else { None };
        let mut st = Store { dir: dir.to_path_buf(), epoch, ..Default::default() };
        for e in fs::read_dir(dir)? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(t) = name.strip_prefix("master_").and_then(|r| r.strip_suffix(".bin")) {
                if let Ok(t @ (T_USER_MASTER | T_SEP_MASTER)) = t.parse::<u8>() {
                    st.masters.insert(t, fs::read(e.path())?);
                }
            } else if let Some(u) = name.strip_prefix("locker_save_").and_then(|r| r.strip_suffix(".bin")) {
                // B of a locker SAVE, served back verbatim (c9 2026-11-22, after J3: sbio stays unarmed when
                // lockers are answered ABSENT on a chained boot). An explicit `locker_<uuid>.bin` wins.
                if let Ok(u) = parse_uuid(u) {
                    let blob = fs::read(e.path())?;
                    if let std::collections::btree_map::Entry::Vacant(v) = st.lockers.entry(u) {
                        v.insert(blob);
                        st.saved.insert(u);
                    }
                }
            } else if let Some(u) = name.strip_prefix("locker_").and_then(|r| r.strip_suffix(".bin")) {
                if let Ok(u) = parse_uuid(u) {
                    st.lockers.insert(u, fs::read(e.path())?);
                    st.saved.remove(&u);
                }
            }
        }
        Ok(st)
    }

    fn put_master(&mut self, t: u8, blob: &[u8]) -> io::Result<()> {
        write_atomic(&self.dir, &format!("master_{t}.bin"), blob)?;
        self.masters.insert(t, blob.to_vec());
        Ok(())
    }

    /// Persists the B of a locker SAVE. Returns true if a vault-format `locker_<uuid>.bin` was superseded (renamed
    /// `locker_<uuid>.bin.avant-save`, which `load` ignores): without that, the old locker would be served again
    /// after a restart (an explicit `locker_<uuid>.bin` wins over `locker_save_<uuid>.bin` in `load`).
    fn put_locker_save(&self, uuid: &[u8], blob: &[u8]) -> io::Result<bool> {
        write_atomic(&self.dir, &format!("locker_save_{}.bin", hex(uuid)), blob)?;
        let old = self.dir.join(format!("locker_{}.bin", hex(uuid)));
        if !old.exists() {
            return Ok(false);
        }
        fs::rename(&old, self.dir.join(format!("locker_{}.bin.avant-save", hex(uuid))))?;
        File::open(&self.dir)?.sync_all()?;
        Ok(true)
    }
}

/// A reply: mailbox word (EP 0x13, TAG of the request) and the bytes the kernel puts in A.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub w: Word,
    pub a: Vec<u8>,
    /// Human summary for the log.
    pub what: String,
}

pub struct Daemon {
    pub store: Store,
    pub os_uuid: [u8; UUID_LEN],
    pub nsave: u32,
    /// Serve a locker FETCH as B[16..] of its SAVE (UUID stripped; default, verified J7b n=2) instead of verbatim.
    pub strip_locker_uuid: bool,
    /// Plafond de SAVE côté démon (défaut MAX_SAVES = 48, runs d'expérience). mk31 : `sepd serve` le lève (None) — le
    /// budget vivant du noyau (8 + 4 par passe ouverte) fait foi.
    pub max_saves: Option<u32>,
}

impl Daemon {
    pub fn new(store: Store, os_uuid: [u8; UUID_LEN]) -> Self {
        Daemon { store, os_uuid, nsave: 0, strip_locker_uuid: true, max_saves: Some(MAX_SAVES) }
    }

    /// Reply to the SEP request `req` (`b` = copy of buffer B made by the kernel). For a SAVE the blob is durable
    /// on disk when this returns Ok. Err = stop without replying.
    pub fn answer(&mut self, req: &Word, b: &[u8]) -> Result<Reply, String> {
        let sel = selector(req.data);
        let w = |ty, param, data| Word::new(req.ep, req.tag, ty, param, data);
        let ack = req.data & xart_gate::ACK_MASK;
        let r = match req.ty {
            OP_FWBOOT => Reply { w: w(RESP_DONE, 0, xart_gate::FWBOOT_ACK_DATA), a: vec![], what: "fw-boot ack".into() },
            OP_OSUUID => Reply { w: w(RESP_DONE, 0, 0), a: self.os_uuid.to_vec(), what: format!("OS UUID {}", hex(&self.os_uuid)) },
            OP_FETCH_MASTER => {
                let t = master_type(sel);
                let mut a = vec![0u8; MASTER_PREFIX];
                let what = match self.store.masters.get(&t) {
                    Some(p) => {
                        a.extend_from_slice(p);
                        format!("master t{t} SERVED ({} o)", a.len())
                    }
                    None => format!("master t{t} ABSENT"),
                };
                let (p, d) = encode_fetch_len(a.len(), sel).map_err(|e| e.to_string())?;
                Reply { w: w(RESP_DONE, p, d), a, what }
            }
            OP_FETCH_GL => {
                let uuid: [u8; UUID_LEN] = b.try_into().map_err(|_| format!("FETCH locker: B = {} o, 16 expected", b.len()))?;
                let (a, what) = match self.store.lockers.get(&uuid) {
                    Some(p) if self.strip_locker_uuid && self.store.saved.contains(&uuid) => {
                        if p.len() <= UUID_LEN || p[..UUID_LEN] != uuid {
                            return Err(format!("FETCH locker {}: stored blob does not start with its UUID", hex(&uuid)));
                        }
                        let a = p[UUID_LEN..].to_vec();
                        let what = format!("locker {} SERVED WITHOUT UUID ({} o of {})", hex(&uuid), a.len(), p.len());
                        (a, what)
                    }
                    Some(p) => (p.clone(), format!("locker {} SERVED ({} o)", hex(&uuid), p.len())),
                    None => (vec![], format!("locker {} ABSENT", hex(&uuid))),
                };
                let (p, d) = encode_fetch_len(a.len(), sel).map_err(|e| e.to_string())?;
                Reply { w: w(RESP_DONE, p, d), a, what }
            }
            OP_ABSENT => Reply { w: w(RESP_DONE, 0, ack), a: vec![], what: format!("absent (SEP) ack, selector {sel:#04x}") },
            OP_EP_ANNOUNCE => {
                let mut name: String = [16, 8, 0].iter().map(|s| ((req.data >> s) as u8) as char).collect();
                name.push(req.param as char);
                Reply { w: w(RESP_ANNOUNCE, 0, ack), a: vec![], what: format!("announce '{name}' ack") }
            }
            OP_SAVE_XART | OP_SAVE_LOCKER => {
                if let Some(max) = self.max_saves.filter(|&m| self.nsave >= m) {
                    return Err(format!("SAVE budget reached ({max}) without stabilisation"));
                }
                if b.len() != declen(req) {
                    return Err(format!("SAVE: B = {} o, length {} announced", b.len(), declen(req)));
                }
                let what = if let Some(ep) = self.store.epoch.as_mut() {
                    // epoch store: steps 1-2 here (intent, `.next`); the switch is `commit`, after the reply
                    let (file, sup) = if req.ty == OP_SAVE_XART {
                        (format!("master_{}.bin", master_type(sel)), None)
                    } else {
                        let u = hex(b.get(..UUID_LEN).ok_or("SAVE locker: B shorter than a UUID")?);
                        let vault = format!("locker_{u}.bin");
                        (format!("locker_save_{u}.bin"), self.store.dir.join(&vault).exists().then_some(vault))
                    };
                    let r = ep.stage(req.ty, sel, &file, sup, b)?;
                    format!("SAVE PERSISTED ({} o) file {file}.next rank {} sha256 {}", b.len(), r.rank, r.after)
                } else if req.ty == OP_SAVE_XART {
                    let t = master_type(sel);
                    self.store.put_master(t, b).map_err(|e| format!("SAVE master: {e}"))?;
                    format!("SAVE master t{t} PERSISTED ({} o) file master_{t}.bin sha256 {}", b.len(), sha256_hex(b))
                } else {
                    let uuid = b.get(..UUID_LEN).ok_or("SAVE locker: B shorter than a UUID")?;
                    let superseded = self.store.put_locker_save(uuid, b).map_err(|e| format!("SAVE locker: {e}"))?;
                    if let Ok(k) = <[u8; UUID_LEN]>::try_from(uuid) {
                        self.store.lockers.insert(k, b.to_vec());
                        self.store.saved.insert(k);
                    }
                    format!(
                        "SAVE locker {} PERSISTED ({} o, served {} on FETCH{}) file locker_save_{}.bin sha256 {}",
                        hex(uuid),
                        b.len(),
                        if self.strip_locker_uuid { "without UUID" } else { "verbatim" },
                        if superseded { ", locker_<uuid>.bin superseded -> .avant-save" } else { "" },
                        hex(uuid),
                        sha256_hex(b)
                    )
                };
                self.nsave += 1;
                Reply { w: w(RESP_DONE, 0, ack), a: vec![], what: match self.max_saves {
                    Some(m) => format!("{what} [SAVE #{}/{m}]", self.nsave),
                    None => format!("{what} [SAVE #{}]", self.nsave),
                } }
            }
            t => return Err(format!("unknown 0x13 request TYPE {t:#04x}")),
        };
        // Same gate as the kernel: a reply the kernel would refuse is a daemon bug, caught here first.
        check_reply(req, &r.w, &r.a, true).map_err(|e| format!("reply refused by the gate: {e}"))?;
        Ok(r)
    }

    /// To call once the reply of `answer` is in the kernel (the ACK leaves). Epoch store: switches the staged SAVE
    /// (old -> `prev/`, `.next` -> current, journal `acked`) and updates what is served; returns a log line.
    /// Copy-per-run store: nothing to do (the SAVE was already written in place by `answer`), returns None.
    pub fn commit(&mut self) -> Result<Option<String>, String> {
        let Some(ep) = self.store.epoch.as_mut() else { return Ok(None) };
        let Some((r, b)) = ep.commit()? else { return Ok(None) };
        if r.ty == OP_SAVE_XART {
            self.store.masters.insert(master_type(r.sel), b);
        } else if let Ok(k) = <[u8; UUID_LEN]>::try_from(&b[..UUID_LEN]) {
            self.store.lockers.insert(k, b);
            self.store.saved.insert(k);
        }
        Ok(Some(format!("SAVE rank {} switched: {} current{}", r.rank, r.file, if r.sup.is_some() { ", vault locker -> prev/" } else { "" })))
    }
}
