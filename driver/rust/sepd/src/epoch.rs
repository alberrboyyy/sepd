//! Persistent xART store ("epoch"): ONE directory that advances SAVE after SAVE, for the future daemon. Design and
//! test plan: `docs/store_persistant.md`. A directory is an epoch store iff it holds a `journal` file; any other
//! directory is the historic "copy per run" store of the mk27/mk28 scripts, handled by `lib.rs` exactly as before.
//!
//! Layout (one directory):
//!   master_<t>.bin locker_<uuid>.bin locker_save_<uuid>.bin os_uuid   served files, same names as `store-linux-*`
//!   prev/<name>        previous generation of each served file replaced by a SAVE
//!   <name>.next        new content of a SAVE not switched yet (exists only between "intent" and "acked")
//!   journal            one line per SAVE event (intent, then acked / old / aborted); rank 0 = `init` lines
//!   recovery           one line per start that served the OLD candidate of an unresolved SAVE
//!   hrlb.bin hrlb.prev.bin   HRLB (0x70 result, served at the next 0x71), current and previous
//!
//! Protocol of one SAVE (`stage` then, once the reply is in the kernel, `commit`):
//! 1. journal `intent` (fsync);
//! 2. `<name>.next` written (tmp + fsync + rename + fsync dir);
//! 3. reply handed to the kernel (the ACK leaves);
//! 4. old -> `prev/`, `.next` -> current, superseded vault locker -> `prev/`, journal `acked` (fsync).
//!
//! On start (`open`): an `intent` without its end = two candidates; the old one is served (the only path seen on
//! hardware), the new one is kept as `.next`, the choice goes to `recovery`.
use crate::{sha256_hex, write_atomic};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub const JOURNAL: &str = "journal";
pub const RECOVERY: &str = "recovery";
pub const PREV: &str = "prev";
pub const HRLB: &str = "hrlb.bin";
pub const HRLB_PREV: &str = "hrlb.prev.bin";
pub const OS_UUID: &str = "os_uuid";

/// Steps of `Epoch::commit_steps` (a smaller value stops there: used by the tests to simulate a cut).
pub const STEP_PREV: u8 = 1;
pub const STEP_SWITCH: u8 = 2;
pub const STEP_SUPER: u8 = 3;
pub const STEP_ALL: u8 = 4;

pub fn is_epoch(dir: &Path) -> bool {
    dir.join(JOURNAL).is_file()
}

/// A file served to the SEP (the same filter as `manifest()` of `sep-touchid-boot.sh`: `master_*.bin`, `locker_*.bin`).
pub fn is_served(name: &str) -> bool {
    (name.starts_with("master_") || name.starts_with("locker_")) && name.ends_with(".bin")
}

fn next_name(file: &str) -> String {
    format!("{file}.next")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Init,
    Intent,
    Acked,
    Old,
    Aborted,
}

impl Phase {
    fn as_str(self) -> &'static str {
        match self {
            Phase::Init => "init",
            Phase::Intent => "intent",
            Phase::Acked => "acked",
            Phase::Old => "old",
            Phase::Aborted => "aborted",
        }
    }
    fn parse(s: &str) -> Option<Phase> {
        Some(match s {
            "init" => Phase::Init,
            "intent" => Phase::Intent,
            "acked" => Phase::Acked,
            "old" => Phase::Old,
            "aborted" => Phase::Aborted,
            _ => return None,
        })
    }
}

/// One journal line. `before`/`after` = sha256 of the file before/after the SAVE (`None` = absent);
/// `sup` = vault locker (`locker_<uuid>.bin`) superseded by a locker SAVE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rec {
    pub rank: u64,
    pub phase: Phase,
    pub ty: u8,
    pub sel: u8,
    pub len: usize,
    pub file: String,
    pub before: Option<String>,
    pub after: String,
    pub sup: Option<String>,
}

fn opt(s: &Option<String>) -> &str {
    s.as_deref().unwrap_or("-")
}

impl Rec {
    pub fn line(&self) -> String {
        format!(
            "rank={} phase={} type={:#04x} sel={:#04x} len={} file={} before={} after={} super={}",
            self.rank,
            self.phase.as_str(),
            self.ty,
            self.sel,
            self.len,
            self.file,
            opt(&self.before),
            self.after,
            opt(&self.sup)
        )
    }

    pub fn parse(l: &str) -> Result<Rec, String> {
        let kv: BTreeMap<&str, &str> = l.split_whitespace().filter_map(|t| t.split_once('=')).collect();
        let get = |k: &str| kv.get(k).copied().ok_or_else(|| format!("journal: `{k}` missing in {l:?}"));
        let num = |k: &str| -> Result<u8, String> {
            let v = get(k)?;
            u8::from_str_radix(v.trim_start_matches("0x"), 16).map_err(|_| format!("journal: bad {k} in {l:?}"))
        };
        let dash = |v: &str| (v != "-").then(|| v.to_string());
        if kv.len() != 9 {
            return Err(format!("journal: 9 fields expected in {l:?}"));
        }
        Ok(Rec {
            rank: get("rank")?.parse().map_err(|_| format!("journal: bad rank in {l:?}"))?,
            phase: Phase::parse(get("phase")?).ok_or_else(|| format!("journal: bad phase in {l:?}"))?,
            ty: num("type")?,
            sel: num("sel")?,
            len: get("len")?.parse().map_err(|_| format!("journal: bad len in {l:?}"))?,
            file: get("file")?.to_string(),
            before: dash(get("before")?),
            after: get("after")?.to_string(),
            sup: dash(get("super")?),
        })
    }

    fn with(&self, phase: Phase) -> Rec {
        Rec { phase, ..self.clone() }
    }
}

fn sha_file(p: &Path) -> io::Result<Option<String>> {
    match fs::read(p) {
        Ok(b) => Ok(Some(sha256_hex(&b))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn sync_dir(d: &Path) -> io::Result<()> {
    File::open(d)?.sync_all()
}

fn append_line(dir: &Path, name: &str, line: &str) -> io::Result<()> {
    let mut f = OpenOptions::new().create(true).append(true).open(dir.join(name))?;
    writeln!(f, "{line}")?;
    f.sync_data()
}

fn read_journal(dir: &Path) -> Result<Vec<Rec>, String> {
    let s = fs::read_to_string(dir.join(JOURNAL)).map_err(|e| format!("journal: {e}"))?;
    s.lines().filter(|l| !l.trim().is_empty()).map(Rec::parse).collect()
}

/// What the journal says: expected sha256 of every served file (+ `os_uuid`), the SAVE left open, the last rank.
#[derive(Debug, Default)]
pub struct Replay {
    pub expected: BTreeMap<String, String>,
    pub open: Option<Rec>,
    pub rank: u64,
    pub generation: u64,
}

pub fn replay(recs: &[Rec]) -> Result<Replay, String> {
    let mut r = Replay::default();
    for x in recs {
        match x.phase {
            Phase::Init => {
                if x.rank != 0 || r.rank != 0 {
                    return Err(format!("journal: init line after a SAVE: {}", x.line()));
                }
                r.expected.insert(x.file.clone(), x.after.clone());
            }
            Phase::Intent => {
                if let Some(o) = &r.open {
                    return Err(format!("journal: SAVE {} still open at {}", o.rank, x.line()));
                }
                if x.rank != r.rank + 1 {
                    return Err(format!("journal: rank {} after {}", x.rank, r.rank));
                }
                if r.expected.get(&x.file) != x.before.as_ref() {
                    return Err(format!("journal: `before` of SAVE {} differs from the previous state of {}", x.rank, x.file));
                }
                r.rank = x.rank;
                r.open = Some(x.clone());
            }
            Phase::Acked | Phase::Old | Phase::Aborted => {
                let o = r.open.take().ok_or_else(|| format!("journal: end without intent: {}", x.line()))?;
                if o.with(x.phase) != *x {
                    return Err(format!("journal: end does not match its intent: {}", x.line()));
                }
                if x.phase == Phase::Acked {
                    r.expected.insert(x.file.clone(), x.after.clone());
                    if let Some(v) = &x.sup {
                        r.expected.remove(v);
                    }
                    r.generation += 1;
                }
            }
        }
    }
    Ok(r)
}

/// sha256 of every served file and of `os_uuid` (top level only).
pub fn actual(dir: &Path) -> Result<BTreeMap<String, String>, String> {
    let mut m = BTreeMap::new();
    for e in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let e = e.map_err(|e| e.to_string())?;
        let name = e.file_name().to_string_lossy().into_owned();
        if (is_served(&name) || name == OS_UUID) && e.file_type().map_err(|e| e.to_string())?.is_file() {
            m.insert(name, sha256_hex(&fs::read(e.path()).map_err(|e| e.to_string())?));
        }
    }
    Ok(m)
}

/// Same value as `manifest()` of `driver/linux/service/sep-touchid-boot.sh` (served files only, names sorted).
pub fn manifest(dir: &Path) -> Result<String, String> {
    let text: String =
        actual(dir)?.iter().filter(|(n, _)| is_served(n)).map(|(n, s)| format!("{s}  {n}\n")).collect();
    Ok(sha256_hex(text.as_bytes()))
}

fn compare(dir: &Path, exp: &BTreeMap<String, String>) -> Result<(), String> {
    let act = actual(dir)?;
    let mut diff = Vec::new();
    for n in exp.keys().chain(act.keys()).collect::<std::collections::BTreeSet<_>>() {
        match (exp.get(n), act.get(n)) {
            (Some(a), Some(b)) if a == b => {}
            (Some(_), Some(_)) => diff.push(format!("{n}: content differs from the journal")),
            (Some(_), None) => diff.push(format!("{n}: missing")),
            (None, _) => diff.push(format!("{n}: not in the journal")),
        }
    }
    if diff.is_empty() { Ok(()) } else { Err(format!("store {} does not match its journal: {}", dir.display(), diff.join("; "))) }
}

/// Read-only report (CLI `status` / `verify`). `ok` = files equal to what the journal says.
#[derive(Debug)]
pub struct Report {
    pub rank: u64,
    pub generation: u64,
    pub open: Option<Rec>,
    pub manifest: String,
    pub files: usize,
    pub hrlb: Option<String>,
    pub hrlb_prev: Option<String>,
    pub recovery: Vec<String>,
    pub ok: Result<(), String>,
}

pub fn inspect(dir: &Path) -> Result<Report, String> {
    let r = replay(&read_journal(dir)?)?;
    let ok = compare(dir, &r.expected).map_err(|e| match &r.open {
        Some(o) => format!("{e} (SAVE {} not finished: the next start of sepd resolves it)", o.rank),
        None => e,
    });
    Ok(Report {
        rank: r.rank,
        generation: r.generation,
        files: r.expected.len(),
        open: r.open,
        manifest: manifest(dir)?,
        hrlb: sha_file(&dir.join(HRLB)).map_err(|e| e.to_string())?,
        hrlb_prev: sha_file(&dir.join(HRLB_PREV)).map_err(|e| e.to_string())?,
        recovery: fs::read_to_string(dir.join(RECOVERY)).unwrap_or_default().lines().map(String::from).collect(),
        ok,
    })
}

#[derive(Debug)]
struct Staged {
    rec: Rec,
    data: Vec<u8>,
}

#[derive(Debug)]
pub struct Epoch {
    pub dir: PathBuf,
    pub rank: u64,
    /// SAVE left open by a cut: the OLD content is served, the new one waits in `<file>.next`.
    pub unresolved: Option<Rec>,
    staged: Option<Staged>,
}

impl Epoch {
    /// Start of the daemon: journal checked, a cut SAVE put back in the "old served, new kept aside" form, files
    /// checked against the journal. Any doubt = Err (fail-closed: the daemon does not start).
    pub fn open(dir: &Path) -> Result<Epoch, String> {
        let r = replay(&read_journal(dir)?)?;
        for d in [dir.to_path_buf(), dir.join(PREV)] {
            for e in fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))?.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.starts_with('.') && n.ends_with(".tmp") {
                    fs::remove_file(e.path()).map_err(|e| e.to_string())?;
                }
            }
        }
        let mut ep = Epoch { dir: dir.to_path_buf(), rank: r.rank, unresolved: None, staged: None };
        if let Some(o) = r.open {
            if ep.normalize(&o)? {
                let tried = format!("rank={} tried=old", o.rank);
                let rec = fs::read_to_string(dir.join(RECOVERY)).unwrap_or_default();
                if rec.lines().any(|l| l.starts_with(&tried)) {
                    return Err(format!(
                        "SAVE {} ({}) unresolved and its OLD content was already served at a previous start without any \
                         SAVE since: the new content waits in {}. Human decision (docs/store_persistant.md, reprise)",
                        o.rank,
                        o.file,
                        next_name(&o.file)
                    ));
                }
                let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
                append_line(dir, RECOVERY, &format!("{tried} file={} new={} at={}", o.file, o.after, t.as_secs()))
                    .map_err(|e| format!("recovery: {e}"))?;
                ep.unresolved = Some(o);
            } else {
                append_line(dir, JOURNAL, &o.with(Phase::Aborted).line()).map_err(|e| format!("journal: {e}"))?;
            }
        }
        compare(dir, &r.expected)?;
        Ok(ep)
    }

    /// Puts a cut SAVE back in the form "old content in place, new content in `.next`". Ok(false) = the new content
    /// never became durable (cut before `.next`): only the old candidate exists.
    fn normalize(&self, o: &Rec) -> Result<bool, String> {
        let e = |x: io::Error| format!("recovery of SAVE {}: {x}", o.rank);
        let (n, next) = (self.dir.join(&o.file), self.dir.join(next_name(&o.file)));
        if o.before.as_deref() == Some(o.after.as_str()) {
            return Err(format!("SAVE {}: new content identical to the old one, cut point undecidable: human decision", o.rank));
        }
        let cur = sha_file(&n).map_err(e)?;
        let next_sha = sha_file(&next).map_err(e)?;
        if let Some(s) = next_sha {
            // cut after `.next`, before the switch: the old content and the vault locker are still in place
            if s != o.after || cur != o.before {
                return Err(format!("SAVE {}: {} or its .next differs from the journal", o.rank, o.file));
            }
            return Ok(true);
        }
        if cur.as_deref() == Some(o.after.as_str()) {
            // cut during the switch: undo it (new content back to `.next`, old content and vault locker restored)
            fs::rename(&n, &next).map_err(e)?;
            if let Some(b) = &o.before {
                let p = self.dir.join(PREV).join(&o.file);
                let data = fs::read(&p).map_err(e)?;
                if &sha256_hex(&data) != b {
                    return Err(format!("SAVE {}: prev/{} differs from the journal", o.rank, o.file));
                }
                write_atomic(&self.dir, &o.file, &data).map_err(e)?;
            }
            if let Some(v) = &o.sup {
                if !self.dir.join(v).exists() {
                    fs::rename(self.dir.join(PREV).join(v), self.dir.join(v)).map_err(e)?;
                }
            }
            sync_dir(&self.dir).map_err(e)?;
            return Ok(true);
        }
        if cur == o.before {
            return Ok(false);
        }
        Err(format!("SAVE {}: {} matches neither the old nor the new content of the journal", o.rank, o.file))
    }

    /// Steps 1 and 2 of a SAVE: intent journaled, new content durable in `<file>.next`. The served file is untouched.
    pub fn stage(&mut self, ty: u8, sel: u8, file: &str, sup: Option<String>, b: &[u8]) -> Result<Rec, String> {
        if self.staged.is_some() {
            return Err("SAVE: the previous SAVE was not switched (commit missing)".into());
        }
        if let Some(u) = self.unresolved.take() {
            // the SEP accepted the epoch served at start (it saves again): the old candidate was the right one
            let next = self.dir.join(next_name(&u.file));
            if next.exists() {
                fs::remove_file(&next).map_err(|e| format!("drop candidate of SAVE {}: {e}", u.rank))?;
            }
            append_line(&self.dir, JOURNAL, &u.with(Phase::Old).line()).map_err(|e| format!("journal: {e}"))?;
        }
        let rec = Rec {
            rank: self.rank + 1,
            phase: Phase::Intent,
            ty,
            sel,
            len: b.len(),
            file: file.to_string(),
            before: sha_file(&self.dir.join(file)).map_err(|e| e.to_string())?,
            after: sha256_hex(b),
            sup,
        };
        append_line(&self.dir, JOURNAL, &rec.line()).map_err(|e| format!("journal: {e}"))?;
        self.rank = rec.rank;
        write_atomic(&self.dir, &next_name(file), b).map_err(|e| format!("{}: {e}", next_name(file)))?;
        self.staged = Some(Staged { rec: rec.clone(), data: b.to_vec() });
        Ok(rec)
    }

    /// Step 4 (after the reply is in the kernel). Returns the switched SAVE and its bytes, None if nothing was staged.
    pub fn commit(&mut self) -> Result<Option<(Rec, Vec<u8>)>, String> {
        self.commit_steps(STEP_ALL)
    }

    /// `commit` stopped after step `upto` (tests: simulated cut; the staged SAVE then stays staged).
    #[doc(hidden)]
    pub fn commit_steps(&mut self, upto: u8) -> Result<Option<(Rec, Vec<u8>)>, String> {
        let Some(st) = &self.staged else { return Ok(None) };
        let r = &st.rec;
        let e = |x: io::Error| format!("switch of SAVE {}: {x}", r.rank);
        let prev = self.dir.join(PREV);
        let n = self.dir.join(&r.file);
        if n.exists() {
            write_atomic(&prev, &r.file, &fs::read(&n).map_err(e)?).map_err(e)?;
        }
        if upto <= STEP_PREV {
            return Ok(None);
        }
        fs::rename(self.dir.join(next_name(&r.file)), &n).map_err(e)?;
        if upto <= STEP_SWITCH {
            return Ok(None);
        }
        if let Some(v) = &r.sup {
            fs::rename(self.dir.join(v), prev.join(v)).map_err(e)?;
        }
        if upto <= STEP_SUPER {
            return Ok(None);
        }
        sync_dir(&prev).map_err(e)?;
        sync_dir(&self.dir).map_err(e)?;
        append_line(&self.dir, JOURNAL, &r.with(Phase::Acked).line()).map_err(|x| format!("journal: {x}"))?;
        let st = self.staged.take().expect("staged");
        Ok(Some((st.rec.with(Phase::Acked), st.data)))
    }
}

/// New HRLB (result of a 0x70): the current one becomes `hrlb.prev.bin`, then `data` becomes `hrlb.bin`.
pub fn put_hrlb(dir: &Path, data: &[u8]) -> io::Result<()> {
    if let Ok(cur) = fs::read(dir.join(HRLB)) {
        write_atomic(dir, HRLB_PREV, &cur)?;
    }
    write_atomic(dir, HRLB, data)
}

/// Creates the epoch store `to` from a sealed `state/store-linux-*` (read only). `to` must be absent or empty.
/// Copied: served files + `os_uuid`; `biolockout_after.bin` -> `hrlb.bin`, `biolockout_served.bin` -> `hrlb.prev.bin`.
/// Not copied: `sepd.log`, `PROVENANCE.txt`, `SHA256SUMS*`, `*.avant-save`. The journal is written last.
pub fn init(from: &Path, to: &Path) -> Result<Report, String> {
    let e = |x: io::Error| x.to_string();
    if to.exists() && fs::read_dir(to).map_err(e)?.next().is_some() {
        return Err(format!("{}: exists and is not empty", to.display()));
    }
    for f in ["master_1.bin", "master_2.bin", OS_UUID] {
        if !from.join(f).is_file() {
            return Err(format!("{}: {f} missing", from.display()));
        }
    }
    crate::parse_uuid(&fs::read_to_string(from.join(OS_UUID)).map_err(e)?)?;
    if let Ok(p) = fs::read_to_string(from.join("PROVENANCE.txt")) {
        if !p.lines().any(|l| l.starts_with("scellé : ")) {
            return Err(format!("{}: PROVENANCE.txt without `scellé : ` (run not finished)", from.display()));
        }
    }
    if let Ok(sums) = fs::read_to_string(from.join("SHA256SUMS")) {
        for l in sums.lines().filter(|l| !l.trim().is_empty()) {
            let (s, n) = l.split_once("  ").ok_or_else(|| format!("SHA256SUMS: bad line {l:?}"))?;
            if sha_file(&from.join(n)).map_err(e)?.as_deref() != Some(s) {
                return Err(format!("{}: {n} differs from its SHA256SUMS", from.display()));
            }
        }
    }
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().recursive(true).mode(0o700).create(to.join(PREV)).map_err(e)?;
    }
    let mut journal = String::new();
    for (name, sha) in actual(from)? {
        let data = fs::read(from.join(&name)).map_err(e)?;
        write_atomic(to, &name, &data).map_err(e)?;
        let rec = Rec { rank: 0, phase: Phase::Init, ty: 0, sel: 0, len: data.len(), file: name, before: None, after: sha, sup: None };
        journal.push_str(&rec.line());
        journal.push('\n');
    }
    for (src, dst) in [("biolockout_served.bin", HRLB_PREV), ("biolockout_after.bin", HRLB)] {
        if let Ok(d) = fs::read(from.join(src)) {
            write_atomic(to, dst, &d).map_err(e)?;
        }
    }
    write_atomic(to, JOURNAL, journal.as_bytes()).map_err(e)?;
    let rep = inspect(to)?;
    rep.ok.clone()?;
    if rep.manifest != manifest(from)? {
        return Err("init: manifest of the new store differs from the source".into());
    }
    Ok(rep)
}
