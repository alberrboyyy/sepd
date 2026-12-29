//! sepd: serves EP 0x13 (xART) of `sep_native` through `/dev/sep_native`. See `lib.rs` for the policy and
//! `driver/rust/kmod/SEP_NATIVE.md` for the interface and the test plan.
//!
//! Usage: sepd [--store DIR] [--os-uuid-file FILE] [--dev PATH] [--locker-strip-uuid | --locker-verbatim]
//!   defaults: /var/lib/sepd, /etc/sepd/os_uuid, /dev/sep_native.
//! Every exchange is logged to stderr and appended to DIR/sepd.log. Any error = exit WITHOUT replying.
//! Epoch store (DIR holds a `journal`, `docs/store_persistant.md`): stderr only (journald), no sepd.log in the store,
//! and each SAVE is switched (`Daemon::commit`) right after its reply has been accepted by the kernel.
//!
//! Service (`docs/sepd_serve.md`), root, store = epoch store only, native uid 1000 only (J42, kernel allow_sks=34):
//!   sepd serve --store DIR --calib FILE [--enroll DIR] [--passcode FILE]
//!     needs the enrolment DIR (default /var/lib/sepd-enroll, MANIFEST checked) and the passcode FILE (0600, default
//!     DIR/passcode-1000, its id must be the one of the MANIFEST ; MANIFEST v1: --passcode required). Refuses to start
//!     while DIR/passcode-refused exists (written when the SEP refused the passcode). xART (/dev/sep_native) in a
//!     thread, `sks_setenv --native-chain` (the binary next to sepd, passcode on its stdin), sbio init (/dev/sep_sbio, sensor) ONCE, then the socket /run/sepd/sock
//!   sepd enroll --store DIR --calib FILE [--enroll DIR]   (J42a, J44, kernel allow_sks=33, FINGER)
//!     draws the passcode (DIR/passcode-1000, never shown), then xART thread + `sks_setenv --enroll-gate-j38
//!     --keybag-out` + the J41 poses, then the catacomb save; writes the enrolment DIR (MANIFEST last). Seals OUR system catacomb in xART.
//!   sepd x2a creer|relire --store DIR --calib FILE [--enroll DIR] [--passcode FILE]   (X2-A, kernel allow_sks=35, no finger)
//!     same start as serve up to the end of the keybag chain, then the 0x22 frames of `x2.rs` instead of the socket, then
//!     leaves. Exit code: 0 accepted, 10 refused by the SEP, 11 proves nothing, 1 stopped before sending.
//!   sepd x2b --store DIR --calib FILE [--enroll DIR] [--passcode FILE]   (X2-B, kernel allow_sks=36, no finger)
//!     same start, then the 17 steps of `x2b.rs`; writes no file. Exit code: 0 the three `od` refused with every witness (does
//!     NOT validate the track), 10 dead track, 11 proves nothing, 1 stopped before sending.
//!   sepd x2c --store DIR --calib FILE [--enroll DIR] [--passcode FILE]   (X2-C, kernel allow_sks=37, FINGER, twice)
//!   sepd x2d creer|relire (same options)   (X2-D, kernel allow_sks=37 x2d_mode=1|2): the key of X2-C kept in /var/lib/sepd-x2d,
//!     opened by the FINGER after a reboot
//!     x2c: same start, then the 24 steps of `x2c.rs`, two of them being match passes: first a finger that is NOT enrolled, then the
//!     enrolled one. Refuses to start unless the refusal counter is 0. Exit code: 0 success, 10 dead track, 12 real match but
//!     the key stays refused, 11 proves nothing, 1 stopped before sending.
//!   sepd reset-failures DIR   grants ONE attempt after 3 consecutive refusals (refused at 4), next start of serve
//!
//! Stop: SIGTERM, SIGINT and SIGHUP end the process at once, except during a xART SAVE (reply + switch), a HRLB write or an
//! enrolment write, which finish first (`stop.rs`). Exit code 128 + signal (143, 130, 129), sensor powered off.
//!
//! Store tool (no device, no SEP):
//!   sepd store init FROM TO   creates the epoch store TO from a sealed state/store-linux-* FROM (read only)
//!   sepd store status DIR     journal, generation, manifest, HRLB, recovery notes (read only)
//!   sepd store verify DIR     files == journal ? exit 0 : exit 1 (read only)
use sep_proto::xart::op_name;
use sep_proto::xart_gate::{RecHdr, REC_MAX};
use sep_proto::x2c_gate::X2cMode;
use sepd::{enroll, epoch, parse_uuid, stop, x2, x2b, x2c, Daemon, Store, DEFAULT_DEV, DEFAULT_STORE, DEFAULT_UUID_FILE};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

struct Log(Option<File>);

fn stamp(s: &str) -> String {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    format!("{}.{:03} {s}", t.as_secs(), t.subsec_millis())
}

/// One line on stderr. A closed stderr is ignored (`eprintln!` would panic, possibly between an ACK and its commit).
fn err_line(l: &str) {
    let _ = writeln!(std::io::stderr(), "{l}");
}

/// Every exit once a device may be open: waits for the sections in progress (`stop`), then turns the sensor off.
fn quit(code: i32) -> ! {
    let _closing = stop::closing();
    sensor_off();
    exit(code)
}

/// SIGTERM / SIGINT / SIGHUP handled from here on. To call before any thread and any device.
fn handle_stop() {
    stop::watch(stop::block(), |sig| {
        let name = match sig {
            stop::SIGINT => "SIGINT",
            stop::SIGHUP => "SIGHUP",
            _ => "SIGTERM",
        };
        ts_line(&format!("{name} reçu : arrêt dès la fin de l'écriture en cours, s'il y en a une"));
        let _closing = stop::closing();
        sensor_off();
        ts_line(&format!("STOP: arrêt propre sur {name} (code {})", 128 + sig));
        exit(128 + sig)
    });
}

impl Log {
    fn line(&mut self, s: &str) {
        let l = stamp(s);
        err_line(&l);
        if let Some(f) = self.0.as_mut() {
            let _ = writeln!(f, "{l}").and_then(|()| f.sync_data());
        }
    }
    fn die(&mut self, code: i32, s: &str) -> ! {
        self.line(&format!("STOP: {s}"));
        quit(code)
    }
}

fn store_cmd(args: &[String]) -> ! {
    let usage = || -> ! {
        eprintln!("usage: sepd store init FROM TO | sepd store status DIR | sepd store verify DIR");
        exit(64)
    };
    let opt = |s: &Option<String>| s.clone().unwrap_or_else(|| "-".into());
    let show = |dir: &Path| -> epoch::Report {
        let r = epoch::inspect(dir).unwrap_or_else(|e| {
            eprintln!("STOP: {e}");
            exit(1)
        });
        println!("store {} : rank {} generation {} files {} manifest {}", dir.display(), r.rank, r.generation, r.files, r.manifest);
        println!("hrlb {} hrlb.prev {}", opt(&r.hrlb), opt(&r.hrlb_prev));
        if let Some(o) = &r.open {
            println!("SAVE NOT FINISHED: {}", o.line());
        }
        for l in &r.recovery {
            println!("recovery: {l}");
        }
        r
    };
    match args {
        [c, from, to] if c == "init" => {
            if let Err(e) = epoch::init(Path::new(from), Path::new(to)) {
                eprintln!("STOP: {e}");
                exit(1);
            }
            show(Path::new(to));
            println!("OK: store created");
            exit(0)
        }
        [c, dir] if c == "status" || c == "verify" => {
            let r = show(Path::new(dir));
            match r.ok {
                Ok(()) => {
                    println!("OK: files == journal");
                    exit(0)
                }
                Err(e) => {
                    println!("NOT OK: {e}");
                    exit(if c == "verify" { 1 } else { 0 })
                }
            }
        }
        _ => usage(),
    }
}

fn main() {
    let all: Vec<String> = std::env::args().skip(1).collect();
    if all.first().map(String::as_str) == Some("store") {
        store_cmd(&all[1..]);
    }
    if all.first().map(String::as_str) == Some("serve") {
        serve_cmd(&all[1..], None, false, None);
    }
    if all.first().map(String::as_str) == Some("x2a") {
        let Some(mode) = all.get(1).and_then(|m| x2::Mode::parse(m)) else {
            eprintln!("usage: sepd x2a creer|relire --store DIR --calib FILE [--enroll DIR] [--passcode FILE]");
            exit(64)
        };
        serve_cmd(&all[2..], Some(mode), false, None);
    }
    if all.first().map(String::as_str) == Some("x2b") {
        if all.len() == 1 {
            eprintln!("usage: sepd x2b --store DIR --calib FILE [--enroll DIR] [--passcode FILE]");
            exit(64)
        }
        serve_cmd(&all[1..], None, true, None);
    }
    if all.first().map(String::as_str) == Some("x2c") {
        if all.len() == 1 {
            eprintln!("usage: sepd x2c --store DIR --calib FILE [--enroll DIR] [--passcode FILE]");
            exit(64)
        }
        serve_cmd(&all[1..], None, false, Some(X2cMode::Session));
    }
    if all.first().map(String::as_str) == Some("x2d") {
        let mode = match all.get(1).map(String::as_str) {
            Some("creer") => X2cMode::Create,
            Some("relire") => X2cMode::Reopen,
            _ => {
                eprintln!("usage: sepd x2d creer|relire --store DIR --calib FILE [--enroll DIR] [--passcode FILE]");
                exit(64)
            }
        };
        serve_cmd(&all[2..], None, false, Some(mode));
    }
    if all.first().map(String::as_str) == Some("enroll") {
        enroll_cmd(&all[1..]);
    }
    if all.first().map(String::as_str) == Some("reset-failures") {
        let [_, dir] = &all[..] else {
            eprintln!("usage: sepd reset-failures DIR");
            exit(64)
        };
        match sepd::serve::reset_failures(Path::new(dir)) {
            Ok(m) => {
                println!("OK: {m}");
                exit(0)
            }
            Err(e) => {
                eprintln!("STOP: {e}");
                exit(1)
            }
        }
    }
    let (mut store, mut uuid_file, mut dev) = (PathBuf::from(DEFAULT_STORE), PathBuf::from(DEFAULT_UUID_FILE), PathBuf::from(DEFAULT_DEV));
    let mut strip = true; // default since J7b (verified n=2); --locker-strip-uuid kept for the J7b script
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        if a == "--locker-strip-uuid" || a == "--locker-verbatim" {
            strip = a == "--locker-strip-uuid";
            continue;
        }
        let v = args.next().map(PathBuf::from);
        match (a.as_str(), v) {
            ("--store", Some(v)) => store = v,
            ("--os-uuid-file", Some(v)) => uuid_file = v,
            ("--dev", Some(v)) => dev = v,
            _ => {
                eprintln!("usage: sepd [--store DIR] [--os-uuid-file FILE] [--dev PATH] [--locker-strip-uuid | --locker-verbatim]");
                exit(64);
            }
        }
    }
    let mut log = Log(None);
    handle_stop();
    // Fail-closed: no UUID configured, no daemon (nothing is guessed).
    let uuid = match std::fs::read_to_string(&uuid_file).map_err(|e| e.to_string()).and_then(|s| parse_uuid(&s)) {
        Ok(u) => u,
        Err(e) => log.die(1, &format!("OS UUID unavailable ({}): {e}", uuid_file.display())),
    };
    let st = Store::load(&store).unwrap_or_else(|e| log.die(1, &format!("store {}: {e}", store.display())));
    if st.epoch.is_none() {
        log.0 = OpenOptions::new().create(true).append(true).open(store.join("sepd.log")).ok();
    }
    log.line(&format!(
        "sepd: store {} (masters {:?}, lockers {}), dev {}, lockers served {}",
        store.display(),
        st.masters.keys().collect::<Vec<_>>(),
        st.lockers.len(),
        dev.display(),
        if strip { "WITHOUT UUID" } else { "VERBATIM (--locker-verbatim)" }
    ));
    if let Some(ep) = &st.epoch {
        log.line(&format!(
            "sepd: EPOCH store (journal): rank {}{}",
            ep.rank,
            ep.unresolved.as_ref().map(|o| format!(", SAVE {} unresolved: OLD content served, new kept in {}.next", o.rank, o.file)).unwrap_or_default()
        ));
    }
    let mut d = Daemon::new(st, uuid);
    d.strip_locker_uuid = strip;
    let mut f = OpenOptions::new().read(true).write(true).open(&dev).unwrap_or_else(|e| log.die(2, &format!("{}: {e}", dev.display())));
    let (code, why) = xart_loop(&mut d, &mut f, &mut log);
    log.die(code, &why)
}

/// The xART loop on `/dev/sep_native`: read a request, answer, commit. Returns (exit code, reason) at the first error
/// (fail-closed: no reply is sent for the failing request).
fn xart_loop(d: &mut Daemon, f: &mut File, log: &mut Log) -> (i32, String) {
    let mut buf = vec![0u8; REC_MAX];
    loop {
        let n = match f.read(&mut buf) {
            Ok(n) => {
                XART_LAST_MS.store(now_ms(), std::sync::atomic::Ordering::SeqCst);
                n
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return (3, format!("read: {e} (EIO = sep_native Halted, see dmesg)")),
        };
        let (h, b) = match RecHdr::decode(&buf[..n]) {
            Ok(x) => x,
            Err(e) => return (3, format!("bad record from kernel: {e}")),
        };
        let w = h.w;
        log.line(&format!(
            "< seq {} TAG {:#04x} TYPE {:#04x} ({}) PARAM {:#04x} DATA {:#010x} B {} o",
            h.seq, w.tag, w.ty, op_name(w.ty).unwrap_or("?"), w.param, w.data, b.len()
        ));
        // From here to the end of the switch, a stop waits (a SAVE: ACK sent = the SEP is ahead of the store).
        let _section = stop::section();
        let r = match d.answer(&w, b) {
            Ok(r) => r,
            Err(e) => return (4, format!("seq {}: {e} (no reply sent)", h.seq)),
        };
        let mut rec = RecHdr { seq: h.seq, w: r.w, len: r.a.len() as u32 }.encode().to_vec();
        rec.extend_from_slice(&r.a);
        if let Err(e) = f.write_all(&rec) {
            return (5, format!("write seq {}: {e} (reply refused by the kernel? see dmesg)", h.seq));
        }
        // Switched before anything is logged: a blocked stderr must not keep the SAVE open.
        let switched = d.commit();
        log.line(&format!(
            "> seq {} TYPE {:#04x} PARAM {:#04x} DATA {:#010x} A {} o : {}",
            h.seq, r.w.ty, r.w.param, r.w.data, r.a.len(), r.what
        ));
        match switched {
            Ok(Some(l)) => log.line(&format!("  seq {}: {l}", h.seq)),
            Ok(None) => {}
            Err(e) => return (6, format!("seq {}: {e} (ACK sent, SAVE left open: docs/store_persistant.md §4)", h.seq)),
        }
    }
}

/// Last request read on EP 0x13 (ms since the epoch): `sepd enroll` waits for 5 s of calm before leaving.
static XART_LAST_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

fn ts_line(s: &str) {
    err_line(&stamp(s));
}

/// Power line of the sensor while it is on: turned off once, by `PowerOff` or by the exit of the process.
static SENSOR: Mutex<Option<Arc<sbiod::hw::Line>>> = Mutex::new(None);

/// Turns the sensor off if it is on. The lock is held until the end: an exit waits for a power-off in progress.
fn sensor_off() {
    let mut sensor = SENSOR.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(l) = sensor.take() {
        let r = l.set(false);
        std::thread::sleep(std::time::Duration::from_millis(sbiod::hw::PWR_OFF_MS));
        ts_line(&format!("sbio: capteur éteint (gpio0 {} = 0) : {r:?}", sbiod::hw::PWR_LINE));
    }
}

/// Turns the sensor on. In a section: once a stop has turned the sensor off, nothing turns it on again.
fn sensor_on(pwr: &Arc<sbiod::hw::Line>) -> Result<(), String> {
    let _section = stop::section();
    *SENSOR.lock().unwrap_or_else(PoisonError::into_inner) = Some(pwr.clone());
    pwr.set(true)
}

/// Powers the sensor off when dropped (end of the enrolment, panics included).
struct PowerOff;
impl Drop for PowerOff {
    fn drop(&mut self) {
        sensor_off();
    }
}

/// `/dev/sep_sbio` with the HRLB of each 0x70 kept in the epoch store (`epoch::put_hrlb`: current -> prev, new).
struct EpochSep<'a> {
    dev: sbiod::hw::SepDev<'a>,
    store: PathBuf,
    /// `sepd enroll` only: the enrolment directory (`enroll::persist`).
    enroll: Option<PathBuf>,
    /// HRLB records kept since the start.
    kept: u32,
}
impl sbiod::Sep for EpochSep<'_> {
    fn cmd(&mut self, op: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
        self.dev.cmd(op, payload)
    }
    fn cmd_x(&mut self, op: u8, payload: &[u8]) -> Result<Vec<u8>, sbiod::CmdErr> {
        self.dev.cmd_x(op, payload)
    }
    fn last_lock(&self) -> Option<u16> {
        self.dev.last_lock()
    }
    // mk30 : à déléguer aussi (sinon la méthode par défaut du trait répond « écoute non prise en charge » : run 03:44).
    fn listen(&mut self, ms: u64) -> Result<Option<sbiod::SepEvent>, String> {
        self.dev.listen(ms)
    }
    // J42 : à déléguer aussi (sinon « bio_start non pris en charge » : run 2026-12-21 21:30, 0x03 jamais envoyé).
    fn bio_start(&mut self, payload: &[u8]) -> Result<sbiod::StartReply, String> {
        self.dev.bio_start(payload)
    }
    fn keep_biolockout(&mut self, rec: &[u8]) -> Result<String, String> {
        let _section = stop::section();
        epoch::put_hrlb(&self.store, rec).map_err(|e| format!("{}: {e}", self.store.join(epoch::HRLB).display()))?;
        self.kept += 1;
        Ok(format!("{} (précédent -> {})", self.store.join(epoch::HRLB).display(), epoch::HRLB_PREV))
    }
    fn persist_enroll(&mut self, name: &str, data: &[u8]) -> Result<String, String> {
        let dir = self.enroll.as_ref().ok_or("pas de dossier d'enrôlement (sepd serve)")?;
        let _section = stop::section();
        enroll::persist(dir, name, data)
    }
}

/// match_variant of mk29 (and of the mk30 insmod): keybag chain + 0x70 + macOS tail.
const SERVE_VARIANT: u32 = sep_proto::sbio_gate::MV_KEYBAG_CHAIN | sep_proto::sbio_gate::MV_PLAY_70 | sep_proto::sbio_gate::MV_TAIL_MACOS;
const SBIO_DEV: &str = "/dev/sep_sbio";
/// Wait for /dev/sep_sbio (same bound as the mk29 script: 600 × 0.1 s).
const SBIO_WAIT_MS: u64 = 60_000;

/// Options of `serve` / `enroll`: `--store` and `--calib` required, `--enroll` with its default, `--passcode` (serve only).
struct NativeArgs {
    store: PathBuf,
    calib: PathBuf,
    enroll: PathBuf,
    passcode: Option<PathBuf>,
}

fn native_args(cmd: &str, args: &[String]) -> NativeArgs {
    let usage = || -> ! {
        let pass = if cmd != "enroll" { format!(" [--passcode FILE (défaut DIR/{} ; obligatoire si MANIFEST v1)]", enroll::PASSCODE) } else { String::new() };
        eprintln!("usage: sepd {cmd} --store DIR --calib FILE [--enroll DIR (défaut {})]{pass}", enroll::ENROLL_DIR);
        exit(64)
    };
    let (mut store, mut calib) = (None::<PathBuf>, None::<PathBuf>);
    let (mut edir, mut pass) = (PathBuf::from(enroll::ENROLL_DIR), None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let v = it.next().map(PathBuf::from).unwrap_or_else(|| usage());
        match a.as_str() {
            "--store" => store = Some(v),
            "--calib" => calib = Some(v),
            "--enroll" => edir = v,
            "--passcode" if cmd != "enroll" => pass = Some(v),
            _ => usage(),
        }
    }
    let (Some(store), Some(calib)) = (store, calib) else { usage() };
    NativeArgs { store, calib, enroll: edir, passcode: pass }
}

/// Checks shared by `serve` and `enroll`, before any device: epoch store coherent (no unfinished SAVE), OS UUID,
/// calibration, the `sks_setenv` binary next to sepd.
fn common_checks(log: &mut Log, a: &NativeArgs) -> ([u8; 16], Store, Vec<u8>, PathBuf, epoch::Report) {
    if !epoch::is_epoch(&a.store) {
        log.die(1, &format!("{}: not an epoch store (no journal) ; `sepd store init` first", a.store.display()));
    }
    let rep = epoch::inspect(&a.store).unwrap_or_else(|e| log.die(1, &format!("store {}: {e}", a.store.display())));
    // Before `Store::load`, which would serve the OLD content (and note it in `recovery`) without asking.
    if let Some(o) = &rep.open {
        log.die(1, &format!(
            "store {} : SAVE xART non soldé (rang {}, {}) : le SEP a peut-être déjà avancé. Rien servi, rien envoyé ; décision humaine, docs/store_persistant.md §4",
            a.store.display(), o.rank, o.file
        ));
    }
    if let Err(e) = &rep.ok {
        log.die(1, &format!("store {} : {e}", a.store.display()));
    }
    let uuid = std::fs::read_to_string(a.store.join(epoch::OS_UUID)).map_err(|e| e.to_string()).and_then(|s| parse_uuid(&s))
        .unwrap_or_else(|e| log.die(1, &format!("OS UUID of the store: {e}")));
    let st = Store::load(&a.store).unwrap_or_else(|e| log.die(1, &format!("store {}: {e}", a.store.display())));
    let calib = std::fs::read(&a.calib).map_err(|e| format!("{}: {e}", a.calib.display())).and_then(|b| sbiod::check_calib(&b).map(|()| b))
        .unwrap_or_else(|e| log.die(1, &format!("calibration: {e}")));
    let sks = std::env::current_exe().map(|p| p.with_file_name("sks_setenv")).unwrap_or_default();
    if !sks.is_file() {
        log.die(1, &format!("{} absent (sks_setenv doit être à côté de sepd)", sks.display()));
    }
    (uuid, st, calib, sks, rep)
}

/// xART served from now on, in a thread on /dev/sep_native. The flag turns true when the loop stops.
fn spawn_xart(log: &mut Log, d: Daemon) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    let mut d = d;
    let mut f = OpenOptions::new().read(true).write(true).open(DEFAULT_DEV).unwrap_or_else(|e| log.die(2, &format!("{DEFAULT_DEV}: {e}")));
    let dead = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let xd = dead.clone();
    std::thread::spawn(move || {
        let mut l = Log(None);
        let (code, why) = xart_loop(&mut d, &mut f, &mut l);
        l.line(&format!("STOP xART ({code}): {why} ; sbio side -> unavailable"));
        xd.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    dead
}

/// `sks_setenv` (EP 0x12), the passcode on its stdin (never in its arguments), its output to our stderr (journald).
/// Takes the passcode: wiped on return, sepd keeps no copy.
fn spawn_sks(log: &mut Log, sks: &Path, args: &[&str], passcode: enroll::Wiped) -> std::process::Child {
    use std::process::{Command, Stdio};
    let mut c = Command::new(sks);
    c.args(args).stdin(Stdio::piped()).stdout(Stdio::inherit()).stderr(Stdio::inherit());
    stop::unblock_in_child(&mut c);
    let mut c = c
        .spawn()
        .unwrap_or_else(|e| log.die(2, &format!("{}: {e}", sks.display())));
    let mut pin = c.stdin.take().unwrap_or_else(|| log.die(2, "sks_setenv : pas d'entrée standard"));
    if let Err(e) = pin.write_all(&passcode).and_then(|()| pin.write_all(b"\n")) {
        log.die(2, &format!("sks_setenv : passcode non transmis ({e})"));
    }
    drop(pin);
    log.line(&format!("sks_setenv lancé (pid {}) : {}", c.id(), args.join(" ")));
    c
}

/// /dev/sep_sbio, spidev, gpio : the hardware of the sbio side (nothing sent).
fn open_sbio() -> Result<(File, sbiod::hw::Spi, Option<sbiod::hw::Line>, Arc<sbiod::hw::Line>), String> {
    let t0 = std::time::Instant::now();
    while !Path::new(SBIO_DEV).exists() && t0.elapsed().as_millis() < u128::from(SBIO_WAIT_MS) {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let bufsiz = sbiod::hw::spidev_bufsiz()?;
    if bufsiz < sbiod::hw::NEED_BUFSIZ {
        return Err(format!("spidev bufsiz = {bufsiz} < {}", sbiod::hw::NEED_BUFSIZ));
    }
    let spidev = sbiod::hw::find_spidev()?;
    let gpio = sbiod::hw::find_gpio0()?;
    let devf = OpenOptions::new().read(true).write(true).open(SBIO_DEV).map_err(|e| format!("{SBIO_DEV}: {e}"))?;
    let spi = sbiod::hw::Spi::open(&spidev)?;
    let ready = sbiod::hw::Line::request(&gpio, sbiod::hw::READY_LINE, None).ok();
    let pwr = sbiod::hw::Line::request(&gpio, sbiod::hw::PWR_LINE, Some(false))?;
    Ok((devf, spi, ready, Arc::new(pwr)))
}

/// J42a — `sepd enroll` (`docs/native_enroll_j42.md`, kernel allow_sks=33). One run per boot, FINGER of Albert.
fn enroll_cmd(args: &[String]) -> ! {
    let a = native_args("enroll", args);
    handle_stop();
    let mut log = Log(None);
    let (uuid, st, calib, sks, rep) = common_checks(&mut log, &a);
    let prepared = {
        let _section = stop::section();
        enroll::prepare_dir(&a.enroll).and_then(|()| enroll::create_passcode(&a.enroll))
    };
    let (passcode, passcode_id) = prepared.unwrap_or_else(|e| log.die(1, &e));
    log.line(&format!(
        "sepd enroll (J42a) : store {} (génération {}), enrôlement {}, uid {} ; passcode tiré au hasard, écrit dans {} (non journalisé), id {passcode_id}",
        a.store.display(), rep.generation, a.enroll.display(), enroll::UID, enroll::PASSCODE
    ));
    // ---- devices from now on ----
    let xart_dead = spawn_xart(&mut log, Daemon::new(st, uuid));
    let kb = a.enroll.join(enroll::KEYBAG);
    let kb_s = kb.to_string_lossy().into_owned();
    let mut child = spawn_sks(&mut log, &sks, &["run", "--enroll-gate-j38", "--uid", "1000", "--handle-y", "1", "--dev", "/dev/sep_sks", "--wait-s", "400", "--cpx", "2", "--keybag-out", &kb_s, "--passcode-stdin"], passcode);
    let saved = {
        let mut slog = |s: &str| ts_line(&format!("sbio: {s}"));
        match open_sbio() {
            Err(e) => {
                log.line(&format!("sbio: preflight/ouverture en échec ({e}) : rien envoyé sur sbio"));
                false
            }
            Ok((devf, spi, ready, pwr)) => {
                std::thread::sleep(std::time::Duration::from_millis(sbiod::hw::PWR_PRE_MS));
                let _off = PowerOff;
                if let Err(e) = sensor_on(&pwr) {
                    log.line(&format!("sbio: alimentation capteur : {e} ; rien envoyé"));
                    false
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(sbiod::hw::PWR_ON_MS));
                    let mut sensor = sbiod::hw::HwSensor::new(spi, ready, &pwr);
                    let mut dlog = |s: &str| ts_line(&format!("sbio: {s}"));
                    let mut sep = EpochSep {
                        dev: sbiod::hw::SepDev { f: devf, log: &mut dlog, rx: None, biolockout_out: None, biolockout_written: 0, lock501: None },
                        store: a.store.clone(),
                        enroll: Some(a.enroll.clone()),
                        kept: 0,
                    };
                    let mut m = sbiod::Mesa { s: &mut sensor, log: &mut slog };
                    let v = sbiod::run_p(&mut sep, &mut m, sbiod::Upto::EnrollJ42a, Some(&calib), &[], None, &sep_proto::sbio_gate::MatchVariant::default(), None);
                    log.line(&v.line());
                    sbiod::success(sbiod::Upto::EnrollJ42a, &v)
                }
            }
        }
    };
    // EP 0x12 : sks_setenv a fini sa chaîne avant le 0x03 ; sinon il est arrêté ici.
    match child.try_wait() {
        Ok(Some(st)) => log.line(&format!("sks_setenv terminé : {st}")),
        _ => {
            let _ = child.kill();
            log.line(&format!("sks_setenv encore en cours : arrêté ({:?})", child.wait()));
        }
    }
    let mut ok = false;
    if saved {
        let _section = stop::section();
        let generation = epoch::inspect(&a.store).map(|r| r.generation).unwrap_or(0);
        match enroll::write_manifest(&a.enroll, generation, &passcode_id) {
            Ok(t) => {
                ok = true;
                log.line(&format!("ENRÔLEMENT NATIF PERSISTÉ : {}/{} écrit EN DERNIER (génération d'époque {generation}) :", a.enroll.display(), enroll::MANIFEST));
                for l in t.lines().skip(3) {
                    log.line(&format!("  {}…", &l[..16.min(l.len())]));
                }
            }
            Err(e) => log.line(&format!("MANIFEST NON écrit ({e}) : enrôlement inutilisable, relancer sepd enroll")),
        }
    } else {
        log.line("finalisation non complète : PAS de MANIFEST (sepd serve refusera ; relancer sepd enroll après reboot)");
    }
    xart_calm(&xart_dead);
    log.die(if ok { 0 } else { 1 }, &format!("sepd enroll terminé : {}", if ok { "OK" } else { "ÉCHEC" }))
}

/// SAVE encore servis et acquittés tant que l'EP 0x13 n'est pas calme (5 s, au plus 40 s).
fn xart_calm(xart_dead: &std::sync::atomic::AtomicBool) {
    let t0 = std::time::Instant::now();
    while now_ms().saturating_sub(XART_LAST_MS.load(std::sync::atomic::Ordering::SeqCst)) < 5_000 && t0.elapsed().as_secs() < 40 {
        if xart_dead.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// Wait for the end of `sks_setenv` once the sbio init is done (5 frames, 20 s + 10 s each at worst in the kernel).
const SKS_END_S: u64 = 160;

/// X2-A, once the sbio init is done: the keybag chain must be complete, then the frames. `saved` = the files (`relire`).
fn x2a_run(log: &mut Log, sks_end: &std::sync::mpsc::Receiver<Option<i32>>, saved: Option<x2::Saved>, keybag: &[u8]) -> x2::End {
    match sks_end.recv_timeout(std::time::Duration::from_secs(SKS_END_S)) {
        Ok(Some(0)) => {}
        Ok(c) => return x2::End::NotSent(format!("chaîne keybag non acceptée (sks_setenv : code {c:?})")),
        Err(_) => return x2::End::NotSent(format!("chaîne keybag pas finie en {SKS_END_S} s")),
    }
    let mut sep = match OpenOptions::new().read(true).write(true).open(x2::DEV) {
        Ok(f) => x2::Dev(f),
        Err(e) => return x2::End::NotSent(format!("{}: {e}", x2::DEV)),
    };
    let mut l = |s: &str| ts_line(s);
    if let Some(s) = saved {
        return x2::reread(&mut sep, &s, &mut x2::monotonic_us, &mut l);
    }
    let (end, made) = x2::create(&mut sep, &mut x2::monotonic_us, &mut l);
    let Some(made) = made else { return end };
    // Short: a stop waits for the three files, never for the SEP.
    let written = {
        let _section = stop::section();
        x2::save(Path::new(x2::DIR), &made, keybag)
    };
    match written {
        Ok(()) => log.line(&format!("{} : {}, {} puis {} écrits (0600, fsync)", x2::DIR, x2::RK, x2::ENC, x2::MANIFEST)),
        Err(e) => return x2::End::Inconclusive(format!("les trois trames sont acceptées, mais les fichiers ne sont pas gardés ({e})")),
    }
    end
}

/// X2-B, once the sbio init is done: the keybag chain must be complete, then the 17 steps.
fn x2b_run(sks_end: &std::sync::mpsc::Receiver<Option<i32>>) -> x2b::End {
    match sks_end.recv_timeout(std::time::Duration::from_secs(SKS_END_S)) {
        Ok(Some(0)) => {}
        Ok(c) => return x2b::End::NotSent(format!("chaîne keybag non acceptée (sks_setenv : code {c:?})")),
        Err(_) => return x2b::End::NotSent(format!("chaîne keybag pas finie en {SKS_END_S} s")),
    }
    match OpenOptions::new().read(true).write(true).open(x2::DEV) {
        Ok(f) => x2b::run(&mut x2b::Dev(f), &mut |s| ts_line(s)),
        Err(e) => x2b::End::NotSent(format!("{}: {e}", x2::DEV)),
    }
}

/// X2-C, once the sbio init is done: the keybag chain must be complete, then /dev/sep_x2.
fn x2c_dev(sks_end: &std::sync::mpsc::Receiver<Option<i32>>) -> Result<File, String> {
    match sks_end.recv_timeout(std::time::Duration::from_secs(SKS_END_S)) {
        Ok(Some(0)) => OpenOptions::new().read(true).write(true).open(x2::DEV).map_err(|e| format!("{}: {e}", x2::DEV)),
        Ok(c) => Err(format!("chaîne keybag non acceptée (sks_setenv : code {c:?})")),
        Err(_) => Err(format!("chaîne keybag pas finie en {SKS_END_S} s")),
    }
}

/// X2-C on the real devices.
struct X2cLive<'a, 'b, 'c, S: sbiod::Sensor> {
    dev: File,
    mode: X2cMode,
    sep: &'a mut EpochSep<'b>,
    m: &'a mut sbiod::Mesa<'c, S>,
    serve: &'a mut sbiod::serve::Serve,
    xart_dead: &'a std::sync::atomic::AtomicBool,
}
impl<S: sbiod::Sensor> x2c::Sep for X2cLive<'_, '_, '_, S> {
    fn step(&mut self, ask: sep_proto::x2c_gate::X2cAsk) -> std::io::Result<Option<Vec<u8>>> {
        x2c::dev_step(&mut self.dev, self.mode, ask)
    }
    fn verify(&mut self, timeout_ms: u64, ev: &mut dyn FnMut(sbiod::serve::Event)) -> sbiod::serve::Outcome {
        let dead = self.xart_dead;
        let gone = || dead.load(std::sync::atomic::Ordering::SeqCst);
        if gone() {
            self.serve.dead.get_or_insert_with(|| "xART arrêté".into());
        }
        sbiod::serve::verify(self.sep, self.m, self.serve, timeout_ms, ev, &mut || gone())
    }
    fn cancel(&mut self) {
        let r = sbiod::Sep::cmd_x(self.sep, sep_proto::sbio_gate::OP_CANCEL, &[]);
        ts_line(&format!("sepd x2c : 0x0b de clôture : {}", if r.is_ok() { "envoyé" } else { "rien à clore, ou refusé" }));
    }
    fn dead(&self) -> Option<String> {
        self.serve.dead.clone()
    }
    fn kept(&self) -> u32 {
        self.sep.kept
    }
}

/// `sepd serve`, or `sepd x2a` when `x2` is given, or `sepd x2b`, or `sepd x2c`: same session up to the end of the sbio init.
fn serve_cmd(args: &[String], x2: Option<x2::Mode>, x2b: bool, x2c: Option<X2cMode>) -> ! {
    let a = native_args(if let Some(m) = x2c { if m == X2cMode::Session { "x2c" } else { "x2d creer|relire" } } else if x2b { "x2b" } else if x2.is_some() { "x2a creer|relire" } else { "serve" }, args);
    handle_stop();
    let mut log = Log(None);
    // ---- everything checked BEFORE any device is opened (nothing sent on error) ----
    let sock = Path::new(sepd::serve::SOCK);
    if sock.exists() {
        log.die(1, &format!("{} exists (another sepd serve, or a previous one this boot: reboot)", sock.display()));
    }
    let (uuid, st, calib, sks, rep) = common_checks(&mut log, &a);
    enroll::check_not_refused(&a.enroll).unwrap_or_else(|e| log.die(1, &e));
    let en = enroll::load(&a.enroll).unwrap_or_else(|e| log.die(1, &e));
    if rep.generation < en.generation {
        log.die(1, &format!("store à la génération {} < {} du MANIFEST : époque antérieure à l'enrôlement, rien servi", rep.generation, en.generation));
    }
    let passcode = enroll::serve_passcode(&a.enroll, &en, a.passcode.as_deref()).unwrap_or_else(|e| log.die(1, &e));
    let fail = sepd::serve::load_failures(&a.store).unwrap_or_else(|e| log.die(1, &e));
    if x2c.is_some_and(|m| m != X2cMode::Create) {
        x2c::check_failures(&fail).unwrap_or_else(|e| log.die(1, &e));
    }
    let hrlb = std::fs::read(a.store.join(epoch::HRLB)).map_err(|e| e.to_string())
        .and_then(|b| sep_proto::sbio_gate::check_biolockout_record(&b).map(|()| b).map_err(|e| e.to_string()))
        .unwrap_or_else(|e| log.die(1, &format!("{}: {e}", a.store.join(epoch::HRLB).display())));
    // X2-A : le dossier des deux fichiers est contrôlé lui aussi avant tout périphérique.
    let x2 = x2.map(|mode| {
        let keybag = std::fs::read(&en.keybag).unwrap_or_else(|e| log.die(1, &format!("{}: {e}", en.keybag.display())));
        let dir = Path::new(x2::DIR);
        let saved = match mode {
            x2::Mode::Creer => x2::prepare(dir).map(|()| None),
            x2::Mode::Relire => x2::load(dir, &keybag).map(Some),
        };
        log.line(&format!("sepd x2a {mode:?} (X2-A, règle ouverte, sans doigt) : jamais de match, jamais de socket"));
        (saved.unwrap_or_else(|e| log.die(1, &e)), keybag)
    });
    if x2b {
        log.line("sepd x2b (X2-B, règle cbio, sans doigt) : jamais de match, jamais de socket, aucun fichier d'essai");
    }
    // X2-D : comme X2-A, le dossier des deux fichiers est contrôlé avant tout périphérique.
    let x2c = x2c.map(|mode| {
        let dir = Path::new(x2c::DIR);
        let keybag = std::fs::read(&en.keybag).unwrap_or_else(|e| log.die(1, &format!("{}: {e}", en.keybag.display())));
        let saved = match mode {
            X2cMode::Session => Ok(None),
            X2cMode::Create => x2::prepare(dir).map(|()| None),
            X2cMode::Reopen => x2::load(dir, &keybag).map(Some),
        };
        log.line(&format!("sepd {} (règle cbio, {}) : jamais de socket", mode.label(), if mode == X2cMode::Create { "sans doigt" } else { "DEUX poses de doigt" }));
        (mode, saved.unwrap_or_else(|e| log.die(1, &e)), keybag)
    });
    let max_passes = if x2c.is_some() { x2c::MAX_IMAGES } else { sep_proto::sbio_gate::MATCH_PASSES_MAX };
    let variant = sep_proto::sbio_gate::MatchVariant::from_bits(SERVE_VARIANT).unwrap_or_else(|| log.die(1, "match_variant"));
    log.line(&format!(
        "sepd serve (natif uid {}) : store {} (génération {}), enrôlement {} (génération {}), {} lockers, HRLB {} o, refus d'affilée {} (grant {}), passes max {}",
        enroll::UID, a.store.display(), rep.generation, a.enroll.display(), en.generation, st.lockers.len(), hrlb.len(), fail.refus, fail.grant,
        max_passes
    ));
    // ---- xART: thread on /dev/sep_native, from now on ----
    let mut d = Daemon::new(st, uuid);
    d.max_saves = None; // mk31 : le budget vivant du noyau (8 + 4 par passe ouverte) fait foi
    let xart_dead = spawn_xart(&mut log, d);
    // ---- EP 0x12 : chaîne de login native (notre keybag, le passcode), jouée par le noyau après le 0x71 ----
    let kb_s = en.keybag.to_string_lossy().into_owned();
    let mut child = spawn_sks(&mut log, &sks, &["run", "--native-chain", &kb_s, "--passcode-stdin", "--uid", "1000", "--dev", "/dev/sep_sks"], passcode);
    let edir = a.enroll.clone();
    let (sks_done, sks_end) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let st = child.wait();
        // Recorded before anything is logged: a blocked stderr must not delay it.
        let code = st.as_ref().ok().and_then(|s| s.code());
        let noted = enroll::note_refusal(&edir, code);
        ts_line(&format!("sks_setenv terminé : {st:?}"));
        match noted {
            Ok(false) => {}
            Ok(true) => ts_line(&format!("PASSCODE REFUSÉ par le SEP : {} écrit ; sepd serve ne redémarrera pas tant que ce fichier existe", edir.join(enroll::REFUSED).display())),
            Err(e) => ts_line(&format!("PASSCODE REFUSÉ par le SEP, et refus NON enregistré ({e}) : NE PAS relancer sepd serve")),
        }
        let _ = sks_done.send(code); // lu par `x2a_run`, `x2b_run` et `sepd x2c` seulement
    });
    // ---- sbio: device, sensor, init ----
    let mut slog = |s: &str| ts_line(&format!("sbio: {s}"));
    let t0 = std::time::Instant::now();
    let mut serve = sbiod::serve::Serve::new(variant, max_passes, fail, {
        let dir = a.store.clone();
        Box::new(move |f| sepd::serve::save_failures(&dir, f))
    });
    let (devf, spi, ready, pwr) = match open_sbio() {
        Ok(x) => x,
        Err(e) => {
            log.line(&format!("sbio: preflight/ouverture en échec ({e}) : rien envoyé sur sbio ; unavailable"));
            if x2.is_some() {
                xart_calm(&xart_dead);
                log.die(1, "sepd x2a : aucune trame 0x22 envoyée");
            }
            if x2b {
                xart_calm(&xart_dead);
                log.die(1, "sepd x2b : aucun pas envoyé");
            }
            if x2c.is_some() {
                xart_calm(&xart_dead);
                log.die(1, "sepd x2c : aucun pas envoyé");
            }
            serve.dead = Some(e);
            serve_socket(&mut log, &mut |_t, ev, _c| {
                ev(sbiod::serve::Event::Result(sbiod::serve::Outcome::Unavailable));
                sbiod::serve::Outcome::Unavailable
            })
        }
    };
    // Power on (mesa_power_on): low 40 ms, high, 60 ms ; off on every exit (`quit`, stop signal, PowerOff on a panic).
    std::thread::sleep(std::time::Duration::from_millis(sbiod::hw::PWR_PRE_MS));
    let _off = PowerOff;
    if let Err(e) = sensor_on(&pwr) {
        serve.dead = Some(format!("alimentation capteur : {e}"));
    }
    std::thread::sleep(std::time::Duration::from_millis(sbiod::hw::PWR_ON_MS));
    let mut sensor = sbiod::hw::HwSensor::new(spi, ready, &pwr);
    let mut dlog = |s: &str| ts_line(&format!("sbio: {s}"));
    let mut sep = EpochSep {
        dev: sbiod::hw::SepDev { f: devf, log: &mut dlog, rx: None, biolockout_out: None, biolockout_written: 0, lock501: None },
        store: a.store.clone(),
        enroll: None,
        kept: 0,
    };
    let mut m = sbiod::Mesa { s: &mut sensor, log: &mut slog };
    if serve.dead.is_none() {
        match sbiod::serve::init(&mut sep, &mut m, &calib, &en.imports, &hrlb) {
            Ok(()) => log.line(&format!("sepd serve: init OK en {} ms{}", t0.elapsed().as_millis(), if x2.is_some() || x2b || x2c.is_some() { String::new() } else { format!(" ; en attente sur {}", sepd::serve::SOCK) })),
            Err(e) => {
                log.line(&format!("sepd serve: init en ÉCHEC ({e}) ; toute demande -> unavailable (pas de relance ; reboot)"));
                serve.dead = Some(e);
            }
        }
    }
    if let Some((saved, keybag)) = x2 {
        let end = match &serve.dead {
            Some(e) => x2::End::NotSent(format!("init : {e}")),
            None => x2a_run(&mut log, &sks_end, saved, &keybag),
        };
        log.line(&format!("VERDICT sepd x2a : {}", end.line()));
        xart_calm(&xart_dead);
        log.die(end.code(), &format!("sepd x2a terminé (code {})", end.code()));
    }
    if x2b {
        let end = match &serve.dead {
            Some(e) => x2b::End::NotSent(format!("init : {e}")),
            None => x2b_run(&sks_end),
        };
        log.line(&format!("VERDICT sepd x2b : {}", end.line()));
        xart_calm(&xart_dead);
        log.die(end.code(), &format!("sepd x2b terminé (code {})", end.code()));
    }
    if let Some((mode, saved, keybag)) = x2c {
        let ready = match &serve.dead {
            Some(e) => Err(format!("init : {e}")),
            None => x2c_dev(&sks_end).and_then(|mut f| x2c::dev_load(&mut f, saved.as_ref()).map(|()| f)),
        };
        let end = match ready {
            Err(e) => x2c::End::NotSent(e),
            Ok(dev) => {
                let mut live = X2cLive { dev, mode, sep: &mut sep, m: &mut m, serve: &mut serve, xart_dead: &xart_dead };
                let (end, made) = x2c::run(&mut live, mode, &mut |s| ts_line(s));
                if end == x2c::End::Created { x2c::keep(Path::new(x2c::DIR), &made, &keybag) } else { end }
            }
        };
        log.line(&format!("VERDICT sepd {} : {}", mode.label(), end.line()));
        xart_calm(&xart_dead);
        log.die(end.code(), &format!("sepd {} terminé (code {})", mode.label(), end.code()));
    }
    serve_socket(&mut log, &mut |t, ev, cancel| {
        if xart_dead.load(std::sync::atomic::Ordering::SeqCst) {
            serve.dead.get_or_insert_with(|| "xART arrêté".into());
        }
        sbiod::serve::verify(&mut sep, &mut m, &mut serve, t, ev, cancel)
    })
}

/// Binds /run/sepd/sock (dir 0755, socket 0660, owner = root, the caller) and serves connections one at a time.
fn serve_socket(
    log: &mut Log,
    verify: &mut sepd::serve::VerifyFn,
) -> ! {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    if let Err(e) = std::fs::DirBuilder::new().recursive(true).mode(0o755).create(sepd::serve::SOCK_DIR) {
        log.die(7, &format!("{}: {e}", sepd::serve::SOCK_DIR));
    }
    let l = std::os::unix::net::UnixListener::bind(sepd::serve::SOCK).unwrap_or_else(|e| log.die(7, &format!("bind {}: {e}", sepd::serve::SOCK)));
    if let Err(e) = std::fs::set_permissions(sepd::serve::SOCK, std::fs::Permissions::from_mode(0o660)) {
        log.die(7, &format!("chmod {}: {e}", sepd::serve::SOCK));
    }
    log.line(&format!("socket {} (0660) : une demande à la fois", sepd::serve::SOCK));
    for c in l.incoming() {
        match c {
            Ok(s) => sepd::serve::handle_conn(s, &mut |x| log.line(x), verify),
            Err(e) => log.line(&format!("accept: {e}")),
        }
    }
    log.die(7, "listener closed")
}
