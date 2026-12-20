//! sepd: serves EP 0x13 (xART) of `sep_native` through `/dev/sep_native`. See `lib.rs` for the policy and
//! `driver/rust/kmod/SEP_NATIVE.md` for the interface and the test plan.
//!
//! Usage: sepd [--store DIR] [--os-uuid-file FILE] [--dev PATH] [--locker-strip-uuid | --locker-verbatim]
//!   defaults: /var/lib/sepd, /etc/sepd/os_uuid, /dev/sep_native.
//! Every exchange is logged to stderr and appended to DIR/sepd.log. Any error = exit WITHOUT replying.
//! Epoch store (DIR holds a `journal`, `docs/store_persistant.md`): stderr only (journald), no sepd.log in the store,
//! and each SAVE is switched (`Daemon::commit`) right after its reply has been accepted by the kernel.
//!
//! mk30 service (`docs/sepd_serve.md`), root, store = epoch store only:
//!   sepd serve --store DIR --calib FILE --catacomb DIR
//!     xART (/dev/sep_native) in a thread + sbio init (/dev/sep_sbio, sensor) ONCE, then the socket /run/sepd/sock
//!   sepd reset-failures DIR   grants ONE attempt after 3 consecutive refusals (refused at 4), next start of serve
//!
//! Store tool (no device, no SEP):
//!   sepd store init FROM TO   creates the epoch store TO from a sealed state/store-linux-* FROM (read only)
//!   sepd store status DIR     journal, generation, manifest, HRLB, recovery notes (read only)
//!   sepd store verify DIR     files == journal ? exit 0 : exit 1 (read only)
use sep_proto::xart::op_name;
use sep_proto::xart_gate::{RecHdr, REC_MAX};
use sepd::{epoch, parse_uuid, Daemon, Store, DEFAULT_DEV, DEFAULT_STORE, DEFAULT_UUID_FILE};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::exit;
use std::time::{SystemTime, UNIX_EPOCH};

struct Log(Option<File>);

impl Log {
    fn line(&mut self, s: &str) {
        let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let l = format!("{}.{:03} {s}", t.as_secs(), t.subsec_millis());
        eprintln!("{l}");
        if let Some(f) = self.0.as_mut() {
            let _ = writeln!(f, "{l}").and_then(|()| f.sync_data());
        }
    }
    fn die(&mut self, code: i32, s: &str) -> ! {
        self.line(&format!("STOP: {s}"));
        exit(code)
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
        serve_cmd(&all[1..]);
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
            Ok(n) => n,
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
        let r = match d.answer(&w, b) {
            Ok(r) => r,
            Err(e) => return (4, format!("seq {}: {e} (no reply sent)", h.seq)),
        };
        let mut rec = RecHdr { seq: h.seq, w: r.w, len: r.a.len() as u32 }.encode().to_vec();
        rec.extend_from_slice(&r.a);
        if let Err(e) = f.write_all(&rec) {
            return (5, format!("write seq {}: {e} (reply refused by the kernel? see dmesg)", h.seq));
        }
        log.line(&format!(
            "> seq {} TYPE {:#04x} PARAM {:#04x} DATA {:#010x} A {} o : {}",
            h.seq, r.w.ty, r.w.param, r.w.data, r.a.len(), r.what
        ));
        match d.commit() {
            Ok(Some(l)) => log.line(&format!("  seq {}: {l}", h.seq)),
            Ok(None) => {}
            Err(e) => return (6, format!("seq {}: {e} (ACK sent; the next start resolves this SAVE)", h.seq)),
        }
    }
}

fn ts_line(s: &str) {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    eprintln!("{}.{:03} {s}", t.as_secs(), t.subsec_millis());
}

/// Powers the sensor off when dropped (every path out of `serve`, panics included).
struct PowerOff<'a>(&'a sbiod::hw::Line);
impl Drop for PowerOff<'_> {
    fn drop(&mut self) {
        let r = self.0.set(false);
        std::thread::sleep(std::time::Duration::from_millis(sbiod::hw::PWR_OFF_MS));
        ts_line(&format!("sbio: capteur éteint (gpio0 {} = 0) : {r:?}", sbiod::hw::PWR_LINE));
    }
}

/// `/dev/sep_sbio` with the HRLB of each 0x70 kept in the epoch store (`epoch::put_hrlb`: current -> prev, new).
struct EpochSep<'a> {
    dev: sbiod::hw::SepDev<'a>,
    store: PathBuf,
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
    fn keep_biolockout(&mut self, rec: &[u8]) -> Result<String, String> {
        epoch::put_hrlb(&self.store, rec).map_err(|e| format!("{}: {e}", self.store.join(epoch::HRLB).display()))?;
        Ok(format!("{} (précédent -> {})", self.store.join(epoch::HRLB).display(), epoch::HRLB_PREV))
    }
}

/// match_variant of mk29 (and of the mk30 insmod): keybag chain + 0x70 + macOS tail.
const SERVE_VARIANT: u32 = sep_proto::sbio_gate::MV_KEYBAG_CHAIN | sep_proto::sbio_gate::MV_PLAY_70 | sep_proto::sbio_gate::MV_TAIL_MACOS;
const SBIO_DEV: &str = "/dev/sep_sbio";
/// Wait for /dev/sep_sbio (same bound as the mk29 script: 600 × 0.1 s).
const SBIO_WAIT_MS: u64 = 60_000;

fn serve_cmd(args: &[String]) -> ! {
    let usage = || -> ! {
        eprintln!("usage: sepd serve --store DIR --calib FILE --catacomb DIR");
        exit(64)
    };
    let (mut store, mut calibf, mut catdir) = (None::<PathBuf>, None::<PathBuf>, None::<PathBuf>);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let v = it.next().map(PathBuf::from).unwrap_or_else(|| usage());
        match a.as_str() {
            "--store" => store = Some(v),
            "--calib" => calibf = Some(v),
            "--catacomb" => catdir = Some(v),
            _ => usage(),
        }
    }
    let (Some(store), Some(calibf), Some(catdir)) = (store, calibf, catdir) else { usage() };
    let mut log = Log(None);
    // ---- everything checked BEFORE any device is opened (nothing sent on error) ----
    if !epoch::is_epoch(&store) {
        log.die(1, &format!("{}: not an epoch store (no journal) ; `sepd store init` first", store.display()));
    }
    let sock = Path::new(sepd::serve::SOCK);
    if sock.exists() {
        log.die(1, &format!("{} exists (another sepd serve, or a previous one this boot: reboot)", sock.display()));
    }
    let uuid = std::fs::read_to_string(store.join(epoch::OS_UUID)).map_err(|e| e.to_string()).and_then(|s| parse_uuid(&s))
        .unwrap_or_else(|e| log.die(1, &format!("OS UUID of the store: {e}")));
    let st = Store::load(&store).unwrap_or_else(|e| log.die(1, &format!("store {}: {e}", store.display())));
    let fail = sepd::serve::load_failures(&store).unwrap_or_else(|e| log.die(1, &e));
    let calib = std::fs::read(&calibf).map_err(|e| format!("{}: {e}", calibf.display())).and_then(|b| sbiod::check_calib(&b).map(|()| b))
        .unwrap_or_else(|e| log.die(1, &format!("calibration: {e}")));
    let imports = sbiod::load_catacomb_store(&catdir).unwrap_or_else(|e| log.die(1, &format!("catacomb: {e}")));
    let hrlb = std::fs::read(store.join(epoch::HRLB)).map_err(|e| e.to_string())
        .and_then(|b| sep_proto::sbio_gate::check_biolockout_record(&b).map(|()| b).map_err(|e| e.to_string()))
        .unwrap_or_else(|e| log.die(1, &format!("{}: {e}", store.join(epoch::HRLB).display())));
    let variant = sep_proto::sbio_gate::MatchVariant::from_bits(SERVE_VARIANT).unwrap_or_else(|| log.die(1, "match_variant"));
    log.line(&format!(
        "sepd serve: store {} (rank {}), {} lockers, catacomb {} blob(s), HRLB {} o, refus d'affilée {} (grant {}), passes max {}",
        store.display(), st.epoch.as_ref().map_or(0, |e| e.rank), st.lockers.len(), imports.len(), hrlb.len(), fail.refus, fail.grant,
        sep_proto::sbio_gate::MATCH_PASSES_MAX
    ));
    // ---- xART: thread on /dev/sep_native, from now on ----
    let mut d = Daemon::new(st, uuid);
    d.max_saves = None; // mk31 : le budget vivant du noyau (8 + 4 par passe ouverte) fait foi
    let mut f = OpenOptions::new().read(true).write(true).open(DEFAULT_DEV).unwrap_or_else(|e| log.die(2, &format!("{DEFAULT_DEV}: {e}")));
    let xart_dead = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let xd = xart_dead.clone();
    std::thread::spawn(move || {
        let mut l = Log(None);
        let (code, why) = xart_loop(&mut d, &mut f, &mut l);
        l.line(&format!("STOP xART ({code}): {why} ; sbio side -> unavailable"));
        xd.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    // ---- sbio: device, sensor, init ----
    let mut slog = |s: &str| ts_line(&format!("sbio: {s}"));
    let t0 = std::time::Instant::now();
    while !Path::new(SBIO_DEV).exists() && t0.elapsed().as_millis() < u128::from(SBIO_WAIT_MS) {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let mut serve = sbiod::serve::Serve::new(variant, sep_proto::sbio_gate::MATCH_PASSES_MAX, fail, {
        let dir = store.clone();
        Box::new(move |f| sepd::serve::save_failures(&dir, f))
    });
    let hwr = (|| -> Result<_, String> {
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
        Ok((devf, spi, ready, pwr))
    })();
    let (devf, spi, ready, pwr) = match hwr {
        Ok(x) => x,
        Err(e) => {
            log.line(&format!("sbio: preflight/ouverture en échec ({e}) : rien envoyé sur sbio ; unavailable"));
            serve.dead = Some(e);
            serve_socket(&mut log, &mut |_t, ev, _c| {
                ev(sbiod::serve::Event::Result(sbiod::serve::Outcome::Unavailable));
                sbiod::serve::Outcome::Unavailable
            })
        }
    };
    // Power on (mesa_power_on): low 40 ms, high, 60 ms ; off on every exit (PowerOff).
    std::thread::sleep(std::time::Duration::from_millis(sbiod::hw::PWR_PRE_MS));
    let _off = PowerOff(&pwr);
    if let Err(e) = pwr.set(true) {
        serve.dead = Some(format!("alimentation capteur : {e}"));
    }
    std::thread::sleep(std::time::Duration::from_millis(sbiod::hw::PWR_ON_MS));
    let mut sensor = sbiod::hw::HwSensor::new(spi, ready, &pwr);
    let mut dlog = |s: &str| ts_line(&format!("sbio: {s}"));
    let mut sep = EpochSep {
        dev: sbiod::hw::SepDev { f: devf, log: &mut dlog, rx: None, biolockout_out: None, biolockout_written: 0, lock501: None },
        store: store.clone(),
    };
    let mut m = sbiod::Mesa { s: &mut sensor, log: &mut slog };
    if serve.dead.is_none() {
        match sbiod::serve::init(&mut sep, &mut m, &calib, &imports, &hrlb) {
            Ok(()) => log.line(&format!("sepd serve: init OK en {} ms ; en attente sur {}", t0.elapsed().as_millis(), sepd::serve::SOCK)),
            Err(e) => {
                log.line(&format!("sepd serve: init en ÉCHEC ({e}) ; toute demande -> unavailable (pas de relance ; reboot)"));
                serve.dead = Some(e);
            }
        }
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
