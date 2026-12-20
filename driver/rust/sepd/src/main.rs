//! sepd: serves EP 0x13 (xART) of `sep_native` through `/dev/sep_native`. See `lib.rs` for the policy and
//! `driver/rust/kmod/SEP_NATIVE.md` for the interface and the test plan.
//!
//! Usage: sepd [--store DIR] [--os-uuid-file FILE] [--dev PATH] [--locker-strip-uuid | --locker-verbatim]
//!   defaults: /var/lib/sepd, /etc/sepd/os_uuid, /dev/sep_native.
//! Every exchange is logged to stderr and appended to DIR/sepd.log. Any error = exit WITHOUT replying.
//! Epoch store (DIR holds a `journal`, `docs/store_persistant.md`): stderr only (journald), no sepd.log in the store,
//! and each SAVE is switched (`Daemon::commit`) right after its reply has been accepted by the kernel.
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
    let mut buf = vec![0u8; REC_MAX];
    loop {
        let n = match f.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => log.die(3, &format!("read: {e} (EIO = sep_native Halted, see dmesg)")),
        };
        let (h, b) = RecHdr::decode(&buf[..n]).unwrap_or_else(|e| log.die(3, &format!("bad record from kernel: {e}")));
        let w = h.w;
        log.line(&format!(
            "< seq {} TAG {:#04x} TYPE {:#04x} ({}) PARAM {:#04x} DATA {:#010x} B {} o",
            h.seq, w.tag, w.ty, op_name(w.ty).unwrap_or("?"), w.param, w.data, b.len()
        ));
        let r = d.answer(&w, b).unwrap_or_else(|e| log.die(4, &format!("seq {}: {e} (no reply sent)", h.seq)));
        let mut rec = RecHdr { seq: h.seq, w: r.w, len: r.a.len() as u32 }.encode().to_vec();
        rec.extend_from_slice(&r.a);
        if let Err(e) = f.write_all(&rec) {
            log.die(5, &format!("write seq {}: {e} (reply refused by the kernel? see dmesg)", h.seq));
        }
        log.line(&format!(
            "> seq {} TYPE {:#04x} PARAM {:#04x} DATA {:#010x} A {} o : {}",
            h.seq, r.w.ty, r.w.param, r.w.data, r.a.len(), r.what
        ));
        match d.commit() {
            Ok(Some(l)) => log.line(&format!("  seq {}: {l}", h.seq)),
            Ok(None) => {}
            Err(e) => log.die(6, &format!("seq {}: {e} (ACK sent; the next start resolves this SAVE)", h.seq)),
        }
    }
}
