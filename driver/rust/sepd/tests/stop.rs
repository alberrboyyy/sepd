//! Clean stop (`src/stop.rs`, `docs/sepd_serve.md` §11), on the real `sepd` binary. A pseudo-terminal stands for
//! `/dev/sep_native`: the test writes SEP requests on the master side; `tcflow` suspends the output of the slave, which
//! holds sepd exactly in the write of its reply (SAVE staged, not switched). No SEP, synthetic bytes only.
use sep_proto::word::Word;
use sep_proto::xart::*;
use sep_proto::xart_gate::RecHdr;
use sepd::epoch::{self, Phase};
use sepd::stop::{self, SIGHUP, SIGINT, SIGTERM};
use sepd::{parse_uuid, Daemon, Store};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const U: [u8; 16] = [0xe0; 16];
const OS: &str = "375ac68e71094f35a7ec8706c6a59c03";
const O_NOCTTY: i32 = 0o400;
const TCOOFF: i32 = 0;
const TCOON: i32 = 1;
const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;

extern "C" {
    fn grantpt(fd: i32) -> i32;
    fn unlockpt(fd: i32) -> i32;
    fn ptsname_r(fd: i32, buf: *mut u8, len: usize) -> i32;
    fn tcgetattr(fd: i32, t: *mut u8) -> i32;
    fn tcsetattr(fd: i32, act: i32, t: *const u8) -> i32;
    fn cfmakeraw(t: *mut u8);
    fn tcflow(fd: i32, action: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn signal(sig: i32, handler: usize) -> usize;
}

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sepd-stop-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn small_epoch(name: &str) -> PathBuf {
    let d = tmpdir(name);
    let src = d.join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("master_1.bin"), [1u8; 1138]).unwrap();
    fs::write(src.join("master_2.bin"), [2u8; 857]).unwrap();
    fs::write(src.join("os_uuid"), OS).unwrap();
    epoch::init(&src, &d.join("epoch")).unwrap();
    d.join("epoch")
}

/// A locker SAVE (127 bytes): short enough to reach sepd in one read of the pseudo-terminal.
fn save() -> (Word, Vec<u8>) {
    let mut b = U.to_vec();
    b.extend_from_slice(&[0xcc; 111]);
    (Word::new(EP_XART, 0x18, OP_SAVE_LOCKER, 0x7f, 0xbd89_0100), b)
}

struct Dev {
    master: File,
    slave: File,
    path: String,
}

fn dev() -> Dev {
    let open = |p: &str| OpenOptions::new().read(true).write(true).custom_flags(O_NOCTTY).open(p).unwrap();
    let master = open("/dev/ptmx");
    let mut name = [0u8; 64];
    let mut termios = [0u64; 32]; // larger than struct termios
    // SAFETY: valid fds; `name` and `termios` are writable and large enough for the calls.
    unsafe {
        assert_eq!(grantpt(master.as_raw_fd()), 0);
        assert_eq!(unlockpt(master.as_raw_fd()), 0);
        assert_eq!(ptsname_r(master.as_raw_fd(), name.as_mut_ptr(), name.len()), 0);
    }
    let path = String::from_utf8_lossy(&name).trim_end_matches('\0').to_string();
    let slave = open(&path);
    let t = termios.as_mut_ptr().cast::<u8>();
    // SAFETY: as above.
    unsafe {
        assert_eq!(tcgetattr(slave.as_raw_fd(), t), 0);
        cfmakeraw(t);
        assert_eq!(tcsetattr(slave.as_raw_fd(), 0, t), 0);
    }
    Dev { master, slave, path }
}

impl Dev {
    fn flow(&self, action: i32) {
        // SAFETY: valid fd.
        assert_eq!(unsafe { tcflow(self.slave.as_raw_fd(), action) }, 0);
    }
    fn send_save(&mut self) {
        let (w, b) = save();
        let mut rec = RecHdr { seq: 7, w, len: b.len() as u32 }.encode().to_vec();
        rec.extend_from_slice(&b);
        self.master.write_all(&rec).unwrap();
    }
    fn read_ack(&mut self) {
        let mut a = [0u8; 16];
        self.master.read_exact(&mut a).unwrap();
        assert_eq!(a[..4], 7u32.to_le_bytes(), "reply to the SAVE");
    }
}

/// `sepd --store … --dev …` with SIGINT set to `sigint` (the test runner may itself have it ignored).
fn sepd(store: &Path, dev: &Dev, sigint: usize) -> Child {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sepd"));
    c.arg("--store").arg(store).arg("--os-uuid-file").arg(store.join("os_uuid")).args(["--dev", &dev.path]);
    c.stdin(Stdio::null()).stderr(Stdio::piped());
    // SAFETY: `signal` is allowed between fork and exec.
    unsafe {
        c.pre_exec(move || {
            signal(SIGINT, sigint);
            Ok(())
        });
    }
    c.spawn().unwrap()
}

fn send(c: &Child, sig: i32) {
    // SAFETY: the pid of our own child, not reaped yet.
    assert_eq!(unsafe { kill(c.id() as i32, sig) }, 0);
}

fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let t = Instant::now();
    while !ok() {
        assert!(t.elapsed() < Duration::from_secs(10), "timeout: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn exit_code(c: &mut Child) -> Option<i32> {
    until("exit of sepd", || c.try_wait().unwrap().is_some());
    c.wait().unwrap().code()
}

fn last_phase(dir: &Path) -> Option<Phase> {
    epoch::Rec::parse(fs::read_to_string(dir.join("journal")).unwrap().lines().last()?).ok().map(|r| r.phase)
}

fn assert_save_switched(dir: &Path) {
    let r = epoch::inspect(dir).unwrap();
    assert!(r.ok.is_ok() && r.open.is_none(), "{r:?}");
    assert_eq!(r.generation, 1);
    assert_eq!(fs::read(dir.join(format!("locker_save_{}.bin", "e0".repeat(16)))).unwrap(), save().1);
}

/// The signal arrives while the reply of a SAVE is leaving: sepd stays, the switch ends, then it exits.
#[test]
fn signal_during_a_save_waits_for_the_commit() {
    for (sig, name, code) in [(SIGTERM, "SIGTERM", 143), (SIGINT, "SIGINT", 130), (SIGHUP, "SIGHUP", 129)] {
        let store = small_epoch(&format!("during-{sig}"));
        let mut d = dev();
        d.flow(TCOOFF);
        let mut c = sepd(&store, &d, SIG_DFL);
        d.send_save();
        until("SAVE staged", || store.join(format!("locker_save_{}.bin.next", "e0".repeat(16))).exists());
        send(&c, sig);
        std::thread::sleep(Duration::from_millis(300));
        assert!(c.try_wait().unwrap().is_none(), "stopped with the SAVE open");
        assert_eq!(last_phase(&store), Some(Phase::Intent));
        d.flow(TCOON);
        d.read_ack();
        assert_eq!(exit_code(&mut c), Some(code));
        assert_save_switched(&store);
        let mut err = String::new();
        c.stderr.take().unwrap().read_to_string(&mut err).unwrap();
        assert!(err.contains(&format!("arrêt propre sur {name} (code {code})")), "{err}");
    }
}

#[test]
fn signal_at_rest_stops_at_once() {
    for (sig, code) in [(SIGTERM, 143), (SIGINT, 130), (SIGHUP, 129)] {
        let store = small_epoch(&format!("rest-{sig}"));
        let d = dev();
        let mut c = sepd(&store, &d, SIG_DFL);
        let mut err = BufReader::new(c.stderr.take().unwrap()).lines();
        assert!(err.any(|l| l.unwrap().contains("EPOCH store")));
        let t = Instant::now();
        send(&c, sig);
        assert_eq!(exit_code(&mut c), Some(code));
        assert!(t.elapsed() < Duration::from_secs(2));
        assert_eq!(epoch::inspect(&store).unwrap().generation, 0);
    }
}

/// `sepd &` in a script: SIGINT ignored by the parent stays ignored, SIGTERM still stops.
#[test]
fn sigint_ignored_by_the_parent_stays_ignored() {
    let store = small_epoch("ignored");
    let d = dev();
    let mut c = sepd(&store, &d, SIG_IGN);
    let mut err = BufReader::new(c.stderr.take().unwrap()).lines();
    assert!(err.any(|l| l.unwrap().contains("EPOCH store")));
    send(&c, SIGINT);
    std::thread::sleep(Duration::from_millis(200));
    assert!(c.try_wait().unwrap().is_none());
    send(&c, SIGTERM);
    assert_eq!(exit_code(&mut c), Some(143));
}

/// Nobody reads stderr any more (EPIPE on every line): the SAVE is still acknowledged AND switched, sepd keeps running.
#[test]
fn closed_stderr_does_not_break_a_save() {
    let store = small_epoch("stderr");
    let mut d = dev();
    let mut c = sepd(&store, &d, SIG_DFL);
    drop(c.stderr.take());
    d.send_save();
    until("SAVE switched", || last_phase(&store) == Some(Phase::Acked));
    d.read_ack();
    std::thread::sleep(Duration::from_millis(100));
    assert!(c.try_wait().unwrap().is_none(), "sepd died on a log line");
    send(&c, SIGTERM);
    assert_eq!(exit_code(&mut c), Some(143));
    assert_save_switched(&store);
}

/// `serve` and `enroll` refuse a store with an open SAVE, whatever the cut point, and leave it untouched.
#[test]
fn open_save_refused_by_serve_and_enroll() {
    for step in [None, Some(epoch::STEP_PREV), Some(epoch::STEP_SWITCH)] {
        let store = small_epoch(&format!("open-{step:?}"));
        let mut dm = Daemon::new(Store::load(&store).unwrap(), parse_uuid(OS).unwrap());
        let (w, b) = save();
        dm.answer(&w, &b).unwrap();
        if let Some(s) = step {
            dm.store.epoch.as_mut().unwrap().commit_steps(s).unwrap();
        }
        drop(dm);
        let state = || {
            let mut v: Vec<_> = fs::read_dir(&store).unwrap().map(|e| e.unwrap().file_name()).collect();
            v.sort();
            (v, fs::read(store.join("journal")).unwrap())
        };
        let before = state();
        for cmd in ["serve", "enroll"] {
            let e = store.with_file_name("enroll");
            let out = Command::new(env!("CARGO_BIN_EXE_sepd"))
                .arg(cmd)
                .arg("--store")
                .arg(&store)
                .args(["--calib", "/nonexistent", "--enroll"])
                .arg(&e)
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{err}");
            assert!(err.contains("SAVE xART non soldé (rang 1") && err.contains("docs/store_persistant.md"), "{err}");
            assert!(!e.exists() && state() == before, "{cmd} {step:?}: something was written");
        }
    }
}

/// `sks_setenv` must stay stoppable: the blocked mask of sepd is not passed on.
#[test]
fn child_does_not_inherit_the_blocked_signals() {
    stop::block(); // this test thread only
    let blocked = |fix: bool| {
        let mut c = Command::new("grep");
        c.args(["SigBlk", "/proc/self/status"]);
        if fix {
            stop::unblock_in_child(&mut c);
        }
        let out = String::from_utf8(c.output().unwrap().stdout).unwrap();
        u64::from_str_radix(out.split_whitespace().nth(1).unwrap(), 16).unwrap() & (1 << (SIGTERM - 1))
    };
    assert_ne!(blocked(false), 0, "the mask is inherited by default");
    assert_eq!(blocked(true), 0);
}
