//! X2-C : `sepd x2c` contre un faux noyau et un faux SEP (`sep-proto/tests/x2c_sep`), avec la VRAIE passe de service
//! (`sbiod::serve::verify`) et un faux capteur. Données synthétiques, aucun périphérique.
#[path = "../../sep-proto/tests/x2c_sep/mod.rs"]
mod x2c_sep;
use sbiod::serve::{verify, Event, Failures, Outcome, Serve};
use sbiod::{CmdErr, Mesa, SepEvent, Sensor};
use sep_proto::sbio_gate as sg;
use sep_proto::x2c_gate::*;
use sepd::x2c::{self, End};
use std::cell::RefCell;
use std::process::Command;
use std::rc::Rc;
use x2c_sep::*;

/// Capteur qui rend, à chaque pose, l'image suivante de la liste ; liste vide = aucun doigt.
struct Finger {
    state: u8,
    polls: u32,
    t: u64,
    images: Vec<u8>,
}
impl Sensor for Finger {
    fn xfer(&mut self, tx: &[u8], rx: bool) -> Result<Vec<u8>, String> {
        self.polls += 1;
        match tx[1] {
            0x10 => {
                match self.state {
                    0x11 if self.polls >= 2 && !self.images.is_empty() => self.state = 0x07,
                    0x10 if self.polls >= 3 => self.state = 0,
                    _ => {}
                }
                let mut r = vec![0u8; tx.len()];
                r[7..11].copy_from_slice(&[0x80, 0x20, 0x00, 0x10]);
                r[14] = self.state;
                if self.state == 0x07 {
                    r[20] = 0x72;
                }
                Ok(r)
            }
            0x13 => {
                (self.state, self.polls) = (0x11, 0);
                Ok(vec![self.images.remove(0); tx.len()])
            }
            op => {
                self.polls = 0;
                self.state = match op {
                    0x40 => 0x11,
                    0x41 => 0x10,
                    _ => 0,
                };
                Ok(if rx { vec![0; tx.len()] } else { vec![] })
            }
        }
    }
    fn power(&mut self, _: bool) -> Result<(), String> {
        Ok(())
    }
    fn ready(&mut self) -> Option<bool> {
        None
    }
    fn sleep_ms(&mut self, ms: u64) {
        self.t += ms;
    }
    fn now_ms(&mut self) -> u64 {
        self.t += 1;
        self.t
    }
}

/// Le relais sbio du faux noyau, avec le rangement du HRLB d'`EpochSep`.
struct Relay {
    k: Rc<RefCell<Kernel>>,
    kept: u32,
    disk_full: bool,
}
impl sbiod::Sep for Relay {
    fn cmd(&mut self, op: u8, p: &[u8]) -> Result<Vec<u8>, String> {
        self.cmd_x(op, p).map_err(|e| format!("{e:?}"))
    }
    fn cmd_x(&mut self, op: u8, p: &[u8]) -> Result<Vec<u8>, CmdErr> {
        if op == sg::OP_IMG_PARAMS {
            assert_eq!(p.len(), 0x97, "sbiod ne donne que la trame de service");
        }
        self.k.borrow_mut().sbio(op, p).map_err(|e| match e {
            SbioErr::NotSent => CmdErr::NotSent("EPERM".into()),
            SbioErr::Halted => CmdErr::Fatal("EIO".into()),
        })
    }
    fn keep_biolockout(&mut self, _: &[u8]) -> Result<String, String> {
        if self.disk_full {
            return Err("ENOSPC".into());
        }
        self.kept += 1;
        Ok("hrlb".into())
    }
    fn listen(&mut self, _: u64) -> Result<Option<SepEvent>, String> {
        Ok(None)
    }
    fn last_lock(&self) -> Option<u16> {
        Some(0x0228)
    }
}

struct Live<'a, 'b> {
    k: Rc<RefCell<Kernel>>,
    sep: Relay,
    m: Mesa<'b, Finger>,
    serve: &'a mut Serve,
}
impl x2c::Sep for Live<'_, '_> {
    fn step(&mut self, ask: X2cAsk) -> std::io::Result<Option<Vec<u8>>> {
        self.k.borrow_mut().play(&encode_cmd(ask)).map_err(std::io::Error::from_raw_os_error)
    }
    fn verify(&mut self, ms: u64, ev: &mut dyn FnMut(Event)) -> Outcome {
        verify(&mut self.sep, &mut self.m, self.serve, ms, ev, &mut || false)
    }
    fn cancel(&mut self) {
        let _ = sbiod::Sep::cmd_x(&mut self.sep, sg::OP_CANCEL, &[]);
    }
    fn dead(&self) -> Option<String> {
        self.serve.dead.clone()
    }
    fn kept(&self) -> u32 {
        self.sep.kept
    }
}

struct Ran {
    end: End,
    log: String,
    refus: Vec<u32>,
    k: Rc<RefCell<Kernel>>,
    made: Vec<Vec<u8>>,
}

fn go(images: &[u8], faults: &[(usize, Fault)], w: World, disk_full: bool) -> Ran {
    go_on(Kernel::new(faults, w), images, disk_full)
}
fn go_on(k: Kernel, images: &[u8], disk_full: bool) -> Ran {
    let mode = k.gate.mode();
    let k = Rc::new(RefCell::new(k));
    let refus = Rc::new(RefCell::new(vec![]));
    let r2 = refus.clone();
    let v = sg::MatchVariant::from_bits(112).unwrap();
    let mut serve = Serve::new(v, x2c::MAX_IMAGES, Failures::default(), Box::new(move |f| {
        r2.borrow_mut().push(f.refus);
        Ok(())
    }));
    let mut sensor = Finger { state: 0, polls: 0, t: 0, images: images.to_vec() };
    let sbio_log = RefCell::new(String::new());
    let mut slog = |s: &str| sbio_log.borrow_mut().push_str(&format!("{s}\n"));
    let mut log = String::new();
    let (end, made) = {
        let mut live = Live {
            k: k.clone(),
            sep: Relay { k: k.clone(), kept: 0, disk_full },
            m: Mesa { s: &mut sensor, log: &mut slog },
            serve: &mut serve,
        };
        x2c::run(&mut live, mode, &mut |s| log.push_str(&format!("{s}\n")))
    };
    drop(serve);
    assert!(!k.borrow().halted, "{log}");
    assert!(k.borrow().params.len() <= 8 && k.borrow().sent.iter().filter(|s| s.0 == 8 && s.2 == 0x09).count() <= 2);
    assert!(!k.borrow().sent.iter().any(|s| s.0 == 8 && s.2 == 0x03));
    let all = format!("{log}{}{}", end.line(), sbio_log.borrow()).to_lowercase();
    for bad in ["c1c1c1", "d2d2d2", "5a5a5a", "6b6b6b", "e7e7e7", "x2-constante", "90, 90, 90", "231, 231, 231"] {
        assert!(!all.contains(bad), "{bad} dans {all}");
    }
    let refus = refus.borrow().clone();
    Ran { end, log, refus, k, made }
}
const GOOD: [u8; 2] = [F_STRANGER, F_ENROLLED];
fn code(faults: &[(usize, Fault)], w: World) -> i32 {
    go(&GOOD, faults, w, false).end.code()
}

#[test]
fn success_exits_0_with_clear_finger_lines() {
    let r = go(&GOOD, &[], World::default(), false);
    assert_eq!(r.end, End::Success, "{}", r.log);
    assert_eq!((r.end.code(), r.refus), (0, vec![1, 2, 0]), "le mauvais doigt compte, le bon remet à zéro");
    let l: Vec<&str> = r.log.lines().filter(|l| l.starts_with("DOIGT")).collect();
    assert_eq!(l.len(), 6, "{l:#?}");
    assert!(l[..3].iter().all(|x| !x.contains("ton doigt enregistré")) && l[0].contains("un doigt que tu n'as PAS enregistré"));
    assert!(l[1].contains("POSE MAINTENANT un doigt que tu n'as PAS enregistré") && l[1].contains("60 secondes") && l[2].contains("RETIRE"));
    assert!(l[3].contains("2 sur 2") && l[4].contains("POSE MAINTENANT ton doigt enregistré") && l[5].contains("RETIRE"));
    assert_eq!(r.log.lines().filter(|l| l.starts_with("X2-C #") && l.contains("EP 0x")).count(), 24);
    assert!(r.log.contains("satisfait 1, type 3, état 2, catacombe égal, condensé égal"), "{}", r.log);
    let k = r.k.borrow();
    assert_eq!((k.saves, k.acked, k.asked.len()), (7, 7, 26));
}

#[test]
fn every_exit_code() {
    let d = World::default();
    for s in [X2C_5B, X2C_8B, X2C_8C] {
        for f in [Fault::Accept, Fault::OtherClear] {
            assert_eq!(code(&[(s, f)], d), 10);
            assert_eq!(code(&[(s, f), (s, Fault::Save)], d), 10);
        }
    }
    assert_eq!(code(&[], World { rule_refuses: true, ..d }), 12);
    assert_eq!(code(&[(X2C_7B, Fault::OtherClear)], d), 11);
    assert_eq!(code(&[], World { no_credit: true, ..d }), 11);
    for i in 0..X2C_STEPS {
        for f in [Fault::Save, Fault::SaveBefore] {
            let c = code(&[(i, f)], d);
            assert_eq!(c, if (i, f) == (0, Fault::SaveBefore) { 1 } else { 11 }, "{i} {f:?}");
        }
        if !matches!(X2C_PLAN[i].act, X2cAct::Pass(_)) {
            assert_eq!(code(&[(i, Fault::Silence)], d), 11);
        }
        if i > X2C_PASS2 {
            let r = go(&GOOD, &[(i, Fault::LateBefore)], d, false);
            assert!(r.end.code() == 11 && r.end.line().contains("8 minutes"), "{}", r.end.line());
        }
    }
}

/// Mauvais doigt reconnu, bon doigt refusé, pas de doigt, images illisibles : NON CONCLUANT, aucune passe de plus.
#[test]
fn wrong_fingers_stop_the_run() {
    let d = World::default();
    let n09 = |r: &Ran| r.k.borrow().sent.iter().filter(|s| s.0 == 8 && s.2 == 0x09).count();
    let r = go(&[F_ENROLLED, F_ENROLLED], &[], d, false);
    assert!(r.end.code() == 11 && n09(&r) == 1 && r.end.line().contains("mauvais doigt"), "{}", r.end.line());
    assert!(r.log.contains("il ne devait pas") || r.log.contains("ne devait pas"));
    let r = go(&[F_STRANGER, F_STRANGER], &[], d, false);
    assert!(r.end.code() == 11 && n09(&r) == 2 && r.refus == [1, 2], "{}", r.end.line());
    let r = go(&[], &[], d, false);
    assert!(r.end.code() == 11 && n09(&r) == 0 && r.refus.is_empty() && r.end.line().contains("aucune image"), "{}", r.end.line());
    assert!(r.k.borrow().params.is_empty(), "aucun mot sans doigt");
    let b = F_BAD_IMAGE;
    let r = go(&[b, b, F_STRANGER, b, F_ENROLLED], &[], d, false);
    assert!(r.end.code() == 0 && n09(&r) == 2 && r.refus == [1, 2, 0], "{}", r.log);
    let r = go(&[b; 9], &[], d, false);
    assert!(r.end.code() == 11 && n09(&r) == 0 && r.k.borrow().params.len() == 4, "{}", r.end.line());
    let r = go(&[F_BROKEN, F_ENROLLED], &[], d, false);
    assert!(r.end.code() == 11 && n09(&r) == 0, "{}", r.end.line());
    // Le SEP refuse le 0x06 : sbiod ne le voit pas, le noyau arrête la passe avant le 0x09.
    let r = go(&GOOD, &[(X2C_PASS1, Fault::Refuse06)], d, false);
    assert!(r.end.code() == 11 && n09(&r) == 0 && r.refus.is_empty() && r.end.line().contains("0x06"), "{} {:?}", r.end.line(), r.refus);
    assert_eq!(r.k.borrow().sent.iter().filter(|s| s.0 == 8).last().unwrap().2, 0x0b, "capture close");
}

#[test]
fn hrlb_not_kept_stops_after_the_first_pass() {
    let r = go(&GOOD, &[], World::default(), true);
    assert!(r.end.code() == 11 && r.end.line().contains("HRLB") && r.k.borrow().params.len() == 1, "{}", r.end.line());
}

#[test]
fn nothing_sent_exits_1_and_the_counter_must_be_zero() {
    let r = go(&GOOD, &[(0, Fault::SaveBefore)], World::default(), false);
    assert!(r.end.code() == 1 && r.k.borrow().sent.is_empty(), "{}", r.end.line());
    assert!(x2c::check_failures(&Failures::default()).is_ok());
    for (refus, grant) in [(1, 0), (2, 0), (3, 1), (0, 1)] {
        assert!(x2c::check_failures(&Failures { refus, grant }).is_err());
    }
}

#[test]
fn command_line_refuses_before_any_device() {
    let run = |a: &[&str]| Command::new(env!("CARGO_BIN_EXE_sepd")).args(a).output().unwrap();
    for a in [&["x2c"][..], &["x2c", "--store", "/x"], &["x2c", "creer", "--store", "/x", "--calib", "/x"], &["x2d"], &["x2d", "autre", "--store", "/x", "--calib", "/x"]] {
        assert_eq!(run(a).status.code(), Some(64), "{a:?}");
    }
    let o = run(&["x2c", "--store", "/nonexistent-x2c", "--calib", "/x"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("not an epoch store"));
}

/// X2-D : `creer` garde les fichiers, `relire` les reprend après un reboot, et seul le doigt enregistré ouvre la clé.
#[test]
fn x2d_create_then_reopen() {
    let d = World::default();
    let dir = std::env::temp_dir().join(format!("x2d-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    sepd::x2::prepare(&dir).unwrap();
    let r = go_on(Kernel::x2d(X2cMode::Create, &[], d), &[], false);
    assert_eq!((r.end.clone(), r.made.len()), (End::Created, 2), "{}", r.log);
    assert!(!r.log.contains("DOIGT") && r.refus.is_empty() && r.log.contains("X2-D creer #4"));
    assert_eq!(x2c::keep(&dir, &r.made, b"keybag"), End::Created);
    // Rien n'est écrasé.
    assert_eq!(x2c::keep(&dir, &r.made, b"keybag").code(), 11);
    assert!(sepd::x2::prepare(&dir).is_err() && sepd::x2::load(&dir, b"autre keybag").is_err());
    let s = sepd::x2::load(&dir, b"keybag").unwrap();
    assert_eq!(encode_load(&s.rk, &s.enc).unwrap(), kept());
    std::fs::remove_dir_all(&dir).unwrap();

    let again = |images: &[u8], w| go_on(Kernel::x2d(X2cMode::Reopen, &[], w), images, false);
    let r = again(&GOOD, d);
    assert_eq!((r.end.clone(), r.refus.clone(), r.made.len()), (End::Success, vec![1, 2, 0], 0), "{}", r.log);
    assert_eq!(r.log.lines().filter(|l| l.starts_with("X2-D relire #") && l.contains("EP 0x")).count(), 13);
    assert_eq!(again(&[F_ENROLLED], d).end.code(), 11);
    assert_eq!(again(&[F_STRANGER, F_STRANGER], d).end.code(), 11);
    assert_eq!(again(&GOOD, World { rule_refuses: true, ..d }).end.code(), 12);
    assert_eq!(x2c::keep(std::path::Path::new("/nonexistent-x2d"), &[], b"k").code(), 11);
}
