//! sbiod — J5 relay (see `lib.rs`). Usage (root):
//!   sbiod preflight                     checks bufsiz of spidev, the spidev node, gpio0 (sysfs only, opens nothing)
//!   sbiod run [--dev P] [--log FILE] [--upto patch|params|calib|pass2|enroll-start] [--calib FILE]
//!                                       run up to the patch (default), the params, the calibration, the end of the
//!                                       2nd macOS pass, or E-ENROLL-START (2nd pass, then ONE 0x03 and 90 s of
//!                                       listening; kernel allow_sbio_bio=1) (calib, pass2, enroll-start need
//!                                       --calib); sensor powered off at the end in every path; prints the VERDICT
//!   sbiod calib-prepare --from DIR --out FILE
//!                                       builds the calibration file from the four c12 0x5b A8 files (offline)
//!   sbiod power-off                     drives gpio0 196 low (teardown from the run script's trap)
//! Exit code: 0 = the verdict aimed at (`success`), 1 = any other verdict, 2 = preflight / device / file error
//! (nothing sent).
use sbiod::hw::{self, HwSensor, Line, SepDev, Spi};
use sbiod::{calib_from_c12, check_calib, success, Mesa, Upto};
use std::cell::RefCell;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::exit;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct Logger(RefCell<Option<File>>);

impl Logger {
    fn line(&self, s: &str) {
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let l = format!("{}.{:03} {s}", t.as_secs(), t.subsec_millis());
        eprintln!("{l}");
        if let Some(f) = self.0.borrow_mut().as_mut() {
            let _ = writeln!(f, "{l}").and_then(|()| f.sync_data());
        }
    }
}

struct Preflight {
    spidev: PathBuf,
    gpio: PathBuf,
}

/// Sensor side always; `dev` (the SEP relay node) only for `run` (the run script calls `preflight` BEFORE loading
/// sep_native, so a sensor-side problem stops everything before the first word to the SEP).
fn preflight(dev: Option<&Path>, log: &Logger) -> Result<Preflight, String> {
    let bufsiz = hw::spidev_bufsiz()?;
    if bufsiz < hw::NEED_BUFSIZ {
        return Err(format!(
            "spidev bufsiz = {bufsiz} < {} (modprobe spidev bufsiz=65536)",
            hw::NEED_BUFSIZ
        ));
    }
    let spidev = hw::find_spidev()?;
    let gpio = hw::find_gpio0()?;
    if let Some(d) = dev.filter(|d| !d.exists()) {
        return Err(format!(
            "{} absent (sep_native allow_sbio_relay=1 et VERDICT sbio : VIVANT ?)",
            d.display()
        ));
    }
    log.line(&format!(
        "preflight OK : spidev bufsiz {bufsiz}, {}, gpio0 = {}",
        spidev.display(),
        gpio.display()
    ));
    Ok(Preflight { spidev, gpio })
}

/// Powers the sensor off when dropped (every path, panics included).
struct Power<'a> {
    line: Line,
    log: &'a Logger,
}

impl Drop for Power<'_> {
    fn drop(&mut self) {
        let r = self.line.set(false);
        std::thread::sleep(Duration::from_millis(hw::PWR_OFF_MS));
        self.log.line(&format!(
            "capteur éteint (gpio0 {} = 0) : {r:?}",
            hw::PWR_LINE
        ));
    }
}

fn power_off(log: &Logger) -> Result<(), String> {
    let l = Line::request(&hw::find_gpio0()?, hw::PWR_LINE, Some(false))?;
    std::thread::sleep(Duration::from_millis(hw::PWR_OFF_MS));
    drop(l);
    log.line(&format!("power-off : gpio0 {} = 0", hw::PWR_LINE));
    Ok(())
}

fn main() {
    let mut args = std::env::args().skip(1);
    let cmd = args.next().unwrap_or_default();
    let (mut dev, mut logf) = (PathBuf::from("/dev/sep_sbio"), None::<PathBuf>);
    let (mut upto, mut calibf, mut from, mut out) = (
        Upto::Patch,
        None::<PathBuf>,
        None::<PathBuf>,
        None::<PathBuf>,
    );
    let mut enroll_uid: Option<u32> = None;
    let mut catacombdir: Option<PathBuf> = None;
    let mut biolockoutf: Option<PathBuf> = None;
    let mut biolockout_outf: Option<PathBuf> = None;
    // mk25 (allow_sks=25) : variante de la passe de match, à zéro par défaut (= mk24). Bits = sbio_gate::MV_*.
    let mut mv_bits: u32 = 0;
    // mk28 : boucle de passes (absente = la passe unique mk27, inchangée).
    let (mut passes, mut max_refus, mut interpass, mut sensor_stop, mut pass_window_s) =
        (None::<u32>, None::<u32>, None::<String>, None::<String>, None::<u64>);
    let usage = || -> ! {
        eprintln!(
            "usage: sbiod preflight|run|power-off [--dev /dev/sep_sbio] [--log FILE] [--upto patch|params|calib|pass2|enroll-start|enroll-probe|enroll-gate|enroll-gate-j39|enroll-j41|import-catacomb|match-probe|bit2-match] [--uid N] [--calib FILE] [--catacomb DIR] [--biolockout FILE] [--m06-postpone 0|1] [--m06-uid 1f5|ffffffff] [--m06-flags 0|1] [--skip-28 0|1] [--biolockout-out FILE] [--passes 1..8 [--max-refus 1..4] [--interpass macos|mk27] [--sensor-stop 41|30] [--pass-window 10..120]]\n       sbiod calib-prepare --from DIR --out FILE"
        );
        exit(64)
    };
    while let Some(a) = args.next() {
        match (a.as_str(), args.next()) {
            ("--dev", Some(v)) => dev = v.into(),
            ("--log", Some(v)) => logf = Some(v.into()),
            ("--calib", Some(v)) => calibf = Some(v.into()),
            ("--catacomb", Some(v)) => catacombdir = Some(v.into()),
            ("--biolockout", Some(v)) => biolockoutf = Some(v.into()),
            ("--from", Some(v)) => from = Some(v.into()),
            ("--out", Some(v)) => out = Some(v.into()),
            ("--uid", Some(v)) => enroll_uid = Some(v.parse().unwrap_or_else(|_| usage())),
            // mk25 : chaque option n'admet QUE la valeur mk24 ou la valeur de la variante (tout le reste → usage).
            ("--m06-postpone", Some(v)) => match v.as_str() {
                "0" => {}
                "1" => mv_bits |= sep_proto::sbio_gate::MV_POSTPONE,
                _ => usage(),
            },
            ("--m06-uid", Some(v)) => match v.trim_start_matches("0x").to_ascii_lowercase().as_str() {
                "1f5" => {}
                "ffffffff" => mv_bits |= sep_proto::sbio_gate::MV_UID_ANY,
                _ => usage(),
            },
            ("--m06-flags", Some(v)) => match v.trim_start_matches("0x").trim_start_matches('0') {
                "" => {}
                "1" => mv_bits |= sep_proto::sbio_gate::MV_FOR_UNLOCK,
                _ => usage(),
            },
            ("--skip-28", Some(v)) => match v.as_str() {
                "0" => {}
                "1" => mv_bits |= sep_proto::sbio_gate::MV_SKIP_28,
                _ => usage(),
            },
            // mk27 : UN 0x70 SaveBioLockoutRecord après le verdict ; l'enregistrement HRLB va dans FILE (ne doit pas exister).
            ("--biolockout-out", Some(v)) => {
                mv_bits |= sep_proto::sbio_gate::MV_PLAY_70;
                biolockout_outf = Some(v.into());
            }
            // mk28 : plusieurs passes dans la même session (noyau : match_passes >= N ; --interpass macos = match_variant bit6).
            ("--passes", Some(v)) => passes = Some(v.parse().unwrap_or_else(|_| usage())),
            ("--max-refus", Some(v)) => max_refus = Some(v.parse().unwrap_or_else(|_| usage())),
            ("--interpass", Some(v)) => interpass = Some(v),
            ("--sensor-stop", Some(v)) => sensor_stop = Some(v),
            ("--pass-window", Some(v)) => pass_window_s = Some(v.parse().unwrap_or_else(|_| usage())),
            ("--upto", Some(v)) => {
                upto = match v.as_str() {
                    "patch" => Upto::Patch,
                    "params" => Upto::Params,
                    "calib" => Upto::Calib,
                    "pass2" => Upto::Pass2,
                    "enroll-start" => Upto::EnrollStart,
                    // uid filled in after the loop (--uid may come in any order; required for enroll-probe).
                    "enroll-probe" => Upto::EnrollProbe(0),
                    // J36 : uid 1000 et credential de test FIXES (sbio_gate), --uid refusé.
                    "enroll-gate" => Upto::EnrollGate,
                    // J39 : comme enroll-gate, précédé de 0x6b, 0x2d(0xffffffff), 0x6b (init catacombe macOS).
                    "enroll-gate-j39" => Upto::EnrollGateJ39,
                    "enroll-j41" => Upto::EnrollJ41,
                    "import-catacomb" => Upto::ImportCatacomb,
                    "match-probe" => Upto::MatchProbe,
                    "bit2-match" => Upto::Bit2Match,
                    _ => usage(),
                }
            }
            _ => usage(),
        }
    }
    if matches!(upto, Upto::EnrollGate | Upto::EnrollGateJ39 | Upto::EnrollJ41) && enroll_uid.is_some() {
        usage();
    }
    if let Upto::EnrollProbe(_) = upto {
        match enroll_uid {
            Some(u) => upto = Upto::EnrollProbe(u),
            None => usage(),
        }
    }
    let log =
        Logger(RefCell::new(logf.and_then(|p| {
            OpenOptions::new().create(true).append(true).open(p).ok()
        })));
    let die = |code: i32, s: &str| -> ! {
        log.line(&format!("STOP : {s}"));
        exit(code)
    };
    match cmd.as_str() {
        "preflight" => {
            preflight(None, &log).unwrap_or_else(|e| die(2, &e));
        }
        "power-off" => power_off(&log).unwrap_or_else(|e| die(2, &e)),
        "calib-prepare" => {
            let (Some(from), Some(out)) = (from, out) else {
                usage()
            };
            let blob = calib_from_c12(&from).unwrap_or_else(|e| die(2, &e));
            let tmp = out.with_extension("tmp");
            std::fs::write(&tmp, &blob)
                .and_then(|()| std::fs::rename(&tmp, &out))
                .unwrap_or_else(|e| die(2, &format!("{} : {e}", out.display())));
            log.line(&format!(
                "calibration écrite : {} ({} o, sha256 {})",
                out.display(),
                blob.len(),
                sbiod::CALIB_SHA256
            ));
        }
        "run" => {
            // Calibration file checked before anything is opened (nothing sent on error).
            let calib = match (upto, &calibf) {
                (Upto::Calib | Upto::Pass2 | Upto::EnrollStart | Upto::EnrollProbe(_) | Upto::EnrollGate | Upto::EnrollGateJ39 | Upto::EnrollJ41 | Upto::ImportCatacomb | Upto::MatchProbe | Upto::Bit2Match, None) => die(2, "--upto calib|pass2|enroll-start|enroll-probe|enroll-gate|enroll-gate-j39|enroll-j41|import-catacomb|match-probe|bit2-match exige --calib FILE"),
                (_, Some(f)) => {
                    let b = std::fs::read(f).unwrap_or_else(|e| die(2, &format!("{} : {e}", f.display())));
                    check_calib(&b).unwrap_or_else(|e| die(2, &e));
                    log.line(&format!("calibration {} : {} o, sha256 OK", f.display(), b.len()));
                    Some(b)
                }
                (_, None) => None,
            };
            // Catacomb store loaded and LTFC-validated before anything is opened (import-catacomb / match-probe).
            let imports = if matches!(upto, Upto::ImportCatacomb | Upto::MatchProbe | Upto::Bit2Match) {
                let d = catacombdir.as_deref().unwrap_or_else(|| {
                    die(2, "--upto import-catacomb|match-probe|bit2-match exige --catacomb DIR")
                });
                let v = sbiod::load_catacomb_store(d).unwrap_or_else(|e| die(2, &e));
                log.line(&format!(
                    "catacombe : {} blob(s) LTFC chargés depuis {} (ordre d'import)",
                    v.len(),
                    d.display()
                ));
                v
            } else {
                Vec::new()
            };
            // mk28 : réglages de la boucle de passes, validés AVANT toute ouverture.
            let cfg = match passes {
                None => {
                    if max_refus.is_some() || interpass.is_some() || sensor_stop.is_some() || pass_window_s.is_some() {
                        die(2, "--max-refus / --interpass / --sensor-stop / --pass-window exigent --passes N");
                    }
                    None
                }
                Some(n) => {
                    if upto != Upto::Bit2Match {
                        die(2, "--passes n'est admis qu'avec --upto bit2-match");
                    }
                    if !(1..=sep_proto::sbio_gate::MATCH_PASSES_MAX).contains(&n) {
                        die(2, &format!("--passes {n} : 1..{} attendu", sep_proto::sbio_gate::MATCH_PASSES_MAX));
                    }
                    let mr = max_refus.unwrap_or(1);
                    if !(1..=sbiod::MAX_REFUS_CEIL).contains(&mr) {
                        die(2, &format!("--max-refus {mr} : 1..{} attendu (5 refus verrouillent la biométrie)", sbiod::MAX_REFUS_CEIL));
                    }
                    match interpass.as_deref().unwrap_or("macos") {
                        "macos" => mv_bits |= sep_proto::sbio_gate::MV_TAIL_MACOS,
                        "mk27" => {}
                        o => die(2, &format!("--interpass {o} : macos ou mk27")),
                    }
                    let stop = match sensor_stop.as_deref().unwrap_or("41") {
                        "41" | "0x41" => sbiod::SensorStop::EndCapture41,
                        "30" | "0x30" => sbiod::SensorStop::Stop30,
                        o => die(2, &format!("--sensor-stop {o} : 41 ou 30")),
                    };
                    let w = pass_window_s.unwrap_or(60);
                    if !(10..=120).contains(&w) {
                        die(2, &format!("--pass-window {w} : 10..120 s attendu"));
                    }
                    log.line(&format!("boucle de passes : --passes {n} --max-refus {mr} --interpass {} --sensor-stop {} --pass-window {w}", interpass.as_deref().unwrap_or("macos"), sensor_stop.as_deref().unwrap_or("41")));
                    Some(sbiod::PassCfg { passes: n, max_refus: mr, stop, window_ms: w * 1000 })
                }
            };
            // mk25 : variante de passe, validée AVANT toute ouverture (combinaison impossible côté macOS → refus).
            let variant = sep_proto::sbio_gate::MatchVariant::from_bits(mv_bits)
                .unwrap_or_else(|| die(2, "variante de passe refusée : --m06-postpone 1 et --m06-flags 1 sont exclusifs (le kext ne pose +0x04 que si matchFlags & 0x109 == 0)"));
            if mv_bits != 0 && upto != Upto::Bit2Match {
                die(2, "--m06-postpone/--m06-uid/--m06-flags/--skip-28/--biolockout-out ne sont admis qu'avec --upto bit2-match");
            }
            if let Some(p) = &biolockout_outf {
                if p.exists() {
                    die(2, &format!("--biolockout-out {} existe déjà (jamais écrasé)", p.display()));
                }
                if !p.parent().is_some_and(|d| d.is_dir()) {
                    die(2, &format!("--biolockout-out {} : dossier parent absent", p.display()));
                }
                log.line(&format!("0x70 après le verdict : ACTIVÉ, enregistrement HRLB → {} (noyau : match_variant bit5 + xart_save_policy=2 requis)", p.display()));
            }
            log.line(&format!(
                "variante de passe : match_variant {:#04x} (postpone={} uid_any={} for_unlock={} skip_28={} play_70={} tail_macos={}){}",
                variant.bits(), variant.postpone, variant.uid_any, variant.for_unlock, variant.skip_28, variant.play_70, variant.tail_macos,
                if mv_bits == 0 { " = mk24 exact" } else { "" }
            ));
            // allow_sks=24 : enregistrement HRLB (0x71) optionnel, structure vérifiée AVANT toute ouverture.
            let biolockout = match (&biolockoutf, upto) {
                (Some(_), u) if u != Upto::Bit2Match => die(2, "--biolockout n'est admis qu'avec --upto bit2-match"),
                (Some(f), _) => {
                    let b = std::fs::read(f).unwrap_or_else(|e| die(2, &format!("{} : {e}", f.display())));
                    sep_proto::sbio_gate::check_biolockout_record(&b)
                        .unwrap_or_else(|e| die(2, &format!("{} : pas un enregistrement HRLB valide (0x69 ou 0x7e o) ({e})", f.display())));
                    log.line(&format!("biolockout : {} ({} o, HRLB, corps NON interprété) → 0x71 après la chaîne EP 0x12", f.display(), b.len()));
                    Some(b)
                }
                (None, _) => None,
            };
            log.line(&format!("cible : {upto:?}"));
            let p = preflight(Some(&dev), &log).unwrap_or_else(|e| die(2, &e));
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&dev)
                .unwrap_or_else(|e| die(2, &format!("{} : {e}", dev.display())));
            let spi = Spi::open(&p.spidev).unwrap_or_else(|e| die(2, &e));
            let ready = Line::request(&p.gpio, hw::READY_LINE, None)
                .inspect_err(|e| {
                    log.line(&format!(
                        "broche prête indisponible ({e}) : pauses fixes seulement"
                    ))
                })
                .ok();
            let pwr =
                Line::request(&p.gpio, hw::PWR_LINE, Some(false)).unwrap_or_else(|e| die(2, &e));
            // Power on (mesa_power_on): low 40 ms, high, 60 ms. From here the guard powers off in every path.
            std::thread::sleep(Duration::from_millis(hw::PWR_PRE_MS));
            let power = Power {
                line: pwr,
                log: &log,
            };
            if let Err(e) = power.line.set(true) {
                drop(power);
                die(2, &e);
            }
            std::thread::sleep(Duration::from_millis(hw::PWR_ON_MS));
            log.line(&format!(
                "capteur alimenté (gpio0 {} = 1), spi 8 MHz mode 1",
                hw::PWR_LINE
            ));
            let mut sensor = HwSensor::new(spi, ready, &power.line);
            let (mut l1, mut l2) = (|s: &str| log.line(s), |s: &str| log.line(s));
            let mut sep = SepDev {
                f,
                log: &mut l1,
                rx: None,
                biolockout_out: biolockout_outf.clone(),
                biolockout_written: 0,
                lock501: None,
            };
            let mut m = Mesa {
                s: &mut sensor,
                log: &mut l2,
            };
            let v = sbiod::run_p(&mut sep, &mut m, upto, calib.as_deref(), &imports, biolockout.as_deref(), &variant, cfg.as_ref());
            drop(sensor);
            drop(power);
            log.line(&v.line());
            exit(if success(upto, &v) { 0 } else { 1 });
        }
        _ => usage(),
    }
}
