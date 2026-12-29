//! X2-C (`docs/x2c_match_context.md` §4 and §5, `docs/x2_refkey_protocol.md` §14): `sepd x2c`, kernel allow_sks=37. FINGER.
//! Played 2026-12-29. X2-D (§16) is the same run with the plans `creer` and `relire`; NEVER PLAYED ON HARDWARE.
//!
//! The kernel builds every frame, puts the context handle in the `0x06` itself and keeps every value. This side asks for the
//! steps in order, plays the two match passes with the service code (`sbiod::serve::verify`), tells which finger to put down,
//! and draws the conclusion (`x2c_gate::judge`). No key, rule, context, template or clear text ever reaches this process.
use sbiod::serve::{Event, Failures, Outcome};
use sep_proto::x2c_gate::{
    encode_cmd, judge_mode, X2cAct, X2cAsk, X2cMode, X2cOutcome, X2cRec, X2cVerdict, X2cWant, encode_load, X2C_CATACOMB_EQUAL, X2C_COMPARED, X2C_DB_EQUAL,
    X2C_IMAGES_MAX, X2C_REC_LEN, X2D_PAYLOAD_MAX,
};
use crate::x2::{self, Saved};
use sep_proto::sks_refkey::{RefkeyBlob, RefkeyEnc};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

const ECANCELED: i32 = 125;
const ETIMEDOUT: i32 = 110;
/// Wait for the finger, each time it is asked.
pub const POSE_MS: u64 = 60_000;
/// Passes of the session as `sbiod` counts them: every image, two passes.
pub const MAX_IMAGES: u32 = 2 * X2C_IMAGES_MAX as u32;

/// How the run ended. The exit codes of `sepd x2c`, read by `pending/x2c_refkey.sh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// Real match, `K_b` opened with C1 and the right clear text, every refusal and every witness (0).
    Success,
    /// X2-D `creer`: the key exists and is refused without a finger (0).
    Created,
    /// `K_b` opened without a real match (10).
    DeadTrack(String),
    /// Real match, context satisfied, `K_b` still refused (12).
    BioRefused(String),
    /// Proves nothing (11).
    Inconclusive(String),
    /// Nothing of the run was sent (1).
    NotSent(String),
}

impl End {
    pub fn code(&self) -> i32 {
        match self {
            End::Success | End::Created => 0,
            End::NotSent(_) => 1,
            End::DeadTrack(_) => 10,
            End::Inconclusive(_) => 11,
            End::BioRefused(_) => 12,
        }
    }
    pub fn line(&self) -> String {
        match self {
            End::Success => "RÉUSSI : le vrai doigt ouvre K_b avec C1 ; aucun autre essai ne l'ouvre".into(),
            End::Created => "CRÉÉE : la clé à règle biométrique existe et refuse de s'ouvrir sans doigt ; reste à la relire après un reboot".into(),
            End::DeadTrack(s) => format!("PISTE MORTE : {s}"),
            End::BioRefused(s) => format!("DOIGT RECONNU, CLÉ REFUSÉE : {s}"),
            End::Inconclusive(s) => format!("NON CONCLUANT : {s}"),
            End::NotSent(s) => format!("ARRÊT avant envoi : {s}"),
        }
    }
}

/// The first pass costs one refusal: the counter must start from 0. Checked before any device.
pub fn check_failures(f: &Failures) -> Result<(), String> {
    if f.refus == 0 && f.grant == 0 {
        return Ok(());
    }
    Err(format!(
        "compteur de refus à {} (grant {}) : X2-C commence par un doigt refusé et exige 0. Déverrouiller une fois avec le doigt enregistré par le service habituel, puis redémarrer",
        f.refus, f.grant
    ))
}

/// What the run needs: the kernel steps, and the service match pass.
pub trait Sep {
    /// `None` = the window of a pass is open, there is no record to read.
    fn step(&mut self, ask: X2cAsk) -> std::io::Result<Option<Vec<u8>>>;
    /// `sbiod::serve::verify`, once.
    fn verify(&mut self, timeout_ms: u64, ev: &mut dyn FnMut(Event)) -> Outcome;
    /// The closing `0x0b`, best effort: the kernel refuses it when there is no capture to close.
    fn cancel(&mut self);
    /// Why the sbio session is dead, if it is.
    fn dead(&self) -> Option<String>;
    /// HRLB records kept in the store so far.
    fn kept(&self) -> u32;
}

/// One step of `/dev/sep_x2`: one write, never cut nor repeated, then its record.
pub fn dev_step(f: &mut File, mode: X2cMode, ask: X2cAsk) -> std::io::Result<Option<Vec<u8>>> {
    let cmd = encode_cmd(ask);
    if f.write(&cmd)? != cmd.len() {
        return Err(std::io::Error::other("écriture partielle"));
    }
    if matches!(ask, X2cAsk::Play(s) if matches!(mode.plan()[s].act, X2cAct::Pass(_))) {
        return Ok(None);
    }
    let mut b = vec![0u8; X2C_REC_LEN + X2D_PAYLOAD_MAX];
    let n = f.read(&mut b)?;
    b.truncate(n);
    Ok(Some(b))
}

/// X2-D: the two files kept between `creer` and `relire`, in the form of `x2.rs`.
pub const DIR: &str = "/var/lib/sepd-x2d";

/// X2-D `relire`: hands the kept key and data to the kernel. Nothing goes to the SEP.
pub fn dev_load(f: &mut File, saved: Option<&Saved>) -> Result<(), String> {
    let Some(s) = saved else { return Ok(()) };
    let b = encode_load(&s.rk, &s.enc).map_err(|e| e.to_string())?;
    match f.write(&b) {
        Ok(n) if n == b.len() => Ok(()),
        r => Err(format!("clé relue refusée par le noyau ({r:?}, raison dans dmesg)")),
    }
}
/// X2-D `creer`: writes the files, once every step ended as wanted.
pub fn keep(dir: &Path, made: &[Vec<u8>], keybag: &[u8]) -> End {
    let r = match made {
        [rk, enc] => RefkeyBlob::parse(rk).and_then(|rk| Ok(Saved { rk, enc: RefkeyEnc::parse(enc)? })).map_err(|e| e.to_string()),
        _ => Err(format!("{} morceaux rendus par le noyau, 2 attendus", made.len())),
    };
    let r = r.and_then(|s| {
        // Short: a stop waits for the three files, never for the SEP.
        let _section = crate::stop::section();
        x2::save(dir, &s, keybag)
    });
    match r {
        Ok(()) => End::Created,
        Err(e) => End::Inconclusive(format!("les pas sont bons, mais les fichiers ne sont pas gardés ({e})")),
    }
}

/// One line of the report. Codes only.
fn report(mode: X2cMode, r: &X2cRec) -> String {
    let i = usize::from(r.step);
    let p = &mode.plan()[i];
    let frame = match p.act {
        X2cAct::Query(_) => format!("EP 0x08 {:#04x}", r.sub),
        X2cAct::Context(_) => "EP 0x0a ContextCreate".into(),
        X2cAct::Policy(_) => "EP 0x0a VerifyPolicy".into(),
        X2cAct::Externalize(_) => "EP 0x0a Externalize".into(),
        X2cAct::Pass(_) => format!("EP 0x08, {} image(s)", r.sub),
        _ => format!("EP 0x12 TAG 0x22 TYPE {:#04x}", r.txn),
    };
    let codes = match r.verdict {
        X2cVerdict::Silence | X2cVerdict::Interrupted => "aucun code".into(),
        X2cVerdict::Satisfied | X2cVerdict::NotSatisfied => {
            let eq = |bit| if r.flags & bit != 0 { "égal" } else { "différent" };
            let cmp = if r.flags & X2C_COMPARED != 0 {
                format!(", catacombe {}, condensé {}", eq(X2C_CATACOMB_EQUAL), eq(X2C_DB_EQUAL))
            } else {
                String::new()
            };
            format!("satisfait {}, type {}, état {}{cmp}", u8::from(r.verdict == X2cVerdict::Satisfied), r.sub, r.state)
        }
        _ => format!("PARAM {}, état {:#x}", r.param, r.state),
    };
    let saves = if r.saves != 0 { format!(" ; {} SAVE xART", r.saves) } else { String::new() };
    format!("{} #{i} [{}] {} : {frame} ; {codes} ; {:?}{saves}", mode.label(), p.n, p.name, r.verdict)
}

/// What the person must do, on the screen: every line starts with « DOIGT » (the script shows only those and the verdicts).
fn which(enrolled: bool) -> &'static str {
    if enrolled { "ton doigt enregistré" } else { "un doigt que tu n'as PAS enregistré" }
}

/// One pass: the finger, again after a refused image, at most `X2C_IMAGES_MAX` images.
fn pass(sep: &mut dyn Sep, enrolled: bool, log: &mut dyn FnMut(&str)) -> Outcome {
    let f = which(enrolled);
    log(&format!("DOIGT {} sur 2 : prépare {f}. Ne pose rien encore, attends la ligne POSE.", 1 + u8::from(enrolled)));
    let mut out = Outcome::Unavailable;
    for left in (0..X2C_IMAGES_MAX).rev() {
        out = sep.verify(POSE_MS, &mut |e| match e {
            Event::Armed => log(&format!(
                "DOIGT : POSE MAINTENANT {f}. Tu as {} secondes. Garde-le posé sans bouger jusqu'à la ligne RETIRE, 1 à 2 secondes.",
                POSE_MS / 1000
            )),
            Event::Result(Outcome::NoMatch) if enrolled => log("DOIGT : RETIRE ton doigt. Il n'a pas été reconnu : l'essai s'arrête là."),
            Event::Result(Outcome::NoMatch) => log("DOIGT : RETIRE ton doigt. Il est refusé, c'est ce qu'on voulait. Ne pose plus rien pendant environ 15 secondes."),
            Event::Result(Outcome::Match) if enrolled => log("DOIGT : RETIRE ton doigt. Il est reconnu. C'est fini pour toi, la suite se fait seule."),
            Event::Result(Outcome::Match) => log("DOIGT : RETIRE ton doigt. Il a été reconnu alors qu'il ne devait pas : l'essai s'arrête là."),
            Event::Result(Outcome::Retry) if left != 0 => log("DOIGT : RETIRE ton doigt. Image illisible. Repose LE MÊME doigt à la prochaine ligne POSE."),
            Event::Result(Outcome::Retry) => log("DOIGT : RETIRE ton doigt. Trop d'images illisibles : l'essai s'arrête là."),
            Event::Result(Outcome::Timeout) => log("DOIGT : aucun doigt vu à temps. Ne pose plus rien, l'essai s'arrête là."),
            Event::Result(_) => log("DOIGT : RETIRE ton doigt s'il est posé. L'essai s'arrête là."),
        });
        if out == Outcome::Unavailable {
            // `sbiod` leaves the capture open when a command is refused in the middle of a pass.
            sep.cancel();
        }
        if out != Outcome::Retry {
            break;
        }
    }
    out
}

/// The steps of the plan, stopping at the first one after which nothing more may be sent. The second value = what the kernel
/// handed over (`creer`: the wrapped key, then the encrypted data), never logged.
pub fn run(sep: &mut dyn Sep, mode: X2cMode, log: &mut dyn FnMut(&str)) -> (End, Vec<Vec<u8>>) {
    let mut kept = Vec::new();
    let end = play(sep, mode, &mut kept, log);
    (end, kept)
}
fn play(sep: &mut dyn Sep, mode: X2cMode, out: &mut Vec<Vec<u8>>, log: &mut dyn FnMut(&str)) -> End {
    let plan = mode.plan();
    let label = mode.label();
    let pass2 = mode.find(X2cAct::Pass(true), X2cWant::Match);
    let mut recs: Vec<X2cRec> = Vec::new();
    // Why the run stopped, when the records alone do not say it.
    let mut stop: Option<String> = None;
    let mut t_pass2 = None;
    for (i, p) in plan.iter().enumerate() {
        if Some(i) == pass2 {
            t_pass2 = Some(std::time::Instant::now());
        }
        let mut b = sep.step(X2cAsk::Play(i));
        let mut hrlb = true;
        if let (Ok(None), X2cAct::Pass(enrolled)) = (&b, p.act) {
            let kept = sep.kept();
            let out = pass(sep, enrolled, log);
            // Always closed, whatever happened: the kernel says what the SEP saw.
            b = sep.step(X2cAsk::EndPass(i));
            hrlb = sep.kept() == kept + 1;
            log(&format!("{label} #{i} : passe vue par le service : {}", out.as_str()));
        }
        let b = match b {
            Ok(b) => b.unwrap_or_default(),
            Err(e) => {
                let why = match e.raw_os_error() {
                    Some(ECANCELED) => format!("SAVE xART hors passe avant « {} », pas non envoyé", p.name),
                    Some(ETIMEDOUT) if pass2.is_some_and(|s| i > s) => format!("« {} » non envoyé : plus de 8 minutes depuis la passe 2, ou démon xART parti (raison dans dmesg)", p.name),
                    _ => format!("« {} » : {e} (raison dans dmesg)", p.name),
                };
                if i == 0 {
                    return End::NotSent(why);
                }
                stop = Some(why);
                break;
            }
        };
        let (b, payload) = b.split_at(b.len().min(X2C_REC_LEN));
        let r = match X2cRec::decode(b) {
            Ok(r) => r,
            Err(e) => {
                stop = Some(format!("« {} » : résultat du noyau illisible ({e})", p.name));
                break;
            }
        };
        if !payload.is_empty() {
            out.push(payload.to_vec());
        }
        if usize::from(r.step) >= plan.len() {
            stop = Some(format!("« {} » : résultat d'un autre plan", p.name));
            break;
        }
        log(&report(mode, &r));
        recs.push(r);
        // Le jugement d'une suite incomplète dit si le dernier pas a rempli son rôle : sinon, plus rien n'est demandé.
        match judge_mode(mode, &recs) {
            X2cOutcome::Inconclusive(s, _) if s == recs.len() => {}
            _ => break,
        }
        if matches!(p.act, X2cAct::Pass(_)) {
            if !hrlb {
                stop = Some(format!("{} : l'enregistrement HRLB du 0x70 n'a pas été rangé", p.name));
                break;
            }
            if let Some(d) = sep.dead() {
                stop = Some(format!("{} : session sbio close ({d})", p.name));
                break;
            }
        }
    }
    if let Some(t) = t_pass2 {
        log(&format!("{label} : {} s depuis l'ouverture de la passe 2 (borne : 480 s)", t.elapsed().as_secs()));
    }
    let name = |s: usize| plan[s].name;
    match judge_mode(mode, &recs) {
        X2cOutcome::Success if mode == X2cMode::Create => End::Created,
        X2cOutcome::Success => End::Success,
        X2cOutcome::DeadTrack(s) => {
            let saves = recs.last().is_some_and(|r| r.saves != 0);
            End::DeadTrack(format!("« {} » ACCEPTÉ{}", name(s), if saves { ", avec un SAVE xART pendant ce pas" } else { "" }))
        }
        X2cOutcome::BioRefused => End::BioRefused(format!("vrai match, C1 satisfait, mais « {} » refusé", recs.last().map_or("od", |r| name(r.step.into())))),
        X2cOutcome::Inconclusive(s, why) => End::Inconclusive(stop.unwrap_or_else(|| format!("{} : {why}", name(s)))),
    }
}
