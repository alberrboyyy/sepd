//! X2-B (`docs/x2_refkey_protocol.md` §7, §8 and §12): `sepd x2b`, kernel allow_sks=36. NEVER PLAYED ON HARDWARE.
//!
//! The kernel builds every frame and keeps every value; this side only asks for the steps in order, reads their verdicts and
//! draws the conclusion (`x2b_gate::judge`). No key, rule, context or clear text ever reaches this process, no file is written.
use sep_proto::x2b_gate::{encode_cmd, judge, X2bAct, X2bOutcome, X2bRec, X2bVerdict, X2B_CREDIT, X2B_PLAN, X2B_REC_LEN};
use std::fs::File;
use std::io::{Read, Write};

const ECANCELED: i32 = 125;

/// How the run ended. The exit codes of `sepd x2b`, read by `pending/x2b_refkey.sh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// (a), (b), (c) refused with every witness (0). Does NOT validate the track (§8).
    Refused,
    /// One of them was accepted without a finger (10).
    DeadTrack(String),
    /// Proves nothing (11).
    Inconclusive(String),
    /// Nothing of the run was sent (1).
    NotSent(String),
}

impl End {
    pub fn code(&self) -> i32 {
        match self {
            End::Refused => 0,
            End::NotSent(_) => 1,
            End::DeadTrack(_) => 10,
            End::Inconclusive(_) => 11,
        }
    }
    pub fn line(&self) -> String {
        match self {
            End::Refused => "REFUS ATTENDUS : (a), (b) et (c) refusés, tous les témoins présents. Ne valide PAS la piste : seul un od accepté après un vrai doigt (X2-C) le peut".into(),
            End::DeadTrack(s) => format!("PISTE MORTE : {s}"),
            End::Inconclusive(s) => format!("NON CONCLUANT : {s}"),
            End::NotSent(s) => format!("ARRÊT avant envoi : {s}"),
        }
    }
}

/// One step, played to its end by the kernel; returns its record.
pub trait Sep {
    fn step(&mut self, cmd: &[u8]) -> std::io::Result<Vec<u8>>;
}

/// `/dev/sep_x2`.
pub struct Dev(pub File);
impl Sep for Dev {
    fn step(&mut self, cmd: &[u8]) -> std::io::Result<Vec<u8>> {
        // One write = one step, never cut nor repeated.
        if self.0.write(cmd)? != cmd.len() {
            return Err(std::io::Error::other("écriture partielle"));
        }
        let mut b = vec![0u8; X2B_REC_LEN];
        let n = self.0.read(&mut b)?;
        b.truncate(n);
        Ok(b)
    }
}

/// One line of the report: frame, PARAM, state, verdict. Codes only.
fn report(r: &X2bRec) -> String {
    let i = usize::from(r.step);
    let p = &X2B_PLAN[i];
    let frame = match p.act {
        X2bAct::Query(_) => format!("EP 0x08 {:#04x}", r.sub),
        X2bAct::Policy => "EP 0x0a VerifyPolicy".into(),
        X2bAct::Credit => {
            let sub = ["-", "INIT", "ContextCreate", "VerifyPolicy", "Externalize", "0x8c", "VerifyPolicy final"];
            format!("EP 0x0a et 0x12 TAG 0x21 TYPE {:#04x}, dernier mot : {}", r.txn, sub.get(usize::from(r.sub)).unwrap_or(&"?"))
        }
        _ => format!("EP 0x12 TAG 0x22 TYPE {:#04x}", r.txn),
    };
    // PARAM et état n'existent que dans une réponse.
    let codes = match r.verdict {
        X2bVerdict::Silence | X2bVerdict::Interrupted => "PARAM -, état -".into(),
        _ => format!("PARAM {}, état {:#x}", r.param, r.state),
    };
    let saves = if r.saves != 0 { format!(" ; {} SAVE xART", r.saves) } else { String::new() };
    format!("X2-B #{i} {} [{}] : {frame} ; {codes} ; {:?}{saves}", p.name, p.witness, r.verdict)
}

/// The 17 steps, stopping at the first one after which nothing more may be sent.
pub fn run(sep: &mut dyn Sep, log: &mut dyn FnMut(&str)) -> End {
    let mut recs: Vec<X2bRec> = Vec::new();
    // Why the run stopped, when the records alone do not say it.
    let mut stop = None;
    for (i, p) in X2B_PLAN.iter().enumerate() {
        let b = match sep.step(&encode_cmd(i as u8)) {
            Ok(b) => b,
            Err(e) => {
                let why = match e.raw_os_error() {
                    Some(ECANCELED) => format!("SAVE xART avant « {} », pas non envoyé", p.name),
                    _ => format!("« {} » : {e} (raison dans dmesg)", p.name),
                };
                // Au pas 0 rien n'est parti. Au pas du contexte, des mots scrd ont pu partir avant l'erreur.
                if i == 0 {
                    return End::NotSent(why);
                }
                stop = Some(if i == X2B_CREDIT { format!("{why} ; chaîne ACM peut-être entamée") } else { why });
                break;
            }
        };
        let r = match X2bRec::decode(&b) {
            Ok(r) => r,
            Err(e) => {
                stop = Some(format!("« {} » : résultat du noyau illisible ({e})", p.name));
                break;
            }
        };
        log(&report(&r));
        recs.push(r);
        // Le jugement d'une suite incomplète dit si le dernier pas a rempli son rôle : sinon, plus rien n'est demandé.
        match judge(&recs) {
            X2bOutcome::Inconclusive(s, _) if s == recs.len() => {}
            _ => break,
        }
    }
    let name = |s: usize| X2B_PLAN[s].name;
    match judge(&recs) {
        X2bOutcome::AllRefused => End::Refused,
        X2bOutcome::DeadTrack(s) => {
            let saves = recs.last().is_some_and(|r| r.saves != 0);
            End::DeadTrack(format!("{} ACCEPTÉ sans doigt{}", name(s), if saves { " (et un SAVE xART pendant ce pas)" } else { "" }))
        }
        X2bOutcome::Inconclusive(s, why) => End::Inconclusive(stop.unwrap_or_else(|| format!("{} : {why}", name(s)))),
    }
}
