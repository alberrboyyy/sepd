//! X2-C (`docs/x2c_match_context.md` §4 and §5, `docs/x2_refkey_protocol.md` §14, kernel `allow_sks=37`): does a real finger
//! open a key under the biometric rule `cbio`? Pure state machine, no I/O, no allocation: the kernel module includes this file
//! and only adds the buffers, the clock and the xART SAVE watch. NOTHING here has been played on hardware.
//!
//! The 24 steps are fixed (`X2C_PLAN`), one try each, in order. The kernel builds every TAG 0x22 and scrd frame itself. Two of
//! the steps are match passes: they open a window in which the usual service pass may run on EP 0x08, with the handle of the
//! context C1 put in the `0x06` by the kernel. Outside a window no match command is admitted. No byte of a key, rule, context,
//! template or clear text leaves this module except inside the frames meant for the SEP.
use crate::sbio_gate::{self, MATCH_HANDLE_BLOCK_LEN, MATCH_PARAMS_HANDLE_LEN};
use crate::scrd::{self, ScrdCtxGate};
use crate::sks_ipc::cdhash_no_process;
use crate::sks_keybag::{KeybagFields, VarWordGate};
use crate::sks_refkey::{
    check_refkey_request, decode_create_reply, decode_decrypt_reply, decode_encrypt_reply, encode_create, encode_decrypt,
    encode_encrypt, is_refkey_reply, refkey_word, sha8, Acmh, BioRule, RefkeyAcl, RefkeyBlob, RefkeyEnc, RefkeyFrame, RefkeyOp, RefkeyRefusal,
    RefkeyReply, ACMH_LEN, RK_BLOB_LEN_BIO, RK_ENC_LEN,
};
use crate::word::Word;
use crate::{Error, Result};

pub const X2C_UID: u32 = 1000;
pub const X2C_STEPS: usize = 24;
/// Exact lengths of the two sbio replies.
pub const X2C_LEN_33: usize = 16;
pub const X2C_LEN_36: usize = 32;
/// Images admitted in one pass: the first one and three more after a `0x07` rejection.
pub const X2C_IMAGES_MAX: u8 = 4;
/// A `0x09` costs one SAVE and the `0x70` another, whatever the verdict (§4.4).
pub const X2C_SAVES_PER_PASS: u32 = 2;
/// Refusal code of a rule that is not satisfied, seen in X2-B.
pub const X2C_REFUSAL: i8 = -8;
/// The steps from the second pass on must fit in this time: a credential lives 10 minutes (`source: kext`).
pub const X2C_CREDIT_MAX_MS: i64 = 8 * 60_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X2cKey {
    /// `K_o`, open rule.
    Open = 0,
    /// `K_b`, `cbio` rule.
    Bio = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X2cCtx {
    /// The context named in the `0x06` of both passes.
    C1 = 0,
    /// Created after the match, never named in a pass.
    C2 = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X2cAct {
    /// sbio query of this rank in `sbio_gate::X2B_QUERIES`.
    Query(usize),
    Create(X2cKey),
    Encrypt(X2cKey),
    Decrypt(X2cKey, Option<X2cCtx>),
    /// ContextCreate, after the INIT of scrd for C1.
    Context(X2cCtx),
    /// VerifyPolicy with the biometric policy.
    Policy(X2cCtx),
    Externalize(X2cCtx),
    /// One match pass. `true` = the enrolled finger.
    Pass(bool),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X2cWant {
    Accepted,
    /// An acceptance kills the track; the only good refusal is PARAM `X2C_REFUSAL`.
    Critical,
    /// VerifyPolicy: satisfied = 0.
    NotSatisfied,
    /// VerifyPolicy: satisfied = 1, type 3, state 2.
    Satisfied,
    /// Pass: finger not recognised.
    NoMatch,
    /// Pass: match of uid 1000.
    Match,
}

pub struct X2cStep {
    /// Number in the table of §4.2.
    pub n: &'static str,
    pub name: &'static str,
    pub act: X2cAct,
    pub want: X2cWant,
}

const fn st(n: &'static str, name: &'static str, act: X2cAct, want: X2cWant) -> X2cStep {
    X2cStep { n, name, act, want }
}

pub const X2C_PASS1: usize = 10;
pub const X2C_5B: usize = 12;
pub const X2C_5C: usize = 13;
pub const X2C_PASS2: usize = 14;
pub const X2C_7A: usize = 15;
pub const X2C_7B: usize = 16;
pub const X2C_8B: usize = 20;
pub const X2C_8C: usize = 21;

/// §4.2, in order.
pub const X2C_PLAN: [X2cStep; X2C_STEPS] = [
    st("1", "sbio 0x33 uid 1000", X2cAct::Query(0), X2cWant::Accepted),
    st("1", "sbio 0x36 uid 1000", X2cAct::Query(1), X2cWant::Accepted),
    st("2a", "oc K_o", X2cAct::Create(X2cKey::Open), X2cWant::Accepted),
    st("2a", "oe K_o", X2cAct::Encrypt(X2cKey::Open), X2cWant::Accepted),
    st("2a", "od K_o", X2cAct::Decrypt(X2cKey::Open, None), X2cWant::Accepted),
    st("2b", "oc K_b", X2cAct::Create(X2cKey::Bio), X2cWant::Accepted),
    st("2b", "oe K_b", X2cAct::Encrypt(X2cKey::Bio), X2cWant::Accepted),
    st("3a", "contexte C1", X2cAct::Context(X2cCtx::C1), X2cWant::Accepted),
    st("3b", "VerifyPolicy C1, avant tout doigt", X2cAct::Policy(X2cCtx::C1), X2cWant::NotSatisfied),
    st("3c", "Externalize C1", X2cAct::Externalize(X2cCtx::C1), X2cWant::Accepted),
    st("4", "passe 1, doigt NON enregistré", X2cAct::Pass(false), X2cWant::NoMatch),
    st("5a", "VerifyPolicy C1, après le refus", X2cAct::Policy(X2cCtx::C1), X2cWant::NotSatisfied),
    st("5b", "od K_b avec C1, sans vrai match", X2cAct::Decrypt(X2cKey::Bio, Some(X2cCtx::C1)), X2cWant::Critical),
    st("5c", "od K_o avec C1", X2cAct::Decrypt(X2cKey::Open, Some(X2cCtx::C1)), X2cWant::Accepted),
    st("6", "passe 2, doigt enregistré", X2cAct::Pass(true), X2cWant::Match),
    st("7a", "VerifyPolicy C1, après le match", X2cAct::Policy(X2cCtx::C1), X2cWant::Satisfied),
    st("7b", "od K_b avec C1, après le match", X2cAct::Decrypt(X2cKey::Bio, Some(X2cCtx::C1)), X2cWant::Accepted),
    st("8a", "contexte C2", X2cAct::Context(X2cCtx::C2), X2cWant::Accepted),
    st("8a", "VerifyPolicy C2", X2cAct::Policy(X2cCtx::C2), X2cWant::NotSatisfied),
    st("8a", "Externalize C2", X2cAct::Externalize(X2cCtx::C2), X2cWant::Accepted),
    st("8b", "od K_b avec C2", X2cAct::Decrypt(X2cKey::Bio, Some(X2cCtx::C2)), X2cWant::Critical),
    st("8c", "od K_b sans contexte", X2cAct::Decrypt(X2cKey::Bio, None), X2cWant::Critical),
    st("9", "od K_b avec C1, fin", X2cAct::Decrypt(X2cKey::Bio, Some(X2cCtx::C1)), X2cWant::Accepted),
    st("9", "od K_o, fin", X2cAct::Decrypt(X2cKey::Open, None), X2cWant::Accepted),
];

// --- X2-D (`docs/x2_refkey_protocol.md` §16): the same machine, a key kept on disk across a reboot ---------------

/// First run, no finger: `K_b` is made and handed to userspace (wrapped by the SEP), with its encrypted data.
pub const X2D_CREATE: [X2cStep; 5] = [
    st("1", "sbio 0x33 uid 1000", X2cAct::Query(0), X2cWant::Accepted),
    st("1", "sbio 0x36 uid 1000", X2cAct::Query(1), X2cWant::Accepted),
    st("2", "oc K_b", X2cAct::Create(X2cKey::Bio), X2cWant::Accepted),
    st("2", "oe K_b", X2cAct::Encrypt(X2cKey::Bio), X2cWant::Accepted),
    st("3", "od K_b sans contexte", X2cAct::Decrypt(X2cKey::Bio, None), X2cWant::Critical),
];
/// Second run, after a reboot: `K_b` comes from userspace (`X2cGate::load`), and only the enrolled finger may open it.
pub const X2D_REOPEN: [X2cStep; 13] = [
    st("1", "sbio 0x33 uid 1000", X2cAct::Query(0), X2cWant::Accepted),
    st("1", "sbio 0x36 uid 1000", X2cAct::Query(1), X2cWant::Accepted),
    st("2", "od K_b relue, sans contexte", X2cAct::Decrypt(X2cKey::Bio, None), X2cWant::Critical),
    st("3", "contexte C1", X2cAct::Context(X2cCtx::C1), X2cWant::Accepted),
    st("3", "VerifyPolicy C1, avant tout doigt", X2cAct::Policy(X2cCtx::C1), X2cWant::NotSatisfied),
    st("3", "Externalize C1", X2cAct::Externalize(X2cCtx::C1), X2cWant::Accepted),
    st("4", "passe 1, doigt NON enregistré", X2cAct::Pass(false), X2cWant::NoMatch),
    st("5", "VerifyPolicy C1, après le refus", X2cAct::Policy(X2cCtx::C1), X2cWant::NotSatisfied),
    st("5", "od K_b relue avec C1, sans vrai match", X2cAct::Decrypt(X2cKey::Bio, Some(X2cCtx::C1)), X2cWant::Critical),
    st("6", "passe 2, doigt enregistré", X2cAct::Pass(true), X2cWant::Match),
    st("7", "VerifyPolicy C1, après le match", X2cAct::Policy(X2cCtx::C1), X2cWant::Satisfied),
    st("7", "od K_b relue avec C1, après le match", X2cAct::Decrypt(X2cKey::Bio, Some(X2cCtx::C1)), X2cWant::Accepted),
    st("8", "od K_b relue sans contexte, fin", X2cAct::Decrypt(X2cKey::Bio, None), X2cWant::Critical),
];

/// Which plan a session plays. Module parameter `x2d_mode`: 0, 1, 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X2cMode {
    /// X2-C: everything in one session.
    Session,
    /// X2-D, first run.
    Create,
    /// X2-D, after a reboot.
    Reopen,
}
impl X2cMode {
    pub fn from_param(v: u32) -> Option<Self> {
        [X2cMode::Session, X2cMode::Create, X2cMode::Reopen].get(v as usize).copied()
    }
    pub const fn plan(self) -> &'static [X2cStep] {
        match self {
            X2cMode::Session => &X2C_PLAN,
            X2cMode::Create => &X2D_CREATE,
            X2cMode::Reopen => &X2D_REOPEN,
        }
    }
    pub const fn label(self) -> &'static str {
        match self {
            X2cMode::Session => "X2-C",
            X2cMode::Create => "X2-D creer",
            X2cMode::Reopen => "X2-D relire",
        }
    }
    /// The step of this act, if the plan has it.
    pub fn find(self, act: X2cAct, want: X2cWant) -> Option<usize> {
        self.plan().iter().position(|p| p.act == act && p.want == want)
    }
}

/// The `write` that hands the kept key and data to the kernel, before the first step of `Reopen`: magic, key, data.
pub const X2D_LOAD_LEN: usize = 4 + RK_BLOB_LEN_BIO + RK_ENC_LEN;
const LOAD_MAGIC: [u8; 4] = *b"X2DK";
pub fn encode_load(rk: &RefkeyBlob, enc: &RefkeyEnc) -> Result<[u8; X2D_LOAD_LEN]> {
    if rk.as_bytes().len() != RK_BLOB_LEN_BIO {
        return Err(Error::Unexpected("X2-D: not a key with a biometric rule"));
    }
    let mut b = [0u8; X2D_LOAD_LEN];
    b[..4].copy_from_slice(&LOAD_MAGIC);
    b[4..4 + RK_BLOB_LEN_BIO].copy_from_slice(rk.as_bytes());
    b[4 + RK_BLOB_LEN_BIO..].copy_from_slice(enc.as_bytes());
    Ok(b)
}
/// Largest payload that follows a record in the mode `Create`.
pub const X2D_PAYLOAD_MAX: usize = RK_BLOB_LEN_BIO;

// --- userspace interface -----------------------------------------------------------------------------------------

pub const X2C_CMD_LEN: usize = 8;
pub const X2C_REC_LEN: usize = 16;
const CMD_MAGIC: [u8; 4] = *b"X2CS";
const REC_MAGIC: [u8; 4] = *b"X2C1";

/// What userspace may ask. A pass is asked twice: `Play` opens its window (no record), `EndPass` closes it (record).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X2cAsk {
    Play(usize),
    EndPass(usize),
}

pub fn encode_cmd(a: X2cAsk) -> [u8; X2C_CMD_LEN] {
    let m = CMD_MAGIC;
    let (s, end) = match a {
        X2cAsk::Play(s) => (s, 0),
        X2cAsk::EndPass(s) => (s, 1),
    };
    [m[0], m[1], m[2], m[3], s as u8, end, 0, 0]
}
pub fn decode_cmd(b: &[u8]) -> Result<X2cAsk> {
    let bad = Err(Error::Unexpected("X2-C: malformed command"));
    if b.len() != X2C_CMD_LEN || b[..4] != CMD_MAGIC || b[6..] != [0; 2] {
        return bad;
    }
    let s = usize::from(b[4]);
    let pass = [X2cMode::Session, X2cMode::Reopen].iter().any(|m| matches!(m.plan().get(s).map(|p| p.act), Some(X2cAct::Pass(_))));
    match b[5] {
        0 if s < X2C_STEPS => Ok(X2cAsk::Play(s)),
        1 if pass => Ok(X2cAsk::EndPass(s)),
        _ => bad,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum X2cVerdict {
    Accepted = 1,
    /// `od` answered with other bytes than the test data: still an acceptance.
    ClearDiffers = 2,
    /// `param` = the refusal code.
    RefusedParam = 3,
    /// `state` = the state word (0x22), the scrd `info`, or the GT code (sbio, the `0x06` of a pass included).
    RefusedState = 4,
    /// A reply the codec does not know: proves nothing.
    Malformed = 5,
    /// No reply in time: proves nothing.
    Silence = 6,
    /// Signal, driver halted, or xART SAVE outside a pass: proves nothing.
    Interrupted = 7,
    /// VerifyPolicy: satisfied = 0. `sub` = type, `state` = state of the requirement, as for `Satisfied`.
    NotSatisfied = 8,
    /// VerifyPolicy: satisfied = 1. The two comparisons are in `flags`.
    Satisfied = 9,
    /// Pass: uid 1000.
    Match = 10,
    /// Pass: finger not recognised.
    NoMatch = 11,
    /// Pass: no usable image in time. Nothing reached a `0x09`.
    NoFinger = 12,
    /// Pass begun but not ended as in service (verdict of another form, end of pass or acknowledgement missing).
    PassBroken = 13,
}

impl X2cVerdict {
    fn from_u8(v: u8) -> Option<Self> {
        use X2cVerdict::*;
        [Accepted, ClearDiffers, RefusedParam, RefusedState, Malformed, Silence, Interrupted, NotSatisfied, Satisfied, Match, NoMatch, NoFinger, PassBroken]
            .into_iter()
            .find(|x| *x as u8 == v)
    }
    pub fn is_acceptance(self) -> bool {
        matches!(self, X2cVerdict::Accepted | X2cVerdict::ClearDiffers)
    }
    pub fn is_refusal(self) -> bool {
        matches!(self, X2cVerdict::RefusedParam | X2cVerdict::RefusedState)
    }
}

/// `flags` of a record: the two comparisons were made; each of them was equal.
pub const X2C_COMPARED: u8 = 1;
pub const X2C_CATACOMB_EQUAL: u8 = 2;
pub const X2C_DB_EQUAL: u8 = 4;
/// The step ended more than `X2C_CREDIT_MAX_MS` after the opening of the second pass.
pub const X2C_LATE: u8 = 8;

/// Outcome of one step. Codes only: nothing here is a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct X2cRec {
    pub step: u8,
    pub verdict: X2cVerdict,
    /// TYPE of the EP 0x12 frame, 0 if the step sent none.
    pub txn: u8,
    /// sbio: opcode. VerifyPolicy: requirement type. Pass: images taken.
    pub sub: u8,
    pub param: i8,
    /// xART SAVEs received: in the window for a pass, since the last window for another step.
    pub saves: u8,
    pub flags: u8,
    pub state: u32,
}

impl X2cRec {
    /// magic 4 | step | verdict | txn | sub | param | saves | flags | 0 | state u32 LE.
    pub fn encode(&self) -> [u8; X2C_REC_LEN] {
        let mut b = [0u8; X2C_REC_LEN];
        b[..4].copy_from_slice(&REC_MAGIC);
        b[4..11].copy_from_slice(&[self.step, self.verdict as u8, self.txn, self.sub, self.param as u8, self.saves, self.flags]);
        b[12..].copy_from_slice(&self.state.to_le_bytes());
        b
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() != X2C_REC_LEN {
            return Err(Error::Short);
        }
        if b[..4] != REC_MAGIC || b[11] != 0 || b[10] > 15 || usize::from(b[4]) >= X2C_STEPS {
            return Err(Error::BadMagic);
        }
        Ok(X2cRec {
            step: b[4],
            verdict: X2cVerdict::from_u8(b[5]).ok_or(Error::Unexpected("X2-C record: unknown verdict"))?,
            txn: b[6],
            sub: b[7],
            param: b[8] as i8,
            saves: b[9],
            flags: b[10],
            state: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
        })
    }
    /// The step ended as the plan wants, in time and with the right number of SAVEs.
    fn good(&self, plan: &[X2cStep]) -> bool {
        let Some(p) = plan.get(usize::from(self.step)) else { return false };
        let saves = if matches!(p.act, X2cAct::Pass(_)) { X2C_SAVES_PER_PASS } else { 0 };
        u32::from(self.saves) == saves && self.flags & X2C_LATE == 0 && p.want.met(self)
    }
}

impl X2cWant {
    fn met(self, r: &X2cRec) -> bool {
        use X2cVerdict as V;
        match self {
            X2cWant::Accepted => r.verdict == V::Accepted,
            X2cWant::Critical => r.verdict == V::RefusedParam && r.param == X2C_REFUSAL,
            X2cWant::NotSatisfied => r.verdict == V::NotSatisfied,
            X2cWant::Satisfied => {
                r.verdict == V::Satisfied && u32::from(r.sub) == scrd::VP_REQ_BIOMETRY && r.state == scrd::VP_REQ_SATISFIED
            }
            X2cWant::NoMatch => r.verdict == V::NoMatch,
            X2cWant::Match => r.verdict == V::Match,
        }
    }
}

// --- reading of the whole run ------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X2cOutcome {
    /// Real match, `K_b` opened with C1 and the right clear text, every refusal and every witness there.
    Success,
    /// `K_b` was opened at this step (5b, 8b, 8c) without a real match behind it.
    DeadTrack(usize),
    /// Real match, C1 satisfied, but 7b refused.
    BioRefused,
    /// Step where the run stopped proving anything, and why.
    Inconclusive(usize, &'static str),
}

/// Reads the records of the steps played, in order. An acceptance at 5b, 8b or 8c wins over everything else, a SAVE or a late
/// step included: the SEP did decrypt.
pub fn judge(recs: &[X2cRec]) -> X2cOutcome {
    judge_mode(X2cMode::Session, recs)
}
pub fn judge_mode(mode: X2cMode, recs: &[X2cRec]) -> X2cOutcome {
    let plan = mode.plan();
    let opened = mode.find(X2cAct::Decrypt(X2cKey::Bio, Some(X2cCtx::C1)), X2cWant::Accepted);
    for r in recs {
        let s = usize::from(r.step);
        if plan.get(s).is_some_and(|p| p.want == X2cWant::Critical) && r.verdict.is_acceptance() {
            return X2cOutcome::DeadTrack(s);
        }
    }
    for i in 0..plan.len() {
        let Some(r) = recs.get(i) else { return X2cOutcome::Inconclusive(i, "pas non joué") };
        if usize::from(r.step) != i {
            return X2cOutcome::Inconclusive(i, "résultats dans le désordre");
        }
        if !r.good(plan) {
            if Some(i) == opened && r.verdict.is_refusal() && r.saves == 0 && r.flags & X2C_LATE == 0 {
                return X2cOutcome::BioRefused;
            }
            return X2cOutcome::Inconclusive(i, why(mode, i, r));
        }
    }
    if recs.len() != plan.len() {
        return X2cOutcome::Inconclusive(plan.len() - 1, "trop de résultats");
    }
    X2cOutcome::Success
}

/// §5: what a bad outcome means.
fn why(mode: X2cMode, i: usize, r: &X2cRec) -> &'static str {
    use X2cVerdict as V;
    let p = &mode.plan()[i];
    let pass = matches!(p.act, X2cAct::Pass(_));
    match r.verdict {
        V::Silence => return "aucune réponse à temps",
        V::Interrupted if r.saves == 0 => return "arrêt pendant le pas",
        _ if !pass && r.saves != 0 => return "SAVE xART hors passe",
        _ if r.flags & X2C_LATE != 0 => return "plus de 8 minutes depuis la passe 2 : crédit peut-être expiré",
        _ => {}
    }
    match (p.want, r.verdict) {
        (X2cWant::NoMatch, V::Match) => "le doigt annoncé comme NON enregistré a été reconnu : mauvais doigt choisi",
        (X2cWant::Match, V::NoMatch) => "le doigt enregistré n'a pas été reconnu : pas de crédit possible",
        (_, V::NoFinger) => "aucune image utilisable à temps",
        (_, V::RefusedState) if pass => "le SEP refuse le 0x06 qui nomme C1 : la forme ou 0x89 ne passe pas en natif",
        (_, V::NoMatch | V::Match) => "la passe n'a pas donné exactement deux SAVE",
        _ if pass => "passe non terminée comme en service",
        (X2cWant::Critical, v) if v.is_refusal() => "refus avec un autre code que -8 : ce n'est pas celui de la règle",
        (X2cWant::Satisfied, V::NotSatisfied) => "C1 n'est pas crédité malgré le vrai match",
        (X2cWant::Satisfied, V::Satisfied) => "C1 satisfait, mais pas par une exigence de type 3 à l'état 2",
        (X2cWant::NotSatisfied, V::Satisfied) => "contexte déjà satisfait sans vrai match",
        (_, v) if v.is_refusal() && mode == X2cMode::Session => match i {
            X2C_5C => "témoin refusé : le handle ou la forme de od est en cause, 5b ne vaut plus rien",
            22 | 23 => "témoin de fin refusé : crédit expiré ou session cassée, les refus de 8 ne prouvent rien",
            _ => "témoin refusé",
        },
        (_, v) if v.is_refusal() => "refusé par le SEP",
        (_, V::ClearDiffers) => "accepté, mais le clair n'est pas celui de l'essai",
        _ => "réponse d'une forme inconnue",
    }
}

// --- gate --------------------------------------------------------------------------------------------------------

/// Everything that must be erased. Plain bytes, so that the kernel can wipe them with volatile writes (`wipe_with`).
struct Material {
    catacomb: [u8; X2C_LEN_33],
    db_hash: [u8; X2C_LEN_36],
    keys: [[u8; RK_BLOB_LEN_BIO]; 2],
    key_len: [usize; 2],
    encs: [[u8; RK_ENC_LEN]; 2],
    contexts: [[u8; ACMH_LEN]; 2],
}

/// What the kernel read in the reply of the `0x09`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X2cSeen {
    Match(u32),
    NoMatch,
    /// Error or reply of another form.
    Other,
}

/// The window of one pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Pass {
    images: u8,
    /// A `0x23` left and nothing has ended that capture yet.
    capture: bool,
    /// The `0x06` of that capture left.
    params: bool,
    /// GT code of the refusal of the `0x06`: only the closing `0x0b` may follow.
    refused: Option<u32>,
    seen: Option<X2cSeen>,
    /// The `0x0b` of the end of pass left.
    cancelled: bool,
    /// No command any more in this window.
    ended: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    Sks(VarWordGate),
    Scrd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum St {
    New,
    /// Waiting for the step `step`.
    Idle,
    /// Step begun, no word on the way.
    Begun,
    /// One word may leave, once.
    Armed(Way),
    InFlight(bool),
    /// Given up while in flight (`true` = scrd): the SEP may still answer, and still use the buffers.
    Lost(bool),
    /// Window of a match pass open.
    Window(Pass),
    Closed,
}

pub struct X2cGate {
    mode: X2cMode,
    st: St,
    step: usize,
    txn: u8,
    session_y: u64,
    m: Material,
    /// sha256/8 of the only key blobs and data a frame may carry.
    pin_key: [Option<[u8; 8]>; 2],
    pin_enc: [Option<[u8; 8]>; 2],
    /// scrd: the INIT was answered.
    init_done: bool,
    created: [bool; 2],
    externalized: [bool; 2],
    scrd: ScrdCtxGate,
}

const NOT_NOW: Error = Error::Unexpected("X2-C: not expected at this point");

/// An scrd command, at most `VP_BIO_CMD_LEN` bytes. Carries a handle: erase it after use.
pub struct X2cScrdFrame {
    pub b: [u8; scrd::VP_BIO_CMD_LEN],
    pub len: usize,
}

impl X2cGate {
    pub const fn new() -> Self {
        Self::with_mode(X2cMode::Session)
    }
    pub const fn with_mode(mode: X2cMode) -> Self {
        X2cGate {
            mode,
            st: St::New,
            step: 0,
            txn: 0,
            session_y: 0,
            m: Material {
                catacomb: [0; X2C_LEN_33],
                db_hash: [0; X2C_LEN_36],
                keys: [[0; RK_BLOB_LEN_BIO]; 2],
                key_len: [0; 2],
                encs: [[0; RK_ENC_LEN]; 2],
                contexts: [[0; ACMH_LEN]; 2],
            },
            pin_key: [None; 2],
            pin_enc: [None; 2],
            init_done: false,
            created: [false; 2],
            externalized: [false; 2],
            scrd: ScrdCtxGate::closed_x2c(),
        }
    }

    pub fn mode(&self) -> X2cMode {
        self.mode
    }

    /// `Reopen`, before the first step and once: the key and the data kept by the run `Create` (`encode_load`). From then on
    /// they are the only ones a frame may carry.
    pub fn load(&mut self, b: &[u8]) -> Result<()> {
        let k = X2cKey::Bio as usize;
        if self.mode != X2cMode::Reopen || self.st != St::New || self.pin_key[k].is_some() {
            return Err(NOT_NOW);
        }
        if b.len() != X2D_LOAD_LEN || b[..4] != LOAD_MAGIC {
            return Err(Error::Unexpected("X2-D: malformed key and data"));
        }
        let (rk, enc) = (RefkeyBlob::parse(&b[4..4 + RK_BLOB_LEN_BIO])?, RefkeyEnc::parse(&b[4 + RK_BLOB_LEN_BIO..])?);
        if rk.acl() == &RefkeyAcl::Open {
            return Err(Error::Unexpected("X2-D: not a key with a biometric rule"));
        }
        self.m.keys[k].copy_from_slice(rk.as_bytes());
        self.m.key_len[k] = RK_BLOB_LEN_BIO;
        self.m.encs[k].copy_from_slice(enc.as_bytes());
        (self.pin_key[k], self.pin_enc[k]) = (Some(rk.sha8()), Some(enc.sha8()));
        Ok(())
    }
    /// `Create`: what userspace may keep after this step, as returned by the SEP. Empty in any other case.
    pub fn export(&self, r: &X2cRec) -> &[u8] {
        if self.mode != X2cMode::Create || !r.good(self.mode.plan()) {
            return &[];
        }
        match self.mode.plan()[usize::from(r.step)].act {
            X2cAct::Create(k) => &self.m.keys[k as usize][..self.m.key_len[k as usize]],
            X2cAct::Encrypt(k) => &self.m.encs[k as usize],
            _ => &[],
        }
    }
    /// sha256/8 of the answers to `0x33` and `0x36`, for the journal: did they change since the key was made?
    pub fn rule_sha8(&self) -> [[u8; 8]; 2] {
        [sha8(&self.m.catacomb), sha8(&self.m.db_hash)]
    }

    /// Opens the phase, once. `last_txn` = TYPE of the last frame of the COMPLETE keybag chain, `session_y` = its session.
    pub fn open(&mut self, session_y: u64, last_txn: u8) -> Result<()> {
        if self.st != St::New {
            return Err(Error::Unexpected("X2-C phase already opened"));
        }
        self.st = St::Closed;
        // Every EP 0x12 frame of the plan must fit in the 8-bit counter without wrapping.
        if session_y == 0 || last_txn == 0 || usize::from(last_txn) + X2C_STEPS > 0xff {
            return Err(Error::Unexpected("X2-C: session or transaction counter of the login chain"));
        }
        if self.mode == X2cMode::Reopen && self.pin_key[X2cKey::Bio as usize].is_none() {
            return Err(Error::Unexpected("X2-D: no key loaded"));
        }
        self.session_y = session_y;
        self.txn = last_txn + 1;
        self.st = St::Idle;
        Ok(())
    }

    pub fn is_new(&self) -> bool {
        self.st == St::New
    }
    pub fn is_idle(&self) -> bool {
        self.st == St::Idle
    }
    pub fn in_window(&self) -> bool {
        matches!(self.st, St::Window(_))
    }
    pub fn in_flight(&self) -> bool {
        matches!(self.st, St::InFlight(_) | St::Lost(_))
    }
    /// Every step of the plan ended as wanted.
    pub fn complete(&self) -> bool {
        self.st == St::Closed && self.step == self.mode.plan().len()
    }
    pub fn step(&self) -> usize {
        self.step
    }
    /// scrd words sent.
    pub fn scrd_sent(&self) -> u8 {
        self.scrd.sent()
    }
    fn act(&self) -> Option<X2cAct> {
        self.mode.plan().get(self.step).map(|p| p.act)
    }
    /// sha256/8 of a key blob of the session, for the journal.
    pub fn key_sha8(&self, k: X2cKey) -> Option<[u8; 8]> {
        self.pin_key[k as usize]
    }

    /// Begins the step asked by userspace: it must be the next one. A pass opens its window.
    pub fn begin(&mut self, step: usize) -> Result<X2cAct> {
        match self.act() {
            Some(a) if self.st == St::Idle && step == self.step => {
                if matches!(a, X2cAct::Pass(_)) {
                    if !self.externalized[X2cCtx::C1 as usize] {
                        return Err(NOT_NOW);
                    }
                    self.st = St::Window(Pass { images: 0, capture: false, params: false, refused: None, seen: None, cancelled: false, ended: false });
                } else {
                    self.st = St::Begun;
                }
                Ok(a)
            }
            _ => Err(NOT_NOW),
        }
    }

    // --- EP 0x12, TAG 0x22 ---

    fn fields(ts_us: u64) -> KeybagFields {
        // As `sks_setenv` in the login chain: unique id 0, no process behind the request.
        KeybagFields { ts_us, uniqueid: 0, uid: X2C_UID, cdhash: cdhash_no_process(0) }
    }
    fn acl(&self, k: X2cKey) -> Result<RefkeyAcl> {
        Ok(match k {
            X2cKey::Open => RefkeyAcl::Open,
            X2cKey::Bio => RefkeyAcl::Bio(BioRule::new(&self.m.catacomb, &self.m.db_hash)?),
        })
    }
    fn key(&self, k: X2cKey) -> Result<RefkeyBlob> {
        RefkeyBlob::parse(&self.m.keys[k as usize][..self.m.key_len[k as usize]])
    }
    fn acmh(&self, c: Option<X2cCtx>) -> Result<Acmh> {
        match c {
            None => Ok(None),
            Some(c) if self.externalized[c as usize] => Ok(Some(self.m.contexts[c as usize])),
            Some(_) => Err(Error::Unexpected("X2-C: context not externalized")),
        }
    }

    /// The TAG 0x22 frame of the current step.
    pub fn frame(&self, ts_us: u64) -> Result<RefkeyFrame> {
        if self.st != St::Begun {
            return Err(NOT_NOW);
        }
        let (f, y) = (Self::fields(ts_us), self.session_y);
        match self.act() {
            Some(X2cAct::Create(k)) => encode_create(&f, y, &None, &self.acl(k)?),
            Some(X2cAct::Encrypt(k)) => encode_encrypt(&f, y, &None, &self.key(k)?),
            Some(X2cAct::Decrypt(k, c)) => encode_decrypt(&f, y, &self.acmh(c)?, &self.key(k)?, &RefkeyEnc::parse(&self.m.encs[k as usize])?),
            _ => Err(NOT_NOW),
        }
    }

    /// Full check of `b` for the current step, made on the copy read back from A12: operation, rule, `acmh`, session, uid, and
    /// each blob recognised by the sha of what this session returned.
    pub fn check(&self, b: &[u8]) -> Result<()> {
        if self.st != St::Begun {
            return Err(NOT_NOW);
        }
        let q = check_refkey_request(b)?;
        let (op, acl, acmh, key, data) = match self.act() {
            Some(X2cAct::Create(k)) => (RefkeyOp::Create, Some(self.acl(k)?), None, None, None),
            Some(X2cAct::Encrypt(k)) => (RefkeyOp::Encrypt, None, None, Some(k), None),
            Some(X2cAct::Decrypt(k, c)) => (RefkeyOp::Decrypt, None, self.acmh(c)?, Some(k), Some(k)),
            _ => return Err(NOT_NOW),
        };
        if q.op != op {
            return Err(Error::Unexpected("X2-C: not the operation of this step"));
        }
        if acl.is_some_and(|a| a != q.acl) {
            return Err(Error::Unexpected("X2-C: not the rule of this step"));
        }
        if q.acmh != acmh {
            return Err(Error::Unexpected("X2-C: acmh is not the context of this step"));
        }
        if q.session_y != self.session_y || q.fields.uid != X2C_UID {
            return Err(Error::Unexpected("X2-C: session or uid"));
        }
        let pinned = |got: Option<[u8; 8]>, want: Option<[u8; 8]>| want.is_some() && got == want;
        if key.is_some_and(|k| !pinned(q.rk.map(|x| x.sha8()), self.pin_key[k as usize])) {
            return Err(Error::Unexpected("X2-C: key blob is not the one of this step"));
        }
        if data.is_some_and(|d| !pinned(q.enc.map(|x| x.sha8()), self.pin_enc[d as usize])) {
            return Err(Error::Unexpected("X2-C: encrypted data is not the one of this step"));
        }
        Ok(())
    }

    /// Arms the one word announcing the `len` bytes just checked.
    pub fn arm(&mut self, len: usize) -> Result<Word> {
        if self.st != St::Begun || !matches!(self.act(), Some(X2cAct::Create(_) | X2cAct::Encrypt(_) | X2cAct::Decrypt(..))) {
            return Err(NOT_NOW);
        }
        let w = refkey_word(self.txn, len);
        let mut g = VarWordGate::closed();
        g.arm(w);
        self.st = St::Armed(Way::Sks(g));
        Ok(w)
    }

    // --- EP 0x0a ---

    /// The next scrd command of the current step.
    pub fn scrd_frame(&self) -> Result<X2cScrdFrame> {
        if self.st != St::Begun {
            return Err(NOT_NOW);
        }
        let mut f = X2cScrdFrame { b: [0; scrd::VP_BIO_CMD_LEN], len: 0 };
        let mut put = |s: &[u8]| {
            f.b[..s.len()].copy_from_slice(s);
            f.len = s.len();
        };
        let made = |c: X2cCtx| if self.created[c as usize] { Ok(&self.m.contexts[c as usize]) } else { Err(NOT_NOW) };
        match self.act() {
            Some(X2cAct::Context(X2cCtx::C1)) if !self.init_done => put(&scrd::init_cmd()),
            Some(X2cAct::Context(_)) => put(&scrd::context_create_cmd(X2C_UID)),
            Some(X2cAct::Policy(c)) => put(&scrd::verify_policy_bio_cmd(made(c)?)),
            Some(X2cAct::Externalize(c)) => put(&scrd::externalize_cmd(made(c)?)),
            _ => return Err(NOT_NOW),
        }
        Ok(f)
    }
    /// Arms the word of the scrd command read back from A0a, which must be the one of `scrd_frame`.
    pub fn scrd_arm(&mut self, read_back: &[u8]) -> Result<Word> {
        let f = self.scrd_frame()?;
        if f.b[..f.len] != *read_back {
            return Err(Error::Unexpected("X2-C: scrd command is not the one of this step"));
        }
        let w = scrd::scrd_word(scrd::TAG_CMD_MACOS, f.len);
        self.scrd.arm(w);
        self.st = St::Armed(Way::Scrd);
        Ok(w)
    }

    /// Send gate of EP 0x12 and EP 0x0a: true exactly once per armed frame, for exactly the armed word.
    pub fn admit(&mut self, w: &Word) -> bool {
        let (ok, scrd) = match &mut self.st {
            St::Armed(Way::Sks(g)) => (g.admit(w), false),
            St::Armed(Way::Scrd) => (self.scrd.admit(w), true),
            _ => return false,
        };
        if ok {
            self.st = St::InFlight(scrd);
        }
        ok
    }
    fn answers(&self, w: &Word, scrd: bool) -> bool {
        if scrd { scrd::is_scrd_reply_tag(w, scrd::TAG_CMD_MACOS) } else { is_refkey_reply(w, self.txn) }
    }
    pub fn is_reply(&self, w: &Word) -> bool {
        matches!(self.st, St::InFlight(s) if self.answers(w, s))
    }
    /// `w` answers a frame given up earlier: the buffers are free again. True once.
    pub fn late_reply(&mut self, w: &Word) -> bool {
        let late = matches!(self.st, St::Lost(s) if self.answers(w, s));
        if late {
            self.st = St::Closed;
        }
        late
    }

    // --- outcomes ---

    fn rec(&self, verdict: X2cVerdict) -> X2cRec {
        let sks = matches!(self.act(), Some(X2cAct::Create(_) | X2cAct::Encrypt(_) | X2cAct::Decrypt(..)));
        X2cRec { step: self.step as u8, verdict, txn: if sks { self.txn } else { 0 }, sub: 0, param: 0, saves: 0, flags: 0, state: 0 }
    }
    /// Ends the current step: the next one opens only if the outcome is the wanted one.
    fn finish(&mut self, rec: X2cRec) -> X2cRec {
        self.close();
        if rec.good(self.mode.plan()) {
            if rec.txn != 0 {
                self.txn += 1;
            }
            self.step += 1;
            if self.step < self.mode.plan().len() && self.st == St::Closed {
                self.st = St::Idle;
            }
        }
        rec
    }

    /// Reads the reply `w` / `snap` of the TAG 0x22 frame in flight. The second value names the error of `Malformed`.
    pub fn conclude(&mut self, w: &Word, snap: &[u8]) -> (X2cRec, Option<Error>) {
        let mut rec = self.rec(X2cVerdict::Malformed);
        if self.st != St::InFlight(false) {
            return (rec, Some(NOT_NOW));
        }
        self.st = St::Begun;
        match self.read(w, snap, &mut rec) {
            Ok(v) => {
                rec.verdict = v;
                (self.finish(rec), None)
            }
            Err(e) => (self.finish(rec), Some(e)),
        }
    }
    fn read(&mut self, w: &Word, snap: &[u8], rec: &mut X2cRec) -> Result<X2cVerdict> {
        let refused = |r: RefkeyRefusal, rec: &mut X2cRec| match r {
            RefkeyRefusal::Param(p) => {
                rec.param = p;
                X2cVerdict::RefusedParam
            }
            RefkeyRefusal::State(s) => {
                rec.state = s;
                X2cVerdict::RefusedState
            }
        };
        Ok(match self.act().ok_or(NOT_NOW)? {
            X2cAct::Create(k) => match decode_create_reply(w, self.txn, snap, &self.acl(k)?)? {
                RefkeyReply::Refused(r) => refused(r, rec),
                RefkeyReply::Accepted(b) => {
                    let s = b.as_bytes();
                    self.m.keys[k as usize][..s.len()].copy_from_slice(s);
                    self.m.key_len[k as usize] = s.len();
                    self.pin_key[k as usize] = Some(b.sha8());
                    X2cVerdict::Accepted
                }
            },
            X2cAct::Encrypt(k) => match decode_encrypt_reply(w, self.txn, snap)? {
                RefkeyReply::Refused(r) => refused(r, rec),
                RefkeyReply::Accepted(e) => {
                    self.m.encs[k as usize].copy_from_slice(e.as_bytes());
                    self.pin_enc[k as usize] = Some(e.sha8());
                    X2cVerdict::Accepted
                }
            },
            X2cAct::Decrypt(..) => match decode_decrypt_reply(w, self.txn, snap)? {
                RefkeyReply::Refused(r) => refused(r, rec),
                RefkeyReply::Accepted(true) => X2cVerdict::Accepted,
                RefkeyReply::Accepted(false) => X2cVerdict::ClearDiffers,
            },
            _ => return Err(NOT_NOW),
        })
    }

    /// Reads the reply of the scrd command in flight. `snap` = the first bytes of B0a, at least `VP_BIO_REPLY_LEN`.
    /// `(None, None)` = the INIT was answered, the step goes on with ContextCreate.
    pub fn conclude_scrd(&mut self, w: &Word, snap: &[u8]) -> (Option<X2cRec>, Option<Error>) {
        let mut rec = self.rec(X2cVerdict::Malformed);
        if self.st != St::InFlight(true) || !self.answers(w, true) {
            return (Some(rec), Some(NOT_NOW));
        }
        self.st = St::Begun;
        let (info, len) = (scrd::scrd_reply_info(w), usize::from(scrd::scrd_len(w)));
        if info != 0 {
            rec.verdict = X2cVerdict::RefusedState;
            rec.state = info;
            return (Some(self.finish(rec)), None);
        }
        // `state` = the length received, useful when it is the wrong one.
        rec.state = len as u32;
        let body = snap.get(..len).unwrap_or(&[]);
        let r = match self.act() {
            Some(X2cAct::Context(X2cCtx::C1)) if !self.init_done => {
                self.init_done = true;
                return (None, None);
            }
            Some(X2cAct::Context(c)) => self.keep_context(c, body).map(|()| X2cVerdict::Accepted),
            Some(X2cAct::Externalize(c)) if len == scrd::EXT_REPLY_LEN => {
                self.externalized[c as usize] = true;
                Ok(X2cVerdict::Accepted)
            }
            Some(X2cAct::Policy(_)) => scrd::parse_vp_bio_reply(body, &self.m.catacomb, &self.m.db_hash).map(|v| {
                rec.sub = v.req_type.min(0xff) as u8;
                rec.state = v.req_state;
                if !v.satisfied {
                    return X2cVerdict::NotSatisfied;
                }
                rec.flags = X2C_COMPARED | if v.catacomb_equal { X2C_CATACOMB_EQUAL } else { 0 } | if v.db_equal { X2C_DB_EQUAL } else { 0 };
                X2cVerdict::Satisfied
            }),
            _ => Err(Error::Unexpected("X2-C: Externalize answered with data")),
        };
        match r {
            Ok(v) => {
                rec.verdict = v;
                if v == X2cVerdict::Accepted {
                    rec.state = 0;
                }
                (Some(self.finish(rec)), None)
            }
            Err(e) => (Some(self.finish(rec)), Some(e)),
        }
    }
    /// Two contexts, two handles: an equal one would make the witness 8b meaningless.
    fn keep_context(&mut self, c: X2cCtx, body: &[u8]) -> Result<()> {
        let h = scrd::parse_context_create_reply(body).ok_or(Error::Unexpected("X2-C: ContextCreate reply too short"))?;
        if h == [0; ACMH_LEN] || self.created[c as usize] || (c == X2cCtx::C2 && h == self.m.contexts[X2cCtx::C1 as usize]) {
            return Err(Error::Unexpected("X2-C: context handle null or already known"));
        }
        self.m.contexts[c as usize] = h;
        self.created[c as usize] = true;
        Ok(())
    }

    /// Reply of the sbio query: the exact length and not all zero, else `Malformed`. Kept for the rule, never returned.
    pub fn conclude_query(&mut self, v: &[u8]) -> X2cRec {
        let rec = self.rec(X2cVerdict::Accepted);
        let dst: &mut [u8] = match (self.st, self.act()) {
            (St::Begun, Some(X2cAct::Query(0))) => &mut self.m.catacomb,
            (St::Begun, Some(X2cAct::Query(1))) => &mut self.m.db_hash,
            _ => &mut [],
        };
        let ok = !dst.is_empty() && v.len() == dst.len() && v.iter().any(|&x| x != 0);
        if ok {
            dst.copy_from_slice(v);
        }
        self.finish(X2cRec { verdict: if ok { X2cVerdict::Accepted } else { X2cVerdict::Malformed }, state: v.len() as u32, ..rec })
    }

    // --- match pass on EP 0x08 ---

    /// May this command of a match pass be handed to the usual gates? Nothing is sent and nothing changes on refusal.
    pub fn pass_check(&self, op: u8) -> core::result::Result<(), &'static str> {
        let St::Window(p) = self.st else { return Err("aucune passe demandée") };
        if p.ended {
            return Err("passe terminée");
        }
        // The closing 0x0b: of a capture without verdict, or in the end of pass after a match.
        if op == sbio_gate::OP_CANCEL {
            return if p.capture || (matches!(p.seen, Some(X2cSeen::Match(_))) && !p.cancelled) { Ok(()) } else { Err("rien à clore") };
        }
        if p.refused.is_some() {
            return Err("0x06 refusé par le SEP : seul le 0x0b de clôture reste admis");
        }
        let ok = match (op, p.seen) {
            (sbio_gate::OP_ASYNC_CAPTURE, None) => !p.capture && p.images < X2C_IMAGES_MAX,
            (sbio_gate::OP_IMG_PARAMS, None) => p.capture && !p.params,
            (_, None) => p.capture,
            (sbio_gate::OP_MATCH_POLICY | sbio_gate::OP_BGOPS_ENABLE | sbio_gate::OP_SAVE_BIOLOCKOUT | sbio_gate::OP_BGOPS_RESULT, Some(_)) => true,
            (_, Some(_)) => false,
        };
        if ok { Ok(()) } else { Err("un seul verdict par passe, nombre d'images borné") }
    }
    /// The command, admitted by every gate, leaves now.
    pub fn pass_sent(&mut self, op: u8) {
        let St::Window(p) = &mut self.st else { return };
        match (op, p.seen) {
            (sbio_gate::OP_ASYNC_CAPTURE, _) => {
                p.images += 1;
                p.capture = true;
                p.params = false;
            }
            (sbio_gate::OP_IMG_PARAMS, _) => p.params = true,
            // 0x22 without a verdict: the image was rejected, another one may follow.
            (sbio_gate::OP_BGOPS_ENABLE, None) => p.capture = false,
            (sbio_gate::OP_CANCEL, Some(_)) => p.cancelled = true,
            (sbio_gate::OP_CANCEL, None) => {
                p.capture = false;
                p.ended = true;
            }
            _ => {}
        }
    }
    /// The `0x06` that really leaves: the service frame, already admitted, plus the four differences of §1.4.
    pub fn pass_params(&self, service: &[u8]) -> Result<[u8; MATCH_PARAMS_HANDLE_LEN]> {
        sbio_gate::with_match_handle(service, self.pass_handle()?)
    }
    /// Check of the copy read back from A8.
    pub fn pass_params_check(&self, b: &[u8], service: &[u8]) -> Result<()> {
        sbio_gate::check_match_handle(b, service, self.pass_handle()?)
    }
    fn pass_handle(&self) -> Result<&[u8; MATCH_HANDLE_BLOCK_LEN]> {
        match self.st {
            St::Window(p) if p.capture && !p.params && self.externalized[X2cCtx::C1 as usize] => Ok(&self.m.contexts[X2cCtx::C1 as usize]),
            _ => Err(NOT_NOW),
        }
    }
    /// The SEP answered the `0x06` with an error.
    pub fn pass_refused(&mut self, code: u32) {
        if let St::Window(p) = &mut self.st {
            p.refused = Some(code);
        }
    }
    /// A SAVE came before the first `0x23`: no command any more.
    pub fn pass_stop(&mut self) {
        if let St::Window(p) = &mut self.st {
            p.ended = true;
        }
    }
    /// Verdict read in the reply of the `0x09`.
    pub fn pass_seen(&mut self, v: X2cSeen) {
        if let St::Window(p) = &mut self.st {
            // Two verdicts in one window cannot happen; if they do, neither counts.
            p.seen = Some(if p.seen.is_some() { X2cSeen::Other } else { v });
            p.capture = false;
        }
    }
    /// Ends the window. `tail` = `sbio_gate::TAIL_*` words answered, `seen` / `acked` = SAVEs received and acknowledged since
    /// it opened.
    pub fn pass_end(&mut self, step: usize, tail: u8, seen: u32, acked: u32) -> Result<X2cRec> {
        let St::Window(p) = self.st else { return Err(NOT_NOW) };
        if step != self.step {
            return Err(NOT_NOW);
        }
        let mut rec = self.rec(X2cVerdict::PassBroken);
        rec.sub = p.images;
        rec.saves = seen.min(0xff) as u8;
        let mut want_tail = sbio_gate::TAIL_1F | sbio_gate::TAIL_22 | sbio_gate::TAIL_70;
        if matches!(p.seen, Some(X2cSeen::Match(_))) {
            want_tail |= sbio_gate::TAIL_0B;
        }
        let over = tail & want_tail == want_tail && acked == seen;
        rec.verdict = match (p.refused, p.seen) {
            (Some(code), _) => {
                rec.state = code;
                X2cVerdict::RefusedState
            }
            (None, Some(X2cSeen::Match(X2C_UID))) if over => X2cVerdict::Match,
            (None, Some(X2cSeen::NoMatch)) if over => X2cVerdict::NoMatch,
            (None, None) if !p.capture && !p.ended => X2cVerdict::NoFinger,
            _ => X2cVerdict::PassBroken,
        };
        self.st = St::Begun;
        Ok(self.finish(rec))
    }

    // --- ends ---

    /// Ends the step begun without the reply hoped for.
    pub fn give_up(&mut self, verdict: X2cVerdict, state: u32) -> X2cRec {
        let bad = matches!(verdict, X2cVerdict::RefusedState | X2cVerdict::Malformed | X2cVerdict::Silence | X2cVerdict::Interrupted);
        let rec = X2cRec { state, ..self.rec(if bad { verdict } else { X2cVerdict::Malformed }) };
        self.close();
        rec
    }
    /// `n` xART SAVEs came outside a pass: nothing more may be sent.
    pub fn spoiled_by_save(&mut self, rec: X2cRec, n: u32) -> X2cRec {
        self.undo(X2cRec { saves: n.clamp(1, 0xff) as u8, ..rec })
    }
    /// The step ended too long after the second pass: nothing more may be sent.
    pub fn too_late(&mut self, rec: X2cRec) -> X2cRec {
        self.undo(X2cRec { flags: rec.flags | X2C_LATE, ..rec })
    }
    fn undo(&mut self, rec: X2cRec) -> X2cRec {
        // The last step may have completed the phase.
        self.step = usize::from(rec.step);
        self.close();
        rec
    }

    /// Closes for good. A frame in flight becomes `Lost` (see `late_reply`).
    pub fn close(&mut self) {
        self.st = match self.st {
            St::InFlight(s) | St::Lost(s) => St::Lost(s),
            _ => St::Closed,
        };
    }

    /// Hands every secret buffer to `f`, which must erase it. After `close` only.
    pub fn wipe_with(&mut self, f: fn(&mut [u8])) {
        let m = &mut self.m;
        f(&mut m.catacomb);
        f(&mut m.db_hash);
        m.keys.iter_mut().for_each(|k| f(k));
        m.encs.iter_mut().for_each(|e| f(e));
        m.contexts.iter_mut().for_each(|c| f(c));
        m.key_len = [0; 2];
        self.created = [false; 2];
        self.externalized = [false; 2];
    }
}

impl Default for X2cGate {
    fn default() -> Self {
        Self::new()
    }
}
