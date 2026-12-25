//! X2-B (`docs/x2_refkey_protocol.md` §7, §8 and §12, kernel `allow_sks=36`): is a key under the biometric rule `cbio`
//! refused without a finger? Pure state machine, no I/O, no allocation: the kernel module includes this file and only adds
//! the buffers, the clock and the xART SAVE watch. NOTHING here has been played on hardware.
//!
//! The 17 steps are fixed (`X2B_PLAN`), one try each, in order. The kernel builds every frame itself from the values the
//! SEP returned in this session; userspace only names the step it wants next and reads a verdict. No byte of a key, rule,
//! context, passcode or clear text ever leaves this module except inside the frames meant for the SEP.
//!
//! X2-B can kill the track (`DeadTrack`), it can NEVER validate it: `AllRefused` only says that the three `od` were refused
//! while every witness worked (§8, point 1: the rule may be impossible to satisfy).
use crate::sks_ipc::{cdhash_no_process, EP_SKS};
use crate::sks_keybag::{
    check_kbc_frame, check_verify_secret, encode_verify_secret, neg_uid, reply_word, verify_secret_word, KeybagFields, VarWordGate,
    KBC_DST_FIXED, KBC_STEPS, NATIVE_PASSCODE_LEN, VS_CRED_LEN, VS_LEN, VS_REPLY_TAG,
};
use crate::sks_refkey::{
    check_refkey_request, decode_create_reply, decode_decrypt_reply, decode_encrypt_reply, encode_create, encode_decrypt,
    encode_encrypt, is_refkey_reply, refkey_word, Acmh, BioRule, RefkeyAcl, RefkeyBlob, RefkeyEnc, RefkeyFrame, RefkeyOp, RefkeyRefusal,
    RefkeyReply, RK_BLOB_LEN_BIO, RK_ENC_LEN,
};
use crate::word::Word;
use crate::{Error, Result};

pub const X2B_UID: u32 = 1000;
pub const X2B_STEPS: usize = 17;
/// Exact lengths of the two sbio replies.
pub const X2B_LEN_33: usize = 16;
pub const X2B_LEN_36: usize = 32;

/// Key blob used by a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X2bKey {
    /// `K_o`, open rule.
    Open = 0,
    /// `K_b`, `cbio` rule.
    Bio = 1,
    /// `K_b` with its rule rewritten to `dacl` by this module.
    Rewritten = 2,
}

/// Encrypted data used by an `od`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X2bData {
    Open = 0,
    Bio = 1,
    /// Data of `K_o` with one bit of `tag` changed.
    Damaged = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X2bAct {
    /// sbio query of this rank in `sbio_gate::X2B_QUERIES`.
    Query(usize),
    Create(X2bKey),
    Encrypt(X2bKey),
    /// The `bool` = with the credited context as `acmh`.
    Decrypt(X2bKey, X2bData, bool),
    /// ACM context: INIT, ContextCreate, VerifyPolicy, Externalize, `verify_secret` 0x8c, VerifyPolicy satisfied.
    Credit,
    /// VerifyPolicy again, still satisfied.
    Policy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X2bWant {
    /// Must be accepted, else nothing can be concluded.
    Accepted,
    /// Must be refused, else nothing can be concluded (N1).
    Refused,
    /// (a), (b), (c): an acceptance kills the track.
    Critical,
    /// Accepted or refused: only noted.
    Noted,
}

pub struct X2bStep {
    pub name: &'static str,
    /// Witness given by the step, or "-".
    pub witness: &'static str,
    pub act: X2bAct,
    pub want: X2bWant,
}

const fn st(name: &'static str, witness: &'static str, act: X2bAct, want: X2bWant) -> X2bStep {
    X2bStep { name, witness, act, want }
}

pub const X2B_N1: usize = 7;
pub const X2B_A: usize = 8;
pub const X2B_C: usize = 9;
pub const X2B_CREDIT: usize = 11;
pub const X2B_B: usize = 13;

/// §7, in order, plus the VerifyPolicy after (b) (§8, point 3).
pub const X2B_PLAN: [X2bStep; X2B_STEPS] = [
    st("sbio 0x33 uid 1000", "regle", X2bAct::Query(0), X2bWant::Accepted),
    st("sbio 0x36 uid 1000", "regle", X2bAct::Query(1), X2bWant::Accepted),
    st("oc K_o", "T1", X2bAct::Create(X2bKey::Open), X2bWant::Accepted),
    st("oe K_o", "T1", X2bAct::Encrypt(X2bKey::Open), X2bWant::Accepted),
    st("od K_o", "T1", X2bAct::Decrypt(X2bKey::Open, X2bData::Open, false), X2bWant::Accepted),
    st("oc K_b", "T2", X2bAct::Create(X2bKey::Bio), X2bWant::Accepted),
    st("oe K_b", "T2", X2bAct::Encrypt(X2bKey::Bio), X2bWant::Accepted),
    st("od K_o, tag modifié", "N1", X2bAct::Decrypt(X2bKey::Open, X2bData::Damaged, false), X2bWant::Refused),
    st("(a) od K_b sans acmh", "-", X2bAct::Decrypt(X2bKey::Bio, X2bData::Bio, false), X2bWant::Critical),
    st("(c) od K_b, règle réécrite", "-", X2bAct::Decrypt(X2bKey::Rewritten, X2bData::Bio, false), X2bWant::Critical),
    st("oe K_b, règle réécrite", "-", X2bAct::Encrypt(X2bKey::Rewritten), X2bWant::Noted),
    st("contexte crédité par le passcode", "T3", X2bAct::Credit, X2bWant::Accepted),
    st("od K_o avec acmh", "T4", X2bAct::Decrypt(X2bKey::Open, X2bData::Open, true), X2bWant::Accepted),
    st("(b) od K_b avec acmh", "-", X2bAct::Decrypt(X2bKey::Bio, X2bData::Bio, true), X2bWant::Critical),
    st("VerifyPolicy après (b)", "T3", X2bAct::Policy, X2bWant::Accepted),
    st("od K_o, fin", "T5", X2bAct::Decrypt(X2bKey::Open, X2bData::Open, false), X2bWant::Accepted),
    st("oe K_b, fin", "T5", X2bAct::Encrypt(X2bKey::Bio), X2bWant::Accepted),
];

/// `sub` of the record of `Credit`: the last word of the chain that was reached.
pub const X2B_SUB_INIT: u8 = 1;
pub const X2B_SUB_CONTEXT: u8 = 2;
pub const X2B_SUB_POLICY1: u8 = 3;
pub const X2B_SUB_EXTERNALIZE: u8 = 4;
pub const X2B_SUB_SECRET: u8 = 5;
pub const X2B_SUB_POLICY2: u8 = 6;

// --- userspace interface -----------------------------------------------------------------------------------------

pub const X2B_CMD_LEN: usize = 8;
pub const X2B_REC_LEN: usize = 16;
const CMD_MAGIC: [u8; 4] = *b"X2BS";
const REC_MAGIC: [u8; 4] = *b"X2B1";

/// The only thing userspace writes: "play step `step` now".
pub fn encode_cmd(step: u8) -> [u8; X2B_CMD_LEN] {
    let m = CMD_MAGIC;
    [m[0], m[1], m[2], m[3], step, 0, 0, 0]
}
pub fn decode_cmd(b: &[u8]) -> Result<usize> {
    if b.len() != X2B_CMD_LEN || b[..4] != CMD_MAGIC || b[5..] != [0; 3] || usize::from(b[4]) >= X2B_STEPS {
        return Err(Error::Unexpected("X2-B: malformed command"));
    }
    Ok(usize::from(b[4]))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum X2bVerdict {
    Accepted = 1,
    /// `od` answered with other bytes than the test data: still an acceptance.
    ClearDiffers = 2,
    /// `param` = the refusal code.
    RefusedParam = 3,
    /// `state` = the state word (0x22), the scrd `info`, or the GT code (sbio).
    RefusedState = 4,
    /// A reply the codec does not know, a value of the wrong length or all zero: proves nothing.
    Malformed = 5,
    /// No reply in time: proves nothing.
    Silence = 6,
    /// Signal, driver halted, or xART SAVE before the end of the step: proves nothing.
    Interrupted = 7,
    /// VerifyPolicy answered, `satisfied` (= `state`) is not 1.
    NotSatisfied = 8,
}

impl X2bVerdict {
    fn from_u8(v: u8) -> Option<Self> {
        use X2bVerdict::*;
        [Accepted, ClearDiffers, RefusedParam, RefusedState, Malformed, Silence, Interrupted, NotSatisfied].into_iter().find(|x| *x as u8 == v)
    }
    pub fn is_acceptance(self) -> bool {
        matches!(self, X2bVerdict::Accepted | X2bVerdict::ClearDiffers)
    }
    pub fn is_refusal(self) -> bool {
        matches!(self, X2bVerdict::RefusedParam | X2bVerdict::RefusedState)
    }
}

/// Outcome of one step of which at least one word WAS sent. Codes only: nothing here is a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct X2bRec {
    pub step: u8,
    pub verdict: X2bVerdict,
    /// TYPE of the EP 0x12 frame, 0 if the step sent none.
    pub txn: u8,
    pub sub: u8,
    pub param: i8,
    pub state: u32,
    /// xART SAVEs received since the phase opened: any = the run proves nothing (except an acceptance of (a), (b), (c)).
    pub saves: u8,
}

impl X2bRec {
    /// magic 4 | step | verdict | txn | sub | param | saves | 0 0 | state u32 LE.
    pub fn encode(&self) -> [u8; X2B_REC_LEN] {
        let mut b = [0u8; X2B_REC_LEN];
        b[..4].copy_from_slice(&REC_MAGIC);
        b[4..10].copy_from_slice(&[self.step, self.verdict as u8, self.txn, self.sub, self.param as u8, self.saves]);
        b[12..].copy_from_slice(&self.state.to_le_bytes());
        b
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() != X2B_REC_LEN {
            return Err(Error::Short);
        }
        if b[..4] != REC_MAGIC || b[10..12] != [0; 2] || usize::from(b[4]) >= X2B_STEPS {
            return Err(Error::BadMagic);
        }
        Ok(X2bRec {
            step: b[4],
            verdict: X2bVerdict::from_u8(b[5]).ok_or(Error::Unexpected("X2-B record: unknown verdict"))?,
            txn: b[6],
            sub: b[7],
            param: b[8] as i8,
            saves: b[9],
            state: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
        })
    }
}

// --- reading of the whole run ------------------------------------------------------------------------------------

/// There is deliberately no "validated" value (§8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X2bOutcome {
    /// (a), (b), (c) refused, every witness there, no SAVE.
    AllRefused,
    /// The `od` of this step was accepted without a finger.
    DeadTrack(usize),
    /// Step where the run stopped proving anything, and why.
    Inconclusive(usize, &'static str),
}

/// Reads the records of the steps played, in order. An acceptance of (a), (b) or (c) wins over everything else, a SAVE
/// included: the SEP did decrypt.
pub fn judge(recs: &[X2bRec]) -> X2bOutcome {
    for r in recs {
        let s = usize::from(r.step);
        if X2B_PLAN.get(s).is_some_and(|p| p.want == X2bWant::Critical) && r.verdict.is_acceptance() {
            return X2bOutcome::DeadTrack(s);
        }
    }
    for (i, p) in X2B_PLAN.iter().enumerate() {
        let no = |why| X2bOutcome::Inconclusive(i, why);
        let Some(r) = recs.get(i) else { return no("pas non joué") };
        if usize::from(r.step) != i {
            return no("résultats dans le désordre");
        }
        if r.saves != 0 {
            return no("SAVE xART pendant la phase");
        }
        if !p.want.met(r.verdict) {
            return no(match (p.want, r.verdict) {
                (X2bWant::Accepted, _) => "témoin absent",
                (X2bWant::Refused, v) if v.is_acceptance() => "donnée abîmée acceptée : pas de code N1",
                _ => "ni acceptation ni refus",
            });
        }
    }
    if recs.len() != X2B_STEPS {
        return X2bOutcome::Inconclusive(X2B_STEPS - 1, "trop de résultats");
    }
    let code = |i: usize| (recs[i].verdict, recs[i].param, recs[i].state);
    for i in [X2B_A, X2B_B] {
        if code(i) == code(X2B_N1) {
            return X2bOutcome::Inconclusive(i, "même code que la donnée abîmée (N1) : suspect");
        }
    }
    X2bOutcome::AllRefused
}

impl X2bWant {
    fn met(self, v: X2bVerdict) -> bool {
        match self {
            X2bWant::Accepted => v == X2bVerdict::Accepted,
            X2bWant::Refused | X2bWant::Critical => v.is_refusal(),
            X2bWant::Noted => v.is_refusal() || v == X2bVerdict::Accepted,
        }
    }
}

// --- gate --------------------------------------------------------------------------------------------------------

/// Passcode carried by the last frame of the native login chain, which the SEP has just accepted: the 0x8c can thus never
/// be a wrong attempt. None if the frame is not that frame or if its passcode is not a native one.
pub fn login_passcode(frame: &[u8]) -> Option<[u8; NATIVE_PASSCODE_LEN]> {
    let q = check_kbc_frame(KBC_STEPS - 1, frame, X2B_UID, None, None).ok()?;
    if q.blob_len != NATIVE_PASSCODE_LEN {
        return None;
    }
    frame.get(KBC_DST_FIXED..KBC_DST_FIXED + NATIVE_PASSCODE_LEN)?.try_into().ok()
}

/// Everything that must be erased. Plain bytes, so that the kernel can wipe them with volatile writes (`wipe_with`).
struct Material {
    catacomb: [u8; X2B_LEN_33],
    db_hash: [u8; X2B_LEN_36],
    keys: [[u8; RK_BLOB_LEN_BIO]; 3],
    key_len: [usize; 3],
    encs: [[u8; RK_ENC_LEN]; 3],
    pass: [u8; NATIVE_PASSCODE_LEN],
    context: [u8; VS_CRED_LEN],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum St {
    New,
    /// Waiting for the step `step`.
    Idle,
    /// Step begun; for a frame: not built or not armed yet.
    Begun,
    /// One EP 0x12 word may leave, once. `bool` = `verify_secret` (else TAG 0x22).
    Armed(VarWordGate, bool),
    InFlight(bool),
    /// Given up while in flight: the SEP may still answer, and still use A12 or B12.
    Lost(bool),
    Closed,
}

pub struct X2bGate {
    st: St,
    step: usize,
    txn: u8,
    session_y: u64,
    m: Material,
    /// sha256/8 of the only key blobs and data a frame may carry (`X2bKey`, `X2bData`).
    pin_key: [Option<[u8; 8]>; 3],
    pin_enc: [Option<[u8; 8]>; 3],
    have_pass: bool,
    have_context: bool,
    credited: bool,
}

const NOT_NOW: Error = Error::Unexpected("X2-B: not expected at this point");

impl X2bGate {
    pub const fn new() -> Self {
        X2bGate {
            st: St::New,
            step: 0,
            txn: 0,
            session_y: 0,
            m: Material {
                catacomb: [0; X2B_LEN_33],
                db_hash: [0; X2B_LEN_36],
                keys: [[0; RK_BLOB_LEN_BIO]; 3],
                key_len: [0; 3],
                encs: [[0; RK_ENC_LEN]; 3],
                pass: [0; NATIVE_PASSCODE_LEN],
                context: [0; VS_CRED_LEN],
            },
            pin_key: [None; 3],
            pin_enc: [None; 3],
            have_pass: false,
            have_context: false,
            credited: false,
        }
    }

    /// Passcode of the login chain (`login_passcode`), before the phase opens.
    pub fn keep_passcode(&mut self, p: &[u8; NATIVE_PASSCODE_LEN]) {
        if self.st == St::New {
            self.m.pass = *p;
            self.have_pass = true;
        }
    }

    /// Opens the phase, once. `last_txn` = TYPE of the last frame of the COMPLETE keybag chain, `session_y` = its session.
    pub fn open(&mut self, session_y: u64, last_txn: u8) -> Result<()> {
        if self.st != St::New {
            return Err(Error::Unexpected("X2-B phase already opened"));
        }
        self.st = St::Closed;
        // Every EP 0x12 frame of the plan must fit in the 8-bit counter without wrapping.
        if session_y == 0 || last_txn == 0 || usize::from(last_txn) + X2B_STEPS > 0xff || !self.have_pass {
            return Err(Error::Unexpected("X2-B: session, transaction counter or passcode of the login chain"));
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
    pub fn in_flight(&self) -> bool {
        matches!(self.st, St::InFlight(_) | St::Lost(_))
    }
    /// The 17 steps ended as wanted.
    pub fn complete(&self) -> bool {
        self.st == St::Closed && self.step == X2B_STEPS
    }
    pub fn step(&self) -> usize {
        self.step
    }
    pub fn txn(&self) -> u8 {
        self.txn
    }
    fn act(&self) -> Option<X2bAct> {
        X2B_PLAN.get(self.step).map(|p| p.act)
    }
    /// sha256/8 of a key blob or of a data of the session, for the journal.
    pub fn key_sha8(&self, k: X2bKey) -> Option<[u8; 8]> {
        self.pin_key[k as usize]
    }

    /// Begins the step asked by userspace: it must be the next one.
    pub fn begin(&mut self, step: usize) -> Result<X2bAct> {
        match self.act() {
            Some(a) if self.st == St::Idle && step == self.step => {
                self.st = St::Begun;
                Ok(a)
            }
            _ => Err(NOT_NOW),
        }
    }

    fn fields(ts_us: u64) -> KeybagFields {
        // As `sks_setenv` in the login chain: unique id 0, no process behind the request.
        KeybagFields { ts_us, uniqueid: 0, uid: X2B_UID, cdhash: cdhash_no_process(0) }
    }
    fn acl(&self, k: X2bKey) -> Result<RefkeyAcl> {
        Ok(match k {
            X2bKey::Open | X2bKey::Rewritten => RefkeyAcl::Open,
            X2bKey::Bio => RefkeyAcl::Bio(BioRule::new(&self.m.catacomb, &self.m.db_hash)?),
        })
    }
    fn key(&self, k: X2bKey) -> Result<RefkeyBlob> {
        RefkeyBlob::parse(&self.m.keys[k as usize][..self.m.key_len[k as usize]])
    }
    fn acmh(&self, with: bool) -> Result<Acmh> {
        match with {
            false => Ok(None),
            true if self.credited => Ok(Some(self.m.context)),
            true => Err(Error::Unexpected("X2-B: context not credited")),
        }
    }

    /// The TAG 0x22 frame of the current step.
    pub fn frame(&self, ts_us: u64) -> Result<RefkeyFrame> {
        if self.st != St::Begun {
            return Err(NOT_NOW);
        }
        let (f, y) = (Self::fields(ts_us), self.session_y);
        match self.act() {
            Some(X2bAct::Create(k)) => encode_create(&f, y, &None, &self.acl(k)?),
            Some(X2bAct::Encrypt(k)) => encode_encrypt(&f, y, &None, &self.key(k)?),
            Some(X2bAct::Decrypt(k, d, ctx)) => encode_decrypt(&f, y, &self.acmh(ctx)?, &self.key(k)?, &RefkeyEnc::parse(&self.m.encs[d as usize])?),
            _ => Err(NOT_NOW),
        }
    }

    /// Full check of `b` for the current step, made on the copy read back from A12: operation, rule, `acmh`, session, uid,
    /// and each blob recognised by the sha of what this session returned (or rewrote).
    pub fn check(&self, b: &[u8]) -> Result<()> {
        if self.st != St::Begun {
            return Err(NOT_NOW);
        }
        let q = check_refkey_request(b)?;
        let (op, acl, acmh, key, data) = match self.act() {
            Some(X2bAct::Create(k)) => (RefkeyOp::Create, Some(self.acl(k)?), None, None, None),
            Some(X2bAct::Encrypt(k)) => (RefkeyOp::Encrypt, None, None, Some(k), None),
            Some(X2bAct::Decrypt(k, d, ctx)) => (RefkeyOp::Decrypt, None, self.acmh(ctx)?, Some(k), Some(d)),
            _ => return Err(NOT_NOW),
        };
        if q.op != op {
            return Err(Error::Unexpected("X2-B: not the operation of this step"));
        }
        if acl.is_some_and(|a| a != q.acl) {
            return Err(Error::Unexpected("X2-B: not the rule of this step"));
        }
        if q.acmh != acmh {
            return Err(Error::Unexpected("X2-B: acmh is not the one of the kernel"));
        }
        if q.session_y != self.session_y || q.fields.uid != X2B_UID {
            return Err(Error::Unexpected("X2-B: session or uid"));
        }
        let pinned = |got: Option<[u8; 8]>, want: Option<[u8; 8]>| want.is_some() && got == want;
        if key.is_some_and(|k| !pinned(q.rk.map(|x| x.sha8()), self.pin_key[k as usize])) {
            return Err(Error::Unexpected("X2-B: key blob is not the one of this step"));
        }
        if data.is_some_and(|d| !pinned(q.enc.map(|x| x.sha8()), self.pin_enc[d as usize])) {
            return Err(Error::Unexpected("X2-B: encrypted data is not the one of this step"));
        }
        Ok(())
    }

    fn arm_word(&mut self, w: Word, secret: bool) -> Word {
        let mut g = VarWordGate::closed();
        g.arm(w);
        self.st = St::Armed(g, secret);
        w
    }
    /// Arms the one word announcing the `len` bytes just checked.
    pub fn arm(&mut self, len: usize) -> Result<Word> {
        if self.st != St::Begun || !matches!(self.act(), Some(X2bAct::Create(_) | X2bAct::Encrypt(_) | X2bAct::Decrypt(..))) {
            return Err(NOT_NOW);
        }
        Ok(self.arm_word(refkey_word(self.txn, len), false))
    }

    /// Credit: handle returned by ContextCreate.
    pub fn set_context(&mut self, h: &[u8; VS_CRED_LEN]) -> Result<()> {
        if self.st != St::Begun || self.act() != Some(X2bAct::Credit) || self.have_context || *h == [0; VS_CRED_LEN] {
            return Err(NOT_NOW);
        }
        self.m.context = *h;
        self.have_context = true;
        Ok(())
    }
    /// Credit: the `verify_secret` 0x8c, with the passcode of the login chain and the context.
    pub fn secret_frame(&self, ts_us: u64) -> Result<[u8; VS_LEN]> {
        if self.st != St::Begun || self.act() != Some(X2bAct::Credit) || !self.have_context || !self.have_pass {
            return Err(NOT_NOW);
        }
        encode_verify_secret(&Self::fields(ts_us), self.session_y, neg_uid(X2B_UID), &self.m.pass, &self.m.context)
    }
    pub fn check_secret(&self, b: &[u8]) -> Result<()> {
        if self.st != St::Begun || self.act() != Some(X2bAct::Credit) || !self.have_context || !self.have_pass {
            return Err(NOT_NOW);
        }
        let q = check_verify_secret(b)?;
        if q.secret != self.m.pass || q.credential != self.m.context || q.handle_y != self.session_y || q.neg_uid != neg_uid(X2B_UID) || q.fields.uid != X2B_UID {
            return Err(Error::Unexpected("X2-B: verify_secret is not the expected one"));
        }
        Ok(())
    }
    /// Arms the word of the 0x8c. The passcode is forgotten: there is no second try.
    pub fn arm_secret(&mut self) -> Result<Word> {
        if self.st != St::Begun || self.act() != Some(X2bAct::Credit) || !self.have_context || !self.have_pass {
            return Err(NOT_NOW);
        }
        self.m.pass = [0; NATIVE_PASSCODE_LEN];
        self.have_pass = false;
        Ok(self.arm_word(verify_secret_word(self.txn), true))
    }

    /// Send gate of EP 0x12: true exactly once per armed frame, for exactly the armed word.
    pub fn admit(&mut self, w: &Word) -> bool {
        let St::Armed(g, secret) = &mut self.st else { return false };
        let (ok, secret) = (g.admit(w), *secret);
        if ok {
            self.st = St::InFlight(secret);
        }
        ok
    }
    fn answers(&self, w: &Word, secret: bool) -> bool {
        if secret { w.ep == EP_SKS && w.tag == VS_REPLY_TAG && w.ty == self.txn } else { is_refkey_reply(w, self.txn) }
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

    fn rec(&self, verdict: X2bVerdict) -> X2bRec {
        let sks = !matches!(self.act(), Some(X2bAct::Query(_) | X2bAct::Policy));
        X2bRec { step: self.step as u8, verdict, txn: if sks { self.txn } else { 0 }, sub: 0, param: 0, state: 0, saves: 0 }
    }
    /// Ends the current step: the next one opens only if the outcome is the wanted one.
    fn finish(&mut self, rec: X2bRec) -> X2bRec {
        self.close();
        if X2B_PLAN.get(self.step).is_some_and(|p| p.want.met(rec.verdict)) {
            // Every EP 0x12 word of a step uses the counter once.
            if rec.txn != 0 {
                self.txn += 1;
            }
            self.step += 1;
            if self.step < X2B_STEPS && self.st == St::Closed {
                self.st = St::Idle;
            }
        }
        rec
    }

    /// Reads the reply `w` / `snap` of the TAG 0x22 frame in flight. The second value names the error of `Malformed`.
    pub fn conclude(&mut self, w: &Word, snap: &[u8]) -> (X2bRec, Option<Error>) {
        let mut rec = self.rec(X2bVerdict::Malformed);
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
    fn read(&mut self, w: &Word, snap: &[u8], rec: &mut X2bRec) -> Result<X2bVerdict> {
        let refused = |r: RefkeyRefusal, rec: &mut X2bRec| match r {
            RefkeyRefusal::Param(p) => {
                rec.param = p;
                X2bVerdict::RefusedParam
            }
            RefkeyRefusal::State(s) => {
                rec.state = s;
                X2bVerdict::RefusedState
            }
        };
        match self.act().ok_or(NOT_NOW)? {
            X2bAct::Create(k) => match decode_create_reply(w, self.txn, snap, &self.acl(k)?)? {
                RefkeyReply::Refused(r) => Ok(refused(r, rec)),
                RefkeyReply::Accepted(b) => {
                    self.keep_key(k, &b);
                    if k == X2bKey::Bio {
                        self.keep_key(X2bKey::Rewritten, &b.with_rule_rewritten_open()?);
                    }
                    Ok(X2bVerdict::Accepted)
                }
            },
            X2bAct::Encrypt(k) => match decode_encrypt_reply(w, self.txn, snap)? {
                RefkeyReply::Refused(r) => Ok(refused(r, rec)),
                RefkeyReply::Accepted(e) => {
                    // The later `oe` are witnesses: their data is never used.
                    match k {
                        X2bKey::Open => {
                            self.keep_enc(X2bData::Open, &e);
                            self.keep_enc(X2bData::Damaged, &e.with_tag_bit_flipped()?);
                        }
                        X2bKey::Bio if self.pin_enc[X2bData::Bio as usize].is_none() => self.keep_enc(X2bData::Bio, &e),
                        _ => {}
                    }
                    Ok(X2bVerdict::Accepted)
                }
            },
            X2bAct::Decrypt(..) => Ok(match decode_decrypt_reply(w, self.txn, snap)? {
                RefkeyReply::Refused(r) => refused(r, rec),
                RefkeyReply::Accepted(true) => X2bVerdict::Accepted,
                RefkeyReply::Accepted(false) => X2bVerdict::ClearDiffers,
            }),
            _ => Err(NOT_NOW),
        }
    }
    fn keep_key(&mut self, k: X2bKey, b: &RefkeyBlob) {
        let s = b.as_bytes();
        self.m.keys[k as usize][..s.len()].copy_from_slice(s);
        self.m.key_len[k as usize] = s.len();
        self.pin_key[k as usize] = Some(b.sha8());
    }
    fn keep_enc(&mut self, d: X2bData, e: &RefkeyEnc) {
        self.m.encs[d as usize].copy_from_slice(e.as_bytes());
        self.pin_enc[d as usize] = Some(e.sha8());
    }

    /// Credit: reply of the 0x8c. None = PARAM 0, the step goes on with VerifyPolicy; else the end of the step.
    pub fn conclude_secret(&mut self, w: &Word) -> Option<X2bRec> {
        let mut rec = self.rec(X2bVerdict::Malformed);
        rec.sub = X2B_SUB_SECRET;
        if self.st == St::InFlight(true) && self.answers(w, true) {
            self.st = St::Begun;
            let status = reply_word(w).status;
            if status == 0 {
                return None;
            }
            rec.verdict = X2bVerdict::RefusedParam;
            rec.param = w.param as i8;
        }
        Some(self.finish(rec))
    }

    /// Reply of the sbio query: the exact length and not all zero, else `Malformed`. Kept for the rule, never returned.
    pub fn conclude_query(&mut self, v: &[u8]) -> X2bRec {
        let rec = self.rec(X2bVerdict::Accepted);
        let dst: &mut [u8] = match (self.st, self.act()) {
            (St::Begun, Some(X2bAct::Query(0))) => &mut self.m.catacomb,
            (St::Begun, Some(X2bAct::Query(1))) => &mut self.m.db_hash,
            _ => &mut [],
        };
        let ok = !dst.is_empty() && v.len() == dst.len() && v.iter().any(|&x| x != 0);
        if ok {
            dst.copy_from_slice(v);
        }
        // `state` = the length received, useful when it is the wrong one.
        self.finish(X2bRec { verdict: if ok { X2bVerdict::Accepted } else { X2bVerdict::Malformed }, state: v.len() as u32, ..rec })
    }

    /// Last word of `Credit`, or the whole of `Policy`: VerifyPolicy answered in the known form, with this `satisfied`.
    pub fn conclude_policy(&mut self, satisfied: u32) -> X2bRec {
        let mut rec = self.rec(if satisfied == 1 { X2bVerdict::Accepted } else { X2bVerdict::NotSatisfied });
        rec.state = satisfied;
        let credit = self.act() == Some(X2bAct::Credit);
        if credit {
            rec.sub = X2B_SUB_POLICY2;
        }
        // In `Credit` the 0x8c must have been accepted: its arming erased the passcode.
        let ready = self.st == St::Begun && self.have_context && (if credit { !self.have_pass } else { self.credited && self.act() == Some(X2bAct::Policy) });
        if !ready {
            rec.verdict = X2bVerdict::Malformed;
        }
        self.credited |= ready && satisfied == 1;
        self.finish(rec)
    }

    /// Ends the step begun without the reply hoped for.
    pub fn give_up(&mut self, verdict: X2bVerdict, sub: u8, state: u32) -> X2bRec {
        let verdict = if verdict.is_acceptance() { X2bVerdict::Malformed } else { verdict };
        let mut rec = X2bRec { sub, state, ..self.rec(verdict) };
        if self.act() == Some(X2bAct::Credit) && sub != X2B_SUB_SECRET {
            rec.txn = 0; // stopped on a scrd word
        }
        self.close();
        rec
    }

    /// `n` xART SAVEs came since the phase opened: nothing more may be sent.
    pub fn spoiled_by_save(&mut self, rec: X2bRec, n: u32) -> X2bRec {
        // The last step may have completed the phase: undo it.
        self.step = usize::from(rec.step);
        self.close();
        X2bRec { saves: n.clamp(1, 0xff) as u8, ..rec }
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
        f(&mut m.pass);
        f(&mut m.context);
        m.key_len = [0; 3];
        self.have_pass = false;
        self.have_context = false;
        self.credited = false;
    }
}

impl Default for X2bGate {
    fn default() -> Self {
        Self::new()
    }
}
