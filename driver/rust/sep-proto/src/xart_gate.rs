//! Gate of the AP replies on EP 0x13 (xART) and record format of `/dev/sep_native`. No allocation, no `std`:
//! this file is also included as is by the kernel module (`kmod/sep_native.rs`), which runs `check_reply` on every
//! reply the daemon submits BEFORE sending anything. The daemon (`driver/rust/sepd`) builds its replies with the same
//! constants, so both sides agree by construction.
//!
//! Policy = `docs/xart_native_policy.md` (authoritative), itself taken from `pending/sep_native_persist.sh`
//! (hardware-proven under m1n1, n=4). The gate only allows, per request TYPE, the reply word the policy allows;
//! the CONTENT of a served blob is the daemon's business (the kernel holds no store).
use crate::word::Word;
use crate::xart::*;
use crate::{Error, Result};

/// Size of each OOL buffer of EP 0x13 (A = AP->SEP, B = SEP->AP), as `pending/sep_native_persist.sh` (SIZE).
pub const OOL_SIZE: usize = 0x8000;
/// A master FETCH reply starts with 0x11 zero bytes (served AND absent).
pub const MASTER_PREFIX: usize = 0x11;
pub const UUID_LEN: usize = 16;
/// Reply types of the AP.
pub const RESP_DONE: u8 = 0x00;
pub const RESP_ANNOUNCE: u8 = 0x16;
pub const ACK_MASK: u32 = 0xFFFF_FF00;
/// SAVE budget (`MAX_SAVES` of the proven script): the kernel halts right after the 48th acknowledged SAVE.
pub const MAX_SAVES: u32 = 48;
/// mk28 : budget de SAVE selon le nombre de passes de match déclaré. Une passe = le budget historique (48, mk27 exact).
/// Plusieurs passes : 8 + 4 par passe (attendu sous macOS : 3 au login + 2 par passe, `docs/multipass_plan.md` §2),
/// jamais plus que `MAX_SAVES`.
pub const fn save_budget(passes: u32) -> u32 {
    if passes <= 1 {
        return MAX_SAVES;
    }
    let b = 8 + 4 * passes;
    if b > MAX_SAVES { MAX_SAVES } else { b }
}
/// mk31 : budget de SAVE VIVANT d'une session de service (match_passes > 1) : 8 pour le boot et le login, plus 4 par
/// passe COMMENCÉE (VU : 2 par passe à verdict, 0 par reprise). Remplace le plafond fixe de 48, qui bornait le nombre de
/// passes par boot ; un emballement (SAVE sans passe ouverte) reste arrêté.
pub const fn save_budget_live(started: u32) -> u32 {
    8u32.saturating_add(4u32.saturating_mul(started))
}
/// fw-boot ack DATA (observed, every capture).
pub const FWBOOT_ACK_DATA: u32 = 0x100;

/// `xart_save_policy` module parameter: what the kernel does with a SAVE it is NOT allowed to acknowledge.
/// 0 = halt on the SAVE (historic behaviour). 1 = "deferred": the SAVE is neither acknowledged nor answered in any
/// way, never handed to the daemon (so never persisted), only counted and logged; the driver keeps running.
pub const SAVE_POLICY_HALT: u32 = 0;
pub const SAVE_POLICY_DEFER: u32 = 1;
/// 2 = "acknowledge, Linux epoch" (mk27): the SAVEs are queued for the daemon, persisted in ITS store, then acknowledged.
/// It is the only value that admits `allow_sks=25` together with `allow_xart_save_ack=1`.
pub const SAVE_POLICY_ACK_LINUX: u32 = 2;
/// Deferred SAVEs tolerated in one session; the next one halts the driver.
pub const MAX_DEFERRED_SAVES: u32 = 8;
/// The `allow_sks` level admitted with `SAVE_POLICY_DEFER` and `SAVE_POLICY_ACK_LINUX` (mk26/mk27).
pub const SAVE_DEFER_SKS_LEVEL: u32 = 25;
/// J36 (`docs/native_enroll_gate_j36.md`): the second level admitted with `SAVE_POLICY_DEFER` (never with ACK).
pub const SAVE_DEFER_J36_LEVEL: u32 = 27;
/// J37 (`docs/native_enroll_gate_j37.md`): the third level admitted with `SAVE_POLICY_DEFER` (never with ACK).
pub const SAVE_DEFER_J37_LEVEL: u32 = 28;
/// J38 (`docs/native_enroll_gate_j38.md`): the fourth level admitted with `SAVE_POLICY_DEFER` (never with ACK).
pub const SAVE_DEFER_J38_LEVEL: u32 = 29;
/// J39 (`docs/native_enroll_gate_j39.md`): the fifth level admitted with `SAVE_POLICY_DEFER` (never with ACK).
pub const SAVE_DEFER_J39_LEVEL: u32 = 30;
/// J40 (`docs/native_enroll_gate_j40.md`): J39 with the SAVEs ACKNOWLEDGED in the production epoch store. The only
/// level besides 25 admitted with `SAVE_POLICY_ACK_LINUX` (and it REQUIRES it: never policy 0 or 1, never save_ack=0).
pub const SAVE_ACK_J40_LEVEL: u32 = 31;
/// J40: SAVEs the kernel may hand to the daemon (hence acknowledge) in one session; the next one halts WITHOUT ack.
/// VU: 1 SAVE master (857 o) ~110 ms after the 0x7c (J35-J39, n=5), and 0 SAVE in the macOS enrolment trace between
/// the 0x03 and the template save 0x6c/0x37 (ENR L2193-L6383), which J40 never sends. 8 = that one + margin.
pub const J40_MAX_SAVES: u32 = 8;
/// J41 (`docs/native_enroll_j41.md`): J40 + the enrolment poses and up to 3 match passes after the accepted 0x03.
/// Same window and the same persistence-before-ack, larger budget. Expected (DÉDUIT): the 3 SAVEs of J40 before the
/// 0x03 (VU J40), 0 during the poses (VU ENR: none between the 0x03 and the 0x6c/0x37 that J41 never sends), and per
/// match pass what mk27-mk30 saw (budget there: 4 per pass). 3 + 3 x 4 = 15, plus margin.
pub const SAVE_ACK_J41_LEVEL: u32 = 32;
pub const J41_MAX_SAVES: u32 = 24;
/// J42a (`docs/native_enroll_j42.md`): J41 up to « complete », then the catacomb save (0x6c/0x37 uid and system, 0x70).
/// Same window and budget as J41 (expected: 3 before the 0x03 + 2 + 2 + 1 during the finalisation = 8).
pub const SAVE_ACK_J42A_LEVEL: u32 = 33;
/// J42b (`docs/native_enroll_j42.md`, `docs/sepd_serve.md`): the mk30 service (level 25 shape) on the native uid 1000
/// with OUR keybag and catacomb. Policy 2 + save_ack=1 required, window = lockState of the match uid in 0x02xx.
pub const SAVE_ACK_J42B_LEVEL: u32 = 34;
/// X2-A (`docs/x2_refkey_protocol.md` §11): level 34 up to the end of the keybag chain, then the 0x22 frames of
/// `x2a_gate` instead of the match passes. Same SAVE policy: persisted, then acknowledged.
pub const SAVE_ACK_X2A_LEVEL: u32 = 35;
/// X2-B (`docs/x2_refkey_protocol.md` §12): level 34 up to the end of the keybag chain, then the 17 steps of `x2b_gate`.
/// Same SAVE policy: persisted, then acknowledged.
pub const SAVE_ACK_X2B_LEVEL: u32 = 36;
/// X2-C (`docs/x2_refkey_protocol.md` §14): level 34, but the match passes are the two of `x2c_gate` only. Same SAVE policy.
pub const SAVE_ACK_X2C_LEVEL: u32 = 37;

/// Levels that acknowledge SAVEs in the Linux epoch (policy 2 + save_ack=1 required).
pub const fn ack_level(allow_sks: u32) -> bool {
    matches!(allow_sks, SAVE_DEFER_SKS_LEVEL | SAVE_ACK_J40_LEVEL | SAVE_ACK_J41_LEVEL | SAVE_ACK_J42A_LEVEL | SAVE_ACK_J42B_LEVEL | SAVE_ACK_X2A_LEVEL | SAVE_ACK_X2B_LEVEL | SAVE_ACK_X2C_LEVEL)
}

/// Decision of the J40 ACK window for a SAVE (level 31 only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum J40Save {
    /// Window open and budget left: queued for the daemon (persisted, then acknowledged).
    Queue,
    /// Before the verify_secret 0x7c PARAM 0 of our keybag: halt, no ack.
    HaltEarly,
    /// `J40_MAX_SAVES` already queued: halt, no ack.
    HaltBudget,
}

/// J40 ACK window: `window_open` = the verify_secret 0x7c of our keybag returned PARAM 0 (under unlock) in this
/// session; `queued` = SAVEs already handed to the daemon in this session; `max` = `J40_MAX_SAVES` (31) or
/// `J41_MAX_SAVES` (32).
pub const fn j40_save_admit(window_open: bool, queued: u32, max: u32) -> J40Save {
    if !window_open {
        return J40Save::HaltEarly;
    }
    if queued >= max {
        return J40Save::HaltBudget;
    }
    J40Save::Queue
}

/// Probe-time check of levels 31 to 37: they require `allow_xart_save_ack=1` AND `xart_save_policy=2`. Other levels: true.
pub const fn j40_save_params_ok(allow_sks: u32, policy: u32, allow_save_ack: bool) -> bool {
    !(ack_level(allow_sks) && allow_sks != SAVE_DEFER_SKS_LEVEL) || (allow_save_ack && policy == SAVE_POLICY_ACK_LINUX)
}

/// Decision taken when a SAVE request (TYPE 0x01 / 0x06) arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveAction {
    /// `allow_xart_save_ack=1`: queued for the daemon, which persists B then acknowledges.
    Queue,
    /// No acknowledgement allowed and policy 0 (or an unknown policy value): halt.
    Halt,
    /// Policy 1 and budget left: no word is sent, the request is not queued, the driver keeps running.
    Defer,
    /// Policy 1 but `MAX_DEFERRED_SAVES` already deferred: halt.
    HaltCap,
}

/// `deferred` = SAVEs already deferred in this session. An acknowledgement is NEVER produced by `Defer`.
pub const fn save_action(allow_save_ack: bool, policy: u32, deferred: u32) -> SaveAction {
    if allow_save_ack {
        return SaveAction::Queue;
    }
    if policy != SAVE_POLICY_DEFER {
        return SaveAction::Halt;
    }
    if deferred >= MAX_DEFERRED_SAVES {
        return SaveAction::HaltCap;
    }
    SaveAction::Defer
}

/// Probe-time check of `xart_save_policy`: 0 always; 1 only with `allow_sks=25`, `27` (J36), `28` (J37), `29` (J38) or `30` (J39) and `allow_xart_save_ack=0`; 2 only
/// with `allow_sks=25` or `31` (J40) and `allow_xart_save_ack=1`.
pub const fn save_policy_ok(policy: u32, allow_sks: u32, allow_save_ack: bool) -> bool {
    match policy {
        SAVE_POLICY_HALT => true,
        SAVE_POLICY_DEFER => (allow_sks == SAVE_DEFER_SKS_LEVEL || allow_sks == SAVE_DEFER_J36_LEVEL || allow_sks == SAVE_DEFER_J37_LEVEL || allow_sks == SAVE_DEFER_J38_LEVEL || allow_sks == SAVE_DEFER_J39_LEVEL) && !allow_save_ack,
        SAVE_POLICY_ACK_LINUX => ack_level(allow_sks) && allow_save_ack,
        _ => false,
    }
}

/// Probe-time check of `allow_xart_save_ack` at `allow_sks=25` (and 31, J40): acknowledging a SAVE at that level needs the explicit
/// `xart_save_policy=2`. Other levels are not concerned (true).
pub const fn sks25_save_ack_ok(policy: u32, allow_sks: u32, allow_save_ack: bool) -> bool {
    !ack_level(allow_sks) || !allow_save_ack || policy == SAVE_POLICY_ACK_LINUX
}

/// ACK window of `xart_save_policy=2`: a SAVE may be handed to the daemon (hence acknowledged) only once the SEP has
/// announced lockState uid 501 with PARAM 0x02 (0x02xx, the state after the keybag login chain). A SAVE before that
/// means a stale epoch or an incomplete chain: acknowledging it would burn the macOS epoch for nothing -> halt, no ack.
/// Other policies are not concerned (true).
pub const fn save_window_ok(policy: u32, unlocked_seen: bool) -> bool {
    policy != SAVE_POLICY_ACK_LINUX || unlocked_seen
}

/// SAVE length / FETCH-locker B length: `PARAM | DATA[0] << 8`.
pub const fn declen(w: &Word) -> usize {
    decode_fetch_len(w.param, w.data) as usize
}

/// Bytes of buffer B the kernel must copy when request `req` arrives (B is overwritten by the next request).
/// Unknown TYPE, or a length outside B, is an error (the kernel halts).
pub fn request_b_len(req: &Word) -> Result<usize> {
    match req.ty {
        OP_FWBOOT | OP_OSUUID | OP_FETCH_MASTER | OP_ABSENT | OP_EP_ANNOUNCE => Ok(0),
        // UUID of the locker, 16 bytes at B+0 (PARAM=0x10 in every capture: 487/487).
        OP_FETCH_GL if declen(req) == UUID_LEN => Ok(UUID_LEN),
        OP_FETCH_GL => Err(Error::Unexpected("FETCH locker: B length != 16")),
        OP_SAVE_XART | OP_SAVE_LOCKER if declen(req) <= OOL_SIZE => Ok(declen(req)),
        OP_SAVE_XART | OP_SAVE_LOCKER => Err(Error::Unexpected("SAVE: length beyond buffer B")),
        _ => Err(Error::Unexpected("unknown 0x13 request TYPE")),
    }
}

/// What the kernel does with buffer A before sending the reply word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AWrite {
    /// A is left untouched (0x07, 0x1d, SAVE acks), as the proven script.
    Keep,
    /// A is zeroed over its whole size, then the reply bytes are copied at A+0 (script `write_A`).
    Replace,
}

/// Checks the reply `rep` (with `a` = bytes to put in A) against the pending request `req`. Only the word the policy
/// allows for that request passes; everything else is an error. `allow_save_ack` = module parameter.
pub fn check_reply(req: &Word, rep: &Word, a: &[u8], allow_save_ack: bool) -> Result<AWrite> {
    let bad = |s| Err(Error::Unexpected(s));
    if rep.ep != req.ep || rep.tag != req.tag {
        return bad("reply EP/TAG != request");
    }
    if a.len() > OOL_SIZE {
        return bad("A payload beyond buffer A");
    }
    let sel = selector(req.data);
    let word_is = |ty, param, data| rep.ty == ty && rep.param == param && rep.data == data;
    match req.ty {
        OP_FWBOOT if word_is(RESP_DONE, 0, FWBOOT_ACK_DATA) && a.is_empty() => Ok(AWrite::Replace),
        OP_OSUUID if word_is(RESP_DONE, 0, 0) && a.len() == UUID_LEN => Ok(AWrite::Replace),
        OP_FETCH_MASTER => {
            if a.len() < MASTER_PREFIX || a[..MASTER_PREFIX].iter().any(|&b| b != 0) {
                return bad("master FETCH: A must start with 0x11 zero bytes");
            }
            let (p, d) = encode_fetch_len(a.len(), sel)?;
            if word_is(RESP_DONE, p, d) { Ok(AWrite::Replace) } else { bad("master FETCH: word != length of A") }
        }
        OP_FETCH_GL => {
            let (p, d) = encode_fetch_len(a.len(), sel)?;
            if word_is(RESP_DONE, p, d) { Ok(AWrite::Replace) } else { bad("locker FETCH: word != length of A") }
        }
        // macOS (39/39): DONE, PARAM 0, DATA & 0xFFFFFF00 (37 requests with DATA 0, 2 with DATA 0x100 -> 0x100).
        OP_ABSENT if word_is(RESP_DONE, 0, req.data & ACK_MASK) && a.is_empty() => Ok(AWrite::Keep),
        OP_EP_ANNOUNCE if word_is(RESP_ANNOUNCE, 0, req.data & ACK_MASK) && a.is_empty() => Ok(AWrite::Keep),
        OP_SAVE_XART | OP_SAVE_LOCKER if !allow_save_ack => bad("SAVE ack not allowed (allow_xart_save_ack=0)"),
        OP_SAVE_XART | OP_SAVE_LOCKER if word_is(RESP_DONE, 0, req.data & ACK_MASK) && a.is_empty() => Ok(AWrite::Keep),
        _ => bad("reply not allowed for this request"),
    }
}

/// Header of a record of `/dev/sep_native` (16 bytes, little endian), followed by `len` payload bytes.
/// read : a SEP request; payload = copy of buffer B (`request_b_len` bytes).
/// write: the reply to the request `seq`; payload = bytes to put in A (empty if A is kept).
/// Layout: +0 u32 seq | +4 ep | +5 tag | +6 type | +7 param | +8 u32 data | +12 u32 len.
pub const REC_HDR: usize = 16;
/// Largest record (header + full buffer).
pub const REC_MAX: usize = REC_HDR + OOL_SIZE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecHdr {
    pub seq: u32,
    pub w: Word,
    pub len: u32,
}

impl RecHdr {
    pub fn encode(&self) -> [u8; REC_HDR] {
        let mut h = [0u8; REC_HDR];
        h[0..4].copy_from_slice(&self.seq.to_le_bytes());
        h[4] = self.w.ep;
        h[5] = self.w.tag;
        h[6] = self.w.ty;
        h[7] = self.w.param;
        h[8..12].copy_from_slice(&self.w.data.to_le_bytes());
        h[12..16].copy_from_slice(&self.len.to_le_bytes());
        h
    }

    /// Decodes a whole record and returns (header, payload). The payload must be exactly `len` bytes.
    pub fn decode(b: &[u8]) -> Result<(RecHdr, &[u8])> {
        let h = b.get(..REC_HDR).ok_or(Error::Short)?;
        let u32_at = |o: usize| u32::from_le_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]);
        let r = RecHdr { seq: u32_at(0), w: Word::new(h[4], h[5], h[6], h[7], u32_at(8)), len: u32_at(12) };
        let payload = &b[REC_HDR..];
        if payload.len() != r.len as usize || payload.len() > OOL_SIZE {
            return Err(Error::Unexpected("record length"));
        }
        Ok((r, payload))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const fn rq(ty: u8, param: u8, data: u32) -> Word {
        Word::new(EP_XART, 5, ty, param, data)
    }
    const fn rp(ty: u8, param: u8, data: u32) -> Word {
        Word::new(EP_XART, 5, ty, param, data)
    }
    #[test]
    fn b_lengths() {
        assert_eq!(request_b_len(&rq(OP_FETCH_GL, 0x10, 0x100)), Ok(16));
        assert!(request_b_len(&rq(OP_FETCH_GL, 0x11, 0x100)).is_err());
        assert_eq!(request_b_len(&rq(OP_SAVE_LOCKER, 0x63, 0xbfd9_0101)), Ok(0x163));
        assert_eq!(request_b_len(&rq(OP_FWBOOT, 0, 0)), Ok(0));
        assert!(request_b_len(&rq(0x42, 0, 0)).is_err());
    }
    #[test]
    fn gate() {
        assert_eq!(check_reply(&rq(OP_FWBOOT, 0, 0), &rp(0, 0, 0x100), &[], false), Ok(AWrite::Replace));
        assert!(check_reply(&rq(OP_FWBOOT, 0, 0), &rp(0, 0, 0x0), &[], false).is_err());
        let mut tagged = rp(0, 0, 0x100);
        tagged.tag = 6;
        assert!(check_reply(&rq(OP_FWBOOT, 0, 0), &tagged, &[], false).is_err());
        // master ABSENT = prefix only, length 0x11, selector re-emitted
        assert_eq!(check_reply(&rq(OP_FETCH_MASTER, 0, 0x100), &rp(0, 0x11, 0x100), &[0; 0x11], false), Ok(AWrite::Replace));
        assert!(check_reply(&rq(OP_FETCH_MASTER, 0, 0x100), &rp(0, 0x11, 0x100), &[1; 0x11], false).is_err());
        assert!(check_reply(&rq(OP_FETCH_MASTER, 0, 0x100), &rp(0, 0, 0x100), &[], false).is_err());
        // locker ABSENT = length 0
        assert_eq!(check_reply(&rq(OP_FETCH_GL, 0x10, 0x100), &rp(0, 0, 0x100), &[], false), Ok(AWrite::Replace));
        assert_eq!(check_reply(&rq(OP_EP_ANNOUNCE, 0x6f, 0x736269), &rp(0x16, 0, 0x736200), &[], false), Ok(AWrite::Keep));
        // 0x07 (locker absent/deleted): the ack re-emits DATA & 0xFFFFFF00 (l4/l6: request DATA 0x100 -> reply 0x100)
        assert_eq!(check_reply(&rq(OP_ABSENT, 0x10, 0), &rp(0, 0, 0), &[], false), Ok(AWrite::Keep));
        assert_eq!(check_reply(&rq(OP_ABSENT, 0x10, 0x100), &rp(0, 0, 0x100), &[], false), Ok(AWrite::Keep));
        assert!(check_reply(&rq(OP_ABSENT, 0x10, 0x100), &rp(0, 0, 0), &[], false).is_err());
        assert!(check_reply(&rq(OP_ABSENT, 0x10, 0), &rp(0, 0, 0x100), &[], false).is_err());
        // SAVE: refused without the parameter, exact ack with it
        let save = rq(OP_SAVE_XART, 0x7f, 0x8929_0100);
        assert!(check_reply(&save, &rp(0, 0, 0x8929_0100), &[], false).is_err());
        assert_eq!(check_reply(&save, &rp(0, 0, 0x8929_0100), &[], true), Ok(AWrite::Keep));
        assert!(check_reply(&save, &rp(0, 0, 0x8929_0101), &[], true).is_err());
        assert!(check_reply(&rq(0x42, 0, 0), &rp(0, 0, 0), &[], true).is_err());
    }
    #[test]
    fn save_policy() {
        // policy 0 = historic: halt without the ack parameter, queue with it
        assert_eq!(save_action(false, SAVE_POLICY_HALT, 0), SaveAction::Halt);
        assert_eq!(save_action(true, SAVE_POLICY_HALT, 0), SaveAction::Queue);
        // policy 1: deferred up to the cap, then halt
        for n in 0..MAX_DEFERRED_SAVES {
            assert_eq!(save_action(false, SAVE_POLICY_DEFER, n), SaveAction::Defer);
        }
        assert_eq!(save_action(false, SAVE_POLICY_DEFER, MAX_DEFERRED_SAVES), SaveAction::HaltCap);
        assert_eq!(save_action(false, SAVE_POLICY_DEFER, u32::MAX), SaveAction::HaltCap);
        // unknown policy value = halt
        assert_eq!(save_action(false, 2, 0), SaveAction::Halt);
        // probe: 1 only with allow_sks=25 and save_ack=0
        assert!(save_policy_ok(0, 0, false) && save_policy_ok(0, 25, true) && save_policy_ok(0, 24, false));
        assert!(save_policy_ok(1, 25, false));
        assert!(!save_policy_ok(1, 25, true) && !save_policy_ok(1, 24, false) && !save_policy_ok(1, 0, false));
        // J36: policy 1 also at allow_sks=27, never with the ack, never policy 2
        assert!(save_policy_ok(1, 27, false) && !save_policy_ok(1, 27, true) && !save_policy_ok(2, 27, true) && !save_policy_ok(1, 26, false));
        // J37: same rule at allow_sks=28
        assert!(save_policy_ok(1, 28, false) && !save_policy_ok(1, 28, true) && !save_policy_ok(2, 28, true));
        // J38: same rule at allow_sks=29 ; J39 at 30 ; nothing above
        assert!(save_policy_ok(1, 29, false) && !save_policy_ok(1, 29, true) && !save_policy_ok(2, 29, true));
        assert!(save_policy_ok(1, 30, false) && !save_policy_ok(1, 30, true) && !save_policy_ok(2, 30, true) && !save_policy_ok(1, 31, false));
        // J40 (31): policy 2 with the ack only; never deferred, never above 37
        assert!(save_policy_ok(2, 31, true) && !save_policy_ok(2, 31, false) && !save_policy_ok(1, 31, true) && !save_policy_ok(2, 38, true));
        // J41 (32): same rule as 31
        assert!(save_policy_ok(2, 32, true) && !save_policy_ok(2, 32, false) && !save_policy_ok(1, 32, false));
        // policy 2 = acknowledge (Linux epoch): only allow_sks=25 WITH the ack parameter
        assert!(save_policy_ok(2, 25, true));
        assert!(!save_policy_ok(2, 25, false) && !save_policy_ok(2, 24, true) && !save_policy_ok(2, 0, true));
        assert!(!save_policy_ok(3, 25, true) && !save_policy_ok(3, 25, false));
        assert_eq!(save_action(true, SAVE_POLICY_ACK_LINUX, 0), SaveAction::Queue);
        assert_eq!(save_action(false, SAVE_POLICY_ACK_LINUX, 0), SaveAction::Halt);
        // ACK window: policy 2 acknowledges nothing before lockState 0x02xx was seen; policies 0/1 untouched
        assert!(!save_window_ok(2, false) && save_window_ok(2, true));
        assert!(save_window_ok(0, false) && save_window_ok(1, false));
        // allow_sks=25 + save_ack=1 needs policy 2; other levels untouched
        assert!(sks25_save_ack_ok(2, 25, true) && !sks25_save_ack_ok(0, 25, true) && !sks25_save_ack_ok(1, 25, true));
        assert!(sks25_save_ack_ok(0, 25, false) && sks25_save_ack_ok(0, 0, true) && sks25_save_ack_ok(0, 24, true));
        // a deferred SAVE can never be acknowledged: the reply gate still refuses the ack word
        let save = rq(OP_SAVE_XART, 0x59, 0x4b19_0103);
        assert_eq!(declen(&save), 0x359);
        assert!(check_reply(&save, &rp(0, 0, 0x4b19_0100), &[], false).is_err());
    }
    #[test]
    fn j40_ack_window_and_budget() {
        // level 31 requires save_ack=1 + policy 2; other levels untouched
        assert!(j40_save_params_ok(31, 2, true));
        assert!(!j40_save_params_ok(31, 2, false) && !j40_save_params_ok(31, 1, false) && !j40_save_params_ok(31, 0, true) && !j40_save_params_ok(31, 1, true));
        assert!(j40_save_params_ok(30, 1, false) && j40_save_params_ok(25, 2, true) && j40_save_params_ok(0, 0, false));
        assert!(sks25_save_ack_ok(2, 31, true) && !sks25_save_ack_ok(0, 31, true) && !sks25_save_ack_ok(1, 31, true));
        // window closed = halt whatever the count; open = queue up to the budget, then halt
        assert_eq!(j40_save_admit(false, 0, J40_MAX_SAVES), J40Save::HaltEarly);
        assert_eq!(j40_save_admit(false, J40_MAX_SAVES, J40_MAX_SAVES), J40Save::HaltEarly);
        for n in 0..J40_MAX_SAVES {
            assert_eq!(j40_save_admit(true, n, J40_MAX_SAVES), J40Save::Queue);
        }
        assert_eq!(j40_save_admit(true, J40_MAX_SAVES, J40_MAX_SAVES), J40Save::HaltBudget);
        assert_eq!(j40_save_admit(true, u32::MAX, J40_MAX_SAVES), J40Save::HaltBudget);
        // the J40 budget stays below the historic daemon cap (sepd's 48 remains a second guard)
        assert!(J40_MAX_SAVES < MAX_SAVES);
        // J41 (32): same window, same params, larger budget, still below sepd's cap
        assert!(j40_save_params_ok(32, 2, true) && !j40_save_params_ok(32, 2, false) && !j40_save_params_ok(32, 1, false));
        assert!(sks25_save_ack_ok(2, 32, true) && !sks25_save_ack_ok(0, 32, true));
        // J42a (33) / J42b (34) / X2-A (35) / X2-B (36) / X2-C (37): policy 2 + save_ack=1 required, never policy 1
        for l in [SAVE_ACK_J42A_LEVEL, SAVE_ACK_J42B_LEVEL, SAVE_ACK_X2A_LEVEL, SAVE_ACK_X2B_LEVEL, SAVE_ACK_X2C_LEVEL] {
            assert!(j40_save_params_ok(l, 2, true) && !j40_save_params_ok(l, 2, false) && !j40_save_params_ok(l, 0, false));
            assert!(save_policy_ok(2, l, true) && !save_policy_ok(1, l, false) && !save_policy_ok(2, l, false));
            assert!(sks25_save_ack_ok(2, l, true) && !sks25_save_ack_ok(0, l, true));
        }
        assert!(!ack_level(38) && !ack_level(30) && !save_policy_ok(2, 38, true));
        assert_eq!(j40_save_admit(false, 0, J41_MAX_SAVES), J40Save::HaltEarly);
        assert_eq!(j40_save_admit(true, J40_MAX_SAVES, J41_MAX_SAVES), J40Save::Queue);
        assert_eq!(j40_save_admit(true, J41_MAX_SAVES, J41_MAX_SAVES), J40Save::HaltBudget);
        assert!(J40_MAX_SAVES < J41_MAX_SAVES && J41_MAX_SAVES < MAX_SAVES);
    }

    #[test]
    fn record_roundtrip() {
        let h = RecHdr { seq: 7, w: rq(OP_SAVE_XART, 0x7f, 0x100), len: 3 };
        let mut b = [0u8; REC_HDR + 3];
        b[..REC_HDR].copy_from_slice(&h.encode());
        b[REC_HDR..].copy_from_slice(&[1, 2, 3]);
        let (g, p) = RecHdr::decode(&b).unwrap();
        assert_eq!((g, p), (h, &[1u8, 2, 3][..]));
        assert!(RecHdr::decode(&b[..REC_HDR + 2]).is_err());
    }

    #[test]
    fn mk28_save_budget_follows_the_pass_count() {
        assert_eq!(save_budget(0), MAX_SAVES);
        assert_eq!(save_budget(1), MAX_SAVES); // une passe = mk27 exact
        assert_eq!(save_budget(2), 16);
        assert_eq!(save_budget(3), 20);
        assert_eq!(save_budget(8), 40);
        assert_eq!(save_budget(10), MAX_SAVES); // 48 : plafonné dès 10 passes
        assert_eq!(save_budget(1000), MAX_SAVES);
        // mk31 : budget vivant
        assert_eq!(save_budget_live(0), 8); // login : 3 SAVE VU
        assert_eq!(save_budget_live(20), 88);
        assert_eq!(save_budget_live(u32::MAX), u32::MAX);
        // mk31 : le budget vivant garde la marge à chaque passe ouverte (3 au login + 2 par passe VU), pour toutes les
        // valeurs admises ; un SAVE sans passe ouverte au-delà de la marge reste un arrêt.
        for n in 0..=crate::sbio_gate::MATCH_PASSES_MAX {
            assert!(save_budget_live(n) >= 3 + 2 * n + 4);
            assert!(save_budget_live(n) <= 8 + 4 * n);
        }
    }
}
