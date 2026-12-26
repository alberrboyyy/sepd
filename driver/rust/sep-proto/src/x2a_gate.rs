//! X2-A (`docs/x2_refkey_protocol.md` §6 and §11, kernel `allow_sks=35`): which `perform_operation` (TAG 0x22) frames may
//! leave, in which order, and what their replies mean. Pure state machine, no I/O, no allocation: the kernel module
//! includes this file and only adds the buffers, the clock and the xART SAVE watch. NOTHING here has been played on hardware.
//!
//! Fixed in advance by `X2aMode`: `Create` = `oc`, `oe`, `od`; `Reread` = `od`. One try per frame: any refusal by the gate,
//! any reply other than the expected acceptance, any silence or xART SAVE closes the gate for good.
//! Open rule only (`cbio` = X2-B, refused here), no `acmh`, uid 1000, session of the keybag chain, handle -1000. The key
//! blob and the encrypted data must be the ones the SEP returned in this session (`Create`) or the ones pinned at load
//! time (`Reread`): only their sha256/8 is kept here, never their bytes.
use crate::sks_keybag::VarWordGate;
use crate::sks_refkey::{
    check_refkey_request, decode_create_reply, decode_decrypt_reply, decode_encrypt_reply, is_refkey_reply, refkey_word,
    RefkeyAcl, RefkeyOp, RefkeyRefusal, RefkeyReply, RK_BLOB_LEN_OPEN,
};
use crate::word::Word;
use crate::{Error, Result};

/// The native uid carried by the header of every frame.
pub const X2A_UID: u32 = 1000;
/// Largest payload handed to userspace: the key blob of an `oc` reply (the `oe` reply is shorter, `od` has none).
pub const X2A_PAYLOAD_MAX: usize = RK_BLOB_LEN_OPEN;
/// Header of the record read on /dev/sep_x2, followed by the payload.
pub const X2A_HDR: usize = 16;
pub const X2A_REC_MAX: usize = X2A_HDR + X2A_PAYLOAD_MAX;
pub const X2A_MAGIC: [u8; 4] = *b"X2A1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X2aMode {
    Create,
    Reread,
}

impl X2aMode {
    /// Module parameter `x2a_mode`.
    pub const fn from_param(v: u32) -> Option<Self> {
        match v {
            1 => Some(X2aMode::Create),
            2 => Some(X2aMode::Reread),
            _ => None,
        }
    }
    /// The frames of the mode, in order.
    pub const fn ops(self) -> &'static [RefkeyOp] {
        match self {
            X2aMode::Create => &[RefkeyOp::Create, RefkeyOp::Encrypt, RefkeyOp::Decrypt],
            X2aMode::Reread => &[RefkeyOp::Decrypt],
        }
    }
}

/// Probe-time check of the X2-A parameters: all zero at any other level; at level 35 a known mode, with the two pins
/// (sha256/8 of the key blob and of the encrypted data, big endian) for `Reread` and without them for `Create`.
pub const fn x2a_params_ok(level: bool, mode: u32, pin_rk: u64, pin_enc: u64) -> bool {
    match X2aMode::from_param(mode) {
        None => !level && mode == 0 && pin_rk == 0 && pin_enc == 0,
        Some(X2aMode::Create) => level && pin_rk == 0 && pin_enc == 0,
        Some(X2aMode::Reread) => level && pin_rk != 0 && pin_enc != 0,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum X2aVerdict {
    Accepted = 1,
    /// `od` answered with other bytes than the test data.
    ClearDiffers = 2,
    /// `detail` = PARAM (sign extended to 32 bits).
    RefusedParam = 3,
    /// `detail` = state word.
    RefusedState = 4,
    /// Reply to our transaction, but not a frame the codec knows: proves nothing.
    Malformed = 5,
    /// No reply in time: proves nothing.
    Silence = 6,
    /// `detail` = xART SAVEs received during the phase: proves nothing, whatever the reply was.
    Save = 7,
    /// Signal, or driver halted, while waiting: proves nothing.
    Interrupted = 8,
}

impl X2aVerdict {
    fn from_u8(v: u8) -> Option<Self> {
        use X2aVerdict::*;
        [Accepted, ClearDiffers, RefusedParam, RefusedState, Malformed, Silence, Save, Interrupted].into_iter().find(|x| *x as u8 == v)
    }
}

/// Outcome of one frame that WAS sent. `len` = payload bytes that follow (accepted `oc` / `oe` only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct X2aRec {
    pub step: u8,
    pub txn: u8,
    pub verdict: X2aVerdict,
    pub detail: u32,
    pub len: usize,
}

impl X2aRec {
    /// Layout: magic 4 | step 1 | verdict 1 | txn 1 | 0 | detail u32 LE | payload length u32 LE.
    pub fn encode(&self) -> [u8; X2A_HDR] {
        let mut h = [0u8; X2A_HDR];
        h[..4].copy_from_slice(&X2A_MAGIC);
        h[4] = self.step;
        h[5] = self.verdict as u8;
        h[6] = self.txn;
        h[8..12].copy_from_slice(&self.detail.to_le_bytes());
        h[12..16].copy_from_slice(&(self.len as u32).to_le_bytes());
        h
    }
    /// Record read from the kernel: header, then exactly the announced payload.
    pub fn decode(b: &[u8]) -> Result<(Self, &[u8])> {
        let h = b.get(..X2A_HDR).ok_or(Error::Short)?;
        if h[..4] != X2A_MAGIC || h[7] != 0 {
            return Err(Error::BadMagic);
        }
        let verdict = X2aVerdict::from_u8(h[5]).ok_or(Error::Unexpected("X2-A record: unknown verdict"))?;
        let p = &b[X2A_HDR..];
        if u32::from_le_bytes([h[12], h[13], h[14], h[15]]) as usize != p.len() || p.len() > X2A_PAYLOAD_MAX {
            return Err(Error::Unexpected("X2-A record: payload length"));
        }
        if !p.is_empty() && verdict != X2aVerdict::Accepted {
            return Err(Error::Unexpected("X2-A record: payload without an acceptance"));
        }
        Ok((X2aRec { step: h[4], txn: h[6], verdict, detail: u32::from_le_bytes([h[8], h[9], h[10], h[11]]), len: p.len() }, p))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum St {
    /// Never opened (the only state `open` accepts).
    New,
    /// Waiting for the frame `step`.
    Idle,
    /// Frame checked in buffer A; exactly this word may leave, once.
    Armed(VarWordGate),
    /// Word sent, no reply yet.
    InFlight,
    /// Given up while in flight: the SEP may still answer (and still read A or write B).
    Lost,
    /// Finished, whatever the reason.
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct X2aGate {
    st: St,
    mode: X2aMode,
    step: usize,
    /// TYPE of the frame `step` (or of the last one sent).
    txn: u8,
    session_y: u64,
    rk: Option<[u8; 8]>,
    enc: Option<[u8; 8]>,
}

impl X2aGate {
    pub const fn new() -> Self {
        X2aGate { st: St::New, mode: X2aMode::Reread, step: 0, txn: 0, session_y: 0, rk: None, enc: None }
    }

    /// Opens the phase, once. The caller guarantees that the keybag chain is COMPLETE: `last_txn` = TYPE of its last
    /// frame, `session_y` = its session. The pins follow `x2a_params_ok`.
    pub fn open(&mut self, mode: X2aMode, session_y: u64, last_txn: u8, pin_rk: u64, pin_enc: u64) -> Result<()> {
        if self.st != St::New {
            return Err(Error::Unexpected("X2-A phase already opened"));
        }
        self.st = St::Closed;
        let txn = last_txn.checked_add(1).ok_or(Error::Unexpected("X2-A: transaction counter"))?;
        if !x2a_params_ok(true, mode as u32 + 1, pin_rk, pin_enc) || session_y == 0 || last_txn == 0 {
            return Err(Error::Unexpected("X2-A: pins, session or transaction counter"));
        }
        let pin = |v: u64| (v != 0).then_some(v.to_be_bytes());
        *self = X2aGate { st: St::Idle, mode, step: 0, txn, session_y, rk: pin(pin_rk), enc: pin(pin_enc) };
        Ok(())
    }

    pub fn is_new(&self) -> bool {
        self.st == St::New
    }
    /// Ready for the next frame.
    pub fn is_idle(&self) -> bool {
        self.st == St::Idle
    }
    /// The SEP may still use buffers A and B.
    pub fn in_flight(&self) -> bool {
        matches!(self.st, St::InFlight | St::Lost)
    }
    /// Every frame of the mode was accepted.
    pub fn complete(&self) -> bool {
        self.st == St::Closed && self.step == self.mode.ops().len()
    }
    pub fn step(&self) -> usize {
        self.step
    }
    pub fn txn(&self) -> u8 {
        self.txn
    }

    /// Full check of the frame `b` for the current step. Called on the bytes written by userspace AND on the copy read
    /// back from buffer A. Changes nothing: the caller closes the gate on an error.
    pub fn check(&self, b: &[u8]) -> Result<()> {
        if self.st != St::Idle {
            return Err(Error::Unexpected("X2-A: no frame expected"));
        }
        let q = check_refkey_request(b)?;
        if self.mode.ops().get(self.step) != Some(&q.op) {
            return Err(Error::Unexpected("X2-A: not the operation expected at this step"));
        }
        if q.acl != RefkeyAcl::Open {
            return Err(Error::Unexpected("X2-A: only the open rule is allowed (cbio = X2-B)"));
        }
        if q.acmh.is_some() {
            return Err(Error::Unexpected("X2-A: acmh not allowed"));
        }
        if q.session_y != self.session_y {
            return Err(Error::Unexpected("X2-A: session (0x58) != keybag chain"));
        }
        if q.fields.uid != X2A_UID {
            return Err(Error::Unexpected("X2-A: uid (0x34) != 1000"));
        }
        if q.op != RefkeyOp::Create && (self.rk.is_none() || q.rk.map(|k| k.sha8()) != self.rk) {
            return Err(Error::Unexpected("X2-A: key blob is not the known one"));
        }
        if q.op == RefkeyOp::Decrypt && (self.enc.is_none() || q.enc.map(|e| e.sha8()) != self.enc) {
            return Err(Error::Unexpected("X2-A: encrypted data is not the known one"));
        }
        Ok(())
    }

    /// Arms the gate for the one word announcing the `len` bytes just checked.
    pub fn arm(&mut self, len: usize) -> Result<Word> {
        if self.st != St::Idle {
            return Err(Error::Unexpected("X2-A: no frame expected"));
        }
        let w = refkey_word(self.txn, len);
        let mut g = VarWordGate::closed();
        g.arm(w);
        self.st = St::Armed(g);
        Ok(w)
    }

    /// Send gate: true exactly once per armed frame, for exactly the armed word.
    pub fn admit(&mut self, w: &Word) -> bool {
        let St::Armed(g) = &mut self.st else { return false };
        let ok = g.admit(w);
        if ok {
            self.st = St::InFlight;
        }
        ok
    }

    /// `w` answers the frame in flight.
    pub fn is_reply(&self, w: &Word) -> bool {
        self.st == St::InFlight && is_refkey_reply(w, self.txn)
    }

    /// `w` answers a frame given up earlier: the buffers are free again. True once.
    pub fn late_reply(&mut self, w: &Word) -> bool {
        let late = self.st == St::Lost && is_refkey_reply(w, self.txn);
        if late {
            self.st = St::Closed;
        }
        late
    }

    /// Reads the reply `w` / `snap` of the frame in flight. An expected acceptance opens the next step (or ends the
    /// phase) and leaves in `out` the bytes for userspace; anything else closes the gate. The second value names the
    /// codec error of `Malformed`.
    pub fn conclude(&mut self, w: &Word, snap: &[u8], out: &mut [u8; X2A_PAYLOAD_MAX]) -> (X2aRec, Option<Error>) {
        let mut rec = X2aRec { step: self.step as u8, txn: self.txn, verdict: X2aVerdict::Malformed, detail: 0, len: 0 };
        if self.st != St::InFlight {
            return (rec, Some(Error::Unexpected("X2-A: no frame in flight")));
        }
        self.st = St::Closed;
        let refused = |r: RefkeyRefusal| match r {
            RefkeyRefusal::Param(p) => (X2aVerdict::RefusedParam, i32::from(p) as u32),
            RefkeyRefusal::State(s) => (X2aVerdict::RefusedState, s),
        };
        let mut give = |b: &[u8]| {
            out[..b.len()].copy_from_slice(b);
            b.len()
        };
        let r = match self.mode.ops()[self.step] {
            RefkeyOp::Create => decode_create_reply(w, self.txn, snap, &RefkeyAcl::Open).map(|r| match r {
                RefkeyReply::Accepted(k) => {
                    self.rk = Some(k.sha8());
                    rec.len = give(k.as_bytes());
                    (X2aVerdict::Accepted, 0)
                }
                RefkeyReply::Refused(r) => refused(r),
            }),
            RefkeyOp::Encrypt => decode_encrypt_reply(w, self.txn, snap).map(|r| match r {
                RefkeyReply::Accepted(e) => {
                    self.enc = Some(e.sha8());
                    rec.len = give(e.as_bytes());
                    (X2aVerdict::Accepted, 0)
                }
                RefkeyReply::Refused(r) => refused(r),
            }),
            RefkeyOp::Decrypt => decode_decrypt_reply(w, self.txn, snap).map(|r| match r {
                RefkeyReply::Accepted(true) => (X2aVerdict::Accepted, 0),
                RefkeyReply::Accepted(false) => (X2aVerdict::ClearDiffers, 0),
                RefkeyReply::Refused(r) => refused(r),
            }),
        };
        match r {
            Err(e) => (rec, Some(e)),
            Ok((v, d)) => {
                rec.verdict = v;
                rec.detail = d;
                if v == X2aVerdict::Accepted {
                    self.step += 1;
                    if self.step < self.mode.ops().len() {
                        self.st = St::Idle;
                        self.txn = self.txn.wrapping_add(1);
                    }
                }
                (rec, None)
            }
        }
    }

    /// Gives up on the frame in flight, without a reply.
    pub fn give_up(&mut self, verdict: X2aVerdict, detail: u32) -> X2aRec {
        let rec = X2aRec { step: self.step as u8, txn: self.txn, verdict, detail, len: 0 };
        self.close();
        rec
    }

    /// `rec` (from `conclude` or `give_up`) becomes NOT CONCLUSIVE because `saves` xART SAVEs came during the phase.
    pub fn spoiled_by_save(&mut self, rec: X2aRec, saves: u32) -> X2aRec {
        // The last frame may have completed the phase: undo it, so that `complete` never covers a spoiled run.
        self.step = usize::from(rec.step);
        self.close();
        X2aRec { verdict: X2aVerdict::Save, detail: saves, len: 0, ..rec }
    }

    /// Closes the phase for good. A frame in flight becomes `Lost` (see `late_reply`).
    pub fn close(&mut self) {
        self.st = if self.in_flight() { St::Lost } else { St::Closed };
    }
}

impl Default for X2aGate {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sks_ipc::{cdhash_no_process, frame_digest, EP_SKS, OFF_DIGEST, OFF_STATE};
    use crate::sks_keybag::KeybagFields;
    use crate::sks_refkey::*;
    use std::vec::Vec;

    const Y: u64 = 1;
    /// TYPE of the last chain frame in service (getcap 1, set_env 2, chain 3..=7).
    const LAST: u8 = 7;

    fn f() -> KeybagFields {
        KeybagFields { ts_us: 5, uniqueid: 0, uid: 1000, cdhash: cdhash_no_process(0) }
    }
    fn tlv(t: u8, v: &[u8]) -> Vec<u8> {
        let n = v.len();
        let h = if n < 0x80 { std::vec![t, n as u8] } else { std::vec![t, 0x81, n as u8] };
        [h, v.to_vec()].concat()
    }
    fn pair(k: &str, val: Vec<u8>) -> Vec<u8> {
        tlv(0x30, &[tlv(0x0c, k.as_bytes()), val].concat())
    }
    /// Synthetic key blob with the documented shape; `x` tells two keys apart.
    fn blob(x: u8) -> Vec<u8> {
        let inner = [
            pair("bid", tlv(4, &[x; 4])),
            pair("rko", tlv(2, &[0])),
            pair("kt", tlv(2, &[0])),
            pair("wk", tlv(4, &[x; 40])),
            pair("bc", tlv(2, &[10])),
            pair("kv", tlv(2, &[2])),
            pair("kid", tlv(4, &[x; 16])),
            pair("rkm", tlv(4, &[x; 32])),
        ]
        .concat();
        let ed = pair("ed", tlv(0x31, &pair("acl", tlv(0x31, &pair("dacl", tlv(1, &[1]))))));
        tlv(0x31, &[pair("rk", tlv(0x31, &inner)), ed].concat())
    }
    fn enc(x: u8) -> Vec<u8> {
        tlv(0x31, &[pair("tag", tlv(4, &[x; 16])), pair("iv", tlv(4, &[x; 16])), pair("d", tlv(4, &[x; 64]))].concat())
    }
    fn rk(x: u8) -> RefkeyBlob {
        RefkeyBlob::parse(&blob(x)).unwrap()
    }
    fn en(x: u8) -> RefkeyEnc {
        RefkeyEnc::parse(&enc(x)).unwrap()
    }
    fn reply(txn: u8, state: u32, der: &[u8]) -> (Word, Vec<u8>) {
        let mut b = std::vec![0u8; (0x5c + der.len() + 3) & !3];
        b[0] = 0x50;
        b[0x14] = 2;
        b[OFF_STATE..OFF_STATE + 4].copy_from_slice(&state.to_le_bytes());
        b[0x58..0x5c].copy_from_slice(&(der.len() as u32).to_le_bytes());
        b[0x5c..0x5c + der.len()].copy_from_slice(der);
        let d = frame_digest(&b, 2, OFF_STATE, b.len()).unwrap();
        b[OFF_DIGEST..OFF_DIGEST + 16].copy_from_slice(&d);
        (Word::new(EP_SKS, REFKEY_REPLY_TAG, txn, 0, (b.len() as u32) << 16), b)
    }
    fn clear(v: &[u8; 32]) -> Vec<u8> {
        tlv(4, v)
    }
    fn be(x: [u8; 8]) -> u64 {
        u64::from_be_bytes(x)
    }
    fn create() -> X2aGate {
        let mut g = X2aGate::new();
        g.open(X2aMode::Create, Y, LAST, 0, 0).unwrap();
        g
    }
    fn reread() -> X2aGate {
        let mut g = X2aGate::new();
        g.open(X2aMode::Reread, Y, LAST, be(rk(1).sha8()), be(en(1).sha8())).unwrap();
        g
    }
    /// Checks, arms, sends.
    fn send(g: &mut X2aGate, fr: &RefkeyFrame) {
        g.check(fr.as_bytes()).unwrap();
        let w = g.arm(fr.as_bytes().len()).unwrap();
        assert_eq!(w, fr.word(g.txn()));
        assert!(!g.admit(&Word { ty: w.ty + 1, ..w }) && !g.admit(&Word { data: w.data + 0x4_0000, ..w }));
        assert!(g.admit(&w) && !g.admit(&w), "one word, once");
    }

    #[test]
    fn create_then_reread() {
        let mut out = [0u8; X2A_PAYLOAD_MAX];
        let mut g = create();
        send(&mut g, &encode_create(&f(), Y, &None, &RefkeyAcl::Open).unwrap());
        let (w, b) = reply(8, 0, &blob(1));
        assert!(g.is_reply(&w) && !g.is_reply(&Word { ty: 9, ..w }));
        let (r, e) = g.conclude(&w, &b, &mut out);
        assert_eq!((r.step, r.txn, r.verdict, r.len, e), (0, 8, X2aVerdict::Accepted, 0xcd, None));
        assert!(out[..r.len] == blob(1)[..] && g.is_idle());

        send(&mut g, &encode_encrypt(&f(), Y, &None, &rk(1)).unwrap());
        let (w, b) = reply(9, 0, &enc(1));
        let (r, _) = g.conclude(&w, &b, &mut out);
        assert_eq!((r.step, r.txn, r.verdict, r.len), (1, 9, X2aVerdict::Accepted, 0x7a));
        assert!(out[..r.len] == enc(1)[..]);

        send(&mut g, &encode_decrypt(&f(), Y, &None, &rk(1), &en(1)).unwrap());
        out.fill(0);
        let (w, b) = reply(10, 0, &clear(&REFKEY_TEST_DATA));
        let (r, _) = g.conclude(&w, &b, &mut out);
        assert_eq!((r.step, r.txn, r.verdict, r.len), (2, 10, X2aVerdict::Accepted, 0));
        assert!(out == [0; X2A_PAYLOAD_MAX], "the clear bytes never leave");
        assert!(g.complete() && !g.is_idle() && !g.in_flight());
        assert!(g.arm(0x1cc).is_err(), "no fourth frame");
        assert!(g.open(X2aMode::Create, Y, LAST, 0, 0).is_err(), "one phase per load");

        let mut g = reread();
        send(&mut g, &encode_decrypt(&f(), Y, &None, &rk(1), &en(1)).unwrap());
        let (w, b) = reply(8, 0, &clear(&REFKEY_TEST_DATA));
        assert_eq!(g.conclude(&w, &b, &mut out).0.verdict, X2aVerdict::Accepted);
        assert!(g.complete());
    }

    #[test]
    fn frames_refused() {
        let bio = RefkeyAcl::Bio(BioRule::new(&[0xc1; 16], &[0xd2; 32]).unwrap());
        let g = create();
        let ok = encode_create(&f(), Y, &None, &RefkeyAcl::Open).unwrap();
        g.check(ok.as_bytes()).unwrap();
        let no = |g: &X2aGate, fr: RefkeyFrame, why: &str| match g.check(fr.as_bytes()) {
            Err(Error::Unexpected(m)) => assert!(m.contains(why), "{m} / {why}"),
            x => panic!("{x:?} instead of {why}"),
        };
        no(&g, encode_create(&f(), Y, &None, &bio).unwrap(), "open rule");
        no(&g, encode_create(&f(), Y, &Some([7; 16]), &RefkeyAcl::Open).unwrap(), "acmh");
        no(&g, encode_create(&f(), Y + 1, &None, &RefkeyAcl::Open).unwrap(), "session");
        no(&g, encode_create(&KeybagFields { uid: 0, ..f() }, Y, &None, &RefkeyAcl::Open).unwrap(), "uid");
        no(&g, encode_encrypt(&f(), Y, &None, &rk(1)).unwrap(), "step");
        no(&g, encode_decrypt(&f(), Y, &None, &rk(1), &en(1)).unwrap(), "step");
        let mut b = ok.as_bytes().to_vec();
        b[OFF_RK_HANDLE] ^= 1;
        assert!(g.check(&b).is_err(), "other keybag handle");
        let g = reread();
        g.check(encode_decrypt(&f(), Y, &None, &rk(1), &en(1)).unwrap().as_bytes()).unwrap();
        no(&g, ok, "step");
        no(&g, encode_decrypt(&f(), Y, &None, &rk(2), &en(1)).unwrap(), "key blob");
        no(&g, encode_decrypt(&f(), Y, &None, &rk(1), &en(2)).unwrap(), "encrypted data");
        no(&X2aGate::new(), encode_create(&f(), Y, &None, &RefkeyAcl::Open).unwrap(), "no frame expected");
    }

    /// The key of `oe` / `od` must be the one of THIS session.
    #[test]
    fn create_pins_the_key_of_the_session() {
        let mut g = create();
        send(&mut g, &encode_create(&f(), Y, &None, &RefkeyAcl::Open).unwrap());
        let (w, b) = reply(8, 0, &blob(1));
        g.conclude(&w, &b, &mut [0; X2A_PAYLOAD_MAX]);
        assert!(g.check(encode_encrypt(&f(), Y, &None, &rk(2)).unwrap().as_bytes()).is_err());
        assert!(g.check(encode_encrypt(&f(), Y, &None, &rk(1)).unwrap().as_bytes()).is_ok());
    }

    #[test]
    fn any_other_outcome_closes() {
        let fr = encode_decrypt(&f(), Y, &None, &rk(1), &en(1)).unwrap();
        let mut out = [0u8; X2A_PAYLOAD_MAX];
        let refusal = Word::new(EP_SKS, REFKEY_REPLY_TAG, 8, 0xfe, 0);
        let good = reply(8, 0, &clear(&REFKEY_TEST_DATA));
        for ((w, b), verdict, detail) in [
            ((refusal, Vec::new()), X2aVerdict::RefusedParam, -2i32 as u32),
            (reply(8, 5, &[]), X2aVerdict::RefusedState, 5),
            (reply(8, 0, &clear(&[9; 32])), X2aVerdict::ClearDiffers, 0),
            (reply(8, 0, &enc(1)), X2aVerdict::Malformed, 0),
            ((good.0, good.1[..0x40].to_vec()), X2aVerdict::Malformed, 0),
        ] {
            let mut g = reread();
            send(&mut g, &fr);
            let (r, e) = g.conclude(&w, &b, &mut out);
            assert_eq!((r.verdict, r.detail, r.len, e.is_some()), (verdict, detail, 0, verdict == X2aVerdict::Malformed));
            assert!(!g.complete() && !g.is_idle() && !g.in_flight() && g.arm(4).is_err());
        }
        assert!(out == [0; X2A_PAYLOAD_MAX]);
        // Silence: the frame stays lost until its late reply, which only frees the buffers.
        let mut g = reread();
        send(&mut g, &fr);
        assert_eq!(g.give_up(X2aVerdict::Silence, 0).verdict, X2aVerdict::Silence);
        assert!(g.in_flight() && !g.is_reply(&good.0) && g.arm(4).is_err());
        assert!(g.late_reply(&good.0) && !g.late_reply(&good.0) && !g.in_flight() && !g.complete());
        // A SAVE spoils even a fully accepted run.
        let mut g = reread();
        send(&mut g, &fr);
        let (r, _) = g.conclude(&good.0, &good.1, &mut out);
        assert!(g.complete());
        let r = g.spoiled_by_save(r, 3);
        assert_eq!((r.step, r.verdict, r.detail, r.len), (0, X2aVerdict::Save, 3, 0));
        assert!(!g.complete() && !g.is_idle());
    }

    #[test]
    fn params_and_open() {
        assert!(x2a_params_ok(false, 0, 0, 0) && x2a_params_ok(true, 1, 0, 0) && x2a_params_ok(true, 2, 1, 1));
        for (l, m, a, b) in [
            (true, 0, 0, 0), (true, 3, 0, 0), (false, 1, 0, 0), (false, 2, 1, 1), (false, 0, 1, 0), (false, 3, 0, 0),
            (true, 1, 1, 0), (true, 1, 0, 1), (true, 2, 0, 1), (true, 2, 1, 0),
        ] {
            assert!(!x2a_params_ok(l, m, a, b), "{l} {m} {a} {b}");
        }
        for (y, last) in [(0, LAST), (Y, 0), (Y, 0xff)] {
            let mut g = X2aGate::new();
            assert!(g.open(X2aMode::Create, y, last, 0, 0).is_err());
            assert!(!g.is_new() && !g.is_idle(), "a failed opening is final");
        }
    }

    #[test]
    fn records() {
        let r = X2aRec { step: 1, txn: 9, verdict: X2aVerdict::Accepted, detail: 0, len: 3 };
        let b = [&r.encode()[..], &[1, 2, 3]].concat();
        assert_eq!(X2aRec::decode(&b), Ok((r, &[1u8, 2, 3][..])));
        assert!(X2aRec::decode(&b[..b.len() - 1]).is_err() && X2aRec::decode(&b[..10]).is_err());
        let r = X2aRec { verdict: X2aVerdict::RefusedParam, detail: -2i32 as u32, len: 0, ..r };
        assert_eq!(X2aRec::decode(&r.encode()).unwrap().0, r);
        let b = [&X2aRec { len: 1, ..r }.encode()[..], &[1]].concat();
        assert!(X2aRec::decode(&b).is_err(), "payload without an acceptance");
    }
}
