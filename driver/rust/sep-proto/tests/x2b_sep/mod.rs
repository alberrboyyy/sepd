//! Faux SEP et faux noyau pour X2-B, partagés par `sep-proto/tests/x2b.rs` et `sepd/tests/x2b.rs`. Le faux noyau passe
//! par la vraie porte (`x2b_gate::X2bGate`) dans l'ordre de `sep_native.rs`. Données synthétiques, aucun périphérique.
#![allow(dead_code)]
use sep_proto::sks_ipc::{cdhash_no_process, frame_digest, EP_SKS, OFF_DIGEST, OFF_STATE};
use sep_proto::sks_keybag::{build_native_kbc_frame, check_verify_secret, KeybagFields, KBC_FRAME_MAX, KBC_STEPS, VS_REPLY_TAG};
use sep_proto::sks_refkey::{check_refkey_request, RefkeyAcl, RefkeyOp, REFKEY_REPLY_TAG, REFKEY_TEST_DATA};
use sep_proto::word::Word;
use sep_proto::x2b_gate::*;

pub const SESSION: u64 = 1;
pub const LAST_TXN: u8 = 7;
pub const CONTEXT: [u8; 16] = [0x5a; 16];
pub const V33: [u8; 16] = [0xc1; 16];
pub const V36: [u8; 32] = [0xd2; 32];
/// Passcode d'essai, forme native (public, synthétique).
pub const PASS: &[u8; 6] = b"ABC234";

pub fn tlv(t: u8, v: &[u8]) -> Vec<u8> {
    let n = v.len();
    let h = match n {
        0..=0x7f => vec![t, n as u8],
        0x80..=0xff => vec![t, 0x81, n as u8],
        _ => vec![t, 0x82, (n >> 8) as u8, n as u8],
    };
    [h, v.to_vec()].concat()
}
pub fn pair(k: &str, val: Vec<u8>) -> Vec<u8> {
    tlv(0x30, &[tlv(0x0c, k.as_bytes()), val].concat())
}
/// Clé enveloppée synthétique ; `x` distingue deux clés.
pub fn blob(x: u8, acl: &RefkeyAcl) -> Vec<u8> {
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
    let yes = || tlv(1, &[1]);
    let rule = match acl {
        RefkeyAcl::Open => pair("dacl", yes()),
        RefkeyAcl::Bio(r) => {
            let cbio = [pair("pbioc", tlv(4, r.catacomb())), pair("pbioh", tlv(4, r.db_hash()))].concat();
            [pair("od", tlv(0x31, &pair("cbio", tlv(0x31, &cbio)))), pair("odel", yes()), pair("oe", yes())].concat()
        }
    };
    let ed = pair("ed", tlv(0x31, &pair("acl", tlv(0x31, &rule))));
    tlv(0x31, &[pair("rk", tlv(0x31, &inner)), ed].concat())
}
pub fn enc(x: u8) -> Vec<u8> {
    tlv(0x31, &[pair("tag", tlv(4, &[x; 16])), pair("iv", tlv(4, &[x; 16])), pair("d", tlv(4, &[x; 64]))].concat())
}
pub fn reply(txn: u8, state: u32, der: &[u8]) -> (Word, Vec<u8>) {
    let mut b = vec![0u8; (0x5c + der.len() + 3) & !3];
    b[0] = 0x50;
    b[0x14] = 2;
    b[OFF_STATE..OFF_STATE + 4].copy_from_slice(&state.to_le_bytes());
    b[0x58..0x5c].copy_from_slice(&(der.len() as u32).to_le_bytes());
    b[0x5c..0x5c + der.len()].copy_from_slice(der);
    let d = frame_digest(&b, 2, OFF_STATE, b.len()).unwrap();
    b[OFF_DIGEST..OFF_DIGEST + 16].copy_from_slice(&d);
    (Word::new(EP_SKS, REFKEY_REPLY_TAG, txn, 0, (b.len() as u32) << 16), b)
}
/// Dernière trame de la chaîne de login (0x18) avec `pass`.
pub fn login_frame(pass: &[u8]) -> Vec<u8> {
    let f = KeybagFields { ts_us: 9, uniqueid: 0, uid: 1000, cdhash: cdhash_no_process(0) };
    let mut b = vec![0u8; KBC_FRAME_MAX];
    let keybag = [&b"DATA"[..], &[0; 0x4d8]].concat(); // factice : le pas 4 ne le porte pas
    let n = build_native_kbc_frame(KBC_STEPS - 1, &mut b, &f, SESSION, 1000, &keybag, pass).unwrap();
    b.truncate(n);
    b
}

/// Ce que le faux SEP fait d'anormal au pas donné.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Fault {
    Param(i8),
    State(u32),
    /// Le pas est accepté (utile là où un refus est attendu).
    Accept,
    /// `od` rend d'autres octets.
    OtherClear,
    Silence,
    Garbage,
    /// `oc` rend une autre règle que la règle demandée.
    OtherRule,
    /// Lecture sbio de cette longueur, remplie de cet octet.
    Value(usize, u8),
    /// VerifyPolicy : `satisfied` = 0.
    NotSatisfied,
    /// Arrêt de la chaîne ACM à ce mot, `info` du SEP.
    Scrd(u8, u32),
    /// Un SAVE arrive pendant le pas : persisté, acquitté, puis plus rien.
    Save,
    /// Un SAVE entre deux mots de la chaîne ACM.
    SaveInCredit,
    /// Un SAVE arrive avant le pas : écriture refusée (ECANCELED).
    SaveBefore,
}

pub struct Kernel {
    pub gate: X2bGate,
    pub faults: Vec<(usize, Fault)>,
    /// Mots partis : (EP, TAG, TYPE, longueur).
    pub sent: Vec<(u8, u8, u8, usize)>,
    /// SAVE persistés puis acquittés.
    pub saves: u32,
    pub steps_asked: Vec<usize>,
}

const ECANCELED: i32 = 125;
const EPERM: i32 = 1;
const EINVAL: i32 = 22;

impl Kernel {
    pub fn new(faults: &[(usize, Fault)]) -> Self {
        let mut gate = X2bGate::new();
        gate.keep_passcode(&login_passcode(&login_frame(PASS)).unwrap());
        gate.open(SESSION, LAST_TXN).unwrap();
        Kernel { gate, faults: faults.to_vec(), sent: vec![], saves: 0, steps_asked: vec![] }
    }
    fn fault(&self, i: usize) -> Option<Fault> {
        self.faults.iter().find(|f| f.0 == i).map(|f| f.1)
    }

    /// Un `write` + `read` de /dev/sep_x2.
    pub fn play(&mut self, cmd: &[u8]) -> Result<[u8; X2B_REC_LEN], i32> {
        let i = decode_cmd(cmd).map_err(|_| EINVAL)?;
        self.steps_asked.push(i);
        if self.saves == 0 && self.fault(i) == Some(Fault::SaveBefore) {
            self.saves += 1;
        }
        if self.saves != 0 {
            self.gate.close();
            return Err(ECANCELED);
        }
        let Ok(act) = self.gate.begin(i) else {
            self.gate.close();
            return Err(EPERM);
        };
        let mut rec = match act {
            X2bAct::Query(k) => self.query(i, k),
            X2bAct::Credit => self.credit(i),
            X2bAct::Policy => {
                self.sent.push((0x0a, 1, 0x33, 0x33));
                match self.fault(i) {
                    Some(Fault::Silence) => self.gate.give_up(X2bVerdict::Silence, 0, 0),
                    f => self.gate.conclude_policy(u32::from(f != Some(Fault::NotSatisfied))),
                }
            }
            _ => self.frame(i),
        };
        if self.fault(i) == Some(Fault::Save) {
            self.saves += 1;
        }
        if self.saves != 0 {
            rec = self.gate.spoiled_by_save(rec, self.saves);
        }
        Ok(rec.encode())
    }

    fn query(&mut self, i: usize, k: usize) -> X2bRec {
        let (op, good) = [(0x33, &V33[..]), (0x36, &V36[..])][k];
        sep_proto::sbio_gate::check_x2b_query(k, op, &1000u32.to_le_bytes()).unwrap();
        self.sent.push((8, 0xfc, op, 4));
        let mut rec = match self.fault(i) {
            Some(Fault::Silence) => self.gate.give_up(X2bVerdict::Silence, 0, 0),
            Some(Fault::State(s)) => self.gate.give_up(X2bVerdict::RefusedState, 0, s),
            Some(Fault::Value(n, x)) => self.gate.conclude_query(&vec![x; n]),
            _ => self.gate.conclude_query(good),
        };
        rec.sub = op;
        rec
    }

    fn frame(&mut self, i: usize) -> X2bRec {
        let fr = self.gate.frame(5).unwrap();
        let b = fr.as_bytes().to_vec();
        self.gate.check(&b).unwrap();
        let w = self.gate.arm(b.len()).unwrap();
        assert!(!self.gate.admit(&Word { ty: w.ty ^ 1, ..w }) && self.gate.admit(&w) && !self.gate.admit(&w), "un mot, une fois");
        self.sent.push((w.ep, w.tag, w.ty, b.len()));
        let q = check_refkey_request(&b).unwrap();
        let refusal = |p: i8| (Word::new(EP_SKS, REFKEY_REPLY_TAG, w.ty, p as u8, 0), vec![]);
        let good = |x: u8| {
            let der = match q.op {
                RefkeyOp::Create => blob(if q.acl == RefkeyAcl::Open { 1 } else { 2 }, &q.acl),
                RefkeyOp::Encrypt => enc(if q.rk.unwrap().acl() == &RefkeyAcl::Open { 3 } else { 4 }),
                RefkeyOp::Decrypt => tlv(4, &if x == 0 { REFKEY_TEST_DATA } else { [x; 32] }),
            };
            reply(w.ty, 0, &der)
        };
        let (rw, snap) = match self.fault(i) {
            Some(Fault::Silence) => return self.gate.give_up(X2bVerdict::Silence, 0, 0),
            Some(Fault::Param(p)) => refusal(p),
            Some(Fault::State(s)) => reply(w.ty, s, &[]),
            Some(Fault::Garbage) => reply(w.ty, 0, b"\x31\x02ab"),
            Some(Fault::OtherRule) => reply(w.ty, 0, &blob(7, &RefkeyAcl::Open)),
            Some(Fault::OtherClear) => good(9),
            Some(Fault::Accept) => good(0),
            _ => match X2B_PLAN[i].want {
                X2bWant::Accepted => good(0),
                // (c) et l'`oe` réécrit rendent le code de la donnée abîmée ; (a) et (b) un autre.
                _ if i == X2B_A || i == X2B_B => refusal(-7),
                _ => refusal(-3),
            },
        };
        assert!(self.gate.is_reply(&rw));
        self.gate.conclude(&rw, &snap).0
    }

    fn credit(&mut self, i: usize) -> X2bRec {
        let f = self.fault(i);
        for (sub, len) in [(X2B_SUB_INIT, 8), (X2B_SUB_CONTEXT, 12), (X2B_SUB_POLICY1, 0x33), (X2B_SUB_EXTERNALIZE, 0x18)] {
            self.sent.push((0x0a, 1, len as u8, len));
            match f {
                Some(Fault::Scrd(s, info)) if s == sub => return self.gate.give_up(X2bVerdict::RefusedState, sub, info),
                Some(Fault::SaveInCredit) if sub == X2B_SUB_CONTEXT => {
                    self.saves += 1;
                    return self.gate.give_up(X2bVerdict::Interrupted, sub, 0);
                }
                _ => {}
            }
            if sub == X2B_SUB_CONTEXT {
                self.gate.set_context(&CONTEXT).unwrap();
            }
        }
        let b = self.gate.secret_frame(6).unwrap();
        self.gate.check_secret(&b).unwrap();
        let q = check_verify_secret(&b).unwrap();
        assert!(&q.secret == PASS && q.credential == CONTEXT && q.neg_uid == 0xffff_fc18 && q.handle_y == SESSION);
        let w = self.gate.arm_secret().unwrap();
        assert!(self.gate.admit(&w) && !self.gate.admit(&w));
        self.sent.push((w.ep, w.tag, w.ty, b.len()));
        if f == Some(Fault::Silence) {
            return self.gate.give_up(X2bVerdict::Silence, X2B_SUB_SECRET, 0);
        }
        let p = if let Some(Fault::Param(p)) = f { p } else { 0 };
        let rw = Word::new(EP_SKS, VS_REPLY_TAG, w.ty, p as u8, 0x5c << 16);
        assert!(self.gate.is_reply(&rw));
        if let Some(r) = self.gate.conclude_secret(&rw) {
            return r;
        }
        self.sent.push((0x0a, 1, 0x33, 0x33));
        self.gate.conclude_policy(u32::from(f != Some(Fault::NotSatisfied)))
    }
}
