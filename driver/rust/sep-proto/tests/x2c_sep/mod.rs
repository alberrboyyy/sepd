//! Faux SEP et faux noyau pour X2-C, partagés par `sep-proto/tests/x2c.rs` et `sepd/tests/x2c.rs`. Le faux noyau passe par les
//! vraies portes (`x2c_gate`, `sbio_gate`) dans l'ordre de `sep_native.rs`. Le faux SEP a un modèle : un vrai match crédite le
//! contexte nommé par le 0x06, et `od` sur `K_b` n'ouvre qu'avec un contexte crédité. Données synthétiques, aucun périphérique.
#![allow(dead_code)]
#[path = "../x2b_sep/mod.rs"]
pub mod base;
pub use base::{blob, enc, reply, tlv, LAST_TXN, SESSION, V33, V36};
use sep_proto::sbio_gate as sg;
use sep_proto::sks_ipc::EP_SKS;
use sep_proto::sks_refkey::{check_refkey_request, BioRule, RefkeyAcl, RefkeyBlob, RefkeyEnc, RefkeyOp, REFKEY_REPLY_TAG, REFKEY_TEST_DATA};
use sep_proto::word::Word;
use sep_proto::x2c_gate::*;

pub const C1: [u8; 16] = [0x5a; 16];
pub const C2: [u8; 16] = [0x6b; 16];
/// Identité de gabarit synthétique : ne doit jamais ressortir.
pub const TEMPLATE: [u8; 16] = [0xe7; 16];

/// Premier octet d'une image du faux capteur : ce que le doigt posé vaut.
pub const F_STRANGER: u8 = 1;
pub const F_ENROLLED: u8 = 2;
pub const F_BAD_IMAGE: u8 = 3;
/// L'image traitée en erreur au 0x07 (TAG 0xff).
pub const F_BROKEN: u8 = 4;

/// Ce qui se passe d'anormal au pas donné.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Fault {
    Param(i8),
    State(u32),
    Accept,
    OtherClear,
    Silence,
    Garbage,
    /// Lecture sbio de cette longueur, remplie de cet octet.
    Value(usize, u8),
    /// Longueur annoncée par une réponse scrd.
    Len(usize),
    /// Un SAVE pendant le pas (pour une passe : un troisième).
    Save,
    /// Un SAVE avant le pas (pour une passe : fenêtre ouverte, avant le 0x23).
    SaveBefore,
    /// Passe : le 0x70 ne donne pas de SAVE.
    MissingSave,
    /// Passe : un SAVE reçu n'est jamais acquitté.
    Unacked,
    /// Passe : le SEP répond TAG 0xff au 0x06.
    Refuse06,
    /// Passe : réponse au 0x09 d'une autre forme.
    OddVerdict,
    /// Le pas finit plus de 8 minutes après l'ouverture de la passe 2.
    Late,
    /// Le pas est demandé plus de 8 minutes après.
    LateBefore,
}

/// Écarts du modèle.
#[derive(Clone, Copy, Debug, Default)]
pub struct World {
    /// Le match crédite tous les contextes, même l'absence de contexte.
    pub global_credit: bool,
    /// Le match ne crédite rien.
    pub no_credit: bool,
    /// `cbio` refuse même un contexte crédité.
    pub rule_refuses: bool,
    /// Le doigt non enregistré est reconnu.
    pub stranger_matches: bool,
    /// Le doigt enregistré est refusé.
    pub enrolled_refused: bool,
    /// uid rendu par un match (0 = 1000).
    pub uid: u32,
    /// L'UUID de catacombe / le condensé du credential diffère.
    pub other_catacomb: bool,
    pub other_db: bool,
    /// Le SEP rend deux fois le même handle.
    pub same_handle: bool,
}

#[derive(Debug, PartialEq)]
pub enum SbioErr {
    /// EPERM ou EAGAIN : rien envoyé, pas de Halted.
    NotSent,
    Halted,
}

/// Ce que `creer` rend, dans la forme du `write` de `relire`.
pub fn kept() -> [u8; X2D_LOAD_LEN] {
    let rule = RefkeyAcl::Bio(BioRule::new(&V33, &V36).unwrap());
    encode_load(&RefkeyBlob::parse(&blob(2, &rule)).unwrap(), &RefkeyEnc::parse(&enc(4)).unwrap()).unwrap()
}

pub struct Kernel {
    pub gate: X2cGate,
    pub faults: Vec<(usize, Fault)>,
    pub world: World,
    /// Mots partis : (EP, TAG, TYPE, longueur).
    pub sent: Vec<(u8, u8, u8, usize)>,
    /// SAVE reçus, acquittés ; repère du dernier décompte.
    pub saves: u32,
    pub acked: u32,
    save0: u32,
    pub halted: bool,
    pub asked: Vec<X2cAsk>,
    /// 0x06 tels que le faux SEP les a lus.
    pub params: Vec<Vec<u8>>,
    credited: [bool; 2],
    // relais sbio
    next: usize,
    img: Option<sg::ImgResult>,
    verdict: bool,
    tail: u8,
    finger: u8,
}

pub const ECANCELED: i32 = 125;
pub const EPERM: i32 = 1;
pub const EINVAL: i32 = 22;
pub const ETIMEDOUT: i32 = 110;

impl Kernel {
    pub fn new(faults: &[(usize, Fault)], world: World) -> Self {
        Self::with_gate(X2cGate::new(), faults, world)
    }
    /// X2-D : `relire` reçoit d'abord la clé et la donnée, comme le fait `sepd`.
    pub fn x2d(mode: X2cMode, faults: &[(usize, Fault)], world: World) -> Self {
        let mut gate = X2cGate::with_mode(mode);
        if mode == X2cMode::Reopen {
            gate.load(&kept()).unwrap();
        }
        Self::with_gate(gate, faults, world)
    }
    fn with_gate(mut gate: X2cGate, faults: &[(usize, Fault)], world: World) -> Self {
        gate.open(SESSION, LAST_TXN).unwrap();
        Kernel {
            gate, faults: faults.to_vec(), world, sent: vec![], saves: 3, acked: 3, save0: 3, halted: false, asked: vec![], params: vec![],
            credited: [false; 2], next: 0, img: None, verdict: false, tail: 0, finger: 0,
        }
    }
    fn fault(&self, i: usize, f: Fault) -> bool {
        self.faults.contains(&(i, f))
    }
    fn first(&self, i: usize) -> Option<Fault> {
        self.faults.iter().find(|f| f.0 == i).map(|f| f.1)
    }
    fn save(&mut self) {
        self.saves += 1;
        if !self.fault(self.gate.step(), Fault::Unacked) {
            self.acked += 1;
        }
    }

    /// Un `write` de /dev/sep_x2, et le `read` qui suit (None = fenêtre ouverte, rien à lire).
    pub fn play(&mut self, cmd: &[u8]) -> Result<Option<Vec<u8>>, i32> {
        let ask = decode_cmd(cmd).map_err(|_| EINVAL)?;
        self.asked.push(ask);
        let (i, mut rec) = match ask {
            X2cAsk::EndPass(i) => {
                if self.fault(i, Fault::Save) {
                    self.save();
                }
                let (seen, acked) = (self.saves - self.save0, self.acked - self.save0);
                match self.gate.pass_end(i, self.tail, seen, acked) {
                    Ok(r) => {
                        self.save0 = self.saves;
                        (i, r)
                    }
                    Err(_) => {
                        self.gate.close();
                        return Err(EPERM);
                    }
                }
            }
            X2cAsk::Play(i) => {
                let pass = matches!(self.gate.mode().plan().get(i).map(|p| p.act), Some(X2cAct::Pass(_)));
                if !pass && self.fault(i, Fault::SaveBefore) && self.saves == self.save0 {
                    self.save();
                }
                if !self.gate.in_window() && self.saves != self.save0 {
                    self.gate.close();
                    return Err(ECANCELED);
                }
                if self.fault(i, Fault::LateBefore) && i > X2C_PASS2 {
                    self.gate.close();
                    return Err(ETIMEDOUT);
                }
                let Ok(act) = self.gate.begin(i) else {
                    self.gate.close();
                    return Err(EPERM);
                };
                let rec = match act {
                    X2cAct::Pass(_) => {
                        if self.fault(i, Fault::SaveBefore) {
                            self.save();
                        }
                        return Ok(None);
                    }
                    X2cAct::Query(k) => self.query(i, k),
                    X2cAct::Create(_) | X2cAct::Encrypt(_) | X2cAct::Decrypt(..) => self.frame(i),
                    _ => self.scrd(i),
                };
                if self.fault(i, Fault::Save) {
                    self.save();
                }
                if self.saves != self.save0 {
                    (i, self.gate.spoiled_by_save(rec, self.saves - self.save0))
                } else {
                    (i, rec)
                }
            }
        };
        if self.fault(i, Fault::Late) && i >= X2C_PASS2 {
            rec = self.gate.too_late(rec);
        }
        Ok(Some([&rec.encode()[..], self.gate.export(&rec)].concat()))
    }

    fn query(&mut self, i: usize, k: usize) -> X2cRec {
        let (op, good) = [(0x33, &V33[..]), (0x36, &V36[..])][k];
        sg::check_x2b_query(k, op, &1000u32.to_le_bytes()).unwrap();
        self.sent.push((8, 0xfc, op, 4));
        let mut rec = match self.first(i) {
            Some(Fault::Silence) => self.gate.give_up(X2cVerdict::Silence, 0),
            Some(Fault::State(s)) => self.gate.give_up(X2cVerdict::RefusedState, s),
            Some(Fault::Value(n, x)) => self.gate.conclude_query(&vec![x; n]),
            _ => self.gate.conclude_query(good),
        };
        rec.sub = op;
        rec
    }

    fn leave(&mut self, w: Word, len: usize) {
        assert!(!self.gate.admit(&Word { ty: w.ty ^ 1, ..w }) && self.gate.admit(&w) && !self.gate.admit(&w), "un mot, une fois");
        self.sent.push((w.ep, w.tag, w.ty, len));
    }

    fn frame(&mut self, i: usize) -> X2cRec {
        let fr = self.gate.frame(5).unwrap();
        let b = fr.as_bytes().to_vec();
        self.gate.check(&b).unwrap();
        let w = self.gate.arm(b.len()).unwrap();
        self.leave(w, b.len());
        let q = check_refkey_request(&b).unwrap();
        let refusal = |p: i8| (Word::new(EP_SKS, REFKEY_REPLY_TAG, w.ty, p as u8, 0), vec![]);
        let bio = match q.op {
            RefkeyOp::Create => q.acl != RefkeyAcl::Open,
            _ => q.rk.unwrap().acl() != &RefkeyAcl::Open,
        };
        let good = |clear: &[u8]| {
            let der = match q.op {
                RefkeyOp::Create => blob(1 + u8::from(bio), &q.acl),
                RefkeyOp::Encrypt => enc(3 + u8::from(bio)),
                RefkeyOp::Decrypt => tlv(4, clear),
            };
            reply(w.ty, 0, &der)
        };
        let credited = match q.acmh {
            Some(C1) => self.credited[0],
            Some(C2) => self.credited[1],
            None => false,
            Some(_) => panic!("contexte inconnu du SEP"),
        } || (self.world.global_credit && self.credited[0]);
        let opens = q.op != RefkeyOp::Decrypt || !bio || (credited && !self.world.rule_refuses);
        let (rw, snap) = match self.first(i) {
            Some(Fault::Silence) => return self.gate.give_up(X2cVerdict::Silence, 0),
            Some(Fault::Param(p)) => refusal(p),
            Some(Fault::State(s)) => reply(w.ty, s, &[]),
            Some(Fault::Garbage) => reply(w.ty, 0, b"\x31\x02ab"),
            Some(Fault::OtherClear) => good(&[9; 32]),
            Some(Fault::Accept) => good(&REFKEY_TEST_DATA),
            _ if opens => good(&REFKEY_TEST_DATA),
            _ => refusal(-8),
        };
        assert!(self.gate.is_reply(&rw));
        self.gate.conclude(&rw, &snap).0
    }

    fn scrd(&mut self, i: usize) -> X2cRec {
        loop {
            let f = self.gate.scrd_frame().unwrap();
            let b = &f.b[..f.len];
            assert!(self.gate.scrd_arm(&b[1..]).is_err(), "copie relue différente");
            let w = self.gate.scrd_arm(b).unwrap();
            self.leave(w, b.len());
            let ctx = |h: &[u8]| usize::from(h == C2);
            let mut snap = vec![0u8; 0x100];
            let len = match (b[4], b[5]) {
                (0x0a, 0x28) => 0,
                (0x24, 0) => {
                    assert_eq!(b[8..], 1000u32.to_le_bytes());
                    let second = self.sent.iter().filter(|s| s.0 == 0x0a && s.3 == 12).count() == 2;
                    snap[..16].copy_from_slice(if second && !self.world.same_handle { &C2 } else { &C1 });
                    0x15
                }
                (0x03, 0) => {
                    let sat = self.credited[ctx(&b[8..24])];
                    (snap[0], snap[4], snap[8], snap[0x10]) = (sat.into(), 3, 1 + u8::from(sat), 0x9c);
                    if sat {
                        snap[0x18..0x28].copy_from_slice(&TEMPLATE);
                        snap[0x28..0x38].copy_from_slice(&V33);
                        snap[0x38..0x58].copy_from_slice(&V36);
                        snap[0x28] ^= u8::from(self.world.other_catacomb);
                        snap[0x57] ^= u8::from(self.world.other_db);
                    }
                    0xb0
                }
                (0x13, 0) => 0,
                x => panic!("commande scrd {x:?}"),
            };
            let (mut info, mut len) = (0, len);
            match self.first(i) {
                Some(Fault::Silence) => return self.gate.give_up(X2cVerdict::Silence, 0),
                Some(Fault::State(s)) => info = s,
                Some(Fault::Len(n)) => len = n,
                Some(Fault::Accept) if b[4] == 3 => snap[0] = 1,
                Some(Fault::Garbage) if b[4] == 3 => snap[0] = 2,
                Some(Fault::Param(t)) if b[4] == 3 => snap[4] = t as u8,
                _ => {}
            }
            let rw = Word::new(0x0a, 1, len as u8, (len >> 8) as u8, info);
            assert!(self.gate.is_reply(&rw));
            if let Some(r) = self.gate.conclude_scrd(&rw, &snap).0 {
                return r;
            }
        }
    }

    /// `relay_cmd` : une commande de passe venue de /dev/sep_sbio, avec les portes dans le même ordre que le module.
    pub fn sbio(&mut self, op: u8, payload: &[u8]) -> Result<Vec<u8>, SbioErr> {
        let i = self.gate.step();
        if self.gate.pass_check(op).is_err() {
            return Err(SbioErr::NotSent);
        }
        if op == sg::OP_ASYNC_CAPTURE && self.saves != self.save0 {
            self.gate.pass_stop();
            return Err(SbioErr::NotSent);
        }
        if op == sg::OP_CANCEL && self.verdict && self.tail & sg::TAIL_22 == 0 {
            return Err(SbioErr::NotSent);
        }
        let v = sg::MatchVariant::from_bits(112).unwrap();
        if op == sg::OP_ASYNC_CAPTURE && self.verdict {
            sg::check_next_pass(&v, 100, 1, self.tail, Some(0x0228)).expect("fin de passe complète");
            (self.next, self.verdict, self.tail) = (0, false, 0);
        }
        let halt = |k: &mut Self| {
            k.halted = true;
            Err(SbioErr::Halted)
        };
        let mut out = payload.to_vec();
        if self.verdict {
            match sg::check_pass_tail(&v, self.tail, true, op, payload) {
                Ok((_, bit)) => self.tail |= bit,
                Err(_) => return halt(self),
            }
        } else if op == sg::OP_BGOPS_ENABLE {
            if sg::check_retry_bgops(self.next, self.img, op, payload).is_err() {
                return halt(self);
            }
            (self.next, self.img) = (0, None);
        } else {
            let ok = sg::check_match_v(self.next, op, payload, 1000, &v).and_then(|_| sg::check_match_img(op, self.img));
            if ok.is_err() {
                return halt(self);
            }
            if op == sg::OP_IMG_PARAMS {
                out = self.gate.pass_params(payload).unwrap().to_vec();
                self.gate.pass_params_check(&out, payload).unwrap();
            }
            self.next += 1;
        }
        self.gate.pass_sent(op);
        self.sent.push((8, 0xfc, op, out.len()));
        Ok(match op {
            sg::OP_IMG_PARAMS => {
                self.params.push(out);
                if self.fault(i, Fault::Refuse06) {
                    self.gate.pass_refused(0x55);
                }
                vec![]
            }
            sg::OP_IMAGE => {
                self.finger = payload[0];
                vec![]
            }
            sg::OP_IMG_RESULT => {
                let mut r = vec![0u8; if self.finger == F_BROKEN { 0 } else { sg::IMG_RESULT_LEN }];
                match self.finger {
                    F_BROKEN => {}
                    F_BAD_IMAGE => r[2] = 2,
                    _ => (r[6], r[7]) = (1, 1),
                }
                self.img = Some(sg::classify_img_result(&r));
                r
            }
            sg::OP_HANDLE_MATCH => {
                self.save();
                self.verdict = true;
                let hit = match self.finger {
                    F_ENROLLED => !self.world.enrolled_refused,
                    _ => self.world.stranger_matches,
                };
                let mut r = vec![0u8; sg::MATCH_INFO_LEN];
                let uid = if self.world.uid == 0 { 1000 } else { self.world.uid };
                r[..4].copy_from_slice(&if hit { uid } else { u32::MAX }.to_le_bytes());
                if hit {
                    r[4..0x14].copy_from_slice(&TEMPLATE);
                    assert_eq!(self.params.last().unwrap()[0x97..], C1);
                    self.credited[0] |= !self.world.no_credit;
                }
                if self.fault(i, Fault::OddVerdict) {
                    r.clear();
                }
                self.gate.pass_seen(match sg::decode_match_info(&r) {
                    sg::MatchVerdict::Match { uid } => X2cSeen::Match(uid),
                    sg::MatchVerdict::NoMatch => X2cSeen::NoMatch,
                    sg::MatchVerdict::NonConforming(_) => X2cSeen::Other,
                });
                r
            }
            sg::OP_SAVE_BIOLOCKOUT => {
                if !self.fault(i, Fault::MissingSave) {
                    self.save();
                }
                let mut r = vec![0x77u8; sg::BIOLOCKOUT_LEN];
                r[..4].copy_from_slice(b"HRLB");
                r[4..8].copy_from_slice(&1u32.to_le_bytes());
                r
            }
            sg::OP_MATCH_POLICY => vec![5, 5],
            sg::OP_BGOPS_RESULT => vec![0x9e; 0xc8e],
            _ => vec![],
        })
    }
}
