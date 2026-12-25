//! X2-B : la porte `x2b_gate` contre un faux SEP, une issue par test.
mod x2b_sep;
use sep_proto::sks_keybag::KeybagFields;
use sep_proto::sks_refkey::*;
use sep_proto::word::Word;
use sep_proto::x2b_gate::*;
use x2b_sep::*;

/// Joue les pas jusqu'au premier arrêt.
fn run(faults: &[(usize, Fault)]) -> (Kernel, Vec<X2bRec>) {
    let mut k = Kernel::new(faults);
    let mut recs = vec![];
    for i in 0..X2B_STEPS {
        match k.play(&encode_cmd(i as u8)) {
            Ok(b) => recs.push(X2bRec::decode(&b).unwrap()),
            Err(_) => break,
        }
        if !k.gate.is_idle() {
            break;
        }
    }
    (k, recs)
}
fn outcome(faults: &[(usize, Fault)]) -> (X2bOutcome, usize) {
    let (k, recs) = run(faults);
    assert!(!k.gate.is_idle(), "{faults:?} : la phase doit être fermée");
    (judge(&recs), recs.len())
}

#[test]
fn all_refused_with_every_witness() {
    let (k, recs) = run(&[]);
    assert!(k.gate.complete());
    assert_eq!((judge(&recs), recs.len()), (X2bOutcome::AllRefused, 17));
    // Ordre, compteur et longueurs du §7.
    let sks: Vec<_> = k.sent.iter().filter(|s| s.0 == 0x12).map(|s| (s.1, s.2, s.3)).collect();
    assert_eq!(
        sks,
        [
            (0x22, 8, 0xa8), (0x22, 9, 0x174), (0x22, 10, 0x1cc),     // K_o, T1
            (0x22, 11, 0x108), (0x22, 12, 0x1d8),                     // K_b, T2
            (0x22, 13, 0x1cc), (0x22, 14, 0x230), (0x22, 15, 0x1cc),  // N1, (a), (c)
            (0x22, 16, 0x174), (0x21, 17, 0x8c),                      // oe réécrit, T3
            (0x22, 18, 0x1e8), (0x22, 19, 0x24c),                     // T4, (b)
            (0x22, 20, 0x1cc), (0x22, 21, 0x1d8),                     // T5
        ]
    );
    assert_eq!(k.sent.iter().filter(|s| s.0 == 8).map(|s| s.2).collect::<Vec<_>>(), [0x33, 0x36]);
    assert_eq!(k.sent.iter().filter(|s| s.0 == 0x0a).count(), usize::from(sep_proto::scrd::SCRD_MAX_WORDS_J38));
    assert!(k.sent.iter().all(|s| s.0 != 8 || s.2 != 3), "jamais de 0x03");
}

#[test]
fn an_acceptance_kills_the_track_at_once() {
    for step in [X2B_A, X2B_C, X2B_B] {
        for f in [Fault::Accept, Fault::OtherClear] {
            assert_eq!(outcome(&[(step, f)]), (X2bOutcome::DeadTrack(step), step + 1));
        }
        // Même avec un SAVE pendant ce pas : le SEP a bien déchiffré.
        let mut k = Kernel::new(&[(step, Fault::Accept)]);
        let mut recs = vec![];
        for i in 0..=step {
            recs.push(X2bRec::decode(&k.play(&encode_cmd(i as u8)).unwrap()).unwrap());
        }
        recs[step].saves = 1;
        assert_eq!(judge(&recs), X2bOutcome::DeadTrack(step));
        assert!(k.play(&encode_cmd(step as u8 + 1)).is_err(), "plus rien après");
    }
}

/// Tout témoin manquant ferme la phase : aucun refus joué avant ne compte.
#[test]
fn a_missing_witness_is_inconclusive() {
    for (i, p) in X2B_PLAN.iter().enumerate() {
        let mut faults = vec![Fault::Silence];
        match (p.act, p.want) {
            (X2bAct::Query(_), _) => faults.extend([Fault::Value(0, 1), Fault::Value(15, 1), Fault::Value(33, 1), Fault::State(5)]),
            (X2bAct::Credit, _) => faults.extend([
                Fault::Param(-3), Fault::NotSatisfied, Fault::Scrd(X2B_SUB_INIT, 94), Fault::Scrd(X2B_SUB_CONTEXT, 94),
                Fault::Scrd(X2B_SUB_POLICY1, 1), Fault::Scrd(X2B_SUB_EXTERNALIZE, 1),
            ]),
            (X2bAct::Policy, _) => faults.push(Fault::NotSatisfied),
            (_, X2bWant::Accepted) => faults.extend([Fault::Param(-3), Fault::State(5), Fault::Garbage]),
            (_, X2bWant::Refused) => faults.extend([Fault::Accept, Fault::OtherClear, Fault::Garbage]),
            _ => faults.push(Fault::Garbage),
        }
        for f in faults {
            let (o, n) = outcome(&[(i, f)]);
            assert!(matches!(o, X2bOutcome::Inconclusive(s, _) if s == i), "{i} {f:?} : {o:?}");
            assert_eq!(n, i + 1, "{i} {f:?} : arrêt immédiat");
        }
    }
    // Valeurs toutes nulles : pas de doigt enrôlé.
    assert_eq!(outcome(&[(0, Fault::Value(16, 0))]).1, 1);
    assert_eq!(outcome(&[(1, Fault::Value(32, 0))]).1, 2);
    // Règle rendue différente ; témoins od : clair faux.
    assert!(matches!(outcome(&[(5, Fault::OtherRule)]), (X2bOutcome::Inconclusive(5, _), 6)));
    for i in [4, 12, 15] {
        assert!(matches!(outcome(&[(i, Fault::OtherClear)]), (X2bOutcome::Inconclusive(s, _), _) if s == i));
    }
}

#[test]
fn a_save_stops_everything_and_is_inconclusive() {
    for i in 0..X2B_STEPS {
        for f in [Fault::Save, Fault::SaveBefore] {
            let (mut k, recs) = run(&[(i, f)]);
            assert!(matches!(judge(&recs), X2bOutcome::Inconclusive(s, _) if s == i), "{i} {f:?}");
            assert!(!k.gate.complete() && !k.gate.is_idle());
            let n = k.sent.len();
            assert!(k.play(&encode_cmd(i as u8)).is_err() && k.play(&encode_cmd((i as u8 + 1) % 17)).is_err());
            assert_eq!((k.sent.len(), k.saves), (n, 1), "plus aucun mot, SAVE servi");
        }
    }
    let (k, recs) = run(&[(X2B_CREDIT, Fault::SaveInCredit)]);
    assert!(matches!(judge(&recs), X2bOutcome::Inconclusive(X2B_CREDIT, w) if w.contains("SAVE")));
    assert!(k.sent.iter().all(|s| s.1 != 0x21), "le 0x8c n'est pas parti");
}

#[test]
fn reading_rules_of_section_7() {
    // (c) avec le code N1 : bon refus (cas par défaut du faux SEP). (a) ou (b) avec N1 : suspect, mais tout est joué.
    for i in [X2B_A, X2B_B] {
        assert!(matches!(outcome(&[(i, Fault::Param(-3))]), (X2bOutcome::Inconclusive(s, w), 17) if s == i && w.contains("suspect")));
    }
    assert_eq!(outcome(&[(X2B_C, Fault::Param(-9))]).0, X2bOutcome::AllRefused);
    // Refus par l'état : même lecture.
    assert_eq!(outcome(&[(X2B_A, Fault::State(4))]).0, X2bOutcome::AllRefused);
    assert!(matches!(outcome(&[(X2B_N1, Fault::State(4)), (X2B_A, Fault::State(4))]).0, X2bOutcome::Inconclusive(X2B_A, _)));
    // `oe` réécrit : accepté ou refusé, seulement noté.
    assert_eq!(outcome(&[(10, Fault::Accept)]).0, X2bOutcome::AllRefused);
    // Résultats incomplets, dans le désordre ou en trop.
    let (_, recs) = run(&[]);
    assert!(matches!(judge(&[]), X2bOutcome::Inconclusive(0, _)));
    for n in 1..17 {
        assert!(matches!(judge(&recs[..n]), X2bOutcome::Inconclusive(s, _) if s == n));
    }
    let mut r = recs.clone();
    r.swap(2, 3);
    assert!(matches!(judge(&r), X2bOutcome::Inconclusive(2, _)));
    r = recs.clone();
    r.push(recs[16]);
    assert!(matches!(judge(&r), X2bOutcome::Inconclusive(..)));
}

/// La porte au pas `i`, le pas étant commencé.
fn at(i: usize) -> Kernel {
    let mut k = Kernel::new(&[]);
    for j in 0..i {
        k.play(&encode_cmd(j as u8)).unwrap();
    }
    k.gate.begin(i).unwrap();
    k
}

#[test]
fn only_the_blobs_of_the_session_pass() {
    let f = KeybagFields { ts_us: 1, uniqueid: 0, uid: 1000, cdhash: sep_proto::sks_ipc::cdhash_no_process(0) };
    let bio = RefkeyAcl::Bio(BioRule::new(&V33, &V36).unwrap());
    let ko = RefkeyBlob::parse(&blob(1, &RefkeyAcl::Open)).unwrap();
    let kb = RefkeyBlob::parse(&blob(2, &bio)).unwrap();
    let kc = kb.with_rule_rewritten_open().unwrap();
    let (eo, eb) = (RefkeyEnc::parse(&enc(3)).unwrap(), RefkeyEnc::parse(&enc(4)).unwrap());
    let ed = eo.with_tag_bit_flipped().unwrap();
    let od = |rk: &RefkeyBlob, e: &RefkeyEnc, h: Acmh| encode_decrypt(&f, SESSION, &h, rk, e).unwrap();
    // (pas, clé, donnée, acmh) : chaque trame n'est admise qu'à son pas.
    let plan = [(4, 0, 0, false), (7, 0, 2, false), (8, 1, 1, false), (9, 2, 1, false), (12, 0, 0, true), (13, 1, 1, true), (15, 0, 0, false)];
    let (keys, encs) = ([ko, kb, kc], [eo, eb, ed]);
    for (i, ..) in plan {
        let g = at(i).gate;
        for (kj, rk) in keys.iter().enumerate() {
            for (ej, e) in encs.iter().enumerate() {
                for h in [None, Some(CONTEXT), Some([1; 16])] {
                    let want = plan.iter().any(|p| *p == (i, kj, ej, h.is_some())) && h != Some([1; 16]);
                    assert_eq!(g.check(od(rk, e, h).as_bytes()).is_ok(), want, "pas {i} clé {kj} donnée {ej} acmh {}", h.is_some());
                }
            }
        }
        let other = RefkeyBlob::parse(&blob(8, &RefkeyAcl::Open)).unwrap();
        assert!(g.check(od(&other, &eo, None).as_bytes()).is_err(), "clé d'une autre session");
        assert!(g.check(encode_encrypt(&f, SESSION, &None, &ko).unwrap().as_bytes()).is_err());
    }
    // oc : la règle du pas seulement, sans acmh.
    let g = at(5).gate;
    g.check(encode_create(&f, SESSION, &None, &bio).unwrap().as_bytes()).unwrap();
    let other = RefkeyAcl::Bio(BioRule::new(&[1; 16], &V36).unwrap());
    for (y, h, a) in [(SESSION, None, RefkeyAcl::Open), (SESSION, None, other), (SESSION, Some(CONTEXT), bio), (2, None, bio)] {
        assert!(g.check(encode_create(&f, y, &h, &a).unwrap().as_bytes()).is_err());
    }
    assert!(g.check(encode_create(&KeybagFields { uid: 501, ..f }, SESSION, &None, &bio).unwrap().as_bytes()).is_err());
    assert!(at(2).gate.check(encode_create(&f, SESSION, &None, &bio).unwrap().as_bytes()).is_err());
}

#[test]
fn order_opening_and_late_replies() {
    let pass = login_passcode(&login_frame(PASS)).unwrap();
    for (y, last, p) in [(0, 7, true), (1, 0, true), (1, 0xf0, true), (1, 7, false)] {
        let mut g = X2bGate::new();
        if p {
            g.keep_passcode(&pass);
        }
        assert!(g.open(y, last).is_err() && !g.is_new() && !g.is_idle() && g.open(1, 7).is_err());
    }
    // Un pas sauté ou répété n'est jamais commencé.
    let mut k = Kernel::new(&[]);
    k.play(&encode_cmd(0)).unwrap();
    for i in (0..17).filter(|&i| i != 1) {
        assert!(k.gate.begin(i).is_err());
    }
    // Rien de la chaîne ACM hors de son pas ; pas d'acmh avant T3.
    let mut g = at(4).gate;
    assert!(g.set_context(&CONTEXT).is_err() && g.secret_frame(1).is_err() && g.arm_secret().is_err());
    let mut g = at(X2B_CREDIT).gate;
    assert!(g.secret_frame(1).is_err() && g.arm_secret().is_err() && g.frame(1).is_err() && g.arm(0x1cc).is_err(), "contexte d'abord");
    g.set_context(&CONTEXT).unwrap();
    assert!(g.set_context(&CONTEXT).is_err());
    let r = g.conclude_policy(1);
    assert!(!r.verdict.is_acceptance() && !g.is_idle(), "pas de crédit sans 0x8c");
    // Le passcode ne sert qu'une fois.
    let mut g = at(X2B_CREDIT).gate;
    g.set_context(&CONTEXT).unwrap();
    let w = g.arm_secret().unwrap();
    assert!(g.secret_frame(1).is_err() && g.arm_secret().is_err() && g.admit(&w));
    // Silence : la réponse tardive ne fait que libérer les tampons.
    let late = Word::new(0x12, 0xa1, w.ty, 0, 0);
    let r = g.give_up(X2bVerdict::Silence, X2B_SUB_SECRET, 0);
    assert!(r.txn == w.ty && g.in_flight() && !g.is_reply(&late) && !g.late_reply(&Word { tag: 0xa2, ..late }));
    assert!(g.late_reply(&late) && !g.late_reply(&late) && !g.in_flight() && !g.is_idle());
    // Passcode qui n'a pas la forme native, ou autre trame : rien n'est gardé.
    assert!(login_passcode(&login_frame(PASS)[..0x60]).is_none() && login_passcode(&[0; 0x7c]).is_none());
}

#[test]
fn wiping_and_wire_formats() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    let mut g = at(12).gate;
    g.close();
    g.wipe_with(|b| {
        N.fetch_add(b.len(), Ordering::SeqCst);
        b.fill(0)
    });
    assert_eq!(N.load(Ordering::SeqCst), 16 + 32 + 3 * RK_BLOB_LEN_BIO + 3 * RK_ENC_LEN + 6 + 16);
    g.wipe_with(|b| assert!(b.iter().all(|&x| x == 0)));

    let r = X2bRec { step: 13, verdict: X2bVerdict::RefusedParam, txn: 19, sub: 0, param: -7, state: 0, saves: 2 };
    let b = r.encode();
    assert_eq!(X2bRec::decode(&b), Ok(r));
    assert!(X2bRec::decode(&b[..15]).is_err());
    for (i, v) in [(0, 0), (4, 17), (5, 0), (5, 9), (10, 1), (11, 1)] {
        let mut c = b;
        c[i] = v;
        assert!(X2bRec::decode(&c).is_err(), "{i}");
    }
    assert_eq!(decode_cmd(&encode_cmd(16)), Ok(16));
    assert!(decode_cmd(&encode_cmd(17)).is_err() && decode_cmd(&encode_cmd(0)[..7]).is_err() && decode_cmd(&[0; 8]).is_err());
    let mut c = encode_cmd(1);
    c[7] = 1;
    assert!(decode_cmd(&c).is_err());
}

/// X2-A garde sa porte : aucune règle `cbio`, aucun `acmh`, même quand X2-B existe.
#[test]
fn x2a_still_refuses_what_x2b_plays() {
    use sep_proto::x2a_gate::{X2aGate, X2aMode};
    let mut a = X2aGate::new();
    a.open(X2aMode::Create, SESSION, LAST_TXN, 0, 0).unwrap();
    let f = KeybagFields { ts_us: 1, uniqueid: 0, uid: 1000, cdhash: sep_proto::sks_ipc::cdhash_no_process(0) };
    let bio = RefkeyAcl::Bio(BioRule::new(&V33, &V36).unwrap());
    assert!(a.check(encode_create(&f, SESSION, &None, &bio).unwrap().as_bytes()).is_err());
    assert!(a.check(encode_create(&f, SESSION, &Some(CONTEXT), &RefkeyAcl::Open).unwrap().as_bytes()).is_err());
    assert!(a.check(encode_create(&f, SESSION, &None, &RefkeyAcl::Open).unwrap().as_bytes()).is_ok());
}

/// Listes de niveaux du module : 34, 35 et 36 y vont toujours ensemble (même session jusqu'à la fin de la chaîne keybag), et
/// ce qui est propre à 36 ne passe que par `x2b_level`. Lecture du texte : le module ne se teste pas hors du noyau.
#[test]
fn module_level_lists() {
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../kmod/sep_native.rs")).unwrap();
    let code = src.lines().filter(|l| !l.trim_start().starts_with("//") && !l.contains("description:") && !l.contains("dev_err!"));
    let mut lists = 0;
    for l in code {
        if l.contains("| 35") {
            assert!(l.contains("34 | 35 | 36 | 37"), "{l}");
            lists += 1;
        }
        assert!(!(l.contains("| 36") || l.contains("| 37")) || l.contains("34 | 35 | 36 | 37"), "{l}");
        assert!(!l.contains("param_allow_sks() == 36") && !l.contains("param_allow_sks() == 37"), "{l}");
    }
    assert_eq!(lists, 12);
    for f in ["fn x2a_level() -> bool {\n        param_allow_sks() == SAVE_ACK_X2A_LEVEL", "fn x2b_level() -> bool {\n        param_allow_sks() == SAVE_ACK_X2B_LEVEL", "fn x2c_level() -> bool {\n        param_allow_sks() == SAVE_ACK_X2C_LEVEL"] {
        assert!(src.contains(f));
    }
}
