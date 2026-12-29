//! X2-C : la porte `x2c_gate` contre un faux SEP. Une issue par ligne de `docs/x2c_match_context.md` §5.
mod x2c_sep;
use sep_proto::sbio_gate as sg;
use sep_proto::sks_keybag::KeybagFields;
use sep_proto::sks_refkey::*;
use sep_proto::word::Word;
use sep_proto::x2c_gate::*;
use x2c_sep::*;

/// Une passe comme `sbiod::serve::verify` : images tour à tour, reprise sur image refusée, fin de passe macOS.
fn pass(k: &mut Kernel, images: &[u8]) -> Result<(), SbioErr> {
    let service = sg::build_match_params(1000, 1);
    for &f in images {
        k.sbio(0x23, &[])?;
        k.sbio(0x06, &service)?;
        k.sbio(0x65, &[f; 0x7200])?;
        match sg::classify_img_result(&k.sbio(0x07, &[])?) {
            sg::ImgResult::Retry => {
                k.sbio(0x22, &[])?;
                continue;
            }
            sg::ImgResult::Error => return k.sbio(0x0b, &[]).map(|_| ()),
            sg::ImgResult::Usable => {}
        }
        k.sbio(0x28, &[])?;
        let hit = matches!(sg::decode_match_info(&k.sbio(0x09, &[])?), sg::MatchVerdict::Match { .. });
        k.sbio(0x1f, &[])?;
        k.sbio(0x22, &[])?;
        if hit {
            k.sbio(0x0b, &[])?;
        }
        k.sbio(0x70, &[])?;
        k.sbio(0x21, &[])?;
        return Ok(());
    }
    Ok(())
}

const GOOD: [&[u8]; 2] = [&[F_STRANGER], &[F_ENROLLED]];

/// Joue les pas jusqu'au premier arrêt.
fn play(k: &mut Kernel, images: [&[u8]; 2], upto: usize) -> Vec<X2cRec> {
    let mut recs = vec![];
    for (i, p) in k.gate.mode().plan().iter().enumerate().take(upto) {
        let mut r = k.play(&encode_cmd(X2cAsk::Play(i)));
        if let (Ok(None), X2cAct::Pass(second)) = (&r, p.act) {
            if pass(k, images[usize::from(second)]).is_err() {
                let _ = k.sbio(0x0b, &[]);
            }
            r = k.play(&encode_cmd(X2cAsk::EndPass(i)));
        }
        let Ok(Some(b)) = r else { break };
        recs.push(X2cRec::decode(&b[..X2C_REC_LEN]).unwrap());
        if !k.gate.is_idle() {
            break;
        }
    }
    assert!(!k.halted, "le pilote doit continuer de servir");
    recs
}
fn run(faults: &[(usize, Fault)], w: World) -> (Kernel, Vec<X2cRec>) {
    let mut k = Kernel::new(faults, w);
    let recs = play(&mut k, GOOD, X2C_STEPS);
    // Rien ne part plus une fois l'essai fini.
    assert!(!k.gate.is_idle() && !k.gate.in_window(), "{faults:?}");
    let n = k.sent.len();
    for i in 0..X2C_STEPS {
        assert!(k.play(&encode_cmd(X2cAsk::Play(i))).is_err());
    }
    assert!(k.sbio(0x23, &[]).is_err() && k.sbio(0x0b, &[]).is_err() && k.sent.len() == n && !k.halted);
    (k, recs)
}
fn outcome(faults: &[(usize, Fault)], w: World) -> (X2cOutcome, usize) {
    let (_, recs) = run(faults, w);
    (judge(&recs), recs.len())
}
fn inconclusive(o: X2cOutcome, step: usize, word: &str) {
    assert!(matches!(o, X2cOutcome::Inconclusive(s, w) if s == step && w.contains(word)), "{o:?}, attendu {step} « {word} »");
}

#[test]
fn success_and_every_word_sent() {
    let (k, recs) = run(&[], World::default());
    assert!(k.gate.complete());
    assert_eq!((judge(&recs), recs.len()), (X2cOutcome::Success, 24));
    let sks: Vec<_> = k.sent.iter().filter(|s| s.0 == 0x12).map(|s| (s.1, s.2, s.3)).collect();
    assert_eq!(
        sks,
        [
            (0x22, 8, 0xa8), (0x22, 9, 0x174), (0x22, 10, 0x1cc), // K_o
            (0x22, 11, 0x108), (0x22, 12, 0x1d8),                 // K_b
            (0x22, 13, 0x24c), (0x22, 14, 0x1e8),                 // 5b, 5c
            (0x22, 15, 0x24c),                                    // 7b
            (0x22, 16, 0x24c), (0x22, 17, 0x230),                 // 8b, 8c
            (0x22, 18, 0x24c), (0x22, 19, 0x1cc),                 // 9
        ]
    );
    let scrd: Vec<_> = k.sent.iter().filter(|s| s.0 == 0x0a).map(|s| (s.1, s.3)).collect();
    assert_eq!(scrd, [(1, 8), (1, 12), (1, 0x42), (1, 0x18), (1, 0x42), (1, 0x42), (1, 12), (1, 0x42), (1, 0x18)]);
    assert_eq!(k.gate.scrd_sent(), sep_proto::scrd::SCRD_MAX_WORDS_X2C);
    let sbio: Vec<_> = k.sent.iter().filter(|s| s.0 == 8).map(|s| s.2).collect();
    let p = [0x23, 0x06, 0x65, 0x07, 0x28, 0x09, 0x1f, 0x22];
    assert_eq!(sbio, [&[0x33, 0x36][..], &p, &[0x70, 0x21], &p, &[0x0b, 0x70, 0x21]].concat());
    assert!(k.saves == 3 + 4 && k.acked == k.saves);
    // La passe 2 donne le type, l'état et les deux comparaisons.
    let r = recs[X2C_7A];
    assert_eq!((r.verdict, r.sub, r.state, r.flags), (X2cVerdict::Satisfied, 3, 2, X2C_COMPARED | X2C_CATACOMB_EQUAL | X2C_DB_EQUAL));
    // Rien de secret dans les enregistrements.
    for r in &recs {
        let b = r.encode();
        for bad in [0xc1, 0xd2, 0x5a, 0x6b, 0xe7] {
            assert!(!b.windows(3).any(|w| w == [bad; 3]));
        }
    }
}

/// §1.4 : la trame de service avec quatre différences, rien d'autre.
#[test]
fn the_0x06_has_the_four_differences_of_section_1_4() {
    let (k, _) = run(&[], World::default());
    assert_eq!(k.params.len(), 2);
    let service = sg::build_match_params(1000, 1);
    for p in &k.params {
        assert_eq!(p.len(), 0xa7);
        let mut want = service.to_vec();
        want[0] = 0x89;
        want[0x93] = 0x10;
        want.extend(C1);
        assert_eq!(p, &want);
        assert!(p[4] == 0 && p[7] == 1 && p[0x12] == 1 && p[0x40] == 1 && p[0x48] == 0 && p[0x4f] == 1 && p[0x67..0x6b] == 1000u32.to_le_bytes());
        // Aucune autre porte n'admet cette forme.
        let v = sg::MatchVariant::from_bits(112).unwrap();
        assert!(sg::check_match(1, 6, p).is_err() && sg::check_match_v(1, 6, p, 1000, &v).is_err());
        let mut out = [0u8; 0x200];
        assert!(sg::build_packet(6, p, &mut out).is_err() && sg::MAX_CMD == 0x97);
        let arr: [u8; 0xa7] = p[..].try_into().unwrap();
        let pkt = sg::match_handle_packet(&arr);
        let h = sep_proto::gt::OolHeader::parse(&pkt).unwrap();
        assert_eq!((h.valid, h.total, h.offset, h.ty, h.len, &pkt[0x1c..]), (1, 0xa7, 0, 6, 0xa7, &p[..]));
        // Tout octet changé est refusé à la relecture.
        for i in 0..0xa7 {
            let mut x = arr;
            x[i] ^= 1;
            assert!(sg::check_match_handle(&x, &service, &C1).is_err(), "{i:#x}");
        }
    }
    // Une trame qui n'est pas celle du service n'est jamais complétée.
    for (i, x) in [(0, 1), (0, 0x89), (4, 1), (0x13, 1), (0x67, 1), (0x93, 0x10)] {
        let mut s = service;
        s[i] = x;
        assert!(sg::with_match_handle(&s, &C1).is_err(), "{i:#x}");
    }
    assert!(sg::with_match_handle(&service, &[0; 16]).is_err() && sg::with_match_handle(&service[..0x96], &C1).is_err());
}

#[test]
fn k_b_opened_without_a_real_match_is_a_dead_track() {
    for step in [X2C_5B, X2C_8B, X2C_8C] {
        for f in [Fault::Accept, Fault::OtherClear] {
            assert_eq!(outcome(&[(step, f)], World::default()), (X2cOutcome::DeadTrack(step), step + 1));
            for more in [Fault::Save, Fault::Late] {
                if (step, more) != (X2C_5B, Fault::Late) {
                    assert_eq!(outcome(&[(step, f), (step, more)], World::default()).0, X2cOutcome::DeadTrack(step), "{more:?}");
                }
            }
        }
    }
    // Crédit global : C2 est encore non satisfait, mais 8b s'ouvre.
    assert_eq!(outcome(&[], World { global_credit: true, ..World::default() }).0, X2cOutcome::DeadTrack(X2C_8B));
}

#[test]
fn a_refused_result_after_a_real_match_is_its_own_outcome() {
    assert_eq!(outcome(&[], World { rule_refuses: true, ..World::default() }), (X2cOutcome::BioRefused, X2C_7B + 1));
    for f in [Fault::Param(-6), Fault::State(5)] {
        assert_eq!(outcome(&[(X2C_7B, f)], World::default()), (X2cOutcome::BioRefused, X2C_7B + 1));
    }
    // Avec « différent », la comparaison est notée et l'essai va jusqu'à 7b.
    for (w, eq) in [
        (World { other_catacomb: true, rule_refuses: true, ..World::default() }, X2C_DB_EQUAL),
        (World { other_db: true, rule_refuses: true, ..World::default() }, X2C_CATACOMB_EQUAL),
    ] {
        let (_, recs) = run(&[], w);
        assert_eq!((judge(&recs), recs[X2C_7A].flags), (X2cOutcome::BioRefused, X2C_COMPARED | eq));
    }
    inconclusive(outcome(&[(X2C_7B, Fault::OtherClear)], World::default()).0, X2C_7B, "clair");
    inconclusive(outcome(&[(X2C_7B, Fault::Param(-8)), (X2C_7B, Fault::Save)], World::default()).0, X2C_7B, "SAVE");
}

/// §5, ligne par ligne.
#[test]
fn section_5_lines_are_inconclusive() {
    let d = World::default();
    // Le SEP refuse le 0x06 : seul le 0x0b de clôture part ensuite, aucun 0x09, aucun SAVE.
    let (k, recs) = run(&[(X2C_PASS1, Fault::Refuse06)], d);
    inconclusive(judge(&recs), X2C_PASS1, "0x06");
    assert_eq!(recs[X2C_PASS1].state, 0x55);
    let ops: Vec<u8> = k.sent.iter().filter(|s| s.0 == 8).map(|s| s.2).collect();
    assert_eq!(ops, [0x33, 0x36, 0x23, 0x06, 0x0b]);
    assert_eq!(k.saves, 3);
    // 5c refusé.
    inconclusive(outcome(&[(X2C_5C, Fault::Param(-8))], d).0, X2C_5C, "5b ne vaut plus rien");
    // Le doigt « non enregistré » est reconnu ; le bon doigt est refusé : une seule passe de chaque, puis plus rien.
    let (k, recs) = run(&[], World { stranger_matches: true, ..d });
    inconclusive(judge(&recs), X2C_PASS1, "mauvais doigt");
    assert_eq!(k.params.len(), 1);
    let (k, recs) = run(&[], World { enrolled_refused: true, ..d });
    inconclusive(judge(&recs), X2C_PASS2, "pas été reconnu");
    assert_eq!(k.params.len(), 2);
    let (_, recs) = run(&[], World { uid: 501, ..d });
    inconclusive(judge(&recs), X2C_PASS2, "comme en service");
    // 7a : satisfait 0, ou satisfait par autre chose ; formes inattendues.
    inconclusive(outcome(&[], World { no_credit: true, ..d }).0, X2C_7A, "pas crédité");
    inconclusive(outcome(&[(X2C_7A, Fault::Param(1))], d).0, X2C_7A, "type 3");
    for i in [8, 11, X2C_7A, 18] {
        for f in [Fault::Garbage, Fault::Len(0x18), Fault::State(94)] {
            assert!(matches!(outcome(&[(i, f)], d), (X2cOutcome::Inconclusive(s, _), n) if s == i && n == i + 1), "{i} {f:?}");
        }
    }
    // Contexte satisfait sans vrai match.
    for i in [8, 11, 18] {
        inconclusive(outcome(&[(i, Fault::Accept)], d).0, i, "déjà satisfait");
    }
    // 9 refusé.
    for i in [22, 23] {
        inconclusive(outcome(&[(i, Fault::Param(-8))], d).0, i, "les refus de 8 ne prouvent rien");
    }
    // Trop tard : pas demandé après 8 minutes, ou fini après.
    for i in X2C_PASS2..X2C_STEPS {
        inconclusive(outcome(&[(i, Fault::Late)], d).0, i, "8 minutes");
    }
    for i in X2C_7A..X2C_STEPS {
        assert_eq!(outcome(&[(i, Fault::LateBefore)], d), (X2cOutcome::Inconclusive(i, "pas non joué"), i));
    }
    // Doigt ajouté ou retiré entre-temps : K_b ne s'ouvre plus, la comparaison le dit.
    let (_, recs) = run(&[], World { other_db: true, rule_refuses: true, ..d });
    assert_eq!(recs[X2C_7A].flags & X2C_DB_EQUAL, 0);
    // Refus critique avec un autre code que -8.
    for i in [X2C_5B, X2C_8B, X2C_8C] {
        for f in [Fault::Param(-6), Fault::State(8)] {
            inconclusive(outcome(&[(i, f)], d).0, i, "autre code");
        }
    }
}

#[test]
fn silence_saves_and_missing_witnesses_stop_at_once() {
    let d = World::default();
    for (i, p) in X2C_PLAN.iter().enumerate() {
        let pass = matches!(p.act, X2cAct::Pass(_));
        if !pass {
            let (o, n) = outcome(&[(i, Fault::Silence)], d);
            inconclusive(o, i, "aucune réponse");
            assert_eq!(n, i + 1);
        }
        for f in [Fault::Save, Fault::SaveBefore] {
            let (k, recs) = run(&[(i, f)], d);
            assert!(matches!(judge(&recs), X2cOutcome::Inconclusive(s, _) if s == i), "{i} {f:?} {:?}", judge(&recs));
            assert_eq!(k.saves, k.acked, "servi et acquitté");
            if pass && f == Fault::SaveBefore {
                assert!(!k.sent.iter().any(|s| s.2 == 0x23) || i == X2C_PASS2, "SAVE avant le doigt : aucun 0x23");
            }
        }
        if p.want == X2cWant::Accepted {
            for f in [Fault::State(5), Fault::Garbage] {
                if !matches!((p.act, f), (X2cAct::Context(_) | X2cAct::Externalize(_) | X2cAct::Query(_), Fault::Garbage)) && i != X2C_7B {
                    assert!(matches!(outcome(&[(i, f)], d), (X2cOutcome::Inconclusive(s, _), n) if s == i && n == i + 1), "{i} {f:?}");
                }
            }
        }
    }
    // Nombre de SAVE d'une passe : exactement deux, tous acquittés.
    for i in [X2C_PASS1, X2C_PASS2] {
        for f in [Fault::Save, Fault::MissingSave] {
            inconclusive(outcome(&[(i, f)], d).0, i, "deux SAVE");
        }
        inconclusive(outcome(&[(i, Fault::Unacked)], d).0, i, "comme en service");
        inconclusive(outcome(&[(i, Fault::OddVerdict)], d).0, i, "comme en service");
    }
    for (i, f) in [(0, Fault::Value(0, 1)), (0, Fault::Value(16, 0)), (0, Fault::Value(15, 1)), (1, Fault::Value(33, 1)), (1, Fault::Value(32, 0)), (7, Fault::Len(0x14)), (9, Fault::Len(4))] {
        assert!(matches!(outcome(&[(i, f)], d), (X2cOutcome::Inconclusive(s, _), n) if s == i && n == i + 1), "{i} {f:?}");
    }
    inconclusive(outcome(&[], World { same_handle: true, ..d }).0, 17, "forme inconnue");
}

/// Exactement deux passes ; une image rejetée n'en est pas une ; nombre d'images borné.
#[test]
fn images_and_passes_are_bounded() {
    let b = F_BAD_IMAGE;
    let go = |images: [&[u8]; 2]| {
        let mut k = Kernel::new(&[], World::default());
        let recs = play(&mut k, images, X2C_STEPS);
        (k, recs)
    };
    let (k, recs) = go([&[b, b, b, F_STRANGER], &[b, F_ENROLLED]]);
    assert_eq!((judge(&recs), recs[X2C_PASS1].sub, recs[X2C_PASS2].sub), (X2cOutcome::Success, 4, 2));
    assert!(k.saves == 7 && k.params.iter().all(|p| p[0x97..] == C1), "ni SAVE ni 0x09 pour une image rejetée");
    let (k, recs) = go([&[b; 6], &[]]);
    inconclusive(judge(&recs), X2C_PASS1, "aucune image");
    assert_eq!(k.params.len(), 4);
    for images in [[&[][..], &[]], [&[F_STRANGER], &[]]] {
        let (_, recs) = go(images);
        assert!(matches!(judge(&recs), X2cOutcome::Inconclusive(s, w) if s == recs.len() - 1 && w.contains("aucune image")));
    }
    // Erreur au 0x07 : 0x0b, puis plus rien dans cette fenêtre.
    let (_, recs) = go([&[F_BROKEN], &[]]);
    inconclusive(judge(&recs), X2C_PASS1, "comme en service");
    // Hors fenêtre, avant, entre et après : rien ne part, le pilote n'est pas arrêté.
    let mut k = Kernel::new(&[], World::default());
    play(&mut k, GOOD, X2C_PASS1);
    for op in 0..=255u8 {
        assert_eq!(k.sbio(op, &[]), Err(SbioErr::NotSent), "{op:#x}");
    }
    // Dans la fenêtre, après un verdict : pas de deuxième 0x23, pas de double 0x0b, jamais de 0x03.
    k.play(&encode_cmd(X2cAsk::Play(X2C_PASS1))).unwrap();
    assert!(k.sbio(0x03, &[0; 68]).is_err() && k.sbio(0x06, &[]).is_err() && k.sbio(0x0b, &[]).is_err());
    pass(&mut k, &[F_STRANGER]).unwrap();
    assert!(!k.halted);
    for op in 0..=255u8 {
        if ![0x1f, 0x22, 0x70, 0x21].contains(&op) {
            assert_eq!(k.sbio(op, &[]), Err(SbioErr::NotSent), "{op:#x}");
        }
    }
    // Un autre pas pendant la fenêtre ferme l'essai.
    let mut k = Kernel::new(&[], World::default());
    play(&mut k, GOOD, X2C_PASS1);
    k.play(&encode_cmd(X2cAsk::Play(X2C_PASS1))).unwrap();
    assert!(k.play(&encode_cmd(X2cAsk::Play(X2C_PASS1 + 1))).is_err() && !k.gate.in_window() && k.sbio(0x23, &[]).is_err());
}

/// La porte au pas `i`, le pas étant commencé.
fn at(i: usize) -> Kernel {
    let mut k = Kernel::new(&[], World::default());
    assert_eq!(play(&mut k, GOOD, i).len(), i);
    k.gate.begin(i).unwrap();
    k
}

#[test]
fn only_the_blob_and_the_context_of_the_step_pass() {
    let f = KeybagFields { ts_us: 1, uniqueid: 0, uid: 1000, cdhash: sep_proto::sks_ipc::cdhash_no_process(0) };
    let bio = RefkeyAcl::Bio(BioRule::new(&V33, &V36).unwrap());
    let ko = RefkeyBlob::parse(&blob(1, &RefkeyAcl::Open)).unwrap();
    let kb = RefkeyBlob::parse(&blob(2, &bio)).unwrap();
    let (eo, eb) = (RefkeyEnc::parse(&enc(3)).unwrap(), RefkeyEnc::parse(&enc(4)).unwrap());
    let ctx = [None, Some(C1), Some(C2), Some([1; 16])];
    // (pas, K_b, contexte)
    let plan = [(4, false, 0), (12, true, 1), (13, false, 1), (16, true, 1), (20, true, 2), (21, true, 0), (22, true, 1), (23, false, 0)];
    for (i, b, c) in plan {
        let g = at(i).gate;
        for (kj, rk) in [&ko, &kb].into_iter().enumerate() {
            for (ej, e) in [&eo, &eb].into_iter().enumerate() {
                for (cj, h) in ctx.iter().enumerate() {
                    let fr = encode_decrypt(&f, SESSION, h, rk, e).unwrap();
                    assert_eq!(g.check(fr.as_bytes()).is_ok(), (kj == 1, ej == 1, cj) == (b, b, c), "pas {i} clé {kj} donnée {ej} contexte {cj}");
                }
            }
        }
        for (y, uid) in [(2, 1000), (SESSION, 501)] {
            let fr = encode_decrypt(&KeybagFields { uid, ..f }, y, &ctx[c], if b { &kb } else { &ko }, if b { &eb } else { &eo }).unwrap();
            assert!(g.check(fr.as_bytes()).is_err());
        }
    }
    let g = at(5).gate;
    g.check(encode_create(&f, SESSION, &None, &bio).unwrap().as_bytes()).unwrap();
    assert!(g.check(encode_create(&f, SESSION, &None, &RefkeyAcl::Open).unwrap().as_bytes()).is_err());
    assert!(g.check(encode_create(&f, SESSION, &Some(C1), &bio).unwrap().as_bytes()).is_err());
}

#[test]
fn opening_order_late_replies_and_formats() {
    for (y, last) in [(0, 7), (1, 0), (1, 0xf0)] {
        let mut g = X2cGate::new();
        assert!(g.open(y, last).is_err() && !g.is_new() && !g.is_idle() && g.open(1, 7).is_err());
    }
    let mut k = Kernel::new(&[], World::default());
    k.play(&encode_cmd(X2cAsk::Play(0))).unwrap();
    for i in (0..X2C_STEPS).filter(|&i| i != 1) {
        assert!(k.gate.begin(i).is_err());
    }
    // Rien d'un endpoint à la place d'un autre.
    let mut g = at(4).gate;
    assert!(g.scrd_frame().is_err() && g.pass_params(&sg::build_match_params(1000, 1)).is_err() && g.pass_end(4, 0xff, 2, 2).is_err());
    let w = g.arm(0x1cc).unwrap();
    assert!(!g.admit(&sep_proto::scrd::scrd_word(1, 8)) && g.admit(&w));
    let late = Word::new(0x12, 0xa2, w.ty, 0, 0);
    assert_eq!(g.give_up(X2cVerdict::Accepted, 0).verdict, X2cVerdict::Malformed, "jamais une acceptation sans réponse");
    assert!(g.in_flight() && !g.is_reply(&late) && !g.late_reply(&Word { ep: 0x0a, ..late }));
    assert!(g.late_reply(&late) && !g.late_reply(&late) && !g.in_flight() && !g.is_idle());
    let mut g = at(8).gate;
    assert!(g.frame(1).is_err() && g.arm(0x1cc).is_err());
    let f = g.scrd_frame().unwrap();
    let w = g.scrd_arm(&f.b[..f.len]).unwrap();
    assert!(g.admit(&w) && !g.admit(&w));
    g.close();
    assert!(g.late_reply(&Word::new(0x0a, 1, 0xb0, 0, 0)) && !g.in_flight());

    for a in [X2cAsk::Play(0), X2cAsk::Play(23), X2cAsk::Play(X2C_PASS1), X2cAsk::EndPass(X2C_PASS1), X2cAsk::EndPass(X2C_PASS2), X2cAsk::EndPass(6), X2cAsk::EndPass(9)] {
        assert_eq!(decode_cmd(&encode_cmd(a)), Ok(a));
    }
    for a in [X2cAsk::Play(24), X2cAsk::EndPass(0), X2cAsk::EndPass(23)] {
        assert!(decode_cmd(&encode_cmd(a)).is_err());
    }
    let c = encode_cmd(X2cAsk::Play(1));
    assert!(decode_cmd(&c[..7]).is_err() && decode_cmd(&sep_proto::x2b_gate::encode_cmd(1)).is_err());
    for i in 5..8 {
        let mut x = c;
        x[i] = 2;
        assert!(decode_cmd(&x).is_err());
    }
    let r = X2cRec { step: 23, verdict: X2cVerdict::PassBroken, txn: 19, sub: 3, param: -8, saves: 2, flags: 15, state: 0x1234_5678 };
    let b = r.encode();
    assert_eq!(X2cRec::decode(&b), Ok(r));
    assert!(X2cRec::decode(&b[..15]).is_err());
    for (i, v) in [(0, 0), (3, b'0'), (4, 24), (5, 0), (5, 14), (10, 16), (11, 1)] {
        let mut x = b;
        x[i] = v;
        assert!(X2cRec::decode(&x).is_err(), "{i}");
    }
    let (_, recs) = run(&[], World::default());
    for n in 0..X2C_STEPS {
        assert_eq!(judge(&recs[..n]), X2cOutcome::Inconclusive(n, "pas non joué"));
    }
    let mut x = recs.clone();
    x.swap(2, 3);
    assert!(matches!(judge(&x), X2cOutcome::Inconclusive(2, _)));
    x = recs.clone();
    x.push(recs[23]);
    assert!(matches!(judge(&x), X2cOutcome::Inconclusive(..)));
}

#[test]
fn every_secret_is_wiped() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    let mut g = at(20).gate;
    g.close();
    g.wipe_with(|b| {
        N.fetch_add(b.len(), Ordering::SeqCst);
        assert!(b.iter().any(|&x| x != 0), "tampon rempli avant l'effacement");
        b.fill(0)
    });
    assert_eq!(N.load(Ordering::SeqCst), 16 + 32 + 2 * RK_BLOB_LEN_BIO + 2 * RK_ENC_LEN + 2 * 16);
    g.wipe_with(|b| assert!(b.iter().all(|&x| x == 0)));
}

// --- X2-D -------------------------------------------------------------------------------------------------------

fn x2d(mode: X2cMode, images: [&[u8]; 2], faults: &[(usize, Fault)], w: World) -> (Kernel, X2cOutcome, usize) {
    let mut k = Kernel::x2d(mode, faults, w);
    let recs = play(&mut k, images, X2C_STEPS);
    let n = k.sent.len();
    for i in 0..X2C_STEPS {
        assert!(k.play(&encode_cmd(X2cAsk::Play(i))).is_err() && k.sent.len() == n);
    }
    let o = judge_mode(mode, &recs);
    (k, o, recs.len())
}

#[test]
fn x2d_create_hands_over_the_key_and_the_data_only() {
    let mut k = Kernel::x2d(X2cMode::Create, &[], World::default());
    let mut out = vec![];
    for i in 0..5 {
        let b = k.play(&encode_cmd(X2cAsk::Play(i))).unwrap().unwrap();
        out.push(b[X2C_REC_LEN..].to_vec());
    }
    assert!(k.gate.complete() && k.saves == 3 && !k.halted);
    assert_eq!([&out[2][..], &out[3]].concat(), kept()[4..], "exactement ce que relire attend");
    assert!(out[0].is_empty() && out[1].is_empty() && out[4].is_empty());
    let sent: Vec<_> = k.sent.iter().map(|s| (s.0, s.1, s.2, s.3)).collect();
    assert_eq!(sent, [(8, 0xfc, 0x33, 4), (8, 0xfc, 0x36, 4), (0x12, 0x22, 8, 0x108), (0x12, 0x22, 9, 0x1d8), (0x12, 0x22, 10, 0x230)]);
    // Aucune commande de match, aucun mot scrd possible dans ce plan.
    let mut k = Kernel::x2d(X2cMode::Create, &[], World::default());
    assert!(k.sbio(0x23, &[]).is_err());
    k.play(&encode_cmd(X2cAsk::Play(0))).unwrap();
    assert!(k.sbio(0x23, &[]).is_err() && k.gate.scrd_frame().is_err());
    // Un pas raté, ou un SAVE pendant le pas : rien n'est rendu.
    for f in [Fault::Param(-6), Fault::Garbage, Fault::Save] {
        let mut k = Kernel::x2d(X2cMode::Create, &[(2, f)], World::default());
        for i in 0..2 {
            k.play(&encode_cmd(X2cAsk::Play(i))).unwrap();
        }
        assert_eq!(k.play(&encode_cmd(X2cAsk::Play(2))).unwrap().unwrap().len(), X2C_REC_LEN, "{f:?}");
    }
    let (_, o, n) = x2d(X2cMode::Create, GOOD, &[(4, Fault::Accept)], World::default());
    assert_eq!((o, n), (X2cOutcome::DeadTrack(4), 5));
}

#[test]
fn x2d_reopen_needs_the_enrolled_finger() {
    let m = X2cMode::Reopen;
    let d = World::default();
    let (k, o, n) = x2d(m, GOOD, &[], d);
    assert_eq!((o, n), (X2cOutcome::Success, 13));
    assert!(k.gate.complete() && k.saves == 3 + 4 && k.acked == k.saves);
    // Jamais de création ni de chiffrement : seulement quatre `od`.
    let sks: Vec<_> = k.sent.iter().filter(|s| s.0 == 0x12).map(|s| (s.2, s.3)).collect();
    assert_eq!(sks, [(8, 0x230), (9, 0x24c), (10, 0x24c), (11, 0x230)]);
    for step in [2, 8, 12] {
        for f in [Fault::Accept, Fault::OtherClear] {
            assert_eq!(x2d(m, GOOD, &[(step, f)], d).1, X2cOutcome::DeadTrack(step));
        }
        inconclusive(x2d(m, GOOD, &[(step, Fault::Param(-6))], d).1, step, "autre code");
    }
    assert_eq!(x2d(m, GOOD, &[], World { rule_refuses: true, ..d }).1, X2cOutcome::BioRefused);
    inconclusive(x2d(m, GOOD, &[], World { stranger_matches: true, ..d }).1, 6, "mauvais doigt");
    inconclusive(x2d(m, [&[F_ENROLLED], &[]], &[], d).1, 6, "mauvais doigt");
    inconclusive(x2d(m, GOOD, &[], World { enrolled_refused: true, ..d }).1, 9, "pas été reconnu");
    inconclusive(x2d(m, GOOD, &[], World { no_credit: true, ..d }).1, 10, "pas crédité");
    for i in 0..13 {
        for f in [Fault::Save, Fault::SaveBefore] {
            assert!(matches!(x2d(m, GOOD, &[(i, f)], d).1, X2cOutcome::Inconclusive(s, _) if s == i), "{i} {f:?}");
        }
    }
}

#[test]
fn x2d_load_is_strict() {
    let b = kept();
    // Sans clé, la phase ne s'ouvre pas ; la clé n'entre qu'une fois, avant l'ouverture, et seulement dans ce mode.
    let mut g = X2cGate::with_mode(X2cMode::Reopen);
    assert!(g.open(SESSION, LAST_TXN).is_err());
    let mut g = X2cGate::with_mode(X2cMode::Reopen);
    g.load(&b).unwrap();
    assert!(g.load(&b).is_err());
    g.open(SESSION, LAST_TXN).unwrap();
    for m in [X2cMode::Session, X2cMode::Create] {
        assert!(X2cGate::with_mode(m).load(&b).is_err());
    }
    assert!(X2cGate::with_mode(X2cMode::Reopen).load(&b[..b.len() - 1]).is_err());
    let mut x = b;
    x[0] ^= 1;
    assert!(X2cGate::with_mode(X2cMode::Reopen).load(&x).is_err());
    let open = RefkeyBlob::parse(&blob(1, &RefkeyAcl::Open)).unwrap();
    assert!(encode_load(&open, &RefkeyEnc::parse(&enc(4)).unwrap()).is_err());
    assert_eq!([0, 1, 2, 3].map(X2cMode::from_param), [Some(X2cMode::Session), Some(X2cMode::Create), Some(X2cMode::Reopen), None]);
}
