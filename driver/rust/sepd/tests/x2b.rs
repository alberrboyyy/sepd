//! X2-B : `sepd x2b` contre un faux noyau et un faux SEP (ceux de `sep-proto/tests/x2b_sep`), qui passent par la vraie
//! porte. Données synthétiques, aucun périphérique.
#[path = "../../sep-proto/tests/x2b_sep/mod.rs"]
mod x2b_sep;
use sep_proto::x2b_gate::*;
use sepd::x2b::{self, End};
use std::process::Command;
use x2b_sep::*;

struct Dev(Kernel);
impl x2b::Sep for Dev {
    fn step(&mut self, cmd: &[u8]) -> std::io::Result<Vec<u8>> {
        self.0.play(cmd).map(|b| b.to_vec()).map_err(std::io::Error::from_raw_os_error)
    }
}

/// (fin, pas demandés, journal, faux noyau)
fn run(faults: &[(usize, Fault)]) -> (End, usize, String, Kernel) {
    let mut d = Dev(Kernel::new(faults));
    let mut log = String::new();
    let end = x2b::run(&mut d, &mut |s| log.push_str(&format!("{s}\n")));
    let n = d.0.steps_asked.len();
    assert!(d.0.steps_asked.iter().copied().eq(0..n), "chaque pas une fois, dans l'ordre");
    // Ni octet de clé, de règle, de contexte ou de clair, ni promesse.
    let all = format!("{log}{}", end.line()).to_lowercase();
    for bad in ["c1c1", "d2d2", "5a5a", "0101", "0202", "0303", "0404", "abc234", "x2-constante", "[1", "193, ", "piste valid"] {
        assert!(!all.contains(bad), "{bad} dans {all}");
    }
    (end, n, log, d.0)
}

#[test]
fn expected_refusals_exit_0_without_a_promise() {
    let (end, n, log, _) = run(&[]);
    assert_eq!((end.code(), n, log.lines().count()), (0, 17, 17));
    assert!(end.line().contains("Ne valide PAS la piste"), "{}", end.line());
    let l: Vec<&str> = log.lines().collect();
    assert!(l[0].contains("EP 0x08 0x33") && l[1].contains("EP 0x08 0x36"), "{}", l[0]);
    assert_eq!(l[8], "X2-B #8 (a) od K_b sans acmh [-] : EP 0x12 TAG 0x22 TYPE 0x0e ; PARAM -7, état 0x0 ; RefusedParam");
    assert!(l[11].contains("TAG 0x21 TYPE 0x11") && l[11].contains("[T3]"), "{}", l[11]);
}

#[test]
fn dead_track_exits_10() {
    for (s, name) in [(X2B_A, "(a)"), (X2B_C, "(c)"), (X2B_B, "(b)")] {
        for f in [Fault::Accept, Fault::OtherClear] {
            let (end, n, _, _) = run(&[(s, f)]);
            assert!(end.code() == 10 && n == s + 1 && end.line().starts_with("PISTE MORTE") && end.line().contains(name), "{}", end.line());
        }
    }
}

#[test]
fn everything_else_exits_11_and_stops() {
    for s in 0..X2B_STEPS {
        for f in [Fault::Silence, Fault::Save, Fault::SaveBefore] {
            if (s, f) == (0, Fault::SaveBefore) {
                continue;
            }
            let (end, n, _, k) = run(&[(s, f)]);
            assert_eq!((end.code(), n), (11, s + 1), "{s} {f:?} {}", end.line());
            if f != Fault::Silence {
                assert!(k.saves == 1 && end.line().contains("SAVE"), "{}", end.line());
            }
        }
    }
    // Témoin manquant après des refus attendus : le refus ne compte pas.
    for (s, f) in [(12, Fault::Param(-3)), (14, Fault::NotSatisfied), (15, Fault::OtherClear), (16, Fault::State(3)), (X2B_CREDIT, Fault::Param(-3))] {
        let (end, n, _, _) = run(&[(s, f)]);
        assert!(end.code() == 11 && n == s + 1 && end.line().contains("témoin absent"), "{}", end.line());
    }
    for s in [X2B_A, X2B_B] {
        let (end, n, _, _) = run(&[(s, Fault::Param(-3))]);
        assert!(end.code() == 11 && n == 17 && end.line().contains("suspect"));
    }
}

#[test]
fn nothing_sent_exits_1() {
    let (end, n, _, k) = run(&[(0, Fault::SaveBefore)]);
    assert!(end.code() == 1 && n == 1 && k.sent.is_empty(), "{}", end.line());
    struct No(i32, usize);
    impl x2b::Sep for No {
        fn step(&mut self, _: &[u8]) -> std::io::Result<Vec<u8>> {
            self.1 += 1;
            Err(std::io::Error::from_raw_os_error(self.0))
        }
    }
    let mut d = No(1, 0);
    assert!(x2b::run(&mut d, &mut |_| {}).code() == 1 && d.1 == 1);
    // Résultat illisible : le pas est peut-être parti.
    struct Bad;
    impl x2b::Sep for Bad {
        fn step(&mut self, _: &[u8]) -> std::io::Result<Vec<u8>> {
            Ok(vec![0; 16])
        }
    }
    assert_eq!(x2b::run(&mut Bad, &mut |_| {}).code(), 11);
}

#[test]
fn command_line_refuses_before_any_device() {
    let run = |a: &[&str]| Command::new(env!("CARGO_BIN_EXE_sepd")).args(a).output().unwrap();
    for a in [&["x2b"][..], &["x2b", "--store", "/x"], &["x2b", "creer", "--store", "/x", "--calib", "/x"]] {
        assert_eq!(run(a).status.code(), Some(64), "{a:?}");
    }
    let o = run(&["x2b", "--store", "/nonexistent-x2b", "--calib", "/x"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("not an epoch store"));
}
