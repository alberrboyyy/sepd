//! Persistent epoch store (`src/epoch.rs`, `docs/store_persistant.md`), offline: real replay of the mk28 run
//! (02:38, 9 SAVE) in both store kinds, a cut at every point of the SAVE protocol then a restart, integrity, HRLB,
//! `init` from a `state/store-linux-*`. Synthetic bytes only; `logs/` and `state/` are read, never written.
use sep_proto::word::Word;
use sep_proto::xart::*;
use sep_proto::xart_gate::MAX_SAVES;
use sepd::epoch::{self, Phase, STEP_PREV, STEP_SUPER, STEP_SWITCH};
use sepd::{parse_uuid, Daemon, Store};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const MK28: &str = "20261220-023837_mk28-multipass3-macos-kbchain";
const MK28_STORE: &str = "store-linux-20261220-023837";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sepd-store-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn sha(b: &[u8]) -> String {
    hexs(&sep_proto::hash::sha256(b))
}

const fn rq(tag: u8, ty: u8, param: u8, data: u32) -> Word {
    Word::new(EP_XART, tag, ty, param, data)
}

fn hx(s: &str) -> u32 {
    u32::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

/// 64-hex runs (sha256 of the real bytes) replaced, so a line about synthetic bytes compares with the real log.
fn nosha(s: &str) -> String {
    let mut out = String::new();
    let mut run = String::new();
    for c in s.chars().chain(std::iter::once(' ')) {
        if c.is_ascii_hexdigit() {
            run.push(c);
            continue;
        }
        out.push_str(if run.len() == 64 { "<sha>" } else { &run });
        run.clear();
        out.push(c);
    }
    out.pop();
    out
}

/// One exchange of the mk28 sepd.log: request word, B length, reply word, A length, reply text.
struct Ex {
    req: Word,
    blen: usize,
    rep: Word,
    alen: usize,
    what: String,
}

fn mk28_log() -> Option<Vec<Ex>> {
    let s = fs::read_to_string(repo().join("logs").join(MK28).join("sepd.log")).ok()?;
    let mut reqs: BTreeMap<u32, (Word, usize)> = BTreeMap::new();
    let mut out = Vec::new();
    for l in s.lines() {
        let t: Vec<&str> = l.split_whitespace().collect();
        if t.get(1) == Some(&"<") {
            // ts < seq N TAG x TYPE x (name) PARAM x DATA x B n o
            let w = rq(hx(t[5]) as u8, hx(t[7]) as u8, hx(t[10]) as u8, hx(t[12]));
            reqs.insert(t[3].parse().unwrap(), (w, t[14].parse().unwrap()));
        } else if t.get(1) == Some(&">") {
            // ts > seq N TYPE x PARAM x DATA x A n o : what
            let (req, blen) = reqs[&t[3].parse::<u32>().unwrap()];
            let rep = rq(req.tag, hx(t[5]) as u8, hx(t[7]) as u8, hx(t[9]));
            let what = l.split_once(" o : ").unwrap().1.to_string();
            out.push(Ex { req, blen, rep, alen: t[11].parse().unwrap(), what });
        }
    }
    Some(out)
}

fn uuid_in(what: &str) -> Option<[u8; 16]> {
    let u = what.split_whitespace().nth(1)?;
    (u.len() == 32).then(|| unhex(u).try_into().unwrap())
}

/// Synthetic source store with the shapes the mk28 run served (lengths, UUIDs, locker kinds) + the B of each request.
fn mk28_source(exs: &[Ex], dir: &Path) -> Vec<Vec<u8>> {
    let mut bs = Vec::new();
    for (i, x) in exs.iter().enumerate() {
        let w = &x.what;
        let mut b = vec![];
        if let Some(u) = w.strip_prefix("OS UUID ") {
            fs::write(dir.join("os_uuid"), format!("{u}\n")).unwrap();
        } else if w.starts_with("master t") && w.contains("SERVED") {
            fs::write(dir.join(format!("master_{}.bin", &w[8..9])), vec![w.as_bytes()[8]; x.alen - 0x11]).unwrap();
        } else if w.starts_with("locker ") {
            let u = uuid_in(w).unwrap();
            b = u.to_vec();
            if w.contains("WITHOUT UUID") {
                let full: usize = w.rsplit("of ").next().unwrap().trim_end_matches(')').parse().unwrap();
                let mut blob = u.to_vec();
                blob.resize(full, 0x5e);
                fs::write(dir.join(format!("locker_save_{}.bin", hexs(&u))), blob).unwrap();
            } else {
                fs::write(dir.join(format!("locker_{}.bin", hexs(&u))), vec![u[0]; x.alen]).unwrap();
            }
        } else if w.starts_with("SAVE ") {
            b = (0..x.blen).map(|k| (k * 7 + i * 31) as u8).collect();
            if let Some(u) = w.strip_prefix("SAVE locker ").and_then(|_| uuid_in(&w[5..])) {
                b[..16].copy_from_slice(&u);
            }
        }
        assert_eq!(b.len(), x.blen, "{w}");
        bs.push(b);
    }
    bs
}

/// Plays the whole mk28 log against `dir` (copy-per-run if `epoch` is false). Every reply word and A length must be
/// the logged one; in copy-per-run mode the reply text too (sha256 aside). Returns the B of the 9 SAVE.
fn play_mk28(exs: &[Ex], bs: &[Vec<u8>], dir: &Path, uuid: [u8; 16], epoch: bool) -> Vec<Vec<u8>> {
    let mut d = Daemon::new(Store::load(dir).unwrap(), uuid);
    assert_eq!(d.store.epoch.is_some(), epoch);
    let mut saves = vec![];
    for (x, b) in exs.iter().zip(bs) {
        let r = d.answer(&x.req, b).unwrap();
        assert_eq!((r.w, r.a.len()), (x.rep, x.alen), "{}", x.what);
        if !epoch {
            assert_eq!(nosha(&r.what), nosha(&x.what));
        } else if is_save(x.req.ty) {
            assert!(r.what.contains("PERSISTED") && r.what.contains(".next rank "), "{}", r.what);
        } else {
            assert_eq!(r.what, x.what);
        }
        let c = d.commit().unwrap();
        assert_eq!(c.is_some(), epoch && is_save(x.req.ty));
        if is_save(x.req.ty) {
            saves.push(b.clone());
        }
    }
    assert_eq!(saves.len(), 9);
    assert_eq!(d.nsave, 9);
    saves
}

fn names(dir: &Path) -> BTreeSet<String> {
    fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect()
}

/// Copy-per-run store (mk27/mk28 scripts): byte for byte the historic behaviour on the real mk28 sequence.
#[test]
fn mk28_replay_copy_per_run_unchanged() {
    let Some(exs) = mk28_log() else {
        eprintln!("SKIP: logs/{MK28}/sepd.log absent");
        return;
    };
    let dir = tmpdir("legacy");
    let bs = mk28_source(&exs, &dir);
    let start = names(&dir);
    let uuid = parse_uuid(&fs::read_to_string(dir.join("os_uuid")).unwrap()).unwrap();
    let saves = play_mk28(&exs, &bs, &dir, uuid, false);
    // same files as before + sepd.log only when main runs: no journal, prev/, .next, recovery
    assert_eq!(names(&dir), start);
    assert_eq!(fs::read(dir.join("master_2.bin")).unwrap(), saves[2]);
    assert_eq!(fs::read(dir.join("master_1.bin")).unwrap(), saves[8]);
    assert_eq!(fs::read(dir.join("locker_save_e01e3b5e2c38f5960968a4d52ae2b22b.bin")).unwrap(), saves[1]);
    // the real store sealed by the run has the same served files (script files aside)
    if let Ok(rd) = fs::read_dir(repo().join("state").join(MK28_STORE)) {
        let real: BTreeSet<String> = rd
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| epoch::is_served(n) || n == "os_uuid")
            .collect();
        // the run fetched only some lockers: every file of the synthetic store exists in the real one, the rest are
        // vault lockers the SEP did not ask for
        assert!(start.is_subset(&real), "{start:?} vs {real:?}");
        assert!(real.difference(&start).all(|n| n.starts_with("locker_") && !n.starts_with("locker_save_")));
    }
    let _ = fs::remove_dir_all(&dir);
}

/// Epoch store: same words on the wire, 9 SAVE journaled and switched, previous generations kept, reload equal.
#[test]
fn mk28_replay_epoch_store() {
    let Some(exs) = mk28_log() else {
        eprintln!("SKIP: logs/{MK28}/sepd.log absent");
        return;
    };
    let (src, dir) = (tmpdir("ep-src"), tmpdir("ep").join("epoch"));
    let bs = mk28_source(&exs, &src);
    let first_m2 = fs::read(src.join("master_2.bin")).unwrap();
    let first_l = fs::read(src.join("locker_save_e01e3b5e2c38f5960968a4d52ae2b22b.bin")).unwrap();
    epoch::init(&src, &dir).unwrap();
    let uuid = parse_uuid(&fs::read_to_string(dir.join("os_uuid")).unwrap()).unwrap();
    let saves = play_mk28(&exs, &bs, &dir, uuid, true);
    let rep = epoch::inspect(&dir).unwrap();
    rep.ok.unwrap();
    assert_eq!((rep.rank, rep.generation, rep.open.is_none()), (9, 9, true));
    let j = fs::read_to_string(dir.join("journal")).unwrap();
    let recs: Vec<_> = j.lines().map(|l| epoch::Rec::parse(l).unwrap()).collect();
    assert_eq!(recs.iter().filter(|r| r.phase == Phase::Init).count(), 8); // 2 masters, 5 lockers fetched, os_uuid
    let ends: Vec<_> = recs.iter().filter(|r| r.phase != Phase::Init).map(|r| (r.rank, r.phase, r.len, r.ty)).collect();
    let lens = [857, 127, 857, 1138, 1138, 1138, 1138, 1138, 1138];
    let tys = [OP_SAVE_XART, OP_SAVE_LOCKER, OP_SAVE_XART, 1, 1, 1, 1, 1, 1];
    for (k, (len, ty)) in lens.iter().zip(tys).enumerate() {
        assert_eq!(ends[2 * k], (k as u64 + 1, Phase::Intent, *len, ty));
        assert_eq!(ends[2 * k + 1], (k as u64 + 1, Phase::Acked, *len, ty));
    }
    // current = last SAVE of each file, prev/ = the generation before
    assert_eq!(fs::read(dir.join("master_2.bin")).unwrap(), saves[2]);
    assert_eq!(fs::read(dir.join("prev/master_2.bin")).unwrap(), saves[0]);
    assert_eq!(fs::read(dir.join("master_1.bin")).unwrap(), saves[8]);
    assert_eq!(fs::read(dir.join("prev/master_1.bin")).unwrap(), saves[7]);
    assert_eq!(fs::read(dir.join("prev/locker_save_e01e3b5e2c38f5960968a4d52ae2b22b.bin")).unwrap(), first_l);
    assert_ne!(first_m2, saves[0]);
    assert!(!names(&dir).iter().any(|n| n.ends_with(".next") || n == "sepd.log" || n == "recovery"));
    // restart: same content served, no recovery note
    let st = Store::load(&dir).unwrap();
    assert_eq!((st.masters[&1].clone(), st.masters[&2].clone()), (saves[8].clone(), saves[2].clone()));
    assert!(st.epoch.as_ref().unwrap().unresolved.is_none());
    let _ = fs::remove_dir_all(src);
    let _ = fs::remove_dir_all(dir.parent().unwrap());
}

// ---------------------------------------------------------------------------------------------------------------
// Cut at every point of the SAVE protocol, then restart.

const U: [u8; 16] = [0xe0; 16];
const OS: &str = "375ac68e71094f35a7ec8706c6a59c03";

/// Epoch store with two masters, a vault locker for U (superseded by a locker SAVE) and another locker.
fn small_epoch(name: &str) -> PathBuf {
    let src = tmpdir(&format!("{name}-src"));
    fs::write(src.join("master_1.bin"), vec![1u8; 1138]).unwrap();
    fs::write(src.join("master_2.bin"), vec![2u8; 857]).unwrap();
    fs::write(src.join(format!("locker_{}.bin", hexs(&U))), vec![0xaa; 111]).unwrap();
    fs::write(src.join(format!("locker_{}.bin", hexs(&[0x24; 16]))), vec![0xbb; 40]).unwrap();
    fs::write(src.join("os_uuid"), OS).unwrap();
    let dir = tmpdir(name).join("epoch");
    epoch::init(&src, &dir).unwrap();
    let _ = fs::remove_dir_all(src);
    dir
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Cut {
    BeforeIntent,
    AfterIntent,
    AfterNext,
    AfterPrev,
    AfterSwitch,
    AfterSuper,
    AfterAcked,
}
const CUTS: [Cut; 7] =
    [Cut::BeforeIntent, Cut::AfterIntent, Cut::AfterNext, Cut::AfterPrev, Cut::AfterSwitch, Cut::AfterSuper, Cut::AfterAcked];

/// The SAVE under test: master SEP (sel 1, 857 o) or locker U (127 o, supersedes the vault locker).
fn save_of(locker: bool) -> (Word, Vec<u8>, String) {
    if locker {
        let mut b = U.to_vec();
        b.extend_from_slice(&[0xcc; 111]);
        (rq(0x18, OP_SAVE_LOCKER, 0x7f, 0xbd89_0100), b, format!("locker_save_{}.bin", hexs(&U)))
    } else {
        (rq(0x17, OP_SAVE_XART, 0x59, 0xa7e6_0103), vec![0x5a; 857], "master_2.bin".into())
    }
}

/// What a FETCH of the file under test serves right now.
fn served(d: &mut Daemon, locker: bool) -> Vec<u8> {
    if locker {
        d.answer(&rq(0x20, OP_FETCH_GL, 0x10, 0x100), &U).unwrap().a
    } else {
        d.answer(&rq(0x03, OP_FETCH_MASTER, 0, 0x100), &[]).unwrap().a[0x11..].to_vec()
    }
}

/// Runs the SAVE until `cut`, drops everything (= power cut), returns (old served bytes, new served bytes).
fn cut_at(dir: &Path, locker: bool, cut: Cut) -> (Vec<u8>, Vec<u8>) {
    let (w, b, file) = save_of(locker);
    let mut d = Daemon::new(Store::load(dir).unwrap(), parse_uuid(OS).unwrap());
    let old = served(&mut d, locker);
    let new = if locker { b[16..].to_vec() } else { b.clone() };
    if cut == Cut::BeforeIntent {
        return (old, new);
    }
    d.answer(&w, &b).unwrap(); // intent + .next (+ reply handed to the kernel: nothing more on disk)
    let ep = d.store.epoch.as_mut().unwrap();
    match cut {
        Cut::AfterIntent => {
            // .next not durable yet: only its temporary file may exist
            fs::rename(dir.join(format!("{file}.next")), dir.join(format!(".{file}.next.tmp"))).unwrap();
        }
        Cut::AfterNext => {}
        Cut::AfterPrev => assert!(ep.commit_steps(STEP_PREV).unwrap().is_none()),
        Cut::AfterSwitch => assert!(ep.commit_steps(STEP_SWITCH).unwrap().is_none()),
        Cut::AfterSuper => assert!(ep.commit_steps(STEP_SUPER).unwrap().is_none()),
        Cut::AfterAcked => assert!(d.commit().unwrap().is_some()),
        Cut::BeforeIntent => unreachable!(),
    }
    (old, new)
}

fn last_phase(dir: &Path) -> Phase {
    let j = fs::read_to_string(dir.join("journal")).unwrap();
    epoch::Rec::parse(j.lines().last().unwrap()).unwrap().phase
}

#[test]
fn cut_at_every_step_then_restart() {
    for locker in [false, true] {
        for cut in CUTS {
            let tag = format!("cut-{}-{cut:?}", if locker { "l" } else { "m" });
            let dir = small_epoch(&tag);
            let (_, _, file) = save_of(locker);
            let vault = dir.join(format!("locker_{}.bin", hexs(&U)));
            let (old, new) = cut_at(&dir, locker, cut);
            // restart
            let mut d = Daemon::new(Store::load(&dir).unwrap(), parse_uuid(OS).unwrap());
            let unresolved = d.store.epoch.as_ref().unwrap().unresolved.clone();
            epoch::inspect(&dir).unwrap().ok.unwrap();
            let two_candidates = matches!(cut, Cut::AfterNext | Cut::AfterPrev | Cut::AfterSwitch | Cut::AfterSuper);
            assert_eq!(unresolved.is_some(), two_candidates, "{tag}");
            assert!(!names(&dir).iter().any(|n| n.ends_with(".tmp")), "{tag}");
            match cut {
                Cut::AfterAcked => {
                    assert_eq!(served(&mut d, locker), new, "{tag}");
                    assert_eq!(locker, dir.join(format!("prev/locker_{}.bin", hexs(&U))).exists(), "{tag}");
                    assert!(!vault.exists() || !locker, "{tag}");
                }
                _ => {
                    // the OLD content is served (only path seen on hardware), vault locker back in place
                    assert_eq!(served(&mut d, locker), old, "{tag}");
                    assert!(vault.exists(), "{tag}");
                }
            }
            if cut == Cut::AfterIntent {
                assert_eq!(last_phase(&dir), Phase::Aborted, "{tag}");
            }
            if two_candidates {
                // the new content is kept, the choice is noted; a 2nd start with nothing resolved = STOP
                let next = fs::read(dir.join(format!("{file}.next"))).unwrap();
                assert_eq!(sha(&next), unresolved.unwrap().after, "{tag}");
                let rec = fs::read_to_string(dir.join("recovery")).unwrap();
                assert!(rec.starts_with("rank=1 tried=old file="), "{tag}: {rec}");
                drop(d);
                let e = Store::load(&dir).unwrap_err().to_string();
                assert!(e.contains("already served") && e.contains("Human decision"), "{tag}: {e}");
                // remove the recovery note (as a human would after deciding to retry old) and go on: the next SAVE
                // of the SEP resolves SAVE 1 as "old", drops its candidate, and is itself switched normally
                fs::remove_file(dir.join("recovery")).unwrap();
                let mut d = Daemon::new(Store::load(&dir).unwrap(), parse_uuid(OS).unwrap());
                let m1 = vec![0x77; 1138];
                d.answer(&rq(0x1b, OP_SAVE_XART, 0x72, 0xbd87_0004), &m1).unwrap();
                d.commit().unwrap().unwrap();
                assert!(!dir.join(format!("{file}.next")).exists(), "{tag}");
                let phases: Vec<_> = fs::read_to_string(dir.join("journal"))
                    .unwrap()
                    .lines()
                    .map(|l| epoch::Rec::parse(l).unwrap())
                    .filter(|r| r.rank > 0)
                    .map(|r| (r.rank, r.phase))
                    .collect();
                assert_eq!(phases, [(1, Phase::Intent), (1, Phase::Old), (2, Phase::Intent), (2, Phase::Acked)], "{tag}");
                assert_eq!(served(&mut d, locker), old, "{tag}");
                let rep = epoch::inspect(&dir).unwrap();
                rep.ok.unwrap();
                assert_eq!((rep.rank, rep.generation), (2, 1), "{tag}");
                drop(d);
                assert_eq!(Store::load(&dir).unwrap().masters[&1], m1, "{tag}");
            }
            let _ = fs::remove_dir_all(dir.parent().unwrap());
        }
    }
}

/// A store whose files do not match the journal is refused (restored old copy, extra file, missing file, tampered
/// journal), and so is a second SAVE while the first one is not switched.
#[test]
fn integrity_fail_closed() {
    let dir = small_epoch("integ");
    let mut d = Daemon::new(Store::load(&dir).unwrap(), parse_uuid(OS).unwrap());
    let (w, b, _) = save_of(false);
    d.answer(&w, &b).unwrap();
    assert!(d.answer(&w, &b).unwrap_err().contains("not switched"));
    d.commit().unwrap().unwrap();
    drop(d);
    Store::load(&dir).unwrap();
    // one file put back from prev/ (single-file rollback)
    let cur = fs::read(dir.join("master_2.bin")).unwrap();
    fs::copy(dir.join("prev/master_2.bin"), dir.join("master_2.bin")).unwrap();
    assert!(Store::load(&dir).is_err());
    assert!(epoch::inspect(&dir).unwrap().ok.is_err());
    fs::write(dir.join("master_2.bin"), &cur).unwrap();
    Store::load(&dir).unwrap();
    // extra served file
    fs::write(dir.join("locker_00000000000000000000000000000000.bin"), [0u8; 8]).unwrap();
    assert!(Store::load(&dir).is_err());
    fs::remove_file(dir.join("locker_00000000000000000000000000000000.bin")).unwrap();
    // missing file
    fs::rename(dir.join("os_uuid"), dir.join("os_uuid.x")).unwrap();
    assert!(Store::load(&dir).is_err());
    fs::rename(dir.join("os_uuid.x"), dir.join("os_uuid")).unwrap();
    // journal: an acked line without its intent
    let j = fs::read_to_string(dir.join("journal")).unwrap();
    let bad: String = j.lines().filter(|l| !l.contains("phase=intent")).map(|l| format!("{l}\n")).collect();
    fs::write(dir.join("journal"), bad).unwrap();
    assert!(Store::load(&dir).is_err());
    fs::write(dir.join("journal"), j).unwrap();
    Store::load(&dir).unwrap();
    // budget unchanged (48 per process) in the epoch store too
    let mut d = Daemon::new(Store::load(&dir).unwrap(), parse_uuid(OS).unwrap());
    d.nsave = MAX_SAVES;
    assert!(d.answer(&w, &b).unwrap_err().contains("budget"));
    let _ = fs::remove_dir_all(dir.parent().unwrap());
}

#[test]
fn hrlb_current_and_previous() {
    let dir = tmpdir("hrlb");
    epoch::put_hrlb(&dir, &[1; 105]).unwrap();
    assert!(!dir.join(epoch::HRLB_PREV).exists());
    epoch::put_hrlb(&dir, &[2; 105]).unwrap();
    epoch::put_hrlb(&dir, &[3; 105]).unwrap();
    assert_eq!(fs::read(dir.join(epoch::HRLB)).unwrap(), vec![3; 105]);
    assert_eq!(fs::read(dir.join(epoch::HRLB_PREV)).unwrap(), vec![2; 105]);
    let _ = fs::remove_dir_all(&dir);
}

/// Fake sealed `store-linux-*` with the files the mk28 script leaves.
fn fake_store_linux(dir: &Path, sealed: bool) {
    let files: [(&str, Vec<u8>); 7] = [
        ("master_1.bin", vec![1; 1138]),
        ("master_2.bin", vec![2; 857]),
        ("locker_c1de4b219dde7ad3bfd028ff7741809a.bin", vec![3; 105]),
        ("locker_save_e01e3b5e2c38f5960968a4d52ae2b22b.bin", vec![4; 127]),
        ("os_uuid", OS.as_bytes().to_vec()),
        ("biolockout_after.bin", vec![6; 105]),
        ("biolockout_served.bin", vec![7; 105]),
    ];
    let mut sums = String::new();
    for (n, b) in &files {
        fs::write(dir.join(n), b).unwrap();
        sums.push_str(&format!("{}  {n}\n", sha(b)));
    }
    fs::write(dir.join("locker_e01e3b5e2c38f5960968a4d52ae2b22b.bin.avant-save"), [8; 111]).unwrap();
    fs::write(dir.join("sepd.log"), "log\n").unwrap();
    fs::write(dir.join("SHA256SUMS"), sums).unwrap();
    let seal = if sealed { "scellé : 2026-12-20T02:45:00+01:00\n" } else { "" };
    fs::write(dir.join("PROVENANCE.txt"), format!("store de travail mk28\n{seal}")).unwrap();
}

fn print(dir: &Path) -> BTreeMap<String, String> {
    fs::read_dir(dir).unwrap().map(|e| e.unwrap()).map(|e| (e.file_name().to_string_lossy().into_owned(), sha(&fs::read(e.path()).unwrap()))).collect()
}

#[test]
fn init_from_store_linux() {
    let (src, root) = (tmpdir("init-src"), tmpdir("init"));
    fake_store_linux(&src, true);
    let before = print(&src);
    let to = root.join("epoch");
    let rep = epoch::init(&src, &to).unwrap();
    assert_eq!(print(&src), before, "source must stay untouched");
    rep.ok.unwrap();
    assert_eq!((rep.rank, rep.generation, rep.files), (0, 0, 5));
    let want: BTreeSet<String> = [
        "master_1.bin",
        "master_2.bin",
        "locker_c1de4b219dde7ad3bfd028ff7741809a.bin",
        "locker_save_e01e3b5e2c38f5960968a4d52ae2b22b.bin",
        "os_uuid",
        "hrlb.bin",
        "hrlb.prev.bin",
        "journal",
        "prev",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert_eq!(names(&to), want);
    assert_eq!(fs::read(to.join("hrlb.bin")).unwrap(), vec![6; 105]);
    assert_eq!(fs::read(to.join("hrlb.prev.bin")).unwrap(), vec![7; 105]);
    // the new store loads and serves what the source served
    let a = Store::load(&src).unwrap();
    let b = Store::load(&to).unwrap();
    assert_eq!((a.masters, a.lockers, a.saved), (b.masters, b.lockers, b.saved));
    assert!(a.epoch.is_none() && b.epoch.is_some());
    // manifest = the formula of sep-touchid-boot.sh (`manifest()`), when the shell tools are there
    let sh = std::process::Command::new("sh")
        .arg("-c")
        .arg("cd \"$1\" && find . -maxdepth 1 -type f \\( -name 'master_*.bin' -o -name 'locker_*.bin' \\) -printf '%f\\n' | LC_ALL=C sort | xargs -r sha256sum -- | sha256sum | cut -d' ' -f1")
        .arg("sh")
        .arg(&to)
        .output();
    if let Some(o) = sh.ok().filter(|o| o.status.success()) {
        assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), epoch::manifest(&to).unwrap());
    }
    // refusals: target not empty, source not sealed, source modified after its SHA256SUMS
    assert!(epoch::init(&src, &to).unwrap_err().contains("not empty"));
    let (s2, s3) = (tmpdir("init-unsealed"), tmpdir("init-modified"));
    fake_store_linux(&s2, false);
    assert!(epoch::init(&s2, &root.join("e2")).unwrap_err().contains("scellé"));
    fake_store_linux(&s3, true);
    fs::write(s3.join("master_1.bin"), [9; 1138]).unwrap();
    assert!(epoch::init(&s3, &root.join("e3")).unwrap_err().contains("SHA256SUMS"));
    for d in [src, root, s2, s3] {
        let _ = fs::remove_dir_all(d);
    }
}
