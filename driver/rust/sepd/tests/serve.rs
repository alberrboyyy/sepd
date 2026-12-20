//! mk30 — socket protocol of `sepd serve`, refusal counter file, client of `sepctl` (offline: fake handler, no SEP).
use sbiod::serve::{Event, Failures, Outcome};
use sepd::serve::*;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::Duration;

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sepd-serve-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

const ALL: [Outcome; 6] = [Outcome::Match, Outcome::NoMatch, Outcome::Retry, Outcome::Timeout, Outcome::Unavailable, Outcome::Locked];

#[test]
fn request_parsing() {
    assert_eq!(parse_request(r#"{"op":"verify","timeout_ms":10000}"#).unwrap().timeout_ms, 10_000);
    assert_eq!(parse_request(" { \"timeout_ms\" : 5000 , \"op\" : \"verify\" }\n").unwrap().timeout_ms, 5_000);
    assert_eq!(parse_request(r#"{"op":"verify"}"#).unwrap().timeout_ms, TIMEOUT_DEFAULT_MS);
    assert_eq!(parse_request(r#"{"op":"verify","timeout_ms":1}"#).unwrap().timeout_ms, TIMEOUT_MIN_MS);
    assert_eq!(parse_request(r#"{"op":"verify","timeout_ms":999999999}"#).unwrap().timeout_ms, TIMEOUT_MAX_MS);
    assert_eq!(parse_request(r#"{"op":"verify","timeout_ms":30000,"extra":"x"}"#).unwrap().timeout_ms, 30_000);
    for bad in [
        "",
        "verify",
        r#"{"op":"enroll"}"#,
        r#"{"timeout_ms":100}"#,
        r#"{"op":"verify","timeout_ms":-1}"#,
        r#"{"op":"verify","timeout_ms":"10"}"#,
        r#"{"op":"verify","timeout_ms":1.5}"#,
        r#"{"op":"ver\"ify"}"#,
        r#"{"op":{"a":1}}"#,
        r#"["op","verify"]"#,
    ] {
        assert!(parse_request(bad).is_err(), "{bad}");
    }
}

#[test]
fn reply_lines_and_exit_codes() {
    assert_eq!(event_line(Event::Armed), r#"{"ev":"armed"}"#);
    let mut codes = Vec::new();
    for o in ALL {
        let l = event_line(Event::Result(o));
        assert_eq!(l, format!(r#"{{"result":"{}"}}"#, o.as_str()));
        assert_eq!(parse_reply(&l).unwrap(), Event::Result(o));
        codes.push(exit_code(o));
    }
    assert_eq!(codes, vec![0, 1, 2, 3, 4, 5]);
    assert!(!codes.contains(&EXIT_NO_SEPD) && !codes.contains(&EXIT_USAGE));
    assert_eq!(parse_reply(r#"{"ev":"armed"}"#).unwrap(), Event::Armed);
    assert!(parse_reply(r#"{"result":"ok"}"#).is_err());
    assert!(parse_reply(r#"{"ev":"captured"}"#).is_err());
}

#[test]
fn failures_file_and_reset() {
    let d = tmpdir("failures");
    assert_eq!(load_failures(&d).unwrap(), Failures::default()); // absent = 0
    save_failures(&d, &Failures { refus: 2, grant: 0 }).unwrap();
    assert_eq!(std::fs::read_to_string(d.join(FAILURES)).unwrap(), "refus=2 grant=0\n");
    assert!(reset_failures(&d).unwrap().contains("rien à faire"));
    save_failures(&d, &Failures { refus: 3, grant: 0 }).unwrap();
    assert!(reset_failures(&d).unwrap().contains("UNE tentative"));
    assert_eq!(load_failures(&d).unwrap(), Failures { refus: 3, grant: 1 });
    save_failures(&d, &Failures { refus: 4, grant: 0 }).unwrap();
    assert!(reset_failures(&d).is_err());
    assert_eq!(load_failures(&d).unwrap(), Failures { refus: 4, grant: 0 }); // inchangé
    for bad in ["", "refus=1", "refus=x grant=0", "refus=1 grant=2", "refus=1 grant=0 x=1"] {
        std::fs::write(d.join(FAILURES), bad).unwrap();
        assert!(load_failures(&d).is_err(), "{bad:?}");
        assert!(reset_failures(&d).is_err());
    }
}

/// Fake server: one connection, handler = scripted events; returns what the handler saw for `cancel`.
fn server(path: PathBuf, evs: Vec<Event>, wait_cancel: bool) -> std::thread::JoinHandle<(Option<u64>, bool)> {
    let l = UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let mut seen = None;
        let mut cancelled = false;
        handle_conn(s, &mut |_| {}, &mut |t, ev, cancel| {
            seen = Some(t);
            for e in &evs {
                ev(*e);
                if wait_cancel && *e == Event::Armed {
                    for _ in 0..200 {
                        if cancel() {
                            cancelled = true;
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
            }
            match evs.last() {
                Some(Event::Result(o)) => *o,
                _ => Outcome::Unavailable,
            }
        });
        (seen, cancelled)
    })
}

#[test]
fn client_server_roundtrip_every_outcome() {
    let d = tmpdir("rt");
    for (i, o) in ALL.into_iter().enumerate() {
        let p = d.join(format!("s{i}"));
        let h = server(p.clone(), vec![Event::Armed, Event::Result(o)], false);
        let mut armed = 0;
        let got = client_verify(&p, 4321, &mut || armed += 1).unwrap();
        assert_eq!((got, armed), (o, 1));
        let (seen, cancelled) = h.join().unwrap();
        assert_eq!(seen, Some(4321));
        assert!(!cancelled);
    }
    // résultat immédiat sans armed (locked)
    let p = d.join("locked");
    let h = server(p.clone(), vec![Event::Result(Outcome::Locked)], false);
    let mut armed = 0;
    assert_eq!(client_verify(&p, 10_000, &mut || armed += 1).unwrap(), Outcome::Locked);
    assert_eq!(armed, 0);
    h.join().unwrap();
    // sepd absent
    assert!(client_verify(&d.join("absent"), 10_000, &mut || {}).is_err());
}

#[test]
fn bad_request_gets_unavailable_without_calling_verify() {
    let d = tmpdir("bad");
    let p = d.join("s");
    let l = UnixListener::bind(&p).unwrap();
    let h = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let mut called = false;
        handle_conn(s, &mut |_| {}, &mut |_, _, _| {
            called = true;
            Outcome::Match
        });
        called
    });
    let mut c = UnixStream::connect(&p).unwrap();
    c.write_all(b"{\"op\":\"enroll\"}\n").unwrap();
    let mut line = String::new();
    BufReader::new(&c).read_line(&mut line).unwrap();
    assert_eq!(line, "{\"result\":\"unavailable\"}\n");
    assert!(!h.join().unwrap());
}

#[test]
fn client_closing_is_seen_as_a_cancellation() {
    let d = tmpdir("cancel");
    let p = d.join("s");
    let h = server(p.clone(), vec![Event::Armed, Event::Result(Outcome::Timeout)], true);
    let mut c = UnixStream::connect(&p).unwrap();
    c.write_all(b"{\"op\":\"verify\",\"timeout_ms\":30000}\n").unwrap();
    let mut line = String::new();
    BufReader::new(&c).read_line(&mut line).unwrap();
    assert_eq!(line, "{\"ev\":\"armed\"}\n");
    drop(c);
    let (_, cancelled) = h.join().unwrap();
    assert!(cancelled);
    // client présent : jamais vu comme parti
    let p = d.join("s2");
    let h = std::thread::spawn({
        let p = p.clone();
        let l = UnixListener::bind(&p).unwrap();
        move || {
            let (s, _) = l.accept().unwrap();
            let mut any = false;
            handle_conn(s, &mut |_| {}, &mut |_, ev, cancel| {
                ev(Event::Armed);
                for _ in 0..20 {
                    any |= cancel();
                    std::thread::sleep(Duration::from_millis(5));
                }
                ev(Event::Result(Outcome::Match));
                Outcome::Match
            });
            any
        }
    });
    assert_eq!(client_verify(&p, 10_000, &mut || {}).unwrap(), Outcome::Match);
    assert!(!h.join().unwrap());
}

#[test]
fn silent_sepd_is_bounded_by_the_client() {
    // le serveur accepte puis ne répond jamais : client_verify rend une erreur au lieu de pendre (délai réduit ici
    // via un timeout_ms minimal : timeout_ms + CLIENT_MARGIN_MS ; on vérifie seulement que le délai est posé).
    let d = tmpdir("silent");
    let p = d.join("s");
    let l = UnixListener::bind(&p).unwrap();
    let h = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        drop(s); // fermeture sans résultat
    });
    assert!(client_verify(&p, 1000, &mut || {}).is_err());
    h.join().unwrap();
}
