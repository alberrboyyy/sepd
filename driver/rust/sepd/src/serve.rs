//! mk30 — the client side of `sepd serve` (`docs/sepd_serve.md`): socket protocol, persistent refusal counter, and
//! the client used by `sepctl`. No SEP, no sensor here (those are `sbiod::serve`, driven by `main.rs`).
//!
//! Socket `/run/sepd/sock` (dir root 0755, socket root:root 0660), one request per connection, JSON lines:
//!   → {"op":"verify","timeout_ms":10000}
//!   ← {"ev":"armed"}            only if the sensor armed (absent for an immediate `locked` / `unavailable`)
//!   ← {"result":"match"|"no_match"|"retry"|"timeout"|"unavailable"|"locked"}
//! One request at a time: the server is sequential, a 2nd client waits in the listen backlog until the 1st is done.
//! The client closing its socket during the wait = cancellation (`sbiod::serve::verify`, never a refusal). A client
//! must therefore NOT `shutdown(SHUT_WR)` after its request (it would read as a cancellation).
use crate::write_atomic;
use sbiod::serve::{Event, Failures, Outcome};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

pub const SOCK_DIR: &str = "/run/sepd";
pub const SOCK: &str = "/run/sepd/sock";
pub const TIMEOUT_DEFAULT_MS: u64 = 10_000;
pub const TIMEOUT_MIN_MS: u64 = 1_000;
pub const TIMEOUT_MAX_MS: u64 = 60_000;
/// Max length of a request line.
pub const LINE_MAX: usize = 1024;
/// How long the server waits for the request line of an accepted connection.
pub const REQ_READ_MS: u64 = 2_000;
/// `sepctl`: margin added to `timeout_ms` for each reply line (tail of the pass, sensor rest, another request ahead).
pub const CLIENT_MARGIN_MS: u64 = 30_000;
/// File of the persistent refusal counter in the epoch store (not a served file: outside the journal).
pub const FAILURES: &str = "failures";

/// A parsed request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    /// Already clamped to `TIMEOUT_MIN_MS..=TIMEOUT_MAX_MS` (absent = `TIMEOUT_DEFAULT_MS`).
    pub timeout_ms: u64,
}

/// Flat JSON object of strings and unsigned integers (the only shapes of this protocol). Unknown keys are ignored.
fn parse_flat(line: &str) -> Result<Vec<(String, String, bool)>, String> {
    let t = line.trim();
    let body = t.strip_prefix('{').and_then(|r| r.strip_suffix('}')).ok_or("not a JSON object")?;
    if body.contains(['{', '}', '[', ']', '\\']) {
        return Err("nested values and escapes are not accepted".into());
    }
    let mut out = Vec::new();
    if body.trim().is_empty() {
        return Ok(out);
    }
    for kv in body.split(',') {
        let (k, v) = kv.split_once(':').ok_or("member without ':'")?;
        let k = k.trim().strip_prefix('"').and_then(|r| r.strip_suffix('"')).ok_or("key not a string")?;
        let v = v.trim();
        let v = if let Some(s) = v.strip_prefix('"') {
            (s.strip_suffix('"').ok_or("unterminated string")?.to_string(), true)
        } else if !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()) {
            (v.to_string(), false)
        } else {
            return Err(format!("value of {k:?}: string or unsigned integer expected"));
        };
        out.push((k.to_string(), v.0, v.1));
    }
    Ok(out)
}

pub fn parse_request(line: &str) -> Result<Request, String> {
    let kv = parse_flat(line)?;
    let get = |k: &str| kv.iter().find(|(a, _, _)| a == k).map(|(_, v, _)| v.as_str());
    if kv.iter().any(|(k, _, is_str)| (k == "op") != *is_str && (k == "op" || k == "timeout_ms")) {
        return Err("op must be a string, timeout_ms an unsigned integer".into());
    }
    match get("op") {
        Some("verify") => {}
        Some(o) => return Err(format!("unknown op {o:?}")),
        None => return Err("no op".into()),
    }
    let t = match get("timeout_ms") {
        None => TIMEOUT_DEFAULT_MS,
        Some(v) => v.parse::<u64>().map_err(|_| "timeout_ms: unsigned integer expected")?,
    };
    Ok(Request { timeout_ms: t.clamp(TIMEOUT_MIN_MS, TIMEOUT_MAX_MS) })
}

/// The line sent for an event (without the newline).
pub fn event_line(e: Event) -> String {
    match e {
        Event::Armed => r#"{"ev":"armed"}"#.to_string(),
        Event::Result(o) => format!(r#"{{"result":"{}"}}"#, o.as_str()),
    }
}

pub fn outcome_from_str(s: &str) -> Option<Outcome> {
    [Outcome::Match, Outcome::NoMatch, Outcome::Retry, Outcome::Timeout, Outcome::Unavailable, Outcome::Locked]
        .into_iter()
        .find(|o| o.as_str() == s)
}

/// A reply line read by the client.
pub fn parse_reply(line: &str) -> Result<Event, String> {
    let kv = parse_flat(line)?;
    let get = |k: &str| kv.iter().find(|(a, _, _)| a == k).map(|(_, v, _)| v.as_str());
    if let Some(r) = get("result") {
        return outcome_from_str(r).map(Event::Result).ok_or_else(|| format!("unknown result {r:?}"));
    }
    match get("ev") {
        Some("armed") => Ok(Event::Armed),
        Some(e) => Err(format!("unknown event {e:?}")),
        None => Err("neither result nor ev".into()),
    }
}

/// Exit code of `sepctl verify`: 0 = match, a distinct non-zero code for every other case.
pub const EXIT_NO_MATCH: i32 = 1;
pub const EXIT_RETRY: i32 = 2;
pub const EXIT_TIMEOUT: i32 = 3;
pub const EXIT_UNAVAILABLE: i32 = 4;
pub const EXIT_LOCKED: i32 = 5;
/// sepd unreachable, or a reply that does not follow the protocol, or no reply in time.
pub const EXIT_NO_SEPD: i32 = 6;
pub const EXIT_USAGE: i32 = 64;

pub const fn exit_code(o: Outcome) -> i32 {
    match o {
        Outcome::Match => 0,
        Outcome::NoMatch => EXIT_NO_MATCH,
        Outcome::Retry => EXIT_RETRY,
        Outcome::Timeout => EXIT_TIMEOUT,
        Outcome::Unavailable => EXIT_UNAVAILABLE,
        Outcome::Locked => EXIT_LOCKED,
    }
}

// ---- persistent refusal counter (`failures`: `refus=N grant=G`, atomic write + fsync) --------------------------------

pub fn failures_line(f: &Failures) -> String {
    format!("refus={} grant={}\n", f.refus, f.grant)
}

pub fn parse_failures(s: &str) -> Result<Failures, String> {
    let mut f = Failures::default();
    let mut seen = (false, false);
    for w in s.split_whitespace() {
        match w.split_once('=') {
            Some(("refus", v)) => {
                f.refus = v.parse().map_err(|_| format!("failures: refus={v:?}"))?;
                seen.0 = true;
            }
            Some(("grant", v)) => {
                f.grant = v.parse().map_err(|_| format!("failures: grant={v:?}"))?;
                seen.1 = true;
            }
            _ => return Err(format!("failures: unexpected {w:?}")),
        }
    }
    if !(seen.0 && seen.1) || f.grant > 1 {
        return Err(format!("failures: bad content {:?}", s.trim()));
    }
    Ok(f)
}

/// Absent file = 0 refusals (first start). Unreadable or malformed = error (the caller refuses to serve).
pub fn load_failures(dir: &Path) -> Result<Failures, String> {
    match std::fs::read_to_string(dir.join(FAILURES)) {
        Ok(s) => parse_failures(&s),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Failures::default()),
        Err(e) => Err(format!("{}: {e}", dir.join(FAILURES).display())),
    }
}

pub fn save_failures(dir: &Path, f: &Failures) -> Result<(), String> {
    write_atomic(dir, FAILURES, failures_line(f).as_bytes()).map_err(|e| format!("{}: {e}", dir.join(FAILURES).display()))
}

/// `sepd reset-failures DIR`: grants ONE attempt past the lock. Refused at `SERVE_HARD_REFUS` (a refusal more would
/// be the 5th). Takes effect at the next start of `sepd serve` (the running one keeps its counter in memory).
pub fn reset_failures(dir: &Path) -> Result<String, String> {
    let f = load_failures(dir)?;
    if f.refus >= sbiod::serve::SERVE_HARD_REFUS {
        return Err(format!(
            "{} refus d'affilée : une tentative de plus pourrait être le 5e refus (verrouillage biométrique du SEP). Refusé.",
            f.refus
        ));
    }
    if f.refus < sbiod::serve::SERVE_MAX_REFUS {
        return Ok(format!("{} refus d'affilée : pas verrouillé, rien à faire", f.refus));
    }
    let g = Failures { refus: f.refus, grant: 1 };
    save_failures(dir, &g)?;
    Ok(format!("UNE tentative autorisée ({} refus d'affilée) au prochain démarrage de sepd serve", g.refus))
}

/// The request handler: (timeout_ms, event sink, cancel probe) -> outcome.
pub type VerifyFn<'a> = dyn FnMut(u64, &mut dyn FnMut(Event), &mut dyn FnMut() -> bool) -> Outcome + 'a;

// ---- server side of one connection -----------------------------------------------------------------------------

/// True when the peer has closed its end (EOF) or the socket is broken. Extra bytes from the peer are ignored.
pub fn peer_gone(s: &UnixStream) -> bool {
    use std::os::fd::AsRawFd;
    extern "C" {
        fn recv(fd: i32, buf: *mut u8, len: usize, flags: i32) -> isize;
    }
    const MSG_PEEK: i32 = 0x02;
    const MSG_DONTWAIT: i32 = 0x40;
    let mut b = [0u8; 1];
    // SAFETY: `b` is a valid 1-byte buffer for the duration of the call; the fd is owned by `s`, alive here.
    let r = unsafe { recv(s.as_raw_fd(), b.as_mut_ptr(), 1, MSG_PEEK | MSG_DONTWAIT) };
    match r {
        0 => true,
        n if n > 0 => false,
        _ => !matches!(std::io::Error::last_os_error().kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted),
    }
}

/// Reads the request line of `s`, then runs `verify(timeout_ms, ev, cancel)`; every event is written as one line
/// (write errors ignored: the client may be gone). A bad request gets `unavailable` and `verify` is not called.
pub fn handle_conn(
    s: UnixStream,
    log: &mut dyn FnMut(&str),
    verify: &mut VerifyFn,
) {
    let _ = s.set_read_timeout(Some(Duration::from_millis(REQ_READ_MS)));
    let _ = s.set_write_timeout(Some(Duration::from_millis(REQ_READ_MS)));
    let mut w = match s.try_clone() {
        Ok(w) => w,
        Err(e) => return log(&format!("socket : {e}")),
    };
    let mut line = String::new();
    let r = BufReader::new((&s).take(LINE_MAX as u64)).read_line(&mut line);
    let mut send = |e: Event| {
        let _ = w.write_all(format!("{}\n", event_line(e)).as_bytes()).and_then(|()| w.flush());
    };
    let req = match r {
        Ok(_) if line.ends_with('\n') => parse_request(&line),
        Ok(_) => Err("request line missing or longer than 1024 bytes".into()),
        Err(e) => Err(format!("read: {e}")),
    };
    match req {
        Ok(q) => {
            log(&format!("demande verify timeout_ms={}", q.timeout_ms));
            let o = verify(q.timeout_ms, &mut send, &mut || peer_gone(&s));
            log(&format!("demande verify → {}", o.as_str()));
        }
        Err(e) => {
            log(&format!("demande refusée ({e}) → unavailable"));
            send(Event::Result(Outcome::Unavailable));
        }
    }
}

// ---- client (`sepctl`) -----------------------------------------------------------------------------------------

/// Sends one verify to the socket `path`, calls `on_armed` at `{"ev":"armed"}`, returns the result. Each reply line
/// must come within `timeout_ms + CLIENT_MARGIN_MS` (bounded even if sepd hangs). Never reads stdin.
pub fn client_verify(path: &Path, timeout_ms: u64, on_armed: &mut dyn FnMut()) -> Result<Outcome, String> {
    let s = UnixStream::connect(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let wait = Duration::from_millis(timeout_ms.saturating_add(CLIENT_MARGIN_MS));
    s.set_read_timeout(Some(wait)).map_err(|e| e.to_string())?;
    s.set_write_timeout(Some(Duration::from_millis(REQ_READ_MS))).map_err(|e| e.to_string())?;
    (&s).write_all(format!("{{\"op\":\"verify\",\"timeout_ms\":{timeout_ms}}}\n").as_bytes()).map_err(|e| format!("write: {e}"))?;
    let mut r = BufReader::new((&s).take(16 * LINE_MAX as u64));
    let mut armed = false;
    loop {
        let mut line = String::new();
        match r.read_line(&mut line) {
            Ok(0) => return Err("sepd closed the connection without a result".into()),
            Ok(_) => {}
            Err(e) => return Err(format!("read: {e}")),
        }
        match parse_reply(&line)? {
            Event::Armed if !armed => {
                armed = true;
                on_armed();
            }
            Event::Armed => return Err("armed twice".into()),
            Event::Result(o) => return Ok(o),
        }
    }
}
