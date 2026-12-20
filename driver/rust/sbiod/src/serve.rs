//! mk30 — the sbio side of `sepd serve` (`docs/sepd_serve.md`): ONE init per boot (sensor session, patch, params,
//! calibration, 2nd pass, the two catacomb imports, the 0x71), then one match pass per `verify` request.
//!
//! A request: lockState / refusal / pass-cap checks (nothing sent), sensor armed (`0x40`, event `Armed`), wait for the
//! finger (no finger = `Timeout`, sensor stopped with `0x30`, NOTHING sent to the SEP), then the mk29 pass `0x23 0x06
//! 0x65 0x07`: refused image → `0x22` (macOS retry) and `Retry`, no `0x09`; usable image → `0x28 0x09`, result sent to
//! the client at once, then the macOS tail (`0x1f 0x22 [0x0b] 0x70 [0x21]`, HRLB kept) and the sensor back to rest
//! (`0x41`). Any error = the session is dead: every later request gets `Unavailable` (no relaunch).
//! Secret red line: the 0x09 reply is logged as uid + length + sha256/8 only (`pass_to_verdict(.., redact09 = true)`).
use crate::*;

/// Consecutive refusals after which `sepd` answers `Locked` (the SEP locks biometrics at 5). The counter is
/// PERSISTENT (`sepd` keeps it in the store): a reboot never resets it, only a match does.
pub const SERVE_MAX_REFUS: u32 = 3;
/// Absolute ceiling: with `refus` at this value nothing is ever tried again, even after `sepd reset-failures` (one more
/// refusal would be the 5th, which locks the SEP). Only a 0x09 that matches resets the counter.
pub const SERVE_HARD_REFUS: u32 = SERVE_MAX_REFUS + 1;

/// Persistent refusal counter (`sepd`: file `failures` of the store, atomic write + fsync).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Failures {
    /// Consecutive refusals (an attempt in flight at a crash counts: it is written BEFORE the 0x23).
    pub refus: u32,
    /// `sepd reset-failures` granted ONE more attempt past `SERVE_MAX_REFUS` (consumed by the next 0x23).
    pub grant: u32,
}

impl Failures {
    /// Why no attempt may be made, or None.
    pub fn locked(&self) -> Option<String> {
        if self.refus >= SERVE_HARD_REFUS {
            return Some(format!("{} refus d'affilée : un de plus verrouillerait le SEP (5) ; aucune tentative possible", self.refus));
        }
        if self.refus >= SERVE_MAX_REFUS && self.grant == 0 {
            return Some(format!("{} refus d'affilée ; `sepd reset-failures` (root) autorise UNE tentative", self.refus));
        }
        None
    }
}

/// Result of one request (the `result` field of the socket protocol).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Match,
    NoMatch,
    Retry,
    Timeout,
    Unavailable,
    Locked,
}

impl Outcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Outcome::Match => "match",
            Outcome::NoMatch => "no_match",
            Outcome::Retry => "retry",
            Outcome::Timeout => "timeout",
            Outcome::Unavailable => "unavailable",
            Outcome::Locked => "locked",
        }
    }
}

/// What `verify` reports while it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// The sensor is scanning: the client may prompt for the finger.
    Armed,
    /// The result (exactly once per request).
    Result(Outcome),
}

/// Durable writer of the refusal counter.
pub type SaveFn = dyn FnMut(&Failures) -> Result<(), String>;

/// State of the service session (one per boot).
pub struct Serve {
    pub variant: sbio_gate::MatchVariant,
    /// Passes the kernel admits (`match_passes`); a retry counts as a pass.
    pub max_passes: u32,
    /// `0x23` sent so far.
    pub started: u32,
    /// Persistent refusal counter (loaded at start, written through `save` at every change).
    pub fail: Failures,
    /// Durable write of `fail` (Err = the session dies, nothing is sent).
    pub save: Box<SaveFn>,
    /// Some = the session is dead (reason logged once); every request gets `Unavailable`.
    pub dead: Option<String>,
}

impl Serve {
    pub fn new(variant: sbio_gate::MatchVariant, max_passes: u32, fail: Failures, save: Box<SaveFn>) -> Self {
        Serve { variant, max_passes, started: 0, fail, save, dead: None }
    }

    /// Writes `f` durably, then adopts it. Err = session dead.
    fn put(&mut self, f: Failures) -> Result<(), String> {
        if let Err(e) = (self.save)(&f) {
            let e = format!("compteur de refus NON écrit ({e})");
            self.dead.get_or_insert(e.clone());
            return Err(e);
        }
        self.fail = f;
        Ok(())
    }
}

/// The init of mk29 up to the 0x71 included (no match pass). Err = reason; the caller then answers `Unavailable`.
pub fn init<S: Sensor>(sep: &mut dyn Sep, m: &mut Mesa<'_, S>, calib: &[u8], imports: &[Vec<u8>], biolockout: &[u8]) -> Result<(), String> {
    check_calib(calib)?;
    sbio_gate::check_biolockout_record(biolockout).map_err(|e| format!("biolockout : enregistrement HRLB refusé avant envoi ({e})"))?;
    let p = session(sep, m, Some(calib))?;
    let loaded = push_patch(m, &p).map_err(|e| format!("push : {e}"))?;
    if !matches!(loaded, Verdict::Loaded { .. }) {
        return Err(format!("patch : {}", loaded.line()));
    }
    (m.log)(&loaded.line());
    let s1 = params(sep, m, Some(calib)).map_err(|e| format!("paramètres : {e}"))?;
    let v = calibrate(sep, m.log, calib).map_err(|e| format!("calibration : {e}"))?;
    if v != (Verdict::Calibrated { info_ref: true }) {
        return Err(format!("calibration : {}", v.line()));
    }
    (m.log)(&v.line());
    let v = pass2(sep, m, calib, &s1).map_err(|e| format!("2e passe : {e}"))?;
    if v != (Verdict::Pass2Done { info_ref: true }) {
        return Err(format!("2e passe : {}", v.line()));
    }
    (m.log)(&v.line());
    match import_catacomb(sep, m.log, imports) {
        Verdict::CatacombImported { n } if n == sbio_gate::CATACOMB_IMPORTS => {}
        other => return Err(format!("catacombe : {}", other.line())),
    }
    (m.log)(&format!("bit2 : 0x71 LoadBioLockoutRecord ({:#x} o, HRLB, corps NON interprété)", biolockout.len()));
    load_biolockout(sep, m.log, biolockout)?;
    // mk30 : le fil de lecture tourne dès maintenant, pour que les notifications de l'attente (0x0228 de la chaîne
    // keybag, verrouillage bio…) ne restent pas dans la file du noyau (16 places, puis perdues).
    drain(sep, m.log)
}

/// mk30 : lit tous les événements déjà arrivés (sans rien envoyer) ; met à jour le lockState suivi (`last_lock`).
/// Notification = journalisée. Mot spontané ou Halted = erreur (session close, fail-closed).
pub fn drain(sep: &mut dyn Sep, log: &mut dyn FnMut(&str)) -> Result<(), String> {
    loop {
        match sep.listen(0) {
            Ok(None) => return Ok(()),
            Ok(Some(SepEvent::Notify(w))) => log(&format!("SEP notification (attente) {}", word_line(&w))),
            Ok(Some(SepEvent::Spont(w))) => return Err(format!("mot spontané pendant l'attente : {} (aucune réponse établie)", word_line(&w))),
            Ok(Some(SepEvent::Halted(h))) | Err(h) => return Err(format!("écoute : {h}")),
        }
    }
}

/// Sensor back to rest after a request; a failure kills the session (the sensor state is unknown).
fn rest<S: Sensor>(m: &mut Mesa<'_, S>, st: &mut Serve, stop: SensorStop) {
    if let Err(e) = m.rest_after_pose(stop, REST_TIMEOUT_MS) {
        (m.log)(&format!("SERVE : capteur pas revenu au repos ({e}) → session close, `unavailable` jusqu'au reboot"));
        st.dead.get_or_insert(format!("capteur : {e}"));
    }
}

/// One `verify` request. `ev` gets `Armed` (if the sensor armed) then exactly one `Result`. `cancel` = the client
/// left: polled while waiting for the finger and once more before the `0x23`; after the `0x23` the pass always goes
/// to its end (verdict counted, tail played). Returns the outcome also given to `ev`.
pub fn verify<S: Sensor>(
    sep: &mut dyn Sep,
    m: &mut Mesa<'_, S>,
    st: &mut Serve,
    timeout_ms: u64,
    ev: &mut dyn FnMut(Event),
    cancel: &mut dyn FnMut() -> bool,
) -> Outcome {
    let done = |o: Outcome, ev: &mut dyn FnMut(Event)| {
        ev(Event::Result(o));
        o
    };
    if let Some(why) = &st.dead {
        (m.log)(&format!("SERVE : unavailable (session close : {why})"));
        return done(Outcome::Unavailable, ev);
    }
    if let Some(why) = st.fail.locked() {
        (m.log)(&format!("SERVE : locked ({why})"));
        return done(Outcome::Locked, ev);
    }
    if st.started >= st.max_passes {
        (m.log)(&format!("SERVE : unavailable (plafond de {} passes atteint pour ce boot)", st.max_passes));
        return done(Outcome::Unavailable, ev);
    }
    if let Err(e) = drain(sep, m.log) {
        (m.log)(&format!("SERVE : {e} → session close"));
        st.dead = Some(e);
        return done(Outcome::Unavailable, ev);
    }
    if let Some(ls) = sep.last_lock() {
        if let Err(why) = sbio_gate::pass_lock_ok(Some(ls)) {
            (m.log)(&format!("SERVE : lockState uid {MATCH_UID:#x} = {ls:#06x} ({why}) → aucune passe"));
            let o = if ls & sbio_gate::LOCK_BIOLOCKOUT_BITS != 0 { Outcome::Locked } else { Outcome::Unavailable };
            return done(o, ev);
        }
    }
    (m.log)(&format!(">>>>>>>>>> SERVE : passe {}/{} : pose le doigt (fenêtre {} ms) <<<<<<<<<<", st.started + 1, st.max_passes, timeout_ms));
    let image = match m.finger_image(timeout_ms, false, &mut || ev(Event::Armed), cancel) {
        Ok(Finger::Image(i)) => i,
        Ok(Finger::Timeout(e)) | Ok(Finger::Cancelled(e)) => {
            // Aucun mot SEP : le capteur est seulement arrêté (0x30, repos immédiat).
            (m.log)(&format!("SERVE : timeout — {e} ; rien envoyé au SEP"));
            let o = done(Outcome::Timeout, ev);
            rest(m, st, SensorStop::Stop30);
            return o;
        }
        Err(e) => {
            (m.log)(&format!("SERVE : capteur en erreur ({e}) → session close"));
            st.dead = Some(format!("capteur : {e}"));
            return done(Outcome::Unavailable, ev);
        }
    };
    if cancel() {
        (m.log)("SERVE : client parti après la lecture de l'image, AVANT le 0x23 : rien envoyé au SEP");
        let o = done(Outcome::Timeout, ev);
        rest(m, st, SensorStop::EndCapture41);
        return o;
    }
    st.started += 1;
    let k = st.started;
    let v = st.variant;
    // Point de non-retour = l'envoi du 0x09 : juste avant, compteur « en vol » (refus + 1, grant consommé) écrit + fsync.
    // Un crash, une coupure, un Halt ou une réponse illisible après cet instant laissent donc le refus compté.
    let before = st.fail;
    let mut sent09 = false;
    let r = {
        let mut hook = || -> Result<(), String> {
            st.put(Failures { refus: before.refus + 1, grant: 0 })?;
            sent09 = true;
            Ok(())
        };
        pass_to_verdict(sep, m.log, &image, &v, true, &mut hook)
    };
    let read = match r {
        Ok(r) => r,
        Err(e) => {
            let c = if sent09 { "0x09 parti : compté comme refus" } else { "aucun 0x09 : non compté" };
            (m.log)(&format!("SERVE : passe {k} arrêtée ({e}) ; {c} → session close"));
            st.dead.get_or_insert(e);
            return done(Outcome::Unavailable, ev);
        }
    };
    let Some(info) = read.info else {
        return match read.img {
            sbio_gate::ImgResult::Retry => {
                (m.log)(&format!("SERVE : passe {k} : {} → retry (0x22 envoyé, aucun 0x09, non compté comme refus)", read.img_result));
                let o = done(Outcome::Retry, ev);
                rest(m, st, SensorStop::EndCapture41);
                o
            }
            _ => {
                (m.log)(&format!("SERVE : passe {k} : {} → session close (0x0b envoyé, aucun 0x09, non compté)", read.img_result));
                st.dead = Some(read.img_result);
                let o = done(Outcome::Unavailable, ev);
                rest(m, st, SensorStop::EndCapture41);
                o
            }
        };
    };
    (m.log)(&format!("SERVE : passe {k} {}", verdict_line(&info)));
    let verdict = sbio_gate::decode_match_info(&info);
    let o = match verdict {
        sbio_gate::MatchVerdict::Match { uid } if uid == MATCH_UID => {
            let _ = st.put(Failures::default());
            Outcome::Match
        }
        // Refus : le compteur « en vol » (déjà écrit) est le bon.
        sbio_gate::MatchVerdict::NoMatch => Outcome::NoMatch,
        // Aucune case (autre uid, réponse vide / TAG 0xff / code d'erreur, forme non conforme) : compté (en vol), et
        // session close (fail-closed).
        sbio_gate::MatchVerdict::Match { uid } => {
            st.dead = Some(format!("0x09 : uid inattendu {uid:#x} (compté comme refus)"));
            Outcome::Unavailable
        }
        sbio_gate::MatchVerdict::NonConforming(w) => {
            st.dead = Some(format!("0x09 : réponse de {} o non conforme ({w}) (comptée comme refus)", info.len()));
            Outcome::Unavailable
        }
    };
    (m.log)(&format!("SERVE : passe {k} → {} ; refus d'affilée {} (persistant)", o.as_str(), st.fail.refus));
    done(o, ev);
    // Fin de passe macOS, quel que soit le client (le verdict est déjà compté par le SEP).
    let matched = matches!(verdict, sbio_gate::MatchVerdict::Match { .. });
    match pass_tail(sep, m.log, &v, matched, info.is_empty()) {
        Ok((t, _)) => (m.log)(&format!("SERVE : passe {k} fin de passe : {t}")),
        Err(e) => {
            (m.log)(&format!("SERVE : passe {k} fin de passe interrompue ({e}) → session close"));
            st.dead.get_or_insert(e);
        }
    }
    // Plus de passe possible après le 3e refus : clôture de l'opération comme macOS (0x0b, VU mk29 02:55).
    if o == Outcome::NoMatch && st.fail.locked().is_some() && st.dead.is_none() && !matched {
        match sep.cmd_x(sbio_gate::OP_CANCEL, &[]) {
            Ok(_) => (m.log)("SERVE : 0x0b de clôture après le dernier refus admis ACQUITTÉ"),
            Err(CmdErr::NotSent(e)) | Err(CmdErr::Fatal(e)) => (m.log)(&format!("SERVE : 0x0b de clôture non abouti ({e})")),
        }
    }
    rest(m, st, SensorStop::EndCapture41);
    o
}
