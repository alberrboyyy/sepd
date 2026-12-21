//! sbiod: J5 sensor-init relay, AP = pure byte relay between the SEP (`/dev/sep_sbio` of `sep_native`) and the Mesa
//! sensor (spi2 through spidev, power gpio0 196, ready gpio0 195). Steps, in this order, once each:
//! 1. identity read over SPI → serial (identity[9..25]) → sbio 0x17 (prepareSession) → ack;
//! 2. 0x15 → 40 opaque bytes → SPI frame 0x72 → 51-byte reply → 40 bytes @ 9 → 0x16 → ack;
//! 3. 0x42 → 64 opaque bytes → SPI frame 0x73 → 75-byte reply → 64 bytes @ 9 → 0x18 → ack;
//! 4. 0x5f → patch block (reassembled by the kernel) → SPI prelude `80 60 00 07 00 00 00` then the block in ONE
//!    transfer, with the macOS status read between them → ready pin → status byte 1 == 0x29 (loaded). STOP there
//!    with `Upto::Patch` (default);
//! 5. `Upto::Params` (only if loaded): 0x5d, 0x5c → 55 bytes → SPI frame 0x55 (+ CRC16) → ready pin → ONE status read;
//!    0x6a (empty, no SPI); 0x31 → 64 bytes → frame 0x55 → pin → status (0x4b pending) → 0x75 answer (CRC16) →
//!    64 bytes @ 9 → 0x32 → 18 bytes; 0x01; 0x1f; 0x31/0x32 again (docs/j5_params_protocol.md §1-3);
//! 6. `Upto::Calib`: 0x5b with the captured calibration file (sha256, sensor serial at [91..107], module serial at
//!    [889..907] == the 0x32 answer), fragmented by the kernel; 0x63 → 28 bytes, compared with macOS. STOP (no 0x19);
//! 7. `Upto::Pass2` (only if 6 gave the macOS 0x63): the 2nd pass of the macOS init (docs/j5_params_protocol.md §8,
//!    C17-C20): sensor power cycled (gpio0 196 low, then high), ready pin, TWO status reads (`ST_POWER_ON`,
//!    `ST_POWER_ON_2`), sbio 0x19 (empty → empty), identity WITHOUT the 0x78 wake (`80 70`, ready pin, status
//!    `ST_IDENTITY_READY`, 0x13, 27 bytes == identity, status), then 0x17 .. 0x5f as in 1-4 (patch of 0x70ce bytes,
//!    same push), 0x5d, 0x5c, 0x6a (68 bytes → frame 0x4d), 0x6f (77 bytes → frame 0x56), ONE 0x31/0x32 pair (same
//!    module serial), 0x01, 0x1f, 0x63 twice (macOS answer both times). STOP there: the rest state of macOS before its
//!    first use of the sensor (macOS goes on with 0x7c / 0x6b / 0x79 / 0x6d: never sent).
//! 8. `Upto::EnrollStart` (J6a, E-ENROLL-START, kernel `allow_sbio_bio=1`; only after 7 gave the macOS 0x63 twice; the
//!    sensor stays powered): ONE sbio 0x03 commandStartEnroll with the fixed 68 zero bytes `ENROLL_INDATA_MIN` (content
//!    unknown, docs/j6_enroll_match_protocol.md §4.1), its raw answer logged (word + B8 hex), then `LISTEN_MS` of
//!    LISTENING ONLY: every sbio word of the SEP (notification or not, B8 hex), every rise of the ready pin gpio0 195
//!    and ONE status read per rise (macOS pattern), with the finger prompts of `PROMPTS`. NOTHING is sent to the SEP
//!    after the 0x03 (no answer to any request: no SEP->AP request has an answer established in
//!    docs/j6_enroll_match_protocol.md; the image relay 0x65 is an AP command of the capture, never asked by the
//!    SEP), and nothing on SPI but those status reads (the image is never read).
//!
//! Source of every step: `pending/sep_native_sbio3.sh` .. `sep_native_sbio11.sh` (hardware-proven under m1n1 up to
//! the push; the push itself never loaded the patch under m1n1: FIFO through the tunnel, 2.2 s), `docs/sbio_session.md`
//! (§3b success criterion), `docs/sensor_hw.md`, `driver/linux/mesa_transport.h`. Crypto blobs are never interpreted.
//! The hardware is behind the `Sep` and `Sensor` traits: `main.rs` binds them to the devices, the tests to captures.
pub mod hw;
pub mod serve;
pub mod sha256;

use sep_proto::gt::OOL_HDR;
use sep_proto::sbio_gate::{self, CALIB_LEN, ENROLL_INDATA_MIN, RELAY_SEQUENCE};
use sep_proto::sensor::{self, CMD_IDENTITY, CMD_STATUS, CMD_WAKE, IDENTITY_J314C, PATCH_LOADED, PATCH_PRELUDE};
use std::fmt::Write as _;

/// Pause after every SPI exchange (MESA_GAP_MS of mesa_transport.h, GAP_S of mesa_spi_proxy).
pub const GAP_MS: u64 = 10;
/// Wait for the ready pin after wake / identity (MESA_READY_TIMEOUT_MS), then continue anyway.
pub const READY_TIMEOUT_MS: u64 = 50;
/// Status polls for the pending length of a relay reply (sbio4..11 `spi_relay`: 50 × status + 10 ms).
pub const PENDING_POLLS: usize = 50;
/// Wait for the ready pin after the block, with NO SPI meanwhile (macOS: 38-55 ms).
pub const WAIT_LOAD_IRQ_MS: u64 = 300;
/// Wait for the ready pin right after the prelude (macOS: ~0.1 ms).
pub const PRELUDE_IRQ_MS: u64 = 50;
/// Diagnostic read when the first post-load status is not 0x29.
pub const LATE_READ_MS: u64 = 500;
/// Expected pending lengths of the relay replies (VU C19), logged when they differ (the extraction decides).
pub const KX_PENDING: usize = 0x33;
pub const CNT_PENDING: usize = 0x4b;
/// Before each 0x55 frame the ready pin must be low (status of the previous step read) within this delay.
pub const PIN_LOW_MS: u64 = 20;
/// Ready pin after a 0x55 frame (macOS C17: 0.3-9.6 ms).
pub const PARAM_IRQ_MS: u64 = 200;
/// 0x5d / 0x5c payload (c12 `000317/000319_08_A.bin`, 9/9 boots).
pub const PARAMS_INPUT: [u8; 4] = [0, 0, 0, 0];
/// 0x1f answer, 9/9 boots (c12 `000330_08_B.bin`).
pub const MATCH_POLICY_REF: [u8; 2] = [5, 5];
/// 0x63 answer after the calibration, 9/9 boots (c12 `000344_08_B.bin`).
pub const CAL_INFO_REF: [u8; 0x1c] = [
    0x03, 0, 0, 0, 0x00, 0xac, 0x60, 0x41, 0, 0, 0, 0, 0, 0, 0, 0, 0x09, 0, 0, 0, 0x03, 0, 0, 0, 0x03, 0, 0, 0,
];
/// Calibration blob (c12 `000335/337/339/341_08_A.bin` payloads, 9/9 boots): sha256, where it holds the sensor serial
/// (identity [9..25]) and the module serial (0x32 answer). Found by byte search, structure not decoded.
pub const CALIB_SHA256: &str = "d5a6117dc8b5482320ab4d86c94148f190a7b08530c6235735636b9abd23ddda";
pub const CALIB_SERIAL_AT: usize = 91;
pub const CALIB_MODULE_AT: usize = 889;
pub const MODULE_SERIAL_LEN: usize = 0x12;
/// c12 A8 files of the 0x5b fragments, in order.
pub const CALIB_C12_FILES: [&str; 4] = ["000335_08_A.bin", "000337_08_A.bin", "000339_08_A.bin", "000341_08_A.bin"];
/// Serial of this machine's sensor (c12 template `000303_08_A.bin` payload, identical in every run since).
pub const SERIAL_J314C: [u8; 16] =
    [0x02, 0x19, 0xc0, 0x5c, 0x0f, 0xd2, 0xaa, 0x34, 0x9a, 0x81, 0xc7, 0x6e, 0x03, 0x02, 0x00, 0xd8];
/// sessionType = 1 (`000305_08_A.bin`) and LoadPatch input (`000313_08_A.bin`).
pub const KX_SESSION: [u8; 4] = [1, 0, 0, 0];
pub const PATCH_INPUT: [u8; 2] = [2, 0];
/// 2nd pass: the sensor stays off this long (macOS C17-C20: 11.0-11.6 ms; 40 ms = our power-on low time, longer is
/// only a more complete reset).
pub const PWR_CYCLE_OFF_MS: u64 = 40;
/// 2nd pass: ready pin after power-on (macOS C17: status read 8.6 ms after power-on, right after the IRQ).
pub const WAKE_IRQ_MS: u64 = 100;
/// Lengths of the 2nd-pass 0x6a / 0x6f blobs (c12 000368 / 000370, 9/9 boots), sent as frames 0x55 of 0x4d / 0x56.
pub const P6A_LEN: usize = 0x44;
pub const P6F_LEN: usize = 0x4d;

/// E-ENROLL-START: how long the AP listens after the 0x03 answer (or silence).
pub const LISTEN_MS: u64 = 90_000;
/// Polling step of the listening loop (SEP events and ready pin).
pub const LISTEN_POLL_MS: u64 = 2;
/// At most this many status reads during the listening (one per rise of the ready pin).
pub const LISTEN_MAX_READS: usize = 300;
/// Finger prompts, in ms after the start of the listening (5 s, then every 10 s).
pub const PROMPTS: [(u64, &str); 9] = [
    (5_000, "POSEZ LE DOIGT"),
    (15_000, "RETIREZ LE DOIGT"),
    (25_000, "REPOSEZ LE DOIGT"),
    (35_000, "RETIREZ LE DOIGT"),
    (45_000, "REPOSEZ LE DOIGT"),
    (55_000, "RETIREZ LE DOIGT"),
    (65_000, "REPOSEZ LE DOIGT"),
    (75_000, "RETIREZ LE DOIGT"),
    (85_000, "REPOSEZ LE DOIGT"),
];

/// A raw sbio word handed over by the kernel (never answered).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawWord {
    pub tag: u8,
    pub ty: u8,
    pub param: u8,
    pub data: u32,
    /// B8 snapshot, gt header included (empty for notifications).
    pub b8: Vec<u8>,
}

/// Answer of the kernel to the 0x03 of E-ENROLL-START.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartReply {
    /// First non-notification sbio word after `> fc 0x03`, whatever it is.
    Answer(RawWord),
    /// No word in 6 s (the kernel is listening anyway).
    Silence,
}

/// One event of the listening.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SepEvent {
    /// TAG 0x01-0x04.
    Notify(RawWord),
    /// Any other sbio word.
    Spont(RawWord),
    /// The kernel stopped (Halted / device error): no more events.
    Halted(String),
}

/// The SEP side: one whitelisted sbio command, its complete (reassembled) reply.
pub trait Sep {
    fn cmd(&mut self, op: u8, payload: &[u8]) -> Result<Vec<u8>, String>;
    /// E-ENROLL-START: the ONE 0x03 (the kernel gate admits nothing else at that point).
    fn bio_start(&mut self, _payload: &[u8]) -> Result<StartReply, String> {
        Err("bio_start non pris en charge".into())
    }
    /// mk27: keeps the HRLB record returned by the post-verdict 0x70 (already checked). Returns where it was written.
    fn keep_biolockout(&mut self, _rec: &[u8]) -> Result<String, String> {
        Err("aucun fichier de sortie (--biolockout-out absent)".into())
    }
    /// J42a : écrit durablement un export de la finalisation (`catacomb_uid_*.bin`) AVANT le 0x37 qui le confirme.
    /// Rend où il a été écrit. Err = la finalisation s'arrête avant le 0x37 (rien de scellé pour ce pas).
    fn persist_enroll(&mut self, _name: &str, _data: &[u8]) -> Result<String, String> {
        Err("aucun dossier d'enrôlement (sepd enroll seulement)".into())
    }
    /// Next event within `ms` (None = nothing in that time). Never sends anything.
    fn listen(&mut self, _ms: u64) -> Result<Option<SepEvent>, String> {
        Err("écoute non prise en charge".into())
    }
    /// mk28: like `cmd`, but tells a command the kernel gate REFUSED WITHOUT SENDING and without halting (EPERM = no
    /// further pass, EAGAIN = no TAG 0x03 notification for the 0x21) from a fatal error (Halted, I/O).
    fn cmd_x(&mut self, op: u8, payload: &[u8]) -> Result<Vec<u8>, CmdErr> {
        self.cmd(op, payload).map_err(CmdErr::Fatal)
    }
    /// mk28: lockState word (`PARAM << 8 | TYPE`) of the last `TAG 0x01` notification seen for uid `MATCH_UID`.
    fn last_lock(&self) -> Option<u16> {
        None
    }
}

/// mk28: why a command did not complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CmdErr {
    /// Refused by the kernel gate: nothing was sent to the SEP, the kernel is still running.
    NotSent(String),
    /// Halted / device error: nothing more can be sent.
    Fatal(String),
}

/// The sensor side. `xfer` = one SPI message of one transfer (tx; full duplex read of `tx.len()` if `rx`).
pub trait Sensor {
    fn xfer(&mut self, tx: &[u8], rx: bool) -> Result<Vec<u8>, String>;
    /// Power line (gpio0 196): true = on. Used only by the 2nd pass (the caller powers on before the run and off
    /// after, in every path).
    fn power(&mut self, on: bool) -> Result<(), String>;
    /// Ready / IRQ pin (gpio0 195), None if unavailable.
    fn ready(&mut self) -> Option<bool>;
    fn sleep_ms(&mut self, ms: u64);
    fn now_ms(&mut self) -> u64;
}

pub fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// `n o : <first 16 bytes>…` for the log (blobs are never interpreted).
pub fn short(b: &[u8]) -> String {
    format!("{} o : {}{}", b.len(), hex(&b[..b.len().min(16)]), if b.len() > 16 { "…" } else { "" })
}

/// How far a run goes (the kernel level `allow_sbio_params` must allow it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Upto {
    /// Up to the patch (J5 v2).
    Patch,
    /// Then 0x5d .. second 0x32 (kernel level 1).
    Params,
    /// Then 0x5b + 0x63 (kernel level 2), with the calibration file.
    Calib,
    /// Then the 2nd pass, 0x19 .. 0x63 ×2 (kernel level 3), with the calibration file.
    Pass2,
    /// Then ONE 0x03 (E-ENROLL-START, kernel `allow_sbio_bio=1`) and the listening, sensor kept powered.
    EnrollStart,
    /// J26 (kernel `allow_sks=17` + `allow_sbio_bio=2`): then ONE FAITHFUL 0x03 commandStartEnroll (uid + a marked
    /// probe CredentialSet), read its reply (ack 0xfc vs error 0xff + code), and STOP — NO finger, NO pose loop. The
    /// u32 is the account uid put at `enroll_indata_v2_t +0x04`.
    EnrollProbe(u32),
    /// J36 (kernel `allow_sks=27` + `allow_sbio_bio=3`, `docs/native_enroll_gate_j36.md`): then ONE FAITHFUL 0x03 with
    /// uid 1000 and the J36 test credential (the kernel holds it until its deferred verify_secret 0x8c with the same
    /// credential replied PARAM 0), read its reply (ack 0xfc vs error 0xff + code), and STOP — NO finger, NO pose loop.
    EnrollGate,
    /// J39 (kernel `allow_sks=30` + `allow_sbio_bio=3`, `docs/native_enroll_gate_j39.md`): after the 2nd pass, the macOS
    /// catacomb init of a boot without catacomb file (0x6b GetCatacombState, 0x2d NoCatacomb(0xffffffff), 0x6b), THEN the
    /// same 0x03 as EnrollGate (held by the kernel until the deferred J38 EP 0x12 chain is done). NO finger, NO pose.
    EnrollGateJ39,
    /// J41 (kernel `allow_sks=32`, `docs/native_enroll_j41.md`): as EnrollGateJ39 up to the 0x03; if it is accepted, the
    /// enrolment poses (`enroll_j41`) until the SEP says complete, then up to 3 token-less match passes of uid 1000, then
    /// one 0x0b. REQUIRES A FINGER (Albert).
    EnrollJ41,
    /// J42a (kernel `allow_sks=33`, `docs/native_enroll_j42.md`): as EnrollJ41 up to « complete », then the catacomb
    /// save of a first finger (`J42A_FINALIZE`, exports written through `Sep::persist_enroll` before their 0x37, HRLB
    /// through `Sep::keep_biolockout`), then one 0x0b. No match pass. REQUIRES A FINGER. Library only (`sepd enroll`).
    EnrollJ42a,
    /// J31 (kernel `allow_catacomb=1`): then push the macOS biometric catacomb back into the SEP — the two 0x6d
    /// LoadCatacomb (uid 0xffffffff then the user uid, daemon::import_order), each a sha-validated LTFC blob of the
    /// store, fragmented AP -> SEP exactly like 0x5b. STOP after the empty `< fc TYPE 0x6d` ack of both — NO finger,
    /// NO match, no other opcode. Needs --calib (for the 2 passes) and --catacomb DIR (the store).
    ImportCatacomb,
    /// ÉTAPE 2 (kernel `allow_sbio_match=1`): import the catacomb (as ImportCatacomb) THEN run ONE token-less MATCH
    /// attempt and read the SEP's verdict — the decisive étape-2 test. Pass: 0x23 -> 0x06 (0x97 token-less probe) ->
    /// wait for the finger, read the LIVE image off the sensor -> 0x65 -> 0x07 -> 0x28 -> 0x09 (match_info_t) ->
    /// 0x0b. Needs --calib and --catacomb DIR. REQUIRES A FINGER (Albert). The verdict (uid or 0xffffffff) is the
    /// measurement; a refusal is informative too.
    MatchProbe,
    /// allow_sks=24 (kernel `bit2_steps`): import the catacomb (T0), then — if a `HRLB` record is given — ONE 0x71
    /// LoadBioLockoutRecord (blocks in the kernel until the deferred EP 0x12 chain is done = T1; T2 after its ack),
    /// then the SAME token-less match pass as MatchProbe. Needs --calib, --catacomb DIR, optional --biolockout FILE.
    /// REQUIRES A FINGER (Albert).
    Bit2Match,
}

/// Final result of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// `Upto::Params`: every step of 0x5d .. 0x32 passed its check.
    ParamsDone,
    /// `Upto::Calib`: 0x5b acked; `info_ref` = the 0x63 answer is the macOS one.
    Calibrated { info_ref: bool },
    /// `Upto::Pass2`: every step of the 2nd pass passed its check; `info_ref` = both 0x63 answers are the macOS one
    /// (false: the first one differed and the second was not sent).
    Pass2Done { info_ref: bool },
    /// Status byte 1 == 0x29 after the block.
    Loaded { t_ms: u64, irq_seen: bool },
    /// Ready pin rose after the block but byte 1 never became 0x29 (sensor finished receiving and refused?).
    Refused { st8: Option<u8> },
    /// Ready pin never rose after the block, byte 1 never 0x29.
    NoIrq { st8: Option<u8> },
    /// `Upto::EnrollStart`: the 0x03 was sent; `answer` = its classification, `spont` = one line per sbio word of the
    /// listening (notifications included), `irqs` / `reads` = rises of the ready pin and status reads, `halted` = why
    /// the listening ended early (kernel Halted / device error).
    EnrollStart { answer: String, spont: Vec<String>, irqs: usize, reads: usize, halted: Option<String> },
    /// `Upto::EnrollProbe` (J26): the faithful 0x03 was sent; `answer` = its classification (ack 0xfc / error 0xff +
    /// code / silence / non-conforming), `decided` = a definite ack-or-error was read (not silence/halted). The run
    /// STOPS right after: no listening, no finger.
    EnrollProbe { answer: String, decided: bool },
    /// `Upto::ImportCatacomb`: the `n` catacomb blobs were pushed as 0x6d LoadCatacomb and each got the empty
    /// `< fc TYPE 0x6d` ack. The surrounding macOS boot queries are NOT emitted (framing not VU): the SEP's
    /// acceptance of a standalone import is still an open question (docs/catacombe_0x6c_0x6d.md §8).
    CatacombImported { n: usize },
    /// `Upto::MatchProbe`: the catacomb was imported, then ONE token-less match attempt ran. `image_bytes` = size of
    /// the live image relayed in 0x65, `img_result` = the 0x07 reading (image usable?), `verdict` = the decoded
    /// `match_info_t` (MATCH uid=… / NO MATCH / NON CONFORME). The run then closed with 0x0b.
    MatchProbe { imported: usize, image_bytes: usize, img_result: String, verdict: String },
    /// mk28 (`--passes N` / `--interpass macos`): `done` passes reached a 0x09 reply out of `asked`; `lines` = one
    /// line per pass; `stop` = why the series ended.
    MatchPasses { imported: usize, asked: u32, done: u32, lines: Vec<String>, stop: String },
    /// `Upto::EnrollJ41`: final state of the J41 gate (counts only), one line per capture / pass, why it ended.
    EnrollJ41 { gate: sbio_gate::J41Gate, lines: Vec<String>, stop: String },
    /// `Upto::EnrollJ42a`: `saved` = the two exports were persisted before their 0x37 and the HRLB of the 0x70 kept.
    EnrollJ42a { gate: sbio_gate::J41Gate, lines: Vec<String>, stop: String, saved: bool },
    /// Stopped (fail-closed) before or during the push, with the reason.
    Stopped(String),
}

impl Verdict {
    pub fn line(&self) -> String {
        let b = |s: &Option<u8>| s.map_or("?".into(), |v| format!("{v:#04x}"));
        match self {
            Verdict::Loaded { t_ms, irq_seen } => {
                format!("VERDICT : patch chargé (0x29 à t+{t_ms} ms ; IRQ 195 {})", if *irq_seen { "vue" } else { "non vue" })
            }
            Verdict::Refused { st8 } => format!("VERDICT : patch refusé (IRQ 195 montée, octet 1 = {}, jamais 0x29)", b(st8)),
            Verdict::NoIrq { st8 } => format!("VERDICT : IRQ absente (IRQ 195 jamais montée, octet 1 = {}, jamais 0x29)", b(st8)),
            Verdict::ParamsDone => "VERDICT : patch chargé + paramètres 0x5d/0x5c/0x6a + n° de série module (0x31/0x32 ×2) + 0x01/0x1f appliqués, états = macOS".into(),
            Verdict::Calibrated { info_ref: true } => {
                "VERDICT : capteur initialisé et calibré (1re passe ; 0x5b acquitté, 0x63 = référence macOS)".into()
            }
            Verdict::Calibrated { info_ref: false } => {
                "VERDICT : 0x5b acquitté mais 0x63 ≠ référence macOS (calibration douteuse ; rien envoyé après)".into()
            }
            Verdict::Pass2Done { info_ref: true } => "VERDICT : 2e passe terminée, capteur au repos final de macOS (0x19, réveil, patch n°2 chargé, 0x5d/0x5c/0x6a/0x6f, 0x31/0x32, 0x01/0x1f ; 0x63 ×2 = référence macOS)".into(),
            Verdict::Pass2Done { info_ref: false } => {
                "VERDICT : 2e passe déroulée mais 0x63 ≠ référence macOS (2e 0x63 non envoyé ; rien après)".into()
            }
            Verdict::EnrollStart { answer, spont, irqs, reads, halted } => format!(
                "VERDICT : E-ENROLL-START : réponse au 0x03 = {answer} ; écoute : {} mot(s) sbio{} ; IRQ 195 : {irqs} montée(s), {reads} lecture(s) d'état{}",
                spont.len(),
                if spont.is_empty() { String::new() } else { format!(" [{}]", spont.join(" | ")) },
                halted.as_ref().map_or(String::new(), |h| format!(" ; ÉCOUTE INTERROMPUE : {h}"))
            ),
            Verdict::EnrollProbe { answer, decided } => format!(
                "VERDICT : J26 sonde d'enrôlement : réponse au 0x03 FIDÈLE = {answer} ; {} (AUCUN doigt, arrêt immédiat après lecture)",
                if *decided { "verdict LU (ack 0xfc ou erreur 0xff + code)" } else { "AUCUN verdict ferme (silence / non conforme)" }
            ),
            Verdict::CatacombImported { n } => format!(
                "VERDICT : catacombe importée : {n} blob(s) 0x6d LoadCatacomb acquittés (< fc TYPE 0x6d vide). Les requêtes de boot macOS (0x7c/0x6b/0x79/0x54/…) ne sont PAS émises : l'acceptation d'un import isolé reste à juger (le 0x54 topologie confirmerait l'intégration mais exige l'identifiant de gabarit, non VU)"
            ),
            Verdict::MatchProbe { imported, image_bytes, img_result, verdict } => format!(
                "VERDICT MATCH (étape 2) : catacombe importée ({imported} blob(s)), image relayée {image_bytes:#x} o, \
                 0x07 = {img_result} ; {verdict}"
            ),
            Verdict::MatchPasses { imported, asked, done, lines, stop } => format!(
                "VERDICT MULTI-PASSES : catacombe importée ({imported} blob(s)) ; {done}/{asked} passe(s) avec réponse au 0x09 ; fin : {stop} || {}",
                lines.join(" || ")
            ),
            Verdict::EnrollJ41 { gate: g, lines, stop } => format!(
                "VERDICT J41 : {} capture(s), {} pose(s) intégrée(s), enrôlement {} ; {} passe(s) de match, {} MATCH, {} refus ; fin : {stop} || {}",
                g.attempts,
                g.folds,
                if g.enrolled { "COMPLET" } else { "NON complet" },
                g.passes,
                g.matches,
                g.refus,
                lines.join(" || ")
            ),
            Verdict::EnrollJ42a { gate: g, lines, stop, saved } => format!(
                "VERDICT J42a : {} capture(s), {} pose(s) intégrée(s), enrôlement {} ; finalisation {}/{} pas, exports uid {} système {}, {} ; fin : {stop} || {}",
                g.attempts,
                g.folds,
                if g.enrolled { "COMPLET" } else { "NON complet" },
                g.fin,
                sbio_gate::J42A_FINALIZE.len(),
                g.exported_user,
                g.exported_system,
                if *saved { "PERSISTÉE (catacombes + HRLB)" } else { "NON persistée" },
                lines.join(" || ")
            ),
            Verdict::Stopped(why) => format!("VERDICT : arrêt (fail-closed) : {why}"),
        }
    }
}

/// mk30 — outcome of the wait for a finger (`Mesa::finger_image`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finger {
    Image(Vec<u8>),
    Timeout(String),
    Cancelled(String),
}

/// Sensor transport of `mesa_transport.h` over the `Sensor` trait.
pub struct Mesa<'a, S: Sensor> {
    pub s: &'a mut S,
    pub log: &'a mut dyn FnMut(&str),
}

impl<S: Sensor> Mesa<'_, S> {
    fn x(&mut self, what: &str, tx: &[u8], rx: bool) -> Result<Vec<u8>, String> {
        let r = self.s.xfer(tx, rx).map_err(|e| format!("SPI {what} : {e}"))?;
        (self.log)(&format!("SPI> {what} {}", short(tx)));
        if rx {
            (self.log)(&format!("SPI< {what} {}", short(&r)));
        }
        self.s.sleep_ms(GAP_MS);
        Ok(r)
    }

    /// Status (0x10 + 16 zeros, 0x17 bytes read); body = bytes 7.. (16 bytes). None if the header is not
    /// `80 20 00 10` (all-zero answers were seen right after the block, journal sbio11).
    pub fn status(&mut self) -> Result<Option<[u8; 16]>, String> {
        let r = self.status_xfer()?;
        self.s.sleep_ms(GAP_MS);
        Self::status_body(&r)
    }

    /// Status read without the GAP_MS pause (patch push timing).
    pub fn status_raw(&mut self) -> Result<Option<[u8; 16]>, String> {
        let r = self.status_xfer()?;
        Self::status_body(&r)
    }

    fn status_xfer(&mut self) -> Result<Vec<u8>, String> {
        let mut tx = [0u8; sensor::STATUS_XFER_LEN];
        tx[..7].copy_from_slice(&CMD_STATUS);
        let r = self.s.xfer(&tx, true).map_err(|e| format!("SPI état : {e}"))?;
        (self.log)(&format!("SPI> état {}", short(&tx)));
        (self.log)(&format!("SPI< état {}", short(&r)));
        Ok(r)
    }

    fn status_body(r: &[u8]) -> Result<Option<[u8; 16]>, String> {
        let body = r.get(7..23).ok_or("état : réponse courte")?;
        if body[..4] != sensor::STATUS_HEAD {
            return Ok(None);
        }
        let mut b = [0u8; 16];
        b.copy_from_slice(body);
        Ok(Some(b))
    }

    /// Length of the pending answer: bytes 12-13 of the body, ONLY when the state byte (body[7]) is 0x07 (at rest those
    /// bytes read `52 33`, docs/j5_params_protocol.md §3).
    fn pending(st: &Option<[u8; 16]>) -> usize {
        st.filter(|b| b[7] == sensor::ST_ANSWER_READY).map_or(0, |b| b[12] as usize | (b[13] as usize) << 8)
    }

    /// Wait until the ready pin reads `level` (1 ms polling), at most `ms`. Returns the last reading.
    fn wait_pin(&mut self, level: bool, ms: u64) -> Option<bool> {
        let t0 = self.s.now_ms();
        loop {
            let p = self.s.ready();
            if p.is_none() || p == Some(level) || self.s.now_ms() - t0 >= ms {
                return p;
            }
            self.s.sleep_ms(1);
        }
    }

    fn wait_ready(&mut self) {
        let t0 = self.s.now_ms();
        while self.s.now_ms() - t0 < READY_TIMEOUT_MS {
            match self.s.ready() {
                Some(true) | None => return,
                Some(false) => self.s.sleep_ms(1),
            }
        }
        (self.log)("broche « donnée prête » pas montée en 50 ms (repli pauses fixes)");
    }

    /// Read a pending answer of `n` bytes: request 0x13, then `n` bytes full duplex.
    pub fn read_pending(&mut self, what: &str, n: usize) -> Result<Vec<u8>, String> {
        let n32 = u32::try_from(n).map_err(|_| "longueur en attente hors u32")?;
        self.x(&format!("demande 0x13 ({what})"), &sensor::build_read_request(n32), false)?;
        self.x(&format!("lecture ({what})"), &vec![0u8; n], true)
    }

    /// Identity sequence of mesa_probe.c (wake, status, 0x70, status, 0x13, read 0x1b, status). Fail-closed:
    /// the identity must be the one read under macOS, m1n1 and Linux.
    pub fn identity(&mut self) -> Result<Vec<u8>, String> {
        self.x("réveil 0x78", &CMD_WAKE, false)?;
        self.wait_ready();
        self.status()?;
        self.x("identité 0x70", &CMD_IDENTITY, false)?;
        self.wait_ready();
        let st = self.status()?;
        let n = Self::pending(&st);
        if n != IDENTITY_J314C.len() {
            return Err(format!("identité : le capteur annonce {n} octets (0x1b attendu)"));
        }
        let id = self.read_pending("identité", n)?;
        self.status()?;
        if id != IDENTITY_J314C {
            return Err(format!("identité inattendue {}", hex(&id)));
        }
        Ok(id)
    }

    /// Status read that must be `want` exactly (body bytes 7..16), logged in full.
    fn status_is(&mut self, what: &str, want: &[u8; 9]) -> Result<(), String> {
        let st = self.status_raw()?.ok_or_else(|| format!("{what} : état non reconnu (en-tête ≠ 80 20 00 10)"))?;
        (self.log)(&format!("état {what} : {}", hex(&st)));
        self.s.sleep_ms(GAP_MS);
        if st[7..16] != want[..] {
            return Err(format!("{what} : état {} ≠ macOS {}", hex(&st[7..16]), hex(want)));
        }
        Ok(())
    }

    /// 2nd pass, sensor side before sbio 0x19 (C17 gpio timeline + C18/C19/C20 contents, 3/3): power off, power on,
    /// ready pin, two status reads with the macOS values. Fail-closed: the SEP has not been told anything yet.
    pub fn power_cycle(&mut self) -> Result<(), String> {
        self.s.power(false).map_err(|e| format!("coupure capteur : {e}"))?;
        (self.log)(&format!("capteur coupé (gpio0 196 = 0), {PWR_CYCLE_OFF_MS} ms"));
        self.s.sleep_ms(PWR_CYCLE_OFF_MS);
        self.s.power(true).map_err(|e| format!("rallumage capteur : {e}"))?;
        let t = self.s.now_ms();
        let up = self.wait_pin(true, WAKE_IRQ_MS);
        (self.log)(&format!("capteur rallumé (gpio0 196 = 1) ; IRQ 195 : {} (t+{} ms)", pin(up), self.s.now_ms() - t));
        if up != Some(true) {
            return Err(format!("IRQ 195 {} {WAKE_IRQ_MS} ms après le rallumage : aucune lecture, 0x19 non envoyé", pin(up)));
        }
        self.status_is("après rallumage (1)", &sensor::ST_POWER_ON)?;
        self.status_is("après rallumage (2)", &sensor::ST_POWER_ON_2)
    }

    /// 2nd pass, after sbio 0x19: identity as macOS (C17-C20: `80 70` with NO `80 78` wake), every status checked.
    pub fn identity2(&mut self) -> Result<Vec<u8>, String> {
        self.x("identité 0x70", &CMD_IDENTITY, false)?;
        let up = self.wait_pin(true, READY_TIMEOUT_MS);
        if up != Some(true) {
            return Err(format!("identité : IRQ 195 {} en {READY_TIMEOUT_MS} ms (aucune lecture)", pin(up)));
        }
        self.status_is("identité prête", &sensor::ST_IDENTITY_READY)?;
        let id = self.read_pending("identité", IDENTITY_J314C.len())?;
        if id != IDENTITY_J314C {
            return Err(format!("identité inattendue {}", hex(&id)));
        }
        self.status_is("après l'identité", &sensor::ST_IDENTITY_READ)?;
        Ok(id)
    }

    /// Relay frame `op` carrying `blob`, then the sensor's answer (raw), as `spi_relay` of sbio4..11.
    pub fn relay(&mut self, op: u8, blob: &[u8], want_pending: usize) -> Result<Vec<u8>, String> {
        let mut f = [0u8; 0x100];
        let n = sensor::build_relay_frame(op, blob, &mut f).map_err(|e| e.to_string())?;
        self.x(&format!("trame {op:#04x}"), &f[..n], false)?;
        let mut pending = 0;
        for _ in 0..PENDING_POLLS {
            let st = self.status()?;
            pending = Self::pending(&st);
            if pending != 0 {
                break;
            }
            self.s.sleep_ms(GAP_MS);
        }
        (self.log)(&format!("trame {op:#04x} : réponse en attente {pending:#x} (attendu {want_pending:#x})"));
        if pending == 0 {
            return Err(format!("trame {op:#04x} : aucune réponse annoncée"));
        }
        self.read_pending(&format!("réponse {op:#04x}"), pending)
    }
}

impl<S: Sensor> Mesa<'_, S> {
    /// One 0x55 frame as macOS (C17 `spi2_gpio_timeline.py --params`): ready pin low first (previous status read),
    /// the frame alone (no pause), wait for the ready pin, then ONE status read, which must be `want` exactly.
    pub fn param_frame(&mut self, what: &str, blob: &[u8], want: &[u8; 9]) -> Result<[u8; 16], String> {
        let low = self.wait_pin(false, PIN_LOW_MS);
        if low != Some(false) {
            return Err(format!("{what} : IRQ 195 {} avant la trame (état précédent non acquitté) : trame non envoyée", pin(low)));
        }
        let mut f = [0u8; 0x100];
        let n = sensor::build_param_frame(blob, &mut f).map_err(|e| format!("{what} : {e}"))?;
        self.s.xfer(&f[..n], false).map_err(|e| format!("SPI trame 0x55 ({what}) : {e}"))?;
        (self.log)(&format!("SPI> trame 0x55 ({what}) {} (CRC {})", short(&f[..n]), hex(&f[n - 2..n])));
        let t = self.s.now_ms();
        let up = self.wait_pin(true, PARAM_IRQ_MS);
        (self.log)(&format!("IRQ 195 après la trame ({what}) : {} (t+{} ms)", pin(up), self.s.now_ms() - t));
        if up != Some(true) {
            return Err(format!("{what} : IRQ 195 jamais montée en {PARAM_IRQ_MS} ms après la trame (aucune lecture faite)"));
        }
        let st = self.status_raw()?.ok_or_else(|| format!("{what} : état non reconnu (en-tête ≠ 80 20 00 10)"))?;
        (self.log)(&format!("état après la trame ({what}) : {}", hex(&st)));
        if st[7..16] != want[..] {
            return Err(format!("{what} : état {} ≠ macOS {}", hex(&st[7..16]), hex(want)));
        }
        self.s.sleep_ms(GAP_MS);
        Ok(st)
    }

    /// ÉTAPE 2 — wait for a finger, then read the live image off the sensor. Polls the status (`ST_ANSWER_READY` =
    /// 0x07, pending length at body[12..14]) until an image is announced or `timeout_ms` elapses, printing the finger
    /// prompts, then issues ONE `OP_READ_DATA` (0x13) request for that many bytes and returns them. The image is
    /// relayed VERBATIM to the SEP (0x65) — never interpreted. The exact SPI slicing (docs/match_pass_wire.md §4,
    /// 12 x 0x980) is the untested "image DMA" link: the request + first bytes are logged so a first run diagnoses it.
    pub fn read_finger_image(&mut self, timeout_ms: u64) -> Result<Vec<u8>, String> {
        match self.finger_image(timeout_ms, true, &mut || {}, &mut || false)? {
            Finger::Image(i) => Ok(i),
            Finger::Timeout(e) | Finger::Cancelled(e) => Err(e),
        }
    }

    /// `read_finger_image` with the mk30 hooks: `on_armed` once the sensor reached 0x11 (scanning), `cancel` polled
    /// at each status poll (true = stop waiting, nothing read). `unarmed_diag` = the historic behaviour when the
    /// sensor does not arm (short diagnostic wait); false = error at once (`sepd serve`). Nothing goes to the SEP here.
    pub fn finger_image(&mut self, timeout_ms: u64, unarmed_diag: bool, on_armed: &mut dyn FnMut(), cancel: &mut dyn FnMut() -> bool) -> Result<Finger, String> {
        // ÉTAPE 2 — armer le balayage AVANT d'attendre : le capteur reste en repos (0x00) tant qu'on ne lui envoie pas
        // la trame SPI de contrôle 0x40 (docs/sensor_arm.md). Sans ça (runs #2/#3), une pose ne déclenche rien.
        let armed = self.arm_scan()?;
        if !armed {
            if !unarmed_diag {
                return Err("capteur NON armé (pas d'état 0x11) après la trame 0x40".into());
            }
            (self.log)("capteur NON armé après la trame 0x40 : l'armement est peut-être gaté côté SEP (gabarit/bio). On attend quand même un court instant pour voir si une pose change l'état.");
        } else {
            on_armed();
        }
        let t0 = self.s.now_ms();
        let mut next_prompt = 0usize;
        let mut last_state: Option<u8> = None;
        let mut last_hb = 0u64;
        // Si non armé, ne pas faire attendre Albert 90 s pour rien : fenêtre courte de diagnostic.
        let timeout_ms = if armed { timeout_ms } else { ARM_DIAG_WAIT_MS };
        (self.log)("attente du doigt : sondage SILENCIEUX du capteur ; les CHANGEMENTS d'état sont journalisés (00=repos, 11=balayage/armé, 13=doigt, 07=réponse prête). Pose et garde le doigt.");
        loop {
            let t = self.s.now_ms() - t0;
            while next_prompt < PROMPTS.len() && t >= PROMPTS[next_prompt].0 {
                (self.log)(&format!(">>>>>>>>>> t={} s : {} <<<<<<<<<<", PROMPTS[next_prompt].0 / 1000, PROMPTS[next_prompt].1));
                next_prompt += 1;
            }
            if t >= timeout_ms {
                return Ok(Finger::Timeout(format!("aucune image (doigt) en {} s — capteur jamais passé en « réponse prête » avec une image", timeout_ms / 1000)));
            }
            if cancel() {
                return Ok(Finger::Cancelled(format!("attente du doigt annulée après {t} ms (client parti)")));
            }
            // Sondage SILENCIEUX (status_quiet ne logge PAS chaque échange SPI : évite le flot qui noie le prompt).
            let st = self.status_quiet()?;
            let state = st.map(|b| b[7]);
            let len = Self::pending(&st);
            // Log UNIQUEMENT sur changement d'état (avec le corps complet et la longueur en attente) + heartbeat 2 s.
            if state != last_state {
                (self.log)(&format!(
                    "capteur : état {} (longueur en attente {:#x}) corps {}",
                    state.map_or("??".into(), |s| format!("{s:#04x}")),
                    len,
                    st.map_or("—".into(), |b| hex(&b))
                ));
                last_state = state;
            } else if t - last_hb >= 2000 {
                (self.log)(&format!("… attente doigt t={} s (état {})", t / 1000, state.map_or("??".into(), |s| format!("{s:#04x}"))));
                last_hb = t;
            }
            // Image prête = état 0x07 ET longueur d'image plausible (>= MIN). Les 07 résiduels (identité, longueur 0x1b)
            // sont ignorés : on ne relaie PAS un petit blob comme s'il était l'image (sinon le SEP Halte).
            if st.is_some_and(|b| b[7] == sensor::ST_ANSWER_READY) && len >= MATCH_IMAGE_MIN {
                (self.log)(&format!("IMAGE prête : {len:#x} o en attente (état 0x07) → lecture + relais 0x65"));
                return self.read_image_bytes(len.min(sbio_gate::MATCH_IMAGE_TOTAL)).map(Finger::Image);
            }
            self.s.sleep_ms(20);
        }
    }

    /// Status read WITHOUT logging each SPI exchange (for the finger-wait polling loop; the normal `status`/`status_raw`
    /// log every exchange, which floods the terminal at 50 polls/s).
    fn status_quiet(&mut self) -> Result<Option<[u8; 16]>, String> {
        let mut tx = [0u8; sensor::STATUS_XFER_LEN];
        tx[..7].copy_from_slice(&CMD_STATUS);
        let r = self.s.xfer(&tx, true).map_err(|e| format!("SPI état : {e}"))?;
        Self::status_body(&r)
    }

    /// ÉTAPE 2 — arms the sensor's background scan: sends the `0x40` control frame (sensor layer, `docs/sensor_arm.md`
    /// §2) then polls the status up to `ARM_WAIT_MS` for the scanning state (body[7] == 0x11). Returns whether the
    /// sensor reached 0x11. The sensor patch must already be loaded (it is, after the 2 passes). This is a sensor-layer
    /// control frame, NO SEP write. If it does not reach 0x11, arming is likely SEP-gated (template/bio), which this
    /// run then reports instead of making the user wait.
    pub fn arm_scan(&mut self) -> Result<bool, String> {
        (self.log)(&format!("armement du balayage : trame SPI de contrôle 0x40 {}", hex(&sensor::CMD_START_SCAN)));
        self.s.xfer(&sensor::CMD_START_SCAN, false).map_err(|e| format!("SPI 0x40 (armement) : {e}"))?;
        let t0 = self.s.now_ms();
        let mut last: Option<u8> = None;
        while self.s.now_ms() - t0 < ARM_WAIT_MS {
            let st = self.status_quiet()?;
            let state = st.map(|b| b[7]);
            if state != last {
                (self.log)(&format!(
                    "capteur après 0x40 : état {} corps {}",
                    state.map_or("??".into(), |s| format!("{s:#04x}")),
                    st.map_or("—".into(), |b| hex(&b))
                ));
                last = state;
            }
            if st.is_some_and(|b| b[7] == sensor::ST_SCANNING) {
                (self.log)("capteur ARMÉ (état 0x11, balayage) — en attente du doigt");
                return Ok(true);
            }
            self.s.sleep_ms(20);
        }
        Ok(false)
    }

    /// mk28 — between two poses (`docs/multipass_plan.md` §4, VU C20): sends the end-of-capture control frame (`0x41`:
    /// the sensor waits for the finger to lift; or `0x30`: idle at once), then polls until the sensor is back at rest
    /// (state 0x00), which is the state macOS re-arms from with `0x40`. Images still pending (state 0x07) are read and
    /// DROPPED (macOS reads 27 images for 7 sent to the SEP). Sensor-layer clear frames only, nothing goes to the SEP.
    pub fn rest_after_pose(&mut self, stop: SensorStop, timeout_ms: u64) -> Result<(), String> {
        let frame = match stop {
            SensorStop::EndCapture41 => sensor::CMD_END_CAPTURE,
            SensorStop::Stop30 => sensor::CMD_STOP_SCAN,
        };
        (self.log)(&format!("capteur : trame de fin de capture {} (jamais émise en natif avant mk28) — RETIRE LE DOIGT", hex(&frame)));
        self.s.xfer(&frame, false).map_err(|e| format!("SPI fin de capture : {e}"))?;
        let t0 = self.s.now_ms();
        let mut last: Option<u8> = None;
        let mut dropped = 0usize;
        let mut stops = 0usize;
        loop {
            let t = self.s.now_ms() - t0;
            if t >= timeout_ms {
                return Err(format!(
                    "capteur pas revenu au repos (0x00) en {} s après la trame de fin de capture (dernier état {})",
                    timeout_ms / 1000,
                    last.map_or("??".into(), |s| format!("{s:#04x}"))
                ));
            }
            let st = self.status_quiet()?;
            let state = st.map(|b| b[7]);
            let len = Self::pending(&st);
            if state != last {
                (self.log)(&format!(
                    "capteur après fin de capture : état {} (longueur en attente {:#x}){}",
                    state.map_or("??".into(), |s| format!("{s:#04x}")),
                    len,
                    if state == Some(sensor::ST_WAIT_LIFT) { " — doigt encore posé : RETIRE LE DOIGT" } else { "" }
                ));
                last = state;
            }
            if state == Some(sensor::ST_ANSWER_READY) && len >= MATCH_IMAGE_MIN {
                if dropped >= REST_MAX_DROPPED {
                    return Err(format!("capteur : plus de {REST_MAX_DROPPED} images en attente après la trame de fin de capture"));
                }
                let l = len.min(sbio_gate::MATCH_IMAGE_TOTAL);
                let req = sensor::build_read_request(l as u32);
                let mut tx = vec![0u8; req.len() + l];
                tx[..req.len()].copy_from_slice(&req);
                let n = self.s.xfer(&tx, true).map_err(|e| format!("SPI lecture d'image surnuméraire : {e}"))?.len();
                dropped += 1;
                (self.log)(&format!("capteur : image surnuméraire n°{dropped} lue et JETÉE ({n} o de transfert, jamais relayée ni journalisée)"));
                last = None;
                continue;
            }
            // mk30 (run 04:06, passe 15) : doigt levé pendant la lecture de l'image surnuméraire → le capteur se
            // RÉARME (0x11, balayage) au lieu d'aller au repos, puis capture tout nouveau contact. 0x30 = arrêt du
            // balayage, repos immédiat (VU ×4 sous macOS, trame d'arrêt après le résultat en C20).
            if state == Some(sensor::ST_SCANNING) && stops < REST_MAX_STOPS {
                stops += 1;
                (self.log)(&format!("capteur réarmé (0x11) après la fin de capture → trame d'arrêt {} (n°{stops})", hex(&sensor::CMD_STOP_SCAN)));
                self.s.xfer(&sensor::CMD_STOP_SCAN, false).map_err(|e| format!("SPI arrêt du balayage : {e}"))?;
                last = None;
                self.s.sleep_ms(20);
                continue;
            }
            if state == Some(sensor::ST_IDLE) {
                (self.log)(&format!("capteur au repos (0x00) {t} ms après la trame de fin de capture ; {dropped} image(s) jetée(s)"));
                return Ok(());
            }
            self.s.sleep_ms(20);
        }
    }

    /// Reads `len` bytes of the pending image: ONE full-duplex transfer of the 0x13 read request (11 bytes) followed
    /// by `len` zero bytes; the image is the reply after the request header. `len` is the sensor-announced length
    /// (bounded to sbio_gate::MATCH_IMAGE_TOTAL = 0x7200 by the kernel gate on 0x65).
    fn read_image_bytes(&mut self, len: usize) -> Result<Vec<u8>, String> {
        if len > sbio_gate::MATCH_IMAGE_TOTAL {
            return Err(format!("image annoncée {len:#x} o > 0x7200 (refus)"));
        }
        let req = sensor::build_read_request(len as u32);
        let mut tx = vec![0u8; req.len() + len];
        tx[..req.len()].copy_from_slice(&req);
        (self.log)(&format!("SPI> lecture image : 0x13 {len:#x} o ({})", hex(&req)));
        let r = self.s.xfer(&tx, true).map_err(|e| format!("SPI lecture image : {e}"))?;
        let data = r
            .get(req.len()..req.len() + len)
            .ok_or_else(|| format!("image : réponse SPI {} o, trop courte pour {len:#x} o @ {}", r.len(), req.len()))?
            .to_vec();
        (self.log)(&format!("SPI< image {:#x} o lus (tête {})", data.len(), hex(&data[..data.len().min(24)])));
        // DIAGNOSTIC (structure seule, AUCUN contenu bio) : l'image = 12 tranches de 0x980, chacune en-tête
        // `80 52 NN 80 09 …` (NN = index de bloc). Si notre lecture en UN transfert est correcte, NN doit valoir
        // 0,1,…,11 ; si NN reste 0 (ou n'incrémente pas), la lecture a besoin des 12 lectures séparées de macOS.
        if data.len() == sep_proto::gt::IMAGE_LEN {
            let nns: Vec<u8> = (0..sep_proto::gt::SLICES_PER_IMAGE)
                .map(|k| data.get(k * sep_proto::gt::SLICE_LEN + 2).copied().unwrap_or(0xff))
                .collect();
            let magic_ok = (0..sep_proto::gt::SLICES_PER_IMAGE)
                .all(|k| data.get(k * sep_proto::gt::SLICE_LEN).copied() == Some(0x80) && data.get(k * sep_proto::gt::SLICE_LEN + 1).copied() == Some(0x52));
            (self.log)(&format!(
                "image : 12 tranches de 0x980 — en-têtes 80 52 présents partout={magic_ok} ; index NN par tranche = {nns:?} (attendu 0..11 si la lecture en un bloc est correcte)"
            ));
        }
        Ok(data)
    }
}

fn extract(resp: &[u8], len: usize, what: &str) -> Result<Vec<u8>, String> {
    let off = sensor::RELAY_RESP_OFF;
    resp.get(off..off + len).map(<[u8]>::to_vec).ok_or_else(|| format!("{what} : réponse capteur {} o, trop courte pour {len} o @ {off}", resp.len()))
}

/// Patch block check before pushing it (sbio6..11 `verify_reassembled_patch`): u16 LE prefix == length - 2.
pub fn check_patch(block: &[u8]) -> Result<(), String> {
    if block.len() < 2 || u16::from_le_bytes([block[0], block[1]]) as usize != (block.len() - 2) & 0xffff {
        return Err(format!("patch : préfixe != longueur-2 ({})", short(block)));
    }
    Ok(())
}

fn sep_cmd(sep: &mut dyn Sep, log: &mut dyn FnMut(&str), op: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
    let name = RELAY_SEQUENCE.iter().find(|s| s.op == op).map_or("?", |s| s.name);
    log(&format!("SEP> {op:#04x} {name} {}", short(payload)));
    let r = sep.cmd(op, payload).map_err(|e| format!("sbio {op:#04x} : {e}"))?;
    log(&format!("SEP< {op:#04x} {name} {}", short(&r)));
    Ok(r)
}

/// `sep_cmd` for replies that must not appear in the log, even partially (mk28: match_info_t, HRLB): the reply is
/// logged as length + sha256/8 only.
fn sep_cmd_redacted(sep: &mut dyn Sep, log: &mut dyn FnMut(&str), op: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
    log(&format!("SEP> {op:#04x} ? {}", short(payload)));
    let r = sep.cmd(op, payload).map_err(|e| format!("sbio {op:#04x} : {e}"))?;
    log(&format!("SEP< {op:#04x} ? {} o : contenu NON journalisé, sha256/8 {}", r.len(), hex(&sha256::sha256(&r)[..8])));
    Ok(r)
}

/// Checks of the calibration file that need no hardware: length, sha256, head (the kernel checks length, head and
/// CRC-32 again).
pub fn check_calib(blob: &[u8]) -> Result<(), String> {
    if blob.len() != CALIB_LEN {
        return Err(format!("calibration : {} o ({CALIB_LEN} attendus)", blob.len()));
    }
    let h = hex(&sha256::sha256(blob));
    if h != CALIB_SHA256 {
        return Err(format!("calibration : sha256 {h} ≠ {CALIB_SHA256} (blob capturé c12)"));
    }
    if blob[CALIB_SERIAL_AT..CALIB_SERIAL_AT + sensor::SERIAL_LEN] != SERIAL_J314C {
        return Err("calibration : n° de série capteur absent à l'offset 91".into());
    }
    Ok(())
}

/// The calibration blob from the four c12 A8 files of 0x5b (each gt header checked: version 1, op 0x5b, total
/// 0xfc99, offsets contiguous), then `check_calib`.
pub fn calib_from_c12(dir: &std::path::Path) -> Result<Vec<u8>, String> {
    let mut blob = Vec::with_capacity(CALIB_LEN);
    for f in CALIB_C12_FILES {
        let p = dir.join(f);
        let b = std::fs::read(&p).map_err(|e| format!("{} : {e}", p.display()))?;
        let h = sep_proto::gt::OolHeader::parse(&b).ok_or_else(|| format!("{f} : en-tête court"))?;
        let len = h.len as usize;
        if h.valid != 1 || h.ty != 0x5b || h.total as usize != CALIB_LEN || h.offset as usize != blob.len() || OOL_HDR + len > b.len() {
            return Err(format!("{f} : en-tête gt inattendu {h:?}"));
        }
        blob.extend_from_slice(&b[OOL_HDR..OOL_HDR + len]);
    }
    check_calib(&blob)?;
    Ok(blob)
}

/// Steps 1-3 (SEP + sensor relay) and the patch fetch. Returns the patch block. With a calibration blob, the live
/// sensor serial must be the one it holds (checked before the first command to the SEP).
pub fn session<S: Sensor>(sep: &mut dyn Sep, m: &mut Mesa<'_, S>, calib: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let id = m.identity()?;
    relay_to_patch(sep, m, &id, calib)
}

/// 0x17 (serial of `id`) .. 0x5f, shared by both passes. Returns the patch block (prefix checked).
fn relay_to_patch<S: Sensor>(sep: &mut dyn Sep, m: &mut Mesa<'_, S>, id: &[u8], calib: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let serial = &id[sensor::SERIAL_RANGE];
    (m.log)(&format!("identité OK, n° de série {}", hex(serial)));
    if serial != SERIAL_J314C {
        return Err("n° de série != gabarit c12 : 0x17 non envoyé".into());
    }
    if let Some(c) = calib {
        if c.get(CALIB_SERIAL_AT..CALIB_SERIAL_AT + sensor::SERIAL_LEN) != Some(serial) {
            return Err("n° de série capteur ≠ celui du blob de calibration : rien envoyé au SEP".into());
        }
        (m.log)("n° de série capteur = celui du blob de calibration (offset 91)");
    }
    let r = sep_cmd(sep, m.log, 0x17, serial)?;
    if !r.is_empty() {
        return Err(format!("0x17 : réponse de {} o (0 attendu)", r.len()));
    }
    let kx = sep_cmd(sep, m.log, 0x15, &KX_SESSION)?;
    if kx.len() != 0x28 {
        return Err(format!("0x15 : blob de {} o (40 attendu)", kx.len()));
    }
    let resp = m.relay(sensor::OP_KEY_EXCHANGE, &kx, KX_PENDING)?;
    let back = extract(&resp, 0x28, "0x72")?;
    let r = sep_cmd(sep, m.log, 0x16, &back)?;
    if !r.is_empty() {
        return Err(format!("0x16 : réponse de {} o (0 attendu)", r.len()));
    }
    let cnt = sep_cmd(sep, m.log, 0x42, &[])?;
    if cnt.len() != 0x40 {
        return Err(format!("0x42 : blob de {} o (64 attendu)", cnt.len()));
    }
    let resp = m.relay(sensor::OP_SEQ_COUNTER, &cnt, CNT_PENDING)?;
    let back = extract(&resp, 0x40, "0x73")?;
    let r = sep_cmd(sep, m.log, 0x18, &back)?;
    if !r.is_empty() {
        return Err(format!("0x18 : réponse de {} o (0 attendu)", r.len()));
    }
    let patch = sep_cmd(sep, m.log, 0x5f, &PATCH_INPUT)?;
    check_patch(&patch)?;
    (m.log)(&format!("patch reçu et réassemblé : {:#x} o", patch.len()));
    Ok(patch)
}

/// Step 4, macOS sequence (C17..C20, 8/8 pushes, `analysis/spi2_gpio_timeline.py`): prelude → wait for the ready pin
/// (the prelude raises it) → ONE status read (acknowledges it) → the block at once, in ONE transfer → NO SPI until
/// the ready pin rises again (macOS: 38-55 ms after the block) → ONE status read, byte 1 == 0x29 = loaded.
/// J5 v1 skipped the middle read and polled during the load: refused (journal 2026-11-22 20:16 / 21:00).
pub fn push_patch<S: Sensor>(m: &mut Mesa<'_, S>, block: &[u8]) -> Result<Verdict, String> {
    let before = m.status()?;
    (m.log)(&format!("état avant le push : {}", before.map_or("non reconnu".into(), |b| hex(&b))));
    // Prelude without the GAP_MS pause (macOS: IRQ ~0.1 ms after, status read ~1.2 ms after).
    m.s.xfer(&PATCH_PRELUDE, false).map_err(|e| format!("SPI prélude 0x60 : {e}"))?;
    (m.log)(&format!("SPI> prélude 0x60 {}", short(&PATCH_PRELUDE)));
    let t = m.s.now_ms();
    let up = m.wait_pin(true, PRELUDE_IRQ_MS);
    (m.log)(&format!("IRQ 195 après le prélude : {} (t+{} ms)", pin(up), m.s.now_ms() - t));
    let mid = m.status_raw()?;
    (m.log)(&format!("état entre prélude et bloc : {}", mid.map_or("non reconnu".into(), |b| hex(&b))));
    if mid.is_none() {
        return Err("état entre prélude et bloc non reconnu : bloc non envoyé".into());
    }
    let low = m.s.ready();
    let t = m.s.now_ms();
    m.s.xfer(block, false).map_err(|e| format!("SPI bloc du patch : {e}"))?;
    let t_done = m.s.now_ms();
    (m.log)(&format!("SPI> bloc du patch en UN transfert : {} en {} ms (IRQ 195 avant : {})", short(block), t_done - t, pin(low)));
    // No SPI while the sensor processes the block: wait for the ready pin only. If it is still high (prelude IRQ
    // not cleared), first wait for it to drop, so that a stale level is not taken for "load done".
    if m.s.ready() == Some(true) {
        let down = m.wait_pin(false, WAIT_LOAD_IRQ_MS);
        (m.log)(&format!("IRQ 195 encore haute après le bloc ; retombée : {} (t+{} ms)", pin(down), m.s.now_ms() - t_done));
    }
    let up = m.wait_pin(true, WAIT_LOAD_IRQ_MS);
    let el = m.s.now_ms() - t_done;
    (m.log)(&format!("IRQ 195 après le bloc : {} (t+{el} ms)", pin(up)));
    let irq_seen = up == Some(true);
    let st = m.status_raw()?;
    (m.log)(&format!("t+{el} ms état après le chargement : {}", st.map_or("non reconnu".into(), |b| hex(&b))));
    let st8 = st.map(|b| b[8]);
    if st8 == Some(PATCH_LOADED) {
        return Ok(Verdict::Loaded { t_ms: el, irq_seen });
    }
    // Diagnostic only (the sensor is done by now): one late read.
    m.s.sleep_ms(LATE_READ_MS);
    let late = m.status_raw()?;
    (m.log)(&format!("t+{} ms état tardif : {}", m.s.now_ms() - t_done, late.map_or("non reconnu".into(), |b| hex(&b))));
    if let Some(b) = late {
        if b[8] == PATCH_LOADED {
            return Ok(Verdict::Loaded { t_ms: m.s.now_ms() - t_done, irq_seen });
        }
    }
    let st8 = late.map(|b| b[8]).or(st8);
    Ok(if irq_seen { Verdict::Refused { st8 } } else { Verdict::NoIrq { st8 } })
}

fn pin(p: Option<bool>) -> &'static str {
    match p {
        Some(true) => "haute",
        Some(false) => "basse",
        None => "indisponible",
    }
}

fn expect_len(op: u8, r: &[u8], n: usize) -> Result<(), String> {
    if r.len() != n {
        return Err(format!("{op:#04x} : réponse de {} o ({n} attendus)", r.len()));
    }
    Ok(())
}

/// 0x31 → frame 0x55 → 0x75 answer → 0x32. Returns the 18-byte module serial the SEP answers.
fn module_serial<S: Sensor>(sep: &mut dyn Sep, m: &mut Mesa<'_, S>, n: u8) -> Result<Vec<u8>, String> {
    let what = format!("0x31 n°{n}");
    let blob = sep_cmd(sep, m.log, 0x31, &[])?;
    expect_len(0x31, &blob, 0x40)?;
    let st = m.param_frame(&what, &blob, &sensor::ST_SERIAL_READY)?;
    let pending = Mesa::<S>::pending(&Some(st));
    if pending != sensor::SERIAL_ANSWER_LEN {
        return Err(format!("{what} : réponse en attente {pending:#x} (0x4b attendu)"));
    }
    let resp = m.read_pending(&format!("réponse 0x75 ({what})"), pending)?;
    let back = sensor::serial_answer_payload(&resp).map_err(|e| format!("{what} : {e}"))?.to_vec();
    let serial = sep_cmd(sep, m.log, 0x32, &back)?;
    expect_len(0x32, &serial, MODULE_SERIAL_LEN)?;
    Ok(serial)
}

/// Step 5 (docs/j5_params_protocol.md §1, §6), only after a loaded patch. Returns the module serial.
pub fn params<S: Sensor>(sep: &mut dyn Sep, m: &mut Mesa<'_, S>, calib: Option<&[u8]>) -> Result<Vec<u8>, String> {
    for op in [0x5d, 0x5c] {
        let blob = sep_cmd(sep, m.log, op, &PARAMS_INPUT)?;
        expect_len(op, &blob, 0x37)?;
        m.param_frame(&format!("{op:#04x}"), &blob, &sensor::ST_AFTER_PARAMS)?;
    }
    let r = sep_cmd(sep, m.log, 0x6a, &[])?;
    expect_len(0x6a, &r, 0)?;
    let s1 = module_serial(sep, m, 1)?;
    if let Some(c) = calib {
        if c[CALIB_MODULE_AT..CALIB_MODULE_AT + MODULE_SERIAL_LEN] != s1[..] {
            return Err("0x32 : n° de série module ≠ celui du blob de calibration (offset 889) : arrêt avant 0x01".into());
        }
        (m.log)("0x32 : n° de série module = celui du blob de calibration (offset 889)");
    }
    let r = sep_cmd(sep, m.log, 0x01, &[])?;
    expect_len(0x01, &r, 0)?;
    let r = sep_cmd(sep, m.log, 0x1f, &[])?;
    if r != MATCH_POLICY_REF {
        return Err(format!("0x1f : réponse {} ≠ macOS {}", hex(&r), hex(&MATCH_POLICY_REF)));
    }
    let s2 = module_serial(sep, m, 2)?;
    if s2 != s1 {
        return Err("0x32 n°2 : n° de série module différent du n°1".into());
    }
    Ok(s1)
}

/// Step 6: 0x5b (whole blob; the kernel fragments it) then 0x63. Nothing on SPI.
pub fn calibrate(sep: &mut dyn Sep, log: &mut dyn FnMut(&str), blob: &[u8]) -> Result<Verdict, String> {
    check_calib(blob)?;
    let r = sep_cmd(sep, log, 0x5b, blob)?;
    expect_len(0x5b, &r, 0)?;
    let info = sep_cmd(sep, log, 0x63, &[])?;
    expect_len(0x63, &info, 0x1c)?;
    // 0x63 +0x08 (mot index 2) EXCLU de la comparaison : c'est un report de taille OOL transport (0x4000 natif =
    // SBIO_OOL_SIZE, vs 0 en capture HV), JAMAIS lu par le kext (getCalibrationDataInfo @0x9792654 = pur relais ;
    // setCalibrationData @0x97927f4 ne lit que +0x10 = version, identique chez nous) et figé à 0 sur 44 captures
    // (c5..c20, HV 13.5 et 13.7.8) → bénin, pas un signal de calibration. VU statique+trace, docs/calib_0x63_field.md.
    let info_p08 = u32::from_le_bytes([info[8], info[9], info[10], info[11]]);
    let same = info[..8] == CAL_INFO_REF[..8] && info[12..] == CAL_INFO_REF[12..];
    log(&format!(
        "0x63 : {} ({} ; +0x08={:#010x} ignoré)",
        hex(&info),
        if same { "= macOS (hors +0x08)" } else { "≠ macOS" },
        info_p08
    ));
    Ok(Verdict::Calibrated { info_ref: same })
}

/// Frame 0x55 of a 2nd-pass parameter opcode with an exact blob length, status = the 0x5d one (C19/C20 2/2, C18).
fn param2<S: Sensor>(sep: &mut dyn Sep, m: &mut Mesa<'_, S>, op: u8, input: &[u8], len: usize) -> Result<(), String> {
    let blob = sep_cmd(sep, m.log, op, input)?;
    expect_len(op, &blob, len)?;
    m.param_frame(&format!("{op:#04x} (2e passe)"), &blob, &sensor::ST_AFTER_PARAMS)?;
    Ok(())
}

/// Step 7: the 2nd pass (docs/j5_params_protocol.md §8), after a 1st pass that ended with the macOS 0x63. `s1` = the
/// module serial of the 1st pass. Sensor powered on at the end (the caller powers it off).
pub fn pass2<S: Sensor>(sep: &mut dyn Sep, m: &mut Mesa<'_, S>, calib: &[u8], s1: &[u8]) -> Result<Verdict, String> {
    m.power_cycle()?;
    let r = sep_cmd(sep, m.log, 0x19, &[])?;
    expect_len(0x19, &r, 0)?;
    let id = m.identity2()?;
    (m.log)("2e passe : identité OK (même capteur)");
    let patch = relay_to_patch(sep, m, &id, Some(calib))?;
    if patch.len() != sbio_gate::PATCH2_LEN {
        return Err(format!("patch n°2 : {:#x} o ({:#x} attendus) : non poussé", patch.len(), sbio_gate::PATCH2_LEN));
    }
    let v = push_patch(m, &patch).map_err(|e| format!("push n°2 : {e}"))?;
    (m.log)(&format!("2e passe : {}", v.line()));
    if !matches!(v, Verdict::Loaded { .. }) {
        return Err(format!("patch n°2 non chargé ({}) : rien après 0x5f", v.line()));
    }
    for op in [0x5d, 0x5c] {
        param2(sep, m, op, &PARAMS_INPUT, 0x37)?;
    }
    param2(sep, m, 0x6a, &[], P6A_LEN)?;
    param2(sep, m, 0x6f, &[], P6F_LEN)?;
    let s3 = module_serial(sep, m, 3)?;
    if s3 != s1 {
        return Err("0x32 (2e passe) : n° de série module ≠ celui de la 1re passe : arrêt avant 0x01".into());
    }
    let r = sep_cmd(sep, m.log, 0x01, &[])?;
    expect_len(0x01, &r, 0)?;
    let r = sep_cmd(sep, m.log, 0x1f, &[])?;
    if r != MATCH_POLICY_REF {
        return Err(format!("0x1f (2e passe) : réponse {} ≠ macOS {}", hex(&r), hex(&MATCH_POLICY_REF)));
    }
    for k in 1..=2 {
        let info = sep_cmd(sep, m.log, 0x63, &[])?;
        expect_len(0x63, &info, 0x1c)?;
        // +0x08 exclu de la comparaison, comme calibrate() : report de taille OOL transport, bénin
        // (jamais lu par le kext, figé à 0 sur 44 captures ; cf. docs/calib_0x63_field.md).
        let info_p08 = u32::from_le_bytes([info[8], info[9], info[10], info[11]]);
        let same = info[..8] == CAL_INFO_REF[..8] && info[12..] == CAL_INFO_REF[12..];
        (m.log)(&format!("0x63 n°{k} (2e passe) : {} ({} ; +0x08={:#010x} ignoré)", hex(&info), if same { "= macOS (hors +0x08)" } else { "≠ macOS" }, info_p08));
        if !same {
            return Ok(Verdict::Pass2Done { info_ref: false });
        }
    }
    Ok(Verdict::Pass2Done { info_ref: true })
}

/// Hex dump of a B8 snapshot, 16 bytes per line (blobs are never interpreted).
fn dump(log: &mut dyn FnMut(&str), what: &str, b: &[u8]) {
    log(&format!("{what} : {} o", b.len()));
    for (i, c) in b.chunks(16).enumerate() {
        log(&format!("  {what} +{:#06x} : {}", i * 16, hex(c)));
    }
}

/// gt header of a B8 snapshot, for the log.
fn gt_head(b: &[u8]) -> String {
    match sep_proto::gt::OolHeader::parse(b) {
        Some(h) => format!(
            "gt version {:#x} total {:#x} offset {:#x} opcode {:#x} long {:#x}",
            h.valid, h.total, h.offset, h.ty, h.len
        ),
        None => "gt illisible (B8 < 0x1c o)".into(),
    }
}

fn word_line(w: &RawWord) -> String {
    format!("TAG {:#04x} TYPE {:#04x} PARAM {:#04x} DATA {:#010x}", w.tag, w.ty, w.param, w.data)
}

/// Classification of the 0x03 answer (logged; the run goes on to the listening in every case).
pub fn classify_start(r: &StartReply) -> String {
    match r {
        StartReply::Silence => "SILENCE (aucun mot sbio en 6 s)".into(),
        StartReply::Answer(w) if sbio_gate::is_plain_ack(w.tag, w.ty, w.param, w.data, &w.b8) => {
            format!("ACK vide ({}, B8 {})", word_line(w), gt_head(&w.b8))
        }
        StartReply::Answer(w) => {
            let payload = sep_proto::gt::OolHeader::parse(&w.b8).map_or(String::new(), |h| {
                let n = (h.len as usize).min(w.b8.len().saturating_sub(OOL_HDR));
                format!(", charge {}", short(&w.b8[OOL_HDR..OOL_HDR + n]))
            });
            format!("RÉPONSE NON CONFORME à un ack vide ({}, B8 {}{payload})", word_line(w), gt_head(&w.b8))
        }
    }
}

/// Step 8 (E-ENROLL-START), after a 2nd pass with the macOS 0x63 twice; sensor powered, at the macOS rest state.
/// ONE 0x03, then `LISTEN_MS` of listening: nothing is ever sent to the SEP again, the only SPI traffic is ONE status
/// read per rise of the ready pin (at most `LISTEN_MAX_READS`).
pub fn enroll_start<S: Sensor>(sep: &mut dyn Sep, m: &mut Mesa<'_, S>) -> Verdict {
    (m.log)(&format!(
        "E-ENROLL-START : SEP> 0x03 commandStartEnroll, enroll_indata_v2_t {} o = {} (TOUT À ZÉRO : contenu réel inconnu, hypothèse)",
        ENROLL_INDATA_MIN.len(),
        hex(&ENROLL_INDATA_MIN)
    ));
    let reply = match sep.bio_start(&ENROLL_INDATA_MIN) {
        Ok(r) => r,
        Err(e) => return Verdict::Stopped(format!("0x03 : {e}")),
    };
    let answer = classify_start(&reply);
    (m.log)(&format!("SEP< 0x03 : {answer}"));
    if let StartReply::Answer(w) = &reply {
        dump(m.log, "B8 réponse 0x03", &w.b8);
    }
    (m.log)(&format!(
        "ÉCOUTE {} s : rien n'est envoyé au SEP ; état capteur lu seulement quand l'IRQ 195 monte. Ne posez RIEN avant « POSEZ LE DOIGT ».",
        LISTEN_MS / 1000
    ));
    let t0 = m.s.now_ms();
    let mut last = m.s.ready();
    (m.log)(&format!("IRQ 195 au début de l'écoute : {}", pin(last)));
    if last.is_none() {
        (m.log)("broche prête indisponible : aucune lecture d'état pendant l'écoute");
    }
    let (mut next_prompt, mut irqs, mut reads) = (0usize, 0usize, 0usize);
    let mut spont = Vec::new();
    let mut halted = None;
    loop {
        let t = m.s.now_ms() - t0;
        if t >= LISTEN_MS {
            break;
        }
        while next_prompt < PROMPTS.len() && t >= PROMPTS[next_prompt].0 {
            (m.log)(&format!(">>>>>>>>>> t={} s : {} <<<<<<<<<<", PROMPTS[next_prompt].0 / 1000, PROMPTS[next_prompt].1));
            next_prompt += 1;
        }
        let p = m.s.ready();
        if p == Some(true) && last != Some(true) {
            irqs += 1;
            if reads < LISTEN_MAX_READS {
                reads += 1;
                match m.status_raw() {
                    Ok(Some(b)) => {
                        let pend = Mesa::<S>::pending(&Some(b));
                        let extra = if pend > 0 {
                            format!(" ; réponse en attente {pend:#x} o (NON lue : aucun relais autorisé)")
                        } else {
                            String::new()
                        };
                        (m.log)(&format!("t={t} ms IRQ 195 montée n°{irqs} : état {} (octet d'état {:#04x}){extra}", hex(&b), b[7]));
                    }
                    Ok(None) => (m.log)(&format!("t={t} ms IRQ 195 montée n°{irqs} : état non reconnu (en-tête ≠ 80 20 00 10)")),
                    Err(e) => (m.log)(&format!("t={t} ms IRQ 195 montée n°{irqs} : lecture d'état en erreur : {e}")),
                }
            } else {
                (m.log)(&format!("t={t} ms IRQ 195 montée n°{irqs} : plafond de {LISTEN_MAX_READS} lectures atteint, pas de lecture"));
            }
            last = m.s.ready();
        } else {
            if p != last {
                (m.log)(&format!("t={t} ms IRQ 195 : {}", pin(p)));
            }
            last = p;
        }
        match sep.listen(LISTEN_POLL_MS) {
            Ok(None) => {}
            Ok(Some(SepEvent::Notify(w))) => {
                (m.log)(&format!("t={t} ms SEP< notification {} (non répondue)", word_line(&w)));
                spont.push(format!("t={t}ms notif {}", word_line(&w)));
            }
            Ok(Some(SepEvent::Spont(w))) => {
                (m.log)(&format!("t={t} ms SEP< MOT SPONTANÉ {} ; B8 {} — NON répondu (aucune réponse établie)", word_line(&w), gt_head(&w.b8)));
                dump(m.log, "B8 spontané", &w.b8);
                spont.push(format!("t={t}ms {} ({})", word_line(&w), gt_head(&w.b8)));
            }
            Ok(Some(SepEvent::Halted(h))) | Err(h) => {
                (m.log)(&format!("t={t} ms écoute interrompue : {h}"));
                halted = Some(h);
                break;
            }
        }
    }
    (m.log)(">>>>>>>>>> FIN DE L'ÉCOUTE : RETIREZ LE DOIGT <<<<<<<<<<");
    Verdict::EnrollStart { answer, spont, irqs, reads, halted }
}

/// Classification of the J26 faithful-0x03 reply: ack 0xfc (SEP enters enroll under the native keybag) vs GT error
/// 0xff + the u32 code at OOL +0x10 (`docs/biometrickit_protocol.md` §c) vs non-conforming vs silence. `decided` =
/// a definite ack-or-error was read.
pub fn classify_probe(r: &StartReply) -> (String, bool) {
    match r {
        StartReply::Silence => ("SILENCE (aucun mot sbio en 6 s)".into(), false),
        StartReply::Answer(w) => match sbio_gate::decode_enroll_reply(w.tag, &w.b8) {
            sbio_gate::EnrollReply::Ack => (
                format!("ACCEPTÉ (ack 0xfc) — le SEP entre en mode enrôlement sous le keybag natif ({})", word_line(w)),
                true,
            ),
            sbio_gate::EnrollReply::Error(code) => (
                format!(
                    "REFUSÉ (erreur GT 0xff) code={code:#010x} (lu à OOL +0x10) — la trame 0x03 est byte-exact VU (003329_08_A.bin, AUCUN champ DÉDUIT) donc un refus = refus de POLITIQUE (le SEP exige l'état ACM/verify_secret), PAS un refus de FORME ; comparer le code à la table d'erreurs du kext ({})",
                    word_line(w)
                ),
                true,
            ),
            sbio_gate::EnrollReply::NonConforming(t) => (
                format!("NON CONFORME (TAG {t:#04x}, ni ack 0xfc ni erreur 0xff) ({})", word_line(w)),
                false,
            ),
        },
    }
}

/// J26 AUTHORISATION PROBE (kernel `allow_sks=17` + `allow_sbio_bio=2`), after a 2nd pass with the macOS 0x63 twice.
/// Sends ONE FAITHFUL 0x03 commandStartEnroll (uid + the marked probe CredentialSet), reads its immediate reply, and
/// STOPS — NO listening, NO finger, so the SEP is never left waiting for a capture. The enroll_indata_v2_t structure is
/// VU (capture `003329_08_A.bin`); only the 16-byte CredentialSet is a deliberately marked probe value (no real secret).
pub fn enroll_probe<S: Sensor>(sep: &mut dyn Sep, m: &mut Mesa<'_, S>, uid: u32) -> Verdict {
    let indata = sbio_gate::build_enroll_probe(uid);
    (m.log)(&format!(
        "J26 : SEP> 0x03 commandStartEnroll, enroll_indata_v2_t {} o FIDÈLE = {} (usingAuthToken 0, uid {uid}, tokenLength 0x10, CredentialSet 16 o = SONDE marquée 'J26-PROBE-NOTACM', PAS un secret)",
        indata.len(),
        hex(&indata)
    ));
    let reply = match sep.bio_start(&indata) {
        Ok(r) => r,
        Err(e) => return Verdict::Stopped(format!("0x03 : {e}")),
    };
    let (answer, decided) = classify_probe(&reply);
    (m.log)(&format!("SEP< 0x03 : {answer}"));
    if let StartReply::Answer(w) = &reply {
        dump(m.log, "B8 réponse 0x03", &w.b8);
    }
    (m.log)("J26 : ARRÊT immédiat après lecture du 0x03 — AUCUN doigt, AUCUNE boucle de poses (le SEP n'est pas laissé en attente de capture).");
    Verdict::EnrollProbe { answer, decided }
}

/// J36 enroll GATE (kernel `allow_sks=27` + `allow_sbio_bio=3`). Same reading as J26, but the 0x03 carries uid 1000 and
/// the J36 test credential (`sbio_gate::build_enroll_gate`), i.e. the SAME 16 bytes the kernel presented in verify_secret
/// 0x8c just before (macOS coupling, trace 003319 -> 003329). The write blocks in the kernel until that verify_secret is
/// read; if it was not PARAM 0 the kernel sends nothing (EPERM). Reads the reply and STOPS: no finger, no pose.
pub fn enroll_gate<S: Sensor>(sep: &mut dyn Sep, m: &mut Mesa<'_, S>) -> Verdict {
    let indata = sbio_gate::build_enroll_gate();
    (m.log)(&format!(
        "J36 : SEP> 0x03 commandStartEnroll, enroll_indata_v2_t {} o = {} (usingAuthToken 0, uid {}, tokenLength 0x10, CredentialSet 16 o = credential de TEST J36, le même que dans le verify_secret 0x8c ; pas un secret)",
        indata.len(),
        hex(&indata),
        sbio_gate::J36_ENROLL_UID
    ));
    let reply = match sep.bio_start(&indata) {
        Ok(r) => r,
        Err(e) => return Verdict::Stopped(format!("0x03 (J36) : {e} (EPERM = le noyau n'a pas admis le 0x03 : verify_secret 0x8c non accepté, voir dmesg)")),
    };
    let (answer, decided) = classify_probe(&reply);
    (m.log)(&format!("SEP< 0x03 (J36) : {answer}"));
    if let StartReply::Answer(w) = &reply {
        dump(m.log, "B8 réponse 0x03", &w.b8);
    }
    (m.log)("J36/J37 : en J37 (allow_sks=28), le noyau remplace ce credential de test par le handle du scrd ContextCreate si le 0x8c accepté le portait (valeur jamais rendue ici).");
    (m.log)("J36 : ARRÊT immédiat après lecture du 0x03 — AUCUN doigt, AUCUNE pose.");
    Verdict::EnrollProbe { answer, decided }
}

/// One line per entry of a 0x6b GetCatacombState reply ({id, state} ; ids and states only, no template data).
pub fn catacomb_state_line(r: &[u8]) -> String {
    match sbio_gate::catacomb_state_count(r) {
        None => format!("réponse {} o : pas une liste d'entrées de 8 o", r.len()),
        Some(n) => (0..n)
            .filter_map(|i| sbio_gate::catacomb_state_entry(r, i))
            .map(|(id, st)| format!("{{catacombe {id:#010x} état {st:#x}}}"))
            .collect::<Vec<_>>()
            .join(" "),
    }
}

/// J39 (`docs/native_enroll_gate_j39.md`): the catacomb init macOS plays right after the 2nd pass when no catacomb
/// file exists (VU ENR seq 369-380): 0x6b, 0x2d with `ff ff ff ff`, 0x6b. Logs the two state lists and whether the
/// system catacomb (0xffffffff) gained bit 0x2 (macOS: 0x1 -> 0x3). A malformed answer stops (fail-closed); a state
/// that did not change is logged, not fatal (the 0x03 that follows is the measurement).
pub fn j39_catacomb_init(sep: &mut dyn Sep, log: &mut dyn FnMut(&str)) -> Result<(), String> {
    let before = sep.cmd(sbio_gate::OP_GET_CATACOMB_STATE, &[]).map_err(|e| format!("0x6b (1) : {e}"))?;
    sbio_gate::catacomb_state_count(&before).ok_or(format!("0x6b (1) : réponse {} o mal formée", before.len()))?;
    log(&format!("J39 : SEP< 0x6b GetCatacombState AVANT 0x2d : {}", catacomb_state_line(&before)));
    let ack = sep.cmd(sbio_gate::OP_NO_CATACOMB, &sbio_gate::NO_CATACOMB_SYSTEM).map_err(|e| format!("0x2d : {e}"))?;
    if !ack.is_empty() {
        return Err(format!("0x2d : ack de {} o (attendu < fc TYPE 0x2d vide)", ack.len()));
    }
    log("J39 : SEP< 0x2d NoCatacomb(0xffffffff) ACQUITTÉ (< fc vide)");
    let after = sep.cmd(sbio_gate::OP_GET_CATACOMB_STATE, &[]).map_err(|e| format!("0x6b (2) : {e}"))?;
    sbio_gate::catacomb_state_count(&after).ok_or(format!("0x6b (2) : réponse {} o mal formée", after.len()))?;
    log(&format!("J39 : SEP< 0x6b GetCatacombState APRÈS 0x2d : {}", catacomb_state_line(&after)));
    let sys = |r: &[u8]| sbio_gate::catacomb_state_of(r, sbio_gate::CATACOMB_UID_NONE);
    let (a, b) = (sys(&before), sys(&after));
    let loaded = b.is_some_and(|s| s & sbio_gate::CATACOMB_LOADED_BIT != 0);
    log(&format!(
        "J39 : catacombe système {a:x?} → {b:x?} ; bit 0x2 {} (macOS ENR : 0x1 → 0x3) ; suite : 0x03 après la chaîne EP 0x12",
        if loaded { "POSÉ" } else { "ABSENT" }
    ));
    Ok(())
}

/// Loads the catacomb store DIR into the import order of `daemon::init_plan`: reads every `*.bin`, validates each as
/// an LTFC container (magic + container version + uid, via `BlobStore::on_export`), and returns the 0x6d payloads in
/// the order the import plays them (uid 0xffffffff first, then the user uids — `daemon::import_order`). The per-uid
/// body is NEVER interpreted. The caller still checks each file against the store's SHA256SUMS before this.
pub fn load_catacomb_store(dir: &std::path::Path) -> Result<Vec<Vec<u8>>, String> {
    use sep_proto::daemon::{init_plan, BlobStore, T_IMPORT};
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("{} : {e}", dir.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "bin"))
        .collect();
    files.sort();
    if files.is_empty() {
        return Err(format!("{} : aucun fichier .bin", dir.display()));
    }
    let mut store = BlobStore::new();
    for p in &files {
        let b = std::fs::read(p).map_err(|e| format!("{} : {e}", p.display()))?;
        store.on_export(&b).map_err(|e| format!("{} : pas un blob LTFC valide ({e})", p.display()))?;
    }
    init_plan(&store)
        .into_iter()
        .filter(|(op, _)| *op == T_IMPORT)
        .map(|(_, p)| p.map(<[u8]>::to_vec).ok_or_else(|| "init_plan : un import 0x6d sans charge (store incomplet)".to_string()))
        .collect()
}

/// J31 catacomb import (kernel `allow_catacomb=1`), after a 2nd pass with the macOS 0x63 twice. Pushes each LTFC blob
/// of `imports` (uid 0xffffffff first, then the user uid — `daemon::import_order`) as ONE 0x6d LoadCatacomb; the
/// kernel fragments it AP -> SEP by 0x3fe4, exactly like 0x5b, and the gate pins order + structure (magic/version/
/// uid/size). Each import REQUIRES the empty `< fc TYPE 0x6d` ack. The surrounding boot queries are NOT emitted
/// (their framing is not VU): whether the SEP accepts a standalone import is what the run measures. Fail-closed.
pub fn import_catacomb(sep: &mut dyn Sep, log: &mut dyn FnMut(&str), imports: &[Vec<u8>]) -> Verdict {
    if imports.len() != sbio_gate::CATACOMB_IMPORTS {
        return Verdict::Stopped(format!(
            "catacombe : {} blob(s), {} attendus (uid 0xffffffff puis uid utilisateur)",
            imports.len(),
            sbio_gate::CATACOMB_IMPORTS
        ));
    }
    // Same order the kernel gate enforces (fail-closed BEFORE anything is sent): uid -1 first, user uid second.
    let mut uids = Vec::with_capacity(imports.len());
    for (k, blob) in imports.iter().enumerate() {
        let uid = match sbio_gate::catacomb_uid(blob) {
            Ok(u) => u,
            Err(e) => return Verdict::Stopped(format!("catacombe blob #{k} : {e}")),
        };
        if k == 0 && uid != sbio_gate::CATACOMB_UID_NONE {
            return Verdict::Stopped("catacombe : le 1er blob doit être uid 0xffffffff (système)".into());
        }
        if k == 1 && uid == sbio_gate::CATACOMB_UID_NONE {
            return Verdict::Stopped("catacombe : le 2e blob doit être un uid utilisateur".into());
        }
        uids.push(uid);
    }
    for (k, blob) in imports.iter().enumerate() {
        log(&format!(
            "catacombe : import #{k} 0x6d LoadCatacomb uid {:#010x} ({:#x} o, LTFC, corps NON interprété)",
            uids[k],
            blob.len()
        ));
        let r = match sep.cmd(sbio_gate::OP_LOAD_CATACOMB, blob) {
            Ok(r) => r,
            Err(e) => return Verdict::Stopped(format!("catacombe import #{k} (0x6d) : {e}")),
        };
        if !r.is_empty() {
            return Verdict::Stopped(format!(
                "catacombe import #{k} : ack 0x6d de {} o (attendu < fc TYPE 0x6d vide)",
                r.len()
            ));
        }
        log(&format!("catacombe : import #{k} ACQUITTÉ (< fc TYPE 0x6d vide)"));
    }
    Verdict::CatacombImported { n: imports.len() }
}

/// Max wait for the finger during the match probe (reuses the enroll listening budget).
pub const MATCH_FINGER_TIMEOUT_MS: u64 = LISTEN_MS;
/// Minimum pending length (bytes) for a sensor "answer ready" (state 0x07) to be treated as a finger IMAGE and read
/// for 0x65. The real image is 0x7200; residual ready states (e.g. identity, 0x1b bytes) are well below this and are
/// IGNORED so we never relay a small blob as the image. Tunable once the live image size is confirmed on hardware.
pub const MATCH_IMAGE_MIN: usize = 0x1000;
/// uid the match targets. J42 (bascule, `docs/native_enroll_j42.md`) : l'uid NATIF 1000 (keybag et catacombe natifs,
/// noyau allow_sks=34). L'uid macOS 501 de mk30 n'est plus servi par ce code (binaires mk30 figés dans ~/kbuild/mk30).
pub const MATCH_UID: u32 = sbio_gate::J36_ENROLL_UID;
/// Session correlation handle put in 0x06 +0x40 (echoed by the SEP in 0x07 +0x44). A live, non-secret correlation id;
/// fixed non-zero for now, to be refined from the capture if 0x07 still fails (docs/match_0x191.md §3/§5).
pub const MATCH_SESSION_HANDLE: u64 = 1;
/// How long to wait for the sensor to reach the scanning state (0x11) after the 0x40 arm frame.
pub const ARM_WAIT_MS: u64 = 2000;
/// If the sensor does NOT arm (no 0x11), only wait this long for a finger (diagnostic) instead of the full budget.
pub const ARM_DIAG_WAIT_MS: u64 = 15_000;

/// ÉTAPE 2 — the decisive TOKEN-LESS match probe. Imports the catacomb (uid 501), then runs ONE match attempt and
/// reads the SEP's verdict. The 0x06 is the marked token-less probe (sbio_gate::build_match_params_probe, carries NO
/// authorisation context); the 0x65 is the LIVE sensor image (read off the sensor when the finger is pressed, relayed
/// verbatim); the 0x09 reply is decoded into MATCH / NO MATCH / non-conforming. Fail-closed on every step. REQUIRES A
/// FINGER. The kernel gate (allow_sbio_match=1) independently enforces the same pass and the token-less 0x06.
pub fn match_probe<S: Sensor>(sep: &mut dyn Sep, m: &mut Mesa<'_, S>, imports: &[Vec<u8>]) -> Verdict {
    let imported = match import_catacomb(sep, m.log, imports) {
        Verdict::CatacombImported { n } => n,
        other => return other,
    };
    match_pass(sep, m, imported, &sbio_gate::MatchVariant::default())
}

/// allow_sks=24 — import the catacomb (T0), then OPTIONALLY ONE 0x71 LoadBioLockoutRecord with the `HRLB` record of
/// the served epoch (structure checked BEFORE anything is sent; the kernel holds the write until the deferred EP 0x12
/// chain is done, then logs BIT2 T2 after the ack), then the token-less match pass. The 0x71 REQUIRES the empty
/// `< fc TYPE 0x71` ack (VU macOS 24/24); anything else stops the run (fail-closed, no match).
pub fn bit2_match<S: Sensor>(sep: &mut dyn Sep, m: &mut Mesa<'_, S>, imports: &[Vec<u8>], biolockout: Option<&[u8]>) -> Verdict {
    bit2_match_v(sep, m, imports, biolockout, &sbio_gate::MatchVariant::default())
}

/// allow_sks=25 (`pending/mk25_match_variants_go.sh`) — `bit2_match` with ONE declared variant of the match pass
/// (docs/match_relay_spec.md §8, docs/match_code1_diff.md §3): 0x06 form (`+0x04` postpone, uid 0xffffffff, matchFlags
/// 0x01) and/or the pass without 0x28. The default variant is byte-for-byte `bit2_match`. The kernel gate
/// (`match_variant`) admits ONLY the declared form; the 0x06 stays token-less in every variant.
pub fn bit2_match_v<S: Sensor>(
    sep: &mut dyn Sep,
    m: &mut Mesa<'_, S>,
    imports: &[Vec<u8>],
    biolockout: Option<&[u8]>,
    v: &sbio_gate::MatchVariant,
) -> Verdict {
    bit2_match_p(sep, m, imports, biolockout, v, None)
}

/// mk28 — `bit2_match_v`, then either the single mk27 pass (`cfg` None) or the pass loop of `match_passes`.
pub fn bit2_match_p<S: Sensor>(
    sep: &mut dyn Sep,
    m: &mut Mesa<'_, S>,
    imports: &[Vec<u8>],
    biolockout: Option<&[u8]>,
    v: &sbio_gate::MatchVariant,
    cfg: Option<&PassCfg>,
) -> Verdict {
    if let Some(rec) = biolockout {
        if let Err(e) = sbio_gate::check_biolockout_record(rec) {
            return Verdict::Stopped(format!("biolockout : enregistrement HRLB refusé avant envoi ({e})"));
        }
    }
    let imported = match import_catacomb(sep, m.log, imports) {
        Verdict::CatacombImported { n } => n,
        other => return other,
    };
    match biolockout {
        Some(rec) => {
            (m.log)(&format!(
                "bit2 : 0x71 LoadBioLockoutRecord ({:#x} o, HRLB, corps NON interprété) — le noyau l'émet APRÈS la chaîne EP 0x12 différée (T1)",
                rec.len()
            ));
            if let Err(e) = load_biolockout(sep, m.log, rec) {
                return Verdict::Stopped(e);
            }
        }
        None => (m.log)("bit2 : 0x71 NON émis (pas de --biolockout) — run de contrôle"),
    }
    match cfg {
        Some(c) => match_passes(sep, m, imported, v, c),
        None => match_pass(sep, m, imported, v),
    }
}

/// The 0x71 LoadBioLockoutRecord (record already checked by the caller): requires the empty `< fc TYPE 0x71` ack.
pub fn load_biolockout(sep: &mut dyn Sep, log: &mut dyn FnMut(&str), rec: &[u8]) -> Result<(), String> {
    let r = sep.cmd(sbio_gate::OP_LOAD_BIOLOCKOUT, rec).map_err(|e| format!("biolockout 0x71 : {e}"))?;
    if !r.is_empty() {
        return Err(format!("biolockout 0x71 : ack de {} o (attendu < fc TYPE 0x71 vide)", r.len()));
    }
    log("bit2 : 0x71 ACQUITTÉ (< fc TYPE 0x71 vide) — lire « BIT2 T2 » dans dmesg");
    Ok(())
}

/// mk28 — which clear control frame ends a capture before the sensor is re-armed (`docs/multipass_plan.md` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensorStop {
    /// `0x41` (VU C20 ×4): the sensor waits for the finger to lift (state 0x10), then idles.
    EndCapture41,
    /// `0x30` (VU C20 ×4): idle at once.
    Stop30,
}

/// mk28 — the pass loop settings. The post-verdict tail is chosen by `MatchVariant::tail_macos`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassCfg {
    /// Passes asked (1..=`sbio_gate::MATCH_PASSES_MAX`); the kernel `match_passes` must be at least this.
    pub passes: u32,
    /// Stop the series after this many refusals (uid 0xffffffff). 5 refusals lock biometrics under macOS.
    pub max_refus: u32,
    pub stop: SensorStop,
    /// Finger window of passes 2.. (the 1st keeps `MATCH_FINGER_TIMEOUT_MS`).
    pub window_ms: u64,
}
/// Hard ceiling of `--max-refus` (5 refusals = biometric lockout, lockState 0x0045 under macOS).
pub const MAX_REFUS_CEIL: u32 = 4;
/// How long the sensor may take to idle after the end-of-capture frame (macOS: up to 3.2 s with the finger still on).
pub const REST_TIMEOUT_MS: u64 = 20_000;
/// Pending images read and dropped at most while waiting for the sensor to idle (macOS: up to 10 per pose).
pub const REST_MAX_DROPPED: usize = 16;
/// mk30 : trames d'arrêt 0x30 au plus, si le capteur se réarme (0x11) pendant le retour au repos.
pub const REST_MAX_STOPS: usize = 3;

/// What one pass of the loop gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PassVerdict {
    Match(u32),
    NoMatch,
    /// 0x09 reply that is not a match_info_t (TAG 0xff error = empty, or non-conforming), or 0x09 not sent.
    NoVerdict(String),
}

/// One post-verdict word (empty request). Its reply is logged as length + sha256/8 only. Ok(false) = the kernel
/// refused it without sending (EAGAIN: no TAG 0x03 notification for the 0x21).
fn tail_word(sep: &mut dyn Sep, log: &mut dyn FnMut(&str), op: u8, out: &mut Vec<String>) -> Result<bool, String> {
    log(&format!("SEP> {op:#04x} (fin de passe) vide"));
    match sep.cmd_x(op, &[]) {
        Ok(r) => {
            let sha = hex(&sha256::sha256(&r)[..8]);
            log(&format!("SEP< {op:#04x} (fin de passe) {} o sha256/8 {sha}", r.len()));
            out.push(format!("{op:#04x}→{}o", r.len()));
            Ok(true)
        }
        Err(CmdErr::NotSent(e)) => {
            log(&format!("{op:#04x} NON émis par le noyau ({e})"));
            out.push(format!("{op:#04x} non émis"));
            Ok(false)
        }
        Err(CmdErr::Fatal(e)) => Err(format!("fin de passe {op:#04x} : {e}")),
    }
}

/// mk28 — the words after a verdict (`docs/multipass_plan.md` §5). macOS tail (`v.tail_macos`): `0x1f`, `0x22`, `0x0b`
/// only after a match, `0x70` (HRLB kept, replaces the previous pass's), `0x21` only if the kernel saw the TAG 0x03
/// notification. mk27 tail: `0x0b`, `0x70`. Returns (log summary, 0x0b sent) or the word that failed fatally.
pub fn pass_tail(sep: &mut dyn Sep, log: &mut dyn FnMut(&str), v: &sbio_gate::MatchVariant, matched: bool, empty_verdict: bool) -> Result<(String, bool), String> {
    let mut out: Vec<String> = Vec::new();
    let mut cancel_sent = false;
    if v.tail_macos {
        tail_word(sep, log, sbio_gate::OP_MATCH_POLICY, &mut out)?;
        tail_word(sep, log, sbio_gate::OP_BGOPS_ENABLE, &mut out)?;
    }
    if matched || !v.tail_macos {
        tail_word(sep, log, sbio_gate::OP_CANCEL, &mut out)?;
        cancel_sent = true;
    }
    if v.play_70 {
        let l70 = save_biolockout_after(sep, log, empty_verdict);
        log(&l70);
        if l70.contains("ÉCHEC") {
            return Err(l70);
        }
        out.push(if l70.contains("ÉCRIT") { "0x70→HRLB écrit".into() } else { "0x70 sans HRLB".into() });
    }
    if v.tail_macos {
        tail_word(sep, log, sbio_gate::OP_BGOPS_RESULT, &mut out)?;
    }
    Ok((out.join(" "), cancel_sent))
}

/// mk28 — up to `cfg.passes` match passes in ONE SEP session. Each pass: finger prompt, live image, the same gated
/// pass as mk27 up to the 0x09 reply, verdict line (uid + sha256/8 only), post-verdict tail, then (if another pass
/// follows) end-of-capture frame + wait for the sensor to idle. The series stops at once on: `cfg.max_refus`
/// refusals, a reply that is not a verdict, a kernel refusal (lockState / limit), no finger, or any fatal error.
pub fn match_passes<S: Sensor>(sep: &mut dyn Sep, m: &mut Mesa<'_, S>, imported: usize, v: &sbio_gate::MatchVariant, cfg: &PassCfg) -> Verdict {
    let n = cfg.passes;
    (m.log)(&format!(
        "MULTI-PASSES : {n} passe(s) demandée(s), arrêt après {} refus ; fin de passe {} ; trame capteur de fin de capture {} ; match_variant {:#04x}",
        cfg.max_refus,
        if v.tail_macos { "macOS (0x1f 0x22 [0x0b si match] 0x70 [0x21 si notif TAG 0x03])" } else { "mk27 (0x0b 0x70)" },
        match cfg.stop {
            SensorStop::EndCapture41 => "0x41 (attend le lever du doigt)",
            SensorStop::Stop30 => "0x30 (repos immédiat)",
        },
        v.bits()
    ));
    let mut lines: Vec<String> = Vec::new();
    let (mut done, mut refus) = (0u32, 0u32);
    let mut last_refus_open = false; // dernier verdict = refus sans 0x0b (opération encore ouverte, fin macOS)
    let mut stop = String::new();
    for k in 1..=n {
        // Avant de demander un doigt : le lockState vu par sbiod permet-il encore une passe ? (le noyau revérifie)
        if k > 1 {
            if let Some(ls) = sep.last_lock() {
                if let Err(why) = sbio_gate::pass_lock_ok(Some(ls)) {
                    stop = format!("PASSE {k}/{n} non tentée : lockState uid {MATCH_UID:#x} = {ls:#06x} ({why})");
                    break;
                }
            }
        }
        let window = if k == 1 { MATCH_FINGER_TIMEOUT_MS } else { cfg.window_ms };
        (m.log)(&format!(">>>>>>>>>> PASSE {k}/{n} : pose le doigt (fenêtre {} s) <<<<<<<<<<", window / 1000));
        let t0 = m.s.now_ms();
        let image = match m.read_finger_image(window) {
            Ok(i) => i,
            Err(e) => {
                lines.push(format!("PASSE {k}/{n} : doigt NON détecté ({e})"));
                stop = format!("PASSE {k}/{n} : pas d'image du capteur");
                break;
            }
        };
        let t_img = m.s.now_ms() - t0;
        let read = match pass_to_verdict(sep, m.log, &image, v, true, &mut || Ok(())) {
            Ok(r) => r,
            Err(e) => {
                lines.push(format!("PASSE {k}/{n} : doigt détecté ({t_img} ms) ; ARRÊT avant verdict : {e}"));
                (m.log)(lines.last().map_or("", |l| l.as_str()));
                stop = format!("PASSE {k}/{n} : {e}");
                return Verdict::MatchPasses { imported, asked: n, done, lines, stop };
            }
        };
        let pv = match &read.info {
            None => PassVerdict::NoVerdict(format!("0x09 NON émis (0x07 : {:?} ; {} envoyé)", read.img, if read.img == sbio_gate::ImgResult::Retry { "0x22" } else { "0x0b" })),
            Some(info) => {
                // uid + longueur + sha256/8 du reste : jamais le contenu du match_info_t.
                (m.log)(&format!("PASSE {k}/{n} {}", verdict_line(info)));
                done += 1;
                match sbio_gate::decode_match_info(info) {
                    sbio_gate::MatchVerdict::Match { uid } => PassVerdict::Match(uid),
                    sbio_gate::MatchVerdict::NoMatch => PassVerdict::NoMatch,
                    sbio_gate::MatchVerdict::NonConforming(w) => PassVerdict::NoVerdict(format!("réponse 0x09 de {} o non conforme ({w})", info.len())),
                }
            }
        };
        let what = match &pv {
            PassVerdict::Match(uid) => format!("MATCH uid {uid:#x}"),
            PassVerdict::NoMatch => "REFUS (uid 0xffffffff)".to_string(),
            PassVerdict::NoVerdict(w) => format!("PAS DE VERDICT : {w}"),
        };
        // Fin de passe (seulement si un 0x09 a été envoyé : sinon la passe est déjà close par 0x0b).
        let tail = if let Some(info) = &read.info {
            match pass_tail(sep, m.log, v, matches!(pv, PassVerdict::Match(_)), info.is_empty()) {
                Ok((t, cancel)) => {
                    last_refus_open = !cancel;
                    t
                }
                Err(e) => {
                    let dur = m.s.now_ms() - t0;
                    lines.push(format!("PASSE {k}/{n} : doigt détecté ({t_img} ms) ; {what} ; {} ; fin de passe INTERROMPUE ({e}) ; durée {dur} ms", read.img_result));
                    (m.log)(lines.last().map_or("", |l| l.as_str()));
                    stop = format!("PASSE {k}/{n} : fin de passe interrompue ({e}) — noter le mot");
                    return Verdict::MatchPasses { imported, asked: n, done, lines, stop };
                }
            }
        } else {
            "aucune (0x0b déjà envoyé)".to_string()
        };
        let dur = m.s.now_ms() - t0;
        lines.push(format!("PASSE {k}/{n} : doigt détecté ({t_img} ms) ; {what} ; {} ; fin de passe : {tail} ; durée {dur} ms", read.img_result));
        (m.log)(lines.last().map_or("", |l| l.as_str()));
        match pv {
            PassVerdict::Match(_) => {}
            PassVerdict::NoMatch => {
                refus += 1;
                if refus >= cfg.max_refus {
                    stop = format!("GARDE-FOU : {refus} refus (--max-refus {}) → arrêt des passes après la passe {k}/{n} (5 refus verrouillent la biométrie)", cfg.max_refus);
                    break;
                }
            }
            PassVerdict::NoVerdict(w) => {
                stop = format!("PASSE {k}/{n} sans verdict ({w}) → arrêt des passes");
                break;
            }
        }
        if k == n {
            stop = format!("{n} passe(s) jouée(s)");
            break;
        }
        // Réarmement : fin de capture, repos, puis le 0x40 de la passe suivante (dans read_finger_image).
        if let Err(e) = m.rest_after_pose(cfg.stop, REST_TIMEOUT_MS) {
            stop = format!("après la passe {k}/{n} : {e} → arrêt des passes");
            break;
        }
    }
    // Clôture d'opération comme macOS : un 0x0b après le dernier refus (fin macOS seulement ; la fin mk27 l'a déjà envoyé).
    if last_refus_open && v.tail_macos {
        match sep.cmd_x(sbio_gate::OP_CANCEL, &[]) {
            Ok(_) => (m.log)("fin de série : 0x0b (clôture d'opération après un refus) ACQUITTÉ"),
            Err(CmdErr::NotSent(e)) | Err(CmdErr::Fatal(e)) => (m.log)(&format!("fin de série : 0x0b de clôture non abouti ({e}) — les verdicts déjà lus restent valables")),
        }
    }
    (m.log)(&format!("MULTI-PASSES fin : {stop} ; {done} réponse(s) au 0x09, {refus} refus"));
    Verdict::MatchPasses { imported, asked: n, done, lines, stop }
}

/// The token-less match pass proper (after the catacomb import, and for Bit2Match after the optional 0x71).
fn match_pass<S: Sensor>(sep: &mut dyn Sep, m: &mut Mesa<'_, S>, imported: usize, v: &sbio_gate::MatchVariant) -> Verdict {
    if *v != sbio_gate::MatchVariant::default() {
        (m.log)(&format!(
            "VARIANTE de passe (match_variant {:#04x}) : 0x06 +0x04 postpone={} uid={} matchFlags={:#x} ; 0x28 {}",
            v.bits(),
            u8::from(v.postpone),
            if v.uid_any { "0xffffffff".to_string() } else { format!("{MATCH_UID:#x}") },
            if v.for_unlock { sbio_gate::MATCH_FLAG_FOR_UNLOCK } else { 0 },
            if v.skip_28 { "SAUTÉ (forme 13.5)" } else { "dans la passe (mk24)" }
        ));
    }
    (m.log)(&format!(
        "catacombe importée ({imported} blob(s)) → PASSE DE MATCH token-less (étape 2) ; 0x06 = sonde SANS contexte d'autorisation"
    ));
    // macOS CAPTURE THEN EMIT : la capture (doigt) a lieu AVANT la passe ; asyncCaptureHandler construit ENSUITE
    // 0x23/0x06/0x65 depuis la capture (docs/match_0x191.md §3/§4). On arme + attend le doigt + lit l'image D'ABORD,
    // puis on émet la passe avec un 0x06 PEUPLÉ (contexte de session), et on n'émet 0x09 QUE si 0x07 réussit.
    (m.log)(">>>>>>>>>> POSE LE DOIGT ENRÔLÉ (uid 501) SUR LE CAPTEUR <<<<<<<<<<");
    let image = match m.read_finger_image(MATCH_FINGER_TIMEOUT_MS) {
        Ok(i) => i,
        Err(e) => return Verdict::Stopped(format!("match image capteur : {e}")),
    };
    match_emit(sep, m.log, imported, &image, v)
}

/// The SEP side of the match pass, once the live image has been read off the sensor: 0x23, 0x06 (variant `v`), 0x65,
/// 0x07, [0x28 unless `v.skip_28`], 0x09, 0x0b. Split from `match_pass` so the emitted frames can be tested without a sensor.
pub fn match_emit(sep: &mut dyn Sep, log: &mut dyn FnMut(&str), imported: usize, image: &[u8], v: &sbio_gate::MatchVariant) -> Verdict {
    let image_bytes = image.len();
    let PassRead { img_result, info, .. } = match pass_to_verdict(sep, log, image, v, false, &mut || Ok(())) {
        Ok(r) => r,
        Err(e) => return Verdict::Stopped(e),
    };
    let Some(info) = info else {
        return Verdict::MatchProbe {
            imported,
            image_bytes,
            img_result,
            verdict: "0x09 NON émis : le 0x07 n'a pas donné d'image exploitable (0x06 à peupler davantage, cf. match_0x191.md §5)".to_string(),
        };
    };
    // Journal du verdict AVANT toute autre commande : longueur, uid à +0x00 seulement si match_info_t (0xca2 o), le
    // reste en longueur + sha256/8 (jamais le contenu). Le TAG du mot final est dans la ligne « SEP< mot final » ; une
    // réponse vide = TAG 0xff, dont le code d'erreur GT (OOL +0x10) est dans dmesg (« VERDICT 0x09 »).
    log(&verdict_line(&info));
    let verdict = match sbio_gate::decode_match_info(&info) {
        sbio_gate::MatchVerdict::Match { uid } => {
            format!("MATCH ✓ — le SEP a reconnu le doigt pour uid {uid:#x} SANS jeton ACM (D2/D6 TOMBE : Touch ID natif)")
        }
        sbio_gate::MatchVerdict::NoMatch => {
            "PAS DE MATCH (uid 0xffffffff) — doigt non reconnu, OU refus d'autorisation au 0x09 (mur ACM)".to_string()
        }
        sbio_gate::MatchVerdict::NonConforming(w) => {
            format!("0x09 réponse NON conforme ({w}) — {} o (ni match_info_t 0xca2 ni vide)", info.len())
        }
    };
    log(&format!("0x09 VERDICT : {verdict}"));
    // 0x0b commandCancel — close the operation (best effort; a failure here does not change the verdict read).
    if let Err(e) = sep_cmd(sep, log, sbio_gate::OP_CANCEL, &[]) {
        log(&format!("match 0x0b (clôture) : {e} (verdict déjà lu, non bloquant)"));
    }
    // mk27 (variante play_70) : UN 0x70 SaveBioLockoutRecord, APRÈS le verdict (déjà journalisé ci-dessus et dans dmesg).
    // Tout échec est journalisé et NE change PAS le verdict rendu.
    if v.play_70 {
        let l70 = save_biolockout_after(sep, log, info.is_empty());
        log(&l70);
    }
    Verdict::MatchProbe { imported, image_bytes, img_result, verdict }
}

/// Result of the SEP side of one pass up to the 0x09 reply. `info` = the raw 0x09 reply (None: the 0x07 gave no usable
/// image, 0x09 was NOT sent and the pass was closed with 0x0b).
pub struct PassRead {
    pub img_result: String,
    pub info: Option<Vec<u8>>,
    /// mk30 : classement du `0x07` (`Usable` : 0x09 envoyé ; `Retry` : 0x22 de reprise envoyé ; `Error` : 0x0b envoyé).
    pub img: sbio_gate::ImgResult,
}

/// 0x23, 0x06 (variant `v`), 0x65, 0x07, [0x28 unless `v.skip_28`], 0x09 — shared by the single pass (`match_emit`) and
/// the mk28 pass loop. Err = fail-closed stop reason.
fn pass_to_verdict(
    sep: &mut dyn Sep,
    log: &mut dyn FnMut(&str),
    image: &[u8],
    v: &sbio_gate::MatchVariant,
    redact09: bool,
    before_09: &mut dyn FnMut() -> Result<(), String>,
) -> Result<PassRead, String> {
    let image_bytes = image.len();
    // 0x23 asyncCapture (empty) — begin the attempt.
    if let Err(e) = sep_cmd(sep, log, sbio_gate::OP_ASYNC_CAPTURE, &[]) {
        return Err(format!("match 0x23 : {e}"));
    }
    // 0x06 _lastImageProcessingParams — TOKEN-LESS mais PEUPLÉ du contexte de session (matchFlags 0, firstImage 1,
    // lastImageMatch 1, handle de session, userID 501) ; aucun bit ACM, total 0x97. `handle` = corrélation de session
    // (le SEP le recopie dans la réponse 0x07 +0x44) : valeur vivante non secrète, ici fixée (à affiner si 0x07 échoue).
    let handle: u64 = MATCH_SESSION_HANDLE;
    let probe = sbio_gate::build_match_params_v(MATCH_UID, handle, v);
    // Même porte que le noyau, avant toute écriture : la trame est EXACTEMENT celle de la variante déclarée, token-less.
    if let Err(e) = sbio_gate::check_match_params_exact(&probe, MATCH_UID, v) {
        return Err(format!("match 0x06 : trame refusée avant envoi ({e})"));
    }
    if let Err(e) = sep_cmd(sep, log, sbio_gate::OP_IMG_PARAMS, &probe) {
        return Err(format!("match 0x06 (token-less peuplé) : {e}"));
    }
    // 0x65 — the LIVE finger image, relayed verbatim.
    if let Err(e) = sep_cmd(sep, log, sbio_gate::OP_IMAGE, image) {
        return Err(format!("match 0x65 (relais image {image_bytes:#x} o) : {e}"));
    }
    // 0x07 image_processing_result_full — image traitée ? macOS GATE 0x09 sur ce résultat : +0x02 == 2 (imageForMatching)
    // et +0x06/+0x07 == 01 01 (docs/match_0x191.md §4). Un 0x07 en erreur (réponse vide via tolérance 0xff) = NON
    // exploitable → on N'ÉMET PAS 0x09 (macOS ne le ferait pas ; le forcer donne le faux 0x191).
    let r07 = match sep_cmd(sep, log, sbio_gate::OP_IMG_RESULT, &[]) {
        Ok(r) => r,
        Err(e) => return Err(format!("match 0x07 : {e}")),
    };
    // mk30 : exploitable SEULEMENT si +0x02 = 0 ET +0x06/+0x07 = 01 01 (`sbio_gate::classify_img_result`, même règle que
    // la porte noyau). mk29 lisait « +0x02 = 2 OU 01 01 » : la passe 3 de 02:55 (+0x02 = 2, 00 00) a ainsi envoyé un 0x09
    // → TAG 0xff code 0x191. Image refusée : comme macOS (×15 en 13.5), `0x22` puis nouvelle capture ; jamais de 0x09.
    let img = sbio_gate::classify_img_result(&r07);
    let img_result = match img {
        sbio_gate::ImgResult::Error => "0x07 ERREUR (réponse vide / TAG 0xff) — image NON traitée par le SEP".to_string(),
        sbio_gate::ImgResult::Usable => format!("image EXPLOITABLE (0x07 {} o, +0x02={:?}, +0x06..={:02x?})", r07.len(), r07.get(2), r07.get(6..8)),
        sbio_gate::ImgResult::Retry => format!("image REFUSÉE (0x07 {} o, +0x02={:?}, +0x06..={:02x?})", r07.len(), r07.get(2), r07.get(6..8)),
    };
    log(&format!("0x07 : {img_result}"));
    match img {
        sbio_gate::ImgResult::Usable => {}
        sbio_gate::ImgResult::Retry => {
            // Reprise macOS : 0x22 (porte noyau `check_retry_bgops`), rien d'autre ; la passe suivante repart du 0x23.
            sep_cmd(sep, log, sbio_gate::OP_BGOPS_ENABLE, &[]).map_err(|e| format!("reprise 0x22 : {e}"))?;
            return Ok(PassRead { img_result, info: None, img });
        }
        sbio_gate::ImgResult::Error => {
            // Erreur au 0x07 : on clôt l'opération (0x0b admis partout), sans 0x09.
            let _ = sep_cmd(sep, log, sbio_gate::OP_CANCEL, &[]);
            return Ok(PassRead { img_result, info: None, img });
        }
    }
    // 0x28 cacheCaptureData (mk24 : dans la passe ; variante skip_28 : jamais émis, comme macOS 13.5).
    if v.skip_28 {
        log("0x28 : NON émis (variante skip_28)");
    } else if let Err(e) = sep_cmd(sep, log, sbio_gate::OP_CACHE_CAPTURE, &[]) {
        return Err(format!("match 0x28 : {e}"));
    }
    // 0x09 handleMatch — THE VERDICT (match_info_t), émis SEULEMENT après un 0x07 exploitable.
    // mk28 (`redact09`) : la réponse n'apparaît dans le journal qu'en uid + longueur + sha256/8 (pas ses 16 premiers octets).
    // mk30 : point de non-retour = l'ENVOI du 0x09 ; `before_09` (sepd serve : compteur « en vol » écrit + fsync) passe
    // avant. S'il échoue, le 0x09 ne part pas et l'opération est close par 0x0b.
    if let Err(e) = before_09() {
        let _ = sep_cmd(sep, log, sbio_gate::OP_CANCEL, &[]);
        return Err(format!("avant le 0x09 : {e} (0x09 NON envoyé, 0x0b de clôture)"));
    }
    let r09 = if redact09 { sep_cmd_redacted(sep, log, sbio_gate::OP_HANDLE_MATCH, &[]) } else { sep_cmd(sep, log, sbio_gate::OP_HANDLE_MATCH, &[]) };
    let info = match r09 {
        Ok(r) => r,
        Err(e) => return Err(format!("match 0x09 (verdict) : {e}")),
    };
    Ok(PassRead { img_result, info: Some(info), img })
}

/// mk27: the optional 0x70 after the verdict. Asks the SEP for the current HRLB record (empty request), checks it
/// (0x69 or 0x7e bytes, `HRLB`, version 1 = what the next boot's 0x71 accepts) and hands it to `Sep::keep_biolockout`. Returns
/// ONE log line; never fails the run. The record is never printed (length + sha256 only).
pub fn save_biolockout_after(sep: &mut dyn Sep, log: &mut dyn FnMut(&str), verdict_was_error: bool) -> String {
    if verdict_was_error {
        log("0x70 : envoyé bien que le 0x09 ait rendu une erreur (TAG 0xff) — l'enregistrement HRLB courant reste utile au boot suivant");
    }
    let rec = match sep_cmd_redacted(sep, log, sbio_gate::OP_SAVE_BIOLOCKOUT, &[]) {
        Ok(r) => r,
        Err(e) => return format!("0x70 SaveBioLockoutRecord : ÉCHEC ({e}) — verdict 0x09 INCHANGÉ ; pas de biolockout_after"),
    };
    let sha = hex(&sha256::sha256(&rec));
    if let Err(e) = sbio_gate::check_biolockout_record(&rec) {
        return format!(
            "0x70 SaveBioLockoutRecord : réponse {} o NON conforme ({e}) sha256 {sha} — RIEN écrit ; verdict 0x09 INCHANGÉ (réponse vide = TAG 0xff, code dans dmesg)",
            rec.len()
        );
    }
    match sep.keep_biolockout(&rec) {
        Ok(path) => format!("0x70 SaveBioLockoutRecord : HRLB {} o version 1 ÉCRIT {path} sha256 {sha} (à rejouer au 0x71 du boot suivant)", rec.len()),
        Err(e) => format!("0x70 SaveBioLockoutRecord : HRLB {} o reçu sha256 {sha} mais NON écrit ({e}) ; verdict 0x09 INCHANGÉ", rec.len()),
    }
}

/// One log line summarising a 0x09 reply without its content (same fields as the kernel's « VERDICT 0x09 » line).
pub fn verdict_line(info: &[u8]) -> String {
    let sm = sbio_gate::summarize_match_reply(info);
    let sha: String = sm.rest_sha8.iter().map(|x| format!("{x:02x}")).collect();
    match sm.uid {
        Some(uid) => {
            let what = match uid {
                MATCH_UID => "MATCH uid natif",
                sbio_gate::MATCH_NO_MATCH_UID => "doigt NON reconnu",
                _ => "uid inattendu",
            };
            format!("0x09 réponse : {} o (match_info_t 0xca2) ; uid +0x00 = {uid:#010x} ({what}) ; reste {} o sha256/8 {sha}", sm.len, sm.rest_len)
        }
        None if sm.len == 0 => "0x09 réponse : 0 o (TAG 0xff attendu : code d'erreur GT à OOL +0x10, voir « VERDICT 0x09 » dans dmesg)".to_string(),
        None => format!("0x09 réponse : {} o (PAS un match_info_t 0xca2) ; contenu sha256/8 {sha}", sm.len),
    }
}

/// Whole J5 run (the caller powers the sensor on before and off after, in every path). `calib` is required (and
/// checked first) for `Upto::Calib`; the later steps run only after a loaded patch. `imports` holds the catacomb
/// blobs for `Upto::ImportCatacomb` (empty otherwise).
pub fn run<S: Sensor>(sep: &mut dyn Sep, m: &mut Mesa<'_, S>, upto: Upto, calib: Option<&[u8]>, imports: &[Vec<u8>]) -> Verdict {
    run_bl(sep, m, upto, calib, imports, None)
}

/// `run` plus the optional `HRLB` record for `Upto::Bit2Match` (ignored by every other target).
pub fn run_bl<S: Sensor>(
    sep: &mut dyn Sep,
    m: &mut Mesa<'_, S>,
    upto: Upto,
    calib: Option<&[u8]>,
    imports: &[Vec<u8>],
    biolockout: Option<&[u8]>,
) -> Verdict {
    run_v(sep, m, upto, calib, imports, biolockout, &sbio_gate::MatchVariant::default())
}

/// `run_bl` plus the match-pass variant for `Upto::Bit2Match` (a non-default variant is refused for any other target).
pub fn run_v<S: Sensor>(
    sep: &mut dyn Sep,
    m: &mut Mesa<'_, S>,
    upto: Upto,
    calib: Option<&[u8]>,
    imports: &[Vec<u8>],
    biolockout: Option<&[u8]>,
    mv: &sbio_gate::MatchVariant,
) -> Verdict {
    run_p(sep, m, upto, calib, imports, biolockout, mv, None)
}

/// mk28 — `run_v` plus the pass loop settings for `Upto::Bit2Match` (None = the single mk27 pass, unchanged).
#[allow(clippy::too_many_arguments)]
pub fn run_p<S: Sensor>(
    sep: &mut dyn Sep,
    m: &mut Mesa<'_, S>,
    upto: Upto,
    calib: Option<&[u8]>,
    imports: &[Vec<u8>],
    biolockout: Option<&[u8]>,
    mv: &sbio_gate::MatchVariant,
    cfg: Option<&PassCfg>,
) -> Verdict {
    if cfg.is_some() && upto != Upto::Bit2Match {
        return Verdict::Stopped("--passes / --interpass : admis seulement avec --upto bit2-match".into());
    }
    if let Some(c) = cfg {
        if c.passes == 0 || c.passes > sbio_gate::MATCH_PASSES_MAX || c.max_refus == 0 || c.max_refus > MAX_REFUS_CEIL {
            return Verdict::Stopped(format!("--passes 1..{} et --max-refus 1..{MAX_REFUS_CEIL} attendus", sbio_gate::MATCH_PASSES_MAX));
        }
    }
    if cfg.is_none() && mv.tail_macos {
        return Verdict::Stopped("fin de passe macOS (bit6) sans boucle de passes".into());
    }
    if upto != Upto::Bit2Match && *mv != sbio_gate::MatchVariant::default() {
        return Verdict::Stopped("variante de passe de match : admise seulement avec --upto bit2-match".into());
    }
    if matches!(upto, Upto::Calib | Upto::Pass2 | Upto::EnrollStart | Upto::EnrollProbe(_) | Upto::EnrollGate | Upto::EnrollGateJ39 | Upto::EnrollJ41 | Upto::EnrollJ42a | Upto::ImportCatacomb | Upto::MatchProbe | Upto::Bit2Match) {
        match calib.map(check_calib) {
            Some(Ok(())) => {}
            Some(Err(e)) => return Verdict::Stopped(e),
            None => return Verdict::Stopped("--upto calib|pass2|enroll-start|enroll-probe|import-catacomb|match-probe sans fichier de calibration".into()),
        }
    }
    let calib = if upto == Upto::Patch { None } else { calib };
    let loaded = match session(sep, m, calib) {
        Ok(p) => match push_patch(m, &p) {
            Ok(v) => v,
            Err(e) => return Verdict::Stopped(format!("push : {e}")),
        },
        Err(e) => return Verdict::Stopped(e),
    };
    if upto == Upto::Patch || !matches!(loaded, Verdict::Loaded { .. }) {
        return loaded;
    }
    (m.log)(&loaded.line());
    // macOS reads nothing between the "loaded" status and the 0x5d frame (C17): the pin must be low already.
    let s1 = match params(sep, m, calib) {
        Ok(s) => s,
        Err(e) => return Verdict::Stopped(format!("paramètres : {e}")),
    };
    if upto == Upto::Params {
        return Verdict::ParamsDone;
    }
    let Some(c) = calib else { return Verdict::Stopped("calibration absente".into()) };
    let v = calibrate(sep, m.log, c).unwrap_or_else(|e| Verdict::Stopped(format!("calibration : {e}")));
    if upto == Upto::Calib || v != (Verdict::Calibrated { info_ref: true }) {
        return v;
    }
    (m.log)(&v.line());
    let v = pass2(sep, m, c, &s1).unwrap_or_else(|e| Verdict::Stopped(format!("2e passe : {e}")));
    if upto == Upto::Pass2 || v != (Verdict::Pass2Done { info_ref: true }) {
        return v;
    }
    (m.log)(&v.line());
    if upto == Upto::ImportCatacomb {
        return import_catacomb(sep, m.log, imports);
    }
    if upto == Upto::MatchProbe {
        return match_probe(sep, m, imports);
    }
    if upto == Upto::Bit2Match {
        return bit2_match_p(sep, m, imports, biolockout, mv, cfg);
    }
    if let Upto::EnrollProbe(uid) = upto {
        return enroll_probe(sep, m, uid);
    }
    if upto == Upto::EnrollGate {
        return enroll_gate(sep, m);
    }
    if upto == Upto::EnrollGateJ39 {
        if let Err(e) = j39_catacomb_init(sep, m.log) {
            return Verdict::Stopped(format!("J39 init catacombe : {e} (0x03 NON envoyé)"));
        }
        return enroll_gate(sep, m);
    }
    if upto == Upto::EnrollJ41 {
        if let Err(e) = j39_catacomb_init(sep, m.log) {
            return Verdict::Stopped(format!("J39 init catacombe : {e} (0x03 NON envoyé)"));
        }
        return enroll_j41(sep, m);
    }
    if upto == Upto::EnrollJ42a {
        if let Err(e) = j39_catacomb_init(sep, m.log) {
            return Verdict::Stopped(format!("J39 init catacombe : {e} (0x03 NON envoyé)"));
        }
        return enroll_j42a(sep, m);
    }
    enroll_start(sep, m)
}

/// True when `v` is the verdict a run up to `upto` aims at.
pub fn success(upto: Upto, v: &Verdict) -> bool {
    match upto {
        Upto::Patch => matches!(v, Verdict::Loaded { .. }),
        Upto::Params => *v == Verdict::ParamsDone,
        Upto::Calib => *v == Verdict::Calibrated { info_ref: true },
        Upto::Pass2 => *v == Verdict::Pass2Done { info_ref: true },
        // The experiment went through: 0x03 sent, its answer recorded (whatever it is), listening complete.
        Upto::EnrollStart => matches!(v, Verdict::EnrollStart { halted: None, .. }),
        // J26 success = a definite verdict was read (ack 0xfc OR error 0xff + code). We WANT to see the refusal too.
        Upto::EnrollProbe(_) | Upto::EnrollGate | Upto::EnrollGateJ39 => matches!(v, Verdict::EnrollProbe { decided: true, .. }),
        // J41: the enrolment completed (the match passes are the measurement that follows, whatever they say).
        Upto::EnrollJ41 => matches!(v, Verdict::EnrollJ41 { gate, .. } if gate.enrolled),
        Upto::EnrollJ42a => matches!(v, Verdict::EnrollJ42a { saved: true, .. }),
        // Both catacomb blobs pushed and acked.
        Upto::ImportCatacomb => matches!(v, Verdict::CatacombImported { n } if *n == sbio_gate::CATACOMB_IMPORTS),
        // The match pass ran to the verdict (whatever it is: match, no-match — both are a successful measurement).
        Upto::MatchProbe => matches!(v, Verdict::MatchProbe { .. }),
        // mk28: at least one pass reached a 0x09 reply.
        Upto::Bit2Match => matches!(v, Verdict::MatchProbe { .. }) || matches!(v, Verdict::MatchPasses { done, .. } if *done >= 1),
    }
}

// --- J41 (kernel allow_sks=32, `docs/native_enroll_j41.md`) : enrôlement d'un doigt puis match, même session --------
/// Fenêtre d'attente du doigt à chaque pose (la 1re : celle des autres runs ; les suivantes plus courtes).
pub const J41_FIRST_WINDOW_MS: u64 = LISTEN_MS;
pub const J41_POSE_WINDOW_MS: u64 = 30_000;

/// Une commande de la porte J41 : pré-contrôle local par le MÊME code que le noyau (le noyau reste l'autorité), envoi,
/// avancée de l'état local avec la réponse. `lock` local = 0x0200 (le vrai lockState n'est connu que du noyau, qui
/// refuse le 0x23 sans rien envoyer s'il ne convient pas : `CmdErr::NotSent`). Journal : opcode + longueurs ; jamais
/// l'image, ni le contenu de `enrollment_info_t` / `match_info_t`.
fn j41_cmd(sep: &mut dyn Sep, log: &mut dyn FnMut(&str), g: &mut sbio_gate::J41Gate, op: u8, payload: &[u8]) -> Result<(Vec<u8>, sbio_gate::J41Event), CmdErr> {
    g.admit(op, payload, Some(sbio_gate::LOCK_UNLOCKED))
        .map_err(|e| CmdErr::NotSent(format!("{op:#04x} refusé par la porte J41 locale ({e:?}), rien envoyé")))?;
    log(&format!("SEP> {op:#04x} (J41) {} o", payload.len()));
    let r = sep.cmd_x(op, payload)?;
    log(&format!("SEP< {op:#04x} (J41) {} o sha256/8 {}", r.len(), hex(&sha256::sha256(&r)[..8])));
    let ev = g.on_reply(op, &r);
    Ok((r, ev))
}

fn j41_fatal(e: CmdErr) -> String {
    match e {
        CmdErr::NotSent(m) => format!("NON envoyé : {m}"),
        CmdErr::Fatal(m) => m,
    }
}

/// Une capture d'enrôlement (image déjà lue du capteur) : 0x23, 0x06 (forme Enroll, corrélation `handle`), 0x65, 0x07,
/// 0x28, [0x08 si l'image est exploitable], 0x22. Rend une ligne de bilan ; Err = arrêt (la clôture 0x0b reste à faire).
pub fn j41_capture(sep: &mut dyn Sep, log: &mut dyn FnMut(&str), g: &mut sbio_gate::J41Gate, image: &[u8], handle: u64) -> Result<String, String> {
    let n = g.attempts + 1;
    j41_cmd(sep, log, g, sbio_gate::OP_ASYNC_CAPTURE, &[]).map_err(j41_fatal)?;
    j41_cmd(sep, log, g, sbio_gate::OP_IMG_PARAMS, &sbio_gate::build_enroll_params(handle)).map_err(j41_fatal)?;
    j41_cmd(sep, log, g, sbio_gate::OP_IMAGE, image).map_err(j41_fatal)?;
    let (r07, _) = j41_cmd(sep, log, g, sbio_gate::OP_IMG_RESULT, &[]).map_err(j41_fatal)?;
    let img = sbio_gate::classify_img_result(&r07);
    log(&format!("J41 capture {n} : 0x07 {} o → image {img:?} (+0x02 = {:?}, +0x06/+0x07 = {:02x?})", r07.len(), r07.get(2), r07.get(6..8)));
    if g.phase == sbio_gate::J41Phase::Closing {
        return Err(format!("capture {n} : 0x07 en erreur (réponse vide / TAG 0xff)"));
    }
    j41_cmd(sep, log, g, sbio_gate::OP_CACHE_CAPTURE, &[]).map_err(j41_fatal)?;
    let mut what = "image REFUSÉE par le SEP (reprise, comme macOS 2F)".to_string();
    if img == sbio_gate::ImgResult::Usable {
        let (_, ev) = j41_cmd(sep, log, g, sbio_gate::OP_HANDLE_ENROLL, &[]).map_err(j41_fatal)?;
        what = match ev {
            sbio_gate::J41Event::Fold(sbio_gate::EnrollFold::Progress(p)) => format!("pose INTÉGRÉE n°{} (progression {p:#06x})", g.folds),
            sbio_gate::J41Event::Fold(sbio_gate::EnrollFold::Complete { uid, progress }) if g.enrolled => {
                format!("pose INTÉGRÉE n°{} — ENRÔLEMENT COMPLET pour uid {uid} (progression {progress:#06x})", g.folds)
            }
            other => return Err(format!("capture {n} : 0x08 → {other:?}")),
        };
    }
    // J42a : après le 0x08 « complete », macOS enchaîne 0x2b 0x39 0x22 (le 0x22 est le 3e pas de la finalisation).
    if g.phase != sbio_gate::J41Phase::Finalize {
        j41_cmd(sep, log, g, sbio_gate::OP_BGOPS_ENABLE, &[]).map_err(j41_fatal)?;
    }
    Ok(format!("CAPTURE {n} : {what}"))
}

/// Une passe de match token-less de l'uid enrôlé (image déjà lue) : 0x23, 0x06 (forme mk30, uid 1000), 0x65, 0x07,
/// puis [0x28, 0x09, 0x1f] si l'image est exploitable, puis 0x22. Ok(None) = le noyau a refusé le 0x23 sans rien envoyer.
pub fn j41_match_pass(sep: &mut dyn Sep, log: &mut dyn FnMut(&str), g: &mut sbio_gate::J41Gate, image: &[u8], handle: u64) -> Result<Option<String>, String> {
    let k = g.passes + 1;
    match j41_cmd(sep, log, g, sbio_gate::OP_ASYNC_CAPTURE, &[]) {
        Ok(_) => {}
        Err(CmdErr::NotSent(e)) => {
            log(&format!("J41 passe {k} : 0x23 NON envoyé ({e})"));
            return Ok(None);
        }
        Err(CmdErr::Fatal(e)) => return Err(e),
    }
    j41_cmd(sep, log, g, sbio_gate::OP_IMG_PARAMS, &sbio_gate::build_match_params(g.uid, handle)).map_err(j41_fatal)?;
    j41_cmd(sep, log, g, sbio_gate::OP_IMAGE, image).map_err(j41_fatal)?;
    let (r07, _) = j41_cmd(sep, log, g, sbio_gate::OP_IMG_RESULT, &[]).map_err(j41_fatal)?;
    let img = sbio_gate::classify_img_result(&r07);
    log(&format!("J41 passe {k} : 0x07 {} o → image {img:?}", r07.len()));
    if g.phase == sbio_gate::J41Phase::Closing {
        return Err(format!("passe {k} : 0x07 en erreur (réponse vide / TAG 0xff)"));
    }
    let mut what = "image refusée (reprise 0x22)".to_string();
    if img == sbio_gate::ImgResult::Usable {
        j41_cmd(sep, log, g, sbio_gate::OP_CACHE_CAPTURE, &[]).map_err(j41_fatal)?;
        let (r09, ev) = j41_cmd(sep, log, g, sbio_gate::OP_HANDLE_MATCH, &[]).map_err(j41_fatal)?;
        log(&format!("J41 passe {k} : {}", verdict_line(&r09)));
        what = match ev {
            sbio_gate::J41Event::Verdict(sbio_gate::MatchVerdict::Match { uid }) if uid == g.uid => format!("MATCH uid {uid} ✓"),
            sbio_gate::J41Event::Verdict(sbio_gate::MatchVerdict::NoMatch) => "REFUS (uid 0xffffffff)".into(),
            other => return Err(format!("passe {k} : 0x09 → {other:?}")),
        };
        j41_cmd(sep, log, g, sbio_gate::OP_MATCH_POLICY, &[]).map_err(j41_fatal)?;
    }
    j41_cmd(sep, log, g, sbio_gate::OP_BGOPS_ENABLE, &[]).map_err(j41_fatal)?;
    Ok(Some(format!("PASSE {k} : {what}")))
}

/// J41/J42a : les poses d'enrôlement jusqu'à « complete » (le SEP décide du nombre ; ENR 7, 2F 10), au plus
/// `J41_MAX_ATTEMPTS`. Rend la raison d'arrêt (vide = complet, ou budget épuisé sans arrêt anormal).
fn j41_poses<S: Sensor>(sep: &mut dyn Sep, m: &mut Mesa<'_, S>, g: &mut sbio_gate::J41Gate, lines: &mut Vec<String>) -> String {
    let mut stop = String::new();
    // Phase 1 : poses jusqu'à « complete » (le SEP décide du nombre ; ENR 7, 2F 10).
    while !g.enrolled && g.phase == sbio_gate::J41Phase::Enroll {
        if g.attempts >= sbio_gate::J41_MAX_ATTEMPTS {
            stop = format!("{} captures sans « complete » (budget J41)", g.attempts);
            break;
        }
        let n = g.attempts + 1;
        let window = if n == 1 { J41_FIRST_WINDOW_MS } else { J41_POSE_WINDOW_MS };
        (m.log)(&format!(">>>>>>>>>> ENRÔLEMENT pose {n} : POSE LE DOIGT (toujours le même), à plat, puis attends « RETIRE LE DOIGT » (fenêtre {} s) <<<<<<<<<<", window / 1000));
        let image = match m.read_finger_image(window) {
            Ok(i) => i,
            Err(e) => {
                stop = format!("pose {n} : doigt non détecté ({e})");
                break;
            }
        };
        match j41_capture(sep, m.log, g, &image, u64::from(n)) {
            Ok(l) => {
                (m.log)(&format!("J41 {l}"));
                lines.push(l);
            }
            Err(e) => {
                stop = format!("enrôlement arrêté : {e}");
                break;
            }
        }
        if let Err(e) = m.rest_after_pose(SensorStop::EndCapture41, REST_TIMEOUT_MS) {
            stop = format!("après la pose {n} : {e}");
            break;
        }
    }
    stop
}

/// J41 : le 0x03 (comme J39/J40), puis, s'il est accepté, les poses d'enrôlement jusqu'à « complete », puis au plus
/// `J41_MAX_PASSES` passes de match, puis UN 0x0b. Toute réponse hors forme arrête la série (fail-closed) et ne laisse
/// que le 0x0b. DOIGT = Albert : un seul et même doigt pour tout le run.
pub fn enroll_j41<S: Sensor>(sep: &mut dyn Sep, m: &mut Mesa<'_, S>) -> Verdict {
    let indata = sbio_gate::build_enroll_gate();
    (m.log)(&format!("J41 : SEP> 0x03 commandStartEnroll ({} o, uid {}, credential substitué par le noyau, jamais journalisé)", indata.len(), sbio_gate::J36_ENROLL_UID));
    let reply = match sep.bio_start(&indata) {
        Ok(r) => r,
        Err(e) => return Verdict::Stopped(format!("0x03 (J41) : {e} (EPERM = 0x03 non admis par le noyau, voir dmesg)")),
    };
    let (answer, _) = classify_probe(&reply);
    (m.log)(&format!("SEP< 0x03 (J41) : {answer}"));
    let ack = matches!(&reply, StartReply::Answer(w) if sbio_gate::decode_enroll_reply(w.tag, &w.b8) == sbio_gate::EnrollReply::Ack);
    let mut g = sbio_gate::J41Gate::new(sbio_gate::J36_ENROLL_UID);
    let mut lines: Vec<String> = Vec::new();
    if !ack {
        return Verdict::EnrollJ41 { gate: g, lines, stop: format!("0x03 non accepté : {answer} — aucune pose") };
    }
    let mut stop = j41_poses(sep, m, &mut g, &mut lines);
    // Phase 2 : passes de match token-less de l'uid enrôlé.
    if g.enrolled && g.phase == sbio_gate::J41Phase::Match {
        (m.log)("J41 : ENRÔLEMENT COMPLET — passes de match (le même doigt)");
        while g.passes < sbio_gate::J41_MAX_PASSES && g.refus < sbio_gate::J41_MAX_REFUS && g.phase == sbio_gate::J41Phase::Match {
            let k = g.passes + 1;
            (m.log)(&format!(">>>>>>>>>> MATCH {k}/{} : POSE LE DOIGT ENRÔLÉ (fenêtre {} s) <<<<<<<<<<", sbio_gate::J41_MAX_PASSES, J41_POSE_WINDOW_MS / 1000));
            let image = match m.read_finger_image(J41_POSE_WINDOW_MS) {
                Ok(i) => i,
                Err(e) => {
                    stop = format!("match {k} : doigt non détecté ({e})");
                    break;
                }
            };
            match j41_match_pass(sep, m.log, &mut g, &image, 0x100 + u64::from(k)) {
                Ok(Some(l)) => {
                    (m.log)(&format!("J41 {l}"));
                    lines.push(l);
                }
                Ok(None) => {
                    stop = format!("passe {k} refusée par le noyau (lockState uid 1000 / budget, voir dmesg)");
                    break;
                }
                Err(e) => {
                    stop = format!("passes arrêtées : {e}");
                    break;
                }
            }
            if g.passes < sbio_gate::J41_MAX_PASSES && g.refus < sbio_gate::J41_MAX_REFUS {
                if let Err(e) = m.rest_after_pose(SensorStop::EndCapture41, REST_TIMEOUT_MS) {
                    stop = format!("après la passe {k} : {e}");
                    break;
                }
            }
        }
        if stop.is_empty() {
            stop = format!("{} passe(s) jouée(s)", g.passes);
        }
    }
    // Clôture (ENR L6675) : un 0x0b, sauf session déjà close.
    if g.phase != sbio_gate::J41Phase::Closed {
        match j41_cmd(sep, m.log, &mut g, sbio_gate::OP_CANCEL, &[]) {
            Ok(_) => (m.log)("J41 : 0x0b de clôture ACQUITTÉ"),
            Err(e) => (m.log)(&format!("J41 : 0x0b de clôture non abouti ({})", j41_fatal(e))),
        }
    }
    (m.log)(&format!(
        "J41 BILAN : {} capture(s), {} pose(s) intégrée(s), enrôlé {}, {} passe(s), {} match(s), {} refus ; fin : {stop}",
        g.attempts, g.folds, g.enrolled, g.passes, g.matches, g.refus
    ));
    Verdict::EnrollJ41 { gate: g, lines, stop }
}

/// J42a : la finalisation d'un 1er doigt (`sbio_gate::J42A_FINALIZE`, charges construites par
/// `j42a_finalize_payload` = la porte du noyau). Chaque export `0x6c` est gardé en mémoire puis écrit par
/// `Sep::persist_enroll` AVANT le `0x37` qui le confirme (le `0x37` système déclenche les SAVE xART : le SEP scelle) ;
/// le HRLB du `0x70` passe par `check_biolockout_record` puis `Sep::keep_biolockout`. Journal : opcodes, longueurs,
/// sha256/8 ; jamais un octet de catacombe, de HRLB ni l'identifiant de gabarit. Err = arrêt (0x0b à faire par l'appelant).
pub fn j42a_finalize(sep: &mut dyn Sep, log: &mut dyn FnMut(&str), g: &mut sbio_gate::J41Gate) -> Result<String, String> {
    if g.phase != sbio_gate::J41Phase::Finalize {
        return Err(format!("porte J42a en phase {:?} (finalisation attendue)", g.phase));
    }
    let (mut user, mut system): (Option<Vec<u8>>, Option<Vec<u8>>) = (None, None);
    let mut hrlb = String::new();
    for rank in 0..sbio_gate::J42A_FINALIZE.len() {
        let mut buf = [0u8; sbio_gate::FIN_ARG_MAX];
        let (op, n) = sbio_gate::j42a_finalize_payload(rank as u8, g.uid, &g.tid, &mut buf).ok_or("finalisation : rang hors table")?;
        let arg = sbio_gate::J42A_FINALIZE[rank].1;
        if op == sbio_gate::OP_CATACOMB_SAVED {
            let (name, blob) = match arg {
                sbio_gate::FinArg::CatUser => (format!("catacomb_uid_{}.bin", g.uid), user.as_deref()),
                _ => ("catacomb_uid_none.bin".to_string(), system.as_deref()),
            };
            let blob = blob.ok_or_else(|| format!("pas {rank} : 0x37 sans export 0x6c conforme avant lui"))?;
            let w = sep.persist_enroll(&name, blob).map_err(|e| format!("pas {rank} : {name} NON écrit ({e}) : 0x37 NON envoyé"))?;
            log(&format!("J42a : {name} ({:#x} o, sha256/8 {}) écrit AVANT le 0x37 : {w}", blob.len(), hex(&sha256::sha256(blob)[..8])));
        }
        let (r, ev) = j41_cmd(sep, log, g, op, &buf[..n]).map_err(j41_fatal)?;
        match ev {
            sbio_gate::J41Event::Exported { system: false, len } => {
                log(&format!("J42a : pas {rank} 0x6c → export catacombe uid {} LTFC {len:#x} o", g.uid));
                user = Some(r);
            }
            sbio_gate::J41Event::Exported { system: true, len } => {
                log(&format!("J42a : pas {rank} 0x6c → export catacombe SYSTÈME LTFC {len:#x} o"));
                system = Some(r);
            }
            sbio_gate::J41Event::Hrlb(len) => {
                sbio_gate::check_biolockout_record(&r).map_err(|e| format!("0x70 : HRLB {len:#x} o non conforme ({e}) : NON gardé"))?;
                hrlb = sep.keep_biolockout(&r).map_err(|e| format!("0x70 : HRLB NON écrit ({e})"))?;
                log(&format!("J42a : pas {rank} 0x70 → HRLB {len:#x} o écrit {hrlb}"));
            }
            sbio_gate::J41Event::FinStep(_) if g.phase == sbio_gate::J41Phase::Finalize => {}
            other => return Err(format!("pas {rank} ({op:#04x}) : réponse {} o hors forme ({other:?})", r.len())),
        }
    }
    if !(g.exported_user && g.exported_system) || hrlb.is_empty() {
        return Err("finalisation incomplète (exports ou HRLB manquants)".into());
    }
    Ok(format!("FINALISATION : catacombes uid {} et système écrites avant leur 0x37, HRLB {hrlb}", g.uid))
}

/// J42a : le 0x03 (comme J41), les poses jusqu'à « complete », puis `j42a_finalize` au lieu des passes de match, puis
/// UN 0x0b. DOIGT = Albert. Le blob keybag (EP 0x12) est écrit par `sks_setenv --keybag-out`, pas ici.
pub fn enroll_j42a<S: Sensor>(sep: &mut dyn Sep, m: &mut Mesa<'_, S>) -> Verdict {
    let indata = sbio_gate::build_enroll_gate();
    (m.log)(&format!("J42a : SEP> 0x03 commandStartEnroll ({} o, uid {}, credential substitué par le noyau, jamais journalisé)", indata.len(), sbio_gate::J36_ENROLL_UID));
    let reply = match sep.bio_start(&indata) {
        Ok(r) => r,
        Err(e) => return Verdict::Stopped(format!("0x03 (J42a) : {e} (EPERM = 0x03 non admis par le noyau, voir dmesg)")),
    };
    let (answer, _) = classify_probe(&reply);
    (m.log)(&format!("SEP< 0x03 (J42a) : {answer}"));
    let ack = matches!(&reply, StartReply::Answer(w) if sbio_gate::decode_enroll_reply(w.tag, &w.b8) == sbio_gate::EnrollReply::Ack);
    let mut g = sbio_gate::J41Gate::new_j42a(sbio_gate::J36_ENROLL_UID);
    let mut lines: Vec<String> = Vec::new();
    if !ack {
        return Verdict::EnrollJ42a { gate: g, lines, stop: format!("0x03 non accepté : {answer} — aucune pose"), saved: false };
    }
    let mut stop = j41_poses(sep, m, &mut g, &mut lines);
    let mut saved = false;
    if g.phase == sbio_gate::J41Phase::Finalize {
        (m.log)("J42a : ENRÔLEMENT COMPLET — finalisation (sauvegarde catacombe), plus de doigt");
        match j42a_finalize(sep, m.log, &mut g) {
            Ok(l) => {
                (m.log)(&format!("J42a {l}"));
                lines.push(l);
                saved = true;
                stop = "finalisation complète".into();
            }
            Err(e) => stop = format!("finalisation arrêtée : {e}"),
        }
    } else if stop.is_empty() {
        stop = format!("pas de « complete » (phase {:?})", g.phase);
    }
    if g.phase != sbio_gate::J41Phase::Closed {
        match j41_cmd(sep, m.log, &mut g, sbio_gate::OP_CANCEL, &[]) {
            Ok(_) => (m.log)("J42a : 0x0b de clôture ACQUITTÉ"),
            Err(e) => (m.log)(&format!("J42a : 0x0b de clôture non abouti ({})", j41_fatal(e))),
        }
    }
    (m.log)(&format!(
        "J42a BILAN : {} capture(s), {} pose(s) intégrée(s), enrôlé {}, finalisation {}/{} pas, exports uid {} système {}, persistée {saved} ; fin : {stop}",
        g.attempts, g.folds, g.enrolled, g.fin, sbio_gate::J42A_FINALIZE.len(), g.exported_user, g.exported_system
    ));
    Verdict::EnrollJ42a { gate: g, lines, stop, saved }
}

/// Number of steps of the kernel whitelist (sanity for the tests: the daemon uses all of them, in order).
pub const STEPS: usize = sbio_gate::RELAY_SEQUENCE.len();

#[cfg(test)]
mod catacomb_tests {
    use super::*;

    /// A Sep that records the (op, payload) pushed and replies with an empty ack to every 0x6d (the SEP's `< fc`).
    #[derive(Default)]
    struct AckSep {
        sent: Vec<(u8, Vec<u8>)>,
    }
    impl Sep for AckSep {
        fn cmd(&mut self, op: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
            self.sent.push((op, payload.to_vec()));
            Ok(Vec::new()) // empty < fc TYPE op ack
        }
    }

    /// J39: a Sep answering 0x6b with the ENR shapes (before / after the 0x2d) and 0x2d with the empty ack.
    struct CatSep {
        sent: Vec<(u8, Vec<u8>)>,
        no_cat_done: bool,
        bad_ack: bool,
    }
    impl Sep for CatSep {
        fn cmd(&mut self, op: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
            self.sent.push((op, payload.to_vec()));
            match op {
                sbio_gate::OP_GET_CATACOMB_STATE if self.no_cat_done => Ok([0xff, 0xff, 0xff, 0xff, 3, 0, 0, 0].to_vec()),
                sbio_gate::OP_GET_CATACOMB_STATE => Ok([0xff, 0xff, 0xff, 0xff, 1, 0, 0, 0].to_vec()),
                sbio_gate::OP_NO_CATACOMB => {
                    self.no_cat_done = true;
                    Ok(if self.bad_ack { vec![0] } else { Vec::new() })
                }
                _ => Err("inattendu".into()),
            }
        }
    }

    #[test]
    fn j39_catacomb_init_order_and_payloads() {
        let mut lines = Vec::new();
        let mut log = |s: &str| lines.push(s.to_string());
        let mut sep = CatSep { sent: Vec::new(), no_cat_done: false, bad_ack: false };
        j39_catacomb_init(&mut sep, &mut log).unwrap();
        let ops: Vec<u8> = sep.sent.iter().map(|(o, _)| *o).collect();
        assert_eq!(ops, [0x6b, 0x2d, 0x6b]);
        assert!(sep.sent[0].1.is_empty() && sep.sent[2].1.is_empty());
        assert_eq!(sep.sent[1].1, [0xff; 4]);
        // Each step passes the kernel gate in this order.
        for (k, (op, p)) in sep.sent.iter().enumerate() {
            assert!(sbio_gate::check_j39(k, *op, p).is_ok());
        }
        assert!(lines.iter().any(|l| l.contains("Some(1) → Some(3)") && l.contains("POSÉ")));
        // A non-empty 0x2d ack stops before the 0x03.
        let mut log = |_: &str| {};
        let mut sep = CatSep { sent: Vec::new(), no_cat_done: false, bad_ack: true };
        assert!(j39_catacomb_init(&mut sep, &mut log).is_err());
        assert_eq!(sep.sent.len(), 2);
        assert_eq!(catacomb_state_line(&[0u8; 3]), "réponse 3 o : pas une liste d'entrées de 8 o");
    }

    fn ltfc(uid: u32, len: usize) -> Vec<u8> {
        let mut b = vec![0u8; len];
        b[..4].copy_from_slice(&sbio_gate::CATACOMB_MAGIC);
        b[4..8].copy_from_slice(&sbio_gate::CATACOMB_VERSION.to_le_bytes());
        b[8..12].copy_from_slice(&uid.to_le_bytes());
        b
    }

    #[test]
    fn import_pushes_two_0x6d_in_order_and_requires_the_ack() {
        let small = ltfc(sbio_gate::CATACOMB_UID_NONE, 0xf4);
        let big = ltfc(0x1f5, 0x9317);
        let mut log = |_: &str| {};
        // Happy path: uid -1 then 501, both acked.
        let mut sep = AckSep::default();
        let v = import_catacomb(&mut sep, &mut log, &[small.clone(), big.clone()]);
        assert_eq!(v, Verdict::CatacombImported { n: 2 });
        assert!(success(Upto::ImportCatacomb, &v));
        assert_eq!(sep.sent.len(), 2);
        assert!(sep.sent.iter().all(|(op, _)| *op == sbio_gate::OP_LOAD_CATACOMB));
        assert_eq!(sbio_gate::catacomb_uid(&sep.sent[0].1).unwrap(), sbio_gate::CATACOMB_UID_NONE);
        assert_eq!(sbio_gate::catacomb_uid(&sep.sent[1].1).unwrap(), 0x1f5);

        // Wrong order (user uid first) is refused BEFORE anything is sent.
        let mut sep = AckSep::default();
        assert!(matches!(import_catacomb(&mut sep, &mut log, &[big.clone(), small.clone()]), Verdict::Stopped(_)));
        assert!(sep.sent.is_empty());

        // Wrong count is refused before anything is sent.
        let mut sep = AckSep::default();
        assert!(matches!(import_catacomb(&mut sep, &mut log, &[small.clone()]), Verdict::Stopped(_)));
        assert!(sep.sent.is_empty());

        // A non-empty ack to 0x6d fails closed.
        struct NoisySep;
        impl Sep for NoisySep {
            fn cmd(&mut self, _op: u8, _p: &[u8]) -> Result<Vec<u8>, String> {
                Ok(vec![1, 2, 3]) // not the empty < fc ack
            }
        }
        assert!(matches!(import_catacomb(&mut NoisySep, &mut log, &[small, big]), Verdict::Stopped(_)));
    }

    fn hrlb() -> Vec<u8> {
        let mut b = vec![0x33u8; sbio_gate::BIOLOCKOUT_LEN];
        b[..4].copy_from_slice(&sbio_gate::BIOLOCKOUT_MAGIC);
        b[4..8].copy_from_slice(&1u32.to_le_bytes());
        b
    }

    struct NoSensor;
    impl Sensor for NoSensor {
        fn xfer(&mut self, _tx: &[u8], _rx: bool) -> Result<Vec<u8>, String> {
            Err("pas de capteur (test)".into())
        }
        fn power(&mut self, _on: bool) -> Result<(), String> {
            Ok(())
        }
        fn ready(&mut self) -> Option<bool> {
            None
        }
        fn sleep_ms(&mut self, _ms: u64) {}
        fn now_ms(&mut self) -> u64 {
            u64::MAX / 2
        }
    }

    #[test]
    fn bit2_match_sends_0x71_after_imports_and_before_the_match() {
        let small = ltfc(sbio_gate::CATACOMB_UID_NONE, 0xf4);
        let big = ltfc(0x1f5, 0x9317);
        let mut log = |_: &str| {};
        let mut s = NoSensor;
        // With the record: 0x6d, 0x6d, 0x71 (exact record), then the match pass starts (finger read fails here, no
        // sensor, so the run stops before any match opcode is sent).
        let mut sep = AckSep::default();
        let rec = hrlb();
        let v = bit2_match(&mut sep, &mut Mesa { s: &mut s, log: &mut log }, &[small.clone(), big.clone()], Some(&rec));
        assert!(matches!(v, Verdict::Stopped(_)));
        let ops: Vec<u8> = sep.sent.iter().map(|(o, _)| *o).collect();
        assert_eq!(ops, vec![0x6d, 0x6d, 0x71]);
        assert_eq!(sep.sent[2].1, rec);
        // Without the record: no 0x71 at all.
        let mut sep = AckSep::default();
        let _ = bit2_match(&mut sep, &mut Mesa { s: &mut s, log: &mut log }, &[small.clone(), big.clone()], None);
        assert!(sep.sent.iter().all(|(o, _)| *o == 0x6d));
        // A malformed record is refused BEFORE anything is sent.
        let mut sep = AckSep::default();
        let mut bad = hrlb();
        bad[0] = 0;
        assert!(matches!(bit2_match(&mut sep, &mut Mesa { s: &mut s, log: &mut log }, &[small.clone(), big.clone()], Some(&bad)), Verdict::Stopped(_)));
        assert!(sep.sent.is_empty());
        // A non-empty ack to 0x71 stops the run before the match.
        struct Noisy71(Vec<u8>);
        impl Sep for Noisy71 {
            fn cmd(&mut self, op: u8, _p: &[u8]) -> Result<Vec<u8>, String> {
                self.0.push(op);
                Ok(if op == 0x71 { vec![9] } else { Vec::new() })
            }
        }
        let mut n = Noisy71(Vec::new());
        let v = bit2_match(&mut n, &mut Mesa { s: &mut s, log: &mut log }, &[small, big], Some(&rec));
        assert!(matches!(v, Verdict::Stopped(ref e) if e.contains("0x71")));
        assert_eq!(n.0, vec![0x6d, 0x6d, 0x71]);
    }

    /// A Sep that acks everything, answers a usable 0x07 and a no-match 0xca2 to 0x09, and records what was pushed.
    #[derive(Default)]
    struct PassSep {
        sent: Vec<(u8, Vec<u8>)>,
    }
    impl Sep for PassSep {
        fn cmd(&mut self, op: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
            self.sent.push((op, payload.to_vec()));
            Ok(match op {
                0x07 => {
                    let mut r = vec![0u8; sbio_gate::IMG_RESULT_LEN];
                    r[6] = 1;
                    r[7] = 1;
                    r
                }
                0x09 => {
                    let mut r = vec![0u8; sbio_gate::MATCH_INFO_LEN];
                    r[..4].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
                    r
                }
                _ => Vec::new(),
            })
        }
    }

    /// mk27: the optional 0x70 comes last (after 0x09 and 0x0b), keeps a conforming HRLB, and no failure of it changes
    /// the verdict.
    #[test]
    fn play_70_after_verdict_never_changes_it() {
        struct S70 {
            sent: Vec<u8>,
            reply70: Result<Vec<u8>, String>,
            kept: Option<Vec<u8>>,
        }
        impl Sep for S70 {
            fn cmd(&mut self, op: u8, _p: &[u8]) -> Result<Vec<u8>, String> {
                self.sent.push(op);
                match op {
                    0x07 => {
                        let mut r = vec![0u8; sbio_gate::IMG_RESULT_LEN];
                        r[6] = 1;
                        r[7] = 1;
                        Ok(r)
                    }
                    0x09 => {
                        let mut r = vec![0x11u8; sbio_gate::MATCH_INFO_LEN];
                        r[..4].copy_from_slice(&MATCH_UID.to_le_bytes());
                        Ok(r)
                    }
                    0x70 => self.reply70.clone(),
                    _ => Ok(Vec::new()),
                }
            }
            fn keep_biolockout(&mut self, rec: &[u8]) -> Result<String, String> {
                self.kept = Some(rec.to_vec());
                Ok("biolockout_after.bin".into())
            }
        }
        let mut hrlb = vec![0x77u8; sbio_gate::BIOLOCKOUT_LEN];
        hrlb[..4].copy_from_slice(b"HRLB");
        hrlb[4..8].copy_from_slice(&1u32.to_le_bytes());
        let mut v2 = hrlb.clone();
        v2[4] = 2;
        let image = vec![0x5au8; 0x7200];
        let v = sbio_gate::MatchVariant::from_bits(sbio_gate::MV_PLAY_70).unwrap();
        for (reply70, kept, want) in [
            (Ok(hrlb.clone()), true, "ÉCRIT biolockout_after.bin sha256 "),
            (Ok(v2), false, "NON conforme"),
            (Ok(Vec::new()), false, "NON conforme"),
            (Err("write : EIO".to_string()), false, "ÉCHEC"),
        ] {
            let mut sep = S70 { sent: Vec::new(), reply70, kept: None };
            let mut lines: Vec<String> = Vec::new();
            let mut log = |s: &str| lines.push(s.to_string());
            let verdict = match_emit(&mut sep, &mut log, 2, &image, &v);
            assert_eq!(sep.sent, vec![0x23, 0x06, 0x65, 0x07, 0x28, 0x09, 0x0b, 0x70]);
            assert!(matches!(&verdict, Verdict::MatchProbe { verdict, .. } if verdict.starts_with("MATCH")), "{verdict:?}");
            assert_eq!(sep.kept.is_some(), kept);
            let l70 = lines.iter().find(|l| l.starts_with("0x70 SaveBioLockoutRecord")).expect("0x70 line");
            assert!(l70.contains(want) && !l70.contains("7777"), "{l70}");
            let iv = lines.iter().position(|l| l.starts_with("0x09 VERDICT")).unwrap();
            assert!(iv < lines.iter().position(|l| l.starts_with("SEP> 0x70")).unwrap());
        }
        // default variant: no 0x70
        let mut sep = S70 { sent: Vec::new(), reply70: Ok(hrlb), kept: None };
        let mut log = |_: &str| {};
        let _ = match_emit(&mut sep, &mut log, 2, &image, &sbio_gate::MatchVariant::default());
        assert_eq!(sep.sent, vec![0x23, 0x06, 0x65, 0x07, 0x28, 0x09, 0x0b]);
    }

    /// mk27: the verdict line carries the uid only for a 0xca2 reply and never the content; it is logged before 0x0b.
    #[test]
    fn verdict_line_is_logged_before_cancel_and_hides_content() {
        let mut m = vec![0xabu8; sbio_gate::MATCH_INFO_LEN];
        m[..4].copy_from_slice(&MATCH_UID.to_le_bytes());
        let l = verdict_line(&m);
        assert!(l.contains("uid +0x00 = 0x000003e8 (MATCH uid natif)") && l.contains("reste 3230 o sha256/8 "), "{l}");
        assert!(!l.contains("abab"), "{l}");
        m[..4].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        assert!(verdict_line(&m).contains("0xffffffff (doigt NON reconnu)"));
        assert!(verdict_line(&[]).contains("0 o (TAG 0xff attendu"));
        assert!(verdict_line(&[1, 2, 3]).contains("3 o (PAS un match_info_t"));
        let v = sbio_gate::MatchVariant::from_bits(0).unwrap();
        let mut sep = PassSep::default();
        let mut lines: Vec<String> = Vec::new();
        let mut log = |s: &str| lines.push(s.to_string());
        let _ = match_emit(&mut sep, &mut log, 2, &vec![0x5au8; 0x7200], &v);
        let i = lines.iter().position(|l| l.starts_with("0x09 réponse : 3234 o")).expect("verdict line");
        let j = lines.iter().position(|l| l.starts_with("0x09 VERDICT")).unwrap();
        assert!(i < j && lines[i].contains("doigt NON reconnu"));
    }

    #[test]
    fn mk25_variants_change_only_what_they_declare() {
        use sbio_gate::{MatchVariant, MV_FOR_UNLOCK, MV_POSTPONE, MV_SKIP_28, MV_UID_ANY};
        let image = vec![0x5au8; 0x7200];
        let run = |bits: u32| {
            let v = MatchVariant::from_bits(bits).unwrap();
            let mut sep = PassSep::default();
            let mut log = |_: &str| {};
            let verdict = match_emit(&mut sep, &mut log, 2, &image, &v);
            assert!(matches!(verdict, Verdict::MatchProbe { .. }), "variant {bits:#x}: {verdict:?}");
            sep.sent
        };
        // Default = the mk24 pass and the mk24 0x06, byte for byte.
        let base = run(0);
        let ops: Vec<u8> = base.iter().map(|(o, _)| *o).collect();
        assert_eq!(ops, vec![0x23, 0x06, 0x65, 0x07, 0x28, 0x09, 0x0b]);
        assert_eq!(base[1].1, sbio_gate::build_match_params(MATCH_UID, MATCH_SESSION_HANDLE).to_vec());
        // Each 0x06 variant: same opcodes, same image, and the 0x06 differs from mk24 ONLY at the declared offsets.
        for (bits, offs) in [
            (MV_POSTPONE, vec![0x04usize]),
            (MV_UID_ANY, vec![0x67, 0x68, 0x69, 0x6a]),
            (MV_FOR_UNLOCK, vec![0x00]),
            (MV_POSTPONE | MV_UID_ANY, vec![0x04, 0x67, 0x68, 0x69, 0x6a]),
        ] {
            let sent = run(bits);
            assert_eq!(sent.iter().map(|(o, _)| *o).collect::<Vec<_>>(), ops);
            assert_eq!(sent[2].1, image);
            let diff: Vec<usize> = (0..sbio_gate::MATCH_PARAMS_LEN).filter(|&i| sent[1].1[i] != base[1].1[i]).collect();
            assert_eq!(diff, offs, "variant {bits:#x}");
            assert_eq!(sent[1].1.len(), sbio_gate::MATCH_PARAMS_LEN); // never a token block
            assert!(sbio_gate::check_match_params_probe(&sent[1].1).is_ok());
            // The kernel gate walks this exact pass for the declared variant, and refuses it under the default one.
            let v = MatchVariant::from_bits(bits).unwrap();
            for (i, (op, pl)) in sent.iter().enumerate() {
                assert!(sbio_gate::check_match_v(i, *op, pl, MATCH_UID, &v).is_ok());
            }
            assert!(sbio_gate::check_match_v(1, 0x06, &sent[1].1, MATCH_UID, &MatchVariant::default()).is_err());
        }
        // skip_28: the mk24 0x06, and the pass without the 0x28.
        let sent = run(MV_SKIP_28);
        assert_eq!(sent.iter().map(|(o, _)| *o).collect::<Vec<_>>(), vec![0x23, 0x06, 0x65, 0x07, 0x09, 0x0b]);
        assert_eq!(sent[1].1, base[1].1);
        let v = MatchVariant::from_bits(MV_SKIP_28).unwrap();
        for (i, (op, pl)) in sent.iter().enumerate() {
            assert!(sbio_gate::check_match_v(i, *op, pl, MATCH_UID, &v).is_ok());
        }
    }

    #[test]
    fn load_store_orders_uid_none_first() {
        let dir = std::env::temp_dir().join(format!("cat-store-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Written user-uid-first on disk; load_catacomb_store must still return uid -1 first (daemon::import_order).
        std::fs::write(dir.join("catacomb_uid_501.bin"), ltfc(0x1f5, 0x9317)).unwrap();
        std::fs::write(dir.join("catacomb_uid_none.bin"), ltfc(sbio_gate::CATACOMB_UID_NONE, 0xf4)).unwrap();
        let imports = load_catacomb_store(&dir).unwrap();
        assert_eq!(imports.len(), 2);
        assert_eq!(sbio_gate::catacomb_uid(&imports[0]).unwrap(), sbio_gate::CATACOMB_UID_NONE);
        assert_eq!(sbio_gate::catacomb_uid(&imports[1]).unwrap(), 0x1f5);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod multipass_tests {
    use super::*;

    /// Sensor model of `docs/multipass_plan.md` §4: idle → `0x40` → scanning (one poll) → image ready 0x7200 → read →
    /// scanning again ; `0x41` → 0x10 for two polls then idle ; `0x30` → idle at once.
    struct PoseSensor {
        state: u8,
        polls: u32,
        t: u64,
        frames: Vec<u8>,
        stuck: bool,
        no_finger: bool,
        /// mk30 : après 0x41 le capteur se RÉARME (0x11) au lieu d'attendre le lever (run 04:06, passe 15).
        rearm: bool,
    }
    impl PoseSensor {
        fn new() -> Self {
            PoseSensor { state: 0x00, polls: 0, t: 0, frames: Vec::new(), stuck: false, no_finger: false, rearm: false }
        }
    }
    impl Sensor for PoseSensor {
        fn xfer(&mut self, tx: &[u8], rx: bool) -> Result<Vec<u8>, String> {
            match tx[1] {
                0x10 => {
                    self.polls += 1;
                    match self.state {
                        0x11 if self.polls >= 2 && !self.no_finger => self.state = 0x07,
                        0x10 if self.polls >= 3 && !self.stuck => self.state = 0x00,
                        _ => {}
                    }
                    let mut r = vec![0u8; tx.len()];
                    r[7..11].copy_from_slice(&[0x80, 0x20, 0x00, 0x10]);
                    r[7 + 7] = self.state;
                    if self.state == 0x07 {
                        r[7 + 12] = 0x00;
                        r[7 + 13] = 0x72;
                    }
                    Ok(r)
                }
                0x13 => {
                    self.frames.push(0x13);
                    self.state = 0x11;
                    self.polls = 0;
                    Ok(vec![0xa5; tx.len()])
                }
                op @ (0x40 | 0x41 | 0x30) => {
                    self.frames.push(op);
                    self.polls = 0;
                    self.state = match op {
                        0x40 => 0x11,
                        0x41 if self.rearm => {
                            self.no_finger = true;
                            0x11
                        }
                        0x41 => 0x10,
                        _ => 0x00,
                    };
                    Ok(if rx { vec![0; tx.len()] } else { Vec::new() })
                }
                op => Err(format!("trame capteur inattendue {op:#04x}")),
            }
        }
        fn power(&mut self, _on: bool) -> Result<(), String> {
            Ok(())
        }
        fn ready(&mut self) -> Option<bool> {
            None
        }
        fn sleep_ms(&mut self, ms: u64) {
            self.t += ms;
        }
        fn now_ms(&mut self) -> u64 {
            self.t += 1;
            self.t
        }
    }

    /// SEP model: one scripted verdict per 0x09 (Some(uid) = match_info_t, None = empty reply as after a TAG 0xff).
    struct PassSep {
        sent: Vec<u8>,
        verdicts: Vec<Option<u32>>,
        n09: usize,
        n23: usize,
        refuse_23_at: Option<usize>,
        no_tag03: bool,
        kept: u32,
        lock: Option<u16>,
        /// mk30 : réponses scriptées au 0x07 (+0x02, +0x06, +0x07, vide si None) ; vide = exploitable (0, 1, 1).
        img07: Vec<Option<(u8, u8, u8)>>,
        n07: usize,
        /// mk30 : cet opcode échoue (erreur fatale, comme un Halt) au lieu d'être envoyé.
        fatal_op: Option<u8>,
        /// mk30 : notifications lockState uid 501 arrivées pendant l'attente (rendues par `listen`, dans l'ordre).
        idle_notes: Vec<u16>,
    }
    impl PassSep {
        fn new(verdicts: Vec<Option<u32>>) -> Self {
            PassSep { sent: Vec::new(), verdicts, n09: 0, n23: 0, refuse_23_at: None, no_tag03: false, kept: 0, lock: Some(0x0228), img07: Vec::new(), n07: 0, fatal_op: None, idle_notes: Vec::new() }
        }
    }
    impl Sep for PassSep {
        fn cmd(&mut self, op: u8, p: &[u8]) -> Result<Vec<u8>, String> {
            self.cmd_x(op, p).map_err(|e| match e {
                CmdErr::NotSent(e) | CmdErr::Fatal(e) => e,
            })
        }
        fn cmd_x(&mut self, op: u8, _p: &[u8]) -> Result<Vec<u8>, CmdErr> {
            if op == 0x23 {
                self.n23 += 1;
                if self.refuse_23_at == Some(self.n23) {
                    return Err(CmdErr::NotSent("write : EPERM".into()));
                }
            }
            if op == 0x21 && self.no_tag03 {
                return Err(CmdErr::NotSent("write : EAGAIN".into()));
            }
            if self.fatal_op == Some(op) {
                return Err(CmdErr::Fatal(format!("write {op:#04x} : EIO (Halted)")));
            }
            self.sent.push(op);
            Ok(match op {
                0x07 => {
                    let f = self.img07.get(self.n07).copied().unwrap_or(Some((0, 1, 1)));
                    self.n07 += 1;
                    match f {
                        None => Vec::new(),
                        Some((m, a, b)) => {
                            let mut r = vec![0u8; sbio_gate::IMG_RESULT_LEN];
                            r[2] = m;
                            r[6] = a;
                            r[7] = b;
                            r
                        }
                    }
                }
                0x09 => {
                    let v = self.verdicts[self.n09];
                    self.n09 += 1;
                    match v {
                        None => Vec::new(),
                        Some(uid) => {
                            let mut r = vec![0u8; sbio_gate::MATCH_INFO_LEN];
                            r[..4].copy_from_slice(&uid.to_le_bytes());
                            if uid != sbio_gate::MATCH_NO_MATCH_UID {
                                r[4..0x14].fill(0xc7);
                                r[0x14..].fill(0x3d);
                            }
                            r
                        }
                    }
                }
                0x1f => vec![5, 5],
                0x21 => vec![0x9e; 0xc8e],
                0x70 => {
                    let mut r = vec![0x77u8; sbio_gate::BIOLOCKOUT_LEN];
                    r[..4].copy_from_slice(b"HRLB");
                    r[4..8].copy_from_slice(&1u32.to_le_bytes());
                    r
                }
                _ => Vec::new(),
            })
        }
        fn keep_biolockout(&mut self, _rec: &[u8]) -> Result<String, String> {
            self.kept += 1;
            Ok("biolockout_after.bin".into())
        }
        fn last_lock(&self) -> Option<u16> {
            self.lock
        }
        fn listen(&mut self, _ms: u64) -> Result<Option<SepEvent>, String> {
            if self.idle_notes.is_empty() {
                return Ok(None);
            }
            let ls = self.idle_notes.remove(0);
            self.lock = Some(ls);
            Ok(Some(SepEvent::Notify(RawWord { tag: 0x01, ty: ls as u8, param: (ls >> 8) as u8, data: MATCH_UID, b8: Vec::new() })))
        }
    }

    const PASS: [u8; 6] = [0x23, 0x06, 0x65, 0x07, 0x28, 0x09];

    fn go(sep: &mut PassSep, sensor: &mut PoseSensor, bits: u32, cfg: &PassCfg) -> (Verdict, Vec<String>) {
        let v = sbio_gate::MatchVariant::from_bits(bits).unwrap();
        let mut lines: Vec<String> = Vec::new();
        let verdict = {
            let mut log = |s: &str| lines.push(s.to_string());
            let mut m = Mesa { s: sensor, log: &mut log };
            match_passes(sep, &mut m, 2, &v, cfg)
        };
        (verdict, lines)
    }

    fn cfg(passes: u32, max_refus: u32, stop: SensorStop) -> PassCfg {
        PassCfg { passes, max_refus, stop, window_ms: 60_000 }
    }

    #[test]
    fn three_matches_play_the_macos_tail_after_each_verdict_and_rearm_the_sensor() {
        let mut sep = PassSep::new(vec![Some(MATCH_UID); 3]);
        let mut sensor = PoseSensor::new();
        let mac = sbio_gate::MV_PLAY_70 | sbio_gate::MV_TAIL_MACOS;
        let (v, lines) = go(&mut sep, &mut sensor, mac, &cfg(3, 1, SensorStop::EndCapture41));
        let one: Vec<u8> = PASS.iter().copied().chain([0x1f, 0x22, 0x0b, 0x70, 0x21]).collect();
        assert_eq!(sep.sent, [one.clone(), one.clone(), one].concat());
        // capteur : 0x40 + lecture par pose ; 0x41 entre deux poses seulement (pas après la dernière)
        assert_eq!(sensor.frames, vec![0x40, 0x13, 0x41, 0x40, 0x13, 0x41, 0x40, 0x13]);
        assert_eq!(sep.kept, 3); // un HRLB par passe, le dernier remplace
        let Verdict::MatchPasses { asked: 3, done: 3, lines: pl, stop, .. } = &v else { panic!("{v:?}") };
        assert_eq!(pl.len(), 3);
        assert!(pl.iter().enumerate().all(|(i, l)| l.starts_with(&format!("PASSE {}/3 : doigt détecté", i + 1)) && l.contains("MATCH uid 0x3e8")));
        assert!(stop.contains("3 passe(s) jouée(s)"));
        assert!(success(Upto::Bit2Match, &v));
        // ligne rouge : ni le match_info_t (c7…, 3d…), ni le HRLB (77…), ni la réponse du 0x21 (9e…) dans le journal
        let all = lines.join("\n") + &v.line();
        for secret in ["c7c7", "3d3d", "7777", "9e9e"] {
            assert!(!all.contains(secret), "{secret} dans le journal");
        }
        assert_eq!(lines.iter().filter(|l| l.contains("pose le doigt")).count(), 3);
        assert!(lines.iter().any(|l| l.starts_with("PASSE 2/3 0x09 réponse : 3234 o") && l.contains("sha256/8")));
    }

    #[test]
    fn one_refusal_stops_the_series_and_closes_the_operation() {
        let mut sep = PassSep::new(vec![Some(sbio_gate::MATCH_NO_MATCH_UID), Some(MATCH_UID)]);
        let mut sensor = PoseSensor::new();
        let mac = sbio_gate::MV_PLAY_70 | sbio_gate::MV_TAIL_MACOS;
        let (v, _) = go(&mut sep, &mut sensor, mac, &cfg(3, 1, SensorStop::EndCapture41));
        // refus : pas de 0x0b dans la fin de passe ; il clôt l'opération à la fin de la série
        let want: Vec<u8> = PASS.iter().copied().chain([0x1f, 0x22, 0x70, 0x21, 0x0b]).collect();
        assert_eq!(sep.sent, want);
        assert_eq!(sensor.frames, vec![0x40, 0x13]); // aucun réarmement après le garde-fou
        let Verdict::MatchPasses { done: 1, stop, lines, .. } = &v else { panic!("{v:?}") };
        assert!(stop.contains("GARDE-FOU") && lines[0].contains("REFUS (uid 0xffffffff)"));
    }

    #[test]
    fn two_refusals_allowed_retry_without_cancel_like_macos() {
        let mut sep = PassSep::new(vec![Some(sbio_gate::MATCH_NO_MATCH_UID), Some(MATCH_UID)]);
        let mut sensor = PoseSensor::new();
        let mac = sbio_gate::MV_PLAY_70 | sbio_gate::MV_TAIL_MACOS;
        let (v, _) = go(&mut sep, &mut sensor, mac, &cfg(2, 2, SensorStop::EndCapture41));
        let want: Vec<u8> = PASS.iter().copied().chain([0x1f, 0x22, 0x70, 0x21]).chain(PASS).chain([0x1f, 0x22, 0x0b, 0x70, 0x21]).collect();
        assert_eq!(sep.sent, want);
        assert!(matches!(&v, Verdict::MatchPasses { done: 2, .. }));
    }

    #[test]
    fn mk27_tail_and_stop_frame_0x30() {
        let mut sep = PassSep::new(vec![Some(MATCH_UID); 2]);
        let mut sensor = PoseSensor::new();
        let (v, _) = go(&mut sep, &mut sensor, sbio_gate::MV_PLAY_70, &cfg(2, 1, SensorStop::Stop30));
        let one: Vec<u8> = PASS.iter().copied().chain([0x0b, 0x70]).collect();
        assert_eq!(sep.sent, [one.clone(), one].concat());
        assert_eq!(sensor.frames, vec![0x40, 0x13, 0x30, 0x40, 0x13]);
        assert!(matches!(&v, Verdict::MatchPasses { done: 2, .. }));
    }

    #[test]
    fn no_tag03_skips_0x21_and_a_kernel_refusal_ends_the_series() {
        let mut sep = PassSep::new(vec![Some(MATCH_UID); 3]);
        sep.no_tag03 = true;
        sep.refuse_23_at = Some(2);
        let mut sensor = PoseSensor::new();
        let mac = sbio_gate::MV_PLAY_70 | sbio_gate::MV_TAIL_MACOS;
        let (v, lines) = go(&mut sep, &mut sensor, mac, &cfg(3, 1, SensorStop::EndCapture41));
        let want: Vec<u8> = PASS.iter().copied().chain([0x1f, 0x22, 0x0b, 0x70]).collect();
        assert_eq!(sep.sent, want); // ni 0x21 (pas de notif), ni rien après le refus du 2e 0x23
        assert!(lines.iter().any(|l| l.starts_with("0x21 NON émis par le noyau")));
        let Verdict::MatchPasses { done: 1, lines: pl, .. } = &v else { panic!("{v:?}") };
        assert!(pl[1].contains("ARRÊT avant verdict") && pl[1].contains("0x23"));
    }

    #[test]
    fn biolockout_lockstate_or_error_reply_or_stuck_sensor_stop_before_the_next_pose() {
        let mac = sbio_gate::MV_PLAY_70 | sbio_gate::MV_TAIL_MACOS;
        // lockState 0x0045 vu par sbiod : la passe 2 n'est pas tentée (aucun doigt demandé)
        let mut sep = PassSep::new(vec![Some(MATCH_UID); 2]);
        let mut sensor = PoseSensor::new();
        sep.lock = Some(0x0045);
        let (v, lines) = go(&mut sep, &mut sensor, mac, &cfg(2, 1, SensorStop::EndCapture41));
        assert_eq!(lines.iter().filter(|l| l.contains("pose le doigt")).count(), 1);
        assert!(matches!(&v, Verdict::MatchPasses { done: 1, stop, .. } if stop.contains("0x0045")));
        // réponse vide au 0x09 (TAG 0xff) : fin de passe jouée, puis arrêt
        let mut sep = PassSep::new(vec![None, Some(MATCH_UID)]);
        let mut sensor = PoseSensor::new();
        let (v, _) = go(&mut sep, &mut sensor, mac, &cfg(2, 1, SensorStop::EndCapture41));
        assert_eq!(sep.n09, 1);
        assert!(matches!(&v, Verdict::MatchPasses { stop, .. } if stop.contains("sans verdict")));
        // capteur qui ne revient pas au repos : arrêt des passes, verdict de la passe 1 gardé
        let mut sep = PassSep::new(vec![Some(MATCH_UID); 2]);
        let mut sensor = PoseSensor::new();
        sensor.stuck = true;
        let (v, _) = go(&mut sep, &mut sensor, mac, &cfg(2, 1, SensorStop::EndCapture41));
        assert_eq!(sep.n09, 1);
        assert!(matches!(&v, Verdict::MatchPasses { done: 1, stop, .. } if stop.contains("pas revenu au repos")));
    }

    #[test]
    fn run_p_refuses_bad_settings_before_anything_is_sent() {
        let mut sep = PassSep::new(vec![]);
        let mut sensor = PoseSensor::new();
        let mut log = |_: &str| {};
        let mut m = Mesa { s: &mut sensor, log: &mut log };
        let mac = sbio_gate::MatchVariant::from_bits(sbio_gate::MV_TAIL_MACOS).unwrap();
        for (upto, c, v) in [
            (Upto::Bit2Match, Some(cfg(0, 1, SensorStop::Stop30)), mac),
            (Upto::Bit2Match, Some(cfg(9, 1, SensorStop::Stop30)), mac),
            (Upto::Bit2Match, Some(cfg(2, 0, SensorStop::Stop30)), mac),
            (Upto::Bit2Match, Some(cfg(2, 5, SensorStop::Stop30)), mac),
            (Upto::MatchProbe, Some(cfg(2, 1, SensorStop::Stop30)), sbio_gate::MatchVariant::default()),
            (Upto::Bit2Match, None, mac),
        ] {
            let r = run_p(&mut sep, &mut m, upto, None, &[], None, &v, c.as_ref());
            assert!(matches!(r, Verdict::Stopped(_)), "{r:?}");
        }
        assert!(sep.sent.is_empty());
    }

    // ---- mk30 : sepd serve (sbiod::serve) ----
    use crate::serve::{self, Event, Failures, Outcome, Serve};
    use std::cell::RefCell;
    use std::rc::Rc;

    /// Serve with an in-memory « store » for the persistent counter (every write recorded).
    fn serve_with(max: u32, fail: Failures) -> (Serve, Rc<RefCell<Vec<Failures>>>) {
        let w = Rc::new(RefCell::new(Vec::new()));
        let w2 = w.clone();
        (Serve::new(mac(), max, fail, Box::new(move |f| {
            w2.borrow_mut().push(*f);
            Ok(())
        })), w)
    }
    fn serve_new(max: u32) -> Serve {
        serve_with(max, Failures::default()).0
    }

    fn mac() -> sbio_gate::MatchVariant {
        sbio_gate::MatchVariant::from_bits(sbio_gate::MV_PLAY_70 | sbio_gate::MV_TAIL_MACOS | sbio_gate::MV_KEYBAG_CHAIN).unwrap()
    }

    /// One request; `cancel_after` = the client leaves after that many polls. Returns (outcome, events, log).
    fn req(sep: &mut PassSep, sensor: &mut PoseSensor, st: &mut Serve, cancel_after: Option<u32>) -> (Outcome, Vec<Event>, Vec<String>) {
        let mut lines: Vec<String> = Vec::new();
        let mut evs: Vec<Event> = Vec::new();
        let mut polls = 0u32;
        let o = {
            let mut log = |s: &str| lines.push(s.to_string());
            let mut m = Mesa { s: sensor, log: &mut log };
            serve::verify(sep, &mut m, st, 10_000, &mut |e| evs.push(e), &mut || {
                polls += 1;
                cancel_after.is_some_and(|n| polls > n)
            })
        };
        (o, evs, lines)
    }

    const TAIL_MATCH: [u8; 5] = [0x1f, 0x22, 0x0b, 0x70, 0x21];
    const TAIL_REFUS: [u8; 4] = [0x1f, 0x22, 0x70, 0x21];

    #[test]
    fn serve_match_then_refusals_then_locked_without_sending() {
        let no = Some(sbio_gate::MATCH_NO_MATCH_UID);
        let mut sep = PassSep::new(vec![Some(MATCH_UID), no, no, Some(MATCH_UID), no, no, no]);
        let mut sensor = PoseSensor::new();
        let mut st = serve_new(sbio_gate::MATCH_PASSES_MAX);
        let (o, evs, lines) = req(&mut sep, &mut sensor, &mut st, None);
        assert_eq!(o, Outcome::Match);
        assert_eq!(evs, vec![Event::Armed, Event::Result(Outcome::Match)]);
        let one: Vec<u8> = PASS.iter().copied().chain(TAIL_MATCH).collect();
        assert_eq!(sep.sent, one);
        assert_eq!(sensor.frames, vec![0x40, 0x13, 0x41]); // capteur au repos après la demande
        let all = lines.join("\n");
        for secret in ["c7c7", "3d3d", "7777", "9e9e"] {
            assert!(!all.contains(secret), "{secret} dans le journal");
        }
        assert_eq!(req(&mut sep, &mut sensor, &mut st, None).0, Outcome::NoMatch);
        assert_eq!(req(&mut sep, &mut sensor, &mut st, None).0, Outcome::NoMatch);
        assert_eq!(st.fail.refus, 2);
        assert_eq!(req(&mut sep, &mut sensor, &mut st, None).0, Outcome::Match); // un match remet à zéro
        assert_eq!(st.fail.refus, 0);
        for _ in 0..3 {
            assert_eq!(req(&mut sep, &mut sensor, &mut st, None).0, Outcome::NoMatch);
        }
        // 3e refus : fin de passe macOS sans 0x0b, puis 0x0b de clôture
        let tail3: Vec<u8> = PASS.iter().copied().chain(TAIL_REFUS).chain([0x0b]).collect();
        assert!(sep.sent.ends_with(&tail3));
        let (n_sent, n_frames) = (sep.sent.len(), sensor.frames.len());
        let (o, evs, _) = req(&mut sep, &mut sensor, &mut st, None);
        assert_eq!((o, evs), (Outcome::Locked, vec![Event::Result(Outcome::Locked)]));
        assert_eq!((sep.sent.len(), sensor.frames.len()), (n_sent, n_frames)); // ni capteur ni SEP
        assert_eq!((sep.n09, st.started), (7, 7));
    }

    #[test]
    fn serve_timeout_sends_nothing_to_the_sep_and_stops_the_sensor_with_0x30() {
        let mut sep = PassSep::new(vec![Some(MATCH_UID)]);
        let mut sensor = PoseSensor::new();
        sensor.no_finger = true;
        let mut st = serve_new(sbio_gate::MATCH_PASSES_MAX);
        for _ in 0..50 {
            let (o, evs, _) = req(&mut sep, &mut sensor, &mut st, None);
            assert_eq!((o, evs), (Outcome::Timeout, vec![Event::Armed, Event::Result(Outcome::Timeout)]));
        }
        assert!(sep.sent.is_empty() && sep.n23 == 0);
        assert_eq!(st.started, 0); // aucune passe consommée : pas de dérive du budget
        assert_eq!(sensor.frames, [0x40, 0x30].repeat(50));
        assert!(st.dead.is_none());
        sensor.no_finger = false;
        assert_eq!(req(&mut sep, &mut sensor, &mut st, None).0, Outcome::Match);
    }

    #[test]
    fn serve_client_gone_before_the_0x23_sends_nothing_and_counts_nothing() {
        let mut sep = PassSep::new(vec![Some(MATCH_UID)]);
        let mut sensor = PoseSensor::new();
        sensor.no_finger = true;
        let mut st = serve_new(sbio_gate::MATCH_PASSES_MAX);
        let (o, _, lines) = req(&mut sep, &mut sensor, &mut st, Some(3));
        assert_eq!(o, Outcome::Timeout);
        assert!(lines.iter().any(|l| l.contains("annulée")));
        assert_eq!(sensor.frames, vec![0x40, 0x30]);
        // client parti juste après la lecture de l'image : toujours rien vers le SEP
        let mut sensor = PoseSensor::new();
        let (o, _, lines) = req(&mut sep, &mut sensor, &mut st, Some(1));
        assert_eq!(o, Outcome::Timeout);
        assert!(lines.iter().any(|l| l.contains("AVANT le 0x23")));
        assert!(sep.sent.is_empty() && st.started == 0 && st.fail.refus == 0);
    }

    #[test]
    fn serve_client_gone_after_the_0x23_plays_the_pass_to_its_end() {
        let mut sep = PassSep::new(vec![Some(sbio_gate::MATCH_NO_MATCH_UID)]);
        let mut sensor = PoseSensor::new();
        let mut st = serve_new(sbio_gate::MATCH_PASSES_MAX);
        // cancel() sondé : 1 pendant l'attente, 1 avant le 0x23 ; ensuite « parti » sans effet
        let (o, _, _) = req(&mut sep, &mut sensor, &mut st, Some(2));
        assert_eq!(o, Outcome::NoMatch);
        let want: Vec<u8> = PASS.iter().copied().chain(TAIL_REFUS).collect();
        assert_eq!(sep.sent, want);
        assert_eq!(st.fail.refus, 1);
    }

    #[test]
    fn serve_refused_image_retries_with_0x22_never_0x09_and_does_not_count() {
        let mut sep = PassSep::new(vec![Some(MATCH_UID)]);
        sep.img07 = vec![Some((2, 0, 0)), Some((2, 1, 1)), Some((0, 1, 1))];
        let mut sensor = PoseSensor::new();
        let mut st = serve_new(sbio_gate::MATCH_PASSES_MAX);
        let (o, evs, _) = req(&mut sep, &mut sensor, &mut st, None);
        assert_eq!((o, evs), (Outcome::Retry, vec![Event::Armed, Event::Result(Outcome::Retry)]));
        assert_eq!(sep.sent, vec![0x23, 0x06, 0x65, 0x07, 0x22]);
        assert_eq!(req(&mut sep, &mut sensor, &mut st, None).0, Outcome::Retry);
        assert_eq!(req(&mut sep, &mut sensor, &mut st, None).0, Outcome::Match);
        assert_eq!(sep.n09, 1);
        assert_eq!((st.started, st.fail.refus), (3, 0));
        assert_eq!(sensor.frames, [0x40, 0x13, 0x41].repeat(3));
        // 0x07 en erreur (réponse vide) : 0x0b, session close, unavailable ensuite sans rien envoyer
        let mut sep = PassSep::new(vec![]);
        sep.img07 = vec![None];
        let mut st = serve_new(sbio_gate::MATCH_PASSES_MAX);
        assert_eq!(req(&mut sep, &mut PoseSensor::new(), &mut st, None).0, Outcome::Unavailable);
        assert_eq!(sep.sent, vec![0x23, 0x06, 0x65, 0x07, 0x0b]);
        let mut sensor = PoseSensor::new();
        assert_eq!(req(&mut sep, &mut sensor, &mut st, None).0, Outcome::Unavailable);
        assert!(sensor.frames.is_empty() && sep.sent.len() == 5);
    }

    #[test]
    fn serve_pass_cap_kernel_refusal_lockstate_and_stuck_sensor() {
        let mut sep = PassSep::new(vec![Some(MATCH_UID); 3]);
        let mut st = serve_new(2);
        assert_eq!(req(&mut sep, &mut PoseSensor::new(), &mut st, None).0, Outcome::Match);
        assert_eq!(req(&mut sep, &mut PoseSensor::new(), &mut st, None).0, Outcome::Match);
        let mut sensor = PoseSensor::new();
        assert_eq!(req(&mut sep, &mut sensor, &mut st, None).0, Outcome::Unavailable);
        assert!(sensor.frames.is_empty());
        // refus du 0x23 par le noyau (EPERM) : unavailable, session close
        let mut sep = PassSep::new(vec![Some(MATCH_UID); 3]);
        sep.refuse_23_at = Some(1);
        let mut st = serve_new(sbio_gate::MATCH_PASSES_MAX);
        assert_eq!(req(&mut sep, &mut PoseSensor::new(), &mut st, None).0, Outcome::Unavailable);
        assert!(st.dead.is_some() && sep.sent.is_empty());
        // lockState de verrouillage bio → locked ; uid plus déverrouillé → unavailable ; capteur jamais armé
        for (ls, want) in [(0x0045u16, Outcome::Locked), (0x0011, Outcome::Unavailable)] {
            let mut sep = PassSep::new(vec![Some(MATCH_UID)]);
            sep.lock = Some(ls);
            let mut sensor = PoseSensor::new();
            let mut st = serve_new(sbio_gate::MATCH_PASSES_MAX);
            assert_eq!(req(&mut sep, &mut sensor, &mut st, None).0, want);
            assert!(sensor.frames.is_empty() && sep.sent.is_empty());
        }
        // capteur qui ne revient pas au repos après la passe : verdict rendu, puis session close
        let mut sep = PassSep::new(vec![Some(MATCH_UID); 2]);
        let mut sensor = PoseSensor::new();
        sensor.stuck = true;
        let mut st = serve_new(sbio_gate::MATCH_PASSES_MAX);
        assert_eq!(req(&mut sep, &mut sensor, &mut st, None).0, Outcome::Match);
        assert_eq!(req(&mut sep, &mut sensor, &mut st, None).0, Outcome::Unavailable);
        assert_eq!(sep.n09, 1);
    }

    #[test]
    fn rest_stops_a_sensor_that_rearmed_after_the_end_of_capture() {
        let mut sensor = PoseSensor::new();
        sensor.rearm = true;
        let mut lines: Vec<String> = Vec::new();
        let r = {
            let mut log = |s: &str| lines.push(s.to_string());
            let mut m = Mesa { s: &mut sensor, log: &mut log };
            m.rest_after_pose(SensorStop::EndCapture41, 20_000)
        };
        assert_eq!(r, Ok(()));
        assert_eq!(sensor.frames, vec![0x41, 0x30]);
        assert_eq!(sensor.state, 0x00);
    }

    #[test]
    fn serve_reads_the_notifications_of_the_idle_time_before_judging_the_lockstate() {
        // run 2026-12-20 03:37 : 0x0228 arrivé APRÈS la fin de l'init, resté dans la file du noyau → refus à tort
        let mut sep = PassSep::new(vec![Some(MATCH_UID)]);
        sep.lock = Some(0x0011);
        sep.idle_notes = vec![0x0228];
        let mut st = serve_new(sbio_gate::MATCH_PASSES_MAX);
        assert_eq!(req(&mut sep, &mut PoseSensor::new(), &mut st, None).0, Outcome::Match);
        // et dans l'autre sens : verrouillage bio arrivé pendant l'attente → locked, rien envoyé
        let mut sep = PassSep::new(vec![Some(MATCH_UID)]);
        sep.idle_notes = vec![0x0045];
        let mut sensor = PoseSensor::new();
        let mut st = serve_new(sbio_gate::MATCH_PASSES_MAX);
        assert_eq!(req(&mut sep, &mut sensor, &mut st, None).0, Outcome::Locked);
        assert!(sensor.frames.is_empty() && sep.sent.is_empty());
    }

    #[test]
    fn serve_refusal_counter_is_persistent_written_before_the_0x09_and_reset_grants_one_attempt() {
        let no = Some(sbio_gate::MATCH_NO_MATCH_UID);
        // compteur repris d'un boot précédent à 2 : un refus → 3 → locked (le reboot ne remet rien à zéro)
        let mut sep = PassSep::new(vec![no, no, Some(MATCH_UID)]);
        let (mut st, w) = serve_with(sbio_gate::MATCH_PASSES_MAX, Failures { refus: 2, grant: 0 });
        assert_eq!(req(&mut sep, &mut PoseSensor::new(), &mut st, None).0, Outcome::NoMatch);
        assert_eq!(*w.borrow(), vec![Failures { refus: 3, grant: 0 }]); // « en vol », puis rien : le refus est soldé
        assert_eq!(req(&mut sep, &mut PoseSensor::new(), &mut st, None).0, Outcome::Locked);
        assert_eq!(sep.n09, 1);
        // « nouveau boot » après reset-failures : UNE tentative ; refusée → 4 → plus rien, même avec un autre grant
        let (mut st, w) = serve_with(sbio_gate::MATCH_PASSES_MAX, Failures { refus: 3, grant: 1 });
        assert_eq!(req(&mut sep, &mut PoseSensor::new(), &mut st, None).0, Outcome::NoMatch);
        assert_eq!(*w.borrow(), vec![Failures { refus: 4, grant: 0 }]);
        assert_eq!(req(&mut sep, &mut PoseSensor::new(), &mut st, None).0, Outcome::Locked);
        let (mut st, _) = serve_with(sbio_gate::MATCH_PASSES_MAX, Failures { refus: 4, grant: 1 });
        let mut sensor = PoseSensor::new();
        assert_eq!(req(&mut sep, &mut sensor, &mut st, None).0, Outcome::Locked);
        assert!(sensor.frames.is_empty());
        assert_eq!(sep.n09, 2); // jamais de 5e refus
        // reset-failures puis match : compteur à zéro
        let (mut st, w) = serve_with(sbio_gate::MATCH_PASSES_MAX, Failures { refus: 3, grant: 1 });
        assert_eq!(req(&mut sep, &mut PoseSensor::new(), &mut st, None).0, Outcome::Match);
        assert_eq!(*w.borrow(), vec![Failures { refus: 4, grant: 0 }, Failures::default()]);
        // écriture « en vol » impossible : le 0x09 ne part pas (0x0b de clôture), rien compté, session close
        let mut sep = PassSep::new(vec![Some(MATCH_UID)]);
        let mut st = Serve::new(mac(), sbio_gate::MATCH_PASSES_MAX, Failures::default(), Box::new(|_| Err("disque".into())));
        assert_eq!(req(&mut sep, &mut PoseSensor::new(), &mut st, None).0, Outcome::Unavailable);
        assert_eq!(sep.sent, vec![0x23, 0x06, 0x65, 0x07, 0x28, 0x0b]);
        assert_eq!(sep.n09, 0);
        assert!(st.dead.is_some());
    }

    /// Tableau FIGÉ de `docs/sepd_serve.md` §refus : une ligne = un cas. (compteur avant = 1)
    #[test]
    fn serve_refusal_table_one_case_per_line() {
        let start = Failures { refus: 1, grant: 0 };
        // (cas, réglage, résultat attendu, compteur final, 0x09 envoyé)
        type Setup = fn(&mut PassSep, &mut PoseSensor) -> Option<u32>;
        let cases: Vec<(&str, Setup, Outcome, u32, bool)> = vec![
            // COMPTE +1
            ("verdict uid 0xffffffff", |_, _| None, Outcome::NoMatch, 2, true),
            ("0x09 parti, réponse vide (TAG 0xff / code 0x191)", |sep, _| { sep.verdicts = vec![None]; None }, Outcome::Unavailable, 2, true),
            ("0x09 parti, Halt / erreur pendant le 0x09", |sep, _| { sep.fatal_op = Some(0x09); None }, Outcome::Unavailable, 2, true),
            ("0x09 parti, uid hors cases (autre compte)", |sep, _| { sep.verdicts = vec![Some(0x1f6)]; None }, Outcome::Unavailable, 2, true),
            // NE COMPTE PAS
            ("timeout sans doigt", |_, sensor| { sensor.no_finger = true; None }, Outcome::Timeout, 1, false),
            ("image inexploitable au 0x07 → retry", |sep, _| { sep.img07 = vec![Some((2, 0, 0))]; None }, Outcome::Retry, 1, false),
            ("client parti avant le 0x09 (avant le 0x23)", |_, _| Some(1), Outcome::Timeout, 1, false),
            ("unavailable (lockState)", |sep, _| { sep.lock = Some(0x0011); None }, Outcome::Unavailable, 1, false),
            ("erreur avant le 0x09 (0x23 refusé)", |sep, _| { sep.refuse_23_at = Some(1); None }, Outcome::Unavailable, 1, false),
            ("erreur avant le 0x09 (Halt au 0x07)", |sep, _| { sep.fatal_op = Some(0x07); None }, Outcome::Unavailable, 1, false),
            // REMET À ZÉRO
            ("verdict uid 0x1f5", |sep, _| { sep.verdicts = vec![Some(MATCH_UID)]; None }, Outcome::Match, 0, true),
        ];
        for (what, setup, want, refus, sent09) in cases {
            let mut sep = PassSep::new(vec![Some(sbio_gate::MATCH_NO_MATCH_UID)]);
            let mut sensor = PoseSensor::new();
            let cancel = setup(&mut sep, &mut sensor);
            let (mut st, w) = serve_with(sbio_gate::MATCH_PASSES_MAX, start);
            let (o, _, _) = req(&mut sep, &mut sensor, &mut st, cancel);
            assert_eq!(o, want, "{what}");
            let last = w.borrow().last().copied().unwrap_or(start);
            assert_eq!(last.refus, refus, "{what}");
            assert_eq!(st.fail.refus, refus, "{what}");
            assert_eq!(sep.sent.contains(&0x09) || sep.n09 > 0 || sep.fatal_op == Some(0x09) && sep.sent.contains(&0x28), sent09, "{what}");
            // compteur « en vol » écrit AVANT le 0x09 dans tous les cas où il part (y compris le Halt pendant le 0x09)
            if sent09 {
                assert_eq!(w.borrow()[0], Failures { refus: 2, grant: 0 }, "{what}");
            } else {
                assert!(w.borrow().is_empty(), "{what}");
            }
        }
        // seuil : à 3, locked sans rien envoyer
        let mut sep = PassSep::new(vec![]);
        let (mut st, _) = serve_with(sbio_gate::MATCH_PASSES_MAX, Failures { refus: 3, grant: 0 });
        assert_eq!(req(&mut sep, &mut PoseSensor::new(), &mut st, None).0, Outcome::Locked);
        assert!(sep.sent.is_empty());
    }
}

#[cfg(test)]
mod j41_tests {
    use super::*;

    /// A Sep that plays the KERNEL side of J41: its own `J41Gate` (the authority) admits or refuses each command, then
    /// answers with scripted replies (0x07 usable / refused, 0x08 progress / complete, 0x09 verdict).
    struct GateSep {
        g: sbio_gate::J41Gate,
        lock: Option<u16>,
        img_ok: Vec<bool>,
        folds: Vec<Vec<u8>>,
        verdicts: Vec<u32>,
        sent: Vec<(u8, usize)>,
    }
    fn info(done: u16, progress: u16, complete: u32, uid: u32) -> Vec<u8> {
        let mut b = vec![0u8; sbio_gate::ENROLL_INFO_LEN];
        b[0..2].copy_from_slice(&done.to_le_bytes());
        b[4..6].copy_from_slice(&progress.to_le_bytes());
        b[sbio_gate::ENROLL_INFO_COMPLETE_OFF..sbio_gate::ENROLL_INFO_COMPLETE_OFF + 4].copy_from_slice(&complete.to_le_bytes());
        b[sbio_gate::ENROLL_INFO_UID_OFF..sbio_gate::ENROLL_INFO_UID_OFF + 4].copy_from_slice(&uid.to_le_bytes());
        b
    }
    impl Sep for GateSep {
        fn cmd(&mut self, op: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
            self.cmd_x(op, payload).map_err(|e| format!("{e:?}"))
        }
        fn cmd_x(&mut self, op: u8, payload: &[u8]) -> Result<Vec<u8>, CmdErr> {
            if let Err(e) = self.g.admit(op, payload, self.lock) {
                return Err(if op == sbio_gate::OP_ASYNC_CAPTURE { CmdErr::NotSent(format!("{e:?}")) } else { CmdErr::Fatal(format!("Halted : {e:?}")) });
            }
            self.sent.push((op, payload.len()));
            let r = match op {
                sbio_gate::OP_IMG_RESULT => {
                    let mut b = vec![0u8; sbio_gate::IMG_RESULT_LEN];
                    if self.img_ok.remove(0) {
                        b[6] = 1;
                        b[7] = 1;
                    } else {
                        b[2] = 2;
                    }
                    b
                }
                sbio_gate::OP_HANDLE_ENROLL => self.folds.remove(0),
                sbio_gate::OP_HANDLE_MATCH => {
                    let uid = self.verdicts.remove(0);
                    let mut b = vec![0u8; sbio_gate::MATCH_INFO_LEN];
                    b[..4].copy_from_slice(&uid.to_le_bytes());
                    if uid != sbio_gate::MATCH_NO_MATCH_UID {
                        b[4] = 1;
                    }
                    b
                }
                sbio_gate::OP_MATCH_POLICY => vec![5, 5],
                _ => Vec::new(),
            };
            self.g.on_reply(op, &r);
            Ok(r)
        }
    }
    fn gate_sep() -> GateSep {
        GateSep { g: sbio_gate::J41Gate::new(1000), lock: Some(0x0208), img_ok: Vec::new(), folds: Vec::new(), verdicts: Vec::new(), sent: Vec::new() }
    }

    #[test]
    fn j41_enroll_then_match_frames_pass_the_kernel_gate() {
        let mut sep = gate_sep();
        sep.img_ok = vec![true, false, true, true, true, false];
        sep.folds = vec![info(0, 0x3d, 0, 0), info(1, 0xff, 1, 1000)];
        sep.verdicts = vec![1000, sbio_gate::MATCH_NO_MATCH_UID];
        let mut g = sbio_gate::J41Gate::new(1000);
        let image = vec![0x80u8; sbio_gate::MATCH_IMAGE_TOTAL];
        let mut log = |_: &str| {};
        assert!(j41_capture(&mut sep, &mut log, &mut g, &image, 1).unwrap().contains("INTÉGRÉE n°1"));
        assert!(j41_capture(&mut sep, &mut log, &mut g, &image, 2).unwrap().contains("REFUSÉE"));
        assert!(j41_capture(&mut sep, &mut log, &mut g, &image, 3).unwrap().contains("COMPLET"));
        assert!(g.enrolled && g == sep.g);
        assert!(j41_match_pass(&mut sep, &mut log, &mut g, &image, 0x101).unwrap().unwrap().contains("MATCH uid 1000"));
        assert!(j41_match_pass(&mut sep, &mut log, &mut g, &image, 0x102).unwrap().unwrap().contains("REFUS"));
        assert!(j41_match_pass(&mut sep, &mut log, &mut g, &image, 0x103).unwrap().unwrap().contains("refusée"));
        assert_eq!((g.passes, g.matches, g.refus), (3, 1, 1));
        assert_eq!(g, sep.g);
        let ops: Vec<u8> = sep.sent.iter().map(|x| x.0).collect();
        assert_eq!(
            ops,
            vec![
                0x23, 0x06, 0x65, 0x07, 0x28, 0x08, 0x22, // capture 1
                0x23, 0x06, 0x65, 0x07, 0x28, 0x22, // capture 2 (refusée)
                0x23, 0x06, 0x65, 0x07, 0x28, 0x08, 0x22, // capture 3 (complete)
                0x23, 0x06, 0x65, 0x07, 0x28, 0x09, 0x1f, 0x22, // passe 1
                0x23, 0x06, 0x65, 0x07, 0x28, 0x09, 0x1f, 0x22, // passe 2
                0x23, 0x06, 0x65, 0x07, 0x22, // passe 3 (image refusée)
            ]
        );
        // jamais de sauvegarde ni d'extend-enroll
        assert!(!ops.iter().any(|o| [0x27, 0x6c, 0x37, 0x54, 0x70, 0x71, 0x6d].contains(o)));
    }

    #[test]
    fn j41_kernel_refusals() {
        // lockState uid 1000 absent : le 0x23 du match n'est pas envoyé (NotSent), pas d'arrêt fatal
        let mut sep = gate_sep();
        sep.img_ok = vec![true];
        sep.folds = vec![info(1, 0xff, 1, 1000)];
        sep.lock = None;
        let mut g = sbio_gate::J41Gate::new(1000);
        let image = vec![0u8; sbio_gate::MATCH_IMAGE_TOTAL];
        let mut log = |_: &str| {};
        j41_capture(&mut sep, &mut log, &mut g, &image, 1).unwrap();
        assert_eq!(j41_match_pass(&mut sep, &mut log, &mut g, &image, 0x101).unwrap(), None);
        assert_eq!(g.passes, 0);
        // 0x08 complet pour un autre uid : arrêt, seul le 0x0b reste
        let mut sep = gate_sep();
        sep.img_ok = vec![true];
        sep.folds = vec![info(1, 0xff, 1, 501)];
        let mut g = sbio_gate::J41Gate::new(1000);
        assert!(j41_capture(&mut sep, &mut log, &mut g, &image, 1).is_err());
        assert_eq!(g.phase, sbio_gate::J41Phase::Closing);
        assert!(j41_cmd(&mut sep, &mut log, &mut g, sbio_gate::OP_CANCEL, &[]).is_ok());
        assert_eq!(sep.g.phase, sbio_gate::J41Phase::Closed);
        // une image tronquée est refusée localement, rien n'est envoyé
        let mut sep = gate_sep();
        let mut g = sbio_gate::J41Gate::new(1000);
        assert!(j41_capture(&mut sep, &mut log, &mut g, &image[..0x100], 1).is_err());
        assert_eq!(sep.sent.iter().map(|x| x.0).collect::<Vec<_>>(), vec![0x23, 0x06]);
    }
}

#[cfg(test)]
mod j42a_tests {
    use super::*;

    /// SEP synthétique de la finalisation : réponses de forme VU (aucun octet capturé), journal des envois et des écritures.
    struct FinSep {
        sent: Vec<u8>,
        events: Vec<String>,
        fail_persist: bool,
        hrlb_len: usize,
    }
    fn ltfc(uid: u32, n: usize) -> Vec<u8> {
        let mut b = vec![0x5au8; n];
        b[..4].copy_from_slice(&sbio_gate::CATACOMB_MAGIC);
        b[4..8].copy_from_slice(&0x0au32.to_le_bytes());
        b[8..12].copy_from_slice(&uid.to_le_bytes());
        b
    }
    impl Sep for FinSep {
        fn cmd(&mut self, op: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
            self.sent.push(op);
            self.events.push(format!("send {op:#04x}"));
            Ok(match (op, payload.first()) {
                (sbio_gate::OP_PREPARE_SAVE_CATACOMB, Some(0xff)) => ltfc(sbio_gate::CATACOMB_UID_NONE, 0x11c),
                (sbio_gate::OP_PREPARE_SAVE_CATACOMB, _) => ltfc(1000, 0x2cb4),
                (sbio_gate::OP_SAVE_BIOLOCKOUT, _) => {
                    let mut h = vec![0x77u8; self.hrlb_len];
                    h[..4].copy_from_slice(&sbio_gate::BIOLOCKOUT_MAGIC);
                    h[4..8].copy_from_slice(&1u32.to_le_bytes());
                    h
                }
                (sbio_gate::OP_CANCEL, _) | (sbio_gate::OP_BGOPS_ENABLE, _) | (sbio_gate::OP_CATACOMB_SAVED, _) => Vec::new(),
                _ => vec![1; 0x10],
            })
        }
        fn keep_biolockout(&mut self, rec: &[u8]) -> Result<String, String> {
            self.events.push(format!("hrlb {}", rec.len()));
            Ok("store".into())
        }
        fn persist_enroll(&mut self, name: &str, data: &[u8]) -> Result<String, String> {
            if self.fail_persist {
                return Err("disque".into());
            }
            self.events.push(format!("persist {name} {}", data.len()));
            Ok(name.into())
        }
    }
    fn finalizing() -> sbio_gate::J41Gate {
        let mut g = sbio_gate::J41Gate::new_j42a(1000);
        g.enrolled = true;
        g.phase = sbio_gate::J41Phase::Finalize;
        g.tid = [0xa5; sbio_gate::TEMPLATE_ID_LEN]; // id de gabarit d'EXEMPLE
        g
    }

    #[test]
    fn j42a_files_are_written_before_their_0x37_and_nothing_secret_is_logged() {
        let mut sep = FinSep { sent: Vec::new(), events: Vec::new(), fail_persist: false, hrlb_len: sbio_gate::BIOLOCKOUT_LEN };
        let mut g = finalizing();
        let mut log = Vec::new();
        let r = j42a_finalize(&mut sep, &mut |l| log.push(l.to_string()), &mut g);
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(sep.sent, [0x2b, 0x39, 0x22, 0x54, 0x6b, 0x79, 0x6c, 0x37, 0x33, 0x36, 0x6c, 0x37, 0x70]);
        let pos = |e: &str| sep.events.iter().position(|x| x == e).unwrap_or_else(|| panic!("{e} absent : {:?}", sep.events));
        let sends37: Vec<usize> = sep.events.iter().enumerate().filter(|(_, e)| *e == "send 0x37").map(|(i, _)| i).collect();
        assert!(pos("persist catacomb_uid_1000.bin 11444") < sends37[0]);
        assert!(pos("persist catacomb_uid_none.bin 284") < sends37[1] && sends37[0] < pos("persist catacomb_uid_none.bin 284"));
        assert!(pos("hrlb 105") > sends37[1]);
        assert!(g.exported_user && g.exported_system && g.phase == sbio_gate::J41Phase::Closing);
        let all = log.join("\n");
        assert!(!all.contains("5a5a") && !all.contains("a5a5") && !all.contains("7777"), "{all}");
    }

    #[test]
    fn j42a_keeps_the_0x7e_hrlb_of_a_native_enrolment() {
        // J42a run n°2 (2026-12-21) : le SEP 13.5 a rendu un HRLB de 0x7e o après l'enrôlement natif ; il doit être gardé.
        let mut sep = FinSep { sent: Vec::new(), events: Vec::new(), fail_persist: false, hrlb_len: sbio_gate::BIOLOCKOUT_LEN_ENROLLED };
        let mut g = finalizing();
        let r = j42a_finalize(&mut sep, &mut |_| {}, &mut g);
        assert!(r.is_ok(), "{r:?}");
        assert!(sep.events.iter().any(|e| e == "hrlb 126"), "{:?}", sep.events);
        // Toute autre longueur : HRLB NON gardé, finalisation non complète (pas de MANIFEST côté sepd).
        for len in [0x68, 0x6a, 0x7d, 0x7f] {
            let mut sep = FinSep { sent: Vec::new(), events: Vec::new(), fail_persist: false, hrlb_len: len };
            let mut g = finalizing();
            let e = j42a_finalize(&mut sep, &mut |_| {}, &mut g).unwrap_err();
            assert!(e.contains("NON gardé"), "{len:#x} {e}");
            assert!(!sep.events.iter().any(|x| x.starts_with("hrlb ")), "{len:#x}");
        }
    }

    #[test]
    fn j42a_persist_failure_stops_before_the_0x37() {
        let mut sep = FinSep { sent: Vec::new(), events: Vec::new(), fail_persist: true, hrlb_len: sbio_gate::BIOLOCKOUT_LEN };
        let mut g = finalizing();
        let r = j42a_finalize(&mut sep, &mut |_| {}, &mut g);
        assert!(r.unwrap_err().contains("0x37 NON envoyé"));
        assert_eq!(sep.sent, [0x2b, 0x39, 0x22, 0x54, 0x6b, 0x79, 0x6c], "aucun 0x37 après un échec d'écriture");
        // pas en finalisation : rien n'est envoyé
        let mut sep = FinSep { sent: Vec::new(), events: Vec::new(), fail_persist: false, hrlb_len: sbio_gate::BIOLOCKOUT_LEN };
        let mut g = sbio_gate::J41Gate::new_j42a(1000);
        assert!(j42a_finalize(&mut sep, &mut |_| {}, &mut g).is_err() && sep.sent.is_empty());
    }
}
