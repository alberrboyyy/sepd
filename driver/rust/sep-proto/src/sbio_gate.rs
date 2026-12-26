//! Gate of the sbio relay (EP 0x08) and record format of `/dev/sep_sbio`. No allocation, no `std`: this file is
//! also included as is by the kernel module (`kmod/sep_native.rs`), which checks every command userspace submits
//! (opcode, ORDER, exact payload length, fixed payloads) and every fragment the SEP returns BEFORE acting on it. The
//! relay daemon (`driver/rust/sbiod`) builds its commands with the same constants, so both sides agree by construction.
//!
//! Protocol (`docs/sbio_session.md`, `docs/sbio_keyexchange.md`, `docs/j5_params_protocol.md`; 0x17..0x5f
//! hardware-proven under m1n1 by `pending/sep_native_sbio3.sh` .. `sep_native_sbio11.sh` and natively by J5 v2;
//! 0x5d..0x63 natively by J5c (n=1); 2nd pass 0x19..0x63 ×2 = macOS captures only, c12 seq 345-382, identical sizes in
//! 9/9 boots, `docs/j5_params_protocol.md` §8):
//! - command: buffer A8 = gt_packet `OolHeader { valid 1, total = len, offset 0, TYPE = op, len }` + payload, zero
//!   padded; then `> EP 0x08 TAG 0xfc TYPE op PARAM 0 DATA 0`. The c12 templates `000303..000343_08_A.bin` are exactly
//!   this (checked by `sbiod/tests/replay.rs`), so the kernel builds the packet from (op, payload), no template.
//! - reply: `< TAG 0xfc TYPE op`, B8 = gt_packet of the reply (first fragment). If `offset + len < total`, the AP asks
//!   for the next fragment with `> TAG 0xfe TYPE op DATA nfd << 16` (A8 unchanged) and the SEP answers `< TAG 0xfd`
//!   (DATA = (nfd + 1) << 16): c12 seq 313-316 and sbio6/7/11 (0x5f, 22158 bytes in 2 fragments).
//! - AP -> SEP fragmentation, ONLY for the step marked `frag_in` (0x5b, calibration, 0xfc99 bytes): A8 = fragment k
//!   (`OolHeader { 1, total, offset = k * 0x3fe4, 0x5b, len }`), `> fc DATA 0` for k = 0, then after each `< fe DATA
//!   (k - 1) << 16` from the SEP, `> fd DATA k << 16`; the SEP closes with `< fc DATA 0` (empty reply). c12 L388-402,
//!   same words in 23/23 captures. Every other payload is <= 64 bytes, in one chunk.
use crate::crc::crc32;
use crate::gt::{OolHeader, OOL_HDR, OOL_MAX_CHUNK};
use crate::{Error, Result};

pub const EP_SBIO: u8 = 0x08;
pub const OP_HELLO: u8 = 0x73;
/// Size of A8 and B8 (as macOS and the m1n1 harness).
pub const SBIO_OOL_SIZE: usize = 0x4000;
/// Largest reassembled reply accepted (0x5f: 0x568e in c12/sbio6-11, 0x70ce in another macOS boot, sensor_hw.md).
pub const MAX_REPLY: usize = 0x10000;
/// Largest number of SEP -> AP fragments of one reply (MAX_FRAGS of the proven scripts is 16; 0x10000 needs 5).
pub const MAX_FRAGS: usize = 8;
/// Largest single-chunk command payload: 0x40 for the init relay, 0x44 for the ONE 0x03 of E-ENROLL-START (68-byte
/// `enroll_indata_v2_t`, `docs/sbio_enroll.md` §4), 0x97 for the ÉTAPE-2 match `0x06` probe (token-less
/// `_lastImageProcessingParams`, `MATCH_PARAMS_LEN`). Every step still has its EXACT length checked by `check_cmd` /
/// `check_match`, so a larger bound here never loosens a per-step check — it only sizes the single-chunk buffer.
pub const MAX_CMD: usize = MATCH_PARAMS_LEN;
/// Calibration blob of 0x5b (c12 `000335/337/339/341_08_A.bin`, identical in 9/9 boots with OOL): length, CRC-32
/// (checked by the kernel), first bytes. Its sha256 (`d5a6117d…ddda`) is checked by sbiod.
pub const CALIB_LEN: usize = 0xfc99;
pub const CALIB_CRC32: u32 = 0x6f98_a221;
pub const CALIB_HEAD: [u8; 8] = [0x03, 0x00, 0x00, 0x00, 0x30, 0x82, 0xfc, 0x91];
/// Fragments of the calibration (0x3fe4 × 3 + 0x3ced, c12).
pub const CALIB_FRAGS: usize = CALIB_LEN.div_ceil(OOL_MAX_CHUNK);
/// Largest command payload of any kind (the calibration).
pub const MAX_CMD_IN: usize = CALIB_LEN;

/// One relayed step: opcode, exact payload length the AP sends (and its bytes when they are fixed), bounds of the
/// reply total the SEP returns, and whether the command goes AP -> SEP in fragments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    pub op: u8,
    pub name: &'static str,
    pub cmd_len: usize,
    /// Exact payload (constant in every capture), None = opaque (relayed).
    pub cmd_fixed: Option<&'static [u8]>,
    /// AP -> SEP fragmentation (only 0x5b).
    pub frag_in: bool,
    pub reply_min: usize,
    pub reply_max: usize,
}

const fn step(op: u8, name: &'static str, cmd_len: usize, cmd_fixed: Option<&'static [u8]>, reply: (usize, usize)) -> Step {
    Step { op, name, cmd_len, cmd_fixed, frag_in: false, reply_min: reply.0, reply_max: reply.1 }
}

/// Exact total of the 2nd-pass patch (0x5f after 0x19): 0x70ce in 9/9 boots with OOL (c12 seq 358/360) and in the
/// 4 SPI captures C17-C20 (one 0x70ce transfer each).
pub const PATCH2_LEN: usize = 0x70ce;

/// The whitelist, IN ORDER (c12 seq 303-382 = 1st pass, 0x19, 2nd pass of the macOS init = `daemon::INIT_SEQUENCE
/// [1..35]`). Each step is admitted once, at its own position, after the 0x73 hello (done by the kernel itself), up to
/// the limit chosen at load time (`limit`): an opcode of the 2nd pass is only admitted at its place in the 2nd pass,
/// never as a free repetition. Nothing after the 2nd 0x63 of the 2nd pass (no 0x7c / 0x6b / 0x79 / 0x6d, no 0x6c,
/// nothing about enrolment or match).
pub const RELAY_SEQUENCE: [Step; 34] = [
    // prepareSession: sensor serial (16 bytes, identity frame [9..25]) -> empty ack.
    step(0x17, "prepareSession", 0x10, None, (0, 0)),
    // performKeyExchange (sessionType = 1, `01 00 00 00`) -> 40 opaque bytes for SPI frame 0x72.
    step(0x15, "keyExchange", 4, Some(&[1, 0, 0, 0]), (0x28, 0x28)),
    // 40 bytes of the sensor reply -> empty ack.
    step(0x16, "keyExchange2", 0x28, None, (0, 0)),
    // initializeSequenceCounter (empty) -> 64 opaque bytes for SPI frame 0x73.
    step(0x42, "initSeqCounter", 0, None, (0x40, 0x40)),
    // 64 bytes of the sensor reply -> empty ack.
    step(0x18, "seqCounter2", 0x40, None, (0, 0)),
    // LoadPatch (`02 00`) -> patch block (fragmented), pushed raw to the sensor after prelude 0x60.
    step(0x5f, "loadPatch", 2, Some(&[2, 0]), (2, MAX_REPLY)),
    // --- after the patch (LIMIT_PARAMS), docs/j5_params_protocol.md §1 ---
    // applySensorParams (`00 00 00 00`) -> 55 opaque bytes for SPI frame 0x55 (+ CRC16), status only.
    step(0x5d, "sensorParams5d", 4, Some(&[0, 0, 0, 0]), (0x37, 0x37)),
    step(0x5c, "sensorParams5c", 4, Some(&[0, 0, 0, 0]), (0x37, 0x37)),
    // applySensorParams 0x6a: empty -> empty in the 1st pass (9/9), no SPI. Anything else is refused.
    step(0x6a, "sensorParams6a", 0, Some(&[]), (0, 0)),
    // module serial: empty -> 64 opaque bytes for SPI frame 0x55; the 0x75 answer (64 bytes @ 9) -> 0x32 -> 18 bytes.
    step(0x31, "moduleSerial", 0, Some(&[]), (0x40, 0x40)),
    step(0x32, "moduleSerial2", 0x40, None, (0x12, 0x12)),
    // end of loadPatch (empty -> empty), cacheMatchPolicy (empty -> 2 bytes): SEP only.
    step(0x01, "patchDone", 0, Some(&[]), (0, 0)),
    step(0x1f, "matchPolicy", 0, Some(&[]), (2, 2)),
    step(0x31, "moduleSerial", 0, Some(&[]), (0x40, 0x40)),
    step(0x32, "moduleSerial2", 0x40, None, (0x12, 0x12)),
    // --- calibration (LIMIT_CALIB) ---
    // setCalibrationData: the captured blob, AP -> SEP in 4 fragments -> empty reply. SEP only.
    Step { op: 0x5b, name: "setCalibration", cmd_len: CALIB_LEN, cmd_fixed: None, frag_in: true, reply_min: 0, reply_max: 0 },
    // getCalibrationDataInfo: empty -> 28 bytes. Last step of the 1st pass.
    step(0x63, "calibrationInfo", 0, Some(&[]), (0x1c, 0x1c)),
    // --- 2nd pass (LIMIT_PASS2), docs/j5_params_protocol.md §8; c12 seq 345-382, 9/9 boots ---
    // HandleReset: empty -> empty. macOS sends it after powering the sensor off and on (C17-C20).
    step(0x19, "handleReset", 0, Some(&[]), (0, 0)),
    step(0x17, "prepareSession", 0x10, None, (0, 0)),
    step(0x15, "keyExchange", 4, Some(&[1, 0, 0, 0]), (0x28, 0x28)),
    step(0x16, "keyExchange2", 0x28, None, (0, 0)),
    step(0x42, "initSeqCounter", 0, None, (0x40, 0x40)),
    step(0x18, "seqCounter2", 0x40, None, (0, 0)),
    // 2nd patch: 0x70ce bytes exactly (2 fragments 0x3fe4 + 0x30ea).
    step(0x5f, "loadPatch", 2, Some(&[2, 0]), (PATCH2_LEN, PATCH2_LEN)),
    step(0x5d, "sensorParams5d", 4, Some(&[0, 0, 0, 0]), (0x37, 0x37)),
    step(0x5c, "sensorParams5c", 4, Some(&[0, 0, 0, 0]), (0x37, 0x37)),
    // 2nd pass: 0x6a now returns 68 bytes (SPI frame 0x55 of 0x4d), and 0x6f (77 bytes, frame of 0x56) follows.
    step(0x6a, "sensorParams6a", 0, Some(&[]), (0x44, 0x44)),
    step(0x6f, "sensorParams6f", 0, Some(&[]), (0x4d, 0x4d)),
    // ONE module serial pair in the 2nd pass.
    step(0x31, "moduleSerial", 0, Some(&[]), (0x40, 0x40)),
    step(0x32, "moduleSerial2", 0x40, None, (0x12, 0x12)),
    step(0x01, "patchDone", 0, Some(&[]), (0, 0)),
    step(0x1f, "matchPolicy", 0, Some(&[]), (2, 2)),
    // No 0x5b in the 2nd pass; 0x63 twice in a row (same 28 bytes both times). Last step.
    step(0x63, "calibrationInfo", 0, Some(&[]), (0x1c, 0x1c)),
    step(0x63, "calibrationInfo", 0, Some(&[]), (0x1c, 0x1c)),
];

/// Number of steps admitted for each level of the kernel parameter `allow_sbio_params`.
pub const LIMIT_PATCH: usize = 6;
pub const LIMIT_PARAMS: usize = 15;
pub const LIMIT_CALIB: usize = 17;
pub const LIMIT_PASS2: usize = 34;

// --- E-ENROLL-START (J6a, kernel parameter allow_sbio_bio=1), docs/j6_enroll_match_protocol.md §6 ----------------
/// commandStartEnroll (`source: kext`, `docs/sbio_enroll.md` §4: `sepTransact(0x03, enroll_indata_v2_t, 0x44, out 0)`).
pub const OP_ENROLL_START: u8 = 0x03;
/// sizeof(enroll_indata_v2_t) = 0x44 (VU kext: `inLen = 0x44`).
pub const ENROLL_INDATA_LEN: usize = 0x44;
/// The `enroll_indata_v2_t` sent: 68 ZERO bytes. Its content is NOT known (no capture of an enrolment exists, the
/// producer biometrickitd is not reversed). VU kext: the kext reads the first u32 and keeps its bit 0 as a flag, and
/// forwards the 68 bytes unchanged; no default value, no template, no other field read. All-zero = no field set,
/// no invented value (the earlier `u32[0] = 1` proposal guessed the meaning of that bit: dropped). HYPOTHESIS that the
/// SEP answers a zero struct at all.
pub const ENROLL_INDATA_MIN: [u8; ENROLL_INDATA_LEN] = [0; ENROLL_INDATA_LEN];

// --- J21 native enrollment: FAITHFUL enroll_indata_v2_t (allow_sks=13) --------------------------------------------
// VU capture 2026-12-06 `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll/sep.log.ool/003329_08_A.bin`, the
// enroll_indata starts at file +0x1c (after the gt_packet header), 68 bytes:
//   +0x00 u32 usingAuthToken = 0 ; +0x04 u32 uid ; +0x08 u32 0 ; +0x0c u32 tokenLength = 0x10 ;
//   +0x10 16-byte credential/token ; +0x20..0x44 zero.
// uid and the 16-byte token are AP-CHOSEN (free, acm_token.md §18: the token is the AP credential, NOT a SEP-minted
// handle). For J21 the token = OUR nonce, the SAME 16 bytes we pass to verify_secret (0x21). Nothing is invented.
pub const ENROLL_UID_OFF: usize = 0x04;
pub const ENROLL_TOKLEN_OFF: usize = 0x0c;
pub const ENROLL_TOKEN_OFF: usize = 0x10;
pub const ENROLL_TOKEN_LEN: usize = 16;

/// Builds a faithful `enroll_indata_v2_t` (0x44 bytes) for J21: `uid` and the 16-byte `token` are the caller's own
/// values; every other field matches the VU capture (usingAuthToken 0, tokenLength 0x10, tail zero).
pub fn build_enroll_indata(uid: u32, token: &[u8]) -> Result<[u8; ENROLL_INDATA_LEN]> {
    if token.len() != ENROLL_TOKEN_LEN {
        return Err(Error::Unexpected("enroll_indata token length (want 16)"));
    }
    let mut b = [0u8; ENROLL_INDATA_LEN];
    b[ENROLL_UID_OFF..ENROLL_UID_OFF + 4].copy_from_slice(&uid.to_le_bytes());
    b[ENROLL_TOKLEN_OFF..ENROLL_TOKLEN_OFF + 4].copy_from_slice(&(ENROLL_TOKEN_LEN as u32).to_le_bytes());
    b[ENROLL_TOKEN_OFF..ENROLL_TOKEN_OFF + ENROLL_TOKEN_LEN].copy_from_slice(token);
    Ok(b)
}

/// Kernel gate on a J21 enroll_indata (allow_sks=13, EP 0x08 0x03): exact 0x44 length, usingAuthToken (+0x00) = 0,
/// word (+0x08) = 0, tokenLength (+0x0c) = 0x10, tail (+0x20..) = 0. uid (+0x04) and the 16-byte token (+0x10) are
/// FREE (AP-chosen, §18). The token MUST equal the one posted to verify_secret — the kernel passes it in and checks.
pub fn check_enroll_indata(b: &[u8], want_uid: u32, want_token: &[u8]) -> Result<()> {
    if b.len() != ENROLL_INDATA_LEN {
        return Err(Error::Unexpected("enroll_indata length != 0x44"));
    }
    let le = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    if le(0x00) != 0 {
        return Err(Error::Unexpected("enroll_indata usingAuthToken (+0x00) != 0"));
    }
    if le(0x08) != 0 {
        return Err(Error::Unexpected("enroll_indata +0x08 != 0"));
    }
    if le(ENROLL_UID_OFF) != want_uid {
        return Err(Error::Unexpected("enroll_indata uid (+0x04) != expected"));
    }
    if le(ENROLL_TOKLEN_OFF) != ENROLL_TOKEN_LEN as u32 {
        return Err(Error::Unexpected("enroll_indata tokenLength (+0x0c) != 0x10"));
    }
    if want_token.len() != ENROLL_TOKEN_LEN || b[ENROLL_TOKEN_OFF..ENROLL_TOKEN_OFF + ENROLL_TOKEN_LEN] != *want_token {
        return Err(Error::Unexpected("enroll_indata token (+0x10) != the verify_secret credential"));
    }
    if b[ENROLL_TOKEN_OFF + ENROLL_TOKEN_LEN..].iter().any(|&x| x != 0) {
        return Err(Error::Unexpected("enroll_indata tail (+0x20..) != 0"));
    }
    Ok(())
}

// --- J26 native enroll AUTHORISATION probe (bio level 2) ---------------------------------------------------------
// Goal (`docs/native_enroll_sensor.md` §5 item (a), §4.3): emit ONE 0x03 commandStartEnroll natively, with a FAITHFUL
// `enroll_indata_v2_t` (structure VU in the 2026-12-06 capture `003329_08_A.bin`: usingAuthToken 0, tokenLength 0x10,
// 16-byte CredentialSet @+0x10), and READ the SEP's immediate reply (ack 0xfc = enters enroll / error 0xff + code),
// WITHOUT a finger. We do NOT have a real ACM CredentialSet, so the 16 bytes @+0x10 are a clearly-marked PROBE value
// (NOT a secret): we WANT to SEE the refusal, not to succeed. The uid @+0x04 is the caller's own account uid (FREE).
//
// Every field of this frame is byte-exact VU in 003329_08_A.bin — NOTHING is DÉDUIT. Per `docs/native_credentialset.md`
// (verdict B) the 16-byte CredentialSet is 100% AP-fabricable: on the 0x03 wire it is 16 RAW opaque bytes (NOT a TLV /
// handle / MAC / DER), no SEP key signs it on an AP-readable path and the keystore imposes no format — so our probe value
// is legitimate IN FORM. Consequence (important for reading the verdict): a 0xff refusal is a POLICY refusal (the SEP
// wants an ACM/verify_secret state), NOT a FORM refusal — there is no DÉDUIT length/field that could masquerade as one
// (contrast the J24 0x8c/0x90 length lesson).
/// 16-byte PROBE CredentialSet (NOT a real credential, NOT a secret — an authorisation probe). ASCII "J26-PROBE-NOTACM"
/// so it is unmistakable in any trace. A real enrol would carry the ACM/LocalAuthentication CredentialSet instead.
pub const ENROLL_PROBE_CRED: [u8; ENROLL_TOKEN_LEN] = *b"J26-PROBE-NOTACM";

/// Builds the J26 faithful `enroll_indata_v2_t` probe (0x44 bytes): the caller's `uid` @+0x04 and the marked PROBE
/// credential @+0x10; every other field matches the VU capture (usingAuthToken 0, tokenLength 0x10, tail zero).
pub fn build_enroll_probe(uid: u32) -> [u8; ENROLL_INDATA_LEN] {
    // ENROLL_PROBE_CRED has the right length by construction, so build_enroll_indata cannot fail here.
    build_enroll_indata(uid, &ENROLL_PROBE_CRED).unwrap_or([0u8; ENROLL_INDATA_LEN])
}

/// Kernel gate on a J26 enroll_indata (bio level 2): exact 0x44 length, usingAuthToken (+0x00) = 0, word (+0x08) = 0,
/// tokenLength (+0x0c) = 0x10, the 16-byte credential (+0x10) = the marked `ENROLL_PROBE_CRED`, tail (+0x20..) = 0. The
/// uid (+0x04) is FREE (the caller's account). Guarantees the frame carries ONLY our probe value, never a real secret.
pub fn check_enroll_probe(b: &[u8]) -> Result<()> {
    if b.len() != ENROLL_INDATA_LEN {
        return Err(Error::Unexpected("enroll probe: length != 0x44"));
    }
    let le = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    if le(0x00) != 0 {
        return Err(Error::Unexpected("enroll probe: usingAuthToken (+0x00) != 0"));
    }
    if le(0x08) != 0 {
        return Err(Error::Unexpected("enroll probe: +0x08 != 0"));
    }
    if le(ENROLL_TOKLEN_OFF) != ENROLL_TOKEN_LEN as u32 {
        return Err(Error::Unexpected("enroll probe: tokenLength (+0x0c) != 0x10"));
    }
    if b[ENROLL_TOKEN_OFF..ENROLL_TOKEN_OFF + ENROLL_TOKEN_LEN] != ENROLL_PROBE_CRED {
        return Err(Error::Unexpected("enroll probe: credential (+0x10) != the marked PROBE value"));
    }
    if b[ENROLL_TOKEN_OFF + ENROLL_TOKEN_LEN..].iter().any(|&x| x != 0) {
        return Err(Error::Unexpected("enroll probe: tail (+0x20..) != 0"));
    }
    Ok(())
}

/// The J26 bio step (bio level 2): the faithful 0x03, admitted once right after the 2nd pass. `cmd_fixed = None`
/// because the uid @+0x04 is free; `check_enroll_probe` pins everything else (structure + the marked probe credential).
pub static ENROLL_PROBE: Step = Step {
    op: OP_ENROLL_START,
    name: "startEnrollProbe",
    cmd_len: ENROLL_INDATA_LEN,
    cmd_fixed: None,
    frag_in: false,
    reply_min: 0,
    reply_max: 0,
};

/// Classification of the SEP's immediate reply to the 0x03, by the GT type byte of the mailbox word
/// (`docs/biometrickit_protocol.md` §c): 0xfc = the SEP accepts entering enroll mode; 0xff = GT error, the u32 code is
/// at OOL +0x10 (`gt::GT_ERR_CODE_OFF`); anything else is non-conforming.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollReply {
    /// TAG 0xfc: the SEP enters enroll mode (0x03 ACCEPTED).
    Ack,
    /// TAG 0xff: GT error (0x03 REFUSED), with the u32 code read at OOL +0x10.
    Error(u32),
    /// Neither 0xfc nor 0xff.
    NonConforming(u8),
}

/// Decodes the 0x03 reply: `tag` = the GT type byte of the mailbox word, `b8` = the B8 snapshot (gt header included).
pub fn decode_enroll_reply(tag: u8, b8: &[u8]) -> EnrollReply {
    match tag {
        crate::gt::TAG_FC => EnrollReply::Ack,
        crate::gt::TAG_FF => {
            let o = crate::gt::GT_ERR_CODE_OFF;
            let code = b8
                .get(o..o + 4)
                .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
                .unwrap_or(0);
            EnrollReply::Error(code)
        }
        other => EnrollReply::NonConforming(other),
    }
}

/// The one bio step: admitted once, right after the last step of the 2nd pass (`LIMIT_PASS2`), only at bio level 1.
/// Reply bounds (0, 0) = what the kext expects (out 0); the kernel never checks them for this step: whatever the SEP
/// answers is captured raw (B8 snapshot), nothing is ever asked or answered after it.
pub static ENROLL_START: Step = Step {
    op: OP_ENROLL_START,
    name: "startEnroll",
    cmd_len: ENROLL_INDATA_LEN,
    cmd_fixed: Some(&ENROLL_INDATA_MIN),
    frag_in: false,
    reply_min: 0,
    reply_max: 0,
};
// --- J36 enroll GATE (bio level 3, kernel allow_sks=27), docs/native_enroll_gate_j36.md ----------------------------
// macOS (trace 20261206-012002, VU by byte equality, values never printed): the 16 bytes of the 0x03 CredentialSet
// (003329_08_A.bin +0x2c) are the SAME 16 bytes as blob#2 of the verify_secret 0x8c that precedes it (003319_12_A.bin
// +0x74, PARAM 0), and the 0x03 userID (502) is the uid of the keybag that verify_secret targets (neg_uid -502). The
// credential appears in NO SEP->AP buffer of EP 0x08/0x12 (it is an AP input, acm_token.md §7.2/§8.1). J36 replays that
// coupling on OUR keybag: uid 1000 and a pinned 16-byte TEST credential, the same in verify_secret and in the 0x03.
/// uid of the J36 native keybag (neg_uid 0xfffffc18), = the 0x03 userID.
pub const J36_ENROLL_UID: u32 = 1000;
/// 16-byte TEST CredentialSet of J36 (NOT a secret, NOT an ACM credential): AP-chosen, as macOS's is. The kernel pins it
/// in BOTH the verify_secret 0x8c blob#2 and the 0x03 +0x10.
pub const J36_ENROLL_CRED: [u8; ENROLL_TOKEN_LEN] = *b"J36-ENROLL-GATE!";

/// The J36 bio step (bio level 3): the faithful 0x03 with uid 1000 and the J36 credential, admitted once right after
/// the 2nd pass, and (kernel side) only once the deferred verify_secret 0x8c carrying the same credential replied PARAM 0.
pub static ENROLL_GATE: Step = Step {
    op: OP_ENROLL_START,
    name: "startEnrollGate",
    cmd_len: ENROLL_INDATA_LEN,
    cmd_fixed: None,
    frag_in: false,
    reply_min: 0,
    reply_max: 0,
};

/// Builds the J36 `enroll_indata_v2_t` (uid 1000, J36 credential).
pub fn build_enroll_gate() -> [u8; ENROLL_INDATA_LEN] {
    build_enroll_indata(J36_ENROLL_UID, &J36_ENROLL_CRED).unwrap_or([0u8; ENROLL_INDATA_LEN])
}

/// J37 (`docs/native_enroll_gate_j37.md`): the kernel replaces the J36 test credential of an ALREADY CHECKED
/// `enroll_indata_v2_t` (`check_enroll_indata(b, J36_ENROLL_UID, &J36_ENROLL_CRED)`) by `token` = the 16 bytes the
/// verify_secret 0x8c carried (the scrd ContextCreate handle, never seen by userland), and checks the result again with
/// that token. Every other byte is unchanged.
pub fn with_enroll_token(b: &[u8], token: &[u8; ENROLL_TOKEN_LEN]) -> Result<[u8; ENROLL_INDATA_LEN]> {
    check_enroll_indata(b, J36_ENROLL_UID, &J36_ENROLL_CRED)?;
    let mut out = [0u8; ENROLL_INDATA_LEN];
    out.copy_from_slice(b);
    out[ENROLL_TOKEN_OFF..ENROLL_TOKEN_OFF + ENROLL_TOKEN_LEN].copy_from_slice(token);
    check_enroll_indata(&out, J36_ENROLL_UID, token)?;
    Ok(out)
}

/// Highest value of `allow_sbio_bio` (0 = nothing, 1 = E-ENROLL-START all-zero probe, 2 = J26 faithful enroll probe,
/// 3 = J36 enroll gate after verify_secret 0x8c).
pub const BIO_LEVEL_MAX: u32 = 3;

/// Gate of one relay command with the bio level: at `next == LIMIT_PASS2` (2nd pass finished, kernel level 3) and
/// `bio == 1`, ONLY the 0x03 with `ENROLL_INDATA_MIN`; everywhere else `check_cmd`. After the 0x03 (`next >
/// LIMIT_PASS2`) nothing is admitted at all.
pub fn check_next(next: usize, limit: usize, bio: u32, op: u8, payload: &[u8]) -> Result<&'static Step> {
    if bio > BIO_LEVEL_MAX {
        return Err(Error::Unexpected("sbio relay: allow_sbio_bio out of range"));
    }
    if bio == 1 && limit == LIMIT_PASS2 && next == LIMIT_PASS2 {
        let s = &ENROLL_START;
        if op != s.op {
            return Err(Error::Unexpected("sbio relay: after the 2nd pass only 0x03 (E-ENROLL-START) is admitted"));
        }
        if payload.len() != s.cmd_len || s.cmd_fixed.is_some_and(|f| f != payload) {
            return Err(Error::Unexpected("sbio relay: 0x03 payload is not the fixed enroll_indata_v2_t"));
        }
        return Ok(s);
    }
    // J26 (bio level 2): the FAITHFUL 0x03, admitted once right after the 2nd pass. uid free, everything else pinned
    // by `check_enroll_probe` (structure VU + the marked probe credential). After it, nothing else is admitted.
    if bio == 2 && limit == LIMIT_PASS2 && next == LIMIT_PASS2 {
        let s = &ENROLL_PROBE;
        if op != s.op {
            return Err(Error::Unexpected("sbio relay: after the 2nd pass only 0x03 (J26 enroll probe) is admitted"));
        }
        check_enroll_probe(payload)?;
        return Ok(s);
    }
    // J36 (bio level 3): the FAITHFUL 0x03 with uid 1000 and the J36 credential, nothing else, once.
    if bio == 3 && limit == LIMIT_PASS2 && next == LIMIT_PASS2 {
        let s = &ENROLL_GATE;
        if op != s.op {
            return Err(Error::Unexpected("sbio relay: after the 2nd pass only 0x03 (J36 enroll gate) is admitted"));
        }
        check_enroll_indata(payload, J36_ENROLL_UID, &J36_ENROLL_CRED)?;
        return Ok(s);
    }
    check_cmd(next, limit, op, payload)
}

// --- J39 catacomb init before the enroll gate (kernel allow_sks=30), docs/native_enroll_gate_j39.md ----------------
// Every macOS boot captured (27/27 traces with EP 0x08) follows the 2nd sensor pass with EITHER `0x6d` LoadCatacomb
// (catacomb files on disk) OR `0x2d` NoCatacomb (none: 13.7.8 ENR / rootvp, and 2nd-finger for uid 0x1f5). J26 and J38
// sent neither before their 0x03. `0x6b` GetCatacombState (no input) returns a list of 8-byte entries {id u32, state
// u32}: VU ENR 000370 `{0xffffffff, 1}` before, 000380 `{0xffffffff, 3}, {0x1f5, 3}` after `0x2d` with input
// `ff ff ff ff` (000373) ; VU 2nd-finger 000372/000380 `{-1, 1}` -> `{-1, 3}, {0x1f5, 1}, {0x1f6, 1}` after the 0x6d of
// the uid -1 catacomb. The 0x2d reply is the empty ack (000374, total 0). Names: `source: kext` (messages.md table).
// Meaning of the state bits: DÉDUIT (bit 0x2 appears on load / NoCatacomb; 0x4 after an enrolment, before the save).
/// GetCatacombState (IOMD, `source: kext`).
pub const OP_GET_CATACOMB_STATE: u8 = 0x6b;
/// NoCatacomb (`source: kext`), 4-byte input = catacomb id.
pub const OP_NO_CATACOMB: u8 = 0x2d;
/// Input of the ENR 0x2d: the system catacomb id 0xffffffff (VU 000373 +0x1c).
pub const NO_CATACOMB_SYSTEM: [u8; 4] = [0xff; 4];
/// One 0x6b entry: {id u32 LE, state u32 LE}.
pub const CATACOMB_STATE_ENTRY: usize = 8;
/// Bound of the 0x6b reply (VU 8, 0x10, 0x18 ; 32 entries max here).
pub const CATACOMB_STATE_MAX: usize = 0x100;
/// State bit that appears when a catacomb is loaded or declared absent (VU 1 -> 3 ; meaning DÉDUIT).
pub const CATACOMB_LOADED_BIT: u32 = 0x2;
/// GetCatacombState: empty -> list of entries.
/// Reply bounds (0, 0x100): an empty list is not expected (VU: always at least the system entry) but is not a protocol
/// error, so it does not halt; it is logged.
pub static GET_CATACOMB_STATE: Step = step(OP_GET_CATACOMB_STATE, "getCatacombState", 0, Some(&[]), (0, CATACOMB_STATE_MAX));
/// NoCatacomb(0xffffffff): -> empty ack.
pub static NO_CATACOMB: Step = step(OP_NO_CATACOMB, "noCatacomb", 4, Some(&NO_CATACOMB_SYSTEM), (0, 0));
/// Steps played by J39 after the 2nd pass and BEFORE the deferred EP 0x12 chain: 0x6b, 0x2d(-1), 0x6b.
pub const J39_PRE_STEPS: usize = 3;

/// Gate of J39 (kernel `allow_sks=30`, bio level 3) after the 2nd pass. `idx` = `next - LIMIT_PASS2`: 0 and 2 =
/// GetCatacombState (empty), 1 = NoCatacomb with EXACTLY `ff ff ff ff`, 3 = the J36 enroll gate 0x03 (uid 1000, J36
/// test credential, same check as bio level 3). Nothing else, nothing after.
pub fn check_j39(idx: usize, op: u8, payload: &[u8]) -> Result<&'static Step> {
    let s: &'static Step = match idx {
        0 | 2 => &GET_CATACOMB_STATE,
        1 => &NO_CATACOMB,
        3 => &ENROLL_GATE,
        _ => return Err(Error::Unexpected("sbio relay J39: nothing admitted after the 0x03")),
    };
    if op != s.op {
        return Err(Error::Unexpected("sbio relay J39: after the 2nd pass only 0x6b, 0x2d(-1), 0x6b then 0x03, in that order"));
    }
    if core::ptr::eq(s, &ENROLL_GATE) {
        check_enroll_indata(payload, J36_ENROLL_UID, &J36_ENROLL_CRED)?;
        return Ok(s);
    }
    if payload.len() != s.cmd_len || s.cmd_fixed.is_some_and(|f| f != payload) {
        return Err(Error::Unexpected("sbio relay J39: payload differs from the fixed one (0x6b empty, 0x2d ff ff ff ff)"));
    }
    Ok(s)
}

/// Number of entries of a 0x6b reply (0 allowed), or `None` if its length is not a multiple of 8 within the bound.
pub fn catacomb_state_count(r: &[u8]) -> Option<usize> {
    let n = r.len();
    (n <= CATACOMB_STATE_MAX && n % CATACOMB_STATE_ENTRY == 0).then_some(n / CATACOMB_STATE_ENTRY)
}

/// Entry `i` {id, state} of a 0x6b reply.
pub fn catacomb_state_entry(r: &[u8], i: usize) -> Option<(u32, u32)> {
    catacomb_state_count(r).filter(|&n| i < n)?;
    let o = i * CATACOMB_STATE_ENTRY;
    let w = |k: usize| u32::from_le_bytes([r[k], r[k + 1], r[k + 2], r[k + 3]]);
    Some((w(o), w(o + 4)))
}

/// State of catacomb `id` in a 0x6b reply (`None` = absent from the list or malformed reply).
pub fn catacomb_state_of(r: &[u8], id: u32) -> Option<u32> {
    let n = catacomb_state_count(r)?;
    (0..n).filter_map(|i| catacomb_state_entry(r, i)).find(|&(k, _)| k == id).map(|(_, s)| s)
}

/// Bytes of B8 captured for a raw bio answer / spontaneous word: header + chunk when the gt header is sane (at least
/// `SNAP_MIN`), else `SNAP_RAW` bytes. Never more than B8.
pub const SNAP_MIN: usize = 0x40;
pub const SNAP_RAW: usize = 0x100;
pub fn snapshot_len(hdr: &[u8]) -> usize {
    let n = match OolHeader::parse(hdr) {
        Some(h) if h.valid == 1 && (h.len as usize) <= OOL_MAX_CHUNK => (OOL_HDR + h.len as usize).max(SNAP_MIN),
        _ => SNAP_RAW,
    };
    n.min(SBIO_OOL_SIZE)
}

/// True if the raw answer to 0x03 is the plain empty ack the kext expects: `< fc TYPE 0x03 PARAM 0 DATA 0` and B8 =
/// gt header { 1, total 0, offset 0, opcode 0x03, len 0 } (same shape as the empty acks of 0x17 / 0x16 / 0x18).
pub fn is_plain_ack(tag: u8, ty: u8, param: u8, data: u32, b8: &[u8]) -> bool {
    let h = OolHeader::parse(b8);
    tag == crate::gt::TAG_FC
        && ty == OP_ENROLL_START
        && param == 0
        && data == 0
        && h.is_some_and(|h| h.valid == 1 && h.total == 0 && h.offset == 0 && h.ty == u32::from(OP_ENROLL_START) && h.len == 0)
}

/// Steps admitted for `allow_sbio_params` = 0 (up to 0x5f), 1 (up to the 2nd 0x32), 2 (up to 0x63), 3 (then 0x19 and
/// the 2nd pass, up to its 2nd 0x63).
pub const fn limit(level: u32) -> Option<usize> {
    match level {
        0 => Some(LIMIT_PATCH),
        1 => Some(LIMIT_PARAMS),
        2 => Some(LIMIT_CALIB),
        3 => Some(LIMIT_PASS2),
        _ => None,
    }
}

/// Step `next` of the sequence, if it is below `limit` and `op` / `payload` are exactly what it allows.
pub fn check_cmd(next: usize, limit: usize, op: u8, payload: &[u8]) -> Result<&'static Step> {
    if next >= limit.min(RELAY_SEQUENCE.len()) {
        return Err(Error::Unexpected("sbio relay: sequence finished for this level (allow_sbio_params)"));
    }
    let s = &RELAY_SEQUENCE[next];
    if s.op != op {
        return Err(Error::Unexpected("sbio relay: opcode out of order or not whitelisted"));
    }
    if s.cmd_len != payload.len() {
        return Err(Error::Unexpected("sbio relay: payload length differs from the whitelisted one"));
    }
    if s.cmd_fixed.is_some_and(|f| f != payload) {
        return Err(Error::Unexpected("sbio relay: payload differs from the fixed one of this opcode"));
    }
    if s.frag_in && (payload.len() != CALIB_LEN || payload[..CALIB_HEAD.len()] != CALIB_HEAD || crc32(payload) != CALIB_CRC32) {
        return Err(Error::Unexpected("sbio relay: calibration blob is not the captured one (length / head / CRC-32)"));
    }
    if !s.frag_in && payload.len() > MAX_CMD {
        return Err(Error::Unexpected("sbio relay: payload too long for one chunk"));
    }
    Ok(s)
}

/// Number of AP -> SEP fragments of a command (1 unless `frag_in`).
pub fn cmd_frags(s: &Step, len: usize) -> usize {
    if s.frag_in { len.div_ceil(OOL_MAX_CHUNK).max(1) } else { 1 }
}

/// Header of AP -> SEP fragment `k` of a `total`-byte command, and the payload range it carries.
pub fn fragment_header(op: u8, total: usize, k: usize) -> Result<([u8; OOL_HDR], core::ops::Range<usize>)> {
    let off = k.checked_mul(OOL_MAX_CHUNK).ok_or(Error::Short)?;
    if total > MAX_CMD_IN || off >= total.max(1) || k >= CALIB_FRAGS {
        return Err(Error::Unexpected("sbio relay: fragment index out of range"));
    }
    let end = (off + OOL_MAX_CHUNK).min(total);
    let h = OolHeader { valid: 1, total: total as u32, offset: off as u32, ty: u32::from(op), len: (end - off) as u32 };
    Ok((h.to_bytes(), off..end))
}

/// Writes the command gt_packet (header + payload) at `out[0..]`; the caller zeroes the rest of A8 first.
pub fn build_packet(op: u8, payload: &[u8], out: &mut [u8]) -> Result<usize> {
    if payload.len() > MAX_CMD || payload.len() > OOL_MAX_CHUNK {
        return Err(Error::Unexpected("sbio relay: payload too long for one chunk"));
    }
    let n = OOL_HDR + payload.len();
    let dst = out.get_mut(..n).ok_or(Error::Short)?;
    let len = payload.len() as u32;
    dst[..OOL_HDR].copy_from_slice(&OolHeader { valid: 1, total: len, offset: 0, ty: u32::from(op), len }.to_bytes());
    dst[OOL_HDR..].copy_from_slice(payload);
    Ok(n)
}

/// A checked fragment of a reply: its bytes are `B8[OOL_HDR .. OOL_HDR + len]`, to be placed at `offset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fragment {
    pub total: usize,
    pub offset: usize,
    pub len: usize,
}

/// Checks the gt header of a reply fragment (first 0x1c bytes of B8). `got` = bytes already reassembled, `total` =
/// total of the first fragment (None for the first one), `nfrag` = fragments already taken.
pub fn check_fragment(step: &Step, hdr: &[u8], got: usize, total: Option<usize>, nfrag: usize) -> Result<Fragment> {
    let bad = |s| Err(Error::Unexpected(s));
    let h = OolHeader::parse(hdr).ok_or(Error::Short)?;
    if h.valid != 1 {
        return bad("sbio reply: gt header +0x00 != 1");
    }
    if h.ty != u32::from(step.op) {
        return bad("sbio reply: gt opcode +0x14 != command opcode");
    }
    if nfrag >= MAX_FRAGS {
        return bad("sbio reply: too many fragments");
    }
    let (t, off, len) = (h.total as usize, h.offset as usize, h.len as usize);
    if t < step.reply_min || t > step.reply_max {
        return bad("sbio reply: total outside the bounds of this opcode");
    }
    if total.is_some_and(|x| x != t) {
        return bad("sbio reply: total changed between fragments");
    }
    if off != got {
        return bad("sbio reply: fragment out of order");
    }
    if len > OOL_MAX_CHUNK || off.checked_add(len).is_none_or(|e| e > t) {
        return bad("sbio reply: fragment length beyond the total or the page");
    }
    if len == 0 && t != 0 {
        return bad("sbio reply: empty fragment of a non-empty reply");
    }
    Ok(Fragment { total: t, offset: off, len })
}

// --- Catacomb import 0x6d (LoadCatacomb), docs/catacombe_0x6c_0x6d.md (kernel parameter allow_catacomb=1) --------
// After the 2nd pass, the macOS boot pushes the biometric catacomb back into the SEP with 0x6d LoadCatacomb
// (AP -> SEP, fragmented EXACTLY like the 0x5b calibration): the OOL carries a gt_packet (0x1c header) whose payload
// is the `LTFC` container (magic +0x00, container version 0x0a +0x04, account uid +0x08; the per-uid body is
// encrypted and NEVER interpreted). The SEP acks the complete transfer with an empty `< fc TYPE 0x6d`.
//
// Status: the 0x6c (export) -> 0x6d (import) round-trip is `verified (macOS)` (daemon.rs); the gt_packet layout is
// VÉRIFIÉ (messages.md §13b); the frag_in machinery is hardware-proven on 0x5b. Unlike the calibration (a machine
// constant pinned by CRC-32), the catacomb blob is EPOCH-specific, so the kernel pins it STRUCTURALLY (magic,
// version, uid, a size that fits the fragment path) and by ORDER, and trusts the sha-validated store the reviewed
// userspace loads — the same trust boundary sepd uses to serve the xART store verbatim.
//
// The FULL macOS import sub-sequence is `daemon::INIT_SEQUENCE[35..57]` (`IMPORT_SUBSEQUENCE_OPS`). Only the two
// `0x6d` are EMITTED by this driver (their framing is VU byte-near). The surrounding opcodes are catacomb / identity
// STATE QUERIES (0x6b GetCatacombState, 0x79 GetCatacombGroupState, 0x7c GetBioDeviceList, 0x54
// RequestTopologyOfTemplate, 0x39/0x2b/0x33/0x36/0x6e/0x7a/0x71/0x28) whose exact payloads and reply bounds are NOT
// VU for the served epoch (several carry template/config-specific bytes, e.g. 0x54 carries a 16-byte template id and
// returns 0xbf4 bytes): emitting them would require invented data, so the gate REFUSES every opcode but the two
// ordered 0x6d (fail-closed). Whether the SEP accepts a standalone import without those queries is the open question
// the run measures (docs/catacombe_0x6c_0x6d.md §8).

/// The macOS boot import sub-sequence (`daemon::INIT_SEQUENCE[35..57]`), documented IN ORDER. Load-bearing opcodes =
/// the two `0x6d` (LoadCatacomb, ranks 3 and 9); the rest are state queries NOT emitted natively (framing not VU).
pub const IMPORT_SUBSEQUENCE_OPS: [u8; 22] = [
    0x7c, 0x6b, 0x79, 0x6d, 0x39, 0x6b, 0x79, 0x6b, 0x79, 0x6d, 0x2b, 0x6b, 0x79, 0x54, 0x2b, 0x33, 0x36, 0x6e, 0x7a,
    0x71, 0x28, 0x7c,
];

/// LoadCatacomb opcode (`source: kext`).
pub const OP_LOAD_CATACOMB: u8 = 0x6D;
/// `LTFC` container header (payload at OOL +0x1c): magic +0x00, container version +0x04 (= 0x0a, identical on 13.5
/// and 13.7.8), account uid +0x08. Only these three structure words are read; the body is NEVER decoded.
pub const CATACOMB_MAGIC: [u8; 4] = *b"LTFC";
pub const CATACOMB_VERSION_OFF: usize = 0x04;
pub const CATACOMB_VERSION: u32 = 0x0A;
pub const CATACOMB_UID_OFF: usize = 0x08;
pub const CATACOMB_HDR_MIN: usize = 0x0C;
/// uid of the small "system" blob imported first (daemon::UID_NONE).
pub const CATACOMB_UID_NONE: u32 = 0xFFFF_FFFF;
/// Number of blobs the driver imports, in order: uid 0xffffffff first, then the user uid (daemon::import_order).
pub const CATACOMB_IMPORTS: usize = 2;

/// Reads the LTFC account uid (payload +0x08) after checking the magic (+0x00) and container version (+0x04 = 0x0a).
/// Protocol only: no secret / body byte is interpreted. Error = not a LoadCatacomb payload.
pub fn catacomb_uid(blob: &[u8]) -> Result<u32> {
    if blob.len() < CATACOMB_HDR_MIN {
        return Err(Error::Short);
    }
    if blob[..4] != CATACOMB_MAGIC {
        return Err(Error::BadMagic);
    }
    let rd = |o: usize| u32::from_le_bytes([blob[o], blob[o + 1], blob[o + 2], blob[o + 3]]);
    // Version de container LTFC : 0x0a (13.5/13.7.8) OU 0x08 (macOS post-DFU, époque L, 2026-12-11). Ce blob est
    // l'export SCELLÉ du SEP lui-même, ré-importé tel quel à chaque boot macOS → le SEP accepte sa propre version
    // courante ; 0x0a venait des seules vieilles captures. On valide que la version est connue (magic + uid +
    // tailles restent vérifiés), sans la figer sur une capture d'une autre version de macOS.
    let ver = rd(CATACOMB_VERSION_OFF);
    if ver != 0x0a && ver != 0x08 {
        return Err(Error::Unexpected("catacomb: container version (+0x04) inconnue (ni 0x0a ni 0x08)"));
    }
    Ok(rd(CATACOMB_UID_OFF))
}

/// The LoadCatacomb relay step: `frag_in` like 0x5b (the kernel fragments AP -> SEP by 0x3fe4, reusing the proven
/// path), reply = the SEP's empty `< fc TYPE 0x6d` ack (bounds (0, 0)). `cmd_len` is unused: the payload length is
/// the blob's own (epoch-specific, not a fixed length) and is validated by `check_catacomb`.
pub static LOAD_CATACOMB: Step = Step {
    op: OP_LOAD_CATACOMB,
    name: "loadCatacomb",
    cmd_len: 0,
    cmd_fixed: None,
    frag_in: true,
    reply_min: 0,
    reply_max: 0,
};

/// Gate of a catacomb-import command (kernel parameter `allow_catacomb=1`, only once the 2nd pass is finished).
/// `done` = imports already accepted (0 then 1). Admits ONLY `0x6d` LoadCatacomb, in order, at most
/// `CATACOMB_IMPORTS`, with a STRUCTURALLY valid LTFC payload (magic, version 0x0a, uid readable, a size that fits
/// the fragment path: `<= MAX_CMD_IN` and `<= CALIB_FRAGS` fragments) and the observed import order (uid 0xffffffff
/// first, then the user uid). Every other opcode — including the surrounding boot queries, whose framing is not VU —
/// is refused BEFORE anything is sent (fail-closed).
pub fn check_catacomb(done: usize, op: u8, payload: &[u8]) -> Result<&'static Step> {
    if done >= CATACOMB_IMPORTS {
        return Err(Error::Unexpected("catacomb import: both blobs already pushed, nothing more admitted"));
    }
    if op != OP_LOAD_CATACOMB {
        return Err(Error::Unexpected("catacomb import: only 0x6d LoadCatacomb is admitted (boot queries not emitted)"));
    }
    let uid = catacomb_uid(payload)?;
    if payload.len() > MAX_CMD_IN {
        return Err(Error::Unexpected("catacomb import: blob longer than MAX_CMD_IN"));
    }
    if payload.len().div_ceil(OOL_MAX_CHUNK) > CALIB_FRAGS {
        return Err(Error::Unexpected("catacomb import: blob needs more than the maximum number of fragments"));
    }
    if done == 0 && uid != CATACOMB_UID_NONE {
        return Err(Error::Unexpected("catacomb import: first blob must be uid 0xffffffff (system)"));
    }
    if done == 1 && uid == CATACOMB_UID_NONE {
        return Err(Error::Unexpected("catacomb import: second blob must be a user uid, not 0xffffffff"));
    }
    Ok(&LOAD_CATACOMB)
}

// --- LoadBioLockoutRecord 0x71 (kernel allow_sks=24, bit2_steps bit1), docs/hv_bit2_capture_analyse.md ---------
// macOS boot: after the catacomb import sub-sequence, ONE `> fc TYPE 0x71 DATA 0` whose A8 is a single gt_packet
// { 1, total 0x69, offset 0, 0, 0, opcode 0x71, len 0x69 } + the 0x69-byte `HRLB` record (magic +0x00, u32 1 +0x04,
// body opaque). The SEP answers with the empty `< fc TYPE 0x71` ack (B8 header total 0); in 24/24 macOS boots the
// lockState uid 501 notification 0x11 (bit2 = 0) arrives BETWEEN the request and its ack. Framing VU byte-near in
// `~/hv-capture-bit2/ool08/000425_08_A.bin` (bit2 capture L395) and `~/hv-capture-l6/sep.log.ool/000435_08_A.bin`
// (L6 seq 435) — messages.md §LoadCatacomb (+0x1c charge, single fragment). The record is the AP's persisted copy
// (`.cat` biolockout of the served epoch), NEVER interpreted; the gate pins only magic, version word and length.

/// LoadBioLockoutRecord opcode (`source: kext` name, messages.md table 0x71).
pub const OP_LOAD_BIOLOCKOUT: u8 = 0x71;
/// `HRLB` record length of a macOS-13.5-enrolled device: 0x69 in every 13.5 capture/store (L4, L6, bit2, catacomb
/// stores 17/12, B_hv, stores of 2026-12-20).
pub const BIOLOCKOUT_LEN: usize = 0x69;
/// `HRLB` record length after a fresh enrolment: 0x7e in every 13.7.8 capture (29 `0x70` B + 2 `0x71` A, ENR/2F/
/// delete-pwd) AND in the native J42a run n°2 (SEP 13.5 firmware, uid 1000 enrolled natively, 2026-12-21).
pub const BIOLOCKOUT_LEN_ENROLLED: usize = 0x7e;
/// The only admitted `HRLB` lengths (fail-closed whitelist, no range). Structure note (`source: trace`, 104 records):
/// +0x08..+0x1f zero, +0x20 = 0x3a and +0x2d..+0x2f = 00 00 (len - 0x40) in both forms (0x29 / 0x3e). Why the SEP
/// emits 0x7e rather than 0x69 is NOT established (not the user count: native J42a knows uid 1000 only); the kext and
/// biometrickitd relay the record opaquely with its runtime length (`source: kext`).
pub const BIOLOCKOUT_LENS: [usize; 2] = [BIOLOCKOUT_LEN, BIOLOCKOUT_LEN_ENROLLED];
pub const BIOLOCKOUT_MAGIC: [u8; 4] = *b"HRLB";
/// u32 at +0x04 of the AP->SEP record = 1 (VU 13.5 captures/stores; the 0x70 SEP->AP output of C8 carried 2).
pub const BIOLOCKOUT_VERSION: u32 = 1;

/// The 0x71 relay step: one chunk (no AP->SEP fragmentation), empty ack (bounds (0, 0)). `cmd_len` is unused: the
/// payload length (one of `BIOLOCKOUT_LENS`) is checked by `check_biolockout_record`, the OOL header carries it
/// (`{ 1, total = len, 0, 0, 0, 0x71, len }`).
pub static LOAD_BIOLOCKOUT: Step = Step {
    op: OP_LOAD_BIOLOCKOUT,
    name: "loadBioLockoutRecord",
    cmd_len: 0,
    cmd_fixed: None,
    frag_in: false,
    reply_min: 0,
    reply_max: 0,
};

/// Structure check of an `HRLB` record (magic, version word, length in `BIOLOCKOUT_LENS`). Body never read.
pub fn check_biolockout_record(payload: &[u8]) -> Result<()> {
    if !BIOLOCKOUT_LENS.contains(&payload.len()) {
        return Err(Error::Unexpected("biolockout: HRLB length neither 0x69 nor 0x7e"));
    }
    if payload[..4] != BIOLOCKOUT_MAGIC {
        return Err(Error::BadMagic);
    }
    if crate::le_u32(payload, 4)? != BIOLOCKOUT_VERSION {
        return Err(Error::Unexpected("biolockout 0x71: version word (+0x04) != 1"));
    }
    Ok(())
}

/// 0x70 SaveBioLockoutRecord (mk27, optional, AFTER the 0x09 verdict). Framing VU (`source: trace`):
/// `~/hv-capture-bit2/ool08/000640_08_A.bin` = gt header {valid 1, total 0, offset 0, op 0x70, len 0}, nothing else
/// (= `build_packet(0x70, &[])`) ; the reply is ONE `< fc 0x70` fragment (total 0x69, or 0x7e after a native enrolment) = the `HRLB` record
/// macOS stores and replays at the next boot's 0x71 (the last 0x70 reply of that capture, sep.log seq 655 sha 0b27f2a9,
/// is byte for byte header + `state/catacomb-bhv/biolockout.bin`). Under macOS a SAVE USER-xART is acknowledged between
/// the request and the reply (L6 L2652-2658). Never sent natively: reply bounds left wide, the daemon checks the record
/// (`check_biolockout_record`) before keeping it.
pub const OP_SAVE_BIOLOCKOUT: u8 = 0x70;
pub static SAVE_BIOLOCKOUT: Step = step(OP_SAVE_BIOLOCKOUT, "saveBioLockoutRecord", 0, Some(&[]), (0, MAX_REPLY));

/// Gate of the ONE 0x70 (kernel: xart_save_policy=2 + match_variant bit5, only after a 0x09 reply was summarised in the
/// log). `done` = a 0x70 was already sent. Empty payload only. Fail-closed.
pub fn check_save_biolockout(done: bool, op: u8, payload: &[u8]) -> Result<&'static Step> {
    if done {
        return Err(Error::Unexpected("biolockout 0x70: already sent once"));
    }
    if op != OP_SAVE_BIOLOCKOUT {
        return Err(Error::Unexpected("biolockout 0x70: opcode not whitelisted"));
    }
    if !payload.is_empty() {
        return Err(Error::Unexpected("biolockout 0x70: the request carries no payload"));
    }
    Ok(&SAVE_BIOLOCKOUT)
}

/// Gate of the ONE 0x71 (kernel: allow_sks=24 + bit2_steps bit1, after both catacomb imports and the deferred EP
/// 0x12 chain, before the first MATCH_SEQUENCE step). `done` = a 0x71 was already acked. Fail-closed.
pub fn check_biolockout(done: bool, op: u8, payload: &[u8]) -> Result<&'static Step> {
    if done {
        return Err(Error::Unexpected("biolockout 0x71: already pushed once"));
    }
    if op != OP_LOAD_BIOLOCKOUT {
        return Err(Error::Unexpected("biolockout gate: only 0x71 is admitted here"));
    }
    check_biolockout_record(payload)?;
    Ok(&LOAD_BIOLOCKOUT)
}

// --- MATCH probe pass 0x08 (kernel parameter allow_sbio_match=1), docs/match_pass_wire.md ----------------------
// The decisive étape-2 test: a SINGLE auto-match attempt on the imported catacomb (uid 501), TOKEN-LESS, to read the
// SEP's verdict. One attempt is enough to measure (a refusal is itself the measurement). Pass, in order (wire sizes
// are CHARGE only, excluding the 0x1c OOL header):
//   0x23 asyncCapture (empty / empty ack)
//   0x06 imgParams (0x97-byte PROBE, NO ACM token: see check_match_params_probe / empty ack)
//   0x65 image (the LIVE sensor image, opaque, total 0x7200, AP->SEP fragmented like 0x5b / empty ack)
//   0x07 imgResult (empty / 0xc0 image_processing_result_full, +0x06..07 = 01 01 usable)
//   0x28 cacheCaptureData (empty / short TAG 0xff reply, size unknown -> taken RAW, tolerated, never a Halt)
//   0x09 handleMatch (empty / 0xca2 match_info_t: +0x00 uid or 0xffffffff, +0x04 16-byte template id) = THE VERDICT
//   0x0b commandCancel (empty / empty ack) = closes the operation
// Everything is a marked PROBE / pure relay: the 0x06 carries NO authorisation context (proven by the 4 conditions
// of check_match_params_probe), the 0x65 is the sensor's own image (never invented), the 0x09 reply is parsed for the
// verdict only. No SAVE is expected (save_ack=0 -> Halt on any SAVE). WRITE CLASS NEVER TESTED: 1st run = go Albert.

pub const OP_ASYNC_CAPTURE: u8 = 0x23;
pub const OP_IMG_PARAMS: u8 = 0x06;
pub const OP_IMAGE: u8 = 0x65;
pub const OP_IMG_RESULT: u8 = 0x07;
pub const OP_CACHE_CAPTURE: u8 = 0x28;
pub const OP_HANDLE_MATCH: u8 = 0x09;
pub const OP_CANCEL: u8 = 0x0B;

/// `_lastImageProcessingParams` charge length of the TOKEN-LESS auto-match form (0x97; the 0xa7 form carries a 16-byte
/// ACM token at +0x97). docs/match_pass_wire.md §2.
pub const MATCH_PARAMS_LEN: usize = 0x97;
/// `_lastImageProcessingParams` field offsets, all VU in `asyncCaptureHandler@0x9785f10` (docs/match_0x191.md §3).
/// matchFlags (+0x00, u32): the ACM-token path is triggered ONLY by bits 1/3/4 (0x1A); bit3 (0x08) = token at +0x97.
pub const MATCH_FLAGS_OFF: usize = 0x00;
/// Bits of matchFlags that pull in an ACM token block (+0x93 length, +0x97 token). A token-less frame has them clear.
pub const MATCH_FLAGS_ACM_BITS: u32 = 0x1A; // bits 1,3,4
pub const MATCH_FLAGS_TOKEN_BIT: u32 = 0x08; // bit 3 (kept for callers/tests)
pub const MATCH_CHARGERON_OFF: usize = 0x05;
/// firstImage flag (+0x07): 1 on the first image of the attempt (captureCounter == 0). VU. Mutually exclusive with
/// lastImageMatch (+0x09, counter == 4) — macOS never sets both; the 1st-and-only image of an unlock is firstImage.
pub const MATCH_FIRSTIMAGE_OFF: usize = 0x07;
pub const MATCH_LASTIMAGEMATCH_OFF: usize = 0x09;
/// device-state / command-mode (+0x12 = Match, +0x13 = Enroll): VU `getCommandMode` 2=Match 3=Enroll. The mode travels
/// to the SEP ONLY through this byte (0x23 is empty) -> a match REQUIRES +0x12 = 1 (docs/match_capturedata.md §3).
pub const MATCH_DEVSTATE_MATCH_OFF: usize = 0x12;
/// biodevice_v1_t (+0x4f, 20 bytes = u32 deviceType + 16-byte uuid). For the INTEGRATED Touch ID sensor: deviceType=1,
/// uuid cleared (VU `bioDeviceFromCaptureData`: no serial) -> only +0x4f = 1, the rest zero. AP-fabricable, no secret.
pub const MATCH_BIODEVICE_OFF: usize = 0x4F;
/// handle / session id (+0x40, u64): echoed by the SEP into the 0x07 reply at +0x44 (VU). A live session correlation
/// handle, NOT a secret (docs/match_0x191.md §3).
pub const MATCH_HANDLE_OFF: usize = 0x40;
/// userID (+0x67, u32): `_matchUserID`, the account the match targets (VU).
pub const MATCH_USERID_OFF: usize = 0x67;
/// ACM context length (+0x93, u32): 0 for a token-less frame (no 16-byte block at +0x97).
pub const MATCH_ACM_LEN_OFF: usize = 0x93;
/// The live sensor image relayed in 0x65 (12 x 0x980, docs/match_pass_wire.md §4 / gt::IMAGE_LEN).
pub const MATCH_IMAGE_TOTAL: usize = crate::gt::IMAGE_LEN;
/// `match_info_t` reply length of 0x09 (docs/match_pass_wire.md §3).
pub const MATCH_INFO_LEN: usize = 0xCA2;
/// `image_processing_result_full` reply length of 0x07.
pub const IMG_RESULT_LEN: usize = 0xC0;
/// match_info_t fields read for the verdict (and ONLY these): uid at +0x00, 16-byte template id at +0x04.
pub const MATCH_UID_OFF: usize = 0x00;
pub const MATCH_TEMPLATE_ID: core::ops::Range<usize> = 0x04..0x14;
pub const MATCH_NO_MATCH_UID: u32 = 0xFFFF_FFFF;

/// Builds the TOKEN-LESS match `_lastImageProcessingParams` (0x97 bytes), populated with the SESSION CONTEXT the SEP
/// needs to PROCESS the image (docs/match_0x191.md §3/§5): matchFlags (+0x00) = 0 (auto-match, no ACM token),
/// firstImage (+0x07) = 1, lastImageMatch (+0x09) = 1 (this is a match image), handle (+0x40) = `handle` (the live
/// session correlation id echoed by the SEP into 0x07 +0x44, NOT a secret), userID (+0x67) = `uid` (the account the
/// match targets). No ACM bit (1/3/4) is set and +0x93 stays 0 -> no authorisation context, total stays 0x97. Every
/// populated field is VU in `asyncCaptureHandler`; none is a forged credential.
pub fn build_match_params(uid: u32, handle: u64) -> [u8; MATCH_PARAMS_LEN] {
    let mut b = [0u8; MATCH_PARAMS_LEN];
    // matchFlags (+0x00) = 0 : auto-match, no ACM token.
    b[MATCH_FIRSTIMAGE_OFF] = 1; // +0x07 firstImage (1st-and-only image) ; +0x08/+0x09 stay 0 (exclusive, VU)
    b[MATCH_DEVSTATE_MATCH_OFF] = 1; // +0x12 = Match mode (the mode ONLY travels here — the critical field)
    b[MATCH_HANDLE_OFF..MATCH_HANDLE_OFF + 8].copy_from_slice(&handle.to_le_bytes()); // +0x40 session handle (correl.)
    b[MATCH_BIODEVICE_OFF] = 1; // +0x4f biodevice deviceType = 1 (integrated sensor), uuid = 16 zero bytes
    b[MATCH_USERID_OFF..MATCH_USERID_OFF + 4].copy_from_slice(&uid.to_le_bytes()); // +0x67 userID
    b // +0x48 captureCounter stays 0 (image index of the first image)
}

/// Kernel gate on the 0x06 match frame: EXACT 0x97 length (no +0x97 ACM token block), NO ACM-arming bit in matchFlags
/// (bits 1/3/4 clear), and ACM length (+0x93) = 0. These PROVE the frame carries no authorisation context (the token
/// only ever arrives via bits 1/3/4 + the +0x93/+0x97 block, docs/match_0x191.md §2). Everything else (handle,
/// userID, the session flags in +0x04..+0x92) is free session context the SEP needs to process the image, NOT pinned.
pub fn check_match_params_probe(b: &[u8]) -> Result<()> {
    if b.len() != MATCH_PARAMS_LEN {
        return Err(Error::Unexpected("match 0x06: length != 0x97 (would carry an ACM token block)"));
    }
    let flags = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    if flags & MATCH_FLAGS_ACM_BITS != 0 {
        return Err(Error::Unexpected("match 0x06: matchFlags ACM-arming bit (1/3/4) set - must be token-less"));
    }
    let acm_len = u32::from_le_bytes([b[0x93], b[0x94], b[0x95], b[0x96]]);
    if acm_len != 0 {
        return Err(Error::Unexpected("match 0x06: ACM context length (+0x93) != 0"));
    }
    Ok(())
}

/// The ordered MATCH probe pass (one attempt + close). 0x06 payload is pinned by `check_match_params_probe`; 0x65 is
/// the opaque live image (frag_in, bounded to 0x7200); 0x28's reply is a short TAG 0xff taken raw (kernel: identity
/// `OP_CACHE_CAPTURE`), never a Halt.
// Reply bounds of the diagnostic steps (0x07/0x28/0x09) are LARGE (0..MAX_REPLY): in the token-less probe context the
// SEP does NOT return the macOS sizes (run #5 2026-12-11: 0x07 replied TAG 0xff, 0x28 replied TAG 0xfc with a non-empty
// total). The gate's job is opcode ORDER + the token-less 0x06 + the image bound + no SAVE; the reply SIZES of these
// steps are not an invariant to pin (MAX_REPLY still caps the buffer). sbiod parses 0x09 with `decode_match_info`
// (checks the 0xca2 shape itself); 0x07/0x28 replies are captured and logged, not required to be a fixed size.
pub static MATCH_SEQUENCE: [Step; 7] = [
    step(OP_ASYNC_CAPTURE, "asyncCapture", 0, Some(&[]), (0, 0)),
    Step { op: OP_IMG_PARAMS, name: "imgParams", cmd_len: MATCH_PARAMS_LEN, cmd_fixed: None, frag_in: false, reply_min: 0, reply_max: 0 },
    Step { op: OP_IMAGE, name: "image", cmd_len: 0, cmd_fixed: None, frag_in: true, reply_min: 0, reply_max: 0 },
    step(OP_IMG_RESULT, "imgResult", 0, Some(&[]), (0, MAX_REPLY)),
    step(OP_CACHE_CAPTURE, "cacheCapture", 0, Some(&[]), (0, MAX_REPLY)),
    step(OP_HANDLE_MATCH, "handleMatch", 0, Some(&[]), (0, MAX_REPLY)),
    step(OP_CANCEL, "commandCancel", 0, Some(&[]), (0, 0)),
];
pub const MATCH_STEPS: usize = 7;

/// Gate of one MATCH-probe command (kernel parameter `allow_sbio_match=1`, only once the catacomb import is finished).
/// `next` = steps already accepted (0..MATCH_STEPS). Admits ONLY the ordered `MATCH_SEQUENCE`: exact opcode at its
/// rank, the 0x06 pinned token-less (check_match_params_probe), the 0x65 a non-empty opaque image of at most 0x7200
/// bytes (fits the fragment path), every other step a fixed empty command. Any deviation -> fail-closed.
pub fn check_match(next: usize, op: u8, payload: &[u8]) -> Result<&'static Step> {
    // commandCancel (0x0b) ends the operation and is valid AT ANY POINT (VU macOS: 1x per operation). When the AP
    // aborts the pass early (e.g. 0x07 said the image is not for matching, so 0x09 is skipped), 0x0b must still be
    // admitted even though the linear sequence expected the next step — it is the legitimate close, empty payload.
    if op == OP_CANCEL {
        if !payload.is_empty() {
            return Err(Error::Unexpected("match pass: commandCancel (0x0b) must be empty"));
        }
        return Ok(&MATCH_SEQUENCE[MATCH_STEPS - 1]);
    }
    let s = MATCH_SEQUENCE.get(next).ok_or(Error::Unexpected("match pass: sequence finished"))?;
    if s.op != op {
        return Err(Error::Unexpected("match pass: opcode out of order or not whitelisted"));
    }
    match op {
        OP_IMG_PARAMS => {
            check_match_params_probe(payload)?;
        }
        OP_IMAGE => {
            if payload.is_empty() {
                return Err(Error::Unexpected("match pass: empty image (0x65)"));
            }
            if payload.len() > MATCH_IMAGE_TOTAL {
                return Err(Error::Unexpected("match pass: image (0x65) longer than 0x7200"));
            }
            if payload.len() > MAX_CMD_IN || payload.len().div_ceil(OOL_MAX_CHUNK) > CALIB_FRAGS {
                return Err(Error::Unexpected("match pass: image (0x65) needs more than the maximum number of fragments"));
            }
        }
        _ => {
            if s.cmd_len != payload.len() {
                return Err(Error::Unexpected("match pass: payload length differs from the whitelisted one"));
            }
            if s.cmd_fixed.is_some_and(|f| f != payload) {
                return Err(Error::Unexpected("match pass: payload differs from the fixed (empty) one"));
            }
        }
    }
    Ok(s)
}

// --- mk25 (allow_sks=25) : variantes de la passe de match, activables UNE PAR UNE (pending/mk25_match_variants_go.sh) ---
// Sources : docs/match_relay_spec.md §8 (`source: kext`, forme auto-match macOS du 0x06) et docs/match_code1_diff.md §3
// (`source: trace`, 13.5 n'envoie jamais 0x28 dans la passe, 36/36). Rien ici n'est `vérifié` ; toutes les variantes sont
// à zéro par défaut = trame et passe mk24 EXACTES. Le 0x06 reste TOUJOURS token-less (0x97 o, acmLen 0, aucun bit 1/3/4).
/// `match_variant` bit0 : `+0x04 postponeMatchProcessing = 1` (auto-match macOS, §8.3).
pub const MV_POSTPONE: u32 = 0x01;
/// `match_variant` bit1 : `+0x67 userID = 0xffffffff` (identification tous utilisateurs, §8.3 ; VU L6 avec jeton).
pub const MV_UID_ANY: u32 = 0x02;
/// `match_variant` bit2 : `matchFlags = 0x01` (kMatchingFlagMatchForUnlock, §8.2 ; hypothèse H2).
pub const MV_FOR_UNLOCK: u32 = 0x04;
/// `match_variant` bit3 : passe SANS 0x28 (`0x23 0x06 0x65 0x07 0x09 0x0b`, forme 13.5).
pub const MV_SKIP_28: u32 = 0x08;
/// `match_variant` bit4 : chaîne keybag de login sur EP 0x12 avant la passe (`sks_keybag::KBC_*`) ; ne concerne pas sbio.
pub const MV_KEYBAG_CHAIN: u32 = 0x10;
/// `match_variant` bit5 (mk27, admis seulement avec xart_save_policy=2) : UN `0x70 SaveBioLockoutRecord` après le verdict
/// 0x09 (et le 0x0b), pour récupérer l'enregistrement HRLB à rejouer au 0x71 du boot suivant.
pub const MV_PLAY_70: u32 = 0x20;
/// `match_variant` bit6 (mk28, admis seulement avec xart_save_policy=2) : fin de passe macOS après le verdict
/// (`0x1f 0x22 [0x0b] 0x70 [0x21]`, `docs/multipass_plan.md` §5) au lieu de la fin mk27 (`0x0b 0x70`).
pub const MV_TAIL_MACOS: u32 = 0x40;
pub const MV_ALL: u32 = MV_POSTPONE | MV_UID_ANY | MV_FOR_UNLOCK | MV_SKIP_28 | MV_KEYBAG_CHAIN | MV_PLAY_70 | MV_TAIL_MACOS;
/// `+0x04` du 0x06 : postponeMatchProcessing (u8, VU §8.3 ; nom fixé par le log `kImageProcessingInit`).
pub const MATCH_POSTPONE_OFF: usize = 0x04;
/// matchFlags bit0 = ForUnlock. Le SEUL bit de matchFlags qu'une variante peut poser (jamais 1/3/4 : `MATCH_FLAGS_ACM_BITS`).
pub const MATCH_FLAG_FOR_UNLOCK: u32 = 0x01;

/// Variante de passe déclarée au chargement du module (`match_variant`) et à sbiod (options). Défaut = mk24.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MatchVariant {
    pub postpone: bool,
    pub uid_any: bool,
    pub for_unlock: bool,
    pub skip_28: bool,
    pub play_70: bool,
    pub tail_macos: bool,
}

impl MatchVariant {
    /// `None` si un bit inconnu est posé, ou si postpone ET ForUnlock sont demandés ensemble : le kext ne pose `+0x04`
    /// que si `(matchFlags & 0x109) == 0` (§8.3), cette combinaison n'existe donc pas côté macOS.
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if bits & !MV_ALL != 0 || (bits & MV_POSTPONE != 0 && bits & MV_FOR_UNLOCK != 0) {
            return None;
        }
        Some(MatchVariant {
            postpone: bits & MV_POSTPONE != 0,
            uid_any: bits & MV_UID_ANY != 0,
            for_unlock: bits & MV_FOR_UNLOCK != 0,
            skip_28: bits & MV_SKIP_28 != 0,
            play_70: bits & MV_PLAY_70 != 0,
            tail_macos: bits & MV_TAIL_MACOS != 0,
        })
    }
    pub const fn bits(&self) -> u32 {
        (if self.postpone { MV_POSTPONE } else { 0 })
            | (if self.uid_any { MV_UID_ANY } else { 0 })
            | (if self.for_unlock { MV_FOR_UNLOCK } else { 0 })
            | (if self.skip_28 { MV_SKIP_28 } else { 0 })
            | (if self.play_70 { MV_PLAY_70 } else { 0 })
            | (if self.tail_macos { MV_TAIL_MACOS } else { 0 })
    }
}

// --- mk28 : plusieurs passes de match dans une même session (docs/multipass_plan.md) -------------------------------
// Source : captures macOS 13.5 (68 verdicts, `analysis/interpass_scan.py`). Après CHAQUE verdict l'AP envoie
// `0x1f`, `0x22`, [`0x0b` si match], `0x70`, et `0x21` quand la notification `< TAG 0x03` est arrivée ; puis le `0x23`
// de la tentative suivante. Rien ici n'est `vérifié` en natif. Toutes les requêtes de fin de passe sont VIDES.
/// Plafond de `match_passes` (passes de match admises dans une session). mk30 (`sepd serve`) : 20 (mk28/mk29 : 8). Avec
/// 3 SAVE au déverrouillage + 2 par passe, 20 passes = 43 SAVE au plus, sous `xart_gate::MAX_SAVES` (48) avec la marge
/// de 4 que vérifie `xart_gate::save_budget` (3 + 2 × 20 + 4 = 47).
pub const MATCH_PASSES_MAX: u32 = 10_000;
pub const OP_MATCH_POLICY: u8 = 0x1F;
pub const OP_BGOPS_ENABLE: u8 = 0x22;
pub const OP_BGOPS_RESULT: u8 = 0x21;
/// Fin de passe : bornes de réponse larges (jamais émis en natif à cette place ; macOS : 2 o, 0 o, 0xc8e o).
pub static TAIL_MATCH_POLICY: Step = step(OP_MATCH_POLICY, "cacheMatchPolicy", 0, Some(&[]), (0, MAX_REPLY));
pub static TAIL_BGOPS_ENABLE: Step = step(OP_BGOPS_ENABLE, "enableBgOps", 0, Some(&[]), (0, MAX_REPLY));
pub static TAIL_BGOPS_RESULT: Step = step(OP_BGOPS_RESULT, "checkBgOpsResult", 0, Some(&[]), (0, MAX_REPLY));
/// Mots de fin de passe déjà envoyés pour la passe courante (un bit chacun, chacun au plus une fois par passe).
pub const TAIL_1F: u8 = 0x01;
pub const TAIL_22: u8 = 0x02;
pub const TAIL_0B: u8 = 0x04;
pub const TAIL_70: u8 = 0x08;
pub const TAIL_21: u8 = 0x10;
/// Bit lockState « uid déverrouillé depuis le boot » (PARAM 0x02) exigé avant chaque passe (87/87 `0x09` macOS).
pub const LOCK_UNLOCKED: u16 = 0x0200;
/// Bits lockState du verrouillage biométrique (0x0045 après 5 refus sous macOS ; 0x0055/0x0015 avant le `0x71`).
pub const LOCK_BIOLOCKOUT_BITS: u16 = 0x0044;

/// True pour les trois Step propres à la fin de passe (le noyau tolère un `TAG 0xff` dessus comme sur une étape de match).
pub fn is_tail_step(s: &Step) -> bool {
    core::ptr::eq(s, &TAIL_MATCH_POLICY) || core::ptr::eq(s, &TAIL_BGOPS_ENABLE) || core::ptr::eq(s, &TAIL_BGOPS_RESULT)
}

/// Porte d'un mot de FIN DE PASSE (après le verdict `0x09` de la passe courante, avant le `0x23` suivant). `sent` = bits
/// `TAIL_*` déjà envoyés pour cette passe ; `tag03` = une notification `< TAG 0x03` est arrivée depuis le `0x23` de la
/// passe et n'a pas encore été consommée par un `0x21`. Rend le Step et le bit à poser. Ordre admis :
/// - `v.tail_macos` : `0x1f` en premier, `0x22` juste après, puis `0x0b` / `0x70` / `0x21` (chacun une fois, après le
///   `0x22`) ; le `0x21` seulement avec `tag03` ;
/// - sinon (fin mk27) : `0x0b` et `0x70` seulement, chacun une fois.
/// Le `0x70` exige `v.play_70`. Toute charge non vide, tout autre opcode, toute répétition → erreur (fail-closed).
pub fn check_pass_tail(v: &MatchVariant, sent: u8, tag03: bool, op: u8, payload: &[u8]) -> Result<(&'static Step, u8)> {
    if !payload.is_empty() {
        return Err(Error::Unexpected("pass tail: every post-verdict request is empty"));
    }
    let (step, bit): (&'static Step, u8) = match op {
        OP_MATCH_POLICY => (&TAIL_MATCH_POLICY, TAIL_1F),
        OP_BGOPS_ENABLE => (&TAIL_BGOPS_ENABLE, TAIL_22),
        OP_CANCEL => (&MATCH_SEQUENCE[MATCH_STEPS - 1], TAIL_0B),
        OP_SAVE_BIOLOCKOUT => (&SAVE_BIOLOCKOUT, TAIL_70),
        OP_BGOPS_RESULT => (&TAIL_BGOPS_RESULT, TAIL_21),
        _ => return Err(Error::Unexpected("pass tail: opcode not whitelisted after the verdict")),
    };
    if sent & bit != 0 {
        return Err(Error::Unexpected("pass tail: word already sent for this pass"));
    }
    match bit {
        TAIL_1F | TAIL_22 | TAIL_21 if !v.tail_macos => {
            return Err(Error::Unexpected("pass tail: 0x1f/0x22/0x21 need match_variant bit6 (macOS tail)"));
        }
        TAIL_1F if sent != 0 => return Err(Error::Unexpected("pass tail: 0x1f must be the first word after the verdict")),
        TAIL_22 if sent != TAIL_1F => return Err(Error::Unexpected("pass tail: 0x22 must directly follow 0x1f")),
        TAIL_0B | TAIL_70 | TAIL_21 if v.tail_macos && sent & TAIL_22 == 0 => {
            return Err(Error::Unexpected("pass tail: 0x0b/0x70/0x21 only after 0x1f 0x22 (macOS tail)"));
        }
        TAIL_70 if !v.play_70 => return Err(Error::Unexpected("pass tail: 0x70 needs match_variant bit5")),
        TAIL_21 if !tag03 => return Err(Error::Unexpected("pass tail: 0x21 only after a TAG 0x03 notification")),
        _ => {}
    }
    Ok((step, bit))
}

/// lockState (mot 16 bits `PARAM << 8 | TYPE` de la dernière notif `< 0x08 TAG 0x01` de l'uid) compatible avec une passe
/// de plus : bit 0x0200 posé (0x0208 / 0x0209 / 0x0228 sous macOS) et aucun bit de verrouillage biométrique (0x0045).
/// Rend la raison du refus sinon.
pub fn pass_lock_ok(lock: Option<u16>) -> core::result::Result<(), &'static str> {
    match lock {
        None => Err("aucune notification lockState reçue pour l'uid"),
        Some(ls) if ls & LOCK_UNLOCKED == 0 => Err("le lockState de l'uid a quitté 0x02xx (uid plus déverrouillé)"),
        Some(ls) if ls & LOCK_BIOLOCKOUT_BITS != 0 => Err("lockState de verrouillage biométrique (bits 0x40/0x04, 0x0045 sous macOS)"),
        Some(_) => Ok(()),
    }
}

/// Porte du `0x23` d'une passe SUIVANTE (la passe courante a rendu son verdict). `started` = passes déjà commencées,
/// `sent` = bits `TAIL_*` de la passe courante. Refus (rien n'est envoyé) si : plafond `max_passes` atteint ; fin de
/// passe incomplète (`0x1f` + `0x22` en fin macOS ; `0x70` si `v.play_70` : 68/68 sous macOS) ; lockState incompatible.
pub fn check_next_pass(v: &MatchVariant, max_passes: u32, started: u32, sent: u8, lock: Option<u16>) -> core::result::Result<(), &'static str> {
    if max_passes == 0 || max_passes > MATCH_PASSES_MAX {
        return Err("match_passes hors bornes");
    }
    if started >= max_passes {
        return Err("nombre de passes déclaré (match_passes) atteint");
    }
    if v.tail_macos && sent & (TAIL_1F | TAIL_22) != (TAIL_1F | TAIL_22) {
        return Err("fin de passe incomplète : 0x1f et 0x22 non envoyés (fin macOS)");
    }
    if v.play_70 && sent & TAIL_70 == 0 {
        return Err("fin de passe incomplète : 0x70 non envoyé");
    }
    pass_lock_ok(lock)
}

// --- mk30 : image refusée au `0x07` → reprise `0x22` puis nouvelle capture `0x23` -------------------------------------
// VU macOS 13.5 (15 fois : C3 ×2, C6, C8 ×3, C11 ×6, C16 ×2, C20) : après un `0x07` dont la réponse a `+0x06/+0x07` ≠
// `01 01` (et `+0x02` = 2), l'AP n'envoie NI `0x28` NI `0x09` : `0x22`, puis `0x23 0x06 0x65 0x07` d'une nouvelle image.
// Toutes les réponses avec `+0x06/+0x07 = 01 01` sont suivies du `0x09` (ou du `0x28`). VU natif mk29 (02:55, passe 3) :
// `+0x02 = 2`, `+0x06 = 00 00`, `0x09` forcé → `TAG 0xff` code 0x191, aucun SAVE. Règle retenue (plus stricte que macOS,
// qui envoie aussi le `0x09` après `+0x02 = 2`/`3` avec `01 01`) : exploitable SEULEMENT si `+0x02 = 0` ET `01 01`.
/// Classement de la réponse au `0x07` (`imgProcResFull`). Seuls `+0x02` et `+0x06/+0x07` sont lus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImgResult {
    /// `+0x02 = 0` et `+0x06/+0x07 = 01 01` : le `0x09` peut partir.
    Usable,
    /// Réponse non vide, autre forme : image refusée → reprise `0x22` (jamais de `0x28` / `0x09`).
    Retry,
    /// Réponse vide (`TAG 0xff`) : erreur ; seul le `0x0b` de clôture reste admis.
    Error,
}
pub const IMG_RESULT_MODE_OFF: usize = 0x02;
pub const IMG_RESULT_FLAGS_OFF: usize = 0x06;
pub fn classify_img_result(r: &[u8]) -> ImgResult {
    if r.is_empty() {
        return ImgResult::Error;
    }
    let mode0 = r.get(IMG_RESULT_MODE_OFF) == Some(&0);
    let flags = r.get(IMG_RESULT_FLAGS_OFF..IMG_RESULT_FLAGS_OFF + 2) == Some(&[1u8, 1][..]);
    if mode0 && flags { ImgResult::Usable } else { ImgResult::Retry }
}
/// Rang de la porte de match juste après le `0x07` (`0x23 0x06 0x65 0x07` acceptés).
pub const RANK_AFTER_IMG_RESULT: usize = 4;
/// Porte du `0x28` / `0x09` : seulement après un `0x07` exploitable. Tout autre opcode : rien à dire ici.
pub fn check_match_img(op: u8, img: Option<ImgResult>) -> Result<()> {
    if (op == OP_CACHE_CAPTURE || op == OP_HANDLE_MATCH) && img != Some(ImgResult::Usable) {
        return Err(Error::Unexpected("match pass: 0x28/0x09 only after a usable 0x07 (+0x02 = 0, +0x06/+0x07 = 01 01)"));
    }
    Ok(())
}
/// Porte du `0x22` de reprise : vide, juste après le `0x07` (`next` = `RANK_AFTER_IMG_RESULT`), image `Retry`.
pub fn check_retry_bgops(next: usize, img: Option<ImgResult>, op: u8, payload: &[u8]) -> Result<&'static Step> {
    if op != OP_BGOPS_ENABLE || !payload.is_empty() {
        return Err(Error::Unexpected("retry: only an empty 0x22"));
    }
    if next != RANK_AFTER_IMG_RESULT || img != Some(ImgResult::Retry) {
        return Err(Error::Unexpected("retry: 0x22 only right after a 0x07 whose image was refused"));
    }
    Ok(&TAIL_BGOPS_ENABLE)
}
/// Porte du `0x23` qui suit une reprise : plafond `match_passes` (la reprise compte comme une passe) et lockState.
pub fn check_retry_pass(max_passes: u32, started: u32, lock: Option<u16>) -> core::result::Result<(), &'static str> {
    if max_passes == 0 || max_passes > MATCH_PASSES_MAX {
        return Err("match_passes hors bornes");
    }
    if started >= max_passes {
        return Err("nombre de passes déclaré (match_passes) atteint");
    }
    pass_lock_ok(lock)
}

/// Le 0x06 token-less de la variante `v` pour le compte `uid`. Variante par défaut = `build_match_params(uid, handle)`
/// octet pour octet. Seuls trois champs peuvent différer : `+0x00` (0 ou 0x01), `+0x04` (0 ou 1), `+0x67` (uid ou -1).
pub fn build_match_params_v(uid: u32, handle: u64, v: &MatchVariant) -> [u8; MATCH_PARAMS_LEN] {
    let mut b = build_match_params(if v.uid_any { MATCH_NO_MATCH_UID } else { uid }, handle);
    if v.for_unlock {
        b[MATCH_FLAGS_OFF..MATCH_FLAGS_OFF + 4].copy_from_slice(&MATCH_FLAG_FOR_UNLOCK.to_le_bytes());
    }
    if v.postpone {
        b[MATCH_POSTPONE_OFF] = 1;
    }
    b
}

/// Porte noyau STRICTE du 0x06 (allow_sks=25) : la trame doit être EXACTEMENT celle de la variante déclarée — octet pour
/// octet `build_match_params_v(uid, handle, v)`, seul le handle de corrélation `+0x40` étant libre. Donc : longueur 0x97
/// (pas de bloc jeton), acmLen `+0x93` = 0, matchFlags ∈ {0, 0x01} selon `v` (bits 1/3/4 impossibles, bit3
/// ForCredentialSet compris), `+0x04` ∈ {0, 1} selon `v`, uid ∈ {`uid`, 0xffffffff} selon `v`, tout le reste comme mk24.
pub fn check_match_params_exact(b: &[u8], uid: u32, v: &MatchVariant) -> Result<()> {
    check_match_params_probe(b)?;
    let mut h = [0u8; 8];
    h.copy_from_slice(&b[MATCH_HANDLE_OFF..MATCH_HANDLE_OFF + 8]);
    let want = build_match_params_v(uid, u64::from_le_bytes(h), v);
    if b != &want[..] {
        return Err(Error::Unexpected("match 0x06: frame differs from the declared match_variant form (only +0x40 is free)"));
    }
    Ok(())
}

// --- X2-C (allow_sks=37) : le 0x06 qui nomme un contexte ACM, `docs/x2c_match_context.md` §1.4 --------------------------
// Forme VUE sous macOS (déverrouillage), JAMAIS JOUÉE en natif. Bâtie par le noyau seul, à partir de la trame de service déjà
// admise par `check_match_v` : l'espace utilisateur ne peut pas la demander, toutes les portes ci-dessus la refusent.

pub const MATCH_PARAMS_HANDLE_LEN: usize = MATCH_PARAMS_LEN + MATCH_HANDLE_BLOCK_LEN;
/// `+0x93` et taille du bloc `+0x97`.
pub const MATCH_HANDLE_BLOCK_LEN: usize = 16;
/// matchFlags VU au déverrouillage. Bit 0 ForUnlock, bit 3 ForCredentialSet, bit 7 INCONNU : ne pas simplifier.
pub const MATCH_FLAGS_WITH_HANDLE: u32 = 0x89;

/// Trame de service `service` (0x97 o, uid 1000, aucune variante) avec les quatre différences du §1.4.
pub fn with_match_handle(service: &[u8], h: &[u8; MATCH_HANDLE_BLOCK_LEN]) -> Result<[u8; MATCH_PARAMS_HANDLE_LEN]> {
    check_match_params_exact(service, J36_ENROLL_UID, &MatchVariant::default())?;
    if *h == [0; MATCH_HANDLE_BLOCK_LEN] {
        return Err(Error::Unexpected("match 0x06: no context handle"));
    }
    let mut b = [0u8; MATCH_PARAMS_HANDLE_LEN];
    b[..MATCH_PARAMS_LEN].copy_from_slice(service);
    b[MATCH_FLAGS_OFF..MATCH_FLAGS_OFF + 4].copy_from_slice(&MATCH_FLAGS_WITH_HANDLE.to_le_bytes());
    b[MATCH_ACM_LEN_OFF..MATCH_PARAMS_LEN].copy_from_slice(&(MATCH_HANDLE_BLOCK_LEN as u32).to_le_bytes());
    b[MATCH_PARAMS_LEN..].copy_from_slice(h);
    Ok(b)
}

/// Contrôle de la copie relue dans A8 : les quatre différences à leur place, la trame de service partout ailleurs.
pub fn check_match_handle(b: &[u8], service: &[u8], h: &[u8; MATCH_HANDLE_BLOCK_LEN]) -> Result<()> {
    if b.len() != MATCH_PARAMS_HANDLE_LEN || service.len() != MATCH_PARAMS_LEN {
        return Err(Error::Unexpected("match 0x06 with a handle: length"));
    }
    let same = b[MATCH_FLAGS_OFF + 4..MATCH_ACM_LEN_OFF] == service[MATCH_FLAGS_OFF + 4..MATCH_ACM_LEN_OFF];
    let four = b[..4] == [0x89, 0, 0, 0] && b[MATCH_ACM_LEN_OFF..MATCH_PARAMS_LEN] == [0x10, 0, 0, 0] && b[MATCH_PARAMS_LEN..] == *h;
    if !same || !four {
        return Err(Error::Unexpected("match 0x06 with a handle: not the expected form"));
    }
    Ok(())
}

/// gt_packet du 0x06 de 0xa7 o. À part de `build_packet`, dont la borne `MAX_CMD` reste 0x97 pour tout le reste.
pub fn match_handle_packet(b: &[u8; MATCH_PARAMS_HANDLE_LEN]) -> [u8; OOL_HDR + MATCH_PARAMS_HANDLE_LEN] {
    let mut out = [0u8; OOL_HDR + MATCH_PARAMS_HANDLE_LEN];
    let len = b.len() as u32;
    out[..OOL_HDR].copy_from_slice(&OolHeader { valid: 1, total: len, offset: 0, ty: u32::from(OP_IMG_PARAMS), len }.to_bytes());
    out[OOL_HDR..].copy_from_slice(b);
    out
}

/// Porte d'une commande de la passe (allow_sks=25). Comme `check_match`, avec : 0x06 contrôlé par
/// `check_match_params_exact`, et si `v.skip_28` le rang du 0x28 est SAUTÉ (le 0x28 n'est alors plus admis du tout).
pub fn check_match_v(next: usize, op: u8, payload: &[u8], uid: u32, v: &MatchVariant) -> Result<&'static Step> {
    const RANK_28: usize = 4;
    let rank = if v.skip_28 && next >= RANK_28 { next + 1 } else { next };
    let s = check_match(rank, op, payload)?;
    if op == OP_IMG_PARAMS {
        check_match_params_exact(payload, uid, v)?;
    }
    Ok(s)
}

/// True if `s` is one of the MATCH_SEQUENCE steps (used by the kernel to tolerate a `TAG 0xff` reply on a match step
/// as a raw, benign terminator — the SEP answers 0xff to 0x28, and may to 0x07/0x09 — instead of Halting, so the pass
/// reaches the verdict and the error code is captured).
pub fn is_match_step(s: &Step) -> bool {
    MATCH_SEQUENCE.iter().any(|m| core::ptr::eq(m, s))
}

/// Verdict read from the 0x09 `match_info_t` reply (docs/match_pass_wire.md §3). Only uid (+0x00) and the 16-byte
/// template id (+0x04) are read; the ~3200 bytes of image metadata are NEVER decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchVerdict {
    /// uid positive AND template id non-zero: the SEP matched the finger to that uid.
    Match { uid: u32 },
    /// uid 0xffffffff AND template id all-zero: no match.
    NoMatch,
    /// Any other shape (wrong length, or an incoherent uid/id mix): non-conforming -> fail-closed.
    NonConforming(&'static str),
}

/// Decodes a `match_info_t` reply into a 3-state verdict. Fail-closed: a reply that is not exactly 0xca2 bytes, or
/// whose uid/template-id do not agree, is `NonConforming` (the caller must STOP, not guess).
pub fn decode_match_info(b: &[u8]) -> MatchVerdict {
    if b.len() != MATCH_INFO_LEN {
        return MatchVerdict::NonConforming("match_info_t length != 0xca2");
    }
    let uid = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let id_nonzero = b[MATCH_TEMPLATE_ID].iter().any(|&x| x != 0);
    match (uid, id_nonzero) {
        (MATCH_NO_MATCH_UID, false) => MatchVerdict::NoMatch,
        (MATCH_NO_MATCH_UID, true) => MatchVerdict::NonConforming("no-match uid but non-zero template id"),
        (_, true) => MatchVerdict::Match { uid },
        (_, false) => MatchVerdict::NonConforming("positive uid but zero template id"),
    }
}

/// Non-secret summary of a 0x09 reply, for the logs (kernel and sbiod): its length; the uid at +0x00 ONLY when the
/// reply has the `match_info_t` size; length and sha256/8 of everything else (the template id and the image metadata
/// are never printed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchSummary {
    pub len: usize,
    /// `Some(uid)` iff `len == MATCH_INFO_LEN` (0x1f5 expected for a match of uid 501, 0xffffffff = not recognised).
    pub uid: Option<u32>,
    /// Bytes covered by `rest_sha8`: `b[4..]` for a `match_info_t`, the whole reply otherwise.
    pub rest_len: usize,
    pub rest_sha8: [u8; 8],
}

pub fn summarize_match_reply(b: &[u8]) -> MatchSummary {
    let uid = if b.len() == MATCH_INFO_LEN { Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]])) } else { None };
    let rest = if uid.is_some() { &b[4..] } else { b };
    let mut h = crate::hash::Sha256::new();
    h.update(rest);
    let d = h.finalize();
    let mut rest_sha8 = [0u8; 8];
    rest_sha8.copy_from_slice(&d[..8]);
    MatchSummary { len: b.len(), uid, rest_len: rest.len(), rest_sha8 }
}

// --- J41 (allow_sks=32, `docs/native_enroll_j41.md`) : enrôlement d'un doigt après le 0x03 accepté, puis match -------
// Source : trace ENR `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll` L6003-L6683 (uid 0x1f6, 7 poses
// accumulées sur 7 captures) et 2F `traces/20261206-015145_hv-13_7_8-2nd-finger` L3897-L4250 (10 captures, 1 refusée).
// Lu dans les tampons OOL (longueurs, octets de structure, égalités ; aucun gabarit, aucun credential).
// VU, par capture de la phase d'enrôlement : `0x23` vide, `0x06` 0x97 o, `0x65` image 0x7200 o, `0x07` vide → 0xc0 o,
// `0x28` vide → TAG 0xff, puis `0x08` vide → `enrollment_info_t` 0xc98 o SI le `0x07` a rendu `+0x02 = 0` et `01 01`
// (2F L4084 : image refusée → `0x28` puis `0x22`, pas de `0x08`), puis `0x22` vide. Le `0x06` de l'enrôlement (14/14) :
// `+0x07 = 1`, `+0x13 = 1` (mode Enroll), `+0x40` u64 de corrélation (recopié par le SEP au `0x07 +0x44`), `+0x4f = 1`,
// tout le reste à zéro : pas d'uid (`+0x67 = 0`), pas de jeton (`+0x93 = 0`). `enrollment_info_t` : `+0x00` u16 = 0
// pendant, 1 à la fin ; `+0x02` u16 erreur (0 sur 17/17) ; `+0x04` u16 progression (0x3c..0xff, non monotone stricte en
// 2F) ; `+0xbfe` u32 « complete » (0 puis 1) ; `+0xc02` u32 = uid du gabarit (0x1f6) ; `+0xc06` 16 o = identifiant du
// gabarit (jamais lu ici). Le reste (0xbf4 o à +0x0a) n'est jamais lu. L'image refusée (+0x02 = 2, `00 00`) n'est pas
// un échec d'enrôlement : la capture suivante repart du `0x23`.
// Phase de match (DÉDUIT, J41 seulement) : la passe token-less de mk30 (`build_match_params(uid)`), pour l'uid du
// keybag natif ; fin de passe `0x1f`, `0x22` comme les 6 passes de la phase B d'ENR (L6463-L6673), SANS `0x70` ; fin
// de session : un `0x0b` (ENR L6675). Ni `0x27`, ni `0x6c`/`0x37` (sauvegarde de catacombe), ni `0x54`, ni `0x70`.
/// Niveau `allow_sks` de J41.
pub const J41_LEVEL: u32 = 32;
/// handleEnrollment (`source: kext`) : vide → `enrollment_info_t`.
pub const OP_HANDLE_ENROLL: u8 = 0x08;
/// Taille de `enrollment_info_t` (VU 17/17 réponses ENR + 2F ; assert kext `sizeof(enrollment_info_t)`).
pub const ENROLL_INFO_LEN: usize = 0xC98;
pub const ENROLL_INFO_DONE_OFF: usize = 0x00;
pub const ENROLL_INFO_ERR_OFF: usize = 0x02;
pub const ENROLL_INFO_PROGRESS_OFF: usize = 0x04;
pub const ENROLL_INFO_COMPLETE_OFF: usize = 0xBFE;
pub const ENROLL_INFO_UID_OFF: usize = 0xC02;
/// Octet « mode Enroll » du 0x06 (`getCommandMode` 3, VU 14/14 poses d'enrôlement).
pub const ENROLL_DEVSTATE_OFF: usize = 0x13;
/// Captures au plus pendant l'enrôlement (ENR 7, 2F 10 ; le SEP décide de la fin, l'AP borne).
pub const J41_MAX_ATTEMPTS: u32 = 24;
/// Passes de match au plus après l'enrôlement, et refus au plus (5 refus verrouillent la biométrie sous macOS).
pub const J41_MAX_PASSES: u32 = 3;
pub const J41_MAX_REFUS: u32 = 2;
pub static J41_HANDLE_ENROLL: Step = step(OP_HANDLE_ENROLL, "handleEnrollment", 0, Some(&[]), (0, MAX_REPLY));

/// True pour le Step propre à J41 (le noyau tolère un `TAG 0xff` dessus comme sur une étape de match).
pub fn is_j41_step(s: &Step) -> bool {
    core::ptr::eq(s, &J41_HANDLE_ENROLL)
}

/// Le 0x06 d'une capture d'enrôlement (forme VU 14/14) : `+0x07 = 1`, `+0x13 = 1`, `+0x40` = `handle`, `+0x4f = 1`.
pub fn build_enroll_params(handle: u64) -> [u8; MATCH_PARAMS_LEN] {
    let mut b = [0u8; MATCH_PARAMS_LEN];
    b[MATCH_FIRSTIMAGE_OFF] = 1;
    b[ENROLL_DEVSTATE_OFF] = 1;
    b[MATCH_HANDLE_OFF..MATCH_HANDLE_OFF + 8].copy_from_slice(&handle.to_le_bytes());
    b[MATCH_BIODEVICE_OFF] = 1;
    b
}

/// Porte du 0x06 d'enrôlement : octet pour octet `build_enroll_params`, seul `+0x40` (8 o) libre.
pub fn check_enroll_params(b: &[u8]) -> Result<()> {
    if b.len() != MATCH_PARAMS_LEN {
        return Err(Error::Unexpected("J41 enroll 0x06: length != 0x97"));
    }
    let mut h = [0u8; 8];
    h.copy_from_slice(&b[MATCH_HANDLE_OFF..MATCH_HANDLE_OFF + 8]);
    if b != &build_enroll_params(u64::from_le_bytes(h))[..] {
        return Err(Error::Unexpected("J41 enroll 0x06: frame differs from the enroll form (only +0x40 is free)"));
    }
    Ok(())
}

/// Lecture d'une réponse au 0x08 (seuls `+0x00`, `+0x02`, `+0x04`, `+0xbfe`, `+0xc02` sont lus).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollFold {
    /// Pose intégrée, enrôlement pas fini ; progression `+0x04`.
    Progress(u16),
    /// `+0xbfe` ≠ 0 et `+0x00` = 1 : gabarit complet pour `uid` (`+0xc02`).
    Complete { uid: u32, progress: u16 },
    /// `+0x02` ≠ 0.
    Error(u16),
    /// Longueur ≠ 0xc98 (réponse vide = TAG 0xff) ou drapeaux incohérents.
    NonConforming(&'static str),
}

pub fn decode_enroll_info(b: &[u8]) -> EnrollFold {
    if b.len() != ENROLL_INFO_LEN {
        return EnrollFold::NonConforming("0x08 reply is not an enrollment_info_t (0xc98 bytes)");
    }
    let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
    let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    let (done, err, progress) = (u16_at(ENROLL_INFO_DONE_OFF), u16_at(ENROLL_INFO_ERR_OFF), u16_at(ENROLL_INFO_PROGRESS_OFF));
    if err != 0 {
        return EnrollFold::Error(err);
    }
    match (done, u32_at(ENROLL_INFO_COMPLETE_OFF) != 0) {
        (0, false) => EnrollFold::Progress(progress),
        (1, true) => EnrollFold::Complete { uid: u32_at(ENROLL_INFO_UID_OFF), progress },
        _ => EnrollFold::NonConforming("0x08: +0x00 and +0xbfe disagree"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum J41Phase {
    /// Captures d'enrôlement (0x23 0x06 0x65 0x07 0x28 [0x08] 0x22) jusqu'au `Complete`.
    Enroll,
    /// Passes de match token-less de l'uid enrôlé.
    Match,
    /// J42a seulement : sauvegarde de la catacombe après « complete » (`J42A_FINALIZE`, dans l'ordre), puis 0x0b.
    Finalize,
    /// Après une réponse hors forme : seul le 0x0b de clôture est admis.
    Closing,
    /// Après le 0x0b : plus rien.
    Closed,
}

/// Ce qu'une réponse a changé (pour le journal ; jamais de contenu).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum J41Event {
    Step,
    Image(ImgResult),
    Fold(EnrollFold),
    Verdict(MatchVerdict),
    AttemptEnd,
    PassEnd,
    Closed,
    /// J42a : réponse d'une requête de la finalisation (opcode), sans contenu lu.
    FinStep(u8),
    /// J42a : export `0x6c` conforme (LTFC, uid attendu) ; `system` = catacombe 0xffffffff ; `len` = total.
    Exported { system: bool, len: usize },
    /// J42a : réponse `0x70` conforme (magic HRLB) ; fin de la finalisation, seul le 0x0b reste admis.
    Hrlb(usize),
}

/// Porte J41 : état pur, même code dans le noyau (autorité) et dans sbiod (tests). `admit` ne change rien ; `on_reply`
/// avance l'état quand la réponse de la commande admise est complète (réponse vide = TAG 0xff).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct J41Gate {
    pub uid: u32,
    pub phase: J41Phase,
    /// Rang dans la capture / passe courante (0 = le prochain mot est un 0x23).
    pub rank: u8,
    pub img: Option<ImgResult>,
    pub attempts: u32,
    pub folds: u32,
    pub progress: u16,
    pub enrolled: bool,
    pub passes: u32,
    pub matches: u32,
    pub refus: u32,
    /// J42a : après « complete », finalisation (`J42A_FINALIZE`) au lieu des passes de match.
    pub finalize: bool,
    /// J42a : identifiant du gabarit rendu par le 0x08 « complete » (`+0xc06`), recopié tel quel dans le 0x54. Jamais
    /// journalisé.
    pub tid: [u8; TEMPLATE_ID_LEN],
    /// J42a : rang dans `J42A_FINALIZE` (0 = le prochain mot est le 0x2b).
    pub fin: u8,
    /// J42a : exports `0x6c` conformes reçus (utilisateur, système).
    pub exported_user: bool,
    pub exported_system: bool,
}

impl J41Gate {
    pub const fn new(uid: u32) -> Self {
        J41Gate {
            uid,
            phase: J41Phase::Enroll,
            rank: 0,
            img: None,
            attempts: 0,
            folds: 0,
            progress: 0,
            enrolled: false,
            passes: 0,
            matches: 0,
            refus: 0,
            finalize: false,
            tid: [0; TEMPLATE_ID_LEN],
            fin: 0,
            exported_user: false,
            exported_system: false,
        }
    }

    /// J42a (allow_sks=33) : mêmes captures que J41, puis, au « complete », la finalisation `J42A_FINALIZE` (au lieu des
    /// passes de match), puis le 0x0b.
    pub const fn new_j42a(uid: u32) -> Self {
        let mut g = Self::new(uid);
        g.finalize = true;
        g
    }

    /// `lock` = dernier lockState notifié pour `uid` (TAG 0x01, `PARAM << 8 | TYPE`), exigé avant chaque passe de match.
    pub fn admit(&self, op: u8, payload: &[u8], lock: Option<u16>) -> Result<&'static Step> {
        let empty = |s: &'static Step| -> Result<&'static Step> {
            if payload.is_empty() { Ok(s) } else { Err(Error::Unexpected("J41: this command carries no payload")) }
        };
        if self.phase == J41Phase::Closed {
            return Err(Error::Unexpected("J41: session closed (0x0b sent)"));
        }
        if op == OP_CANCEL {
            return empty(&MATCH_SEQUENCE[MATCH_STEPS - 1]);
        }
        let usable = self.img == Some(ImgResult::Usable);
        let retry = self.img == Some(ImgResult::Retry);
        match (self.phase, self.rank, op) {
            (J41Phase::Closing, _, _) => Err(Error::Unexpected("J41: only the closing 0x0b is admitted")),
            (J41Phase::Finalize, _, _) => check_j42a_finalize(self.fin, op, payload, self.uid, &self.tid),
            (J41Phase::Enroll, 0, OP_ASYNC_CAPTURE) if self.attempts < J41_MAX_ATTEMPTS => empty(&MATCH_SEQUENCE[0]),
            (J41Phase::Enroll, 0, OP_ASYNC_CAPTURE) => Err(Error::Unexpected("J41: capture budget reached")),
            (J41Phase::Match, 0, OP_ASYNC_CAPTURE) => {
                if self.passes >= J41_MAX_PASSES || self.refus >= J41_MAX_REFUS {
                    return Err(Error::Unexpected("J41: match pass budget reached"));
                }
                pass_lock_ok(lock).map_err(Error::Unexpected)?;
                empty(&MATCH_SEQUENCE[0])
            }
            (J41Phase::Enroll, 1, OP_IMG_PARAMS) => check_enroll_params(payload).map(|()| &MATCH_SEQUENCE[1]),
            (J41Phase::Match, 1, OP_IMG_PARAMS) => check_match_params_exact(payload, self.uid, &MatchVariant::default()).map(|()| &MATCH_SEQUENCE[1]),
            (_, 2, OP_IMAGE) if payload.len() == MATCH_IMAGE_TOTAL => Ok(&MATCH_SEQUENCE[2]),
            (_, 2, OP_IMAGE) => Err(Error::Unexpected("J41: 0x65 must carry one whole image (0x7200 bytes)")),
            (_, 3, OP_IMG_RESULT) => empty(&MATCH_SEQUENCE[3]),
            (J41Phase::Enroll, 4, OP_CACHE_CAPTURE) if usable || retry => empty(&MATCH_SEQUENCE[4]),
            (J41Phase::Enroll, 5, OP_HANDLE_ENROLL) if usable => empty(&J41_HANDLE_ENROLL),
            (J41Phase::Enroll, 5, OP_BGOPS_ENABLE) if retry => empty(&TAIL_BGOPS_ENABLE),
            (J41Phase::Enroll, 6, OP_BGOPS_ENABLE) => empty(&TAIL_BGOPS_ENABLE),
            (J41Phase::Match, 4, OP_CACHE_CAPTURE) if usable => empty(&MATCH_SEQUENCE[4]),
            (J41Phase::Match, 4, OP_BGOPS_ENABLE) if retry => empty(&TAIL_BGOPS_ENABLE),
            (J41Phase::Match, 5, OP_HANDLE_MATCH) => empty(&MATCH_SEQUENCE[5]),
            (J41Phase::Match, 6, OP_MATCH_POLICY) => empty(&TAIL_MATCH_POLICY),
            (J41Phase::Match, 7, OP_BGOPS_ENABLE) => empty(&TAIL_BGOPS_ENABLE),
            _ => Err(Error::Unexpected("J41: opcode out of order or not whitelisted")),
        }
    }

    /// Réponse complète de la commande `op` admise par `admit` (vide = TAG 0xff).
    pub fn on_reply(&mut self, op: u8, reply: &[u8]) -> J41Event {
        if op == OP_CANCEL {
            self.phase = J41Phase::Closed;
            return J41Event::Closed;
        }
        if self.phase == J41Phase::Finalize {
            return self.on_finalize_reply(op, reply);
        }
        let end_of_unit = |g: &mut J41Gate| {
            g.rank = 0;
            g.img = None;
        };
        match (self.phase, op) {
            (J41Phase::Enroll, OP_ASYNC_CAPTURE) => {
                self.attempts += 1;
                self.rank = 1;
                J41Event::Step
            }
            (J41Phase::Match, OP_ASYNC_CAPTURE) => {
                self.passes += 1;
                self.rank = 1;
                J41Event::Step
            }
            (_, OP_IMG_PARAMS) | (_, OP_IMAGE) => {
                self.rank += 1;
                J41Event::Step
            }
            (_, OP_IMG_RESULT) => {
                let img = classify_img_result(reply);
                self.img = Some(img);
                if img == ImgResult::Error {
                    self.phase = J41Phase::Closing;
                } else {
                    self.rank = 4;
                }
                J41Event::Image(img)
            }
            (_, OP_CACHE_CAPTURE) => {
                self.rank = 5;
                J41Event::Step
            }
            (J41Phase::Enroll, OP_HANDLE_ENROLL) => {
                let mut f = decode_enroll_info(reply);
                match f {
                    EnrollFold::Progress(p) => {
                        self.folds += 1;
                        self.progress = p;
                        self.rank = 6;
                    }
                    EnrollFold::Complete { uid, progress } if uid == self.uid => {
                        self.folds += 1;
                        self.progress = progress;
                        self.enrolled = true;
                        self.rank = 6;
                        if self.finalize {
                            // ENR L6333-L6337 : après le 0x08 « complete », macOS enchaîne 0x2b 0x39 0x22 … (le 0x22 de fin de
                            // capture est le 3e pas de la finalisation, pas un 0x22 en plus).
                            match enroll_template_id(reply) {
                                Some(t) => {
                                    self.tid = t;
                                    self.phase = J41Phase::Finalize;
                                    self.fin = 0;
                                    self.rank = 0;
                                    self.img = None;
                                }
                                None => {
                                    f = EnrollFold::NonConforming("0x08: complete without a template id (+0xc06 all zero)");
                                    self.phase = J41Phase::Closing;
                                }
                            }
                        }
                    }
                    EnrollFold::Complete { .. } => {
                        f = EnrollFold::NonConforming("0x08: complete for another uid");
                        self.phase = J41Phase::Closing;
                    }
                    EnrollFold::Error(_) | EnrollFold::NonConforming(_) => self.phase = J41Phase::Closing,
                }
                J41Event::Fold(f)
            }
            (J41Phase::Enroll, OP_BGOPS_ENABLE) => {
                end_of_unit(self);
                if self.enrolled {
                    self.phase = J41Phase::Match;
                }
                J41Event::AttemptEnd
            }
            (J41Phase::Match, OP_HANDLE_MATCH) => {
                let v = decode_match_info(reply);
                match v {
                    MatchVerdict::Match { uid } if uid == self.uid => {
                        self.matches += 1;
                        self.rank = 6;
                    }
                    MatchVerdict::NoMatch => {
                        self.refus += 1;
                        self.rank = 6;
                    }
                    _ => self.phase = J41Phase::Closing,
                }
                J41Event::Verdict(v)
            }
            (J41Phase::Match, OP_MATCH_POLICY) => {
                self.rank = 7;
                J41Event::Step
            }
            (J41Phase::Match, OP_BGOPS_ENABLE) => {
                end_of_unit(self);
                J41Event::PassEnd
            }
            _ => {
                self.phase = J41Phase::Closing;
                J41Event::Step
            }
        }
    }

    /// J42a : réponse complète au pas `self.fin` de `J42A_FINALIZE` (admis par `check_j42a_finalize`). Les exports `0x6c`
    /// doivent être un LTFC de l'uid demandé ; le `0x70` un HRLB ; les autres réponses ne sont pas lues. Hors forme →
    /// `Closing` (seul le 0x0b reste admis).
    fn on_finalize_reply(&mut self, op: u8, reply: &[u8]) -> J41Event {
        let Some(&(want_op, arg)) = J42A_FINALIZE.get(usize::from(self.fin)) else {
            self.phase = J41Phase::Closing;
            return J41Event::Step;
        };
        if op != want_op {
            self.phase = J41Phase::Closing;
            return J41Event::Step;
        }
        self.fin += 1;
        match (op, arg) {
            (OP_PREPARE_SAVE_CATACOMB, FinArg::CatUser) | (OP_PREPARE_SAVE_CATACOMB, FinArg::CatSystem) => {
                let system = arg == FinArg::CatSystem;
                let want = if system { CATACOMB_UID_NONE } else { self.uid };
                match catacomb_uid(reply) {
                    Ok(u) if u == want && reply.len() <= MAX_CMD_IN && reply.len().div_ceil(OOL_MAX_CHUNK) <= CALIB_FRAGS => {
                        if system {
                            self.exported_system = true;
                        } else {
                            self.exported_user = true;
                        }
                        J41Event::Exported { system, len: reply.len() }
                    }
                    _ => {
                        self.phase = J41Phase::Closing;
                        J41Event::Step
                    }
                }
            }
            (OP_SAVE_BIOLOCKOUT, _) => {
                self.phase = J41Phase::Closing;
                if reply.len() >= 8 && reply[..4] == BIOLOCKOUT_MAGIC {
                    J41Event::Hrlb(reply.len())
                } else {
                    J41Event::Step
                }
            }
            _ => J41Event::FinStep(op),
        }
    }
}

// --- J42a (allow_sks=33, `docs/native_enroll_j42.md`) : finalisation macOS d'un 1er doigt = sauvegarde de la catacombe ---
// Source : ENR `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll` L6337-L6401 (1er doigt de l'uid 0x1f6, catacombe
// système partie de 0x2d NoCatacomb comme en natif J39-J41), formes recoupées en 13.5 par C11
// `traces/20261108-025802_c11-doigt-tranchant` L2355-L2415 (0x6b 0x79 0x6c(uid) 0x37 0x33 0x36 0x6c(-1) 0x37, 0x2b).
// En-têtes `gt_packet_t` et mots de structure seulement (uid, 0xffffffff, longueurs, magics) ; aucun gabarit, aucun id
// de gabarit, aucun contenu de catacombe lu ou recopié. VU par pas (requête → réponse) :
//   0x2b uid (4 o) → 0x20 o | 0x39 ∅ → 0x1c o | 0x22 ∅ → ∅ | 0x54 uid + id de gabarit (0x14 o) → 0xbf4 o
//   | 0x6b ∅ → 0x18 o (13.5 : 0x10) | 0x79 ∅ → ∅ | 0x6c {uid, 0×5} (0x18 o) → LTFC de l'uid (ENR 0x2cb4, 1 fragment ;
//   C11 0x92cc, 3 fragments SEP→AP) | [EP 0x12 copy_keybag_uuid, NON joué ici] | 0x37 {uid, 0×5} → ∅ | 0x33 uid → 0x10 o
//   | 0x36 uid → 0x20 o | 0x6c {0xffffffff, 0×5} → LTFC système (ENR 0x11c, C11 0xf4) [ENR : 2 SAVE xART pendant ce 1er
//   export] | 0x37 {0xffffffff, 0×5} → ∅ [2 SAVE] | 0x70 ∅ → HRLB [1 SAVE].
// ENR enchaîne ensuite un 2e tour (0x6c uid, 0x27 avec le credential ACM, 0x7d, 0x37, 0x33, 0x36, 0x6c -1, 0x37 -1) :
// NON joué par J42a v1 (le 0x27 porte le credential scrd que seul le noyau détient ; J41 a matché sans 0x27). Variante
// documentée si le match du boot suivant échoue. Règle d'ordre côté AP (sbiod, pas vérifiable ici) : le blob d'un
// `0x6c` est écrit sur disque (fsync) AVANT le `0x37` qui le confirme (le `0x37` système déclenche les SAVE).
/// Niveaux `allow_sks` de J42 : 33 = J42a (enrôlement + finalisation + export), 34 = J42b (boot : import natif + match).
pub const J42A_LEVEL: u32 = 33;
pub const J42B_LEVEL: u32 = 34;
/// Identifiant du gabarit dans `enrollment_info_t` (`+0xc06`, 16 o ; = celui du 0x54, du 0x27 et du 0x06 de phase B, VU ENR).
pub const ENROLL_INFO_TID_OFF: usize = 0xC06;
pub const TEMPLATE_ID_LEN: usize = 16;
/// Opcodes de la finalisation (noms `source: kext` quand connus, sinon rôle DÉDUIT).
pub const OP_CACHE_PROTECTED_CONFIG: u8 = 0x2B;
pub const OP_CACHE_SYS_PROTECTED_CONFIG: u8 = 0x39;
pub const OP_TEMPLATE_TOPOLOGY: u8 = 0x54;
pub const OP_CATACOMB_STATE: u8 = 0x6B;
pub const OP_CATACOMB_GROUP_STATE: u8 = 0x79;
pub const OP_PREPARE_SAVE_CATACOMB: u8 = 0x6C;
pub const OP_CATACOMB_SAVED: u8 = 0x37;
pub const OP_FIN_QUERY_33: u8 = 0x33;
pub const OP_FIN_QUERY_36: u8 = 0x36;
/// Argument des 0x6c / 0x37 : u32 uid (ou 0xffffffff) puis 5 u32 nuls (VU ENR ×8, C11 ×4).
pub const CATACOMB_ARG_LEN: usize = 0x18;
/// Argument du 0x54 : u32 uid + id de gabarit 16 o (VU ENR ×2).
pub const TOPOLOGY_ARG_LEN: usize = 4 + TEMPLATE_ID_LEN;
/// Plus grande charge d'un pas de finalisation (0x18 o).
pub const FIN_ARG_MAX: usize = if TOPOLOGY_ARG_LEN > CATACOMB_ARG_LEN { TOPOLOGY_ARG_LEN } else { CATACOMB_ARG_LEN };

/// Forme de l'argument d'un pas de finalisation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinArg {
    /// Charge vide.
    Empty,
    /// u32 uid (4 o).
    Uid,
    /// u32 uid + id de gabarit (0x14 o).
    UidTid,
    /// {uid, 0×5} (0x18 o) : catacombe de l'uid.
    CatUser,
    /// {0xffffffff, 0×5} (0x18 o) : catacombe système.
    CatSystem,
}

/// J42a v1 : la finalisation, DANS L'ORDRE (ENR L6337-L6401, sans le copy_keybag_uuid EP 0x12).
pub const J42A_FINALIZE: [(u8, FinArg); 13] = [
    (OP_CACHE_PROTECTED_CONFIG, FinArg::Uid),
    (OP_CACHE_SYS_PROTECTED_CONFIG, FinArg::Empty),
    (OP_BGOPS_ENABLE, FinArg::Empty),
    (OP_TEMPLATE_TOPOLOGY, FinArg::UidTid),
    (OP_CATACOMB_STATE, FinArg::Empty),
    (OP_CATACOMB_GROUP_STATE, FinArg::Empty),
    (OP_PREPARE_SAVE_CATACOMB, FinArg::CatUser),
    (OP_CATACOMB_SAVED, FinArg::CatUser),
    (OP_FIN_QUERY_33, FinArg::Uid),
    (OP_FIN_QUERY_36, FinArg::Uid),
    (OP_PREPARE_SAVE_CATACOMB, FinArg::CatSystem),
    (OP_CATACOMB_SAVED, FinArg::CatSystem),
    (OP_SAVE_BIOLOCKOUT, FinArg::Empty),
];

/// X2-B (`docs/x2_refkey_protocol.md` §12, allow_sks=36) : les deux lectures de l'uid 1000 qui donnent les valeurs de la règle
/// `cbio`. Bornes larges : la longueur exacte (16 puis 32 o) est jugée par `x2b_gate`, sans arrêter le pilote.
pub static X2B_QUERIES: [Step; 2] = [
    step(OP_FIN_QUERY_33, "x2bQuery33(uid)", 4, None, (0, MAX_REPLY)),
    step(OP_FIN_QUERY_36, "x2bQuery36(uid)", 4, None, (0, MAX_REPLY)),
];

/// Porte à deux pas de X2-B : 0x33 (`rank` 0) puis 0x36 (`rank` 1), charge = uid 1000 exact. Rien d'autre.
pub fn check_x2b_query(rank: usize, op: u8, payload: &[u8]) -> Result<&'static Step> {
    let s = X2B_QUERIES.get(rank).ok_or(Error::Unexpected("X2-B query: both already sent"))?;
    if op != s.op {
        return Err(Error::Unexpected("X2-B query: opcode not expected at this rank"));
    }
    if payload != J36_ENROLL_UID.to_le_bytes() {
        return Err(Error::Unexpected("X2-B query: payload is not uid 1000"));
    }
    Ok(s)
}

pub fn is_x2b_query(step: &'static Step) -> bool {
    X2B_QUERIES.iter().any(|s| core::ptr::eq(s, step))
}

/// Les pas relayés (bornes de réponse larges : seules les réponses 0x6c / 0x70 sont contrôlées, par `on_reply`).
pub static J42A_STEPS: [Step; 13] = [
    step(OP_CACHE_PROTECTED_CONFIG, "cacheProtectedConfig", 4, None, (0, MAX_REPLY)),
    step(OP_CACHE_SYS_PROTECTED_CONFIG, "cacheSysProtectedConfig", 0, Some(&[]), (0, MAX_REPLY)),
    step(OP_BGOPS_ENABLE, "enableBgOps", 0, Some(&[]), (0, MAX_REPLY)),
    step(OP_TEMPLATE_TOPOLOGY, "requestTopologyOfTemplate", TOPOLOGY_ARG_LEN, None, (0, MAX_REPLY)),
    step(OP_CATACOMB_STATE, "getCatacombState", 0, Some(&[]), (0, MAX_REPLY)),
    step(OP_CATACOMB_GROUP_STATE, "getCatacombGroupState", 0, Some(&[]), (0, MAX_REPLY)),
    step(OP_PREPARE_SAVE_CATACOMB, "prepareSaveCatacomb(uid)", CATACOMB_ARG_LEN, None, (0, MAX_REPLY)),
    step(OP_CATACOMB_SAVED, "catacombSaved(uid)", CATACOMB_ARG_LEN, None, (0, MAX_REPLY)),
    step(OP_FIN_QUERY_33, "query33(uid)", 4, None, (0, MAX_REPLY)),
    step(OP_FIN_QUERY_36, "query36(uid)", 4, None, (0, MAX_REPLY)),
    step(OP_PREPARE_SAVE_CATACOMB, "prepareSaveCatacomb(system)", CATACOMB_ARG_LEN, None, (0, MAX_REPLY)),
    step(OP_CATACOMB_SAVED, "catacombSaved(system)", CATACOMB_ARG_LEN, None, (0, MAX_REPLY)),
    step(OP_SAVE_BIOLOCKOUT, "saveBioLockoutRecord", 0, Some(&[]), (0, MAX_REPLY)),
];

/// True pour un pas de la finalisation J42a (le noyau tolère un `TAG 0xff` dessus : la porte décide ensuite).
pub fn is_j42a_step(s: &Step) -> bool {
    J42A_STEPS.iter().any(|x| core::ptr::eq(s, x))
}

/// Identifiant du gabarit d'un `enrollment_info_t` « complete » (`+0xc06`) ; `None` si la réponse est trop courte ou
/// l'identifiant tout à zéro.
pub fn enroll_template_id(b: &[u8]) -> Option<[u8; TEMPLATE_ID_LEN]> {
    let t = b.get(ENROLL_INFO_TID_OFF..ENROLL_INFO_TID_OFF + TEMPLATE_ID_LEN)?;
    if t.iter().all(|&x| x == 0) {
        return None;
    }
    let mut o = [0u8; TEMPLATE_ID_LEN];
    o.copy_from_slice(t);
    Some(o)
}

/// {uid, 0×5} des 0x6c / 0x37.
pub fn build_catacomb_arg(uid: u32) -> [u8; CATACOMB_ARG_LEN] {
    let mut b = [0u8; CATACOMB_ARG_LEN];
    b[..4].copy_from_slice(&uid.to_le_bytes());
    b
}

/// uid + id de gabarit du 0x54.
pub fn build_topology_arg(uid: u32, tid: &[u8; TEMPLATE_ID_LEN]) -> [u8; TOPOLOGY_ARG_LEN] {
    let mut b = [0u8; TOPOLOGY_ARG_LEN];
    b[..4].copy_from_slice(&uid.to_le_bytes());
    b[4..].copy_from_slice(tid);
    b
}

/// Charge attendue au pas `rank` (écrite dans `out`, longueur rendue). Même fonction pour sbiod (construction) et la porte.
pub fn j42a_finalize_payload(rank: u8, uid: u32, tid: &[u8; TEMPLATE_ID_LEN], out: &mut [u8; FIN_ARG_MAX]) -> Option<(u8, usize)> {
    let &(op, arg) = J42A_FINALIZE.get(usize::from(rank))?;
    *out = [0u8; FIN_ARG_MAX];
    let n = match arg {
        FinArg::Empty => 0,
        FinArg::Uid => {
            out[..4].copy_from_slice(&uid.to_le_bytes());
            4
        }
        FinArg::UidTid => {
            out[..TOPOLOGY_ARG_LEN].copy_from_slice(&build_topology_arg(uid, tid));
            TOPOLOGY_ARG_LEN
        }
        FinArg::CatUser => {
            out[..CATACOMB_ARG_LEN].copy_from_slice(&build_catacomb_arg(uid));
            CATACOMB_ARG_LEN
        }
        FinArg::CatSystem => {
            out[..CATACOMB_ARG_LEN].copy_from_slice(&build_catacomb_arg(CATACOMB_UID_NONE));
            CATACOMB_ARG_LEN
        }
    };
    Some((op, n))
}

/// Porte d'un pas de finalisation : opcode = celui du rang `rank`, charge = octet pour octet `j42a_finalize_payload`.
pub fn check_j42a_finalize(rank: u8, op: u8, payload: &[u8], uid: u32, tid: &[u8; TEMPLATE_ID_LEN]) -> Result<&'static Step> {
    let mut want = [0u8; FIN_ARG_MAX];
    let Some((want_op, n)) = j42a_finalize_payload(rank, uid, tid, &mut want) else {
        return Err(Error::Unexpected("J42a: finalisation complete, only the closing 0x0b is admitted"));
    };
    if op != want_op {
        return Err(Error::Unexpected("J42a: finalisation opcode out of order"));
    }
    if payload != &want[..n] {
        return Err(Error::Unexpected("J42a: finalisation payload differs from the VU form"));
    }
    Ok(&J42A_STEPS[usize::from(rank)])
}

// --- records of /dev/sep_sbio (little-endian) -----------------------------------------------------------------
/// "SBR1".
pub const MAGIC: u32 = 0x3152_4253;
/// Command written by userspace: `+0 u32 MAGIC | +4 op | +5..8 zero | +8 u32 len` then `len` payload bytes
/// (<= 64, or the 0xfc99-byte calibration).
pub const CMD_HDR: usize = 12;
pub const CMD_MAX: usize = CMD_HDR + MAX_CMD_IN;
/// Event read by userspace: `+0 u32 MAGIC | +4 kind | +5 tag | +6 type | +7 param | +8 u32 data | +12 u32 len`.
pub const EVT_HDR: usize = 16;
pub const EVT_MAX: usize = EVT_HDR + MAX_REPLY;
/// Complete reply of the command in flight (payload = reassembled reply; word = last word of the SEP).
pub const KIND_REPLY: u8 = 1;
/// Unsolicited sbio word TAG 0x01-0x04 (no payload).
pub const KIND_NOTIFY: u8 = 2;
/// Raw answer to the 0x03 of E-ENROLL-START: word = the first non-notification sbio word after `> fc 0x03`, payload
/// = B8 snapshot (gt header INCLUDED, `snapshot_len`), never interpreted by the kernel.
pub const KIND_BIO_REPLY: u8 = 3;
/// Listening after the 0x03: any non-notification sbio word (never answered), payload = B8 snapshot (header included).
pub const KIND_SPONT: u8 = 4;

pub const fn is_notification(tag: u8) -> bool {
    matches!(tag, 0x01..=0x04)
}

pub fn encode_cmd(op: u8, payload: &[u8], out: &mut [u8]) -> Result<usize> {
    let n = CMD_HDR + payload.len();
    if payload.len() > MAX_CMD_IN {
        return Err(Error::Unexpected("sbio command too long"));
    }
    let o = out.get_mut(..n).ok_or(Error::Short)?;
    o[..4].copy_from_slice(&MAGIC.to_le_bytes());
    o[4..8].copy_from_slice(&[op, 0, 0, 0]);
    o[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    o[CMD_HDR..].copy_from_slice(payload);
    Ok(n)
}

/// (op, payload) of a command record; the record must be exactly header + len bytes.
pub fn decode_cmd(b: &[u8]) -> Result<(u8, &[u8])> {
    let h = b.get(..CMD_HDR).ok_or(Error::Short)?;
    if crate::le_u32(h, 0)? != MAGIC {
        return Err(Error::BadMagic);
    }
    if h[5..8] != [0, 0, 0] {
        return Err(Error::Unexpected("sbio command: reserved bytes not zero"));
    }
    let len = crate::le_u32(h, 8)? as usize;
    if len > MAX_CMD_IN || b.len() != CMD_HDR + len {
        return Err(Error::Unexpected("sbio command: length field differs from the record"));
    }
    Ok((h[4], &b[CMD_HDR..]))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvtHdr {
    pub kind: u8,
    pub tag: u8,
    pub ty: u8,
    pub param: u8,
    pub data: u32,
    pub len: u32,
}

impl EvtHdr {
    pub fn encode(&self) -> [u8; EVT_HDR] {
        let mut h = [0u8; EVT_HDR];
        h[..4].copy_from_slice(&MAGIC.to_le_bytes());
        h[4..8].copy_from_slice(&[self.kind, self.tag, self.ty, self.param]);
        h[8..12].copy_from_slice(&self.data.to_le_bytes());
        h[12..16].copy_from_slice(&self.len.to_le_bytes());
        h
    }
    pub fn decode(b: &[u8]) -> Result<(EvtHdr, &[u8])> {
        let h = b.get(..EVT_HDR).ok_or(Error::Short)?;
        if crate::le_u32(h, 0)? != MAGIC {
            return Err(Error::BadMagic);
        }
        let e = EvtHdr { kind: h[4], tag: h[5], ty: h[6], param: h[7], data: crate::le_u32(h, 8)?, len: crate::le_u32(h, 12)? };
        if b.len() != EVT_HDR + e.len as usize {
            return Err(Error::Unexpected("sbio event: length field differs from the record"));
        }
        Ok((e, &b[EVT_HDR..]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(s: &Step) -> [u8; MAX_CMD + 1] {
        let mut p = [0xa5u8; MAX_CMD + 1];
        if let Some(f) = s.cmd_fixed {
            p[..f.len()].copy_from_slice(f);
        }
        p
    }

    #[test]
    fn j39_catacomb_init_then_enroll_gate() {
        // Order pinned: 0x6b (empty), 0x2d (ff ff ff ff), 0x6b (empty), then the J36 0x03 ; nothing else.
        assert!(core::ptr::eq(check_j39(0, 0x6b, &[]).unwrap(), &GET_CATACOMB_STATE));
        assert!(core::ptr::eq(check_j39(1, 0x2d, &[0xff; 4]).unwrap(), &NO_CATACOMB));
        assert!(core::ptr::eq(check_j39(2, 0x6b, &[]).unwrap(), &GET_CATACOMB_STATE));
        let g = build_enroll_gate();
        assert!(core::ptr::eq(check_j39(3, 0x03, &g).unwrap(), &ENROLL_GATE));
        // Wrong order / wrong input / anything after: refused.
        assert!(check_j39(0, 0x2d, &[0xff; 4]).is_err());
        assert!(check_j39(0, 0x03, &g).is_err());
        assert!(check_j39(1, 0x2d, &[0xf5, 1, 0, 0]).is_err());
        assert!(check_j39(1, 0x2d, &[0xff; 3]).is_err());
        assert!(check_j39(2, 0x6b, &[0]).is_err());
        assert!(check_j39(3, 0x03, &build_enroll_probe(1000)).is_err());
        assert!(check_j39(3, 0x38, &1000u32.to_le_bytes()).is_err());
        assert!(check_j39(4, 0x6b, &[]).is_err());
        assert_eq!(J39_PRE_STEPS, 3);
        assert_eq!((NO_CATACOMB.reply_min, NO_CATACOMB.reply_max), (0, 0));
    }

    #[test]
    fn j39_catacomb_state_parse() {
        // Shapes VU in ENR 000370 / 000380 (ids and states only, no secret).
        let before = [0xff, 0xff, 0xff, 0xff, 1, 0, 0, 0];
        let mut after = [0u8; 16];
        after[..8].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 3, 0, 0, 0]);
        after[8..].copy_from_slice(&[0xf5, 1, 0, 0, 3, 0, 0, 0]);
        assert_eq!(catacomb_state_count(&before), Some(1));
        assert_eq!(catacomb_state_of(&before, 0xffff_ffff), Some(1));
        assert_eq!(catacomb_state_count(&after), Some(2));
        assert_eq!(catacomb_state_entry(&after, 1), Some((0x1f5, 3)));
        assert_eq!(catacomb_state_of(&after, 0xffff_ffff).map(|s| s & CATACOMB_LOADED_BIT), Some(2));
        assert_eq!(catacomb_state_of(&after, 1000), None);
        assert_eq!(catacomb_state_count(&[0u8; 12]), None);
        assert_eq!(catacomb_state_count(&[]), Some(0));
        assert_eq!(catacomb_state_of(&[], 0xffff_ffff), None);
        assert_eq!(catacomb_state_count(&[0u8; CATACOMB_STATE_MAX + 8]), None);
        assert_eq!(catacomb_state_entry(&after, 2), None);
    }

    #[test]
    fn biolockout_0x71_framing_matches_capture() {
        // Stand-in HRLB record (NOT a real one): magic + version 1 + opaque body, 0x69 bytes.
        let mut rec = [0x5au8; BIOLOCKOUT_LEN];
        rec[..4].copy_from_slice(&BIOLOCKOUT_MAGIC);
        rec[4..8].copy_from_slice(&1u32.to_le_bytes());
        let s = check_biolockout(false, OP_LOAD_BIOLOCKOUT, &rec).unwrap();
        assert!(core::ptr::eq(s, &LOAD_BIOLOCKOUT));
        assert!(!s.frag_in && (s.reply_min, s.reply_max) == (0, 0));
        // A8 header VU in ~/hv-capture-bit2/ool08/000425_08_A.bin and L6 000435_08_A.bin (first 0x1c bytes):
        // 01 00 00 00 | 69 00 00 00 | 00.. | 00.. | 00.. | 71 00 00 00 | 69 00 00 00, then HRLB at +0x1c.
        let want: [u8; OOL_HDR] = [
            1, 0, 0, 0, 0x69, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x71, 0, 0, 0, 0x69, 0, 0, 0,
        ];
        let mut out = [0u8; OOL_HDR + MAX_CMD];
        let n = build_packet(OP_LOAD_BIOLOCKOUT, &rec, &mut out).unwrap();
        assert_eq!(n, OOL_HDR + 0x69);
        assert_eq!(&out[..OOL_HDR], &want);
        assert_eq!(&out[OOL_HDR..OOL_HDR + 4], b"HRLB");
        // Fail-closed: once, only 0x71, exact length, magic, version.
        assert!(check_biolockout(true, OP_LOAD_BIOLOCKOUT, &rec).is_err());
        assert!(check_biolockout(false, OP_LOAD_CATACOMB, &rec).is_err());
        assert!(check_biolockout(false, OP_LOAD_BIOLOCKOUT, &rec[..0x68]).is_err());
        let mut bad = rec;
        bad[0] = b'X';
        assert!(check_biolockout(false, OP_LOAD_BIOLOCKOUT, &bad).is_err());
        let mut bad = rec;
        bad[4] = 2;
        assert!(check_biolockout(false, OP_LOAD_BIOLOCKOUT, &bad).is_err());
        // The empty ack header (B8 total 0, opcode 0x71) passes the reply check of the step.
        let ack = OolHeader { valid: 1, total: 0, offset: 0, ty: 0x71, len: 0 }.to_bytes();
        assert!(check_fragment(&LOAD_BIOLOCKOUT, &ack, 0, None, 0).is_ok());
        // The 0x71 is not part of the match pass (the match gate refuses it).
        assert!(check_match(0, OP_LOAD_BIOLOCKOUT, &rec).is_err());
        // 0x70 (mk27): one empty request, framing = the captured A (hv-capture-bit2 ool08/000640_08_A.bin); never
        // admitted by the match gate itself; the variant bit round-trips and changes nothing in the 0x06.
        let s = check_save_biolockout(false, OP_SAVE_BIOLOCKOUT, &[]).unwrap();
        assert!(core::ptr::eq(s, &SAVE_BIOLOCKOUT) && !is_match_step(s));
        let n = build_packet(OP_SAVE_BIOLOCKOUT, &[], &mut out).unwrap();
        assert_eq!(n, OOL_HDR);
        assert_eq!(&out[..OOL_HDR], &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x70, 0, 0, 0, 0, 0, 0, 0]);
        assert!(check_save_biolockout(true, OP_SAVE_BIOLOCKOUT, &[]).is_err());
        assert!(check_save_biolockout(false, OP_SAVE_BIOLOCKOUT, &[0]).is_err());
        assert!(check_save_biolockout(false, OP_LOAD_BIOLOCKOUT, &[]).is_err());
        for next in 0..=MATCH_STEPS {
            assert!(check_match(next, OP_SAVE_BIOLOCKOUT, &[]).is_err());
        }
        let v70 = MatchVariant::from_bits(MV_PLAY_70).unwrap();
        assert!(v70.play_70 && v70.bits() == MV_PLAY_70 && !MatchVariant::default().play_70);
        assert_eq!(build_match_params_v(0x1f5, 7, &v70), build_match_params_v(0x1f5, 7, &MatchVariant::default()));
        let mut reply = [0u8; OOL_HDR];
        reply[..OOL_HDR].copy_from_slice(&OolHeader { valid: 1, total: 0x69, offset: 0, ty: 0x70, len: 0x69 }.to_bytes());
        assert!(check_fragment(&SAVE_BIOLOCKOUT, &reply, 0, None, 0).is_ok());
    }

    #[test]
    fn biolockout_lengths_0x69_and_0x7e_only() {
        fn rec(len: usize, ver: u32) -> Vec<u8> {
            let mut r = vec![0x5au8; len];
            if len >= 8 {
                r[..4].copy_from_slice(&BIOLOCKOUT_MAGIC);
                r[4..8].copy_from_slice(&ver.to_le_bytes());
            }
            r
        }
        // Both VU lengths pass the userland check (0x70 reply) and the kernel 0x71 gate.
        for len in BIOLOCKOUT_LENS {
            let r = rec(len, 1);
            assert!(check_biolockout_record(&r).is_ok(), "{len:#x}");
            assert!(core::ptr::eq(check_biolockout(false, OP_LOAD_BIOLOCKOUT, &r).unwrap(), &LOAD_BIOLOCKOUT));
            assert!(check_biolockout(true, OP_LOAD_BIOLOCKOUT, &r).is_err());
            assert!(check_biolockout_record(&rec(len, 2)).is_err());
            let mut bad = r.clone();
            bad[3] = b'X';
            assert!(check_biolockout_record(&bad).is_err());
            // One chunk; OOL header { 1, total = len, 0, 0, 0, 0x71, len } (captured form, 13.5 0x69 / 13.7.8 0x7e).
            assert_eq!(cmd_frags(&LOAD_BIOLOCKOUT, len), 1);
            let mut out = [0u8; OOL_HDR + MAX_CMD];
            let n = build_packet(OP_LOAD_BIOLOCKOUT, &r, &mut out).unwrap();
            assert_eq!(n, OOL_HDR + len);
            assert_eq!(&out[..OOL_HDR], &OolHeader { valid: 1, total: len as u32, offset: 0, ty: 0x71, len: len as u32 }.to_bytes());
            let (h, range) = fragment_header(OP_LOAD_BIOLOCKOUT, len, 0).unwrap();
            assert_eq!(h, OolHeader { valid: 1, total: len as u32, offset: 0, ty: 0x71, len: len as u32 }.to_bytes());
            assert_eq!(range, 0..len);
        }
        // Every other length is refused (fail-closed whitelist, not a range).
        for len in [0, 4, 8, 0x54, 0x68, 0x6a, 0x7d, 0x7f, 0x93, 0x100, MAX_CMD] {
            assert!(check_biolockout_record(&rec(len, 1)).is_err(), "{len:#x}");
            assert!(check_biolockout(false, OP_LOAD_BIOLOCKOUT, &rec(len, 1)).is_err(), "{len:#x}");
        }
    }

    #[test]
    fn j21_enroll_indata_matches_capture() {
        // VU capture 003329_08_A.bin, file+0x1c..+0x60 (68 bytes): uid 0x1f6, token 8e99…83f6.
        let token = [
            0x8e, 0x99, 0x1d, 0x23, 0x1a, 0xae, 0xcf, 0xec, 0x89, 0x42, 0xdc, 0x22, 0xbf, 0x9a, 0x83, 0xf6,
        ];
        let want: [u8; ENROLL_INDATA_LEN] = [
            0x00, 0x00, 0x00, 0x00, 0xf6, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x8e,
            0x99, 0x1d, 0x23, 0x1a, 0xae, 0xcf, 0xec, 0x89, 0x42, 0xdc, 0x22, 0xbf, 0x9a, 0x83, 0xf6, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let got = build_enroll_indata(0x1f6, &token).unwrap();
        assert_eq!(got, want, "faithful enroll_indata must equal the VU capture");
        // Gate accepts our own build with the matching token/uid, rejects a wrong token or a dirty tail.
        assert!(check_enroll_indata(&got, 0x1f6, &token).is_ok());
        assert!(check_enroll_indata(&got, 0x1f6, &[0u8; 16]).is_err());
        assert!(check_enroll_indata(&got, 999, &token).is_err());
        let mut dirty = got;
        dirty[0x40] = 1;
        assert!(check_enroll_indata(&dirty, 0x1f6, &token).is_err());
        assert!(build_enroll_indata(0, &[0u8; 15]).is_err());
    }

    #[test]
    fn j36_enroll_gate_frame() {
        let f = build_enroll_gate();
        assert_eq!(&f[0x04..0x08], &1000u32.to_le_bytes());
        assert_eq!(&f[0x0c..0x10], &16u32.to_le_bytes());
        assert_eq!(&f[0x10..0x20], b"J36-ENROLL-GATE!");
        assert!(f[0x20..].iter().all(|&x| x == 0) && f[..4] == [0; 4] && f[8..12] == [0; 4]);
        assert!(core::ptr::eq(check_next(LIMIT_PASS2, LIMIT_PASS2, 3, 0x03, &f).unwrap(), &ENROLL_GATE));
        // the J26 probe credential, another uid, another op, or bio 3 before the end of pass 2: refused
        assert!(check_next(LIMIT_PASS2, LIMIT_PASS2, 3, 0x03, &build_enroll_probe(1000)).is_err());
        assert!(check_next(LIMIT_PASS2, LIMIT_PASS2, 3, 0x03, &build_enroll_indata(501, &J36_ENROLL_CRED).unwrap()).is_err());
        assert!(check_next(LIMIT_PASS2, LIMIT_PASS2, 3, 0x23, &f).is_err());
        assert!(check_next(LIMIT_PASS2, LIMIT_PASS2, 2, 0x03, &f).is_err());
        assert!(check_next(LIMIT_PASS2, LIMIT_PASS2, 4, 0x03, &f).is_err());
        let mut tail = f;
        tail[0x30] = 1;
        assert!(check_next(LIMIT_PASS2, LIMIT_PASS2, 3, 0x03, &tail).is_err());
    }

    #[test]
    fn j37_enroll_token_substitution() {
        let f = build_enroll_gate();
        let h = [0x3cu8; ENROLL_TOKEN_LEN]; // valeur synthétique
        let g = with_enroll_token(&f, &h).unwrap();
        assert_eq!(&g[0x10..0x20], &h);
        assert_eq!(&g[..0x10], &f[..0x10]);
        assert_eq!(&g[0x20..], &f[0x20..]);
        assert!(check_enroll_indata(&g, J36_ENROLL_UID, &h).is_ok());
        // Seul un 0x03 J36 déjà conforme est substituable (uid 1000 + credential de test).
        assert!(with_enroll_token(&build_enroll_indata(501, &J36_ENROLL_CRED).unwrap(), &h).is_err());
        assert!(with_enroll_token(&build_enroll_probe(1000), &h).is_err());
        assert!(with_enroll_token(&f[..0x40], &h).is_err());
    }

    #[test]
    fn j26_enroll_probe_frame_and_reply() {
        // The faithful probe frame: usingAuthToken 0, uid free, tokenLength 0x10, the MARKED probe credential, tail 0.
        let f = build_enroll_probe(0x3e8); // uid 1000
        assert_eq!(f.len(), ENROLL_INDATA_LEN);
        assert_eq!(u32::from_le_bytes([f[0], f[1], f[2], f[3]]), 0); // usingAuthToken
        assert_eq!(u32::from_le_bytes([f[4], f[5], f[6], f[7]]), 0x3e8); // uid
        assert_eq!(u32::from_le_bytes([f[0x0c], f[0x0d], f[0x0e], f[0x0f]]), 0x10); // tokenLength
        assert_eq!(&f[0x10..0x20], &ENROLL_PROBE_CRED); // marked probe credential
        assert!(f[0x20..].iter().all(|&x| x == 0)); // clean tail
        assert!(check_enroll_probe(&f).is_ok());
        // Gate: bio level 2 admits exactly this frame once, right after the 2nd pass; a real-looking credential or a
        // dirty tail or wrong op is refused.
        assert!(check_next(LIMIT_PASS2, LIMIT_PASS2, 2, 0x03, &f).is_ok());
        let mut other = f;
        other[0x10] = b'X';
        assert!(check_next(LIMIT_PASS2, LIMIT_PASS2, 2, 0x03, &other).is_err());
        assert!(check_next(LIMIT_PASS2, LIMIT_PASS2, 2, 0x09, &f).is_err()); // only 0x03
        assert!(check_next(LIMIT_PASS2 - 1, LIMIT_PASS2, 2, 0x03, &f).is_err()); // only after the 2nd pass
        assert!(check_next(LIMIT_PASS2, LIMIT_PASS2, 2, 0x03, &f[..0x40]).is_err()); // exact length
        // Reply decode: 0xfc = ack, 0xff = error with the u32 code at OOL +0x10, else non-conforming.
        let ack = OolHeader { valid: 1, total: 0, offset: 0, ty: 3, len: 0 }.to_bytes();
        assert_eq!(decode_enroll_reply(crate::gt::TAG_FC, &ack), EnrollReply::Ack);
        let mut err = ack;
        err[crate::gt::GT_ERR_CODE_OFF..crate::gt::GT_ERR_CODE_OFF + 4].copy_from_slice(&0xe00002c2u32.to_le_bytes());
        assert_eq!(decode_enroll_reply(crate::gt::TAG_FF, &err), EnrollReply::Error(0xe00002c2));
        assert_eq!(decode_enroll_reply(0xfd, &ack), EnrollReply::NonConforming(0xfd));
    }

    #[test]
    fn order_and_lengths() {
        for (i, s) in RELAY_SEQUENCE.iter().enumerate().filter(|(_, s)| !s.frag_in) {
            let p = payload(s);
            assert!(check_cmd(i, LIMIT_PASS2, s.op, &p[..s.cmd_len]).is_ok(), "{i}");
            assert!(check_cmd(i, LIMIT_PASS2, s.op, &p[..s.cmd_len + 1]).is_err());
            assert!(check_cmd(i, LIMIT_PASS2, OP_HELLO, &p[..s.cmd_len]).is_err());
            assert_eq!(check_cmd(i, LIMIT_CALIB, s.op, &p[..s.cmd_len]).is_ok(), i < LIMIT_CALIB);
        }
        let p = [0u8; 0x10];
        assert!(check_cmd(1, LIMIT_CALIB, 0x17, &p).is_err()); // replay / out of order
        assert!(check_cmd(6, LIMIT_PATCH, 0x5d, &[0; 4]).is_err()); // level 0: nothing after 0x5f
        assert!(check_cmd(6, LIMIT_PARAMS, 0x5d, &[0; 4]).is_ok());
        assert!(check_cmd(6, LIMIT_PARAMS, 0x5d, &[0, 0, 0, 1]).is_err()); // fixed payload
        assert!(check_cmd(1, LIMIT_PATCH, 0x15, &[2, 0, 0, 0]).is_err());
        assert!(check_cmd(15, LIMIT_PARAMS, 0x5b, &[0; 4]).is_err()); // level 1: nothing after 2nd 0x32
        assert!(check_cmd(16, LIMIT_CALIB, 0x63, &[]).is_ok());
        assert!(check_cmd(17, LIMIT_CALIB, 0x19, &[]).is_err()); // level 2: nothing after 0x63
        assert!(check_cmd(17, LIMIT_PASS2, 0x19, &[]).is_ok());
        assert!(check_cmd(33, LIMIT_PASS2, 0x63, &[]).is_ok());
        assert!(check_cmd(34, LIMIT_PASS2, 0x63, &[]).is_err()); // nothing after the 2nd 0x63 of the 2nd pass
        assert!(check_cmd(34, LIMIT_PASS2, 0x7c, &[]).is_err());
        assert_eq!((limit(0), limit(1), limit(2), limit(3), limit(4)), (Some(6), Some(15), Some(17), Some(34), None));
        // c12 order of the 1st pass, 0x19 and the 2nd pass (daemon::INIT_SEQUENCE[1..35]).
        let ops: [u8; 34] = core::array::from_fn(|i| RELAY_SEQUENCE[i].op);
        assert_eq!(ops[..], crate::daemon::INIT_SEQUENCE[1..35]);
        assert_eq!(RELAY_SEQUENCE[LIMIT_PATCH - 1].op, 0x5f);
        assert_eq!(RELAY_SEQUENCE[LIMIT_PARAMS - 1].op, 0x32);
        assert_eq!(RELAY_SEQUENCE[LIMIT_CALIB].op, 0x19);
        assert_eq!(INIT_SEQUENCE_NEXT, 0x7c);
    }

    const INIT_SEQUENCE_NEXT: u8 = crate::daemon::INIT_SEQUENCE[35];

    #[test]
    fn second_pass_is_linear() {
        // A 2nd-pass opcode is admitted only at its own position: not as a repetition right after the 1st pass,
        // not out of order inside the 2nd pass.
        assert!(check_cmd(17, LIMIT_PASS2, 0x17, &[0; 0x10]).is_err()); // 0x17 before 0x19
        assert!(check_cmd(18, LIMIT_PASS2, 0x15, &[1, 0, 0, 0]).is_err()); // skipping 0x17
        assert!(check_cmd(27, LIMIT_PASS2, 0x31, &[]).is_err()); // 0x31 where 0x6f is due
        assert!(check_cmd(32, LIMIT_PASS2, 0x5b, &[]).is_err()); // no calibration in the 2nd pass
        assert!(check_cmd(27, LIMIT_PASS2, 0x6f, &[]).is_ok());
        assert!(check_cmd(27, LIMIT_PASS2, 0x6f, &[0]).is_err());
        // Reply bounds of the 2nd pass: 0x6a = 0x44 (and no longer 0), 0x6f = 0x4d, 0x5f = 0x70ce exactly.
        let h = |op: u8, t: u32| OolHeader { valid: 1, total: t, offset: 0, ty: u32::from(op), len: t.min(0x3fe4) }.to_bytes();
        assert!(check_fragment(&RELAY_SEQUENCE[26], &h(0x6a, 0x44), 0, None, 0).is_ok());
        assert!(check_fragment(&RELAY_SEQUENCE[26], &h(0x6a, 0), 0, None, 0).is_err());
        assert!(check_fragment(&RELAY_SEQUENCE[8], &h(0x6a, 0x44), 0, None, 0).is_err()); // 1st pass: empty only
        assert!(check_fragment(&RELAY_SEQUENCE[27], &h(0x6f, 0x4d), 0, None, 0).is_ok());
        assert!(check_fragment(&RELAY_SEQUENCE[23], &h(0x5f, 0x70ce), 0, None, 0).is_ok());
        assert!(check_fragment(&RELAY_SEQUENCE[23], &h(0x5f, 0x568e), 0, None, 0).is_err());
        assert!(check_fragment(&RELAY_SEQUENCE[5], &h(0x5f, 0x568e), 0, None, 0).is_ok());
        assert_eq!(RELAY_SEQUENCE.iter().filter(|s| s.frag_in).count(), 1);
    }

    #[test]
    fn calibration_gate_and_fragments() {
        let s = &RELAY_SEQUENCE[15];
        assert!(s.frag_in && RELAY_SEQUENCE.iter().filter(|s| s.frag_in).count() == 1);
        // A blob of the right length but another content is refused (CRC-32 / head).
        let mut fake = [0u8; CALIB_LEN];
        fake[..8].copy_from_slice(&CALIB_HEAD);
        assert!(check_cmd(15, LIMIT_CALIB, 0x5b, &fake).is_err());
        assert!(check_cmd(15, LIMIT_CALIB, 0x5b, &fake[..100]).is_err());
        assert_eq!((CALIB_FRAGS, cmd_frags(s, CALIB_LEN), cmd_frags(&RELAY_SEQUENCE[0], 16)), (4, 4, 1));
        let want = [(0, 0x3fe4), (0x3fe4, 0x3fe4), (0x7fc8, 0x3fe4), (0xbfac, 0x3ced)];
        for (k, (off, len)) in want.iter().enumerate() {
            let (h, r) = fragment_header(0x5b, CALIB_LEN, k).unwrap();
            let p = OolHeader::parse(&h).unwrap();
            assert_eq!((p.valid, p.total, p.offset as usize, p.ty, p.len as usize), (1, 0xfc99, *off, 0x5b, *len));
            assert_eq!(r, *off..off + len);
        }
        assert!(fragment_header(0x5b, CALIB_LEN, 4).is_err());
    }

    #[test]
    fn fragments_5f() {
        let s = &RELAY_SEQUENCE[5];
        assert_eq!(s.op, 0x5f);
        let h0 = OolHeader { valid: 1, total: 0x568e, offset: 0, ty: 0x5f, len: 0x3fe4 }.to_bytes();
        let f0 = check_fragment(s, &h0, 0, None, 0).unwrap();
        assert_eq!((f0.total, f0.offset, f0.len), (0x568e, 0, 0x3fe4));
        let h1 = OolHeader { valid: 1, total: 0x568e, offset: 0x3fe4, ty: 0x5f, len: 0x16aa }.to_bytes();
        assert!(check_fragment(s, &h1, 0x3fe4, Some(0x568e), 1).is_ok());
        assert!(check_fragment(s, &h1, 0, Some(0x568e), 1).is_err()); // out of order
        assert!(check_fragment(s, &h1, 0x3fe4, Some(0x568f), 1).is_err()); // total changed
        let h2 = OolHeader { valid: 1, total: 0x568e, offset: 0x3fe4, ty: 0x5f, len: 0x16ab }.to_bytes();
        assert!(check_fragment(s, &h2, 0x3fe4, Some(0x568e), 1).is_err()); // beyond total
        // 0x15 must return exactly 40 bytes.
        let k = OolHeader { valid: 1, total: 0x20, offset: 0, ty: 0x15, len: 0x20 }.to_bytes();
        assert!(check_fragment(&RELAY_SEQUENCE[1], &k, 0, None, 0).is_err());
    }

    #[test]
    fn enroll_start_gate() {
        let z = [0u8; ENROLL_INDATA_LEN];
        // Only at bio level 1, only right after the 2nd pass, only the fixed 68 zero bytes, only once.
        assert!(check_next(LIMIT_PASS2, LIMIT_PASS2, 1, 0x03, &z).is_ok());
        assert!(check_next(LIMIT_PASS2, LIMIT_PASS2, 0, 0x03, &z).is_err());
        assert!(check_next(LIMIT_PASS2, LIMIT_PASS2, 2, 0x03, &z).is_err());
        assert!(check_next(LIMIT_CALIB, LIMIT_CALIB, 1, 0x03, &z).is_err());
        assert!(check_next(LIMIT_PASS2 - 1, LIMIT_PASS2, 1, 0x03, &z).is_err());
        assert!(check_next(LIMIT_PASS2 + 1, LIMIT_PASS2, 1, 0x03, &z).is_err());
        let mut one = z;
        one[0] = 1;
        assert!(check_next(LIMIT_PASS2, LIMIT_PASS2, 1, 0x03, &one).is_err());
        assert!(check_next(LIMIT_PASS2, LIMIT_PASS2, 1, 0x03, &z[..0x40]).is_err());
        for op in [0x06u8, 0x08, 0x09, 0x12, 0x1e, 0x23, 0x65, 0x6d, 0x7c] {
            assert!(check_next(LIMIT_PASS2, LIMIT_PASS2, 1, op, &[]).is_err(), "{op:#x}");
        }
        // Below the bio step, the same gate as check_cmd.
        assert!(check_next(0, LIMIT_PASS2, 1, 0x17, &[0; 0x10]).is_ok());
        assert!(check_next(33, LIMIT_PASS2, 1, 0x63, &[]).is_ok());
        // The packet of the 0x03 fits one chunk: header + 68 zero bytes.
        let mut a = [0u8; OOL_HDR + MAX_CMD];
        assert_eq!(build_packet(0x03, &z, &mut a).unwrap(), OOL_HDR + 0x44);
        let h = OolHeader::parse(&a).unwrap();
        assert_eq!((h.valid, h.total, h.offset, h.ty, h.len), (1, 0x44, 0, 3, 0x44));
        // Plain ack shape, snapshot lengths.
        let ack = OolHeader { valid: 1, total: 0, offset: 0, ty: 3, len: 0 }.to_bytes();
        assert!(is_plain_ack(0xfc, 3, 0, 0, &ack));
        assert!(!is_plain_ack(0xfc, 3, 0, 0x10000, &ack));
        let four = OolHeader { valid: 1, total: 4, offset: 0, ty: 3, len: 4 }.to_bytes();
        assert!(!is_plain_ack(0xfc, 3, 0, 0, &four));
        assert_eq!((snapshot_len(&ack), snapshot_len(&[0u8; OOL_HDR])), (SNAP_MIN, SNAP_RAW));
        let big = OolHeader { valid: 1, total: 0xc98, offset: 0, ty: 8, len: 0xc98 }.to_bytes();
        assert_eq!(snapshot_len(&big), OOL_HDR + 0xc98);
    }

    #[test]
    fn records() {
        let mut b = [0u8; CMD_MAX];
        let n = encode_cmd(0x15, &[1, 0, 0, 0], &mut b).unwrap();
        assert_eq!(decode_cmd(&b[..n]).unwrap(), (0x15, &[1u8, 0, 0, 0][..]));
        assert!(decode_cmd(&b[..n - 1]).is_err());
        let e = EvtHdr { kind: KIND_REPLY, tag: 0xfd, ty: 0x5f, param: 0, data: 0x10000, len: 2 };
        let mut r = e.encode().to_vec();
        r.extend_from_slice(&[9, 9]);
        assert_eq!(EvtHdr::decode(&r).unwrap(), (e, &[9u8, 9][..]));
    }

    fn ltfc(uid: u32, len: usize) -> Vec<u8> {
        let mut b = vec![0u8; len];
        b[..4].copy_from_slice(&CATACOMB_MAGIC);
        b[4..8].copy_from_slice(&CATACOMB_VERSION.to_le_bytes());
        b[8..12].copy_from_slice(&uid.to_le_bytes());
        b
    }

    #[test]
    fn catacomb_import_gate() {
        // The documented sub-sequence is exactly daemon::INIT_SEQUENCE[35..57], with the two 0x6d at ranks 3 and 9.
        assert_eq!(IMPORT_SUBSEQUENCE_OPS[..], crate::daemon::INIT_SEQUENCE[35..57]);
        assert_eq!(IMPORT_SUBSEQUENCE_OPS.iter().filter(|&&o| o == OP_LOAD_CATACOMB).count(), CATACOMB_IMPORTS);
        assert_eq!((IMPORT_SUBSEQUENCE_OPS[3], IMPORT_SUBSEQUENCE_OPS[9]), (OP_LOAD_CATACOMB, OP_LOAD_CATACOMB));

        // LTFC header read: magic, version 0x0a, uid @+0x08.
        let small = ltfc(CATACOMB_UID_NONE, 0xf4); // uid -1, 1 fragment (c11 000417_08_A)
        let big = ltfc(0x1f5, 0x9317); // uid 501, 3 fragments (c11 000431/433/435_08_A)
        assert_eq!(catacomb_uid(&small).unwrap(), CATACOMB_UID_NONE);
        assert_eq!(catacomb_uid(&big).unwrap(), 0x1f5);
        assert!(catacomb_uid(b"XXXX....uid.").is_err()); // bad magic
        let mut badver = small.clone();
        badver[4] = 0x0b;
        assert!(catacomb_uid(&badver).is_err()); // version != 0x0a
        assert!(catacomb_uid(&small[..8]).is_err()); // too short

        // Order enforced: uid -1 first (done 0), then the user uid (done 1); only 0x6d; at most two.
        assert!(core::ptr::eq(check_catacomb(0, OP_LOAD_CATACOMB, &small).unwrap(), &LOAD_CATACOMB));
        assert!(check_catacomb(1, OP_LOAD_CATACOMB, &big).is_ok());
        assert!(check_catacomb(0, OP_LOAD_CATACOMB, &big).is_err()); // first must be uid -1
        assert!(check_catacomb(1, OP_LOAD_CATACOMB, &small).is_err()); // second must be a user uid
        assert!(check_catacomb(2, OP_LOAD_CATACOMB, &big).is_err()); // both already pushed
        for op in [0x7cu8, 0x6b, 0x79, 0x54, 0x39, 0x2b, 0x33, 0x36, 0x6e, 0x7a, 0x71, 0x28, 0x5b] {
            assert!(check_catacomb(0, op, &small).is_err(), "query {op:#x} must be refused"); // only 0x6d
        }
        // A blob too big for the fragment path is refused (fail-closed), not truncated.
        let huge = ltfc(0x1f5, MAX_CMD_IN + 1);
        assert!(check_catacomb(1, OP_LOAD_CATACOMB, &huge).is_err());

        // The LoadCatacomb step fragments AP -> SEP exactly like 0x5b: small = 1 chunk, big = 3 chunks of 0x3fe4.
        assert!(LOAD_CATACOMB.frag_in);
        assert_eq!(cmd_frags(&LOAD_CATACOMB, small.len()), 1);
        assert_eq!(cmd_frags(&LOAD_CATACOMB, big.len()), 3);
        let want = [(0usize, 0x3fe4usize), (0x3fe4, 0x3fe4), (0x7fc8, 0x9317 - 0x7fc8)];
        for (k, (off, len)) in want.iter().enumerate() {
            let (h, r) = fragment_header(OP_LOAD_CATACOMB, big.len(), k).unwrap();
            let p = OolHeader::parse(&h).unwrap();
            assert_eq!((p.valid, p.total as usize, p.offset as usize, p.ty, p.len as usize), (1, 0x9317, *off, 0x6d, *len));
            assert_eq!(r, *off..off + len);
        }
        // The empty final ack passes check_fragment (reply bounds (0, 0)).
        let ack = OolHeader { valid: 1, total: 0, offset: 0, ty: u32::from(OP_LOAD_CATACOMB), len: 0 }.to_bytes();
        assert!(check_fragment(&LOAD_CATACOMB, &ack, 0, None, 0).is_ok());
        let nonempty = OolHeader { valid: 1, total: 4, offset: 0, ty: u32::from(OP_LOAD_CATACOMB), len: 4 }.to_bytes();
        assert!(check_fragment(&LOAD_CATACOMB, &nonempty, 0, None, 0).is_err()); // ack must be empty
    }

    #[test]
    fn packet_hello_shape() {
        let mut a = [0u8; 0x40];
        let n = build_packet(OP_HELLO, &[1, 0, 0, 0], &mut a).unwrap();
        assert_eq!(n, 0x20);
        assert_eq!((a[0], a[4], a[0x14], a[0x18], a[0x1c]), (1, 4, 0x73, 4, 1));
    }

    #[test]
    fn match_params_is_token_less_and_populated() {
        let p = build_match_params(0x1f5, 0x55);
        assert_eq!(p.len(), MATCH_PARAMS_LEN); // 0x97, no +0x97 ACM block
        assert_eq!(p[MATCH_FIRSTIMAGE_OFF], 1);
        assert_eq!(p[MATCH_LASTIMAGEMATCH_OFF], 0); // exclusive with firstImage (1st-and-only image)
        assert_eq!(p[MATCH_DEVSTATE_MATCH_OFF], 1); // Match mode (critical)
        assert_eq!(p[MATCH_BIODEVICE_OFF], 1); // biodevice deviceType = 1 (integrated sensor)
        assert_eq!(u64::from_le_bytes(p[MATCH_HANDLE_OFF..MATCH_HANDLE_OFF + 8].try_into().unwrap()), 0x55); // session handle
        assert_eq!(u32::from_le_bytes(p[MATCH_USERID_OFF..MATCH_USERID_OFF + 4].try_into().unwrap()), 0x1f5); // userID
        assert_eq!(u32::from_le_bytes([p[0], p[1], p[2], p[3]]) & MATCH_FLAGS_ACM_BITS, 0); // no ACM-arming bit
        assert_eq!(u32::from_le_bytes([p[0x93], p[0x94], p[0x95], p[0x96]]), 0); // ACM length 0
        assert!(check_match_params_probe(&p).is_ok());
    }

    #[test]
    fn match_params_rejects_any_authorisation_context() {
        // Wrong length (the 0xa7 token form) is refused.
        assert!(check_match_params_probe(&[0u8; 0xa7]).is_err());
        // An ACM-arming bit (1/3/4) in matchFlags.
        for bit in [0x02u32, 0x08, 0x10] {
            let mut p = build_match_params(0x1f5, 1);
            p[0] = bit as u8;
            assert!(check_match_params_probe(&p).is_err(), "bit {bit:#x} must be refused");
        }
        // Non-zero ACM length.
        let mut p = build_match_params(0x1f5, 1);
        p[0x93] = 1;
        assert!(check_match_params_probe(&p).is_err());
        // Populated session context (handle, userID, lastImageMatch) is ALLOWED (not a credential).
        assert!(check_match_params_probe(&build_match_params(0x1f5, 0x1234)).is_ok());
    }

    #[test]
    fn mk25_variant_default_is_mk24_exact() {
        let v = MatchVariant::from_bits(0).unwrap();
        assert_eq!(v, MatchVariant::default());
        assert_eq!(build_match_params_v(0x1f5, 1, &v), build_match_params(0x1f5, 1));
        assert!(check_match_params_exact(&build_match_params(0x1f5, 1), 0x1f5, &v).is_ok());
        // Default pass = the mk24 pass, 0x28 included at its rank.
        let ops: [u8; MATCH_STEPS] = [0x23, 0x06, 0x65, 0x07, 0x28, 0x09, 0x0b];
        for (i, &op) in ops.iter().enumerate() {
            let p06 = build_match_params(0x1f5, 1);
            let img = [0xa5u8; 16];
            let pl: &[u8] = match op { 0x06 => &p06, 0x65 => &img, _ => &[] };
            assert_eq!(check_match_v(i, op, pl, 0x1f5, &v).unwrap().op, op);
        }
        assert!(check_match_v(4, 0x09, &[], 0x1f5, &v).is_err()); // 0x09 before 0x28: refused by default
    }

    #[test]
    fn mk25_variant_bits_and_exact_frames() {
        assert!(MatchVariant::from_bits(0x80).is_none()); // 0x20 = MV_PLAY_70 (mk27), 0x40 = MV_TAIL_MACOS (mk28) // unknown bit
        assert!(MatchVariant::from_bits(MV_POSTPONE | MV_FOR_UNLOCK).is_none()); // kext never sets +0x04 with a purpose flag
        assert_eq!(MatchVariant::from_bits(MV_KEYBAG_CHAIN).unwrap(), MatchVariant::default()); // chain bit: not a sbio variant
        for bits in [MV_POSTPONE, MV_UID_ANY, MV_FOR_UNLOCK, MV_POSTPONE | MV_UID_ANY, MV_UID_ANY | MV_FOR_UNLOCK, MV_SKIP_28] {
            let v = MatchVariant::from_bits(bits).unwrap();
            assert_eq!(v.bits(), bits);
            let p = build_match_params_v(0x1f5, 7, &v);
            assert_eq!(p.len(), MATCH_PARAMS_LEN);
            assert!(check_match_params_probe(&p).is_ok()); // always token-less
            assert_eq!(u32::from_le_bytes([p[0], p[1], p[2], p[3]]), if v.for_unlock { 1 } else { 0 });
            assert_eq!(p[MATCH_POSTPONE_OFF], u8::from(v.postpone));
            let uid = u32::from_le_bytes(p[MATCH_USERID_OFF..MATCH_USERID_OFF + 4].try_into().unwrap());
            assert_eq!(uid, if v.uid_any { 0xffff_ffff } else { 0x1f5 });
            assert_eq!(u32::from_le_bytes(p[0x93..0x97].try_into().unwrap()), 0);
            // Exactly the declared form is admitted; every OTHER variant's frame is refused.
            assert!(check_match_params_exact(&p, 0x1f5, &v).is_ok());
            for other in [0, MV_POSTPONE, MV_UID_ANY, MV_FOR_UNLOCK, MV_POSTPONE | MV_UID_ANY, MV_UID_ANY | MV_FOR_UNLOCK] {
                if other != bits & !MV_SKIP_28 {
                    let o = MatchVariant::from_bits(other).unwrap();
                    assert!(check_match_params_exact(&p, 0x1f5, &o).is_err(), "frame {bits:#x} admitted as {other:#x}");
                }
            }
            // Free correlation handle only.
            assert!(check_match_params_exact(&build_match_params_v(0x1f5, 0x1234, &v), 0x1f5, &v).is_ok());
        }
    }

    #[test]
    fn mk25_exact_gate_refuses_everything_else() {
        let all = [0, MV_POSTPONE, MV_UID_ANY, MV_FOR_UNLOCK, MV_POSTPONE | MV_UID_ANY, MV_UID_ANY | MV_FOR_UNLOCK];
        for bits in all {
            let v = MatchVariant::from_bits(bits).unwrap();
            let good = build_match_params_v(0x1f5, 1, &v);
            // Any ACM-arming bit (1/3/4 — bit3 = ForCredentialSet), any other flag bit, in any variant.
            for bit in [0x02u32, 0x08, 0x10, 0x04, 0x80, 0x100, 0x2000, 0x4000, 0x89] {
                let mut p = good;
                let f = u32::from_le_bytes([p[0], p[1], p[2], p[3]]) | bit;
                p[0..4].copy_from_slice(&f.to_le_bytes());
                assert!(check_match_params_exact(&p, 0x1f5, &v).is_err(), "flag {bit:#x} admitted (variant {bits:#x})");
            }
            // A token block, an ACM length, +0x04 = 2, another uid, any stray byte outside +0x40..+0x48.
            let mut long = [0u8; 0xa7];
            long[..MATCH_PARAMS_LEN].copy_from_slice(&good);
            assert!(check_match_params_exact(&long, 0x1f5, &v).is_err());
            let mut p = good;
            p[0x93] = 0x10;
            assert!(check_match_params_exact(&p, 0x1f5, &v).is_err());
            let mut p = good;
            p[MATCH_POSTPONE_OFF] = 2;
            assert!(check_match_params_exact(&p, 0x1f5, &v).is_err());
            let mut p = good;
            p[MATCH_USERID_OFF..MATCH_USERID_OFF + 4].copy_from_slice(&0x1f6u32.to_le_bytes());
            assert!(check_match_params_exact(&p, 0x1f5, &v).is_err());
            for i in (0..MATCH_PARAMS_LEN).filter(|i| !(MATCH_HANDLE_OFF..MATCH_HANDLE_OFF + 8).contains(i)) {
                let mut p = good;
                p[i] ^= 0x40;
                assert!(check_match_params_exact(&p, 0x1f5, &v).is_err(), "byte +{i:#x} free (variant {bits:#x})");
            }
        }
    }

    #[test]
    fn mk25_skip_28_pass() {
        assert_eq!(MATCH_SEQUENCE[4].op, OP_CACHE_CAPTURE);
        let v = MatchVariant::from_bits(MV_SKIP_28).unwrap();
        let ops = [0x23u8, 0x06, 0x65, 0x07, 0x09, 0x0b];
        for (i, &op) in ops.iter().enumerate() {
            let p06 = build_match_params(0x1f5, 1);
            let img = [0xa5u8; 16];
            let pl: &[u8] = match op { 0x06 => &p06, 0x65 => &img, _ => &[] };
            assert_eq!(check_match_v(i, op, pl, 0x1f5, &v).unwrap().op, op);
        }
        // The 0x28 is admitted nowhere, and nothing follows the 0x0b.
        for next in 0..8 {
            assert!(check_match_v(next, 0x28, &[], 0x1f5, &v).is_err());
        }
        assert!(check_match_v(6, 0x23, &[], 0x1f5, &v).is_err());
        assert!(check_match_v(5, 0x09, &[], 0x1f5, &v).is_err()); // a 2nd 0x09 is refused
    }

    #[test]
    fn match_sequence_gate_walks_in_order() {
        // Each step is admitted only at its rank, with the right opcode.
        let ops: [u8; MATCH_STEPS] = [0x23, 0x06, 0x65, 0x07, 0x28, 0x09, 0x0b];
        for (i, &op) in ops.iter().enumerate() {
            assert_eq!(MATCH_SEQUENCE[i].op, op);
        }
        assert!(check_match(0, 0x23, &[]).is_ok());
        assert!(check_match(1, 0x06, &build_match_params(0x1f5, 1)).is_ok());
        assert!(check_match(2, 0x65, &[0xa5u8; 0x100]).is_ok()); // opaque image, <= 0x7200
        assert!(check_match(2, 0x65, &[0xa5u8; MATCH_IMAGE_TOTAL]).is_ok()); // exactly 0x7200
        assert!(check_match(3, 0x07, &[]).is_ok());
        assert!(check_match(4, 0x28, &[]).is_ok());
        assert!(check_match(5, 0x09, &[]).is_ok());
        assert!(check_match(6, 0x0b, &[]).is_ok());
        // Out of order / out of range / wrong payload -> refused.
        assert!(check_match(0, 0x06, &build_match_params(0x1f5, 1)).is_err()); // 0x06 not at rank 0
        assert!(check_match(MATCH_STEPS, 0x23, &[]).is_err()); // past the end
        assert!(check_match(2, 0x65, &[]).is_err()); // empty image
        assert!(check_match(2, 0x65, &[0xa5u8; MATCH_IMAGE_TOTAL + 1]).is_err()); // image too long
        assert!(check_match(0, 0x23, &[0]).is_err()); // 0x23 must be empty
    }

    #[test]
    fn match_info_verdict_three_states() {
        // Length check.
        assert_eq!(decode_match_info(&[0u8; 0x10]), MatchVerdict::NonConforming("match_info_t length != 0xca2"));
        // log summary: uid only for the match_info_t size; the rest is a length + sha256/8
        let mut m = vec![0u8; MATCH_INFO_LEN];
        m[0..4].copy_from_slice(&0x1f5u32.to_le_bytes());
        let sm = summarize_match_reply(&m);
        assert_eq!((sm.len, sm.uid, sm.rest_len), (MATCH_INFO_LEN, Some(0x1f5), MATCH_INFO_LEN - 4));
        m[0..4].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        assert_eq!(summarize_match_reply(&m).uid, Some(0xffff_ffff));
        assert_eq!(summarize_match_reply(&m).rest_sha8, sm.rest_sha8);
        let e = summarize_match_reply(&[]);
        assert_eq!((e.len, e.uid, e.rest_len), (0, None, 0));
        assert_eq!(e.rest_sha8, [0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14]);
        assert_eq!(summarize_match_reply(&[7u8; 0x20]).uid, None);
        // No match: uid 0xffffffff, template id zero.
        let mut b = vec![0u8; MATCH_INFO_LEN];
        b[0..4].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        assert_eq!(decode_match_info(&b), MatchVerdict::NoMatch);
        // Match: positive uid, non-zero template id.
        let mut b = vec![0u8; MATCH_INFO_LEN];
        b[0..4].copy_from_slice(&0x1f5u32.to_le_bytes());
        b[4] = 0x11;
        assert_eq!(decode_match_info(&b), MatchVerdict::Match { uid: 0x1f5 });
        // Incoherent: positive uid but zero id -> non-conforming.
        let mut b = vec![0u8; MATCH_INFO_LEN];
        b[0..4].copy_from_slice(&0x1f5u32.to_le_bytes());
        assert!(matches!(decode_match_info(&b), MatchVerdict::NonConforming(_)));
        // Incoherent: no-match uid but non-zero id -> non-conforming.
        let mut b = vec![0u8; MATCH_INFO_LEN];
        b[0..4].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        b[4] = 1;
        assert!(matches!(decode_match_info(&b), MatchVerdict::NonConforming(_)));
    }

    /// mk28 : fin de passe macOS (`0x1f 0x22 [0x0b] 0x70 [0x21]`), fin mk27 (`0x0b 0x70`), et porte de la passe suivante.
    #[test]
    fn mk28_pass_tail_and_next_pass() {
        let mac = MatchVariant::from_bits(MV_PLAY_70 | MV_TAIL_MACOS).unwrap();
        let mk27 = MatchVariant::from_bits(MV_PLAY_70).unwrap();
        assert!(mac.tail_macos && mac.play_70 && !mk27.tail_macos);
        assert_eq!(mac.bits(), MV_PLAY_70 | MV_TAIL_MACOS);
        // fin macOS après un match : 1f, 22, 0b, 70, 21 (notif TAG 0x03 vue)
        let mut sent = 0u8;
        for (op, bit) in [(0x1f, TAIL_1F), (0x22, TAIL_22), (0x0b, TAIL_0B), (0x70, TAIL_70), (0x21, TAIL_21)] {
            let (st, b) = check_pass_tail(&mac, sent, true, op, &[]).unwrap();
            assert_eq!((st.op, b), (op, bit));
            assert!(check_pass_tail(&mac, sent | b, true, op, &[]).is_err()); // jamais deux fois dans la même passe
            assert!(check_pass_tail(&mac, sent, true, op, &[0]).is_err()); // requêtes vides seulement
            sent |= b;
        }
        // fin macOS après un refus : pas de 0x0b, le 0x21 avant ou après le 0x70
        let s2 = TAIL_1F | TAIL_22;
        assert!(check_pass_tail(&mac, s2, true, 0x21, &[]).is_ok());
        assert!(check_pass_tail(&mac, s2 | TAIL_21, false, 0x70, &[]).is_ok());
        // ordre : 0x1f d'abord, 0x22 juste après, rien d'autre avant
        assert!(check_pass_tail(&mac, 0, false, 0x22, &[]).is_err());
        assert!(check_pass_tail(&mac, 0, false, 0x70, &[]).is_err());
        assert!(check_pass_tail(&mac, 0, false, 0x0b, &[]).is_err());
        assert!(check_pass_tail(&mac, TAIL_1F, false, 0x70, &[]).is_err());
        assert!(check_pass_tail(&mac, s2, false, 0x1f, &[]).is_err());
        // 0x21 jamais sans la notification TAG 0x03
        assert!(check_pass_tail(&mac, s2, false, 0x21, &[]).is_err());
        // fin mk27 : 0x0b et 0x70 seulement, dans un ordre ou l'autre
        assert!(check_pass_tail(&mk27, 0, false, 0x0b, &[]).is_ok());
        assert!(check_pass_tail(&mk27, TAIL_0B, false, 0x70, &[]).is_ok());
        assert!(check_pass_tail(&mk27, 0, false, 0x70, &[]).is_ok());
        for op in [0x1f, 0x22, 0x21] {
            assert!(check_pass_tail(&mk27, 0, true, op, &[]).is_err());
        }
        // 0x70 seulement si la variante le déclare ; aucun opcode de passe ni autre opcode dans la fin de passe
        let no70 = MatchVariant::from_bits(MV_TAIL_MACOS).unwrap();
        assert!(check_pass_tail(&no70, s2, false, 0x70, &[]).is_err());
        for op in [0x23, 0x06, 0x65, 0x07, 0x28, 0x09, 0x03, 0x27, 0x25, 0x0a, 0x6d, 0x71, 0x2b, 0x7d] {
            assert!(check_pass_tail(&mac, s2, true, op, &[]).is_err(), "{op:#x}");
        }
        assert!(is_tail_step(&TAIL_MATCH_POLICY) && is_tail_step(&TAIL_BGOPS_ENABLE) && is_tail_step(&TAIL_BGOPS_RESULT));
        assert!(!is_tail_step(&SAVE_BIOLOCKOUT) && !is_tail_step(&MATCH_SEQUENCE[0]));

        // passe suivante : plafond, fin de passe complète, lockState 0x02xx sans bits de verrouillage bio
        let full = TAIL_1F | TAIL_22 | TAIL_70;
        for ls in [0x0228u16, 0x0208, 0x0209, 0x0239] {
            assert!(check_next_pass(&mac, 3, 1, full, Some(ls)).is_ok(), "{ls:#06x}");
        }
        for ls in [0x0045u16, 0x0055, 0x0015, 0x0011, 0x0245, 0x0204, 0x0000] {
            assert!(check_next_pass(&mac, 3, 1, full, Some(ls)).is_err(), "{ls:#06x}");
        }
        assert!(check_next_pass(&mac, 3, 1, full, None).is_err());
        assert!(check_next_pass(&mac, 3, 3, full, Some(0x0228)).is_err()); // plafond déclaré atteint
        assert!(check_next_pass(&mac, 1, 1, full, Some(0x0228)).is_err()); // match_passes=1 : jamais de 2e passe
        assert!(check_next_pass(&mac, MATCH_PASSES_MAX + 1, 1, full, Some(0x0228)).is_err());
        assert!(check_next_pass(&mac, 0, 0, full, Some(0x0228)).is_err());
        assert!(check_next_pass(&mac, 3, 1, TAIL_1F | TAIL_70, Some(0x0228)).is_err()); // 0x22 manquant
        assert!(check_next_pass(&mac, 3, 1, TAIL_1F | TAIL_22, Some(0x0228)).is_err()); // 0x70 manquant
        assert!(check_next_pass(&mk27, 3, 1, TAIL_0B | TAIL_70, Some(0x0228)).is_ok());
        assert!(check_next_pass(&mk27, 3, 1, TAIL_0B, Some(0x0228)).is_err());
        assert!(pass_lock_ok(Some(0x0228)).is_ok() && pass_lock_ok(Some(0x0045)).is_err());
    }

    #[test]
    fn mk30_image_refused_at_0x07_retry_with_0x22_never_0x09() {
        // formes VU (C8/C11 13.5, mk29 natif) : +0x02, +0x06, +0x07
        let r = |m: u8, a: u8, b: u8| {
            let mut v = vec![0u8; IMG_RESULT_LEN];
            v[2] = m;
            v[6] = a;
            v[7] = b;
            v
        };
        assert_eq!(classify_img_result(&r(0, 1, 1)), ImgResult::Usable);
        assert_eq!(classify_img_result(&r(2, 0, 0)), ImgResult::Retry); // mk29 passe 3 (0x191), C8/C11 → 0x22
        assert_eq!(classify_img_result(&r(2, 1, 1)), ImgResult::Retry); // plus strict que macOS (0x09 sous macOS)
        assert_eq!(classify_img_result(&r(3, 1, 1)), ImgResult::Retry);
        assert_eq!(classify_img_result(&r(0, 1, 0)), ImgResult::Retry);
        assert_eq!(classify_img_result(&[0u8; 7]), ImgResult::Retry);
        assert_eq!(classify_img_result(&[]), ImgResult::Error);
        // 0x28 / 0x09 seulement après une image exploitable
        for op in [OP_CACHE_CAPTURE, OP_HANDLE_MATCH] {
            assert!(check_match_img(op, Some(ImgResult::Usable)).is_ok());
            for img in [None, Some(ImgResult::Retry), Some(ImgResult::Error)] {
                assert!(check_match_img(op, img).is_err(), "{op:#x} {img:?}");
            }
        }
        for op in [0x23, 0x06, 0x65, 0x07, 0x0b] {
            assert!(check_match_img(op, None).is_ok());
        }
        // 0x22 de reprise : vide, juste après le 0x07, image refusée
        assert!(core::ptr::eq(check_retry_bgops(RANK_AFTER_IMG_RESULT, Some(ImgResult::Retry), 0x22, &[]).unwrap(), &TAIL_BGOPS_ENABLE));
        assert!(check_retry_bgops(RANK_AFTER_IMG_RESULT, Some(ImgResult::Retry), 0x22, &[0]).is_err());
        assert!(check_retry_bgops(RANK_AFTER_IMG_RESULT, Some(ImgResult::Usable), 0x22, &[]).is_err());
        assert!(check_retry_bgops(RANK_AFTER_IMG_RESULT, Some(ImgResult::Error), 0x22, &[]).is_err());
        assert!(check_retry_bgops(RANK_AFTER_IMG_RESULT, None, 0x22, &[]).is_err());
        for next in [0, 1, 2, 3, 5, 6] {
            assert!(check_retry_bgops(next, Some(ImgResult::Retry), 0x22, &[]).is_err());
        }
        for op in [0x1f, 0x21, 0x0b, 0x23, 0x09] {
            assert!(check_retry_bgops(RANK_AFTER_IMG_RESULT, Some(ImgResult::Retry), op, &[]).is_err());
        }
        // 0x23 après une reprise : plafond et lockState
        assert!(check_retry_pass(MATCH_PASSES_MAX, 1, Some(0x0228)).is_ok());
        assert!(check_retry_pass(MATCH_PASSES_MAX, MATCH_PASSES_MAX, Some(0x0228)).is_err());
        assert!(check_retry_pass(MATCH_PASSES_MAX + 1, 1, Some(0x0228)).is_err());
        assert!(check_retry_pass(0, 0, Some(0x0228)).is_err());
        assert!(check_retry_pass(MATCH_PASSES_MAX, 1, Some(0x0045)).is_err());
        assert!(check_retry_pass(MATCH_PASSES_MAX, 1, None).is_err());
    }

    // --- J41 -------------------------------------------------------------------------------------------------------
    fn j41_info(done: u16, err: u16, progress: u16, complete: u32, uid: u32) -> Vec<u8> {
        let mut b = vec![0u8; ENROLL_INFO_LEN];
        b[0..2].copy_from_slice(&done.to_le_bytes());
        b[2..4].copy_from_slice(&err.to_le_bytes());
        b[4..6].copy_from_slice(&progress.to_le_bytes());
        b[ENROLL_INFO_COMPLETE_OFF..ENROLL_INFO_COMPLETE_OFF + 4].copy_from_slice(&complete.to_le_bytes());
        b[ENROLL_INFO_UID_OFF..ENROLL_INFO_UID_OFF + 4].copy_from_slice(&uid.to_le_bytes());
        b
    }
    fn j41_img(ok: bool) -> Vec<u8> {
        let mut b = vec![0u8; IMG_RESULT_LEN];
        if ok {
            b[6] = 1;
            b[7] = 1;
        } else {
            b[2] = 2;
        }
        b
    }
    fn j41_verdict(uid: u32) -> Vec<u8> {
        let mut b = vec![0u8; MATCH_INFO_LEN];
        b[0..4].copy_from_slice(&uid.to_le_bytes());
        if uid != MATCH_NO_MATCH_UID {
            b[4] = 0x5a;
        }
        b
    }
    fn j41_step(g: &mut J41Gate, op: u8, payload: &[u8], lock: Option<u16>, reply: &[u8]) -> J41Event {
        g.admit(op, payload, lock).unwrap_or_else(|e| panic!("{op:#x} refusé : {e:?} ({g:?})"));
        g.on_reply(op, reply)
    }
    fn j41_capture(g: &mut J41Gate, handle: u64, img_ok: bool, fold: Option<Vec<u8>>) {
        let image = vec![0u8; MATCH_IMAGE_TOTAL];
        j41_step(g, 0x23, &[], None, &[]);
        j41_step(g, 0x06, &build_enroll_params(handle), None, &[]);
        j41_step(g, 0x65, &image, None, &[]);
        j41_step(g, 0x07, &[], None, &j41_img(img_ok));
        j41_step(g, 0x28, &[], None, &[]);
        if let Some(f) = fold {
            j41_step(g, 0x08, &[], None, &f);
        } else {
            assert!(g.admit(0x08, &[], None).is_err(), "0x08 après une image refusée");
        }
        assert_eq!(j41_step(g, 0x22, &[], None, &[]), J41Event::AttemptEnd);
    }

    #[test]
    fn j41_enroll_params_form() {
        let b = build_enroll_params(0x0000_0005_1d61_0bc3);
        let nz: Vec<usize> = (0..b.len()).filter(|&i| b[i] != 0).collect();
        // VU ENR L6112 : +0x07, +0x13, +0x40..+0x44 (compteur), +0x44 (5), +0x4f
        assert_eq!(nz, vec![0x07, 0x13, 0x40, 0x41, 0x42, 0x43, 0x44, 0x4f]);
        assert!(check_enroll_params(&b).is_ok());
        assert!(check_enroll_params(&build_enroll_params(1)).is_ok());
        assert!(check_enroll_params(&build_match_params(1000, 1)).is_err());
        let mut c = b;
        c[0x67] = 0xe8;
        assert!(check_enroll_params(&c).is_err());
        assert!(check_enroll_params(&b[..0x96]).is_err());
    }

    #[test]
    fn j41_enroll_info_decode() {
        assert_eq!(decode_enroll_info(&j41_info(0, 0, 0x3d, 0, 0)), EnrollFold::Progress(0x3d));
        assert_eq!(decode_enroll_info(&j41_info(1, 0, 0xff, 1, 1000)), EnrollFold::Complete { uid: 1000, progress: 0xff });
        assert_eq!(decode_enroll_info(&j41_info(0, 7, 0, 0, 0)), EnrollFold::Error(7));
        assert!(matches!(decode_enroll_info(&j41_info(1, 0, 0xff, 0, 1000)), EnrollFold::NonConforming(_)));
        assert!(matches!(decode_enroll_info(&j41_info(0, 0, 0xff, 1, 1000)), EnrollFold::NonConforming(_)));
        assert!(matches!(decode_enroll_info(&[]), EnrollFold::NonConforming(_)));
        assert!(matches!(decode_enroll_info(&vec![0u8; ENROLL_INFO_LEN - 1]), EnrollFold::NonConforming(_)));
    }

    #[test]
    fn j41_full_session() {
        let mut g = J41Gate::new(1000);
        j41_capture(&mut g, 1, true, Some(j41_info(0, 0, 0x3c, 0, 0)));
        j41_capture(&mut g, 2, false, None);
        // rien d'autre que la capture suivante pendant l'enrôlement : ni match, ni sauvegarde, ni extend-enroll
        for op in [0x09, 0x08, 0x27, 0x6c, 0x37, 0x54, 0x70, 0x71, 0x6d, 0x2b, 0x39, 0x03, 0x1f, 0x22] {
            assert!(g.admit(op, &[], Some(0x0208)).is_err(), "{op:#x}");
        }
        j41_capture(&mut g, 3, true, Some(j41_info(1, 0, 0xff, 1, 1000)));
        assert!(g.enrolled && g.phase == J41Phase::Match && g.folds == 2 && g.attempts == 3);
        // passe de match : exige un lockState 0x02xx sans verrouillage bio pour l'uid
        assert!(g.admit(0x23, &[], None).is_err());
        assert!(g.admit(0x23, &[], Some(0x0004)).is_err());
        assert!(g.admit(0x23, &[], Some(0x0245)).is_err());
        let image = vec![0u8; MATCH_IMAGE_TOTAL];
        j41_step(&mut g, 0x23, &[], Some(0x0208), &[]);
        assert!(g.admit(0x06, &build_enroll_params(4), None).is_err());
        assert!(g.admit(0x06, &build_match_params(501, 4), None).is_err());
        j41_step(&mut g, 0x06, &build_match_params(1000, 4), None, &[]);
        j41_step(&mut g, 0x65, &image, None, &[]);
        j41_step(&mut g, 0x07, &[], None, &j41_img(true));
        assert!(g.admit(0x22, &[], None).is_err());
        j41_step(&mut g, 0x28, &[], None, &[]);
        assert_eq!(j41_step(&mut g, 0x09, &[], None, &j41_verdict(1000)), J41Event::Verdict(MatchVerdict::Match { uid: 1000 }));
        assert!(g.admit(0x70, &[], None).is_err());
        j41_step(&mut g, 0x1f, &[], None, &[5, 5]);
        assert_eq!(j41_step(&mut g, 0x22, &[], None, &[]), J41Event::PassEnd);
        // 2e passe : image refusée → 0x22 direct (règle mk30), pas de 0x28
        j41_step(&mut g, 0x23, &[], Some(0x0208), &[]);
        j41_step(&mut g, 0x06, &build_match_params(1000, 5), None, &[]);
        j41_step(&mut g, 0x65, &image, None, &[]);
        j41_step(&mut g, 0x07, &[], None, &j41_img(false));
        assert!(g.admit(0x28, &[], None).is_err());
        assert_eq!(j41_step(&mut g, 0x22, &[], None, &[]), J41Event::PassEnd);
        // 3e passe : refus
        j41_step(&mut g, 0x23, &[], Some(0x0208), &[]);
        j41_step(&mut g, 0x06, &build_match_params(1000, 6), None, &[]);
        j41_step(&mut g, 0x65, &image, None, &[]);
        j41_step(&mut g, 0x07, &[], None, &j41_img(true));
        j41_step(&mut g, 0x28, &[], None, &[]);
        j41_step(&mut g, 0x09, &[], None, &j41_verdict(MATCH_NO_MATCH_UID));
        j41_step(&mut g, 0x1f, &[], None, &[5, 5]);
        j41_step(&mut g, 0x22, &[], None, &[]);
        assert_eq!((g.passes, g.matches, g.refus), (3, 1, 1));
        assert!(g.admit(0x23, &[], Some(0x0208)).is_err(), "budget de passes");
        assert!(g.admit(0x0b, &[0], None).is_err());
        assert_eq!(j41_step(&mut g, 0x0b, &[], None, &[]), J41Event::Closed);
        for op in [0x0b, 0x23, 0x22] {
            assert!(g.admit(op, &[], Some(0x0208)).is_err());
        }
    }

    #[test]
    fn j41_fail_closed() {
        let image = vec![0u8; MATCH_IMAGE_TOTAL];
        // 0x07 en erreur (TAG 0xff) → seul le 0x0b
        let mut g = J41Gate::new(1000);
        j41_step(&mut g, 0x23, &[], None, &[]);
        assert!(g.admit(0x06, &build_match_params(1000, 1), None).is_err());
        j41_step(&mut g, 0x06, &build_enroll_params(1), None, &[]);
        assert!(g.admit(0x65, &image[..0x1000], None).is_err());
        j41_step(&mut g, 0x65, &image, None, &[]);
        j41_step(&mut g, 0x07, &[], None, &[]);
        assert_eq!(g.phase, J41Phase::Closing);
        assert!(g.admit(0x28, &[], None).is_err() && g.admit(0x22, &[], None).is_err());
        j41_step(&mut g, 0x0b, &[], None, &[]);
        // 0x08 hors forme, en erreur, ou complet pour un autre uid → Closing
        for bad in [Vec::new(), j41_info(0, 3, 0, 0, 0), j41_info(1, 0, 0xff, 1, 501)] {
            let mut g = J41Gate::new(1000);
            j41_step(&mut g, 0x23, &[], None, &[]);
            j41_step(&mut g, 0x06, &build_enroll_params(1), None, &[]);
            j41_step(&mut g, 0x65, &image, None, &[]);
            j41_step(&mut g, 0x07, &[], None, &j41_img(true));
            j41_step(&mut g, 0x28, &[], None, &[]);
            j41_step(&mut g, 0x08, &[], None, &bad);
            assert_eq!(g.phase, J41Phase::Closing);
            assert!(g.admit(0x22, &[], None).is_err() && g.admit(0x23, &[], None).is_err());
            assert!(g.admit(0x0b, &[], None).is_ok());
        }
        // budget de captures
        let mut g = J41Gate::new(1000);
        for k in 0..J41_MAX_ATTEMPTS {
            j41_capture(&mut g, u64::from(k), false, None);
        }
        assert!(g.admit(0x23, &[], None).is_err());
        assert!(g.admit(0x0b, &[], None).is_ok());
        // un verdict pour un autre uid ferme la session
        let mut g = J41Gate::new(1000);
        j41_capture(&mut g, 1, true, Some(j41_info(1, 0, 0xff, 1, 1000)));
        j41_step(&mut g, 0x23, &[], Some(0x0208), &[]);
        j41_step(&mut g, 0x06, &build_match_params(1000, 2), None, &[]);
        j41_step(&mut g, 0x65, &image, None, &[]);
        j41_step(&mut g, 0x07, &[], None, &j41_img(true));
        j41_step(&mut g, 0x28, &[], None, &[]);
        j41_step(&mut g, 0x09, &[], None, &j41_verdict(501));
        assert_eq!(g.phase, J41Phase::Closing);
        assert!(g.admit(0x1f, &[], None).is_err());
        assert!(is_j41_step(&J41_HANDLE_ENROLL) && !is_j41_step(&MATCH_SEQUENCE[5]));
    }

    // --- J42a : finalisation (synthétique : formes VU, aucun octet capturé) ------------------------------------------
    fn j42a_complete_info(uid: u32) -> Vec<u8> {
        let mut b = j41_info(1, 0, 0xff, 1, uid);
        for (i, x) in b[ENROLL_INFO_TID_OFF..ENROLL_INFO_TID_OFF + TEMPLATE_ID_LEN].iter_mut().enumerate() {
            *x = 0xa0 | i as u8; // id de gabarit d'EXEMPLE
        }
        b
    }
    fn j42a_enrolled() -> J41Gate {
        let mut g = J41Gate::new_j42a(1000);
        j41_capture(&mut g, 1, true, Some(j41_info(0, 0, 0x3c, 0, 0)));
        // dernière capture : 0x08 « complete » → finalisation directe (pas de 0x22 de fin de capture, ENR L6333-L6345)
        let image = vec![0u8; MATCH_IMAGE_TOTAL];
        j41_step(&mut g, 0x23, &[], None, &[]);
        j41_step(&mut g, 0x06, &build_enroll_params(2), None, &[]);
        j41_step(&mut g, 0x65, &image, None, &[]);
        j41_step(&mut g, 0x07, &[], None, &j41_img(true));
        j41_step(&mut g, 0x28, &[], None, &[]);
        j41_step(&mut g, 0x08, &[], None, &j42a_complete_info(1000));
        assert!(g.enrolled && g.phase == J41Phase::Finalize && g.fin == 0);
        g
    }
    fn j42a_reply(op: u8, arg: FinArg, uid: u32) -> Vec<u8> {
        match (op, arg) {
            (OP_PREPARE_SAVE_CATACOMB, FinArg::CatUser) => ltfc(uid, 0x2cb4),
            (OP_PREPARE_SAVE_CATACOMB, _) => ltfc(CATACOMB_UID_NONE, 0x11c),
            (OP_SAVE_BIOLOCKOUT, _) => {
                let mut h = vec![0u8; BIOLOCKOUT_LEN];
                h[..4].copy_from_slice(&BIOLOCKOUT_MAGIC);
                h
            }
            _ => vec![1; 0x10],
        }
    }

    #[test]
    fn j42a_finalize_sequence_is_enr() {
        let ops: Vec<u8> = J42A_FINALIZE.iter().map(|x| x.0).collect();
        assert_eq!(ops, [0x2b, 0x39, 0x22, 0x54, 0x6b, 0x79, 0x6c, 0x37, 0x33, 0x36, 0x6c, 0x37, 0x70]);
        assert!(J42A_FINALIZE.iter().zip(J42A_STEPS.iter()).all(|(a, s)| a.0 == s.op));
        assert_eq!(build_catacomb_arg(CATACOMB_UID_NONE), [0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let t = [7u8; TEMPLATE_ID_LEN];
        let a = build_topology_arg(1000, &t);
        assert_eq!((&a[..4], &a[4..]), (&1000u32.to_le_bytes()[..], &t[..]));
        assert!(is_j42a_step(&J42A_STEPS[6]) && !is_j42a_step(&SAVE_BIOLOCKOUT) && !is_j42a_step(&J41_HANDLE_ENROLL));
    }

    #[test]
    fn j42a_full_session() {
        let mut g = j42a_enrolled();
        // pas de passe de match, pas de 0x22 hors rang, pas de 0x27 / 0x7d (2e tour non joué)
        for op in [0x23, 0x27, 0x7d, 0x6c, 0x37, 0x70, 0x71, 0x6d, 0x09] {
            assert!(g.admit(op, &[], Some(0x0208)).is_err(), "{op:#x}");
        }
        let tid = g.tid;
        assert_eq!(tid[0], 0xa0);
        let mut buf = [0u8; FIN_ARG_MAX];
        let mut evs = Vec::new();
        for rank in 0..J42A_FINALIZE.len() as u8 {
            let (op, n) = j42a_finalize_payload(rank, 1000, &tid, &mut buf).unwrap();
            let arg = J42A_FINALIZE[usize::from(rank)].1;
            // charge fausse : uid 501 / autre id / catacombe de l'autre uid
            if n > 0 {
                let mut bad = buf;
                bad[0] ^= 1;
                assert!(g.admit(op, &bad[..n], None).is_err(), "rang {rank}");
            }
            assert!(g.admit(0x23, &[], None).is_err());
            evs.push(j41_step(&mut g, op, &buf[..n], None, &j42a_reply(op, arg, 1000)));
        }
        assert_eq!(evs[6], J41Event::Exported { system: false, len: 0x2cb4 });
        assert_eq!(evs[10], J41Event::Exported { system: true, len: 0x11c });
        assert_eq!(evs[12], J41Event::Hrlb(BIOLOCKOUT_LEN));
        assert_eq!(evs[0], J41Event::FinStep(0x2b));
        assert!(g.exported_user && g.exported_system && g.phase == J41Phase::Closing);
        assert!(g.admit(0x2b, &1000u32.to_le_bytes(), None).is_err());
        assert_eq!(j41_step(&mut g, 0x0b, &[], None, &[]), J41Event::Closed);
    }

    #[test]
    fn j42a_fail_closed() {
        // export de la catacombe d'un autre uid → seul le 0x0b
        let mut g = j42a_enrolled();
        let tid = g.tid;
        let mut buf = [0u8; FIN_ARG_MAX];
        for rank in 0..6u8 {
            let (op, n) = j42a_finalize_payload(rank, 1000, &tid, &mut buf).unwrap();
            j41_step(&mut g, op, &buf[..n], None, &[]);
        }
        let (op, n) = j42a_finalize_payload(6, 1000, &tid, &mut buf).unwrap();
        assert_eq!(j41_step(&mut g, op, &buf[..n], None, &ltfc(501, 0x2cb4)), J41Event::Step);
        assert_eq!(g.phase, J41Phase::Closing);
        let (op, n) = j42a_finalize_payload(7, 1000, &tid, &mut buf).unwrap();
        assert!(g.admit(op, &buf[..n], None).is_err(), "pas de 0x37 après un export hors forme");
        // export vide (TAG 0xff) → seul le 0x0b
        let mut g = j42a_enrolled();
        for rank in 0..6u8 {
            let (op, n) = j42a_finalize_payload(rank, 1000, &tid, &mut buf).unwrap();
            j41_step(&mut g, op, &buf[..n], None, &[]);
        }
        let (op, n) = j42a_finalize_payload(6, 1000, &tid, &mut buf).unwrap();
        j41_step(&mut g, op, &buf[..n], None, &[]);
        assert_eq!(g.phase, J41Phase::Closing);
        // « complete » sans id de gabarit → seul le 0x0b
        let mut g = J41Gate::new_j42a(1000);
        let image = vec![0u8; MATCH_IMAGE_TOTAL];
        j41_step(&mut g, 0x23, &[], None, &[]);
        j41_step(&mut g, 0x06, &build_enroll_params(1), None, &[]);
        j41_step(&mut g, 0x65, &image, None, &[]);
        j41_step(&mut g, 0x07, &[], None, &j41_img(true));
        j41_step(&mut g, 0x28, &[], None, &[]);
        let ev = j41_step(&mut g, 0x08, &[], None, &j41_info(1, 0, 0xff, 1, 1000));
        assert!(matches!(ev, J41Event::Fold(EnrollFold::NonConforming(_))) && g.phase == J41Phase::Closing);
        // J41 inchangé : sans finalize, « complete » → 0x22 puis passes de match
        let mut g = J41Gate::new(1000);
        j41_capture(&mut g, 1, true, Some(j42a_complete_info(1000)));
        assert_eq!(g.phase, J41Phase::Match);
    }

    #[test]
    fn x2b_two_queries_only() {
        let uid = 1000u32.to_le_bytes();
        for (rank, op) in [(0, 0x33), (1, 0x36)] {
            let s = check_x2b_query(rank, op, &uid).unwrap();
            assert!(s.op == op && is_x2b_query(s) && !s.frag_in && s.reply_min == 0);
            assert!(!is_j42a_step(s) && !is_match_step(s) && !is_j41_step(s) && !is_tail_step(s));
            for other in 0..=255u8 {
                assert_eq!(check_x2b_query(rank, other, &uid).is_ok(), other == op, "{other:#x}");
            }
            for p in [&[][..], &501u32.to_le_bytes(), &uid[..3], &[0xe8, 3, 0, 0, 0]] {
                assert!(check_x2b_query(rank, op, p).is_err());
            }
        }
        assert!(check_x2b_query(2, 0x33, &uid).is_err());
        assert!(!J42A_STEPS.iter().any(is_x2b_query) && !RELAY_SEQUENCE.iter().any(is_x2b_query));
    }
}
