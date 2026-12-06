//! Biometric phase (EP 0x08): the MATCH wire sequence (VU C20/C11/C8/C6) and the ENROLL wire sequence (VU as of
//! 2026-12-06 in `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll/`, `docs/messages.md` §B/§C-bis; the earlier
//! `source: kext` guess of `docs/sbio_enroll.md` is now superseded by this capture). This module is a **map + verdict
//! /info parser only**: it does NOT build commands.
//!
//! The capture (J18 prep) CONFIRMS and SHARPENS the two walls of `docs/j6_enroll_match_protocol.md` §4.1/§4.2/§8.1:
//!  - `0x03 commandStartEnroll` does NOT appear on the enroll wire at all (what arms enroll mode is not isolated on
//!    the wire — likely a biometrickitd command / the keybag binding). So `ENROLL_START` is kept ONLY as the J6a
//!    experimental probe (a guessed all-zero `enroll_indata_v2_t`, `sbio_gate::ENROLL_INDATA_MIN`), never a faithful
//!    step; its payload stays `Unknown`.
//!  - each enroll pass is `0x23 0x06 0x65×2 0x07 0x28 0x08 0x22`; `0x08 handleEnrollment` carries an EMPTY request
//!    (VU: A total +0x04 = 0) and returns `enrollment_info_t` (0xc98). But the pass CANNOT be driven natively because
//!    `0x06 _lastImageProcessingParams` (per-lock nonce, origin unread, tied to the keybag) and `0x28 cacheCaptureData`
//!    are UNKNOWN payloads. The wall is UPSTREAM of handleEnrollment, not at it.
//!
//! So the driver cannot relay a faithful enroll/match today (D2 + the 0x06/0x28 blobs). The `verified` pieces the
//! driver WILL read when a real match/enroll becomes reachable are read-only parsers: `parse_verdict` (0x09
//! `match_info_t`, VERIFIED `docs/verification_status.md`), `enroll_complete`/`enroll_error` (0x08 `enrollment_info_t`),
//! and `parse_export` (0x6c `LTFC` catacomb header). Everything else here is a reference table for the replay tests.
use crate::{le_u16, le_u32};

pub const EP_SBIO: u8 = 0x08;

/// Whether the AP payload of a step is known (constant or relayed from a known source) or UNKNOWN (cannot be built).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Payload {
    /// No payload (A length 0).
    Empty,
    /// The live sensor image (0x7200, read over SPI; verified structure, relayed opaque).
    Image,
    /// A reply relayed from the SEP/sensor (opaque bytes, length checked elsewhere).
    Relayed,
    /// UNKNOWN origin: cannot be synthesised natively (0x03 enroll_indata, 0x06 image-processing params).
    Unknown(&'static str),
    /// A reply the SEP returns (for steps read B-side): not an AP payload.
    Reply,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BioStep {
    pub op: u8,
    pub name: &'static str,
    pub payload: Payload,
    /// Exact B length when known (VU), else None.
    pub reply_len: Option<usize>,
}

const fn s(op: u8, name: &'static str, payload: Payload, reply_len: Option<usize>) -> BioStep {
    BioStep { op, name, payload, reply_len }
}

/// One MATCH attempt as observed on the wire (C20 ~614 s, C11, C8, C6; `docs/messages.md` §SBIO, verdict VERIFIED).
/// The sensor image is read over SPI BEFORE 0x65. `0x06` is UNKNOWN (D6) → cannot be built natively. `0x1e` appears
/// only on the retry branch (0x07 result `+0x00`=2); the core is 0x23 06 65 07 [1e] 09 1f 22 0b, then `<03` → 0x21.
pub const MATCH_SEQUENCE: [BioStep; 9] = [
    s(0x23, "asyncCapture(start)", Payload::Empty, Some(0)),
    s(0x06, "imageProcessingParams", Payload::Unknown("_lastImageProcessingParams 0xa7, per-lock nonce (D6)"), Some(0)),
    s(0x65, "image", Payload::Image, Some(0)),
    s(0x07, "imageResult", Payload::Empty, Some(0xc0)),
    s(0x1e, "matchStep", Payload::Empty, Some(0)),
    s(0x09, "handleMatch(VERDICT)", Payload::Empty, Some(VERDICT_LEN)),
    s(0x1f, "cacheMatchPolicy", Payload::Empty, Some(2)),
    s(0x22, "enableBgOps", Payload::Empty, Some(0)),
    s(0x0b, "commandCancel", Payload::Empty, Some(0)),
];

/// One ENROLL pass, VU in the 2026-12-06 capture (`docs/messages.md` §B/§C-bis): `0x23 0x06 0x65×2 0x07 0x28 0x08
/// 0x22`, repeated 7×, the SEP deciding the count. Corrects the earlier `source: kext` guess (no `0x1e`; `0x28` and
/// `0x22` are present). `0x08 handleEnrollment` carries an EMPTY request (VU: A total +0x04 = 0) and returns
/// `enrollment_info_t` (0xc98). The pass CANNOT be driven natively: `0x06` (per-lock nonce, D6) and `0x28`
/// (`cacheCaptureData`) are UNKNOWN. The loop ends when `enrollment_info_t +0xbfe != 0` (COMPLETE).
pub const ENROLL_CYCLE: [BioStep; 7] = [
    s(0x23, "asyncCapture(start)", Payload::Empty, Some(0)),
    s(0x06, "imageProcessingParams", Payload::Unknown("_lastImageProcessingParams, per-lock nonce (D6)"), Some(0)),
    s(0x65, "image", Payload::Image, Some(0)),
    s(0x07, "imageResult", Payload::Empty, Some(0xc0)),
    s(0x28, "cacheCaptureData", Payload::Unknown("cacheCaptureData input, content unread"), None),
    s(0x08, "handleEnrollment", Payload::Empty, Some(ENROLL_INFO_LEN)),
    s(0x22, "enableBgOps(passEnd)", Payload::Empty, Some(0)),
];

/// One post-enroll AUTO-VERIFY pass, VU (§B): the SEP re-matches the fresh finger 6×, `0x23 0x06 0x65×2 0x07 0x28 0x09
/// 0x1f 0x22 0x70`. Same `0x06`/`0x28` wall as the enroll pass; `0x09` returns the usual `match_info_t`.
pub const ENROLL_VERIFY: [BioStep; 8] = [
    s(0x23, "asyncCapture(start)", Payload::Empty, Some(0)),
    s(0x06, "imageProcessingParams", Payload::Unknown("_lastImageProcessingParams, per-lock nonce (D6)"), Some(0)),
    s(0x65, "image", Payload::Image, Some(0)),
    s(0x07, "imageResult", Payload::Empty, Some(0xc0)),
    s(0x28, "cacheCaptureData", Payload::Unknown("cacheCaptureData input, content unread"), None),
    s(0x09, "handleMatch(VERDICT)", Payload::Empty, Some(VERDICT_LEN)),
    s(0x1f, "cacheMatchPolicy", Payload::Empty, Some(2)),
    s(0x22, "enableBgOps", Payload::Empty, Some(0)),
];

/// J6a E-ENROLL-START experimental probe ONLY (not a faithful enroll step: `0x03` is ABSENT from the real enroll wire,
/// §8.1). The payload is the guessed all-zero `enroll_indata_v2_t` (`sbio_gate::ENROLL_INDATA_MIN`), kept `Unknown`.
pub const ENROLL_START: BioStep = s(0x03, "commandStartEnroll(probe)", Payload::Unknown("enroll_indata_v2_t 68 bytes, from biometrickitd — ABSENT from the real enroll wire"), Some(0));

/// `enrollment_info_t` length (VU kext assert `docs/sbio_enroll.md` §5, reconfirmed VU resp B total 0xc98 §C-bis).
pub const ENROLL_INFO_LEN: usize = 0xc98;
/// `match_info_t` length (VU kext, VERIFIED c6/c8/c11; reconfirmed VU total 0xca2 §C-bis).
pub const VERDICT_LEN: usize = 0xca2;
/// uid 501 of this machine (`id -u` of the first native account), one success marker of 0x09 `+0x00`.
pub const UID_MATCH: u32 = 0x1f5;
/// no-match marker of 0x09 `+0x00`.
pub const NO_MATCH: u32 = 0xffff_ffff;

/// Magic of the exported catacomb (0x6c `PrepareSaveCatacomb` reply charge +0x00, VU §C-bis: `4c 54 46 43`).
pub const LTFC_MAGIC: [u8; 4] = *b"LTFC";

/// The header of an exported catacomb blob (0x6c reply, gt header already stripped): the only fields the AP reads
/// before persisting the opaque blob to disk and re-serving it in 0x6d at the next boot. VU §C-bis: charge +0x00 magic
/// `LTFC`, +0x04 u32 version (0x0a seen), +0x08 u32 uid (502 = 0x1f6, or 0xffffffff for the global/empty catacomb).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Export {
    pub version: u32,
    pub uid: u32,
}

/// Reads the `LTFC` header of a 0x6c export reply (charge = reassembled payload, gt header stripped). The sealed body
/// after +0x0c is NEVER interpreted (template material). `None` if too short or the magic is wrong.
pub fn parse_export(charge: &[u8]) -> Option<Export> {
    if charge.len() < 0x0c || charge[0..4] != LTFC_MAGIC {
        return None;
    }
    Some(Export { version: le_u32(charge, 4).ok()?, uid: le_u32(charge, 8).ok()? })
}

/// True if any step of the enroll/verify/match sequences carries a payload we cannot build natively (0x03, 0x06,
/// 0x28). Used to keep the gate fail-closed: a bio relay of the capture passes is refused while these are Unknown.
pub const fn has_unknown_payload() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Recognised finger: uid and the 16-byte template identifier.
    Match { uid: u32, ident: [u8; 16] },
    /// No match (`+0x00` = 0xffffffff).
    NoMatch,
    /// The 0x09 reply did not have the `match_info_t` length.
    BadLen(usize),
}

/// Reads the verdict of a 0x09 reply. `info` = the reassembled `match_info_t` payload (gt header already stripped, as
/// `gt::Transfer::blob`). VERIFIED (`docs/verification_status.md`): `+0x00` = 0x1f5 (uid) or 0xffffffff, `+0x04` 16 B
/// = template id on success. Nothing else is interpreted (image metadata is never decoded).
pub fn parse_verdict(info: &[u8]) -> Verdict {
    if info.len() != VERDICT_LEN {
        return Verdict::BadLen(info.len());
    }
    match le_u32(info, 0) {
        Ok(UID_MATCH) => {
            let mut id = [0u8; 16];
            id.copy_from_slice(&info[4..20]);
            Verdict::Match { uid: UID_MATCH, ident: id }
        }
        Ok(NO_MATCH) | Ok(_) => Verdict::NoMatch,
        Err(_) => Verdict::BadLen(info.len()),
    }
}

/// Reads the COMPLETE flag of an `enrollment_info_t` (0x08 reply). `+0x02` u16 != 0 = error, `+0xbfe` u32 != 0 =
/// enrolment complete (`docs/sbio_enroll.md` §5). `source: kext`, never run.
pub fn enroll_complete(info: &[u8]) -> Option<bool> {
    if info.len() != ENROLL_INFO_LEN {
        return None;
    }
    le_u32(info, 0xbfe).ok().map(|v| v != 0)
}

pub fn enroll_error(info: &[u8]) -> Option<u16> {
    if info.len() != ENROLL_INFO_LEN {
        return None;
    }
    le_u16(info, 2).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_success_and_fail() {
        let mut m = vec![0u8; VERDICT_LEN];
        m[0..4].copy_from_slice(&UID_MATCH.to_le_bytes());
        let id = [0x11u8, 0x22, 0x33, 0x44, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        m[4..20].copy_from_slice(&id);
        assert_eq!(parse_verdict(&m), Verdict::Match { uid: UID_MATCH, ident: id });
        let mut f = vec![0u8; VERDICT_LEN];
        f[0..4].copy_from_slice(&NO_MATCH.to_le_bytes());
        assert_eq!(parse_verdict(&f), Verdict::NoMatch);
        assert_eq!(parse_verdict(&[0u8; 10]), Verdict::BadLen(10));
    }

    #[test]
    fn enroll_flags() {
        let mut i = vec![0u8; ENROLL_INFO_LEN];
        assert_eq!(enroll_complete(&i), Some(false));
        assert_eq!(enroll_error(&i), Some(0));
        i[0xbfe] = 1;
        i[2] = 5;
        assert_eq!(enroll_complete(&i), Some(true));
        assert_eq!(enroll_error(&i), Some(5));
        assert_eq!(enroll_complete(&[0u8; 3]), None);
    }

    #[test]
    fn sequences_carry_the_unknown_payloads() {
        // The gate must stay fail-closed: every capture-driven sequence holds at least one Unknown payload.
        assert!(has_unknown_payload());
        assert!(MATCH_SEQUENCE.iter().any(|s| matches!(s.payload, Payload::Unknown(_))));
        assert!(ENROLL_CYCLE.iter().any(|s| matches!(s.payload, Payload::Unknown(_))));
        assert!(ENROLL_VERIFY.iter().any(|s| matches!(s.payload, Payload::Unknown(_))));
        assert!(matches!(ENROLL_START.payload, Payload::Unknown(_)));
        // The verdict step is 0x09 with the verified length.
        let v = MATCH_SEQUENCE.iter().find(|s| s.op == 0x09).unwrap();
        assert_eq!(v.reply_len, Some(0xca2));
    }

    #[test]
    fn enroll_cycle_matches_the_captured_order() {
        // VU 2026-12-06 (§B): 0x23 0x06 0x65 0x07 0x28 0x08 0x22 — NO 0x1e; 0x28 and 0x22 present.
        let ops: Vec<u8> = ENROLL_CYCLE.iter().map(|s| s.op).collect();
        assert_eq!(ops, [0x23, 0x06, 0x65, 0x07, 0x28, 0x08, 0x22]);
        // handleEnrollment: empty request (VU A total 0), enrollment_info_t reply.
        let he = ENROLL_CYCLE.iter().find(|s| s.op == 0x08).unwrap();
        assert_eq!(he.payload, Payload::Empty);
        assert_eq!(he.reply_len, Some(ENROLL_INFO_LEN));
        // Auto-verify (§B): 0x23 0x06 0x65 0x07 0x28 0x09 0x1f 0x22.
        let vops: Vec<u8> = ENROLL_VERIFY.iter().map(|s| s.op).collect();
        assert_eq!(vops, [0x23, 0x06, 0x65, 0x07, 0x28, 0x09, 0x1f, 0x22]);
    }

    #[test]
    fn export_ltfc_header() {
        // VU §C-bis: charge +0x00 "LTFC", +0x04 version 0x0a, +0x08 uid 0x1f6 (502).
        let mut c = vec![0u8; 0x40];
        c[0..4].copy_from_slice(&LTFC_MAGIC);
        c[4..8].copy_from_slice(&0x0au32.to_le_bytes());
        c[8..12].copy_from_slice(&0x1f6u32.to_le_bytes());
        assert_eq!(parse_export(&c), Some(Export { version: 0x0a, uid: 0x1f6 }));
        // Global/empty catacomb: uid 0xffffffff.
        c[8..12].copy_from_slice(&NO_MATCH.to_le_bytes());
        assert_eq!(parse_export(&c), Some(Export { version: 0x0a, uid: NO_MATCH }));
        // Wrong magic / too short → None (never mistaken for a template).
        c[0] = 0;
        assert_eq!(parse_export(&c), None);
        assert_eq!(parse_export(&LTFC_MAGIC), None);
    }
}
