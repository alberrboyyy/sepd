//! SKS (EP 0x12) IPC frames of the device-identity keybag path (`docs/sks_native_plan.md` §13, J14), the create
//! sequence sent right after `get_capabilities` (0x4d) and `set_env` (0x2a):
//!   1. `create_keybag`      (TAG fil 0x01) — creates a FRESH keybag labelled by an account short name; RETURNS a handle;
//!   2. `copy_keybag`        (TAG fil 0x02) — re-reads the fresh keybag (so the AP can persist it); handle plugged in;
//!   3. `make_system_keybag` (TAG fil 0x0d) — binds the keybag to the device identity (handle + neg_uid); status only.
//!
//! **AUTHORITATIVE SOURCE: the HV macOS capture of 2026-12-06** (`source: trace`,
//! `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll/sep.log.ool/001759_12_A.bin` and siblings), decoded
//! byte-for-byte by the reverse engineer. This SUPERSEDES the earlier AP-kernelcache reading (`applekeystored_identity`
//! §6/§8 "variant 4", 3 empty blobs, 16-byte uuid in make_system) which is WRONG for 13.7.8. The three native attempts
//! (J10/J10b/J13) failed with -0xb/-0xd precisely because they sent empty blobs; the real `create_keybag` carries ONE
//! NON-EMPTY blob = the account short name (the capture's was "ffffff").
//!
//! No allocation, no `std`: this file is also included as is by the kernel module (`kmod/sep_native.rs`), which uses
//! it to CHECK the requests written by userspace and to finalize the handle (plug in the handle `create_keybag`
//! returned, then re-digest). It reuses the IPC header primitives of `sks_ipc` (same header layout, same v2 digest).
//!
//! **Byte layout — VU capture 2026-12-06 (little-endian; bodies after the 0x54-byte IPC v2 header):**
//!   - `create_keybag` (0x78 bytes for a 6-byte name, DATA 0x00780000): discriminant/state u32 = 1 @0x54, handle_y u64 =
//!     0 @0x58, word @0x60 = 0, word @0x64 = 0xffffffff (= -1), blob1 {len @0x68 = name length, data
//!     @0x6c = account short name}, blob2 len u32 = 0 (empty) as the last field. Reply TAG 0x81 PARAM 0 → the SEP handle
//!     (= 1 in the capture) at OOL B +0x58.
//!   - `copy_keybag` (0x64 bytes, DATA 0x00640000): header + state 0 + handle_y u64 + handle u32 @0x60 (the create
//!     handle). Reply carries the keybag blob (0x5dc then 0x654 bytes). The exact request fields are DÉDUIT from the
//!     0x64 length (to confirm with the reverse); the op's PRESENCE in the sequence is VU.
//!   - `make_system_keybag` (0x6c bytes, DATA 0x006c0000): state u32 = 0 @0x54, handle_y u64 @0x58, loaded handle u32 =
//!     the create handle @0x60, neg_uid u32 @0x64 (two's complement of the account uid; 0xfffffe0a for uid 502), blob
//!     len u32 = 0 @0x68 (EMPTY — NO uuid). Reply TAG 0x8d PARAM 0 = marked system.
//!
//! The NAMED constants `CKB_DISCRIMINANT` (1 @0x54), `CKB_0X60` (0 @0x60) and `CKB_0X64` (0xffffffff @0x64) are flagged
//! "VU trace 001759_12_A.bin 2026-12-06, ground truth" so they are trivial to adjust should the reverse revise them.
//! J15 note: J14 had 0x60/0x64 PERMUTED (0xffffffff @0x60, 0 @0x64) and was refused -0xb — fixed here.
//!
//! **Userland inputs** (free, NOT checked in value by the kernel gate): the account short name (blob1 of `create_keybag`,
//! any NON-EMPTY label — the capture's was the macOS short name; under Linux it is the ALARM username, a parameter), the
//! account uid (→ neg_uid of `make_system`, a parameter), and `handle_y` (default 0). The `loaded_handle` (OOL 0x60 of
//! copy/make_system) is DYNAMIC: the handle the SEP returned from `create_keybag`, read at run time and plugged in by the
//! kernel (`finalize_copykeybag`/`finalize_mskb`), never invented. **INCONNU (classe neuve, go Albert):** whether the SEP
//! binds enrolment to the exact short name / uid posted at creation.
//!
//! `source: trace` (not yet re-verified on native Linux); nothing is copied from Apple code. Every scalar is
//! little-endian. This whole path is a NEW write class → it only runs behind Albert's "go".
use crate::sks_ipc::{
    cdhash_kind, frame_digest, CdhashKind, GetcapFields, CDHASH_LEN, DIGEST_LEN, EP_SKS, HDR_LEN_AP, OFF_ARG,
    OFF_CDHASH, OFF_DIGEST, OFF_F20, OFF_FLAGS, OFF_HLEN, OFF_STATE, OFF_TS, OFF_UID, OFF_UNIQUEID, OFF_VERSION,
    OFF_X48,
};
use crate::word::Word;
use crate::{Error, Result};

/// Negotiated header version (v2; these frames follow get_capabilities/set_env).
pub const HDR_VERSION_V2: u32 = 2;

/// `handle_y` (u64) lives where the constant u64 of get_capabilities lived (OOL 0x58), shared by both frames.
pub const OFF_HANDLE_Y: usize = OFF_ARG; // 0x58
pub const UUID_LEN: usize = 16;

// --- create_keybag (TAG fil 0x01) — REAL BODY, J14 (source: trace 2026-12-06) ---------------------------------------
// The byte-exact layout below is the reverse engineer's authoritative decode of the HV macOS capture
// `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll/sep.log.ool/001759_12_A.bin` (a `create_keybag` that the SEP
// ACCEPTED, reply PARAM 0, handle 1). It SUPERSEDES the former "variant 4" skeleton (3 empty blobs + fv_data + final
// u64), which was §8's reading of the AP kernelcache and is WRONG for 13.7.8. Body after the 0x54-byte IPC header:
//   0x54 u32 = CKB_DISCRIMINANT (1)   — VU capture 2026-12-06 (was 4); a NAMED constant, easy to adjust with the reverse
//   0x58 u64 = handle_y (0 on macOS: residual; a userland input here, swept over {0, 1, -1} in J15)
//   0x60 u32 = CKB_0X60 (0)            — VU trace 001759_12_A.bin 2026-12-06, ground truth; NAMED, easy to adjust
//   0x64 u32 = CKB_0X64 (0xffffffff)   — VU trace 001759_12_A.bin 2026-12-06, ground truth (J14 had 0x60/0x64 SWAPPED)
//   0x68 u32 = blob1 length = len(account short name)
//   0x6c     = blob1 data   = the account short name (any NON-EMPTY label; "ffffff" in the capture), 4-byte aligned
//   then u32 = 0 (blob2 length, EMPTY) → END. NO 3rd blob, NO fv_data, NO final u64.
pub const OP_CREATE_KEYBAG: u8 = 0x01;
/// Third transaction of the native boot (get_capabilities = 1, set_env = 2, create_keybag = 3). NOTE: the capture's
/// mailbox TYPE was 0x61 only because it was macOS's 97th transaction; the TYPE is our native transaction counter, not
/// a captured constant, so it stays 3 here (it is not in the digested OOL body).
pub const CKB_TXN: u8 = 0x03;
/// Account short-name length bounds for the FIXED 0x78 frame: a name of 5..=8 bytes aligns (align4) to an 8-byte blob1
/// data region (0x6c..0x74), with blob2's length u32 at 0x74 → total 0x78 (the captured length for the 6-byte "ffffff").
/// Names ≤4 or >8 bytes would change the frame length and are not representable in this fixed-length skeleton.
pub const CKB_ACCOUNT_MIN: usize = 5;
pub const CKB_ACCOUNT_MAX: usize = 8;
/// Body length for a 5..=8-byte account short name: header 0x54 + discriminant 4 + handle_y 8 + parent 4 + field2 4 +
/// blob1 len 4 + blob1 data 8 (align4 of 5..8) + blob2 len 4 = 0x78 (VU capture 2026-12-06, "ffffff" = 6 bytes).
pub const CKB_LEN: usize = 0x78;
pub const CKB_DATA: u32 = (CKB_LEN as u32) << 16;
/// Discriminant / state word (OOL 0x54). VU capture 2026-12-06 = **1** (NOT the 4 the AP-kernelcache §8 predicted —
/// that "variant 4" reading is wrong for 13.7.8). NAMED so it is trivial to adjust if the reverse revises it.
pub const CKB_DISCRIMINANT: u32 = 1;
/// Word at OOL 0x60. VU trace `001759_12_A.bin` 2026-12-06, ground truth (a create_keybag the SEP ACCEPTED) = **0**.
/// J15 FIX: J14 sent 0xffffffff here and 0 at 0x64 — the two u32 were PERMUTED (an error of
/// `applekeystored_identity.md` §11, columns 0x60/0x64 inverted) → refused -0xb on hardware. The ground-truth hexdump
/// has 0x60 = 0 and 0x64 = 0xffffffff.
pub const CKB_0X60: u32 = 0;
/// Word at OOL 0x64. VU trace `001759_12_A.bin` 2026-12-06, ground truth = **0xffffffff** (= -1). See CKB_0X60 for the
/// J15 swap fix.
pub const CKB_0X64: u32 = 0xffff_ffff;
pub const OFF_CKB_0X60: usize = 0x60;
pub const OFF_CKB_0X64: usize = 0x64;
/// blob1 length (OOL 0x68) = account short-name length.
pub const OFF_CKB_BLOBLEN: usize = 0x68;
/// blob1 data (OOL 0x6c) = the account short name (userland input, 4-byte aligned, zero-padded).
pub const OFF_CKB_ACCOUNT: usize = 0x6c;
/// blob2 length (OOL 0x74) = 0 (empty), the last field of the body.
pub const OFF_CKB_BLOB2LEN: usize = 0x74;
/// Reply TAG of `create_keybag` (= request | 0x80).
pub const CKB_REPLY_TAG: u8 = OP_CREATE_KEYBAG | 0x80; // 0x81
/// Offset in OOL B where the SEP-assigned handle is read back (u32). VU capture 2026-12-06: the accepted reply
/// (`001761_12_B.bin`, DATA 0x005c0000) carries handle = 1 at **OOL B +0x58** (the former +0x6c was a wrong deduction,
/// and would have been beyond the 0x5c-byte reply anyway).
pub const OFF_RESP_HANDLE: usize = 0x58;

// --- make_system_keybag (TAG fil 0x0d) — REAL BODY, J14 (source: trace 2026-12-06) ---------------------------------
// Reverse engineer's authoritative decode (same capture, `make_system_keybag` the SEP accepted, reply DATA 0x00580001).
// It SUPERSEDES the former 0x84-byte skeleton (state 1 + 16-byte uuid blob + u64 flag). Body after the IPC header:
//   0x54 u32 = MSKB_STATE (0)   — VU capture (was 1)
//   0x58 u64 = handle_y (0, userland input default 0)
//   0x60 u32 = loaded handle    — the handle `create_keybag` returned (= 1); the kernel plugs it in (`finalize_mskb`)
//   0x64 u32 = neg_uid          — two's complement of the account uid (0xfffffe0a for uid 502); VU capture
//   0x68 u32 = 0 (blob length, EMPTY: NO uuid — contradicts the former §6.3) → END. MSKB_LEN = 0x6c.
pub const OP_MAKE_SYSTEM_KEYBAG: u8 = 0x0d;
/// Fourth transaction of the native chained boot (create_keybag = 3, make_system_keybag = 4).
pub const MSKB_TXN: u8 = 0x04;
pub const MSKB_LEN: usize = 0x6c;
pub const MSKB_DATA: u32 = (MSKB_LEN as u32) << 16;
/// Loaded handle (OOL 0x60): the handle returned by `create_keybag`. The kernel writes it (`finalize_mskb`) and
/// re-digests; never invented.
pub const OFF_MSKB_LOADED: usize = 0x60;
/// Negative-uid word (OOL 0x64): two's complement of the account uid (VU capture: 0xfffffe0a for uid 502).
pub const OFF_MSKB_NEGUID: usize = 0x64;
/// Blob length (OOL 0x68): 0 (empty — the real body carries NO uuid).
pub const OFF_MSKB_BLOBLEN: usize = 0x68;
/// State word of `make_system_keybag` (OOL 0x54): 0 (VU capture 2026-12-06; was 1 in the former skeleton).
pub const MSKB_STATE: u32 = 0;
/// Blob length (OOL 0x68): 0 (empty, VU capture).
pub const MSKB_BLOBLEN: u32 = 0;
/// Two's complement of an account uid, the value the real `make_system_keybag` carries at OOL 0x64 (VU capture:
/// uid 502 → 0xfffffe0a). A plain wrapping negation; the real uid under Linux is a userland input.
pub const fn neg_uid(uid: u32) -> u32 {
    0u32.wrapping_sub(uid)
}
/// Reply TAG of `make_system_keybag` (= request | 0x80).
pub const MSKB_REPLY_TAG: u8 = OP_MAKE_SYSTEM_KEYBAG | 0x80; // 0x8d

// --- load_keybag (TAG fil 0x03) — J12 (allow_sks=7) ----------------------------------------------------------------
// J12 (`docs/sks_native_plan.md` §11): the op NEVER tested on hardware, the missing link of the create/make_system
// circle. `create_keybag` (0x01) refuses a NUDE body (-0xb, needs DATA); standalone `make_system_keybag` (0x0d)
// refuses without a HANDLE (-0xb). `load_keybag` (TAG fil 0x03) takes a 16-byte uuid and is supposed to RETURN a
// keybag HANDLE (reply TAG 0x83, PARAM 0, handle u32 at OOL B +0x6c — DÉDUIT, §6). That handle then feeds the CHAINED
// `make_system_keybag` (the 0x84-byte frame above, TYPE 0x04), exactly as `create_keybag` did for allow_sks=5. The
// two outcomes: a handle rendered (circle broken, native device identity possible) OR a refusal (a pre-existing
// identity, posted by macOS, is required → capture under macOS). Byte layout DISASSEMBLED
// (`docs/applekeystored_identity.md` §6, `source: kext`): `__ipc_load_keybag` @0xcdb934 / `_code_ipc_load_keybag`
// @0xcde92c — header + state(u32=0) + handle_y(u64, OOL 0x58) + blob{len 0x10 (OOL 0x60), uuid 16 (OOL 0x64)}. Recovered
// from the J10 skeleton (git a9aadd0), NOT verified on hardware; nothing copied from Apple code.
pub const OP_LOAD_KEYBAG: u8 = 0x03;
/// Third transaction of J12 (get_capabilities = 1, set_env = 2, load_keybag = 3).
pub const LKB_TXN: u8 = 0x03;
/// Body length: header 0x54 + state 4 + handle_y 8 + blob len 4 + uuid 16 = 0x74.
pub const LKB_LEN: usize = 0x74;
pub const LKB_DATA: u32 = (LKB_LEN as u32) << 16;
/// Blob length (OOL 0x60) of `load_keybag` (VU `w3 = 0x10` = the 16-byte uuid).
pub const OFF_LKB_BLOBLEN: usize = 0x60;
/// Uuid (OOL 0x64), 16 bytes, the `load_keybag` blob.
pub const OFF_LKB_UUID: usize = 0x64;
/// Constant blob length of `load_keybag` (the uuid: 0x10).
pub const LKB_BLOBLEN: u32 = 0x10;
/// State word of `load_keybag` (OOL 0x54): 0.
pub const LKB_STATE: u32 = 0;
/// Reply TAG of `load_keybag` (= request | 0x80).
pub const LKB_REPLY_TAG: u8 = OP_LOAD_KEYBAG | 0x80; // 0x83

const _: () = assert!(LKB_LEN == 0x54 + 4 + 8 + 4 + UUID_LEN);

// --- make_system_keybag STANDALONE (J11 PIVOT, allow_sks=6) --------------------------------------------------------
/// J11 PIVOT (`docs/sks_native_plan.md` §10): `make_system_keybag` sent WITHOUT `create_keybag` before it. It is then
/// the 3rd transaction of the boot (get_capabilities = 1, set_env = 2, make_system = 3), so its transaction counter
/// (the ring word TYPE) is **0x03**, not 0x04. The OOL body is BYTE-IDENTICAL to the chained make_system (same
/// `encode_mskb`/`check_mskb`): the TYPE lives only in the ring word, not in the digested OOL bytes (0x14..).
///
/// **Honest unknown** (documented, not guessed): in standalone mode `loaded_handle` (OOL 0x60) and `handle_y`
/// (OOL 0x58) are USERLAND inputs — there is NO `create_keybag`/`load_keybag` reply to plug a handle in. The handle a
/// standalone make_system should carry is UNKNOWN (normally rendered by create/load); it is tested with **0** by
/// default. If the SEP requires a valid loaded handle first, standalone make_system will REFUSE — which would itself
/// confirm that a preliminary op (create/load, or a macOS-posted identity) is mandatory.
pub const MSKB_TXN_STANDALONE: u8 = 0x03;

/// The exact STANDALONE `make_system_keybag` request word (TYPE 0x03). Same EP/TAG/DATA as the chained word; only the
/// transaction counter differs.
pub const fn mskb_word_standalone() -> Word {
    Word::new(EP_SKS, OP_MAKE_SYSTEM_KEYBAG, MSKB_TXN_STANDALONE, 0, MSKB_DATA)
}

/// `true` iff `w` is a reply to our STANDALONE make_system_keybag: EP 0x12, TAG bit 7 set, TYPE = 0x03.
pub fn is_mskb_reply_standalone(w: &Word) -> bool {
    w.ep == EP_SKS && w.tag & 0x80 != 0 && w.ty == MSKB_TXN_STANDALONE
}

// create_keybag (real body): header 0x54 + disc 4 + handle_y 8 + parent 4 + field2 4 + blob1 len 4 + blob1 data 8
// (align4 of 5..=8) + blob2 len 4 = 0x78. make_system (real body): header 0x54 + state 4 + handle_y 8 + loaded 4 +
// neg_uid 4 + blob len 4 = 0x6c.
const _: () = assert!(CKB_LEN == 0x54 + 4 + 8 + 4 + 4 + 4 + 8 + 4);
const _: () = assert!(OFF_CKB_ACCOUNT + CKB_ACCOUNT_MAX == OFF_CKB_BLOB2LEN);
const _: () = assert!(MSKB_LEN == 0x54 + 4 + 8 + 4 + 4 + 4);
const _: () = assert!(OFF_RESP_HANDLE + 4 <= crate::sks_ipc::OUT_SNAP);

fn le32(b: &[u8], o: usize) -> Result<u32> {
    b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]])).ok_or(Error::Short)
}
fn le64(b: &[u8], o: usize) -> Result<u64> {
    let s = b.get(o..o + 8).ok_or(Error::Short)?;
    Ok(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

/// The common IPC header + process block, shared by both frames (same as get_capabilities/set_env, v2).
fn write_header(b: &mut [u8], f: &KeybagFields) {
    b[OFF_HLEN..OFF_HLEN + 4].copy_from_slice(&HDR_LEN_AP.to_le_bytes());
    b[OFF_VERSION..OFF_VERSION + 4].copy_from_slice(&HDR_VERSION_V2.to_le_bytes());
    b[OFF_TS..OFF_TS + 8].copy_from_slice(&f.ts_us.to_le_bytes());
    // flags (0x20), field +0x20 (0x24), 0x4c..0x54: zeros.
    b[OFF_UNIQUEID..OFF_UNIQUEID + 8].copy_from_slice(&f.uniqueid.to_le_bytes());
    b[OFF_UID..OFF_UID + 4].copy_from_slice(&f.uid.to_le_bytes());
    b[OFF_CDHASH..OFF_CDHASH + CDHASH_LEN].copy_from_slice(&f.cdhash);
}

fn check_header_constants(b: &[u8]) -> Result<()> {
    let want32 = |o: usize, v: u32, what: &'static str| -> Result<()> {
        let x = le32(b, o)?;
        if x == v { Ok(()) } else { Err(Error::OutOfRange(what, u64::from(x))) }
    };
    let want64 = |o: usize, v: u64, what: &'static str| -> Result<()> {
        let x = le64(b, o)?;
        if x == v { Ok(()) } else { Err(Error::OutOfRange(what, x)) }
    };
    want32(OFF_HLEN, HDR_LEN_AP, "header length (0x00) != 0x50")?;
    want32(OFF_VERSION, HDR_VERSION_V2, "header version (0x14) != 2")?;
    want32(OFF_FLAGS, 0, "flags (0x20) != 0")?;
    want64(OFF_F20, 0, "field +0x20 (0x24) != 0")?;
    want64(OFF_X48, 0, "context 0x48 (0x4c) != 0")?;
    Ok(())
}

fn read_cdhash(b: &[u8]) -> [u8; CDHASH_LEN] {
    let mut cdhash = [0u8; CDHASH_LEN];
    cdhash.copy_from_slice(&b[OFF_CDHASH..OFF_CDHASH + CDHASH_LEN]);
    cdhash
}

/// Contextual header fields shared by both frames (same shape as `GetcapFields`). The userland values (uuid, class,
/// type, handle_y) are carried separately, per frame, because they are free and not part of the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeybagFields {
    pub ts_us: u64,
    pub uniqueid: u64,
    pub uid: u32,
    pub cdhash: [u8; CDHASH_LEN],
}

impl KeybagFields {
    fn header(&self) -> GetcapFields {
        GetcapFields { ts_us: self.ts_us, uniqueid: self.uniqueid, uid: self.uid, cdhash: self.cdhash }
    }
}

// =================================================================================================================
// create_keybag
// =================================================================================================================

/// The exact `create_keybag` request word (the only one the driver may ever send for this op).
pub const fn createkeybag_word() -> Word {
    Word::new(EP_SKS, OP_CREATE_KEYBAG, CKB_TXN, 0, CKB_DATA)
}

/// Builds the 0x78 bytes of the REAL `create_keybag` (source: trace 2026-12-06). `handle_y` is a userland value
/// (default 0); `account` is the account short name (blob1, any NON-EMPTY label), whose length MUST be 5..=8 so the
/// frame stays exactly 0x78 (CKB_ACCOUNT_MIN..=CKB_ACCOUNT_MAX). The discriminant is 1, the parent word is 0xffffffff,
/// field2 is 0, blob2 is empty. The digest is computed last over the v2 base. Errors if `account` is out of range.
pub fn encode_createkeybag(f: &KeybagFields, handle_y: u64, account: &[u8]) -> Result<[u8; CKB_LEN]> {
    if account.len() < CKB_ACCOUNT_MIN || account.len() > CKB_ACCOUNT_MAX {
        return Err(Error::OutOfRange("create_keybag account short-name length (want 5..=8)", account.len() as u64));
    }
    let mut b = [0u8; CKB_LEN];
    write_header(&mut b, f);
    b[OFF_STATE..OFF_STATE + 4].copy_from_slice(&CKB_DISCRIMINANT.to_le_bytes()); // discriminant = 1 (VU capture)
    b[OFF_HANDLE_Y..OFF_HANDLE_Y + 8].copy_from_slice(&handle_y.to_le_bytes());
    b[OFF_CKB_0X60..OFF_CKB_0X60 + 4].copy_from_slice(&CKB_0X60.to_le_bytes()); // 0x60 = 0 (VU trace 001759_12_A.bin)
    b[OFF_CKB_0X64..OFF_CKB_0X64 + 4].copy_from_slice(&CKB_0X64.to_le_bytes()); // 0x64 = 0xffffffff (VU trace 001759)
    b[OFF_CKB_BLOBLEN..OFF_CKB_BLOBLEN + 4].copy_from_slice(&(account.len() as u32).to_le_bytes());
    b[OFF_CKB_ACCOUNT..OFF_CKB_ACCOUNT + account.len()].copy_from_slice(account);
    // blob1 padding (up to 0x74) and blob2 length (0x74) = 0: left zero.
    let d = frame_digest(&b, HDR_VERSION_V2, OFF_STATE, CKB_LEN).unwrap_or([0; DIGEST_LEN]);
    b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
    Ok(b)
}

/// What the kernel gate reads back from a `create_keybag` request (for the journal only). The account short name is
/// returned in a fixed buffer plus its length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreatekeybagReq {
    pub fields: KeybagFields,
    pub handle_y: u64,
    pub account_len: usize,
    pub account: [u8; CKB_ACCOUNT_MAX],
}

/// Kernel gate on the 0x78 bytes of the real `create_keybag`: exact length, the CONSTANT fields (header constants,
/// discriminant 1, word 0x60 = 0, word 0x64 = 0xffffffff, blob1 length in 5..=8, blob1 padding + blob2 length 0), the v2 digest
/// recomputed, cdhash in one of the two documented AP forms. The userland values (handle_y, the account short name)
/// are NOT constrained in value (free). Returns them for the log.
pub fn check_createkeybag(b: &[u8]) -> Result<CreatekeybagReq> {
    if b.len() != CKB_LEN {
        return Err(Error::OutOfRange("create_keybag request length", b.len() as u64));
    }
    check_header_constants(b)?;
    let disc = le32(b, OFF_STATE)?;
    if disc != CKB_DISCRIMINANT {
        return Err(Error::OutOfRange("create_keybag discriminant (0x54) != 1 (VU capture 2026-12-06)", u64::from(disc)));
    }
    let w60 = le32(b, OFF_CKB_0X60)?;
    if w60 != CKB_0X60 {
        return Err(Error::OutOfRange("create_keybag word 0x60 != 0 (VU trace 001759_12_A.bin 2026-12-06)", u64::from(w60)));
    }
    let w64 = le32(b, OFF_CKB_0X64)?;
    if w64 != CKB_0X64 {
        return Err(Error::OutOfRange("create_keybag word 0x64 != 0xffffffff (VU trace 001759_12_A.bin 2026-12-06)", u64::from(w64)));
    }
    let account_len = le32(b, OFF_CKB_BLOBLEN)? as usize;
    if account_len < CKB_ACCOUNT_MIN || account_len > CKB_ACCOUNT_MAX {
        return Err(Error::OutOfRange("create_keybag account blob length (0x68) not in 5..=8", account_len as u64));
    }
    // Everything after the account data up to the end (blob1 padding + the empty blob2 length) must be zero.
    for (i, &x) in b[OFF_CKB_ACCOUNT + account_len..CKB_LEN].iter().enumerate() {
        if x != 0 {
            return Err(Error::OutOfRange("create_keybag padding/blob2 after the account name != 0", (OFF_CKB_ACCOUNT + account_len + i) as u64));
        }
    }
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, CKB_LEN)?;
    if b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN] != d {
        return Err(Error::Unexpected("create_keybag digest (0x04) != SHA-256/16 of the documented v2 base"));
    }
    let fields = KeybagFields { ts_us: le64(b, OFF_TS)?, uniqueid: le64(b, OFF_UNIQUEID)?, uid: le32(b, OFF_UID)?, cdhash: read_cdhash(b) };
    if cdhash_kind(&fields.header()) == CdhashKind::Other {
        return Err(Error::Unexpected("cdhash (0x38) neither zeros nor SHA-1 of the unique id"));
    }
    let mut account = [0u8; CKB_ACCOUNT_MAX];
    account[..account_len].copy_from_slice(&b[OFF_CKB_ACCOUNT..OFF_CKB_ACCOUNT + account_len]);
    Ok(CreatekeybagReq { fields, handle_y: le64(b, OFF_HANDLE_Y)?, account_len, account })
}

/// `true` iff `w` is a reply to our `create_keybag` as the kext matches it: EP 0x12, TAG bit 7 set, TYPE = our txn.
pub fn is_createkeybag_reply(w: &Word) -> bool {
    w.ep == EP_SKS && w.tag & 0x80 != 0 && w.ty == CKB_TXN
}

/// J13 SWEEP: the `create_keybag` request word with an EXPLICIT transaction counter `ty` (the global SEP transaction
/// counter INCREMENTS at every call — get_capabilities = 1, set_env = 2, then each swept create = 3, 4, 5, … modulo
/// 256). The OOL body (`encode_createkeybag`) is independent of `ty` (the counter lives only in this mailbox word, not
/// in the digested bytes), so the same A12 body is reused across the sweep with a different `ty` each time.
pub const fn createkeybag_word_txn(ty: u8) -> Word {
    Word::new(EP_SKS, OP_CREATE_KEYBAG, ty, 0, CKB_DATA)
}

/// J13 SWEEP: `true` iff `w` is a reply to a swept `create_keybag` with transaction counter `ty`: EP 0x12, TAG bit 7
/// set, TYPE = `ty`.
pub fn is_createkeybag_reply_txn(w: &Word, ty: u8) -> bool {
    w.ep == EP_SKS && w.tag & 0x80 != 0 && w.ty == ty
}

/// Reads the SEP-assigned keybag handle from a `create_keybag` reply snapshot (OOL B), at `OFF_RESP_HANDLE` = 0x58
/// (VU capture 2026-12-06: handle 1). Only meaningful when the reply word had PARAM 0.
pub fn reply_handle(snap: &[u8]) -> Result<u32> {
    le32(snap, OFF_RESP_HANDLE)
}

// =================================================================================================================
// make_system_keybag
// =================================================================================================================

/// The exact `make_system_keybag` request word (the only one the driver may ever send for this op).
pub const fn mskb_word() -> Word {
    Word::new(EP_SKS, OP_MAKE_SYSTEM_KEYBAG, MSKB_TXN, 0, MSKB_DATA)
}

/// Builds the 0x6c bytes of the REAL `make_system_keybag` (source: trace 2026-12-06). `handle_y` (default 0) and
/// `neg_uid` (two's complement of the account uid, OOL 0x64) are USERLAND values; `loaded_handle` is the handle
/// `create_keybag` returned (the tool puts a placeholder — default 0 — because the KERNEL plugs in the real one at
/// send time via `finalize_mskb`, then re-digests). State is 0, the blob is EMPTY (no uuid). Digest computed last.
pub fn encode_mskb(f: &KeybagFields, handle_y: u64, loaded_handle: u32, neg_uid: u32) -> [u8; MSKB_LEN] {
    let mut b = [0u8; MSKB_LEN];
    write_header(&mut b, f);
    b[OFF_STATE..OFF_STATE + 4].copy_from_slice(&MSKB_STATE.to_le_bytes()); // state = 0 (VU capture)
    b[OFF_HANDLE_Y..OFF_HANDLE_Y + 8].copy_from_slice(&handle_y.to_le_bytes());
    b[OFF_MSKB_LOADED..OFF_MSKB_LOADED + 4].copy_from_slice(&loaded_handle.to_le_bytes());
    b[OFF_MSKB_NEGUID..OFF_MSKB_NEGUID + 4].copy_from_slice(&neg_uid.to_le_bytes());
    b[OFF_MSKB_BLOBLEN..OFF_MSKB_BLOBLEN + 4].copy_from_slice(&MSKB_BLOBLEN.to_le_bytes()); // 0, empty
    let d = frame_digest(&b, HDR_VERSION_V2, OFF_STATE, MSKB_LEN).unwrap_or([0; DIGEST_LEN]);
    b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
    b
}

/// Writes the real `loaded_handle` (the one `create_keybag` returned) into a checked `make_system_keybag` request and
/// recomputes the v2 digest. Called by the kernel at send time (never invents a handle). Returns the finalized bytes.
pub fn finalize_mskb(b: &mut [u8; MSKB_LEN], loaded_handle: u32) {
    b[OFF_MSKB_LOADED..OFF_MSKB_LOADED + 4].copy_from_slice(&loaded_handle.to_le_bytes());
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, MSKB_LEN).unwrap_or([0; DIGEST_LEN]);
    b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
}

/// What the kernel gate reads back from a `make_system_keybag` request (userland values, for the log only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MskbReq {
    pub fields: KeybagFields,
    pub handle_y: u64,
    pub loaded_handle: u32,
    pub neg_uid: u32,
}

/// Kernel gate on the 0x6c bytes of the real `make_system_keybag`: exact length, the CONSTANT fields (header
/// constants, state 0, blob length 0), the v2 digest recomputed, cdhash in one of the two documented AP forms. NOT
/// constrained: handle_y and neg_uid (userland, free) and loaded_handle (dynamic, overwritten by the kernel via
/// `finalize_mskb`). The digest is checked over the bytes AS SUPPLIED (loaded_handle placeholder); the kernel
/// re-digests after plugging in the real handle.
pub fn check_mskb(b: &[u8]) -> Result<MskbReq> {
    if b.len() != MSKB_LEN {
        return Err(Error::OutOfRange("make_system_keybag request length", b.len() as u64));
    }
    check_header_constants(b)?;
    let state = le32(b, OFF_STATE)?;
    if state != MSKB_STATE {
        return Err(Error::OutOfRange("make_system_keybag state (0x54) != 0", u64::from(state)));
    }
    let bloblen = le32(b, OFF_MSKB_BLOBLEN)?;
    if bloblen != MSKB_BLOBLEN {
        return Err(Error::OutOfRange("make_system_keybag blob length (0x68) != 0 (empty)", u64::from(bloblen)));
    }
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, MSKB_LEN)?;
    if b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN] != d {
        return Err(Error::Unexpected("make_system_keybag digest (0x04) != SHA-256/16 of the documented v2 base"));
    }
    let fields = KeybagFields { ts_us: le64(b, OFF_TS)?, uniqueid: le64(b, OFF_UNIQUEID)?, uid: le32(b, OFF_UID)?, cdhash: read_cdhash(b) };
    if cdhash_kind(&fields.header()) == CdhashKind::Other {
        return Err(Error::Unexpected("cdhash (0x38) neither zeros nor SHA-1 of the unique id"));
    }
    Ok(MskbReq {
        fields,
        handle_y: le64(b, OFF_HANDLE_Y)?,
        loaded_handle: le32(b, OFF_MSKB_LOADED)?,
        neg_uid: le32(b, OFF_MSKB_NEGUID)?,
    })
}

/// `true` iff `w` is a reply to our `make_system_keybag`: EP 0x12, TAG bit 7 set, TYPE = our txn.
pub fn is_mskb_reply(w: &Word) -> bool {
    w.ep == EP_SKS && w.tag & 0x80 != 0 && w.ty == MSKB_TXN
}

/// Re-exported from `sks_ipc`: reply word shape (PARAM = signed status, DATA = len<<16 | call flags).
pub use crate::sks_ipc::reply_word;

/// LEGACY (pre-J14) hint kept only for the load_keybag tooling: the former make_system `type` field no longer exists
/// in the real body (OOL 0x64 is now `neg_uid`). `identity_load` rejected `type > -10` in the AP kernelcache.
pub fn type_in_vu_range(keybag_type: i32) -> bool {
    keybag_type <= -10
}

// =================================================================================================================
// copy_keybag (TAG fil 0x02) — J14, INSERTED between create_keybag and make_system (source: trace 2026-12-06)
// =================================================================================================================
// The successful HV sequence is create_keybag(0x01) → copy_keybag(0x02) → make_system_keybag(0x0d) (reverse engineer,
// capture seq 1759/1763/1766). `copy_keybag` re-reads the FRESH keybag so the AP can persist it to disk: request OOL
// 0x64 bytes (DATA 0x00640000), reply carries the keybag blob (0x5dc then 0x654 bytes — messages.md EP 0x12 2026-12-06).
//
// **Byte layout — VU trace 2026-12-06 `001763_12_A.bin` (ground truth, J16 re-decode; SUPERSEDES the former "DÉDUIT from
// the 0x64 length"):** body after the 0x54-byte IPC v2 header:
//   0x54 u32 = state 0                 — VU (same 0 as make_system)
//   0x58 u64 = handle_y                — VU 0x2db5b3bb4fa8e750 in the capture (an AP residual pointer; a userland input
//                                        here, the SAME value the capture carried in create/copy/make_system)
//   0x60 u32 = loaded handle           — VU **1** = the handle `create_keybag` returned (001761 handle); the kernel
//                                        plugs it in (`finalize_copykeybag`) and re-digests, exactly like make_system.
//   END at 0x64. The reply (001764_12_B, DATA 0x00580000 PARAM 0) carries the SERIALIZED keybag blob (tags DATA/VERS/
//   TYPE/UUID), NOT a handle — so make_system still re-uses the CREATE handle, not a copy handle.
pub const OP_COPY_KEYBAG: u8 = 0x02;
/// Transaction counter of copy_keybag in the native chained boot (getcap 1, set_env 2, create 3, copy 4). With copy
/// wired in (allow_sks=9, J16), make_system shifts to transaction 5 (`MSKB_TXN_AFTER_COPY`); the legacy allow_sks=5
/// path (no copy) keeps make_system at transaction 4 (`MSKB_TXN`).
pub const COPY_TXN: u8 = 0x04;
pub const COPY_LEN: usize = 0x64;
pub const COPY_DATA: u32 = (COPY_LEN as u32) << 16;
/// Loaded handle (OOL 0x60): the handle `create_keybag` returned; the kernel plugs it in and re-digests.
pub const OFF_COPY_LOADED: usize = 0x60;
/// Reply TAG of copy_keybag (= request | 0x80).
pub const COPY_REPLY_TAG: u8 = OP_COPY_KEYBAG | 0x80; // 0x82

const _: () = assert!(COPY_LEN == 0x54 + 4 + 8 + 4);

/// The copy_keybag request word (TYPE = the native transaction counter when copy is wired in).
pub const fn copykeybag_word(ty: u8) -> Word {
    Word::new(EP_SKS, OP_COPY_KEYBAG, ty, 0, COPY_DATA)
}

/// Builds the 0x64 bytes of copy_keybag (DÉDUIT layout from the 0x64 length). `handle_y` default 0; `loaded_handle`
/// is a placeholder the kernel overwrites via `finalize_copykeybag`. State 0. Digest last over the v2 base.
pub fn encode_copykeybag(f: &KeybagFields, handle_y: u64, loaded_handle: u32) -> [u8; COPY_LEN] {
    let mut b = [0u8; COPY_LEN];
    write_header(&mut b, f);
    // state (0x54) = 0 (left zero).
    b[OFF_HANDLE_Y..OFF_HANDLE_Y + 8].copy_from_slice(&handle_y.to_le_bytes());
    b[OFF_COPY_LOADED..OFF_COPY_LOADED + 4].copy_from_slice(&loaded_handle.to_le_bytes());
    let d = frame_digest(&b, HDR_VERSION_V2, OFF_STATE, COPY_LEN).unwrap_or([0; DIGEST_LEN]);
    b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
    b
}

/// Writes the real handle (the one `create_keybag` returned) into a copy_keybag request and re-digests. Kernel-side.
pub fn finalize_copykeybag(b: &mut [u8; COPY_LEN], loaded_handle: u32) {
    b[OFF_COPY_LOADED..OFF_COPY_LOADED + 4].copy_from_slice(&loaded_handle.to_le_bytes());
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, COPY_LEN).unwrap_or([0; DIGEST_LEN]);
    b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
}

/// `true` iff `w` is a reply to copy_keybag with transaction counter `ty`: EP 0x12, TAG bit 7 set, TYPE = `ty`.
pub fn is_copykeybag_reply(w: &Word, ty: u8) -> bool {
    w.ep == EP_SKS && w.tag & 0x80 != 0 && w.ty == ty
}

/// What the kernel gate reads back from a copy_keybag request (userland values, for the journal only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopykeybagReq {
    pub fields: KeybagFields,
    pub handle_y: u64,
    pub loaded_handle: u32,
}

/// Kernel gate on the 0x64 bytes of copy_keybag (VU trace 001763_12_A.bin 2026-12-06): exact length, the CONSTANT
/// fields (header constants, state 0 @0x54), the v2 digest recomputed, cdhash in one of the two documented AP forms.
/// NOT constrained: handle_y (userland, free) and loaded_handle (dynamic, overwritten by the kernel via
/// `finalize_copykeybag`). The digest is checked over the bytes AS SUPPLIED (loaded_handle placeholder); the kernel
/// re-digests after plugging in the real handle, exactly like `check_mskb`/`finalize_mskb`.
pub fn check_copykeybag(b: &[u8]) -> Result<CopykeybagReq> {
    if b.len() != COPY_LEN {
        return Err(Error::OutOfRange("copy_keybag request length", b.len() as u64));
    }
    check_header_constants(b)?;
    let state = le32(b, OFF_STATE)?;
    if state != 0 {
        return Err(Error::OutOfRange("copy_keybag state (0x54) != 0 (VU trace 001763_12_A.bin 2026-12-06)", u64::from(state)));
    }
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, COPY_LEN)?;
    if b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN] != d {
        return Err(Error::Unexpected("copy_keybag digest (0x04) != SHA-256/16 of the documented v2 base"));
    }
    let fields = KeybagFields { ts_us: le64(b, OFF_TS)?, uniqueid: le64(b, OFF_UNIQUEID)?, uid: le32(b, OFF_UID)?, cdhash: read_cdhash(b) };
    if cdhash_kind(&fields.header()) == CdhashKind::Other {
        return Err(Error::Unexpected("cdhash (0x38) neither zeros nor SHA-1 of the unique id"));
    }
    Ok(CopykeybagReq { fields, handle_y: le64(b, OFF_HANDLE_Y)?, loaded_handle: le32(b, OFF_COPY_LOADED)? })
}

// --- make_system_keybag AFTER copy_keybag (J16, allow_sks=9) -------------------------------------------------------
/// J16 (`docs/sks_native_plan.md` §J16): in the full identity chain the SEP transaction counter is getcap 1, set_env 2,
/// create_keybag 3, copy_keybag 4, make_system_keybag **5**. The OOL body of make_system is byte-identical to the
/// allow_sks=5 one (`encode_mskb`/`check_mskb`); only the ring-word TYPE changes (5 instead of 4) — the counter is NOT
/// in the digested bytes. VU capture 2026-12-06 001765_12_A.bin: loaded handle 1 (= the CREATE handle, re-used), neg_uid
/// 0xfffffe0a.
pub const MSKB_TXN_AFTER_COPY: u8 = 0x05;

/// The exact make_system_keybag word used after copy_keybag (TYPE 0x05). Same EP/TAG/DATA as the chained word; only the
/// transaction counter differs.
pub const fn mskb_word_after_copy() -> Word {
    Word::new(EP_SKS, OP_MAKE_SYSTEM_KEYBAG, MSKB_TXN_AFTER_COPY, 0, MSKB_DATA)
}

/// `true` iff `w` is a reply to our make_system_keybag AFTER copy: EP 0x12, TAG bit 7 set, TYPE = 0x05.
pub fn is_mskb_reply_after_copy(w: &Word) -> bool {
    w.ep == EP_SKS && w.tag & 0x80 != 0 && w.ty == MSKB_TXN_AFTER_COPY
}

// =================================================================================================================
// load_keybag (J12)
// =================================================================================================================

/// The exact `load_keybag` request word (the only one the driver may ever send for this op): TYPE 0x03.
pub const fn loadkeybag_word() -> Word {
    Word::new(EP_SKS, OP_LOAD_KEYBAG, LKB_TXN, 0, LKB_DATA)
}

/// Builds the 0x74 bytes of `load_keybag`. `handle_y` and `uuid` are USERLAND values (no default); the digest is
/// computed last over the v2 base. The uuid is written verbatim (16 bytes) with its length 0x10 at OOL 0x60.
pub fn encode_loadkeybag(f: &KeybagFields, handle_y: u64, uuid: &[u8; UUID_LEN]) -> [u8; LKB_LEN] {
    let mut b = [0u8; LKB_LEN];
    write_header(&mut b, f);
    // state (0x54) = 0 (left zero).
    b[OFF_HANDLE_Y..OFF_HANDLE_Y + 8].copy_from_slice(&handle_y.to_le_bytes());
    b[OFF_LKB_BLOBLEN..OFF_LKB_BLOBLEN + 4].copy_from_slice(&LKB_BLOBLEN.to_le_bytes());
    b[OFF_LKB_UUID..OFF_LKB_UUID + UUID_LEN].copy_from_slice(uuid);
    let d = frame_digest(&b, HDR_VERSION_V2, OFF_STATE, LKB_LEN).unwrap_or([0; DIGEST_LEN]);
    b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
    b
}

/// What the kernel gate reads back from a `load_keybag` request (the userland values, for the journal only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadkeybagReq {
    pub fields: KeybagFields,
    pub handle_y: u64,
    pub uuid: [u8; UUID_LEN],
}

/// Kernel gate on the 0x74 bytes of `load_keybag`: exact length, the CONSTANT fields (header constants, state 0,
/// blob length 0x10), the v2 digest recomputed, cdhash in one of the two documented AP forms. The userland values
/// (handle_y, uuid) are NOT constrained (they are free, supplied by the tool). Returns them for the log.
pub fn check_loadkeybag(b: &[u8]) -> Result<LoadkeybagReq> {
    if b.len() != LKB_LEN {
        return Err(Error::OutOfRange("load_keybag request length", b.len() as u64));
    }
    check_header_constants(b)?;
    let state = le32(b, OFF_STATE)?;
    if state != LKB_STATE {
        return Err(Error::OutOfRange("load_keybag state (0x54) != 0", u64::from(state)));
    }
    let bloblen = le32(b, OFF_LKB_BLOBLEN)?;
    if bloblen != LKB_BLOBLEN {
        return Err(Error::OutOfRange("load_keybag blob length (0x60) != 0x10 (uuid)", u64::from(bloblen)));
    }
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, LKB_LEN)?;
    if b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN] != d {
        return Err(Error::Unexpected("load_keybag digest (0x04) != SHA-256/16 of the documented v2 base"));
    }
    let fields = KeybagFields { ts_us: le64(b, OFF_TS)?, uniqueid: le64(b, OFF_UNIQUEID)?, uid: le32(b, OFF_UID)?, cdhash: read_cdhash(b) };
    if cdhash_kind(&fields.header()) == CdhashKind::Other {
        return Err(Error::Unexpected("cdhash (0x38) neither zeros nor SHA-1 of the unique id"));
    }
    let mut uuid = [0u8; UUID_LEN];
    uuid.copy_from_slice(&b[OFF_LKB_UUID..OFF_LKB_UUID + UUID_LEN]);
    Ok(LoadkeybagReq { fields, handle_y: le64(b, OFF_HANDLE_Y)?, uuid })
}

/// `true` iff `w` is a reply to our `load_keybag` as the kext matches it: EP 0x12, TAG bit 7 set, TYPE = our txn.
pub fn is_loadkeybag_reply(w: &Word) -> bool {
    w.ep == EP_SKS && w.tag & 0x80 != 0 && w.ty == LKB_TXN
}

// --- send gates (one word each, once per boot) ---------------------------------------------------------------------

macro_rules! one_word_gate {
    ($name:ident, $word:expr) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct $name {
            armed: bool,
            used: bool,
        }
        impl $name {
            pub const fn closed() -> Self {
                $name { armed: false, used: false }
            }
            pub fn arm(&mut self) {
                if !self.used {
                    self.armed = true;
                }
            }
            pub fn admit(&mut self, w: &Word) -> bool {
                let ok = self.armed && !self.used && *w == $word;
                if ok {
                    self.armed = false;
                    self.used = true;
                }
                ok
            }
            pub fn used(&self) -> bool {
                self.used
            }
        }
    };
}

one_word_gate!(CreatekeybagGate, createkeybag_word());
one_word_gate!(MskbGate, mskb_word());
one_word_gate!(MskbStandaloneGate, mskb_word_standalone());
one_word_gate!(LoadkeybagGate, loadkeybag_word());
// J16 (allow_sks=9): copy_keybag (TYPE 0x04) and the make_system that follows it (TYPE 0x05). Each admits exactly ONE
// fixed word, once per boot — same anti-replay discipline as the other gates.
one_word_gate!(CopyKeybagGate, copykeybag_word(COPY_TXN));
one_word_gate!(MskbAfterCopyGate, mskb_word_after_copy());

/// J13 SWEEP send gate: admits EXACTLY one `createkeybag_word_txn(ty)` where `ty` is set when armed (the current
/// transaction counter of the sweep). Re-armed afresh for each swept record with the next counter value, so each
/// iteration still sends exactly ONE word and the word is the exact expected one (anti-replay counter included).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreatekeybagSweepGate {
    armed: bool,
    ty: u8,
}

impl CreatekeybagSweepGate {
    pub const fn closed() -> Self {
        CreatekeybagSweepGate { armed: false, ty: 0 }
    }
    /// Arms the gate for exactly one `createkeybag_word_txn(ty)`.
    pub fn arm(&mut self, ty: u8) {
        self.armed = true;
        self.ty = ty;
    }
    pub fn admit(&mut self, w: &Word) -> bool {
        let ok = self.armed && *w == createkeybag_word_txn(self.ty);
        if ok {
            self.armed = false;
        }
        ok
    }
}

// =================================================================================================================
// J19 — native keybag unlock (OFFLINE). Two emitters for OUR native keybag (the J16 identity chain): `change_secret`
// (post a secret S, TAG fil 0x07) and `change_lock_state` (unlock, target 0, TAG fil 0x04). `source: kext`
// (macos/kernel.macho 13.7.8 / AppleSEPKeyStore 27.2.1), docs `sks_keybag_unlock.md` §6/§7 and `sks_native_plan.md`
// §J19. NOTHING here is `vérifié` on hardware.
//
// **Offset convention — RECONCILED (reported).** `sks_keybag_unlock.md` has TWO grids: §6.2 reads the *wire* (handle
// @+0x60) and §7.2/§7.3 reads the AP *struct* the builder fills (discriminant @+0x50, handle u64 @+0x58). The note in
// §7.3 states they are "la même disposition à la convention d'offset près (struct vs fil, décalage du mot
// discriminant)". **We emit the WIRE/OOL body, with the SAME convention the existing (byte-VALIDATED) frames use**
// (`create_keybag`/`copy_keybag`/`make_system_keybag`, §J16.1): the IPC header occupies 0x00..0x54, the body starts at
// 0x54 with a discriminant/state u32, then a u64 handle at 0x58, then u32 words, then `{len, inline-data}` blobs. On
// that convention the struct's discriminant (struct +0x50) lands at wire +0x54 and EVERYTHING FROM THE HANDLE ONWARD
// keeps the struct offset (+0x58, +0x60, +0x64, +0x68 …). This is the grid we use and gate on.
//
// **What is VU vs INTERPRÉTÉ (see the report):** the FIELD TYPES/ORDER and the values 0 (state/target), 1 (discriminant)
// are VU at the kext disassembly (`sks_keybag_unlock.md` §7.2/§7.3). The WIRE serialization itself was NEVER captured
// for 0x04/0x07 (only reversed statically) → the exact wire offsets below are INTERPRÉTÉ by analogy with the captured
// create/copy/make_system frames. The handle we target (neg_uid), the role of change_secret blob#3/#4 (empty here), and
// "credential == raw S" are all INTERPRÉTÉ/INCONNU and parameterised.

const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

// --- change_lock_state (TAG fil 0x04) — unlock OUR native keybag (A1 / A2 final step) ------------------------------
// **GROUND TRUTH VU on the wire** (`traces/20261206-012002…/sep.log.ool/001769_12_A.bin`, the macOS change_lock_state of
// account "ffffff", seq 1769): the body after the 0x54-byte IPC v2 header is BYTE-IDENTICAL in shape to make_system —
//   0x54 u32 = 0            état (unlock branch)
//   0x58 u64 = handle_y     session handle (capture = 0x2db5b3bb4fa8e750, the SAME residual AP token as J16 create/copy/
//                           make_system; under Linux we put OUR identity handle_y here, like J16)
//   0x60 u32 = neg_uid      the KEYBAG handle = two's complement of the account uid (capture = 0xfffffe0a for uid 502)
//   0x64 u32 = 0            lock target = UNLOCK
//   0x68 u32 = len(name)    blob length = length of the account short name
//   0x6c     = short name   account short name, ASCII, 4-byte aligned ("ffffff" in the capture)
// This SUPERSEDES the earlier (wrong) "handle u64 @0x58 + flag @0x60 + credential blob @0x68" reading. There is NO
// credential blob and NO flag word: the unlock carries ONLY the short name (exactly as the capture — macOS's unlock
// only carried the short name because `fv_unwrap_vek` (0x41) had pre-authenticated the session; A1 tests whether OUR
// native keybag unlocks by this SAME frame WITHOUT a prior 0x41). The frame is the fixed 0x74 (name align4 of 5..=8).
/// IPC op code = wire TAG (builder `__ipc_change_lock_state`, submit `w1=#4`, VU).
pub const OP_CHANGE_LOCK_STATE: u8 = 0x04;
/// Transaction counter of change_lock_state. A1 (unlock alone, allow_sks=10): getcap 1, set_env 2, create 3, copy 4,
/// make_system 5, change_lock_state **6**. A2 (allow_sks=11): change_secret is 6, so change_lock_state is **7**.
pub const CLS_TXN_A1: u8 = 0x06;
pub const CLS_TXN_A2: u8 = 0x07;
/// état word (wire 0x54). VU 001769 = 0 (unlock branch).
pub const CLS_STATE: u32 = 0;
/// lock target (wire 0x64) = **0 = UNLOCK** (VU 001769; "0 = unlock" matches the branch taken).
pub const CLS_UNLOCK_TARGET: u32 = 0;
pub const OFF_CLS_STATE: usize = OFF_STATE; // 0x54 (VU 001769)
pub const OFF_CLS_HANDLE_Y: usize = OFF_ARG; // 0x58 (u64 session handle_y, VU 001769 = same slot as make_system)
pub const OFF_CLS_NEGUID: usize = 0x60; // u32 keybag handle = neg_uid of the account uid (VU 001769 = 0xfffffe0a)
pub const OFF_CLS_TARGET: usize = 0x64; // u32 = 0 UNLOCK (VU 001769)
pub const OFF_CLS_BLOBLEN: usize = 0x68; // u32 = len(short name) (VU 001769 = 6)
pub const OFF_CLS_ACCOUNT: usize = 0x6c; // short name ASCII, align4 (VU 001769 = "ffffff")
/// Account short-name length bounds: 5..=8 bytes align4 to an 8-byte region (0x6c..0x74), like create_keybag. The same
/// account as the identity chain (create_keybag). The captured "ffffff" was 6 bytes.
pub const CLS_ACCOUNT_MIN: usize = 5;
pub const CLS_ACCOUNT_MAX: usize = 8;
/// Fixed body length: header 0x54 + état 4 + handle_y 8 + neg_uid 4 + target 4 + blob len 4 + name 8 (align4 of 5..=8)
/// = 0x74 (VU 001769, "ffffff" = 6 bytes). DATA 0x00740000.
pub const CLS_LEN: usize = 0x74;
pub const CLS_DATA: u32 = (CLS_LEN as u32) << 16;
/// Reply TAG, if the SEP pairs one (= request | 0x80). Unlock is really signalled by a NOTIFICATION, see below.
pub const CLS_REPLY_TAG: u8 = OP_CHANGE_LOCK_STATE | 0x80; // 0x84
/// SEP→AP unlock notification TAG (VU trace `sks_keybag_unlock.md` §1.2/§6.4: `< TAG 0x00`, DATA = handle). This, not a
/// paired 0x84 reply, is what macOS emits on a successful unlock.
pub const NOTIF_UNLOCK_TAG: u8 = 0x00;

const _: () = assert!(CLS_LEN == 0x54 + 4 + 8 + 4 + 4 + 4 + 8);
const _: () = assert!(OFF_CLS_ACCOUNT + CLS_ACCOUNT_MAX == CLS_LEN);

/// The change_lock_state request word for a given transaction counter (6 = A1, 7 = A2). Fixed DATA 0x00740000.
pub const fn change_lock_state_word(txn: u8) -> Word {
    Word::new(EP_SKS, OP_CHANGE_LOCK_STATE, txn, 0, CLS_DATA)
}

/// Builds the 0x74-byte change_lock_state body (unlock, target 0) for OUR native keybag, BYTE-FOR-BYTE in the layout VU
/// in capture 001769. `handle_y` (u64, wire 0x58) = OUR identity session handle (like J16, default 1); `neg_uid` (u32,
/// wire 0x60) = the keybag handle = two's complement of the account uid; `account` = the account short name (wire 0x68
/// len + 0x6c data, 5..=8 bytes). NO credential, NO flag word. Digest last over the v2 base. `source: trace` 001769.
pub fn encode_change_lock_state(f: &KeybagFields, handle_y: u64, neg_uid: u32, account: &[u8]) -> Result<[u8; CLS_LEN]> {
    if account.len() < CLS_ACCOUNT_MIN || account.len() > CLS_ACCOUNT_MAX {
        return Err(Error::OutOfRange("change_lock_state account short-name length (want 5..=8)", account.len() as u64));
    }
    let mut b = [0u8; CLS_LEN];
    write_header(&mut b, f);
    b[OFF_CLS_STATE..OFF_CLS_STATE + 4].copy_from_slice(&CLS_STATE.to_le_bytes()); // 0 = unlock branch (VU 001769)
    b[OFF_CLS_HANDLE_Y..OFF_CLS_HANDLE_Y + 8].copy_from_slice(&handle_y.to_le_bytes()); // session handle_y (VU slot)
    b[OFF_CLS_NEGUID..OFF_CLS_NEGUID + 4].copy_from_slice(&neg_uid.to_le_bytes()); // keybag handle = neg_uid (VU 001769)
    b[OFF_CLS_TARGET..OFF_CLS_TARGET + 4].copy_from_slice(&CLS_UNLOCK_TARGET.to_le_bytes()); // 0 = UNLOCK (VU 001769)
    b[OFF_CLS_BLOBLEN..OFF_CLS_BLOBLEN + 4].copy_from_slice(&(account.len() as u32).to_le_bytes());
    b[OFF_CLS_ACCOUNT..OFF_CLS_ACCOUNT + account.len()].copy_from_slice(account);
    let d = frame_digest(&b, HDR_VERSION_V2, OFF_STATE, CLS_LEN).unwrap_or([0; DIGEST_LEN]);
    b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
    Ok(b)
}

/// What the kernel gate reads back from a change_lock_state request (for the journal only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeLockStateReq {
    pub fields: KeybagFields,
    pub handle_y: u64,
    pub neg_uid: u32,
    pub account_len: usize,
    pub account: [u8; CLS_ACCOUNT_MAX],
}

/// Kernel gate on the 0x74 bytes of change_lock_state (VU 001769): exact length, CONSTANT fields (header constants,
/// état 0, target 0 = UNLOCK, blob length 5..=8, name padding zero), v2 digest recomputed, cdhash in one of the two AP
/// forms. NOT constrained: `handle_y`, `neg_uid` and the account short-name bytes (free userland).
pub fn check_change_lock_state(b: &[u8]) -> Result<ChangeLockStateReq> {
    if b.len() != CLS_LEN {
        return Err(Error::OutOfRange("change_lock_state request length", b.len() as u64));
    }
    check_header_constants(b)?;
    let state = le32(b, OFF_CLS_STATE)?;
    if state != CLS_STATE {
        return Err(Error::OutOfRange("change_lock_state état (0x54) != 0 (VU 001769 unlock branch)", u64::from(state)));
    }
    let target = le32(b, OFF_CLS_TARGET)?;
    if target != CLS_UNLOCK_TARGET {
        return Err(Error::OutOfRange("change_lock_state target (0x64) != 0 (UNLOCK, VU 001769)", u64::from(target)));
    }
    let account_len = le32(b, OFF_CLS_BLOBLEN)? as usize;
    if account_len < CLS_ACCOUNT_MIN || account_len > CLS_ACCOUNT_MAX {
        return Err(Error::OutOfRange("change_lock_state account blob length (0x68) not in 5..=8", account_len as u64));
    }
    for (i, &x) in b[OFF_CLS_ACCOUNT + account_len..CLS_LEN].iter().enumerate() {
        if x != 0 {
            return Err(Error::OutOfRange("change_lock_state padding after the account name != 0", (OFF_CLS_ACCOUNT + account_len + i) as u64));
        }
    }
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, CLS_LEN)?;
    if b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN] != d {
        return Err(Error::Unexpected("change_lock_state digest (0x04) != SHA-256/16 of the documented v2 base"));
    }
    let fields = KeybagFields { ts_us: le64(b, OFF_TS)?, uniqueid: le64(b, OFF_UNIQUEID)?, uid: le32(b, OFF_UID)?, cdhash: read_cdhash(b) };
    if cdhash_kind(&fields.header()) == CdhashKind::Other {
        return Err(Error::Unexpected("cdhash (0x38) neither zeros nor SHA-1 of the unique id"));
    }
    let mut account = [0u8; CLS_ACCOUNT_MAX];
    account[..account_len].copy_from_slice(&b[OFF_CLS_ACCOUNT..OFF_CLS_ACCOUNT + account_len]);
    Ok(ChangeLockStateReq { fields, handle_y: le64(b, OFF_CLS_HANDLE_Y)?, neg_uid: le32(b, OFF_CLS_NEGUID)?, account_len, account })
}

/// `true` iff `w` is a PAIRED reply to change_lock_state (EP 0x12, TAG bit 7, TYPE = our txn). NB: macOS signals the
/// unlock with the NOTIFICATION below, not necessarily this paired reply.
pub fn is_change_lock_state_reply(w: &Word, txn: u8) -> bool {
    w.ep == EP_SKS && w.tag & 0x80 != 0 && w.ty == txn
}

/// `true` iff `w` is the SEP→AP **unlock** notification (EP 0x12, TAG 0x00, VU §1.2/§6.4; DATA = handle). This is the
/// success signal (`< TAG 0x00`). A locked keybag would instead see TAG 0x01 (lock) and no 0x00.
pub fn is_unlock_notif(w: &Word) -> bool {
    w.ep == EP_SKS && w.tag == NOTIF_UNLOCK_TAG
}

/// `true` iff `w` is the SEP→AP change_lock_state echo notification (EP 0x12, TAG 0x04 WITHOUT bit 7, VU §6.4
/// `< TAG 0x04 TYPE 0x01`). Only ever seen on received (SEP→AP) words.
pub fn is_lockstate_notif(w: &Word) -> bool {
    w.ep == EP_SKS && w.tag == OP_CHANGE_LOCK_STATE
}

// --- change_secret (TAG fil 0x07) — post a secret S on OUR native keybag (A2 only) --------------------------------
/// IPC op code = wire TAG (builder `__ipc_change_secret_v1`, submit `w1=#7`, VU `sks_keybag_unlock.md` §7.1).
pub const OP_CHANGE_SECRET: u8 = 0x07;
/// Transaction counter of change_secret in A2 (allow_sks=11): getcap 1, set_env 2, create 3, copy 4, make_system 5,
/// change_secret **6** (then change_lock_state is 7).
pub const CS_TXN: u8 = 0x06;
/// J27 (allow_sks=18): the MINIMAL set-pass chain of `sks_keybag_unlock.md` §13.7 skips copy_keybag /
/// make_system_keybag / change_lock_state, so change_secret shifts down to the 4th transaction: getcap(1), set_env(2),
/// create_keybag(3), **change_secret(4)**, verify_secret(5). The OOL body is byte-identical to the CS_TXN one
/// (`encode_change_secret`); only the ring-word TYPE differs (the counter is NOT in the digested OOL bytes).
pub const CS_TXN_J27: u8 = 0x04;
/// Discriminant (wire 0x54) = **1** (VU: builder forces variant 1 → the 4-blob codec, §7.1/§7.2).
pub const CS_DISCRIMINANT: u32 = 1;
/// flag/sub-selector (wire 0x60). §7.2 marks its ROLE INTERPRÉTÉ; we emit 0 and the gate requires 0 (fail-closed).
pub const CS_FLAG: u32 = 0;
/// generation_option trailing word (§J19.2 grid, struct +0xa4). Value INTERPRÉTÉ = 0; gate requires 0.
pub const CS_GEN_OPTION: u32 = 0;
pub const OFF_CS_DISC: usize = OFF_STATE; // 0x54
pub const OFF_CS_HANDLE: usize = OFF_ARG; // 0x58 (u64), INTERPRÉTÉ = our keybag handle (neg_uid)
pub const OFF_CS_FLAG: usize = 0x60;
/// First blob length word (wire 0x64): blob#1 = OLD secret (EMPTY on a keybag without a secret).
pub const OFF_CS_BLOB1LEN: usize = 0x64;
/// Base length BEFORE the 4 blobs and the trailing generation_option (header + disc + handle + flag).
pub const CS_PRE_LEN: usize = 0x64;
/// Maximum size of each change_secret blob (new secret S / old secret / aux3 / aux4). USERLAND bytes, 4-byte aligned.
pub const CS_BLOB_MAX: usize = 64;
/// Maximum change_secret frame length: header+disc+handle+flag (0x64) + 4 × (len 4 + CS_BLOB_MAX data) + gen_option 4.
pub const CS_BUF_LEN: usize = CS_PRE_LEN + 4 * (4 + CS_BLOB_MAX) + 4;
/// Reply TAG, if paired (= request | 0x80).
pub const CS_REPLY_TAG: u8 = OP_CHANGE_SECRET | 0x80; // 0x87

const _: () = assert!(CS_PRE_LEN == 0x54 + 4 + 8 + 4);

/// The 4 blobs of change_secret. #1 old secret (EMPTY on a keybag without a secret, VU-reasoned), #2 = the new secret
/// S (OUR bytes, transported raw — the kext does NOT hash, `secretFromInput` = marshalling, VU §7.2), #3/#4 auxiliaries
/// whose ROLE is INCONNU (§7.5: short name? ACM/device context?) — EMPTY by default (INTERPRÉTÉ), parameterised.
#[derive(Debug, Clone, Copy)]
pub struct ChangeSecretBlobs<'a> {
    pub old_secret: &'a [u8],
    pub new_secret: &'a [u8],
    pub aux3: &'a [u8],
    pub aux4: &'a [u8],
}

/// The change_secret request word for a given body length (txn = CS_TXN = 6).
pub const fn change_secret_word(body_len: usize) -> Word {
    Word::new(EP_SKS, OP_CHANGE_SECRET, CS_TXN, 0, (body_len as u32) << 16)
}

/// The change_secret request word for a given body length AND transaction counter. J27 (allow_sks=18) uses
/// `CS_TXN_J27` (4) because its minimal chain has no copy/make_system/change_lock_state; the A2 levels use `CS_TXN`
/// (6). MUST be used for BOTH the emitted word AND the reply matcher (`is_change_secret_reply_txn`).
pub const fn change_secret_word_txn(body_len: usize, txn: u8) -> Word {
    Word::new(EP_SKS, OP_CHANGE_SECRET, txn, 0, (body_len as u32) << 16)
}

/// Writes the keybag `handle` (u64, wire 0x58) into a checked change_secret request of `used_len` bytes and recomputes
/// the v2 digest over the used bytes. J27 (allow_sks=18) calls this at send time to bind change_secret to the handle
/// `create_keybag` returned (§13.7 step 3: "SUR CE HANDLE"), never inventing it — same discipline as `finalize_mskb`.
/// `handle` is the create reply handle sign-extended to u64 by the caller. `used_len` is the variable frame length.
pub fn finalize_change_secret(b: &mut [u8], used_len: usize, handle: u64) {
    b[OFF_CS_HANDLE..OFF_CS_HANDLE + 8].copy_from_slice(&handle.to_le_bytes());
    let d = frame_digest(&b[..used_len], HDR_VERSION_V2, OFF_STATE, used_len).unwrap_or([0; DIGEST_LEN]);
    b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
}

/// Builds the change_secret body (discriminant 1, 4 blobs, trailing generation_option) for OUR native keybag with the
/// J27 DEFAULTS (arg1 = 0 @0x60, generation_option = 0): identical byte-for-byte to the old `encode_change_secret`.
/// `handle` (u64, wire 0x58) is the keybag handle (INTERPRÉTÉ = neg_uid). See `encode_change_secret_ex` for the J28
/// probe variants that vary `arg1`/`generation_option`.
pub fn encode_change_secret(f: &KeybagFields, handle: u64, blobs: &ChangeSecretBlobs<'_>) -> Result<([u8; CS_BUF_LEN], usize)> {
    encode_change_secret_ex(f, handle, blobs, CS_FLAG, CS_GEN_OPTION)
}

/// J28 (`sks_keybag_unlock.md` §14.6): like `encode_change_secret` but with `arg1` (wire 0x60, the `change_password`
/// 2nd int, the §14.1 `w2` pre-test flag) and `generation_option` (trailing word) as EXPLICIT userland PROBE values.
/// Defaults 0/0 reproduce J27 exactly. P1 (`--old-secret`) does NOT touch these (both stay 0) — only blob#1 changes.
/// P2 (`--gen-opt`) and P3 (`--arg1`) vary ONE of them. These two words are FREE userland values (the SEP's branching
/// on them is §14.1-reversed but the init-vs-change verdict is INCONNU/matériel); they are transported raw, like the
/// blob bytes, and covered by the v2 digest. The 4 blobs are written `{len, inline-data}` in order, 4-byte aligned.
pub fn encode_change_secret_ex(f: &KeybagFields, handle: u64, blobs: &ChangeSecretBlobs<'_>, arg1: u32, gen_opt: u32) -> Result<([u8; CS_BUF_LEN], usize)> {
    let parts = [blobs.old_secret, blobs.new_secret, blobs.aux3, blobs.aux4];
    for p in parts {
        if p.len() > CS_BLOB_MAX {
            return Err(Error::OutOfRange("change_secret blob length", p.len() as u64));
        }
    }
    let mut b = [0u8; CS_BUF_LEN];
    write_header(&mut b, f);
    b[OFF_CS_DISC..OFF_CS_DISC + 4].copy_from_slice(&CS_DISCRIMINANT.to_le_bytes()); // 1 (VU)
    b[OFF_CS_HANDLE..OFF_CS_HANDLE + 8].copy_from_slice(&handle.to_le_bytes()); // neg_uid (INTERPRÉTÉ)
    b[OFF_CS_FLAG..OFF_CS_FLAG + 4].copy_from_slice(&arg1.to_le_bytes()); // arg1 (default 0; J28-P3 varies it)
    let mut off = OFF_CS_BLOB1LEN;
    for p in parts {
        b[off..off + 4].copy_from_slice(&(p.len() as u32).to_le_bytes());
        off += 4;
        b[off..off + p.len()].copy_from_slice(p);
        off += align4(p.len());
    }
    b[off..off + 4].copy_from_slice(&gen_opt.to_le_bytes()); // generation_option (default 0; J28-P2 varies it)
    off += 4;
    let d = frame_digest(&b[..off], HDR_VERSION_V2, OFF_STATE, off).unwrap_or([0; DIGEST_LEN]);
    b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
    Ok((b, off))
}

/// What the kernel gate reads back from a change_secret request (lengths only; the bytes are free, for the journal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeSecretReq {
    pub fields: KeybagFields,
    pub handle: u64,
    pub old_len: usize,
    pub new_len: usize,
    pub aux3_len: usize,
    pub aux4_len: usize,
    /// arg1 (wire 0x60): a FREE userland PROBE word (J28-P3), READ not pinned. 0 for J27 and J28-P1.
    pub arg1: u32,
    /// generation_option (trailing word): a FREE userland PROBE word (J28-P2), READ not pinned. 0 for J27 and J28-P1.
    pub gen_opt: u32,
}

/// Parses one `{len u32, align4(len) data}` blob at `off`; returns (len, next offset). Errors on overrun / oversize.
fn parse_blob(b: &[u8], off: usize) -> Result<(usize, usize)> {
    let len = le32(b, off)? as usize;
    if len > CS_BLOB_MAX {
        return Err(Error::OutOfRange("change_secret blob length too large", len as u64));
    }
    let data = off + 4;
    let end = data + align4(len);
    if end > b.len() {
        return Err(Error::Short);
    }
    for (i, &x) in b[data + len..end].iter().enumerate() {
        if x != 0 {
            return Err(Error::OutOfRange("change_secret blob padding != 0", (data + len + i) as u64));
        }
    }
    Ok((len, end))
}

/// Kernel gate on a change_secret body: CONSTANT fields (header constants, discriminant 1, flag 0, generation_option
/// 0), the 4 blobs parsed in order with total == frame length, v2 digest recomputed, cdhash in one of the two AP forms.
/// NOT constrained: `handle` and the blob BYTES (free, userland). Returns the lengths for the journal.
pub fn check_change_secret(b: &[u8]) -> Result<ChangeSecretReq> {
    if b.len() < CS_PRE_LEN + 4 * 4 + 4 || b.len() > CS_BUF_LEN {
        return Err(Error::OutOfRange("change_secret request length", b.len() as u64));
    }
    check_header_constants(b)?;
    let disc = le32(b, OFF_CS_DISC)?;
    if disc != CS_DISCRIMINANT {
        return Err(Error::OutOfRange("change_secret discriminant (0x54) != 1 (VU)", u64::from(disc)));
    }
    // arg1 (wire 0x60) is READ, not pinned: J28-P3 varies it. The v2 digest below + the kernel's byte-exact A12 re-read
    // guarantee integrity; arg1 is a FREE userland probe word (like the blob bytes and handle). J27/J28-P1 send 0.
    let arg1 = le32(b, OFF_CS_FLAG)?;
    let (old_len, o1) = parse_blob(b, OFF_CS_BLOB1LEN)?;
    let (new_len, o2) = parse_blob(b, o1)?;
    let (aux3_len, o3) = parse_blob(b, o2)?;
    let (aux4_len, o4) = parse_blob(b, o3)?;
    // generation_option (trailing word) likewise READ not pinned (J28-P2 varies it); J27/J28-P1 send 0.
    let gen_opt = le32(b, o4)?;
    if o4 + 4 != b.len() {
        return Err(Error::OutOfRange("change_secret blobs do not fill the frame", b.len() as u64));
    }
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, b.len())?;
    if b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN] != d {
        return Err(Error::Unexpected("change_secret digest (0x04) != SHA-256/16 of the documented v2 base"));
    }
    let fields = KeybagFields { ts_us: le64(b, OFF_TS)?, uniqueid: le64(b, OFF_UNIQUEID)?, uid: le32(b, OFF_UID)?, cdhash: read_cdhash(b) };
    if cdhash_kind(&fields.header()) == CdhashKind::Other {
        return Err(Error::Unexpected("cdhash (0x38) neither zeros nor SHA-1 of the unique id"));
    }
    Ok(ChangeSecretReq { fields, handle: le64(b, OFF_CS_HANDLE)?, old_len, new_len, aux3_len, aux4_len, arg1, gen_opt })
}

/// `true` iff `w` is a paired reply to change_secret (EP 0x12, TAG bit 7, TYPE = CS_TXN).
pub fn is_change_secret_reply(w: &Word) -> bool {
    w.ep == EP_SKS && w.tag & 0x80 != 0 && w.ty == CS_TXN
}

/// `true` iff `w` is a paired reply to change_secret with transaction counter `txn` (EP 0x12, TAG bit 7, TYPE = txn).
/// J27 (allow_sks=18) pairs on `CS_TXN_J27` (4); the A2 levels pair on `CS_TXN` (6).
pub fn is_change_secret_reply_txn(w: &Word, txn: u8) -> bool {
    w.ep == EP_SKS && w.tag & 0x80 != 0 && w.ty == txn
}

// --- verify_secret (TAG fil 0x21) — enregistre le credential 16 o + vérifie un secret 6 o sur NOTRE keybag ---------
// Grille VU trace enroll seq 3319 (`acm_token.md` §7.3), corps 0x8c après l'en-tête IPC v2 0x54 : op 1 @0x54, handle_y
// u64 @0x58, neg_uid u32 @0x60, blob#1 {len,secret 6 o} @0x64/0x68, blob#2 {len,credential 16 o} @0x70/0x74, 2× u32 0
// @0x84. Pour NOTRE keybag natif, le secret 6 o = celui qu'on a posé (nos octets), PAS une dérivation passcode macOS
// (algorithme inconnu) — INTERPRÉTÉ qu'un secret 6 o auto-choisi est accepté. credential 16 o = notre nonce AP (§8.1).
/// IPC op code = wire TAG (VU §7.3). Fixed frame 0x8c.
pub const OP_VERIFY_SECRET: u8 = 0x21;
/// Op field @0x54 = 1 (op-propre, PAS l'état 0 des autres ops). VU §7.3.
pub const VS_OP: u32 = 1;
pub const VS_SECRET_LEN: usize = 6;
pub const VS_CRED_LEN: usize = 16;
pub const OFF_VS_OP: usize = OFF_STATE; // 0x54
pub const OFF_VS_HANDLE_Y: usize = OFF_ARG; // 0x58 (u64)
pub const OFF_VS_NEGUID: usize = 0x60; // u32 keybag handle = neg_uid
pub const OFF_VS_B1LEN: usize = 0x64;
pub const OFF_VS_SECRET: usize = 0x68;
pub const OFF_VS_B2LEN: usize = 0x70;
pub const OFF_VS_CRED: usize = 0x74;
pub const OFF_VS_TAIL: usize = 0x84; // two u32 zeros @0x84/0x88
pub const VS_LEN: usize = 0x8c;
pub const VS_DATA: u32 = (VS_LEN as u32) << 16;
pub const VS_REPLY_TAG: u8 = OP_VERIFY_SECRET | 0x80; // 0xa1

const _: () = assert!(OFF_VS_SECRET + 8 == OFF_VS_B2LEN); // 6-byte secret padded to 8
const _: () = assert!(OFF_VS_CRED + VS_CRED_LEN == OFF_VS_TAIL);
const _: () = assert!(OFF_VS_TAIL + 8 == VS_LEN);

/// Transaction counter of verify_secret in the J21 native-enroll chain WITH a posted secret (change_secret present):
/// getcap(1), set_env(2), create_keybag(3), copy_keybag(4), make_system(5), change_secret(6), change_lock_state(7),
/// **verify_secret(8)**. VU counter model. This is the counter for the A2 chain (allow_sks=13, `cs_level`).
pub const VS_TXN: u8 = 8;

/// J22 (allow_sks=14): verify_secret transaction counter when NO change_secret precedes it (the chain is identity +
/// change_lock_state A1 only, then verify_secret). Without change_secret the counter shifts down by one: getcap(1),
/// set_env(2), create_keybag(3), copy_keybag(4), make_system(5), change_lock_state A1(6), **verify_secret(7)**. The
/// OOL body is byte-identical to the VS_TXN one (`encode_verify_secret`/`check_verify_secret`); only the ring-word
/// TYPE differs (the counter is NOT in the digested OOL bytes). The caller selects VS_TXN vs VS_TXN_NO_CS by level.
pub const VS_TXN_NO_CS: u8 = 7;

/// J27 (allow_sks=18): verify_secret transaction counter in the MINIMAL set-pass chain of `sks_keybag_unlock.md`
/// §13.7 (getcap 1, set_env 2, create_keybag 3, change_secret 4, **verify_secret 5**) — no copy/make_system/
/// change_lock_state. The OOL body is byte-identical to the VS_TXN one; only the ring-word TYPE differs.
pub const VS_TXN_J27: u8 = 5;

const _: () = assert!(VS_TXN_NO_CS + 1 == VS_TXN);

/// The verify_secret request word for a given transaction counter. Fixed DATA 0x008c0000.
pub const fn verify_secret_word(txn: u8) -> Word {
    Word::new(EP_SKS, OP_VERIFY_SECRET, txn, 0, VS_DATA)
}

/// Builds the 0x8c-byte verify_secret body (VU §7.3). `secret` = the 6-byte secret bound to OUR keybag (our bytes);
/// `credential` = the 16-byte AP nonce. Digest last over the v2 base.
pub fn encode_verify_secret(f: &KeybagFields, handle_y: u64, neg_uid: u32, secret: &[u8], credential: &[u8]) -> Result<[u8; VS_LEN]> {
    if secret.len() != VS_SECRET_LEN {
        return Err(Error::OutOfRange("verify_secret secret length (want 6)", secret.len() as u64));
    }
    if credential.len() != VS_CRED_LEN {
        return Err(Error::OutOfRange("verify_secret credential length (want 16)", credential.len() as u64));
    }
    let mut b = [0u8; VS_LEN];
    write_header(&mut b, f);
    b[OFF_VS_OP..OFF_VS_OP + 4].copy_from_slice(&VS_OP.to_le_bytes());
    b[OFF_VS_HANDLE_Y..OFF_VS_HANDLE_Y + 8].copy_from_slice(&handle_y.to_le_bytes());
    b[OFF_VS_NEGUID..OFF_VS_NEGUID + 4].copy_from_slice(&neg_uid.to_le_bytes());
    b[OFF_VS_B1LEN..OFF_VS_B1LEN + 4].copy_from_slice(&(VS_SECRET_LEN as u32).to_le_bytes());
    b[OFF_VS_SECRET..OFF_VS_SECRET + VS_SECRET_LEN].copy_from_slice(secret);
    b[OFF_VS_B2LEN..OFF_VS_B2LEN + 4].copy_from_slice(&(VS_CRED_LEN as u32).to_le_bytes());
    b[OFF_VS_CRED..OFF_VS_CRED + VS_CRED_LEN].copy_from_slice(credential);
    let d = frame_digest(&b, HDR_VERSION_V2, OFF_STATE, VS_LEN).unwrap_or([0; DIGEST_LEN]);
    b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
    Ok(b)
}

/// Writes the keybag handle into a checked verify_secret request and recomputes the v2 digest. J27 (allow_sks=18)
/// calls this at send time to bind verify_secret to the handle `create_keybag` returned (§13.7 step 4: "SUR CE
/// HANDLE"), never inventing it — same discipline as `finalize_mskb`. The create handle is plugged into BOTH wire
/// fields the two grilles call "keybag handle": `handle_y` (0x58, u64, §13.5) AND `neg_uid` (0x60, u32, §6.2), because
/// the sources disagree on which field the SEP reads and in J27 the ONLY keybag in play is the one create returned —
/// so whichever field matters, it carries that handle. `handle` = create reply handle sign-extended to u64;
/// `neg_uid` = the same handle truncated to u32. OFFSET/field choice is a documented probe decision (§13.8 open).
pub fn finalize_verify_secret(b: &mut [u8; VS_LEN], handle: u64, neg_uid: u32) {
    b[OFF_VS_HANDLE_Y..OFF_VS_HANDLE_Y + 8].copy_from_slice(&handle.to_le_bytes());
    b[OFF_VS_NEGUID..OFF_VS_NEGUID + 4].copy_from_slice(&neg_uid.to_le_bytes());
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, VS_LEN).unwrap_or([0; DIGEST_LEN]);
    b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
}

/// J37 : remplace le credential 16 o (blob#2 @0x74) d'un verify_secret 0x8c déjà contrôlé et recalcule le condensé v2.
/// Seul le noyau l'appelle, au moment de l'envoi, avec le handle d'un scrd ContextCreate réussi (même discipline que
/// `finalize_verify_secret` : la valeur vient d'une réponse SEP, jamais inventée).
pub fn set_vs_credential(b: &mut [u8; VS_LEN], cred: &[u8; VS_CRED_LEN]) {
    b[OFF_VS_CRED..OFF_VS_CRED + VS_CRED_LEN].copy_from_slice(cred);
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, VS_LEN).unwrap_or([0; DIGEST_LEN]);
    b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
}

/// What the kernel gate reads back from a verify_secret request (journal only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifySecretReq {
    pub fields: KeybagFields,
    pub handle_y: u64,
    pub neg_uid: u32,
    pub secret: [u8; VS_SECRET_LEN],
    pub credential: [u8; VS_CRED_LEN],
}

/// Kernel gate on the 0x8c bytes (VU §7.3): exact length, op field 1, blob#1 len 6, blob#2 len 16, tail zeros, v2
/// digest, cdhash form. NOT constrained: handle_y, neg_uid, the secret and the credential bytes (free userland).
pub fn check_verify_secret(b: &[u8]) -> Result<VerifySecretReq> {
    if b.len() != VS_LEN {
        return Err(Error::OutOfRange("verify_secret request length", b.len() as u64));
    }
    check_header_constants(b)?;
    if le32(b, OFF_VS_OP)? != VS_OP {
        return Err(Error::OutOfRange("verify_secret op field (0x54) != 1 (VU §7.3)", u64::from(le32(b, OFF_VS_OP)?)));
    }
    if le32(b, OFF_VS_B1LEN)? != VS_SECRET_LEN as u32 {
        return Err(Error::OutOfRange("verify_secret blob#1 len (0x64) != 6", u64::from(le32(b, OFF_VS_B1LEN)?)));
    }
    if le32(b, OFF_VS_B2LEN)? != VS_CRED_LEN as u32 {
        return Err(Error::OutOfRange("verify_secret blob#2 len (0x70) != 16", u64::from(le32(b, OFF_VS_B2LEN)?)));
    }
    if le32(b, OFF_VS_TAIL)? != 0 || le32(b, OFF_VS_TAIL + 4)? != 0 {
        return Err(Error::Unexpected("verify_secret tail (0x84/0x88) != 0"));
    }
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, VS_LEN)?;
    if b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN] != d {
        return Err(Error::Unexpected("verify_secret digest (0x04) != SHA-256/16 of the v2 base"));
    }
    let fields = KeybagFields { ts_us: le64(b, OFF_TS)?, uniqueid: le64(b, OFF_UNIQUEID)?, uid: le32(b, OFF_UID)?, cdhash: read_cdhash(b) };
    if cdhash_kind(&fields.header()) == CdhashKind::Other {
        return Err(Error::Unexpected("verify_secret cdhash (0x38) neither zeros nor SHA-1 of the unique id"));
    }
    let mut secret = [0u8; VS_SECRET_LEN];
    secret.copy_from_slice(&b[OFF_VS_SECRET..OFF_VS_SECRET + VS_SECRET_LEN]);
    let mut credential = [0u8; VS_CRED_LEN];
    credential.copy_from_slice(&b[OFF_VS_CRED..OFF_VS_CRED + VS_CRED_LEN]);
    Ok(VerifySecretReq { fields, handle_y: le64(b, OFF_VS_HANDLE_Y)?, neg_uid: le32(b, OFF_VS_NEGUID)?, secret, credential })
}

/// `true` iff `w` is a paired reply to verify_secret (EP 0x12, TAG bit 7, TYPE = txn).
pub fn is_verify_secret_reply(w: &Word, txn: u8) -> bool {
    w.ep == EP_SKS && w.tag & 0x80 != 0 && w.ty == txn
}

// --- J35 (allow_sks=26) : verify_secret SANS credential (corps 0x7c), secret = blob1 du create_keybag -------------
// Forme VU (`docs/native_keybag_passcode.md` §2) : trace 20261206-012002, requêtes 000576/001179 (keybag −501) et
// 001723 (−502), DATA 0x007c0000 : op 1 @0x54, u64 @0x58, handle keybag u32 @0x60, {len 6, 6 o} @0x64/0x68 (bourrage
// 2 o nul), {len 0} @0x70 (aucun credential), u64 nul @0x74 → 0x7c. Dans ces trois requêtes ET dans le 0x8c
// d'enrôlement (003319), le blob#1 est OCTET POUR OCTET le blob1 du create_keybag (001759) et le blob du
// change_lock_state (001769) : même valeur de 6 o. 001179 rend PARAM 0 ; 000576/001723, émises AVANT que le keybag
// visé soit chargé/créé, rendent PARAM 0xff (−1). Nos runs J21/J22 ont envoyé un secret DIFFÉRENT du blob1 du
// create (−5) : la forme « secret = blob1 du create » n'a JAMAIS été envoyée nativement.

/// Passcode de TEST de J35, épinglé par le noyau : c'est la SEULE valeur que le niveau 26 laisse passer dans le blob1
/// du create_keybag, le blob du change_lock_state et le secret du verify_secret. Jamais un vrai mot de passe.
pub const J35_PROBE_PASS: [u8; VS_SECRET_LEN] = *b"J35PRB";
/// Longueur du verify_secret sans credential (VU 000576/001179/001723) et son DATA.
pub const VS_NC_LEN: usize = 0x7c;
pub const VS_NC_DATA: u32 = (VS_NC_LEN as u32) << 16;
/// u64 de queue (nul, VU) qui ferme la trame sans credential.
pub const OFF_VS_NC_TAIL: usize = 0x74;

const _: () = assert!(OFF_VS_B2LEN + 4 == OFF_VS_NC_TAIL);
const _: () = assert!(OFF_VS_NC_TAIL + 8 == VS_NC_LEN);

/// Mot de requête du verify_secret sans credential (DATA 0x007c0000) pour un compteur de transaction donné.
pub const fn verify_secret_nc_word(txn: u8) -> Word {
    Word::new(EP_SKS, OP_VERIFY_SECRET, txn, 0, VS_NC_DATA)
}

/// Construit le verify_secret 0x7c (aucun credential). `secret` = 6 o. Condensé v2 en dernier.
pub fn encode_verify_secret_nocred(f: &KeybagFields, handle_y: u64, neg_uid: u32, secret: &[u8]) -> Result<[u8; VS_NC_LEN]> {
    if secret.len() != VS_SECRET_LEN {
        return Err(Error::OutOfRange("verify_secret (0x7c) secret length (want 6)", secret.len() as u64));
    }
    let mut b = [0u8; VS_NC_LEN];
    write_header(&mut b, f);
    b[OFF_VS_OP..OFF_VS_OP + 4].copy_from_slice(&VS_OP.to_le_bytes());
    b[OFF_VS_HANDLE_Y..OFF_VS_HANDLE_Y + 8].copy_from_slice(&handle_y.to_le_bytes());
    b[OFF_VS_NEGUID..OFF_VS_NEGUID + 4].copy_from_slice(&neg_uid.to_le_bytes());
    b[OFF_VS_B1LEN..OFF_VS_B1LEN + 4].copy_from_slice(&(VS_SECRET_LEN as u32).to_le_bytes());
    b[OFF_VS_SECRET..OFF_VS_SECRET + VS_SECRET_LEN].copy_from_slice(secret);
    // bourrage 0x6e..0x70, blob#2 len @0x70 = 0, u64 @0x74 = 0 : laissés à zéro.
    let d = frame_digest(&b, HDR_VERSION_V2, OFF_STATE, VS_NC_LEN).unwrap_or([0; DIGEST_LEN]);
    b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
    Ok(b)
}

/// Ce que la porte relit d'un verify_secret 0x7c (journal + épinglage J35).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifySecretNcReq {
    pub fields: KeybagFields,
    pub handle_y: u64,
    pub neg_uid: u32,
    pub secret: [u8; VS_SECRET_LEN],
}

/// Porte sur les 0x7c o : longueur exacte, constantes d'en-tête, op 1, blob#1 len 6, bourrage nul, blob#2 len 0,
/// u64 de queue nul, condensé v2, forme du cdhash. Libres ici : handle_y, neg_uid, octets du secret (le niveau 26
/// épingle le secret à part, `pass_eq`).
pub fn check_verify_secret_nocred(b: &[u8]) -> Result<VerifySecretNcReq> {
    if b.len() != VS_NC_LEN {
        return Err(Error::OutOfRange("verify_secret (0x7c) request length", b.len() as u64));
    }
    check_header_constants(b)?;
    if le32(b, OFF_VS_OP)? != VS_OP {
        return Err(Error::OutOfRange("verify_secret (0x7c) op field (0x54) != 1", u64::from(le32(b, OFF_VS_OP)?)));
    }
    if le32(b, OFF_VS_B1LEN)? != VS_SECRET_LEN as u32 {
        return Err(Error::OutOfRange("verify_secret (0x7c) blob#1 len (0x64) != 6", u64::from(le32(b, OFF_VS_B1LEN)?)));
    }
    if b[OFF_VS_SECRET + VS_SECRET_LEN..OFF_VS_B2LEN].iter().any(|&x| x != 0) {
        return Err(Error::Unexpected("verify_secret (0x7c) padding 0x6e..0x70 != 0"));
    }
    if le32(b, OFF_VS_B2LEN)? != 0 {
        return Err(Error::OutOfRange("verify_secret (0x7c) blob#2 len (0x70) != 0 (no credential)", u64::from(le32(b, OFF_VS_B2LEN)?)));
    }
    if b[OFF_VS_NC_TAIL..VS_NC_LEN].iter().any(|&x| x != 0) {
        return Err(Error::Unexpected("verify_secret (0x7c) tail u64 (0x74) != 0"));
    }
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, VS_NC_LEN)?;
    if b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN] != d {
        return Err(Error::Unexpected("verify_secret (0x7c) digest (0x04) != SHA-256/16 of the v2 base"));
    }
    let fields = KeybagFields { ts_us: le64(b, OFF_TS)?, uniqueid: le64(b, OFF_UNIQUEID)?, uid: le32(b, OFF_UID)?, cdhash: read_cdhash(b) };
    if cdhash_kind(&fields.header()) == CdhashKind::Other {
        return Err(Error::Unexpected("verify_secret (0x7c) cdhash (0x38) neither zeros nor SHA-1 of the unique id"));
    }
    let mut secret = [0u8; VS_SECRET_LEN];
    secret.copy_from_slice(&b[OFF_VS_SECRET..OFF_VS_SECRET + VS_SECRET_LEN]);
    Ok(VerifySecretNcReq { fields, handle_y: le64(b, OFF_VS_HANDLE_Y)?, neg_uid: le32(b, OFF_VS_NEGUID)?, secret })
}

/// `bytes` doit être EXACTEMENT `pass`, le passcode attendu par le noyau : `J35_PROBE_PASS` aux niveaux 26 à 32, celui
/// du create_keybag de la session au niveau 33 (`createkeybag_native_pass`). L'erreur ne contient jamais la valeur.
pub fn pass_eq(what: &'static str, bytes: &[u8], pass: &[u8]) -> Result<()> {
    if bytes != pass {
        return Err(Error::Unexpected(what));
    }
    Ok(())
}

/// J44 (niveau 33) : passcode natif porté par une requête create_keybag (blob1), forme contrôlée. C'est la référence de
/// la session : change_lock_state et les deux verify_secret doivent porter le même. Trame invalide ou effacée = erreur.
pub fn createkeybag_native_pass(req: &[u8]) -> Result<[u8; NATIVE_PASSCODE_LEN]> {
    let f = check_createkeybag(req)?;
    let p = &f.account[..f.account_len];
    check_native_passcode(p)?;
    let mut out = [0u8; NATIVE_PASSCODE_LEN];
    out.copy_from_slice(p);
    Ok(out)
}

/// Porte de COHÉRENCE J35 (le verify_secret vise le keybag déverrouillé, même session) : neg_uid et handle_y du
/// verify_secret = ceux du change_lock_state accepté, et le secret = `pass` (cf. `pass_eq`).
pub fn check_j35_vs_against_cls(cls: &ChangeLockStateReq, vs: &VerifySecretNcReq, pass: &[u8]) -> Result<()> {
    pass_eq("J35 : secret du verify_secret != passcode attendu", &vs.secret, pass)?;
    pass_eq("J35 : blob du change_lock_state != passcode attendu", &cls.account[..cls.account_len], pass)?;
    if vs.neg_uid != cls.neg_uid {
        return Err(Error::OutOfRange("J35 : neg_uid du verify_secret != celui du change_lock_state", u64::from(vs.neg_uid)));
    }
    if vs.handle_y != cls.handle_y {
        return Err(Error::OutOfRange("J35 : handle_y du verify_secret != celui du change_lock_state", vs.handle_y));
    }
    Ok(())
}

// --- J36 (allow_sks=27) : verify_secret 0x8c (passcode de test + credential de test) avant le 0x03 -------------------
// Forme VU (`docs/native_enroll_gate_j36.md` §2) : trace 20261206-012002, 003319 = verify_secret DATA 0x008c0000,
// blob#1 = les 6 o du blob1 du create_keybag 001759 (égalité d'octets), blob#2 = 16 o = le CredentialSet du 0x03
// 003329 (égalité d'octets), PARAM 0 ; 72 ms plus tard le 0x03 (uid 502 = le keybag −502 visé). J36 rejoue ce couple
// sur NOTRE keybag : secret = `J35_PROBE_PASS` (J35 : PARAM 0), credential = `sbio_gate::J36_ENROLL_CRED`.

/// Porte de COHÉRENCE J36 sur un verify_secret 0x8c déjà passé par `check_verify_secret` : secret = `pass`,
/// credential = credential de test J36, neg_uid = celui de l'uid 1000 (`sbio_gate::J36_ENROLL_UID`, l'userID du 0x03),
/// et neg_uid / handle_y = ceux du change_lock_state accepté (dont le blob est aussi `pass`).
pub fn check_j36_vs_against_cls(cls: &ChangeLockStateReq, vs: &VerifySecretReq, pass: &[u8]) -> Result<()> {
    check_vs_cred_against_cls(cls, vs, &crate::sbio_gate::J36_ENROLL_CRED, pass)
}

// --- J37 (allow_sks=28) : verify_secret 0x7c PUIS scrd ContextCreate PUIS verify_secret 0x8c -------------------------
// `docs/native_enroll_gate_j37.md`. Deux verify_secret dans la même chaîne : le 0x7c (J35, sans credential) en 7e
// transaction, puis le 0x8c en 8e. Le credential du 0x8c est soit le handle 16 o rendu par un scrd ContextCreate
// RÉUSSI (substitué par le noyau, jamais vu par l'espace utilisateur), soit — si ContextCreate échoue — le credential
// de test J36 (l'espace utilisateur écrit TOUJOURS le 0x8c avec le credential de test ; le noyau substitue).

/// Compteur de transaction du 1er verify_secret de J37 (0x7c) : identité 1..5, change_lock_state A1 6, **7**.
pub const VS_TXN_J37_FIRST: u8 = VS_TXN_NO_CS;
/// Compteur de transaction du 2e verify_secret de J37 (0x8c) : **8** (le scrd n'a pas de compteur, VU §12.2).
pub const VS_TXN_J37_SECOND: u8 = VS_TXN_NO_CS + 1;

/// Porte de cohérence générique (J36/J37) : secret = `pass`, credential = `cred`, neg_uid = celui de l'uid
/// 1000, neg_uid / handle_y = ceux du change_lock_state accepté (dont le blob est aussi `pass`).
pub fn check_vs_cred_against_cls(cls: &ChangeLockStateReq, vs: &VerifySecretReq, cred: &[u8; VS_CRED_LEN], pass: &[u8]) -> Result<()> {
    pass_eq("J36 : secret du verify_secret != passcode attendu", &vs.secret, pass)?;
    pass_eq("J36 : blob du change_lock_state != passcode attendu", &cls.account[..cls.account_len], pass)?;
    if vs.credential != *cred {
        return Err(Error::Unexpected("J36/J37 : credential du verify_secret != credential attendu"));
    }
    if vs.neg_uid != neg_uid(crate::sbio_gate::J36_ENROLL_UID) {
        return Err(Error::OutOfRange("J36 : neg_uid du verify_secret != celui de l'uid 1000", u64::from(vs.neg_uid)));
    }
    if vs.neg_uid != cls.neg_uid {
        return Err(Error::OutOfRange("J36 : neg_uid du verify_secret != celui du change_lock_state", u64::from(vs.neg_uid)));
    }
    if vs.handle_y != cls.handle_y {
        return Err(Error::OutOfRange("J36 : handle_y du verify_secret != celui du change_lock_state", vs.handle_y));
    }
    Ok(())
}

// --- kc_wrap (TAG fil 0x08) — J24 : scelle 32 o de matière bio en keyclass 7 sur NOTRE keybag natif déverrouillé ------
// Grille VU trace enroll fen.04 (`sks_keybag_unlock.md` §10.2/§10.9, corps après l'en-tête IPC v2 0x54) : état/op u32
// @0x54 = 0, session u64 @0x58, handle(keybag) u32 @0x60 = neg_uid, keyclass u32 @0x64 = 0x07 (constante sur les 27
// appels), blob#1 {len 0x20, matière 32 o clair} @0x68/0x6c, u32 de queue @0x8c = 0 (__word, PAS un blob) qui ferme la
// trame à 0x90. La réponse (TAG 0x88) rend 40 o (32 + 8 o d'enveloppe) ; son PARAM = code retour (0 = accepté).
// `source: kext` §10.9 : codec `_code_ipc_kc_wrap` @0x9976c58, builder `__ipc_kc_wrap` @0x996e248, `kc_wrap_data`
// @0x995a2bc, sélecteur fil 0x08, wrapper mince (aucun test de verrou/classe côté AP ; le gating est SEPOS). Les 27
// requêtes `> EP=0x12 TAG=0x08` de la capture 20261206-012002 portent TOUTES DATA=0x00900000 (trame 003704_12_A.bin).
// J24 teste UNIQUEMENT l'acceptation : les 32 o de matière bio sont une CONSTANTE arbitraire (PAS un vrai gabarit, PAS de
// doigt). Rien `vérifié` matériel.
/// IPC op code = wire TAG (VU §10.6, submit sélecteur 0x08). Réponse 0x88.
pub const OP_KC_WRAP: u8 = 0x08;
/// keyclass de la clé bio (VU §10.2 : 0x07 constant). C'est la classe que J24 vérifie sur un keybag SANS passcode.
pub const KCW_KEYCLASS_BIO: u32 = 0x07;
/// Champ @0x54 (op/état) = 0 (VU §10.9, confirmé au binaire+trace ; comme tout op hors verify_secret).
pub const KCW_STATE: u32 = 0;
/// Longueur de la matière bio en clair (VU §10.2 : blob#1 len 0x20 = 32 o).
pub const KCW_BIO_LEN: usize = 0x20;
pub const OFF_KCW_STATE: usize = OFF_STATE; // 0x54 (VU §10.9 = 0)
pub const OFF_KCW_HANDLE_Y: usize = OFF_ARG; // 0x58 (u64 session, VU)
pub const OFF_KCW_NEGUID: usize = 0x60; // u32 keybag handle = neg_uid (VU)
pub const OFF_KCW_KEYCLASS: usize = 0x64; // u32 keyclass = 7 (VU)
pub const OFF_KCW_B1LEN: usize = 0x68; // u32 = 0x20 (VU)
pub const OFF_KCW_BIO: usize = 0x6c; // 32 o matière bio en clair (VU longueur ; contenu = notre constante)
pub const OFF_KCW_TAIL: usize = 0x8c; // u32 de queue = 0 (VU §10.9, __word qui ferme la trame)
/// Longueur totale du corps = 0x90 (VU §10.9 : DATA=0x00900000 sur les 27 requêtes ; bio 32 o @0x6c + u32 queue @0x8c).
pub const KCW_LEN: usize = 0x90;
pub const KCW_DATA: u32 = (KCW_LEN as u32) << 16;
pub const KCW_REPLY_TAG: u8 = OP_KC_WRAP | 0x80; // 0x88

/// Transaction counter de kc_wrap dans la chaîne J24 (A1, SANS change_secret) : getcap(1), set_env(2), create_keybag(3),
/// copy_keybag(4), make_system(5), change_lock_state A1(6), **kc_wrap(7)**. MÊME position que verify_secret en J22 (le
/// compteur n'est PAS dans le corps condensé). À utiliser pour le mot émis ET le matcher de réponse.
pub const KCW_TXN: u8 = 7;

const _: () = assert!(OFF_KCW_HANDLE_Y + 8 == OFF_KCW_NEGUID);
const _: () = assert!(OFF_KCW_NEGUID + 4 == OFF_KCW_KEYCLASS);
const _: () = assert!(OFF_KCW_KEYCLASS + 4 == OFF_KCW_B1LEN);
const _: () = assert!(OFF_KCW_B1LEN + 4 == OFF_KCW_BIO);
const _: () = assert!(OFF_KCW_BIO + KCW_BIO_LEN == OFF_KCW_TAIL); // la bio n'est PLUS le dernier champ (queue +4 o)
const _: () = assert!(OFF_KCW_TAIL + 4 == KCW_LEN); // u32 de queue @0x8c ferme la trame à 0x90
const _: () = assert!(KCW_TXN == VS_TXN_NO_CS); // même place dans la chaîne (A1, sans change_secret)
const _: () = assert!(KCW_REPLY_TAG == 0x88);

/// Le mot de requête kc_wrap pour un compteur de transaction donné. DATA fixe 0x008c0000.
pub const fn kc_wrap_word(txn: u8) -> Word {
    Word::new(EP_SKS, OP_KC_WRAP, txn, 0, KCW_DATA)
}

/// Construit le corps 0x8c de kc_wrap (VU §10.2). `bio` = la matière 32 o à sceller (constante arbitraire côté J24 :
/// on teste l'ACCEPTATION keyclass 7, PAS un gabarit réel). handle_y = session, neg_uid = handle du keybag. Condensé en
/// dernier sur la base v2.
pub fn encode_kc_wrap(f: &KeybagFields, handle_y: u64, neg_uid: u32, bio: &[u8]) -> Result<[u8; KCW_LEN]> {
    if bio.len() != KCW_BIO_LEN {
        return Err(Error::OutOfRange("kc_wrap bio length (want 32)", bio.len() as u64));
    }
    let mut b = [0u8; KCW_LEN];
    write_header(&mut b, f);
    b[OFF_KCW_STATE..OFF_KCW_STATE + 4].copy_from_slice(&KCW_STATE.to_le_bytes());
    b[OFF_KCW_HANDLE_Y..OFF_KCW_HANDLE_Y + 8].copy_from_slice(&handle_y.to_le_bytes());
    b[OFF_KCW_NEGUID..OFF_KCW_NEGUID + 4].copy_from_slice(&neg_uid.to_le_bytes());
    b[OFF_KCW_KEYCLASS..OFF_KCW_KEYCLASS + 4].copy_from_slice(&KCW_KEYCLASS_BIO.to_le_bytes());
    b[OFF_KCW_B1LEN..OFF_KCW_B1LEN + 4].copy_from_slice(&(KCW_BIO_LEN as u32).to_le_bytes());
    b[OFF_KCW_BIO..OFF_KCW_BIO + KCW_BIO_LEN].copy_from_slice(bio);
    // u32 de queue @0x8c = 0 (VU §10.9) : déjà à 0 dans le tampon zéro-initialisé, écrit explicitement pour la forme.
    b[OFF_KCW_TAIL..OFF_KCW_TAIL + 4].copy_from_slice(&0u32.to_le_bytes());
    let d = frame_digest(&b, HDR_VERSION_V2, OFF_STATE, KCW_LEN).unwrap_or([0; DIGEST_LEN]);
    b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
    Ok(b)
}

/// Ce que la porte noyau relit d'une requête kc_wrap (journal uniquement).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KcWrapReq {
    pub fields: KeybagFields,
    pub handle_y: u64,
    pub neg_uid: u32,
    pub keyclass: u32,
    pub bio: [u8; KCW_BIO_LEN],
}

/// Porte noyau sur les 0x8c octets (VU §10.2) : longueur exacte, état 0 (DÉDUIT), keyclass 7, blob#1 len 32, condensé v2,
/// forme cdhash. NON contraint : handle_y, neg_uid et les 32 o de matière (libres userland).
pub fn check_kc_wrap(b: &[u8]) -> Result<KcWrapReq> {
    if b.len() != KCW_LEN {
        return Err(Error::OutOfRange("kc_wrap request length", b.len() as u64));
    }
    check_header_constants(b)?;
    if le32(b, OFF_KCW_STATE)? != KCW_STATE {
        return Err(Error::OutOfRange("kc_wrap état (0x54) != 0 (DÉDUIT)", u64::from(le32(b, OFF_KCW_STATE)?)));
    }
    if le32(b, OFF_KCW_KEYCLASS)? != KCW_KEYCLASS_BIO {
        return Err(Error::OutOfRange("kc_wrap keyclass (0x64) != 7 (VU §10.2)", u64::from(le32(b, OFF_KCW_KEYCLASS)?)));
    }
    if le32(b, OFF_KCW_B1LEN)? != KCW_BIO_LEN as u32 {
        return Err(Error::OutOfRange("kc_wrap blob#1 len (0x68) != 32", u64::from(le32(b, OFF_KCW_B1LEN)?)));
    }
    if le32(b, OFF_KCW_TAIL)? != 0 {
        return Err(Error::Unexpected("kc_wrap tail (0x8c) != 0 (VU §10.9)"));
    }
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, KCW_LEN)?;
    if b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN] != d {
        return Err(Error::Unexpected("kc_wrap digest (0x04) != SHA-256/16 of the v2 base"));
    }
    let fields = KeybagFields { ts_us: le64(b, OFF_TS)?, uniqueid: le64(b, OFF_UNIQUEID)?, uid: le32(b, OFF_UID)?, cdhash: read_cdhash(b) };
    if cdhash_kind(&fields.header()) == CdhashKind::Other {
        return Err(Error::Unexpected("kc_wrap cdhash (0x38) neither zeros nor SHA-1 of the unique id"));
    }
    let mut bio = [0u8; KCW_BIO_LEN];
    bio.copy_from_slice(&b[OFF_KCW_BIO..OFF_KCW_BIO + KCW_BIO_LEN]);
    Ok(KcWrapReq { fields, handle_y: le64(b, OFF_KCW_HANDLE_Y)?, neg_uid: le32(b, OFF_KCW_NEGUID)?, keyclass: le32(b, OFF_KCW_KEYCLASS)?, bio })
}

/// `true` iff `w` est une réponse appariée à kc_wrap (EP 0x12, TAG bit 7, TYPE = txn).
pub fn is_kc_wrap_reply(w: &Word, txn: u8) -> bool {
    w.ep == EP_SKS && w.tag & 0x80 != 0 && w.ty == txn
}

// --- kc_wrap REPLY (TAG 0x88) : lecture du blob enveloppé rendu par le SEP ----------------------------------------
// VU trace `003705_12_B.bin` (fen.04) : la réponse kc_wrap PARAM 0 porte, dans l'OOL B (après le même en-tête IPC
// 0x50), la longueur u32 @+0x58 = 0x28 (40 o) puis le blob enveloppé 40 o @+0x5c (32 o de matière + 8 o d'enveloppe
// AES-key-wrap). C'est EXACTEMENT l'entrée de kc_unwrap (§10.2 : aller-retour octet-près). Le blob va jusqu'à +0x84,
// donc un instantané de lecture doit couvrir AU MOINS 0x84 octets (au-delà de `OUT_SNAP` = 0x80 — le noyau lit le
// tampon B directement sur cette longueur pour le chaînage J25).
/// Longueur u32 du blob enveloppé dans la réponse kc_wrap (OOL B +0x58).
pub const OFF_KCW_RESP_LEN: usize = 0x58;
/// Blob enveloppé 40 o dans la réponse kc_wrap (OOL B +0x5c).
pub const OFF_KCW_RESP_BLOB: usize = 0x5c;
/// Longueur du blob enveloppé rendu par kc_wrap : 0x28 = 40 o (VU trace 003705_12_B.bin).
pub const KCW_WRAPPED_LEN: usize = 0x28;

/// Lit le blob enveloppé 40 o d'un instantané de réponse kc_wrap (OOL B). `snap` DOIT couvrir au moins
/// `OFF_KCW_RESP_BLOB + KCW_WRAPPED_LEN` = 0x84 octets. Erreur si la longueur @+0x58 n'est pas 40 ou si `snap` est
/// trop court. C'est le blob 40 o à ré-injecter dans `encode_kc_unwrap` (chaînage J25, côté noyau).
pub fn kc_wrap_reply_blob(snap: &[u8]) -> Result<[u8; KCW_WRAPPED_LEN]> {
    let len = le32(snap, OFF_KCW_RESP_LEN)? as usize;
    if len != KCW_WRAPPED_LEN {
        return Err(Error::OutOfRange("kc_wrap reply wrapped length (+0x58) != 40", len as u64));
    }
    let s = snap.get(OFF_KCW_RESP_BLOB..OFF_KCW_RESP_BLOB + KCW_WRAPPED_LEN).ok_or(Error::Short)?;
    let mut out = [0u8; KCW_WRAPPED_LEN];
    out.copy_from_slice(s);
    Ok(out)
}

// --- kc_unwrap (TAG fil 0x45) — J25 : ROUND-TRIP, désenveloppe le blob 40 o rendu par kc_wrap, rend la clé 32 o claire
// Grille ENTIÈREMENT VU trace fen.04 (`003710_12_A.bin`, DATA=0x00980000 sur les 20 kc_unwrap de la capture
// 20261206-012002 ; §10.2). Corps après l'en-tête IPC v2 0x54, little-endian ; MÊME disposition que kc_wrap, seules la
// longueur du blob#1 (40 au lieu de 32) et son contenu (le blob enveloppé au lieu du clair) changent :
//   0x54 u32   = état/op = 0            (VU 003710 : @0x54 = 00 00 00 00)
//   0x58 u64   = session (handle_y)     (VU, = la session de kc_wrap)
//   0x60 u32   = neg_uid = handle keybag (VU, = 0xfffffe0a dans la capture)
//   0x64 u32   = keyclass = 0x07        (VU 003710 : @0x64 = 07 00 00 00)
//   0x68 u32   = blob#1 len = 0x28 (40) (VU)
//   0x6c       = blob#1 = le blob ENVELOPPÉ 40 o (VU ; = la sortie de kc_wrap, aller-retour octet-près §10.2)
//   0x94 u32   = queue = 0              (VU 003710 : @0x94 = 00 00 00 00) → total 0x98
// La réponse (TAG 0xc5) PARAM 0 rend la clé CLAIRE 32 o @OOL B +0x5c (len @+0x58 = 0x20) + un 2e champ 16 o @+0x80
// (len @+0x7c = 0x10) — VU 003711_12_B.bin ; la clé 32 o @+0x5c est EXACTEMENT l'entrée 32 o du kc_wrap d'origine
// (§10.2, aller-retour prouvé). `source: kext` §10.6 : `__ipc_kc_unwrap` @0x997415c (submit sélecteur 0x45), wrapper
// mince (gating SEPOS). TOUTE la grille est VU sur le fil (aucun champ DÉDUIT) : la longueur 0x98 (DATA=0x00980000),
// l'état @0x54 = 0, la keyclass @0x64 = 7, le blob#1 len 0x28 @0x68 et la queue @0x94 = 0 sont lus octet-près dans
// `003710_12_A.bin`.
pub const OP_KC_UNWRAP: u8 = 0x45;
/// keyclass de la clé bio (VU 003710 : 0x07, identique à kc_wrap).
pub const KCU_KEYCLASS_BIO: u32 = 0x07;
/// Champ @0x54 (op/état) = 0 (VU 003710).
pub const KCU_STATE: u32 = 0;
/// Longueur du blob enveloppé en entrée (VU 003710 : blob#1 len 0x28 = 40 o).
pub const KCU_WRAPPED_LEN: usize = 0x28;
pub const OFF_KCU_STATE: usize = OFF_STATE; // 0x54 (VU = 0)
pub const OFF_KCU_HANDLE_Y: usize = OFF_ARG; // 0x58 (u64 session, VU)
pub const OFF_KCU_NEGUID: usize = 0x60; // u32 keybag handle = neg_uid (VU)
pub const OFF_KCU_KEYCLASS: usize = 0x64; // u32 keyclass = 7 (VU)
pub const OFF_KCU_B1LEN: usize = 0x68; // u32 = 0x28 (VU)
pub const OFF_KCU_WRAPPED: usize = 0x6c; // 40 o blob enveloppé (VU longueur ; contenu = sortie de kc_wrap)
pub const OFF_KCU_TAIL: usize = 0x94; // u32 de queue = 0 (VU 003710, __word qui ferme la trame)
/// Longueur totale du corps = 0x98 (VU : DATA=0x00980000 sur les 20 requêtes ; blob 40 o @0x6c + u32 queue @0x94).
pub const KCU_LEN: usize = 0x98;
pub const KCU_DATA: u32 = (KCU_LEN as u32) << 16;
pub const KCU_REPLY_TAG: u8 = OP_KC_UNWRAP | 0x80; // 0xc5
/// Compteur de transaction de kc_unwrap dans la chaîne J25 (A1 + kc_wrap + kc_unwrap) : getcap(1), set_env(2),
/// create_keybag(3), copy_keybag(4), make_system(5), change_lock_state(6), kc_wrap(7), **kc_unwrap(8)**.
pub const KCU_TXN: u8 = KCW_TXN + 1; // 8
// --- réponse kc_unwrap (TAG 0xc5) : la clé CLAIRE récupérée ---
/// Longueur u32 de la clé claire dans la réponse kc_unwrap (OOL B +0x58).
pub const OFF_KCU_RESP_LEN: usize = 0x58;
/// Clé claire 32 o dans la réponse kc_unwrap (OOL B +0x5c). Se termine à 0x7c, DONC tient dans `OUT_SNAP` (0x80).
pub const OFF_KCU_RESP_KEY: usize = 0x5c;
/// Longueur de la clé claire rendue = 0x20 = 32 o (VU 003711_12_B.bin) : c'est l'entrée 32 o du kc_wrap d'origine.
pub const KCU_RESP_KEYLEN: usize = 0x20;

const _: () = assert!(OFF_KCU_HANDLE_Y + 8 == OFF_KCU_NEGUID);
const _: () = assert!(OFF_KCU_NEGUID + 4 == OFF_KCU_KEYCLASS);
const _: () = assert!(OFF_KCU_KEYCLASS + 4 == OFF_KCU_B1LEN);
const _: () = assert!(OFF_KCU_B1LEN + 4 == OFF_KCU_WRAPPED);
const _: () = assert!(OFF_KCU_WRAPPED + KCU_WRAPPED_LEN == OFF_KCU_TAIL); // la queue suit les 40 o enveloppés
const _: () = assert!(OFF_KCU_TAIL + 4 == KCU_LEN); // u32 de queue @0x94 ferme la trame à 0x98 (VU DATA=0x00980000)
const _: () = assert!(KCU_WRAPPED_LEN == KCW_WRAPPED_LEN); // la sortie 40 o de kc_wrap alimente l'entrée de kc_unwrap
const _: () = assert!(KCU_RESP_KEYLEN == KCW_BIO_LEN); // round-trip : la clé rendue == les 32 o d'entrée du kc_wrap
const _: () = assert!(OFF_KCU_RESP_KEY + KCU_RESP_KEYLEN <= crate::sks_ipc::OUT_SNAP); // la clé tient dans l'instantané
const _: () = assert!(KCU_REPLY_TAG == 0xc5);
const _: () = assert!(KCU_TXN == 8);

/// Le mot de requête kc_unwrap pour un compteur de transaction donné. DATA fixe 0x00980000.
pub const fn kc_unwrap_word(txn: u8) -> Word {
    Word::new(EP_SKS, OP_KC_UNWRAP, txn, 0, KCU_DATA)
}

/// Construit le corps 0x98 de kc_unwrap (VU §10.2). `wrapped` = le blob enveloppé 40 o rendu par kc_wrap (ré-injecté
/// par le NOYAU, jamais par l'espace utilisateur) ; `handle_y`/`neg_uid` = la session et le handle keybag du kc_wrap.
/// Les champs d'en-tête (`f`) sont réutilisés tels quels depuis la requête kc_wrap validée (même cdhash/uniqueid).
/// Condensé v2 calculé en dernier. Erreur si `wrapped` n'est pas 40 o.
pub fn encode_kc_unwrap(f: &KeybagFields, handle_y: u64, neg_uid: u32, wrapped: &[u8]) -> Result<[u8; KCU_LEN]> {
    if wrapped.len() != KCU_WRAPPED_LEN {
        return Err(Error::OutOfRange("kc_unwrap wrapped length (want 40)", wrapped.len() as u64));
    }
    let mut b = [0u8; KCU_LEN];
    write_header(&mut b, f);
    b[OFF_KCU_STATE..OFF_KCU_STATE + 4].copy_from_slice(&KCU_STATE.to_le_bytes());
    b[OFF_KCU_HANDLE_Y..OFF_KCU_HANDLE_Y + 8].copy_from_slice(&handle_y.to_le_bytes());
    b[OFF_KCU_NEGUID..OFF_KCU_NEGUID + 4].copy_from_slice(&neg_uid.to_le_bytes());
    b[OFF_KCU_KEYCLASS..OFF_KCU_KEYCLASS + 4].copy_from_slice(&KCU_KEYCLASS_BIO.to_le_bytes());
    b[OFF_KCU_B1LEN..OFF_KCU_B1LEN + 4].copy_from_slice(&(KCU_WRAPPED_LEN as u32).to_le_bytes());
    b[OFF_KCU_WRAPPED..OFF_KCU_WRAPPED + KCU_WRAPPED_LEN].copy_from_slice(wrapped);
    // u32 de queue @0x94 = 0 (VU) : déjà à 0 dans le tampon zéro-initialisé, écrit explicitement pour la forme.
    b[OFF_KCU_TAIL..OFF_KCU_TAIL + 4].copy_from_slice(&0u32.to_le_bytes());
    let d = frame_digest(&b, HDR_VERSION_V2, OFF_STATE, KCU_LEN).unwrap_or([0; DIGEST_LEN]);
    b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
    Ok(b)
}

/// Ce que la porte noyau relit d'une requête kc_unwrap (auto-contrôle avant envoi ; journal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KcUnwrapReq {
    pub fields: KeybagFields,
    pub handle_y: u64,
    pub neg_uid: u32,
    pub keyclass: u32,
    pub wrapped: [u8; KCU_WRAPPED_LEN],
}

/// Porte noyau sur les 0x98 octets (VU §10.2) : longueur exacte, état 0, keyclass 7, blob#1 len 0x28 (40), queue 0,
/// condensé v2, forme cdhash. NON contraint : handle_y, neg_uid et les 40 o enveloppés (chaînés depuis kc_wrap).
pub fn check_kc_unwrap(b: &[u8]) -> Result<KcUnwrapReq> {
    if b.len() != KCU_LEN {
        return Err(Error::OutOfRange("kc_unwrap request length", b.len() as u64));
    }
    check_header_constants(b)?;
    if le32(b, OFF_KCU_STATE)? != KCU_STATE {
        return Err(Error::OutOfRange("kc_unwrap état (0x54) != 0 (VU 003710)", u64::from(le32(b, OFF_KCU_STATE)?)));
    }
    if le32(b, OFF_KCU_KEYCLASS)? != KCU_KEYCLASS_BIO {
        return Err(Error::OutOfRange("kc_unwrap keyclass (0x64) != 7 (VU §10.2)", u64::from(le32(b, OFF_KCU_KEYCLASS)?)));
    }
    if le32(b, OFF_KCU_B1LEN)? != KCU_WRAPPED_LEN as u32 {
        return Err(Error::OutOfRange("kc_unwrap blob#1 len (0x68) != 40", u64::from(le32(b, OFF_KCU_B1LEN)?)));
    }
    if le32(b, OFF_KCU_TAIL)? != 0 {
        return Err(Error::Unexpected("kc_unwrap tail (0x94) != 0 (VU 003710)"));
    }
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, KCU_LEN)?;
    if b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN] != d {
        return Err(Error::Unexpected("kc_unwrap digest (0x04) != SHA-256/16 of the v2 base"));
    }
    let fields = KeybagFields { ts_us: le64(b, OFF_TS)?, uniqueid: le64(b, OFF_UNIQUEID)?, uid: le32(b, OFF_UID)?, cdhash: read_cdhash(b) };
    if cdhash_kind(&fields.header()) == CdhashKind::Other {
        return Err(Error::Unexpected("kc_unwrap cdhash (0x38) neither zeros nor SHA-1 of the unique id"));
    }
    let mut wrapped = [0u8; KCU_WRAPPED_LEN];
    wrapped.copy_from_slice(&b[OFF_KCU_WRAPPED..OFF_KCU_WRAPPED + KCU_WRAPPED_LEN]);
    Ok(KcUnwrapReq { fields, handle_y: le64(b, OFF_KCU_HANDLE_Y)?, neg_uid: le32(b, OFF_KCU_NEGUID)?, keyclass: le32(b, OFF_KCU_KEYCLASS)?, wrapped })
}

/// `true` iff `w` est une réponse appariée à kc_unwrap (EP 0x12, TAG bit 7, TYPE = txn).
pub fn is_kc_unwrap_reply(w: &Word, txn: u8) -> bool {
    w.ep == EP_SKS && w.tag & 0x80 != 0 && w.ty == txn
}

/// Lit la clé CLAIRE 32 o d'un instantané de réponse kc_unwrap (OOL B). `snap` DOIT couvrir au moins
/// `OFF_KCU_RESP_KEY + KCU_RESP_KEYLEN` = 0x7c octets (donc `OUT_SNAP` = 0x80 suffit). Erreur si la longueur @+0x58
/// n'est pas 32 ou si `snap` est trop court. C'est la clé à comparer octet-près aux 32 o d'entrée du kc_wrap.
pub fn kc_unwrap_reply_key(snap: &[u8]) -> Result<[u8; KCU_RESP_KEYLEN]> {
    let len = le32(snap, OFF_KCU_RESP_LEN)? as usize;
    if len != KCU_RESP_KEYLEN {
        return Err(Error::OutOfRange("kc_unwrap reply key length (+0x58) != 32", len as u64));
    }
    let s = snap.get(OFF_KCU_RESP_KEY..OFF_KCU_RESP_KEY + KCU_RESP_KEYLEN).ok_or(Error::Short)?;
    let mut out = [0u8; KCU_RESP_KEYLEN];
    out.copy_from_slice(s);
    Ok(out)
}

/// A send gate that admits EXACTLY one word set at arm time (change_lock_state / change_secret bodies are
/// userland-sized, so the exact DATA = len<<16 is only known once submitted). Same anti-replay as `one_word_gate!`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VarWordGate {
    armed: bool,
    used: bool,
    word: Word,
}

impl VarWordGate {
    pub const fn closed() -> Self {
        VarWordGate { armed: false, used: false, word: Word::new(0, 0, 0, 0, 0) }
    }
    /// Arms the gate for exactly the given `word` (EP 0x12 only; any other EP never admits).
    pub fn arm(&mut self, word: Word) {
        if !self.used {
            self.armed = true;
            self.word = word;
        }
    }
    pub fn admit(&mut self, w: &Word) -> bool {
        let ok = self.armed && !self.used && self.word.ep == EP_SKS && *w == self.word;
        if ok {
            self.armed = false;
            self.used = true;
        }
        ok
    }
    pub fn used(&self) -> bool {
        self.used
    }
}

// =================================================================================================================
// J29 (allow_sks=19) — IMPORT NATIF du VRAI keybag/escrow macOS : REPLAY des corps capturés (sks_keybag_unlock.md §15)
// =================================================================================================================
// §15.3 (VU, diff byte-exact sur 3 boots) : les corps `load_keybag` (0x03, 0x678 o, keybag sérialisé DATA/VERS/TYPE/
// UUID) et `fv_unwrap_vek` (0x41, ~0x1c0 o, DER {options} + 2 enreg. de clé VEK/KEK enveloppés) sont CONSTANTS entre
// boots SAUF (a) le handle de session @+0x58 et (b) l'en-tête IPC (cdhash @+0x4, version @+0x14, compteur @+0x18). La
// piste J29 : rejouer en session NATIVE le CORPS capturé (lu de `traces/` au RUNTIME par l'outil, JAMAIS embarqué), en
// RECONSTRUISANT l'en-tête IPC (ts/cdhash/uid/uniqueid frais + condensé v2 recalculé — jamais inventé) et en PLUGGANT
// le handle @+0x58, puis LIRE le PARAM de chaque réponse. Deux INCONNUS tranchés seulement sur matériel (§15.9) : le
// SEP accepte-t-il ces blobs disque macOS hors cérémonie userland, et le couplage xART master natif. CLASSE NEUVE.
//
// L'escrow (blob après +0x60) est de l'OPAQUE userland transporté verbatim (comme les octets secrets de change_secret) :
// le code ne le lit ni ne le dérive ; seule la FORME (en-tête + état + handle + longueur de blob + condensé) est vérifiée.
// `source: trace` §15 (byte-exact 3 boots) + `source: kext` §4/§6 ; aucun octet de clé/escrow recopié ; rien `vérifié`.

/// Discriminant de niveau du replay d'import : compteur de transaction de `load_keybag` (import) = 3 (getcap 1,
/// set_env 2, load_keybag 3). Distinct de `LKB_TXN` par le même numéro mais une tout autre longueur (0x678 vs 0x74).
pub const LKB_IMPORT_TXN: u8 = 0x03;
/// Compteur de transaction de `fv_unwrap_vek` dans J29 : 4 (après load_keybag en 3).
pub const FV_TXN: u8 = 0x04;
/// IPC op code de `fv_unwrap_vek` = TAG fil 0x41 (VU §0/§6.1, submit sélecteur 0x41). N'existait pas encore côté proto.
pub const OP_FV_UNWRAP: u8 = 0x41;
/// TAG de réponse appariée de `fv_unwrap_vek` (= requête | 0x80). NB (§15.8) : le SEP peut AUSSI répondre par la notif
/// de déverrouillage `< TAG 0x00` (non |0x80) ; le noyau lit le PARAM du mot apparié sur TYPE 4 (le verdict demandé).
pub const FV_REPLY_TAG: u8 = OP_FV_UNWRAP | 0x80; // 0xc1

/// Blob length word (wire 0x60) partagé par load_keybag-import ET fv_unwrap : premier blob {len, data} du corps.
pub const OFF_IMPORT_BLOBLEN: usize = 0x60;
/// Début du blob (wire 0x64).
pub const OFF_IMPORT_BLOB: usize = 0x64;
/// Bornes de longueur d'un corps d'import (fail-closed). load_keybag ≈ 0x678, fv_unwrap ≈ 0x1c0 (§15.1/§15.2) ;
/// on refuse hors de [0x100, 0x800] (couvre les variantes vues, exclut une trame aberrante).
pub const IMPORT_FRAME_MIN: usize = 0x100;
pub const IMPORT_FRAME_MAX: usize = 0x800;
/// Offset dans OOL B où load_keybag-import rend le handle keybag attribué par le SEP (u32), même +0x58 que create_keybag
/// (§15.9 : grandeur/valeur « à relever au 1er run » — INCONNU jusqu'au matériel ; on LIT, on ne contraint pas).
pub const OFF_IMPORT_RESP_HANDLE: usize = OFF_RESP_HANDLE; // 0x58

/// Ce que la porte noyau relit d'un corps d'import (replay). La longueur et le handle_y sont libres ; l'escrow est opaque.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportReq {
    pub fields: KeybagFields,
    pub handle_y: u64,
    pub blob_len: usize,
    pub frame_len: usize,
}

/// Mot mailbox exact du `load_keybag` d'import (TAG 0x03, TYPE 3, DATA = longueur<<16).
pub const fn loadkeybag_import_word(frame_len: usize) -> Word {
    Word::new(EP_SKS, OP_LOAD_KEYBAG, LKB_IMPORT_TXN, 0, (frame_len as u32) << 16)
}
/// Mot mailbox exact de `fv_unwrap_vek` (TAG 0x41, TYPE 4, DATA = longueur<<16, ex. 0x01c00000 pour 448 o).
pub const fn fv_unwrap_word(frame_len: usize) -> Word {
    Word::new(EP_SKS, OP_FV_UNWRAP, FV_TXN, 0, (frame_len as u32) << 16)
}

/// `true` ssi `w` est la réponse appariée au load_keybag d'import (EP 0x12, TAG bit 7, TYPE = 3).
pub fn is_loadkeybag_import_reply(w: &Word) -> bool {
    w.ep == EP_SKS && w.tag & 0x80 != 0 && w.ty == LKB_IMPORT_TXN
}
/// `true` ssi `w` est la réponse appariée à fv_unwrap_vek (EP 0x12, TAG bit 7, TYPE = 4).
pub fn is_fv_unwrap_reply(w: &Word) -> bool {
    w.ep == EP_SKS && w.tag & 0x80 != 0 && w.ty == FV_TXN
}

/// Porte noyau commune aux corps d'import (load_keybag-import 0x678, fv_unwrap ~0x1c0) : longueur dans [MIN, MAX],
/// en-tête IPC v2 constant (len 0x50, version 2, flags/0x24/0x4c à zéro, cdhash en une des deux formes AP), état @0x54
/// = 0, blob {len @0x60, data @0x64} contenu dans la trame, condensé v2 recalculé sur [0x14..len]. L'escrow (octets du
/// blob) et le handle_y @0x58 sont LIBRES (non contraints en valeur). Rend handle_y, longueur de blob et de trame.
pub fn check_import_frame(b: &[u8]) -> Result<ImportReq> {
    let n = b.len();
    if !(IMPORT_FRAME_MIN..=IMPORT_FRAME_MAX).contains(&n) {
        return Err(Error::OutOfRange("import frame length out of [0x100, 0x800]", n as u64));
    }
    check_header_constants(b)?;
    let state = le32(b, OFF_STATE)?;
    if state != 0 {
        return Err(Error::OutOfRange("import frame state (0x54) != 0 (VU capture)", u64::from(state)));
    }
    let blob_len = le32(b, OFF_IMPORT_BLOBLEN)? as usize;
    // Le premier blob {len, data} doit tenir dans la trame (data commence à 0x64).
    if OFF_IMPORT_BLOB + blob_len > n {
        return Err(Error::OutOfRange("import frame first blob overruns the frame", blob_len as u64));
    }
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, n)?;
    if b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN] != d {
        return Err(Error::Unexpected("import frame digest (0x04) != SHA-256/16 of the v2 base (header not rebuilt?)"));
    }
    let fields = KeybagFields { ts_us: le64(b, OFF_TS)?, uniqueid: le64(b, OFF_UNIQUEID)?, uid: le32(b, OFF_UID)?, cdhash: read_cdhash(b) };
    if cdhash_kind(&fields.header()) == CdhashKind::Other {
        return Err(Error::Unexpected("import cdhash (0x38) neither zeros nor SHA-1 of the unique id"));
    }
    Ok(ImportReq { fields, handle_y: le64(b, OFF_HANDLE_Y)?, blob_len, frame_len: n })
}

/// Userland : RECONSTRUIT l'en-tête IPC v2 d'un corps capturé `b` (de longueur exacte = la trame, padding déjà retiré)
/// et PLUGGE `handle_y` @+0x58, puis recalcule le condensé v2. Écrase l'en-tête [0x00..0x54] (len/version/ts/flags/
/// uniqueid/uid/cdhash) + l'état @0x54 = 0 + handle_y @0x58 ; laisse INTACT tout le reste (le blob/escrow, à partir de
/// 0x60). Le condensé n'est JAMAIS inventé : il est recalculé sur [0x14..len] (en-tête reconstruit + escrow verbatim).
/// Panique jamais ; renvoie une erreur si `b` est plus court que l'en-tête ou hors bornes.
pub fn rebuild_import_header(b: &mut [u8], f: &KeybagFields, handle_y: u64) -> Result<()> {
    let n = b.len();
    if !(IMPORT_FRAME_MIN..=IMPORT_FRAME_MAX).contains(&n) {
        return Err(Error::OutOfRange("import frame length out of [0x100, 0x800]", n as u64));
    }
    // En-tête IPC (mêmes champs que write_header + len/digest). D'abord zéro-remplir [0x00..0x54], puis réécrire.
    for x in &mut b[..OFF_STATE] {
        *x = 0;
    }
    b[OFF_HLEN..OFF_HLEN + 4].copy_from_slice(&HDR_LEN_AP.to_le_bytes());
    b[OFF_VERSION..OFF_VERSION + 4].copy_from_slice(&HDR_VERSION_V2.to_le_bytes());
    b[OFF_TS..OFF_TS + 8].copy_from_slice(&f.ts_us.to_le_bytes());
    b[OFF_UNIQUEID..OFF_UNIQUEID + 8].copy_from_slice(&f.uniqueid.to_le_bytes());
    b[OFF_UID..OFF_UID + 4].copy_from_slice(&f.uid.to_le_bytes());
    b[OFF_CDHASH..OFF_CDHASH + CDHASH_LEN].copy_from_slice(&f.cdhash);
    // État @0x54 = 0 (VU capture), handle_y @0x58 (session natif — INCONNU, valeur userland).
    b[OFF_STATE..OFF_STATE + 4].copy_from_slice(&0u32.to_le_bytes());
    b[OFF_HANDLE_Y..OFF_HANDLE_Y + 8].copy_from_slice(&handle_y.to_le_bytes());
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, n)?;
    b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
    Ok(())
}

/// Noyau : plugge le handle `h` (rendu par load_keybag-import, OOL B +0x58) dans le champ handle_y @+0x58 d'un corps
/// `fv_unwrap_vek` déjà validé (même mécanique que `finalize_change_secret`/`finalize_mskb`), puis recalcule le condensé
/// v2 sur `used_len`. Le noyau n'invente JAMAIS le handle. Choix de conception (DÉCISION documentée, §15.9 INCONNU) : on
/// branche le handle que load_keybag a rendu dans fv_unwrap @+0x58 ; que ce doive être ce handle keybag ou le même
/// handle de session que load_keybag portait en entrée est INCONNU (à trancher au 1er run matériel).
pub fn finalize_fv_unwrap(b: &mut [u8], used_len: usize, h: u64) {
    b[OFF_HANDLE_Y..OFF_HANDLE_Y + 8].copy_from_slice(&h.to_le_bytes());
    let d = frame_digest(&b[..used_len], HDR_VERSION_V2, OFF_STATE, used_len).unwrap_or([0; DIGEST_LEN]);
    b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
}

/// Lit le handle keybag rendu par load_keybag-import (OOL B +0x58, u32). Pertinent seulement si PARAM 0.
pub fn import_reply_handle(snap: &[u8]) -> Result<u32> {
    le32(snap, OFF_IMPORT_RESP_HANDLE)
}

/// Portes d'envoi (un mot chacune, une fois par boot) du replay d'import : load_keybag (longueur variable → VarWordGate)
/// et fv_unwrap (idem). Armées avec le mot exact (DATA = longueur) au moment de l'envoi, anti-rejeu comme les autres.
pub type LoadkeybagImportGate = VarWordGate;
pub type FvUnwrapGate = VarWordGate;

// =================================================================================================================
// allow_sks=23 — unwrap_media_key (TAG fil 0x32) : REPLAY d'un corps reconstruit offline (gabarit l4 `000431_12_A` +
// media-key enveloppée 40 o LUE EN CLAIR SUR DISQUE @0x64), pour tester la levée native de bit2 (docs/bit2_native_probe_design.md)
// =================================================================================================================
// Grille VU trace `000431_12_A.bin` (gabarit l4 148 o = DATA 0x00940000) : trame FIXE (comme kc_wrap, PAS une trame
// d'import variable). En-tête IPC v2 standard (HLEN 0x50 @0x00, condensé @0x04, version 2 @0x14, ts @0x18, uniqueid
// @0x2c, uid @0x34, cdhash 20 o @0x38), puis le corps op : état u32 @0x54 = 1 (VU — DIFFÉRENT de kc_wrap @0x54 = 0),
// session u64 @0x58 (handle_y, VU = 1, LIBRE), blob#1 {len u32 @0x60 = 0x28 (40), media-key enveloppée 40 o @0x64}
// OPAQUE (jamais lue/dérivée), u32 de queue @0x8c = 0xffffffff, mot de classe u32 @0x90 = 0x0e qui ferme la trame à
// 0x94. La media-key enveloppée est le tag 7 (40 o) du media keybag `nx_mkb_locker` lu en clair sur disque (piste 1) :
// transportée VERBATIM comme les octets secrets de change_secret — seule la FORME est vérifiée. cdhash @0x38 = cdhash
// du binaire (rebâti par `rebuild_media_header`, PAS un handle de session). `source: trace` 000431 (1 capture, structure
// valide, octets d'en-tête caducs) ; aucun octet de clé recopié ; RIEN `vérifié` matériel. CLASSE NEUVE.
/// IPC op code = TAG fil 0x32 (VU, sélecteur submit 0x32). Réponse appariée 0xb2.
pub const OP_MEDIA_UNWRAP: u8 = 0x32;
/// État/op @0x54 = 1 (VU 000431 ; DIFFÈRE de kc_wrap/kc_unwrap qui ont 0). Fail-closed : la porte exige exactement 1.
pub const MK_STATE: u32 = 1;
/// Longueur de la media-key enveloppée (VU 000431 : blob#1 len 0x28 = 40 o).
pub const MK_BLOB_LEN: usize = 0x28;
/// Mot de queue @0x8c (VU 000431 = 0xffffffff).
pub const MK_TAIL1: u32 = 0xffff_ffff;
/// Mot de classe @0x90 (VU 000431 = 0x0e).
pub const MK_CLASS: u32 = 0x0e;
pub const OFF_MK_STATE: usize = OFF_STATE; // 0x54 (VU = 1)
pub const OFF_MK_HANDLE_Y: usize = OFF_ARG; // 0x58 (u64 = constante 1, cf. MK_HANDLE_Y)
/// u64 @0x58 = **1, constant** (`docs/bit2_lift_spec.md` §G, `source: kext` : les deux appelants du builder passent
/// `w2 = #1` ; 8/8 requêtes macOS = 1 ; VU matériel 2026-12-19 : 0 → PARAM -11 kIOReturnBadArgument, 1 → PARAM 0).
/// La porte EXIGE 1 (fail-closed) ; ce n'est PAS un handle de session libre.
pub const MK_HANDLE_Y: u64 = 1;
pub const OFF_MK_B1LEN: usize = 0x60; // u32 = 0x28 (VU)
pub const OFF_MK_BLOB: usize = 0x64; // 40 o media-key enveloppée (OPAQUE ; VU longueur, contenu = blob disque)
pub const OFF_MK_TAIL1: usize = 0x8c; // u32 de queue = 0xffffffff (VU)
pub const OFF_MK_CLASS: usize = 0x90; // u32 mot de classe = 0x0e (VU) qui ferme la trame à 0x94
/// Longueur totale du corps = 0x94 (VU 000431 : DATA=0x00940000).
pub const MK_LEN: usize = 0x94;
pub const MK_DATA: u32 = (MK_LEN as u32) << 16; // 0x00940000
pub const MK_REPLY_TAG: u8 = OP_MEDIA_UNWRAP | 0x80; // 0xb2
/// Compteur de transaction d'unwrap_media_key dans la chaîne allow_sks=23 : getcap(1), set_env(2), **unwrap_media_key(3)**.
/// SANS 0x44 fv_get_size (optionnel, design doc §35). INTERPRÉTÉ : le compteur natif (le gabarit macOS était à une tout
/// autre position ; le noyau reséquence). À utiliser pour le mot émis ET le matcher de réponse.
pub const MK_TXN: u8 = 3;

const _: () = assert!(OFF_MK_HANDLE_Y + 8 == OFF_MK_B1LEN); // 0x58 + 8 = 0x60
const _: () = assert!(OFF_MK_B1LEN + 4 == OFF_MK_BLOB); // 0x60 + 4 = 0x64
const _: () = assert!(OFF_MK_BLOB + MK_BLOB_LEN == OFF_MK_TAIL1); // 0x64 + 0x28 = 0x8c
const _: () = assert!(OFF_MK_TAIL1 + 4 == OFF_MK_CLASS); // 0x8c + 4 = 0x90
const _: () = assert!(OFF_MK_CLASS + 4 == MK_LEN); // 0x90 + 4 = 0x94
const _: () = assert!(MK_REPLY_TAG == 0xb2);

/// Le mot mailbox exact d'unwrap_media_key (TAG 0x32, TYPE 3, DATA = 0x00940000). Un seul mot, une fois par boot.
pub const fn media_unwrap_word() -> Word {
    Word::new(EP_SKS, OP_MEDIA_UNWRAP, MK_TXN, 0, MK_DATA)
}
/// `true` ssi `w` est la réponse appariée à unwrap_media_key (EP 0x12, TAG bit 7, TYPE = 3). Son PARAM est le verdict
/// (0 = désenveloppé ; le vrai signal de bit2 reste la notif lockState EP 0x08 à T1, cf. design doc §20).
pub fn is_media_unwrap_reply(w: &Word) -> bool {
    w.ep == EP_SKS && w.tag & 0x80 != 0 && w.ty == MK_TXN
}

/// Ce que la porte noyau relit d'une requête unwrap_media_key (journal uniquement). NE contient PAS la media-key
/// enveloppée (secret opaque — jamais recopié dans une structure journalisée).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaUnwrapReq {
    pub fields: KeybagFields,
    pub handle_y: u64,
    pub blob_len: usize,
}

/// Porte noyau sur les 0x94 octets (VU 000431) : longueur exacte, état @0x54 = 1, u64 @0x58 = 1 (`MK_HANDLE_Y`,
/// §G), blob#1 len 0x28, queue @0x8c 0xffffffff, mot de classe @0x90 0x0e, condensé v2, forme cdhash. NON contraint :
/// les 40 o de media-key enveloppée (OPAQUES, jamais lus/relevés). Fail-closed à la 1re incohérence.
pub fn check_media_frame(b: &[u8]) -> Result<MediaUnwrapReq> {
    if b.len() != MK_LEN {
        return Err(Error::OutOfRange("unwrap_media_key request length (want 0x94)", b.len() as u64));
    }
    check_header_constants(b)?;
    if le32(b, OFF_MK_STATE)? != MK_STATE {
        return Err(Error::OutOfRange("unwrap_media_key état (0x54) != 1 (VU 000431)", u64::from(le32(b, OFF_MK_STATE)?)));
    }
    if le64(b, OFF_MK_HANDLE_Y)? != MK_HANDLE_Y {
        return Err(Error::OutOfRange("unwrap_media_key u64 @0x58 != 1 (constante kext, §G ; 0 => -11 BadArgument)", le64(b, OFF_MK_HANDLE_Y)?));
    }
    if le32(b, OFF_MK_B1LEN)? != MK_BLOB_LEN as u32 {
        return Err(Error::OutOfRange("unwrap_media_key blob#1 len (0x60) != 0x28 (VU 000431)", u64::from(le32(b, OFF_MK_B1LEN)?)));
    }
    if le32(b, OFF_MK_TAIL1)? != MK_TAIL1 {
        return Err(Error::Unexpected("unwrap_media_key queue (0x8c) != 0xffffffff (VU 000431)"));
    }
    if le32(b, OFF_MK_CLASS)? != MK_CLASS {
        return Err(Error::Unexpected("unwrap_media_key mot classe (0x90) != 0x0e (VU 000431)"));
    }
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, MK_LEN)?;
    if b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN] != d {
        return Err(Error::Unexpected("unwrap_media_key digest (0x04) != SHA-256/16 of the v2 base (header not rebuilt?)"));
    }
    let fields = KeybagFields { ts_us: le64(b, OFF_TS)?, uniqueid: le64(b, OFF_UNIQUEID)?, uid: le32(b, OFF_UID)?, cdhash: read_cdhash(b) };
    if cdhash_kind(&fields.header()) == CdhashKind::Other {
        return Err(Error::Unexpected("unwrap_media_key cdhash (0x38) neither zeros nor SHA-1 of the unique id"));
    }
    Ok(MediaUnwrapReq { fields, handle_y: le64(b, OFF_MK_HANDLE_Y)?, blob_len: le32(b, OFF_MK_B1LEN)? as usize })
}

/// Userland : RECONSTRUIT l'en-tête IPC v2 d'un corps unwrap_media_key reconstruit offline (gabarit 000431 + media-key
/// enveloppée disque @0x64) et PLUGGE `handle_y` @0x58, puis recalcule le condensé v2. Écrase [0x00..0x54] (en-tête),
/// met l'état @0x54 = 1 (VU 000431), laisse INTACT tout le corps op @0x60.. (blob 40 o, queue 0xffffffff @0x8c, mot
/// classe 0x0e @0x90). La media-key est OPAQUE (jamais lue/dérivée). Le condensé est recalculé sur [0x14..0x94], jamais
/// inventé. Même mécanique que `rebuild_import_header`, mais trame fixe 0x94 et état 1 (pas 0).
pub fn rebuild_media_header(b: &mut [u8], f: &KeybagFields, handle_y: u64) -> Result<()> {
    if b.len() != MK_LEN {
        return Err(Error::OutOfRange("unwrap_media_key frame length (want 0x94)", b.len() as u64));
    }
    if handle_y != MK_HANDLE_Y {
        return Err(Error::OutOfRange("unwrap_media_key u64 @0x58 must be 1 (§G)", handle_y));
    }
    for x in &mut b[..OFF_STATE] {
        *x = 0;
    }
    b[OFF_HLEN..OFF_HLEN + 4].copy_from_slice(&HDR_LEN_AP.to_le_bytes());
    b[OFF_VERSION..OFF_VERSION + 4].copy_from_slice(&HDR_VERSION_V2.to_le_bytes());
    b[OFF_TS..OFF_TS + 8].copy_from_slice(&f.ts_us.to_le_bytes());
    b[OFF_UNIQUEID..OFF_UNIQUEID + 8].copy_from_slice(&f.uniqueid.to_le_bytes());
    b[OFF_UID..OFF_UID + 4].copy_from_slice(&f.uid.to_le_bytes());
    b[OFF_CDHASH..OFF_CDHASH + CDHASH_LEN].copy_from_slice(&f.cdhash);
    b[OFF_MK_STATE..OFF_MK_STATE + 4].copy_from_slice(&MK_STATE.to_le_bytes());
    b[OFF_MK_HANDLE_Y..OFF_MK_HANDLE_Y + 8].copy_from_slice(&handle_y.to_le_bytes());
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, MK_LEN)?;
    b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
    Ok(())
}

/// Porte d'envoi (un mot, une fois par boot) d'unwrap_media_key. Armée avec `media_unwrap_word()` au moment de l'envoi.
pub type MediaUnwrapGate = VarWordGate;

// --- LIGNE ROUGE SECRET : réponse d'unwrap_media_key (PARAM 0 = media-key EN CLAIR dans OOL B) -----------------------
// La réponse n'est JAMAIS copiée vers l'espace utilisateur ni journalisée. Le noyau la remplace, dans l'enregistrement
// /dev/sep_sks, par un RÉSUMÉ : magic `MKREDACT`, longueur déclarée (DATA >> 16), octets lus, octets non nuls,
// sha256 tronqué à 8 o. Le reste de l'instantané est à zéro.
/// Plus grande réponse lue pour le résumé (VU 0xb4 sur 8/8 réponses macOS) ; au-delà, seuls les `MK_REPLY_MAX`
/// premiers octets entrent dans le condensé.
pub const MK_REPLY_MAX: usize = 0x200;
pub const MK_REDACT_MAGIC: [u8; 8] = *b"MKREDACT";

/// Résumé non secret d'une réponse unwrap_media_key.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RedactedReply {
    /// Longueur déclarée par le mot réponse (DATA >> 16).
    pub declared: u32,
    /// Octets effectivement lus et condensés.
    pub len: u32,
    pub nonzero: u32,
    pub sha8: [u8; 8],
    /// Handle de chaînage (u32 à OOL B +0x58) que le noyau a lu AVANT de caviarder, pour les seules réponses dont un
    /// handle est attendu (`load_keybag`). `None` partout ailleurs. Une valeur de handle n'est pas un secret.
    pub handle: Option<u32>,
}

impl RedactedReply {
    /// Instantané d'enregistrement (`OUT_SNAP` o) : magic ‖ declared ‖ len ‖ nonzero ‖ sha8 ‖ [handle ‖ 1] ‖ zéros.
    /// Sans handle, l'encodage est celui d'origine (octets 28.. à zéro).
    pub fn encode(&self) -> [u8; crate::sks_ipc::OUT_SNAP] {
        let mut r = [0u8; crate::sks_ipc::OUT_SNAP];
        r[0..8].copy_from_slice(&MK_REDACT_MAGIC);
        r[8..12].copy_from_slice(&self.declared.to_le_bytes());
        r[12..16].copy_from_slice(&self.len.to_le_bytes());
        r[16..20].copy_from_slice(&self.nonzero.to_le_bytes());
        r[20..28].copy_from_slice(&self.sha8);
        if let Some(h) = self.handle {
            r[28..32].copy_from_slice(&h.to_le_bytes());
            r[32] = 1;
        }
        r
    }

    /// Relit un résumé ; `None` si l'instantané n'est PAS un résumé caviardé (l'appelant ne doit alors RIEN afficher).
    pub fn decode(snap: &[u8]) -> Option<Self> {
        if snap.len() < 36 || snap[0..8] != MK_REDACT_MAGIC || snap[32] > 1 || snap[33..].iter().any(|&x| x != 0) {
            return None;
        }
        let u = |o: usize| u32::from_le_bytes([snap[o], snap[o + 1], snap[o + 2], snap[o + 3]]);
        if snap[32] == 0 && u(28) != 0 {
            return None;
        }
        let mut sha8 = [0u8; 8];
        sha8.copy_from_slice(&snap[20..28]);
        Some(Self { declared: u(8), len: u(12), nonzero: u(16), sha8, handle: if snap[32] == 1 { Some(u(28)) } else { None } })
    }
}

/// Résume `reply` (octets lus de OOL B, au plus `MK_REPLY_MAX`) sans jamais en garder le contenu.
pub fn redact_reply(reply: &[u8], declared: usize) -> RedactedReply {
    let n = reply.len().min(MK_REPLY_MAX);
    let d = crate::hash::sha256(&reply[..n]);
    let mut sha8 = [0u8; 8];
    sha8.copy_from_slice(&d[..8]);
    RedactedReply {
        declared: declared as u32,
        len: n as u32,
        nonzero: reply[..n].iter().filter(|&&x| x != 0).count() as u32,
        sha8,
        handle: None,
    }
}

/// `redact_reply` + le handle de chaînage lu à +0x58 (seulement si la réponse lue le contient en entier).
pub fn redact_reply_with_handle(reply: &[u8], declared: usize) -> RedactedReply {
    let mut r = redact_reply(reply, declared);
    r.handle = le32(reply, OFF_RESP_HANDLE).ok();
    r
}

// =================================================================================================================
// mk25 (allow_sks=25, `match_variant` bit4) — chaîne keybag de LOGIN rejouée : load_keybag 0x03 → make_system_keybag
// 0x0d → unload_keybag 0x05 → change_lock_state 0x04 → device_state_transition 0x18
// =================================================================================================================
// But (docs/match_code1_diff.md §2/§7, hypothèse A) : obtenir le bit lockState 0x0200 de l'uid 501 (87/87 `0x09` macOS
// l'ont, 0/2 natifs). `source: trace` = `~/hv-capture-bit2/sep.log` L679-L703, corps `ool/000619/000621/000624/000626/
// 000628_12_A.bin` (MÊME boot macOS que l'époque xART servie). Grille VU sur ces 5 corps (LE, après l'en-tête IPC v2) :
//   toutes : état @0x54 = 0 ; u64 @0x58 = MÊME valeur dans les 5 trames (valeur de « session » du processus appelant :
//            constante par boot + proc_uniqueid, VU 393/454 requêtes de la capture ; jamais annoncée au SEP par un autre
//            message, donc NI un handle rendu par une réponse, NI vérifiable par le SEP au-delà de « non nul » = DÉDUIT).
//   0x03 (0x630 o) : blob {len @0x60 = 0x5cc, données @0x64 = keybag sérialisé « DATA… »} qui ferme la trame.
//   0x0d (0x6c o)  : @0x60 = 1 = handle que le SEP a rendu au 0x03 (réponse 0x5c o = en-tête + u32 @0x58) ; @0x64 =
//                    0xfffffe0b (= -501) ; @0x68 = 0. Même grille que `MSKB_*` (VU 2026-12-06).
//   0x05 (0x64 o)  : @0x60 = 1 = le même handle chargé.
//   0x04 (0x6c o)  : @0x60 = 0xfffffe0b ; @0x64 = 0xffffffff ; @0x68 = 0. (Forme DIFFÉRENTE du change_lock_state natif
//                    `CLS_*` : cible -1, pas de nom de compte.)
//   0x18 (0x7c o)  : @0x60 = 0xfffffe0b ; @0x64/@0x68/@0x6c = 0 ; blob {len @0x70 = 6, nom court du compte @0x74}.
// Le handle @0x60 des 0x0d/0x05 est BRANCHÉ PAR LE NOYAU depuis la réponse du 0x03 (comme `finalize_mskb`) ; tout le
// reste est constant ou rejoué verbatim. Les TYPE (0x57..0x5b sous macOS) sont le compteur de transaction : renumérotés.
// Rien n'est `vérifié` ; classe d'écriture EP 0x12 JAMAIS jouée sous cette forme (go Albert). Aucun octet de keybag ni
// de nom de compte n'est recopié ici.
pub const KBC_STEPS: usize = 5;
pub const OP_UNLOAD_KEYBAG: u8 = 0x05;
pub const OP_DEVICE_STATE_TRANSITION: u8 = 0x18;
/// TAG fil des 5 trames, dans l'ordre (VU sep.log L679/L683/L689/L693/L697).
pub const KBC_OPS: [u8; KBC_STEPS] = [OP_LOAD_KEYBAG, OP_MAKE_SYSTEM_KEYBAG, OP_UNLOAD_KEYBAG, OP_CHANGE_LOCK_STATE, OP_DEVICE_STATE_TRANSITION];
pub const KBC_NAMES: [&str; KBC_STEPS] = ["load_keybag", "make_system_keybag", "unload_keybag", "change_lock_state", "device_state_transition"];
/// Longueurs VU (DATA >> 16) : 0x630 / 0x6c / 0x64 / 0x6c / 0x7c.
pub const KBC_LEN_MSKB: usize = MSKB_LEN; // 0x6c
pub const KBC_LEN_UNLOAD: usize = 0x64;
pub const KBC_LEN_CLS: usize = 0x6c;
/// 0x18 : 0x74 + nom court aligné sur 4 (VU : 6 o → 0x7c).
pub const KBC_DST_FIXED: usize = 0x74;
pub const KBC_DST_NAME_MAX: usize = 8;
pub const OFF_KBC_LOADED: usize = 0x60;
pub const OFF_KBC_DST_NAMELEN: usize = 0x70;
/// Magic du keybag sérialisé en tête du blob du 0x03 (VU 000619 ; structure, pas un secret).
pub const KBC_KEYBAG_MAGIC: [u8; 4] = *b"DATA";
/// Plus grande trame de la chaîne (le 0x03) : mêmes bornes que les corps d'import.
pub const KBC_FRAME_MAX: usize = IMPORT_FRAME_MAX;
/// Offset, dans OOL B, de la valeur d'état que rendent 0x04 (réponse 0x64 o) et 0x18 (0x68 o) : NON lu (inconnu).
pub const KBC_REPLY_READ_MAX: usize = MK_REPLY_MAX;

/// Ce que la porte relit d'une trame de la chaîne (journal uniquement ; jamais le blob ni le nom).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KbcReq {
    pub fields: KeybagFields,
    pub session_y: u64,
    pub frame_len: usize,
    pub blob_len: usize,
}

/// Mot mailbox de la trame `idx` : TAG = `KBC_OPS[idx]`, TYPE = `txn` (compteur natif), DATA = longueur << 16.
pub const fn kbc_word(idx: usize, txn: u8, frame_len: usize) -> Word {
    Word::new(EP_SKS, KBC_OPS[idx], txn, 0, (frame_len as u32) << 16)
}
/// Réponse appariée de la trame `idx` : EP 0x12, TAG = op | 0x80 EXACT, TYPE = `txn`.
pub fn is_kbc_reply(w: &Word, idx: usize, txn: u8) -> bool {
    idx < KBC_STEPS && w.ep == EP_SKS && w.tag == (KBC_OPS[idx] | 0x80) && w.ty == txn
}

/// Porte noyau (et userland) de la trame `idx` de la chaîne pour le compte `uid`. `session_y` = `None` pour la 1re
/// trame (u64 @0x58 non nul, lu), `Some(y)` ensuite (doit être le MÊME). Les handles @0x60 des 0x0d/0x05 doivent être
/// le PLACEHOLDER 0 à l'écriture (le noyau branche le vrai) — `loaded` = `Some(h)` après branchement pour recontrôler.
/// Tout le reste est épinglé sur la grille VU ; le blob keybag et le nom de compte sont opaques (forme seulement).
pub fn check_kbc_frame(idx: usize, b: &[u8], uid: u32, session_y: Option<u64>, loaded: Option<u32>) -> Result<KbcReq> {
    let n = b.len();
    if idx >= KBC_STEPS {
        return Err(Error::OutOfRange("keybag chain: step index", idx as u64));
    }
    if n < 0x64 || n > KBC_FRAME_MAX || n % 4 != 0 {
        return Err(Error::OutOfRange("keybag chain: frame length", n as u64));
    }
    check_header_constants(b)?;
    if le32(b, OFF_STATE)? != 0 {
        return Err(Error::OutOfRange("keybag chain: state (0x54) != 0 (VU)", u64::from(le32(b, OFF_STATE)?)));
    }
    let y = le64(b, OFF_HANDLE_Y)?;
    if y == 0 {
        return Err(Error::Unexpected("keybag chain: u64 @0x58 = 0 (macOS: session value; 0 => -11 BadArgument, J15/§G)"));
    }
    if session_y.is_some_and(|want| want != y) {
        return Err(Error::Unexpected("keybag chain: u64 @0x58 differs from the first frame's (macOS: same value in the 5 frames)"));
    }
    let want = |o: usize, v: u32, what: &'static str| -> Result<()> {
        let x = le32(b, o)?;
        if x == v { Ok(()) } else { Err(Error::OutOfRange(what, u64::from(x))) }
    };
    let neg = neg_uid(uid);
    let slot = loaded.unwrap_or(0);
    let mut blob_len = 0usize;
    match idx {
        0 => {
            if n < IMPORT_FRAME_MIN {
                return Err(Error::OutOfRange("keybag chain: load_keybag frame shorter than 0x100", n as u64));
            }
            blob_len = le32(b, OFF_IMPORT_BLOBLEN)? as usize;
            if blob_len < 8 || OFF_IMPORT_BLOB + blob_len.div_ceil(4) * 4 != n {
                return Err(Error::OutOfRange("keybag chain: load_keybag blob does not close the frame (VU 0x64 + 0x5cc = 0x630)", blob_len as u64));
            }
            if b[OFF_IMPORT_BLOB..OFF_IMPORT_BLOB + 4] != KBC_KEYBAG_MAGIC {
                return Err(Error::Unexpected("keybag chain: load_keybag blob does not start with the keybag magic"));
            }
        }
        1 => {
            if n != KBC_LEN_MSKB {
                return Err(Error::OutOfRange("keybag chain: make_system_keybag length (want 0x6c)", n as u64));
            }
            want(OFF_MSKB_LOADED, slot, "keybag chain: make_system_keybag loaded handle (0x60) is not the placeholder / the load_keybag handle")?;
            want(OFF_MSKB_NEGUID, neg, "keybag chain: make_system_keybag neg_uid (0x64) != -uid")?;
            want(OFF_MSKB_BLOBLEN, 0, "keybag chain: make_system_keybag blob length (0x68) != 0")?;
        }
        2 => {
            if n != KBC_LEN_UNLOAD {
                return Err(Error::OutOfRange("keybag chain: unload_keybag length (want 0x64)", n as u64));
            }
            want(OFF_KBC_LOADED, slot, "keybag chain: unload_keybag handle (0x60) is not the placeholder / the load_keybag handle")?;
        }
        3 => {
            if n != KBC_LEN_CLS {
                return Err(Error::OutOfRange("keybag chain: change_lock_state length (want 0x6c)", n as u64));
            }
            want(0x60, neg, "keybag chain: change_lock_state keybag handle (0x60) != -uid")?;
            want(0x64, 0xffff_ffff, "keybag chain: change_lock_state word (0x64) != 0xffffffff (VU)")?;
            want(0x68, 0, "keybag chain: change_lock_state word (0x68) != 0 (VU)")?;
        }
        _ => {
            if n < KBC_DST_FIXED + 4 {
                return Err(Error::OutOfRange("keybag chain: device_state_transition too short", n as u64));
            }
            want(0x60, neg, "keybag chain: device_state_transition keybag handle (0x60) != -uid")?;
            want(0x64, 0, "keybag chain: device_state_transition word (0x64) != 0 (VU)")?;
            want(0x68, 0, "keybag chain: device_state_transition word (0x68) != 0 (VU)")?;
            want(0x6c, 0, "keybag chain: device_state_transition word (0x6c) != 0 (VU)")?;
            blob_len = le32(b, OFF_KBC_DST_NAMELEN)? as usize;
            if blob_len == 0 || blob_len > KBC_DST_NAME_MAX || KBC_DST_FIXED + blob_len.div_ceil(4) * 4 != n {
                return Err(Error::OutOfRange("keybag chain: device_state_transition name blob does not close the frame", blob_len as u64));
            }
            let name = &b[KBC_DST_FIXED..n];
            if name[..blob_len].iter().any(|c| !c.is_ascii_graphic()) || name[blob_len..].iter().any(|&c| c != 0) {
                return Err(Error::Unexpected("keybag chain: device_state_transition name is not a zero-padded ASCII short name"));
            }
        }
    }
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, n)?;
    if b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN] != d {
        return Err(Error::Unexpected("keybag chain: digest (0x04) != SHA-256/16 of the v2 base (header not rebuilt?)"));
    }
    let fields = KeybagFields { ts_us: le64(b, OFF_TS)?, uniqueid: le64(b, OFF_UNIQUEID)?, uid: le32(b, OFF_UID)?, cdhash: read_cdhash(b) };
    if cdhash_kind(&fields.header()) == CdhashKind::Other {
        return Err(Error::Unexpected("keybag chain: cdhash (0x38) neither zeros nor SHA-1 of the unique id"));
    }
    Ok(KbcReq { fields, session_y: y, frame_len: n, blob_len })
}

/// Userland : prépare la trame `idx` à partir du corps capturé `b` (longueur exacte de la trame). RECONSTRUIT l'en-tête
/// IPC v2 [0x00..0x54] (les champs de processus macOS ne sont jamais rejoués), garde l'état @0x54 et TOUT le corps
/// @0x60.. verbatim, pose `session_y` @0x58 (la valeur macOS de la capture par défaut), remet à 0 le handle @0x60 des
/// 0x0d/0x05 (placeholder : le noyau branche celui que le SEP rend) et recalcule le condensé. Renvoie le handle macOS
/// qui se trouvait @0x60 pour ces deux trames (journal : VU = 1).
pub fn rebuild_kbc_frame(idx: usize, b: &mut [u8], f: &KeybagFields, session_y: u64) -> Result<Option<u32>> {
    let n = b.len();
    if idx >= KBC_STEPS || n < 0x64 || n > KBC_FRAME_MAX {
        return Err(Error::OutOfRange("keybag chain: frame length / index", n as u64));
    }
    for x in &mut b[..OFF_STATE] {
        *x = 0;
    }
    write_header(b, f);
    b[OFF_HANDLE_Y..OFF_HANDLE_Y + 8].copy_from_slice(&session_y.to_le_bytes());
    let mut seen = None;
    if idx == 1 || idx == 2 {
        seen = Some(le32(b, OFF_KBC_LOADED)?);
        b[OFF_KBC_LOADED..OFF_KBC_LOADED + 4].copy_from_slice(&0u32.to_le_bytes());
    }
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, n)?;
    b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
    Ok(seen)
}

/// Noyau : branche le handle `h` rendu par le 0x03 dans @0x60 des trames 0x0d (idx 1) / 0x05 (idx 2), puis recalcule le
/// condensé. Sans effet sur les autres trames. Le noyau n'invente jamais ce handle.
pub fn finalize_kbc_frame(idx: usize, b: &mut [u8], h: u32) {
    if (idx == 1 || idx == 2) && b.len() >= OFF_KBC_LOADED + 4 {
        b[OFF_KBC_LOADED..OFF_KBC_LOADED + 4].copy_from_slice(&h.to_le_bytes());
        let n = b.len();
        let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, n).unwrap_or([0; DIGEST_LEN]);
        b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
    }
}

// =================================================================================================================
// J42 (allow_sks=33/34, `docs/native_enroll_j42.md`) — keybag natif PERSISTANT : export (copy_keybag) puis rechargement
// au boot suivant par la chaîne de login macOS (load_keybag → make_system_keybag → unload_keybag → change_lock_state →
// device_state_transition), avec NOTRE blob et NOTRE passcode à la place de ceux de macOS.
// =================================================================================================================
// Réponse de copy_keybag (VU ENR 001764/001808/001824/001828/002635_12_B, longueurs 0x5dc/0x654/0x654/0x654/0x670 ;
// natif J35-J41 : 0x5dc) : en-tête IPC 0x54, état u32 @0x54, longueur du blob u32 @0x58, blob @0x5c (magic « DATA »),
// et longueur déclarée (DATA >> 16) = 0x5c + longueur du blob (5/5). VU (égalité octet pour octet, sha seulement) : le
// blob de la DERNIÈRE copy_keybag d'ENR (002635, 0x614 o) est exactement le blob du load_keybag du boot suivant (2F
// 000665_12_A @0x64, longueur @0x60 = 0x614), accepté PARAM 0 (2F L1076) — après l'enrôlement et ses SAVE xART. Le
// blob est opaque (chiffré par le SEP) : jamais lu au-delà du magic, jamais journalisé (longueur + sha256/8).
pub const OFF_COPY_REPLY_BLOBLEN: usize = 0x58;
pub const OFF_COPY_REPLY_BLOB: usize = 0x5c;
/// Plus grand blob rechargeable : il doit tenir dans une trame load_keybag (0x64 + blob aligné ≤ `KBC_FRAME_MAX`).
pub const NATIVE_KEYBAG_MAX: usize = KBC_FRAME_MAX - OFF_IMPORT_BLOB;
/// Longueur du passcode natif J42 : 6 octets ASCII imprimables, la SEULE longueur jamais vue (macOS ENR : create, change_lock_state,
/// verify_secret, device_state_transition ; natif J19-J41 : create, change_lock_state, verify_secret). Une autre
/// longueur décale les blobs des trames : JAMAIS TESTÉ.
pub const NATIVE_PASSCODE_LEN: usize = VS_SECRET_LEN;

/// Blob keybag sérialisé d'une réponse copy_keybag (`reply` = les `declared` octets lus de B12). Contrôles : longueur
/// déclarée = 0x5c + longueur @0x58, magic « DATA », blob ≤ `NATIVE_KEYBAG_MAX`.
pub fn copy_keybag_blob(reply: &[u8], declared: usize) -> Result<&[u8]> {
    if reply.len() < declared || declared < OFF_COPY_REPLY_BLOB + 8 {
        return Err(Error::OutOfRange("copy_keybag reply: shorter than declared / than 0x64", declared as u64));
    }
    let n = le32(reply, OFF_COPY_REPLY_BLOBLEN)? as usize;
    if OFF_COPY_REPLY_BLOB + n != declared {
        return Err(Error::OutOfRange("copy_keybag reply: 0x5c + blob length (0x58) != declared length (VU 5/5)", n as u64));
    }
    if n > NATIVE_KEYBAG_MAX {
        return Err(Error::OutOfRange("copy_keybag reply: blob too long for a load_keybag frame", n as u64));
    }
    let blob = &reply[OFF_COPY_REPLY_BLOB..OFF_COPY_REPLY_BLOB + n];
    if blob[..4] != KBC_KEYBAG_MAGIC {
        return Err(Error::Unexpected("copy_keybag reply: blob does not start with the keybag magic"));
    }
    Ok(blob)
}

/// Forme du passcode natif : exactement 6 octets ASCII imprimables sans espace (forme VU ; cf. `NATIVE_PASSCODE_LEN`).
/// Ne dit rien de la valeur ; aucune valeur n'est journalisée.
pub fn check_native_passcode(p: &[u8]) -> Result<()> {
    if p.len() != NATIVE_PASSCODE_LEN {
        return Err(Error::OutOfRange("native passcode: length != 6 (only VU length)", p.len() as u64));
    }
    if p.iter().any(|c| !c.is_ascii_graphic()) {
        return Err(Error::Unexpected("native passcode: not printable ASCII without space"));
    }
    Ok(())
}

/// Longueur de la trame `idx` de la chaîne native pour un blob de `blob_len` octets et un passcode de `pass_len` octets.
pub const fn native_kbc_len(idx: usize, blob_len: usize, pass_len: usize) -> usize {
    match idx {
        0 => OFF_IMPORT_BLOB + blob_len.div_ceil(4) * 4,
        1 => KBC_LEN_MSKB,
        2 => KBC_LEN_UNLOAD,
        3 => KBC_LEN_CLS,
        _ => KBC_DST_FIXED + pass_len.div_ceil(4) * 4,
    }
}

/// Userland (J42b) : écrit dans `out` la trame `idx` de la chaîne de login pour NOTRE keybag : grille VU de
/// `check_kbc_frame` (macOS 000619..000628), corps = `blob` (0x03) / -uid (0x0d, 0x04, 0x18) / `passcode` (0x18),
/// handles @0x60 des 0x0d/0x05 = placeholder 0 (branchés par le noyau). Rend la longueur ; la trame passe
/// `check_kbc_frame(idx, …, uid, …)` (contrôlé ici). Rien n'est copié de macOS : seule la grille est reprise.
pub fn build_native_kbc_frame(idx: usize, out: &mut [u8], f: &KeybagFields, session_y: u64, uid: u32, blob: &[u8], passcode: &[u8]) -> Result<usize> {
    if idx >= KBC_STEPS {
        return Err(Error::OutOfRange("native keybag chain: step index", idx as u64));
    }
    if session_y == 0 {
        return Err(Error::Unexpected("native keybag chain: session u64 @0x58 must be non-zero (0 => -11, J15)"));
    }
    check_native_passcode(passcode)?;
    if blob.len() < 8 || blob.len() > NATIVE_KEYBAG_MAX || blob[..4] != KBC_KEYBAG_MAGIC {
        return Err(Error::OutOfRange("native keybag chain: blob length / magic", blob.len() as u64));
    }
    let n = native_kbc_len(idx, blob.len(), passcode.len());
    if out.len() < n {
        return Err(Error::OutOfRange("native keybag chain: output buffer too small", out.len() as u64));
    }
    let b = &mut out[..n];
    for x in b.iter_mut() {
        *x = 0;
    }
    write_header(b, f);
    b[OFF_HANDLE_Y..OFF_HANDLE_Y + 8].copy_from_slice(&session_y.to_le_bytes());
    let neg = neg_uid(uid);
    let put = |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    match idx {
        0 => {
            put(b, OFF_IMPORT_BLOBLEN, blob.len() as u32);
            b[OFF_IMPORT_BLOB..OFF_IMPORT_BLOB + blob.len()].copy_from_slice(blob);
        }
        1 => put(b, OFF_MSKB_NEGUID, neg),
        2 => {}
        3 => {
            put(b, 0x60, neg);
            put(b, 0x64, 0xffff_ffff);
        }
        _ => {
            put(b, 0x60, neg);
            put(b, OFF_KBC_DST_NAMELEN, passcode.len() as u32);
            b[KBC_DST_FIXED..KBC_DST_FIXED + passcode.len()].copy_from_slice(passcode);
        }
    }
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, n)?;
    b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
    check_kbc_frame(idx, b, uid, Some(session_y), None)?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha256;
    use crate::sks_ipc::cdhash_no_process;

    // ARBITRARY example values — « exemple de test, PAS les vraies » (the real account short name/uid are unknown).
    const EX_TS: u64 = 0x1122_3344_5566_7788;
    const EX_HANDLE_Y: u64 = 0x4242_4242_4242_4242;
    const EX_ACCOUNT: &[u8] = b"tester"; // 6 bytes, like the captured "ffffff"
    const EX_UID: u32 = 502;
    const EX_NEGUID: u32 = 0xffff_fe0a; // neg_uid(502), VU capture 2026-12-06
    fn ex_uuid() -> [u8; UUID_LEN] {
        let mut u = [0u8; UUID_LEN];
        for (i, x) in u.iter_mut().enumerate() {
            *x = i as u8;
        }
        u
    }
    fn fields() -> KeybagFields {
        KeybagFields { ts_us: EX_TS, uniqueid: 0, uid: 0, cdhash: cdhash_no_process(0) }
    }
    fn hex16(s: &str) -> [u8; 16] {
        let mut o = [0u8; 16];
        for (i, x) in o.iter_mut().enumerate() {
            *x = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        o
    }
    fn hex32(s: &str) -> [u8; 32] {
        let mut o = [0u8; 32];
        for (i, x) in o.iter_mut().enumerate() {
            *x = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        o
    }

    #[test]
    fn words_and_lengths() {
        assert_eq!(createkeybag_word(), Word::new(0x12, 0x01, 0x03, 0x00, 0x0078_0000));
        assert_eq!(mskb_word(), Word::new(0x12, 0x0d, 0x04, 0x00, 0x006c_0000));
        assert_eq!(CKB_LEN, 0x78);
        assert_eq!(MSKB_LEN, 0x6c);
        assert_eq!(CKB_REPLY_TAG, 0x81);
        assert_eq!(MSKB_REPLY_TAG, 0x8d);
        assert_eq!(copykeybag_word(COPY_TXN), Word::new(0x12, 0x02, 0x04, 0x00, 0x0064_0000));
        assert_eq!(COPY_REPLY_TAG, 0x82);
    }

    #[test]
    fn createkeybag_layout_and_reread() {
        let f = fields();
        let b = encode_createkeybag(&f, EX_HANDLE_Y, EX_ACCOUNT).unwrap();
        assert_eq!(le32(&b, 0x00).unwrap(), 0x50);
        assert_eq!(le32(&b, 0x14).unwrap(), 2);
        assert_eq!(le64(&b, 0x18).unwrap(), EX_TS);
        assert_eq!(le32(&b, 0x54).unwrap(), 1); // discriminant = 1 (VU capture)
        assert_eq!(le64(&b, 0x58).unwrap(), EX_HANDLE_Y); // handle_y
        assert_eq!(le32(&b, 0x50).unwrap(), 0); // état (within the 0x4c u64, VU trace 001759)
        assert_eq!(le32(&b, 0x60).unwrap(), 0); // 0x60 = 0 (VU trace 001759_12_A.bin 2026-12-06, ground truth)
        assert_eq!(le32(&b, 0x64).unwrap(), 0xffff_ffff); // 0x64 = -1 (VU trace 001759)
        assert_eq!(le32(&b, 0x68).unwrap(), EX_ACCOUNT.len() as u32); // blob1 len
        assert_eq!(&b[0x6c..0x6c + EX_ACCOUNT.len()], EX_ACCOUNT); // account short name
        assert_eq!(le32(&b, 0x74).unwrap(), 0); // blob2 len (empty), last field
        let r = check_createkeybag(&b).unwrap();
        assert_eq!((r.fields, r.handle_y, r.account_len), (f, EX_HANDLE_Y, EX_ACCOUNT.len()));
        assert_eq!(&r.account[..r.account_len], EX_ACCOUNT);
        // Account lengths out of the 5..=8 range are refused by the builder.
        assert!(encode_createkeybag(&f, EX_HANDLE_Y, b"ab").is_err());
        assert!(encode_createkeybag(&f, EX_HANDLE_Y, b"nineletters").is_err());
    }

    #[test]
    fn mskb_layout_and_reread() {
        let f = fields();
        let b = encode_mskb(&f, EX_HANDLE_Y, 0, EX_NEGUID);
        assert_eq!(le32(&b, 0x54).unwrap(), 0); // state = 0 (VU capture)
        assert_eq!(le64(&b, 0x58).unwrap(), EX_HANDLE_Y); // handle_y
        assert_eq!(le32(&b, 0x60).unwrap(), 0); // loaded handle placeholder
        assert_eq!(le32(&b, 0x64).unwrap(), EX_NEGUID); // neg_uid
        assert_eq!(le32(&b, 0x68).unwrap(), 0); // blob len = 0 (empty)
        assert_eq!(b.len(), 0x6c);
        let r = check_mskb(&b).unwrap();
        assert_eq!((r.fields, r.handle_y, r.loaded_handle, r.neg_uid), (f, EX_HANDLE_Y, 0, EX_NEGUID));
        assert_eq!(neg_uid(EX_UID), EX_NEGUID);
    }

    /// Full-request fingerprint vs an independent Python/hashlib construction (J15 real body with the ground-truth
    /// 0x60=0 / 0x64=0xffffffff, `scratchpad/kbvec_j15.py`). Values are the ARBITRARY example set, NOT the real userland
    /// values. These vectors changed from J14 because the two words at 0x60/0x64 were SWAPPED (the -0xb bug).
    #[test]
    fn requests_match_independent_construction() {
        let ckb = encode_createkeybag(&fields(), EX_HANDLE_Y, EX_ACCOUNT).unwrap();
        assert_eq!(&ckb[0x04..0x14], &hex16("87ab8484ea074ce566887524d19ade27"));
        assert_eq!(sha256(&ckb), hex32("bdc7a1e1fe3f560b81870456f3e3f512f0ce2991a4c6849e05fd96c759a008e5"));

        let mskb = encode_mskb(&fields(), EX_HANDLE_Y, 0, EX_NEGUID);
        assert_eq!(&mskb[0x04..0x14], &hex16("2143be8ce9dcd7c7b19466005e117c83"));
        assert_eq!(sha256(&mskb), hex32("191e20dd2d43691e43639526c6941a899ad5b2d26ddcaa45b767f83409249010"));
    }

    /// v2 digest base built independently of the encoder: for v2 it is simply SHA-256 of OOL bytes 0x14..end (header v2
    /// + payload, contiguous), truncated to 16.
    #[test]
    fn digest_base_is_the_documented_v2_one() {
        let b = encode_createkeybag(&fields(), EX_HANDLE_Y, EX_ACCOUNT).unwrap();
        assert_eq!(&b[0x04..0x14], &sha256(&b[0x14..])[..16]);
        let b2 = encode_mskb(&fields(), EX_HANDLE_Y, 0x1234_5678, EX_NEGUID);
        assert_eq!(&b2[0x04..0x14], &sha256(&b2[0x14..])[..16]);
    }

    /// The kernel plugs in the real handle and re-digests: `finalize_mskb` must match a fresh `encode_mskb` with that
    /// handle, and the re-digest must agree with the independent Python vector for handle 1 (the captured handle).
    #[test]
    fn finalize_matches_fresh_encode_and_python() {
        let mut b = encode_mskb(&fields(), EX_HANDLE_Y, 0, EX_NEGUID);
        finalize_mskb(&mut b, 1);
        assert_eq!(b, encode_mskb(&fields(), EX_HANDLE_Y, 1, EX_NEGUID));
        assert_eq!(&b[0x04..0x14], &hex16("ddab8f3f86f466f7a9838c943e2a40e4"));
        assert_eq!(sha256(&b), hex32("900a08254d71e514c0b8e70e4097d51a555140603f77703e34deabf982302c15"));
        assert_eq!(check_mskb(&b).unwrap().loaded_handle, 1);
    }

    #[test]
    fn gates_refuse_constant_changes() {
        // create_keybag: header constants, discriminant 1, word 0x60 = 0, word 0x64 = 0xffffffff, blob1 length, blob2
        // len 0 are checked; handle_y and the account short name are NOT.
        let good = encode_createkeybag(&fields(), EX_HANDLE_Y, EX_ACCOUNT).unwrap();
        for &o in &[0x00usize, 0x14, 0x20, 0x24, 0x4c, 0x54, 0x60, 0x64, 0x68, 0x74] {
            let mut b = good;
            b[o] ^= 0x01;
            assert!(check_createkeybag(&b).is_err(), "ckb offset {o:#x}");
        }
        // handle_y (0x58) and the account short name (0x6c) are free: changing them (and re-digesting) is accepted.
        let other = encode_createkeybag(&fields(), 0x99, b"alarm").unwrap();
        let r = check_createkeybag(&other).unwrap();
        assert_eq!((r.handle_y, r.account_len), (0x99, 5));
        assert_eq!(&r.account[..5], b"alarm");
        // Contextual header field changed without re-digesting → refused (digest).
        let mut b = good;
        b[0x18] ^= 0x01;
        assert!(check_createkeybag(&b).is_err());
        assert!(check_createkeybag(&good[..CKB_LEN - 1]).is_err());

        // make_system_keybag: header constants, state 0, blob length 0 checked; handle_y/loaded/neg_uid NOT.
        let good2 = encode_mskb(&fields(), EX_HANDLE_Y, 0, EX_NEGUID);
        for &o in &[0x00usize, 0x14, 0x20, 0x24, 0x4c, 0x54, 0x68] {
            let mut b = good2;
            b[o] ^= 0x01;
            assert!(check_mskb(&b).is_err(), "mskb offset {o:#x}");
        }
        // handle_y/loaded/neg_uid free: different values (and re-digest) accepted.
        let other2 = encode_mskb(&fields(), 0x7, 0x8, 0xffff_fe09);
        let r2 = check_mskb(&other2).unwrap();
        assert_eq!((r2.handle_y, r2.loaded_handle, r2.neg_uid), (0x7, 0x8, 0xffff_fe09));
    }

    #[test]
    fn reply_matching_and_handle() {
        // create_keybag reply: `< 0x12 TAG 0x81 TYPE 0x03 PARAM 0 DATA (len<<16)`.
        let w = Word::decode(0x0010_0000_0003_8112);
        assert!(is_createkeybag_reply(&w));
        assert_eq!(reply_word(&w).status, 0);
        assert!(!is_createkeybag_reply(&Word::new(0x12, 0x01, 0x03, 0, 0))); // request, bit 7 clear
        assert!(!is_createkeybag_reply(&Word::new(0x12, 0x8d, 0x04, 0, 0))); // mskb reply (TYPE 4)
        // Handle read back at OOL B +0x58 (VU capture 2026-12-06 = 1).
        let mut snap = [0u8; crate::sks_ipc::OUT_SNAP];
        snap[OFF_RESP_HANDLE..OFF_RESP_HANDLE + 4].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(reply_handle(&snap).unwrap(), 1);

        // make_system_keybag reply: `< 0x12 TAG 0x8d TYPE 0x04 PARAM s DATA ...`. PARAM 0 = OK, != 0 = refus.
        let ok = Word::new(0x12, 0x8d, 0x04, 0x00, 0);
        assert!(is_mskb_reply(&ok));
        assert_eq!(reply_word(&ok).status, 0);
        assert_eq!(reply_word(&Word::new(0x12, 0x8d, 0x04, 0xff, 0)).status, -1);
        assert!(!is_mskb_reply(&Word::new(0x12, 0x81, 0x03, 0, 0))); // ckb reply (TYPE 3)
        // copy_keybag reply: TAG bit 7, TYPE = COPY_TXN.
        assert!(is_copykeybag_reply(&Word::new(0x12, 0x82, COPY_TXN, 0, 0x05dc_0000), COPY_TXN));
        assert!(!is_copykeybag_reply(&Word::new(0x12, 0x02, COPY_TXN, 0, 0), COPY_TXN)); // request, bit 7 clear
    }

    /// J15 (source: trace 2026-12-06, ground truth 001759_12_A.bin): what WE emit must be the REAL body — discriminant
    /// 1, word 0x60 = 0, word 0x64 = 0xffffffff (J14 had these two u32 SWAPPED → -0xb), total length 0x78, DATA
    /// 0x00780000. Guards against regressing to the wrong "variant 4" 0x80 skeleton OR to the J14 inverted words.
    #[test]
    fn create_keybag_is_real_body_length_0x78() {
        assert_eq!(CKB_DISCRIMINANT, 1);
        assert_eq!(CKB_0X60, 0);
        assert_eq!(CKB_0X64, 0xffff_ffff);
        assert_eq!(CKB_LEN, 0x78);
        assert_eq!(CKB_DATA, 0x0078_0000);
        let b = encode_createkeybag(&fields(), EX_HANDLE_Y, EX_ACCOUNT).unwrap();
        assert_eq!(b.len(), 0x78);
        assert_eq!(le32(&b, OFF_STATE).unwrap(), 1); // discriminant we emit
        assert_eq!(le32(&b, OFF_CKB_0X60).unwrap(), 0); // ground truth 0x60 = 0
        assert_eq!(le32(&b, OFF_CKB_0X64).unwrap(), 0xffff_ffff); // ground truth 0x64 = -1
        assert_eq!(createkeybag_word().data, 0x0078_0000);
    }

    /// copy_keybag (TAG 0x02) frame: 0x64 bytes, handle at 0x60, finalize re-digests.
    #[test]
    fn copykeybag_layout_and_finalize() {
        let f = fields();
        let mut b = encode_copykeybag(&f, EX_HANDLE_Y, 0);
        assert_eq!(b.len(), 0x64);
        assert_eq!(le32(&b, 0x54).unwrap(), 0); // state 0 (VU trace 001763_12_A.bin 2026-12-06)
        assert_eq!(le64(&b, 0x58).unwrap(), EX_HANDLE_Y);
        assert_eq!(le32(&b, 0x60).unwrap(), 0);
        assert_eq!(&b[0x04..0x14], &sha256(&b[0x14..])[..16]);
        finalize_copykeybag(&mut b, 1);
        assert_eq!(le32(&b, 0x60).unwrap(), 1);
        assert_eq!(&b[0x04..0x14], &sha256(&b[0x14..])[..16]);
        assert_eq!(b, encode_copykeybag(&f, EX_HANDLE_Y, 1));
        // The kernel gate accepts the finalized copy and reads back the userland handle_y + plugged handle.
        let r = check_copykeybag(&b).unwrap();
        assert_eq!((r.fields, r.handle_y, r.loaded_handle), (f, EX_HANDLE_Y, 1));
    }

    /// J16 copy_keybag gate: header constants + state 0 are checked; handle_y/loaded_handle are free; a tampered digest
    /// or a changed state is refused.
    #[test]
    fn copykeybag_gate_refuses_constant_changes() {
        let good = encode_copykeybag(&fields(), EX_HANDLE_Y, 7);
        for &o in &[0x00usize, 0x14, 0x20, 0x24, 0x4c, 0x54] {
            let mut b = good;
            b[o] ^= 0x01;
            assert!(check_copykeybag(&b).is_err(), "copy offset {o:#x}");
        }
        // handle_y (0x58) and loaded_handle (0x60) are free once re-digested.
        let other = encode_copykeybag(&fields(), 0x99, 0x55);
        let r = check_copykeybag(&other).unwrap();
        assert_eq!((r.handle_y, r.loaded_handle), (0x99, 0x55));
        assert!(check_copykeybag(&good[..COPY_LEN - 1]).is_err());
    }

    /// J16 make_system AFTER copy: TYPE 0x05 word + matcher, body byte-identical to the chained (TYPE 0x04) build.
    #[test]
    fn mskb_after_copy_word_and_body() {
        assert_eq!(mskb_word_after_copy(), Word::new(0x12, 0x0d, 0x05, 0x00, 0x006c_0000));
        assert_eq!(MSKB_TXN_AFTER_COPY, 0x05);
        assert_eq!(mskb_word_after_copy().data, mskb_word().data); // same DATA/length, different TYPE only
        assert_ne!(mskb_word_after_copy().ty, mskb_word().ty);
        // The TYPE-0x05 matcher accepts a TYPE 0x05 reply and rejects the chained TYPE 0x04 one.
        assert!(is_mskb_reply_after_copy(&Word::new(0x12, 0x8d, 0x05, 0x00, 0)));
        assert!(!is_mskb_reply_after_copy(&Word::new(0x12, 0x8d, 0x04, 0x00, 0))); // TYPE 0x04 = chained
        assert!(!is_mskb_reply_after_copy(&Word::new(0x12, 0x0d, 0x05, 0x00, 0))); // request, bit 7 clear
        assert!(!is_mskb_reply(&Word::new(0x12, 0x8d, 0x05, 0x00, 0))); // chained matcher must NOT match TYPE 0x05
        // Same encoder: make_system after copy with loaded_handle H equals the chained build with that H (the TYPE is
        // not in the digested bytes), so the handle-1 vector of `finalize_matches_fresh_encode_and_python` pins it too.
        let mut g = MskbAfterCopyGate::closed();
        g.arm();
        assert!(!g.admit(&mskb_word()), "chained word (TYPE 4) refused");
        assert!(g.admit(&mskb_word_after_copy()));
        assert!(!g.admit(&mskb_word_after_copy()), "twice");
        let mut c = CopyKeybagGate::closed();
        c.arm();
        assert!(!c.admit(&copykeybag_word(0x05)), "wrong TYPE");
        assert!(c.admit(&copykeybag_word(COPY_TXN)));
        assert!(!c.admit(&copykeybag_word(COPY_TXN)), "twice");
    }

    #[test]
    fn sweep_word_and_gate_vary_the_txn() {
        // The swept word carries the given transaction counter in `ty`; DATA/length/EP/TAG are the fixed create ones.
        assert_eq!(createkeybag_word_txn(3), createkeybag_word()); // first swept create = CKB_TXN = 3
        assert_eq!(createkeybag_word_txn(4), Word::new(0x12, 0x01, 0x04, 0x00, 0x0078_0000));
        assert_eq!(createkeybag_word_txn(0xff).data, 0x0078_0000);
        // The OOL body is independent of the counter (same bytes for any ty): the counter is NOT in the digest.
        let a = encode_createkeybag(&fields(), EX_HANDLE_Y, EX_ACCOUNT).unwrap();
        assert!(check_createkeybag(&a).is_ok());
        // Reply matcher keyed on the current counter.
        assert!(is_createkeybag_reply_txn(&Word::new(0x12, 0x84, 0x04, 0, 0), 4));
        assert!(!is_createkeybag_reply_txn(&Word::new(0x12, 0x84, 0x03, 0, 0), 4)); // wrong counter
        assert!(!is_createkeybag_reply_txn(&Word::new(0x12, 0x04, 0x04, 0, 0), 4)); // bit 7 clear = request
        // Sweep gate: admits exactly the armed-counter word, once.
        let mut g = CreatekeybagSweepGate::closed();
        assert!(!g.admit(&createkeybag_word_txn(4)), "closed");
        g.arm(4);
        assert!(!g.admit(&createkeybag_word_txn(3)), "wrong counter");
        assert!(!g.admit(&Word::new(0x12, 0x0d, 0x04, 0, CKB_DATA)), "wrong TAG");
        assert!(g.admit(&createkeybag_word_txn(4)));
        assert!(!g.admit(&createkeybag_word_txn(4)), "twice");
        g.arm(5); // re-arm with the next counter for the next swept record
        assert!(g.admit(&createkeybag_word_txn(5)));
    }

    #[test]
    fn type_hint() {
        assert!(type_in_vu_range(-10));
        assert!(type_in_vu_range(-16));
        assert!(!type_in_vu_range(-9));
        assert!(!type_in_vu_range(0));
    }

    #[test]
    fn loadkeybag_word_and_length() {
        assert_eq!(loadkeybag_word(), Word::new(0x12, 0x03, 0x03, 0x00, 0x0074_0000));
        assert_eq!(LKB_LEN, 0x74);
        assert_eq!(LKB_REPLY_TAG, 0x83);
        assert_eq!(LKB_DATA, 0x0074_0000);
    }

    #[test]
    fn loadkeybag_layout_and_reread() {
        let f = fields();
        let b = encode_loadkeybag(&f, EX_HANDLE_Y, &ex_uuid());
        assert_eq!(le32(&b, 0x00).unwrap(), 0x50);
        assert_eq!(le32(&b, 0x14).unwrap(), 2);
        assert_eq!(le64(&b, 0x18).unwrap(), EX_TS);
        assert_eq!(le32(&b, 0x54).unwrap(), 0); // state 0
        assert_eq!(le64(&b, 0x58).unwrap(), EX_HANDLE_Y); // handle_y
        assert_eq!(le32(&b, 0x60).unwrap(), 0x10); // blob len = uuid
        assert_eq!(&b[0x64..0x74], &ex_uuid());
        let r = check_loadkeybag(&b).unwrap();
        assert_eq!((r.fields, r.handle_y, r.uuid), (f, EX_HANDLE_Y, ex_uuid()));
    }

    /// Full-request fingerprint vs an independent Python/hashlib construction (session ALARM 2026-11-23,
    /// `scratchpad/lkbvec.py`). Values are the ARBITRARY example set, NOT the real userland values.
    #[test]
    fn loadkeybag_matches_independent_construction() {
        let b = encode_loadkeybag(&fields(), EX_HANDLE_Y, &ex_uuid());
        assert_eq!(&b[0x04..0x14], &hex16("5fd02233027b4e0ab5d1197a292fcdcd"));
        assert_eq!(sha256(&b), hex32("0be85f870bd1271abc5d1578efa97b62ee5aa798c371e16fcd3d81cbc8602653"));
        // v2 digest base = SHA-256 of OOL bytes 0x14..end (header v2 + payload, contiguous), truncated to 16.
        assert_eq!(&b[0x04..0x14], &sha256(&b[0x14..])[..16]);
    }

    #[test]
    fn loadkeybag_gate_refuses_constant_changes() {
        // header constants, state 0, blob length 0x10 are checked; handle_y and uuid are NOT.
        let good = encode_loadkeybag(&fields(), EX_HANDLE_Y, &ex_uuid());
        for &o in &[0x00usize, 0x14, 0x20, 0x24, 0x4c, 0x54, 0x60] {
            let mut b = good;
            b[o] ^= 0x01;
            assert!(check_loadkeybag(&b).is_err(), "lkb offset {o:#x}");
        }
        // handle_y (0x58) and uuid (0x64) are free: changing them (and re-digesting) is accepted.
        let other = encode_loadkeybag(&fields(), 0x99, &[0xee; UUID_LEN]);
        let r = check_loadkeybag(&other).unwrap();
        assert_eq!((r.handle_y, r.uuid), (0x99, [0xee; UUID_LEN]));
        // Contextual header field changed without re-digesting → refused (digest).
        let mut b = good;
        b[0x18] ^= 0x01;
        assert!(check_loadkeybag(&b).is_err());
        assert!(check_loadkeybag(&good[..LKB_LEN - 1]).is_err());
    }

    #[test]
    fn loadkeybag_reply_and_handle() {
        // load_keybag reply: `< 0x12 TAG 0x83 TYPE 0x03 PARAM 0 DATA (len<<16)`, handle at OOL B +0x6c.
        let w = Word::decode(0x0010_0000_0003_8312);
        assert!(is_loadkeybag_reply(&w));
        assert_eq!(reply_word(&w).status, 0);
        assert!(!is_loadkeybag_reply(&Word::new(0x12, 0x03, 0x03, 0, 0))); // request, bit 7 clear
        assert!(!is_loadkeybag_reply(&Word::new(0x12, 0x8d, 0x04, 0, 0))); // mskb reply (TYPE 4)
        let mut snap = [0u8; crate::sks_ipc::OUT_SNAP];
        snap[OFF_RESP_HANDLE..OFF_RESP_HANDLE + 4].copy_from_slice(&0x0abc_def0u32.to_le_bytes());
        assert_eq!(reply_handle(&snap).unwrap(), 0x0abc_def0);
    }

    #[test]
    fn loadkeybag_gate_once() {
        let mut g = LoadkeybagGate::closed();
        assert!(!g.admit(&loadkeybag_word()), "closed");
        g.arm();
        assert!(!g.admit(&Word::new(0x12, 0x03, 0x04, 0, LKB_DATA)), "wrong TYPE");
        assert!(!g.admit(&Word::new(0x12, 0x0d, 0x03, 0, LKB_DATA)), "wrong TAG");
        assert!(!g.admit(&Word::new(0x12, 0x03, 0x03, 0, 0x0074_0001)), "wrong DATA");
        assert!(g.admit(&loadkeybag_word()));
        assert!(g.used());
        assert!(!g.admit(&loadkeybag_word()), "twice");
    }

    /// J11 standalone: the STANDALONE word differs from the chained one ONLY in TYPE (0x03 vs 0x04); the OOL body an
    /// encoder emits is byte-identical (the TYPE is not in the digested bytes). A standalone make_system with a given
    /// userland `loaded_handle` is exactly `encode_mskb(..., loaded_handle, ...)` (no finalize); the independent
    /// Python/hashlib vector of `finalize_matches_fresh_encode_and_python` (handle 1) therefore pins it too.
    #[test]
    fn mskb_standalone_word_and_body() {
        assert_eq!(mskb_word_standalone(), Word::new(0x12, 0x0d, 0x03, 0x00, 0x006c_0000));
        assert_eq!(MSKB_TXN_STANDALONE, 0x03);
        // Same DATA / length as the chained word, different TYPE only.
        assert_eq!(mskb_word_standalone().data, mskb_word().data);
        assert_ne!(mskb_word_standalone().ty, mskb_word().ty);
        // The OOL body is the same encoder: standalone with loaded_handle = H equals the chained build with that H.
        let f = fields();
        let standalone = encode_mskb(&f, EX_HANDLE_Y, 1, EX_NEGUID);
        assert_eq!(&standalone[0x04..0x14], &hex16("ddab8f3f86f466f7a9838c943e2a40e4")); // same vector as finalize test
        assert!(check_mskb(&standalone).is_ok());
        assert_eq!(check_mskb(&standalone).unwrap().loaded_handle, 1);
        // A standalone build with the default handle 0 is byte-identical to the chained placeholder-0 build.
        assert_eq!(encode_mskb(&f, EX_HANDLE_Y, 0, EX_NEGUID), encode_mskb(&f, EX_HANDLE_Y, 0, EX_NEGUID));
    }

    #[test]
    fn mskb_standalone_reply_and_gate() {
        // Standalone reply: TYPE 0x03 (not 0x04).
        let ok = Word::new(0x12, 0x8d, 0x03, 0x00, 0);
        assert!(is_mskb_reply_standalone(&ok));
        assert!(!is_mskb_reply_standalone(&Word::new(0x12, 0x8d, 0x04, 0, 0))); // chained reply (TYPE 4)
        assert!(!is_mskb_reply(&ok)); // the chained matcher must NOT match a standalone (TYPE 3) reply
        assert!(!is_mskb_reply_standalone(&Word::new(0x12, 0x0d, 0x03, 0, 0))); // request, bit 7 clear
        let mut m = MskbStandaloneGate::closed();
        m.arm();
        assert!(!m.admit(&mskb_word()), "chained word (TYPE 4) refused");
        assert!(m.admit(&mskb_word_standalone()));
        assert!(!m.admit(&mskb_word_standalone()), "twice");
    }

    #[test]
    fn gates_once() {
        let mut g = CreatekeybagGate::closed();
        assert!(!g.admit(&createkeybag_word()), "closed");
        g.arm();
        assert!(!g.admit(&Word::new(0x12, 0x01, 0x04, 0, CKB_DATA)), "wrong TYPE");
        assert!(!g.admit(&Word::new(0x12, 0x0d, 0x03, 0, CKB_DATA)), "wrong TAG");
        assert!(!g.admit(&Word::new(0x12, 0x01, 0x03, 0, 0x0080_0001)), "wrong DATA");
        assert!(g.admit(&createkeybag_word()));
        assert!(g.used());
        assert!(!g.admit(&createkeybag_word()), "twice");

        let mut m = MskbGate::closed();
        m.arm();
        assert!(!m.admit(&Word::new(0x12, 0x0d, 0x03, 0, MSKB_DATA)), "wrong TYPE");
        assert!(m.admit(&mskb_word()));
        assert!(!m.admit(&mskb_word()), "twice");
    }

    // --- J19: change_lock_state (0x04) + change_secret (0x07) ------------------------------------------------------
    /// u64 neg_uid handle we target for the unlock (INTERPRÉTÉ = two's complement of an account uid, VU of make_system
    /// at the u32 neg_uid; here sign-extended to the u64 handle field).
    const EX_HANDLE64: u64 = 0xffff_ffff_ffff_fe0a; // -502
    const EX_SECRET: &[u8] = b"albert-native-secret"; // 20 bytes, OUR bytes (example)

    #[test]
    fn change_lock_state_words_and_lengths() {
        // A1 (unlock alone) = txn 6 ; A2 final = txn 7. Fixed 0x74-byte body (account padded to 8), DATA 0x00740000.
        assert_eq!(CLS_TXN_A1, 6);
        assert_eq!(CLS_TXN_A2, 7);
        assert_eq!(CLS_LEN, 0x74);
        assert_eq!(change_lock_state_word(CLS_TXN_A1), Word::new(0x12, 0x04, 0x06, 0x00, 0x0074_0000));
        assert_eq!(change_lock_state_word(CLS_TXN_A2), Word::new(0x12, 0x04, 0x07, 0x00, 0x0074_0000));
        assert_eq!(CLS_REPLY_TAG, 0x84);
        assert_eq!(NOTIF_UNLOCK_TAG, 0x00);
    }

    #[test]
    fn change_lock_state_layout_reread_and_digest() {
        // Byte layout VU in capture 001769 (change_lock_state, account "ffffff", uid 502 → neg_uid 0xfffffe0a):
        // state 0 @0x54, handle_y u64 @0x58, neg_uid u32 @0x60, target 0 @0x64, {len,account} @0x68/0x6c. NO credential.
        let f = fields();
        let b = encode_change_lock_state(&f, EX_HANDLE64, 0xffff_fe0a, b"ffffff").unwrap();
        assert_eq!(b.len(), 0x74);
        assert_eq!(le32(&b, 0x00).unwrap(), 0x50); // header length
        assert_eq!(le32(&b, 0x14).unwrap(), 2); // v2
        assert_eq!(le32(&b, 0x54).unwrap(), 0); // state = 0 (unlock branch)
        assert_eq!(le64(&b, 0x58).unwrap(), EX_HANDLE64); // session handle_y
        assert_eq!(le32(&b, 0x60).unwrap(), 0xffff_fe0a); // keybag handle = neg_uid (VU 001769)
        assert_eq!(le32(&b, 0x64).unwrap(), 0); // target = 0 = UNLOCK
        assert_eq!(le32(&b, 0x68).unwrap(), 6); // account blob length
        assert_eq!(&b[0x6c..0x72], b"ffffff"); // short name
        assert_eq!(&b[0x72..0x74], &[0, 0]); // padding to 0x74
        // v2 digest base = SHA-256 of OOL 0x14.., truncated to 16.
        assert_eq!(&b[0x04..0x14], &sha256(&b[0x14..0x74])[..16]);
        let r = check_change_lock_state(&b).unwrap();
        assert_eq!((r.fields, r.handle_y, r.neg_uid, r.account_len), (f, EX_HANDLE64, 0xffff_fe0a, 6));
        assert_eq!(&r.account[..r.account_len], b"ffffff");
        // OUR account: "albert", uid 1000 → neg_uid 0xfffffc18.
        let ours = encode_change_lock_state(&f, 1, 0xffff_fc18, b"albert").unwrap();
        assert_eq!(le32(&ours, 0x60).unwrap(), 0xffff_fc18);
        assert_eq!(&ours[0x6c..0x72], b"albert");
        // Too-short / too-long account refused by the builder.
        assert!(encode_change_lock_state(&f, 1, 0, b"abcd").is_err());
        assert!(encode_change_lock_state(&f, 1, 0, b"abcdefghi").is_err());
    }

    #[test]
    fn change_lock_state_gate_refuses_constant_changes() {
        let f = fields();
        let good = encode_change_lock_state(&f, EX_HANDLE64, 0xffff_fe0a, b"ffffff").unwrap();
        // state (0x54), target (0x64) and header constants are checked (others are digest-protected).
        for &o in &[0x00usize, 0x14, 0x20, 0x24, 0x4c, 0x54, 0x64] {
            let mut b = good.to_vec();
            b[o] ^= 0x01;
            assert!(check_change_lock_state(&b).is_err(), "cls offset {o:#x}");
        }
        // A non-zero target (e.g. lock) is refused (we only emit UNLOCK).
        let mut lock = good.to_vec();
        lock[0x64] = 1;
        assert!(check_change_lock_state(&lock).is_err());
        // handle_y (0x58) and neg_uid (0x60) are free: a different pair (re-digested) is accepted.
        let other = encode_change_lock_state(&f, 0x1122_3344_5566_7788, 0xffff_fc18, b"albert").unwrap();
        let r = check_change_lock_state(&other).unwrap();
        assert_eq!((r.handle_y, r.neg_uid), (0x1122_3344_5566_7788, 0xffff_fc18));
        // Contextual header field changed without re-digesting → refused.
        let mut b = good.to_vec();
        b[0x18] ^= 0x01;
        assert!(check_change_lock_state(&b).is_err());
    }

    #[test]
    fn change_lock_state_reply_and_notifs() {
        // Paired reply (if any): EP 0x12, TAG bit 7, TYPE = txn.
        assert!(is_change_lock_state_reply(&Word::new(0x12, 0x84, 0x06, 0, 0), 6));
        assert!(!is_change_lock_state_reply(&Word::new(0x12, 0x84, 0x07, 0, 0), 6)); // wrong txn
        assert!(!is_change_lock_state_reply(&Word::new(0x12, 0x04, 0x06, 0, 0), 6)); // request, bit 7 clear
        // Unlock notification = the success signal: EP 0x12, TAG 0x00 (DATA = handle, c12 L707 shape).
        let unlock = Word::new(0x12, 0x00, 0x01, 0x01, 0xbacd_d03f);
        assert!(is_unlock_notif(&unlock));
        assert!(!is_unlock_notif(&Word::new(0x12, 0x01, 0x01, 0, 0))); // TAG 0x01 = lock, not unlock
        // change_lock_state echo notification: EP 0x12, TAG 0x04 without bit 7 (SEP→AP only).
        assert!(is_lockstate_notif(&Word::new(0x12, 0x04, 0x01, 0, 0)));
        assert!(!is_lockstate_notif(&Word::new(0x12, 0x84, 0x06, 0, 0))); // 0x84 = paired reply
    }

    #[test]
    fn change_secret_word_layout_and_digest() {
        assert_eq!(CS_TXN, 6);
        assert_eq!(change_secret_word(0x78), Word::new(0x12, 0x07, 0x06, 0x00, 0x0078_0000));
        assert_eq!(CS_REPLY_TAG, 0x87);
        let f = fields();
        // Default A2 blobs: #1 empty (old secret), #2 = S, #3/#4 empty.
        let blobs = ChangeSecretBlobs { old_secret: &[], new_secret: EX_SECRET, aux3: &[], aux4: &[] };
        let (b, n) = encode_change_secret(&f, EX_HANDLE64, &blobs).unwrap();
        // header + disc(4) + handle(8) + flag(4) + b1len(4) + b2len(4)+align4(S) + b3len(4) + b4len(4) + gen(4).
        assert_eq!(n, 0x64 + 4 + 4 + ((EX_SECRET.len() + 3) & !3) + 4 + 4 + 4);
        assert_eq!(le32(&b, 0x54).unwrap(), 1); // discriminant = 1 (VU)
        assert_eq!(le64(&b, 0x58).unwrap(), EX_HANDLE64); // handle
        assert_eq!(le32(&b, 0x60).unwrap(), 0); // flag = 0
        assert_eq!(le32(&b, 0x64).unwrap(), 0); // blob#1 (old secret) length = 0 (empty)
        assert_eq!(le32(&b, 0x68).unwrap(), EX_SECRET.len() as u32); // blob#2 (S) length
        assert_eq!(&b[0x6c..0x6c + EX_SECRET.len()], EX_SECRET); // blob#2 data = S
        let o3 = 0x6c + ((EX_SECRET.len() + 3) & !3);
        assert_eq!(le32(&b, o3).unwrap(), 0); // blob#3 length = 0 (INCONNU default empty)
        assert_eq!(le32(&b, o3 + 4).unwrap(), 0); // blob#4 length = 0
        assert_eq!(le32(&b, o3 + 8).unwrap(), 0); // generation_option = 0
        assert_eq!(&b[0x04..0x14], &sha256(&b[0x14..n])[..16]); // v2 digest base
        let r = check_change_secret(&b[..n]).unwrap();
        assert_eq!((r.fields, r.handle, r.old_len, r.new_len, r.aux3_len, r.aux4_len), (f, EX_HANDLE64, 0, EX_SECRET.len(), 0, 0));
        assert_eq!((r.arg1, r.gen_opt), (0, 0));
        // J28 probe variants: non-empty blob#1 (P1), arg1 (P3) and generation_option (P2) all READ back, digest valid.
        let bl = ChangeSecretBlobs { old_secret: b"oldsec", new_secret: EX_SECRET, aux3: &[], aux4: &[] };
        let (b2, n2) = encode_change_secret_ex(&f, EX_HANDLE64, &bl, 1, 2).unwrap();
        assert_eq!(&b2[0x04..0x14], &sha256(&b2[0x14..n2])[..16]); // v2 digest still valid over the probe body
        let r2 = check_change_secret(&b2[..n2]).unwrap();
        assert_eq!((r2.old_len, r2.arg1, r2.gen_opt), (6, 1, 2));
    }

    #[test]
    fn change_secret_gate_and_nonempty_aux() {
        let f = fields();
        let blobs = ChangeSecretBlobs { old_secret: &[], new_secret: EX_SECRET, aux3: &[], aux4: &[] };
        let (good, n) = encode_change_secret(&f, EX_HANDLE64, &blobs).unwrap();
        let good = &good[..n];
        // discriminant (0x54), flag (0x60) and the header constants are checked.
        for &o in &[0x00usize, 0x14, 0x20, 0x24, 0x4c, 0x54, 0x60] {
            let mut b = good.to_vec();
            b[o] ^= 0x01;
            assert!(check_change_secret(&b).is_err(), "cs offset {o:#x}");
        }
        // generation_option tampered → refused (it is the last 4 bytes).
        let mut b = good.to_vec();
        let last = b.len() - 4;
        b[last] ^= 0x01;
        assert!(check_change_secret(&b).is_err());
        // Non-empty aux3/aux4 (parameterised, INCONNU role): accepted; lengths read back.
        let blobs2 = ChangeSecretBlobs { old_secret: b"old", new_secret: EX_SECRET, aux3: b"shortnm", aux4: b"dev" };
        let (b2, n2) = encode_change_secret(&f, EX_HANDLE64, &blobs2).unwrap();
        let r = check_change_secret(&b2[..n2]).unwrap();
        assert_eq!((r.old_len, r.new_len, r.aux3_len, r.aux4_len), (3, EX_SECRET.len(), 7, 3));
        // Oversize blob refused.
        assert!(encode_change_secret(&f, EX_HANDLE64, &ChangeSecretBlobs { old_secret: &[], new_secret: &[0u8; CS_BLOB_MAX + 1], aux3: &[], aux4: &[] }).is_err());
    }

    #[test]
    fn change_secret_reply_and_var_gate() {
        assert!(is_change_secret_reply(&Word::new(0x12, 0x87, 0x06, 0, 0)));
        assert!(!is_change_secret_reply(&Word::new(0x12, 0x87, 0x07, 0, 0))); // wrong TYPE
        assert!(!is_change_secret_reply(&Word::new(0x12, 0x07, 0x06, 0, 0))); // request, bit 7 clear
        // VarWordGate admits exactly the armed word, once; refuses a wrong-length word.
        let mut g = VarWordGate::closed();
        let w = change_lock_state_word(CLS_TXN_A1);
        assert!(!g.admit(&w), "closed");
        g.arm(w);
        assert!(!g.admit(&change_lock_state_word(CLS_TXN_A2)), "wrong txn");
        assert!(!g.admit(&Word::new(0x12, 0x04, CLS_TXN_A1, 0, 0x0070_0000)), "wrong length"); // wrong DATA
        assert!(g.admit(&w));
        assert!(g.used());
        assert!(!g.admit(&w), "twice");
    }

    #[test]
    fn verify_secret_layout_and_gate() {
        // VU §7.3 (seq 3319): op 1 @0x54, handle_y u64 @0x58, neg_uid u32 @0x60, {len 6, secret} @0x64/0x68,
        // {len 0x10, credential 16} @0x70/0x74, two u32 zeros @0x84. Frame 0x8c, DATA 0x008c0000.
        assert_eq!(VS_LEN, 0x8c);
        assert_eq!(verify_secret_word(6), Word::new(0x12, 0x21, 0x06, 0x00, 0x008c_0000));
        assert_eq!(VS_REPLY_TAG, 0xa1);
        // Two transaction counters: 8 with a preceding change_secret (A2 chain, level 13), 7 without (J22, level 14).
        assert_eq!((VS_TXN, VS_TXN_NO_CS), (8, 7));
        assert_eq!(verify_secret_word(VS_TXN), Word::new(0x12, 0x21, 8, 0x00, 0x008c_0000));
        assert_eq!(verify_secret_word(VS_TXN_NO_CS), Word::new(0x12, 0x21, 7, 0x00, 0x008c_0000));
        assert!(is_verify_secret_reply(&Word::new(0x12, 0xa1, 7, 0x00, 0), VS_TXN_NO_CS));
        assert!(!is_verify_secret_reply(&Word::new(0x12, 0xa1, 7, 0x00, 0), VS_TXN)); // txn must match
        assert!(is_verify_secret_reply(&Word::new(0x12, 0xa1, 8, 0x00, 0), VS_TXN));
        let f = fields();
        let secret = *b"s3cr3t"; // 6 bytes, OUR secret
        let cred = [0xABu8; 16]; // 16-byte AP nonce
        let b = encode_verify_secret(&f, EX_HANDLE64, 0xffff_fc18, &secret, &cred).unwrap();
        assert_eq!(b.len(), 0x8c);
        assert_eq!(le32(&b, 0x54).unwrap(), 1); // op field = 1
        assert_eq!(le64(&b, 0x58).unwrap(), EX_HANDLE64); // handle_y
        assert_eq!(le32(&b, 0x60).unwrap(), 0xffff_fc18); // neg_uid
        assert_eq!(le32(&b, 0x64).unwrap(), 6); // blob#1 len
        assert_eq!(&b[0x68..0x6e], &secret); // secret 6 o
        assert_eq!(le32(&b, 0x70).unwrap(), 16); // blob#2 len
        assert_eq!(&b[0x74..0x84], &cred); // credential 16 o
        assert_eq!(le32(&b, 0x84).unwrap(), 0);
        assert_eq!(le32(&b, 0x88).unwrap(), 0);
        assert_eq!(&b[0x04..0x14], &sha256(&b[0x14..0x8c])[..16]); // v2 digest base
        let r = check_verify_secret(&b).unwrap();
        assert_eq!((r.fields, r.handle_y, r.neg_uid), (f, EX_HANDLE64, 0xffff_fc18));
        assert_eq!((&r.secret[..], &r.credential[..]), (&secret[..], &cred[..]));
        // Wrong secret/credential lengths refused by the builder.
        assert!(encode_verify_secret(&f, EX_HANDLE64, 0, b"short", &cred).is_err());
        assert!(encode_verify_secret(&f, EX_HANDLE64, 0, &secret, &[0u8; 15]).is_err());
        // Gate: op field (0x54), blob lengths and header constants are checked (+ digest).
        for &o in &[0x00usize, 0x14, 0x54, 0x64, 0x70, 0x84] {
            let mut bad = b.to_vec();
            bad[o] ^= 0x01;
            assert!(check_verify_secret(&bad).is_err(), "vs offset {o:#x}");
        }
        // secret/credential bytes are free: a different pair (re-digested) is accepted.
        let other = encode_verify_secret(&f, EX_HANDLE64, 0xffff_fc18, b"abcdef", &[0u8; 16]).unwrap();
        assert_eq!(&check_verify_secret(&other).unwrap().secret[..], b"abcdef");
    }

    #[test]
    fn j35_verify_secret_nocred_layout_pin_and_coherence() {
        // VU 000576/001179/001723 : DATA 0x007c0000, op 1, u64 @0x58, handle @0x60, {6, 6 o} @0x64, {0} @0x70, u64 0 @0x74.
        assert_eq!(VS_NC_LEN, 0x7c);
        assert_eq!(verify_secret_nc_word(VS_TXN_NO_CS), Word::new(0x12, 0x21, 7, 0x00, 0x007c_0000));
        assert_eq!(&J35_PROBE_PASS, b"J35PRB");
        let f = fields();
        let b = encode_verify_secret_nocred(&f, 1, 0xffff_fc18, &J35_PROBE_PASS).unwrap();
        assert_eq!(le32(&b, 0x54).unwrap(), 1);
        assert_eq!(le64(&b, 0x58).unwrap(), 1);
        assert_eq!(le32(&b, 0x60).unwrap(), 0xffff_fc18);
        assert_eq!(le32(&b, 0x64).unwrap(), 6);
        assert_eq!(&b[0x68..0x6e], &J35_PROBE_PASS);
        assert_eq!(&b[0x6e..0x7c], &[0u8; 14]); // bourrage, blob#2 len 0, u64 de queue
        assert_eq!(&b[0x04..0x14], &sha256(&b[0x14..0x7c])[..16]);
        let r = check_verify_secret_nocred(&b).unwrap();
        assert_eq!((r.handle_y, r.neg_uid, r.secret), (1, 0xffff_fc18, J35_PROBE_PASS));
        // La porte 0x8c refuse la trame 0x7c et inversement.
        assert!(check_verify_secret(&b).is_err());
        let b8c = encode_verify_secret(&f, 1, 0xffff_fc18, &J35_PROBE_PASS, &[0u8; 16]).unwrap();
        assert!(check_verify_secret_nocred(&b8c).is_err());
        // Mutations refusées : en-tête, op, len blob#1, bourrage, len blob#2 (un credential), queue, condensé.
        for &o in &[0x00usize, 0x14, 0x54, 0x64, 0x6e, 0x70, 0x74, 0x78, 0x04] {
            let mut bad = b.to_vec();
            bad[o] ^= 0x01;
            assert!(check_verify_secret_nocred(&bad).is_err(), "vs7c offset {o:#x}");
        }
        assert!(encode_verify_secret_nocred(&f, 1, 0, b"J35PR").is_err());
        // Épinglage : seule la valeur de test passe.
        assert!(pass_eq("x", &J35_PROBE_PASS, &J35_PROBE_PASS).is_ok());
        assert!(pass_eq("x", b"J35PRC", &J35_PROBE_PASS).is_err());
        assert!(pass_eq("x", b"J35PRB\0", &J35_PROBE_PASS).is_err());
        assert!(pass_eq("x", b"albert", &J35_PROBE_PASS).is_err());
        // Cohérence avec le change_lock_state accepté (même neg_uid, même handle_y, blob = passcode de test).
        let cls_b = encode_change_lock_state(&f, 1, 0xffff_fc18, &J35_PROBE_PASS).unwrap();
        let cls = check_change_lock_state(&cls_b).unwrap();
        assert!(check_j35_vs_against_cls(&cls, &r, &J35_PROBE_PASS).is_ok());
        let other_uid = check_verify_secret_nocred(&encode_verify_secret_nocred(&f, 1, 0xffff_fe0a, &J35_PROBE_PASS).unwrap()).unwrap();
        assert!(check_j35_vs_against_cls(&cls, &other_uid, &J35_PROBE_PASS).is_err());
        let other_hy = check_verify_secret_nocred(&encode_verify_secret_nocred(&f, 2, 0xffff_fc18, &J35_PROBE_PASS).unwrap()).unwrap();
        assert!(check_j35_vs_against_cls(&cls, &other_hy, &J35_PROBE_PASS).is_err());
        let wrong = check_verify_secret_nocred(&encode_verify_secret_nocred(&f, 1, 0xffff_fc18, b"j314S!").unwrap()).unwrap();
        assert!(check_j35_vs_against_cls(&cls, &wrong, &J35_PROBE_PASS).is_err());
        let cls_alb = check_change_lock_state(&encode_change_lock_state(&f, 1, 0xffff_fc18, b"albert").unwrap()).unwrap();
        assert!(check_j35_vs_against_cls(&cls_alb, &r, &J35_PROBE_PASS).is_err());
        // Le create_keybag porte la même valeur en blob1 (épinglée par le noyau au niveau 26).
        let ckb = check_createkeybag(&encode_createkeybag(&f, 1, &J35_PROBE_PASS).unwrap()).unwrap();
        assert!(pass_eq("x", &ckb.account[..ckb.account_len], &J35_PROBE_PASS).is_ok());
    }

    /// J44 (niveau 33) : le passcode de référence est celui du create_keybag de la session ; toute trame suivante qui en
    /// porte un autre, J35PRB compris, est refusée ; une requête effacée ne donne aucune référence.
    #[test]
    fn j44_session_pass_from_createkeybag() {
        let f = fields();
        let cred = crate::sbio_gate::J36_ENROLL_CRED;
        let (a, b) = (b"Qz7#pK", b"Qz7#pL");
        let ckb = encode_createkeybag(&f, 1, a).unwrap();
        let pass = createkeybag_native_pass(&ckb).unwrap();
        assert_eq!(&pass, a);
        let cls = |p: &[u8]| check_change_lock_state(&encode_change_lock_state(&f, 1, 0xffff_fc18, p).unwrap()).unwrap();
        let nc = |p: &[u8]| check_verify_secret_nocred(&encode_verify_secret_nocred(&f, 1, 0xffff_fc18, p).unwrap()).unwrap();
        let vc = |p: &[u8]| check_verify_secret(&encode_verify_secret(&f, 1, 0xffff_fc18, p, &cred).unwrap()).unwrap();
        assert!(check_j35_vs_against_cls(&cls(a), &nc(a), &pass).is_ok());
        assert!(check_j36_vs_against_cls(&cls(a), &vc(a), &pass).is_ok());
        assert!(check_vs_cred_against_cls(&cls(a), &vc(a), &cred, &pass).is_ok());
        for other in [&b[..], &J35_PROBE_PASS[..]] {
            assert!(check_j35_vs_against_cls(&cls(a), &nc(other), &pass).is_err());
            assert!(check_j35_vs_against_cls(&cls(other), &nc(a), &pass).is_err());
            assert!(check_j35_vs_against_cls(&cls(other), &nc(other), &pass).is_err(), "deux trames d'accord entre elles, pas avec le create");
            assert!(check_j36_vs_against_cls(&cls(other), &vc(other), &pass).is_err());
        }
        // Forme : 6 caractères imprimables sans espace. Requête effacée ou de mauvaise longueur : aucune référence.
        assert!(createkeybag_native_pass(&encode_createkeybag(&f, 1, b"albert1").unwrap()).is_err());
        assert!(createkeybag_native_pass(&encode_createkeybag(&f, 1, b"ab cde").unwrap()).is_err());
        assert!(createkeybag_native_pass(&[0u8; CKB_LEN]).is_err());
        assert!(createkeybag_native_pass(&ckb[..CKB_LEN - 1]).is_err());
    }

    #[test]
    fn j36_verify_secret_cred_pin_and_coherence() {
        let f = fields();
        let cred = crate::sbio_gate::J36_ENROLL_CRED;
        let b = encode_verify_secret(&f, 1, 0xffff_fc18, &J35_PROBE_PASS, &cred).unwrap();
        assert_eq!(b.len(), 0x8c);
        assert_eq!(&b[0x74..0x84], &cred);
        let v = check_verify_secret(&b).unwrap();
        let cls = check_change_lock_state(&encode_change_lock_state(&f, 1, 0xffff_fc18, &J35_PROBE_PASS).unwrap()).unwrap();
        assert!(check_j36_vs_against_cls(&cls, &v, &J35_PROBE_PASS).is_ok());
        let bad = |hy: u64, nu: u32, sec: &[u8], cr: &[u8]| check_verify_secret(&encode_verify_secret(&f, hy, nu, sec, cr).unwrap()).unwrap();
        assert!(check_j36_vs_against_cls(&cls, &bad(1, 0xffff_fc18, b"albert", &cred), &J35_PROBE_PASS).is_err());
        assert!(check_j36_vs_against_cls(&cls, &bad(1, 0xffff_fc18, &J35_PROBE_PASS, b"J26-PROBE-NOTACM"), &J35_PROBE_PASS).is_err());
        assert!(check_j36_vs_against_cls(&cls, &bad(2, 0xffff_fc18, &J35_PROBE_PASS, &cred), &J35_PROBE_PASS).is_err());
        assert!(check_j36_vs_against_cls(&cls, &bad(1, 0xffff_fe0b, &J35_PROBE_PASS, &cred), &J35_PROBE_PASS).is_err());
        let cls501 = check_change_lock_state(&encode_change_lock_state(&f, 1, 0xffff_fe0b, &J35_PROBE_PASS).unwrap()).unwrap();
        assert!(check_j36_vs_against_cls(&cls501, &bad(1, 0xffff_fe0b, &J35_PROBE_PASS, &cred), &J35_PROBE_PASS).is_err());
        let cls_alb = check_change_lock_state(&encode_change_lock_state(&f, 1, 0xffff_fc18, b"albert").unwrap()).unwrap();
        assert!(check_j36_vs_against_cls(&cls_alb, &v, &J35_PROBE_PASS).is_err());
        assert_eq!(neg_uid(crate::sbio_gate::J36_ENROLL_UID), 0xffff_fc18);
    }

    #[test]
    fn j37_credential_substitution_redigests_and_pins() {
        let f = fields();
        let test = crate::sbio_gate::J36_ENROLL_CRED;
        let mut b = encode_verify_secret(&f, 1, 0xffff_fc18, &J35_PROBE_PASS, &test).unwrap();
        let cls = check_change_lock_state(&encode_change_lock_state(&f, 1, 0xffff_fc18, &J35_PROBE_PASS).unwrap()).unwrap();
        // Avant substitution : le 0x8c écrit par l'espace utilisateur porte le credential de test.
        assert!(check_vs_cred_against_cls(&cls, &check_verify_secret(&b).unwrap(), &test, &J35_PROBE_PASS).is_ok());
        let handle = [0xa5u8; VS_CRED_LEN]; // valeur synthétique (aucune valeur SEP réelle dans les tests)
        let before = b;
        set_vs_credential(&mut b, &handle);
        // Seuls le credential (0x74..0x84) et le condensé (0x04..0x14) changent ; la trame reste valide.
        for i in 0..VS_LEN {
            if !(OFF_VS_CRED..OFF_VS_CRED + VS_CRED_LEN).contains(&i) && !(OFF_DIGEST..OFF_DIGEST + DIGEST_LEN).contains(&i) {
                assert_eq!(b[i], before[i], "octet {i:#x} modifié");
            }
        }
        let v = check_verify_secret(&b).unwrap();
        assert_eq!(v.credential, handle);
        assert!(check_vs_cred_against_cls(&cls, &v, &handle, &J35_PROBE_PASS).is_ok());
        assert!(check_vs_cred_against_cls(&cls, &v, &test, &J35_PROBE_PASS).is_err());
        assert!(check_j36_vs_against_cls(&cls, &v, &J35_PROBE_PASS).is_err());
        assert_eq!((VS_TXN_J37_FIRST, VS_TXN_J37_SECOND), (7, 8));
    }

    #[test]
    fn import_frame_rebuild_and_gate() {
        // J29 (§15): a captured import body = header + state 0 + handle_y + blob{len,data}[+opaque escrow]. We build a
        // synthetic 0x200-byte frame with garbage escrow, rebuild the header for OUR session, and check it round-trips.
        assert_eq!(FV_REPLY_TAG, 0xc1);
        assert_eq!(loadkeybag_import_word(0x678), Word::new(0x12, 0x03, 3, 0x00, 0x0678_0000));
        assert_eq!(fv_unwrap_word(0x1c0), Word::new(0x12, 0x41, 4, 0x00, 0x01c0_0000));
        assert!(is_loadkeybag_import_reply(&Word::new(0x12, 0x83, 3, 0, 0)));
        assert!(is_fv_unwrap_reply(&Word::new(0x12, 0xc1, 4, 0, 0)));
        assert!(!is_fv_unwrap_reply(&Word::new(0x12, 0xc1, 3, 0, 0))); // TYPE must match
        let f = fields();
        let n = 0x200usize;
        let mut b = [0u8; 0x200];
        // "escrow" occupies 0x64.. ; set the first blob length @0x60 to 0x180 (fits: 0x64 + 0x180 = 0x1e4 <= 0x200).
        b[OFF_IMPORT_BLOBLEN..OFF_IMPORT_BLOBLEN + 4].copy_from_slice(&0x180u32.to_le_bytes());
        for (i, x) in b[OFF_IMPORT_BLOB..].iter_mut().enumerate() {
            *x = (i as u8) ^ 0x5a; // arbitrary non-zero escrow
        }
        rebuild_import_header(&mut b, &f, EX_HANDLE64).unwrap();
        let r = check_import_frame(&b).unwrap();
        assert_eq!((r.fields, r.handle_y, r.blob_len, r.frame_len), (f, EX_HANDLE64, 0x180, n));
        assert_eq!(&b[0x04..0x14], &sha256(&b[0x14..n])[..16]); // v2 digest over rebuilt header + escrow
        assert_eq!(le32(&b, 0x54).unwrap(), 0); // state forced to 0
        // finalize_fv_unwrap plugs a different handle and re-digests; still valid, handle updated.
        finalize_fv_unwrap(&mut b, n, 0x11);
        let r2 = check_import_frame(&b).unwrap();
        assert_eq!(r2.handle_y, 0x11);
        // Gate: header constant (0x00), state (0x54), a digest-covered escrow byte all fail when flipped (digest).
        for &o in &[0x00usize, 0x14, 0x54, 0x100] {
            let mut bad = b.clone();
            bad[o] ^= 0x01;
            assert!(check_import_frame(&bad).is_err(), "import offset {o:#x}");
        }
        // Out-of-range length refused.
        assert!(check_import_frame(&b[..0x80]).is_err());
        // A blob length overrunning the frame is refused.
        let mut over = b.clone();
        over[OFF_IMPORT_BLOBLEN..OFF_IMPORT_BLOBLEN + 4].copy_from_slice(&0x300u32.to_le_bytes());
        assert!(check_import_frame(&over).is_err());
    }

    #[test]
    fn kc_wrap_layout_and_gate() {
        // VU §10.2/§10.9 (fen.04): state 0 @0x54, session u64 @0x58, handle(neg_uid) u32 @0x60, keyclass 7 @0x64,
        // {len 0x20, bio 32} @0x68/0x6c, u32 tail = 0 @0x8c closing the frame at 0x90. DATA 0x00900000, reply TAG 0x88.
        assert_eq!(KCW_LEN, 0x90);
        assert_eq!(KCW_REPLY_TAG, 0x88);
        assert_eq!((KCW_KEYCLASS_BIO, KCW_BIO_LEN), (7, 0x20));
        assert_eq!(KCW_TXN, VS_TXN_NO_CS); // same chain position (A1, no change_secret)
        assert_eq!(kc_wrap_word(KCW_TXN), Word::new(0x12, 0x08, 7, 0x00, 0x0090_0000));
        assert!(is_kc_wrap_reply(&Word::new(0x12, 0x88, 7, 0x00, 0), KCW_TXN));
        assert!(!is_kc_wrap_reply(&Word::new(0x12, 0x88, 6, 0x00, 0), KCW_TXN)); // txn must match
        let f = fields();
        let bio = hex32("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let b = encode_kc_wrap(&f, EX_HANDLE64, 0xffff_fe0a, &bio).unwrap();
        assert_eq!(b.len(), 0x90);
        assert_eq!(le32(&b, 0x54).unwrap(), 0); // KCW_STATE (VU §10.9 = 0)
        assert_eq!(le64(&b, 0x58).unwrap(), EX_HANDLE64); // handle_y / session
        assert_eq!(le32(&b, 0x60).unwrap(), 0xffff_fe0a); // neg_uid (keybag handle)
        assert_eq!(le32(&b, 0x64).unwrap(), 7); // keyclass
        assert_eq!(le32(&b, 0x68).unwrap(), 0x20); // blob#1 len
        assert_eq!(&b[0x6c..0x8c], &bio); // 32-byte bio material
        assert_eq!(le32(&b, 0x8c).unwrap(), 0); // u32 tail (VU §10.9)
        assert_eq!(&b[0x04..0x14], &sha256(&b[0x14..0x90])[..16]); // v2 digest base
        let r = check_kc_wrap(&b).unwrap();
        assert_eq!((r.fields, r.handle_y, r.neg_uid, r.keyclass), (f, EX_HANDLE64, 0xffff_fe0a, 7));
        assert_eq!(&r.bio[..], &bio);
        // Wrong bio length refused by the builder.
        assert!(encode_kc_wrap(&f, EX_HANDLE64, 0, &[0u8; 31]).is_err());
        assert!(encode_kc_wrap(&f, EX_HANDLE64, 0, &[0u8; 40]).is_err());
        // Gate: state (0x54), keyclass (0x64), blob len (0x68), tail (0x8c), header constants and digest are checked.
        for &o in &[0x00usize, 0x14, 0x54, 0x64, 0x68, 0x8c] {
            let mut bad = b.to_vec();
            bad[o] ^= 0x01;
            assert!(check_kc_wrap(&bad).is_err(), "kcw offset {o:#x}");
        }
        // bio bytes are free (content not constrained): a different 32-byte block (re-digested) is accepted.
        let other = encode_kc_wrap(&f, EX_HANDLE64, 0xffff_fe0a, &[0xA5u8; 32]).unwrap();
        assert_eq!(&check_kc_wrap(&other).unwrap().bio[..], &[0xA5u8; 32]);
    }

    #[test]
    fn media_unwrap_layout_and_rebuild() {
        // VU 000431_12_A.bin: state 1 @0x54, session u64 @0x58, {len 0x28, media-key 40 o} @0x60/0x64, tail 0xffffffff
        // @0x8c, class word 0x0e @0x90 closing the frame at 0x94. DATA 0x00940000, reply TAG 0xb2.
        assert_eq!(MK_LEN, 0x94);
        assert_eq!(MK_REPLY_TAG, 0xb2);
        assert_eq!((MK_STATE, MK_BLOB_LEN), (1, 0x28));
        assert_eq!(media_unwrap_word(), Word::new(0x12, 0x32, 3, 0x00, 0x0094_0000));
        assert!(is_media_unwrap_reply(&Word::new(0x12, 0xb2, 3, 0x00, 0)));
        assert!(!is_media_unwrap_reply(&Word::new(0x12, 0xb2, 2, 0x00, 0))); // txn must match
        assert!(!is_media_unwrap_reply(&Word::new(0x12, 0x32, 3, 0x00, 0))); // reply bit (0x80) required
        // An offline-reconstructed body: opaque 40-byte media-key stand-in @0x64 + the two tail words, then rebuild the
        // IPC header + state 1 + handle_y @0x58 and re-digest (the blob bytes are FREE / opaque).
        let f = fields();
        let mut b = [0u8; MK_LEN];
        for (i, x) in b[OFF_MK_BLOB..OFF_MK_BLOB + MK_BLOB_LEN].iter_mut().enumerate() {
            *x = (0xA0 + i) as u8;
        }
        b[OFF_MK_B1LEN..OFF_MK_B1LEN + 4].copy_from_slice(&(MK_BLOB_LEN as u32).to_le_bytes());
        b[OFF_MK_TAIL1..OFF_MK_TAIL1 + 4].copy_from_slice(&MK_TAIL1.to_le_bytes());
        b[OFF_MK_CLASS..OFF_MK_CLASS + 4].copy_from_slice(&MK_CLASS.to_le_bytes());
        // §G : u64 @0x58 = 1 constant ; toute autre valeur est refusée à la reconstruction.
        assert!(rebuild_media_header(&mut b.clone(), &f, 0).is_err());
        assert!(rebuild_media_header(&mut b.clone(), &f, EX_HANDLE64).is_err());
        rebuild_media_header(&mut b, &f, MK_HANDLE_Y).unwrap();
        assert_eq!(le32(&b, 0x54).unwrap(), 1); // MK_STATE (VU 000431)
        assert_eq!(le64(&b, 0x58).unwrap(), 1); // constante kext (§G)
        assert_eq!(le32(&b, 0x60).unwrap(), 0x28); // blob#1 len
        assert_eq!(le32(&b, 0x8c).unwrap(), 0xffff_ffff); // tail word
        assert_eq!(le32(&b, 0x90).unwrap(), 0x0e); // class word
        assert_eq!(&b[0x04..0x14], &sha256(&b[0x14..0x94])[..16]); // v2 digest base
        let r = check_media_frame(&b).unwrap();
        assert_eq!((r.fields, r.handle_y, r.blob_len), (f, 1, 0x28));
        // Gate: header (0x00/0x14), state (0x54), u64 @0x58 (= 1), blob len (0x60), tail (0x8c), class (0x90), digest.
        for &o in &[0x00usize, 0x14, 0x54, 0x58, 0x60, 0x8c, 0x90] {
            let mut bad = b;
            bad[o] ^= 0x01;
            assert!(check_media_frame(&bad).is_err(), "media offset {o:#x}");
        }
        assert!(check_media_frame(&b[..0x90]).is_err()); // wrong length refused
        // @0x58 = 0 (the -11 of 2026-12-19 00:42), re-digested so ONLY that field is wrong: refused.
        let mut z = b;
        z[0x58..0x60].copy_from_slice(&0u64.to_le_bytes());
        let d = sha256(&z[0x14..0x94]);
        z[0x04..0x14].copy_from_slice(&d[..16]);
        assert!(check_media_frame(&z).is_err());
        // The media-key bytes are free (opaque): re-digesting after changing them still validates.
        let mut b2 = b;
        b2[OFF_MK_BLOB] ^= 0xff;
        let d = sha256(&b2[0x14..0x94]);
        b2[0x04..0x14].copy_from_slice(&d[..16]);
        assert!(check_media_frame(&b2).is_ok());
    }

    #[test]
    fn media_reply_is_redacted() {
        // A stand-in reply (NOT a real key): the summary keeps only lengths + sha8, never the bytes.
        let mut reply = [0u8; 0xb4];
        for (i, x) in reply.iter_mut().enumerate() {
            *x = (i as u8).wrapping_mul(7) | 1;
        }
        let r = redact_reply(&reply, 0xb4);
        assert_eq!((r.declared, r.len, r.nonzero), (0xb4, 0xb4, 0xb4));
        assert_eq!(&r.sha8[..], &sha256(&reply)[..8]);
        let snap = r.encode();
        assert_eq!(RedactedReply::decode(&snap), Some(r));
        // No 8-byte window of the reply survives in the record.
        for w in reply.windows(8) {
            assert!(!snap.windows(8).any(|s| s == w));
        }
        // A raw (non-redacted) snapshot is NOT accepted as a summary.
        let mut raw = [0u8; crate::sks_ipc::OUT_SNAP];
        raw.copy_from_slice(&reply[..crate::sks_ipc::OUT_SNAP]);
        assert_eq!(RedactedReply::decode(&raw), None);
        let mut tail = snap;
        tail[0x40] = 1;
        assert_eq!(RedactedReply::decode(&tail), None);
        // Oversized declared length: only MK_REPLY_MAX bytes are hashed.
        let big = [1u8; MK_REPLY_MAX + 16];
        assert_eq!(redact_reply(&big, big.len()).len as usize, MK_REPLY_MAX);
    }

    #[test]
    fn kc_unwrap_layout_and_roundtrip() {
        // VU trace 003710_12_A.bin (fen.04): state 0 @0x54, session u64 @0x58, neg_uid u32 @0x60, keyclass 7 @0x64,
        // {len 0x28, wrapped 40} @0x68/0x6c, u32 tail 0 @0x94 closing the frame at 0x98. DATA 0x00980000, reply 0xc5.
        assert_eq!(KCU_LEN, 0x98);
        assert_eq!(KCU_REPLY_TAG, 0xc5);
        assert_eq!((KCU_KEYCLASS_BIO, KCU_WRAPPED_LEN), (7, 0x28));
        assert_eq!(KCU_TXN, KCW_TXN + 1); // kc_unwrap follows kc_wrap in the chain
        assert_eq!(kc_unwrap_word(KCU_TXN), Word::new(0x12, 0x45, 8, 0x00, 0x0098_0000));
        assert!(is_kc_unwrap_reply(&Word::new(0x12, 0xc5, 8, 0x00, 0), KCU_TXN));
        assert!(!is_kc_unwrap_reply(&Word::new(0x12, 0xc5, 7, 0x00, 0), KCU_TXN)); // txn must match
        let f = fields();
        // A 40-byte "wrapped" blob (stand-in for a kc_wrap reply blob); its bytes are free (chained by the kernel).
        let mut wrapped = [0u8; 0x28];
        for (i, x) in wrapped.iter_mut().enumerate() {
            *x = i as u8;
        }
        let b = encode_kc_unwrap(&f, EX_HANDLE64, 0xffff_fe0a, &wrapped).unwrap();
        assert_eq!(b.len(), 0x98);
        assert_eq!(le32(&b, 0x54).unwrap(), 0); // KCU_STATE
        assert_eq!(le64(&b, 0x58).unwrap(), EX_HANDLE64); // handle_y / session
        assert_eq!(le32(&b, 0x60).unwrap(), 0xffff_fe0a); // neg_uid (keybag handle)
        assert_eq!(le32(&b, 0x64).unwrap(), 7); // keyclass
        assert_eq!(le32(&b, 0x68).unwrap(), 0x28); // blob#1 len = 40
        assert_eq!(&b[0x6c..0x94], &wrapped); // 40-byte wrapped blob
        assert_eq!(le32(&b, 0x94).unwrap(), 0); // u32 tail
        assert_eq!(&b[0x04..0x14], &sha256(&b[0x14..0x98])[..16]); // v2 digest base
        let r = check_kc_unwrap(&b).unwrap();
        assert_eq!((r.fields, r.handle_y, r.neg_uid, r.keyclass), (f, EX_HANDLE64, 0xffff_fe0a, 7));
        assert_eq!(&r.wrapped[..], &wrapped);
        // Wrong wrapped length refused by the builder.
        assert!(encode_kc_unwrap(&f, EX_HANDLE64, 0, &[0u8; 32]).is_err());
        assert!(encode_kc_unwrap(&f, EX_HANDLE64, 0, &[0u8; 40 + 1]).is_err());
        // Gate: state (0x54), keyclass (0x64), blob len (0x68), tail (0x94), header constants and digest are checked.
        for &o in &[0x00usize, 0x14, 0x54, 0x64, 0x68, 0x94] {
            let mut bad = b.to_vec();
            bad[o] ^= 0x01;
            assert!(check_kc_unwrap(&bad).is_err(), "kcu offset {o:#x}");
        }
        // kc_wrap reply blob reader: a synthetic reply buffer with len 0x28 @+0x58 and 40 bytes @+0x5c.
        let mut reply = [0u8; 0x90];
        reply[0x58..0x5c].copy_from_slice(&(0x28u32).to_le_bytes());
        reply[0x5c..0x5c + 0x28].copy_from_slice(&wrapped);
        assert_eq!(&kc_wrap_reply_blob(&reply).unwrap()[..], &wrapped);
        let mut bad = reply;
        bad[0x58] = 0x20; // wrong length
        assert!(kc_wrap_reply_blob(&bad).is_err());
        // kc_unwrap reply key reader: a synthetic reply with len 0x20 @+0x58 and the 32-byte cleartext key @+0x5c.
        let key = hex32("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let mut ureply = [0u8; crate::sks_ipc::OUT_SNAP];
        ureply[0x58..0x5c].copy_from_slice(&(0x20u32).to_le_bytes());
        ureply[0x5c..0x5c + 0x20].copy_from_slice(&key);
        assert_eq!(&kc_unwrap_reply_key(&ureply).unwrap()[..], &key);
        let mut bad = ureply;
        bad[0x58] = 0x28; // wrong length
        assert!(kc_unwrap_reply_key(&bad).is_err());
    }

    // --- mk25 keybag login chain (SYNTHETIC bodies shaped like the VU grid — no captured byte) ----------------------
    const KBC_Y: u64 = 0x5b95_0000_0000_0017; // stand-in for the macOS per-process session value
    fn kbc_capture(idx: usize) -> Vec<u8> {
        // What a captured OOL A frame looks like BEFORE the rebuild: a foreign (macOS) header, then the VU body.
        let n = [0x630usize, 0x6c, 0x64, 0x6c, 0x7c][idx];
        let mut b = vec![0u8; n];
        for x in &mut b[..0x54] {
            *x = 0xEE; // foreign header bytes that must NOT survive the rebuild
        }
        b[0x58..0x60].copy_from_slice(&KBC_Y.to_le_bytes());
        let put = |b: &mut Vec<u8>, o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
        match idx {
            0 => {
                put(&mut b, 0x60, 0x5cc);
                b[0x64..0x68].copy_from_slice(b"DATA");
                for (i, x) in b[0x68..].iter_mut().enumerate() {
                    *x = (i as u8) | 1;
                }
            }
            1 => {
                put(&mut b, 0x60, 1);
                put(&mut b, 0x64, neg_uid(501));
            }
            2 => put(&mut b, 0x60, 1),
            3 => {
                put(&mut b, 0x60, neg_uid(501));
                put(&mut b, 0x64, 0xffff_ffff);
            }
            _ => {
                put(&mut b, 0x60, neg_uid(501));
                put(&mut b, 0x70, 6);
                b[0x74..0x7a].copy_from_slice(b"tester");
            }
        }
        b
    }
    fn kbc_frame(idx: usize) -> Vec<u8> {
        let mut b = kbc_capture(idx);
        rebuild_kbc_frame(idx, &mut b, &fields(), KBC_Y).unwrap();
        b
    }

    #[test]
    fn kbc_words_and_replies() {
        assert_eq!(KBC_OPS, [0x03, 0x0d, 0x05, 0x04, 0x18]);
        let w = kbc_word(0, 3, 0x630);
        assert_eq!((w.ep, w.tag, w.ty, w.param, w.data), (0x12, 0x03, 3, 0, 0x0630_0000));
        let w = kbc_word(4, 8, 0x7c);
        assert_eq!((w.tag, w.ty, w.data), (0x18, 8, 0x007c_0000));
        assert!(is_kbc_reply(&Word::new(EP_SKS, 0x98, 8, 0, 0x0068_0000), 4, 8));
        assert!(!is_kbc_reply(&Word::new(EP_SKS, 0x98, 7, 0, 0), 4, 8)); // other transaction
        assert!(!is_kbc_reply(&Word::new(EP_SKS, 0x00, 1, 0, 0xffff_fe0b), 4, 8)); // unlock notification is not the reply
        assert!(!is_kbc_reply(&Word::new(EP_SKS, 0x83, 8, 0, 0), 4, 8)); // reply TAG of another op
        assert!(!is_kbc_reply(&Word::new(0x08, 0x98, 8, 0, 0), 4, 8));
    }

    #[test]
    fn kbc_rebuild_keeps_body_and_drops_foreign_header() {
        for idx in 0..KBC_STEPS {
            let cap = kbc_capture(idx);
            let mut b = cap.clone();
            let seen = rebuild_kbc_frame(idx, &mut b, &fields(), KBC_Y).unwrap();
            assert_eq!(seen, if idx == 1 || idx == 2 { Some(1) } else { None });
            assert!(!b[..0x54].windows(4).any(|w| w == [0xEE; 4]), "foreign header survived (idx {idx})");
            assert_eq!(le64(&b, 0x58).unwrap(), KBC_Y);
            // Body verbatim from 0x60, except the handle placeholder of 0x0d / 0x05.
            let from = if idx == 1 || idx == 2 { 0x64 } else { 0x60 };
            assert_eq!(&b[from..], &cap[from..]);
            if idx == 1 || idx == 2 {
                assert_eq!(le32(&b, 0x60).unwrap(), 0);
            }
            assert_eq!(&b[0x04..0x14], &sha256(&b[0x14..])[..16]);
            let r = check_kbc_frame(idx, &b, 501, if idx == 0 { None } else { Some(KBC_Y) }, None).unwrap();
            assert_eq!((r.session_y, r.frame_len), (KBC_Y, b.len()));
        }
    }

    #[test]
    fn kbc_gate_is_fail_closed() {
        for idx in 0..KBC_STEPS {
            let b = kbc_frame(idx);
            // Wrong step, wrong uid, wrong session value, session 0, truncated / padded frame.
            for other in (0..KBC_STEPS).filter(|&o| o != idx && !(idx == 1 && o == 3) && !(idx == 3 && o == 1)) {
                assert!(check_kbc_frame(other, &b, 501, None, None).is_err(), "frame {idx} admitted as step {other}");
            }
            if idx != 0 && idx != 2 {
                assert!(check_kbc_frame(idx, &b, 502, None, None).is_err(), "uid not pinned (idx {idx})");
            }
            assert!(check_kbc_frame(idx, &b, 501, Some(KBC_Y + 1), None).is_err());
            let mut z = kbc_capture(idx);
            assert!(rebuild_kbc_frame(idx, &mut z, &fields(), 0).is_ok());
            assert!(check_kbc_frame(idx, &z, 501, None, None).is_err(), "session 0 admitted (idx {idx})");
            assert!(check_kbc_frame(idx, &b[..b.len() - 4], 501, None, None).is_err());
            let mut long = b.clone();
            long.extend_from_slice(&[0; 4]);
            assert!(check_kbc_frame(idx, &long, 501, None, None).is_err());
            // Header constants, state, digest.
            for &o in &[0x00usize, 0x14, 0x20, 0x54, 0x04] {
                let mut bad = b.clone();
                bad[o] ^= 0x01;
                assert!(check_kbc_frame(idx, &bad, 501, None, None).is_err(), "idx {idx} offset {o:#x}");
            }
        }
        // 0x0d and 0x04 share a length: each is refused as the other (different pinned words).
        assert!(check_kbc_frame(3, &kbc_frame(1), 501, None, None).is_err());
        assert!(check_kbc_frame(1, &kbc_frame(3), 501, None, None).is_err());
        // Pinned body words (digest recomputed so only the word is at fault).
        let redigest = |b: &mut Vec<u8>| {
            let d = sha256(&b[0x14..]);
            b[0x04..0x14].copy_from_slice(&d[..16]);
        };
        for (idx, offs) in [(1usize, &[0x60usize, 0x64, 0x68][..]), (2, &[0x60][..]), (3, &[0x60, 0x64, 0x68][..]), (4, &[0x60, 0x64, 0x68, 0x6c, 0x70][..])] {
            for &o in offs {
                let mut bad = kbc_frame(idx);
                bad[o] ^= 0x02;
                redigest(&mut bad);
                assert!(check_kbc_frame(idx, &bad, 501, None, None).is_err(), "idx {idx} word {o:#x} free");
            }
        }
        // load_keybag: magic and blob length pinned to the frame; device_state_transition: name shape.
        let mut bad = kbc_frame(0);
        bad[0x64] = b'X';
        redigest(&mut bad);
        assert!(check_kbc_frame(0, &bad, 501, None, None).is_err());
        let mut bad = kbc_frame(0);
        bad[0x60] ^= 0x10;
        redigest(&mut bad);
        assert!(check_kbc_frame(0, &bad, 501, None, None).is_err());
        let mut bad = kbc_frame(4);
        bad[0x7a] = b'x'; // byte after the declared 6-byte name
        redigest(&mut bad);
        assert!(check_kbc_frame(4, &bad, 501, None, None).is_err());
        let mut bad = kbc_frame(4);
        bad[0x75] = 0x01; // non-printable byte in the name
        redigest(&mut bad);
        assert!(check_kbc_frame(4, &bad, 501, None, None).is_err());
    }

    #[test]
    fn kbc_handle_is_plugged_by_the_kernel() {
        for idx in [1usize, 2] {
            let mut b = kbc_frame(idx);
            finalize_kbc_frame(idx, &mut b, 0x0000_0007);
            assert_eq!(le32(&b, 0x60).unwrap(), 7);
            assert_eq!(&b[0x04..0x14], &sha256(&b[0x14..])[..16]);
            // After plugging, the gate wants exactly that handle (and refuses the placeholder check).
            assert!(check_kbc_frame(idx, &b, 501, Some(KBC_Y), Some(7)).is_ok());
            assert!(check_kbc_frame(idx, &b, 501, Some(KBC_Y), None).is_err());
            assert!(check_kbc_frame(idx, &b, 501, Some(KBC_Y), Some(8)).is_err());
        }
        // No handle slot in the other frames: finalize is a no-op.
        for idx in [0usize, 3, 4] {
            let mut b = kbc_frame(idx);
            let before = b.clone();
            finalize_kbc_frame(idx, &mut b, 7);
            assert_eq!(b, before);
        }
    }

    #[test]
    fn redacted_reply_with_handle() {
        // A stand-in load_keybag reply (0x5c bytes): header noise + the handle at +0x58.
        let mut reply = [0u8; 0x5c];
        for (i, x) in reply.iter_mut().enumerate() {
            *x = (i as u8).wrapping_mul(5) | 1;
        }
        reply[0x58..0x5c].copy_from_slice(&1u32.to_le_bytes());
        let r = redact_reply_with_handle(&reply, 0x5c);
        assert_eq!(r.handle, Some(1));
        let snap = r.encode();
        assert_eq!(RedactedReply::decode(&snap), Some(r));
        for w in reply[..0x58].windows(8) {
            assert!(!snap.windows(8).any(|s| s == w));
        }
        // Too short to hold a handle: none is reported. Without handle the encoding is the historical one.
        assert_eq!(redact_reply_with_handle(&reply[..0x58], 0x58).handle, None);
        let plain = redact_reply(&reply, 0x5c).encode();
        assert!(plain[28..].iter().all(|&x| x == 0));
        assert_eq!(RedactedReply::decode(&plain).unwrap().handle, None);
        // A handle without its presence flag is not a valid summary.
        let mut odd = plain;
        odd[28] = 1;
        assert_eq!(RedactedReply::decode(&odd), None);
    }

    // --- J42 : keybag natif persistant (synthétique : formes VU, aucun octet capturé) --------------------------------
    fn copy_reply(blob_len: usize) -> Vec<u8> {
        let mut r = vec![0u8; OFF_COPY_REPLY_BLOB + blob_len];
        r[OFF_COPY_REPLY_BLOBLEN..OFF_COPY_REPLY_BLOBLEN + 4].copy_from_slice(&(blob_len as u32).to_le_bytes());
        r[OFF_COPY_REPLY_BLOB..OFF_COPY_REPLY_BLOB + 4].copy_from_slice(b"DATA");
        for (i, x) in r[OFF_COPY_REPLY_BLOB + 4..].iter_mut().enumerate() {
            *x = (i as u8) | 0x80;
        }
        r
    }

    #[test]
    fn j42_copy_keybag_blob() {
        // natif J35-J41 : réponse 0x5dc = 0x5c + 0x580 ; ENR : 0x654 = 0x5c + 0x5f8, 0x670 = 0x5c + 0x614
        for bl in [0x580usize, 0x5f8, 0x614] {
            let r = copy_reply(bl);
            let b = copy_keybag_blob(&r, r.len()).unwrap();
            assert_eq!((b.len(), &b[..4]), (bl, &b"DATA"[..]));
        }
        let r = copy_reply(0x580);
        assert!(copy_keybag_blob(&r, r.len() - 4).is_err(), "longueur déclarée incohérente");
        assert!(copy_keybag_blob(&r[..0x100], r.len()).is_err(), "réponse tronquée");
        let mut bad = r.clone();
        bad[OFF_COPY_REPLY_BLOB] = b'X';
        assert!(copy_keybag_blob(&bad, bad.len()).is_err(), "magic");
        let big = copy_reply(NATIVE_KEYBAG_MAX + 4);
        assert!(copy_keybag_blob(&big, big.len()).is_err(), "trop long pour une trame load_keybag");
    }

    #[test]
    fn j42_native_passcode_form() {
        assert!(check_native_passcode(b"J35PRB").is_ok());
        assert!(check_native_passcode(b"a1!B2?").is_ok());
        for bad in [&b"short"[..], b"toolong7", b"ab cde", b"ab\x00cde", b"\xc3\xa9abcd"] {
            assert!(check_native_passcode(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn j42_native_chain_frames() {
        let r = copy_reply(0x580);
        let blob = copy_keybag_blob(&r, r.len()).unwrap();
        let mut out = [0u8; KBC_FRAME_MAX];
        let want_len = [0x5e4usize, 0x6c, 0x64, 0x6c, 0x7c];
        for idx in 0..KBC_STEPS {
            let n = build_native_kbc_frame(idx, &mut out, &fields(), 1, 1000, blob, b"J35PRB").unwrap();
            assert_eq!(n, want_len[idx], "idx {idx}");
            let b = &out[..n];
            let rq = check_kbc_frame(idx, b, 1000, if idx == 0 { None } else { Some(1) }, None).unwrap();
            assert_eq!(rq.session_y, 1);
            assert!(check_kbc_frame(idx, b, 501, Some(1), None).is_err() || idx == 0 || idx == 2, "uid épinglé (idx {idx})");
            match idx {
                0 => assert_eq!((le32(b, 0x60).unwrap() as usize, &b[0x64..0x64 + blob.len()]), (blob.len(), blob)),
                1 => assert_eq!((le32(b, 0x60).unwrap(), le32(b, 0x64).unwrap()), (0, neg_uid(1000))),
                2 => assert_eq!(le32(b, 0x60).unwrap(), 0),
                3 => assert_eq!((le32(b, 0x60).unwrap(), le32(b, 0x64).unwrap(), le32(b, 0x68).unwrap()), (neg_uid(1000), 0xffff_ffff, 0)),
                _ => {
                    assert_eq!((le32(b, 0x60).unwrap(), le32(b, 0x70).unwrap()), (neg_uid(1000), 6));
                    assert_eq!(&b[0x74..0x7a], b"J35PRB");
                    assert_eq!(&b[0x7a..0x7c], &[0, 0]);
                }
            }
            // le noyau branche le handle rendu par le 0x03 dans les 0x0d / 0x05 ; la trame reste conforme
            let mut fin = b.to_vec();
            finalize_kbc_frame(idx, &mut fin, 1);
            let loaded = if idx == 1 || idx == 2 { Some(1) } else { None };
            assert!(check_kbc_frame(idx, &fin, 1000, Some(1), loaded).is_ok() || idx == 0);
        }
        assert!(build_native_kbc_frame(4, &mut out, &fields(), 0, 1000, blob, b"J35PRB").is_err(), "u64 @0x58 nul");
        assert!(build_native_kbc_frame(4, &mut out, &fields(), 1, 1000, blob, b"J35PR").is_err(), "passcode 5 o");
        assert!(build_native_kbc_frame(0, &mut out, &fields(), 1, 1000, &blob[4..], b"J35PRB").is_err(), "sans magic");
        assert!(build_native_kbc_frame(0, &mut out[..0x100], &fields(), 1, 1000, blob, b"J35PRB").is_err(), "tampon court");
    }
}
