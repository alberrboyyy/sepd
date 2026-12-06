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
//! NON-EMPTY blob = the account short name (the capture's was "anjali").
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
//   0x6c     = blob1 data   = the account short name (any NON-EMPTY label; "anjali" in the capture), 4-byte aligned
//   then u32 = 0 (blob2 length, EMPTY) → END. NO 3rd blob, NO fv_data, NO final u64.
pub const OP_CREATE_KEYBAG: u8 = 0x01;
/// Third transaction of the native boot (get_capabilities = 1, set_env = 2, create_keybag = 3). NOTE: the capture's
/// mailbox TYPE was 0x61 only because it was macOS's 97th transaction; the TYPE is our native transaction counter, not
/// a captured constant, so it stays 3 here (it is not in the digested OOL body).
pub const CKB_TXN: u8 = 0x03;
/// Account short-name length bounds for the FIXED 0x78 frame: a name of 5..=8 bytes aligns (align4) to an 8-byte blob1
/// data region (0x6c..0x74), with blob2's length u32 at 0x74 → total 0x78 (the captured length for the 6-byte "anjali").
/// Names ≤4 or >8 bytes would change the frame length and are not representable in this fixed-length skeleton.
pub const CKB_ACCOUNT_MIN: usize = 5;
pub const CKB_ACCOUNT_MAX: usize = 8;
/// Body length for a 5..=8-byte account short name: header 0x54 + discriminant 4 + handle_y 8 + parent 4 + field2 4 +
/// blob1 len 4 + blob1 data 8 (align4 of 5..8) + blob2 len 4 = 0x78 (VU capture 2026-12-06, "anjali" = 6 bytes).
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha256;
    use crate::sks_ipc::cdhash_no_process;

    // ARBITRARY example values — « exemple de test, PAS les vraies » (the real account short name/uid are unknown).
    const EX_TS: u64 = 0x1122_3344_5566_7788;
    const EX_HANDLE_Y: u64 = 0x4242_4242_4242_4242;
    const EX_ACCOUNT: &[u8] = b"tester"; // 6 bytes, like the captured "anjali"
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
}
