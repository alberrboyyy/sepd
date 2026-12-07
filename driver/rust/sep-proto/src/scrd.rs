//! scrd (EP 0x0a) — the ACM credential-manager endpoint. J20-A: the **ContextCreate** command (SCRD category 0x24),
//! the FIRST scrd words the native driver ever emits (scrd has only ever been opened and listened to until now).
//!
//! **Source** : `docs/acm_token.md` §11 (the SCRD command FRAME) and §12 (the mailbox ENVELOPE, reversed from the real
//! send path `sendSEPMessage`/`handleSEPMessage` in `macos/kernel.macho`, bundle `AppleCredentialManager`, 13.7.8).
//! The whole envelope here is **VU** now — §12 replaces the earlier INTERPRÉTÉ guess that produced SILENCE on hardware
//! (B0a stayed zero). The three VU corrections (§12.0), each enough to cause that silence, are baked in below:
//!   1. the OOL **length lives in bits 16-31** of the mailbox word (NOT in DATA); the earlier `DATA=len<<16` left the
//!      real length field at 0, so the SEP read 0 OOL bytes.
//!   2. **TAG = 3** for a command that expects a reply (ContextCreate returns 21 bytes); TAG = 1 = fire-and-forget.
//!   3. an **INIT message must be sent once** before any command (`_performCommand` flag +0x179).
//!   Also: there is **no transaction counter** in the word — `DATA (bits 32-63) = 0` for every ACM command; and the
//!   OOL is the **raw SCRD frame** (NO IPC v2 header, NO digest), unlike the sks (0x12) path (§12.3).
//!
//! Mailbox word layout (VU §12.2, confirmed in both directions by `handleSEPMessage`): bits 0-7 endpoint = 0x0a,
//! bits 8-15 TAG (`request`), bits 16-31 `length` (u16 = OOL byte count), bits 32-63 `info`/DATA (= 0 on send,
//! = status on the reply). In terms of `Word::new(ep, tag, type, param, data)` where `type`=bits 16-23 and
//! `param`=bits 24-31, the u16 length is split low-byte into `type`, high-byte into `param`, and `data` = 0.
//!
//! **Still INTERPRÉTÉ** (§12.9, non-blocking): the endpoint byte being filled with 0x0a by the scrd endpoint object
//! (AppleSEPManager, not disassembled) and the meaning of the init's cat 0x0a / cmd 0x28. Nothing is `vérifié` on
//! hardware; nothing is copied from Apple code. `no_std`, no allocation: this file is also included as is by the kernel
//! module (`kmod/sep_native.rs`), which uses `init_cmd`/`context_create_cmd` (it provides the constant bytes itself),
//! `scrd_word`, `ScrdCtxGate`, `is_scrd_reply` and `parse_context_create_reply`.
use crate::word::Word;

/// scrd endpoint number (VU `docs/messages.md`; `ks_gate::EP_SCRD`; asserted `== 10` by `handleSEPMessage`, §12.2).
pub const EP_SCRD: u8 = 0x0a;

// --- mailbox TAG (`request`, bits 8-15) — VU §12.4 ---------------------------------------------------------------
/// TAG of a fire-and-forget command (no reply): the INIT uses it. VU §12.4 (`csinc`, branch with no output buffer).
pub const TAG_INIT: u8 = 1;
/// TAG of a command that expects a reply (ContextCreate returns 21 bytes → output buffer present). VU §12.4.
/// The reply echoes this SAME TAG (NOT `| 0x80`): a scrd reply is `{ep 0x0a, TAG 3, length 0x15}` (§12.2/§12.7).
pub const TAG_CMD: u8 = 3;

// --- the SCRD command frame (8-byte header) — VU `acm_token.md` §11.0/§11.1 (frame) + §12.5 (init) ----------------
/// SCRD magic. The Apple symbol is `'SCRD'`, written as the **u32 little-endian `0x53435244`**, so the four bytes ON
/// THE WIRE are `44 52 43 53` ("DRCS" in ASCII). VU §11.0 / §12.5.
pub const SCRD_MAGIC: u32 = 0x5343_5244;

/// Category byte (frame +0x04) of ContextCreate = the RMIO selector 0x24. VU §11.1.
pub const CAT_CONTEXT_CREATE: u8 = 0x24;
/// Fallback category (frame +0x04) if 0x24 is refused with `kACMErrorBadParameter`: selector 1 (reply 17 bytes). VU
/// §11.1/§12.6. Not emitted by the J20-A probe (it sends 0x24 only); the mailbox word is identical, only +0x04 changes.
pub const CAT_CONTEXT_CREATE_FALLBACK: u8 = 0x01;
/// ContextCreate frame: command byte (+0x05) 0, sub-command (+0x06) 0, version (+0x07) 1. VU §11.1.
pub const CTX_CMD: u8 = 0x00;
pub const CTX_SUBCMD: u8 = 0x00;
pub const CTX_VERSION: u8 = 0x01;

/// INIT frame bytes (VU §12.5): category 0x0a, command 0x28, sub-command 0, **version 0** (≠ 1 of normal frames). The
/// sense of cat 0x0a / cmd 0x28 (scrd announce/connect) is **INTERPRÉTÉ**; the bytes themselves are VU.
pub const CAT_INIT: u8 = 0x0a;
pub const CMD_INIT: u8 = 0x28;
pub const SUBCMD_INIT: u8 = 0x00;
pub const VERSION_INIT: u8 = 0x00;

/// Length of each SCRD command frame used here (init and ContextCreate): the 8-byte header, no payload. VU §11.1/§12.5.
pub const SCRD_CMD_LEN: usize = 8;
/// Length of the ContextCreate reply (`ACMCmdResponse_ContextCreate`): 21 bytes (0x15) for category 0x24. VU §11.1/§12.6.
pub const CTX_CREATE_REPLY_LEN: usize = 0x15;
/// The reusable context handle is the FIRST 16 bytes of the reply OOL. VU §11.1 (`ldr q0,[resp] ; str q0,[handle]`).
pub const CTX_CREATE_HANDLE_LEN: usize = 16;

/// The 8 INIT bytes (`44 52 43 53 0A 28 00 00`). Sent ONCE, before any command (VU §12.5). Every byte VU.
pub const fn init_cmd() -> [u8; SCRD_CMD_LEN] {
    let m = SCRD_MAGIC.to_le_bytes();
    [m[0], m[1], m[2], m[3], CAT_INIT, CMD_INIT, SUBCMD_INIT, VERSION_INIT]
}

/// The 8 ContextCreate bytes (`44 52 43 53 24 00 00 01`). No payload, nothing invented. VU §11.1. The kernel provides
/// these bytes itself (no userland write).
pub const fn context_create_cmd() -> [u8; SCRD_CMD_LEN] {
    let m = SCRD_MAGIC.to_le_bytes();
    [m[0], m[1], m[2], m[3], CAT_CONTEXT_CREATE, CTX_CMD, CTX_SUBCMD, CTX_VERSION]
}

/// The mailbox word that carries a scrd command of `cmd_len` OOL bytes with `tag` (TAG_INIT = fire-and-forget, TAG_CMD
/// = reply expected). VU §12.2: `{ep 0x0a | TAG | length16 (bits 16-31) | DATA 0}`. The u16 `length` is split into
/// `type` (low byte) and `param` (high byte); `data` is 0 (no transaction counter — that is the key fix vs the old
/// `DATA = len<<16` envelope that produced SILENCE).
pub const fn scrd_word(tag: u8, cmd_len: usize) -> Word {
    Word::new(EP_SCRD, tag, (cmd_len & 0xff) as u8, ((cmd_len >> 8) & 0xff) as u8, 0)
}

/// The OOL length carried by a scrd mailbox word (bits 16-31 = `type` | `param`<<8). VU §12.2.
pub const fn scrd_len(w: &Word) -> u16 {
    (w.ty as u16) | ((w.param as u16) << 8)
}

/// `true` iff `w` is a scrd **reply** to our ContextCreate: EP 0x0a, TAG echoed as `TAG_CMD` (3 — NOT `| 0x80`).
///
/// VU hardware (run J20-A, 2026-12-07, `logs/20261207-064852…` kernel.log:381): the reply word is
/// `0a 03 00 40 5e 00 00 00` — ep 0x0a, TAG 3, a **flags byte** in the `param` slot (here 0x40) and a **DATA32**
/// (here 0x5e = 94) — and the reply OOL B0a stayed ENTIRELY ZERO. This REFUTES the earlier §11/§12 model (a 21-byte
/// `length 0x15` reply with a 16-byte handle at OOL +0): ContextCreate returns NOTHING in OOL; its result is inline in
/// the word (`param` flags + `data`). So the matcher no longer keys on length — direction (RX) + EP + TAG 3 identify
/// the reply. Read the flags with [`scrd_reply_flags`] and the value with `w.data`; the meaning is INTERPRÉTÉ (reverse
/// in `acm_token.md` §13 — likely "context ready, external form is `data` bytes → fetch via GetData").
pub fn is_scrd_reply(w: &Word) -> bool {
    w.ep == EP_SCRD && w.tag == TAG_CMD
}

/// The flags byte of a scrd reply (the `param` slot; 0x40 in the J20-A ContextCreate reply). VU J20-A; sense INTERPRÉTÉ.
pub const fn scrd_reply_flags(w: &Word) -> u8 {
    w.param
}

/// Reads the 16-byte context handle from a ContextCreate reply OOL snapshot (B0a), when it is at least the VU 21-byte
/// `ACMCmdResponse_ContextCreate`: `+0x00` handle[16], `+0x10` status u8, `+0x11` u32 (VU §11.1/§12.6). The handle = the
/// first 16 bytes. The reply is the RAW OOL (no IPC header, §12.3), so it starts at B0a +0. `None` if the snapshot is
/// shorter than a full reply.
pub fn parse_context_create_reply(b: &[u8]) -> Option<[u8; CTX_CREATE_HANDLE_LEN]> {
    if b.len() < CTX_CREATE_REPLY_LEN {
        return None;
    }
    let mut h = [0u8; CTX_CREATE_HANDLE_LEN];
    h.copy_from_slice(&b[..CTX_CREATE_HANDLE_LEN]);
    Some(h)
}

/// Maximum number of words J20-A ever sends to scrd: the INIT then the ContextCreate. VU §12.5 (init 1×) + §12.6.
pub const SCRD_MAX_WORDS: u8 = 2;

/// Send gate for scrd: admits the words J20-A sends (INIT then ContextCreate), ONE at a time, each exactly once, ONLY
/// on EP 0x0a, and never more than `SCRD_MAX_WORDS` total. Mirrors the sks gates but hard-pins the endpoint to scrd and
/// is re-armed between the init and the command — so it can only ever admit those two armed words, in order, once each.
/// This is the defence-in-depth door for EP 0x0a.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrdCtxGate {
    armed: bool,
    word: Word,
    sent: u8,
}

impl ScrdCtxGate {
    /// A gate that admits nothing.
    pub const fn closed() -> Self {
        ScrdCtxGate { armed: false, word: Word::new(0, 0, 0, 0, 0), sent: 0 }
    }
    /// Arms the gate for exactly `word` (must be on EP 0x0a, else it will never admit). No effect once the budget of
    /// `SCRD_MAX_WORDS` is spent (fail-closed).
    pub fn arm(&mut self, word: Word) {
        if self.sent < SCRD_MAX_WORDS {
            self.armed = true;
            self.word = word;
        }
    }
    /// `true` (and the slot is consumed) iff `w` is on EP 0x0a, equals the currently armed word, and the budget is not
    /// spent — the first time this exact word is presented.
    pub fn admit(&mut self, w: &Word) -> bool {
        let ok = self.armed && self.sent < SCRD_MAX_WORDS && self.word.ep == EP_SCRD && *w == self.word;
        if ok {
            self.armed = false;
            self.sent += 1;
        }
        ok
    }
    pub fn sent(&self) -> u8 {
        self.sent
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_bytes_are_the_vu_frames() {
        // ContextCreate frame: VU `acm_token.md` §11.1 — `44 52 43 53 24 00 00 01`.
        assert_eq!(context_create_cmd(), [0x44, 0x52, 0x43, 0x53, 0x24, 0x00, 0x00, 0x01]);
        // INIT frame: VU §12.5 — `44 52 43 53 0A 28 00 00` (cat 0x0a, cmd 0x28, sub 0, ver 0).
        assert_eq!(init_cmd(), [0x44, 0x52, 0x43, 0x53, 0x0a, 0x28, 0x00, 0x00]);
        assert_eq!(SCRD_CMD_LEN, 8);
        assert_eq!(SCRD_MAGIC.to_le_bytes(), [0x44, 0x52, 0x43, 0x53]); // u32 LE → "DRCS" on the wire
        assert_eq!((CAT_CONTEXT_CREATE, CTX_CMD, CTX_SUBCMD, CTX_VERSION), (0x24, 0, 0, 1));
        assert_eq!((CAT_INIT, CMD_INIT, SUBCMD_INIT, VERSION_INIT), (0x0a, 0x28, 0, 0));
        assert_eq!(CAT_CONTEXT_CREATE_FALLBACK, 0x01);
    }

    #[test]
    fn mailbox_words_are_the_vu_envelope() {
        // VU §12.6: INIT = {ep 0x0a, TAG 1, length 8 (bits 16-31 → type 0x08, param 0), DATA 0}.
        assert_eq!(scrd_word(TAG_INIT, SCRD_CMD_LEN), Word::new(0x0a, 0x01, 0x08, 0x00, 0));
        // ContextCreate = {ep 0x0a, TAG 3, length 8, DATA 0}.
        assert_eq!(scrd_word(TAG_CMD, SCRD_CMD_LEN), Word::new(0x0a, 0x03, 0x08, 0x00, 0));
        // The key fix: the length is in bits 16-31 (type/param), NOT in DATA; DATA stays 0 (no transaction counter).
        let w = scrd_word(TAG_CMD, SCRD_CMD_LEN);
        assert_eq!(scrd_len(&w), 8);
        assert_eq!(w.data, 0);
        // A reply-sized length 0x15 would encode as type 0x15, param 0.
        assert_eq!(scrd_word(TAG_CMD, CTX_CREATE_REPLY_LEN), Word::new(0x0a, 0x03, 0x15, 0x00, 0));
        assert_eq!((TAG_INIT, TAG_CMD), (1, 3));
    }

    #[test]
    fn reply_matching_and_handle() {
        // Reply: EP 0x0a, TAG 3 (echo, NOT |0x80). VU J20-A: the actual reply word is `0a 03 00 40 5e 00 00 00`
        // (flags 0x40 in param, DATA 0x5e) — length is NOT 0x15, so the matcher keys on EP+TAG only (direction = RX).
        assert!(is_scrd_reply(&Word::new(0x0a, 0x03, 0x00, 0x40, 0x5e))); // the VU J20-A ContextCreate reply
        assert_eq!(scrd_reply_flags(&Word::new(0x0a, 0x03, 0x00, 0x40, 0x5e)), 0x40);
        assert!(is_scrd_reply(&Word::new(0x0a, 0x03, 0x15, 0x00, 0x12))); // length is no longer a discriminator
        assert!(!is_scrd_reply(&Word::new(0x0a, 0x01, 0x15, 0x00, 0))); // wrong TAG (init, fire-and-forget)
        assert!(!is_scrd_reply(&Word::new(0x0a, 0x83, 0x15, 0x00, 0))); // NOT the |0x80 sks convention
        assert!(!is_scrd_reply(&Word::new(0x12, 0x03, 0x15, 0x00, 0))); // wrong EP (sks, not scrd)
        // Handle = first 16 bytes of a >= 21-byte reply OOL; shorter snapshots yield None.
        let mut snap = [0u8; 0x80];
        for (i, x) in snap.iter_mut().enumerate() {
            *x = i as u8;
        }
        assert_eq!(&parse_context_create_reply(&snap).unwrap()[..], &snap[..16]);
        assert!(parse_context_create_reply(&snap[..20]).is_none());
        assert!(parse_context_create_reply(&snap[..21]).is_some());
    }

    #[test]
    fn gate_admits_init_then_create_once_each() {
        let mut g = ScrdCtxGate::closed();
        let init = scrd_word(TAG_INIT, SCRD_CMD_LEN);
        let ctx = scrd_word(TAG_CMD, SCRD_CMD_LEN);
        assert!(!g.admit(&init), "closed");
        // INIT first.
        g.arm(init);
        assert!(!g.admit(&ctx), "wrong word (create before init armed)");
        assert!(!g.admit(&Word::new(0x12, 0x01, 0x08, 0, 0)), "wrong EP");
        assert!(g.admit(&init));
        assert_eq!(g.sent(), 1);
        assert!(!g.admit(&init), "init twice");
        // Then ContextCreate.
        g.arm(ctx);
        assert!(!g.admit(&init), "init again after re-arm");
        assert!(g.admit(&ctx));
        assert_eq!(g.sent(), 2);
        assert!(!g.admit(&ctx), "create twice");
        // Budget spent: arming a third word has no effect.
        g.arm(scrd_word(TAG_CMD, 4));
        assert!(!g.admit(&scrd_word(TAG_CMD, 4)), "no third word");
        // A gate armed with a non-scrd word never admits (EP hard-pinned).
        let mut g2 = ScrdCtxGate::closed();
        g2.arm(Word::new(0x12, 0x03, 0x08, 0, 0));
        assert!(!g2.admit(&Word::new(0x12, 0x03, 0x08, 0, 0)));
    }
}
