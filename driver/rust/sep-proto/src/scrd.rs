//! scrd (EP 0x0a) — the ACM credential-manager endpoint. J20-A: the **ContextCreate** command (SCRD category 0x24),
//! the FIRST scrd word the native driver ever emits (scrd has only ever been opened and listened to until now).
//!
//! **Source** : `docs/acm_token.md` §11 (reverse of `macos/kernel.macho`, bundle `AppleCredentialManager`, 13.7.8).
//! Two very different confidence levels live here, flagged on EVERY item:
//!   - **VU** (read at disassembly of the SCRD command builder `_LibCall_BuildCommand` / the SEP-side
//!     `_ProcessRawCommand`): the 8-byte SCRD command frame of ContextCreate — magic, category, cmd, subcmd,
//!     version — and the reply layout (21 bytes: 16-byte handle + status + u32). ZERO unknown byte in the frame.
//!   - **INTERPRÉTÉ** (NEVER captured on the wire — this is exactly what the J20-A probe is meant to decide): the
//!     MAILBOX ENVELOPE that carries that 8-byte frame on EP 0x0a. The hypothesis (from `acm_token.md` §7.5 "scrd
//!     RMIO TAG 0x01" + analogy with the sks RPC): **EP 0x0a, TAG 0x01, TYPE = transaction counter, DATA =
//!     cmd_len << 16**, the frame in OOL A, the reply paired as `TAG 0x81` with 21 bytes in OOL B. If the envelope
//!     is wrong the SEP simply does not answer (silence = benign, fail-closed). That is the whole point of the probe.
//!
//! Nothing here is `vérifié` on hardware; nothing is copied from Apple code. `no_std`, no allocation: this file is
//! also included as is by the kernel module (`kmod/sep_native.rs`), which uses `context_create_cmd` (it provides the
//! 8 constant bytes itself — no userland write), `scrd_word`, `ScrdCtxGate`, `is_scrd_reply` and
//! `parse_context_create_reply`.
use crate::word::Word;

/// scrd endpoint number (VU `docs/messages.md`; `ks_gate::EP_SCRD`).
pub const EP_SCRD: u8 = 0x0a;

// --- the SCRD command frame (8-byte header, ContextCreate has NO payload) — VU `acm_token.md` §11.0/§11.1 ----------
/// SCRD magic. The Apple symbol is `'SCRD'`, written by the builder as the **u32 little-endian `0x53435244`**, so the
/// four bytes ON THE WIRE are `44 52 43 53` (which read as ASCII "DRCS"). VU §11.0 (`str w8,[x19]` with w8 = 0x53435244).
pub const SCRD_MAGIC: u32 = 0x5343_5244;
/// Category byte (wire +0x04) of ContextCreate = the RMIO selector 0x24. VU §11.1.
pub const CAT_CONTEXT_CREATE: u8 = 0x24;
/// Fallback category (wire +0x04) if 0x24 is refused with `kACMErrorBadParameter`: RMIO selector 1. VU §11.1
/// (`mov w1,#1`; corrects §10.4's wrong "0x14"). Not emitted by the J20-A probe (it sends 0x24 only), kept for ref.
pub const CAT_CONTEXT_CREATE_FALLBACK: u8 = 0x01;
/// Command byte (wire +0x05). Hard-wired to 0 by `ACMKernelTransport` for EVERY command. VU §11.0.
pub const SCRD_CMD: u8 = 0x00;
/// Sub-command byte (wire +0x06). Hard-wired to 0. VU §11.0.
pub const SCRD_SUBCMD: u8 = 0x00;
/// Version byte (wire +0x07) = 1. VU §11.0 (`strb #1,[x19,#7]`).
pub const SCRD_VERSION: u8 = 0x01;

/// Length of the ContextCreate command: the 8-byte header, no payload. VU §11.1.
pub const CTX_CREATE_CMD_LEN: usize = 8;
/// Length of the ContextCreate reply (`ACMCmdResponse_ContextCreate`): 21 bytes (0x15) for category 0x24
/// (17 for the 0x01 fallback). VU §11.1.
pub const CTX_CREATE_REPLY_LEN: usize = 0x15;
/// The reusable context handle is the FIRST 16 bytes of the reply. VU §11.1 (`ldr q0,[resp] ; str q0,[handle]`).
pub const CTX_CREATE_HANDLE_LEN: usize = 16;

// --- mailbox envelope on EP 0x0a — INTERPRÉTÉ (never captured; the probe decides) ----------------------------------
/// Mailbox TAG of a scrd request. INTERPRÉTÉ (`acm_token.md` §7.5 "scrd RMIO TAG 0x01"); not captured for a request we
/// emit. If wrong, the SEP stays silent (fail-closed).
pub const SCRD_TAG: u8 = 0x01;
/// Mailbox TAG of a scrd reply (= request TAG | 0x80). INTERPRÉTÉ (analogy with the sks reply convention).
pub const SCRD_REPLY_TAG: u8 = SCRD_TAG | 0x80; // 0x81

/// Transaction counter (mailbox TYPE) of the J20-A ContextCreate. INTERPRÉTÉ: the native A1 chain is getcap 1,
/// set_env 2, create_keybag 3, copy_keybag 4, make_system_keybag 5, change_lock_state 6 — so, IF the SEP transaction
/// counter is GLOBAL to the boot (as the sks stream was, `ks_gate::sks_fields`), ContextCreate is the 7th. **INCONNU**
/// whether that counter is shared across endpoints (EP 0x0a vs 0x12) or per-endpoint (then 1 would be right); 7 is the
/// probe's hypothesis. A wrong counter just means the paired reply is not matched (silence, benign).
pub const SCRD_CTX_TXN_AFTER_A1: u8 = 7;

/// The exact 8 bytes of the ContextCreate command (`44 52 43 53 24 00 00 01`). Every byte VU (`acm_token.md` §11.1);
/// no payload, nothing invented. The kernel provides these bytes itself (no userland write).
pub const fn context_create_cmd() -> [u8; CTX_CREATE_CMD_LEN] {
    let m = SCRD_MAGIC.to_le_bytes();
    [m[0], m[1], m[2], m[3], CAT_CONTEXT_CREATE, SCRD_CMD, SCRD_SUBCMD, SCRD_VERSION]
}

/// The mailbox word that carries a scrd command of `cmd_len` bytes with transaction counter `txn`. **INTERPRÉTÉ**:
/// EP 0x0a, TAG 0x01, TYPE = `txn`, DATA = `cmd_len << 16` (the OOL-A length, as the sks RPC words encode it,
/// `ks_gate::sks_fields`). The envelope is the hypothesis the J20-A probe tests; the 8 command bytes it points at are VU.
pub const fn scrd_word(txn: u8, cmd_len: usize) -> Word {
    Word::new(EP_SCRD, SCRD_TAG, txn, 0, (cmd_len as u32) << 16)
}

/// `true` iff `w` looks like a scrd reply to our ContextCreate: EP 0x0a, TAG bit 7 set, TYPE = our transaction counter.
/// INTERPRÉTÉ (same reply-matching shape as the sks replies, `sks_keybag::is_*_reply`).
pub fn is_scrd_reply(w: &Word, txn: u8) -> bool {
    w.ep == EP_SCRD && w.tag & 0x80 != 0 && w.ty == txn
}

/// Reads the 16-byte context handle from a ContextCreate reply snapshot (OOL B), when the reply is at least the VU
/// 21-byte `ACMCmdResponse_ContextCreate`. VU STRUCTURE (`acm_token.md` §11.1): `+0x00` handle[16], `+0x10` status u8,
/// `+0x11` u32. The handle = the first 16 bytes; the probe only logs it (nothing is reused yet). `None` if the snapshot
/// is shorter than a full reply. The exact OOL-B *wrapping* (offset/padding) is INTERPRÉTÉ: we assume the reply starts
/// at OOL B +0 (as the sks replies' bodies did), so the handle is `b[0..16]`.
pub fn parse_context_create_reply(b: &[u8]) -> Option<[u8; CTX_CREATE_HANDLE_LEN]> {
    if b.len() < CTX_CREATE_REPLY_LEN {
        return None;
    }
    let mut h = [0u8; CTX_CREATE_HANDLE_LEN];
    h.copy_from_slice(&b[..CTX_CREATE_HANDLE_LEN]);
    Some(h)
}

/// Send gate for scrd: admits EXACTLY one word, set when armed, once (anti-replay), and ONLY on EP 0x0a. Mirrors the
/// sks gates (`sks_keybag::VarWordGate`) but hard-pins the endpoint to scrd — so it can never admit anything but the
/// one armed ContextCreate word, and never on another endpoint. This is the defence-in-depth door for EP 0x0a.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrdCtxGate {
    armed: bool,
    used: bool,
    word: Word,
}

impl ScrdCtxGate {
    /// A gate that admits nothing.
    pub const fn closed() -> Self {
        ScrdCtxGate { armed: false, used: false, word: Word::new(0, 0, 0, 0, 0) }
    }
    /// Arms the gate for exactly `word` (must be on EP 0x0a, else it will never admit).
    pub fn arm(&mut self, word: Word) {
        if !self.used {
            self.armed = true;
            self.word = word;
        }
    }
    /// `true` (and the gate closes for good) iff `w` is on EP 0x0a and equals the armed word, the first time.
    pub fn admit(&mut self, w: &Word) -> bool {
        let ok = self.armed && !self.used && self.word.ep == EP_SCRD && *w == self.word;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_bytes_are_the_vu_frame() {
        // VU `acm_token.md` §11.1 : `44 52 43 53 24 00 00 01`, 8 bytes, zero payload.
        assert_eq!(context_create_cmd(), [0x44, 0x52, 0x43, 0x53, 0x24, 0x00, 0x00, 0x01]);
        assert_eq!(CTX_CREATE_CMD_LEN, 8);
        // The magic is the u32 LE 0x53435244; on the wire that is "DRCS".
        assert_eq!(SCRD_MAGIC.to_le_bytes(), [0x44, 0x52, 0x43, 0x53]);
        assert_eq!(SCRD_MAGIC, 0x5343_5244);
        assert_eq!(&context_create_cmd()[4..], &[CAT_CONTEXT_CREATE, SCRD_CMD, SCRD_SUBCMD, SCRD_VERSION]);
        assert_eq!((CAT_CONTEXT_CREATE, SCRD_CMD, SCRD_SUBCMD, SCRD_VERSION), (0x24, 0, 0, 1));
        assert_eq!(CAT_CONTEXT_CREATE_FALLBACK, 0x01);
    }

    #[test]
    fn mailbox_word_is_interpreted_envelope() {
        // INTERPRÉTÉ : EP 0x0a, TAG 0x01, TYPE = txn, DATA = cmd_len << 16. For the 8-byte frame, DATA = 0x00080000.
        assert_eq!(scrd_word(7, CTX_CREATE_CMD_LEN), Word::new(0x0a, 0x01, 0x07, 0x00, 0x0008_0000));
        assert_eq!(scrd_word(SCRD_CTX_TXN_AFTER_A1, CTX_CREATE_CMD_LEN).data, 0x0008_0000);
        assert_eq!(SCRD_CTX_TXN_AFTER_A1, 7);
        assert_eq!(scrd_word(1, CTX_CREATE_CMD_LEN).ty, 1); // if the counter were per-EP it would be 1
    }

    #[test]
    fn reply_matching_and_handle() {
        // Reply: EP 0x0a, TAG 0x81 (0x01|0x80), TYPE = our txn.
        assert_eq!(SCRD_REPLY_TAG, 0x81);
        assert!(is_scrd_reply(&Word::new(0x0a, 0x81, 0x07, 0, 0x0015_0000), 7));
        assert!(!is_scrd_reply(&Word::new(0x0a, 0x81, 0x06, 0, 0), 7)); // wrong txn
        assert!(!is_scrd_reply(&Word::new(0x0a, 0x01, 0x07, 0, 0), 7)); // request, bit 7 clear
        assert!(!is_scrd_reply(&Word::new(0x12, 0x81, 0x07, 0, 0), 7)); // wrong EP (sks, not scrd)
        // Handle = first 16 bytes of a >= 21-byte reply; shorter snapshots yield None.
        let mut snap = [0u8; 0x80];
        for (i, x) in snap.iter_mut().enumerate() {
            *x = i as u8;
        }
        let h = parse_context_create_reply(&snap).unwrap();
        assert_eq!(&h[..], &snap[..16]);
        assert!(parse_context_create_reply(&snap[..20]).is_none()); // < 21 bytes = no full reply
        assert!(parse_context_create_reply(&snap[..21]).is_some());
    }

    #[test]
    fn gate_admits_one_scrd_word_once() {
        let mut g = ScrdCtxGate::closed();
        let w = scrd_word(SCRD_CTX_TXN_AFTER_A1, CTX_CREATE_CMD_LEN);
        assert!(!g.admit(&w), "closed");
        g.arm(w);
        // Wrong txn / wrong length / wrong EP are all refused.
        assert!(!g.admit(&scrd_word(6, CTX_CREATE_CMD_LEN)), "wrong txn");
        assert!(!g.admit(&Word::new(0x0a, 0x01, SCRD_CTX_TXN_AFTER_A1, 0, 0x0007_0000)), "wrong length");
        assert!(!g.admit(&Word::new(0x12, 0x01, SCRD_CTX_TXN_AFTER_A1, 0, 0x0008_0000)), "wrong EP");
        assert!(g.admit(&w));
        assert!(g.used());
        assert!(!g.admit(&w), "twice");
        // A gate armed with a non-scrd word never admits (EP hard-pinned).
        let mut g2 = ScrdCtxGate::closed();
        g2.arm(Word::new(0x12, 0x01, 7, 0, 0x0008_0000));
        assert!(!g2.admit(&Word::new(0x12, 0x01, 7, 0, 0x0008_0000)));
    }
}
