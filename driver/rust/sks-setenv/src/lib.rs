//! J9b, userspace side of `sep_native allow_sks=3` (`docs/sks_native_plan.md` §7): builds the SKS `get_capabilities`
//! request (EP 0x12, TAG 0x4d, 0x64 bytes) and then the `set_env` request (TAG 0x2a, 0x470 bytes), and decodes the
//! combined outcome record that `/dev/sep_sks` returns (get_capabilities part followed by set_env part). The frame
//! formats are in `sep_proto::{sks_ipc, sks_setenv}` (written from `docs/sks_protocol.md` §1.6/§1.7, `source: kext`,
//! NOT verified on hardware). Nothing here talks to a device: see `main.rs`.
//!
//! Neutral contextual values (documented choices, none verified on hardware), shared by both frames:
//! - timestamp: the kext calls `_get_usec_time` (clock NOT documented here). Default = CLOCK_MONOTONIC in µs; the
//!   kernel gate does not check this field.
//! - unique id = 0 and uid = 0: the macOS requests are made by the kernel itself at boot (`init_sep_endpoint`), not by
//!   a user process; 0 is the neutral « no process / root » value. Neither is checked by the kernel gate.
//! - cdhash = SHA-1 of the 8 bytes of the unique id (default): AP path « no process » (§1.6.2 « à défaut »).
//!
//! `set_env`-specific value: `cpx-encryption-mode` (blob +0x04). The kext reads it from the device-tree
//! (`IODeviceTree:/defaults`, OF property `cpx-encryption-mode`), 0 when absent. This tool reads
//! `/proc/device-tree/defaults/cpx-encryption-mode` (a u32 big-endian device-tree cell) at runtime, falling back to 0
//! if the node is absent (the Asahi device-tree does not export `/defaults`); `--cpx N` forces a value. Our ADT shows
//! `cpx-encryption-mode = 2` (`traces/20261108-162919_adt/adt.txt`), so the run script forces `--cpx 2`.
use sep_proto::sks_ipc::{self, CdhashKind, GetcapFields, GetcapReply};
use sep_proto::sks_keybag::{self, KeybagFields};
use sep_proto::sks_nulldkey::{self, NulldkeyFields, NulldkeyReply};
use sep_proto::scrd;
use sep_proto::sks_setenv::{self, SetenvFields, SetenvReply};
use sep_proto::word::Word;
use std::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CdhashMode {
    Sha1,
    Zero,
}

fn cdhash(uniqueid: u64, mode: CdhashMode) -> [u8; sks_ipc::CDHASH_LEN] {
    match mode {
        CdhashMode::Sha1 => sks_ipc::cdhash_no_process(uniqueid),
        CdhashMode::Zero => [0; sks_ipc::CDHASH_LEN],
    }
}

pub fn getcap_fields(ts_us: u64, uniqueid: u64, uid: u32, mode: CdhashMode) -> GetcapFields {
    GetcapFields { ts_us, uniqueid, uid, cdhash: cdhash(uniqueid, mode) }
}

pub fn setenv_fields(ts_us: u64, uniqueid: u64, uid: u32, mode: CdhashMode, cpx: u32) -> SetenvFields {
    SetenvFields { ts_us, uniqueid, uid, cdhash: cdhash(uniqueid, mode), cpx }
}

pub fn nulldkey_fields(ts_us: u64, uniqueid: u64, uid: u32, mode: CdhashMode) -> NulldkeyFields {
    NulldkeyFields { ts_us, uniqueid, uid, cdhash: cdhash(uniqueid, mode) }
}

pub fn keybag_fields(ts_us: u64, uniqueid: u64, uid: u32, mode: CdhashMode) -> KeybagFields {
    KeybagFields { ts_us, uniqueid, uid, cdhash: cdhash(uniqueid, mode) }
}

/// The userland values of the J14 device-identity keybag path (`source: trace` 2026-12-06): the tool only transports
/// whatever the caller supplies. REQUIRED (no default): `account` (the account short name, blob1 of `create_keybag`,
/// 5..=8 bytes, any NON-EMPTY label — defaults to the ALARM username at the CLI layer) and `uid` (→ `neg_uid` of
/// `make_system_keybag`). With a default: `handle_y` (0). `loaded_handle` is NOT here: it is the handle `create_keybag`
/// returns, read at run time and plugged in by the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeybagUserland {
    /// `create_keybag` blob1 (account short name), 5..=8 bytes.
    pub account: Vec<u8>,
    /// Account uid; `make_system_keybag` OOL 0x64 carries its two's complement (`neg_uid`).
    pub uid: u32,
    /// u64 at OOL 0x58 of the frames (parent/session handle; 0 for a fresh create). Default 0.
    pub handle_y: u64,
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Hex dump, 16 bytes per line, with offsets.
pub fn dump(b: &[u8]) -> String {
    let mut s = String::new();
    for (i, c) in b.chunks(16).enumerate() {
        let _ = writeln!(s, "  +{:#05x} : {}", i * 16, c.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" "));
    }
    s
}

/// Human description of the get_capabilities request (after the same check as the kernel gate).
pub fn describe_getcap(b: &[u8]) -> Result<String, String> {
    let f = sks_ipc::check_getcap(b).map_err(|e| format!("get_capabilities refusé par la porte (identique au noyau) : {e}"))?;
    let mut s = String::new();
    let _ = writeln!(s, "get_capabilities ({:#x} o) — mot > EP 0x12 TAG 0x4d TYPE 0x01 PARAM 0 DATA {:#010x}", b.len(), sks_ipc::GETCAP_DATA);
    let _ = writeln!(s, "  0x04 condensé v1 = {}", hex(&b[sks_ipc::OFF_DIGEST..sks_ipc::OFF_DIGEST + sks_ipc::DIGEST_LEN]));
    let _ = writeln!(s, "  horodatage {} µs ; uniqueid {:#x} ; uid {} ; cdhash {} ({})", f.ts_us, f.uniqueid, f.uid, hex(&f.cdhash), cdhash_label(sks_ipc::cdhash_kind(&f)));
    Ok(s)
}

/// Human description of the set_env request (after the same check as the kernel gate).
pub fn describe_setenv(b: &[u8]) -> Result<String, String> {
    let f = sks_setenv::check_setenv(b).map_err(|e| format!("set_env refusé par la porte (identique au noyau) : {e}"))?;
    let k = {
        let h = GetcapFields { ts_us: f.ts_us, uniqueid: f.uniqueid, uid: f.uid, cdhash: f.cdhash };
        sks_ipc::cdhash_kind(&h)
    };
    let mut s = String::new();
    let _ = writeln!(s, "set_env ({:#x} o) — mot > EP 0x12 TAG 0x2a TYPE 0x02 PARAM 0 DATA {:#010x}", b.len(), sks_setenv::SETENV_DATA);
    let _ = writeln!(s, "  en-tête v2 ; 0x04 condensé v2 = {}", hex(&b[sks_ipc::OFF_DIGEST..sks_ipc::OFF_DIGEST + sks_ipc::DIGEST_LEN]));
    let _ = writeln!(s, "  état 0 ; u64 1 ; blob {:#x} o : version 1, cpx-encryption-mode {}, mode 4, {:#x} o réservés nuls", sks_setenv::BLOB_LEN, f.cpx, sks_setenv::BLOB_RESERVED_LEN);
    let _ = writeln!(s, "  horodatage {} µs ; uniqueid {:#x} ; uid {} ; cdhash {} ({})", f.ts_us, f.uniqueid, f.uid, hex(&f.cdhash), cdhash_label(k));
    s.push_str(&dump(&b[..0x70]));
    let _ = writeln!(s, "  +0x070 .. +0x470 : {:#x} o à zéro (réservé)", sks_setenv::BLOB_RESERVED_LEN);
    Ok(s)
}

/// Human description of the null_d_key request (after the same check as the kernel gate).
pub fn describe_nulldkey(b: &[u8]) -> Result<String, String> {
    let f = sks_nulldkey::check_nulldkey(b).map_err(|e| format!("null_d_key refusé par la porte (identique au noyau) : {e}"))?;
    let k = {
        let h = GetcapFields { ts_us: f.ts_us, uniqueid: f.uniqueid, uid: f.uid, cdhash: f.cdhash };
        sks_ipc::cdhash_kind(&h)
    };
    let mut s = String::new();
    let _ = writeln!(s, "null_d_key ({:#x} o) — mot > EP 0x12 TAG 0x0a TYPE 0x03 PARAM 0 DATA {:#010x}", b.len(), sks_nulldkey::NULLDKEY_DATA);
    let _ = writeln!(s, "  en-tête v2 ; 0x04 condensé v2 = {}", hex(&b[sks_ipc::OFF_DIGEST..sks_ipc::OFF_DIGEST + sks_ipc::DIGEST_LEN]));
    let _ = writeln!(s, "  état 0 ; u64 1 ; PAS de blob (corps = en-tête + état + u64, 0x60 o ; VU au binaire)");
    let _ = writeln!(s, "  horodatage {} µs ; uniqueid {:#x} ; uid {} ; cdhash {} ({})", f.ts_us, f.uniqueid, f.uid, hex(&f.cdhash), cdhash_label(k));
    s.push_str(&dump(b));
    Ok(s)
}

fn cdhash_label(k: CdhashKind) -> &'static str {
    match k {
        CdhashKind::Sha1OfUniqueid => "SHA-1 de l'uniqueid",
        CdhashKind::Zero => "zéros",
        CdhashKind::Other => "autre",
    }
}

/// Verdict of one transaction, computed from an outcome record (same rules as the kernel's « VERDICT »).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GetcapVerdict {
    NotSent,
    Silence,
    Replied(GetcapReply),
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetenvVerdict {
    NotSent,
    Silence,
    /// PARAM 0, status 0.
    Accepted(SetenvReply),
    Error(String),
}

/// Decodes the get_capabilities outcome record (0x98 bytes).
pub fn getcap_verdict(rec: &[u8]) -> Result<(GetcapVerdict, u64), String> {
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("enregistrement getcap illisible : {e}"))?;
    let v = match kind {
        sks_ipc::OUT_NOT_SENT => GetcapVerdict::NotSent,
        sks_ipc::OUT_SILENCE => GetcapVerdict::Silence,
        _ => {
            let w = Word::decode(raw);
            let rw = sks_ipc::reply_word(&w);
            if !sks_ipc::is_getcap_reply(&w) {
                GetcapVerdict::Error(format!("mot {raw:#018x} non apparié"))
            } else if rw.status != 0 {
                GetcapVerdict::Error(format!("PARAM {} ≠ 0", rw.status))
            } else {
                match sks_ipc::decode_getcap_reply(snap, usize::from(rw.len)) {
                    Ok(r) if r.state == 0 => GetcapVerdict::Replied(r),
                    Ok(r) => GetcapVerdict::Error(format!("état {:#x} ≠ 0 (theirs {})", r.state, r.theirs)),
                    Err(e) => GetcapVerdict::Error(format!("B12 non décodable : {e}")),
                }
            }
        }
    };
    Ok((v, raw))
}

/// Decodes the set_env outcome record (0x98 bytes).
pub fn setenv_verdict(rec: &[u8]) -> Result<(SetenvVerdict, u64, Vec<u8>), String> {
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("enregistrement set_env illisible : {e}"))?;
    let snap = snap.to_vec();
    let v = match kind {
        sks_ipc::OUT_NOT_SENT => SetenvVerdict::NotSent,
        sks_ipc::OUT_SILENCE => SetenvVerdict::Silence,
        _ => {
            let w = Word::decode(raw);
            let rw = sks_setenv::reply_word(&w);
            if !sks_setenv::is_setenv_reply(&w) {
                SetenvVerdict::Error(format!("mot {raw:#018x} non apparié (EP/TAG bit 7/TYPE 0x02)"))
            } else if rw.status != 0 {
                SetenvVerdict::Error(format!("PARAM {} = statut signé ≠ 0", rw.status))
            } else {
                match sks_setenv::decode_setenv_reply(&snap, usize::from(rw.len)) {
                    Ok(r) if r.state == 0 => SetenvVerdict::Accepted(r),
                    Ok(r) => SetenvVerdict::Error(format!("état {:#x} ≠ 0", r.state)),
                    Err(e) => SetenvVerdict::Error(format!("B12 non décodable : {e}")),
                }
            }
        }
    };
    Ok((v, raw, snap))
}

pub fn describe_getcap_verdict(v: &GetcapVerdict, raw: u64) -> String {
    match v {
        GetcapVerdict::NotSent => "VERDICT getcap : NON ENVOYÉ\n".into(),
        GetcapVerdict::Silence => "VERDICT getcap : SILENCE\n".into(),
        GetcapVerdict::Replied(r) => {
            format!("VERDICT getcap : RÉPONDU (état 0, theirs {} → négociée v{}, condensé {}) mot {raw:#018x}\n", r.theirs, r.negotiated(), if r.digest_ok { "OK" } else { "FAUX" })
        }
        GetcapVerdict::Error(reason) => format!("VERDICT getcap : ERREUR ({reason}) mot {raw:#018x}\n"),
    }
}

pub fn describe_setenv_verdict(v: &SetenvVerdict, raw: u64, snap: &[u8]) -> String {
    let mut s = String::new();
    match v {
        SetenvVerdict::NotSent => s.push_str("VERDICT setenv : NON ENVOYÉ (aucun mot set_env vers 0x12)\n"),
        SetenvVerdict::Silence => s.push_str("VERDICT setenv : SILENCE (aucune réponse appariée TAG bit 7 / TYPE 0x02)\n"),
        SetenvVerdict::Accepted(r) => {
            let _ = writeln!(
                s,
                "VERDICT setenv : ACCEPTÉ (PARAM 0, état 0 ; L {:#x}, version d'en-tête {}, condensé {}) mot {raw:#018x}",
                r.hlen, r.version, if r.digest_ok { "OK" } else { "FAUX" }
            );
        }
        SetenvVerdict::Error(reason) => {
            let _ = writeln!(s, "VERDICT setenv : ERREUR ({reason}) mot {raw:#018x}");
        }
    }
    if !matches!(v, SetenvVerdict::NotSent | SetenvVerdict::Silence) {
        s.push_str("instantané de B12 (0x80 o) :\n");
        s.push_str(&dump(snap));
    }
    s
}

/// Verdict of the null_d_key transaction. Unlike getcap/setenv, PARAM != 0 is NOT an error here: macOS answers
/// PARAM 0xff (no d-key to null), which is the benign, expected result. `Replied` therefore reports the signed
/// status as is (with the decoded body only when PARAM == 0, which is not expected).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NulldkeyVerdict {
    NotSent,
    Silence,
    Replied { status: i8, len: u16, call_flags: u16, body: Option<NulldkeyReply> },
    Error(String),
}

/// Decodes the null_d_key outcome record (0x98 bytes).
pub fn nulldkey_verdict(rec: &[u8]) -> Result<(NulldkeyVerdict, u64, Vec<u8>), String> {
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("enregistrement null_d_key illisible : {e}"))?;
    let snap = snap.to_vec();
    let v = match kind {
        sks_ipc::OUT_NOT_SENT => NulldkeyVerdict::NotSent,
        sks_ipc::OUT_SILENCE => NulldkeyVerdict::Silence,
        _ => {
            let w = Word::decode(raw);
            let rw = sks_nulldkey::reply_word(&w);
            if !sks_nulldkey::is_nulldkey_reply(&w) {
                NulldkeyVerdict::Error(format!("mot {raw:#018x} non apparié (EP/TAG bit 7/TYPE 0x03)"))
            } else {
                // PARAM != 0 (e.g. 0xff) → paired reply, no body. PARAM == 0 → decode the header+status body.
                let body = if rw.status == 0 { sks_nulldkey::decode_nulldkey_reply(&snap, usize::from(rw.len)).ok() } else { None };
                NulldkeyVerdict::Replied { status: rw.status, len: rw.len, call_flags: rw.call_flags, body }
            }
        }
    };
    Ok((v, raw, snap))
}

pub fn describe_nulldkey_verdict(v: &NulldkeyVerdict, raw: u64, snap: &[u8]) -> String {
    let mut s = String::new();
    match v {
        NulldkeyVerdict::NotSent => s.push_str("VERDICT null_d_key : NON ENVOYÉ (aucun mot null_d_key vers 0x12)\n"),
        NulldkeyVerdict::Silence => s.push_str("VERDICT null_d_key : SILENCE (aucune réponse appariée TAG bit 7 / TYPE 0x03)\n"),
        NulldkeyVerdict::Replied { status, len, call_flags, body } => {
            let interp = if *status == -1 {
                "PARAM 0xff = comme macOS (« pas de d-key à annuler ») → les perform_operation (txn3/txn5) N'ÉTAIENT PAS un prérequis"
            } else if body.is_some() {
                "PARAM 0 avec corps (le SEP a décodé un corps : cas non vu sous macOS)"
            } else {
                "PARAM ni 0xff ni 0 : réponse appariée différente de macOS (à interpréter)"
            };
            let _ = writeln!(
                s,
                "VERDICT null_d_key : RÉPONDU (PARAM {status} = statut signé ; longueur {len:#x}, drapeaux d'appel {call_flags:#06x}) mot {raw:#018x}\n  interprétation : {interp}"
            );
            if let Some(r) = body {
                let _ = writeln!(s, "  corps : L {:#x}, version d'en-tête {}, état {:#x}, condensé {}", r.hlen, r.version, r.state, if r.digest_ok { "OK" } else { "FAUX" });
            }
        }
        NulldkeyVerdict::Error(reason) => {
            let _ = writeln!(s, "VERDICT null_d_key : ERREUR ({reason}) mot {raw:#018x}");
        }
    }
    if !matches!(v, NulldkeyVerdict::NotSent | NulldkeyVerdict::Silence) {
        s.push_str("instantané de B12 (0x80 o) :\n");
        s.push_str(&dump(snap));
    }
    s
}

/// Human description of a create_keybag request (after the same check as the kernel gate).
pub fn describe_createkeybag(b: &[u8]) -> Result<String, String> {
    let r = sks_keybag::check_createkeybag(b).map_err(|e| format!("create_keybag refusé par la porte (identique au noyau) : {e}"))?;
    let k = sks_ipc::cdhash_kind(&GetcapFields { ts_us: r.fields.ts_us, uniqueid: r.fields.uniqueid, uid: r.fields.uid, cdhash: r.fields.cdhash });
    let mut s = String::new();
    let _ = writeln!(s, "create_keybag ({:#x} o) — mot > EP 0x12 TAG 0x01 TYPE 0x03 PARAM 0 DATA {:#010x}", b.len(), sks_keybag::CKB_DATA);
    let _ = writeln!(s, "  en-tête v2 ; 0x04 condensé v2 = {}", hex(&b[sks_ipc::OFF_DIGEST..sks_ipc::OFF_DIGEST + sks_ipc::DIGEST_LEN]));
    let _ = writeln!(s, "  discriminant 1 (VU capture 2026-12-06) ; handle_y {:#018x} (USERLAND, défaut 0) ; parent 0xffffffff (0x60) ; field2 0 (0x64) ; blob1 {{len {}, \"{}\"}} = nom de compte (USERLAND, NON-VIDE) ; blob2 vide", r.handle_y, r.account_len, String::from_utf8_lossy(&r.account[..r.account_len]));
    let _ = writeln!(s, "  horodatage {} µs ; uniqueid {:#x} ; uid {} ; cdhash {} ({})", r.fields.ts_us, r.fields.uniqueid, r.fields.uid, hex(&r.fields.cdhash), cdhash_label(k));
    s.push_str(&dump(b));
    Ok(s)
}

/// Human description of a make_system_keybag request (after the same check as the kernel gate).
pub fn describe_mskb(b: &[u8]) -> Result<String, String> {
    let r = sks_keybag::check_mskb(b).map_err(|e| format!("make_system_keybag refusé par la porte (identique au noyau) : {e}"))?;
    let k = sks_ipc::cdhash_kind(&GetcapFields { ts_us: r.fields.ts_us, uniqueid: r.fields.uniqueid, uid: r.fields.uid, cdhash: r.fields.cdhash });
    let mut s = String::new();
    let _ = writeln!(s, "make_system_keybag ({:#x} o) — mot > EP 0x12 TAG 0x0d TYPE 0x04 PARAM 0 DATA {:#010x}", b.len(), sks_keybag::MSKB_DATA);
    let _ = writeln!(s, "  en-tête v2 ; 0x04 condensé v2 = {}", hex(&b[sks_ipc::OFF_DIGEST..sks_ipc::OFF_DIGEST + sks_ipc::DIGEST_LEN]));
    let _ = writeln!(s, "  état 0 (VU capture) ; handle_y {:#018x} (USERLAND) ; handle chargé {:#010x} (0 = placeholder, posé par le noyau) ; neg_uid {:#010x} (USERLAND, = -uid) ; blob vide", r.handle_y, r.loaded_handle, r.neg_uid);
    let _ = writeln!(s, "  horodatage {} µs ; uniqueid {:#x} ; uid {} ; cdhash {} ({})", r.fields.ts_us, r.fields.uniqueid, r.fields.uid, hex(&r.fields.cdhash), cdhash_label(k));
    s.push_str(&dump(b));
    Ok(s)
}

/// Verdict of the create_keybag transaction: RÉPONDU with the SEP handle (PARAM 0) or REFUS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreatekeybagVerdict {
    NotSent,
    Silence,
    /// PARAM 0: the SEP returned a keybag handle (read at OOL B +0x58, offset DEDUCED).
    Handle(u32),
    Refus(String),
}

/// Verdict of the make_system_keybag transaction: marqué system (PARAM 0) or REFUS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MskbVerdict {
    NotSent,
    Silence,
    MarkedSystem,
    Refus(String),
}

pub fn createkeybag_verdict(rec: &[u8]) -> Result<(CreatekeybagVerdict, u64, Vec<u8>), String> {
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("enregistrement create_keybag illisible : {e}"))?;
    let snap = snap.to_vec();
    let v = match kind {
        sks_ipc::OUT_NOT_SENT => CreatekeybagVerdict::NotSent,
        sks_ipc::OUT_SILENCE => CreatekeybagVerdict::Silence,
        _ => {
            let w = Word::decode(raw);
            let rw = sks_keybag::reply_word(&w);
            if !sks_keybag::is_createkeybag_reply(&w) {
                CreatekeybagVerdict::Refus(format!("mot {raw:#018x} non apparié (EP/TAG bit 7/TYPE 0x03)"))
            } else if rw.status != 0 {
                CreatekeybagVerdict::Refus(format!("PARAM {} = statut signé ≠ 0", rw.status))
            } else {
                match sks_keybag::reply_handle(&snap) {
                    Ok(h) => CreatekeybagVerdict::Handle(h),
                    Err(e) => CreatekeybagVerdict::Refus(format!("handle illisible à +0x58 : {e}")),
                }
            }
        }
    };
    Ok((v, raw, snap))
}

/// J13 SWEEP verdict of one create_keybag iteration. Unlike `createkeybag_verdict`, this does NOT require the reply's
/// TYPE to equal the fixed `CKB_TXN`: in the sweep the transaction counter INCREMENTS per create (3, 4, 5, …), and the
/// KERNEL has already paired the reply on its current counter (only the matched reply, or silence/not-sent, reaches the
/// outcome record). So here we only check EP 0x12 + TAG bit 7 (a reply) + the PARAM status.
pub fn createkeybag_sweep_verdict(rec: &[u8]) -> Result<(CreatekeybagVerdict, u64, Vec<u8>), String> {
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("enregistrement create_keybag (balayage) illisible : {e}"))?;
    let snap = snap.to_vec();
    let v = match kind {
        sks_ipc::OUT_NOT_SENT => CreatekeybagVerdict::NotSent,
        sks_ipc::OUT_SILENCE => CreatekeybagVerdict::Silence,
        _ => {
            let w = Word::decode(raw);
            let rw = sks_keybag::reply_word(&w);
            if w.ep != sks_ipc::EP_SKS || w.tag & 0x80 == 0 {
                CreatekeybagVerdict::Refus(format!("mot {raw:#018x} non apparié (EP/TAG bit 7)"))
            } else if rw.status != 0 {
                CreatekeybagVerdict::Refus(format!("PARAM {} = statut signé ≠ 0", rw.status))
            } else {
                match sks_keybag::reply_handle(&snap) {
                    Ok(h) => CreatekeybagVerdict::Handle(h),
                    Err(e) => CreatekeybagVerdict::Refus(format!("handle illisible à +0x58 : {e}")),
                }
            }
        }
    };
    Ok((v, raw, snap))
}

pub fn mskb_verdict(rec: &[u8]) -> Result<(MskbVerdict, u64, Vec<u8>), String> {
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("enregistrement make_system_keybag illisible : {e}"))?;
    let snap = snap.to_vec();
    let v = match kind {
        sks_ipc::OUT_NOT_SENT => MskbVerdict::NotSent,
        sks_ipc::OUT_SILENCE => MskbVerdict::Silence,
        _ => {
            let w = Word::decode(raw);
            let rw = sks_keybag::reply_word(&w);
            if !sks_keybag::is_mskb_reply(&w) {
                MskbVerdict::Refus(format!("mot {raw:#018x} non apparié (EP/TAG bit 7/TYPE 0x04)"))
            } else if rw.status == 0 {
                MskbVerdict::MarkedSystem
            } else {
                MskbVerdict::Refus(format!("PARAM {} = statut signé ≠ 0", rw.status))
            }
        }
    };
    Ok((v, raw, snap))
}

pub fn describe_createkeybag_verdict(v: &CreatekeybagVerdict, raw: u64, snap: &[u8]) -> String {
    let mut s = String::new();
    match v {
        CreatekeybagVerdict::NotSent => s.push_str("VERDICT sks create_keybag : NON ENVOYÉ (aucun mot create_keybag vers 0x12)\n"),
        CreatekeybagVerdict::Silence => s.push_str("VERDICT sks create_keybag : REFUS/SILENCE (aucune réponse appariée TAG bit 7 / TYPE 0x03)\n"),
        CreatekeybagVerdict::Handle(h) => {
            let _ = writeln!(s, "VERDICT sks create_keybag : handle={h:#010x} (PARAM 0 ; lu à OOL B +0x58, offset DÉDUIT) mot {raw:#018x}");
        }
        CreatekeybagVerdict::Refus(reason) => {
            let _ = writeln!(s, "VERDICT sks create_keybag : REFUS ({reason}) mot {raw:#018x}");
        }
    }
    if !matches!(v, CreatekeybagVerdict::NotSent) {
        s.push_str("instantané de B12 (0x80 o) :\n");
        s.push_str(&dump(snap));
    }
    s
}

pub fn describe_mskb_verdict(v: &MskbVerdict, raw: u64, snap: &[u8]) -> String {
    let mut s = String::new();
    match v {
        MskbVerdict::NotSent => s.push_str("VERDICT sks make_system_keybag : NON ENVOYÉ (create_keybag sans handle, ou valeurs userland manquantes)\n"),
        MskbVerdict::Silence => s.push_str("VERDICT sks make_system_keybag : SILENCE (aucune réponse appariée TAG bit 7 / TYPE 0x04)\n"),
        MskbVerdict::MarkedSystem => {
            let _ = writeln!(s, "VERDICT sks make_system_keybag : marqué system (PARAM 0) mot {raw:#018x}");
        }
        MskbVerdict::Refus(reason) => {
            let _ = writeln!(s, "VERDICT sks make_system_keybag : REFUS ({reason}) mot {raw:#018x}");
        }
    }
    if !matches!(v, MskbVerdict::NotSent) {
        s.push_str("instantané de B12 (0x80 o) :\n");
        s.push_str(&dump(snap));
    }
    s
}

/// Human description of a copy_keybag request (J16, allow_sks=9; after the same check as the kernel gate). The
/// `loaded_handle` placeholder (0) is plugged in by the kernel from the create_keybag reply before the send.
pub fn describe_copykeybag(b: &[u8]) -> Result<String, String> {
    let r = sks_keybag::check_copykeybag(b).map_err(|e| format!("copy_keybag refusé par la porte (identique au noyau) : {e}"))?;
    let k = sks_ipc::cdhash_kind(&GetcapFields { ts_us: r.fields.ts_us, uniqueid: r.fields.uniqueid, uid: r.fields.uid, cdhash: r.fields.cdhash });
    let mut s = String::new();
    let _ = writeln!(s, "copy_keybag ({:#x} o) — mot > EP 0x12 TAG 0x02 TYPE 0x04 PARAM 0 DATA {:#010x}", b.len(), sks_keybag::COPY_DATA);
    let _ = writeln!(s, "  en-tête v2 ; 0x04 condensé v2 = {}", hex(&b[sks_ipc::OFF_DIGEST..sks_ipc::OFF_DIGEST + sks_ipc::DIGEST_LEN]));
    let _ = writeln!(s, "  état 0 (VU trace 001763_12_A.bin 2026-12-06) ; handle_y {:#018x} (USERLAND) ; handle chargé {:#010x} (0 = placeholder, posé par le noyau = handle de create) ; relecture du keybag frais", r.handle_y, r.loaded_handle);
    let _ = writeln!(s, "  horodatage {} µs ; uniqueid {:#x} ; uid {} ; cdhash {} ({})", r.fields.ts_us, r.fields.uniqueid, r.fields.uid, hex(&r.fields.cdhash), cdhash_label(k));
    s.push_str(&dump(b));
    Ok(s)
}

/// Verdict of the copy_keybag transaction (J16): copié (PARAM 0, reply carries the serialized keybag) or REFUS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopykeybagVerdict {
    NotSent,
    Silence,
    Copied,
    Refus(String),
}

pub fn copykeybag_verdict(rec: &[u8]) -> Result<(CopykeybagVerdict, u64, Vec<u8>), String> {
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("enregistrement copy_keybag illisible : {e}"))?;
    let snap = snap.to_vec();
    let v = match kind {
        sks_ipc::OUT_NOT_SENT => CopykeybagVerdict::NotSent,
        sks_ipc::OUT_SILENCE => CopykeybagVerdict::Silence,
        _ => {
            let w = Word::decode(raw);
            let rw = sks_keybag::reply_word(&w);
            if !sks_keybag::is_copykeybag_reply(&w, sks_keybag::COPY_TXN) {
                CopykeybagVerdict::Refus(format!("mot {raw:#018x} non apparié (EP/TAG bit 7/TYPE 0x04)"))
            } else if rw.status == 0 {
                CopykeybagVerdict::Copied
            } else {
                CopykeybagVerdict::Refus(format!("PARAM {} = statut signé ≠ 0", rw.status))
            }
        }
    };
    Ok((v, raw, snap))
}

pub fn describe_copykeybag_verdict(v: &CopykeybagVerdict, raw: u64, snap: &[u8]) -> String {
    let mut s = String::new();
    match v {
        CopykeybagVerdict::NotSent => s.push_str("VERDICT sks copy_keybag : NON ENVOYÉ (create_keybag sans handle, ou requête manquante)\n"),
        CopykeybagVerdict::Silence => s.push_str("VERDICT sks copy_keybag : SILENCE (aucune réponse appariée TAG bit 7 / TYPE 0x04)\n"),
        CopykeybagVerdict::Copied => {
            let _ = writeln!(s, "VERDICT sks copy_keybag : copié (PARAM 0 ; keybag sérialisé rendu) mot {raw:#018x}");
        }
        CopykeybagVerdict::Refus(reason) => {
            let _ = writeln!(s, "VERDICT sks copy_keybag : REFUS ({reason}) mot {raw:#018x}");
        }
    }
    if !matches!(v, CopykeybagVerdict::NotSent) {
        s.push_str("instantané de B12 (0x80 o) :\n");
        s.push_str(&dump(snap));
    }
    s
}

/// J16 (allow_sks=9): verdict of the make_system_keybag that follows copy_keybag. Reuses `MskbVerdict`, but matches the
/// reply as TYPE 0x05 (`is_mskb_reply_after_copy`).
pub fn mskb_after_copy_verdict(rec: &[u8]) -> Result<(MskbVerdict, u64, Vec<u8>), String> {
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("enregistrement make_system_keybag (après copy) illisible : {e}"))?;
    let snap = snap.to_vec();
    let v = match kind {
        sks_ipc::OUT_NOT_SENT => MskbVerdict::NotSent,
        sks_ipc::OUT_SILENCE => MskbVerdict::Silence,
        _ => {
            let w = Word::decode(raw);
            let rw = sks_keybag::reply_word(&w);
            if !sks_keybag::is_mskb_reply_after_copy(&w) {
                MskbVerdict::Refus(format!("mot {raw:#018x} non apparié (EP/TAG bit 7/TYPE 0x05)"))
            } else if rw.status == 0 {
                MskbVerdict::MarkedSystem
            } else {
                MskbVerdict::Refus(format!("PARAM {} = statut signé ≠ 0", rw.status))
            }
        }
    };
    Ok((v, raw, snap))
}

/// Human description of a load_keybag request (J12, allow_sks=7; after the same check as the kernel gate).
pub fn describe_loadkeybag(b: &[u8]) -> Result<String, String> {
    let r = sks_keybag::check_loadkeybag(b).map_err(|e| format!("load_keybag refusé par la porte (identique au noyau) : {e}"))?;
    let k = sks_ipc::cdhash_kind(&GetcapFields { ts_us: r.fields.ts_us, uniqueid: r.fields.uniqueid, uid: r.fields.uid, cdhash: r.fields.cdhash });
    let mut s = String::new();
    let _ = writeln!(s, "load_keybag ({:#x} o) — mot > EP 0x12 TAG 0x03 TYPE 0x03 PARAM 0 DATA {:#010x}", b.len(), sks_keybag::LKB_DATA);
    let _ = writeln!(s, "  en-tête v2 ; 0x04 condensé v2 = {}", hex(&b[sks_ipc::OFF_DIGEST..sks_ipc::OFF_DIGEST + sks_ipc::DIGEST_LEN]));
    let _ = writeln!(s, "  état 0 (const) ; handle_y {:#018x} (USERLAND, défaut 0) ; blob 0x10 o : uuid {} (USERLAND)", r.handle_y, hex(&r.uuid));
    let _ = writeln!(s, "  J12 : load_keybag doit RENDRE un handle (réponse TAG 0x83, PARAM 0, OOL B +0x58 DÉDUIT) → chaîné dans make_system_keybag ; sinon REFUS (identité pré-existante requise — voir docs/sks_native_plan.md §11)");
    let _ = writeln!(s, "  horodatage {} µs ; uniqueid {:#x} ; uid {} ; cdhash {} ({})", r.fields.ts_us, r.fields.uniqueid, r.fields.uid, hex(&r.fields.cdhash), cdhash_label(k));
    s.push_str(&dump(b));
    Ok(s)
}

/// Verdict of the load_keybag transaction (J12): RÉPONDU with the SEP handle (PARAM 0) or REFUS. Reuses
/// `CreatekeybagVerdict`, but matches the reply as TYPE 0x03 via `is_loadkeybag_reply`.
pub fn loadkeybag_verdict(rec: &[u8]) -> Result<(CreatekeybagVerdict, u64, Vec<u8>), String> {
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("enregistrement load_keybag illisible : {e}"))?;
    let snap = snap.to_vec();
    let v = match kind {
        sks_ipc::OUT_NOT_SENT => CreatekeybagVerdict::NotSent,
        sks_ipc::OUT_SILENCE => CreatekeybagVerdict::Silence,
        _ => {
            let w = Word::decode(raw);
            let rw = sks_keybag::reply_word(&w);
            if !sks_keybag::is_loadkeybag_reply(&w) {
                CreatekeybagVerdict::Refus(format!("mot {raw:#018x} non apparié (EP/TAG bit 7/TYPE 0x03)"))
            } else if rw.status != 0 {
                CreatekeybagVerdict::Refus(format!("PARAM {} = statut signé ≠ 0", rw.status))
            } else {
                match sks_keybag::reply_handle(&snap) {
                    Ok(h) => CreatekeybagVerdict::Handle(h),
                    Err(e) => CreatekeybagVerdict::Refus(format!("handle illisible à +0x58 : {e}")),
                }
            }
        }
    };
    Ok((v, raw, snap))
}

pub fn describe_loadkeybag_verdict(v: &CreatekeybagVerdict, raw: u64, snap: &[u8]) -> String {
    let mut s = String::new();
    match v {
        CreatekeybagVerdict::NotSent => s.push_str("VERDICT sks load_keybag : NON ENVOYÉ (aucun mot load_keybag vers 0x12 ; uuid manquant ?)\n"),
        CreatekeybagVerdict::Silence => s.push_str("VERDICT sks load_keybag : REFUS/SILENCE (aucune réponse appariée TAG bit 7 / TYPE 0x03)\n"),
        CreatekeybagVerdict::Handle(h) => {
            let _ = writeln!(s, "VERDICT sks load_keybag : handle={h:#010x} (PARAM 0 ; lu à OOL B +0x58, offset DÉDUIT ; cercle brisé → make_system_keybag chaîné) mot {raw:#018x}");
        }
        CreatekeybagVerdict::Refus(reason) => {
            let _ = writeln!(s, "VERDICT sks load_keybag : REFUS ({reason} ; une identité pré-existante [postée par macOS] est peut-être requise — voir docs/sks_native_plan.md §11) mot {raw:#018x}");
        }
    }
    if !matches!(v, CreatekeybagVerdict::NotSent) {
        s.push_str("instantané de B12 (0x80 o) :\n");
        s.push_str(&dump(snap));
    }
    s
}

/// Human description of a STANDALONE make_system_keybag request (J11, allow_sks=6): same gate/body as the chained one,
/// but the ring word is TYPE 0x03 (3rd transaction, no create_keybag before it) and the `loaded_handle` (OOL 0x60) is
/// a USERLAND value, NOT a kernel-plugged placeholder. The handle a standalone make_system should carry is UNKNOWN.
pub fn describe_mskb_standalone(b: &[u8]) -> Result<String, String> {
    let r = sks_keybag::check_mskb(b).map_err(|e| format!("make_system_keybag (standalone) refusé par la porte (identique au noyau) : {e}"))?;
    let k = sks_ipc::cdhash_kind(&GetcapFields { ts_us: r.fields.ts_us, uniqueid: r.fields.uniqueid, uid: r.fields.uid, cdhash: r.fields.cdhash });
    let mut s = String::new();
    let _ = writeln!(s, "make_system_keybag STANDALONE ({:#x} o) — mot > EP 0x12 TAG 0x0d TYPE 0x03 PARAM 0 DATA {:#010x}", b.len(), sks_keybag::MSKB_DATA);
    let _ = writeln!(s, "  en-tête v2 ; 0x04 condensé v2 = {}", hex(&b[sks_ipc::OFF_DIGEST..sks_ipc::OFF_DIGEST + sks_ipc::DIGEST_LEN]));
    let _ = writeln!(s, "  état 0 (VU capture) ; handle_y {:#018x} (USERLAND, défaut 0) ; handle chargé {:#010x} (USERLAND, défaut 0 — pas de create avant : handle INCONNU) ; neg_uid {:#010x} (USERLAND, = -uid) ; blob vide", r.handle_y, r.loaded_handle, r.neg_uid);
    let _ = writeln!(s, "  J11 PIVOT : envoyé TEL QUEL (pas de finalize côté noyau) ; si le SEP exige un handle valide avant, REFUS attendu (voir docs/sks_native_plan.md §10)");
    let _ = writeln!(s, "  horodatage {} µs ; uniqueid {:#x} ; uid {} ; cdhash {} ({})", r.fields.ts_us, r.fields.uniqueid, r.fields.uid, hex(&r.fields.cdhash), cdhash_label(k));
    s.push_str(&dump(b));
    Ok(s)
}

/// Verdict of the STANDALONE make_system_keybag (J11). Reuses `MskbVerdict`, but matches the reply as TYPE 0x03.
pub fn mskb_std_verdict(rec: &[u8]) -> Result<(MskbVerdict, u64, Vec<u8>), String> {
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("enregistrement make_system_keybag (standalone) illisible : {e}"))?;
    let snap = snap.to_vec();
    let v = match kind {
        sks_ipc::OUT_NOT_SENT => MskbVerdict::NotSent,
        sks_ipc::OUT_SILENCE => MskbVerdict::Silence,
        _ => {
            let w = Word::decode(raw);
            let rw = sks_keybag::reply_word(&w);
            if !sks_keybag::is_mskb_reply_standalone(&w) {
                MskbVerdict::Refus(format!("mot {raw:#018x} non apparié (EP/TAG bit 7/TYPE 0x03)"))
            } else if rw.status == 0 {
                MskbVerdict::MarkedSystem
            } else {
                MskbVerdict::Refus(format!("PARAM {} = statut signé ≠ 0", rw.status))
            }
        }
    };
    Ok((v, raw, snap))
}

pub fn describe_mskb_std_verdict(v: &MskbVerdict, raw: u64, snap: &[u8]) -> String {
    let mut s = String::new();
    match v {
        MskbVerdict::NotSent => s.push_str("VERDICT sks make_system_keybag (standalone) : NON ENVOYÉ (set_env non ACCEPTÉ, ou valeurs userland manquantes)\n"),
        MskbVerdict::Silence => s.push_str("VERDICT sks make_system_keybag (standalone) : SILENCE (aucune réponse appariée TAG bit 7 / TYPE 0x03)\n"),
        MskbVerdict::MarkedSystem => {
            let handle = sks_keybag::reply_handle(snap).unwrap_or(0);
            let _ = writeln!(s, "VERDICT sks make_system_keybag (standalone) : marqué system (PARAM 0 ; handle=0x{handle:08x} si rendu [OOL B +0x58, DÉDUIT ; un make_system ne rend normalement PAS de handle]) mot {raw:#018x}");
        }
        MskbVerdict::Refus(reason) => {
            let _ = writeln!(s, "VERDICT sks make_system_keybag (standalone) : REFUS ({reason} ; un handle valide est peut-être requis AVANT — voir docs/sks_native_plan.md §10) mot {raw:#018x}");
        }
    }
    if !matches!(v, MskbVerdict::NotSent) {
        s.push_str("instantané de B12 (0x80 o) :\n");
        s.push_str(&dump(snap));
    }
    s
}

// =================================================================================================================
// J19 — native keybag unlock (OFFLINE): change_secret (A2) + change_lock_state (A1/A2) describe + verdicts.
// =================================================================================================================

/// Human description of a change_secret request (J19-A2; after the same check as the kernel gate).
pub fn describe_change_secret(b: &[u8]) -> Result<String, String> {
    let r = sks_keybag::check_change_secret(b).map_err(|e| format!("change_secret refusé par la porte (identique au noyau) : {e}"))?;
    let k = sks_ipc::cdhash_kind(&GetcapFields { ts_us: r.fields.ts_us, uniqueid: r.fields.uniqueid, uid: r.fields.uid, cdhash: r.fields.cdhash });
    let mut s = String::new();
    let _ = writeln!(s, "change_secret ({:#x} o) — mot > EP 0x12 TAG 0x07 TYPE 0x06 PARAM 0 DATA {:#010x}", b.len(), (b.len() as u32) << 16);
    let _ = writeln!(s, "  en-tête v2 ; 0x04 condensé v2 = {}", hex(&b[sks_ipc::OFF_DIGEST..sks_ipc::OFF_DIGEST + sks_ipc::DIGEST_LEN]));
    let _ = writeln!(s, "  discriminant 1 (VU) ; handle {:#018x} (= neg_uid, INTERPRÉTÉ) ; flag 0 ; blob#1 ancien secret {} o (VIDE) ; blob#2 nouveau S {} o (USERLAND, brut) ; blob#3 {} o, blob#4 {} o (rôle INCONNU, vides par défaut) ; generation_option 0", r.handle, r.old_len, r.new_len, r.aux3_len, r.aux4_len);
    let _ = writeln!(s, "  horodatage {} µs ; uniqueid {:#x} ; uid {} ; cdhash {} ({})", r.fields.ts_us, r.fields.uniqueid, r.fields.uid, hex(&r.fields.cdhash), cdhash_label(k));
    s.push_str(&dump(b));
    Ok(s)
}

/// Human description of a change_lock_state request (J19-A1/A2; after the same check as the kernel gate).
pub fn describe_change_lock_state(b: &[u8]) -> Result<String, String> {
    let r = sks_keybag::check_change_lock_state(b).map_err(|e| format!("change_lock_state refusé par la porte (identique au noyau) : {e}"))?;
    let k = sks_ipc::cdhash_kind(&GetcapFields { ts_us: r.fields.ts_us, uniqueid: r.fields.uniqueid, uid: r.fields.uid, cdhash: r.fields.cdhash });
    let mut s = String::new();
    let _ = writeln!(s, "change_lock_state ({:#x} o) — mot > EP 0x12 TAG 0x04 TYPE 0x06|0x07 PARAM 0 DATA {:#010x}", b.len(), (b.len() as u32) << 16);
    let _ = writeln!(s, "  en-tête v2 ; 0x04 condensé v2 = {}", hex(&b[sks_ipc::OFF_DIGEST..sks_ipc::OFF_DIGEST + sks_ipc::DIGEST_LEN]));
    let _ = writeln!(s, "  état 0 (branche unlock, VU 001769) ; handle_y {:#018x} (session, USERLAND) ; neg_uid {:#010x} (= handle keybag = -uid, VU 001769) ; cible 0 = UNLOCK (VU) ; blob nom de compte {{len {}, \"{}\"}} — PAS de credential (A1 = replay byte-exact de l'unlock macOS capturé)", r.handle_y, r.neg_uid, r.account_len, String::from_utf8_lossy(&r.account[..r.account_len]));
    let _ = writeln!(s, "  succès attendu = NOTIF < TAG 0x00 (déverrouillage) ; horodatage {} µs ; uniqueid {:#x} ; uid {} ; cdhash {} ({})", r.fields.ts_us, r.fields.uniqueid, r.fields.uid, hex(&r.fields.cdhash), cdhash_label(k));
    s.push_str(&dump(b));
    Ok(s)
}

/// Verdict of the change_secret transaction (J19-A2): secret posé (PARAM 0) or REFUS. PARAM != 0 is NOT a hard error
/// (we still try the unlock afterwards — the whole point is to let the hardware decide the SEP policy).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeSecretVerdict {
    NotSent,
    Silence,
    SecretPosted,
    Refus(String),
}

pub fn change_secret_verdict(rec: &[u8]) -> Result<(ChangeSecretVerdict, u64, Vec<u8>), String> {
    change_secret_verdict_txn(rec, sks_keybag::CS_TXN)
}

/// Like `change_secret_verdict` but pairs the reply on an explicit transaction counter. J27 (allow_sks=18) uses
/// `CS_TXN_J27` (4, the minimal set-pass chain); the A2 levels use `CS_TXN` (6).
pub fn change_secret_verdict_txn(rec: &[u8], txn: u8) -> Result<(ChangeSecretVerdict, u64, Vec<u8>), String> {
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("enregistrement change_secret illisible : {e}"))?;
    let snap = snap.to_vec();
    let v = match kind {
        sks_ipc::OUT_NOT_SENT => ChangeSecretVerdict::NotSent,
        sks_ipc::OUT_SILENCE => ChangeSecretVerdict::Silence,
        _ => {
            let w = Word::decode(raw);
            let rw = sks_keybag::reply_word(&w);
            if !sks_keybag::is_change_secret_reply_txn(&w, txn) {
                ChangeSecretVerdict::Refus(format!("mot {raw:#018x} non apparié (EP/TAG bit 7/TYPE {txn:#04x})"))
            } else if rw.status == 0 {
                ChangeSecretVerdict::SecretPosted
            } else {
                ChangeSecretVerdict::Refus(format!("PARAM {} = statut signé ≠ 0", rw.status))
            }
        }
    };
    Ok((v, raw, snap))
}

pub fn describe_change_secret_verdict(v: &ChangeSecretVerdict, raw: u64, snap: &[u8]) -> String {
    let mut s = String::new();
    match v {
        ChangeSecretVerdict::NotSent => s.push_str("VERDICT sks change_secret : NON ENVOYÉ (keybag non marqué system, ou requête manquante)\n"),
        ChangeSecretVerdict::Silence => s.push_str("VERDICT sks change_secret : SILENCE (aucune réponse appariée TAG bit 7 / TYPE 0x06)\n"),
        ChangeSecretVerdict::SecretPosted => {
            let _ = writeln!(s, "VERDICT sks change_secret : secret posé (PARAM 0) mot {raw:#018x}");
        }
        ChangeSecretVerdict::Refus(reason) => {
            let _ = writeln!(s, "VERDICT sks change_secret : REFUS ({reason} ; politique SEP ou rôle blob#3/#4 INCONNU) mot {raw:#018x}");
        }
    }
    if !matches!(v, ChangeSecretVerdict::NotSent) {
        s.push_str("instantané de B12 (0x80 o) :\n");
        s.push_str(&dump(snap));
    }
    s
}

/// Verdict of the verify_secret transaction (J21 phase 1): ACCEPTÉ (PARAM 0 → our 16-byte token is accepted WITHOUT an
/// ACM credential-set, acm_token.md §18 → the pose loop is worth building) or REFUS (PARAM != 0 → token gated by ACM).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifySecretVerdict {
    NotSent,
    Silence,
    Accepted,
    Refus(String),
}

pub fn verify_secret_verdict(rec: &[u8], txn: u8) -> Result<(VerifySecretVerdict, u64, Vec<u8>), String> {
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("enregistrement verify_secret illisible : {e}"))?;
    let snap = snap.to_vec();
    let v = match kind {
        sks_ipc::OUT_NOT_SENT => VerifySecretVerdict::NotSent,
        sks_ipc::OUT_SILENCE => VerifySecretVerdict::Silence,
        _ => {
            let w = Word::decode(raw);
            let rw = sks_keybag::reply_word(&w);
            if !sks_keybag::is_verify_secret_reply(&w, txn) {
                VerifySecretVerdict::Refus(format!("mot {raw:#018x} non apparié (EP/TAG bit 7/TYPE {txn})"))
            } else if rw.status == 0 {
                VerifySecretVerdict::Accepted
            } else {
                VerifySecretVerdict::Refus(format!("PARAM {} = statut signé ≠ 0", rw.status))
            }
        }
    };
    Ok((v, raw, snap))
}

pub fn describe_verify_secret_verdict(v: &VerifySecretVerdict, raw: u64, snap: &[u8]) -> String {
    let mut s = String::new();
    match v {
        VerifySecretVerdict::NotSent => s.push_str("VERDICT sks verify_secret : NON ENVOYÉ (keybag non déverrouillé, ou requête manquante)\n"),
        VerifySecretVerdict::Silence => s.push_str("VERDICT sks verify_secret : SILENCE (aucune réponse appariée TAG bit 7 / TYPE attendu)\n"),
        VerifySecretVerdict::Accepted => {
            let _ = writeln!(s, "VERDICT sks verify_secret : ACCEPTÉ (PARAM 0) → credential accepté SANS ACM ; la boucle de poses (enrôlement) vaut le coup — mot {raw:#018x}");
        }
        VerifySecretVerdict::Refus(reason) => {
            let _ = writeln!(s, "VERDICT sks verify_secret : REFUS ({reason}) → NE PAS conclure le mur ACM §16 : un −5 = « pas de secret valide » (le keybag natif n'a aucun secret posable nativement, cf. native_passcode_fv.md + sks_keybag_unlock.md §9) — mot {raw:#018x}");
        }
    }
    if !matches!(v, VerifySecretVerdict::NotSent) {
        s.push_str("instantané de B12 (0x80 o) :\n");
        s.push_str(&dump(snap));
    }
    s
}

/// Verdict of the kc_wrap transaction (J24): ACCEPTÉ (PARAM 0 → the SEP sealed 32 bytes in keyclass 7 on OUR
/// passcode-less keybag → the native keystore-direct path is OPEN, sks_keybag_unlock.md §10) or REFUS (PARAM != 0 → the
/// SEP refuses keyclass-7 sealing without a passcode/ACM credential → ACM wall confirmed, §10.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KcWrapVerdict {
    NotSent,
    Silence,
    Accepted,
    Refus(String),
}

pub fn kc_wrap_verdict(rec: &[u8], txn: u8) -> Result<(KcWrapVerdict, u64, Vec<u8>), String> {
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("enregistrement kc_wrap illisible : {e}"))?;
    let snap = snap.to_vec();
    let v = match kind {
        sks_ipc::OUT_NOT_SENT => KcWrapVerdict::NotSent,
        sks_ipc::OUT_SILENCE => KcWrapVerdict::Silence,
        _ => {
            let w = Word::decode(raw);
            let rw = sks_keybag::reply_word(&w);
            if !sks_keybag::is_kc_wrap_reply(&w, txn) {
                KcWrapVerdict::Refus(format!("mot {raw:#018x} non apparié (EP/TAG bit 7/TYPE {txn})"))
            } else if rw.status == 0 {
                KcWrapVerdict::Accepted
            } else {
                KcWrapVerdict::Refus(format!("PARAM {} = statut signé ≠ 0", rw.status))
            }
        }
    };
    Ok((v, raw, snap))
}

pub fn describe_kc_wrap_verdict(v: &KcWrapVerdict, raw: u64, snap: &[u8]) -> String {
    let mut s = String::new();
    match v {
        KcWrapVerdict::NotSent => s.push_str("VERDICT sks kc_wrap : NON ENVOYÉ (keybag non déverrouillé, ou requête manquante)\n"),
        KcWrapVerdict::Silence => s.push_str("VERDICT sks kc_wrap : SILENCE (aucune réponse appariée TAG bit 7 / TYPE attendu)\n"),
        KcWrapVerdict::Accepted => {
            let _ = writeln!(s, "VERDICT sks kc_wrap : ACCEPTÉ (PARAM 0) → scellement keyclass 7 accepté sur un keybag SANS passcode → voie keystore-directe native OUVERTE (§10) — mot {raw:#018x}");
        }
        KcWrapVerdict::Refus(reason) => {
            let _ = writeln!(s, "VERDICT sks kc_wrap : REFUS ({reason}) → le SEP refuse de sceller keyclass 7 sans passcode/credential ACM → mur ACM confirmé (attaquer verify_secret/PasscodeValidated, §10.7) — mot {raw:#018x}");
        }
    }
    if !matches!(v, KcWrapVerdict::NotSent) {
        s.push_str("instantané de B12 (0x80 o) :\n");
        s.push_str(&dump(snap));
    }
    s
}

/// Verdict of the kc_unwrap round-trip (J25, allow_sks=16). Success (`RoundTripOk`) = kc_unwrap replied PARAM 0 AND the
/// 32-byte cleartext key the SEP returned (OOL B +0x5c) equals EXACTLY the 32 bytes kc_wrap sealed → the native
/// keyclass-7 seal is readable back byte-exact (§10.2). `KeyMismatch` = PARAM 0 but the key differs; `KeyUnreadable` =
/// PARAM 0 but the reply key (+0x58 length / +0x5c bytes) is not a 32-byte field in the snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KcUnwrapVerdict {
    NotSent,
    Silence,
    RoundTripOk,
    KeyMismatch,
    KeyUnreadable,
    Refus(String),
}

/// Decodes a kc_unwrap outcome record and compares the recovered key to `expected_key` (the 32 bytes kc_wrap sealed).
pub fn kc_unwrap_verdict(rec: &[u8], txn: u8, expected_key: &[u8]) -> Result<(KcUnwrapVerdict, u64, Vec<u8>), String> {
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("enregistrement kc_unwrap illisible : {e}"))?;
    let snap = snap.to_vec();
    let v = match kind {
        sks_ipc::OUT_NOT_SENT => KcUnwrapVerdict::NotSent,
        sks_ipc::OUT_SILENCE => KcUnwrapVerdict::Silence,
        _ => {
            let w = Word::decode(raw);
            let rw = sks_keybag::reply_word(&w);
            if !sks_keybag::is_kc_unwrap_reply(&w, txn) {
                KcUnwrapVerdict::Refus(format!("mot {raw:#018x} non apparié (EP/TAG bit 7/TYPE {txn})"))
            } else if rw.status != 0 {
                KcUnwrapVerdict::Refus(format!("PARAM {} = statut signé ≠ 0", rw.status))
            } else {
                match sks_keybag::kc_unwrap_reply_key(&snap) {
                    Ok(key) if key[..] == *expected_key => KcUnwrapVerdict::RoundTripOk,
                    Ok(_) => KcUnwrapVerdict::KeyMismatch,
                    Err(_) => KcUnwrapVerdict::KeyUnreadable,
                }
            }
        }
    };
    Ok((v, raw, snap))
}

pub fn describe_kc_unwrap_verdict(v: &KcUnwrapVerdict, raw: u64, snap: &[u8]) -> String {
    let mut s = String::new();
    match v {
        KcUnwrapVerdict::NotSent => s.push_str("VERDICT sks kc_unwrap : NON ENVOYÉ (kc_wrap n'a pas rendu de blob enveloppé)\n"),
        KcUnwrapVerdict::Silence => s.push_str("VERDICT sks kc_unwrap : SILENCE (aucune réponse appariée TAG bit 7 / TYPE attendu)\n"),
        KcUnwrapVerdict::RoundTripOk => {
            let _ = writeln!(s, "VERDICT sks kc_unwrap : ROUND-TRIP OK (PARAM 0 ; clé claire 32 o rendue == les 32 o d'entrée du kc_wrap) → le scellé natif keyclass 7 est RELISABLE octet-près (§10.2) — mot {raw:#018x}");
        }
        KcUnwrapVerdict::KeyMismatch => {
            let _ = writeln!(s, "VERDICT sks kc_unwrap : clé ≠ entrée (PARAM 0 mais la clé claire 32 o rendue DIFFÈRE des 32 o d'entrée du kc_wrap) — mot {raw:#018x}");
        }
        KcUnwrapVerdict::KeyUnreadable => {
            let _ = writeln!(s, "VERDICT sks kc_unwrap : PARAM 0 mais clé claire illisible @B+0x5c (longueur ≠ 32 ou instantané court) — mot {raw:#018x}");
        }
        KcUnwrapVerdict::Refus(reason) => {
            let _ = writeln!(s, "VERDICT sks kc_unwrap : REFUS ({reason}) → le SEP refuse de désenvelopper le scellé keyclass 7 — mot {raw:#018x}");
        }
    }
    if !matches!(v, KcUnwrapVerdict::NotSent) {
        s.push_str("instantané de B12 (0x80 o) :\n");
        s.push_str(&dump(snap));
    }
    s
}

/// Verdict of the change_lock_state transaction (J19-A1/A2). Success = the SEP→AP **unlock notification** `< TAG 0x00`
/// (the kernel stores it as the outcome word when present). A paired 0x84 reply with PARAM != 0 means a secret is
/// required (A1 → try A2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeLockStateVerdict {
    NotSent,
    Silence,
    /// NOTIF `< TAG 0x00` seen — the keybag is UNLOCKED (DATA = handle).
    Unlocked { handle: u32 },
    /// A paired 0x84 reply (no unlock notif): `status` != 0 = a secret is required.
    Reply { status: i8 },
    Error(String),
}

pub fn change_lock_state_verdict(rec: &[u8]) -> Result<(ChangeLockStateVerdict, u64, Vec<u8>), String> {
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("enregistrement change_lock_state illisible : {e}"))?;
    let snap = snap.to_vec();
    let v = match kind {
        sks_ipc::OUT_NOT_SENT => ChangeLockStateVerdict::NotSent,
        sks_ipc::OUT_SILENCE => ChangeLockStateVerdict::Silence,
        _ => {
            let w = Word::decode(raw);
            if sks_keybag::is_unlock_notif(&w) {
                ChangeLockStateVerdict::Unlocked { handle: w.data }
            } else if w.ep == sks_ipc::EP_SKS && w.tag & 0x80 != 0 {
                ChangeLockStateVerdict::Reply { status: sks_keybag::reply_word(&w).status }
            } else {
                ChangeLockStateVerdict::Error(format!("mot {raw:#018x} ni NOTIF 0x00 ni réponse appariée"))
            }
        }
    };
    Ok((v, raw, snap))
}

pub fn describe_change_lock_state_verdict(v: &ChangeLockStateVerdict, raw: u64, snap: &[u8]) -> String {
    let mut s = String::new();
    match v {
        ChangeLockStateVerdict::NotSent => s.push_str("VERDICT sks change_lock_state : NON ENVOYÉ (keybag non marqué system, ou requête manquante)\n"),
        ChangeLockStateVerdict::Silence => s.push_str("VERDICT sks change_lock_state : SILENCE (ni NOTIF 0x00 ni réponse appariée)\n"),
        ChangeLockStateVerdict::Unlocked { handle } => {
            let _ = writeln!(s, "VERDICT sks change_lock_state : DÉVERROUILLÉ (NOTIF < TAG 0x00, handle {handle:#010x}) mot {raw:#018x}");
        }
        ChangeLockStateVerdict::Reply { status } => {
            let _ = writeln!(s, "VERDICT sks change_lock_state : réponse appariée PARAM {status} (≠ déverrouillage : un secret est probablement requis — A1 → tenter A2) mot {raw:#018x}");
        }
        ChangeLockStateVerdict::Error(reason) => {
            let _ = writeln!(s, "VERDICT sks change_lock_state : ERREUR ({reason}) mot {raw:#018x}");
        }
    }
    if !matches!(v, ChangeLockStateVerdict::NotSent) {
        s.push_str("instantané de B12 (0x80 o) :\n");
        s.push_str(&dump(snap));
    }
    s
}

// J20-A — scrd ContextCreate (EP 0x0a), OFFLINE: the kernel sends the two VU words itself (init then ContextCreate), so
// the tool has NOTHING to build; it only decodes the extra outcome record (the 7th for allow_sks=12) and prints the
// verdict. The mailbox envelope is VU (acm_token.md §12): reply = EP 0x0a, TAG 3 (echo, NOT |0x80), length 0x15; the
// 21-byte reply OOL = [16-byte handle][status byte at +0x10][u32]. The status is the OOL byte, NOT the mailbox word.

/// Verdict of the scrd ContextCreate transaction (J20-A). A reply (EP 0x0a, TAG 3 echo, length 0x15) with a >= 21-byte
/// snapshot and OOL status byte (+0x10) == 0 yields the 16-byte context handle; status != 0 = REFUS; no reply = SILENCE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScrdContextVerdict {
    NotSent,
    Silence,
    /// Reply whose mailbox `info` field (DATA) != 0 = SEP error code (VU §13; run J20-A returned 94 for a frame without
    /// the session UID). Checked BEFORE the OOL, since on error the SEP writes nothing to OOL B.
    SepError { info: u32 },
    /// Reply with info == 0, OOL status (+0x10) == 0 and a full 21-byte OOL: the 16-byte ACM context handle (VU §11.1/§13).
    Handle([u8; 16]),
    /// Reply (info 0), but the snapshot was shorter than a full reply (< 21 bytes).
    RepliedShort,
    /// Reply with info == 0 but the OOL status byte (+0x10) != 0 (a refusal).
    Refused { status: u8 },
    Error(String),
}

pub fn scrd_context_verdict(rec: &[u8]) -> Result<(ScrdContextVerdict, u64, Vec<u8>), String> {
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("enregistrement scrd ContextCreate illisible : {e}"))?;
    let snap = snap.to_vec();
    let v = match kind {
        sks_ipc::OUT_NOT_SENT => ScrdContextVerdict::NotSent,
        sks_ipc::OUT_SILENCE => ScrdContextVerdict::Silence,
        _ => {
            // The kernel stores the received reply word; it should be a scrd reply (EP 0x0a, TAG 3 echo, length 0x15).
            let w = Word::decode(raw);
            let info = scrd::scrd_reply_info(&w);
            if !scrd::is_scrd_reply(&w) {
                ScrdContextVerdict::Error(format!("mot {raw:#018x} n'est pas une réponse scrd appariée (EP 0x0a, TAG 3)"))
            } else if info != 0 {
                // VU §13: the mailbox `info` field (DATA) is the SEP return code; != 0 = error (no OOL written).
                ScrdContextVerdict::SepError { info }
            } else if snap.len() < scrd::CTX_CREATE_REPLY_LEN {
                ScrdContextVerdict::RepliedShort
            } else if snap[scrd::CTX_CREATE_HANDLE_LEN] != 0 {
                // Status byte at OOL +0x10 (VU §11.1), reached only on info == 0.
                ScrdContextVerdict::Refused { status: snap[scrd::CTX_CREATE_HANDLE_LEN] }
            } else if let Some(h) = scrd::parse_context_create_reply(&snap) {
                ScrdContextVerdict::Handle(h)
            } else {
                ScrdContextVerdict::RepliedShort
            }
        }
    };
    Ok((v, raw, snap))
}

pub fn describe_scrd_context_verdict(v: &ScrdContextVerdict, raw: u64, snap: &[u8]) -> String {
    let mut s = String::new();
    match v {
        ScrdContextVerdict::NotSent => s.push_str("VERDICT scrd ContextCreate : NON ENVOYÉ (scrd non ouvert, ou chaîne J19-A1 incomplète)\n"),
        ScrdContextVerdict::Silence => {
            s.push_str("VERDICT scrd ContextCreate : SILENCE (aucune réponse EP 0x0a TAG 3)\n");
        }
        ScrdContextVerdict::SepError { info } => {
            let _ = writeln!(s, "VERDICT scrd ContextCreate : ERREUR SEP info={info} ({info:#x}) mot {raw:#018x}");
        }
        ScrdContextVerdict::Handle(h) => {
            let _ = writeln!(s, "VERDICT scrd ContextCreate : handle={} (RÉPONDU info 0 → SUCCÈS, état 0) mot {raw:#018x}", hex(h));
        }
        ScrdContextVerdict::RepliedShort => {
            let _ = writeln!(s, "VERDICT scrd ContextCreate : RÉPONDU mais instantané B0a trop court (< 21 o) mot {raw:#018x}");
        }
        ScrdContextVerdict::Refused { status } => {
            let _ = writeln!(s, "VERDICT scrd ContextCreate : REFUS (réponse 21 o, état OOL +0x10 = {status:#04x} ≠ 0) mot {raw:#018x}");
        }
        ScrdContextVerdict::Error(reason) => {
            let _ = writeln!(s, "VERDICT scrd ContextCreate : ERREUR ({reason}) mot {raw:#018x}");
        }
    }
    if !matches!(v, ScrdContextVerdict::NotSent) {
        s.push_str("instantané de B0a (0x80 o) :\n");
        s.push_str(&dump(snap));
    }
    s
}

// --- J29 (allow_sks=19) : import-natif du keybag/escrow macOS (replay) — verdicts ----------------------------------

/// Verdict du load_keybag d'import (TAG 0x03, TYPE 3) : PARAM 0 → le SEP a CHARGÉ le keybag macOS en session native et
/// rendu un handle (lu à OOL B +0x58, grandeur INCONNUE §15.9) ; sinon REFUS. Réutilise `CreatekeybagVerdict`.
pub fn import_loadkeybag_verdict(rec: &[u8]) -> Result<(CreatekeybagVerdict, u64, Vec<u8>), String> {
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("enregistrement load_keybag (import) illisible : {e}"))?;
    let snap = snap.to_vec();
    let v = match kind {
        sks_ipc::OUT_NOT_SENT => CreatekeybagVerdict::NotSent,
        sks_ipc::OUT_SILENCE => CreatekeybagVerdict::Silence,
        _ => {
            let w = Word::decode(raw);
            let rw = sks_keybag::reply_word(&w);
            if !sks_keybag::is_loadkeybag_import_reply(&w) {
                CreatekeybagVerdict::Refus(format!("mot {raw:#018x} non apparié (EP/TAG bit 7/TYPE 0x03)"))
            } else if rw.status != 0 {
                CreatekeybagVerdict::Refus(format!("PARAM {} = statut signé ≠ 0 (le SEP refuse le keybag disque macOS en session native)", rw.status))
            } else {
                // Le noyau caviarde la réponse (ligne rouge secret) et ne laisse que le handle de chaînage ; un
                // instantané brut (ancien .ko) est encore lu à +0x58 mais n'est plus jamais affiché ni écrit.
                match sks_keybag::RedactedReply::decode(&snap) {
                    Some(r) => match r.handle {
                        Some(h) => CreatekeybagVerdict::Handle(h),
                        None => CreatekeybagVerdict::Refus("PARAM 0 mais aucun handle dans le résumé caviardé".into()),
                    },
                    None => match sks_keybag::import_reply_handle(&snap) {
                        Ok(h) => CreatekeybagVerdict::Handle(h),
                        Err(e) => CreatekeybagVerdict::Refus(format!("handle illisible à +0x58 : {e}")),
                    },
                }
            }
        }
    };
    Ok((v, raw, snap))
}

/// Ligne de résumé d'une réponse EP 0x12 caviardée (jamais d'octets de réponse). Un instantané qui n'est pas le résumé
/// du noyau n'est PAS affiché.
pub fn describe_redacted(snap: &[u8]) -> String {
    match sks_keybag::RedactedReply::decode(snap) {
        Some(r) => format!(
            "réponse B12 CAVIARDÉE : longueur déclarée {:#x}, {:#x} o lus, {} non nuls, sha256[0..8] {}{}\n",
            r.declared,
            r.len,
            r.nonzero,
            hex(&r.sha8),
            r.handle.map(|h| format!(", handle de chaînage {h:#010x}")).unwrap_or_default()
        ),
        None => "réponse B12 NON affichée (instantané non caviardé par le noyau : ancien .ko ? — octets ignorés)\n".to_string(),
    }
}

pub fn describe_import_loadkeybag_verdict(v: &CreatekeybagVerdict, raw: u64, snap: &[u8]) -> String {
    let mut s = String::new();
    match v {
        CreatekeybagVerdict::NotSent => s.push_str("VERDICT sks load_keybag (import) : NON ENVOYÉ\n"),
        CreatekeybagVerdict::Silence => s.push_str("VERDICT sks load_keybag (import) : REFUS/SILENCE (aucune réponse appariée TYPE 0x03)\n"),
        CreatekeybagVerdict::Handle(h) => {
            let _ = writeln!(s, "VERDICT sks load_keybag (import) : CHARGÉ, handle={h:#010x} (PARAM 0 ; le SEP accepte le keybag disque macOS en session native) mot {raw:#018x}");
        }
        CreatekeybagVerdict::Refus(reason) => {
            let _ = writeln!(s, "VERDICT sks load_keybag (import) : REFUS ({reason}) mot {raw:#018x}");
        }
    }
    // LIGNE ROUGE SECRET : jamais d'octets de réponse EP 0x12 ici (résumé caviardé seulement).
    if !matches!(v, CreatekeybagVerdict::NotSent | CreatekeybagVerdict::Silence) {
        s.push_str(&describe_redacted(snap));
    }
    s
}

/// Verdict de fv_unwrap_vek (TAG 0x41, TYPE 4) : PARAM 0 → le SEP a désenveloppé le VEK / déverrouillé (VEK rendu en
/// OOL B, RÉDIGÉ, non lu ici) ; PARAM ≠ 0 → REFUS (escrow macOS rejeté en session native, ou couplage xART, §15.6/§15.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FvUnwrapVerdict {
    NotSent,
    Silence,
    Unwrapped,
    Refus(String),
}

pub fn fv_unwrap_verdict(rec: &[u8]) -> Result<(FvUnwrapVerdict, u64, Vec<u8>), String> {
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("enregistrement fv_unwrap_vek illisible : {e}"))?;
    let snap = snap.to_vec();
    let v = match kind {
        sks_ipc::OUT_NOT_SENT => FvUnwrapVerdict::NotSent,
        sks_ipc::OUT_SILENCE => FvUnwrapVerdict::Silence,
        _ => {
            let w = Word::decode(raw);
            let rw = sks_keybag::reply_word(&w);
            if !sks_keybag::is_fv_unwrap_reply(&w) {
                FvUnwrapVerdict::Refus(format!("mot {raw:#018x} non apparié (EP/TAG bit 7/TYPE 0x04)"))
            } else if rw.status == 0 {
                FvUnwrapVerdict::Unwrapped
            } else {
                FvUnwrapVerdict::Refus(format!("PARAM {} = statut signé ≠ 0", rw.status))
            }
        }
    };
    Ok((v, raw, snap))
}

pub fn describe_fv_unwrap_verdict(v: &FvUnwrapVerdict, raw: u64, snap: &[u8]) -> String {
    let mut s = String::new();
    match v {
        FvUnwrapVerdict::NotSent => s.push_str("VERDICT sks fv_unwrap_vek : NON ENVOYÉ (load_keybag refusé → sans objet)\n"),
        FvUnwrapVerdict::Silence => s.push_str("VERDICT sks fv_unwrap_vek : SILENCE (aucune réponse appariée TYPE 0x04 ; une notif unlock < TAG 0x00 a pu passer, voir dmesg)\n"),
        FvUnwrapVerdict::Unwrapped => {
            let _ = writeln!(s, "VERDICT sks fv_unwrap_vek : DÉSENVELOPPÉ (PARAM 0 ; le SEP a accepté l'escrow VEK/KEK macOS en session native, VEK rendu RÉDIGÉ) mot {raw:#018x}");
        }
        FvUnwrapVerdict::Refus(reason) => {
            let _ = writeln!(s, "VERDICT sks fv_unwrap_vek : REFUS ({reason}) mot {raw:#018x}");
        }
    }
    // LIGNE ROUGE SECRET : avec PARAM 0, B12 porte le VEK. Jamais d'octets de réponse ici (résumé caviardé seulement).
    if !matches!(v, FvUnwrapVerdict::NotSent | FvUnwrapVerdict::Silence) {
        s.push_str(&describe_redacted(snap));
    }
    s
}

/// allow_sks=23 (sonde bit2 media-key) : verdict d'unwrap_media_key. Le SIGNAL de bit2 lui-même est la notif lockState
/// uid 501 EP 0x08 (T0/T1, dans dmesg), PAS ce PARAM ; ce verdict dit seulement si le SEP a RÉPONDU au 0x32.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaUnwrapVerdict {
    NotSent,
    Silence,
    Unwrapped,
    Refus(String),
}

pub fn media_unwrap_verdict(rec: &[u8]) -> Result<(MediaUnwrapVerdict, u64, Vec<u8>), String> {
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("enregistrement unwrap_media_key illisible : {e}"))?;
    let snap = snap.to_vec();
    let v = match kind {
        sks_ipc::OUT_NOT_SENT => MediaUnwrapVerdict::NotSent,
        sks_ipc::OUT_SILENCE => MediaUnwrapVerdict::Silence,
        _ => {
            let w = Word::decode(raw);
            let rw = sks_keybag::reply_word(&w);
            if !sks_keybag::is_media_unwrap_reply(&w) {
                MediaUnwrapVerdict::Refus(format!("mot {raw:#018x} non apparié (EP/TAG bit 7/TYPE 0x03)"))
            } else if rw.status == 0 {
                MediaUnwrapVerdict::Unwrapped
            } else {
                MediaUnwrapVerdict::Refus(format!("PARAM {} = statut signé ≠ 0", rw.status))
            }
        }
    };
    Ok((v, raw, snap))
}

pub fn describe_media_unwrap_verdict(v: &MediaUnwrapVerdict, raw: u64, snap: &[u8]) -> String {
    let mut s = String::new();
    match v {
        MediaUnwrapVerdict::NotSent => s.push_str("VERDICT sks unwrap_media_key : NON ENVOYÉ (set_env non ACCEPTÉ, ou requête manquante)\n"),
        MediaUnwrapVerdict::Silence => s.push_str("VERDICT sks unwrap_media_key : SILENCE (aucune réponse appariée TYPE 0x03 ; le signal de bit2 est la notif lockState EP 0x08, voir dmesg)\n"),
        MediaUnwrapVerdict::Unwrapped => {
            let _ = writeln!(s, "VERDICT sks unwrap_media_key : DÉSENVELOPPÉ (PARAM 0 ; le SEP a accepté la media-key disque en session native) mot {raw:#018x}");
        }
        MediaUnwrapVerdict::Refus(reason) => {
            let _ = writeln!(s, "VERDICT sks unwrap_media_key : REFUS ({reason}) mot {raw:#018x}");
        }
    }
    // LIGNE ROUGE SECRET : avec PARAM 0, B12 porte la media-key EN CLAIR. Jamais d'octets ici : seulement le résumé
    // caviardé du noyau (longueur, octets non nuls, sha256/8). Un instantané qui n'est PAS ce résumé n'est pas affiché.
    if !matches!(v, MediaUnwrapVerdict::NotSent | MediaUnwrapVerdict::Silence) {
        match sks_keybag::RedactedReply::decode(snap) {
            Some(r) => {
                let _ = writeln!(
                    s,
                    "réponse B12 CAVIARDÉE : longueur déclarée {:#x}, {:#x} o lus, {} non nuls, sha256[0..8] {}",
                    r.declared, r.len, r.nonzero, hex(&r.sha8)
                );
            }
            None => s.push_str("réponse B12 NON affichée (instantané non caviardé par le noyau : ancien .ko ? — octets ignorés)\n"),
        }
    }
    s
}

/// Remplace, dans l'enregistrement d'outcome unwrap_media_key (`OUT_SIZE` o), tout instantané qui ne serait pas le
/// résumé caviardé par des zéros, AVANT toute écriture sur disque. Défense en profondeur (le noyau caviarde déjà).
pub fn sanitize_media_record(rec: &mut [u8]) {
    if rec.len() < sks_ipc::OUT_SIZE {
        rec.fill(0);
        return;
    }
    let snap = &mut rec[sks_ipc::OUT_HDR..sks_ipc::OUT_SIZE];
    match sks_keybag::RedactedReply::decode(snap) {
        Some(r) => snap.copy_from_slice(&r.encode()),
        None => snap.fill(0),
    }
}

/// J38/J39 : le 10e enregistrement est le résumé NON SECRET des 4 opérations scrd (magie `J38S`, champs info/longueur/
/// satisfied/exigence, jamais le handle). `sanitize_media_record` le mettait à zéro (ce n'est pas un résumé caviardé
/// EP 0x12) d'où « magie absente » en J38. Ici : réencodé depuis ses seuls champs connus, sinon mis à zéro.
pub fn sanitize_j38_summary_record(rec: &mut [u8]) {
    if rec.len() < sks_ipc::OUT_SIZE {
        rec.fill(0);
        return;
    }
    let snap = &mut rec[sks_ipc::OUT_HDR..sks_ipc::OUT_SIZE];
    match scrd::decode_j38(snap) {
        Some(ops) => snap.copy_from_slice(&scrd::encode_j38(&ops)),
        None => snap.fill(0),
    }
}

// --- J35 (allow_sks=26) : keybag natif créé AVEC le passcode de test, puis verify_secret 0x7c — verdicts -------------

/// Noms des enregistrements 2..7 de J35 (après getcap et set_env), dans l'ordre du noyau.
pub const J35_STEPS: [&str; 5] = ["create_keybag", "copy_keybag", "make_system_keybag", "change_lock_state", "verify_secret"];

/// Lecture d'un enregistrement J35. Seuls le mot réponse (PARAM, TAG, TYPE) et le résumé caviardé du noyau sont lus ;
/// jamais un octet de réponse. Rend (ligne, réponse appariée lue ?, PARAM 0 ou notif de déverrouillage ?).
pub fn j35_step(idx: usize, rec: &[u8]) -> Result<(String, bool, bool), String> {
    chain_step("J35", idx, rec)
}

/// Lecture d'un enregistrement de la chaîne J35/J36 (même disposition), préfixée par `label`.
pub fn chain_step(label: &str, idx: usize, rec: &[u8]) -> Result<(String, bool, bool), String> {
    let name = J35_STEPS.get(idx).ok_or("rang J35/J36 hors bornes")?;
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("{name} : enregistrement illisible ({e:?})"))?;
    let red = match sks_keybag::RedactedReply::decode(snap) {
        Some(r) => format!(
            " ; B12 CAVIARDÉE : longueur déclarée {:#x}, {:#x} o lus, {} non nuls, sha256[0..8] {}{}",
            r.declared,
            r.len,
            r.nonzero,
            hex(&r.sha8),
            r.handle.map(|h| format!(", handle {h:#010x}")).unwrap_or_default()
        ),
        None if kind == sks_ipc::OUT_REPLIED => " ; B12 NON affichée (instantané non caviardé : pas un .ko J35/J36 — octets ignorés)".into(),
        None => String::new(),
    };
    Ok(match kind {
        sks_ipc::OUT_NOT_SENT => (format!("{label} {name} : NON ENVOYÉ"), false, false),
        sks_ipc::OUT_SILENCE => (format!("{label} {name} : SILENCE"), false, false),
        sks_ipc::OUT_REPLIED => {
            let w = Word::decode(raw);
            if idx == 3 && sks_keybag::is_unlock_notif(&w) {
                (format!("{label} {name} : DÉVERROUILLÉ (NOTIF < TAG 0x00, DATA {:#010x}){red}", w.data), true, true)
            } else {
                let rw = sks_keybag::reply_word(&w);
                (format!("{label} {name} : TAG {:#04x} TYPE {:#04x} PARAM {} ({:#04x}){red}", w.tag, w.ty, rw.status, w.param), true, rw.status == 0 && w.tag & 0x80 != 0)
            }
        }
        k => return Err(format!("{name} : type d'enregistrement inconnu {k}")),
    })
}

/// Verdict J35 sur les 5 enregistrements keybag (create, copy, make_system, change_lock_state, verify_secret).
/// rc 0 = le verify_secret a une réponse appariée LUE (quel que soit son PARAM : c'est la mesure) après une chaîne
/// complète ; rc 1 = chaîne incomplète, silence ou non envoyé (incohérence → fail-closed, rien à conclure).
pub fn j35_verdict(recs: &[u8]) -> Result<(String, i32), String> {
    let mut s = String::new();
    let mut ok = [false; 5];
    let mut read = [false; 5];
    for (i, okv) in ok.iter_mut().enumerate() {
        let r = recs.get(sks_ipc::OUT_SIZE * i..sks_ipc::OUT_SIZE * (i + 1)).ok_or("enregistrements J35 trop courts")?;
        let (line, rd, good) = j35_step(i, r)?;
        let _ = writeln!(s, "{line}");
        *okv = good;
        read[i] = rd;
    }
    let chain_ok = ok[..4].iter().all(|&x| x);
    let vs_word = recs.get(sks_ipc::OUT_SIZE * 4..sks_ipc::OUT_SIZE * 5).and_then(|r| sks_ipc::decode_outcome(r).ok()).map(|(_, raw, _)| raw);
    let rc = if chain_ok && read[4] {
        let st = vs_word.map(|r| i32::from(sks_keybag::reply_word(&Word::decode(r)).status));
        let lecture = match st {
            Some(0) => "PARAM 0 : le SEP RECONNAÎT le passcode donné au create_keybag (J21/J22 : secret ≠ blob1 → −5). Suite possible : 2e temps (verify_secret à credential puis 0x03), go Albert",
            Some(-5) => "PARAM −5 : même refus que J21/J22 alors que secret = blob1 du create → le blob1 n'est pas (ou pas seul) le passcode vérifié ; voie « passcode à la création » close sur cette forme",
            Some(-1) => "PARAM −1 : keybag introuvable pour verify_secret (macOS : −1 avant chargement du keybag) → handle/neg_uid à revoir, rien conclu sur le passcode",
            _ => "PARAM inédit : à analyser (docs/native_keybag_passcode.md §5)",
        };
        let _ = writeln!(s, "J35 VERDICT : chaîne complète, verify_secret lu — {lecture}");
        0
    } else {
        let _ = writeln!(s, "J35 VERDICT : chaîne INCOMPLÈTE ou verify_secret non lu (fail-closed) — rien à conclure sur le passcode");
        1
    };
    Ok((s, rc))
}

/// Verdict J36 (`docs/native_enroll_gate_j36.md`) sur les 5 enregistrements keybag : même disposition que J35, mais le
/// verify_secret est la trame 0x8c (passcode de test + credential de test J36). rc 0 = verify_secret lu après une chaîne
/// complète (son PARAM est la 1re mesure ; la 2e, le 0x03, est lue par sbiod et le noyau) ; rc 1 = chaîne incomplète.
pub fn j36_verdict(recs: &[u8]) -> Result<(String, i32), String> {
    let mut s = String::new();
    let mut ok = [false; 5];
    let mut read = [false; 5];
    for i in 0..5 {
        let r = recs.get(sks_ipc::OUT_SIZE * i..sks_ipc::OUT_SIZE * (i + 1)).ok_or("enregistrements J36 trop courts")?;
        let (line, rd, good) = chain_step("J36", i, r)?;
        let _ = writeln!(s, "{line}");
        ok[i] = good;
        read[i] = rd;
    }
    let vs_word = recs.get(sks_ipc::OUT_SIZE * 4..sks_ipc::OUT_SIZE * 5).and_then(|r| sks_ipc::decode_outcome(r).ok()).map(|(_, raw, _)| raw);
    if ok[..4].iter().all(|&x| x) && read[4] {
        let st = vs_word.map(|r| i32::from(sks_keybag::reply_word(&Word::decode(r)).status));
        let lecture = match st {
            Some(0) => "PARAM 0 : passcode reconnu AVEC le credential de test J36 ; le noyau admet le 0x03 (verdict du 0x03 : sbiod / dmesg « VERDICT sbio 0x03 »)",
            Some(-5) => "PARAM −5 : refus alors que J35 (même secret, SANS credential) rendait 0 → le credential 16 o est en cause ; 0x03 NON envoyé",
            _ => "PARAM inédit : 0x03 NON envoyé, à analyser (docs/native_enroll_gate_j36.md §5)",
        };
        let _ = writeln!(s, "J36 VERDICT verify_secret 0x8c : {lecture}");
        Ok((s, 0))
    } else {
        let _ = writeln!(s, "J36 VERDICT : chaîne INCOMPLÈTE ou verify_secret non lu (fail-closed) — 0x03 jamais envoyé, rien à conclure");
        Ok((s, 1))
    }
}

/// Issue du scrd ContextCreate de J37 (8e enregistrement), lue sur le mot réponse et le résumé caviardé du noyau.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum J37Scrd {
    NotSent,
    Silence,
    /// Mot reçu mais pas un écho EP 0x0a TAG 1 (incohérent).
    Odd,
    /// `info` ≠ 0 : erreur SEP (J20-A sous TAG 3 : 94).
    SepError(u32),
    /// `info` 0 mais longueur < 0x15 : aucun handle.
    NoHandle(u16),
    /// `info` 0, longueur ≥ 0x15 : le noyau a gardé le handle (jamais rendu ici).
    Handle(u16),
}

/// Lecture du 8e enregistrement J37 (scrd ContextCreate). Jamais un octet de réponse : mot + résumé caviardé.
pub fn j37_scrd_step(rec: &[u8]) -> Result<(String, J37Scrd), String> {
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("scrd ContextCreate : enregistrement illisible ({e:?})"))?;
    let red = match sks_keybag::RedactedReply::decode(snap) {
        Some(r) => format!(" ; B0a CAVIARDÉE : {} o lus, {} non nuls, sha256[0..8] {}", r.len, r.nonzero, hex(&r.sha8)),
        None if kind == sks_ipc::OUT_REPLIED => " ; B0a NON affichée (instantané non caviardé : pas un .ko J37 — octets ignorés)".into(),
        None => String::new(),
    };
    Ok(match kind {
        sks_ipc::OUT_NOT_SENT => ("J37 scrd ContextCreate : NON ENVOYÉ".into(), J37Scrd::NotSent),
        sks_ipc::OUT_SILENCE => ("J37 scrd ContextCreate : SILENCE".into(), J37Scrd::Silence),
        sks_ipc::OUT_REPLIED => {
            let w = Word::decode(raw);
            let (info, len) = (scrd::scrd_reply_info(&w), scrd::scrd_len(&w));
            let st = if !scrd::is_scrd_reply_tag(&w, scrd::TAG_CMD_MACOS) {
                J37Scrd::Odd
            } else if info != 0 {
                J37Scrd::SepError(info)
            } else if usize::from(len) >= scrd::CTX_CREATE_REPLY_LEN {
                J37Scrd::Handle(len)
            } else {
                J37Scrd::NoHandle(len)
            };
            let what = match st {
                J37Scrd::Handle(_) => "SUCCÈS, handle 16 o gardé par le noyau (caviardé)".to_string(),
                J37Scrd::SepError(i) => format!("ERREUR SEP info={i} ({i:#x})"),
                J37Scrd::NoHandle(_) => "info 0 sans handle (réponse < 21 o)".to_string(),
                _ => "mot inattendu (pas un écho EP 0x0a TAG 1)".to_string(),
            };
            (format!("J37 scrd ContextCreate : TAG {:#04x} length16 {len:#x} info {info} → {what}{red} (mot {raw:#018x})", w.tag), st)
        }
        k => return Err(format!("scrd ContextCreate : type d'enregistrement inconnu {k}")),
    })
}

/// Verdict J37 (`docs/native_enroll_gate_j37.md` §5) sur les 7 enregistrements après getcap/set_env : create, copy,
/// make_system, change_lock_state, verify_secret 0x7c, scrd ContextCreate, verify_secret 0x8c. rc 0 = une mesure a été
/// LUE (0x8c lu, ou 0x7c refusé lu) ; rc 1 = chaîne incomplète / silence (rien à conclure).
pub fn j37_verdict(recs: &[u8]) -> Result<(String, i32), String> {
    let rec = |i: usize| recs.get(sks_ipc::OUT_SIZE * i..sks_ipc::OUT_SIZE * (i + 1)).ok_or("enregistrements J37 trop courts".to_string());
    let status = |r: &[u8]| sks_ipc::decode_outcome(r).ok().filter(|(k, _, _)| *k == sks_ipc::OUT_REPLIED).map(|(_, raw, _)| i32::from(sks_keybag::reply_word(&Word::decode(raw)).status));
    let mut s = String::new();
    let mut chain_ok = true;
    for i in 0..4 {
        let (line, _, good) = chain_step("J37", i, rec(i)?)?;
        let _ = writeln!(s, "{line}");
        chain_ok &= good;
    }
    let (l1, rd1, _) = chain_step("J37 (1er temps, 0x7c)", 4, rec(4)?)?;
    let _ = writeln!(s, "{l1}");
    let (ls, sc) = j37_scrd_step(rec(5)?)?;
    let _ = writeln!(s, "{ls}");
    let (l2, rd2, _) = chain_step("J37 (2e temps, 0x8c)", 4, rec(6)?)?;
    let _ = writeln!(s, "{l2}");
    if !chain_ok || !rd1 {
        let _ = writeln!(s, "J37 VERDICT : chaîne INCOMPLÈTE ou 0x7c non lu (fail-closed) — rien à conclure");
        return Ok((s, 1));
    }
    let st1 = status(rec(4)?);
    if st1 != Some(0) {
        let _ = writeln!(s, "J37 VERDICT : 0x7c PARAM {st1:?} alors que J35 rendait 0 (même trame) → à analyser ; scrd/0x8c/0x03 non joués");
        return Ok((s, 0));
    }
    if !rd2 {
        let _ = writeln!(s, "J37 VERDICT : 0x7c PARAM 0, scrd {sc:?}, mais 0x8c NON lu (silence / non envoyé) → rien à conclure sur le credential");
        return Ok((s, 1));
    }
    let st2 = status(rec(6)?);
    let lecture = match (sc, st2) {
        (J37Scrd::Handle(_), Some(0)) => "(b) TRANCHÉ : 0x8c PARAM 0 avec le handle du ContextCreate → le credential est un contexte ACM (scrd) ; le noyau admet le 0x03 (verdict : sbiod / dmesg « VERDICT sbio 0x03 »)".to_string(),
        (J37Scrd::Handle(_), Some(-1)) => "(b) 0x8c −1 MÊME avec un handle frais → le handle seul ne suffit pas (macOS joue 2 autres échanges scrd 0x33→0x18 et 0x18→0 avant le 0x8c, OOL non capturé) ; 0x03 NON envoyé".to_string(),
        (J37Scrd::Handle(_), x) => format!("(b) 0x8c PARAM {x:?} (inédit) avec le handle → à analyser ; 0x03 NON envoyé"),
        (_, Some(0)) => format!("(a) TRANCHÉ : 0x8c PARAM 0 avec le credential de TEST après le 0x7c (scrd {sc:?}) → l'ordre 0x7c→0x8c suffisait, le credential est libre ; le noyau admet le 0x03"),
        (_, Some(-1)) => format!("(a) 0x8c −1 avec le credential de test même après le 0x7c → l'ordre n'est pas en cause ; scrd {sc:?} : pas de handle à présenter (si info=94 : le TAG 1 ne lève pas l'erreur de J20-A)"),
        (_, x) => format!("(a) 0x8c PARAM {x:?} (inédit) avec le credential de test → à analyser ; 0x03 NON envoyé"),
    };
    let _ = writeln!(s, "J37 VERDICT : {lecture}");
    Ok((s, 0))
}

/// Lignes lisibles du résumé J38 (10e enregistrement) : pour chaque opération, envoyée / réponse / info / longueur, et
/// pour VerifyPolicy les champs non secrets (satisfied, type et état de l'exigence). `None` si le résumé est absent.
pub fn j38_ops_lines(rec: &[u8]) -> Result<(String, Option<[scrd::J38Op; scrd::J38_OPS]>), String> {
    let (kind, _raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("résumé J38 : enregistrement illisible ({e:?})"))?;
    if kind == sks_ipc::OUT_NOT_SENT {
        return Ok(("J38 scrd : aucune opération VerifyPolicy/Externalize envoyée".into(), None));
    }
    let ops = scrd::decode_j38(snap).ok_or("résumé J38 : magie absente (pas un .ko J38 ?)".to_string())?;
    let names = ["VerifyPolicy (1, avant 0x8c)", "ExternalizeContext (1, avant 0x8c)", "VerifyPolicy (2, après 0x8c)", "ExternalizeContext (2, après 0x8c)"];
    let mut s = String::new();
    for (i, op) in ops.iter().enumerate() {
        let vp = matches!(i, scrd::J38_VP1 | scrd::J38_VP2);
        if !op.sent {
            let _ = writeln!(s, "J38 scrd {} : NON ENVOYÉ", names[i]);
        } else if !op.replied {
            let _ = writeln!(s, "J38 scrd {} : SILENCE", names[i]);
        } else if vp && op.info == 0 {
            let _ = writeln!(s, "J38 scrd {} : info 0, réponse {:#x} o ; satisfied {} ; exigence type {} état {} données {} o", names[i], op.len, op.vp.satisfied, op.vp.req_type, op.vp.req_state, op.vp.req_data_len);
        } else {
            let _ = writeln!(s, "J38 scrd {} : info {} ({:#x}), réponse {:#x} o", names[i], op.info as i32, op.info, op.len);
        }
    }
    Ok((s, Some(ops)))
}

/// Verdict J38 (`docs/native_enroll_gate_j38.md` §5) sur les 8 enregistrements après getcap/set_env : les 7 de J37
/// puis le résumé des 4 opérations scrd. rc 0 = une mesure a été LUE ; rc 1 = rien à conclure.
pub fn j38_verdict(recs: &[u8]) -> Result<(String, i32), String> {
    let rec = |i: usize| recs.get(sks_ipc::OUT_SIZE * i..sks_ipc::OUT_SIZE * (i + 1)).ok_or("enregistrements J38 trop courts".to_string());
    let status = |r: &[u8]| sks_ipc::decode_outcome(r).ok().filter(|(k, _, _)| *k == sks_ipc::OUT_REPLIED).map(|(_, raw, _)| i32::from(sks_keybag::reply_word(&Word::decode(raw)).status));
    let mut s = String::new();
    let mut chain_ok = true;
    for i in 0..4 {
        let (line, _, good) = chain_step("J38", i, rec(i)?)?;
        let _ = writeln!(s, "{line}");
        chain_ok &= good;
    }
    let (l1, rd1, _) = chain_step("J38 (0x7c)", 4, rec(4)?)?;
    let _ = writeln!(s, "{l1}");
    let (ls, sc) = j37_scrd_step(rec(5)?)?;
    let _ = writeln!(s, "{}", ls.replacen("J37", "J38", 1));
    let (lo, ops) = j38_ops_lines(rec(7)?)?;
    let _ = write!(s, "{lo}");
    let (l2, rd2, _) = chain_step("J38 (0x8c)", 4, rec(6)?)?;
    let _ = writeln!(s, "{l2}");
    if !chain_ok || !rd1 {
        let _ = writeln!(s, "J38 VERDICT : chaîne INCOMPLÈTE ou 0x7c non lu (fail-closed) — rien à conclure");
        return Ok((s, 1));
    }
    let st1 = status(rec(4)?);
    if st1 != Some(0) {
        let _ = writeln!(s, "J38 VERDICT : 0x7c PARAM {st1:?} alors que J35/J37 rendaient 0 → à analyser ; rien d'autre joué");
        return Ok((s, 0));
    }
    if !matches!(sc, J37Scrd::Handle(_)) {
        let _ = writeln!(s, "J38 VERDICT : ContextCreate sans handle ({sc:?}) alors que J37 en avait un → à analyser ; rien d'autre joué");
        return Ok((s, 0));
    }
    let Some(ops) = ops else {
        let _ = writeln!(s, "J38 VERDICT : handle présent mais aucune opération J38 envoyée → incohérent (pilote) ; rien à conclure");
        return Ok((s, 1));
    };
    let (vp1, ext1, vp2, ext2) = (ops[scrd::J38_VP1], ops[scrd::J38_EXT1], ops[scrd::J38_VP2], ops[scrd::J38_EXT2]);
    if !(ext1.sent && ext1.replied && ext1.info == 0 && ext1.len == 0) {
        let what = if !vp1.replied {
            "VerifyPolicy (1) sans réponse".to_string()
        } else if !ext1.sent {
            format!("VerifyPolicy (1) info {} longueur {:#x} → arrêt avant l'Externalize", vp1.info as i32, vp1.len)
        } else if !ext1.replied {
            "ExternalizeContext (1) sans réponse".to_string()
        } else {
            format!("ExternalizeContext (1) info {} ({:#x}) longueur {:#x}", ext1.info as i32, ext1.info, ext1.len)
        };
        let _ = writeln!(s, "J38 VERDICT : {what} → 0x8c NON envoyé ; la forme/le sens de l'Externalize (cat 0x13) est à revoir");
        return Ok((s, 0));
    }
    if !rd2 {
        let _ = writeln!(s, "J38 VERDICT : Externalize (1) OK mais 0x8c NON lu (silence / non envoyé) → rien à conclure");
        return Ok((s, 1));
    }
    let vp1_txt = if vp1.info == 0 { format!("VerifyPolicy (1) satisfied {} état {}", vp1.vp.satisfied, vp1.vp.req_state) } else { format!("VerifyPolicy (1) info {}", vp1.info as i32) };
    let lecture = match status(rec(6)?) {
        Some(0) => {
            let tail = if ext2.sent && ext2.replied && ext2.info == 0 && ext2.len == 0 {
                "Externalize (2) OK → le noyau admet le 0x03 (verdict : sbiod / dmesg « VERDICT sbio 0x03 »)".to_string()
            } else {
                "paire scrd (2) incomplète → 0x03 NON admis".to_string()
            };
            let vp2_txt = if vp2.replied && vp2.info == 0 { format!("VerifyPolicy (2) satisfied {} état {}", vp2.vp.satisfied, vp2.vp.req_state) } else { format!("VerifyPolicy (2) envoyé {} réponse {} info {}", vp2.sent, vp2.replied, vp2.info as i32) };
            format!("TRANCHÉ : 0x8c PARAM 0 sur un contexte EXTERNALISÉ ({vp1_txt}) → le −1 de J37 venait de l'absence d'externalisation ; {vp2_txt} (1 = le passcode validé est lié au contexte) ; {tail}")
        }
        Some(-1) => format!("0x8c −1 MÊME sur un contexte externalisé ({vp1_txt}) → l'externalisation ne suffit pas : suspects suivants = keybag « system » uid 1000 vs session −502, ContextCreate sans session d'audit, valeurs preflight/maxUsage ; 0x03 NON envoyé"),
        x => format!("0x8c PARAM {x:?} (inédit) sur un contexte externalisé ({vp1_txt}) → à analyser ; 0x03 NON envoyé"),
    };
    let _ = writeln!(s, "J38 VERDICT : {lecture}");
    Ok((s, 0))
}

// --- mk25 (allow_sks=25, match_variant bit4) : chaîne keybag de login rejouée — verdicts -----------------------------

/// Verdict d'une trame de la chaîne keybag (`sks_keybag::KBC_*`). La réponse n'est jamais lue ici : PARAM + résumé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainVerdict {
    NotSent,
    Silence,
    /// PARAM 0. `handle` = handle de chaînage rendu par le 0x03 (None pour les autres trames).
    Accepted { handle: Option<u32> },
    Refus(String),
}

/// `idx` = rang de la trame (0..KBC_STEPS). Le TYPE (compteur de transaction natif) n'est pas contrôlé ici : le noyau
/// a déjà apparié la réponse ; on exige seulement EP 0x12 et TAG = op | 0x80.
pub fn chain_verdict(rec: &[u8], idx: usize) -> Result<(ChainVerdict, u64, Vec<u8>), String> {
    if idx >= sks_keybag::KBC_STEPS {
        return Err(format!("chaîne keybag : rang {idx} hors bornes"));
    }
    let name = sks_keybag::KBC_NAMES[idx];
    let (kind, raw, snap) = sks_ipc::decode_outcome(rec).map_err(|e| format!("enregistrement {name} illisible : {e}"))?;
    let snap = snap.to_vec();
    let v = match kind {
        sks_ipc::OUT_NOT_SENT => ChainVerdict::NotSent,
        sks_ipc::OUT_SILENCE => ChainVerdict::Silence,
        _ => {
            let w = Word::decode(raw);
            let rw = sks_keybag::reply_word(&w);
            if !sks_keybag::is_kbc_reply(&w, idx, w.ty) {
                ChainVerdict::Refus(format!("mot {raw:#018x} non apparié (EP 0x12 / TAG {:#04x})", sks_keybag::KBC_OPS[idx] | 0x80))
            } else if rw.status != 0 {
                ChainVerdict::Refus(format!("PARAM {} = statut signé ≠ 0", rw.status))
            } else {
                ChainVerdict::Accepted { handle: sks_keybag::RedactedReply::decode(&snap).and_then(|r| r.handle) }
            }
        }
    };
    Ok((v, raw, snap))
}

/// Code de sortie de `run --native-chain` quand le SEP REFUSE le passcode (cf. `chain_rc`). Lu par `sepd serve`
/// (`sepd::enroll::SKS_PASSCODE_REFUSED`, même valeur), qui ne réessaie alors plus.
pub const EXIT_PASSCODE_REFUSED: i32 = 3;

/// Code de sortie de la chaîne sur ses 5 enregistrements : 0 = tous PARAM 0. Chaîne `native` arrêtée sur la dernière
/// trame (device_state_transition, la seule qui porte le passcode) par une réponse appariée de PARAM ≠ 0 =
/// `EXIT_PASSCODE_REFUSED`. Tout le reste (silence, non envoyé, mot non apparié, trame précédente refusée) = 1.
pub fn chain_rc(recs: &[u8], native: bool) -> Result<i32, String> {
    for idx in 0..sks_keybag::KBC_STEPS {
        let r = recs.get(sks_ipc::OUT_SIZE * idx..sks_ipc::OUT_SIZE * (idx + 1)).ok_or("enregistrements de la chaîne trop courts")?;
        let (v, raw, _) = chain_verdict(r, idx)?;
        if matches!(v, ChainVerdict::Accepted { .. }) {
            continue;
        }
        let w = Word::decode(raw);
        let refused = matches!(v, ChainVerdict::Refus(_)) && sks_keybag::is_kbc_reply(&w, idx, w.ty);
        return Ok(if native && idx == sks_keybag::KBC_STEPS - 1 && refused { EXIT_PASSCODE_REFUSED } else { 1 });
    }
    Ok(0)
}

pub fn describe_chain_verdict(idx: usize, v: &ChainVerdict, raw: u64, snap: &[u8]) -> String {
    let name = sks_keybag::KBC_NAMES.get(idx).copied().unwrap_or("?");
    let op = sks_keybag::KBC_OPS.get(idx).copied().unwrap_or(0);
    let mut s = String::new();
    match v {
        ChainVerdict::NotSent => {
            let _ = writeln!(s, "VERDICT chaîne keybag #{idx} {name} ({op:#04x}) : NON ENVOYÉ (trame précédente refusée, ou requête manquante)");
        }
        ChainVerdict::Silence => {
            let _ = writeln!(s, "VERDICT chaîne keybag #{idx} {name} ({op:#04x}) : SILENCE (aucune réponse appariée)");
        }
        ChainVerdict::Accepted { .. } => {
            let _ = writeln!(s, "VERDICT chaîne keybag #{idx} {name} ({op:#04x}) : ACCEPTÉ (PARAM 0) mot {raw:#018x}");
        }
        ChainVerdict::Refus(reason) => {
            let _ = writeln!(s, "VERDICT chaîne keybag #{idx} {name} ({op:#04x}) : REFUS ({reason}) mot {raw:#018x}");
        }
    }
    if matches!(v, ChainVerdict::Accepted { .. } | ChainVerdict::Refus(_)) {
        s.push_str(&describe_redacted(snap));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use sep_proto::sks_ipc::{encode_outcome, OUT_NOT_SENT, OUT_REPLIED, OUT_SILENCE, OUT_SNAP};

    #[test]
    fn media_outcome_never_shows_reply_bytes() {
        let raw = Word::new(0x12, 0xb2, 3, 0, 0x00b4_0000).encode();
        // Stand-in reply bytes (NOT a key) that must never be printed nor written.
        let mut secret = [0u8; OUT_SNAP];
        for (i, x) in secret.iter_mut().enumerate() {
            *x = 0xc0 ^ i as u8;
        }
        // (a) old kernel: raw snapshot in the record -> sanitized to zeros, describe prints no byte.
        let mut rec = encode_outcome(OUT_REPLIED, raw, &secret);
        sanitize_media_record(&mut rec);
        assert!(rec[sks_ipc::OUT_HDR..].iter().all(|&x| x == 0));
        let (v, r, snap) = media_unwrap_verdict(&rec).unwrap();
        assert_eq!(v, MediaUnwrapVerdict::Unwrapped);
        let txt = describe_media_unwrap_verdict(&v, r, &snap);
        assert!(txt.contains("NON affichée") && !txt.contains("+0x0"));
        // (b) new kernel: redacted summary kept, printed as length + sha8 only.
        let sum = sks_keybag::redact_reply(&secret, 0xb4);
        let mut rec = encode_outcome(OUT_REPLIED, raw, &sum.encode());
        sanitize_media_record(&mut rec);
        let (v, r, snap) = media_unwrap_verdict(&rec).unwrap();
        let txt = describe_media_unwrap_verdict(&v, r, &snap);
        assert!(txt.contains("CAVIARDÉE") && txt.contains(&hex(&sum.sha8)));
        assert!(!txt.contains(&hex(&secret[..8])));
    }

    #[test]
    fn import_and_chain_outcomes_never_show_reply_bytes() {
        // Stand-in reply bytes (NOT a key).
        let mut secret = [0u8; OUT_SNAP];
        for (i, x) in secret.iter_mut().enumerate() {
            *x = 0x90 ^ (i as u8).wrapping_mul(3);
        }
        secret[0x58..0x5c].copy_from_slice(&1u32.to_le_bytes());
        // load_keybag (import) : résumé caviardé + handle de chaînage ; aucun dump.
        let raw = Word::new(0x12, 0x83, 3, 0, 0x005c_0000).encode();
        let sum = sks_keybag::redact_reply_with_handle(&secret[..0x5c], 0x5c);
        let rec = encode_outcome(OUT_REPLIED, raw, &sum.encode());
        let (v, r, snap) = import_loadkeybag_verdict(&rec).unwrap();
        assert_eq!(v, CreatekeybagVerdict::Handle(1));
        let txt = describe_import_loadkeybag_verdict(&v, r, &snap);
        assert!(txt.contains("CAVIARDÉE") && txt.contains("handle de chaînage 0x00000001"));
        assert!(!txt.contains("instantané") && !txt.contains(&hex(&secret[..8])));
        // fv_unwrap_vek : ancien noyau (instantané brut) → assaini, rien d'affiché.
        let raw = Word::new(0x12, 0xc1, 4, 0, 0x00a0_0000).encode();
        let mut rec = encode_outcome(OUT_REPLIED, raw, &secret);
        sanitize_media_record(&mut rec);
        let (v, r, snap) = fv_unwrap_verdict(&rec).unwrap();
        assert_eq!(v, FvUnwrapVerdict::Unwrapped);
        let txt = describe_fv_unwrap_verdict(&v, r, &snap);
        assert!(txt.contains("NON affichée") && !txt.contains(&hex(&secret[..4])));
        // Même sans assainissement, un instantané brut n'est jamais imprimé.
        let rec = encode_outcome(OUT_REPLIED, raw, &secret);
        let (v, r, snap) = fv_unwrap_verdict(&rec).unwrap();
        assert!(!describe_fv_unwrap_verdict(&v, r, &snap).contains(&hex(&secret[..4])));
        // Chaîne keybag : PARAM 0 / PARAM ≠ 0 / silence / mauvais TAG, résumé seulement.
        for idx in 0..sks_keybag::KBC_STEPS {
            let tag = sks_keybag::KBC_OPS[idx] | 0x80;
            let ok = Word::new(0x12, tag, 4 + idx as u8, 0, 0x0058_0000).encode();
            let sum = if idx == 0 { sks_keybag::redact_reply_with_handle(&secret[..0x5c], 0x5c) } else { sks_keybag::redact_reply(&secret[..0x58], 0x58) };
            let (v, r, snap) = chain_verdict(&encode_outcome(OUT_REPLIED, ok, &sum.encode()), idx).unwrap();
            assert_eq!(v, ChainVerdict::Accepted { handle: if idx == 0 { Some(1) } else { None } });
            let txt = describe_chain_verdict(idx, &v, r, &snap);
            assert!(txt.contains("ACCEPTÉ") && txt.contains("CAVIARDÉE") && !txt.contains(&hex(&secret[..8])));
            let ko = Word::new(0x12, tag, 4, 0xf5, 0).encode();
            let (v, _, _) = chain_verdict(&encode_outcome(OUT_REPLIED, ko, &[0; OUT_SNAP]), idx).unwrap();
            assert!(matches!(v, ChainVerdict::Refus(ref e) if e.contains("-11")));
            let (v, _, _) = chain_verdict(&encode_outcome(OUT_SILENCE, 0, &[0; OUT_SNAP]), idx).unwrap();
            assert_eq!(v, ChainVerdict::Silence);
            let other = Word::new(0x12, 0xb2, 4, 0, 0).encode();
            let (v, _, _) = chain_verdict(&encode_outcome(OUT_REPLIED, other, &[0; OUT_SNAP]), idx).unwrap();
            assert!(matches!(v, ChainVerdict::Refus(_)));
        }
        assert!(chain_verdict(&encode_outcome(OUT_SILENCE, 0, &[0; OUT_SNAP]), 5).is_err());
    }

    #[test]
    fn requests_build_and_describe() {
        for mode in [CdhashMode::Sha1, CdhashMode::Zero] {
            for cpx in [0u32, 2] {
                let gc = sks_ipc::encode_getcap(&getcap_fields(123, 0, 0, mode));
                let se = sks_setenv::encode_setenv(&setenv_fields(123, 0, 0, mode, cpx));
                assert!(describe_getcap(&gc).is_ok());
                assert!(describe_setenv(&se).is_ok());
                assert_eq!(sks_setenv::check_setenv(&se).unwrap().cpx, cpx);
            }
        }
    }

    fn se_reply_snap(state: u32) -> [u8; OUT_SNAP] {
        let mut b = [0u8; OUT_SNAP];
        b[0..4].copy_from_slice(&0x50u32.to_le_bytes());
        b[0x14..0x18].copy_from_slice(&2u32.to_le_bytes());
        b[0x54..0x58].copy_from_slice(&state.to_le_bytes());
        let d = sks_ipc::frame_digest(&b, 2, 0x54, 0x58).unwrap();
        b[4..20].copy_from_slice(&d);
        b
    }

    #[test]
    fn setenv_outcomes() {
        // c12 L181: `< EP=0x12 TAG=0xaa TYPE=0x02 PARAM=0x00 DATA=0x00580000`.
        let raw = 0x0058_0000_0002_aa12u64;
        let (v, _, _) = setenv_verdict(&encode_outcome(OUT_REPLIED, raw, &se_reply_snap(0))).unwrap();
        match v {
            SetenvVerdict::Accepted(r) => assert_eq!((r.hlen, r.version, r.digest_ok, r.state), (0x50, 2, true, 0)),
            x => panic!("{x:?}"),
        }
        assert!(matches!(setenv_verdict(&encode_outcome(OUT_REPLIED, raw, &se_reply_snap(1))).unwrap().0, SetenvVerdict::Error(_)));
        // PARAM 0xff = -1.
        let err = 0x0000_0000_ff02_aa12u64;
        assert!(matches!(setenv_verdict(&encode_outcome(OUT_REPLIED, err, &[0; OUT_SNAP])).unwrap().0, SetenvVerdict::Error(_)));
        assert_eq!(setenv_verdict(&encode_outcome(OUT_SILENCE, 0, &[0; OUT_SNAP])).unwrap().0, SetenvVerdict::Silence);
        assert_eq!(setenv_verdict(&encode_outcome(OUT_NOT_SENT, 0, &[0; OUT_SNAP])).unwrap().0, SetenvVerdict::NotSent);
    }

    #[test]
    fn nulldkey_build_describe_and_outcomes() {
        for mode in [CdhashMode::Sha1, CdhashMode::Zero] {
            let nd = sks_nulldkey::encode_nulldkey(&nulldkey_fields(123, 0, 0, mode));
            assert!(describe_nulldkey(&nd).is_ok());
            assert_eq!(sks_nulldkey::check_nulldkey(&nd).unwrap(), nulldkey_fields(123, 0, 0, mode));
        }
        // macOS c12 L187 shape with our TYPE 0x03: `< 0x12 TAG 0x8a TYPE 0x03 PARAM 0xff DATA 0`.
        let raw = 0x0000_0000_ff03_8a12u64;
        let (v, _, _) = nulldkey_verdict(&encode_outcome(OUT_REPLIED, raw, &[0; OUT_SNAP])).unwrap();
        match v {
            NulldkeyVerdict::Replied { status, body, .. } => {
                assert_eq!(status, -1);
                assert!(body.is_none());
            }
            x => panic!("{x:?}"),
        }
        assert_eq!(nulldkey_verdict(&encode_outcome(OUT_SILENCE, 0, &[0; OUT_SNAP])).unwrap().0, NulldkeyVerdict::Silence);
        assert_eq!(nulldkey_verdict(&encode_outcome(OUT_NOT_SENT, 0, &[0; OUT_SNAP])).unwrap().0, NulldkeyVerdict::NotSent);
        // Non-paired word → Error.
        assert!(matches!(nulldkey_verdict(&encode_outcome(OUT_REPLIED, 0x0000_0000_0003_0a12, &[0; OUT_SNAP])).unwrap().0, NulldkeyVerdict::Error(_)));
    }

    #[test]
    fn keybag_build_describe_and_outcomes() {
        // ARBITRARY example values — PAS les vraies (account short name/uid réels inconnus).
        let ckb = sks_keybag::encode_createkeybag(&keybag_fields(123, 0, 0, CdhashMode::Sha1), 0x4242, b"tester").unwrap();
        assert!(describe_createkeybag(&ckb).is_ok());
        let mskb = sks_keybag::encode_mskb(&keybag_fields(123, 0, 0, CdhashMode::Sha1), 0x4242, 0, sks_keybag::neg_uid(502));
        assert!(describe_mskb(&mskb).is_ok());

        // create_keybag reply PARAM 0 with a handle at OOL B +0x58.
        let mut snap = [0u8; OUT_SNAP];
        snap[sks_keybag::OFF_RESP_HANDLE..sks_keybag::OFF_RESP_HANDLE + 4].copy_from_slice(&0x0abc_def0u32.to_le_bytes());
        let raw = 0x0010_0000_0003_8112u64; // TAG 0x81 TYPE 0x03 PARAM 0
        let (v, _, _) = createkeybag_verdict(&encode_outcome(OUT_REPLIED, raw, &snap)).unwrap();
        assert_eq!(v, CreatekeybagVerdict::Handle(0x0abc_def0));
        // PARAM 0xff → REFUS.
        let refus = 0x0000_0000_ff03_8112u64;
        assert!(matches!(createkeybag_verdict(&encode_outcome(OUT_REPLIED, refus, &[0; OUT_SNAP])).unwrap().0, CreatekeybagVerdict::Refus(_)));
        assert_eq!(createkeybag_verdict(&encode_outcome(OUT_SILENCE, 0, &[0; OUT_SNAP])).unwrap().0, CreatekeybagVerdict::Silence);
        assert_eq!(createkeybag_verdict(&encode_outcome(OUT_NOT_SENT, 0, &[0; OUT_SNAP])).unwrap().0, CreatekeybagVerdict::NotSent);

        // make_system_keybag reply PARAM 0 → marqué system ; PARAM != 0 → REFUS.
        let ok = 0x0000_0000_0000_8d12u64 | (0x04u64 << 16); // TAG 0x8d TYPE 0x04 PARAM 0
        assert_eq!(mskb_verdict(&encode_outcome(OUT_REPLIED, ok, &[0; OUT_SNAP])).unwrap().0, MskbVerdict::MarkedSystem);
        let bad = ok | (0xffu64 << 24);
        assert!(matches!(mskb_verdict(&encode_outcome(OUT_REPLIED, bad, &[0; OUT_SNAP])).unwrap().0, MskbVerdict::Refus(_)));
        assert_eq!(mskb_verdict(&encode_outcome(OUT_NOT_SENT, 0, &[0; OUT_SNAP])).unwrap().0, MskbVerdict::NotSent);
    }

    #[test]
    fn sweep_verdict_is_txn_agnostic() {
        // J13: the sweep reply TYPE is the incrementing transaction counter (4, 5, …), NOT the fixed CKB_TXN (3). The
        // ty-agnostic sweep verdict must still read the handle on PARAM 0, where `createkeybag_verdict` (ty==3) would not.
        let mut snap = [0u8; OUT_SNAP];
        snap[sks_keybag::OFF_RESP_HANDLE..sks_keybag::OFF_RESP_HANDLE + 4].copy_from_slice(&0x0abc_def0u32.to_le_bytes());
        let raw_ty4 = 0x0010_0000_0004_8112u64; // TAG 0x81 TYPE 0x04 PARAM 0 (2nd swept create)
        let (v, _, _) = createkeybag_sweep_verdict(&encode_outcome(OUT_REPLIED, raw_ty4, &snap)).unwrap();
        assert_eq!(v, CreatekeybagVerdict::Handle(0x0abc_def0));
        // The fixed-TYPE verdict would miss it (ty != CKB_TXN) → Refus(non apparié).
        assert!(matches!(createkeybag_verdict(&encode_outcome(OUT_REPLIED, raw_ty4, &snap)).unwrap().0, CreatekeybagVerdict::Refus(_)));
        // PARAM 0xff on a swept create (TYPE 0x05) → REFUS (benign failure, the sweep re-arms).
        let refus_ty5 = 0x0000_0000_ff05_8112u64;
        assert!(matches!(createkeybag_sweep_verdict(&encode_outcome(OUT_REPLIED, refus_ty5, &[0; OUT_SNAP])).unwrap().0, CreatekeybagVerdict::Refus(_)));
        assert_eq!(createkeybag_sweep_verdict(&encode_outcome(OUT_SILENCE, 0, &[0; OUT_SNAP])).unwrap().0, CreatekeybagVerdict::Silence);
        assert_eq!(createkeybag_sweep_verdict(&encode_outcome(OUT_NOT_SENT, 0, &[0; OUT_SNAP])).unwrap().0, CreatekeybagVerdict::NotSent);
        // A non-reply word (bit 7 clear) → Refus.
        assert!(matches!(createkeybag_sweep_verdict(&encode_outcome(OUT_REPLIED, 0x0000_0000_0004_0112, &[0; OUT_SNAP])).unwrap().0, CreatekeybagVerdict::Refus(_)));
    }

    #[test]
    fn copykeybag_and_mskb_after_copy_outcomes() {
        // copy_keybag build + describe (J16).
        let copy = sks_keybag::encode_copykeybag(&keybag_fields(123, 0, 0, CdhashMode::Sha1), 1, 1);
        assert!(describe_copykeybag(&copy).is_ok());
        // copy_keybag reply TYPE 0x04 PARAM 0 → copié.
        let ok = 0x0000_0000_0000_8212u64 | (0x04u64 << 16); // TAG 0x82 TYPE 0x04 PARAM 0
        assert_eq!(copykeybag_verdict(&encode_outcome(OUT_REPLIED, ok, &[0; OUT_SNAP])).unwrap().0, CopykeybagVerdict::Copied);
        // PARAM != 0 → REFUS ; wrong TYPE (0x05) → not paired → REFUS.
        let bad = ok | (0xffu64 << 24);
        assert!(matches!(copykeybag_verdict(&encode_outcome(OUT_REPLIED, bad, &[0; OUT_SNAP])).unwrap().0, CopykeybagVerdict::Refus(_)));
        let wrongty = 0x0000_0000_0005_8212u64;
        assert!(matches!(copykeybag_verdict(&encode_outcome(OUT_REPLIED, wrongty, &[0; OUT_SNAP])).unwrap().0, CopykeybagVerdict::Refus(_)));
        assert_eq!(copykeybag_verdict(&encode_outcome(OUT_SILENCE, 0, &[0; OUT_SNAP])).unwrap().0, CopykeybagVerdict::Silence);
        assert_eq!(copykeybag_verdict(&encode_outcome(OUT_NOT_SENT, 0, &[0; OUT_SNAP])).unwrap().0, CopykeybagVerdict::NotSent);

        // make_system AFTER copy: reply TYPE 0x05 → marqué system ; a TYPE 0x04 (chained) reply must NOT match.
        let mok = 0x0000_0000_0000_8d12u64 | (0x05u64 << 16);
        assert_eq!(mskb_after_copy_verdict(&encode_outcome(OUT_REPLIED, mok, &[0; OUT_SNAP])).unwrap().0, MskbVerdict::MarkedSystem);
        let chained = 0x0000_0000_0000_8d12u64 | (0x04u64 << 16);
        assert!(matches!(mskb_after_copy_verdict(&encode_outcome(OUT_REPLIED, chained, &[0; OUT_SNAP])).unwrap().0, MskbVerdict::Refus(_)));
    }

    #[test]
    fn mskb_standalone_build_describe_and_outcomes() {
        // ARBITRARY example values — PAS les vraies (account uid réel inconnu).
        // Standalone: loaded_handle is a USERLAND value (here 0xdeadbeef), NOT a placeholder; no finalize.
        let mskb = sks_keybag::encode_mskb(&keybag_fields(123, 0, 0, CdhashMode::Sha1), 0x4242, 0xdead_beef, sks_keybag::neg_uid(502));
        assert!(describe_mskb_standalone(&mskb).is_ok());
        assert_eq!(sks_keybag::check_mskb(&mskb).unwrap().loaded_handle, 0xdead_beef);

        // Standalone reply is TYPE 0x03: `< 0x12 TAG 0x8d TYPE 0x03 PARAM 0` → marqué system.
        let ok = 0x0000_0000_0000_8d12u64 | (0x03u64 << 16);
        assert_eq!(mskb_std_verdict(&encode_outcome(OUT_REPLIED, ok, &[0; OUT_SNAP])).unwrap().0, MskbVerdict::MarkedSystem);
        // A TYPE 0x04 reply (chained) must NOT be matched by the standalone verdict.
        let chained = 0x0000_0000_0000_8d12u64 | (0x04u64 << 16);
        assert!(matches!(mskb_std_verdict(&encode_outcome(OUT_REPLIED, chained, &[0; OUT_SNAP])).unwrap().0, MskbVerdict::Refus(_)));
        // PARAM != 0 → REFUS.
        let bad = ok | (0xffu64 << 24);
        assert!(matches!(mskb_std_verdict(&encode_outcome(OUT_REPLIED, bad, &[0; OUT_SNAP])).unwrap().0, MskbVerdict::Refus(_)));
        assert_eq!(mskb_std_verdict(&encode_outcome(OUT_SILENCE, 0, &[0; OUT_SNAP])).unwrap().0, MskbVerdict::Silence);
        assert_eq!(mskb_std_verdict(&encode_outcome(OUT_NOT_SENT, 0, &[0; OUT_SNAP])).unwrap().0, MskbVerdict::NotSent);
    }

    #[test]
    fn loadkeybag_build_describe_and_outcomes() {
        // ARBITRARY example values — PAS les vraies (uuid/type inconnus, reversés sur le PC).
        let uuid: [u8; sks_keybag::UUID_LEN] = core::array::from_fn(|i| i as u8);
        let lkb = sks_keybag::encode_loadkeybag(&keybag_fields(123, 0, 0, CdhashMode::Sha1), 0x4242, &uuid);
        assert!(describe_loadkeybag(&lkb).is_ok());
        assert_eq!(sks_keybag::check_loadkeybag(&lkb).unwrap().uuid, uuid);

        // load_keybag reply PARAM 0 with a handle at OOL B +0x58 (TYPE 0x03).
        let mut snap = [0u8; OUT_SNAP];
        snap[sks_keybag::OFF_RESP_HANDLE..sks_keybag::OFF_RESP_HANDLE + 4].copy_from_slice(&0x0abc_def0u32.to_le_bytes());
        let raw = 0x0010_0000_0003_8312u64; // TAG 0x83 TYPE 0x03 PARAM 0
        let (v, _, _) = loadkeybag_verdict(&encode_outcome(OUT_REPLIED, raw, &snap)).unwrap();
        assert_eq!(v, CreatekeybagVerdict::Handle(0x0abc_def0));
        // PARAM 0xff → REFUS.
        let refus = 0x0000_0000_ff03_8312u64;
        assert!(matches!(loadkeybag_verdict(&encode_outcome(OUT_REPLIED, refus, &[0; OUT_SNAP])).unwrap().0, CreatekeybagVerdict::Refus(_)));
        // A make_system reply (TYPE 0x04) must NOT be matched by the load_keybag verdict (matcher is TYPE-based).
        let mskb_reply = 0x0000_0000_0004_8d12u64;
        assert!(matches!(loadkeybag_verdict(&encode_outcome(OUT_REPLIED, mskb_reply, &[0; OUT_SNAP])).unwrap().0, CreatekeybagVerdict::Refus(_)));
        assert_eq!(loadkeybag_verdict(&encode_outcome(OUT_SILENCE, 0, &[0; OUT_SNAP])).unwrap().0, CreatekeybagVerdict::Silence);
        assert_eq!(loadkeybag_verdict(&encode_outcome(OUT_NOT_SENT, 0, &[0; OUT_SNAP])).unwrap().0, CreatekeybagVerdict::NotSent);
    }

    #[test]
    fn j19_change_secret_and_lock_state_outcomes() {
        // change_secret build + describe (A2). S = our bytes (example), blob#1/#3/#4 empty.
        let blobs = sks_keybag::ChangeSecretBlobs { old_secret: &[], new_secret: b"native-secret-S", aux3: &[], aux4: &[] };
        let (cs, csn) = sks_keybag::encode_change_secret(&keybag_fields(123, 0, 0, CdhashMode::Sha1), 0xffff_ffff_ffff_fe0a, &blobs).unwrap();
        assert!(describe_change_secret(&cs[..csn]).is_ok());
        // change_secret reply TYPE 0x06 PARAM 0 → secret posé ; PARAM != 0 → REFUS.
        let ok = 0x0000_0000_0000_8712u64 | (0x06u64 << 16); // TAG 0x87 TYPE 0x06 PARAM 0
        assert_eq!(change_secret_verdict(&encode_outcome(OUT_REPLIED, ok, &[0; OUT_SNAP])).unwrap().0, ChangeSecretVerdict::SecretPosted);
        let bad = ok | (0xffu64 << 24);
        assert!(matches!(change_secret_verdict(&encode_outcome(OUT_REPLIED, bad, &[0; OUT_SNAP])).unwrap().0, ChangeSecretVerdict::Refus(_)));
        assert_eq!(change_secret_verdict(&encode_outcome(OUT_NOT_SENT, 0, &[0; OUT_SNAP])).unwrap().0, ChangeSecretVerdict::NotSent);

        // change_lock_state build + describe (A1 = short name, no credential, layout VU 001769).
        let cls = sks_keybag::encode_change_lock_state(&keybag_fields(123, 0, 0, CdhashMode::Sha1), 0xffff_ffff_ffff_fe0a, 0xffff_fe0a, b"ffffff").unwrap();
        assert!(describe_change_lock_state(&cls).is_ok());
        // Success = unlock NOTIF < TAG 0x00 (DATA = handle). c12 L707 shape.
        let unlock = 0xbacd_d03f_0001_0012u64; // EP 0x12 TAG 0x00 TYPE 0x01 PARAM 0x01 DATA 0xbacdd03f
        assert_eq!(change_lock_state_verdict(&encode_outcome(OUT_REPLIED, unlock, &[0; OUT_SNAP])).unwrap().0, ChangeLockStateVerdict::Unlocked { handle: 0xbacd_d03f });
        // A paired 0x84 reply PARAM != 0 → Reply { status } (secret required).
        let reply = 0x0000_0000_ff06_8412u64; // TAG 0x84 TYPE 0x06 PARAM 0xff
        assert_eq!(change_lock_state_verdict(&encode_outcome(OUT_REPLIED, reply, &[0; OUT_SNAP])).unwrap().0, ChangeLockStateVerdict::Reply { status: -1 });
        assert_eq!(change_lock_state_verdict(&encode_outcome(OUT_SILENCE, 0, &[0; OUT_SNAP])).unwrap().0, ChangeLockStateVerdict::Silence);
        assert_eq!(change_lock_state_verdict(&encode_outcome(OUT_NOT_SENT, 0, &[0; OUT_SNAP])).unwrap().0, ChangeLockStateVerdict::NotSent);
    }

    #[test]
    fn getcap_outcomes() {
        let mut snap = [0u8; OUT_SNAP];
        snap[0..4].copy_from_slice(&0x48u32.to_le_bytes());
        snap[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        snap[0x50..0x58].copy_from_slice(&2u64.to_le_bytes());
        let d = sks_ipc::frame_digest(&snap[..0x5c], 1, 0x4c, 0x5c).unwrap();
        snap[4..20].copy_from_slice(&d);
        let raw = 0x005c_0001_0001_cd12u64;
        let (v, _) = getcap_verdict(&encode_outcome(OUT_REPLIED, raw, &snap)).unwrap();
        match v {
            GetcapVerdict::Replied(r) => assert_eq!((r.theirs, r.negotiated(), r.digest_ok), (2, 2, true)),
            x => panic!("{x:?}"),
        }
    }

    #[test]
    fn scrd_context_outcomes() {
        // A reply < EP 0x0a TAG 3 (echo) length 0x15, status (OOL +0x10) == 0, with a full 21-byte OOL → 16-byte handle.
        let mut snap = [0u8; OUT_SNAP];
        for (i, x) in snap.iter_mut().enumerate() {
            *x = i as u8;
        }
        snap[scrd::CTX_CREATE_HANDLE_LEN] = 0; // status byte = 0 (accepted)
        let reply = Word::new(scrd::EP_SCRD, scrd::TAG_CMD, 0x15, 0, 0).encode();
        let (v, _r, _s) = scrd_context_verdict(&encode_outcome(OUT_REPLIED, reply, &snap)).unwrap();
        match v {
            ScrdContextVerdict::Handle(h) => assert_eq!(&h[..], &snap[..16]),
            x => panic!("{x:?}"),
        }
        // Status byte (OOL +0x10) != 0 → REFUS ; no reply → SILENCE ; not sent → NON ENVOYÉ.
        let mut refused_snap = [0u8; OUT_SNAP];
        refused_snap[scrd::CTX_CREATE_HANDLE_LEN] = 0x05;
        assert_eq!(scrd_context_verdict(&encode_outcome(OUT_REPLIED, reply, &refused_snap)).unwrap().0, ScrdContextVerdict::Refused { status: 0x05 });
        // The VU J20-A error reply `0a 03 00 40 5e 00 00 00`: info (DATA) = 94 != 0 → SepError, even though the OOL snap
        // would parse a (zero) handle. info is checked first (VU §13).
        let err_reply = Word::new(scrd::EP_SCRD, scrd::TAG_CMD, 0x00, 0x40, 94).encode();
        assert_eq!(scrd_context_verdict(&encode_outcome(OUT_REPLIED, err_reply, &snap)).unwrap().0, ScrdContextVerdict::SepError { info: 94 });
        // A word that is NOT a scrd reply (wrong TAG) → Error.
        let not_reply = Word::new(scrd::EP_SCRD, scrd::TAG_INIT, 0x15, 0, 0).encode();
        assert!(matches!(scrd_context_verdict(&encode_outcome(OUT_REPLIED, not_reply, &snap)).unwrap().0, ScrdContextVerdict::Error(_)));
        assert_eq!(scrd_context_verdict(&encode_outcome(OUT_SILENCE, 0, &[0; OUT_SNAP])).unwrap().0, ScrdContextVerdict::Silence);
        assert_eq!(scrd_context_verdict(&encode_outcome(OUT_NOT_SENT, 0, &[0; OUT_SNAP])).unwrap().0, ScrdContextVerdict::NotSent);
    }

    #[test]
    fn j36_verdict_reads_word_and_redacted_summary_only() {
        let mut body = [0x5au8; OUT_SNAP];
        body[0x58..0x5c].copy_from_slice(&1u32.to_le_bytes()); // handle shown on purpose, the rest never
        let red = |wh: bool| if wh { sks_keybag::redact_reply_with_handle(&body, 0x5c).encode() } else { sks_keybag::redact_reply(&body, 0x58).encode() };
        let ckb = encode_outcome(OUT_REPLIED, Word::new(0x12, 0x81, 3, 0, 0x005c_0000).encode(), &red(true));
        let copy = encode_outcome(OUT_REPLIED, Word::new(0x12, 0x82, 4, 0, 0x05dc_0000).encode(), &red(false));
        let mskb = encode_outcome(OUT_REPLIED, Word::new(0x12, 0x8d, 5, 0, 0x0058_0001).encode(), &red(false));
        let cls = encode_outcome(OUT_REPLIED, Word::new(0x12, 0x00, 1, 0, 0xffff_fc18).encode(), &red(false));
        let vs0 = encode_outcome(OUT_REPLIED, Word::new(0x12, 0xa1, 7, 0, 0x0060_0000).encode(), &red(false));
        let (t, rc) = j36_verdict(&[ckb, copy, mskb, cls, vs0].concat()).unwrap();
        assert_eq!(rc, 0);
        assert!(t.contains("J36 verify_secret") && t.contains("admet le 0x03") && !t.contains("5a5a5a5a"));
        let vs5 = encode_outcome(OUT_REPLIED, Word::new(0x12, 0xa1, 7, 0xfb, 0).encode(), &red(false));
        let (t, rc) = j36_verdict(&[ckb, copy, mskb, cls, vs5].concat()).unwrap();
        assert_eq!(rc, 0);
        assert!(t.contains("NON envoyé"));
        let (_, rc) = j36_verdict(&[ckb, copy, mskb, cls, encode_outcome(OUT_SILENCE, 0, &[0; OUT_SNAP])].concat()).unwrap();
        assert_eq!(rc, 1);
    }

    #[test]
    fn j37_verdict_reads_word_and_redacted_summary_only() {
        let mut body = [0x5au8; OUT_SNAP];
        body[0x58..0x5c].copy_from_slice(&1u32.to_le_bytes()); // handle keybag affiché exprès, le reste jamais
        let red = |wh: bool| if wh { sks_keybag::redact_reply_with_handle(&body, 0x5c).encode() } else { sks_keybag::redact_reply(&body, 0x58).encode() };
        let ckb = encode_outcome(OUT_REPLIED, Word::new(0x12, 0x81, 3, 0, 0x005c_0000).encode(), &red(true));
        let copy = encode_outcome(OUT_REPLIED, Word::new(0x12, 0x82, 4, 0, 0x05dc_0000).encode(), &red(false));
        let mskb = encode_outcome(OUT_REPLIED, Word::new(0x12, 0x8d, 5, 0, 0x0058_0001).encode(), &red(false));
        let cls = encode_outcome(OUT_REPLIED, Word::new(0x12, 0x00, 1, 0, 0xffff_fc18).encode(), &red(false));
        let vs1 = encode_outcome(OUT_REPLIED, Word::new(0x12, 0xa1, 7, 0, 0x0060_0000).encode(), &red(false));
        let scrd_ok = encode_outcome(OUT_REPLIED, Word::new(0x0a, 0x01, 0x15, 0, 0).encode(), &sks_keybag::redact_reply(&body[..0x15], 0x15).encode());
        let scrd_94 = encode_outcome(OUT_REPLIED, Word::new(0x0a, 0x01, 0x00, 0x40, 94).encode(), &sks_keybag::redact_reply(&[], 0x4000).encode());
        let vs2_0 = encode_outcome(OUT_REPLIED, Word::new(0x12, 0xa1, 8, 0, 0x0060_0000).encode(), &red(false));
        let vs2_m1 = encode_outcome(OUT_REPLIED, Word::new(0x12, 0xa1, 8, 0xff, 0).encode(), &red(false));
        let run = |sc: &[u8; sks_ipc::OUT_SIZE], v2: &[u8; sks_ipc::OUT_SIZE]| j37_verdict(&[ckb, copy, mskb, cls, vs1, *sc, *v2].concat()).unwrap();
        let (t, rc) = run(&scrd_ok, &vs2_0);
        assert_eq!(rc, 0);
        assert!(t.contains("(b) TRANCHÉ") && !t.contains("5a5a5a5a"), "{t}");
        let (t, _) = run(&scrd_ok, &vs2_m1);
        assert!(t.contains("handle seul ne suffit pas"));
        let (t, _) = run(&scrd_94, &vs2_m1);
        assert!(t.contains("(a) 0x8c −1") && t.contains("info=94"));
        let (t, _) = run(&scrd_94, &vs2_0);
        assert!(t.contains("(a) TRANCHÉ"));
        // un écho TAG 3 (J20-A) n'est pas lu comme un succès J37
        let scrd_tag3 = encode_outcome(OUT_REPLIED, Word::new(0x0a, 0x03, 0x15, 0, 0).encode(), &red(false));
        assert_eq!(j37_scrd_step(&scrd_tag3).unwrap().1, J37Scrd::Odd);
        // 0x8c non envoyé → rc 1
        let (t, rc) = run(&scrd_ok, &encode_outcome(OUT_NOT_SENT, 0, &[0; OUT_SNAP]));
        assert_eq!(rc, 1);
        assert!(t.contains("0x8c NON lu"));
        // 0x7c refusé → lecture, rc 0
        let vs1_bad = encode_outcome(OUT_REPLIED, Word::new(0x12, 0xa1, 7, 0xfb, 0).encode(), &red(false));
        let (t, rc) = j37_verdict(&[ckb, copy, mskb, cls, vs1_bad, encode_outcome(OUT_NOT_SENT, 0, &[0; OUT_SNAP]), encode_outcome(OUT_NOT_SENT, 0, &[0; OUT_SNAP])].concat()).unwrap();
        assert_eq!(rc, 0);
        assert!(t.contains("J35 rendait 0"));
    }

    #[test]
    fn j38_summary_survives_sanitizer() {
        // Bug J38 (rc=2, « magie absente ») : sanitize_media_record effaçait le résumé J38S du 10e enregistrement.
        let vp = scrd::J38Op { sent: true, replied: true, info: 0, len: 0x18, vp: scrd::VpReply { satisfied: 1, req_type: 1, req_state: 2, req_data_len: 4 } };
        let ops = [vp, scrd::J38Op { sent: true, replied: true, ..Default::default() }, vp, scrd::J38Op::default()];
        let raw = Word::new(0x0a, 0x01, 0, 0, 0).encode();
        let mut rec = encode_outcome(OUT_REPLIED, raw, &scrd::encode_j38(&ops));
        let mut old = rec;
        sanitize_media_record(&mut old);
        assert!(j38_ops_lines(&old).is_err(), "l'ancien assainissement efface la magie");
        sanitize_j38_summary_record(&mut rec);
        let (txt, got) = j38_ops_lines(&rec).unwrap();
        assert_eq!(got, Some(ops));
        assert!(txt.contains("satisfied 1"), "{txt}");
        // Un instantané qui n'est pas un résumé J38 est mis à zéro.
        let mut junk = encode_outcome(OUT_REPLIED, raw, &[0x5a; OUT_SNAP]);
        sanitize_j38_summary_record(&mut junk);
        assert!(junk[sks_ipc::OUT_HDR..].iter().all(|&x| x == 0));
    }

    #[test]
    fn j38_verdict_reads_summary() {
        let mut body = [0x5au8; OUT_SNAP];
        body[0x58..0x5c].copy_from_slice(&1u32.to_le_bytes());
        let red = |wh: bool| if wh { sks_keybag::redact_reply_with_handle(&body, 0x5c).encode() } else { sks_keybag::redact_reply(&body, 0x58).encode() };
        let ckb = encode_outcome(OUT_REPLIED, Word::new(0x12, 0x81, 3, 0, 0x005c_0000).encode(), &red(true));
        let copy = encode_outcome(OUT_REPLIED, Word::new(0x12, 0x82, 4, 0, 0x05dc_0000).encode(), &red(false));
        let mskb = encode_outcome(OUT_REPLIED, Word::new(0x12, 0x8d, 5, 0, 0x0058_0001).encode(), &red(false));
        let cls = encode_outcome(OUT_REPLIED, Word::new(0x12, 0x00, 1, 0, 0xffff_fc18).encode(), &red(false));
        let vs1 = encode_outcome(OUT_REPLIED, Word::new(0x12, 0xa1, 7, 0, 0x0060_0000).encode(), &red(false));
        let scrd_ok = encode_outcome(OUT_REPLIED, Word::new(0x0a, 0x01, 0x15, 0, 0).encode(), &sks_keybag::redact_reply(&body[..0x15], 0x15).encode());
        let vs2_0 = encode_outcome(OUT_REPLIED, Word::new(0x12, 0xa1, 8, 0, 0x0060_0000).encode(), &red(false));
        let vs2_m1 = encode_outcome(OUT_REPLIED, Word::new(0x12, 0xa1, 8, 0xff, 0).encode(), &red(false));
        let not_sent = encode_outcome(OUT_NOT_SENT, 0, &[0; OUT_SNAP]);
        let vp = |sat: u32| scrd::J38Op { sent: true, replied: true, info: 0, len: 0x18, vp: scrd::VpReply { satisfied: sat, req_type: 1, req_state: if sat == 1 { 2 } else { 1 }, req_data_len: 4 } };
        let ext_ok = scrd::J38Op { sent: true, replied: true, info: 0, len: 0, vp: scrd::VpReply::default() };
        let sum = |ops: [scrd::J38Op; 4]| encode_outcome(OUT_REPLIED, Word::new(0x0a, 0x01, 0, 0, 0).encode(), &scrd::encode_j38(&ops));
        let none = scrd::J38Op::default();
        let run = |v2: &[u8; sks_ipc::OUT_SIZE], j: &[u8; sks_ipc::OUT_SIZE]| j38_verdict(&[ckb, copy, mskb, cls, vs1, scrd_ok, *v2, *j].concat()).unwrap();
        // 0x8c accepté, paire (2) complète → TRANCHÉ + 0x03 admis
        let (t, rc) = run(&vs2_0, &sum([vp(0), ext_ok, vp(1), ext_ok]));
        assert_eq!(rc, 0);
        assert!(t.contains("TRANCHÉ") && t.contains("admet le 0x03") && t.contains("VerifyPolicy (2) satisfied 1") && !t.contains("5a5a5a5a"), "{t}");
        // 0x8c −1 malgré l'externalisation
        let (t, _) = run(&vs2_m1, &sum([vp(0), ext_ok, none, none]));
        assert!(t.contains("externalisation ne suffit pas"), "{t}");
        // Externalize (1) refusé → 0x8c non envoyé
        let ext_bad = scrd::J38Op { sent: true, replied: true, info: 0xffff_fffd, len: 0, vp: scrd::VpReply::default() };
        let (t, rc) = run(&not_sent, &sum([vp(0), ext_bad, none, none]));
        assert_eq!(rc, 0);
        assert!(t.contains("ExternalizeContext (1) info -3") && t.contains("0x8c NON envoyé"), "{t}");
        // VerifyPolicy (1) sans réponse
        let vp_sil = scrd::J38Op { sent: true, ..Default::default() };
        let (t, _) = run(&not_sent, &sum([vp_sil, none, none, none]));
        assert!(t.contains("VerifyPolicy (1) sans réponse"), "{t}");
        // résumé absent alors que le handle existe → rc 1
        let (_, rc) = run(&not_sent, &not_sent);
        assert_eq!(rc, 1);
    }

    #[test]
    fn j35_verdict_reads_word_and_redacted_summary_only() {
        let mut body = [0u8; OUT_SNAP];
        for (i, x) in body.iter_mut().enumerate() {
            *x = 0xc3 ^ (i as u8).wrapping_mul(5); // stand-in reply bytes, NOT a key
        }
        body[0x58..0x5c].copy_from_slice(&1u32.to_le_bytes());
        let red = |wh: bool| if wh { sks_keybag::redact_reply_with_handle(&body, 0x5c).encode() } else { sks_keybag::redact_reply(&body, 0x58).encode() };
        let ckb = encode_outcome(OUT_REPLIED, Word::new(0x12, 0x81, 3, 0, 0x005c_0000).encode(), &red(true));
        let copy = encode_outcome(OUT_REPLIED, Word::new(0x12, 0x82, 4, 0, 0x05dc_0000).encode(), &red(false));
        let mskb = encode_outcome(OUT_REPLIED, Word::new(0x12, 0x8d, 5, 0, 0x0058_0001).encode(), &red(false));
        let cls = encode_outcome(OUT_REPLIED, Word::new(0x12, 0x00, 1, 0, 0xffff_fc18).encode(), &red(false));
        let chain = |vs: [u8; sks_ipc::OUT_SIZE]| [ckb, copy, mskb, cls, vs].concat();
        // verify_secret PARAM 0 → rc 0, lecture « RECONNAÎT ».
        let vs0 = encode_outcome(OUT_REPLIED, Word::new(0x12, 0xa1, 7, 0, 0x0060_0000).encode(), &red(false));
        let (t, rc) = j35_verdict(&chain(vs0)).unwrap();
        assert_eq!(rc, 0);
        assert!(t.contains("RECONNAÎT") && t.contains("DÉVERROUILLÉ") && t.contains("handle 0x00000001"));
        assert!(!t.contains(&hex(&body[..8])));
        // −5 → rc 0 (mesure lue), lecture « même refus ».
        let vs5 = encode_outcome(OUT_REPLIED, Word::new(0x12, 0xa1, 7, 0xfb, 0).encode(), &red(false));
        let (t, rc) = j35_verdict(&chain(vs5)).unwrap();
        assert_eq!(rc, 0);
        assert!(t.contains("PARAM −5"));
        // silence du verify_secret → rc 1.
        let (t, rc) = j35_verdict(&chain(encode_outcome(OUT_SILENCE, 0, &[0; OUT_SNAP]))).unwrap();
        assert_eq!(rc, 1);
        assert!(t.contains("INCOMPLÈTE"));
        // unlock non obtenu (réponse 0x84 PARAM ≠ 0 au lieu de la notif) → rc 1 même si verify_secret répond.
        let cls_ko = encode_outcome(OUT_REPLIED, Word::new(0x12, 0x84, 6, 0xfb, 0).encode(), &red(false));
        let (_, rc) = j35_verdict(&[ckb, copy, mskb, cls_ko, vs0].concat()).unwrap();
        assert_eq!(rc, 1);
        // instantané brut (mauvais .ko) : jamais affiché.
        let raw_vs = encode_outcome(OUT_REPLIED, Word::new(0x12, 0xa1, 7, 0, 0x0060_0000).encode(), &body);
        let (t, _) = j35_verdict(&chain(raw_vs)).unwrap();
        assert!(t.contains("NON affichée") && !t.contains(&hex(&body[..8])));
    }
}

/// J42 : écrit `data` dans `path` de façon durable et privée : fichier temporaire 0600 dans le même dossier, écriture,
/// fsync, rename, fsync du dossier. Le contenu n'est jamais journalisé.
pub fn write_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
    let name = path.file_name().ok_or_else(|| std::io::Error::other("nom de fichier absent"))?;
    let tmp = dir.join(format!(".{}.tmp", name.to_string_lossy()));
    {
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    std::fs::File::open(dir)?.sync_all()
}

/// J42 : lit un passcode natif sur `r` (au plus 64 octets, fin de ligne retirée) et contrôle sa forme
/// (`sks_keybag::check_native_passcode`). Le message d'erreur ne contient jamais la valeur ni sa longueur.
pub fn read_passcode<R: std::io::Read>(r: R) -> Result<Vec<u8>, String> {
    let mut b = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(r, 64), &mut b).map_err(|e| format!("passcode : lecture : {e}"))?;
    while b.last().is_some_and(|c| *c == b'\n' || *c == b'\r') {
        b.pop();
    }
    sep_proto::sks_keybag::check_native_passcode(&b).map_err(|_| "passcode : forme refusée (une seule ligne, 6 caractères ASCII imprimables sans espace)")?;
    Ok(b)
}
