//! sks_setenv — J9b/J9c/J10 userspace side (see `lib.rs`). Usage:
//!   sks_setenv build-getcap [CHAMPS] [--out FILE]   builds the 0x64-byte get_capabilities request (offline)
//!   sks_setenv build-setenv [CHAMPS] [--cpx N] [--out FILE]  builds the 0x470-byte set_env request (offline)
//!   sks_setenv build-nulldkey [CHAMPS] [--out FILE] builds the 0x60-byte null_d_key request (offline)
//!   sks_setenv build-createkeybag KB [CHAMPS] [--out FILE]  builds the 0x78-byte create_keybag request (J14 real body)
//!   sks_setenv build-mskb KB [CHAMPS] [--out FILE]  builds the 0x6c-byte make_system_keybag request (offline);
//!       with --mskb → the STANDALONE frame (J11, TYPE 0x03, loaded_handle = --mskb-handle); else the chained frame.
//!   sks_setenv build-loadkeybag LKB [CHAMPS] [--out FILE]  builds the 0x74-byte load_keybag request (J12, offline)
//!   sks_setenv check-getcap|check-setenv|check-nulldkey|check-createkeybag|check-loadkeybag|check-mskb [--mskb] FILE  applies the kernel gate (offline)
//!   sks_setenv decode [--mskb|--loadkeybag] FILE    decodes a combined outcome record from /dev/sep_sks (offline)
//!   sks_setenv run [CHAMPS] [--cpx N] [--nulldkey | --keybag KB | --mskb MKB | --loadkeybag LKB | --sweep | --identity | --unlock | --unlock-secret | --acm-context] [--dev P] [--wait-s N] [--out-dir DIR]
//!       waits for /dev/sep_sks, writes get_capabilities, then set_env, then (with --nulldkey, sep_native allow_sks=4)
//!       null_d_key, OR (with --keybag, allow_sks=5) create_keybag then make_system_keybag, OR (with --mskb,
//!       allow_sks=6) a STANDALONE make_system_keybag, OR (with --loadkeybag, allow_sks=7) load_keybag then a
//!       CHAINED make_system_keybag, OR (with --sweep, allow_sks=8) a SWEEP of create_keybag over the built-in
//!       ACCOUNT short-name list (one write + one read per name, STOP at the first PARAM 0), OR (with --identity,
//!       allow_sks=9, J16) the FULL device-identity chain create_keybag → copy_keybag → make_system_keybag in one run
//!       (defaults account « albert », uid 1000, handle_y 1 — the J15 winning values; overridable), then reads/decodes verdicts.
//!       --sweep needs NO secret userland value (create_keybag carries only a non-empty account short name).
//!   sks_setenv run … --unlock (J19-A1, allow_sks=10) = the identity chain, then ONE change_lock_state(target 0 = UNLOCK)
//!       on the neg_uid handle WITHOUT posting a secret. 0 = DÉVERROUILLÉ (NOTIF < TAG 0x00).
//!   sks_setenv run … --unlock-secret (J19-A2, allow_sks=11) = the identity chain, then change_secret(S), then the SAME
//!       change_lock_state as A1 (short name, NO credential). S = `--secret HEX` (default = a flagged 16-byte EXAMPLE).
//!       `--unlock-handle N` overrides the u64 handle_y (wire 0x58); the keybag handle = neg_uid (wire 0x60) from --uid.
//!       NB: change_secret (0x07) is never captured on the wire → its layout is INTERPRÉTÉ; A2 is secondary (if A1 needs a secret).
//!       The unlock bodies are USERLAND-free; the kernel gate checks only their FORM/length, not content.
//!   sks_setenv run … --acm-context (J20-A, allow_sks=12) = the SAME run as --unlock (A1 identity chain + change_lock_state),
//!       then the kernel sends the scrd sequence on EP 0x0a itself (NO userland body): the mandatory INIT (8 VU bytes
//!       `44 52 43 53 0A 28 00 00`, word TAG 1) then ONE ContextCreate (`44 52 43 53 24 00 00 01`, word TAG 3; length in
//!       bits 16-31, DATA 0 — VU acm_token.md §12), and the tool reads the extra ContextCreate verdict (handle / REFUS /
//!       SILENCE). Reply = EP 0x0a TAG 3 echo length 0x15 → 16-byte handle + status byte at OOL +0x10.
//!   sks_setenv run … --enroll (J21 phase 1, allow_sks=13) = the A2 chain (identity + change_secret(S) + change_lock_state
//!       unlock), then ONE verify_secret(0x21) carrying OUR 16-byte token (--token HEX32; default = a flagged example) and
//!       a FIXED 6-byte secret (--secret, exactly 6 bytes). exit 0 iff the token is ACCEPTÉ (PARAM 0) without an ACM credential-set.
//!   sks_setenv run … --enroll-nocs (J22, allow_sks=14) = EXACTLY --enroll but WITHOUT change_secret: the A1 chain
//!       (identity + change_lock_state unlock, NO posted secret) then ONE verify_secret(0x21) credential 16 o. It is
//!       level 13 MINUS change_secret, isolating the single unknown (raw-credential acceptance without ACM) from the
//!       change_secret −13 noise (an op macOS never plays). Same --token / 6-byte --secret as --enroll; 7 outcome records.
//!   sks_setenv run … --enroll-kcwrap (J24, allow_sks=15) = EXACTLY the --enroll-nocs A1 chain (identity + change_lock_state
//!       unlock, NO change_secret), then ONE kc_wrap(0x08) sealing 32 CONSTANT bytes of bio material in keyclass 7 on OUR
//!       keybag (--bio HEX64; default = a flagged constant). It models --enroll-nocs but swaps verify_secret for kc_wrap,
//!       isolating the ONE remaining unknown (sks_keybag_unlock.md §10.8): is a keyclass-7 kc_wrap accepted on a
//!       passcode-less keybag. NO finger, NO real template. exit 0 iff kc_wrap is ACCEPTÉ (PARAM 0); 7 outcome records.
//!   sks_setenv run … --enroll-roundtrip (J25, allow_sks=16) = EXACTLY --enroll-kcwrap (identity + change_lock_state unlock
//!       + kc_wrap keyclass 7 of 32 constant bytes), then the KERNEL chains ONE kc_unwrap(0x45) of the 40-byte blob kc_wrap
//!       returned, and the tool checks the 32-byte cleartext key the SEP renders equals the 32 bytes we wrapped. Proves the
//!       native seal is readable back byte-exact. exit 0 iff ROUND-TRIP OK (kc_wrap ACCEPTÉ AND kc_unwrap key == input); 8 records.
//!   sks_setenv run … --enroll-probe (J26, allow_sks=17) = EXACTLY the --unlock A1 chain (identity + change_lock_state unlock,
//!       NO change_secret) = the keystore HALF only (6 records, exit 0 iff keybag UNLOCKED). The faithful 0x03 commandStartEnroll
//!       and its ack-0xfc / error-0xff read happen on EP 0x08, driven by `sbiod run --upto enroll-probe --uid N` in the same boot.
//!   sks_setenv run … --enroll-setpass (J27, allow_sks=18) = the MINIMAL set-pass chain (sks_keybag_unlock.md §13.7):
//!       create_keybag(type=0) then change_secret(OUR 6-byte clear secret) then (only if change_secret posted)
//!       verify_secret(same 6-byte secret + a 16-byte probe credential), both ON THE HANDLE create_keybag returned (the
//!       kernel plugs it, re-digests). NO copy_keybag, NO make_system_keybag, NO change_lock_state, NO sensor/0x08.
//!       --secret (exactly 6 bytes), --cred16 / --token (16 bytes). 5 records. exit 0 iff BOTH verdicts were READ
//!       (a change_secret −13 skips verify_secret and is a coherent stop); exit 1 on an incoherent/silent/not-sent word.
//!   sks_setenv run … --passcode-probe (J35, allow_sks=26) = the --enroll-nocs chain with create_keybag blob1 =
//!       change_lock_state blob = verify_secret secret = the 6-byte TEST passcode J35PRB (fixed, kernel-pinned) and a
//!       verify_secret WITHOUT credential (0x7c). [--uid N] [--handle-y N] only. 7 records, EP 0x12 replies redacted.
//!       exit 0 iff the chain completed and the verify_secret reply was READ (its PARAM is the measurement); else 1.
//! LKB (the J12 load_keybag userland values): REQUIRED --uuid HEX32 and --uid N. NOTE: the real load_keybag blob is a
//!     serialized keybag (~0x678 bytes, reverse 2026-12-06), not a 16-byte uuid — this J12 frame is the old skeleton.
//! CHAMPS: --clock monotonic|boottime|realtime (default monotonic) | --ts-us N ; --uniqueid N (default 0) ;
//!         --uid N (default 0; make_system OOL 0x64 carries its two's complement, neg_uid) ; --cdhash sha1|zero (default sha1)
//! --cpx N: force cpx-encryption-mode (default = read /proc/device-tree/defaults/cpx-encryption-mode, else 0).
//! KB (the J14 create/make_system userland values — source: trace 2026-12-06):
//!     --account STR (create_keybag blob1, account short name, 5..=8 bytes; default = the ALARM username, a GUESS) ;
//!     --uid N (make_system neg_uid = -uid) ; --handle N / --handle-y N (u64, OOL 0x58 of the frames, default 0).
//!     The account short name may be any NON-EMPTY label; INCONNU whether the SEP binds enrolment to the exact name/uid.
//! MKB (the J11 STANDALONE make_system values): --uid N (→ neg_uid) ; --mskb-handle N (u32, loaded_handle OOL 0x60,
//!     default 0 — the handle is UNKNOWN, tested with 0) ; --handle-y N. The loaded_handle is sent AS IS (no finalize).
//! Exit code: run without --nulldkey/--keybag/--mskb/--loadkeybag/--sweep/--identity → 0 = set_env ACCEPTÉ ; --nulldkey →
//!            0 = null_d_key RÉPONDU ; --keybag / --mskb / --loadkeybag / --identity → 0 = make_system_keybag marqué
//!            system ; --sweep → 0 = one create_keybag returned a handle (PARAM 0), 1 = all names failed ; --unlock /
//!            --unlock-secret → 0 = keybag DÉVERROUILLÉ (NOTIF < TAG 0x00) ; --acm-context → 0 = scrd ContextCreate
//!            RÉPONDU with a handle ; 1 = any other final verdict ; 2 = usage/file/device ; 3 (--native-chain only) = the
//!            SEP REFUSED device_state_transition, the frame that carries the passcode (PARAM ≠ 0): never retry.
use sep_proto::sks_ipc;
use sep_proto::sks_keybag::{self as proto_kb, UUID_LEN};
use sep_proto::sks_nulldkey as proto_nd;
use sep_proto::sks_setenv as proto_se;
use sks_setenv::{
    change_lock_state_verdict, change_secret_verdict, change_secret_verdict_txn, copykeybag_verdict, createkeybag_sweep_verdict, createkeybag_verdict,
    describe_change_lock_state, describe_change_lock_state_verdict, describe_change_secret, describe_change_secret_verdict,
    describe_copykeybag, describe_copykeybag_verdict, describe_createkeybag, describe_createkeybag_verdict, describe_getcap,
    describe_getcap_verdict, describe_loadkeybag, describe_loadkeybag_verdict, describe_mskb, describe_mskb_standalone,
    describe_mskb_std_verdict, describe_mskb_verdict, describe_nulldkey, describe_nulldkey_verdict, describe_scrd_context_verdict,
    describe_kc_unwrap_verdict, describe_kc_wrap_verdict, describe_setenv, describe_setenv_verdict, describe_verify_secret_verdict, getcap_fields,
    getcap_verdict, kc_unwrap_verdict, kc_wrap_verdict, keybag_fields,
    loadkeybag_verdict, mskb_after_copy_verdict, mskb_std_verdict, mskb_verdict, nulldkey_fields, nulldkey_verdict,
    scrd_context_verdict, setenv_fields, setenv_verdict, verify_secret_verdict, CdhashMode, ChangeLockStateVerdict, ChangeSecretVerdict,
    KcUnwrapVerdict, KcWrapVerdict, KeybagUserland, MskbVerdict, NulldkeyVerdict, ScrdContextVerdict, SetenvVerdict, VerifySecretVerdict,
    describe_fv_unwrap_verdict, describe_import_loadkeybag_verdict, fv_unwrap_verdict, import_loadkeybag_verdict, CreatekeybagVerdict, FvUnwrapVerdict,
    describe_media_unwrap_verdict, media_unwrap_verdict, MediaUnwrapVerdict,
    chain_verdict, describe_chain_verdict,
};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::exit;
use std::thread::sleep;
use std::time::{Duration, Instant};

#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

extern "C" {
    fn clock_gettime(clk: i32, ts: *mut Timespec) -> i32;
}

const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_BOOTTIME: i32 = 7;
const EAGAIN: i32 = 11;
const EALREADY: i32 = 114;
const CPX_PATH: &str = "/proc/device-tree/defaults/cpx-encryption-mode";

fn now_us(clk: i32) -> Result<u64, String> {
    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid, writable timespec (aarch64/x86_64 Linux layout: two 64-bit fields).
    if unsafe { clock_gettime(clk, &mut ts) } != 0 {
        return Err(format!("clock_gettime({clk}) a échoué"));
    }
    Ok(ts.tv_sec as u64 * 1_000_000 + ts.tv_nsec as u64 / 1000)
}

/// Reads `cpx-encryption-mode` from the device-tree (big-endian u32 cell). `None` if the node is absent (Asahi) or
/// malformed; the caller then uses 0 (as the kext does when the property is missing).
fn read_cpx_adt() -> Option<u32> {
    let b = fs::read(CPX_PATH).ok()?;
    match b.len() {
        4 => Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]])),
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum Ts {
    Clock(i32),
    Fixed(u64),
}

struct Opts {
    ts: Ts,
    uniqueid: u64,
    uid: u32,
    cdhash: CdhashMode,
    cpx: Option<u32>,
    out: Option<PathBuf>,
    dev: PathBuf,
    wait_s: u64,
    out_dir: Option<PathBuf>,
    file: Option<PathBuf>,
    nulldkey: bool,
    keybag: bool,
    /// J11 (allow_sks=6): emit a STANDALONE make_system_keybag (no create_keybag before it). Requires only --uid.
    mskb: bool,
    /// J12 (allow_sks=7): emit load_keybag (uuid → handle) then a CHAINED make_system_keybag. Requires --uuid + --uid.
    loadkeybag: bool,
    /// J13/J14 (allow_sks=8): SWEEP create_keybag over candidate ACCOUNT short names, one by one, STOP at first PARAM 0.
    sweep: bool,
    /// J16 (allow_sks=9): the FULL device-identity chain create_keybag → copy_keybag → make_system_keybag in one run.
    /// Defaults (unless overridden): account « albert », uid 1000, handle_y 1 (the J15 winning values).
    identity: bool,
    /// J19-A1 (allow_sks=10): the identity chain, then ONE change_lock_state(target 0 = UNLOCK) WITHOUT posting a secret.
    unlock: bool,
    /// J19-A2 (allow_sks=11): the identity chain, then change_secret(S), then change_lock_state (short name).
    unlock_secret: bool,
    /// J20-A (allow_sks=12): the J19-A1 chain (identity + change_lock_state A1), then ONE scrd ContextCreate on
    /// EP 0x0a. The 8 scrd bytes are sent by the KERNEL (no userland body), so the tool only orchestrates the run as
    /// for --unlock and reads the extra ContextCreate verdict.
    acm_context: bool,
    /// J21 phase 1 (allow_sks=13): the A2 chain (identity + change_secret(S) + change_lock_state unlock), then ONE
    /// verify_secret(0x21) carrying OUR 16-byte token — tests whether the SEP accepts it without an ACM credential-set.
    enroll: bool,
    /// J22 (allow_sks=14): EXACTLY --enroll but WITHOUT change_secret (= level 13 minus change_secret): the A1 chain
    /// (identity + change_lock_state unlock, NO posted secret) then ONE verify_secret(0x21) carrying OUR 16-byte token.
    /// Isolates the single unknown (raw-credential acceptance without ACM) from the change_secret −13 noise.
    enroll_nocs: bool,
    /// J24 (allow_sks=15): EXACTLY the --enroll-nocs A1 chain (identity + change_lock_state unlock, NO change_secret),
    /// then ONE kc_wrap(0x08) sealing 32 CONSTANT bytes of bio material in keyclass 7 on OUR keybag. Tests whether the SEP
    /// accepts a keyclass-7 wrap on a passcode-less keybag (PARAM 0 = native path open) or refuses it (PARAM != 0 = ACM
    /// wall). No finger, no real template: the 32 bytes are an arbitrary constant — we probe ACCEPTANCE (§10.8).
    enroll_kcwrap: bool,
    /// J25 (allow_sks=16): EXACTLY the --enroll-kcwrap chain (identity + change_lock_state unlock + kc_wrap of 32 CONSTANT
    /// bytes in keyclass 7), then the KERNEL chains ONE kc_unwrap(0x45) of the 40-byte blob kc_wrap returned and the tool
    /// verifies the 32-byte cleartext key the SEP renders equals the 32 bytes we wrapped. ROUND-TRIP OK proves the native
    /// seal is readable back byte-exact. No finger, no real template. exit 0 iff ROUND-TRIP OK; 8 outcome records.
    enroll_roundtrip: bool,
    /// J26 (allow_sks=17): the keystore HALF of the native enroll-authorisation probe = EXACTLY the --unlock A1 chain
    /// (identity + change_lock_state unlock, NO change_secret). It only unlocks OUR keybag on EP 0x12; the faithful 0x03
    /// commandStartEnroll and its ack/error read happen on EP 0x08, driven by `sbiod run --upto enroll-probe` in the same
    /// boot (kernel allow_sks=17 + allow_sbio_relay=1 allow_sbio_params=3 allow_sbio_bio=2). 6 outcome records like --unlock.
    enroll_probe: bool,
    /// J27 (allow_sks=18): the native "set a clear passcode on a FRESH type=0 keybag" probe (sks_keybag_unlock.md
    /// §13.7). It runs the MINIMAL chain — create_keybag(type=0) then change_secret(OUR 6-byte clear secret) then (only
    /// if change_secret posted) verify_secret(same secret + a 16-byte probe credential) — with NO copy_keybag, NO
    /// make_system_keybag, NO change_lock_state, NO sensor/0x08/0x03/finger. change_secret and verify_secret run ON THE
    /// HANDLE create_keybag returned (the kernel plugs it, re-digests). exit 0 iff BOTH verdicts were READ (a −13 on
    /// change_secret skips verify_secret and is a coherent stop); exit 1 on an incoherent/silent/not-sent word.
    enroll_setpass: bool,
    /// J35 (allow_sks=26, docs/native_keybag_passcode.md): EXACTLY the --enroll-nocs chain (identity + change_lock_state
    /// unlock, NO change_secret), with the create_keybag blob1, the change_lock_state blob AND the verify_secret secret all
    /// = the 6-byte TEST passcode `J35_PROBE_PASS` (pinned by the kernel; --account/--secret/--token/--unlock-handle are
    /// refused), and the verify_secret WITHOUT credential (0x7c, VU 001179). 7 records, EP 0x12 replies redacted.
    passcode_probe: bool,
    /// J36 (allow_sks=27, docs/native_enroll_gate_j36.md): the --passcode-probe chain (same pinned test passcode in
    /// create_keybag and change_lock_state), but closed by verify_secret 0x8c = test passcode + the pinned J36 test
    /// credential (sbio_gate::J36_ENROLL_CRED), uid 1000. The kernel runs it AFTER the two sensor passes. 7 records.
    enroll_gate: bool,
    /// J37 (allow_sks=28, docs/native_enroll_gate_j37.md) : `--enroll-gate-j37` = la chaîne de --enroll-gate (qu'il
    /// active aussi), mais le 0x8c est PRÉCÉDÉ du verify_secret 0x7c de J35. Le noyau joue le scrd ContextCreate entre les
    /// deux et substitue lui-même le handle rendu dans le 0x8c (l'outil écrit toujours le credential de test J36 ; il ne
    /// voit jamais le handle). 9 enregistrements (scrd = résumé caviardé).
    j37: bool,
    /// J38 (allow_sks=29, docs/native_enroll_gate_j38.md) : `--enroll-gate-j38` = exactement --enroll-gate-j37 (qu'il
    /// active) côté outil ; le noyau ajoute VerifyPolicy + ExternalizeContext avant et après le 0x8c. 10 enregistrements
    /// (le 10e = résumé des 4 opérations scrd).
    j38: bool,
    /// J29 (allow_sks=19): the native IMPORT of the REAL macOS keybag/escrow (sks_keybag_unlock.md §15). REPLAYS the
    /// captured body of `load_keybag` (0x03) then `fv_unwrap_vek` (0x41) read from `traces/` at RUNTIME (never embedded),
    /// rebuilding the IPC header and plugging the native handle. KEYSTORE ONLY (EP 0x12): NO sensor, NO 0x03, NO finger.
    enroll_import: bool,
    /// J28-P1 (sks_keybag_unlock.md §14.6): change_secret blob#1 (old/current secret). NON-EMPTY (e.g. 6 arbitrary bytes)
    /// is the discriminant that tells "change-only" (-5 ≠ -13) from "policy". Empty (None) = the J27 behaviour.
    old_secret: Option<Vec<u8>>,
    /// J28-P2: change_secret generation_option (trailing word). Default 0 (J27). Non-0 = SEP "generated secret" path (§14.1).
    gen_opt: u32,
    /// J28-P3: change_secret arg1 (wire 0x60, the §14.1 `w2` flag). Default 0 (J27).
    arg1: u32,
    /// J29: path of the captured `load_keybag` (0x03) body (e.g. …/000665_12_A.bin) read at runtime, and its exact frame
    /// length (default 0x678 for 000665). The escrow bytes are replayed verbatim; nothing is committed.
    lkb_file: Option<PathBuf>,
    lkb_len: usize,
    /// J29: path of the captured `fv_unwrap_vek` (0x41) body (e.g. …/000274_12_A.bin) and its exact frame length
    /// (default 0x1c0 for the 448-byte variant, §15.2).
    fv_file: Option<PathBuf>,
    fv_len: usize,
    /// allow_sks=23 (bit2 media-key probe): path of the 148-byte unwrap_media_key (0x32) body reconstructed offline
    /// (gabarit `000431` + the disk media-key 40 o @0x64), read at runtime. Its presence SELECTS the media-key mode.
    /// The media-key bytes are replayed verbatim; nothing is committed. Frame length is fixed (`proto_kb::MK_LEN`).
    mediakey_file: Option<PathBuf>,
    /// mk25 (allow_sks=25, match_variant bit4): the 5 captured request bodies of the macOS login keybag chain, IN ORDER
    /// (load_keybag 0x03, make_system_keybag 0x0d, unload_keybag 0x05, change_lock_state 0x04, device_state_transition
    /// 0x18), each as (path of the captured OOL A buffer, exact frame length = DATA >> 16). `--chain-frame PATH:LEN`,
    /// exactly `KBC_STEPS` times, with --mediakey-file (mk25..mk28) or ALONE (mk29: no 0x32, the kernel runs with
    /// bit2_steps=2). Bodies are replayed verbatim (header rebuilt); nothing is committed, printed or saved.
    chain: Vec<(PathBuf, usize)>,
    /// mk25: override of the u64 @0x58 put in the 5 chain frames. Default (None) = the value macOS had in the capture
    /// (must be the same in the 5 bodies). `--chain-y N`.
    chain_y: Option<u64>,
    /// J42 (`--passcode-stdin`) : passcode lu sur l'entrée standard (6 octets ASCII, `check_native_passcode`), à la place
    /// du passcode de test épinglé dans le create_keybag / change_lock_state / verify_secret (J38) et dans le
    /// device_state_transition (`--native-chain`). Jamais journalisé, jamais écrit sur disque.
    passcode: Option<Vec<u8>>,
    passcode_stdin: bool,
    /// J42a (`--keybag-out FILE`, allow_sks=33) : le blob keybag de copy_keybag, remis par le noyau après les 10
    /// enregistrements, est écrit dans FILE (0600, fsync, tmp + rename). Jamais journalisé (longueur seulement).
    keybag_out: Option<PathBuf>,
    /// J42b (`--native-chain FILE`, allow_sks=34) : la chaîne de login keybag (5 trames) construite pour NOTRE keybag
    /// (`sks_keybag::build_native_kbc_frame`) : blob = FILE (écrit par J42a), passcode = `--passcode-stdin`.
    native_keybag: Option<PathBuf>,
    native_blob: Option<Vec<u8>>,
    /// J21: the 16-byte credential/token presented in verify_secret (and, in phase 2, in 0x03/0x27). USERLAND, AP-chosen.
    /// Default = `DEFAULT_TOKEN` (fixed non-zero example, flagged). `--token HEX` (32 hex) overrides.
    token: Option<[u8; proto_kb::VS_CRED_LEN]>,
    /// J24: the 32-byte bio material presented in kc_wrap. USERLAND, AP-chosen CONSTANT (NOT a real template, NO finger).
    /// Default = `DEFAULT_BIO` (a flagged example). `--bio HEX` (64 hex) overrides.
    bio: Option<[u8; proto_kb::KCW_BIO_LEN]>,
    /// J19-A2: the new secret S (change_secret blob#2), USERLAND bytes. Default = `DEFAULT_SECRET` (an example, flagged).
    secret: Option<Vec<u8>>,
    /// J19: override for the u64 handle_y (wire 0x58) of change_lock_state / change_secret. Default = the identity
    /// session handle_y. `--unlock-handle N` overrides. (The keybag handle itself = neg_uid, wire 0x60, from the uid.)
    unlock_handle: Option<u64>,
    /// load_keybag (J12) blob, 16 bytes. Only load_keybag still uses it.
    uuid: Option<[u8; UUID_LEN]>,
    /// J14 create_keybag account short name (blob1, 5..=8 bytes). Default = the ALARM username (`CKB_DEFAULT_ACCOUNT`).
    account: Option<Vec<u8>>,
    handle_y: u64,
    /// J11: the `loaded_handle` (OOL 0x60) of a standalone make_system — a USERLAND input (default 0, handle UNKNOWN).
    mskb_handle: u32,
}

/// Parses a 16-byte uuid from 32 hex digits (dashes and colons allowed, e.g. the canonical UUID form).
fn parse_uuid(s: &str) -> Result<[u8; UUID_LEN], String> {
    let clean: String = s.chars().filter(|c| *c != '-' && *c != ':').collect();
    if clean.len() != UUID_LEN * 2 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("--uuid doit être 16 octets = 32 chiffres hex (reçu {} chiffres)", clean.len()));
    }
    let mut out = [0u8; UUID_LEN];
    for (i, x) in out.iter_mut().enumerate() {
        *x = u8::from_str_radix(&clean[2 * i..2 * i + 2], 16).map_err(|_| "uuid hex invalide".to_string())?;
    }
    Ok(out)
}

/// Parses a byte string from an even number of hex digits (dashes/colons allowed). Used for --secret / --credential.
fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    let clean: String = s.chars().filter(|c| *c != '-' && *c != ':').collect();
    if clean.is_empty() || !clean.len().is_multiple_of(2) || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("valeur hex invalide (nombre pair de chiffres hex attendu) : {s}"));
    }
    (0..clean.len() / 2).map(|i| u8::from_str_radix(&clean[2 * i..2 * i + 2], 16).map_err(|_| "hex invalide".to_string())).collect()
}

const USERLAND_HINT: &str = "valeur userland à fournir — voir docs/sks_native_plan.md §13 (J14)";
/// Default account short name = the ALARM username. A GUESS (common ALARM default), flagged for Albert to confirm;
/// `--account` overrides it. 5 bytes → the fixed 0x78 frame. The real constraint is only "non-empty" (reverse 2026-12-06).
const CKB_DEFAULT_ACCOUNT: &[u8] = b"alarm";

/// Resolves the J14 create_keybag userland values; a clear error if the account short name is out of the 5..=8-byte
/// range. `account` defaults to the ALARM username; `uid` (→ neg_uid of make_system) and `handle_y` default to 0.
fn keybag_userland(o: &Opts) -> Result<KeybagUserland, String> {
    let account = o.account.clone().unwrap_or_else(|| CKB_DEFAULT_ACCOUNT.to_vec());
    if account.len() < proto_kb::CKB_ACCOUNT_MIN || account.len() > proto_kb::CKB_ACCOUNT_MAX {
        return Err(format!("--account doit faire 5..=8 octets (reçu {}) : {USERLAND_HINT}", account.len()));
    }
    Ok(KeybagUserland { account, uid: o.uid, handle_y: o.handle_y })
}

fn num(s: &str) -> Result<u64, String> {
    let r = match s.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16),
        None => s.parse(),
    };
    r.map_err(|_| format!("nombre invalide : {s}"))
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        ts: Ts::Clock(CLOCK_MONOTONIC),
        uniqueid: 0,
        uid: 0,
        cdhash: CdhashMode::Sha1,
        cpx: None,
        out: None,
        dev: PathBuf::from("/dev/sep_sks"),
        wait_s: 300,
        out_dir: None,
        file: None,
        nulldkey: false,
        keybag: false,
        mskb: false,
        loadkeybag: false,
        sweep: false,
        identity: false,
        unlock: false,
        unlock_secret: false,
        acm_context: false,
        enroll: false,
        enroll_nocs: false,
        enroll_kcwrap: false,
        enroll_roundtrip: false,
        enroll_probe: false,
        enroll_setpass: false,
        passcode_probe: false,
        enroll_gate: false,
        j37: false,
        j38: false,
        enroll_import: false,
        old_secret: None,
        gen_opt: 0,
        arg1: 0,
        lkb_file: None,
        lkb_len: 0x678,
        fv_file: None,
        fv_len: 0x1c0,
        mediakey_file: None,
        chain: Vec::new(),
        chain_y: None,
        passcode: None,
        passcode_stdin: false,
        keybag_out: None,
        native_keybag: None,
        native_blob: None,
        token: None,
        bio: None,
        secret: None,
        unlock_handle: None,
        uuid: None,
        account: None,
        handle_y: 0,
        mskb_handle: 0,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or_else(|| format!("{a} sans valeur"));
        match a.as_str() {
            "--clock" => {
                o.ts = Ts::Clock(match val()?.as_str() {
                    "monotonic" => CLOCK_MONOTONIC,
                    "boottime" => CLOCK_BOOTTIME,
                    "realtime" => CLOCK_REALTIME,
                    x => return Err(format!("horloge inconnue : {x}")),
                })
            }
            "--ts-us" => o.ts = Ts::Fixed(num(&val()?)?),
            "--uniqueid" => o.uniqueid = num(&val()?)?,
            "--uid" => o.uid = u32::try_from(num(&val()?)?).map_err(|_| "uid > u32".to_string())?,
            "--cdhash" => {
                o.cdhash = match val()?.as_str() {
                    "sha1" => CdhashMode::Sha1,
                    "zero" => CdhashMode::Zero,
                    x => return Err(format!("--cdhash sha1|zero, pas {x}")),
                }
            }
            "--cpx" => o.cpx = Some(u32::try_from(num(&val()?)?).map_err(|_| "cpx > u32".to_string())?),
            "--out" => o.out = Some(PathBuf::from(val()?)),
            "--dev" => o.dev = PathBuf::from(val()?),
            "--wait-s" => o.wait_s = num(&val()?)?,
            "--out-dir" => o.out_dir = Some(PathBuf::from(val()?)),
            "--nulldkey" => o.nulldkey = true,
            "--keybag" => o.keybag = true,
            "--mskb" => o.mskb = true,
            "--loadkeybag" => o.loadkeybag = true,
            "--sweep" => o.sweep = true,
            "--identity" => o.identity = true,
            "--unlock" => o.unlock = true,
            "--unlock-secret" => o.unlock_secret = true,
            "--acm-context" => o.acm_context = true,
            "--enroll" => o.enroll = true,
            "--enroll-nocs" => o.enroll_nocs = true,
            "--enroll-kcwrap" => o.enroll_kcwrap = true,
            "--enroll-roundtrip" => o.enroll_roundtrip = true,
            "--enroll-probe" => o.enroll_probe = true,
            "--enroll-setpass" => o.enroll_setpass = true,
            "--passcode-probe" => o.passcode_probe = true,
            "--enroll-gate" => o.enroll_gate = true,
            "--enroll-gate-j37" => {
                o.enroll_gate = true;
                o.j37 = true;
            }
            "--enroll-gate-j38" => {
                o.enroll_gate = true;
                o.j37 = true;
                o.j38 = true;
            }
            "--enroll-import" => o.enroll_import = true,
            "--old-secret" => o.old_secret = Some(parse_hex(&val()?)?),
            "--gen-opt" => o.gen_opt = u32::try_from(num(&val()?)?).map_err(|_| "gen-opt > u32".to_string())?,
            "--arg1" => o.arg1 = u32::try_from(num(&val()?)?).map_err(|_| "arg1 > u32".to_string())?,
            "--lkb-file" => o.lkb_file = Some(PathBuf::from(val()?)),
            "--lkb-len" => o.lkb_len = usize::try_from(num(&val()?)?).map_err(|_| "lkb-len".to_string())?,
            "--fv-file" => o.fv_file = Some(PathBuf::from(val()?)),
            "--mediakey-file" => o.mediakey_file = Some(PathBuf::from(val()?)),
            "--chain-frame" => {
                let v = val()?;
                let (path, len) = v.rsplit_once(':').ok_or_else(|| format!("--chain-frame veut CHEMIN:LONGUEUR (reçu {v})"))?;
                o.chain.push((PathBuf::from(path), usize::try_from(num(len)?).map_err(|_| "chain-frame longueur".to_string())?));
            }
            "--chain-y" => o.chain_y = Some(num(&val()?)?),
            "--passcode-stdin" => o.passcode_stdin = true,
            "--keybag-out" => o.keybag_out = Some(PathBuf::from(val()?)),
            "--native-chain" => o.native_keybag = Some(PathBuf::from(val()?)),
            "--fv-len" => o.fv_len = usize::try_from(num(&val()?)?).map_err(|_| "fv-len".to_string())?,
            "--import-handle" => o.handle_y = num(&val()?)?,
            "--token" | "--cred16" => {
                let v = parse_hex(&val()?)?;
                let t: [u8; proto_kb::VS_CRED_LEN] = v.as_slice().try_into().map_err(|_| format!("--token/--cred16 : {} octets, veut {}", v.len(), proto_kb::VS_CRED_LEN))?;
                o.token = Some(t);
            }
            "--bio" => {
                let v = parse_hex(&val()?)?;
                let b: [u8; proto_kb::KCW_BIO_LEN] = v.as_slice().try_into().map_err(|_| format!("--bio : {} octets, veut {}", v.len(), proto_kb::KCW_BIO_LEN))?;
                o.bio = Some(b);
            }
            "--secret" => o.secret = Some(parse_hex(&val()?)?),
            "--unlock-handle" => o.unlock_handle = Some(num(&val()?)?),
            "--uuid" => o.uuid = Some(parse_uuid(&val()?)?),
            "--account" => o.account = Some(val()?.into_bytes()),
            "--handle" | "--handle-y" => o.handle_y = num(&val()?)?,
            "--mskb-handle" => o.mskb_handle = u32::try_from(num(&val()?)?).map_err(|_| "mskb-handle > u32".to_string())?,
            x if !x.starts_with("--") && o.file.is_none() => o.file = Some(PathBuf::from(x)),
            x => return Err(format!("argument inconnu : {x}")),
        }
    }
    Ok(o)
}

fn ts_us(o: &Opts) -> Result<u64, String> {
    match o.ts {
        Ts::Clock(c) => now_us(c),
        Ts::Fixed(t) => Ok(t),
    }
}

/// Resolves the cpx value and says where it came from.
fn resolve_cpx(o: &Opts) -> (u32, String) {
    match o.cpx {
        Some(v) => (v, format!("--cpx {v}")),
        None => match read_cpx_adt() {
            Some(v) => (v, format!("device-tree {CPX_PATH} = {v}")),
            None => (0, format!("{CPX_PATH} absent → 0 (comme le kext)")),
        },
    }
}

fn build_getcap(o: &Opts) -> Result<[u8; sks_ipc::GETCAP_LEN], String> {
    Ok(sks_ipc::encode_getcap(&getcap_fields(ts_us(o)?, o.uniqueid, o.uid, o.cdhash)))
}

fn build_setenv(o: &Opts, cpx: u32) -> Result<[u8; proto_se::SETENV_LEN], String> {
    Ok(proto_se::encode_setenv(&setenv_fields(ts_us(o)?, o.uniqueid, o.uid, o.cdhash, cpx)))
}

fn build_nulldkey(o: &Opts) -> Result<[u8; proto_nd::NULLDKEY_LEN], String> {
    Ok(proto_nd::encode_nulldkey(&nulldkey_fields(ts_us(o)?, o.uniqueid, o.uid, o.cdhash)))
}

fn build_createkeybag(o: &Opts) -> Result<[u8; proto_kb::CKB_LEN], String> {
    let kb = keybag_userland(o)?;
    proto_kb::encode_createkeybag(&keybag_fields(ts_us(o)?, o.uniqueid, o.uid, o.cdhash), kb.handle_y, &kb.account)
        .map_err(|e| format!("create_keybag : {e}"))
}

/// J15 sweep: the account short name is FIXED to « albert » (Albert's ALARM user); the dimension swept is `handle_y`
/// (OOL 0x58). The J14 failure was the inverted 0x60/0x64 words (fixed in `sks_keybag`), NOT handle_y — but since 0x58
/// carried a non-reproducible AP pointer on macOS, handle_y is the filet: try a few plausible values and STOP at the
/// first PARAM 0.
const SWEEP_ACCOUNT: &[u8] = b"albert";

/// J15 sweep list of candidate `handle_y` values (OOL 0x58), in the order to try: 0 first (the reverse expects 0 to
/// suffice once the 0x60/0x64 inversion is fixed), then 1, then 0xffffffffffffffff (= -1). STOP at the first PARAM 0.
fn sweep_handle_ys() -> Vec<u64> {
    vec![0, 1, u64::MAX]
}

/// J15: builds one create_keybag sweep record for the FIXED account « albert » and the given `handle_y`. create_keybag
/// carries NO secret; the kernel gate (`check_createkeybag`) accepts any non-empty 5..=8-byte name and any handle_y.
fn build_createkeybag_sweep(o: &Opts, handle_y: u64) -> Result<[u8; proto_kb::CKB_LEN], String> {
    proto_kb::encode_createkeybag(&keybag_fields(ts_us(o)?, o.uniqueid, o.uid, o.cdhash), handle_y, SWEEP_ACCOUNT)
        .map_err(|e| format!("create_keybag (balayage) : {e}"))
}

/// J15: one-line verdict for a sweep iteration (account fixed, handle_y swept).
fn describe_sweep_line(n: usize, handle_y: u64, v: &sks_setenv::CreatekeybagVerdict, raw: u64) -> String {
    use sks_setenv::CreatekeybagVerdict as V;
    let a = String::from_utf8_lossy(SWEEP_ACCOUNT);
    match v {
        V::Handle(h) => format!("create sweep n°{n} (account=\"{a}\" handle_y={handle_y:#018x}) → SUCCÈS PARAM=0 handle={h:#010x} mot {raw:#018x}\n"),
        V::Refus(r) => format!("create sweep n°{n} (account=\"{a}\" handle_y={handle_y:#018x}) → ÉCHEC ({r}) mot {raw:#018x}\n"),
        V::Silence => format!("create sweep n°{n} (account=\"{a}\" handle_y={handle_y:#018x}) → SILENCE\n"),
        V::NotSent => format!("create sweep n°{n} (account=\"{a}\" handle_y={handle_y:#018x}) → NON ENVOYÉ\n"),
    }
}

fn build_mskb(o: &Opts) -> Result<[u8; proto_kb::MSKB_LEN], String> {
    let kb = keybag_userland(o)?;
    // loaded_handle placeholder = 0 ; the kernel plugs in the real handle returned by create_keybag and re-digests.
    Ok(proto_kb::encode_mskb(&keybag_fields(ts_us(o)?, o.uniqueid, o.uid, o.cdhash), kb.handle_y, 0, proto_kb::neg_uid(kb.uid)))
}

/// J11: builds the STANDALONE make_system_keybag (allow_sks=6). `loaded_handle` = `--mskb-handle` (default 0) is the
/// userland value sent AS IS (no kernel finalize); `handle_y` = `--handle-y`/`--handle` (default 0); neg_uid from --uid.
fn build_mskb_standalone(o: &Opts) -> Result<[u8; proto_kb::MSKB_LEN], String> {
    Ok(proto_kb::encode_mskb(&keybag_fields(ts_us(o)?, o.uniqueid, o.uid, o.cdhash), o.handle_y, o.mskb_handle, proto_kb::neg_uid(o.uid)))
}

/// J12: builds the load_keybag request (allow_sks=7). `handle_y` (OOL 0x58) defaults to 0; `uuid` (16 bytes) is the
/// blob. Requires --uuid. NOTE (reverse 2026-12-06): the real load_keybag blob is a serialized keybag (~0x678 bytes),
/// not a 16-byte uuid — this J12 frame is the old skeleton, kept compiling; see docs/sks_native_plan.md §13.
fn build_loadkeybag(o: &Opts) -> Result<[u8; proto_kb::LKB_LEN], String> {
    let uuid = o.uuid.ok_or_else(|| format!("--uuid manquant : {USERLAND_HINT}"))?;
    Ok(proto_kb::encode_loadkeybag(&keybag_fields(ts_us(o)?, o.uniqueid, o.uid, o.cdhash), o.handle_y, &uuid))
}

/// J12: builds the CHAINED make_system_keybag that follows load_keybag. `loaded_handle` placeholder = 0 (the kernel
/// plugs in the handle load_keybag returned and re-digests); neg_uid from --uid.
fn build_mskb_for_loadkeybag(o: &Opts) -> Result<[u8; proto_kb::MSKB_LEN], String> {
    Ok(proto_kb::encode_mskb(&keybag_fields(ts_us(o)?, o.uniqueid, o.uid, o.cdhash), o.handle_y, 0, proto_kb::neg_uid(o.uid)))
}

// --- J16 (allow_sks=9) identity chain: account « albert », uid 1000, handle_y 1 (the J15 winning values) by default. ---
const IDENTITY_ACCOUNT: &[u8] = b"albert";
const IDENTITY_UID: u32 = 1000;

/// Passcode du keybag natif : `--passcode-stdin` si donné. Sans lui, le passcode de test épinglé J35PRB, mais seulement
/// pour J35 à J41 : avec `--keybag-out` (J42a) ou `--native-chain` (J42b), c'est une erreur.
fn passcode(o: &Opts) -> Result<&[u8], String> {
    match &o.passcode {
        Some(p) => Ok(p),
        None if o.keybag_out.is_some() || o.native_keybag.is_some() => Err("--keybag-out / --native-chain exigent --passcode-stdin : aucun passcode par défaut".into()),
        None => Ok(&proto_kb::J35_PROBE_PASS),
    }
}

fn identity_account(o: &Opts) -> Result<Vec<u8>, String> {
    // J35 : blob1 du create_keybag = blob du change_lock_state = le passcode (de TEST par défaut, épinglé par le noyau).
    if o.passcode_probe || o.enroll_gate {
        return passcode(o).map(<[u8]>::to_vec);
    }
    Ok(o.account.clone().unwrap_or_else(|| IDENTITY_ACCOUNT.to_vec()))
}
/// J35: verify_secret WITHOUT credential (0x7c, VU 000576/001179/001723): secret = the test passcode (= create blob1),
/// handle_y = the identity session (same as change_lock_state), neg_uid = the keybag handle.
fn build_verify_secret_j35(o: &Opts) -> Result<Vec<u8>, String> {
    let b = proto_kb::encode_verify_secret_nocred(
        &keybag_fields(ts_us(o)?, o.uniqueid, identity_uid(o), o.cdhash),
        identity_handle_y(o),
        proto_kb::neg_uid(identity_uid(o)),
        passcode(o)?,
    )
    .map_err(|e| format!("verify_secret (J35, 0x7c) : {e}"))?;
    Ok(b.to_vec())
}
/// J36: verify_secret 0x8c (VU 003319): secret = the test passcode (= create blob1), credential = the J36 test
/// credential (= the 0x03 CredentialSet sbiod sends next), handle_y = the identity session, neg_uid = the keybag handle.
fn build_verify_secret_j36(o: &Opts) -> Result<Vec<u8>, String> {
    let b = proto_kb::encode_verify_secret(
        &keybag_fields(ts_us(o)?, o.uniqueid, identity_uid(o), o.cdhash),
        identity_handle_y(o),
        proto_kb::neg_uid(identity_uid(o)),
        passcode(o)?,
        &sep_proto::sbio_gate::J36_ENROLL_CRED,
    )
    .map_err(|e| format!("verify_secret (J36, 0x8c) : {e}"))?;
    Ok(b.to_vec())
}
/// uid → make_system neg_uid. Default 1000 (Albert's ALARM uid); `--uid` overrides.
fn identity_uid(o: &Opts) -> u32 {
    if o.uid == 0 {
        IDENTITY_UID
    } else {
        o.uid
    }
}
/// handle_y (OOL 0x58). Default 1 (the J15 value that WORKS; handle_y 0 was refused -0xb); `--handle-y` overrides with
/// any NON-zero value. A 0 is mapped to 1 on purpose (0 is the known-failing value).
fn identity_handle_y(o: &Opts) -> u64 {
    if o.handle_y == 0 {
        1
    } else {
        o.handle_y
    }
}

fn build_createkeybag_identity(o: &Opts) -> Result<[u8; proto_kb::CKB_LEN], String> {
    proto_kb::encode_createkeybag(&keybag_fields(ts_us(o)?, o.uniqueid, identity_uid(o), o.cdhash), identity_handle_y(o), &identity_account(o)?)
        .map_err(|e| format!("create_keybag (identité) : {e}"))
}
/// copy_keybag: state 0, handle_y, loaded_handle placeholder 0 (the kernel plugs in the create handle and re-digests).
fn build_copykeybag_identity(o: &Opts) -> Result<[u8; proto_kb::COPY_LEN], String> {
    Ok(proto_kb::encode_copykeybag(&keybag_fields(ts_us(o)?, o.uniqueid, identity_uid(o), o.cdhash), identity_handle_y(o), 0))
}
/// make_system_keybag after copy: loaded_handle placeholder 0 (kernel plugs in the create handle); neg_uid from the uid.
fn build_mskb_identity(o: &Opts) -> Result<[u8; proto_kb::MSKB_LEN], String> {
    Ok(proto_kb::encode_mskb(&keybag_fields(ts_us(o)?, o.uniqueid, identity_uid(o), o.cdhash), identity_handle_y(o), 0, proto_kb::neg_uid(identity_uid(o))))
}

// --- J19 (allow_sks=10/11) native keybag unlock, OFFLINE ------------------------------------------------------------
/// Default new secret S (change_secret blob#2) when `--secret` is absent: an EXAMPLE 16-byte value, flagged. The real
/// bytes are OUR choice (userland free); whether the SEP accepts a raw auto-chosen secret is INCONNU (matériel).
const DEFAULT_SECRET: &[u8] = b"j314-native-S!!!"; // 16 bytes (A2 default)
const DEFAULT_SECRET6: &[u8] = b"j314S!"; // 6 bytes — J21 verify_secret presents a FIXED 6-byte secret
const DEFAULT_TOKEN: [u8; proto_kb::VS_CRED_LEN] = [0x11; proto_kb::VS_CRED_LEN]; // J21 token (AP-chosen example, flagged)
/// The u64 handle (wire 0x58) targeted by the unlock: INTERPRÉTÉ = two's complement (sign-extended to u64) of the uid
/// (the trace unlocked the neg_uid handle, not the create handle). `--unlock-handle` overrides.
fn unlock_handle(o: &Opts) -> u64 {
    o.unlock_handle.unwrap_or_else(|| 0u64.wrapping_sub(u64::from(identity_uid(o))))
}
/// New secret S (change_secret blob#2). `--secret HEX` overrides the flagged default example. For J21 (--enroll) the
/// secret MUST be 6 bytes (verify_secret presents a fixed 6-byte secret), so the default is the 6-byte `DEFAULT_SECRET6`.
fn unlock_secret_bytes(o: &Opts) -> Vec<u8> {
    o.secret.clone().unwrap_or_else(|| if o.enroll || o.enroll_nocs || o.enroll_setpass { DEFAULT_SECRET6.to_vec() } else { DEFAULT_SECRET.to_vec() })
}
/// J27 (--enroll-setpass): change_secret on a FRESH create_keybag handle — blob#1 old secret EMPTY, blob#2 = OUR 6-byte
/// PROBE clear secret (default `DEFAULT_SECRET6`, a MARKED example), blob#3/#4 EMPTY. The handle (wire 0x58) is a
/// PLACEHOLDER 0: the KERNEL plugs the handle create_keybag returned and re-digests (sks_keybag_unlock.md §13.7).
fn build_change_secret_setpass(o: &Opts) -> Result<Vec<u8>, String> {
    let s = unlock_secret_bytes(o);
    // J28-P1: blob#1 (old/current secret) = `--old-secret` (default EMPTY = J27). P2/P3: `--gen-opt`/`--arg1` (default 0).
    let old = o.old_secret.clone().unwrap_or_default();
    let blobs = proto_kb::ChangeSecretBlobs { old_secret: &old, new_secret: &s, aux3: &[], aux4: &[] };
    let (b, n) = proto_kb::encode_change_secret_ex(&keybag_fields(ts_us(o)?, o.uniqueid, identity_uid(o), o.cdhash), 0, &blobs, o.arg1, o.gen_opt)
        .map_err(|e| format!("change_secret (setpass) : {e}"))?;
    Ok(b[..n].to_vec())
}
/// J27 (--enroll-setpass): verify_secret on the SAME fresh keybag — secret 6 o = what change_secret posted, credential
/// 16 o = OUR MARKED probe token. handle_y (0x58) and neg_uid (0x60) are PLACEHOLDERS 0: the KERNEL plugs the create
/// handle into both and re-digests (§13.7 "SUR CE HANDLE").
fn build_verify_secret_setpass(o: &Opts) -> Result<Vec<u8>, String> {
    let s = unlock_secret_bytes(o);
    let token = enroll_token(o);
    let b = proto_kb::encode_verify_secret(&keybag_fields(ts_us(o)?, o.uniqueid, identity_uid(o), o.cdhash), 0, 0, &s, &token)
        .map_err(|e| format!("verify_secret (setpass) : {e}"))?;
    Ok(b.to_vec())
}
// --- J29 (allow_sks=19) native import of the real macOS keybag/escrow: replay captured bodies, rebuild header -------
/// Reads the first `frame_len` bytes of a captured OOL buffer (the 8192-byte files are zero-padded; `frame_len` is the
/// exact wire length, e.g. 0x678 for load_keybag 000665). Errors if the file is shorter than `frame_len`. The escrow
/// bytes are returned verbatim for REPLAY — never parsed, never committed.
fn read_capture_frame(path: &Path, frame_len: usize) -> Result<Vec<u8>, String> {
    let raw = fs::read(path).map_err(|e| format!("lecture {} : {e}", path.display()))?;
    if raw.len() < frame_len {
        return Err(format!("{} fait {} o < longueur de trame {:#x} o", path.display(), raw.len(), frame_len));
    }
    Ok(raw[..frame_len].to_vec())
}
/// J29: load_keybag (0x03) IMPORT body = the captured 0x678-byte serialized keybag, header REBUILT for our session,
/// handle_y @0x58 = `--import-handle` (default 0, the native session handle — INCONNU §15.9). Digest recomputed inside
/// `rebuild_import_header`; the escrow is replayed verbatim.
fn build_loadkeybag_import(o: &Opts) -> Result<Vec<u8>, String> {
    let path = o.lkb_file.as_ref().ok_or_else(|| format!("--lkb-file manquant (corps load_keybag capturé) : {USERLAND_HINT}"))?;
    let mut b = read_capture_frame(path, o.lkb_len)?;
    proto_kb::rebuild_import_header(&mut b, &keybag_fields(ts_us(o)?, o.uniqueid, identity_uid(o), o.cdhash), o.handle_y)
        .map_err(|e| format!("load_keybag (import) reconstruction d'en-tête : {e}"))?;
    Ok(b)
}
/// J29: fv_unwrap_vek (0x41) body = the captured ~0x1c0-byte frame (DER {options} + 2 enveloped VEK/KEK records), header
/// REBUILT, handle_y @0x58 = PLACEHOLDER 0 (the KERNEL plugs the handle load_keybag returned via finalize_fv_unwrap and
/// re-digests — never invented). Escrow replayed verbatim; the passcode is NOT a live field (frozen in the escrow, §15.2).
fn build_fv_unwrap(o: &Opts) -> Result<Vec<u8>, String> {
    let path = o.fv_file.as_ref().ok_or_else(|| format!("--fv-file manquant (corps fv_unwrap_vek capturé) : {USERLAND_HINT}"))?;
    let mut b = read_capture_frame(path, o.fv_len)?;
    proto_kb::rebuild_import_header(&mut b, &keybag_fields(ts_us(o)?, o.uniqueid, identity_uid(o), o.cdhash), 0)
        .map_err(|e| format!("fv_unwrap_vek reconstruction d'en-tête : {e}"))?;
    Ok(b)
}
/// allow_sks=23/24: unwrap_media_key (0x32) body = the 148-byte frame reconstructed offline (gabarit `000431` + the disk
/// media-key 40 o @0x64), header REBUILT for our session, u64 @0x58 = 1 CONSTANT (`proto_kb::MK_HANDLE_Y`,
/// `docs/bit2_lift_spec.md` §G, `source: kext` : macOS met 1 en dur ; 0 → -11 kIOReturnBadArgument, VU 2026-12-19).
/// `--import-handle` n'a plus d'effet sur cette trame. Digest recomputed inside `rebuild_media_header`; the media-key
/// is replayed VERBATIM — never parsed, never committed.
fn build_media_unwrap(o: &Opts) -> Result<Vec<u8>, String> {
    let path = o.mediakey_file.as_ref().ok_or_else(|| format!("--mediakey-file manquant (corps unwrap_media_key reconstruit offline) : {USERLAND_HINT}"))?;
    let mut b = read_capture_frame(path, proto_kb::MK_LEN)?;
    proto_kb::rebuild_media_header(&mut b, &keybag_fields(ts_us(o)?, o.uniqueid, identity_uid(o), o.cdhash), proto_kb::MK_HANDLE_Y)
        .map_err(|e| format!("unwrap_media_key reconstruction d'en-tête : {e}"))?;
    // Même porte que le noyau (dont @0x58 == 1), avant toute écriture : fail-closed côté userland aussi.
    proto_kb::check_media_frame(&b).map_err(|e| format!("unwrap_media_key refusé par la porte (offline) : {e}"))?;
    Ok(b)
}

/// mk25: the u64 @0x58 of the 5 chain frames. `--chain-y` if given, else the value found in the captured bodies, which
/// must be non-zero and IDENTICAL in the 5 (VU: macOS sends the same per-process session value in the whole chain).
/// mk25 (captures macOS) ou J42b (`--native-chain`) : la chaîne de login keybag est jouée.
fn chain_on(o: &Opts) -> bool {
    !o.chain.is_empty() || o.native_blob.is_some()
}

fn chain_session_y(o: &Opts) -> Result<u64, String> {
    if o.native_blob.is_some() {
        return Ok(identity_handle_y(o));
    }
    let mut seen: Option<u64> = None;
    for (idx, (path, len)) in o.chain.iter().enumerate() {
        let b = read_capture_frame(path, *len)?;
        let y = u64::from_le_bytes(b.get(0x58..0x60).ok_or_else(|| format!("{} : trame trop courte", path.display()))?.try_into().map_err(|_| "u64 @0x58".to_string())?);
        if y == 0 {
            return Err(format!("chaîne keybag #{idx} : u64 @0x58 nul dans la capture {}", path.display()));
        }
        if seen.is_some_and(|s| s != y) {
            return Err(format!("chaîne keybag #{idx} : u64 @0x58 diffère des trames précédentes ({}) — les 5 corps ne viennent pas du même processus/boot", path.display()));
        }
        seen = Some(y);
    }
    match (o.chain_y, seen) {
        (Some(0), _) => Err("--chain-y 0 refusé (0 => -11 BadArgument, J15/§G)".into()),
        (Some(y), _) => Ok(y),
        (None, Some(y)) => Ok(y),
        (None, None) => Err("chaîne keybag vide".into()),
    }
}
/// mk25: chain frame `idx` = the captured body (exact frame length), IPC header REBUILT for our session (the macOS
/// process fields are never replayed), u64 @0x58 = `chain_session_y`, handle @0x60 of 0x0d/0x05 zeroed (PLACEHOLDER: the
/// kernel plugs the handle the SEP returns for the 0x03), digest recomputed. Checked by the SAME gate as the kernel
/// before any write. Returns the frame and the macOS handle that sat @0x60 (0x0d/0x05 only, for the log).
fn build_chain_frame(o: &Opts, idx: usize) -> Result<(Vec<u8>, Option<u32>), String> {
    if let Some(blob) = &o.native_blob {
        // J42b : trame de NOTRE keybag (grille VU de `check_kbc_frame`) ; u64 @0x58 = la session de l'identité (1).
        let mut b = vec![0u8; proto_kb::KBC_FRAME_MAX];
        let n = proto_kb::build_native_kbc_frame(idx, &mut b, &keybag_fields(ts_us(o)?, o.uniqueid, identity_uid(o), o.cdhash), identity_handle_y(o), identity_uid(o), blob, passcode(o)?)
            .map_err(|e| format!("chaîne native #{idx} ({}) : {e}", proto_kb::KBC_NAMES[idx]))?;
        b.truncate(n);
        return Ok((b, None));
    }
    let (path, len) = o.chain.get(idx).ok_or_else(|| format!("chaîne keybag : trame #{idx} absente"))?;
    let y = chain_session_y(o)?;
    let mut b = read_capture_frame(path, *len)?;
    let seen = proto_kb::rebuild_kbc_frame(idx, &mut b, &keybag_fields(ts_us(o)?, o.uniqueid, identity_uid(o), o.cdhash), y)
        .map_err(|e| format!("chaîne keybag #{idx} ({}) reconstruction d'en-tête : {e}", proto_kb::KBC_NAMES[idx]))?;
    proto_kb::check_kbc_frame(idx, &b, identity_uid(o), Some(y), None)
        .map_err(|e| format!("chaîne keybag #{idx} ({}) refusée par la porte (offline) : {e}", proto_kb::KBC_NAMES[idx]))?;
    Ok((b, seen))
}

/// J21: the 16-byte credential/token (AP-chosen) presented in verify_secret. `--token HEX` overrides the flagged default.
fn enroll_token(o: &Opts) -> [u8; proto_kb::VS_CRED_LEN] {
    o.token.unwrap_or(DEFAULT_TOKEN)
}
/// J21 phase 1: verify_secret(0x21) on OUR keybag — secret 6 o = S (same as change_secret posted), credential 16 o = our
/// token. handle_y = the unlock handle (neg_uid), neg_uid = keybag handle. `source: kext` §7.3 (wire layout VU).
fn build_verify_secret(o: &Opts) -> Result<Vec<u8>, String> {
    let s = unlock_secret_bytes(o);
    let token = enroll_token(o);
    let b = proto_kb::encode_verify_secret(
        &keybag_fields(ts_us(o)?, o.uniqueid, identity_uid(o), o.cdhash),
        unlock_handle(o),
        proto_kb::neg_uid(identity_uid(o)),
        &s,
        &token,
    )
    .map_err(|e| format!("verify_secret : {e}"))?;
    Ok(b.to_vec())
}
/// J24: the 32-byte bio material sealed by kc_wrap. ARBITRARY CONSTANT (flagged example, NOT a real template, NO finger):
/// J24 probes whether a keyclass-7 wrap is ACCEPTED on a passcode-less keybag, not whether a template is valid.
const DEFAULT_BIO: [u8; proto_kb::KCW_BIO_LEN] = [0x5A; proto_kb::KCW_BIO_LEN];
/// J24: the 32-byte bio material presented in kc_wrap. `--bio HEX` (64 hex) overrides the flagged constant default.
fn enroll_bio(o: &Opts) -> [u8; proto_kb::KCW_BIO_LEN] {
    o.bio.unwrap_or(DEFAULT_BIO)
}
/// J24: kc_wrap(0x08) keyclass 7 on OUR keybag — 32 o bio = constant (acceptance probe). handle_y = unlock handle
/// (neg_uid), neg_uid = keybag handle. `source: kext` §10.2/§10.6 (wire layout VU for +0x58..0x6c; 0x54/len DÉDUIT).
fn build_kc_wrap(o: &Opts) -> Result<Vec<u8>, String> {
    let bio = enroll_bio(o);
    let b = proto_kb::encode_kc_wrap(
        &keybag_fields(ts_us(o)?, o.uniqueid, identity_uid(o), o.cdhash),
        unlock_handle(o),
        proto_kb::neg_uid(identity_uid(o)),
        &bio,
    )
    .map_err(|e| format!("kc_wrap : {e}"))?;
    Ok(b.to_vec())
}
/// J19-A2: change_secret(S). blob#1 old secret EMPTY, blob#2 = S, blob#3/#4 EMPTY (role INCONNU). Variable length.
/// NB: 0x07 is NEVER captured on the wire (macOS used FileVault 0x41), so its exact layout is INTERPRÉTÉ (A2 = secondary,
/// only if A1 shows a secret is required).
fn build_change_secret(o: &Opts) -> Result<Vec<u8>, String> {
    let s = unlock_secret_bytes(o);
    let blobs = proto_kb::ChangeSecretBlobs { old_secret: &[], new_secret: &s, aux3: &[], aux4: &[] };
    let (b, n) = proto_kb::encode_change_secret(&keybag_fields(ts_us(o)?, o.uniqueid, identity_uid(o), o.cdhash), unlock_handle(o), &blobs)
        .map_err(|e| format!("change_secret : {e}"))?;
    Ok(b[..n].to_vec())
}
/// J19: change_lock_state(target 0 = UNLOCK) — byte-exact replay of the captured macOS unlock (VU 001769). The body
/// carries the account SHORT NAME (NOT a credential): handle_y u64 @0x58 (= identity session, overridable --unlock-handle),
/// neg_uid u32 @0x60 (keybag handle), target 0 @0x64, {len, short name} @0x68. Same body for A1 and A2 (A2 only posts a
/// secret via change_secret BEFORE this). NO credential is ever presented here — whether the SEP unlocks without a prior
/// FileVault fv_unwrap_vek is exactly what A1 tests.
fn build_change_lock_state(o: &Opts) -> Result<Vec<u8>, String> {
    let account = identity_account(o)?;
    let b = proto_kb::encode_change_lock_state(
        &keybag_fields(ts_us(o)?, o.uniqueid, identity_uid(o), o.cdhash),
        o.unlock_handle.unwrap_or_else(|| identity_handle_y(o)),
        proto_kb::neg_uid(identity_uid(o)),
        &account,
    )
    .map_err(|e| format!("change_lock_state : {e}"))?;
    Ok(b.to_vec())
}

fn log(s: &str) {
    for l in s.lines() {
        eprintln!("sks_setenv: {l}");
    }
}

fn save(dir: &Option<PathBuf>, name: &str, b: &[u8]) {
    // J42 : plus aucune requête EP 0x12 sur disque (J41 y avait laissé le passcode de test en clair). Seuls les
    // enregistrements de verdict (réponses caviardées par le noyau) sont encore écrits.
    if name.ends_with("_request.bin") {
        return;
    }
    if let Some(d) = dir {
        let p = d.join(name);
        match fs::write(&p, b) {
            Ok(()) => log(&format!("écrit {}", p.display())),
            Err(e) => log(&format!("écriture de {} impossible : {e}", p.display())),
        }
    }
}

/// Writes one request, retrying while the kernel answers EAGAIN (not yet the right phase), rebuilding it (fresh
/// timestamp) each try. `Ok(true)` = accepted; `Ok(false)` = EALREADY (kernel no longer expects it).
fn write_request(
    f: &mut std::fs::File,
    build: &mut dyn FnMut() -> Result<Vec<u8>, String>,
    deadline: Instant,
    label: &str,
) -> Result<bool, String> {
    let mut tries = 0u32;
    loop {
        let req = build()?;
        match f.write(&req) {
            Ok(n) if n == req.len() => {
                log(&format!("{label} accepté par le noyau après {tries} essai(s) EAGAIN"));
                return Ok(true);
            }
            Ok(n) => return Err(format!("{label} : écriture partielle ({n} o) : refus")),
            Err(e) if e.raw_os_error() == Some(EAGAIN) => {
                tries += 1;
                if Instant::now() >= deadline {
                    return Err(format!("le noyau n'a pas demandé {label} à temps : rien écrit"));
                }
                sleep(Duration::from_millis(20));
            }
            Err(e) if e.raw_os_error() == Some(EALREADY) => {
                log(&format!("le noyau n'attend plus {label} (déjà fait, délai dépassé, EP non ouverts, ou getcap non RÉPONDU)"));
                return Ok(false);
            }
            Err(e) => return Err(format!("{label} refusé par le noyau : {e} (rien envoyé ; voir dmesg)")),
        }
    }
}

/// J42 : `--passcode-stdin` (seulement avec --enroll-gate-j38 ou --native-chain), `--keybag-out` (seulement avec
/// --enroll-gate-j38 et --passcode-stdin), `--native-chain FILE` (exige --passcode-stdin ; blob relu ici, contrôlé à la construction).
fn load_j42_inputs(cmd: &str, o: &mut Opts) -> Result<(), String> {
    if o.passcode_stdin && cmd != "run" && cmd != "check-chain" {
        return Err("--passcode-stdin n'est admis qu'avec run ou check-chain".into());
    }
    if o.passcode_stdin && !(o.j38 || o.native_keybag.is_some()) {
        return Err("--passcode-stdin n'est admis qu'avec --enroll-gate-j38 ou --native-chain".into());
    }
    if o.keybag_out.is_some() && !o.j38 {
        return Err("--keybag-out n'est admis qu'avec --enroll-gate-j38 (J42a, allow_sks=33)".into());
    }
    if o.keybag_out.is_some() && !o.passcode_stdin {
        return Err("--keybag-out exige --passcode-stdin : aucun passcode par défaut".into());
    }
    if o.native_keybag.is_some() && (!o.passcode_stdin || !o.chain.is_empty() || o.mediakey_file.is_some()) {
        return Err("--native-chain exige --passcode-stdin et exclut --chain-frame / --mediakey-file".into());
    }
    if o.passcode_stdin {
        o.passcode = Some(sks_setenv::read_passcode(std::io::stdin())?);
    }
    if let Some(p) = &o.native_keybag {
        let b = fs::read(p).map_err(|e| format!("{} : {e}", p.display()))?;
        if b.len() < 8 || b.len() > proto_kb::NATIVE_KEYBAG_MAX || b[..4] != proto_kb::KBC_KEYBAG_MAGIC {
            return Err(format!("{} : pas un blob keybag ({} o)", p.display(), b.len()));
        }
        o.native_blob = Some(b);
    }
    Ok(())
}

/// `run`: returns the exit code.
fn run(o: &Opts) -> Result<i32, String> {
    let n_other = [o.keybag, o.nulldkey, o.mskb, o.loadkeybag, o.sweep, o.identity, o.unlock, o.unlock_secret, o.acm_context, o.enroll, o.enroll_nocs, o.enroll_kcwrap, o.enroll_roundtrip, o.enroll_probe, o.enroll_setpass, o.enroll_import, o.passcode_probe, o.enroll_gate].iter().filter(|x| **x).count();
    let n_modes = n_other + usize::from(o.mediakey_file.is_some());
    // allow_sks=23..25 : media-key (avec ou sans le 0x32) et/ou chaîne keybag → même disposition des enregistrements.
    let mk_level = o.mediakey_file.is_some() || chain_on(o);
    if n_modes > 1 {
        return Err("--keybag, --nulldkey, --mskb, --loadkeybag, --sweep, --identity, --unlock, --unlock-secret, --acm-context, --enroll, --enroll-nocs, --enroll-kcwrap, --enroll-roundtrip, --enroll-probe, --enroll-setpass, --enroll-import et --mediakey-file sont exclusifs".into());
    }
    // J35 (--passcode-probe): the test passcode is FIXED (kernel pin) — no value may be overridden.
    if (o.passcode_probe || o.enroll_gate) && (o.account.is_some() || o.secret.is_some() || o.token.is_some() || o.unlock_handle.is_some() || o.old_secret.is_some()) {
        return Err("--passcode-probe : --account/--secret/--token/--unlock-handle/--old-secret interdits (le secret est le passcode de test ou --passcode-stdin, jamais un vrai mot de passe)".into());
    }
    // J21 (--enroll) / J22 (--enroll-nocs) / J27 (--enroll-setpass) present a FIXED 6-byte secret in verify_secret, so a supplied --secret must be exactly 6 bytes.
    if o.enroll || o.enroll_nocs || o.enroll_setpass {
        if let Some(s) = &o.secret {
            if s.len() != proto_kb::VS_SECRET_LEN {
                return Err(format!("--enroll/--enroll-nocs/--enroll-setpass : --secret doit faire {} octets (verify_secret), pas {}", proto_kb::VS_SECRET_LEN, s.len()));
            }
        }
    }
    // J19 (--unlock A1, --unlock-secret A2), J20-A (--acm-context), J21 (--enroll) and J22 (--enroll-nocs) all run the
    // SAME identity chain as --identity first; then add change_lock_state (A1) / change_secret+A1 (A2) / A2+scrd (J20-A) /
    // A2+verify_secret (J21) / A1+verify_secret (J22, NO change_secret).
    let do_identity = o.identity || o.unlock || o.unlock_secret || o.acm_context || o.enroll || o.enroll_nocs || o.enroll_kcwrap || o.enroll_roundtrip || o.enroll_probe || o.passcode_probe || o.enroll_gate;
    // Fail fast: the required userland values must all be present BEFORE touching the device.
    if o.keybag {
        keybag_userland(o)?;
    }
    if do_identity {
        let a = identity_account(o)?;
        if a.len() < proto_kb::CKB_ACCOUNT_MIN || a.len() > proto_kb::CKB_ACCOUNT_MAX {
            return Err(format!("--account doit faire 5..=8 octets (reçu {}) : {USERLAND_HINT}", a.len()));
        }
        // Build the J19 bodies once offline so a bad --secret/--credential fails before touching the device.
        if o.unlock_secret {
            build_change_secret(o)?;
        }
        if o.unlock || o.unlock_secret || o.acm_context || o.passcode_probe || o.enroll_gate {
            build_change_lock_state(o)?;
        }
        if o.passcode_probe {
            build_verify_secret_j35(o)?;
        }
        if o.enroll_gate {
            build_verify_secret_j36(o)?;
        }
        if o.j37 {
            build_verify_secret_j35(o)?;
        }
    }
    // J27 (--enroll-setpass): minimal set-pass chain (create_keybag type=0 → change_secret → verify_secret). NOT part of
    // do_identity (it writes NO copy_keybag / make_system_keybag). Validate the account and build the bodies offline.
    if o.enroll_setpass {
        let a = identity_account(o)?;
        if a.len() < proto_kb::CKB_ACCOUNT_MIN || a.len() > proto_kb::CKB_ACCOUNT_MAX {
            return Err(format!("--account doit faire 5..=8 octets (reçu {}) : {USERLAND_HINT}", a.len()));
        }
        build_createkeybag_identity(o)?;
        build_change_secret_setpass(o)?;
        build_verify_secret_setpass(o)?;
    }
    // J29 (--enroll-import): validate/build the replay bodies offline (reads the capture files, rebuilds the header) so a
    // missing/short capture fails BEFORE touching the device. NOT part of do_identity (no create/copy/make_system).
    if o.enroll_import {
        build_loadkeybag_import(o)?;
        build_fv_unwrap(o)?;
    }
    // allow_sks=23 (--mediakey-file): validate/build the unwrap_media_key body offline (reads the reconstructed file,
    // rebuilds the header) so a missing/short/malformed body fails BEFORE touching the device.
    if o.mediakey_file.is_some() {
        build_media_unwrap(o)?;
    }
    // mk25 (--chain-frame ×5): validate the 5 replay bodies offline (capture files, rebuilt header, kernel gate) so a
    // missing/short/foreign body fails BEFORE touching the device.
    if chain_on(o) {
        // mk29 : la chaîne peut venir SANS --mediakey-file (0x32 retiré, noyau bit2_steps=2), mais jamais avec un autre mode.
        if n_other != 0 {
            return Err("--chain-frame n'est admis que seul (mk29, sans 0x32) ou avec --mediakey-file (niveau allow_sks=25)".into());
        }
        if o.mediakey_file.is_none() {
            log("chaîne keybag SANS unwrap_media_key (0x32 retiré, mk29) : getcap, set_env, puis les 5 trames après le 0x71");
        }
        if o.native_blob.is_none() && o.chain.len() != proto_kb::KBC_STEPS {
            return Err(format!("--chain-frame : {} trame(s), {} attendues dans l'ordre 0x03 0x0d 0x05 0x04 0x18", o.chain.len(), proto_kb::KBC_STEPS));
        }
        for idx in 0..proto_kb::KBC_STEPS {
            build_chain_frame(o, idx)?;
        }
    }
    if o.loadkeybag && o.uuid.is_none() {
        return Err(format!("--uuid manquant (load_keybag) : {USERLAND_HINT}"));
    }
    let t0 = Instant::now();
    let deadline = t0 + Duration::from_secs(o.wait_s);
    while !o.dev.exists() {
        if Instant::now() >= deadline {
            return Err(format!("{} absent après {} s (sep_native allow_sks=3 chargé ?) : rien écrit", o.dev.display(), o.wait_s));
        }
        sleep(Duration::from_millis(50));
    }
    let (cpx, cpx_src) = resolve_cpx(o);
    log(&format!("cpx-encryption-mode = {cpx} ({cpx_src})"));
    let mut f = OpenOptions::new().read(true).write(true).open(&o.dev).map_err(|e| format!("ouverture de {} : {e}", o.dev.display()))?;
    log(&format!("{} ouvert", o.dev.display()));

    // 1) get_capabilities.
    let accepted = write_request(&mut f, &mut || build_getcap(o).map(|b| b.to_vec()), deadline, "get_capabilities")?;
    if accepted {
        let gc = build_getcap(o)?; // for the record saved to disk (fresh ts, same shape)
        save(&o.out_dir, "sks_getcap_request.bin", &gc);
    }
    // 2) set_env (the kernel accepts it only once it has the getcap reply, i.e. v2 negotiated).
    let mut se_accepted = false;
    if accepted {
        se_accepted = write_request(&mut f, &mut || build_setenv(o, cpx).map(|b| b.to_vec()), deadline, "set_env")?;
        if se_accepted {
            let se = build_setenv(o, cpx)?;
            log(&describe_setenv(&se)?);
            save(&o.out_dir, "sks_setenv_request.bin", &se);
        }
    }
    // 2bis) SWEEP create_keybag (--sweep, allow_sks=8): once set_env was ACCEPTÉ, SKIPPING perform_operation,
    //       null_d_key AND load_keybag. Writes create_keybag records ONE BY ONE (candidate ACCOUNT short names from the
    //       sweep list), reading ONE outcome per write (lockstep), and STOPS at the first PARAM 0 (success) or when the
    //       list is exhausted / the kernel no longer expects a record. create_keybag carries no secret.
    if o.sweep {
        if !se_accepted {
            return Err("set_env non ACCEPTÉ : balayage create_keybag impossible (rien envoyé)".into());
        }
        let handle_ys = sweep_handle_ys();
        let aname = String::from_utf8_lossy(SWEEP_ACCOUNT);
        log(&format!(
            "balayage create_keybag : compte « {aname} » fixe, {} valeur(s) de handle_y à essayer {{0, 1, -1}}, STOP au 1er PARAM 0",
            handle_ys.len()
        ));
        for (i, &handle_y) in handle_ys.iter().enumerate() {
            let n = i + 1;
            let label = format!("create_keybag balayage n°{n} (account=\"{aname}\" handle_y={handle_y:#018x})");
            let accepted = write_request(&mut f, &mut || build_createkeybag_sweep(o, handle_y).map(|b| b.to_vec()), deadline, &label)?;
            if !accepted {
                log("le noyau n'attend plus de create_keybag (balayage terminé côté noyau : succès antérieur ou liste close) : arrêt");
                return Ok(1);
            }
            save(&o.out_dir, &format!("sks_sweep_{n:02}_hy{handle_y:016x}_request.bin"), &build_createkeybag_sweep(o, handle_y)?);
            // Read ONE per-iteration outcome record (blocks until the kernel got the paired reply / silence).
            let mut rec = vec![0u8; sks_ipc::OUT_SIZE];
            let nr = f.read(&mut rec).map_err(|e| format!("lecture du verdict balayage n°{n} : {e}"))?;
            if nr == 0 {
                log("balayage terminé côté noyau (lecture vide) : arrêt");
                return Ok(1);
            }
            if nr < sks_ipc::OUT_SIZE {
                return Err(format!("verdict balayage n°{n} trop court ({nr} o < {} o) : /dev/sep_sks pas en mode allow_sks=8", sks_ipc::OUT_SIZE));
            }
            save(&o.out_dir, &format!("sks_sweep_{n:02}_hy{handle_y:016x}_outcome.bin"), &rec);
            // Verdict ty-agnostique : le compteur de transaction incrémente par create (3, 4, 5, …), et le noyau a déjà
            // apparié la réponse sur ce compteur ; côté outil on ne vérifie pas le TYPE exact.
            let (v, raw, _snap) = createkeybag_sweep_verdict(&rec)?;
            print!("{}", describe_sweep_line(n, handle_y, &v, raw));
            if let sks_setenv::CreatekeybagVerdict::Handle(h) = v {
                log(&format!("BALAYAGE SUCCÈS : account=\"{aname}\" handle_y={handle_y:#018x} → handle={h:#010x} (STOP, aucun make_system, 1 keybag)"));
                return Ok(0);
            }
        }
        log("balayage terminé : tous les handle_y ont échoué (aucun PARAM 0) ; le noyau passe au 0x73 (aucun keybag créé)");
        return Ok(1);
    }
    // 3) null_d_key (--nulldkey, allow_sks=4): the kernel accepts it only once set_env was ACCEPTÉ; the two
    //    perform_operation (txn3/txn5) are SKIPPED.
    if o.nulldkey && se_accepted {
        let nd_accepted = write_request(&mut f, &mut || build_nulldkey(o).map(|b| b.to_vec()), deadline, "null_d_key")?;
        if nd_accepted {
            let nd = build_nulldkey(o)?;
            log(&describe_nulldkey(&nd)?);
            save(&o.out_dir, "sks_nulldkey_request.bin", &nd);
        }
    }
    // 3bis) keybag (--keybag, allow_sks=5): create_keybag then make_system_keybag, once set_env was ACCEPTÉ. The kernel
    //       reads the handle create_keybag returns and plugs it into make_system_keybag (+0x60) itself, so the tool
    //       builds make_system_keybag with a placeholder (0) there.
    if o.keybag && se_accepted {
        let ckb_accepted = write_request(&mut f, &mut || build_createkeybag(o).map(|b| b.to_vec()), deadline, "create_keybag")?;
        if ckb_accepted {
            let ckb = build_createkeybag(o)?;
            log(&describe_createkeybag(&ckb)?);
            save(&o.out_dir, "sks_createkeybag_request.bin", &ckb);
        }
        let mskb_accepted = write_request(&mut f, &mut || build_mskb(o).map(|b| b.to_vec()), deadline, "make_system_keybag")?;
        if mskb_accepted {
            let mskb = build_mskb(o)?;
            log(&describe_mskb(&mskb)?);
            save(&o.out_dir, "sks_mskb_request.bin", &mskb);
        }
    }
    // 3ter) make_system_keybag STANDALONE (--mskb, allow_sks=6): once set_env was ACCEPTÉ, SKIPPING create_keybag. The
    //       loaded_handle (0x60) is a USERLAND value (--mskb-handle, default 0) sent as is; the kernel does NOT finalize.
    if o.mskb && se_accepted {
        let mskb_accepted = write_request(&mut f, &mut || build_mskb_standalone(o).map(|b| b.to_vec()), deadline, "make_system_keybag (standalone)")?;
        if mskb_accepted {
            let mskb = build_mskb_standalone(o)?;
            log(&describe_mskb_standalone(&mskb)?);
            save(&o.out_dir, "sks_mskb_standalone_request.bin", &mskb);
        }
    }
    // 3quater) load_keybag (--loadkeybag, allow_sks=7): once set_env was ACCEPTÉ, SKIPPING create_keybag. The kernel
    //          reads the handle load_keybag returns and plugs it into the CHAINED make_system_keybag (+0x60) itself, so
    //          the tool builds make_system_keybag with a placeholder (0) there.
    if o.loadkeybag && se_accepted {
        let lkb_accepted = write_request(&mut f, &mut || build_loadkeybag(o).map(|b| b.to_vec()), deadline, "load_keybag")?;
        if lkb_accepted {
            let lkb = build_loadkeybag(o)?;
            log(&describe_loadkeybag(&lkb)?);
            save(&o.out_dir, "sks_loadkeybag_request.bin", &lkb);
        }
        let mskb_accepted = write_request(&mut f, &mut || build_mskb_for_loadkeybag(o).map(|b| b.to_vec()), deadline, "make_system_keybag")?;
        if mskb_accepted {
            let mskb = build_mskb_for_loadkeybag(o)?;
            log(&describe_mskb(&mskb)?);
            save(&o.out_dir, "sks_mskb_request.bin", &mskb);
        }
    }

    // 3quinquies) identity chain (--identity, allow_sks=9): once set_env was ACCEPTÉ, create_keybag → copy_keybag →
    //       make_system_keybag, one write per op in lockstep. The kernel reads the handle create_keybag returns and plugs
    //       it into BOTH copy_keybag and make_system_keybag (+0x60) itself, so the tool builds them with a placeholder 0.
    if do_identity && se_accepted {
        // Avec un passcode (J35 à J42a), l'account du create_keybag EST le passcode : jamais journalisé.
        let aname = if o.passcode_probe || o.enroll_gate { "(passcode, NON journalisé)".into() } else { format!("« {} »", String::from_utf8_lossy(&identity_account(o)?)) };
        log(&format!(
            "voie identité : account {aname}, uid {}, handle_y {:#x} (défauts J15 ; create → copy → make_system)",
            identity_uid(o), identity_handle_y(o)
        ));
        let ckb_accepted = write_request(&mut f, &mut || build_createkeybag_identity(o).map(|b| b.to_vec()), deadline, "create_keybag")?;
        if ckb_accepted {
            let ckb = build_createkeybag_identity(o)?;
            if o.passcode_probe || o.enroll_gate {
                // blob1 = le passcode : ni description ni vidage (J42, fuite J41).
                log(&format!("create_keybag : {:#x} o écrits (blob1 = passcode, NON journalisé)", ckb.len()));
            } else {
                log(&describe_createkeybag(&ckb)?);
            }
            save(&o.out_dir, "sks_identity_createkeybag_request.bin", &ckb);
        }
        let copy_accepted = write_request(&mut f, &mut || build_copykeybag_identity(o).map(|b| b.to_vec()), deadline, "copy_keybag")?;
        if copy_accepted {
            let copy = build_copykeybag_identity(o)?;
            log(&describe_copykeybag(&copy)?);
            save(&o.out_dir, "sks_identity_copykeybag_request.bin", &copy);
        }
        let mskb_accepted = write_request(&mut f, &mut || build_mskb_identity(o).map(|b| b.to_vec()), deadline, "make_system_keybag")?;
        if mskb_accepted {
            let mskb = build_mskb_identity(o)?;
            log(&describe_mskb(&mskb)?);
            save(&o.out_dir, "sks_identity_mskb_request.bin", &mskb);
        }
    }

    // 3quinquies-bis) J27 (--enroll-setpass, allow_sks=18): the MINIMAL set-pass chain (sks_keybag_unlock.md §13.7).
    //       Once set_env was ACCEPTÉ: create_keybag(type=0) → change_secret(OUR 6-byte clear secret) → verify_secret
    //       (same secret + 16-byte probe credential). NO copy_keybag, NO make_system_keybag, NO change_lock_state, NO
    //       sensor/0x08. The kernel plugs the handle create_keybag returned into change_secret and verify_secret and
    //       re-digests, so the tool builds them with a PLACEHOLDER handle 0. verify_secret is written unconditionally; if
    //       change_secret was refused (−13) the kernel skips it and answers EALREADY (Ok(false)) — a coherent stop.
    if o.enroll_setpass && se_accepted {
        let aname = String::from_utf8_lossy(&identity_account(o)?).into_owned();
        log(&format!(
            "J27 set-pass : account « {aname} », uid {} ; create_keybag(type=0) → change_secret(secret clair 6 o) → verify_secret(secret 6 o + credential 16 o), sur le handle de create (branché par le noyau)",
            identity_uid(o)
        ));
        let ckb_accepted = write_request(&mut f, &mut || build_createkeybag_identity(o).map(|b| b.to_vec()), deadline, "create_keybag")?;
        if ckb_accepted {
            let ckb = build_createkeybag_identity(o)?;
            log(&describe_createkeybag(&ckb)?);
            save(&o.out_dir, "sks_setpass_createkeybag_request.bin", &ckb);
        }
        let cs_accepted = write_request(&mut f, &mut || build_change_secret_setpass(o), deadline, "change_secret")?;
        if cs_accepted {
            let cs = build_change_secret_setpass(o)?;
            log(&describe_change_secret(&cs)?);
            save(&o.out_dir, "sks_setpass_change_secret_request.bin", &cs);
        }
        // verify_secret: written unconditionally. Ok(false) (EALREADY) means change_secret was refused and the kernel
        // already closed the chain — NOT an error (the −13 verdict is read from the combined record below).
        let vs_accepted = write_request(&mut f, &mut || build_verify_secret_setpass(o), deadline, "verify_secret")?;
        if vs_accepted {
            let vs = build_verify_secret_setpass(o)?;
            log(&format!("verify_secret : secret {} o, credential 16 o {:02x}{:02x}..{:02x}{:02x} (0x8c o)", unlock_secret_bytes(o).len(), enroll_token(o)[0], enroll_token(o)[1], enroll_token(o)[14], enroll_token(o)[15]));
            save(&o.out_dir, "sks_setpass_verify_secret_request.bin", &vs);
        } else {
            log("verify_secret non attendu par le noyau (change_secret refusé −13 ?) : arrêt propre, le verdict change_secret est lu ci-dessous");
        }
    }

    // 3quinquies-ter) J29 (--enroll-import, allow_sks=19): the native import of the real macOS keybag/escrow. Once set_env
    //       was ACCEPTÉ: load_keybag(REPLAY 0x678) → fv_unwrap_vek(REPLAY ~0x1c0). NO create/copy/make_system/change_lock,
    //       NO sensor/0x08/0x03. The kernel plugs the handle load_keybag returned into fv_unwrap and re-digests, so the
    //       fv_unwrap body carries a placeholder handle 0. fv_unwrap is written unconditionally; if load_keybag was refused
    //       the kernel answers EALREADY (Ok(false)) — a coherent stop (the verdict is read from the record below).
    if o.enroll_import && se_accepted {
        log(&format!(
            "J29 import : uid {}, handle d'import {:#018x} ; load_keybag(REPLAY {:#x} o, {}) → fv_unwrap_vek(REPLAY {:#x} o, {}) — escrow macOS rejoué verbatim, en-tête reconstruit, handle branché par le noyau",
            identity_uid(o), o.handle_y, o.lkb_len,
            o.lkb_file.as_ref().map(|p| p.display().to_string()).unwrap_or_default(),
            o.fv_len, o.fv_file.as_ref().map(|p| p.display().to_string()).unwrap_or_default()
        ));
        let lkb_accepted = write_request(&mut f, &mut || build_loadkeybag_import(o), deadline, "load_keybag (import)")?;
        if lkb_accepted {
            save(&o.out_dir, "sks_import_loadkeybag_request.bin", &build_loadkeybag_import(o)?);
        }
        let fv_accepted = write_request(&mut f, &mut || build_fv_unwrap(o), deadline, "fv_unwrap_vek")?;
        if fv_accepted {
            save(&o.out_dir, "sks_import_fv_unwrap_request.bin", &build_fv_unwrap(o)?);
        } else {
            log("fv_unwrap_vek non attendu par le noyau (load_keybag refusé ?) : arrêt propre, les verdicts sont lus ci-dessous");
        }
    }

    // 3quinquies-quater) allow_sks=23 (--mediakey-file): native bit2 probe. Once set_env was ACCEPTÉ, ONE unwrap_media_key
    //       (REPLAY 0x94: gabarit 000431 + the disk media-key 40 o @0x64). NO create/copy/make_system/change_lock, NO
    //       sensor/0x08/0x03, NO catacomb, NO match, NO finger — the probe only OBSERVES bit2 (lockState uid 501 on EP
    //       0x08: T0 after the sensor init, T1 after this write). save_ack=0 → Halt on any SAVE.
    if o.mediakey_file.is_some() && se_accepted {
        log(&format!(
            "media-key : uid {}, u64 @0x58 = {:#018x} (constante §G) ; unwrap_media_key(REPLAY {:#x} o, {}) — media-key enveloppée rejouée verbatim, en-tête reconstruit",
            identity_uid(o), proto_kb::MK_HANDLE_Y, proto_kb::MK_LEN,
            o.mediakey_file.as_ref().map(|p| p.display().to_string()).unwrap_or_default()
        ));
        let mk_accepted = write_request(&mut f, &mut || build_media_unwrap(o), deadline, "unwrap_media_key")?;
        if mk_accepted {
            save(&o.out_dir, "sks_unwrap_media_key_request.bin", &build_media_unwrap(o)?);
        }
    }

    // 3quinquies-quinquies) mk25 (--chain-frame ×5, allow_sks=25 match_variant bit4): the macOS login keybag chain,
    //       replayed AFTER the 0x71 (the kernel only asks for the frames then, one at a time, and stops at the first
    //       PARAM != 0). Requests are neither saved nor printed (keybag blob / account name): length + sha8 only.
    if chain_on(o) && se_accepted {
        log(&format!(
            "chaîne keybag : uid {}, u64 @0x58 = {:#018x} ({}) ; 5 trames rejouées (en-tête reconstruit, corps verbatim, handle @0x60 des 0x0d/0x05 branché par le noyau)",
            identity_uid(o), chain_session_y(o)?,
            if o.chain_y.is_some() { "--chain-y" } else { "valeur macOS de la capture" }
        ));
        for idx in 0..proto_kb::KBC_STEPS {
            let label = format!("chaîne keybag #{idx} {} ({:#04x})", proto_kb::KBC_NAMES[idx], proto_kb::KBC_OPS[idx]);
            let accepted = write_request(&mut f, &mut || build_chain_frame(o, idx).map(|x| x.0), deadline, &label)?;
            if !accepted {
                log(&format!("{label} : non attendue par le noyau (chaîne arrêtée avant, fail-closed) — verdicts lus ci-dessous"));
                break;
            }
            let (b, seen) = build_chain_frame(o, idx)?;
            if o.native_blob.is_some() {
                // J42b : ni corps ni condensé (le 0x18 porte le passcode : un sha d'un secret court se force).
                log(&format!("{label} : {:#x} o écrits (chaîne native, corps NON journalisé)", b.len()));
                continue;
            }
            log(&format!(
                "{label} : {:#x} o écrits (corps NON affiché, sha256[0..8] du corps @0x60.. {}){}",
                b.len(),
                sks_setenv::hex(&sep_proto::hash::sha256(&b[0x60..])[..8]),
                seen.map(|h| format!(" ; handle macOS @0x60 = {h:#x} remplacé par le placeholder 0")).unwrap_or_default()
            ));
        }
    }

    // 3sexies) J19 native unlock (--unlock A1, --unlock-secret A2): after the identity chain (only if make_system was
    //       marqué system, which the kernel enforces). A2 first posts a secret S (change_secret), then both A1/A2 emit a
    //       change_lock_state(target 0 = UNLOCK). Variable-length bodies written on the same /dev/sep_sks, lockstep.
    if (o.unlock || o.unlock_secret || o.acm_context || o.enroll || o.enroll_nocs || o.enroll_kcwrap || o.enroll_roundtrip || o.enroll_probe || o.passcode_probe || o.enroll_gate) && se_accepted {
        log(&format!(
            "déverrouillage natif : keybag neg_uid {:#010x}, handle_y {:#018x}{}",
            proto_kb::neg_uid(identity_uid(o)),
            o.unlock_handle.unwrap_or_else(|| identity_handle_y(o)),
            if o.enroll_gate { " ; J36 : create_keybag(blob1 = passcode) + A1 unlock (même passcode) PUIS verify_secret 0x8c (même passcode + credential de test J36 = celui du 0x03 de sbiod)".into() } else if o.passcode_probe { " ; J35 : create_keybag(blob1 = passcode de test) + A1 unlock (même 6 o) PUIS verify_secret 0x7c (même 6 o, SANS credential)".into() } else if o.enroll { format!(" ; J21 phase 1 : change_secret S {} o PUIS unlock PUIS verify_secret(token 16 o)", unlock_secret_bytes(o).len()) } else if o.enroll_nocs { " ; J22 : A1 unlock (SANS change_secret) PUIS verify_secret(token 16 o)".into() } else if o.enroll_kcwrap { " ; J24 : A1 unlock (SANS change_secret) PUIS kc_wrap(keyclass 7, bio 32 o constante)".into() } else if o.enroll_roundtrip { " ; J25 : A1 unlock (SANS change_secret) PUIS kc_wrap(keyclass 7, bio 32 o) PUIS kc_unwrap chaîné par le noyau".into() } else if o.unlock_secret { format!(" ; A2 : change_secret S {} o (blob#2) AVANT l'unlock", unlock_secret_bytes(o).len()) } else if o.acm_context { " ; J20-A : A1 (short name, sans secret) PUIS scrd ContextCreate".into() } else if o.enroll_probe { " ; J26 : A1 unlock (short name, SANS secret) — le 0x03 FIDÈLE est émis par sbiod sur EP 0x08 (moitié capteur)".into() } else { " ; A1 : short name seul, sans secret (replay VU 001769)".into() }
        ));
        // A2 and J21 post a secret S first (change_secret), so verify_secret can later present it. J22 (--enroll-nocs)
        // DELIBERATELY does NOT — it is level 13 minus change_secret, so the kernel never expects one.
        if o.unlock_secret || o.enroll {
            let cs_accepted = write_request(&mut f, &mut || build_change_secret(o), deadline, "change_secret")?;
            if cs_accepted {
                let cs = build_change_secret(o)?;
                log(&describe_change_secret(&cs)?);
                save(&o.out_dir, "sks_change_secret_request.bin", &cs);
            }
        }
        let cls_accepted = write_request(&mut f, &mut || build_change_lock_state(o), deadline, "change_lock_state")?;
        if cls_accepted {
            let cls = build_change_lock_state(o)?;
            if o.passcode_probe || o.enroll_gate {
                log(&format!("change_lock_state : {:#x} o écrits (blob = passcode, NON journalisé)", cls.len()));
            } else {
                log(&describe_change_lock_state(&cls)?);
            }
            save(&o.out_dir, "sks_change_lock_state_request.bin", &cls);
        }
        // J21 phase 1 / J22: after the unlock, ONE verify_secret carrying OUR 16-byte token (the §18 probe).
        if o.enroll || o.enroll_nocs {
            let vs_accepted = write_request(&mut f, &mut || build_verify_secret(o), deadline, "verify_secret")?;
            if vs_accepted {
                let vs = build_verify_secret(o)?;
                log(&format!("verify_secret : secret {} o, token 16 o {:02x}{:02x}..{:02x}{:02x} (0x8c o)", unlock_secret_bytes(o).len(), enroll_token(o)[0], enroll_token(o)[1], enroll_token(o)[14], enroll_token(o)[15]));
                save(&o.out_dir, "sks_verify_secret_request.bin", &vs);
            }
        }
        // J35: after the A1 unlock, ONE verify_secret WITHOUT credential whose secret = the create blob1 (test passcode).
        if o.passcode_probe {
            let vs_accepted = write_request(&mut f, &mut || build_verify_secret_j35(o), deadline, "verify_secret (J35)")?;
            if vs_accepted {
                let vs = build_verify_secret_j35(o)?;
                log("verify_secret (J35) : 0x7c o, secret 6 o = passcode de test J35PRB (= blob1 du create_keybag), SANS credential");
                save(&o.out_dir, "sks_j35_verify_secret_request.bin", &vs);
            }
        }
        // J36: after the A1 unlock, ONE verify_secret 0x8c: test passcode + the J36 test credential (not saved to disk:
        // only its sha256/8 is logged, like every other EP 0x12 body of this chain).
        // J37 : d'abord le 0x7c (J35) ; le noyau ne demandera le 0x8c qu'après lui ET le scrd (EALREADY s'il s'arrête).
        if o.j37 {
            let vs1_accepted = write_request(&mut f, &mut || build_verify_secret_j35(o), deadline, "verify_secret 0x7c (J37, 1er temps)")?;
            if vs1_accepted {
                log("verify_secret 0x7c (J37, 1er temps) : secret = passcode (NON journalisé), SANS credential");
            }
        }
        if o.enroll_gate {
            let vs_accepted = write_request(&mut f, &mut || build_verify_secret_j36(o), deadline, if o.j37 { "verify_secret 0x8c (J37, 2e temps)" } else { "verify_secret (J36)" })?;
            if vs_accepted {
                let vs = build_verify_secret_j36(o)?;
                // J42 : pas de condensé du corps (il contient le passcode : un sha d'un secret de 6 o se force).
                log(&format!("verify_secret (J36) : {:#x} o, secret = passcode, credential 16 o = credential de test J36 (corps NON journalisé)", vs.len()));
            }
        }
        // J24/J25: after the A1 unlock (NO change_secret), ONE kc_wrap sealing 32 constant bytes in keyclass 7. For J25
        // (--enroll-roundtrip) the kc_unwrap that follows is CHAINED BY THE KERNEL (no userland write), so the tool only
        // emits the kc_wrap here, exactly like J24.
        if o.enroll_kcwrap || o.enroll_roundtrip {
            let kcw_accepted = write_request(&mut f, &mut || build_kc_wrap(o), deadline, "kc_wrap")?;
            if kcw_accepted {
                let kcw = build_kc_wrap(o)?;
                let bio = enroll_bio(o);
                log(&format!("kc_wrap : keyclass 7, matière bio 32 o constante {:02x}{:02x}..{:02x}{:02x} (0x90 o){}", bio[0], bio[1], bio[30], bio[31], if o.enroll_roundtrip { " ; kc_unwrap du blob 40 o rendu = CHAÎNÉ par le noyau (pas d'écriture userland)" } else { "" }));
                save(&o.out_dir, "sks_kc_wrap_request.bin", &kcw);
            }
        }
    }

    // 4) Read the combined outcome record. allow_sks=9 → 5 records (getcap, set_env, create_keybag, copy_keybag,
    //    make_system_keybag); allow_sks=5/7 → 4; allow_sks=4/6 → 3; allow_sks=3 → 2.
    // J19: --unlock (A1) → 6 records (identity 5 + change_lock_state) ; --unlock-secret (A2) → 7 (+ change_secret).
    // J20-A: --acm-context → 7 records (identity 5 + change_lock_state A1 + scrd ContextCreate).
    let records = if o.j38 {
        // J38 : les 9 de J37 + le résumé scrd J38.
        10
    } else if o.j37 {
        // J37 : identité 5 + change_lock_state + verify_secret 0x7c + scrd ContextCreate + verify_secret 0x8c.
        9
    } else if o.enroll || o.enroll_roundtrip {
        8
    } else if o.unlock_secret || o.acm_context || o.enroll_nocs || o.enroll_kcwrap || o.passcode_probe || o.enroll_gate {
        7
    } else if o.unlock || o.enroll_probe {
        6
    } else if o.identity || o.enroll_setpass {
        5
    } else if o.keybag || o.loadkeybag || o.enroll_import {
        // J29: getcap, set_env, load_keybag (import), fv_unwrap_vek = 4 records.
        4
    } else if chain_on(o) {
        // mk25 with the keybag chain: getcap, set_env, unwrap_media_key (NON ENVOYÉ en mk29) + 5 chain frames = 8 records.
        3 + proto_kb::KBC_STEPS
    } else if o.nulldkey || o.mskb || o.mediakey_file.is_some() {
        // allow_sks=23 (--mediakey-file): getcap, set_env, unwrap_media_key = 3 records.
        3
    } else {
        2
    };
    let need = sks_ipc::OUT_SIZE * records;
    // J42a : le noyau (allow_sks=33) ajoute après les 10 enregistrements u32 LE longueur + blob keybag de copy_keybag.
    let tail = if o.keybag_out.is_some() { 4 + proto_kb::NATIVE_KEYBAG_MAX } else { 0 };
    let mut rec = vec![0u8; need + tail];
    let n = f.read(&mut rec).map_err(|e| format!("lecture du verdict : {e}"))?;
    if let Some(p) = &o.keybag_out {
        let kb = (n >= need + 4)
            .then(|| u32::from_le_bytes([rec[need], rec[need + 1], rec[need + 2], rec[need + 3]]) as usize)
            .filter(|&k| k > 0 && n == need + 4 + k)
            .map(|k| &rec[need + 4..need + 4 + k]);
        match kb {
            Some(b) if b.len() >= 8 && b[..4] == proto_kb::KBC_KEYBAG_MAGIC => {
                sks_setenv::write_private(p, b).map_err(|e| format!("keybag {} : {e}", p.display()))?;
                log(&format!("J42a : blob keybag {:#x} o écrit dans {} (0600, fsync ; contenu NON journalisé)", b.len(), p.display()));
            }
            _ => return Err(format!("J42a : aucun blob keybag valide après les enregistrements ({n} o lus) : rien écrit dans {} (noyau pas en allow_sks=33 ?)", p.display())),
        }
    }
    let n = n.min(need);
    let rec = &mut rec[..need];
    let outname = if o.j38 {
        "sks_j38_outcome.bin"
    } else if o.j37 {
        "sks_j37_outcome.bin"
    } else if o.enroll_gate {
        "sks_j36_outcome.bin"
    } else if o.passcode_probe {
        "sks_j35_outcome.bin"
    } else if o.enroll_setpass {
        "sks_setpass_outcome.bin"
    } else if o.enroll_import {
        "sks_import_outcome.bin"
    } else if mk_level {
        "sks_unwrap_media_key_outcome.bin"
    } else if o.enroll || o.enroll_nocs {
        "sks_verify_secret_outcome.bin"
    } else if o.enroll_roundtrip {
        "sks_roundtrip_outcome.bin"
    } else if o.enroll_kcwrap {
        "sks_kc_wrap_outcome.bin"
    } else if o.acm_context {
        "sks_acm_context_outcome.bin"
    } else if o.unlock || o.unlock_secret || o.enroll_probe {
        "sks_unlock_outcome.bin"
    } else if o.identity {
        "sks_identity_outcome.bin"
    } else if o.keybag {
        "sks_keybag_outcome.bin"
    } else if o.loadkeybag {
        "sks_loadkeybag_outcome.bin"
    } else if o.nulldkey {
        "sks_nulldkey_outcome.bin"
    } else if o.mskb {
        "sks_mskb_standalone_outcome.bin"
    } else {
        "sks_setenv_outcome.bin"
    };
    // LIGNE ROUGE SECRET : l'enregistrement unwrap_media_key (3e) ne doit porter QUE le résumé caviardé (jamais les octets
    // de la réponse, qui contient la media-key en clair si PARAM 0). Assaini AVANT l'écriture disque et l'affichage.
    if mk_level && n >= sks_ipc::OUT_SIZE * 3 {
        sks_setenv::sanitize_media_record(&mut rec[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 3]);
    }
    // Idem pour TOUTE réponse EP 0x12 pouvant porter une clé : les 5 enregistrements de la chaîne keybag (mk25) et les
    // 2 de l'import (load_keybag / fv_unwrap_vek, niveaux 19/22). Un instantané non caviardé (ancien .ko) est mis à zéro.
    if chain_on(o) {
        for i in 3..3 + proto_kb::KBC_STEPS {
            if n >= sks_ipc::OUT_SIZE * (i + 1) {
                sks_setenv::sanitize_media_record(&mut rec[sks_ipc::OUT_SIZE * i..sks_ipc::OUT_SIZE * (i + 1)]);
            }
        }
    }
    // Import : le handle de chaînage d'un ancien .ko (instantané brut) est relevé AVANT l'assainissement, pour le
    // seul verdict affiché ; il n'est plus écrit sur disque.
    let mut legacy_import_handle: Option<u32> = None;
    if o.enroll_import {
        if n >= sks_ipc::OUT_SIZE * 3 {
            if let Ok((CreatekeybagVerdict::Handle(h), _, _)) = import_loadkeybag_verdict(&rec[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 3]) {
                legacy_import_handle = Some(h);
            }
        }
        for i in 2..4 {
            if n >= sks_ipc::OUT_SIZE * (i + 1) {
                sks_setenv::sanitize_media_record(&mut rec[sks_ipc::OUT_SIZE * i..sks_ipc::OUT_SIZE * (i + 1)]);
            }
        }
    }
    // J35 : les 5 enregistrements keybag (create, copy, make_system, change_lock_state, verify_secret) ne gardent QUE le
    // résumé caviardé du noyau (un instantané brut d'un mauvais .ko est mis à zéro) AVANT l'écriture disque.
    if o.passcode_probe || o.enroll_gate {
        for i in 2..records {
            if n >= sks_ipc::OUT_SIZE * (i + 1) {
                let r = &mut rec[sks_ipc::OUT_SIZE * i..sks_ipc::OUT_SIZE * (i + 1)];
                // J38/J39 : le 10e enregistrement est le résumé scrd (pas une réponse EP 0x12) : réencodé, pas effacé.
                if o.j38 && i == 9 {
                    sks_setenv::sanitize_j38_summary_record(r);
                } else {
                    sks_setenv::sanitize_media_record(r);
                }
            }
        }
    }
    save(&o.out_dir, outname, &rec[..n]);
    if n < need {
        let mode = if o.j38 { 29 } else if o.j37 { 28 } else if o.enroll_gate { 27 } else if o.passcode_probe { 26 } else if o.enroll_import { 19 } else if mk_level { 23 } else if o.enroll_setpass { 18 } else if o.enroll { 13 } else if o.enroll_nocs { 14 } else if o.enroll_kcwrap { 15 } else if o.enroll_roundtrip { 16 } else if o.enroll_probe { 17 } else if o.acm_context { 12 } else if o.unlock_secret { 11 } else if o.unlock { 10 } else if o.identity { 9 } else if o.keybag { 5 } else if o.loadkeybag { 7 } else if o.nulldkey { 4 } else if o.mskb { 6 } else { 3 };
        return Err(format!("enregistrement trop court ({n} o < {need} o) : /dev/sep_sks n'est pas dans le bon mode (allow_sks={mode})"));
    }
    let (gcv, gcraw) = getcap_verdict(&rec[..sks_ipc::OUT_SIZE])?;
    let (sev, seraw, sesnap) = setenv_verdict(&rec[sks_ipc::OUT_SIZE..sks_ipc::OUT_SIZE * 2])?;
    print!("{}", describe_getcap_verdict(&gcv, gcraw));
    print!("{}", describe_setenv_verdict(&sev, seraw, &sesnap));
    // J35 (--passcode-probe) : records 2..7 lus par `j35_verdict` (mot réponse + résumé caviardé seulement).
    if o.passcode_probe {
        let (txt, rc) = sks_setenv::j35_verdict(&rec[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 7])?;
        print!("{txt}");
        return Ok(rc);
    }
    // J36 (--enroll-gate) : même disposition ; verdict du verify_secret 0x8c (le 0x03 est lu par sbiod / le noyau).
    if o.j38 {
        let (txt, rc) = sks_setenv::j38_verdict(&rec[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 10])?;
        print!("{txt}");
        return Ok(rc);
    }
    if o.j37 {
        let (txt, rc) = sks_setenv::j37_verdict(&rec[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 9])?;
        print!("{txt}");
        return Ok(rc);
    }
    if o.enroll_gate {
        let (txt, rc) = sks_setenv::j36_verdict(&rec[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 7])?;
        print!("{txt}");
        return Ok(rc);
    }
    // J27 (--enroll-setpass): records 2..5 = create_keybag, change_secret (TYPE CS_TXN_J27=4), verify_secret (TYPE
    // VS_TXN_J27=5). exit 0 iff BOTH verdicts were READ (a −13 on change_secret skips verify_secret and is a coherent
    // stop: the create+change_secret verdicts are the decisive reading); exit 1 only on an incoherent/silent/not-sent word.
    if o.enroll_setpass {
        let (ckbv, craw, csnap) = createkeybag_verdict(&rec[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 3])?;
        let (csv, csraw, cssnap) = change_secret_verdict_txn(&rec[sks_ipc::OUT_SIZE * 3..sks_ipc::OUT_SIZE * 4], proto_kb::CS_TXN_J27)?;
        let (vsv, vsraw, vssnap) = verify_secret_verdict(&rec[sks_ipc::OUT_SIZE * 4..sks_ipc::OUT_SIZE * 5], proto_kb::VS_TXN_J27)?;
        print!("{}", describe_createkeybag_verdict(&ckbv, craw, &csnap));
        print!("{}", describe_change_secret_verdict(&csv, csraw, &cssnap));
        print!("{}", describe_verify_secret_verdict(&vsv, vsraw, &vssnap));
        // "verdict LU" = a reply word was paired (SecretPosted/Accepted or Refus), not Silence/NotSent.
        let cs_read = matches!(csv, ChangeSecretVerdict::SecretPosted | ChangeSecretVerdict::Refus(_));
        let cs_posted = matches!(csv, ChangeSecretVerdict::SecretPosted);
        let vs_read = matches!(vsv, VerifySecretVerdict::Accepted | VerifySecretVerdict::Refus(_));
        if cs_posted && matches!(vsv, VerifySecretVerdict::Accepted) {
            log("J27 VERDICT : change_secret a POSÉ un secret clair (PARAM 0) ET verify_secret l'a RECONNU (PARAM 0) → la pose native d'un passcode clair sur un keybag frais type=0 est POSSIBLE (à confirmer : rien vérifié avant matériel)");
        } else if cs_posted {
            log("J27 VERDICT : change_secret a POSÉ un secret (PARAM 0) mais verify_secret ne l'a PAS reconnu (voir son PARAM) — lecture décisive obtenue");
        } else {
            log("J27 VERDICT : change_secret a REFUSÉ de poser le secret (PARAM ≠ 0, ex. −13) → verify_secret sans objet ; la pose native d'un passcode clair sur cette classe de keybag est REFUSÉE par le SEP (lecture décisive obtenue)");
        }
        // rc 0 = les verdicts décisifs ont été LUS (cs lu, et vs lu OU cs refusé → vs sans objet) ; rc 1 = mot incohérent/silence.
        let ok = cs_read && (vs_read || !cs_posted);
        return Ok(if ok { 0 } else { 1 });
    }
    // J29 (--enroll-import): records 2..4 = load_keybag (import, TYPE 3), fv_unwrap_vek (TYPE 4). exit 0 iff BOTH
    // verdicts were READ (load_keybag REFUSÉ skips fv_unwrap and is a coherent stop — the decisive reading is "le SEP
    // accepte-t-il le keybag disque macOS en session native"); exit 1 only on an incoherent/silent/not-sent word.
    if o.enroll_import {
        let (mut lkbv, lraw, lsnap) = import_loadkeybag_verdict(&rec[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 3])?;
        // Ancien .ko : l'instantané brut vient d'être assaini (zéros) ; on garde le handle relevé avant.
        if let (Some(h), CreatekeybagVerdict::Refus(_) | CreatekeybagVerdict::Handle(_)) = (legacy_import_handle, &lkbv) {
            lkbv = CreatekeybagVerdict::Handle(h);
        }
        let (fvv, fraw, fsnap) = fv_unwrap_verdict(&rec[sks_ipc::OUT_SIZE * 3..sks_ipc::OUT_SIZE * 4])?;
        print!("{}", describe_import_loadkeybag_verdict(&lkbv, lraw, &lsnap));
        print!("{}", describe_fv_unwrap_verdict(&fvv, fraw, &fsnap));
        let lkb_read = matches!(lkbv, CreatekeybagVerdict::Handle(_) | CreatekeybagVerdict::Refus(_));
        let lkb_loaded = matches!(lkbv, CreatekeybagVerdict::Handle(_));
        let fv_read = matches!(fvv, FvUnwrapVerdict::Unwrapped | FvUnwrapVerdict::Refus(_));
        if lkb_loaded && matches!(fvv, FvUnwrapVerdict::Unwrapped) {
            log("J29 VERDICT : load_keybag a CHARGÉ le keybag disque macOS (PARAM 0) ET fv_unwrap_vek a DÉSENVELOPPÉ l'escrow (PARAM 0) → le SEP accepte l'import natif de l'escrow macOS (à confirmer : rien vérifié avant matériel)");
        } else if lkb_loaded {
            log("J29 VERDICT : load_keybag a CHARGÉ le keybag (PARAM 0) mais fv_unwrap_vek a été REFUSÉ (voir son PARAM / notif unlock) — lecture décisive obtenue");
        } else {
            log("J29 VERDICT : load_keybag a REFUSÉ le keybag disque macOS en session native (PARAM ≠ 0) → fv_unwrap_vek sans objet ; piste import-natif fermée sur ce run (lecture décisive obtenue)");
        }
        // rc 0 = verdicts décisifs LUS (load lu, et fv lu OU load refusé → fv sans objet) ; rc 1 = mot incohérent/silence.
        let ok = lkb_read && (fv_read || !lkb_loaded);
        return Ok(if ok { 0 } else { 1 });
    }
    // allow_sks=23 (--mediakey-file): record 2 = unwrap_media_key (TYPE 3). Le SIGNAL de bit2 est la notif lockState uid
    // 501 EP 0x08 (T0/T1, dans dmesg), PAS ce PARAM. rc 0 = un mot a été LU (le SEP a répondu) → lire dmesg pour bit2 ;
    // rc 1 = SILENCE/NON ENVOYÉ. La sonde ne fait qu'OBSERVER : pas d'autre op, pas de catacombe/match/doigt.
    if mk_level {
        let (mkv, mkraw, mksnap) = media_unwrap_verdict(&rec[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 3])?;
        print!("{}", describe_media_unwrap_verdict(&mkv, mkraw, &mksnap));
        let read = matches!(mkv, MediaUnwrapVerdict::Unwrapped | MediaUnwrapVerdict::Refus(_));
        if o.mediakey_file.is_none() {
            // mk29 : aucun corps 0x32 fourni ; le noyau (bit2_steps=2) ne l'a pas envoyé. Tout autre verdict = incohérence.
            if matches!(mkv, MediaUnwrapVerdict::NotSent) {
                log("unwrap_media_key : NON ENVOYÉ, comme attendu (0x32 retiré, mk29)");
            } else {
                log("!!! unwrap_media_key : verdict présent alors qu'aucun corps 0x32 n'a été fourni (noyau pas en bit2_steps=2 ?)");
            }
        } else if matches!(mkv, MediaUnwrapVerdict::Unwrapped) {
            log("media-key VERDICT : unwrap_media_key DÉSENVELOPPÉ (PARAM 0) — lire la notif lockState uid 501 EP 0x08 à T1 dans dmesg : bit2 0x15/0x55 → 0x11 = LEVÉ (le verdict bit2 est là, PAS dans ce PARAM)");
        } else if read {
            log("media-key VERDICT : unwrap_media_key a RÉPONDU (PARAM ≠ 0) — lecture obtenue ; comparer lockState uid 501 EP 0x08 T0/T1 dans dmesg");
        } else {
            log("media-key VERDICT : unwrap_media_key SILENCE/NON ENVOYÉ — rien à comparer (voir dmesg)");
        }
        // mk25 : records 3..8 = the keybag chain. rc 0 iff the 5 frames were ACCEPTÉ (PARAM 0) ; the lockState signal
        // itself (PARAM 0x02 expected on EP 0x08) is the « LOCKSTATE T3 » line in dmesg, not these PARAMs.
        if chain_on(o) {
            for idx in 0..proto_kb::KBC_STEPS {
                let i = 3 + idx;
                let (cv, craw, csnap) = chain_verdict(&rec[sks_ipc::OUT_SIZE * i..sks_ipc::OUT_SIZE * (i + 1)], idx)?;
                print!("{}", describe_chain_verdict(idx, &cv, craw, &csnap));
            }
            let rc = sks_setenv::chain_rc(&rec[sks_ipc::OUT_SIZE * 3..], o.native_blob.is_some())?;
            log(if rc == 0 {
                "chaîne keybag VERDICT : les 5 trames ACCEPTÉES (PARAM 0) — lire « LOCKSTATE T3 » dans dmesg (attendu PARAM 0x02 uid 0x1f5), puis le 0x09"
            } else {
                "chaîne keybag VERDICT : ARRÊTÉE à la 1re trame non acceptée (fail-closed) — la passe de match est refusée par le noyau ; lire « LOCKSTATE T3 » dans dmesg"
            });
            if rc == sks_setenv::EXIT_PASSCODE_REFUSED {
                log("PASSCODE REFUSÉ par le SEP (device_state_transition, PARAM ≠ 0) : ne pas réessayer (code de sortie 3)");
            }
            return Ok(rc);
        }
        return Ok(if read { 0 } else { 1 });
    }
    // J16/J19 identity chain (records 2..5): create_keybag, copy_keybag, make_system_keybag after copy.
    if do_identity {
        let (ckbv, craw, csnap) = createkeybag_verdict(&rec[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 3])?;
        let (cpv, cpraw, cpsnap) = copykeybag_verdict(&rec[sks_ipc::OUT_SIZE * 3..sks_ipc::OUT_SIZE * 4])?;
        let (mskbv, mraw, msnap) = mskb_after_copy_verdict(&rec[sks_ipc::OUT_SIZE * 4..sks_ipc::OUT_SIZE * 5])?;
        print!("{}", describe_createkeybag_verdict(&ckbv, craw, &csnap));
        print!("{}", describe_copykeybag_verdict(&cpv, cpraw, &cpsnap));
        print!("{}", describe_mskb_verdict(&mskbv, mraw, &msnap));
        // J19 (--unlock A1 / --unlock-secret A2) and J20-A (--acm-context): change_secret (rec 5, A2 only) then
        // change_lock_state, then — for J20-A — the scrd ContextCreate (last record).
        //   --unlock       (6 rec): change_lock_state @5.                        exit 0 iff keybag UNLOCKED.
        //   --unlock-secret(7 rec): change_secret @5, change_lock_state @6.      exit 0 iff keybag UNLOCKED.
        //   --acm-context  (7 rec): change_lock_state @5, scrd ContextCreate @6. exit 0 iff ContextCreate RÉPONDU.
        //   --enroll       (8 rec): change_secret @5, change_lock_state @6, verify_secret @7. exit 0 iff token ACCEPTÉ.
        //   --enroll-nocs  (7 rec): change_lock_state @5, verify_secret @6 (NO change_secret). exit 0 iff token ACCEPTÉ.
        //   --enroll-kcwrap(7 rec): change_lock_state @5, kc_wrap @6 (NO change_secret).      exit 0 iff kc_wrap ACCEPTÉ.
        if o.unlock || o.unlock_secret || o.acm_context || o.enroll || o.enroll_nocs || o.enroll_kcwrap || o.enroll_roundtrip || o.enroll_probe {
            // change_secret record exists only when a secret is posted (A2 and J21 --enroll), NOT for J22 --enroll-nocs.
            if o.unlock_secret || o.enroll {
                let (csv, csraw, cssnap) = change_secret_verdict(&rec[sks_ipc::OUT_SIZE * 5..sks_ipc::OUT_SIZE * 6])?;
                print!("{}", describe_change_secret_verdict(&csv, csraw, &cssnap));
            }
            let cls_i = if o.unlock_secret || o.enroll { 6 } else { 5 };
            let (clsv, clsraw, clssnap) = change_lock_state_verdict(&rec[sks_ipc::OUT_SIZE * cls_i..sks_ipc::OUT_SIZE * (cls_i + 1)])?;
            print!("{}", describe_change_lock_state_verdict(&clsv, clsraw, &clssnap));
            if o.acm_context {
                let (scv, scraw, scsnap) = scrd_context_verdict(&rec[sks_ipc::OUT_SIZE * 6..sks_ipc::OUT_SIZE * 7])?;
                print!("{}", describe_scrd_context_verdict(&scv, scraw, &scsnap));
                return Ok(if matches!(scv, ScrdContextVerdict::Handle(_)) { 0 } else { 1 });
            }
            if o.enroll || o.enroll_nocs {
                // verify_secret is the last record: @7 for --enroll (after change_secret), @6 for --enroll-nocs.
                let vs_i = if o.enroll { 7 } else { 6 };
                let vs_txn = if o.enroll { proto_kb::VS_TXN } else { proto_kb::VS_TXN_NO_CS };
                let (vsv, vsraw, vssnap) = verify_secret_verdict(&rec[sks_ipc::OUT_SIZE * vs_i..sks_ipc::OUT_SIZE * (vs_i + 1)], vs_txn)?;
                print!("{}", describe_verify_secret_verdict(&vsv, vsraw, &vssnap));
                return Ok(if matches!(vsv, VerifySecretVerdict::Accepted) { 0 } else { 1 });
            }
            if o.enroll_kcwrap {
                // kc_wrap is the last record @6 (NO change_secret, so change_lock_state is @5), transaction KCW_TXN.
                let (kcv, kcraw, kcsnap) = kc_wrap_verdict(&rec[sks_ipc::OUT_SIZE * 6..sks_ipc::OUT_SIZE * 7], proto_kb::KCW_TXN)?;
                print!("{}", describe_kc_wrap_verdict(&kcv, kcraw, &kcsnap));
                return Ok(if matches!(kcv, KcWrapVerdict::Accepted) { 0 } else { 1 });
            }
            if o.enroll_roundtrip {
                // J25: change_lock_state @5, kc_wrap @6 (KCW_TXN), kc_unwrap @7 (KCU_TXN, chained by the kernel). The
                // round-trip is OK iff kc_wrap was ACCEPTÉ AND kc_unwrap returned EXACTLY the 32 bytes we sealed.
                let (kcv, kcraw, kcsnap) = kc_wrap_verdict(&rec[sks_ipc::OUT_SIZE * 6..sks_ipc::OUT_SIZE * 7], proto_kb::KCW_TXN)?;
                print!("{}", describe_kc_wrap_verdict(&kcv, kcraw, &kcsnap));
                let bio = enroll_bio(o);
                let (kuv, kuraw, kusnap) = kc_unwrap_verdict(&rec[sks_ipc::OUT_SIZE * 7..sks_ipc::OUT_SIZE * 8], proto_kb::KCU_TXN, &bio)?;
                print!("{}", describe_kc_unwrap_verdict(&kuv, kuraw, &kusnap));
                let ok = matches!(kcv, KcWrapVerdict::Accepted) && matches!(kuv, KcUnwrapVerdict::RoundTripOk);
                log(if ok {
                    "ROUND-TRIP OK : kc_wrap ACCEPTÉ et kc_unwrap a rendu EXACTEMENT les 32 o d'entrée → scellé natif keyclass 7 relisable octet-près (§10.2)"
                } else {
                    "ROUND-TRIP REFUSÉ : kc_wrap non accepté OU kc_unwrap n'a pas rendu les 32 o d'entrée (voir les deux verdicts ci-dessus)"
                });
                return Ok(if ok { 0 } else { 1 });
            }
            return Ok(if matches!(clsv, ChangeLockStateVerdict::Unlocked { .. }) { 0 } else { 1 });
        }
        return Ok(if matches!(mskbv, MskbVerdict::MarkedSystem) { 0 } else { 1 });
    }
    if o.nulldkey {
        let (ndv, ndraw, ndsnap) = nulldkey_verdict(&rec[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 3])?;
        print!("{}", describe_nulldkey_verdict(&ndv, ndraw, &ndsnap));
        return Ok(if matches!(ndv, NulldkeyVerdict::Replied { .. }) { 0 } else { 1 });
    }
    if o.mskb {
        let (mv, mraw, msnap) = mskb_std_verdict(&rec[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 3])?;
        print!("{}", describe_mskb_std_verdict(&mv, mraw, &msnap));
        return Ok(if matches!(mv, MskbVerdict::MarkedSystem) { 0 } else { 1 });
    }
    if o.keybag {
        let (ckbv, craw, csnap) = createkeybag_verdict(&rec[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 3])?;
        let (mskbv, mraw, msnap) = mskb_verdict(&rec[sks_ipc::OUT_SIZE * 3..sks_ipc::OUT_SIZE * 4])?;
        print!("{}", describe_createkeybag_verdict(&ckbv, craw, &csnap));
        print!("{}", describe_mskb_verdict(&mskbv, mraw, &msnap));
        return Ok(if matches!(mskbv, MskbVerdict::MarkedSystem) { 0 } else { 1 });
    }
    if o.loadkeybag {
        let (lkbv, lraw, lsnap) = loadkeybag_verdict(&rec[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 3])?;
        let (mskbv, mraw, msnap) = mskb_verdict(&rec[sks_ipc::OUT_SIZE * 3..sks_ipc::OUT_SIZE * 4])?;
        print!("{}", describe_loadkeybag_verdict(&lkbv, lraw, &lsnap));
        print!("{}", describe_mskb_verdict(&mskbv, mraw, &msnap));
        return Ok(if matches!(mskbv, MskbVerdict::MarkedSystem) { 0 } else { 1 });
    }
    Ok(if matches!(sev, SetenvVerdict::Accepted(_)) { 0 } else { 1 })
}

fn read_file(p: &Option<PathBuf>) -> Result<Vec<u8>, String> {
    let p: &Path = p.as_deref().ok_or("fichier manquant")?;
    fs::read(p).map_err(|e| format!("{} : {e}", p.display()))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let Some(cmd) = args.get(1) else {
        eprintln!("usage : sks_setenv build-getcap|build-setenv|build-nulldkey|build-createkeybag|build-mskb|build-loadkeybag|check-getcap|check-setenv|check-nulldkey|check-createkeybag|check-loadkeybag|check-mskb|decode|run … (voir l'en-tête de src/main.rs)");
        exit(2);
    };
    let mut o = match parse(&args[2..]) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("sks_setenv: {e}");
            exit(2);
        }
    };
    // J42 : passcode (entrée standard) et blob keybag natif chargés une fois, avant tout périphérique.
    if let Err(e) = load_j42_inputs(cmd, &mut o) {
        eprintln!("sks_setenv: {e}");
        exit(2);
    }
    let r: Result<i32, String> = match cmd.as_str() {
        // mk25 : contrôle HORS LIGNE des 5 trames de la chaîne keybag (lit les captures, reconstruit l'en-tête, passe
        // la porte du noyau). N'ouvre aucun périphérique, n'écrit rien, n'affiche ni blob keybag ni nom de compte.
        "check-chain" => (|| -> Result<i32, String> {
            if o.native_blob.is_some() {
                // J42b : les 5 trames natives passent la porte du noyau ; rien n'est affiché du corps (passcode, keybag).
                for idx in 0..proto_kb::KBC_STEPS {
                    let (b, _) = build_chain_frame(&o, idx)?;
                    println!("  #{idx} {:<24} TAG {:#04x} longueur {:#06x} : porte OK (chaîne native, uid {})", proto_kb::KBC_NAMES[idx], proto_kb::KBC_OPS[idx], b.len(), identity_uid(&o));
                }
                return Ok(0);
            }
            if o.chain.len() != proto_kb::KBC_STEPS {
                return Err(format!("check-chain : {} --chain-frame, {} attendus", o.chain.len(), proto_kb::KBC_STEPS));
            }
            let y = chain_session_y(&o)?;
            println!("chaîne keybag : u64 @0x58 = {y:#018x} ({}), identique dans les 5 corps capturés", if o.chain_y.is_some() { "--chain-y" } else { "valeur macOS" });
            for idx in 0..proto_kb::KBC_STEPS {
                let (b, seen) = build_chain_frame(&o, idx)?;
                println!(
                    "  #{idx} {:<24} TAG {:#04x} longueur {:#06x} DATA {:#010x} : porte OK, corps @0x60.. sha256[0..8] {}{}",
                    proto_kb::KBC_NAMES[idx],
                    proto_kb::KBC_OPS[idx],
                    b.len(),
                    (b.len() as u32) << 16,
                    sks_setenv::hex(&sep_proto::hash::sha256(&b[0x60..])[..8]),
                    seen.map(|h| format!(" ; handle macOS @0x60 = {h:#x} → placeholder 0 (branché par le noyau)")).unwrap_or_default()
                );
            }
            Ok(0)
        })(),
        "build-getcap" => build_getcap(&o).and_then(|req| {
            print!("{}", describe_getcap(&req)?);
            if let Some(p) = &o.out {
                fs::write(p, req).map_err(|e| format!("{} : {e}", p.display()))?;
            }
            Ok(0)
        }),
        "build-setenv" => {
            let (cpx, src) = resolve_cpx(&o);
            log(&format!("cpx-encryption-mode = {cpx} ({src})"));
            build_setenv(&o, cpx).and_then(|req| {
                print!("{}", describe_setenv(&req)?);
                if let Some(p) = &o.out {
                    fs::write(p, req).map_err(|e| format!("{} : {e}", p.display()))?;
                }
                Ok(0)
            })
        }
        "build-nulldkey" => build_nulldkey(&o).and_then(|req| {
            print!("{}", describe_nulldkey(&req)?);
            if let Some(p) = &o.out {
                fs::write(p, req).map_err(|e| format!("{} : {e}", p.display()))?;
            }
            Ok(0)
        }),
        "build-createkeybag" => build_createkeybag(&o).and_then(|req| {
            print!("{}", describe_createkeybag(&req)?);
            if let Some(p) = &o.out {
                fs::write(p, req).map_err(|e| format!("{} : {e}", p.display()))?;
            }
            Ok(0)
        }),
        // build-mskb --mskb → the STANDALONE frame (loaded_handle = --mskb-handle, TYPE 0x03); without --mskb → the
        // chained frame (loaded_handle placeholder 0, plugged in by the kernel). Same gate; same body when the handle
        // is the default 0. Both need only --uuid/--type for standalone, or --uuid/--class/--type for chained.
        "build-mskb" if o.mskb => build_mskb_standalone(&o).and_then(|req| {
            print!("{}", describe_mskb_standalone(&req)?);
            if let Some(p) = &o.out {
                fs::write(p, req).map_err(|e| format!("{} : {e}", p.display()))?;
            }
            Ok(0)
        }),
        "build-mskb" => build_mskb(&o).and_then(|req| {
            print!("{}", describe_mskb(&req)?);
            if let Some(p) = &o.out {
                fs::write(p, req).map_err(|e| format!("{} : {e}", p.display()))?;
            }
            Ok(0)
        }),
        "build-loadkeybag" => build_loadkeybag(&o).and_then(|req| {
            print!("{}", describe_loadkeybag(&req)?);
            if let Some(p) = &o.out {
                fs::write(p, req).map_err(|e| format!("{} : {e}", p.display()))?;
            }
            Ok(0)
        }),
        "check-createkeybag" => read_file(&o.file).and_then(|b| describe_createkeybag(&b)).map(|s| {
            print!("{s}");
            0
        }),
        "check-loadkeybag" => read_file(&o.file).and_then(|b| describe_loadkeybag(&b)).map(|s| {
            print!("{s}");
            0
        }),
        "check-mskb" => read_file(&o.file).and_then(|b| if o.mskb { describe_mskb_standalone(&b) } else { describe_mskb(&b) }).map(|s| {
            print!("{s}");
            0
        }),
        "check-getcap" => read_file(&o.file).and_then(|b| describe_getcap(&b)).map(|s| {
            print!("{s}");
            0
        }),
        "check-setenv" => read_file(&o.file).and_then(|b| describe_setenv(&b)).map(|s| {
            print!("{s}");
            0
        }),
        "check-nulldkey" => read_file(&o.file).and_then(|b| describe_nulldkey(&b)).map(|s| {
            print!("{s}");
            0
        }),
        "decode" => read_file(&o.file).and_then(|b| {
            if b.len() < sks_ipc::OUT_SIZE * 2 {
                return Err(format!("enregistrement trop court ({} o < {} o)", b.len(), sks_ipc::OUT_SIZE * 2));
            }
            let (gcv, gcraw) = getcap_verdict(&b[..sks_ipc::OUT_SIZE])?;
            let (sev, seraw, sesnap) = setenv_verdict(&b[sks_ipc::OUT_SIZE..sks_ipc::OUT_SIZE * 2])?;
            print!("{}", describe_getcap_verdict(&gcv, gcraw));
            print!("{}", describe_setenv_verdict(&sev, seraw, &sesnap));
            // Four records → create_keybag (allow_sks=5) OR load_keybag (allow_sks=7, with --loadkeybag) +
            // make_system_keybag verdicts.
            if b.len() >= sks_ipc::OUT_SIZE * 4 {
                let (mskbv, mraw, msnap) = mskb_verdict(&b[sks_ipc::OUT_SIZE * 3..sks_ipc::OUT_SIZE * 4])?;
                if o.loadkeybag {
                    let (lkbv, lraw, lsnap) = loadkeybag_verdict(&b[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 3])?;
                    print!("{}", describe_loadkeybag_verdict(&lkbv, lraw, &lsnap));
                } else {
                    let (ckbv, craw, csnap) = createkeybag_verdict(&b[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 3])?;
                    print!("{}", describe_createkeybag_verdict(&ckbv, craw, &csnap));
                }
                print!("{}", describe_mskb_verdict(&mskbv, mraw, &msnap));
                return Ok(if matches!(mskbv, MskbVerdict::MarkedSystem) { 0 } else { 1 });
            }
            // A third record: allow_sks=4 → null_d_key, OR (with --mskb) allow_sks=6 → make_system standalone.
            if b.len() >= sks_ipc::OUT_SIZE * 3 {
                if o.mskb {
                    let (mv, mraw, msnap) = mskb_std_verdict(&b[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 3])?;
                    print!("{}", describe_mskb_std_verdict(&mv, mraw, &msnap));
                    return Ok(if matches!(mv, MskbVerdict::MarkedSystem) { 0 } else { 1 });
                }
                let (ndv, ndraw, ndsnap) = nulldkey_verdict(&b[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 3])?;
                print!("{}", describe_nulldkey_verdict(&ndv, ndraw, &ndsnap));
                return Ok(if matches!(ndv, NulldkeyVerdict::Replied { .. }) { 0 } else { 1 });
            }
            Ok(if matches!(sev, SetenvVerdict::Accepted(_)) { 0 } else { 1 })
        }),
        // J35 : contrôle HORS LIGNE des trames que --passcode-probe écrira (create_keybag, change_lock_state,
        // verify_secret 0x7c) à travers les MÊMES portes que le noyau au niveau 26 (forme + épinglage + cohérence).
        // N'ouvre aucun périphérique, n'écrit rien.
        "check-j35" => (|| -> Result<i32, String> {
            if !o.passcode_probe || o.account.is_some() || o.secret.is_some() || o.token.is_some() || o.unlock_handle.is_some() {
                return Err("check-j35 : --passcode-probe requis ; --account/--secret/--token/--unlock-handle interdits".into());
            }
            let p = &o;
            let ckb = build_createkeybag_identity(p)?;
            let c = proto_kb::check_createkeybag(&ckb).map_err(|e| format!("create_keybag : {e}"))?;
            proto_kb::pass_eq("create_keybag blob1", &c.account[..c.account_len], &proto_kb::J35_PROBE_PASS).map_err(|e| e.to_string())?;
            let cls = build_change_lock_state(p)?;
            let l = proto_kb::check_change_lock_state(&cls).map_err(|e| format!("change_lock_state : {e}"))?;
            proto_kb::pass_eq("change_lock_state blob", &l.account[..l.account_len], &proto_kb::J35_PROBE_PASS).map_err(|e| e.to_string())?;
            let vs = build_verify_secret_j35(p)?;
            let v = proto_kb::check_verify_secret_nocred(&vs).map_err(|e| format!("verify_secret 0x7c : {e}"))?;
            proto_kb::check_j35_vs_against_cls(&l, &v, &proto_kb::J35_PROBE_PASS).map_err(|e| e.to_string())?;
            for (name, b) in [("create_keybag", &ckb[..]), ("change_lock_state", &cls[..]), ("verify_secret", &vs[..])] {
                println!("J35 {name} : {:#x} o, porte noyau niveau 26 OK, sha256[0..8] du corps @0x54.. {}", b.len(), sks_setenv::hex(&sep_proto::hash::sha256(&b[0x54..])[..8]));
            }
            println!("J35 : uid {} (neg_uid {:#010x}), handle_y {:#x}, passcode de test {} o épinglé dans les 3 trames", identity_uid(p), proto_kb::neg_uid(identity_uid(p)), identity_handle_y(p), proto_kb::J35_PROBE_PASS.len());
            Ok(0)
        })(),
        // J36 : contrôle HORS LIGNE des trames de --enroll-gate (create_keybag, change_lock_state, verify_secret 0x8c) à
        // travers les MÊMES portes que le noyau au niveau 27, plus le 0x03 que sbiod enverra. N'ouvre rien, n'écrit rien.
        // J37 : contrôle HORS LIGNE des trames de --enroll-gate-j37 (create_keybag, change_lock_state, verify_secret 0x7c,
        // verify_secret 0x8c) à travers les MÊMES portes que le noyau au niveau 28, plus la substitution d'un handle
        // SYNTHÉTIQUE (jamais une valeur SEP) dans le 0x8c et le 0x03. N'ouvre rien, n'écrit rien.
        // J38 : mêmes contrôles que check-j37 (trames identiques côté outil), plus les cadres scrd J38 bâtis sur le handle
        // SYNTHÉTIQUE (jamais une valeur SEP) : VerifyPolicy TouchIdEnrollment 51 o et ExternalizeContext 24 o.
        "check-j37" | "check-j38" => (|| -> Result<i32, String> {
            if cmd == "check-j38" && !o.j38 {
                return Err("check-j38 : --enroll-gate-j38 requis".into());
            }
            if !o.j37 || o.passcode_probe || o.account.is_some() || o.secret.is_some() || o.token.is_some() || o.unlock_handle.is_some() {
                return Err("check-j37 : --enroll-gate-j37 requis ; --passcode-probe/--account/--secret/--token/--unlock-handle interdits".into());
            }
            let p = &o;
            let ckb = build_createkeybag_identity(p)?;
            let c = proto_kb::check_createkeybag(&ckb).map_err(|e| format!("create_keybag : {e}"))?;
            proto_kb::pass_eq("create_keybag blob1", &c.account[..c.account_len], &proto_kb::J35_PROBE_PASS).map_err(|e| e.to_string())?;
            let cls = build_change_lock_state(p)?;
            let l = proto_kb::check_change_lock_state(&cls).map_err(|e| format!("change_lock_state : {e}"))?;
            let vs1 = build_verify_secret_j35(p)?;
            let v1 = proto_kb::check_verify_secret_nocred(&vs1).map_err(|e| format!("verify_secret 0x7c : {e}"))?;
            proto_kb::check_j35_vs_against_cls(&l, &v1, &proto_kb::J35_PROBE_PASS).map_err(|e| e.to_string())?;
            let vs2 = build_verify_secret_j36(p)?;
            let v2 = proto_kb::check_verify_secret(&vs2).map_err(|e| format!("verify_secret 0x8c : {e}"))?;
            proto_kb::check_j36_vs_against_cls(&l, &v2, &proto_kb::J35_PROBE_PASS).map_err(|e| e.to_string())?;
            // Substitution noyau (handle synthétique) : 0x8c re-digéré et 0x03 substitué passent les portes « handle ».
            let synth = [0xa5u8; proto_kb::VS_CRED_LEN];
            let mut vs2h: [u8; proto_kb::VS_LEN] = vs2.as_slice().try_into().map_err(|_| "verify_secret 0x8c : longueur".to_string())?;
            proto_kb::set_vs_credential(&mut vs2h, &synth);
            let v2h = proto_kb::check_verify_secret(&vs2h).map_err(|e| format!("verify_secret 0x8c substitué : {e}"))?;
            proto_kb::check_vs_cred_against_cls(&l, &v2h, &synth, &proto_kb::J35_PROBE_PASS).map_err(|e| e.to_string())?;
            let e03 = sep_proto::sbio_gate::build_enroll_gate();
            sep_proto::sbio_gate::check_enroll_indata(&e03, sep_proto::sbio_gate::J36_ENROLL_UID, &v2.credential).map_err(|e| format!("0x03 : {e}"))?;
            sep_proto::sbio_gate::with_enroll_token(&e03, &synth).map_err(|e| format!("0x03 substitué : {e}"))?;
            let ctx = sep_proto::scrd::context_create_cmd(identity_uid(p));
            let wc = sep_proto::scrd::scrd_word(sep_proto::scrd::TAG_CMD_MACOS, ctx.len());
            for (name, b) in [("create_keybag", &ckb[..]), ("change_lock_state", &cls[..]), ("verify_secret 0x7c", &vs1[..]), ("verify_secret 0x8c", &vs2[..])] {
                println!("J37 {name} : {:#x} o, porte noyau niveau 28 OK, sha256[0..8] du corps @0x54.. {}", b.len(), sks_setenv::hex(&sep_proto::hash::sha256(&b[0x54..])[..8]));
            }
            println!("J37 scrd ContextCreate (noyau) : mot {:#018x} (EP 0x0a, TAG {}, longueur {:#x}, DATA 0), cadre {} (uid {})", wc.encode(), wc.tag, ctx.len(), sks_setenv::hex(&ctx), identity_uid(p));
            println!("J37 0x8c et 0x03 : substitution d'un handle 16 o synthétique OK (condensé recalculé, portes « handle » OK)");
            println!("J37 : uid {} (neg_uid {:#010x}), handle_y {:#x}, passcode de test {} o épinglé", identity_uid(p), proto_kb::neg_uid(identity_uid(p)), identity_handle_y(p), proto_kb::J35_PROBE_PASS.len());
            if o.j38 {
                use sep_proto::scrd;
                let vp = scrd::verify_policy_cmd(&synth, false, scrd::VP_MAX_USAGE_ANY);
                let ext = scrd::externalize_cmd(&synth);
                let wv = scrd::scrd_word(scrd::TAG_CMD_MACOS, vp.len());
                let we = scrd::scrd_word(scrd::TAG_CMD_MACOS, ext.len());
                if (vp.len(), ext.len(), scrd::scrd_len(&wv), scrd::scrd_len(&we)) != (0x33, 0x18, 0x33, 0x18) {
                    return Err("J38 : longueurs des cadres ≠ trace macOS (0x33 / 0x18)".into());
                }
                println!("J38 scrd VerifyPolicy (noyau, handle SYNTHÉTIQUE a5..) : mot {:#018x}, cadre {} o {}", wv.encode(), vp.len(), sks_setenv::hex(&vp));
                println!("J38 scrd ExternalizeContext (noyau, handle SYNTHÉTIQUE a5..) : mot {:#018x}, cadre {} o {}", we.encode(), ext.len(), sks_setenv::hex(&ext));
                println!("J38 : ordre noyau = INIT, ContextCreate, VerifyPolicy, Externalize, 0x8c, [si PARAM 0] VerifyPolicy, Externalize, [si info 0] 0x03 ; budget scrd {} mots", scrd::SCRD_MAX_WORDS_J38);
            }
            Ok(0)
        })(),
        "check-j36" => (|| -> Result<i32, String> {
            if !o.enroll_gate || o.passcode_probe || o.account.is_some() || o.secret.is_some() || o.token.is_some() || o.unlock_handle.is_some() {
                return Err("check-j36 : --enroll-gate requis ; --passcode-probe/--account/--secret/--token/--unlock-handle interdits".into());
            }
            let p = &o;
            let ckb = build_createkeybag_identity(p)?;
            let c = proto_kb::check_createkeybag(&ckb).map_err(|e| format!("create_keybag : {e}"))?;
            proto_kb::pass_eq("create_keybag blob1", &c.account[..c.account_len], &proto_kb::J35_PROBE_PASS).map_err(|e| e.to_string())?;
            let cls = build_change_lock_state(p)?;
            let l = proto_kb::check_change_lock_state(&cls).map_err(|e| format!("change_lock_state : {e}"))?;
            let vs = build_verify_secret_j36(p)?;
            let v = proto_kb::check_verify_secret(&vs).map_err(|e| format!("verify_secret 0x8c : {e}"))?;
            proto_kb::check_j36_vs_against_cls(&l, &v, &proto_kb::J35_PROBE_PASS).map_err(|e| e.to_string())?;
            let e03 = sep_proto::sbio_gate::build_enroll_gate();
            sep_proto::sbio_gate::check_enroll_indata(&e03, sep_proto::sbio_gate::J36_ENROLL_UID, &v.credential).map_err(|e| format!("0x03 : {e}"))?;
            for (name, b) in [("create_keybag", &ckb[..]), ("change_lock_state", &cls[..]), ("verify_secret", &vs[..])] {
                println!("J36 {name} : {:#x} o, porte noyau niveau 27 OK, sha256[0..8] du corps @0x54.. {}", b.len(), sks_setenv::hex(&sep_proto::hash::sha256(&b[0x54..])[..8]));
            }
            println!("J36 0x03 : {:#x} o, porte bio level 3 OK (uid {}, credential 16 o = blob#2 du verify_secret)", e03.len(), sep_proto::sbio_gate::J36_ENROLL_UID);
            println!("J36 : uid {} (neg_uid {:#010x}), handle_y {:#x}, passcode de test {} o épinglé, credential de test 16 o identique dans verify_secret et 0x03", identity_uid(p), proto_kb::neg_uid(identity_uid(p)), identity_handle_y(p), proto_kb::J35_PROBE_PASS.len());
            Ok(0)
        })(),
        "run" => run(&o),
        x => Err(format!("commande inconnue : {x}")),
    };
    match r {
        Ok(c) => exit(c),
        Err(e) => {
            eprintln!("sks_setenv: {e}");
            exit(2);
        }
    }
}
