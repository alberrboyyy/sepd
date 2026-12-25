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
/// J37 (`docs/native_enroll_gate_j37.md` §2) : TAG que **macOS 13.7.8 met réellement** sur TOUTES ses commandes scrd, y
/// compris celles qui attendent une réponse. VU trace `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll` : les 212
/// mots `> EP 0x0a` portent TAG 0x01 et DATA 0 ; 46 couples `> TAG 1 longueur 0x0c` → `< TAG 1 longueur 0x15 DATA 0`
/// (= cadre ContextCreate 8 + 4 o UID → réponse 21 o, `info` 0) ; aucun mot TAG 3. Le TAG 3 de J20-A venait de la lecture
/// `csinc` du §12.4 (« sortie présente ⇒ 3 »), que la trace contredit : la condition testée n'est pas la présence d'une
/// sortie. La réponse écho le TAG reçu (J20-A : TAG 3 → écho 3 ; macOS : TAG 1 → écho 1).
pub const TAG_CMD_MACOS: u8 = 1;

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

/// Length of the SCRD INIT frame: the 8-byte header, no payload. VU §12.5.
pub const SCRD_CMD_LEN: usize = 8;
/// Length of the ContextCreate command frame: 8-byte header + a **4-byte session UID (u32 LE)** payload = 12 bytes.
/// VU §13: `CreateCredentialSet` (@0x92aea10) requires `inData != 0`, `inSize >= 4`, and reads `uid = *(u32 LE)` of the
/// payload ("Got session UID"). The 8-byte J20-A frame (no UID) got **SEP error 94** — this is the fix. VU §13.
pub const CTX_CREATE_CMD_LEN: usize = SCRD_CMD_LEN + 4;
/// Length of the ContextCreate reply (`ACMCmdResponse_ContextCreate`): 21 bytes (0x15) **on success** (`info == 0`). The
/// handle is the first 16 bytes of OOL B, status at +0x10. On ERROR the mailbox word carries `info != 0` and no OOL is
/// written (VU §13, run J20-A: `info = 94`). VU §11.1/§13.
pub const CTX_CREATE_REPLY_LEN: usize = 0x15;
/// The reusable context handle is the FIRST 16 bytes of the reply OOL. VU §11.1 (`ldr q0,[resp] ; str q0,[handle]`).
pub const CTX_CREATE_HANDLE_LEN: usize = 16;

/// The 8 INIT bytes (`44 52 43 53 0A 28 00 00`). Sent ONCE, before any command (VU §12.5). Every byte VU.
pub const fn init_cmd() -> [u8; SCRD_CMD_LEN] {
    let m = SCRD_MAGIC.to_le_bytes();
    [m[0], m[1], m[2], m[3], CAT_INIT, CMD_INIT, SUBCMD_INIT, VERSION_INIT]
}

/// The 12 ContextCreate bytes: header `44 52 43 53 24 00 00 01` + the **session UID** as u32 LE. VU §13 (the 8-byte
/// no-UID frame returned SEP error 94; `CreateCredentialSet` reads `uid = *(u32 LE)` of the payload). The header is VU;
/// the UID VALUE is a DÉDUIT caller input (our session uid — the account whose keybag we unlocked, e.g. 1000). The
/// kernel provides these bytes itself (no userland write).
pub const fn context_create_cmd(uid: u32) -> [u8; CTX_CREATE_CMD_LEN] {
    let m = SCRD_MAGIC.to_le_bytes();
    let u = uid.to_le_bytes();
    [m[0], m[1], m[2], m[3], CAT_CONTEXT_CREATE, CTX_CMD, CTX_SUBCMD, CTX_VERSION, u[0], u[1], u[2], u[3]]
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

/// `true` iff `w` is a scrd **reply** to our ContextCreate: EP 0x0a, TAG echoed as `TAG_CMD` (3 — NOT `| 0x80`). Both
/// the SUCCESS and the ERROR reply are TAG 3, so direction (RX) + EP + TAG identify it; the success/error split is read
/// from [`scrd_reply_info`], not from the length. VU §13 (`handleSEPMessage` @0x92f2fc8).
pub fn is_scrd_reply(w: &Word) -> bool {
    w.ep == EP_SCRD && w.tag == TAG_CMD
}

/// J37 : réponse scrd appariée à une commande émise avec `tag` (la réponse écho le TAG). Avec `TAG_CMD_MACOS` (1),
/// l'INIT et le ContextCreate partagent le même TAG : l'appelant DOIT donc attendre l'écho de l'INIT avant d'émettre le
/// ContextCreate (sinon un écho tardif de l'INIT serait pris pour la réponse). VU trace (écho de l'INIT 1,1 ms après).
pub fn is_scrd_reply_tag(w: &Word, tag: u8) -> bool {
    w.ep == EP_SCRD && w.tag == tag
}

/// The scrd reply `info` field (bits 32-63 of the mailbox word = `w.data`). VU §13: `handleSEPMessage` treats this as
/// the SEP return code — **0 = success** (the 21-byte handle reply is in OOL B), **≠ 0 = SEP error** ("SEP returned
/// error, info=%d"; run J20-A returned 94 because our frame lacked the session UID). On error the `length16` bits
/// (`scrd_len`) are a non-significant echo (0x4000 in J20-A), NOT a flag — do not read `param` as a flag.
pub const fn scrd_reply_info(w: &Word) -> u32 {
    w.data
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

// --- J38 (`docs/native_enroll_gate_j38.md`) : VerifyPolicy « TouchIdEnrollment » et ExternalizeContext -----------------
// Identification des deux échanges scrd que macOS joue autour du verify_secret 0x8c (trace ENR, 51 o → 24 o et
// 24 o → 0). Source : table `_cmdTable` d'AppleCredentialManager (`macos/kernel.macho` @0xfffffe000b886068, 13.7.8,
// source: kext) — catégorie 3 = `kCmdVerifyPolicy`, 0x13 = `kCmdExternalizeContext` ; cadre de VerifyPolicy lu dans
// `_SerializeVerifyPolicy` @0xfffffe00092df76c / `_GetSerializedVerifyPolicySize` @0xfffffe00092df468 ; handler
// ExternalizeContext @0xfffffe00092b0490 (`inSize == sizeof(ACMHandle)`, aucune sortie) ; `handleExists`
// @0xfffffe00092abca8 rend −1 si le contexte n'est pas externalisé (bit 0 de l'état du contexte, posé par
// `externalizeContext` @0xfffffe00092abec4). Formes VU ; l'appariement « 51 o = VerifyPolicy(TouchIdEnrollment) » est
// DÉDUIT de la taille (26 + 17 octets de nom, 0 paramètre) ; les valeurs `preflight` et `maxUsage` de macOS sont
// INCONNUES (OOL scrd non capturé). Rien n'est copié de code Apple : seuls offsets, tailles et constantes.

/// Catégorie (+0x04) de VerifyPolicy = `kCmdVerifyPolicy` (3). VU table `_cmdTable`.
pub const CAT_VERIFY_POLICY: u8 = 0x03;
/// Catégorie (+0x04) d'ExternalizeContext = `kCmdExternalizeContext` (0x13). VU table `_cmdTable` ; le client
/// `ACMContextGetExternalForm` émet cette catégorie avec le handle 16 o pour seule charge (`acm_token.md` §9.1).
pub const CAT_EXTERNALIZE_CONTEXT: u8 = 0x13;
/// Nom de politique (sans NUL) dont la longueur (17) donne exactement les 51 o observés. VU : chaîne comparée par
/// `verifyPolicy` @0xfffffe00092a522c ; c'est la SEULE branche qui pose le bit 1 de l'état du contexte. Seule autre
/// chaîne de 17 caractères de la liste : `DoublePressBypass` (hors sujet pour un enrôlement).
pub const POLICY_TOUCHID_ENROLLMENT: &[u8; 17] = b"TouchIdEnrollment";
/// `maxCredentialUsageCount` (u32 du cadre après l'octet `preflight`) : valeur par défaut que le client noyau
/// `LibCall_ACMGlobalContextVerifyPolicyEx` passe (`mov w7,#-1`) = pas de limite. VU (défaut) ; valeur macOS INCONNUE.
pub const VP_MAX_USAGE_ANY: u32 = 0xffff_ffff;
/// Longueur du cadre VerifyPolicy : en-tête 8 + handle 16 + nom 17 + NUL + preflight u8 + u32 + nombre de paramètres
/// u32 (0) = 51 = 0x33. VU (sérialiseur) ; = longueur de la requête macOS (trace ENR, `> EP 0x0a TAG 1 TYPE 0x33`).
pub const VP_CMD_LEN: usize = SCRD_CMD_LEN + CTX_CREATE_HANDLE_LEN + POLICY_TOUCHID_ENROLLMENT.len() + 1 + 1 + 4 + 4;
/// Réponse VerifyPolicy : u32 `satisfied` + exigence sérialisée (en-tête 16 o + 4 o de données) = 24 = 0x18. VU
/// (handler cat 3 : `str w8,[out]` puis exigence à +4) ; = longueur de la réponse macOS (`< TAG 1 TYPE 0x18`).
pub const VP_REPLY_LEN: usize = 0x18;
/// Cadre ExternalizeContext : en-tête 8 + handle 16 = 24 = 0x18. VU (handler : `inSize == sizeof(ACMHandle)`).
pub const EXT_CMD_LEN: usize = SCRD_CMD_LEN + CTX_CREATE_HANDLE_LEN;
/// Réponse ExternalizeContext : aucun octet (`str wzr,[outSize]`). VU ; = macOS (`< TAG 1 TYPE 0x00`).
pub const EXT_REPLY_LEN: usize = 0;
/// Plus grand cadre scrd émis par le pilote (VerifyPolicy).
pub const SCRD_MAX_CMD_LEN: usize = VP_CMD_LEN;
/// J38 : INIT, ContextCreate, VerifyPolicy, ExternalizeContext, puis (après le 0x8c) VerifyPolicy et
/// ExternalizeContext = 6 mots au plus vers EP 0x0a.
pub const SCRD_MAX_WORDS_J38: u8 = 6;

/// Cadre VerifyPolicy(`TouchIdEnrollment`) : `44 52 43 53 03 00 00 01` + handle 16 o + nom + NUL + `preflight` (u8)
/// + `max_usage` (u32 LE) + 0 paramètre (u32 LE 0). Disposition VU (`_SerializeVerifyPolicy`).
pub fn verify_policy_cmd(handle: &[u8; CTX_CREATE_HANDLE_LEN], preflight: bool, max_usage: u32) -> [u8; VP_CMD_LEN] {
    let mut f = [0u8; VP_CMD_LEN];
    f[..4].copy_from_slice(&SCRD_MAGIC.to_le_bytes());
    f[4..8].copy_from_slice(&[CAT_VERIFY_POLICY, CTX_CMD, CTX_SUBCMD, CTX_VERSION]);
    f[8..24].copy_from_slice(handle);
    let n = POLICY_TOUCHID_ENROLLMENT.len();
    f[24..24 + n].copy_from_slice(POLICY_TOUCHID_ENROLLMENT);
    // f[24 + n] = 0 : NUL du nom.
    f[25 + n] = u8::from(preflight);
    f[26 + n..30 + n].copy_from_slice(&max_usage.to_le_bytes());
    // f[30 + n..34 + n] = 0 : nombre de paramètres.
    f
}

/// Cadre ExternalizeContext : `44 52 43 53 13 00 00 01` + handle 16 o. VU.
pub fn externalize_cmd(handle: &[u8; CTX_CREATE_HANDLE_LEN]) -> [u8; EXT_CMD_LEN] {
    let mut f = [0u8; EXT_CMD_LEN];
    f[..4].copy_from_slice(&SCRD_MAGIC.to_le_bytes());
    f[4..8].copy_from_slice(&[CAT_EXTERNALIZE_CONTEXT, CTX_CMD, CTX_SUBCMD, CTX_VERSION]);
    f[8..].copy_from_slice(handle);
    f
}

/// Champs non secrets d'une réponse VerifyPolicy de 24 o : `satisfied` (u32 @0), puis l'en-tête de l'exigence :
/// type (u32 @4), état (u32 @8 ; 2 = satisfaite dans `verifyPolicyPasscode`), longueur de ses données (u32 @0x10).
/// Les 4 o de données de l'exigence ne sont pas lus. VU (`_SerializeRequirement` @0xfffffe00092e1b04 : en-tête 16 o
/// recopié, longueur à +0xc de l'en-tête).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VpReply {
    pub satisfied: u32,
    pub req_type: u32,
    pub req_state: u32,
    pub req_data_len: u32,
}

fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// Lit une réponse VerifyPolicy (OOL B0a brut, ≥ 24 o). `None` si trop courte.
pub fn parse_vp_reply(b: &[u8]) -> Option<VpReply> {
    if b.len() < VP_REPLY_LEN {
        return None;
    }
    Some(VpReply { satisfied: le32(b, 0), req_type: le32(b, 4), req_state: le32(b, 8), req_data_len: le32(b, 0x10) })
}

// --- X2-C (`docs/x2c_match_context.md` §2.4) : VerifyPolicy « UserIdentificationWithBiometrics » ------------------------
// La commande a la forme J38 avec un autre nom ; 0x42 = longueur VUE sous macOS, le nom est DÉDUIT de cette longueur. La
// réponse de 0xb0 o est VUE par sa longueur seulement : ses offsets viennent du kext et n'ont jamais été lus dans une trace.

/// Politique biométrique sans paramètre, 32 caractères.
pub const POLICY_BIOMETRICS: &[u8; 32] = b"UserIdentificationWithBiometrics";
/// En-tête 8 + handle 16 + nom 32 + NUL + preflight u8 + u32 + nombre de paramètres u32 (0) = 0x42.
pub const VP_BIO_CMD_LEN: usize = SCRD_CMD_LEN + CTX_CREATE_HANDLE_LEN + POLICY_BIOMETRICS.len() + 1 + 1 + 4 + 4;
pub const VP_BIO_REPLY_LEN: usize = 0xb0;
/// Longueur annoncée (`+0x10`) des données de l'exigence, qui vont de `+0x14` à la fin.
pub const VP_BIO_DATA_LEN: u32 = 0x9c;
/// Exigence de type 3 et état 2 : ce que rend un contexte crédité par un doigt.
pub const VP_REQ_BIOMETRY: u32 = 3;
pub const VP_REQ_SATISFIED: u32 = 2;
/// X2-C : INIT, 2 ContextCreate, 4 VerifyPolicy, 2 ExternalizeContext. Pas un mot de plus.
pub const SCRD_MAX_WORDS_X2C: u8 = 9;

/// Cadre VerifyPolicy biométrique : preflight 0, usage maximal sans limite, 0 paramètre (comme J38).
pub fn verify_policy_bio_cmd(handle: &[u8; CTX_CREATE_HANDLE_LEN]) -> [u8; VP_BIO_CMD_LEN] {
    let mut f = [0u8; VP_BIO_CMD_LEN];
    f[..4].copy_from_slice(&SCRD_MAGIC.to_le_bytes());
    f[4..8].copy_from_slice(&[CAT_VERIFY_POLICY, CTX_CMD, CTX_SUBCMD, CTX_VERSION]);
    f[8..24].copy_from_slice(handle);
    let n = 24 + POLICY_BIOMETRICS.len();
    f[24..n].copy_from_slice(POLICY_BIOMETRICS);
    // f[n] = 0 : NUL ; f[n + 1] = 0 : preflight.
    f[n + 2..n + 6].copy_from_slice(&VP_MAX_USAGE_ANY.to_le_bytes());
    f
}

/// Tout ce qui sort d'une réponse de 0xb0 o. L'identité du gabarit (`+0x18`) n'est jamais lue, les deux valeurs de la base
/// ne sont que comparées.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VpBioReply {
    pub satisfied: bool,
    pub req_type: u32,
    pub req_state: u32,
    /// `+0x28` (16 o) égal à la réponse du sbio 0x33.
    pub catacomb_equal: bool,
    /// `+0x38` (32 o) égal à la réponse du sbio 0x36.
    pub db_equal: bool,
}

pub fn parse_vp_bio_reply(b: &[u8], catacomb: &[u8; 16], db_hash: &[u8; 32]) -> crate::Result<VpBioReply> {
    if b.len() != VP_BIO_REPLY_LEN {
        return Err(crate::Error::Unexpected("VerifyPolicy: reply is not 0xb0 bytes"));
    }
    if le32(b, 0x10) != VP_BIO_DATA_LEN {
        return Err(crate::Error::Unexpected("VerifyPolicy: requirement data length is not 0x9c"));
    }
    let satisfied = match le32(b, 0) {
        0 => false,
        1 => true,
        _ => return Err(crate::Error::Unexpected("VerifyPolicy: satisfied is neither 0 nor 1")),
    };
    Ok(VpBioReply {
        satisfied,
        req_type: le32(b, 4),
        req_state: le32(b, 8),
        catacomb_equal: b[0x28..0x38] == *catacomb,
        db_equal: b[0x38..0x58] == *db_hash,
    })
}

/// Les quatre opérations scrd que J38 ajoute, dans l'ordre macOS (trace ENR) : VP et EXT avant le 0x8c, puis VP et
/// EXT après.
pub const J38_OPS: usize = 4;
pub const J38_VP1: usize = 0;
pub const J38_EXT1: usize = 1;
pub const J38_VP2: usize = 2;
pub const J38_EXT2: usize = 3;

/// Issue d'une opération J38 (aucun octet secret : mot réponse + champs non secrets de VerifyPolicy).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct J38Op {
    pub sent: bool,
    pub replied: bool,
    pub info: u32,
    pub len: u16,
    pub vp: VpReply,
}

/// Taille d'une entrée du résumé J38 dans l'instantané d'un enregistrement (`sks_ipc::OUT_SNAP`).
pub const J38_ENTRY: usize = 0x1c;
/// Magie du résumé J38 (début de l'instantané).
pub const J38_MAGIC: [u8; 4] = *b"J38S";

/// Résumé des 4 opérations, encodé dans les `0x80` octets d'instantané d'un enregistrement : magie 4 o puis 4 entrées
/// de 0x1c o {sent u8, replied u8, len u16, info u32, satisfied, req_type, req_state, req_data_len, réservé u32}.
pub fn encode_j38(ops: &[J38Op; J38_OPS]) -> [u8; 0x80] {
    let mut s = [0u8; 0x80];
    s[..4].copy_from_slice(&J38_MAGIC);
    for (i, op) in ops.iter().enumerate() {
        let o = 4 + i * J38_ENTRY;
        s[o] = u8::from(op.sent);
        s[o + 1] = u8::from(op.replied);
        s[o + 2..o + 4].copy_from_slice(&op.len.to_le_bytes());
        s[o + 4..o + 8].copy_from_slice(&op.info.to_le_bytes());
        s[o + 8..o + 12].copy_from_slice(&op.vp.satisfied.to_le_bytes());
        s[o + 12..o + 16].copy_from_slice(&op.vp.req_type.to_le_bytes());
        s[o + 16..o + 20].copy_from_slice(&op.vp.req_state.to_le_bytes());
        s[o + 20..o + 24].copy_from_slice(&op.vp.req_data_len.to_le_bytes());
    }
    s
}

/// Inverse de [`encode_j38`]. `None` si la magie manque.
pub fn decode_j38(s: &[u8]) -> Option<[J38Op; J38_OPS]> {
    if s.len() < 4 + J38_OPS * J38_ENTRY || s[..4] != J38_MAGIC {
        return None;
    }
    let mut ops = [J38Op::default(); J38_OPS];
    for (i, op) in ops.iter_mut().enumerate() {
        let o = 4 + i * J38_ENTRY;
        *op = J38Op {
            sent: s[o] != 0,
            replied: s[o + 1] != 0,
            len: u16::from_le_bytes([s[o + 2], s[o + 3]]),
            info: le32(s, o + 4),
            vp: VpReply { satisfied: le32(s, o + 8), req_type: le32(s, o + 12), req_state: le32(s, o + 16), req_data_len: le32(s, o + 20) },
        };
    }
    Some(ops)
}

/// Send gate for scrd: admits the words J20-A sends (INIT then ContextCreate), ONE at a time, each exactly once, ONLY
/// on EP 0x0a, and never more than `SCRD_MAX_WORDS` total. Mirrors the sks gates but hard-pins the endpoint to scrd and
/// is re-armed between the init and the command — so it can only ever admit those two armed words, in order, once each.
/// This is the defence-in-depth door for EP 0x0a.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrdCtxGate {
    armed: bool,
    word: Word,
    sent: u8,
    budget: u8,
}

impl ScrdCtxGate {
    /// A gate that admits nothing.
    pub const fn closed() -> Self {
        ScrdCtxGate { armed: false, word: Word::new(0, 0, 0, 0, 0), sent: 0, budget: SCRD_MAX_WORDS }
    }
    /// J38 : même porte, budget `budget` mots (plafonné à `SCRD_MAX_WORDS_J38`).
    pub const fn closed_with_budget(budget: u8) -> Self {
        let b = if budget > SCRD_MAX_WORDS_J38 { SCRD_MAX_WORDS_J38 } else { budget };
        ScrdCtxGate { armed: false, word: Word::new(0, 0, 0, 0, 0), sent: 0, budget: b }
    }
    /// X2-C : même porte, budget fixe de `SCRD_MAX_WORDS_X2C` mots.
    pub const fn closed_x2c() -> Self {
        ScrdCtxGate { armed: false, word: Word::new(0, 0, 0, 0, 0), sent: 0, budget: SCRD_MAX_WORDS_X2C }
    }
    /// Arms the gate for exactly `word` (must be on EP 0x0a, else it will never admit). No effect once the budget of
    /// `SCRD_MAX_WORDS` is spent (fail-closed).
    pub fn arm(&mut self, word: Word) {
        if self.sent < self.budget {
            self.armed = true;
            self.word = word;
        }
    }
    /// `true` (and the slot is consumed) iff `w` is on EP 0x0a, equals the currently armed word, and the budget is not
    /// spent — the first time this exact word is presented.
    pub fn admit(&mut self, w: &Word) -> bool {
        let ok = self.armed && self.sent < self.budget && self.word.ep == EP_SCRD && *w == self.word;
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
        // ContextCreate frame: VU header `44 52 43 53 24 00 00 01` + session UID u32 LE (VU §13). uid 1000 = E8 03 00 00.
        assert_eq!(context_create_cmd(1000), [0x44, 0x52, 0x43, 0x53, 0x24, 0x00, 0x00, 0x01, 0xe8, 0x03, 0x00, 0x00]);
        assert_eq!(context_create_cmd(502), [0x44, 0x52, 0x43, 0x53, 0x24, 0x00, 0x00, 0x01, 0xf6, 0x01, 0x00, 0x00]);
        assert_eq!(CTX_CREATE_CMD_LEN, 12);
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
        // ContextCreate = {ep 0x0a, TAG 3, length 12 (VU §13 : 8-byte header + 4-byte UID), DATA 0}.
        assert_eq!(scrd_word(TAG_CMD, CTX_CREATE_CMD_LEN), Word::new(0x0a, 0x03, 0x0c, 0x00, 0));
        // The key fix: the length is in bits 16-31 (type/param), NOT in DATA; DATA stays 0 (no transaction counter).
        let w = scrd_word(TAG_CMD, CTX_CREATE_CMD_LEN);
        assert_eq!(scrd_len(&w), 12);
        assert_eq!(w.data, 0);
        // A reply-sized length 0x15 would encode as type 0x15, param 0.
        assert_eq!(scrd_word(TAG_CMD, CTX_CREATE_REPLY_LEN), Word::new(0x0a, 0x03, 0x15, 0x00, 0));
        assert_eq!((TAG_INIT, TAG_CMD), (1, 3));
    }

    #[test]
    fn reply_matching_and_handle() {
        // Reply: EP 0x0a, TAG 3 (echo, NOT |0x80). VU J20-A: the actual ERROR reply word is `0a 03 00 40 5e 00 00 00`
        // — info (DATA) = 0x5e = 94 (SEP error), length16 = 0x4000 is a non-significant echo. Matcher keys on EP+TAG.
        assert!(is_scrd_reply(&Word::new(0x0a, 0x03, 0x00, 0x40, 0x5e))); // the VU J20-A ContextCreate ERROR reply
        assert_eq!(scrd_reply_info(&Word::new(0x0a, 0x03, 0x00, 0x40, 0x5e)), 94); // info != 0 → error
        assert_eq!(scrd_reply_info(&Word::new(0x0a, 0x03, 0x15, 0x00, 0)), 0); // info == 0 → success (handle in OOL)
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
    fn j37_macos_tag_envelope() {
        // VU trace 20261206-012002 : ContextCreate = `> EP 0x0a TAG 0x01 TYPE 0x0c` → `< EP 0x0a TAG 0x01 TYPE 0x15 DATA 0`.
        assert_eq!(scrd_word(TAG_CMD_MACOS, CTX_CREATE_CMD_LEN), Word::new(0x0a, 0x01, 0x0c, 0x00, 0));
        let rep = Word::new(0x0a, 0x01, 0x15, 0x00, 0);
        assert!(is_scrd_reply_tag(&rep, TAG_CMD_MACOS) && scrd_len(&rep) == CTX_CREATE_REPLY_LEN as u16 && scrd_reply_info(&rep) == 0);
        assert!(!is_scrd_reply_tag(&rep, TAG_CMD) && !is_scrd_reply(&rep));
        assert!(!is_scrd_reply_tag(&Word::new(0x12, 0x01, 0x15, 0, 0), TAG_CMD_MACOS));
        // Même mot que l'INIT au TAG près : seule la longueur les distingue (INIT 8, ContextCreate 12).
        assert_eq!(scrd_word(TAG_INIT, SCRD_CMD_LEN).tag, scrd_word(TAG_CMD_MACOS, CTX_CREATE_CMD_LEN).tag);
        assert_ne!(scrd_word(TAG_INIT, SCRD_CMD_LEN), scrd_word(TAG_CMD_MACOS, CTX_CREATE_CMD_LEN));
    }

    #[test]
    fn j38_frames_match_macos_lengths() {
        // Longueurs VUES dans la trace ENR : `> TAG 1 TYPE 0x33` → `< 0x18` et `> TAG 1 TYPE 0x18` → `< 0`.
        assert_eq!((VP_CMD_LEN, VP_REPLY_LEN, EXT_CMD_LEN, EXT_REPLY_LEN), (0x33, 0x18, 0x18, 0));
        let h: [u8; 16] = core::array::from_fn(|i| 0xa0 + i as u8);
        let vp = verify_policy_cmd(&h, false, VP_MAX_USAGE_ANY);
        assert_eq!(&vp[..8], &[0x44, 0x52, 0x43, 0x53, 0x03, 0x00, 0x00, 0x01]);
        assert_eq!(&vp[8..24], &h);
        assert_eq!(&vp[24..41], b"TouchIdEnrollment");
        assert_eq!(vp[41], 0, "NUL");
        assert_eq!(vp[42], 0, "preflight = 0");
        assert_eq!(&vp[43..47], &[0xff; 4], "maxCredentialUsageCount = -1");
        assert_eq!(&vp[47..51], &[0; 4], "0 paramètre");
        assert_eq!(verify_policy_cmd(&h, true, 7)[42], 1);
        assert_eq!(&verify_policy_cmd(&h, true, 7)[43..47], &[7, 0, 0, 0]);
        let ext = externalize_cmd(&h);
        assert_eq!(&ext[..8], &[0x44, 0x52, 0x43, 0x53, 0x13, 0x00, 0x00, 0x01]);
        assert_eq!(&ext[8..], &h);
        // Enveloppes : mêmes mots que macOS (TAG 1, longueur en bits 16-31, DATA 0).
        assert_eq!(scrd_word(TAG_CMD_MACOS, VP_CMD_LEN), Word::new(0x0a, 0x01, 0x33, 0x00, 0));
        assert_eq!(scrd_word(TAG_CMD_MACOS, EXT_CMD_LEN), Word::new(0x0a, 0x01, 0x18, 0x00, 0));
        assert_eq!(SCRD_MAX_CMD_LEN, 51);
    }

    #[test]
    fn j38_vp_reply_and_summary_roundtrip() {
        let mut r = [0u8; 24];
        r[0] = 1; // satisfied
        r[4] = 1; // type
        r[8] = 2; // state
        r[0x10] = 4; // data len
        r[0x14..].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let v = parse_vp_reply(&r).unwrap();
        assert_eq!(v, VpReply { satisfied: 1, req_type: 1, req_state: 2, req_data_len: 4 });
        assert!(parse_vp_reply(&r[..23]).is_none());
        let mut ops = [J38Op::default(); J38_OPS];
        ops[J38_VP1] = J38Op { sent: true, replied: true, info: 0, len: 0x18, vp: v };
        ops[J38_EXT1] = J38Op { sent: true, replied: true, info: 0xffff_ffff, len: 0, vp: VpReply::default() };
        let s = encode_j38(&ops);
        assert_eq!(decode_j38(&s).unwrap(), ops);
        // Les 4 o de données de l'exigence ne sont jamais recopiés dans le résumé.
        assert!(!s.windows(4).any(|w| w == [0xde, 0xad, 0xbe, 0xef]));
        assert!(decode_j38(&[0u8; 0x80]).is_none());
    }

    #[test]
    fn j38_gate_budget_six() {
        let mut g = ScrdCtxGate::closed_with_budget(SCRD_MAX_WORDS_J38);
        let words = [
            scrd_word(TAG_INIT, SCRD_CMD_LEN),
            scrd_word(TAG_CMD_MACOS, CTX_CREATE_CMD_LEN),
            scrd_word(TAG_CMD_MACOS, VP_CMD_LEN),
            scrd_word(TAG_CMD_MACOS, EXT_CMD_LEN),
            scrd_word(TAG_CMD_MACOS, VP_CMD_LEN),
            scrd_word(TAG_CMD_MACOS, EXT_CMD_LEN),
        ];
        for w in &words {
            assert!(!g.admit(w), "non armé");
            g.arm(*w);
            assert!(g.admit(w));
            assert!(!g.admit(w), "une fois");
        }
        assert_eq!(g.sent(), 6);
        g.arm(words[2]);
        assert!(!g.admit(&words[2]), "pas de 7e mot");
        assert_eq!(ScrdCtxGate::closed_with_budget(200), ScrdCtxGate::closed_with_budget(6));
        // La porte J20-A/J37 garde son budget de 2.
        let mut g2 = ScrdCtxGate::closed();
        g2.arm(words[0]);
        assert!(g2.admit(&words[0]));
        g2.arm(words[1]);
        assert!(g2.admit(&words[1]));
        g2.arm(words[2]);
        assert!(!g2.admit(&words[2]));
    }

    #[test]
    fn gate_admits_init_then_create_once_each() {
        let mut g = ScrdCtxGate::closed();
        let init = scrd_word(TAG_INIT, SCRD_CMD_LEN);
        let ctx = scrd_word(TAG_CMD, CTX_CREATE_CMD_LEN);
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

    #[test]
    fn x2c_biometric_policy_frame_reply_and_budget() {
        assert_eq!((VP_BIO_CMD_LEN, VP_BIO_REPLY_LEN), (0x42, 0xb0));
        let f = verify_policy_bio_cmd(&[0x5a; 16]);
        assert_eq!(f[..8], [0x44, 0x52, 0x43, 0x53, 3, 0, 0, 1]);
        assert!(f[8..24] == [0x5a; 16] && &f[24..56] == b"UserIdentificationWithBiometrics" && f[56..58] == [0, 0]);
        assert!(f[58..62] == [0xff; 4] && f[62..] == [0; 4]);
        let mut r = [0u8; VP_BIO_REPLY_LEN];
        (r[0], r[4], r[8], r[0x10]) = (1, 3, 2, 0x9c);
        r[0x28..0x38].fill(0xc1);
        r[0x38..0x58].fill(0xd2);
        let ok = VpBioReply { satisfied: true, req_type: 3, req_state: 2, catacomb_equal: true, db_equal: true };
        assert_eq!(parse_vp_bio_reply(&r, &[0xc1; 16], &[0xd2; 32]), Ok(ok));
        // Chaque octet compte dans les comparaisons ; le reste, gabarit compris, ne change rien.
        for i in 0x14..VP_BIO_REPLY_LEN {
            let mut x = r;
            x[i] ^= 1;
            let want = VpBioReply { catacomb_equal: !(0x28..0x38).contains(&i), db_equal: !(0x38..0x58).contains(&i), ..ok };
            assert_eq!(parse_vp_bio_reply(&x, &[0xc1; 16], &[0xd2; 32]), Ok(want), "{i:#x}");
        }
        for (i, v) in [(0, 2), (1, 1), (0x10, 0x9b), (0x11, 1)] {
            let mut x = r;
            x[i] = v;
            assert!(parse_vp_bio_reply(&x, &[0xc1; 16], &[0xd2; 32]).is_err());
        }
        assert!(parse_vp_bio_reply(&r[..0xaf], &[0xc1; 16], &[0xd2; 32]).is_err());
        let mut g = ScrdCtxGate::closed_x2c();
        let w = scrd_word(TAG_CMD_MACOS, VP_BIO_CMD_LEN);
        for _ in 0..9 {
            g.arm(w);
            assert!(g.admit(&w) && !g.admit(&w));
        }
        g.arm(w);
        assert!(!g.admit(&w), "pas de 10e mot");
    }
}
