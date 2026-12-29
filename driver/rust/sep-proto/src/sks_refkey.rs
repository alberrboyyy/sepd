//! SKS (EP 0x12) `perform_operation` (TAG 0x22) on ONE symmetric key created inside the SEP: `oc` (create), `oe`
//! (encrypt), `od` (decrypt). Codec of experiments X2-A / X2-B (`docs/x2_refkey_protocol.md`). NOTHING here has been
//! played on hardware. No allocation, no `std` (meant to be included as is by the kernel module, like `sks_keybag`).
//!
//! `source: trace` = `traces/20261206-012002…` (ENR: `oc` L7283/L7285, `oe` L7287/L7289) and `traces/20261206-015145…`
//! (2F, after a reboot: `od` L3277/L3279). Written from those bytes and from the field names of `docs/sks_protocol.md`
//! §2; nothing is copied from Apple code. Scalars of the IPC frame are little-endian, the blob is DER.
//!
//! Request (OOL A), word `> EP 0x12 TAG 0x22 TYPE txn PARAM 0 DATA len<<16`:
//!
//! | off  | size | field                          | value here                                              |
//! |------|------|--------------------------------|---------------------------------------------------------|
//! | 0x00 | 0x54 | IPC v2 header + SHA-256/16     | as every other EP 0x12 frame (`sks_ipc`)                |
//! | 0x54 | 4    | state                          | 0                                                       |
//! | 0x58 | 8    | session (u64)                  | same as the rest of the keybag chain                    |
//! | 0x60 | 4    | keybag handle                  | 0xfffffc18 (-1000), the only one this codec can write   |
//! | 0x64 | 4    | caller word                    | 0 (VU for the three operations)                         |
//! | 0x68 | 4    | DER length                     |                                                         |
//! | 0x6c | n    | DER SET, then zeros up to 4    |                                                         |
//!
//! DER: a SET of SEQUENCE { UTF8String key, value }, top-level keys in lexicographic order:
//!   - `oc` = { [acmh OCT16], bc = 10, ed = { acl }, kt = 0, o = "oc" }
//!   - `oe` = { [acmh OCT16], d = OCT32, o = "oe", rk = <whole `oc` reply> }
//!   - `od` = { [acmh OCT16], d = <whole `oe` reply>, o = "od", rk = <whole `oc` reply> }
//!
//! Reply (OOL B), word `< EP 0x12 TAG 0xa2 TYPE txn PARAM s DATA len<<16`: header, state @0x54, DER length @0x58, DER
//! @0x5c, zeros up to 4. A refusal has TWO possible places: PARAM (signed, no body) or, with PARAM 0, the state @0x54
//! (the AP codec drops the body when it is not 0, `source: kext`). Neither was ever seen on TAG 0x22.
//!
//! Limited by construction: one handle, class 10, key type 0, two rules only (`dacl: TRUE`, or `od` under `cbio`), and
//! 32 CONSTANT test bytes as data. No `Debug` output of this module prints a key blob, a token or a rule value.
use crate::hash::Sha256;
use crate::sks_ipc::{
    cdhash_kind, frame_digest, CdhashKind, GetcapFields, CDHASH_LEN, DIGEST_LEN, EP_SKS, HDR_LEN_AP, OFF_ARG,
    OFF_CDHASH, OFF_DIGEST, OFF_F20, OFF_FLAGS, OFF_HLEN, OFF_STATE, OFF_TS, OFF_UID, OFF_UNIQUEID, OFF_VERSION,
    OFF_X48,
};
use crate::sks_keybag::{neg_uid, KeybagFields, HDR_VERSION_V2};
use crate::word::Word;
use crate::{Error, Result};

/// IPC operation code of `perform_operation` = TAG of the request word.
pub const OP_PERFORM_OPERATION: u8 = 0x22;
pub const REFKEY_REPLY_TAG: u8 = OP_PERFORM_OPERATION | 0x80; // 0xa2
/// The only keybag handle this codec writes: our native keybag, uid 1000.
pub const REFKEY_HANDLE: u32 = neg_uid(1000); // 0xfffffc18
pub const OFF_RK_SESSION: usize = OFF_ARG; // 0x58
pub const OFF_RK_HANDLE: usize = 0x60;
pub const OFF_RK_CALLER: usize = 0x64;
pub const OFF_RK_DERLEN: usize = 0x68;
pub const OFF_RK_DER: usize = 0x6c;
/// Caller word: 0 in the `oc`/`oe`/`od` captures (1 and 3 exist for other callers, `docs/x2_refkey_protocol.md` §2).
pub const RK_CALLER: u32 = 0;
/// Offsets in the reply (OOL B).
pub const OFF_RK_RESP_DERLEN: usize = 0x58;
pub const OFF_RK_RESP_DER: usize = 0x5c;

/// `bc` and `kt` of the captured symmetric key.
pub const RK_CLASS: u8 = 10;
pub const RK_KEY_TYPE: u8 = 0;
pub const ACMH_LEN: usize = 16;
/// Length of the data to encrypt (the only one seen) and of its encrypted form (`d` of the `oe` reply).
pub const RK_DATA_LEN: usize = 32;
pub const RK_CIPHER_LEN: usize = 64;
/// The ONLY data this codec encrypts: public test bytes, never a real secret.
pub const REFKEY_TEST_DATA: [u8; RK_DATA_LEN] = *b"X2-CONSTANTE-DE-TEST-SANS-SECRET";

/// DER length of a key blob (`oc` reply) with the open rule (VU 0xcd) and with the `cbio` rule (computed).
pub const RK_BLOB_LEN_OPEN: usize = 0xcd;
pub const RK_BLOB_LEN_BIO: usize = 0x12f;
/// DER length of the `oe` reply (VU).
pub const RK_ENC_LEN: usize = 0x7a;
/// Offset of the value of `tag` in the `oe` reply: SET header, SEQUENCE header, UTF8String "tag", OCTET STRING header.
const RK_ENC_TAG_OFF: usize = 2 + 2 + 5 + 2;
/// Largest request (`od`, `cbio` rule, with acmh) and largest reply (`oc`, `cbio` rule).
pub const REFKEY_REQ_MAX: usize = 0x24c;
pub const REFKEY_REPLY_MAX: usize = 0x18c;

const T_BOOL: u8 = 0x01;
const T_INT: u8 = 0x02;
const T_OCT: u8 = 0x04;
const T_UTF8: u8 = 0x0c;
const T_SEQ: u8 = 0x30;
const T_SET: u8 = 0x31;
/// Content of a BOOLEAN true as macOS writes it (0x01, not 0xff).
const DER_TRUE: &[u8] = &[1];

fn le32(b: &[u8], o: usize) -> Result<u32> {
    b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]])).ok_or(Error::Short)
}
fn le64(b: &[u8], o: usize) -> Result<u64> {
    let s = b.get(o..o + 8).ok_or(Error::Short)?;
    Ok(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}
const fn align4(n: usize) -> usize {
    (n + 3) & !3
}
fn array<const N: usize>(s: &[u8], what: &'static str) -> Result<[u8; N]> {
    if s.len() != N {
        return Err(Error::OutOfRange(what, s.len() as u64));
    }
    let mut o = [0u8; N];
    o.copy_from_slice(s);
    Ok(o)
}

// --- DER ---------------------------------------------------------------------------------------------------------

/// DER writer filling a buffer from its END (so that every length is known when its header is written).
struct Rev<'a> {
    b: &'a mut [u8],
    p: usize,
    full: bool,
}

impl<'a> Rev<'a> {
    fn new(b: &'a mut [u8]) -> Self {
        let p = b.len();
        Rev { b, p, full: false }
    }
    fn raw(&mut self, s: &[u8]) {
        if s.len() > self.p {
            self.full = true;
            return;
        }
        self.p -= s.len();
        self.b[self.p..self.p + s.len()].copy_from_slice(s);
    }
    /// Header of the element whose content is everything written since position `end`.
    fn close(&mut self, tag: u8, end: usize) {
        let n = end - self.p;
        if n < 0x80 {
            self.raw(&[tag, n as u8]);
        } else if n < 0x100 {
            self.raw(&[tag, 0x81, n as u8]);
        } else {
            self.raw(&[tag, 0x82, (n >> 8) as u8, n as u8]);
        }
    }
    /// SEQUENCE { UTF8 `key`, value }, the value being already written since `end`.
    fn key(&mut self, key: &str, end: usize) {
        self.raw(key.as_bytes());
        self.raw(&[T_UTF8, key.len() as u8]);
        self.close(T_SEQ, end);
    }
    fn prim(&mut self, key: &str, tag: u8, v: &[u8]) {
        let end = self.p;
        self.raw(v);
        self.close(tag, end);
        self.key(key, end);
    }
    fn der(&mut self, key: &str, v: &[u8]) {
        let end = self.p;
        self.raw(v);
        self.key(key, end);
    }
    /// Moves the result to the front of the buffer, zeroes the rest, returns the length.
    fn finish(self) -> Result<usize> {
        if self.full {
            return Err(Error::Short);
        }
        let n = self.b.len() - self.p;
        self.b.copy_within(self.p.., 0);
        self.b[n..].fill(0);
        Ok(n)
    }
}

/// Strict DER reader over one constructed content: elements in the expected order, minimal lengths, no leftover.
struct Rd<'a> {
    b: &'a [u8],
    o: usize,
}

impl<'a> Rd<'a> {
    fn new(b: &'a [u8]) -> Self {
        Rd { b, o: 0 }
    }
    /// Next element: (tag, content, whole element).
    fn next(&mut self) -> Result<(u8, &'a [u8], &'a [u8])> {
        let b = self.b.get(self.o..).ok_or(Error::Short)?;
        let at = |i: usize| b.get(i).copied().ok_or(Error::Short);
        let tag = at(0)?;
        let l = usize::from(at(1)?);
        let (h, n) = match l {
            0..=0x7f => (2, l),
            0x81 => (3, usize::from(at(2)?)),
            0x82 => (4, usize::from(at(2)?) << 8 | usize::from(at(3)?)),
            _ => return Err(Error::Unexpected("DER length form")),
        };
        if (h == 3 && n < 0x80) || (h == 4 && n < 0x100) {
            return Err(Error::Unexpected("DER length not minimal"));
        }
        let whole = b.get(..h + n).ok_or(Error::Short)?;
        self.o += h + n;
        Ok((tag, &whole[h..], whole))
    }
    fn expect(&mut self, tag: u8) -> Result<&'a [u8]> {
        let (t, v, _) = self.next()?;
        if t == tag { Ok(v) } else { Err(Error::OutOfRange("DER tag", u64::from(t))) }
    }
    fn end(&self) -> Result<()> {
        if self.o == self.b.len() { Ok(()) } else { Err(Error::Unexpected("DER bytes after the last expected element")) }
    }
    /// Next pair, which must carry `key`: (content of the value, whole value), the value having tag `tag`.
    fn pair(&mut self, key: &str, tag: u8) -> Result<(&'a [u8], &'a [u8])> {
        let mut s = Rd::new(self.expect(T_SEQ)?);
        if s.expect(T_UTF8)? != key.as_bytes() {
            return Err(Error::Unexpected("DER key"));
        }
        let (t, v, whole) = s.next()?;
        s.end()?;
        if t == tag { Ok((v, whole)) } else { Err(Error::OutOfRange("DER value tag", u64::from(t))) }
    }
    fn fixed(&mut self, key: &str, tag: u8, want: &[u8]) -> Result<()> {
        if self.pair(key, tag)?.0 == want { Ok(()) } else { Err(Error::Unexpected("DER constant field")) }
    }
    fn oct<const N: usize>(&mut self, key: &str) -> Result<[u8; N]> {
        array(self.pair(key, T_OCT)?.0, "DER OCTET STRING length")
    }
}

/// Content of the single SET that must span exactly `b`.
fn whole_set(b: &[u8]) -> Result<&[u8]> {
    let mut r = Rd::new(b);
    let v = r.expect(T_SET)?;
    r.end()?;
    Ok(v)
}

// --- rule (ed = { acl }) -----------------------------------------------------------------------------------------

/// Values of the biometric rule: `pbioc` (16 bytes, believed = sbio 0x33 reply) and `pbioh` (32 bytes, believed = sbio
/// 0x36 reply). The equality is DEDUCED (names and lengths), never observed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BioRule {
    catacomb: [u8; 16],
    db_hash: [u8; 32],
}

impl BioRule {
    /// Refuses all-zero values: that is what 0x33 returns for a user without any template (VU ENR L576).
    pub fn new(catacomb: &[u8; 16], db_hash: &[u8; 32]) -> Result<Self> {
        if *catacomb == [0; 16] || *db_hash == [0; 32] {
            return Err(Error::Unexpected("cbio rule with an all-zero value (no enrolled template?)"));
        }
        Ok(BioRule { catacomb: *catacomb, db_hash: *db_hash })
    }
    pub fn catacomb(&self) -> &[u8; 16] {
        &self.catacomb
    }
    pub fn db_hash(&self) -> &[u8; 32] {
        &self.db_hash
    }
}

/// The two rules this codec can write or accept.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RefkeyAcl {
    /// `{ dacl: TRUE }` (VU).
    Open,
    /// `{ od: { cbio: { pbioc, pbioh } }, odel: TRUE, oe: TRUE }` (DEDUCED, never seen on the wire).
    Bio(BioRule),
}

impl core::fmt::Debug for RefkeyAcl {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            RefkeyAcl::Open => "dacl",
            RefkeyAcl::Bio(_) => "od:cbio",
        })
    }
}

/// Writes the pair `ed = { acl = {…} }`.
fn put_ed(w: &mut Rev<'_>, acl: &RefkeyAcl) {
    let end = w.p;
    match acl {
        RefkeyAcl::Open => w.prim("dacl", T_BOOL, DER_TRUE),
        RefkeyAcl::Bio(r) => {
            w.prim("oe", T_BOOL, DER_TRUE);
            w.prim("odel", T_BOOL, DER_TRUE);
            let od = w.p;
            w.prim("pbioh", T_OCT, &r.db_hash);
            w.prim("pbioc", T_OCT, &r.catacomb);
            w.close(T_SET, od);
            w.key("cbio", od);
            w.close(T_SET, od);
            w.key("od", od);
        }
    }
    w.close(T_SET, end);
    w.key("acl", end);
    w.close(T_SET, end);
    w.key("ed", end);
}

/// Reads the content of the `ed` SET: exactly one of the two rules.
fn read_ed(v: &[u8]) -> Result<RefkeyAcl> {
    let mut e = Rd::new(v);
    let acl = e.pair("acl", T_SET)?.0;
    e.end()?;
    let mut a = Rd::new(acl);
    if a.fixed("dacl", T_BOOL, DER_TRUE).is_ok() {
        a.end()?;
        return Ok(RefkeyAcl::Open);
    }
    let mut a = Rd::new(acl);
    let mut c = Rd::new(a.pair("od", T_SET)?.0);
    let mut p = Rd::new(c.pair("cbio", T_SET)?.0);
    c.end()?;
    let rule = BioRule::new(&p.oct("pbioc")?, &p.oct("pbioh")?)?;
    p.end()?;
    a.fixed("odel", T_BOOL, DER_TRUE)?;
    a.fixed("oe", T_BOOL, DER_TRUE)?;
    a.end()?;
    Ok(RefkeyAcl::Bio(rule))
}

// --- opaque objects returned by the SEP --------------------------------------------------------------------------

/// Key blob = the whole DER of an `oc` reply, `{ rk = {…}, ed = { acl } }`, used verbatim as `rk` of `oe` / `od`. The
/// key itself is wrapped by the SEP; the blob is still treated as confidential (never printed).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RefkeyBlob {
    b: [u8; RK_BLOB_LEN_BIO],
    len: usize,
    acl: RefkeyAcl,
}

impl core::fmt::Debug for RefkeyBlob {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "RefkeyBlob({:#x} bytes, {:?})", self.len, self.acl)
    }
}

impl RefkeyBlob {
    /// Strict parse: inner fields bid(4) rko=0 kt=0 wk(40) bc=10 kv=2 kid(16) rkm(32) in the order seen, then `ed`.
    pub fn parse(b: &[u8]) -> Result<Self> {
        let mut o = Rd::new(whole_set(b)?);
        let mut r = Rd::new(o.pair("rk", T_SET)?.0);
        r.oct::<4>("bid")?;
        r.fixed("rko", T_INT, &[0])?;
        r.fixed("kt", T_INT, &[RK_KEY_TYPE])?;
        r.oct::<40>("wk")?;
        r.fixed("bc", T_INT, &[RK_CLASS])?;
        r.fixed("kv", T_INT, &[2])?;
        r.oct::<16>("kid")?;
        r.oct::<32>("rkm")?;
        r.end()?;
        let acl = read_ed(o.pair("ed", T_SET)?.0)?;
        o.end()?;
        let mut out = [0u8; RK_BLOB_LEN_BIO];
        out.get_mut(..b.len()).ok_or(Error::Short)?.copy_from_slice(b);
        Ok(RefkeyBlob { b: out, len: b.len(), acl })
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.b[..self.len]
    }
    pub fn acl(&self) -> &RefkeyAcl {
        &self.acl
    }
    /// First 8 bytes of the SHA-256 of the blob, for a journal line or to pin the blob in the kernel gate.
    pub fn sha8(&self) -> [u8; 8] {
        sha8(self.as_bytes())
    }
    /// Test (c) of X2-B: the SAME wrapped key with its `cbio` rule replaced by `dacl: TRUE`. The SEP must refuse it.
    /// Only defined for a `cbio` blob. The result has exactly the shape of a genuine open blob.
    pub fn with_rule_rewritten_open(&self) -> Result<Self> {
        if self.acl == RefkeyAcl::Open {
            return Err(Error::Unexpected("rule already open: nothing to rewrite"));
        }
        let inner = Rd::new(whole_set(self.as_bytes())?).pair("rk", T_SET)?.1;
        let mut b = [0u8; RK_BLOB_LEN_BIO];
        let mut w = Rev::new(&mut b);
        let end = w.p;
        put_ed(&mut w, &RefkeyAcl::Open);
        w.der("rk", inner);
        w.close(T_SET, end);
        let n = w.finish()?;
        RefkeyBlob::parse(&b[..n])
    }
}

/// Encrypted data = the whole DER of an `oe` reply, `{ tag(16), iv(16), d(64) }`, used verbatim as `d` of `od`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RefkeyEnc([u8; RK_ENC_LEN]);

impl core::fmt::Debug for RefkeyEnc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RefkeyEnc")
    }
}

impl RefkeyEnc {
    pub fn parse(b: &[u8]) -> Result<Self> {
        let mut r = Rd::new(whole_set(b)?);
        r.oct::<16>("tag")?;
        r.oct::<16>("iv")?;
        r.oct::<RK_CIPHER_LEN>("d")?;
        r.end()?;
        Ok(RefkeyEnc(array(b, "encrypted data length")?))
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    /// Same use as `RefkeyBlob::sha8`.
    pub fn sha8(&self) -> [u8; 8] {
        sha8(&self.0)
    }
    /// Witness N1 of X2-B: the same encrypted data with the lowest bit of the first byte of `tag` changed. The SEP must
    /// refuse it: its answer is the code of a damaged data.
    pub fn with_tag_bit_flipped(&self) -> Result<Self> {
        let mut b = self.0;
        b[RK_ENC_TAG_OFF] ^= 1;
        RefkeyEnc::parse(&b)
    }
}

pub fn sha8(b: &[u8]) -> [u8; 8] {
    let mut s = Sha256::new();
    s.update(b);
    let mut o = [0u8; 8];
    o.copy_from_slice(&s.finalize()[..8]);
    o
}

// --- requests ----------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefkeyOp {
    Create,
    Encrypt,
    Decrypt,
}

/// ACM context handle (16 bytes, returned by scrd ContextCreate). `None` = no `acmh` pair at all.
pub type Acmh = Option<[u8; ACMH_LEN]>;

/// Operation-specific part of a request.
enum Body<'a> {
    Create { acl: &'a RefkeyAcl },
    Encrypt { data: &'a [u8; RK_DATA_LEN], rk: &'a RefkeyBlob },
    Decrypt { enc: &'a RefkeyEnc, rk: &'a RefkeyBlob },
}

/// Writes the DER at the front of `out`, zeroes the rest, returns the DER length. Fields are written last to first.
fn put_der(out: &mut [u8], acmh: &Acmh, body: &Body<'_>) -> Result<usize> {
    let mut w = Rev::new(out);
    let end = w.p;
    match body {
        Body::Create { acl } => {
            w.prim("o", T_UTF8, b"oc");
            w.prim("kt", T_INT, &[RK_KEY_TYPE]);
            put_ed(&mut w, acl);
            w.prim("bc", T_INT, &[RK_CLASS]);
        }
        Body::Encrypt { data, rk } => {
            w.der("rk", rk.as_bytes());
            w.prim("o", T_UTF8, b"oe");
            w.prim("d", T_OCT, &data[..]);
        }
        Body::Decrypt { enc, rk } => {
            w.der("rk", rk.as_bytes());
            w.prim("o", T_UTF8, b"od");
            w.der("d", enc.as_bytes());
        }
    }
    if let Some(h) = acmh {
        w.prim("acmh", T_OCT, h);
    }
    w.close(T_SET, end);
    w.finish()
}

/// One complete request (OOL A), ready to be copied and announced by `word`.
#[derive(Clone, Copy)]
pub struct RefkeyFrame {
    b: [u8; REFKEY_REQ_MAX],
    len: usize,
}

impl RefkeyFrame {
    pub fn as_bytes(&self) -> &[u8] {
        &self.b[..self.len]
    }
    pub fn word(&self, txn: u8) -> Word {
        refkey_word(txn, self.len)
    }
}

/// Request word: TAG 0x22, TYPE = native transaction counter, DATA = length << 16.
pub const fn refkey_word(txn: u8, len: usize) -> Word {
    Word::new(EP_SKS, OP_PERFORM_OPERATION, txn, 0, (len as u32) << 16)
}

fn header_fields(f: &KeybagFields) -> GetcapFields {
    GetcapFields { ts_us: f.ts_us, uniqueid: f.uniqueid, uid: f.uid, cdhash: f.cdhash }
}

/// Header + fixed words + DER + digest. `handle` is a parameter only so that the tests can rebuild the captures.
fn build(f: &KeybagFields, session_y: u64, handle: u32, acmh: &Acmh, body: &Body<'_>) -> Result<RefkeyFrame> {
    let mut b = [0u8; REFKEY_REQ_MAX];
    let n = put_der(&mut b[OFF_RK_DER..], acmh, body)?;
    let len = align4(OFF_RK_DER + n);
    let mut put = |o: usize, s: &[u8]| b[o..o + s.len()].copy_from_slice(s);
    put(OFF_HLEN, &HDR_LEN_AP.to_le_bytes());
    put(OFF_VERSION, &HDR_VERSION_V2.to_le_bytes());
    put(OFF_TS, &f.ts_us.to_le_bytes());
    put(OFF_UNIQUEID, &f.uniqueid.to_le_bytes());
    put(OFF_UID, &f.uid.to_le_bytes());
    put(OFF_CDHASH, &f.cdhash);
    put(OFF_RK_SESSION, &session_y.to_le_bytes());
    put(OFF_RK_HANDLE, &handle.to_le_bytes());
    put(OFF_RK_CALLER, &RK_CALLER.to_le_bytes());
    put(OFF_RK_DERLEN, &(n as u32).to_le_bytes());
    let d = frame_digest(&b, HDR_VERSION_V2, OFF_STATE, len)?;
    b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
    Ok(RefkeyFrame { b, len })
}

/// `oc`: creates a symmetric key under `acl`.
pub fn encode_create(f: &KeybagFields, session_y: u64, acmh: &Acmh, acl: &RefkeyAcl) -> Result<RefkeyFrame> {
    build(f, session_y, REFKEY_HANDLE, acmh, &Body::Create { acl })
}

/// `oe`: encrypts `REFKEY_TEST_DATA`.
pub fn encode_encrypt(f: &KeybagFields, session_y: u64, acmh: &Acmh, rk: &RefkeyBlob) -> Result<RefkeyFrame> {
    build(f, session_y, REFKEY_HANDLE, acmh, &Body::Encrypt { data: &REFKEY_TEST_DATA, rk })
}

/// `od`: decrypts the result of `oe`. macOS adds an `ag` pair (access groups) here, which this codec does NOT send.
pub fn encode_decrypt(f: &KeybagFields, session_y: u64, acmh: &Acmh, rk: &RefkeyBlob, enc: &RefkeyEnc) -> Result<RefkeyFrame> {
    build(f, session_y, REFKEY_HANDLE, acmh, &Body::Decrypt { enc, rk })
}

/// What the gate reads back from a request. No `Debug`: `acmh` is a token.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RefkeyReq {
    pub fields: KeybagFields,
    pub session_y: u64,
    pub op: RefkeyOp,
    pub acmh: Acmh,
    /// Rule asked for (`oc`) or carried by the key blob (`oe`, `od`).
    pub acl: RefkeyAcl,
    /// Key blob of `oe` / `od`: the caller must compare it with the ones it knows (`docs/x2_refkey_protocol.md` §9).
    pub rk: Option<RefkeyBlob>,
    /// Encrypted data of `od`, to be compared the same way.
    pub enc: Option<RefkeyEnc>,
}

/// Parses the DER and rebuilds it: only the canonical encoding of one of the three operations passes.
fn read_der(der: &[u8]) -> Result<(RefkeyOp, Acmh, Option<[u8; RK_DATA_LEN]>, Option<RefkeyEnc>, Option<RefkeyBlob>, RefkeyAcl)> {
    let body = whole_set(der)?;
    let mut r = Rd::new(body);
    let acmh: Acmh = match r.oct::<ACMH_LEN>("acmh") {
        Ok(h) => Some(h),
        Err(_) => {
            r = Rd::new(body);
            None
        }
    };
    let start = r.o;
    let mut buf = [0u8; REFKEY_REQ_MAX];
    if r.fixed("bc", T_INT, &[RK_CLASS]).is_ok() {
        let acl = read_ed(r.pair("ed", T_SET)?.0)?;
        r.fixed("kt", T_INT, &[RK_KEY_TYPE])?;
        r.fixed("o", T_UTF8, b"oc")?;
        r.end()?;
        let n = put_der(&mut buf, &acmh, &Body::Create { acl: &acl })?;
        same(der, &buf[..n])?;
        return Ok((RefkeyOp::Create, acmh, None, None, None, acl));
    }
    r.o = start;
    let (op, data, enc) = match r.oct::<RK_DATA_LEN>("d") {
        Ok(d) => (RefkeyOp::Encrypt, Some(d), None),
        Err(_) => {
            r.o = start;
            (RefkeyOp::Decrypt, None, Some(RefkeyEnc::parse(r.pair("d", T_SET)?.1)?))
        }
    };
    r.fixed("o", T_UTF8, if op == RefkeyOp::Encrypt { b"oe" } else { b"od" })?;
    let rk = RefkeyBlob::parse(r.pair("rk", T_SET)?.1)?;
    r.end()?;
    let n = match (&data, &enc) {
        (Some(data), _) => put_der(&mut buf, &acmh, &Body::Encrypt { data, rk: &rk })?,
        (None, Some(enc)) => put_der(&mut buf, &acmh, &Body::Decrypt { enc, rk: &rk })?,
        (None, None) => return Err(Error::Unexpected("operation without data")),
    };
    same(der, &buf[..n])?;
    Ok((op, acmh, data, enc, Some(rk), rk.acl))
}

fn same(a: &[u8], b: &[u8]) -> Result<()> {
    if a == b { Ok(()) } else { Err(Error::Unexpected("DER is not the canonical encoding")) }
}

/// Kernel gate on a request written by userspace: exact lengths, every constant field, zero padding, canonical DER, one
/// of the two rules, test data only, handle -1000, v2 digest, cdhash in one of the two AP forms.
pub fn check_refkey_request(b: &[u8]) -> Result<RefkeyReq> {
    if b.len() > REFKEY_REQ_MAX {
        return Err(Error::OutOfRange("perform_operation request length", b.len() as u64));
    }
    let want32 = |o: usize, v: u32, what: &'static str| -> Result<()> {
        let x = le32(b, o)?;
        if x == v { Ok(()) } else { Err(Error::OutOfRange(what, u64::from(x))) }
    };
    want32(OFF_HLEN, HDR_LEN_AP, "header length (0x00) != 0x50")?;
    want32(OFF_VERSION, HDR_VERSION_V2, "header version (0x14) != 2")?;
    want32(OFF_FLAGS, 0, "flags (0x20) != 0")?;
    want32(OFF_STATE, 0, "state (0x54) != 0")?;
    want32(OFF_RK_HANDLE, REFKEY_HANDLE, "keybag handle (0x60) != -1000")?;
    want32(OFF_RK_CALLER, RK_CALLER, "caller word (0x64) != 0")?;
    if le64(b, OFF_F20)? != 0 || le64(b, OFF_X48)? != 0 {
        return Err(Error::Unexpected("header fields 0x24 / 0x4c != 0"));
    }
    let n = le32(b, OFF_RK_DERLEN)? as usize;
    let der = framed(b, OFF_RK_DER, n)?;
    let d = frame_digest(b, HDR_VERSION_V2, OFF_STATE, b.len())?;
    if b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN] != d {
        return Err(Error::Unexpected("digest (0x04) != SHA-256/16 of the documented v2 base"));
    }
    let fields = KeybagFields {
        ts_us: le64(b, OFF_TS)?,
        uniqueid: le64(b, OFF_UNIQUEID)?,
        uid: le32(b, OFF_UID)?,
        cdhash: array(&b[OFF_CDHASH..OFF_CDHASH + CDHASH_LEN], "cdhash")?,
    };
    if cdhash_kind(&header_fields(&fields)) == CdhashKind::Other {
        return Err(Error::Unexpected("cdhash (0x38) neither zeros nor SHA-1 of the unique id"));
    }
    let (op, acmh, data, enc, rk, acl) = read_der(der)?;
    if data.is_some_and(|d| d != REFKEY_TEST_DATA) {
        return Err(Error::Unexpected("oe data != the constant test bytes"));
    }
    Ok(RefkeyReq { fields, session_y: le64(b, OFF_RK_SESSION)?, op, acmh, acl, rk, enc })
}

/// The `n` DER bytes at `off`, which must end the frame `b` up to zero padding to 4.
fn framed(b: &[u8], off: usize, n: usize) -> Result<&[u8]> {
    if n > b.len() || align4(off + n) != b.len() {
        return Err(Error::OutOfRange("DER length vs frame length", n as u64));
    }
    if b[off + n..].iter().any(|&x| x != 0) {
        return Err(Error::Unexpected("padding after the DER != 0"));
    }
    Ok(&b[off..off + n])
}

// --- replies -----------------------------------------------------------------------------------------------------

/// Where the SEP put its refusal. Never seen on TAG 0x22: the numbers have no confirmed meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefkeyRefusal {
    /// PARAM of the reply word, signed; no body.
    Param(i8),
    /// PARAM 0 but state (OOL B 0x54) != 0, in a frame whose digest is right.
    State(u32),
}

/// A well-formed answer. Anything else is an `Err`: it proves NEITHER an acceptance NOR a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefkeyReply<T> {
    Accepted(T),
    Refused(RefkeyRefusal),
}

/// `true` iff `w` is the reply to our transaction `txn` (exact TAG 0xa2).
pub fn is_refkey_reply(w: &Word, txn: u8) -> bool {
    w.ep == EP_SKS && w.tag == REFKEY_REPLY_TAG && w.ty == txn
}

/// Checks the word and the frame, returns the DER. `snap` = OOL B, at least the announced length.
fn reply_der<'a>(w: &Word, txn: u8, snap: &'a [u8]) -> Result<RefkeyReply<&'a [u8]>> {
    if !is_refkey_reply(w, txn) {
        return Err(Error::Unexpected("not the reply to this perform_operation"));
    }
    // Bit 0 = "invalidate the state cache" (`source: kext`); every 0x22 reply seen carries 0.
    if w.data & 0xfffe != 0 {
        return Err(Error::OutOfRange("reply call flags", u64::from(w.data & 0xffff)));
    }
    let len = (w.data >> 16) as usize;
    if w.param != 0 {
        if len != 0 {
            return Err(Error::OutOfRange("refusal by PARAM with a body", len as u64));
        }
        return Ok(RefkeyReply::Refused(RefkeyRefusal::Param(w.param as i8)));
    }
    if len > REFKEY_REPLY_MAX || len % 4 != 0 {
        return Err(Error::OutOfRange("reply length", len as u64));
    }
    let b = snap.get(..len).ok_or(Error::Short)?;
    if le32(b, OFF_HLEN)? != HDR_LEN_AP || le32(b, OFF_VERSION)? != HDR_VERSION_V2 || le32(b, OFF_FLAGS)? != 0 {
        return Err(Error::Unexpected("reply header is not a plain v2 header"));
    }
    let state = le32(b, OFF_STATE)?;
    if b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN] != frame_digest(b, HDR_VERSION_V2, OFF_STATE, len)? {
        return Err(Error::Unexpected("reply digest"));
    }
    if state != 0 {
        return Ok(RefkeyReply::Refused(RefkeyRefusal::State(state)));
    }
    let n = le32(b, OFF_RK_RESP_DERLEN)? as usize;
    Ok(RefkeyReply::Accepted(framed(b, OFF_RK_RESP_DER, n)?))
}

/// `oc` reply. The returned rule must be the requested one, byte for byte.
pub fn decode_create_reply(w: &Word, txn: u8, snap: &[u8], asked: &RefkeyAcl) -> Result<RefkeyReply<RefkeyBlob>> {
    match reply_der(w, txn, snap)? {
        RefkeyReply::Refused(r) => Ok(RefkeyReply::Refused(r)),
        RefkeyReply::Accepted(der) => {
            let k = RefkeyBlob::parse(der)?;
            if k.acl != *asked {
                return Err(Error::Unexpected("the SEP returned another rule than the requested one"));
            }
            Ok(RefkeyReply::Accepted(k))
        }
    }
}

/// `oe` reply.
pub fn decode_encrypt_reply(w: &Word, txn: u8, snap: &[u8]) -> Result<RefkeyReply<RefkeyEnc>> {
    match reply_der(w, txn, snap)? {
        RefkeyReply::Refused(r) => Ok(RefkeyReply::Refused(r)),
        RefkeyReply::Accepted(der) => Ok(RefkeyReply::Accepted(RefkeyEnc::parse(der)?)),
    }
}

/// `od` reply: the DER is a bare OCTET STRING (no SET).
fn decode_clear(w: &Word, txn: u8, snap: &[u8]) -> Result<RefkeyReply<[u8; RK_DATA_LEN]>> {
    match reply_der(w, txn, snap)? {
        RefkeyReply::Refused(r) => Ok(RefkeyReply::Refused(r)),
        RefkeyReply::Accepted(der) => {
            let mut r = Rd::new(der);
            let v = array(r.expect(T_OCT)?, "clear data length")?;
            r.end()?;
            Ok(RefkeyReply::Accepted(v))
        }
    }
}

/// `od` reply: `Accepted(true)` = the test bytes came back; `Accepted(false)` = the SEP DID decrypt something else (for
/// X2-B that is still an acceptance, hence not an error). The clear bytes are never returned.
pub fn decode_decrypt_reply(w: &Word, txn: u8, snap: &[u8]) -> Result<RefkeyReply<bool>> {
    Ok(match decode_clear(w, txn, snap)? {
        RefkeyReply::Refused(r) => RefkeyReply::Refused(r),
        RefkeyReply::Accepted(v) => RefkeyReply::Accepted(v == REFKEY_TEST_DATA),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sks_ipc::cdhash_no_process;
    use std::path::Path;
    use std::vec::Vec;

    const Y: u64 = 1;
    const TXN: u8 = 9;

    fn fields() -> KeybagFields {
        KeybagFields { ts_us: 0x1234_5678, uniqueid: 7, uid: 1000, cdhash: cdhash_no_process(7) }
    }
    /// Synthetic rule: obviously not a real identifier.
    fn bio() -> RefkeyAcl {
        RefkeyAcl::Bio(BioRule::new(&[0xc1; 16], &[0xd2; 32]).unwrap())
    }
    /// Synthetic key blob with the documented shape.
    fn blob(acl: &RefkeyAcl) -> RefkeyBlob {
        let mut b = [0u8; RK_BLOB_LEN_BIO];
        let mut w = Rev::new(&mut b);
        let end = w.p;
        put_ed(&mut w, acl);
        let rk = w.p;
        w.prim("rkm", T_OCT, &[0x44; 32]);
        w.prim("kid", T_OCT, &[0x33; 16]);
        w.prim("kv", T_INT, &[2]);
        w.prim("bc", T_INT, &[10]);
        w.prim("wk", T_OCT, &[0x22; 40]);
        w.prim("kt", T_INT, &[0]);
        w.prim("rko", T_INT, &[0]);
        w.prim("bid", T_OCT, &[0x11; 4]);
        w.close(T_SET, rk);
        w.key("rk", rk);
        w.close(T_SET, end);
        let n = w.finish().unwrap();
        RefkeyBlob::parse(&b[..n]).unwrap()
    }
    fn enc() -> RefkeyEnc {
        let mut b = [0u8; RK_ENC_LEN];
        let mut w = Rev::new(&mut b);
        let end = w.p;
        w.prim("d", T_OCT, &[0x55; 64]);
        w.prim("iv", T_OCT, &[0x66; 16]);
        w.prim("tag", T_OCT, &[0x77; 16]);
        w.close(T_SET, end);
        assert_eq!(w.finish().unwrap(), RK_ENC_LEN);
        RefkeyEnc::parse(&b).unwrap()
    }
    fn redigest(b: &mut [u8]) {
        let d = frame_digest(b, 2, OFF_STATE, b.len()).unwrap();
        b[OFF_DIGEST..OFF_DIGEST + DIGEST_LEN].copy_from_slice(&d);
    }
    /// Synthetic reply frame around `der`.
    fn reply(state: u32, der: &[u8]) -> (Word, Vec<u8>) {
        let mut b = std::vec![0u8; align4(OFF_RK_RESP_DER + der.len())];
        b[OFF_HLEN..4].copy_from_slice(&HDR_LEN_AP.to_le_bytes());
        b[OFF_VERSION..OFF_VERSION + 4].copy_from_slice(&2u32.to_le_bytes());
        b[OFF_STATE..OFF_STATE + 4].copy_from_slice(&state.to_le_bytes());
        b[OFF_RK_RESP_DERLEN..OFF_RK_RESP_DERLEN + 4].copy_from_slice(&(der.len() as u32).to_le_bytes());
        b[OFF_RK_RESP_DER..OFF_RK_RESP_DER + der.len()].copy_from_slice(der);
        redigest(&mut b);
        (Word::new(EP_SKS, REFKEY_REPLY_TAG, TXN, 0, (b.len() as u32) << 16), b)
    }
    fn clear(v: &[u8; 32]) -> Vec<u8> {
        [&[T_OCT, 0x20][..], v].concat()
    }
    /// The six request shapes, with and without acmh.
    fn all_requests() -> Vec<RefkeyFrame> {
        let mut v = Vec::new();
        for acmh in [None, Some([0xa5; 16])] {
            for acl in [RefkeyAcl::Open, bio()] {
                v.push(encode_create(&fields(), Y, &acmh, &acl).unwrap());
                v.push(encode_encrypt(&fields(), Y, &acmh, &blob(&acl)).unwrap());
                v.push(encode_decrypt(&fields(), Y, &acmh, &blob(&acl), &enc()).unwrap());
            }
        }
        v
    }

    #[test]
    fn lengths_and_words() {
        let l: Vec<usize> = all_requests().iter().map(|f| f.as_bytes().len()).collect();
        assert_eq!(l, [0xa8, 0x174, 0x1cc, 0x108, 0x1d8, 0x230, 0xc0, 0x190, 0x1e8, 0x124, 0x1f4, REFKEY_REQ_MAX]);
        assert_eq!(blob(&RefkeyAcl::Open).as_bytes().len(), RK_BLOB_LEN_OPEN);
        assert_eq!(blob(&bio()).as_bytes().len(), RK_BLOB_LEN_BIO);
        assert_eq!(align4(OFF_RK_RESP_DER + RK_BLOB_LEN_BIO), REFKEY_REPLY_MAX);
        assert_eq!(REFKEY_HANDLE, 0xffff_fc18);
        assert_eq!(all_requests()[0].word(TXN), Word::new(0x12, 0x22, TXN, 0, 0x00a8_0000));
    }

    /// The `cbio` rule, byte for byte, against a hand-written encoding.
    #[test]
    fn bio_rule_bytes() {
        let f = encode_create(&fields(), Y, &None, &bio()).unwrap();
        let mut want = Vec::new();
        want.extend_from_slice(b"\x31\x81\x98\x30\x07\x0c\x02bc\x02\x01\x0a\x30\x7b\x0c\x02ed\x31\x75\x30\x73\x0c\x03acl\x31\x6c");
        want.extend_from_slice(b"\x30\x56\x0c\x02od\x31\x50\x30\x4e\x0c\x04cbio\x31\x46\x30\x19\x0c\x05pbioc\x04\x10");
        want.extend_from_slice(&[0xc1; 16]);
        want.extend_from_slice(b"\x30\x29\x0c\x05pbioh\x04\x20");
        want.extend_from_slice(&[0xd2; 32]);
        want.extend_from_slice(b"\x30\x09\x0c\x04odel\x01\x01\x01\x30\x07\x0c\x02oe\x01\x01\x01");
        want.extend_from_slice(b"\x30\x07\x0c\x02kt\x02\x01\x00\x30\x07\x0c\x01o\x0c\x02oc");
        assert!(f.as_bytes()[OFF_RK_DER..OFF_RK_DER + want.len()] == want[..]);
        assert_eq!(le32(f.as_bytes(), OFF_RK_DERLEN).unwrap() as usize, want.len());
    }

    #[test]
    fn requests_reread() {
        for (i, f) in all_requests().iter().enumerate() {
            let q = check_refkey_request(f.as_bytes()).unwrap();
            assert_eq!(q.op, [RefkeyOp::Create, RefkeyOp::Encrypt, RefkeyOp::Decrypt][i % 3]);
            assert_eq!(q.acl == RefkeyAcl::Open, i % 6 < 3);
            assert_eq!(q.acmh.is_some(), i >= 6);
            assert_eq!(q.rk.is_some(), i % 3 != 0);
            assert!(q.enc == (i % 3 == 2).then(enc));
            assert!(q.fields == fields() && q.session_y == Y);
        }
    }

    /// Every single-byte change is refused by the digest; with the digest recomputed, only the opaque bytes and the
    /// contextual fields may change.
    #[test]
    fn requests_mutated_or_truncated() {
        for f in all_requests() {
            let good = f.as_bytes();
            let base = check_refkey_request(good).unwrap();
            for o in 0..good.len() {
                let mut b = good.to_vec();
                b[o] ^= 0x01;
                assert!(check_refkey_request(&b).is_err(), "offset {o:#x} without digest");
                redigest(&mut b);
                if let Ok(q) = check_refkey_request(&b) {
                    let context = (OFF_DIGEST..OFF_VERSION).contains(&o)
                        || (OFF_TS..OFF_FLAGS).contains(&o)
                        || (OFF_UID..OFF_CDHASH).contains(&o)
                        || (OFF_RK_SESSION..OFF_RK_HANDLE).contains(&o);
                    // Data bytes: same operation, same structure, opaque content only.
                    assert!(context || (o >= OFF_RK_DER && q.op == base.op && good[o] >= 0x11), "offset {o:#x}");
                }
            }
            for n in 0..good.len() {
                let mut b = good[..n].to_vec();
                assert!(check_refkey_request(&b).is_err(), "truncated to {n:#x}");
                if n >= OFF_RK_DER {
                    redigest(&mut b);
                    assert!(check_refkey_request(&b).is_err(), "truncated to {n:#x}, digest redone");
                }
            }
            let mut b = [good, &[0; 4]].concat();
            redigest(&mut b);
            assert!(check_refkey_request(&b).is_err(), "4 bytes too many");
        }
    }

    #[test]
    fn requests_refuse_what_is_not_modelled() {
        let refused = |edit: &dyn Fn(&mut Vec<u8>)| {
            let mut b = encode_encrypt(&fields(), Y, &None, &blob(&bio())).unwrap().as_bytes().to_vec();
            edit(&mut b);
            redigest(&mut b);
            assert!(check_refkey_request(&b).is_err());
        };
        let swap = |b: &mut Vec<u8>, from: &[u8], to: &[u8]| {
            let i = b.windows(from.len()).position(|w| w == from).unwrap();
            b[i..i + to.len()].copy_from_slice(to);
        };
        refused(&|b| swap(b, &REFKEY_TEST_DATA, &[0x41; 32])); // other data
        refused(&|b| b[OFF_RK_HANDLE] = 0x0a); // other keybag
        refused(&|b| b[OFF_RK_CALLER] = 1);
        refused(&|b| swap(b, b"\x0c\x02oe\x30", b"\x0c\x02ow\x30")); // other operation
        refused(&|b| swap(b, b"cbio", b"cxxx")); // other constraint
        refused(&|b| swap(b, b"\x0c\x02oe\x01\x01\x01", b"\x0c\x02oe\x01\x01\x00")); // other value in the rule
        assert!(BioRule::new(&[0; 16], &[1; 32]).is_err());
        assert!(BioRule::new(&[1; 16], &[0; 32]).is_err());
    }

    /// Case (c): same wrapped key, same length and same tags as a genuine open blob.
    #[test]
    fn rewritten_rule_has_the_open_shape() {
        let k = blob(&bio());
        let r = k.with_rule_rewritten_open().unwrap();
        assert!(r == blob(&RefkeyAcl::Open), "the synthetic inner rk is the same");
        assert!(r.sha8() != k.sha8());
        assert!(r.with_rule_rewritten_open().is_err());
        let f = encode_decrypt(&fields(), Y, &None, &r, &enc()).unwrap();
        assert_eq!(f.as_bytes().len(), 0x1cc);
    }

    #[test]
    fn replies_accepted() {
        let k = blob(&bio());
        let (w, b) = reply(0, k.as_bytes());
        assert_eq!(b.len(), REFKEY_REPLY_MAX);
        assert!(decode_create_reply(&w, TXN, &b, &bio()) == Ok(RefkeyReply::Accepted(k)));
        assert!(decode_create_reply(&w, TXN, &b, &RefkeyAcl::Open).is_err(), "other rule than asked");
        let (w, b) = reply(0, enc().as_bytes());
        assert!(decode_encrypt_reply(&w, TXN, &b) == Ok(RefkeyReply::Accepted(enc())));
        let (w, b) = reply(0, &clear(&REFKEY_TEST_DATA));
        assert_eq!(b.len(), 0x80);
        assert_eq!(decode_decrypt_reply(&w, TXN, &b), Ok(RefkeyReply::Accepted(true)));
        let (w, b) = reply(0, &clear(&[9; 32]));
        assert_eq!(decode_decrypt_reply(&w, TXN, &b), Ok(RefkeyReply::Accepted(false)));
    }

    /// The two places of a refusal, and what must NOT be read as one.
    #[test]
    fn replies_refused_or_inconclusive() {
        let w = Word::new(EP_SKS, REFKEY_REPLY_TAG, TXN, 0xfe, 0);
        assert_eq!(decode_decrypt_reply(&w, TXN, &[]), Ok(RefkeyReply::Refused(RefkeyRefusal::Param(-2))));
        let (w, b) = reply(5, &clear(&REFKEY_TEST_DATA));
        assert_eq!(decode_decrypt_reply(&w, TXN, &b), Ok(RefkeyReply::Refused(RefkeyRefusal::State(5))));
        let (w, b) = reply(0, &clear(&REFKEY_TEST_DATA));
        for bad in [
            Word::new(EP_SKS, REFKEY_REPLY_TAG, TXN + 1, 0xfe, 0),
            Word::new(EP_SKS, 0xa1, TXN, 0xfe, 0),
            Word::new(0x08, REFKEY_REPLY_TAG, TXN, 0xfe, 0),
            Word { param: 0xfe, ..w },
            Word { data: w.data | 2, ..w },
            Word { data: 0, ..w },
            Word { data: w.data + 0x0004_0000, ..w },
        ] {
            assert!(decode_decrypt_reply(&bad, TXN, &b).is_err());
        }
        assert_eq!(decode_decrypt_reply(&Word { data: w.data | 1, ..w }, TXN, &b), Ok(RefkeyReply::Accepted(true)));
    }

    #[test]
    fn replies_mutated_or_truncated() {
        let k = blob(&RefkeyAcl::Open);
        let (w, good) = reply(0, k.as_bytes());
        for o in 0..good.len() {
            let mut b = good.clone();
            b[o] ^= 0x01;
            assert!(decode_create_reply(&w, TXN, &b, &RefkeyAcl::Open).is_err(), "offset {o:#x}");
        }
        for n in 0..good.len() {
            assert!(decode_create_reply(&w, TXN, &good[..n], &RefkeyAcl::Open).is_err());
            assert!(RefkeyBlob::parse(&k.as_bytes()[..n.min(RK_BLOB_LEN_OPEN - 1)]).is_err());
            assert!(RefkeyEnc::parse(&enc().as_bytes()[..n.min(RK_ENC_LEN - 1)]).is_err());
        }
        assert!(RefkeyBlob::parse(&[k.as_bytes(), &[0]].concat()).is_err());
        // An `oe` reply is not an `od` reply, and the other way round.
        let (w, b) = reply(0, enc().as_bytes());
        assert!(decode_decrypt_reply(&w, TXN, &b).is_err());
        let (w, b) = reply(0, &clear(&REFKEY_TEST_DATA));
        assert!(decode_encrypt_reply(&w, TXN, &b).is_err());
    }

    #[test]
    fn debug_prints_no_value() {
        let k = std::format!("{:?} {:?} {:?}", blob(&bio()), bio(), enc());
        assert_eq!(k, "RefkeyBlob(0x12f bytes, od:cbio) od:cbio RefkeyEnc");
    }

    // --- captures (read at run time, never printed; skipped when absent) ------------------------------------------

    fn ool(trace: &str, file: &str) -> Option<Vec<u8>> {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../traces").join(trace).join("sep.log.ool").join(file);
        std::fs::read(p).ok()
    }
    const ENR: &str = "20261206-012002_hv-13_7_8-newacct-keybag-enroll";
    const F2: &str = "20261206-015145_hv-13_7_8-2nd-finger";

    /// Rebuilds a captured request from the values read in it, byte for byte. `ag` = drop the `ag` pair first (`od`).
    fn rebuild(cap: &[u8], ag: bool) -> (RefkeyOp, Acmh, Option<[u8; 32]>, Option<RefkeyEnc>, Option<RefkeyBlob>) {
        let n = le32(cap, OFF_RK_DERLEN).unwrap() as usize;
        let mut der = framed(cap, OFF_RK_DER, n).unwrap().to_vec();
        if ag {
            let body = whole_set(&der).unwrap();
            let mut r = Rd::new(body);
            r.pair("ag", T_SEQ).unwrap();
            let rest = body[r.o..].to_vec();
            der = std::vec![0u8; REFKEY_REQ_MAX];
            let mut w = Rev::new(&mut der);
            let end = w.p;
            w.raw(&rest);
            w.close(T_SET, end);
            let n = w.finish().unwrap();
            der.truncate(n);
        }
        let (op, acmh, data, enc, rk, acl) = read_der(&der).unwrap();
        assert!(acl == RefkeyAcl::Open);
        if !ag {
            let f = KeybagFields {
                ts_us: le64(cap, OFF_TS).unwrap(),
                uniqueid: le64(cap, OFF_UNIQUEID).unwrap(),
                uid: le32(cap, OFF_UID).unwrap(),
                cdhash: array(&cap[OFF_CDHASH..OFF_CDHASH + CDHASH_LEN], "").unwrap(),
            };
            let body = match (&data, &rk) {
                (Some(data), Some(rk)) => Body::Encrypt { data, rk },
                _ => Body::Create { acl: &acl },
            };
            let y = le64(cap, OFF_RK_SESSION).unwrap();
            let b = build(&f, y, neg_uid(502), &acmh, &body).unwrap();
            assert!(b.as_bytes() == cap, "rebuilt request != capture");
        }
        assert!(check_refkey_request(cap).is_err(), "a macOS request must not pass our gate");
        (op, acmh, data, enc, rk)
    }

    /// `oc`, `oe` (ENR) and `od` (2F, other boot): requests rebuilt, replies decoded, and the chain closes.
    #[test]
    fn captures_replay() {
        let files = [
            ool(ENR, "003982_12_A.bin"),
            ool(ENR, "003983_12_B.bin"),
            ool(ENR, "003984_12_A.bin"),
            ool(ENR, "003985_12_B.bin"),
            ool(F2, "001823_12_A.bin"),
            ool(F2, "001824_12_B.bin"),
        ];
        let [Some(oc), Some(oc_r), Some(oe), Some(oe_r), Some(od), Some(od_r)] = files else {
            std::eprintln!("SKIP: captures ENR / 2F absent");
            return;
        };
        let w = |ty: u8, data: u32| Word::new(EP_SKS, REFKEY_REPLY_TAG, ty, 0, data);
        let (op, acmh1, ..) = rebuild(&oc[..0xc0], false);
        assert_eq!(op, RefkeyOp::Create);
        let Ok(RefkeyReply::Accepted(k)) = decode_create_reply(&w(0x84, 0x012c_0000), 0x84, &oc_r, &RefkeyAcl::Open) else {
            panic!("oc reply")
        };
        let (op, acmh2, data, _, rk) = rebuild(&oe[..0x190], false);
        assert_eq!(op, RefkeyOp::Encrypt);
        assert!(acmh1.is_some() && acmh1 == acmh2 && rk == Some(k));
        let Ok(RefkeyReply::Accepted(e)) = decode_encrypt_reply(&w(0x85, 0x00d8_0000), 0x85, &oe_r) else { panic!("oe reply") };
        let (op, acmh3, _, enc, rk) = rebuild(&od[..0x20c], true);
        assert_eq!(op, RefkeyOp::Decrypt);
        assert!(acmh3.is_none() && enc == Some(e) && rk == Some(k), "blob and data reused as is after a reboot");
        let Ok(RefkeyReply::Accepted(c)) = decode_clear(&w(0x68, 0x0080_0000), 0x68, &od_r) else { panic!("od reply") };
        assert!(Some(c) == data, "clear data of od == data of oe");
        // Fail-closed on the real frames too.
        for o in 0..0x12c {
            let mut b = oc_r.clone();
            b[o] ^= 0x80;
            assert!(decode_create_reply(&w(0x84, 0x012c_0000), 0x84, &b, &RefkeyAcl::Open).is_err(), "offset {o:#x}");
        }
        assert!(decode_create_reply(&w(0x84, 0x012c_0000), 0x84, &oc_r[..0x128], &RefkeyAcl::Open).is_err());
        std::println!("[x2] oc / oe / od rebuilt and decoded, chain closed across the reboot");
    }

    #[test]
    fn tag_bit_flipped() {
        let e = enc();
        let f = e.with_tag_bit_flipped().unwrap();
        let diff: Vec<usize> = (0..RK_ENC_LEN).filter(|&i| e.as_bytes()[i] != f.as_bytes()[i]).collect();
        assert_eq!(diff, [RK_ENC_TAG_OFF]);
        assert_eq!(e.as_bytes()[RK_ENC_TAG_OFF] ^ f.as_bytes()[RK_ENC_TAG_OFF], 1);
        assert_eq!(e.as_bytes()[4..RK_ENC_TAG_OFF], *b"\x0c\x03tag\x04\x10");
        assert!(f.with_tag_bit_flipped().unwrap() == e && e.sha8() != f.sha8());
    }
}
