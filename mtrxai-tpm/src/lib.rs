//! Minimal TPM 2.0 quotes for icell host-state evidence, without a TSS library.
//!
//! **Producer** (cell): derives a deterministic attestation key (restricted ECDSA P-256 primary
//! under the endorsement hierarchy, so it is stable for a given TPM), reads the selected
//! SHA-256 PCRs and asks the TPM to quote them with `qualifyingData = SHA-256(report_data)`.
//!
//! **Verifier** (consumer): checks the ECDSA signature over `TPMS_ATTEST`, that `extraData`
//! commits to the expected report data, and that the PCR digest matches the reported PCR
//! values. It returns the AK fingerprint and PCR digest so the consumer can pin them and
//! refuse to send prompts when the host's measured boot state changes.
//!
//! What a quote does *not* prove: that the quoted data came from icell. Any root process on
//! the host can ask the TPM for a quote. It proves "this TPM, in this measured boot state,
//! signed this key", which is what pinning needs to detect a changed host.

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::EncodedPoint;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

pub mod challenge;
pub mod ek;
#[cfg(feature = "ek-verify")]
pub mod ek_verify;
pub mod enroll;
pub mod ima;

pub const PROVIDER: &str = "tpm2";

const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_ST_SESSIONS: u16 = 0x8002;
const TPM_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
const TPM_CC_STARTUP: u32 = 0x0000_0144;
const TPM_CC_QUOTE: u32 = 0x0000_0158;
const TPM_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
const TPM_CC_PCR_READ: u32 = 0x0000_017E;
const TPM_CC_PCR_EXTEND: u32 = 0x0000_0182;
const TPM_RH_ENDORSEMENT: u32 = 0x4000_000B;
const TPM_RS_PW: u32 = 0x4000_0009;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_ECDSA: u16 = 0x0018;
const TPM_ECC_NIST_P256: u16 = 0x0003;
const TPM_GENERATED_VALUE: u32 = 0xFF54_4347;
const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
const TPM_RC_INITIALIZE: u32 = 0x0000_0100;
/// fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | restricted | sign
const AK_ATTRIBUTES: u32 =
    0x0000_0002 | 0x0000_0010 | 0x0000_0020 | 0x0000_0040 | 0x0001_0000 | 0x0004_0000;
const MAX_RESPONSE: usize = 8192;

#[derive(Debug, thiserror::Error)]
pub enum TpmError {
    #[error("tpm i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("tpm returned error code 0x{0:08x}")]
    Rc(u32),
    #[error("malformed tpm data: {0}")]
    Malformed(&'static str),
    #[error("quote verification failed: {0}")]
    Verify(&'static str),
    #[error("invalid PCR selection")]
    BadPcr,
    #[error("cell evidence shows tampering: {0}")]
    Tamper(String),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, TpmError>;

/// Evidence published by the cell (JSON, hex fields).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TpmQuote {
    /// AK public point, uncompressed coordinates.
    pub ak_x: String,
    pub ak_y: String,
    /// Raw `TPMS_ATTEST` bytes that were signed.
    pub attest: String,
    pub sig_r: String,
    pub sig_s: String,
    /// Quoted SHA-256 PCR values, by index.
    pub pcrs: Vec<(u8, String)>,
}

/// Result of a successful verification: what a consumer pins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedQuote {
    /// SHA-256 of `ak_x || ak_y`, hex. Identifies the TPM.
    pub ak_fingerprint: String,
    /// SHA-256 over the quoted PCR values, hex. Identifies the measured boot state.
    pub pcr_digest: String,
    pub pcrs: Vec<u8>,
}

/// Byte transport to a TPM (`/dev/tpmrm0`, or a TCP simulator in tests).
pub trait Transport {
    fn transact(&mut self, command: &[u8]) -> Result<Vec<u8>>;
}

/// Linux resource-managed TPM device (`/dev/tpmrm0`): one write, one read per command.
pub struct DeviceTransport(std::fs::File);

impl DeviceTransport {
    pub fn open(path: &str) -> Result<Self> {
        Ok(Self(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)?,
        ))
    }
}

impl Transport for DeviceTransport {
    fn transact(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        self.0.write_all(command)?;
        let mut buf = vec![0u8; MAX_RESPONSE];
        let n = self.0.read(&mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }
}

/// Raw TPM command stream over TCP (swtpm `--server type=tcp` data channel).
pub struct StreamTransport<S: Read + Write>(pub S);

impl<S: Read + Write> Transport for StreamTransport<S> {
    fn transact(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        self.0.write_all(command)?;
        let mut header = [0u8; 10];
        self.0.read_exact(&mut header)?;
        let size = u32::from_be_bytes(header[2..6].try_into().expect("4 bytes")) as usize;
        if !(10..=MAX_RESPONSE).contains(&size) {
            return Err(TpmError::Malformed("response size"));
        }
        let mut rest = vec![0u8; size - 10];
        self.0.read_exact(&mut rest)?;
        let mut out = header.to_vec();
        out.extend(rest);
        Ok(out)
    }
}

// --------------------------------------------------------------------------- marshalling

struct Cmd {
    buf: Vec<u8>,
}

impl Cmd {
    fn new(tag: u16, code: u32) -> Self {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&tag.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes()); // size, patched in finish()
        buf.extend_from_slice(&code.to_be_bytes());
        Self { buf }
    }
    fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }
    fn u16(&mut self, v: u16) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }
    fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }
    fn tpm2b(&mut self, bytes: &[u8]) -> &mut Self {
        self.u16(bytes.len() as u16);
        self.buf.extend_from_slice(bytes);
        self
    }
    fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(bytes);
        self
    }
    /// Empty-password session for one authorised handle.
    fn password_auth(&mut self) -> &mut Self {
        self.u32(9) // authorizationSize
            .u32(TPM_RS_PW)
            .tpm2b(&[]) // nonce
            .u8(0) // sessionAttributes
            .tpm2b(&[]) // hmac (empty password)
    }
    fn finish(mut self) -> Vec<u8> {
        let len = self.buf.len() as u32;
        self.buf[2..6].copy_from_slice(&len.to_be_bytes());
        self.buf
    }
}

struct Rd<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Rd<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|e| *e <= self.data.len())
            .ok_or(TpmError::Malformed("truncated"))?;
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().expect("2")))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4")))
    }
    fn tpm2b(&mut self) -> Result<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
}

fn pcr_bitmap(pcrs: &[u8]) -> Result<[u8; 3]> {
    let mut map = [0u8; 3];
    for &p in pcrs {
        if p >= 24 {
            return Err(TpmError::BadPcr);
        }
        map[(p / 8) as usize] |= 1 << (p % 8);
    }
    Ok(map)
}

fn bitmap_pcrs(map: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (byte, bits) in map.iter().enumerate() {
        for bit in 0..8 {
            if bits & (1 << bit) != 0 {
                out.push((byte * 8 + bit) as u8);
            }
        }
    }
    out
}

fn pcr_selection(cmd: &mut Cmd, pcrs: &[u8]) -> Result<()> {
    let map = pcr_bitmap(pcrs)?;
    cmd.u32(1).u16(TPM_ALG_SHA256).u8(3).raw(&map);
    Ok(())
}

/// Send a command and return the body after the response header (code checked).
/// Warnings after which the same command should simply be sent again.
const TPM_RC_YIELDED: u32 = 0x908;
const TPM_RC_TESTING: u32 = 0x90A;
const TPM_RC_RETRY: u32 = 0x922;

fn call<T: Transport + ?Sized>(t: &mut T, command: Vec<u8>) -> Result<Vec<u8>> {
    for attempt in 0..100 {
        let resp = t.transact(&command)?;
        if resp.len() < 10 {
            return Err(TpmError::Malformed("short response"));
        }
        let rc = u32::from_be_bytes(resp[6..10].try_into().expect("4"));
        match rc {
            0 => return Ok(resp[10..].to_vec()),
            TPM_RC_YIELDED | TPM_RC_TESTING | TPM_RC_RETRY if attempt < 99 => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            other => return Err(TpmError::Rc(other)),
        }
    }
    unreachable!("loop returns on its last attempt")
}

/// TPM2_Startup(CLEAR). Real devices are started by firmware; simulators need it.
pub fn startup<T: Transport + ?Sized>(t: &mut T) -> Result<()> {
    let mut cmd = Cmd::new(TPM_ST_NO_SESSIONS, TPM_CC_STARTUP);
    cmd.u16(0);
    match call(t, cmd.finish()) {
        Ok(_) | Err(TpmError::Rc(TPM_RC_INITIALIZE)) => Ok(()),
        Err(e) => Err(e),
    }
}

fn ak_public_template() -> Vec<u8> {
    let mut p = Cmd { buf: Vec::new() };
    p.u16(TPM_ALG_ECC)
        .u16(TPM_ALG_SHA256)
        .u32(AK_ATTRIBUTES)
        .tpm2b(&[]) // authPolicy
        .u16(TPM_ALG_NULL) // symmetric
        .u16(TPM_ALG_ECDSA)
        .u16(TPM_ALG_SHA256) // scheme
        .u16(TPM_ECC_NIST_P256)
        .u16(TPM_ALG_NULL) // kdf
        .tpm2b(&[]) // unique.x
        .tpm2b(&[]); // unique.y
    p.buf
}

/// Create (re-derive) the AK. Returns (handle, x, y).
fn create_ak<T: Transport + ?Sized>(t: &mut T) -> Result<(u32, Vec<u8>, Vec<u8>)> {
    let template = ak_public_template();
    let mut cmd = Cmd::new(TPM_ST_SESSIONS, TPM_CC_CREATE_PRIMARY);
    cmd.u32(TPM_RH_ENDORSEMENT).password_auth();
    cmd.u16(4).tpm2b(&[]).tpm2b(&[]); // inSensitive
    cmd.tpm2b(&template); // inPublic
    cmd.tpm2b(&[]); // outsideInfo
    cmd.u32(0); // creationPCR: empty
    let body = call(t, cmd.finish())?;
    let mut r = Rd::new(&body);
    let handle = r.u32()?;
    let _param_size = r.u32()?;
    let public = r.tpm2b()?;
    let (x, y) = parse_ecc_public(public)?;
    Ok((handle, x, y))
}

fn parse_ecc_public(public: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut r = Rd::new(public);
    if r.u16()? != TPM_ALG_ECC {
        return Err(TpmError::Malformed("ak is not ECC"));
    }
    let _name_alg = r.u16()?;
    let _attrs = r.u32()?;
    let _policy = r.tpm2b()?;
    if r.u16()? != TPM_ALG_NULL {
        return Err(TpmError::Malformed("ak has a symmetric scheme"));
    }
    if r.u16()? != TPM_ALG_NULL {
        let _hash = r.u16()?;
    }
    if r.u16()? != TPM_ECC_NIST_P256 {
        return Err(TpmError::Malformed("ak curve is not P-256"));
    }
    if r.u16()? != TPM_ALG_NULL {
        let _kdf_hash = r.u16()?;
    }
    let x = r.tpm2b()?.to_vec();
    let y = r.tpm2b()?.to_vec();
    if x.len() != 32 || y.len() != 32 {
        return Err(TpmError::Malformed("ak point size"));
    }
    Ok((x, y))
}

fn flush<T: Transport + ?Sized>(t: &mut T, handle: u32) {
    let mut cmd = Cmd::new(TPM_ST_NO_SESSIONS, TPM_CC_FLUSH_CONTEXT);
    cmd.u32(handle);
    let _ = call(t, cmd.finish());
}

/// Read SHA-256 PCR values (the TPM returns at most 8 per call).
fn read_pcrs<T: Transport + ?Sized>(t: &mut T, pcrs: &[u8]) -> Result<Vec<(u8, Vec<u8>)>> {
    let mut remaining: Vec<u8> = pcrs.to_vec();
    remaining.sort_unstable();
    remaining.dedup();
    let mut out = Vec::new();
    while !remaining.is_empty() {
        let mut cmd = Cmd::new(TPM_ST_NO_SESSIONS, TPM_CC_PCR_READ);
        pcr_selection(&mut cmd, &remaining)?;
        let body = call(t, cmd.finish())?;
        let mut r = Rd::new(&body);
        let _counter = r.u32()?;
        let count = r.u32()?;
        let mut returned = Vec::new();
        for _ in 0..count {
            let alg = r.u16()?;
            let size = r.u8()? as usize;
            let map = r.take(size)?;
            if alg == TPM_ALG_SHA256 {
                returned.extend(bitmap_pcrs(map));
            }
        }
        let digests = r.u32()? as usize;
        if digests != returned.len() || digests == 0 {
            return Err(TpmError::Malformed("pcr read: selection/digest mismatch"));
        }
        for idx in returned {
            let value = r.tpm2b()?.to_vec();
            if value.len() != 32 {
                return Err(TpmError::Malformed("pcr value size"));
            }
            out.push((idx, value));
            remaining.retain(|p| *p != idx);
        }
    }
    out.sort_by_key(|(i, _)| *i);
    Ok(out)
}

/// Produce a quote over `pcrs` whose `extraData` is SHA-256(`report_data`).
pub fn quote<T: Transport + ?Sized>(
    t: &mut T,
    pcrs: &[u8],
    report_data: &[u8],
) -> Result<TpmQuote> {
    if pcrs.is_empty() {
        return Err(TpmError::BadPcr);
    }
    let (handle, x, y) = create_ak(t)?;
    let result = (|| {
        // PCRs that change at runtime (IMA's PCR 10) can move between PCR_Read and Quote:
        // retry until the values we report hash to the digest the TPM signed.
        for attempt in 0..5 {
            let q = quote_once(t, handle, pcrs, report_data, &x, &y)?;
            let attest = unhex(&q.attest)?;
            let mut h = Sha256::new();
            for (_, v) in &q.pcrs {
                h.update(unhex(v)?);
            }
            if attest_pcr_digest(&attest)? == h.finalize().as_slice() || attempt == 4 {
                return Ok(q);
            }
        }
        unreachable!("loop returns on its last attempt")
    })();
    flush(t, handle);
    result
}

fn quote_once<T: Transport + ?Sized>(
    t: &mut T,
    handle: u32,
    pcrs: &[u8],
    report_data: &[u8],
    x: &[u8],
    y: &[u8],
) -> Result<TpmQuote> {
    {
        let values = read_pcrs(t, pcrs)?;
        let nonce = Sha256::digest(report_data);
        let mut cmd = Cmd::new(TPM_ST_SESSIONS, TPM_CC_QUOTE);
        cmd.u32(handle).password_auth();
        cmd.tpm2b(&nonce);
        cmd.u16(TPM_ALG_NULL); // inScheme: use the key's ECDSA-SHA256
        pcr_selection(&mut cmd, pcrs)?;
        let body = call(t, cmd.finish())?;
        let mut r = Rd::new(&body);
        let _param_size = r.u32()?;
        let attest = r.tpm2b()?.to_vec();
        if r.u16()? != TPM_ALG_ECDSA {
            return Err(TpmError::Malformed("quote signature is not ECDSA"));
        }
        let _hash = r.u16()?;
        let sig_r = r.tpm2b()?.to_vec();
        let sig_s = r.tpm2b()?.to_vec();
        Ok(TpmQuote {
            ak_x: hex(x),
            ak_y: hex(y),
            attest: hex(&attest),
            sig_r: hex(&sig_r),
            sig_s: hex(&sig_s),
            pcrs: values.into_iter().map(|(i, v)| (i, hex(&v))).collect(),
        })
    }
}

/// PCR digest inside a `TPMS_ATTEST` quote structure.
fn attest_pcr_digest(attest: &[u8]) -> Result<Vec<u8>> {
    let mut r = Rd::new(attest);
    let _magic = r.u32()?;
    let _type = r.u16()?;
    let _signer = r.tpm2b()?;
    let _extra = r.tpm2b()?;
    let _clock = r.take(17)?;
    let _firmware = r.take(8)?;
    let count = r.u32()?;
    for _ in 0..count {
        let _alg = r.u16()?;
        let size = r.u8()? as usize;
        r.take(size)?;
    }
    Ok(r.tpm2b()?.to_vec())
}

/// TPM2_PCR_Extend of one SHA-256 digest (what the kernel does for IMA; used by tests and
/// simulators, a cell never extends PCRs).
pub fn pcr_extend<T: Transport + ?Sized>(t: &mut T, pcr: u8, digest: &[u8; 32]) -> Result<()> {
    if pcr >= 24 {
        return Err(TpmError::BadPcr);
    }
    let mut cmd = Cmd::new(TPM_ST_SESSIONS, TPM_CC_PCR_EXTEND);
    cmd.u32(pcr as u32).password_auth();
    cmd.u32(1).u16(TPM_ALG_SHA256).raw(digest);
    call(t, cmd.finish())?;
    Ok(())
}

// --------------------------------------------------------------------------- verification

/// Verify a quote for `report_data`. Returns what to pin.
pub fn verify(quote: &TpmQuote, report_data: &[u8]) -> Result<VerifiedQuote> {
    let x = unhex32(&quote.ak_x)?;
    let y = unhex32(&quote.ak_y)?;
    let attest = unhex(&quote.attest)?;
    let point = EncodedPoint::from_affine_coordinates(&x.into(), &y.into(), false);
    let key = VerifyingKey::from_encoded_point(&point)
        .map_err(|_| TpmError::Verify("ak is not a valid P-256 point"))?;
    let sig = Signature::from_scalars(unhex32(&quote.sig_r)?, unhex32(&quote.sig_s)?)
        .map_err(|_| TpmError::Verify("bad signature encoding"))?;
    key.verify(&attest, &sig)
        .map_err(|_| TpmError::Verify("signature does not match"))?;

    let mut r = Rd::new(&attest);
    if r.u32()? != TPM_GENERATED_VALUE {
        return Err(TpmError::Verify("attest was not generated by a TPM"));
    }
    if r.u16()? != TPM_ST_ATTEST_QUOTE {
        return Err(TpmError::Verify("attest is not a quote"));
    }
    let _signer = r.tpm2b()?;
    let extra = r.tpm2b()?;
    if extra != Sha256::digest(report_data).as_slice() {
        return Err(TpmError::Verify("quote is not bound to this key"));
    }
    let _clock = r.take(17)?;
    let _firmware = r.take(8)?;
    let count = r.u32()?;
    if count != 1 {
        return Err(TpmError::Verify("unexpected PCR banks"));
    }
    if r.u16()? != TPM_ALG_SHA256 {
        return Err(TpmError::Verify("quote is not over SHA-256 PCRs"));
    }
    let size = r.u8()? as usize;
    let quoted = bitmap_pcrs(r.take(size)?);
    let digest = r.tpm2b()?;

    let mut reported: Vec<(u8, Vec<u8>)> = quote
        .pcrs
        .iter()
        .map(|(i, v)| Ok((*i, unhex(v)?)))
        .collect::<Result<_>>()?;
    reported.sort_by_key(|(i, _)| *i);
    if reported.iter().map(|(i, _)| *i).collect::<Vec<_>>() != quoted {
        return Err(TpmError::Verify(
            "reported PCRs differ from quoted selection",
        ));
    }
    let mut h = Sha256::new();
    for (_, v) in &reported {
        h.update(v);
    }
    let computed = h.finalize();
    if computed.as_slice() != digest {
        return Err(TpmError::Verify(
            "PCR values do not match the quoted digest",
        ));
    }

    let mut fp = Sha256::new();
    fp.update(x);
    fp.update(y);
    Ok(VerifiedQuote {
        ak_fingerprint: hex(&fp.finalize()),
        pcr_digest: hex(&computed),
        pcrs: quoted,
    })
}

/// Parse a comma-separated PCR list such as `0,1,2,3,4,5,6,7`.
pub fn parse_pcr_list(raw: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for part in raw.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let v: u8 = part.parse().map_err(|_| TpmError::BadPcr)?;
        if v >= 24 {
            return Err(TpmError::BadPcr);
        }
        out.push(v);
    }
    if out.is_empty() {
        return Err(TpmError::BadPcr);
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn unhex(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err(TpmError::Malformed("hex length"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| TpmError::Malformed("hex")))
        .collect()
}

fn unhex32(s: &str) -> Result<[u8; 32]> {
    let raw = unhex(s)?;
    if raw.len() > 32 {
        return Err(TpmError::Malformed("scalar too long"));
    }
    // TPM2B scalars may drop leading zeros.
    let mut out = [0u8; 32];
    out[32 - raw.len()..].copy_from_slice(&raw);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcr_bitmaps_round_trip() {
        let map = pcr_bitmap(&[0, 7, 8, 23]).unwrap();
        assert_eq!(map, [0x81, 0x01, 0x80]);
        assert_eq!(bitmap_pcrs(&map), vec![0, 7, 8, 23]);
        assert!(pcr_bitmap(&[24]).is_err());
        assert_eq!(parse_pcr_list("7, 0,7").unwrap(), vec![0, 7]);
        assert!(parse_pcr_list("").is_err());
    }

    #[test]
    fn short_scalars_are_left_padded() {
        let v = unhex32("01").unwrap();
        assert_eq!(v[31], 1);
        assert!(v[..31].iter().all(|b| *b == 0));
    }

    #[test]
    fn verify_rejects_garbage() {
        let q = TpmQuote {
            ak_x: "00".repeat(32),
            ak_y: "00".repeat(32),
            attest: String::new(),
            sig_r: "01".into(),
            sig_s: "01".into(),
            pcrs: vec![],
        };
        assert!(verify(&q, b"x").is_err());
    }
}
