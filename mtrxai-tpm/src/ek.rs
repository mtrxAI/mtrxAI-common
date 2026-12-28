//! Proof that the attestation key (AK) lives in a genuine TPM: the cell's side.
//!
//! A quote alone does not show what signed it: a software TPM signs PCR values as well as a
//! real one. Manufacturers give each TPM an endorsement key (EK) with a certificate. The lobby
//! checks that certificate and encrypts a secret to the EK, naming the AK. A TPM decrypts it
//! (`TPM2_ActivateCredential`) only when both keys are its own, so returning the secret proves
//! that the AK is in the certified TPM. See `ek_verify` for the lobby's side.

use crate::{
    call, create_ak, flush, hex, parse_ecc_public, Cmd, Rd, Result, TpmError, Transport,
    TPM_ALG_ECC, TPM_ALG_NULL, TPM_ALG_SHA256, TPM_CC_CREATE_PRIMARY, TPM_ECC_NIST_P256,
    TPM_RH_ENDORSEMENT, TPM_RS_PW, TPM_ST_NO_SESSIONS, TPM_ST_SESSIONS,
};
use serde::{Deserialize, Serialize};

const TPM_CC_ACTIVATE_CREDENTIAL: u32 = 0x0000_0147;
const TPM_CC_NV_READ: u32 = 0x0000_014E;
const TPM_CC_POLICY_SECRET: u32 = 0x0000_0151;
const TPM_CC_NV_READ_PUBLIC: u32 = 0x0000_0169;
const TPM_CC_START_AUTH_SESSION: u32 = 0x0000_0176;
const TPM_CC_GET_CAPABILITY: u32 = 0x0000_017A;
const TPM_CAP_TPM_PROPERTIES: u32 = 6;
const TPM_PT_MANUFACTURER: u32 = 0x0000_0105;
const TPM_RH_NULL: u32 = 0x4000_0007;
const TPM_ALG_RSA: u16 = 0x0001;
const TPM_ALG_AES: u16 = 0x0006;
const TPM_ALG_CFB: u16 = 0x0043;
const TPM_SE_POLICY: u8 = 0x01;
/// fixedTPM | fixedParent | sensitiveDataOrigin | adminWithPolicy | restricted | decrypt
const EK_ATTRIBUTES: u32 = 0x0003_00B2;
/// PolicyA of the TCG EK Credential Profile: `TPM2_PolicySecret(TPM_RH_ENDORSEMENT)`.
const EK_POLICY: [u8; 32] = [
    0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xB3, 0xF8, 0x1A, 0x90, 0xCC, 0x8D, 0x46, 0xA5, 0xD7, 0x24,
    0xFD, 0x52, 0xD7, 0x6E, 0x06, 0x52, 0x0B, 0x64, 0xF2, 0xA1, 0xDA, 0x1B, 0x33, 0x14, 0x69, 0xAA,
];
/// EK certificates of the TCG profile's low range: RSA 2048 and ECC P-256.
const NV_RSA_CERT: u32 = 0x01C0_0002;
const NV_ECC_CERT: u32 = 0x01C0_000A;
/// Certificate chain some TPMs (Intel on-die CA) keep next to the EK certificate.
const NV_CHAIN: std::ops::Range<u32> = 0x01C0_0100..0x01C0_0110;
const NV_READ_CHUNK: u16 = 512;
/// Largest NV area read as a certificate.
const MAX_CERT_BYTES: u16 = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EkKind {
    Rsa2048,
    P256,
}

/// Public part of an endorsement key, hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EkPublic {
    pub kind: EkKind,
    /// RSA modulus, or `x || y`.
    pub key: String,
}

/// What a cell tells about its TPM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TpmIdentity {
    /// AK public point, as in its quotes.
    pub ak_x: String,
    pub ak_y: String,
    /// Manufacturer code the TPM reports, for example `INTC`, `AMD` or `IFX`. Not proof.
    #[serde(default)]
    pub manufacturer: String,
    /// The EK the certificate belongs to. Without a certificate, the keys to ask the
    /// manufacturer about.
    pub eks: Vec<EkPublic>,
    /// EK certificate (DER, hex) stored in the TPM. Some manufacturers publish it online only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
    /// Further certificates (DER, hex) stored in the TPM.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain: Vec<String>,
}

/// Secret encrypted to an EK for one AK (`TPM2_MakeCredential`), hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credential {
    pub ek: EkKind,
    /// Contents of `TPM2B_ID_OBJECT`.
    pub blob: String,
    /// Contents of `TPM2B_ENCRYPTED_SECRET`.
    pub secret: String,
}

fn ek_template(kind: EkKind) -> Vec<u8> {
    let mut p = Cmd { buf: Vec::new() };
    p.u16(match kind {
        EkKind::Rsa2048 => TPM_ALG_RSA,
        EkKind::P256 => TPM_ALG_ECC,
    })
    .u16(TPM_ALG_SHA256)
    .u32(EK_ATTRIBUTES)
    .tpm2b(&EK_POLICY)
    .u16(TPM_ALG_AES)
    .u16(128)
    .u16(TPM_ALG_CFB)
    .u16(TPM_ALG_NULL); // scheme
    match kind {
        EkKind::Rsa2048 => p.u16(2048).u32(0).tpm2b(&[0u8; 256]),
        EkKind::P256 => p
            .u16(TPM_ECC_NIST_P256)
            .u16(TPM_ALG_NULL) // kdf
            .tpm2b(&[0u8; 32])
            .tpm2b(&[0u8; 32]),
    };
    p.buf
}

fn create_ek<T: Transport + ?Sized>(t: &mut T, kind: EkKind) -> Result<(u32, Vec<u8>)> {
    let mut cmd = Cmd::new(TPM_ST_SESSIONS, TPM_CC_CREATE_PRIMARY);
    cmd.u32(TPM_RH_ENDORSEMENT).password_auth();
    cmd.u16(4).tpm2b(&[]).tpm2b(&[]); // inSensitive
    cmd.tpm2b(&ek_template(kind));
    cmd.tpm2b(&[]); // outsideInfo
    cmd.u32(0); // creationPCR: empty
    let body = call(t, cmd.finish())?;
    let mut r = Rd::new(&body);
    let handle = r.u32()?;
    let _param_size = r.u32()?;
    let key = r.tpm2b().and_then(|public| parse_ek_public(kind, public));
    match key {
        Ok(key) => Ok((handle, key)),
        Err(e) => {
            flush(t, handle);
            Err(e)
        }
    }
}

fn parse_ek_public(kind: EkKind, public: &[u8]) -> Result<Vec<u8>> {
    let mut r = Rd::new(public);
    let _type = r.u16()?;
    let _name_alg = r.u16()?;
    let _attributes = r.u32()?;
    let _policy = r.tpm2b()?;
    let _symmetric = r.take(6)?;
    let _scheme = r.u16()?;
    match kind {
        EkKind::Rsa2048 => {
            let _bits = r.u16()?;
            let _exponent = r.u32()?;
            Ok(r.tpm2b()?.to_vec())
        }
        EkKind::P256 => {
            let _curve = r.u16()?;
            let _kdf = r.u16()?;
            let mut out = vec![0u8; 64];
            for half in out.chunks_mut(32) {
                let v = r.tpm2b()?;
                let start = 32usize
                    .checked_sub(v.len())
                    .ok_or(TpmError::Malformed("ek point size"))?;
                half[start..].copy_from_slice(v);
            }
            Ok(out)
        }
    }
}

/// Contents of an NV index readable with its own empty password, `None` when undefined.
fn nv_read<T: Transport + ?Sized>(t: &mut T, index: u32) -> Result<Option<Vec<u8>>> {
    let mut cmd = Cmd::new(TPM_ST_NO_SESSIONS, TPM_CC_NV_READ_PUBLIC);
    cmd.u32(index);
    let body = match call(t, cmd.finish()) {
        Ok(body) => body,
        Err(TpmError::Rc(_)) => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut r = Rd::new(&body);
    let mut public = Rd::new(r.tpm2b()?);
    let _index = public.u32()?;
    let _name_alg = public.u16()?;
    let _attributes = public.u32()?;
    let _policy = public.tpm2b()?;
    let size = public.u16()?;
    if size == 0 || size > MAX_CERT_BYTES {
        return Err(TpmError::Malformed("nv certificate size"));
    }
    let mut out = Vec::with_capacity(size as usize);
    while out.len() < size as usize {
        let offset = out.len() as u16;
        let mut cmd = Cmd::new(TPM_ST_SESSIONS, TPM_CC_NV_READ);
        cmd.u32(index).u32(index).password_auth();
        cmd.u16(NV_READ_CHUNK.min(size - offset)).u16(offset);
        let body = call(t, cmd.finish())?;
        let mut r = Rd::new(&body);
        let _param_size = r.u32()?;
        let chunk = r.tpm2b()?;
        if chunk.is_empty() {
            return Err(TpmError::Malformed("empty nv read"));
        }
        out.extend_from_slice(chunk);
    }
    Ok(Some(out))
}

fn manufacturer<T: Transport + ?Sized>(t: &mut T) -> Result<String> {
    let mut cmd = Cmd::new(TPM_ST_NO_SESSIONS, TPM_CC_GET_CAPABILITY);
    cmd.u32(TPM_CAP_TPM_PROPERTIES)
        .u32(TPM_PT_MANUFACTURER)
        .u32(1);
    let body = call(t, cmd.finish())?;
    let mut r = Rd::new(&body);
    let _more = r.u8()?;
    let (_capability, count, property) = (r.u32()?, r.u32()?, r.u32()?);
    if count == 0 || property != TPM_PT_MANUFACTURER {
        return Ok(String::new());
    }
    Ok(r.take(4)?
        .iter()
        .filter(|b| b.is_ascii_graphic())
        .map(|b| *b as char)
        .collect())
}

/// The DER certificates at the start of `raw`; NV areas can be padded and hold several.
pub fn split_der(raw: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut rest = raw;
    // SEQUENCE with a two-byte length: every certificate is 256 to 65535 bytes long.
    while let [0x30, 0x82, hi, lo, ..] = rest {
        let len = 4 + u16::from_be_bytes([*hi, *lo]) as usize;
        let Some((cert, tail)) = rest.split_at_checked(len) else {
            break;
        };
        out.push(cert);
        rest = tail;
    }
    out
}

/// Read the TPM's identity. Prefers an EK whose certificate is stored in the TPM.
pub fn identity<T: Transport + ?Sized>(t: &mut T) -> Result<TpmIdentity> {
    let (ak, x, y) = create_ak(t)?;
    flush(t, ak);
    let mut out = TpmIdentity {
        ak_x: hex(&x),
        ak_y: hex(&y),
        manufacturer: manufacturer(t)?,
        eks: Vec::new(),
        certificate: None,
        chain: Vec::new(),
    };
    for (kind, index) in [(EkKind::P256, NV_ECC_CERT), (EkKind::Rsa2048, NV_RSA_CERT)] {
        // A TPM may support only one of the two key types.
        let key = match create_ek(t, kind) {
            Ok((handle, key)) => {
                flush(t, handle);
                key
            }
            Err(TpmError::Rc(_)) => continue,
            Err(e) => return Err(e),
        };
        let ek = EkPublic {
            kind,
            key: hex(&key),
        };
        let stored = nv_read(t, index)?;
        if let Some(cert) = stored
            .as_deref()
            .and_then(|raw| split_der(raw).first().copied())
        {
            out.eks = vec![ek];
            out.certificate = Some(hex(cert));
            for index in NV_CHAIN {
                match nv_read(t, index)? {
                    Some(raw) => out.chain.extend(split_der(&raw).into_iter().map(hex)),
                    None => break,
                }
            }
            return Ok(out);
        }
        out.eks.push(ek);
    }
    if out.eks.is_empty() {
        return Err(TpmError::Malformed("the TPM has no endorsement key"));
    }
    Ok(out)
}

/// Session that satisfies the EK's policy (the endorsement hierarchy's password, empty).
fn ek_policy_session<T: Transport + ?Sized>(t: &mut T) -> Result<u32> {
    let mut cmd = Cmd::new(TPM_ST_NO_SESSIONS, TPM_CC_START_AUTH_SESSION);
    cmd.u32(TPM_RH_NULL).u32(TPM_RH_NULL); // unsalted, unbound
    cmd.tpm2b(&[0u8; 16]); // nonceCaller: nothing secret depends on this session
    cmd.tpm2b(&[]); // encryptedSalt
    cmd.u8(TPM_SE_POLICY).u16(TPM_ALG_NULL).u16(TPM_ALG_SHA256);
    let session = Rd::new(&call(t, cmd.finish())?).u32()?;

    let mut cmd = Cmd::new(TPM_ST_SESSIONS, TPM_CC_POLICY_SECRET);
    cmd.u32(TPM_RH_ENDORSEMENT).u32(session).password_auth();
    cmd.tpm2b(&[]).tpm2b(&[]).tpm2b(&[]).u32(0); // nonceTPM, cpHashA, policyRef, expiration
    if let Err(e) = call(t, cmd.finish()) {
        flush(t, session);
        return Err(e);
    }
    Ok(session)
}

/// Recover the secret of `credential`; only the TPM holding both keys can.
pub fn activate<T: Transport + ?Sized>(t: &mut T, credential: &Credential) -> Result<Vec<u8>> {
    let blob = crate::unhex(&credential.blob)?;
    let secret = crate::unhex(&credential.secret)?;
    if blob.len() > 256 || secret.len() > 512 {
        return Err(TpmError::Malformed("credential size"));
    }
    let (ak, _, _) = create_ak(t)?;
    let result = (|| {
        let (ek, _) = create_ek(t, credential.ek)?;
        let result = (|| {
            let session = ek_policy_session(t)?;
            let mut cmd = Cmd::new(TPM_ST_SESSIONS, TPM_CC_ACTIVATE_CREDENTIAL);
            cmd.u32(ak).u32(ek);
            cmd.u32(18) // two authorizations: the AK's empty password, the EK's policy
                .u32(TPM_RS_PW)
                .tpm2b(&[])
                .u8(0)
                .tpm2b(&[])
                .u32(session)
                .tpm2b(&[])
                .u8(0) // the session ends with this command
                .tpm2b(&[]);
            cmd.tpm2b(&blob).tpm2b(&secret);
            let body = match call(t, cmd.finish()) {
                Ok(body) => body,
                Err(e) => {
                    flush(t, session);
                    return Err(e);
                }
            };
            let mut r = Rd::new(&body);
            let _param_size = r.u32()?;
            Ok(r.tpm2b()?.to_vec())
        })();
        flush(t, ek);
        result
    })();
    flush(t, ak);
    result
}

/// `TPM2B_NAME` contents of the AK with this public point: `nameAlg || SHA-256(TPMT_PUBLIC)`.
/// Computed from our own template, so it also fixes the AK's attributes (restricted signing
/// key that never leaves its TPM).
pub fn ak_name(x: &[u8; 32], y: &[u8; 32]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut public = crate::ak_public_template();
    public.truncate(public.len() - 4); // empty unique.x and unique.y
    let mut public = Cmd { buf: public };
    public.tpm2b(x).tpm2b(y);
    debug_assert!(parse_ecc_public(&public.buf).is_ok());
    let mut name = TPM_ALG_SHA256.to_be_bytes().to_vec();
    name.extend_from_slice(&Sha256::digest(&public.buf));
    name
}
