//! Proof that an attestation key lives in a genuine TPM: the lobby's side (see `ek`).
//!
//! [`verify_certificate`] checks an EK certificate up to a manufacturer's root, and
//! [`make_credential`] encrypts a secret that only the TPM holding that EK and the named AK
//! can return.
//!
//! Not checked: revocation lists of the manufacturers.

use crate::ek::{ak_name, Credential, EkKind};
use crate::{hex, unhex32, Result, TpmError};
use aes::Aes128;
use cfb_mode::cipher::{AsyncStreamCipher, KeyIvInit};
use hmac::{Hmac, Mac};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::traits::PublicKeyParts;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::sync::OnceLock;
use x509_parser::prelude::*;

const ROOTS: &str = include_str!("../roots/tpm-roots.pem");
const INTERMEDIATES: &str = include_str!("../roots/tpm-intermediates.pem");
const INTEL_PTT_ROOT: &str = include_str!("../roots/intel-ptt-root.pem");
const INTEL_PTT_INTERMEDIATE: &str = include_str!("../roots/intel-ptt-intermediate.pem");
const MAX_CHAIN: usize = 6;
const MAX_EXTRA_CERTS: usize = 16;
const MAX_CERT_BYTES: usize = 8192;

/// CA certificates (DER). Only `roots` are trusted by themselves.
#[derive(Debug, Clone, Default)]
pub struct TrustStore {
    pub roots: Vec<Vec<u8>>,
    pub intermediates: Vec<Vec<u8>>,
}

impl TrustStore {
    pub fn from_pem(roots: &str, intermediates: &str) -> Result<Self> {
        Ok(Self {
            roots: pem_certificates(roots)?,
            intermediates: pem_certificates(intermediates)?,
        })
    }

    /// TPM manufacturers (and Google's virtual TPMs), from the bundled list.
    pub fn manufacturers() -> &'static TrustStore {
        static STORE: OnceLock<TrustStore> = OnceLock::new();
        STORE.get_or_init(|| {
            TrustStore::from_pem(
                &[ROOTS, INTEL_PTT_ROOT].concat(),
                &[INTERMEDIATES, INTEL_PTT_INTERMEDIATE].concat(),
            )
            .expect("bundled certificates are readable")
        })
    }
}

fn pem_certificates(pem: &str) -> Result<Vec<Vec<u8>>> {
    Pem::iter_from_buffer(pem.as_bytes())
        .map(|p| {
            p.map(|p| p.contents)
                .map_err(|_| TpmError::Malformed("certificate PEM"))
        })
        .collect()
}

/// Key of a certificate that leads to a trusted root.
#[derive(Debug, Clone)]
pub struct VerifiedEk {
    /// Name of the root certificate, for people.
    pub root: String,
    /// SHA-256 of the EK public key (modulus, or `x || y`), hex. Identifies the TPM.
    pub fingerprint: String,
    key: EkKey,
}

#[derive(Debug, Clone)]
enum EkKey {
    Rsa(rsa::RsaPublicKey),
    P256(p256::PublicKey),
}

fn parse(der: &[u8]) -> Result<X509Certificate<'_>> {
    match X509Certificate::from_der(der) {
        Ok((_, cert)) => Ok(cert),
        Err(_) => Err(TpmError::Malformed("certificate")),
    }
}

/// Verify `certificate` at Unix time `now`. `extra` are untrusted certificates that may link
/// it to a root (from the TPM itself).
pub fn verify_certificate(
    certificate: &[u8],
    extra: &[Vec<u8>],
    store: &TrustStore,
    now: i64,
) -> Result<VerifiedEk> {
    if extra.len() > MAX_EXTRA_CERTS
        || extra
            .iter()
            .map(Vec::len)
            .chain([certificate.len()])
            .any(|len| len > MAX_CERT_BYTES)
    {
        return Err(TpmError::Malformed("too many or too large certificates"));
    }
    let leaf = parse(certificate)?;
    if leaf.is_ca() {
        return Err(TpmError::Verify("this is a CA, not an EK certificate"));
    }
    if let Ok(Some(usage)) = leaf.key_usage() {
        if !usage.value.key_encipherment() && !usage.value.key_agreement() {
            return Err(TpmError::Verify("the certificate is not for an EK"));
        }
    }
    check_dates(&leaf, now)?;
    let key = ek_key(&leaf)?;

    // Certificates that do not parse cannot be issuers.
    let candidates = |certs: &'_ [Vec<u8>]| -> Vec<Vec<u8>> {
        certs.iter().filter(|c| parse(c).is_ok()).cloned().collect()
    };
    let roots = candidates(&store.roots);
    let mut links = candidates(&store.intermediates);
    links.extend(candidates(extra));
    let root = find_root(&leaf, &roots, &links, now, 0)
        .ok_or(TpmError::Verify("no trusted TPM manufacturer signed it"))?;

    let raw = match &key {
        EkKey::Rsa(k) => k.n().to_bytes_be(),
        EkKey::P256(k) => k.to_encoded_point(false).as_bytes()[1..].to_vec(),
    };
    Ok(VerifiedEk {
        root,
        fingerprint: hex(&Sha256::digest(raw)),
        key,
    })
}

fn check_dates(cert: &X509Certificate, now: i64) -> Result<()> {
    let v = cert.validity();
    if now < v.not_before.timestamp() || now > v.not_after.timestamp() {
        return Err(TpmError::Verify("certificate expired or not valid yet"));
    }
    Ok(())
}

/// Name of the trusted root that `cert` leads to.
fn find_root(
    cert: &X509Certificate,
    roots: &[Vec<u8>],
    links: &[Vec<u8>],
    now: i64,
    depth: usize,
) -> Option<String> {
    if depth >= MAX_CHAIN {
        return None;
    }
    let issued_by = |issuer: &X509Certificate| {
        // As text: some manufacturers encode the same name in two ways. The signature decides.
        issuer.subject().to_string() == cert.issuer().to_string()
            && may_sign_certificates(issuer, depth)
            && check_dates(issuer, now).is_ok()
            && signature_verifies(cert, issuer)
    };
    for root in roots.iter().filter_map(|c| parse(c).ok()) {
        if issued_by(&root) {
            return Some(display_name(&root));
        }
    }
    links
        .iter()
        .filter_map(|c| parse(c).ok())
        .filter(|link| issued_by(link))
        .find_map(|link| find_root(&link, roots, links, now, depth + 1))
}

/// `below`: CA certificates between this one and the EK certificate.
fn may_sign_certificates(issuer: &X509Certificate, below: usize) -> bool {
    let ca = matches!(issuer.basic_constraints(), Ok(Some(bc)) if bc.value.ca
        && bc.value.path_len_constraint.is_none_or(|max| below <= max as usize));
    let usage = match issuer.key_usage() {
        Ok(Some(usage)) => usage.value.key_cert_sign(),
        Ok(None) => true,
        Err(_) => false,
    };
    ca && usage
}

fn display_name(cert: &X509Certificate) -> String {
    let text = |attr: Option<&AttributeTypeAndValue>| {
        attr.and_then(|a| a.as_str().ok())
            .unwrap_or_default()
            .to_string()
    };
    let organization = text(cert.subject().iter_organization().next());
    let name = text(cert.subject().iter_common_name().next());
    if organization.is_empty() || name.contains(&organization) {
        name
    } else {
        format!("{organization}: {name}")
    }
}

fn signature_verifies(cert: &X509Certificate, issuer: &X509Certificate) -> bool {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    let signed: &[u8] = cert.tbs_certificate.as_ref();
    let signature: &[u8] = &cert.signature_value.data;
    let key: &[u8] = &issuer.public_key().subject_public_key.data;
    let algorithm = cert.signature_algorithm.algorithm.to_id_string();
    let digest: Vec<u8> = match algorithm.as_str() {
        "1.2.840.113549.1.1.11" | "1.2.840.10045.4.3.2" => Sha256::digest(signed).to_vec(),
        "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => Sha384::digest(signed).to_vec(),
        "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" => Sha512::digest(signed).to_vec(),
        _ => return false, // SHA-1 and older included
    };
    if algorithm.starts_with("1.2.840.113549.") {
        let Ok(key) = rsa::RsaPublicKey::from_pkcs1_der(key) else {
            return false;
        };
        let padding = match digest.len() {
            32 => rsa::Pkcs1v15Sign::new::<Sha256>(),
            48 => rsa::Pkcs1v15Sign::new::<Sha384>(),
            _ => rsa::Pkcs1v15Sign::new::<Sha512>(),
        };
        return key.size() >= 256 && key.verify(padding, &digest, signature).is_ok();
    }
    macro_rules! ecdsa {
        ($curve:ident) => {{
            let key = $curve::ecdsa::VerifyingKey::from_sec1_bytes(key);
            let signature = $curve::ecdsa::DerSignature::try_from(signature)
                .ok()
                .and_then(|s| $curve::ecdsa::Signature::try_from(s).ok());
            matches!((key, signature), (Ok(k), Some(s)) if k.verify_prehash(&digest, &s).is_ok())
        }};
    }
    match key.len() {
        65 => ecdsa!(p256),
        97 => ecdsa!(p384),
        133 => ecdsa!(p521),
        _ => false,
    }
}

fn ek_key(cert: &X509Certificate) -> Result<EkKey> {
    // Read by shape: some manufacturers label an RSA key with the OAEP identifier.
    let raw: &[u8] = &cert.public_key().subject_public_key.data;
    if let Ok(key) = rsa::RsaPublicKey::from_pkcs1_der(raw) {
        if key.size() == 256 {
            return Ok(EkKey::Rsa(key));
        }
    } else if raw.len() == 65 {
        if let Ok(key) = p256::PublicKey::from_sec1_bytes(raw) {
            return Ok(EkKey::P256(key));
        }
    }
    Err(TpmError::Verify("the EK is not RSA 2048 or P-256"))
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| TpmError::Malformed("no randomness"))?;
    Ok(out)
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// KDFa of the TPM 2.0 library specification, for at most 256 bits.
fn kdfa(key: &[u8], label: &[u8], context: &[u8], bits: u32) -> [u8; 32] {
    hmac_sha256(
        key,
        &[
            &1u32.to_be_bytes(),
            label,
            &[0],
            context,
            &bits.to_be_bytes(),
        ],
    )
}

/// `TPM2_MakeCredential`: encrypt `value` so that only the TPM holding `ek` returns it, and
/// only if the AK with public point (`ak_x`, `ak_y`) is in the same TPM.
pub fn make_credential(
    ek: &VerifiedEk,
    ak_x: &str,
    ak_y: &str,
    value: &[u8; 32],
) -> Result<Credential> {
    let name = ak_name(&unhex32(ak_x)?, &unhex32(ak_y)?);
    const LABEL: &[u8] = b"IDENTITY";
    let (kind, seed, secret) = match &ek.key {
        EkKey::Rsa(key) => {
            let seed: [u8; 32] = random()?;
            let padding = rsa::Oaep::new_with_label::<Sha256, _>("IDENTITY\0");
            let secret = key
                .encrypt(&mut rsa::rand_core::OsRng, padding, &seed)
                .map_err(|_| TpmError::Verify("cannot encrypt to the EK"))?;
            (EkKind::Rsa2048, seed, secret)
        }
        EkKey::P256(key) => {
            let ephemeral = p256::ecdh::EphemeralSecret::random(&mut rsa::rand_core::OsRng);
            let own = ephemeral.public_key().to_encoded_point(false);
            let theirs = key.to_encoded_point(false);
            let shared = ephemeral.diffie_hellman(key);
            let (Some(own_x), Some(own_y), Some(their_x)) = (own.x(), own.y(), theirs.x()) else {
                return Err(TpmError::Verify("the EK is not a usable point"));
            };
            // KDFe of the TPM 2.0 library specification.
            let mut h = Sha256::new();
            h.update(1u32.to_be_bytes());
            h.update(shared.raw_secret_bytes());
            h.update(LABEL);
            h.update([0]);
            h.update(own_x);
            h.update(their_x);
            let mut point = Vec::with_capacity(68);
            for half in [own_x, own_y] {
                point.extend_from_slice(&32u16.to_be_bytes());
                point.extend_from_slice(half);
            }
            (EkKind::P256, h.finalize().into(), point)
        }
    };

    let aes_key = kdfa(&seed, b"STORAGE", &name, 128);
    let mut identity = 32u16.to_be_bytes().to_vec();
    identity.extend_from_slice(value);
    cfb_mode::Encryptor::<Aes128>::new_from_slices(&aes_key[..16], &[0u8; 16])
        .expect("key and iv sizes")
        .encrypt(&mut identity);
    let hmac_key = kdfa(&seed, b"INTEGRITY", &[], 256);
    let integrity = hmac_sha256(&hmac_key, &[&identity, &name]);
    let mut blob = 32u16.to_be_bytes().to_vec();
    blob.extend_from_slice(&integrity);
    blob.extend_from_slice(&identity);
    Ok(Credential {
        ek: kind,
        blob: hex(&blob),
        secret: hex(&secret),
    })
}

/// A fresh random secret for [`make_credential`].
pub fn new_secret() -> Result<[u8; 32]> {
    random()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_798_400_000; // December 2026

    #[test]
    fn every_bundled_intermediate_leads_to_a_bundled_root() {
        let store = TrustStore::manufacturers();
        assert!(store.roots.len() > 20 && store.intermediates.len() > 100);
        let mut orphans = Vec::new();
        for der in &store.intermediates {
            let cert = parse(der).unwrap();
            if find_root(&cert, &store.roots, &store.intermediates, NOW, 0).is_none() {
                orphans.push(cert.subject().to_string());
            }
        }
        assert!(orphans.is_empty(), "{orphans:#?}");
    }

    #[test]
    fn a_ca_certificate_is_not_an_ek() {
        let store = TrustStore::manufacturers();
        assert!(verify_certificate(&store.intermediates[0], &[], store, NOW).is_err());
        assert!(verify_certificate(b"junk", &[], store, NOW).is_err());
    }
}
