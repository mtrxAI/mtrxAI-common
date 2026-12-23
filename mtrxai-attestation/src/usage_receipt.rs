//! Usage receipts: each peer signs the token counts it reports for a remote inference with the
//! same Ed25519 device key it registers with, so anyone holding the public key can check them.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use serde::{Deserialize, Serialize};

use crate::peer_auth::{verifying_key_from_hex, PeerAuthError};

pub const USAGE_RECEIPT_VERSION: u8 = 1;
const DOMAIN: &str = "mtrxai-usage-receipt";

/// What a peer states about one request. `role` is the signer's: "consumer" or "provider".
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsageClaim {
    pub req_id: String,
    pub role: String,
    pub consumer_peer_id: String,
    pub provider_peer_id: String,
    pub model: String,
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    pub total_tokens: u32,
}

/// The signature that travels with a usage report (the claim is the report itself).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReceiptSignature {
    pub version: u8,
    /// Unix seconds, signed.
    pub issued_at: i64,
    /// Hex Ed25519 signature.
    pub signature: String,
}

/// A claim with its signature and the key it verifies against.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsageReceipt {
    pub claim: UsageClaim,
    pub signature: ReceiptSignature,
    /// Hex Ed25519 key of the signer.
    pub public_key: String,
}

/// JSON array with a fixed field order: strings are escaped, so no field can run into the next.
pub fn canonical_usage_bytes(claim: &UsageClaim, version: u8, issued_at: i64) -> Vec<u8> {
    serde_json::json!([
        DOMAIN,
        version,
        claim.req_id,
        claim.role,
        claim.consumer_peer_id,
        claim.provider_peer_id,
        claim.model,
        claim.prompt_tokens,
        claim.completion_tokens,
        claim.total_tokens,
        issued_at,
    ])
    .to_string()
    .into_bytes()
}

pub fn sign_usage(key: &SigningKey, claim: &UsageClaim, issued_at: i64) -> ReceiptSignature {
    let bytes = canonical_usage_bytes(claim, USAGE_RECEIPT_VERSION, issued_at);
    ReceiptSignature {
        version: USAGE_RECEIPT_VERSION,
        issued_at,
        signature: hex::encode(key.sign(&bytes).to_bytes()),
    }
}

pub fn verify_usage(
    claim: &UsageClaim,
    signature: &ReceiptSignature,
    public_key_hex: &str,
) -> Result<(), PeerAuthError> {
    if signature.version != USAGE_RECEIPT_VERSION {
        return Err(PeerAuthError::InvalidSignature(format!(
            "unsupported receipt version {}",
            signature.version
        )));
    }
    let key = verifying_key_from_hex(public_key_hex)?;
    let sig = hex::decode(signature.signature.trim())
        .ok()
        .and_then(|b| <[u8; 64]>::try_from(b).ok())
        .ok_or_else(|| PeerAuthError::InvalidSignature("expected 64-byte hex".into()))?;
    let bytes = canonical_usage_bytes(claim, signature.version, signature.issued_at);
    key.verify(&bytes, &Signature::from_bytes(&sig))
        .map_err(|_| PeerAuthError::VerificationFailed)
}

impl UsageReceipt {
    pub fn verify(&self) -> Result<(), PeerAuthError> {
        verify_usage(&self.claim, &self.signature, &self.public_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer_auth::public_key_hex_from_signing_key;

    fn claim() -> UsageClaim {
        UsageClaim {
            req_id: "c:1".into(),
            role: "consumer".into(),
            consumer_peer_id: "c".into(),
            provider_peer_id: "p".into(),
            model: "llama3".into(),
            prompt_tokens: 10,
            completion_tokens: 25,
            total_tokens: 35,
        }
    }

    #[test]
    fn signs_and_detects_changes() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let public = public_key_hex_from_signing_key(&key);
        let sig = sign_usage(&key, &claim(), 1_700_000_000);
        verify_usage(&claim(), &sig, &public).unwrap();

        let fewer = UsageClaim {
            total_tokens: 1,
            ..claim()
        };
        assert!(verify_usage(&fewer, &sig, &public).is_err());
        let other_role = UsageClaim {
            role: "provider".into(),
            ..claim()
        };
        assert!(verify_usage(&other_role, &sig, &public).is_err());
        let later = ReceiptSignature {
            issued_at: 1_700_000_001,
            ..sig.clone()
        };
        assert!(verify_usage(&claim(), &later, &public).is_err());
        let other = public_key_hex_from_signing_key(&SigningKey::from_bytes(&[8; 32]));
        assert!(verify_usage(&claim(), &sig, &other).is_err());
    }

    /// Stored receipts must stay verifiable: a change here needs a new version.
    #[test]
    fn canonical_bytes_are_stable() {
        assert_eq!(
            String::from_utf8(canonical_usage_bytes(&claim(), 1, 5)).unwrap(),
            r#"["mtrxai-usage-receipt",1,"c:1","consumer","c","p","llama3",10,25,35,5]"#
        );
    }
}
