//! Messages that register a cell's TPM as genuine at the lobby.
//!
//! 1. The peer asks its cell for a [`TpmIdentity`](crate::ek::TpmIdentity)
//!    (`POST` [`CELL_IDENTITY_PATH`]).
//! 2. It sends the EK certificate to the lobby ([`TpmChallengeRequest`]) and gets a
//!    [`Credential`] for that EK.
//! 3. The cell's TPM decrypts it (`POST` [`CELL_ACTIVATE_PATH`]).
//! 4. The peer returns the secret ([`TpmProof`]); the lobby records the attestation key.
//!
//! Consumers then ask the lobby about the key that signed a cell's evidence
//! ([`GENUINE_TPMS_PATH`]).

use crate::ek::Credential;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// On the cell, inference-authorised.
pub const CELL_IDENTITY_PATH: &str = "/mtrxai/v1/tpm/identity";
/// On the cell, inference-authorised. Body: [`Credential`]. Answer: [`ActivatedCredential`].
pub const CELL_ACTIVATE_PATH: &str = "/mtrxai/v1/tpm/activate";
/// On the lobby, peer-authenticated.
pub const LOBBY_CHALLENGE_PATH: &str = "/api/peers/tpm/challenge";
/// On the lobby, peer-authenticated.
pub const LOBBY_PROOF_PATH: &str = "/api/peers/tpm/proof";
/// On the lobby, public: `?ak=<fingerprint>,<fingerprint>`.
pub const GENUINE_TPMS_PATH: &str = "/api/public/tpms";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivatedCredential {
    /// Hex.
    pub secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TpmChallengeRequest {
    /// Peer auth (`peer_id|timestamp` signature, as for other peer APIs).
    pub peer_id: String,
    pub timestamp: i64,
    pub signature: String,
    pub ak_x: String,
    pub ak_y: String,
    /// EK certificate (DER, hex).
    pub certificate: String,
    /// Further certificates that may link it to a manufacturer's root (DER, hex).
    #[serde(default)]
    pub chain: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TpmChallengeResponse {
    pub challenge_id: String,
    pub credential: Credential,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TpmProof {
    pub peer_id: String,
    pub timestamp: i64,
    pub signature: String,
    pub challenge_id: String,
    /// The decrypted secret, hex.
    pub secret: String,
}

/// An attestation key proven to live in a manufacturer-certified TPM.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GenuineTpm {
    /// As in [`VerifiedQuote::ak_fingerprint`](crate::VerifiedQuote).
    pub ak_fingerprint: String,
    /// Name of the manufacturer's root certificate.
    pub manufacturer: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GenuineTpmsResponse {
    pub tpms: Vec<GenuineTpm>,
}

/// Fingerprint of an attestation key, as consumers compute it from a quote.
pub fn ak_fingerprint(ak_x: &str, ak_y: &str) -> crate::Result<String> {
    let mut h = Sha256::new();
    h.update(crate::unhex32(ak_x)?);
    h.update(crate::unhex32(ak_y)?);
    Ok(crate::hex(&h.finalize()))
}
