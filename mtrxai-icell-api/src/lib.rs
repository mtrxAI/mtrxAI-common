//! Inference-cell admin API contract (`/mtrxai/v1/*`).

use serde::{Deserialize, Serialize};

pub const ADMIN_API_PREFIX: &str = "/mtrxai/v1";
pub const INFO_PATH: &str = "/mtrxai/v1/info";
pub const MODELS_PULL_PATH: &str = "/mtrxai/v1/models/pull";
pub const MODELS_LOAD_PATH: &str = "/mtrxai/v1/models/load";
pub const MODELS_UNLOAD_PATH: &str = "/mtrxai/v1/models/unload";
pub const MODELS_DELETE_PATH: &str = "/mtrxai/v1/models/delete";
/// Sealed inference: body is an `mtrxai-sealed` envelope only the cell can open.
pub const SEALED_PATH: &str = "/mtrxai/v1/sealed";
/// Fresh, nonce-bound evidence about the cell (see [`AttestChallenge`]).
pub const ATTEST_PATH: &str = "/mtrxai/v1/attest";

pub mod paths {
    pub fn pull_job(job_id: &str) -> String {
        format!("{}/{}", super::MODELS_PULL_PATH, job_id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EngineKind {
    Ollama,
    Llamacpp,
}

impl EngineKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ollama => "ollama",
            Self::Llamacpp => "llamacpp",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ollama" => Some(Self::Ollama),
            "llamacpp" | "llama.cpp" | "llama_cpp" => Some(Self::Llamacpp),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CellInfo {
    pub engine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inference_api: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_api: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Public key for sealed (cell-terminated) end-to-end encryption.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e2ee: Option<CellE2eeInfo>,
    /// TEE evidence binding `e2ee.public_key` to the measured cell, when the cell runs in a CVM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<CellAttestation>,
    /// True when inference routes require a bearer token.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub inference_auth: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CellE2eeInfo {
    /// Protocol label, e.g. `mtrxai-sealed-v1`.
    pub protocol: String,
    /// X25519 public key, base64.
    pub public_key: String,
    /// Short key id (first 8 bytes of SHA-256 of the key, hex).
    pub key_id: String,
    /// Path for sealed requests.
    pub path: String,
    /// Unix time after which the key is rotated out (a grace period follows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// Path for fresh attestation challenges, when the cell has hardware evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attest_path: Option<String>,
}

/// Body of `POST /mtrxai/v1/attest`. Inference-authorised (it is part of sending a prompt).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttestChallenge {
    /// 32 random bytes chosen by the consumer, hex.
    pub nonce: String,
    /// Key the consumer is about to seal to; the cell answers for that key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
}

/// Answer to [`AttestChallenge`]. For `provider = "tpm2"` the evidence is the base64 JSON of
/// `mtrxai_tpm::challenge::ChallengeEvidence`: a quote over the boot PCRs plus IMA PCR 10
/// with `extraData = SHA-256("mtrxai-icell-challenge-v1" || report_data || nonce)`, and the
/// IMA log. For TEE providers `inblob = SHA-512` of that same data.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttestResponse {
    pub key_id: String,
    /// X25519 public key, base64 (the key `report_data` commits to).
    pub public_key: String,
    pub attestation: CellAttestation,
    /// Unix time the evidence was produced (informational; freshness comes from the nonce).
    pub issued_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CellAttestation {
    /// configfs-tsm provider, e.g. `tdx_guest` or `sev_guest`.
    pub provider: String,
    /// Raw quote / report, base64.
    pub evidence: String,
    /// The 64-byte report_data committed in the evidence, base64
    /// (`SHA-512("mtrxai-icell-attest-v1" || public_key)`).
    pub report_data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PullRequest {
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PullAccepted {
    pub job_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Queued,
    Running,
    Importing,
    Ok,
    Failed,
}

impl JobStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Importing => "importing",
            Self::Ok => "ok",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PullJobRecord {
    pub id: String,
    pub status: JobStatus,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub started_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelActionRequest {
    pub model_id: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_parse() {
        assert_eq!(EngineKind::parse("Ollama"), Some(EngineKind::Ollama));
        assert_eq!(EngineKind::parse("llama.cpp"), Some(EngineKind::Llamacpp));
    }

    #[test]
    fn cell_info_without_new_fields_still_parses() {
        let raw = r#"{"engine":"llamacpp","inference_api":"openai","admin_api":"mtrxai/v1","version":"0.4.0"}"#;
        let info: CellInfo = serde_json::from_str(raw).unwrap();
        assert!(info.e2ee.is_none());
        assert!(!info.inference_auth);
    }
}
