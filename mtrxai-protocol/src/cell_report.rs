//! Network-wide blocking of peers whose inference cell was caught tampered with.
//!
//! A consumer that finds tamper evidence in a provider's fresh attestation answer reports it to
//! the lobby. The lobby does not take the reporter's word for it: the report carries the
//! answer exactly as the provider relayed it, signed by the provider's own peer key, so the
//! lobby can check both who sent it and what the TPM-signed evidence shows. Only evidence the
//! lobby can verify by itself blocks a peer; anything else waits for an admin.

use serde::{Deserialize, Serialize};

/// `POST` a [`CellTamperReport`] here (peer-authenticated).
pub const CELL_REPORT_PATH: &str = "/api/peers/cell-tamper-reports";
/// `GET` the peers the lobby blocks network-wide ([`BlockedPeersResponse`]).
pub const BLOCKED_PEERS_PATH: &str = "/api/public/peers/blocked";
/// Ban reason used for cells caught tampered with.
pub const BAN_REASON_CELL_TAMPERED: &str = "cell_tampered";
/// Field of the provider's relay line that carries a [`SignedAttestAnswer`].
pub const SIGNED_ANSWER_FIELD: &str = "mtrxai_attest_answer";
const RELAY_CONTEXT: &str = "mtrxai-cell-attest-relay-v1";

/// Bytes the provider signs with its peer key when it relays its cell's answer.
pub fn relay_signed_bytes(provider_peer_id: &str, nonce_hex: &str, answer: &[u8]) -> Vec<u8> {
    let mut out = format!("{RELAY_CONTEXT}|{provider_peer_id}|{nonce_hex}|").into_bytes();
    out.extend_from_slice(answer);
    out
}

/// The cell's answer (raw JSON bytes, base64) as relayed and signed by the provider peer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedAttestAnswer {
    pub provider_peer_id: String,
    pub answer_b64: String,
    /// Ed25519 signature (hex) over [`relay_signed_bytes`] with the provider's peer key.
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CellTamperReport {
    /// Peer auth of the reporter (`peer_id|timestamp` signature, as for other peer APIs).
    pub reporter_peer_id: String,
    pub timestamp: i64,
    pub signature: String,
    pub provider_peer_id: String,
    /// The challenge nonce (hex) the answer must be bound to.
    pub nonce: String,
    pub answer: SignedAttestAnswer,
    /// What the reporter found (shown to admins; not trusted).
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CellTamperReportAck {
    pub incident_id: String,
    /// The lobby confirmed the tampering from the evidence alone.
    pub verified: bool,
    /// The provider is now blocked network-wide.
    pub blocked: bool,
    pub finding: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockedPeer {
    pub peer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Unix time of the block.
    pub since: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockedPeersResponse {
    pub peers: Vec<BlockedPeer>,
}

// ---------------------------------------------------------------------------------------------
// Official icell builds
// ---------------------------------------------------------------------------------------------

/// `GET` the executables of every official icell release ([`CellBuildsResponse`]).
pub const CELL_BUILDS_PATH: &str = "/api/public/cell-builds";
/// The cell's own executable (`/usr/local/bin/mtrxai-icell` in the image).
pub const CELL_COMPONENT_ICELL: &str = "mtrxai-icell";
/// The inference engine (`/app/llama-server` in the image).
pub const CELL_COMPONENT_LLAMA: &str = "llama-server";

/// Which component a measured path belongs to (by file name), if any.
pub fn cell_component_of(path: &str) -> Option<&'static str> {
    let name = path.rsplit('/').next().unwrap_or(path);
    match name {
        CELL_COMPONENT_ICELL => Some(CELL_COMPONENT_ICELL),
        CELL_COMPONENT_LLAMA => Some(CELL_COMPONENT_LLAMA),
        _ => None,
    }
}

/// One executable of an official icell image, as measured by IMA (SHA-256, lowercase hex).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CellBuildFile {
    pub component: String,
    pub sha256: String,
}

/// What the icell release CI writes for each image (`cell_build.json`) and the lobby stores.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CellBuildManifest {
    pub version: String,
    /// `cpu` or `cuda`.
    pub variant: String,
    /// `amd64` or `arm64`.
    pub arch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_sha: Option<String>,
    /// Image the files were measured in (`repo:tag` or digest).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    pub files: Vec<CellBuildFile>,
}

/// One accepted executable, with the release it comes from.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CellBuild {
    pub component: String,
    pub sha256: String,
    pub version: String,
    pub variant: String,
    pub arch: String,
}

/// Executables of official icell releases that are not revoked.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CellBuildsResponse {
    pub builds: Vec<CellBuild>,
}

impl CellBuildsResponse {
    /// The official build that `sha256` of `component` comes from.
    pub fn find(&self, component: &str, sha256: &str) -> Option<&CellBuild> {
        self.builds
            .iter()
            .find(|b| b.component == component && b.sha256.eq_ignore_ascii_case(sha256))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_bytes_bind_provider_and_nonce() {
        let a = relay_signed_bytes("p1", "00", b"{}");
        assert_ne!(a, relay_signed_bytes("p2", "00", b"{}"));
        assert_ne!(a, relay_signed_bytes("p1", "01", b"{}"));
        assert!(a.ends_with(b"|{}"));
    }

    #[test]
    fn components_are_recognised_by_file_name() {
        assert_eq!(
            cell_component_of("/usr/local/bin/mtrxai-icell"),
            Some(CELL_COMPONENT_ICELL)
        );
        assert_eq!(
            cell_component_of("/app/llama-server"),
            Some(CELL_COMPONENT_LLAMA)
        );
        assert_eq!(cell_component_of("/tmp/llama-server.bak"), None);
        let list = CellBuildsResponse {
            builds: vec![CellBuild {
                component: CELL_COMPONENT_LLAMA.into(),
                sha256: "ab".repeat(32),
                version: "0.7.0".into(),
                variant: "cpu".into(),
                arch: "amd64".into(),
            }],
        };
        assert!(list.find(CELL_COMPONENT_LLAMA, &"AB".repeat(32)).is_some());
        assert!(list.find(CELL_COMPONENT_ICELL, &"ab".repeat(32)).is_none());
    }
}
