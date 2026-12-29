//! Shared lobby wire protocol types and ranking helpers.

pub mod cell_report;
mod peer;
mod presence;
mod protocol;
mod ranking;
pub mod vision;
mod webrtc;

pub use peer::{GpuDeviceInfo, GpuHostStatus, PeerInfo};
pub use presence::{PresencePeer, PresencePeersResponse};
pub use protocol::ProtocolMessage;
pub use ranking::{
    asn_key, estimated_rtt_ms, haversine_km, host_load_score, network_score, peer_load_score,
    route_score,
};
pub use webrtc::IceServerConfig;
