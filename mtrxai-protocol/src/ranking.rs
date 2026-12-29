use crate::peer::{GpuHostStatus, PeerInfo};
use serde_json::Value;

pub fn asn_key(asn: &str) -> String {
    asn.split_whitespace()
        .next()
        .unwrap_or(asn)
        .to_ascii_uppercase()
}

pub fn haversine_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    const EARTH_RADIUS_KM: f64 = 6371.0;
    let d_lat = (lat2 - lat1).to_radians();
    let d_lon = (lon2 - lon1).to_radians();
    let lat1 = lat1.to_radians();
    let lat2 = lat2.to_radians();
    let a = (d_lat / 2.0).sin().powi(2) + lat1.cos() * lat2.cos() * (d_lon / 2.0).sin().powi(2);
    let c = 2.0 * a.sqrt().asin();
    EARTH_RADIUS_KM * c
}

/// Load assumed for a peer that does not report GPU utilization.
const UNKNOWN_HOST_LOAD: f64 = 50.0;
/// The model must be loaded into memory before it can answer.
const COLD_MODEL_PENALTY: f64 = 100.0;
/// Penalty of a model running entirely on CPU; partial offload pays its CPU share.
const CPU_RESIDENCY_PENALTY: f64 = 40.0;
/// Penalty of each request already routed to the peer and not finished yet.
const IN_FLIGHT_PENALTY: f64 = 25.0;
/// Bonus of the peer that served this requester last: its session is already open and
/// its prompt cache is warm, so small load changes should not move a conversation.
const AFFINITY_BONUS: f64 = 30.0;
/// Upper bound of the network penalty, reached asymptotically by very distant peers.
const MAX_NETWORK_PENALTY: f64 = 60.0;
/// RTT at which the network penalty is half of its maximum.
const HALF_PENALTY_RTT_MS: f64 = 40.0;
/// Rough RTT per distance: light in fiber (~100 km per RTT ms) on a path twice as long.
const KM_PER_RTT_MS: f64 = 50.0;
/// Extra RTT when traffic crosses from one network operator to another.
const CROSS_ASN_RTT_MS: f64 = 6.0;

/// How busy a host is, from 0 (idle) to 100 (saturated).
pub fn host_load_score(gpu_host: &Option<GpuHostStatus>) -> f64 {
    match gpu_host {
        Some(gpu) if gpu.available => f64::from(gpu.utilization_pct.min(100)),
        _ => UNKNOWN_HOST_LOAD,
    }
}

/// Load of a peer for one model: host utilization plus the cost of running the model there.
///
/// `_status.cpu_pct` and `_status.gpu_pct` say where the model sits in memory, not how busy
/// the processor is: a model fully on GPU (`gpu_pct` 100) is the best case.
pub fn peer_load_score(model_entry: &Value, gpu_host: &Option<GpuHostStatus>) -> f64 {
    let mut score = host_load_score(gpu_host);
    if let Some(status) = model_entry.get("_status") {
        let loaded = status
            .get("loaded")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if loaded {
            let cpu = status.get("cpu_pct").and_then(|v| v.as_u64()).unwrap_or(0);
            score += CPU_RESIDENCY_PENALTY * cpu.min(100) as f64 / 100.0;
        } else {
            score += COLD_MODEL_PENALTY;
        }
    }
    score
}

/// RTT estimated from location and network operator, for peers never measured directly.
/// `None` when either position is missing or invalid.
pub fn estimated_rtt_ms(from: Option<&PeerInfo>, to: Option<&PeerInfo>) -> Option<f64> {
    let (from, to) = (from?, to?);
    let km = haversine_km(from.lat, from.lon, to.lat, to.lon);
    if !km.is_finite() {
        return None;
    }
    let cross_asn = if asn_key(&from.asn) == asn_key(&to.asn) {
        0.0
    } else {
        CROSS_ASN_RTT_MS
    };
    Some(km / KM_PER_RTT_MS + cross_asn)
}

/// Network penalty from 0 (same place) towards 60 (other side of the world).
/// An unknown RTT counts as the worst case.
pub fn network_score(rtt_ms: Option<f64>) -> f64 {
    match rtt_ms {
        Some(rtt) if rtt.is_finite() => {
            let rtt = rtt.max(0.0);
            MAX_NETWORK_PENALTY * rtt / (rtt + HALF_PENALTY_RTT_MS)
        }
        _ => MAX_NETWORK_PENALTY,
    }
}

/// Overall cost of routing a request to a peer; the lowest wins.
///
/// Load and distance are summed instead of compared one after the other, so a nearby peer
/// wins until it is busy enough that a farther one answers sooner.
pub fn route_score(
    load_score: f64,
    rtt_ms: Option<f64>,
    in_flight: u32,
    served_last_request: bool,
) -> f64 {
    let affinity = if served_last_request {
        AFFINITY_BONUS
    } else {
        0.0
    };
    load_score + network_score(rtt_ms) + IN_FLIGHT_PENALTY * f64::from(in_flight) - affinity
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn asn_key_takes_first_token() {
        assert_eq!(asn_key("AS123 Example ISP"), "AS123");
    }

    #[test]
    fn haversine_same_point_is_zero() {
        assert!((haversine_km(45.0, 9.0, 45.0, 9.0)).abs() < 1e-6);
    }

    fn gpu(utilization_pct: u8) -> Option<GpuHostStatus> {
        serde_json::from_value(json!({
            "available": true,
            "utilization_pct": utilization_pct,
            "memory_used_mb": 0,
            "memory_total_mb": 0,
            "memory_free_mb": 0
        }))
        .unwrap()
    }

    fn at(lat: f64, lon: f64, asn: &str) -> PeerInfo {
        PeerInfo {
            lat,
            lon,
            asn: asn.to_string(),
            city: None,
            country: None,
        }
    }

    fn on_gpu() -> Value {
        json!({ "_status": { "loaded": true, "cpu_pct": 0, "gpu_pct": 100 } })
    }

    #[test]
    fn model_on_gpu_beats_cpu_and_unloaded() {
        let on_cpu = json!({ "_status": { "loaded": true, "cpu_pct": 100, "gpu_pct": 0 } });
        let unloaded = json!({ "_status": { "loaded": false } });
        let gpu_score = peer_load_score(&on_gpu(), &gpu(10));
        let cpu_score = peer_load_score(&on_cpu, &gpu(10));
        assert!(gpu_score < cpu_score);
        assert!(cpu_score < peer_load_score(&unloaded, &gpu(10)));
    }

    #[test]
    fn missing_gpu_report_is_not_idle() {
        assert!(host_load_score(&None) > host_load_score(&gpu(10)));
        assert!(host_load_score(&None) < host_load_score(&gpu(90)));
    }

    #[test]
    fn network_score_grows_with_rtt_and_is_bounded() {
        assert_eq!(network_score(Some(0.0)), 0.0);
        assert!(network_score(Some(10.0)) < network_score(Some(100.0)));
        assert!(network_score(Some(1e9)) <= network_score(None));
        assert_eq!(network_score(Some(f64::NAN)), network_score(None));
    }

    #[test]
    fn estimated_rtt_needs_valid_positions() {
        let milan = at(45.46, 9.19, "AS1 A");
        assert_eq!(estimated_rtt_ms(Some(&milan), None), None);
        assert_eq!(
            estimated_rtt_ms(Some(&milan), Some(&at(f64::NAN, 0.0, "AS1"))),
            None
        );
        let same = estimated_rtt_ms(Some(&milan), Some(&at(45.46, 9.19, "AS1 B"))).unwrap();
        let other = estimated_rtt_ms(Some(&milan), Some(&at(45.46, 9.19, "AS2"))).unwrap();
        assert!(same < other);
    }

    #[test]
    fn busy_near_peer_loses_to_idle_regional_peer_but_not_to_idle_overseas_peer() {
        let milan = at(45.46, 9.19, "AS1");
        let frankfurt = at(50.11, 8.68, "AS2");
        let new_york = at(40.71, -74.01, "AS3");
        let score = |to: &PeerInfo, util: u8| {
            route_score(
                peer_load_score(&on_gpu(), &gpu(util)),
                estimated_rtt_ms(Some(&milan), Some(to)),
                0,
                false,
            )
        };
        assert!(score(&milan, 5) < score(&frankfurt, 0));
        assert!(score(&milan, 40) > score(&frankfurt, 0));
        assert!(score(&milan, 40) < score(&new_york, 0));
        assert!(score(&milan, 100) > score(&new_york, 0));
    }

    #[test]
    fn in_flight_requests_and_affinity_shift_the_score() {
        assert!(route_score(10.0, Some(5.0), 1, false) > route_score(10.0, Some(5.0), 0, false));
        // A conversation stays put on small load changes, and moves on large ones.
        assert!(route_score(30.0, Some(5.0), 0, true) < route_score(10.0, Some(5.0), 0, false));
        assert!(route_score(90.0, Some(5.0), 0, true) > route_score(10.0, Some(5.0), 0, false));
    }
}
