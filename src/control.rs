use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::{
    config::DialOptions,
    error::ErrorFields,
    mux::CurrentConnectionHealth,
    telemetry::{PeerTelemetry, TelemetryWindow},
};

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlRequest {
    Status,
    ReachabilityStatus,
    ReloadPeers,
    /// Read config.toml's `[edge]` again and apply it without a restart.
    ReloadEdge,
    IdentitySnapshot {
        current: iroh::EndpointId,
        next: iroh::EndpointId,
    },
    IdentityAbort {
        current: iroh::EndpointId,
    },
    /// Wait for cached peer transitions without polling the network.
    PeerEvents {
        #[serde(default)]
        instance: Option<String>,
        #[serde(default)]
        after: u64,
        #[serde(default)]
        timeout_ms: u64,
    },
    Undial {
        peer: String,
        protocol: String,
    },
    Expose {
        protocol: String,
        socket: PathBuf,
        #[serde(default = "default_persist")]
        persist: bool,
        /// Send the connecting peer's identity as a first line to the socket.
        #[serde(default)]
        peer_header: bool,
        /// The plugin this socket serves, which makes the grants
        /// `plugin:<protocol>[/<part>]` and the peer header mandatory.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        plugin: Option<String>,
    },
    ExposeExec {
        protocol: String,
        argv: Vec<String>,
        max_children: usize,
        #[serde(default = "default_persist")]
        persist: bool,
        /// The plugin this command serves.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        plugin: Option<String>,
    },
    ExposeTcp {
        protocol: String,
        addr: String,
        #[serde(default = "default_persist")]
        persist: bool,
    },
    Unexpose {
        protocol: String,
    },
    Dial {
        peer: String,
        protocol: String,
        #[serde(default, skip_serializing_if = "DialOptions::is_default")]
        options: DialOptions,
    },
    DialTcp {
        peer: String,
        protocol: String,
        bind: String,
        #[serde(default, skip_serializing_if = "DialOptions::is_default")]
        options: DialOptions,
    },
    Ping {
        peer: String,
    },
    /// One-shot service probe: a single ALPN connect against a peer, bounded by
    /// the caller's own deadline. Deliberately not a dial: it installs no
    /// listener, keeps no state, and never consults the shared dial backoff.
    Probe {
        peer: String,
        protocol: String,
        timeout_ms: u64,
    },
    /// Open a stream to `service` on `peer` and turn this control connection
    /// into it. Answered with zero or more `waiting` lines while the peer is
    /// away (for at most `wait_ms`), then `connected` and the raw stream, or an
    /// `error` line. See docs/plugins.md.
    Connect {
        peer: String,
        service: String,
        #[serde(default)]
        wait_ms: u64,
    },
    DropTunnelConnections,
    SetTunnelBlocked {
        blocked: bool,
    },
    ReapTunnelSessions {
        ttl_millis: u64,
    },
    RecycleEndpoint,
    Restart,
    Shutdown,
}

fn default_persist() -> bool {
    true
}

/// A configured listener skipped at daemon startup. The declaration remains
/// in config so it can be retried after its path or port is repaired.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DialRestoreFailure {
    pub peer: String,
    pub protocol: String,
    pub tcp: Option<String>,
    pub code: String,
    pub class: String,
    pub error: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlResponse {
    IdentitySnapshot,
    PeerEvents {
        #[serde(flatten)]
        batch: crate::presence::PeerEvents,
    },

    Ok,
    Status {
        node_id: String,
        endpoint_addr: serde_json::Value,
        exposed_protocols: Vec<String>,
        dial_sockets: Vec<PathBuf>,
        audit: Option<crate::audit::AuditStatus>,
    },
    ReachabilityStatus {
        version: String,
        node_id: String,
        endpoint_addr: serde_json::Value,
        exposed_protocols: Vec<String>,
        dial_sockets: Vec<PathBuf>,
        audit: Option<crate::audit::AuditStatus>,
        peers: Vec<PeerReachability>,
        /// Durable loss/resume counters, keyed by peer label.
        connection_telemetry: BTreeMap<String, PeerTelemetry>,
        /// The time range and reset context for the cumulative counters.
        connection_telemetry_window: TelemetryWindow,
        /// Health for each current shared connection. Replacement resets it.
        current_connection_health: BTreeMap<String, CurrentConnectionHealth>,
        /// Dial permits in use and the cap. Every shell, exec and dial holds
        /// one for the life of its session, and when all are held every new
        /// one waits with no error.
        active_dial_handlers: usize,
        max_dial_handlers: usize,
        dial_restore_failures: Vec<DialRestoreFailure>,
    },
    Restarting {
        log: PathBuf,
    },
    Dial {
        socket: PathBuf,
    },
    DialTcp {
        addr: String,
    },
    /// A `Connect` is still waiting for an away peer.
    Waiting {
        waited_ms: u64,
        delay_ms: u64,
    },
    /// A `Connect` opened its stream; the connection now carries it.
    Connected,
    Pong {
        peer: String,
        bytes: usize,
        round_trip_micros: u64,
        transport: Option<String>,
    },
    ProbeResult {
        peer: String,
        peer_id: String,
        protocol: String,
        /// supported | unsupported | unreachable | timeout
        outcome: String,
        round_trip_micros: Option<u64>,
        transport: Option<String>,
        error: Option<String>,
        /// The code of a failed probe, when the daemon knows it; absent for
        /// answers the command classifies itself.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
    },
    Error {
        message: String,
        /// The failure's code (docs/errors.md).
        #[serde(flatten)]
        fields: ErrorFields,
    },
}

impl ControlResponse {
    /// The reply for a request that failed, carrying the failure's code.
    pub fn error(error: &anyhow::Error) -> Self {
        Self::Error {
            message: format!("{error:#}"),
            fields: ErrorFields::of(error),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerReachability {
    pub id: String,
    pub name: Option<String>,
    /// This peer is expected to disconnect and return.
    #[serde(default)]
    pub roaming: bool,
    /// This peer only connects here and is never probed. `reachable` then says
    /// whether it is connected right now.
    #[serde(default)]
    pub inbound_only: bool,
    /// The peer is up and trusts this machine, but refused the echo stream
    /// because it has not granted `echo`. `reachable` is then true and there is
    /// no round trip to report.
    #[serde(default)]
    pub echo_denied: bool,
    pub reachable: bool,
    pub bytes: Option<usize>,
    pub round_trip_micros: Option<u64>,
    pub transport: Option<String>,
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::{LatencySummary, PeerTelemetry};

    fn populated_peer() -> PeerTelemetry {
        let mut reconnect = LatencySummary::default();
        reconnect.record(1_500_000);
        let mut probe = LatencySummary::default();
        probe.record(64_000);
        PeerTelemetry {
            losses: 1,
            resumes: 1,
            reconnect_attempts: 2,
            reconnect,
            probe_latency: BTreeMap::from([("relay".to_string(), probe)]),
            probes_reachable: 80,
            ..PeerTelemetry::default()
        }
    }

    /// `fabric status` must survive the control protocol with telemetry present.
    ///
    /// This is the test whose absence shipped a broken `fabric status`. The
    /// counters were fine as plain JSON, and a test proving that passed while
    /// the command was broken in production. `ControlResponse` is an
    /// INTERNALLY TAGGED enum, so serde routes it through its `Content` buffer,
    /// and that buffer has no `u128`. A `u128` field therefore failed with
    /// "u128 is not supported" only once a peer had been probed and the map was
    /// no longer empty.
    ///
    /// Two things make this catch what the earlier test missed: it serializes
    /// the real `ControlResponse`, not the inner struct, and it starts from a
    /// POPULATED map, because an empty one is exactly the case that always
    /// worked and that a fresh-node hand check exercises.
    #[test]
    fn a_reachability_status_carrying_telemetry_round_trips() {
        let response = ControlResponse::ReachabilityStatus {
            version: "0.2.0+test".to_string(),
            node_id: "node".to_string(),
            endpoint_addr: serde_json::json!({"id": "node"}),
            exposed_protocols: vec!["audit/echo".to_string()],
            dial_sockets: vec![PathBuf::from("/tmp/dial.sock")],
            audit: None,
            peers: Vec::new(),
            connection_telemetry: BTreeMap::from([("desktop".to_string(), populated_peer())]),
            connection_telemetry_window: TelemetryWindow {
                started_unix_seconds: Some(1_788_369_000),
                reset_reason: None,
            },
            current_connection_health: BTreeMap::from([(
                "desktop".to_string(),
                CurrentConnectionHealth {
                    connection_id: 7,
                    age_millis: 12_000,
                    consecutive_attach_failures: 2,
                    last_attach_failure_phase: Some("hello".to_string()),
                    last_attach_failure_duration_millis: Some(750),
                    last_application_progress_millis_ago: Some(500),
                },
            )]),
            active_dial_handlers: 0,
            max_dial_handlers: 32,
            dial_restore_failures: Vec::new(),
        };

        let bytes = serde_json::to_vec(&response)
            .expect("the status response must serialize with telemetry present");
        let decoded: ControlResponse =
            serde_json::from_slice(&bytes).expect("the status response must decode");

        match decoded {
            ControlResponse::ReachabilityStatus {
                connection_telemetry,
                connection_telemetry_window,
                current_connection_health,
                ..
            } => {
                let peer = &connection_telemetry["desktop"];
                assert_eq!(peer.losses, 1);
                assert_eq!(peer.probes_reachable, 80);
                assert!(
                    peer.reconnect.total_micros > 0,
                    "the measured total must cross the wire, not just its count"
                );
                assert_eq!(peer.probe_latency["relay"].samples, 1);
                assert_eq!(
                    current_connection_health["desktop"].consecutive_attach_failures,
                    2
                );
                assert_eq!(
                    connection_telemetry_window.started_unix_seconds,
                    Some(1_788_369_000),
                    "the counter window must cross the real control wire"
                );
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }
}
