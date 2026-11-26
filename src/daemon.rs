use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    env, fmt,
    fs::{self, OpenOptions},
    io::Write,
    path::PathBuf,
    process::{Command as ProcessCommand, Stdio},
    sync::{
        Arc, RwLock as StdRwLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;
#[cfg(unix)]
use std::os::unix::process::CommandExt;

use anyhow::{Context, Result, bail};
use fabric_config::error::{ErrorCode, FabricError};
use fabric_config::log_eprintln as eprintln;
use iroh::{
    Endpoint, EndpointAddr, EndpointId,
    endpoint::{
        AfterHandshakeOutcome, Connection, EndpointHooks, Incoming, RecvStream, SendStream, Side,
        TransportAddrUsage, VarInt, presets,
    },
};
use n0_watcher::Watcher as _;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, UnixListener, UnixStream},
    sync::{Mutex, OwnedSemaphorePermit, RwLock, Semaphore, mpsc, watch},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use tracing_subscriber::EnvFilter;

use crate::{
    admission::{Admission, Admissions, Grant},
    config::{
        DEFAULT_EXEC_MAX_CHILDREN, DialOptions, FabricConfig, FabricHome, Peer, PeerBook,
        PersistedDial, PersistedExpose, PersistedExposeTarget, load_or_create_identity,
        validate_protocol, validate_server_session_config, validate_tcp_addr, write_atomic,
    },
    control::{
        ControlRequest, ControlResponse, DialRestoreFailure, PeerReachability, SyncEntryStatus,
        SyncRuntimeStatus,
    },
    mux, pathwatch,
    services::{self, Access, Bridge, Notice, PeerStream, Service, Services},
    sync::{
        self,
        config::{SyncBook, SyncPeers},
        ipc::{
            self as sync_ipc, IpcClient, IpcError, IpcErrorKind, IpcListener, IpcNonce,
            IpcRequestKind, IpcResponse, IpcRuntimeState,
        },
        peers::{PeerRef, ResolvedPeers},
    },
    telemetry::TelemetryStore,
    tunnel,
};

mod edge;
mod pairing;
mod runtime_control;
mod trust_admission;

#[cfg(test)]
mod duplicate_attach_tests;

const BUILTIN_ECHO_ALPN: &[u8] = b"fabric/echo/0";
const SYNC_ALPN: &[u8] = b"fabric/sync/1";
const ECHO_SERVICE: &str = "echo";
const SYNC_SERVICE: &str = "sync";

/// The protocols the base network answers itself. No service may claim one.
pub(crate) fn is_base_network_alpn(alpn: &[u8]) -> bool {
    alpn == mux::MUX_ALPN || alpn == BUILTIN_ECHO_ALPN || alpn == SYNC_ALPN
}
const REACHABILITY_TIMEOUT: Duration = Duration::from_secs(3);
const INCOMING_FAILURE_INITIAL_BACKOFF: Duration = Duration::from_millis(100);
const INCOMING_FAILURE_MAX_BACKOFF: Duration = Duration::from_secs(5);
const DIAL_FAILURE_INITIAL_BACKOFF: Duration = Duration::from_millis(100);
const DIAL_FAILURE_MAX_BACKOFF: Duration = Duration::from_secs(15);
const DIAL_LISTENER_STOP_TIMEOUT: Duration = Duration::from_secs(1);
/// A CLI that disappears before connecting must not leave a listener behind.
const ONE_SHOT_DIAL_WAIT: Duration = Duration::from_secs(30);
/// Bound a stalled peer while it holds an inbound sync entry guard. Progressing
/// transfers can run longer than this interval.
const INBOUND_SYNC_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const FAILURE_LOG_INTERVAL: Duration = Duration::from_secs(5);
const MAX_INCOMING_HANDLERS: usize = 32;
const MAX_DIAL_HANDLERS: usize = 32;
/// Sync connections can arrive in large coalesced bursts. Keep the default
/// validation log useful without making one path snapshot per connection a
/// second source of disk pressure. Full detail remains available at debug.
const SYNC_ACCEPT_INFO_SAMPLE_EVERY: usize = 128;
static SYNC_ACCEPT_LOG_SEQUENCE: AtomicUsize = AtomicUsize::new(0);
const ENDPOINT_ONLINE_TIMEOUT: Duration = Duration::from_secs(5);
const ENDPOINT_HEALTH_TIMEOUT: Duration = Duration::from_secs(5);
/// iroh normally drains an endpoint within three seconds. A transport defect
/// must not make a recycle or daemon shutdown wait forever.
const ENDPOINT_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the rehome loop waits for iroh to take a network-change notice.
/// The notice only asks iroh to re-probe its paths. If it does not return, the
/// loop must still go on to prove the held peer connections and announce, or a
/// wake from sleep can leave every later network change unhandled.
const NETWORK_CHANGE_NOTIFY_TIMEOUT: Duration = Duration::from_secs(10);
const ENDPOINT_HEALTH_POLL_INTERVAL: Duration = Duration::from_secs(30);
const ENDPOINT_DIAGNOSTIC_SNAPSHOT_INTERVAL: Duration = Duration::from_secs(30);
const ENDPOINT_RECYCLE_MIN_INTERVAL: Duration = Duration::from_secs(60);
const ENDPOINT_RSS_OBSERVE_POLL_INTERVAL: Duration = Duration::from_secs(30);
/// Observe a new RSS growth step only after a whole step, so reporting and
/// allocator trims stay bounded.
const ENDPOINT_RSS_GROWTH_STEP_BYTES: u64 = 128 * 1024 * 1024;
/// Report the first routine allocator trim, then summarize routine successes.
/// Abnormal outcomes bypass this interval and report immediately.
const ENDPOINT_RSS_SUCCESS_REPORT_INTERVAL: Duration = Duration::from_secs(30 * 60);
const NETWORK_CHANGE_DEBOUNCE: Duration = Duration::from_millis(140);
/// After a debounced network change the daemon asks every peer whose shared
/// connection it still holds to answer one echo within `REACHABILITY_TIMEOUT`,
/// and resets a connection that does not so the next stream redials with fresh
/// path selection. `Endpoint::online()` only says this endpoint reached a relay;
/// a VPN coming up, a Wi-Fi switch or an interface change kills the selected path
/// to a peer, and iroh notices a silently dead path only through the QUIC
/// path-idle timeout (64.6 s measured on 2026-09-11 by cutting a forwarder
/// between two daemons), while the peer probe loop needs three failed 20 s
/// probes. One reset per peer per this cooldown, the same bound the path-quality
/// redial uses, so a peer that answers slower than the deadline under a burst of
/// notices cannot have its sessions' transport torn down more often than that.
/// The endpoint itself is never recycled from this check.
const HELD_CONNECTION_RESET_COOLDOWN: Duration = Duration::from_secs(60);
/// How often the daemon actively echo-probes each trusted peer, so a peer that has
/// roamed (changed network / public IP) is detected even when THIS machine saw no
/// local network change. `FABRIC_PEER_HEALTH_SECS` overrides; `0` disables.
const PEER_HEALTH_PROBE_INTERVAL: Duration = Duration::from_secs(20);
/// Consecutive failed peer probes before the daemon drives recovery for that peer.
const PEER_HEALTH_FAILURES_BEFORE_RECOVER: usize = 3;
/// Escalating backoff between repeated recovery attempts for a still-unreachable
/// peer, so a genuinely-down peer does not cause recovery thrash.
const PEER_HEALTH_RECOVER_INITIAL_BACKOFF: Duration = Duration::from_secs(30);
const PEER_HEALTH_RECOVER_MAX_BACKOFF: Duration = Duration::from_secs(10 * 60);
/// The companion sends every 10 seconds. Three missed heartbeats mean absent.
const SYNC_COMPANION_PRESENCE_WINDOW: Duration = Duration::from_secs(30);
/// How long a status request waits for the companion to answer before the
/// entries are reported as `timed-out`.
const SYNC_COMPANION_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a reload or publish waits. Both run one pass per entry against
/// real peers before they answer, as the embedded owner did, so they are
/// bounded by a pass, not by a handshake.
const SYNC_COMPANION_WORK_TIMEOUT: Duration = sync_ipc::WORK_TIMEOUT;
/// A relayed sync stream whose remote side moves no bytes for this long is
/// over. Longer than the wire's own idle bound, so the wire decides first.
const SYNC_RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const PATH_QUALITY_ABSOLUTE_FLOOR: Duration = Duration::from_secs(1);
const PATH_QUALITY_BASELINE_MULTIPLIER: u32 = 8;
const PATH_QUALITY_CONSECUTIVE_SAMPLES: usize = 3;
const PATH_QUALITY_WARMUP_SAMPLES: usize = 2;
const PATH_QUALITY_REDIAL_COOLDOWN: Duration = Duration::from_secs(60);
/// The validation log target. `pub(crate)` because `sync::engine` writes to the
/// same log and a second copy of the literal is a string that drifts.
pub(crate) const VALIDATION_LOG_TARGET: &str = "fabric::validation";

/// What a backoff record is about.
///
/// Failures have to be attributed, or they get charged to whoever dials next. A
/// dial keys on the peer and the ALPN, because "vps is unreachable" says nothing
/// about desktop, and "desktop does not speak fabric/exec/0" says nothing about
/// its shell. The accept loop keys on itself: it throttles before any connection
/// exists, so there is no peer to attribute an accept failure to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BackoffKey {
    peer: String,
    alpn: String,
}

impl BackoffKey {
    fn dial(peer: &str, alpn: &[u8]) -> Self {
        Self {
            peer: peer.to_string(),
            alpn: String::from_utf8_lossy(alpn).to_string(),
        }
    }

    /// The single record for the inbound accept loop.
    fn accept_loop() -> Self {
        Self {
            peer: String::new(),
            alpn: String::new(),
        }
    }
}

#[derive(Debug)]
struct FailureBackoff {
    states: Mutex<HashMap<BackoffKey, FailureBackoffState>>,
    initial_delay: Duration,
    max_delay: Duration,
    log_interval: Duration,
}

#[derive(Debug)]
struct FailureBackoffState {
    consecutive_failures: usize,
    not_before: tokio::time::Instant,
    last_delay: Duration,
    last_log: Option<tokio::time::Instant>,
    suppressed: usize,
}

impl FailureBackoffState {
    fn new(now: tokio::time::Instant) -> Self {
        Self {
            consecutive_failures: 0,
            not_before: now,
            last_delay: Duration::ZERO,
            last_log: None,
            suppressed: 0,
        }
    }

    /// Nothing worth remembering.
    ///
    /// A streak is only meaningful while somebody is still retrying it. Once the
    /// backoff window has been served and a further window of the same length has
    /// passed with no new failure, whoever owned this key stopped dialling, and
    /// keeping the streak would charge a stale escalation to their next attempt.
    /// The grace period is derived from the delay this record itself produced, so
    /// there is no separate number to tune.
    fn is_idle(&self, now: tokio::time::Instant) -> bool {
        now.saturating_duration_since(self.not_before) >= self.last_delay
    }
}

impl FailureBackoff {
    fn new(initial_delay: Duration, max_delay: Duration, log_interval: Duration) -> Arc<Self> {
        Arc::new(Self {
            states: Mutex::new(HashMap::new()),
            initial_delay,
            max_delay,
            log_interval,
        })
    }

    /// Drop records that carry no streak and no remaining delay. Ordinary keys
    /// are bounded by trusted peers times ALPNs; pairing shares one fixed key
    /// regardless of the remote's freely rotating identity.
    fn prune(states: &mut HashMap<BackoffKey, FailureBackoffState>, now: tokio::time::Instant) {
        states.retain(|_, state| !state.is_idle(now));
    }

    async fn wait(&self, key: &BackoffKey, cancel: &CancellationToken) -> bool {
        loop {
            let delay = {
                let now = tokio::time::Instant::now();
                let mut states = self.states.lock().await;
                Self::prune(&mut states, now);
                states
                    .get(key)
                    .map(|state| state.not_before.saturating_duration_since(now))
                    .unwrap_or_default()
            };
            if delay.is_zero() {
                return true;
            }
            tokio::select! {
                _ = tokio::time::sleep(delay) => {}
                _ = cancel.cancelled() => return false,
            }
        }
    }

    async fn record_success(&self, key: &BackoffKey) {
        let now = tokio::time::Instant::now();
        let mut states = self.states.lock().await;
        states.remove(key);
        Self::prune(&mut states, now);
    }

    /// Record a failure that also delays this key's next attempt.
    async fn record_failure(
        &self,
        key: &BackoffKey,
        label: &str,
        error: &(dyn fmt::Display + Sync),
    ) {
        self.record_failure_inner(key, label, error, true).await
    }

    /// Record a failure for the rate-limited log only.
    ///
    /// Inbound connections use this: their outcome must not gate the next accept,
    /// so saying "backing off" would describe a delay that does not happen.
    async fn record_failure_for_diagnostics(
        &self,
        key: &BackoffKey,
        label: &str,
        error: &(dyn fmt::Display + Sync),
    ) {
        self.record_failure_inner(key, label, error, false).await
    }

    async fn record_failure_inner(
        &self,
        key: &BackoffKey,
        label: &str,
        error: &(dyn fmt::Display + Sync),
        delays_next_attempt: bool,
    ) {
        let (delay, consecutive_failures, suppressed, should_log) = {
            let now = tokio::time::Instant::now();
            let mut states = self.states.lock().await;
            let state = states
                .entry(key.clone())
                .or_insert_with(|| FailureBackoffState::new(now));
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            let delay = self.delay_for_step(state.consecutive_failures);
            state.not_before = now + delay;
            state.last_delay = delay;

            let should_log = state
                .last_log
                .is_none_or(|last_log| now.duration_since(last_log) >= self.log_interval);
            let suppressed = state.suppressed;
            if should_log {
                state.last_log = Some(now);
                state.suppressed = 0;
            } else {
                state.suppressed = state.suppressed.saturating_add(1);
            }

            (delay, state.consecutive_failures, suppressed, should_log)
        };

        if should_log {
            let consequence = if delays_next_attempt {
                format!("backing off for {delay:?}")
            } else {
                "not delaying anything else".to_string()
            };
            if suppressed > 0 {
                eprintln!(
                    "fabric: {label}: {error}; {consequence} after {consecutive_failures} consecutive failures ({suppressed} similar failures suppressed)"
                );
            } else {
                eprintln!(
                    "fabric: {label}: {error}; {consequence} after {consecutive_failures} consecutive failures"
                );
            }
        }
    }

    fn delay_for_step(&self, step: usize) -> Duration {
        let exponent = (step.saturating_sub(1)).min(8) as u32;
        let multiplier = 1u32 << exponent;
        self.initial_delay
            .saturating_mul(multiplier)
            .min(self.max_delay)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeOutcome {
    Supported,
    Unsupported,
    Unreachable,
    Timeout,
}

impl ProbeOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::Unsupported => "unsupported",
            Self::Unreachable => "unreachable",
            Self::Timeout => "timeout",
        }
    }
}

impl fmt::Display for ProbeOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug)]
struct ServiceProbe {
    peer: String,
    peer_id: String,
    outcome: ProbeOutcome,
    round_trip: Option<Duration>,
    transport: Option<String>,
    error: Option<String>,
    code: Option<ErrorCode>,
}

#[derive(Debug)]
struct AllowListHook {
    policy: Arc<RwLock<PeerBook>>,
    services: Services,
    audit: crate::audit::Audit,
    pairing_gate: Option<Arc<pairing::Gate>>,
}

impl EndpointHooks for AllowListHook {
    async fn after_handshake(&self, conn: &Connection) -> AfterHandshakeOutcome {
        if conn.side() == Side::Client {
            return AfterHandshakeOutcome::Accept;
        }
        // Anyone may try to prove an admission key; the handshake decides.
        // Like pairing, this is scoped to the negotiated ALPN and grants
        // nothing by itself.
        if conn.alpn() == crate::trust::admit::ADMIT_ALPN {
            return AfterHandshakeOutcome::Accept;
        }
        // This exception is negotiated-ALPN scoped, never a standing peer grant.
        if conn.alpn() == crate::runtime_peers::pairing::PAIR_ALPN {
            // Capacity refusal belongs after handshake_completed(), where a
            // 503 is an application close rather than a handshake abort.
            return if self.pairing_gate.is_some() {
                AfterHandshakeOutcome::Accept
            } else {
                AfterHandshakeOutcome::Reject {
                    error_code: VarInt::from_u32(403),
                    reason: b"pairing unavailable".to_vec(),
                }
            };
        }

        let policy = self.policy.read().await;
        if policy.accepts_inbound(&conn.remote_id()) {
            AfterHandshakeOutcome::Accept
        } else {
            // Do not let unrelated ALPNs or rotating-key floods fill the audit
            // queue. Denied input is never read to discover a mux target.
            if let Some(service) = self
                .services
                .find(conn.alpn())
                .map(|(service, _)| service.name())
                .filter(|name| matches!(*name, "exec" | "shell"))
            {
                self.audit.preauth_refused(
                    conn.remote_id().to_string(),
                    policy
                        .peers()
                        .iter()
                        .find(|entry| entry.id == conn.remote_id())
                        .and_then(|entry| entry.name.clone()),
                    service,
                );
            }
            AfterHandshakeOutcome::Reject {
                error_code: VarInt::from_u32(403),
                reason: ErrorCode::PeerNotInAllowList
                    .reason("node is not in fabric allow-list")
                    .into_bytes(),
            }
        }
    }
}

#[derive(Debug)]
pub struct DaemonState {
    config_write: Arc<std::sync::Mutex<()>>,
    home: FabricHome,
    endpoint_tx: watch::Sender<CurrentEndpoint>,
    endpoint_recycle: Mutex<()>,
    last_endpoint_recycle: Mutex<Option<Instant>>,
    peer_book: Arc<RwLock<PeerBook>>,
    expiry_policy: RwLock<PeerBook>,
    #[cfg(test)]
    expiry_sweep_pause: std::sync::Mutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
    policy_update: Arc<Mutex<()>>,
    runtime_peers: Option<Arc<std::sync::Mutex<crate::runtime_peers::RuntimePeers>>>,
    pairing_gate: Arc<pairing::Gate>,
    policy_quarantine: Arc<Mutex<Option<runtime_control::Revocations>>>,
    pending_policy_revocations: Arc<std::sync::Mutex<Vec<Arc<runtime_control::Revocations>>>>,
    exposures: RwLock<HashMap<Vec<u8>, Exposure>>,
    exposure_update: Mutex<bool>,
    dial_sockets: Mutex<HashMap<(String, String), DialSocket>>,
    one_shot_dials: Mutex<Vec<JoinHandle<()>>>,
    dial_restore_failures: Mutex<Vec<DialRestoreFailure>>,
    active_dial_listeners: Arc<AtomicUsize>,
    tcp_dials: Mutex<HashMap<(String, String, String), TcpDial>>,
    tunnel_sessions: tunnel::ServerSessionStore,
    /// What each live inbound connection or stream was admitted to, so a
    /// reload that takes the access away can end it.
    admissions: Arc<Admissions>,
    /// Attached OUTBOUND sessions. `tunnel_sessions` only knows what we serve.
    client_attaches: Arc<tunnel::ClientAttachGauge>,
    tunnel_drop_tx: watch::Sender<u64>,
    tunnel_blocked: AtomicBool,
    network_usable: AtomicBool,
    /// See `HELD_CONNECTION_RESET_COOLDOWN`.
    held_connection_resets: Mutex<HeldConnectionResetLimiter>,
    builtin_echo_hits: AtomicUsize,
    incoming_failures: Arc<FailureBackoff>,
    dial_failures: Arc<FailureBackoff>,
    incoming_slots: Arc<Semaphore>,
    handshake_slots: Arc<Semaphore>,
    pairing_slots: Arc<Semaphore>,
    /// Network read permits live inside blocking workers, not socket futures.
    /// A timed-out read waiting for the runtime mutex still consumes its permit.
    pairing_read_slots: Arc<Semaphore>,
    dial_slots: Arc<Semaphore>,
    mux_stream_slots: Arc<Semaphore>,
    peer_connections: Arc<mux::PeerConnections>,
    opened_mux_connections: Mutex<Option<mpsc::UnboundedReceiver<Connection>>>,
    /// Everything served above the base network: exec, shell, Git, send-file.
    services: Services,
    cancel: CancellationToken,
    /// Durable loss/resume counters. Survives a restart, unlike the log lines
    /// that were previously the only record.
    telemetry: Arc<TelemetryStore>,
    audit: crate::audit::Audit,
    /// The last path the liveness probe saw for each peer, keyed by peer label.
    ///
    /// A session-loss notice fires when the transport is already gone, so asking
    /// the endpoint for the path at that moment answers "none" and tells nobody
    /// which path just failed. The probe samples every peer on an interval, so
    /// its most recent answer is the honest one for "what were we on".
    ///
    /// A std lock, not the tokio one used elsewhere here, because the connection
    /// notices that read it are synchronous callbacks and cannot await. The
    /// critical section is one map lookup.
    last_probe_transport: Arc<StdRwLock<HashMap<String, String>>>,
    /// The nonce every bridge request in either direction must carry. Minted
    /// once per daemon process and handed to the companion over the control
    /// socket, so a companion attached to a previous daemon cannot join this one.
    sync_ipc_nonce: IpcNonce,
    /// The last companion heartbeat: when, its classification, and where its
    /// bridge listener is.
    sync_companion: Mutex<Option<CompanionPresence>>,
}

#[derive(Debug, Clone)]
struct CompanionPresence {
    seen: Instant,
    state: &'static str,
    socket: Option<PathBuf>,
}

fn fresh_sync_ipc_nonce() -> IpcNonce {
    let raw = rand::random::<[u8; 24]>();
    let hex: String = raw.iter().map(|byte| format!("{byte:02x}")).collect();
    IpcNonce::new(hex).expect("48 hex characters are a valid nonce")
}

#[derive(Debug, Clone)]
pub(crate) struct CurrentEndpoint {
    pub(crate) generation: u64,
    pub(crate) endpoint: Endpoint,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DaemonOptions {
    pub allow_shell: bool,
    pub allow_exec: bool,
    pub runtime_peers: bool,
    pub server_session_max_total: Option<usize>,
    pub server_session_max_per_peer: Option<usize>,
    pub server_session_detached_ttl_secs: Option<u64>,
}

impl DaemonOptions {
    pub fn new(allow_shell: bool) -> Self {
        Self {
            allow_shell,
            ..Self::default()
        }
    }
}

#[derive(Debug)]
struct DialSocket {
    queue_timeout_ms: Arc<AtomicU64>,
    path: PathBuf,
    peer_addr: EndpointAddr,
    listener_cancel: CancellationToken,
    listener_task: Option<JoinHandle<()>>,
}

impl DialSocket {
    async fn stop(self) {
        self.stop_with_timeout(DIAL_LISTENER_STOP_TIMEOUT).await;
    }

    async fn stop_with_timeout(mut self, timeout: Duration) -> bool {
        self.listener_cancel.cancel();
        let stopped_gracefully = if let Some(mut task) = self.listener_task.take() {
            match tokio::time::timeout(timeout, &mut task).await {
                Ok(_) => true,
                Err(_) => {
                    warn!(
                        path = %self.path.display(),
                        ?timeout,
                        "dial listener did not stop after cancellation; aborting"
                    );
                    task.abort();
                    let _ = task.await;
                    false
                }
            }
        } else {
            true
        };
        let _ = fs::remove_file(&self.path);
        stopped_gracefully
    }
}

impl Drop for DialSocket {
    fn drop(&mut self) {
        self.listener_cancel.cancel();
        if let Some(task) = self.listener_task.take() {
            task.abort();
        }
        let _ = fs::remove_file(&self.path);
    }
}

/// Own only the local rendezvous path, never the accepted command session.
struct OneShotDialSocket {
    path: PathBuf,
    deadline: tokio::time::Instant,
}

impl Drop for OneShotDialSocket {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

async fn one_shot_dial_expired(socket: &Option<OneShotDialSocket>) {
    match socket {
        Some(socket) => tokio::time::sleep_until(socket.deadline).await,
        None => std::future::pending().await,
    }
}

fn sweep_one_shot_dials(home: &FabricHome) {
    let dir = home.root().join("dials");
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) => {
            if error.kind() != std::io::ErrorKind::NotFound {
                warn!(path = %dir.display(), %error, "failed to scan stale one-shot dial sockets");
            }
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                if error.kind() != std::io::ErrorKind::NotFound {
                    warn!(path = %dir.display(), %error, "failed to read stale one-shot dial entry");
                }
                continue;
            }
        };
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        // Only the private one-shot namespace. Persisted/shared sockets and
        // unrelated files are left to their existing owners.
        if let Some(nonce) = name
            .strip_prefix("once-")
            .and_then(|s| s.strip_suffix(".sock"))
            && nonce.len() == 16
            && nonce.bytes().all(|b| b.is_ascii_hexdigit())
        {
            let result = entry.file_type().and_then(|kind| {
                if kind.is_socket() {
                    fs::remove_file(&path)
                } else {
                    Ok(())
                }
            });
            if let Err(error) = result
                && error.kind() != std::io::ErrorKind::NotFound
            {
                warn!(path = %path.display(), %error, "failed to remove stale one-shot dial socket");
            }
        }
    }
}

struct DialListenerLease {
    active: Arc<AtomicUsize>,
}

impl DialListenerLease {
    fn new(active: Arc<AtomicUsize>) -> Self {
        active.fetch_add(1, Ordering::SeqCst);
        Self { active }
    }
}

impl Drop for DialListenerLease {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone)]
struct TcpDial {
    queue_timeout_ms: Arc<AtomicU64>,
    addr: String,
    peer_addr: EndpointAddr,
    cancel: CancellationToken,
}

/// Who is on the other end of a stream, as far as this machine's peer list says.
struct PeerIdentity {
    id: EndpointId,
    name: Option<String>,
}

/// The line a `--peer-header` socket exposure writes before any client byte:
/// `{"peer":"<NodeID>","name":"<local name or empty>"}` and a newline. The local
/// name is the one in this machine's peers.toml, never anything the peer says.
fn peer_header_line(peer: &PeerIdentity) -> Vec<u8> {
    let mut line = serde_json::json!({
        "peer": peer.id.to_string(),
        "name": peer.name.clone().unwrap_or_default(),
    })
    .to_string()
    .into_bytes();
    line.push(b'\n');
    line
}

#[derive(Debug, Clone)]
enum Exposure {
    Socket {
        path: PathBuf,
        /// Write the connecting peer's identity to the socket before its bytes.
        peer_header: bool,
        persist: bool,
    },
    Tcp {
        addr: String,
        persist: bool,
    },
    Exec {
        argv: Vec<String>,
        limit: Arc<tunnel::ExecLimit>,
        persist: bool,
    },
}

impl Exposure {
    fn persisted(&self) -> bool {
        match self {
            Self::Socket { persist, .. }
            | Self::Tcp { persist, .. }
            | Self::Exec { persist, .. } => *persist,
        }
    }
    fn to_server_target(&self, peer: &PeerIdentity) -> tunnel::ServerTarget {
        match self {
            Self::Socket {
                path, peer_header, ..
            } => tunnel::ServerTarget::UnixSocket {
                path: path.clone(),
                header: peer_header.then(|| peer_header_line(peer)),
            },
            Self::Tcp { addr, .. } => tunnel::ServerTarget::Tcp { addr: addr.clone() },
            Self::Exec { argv, limit, .. } => tunnel::ServerTarget::Exec {
                argv: argv.clone(),
                limit: limit.clone(),
            },
        }
    }
}

fn load_persisted_exposures(
    home: &FabricHome,
    services: &Services,
) -> Result<HashMap<Vec<u8>, Exposure>> {
    let mut exposures = HashMap::new();
    let config = FabricConfig::load(home)?;
    let inherited = crate::identity::inherited_exposures(home)?;
    for (expose, persist) in config
        .exposes()
        .iter()
        .map(|entry| (entry, true))
        .chain(inherited.iter().map(|entry| (entry, false)))
    {
        let alpn = validate_protocol(&expose.protocol)?;
        if matches_reserved_alpn(services, &alpn) {
            bail!(
                "{:?} in {} is reserved for fabric's built-in protocols",
                expose.protocol,
                home.config_path().display()
            );
        }
        let exposure = match &expose.target {
            PersistedExposeTarget::Socket {
                socket,
                peer_header,
            } => {
                if !socket.is_absolute() {
                    bail!("expose socket must be an absolute path");
                }
                Exposure::Socket {
                    path: socket.clone(),
                    peer_header: *peer_header,
                    persist,
                }
            }
            PersistedExposeTarget::Tcp { addr } => {
                validate_tcp_addr(addr)?;
                Exposure::Tcp {
                    addr: addr.clone(),
                    persist,
                }
            }
            PersistedExposeTarget::Exec { argv, max_children } => {
                if argv.is_empty() {
                    bail!("exec exposure requires a command");
                }
                if *max_children == 0 {
                    bail!("exec exposure max children must be greater than zero");
                }
                Exposure::Exec {
                    argv: argv.clone(),
                    limit: tunnel::ExecLimit::new(*max_children),
                    persist,
                }
            }
        };
        exposures.insert(alpn, exposure);
    }
    Ok(exposures)
}

#[derive(Debug)]
struct RestartPlan {
    log: PathBuf,
    allow_shell: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointRecycleOutcome {
    Recycled,
    StaleGeneration,
    RateLimited {
        retry_after: Duration,
    },
    /// Live shell or tunnel sessions are attached and this caller did not promise
    /// to preserve them, so the endpoint was left alone.
    SessionsAttached {
        active_sessions: usize,
    },
}

type RssSampler = Arc<dyn Fn() -> Option<u64> + Send + Sync>;
type AllocatorTrimmer = Arc<dyn Fn() -> AllocatorTrimResult + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AllocatorTrimResult {
    attempted: bool,
    succeeded: bool,
}

#[derive(Debug, Default)]
struct RssTrimSuccessReports {
    last_report_at: Option<Instant>,
    pending_successes: usize,
    pending_returned_bytes: u64,
    pending_trim_duration: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RssTrimSuccessSummary {
    successes: usize,
    returned_bytes: u64,
    trim_duration: Duration,
}

impl RssTrimSuccessReports {
    fn record(
        &mut self,
        now: Instant,
        rss_before_bytes: u64,
        rss_after_bytes: u64,
        trim_duration: Duration,
    ) -> Option<RssTrimSuccessSummary> {
        self.pending_successes = self.pending_successes.saturating_add(1);
        self.pending_returned_bytes = self
            .pending_returned_bytes
            .saturating_add(rss_before_bytes.saturating_sub(rss_after_bytes));
        self.pending_trim_duration = self.pending_trim_duration.saturating_add(trim_duration);

        let should_report = self.last_report_at.is_none_or(|last_report_at| {
            now.duration_since(last_report_at) >= ENDPOINT_RSS_SUCCESS_REPORT_INTERVAL
        });
        if !should_report {
            return None;
        }

        self.last_report_at = Some(now);
        let summary = RssTrimSuccessSummary {
            successes: self.pending_successes,
            returned_bytes: self.pending_returned_bytes,
            trim_duration: self.pending_trim_duration,
        };
        self.pending_successes = 0;
        self.pending_returned_bytes = 0;
        self.pending_trim_duration = Duration::ZERO;
        Some(summary)
    }
}

fn rss_trim_needs_immediate_notice(
    allocator_trim: AllocatorTrimResult,
    rss_after_trim_bytes: Option<u64>,
) -> bool {
    !allocator_trim.attempted || !allocator_trim.succeeded || rss_after_trim_bytes.is_none()
}

fn resolve_server_session_settings(
    config: &FabricConfig,
    options: DaemonOptions,
) -> Result<(tunnel::ServerSessionLimits, Duration)> {
    let server_sessions = config.server_sessions();
    let max_total = options
        .server_session_max_total
        .unwrap_or_else(|| server_sessions.max_total());
    let max_per_peer = options
        .server_session_max_per_peer
        .unwrap_or_else(|| server_sessions.max_per_peer());
    let detached_ttl_secs = options
        .server_session_detached_ttl_secs
        .unwrap_or_else(|| server_sessions.detached_ttl_secs());
    validate_server_session_config(max_total, max_per_peer, detached_ttl_secs)?;
    Ok((
        tunnel::ServerSessionLimits {
            max_total,
            max_per_peer,
        },
        Duration::from_secs(detached_ttl_secs),
    ))
}

async fn build_daemon_endpoint(
    home: &FabricHome,
    policy: Arc<RwLock<PeerBook>>,
    services: &Services,
    exposures: &HashMap<Vec<u8>, Exposure>,
    audit: crate::audit::Audit,
    pairing_gate: Option<Arc<pairing::Gate>>,
) -> Result<Endpoint> {
    let secret_key = load_or_create_identity(home)?;
    let network = FabricConfig::load(home)?.network().clone();
    let endpoint = network
        .apply(Endpoint::builder(presets::N0))?
        .secret_key(secret_key)
        .alpns(accepted_alpns(services, exposures, pairing_gate.is_some()))
        .hooks(AllowListHook {
            policy,
            services: services.clone(),
            audit,
            pairing_gate,
        })
        .bind()
        .await?;
    let _ = tokio::time::timeout(ENDPOINT_ONLINE_TIMEOUT, endpoint.online()).await;
    Ok(endpoint)
}

fn next_endpoint_generation(home: &FabricHome, after: u64) -> Result<u64> {
    home.prepare()?;
    let path = home.endpoint_generation_path();
    let stored = match fs::read_to_string(&path) {
        Ok(raw) => raw
            .trim()
            .parse::<u64>()
            .with_context(|| format!("failed to parse {}", path.display()))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
        Err(error) => {
            return Err(error).with_context(|| format!("failed to read {}", path.display()));
        }
    };
    let generation = stored
        .max(after)
        .checked_add(1)
        .context("endpoint generation exhausted")?;
    write_atomic(&path, format!("{generation}\n").as_bytes())?;
    Ok(generation)
}

/// How many daily validation logs to keep before the oldest is deleted.
///
/// Derived from the job the logs have to do, not rounded to look tidy. An
/// operator may be away from a machine for a month, so retention has to outlast
/// a trip: a fault in week one must still be readable on return. That sets a
/// floor of about 31 days. Two more weeks of margin covers the gap between
/// getting back and actually looking.
///
/// Measured cost at the observed rate of 8.8 to 10.3 MB per day: roughly 420 MB.
/// Before this bound existed nothing was ever deleted, and one machine had
/// accumulated 2.4 GB across 20 days.
///
/// This bounds the FILE COUNT, which is what stops indefinite growth. It does
/// not bound bytes: a single noisy day has reached 587 MB, so a bad run can
/// still cost far more than the daily average suggests. Capping that is a
/// question about log volume, not retention, and it is not what this solves.
pub const DEFAULT_LOG_RETENTION_DAYS: usize = 45;

/// Resolve the retention window, honouring `FABRIC_LOG_RETENTION_DAYS`.
///
/// `0` disables deletion and restores the old unbounded behaviour, for an
/// operator who would rather spend disk than lose history.
fn resolve_log_retention_days(raw: Option<&str>) -> Option<usize> {
    match raw.map(str::trim) {
        None | Some("") => Some(DEFAULT_LOG_RETENTION_DAYS),
        Some(value) => match value.parse::<usize>() {
            Ok(0) => None,
            Ok(days) => Some(days),
            // An unparseable override must not silently disable the bound; the
            // whole point is that nobody is watching this machine.
            Err(_) => Some(DEFAULT_LOG_RETENTION_DAYS),
        },
    }
}

static VALIDATION_WRITER: std::sync::OnceLock<fabric_config::background_writer::BackgroundWriter> =
    std::sync::OnceLock::new();

pub fn init_daemon_tracing(home: &FabricHome) -> Result<()> {
    home.prepare()?;
    let retention =
        resolve_log_retention_days(env::var("FABRIC_LOG_RETENTION_DAYS").ok().as_deref());
    let mut builder = tracing_appender::rolling::Builder::new()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .filename_prefix(home.validation_log_prefix());
    if let Some(days) = retention {
        builder = builder.max_log_files(days);
    }
    let appender = builder
        .build(home.validation_log_dir())
        .context("failed to build the validation log appender")?;
    let writer = fabric_config::background_writer::BackgroundWriter::spawn(
        "fabric-validation",
        appender,
        4096,
        4 * 1024 * 1024,
    )
    .context("failed to start validation log writer")?;
    let subscriber_writer = writer.clone();
    let subscriber = validation_subscriber(move || subscriber_writer.clone());

    if tracing::subscriber::set_global_default(subscriber).is_ok() {
        let _ = VALIDATION_WRITER.set(writer);
        info!(
            target: VALIDATION_LOG_TARGET,
            event = "diagnostic_logging_init",
            iroh_path_trace = env::var_os("FABRIC_IROH_PATH_TRACE").is_some(),
            log_retention_days = retention.unwrap_or(0),
            "fabric validation logging initialized"
        );
    }

    Ok(())
}

fn validation_subscriber<W>(writer: W) -> impl tracing::Subscriber + Send + Sync
where
    W: for<'writer> tracing_subscriber::fmt::MakeWriter<'writer> + Send + Sync + 'static,
{
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter(validation_log_filter())
        .with_target(true)
        .with_writer(writer)
        .finish()
}

fn validation_log_filter() -> EnvFilter {
    if let Ok(filter) = env::var("FABRIC_LOG") {
        return EnvFilter::try_new(filter).unwrap_or_else(|_| EnvFilter::new("fabric=info"));
    }

    let filter = if env::var_os("FABRIC_IROH_PATH_TRACE").is_some() {
        concat!(
            "fabric=info,",
            "iroh=warn,",
            "noq=warn,",
            "iroh::socket=debug,",
            "iroh::socket::remote_map=debug,",
            "iroh::socket::remote_map::remote_state=debug,",
            "noq_proto::connection=debug"
        )
    } else {
        "fabric=info,iroh=warn,noq=warn,netwatch=warn"
    };
    EnvFilter::new(filter)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NetworkChangeEvent {
    reason: String,
    network_usable: bool,
    coalesced_events: usize,
}

#[derive(Debug)]
struct NetworkChangeDebouncer {
    quiet_window: Duration,
    pending: Option<NetworkChangeEvent>,
    due_at: Option<Instant>,
}

impl NetworkChangeDebouncer {
    fn new(quiet_window: Duration) -> Self {
        Self {
            quiet_window,
            pending: None,
            due_at: None,
        }
    }

    fn record(&mut self, reason: String, network_usable: bool, now: Instant) {
        let (coalesced_events, due_at) = match self.pending.as_ref() {
            Some(event) => (event.coalesced_events.saturating_add(1), self.due_at),
            None => (1, Some(now + self.quiet_window)),
        };
        self.pending = Some(NetworkChangeEvent {
            reason,
            network_usable,
            coalesced_events,
        });
        self.due_at = due_at;
    }

    fn due_at(&self) -> Option<Instant> {
        self.due_at
    }

    fn take_due(&mut self, now: Instant) -> Option<NetworkChangeEvent> {
        if self.due_at.is_some_and(|due_at| now >= due_at) {
            self.due_at = None;
            return self.pending.take();
        }
        None
    }

    fn pending_count(&self) -> usize {
        self.pending
            .as_ref()
            .map_or(0, |event| event.coalesced_events)
    }
}

/// Bounds how often the post-network-change check may reset one peer's held
/// connection. Entries older than the cooldown are dropped on each decision, so
/// the map holds at most the peers reset within one cooldown.
#[derive(Debug)]
struct HeldConnectionResetLimiter {
    cooldown: Duration,
    last_reset: HashMap<EndpointId, Instant>,
}

impl HeldConnectionResetLimiter {
    fn new(cooldown: Duration) -> Self {
        Self {
            cooldown,
            last_reset: HashMap::new(),
        }
    }

    /// Whether `peer` may be reset at `now`. A permitted reset is recorded so the
    /// next one inside the cooldown is refused.
    fn permit(&mut self, peer: EndpointId, now: Instant) -> bool {
        self.last_reset
            .retain(|_, last| now.duration_since(*last) < self.cooldown);
        if self.last_reset.contains_key(&peer) {
            return false;
        }
        self.last_reset.insert(peer, now);
        true
    }
}

/// What one post-network-change check of the held peer connections did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct HeldConnectionCheck {
    /// Peers whose shared connection this daemon held when the check ran.
    held: usize,
    /// Held connections that carried application traffic inside the debounce
    /// window and so were not probed again.
    skipped_recent_traffic: usize,
    /// Held connections that answered the echo within the deadline.
    answered: usize,
    /// Held connections that did not answer and were closed.
    reset: usize,
    /// Held connections that did not answer but were left alone because the
    /// previous reset of that peer was inside the cooldown.
    reset_suppressed: usize,
}

#[derive(Debug)]
struct InterfaceSnapshot {
    interface_count: usize,
    up_interface_count: usize,
    default_route_interface: String,
    netwatch_regular_addr_count: usize,
    netwatch_loopback_addr_count: usize,
    up_interfaces: String,
    netwatch_regular_addrs: String,
}

fn interface_snapshot(state: &netwatch::interfaces::State) -> InterfaceSnapshot {
    let up_interfaces = state
        .interfaces
        .values()
        .filter(|iface| iface.is_up())
        .map(|iface| iface.name().to_string())
        .collect::<BTreeSet<_>>();
    let netwatch_regular_addrs = state
        .local_addresses
        .regular
        .iter()
        .map(ToString::to_string)
        .collect::<BTreeSet<_>>();

    InterfaceSnapshot {
        interface_count: state.interfaces.len(),
        up_interface_count: up_interfaces.len(),
        default_route_interface: state.default_route_interface.clone().unwrap_or_default(),
        netwatch_regular_addr_count: state.local_addresses.regular.len(),
        netwatch_loopback_addr_count: state.local_addresses.loopback.len(),
        up_interfaces: up_interfaces.into_iter().collect::<Vec<_>>().join(","),
        netwatch_regular_addrs: netwatch_regular_addrs
            .into_iter()
            .collect::<Vec<_>>()
            .join(","),
    }
}

impl DaemonState {
    async fn new(
        home: FabricHome,
        cancel: CancellationToken,
        options: DaemonOptions,
        services: Services,
    ) -> Result<Arc<Self>> {
        Self::new_with_audit(home, cancel, options, services, None).await
    }

    async fn new_with_audit(
        home: FabricHome,
        cancel: CancellationToken,
        options: DaemonOptions,
        services: Services,
        audit: Option<crate::audit::Audit>,
    ) -> Result<Arc<Self>> {
        home.prepare()?;
        crate::identity::reconcile_startup(&home)?;
        sweep_one_shot_dials(&home);
        let child_root = home.root().to_owned();
        let child_owner = Arc::new(
            tokio::task::spawn_blocking(move || crate::child_ledger::Ledger::start(&child_root))
                .await?,
        );
        let config = FabricConfig::load(&home)?;
        let (tunnel_session_limits, tunnel_session_detached_ttl) =
            resolve_server_session_settings(&config, options)?;
        let (runtime_peers, peer_book) = if options.runtime_peers {
            let runtime_home = home.clone();
            let (runtime, book) = tokio::task::spawn_blocking(move || {
                crate::runtime_peers::RuntimePeers::open(&runtime_home)
            })
            .await?;
            (Some(Arc::new(std::sync::Mutex::new(runtime))), book)
        } else {
            (None, PeerBook::load(&home)?)
        };
        let sync_book = SyncBook::load(&home)?;
        for (sync, selectors) in sync_book.unknown_explicit_selectors(&peer_book) {
            warn!(
                %sync,
                ?selectors,
                "sync entry has unknown peer selectors and will stay stopped"
            );
        }
        let exposures = load_persisted_exposures(&home, &services)?;
        let audit = audit.unwrap_or_else(|| crate::audit::Audit::start(home.root()));
        let peer_book = Arc::new(RwLock::new(peer_book));
        let pairing_gate = Arc::new(pairing::Gate::default());
        let endpoint = build_daemon_endpoint(
            &home,
            peer_book.clone(),
            &services,
            &exposures,
            audit.clone(),
            options.runtime_peers.then(|| pairing_gate.clone()),
        )
        .await?;
        let generation = next_endpoint_generation(&home, 0)?;
        let (endpoint_tx, _) = watch::channel(CurrentEndpoint {
            generation,
            endpoint,
        });
        let (tunnel_drop_tx, _) = watch::channel(0);
        let tunnel_sessions =
            tunnel::ServerSessionStore::new(tunnel_session_limits, tunnel_session_detached_ttl);
        tunnel::spawn_server_session_reaper(tunnel_sessions.clone(), cancel.clone());
        let telemetry_path = home.telemetry_path();
        let telemetry = Arc::new(
            tokio::task::spawn_blocking(move || TelemetryStore::load(telemetry_path)).await?,
        );
        let local_id = endpoint_tx.borrow().endpoint.id();
        let (opened_mux_tx, opened_mux_rx) = mpsc::unbounded_channel();
        let peer_connections = Arc::new(mux::PeerConnections::new(local_id, opened_mux_tx));
        if runtime_peers.is_some() {
            peer_connections.use_runtime_policy(peer_book.clone());
        }

        let expiry_policy = RwLock::new(peer_book.read().await.clone());
        Ok(Arc::new(Self {
            config_write: Arc::new(std::sync::Mutex::new(())),
            home,
            endpoint_tx,
            endpoint_recycle: Mutex::new(()),
            last_endpoint_recycle: Mutex::new(None),
            peer_book,
            expiry_policy,
            #[cfg(test)]
            expiry_sweep_pause: std::sync::Mutex::new(None),
            policy_update: Arc::new(Mutex::new(())),
            runtime_peers,
            pairing_gate,
            policy_quarantine: Arc::new(Mutex::new(None)),
            pending_policy_revocations: Arc::new(std::sync::Mutex::new(Vec::new())),
            exposures: RwLock::new(exposures),
            exposure_update: Mutex::new(false),
            dial_sockets: Mutex::new(HashMap::new()),
            one_shot_dials: Mutex::new(Vec::new()),
            dial_restore_failures: Mutex::new(Vec::new()),
            active_dial_listeners: Arc::new(AtomicUsize::new(0)),
            tcp_dials: Mutex::new(HashMap::new()),
            tunnel_sessions,
            admissions: Arc::new(Admissions::with_child_owner(child_owner)),
            client_attaches: tunnel::ClientAttachGauge::new(),
            tunnel_drop_tx,
            tunnel_blocked: AtomicBool::new(false),
            network_usable: AtomicBool::new(true),
            held_connection_resets: Mutex::new(HeldConnectionResetLimiter::new(
                HELD_CONNECTION_RESET_COOLDOWN,
            )),
            builtin_echo_hits: AtomicUsize::new(0),
            incoming_failures: FailureBackoff::new(
                INCOMING_FAILURE_INITIAL_BACKOFF,
                INCOMING_FAILURE_MAX_BACKOFF,
                FAILURE_LOG_INTERVAL,
            ),
            dial_failures: FailureBackoff::new(
                DIAL_FAILURE_INITIAL_BACKOFF,
                DIAL_FAILURE_MAX_BACKOFF,
                FAILURE_LOG_INTERVAL,
            ),
            incoming_slots: Arc::new(Semaphore::new(MAX_INCOMING_HANDLERS)),
            handshake_slots: Arc::new(Semaphore::new(MAX_INCOMING_HANDLERS)),
            pairing_slots: Arc::new(Semaphore::new(pairing::MAX_CONNECTIONS)),
            pairing_read_slots: Arc::new(Semaphore::new(pairing::MAX_CONNECTIONS)),
            dial_slots: Arc::new(Semaphore::new(MAX_DIAL_HANDLERS)),
            mux_stream_slots: Arc::new(Semaphore::new(MAX_INCOMING_HANDLERS)),
            peer_connections,
            opened_mux_connections: Mutex::new(Some(opened_mux_rx)),
            services,
            cancel,
            telemetry,
            audit,
            last_probe_transport: Arc::new(StdRwLock::new(HashMap::new())),
            sync_ipc_nonce: fresh_sync_ipc_nonce(),
            sync_companion: Mutex::new(None),
        }))
    }

    /// Dial permits in use right now, out of `MAX_DIAL_HANDLERS`.
    ///
    /// Every local connection to a dial socket, and every `shell` and `exec`,
    /// holds one for the life of its session. When all are held, every new one
    /// waits with no error and no log line, so this number is the instrument
    /// for "shell hangs while ping answers".
    pub fn active_dial_handlers(&self) -> usize {
        MAX_DIAL_HANDLERS.saturating_sub(self.dial_slots.available_permits())
    }

    pub fn max_dial_handlers(&self) -> usize {
        MAX_DIAL_HANDLERS
    }

    /// Ordinary admission slots in use. In runtime mode this excludes in-flight
    /// handshakes and pairing handlers; flag-off includes the pre-accept reservation.
    pub fn active_incoming_handlers(&self) -> usize {
        MAX_INCOMING_HANDLERS.saturating_sub(self.incoming_slots.available_permits())
    }

    pub async fn peer_connection_count(&self) -> usize {
        self.peer_connections.peer_count().await
    }

    pub(crate) fn telemetry(&self) -> Arc<TelemetryStore> {
        self.telemetry.clone()
    }

    fn connection_recorder(&self) -> ConnectionRecorder {
        ConnectionRecorder::new(self.telemetry.clone(), self.last_probe_transport.clone())
    }

    /// The companion's current classification, or `absent` when its last
    /// heartbeat is older than the presence window.
    async fn sync_companion_state(&self) -> &'static str {
        match self.sync_companion.lock().await.as_ref() {
            Some(presence) if presence.seen.elapsed() <= SYNC_COMPANION_PRESENCE_WINDOW => {
                presence.state
            }
            _ => "absent",
        }
    }

    /// A client for the companion's bridge, when one is attached and alive.
    async fn sync_companion_client(&self) -> Option<IpcClient> {
        let presence = self.sync_companion.lock().await.clone()?;
        if presence.seen.elapsed() > SYNC_COMPANION_PRESENCE_WINDOW || presence.state != "active" {
            return None;
        }
        Some(IpcClient::new(
            presence.socket?,
            self.sync_ipc_nonce.clone(),
        ))
    }

    async fn sync_runtime_status(&self) -> SyncRuntimeStatus {
        let companion = self.sync_companion_state().await;
        if companion == "active" {
            SyncRuntimeStatus::new("companion", companion)
        } else {
            SyncRuntimeStatus::unavailable(companion)
        }
    }

    /// Every configured entry's status, and who answered for it.
    ///
    /// When this daemon delegates sync and the companion does not answer, the
    /// entries come back empty with the runtime marked unavailable and one
    /// reason; the CLI then lists what `syncs.toml` configures with
    /// `runtime=unavailable`. A configured entry never reads as "no entries".
    async fn sync_status_snapshot(&self) -> (Vec<SyncEntryStatus>, SyncRuntimeStatus) {
        let Some(client) = self.sync_companion_client().await else {
            return (Vec::new(), self.sync_runtime_status().await);
        };
        match tokio::time::timeout(SYNC_COMPANION_REQUEST_TIMEOUT, client.status()).await {
            Ok(Ok(status)) if status.state == IpcRuntimeState::Ready => (
                status.entries,
                SyncRuntimeStatus::new("companion", "active"),
            ),
            Ok(Ok(status)) => (
                status.entries,
                SyncRuntimeStatus::unavailable(match status.state {
                    IpcRuntimeState::Starting => "starting",
                    _ => "not-owning",
                }),
            ),
            Ok(Err(error)) => {
                debug!(%error, "the sync companion did not answer a status request");
                (Vec::new(), SyncRuntimeStatus::unavailable("error"))
            }
            Err(_) => (Vec::new(), SyncRuntimeStatus::unavailable("timed-out")),
        }
    }

    async fn record_sync_companion_state(&self, state: &'static str, socket: Option<PathBuf>) {
        *self.sync_companion.lock().await = Some(CompanionPresence {
            seen: Instant::now(),
            state,
            socket,
        });
    }

    fn endpoint_handle(&self) -> CurrentEndpoint {
        self.endpoint_tx.borrow().clone()
    }

    fn current_endpoint(&self) -> Endpoint {
        self.endpoint_handle().endpoint
    }

    fn endpoint_rx(&self) -> watch::Receiver<CurrentEndpoint> {
        self.endpoint_tx.subscribe()
    }

    async fn open_peer_stream(
        &self,
        peer_addr: &EndpointAddr,
        protocol: &str,
        activity: mux::StreamActivity,
    ) -> Result<mux::MuxStream> {
        let endpoint = self.endpoint_handle();
        self.peer_connections
            .open_stream(
                &endpoint.endpoint,
                endpoint.generation,
                peer_addr,
                protocol,
                activity,
            )
            .await
    }

    pub fn id(&self) -> EndpointId {
        self.current_endpoint().id()
    }

    pub fn addr(&self) -> EndpointAddr {
        self.current_endpoint().addr()
    }

    pub async fn reload_peers(&self) -> Result<()> {
        if self.runtime_peers.is_some() {
            return self.reload_runtime_peers().await;
        }
        let _policy = self.policy_update.lock().await;
        if self.cancel.is_cancelled() {
            return Err(FabricError::new(ErrorCode::DaemonNotRunning, "daemon is stopping").into());
        }
        let home = self.home.clone();
        let peer_book = match tokio::task::spawn_blocking(move || PeerBook::load(&home)).await? {
            Ok(peer_book) => peer_book,
            Err(error) => {
                // A bad format or a failed security migration must not leave
                // the old, possibly wider policy live after a reload request.
                *self.peer_book.write().await = PeerBook::default();
                return Err(error);
            }
        };
        let home = self.home.clone();
        let candidate = peer_book.clone();
        tokio::task::spawn_blocking(move || SyncBook::load(&home)?.validate_against(&candidate))
            .await??;
        let installed = peer_book.clone();
        *self.peer_book.write().await = peer_book;
        // Only here, after a book was accepted and installed. A reload that
        // failed above ended nothing: a load failure closes the book to new
        // connections, a rejected book leaves the old one in force, and neither
        // touches live work.
        self.revoke_withdrawn(&installed).await;
        self.peer_connections.presence.retry_now();
        self.announce_to_peers().await;
        Ok(())
    }

    /// End what `book` no longer allows: live direct connections and streams,
    /// and server tunnel sessions whether attached or detached. A peer that is
    /// still trusted keeps its connection; only the services it lost end.
    /// Sessions this machine opened to other peers are theirs to govern.
    async fn revoke_withdrawn(&self, book: &PeerBook) {
        let admissions = self.admissions.revoke(book);
        let sessions = self
            .tunnel_sessions
            .revoke(|peer, grant| grant.permitted(book, peer))
            .await;
        if admissions > 0 || sessions > 0 {
            info!(
                target: VALIDATION_LOG_TARGET,
                event = "access_revoked",
                admissions,
                sessions,
                "a peer reload took access away and ended what it no longer allows"
            );
        }
    }

    async fn update_config(&self, update: runtime_control::ConfigUpdate) -> Result<()> {
        let write = self.config_write.clone();
        let home = self.home.clone();
        let cancel = self.cancel.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = write.lock().unwrap_or_else(|poison| poison.into_inner());
            if cancel.is_cancelled() {
                return Err(
                    FabricError::new(ErrorCode::DaemonNotRunning, "daemon is stopping").into(),
                );
            }
            let mut config = FabricConfig::load(&home)?;
            let before = toml::to_string(&config)?;
            update.apply(&mut config);
            if toml::to_string(&config)? != before {
                config.save(&home)?;
            }
            Ok(())
        })
        .await?
    }

    async fn audit_context(
        &self,
        peer: EndpointId,
        alpn: &[u8],
        exposed_exec: bool,
    ) -> Option<crate::audit::Call> {
        let (service, kind) = if exposed_exec {
            (
                String::from_utf8_lossy(alpn).into_owned(),
                crate::audit::Kind::Exec,
            )
        } else {
            let (service, _) = self.services.find(alpn)?;
            match service.name() {
                "exec" => ("exec".to_string(), crate::audit::Kind::Exec),
                "shell" => ("shell".to_string(), crate::audit::Kind::Shell),
                _ => return None,
            }
        };
        let identity = self.peer_identity(peer).await;
        Some(
            self.audit
                .call(peer.to_string(), identity.name, Some(service), kind),
        )
    }

    async fn peer_identity(&self, id: EndpointId) -> PeerIdentity {
        let name = self
            .peer_book
            .read()
            .await
            .peers()
            .iter()
            .find(|peer| peer.id == id)
            .and_then(|peer| peer.name.clone());
        PeerIdentity { id, name }
    }

    async fn mutable_exposures(&self) -> Result<tokio::sync::MutexGuard<'_, bool>> {
        let guard = self.exposure_update.lock().await;
        if *guard {
            return Err(FabricError::new(ErrorCode::IdentityBusy, "exposure mutations are fenced by identity activation; retry the same guarded activation to recover, or restart this daemon").into());
        }
        Ok(guard)
    }

    pub async fn expose(&self, protocol: &str, socket: PathBuf) -> Result<()> {
        self.expose_socket(protocol, socket, true, false).await
    }

    pub async fn expose_with_peer_header(&self, protocol: &str, socket: PathBuf) -> Result<()> {
        self.expose_socket(protocol, socket, true, true).await
    }

    async fn expose_socket(
        &self,
        protocol: &str,
        socket: PathBuf,
        persist: bool,
        peer_header: bool,
    ) -> Result<()> {
        let _identity_guard = self.mutable_exposures().await?;
        let alpn = validate_protocol(protocol)?;
        if matches_reserved_alpn(&self.services, &alpn) {
            bail!("{protocol:?} is reserved for fabric's built-in protocols");
        }
        if !socket.is_absolute() {
            bail!("expose socket must be an absolute path");
        }

        if persist {
            self.update_config(runtime_control::ConfigUpdate::UpsertExpose(
                PersistedExpose::socket(protocol.to_string(), socket.clone(), peer_header),
            ))
            .await?;
        }

        let mut exposures = self.exposures.write().await;
        exposures.insert(
            alpn,
            Exposure::Socket {
                path: socket,
                peer_header,
                persist,
            },
        );
        self.current_endpoint().set_alpns(accepted_alpns(
            &self.services,
            &exposures,
            self.runtime_peers.is_some(),
        ));
        Ok(())
    }

    pub async fn expose_tcp(&self, protocol: &str, addr: String) -> Result<()> {
        self.expose_tcp_with_persistence(protocol, addr, true).await
    }

    async fn expose_tcp_with_persistence(
        &self,
        protocol: &str,
        addr: String,
        persist: bool,
    ) -> Result<()> {
        let _identity_guard = self.mutable_exposures().await?;
        let alpn = validate_protocol(protocol)?;
        if matches_reserved_alpn(&self.services, &alpn) {
            bail!("{protocol:?} is reserved for fabric's built-in protocols");
        }
        validate_tcp_addr(&addr)?;

        if persist {
            self.update_config(runtime_control::ConfigUpdate::UpsertExpose(
                PersistedExpose::tcp(protocol.to_string(), addr.clone()),
            ))
            .await?;
        }

        let mut exposures = self.exposures.write().await;
        exposures.insert(alpn, Exposure::Tcp { addr, persist });
        self.current_endpoint().set_alpns(accepted_alpns(
            &self.services,
            &exposures,
            self.runtime_peers.is_some(),
        ));
        Ok(())
    }

    pub async fn expose_exec(
        &self,
        protocol: &str,
        argv: Vec<String>,
        max_children: usize,
    ) -> Result<()> {
        self.expose_exec_with_persistence(protocol, argv, max_children, true)
            .await
    }

    async fn expose_exec_with_persistence(
        &self,
        protocol: &str,
        argv: Vec<String>,
        max_children: usize,
        persist: bool,
    ) -> Result<()> {
        let _identity_guard = self.mutable_exposures().await?;
        let alpn = validate_protocol(protocol)?;
        if matches_reserved_alpn(&self.services, &alpn) {
            bail!("{protocol:?} is reserved for fabric's built-in protocols");
        }
        if argv.is_empty() {
            bail!("exec exposure requires a command");
        }
        if max_children == 0 {
            bail!("exec exposure max children must be greater than zero");
        }

        if persist {
            self.update_config(runtime_control::ConfigUpdate::UpsertExpose(
                PersistedExpose::exec(protocol.to_string(), argv.clone(), max_children),
            ))
            .await?;
        }

        let mut exposures = self.exposures.write().await;
        exposures.insert(
            alpn,
            Exposure::Exec {
                argv,
                limit: tunnel::ExecLimit::new(max_children),
                persist,
            },
        );
        self.current_endpoint().set_alpns(accepted_alpns(
            &self.services,
            &exposures,
            self.runtime_peers.is_some(),
        ));
        Ok(())
    }

    pub async fn expose_ephemeral(&self, protocol: &str, socket: PathBuf) -> Result<()> {
        self.expose_socket(protocol, socket, false, false).await
    }

    pub async fn expose_tcp_ephemeral(&self, protocol: &str, addr: String) -> Result<()> {
        self.expose_tcp_with_persistence(protocol, addr, false)
            .await
    }

    pub async fn expose_exec_ephemeral(
        &self,
        protocol: &str,
        argv: Vec<String>,
        max_children: usize,
    ) -> Result<()> {
        self.expose_exec_with_persistence(protocol, argv, max_children, false)
            .await
    }

    pub async fn unexpose(&self, protocol: &str) -> Result<()> {
        let _identity_guard = self.mutable_exposures().await?;
        let alpn = validate_protocol(protocol)?;
        if matches_reserved_alpn(&self.services, &alpn) {
            bail!("{protocol:?} is reserved for fabric's built-in protocols");
        }

        self.update_config(runtime_control::ConfigUpdate::RemoveExpose(
            protocol.to_string(),
        ))
        .await?;

        let mut exposures = self.exposures.write().await;
        exposures.remove(&alpn);
        self.current_endpoint().set_alpns(accepted_alpns(
            &self.services,
            &exposures,
            self.runtime_peers.is_some(),
        ));
        Ok(())
    }

    pub async fn reap_tunnel_sessions(&self, ttl: Duration) -> usize {
        self.tunnel_sessions.reap_expired(ttl).await
    }

    pub async fn ping(&self, peer: &str) -> Result<PingOutcome> {
        let peer_addr = self.peer_book.read().await.resolve(peer)?;
        self.ping_addr(peer, peer_addr).await
    }

    async fn ping_addr(&self, peer: &str, peer_addr: EndpointAddr) -> Result<PingOutcome> {
        let endpoint = self.endpoint_handle();
        self.ping_addr_on_endpoint(endpoint, peer, peer_addr).await
    }

    async fn ping_addr_on_endpoint(
        &self,
        endpoint: CurrentEndpoint,
        peer: &str,
        peer_addr: EndpointAddr,
    ) -> Result<PingOutcome> {
        let nonce = rand::random::<[u8; 32]>();
        let started = std::time::Instant::now();
        for attempt in 0..2 {
            let stream = self
                .peer_connections
                .open_stream(
                    &endpoint.endpoint,
                    endpoint.generation,
                    &peer_addr,
                    std::str::from_utf8(BUILTIN_ECHO_ALPN).expect("built-in ALPN is UTF-8"),
                    mux::StreamActivity::Probe,
                )
                .await
                .map_err(|error| {
                    if mux::is_stream_denied(&error) {
                        error.context(format!(
                            "{peer:?} is up but has not granted this machine echo, so it cannot be pinged"
                        ))
                    } else {
                        error.context(format!("failed to connect to {peer:?} built-in echo"))
                    }
                })?;
            let connection = stream.connection;
            let mut send = stream.send;
            let mut recv = stream.recv;
            let response: Result<Vec<u8>> = async {
                send.write_all(&nonce).await?;
                send.finish()?;
                Ok(recv.read_to_end(nonce.len() + 1).await?)
            }
            .await;
            let response = match response {
                Ok(response) => response,
                Err(_) if attempt == 0 && connection.close_reason().is_some() => {
                    // Canonical connection selection can close the first path
                    // after its stream opened. Echo is idempotent: retry once
                    // on the selected path, keeping real absence bounded.
                    self.peer_connections.presence.retry_peer_now(peer_addr.id);
                    continue;
                }
                Err(error) => return Err(error),
            };
            let round_trip = started.elapsed();
            let mut transport = classify_connection_transport(&connection);
            if transport.is_none()
                && let Some(info) = endpoint.endpoint.remote_info(peer_addr.id).await
            {
                transport = classify_remote_transport(&info);
            }
            if response != nonce {
                bail!(
                    "ping nonce mismatch from {peer:?}: sent {} bytes, got {} bytes",
                    nonce.len(),
                    response.len()
                );
            }
            return Ok(PingOutcome {
                peer: peer_addr.id.to_string(),
                bytes: response.len(),
                round_trip,
                transport,
            });
        }
        unreachable!("each final probe attempt returns its result")
    }

    pub async fn dial(&self, peer: &str, protocol: &str) -> Result<PathBuf> {
        self.dial_with_options(peer, protocol, DialOptions::default())
            .await
    }

    pub async fn dial_with_options(
        &self,
        peer: &str,
        protocol: &str,
        options: DialOptions,
    ) -> Result<PathBuf> {
        options.validate()?;
        let alpn = validate_protocol(protocol)?;
        let id = self.peer_book.read().await.resolve(peer)?.id.to_string();
        let path = self
            .dial_alpn_with_persistence(&id, protocol, alpn, true, true, options)
            .await?;
        self.clear_dial_restore_failure(&id, protocol, None).await;
        Ok(path)
    }

    async fn persist_unix_dial(
        &self,
        peer: &str,
        protocol: &str,
        options: DialOptions,
    ) -> Result<()> {
        self.update_config(runtime_control::ConfigUpdate::UpsertDial(PersistedDial {
            peer: peer.into(),
            protocol: protocol.into(),
            tcp: None,
            options,
        }))
        .await
    }

    async fn clear_dial_restore_failure(&self, peer: &str, protocol: &str, tcp: Option<&str>) {
        self.dial_restore_failures.lock().await.retain(|failure| {
            failure.peer != peer || failure.protocol != protocol || failure.tcp.as_deref() != tcp
        });
    }

    /// A local socket that reaches `peer`'s `name` service with the newest
    /// protocol the service speaks: a fresh socket per command unless the
    /// service shares one. Exec and shell rendezvous sockets accept once and
    /// expire if the command never connects.
    async fn dial_service(&self, peer: &str, name: &str) -> Result<PathBuf> {
        let service = self
            .services
            .named(name)
            .with_context(|| format!("this daemon serves no {name:?} service"))?
            .clone();
        let (Some(newest), Some(oldest)) =
            (service.protocols().first(), service.protocols().last())
        else {
            bail!("the {name:?} service speaks no protocol");
        };
        self.dial_alpn(
            peer,
            oldest.name(),
            newest.alpn.to_vec(),
            service.shares_local_socket(),
        )
        .await
    }

    /// Open an authenticated stream to `peer`, named by id or by its name in
    /// `peers.toml`, for the protocol `alpn`.
    pub(crate) async fn open_stream(
        &self,
        peer: &str,
        alpn: &[u8],
    ) -> Result<tokio::io::Join<RecvStream, SendStream>> {
        let addr = {
            let book = self.peer_book.read().await;
            let found = book
                .peers()
                .iter()
                .find(|candidate| {
                    candidate.id.to_string() == peer || candidate.name.as_deref() == Some(peer)
                })
                .cloned();
            let found = found.with_context(|| format!("peer {peer:?} is not trusted"))?;
            if found.inbound_only {
                bail!(
                    "{peer} is inbound-only: it only connects to this machine, which never dials it"
                );
            }
            found
                .addr
                .clone()
                .unwrap_or_else(|| EndpointAddr::new(found.id))
        };
        let protocol = std::str::from_utf8(alpn).context("protocol is not UTF-8")?;
        let stream = self
            .open_peer_stream(&addr, protocol, mux::StreamActivity::Application)
            .await
            .with_context(|| format!("dialling {peer}"))?;
        Ok(tokio::io::join(stream.recv, stream.send))
    }

    /// Hand an arriving stream to `service`, with the peer's grants when the
    /// service checks its own.
    async fn service_stream(
        &self,
        service: &Arc<dyn Service>,
        peer: EndpointId,
        send: SendStream,
        recv: RecvStream,
        admission: &Admission,
    ) -> PeerStream {
        let grants = match service.access() {
            Access::AllowList => None,
            Access::Grants => {
                let book = self.peer_book.read().await.clone();
                let mut grants = services::BookGrants::new(book, peer, service.name());
                if self.runtime_peers.is_some() {
                    grants = grants.with_live(self.peer_book.clone(), admission.requirements());
                }
                Some(Arc::new(grants) as Arc<dyn fabric_service_api::Grants>)
            }
        };
        PeerStream {
            peer: peer.to_string(),
            read: Box::new(recv),
            write: Box::new(send),
            closed: CancellationToken::new(),
            grants,
        }
    }

    pub async fn dial_tcp(&self, peer: &str, protocol: &str, bind: String) -> Result<String> {
        self.dial_tcp_with_options(peer, protocol, bind, DialOptions::default())
            .await
    }

    pub async fn dial_tcp_with_options(
        &self,
        peer: &str,
        protocol: &str,
        bind: String,
        options: DialOptions,
    ) -> Result<String> {
        options.validate()?;
        validate_tcp_addr(&bind)?;
        let alpn = validate_protocol(protocol)?;
        let peer_addr = self.peer_book.read().await.resolve(peer)?;
        let key = (peer_addr.id.to_string(), protocol.to_string(), bind.clone());

        let mut tcp_dials = self.tcp_dials.lock().await;
        if let Some(existing) = tcp_dials.get_mut(&key) {
            let addr = existing.addr.clone();
            self.update_config(runtime_control::ConfigUpdate::UpsertDial(PersistedDial {
                peer: peer_addr.id.to_string(),
                protocol: protocol.into(),
                tcp: Some(addr.clone()),
                options,
            }))
            .await?;
            existing.peer_addr = peer_addr;
            existing
                .queue_timeout_ms
                .store(options.queue_timeout_ms, Ordering::Relaxed);
            self.clear_dial_restore_failure(&key.0, protocol, Some(&addr))
                .await;
            return Ok(addr);
        }
        let listener = TcpListener::bind(&bind)
            .await
            .with_context(|| format!("failed to bind tcp dial listener {bind}"))?;
        let addr = listener.local_addr()?.to_string();
        let listener_cancel = self.cancel.child_token();
        self.update_config(runtime_control::ConfigUpdate::UpsertDial(PersistedDial {
            peer: peer_addr.id.to_string(),
            protocol: protocol.into(),
            tcp: Some(addr.clone()),
            options,
        }))
        .await?;
        let queue_timeout_ms = Arc::new(AtomicU64::new(options.queue_timeout_ms));
        tcp_dials.insert(
            key,
            TcpDial {
                queue_timeout_ms: queue_timeout_ms.clone(),
                addr: addr.clone(),
                peer_addr: peer_addr.clone(),
                cancel: listener_cancel.clone(),
            },
        );
        drop(tcp_dials);

        tokio::spawn(run_dial_tcp_listener(
            listener,
            self.endpoint_rx(),
            self.home.clone(),
            peer_addr.id.to_string(),
            alpn,
            listener_cancel,
            self.tunnel_drop_rx(),
            self.dial_failures.clone(),
            self.dial_slots.clone(),
            self.peer_connections.clone(),
            self.client_attaches.clone(),
            self.connection_recorder(),
            queue_timeout_ms,
        ));

        self.clear_dial_restore_failure(&peer_addr.id.to_string(), protocol, Some(&addr))
            .await;
        Ok(addr)
    }

    pub async fn undial(&self, peer: &str, protocol: &str) -> Result<()> {
        let id = self.peer_book.read().await.resolve(peer)?.id.to_string();
        self.update_config(runtime_control::ConfigUpdate::RemoveDial {
            peer: id.clone(),
            protocol: protocol.to_string(),
        })
        .await?;
        let removed = self
            .dial_sockets
            .lock()
            .await
            .remove(&(id.clone(), protocol.into()));
        if let Some(socket) = removed {
            socket.stop().await;
        }
        self.tcp_dials
            .lock()
            .await
            .retain(|(candidate, name, _), dial| {
                if candidate == &id && name == protocol {
                    dial.cancel.cancel();
                    false
                } else {
                    true
                }
            });
        self.dial_restore_failures
            .lock()
            .await
            .retain(|failure| failure.peer != id || failure.protocol != protocol);
        Ok(())
    }

    async fn dial_alpn(
        &self,
        peer: &str,
        protocol: &str,
        alpn: Vec<u8>,
        reuse_existing: bool,
    ) -> Result<PathBuf> {
        self.dial_alpn_with_persistence(
            peer,
            protocol,
            alpn,
            reuse_existing,
            false,
            DialOptions::default(),
        )
        .await
    }

    async fn dial_alpn_with_persistence(
        &self,
        peer: &str,
        protocol: &str,
        alpn: Vec<u8>,
        reuse_existing: bool,
        persist: bool,
        options: DialOptions,
    ) -> Result<PathBuf> {
        options.validate()?;
        if !options.is_default() && self.services.find(&alpn).is_some() {
            return Err(FabricError::new(
                ErrorCode::InvalidArgument,
                "queue timeout applies to generic Unix dials, not registered service sockets",
            )
            .into());
        }
        let peer_addr = self.peer_book.read().await.resolve(peer)?;
        let key = (peer_addr.id.to_string(), protocol.to_string());
        let one_shot = !reuse_existing
            && !persist
            && self
                .services
                .find(&alpn)
                .is_some_and(|(service, _)| matches!(service.name(), "exec" | "shell"));

        let mut sockets = self.dial_sockets.lock().await;
        if let Some(existing) = sockets.get(&key)
            && reuse_existing
            && existing.path.exists()
            && existing.peer_addr == peer_addr
            && existing
                .listener_task
                .as_ref()
                .is_some_and(|task| !task.is_finished())
        {
            if persist {
                self.persist_unix_dial(&peer_addr.id.to_string(), protocol, options)
                    .await?;
                existing
                    .queue_timeout_ms
                    .store(options.queue_timeout_ms, Ordering::Relaxed);
            }
            return Ok(existing.path.clone());
        }

        let socket_path = if one_shot {
            self.home
                .root()
                .join("dials")
                .join(format!("once-{:016x}.sock", rand::random::<u64>()))
        } else {
            self.home.dial_socket_path(peer_addr.id, protocol)
        };
        validate_dial_socket_path(&self.home, &socket_path)?;
        if !one_shot && let Some(existing) = sockets.remove(&key) {
            existing.stop().await;
        }
        if !one_shot && socket_path.exists() {
            fs::remove_file(&socket_path)
                .with_context(|| format!("failed to remove stale {}", socket_path.display()))?;
        }
        let listener = UnixListener::bind(&socket_path)
            .with_context(|| format!("failed to bind {}", socket_path.display()))?;
        if persist
            && let Err(error) = self
                .persist_unix_dial(&peer_addr.id.to_string(), protocol, options)
                .await
        {
            drop(listener);
            let _ = fs::remove_file(&socket_path);
            return Err(error);
        }
        let listener_cancel = CancellationToken::new();
        let lease = DialListenerLease::new(self.active_dial_listeners.clone());
        let one_shot_socket = one_shot.then(|| OneShotDialSocket {
            path: socket_path.clone(),
            deadline: tokio::time::Instant::now() + ONE_SHOT_DIAL_WAIT,
        });

        let queue_timeout_ms = Arc::new(AtomicU64::new(options.queue_timeout_ms));
        // A service's one-shot protocol is one raw stream per local connection.
        // A resumable protocol negotiates its own tunnel session and falls back
        // to the service's one-shot protocol when the peer does not speak it.
        let listener_task = match self.services.find(&alpn) {
            Some((service, protocol)) if protocol.resumable => {
                tokio::spawn(run_resumable_dial_socket(
                    listener,
                    self.endpoint_rx(),
                    self.home.clone(),
                    peer.to_string(),
                    peer_addr.clone(),
                    service.clone(),
                    protocol,
                    listener_cancel.clone(),
                    self.cancel.clone(),
                    self.tunnel_drop_rx(),
                    self.dial_failures.clone(),
                    self.dial_slots.clone(),
                    self.peer_connections.clone(),
                    lease,
                    self.client_attaches.clone(),
                    self.connection_recorder(),
                    one_shot_socket,
                ))
            }
            Some((service, _)) => tokio::spawn(run_raw_dial_socket(
                listener,
                self.endpoint_rx(),
                peer.to_string(),
                peer_addr.clone(),
                alpn,
                service.clone(),
                listener_cancel.clone(),
                self.cancel.clone(),
                self.dial_failures.clone(),
                self.dial_slots.clone(),
                self.peer_connections.clone(),
                lease,
                one_shot_socket,
            )),
            None => tokio::spawn(run_dial_socket(
                listener,
                self.endpoint_rx(),
                self.home.clone(),
                peer.to_string(),
                alpn,
                listener_cancel.clone(),
                self.cancel.clone(),
                self.tunnel_drop_rx(),
                self.dial_failures.clone(),
                self.dial_slots.clone(),
                self.peer_connections.clone(),
                lease,
                self.client_attaches.clone(),
                self.connection_recorder(),
                queue_timeout_ms.clone(),
            )),
        };
        if one_shot {
            // Reap completed handles on the next call; shutdown joins every
            // outstanding accept loop after signalling daemon cancellation.
            let mut tasks = self.one_shot_dials.lock().await;
            tasks.retain(|task| !task.is_finished());
            tasks.push(listener_task);
            return Ok(socket_path);
        }
        sockets.insert(
            key,
            DialSocket {
                queue_timeout_ms,
                path: socket_path.clone(),
                peer_addr: peer_addr.clone(),
                listener_cancel,
                listener_task: Some(listener_task),
            },
        );
        drop(sockets);

        Ok(socket_path)
    }

    async fn local_status_fields(
        &self,
    ) -> Result<(String, serde_json::Value, Vec<String>, Vec<PathBuf>)> {
        let exposed_protocols = self
            .exposures
            .read()
            .await
            .keys()
            .map(|alpn| String::from_utf8_lossy(alpn).to_string())
            .collect();
        let dial_sockets = self
            .dial_sockets
            .lock()
            .await
            .values()
            .map(|socket| socket.path.clone())
            .collect();
        Ok((
            self.id().to_string(),
            serde_json::to_value(self.addr())?,
            exposed_protocols,
            dial_sockets,
        ))
    }

    async fn status_response(&self) -> Result<ControlResponse> {
        let (node_id, endpoint_addr, exposed_protocols, dial_sockets) =
            self.local_status_fields().await?;
        let peer_book = self.peer_book.read().await;
        Ok(ControlResponse::Status {
            node_id,
            endpoint_addr,
            exposed_protocols,
            dial_sockets,
            // Retained on the wire for 0.2.5 clients. These report whether any
            // peer grant exists. They are not machine-wide policy gates.
            allow_shell: peer_book.grants_service("shell"),
            allow_exec: peer_book.grants_service("exec"),
            audit: Some(self.audit.status()),
        })
    }

    async fn reachability_status_response(&self) -> Result<ControlResponse> {
        let (node_id, endpoint_addr, exposed_protocols, dial_sockets) =
            self.local_status_fields().await?;
        let peers = self.peer_reachability().await;
        let current_connection_health = self.current_connection_health().await;
        let telemetry = self.telemetry.snapshot();
        let peer_book = self.peer_book.read().await;
        Ok(ControlResponse::ReachabilityStatus {
            version: crate::version_string(),
            node_id,
            endpoint_addr,
            exposed_protocols,
            dial_sockets,
            allow_shell: peer_book.grants_service("shell"),
            allow_exec: peer_book.grants_service("exec"),
            audit: Some(self.audit.status()),
            peers,
            connection_telemetry: telemetry.peers,
            connection_telemetry_window: telemetry.window,
            current_connection_health,
            active_dial_handlers: self.active_dial_handlers(),
            max_dial_handlers: self.max_dial_handlers(),
            dial_restore_failures: self.dial_restore_failures.lock().await.clone(),
        })
    }

    async fn current_connection_health(&self) -> BTreeMap<String, mux::CurrentConnectionHealth> {
        let current = self.peer_connections.current_health().await;
        let peers = self.peer_book.read().await;
        current
            .into_iter()
            .map(|(id, health)| {
                let label = peers
                    .peers()
                    .iter()
                    .find(|peer| peer.id == id)
                    .and_then(|peer| peer.name.clone())
                    .unwrap_or_else(|| id.to_string());
                (label, health)
            })
            .collect()
    }

    async fn schedule_restart(&self, _requested_allow_shell: Option<bool>) -> Result<RestartPlan> {
        let home = self.home.clone();
        let runtime_peers = self.runtime_peers.is_some();
        let allow_shell = self.peer_book.read().await.grants_service("shell");
        let write = self.config_write.clone();
        let cancel = self.cancel.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = write.lock().unwrap_or_else(|poison| poison.into_inner());
            if cancel.is_cancelled() {
                return Err(
                    FabricError::new(ErrorCode::DaemonNotRunning, "daemon is stopping").into(),
                );
            }
            // Check before opening the log or spawning either helper. A native
            // service must remain the process owner for the whole restart.
            crate::service::ensure_unsupervised_restart(&home)?;
            home.prepare()?;
            let log_path = home.restart_log_path();
            let mut log = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log_path)
                .with_context(|| format!("failed to open {}", log_path.display()))?;
            writeln!(
                log,
                "fabric restart requested: version={} allow_shell={allow_shell}",
                crate::version_string()
            )?;
            let err = log.try_clone()?;
            let exe = std::env::current_exe()?;
            let mut command = ProcessCommand::new(exe);
            command
                .arg("--home")
                .arg(home.root())
                .arg("restart-detacher");
            if runtime_peers {
                command.arg("--runtime-peers");
            }
            command
                .stdin(Stdio::null())
                .stdout(Stdio::from(log))
                .stderr(Stdio::from(err));

            #[cfg(unix)]
            unsafe {
                command.pre_exec(|| {
                    if libc::setsid() == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }

            command
                .spawn()
                .with_context(|| "failed to spawn restart detacher")?;

            Ok(RestartPlan {
                log: log_path,
                allow_shell,
            })
        })
        .await?
    }

    /// The peers this machine may dial, probe and announce to. An inbound-only
    /// peer only connects here, so every background loop leaves it alone.
    async fn dialable_peers(&self) -> Vec<Peer> {
        self.peer_book
            .read()
            .await
            .dialable_peers()
            .cloned()
            .collect()
    }

    pub async fn peer_reachability(&self) -> Vec<PeerReachability> {
        let peers = self.peer_book.read().await.peers().to_vec();
        let mut statuses = Vec::with_capacity(peers.len());
        for peer in peers {
            statuses.push(self.check_peer_reachability(&peer).await);
        }
        statuses
    }

    /// Open one logical stream against a peer's shared connection. This creates
    /// no listener or dial socket. It does not consult `dial_failures`, because
    /// shared dial backoff cannot answer whether a service is available now.
    /// The caller's deadline bounds the attempt.
    async fn probe_service(
        &self,
        peer: &str,
        protocol: &str,
        timeout: Duration,
    ) -> Result<ServiceProbe> {
        let addr = self.peer_book.read().await.resolve(peer)?;
        let peer_id = addr.id.to_string();
        let endpoint = self.endpoint_handle();

        // A user explicitly asked for a fresh one-shot measurement.
        self.peer_connections.presence.retry_peer_now(addr.id);
        let started = Instant::now();
        let attempt = tokio::time::timeout(
            timeout,
            self.peer_connections.open_stream(
                &endpoint.endpoint,
                endpoint.generation,
                &addr,
                protocol,
                mux::StreamActivity::Probe,
            ),
        )
        .await;
        // The code of an unreachable answer: the refusal or the absence the
        // attempt met. The command names the code of every other outcome.
        let mut code = None;
        let (outcome, round_trip, transport, error) = match attempt {
            Err(_elapsed) => (
                ProbeOutcome::Timeout,
                None,
                None,
                Some(format!("no answer within {:?}", timeout)),
            ),
            Ok(Ok(stream)) => {
                let elapsed = started.elapsed();
                let transport = classify_connection_transport(&stream.connection);
                (ProbeOutcome::Supported, Some(elapsed), transport, None)
            }
            Ok(Err(error)) => {
                if alpn_unsupported(&error)
                    || error
                        .chain()
                        .any(|cause| cause.to_string().contains("is not exposed"))
                {
                    (ProbeOutcome::Unsupported, None, None, None)
                } else {
                    code = Some(match fabric_config::error::code_of(&error) {
                        ErrorCode::Internal => ErrorCode::Unreachable,
                        code => code,
                    });
                    (
                        ProbeOutcome::Unreachable,
                        None,
                        None,
                        Some(format!("{error:#}")),
                    )
                }
            }
        };

        info!(
            target: VALIDATION_LOG_TARGET,
            event = "service_probe",
            peer,
            protocol,
            outcome = outcome.as_str(),
            timeout_ms = timeout.as_millis() as u64,
            "one-shot service probe"
        );

        Ok(ServiceProbe {
            peer: peer.to_string(),
            peer_id,
            outcome,
            round_trip,
            transport,
            error,
            code,
        })
    }

    async fn check_peer_reachability(&self, peer: &Peer) -> PeerReachability {
        if peer.inbound_only {
            // It only connects here, so there is nothing to probe: it is
            // reachable exactly when it is connected, and never offline.
            return PeerReachability {
                id: peer.id.to_string(),
                name: peer.name.clone(),
                roaming: peer.roaming,
                echo_denied: false,
                inbound_only: true,
                reachable: self.peer_connections.connection(peer.id).await.is_some(),
                bytes: None,
                round_trip_micros: None,
                transport: None,
                error: None,
            };
        }
        let roaming = peer.roaming;
        let addr = peer
            .addr
            .clone()
            .unwrap_or_else(|| EndpointAddr::new(peer.id));
        let label = peer.name.clone().unwrap_or_else(|| peer.id.to_string());

        let started = Instant::now();
        let result = tokio::time::timeout(REACHABILITY_TIMEOUT, self.ping_addr(&label, addr)).await;
        let silent = match &result {
            Err(_) => true,
            Ok(Err(error)) => !mux::is_stream_denied(error) && !mux::is_peer_offline(error),
            Ok(Ok(_)) => false,
        };
        if silent
            && !self.peer_connections.presence.offline(peer.id)
            && !self
                .peer_connections
                .recently_active(peer.id, REACHABILITY_TIMEOUT)
                .await
            && self
                .peer_connections
                .redial_opened_before(peer.id, b"peer stopped answering", started)
                .await
        {
            self.peer_connections.presence.away(peer.id);
        }
        match result {
            Ok(Ok(pong)) => PeerReachability {
                id: peer.id.to_string(),
                name: peer.name.clone(),
                roaming,
                inbound_only: false,
                echo_denied: false,
                reachable: true,
                bytes: Some(pong.bytes),
                round_trip_micros: Some(pong.round_trip.as_micros().try_into().unwrap_or(u64::MAX)),
                transport: pong.transport,
                error: None,
            },
            // The peer admitted the connection and then refused the echo stream,
            // so it is up and trusts this machine; it has only not granted
            // `echo`. That is an answer from a live peer, not an absence.
            Ok(Err(error)) if mux::is_stream_denied(&error) => PeerReachability {
                id: peer.id.to_string(),
                name: peer.name.clone(),
                roaming,
                inbound_only: false,
                echo_denied: true,
                reachable: true,
                bytes: None,
                round_trip_micros: None,
                transport: None,
                error: None,
            },
            Ok(Err(error)) => PeerReachability {
                id: peer.id.to_string(),
                name: peer.name.clone(),
                roaming,
                inbound_only: false,
                echo_denied: false,
                reachable: false,
                bytes: None,
                round_trip_micros: None,
                transport: None,
                error: Some(format!("{error:#}")),
            },
            Err(_) => PeerReachability {
                id: peer.id.to_string(),
                name: peer.name.clone(),
                roaming,
                inbound_only: false,
                echo_denied: false,
                reachable: false,
                bytes: None,
                round_trip_micros: None,
                transport: None,
                error: Some(format!(
                    "timed out after {:.1}s",
                    REACHABILITY_TIMEOUT.as_secs_f32()
                )),
            },
        }
    }

    async fn announce_to_peers(&self) {
        let peers = self.dialable_peers().await;
        let mut attempts = tokio::task::JoinSet::new();
        for peer in peers {
            let endpoint = self.endpoint_handle();
            let connections = self.peer_connections.clone();
            attempts.spawn(async move {
                let addr = peer.addr.unwrap_or_else(|| EndpointAddr::new(peer.id));
                // The authenticated mux handshake is the announcement. It does
                // not depend on a grant to any consumer protocol or echo.
                let _ = tokio::time::timeout(
                    Duration::from_secs(3),
                    connections.connect_peer(&endpoint.endpoint, endpoint.generation, &addr),
                )
                .await;
            });
        }
        while attempts.join_next().await.is_some() {}
    }

    pub fn builtin_echo_hits(&self) -> usize {
        self.builtin_echo_hits.load(Ordering::SeqCst)
    }

    fn tunnel_drop_rx(&self) -> watch::Receiver<u64> {
        self.tunnel_drop_tx.subscribe()
    }

    fn drop_tunnel_connections(&self) {
        let current = *self.tunnel_drop_tx.borrow();
        let _ = self.tunnel_drop_tx.send(current.wrapping_add(1));
    }

    async fn rehome_after_network_change(&self, reason: &str, network_usable: bool) {
        let endpoint = self.endpoint_handle();
        info!(
            target: VALIDATION_LOG_TARGET,
            event = "manual_network_change_fire",
            generation = endpoint.generation,
            network_usable,
            reason,
            "notifying iroh endpoint of debounced network change"
        );
        eprintln!(
            "fabric: network change detected ({reason}); notifying iroh endpoint generation {}",
            endpoint.generation
        );
        // Tell iroh to re-probe its paths, and leave working tunnels alone.
        //
        // This used to drop every tunnel connection unconditionally, on the
        // theory that a network change invalidates existing paths. In practice
        // the notice fires constantly on an idle healthy machine — 449 times in
        // one day on the author's laptop, every one of them reporting the exact
        // same unchanged state — and each drop tore down live sessions that
        // were working. A resumable shell reattached within about 76 seconds of
        // the previous one, forever. iroh already migrates or re-probes paths on
        // `network_change`, and a tunnel whose transport really is dead notices
        // and reconnects on its own, so the drop bought nothing and cost a
        // visible interruption every time.
        //
        // The recovery paths that genuinely need a teardown still do it
        // explicitly: `recover_unreachable_peer` when the endpoint itself is
        // suspect, `recycle_endpoint_if_generation` when the endpoint is
        // replaced, and the `debug drop-tunnels` control request.
        notify_network_change(
            endpoint.endpoint.network_change(),
            NETWORK_CHANGE_NOTIFY_TIMEOUT,
            endpoint.generation,
            reason,
        )
        .await;
        if network_usable {
            self.peer_connections.presence.retry_now();
            self.announce_to_peers().await;
        }
        if !network_usable {
            info!(
                target: VALIDATION_LOG_TARGET,
                event = "network_change_defer_health",
                generation = endpoint.generation,
                reason,
                "network has no usable default route"
            );
            eprintln!(
                "fabric: network has no usable default route yet; deferring endpoint health check"
            );
            return;
        }

        if self
            .endpoint_health_recovered(endpoint.clone(), "network change")
            .await
        {
            // Online means this endpoint reached a relay. It says nothing about
            // the selected path to any peer, which is what the change may have
            // killed; ask each held connection, and reset only one that fails.
            self.check_held_peer_connections("network change").await;
            self.peer_connections.presence.retry_now();
            self.announce_to_peers().await;
            return;
        }

        debug!(target: VALIDATION_LOG_TARGET, event = "network_offline",
            generation = endpoint.generation, "waiting for the changed network to become reachable");
    }

    /// Close only the failed peer's cached connection. The next probe opens a new
    /// connection and refreshes discovery without touching any other peer.
    async fn recover_unreachable_peer(
        &self,
        peer_id: EndpointId,
        label: &str,
        attempt: usize,
        failed_probe_started: Instant,
    ) {
        let endpoint = self.endpoint_handle();
        let redialled = self
            .peer_connections
            .redial_opened_before(peer_id, b"peer health recovery", failed_probe_started)
            .await;
        warn!(
            target: VALIDATION_LOG_TARGET,
            event = "peer_health_recover",
            peer = %label,
            generation = endpoint.generation,
            attempt,
            redialled,
            "peer unreachable; resetting only this peer's connection"
        );
        eprintln!(
            "fabric: peer {label:?} unreachable (recovery attempt {attempt}); resetting only this peer's connection"
        );
    }

    /// Prove every held peer connection still answers after a network change,
    /// and reset only the ones that do not. `HELD_CONNECTION_RESET_COOLDOWN`
    /// says why this exists and how it is bounded.
    ///
    /// A peer with no held connection has nothing to invalidate: its next stream
    /// dials fresh, so it costs nothing here, which keeps an away roaming peer
    /// free. Application traffic that arrived inside the debounce window arrived
    /// after the change was first seen and already proved that path, so that
    /// connection is not probed again. The probe rides the held connection
    /// itself, so a selected path that died stalls it until the deadline; the
    /// reset closes only a connection that existed before that probe started,
    /// never one a concurrent redial just opened.
    async fn check_held_peer_connections(&self, context: &str) -> HeldConnectionCheck {
        let peers = self.dialable_peers().await;
        let mut check = HeldConnectionCheck::default();
        for peer in peers {
            let Some(held) = self.peer_connections.connection(peer.id).await else {
                continue;
            };
            check.held += 1;
            if self
                .peer_connections
                .recently_active(peer.id, NETWORK_CHANGE_DEBOUNCE)
                .await
            {
                check.skipped_recent_traffic += 1;
                continue;
            }
            let label = peer.name.clone().unwrap_or_else(|| peer.id.to_string());
            let addr = peer
                .addr
                .clone()
                .unwrap_or_else(|| EndpointAddr::new(peer.id));
            let probe_started = Instant::now();
            let answered = match tokio::time::timeout(
                REACHABILITY_TIMEOUT,
                self.ping_addr(&label, addr),
            )
            .await
            {
                Ok(Ok(_)) => true,
                // A refusal by policy travels back over this very connection:
                // the path is alive, the peer simply grants no echo.
                Ok(Err(error)) => mux::is_stream_denied(&error),
                Err(_) => false,
            };
            if answered {
                check.answered += 1;
                continue;
            }
            let connection_id = held.stable_id() as u64;
            let permitted = self
                .held_connection_resets
                .lock()
                .await
                .permit(peer.id, Instant::now());
            if !permitted {
                check.reset_suppressed += 1;
                info!(
                    target: VALIDATION_LOG_TARGET,
                    event = "held_connection_reset_suppressed",
                    context,
                    peer = %label,
                    connection_id,
                    cooldown_secs = HELD_CONNECTION_RESET_COOLDOWN.as_secs(),
                    "held connection stopped answering again inside the reset cooldown"
                );
                continue;
            }
            let reset = self
                .peer_connections
                .redial_opened_before(
                    peer.id,
                    b"network change: held connection stopped answering",
                    probe_started,
                )
                .await;
            if reset {
                check.reset += 1;
                warn!(
                    target: VALIDATION_LOG_TARGET,
                    event = "held_connection_reset",
                    context,
                    peer = %label,
                    connection_id,
                    probe_deadline_ms = REACHABILITY_TIMEOUT.as_millis() as u64,
                    "held connection stopped answering after a network change; resetting only this peer's connection"
                );
                eprintln!(
                    "fabric: peer {label:?} stopped answering after {context}; resetting only this peer's connection"
                );
            }
        }
        if check.held == 0 {
            debug!(
                target: VALIDATION_LOG_TARGET,
                event = "held_connection_check",
                context,
                held = 0usize,
                "no held peer connection to check after a network change"
            );
        } else {
            info!(
                target: VALIDATION_LOG_TARGET,
                event = "held_connection_check",
                context,
                held = check.held,
                skipped_recent_traffic = check.skipped_recent_traffic,
                answered = check.answered,
                reset = check.reset,
                reset_suppressed = check.reset_suppressed,
                "checked held peer connections after a network change"
            );
        }
        check
    }

    async fn endpoint_health_recovered(&self, endpoint: CurrentEndpoint, context: &str) -> bool {
        if tokio::time::timeout(ENDPOINT_HEALTH_TIMEOUT, endpoint.endpoint.online())
            .await
            .is_ok()
        {
            info!(
                target: VALIDATION_LOG_TARGET,
                event = "endpoint_health",
                context,
                generation = endpoint.generation,
                online = true,
                peer_probe_attempted = false,
                peer_reachable = false,
                recovered = true,
                "endpoint online; peer echo probe skipped"
            );
            eprintln!(
                "fabric: iroh endpoint generation {} is online during {context}",
                endpoint.generation,
            );
            return true;
        }

        if self.endpoint_handle().generation != endpoint.generation {
            debug!(
                target: VALIDATION_LOG_TARGET,
                event = "endpoint_health",
                context,
                generation = endpoint.generation,
                stale_generation = true,
                peer_probe_attempted = false,
                "endpoint generation changed while health check was running"
            );
            return true;
        }

        let peer_reachable = tokio::time::timeout(
            ENDPOINT_HEALTH_TIMEOUT,
            self.any_peer_reachable_on_endpoint(endpoint.clone(), context),
        )
        .await
        .unwrap_or(false);
        info!(
            target: VALIDATION_LOG_TARGET,
            event = "endpoint_health",
            context,
            generation = endpoint.generation,
            online = false,
            peer_probe_attempted = true,
            peer_reachable,
            recovered = peer_reachable,
            "endpoint health checked trusted peer echo"
        );
        peer_reachable
    }

    async fn any_peer_reachable_on_endpoint(
        &self,
        endpoint: CurrentEndpoint,
        context: &str,
    ) -> bool {
        let peers = self.dialable_peers().await;
        for peer in peers {
            let addr = peer
                .addr
                .clone()
                .unwrap_or_else(|| EndpointAddr::new(peer.id));
            let label = peer.name.clone().unwrap_or_else(|| peer.id.to_string());
            let result = tokio::time::timeout(
                REACHABILITY_TIMEOUT,
                self.ping_addr_on_endpoint(endpoint.clone(), &label, addr),
            )
            .await;
            if matches!(result, Ok(Ok(_))) {
                eprintln!("fabric: peer {label:?} reachable during {context}");
                return true;
            }
        }
        false
    }

    async fn log_endpoint_snapshot(&self) {
        let endpoint = self.endpoint_handle();
        let peers = self.peer_book.read().await.peers().to_vec();
        let network_state = netwatch::interfaces::State::new().await;
        let interfaces = interface_snapshot(&network_state);
        let mut relay_watcher = endpoint.endpoint.home_relay_status();
        let relays = relay_watcher.get();
        let home_relays = relays.len();
        let home_relays_connected = relays.iter().filter(|relay| relay.is_connected()).count();
        let home_relays_with_error = relays
            .iter()
            .filter(|relay| !relay.is_connected() && relay.last_error().is_some())
            .count();

        let mut remote_infos = 0usize;
        let mut remote_addrs_total = 0usize;
        let mut remote_addrs_active = 0usize;
        let mut remote_addrs_inactive = 0usize;
        let mut remote_addrs_ip = 0usize;
        let mut remote_addrs_relay = 0usize;

        for peer in &peers {
            let Some(info) = endpoint.endpoint.remote_info(peer.id).await else {
                continue;
            };
            remote_infos += 1;
            for addr in info.addrs() {
                remote_addrs_total += 1;
                match addr.usage() {
                    TransportAddrUsage::Active => remote_addrs_active += 1,
                    _ => remote_addrs_inactive += 1,
                }
                remote_addrs_ip += usize::from(addr.addr().is_ip());
                remote_addrs_relay += usize::from(addr.addr().is_relay());
            }
        }

        let rss_bytes = current_rss_bytes();
        let server_sessions = self.tunnel_sessions.stats().await;
        let active_incoming_handlers = self.active_incoming_handlers();
        let active_dial_handlers = self.active_dial_handlers();
        info!(
            target: VALIDATION_LOG_TARGET,
            event = "endpoint_snapshot",
            generation = endpoint.generation,
            rss_known = rss_bytes.is_some(),
            rss_bytes = rss_bytes.unwrap_or(0),
            peer_count = peers.len(),
            remote_infos,
            remote_addrs_total,
            remote_addrs_active,
            remote_addrs_inactive,
            remote_addrs_ip,
            remote_addrs_relay,
            home_relays,
            home_relays_connected,
            home_relays_with_error,
            netwatch_interface_count = interfaces.interface_count,
            netwatch_up_interface_count = interfaces.up_interface_count,
            netwatch_default_route_interface = %interfaces.default_route_interface,
            netwatch_regular_addr_count = interfaces.netwatch_regular_addr_count,
            netwatch_loopback_addr_count = interfaces.netwatch_loopback_addr_count,
            netwatch_up_interfaces = %interfaces.up_interfaces,
            netwatch_regular_addrs = %interfaces.netwatch_regular_addrs,
            tunnel_server_sessions_total = server_sessions.total_sessions,
            tunnel_server_sessions_active = server_sessions.active_sessions,
            tunnel_server_sessions_detached = server_sessions.detached_sessions,
            tunnel_server_sessions_complete = server_sessions.complete_sessions,
            tunnel_server_sessions_done = server_sessions.done_sessions,
            tunnel_server_active_attaches = server_sessions.active_attaches,
            tunnel_server_buffered_bytes = server_sessions.buffered_bytes,
            tunnel_server_buffered_chunks = server_sessions.buffered_chunks,
            tunnel_server_sessions_with_buffered_data = server_sessions.sessions_with_buffered_data,
            tunnel_server_sessions_with_cleanup = server_sessions.sessions_with_cleanup,
            tunnel_server_sessions_with_reconnect_error = server_sessions.sessions_with_reconnect_error,
            tunnel_server_sessions_with_pending_remote_close = server_sessions.sessions_with_pending_remote_close,
            tunnel_server_reconnect_attempts_total = server_sessions.reconnect_attempts_total,
            active_incoming_handlers,
            active_dial_handlers,
            "endpoint diagnostic snapshot"
        );
    }

    async fn recycle_endpoint_if_generation(
        &self,
        expected_generation: u64,
        reason: &str,
    ) -> Result<EndpointRecycleOutcome> {
        let _guard = self.endpoint_recycle.lock().await;

        // Never tear the transport out from under a user. Recycling drops every
        // attached shell and tunnel session, and a session that dies mid-command
        // is a worse outcome than whatever condition prompted the recycle. A
        // caller that genuinely preserves sessions uses the _preserving variant.
        let sessions = self.tunnel_sessions.stats().await;
        let outbound_attaches = self.client_attaches.attached();
        if let Some(attached) = recycle_blocked_by_sessions(&sessions, outbound_attaches) {
            warn!(
                target: VALIDATION_LOG_TARGET,
                event = "endpoint_recycle_skipped_sessions_attached",
                generation = self.endpoint_handle().generation,
                reason,
                active_sessions = sessions.active_sessions,
                active_attaches = sessions.active_attaches,
                outbound_attaches,
                "endpoint recycle skipped to preserve live sessions"
            );
            eprintln!(
                "fabric: not recycling endpoint ({reason}): {attached} live session(s) attached; leaving the transport up",
            );
            return Ok(EndpointRecycleOutcome::SessionsAttached {
                active_sessions: attached,
            });
        }

        let old = self.endpoint_handle();
        if old.generation != expected_generation {
            debug!(
                target: VALIDATION_LOG_TARGET,
                event = "endpoint_recycle_skip",
                expected_generation,
                actual_generation = old.generation,
                reason,
                "endpoint recycle skipped because generation changed"
            );
            return Ok(EndpointRecycleOutcome::StaleGeneration);
        }

        if let Some(last_recycle) = *self.last_endpoint_recycle.lock().await {
            let since = last_recycle.elapsed();
            if since < ENDPOINT_RECYCLE_MIN_INTERVAL {
                let retry_after = ENDPOINT_RECYCLE_MIN_INTERVAL.saturating_sub(since);
                warn!(
                    target: VALIDATION_LOG_TARGET,
                    event = "endpoint_recycle_rate_limited",
                    generation = old.generation,
                    reason,
                    since_ms = since.as_millis() as u64,
                    min_interval_ms = ENDPOINT_RECYCLE_MIN_INTERVAL.as_millis() as u64,
                    retry_after_ms = retry_after.as_millis() as u64,
                    "endpoint recycle suppressed by rate limit"
                );
                return Ok(EndpointRecycleOutcome::RateLimited { retry_after });
            }
        }

        let started = Instant::now();
        let rss_before_bytes = current_rss_bytes();
        let exposures = self.exposures.read().await;
        let new_endpoint = build_daemon_endpoint(
            &self.home,
            self.peer_book.clone(),
            &self.services,
            &exposures,
            self.audit.clone(),
            self.runtime_peers
                .as_ref()
                .map(|_| self.pairing_gate.clone()),
        )
        .await?;
        drop(exposures);

        if new_endpoint.id() != old.endpoint.id() {
            bail!(
                "rebuilt endpoint id {} did not match previous id {}",
                new_endpoint.id(),
                old.endpoint.id()
            );
        }

        let new_generation = next_endpoint_generation(&self.home, old.generation)?;
        self.endpoint_tx.send_replace(CurrentEndpoint {
            generation: new_generation,
            endpoint: new_endpoint,
        });
        *self.last_endpoint_recycle.lock().await = Some(Instant::now());
        self.drop_tunnel_connections();
        close_endpoint_bounded(&old.endpoint, "endpoint recycle").await;
        let rss_after_close_bytes = current_rss_bytes();
        let trim_started = Instant::now();
        let allocator_trim = trim_process_allocator();
        let trim_duration = trim_started.elapsed();
        let rss_after_trim_bytes = current_rss_bytes();
        let duration = started.elapsed();
        info!(
            target: VALIDATION_LOG_TARGET,
            event = "endpoint_recycle",
            reason,
            old_generation = old.generation,
            new_generation,
            duration_ms = duration.as_millis() as u64,
            rss_before_known = rss_before_bytes.is_some(),
            rss_before_bytes = rss_before_bytes.unwrap_or(0),
            rss_after_close_known = rss_after_close_bytes.is_some(),
            rss_after_close_bytes = rss_after_close_bytes.unwrap_or(0),
            allocator_trim_attempted = allocator_trim.attempted,
            allocator_trim_succeeded = allocator_trim.succeeded,
            allocator_trim_duration_ms = trim_duration.as_millis() as u64,
            rss_after_trim_known = rss_after_trim_bytes.is_some(),
            rss_after_trim_bytes = rss_after_trim_bytes.unwrap_or(0),
            rss_after_known = rss_after_trim_bytes.is_some(),
            rss_after_bytes = rss_after_trim_bytes.unwrap_or(0),
            "recycled iroh endpoint"
        );
        eprintln!(
            "fabric: recycled iroh endpoint generation {} -> {} ({reason})",
            old.generation, new_generation
        );
        Ok(EndpointRecycleOutcome::Recycled)
    }

    pub(crate) async fn force_endpoint_recycle(&self, reason: &str) -> Result<()> {
        let generation = self.endpoint_handle().generation;
        self.recycle_endpoint_if_generation(generation, reason)
            .await?;
        Ok(())
    }

    fn set_tunnel_blocked(&self, blocked: bool) {
        self.tunnel_blocked.store(blocked, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone)]
pub struct PingOutcome {
    pub peer: String,
    pub bytes: usize,
    pub round_trip: Duration,
    pub transport: Option<String>,
}

/// Reserve one byte for sockaddr_un's terminating NUL on every supported OS.
fn validate_dial_socket_path(home: &FabricHome, path: &std::path::Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let max = address.sun_path.len() - 1;
    let path_len = path.as_os_str().as_bytes().len();
    if path_len > max {
        let suffix_len = path_len.saturating_sub(home.root().as_os_str().as_bytes().len());
        let max_home = max.saturating_sub(suffix_len);
        return Err(FabricError::new(ErrorCode::InvalidArgument, format!(
            "dial socket path is {path_len} bytes; maximum is {max} bytes: {}; use a --home path of at most {max_home} bytes",
            path.display()
        )).into());
    }
    Ok(())
}

pub struct FabricNode {
    state: Arc<DaemonState>,
    task: JoinHandle<Result<()>>,
}

impl FabricNode {
    pub async fn start(home: FabricHome) -> Result<Self> {
        Self::start_with_options(home, false).await
    }

    pub async fn start_with_options(home: FabricHome, allow_shell: bool) -> Result<Self> {
        Self::start_with_daemon_options(home, DaemonOptions::new(allow_shell)).await
    }

    pub async fn start_with_daemon_options(
        home: FabricHome,
        options: DaemonOptions,
    ) -> Result<Self> {
        let services = services::builtin(&home);
        Self::start_with_services(home, options, services).await
    }

    /// Start a daemon that serves `services` above its base network, in place of
    /// the built-in set.
    pub async fn start_with_services(
        home: FabricHome,
        options: DaemonOptions,
        services: Services,
    ) -> Result<Self> {
        Self::start_with_audit(home, options, services, None).await
    }

    async fn start_with_audit(
        home: FabricHome,
        options: DaemonOptions,
        services: Services,
        audit: Option<crate::audit::Audit>,
    ) -> Result<Self> {
        let cancel = CancellationToken::new();
        let state = DaemonState::new_with_audit(home, cancel, options, services, audit).await?;

        spawn_outgoing_mux_accepts(&state).await?;
        for dial in FabricConfig::load(&state.home)?.dials() {
            // A revoked peer's declaration remains inert, never re-grants trust.
            if state.peer_book.read().await.resolve(&dial.peer).is_err() {
                continue;
            }
            let result = if let Some(bind) = &dial.tcp {
                state
                    .dial_tcp_with_options(&dial.peer, &dial.protocol, bind.clone(), dial.options)
                    .await
                    .map(|_| ())
            } else {
                state
                    .dial_with_options(&dial.peer, &dial.protocol, dial.options)
                    .await
                    .map(|_| ())
            };
            if let Err(error) = result {
                let code = crate::error::code_of(&error);
                warn!(peer = %dial.peer, protocol = %dial.protocol, %error,
                    "saved dial could not be restored; skipping listener");
                state
                    .dial_restore_failures
                    .lock()
                    .await
                    .push(DialRestoreFailure {
                        peer: dial.peer.clone(),
                        protocol: dial.protocol.clone(),
                        tcp: dial.tcp.clone(),
                        code: code.as_str().into(),
                        class: code.class().as_str().into(),
                        error: format!("{error:#}"),
                    });
            }
        }

        let task = tokio::spawn(serve(state.clone()));
        Ok(Self { state, task })
    }

    pub fn state(&self) -> Arc<DaemonState> {
        self.state.clone()
    }

    pub fn id(&self) -> EndpointId {
        self.state.id()
    }

    pub fn addr(&self) -> EndpointAddr {
        self.state.addr()
    }

    pub async fn expose(&self, protocol: &str, socket: PathBuf) -> Result<()> {
        self.state.expose(protocol, socket).await
    }

    pub async fn expose_ephemeral(&self, protocol: &str, socket: PathBuf) -> Result<()> {
        self.state.expose_ephemeral(protocol, socket).await
    }

    pub async fn expose_tcp(&self, protocol: &str, addr: String) -> Result<()> {
        self.state.expose_tcp(protocol, addr).await
    }

    pub async fn expose_tcp_ephemeral(&self, protocol: &str, addr: String) -> Result<()> {
        self.state.expose_tcp_ephemeral(protocol, addr).await
    }

    pub async fn expose_exec(&self, protocol: &str, argv: Vec<String>) -> Result<()> {
        self.state
            .expose_exec(protocol, argv, DEFAULT_EXEC_MAX_CHILDREN)
            .await
    }

    pub async fn expose_exec_with_limit(
        &self,
        protocol: &str,
        argv: Vec<String>,
        max_children: usize,
    ) -> Result<()> {
        self.state.expose_exec(protocol, argv, max_children).await
    }

    pub async fn expose_exec_ephemeral(
        &self,
        protocol: &str,
        argv: Vec<String>,
        max_children: usize,
    ) -> Result<()> {
        self.state
            .expose_exec_ephemeral(protocol, argv, max_children)
            .await
    }

    pub async fn unexpose(&self, protocol: &str) -> Result<()> {
        self.state.unexpose(protocol).await
    }

    pub async fn dial(&self, peer: &str, protocol: &str) -> Result<PathBuf> {
        self.state.dial(peer, protocol).await
    }

    pub async fn dial_tcp(&self, peer: &str, protocol: &str, bind: String) -> Result<String> {
        self.state.dial_tcp(peer, protocol, bind).await
    }

    pub async fn ping(&self, peer: &str) -> Result<PingOutcome> {
        self.state.ping(peer).await
    }

    pub async fn shutdown(self) -> Result<()> {
        self.state.cancel.cancel();
        self.task.await?
    }

    pub async fn wait(self) -> Result<()> {
        self.task.await?
    }
}

async fn spawn_outgoing_mux_accepts(state: &Arc<DaemonState>) -> Result<()> {
    let mut receiver = state
        .opened_mux_connections
        .lock()
        .await
        .take()
        .context("outgoing mux accept loop already started")?;
    let state = state.clone();
    tokio::spawn(async move {
        loop {
            let connection = tokio::select! {
                _ = state.cancel.cancelled() => return,
                connection = receiver.recv() => connection,
            };
            let Some(connection) = connection else {
                return;
            };
            let state = state.clone();
            tokio::spawn(async move {
                if let Err(error) = handle_mux_connection(connection, state, false).await {
                    debug!(%error, "outgoing mux accept loop failed");
                }
            });
        }
    });
    Ok(())
}

pub async fn run_daemon(home: FabricHome, allow_shell: bool) -> Result<()> {
    run_daemon_with_options(home, DaemonOptions::new(allow_shell)).await
}

pub async fn run_daemon_with_options(home: FabricHome, options: DaemonOptions) -> Result<()> {
    let _lease = DaemonLease::acquire(&home)?;
    let logging_home = home.clone();
    let _stderr = tokio::task::spawn_blocking(move || {
        init_daemon_tracing(&logging_home)?;
        Ok::<_, anyhow::Error>(fabric_config::log::init_daemon_stderr()?)
    })
    .await??;
    // For the life of the daemon: if its runtime ever stops running, say why and
    // end the process so the service manager starts a fresh one.
    let _stall = crate::stall::Watchdog::start(crate::stall::StallConfig::from_env());
    let result = match FabricNode::start_with_daemon_options(home, options).await {
        Ok(node) => node.wait().await,
        Err(error) => Err(error),
    };
    let validation = async {
        if let Some(writer) = VALIDATION_WRITER.get() {
            let _ = writer.drain(Duration::from_millis(500)).await;
        }
    };
    let _ = tokio::join!(
        validation,
        fabric_config::log::drain_daemon_stderr(Duration::from_millis(500))
    );
    result
}

pub struct DaemonLease {
    _file: Arc<std::fs::File>,
}

pub fn daemon_lock_available(home: &FabricHome) -> Result<bool> {
    Ok(try_daemon_lease(home)?.is_some())
}

/// Retain the returned file to exclude daemon startup until the identity swap.
pub fn try_daemon_lease(home: &FabricHome) -> Result<Option<std::fs::File>> {
    let path = home.root().join("run/daemon.lock");
    home.prepare()?;
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(path)?;
    #[cfg(unix)]
    {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return Ok(None);
        }
    }
    Ok(Some(file))
}

pub fn restart_down_decision(status_ok: bool, lease_available: bool) -> bool {
    !status_ok && lease_available
}

impl DaemonLease {
    pub fn acquire(home: &FabricHome) -> Result<Self> {
        home.prepare()?;
        let path = home.root().join("run/daemon.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(path)?;
        #[cfg(unix)]
        {
            // "Already held" can be TRANSIENTLY WRONG, so it is retried briefly
            // before being believed.
            //
            // A flock belongs to the open file description, and a forked child
            // shares its parent's descriptions until it execs. fabric spawns
            // subprocesses constantly — exec, shell, `security`, `systemctl` —
            // so a lease released a moment ago can still be pinned by a child
            // that has forked and not yet reached exec. The descriptor is
            // CLOEXEC, so the window is microseconds, and it closes on its own.
            //
            // Found as a test that failed three runs in five once something else
            // in the same binary started spawning subprocesses. The same race
            // reaches `fabric restart`, where it would read as "another daemon
            // is running" when none is.
            //
            // The retry is deliberately short, and the number is bounded from
            // BOTH sides rather than picked.
            //
            // Below: the window it rides out is a fork waiting to exec, which is
            // microseconds, so 200 ms is a thousandfold margin.
            //
            // Above: a REFUSAL has to stay prompt. A second daemon told the
            // lease is taken should say so and exit, and somebody waiting on
            // that answer should not sit through a long pause.
            // `second_daemon_for_same_home_is_refused_by_lease` allows 500 ms
            // for the whole refusal, and a first attempt at 500 ms here failed
            // it — the daemon was still retrying when the test looked. That test
            // is right: a refusal is an answer, and an answer should arrive.
            const LEASE_RETRY_FOR: Duration = Duration::from_millis(200);
            let deadline = Instant::now() + LEASE_RETRY_FOR;
            loop {
                let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                if rc == 0 {
                    break;
                }
                if Instant::now() >= deadline {
                    bail!("fabric daemon lease is already held");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        let file = Arc::new(file);
        // A child awaiting its durable ownership commit has not reached exec
        // yet. Close the lease before that wait, as well as at ordinary exec.
        fabric_service_api::child_spawn::protect_from_children(file.clone());
        Ok(Self { _file: file })
    }
}

pub async fn send_control(home: &FabricHome, request: ControlRequest) -> Result<ControlResponse> {
    let mut stream = fabric_config::daemon_control::connect(home).await?;
    let mut raw = serde_json::to_vec(&request)?;
    raw.push(b'\n');
    stream.write_all(&raw).await?;

    let mut response = Vec::new();
    stream.read_to_end(&mut response).await?;
    let response: ControlResponse = serde_json::from_slice(&response)?;
    if let ControlResponse::Error { message, fields } = response {
        return Err(fields.into_error(message));
    }
    Ok(response)
}

async fn serve(state: Arc<DaemonState>) -> Result<()> {
    let control_path = state.home.control_socket_path();
    if control_path.exists() {
        fs::remove_file(&control_path)
            .with_context(|| format!("failed to remove stale {}", control_path.display()))?;
    }
    let control_listener = UnixListener::bind(&control_path)
        .with_context(|| format!("failed to bind {}", control_path.display()))?;
    let sync_ipc_path = state.home.sync_ipc_socket_path();
    if sync_ipc_path.exists() {
        fs::remove_file(&sync_ipc_path)
            .with_context(|| format!("failed to remove stale {}", sync_ipc_path.display()))?;
    }
    let sync_ipc_listener = IpcListener::bind(&sync_ipc_path)?;
    // All fallible construction and listener binding precedes this serving-mode
    // commit. A failed launch must not select stale runtime grants on recovery.
    crate::identity::finish_startup_snapshot(&state.home)?;
    crate::identity::record_runtime_mode(&state.home, state.runtime_peers.is_some())?;
    // Cancellation stops future sweeps but never drops an in-flight durable commit.
    // The existing policy drain owns its shutdown barrier.
    let _pairing_expiry = tokio::spawn(pairing::expire_loop(state.clone()));
    let _admission_joins = tokio::spawn(trust_admission::join_loop(state.clone()));
    let edge_config = FabricConfig::load(&state.home)?.edge().clone();
    let _edge = match edge::bind(&edge_config).await {
        Ok(Some(listener)) => Some(tokio::spawn(edge::serve(
            listener,
            edge_config,
            state.clone(),
        ))),
        Ok(None) => None,
        Err(error) => {
            // A busy port or a bad route must not keep the mesh down.
            warn!(%error, "fabric edge is not running");
            None
        }
    };
    let _runtime_peer_expiry =
        tokio::spawn(runtime_control::runtime_peer_expiry_loop(state.clone()));
    let _retired_keys = tokio::spawn(crate::identity::retired_key_cleanup(
        state.home.clone(),
        state.cancel.clone(),
    ));

    let result = tokio::select! {
        result = run_control_socket(control_listener, state.clone()) => result,
        result = run_sync_ipc_socket(sync_ipc_listener, state.clone()) => result,
        result = run_iroh_accept_loop(state.clone()) => result,
        result = run_network_rehome_loop(state.clone()) => result,
        result = run_endpoint_presence_loop(state.clone()) => result,
        result = run_endpoint_health_poll_loop(state.clone()) => result,
        result = run_endpoint_rss_observe_loop(state.clone()) => result,
        result = run_peer_health_loop(state.clone()) => result,
        result = run_endpoint_snapshot_loop(state.clone()) => result,
        _ = state.cancel.cancelled() => Ok(())
    };

    state.cancel.cancel();
    let drain_result = state.drain_policy_commits().await;
    if let Err(error) = &drain_result {
        warn!(error = %error, "policy/config drain failed during shutdown; continuing endpoint and child cleanup");
    }
    close_endpoint_bounded(&state.current_endpoint(), "daemon shutdown").await;
    stop_exec_children(&state).await;
    let _ = fs::remove_file(control_path);
    let _ = fs::remove_file(sync_ipc_path);
    let dial_sockets: Vec<DialSocket> = state
        .dial_sockets
        .lock()
        .await
        .drain()
        .map(|(_, socket)| socket)
        .collect();
    for socket in dial_sockets {
        socket.stop().await;
    }
    let tasks = std::mem::take(&mut *state.one_shot_dials.lock().await);
    for mut task in tasks {
        if tokio::time::timeout(DIAL_LISTENER_STOP_TIMEOUT, &mut task)
            .await
            .is_err()
        {
            task.abort();
            let _ = task.await;
        }
    }
    // Preserve the latest counters when possible, without making a stalled
    // filesystem hold the lease or the async runtime indefinitely.
    let _ = tokio::join!(
        state.telemetry.flush(Duration::from_secs(1)),
        state.audit.drain(Duration::from_secs(1)),
    );
    result.and(drain_result)
}

/// How long a stopping daemon waits for the exec children it killed to be gone.
const EXEC_CHILD_STOP_WAIT: Duration = Duration::from_secs(2);

/// End every session and wait, briefly, for the exec children bound to them.
/// A child that outlives its daemon can hold a pipe locked (a terminal service
/// idle in `splice(2)` does), and a daemon thread blocked reading that pipe
/// cannot be killed until the child lets go, which would hang the exit.
async fn stop_exec_children(state: &Arc<DaemonState>) {
    state.tunnel_sessions.close_all().await;
    let limits: Vec<Arc<tunnel::ExecLimit>> = state
        .exposures
        .read()
        .await
        .values()
        .filter_map(|exposure| match exposure {
            Exposure::Exec { limit, .. } => Some(limit.clone()),
            _ => None,
        })
        .collect();
    let deadline = tokio::time::Instant::now() + EXEC_CHILD_STOP_WAIT;
    while limits.iter().any(|limit| limit.active_children() > 0)
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_for_close<F>(close: F, bound: Duration) -> bool
where
    F: std::future::Future<Output = ()>,
{
    tokio::time::timeout(bound, close).await.is_ok()
}

/// Hand iroh a network-change notice, and carry on without it if it does not
/// come back within `bound`.
async fn notify_network_change<F>(notice: F, bound: Duration, generation: u64, reason: &str)
where
    F: std::future::Future<Output = ()>,
{
    if !wait_for_close(notice, bound).await {
        warn!(
            target: VALIDATION_LOG_TARGET,
            event = "network_change_notify_timeout",
            generation,
            reason,
            timeout_ms = bound.as_millis() as u64,
            "iroh did not take the network-change notice in time"
        );
        eprintln!(
            "fabric: iroh took longer than {bound:?} to take a network change ({reason}); \
             continuing without it"
        );
    }
}

async fn close_endpoint_bounded(endpoint: &Endpoint, context: &str) {
    if !wait_for_close(endpoint.close(), ENDPOINT_CLOSE_TIMEOUT).await {
        warn!(
            target: VALIDATION_LOG_TARGET,
            event = "endpoint_close_timeout",
            context,
            timeout_ms = ENDPOINT_CLOSE_TIMEOUT.as_millis() as u64,
            "endpoint close exceeded its deadline"
        );
        eprintln!(
            "fabric: endpoint close exceeded {:?} during {context}; continuing shutdown",
            ENDPOINT_CLOSE_TIMEOUT
        );
    }
}

/// Relay recovery also detects an uplink/captive portal return when the OS
/// route and interface addresses never changed. Address updates cover NAT
/// rebinding and newly advertised direct paths.
async fn run_endpoint_presence_loop(state: Arc<DaemonState>) -> Result<()> {
    let mut endpoint_rx = state.endpoint_rx();
    loop {
        let endpoint = endpoint_rx.borrow().clone();
        let mut addresses = endpoint.endpoint.watch_addr();
        let mut relays = endpoint.endpoint.home_relay_status();
        let mut previous_addr = addresses.get();
        let mut relay_online = relays.get().iter().any(|status| status.is_connected());
        loop {
            let announce = tokio::select! {
                _ = state.cancel.cancelled() => return Ok(()),
                changed = endpoint_rx.changed() => { if changed.is_err() { return Ok(()); } break; },
                changed = addresses.updated() => {
                    let Ok(addr) = changed else { break; };
                    let different = addr != previous_addr;
                    previous_addr = addr;
                    different
                },
                changed = relays.updated() => {
                    let Ok(statuses) = changed else { break; };
                    let online = statuses.iter().any(|status| status.is_connected());
                    let returned = online && !relay_online;
                    relay_online = online;
                    returned
                },
            };
            if announce && state.network_usable.load(Ordering::SeqCst) {
                state.peer_connections.presence.retry_now();
                state.announce_to_peers().await;
            }
        }
    }
}

async fn run_network_rehome_loop(state: Arc<DaemonState>) -> Result<()> {
    let monitor = match netwatch::netmon::Monitor::new().await {
        Ok(monitor) => monitor,
        Err(error) => {
            eprintln!("fabric: network monitor unavailable; roaming rehome disabled: {error:#}");
            state.cancel.cancelled().await;
            return Ok(());
        }
    };
    run_rehome_updates(state, monitor.interface_state()).await
}

/// The source of interface-change updates.
///
/// Abstracted for one reason: so the loop below can be driven by a fake that
/// ends the stream on demand and the "monitor stopped" branch can be tested
/// without waiting for a real OS network monitor to die. Production is the
/// netwatch watcher.
trait InterfaceUpdates: Send {
    fn next_update(
        &mut self,
    ) -> impl std::future::Future<Output = Result<netwatch::interfaces::State>> + Send;
}

impl InterfaceUpdates for n0_watcher::Direct<netwatch::interfaces::State> {
    async fn next_update(&mut self) -> Result<netwatch::interfaces::State> {
        use n0_watcher::Watcher as _;
        self.updated()
            .await
            .map_err(|_| anyhow::anyhow!("network monitor watcher disconnected"))
    }
}

/// Drive roaming rehome from an interface-update stream until the daemon is
/// cancelled. Split from `run_network_rehome_loop` so the monitor-stopped path
/// is testable with an injected stream.
async fn run_rehome_updates(
    state: Arc<DaemonState>,
    mut interfaces: impl InterfaceUpdates,
) -> Result<()> {
    let mut debouncer = NetworkChangeDebouncer::new(NETWORK_CHANGE_DEBOUNCE);
    let mut previous_network = None;

    loop {
        let due_at = debouncer.due_at();
        tokio::select! {
            _ = state.cancel.cancelled() => break,
            _ = async {
                if let Some(due_at) = due_at {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(due_at)).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                if let Some(event) = debouncer.take_due(Instant::now()) {
                    info!(
                        target: VALIDATION_LOG_TARGET,
                        event = "netmon_debounce_fire",
                        coalesced_events = event.coalesced_events,
                        network_usable = event.network_usable,
                        reason = %event.reason,
                        debounce_ms = NETWORK_CHANGE_DEBOUNCE.as_millis() as u64,
                        "network-change debounce window elapsed"
                    );
                    state
                        .rehome_after_network_change(&event.reason, event.network_usable)
                        .await;
                }
            }
            update = interfaces.next_update() => {
                let Ok(network_state) = update else {
                    eprintln!("fabric: network monitor stopped; roaming rehome disabled");
                    // PARK, do not exit. Returning Ok here would end serve()'s
                    // select! and shut the daemon down with exit code 0, which
                    // no supervisor restarts: the launchd plist sets
                    // KeepAlive.SuccessfulExit=false and the systemd unit sets
                    // Restart=on-failure. So the daemon would stay down until a
                    // person noticed, and the one log line would say roaming was
                    // disabled, not that the daemon exited. The daemon keeps
                    // serving shell, exec and sync; only roaming rehome is lost.
                    // Finding 9 of the 2026-08-29 review. This matches the
                    // monitor-unavailable-at-startup branch above, which already
                    // parks rather than returning.
                    state.cancel.cancelled().await;
                    break;
                };
                if previous_network.as_ref() == Some(&network_state) { continue; }
                previous_network = Some(network_state.clone());
                let network_usable = network_state.default_route_interface.is_some()
                    && (network_state.have_v4 || network_state.have_v6);
                state.network_usable.store(network_usable, Ordering::SeqCst);
                let reason = format!(
                    "default_route={:?} have_v4={} have_v6={} unsuspend={}",
                    network_state.default_route_interface,
                    network_state.have_v4,
                    network_state.have_v6,
                    network_state.last_unsuspend.is_some()
                );
                let interfaces = interface_snapshot(&network_state);
                info!(
                    target: VALIDATION_LOG_TARGET,
                    event = "netmon_raw",
                    network_usable,
                    reason = %reason,
                    netwatch_interface_count = interfaces.interface_count,
                    netwatch_up_interface_count = interfaces.up_interface_count,
                    netwatch_default_route_interface = %interfaces.default_route_interface,
                    netwatch_regular_addr_count = interfaces.netwatch_regular_addr_count,
                    netwatch_loopback_addr_count = interfaces.netwatch_loopback_addr_count,
                    netwatch_up_interfaces = %interfaces.up_interfaces,
                    netwatch_regular_addrs = %interfaces.netwatch_regular_addrs,
                    "raw network monitor update"
                );
                debouncer.record(reason.clone(), network_usable, Instant::now());
                info!(
                    target: VALIDATION_LOG_TARGET,
                    event = "netmon_debounce_pending",
                    coalesced_events = debouncer.pending_count(),
                    network_usable,
                    reason = %reason,
                    debounce_ms = NETWORK_CHANGE_DEBOUNCE.as_millis() as u64,
                    "network-change update queued for debounce"
                );
            }
        }
    }

    Ok(())
}

async fn run_endpoint_snapshot_loop(state: Arc<DaemonState>) -> Result<()> {
    if !tracing::dispatcher::has_been_set() {
        state.cancel.cancelled().await;
        return Ok(());
    }

    let mut interval = tokio::time::interval(ENDPOINT_DIAGNOSTIC_SNAPSHOT_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;

    loop {
        tokio::select! {
            _ = state.cancel.cancelled() => break,
            _ = interval.tick() => state.log_endpoint_snapshot().await,
        }
    }

    Ok(())
}

async fn run_endpoint_health_poll_loop(state: Arc<DaemonState>) -> Result<()> {
    let mut interval = tokio::time::interval(ENDPOINT_HEALTH_POLL_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;
    loop {
        tokio::select! {
            _ = state.cancel.cancelled() => break,
            _ = interval.tick() => {
                if !state.network_usable.load(Ordering::SeqCst) {
                    continue;
                }

                let endpoint = state.endpoint_handle();
                // No relay and no answering peer is an offline uplink, not
                // evidence that the endpoint is broken. Iroh retries its
                // paths; the address/relay watcher announces their return.
                if !state.endpoint_health_recovered(endpoint.clone(), "periodic health poll").await {
                    debug!(target: VALIDATION_LOG_TARGET,
                        event = "endpoint_offline", generation = endpoint.generation,
                        "waiting for an uplink or peer to return");
                }
            }
        }
    }

    Ok(())
}

/// Actively probe each trusted peer's liveness on an interval and, when a peer
/// stops answering (e.g. it roamed to a new network) with no local network change
/// to trigger the netmon rehome path, drive recovery for it. This closes the gap
/// where a roamed peer stayed unreachable both ways until a manual daemon restart.
/// It also emits per-probe latency + transport (direct/relay) telemetry.
///
/// `FABRIC_PEER_HEALTH_SECS` overrides the probe interval; `0` disables the loop.
async fn run_peer_health_loop(state: Arc<DaemonState>) -> Result<()> {
    state.announce_to_peers().await;
    let probe_interval = match std::env::var("FABRIC_PEER_HEALTH_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
    {
        Some(0) => {
            info!(
                target: VALIDATION_LOG_TARGET,
                event = "peer_health_disabled",
                "peer liveness probe disabled via FABRIC_PEER_HEALTH_SECS=0"
            );
            state.cancel.cancelled().await;
            return Ok(());
        }
        Some(secs) => Duration::from_secs(secs),
        None => PEER_HEALTH_PROBE_INTERVAL,
    };
    run_peer_health_loop_with(
        state,
        probe_interval,
        PEER_HEALTH_FAILURES_BEFORE_RECOVER,
        PEER_HEALTH_RECOVER_INITIAL_BACKOFF,
        PEER_HEALTH_RECOVER_MAX_BACKOFF,
    )
    .await
}

async fn run_peer_health_loop_with(
    state: Arc<DaemonState>,
    probe_interval: Duration,
    failures_before_recover: usize,
    initial_backoff: Duration,
    max_backoff: Duration,
) -> Result<()> {
    let mut interval = tokio::time::interval(probe_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;
    let mut tracker = PeerHealthTracker::new(failures_before_recover, initial_backoff, max_backoff);
    let mut path_quality = pathwatch::PathQualityTracker::new(
        PATH_QUALITY_ABSOLUTE_FLOOR,
        PATH_QUALITY_BASELINE_MULTIPLIER,
        PATH_QUALITY_CONSECUTIVE_SAMPLES,
        PATH_QUALITY_WARMUP_SAMPLES,
        PATH_QUALITY_REDIAL_COOLDOWN,
    );
    let mut selected_paths = HashMap::<EndpointId, Option<String>>::new();
    let mut roaming_away = HashSet::<EndpointId>::new();

    loop {
        tokio::select! {
            _ = state.cancel.cancelled() => break,
            _ = interval.tick() => {
                // A local network outage is not the peer's fault — the netmon rehome
                // and endpoint health poll own that case. Skip so we don't false-trigger
                // peer recovery for every peer whenever our own uplink blips.
                if !state.network_usable.load(Ordering::SeqCst) {
                    continue;
                }
                let peers = state.dialable_peers().await;
                // Probe the whole round before recovery, so every status sample
                // describes the same interval.
                let mut round = Vec::with_capacity(peers.len());
                for peer in peers {
                    let peer_id = peer.id;
                    if !state.peer_connections.presence.probe_due(peer_id) { continue; }
                    let label = peer.name.clone().unwrap_or_else(|| peer_id.to_string());
                    if state
                        .peer_connections
                        .recently_active(peer_id, probe_interval)
                        .await
                    {
                        match peer_probe_log_action(
                            &mut roaming_away,
                            peer_id,
                            true,
                            true,
                        ) {
                            PeerProbeLogAction::RoamingReturned => info!(
                                target: VALIDATION_LOG_TARGET,
                                event = "peer_online",
                                peer = %label,
                                recent_application_traffic = true,
                                "peer returned"
                            ),
                            _ => info!(
                                target: VALIDATION_LOG_TARGET,
                                event = "peer_health_probe_skipped",
                                peer = %label,
                                recent_application_traffic = true,
                                window_ms = probe_interval.as_millis() as u64,
                                "recent application traffic proved peer liveness"
                            ),
                        }
                        round.push((peer_id, label, true, peer.roaming, Instant::now()));
                        continue;
                    }
                    let probe_started = Instant::now();
                    let health = state.check_peer_reachability(&peer).await;
                    match peer_probe_log_action(
                        &mut roaming_away,
                        peer_id,
                        true,
                        health.reachable,
                    ) {
                        PeerProbeLogAction::Probe => info!(
                            target: VALIDATION_LOG_TARGET,
                            event = "peer_health_probe",
                            peer = %label,
                            reachable = health.reachable,
                            rtt_us = health.round_trip_micros.unwrap_or(0),
                            transport = health.transport.as_deref().unwrap_or("none"),
                            "peer liveness probe"
                        ),
                        PeerProbeLogAction::RoamingAway => info!(
                            target: VALIDATION_LOG_TARGET,
                            event = "peer_offline",
                            peer = %label,
                            "peer is offline"
                        ),
                        PeerProbeLogAction::RoamingReturned => info!(
                            target: VALIDATION_LOG_TARGET,
                            event = "peer_online",
                            peer = %label,
                            rtt_us = health.round_trip_micros.unwrap_or(0),
                            transport = health.transport.as_deref().unwrap_or("none"),
                            "peer returned"
                        ),
                        PeerProbeLogAction::None => {}
                    }
                    // Keep what the probe measured. Before this it computed a
                    // round trip time and a path and discarded both, so the only
                    // way to compare direct against relay was to parse days of
                    // log text.
                    // A peer that refused the echo is up but measured nothing.
                    if health.reachable && !health.echo_denied {
                        state.telemetry.record_probe(
                            &label,
                            health.reachable,
                            health.transport.as_deref(),
                            health.round_trip_micros.map(Duration::from_micros),
                        );
                    }
                    if let Some(round_trip_micros) = health.round_trip_micros
                        && let Some(connection) = state.peer_connections.connection(peer_id).await
                    {
                        pathwatch::log_paths(
                            &connection,
                            &label,
                            Duration::from_micros(round_trip_micros),
                            selected_paths.entry(peer_id).or_default(),
                        );
                    }
                    if let Some(transport) = health.transport.as_deref()
                        && let Ok(mut seen) = state.last_probe_transport.write()
                    {
                        seen.insert(label.clone(), transport.to_string());
                    }
                    if health.reachable
                        && let (Some(round_trip_micros), Some(transport)) =
                            (health.round_trip_micros, health.transport.as_deref())
                        && let pathwatch::PathQualityAction::Redial {
                            class,
                            baseline,
                            observed,
                        } = path_quality.on_sample(
                            peer_id,
                            state.endpoint_handle().generation,
                            transport,
                            Duration::from_micros(round_trip_micros),
                            Instant::now(),
                        )
                    {
                        let redialled = state
                            .peer_connections
                            .redial(peer_id, b"path quality degraded")
                            .await;
                        warn!(
                            target: VALIDATION_LOG_TARGET,
                            event = "path_quality_redial",
                            peer = %label,
                            class = %class,
                            baseline_ms = baseline.as_secs_f64() * 1000.0,
                            observed_ms = observed.as_secs_f64() * 1000.0,
                            redialled,
                            "persistent path degradation closed the shared peer connection"
                        );
                    }
                    round.push((
                        peer_id,
                        label,
                        health.reachable,
                        peer.roaming,
                        probe_started,
                    ));
                }
                for (peer_id, label, reachable, _roaming, probe_started) in round {
                    if let PeerHealthAction::Recover { attempt } =
                        tracker.on_probe(peer_id, reachable, true, Instant::now())
                    {
                        state
                            .recover_unreachable_peer(peer_id, &label, attempt, probe_started)
                            .await;
                    }
                }
            }
        }
    }

    Ok(())
}

/// Recovery decision for a single peer probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerHealthAction {
    /// Peer is healthy or not yet past the failure threshold — do nothing.
    None,
    /// Drive recovery for this peer now. `attempt` is the 1-based recovery attempt
    /// since the peer last answered, with escalating backoff between attempts.
    Recover { attempt: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerProbeLogAction {
    Probe,
    RoamingAway,
    RoamingReturned,
    None,
}

fn peer_probe_log_action(
    away: &mut HashSet<EndpointId>,
    peer: EndpointId,
    roaming: bool,
    reachable: bool,
) -> PeerProbeLogAction {
    if !roaming {
        away.remove(&peer);
        return PeerProbeLogAction::Probe;
    }
    if reachable {
        return if away.remove(&peer) {
            PeerProbeLogAction::RoamingReturned
        } else {
            PeerProbeLogAction::Probe
        };
    }
    if away.insert(peer) {
        PeerProbeLogAction::RoamingAway
    } else {
        PeerProbeLogAction::None
    }
}

/// Per-peer liveness bookkeeping feeding [`PeerHealthTracker`].
#[derive(Debug, Default, Clone)]
struct PeerHealthState {
    consecutive_failures: usize,
    recover_attempts: usize,
    next_recover_at: Option<Instant>,
}

/// Pure state machine: turns a stream of per-peer probe results into recovery
/// decisions. Kept clock-injected and free of any endpoint so the
/// failure→recover→backoff→reset logic is unit-testable in isolation.
struct PeerHealthTracker {
    failures_before_recover: usize,
    initial_backoff: Duration,
    max_backoff: Duration,
    peers: HashMap<EndpointId, PeerHealthState>,
}

impl PeerHealthTracker {
    fn new(
        failures_before_recover: usize,
        initial_backoff: Duration,
        max_backoff: Duration,
    ) -> Self {
        Self {
            failures_before_recover: failures_before_recover.max(1),
            initial_backoff,
            max_backoff,
            peers: HashMap::new(),
        }
    }

    /// Record one probe result for `peer`. A reachable probe resets that peer's
    /// state; a failure counts toward the threshold and, once reached, fires
    /// `Recover` — then gates further fires behind an escalating backoff so a
    /// genuinely-down peer is retried periodically instead of on every probe.
    fn on_probe(
        &mut self,
        peer: EndpointId,
        reachable: bool,
        roaming: bool,
        now: Instant,
    ) -> PeerHealthAction {
        if reachable || roaming {
            self.peers.remove(&peer);
            return PeerHealthAction::None;
        }
        let state = self.peers.entry(peer).or_default();
        state.consecutive_failures = state.consecutive_failures.saturating_add(1);
        if state.consecutive_failures < self.failures_before_recover {
            return PeerHealthAction::None;
        }
        if let Some(next) = state.next_recover_at
            && now < next
        {
            return PeerHealthAction::None;
        }
        state.recover_attempts = state.recover_attempts.saturating_add(1);
        let backoff = peer_recovery_backoff(
            state.recover_attempts,
            self.initial_backoff,
            self.max_backoff,
        );
        state.next_recover_at = Some(now + backoff);
        PeerHealthAction::Recover {
            attempt: state.recover_attempts,
        }
    }
}

/// Escalating, capped backoff between repeated recovery attempts for a peer that
/// stays unreachable: `initial * 2^(attempt-1)`, capped at `max`; zero for attempt 0.
fn peer_recovery_backoff(attempt: usize, initial: Duration, max: Duration) -> Duration {
    if attempt == 0 {
        return Duration::ZERO;
    }
    let exponent = attempt.saturating_sub(1).min(8) as u32;
    initial.saturating_mul(1u32 << exponent).min(max)
}

/// How many live sessions block an endpoint recycle, if any.
///
/// Both counters matter: `active_sessions` covers a session whose PTY is alive,
/// and `active_attaches` covers a client currently attached to one. Recycling
/// with either non-zero drops a user's shell mid-command.
fn recycle_blocked_by_sessions(
    stats: &tunnel::ServerSessionStats,
    outbound_attaches: usize,
) -> Option<usize> {
    let attached = stats.active_sessions + stats.active_attaches + outbound_attaches;
    (attached > 0).then_some(attached)
}

fn bytes_to_mib(bytes: u64) -> u64 {
    bytes / (1024 * 1024)
}

async fn run_endpoint_rss_observe_loop(state: Arc<DaemonState>) -> Result<()> {
    run_endpoint_rss_observe_loop_with_sampler(
        state,
        ENDPOINT_RSS_OBSERVE_POLL_INTERVAL,
        ENDPOINT_RSS_GROWTH_STEP_BYTES,
        Arc::new(current_rss_bytes),
        Arc::new(trim_process_allocator),
    )
    .await
}

/// Watch RSS and release allocator-retained pages at new growth steps.
///
/// This loop used to recycle the iroh endpoint whenever RSS crossed a fixed
/// 300 MiB threshold. That was actively harmful: the memory does not live in the
/// endpoint, so recycling never reclaimed it — this daemon logged 599 recycles
/// that its own follow-up sample proved ineffective — while every recycle tore
/// down live shell and tunnel sessions and forced every peer to re-handshake.
/// A fixed limit also has no idea what a healthy working set is for a given
/// network size. A new growth step now asks the process allocator to release
/// pages it already considers free. This does not free live allocations, stop
/// the daemon, or touch any endpoint or session. The glibc implementation calls
/// `malloc_trim`; other platforms report the growth without attempting a trim.
async fn run_endpoint_rss_observe_loop_with_sampler(
    state: Arc<DaemonState>,
    poll_interval: Duration,
    growth_step_bytes: u64,
    sample_rss: RssSampler,
    trim_allocator: AllocatorTrimmer,
) -> Result<()> {
    let mut interval = tokio::time::interval(poll_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;
    let mut rss_growth_baseline_bytes = 0u64;
    let mut rss_trim_success_reports = RssTrimSuccessReports::default();

    loop {
        tokio::select! {
            _ = state.cancel.cancelled() => break,
            _ = interval.tick() => {
                let Some(rss_bytes) = sample_rss() else {
                    debug!(
                        target: VALIDATION_LOG_TARGET,
                        event = "endpoint_rss_monitor",
                        rss_known = false,
                        "RSS monitor could not read current RSS"
                    );
                    continue;
                };

                let generation = state.endpoint_handle().generation;
                debug!(
                    target: VALIDATION_LOG_TARGET,
                    event = "endpoint_rss_observed",
                    generation,
                    rss_bytes,
                    poll_interval_ms = poll_interval.as_millis() as u64,
                    "endpoint RSS sample"
                );

                // Act only after RSS grows by a whole step. A successful trim
                // lowers the next baseline, so retained pages cannot silently
                // grow back to the old high-water mark.
                if rss_bytes >= rss_growth_baseline_bytes.saturating_add(growth_step_bytes) {
                    let trim_started = Instant::now();
                    let allocator_trim = trim_allocator();
                    let trim_duration = trim_started.elapsed();
                    let rss_after_trim_bytes = sample_rss();
                    rss_growth_baseline_bytes = rss_after_trim_bytes.unwrap_or(rss_bytes);
                    debug!(
                        target: VALIDATION_LOG_TARGET,
                        event = "endpoint_rss_growth",
                        generation,
                        rss_bytes,
                        allocator_trim_attempted = allocator_trim.attempted,
                        allocator_trim_succeeded = allocator_trim.succeeded,
                        allocator_trim_duration_ms = trim_duration.as_millis() as u64,
                        rss_after_trim_known = rss_after_trim_bytes.is_some(),
                        rss_after_trim_bytes = rss_after_trim_bytes.unwrap_or(0),
                        "daemon RSS crossed a new growth step"
                    );

                    if rss_trim_needs_immediate_notice(allocator_trim, rss_after_trim_bytes) {
                        warn!(
                            target: VALIDATION_LOG_TARGET,
                            event = "endpoint_rss_growth",
                            generation,
                            rss_bytes,
                            allocator_trim_attempted = allocator_trim.attempted,
                            allocator_trim_succeeded = allocator_trim.succeeded,
                            allocator_trim_duration_ms = trim_duration.as_millis() as u64,
                            rss_after_trim_known = rss_after_trim_bytes.is_some(),
                            rss_after_trim_bytes = rss_after_trim_bytes.unwrap_or(0),
                            "daemon RSS trim had an abnormal outcome"
                        );
                        match (
                            allocator_trim.attempted,
                            allocator_trim.succeeded,
                            rss_after_trim_bytes,
                        ) {
                            (false, _, _) => {
                                eprintln!(
                                    "fabric: memory in use {} MiB (new growth step, endpoint generation {generation}); allocator trim is unavailable",
                                    bytes_to_mib(rss_bytes),
                                )
                            }
                            (true, false, _) => {
                                eprintln!(
                                    "fabric: memory in use {} MiB (new growth step, endpoint generation {generation}); allocator trim failed",
                                    bytes_to_mib(rss_bytes),
                                )
                            }
                            (true, true, None) => {
                                eprintln!(
                                    "fabric: memory in use {} MiB (new growth step, endpoint generation {generation}); allocator trim completed, follow-up RSS unavailable",
                                    bytes_to_mib(rss_bytes),
                                )
                            }
                            (true, true, Some(_)) => unreachable!("a routine trim is not abnormal"),
                        }
                    } else if let Some(rss_after_trim_bytes) = rss_after_trim_bytes {
                        if let Some(summary) = rss_trim_success_reports.record(
                            Instant::now(),
                            rss_bytes,
                            rss_after_trim_bytes,
                            trim_duration,
                        ) {
                            warn!(
                                target: VALIDATION_LOG_TARGET,
                                event = "endpoint_rss_trim_summary",
                                generation,
                                successful_trims = summary.successes,
                                returned_bytes = summary.returned_bytes,
                                allocator_trim_duration_ms = summary.trim_duration.as_millis() as u64,
                                rss_bytes,
                                rss_after_trim_bytes,
                                report_interval_ms = ENDPOINT_RSS_SUCCESS_REPORT_INTERVAL.as_millis() as u64,
                                "allocator trim success summary"
                            );
                            eprintln!(
                                "fabric: allocator trim returned {} MiB across {} successful requests; memory fell from {} MiB to {} MiB in the latest request (endpoint generation {generation})",
                                bytes_to_mib(summary.returned_bytes),
                                summary.successes,
                                bytes_to_mib(rss_bytes),
                                bytes_to_mib(rss_after_trim_bytes),
                            );
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

async fn run_control_socket(listener: UnixListener, state: Arc<DaemonState>) -> Result<()> {
    loop {
        tokio::select! {
            _ = state.cancel.cancelled() => break,
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                tokio::spawn(handle_control_stream(stream, state.clone()));
            }
        }
    }
    Ok(())
}

async fn handle_control_stream(stream: UnixStream, state: Arc<DaemonState>) {
    let limit = if state.runtime_peers.is_some() {
        (crate::runtime_peers::MAX_REQUEST_BYTES + 1) as u64
    } else {
        u64::MAX
    };
    let mut reader = BufReader::new(stream).take(limit);
    let mut line = String::new();
    let response = match async {
        reader.read_line(&mut line).await?;
        if state.runtime_peers.is_some() && line.len() > crate::runtime_peers::MAX_REQUEST_BYTES {
            return Err(FabricError::new(
                ErrorCode::InvalidArgument,
                "control request exceeds 1 MiB",
            )
            .into());
        }
        let request: ControlRequest = serde_json::from_str(&line)?;
        process_control_request(request, state).await
    }
    .await
    {
        Ok(response) => response,
        Err(error) => ControlResponse::error(&error),
    };

    let mut stream = reader.into_inner().into_inner();
    if let Ok(mut raw) = serde_json::to_vec(&response) {
        raw.push(b'\n');
        let _ = stream.write_all(&raw).await;
        let _ = stream.shutdown().await;
    }
}

async fn process_control_request(
    request: ControlRequest,
    state: Arc<DaemonState>,
) -> Result<ControlResponse> {
    let response = match request {
        ControlRequest::RuntimePeers { request } => ControlResponse::RuntimePeers {
            reply: state.runtime_peer_request(request).await,
        },
        ControlRequest::Pairing { request } => ControlResponse::Pairing {
            reply: state.pairing_request(request).await,
        },
        ControlRequest::PairingRemote {
            gateway,
            addr,
            request,
        } => ControlResponse::Pairing {
            reply: pairing::remote(&state, gateway, addr, request).await,
        },
        ControlRequest::IdentitySnapshot { current, next } => {
            if state.id() != current {
                return Err(FabricError::new(
                    ErrorCode::IdentityMismatch,
                    "running daemon identity does not match activation guard",
                )
                .into());
            }
            let mut handoff = state.exposure_update.lock().await;
            let exposures = state.exposures.read().await;
            let mut snapshot = Vec::with_capacity(exposures.len());
            for (alpn, exposure) in exposures.iter() {
                if exposure.persisted() {
                    continue;
                }
                let protocol = String::from_utf8(alpn.clone())?;
                snapshot.push(match exposure {
                    Exposure::Socket {
                        path, peer_header, ..
                    } => PersistedExpose::socket(protocol, path.clone(), *peer_header),
                    Exposure::Tcp { addr, .. } => PersistedExpose::tcp(protocol, addr.clone()),
                    Exposure::Exec { argv, limit, .. } => {
                        PersistedExpose::exec(protocol, argv.clone(), limit.max_children())
                    }
                });
            }
            let home = state.home.clone();
            tokio::task::spawn_blocking(move || {
                crate::identity::write_runtime_snapshot(&home, next, snapshot)
            })
            .await??;
            *handoff = true;
            ControlResponse::IdentitySnapshot {
                runtime_peers: state.runtime_peers.is_some(),
            }
        }
        ControlRequest::IdentityAbort { current } => {
            if state.id() != current {
                return Err(FabricError::new(
                    ErrorCode::IdentityMismatch,
                    "running daemon identity changed; cannot abort its handoff",
                )
                .into());
            }
            let mut handoff = state.exposure_update.lock().await;
            crate::identity::discard_runtime_snapshot(&state.home)?;
            *handoff = false;
            ControlResponse::Ok
        }
        ControlRequest::Status => state.status_response().await?,
        ControlRequest::ReachabilityStatus => state.reachability_status_response().await?,
        ControlRequest::PeerEvents {
            instance,
            after,
            timeout_ms,
        } => {
            let presence = &state.peer_connections.presence;
            let mut changes = presence.subscribe();
            let batch = presence.batch(instance.as_deref(), after);
            if !batch.reset && batch.events.is_empty() && timeout_ms > 0 {
                tokio::select! {
                    _ = changes.changed() => {},
                    _ = tokio::time::sleep(Duration::from_millis(timeout_ms.min(60_000))) => {},
                    _ = state.cancel.cancelled() => {},
                }
            }
            ControlResponse::PeerEvents {
                batch: presence.batch(instance.as_deref(), after),
            }
        }
        ControlRequest::Undial { peer, protocol } => {
            state.undial(&peer, &protocol).await?;
            ControlResponse::Ok
        }
        ControlRequest::ReloadPeers => {
            state.reload_peers().await?;
            ControlResponse::Ok
        }
        ControlRequest::Expose {
            protocol,
            socket,
            persist,
            peer_header,
        } => {
            if peer_header {
                if !persist {
                    bail!("--peer-header exposures are persisted; drop --ephemeral");
                }
                state.expose_with_peer_header(&protocol, socket).await?;
            } else if persist {
                state.expose(&protocol, socket).await?;
            } else {
                state.expose_ephemeral(&protocol, socket).await?;
            }
            ControlResponse::Ok
        }
        ControlRequest::ExposeExec {
            protocol,
            argv,
            max_children,
            persist,
        } => {
            if persist {
                state.expose_exec(&protocol, argv, max_children).await?;
            } else {
                state
                    .expose_exec_ephemeral(&protocol, argv, max_children)
                    .await?;
            }
            ControlResponse::Ok
        }
        ControlRequest::ExposeTcp {
            protocol,
            addr,
            persist,
        } => {
            if persist {
                state.expose_tcp(&protocol, addr).await?;
            } else {
                state.expose_tcp_ephemeral(&protocol, addr).await?;
            }
            ControlResponse::Ok
        }
        ControlRequest::Unexpose { protocol } => {
            state.unexpose(&protocol).await?;
            ControlResponse::Ok
        }
        ControlRequest::Dial {
            peer,
            protocol,
            options,
        } => {
            let socket = state.dial_with_options(&peer, &protocol, options).await?;
            ControlResponse::Dial { socket }
        }
        ControlRequest::DialTcp {
            peer,
            protocol,
            bind,
            options,
        } => {
            let addr = state
                .dial_tcp_with_options(&peer, &protocol, bind, options)
                .await?;
            ControlResponse::DialTcp { addr }
        }
        ControlRequest::Ping { peer } => {
            let pong = state.ping(&peer).await?;
            ControlResponse::Pong {
                peer: pong.peer,
                bytes: pong.bytes,
                round_trip_micros: pong.round_trip.as_micros().try_into().unwrap_or(u64::MAX),
                transport: pong.transport,
            }
        }
        ControlRequest::Probe {
            peer,
            protocol,
            timeout_ms,
        } => {
            let outcome = state
                .probe_service(&peer, &protocol, Duration::from_millis(timeout_ms))
                .await?;
            ControlResponse::ProbeResult {
                peer: outcome.peer,
                peer_id: outcome.peer_id,
                protocol,
                outcome: outcome.outcome.to_string(),
                round_trip_micros: outcome
                    .round_trip
                    .map(|rt| rt.as_micros().try_into().unwrap_or(u64::MAX)),
                transport: outcome.transport,
                error: outcome.error,
                code: outcome.code.map(|code| code.as_str().to_string()),
            }
        }
        ControlRequest::Shell { peer } => {
            let socket = state.dial_service(&peer, "shell").await?;
            ControlResponse::Shell { socket }
        }
        ControlRequest::Exec { peer } => {
            let socket = state.dial_service(&peer, "exec").await?;
            ControlResponse::Exec { socket }
        }
        ControlRequest::Git { peer } => {
            let socket = state.dial_service(&peer, "git").await?;
            ControlResponse::Git { socket }
        }
        ControlRequest::DropTunnelConnections => {
            state.drop_tunnel_connections();
            ControlResponse::Ok
        }
        ControlRequest::SetTunnelBlocked { blocked } => {
            state.set_tunnel_blocked(blocked);
            ControlResponse::Ok
        }
        ControlRequest::ReapTunnelSessions { ttl_millis } => {
            state
                .reap_tunnel_sessions(Duration::from_millis(ttl_millis))
                .await;
            ControlResponse::Ok
        }
        ControlRequest::RecycleEndpoint => {
            state.force_endpoint_recycle("debug request").await?;
            ControlResponse::Ok
        }
        ControlRequest::Restart { allow_shell } => {
            let restart = state.schedule_restart(allow_shell).await?;
            ControlResponse::Restarting {
                log: restart.log,
                allow_shell: restart.allow_shell,
            }
        }
        ControlRequest::SyncReload => {
            // The daemon validates against the peer book it holds; the engine,
            // wherever it runs, never reads peer policy.
            let book = SyncBook::load(&state.home)?;
            let peers = state.peer_book.read().await;
            book.validate_against(&*peers)?;
            drop(peers);
            drop(book);
            let client = state
                .sync_companion_client()
                .await
                .context(SYNC_COMPANION_ABSENT)?;
            tokio::time::timeout(SYNC_COMPANION_WORK_TIMEOUT, client.reload())
                .await
                .context("the sync companion did not answer the reload in time")??;
            ControlResponse::Ok
        }
        ControlRequest::SendFile { peer, path, name } => {
            // Read the size, not the bytes: the file streams from disk during
            // the transfer, so the sending daemon never holds it whole.
            let bytes = match std::fs::metadata(&path) {
                Ok(meta) => meta.len(),
                Err(error) => {
                    return Ok(ControlResponse::error(&anyhow::Error::new(
                        FabricError::new(
                            ErrorCode::InvalidArgument,
                            format!("could not read {}: {error}", path.display()),
                        ),
                    )));
                }
            };
            match services::send_file(&state, &peer, &name, &path).await {
                Ok(()) => ControlResponse::SentFile { peer, name, bytes },
                Err(error) => ControlResponse::error(&error),
            }
        }
        ControlRequest::SyncStatus => {
            let (entries, runtime) = state.sync_status_snapshot().await;
            ControlResponse::SyncStatus { entries, runtime }
        }
        ControlRequest::SyncIpcCompatibility => ControlResponse::SyncIpcCompatibility {
            version: crate::version_string(),
            sync_ipc_magic: sync::ipc::IPC_MAGIC.to_string(),
            sync_ipc_version: sync::ipc::IPC_VERSION,
            owner: "companion".to_string(),
            nonce: None,
            daemon_socket: None,
            node_id: None,
        },
        ControlRequest::SyncCompanionHello {
            version,
            sync_ipc_magic,
            sync_ipc_version,
            companion_socket,
        } => {
            if version != crate::version_string() {
                state
                    .record_sync_companion_state("incompatible", companion_socket)
                    .await;
                bail!(
                    "fabric-sync is {version}, but the daemon is {}",
                    crate::version_string()
                );
            }
            if sync_ipc_magic != sync::ipc::IPC_MAGIC || sync_ipc_version != sync::ipc::IPC_VERSION
            {
                state
                    .record_sync_companion_state("incompatible", companion_socket)
                    .await;
                bail!(
                    "fabric-sync IPC is {sync_ipc_magic} version {sync_ipc_version}; expected {} version {}",
                    sync::ipc::IPC_MAGIC,
                    sync::ipc::IPC_VERSION
                );
            }
            if companion_socket.is_none() {
                state
                    .record_sync_companion_state("incompatible", None)
                    .await;
                bail!("fabric-sync announced no bridge socket, so the daemon cannot reach it");
            }
            state
                .record_sync_companion_state("active", companion_socket)
                .await;
            ControlResponse::SyncIpcCompatibility {
                version: crate::version_string(),
                sync_ipc_magic: sync::ipc::IPC_MAGIC.to_string(),
                sync_ipc_version: sync::ipc::IPC_VERSION,
                owner: "companion".to_string(),
                nonce: Some(state.sync_ipc_nonce.as_str().to_string()),
                daemon_socket: Some(state.home.sync_ipc_socket_path()),
                node_id: Some(state.id().to_string()),
            }
        }
        ControlRequest::SyncRuntimeStatus => ControlResponse::SyncRuntimeStatus {
            runtime: state.sync_runtime_status().await,
        },
        ControlRequest::SyncPublish { name, files, force } => {
            let client = state
                .sync_companion_client()
                .await
                .context(SYNC_COMPANION_ABSENT)?;
            let files = tokio::time::timeout(
                SYNC_COMPANION_WORK_TIMEOUT,
                client.publish(name, files, force),
            )
            .await
            .context("the sync companion did not answer the publish in time")??;
            ControlResponse::SyncPublished { files }
        }
        ControlRequest::Shutdown => {
            state.cancel.cancel();
            ControlResponse::Ok
        }
    };
    Ok(response)
}

fn peers_display(peers: &SyncPeers) -> String {
    match peers {
        SyncPeers::Wildcard(_) => "*".to_string(),
        SyncPeers::List(list) => list.join(","),
    }
}

async fn run_iroh_accept_loop(state: Arc<DaemonState>) -> Result<()> {
    let mut endpoint_rx = state.endpoint_rx();
    loop {
        // Flag-off admission is unchanged: reserve the ordinary handler before
        // accept and retain it for the entire handler. Runtime mode uses a
        // separate handshake pool so pairing never queues behind ordinary work.
        let endpoint = endpoint_rx.borrow().clone();
        let permit = tokio::select! {
            _ = state.cancel.cancelled() => break,
            permit = async {
                if state.runtime_peers.is_some() {
                    state.handshake_slots.clone().acquire_owned().await
                } else {
                    state.incoming_slots.clone().acquire_owned().await
                }
            } => permit.context("incoming admission semaphore closed")?,
        };
        tokio::select! {
            _ = state.cancel.cancelled() => break,
            changed = endpoint_rx.changed() => {
                if changed.is_err() {
                    break;
                }
            }
            incoming = endpoint.endpoint.accept() => {
                let Some(incoming) = incoming else {
                    if endpoint_rx.has_changed().unwrap_or(false) {
                        let _ = endpoint_rx.changed().await;
                        continue;
                    }
                    break;
                };
                tokio::spawn(handle_incoming_iroh(incoming, state.clone(), permit));
            }
        }
    }
    Ok(())
}

async fn handle_incoming_iroh(
    incoming: Incoming,
    state: Arc<DaemonState>,
    permit: OwnedSemaphorePermit,
) {
    let mut identity = IncomingIdentity::default();
    match process_incoming_iroh(incoming, state.clone(), &mut identity, permit).await {
        Ok(()) => {
            state
                .incoming_failures
                .record_success(&identity.backoff_key())
                .await
        }
        Err(error) => {
            // Recorded for the rate-limited log only. Nothing waits on inbound
            // records, which is what keeps an unidentified connection from
            // throttling anything: there is no gate left for it to hold.
            state
                .incoming_failures
                .record_failure_for_diagnostics(
                    &identity.backoff_key(),
                    "incoming iroh connection failed",
                    &error,
                )
                .await;
        }
    }
}

/// What we know about an inbound connection, as we learn it.
///
/// A connection can fail before its ALPN is readable, and its peer id is only
/// known once the handshake completes, so diagnostics have to work with partial
/// identity rather than waiting for all of it.
#[derive(Debug, Default)]
struct IncomingIdentity {
    alpn: Option<String>,
    peer: Option<String>,
}

impl IncomingIdentity {
    fn backoff_key(&self) -> BackoffKey {
        if self.alpn.as_deref().map(str::as_bytes) == Some(crate::runtime_peers::pairing::PAIR_ALPN)
        {
            return BackoffKey::dial("<pairing>", crate::runtime_peers::pairing::PAIR_ALPN);
        }
        BackoffKey {
            peer: self
                .peer
                .clone()
                .unwrap_or_else(|| "<unidentified>".to_string()),
            alpn: self
                .alpn
                .clone()
                .unwrap_or_else(|| "<unnegotiated>".to_string()),
        }
    }
}

/// Complete the handshake and record who it turned out to be.
///
/// Ordinary connections retain the transport's handshake timeout policy.
/// Pairing completes its separately bounded handshake before dispatch.
async fn handshake_and_identify(
    accepting: iroh::endpoint::Accepting,
    identity: &mut IncomingIdentity,
) -> Result<Connection> {
    let connection = accepting.await?;
    identity.peer = Some(connection.remote_id().to_string());
    Ok(connection)
}

impl DaemonState {
    /// May this peer reach this service? The peer grant is the complete policy.
    pub async fn may(
        &self,
        peer: &iroh::EndpointId,
        service: &str,
    ) -> Result<(), crate::config::Denied> {
        self.peer_book.read().await.may(peer, service)
    }
}

/// The name a person would write in `allow` for this ALPN.
///
/// The ALPN is the protocol string verbatim, so an exposed service is simply
/// its own name. The base network's own protocols and every registered service
/// get the short word someone would actually type, and every protocol of one
/// service answers to that service's word: a permission should be about the
/// service, not about which wire version negotiated it.
fn service_name_for_alpn(services: &Services, alpn: &[u8]) -> String {
    if alpn == BUILTIN_ECHO_ALPN {
        return ECHO_SERVICE.to_string();
    }
    if let Some((service, _)) = services.find(alpn) {
        return service.name().to_string();
    }
    if alpn == SYNC_ALPN {
        return SYNC_SERVICE.to_string();
    }
    String::from_utf8_lossy(alpn).to_string()
}

/// The grant an admission on this ALPN depends on. A service that checks a
/// narrower grant itself (Git) depends here on trust alone; its own check runs
/// on every request.
fn grant_for_alpn(services: &Services, alpn: &[u8]) -> Grant {
    match services.find(alpn) {
        Some((service, _)) if service.access() == Access::Grants => Grant::Trust,
        _ => Grant::Service(service_name_for_alpn(services, alpn)),
    }
}

/// Close a direct connection once its admission is revoked. A direct
/// connection carries exactly one admission, so this ends that and nothing
/// else. The reason is the sentence a fresh connection would be refused with,
/// so a client reads it as a refusal rather than a network fault.
fn close_when_revoked(
    connection: &Connection,
    admission: &Admission,
    policy: Arc<RwLock<PeerBook>>,
) {
    let reason = match admission.grant() {
        Grant::Trust => ErrorCode::PeerNotInAllowList
            .reason("node is not in fabric allow-list (access revoked)"),
        Grant::Service(service) => ErrorCode::PeerNotPermittedForService.reason(&format!(
            "peer not permitted for service {service:?} (access revoked)"
        )),
    };
    let revoked = admission.revoked();
    let requirements = admission.requirements();
    let peer = admission.peer();
    let weak = connection.weak_handle();
    let closed = weak.closed();
    tokio::spawn(async move {
        tokio::select! {
            _ = closed => {}
            _ = revoked.cancelled() => {
                if let Some(connection) = weak.upgrade() {
                    let policy = policy.read().await;
                    let reason = if let Some(service) = requirements.first_withdrawn(&policy, &peer) {
                        if policy.accepts_inbound(&peer) {
                            ErrorCode::PeerNotPermittedForService.reason(&format!("permission {service:?} for this active operation was revoked"))
                        } else {
                            ErrorCode::PeerNotInAllowList.reason("node is not in fabric allow-list (access revoked)")
                        }
                    } else { reason };
                    connection.close(VarInt::from_u32(403), reason.as_bytes());
                }
            }
        }
    });
}

/// Run one-shot work until it ends or its admission is revoked. Dropping the
/// work drops its streams and every child it spawned with `kill_on_drop`.
async fn until_revoked(
    admission: &Admission,
    work: impl std::future::Future<Output = Result<()>>,
) -> Result<()> {
    let revoked = admission.revoked();
    admission.children().scope(async {
        tokio::select! {
            result = work => result,
            _ = revoked.cancelled() => {
                debug!(peer = %admission.peer(), "ended one-shot work whose access a reload took away");
                Ok(())
            }
        }
    }).await
}

/// Refuse a connection from a peer that is trusted but not permitted here.
///
/// Closed with the reason attached, so the dialling side can print WHY rather
/// than reporting a reset. A denial nobody can read is indistinguishable from a
/// network fault, and somebody who cannot tell them apart turns the feature off.
async fn deny_connection(connection: &Connection, service: &str, denied: &crate::config::Denied) {
    let reason = denied.reason();
    tracing::info!(
        target: VALIDATION_LOG_TARGET,
        event = "permission_denied",
        peer = %connection.remote_id(),
        service = service,
        reason = %reason,
        "refused a service this peer is not permitted to reach"
    );
    connection.close(VarInt::from_u32(403), reason.as_bytes());
}

async fn process_incoming_iroh(
    incoming: Incoming,
    state: Arc<DaemonState>,
    identity: &mut IncomingIdentity,
    handshake_permit: OwnedSemaphorePermit,
) -> Result<()> {
    let mut accepting = incoming.accept()?;
    let alpn = accepting.alpn().await?;
    identity.alpn = Some(String::from_utf8_lossy(&alpn).to_string());
    if alpn == crate::trust::admit::ADMIT_ALPN {
        let connection = tokio::time::timeout(
            crate::trust::admit::DEADLINE,
            handshake_and_identify(accepting, identity),
        )
        .await
        .context("admission handshake timed out")??;
        drop(handshake_permit);
        return trust_admission::serve(connection, state).await;
    }
    if alpn == crate::runtime_peers::pairing::PAIR_ALPN {
        // Accepting exposes no transport setters. Its incoming 0.5-RTT handle
        // does: restrict it immediately after ALPN selection, before awaiting
        // authentication. Never read data or dispatch work before authentication.
        let restricted = accepting.into_0rtt();
        pairing::restrict_transport(&restricted);
        let connection =
            tokio::time::timeout(Duration::from_secs(3), restricted.handshake_completed())
                .await
                .context("pairing handshake timed out")??;
        identity.peer = Some(connection.remote_id().to_string());
        // Authentication must complete before capacity refusal, so the peer
        // receives an explicit application close rather than a handshake abort.
        // The bounded handshake permit is still held throughout this phase.
        let Ok(_handler_permit) = state.pairing_slots.clone().try_acquire_owned() else {
            connection.close(VarInt::from_u32(503), b"pairing capacity exhausted");
            anyhow::bail!("pairing handler capacity exhausted");
        };
        if !state.pairing_gate.admit(&connection) {
            anyhow::bail!("pairing connection capacity exhausted");
        }
        drop(handshake_permit);
        return pairing::serve(connection, state).await;
    }

    // A generic exposure that does not exist is refused before the handshake,
    // exactly as before.
    let exposure = if matches_reserved_alpn(&state.services, &alpn) {
        None
    } else {
        let found = {
            let exposures = state.exposures.read().await;
            exposures.get(alpn.as_slice()).cloned()
        };
        match found {
            Some(exposure) => Some(exposure),
            None => return Ok(()),
        }
    };

    let connection = handshake_and_identify(accepting, identity).await?;

    // In runtime mode never park an ordinary connection behind busy handlers:
    // doing so would either accumulate waiters or block pairing handshakes.
    // Flag-off already owns the ordinary permit reserved before accept().
    let _handler_permit = if state.runtime_peers.is_some() {
        let Ok(permit) = state.incoming_slots.clone().try_acquire_owned() else {
            connection.close(
                VarInt::from_u32(503),
                b"incoming handler capacity exhausted",
            );
            return Ok(());
        };
        drop(handshake_permit);
        permit
    } else {
        handshake_permit
    };

    if alpn == mux::MUX_ALPN {
        log_connection_paths("mux_accept", &connection);
        handle_mux_connection(connection, state, true).await?;
        return Ok(());
    }

    // Recorded before the grant is checked; see `Admissions::admit`.
    let admission = state.admissions.admit(
        connection.remote_id(),
        grant_for_alpn(&state.services, &alpn),
    );
    close_when_revoked(&connection, &admission, state.peer_book.clone());

    let service = state
        .services
        .find(&alpn)
        .map(|(service, protocol)| (service.clone(), protocol));

    let audit = state
        .audit_context(
            connection.remote_id(),
            &alpn,
            matches!(&exposure, Some(Exposure::Exec { .. })),
        )
        .await;

    // ONE GATE for ordinary services: echo, sync, every service that leaves
    // the decision to its grant, and every generic exposure. A service that
    // checks a narrower grant itself (Git) reads its request first; the
    // handshake already proved that the peer is trusted.
    //
    // Trusted and permitted are two different questions. `AllowListHook`
    // answered the first at handshake; this gate applies the service grant.
    if !matches!(&service, Some((service, _)) if service.access() == Access::Grants) {
        let name = service_name_for_alpn(&state.services, &alpn);
        if let Err(denied) = state.may(&connection.remote_id(), &name).await {
            if let Some(audit) = &audit {
                audit.refused(denied.code());
            }
            deny_connection(&connection, &name, &denied).await;
            return Ok(());
        }
    }

    if alpn == BUILTIN_ECHO_ALPN {
        log_connection_paths("builtin_echo_accept", &connection);
        handle_builtin_echo(connection, state).await?;
        return Ok(());
    }
    if let Some((service, protocol)) = service {
        log_connection_paths(protocol.accept_event, &connection);
        handle_service_connection(connection, service, protocol, state, admission, audit).await?;
        return Ok(());
    }
    if alpn == SYNC_ALPN {
        log_sync_connection_paths(&connection);
        handle_sync(connection, state).await?;
        return Ok(());
    }

    let Some(exposure) = exposure else {
        return Ok(());
    };
    log_connection_paths("tunnel_accept", &connection);
    if state.tunnel_blocked.load(Ordering::SeqCst) {
        if let Some(audit) = &audit {
            audit.refused_uncoded();
        }
        connection.close(0u32.into(), b"fabric tunnel blocked");
        return Ok(());
    }
    let identity = state.peer_identity(admission.peer()).await;
    let (send, recv) = connection.accept_bi().await?;
    crate::audit::scope(
        audit,
        tunnel::serve_connection(
            connection,
            send,
            recv,
            admission,
            exposure.to_server_target(&identity),
            None,
            state.tunnel_sessions.clone(),
            state.tunnel_drop_rx(),
        ),
    )
    .await?;
    Ok(())
}

/// Serve a service on a connection opened for one of its protocols.
async fn handle_service_connection(
    connection: Connection,
    service: Arc<dyn Service>,
    protocol: &'static services::Protocol,
    state: Arc<DaemonState>,
    admission: Admission,
    audit: Option<crate::audit::Call>,
) -> Result<()> {
    let peer = connection.remote_id();
    let (send, recv) = connection.accept_bi().await?;
    if protocol.resumable {
        return crate::audit::scope(
            audit,
            tunnel::serve_connection(
                connection,
                send,
                recv,
                admission,
                tunnel::ServerTarget::Service(tunnel::ServiceTarget(service)),
                None,
                state.tunnel_sessions.clone(),
                state.tunnel_drop_rx(),
            ),
        )
        .await;
    }
    let stream = state
        .service_stream(&service, peer, send, recv, &admission)
        .await;
    crate::audit::scope(audit, until_revoked(&admission, service.serve(stream))).await?;
    connection.closed().await;
    Ok(())
}

async fn handle_builtin_echo(connection: Connection, state: Arc<DaemonState>) -> Result<()> {
    state.builtin_echo_hits.fetch_add(1, Ordering::SeqCst);
    let (mut send, mut recv) = connection.accept_bi().await?;
    tokio::io::copy(&mut recv, &mut send).await?;
    send.finish()?;
    connection.closed().await;
    Ok(())
}

async fn handle_mux_connection(
    connection: Connection,
    state: Arc<DaemonState>,
    register_incoming: bool,
) -> Result<()> {
    if !register_incoming {
        refuse_streams_while_dial_only(&connection, &state).await;
    }
    if register_incoming {
        let generation = state.endpoint_handle().generation;
        let remote_generation =
            mux::PeerConnections::accept_generation(&connection, generation).await?;
        state
            .peer_connections
            .register_incoming(&connection, generation, remote_generation)
            .await;
    }
    loop {
        let permit = tokio::select! {
            _ = state.cancel.cancelled() => return Ok(()),
            _ = connection.closed() => return Ok(()),
            permit = state.mux_stream_slots.clone().acquire_owned() => {
                permit.context("mux stream semaphore closed")?
            }
        };
        let accepted = tokio::select! {
            _ = state.cancel.cancelled() => return Ok(()),
            _ = connection.closed() => return Ok(()),
            accepted = connection.accept_bi() => accepted,
        };
        let (send, recv) = match accepted {
            Ok(streams) => streams,
            Err(_) => return Ok(()),
        };
        let connection = connection.clone();
        let state = state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(error) = handle_mux_stream(connection, send, recv, state).await {
                debug!(%error, "mux stream failed");
            }
        });
    }
}

/// We dialled a host that may never use anything here. A connection we opened
/// still lets the far side open streams back, and this answers every one with
/// a refusal, from this connection's own loop and holding none of the daemon's
/// shared stream slots, so a hostile host can neither use anything nor starve
/// the other peers. Our own streams on the connection are unaffected.
///
/// The answer matters as much as the refusal. A host that gets no answer to a
/// stream concludes the connection is dead, closes it and dials again, every
/// few seconds for as long as it runs, and each replacement leaves a window in
/// which this machine refuses its own requests to that host as offline. A
/// refusal is an answer: that host keeps the connection.
///
/// Returns when the connection ends, the daemon stops, or the peer is no longer
/// dial-only, after which the connection is served like any other.
async fn refuse_streams_while_dial_only(connection: &Connection, state: &Arc<DaemonState>) {
    let peer = connection.remote_id();
    while state.peer_book.read().await.is_dial_only(&peer) {
        let accepted = tokio::select! {
            _ = state.cancel.cancelled() => return,
            _ = connection.closed() => return,
            accepted = connection.accept_bi() => accepted,
        };
        let Ok((mut send, mut recv)) = accepted else {
            return;
        };
        // Read the request so the dialler's write completes and it goes on to
        // read the answer. A stream that never speaks costs this loop a couple
        // of seconds and nobody else anything.
        let Ok(Ok(header)) = tokio::time::timeout(
            Duration::from_secs(2),
            mux::MuxStreamHeader::read(&mut recv),
        )
        .await
        else {
            continue;
        };
        let exposure = state
            .exposures
            .read()
            .await
            .get(header.protocol.as_bytes())
            .cloned();
        let audit = state
            .audit_context(
                peer,
                header.protocol.as_bytes(),
                matches!(exposure, Some(Exposure::Exec { .. })),
            )
            .await;
        let reason = match state.may(&peer, &header.protocol).await {
            Err(denied) => {
                if let Some(audit) = &audit {
                    audit.refused(denied.code());
                }
                denied.reason()
            }
            // Cleared between the check above and here; refuse this one anyway.
            Ok(()) => {
                if let Some(audit) = &audit {
                    audit.refused(ErrorCode::PeerNotPermittedForService);
                }
                ErrorCode::PeerNotPermittedForService.reason(&format!(
                    "peer not permitted for service {:?}",
                    header.protocol
                ))
            }
        };
        let _ = tokio::time::timeout(
            Duration::from_secs(1),
            mux::write_denied(&mut send, &reason),
        )
        .await;
    }
}

async fn handle_mux_stream(
    connection: Connection,
    mut send: SendStream,
    mut recv: RecvStream,
    state: Arc<DaemonState>,
) -> Result<()> {
    let header = tokio::time::timeout(
        Duration::from_secs(10),
        mux::MuxStreamHeader::read(&mut recv),
    )
    .await
    .context("the peer did not send a mux header within 10 seconds")??;
    let alpn = header.protocol.as_bytes();
    if alpn == mux::MUX_ALPN {
        mux::write_denied(&mut send, "fabric/mux/1 cannot target itself").await?;
        return Ok(());
    }

    let reserved = matches_reserved_alpn(&state.services, alpn);
    let exposure = if reserved {
        None
    } else {
        state.exposures.read().await.get(alpn).cloned()
    };
    if !reserved && exposure.is_none() {
        mux::write_denied(
            &mut send,
            &ErrorCode::ServiceNotExposed
                .reason(&format!("service {:?} is not exposed", header.protocol)),
        )
        .await?;
        return Ok(());
    }

    let service = state
        .services
        .find(alpn)
        .map(|(service, protocol)| (service.clone(), protocol));
    let audit = state
        .audit_context(
            connection.remote_id(),
            alpn,
            matches!(&exposure, Some(Exposure::Exec { .. })),
        )
        .await;
    // Recorded before the grant is checked; see `Admissions::admit`. One
    // stream is one admission: revoking it ends this stream, not the shared
    // connection the peer's other streams ride on.
    let admission = state.admissions.admit(
        connection.remote_id(),
        grant_for_alpn(&state.services, alpn),
    );
    if !matches!(&service, Some((service, _)) if service.access() == Access::Grants) {
        let name = service_name_for_alpn(&state.services, alpn);
        if let Err(denied) = state.may(&connection.remote_id(), &name).await {
            if let Some(audit) = &audit {
                audit.refused(denied.code());
            }
            mux::write_denied(&mut send, &denied.reason()).await?;
            return Ok(());
        }
    }
    if state.tunnel_blocked.load(Ordering::SeqCst) && exposure.is_some() {
        if let Some(audit) = &audit {
            audit.refused_uncoded();
        }
        mux::write_denied(&mut send, mux::TEMPORARY_TUNNEL_BLOCK).await?;
        return Ok(());
    }

    mux::write_ready(&mut send).await?;

    if alpn == BUILTIN_ECHO_ALPN {
        state.builtin_echo_hits.fetch_add(1, Ordering::SeqCst);
        until_revoked(&admission, async {
            tokio::io::copy(&mut recv, &mut send).await?;
            send.finish()?;
            Ok(())
        })
        .await?;
    } else if let Some((service, protocol)) = service {
        let peer = connection.remote_id();
        if protocol.resumable {
            crate::audit::scope(
                audit,
                tunnel::serve_connection(
                    connection,
                    send,
                    recv,
                    admission,
                    tunnel::ServerTarget::Service(tunnel::ServiceTarget(service)),
                    Some(state.peer_connections.clone()),
                    state.tunnel_sessions.clone(),
                    state.tunnel_drop_rx(),
                ),
            )
            .await?;
        } else {
            let stream = state
                .service_stream(&service, peer, send, recv, &admission)
                .await;
            crate::audit::scope(audit, until_revoked(&admission, service.serve(stream))).await?;
        }
    } else if alpn == SYNC_ALPN {
        let peer = connection.remote_id();
        until_revoked(&admission, handle_sync_stream(peer, send, recv, state)).await?;
    } else if let Some(exposure) = exposure {
        let identity = state.peer_identity(admission.peer()).await;
        crate::audit::scope(
            audit,
            tunnel::serve_connection(
                connection,
                send,
                recv,
                admission,
                exposure.to_server_target(&identity),
                Some(state.peer_connections.clone()),
                state.tunnel_sessions.clone(),
                state.tunnel_drop_rx(),
            ),
        )
        .await?;
    }
    Ok(())
}

/// Serve the accepting side of a `fabric/sync` reconcile: run the wire server
/// against the engine's node for the requested sync, then materialize what the
/// peer pushed us to disk.
async fn handle_sync(connection: Connection, state: Arc<DaemonState>) -> Result<()> {
    let peer = connection.remote_id();
    let (send, recv) = connection.accept_bi().await?;
    handle_sync_stream(peer, send, recv, state).await?;
    connection.closed().await;
    Ok(())
}

async fn handle_sync_stream(
    peer: EndpointId,
    send: SendStream,
    recv: RecvStream,
    state: Arc<DaemonState>,
) -> Result<()> {
    let stream = tokio::io::join(recv, send);
    let peer_label = peer.to_string();
    // The peer is authenticated and permitted by the time it is here; the
    // companion learns who it is from this header and nothing else.
    let Some(client) = state.sync_companion_client().await else {
        debug!(peer = %peer_label, "refusing inbound sync: no companion is attached");
        return sync::frame::refuse_hello(
            stream,
            &format!(
                "{}: no sync companion is attached",
                sync::SYNC_UNAVAILABLE_MARKER
            ),
        )
        .await;
    };
    let display_label = state
        .peer_book
        .read()
        .await
        .peers()
        .iter()
        .find(|configured| configured.id == peer)
        .and_then(|configured| configured.name.clone());
    let local = match client.open_inbound(peer_label.clone(), display_label).await {
        Ok(local) => local,
        Err(error) => {
            debug!(peer = %peer_label, %error, "refusing inbound sync: the companion did not accept it");
            return sync::frame::refuse_hello(
                stream,
                &format!("{}: {error:#}", sync::SYNC_UNAVAILABLE_MARKER),
            )
            .await;
        }
    };
    relay_sync_stream(stream, local, &peer_label).await
}

/// Carry raw sync-wire bytes between a remote stream and the companion's
/// socket. The remote side wears the idle bound: a peer that stops sending
/// mid-session ends the relay, and the companion's own wire idle timeout has
/// already fired by then.
async fn relay_sync_stream<R>(remote: R, local: UnixStream, peer: &str) -> Result<()>
where
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let remote = sync::frame::idle_timeout_stream(remote, peer, SYNC_RELAY_IDLE_TIMEOUT);
    match sync_ipc::relay_raw(remote, local).await {
        Ok((to_local, to_remote)) => {
            debug!(peer, to_local, to_remote, "relayed sync stream");
            Ok(())
        }
        Err(error) => {
            debug!(peer, %error, "sync relay ended with an error");
            Ok(())
        }
    }
}

/// The message a control request gets when this daemon delegates sync and no
/// companion is attached. Same words every time, so a person recognises it.
const SYNC_COMPANION_ABSENT: &str =
    "this daemon delegates sync to fabric-sync, but no sync companion is attached";

/// Serve the companion's requests on the daemon's bridge socket.
async fn run_sync_ipc_socket(listener: IpcListener, state: Arc<DaemonState>) -> Result<()> {
    loop {
        tokio::select! {
            _ = state.cancel.cancelled() => break,
            accepted = listener.accept_stream() => match accepted {
                Ok(stream) => {
                    let state = state.clone();
                    tokio::spawn(async move {
                        if let Err(error) = handle_sync_ipc_request(stream, state).await {
                            debug!(%error, "sync bridge request failed");
                        }
                    });
                }
                Err(error) => {
                    warn!(%error, "sync bridge accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
    Ok(())
}

async fn handle_sync_ipc_request(mut stream: UnixStream, state: Arc<DaemonState>) -> Result<()> {
    let request = sync_ipc::read_request(&mut stream).await?;
    let request_id = request.request_id;
    if let Err(error) = request.validate(&state.sync_ipc_nonce) {
        sync_ipc::write_response(&mut stream, &IpcResponse::error(request_id, error)).await?;
        return Ok(());
    }
    match request.kind {
        IpcRequestKind::ResolvePeers { selectors } => {
            let peers: SyncPeers = selectors.into();
            let resolved = resolve_sync_peers(&state, &peers).await;
            sync_ipc::write_response(
                &mut stream,
                &IpcResponse::peers(
                    request_id,
                    resolved.peers.into_iter().map(Into::into).collect(),
                    resolved.unresolved,
                ),
            )
            .await
        }
        IpcRequestKind::OpenOutbound { peer, sync_name } => {
            let peer: PeerRef = peer.into();
            let label = peer.id.clone();
            match open_outbound_sync_stream(&state, &peer).await {
                Ok(remote) => {
                    sync_ipc::write_response(&mut stream, &IpcResponse::ready(request_id)).await?;
                    let remote = tokio::io::join(remote.recv, remote.send);
                    debug!(peer = %label, sync = %sync_name, "relaying outbound sync stream");
                    relay_sync_stream(remote, stream, &label).await
                }
                Err(error) => {
                    // The text travels verbatim: a refusal keeps its wire
                    // marker, so the companion's engine reports `denied`, not
                    // weather.
                    sync_ipc::write_response(
                        &mut stream,
                        &IpcResponse::error(
                            request_id,
                            IpcError::new(IpcErrorKind::Unavailable, format!("{error:#}")),
                        ),
                    )
                    .await
                }
            }
        }
        IpcRequestKind::OpenInbound { .. }
        | IpcRequestKind::Status
        | IpcRequestKind::Reload
        | IpcRequestKind::Publish { .. }
        | IpcRequestKind::Shutdown => {
            sync_ipc::write_response(
                &mut stream,
                &IpcResponse::error(
                    request_id,
                    IpcError::new(
                        IpcErrorKind::InvalidRequest,
                        "the daemon's bridge socket resolves peers and opens outbound streams only",
                    ),
                ),
            )
            .await
        }
    }
}

fn accepted_alpns(
    services: &Services,
    exposures: &HashMap<Vec<u8>, Exposure>,
    pairing_enabled: bool,
) -> Vec<Vec<u8>> {
    let mut alpns = Vec::with_capacity(exposures.len() + 8);
    if pairing_enabled {
        alpns.push(crate::runtime_peers::pairing::PAIR_ALPN.to_vec());
    }
    alpns.push(crate::trust::admit::ADMIT_ALPN.to_vec());
    if mux::MUX_ENABLED {
        alpns.push(mux::MUX_ALPN.to_vec());
    }
    alpns.push(BUILTIN_ECHO_ALPN.to_vec());
    alpns.extend(services.alpns().map(<[u8]>::to_vec));
    alpns.push(SYNC_ALPN.to_vec());
    alpns.extend(exposures.keys().cloned());
    alpns
}

/// A protocol nobody may expose: the base network's own, or a service's.
fn matches_reserved_alpn(services: &Services, alpn: &[u8]) -> bool {
    alpn == crate::runtime_peers::pairing::PAIR_ALPN
        || alpn == crate::trust::admit::ADMIT_ALPN
        || is_base_network_alpn(alpn)
        || services.find(alpn).is_some()
}

/// What an entry's peer selector resolves to against `peers.toml` right now.
/// The one resolver behind both the embedded transport and the bridge.
async fn resolve_sync_peers(state: &DaemonState, peers: &SyncPeers) -> ResolvedPeers {
    let book = state.peer_book.read().await;
    let mut resolved = ResolvedPeers::default();
    match peers {
        SyncPeers::Wildcard(selector) => {
            // An inbound-only peer never gets dialled, so it cannot be synced.
            for peer in book.dialable_peers() {
                resolved.peers.push(peer_ref(peer));
            }
            // "Every trusted peer" on a machine that trusts nobody is
            // nobody, and that is worth a line rather than a clean report.
            if resolved.peers.is_empty() {
                resolved.unresolved.push(selector.clone());
            }
        }
        SyncPeers::List(selectors) => {
            for selector in selectors {
                match book
                    .peers()
                    .iter()
                    .find(|p| p.id.to_string() == *selector || p.name.as_deref() == Some(selector))
                {
                    Some(peer) => resolved.peers.push(peer_ref(peer)),
                    None => resolved.unresolved.push(selector.clone()),
                }
            }
        }
    }
    resolved
}

/// Open an authenticated, permitted `fabric/sync` stream to `peer`. The one
/// gate behind both the embedded transport and the bridge.
async fn open_outbound_sync_stream(state: &DaemonState, peer: &PeerRef) -> Result<mux::MuxStream> {
    // OUR OWN policy applies to our own outbound sync, and that is not
    // symmetry for its own sake.
    //
    // Sync is bidirectional. Refusing a peer's incoming reconcile stops
    // nothing on its own, because we still dial THEM and pull the same
    // files. A one-way denial of a two-way protocol denies nothing, which
    // is what `a_peer_denied_sync_makes_the_entry_report_stopped_not_clean`
    // found: the file arrived anyway.
    //
    // So "this peer may not sync with me" also means "I will not sync with
    // it". The refusal carries the same wire phrase as a remote one, so it
    // is reported as `denied` rather than as a network fault.
    let peer_id: EndpointId = peer
        .key
        .parse()
        .with_context(|| format!("sync peer {} has an invalid transport key", peer.id))?;
    let addr = {
        let book = state.peer_book.read().await;
        let configured = book
            .peers()
            .iter()
            .find(|configured| configured.id == peer_id)
            .with_context(|| format!("sync peer {} is no longer trusted", peer.id))?;
        if configured.inbound_only {
            bail!(
                "sync peer {} is inbound-only: it only connects to this machine, which never dials it",
                peer.id
            );
        }
        configured
            .addr
            .clone()
            .unwrap_or_else(|| EndpointAddr::new(configured.id))
    };
    // The IDENTITY, from the address, NOT `peer.id`.
    //
    // `PeerRef.id` is a display label: the peer's name when it has one and
    // the id only as a fallback. Keying policy on it silently skipped this
    // check for every named peer, which is exactly the mistake the header
    // in `peers.toml` warns about, made minutes after writing it. The test
    // caught it; reading the code did not.
    if let Err(denied) = state.may(&addr.id, "sync").await {
        bail!("{denied}");
    }
    state
        .open_peer_stream(
            &addr,
            std::str::from_utf8(SYNC_ALPN).expect("sync ALPN is UTF-8"),
            mux::StreamActivity::Application,
        )
        .await
}

fn peer_ref(peer: &Peer) -> PeerRef {
    let label = peer.name.clone().unwrap_or_else(|| peer.id.to_string());
    PeerRef {
        key: peer.id.to_string(),
        id: label,
        roaming: peer.roaming,
    }
}

fn current_rss_bytes() -> Option<u64> {
    current_rss_bytes_impl()
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn trim_process_allocator() -> AllocatorTrimResult {
    let succeeded = unsafe { libc::malloc_trim(0) != 0 };
    AllocatorTrimResult {
        attempted: true,
        succeeded,
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn trim_process_allocator() -> AllocatorTrimResult {
    AllocatorTrimResult {
        attempted: false,
        succeeded: false,
    }
}

#[cfg(target_os = "linux")]
fn current_rss_bytes_impl() -> Option<u64> {
    let statm = fs::read_to_string("/proc/self/statm").ok()?;
    let resident_pages = statm.split_whitespace().nth(1)?.parse::<u64>().ok()?;
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size <= 0 {
        return None;
    }
    resident_pages.checked_mul(page_size as u64)
}

#[cfg(target_os = "macos")]
#[allow(deprecated)]
fn current_rss_bytes_impl() -> Option<u64> {
    use std::mem::{MaybeUninit, size_of};

    let mut info = MaybeUninit::<libc::mach_task_basic_info_data_t>::uninit();
    let mut count = libc::MACH_TASK_BASIC_INFO_COUNT;
    let result = unsafe {
        libc::task_info(
            libc::mach_task_self(),
            libc::MACH_TASK_BASIC_INFO,
            info.as_mut_ptr().cast(),
            &mut count,
        )
    };
    if result != libc::KERN_SUCCESS {
        return None;
    }
    if count < (size_of::<libc::mach_task_basic_info_data_t>() / size_of::<libc::natural_t>()) as _
    {
        return None;
    }
    Some(unsafe { info.assume_init().resident_size as u64 })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn current_rss_bytes_impl() -> Option<u64> {
    None
}

fn connection_path_summary(
    connection: &Connection,
) -> (usize, usize, usize, usize, String, String) {
    let paths = connection.paths();
    let mut total = 0usize;
    let mut selected = 0usize;
    let mut ip = 0usize;
    let mut relay = 0usize;
    let mut local_addrs = BTreeSet::new();
    let mut remote_addrs = BTreeSet::new();

    for path in paths.iter() {
        total += 1;
        selected += usize::from(path.is_selected());
        ip += usize::from(path.is_ip());
        relay += usize::from(path.is_relay());
        local_addrs.insert(format!("{:?}", path.local_addr()));
        remote_addrs.insert(path.remote_addr().to_string());
    }

    (
        total,
        selected,
        ip,
        relay,
        local_addrs.into_iter().collect::<Vec<_>>().join(","),
        remote_addrs.into_iter().collect::<Vec<_>>().join(","),
    )
}

fn log_connection_paths(event: &'static str, connection: &Connection) {
    let (paths_total, paths_selected, paths_ip, paths_relay, path_local_addrs, path_remote_addrs) =
        connection_path_summary(connection);
    info!(
        target: VALIDATION_LOG_TARGET,
        event,
        remote = %connection.remote_id(),
        paths_total,
        paths_selected,
        paths_ip,
        paths_relay,
        path_local_addrs = %path_local_addrs,
        path_remote_addrs = %path_remote_addrs,
        "connection path snapshot"
    );
}

fn sync_accept_is_info_sample(sequence: usize) -> bool {
    sequence.is_multiple_of(SYNC_ACCEPT_INFO_SAMPLE_EVERY)
}

fn log_sync_connection_paths(connection: &Connection) {
    let sequence = SYNC_ACCEPT_LOG_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let info_sample = sync_accept_is_info_sample(sequence);
    if !info_sample && !tracing::enabled!(target: VALIDATION_LOG_TARGET, tracing::Level::DEBUG) {
        return;
    }
    let (paths_total, paths_selected, paths_ip, paths_relay, path_local_addrs, path_remote_addrs) =
        connection_path_summary(connection);
    if info_sample {
        info!(
            target: VALIDATION_LOG_TARGET,
            event = "sync_accept",
            remote = %connection.remote_id(),
            paths_total,
            paths_selected,
            paths_ip,
            paths_relay,
            path_local_addrs = %path_local_addrs,
            path_remote_addrs = %path_remote_addrs,
            sample_every = SYNC_ACCEPT_INFO_SAMPLE_EVERY,
            "connection path snapshot"
        );
    } else {
        debug!(
            target: VALIDATION_LOG_TARGET,
            event = "sync_accept",
            remote = %connection.remote_id(),
            paths_total,
            paths_selected,
            paths_ip,
            paths_relay,
            path_local_addrs = %path_local_addrs,
            path_remote_addrs = %path_remote_addrs,
            "connection path snapshot"
        );
    }
}

pub(crate) fn classify_connection_transport(connection: &Connection) -> Option<String> {
    let paths = connection.paths();
    let mut selected_ip = false;
    let mut selected_relay = false;
    let mut any_ip = false;
    let mut any_relay = false;

    for path in paths.iter() {
        let is_ip = path.is_ip();
        let is_relay = path.is_relay();
        any_ip |= is_ip;
        any_relay |= is_relay;
        if path.is_selected() {
            selected_ip |= is_ip;
            selected_relay |= is_relay;
        }
    }

    classify_transport(selected_ip, selected_relay)
        .or_else(|| classify_transport(any_ip, any_relay))
}

fn classify_remote_transport(info: &iroh::endpoint::RemoteInfo) -> Option<String> {
    let mut active_ip = false;
    let mut active_relay = false;

    for addr in info.addrs() {
        if !matches!(addr.usage(), TransportAddrUsage::Active) {
            continue;
        }
        active_ip |= addr.addr().is_ip();
        active_relay |= addr.addr().is_relay();
    }

    classify_transport(active_ip, active_relay)
}

fn classify_transport(has_ip: bool, has_relay: bool) -> Option<String> {
    match (has_ip, has_relay) {
        (true, true) => Some("mixed".to_string()),
        (true, false) => Some("direct".to_string()),
        (false, true) => Some("relay".to_string()),
        (false, false) => None,
    }
}

async fn run_dial_socket(
    listener: UnixListener,
    endpoint_rx: watch::Receiver<CurrentEndpoint>,
    home: FabricHome,
    peer: String,
    alpn: Vec<u8>,
    listener_cancel: CancellationToken,
    daemon_cancel: CancellationToken,
    drop_rx: watch::Receiver<u64>,
    dial_failures: Arc<FailureBackoff>,
    dial_slots: Arc<Semaphore>,
    peer_connections: Arc<mux::PeerConnections>,
    _lease: DialListenerLease,
    gauge: Arc<tunnel::ClientAttachGauge>,
    recorder: ConnectionRecorder,
    queue_timeout_ms: Arc<AtomicU64>,
) {
    let backoff_key = BackoffKey::dial(&peer, &alpn);
    let queue_peer = match peer.parse::<EndpointId>() {
        Ok(id) => Ok(id),
        Err(_) => peer_connections
            .resolve_peer(&home, &peer)
            .await
            .map(|addr| addr.id),
    };
    let queue = match queue_peer {
        Ok(id) => peer_connections.dial_queue(id),
        Err(error) => {
            warn!(%peer, %error, "dial listener could not resolve its peer");
            return;
        }
    };
    loop {
        tokio::select! {
            biased;
            _ = listener_cancel.cancelled() => break,
            _ = daemon_cancel.cancelled() => break,
            accepted = listener.accept() => {
                let Ok((local, _)) = accepted else {
                    break;
                };
                let reservation = match queue.reserve(Duration::from_millis(queue_timeout_ms.load(Ordering::Relaxed))) {
                    Ok(reservation) => reservation,
                    Err(error) => {
                        dial_failures.record_failure_for_diagnostics(&backoff_key, "dial queue refused connection", &crate::dial_queue::diagnostic(&error)).await;
                        drop(local);
                        continue;
                    }
                };
                let admission_deadline = reservation.deadline;
                let dial_slots = dial_slots.clone();
                let endpoint_rx = endpoint_rx.clone();
                let home = home.clone();
                let peer = peer.clone();
                let alpn = alpn.clone();
                let cancel = daemon_cancel.clone();
                let drop_rx = drop_rx.clone();
                let dial_failures = dial_failures.clone();
                let backoff_key = backoff_key.clone();
                let peer_connections = peer_connections.clone();
                let notices = Some(generic_dial_notices(
                    peer.clone(),
                    String::from_utf8_lossy(&alpn).to_string(),
                    gauge.clone(),
                    recorder.clone(),
                ).with_admission_deadline(admission_deadline));
                tokio::spawn(async move {
                    let _permit = match reservation.acquire(dial_slots, &cancel).await {
                        Ok(Some(permit)) => permit,
                        Ok(None) => return,
                        Err(error) => {
                            dial_failures.record_failure_for_diagnostics(&backoff_key, "dial queue refused connection", &crate::dial_queue::diagnostic(&error)).await;
                            return;
                        }
                    };
                    match
                        tunnel::run_client_connection(
                            local,
                            endpoint_rx,
                            peer_connections,
                            home,
                            peer,
                            alpn,
                            cancel,
                            drop_rx,
                            notices,
                        )
                            .await
                    {
                        Ok(()) => dial_failures.record_success(&backoff_key).await,
                        Err(error) if mux::is_peer_offline(&error) => {}
                        Err(error) => {
                            dial_failures
                                .record_failure_for_diagnostics(&backoff_key, "dial socket connection failed", &crate::dial_queue::diagnostic(&error))
                                .await;
                        }
                    }
                });
            }
        }
    }
}

/// A service rendezvous reserves its bounded queue entry before a task is
/// spawned. Shared service listeners retain their immediate-admission behavior.
enum ServiceDialReservation {
    Immediate(OwnedSemaphorePermit),
    Queued(crate::dial_queue::DialReservation),
}

enum ServiceDialPermit {
    Immediate {
        _permit: OwnedSemaphorePermit,
    },
    Queued {
        _permit: crate::dial_queue::DialPermit,
    },
}

impl ServiceDialReservation {
    fn reserve(
        slots: &Arc<Semaphore>,
        queue: Option<&Arc<crate::dial_queue::DialQueue>>,
    ) -> Result<Self> {
        if let Some(queue) = queue {
            return queue
                .reserve(Duration::from_millis(
                    crate::config::DEFAULT_DIAL_QUEUE_TIMEOUT_MS,
                ))
                .map(Self::Queued);
        }
        slots
            .clone()
            .try_acquire_owned()
            .map(Self::Immediate)
            .map_err(|_| crate::dial_queue::limit_error("dial daemon capacity is full"))
    }

    async fn acquire(
        self,
        slots: Arc<Semaphore>,
        cancel: &CancellationToken,
    ) -> Result<Option<ServiceDialPermit>> {
        match self {
            Self::Immediate(permit) => Ok(Some(ServiceDialPermit::Immediate { _permit: permit })),
            Self::Queued(reservation) => Ok(reservation
                .acquire(slots, cancel)
                .await?
                .map(|permit| ServiceDialPermit::Queued { _permit: permit })),
        }
    }
}

async fn refuse_queued_service_dial(
    local: &mut UnixStream,
    service: &dyn Service,
    failures: &FailureBackoff,
    key: &BackoffKey,
    error: &anyhow::Error,
) {
    let message = crate::dial_queue::diagnostic(error);
    failures
        .record_failure_for_diagnostics(key, "dial queue refused connection", &message)
        .await;
    // The CLI still expects service frames, never a generic text preface.
    let _ = tokio::time::timeout(
        Duration::from_secs(1),
        write_service_notice(local, service, Notice::Unavailable { error: &message }),
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_resumable_dial_socket(
    listener: UnixListener,
    endpoint_rx: watch::Receiver<CurrentEndpoint>,
    home: FabricHome,
    peer: String,
    peer_addr: EndpointAddr,
    service: Arc<dyn Service>,
    protocol: &'static services::Protocol,
    listener_cancel: CancellationToken,
    daemon_cancel: CancellationToken,
    drop_rx: watch::Receiver<u64>,
    dial_failures: Arc<FailureBackoff>,
    dial_slots: Arc<Semaphore>,
    peer_connections: Arc<mux::PeerConnections>,
    _lease: DialListenerLease,
    gauge: Arc<tunnel::ClientAttachGauge>,
    recorder: ConnectionRecorder,
    one_shot: Option<OneShotDialSocket>,
) {
    let backoff_key = BackoffKey::dial(&peer, protocol.alpn);
    let queue = one_shot
        .as_ref()
        .map(|_| peer_connections.dial_queue(peer_addr.id));
    loop {
        tokio::select! {
            biased;
            _ = listener_cancel.cancelled() => break,
            _ = daemon_cancel.cancelled() => break,
            _ = one_shot_dial_expired(&one_shot) => break,
            accepted = listener.accept() => {
                let Ok((mut local, _)) = accepted else {
                    break;
                };
                let reservation = match ServiceDialReservation::reserve(&dial_slots, queue.as_ref()) {
                    Ok(reservation) => reservation,
                    Err(error) => {
                        if one_shot.is_some() {
                            refuse_queued_service_dial(&mut local, service.as_ref(), &dial_failures, &backoff_key, &error).await;
                            break;
                        }
                        continue;
                    }
                };
                let dial_slots = dial_slots.clone();
                let endpoint_rx = endpoint_rx.clone();
                let home = home.clone();
                let peer = peer.clone();
                let peer_addr = peer_addr.clone();
                let service = service.clone();
                let cancel = daemon_cancel.clone();
                let drop_rx = drop_rx.clone();
                let dial_failures = dial_failures.clone();
                let backoff_key = backoff_key.clone();
                let peer_connections = peer_connections.clone();
                let gauge = gauge.clone();
                let recorder = recorder.clone();
                tokio::spawn(async move {
                    let _permit = match reservation.acquire(dial_slots, &cancel).await {
                        Ok(Some(permit)) => permit,
                        Ok(None) => return,
                        Err(error) => {
                            refuse_queued_service_dial(&mut local, service.as_ref(), &dial_failures, &backoff_key, &error).await;
                            return;
                        }
                    };
                    let failure = format!("{} dial socket connection failed", service.name());
                    match handle_resumable_dial_socket_connection(
                        local,
                        endpoint_rx,
                        peer_connections,
                        home,
                        peer,
                        peer_addr,
                        service,
                        protocol,
                        cancel,
                        drop_rx,
                        gauge,
                        recorder,
                    )
                    .await
                    {
                        Ok(()) => dial_failures.record_success(&backoff_key).await,
                        Err(error) if mux::is_peer_offline(&error) => {}
                        Err(error) => {
                            dial_failures
                                .record_failure_for_diagnostics(&backoff_key, &failure, &error)
                                .await;
                        }
                    }
                });
                if one_shot.is_some() { break; }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_resumable_dial_socket_connection(
    mut local: UnixStream,
    mut endpoint_rx: watch::Receiver<CurrentEndpoint>,
    peer_connections: Arc<mux::PeerConnections>,
    home: FabricHome,
    peer: String,
    peer_addr: EndpointAddr,
    service: Arc<dyn Service>,
    protocol: &'static services::Protocol,
    cancel: CancellationToken,
    drop_rx: watch::Receiver<u64>,
    gauge: Arc<tunnel::ClientAttachGauge>,
    recorder: ConnectionRecorder,
) -> Result<()> {
    let name = service.name();
    let fallback = service
        .protocols()
        .iter()
        .find(|candidate| !candidate.resumable);
    let mut attempt = 0usize;
    let mut waiting_since: Option<Instant> = None;
    loop {
        let current_peer_addr = peer_connections
            .resolve_peer_or_legacy_hint(&home, &peer, peer_addr.clone())
            .await?;
        let endpoint = {
            let current = endpoint_rx.borrow();
            current.clone()
        };
        let generation = endpoint.generation;
        let connected = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            changed = endpoint_rx.changed() => {
                if changed.is_err() {
                    return Ok(());
                }
                continue;
            }
            // Bounded: an open made while the peer's connection is being
            // re-established has been seen to never return, which held the
            // shell silent until the person gave up. Dropping it lets the next
            // attempt find the connection that formed meanwhile.
            connected = tokio::time::timeout(SERVICE_OPEN_ATTEMPT_BOUND, peer_connections.open_stream(
                &endpoint.endpoint,
                endpoint.generation,
                &current_peer_addr,
                protocol.name(),
                if attempt == 0 { mux::StreamActivity::Application } else { mux::StreamActivity::Probe },
            )) => connected.unwrap_or_else(|_| Err(anyhow::anyhow!(
                "opening a stream to the peer did not finish within {SERVICE_OPEN_ATTEMPT_BOUND:?}"
            ))),
        };
        match connected {
            Ok(connection) => {
                // Protocol selection ends here. Once the resumable protocol has
                // attached, its reconnect loop must remain on it so it resumes
                // this exact remote session rather than starting a one-shot
                // replacement.
                let notices = service_client_notices(
                    service.clone(),
                    peer.clone(),
                    generation,
                    gauge.clone(),
                    recorder.clone(),
                );
                return tunnel::run_client_connection_with_initial(
                    local,
                    endpoint_rx,
                    peer_connections,
                    home,
                    peer,
                    protocol.alpn.to_vec(),
                    cancel,
                    drop_rx,
                    Some(notices),
                    connection,
                )
                .await;
            }
            Err(error) => {
                if mux::is_permanent_stream_denial(&error) {
                    let refusal = error.to_string();
                    write_service_notice(
                        &mut local,
                        service.as_ref(),
                        Notice::Refused { error: &refusal },
                    )
                    .await
                    .ok();
                    return Err(error).context(format!("peer refused resumable {name}"));
                }
                if tunnel::is_permanent_failure(&error) {
                    return Err(error.context(format!("peer refused resumable {name}")));
                }
                if let Some(fallback) = fallback
                    && alpn_unsupported(&error)
                {
                    write_service_notice(&mut local, service.as_ref(), Notice::FallingBack).await?;
                    return run_fallback_after_selection(
                        local,
                        endpoint_rx,
                        peer_connections,
                        home,
                        peer,
                        current_peer_addr,
                        service,
                        protocol,
                        fallback,
                        cancel,
                    )
                    .await;
                }
                attempt = attempt.saturating_add(1);
                let delay = protocol_probe_delay(attempt);
                if mux::is_peer_offline(&error)
                    || peer_connections.presence.offline(current_peer_addr.id)
                {
                    let since = *waiting_since.get_or_insert_with(Instant::now);
                    write_service_notice(
                        &mut local,
                        service.as_ref(),
                        Notice::Connecting {
                            waited: since.elapsed(),
                            delay,
                        },
                    )
                    .await?;
                    if !wait_for_protocol_retry(delay, &cancel, &mut endpoint_rx).await {
                        return Ok(());
                    }
                    continue;
                }
                let error = format!("{error:#}");
                write_service_notice(
                    &mut local,
                    service.as_ref(),
                    Notice::Probing {
                        error: &error,
                        delay,
                    },
                )
                .await?;
                if !wait_for_protocol_retry(delay, &cancel, &mut endpoint_rx).await {
                    return Ok(());
                }
            }
        }
    }
}

/// The peer does not speak the service's resumable protocol: connect its
/// one-shot protocol directly, retrying until a session starts.
#[allow(clippy::too_many_arguments)]
async fn run_fallback_after_selection(
    mut local: UnixStream,
    mut endpoint_rx: watch::Receiver<CurrentEndpoint>,
    peer_connections: Arc<mux::PeerConnections>,
    home: FabricHome,
    peer: String,
    peer_addr: EndpointAddr,
    service: Arc<dyn Service>,
    newest: &'static services::Protocol,
    fallback: &'static services::Protocol,
    cancel: CancellationToken,
) -> Result<()> {
    let mut attempt = 0usize;
    loop {
        let current_peer_addr = peer_connections
            .resolve_peer_or_legacy_hint(&home, &peer, peer_addr.clone())
            .await?;
        let endpoint = endpoint_rx.borrow().endpoint.clone();
        let connected = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            changed = endpoint_rx.changed() => {
                if changed.is_err() {
                    return Ok(());
                }
                continue;
            }
            connected = endpoint.connect(current_peer_addr, fallback.alpn) => connected,
        };
        match connected {
            Ok(connection) => {
                let (send, recv) = connection.open_bi().await?;
                return pipe_unix_iroh(local, send, recv, service.bridge()).await;
            }
            Err(error) => {
                let error = anyhow::Error::new(error);
                if alpn_unsupported(&error) {
                    return Err(error.context(format!(
                        "peer supports neither {} nor {}",
                        short_protocol_name(newest),
                        short_protocol_name(fallback)
                    )));
                }
                attempt = attempt.saturating_add(1);
                let delay = protocol_probe_delay(attempt);
                let error = format!("{error:#}");
                write_service_notice(
                    &mut local,
                    service.as_ref(),
                    Notice::RetryingFallback {
                        error: &error,
                        delay,
                    },
                )
                .await?;
                if !wait_for_protocol_retry(delay, &cancel, &mut endpoint_rx).await {
                    return Ok(());
                }
            }
        }
    }
}

/// `shell/1` for `fabric/shell/1`: the words an error names a protocol by.
fn short_protocol_name(protocol: &services::Protocol) -> &'static str {
    let name = protocol.name();
    name.strip_prefix("fabric/").unwrap_or(name)
}

/// Tell a service's local command something in the service's own framing.
async fn write_service_notice(
    local: &mut UnixStream,
    service: &dyn Service,
    notice: Notice<'_>,
) -> Result<()> {
    if let Some(bytes) = service.notice(&notice) {
        local.write_all(&bytes).await?;
    }
    Ok(())
}

/// How long one attempt to open a service stream may take before it is
/// dropped and retried.
const SERVICE_OPEN_ATTEMPT_BOUND: Duration = Duration::from_secs(10);

fn protocol_probe_delay(attempt: usize) -> Duration {
    const STEPS_MS: &[u64] = &[100, 250, 500, 1_000, 2_000, 5_000, 10_000, 15_000];
    Duration::from_millis(STEPS_MS[attempt.saturating_sub(1).min(STEPS_MS.len() - 1)])
}

async fn wait_for_protocol_retry(
    delay: Duration,
    cancel: &CancellationToken,
    endpoint_rx: &mut watch::Receiver<CurrentEndpoint>,
) -> bool {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => false,
        changed = endpoint_rx.changed() => changed.is_ok(),
        _ = tokio::time::sleep(delay) => true,
    }
}

fn alpn_unsupported(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        let message = cause.to_string().to_ascii_lowercase();
        message.contains("peer doesn't support any known protocol")
            || message.contains("no application protocol")
    })
}

/// Turns a connection notice into a durable count.
///
/// The notices are synchronous callbacks, so this holds only what it can read
/// without awaiting: the counter store and the last path the liveness probe
/// saw. Both are cheap locks over small maps.
#[derive(Clone)]
pub(crate) struct ConnectionRecorder {
    telemetry: Arc<TelemetryStore>,
    last_probe_transport: Arc<StdRwLock<HashMap<String, String>>>,
}

impl ConnectionRecorder {
    fn new(
        telemetry: Arc<TelemetryStore>,
        last_probe_transport: Arc<StdRwLock<HashMap<String, String>>>,
    ) -> Self {
        Self {
            telemetry,
            last_probe_transport,
        }
    }

    /// The path this peer was last seen on, or `None` when it has never been
    /// probed. `None` is recorded as unknown rather than guessed.
    fn path_for(&self, peer: &str) -> Option<String> {
        self.last_probe_transport
            .read()
            .ok()
            .and_then(|seen| seen.get(peer).cloned())
    }

    fn record(&self, peer: &str, event: &tunnel::ClientConnectionEvent) {
        if let tunnel::ClientConnectionEvent::Reconnecting { error, .. } = event
            && error.contains("peer is offline")
        {
            self.telemetry
                .record_absence(peer, self.path_for(peer).as_deref(), Instant::now());
            return;
        }
        if matches!(event, tunnel::ClientConnectionEvent::Failed { error } if error.contains("peer is offline"))
        {
            return;
        }
        let path = self.path_for(peer);
        match event {
            tunnel::ClientConnectionEvent::Reconnecting { attempt, .. } => {
                self.telemetry
                    .record_loss(peer, path.as_deref(), *attempt, Instant::now());
            }
            tunnel::ClientConnectionEvent::Resumed => {
                self.telemetry
                    .record_resume(peer, path.as_deref(), Instant::now());
            }
            tunnel::ClientConnectionEvent::Failed { .. } => {
                self.telemetry.record_resume_failure(peer);
            }
        }
    }
}

/// Connection notices for a generic dial: logged, never written to the stream.
///
/// A generic dial carries raw bytes for somebody else's protocol, so the status
/// frames the shell path renders into its terminal would corrupt it. The encoder
/// therefore returns None for every event and only the log records it. Without
/// this, a pty-remote or st sync tunnel lost and resumed its transport with no
/// trace anywhere, which made "did my tunnel drop" unanswerable for exactly the
/// consumers most likely to be long-lived.
fn generic_dial_notices(
    peer: String,
    protocol: String,
    gauge: Arc<tunnel::ClientAttachGauge>,
    recorder: ConnectionRecorder,
) -> tunnel::ClientConnectionNotices {
    tunnel::ClientConnectionNotices::new(move |event| {
        recorder.record(&peer, event);
        if matches!(event, tunnel::ClientConnectionEvent::Failed { error } | tunnel::ClientConnectionEvent::Reconnecting { error, .. } if error.contains("peer is offline")) { return None; }
        match event {
            tunnel::ClientConnectionEvent::Reconnecting {
                attempt,
                delay,
                error,
            } => warn!(
                target: VALIDATION_LOG_TARGET,
                event = "dial_session_reconnecting",
                peer = %peer,
                protocol = %protocol,
                attempt,
                delay_ms = delay.as_millis() as u64,
                error = %error,
                "generic dial lost its transport; reconnecting"
            ),
            tunnel::ClientConnectionEvent::Resumed => info!(
                target: VALIDATION_LOG_TARGET,
                event = "dial_session_resumed",
                peer = %peer,
                protocol = %protocol,
                "generic dial resumed after reconnect"
            ),
            tunnel::ClientConnectionEvent::Failed { error } => warn!(
                target: VALIDATION_LOG_TARGET,
                event = "dial_session_resume_failed",
                peer = %peer,
                protocol = %protocol,
                error = %error,
                "generic dial session ended and will not retry"
            ),
        }
        // Never any bytes: this stream belongs to another protocol.
        None
    })
    .with_gauge(gauge)
}

/// A resumable service's connection notices, rendered twice on purpose.
///
/// The service's local command sees them in its own framing, and the daemon
/// log gets the same event in a line an operator can read. Before this, a
/// dropped shell session left one failure line in the service log and nothing
/// about the attempt to get it back, so "did my shell recover" was unanswerable
/// from the log. Each line names the peer and the endpoint generation, which is
/// the route context that distinguishes a peer roaming from this endpoint being
/// rebuilt underneath it.
fn service_client_notices(
    service: Arc<dyn Service>,
    peer: String,
    generation: u64,
    gauge: Arc<tunnel::ClientAttachGauge>,
    recorder: ConnectionRecorder,
) -> tunnel::ClientConnectionNotices {
    let name = service.name();
    let reconnecting_event = format!("{name}_session_reconnecting");
    let resumed_event = format!("{name}_session_resumed");
    let resume_failed_event = format!("{name}_session_resume_failed");
    tunnel::ClientConnectionNotices::new(move |event| {
        recorder.record(&peer, event);
        if matches!(event, tunnel::ClientConnectionEvent::Failed { error } | tunnel::ClientConnectionEvent::Reconnecting { error, .. } if error.contains("peer is offline")) { return None; }
        match event {
            tunnel::ClientConnectionEvent::Reconnecting {
                attempt,
                delay,
                error,
            } => {
                warn!(
                    target: VALIDATION_LOG_TARGET,
                    event = reconnecting_event.as_str(),
                    peer = %peer,
                    generation,
                    attempt,
                    delay_ms = delay.as_millis() as u64,
                    error = %error,
                    "{name} session lost its transport; reconnecting"
                );
                eprintln!(
                    "fabric: {name} session to {peer:?} lost connection ({error}); reconnect attempt {attempt} in {:.1}s (endpoint generation {generation})",
                    delay.as_secs_f32()
                );
                service.notice(&Notice::Reconnecting {
                    error,
                    attempt: *attempt,
                    delay: *delay,
                })
            }
            tunnel::ClientConnectionEvent::Resumed => {
                info!(
                    target: VALIDATION_LOG_TARGET,
                    event = resumed_event.as_str(),
                    peer = %peer,
                    generation,
                    "{name} session resumed after reconnect"
                );
                eprintln!(
                    "fabric: {name} session to {peer:?} resumed (endpoint generation {generation})"
                );
                service.notice(&Notice::Resumed)
            }
            tunnel::ClientConnectionEvent::Failed { error } => {
                warn!(
                    target: VALIDATION_LOG_TARGET,
                    event = resume_failed_event.as_str(),
                    peer = %peer,
                    generation,
                    error = %error,
                    "{name} session could not resume"
                );
                eprintln!(
                    "fabric: {name} session to {peer:?} could NOT resume: {error} (endpoint generation {generation})"
                );
                service.notice(&Notice::ResumeFailed { error })
            }
        }
    })
    .with_gauge(gauge)
}

#[allow(clippy::too_many_arguments)]
async fn run_dial_tcp_listener(
    listener: TcpListener,
    endpoint_rx: watch::Receiver<CurrentEndpoint>,
    home: FabricHome,
    peer: String,
    alpn: Vec<u8>,
    cancel: CancellationToken,
    drop_rx: watch::Receiver<u64>,
    dial_failures: Arc<FailureBackoff>,
    dial_slots: Arc<Semaphore>,
    peer_connections: Arc<mux::PeerConnections>,
    gauge: Arc<tunnel::ClientAttachGauge>,
    recorder: ConnectionRecorder,
    queue_timeout_ms: Arc<AtomicU64>,
) {
    let backoff_key = BackoffKey::dial(&peer, &alpn);
    let queue_peer = match peer.parse::<EndpointId>() {
        Ok(id) => Ok(id),
        Err(_) => peer_connections
            .resolve_peer(&home, &peer)
            .await
            .map(|addr| addr.id),
    };
    let queue = match queue_peer {
        Ok(id) => peer_connections.dial_queue(id),
        Err(error) => {
            warn!(%peer, %error, "dial listener could not resolve its peer");
            return;
        }
    };
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            accepted = listener.accept() => {
                let Ok((local, _)) = accepted else {
                    break;
                };
                let reservation = match queue.reserve(Duration::from_millis(queue_timeout_ms.load(Ordering::Relaxed))) {
                    Ok(reservation) => reservation,
                    Err(error) => {
                        dial_failures.record_failure_for_diagnostics(&backoff_key, "dial queue refused connection", &crate::dial_queue::diagnostic(&error)).await;
                        drop(local);
                        continue;
                    }
                };
                let admission_deadline = reservation.deadline;
                let dial_slots = dial_slots.clone();
                let endpoint_rx = endpoint_rx.clone();
                let home = home.clone();
                let peer = peer.clone();
                let alpn = alpn.clone();
                let cancel = cancel.clone();
                let drop_rx = drop_rx.clone();
                let dial_failures = dial_failures.clone();
                let backoff_key = backoff_key.clone();
                let peer_connections = peer_connections.clone();
                let notices = Some(generic_dial_notices(
                    peer.clone(),
                    String::from_utf8_lossy(&alpn).to_string(),
                    gauge.clone(),
                    recorder.clone(),
                ).with_admission_deadline(admission_deadline));
                tokio::spawn(async move {
                    let _permit = match reservation.acquire(dial_slots, &cancel).await {
                        Ok(Some(permit)) => permit,
                        Ok(None) => return,
                        Err(error) => {
                            dial_failures.record_failure_for_diagnostics(&backoff_key, "dial queue refused connection", &crate::dial_queue::diagnostic(&error)).await;
                            return;
                        }
                    };
                    match
                        tunnel::run_client_tcp_connection(
                            local,
                            endpoint_rx,
                            peer_connections,
                            home,
                            peer,
                            alpn,
                            cancel,
                            drop_rx,
                            notices,
                        )
                            .await
                    {
                        Ok(()) => dial_failures.record_success(&backoff_key).await,
                        Err(error) if mux::is_peer_offline(&error) => {}
                        Err(error) => {
                            dial_failures
                                .record_failure_for_diagnostics(&backoff_key, "dial tcp connection failed", &crate::dial_queue::diagnostic(&error))
                                .await;
                        }
                    }
                });
            }
        }
    }
}

async fn run_raw_dial_socket(
    listener: UnixListener,
    endpoint_rx: watch::Receiver<CurrentEndpoint>,
    peer: String,
    peer_addr: EndpointAddr,
    alpn: Vec<u8>,
    service: Arc<dyn Service>,
    listener_cancel: CancellationToken,
    daemon_cancel: CancellationToken,
    dial_failures: Arc<FailureBackoff>,
    dial_slots: Arc<Semaphore>,
    peer_connections: Arc<mux::PeerConnections>,
    _lease: DialListenerLease,
    one_shot: Option<OneShotDialSocket>,
) {
    let backoff_key = BackoffKey::dial(&peer_addr.id.to_string(), &alpn);
    let queue = one_shot
        .as_ref()
        .map(|_| peer_connections.dial_queue(peer_addr.id));
    loop {
        tokio::select! {
            biased;
            _ = listener_cancel.cancelled() => break,
            _ = daemon_cancel.cancelled() => break,
            _ = one_shot_dial_expired(&one_shot) => break,
            accepted = listener.accept() => {
                let Ok((mut local, _)) = accepted else {
                    break;
                };
                let reservation = match ServiceDialReservation::reserve(&dial_slots, queue.as_ref()) {
                    Ok(reservation) => reservation,
                    Err(error) => {
                        if one_shot.is_some() {
                            refuse_queued_service_dial(&mut local, service.as_ref(), &dial_failures, &backoff_key, &error).await;
                            break;
                        }
                        continue;
                    }
                };
                let dial_slots = dial_slots.clone();
                let endpoint_rx = endpoint_rx.clone();
                let cancel = daemon_cancel.clone();
                let peer = peer.clone();
                let peer_addr = peer_addr.clone();
                let alpn = alpn.clone();
                let service = service.clone();
                let dial_failures = dial_failures.clone();
                let backoff_key = backoff_key.clone();
                let peer_connections = peer_connections.clone();
                tokio::spawn(async move {
                    let _permit = match reservation.acquire(dial_slots, &cancel).await {
                        Ok(Some(permit)) => permit,
                        Ok(None) => return,
                        Err(error) => {
                            refuse_queued_service_dial(&mut local, service.as_ref(), &dial_failures, &backoff_key, &error).await;
                            return;
                        }
                    };
                    let endpoint = endpoint_rx.borrow().clone();
                    match handle_raw_dial_socket_connection(
                        local,
                        endpoint,
                        peer,
                        peer_addr,
                        alpn,
                        service,
                        peer_connections,
                    )
                    .await
                    {
                        Ok(()) => dial_failures.record_success(&backoff_key).await,
                        Err(error) if mux::is_peer_offline(&error) => {}
                        Err(error) => {
                            dial_failures
                                .record_failure_for_diagnostics(&backoff_key, "dial socket connection failed", &error)
                                .await;
                        }
                    }
                });
                if one_shot.is_some() { break; }
            }
        }
    }
}

async fn handle_raw_dial_socket_connection(
    mut local: UnixStream,
    endpoint: CurrentEndpoint,
    peer: String,
    peer_addr: EndpointAddr,
    alpn: Vec<u8>,
    service: Arc<dyn Service>,
    peer_connections: Arc<mux::PeerConnections>,
) -> Result<()> {
    let protocol = std::str::from_utf8(&alpn).context("protocol is not UTF-8")?;
    let stream = match peer_connections
        .open_stream(
            &endpoint.endpoint,
            endpoint.generation,
            &peer_addr,
            protocol,
            mux::StreamActivity::Application,
        )
        .await
    {
        Ok(stream) => stream,
        Err(error) => {
            // Preserve the dial error for diagnostics and backoff. The notice is
            // for the local command, which otherwise sees only EOF.
            let message = error.to_string();
            let notice = if mux::is_permanent_stream_denial(&error) {
                Notice::Refused { error: &message }
            } else {
                Notice::Unavailable { error: &message }
            };
            let _ = write_service_notice(&mut local, service.as_ref(), notice).await;
            let context = format!("dial to peer {peer:?} failed: {error}");
            return Err(error).context(context);
        }
    };
    pipe_unix_iroh(local, stream.send, stream.recv, service.bridge()).await
}

/// Join a local command's socket to the peer's stream until both are done.
///
/// [`Bridge::WholeReply`] keeps receiving the reply after the peer stops its
/// receive direction: a policy refusal sends Error and Exit, then closes
/// without reading the request frames, and that stopped send direction must not
/// cancel the useful reply.
async fn pipe_unix_iroh(
    local: UnixStream,
    mut send: SendStream,
    mut recv: RecvStream,
    bridge: Bridge,
) -> Result<()> {
    let (mut local_read, mut local_write) = local.into_split();
    let to_remote = async {
        tokio::io::copy(&mut local_read, &mut send).await?;
        send.finish()?;
        Ok::<(), anyhow::Error>(())
    };
    let to_local = async {
        let result = tokio::io::copy(&mut recv, &mut local_write).await;
        // Also close the CLI's read half on a transport error. The CLI cannot
        // close its request half until it receives an exit frame or EOF.
        let _ = local_write.shutdown().await;
        result?;
        Ok::<(), anyhow::Error>(())
    };
    match bridge {
        Bridge::FirstError => {
            tokio::try_join!(to_remote, to_local)?;
        }
        Bridge::WholeReply => {
            tokio::pin!(to_remote, to_local);
            // A refusal can stop reading the request before sending Error and
            // Exit, so a request-side error must not discard the reply. But a
            // reply-side error must cancel the request copy: it may be waiting
            // for the CLI, which is itself waiting for this reply to end.
            tokio::select! {
                reply = &mut to_local => {
                    reply?;
                    to_remote.await?;
                }
                request = &mut to_remote => {
                    to_local.await?;
                    request?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::{exec, shell};
    use crate::sync::config::{SyncEntry, SyncPolicy};
    // The glob import above also brings the timestamped service-log macro,
    // which is ambiguous with the prelude's. Test diagnostics go to the test
    // harness, which captures only the standard macro.
    use std::eprintln;

    /// A long quiet exec keeps its request half open while waiting for the exit
    /// frame. If the connection is replaced after the remote command finishes,
    /// the reply read fails; the bridge must release the local caller rather than
    /// wait for that caller to close the request half first.
    #[tokio::test]
    async fn exec_bridge_releases_client_when_reply_connection_is_lost() -> Result<()> {
        let client_endpoint = Endpoint::bind(iroh::endpoint::presets::N0).await?;
        let server_endpoint = Endpoint::builder(iroh::endpoint::presets::N0)
            .alpns(vec![b"fabric/test-bridge/0".to_vec()])
            .bind()
            .await?;
        let server = tokio::spawn({
            let server_endpoint = server_endpoint.clone();
            async move {
                let incoming = server_endpoint.accept().await.expect("incoming connection");
                let connection = incoming.await.expect("accepted connection");
                let (_send, mut recv) = connection.accept_bi().await.expect("exec stream");
                let mut request = [0u8; 1];
                recv.read_exact(&mut request).await.expect("request byte");
                tokio::time::sleep(Duration::from_millis(100)).await;
                connection.close(0u32.into(), b"connection replaced after remote exit");
            }
        });
        let connection = client_endpoint
            .connect(server_endpoint.addr(), b"fabric/test-bridge/0")
            .await?;
        let (send, recv) = connection.open_bi().await?;
        let (mut cli, local) = UnixStream::pair()?;
        let bridge = tokio::spawn(pipe_unix_iroh(local, send, recv, Bridge::WholeReply));
        cli.write_all(b"x").await?;
        // Keep cli's write half open, as run_client does until it receives Exit.
        let mut reply = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(3), cli.read(&mut reply)).await;
        let bridge_result = tokio::time::timeout(Duration::from_secs(3), bridge).await;
        assert!(
            read.is_ok(),
            "the CLI waited forever after the connection was lost"
        );
        assert_eq!(read.unwrap()?, 0, "the bridge did not close its reply half");
        assert!(
            bridge_result.is_ok(),
            "the bridge waited for the CLI to close first"
        );
        assert!(
            bridge_result.unwrap()?.is_err(),
            "lost reply must be reported"
        );
        server.await?;
        client_endpoint.close().await;
        server_endpoint.close().await;
        Ok(())
    }

    fn write_test_sync(home: &FabricHome, folder: PathBuf, selector: &str) -> Result<()> {
        fs::create_dir_all(&folder)?;
        let mut book = SyncBook::default();
        book.upsert(SyncEntry {
            name: "catalog".into(),
            folder,
            peers: SyncPeers::List(vec![selector.into()]),
            policy: SyncPolicy::Catalog,
            include: None,
        });
        book.save(home)
    }

    fn trust_named_peer(home: &FabricHome, name: &str) -> Result<EndpointId> {
        let id = iroh::SecretKey::generate().public();
        let mut peers = PeerBook::default();
        peers.add_with_allow(id, Some(name.into()), None, Some(vec!["sync".into()]));
        peers.save(home)?;
        Ok(id)
    }

    #[tokio::test]
    async fn daemon_reports_the_frozen_sync_ipc_contract_and_the_companion_owner() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let node = FabricNode::start(FabricHome::new(dir.path())).await?;
        let response =
            process_control_request(ControlRequest::SyncIpcCompatibility, node.state()).await?;
        match response {
            ControlResponse::SyncIpcCompatibility {
                version,
                sync_ipc_magic,
                sync_ipc_version,
                owner,
                ..
            } => {
                assert_eq!(version, crate::version_string());
                assert_eq!(sync_ipc_magic, sync::ipc::IPC_MAGIC);
                assert_eq!(sync_ipc_version, sync::ipc::IPC_VERSION);
                assert_eq!(owner, "companion");
            }
            other => panic!("wrong compatibility response: {other:?}"),
        }
        node.shutdown().await
    }

    #[tokio::test]
    async fn companion_presence_requires_a_matching_heartbeat_and_expires() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let node = FabricNode::start(FabricHome::new(dir.path())).await?;

        let runtime =
            process_control_request(ControlRequest::SyncRuntimeStatus, node.state()).await?;
        assert!(matches!(
            runtime,
            ControlResponse::SyncRuntimeStatus {
                runtime: SyncRuntimeStatus { owner, companion }
            } if owner == "unavailable" && companion == "absent"
        ));

        let rejected = process_control_request(
            ControlRequest::SyncCompanionHello {
                version: "different-build".to_string(),
                sync_ipc_magic: sync::ipc::IPC_MAGIC.to_string(),
                sync_ipc_version: sync::ipc::IPC_VERSION,
                companion_socket: None,
            },
            node.state(),
        )
        .await
        .expect_err("a different build must not become the standby");
        assert!(format!("{rejected:#}").contains("different-build"));
        assert_eq!(
            node.state().sync_runtime_status().await.companion,
            "incompatible"
        );

        // A matching build that announces no bridge socket cannot be reached,
        // so it is not granted ownership either.
        let unreachable = process_control_request(
            ControlRequest::SyncCompanionHello {
                version: crate::version_string(),
                sync_ipc_magic: sync::ipc::IPC_MAGIC.to_string(),
                sync_ipc_version: sync::ipc::IPC_VERSION,
                companion_socket: None,
            },
            node.state(),
        )
        .await
        .expect_err("a companion with no socket was granted sync");
        assert!(format!("{unreachable:#}").contains("no bridge socket"));

        let socket = node.state().home.sync_companion_socket_path();
        let accepted = process_control_request(
            ControlRequest::SyncCompanionHello {
                version: crate::version_string(),
                sync_ipc_magic: sync::ipc::IPC_MAGIC.to_string(),
                sync_ipc_version: sync::ipc::IPC_VERSION,
                companion_socket: Some(socket.clone()),
            },
            node.state(),
        )
        .await?;
        match accepted {
            ControlResponse::SyncIpcCompatibility {
                owner,
                nonce,
                daemon_socket,
                node_id,
                ..
            } => {
                assert_eq!(owner, "companion");
                assert_eq!(nonce.as_deref(), Some(node.state().sync_ipc_nonce.as_str()));
                assert_eq!(
                    daemon_socket,
                    Some(node.state().home.sync_ipc_socket_path())
                );
                assert_eq!(node_id, Some(node.id().to_string()));
            }
            other => panic!("wrong hello response: {other:?}"),
        }
        assert_eq!(
            node.state().sync_runtime_status().await,
            SyncRuntimeStatus::new("companion", "active")
        );

        *node.state().sync_companion.lock().await = Some(CompanionPresence {
            seen: Instant::now() - SYNC_COMPANION_PRESENCE_WINDOW - Duration::from_secs(1),
            state: "active",
            socket: Some(socket),
        });
        assert_eq!(
            node.state().sync_runtime_status().await,
            SyncRuntimeStatus::unavailable("absent"),
            "a dead companion must not remain healthy forever"
        );
        node.shutdown().await
    }

    #[tokio::test]
    async fn rejected_peer_reload_keeps_the_last_valid_peer_book() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let home = FabricHome::new(dir.path());
        let id = trust_named_peer(&home, "studio")?;
        write_test_sync(&home, dir.path().join("catalog"), "studio")?;
        let node = FabricNode::start(home.clone()).await?;

        PeerBook::default().save(&home)?;
        let error = node.state().reload_peers().await.unwrap_err();
        assert!(format!("{error:#}").contains("unknown peer selector \"studio\""));

        let state = node.state();
        let peers = state.peer_book.read().await;
        assert_eq!(peers.peers().len(), 1);
        assert_eq!(peers.peers()[0].id, id);
        drop(peers);
        node.shutdown().await
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_policy_migration_closes_the_last_valid_peer_book() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir()?;
        let home = FabricHome::new(dir.path());
        let id = trust_named_peer(&home, "studio")?;
        let node = FabricNode::start(home.clone()).await?;
        fs::write(
            home.peers_path(),
            format!(
                "allow_shell = true\nallow_exec = true\n\n\
                 [[peers]]\nid = \"{id}\"\nname = \"studio\"\nallow = [\"sync\"]\n"
            ),
        )?;

        let original_permissions = fs::metadata(dir.path())?.permissions();
        let mut read_only = original_permissions.clone();
        read_only.set_mode(0o500);
        fs::set_permissions(dir.path(), read_only)?;
        let reload = node.state().reload_peers().await;
        fs::set_permissions(dir.path(), original_permissions)?;

        let error = reload.expect_err("a migration write failure was accepted");
        assert!(
            format!("{error:#}").contains("failed to"),
            "migration failure was not clear: {error:#}"
        );
        assert!(
            node.state().may(&id, "sync").await.is_err(),
            "the old grant stayed open after the migration write failed"
        );
        node.shutdown().await
    }

    /// A wake from sleep is when iroh's network-change notice is most likely
    /// to stall, and it is the notice that starts the recovery that follows. The
    /// loop that sends it must come back and go on to prove its held peer
    /// connections, however long iroh takes.
    #[tokio::test]
    async fn a_hung_network_change_notice_does_not_stall_the_rehome() {
        let bound = Duration::from_millis(20);
        let started = Instant::now();
        notify_network_change(std::future::pending(), bound, 1, "test: hung notice").await;
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "a hung notice escaped its {bound:?} deadline"
        );

        // A notice that comes back is not waited on past its return.
        let started = Instant::now();
        notify_network_change(std::future::ready(()), Duration::from_secs(30), 1, "test").await;
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn endpoint_close_wait_has_a_hard_deadline() {
        let bound = Duration::from_millis(20);
        let started = Instant::now();
        let completed = wait_for_close(std::future::pending(), bound).await;

        assert!(!completed, "a stuck close must report its timeout");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "a stuck close escaped its {bound:?} deadline"
        );
        assert!(
            wait_for_close(std::future::ready(()), bound).await,
            "a completed close must not report a timeout"
        );
    }

    /// The default validation filter must PASS the level our diagnostics use.
    ///
    /// This is the test I declined to write for #69, on the grounds that
    /// asserting a log line fires would mirror the change. That judgement was
    /// wrong and it cost a merge, a release and a deploy: the per-peer
    /// reconcile diagnostic went out at `debug!`, the default filter is
    /// `fabric=info`, and it emitted NOTHING on the live daemon. Three passes
    /// ran and produced zero lines.
    ///
    /// It is not a mirror. It pins the INTERACTION between two things written
    /// far apart: the level a diagnostic chooses, and the filter the daemon
    /// actually runs. Either can move without the other, and neither file
    /// mentions the other.
    #[test]
    fn the_default_validation_filter_passes_info_and_drops_debug() {
        use std::io;
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct Buffer(Arc<Mutex<Vec<u8>>>);
        impl io::Write for Buffer {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buffer {
            type Writer = Buffer;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        // Assert the DEFAULT the daemon ships with, not whatever the shell set.
        let filter = EnvFilter::new("fabric=info,iroh=warn,noq=warn,netwatch=warn");
        let buffer = Buffer(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(buffer.clone())
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: VALIDATION_LOG_TARGET, event = "probe_info", "info probe");
            tracing::debug!(target: VALIDATION_LOG_TARGET, event = "probe_debug", "debug probe");
        });

        let written = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        assert!(
            written.contains("probe_info"),
            "an INFO diagnostic on the validation target must reach the log, got: {written}"
        );
        assert!(
            !written.contains("probe_debug"),
            "DEBUG is dropped by the default filter, so a debug! diagnostic is silent \
             rather than quiet. That is what shipped in #69. Got: {written}"
        );
    }

    #[test]
    fn sync_accept_info_logging_is_bounded() {
        let samples = (0..10_000)
            .filter(|sequence| sync_accept_is_info_sample(*sequence))
            .count();
        assert_eq!(samples, 79);
        assert!(sync_accept_is_info_sample(0));
        assert!(sync_accept_is_info_sample(128));
        assert!(!sync_accept_is_info_sample(127));
        assert!(!sync_accept_is_info_sample(129));
    }

    #[test]
    fn a_production_endpoint_advertises_generation_aware_mux() {
        let dir = tempfile::tempdir().unwrap();
        let alpns = accepted_alpns(
            &services::builtin(&FabricHome::new(dir.path())),
            &HashMap::new(),
            false,
        );

        assert!(alpns.iter().any(|alpn| alpn == mux::MUX_ALPN));
        assert!(alpns.iter().any(|alpn| alpn == BUILTIN_ECHO_ALPN));
        assert!(alpns.iter().any(|alpn| alpn == exec::EXEC_ALPN));
    }

    #[test]
    fn endpoint_generations_increase_across_process_state() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let home = FabricHome::new(temp.path());

        assert_eq!(next_endpoint_generation(&home, 0)?, 1);
        assert_eq!(next_endpoint_generation(&home, 0)?, 2);
        assert_eq!(next_endpoint_generation(&home, 20)?, 21);
        assert_eq!(fs::read_to_string(home.endpoint_generation_path())?, "21\n");
        Ok(())
    }

    #[test]
    fn peer_recovery_backoff_scales_and_caps() {
        let initial = Duration::from_secs(30);
        let max = Duration::from_secs(600);
        assert_eq!(peer_recovery_backoff(0, initial, max), Duration::ZERO);
        assert_eq!(
            peer_recovery_backoff(1, initial, max),
            Duration::from_secs(30)
        );
        assert_eq!(
            peer_recovery_backoff(2, initial, max),
            Duration::from_secs(60)
        );
        assert_eq!(
            peer_recovery_backoff(3, initial, max),
            Duration::from_secs(120)
        );
        assert_eq!(
            peer_recovery_backoff(4, initial, max),
            Duration::from_secs(240)
        );
        assert_eq!(peer_recovery_backoff(10, initial, max), max); // saturated + capped
    }

    // Fault-injection: feed a scripted fail/ok probe sequence into the pure
    // recovery decision core and assert it fires at the failure threshold, backs
    // off between repeated attempts while the peer stays down, and fully resets
    // once the peer answers again.
    #[test]
    fn peer_health_tracker_fires_at_threshold_then_backs_off_then_resets() {
        use iroh::SecretKey;
        let peer = SecretKey::generate().public();
        let t0 = Instant::now();
        let mut tracker =
            PeerHealthTracker::new(3, Duration::from_secs(30), Duration::from_secs(600));

        // Below threshold: no recovery yet.
        assert_eq!(
            tracker.on_probe(peer, false, false, t0),
            PeerHealthAction::None
        );
        assert_eq!(
            tracker.on_probe(peer, false, false, t0),
            PeerHealthAction::None
        );
        // Threshold (3 consecutive failures) reached: fire attempt 1.
        assert_eq!(
            tracker.on_probe(peer, false, false, t0),
            PeerHealthAction::Recover { attempt: 1 }
        );
        // Still failing but inside the 30s backoff window: must NOT re-fire (no thrash).
        assert_eq!(
            tracker.on_probe(peer, false, false, t0 + Duration::from_secs(5)),
            PeerHealthAction::None
        );
        assert_eq!(
            tracker.on_probe(peer, false, false, t0 + Duration::from_secs(29)),
            PeerHealthAction::None
        );
        // Backoff elapsed, still failing: fire attempt 2.
        assert_eq!(
            tracker.on_probe(peer, false, false, t0 + Duration::from_secs(31)),
            PeerHealthAction::Recover { attempt: 2 }
        );
        // A reachable probe fully resets the peer.
        assert_eq!(
            tracker.on_probe(peer, true, false, t0 + Duration::from_secs(40)),
            PeerHealthAction::None
        );
        // Fresh failures must re-climb the threshold from zero (attempt back to 1).
        assert_eq!(
            tracker.on_probe(peer, false, false, t0 + Duration::from_secs(50)),
            PeerHealthAction::None
        );
        assert_eq!(
            tracker.on_probe(peer, false, false, t0 + Duration::from_secs(50)),
            PeerHealthAction::None
        );
        assert_eq!(
            tracker.on_probe(peer, false, false, t0 + Duration::from_secs(50)),
            PeerHealthAction::Recover { attempt: 1 }
        );
    }

    // A failing peer must never trip recovery for a different, healthy peer.
    #[test]
    fn peer_health_tracker_isolates_peers() {
        use iroh::SecretKey;
        let a = SecretKey::generate().public();
        let b = SecretKey::generate().public();
        let t0 = Instant::now();
        let mut tracker =
            PeerHealthTracker::new(2, Duration::from_secs(30), Duration::from_secs(600));

        assert_eq!(
            tracker.on_probe(a, false, false, t0),
            PeerHealthAction::None
        );
        assert_eq!(tracker.on_probe(b, true, false, t0), PeerHealthAction::None);
        // A reaches its threshold and recovers; B, interleaved, is unaffected.
        assert_eq!(
            tracker.on_probe(a, false, false, t0),
            PeerHealthAction::Recover { attempt: 1 }
        );
        assert_eq!(tracker.on_probe(b, true, false, t0), PeerHealthAction::None);
        assert_eq!(
            tracker.on_probe(b, false, false, t0),
            PeerHealthAction::None
        );
        assert_eq!(
            tracker.on_probe(b, false, false, t0),
            PeerHealthAction::Recover { attempt: 1 }
        );
    }

    #[test]
    fn an_absent_roaming_peer_never_enters_failure_recovery() {
        use iroh::SecretKey;
        let peer = SecretKey::generate().public();
        let t0 = Instant::now();
        let mut tracker =
            PeerHealthTracker::new(2, Duration::from_secs(30), Duration::from_secs(600));

        for elapsed in [0, 1, 2, 30, 90, 600] {
            assert_eq!(
                tracker.on_probe(peer, false, true, t0 + Duration::from_secs(elapsed)),
                PeerHealthAction::None
            );
        }

        assert!(
            !tracker.peers.contains_key(&peer),
            "an away roaming peer acquired failure or backoff state"
        );
    }

    #[test]
    fn a_roaming_peer_logs_only_presence_transitions_while_it_is_away() {
        use iroh::SecretKey;
        let peer = SecretKey::generate().public();
        let mut away = HashSet::new();

        assert_eq!(
            peer_probe_log_action(&mut away, peer, true, false),
            PeerProbeLogAction::RoamingAway
        );
        assert_eq!(
            peer_probe_log_action(&mut away, peer, true, false),
            PeerProbeLogAction::None
        );
        assert_eq!(
            peer_probe_log_action(&mut away, peer, true, true),
            PeerProbeLogAction::RoamingReturned
        );
        assert_eq!(
            peer_probe_log_action(&mut away, peer, true, true),
            PeerProbeLogAction::Probe
        );
        assert_eq!(
            peer_probe_log_action(&mut away, peer, false, false),
            PeerProbeLogAction::Probe
        );
    }

    #[test]
    fn server_session_limit_options_override_config() {
        let config: FabricConfig = toml::from_str(
            r#"
            [server_sessions]
            max_total = 64
            max_per_peer = 16
            detached_ttl_secs = 120
            "#,
        )
        .unwrap();

        let (limits, detached_ttl) = resolve_server_session_settings(
            &config,
            DaemonOptions {
                server_session_max_total: Some(128),
                server_session_max_per_peer: Some(32),
                server_session_detached_ttl_secs: Some(45),
                ..DaemonOptions::default()
            },
        )
        .unwrap();

        assert_eq!(limits.max_total, 128);
        assert_eq!(limits.max_per_peer, 32);
        assert_eq!(detached_ttl, Duration::from_secs(45));
    }

    #[test]
    fn server_session_limit_options_validate_partial_overrides() {
        let config: FabricConfig = toml::from_str(
            r#"
            [server_sessions]
            max_total = 4
            max_per_peer = 2
            "#,
        )
        .unwrap();

        let error = resolve_server_session_settings(
            &config,
            DaemonOptions {
                server_session_max_per_peer: Some(8),
                ..DaemonOptions::default()
            },
        )
        .unwrap_err();

        assert!(
            format!("{error:#}").contains("max_per_peer cannot exceed"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn server_session_limit_options_validate_ttl_override() {
        let config: FabricConfig = toml::from_str("").unwrap();

        let error = resolve_server_session_settings(
            &config,
            DaemonOptions {
                server_session_detached_ttl_secs: Some(0),
                ..DaemonOptions::default()
            },
        )
        .unwrap_err();

        assert!(
            format!("{error:#}").contains("detached_ttl_secs must be greater than zero"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn network_change_debouncer_coalesces_burst_into_one_leading_edge_event() {
        let mut debouncer = NetworkChangeDebouncer::new(Duration::from_millis(140));
        let now = Instant::now();

        debouncer.record(
            "default_route=Some(en0) have_v4=true".to_string(),
            true,
            now,
        );
        debouncer.record(
            "default_route=Some(en0) have_v4=false".to_string(),
            false,
            now + Duration::from_millis(40),
        );
        debouncer.record(
            "default_route=Some(en0) have_v4=true have_v6=true".to_string(),
            true,
            now + Duration::from_millis(120),
        );

        assert_eq!(debouncer.pending_count(), 3);
        assert!(
            debouncer
                .take_due(now + Duration::from_millis(139))
                .is_none(),
            "leading-edge debounce should wait for the initial window"
        );

        let event = debouncer
            .take_due(now + Duration::from_millis(140))
            .expect("debounced event should fire once after the initial window");
        assert_eq!(event.coalesced_events, 3);
        assert!(event.network_usable);
        assert_eq!(
            event.reason,
            "default_route=Some(en0) have_v4=true have_v6=true"
        );
        assert!(debouncer.take_due(now + Duration::from_secs(3)).is_none());
    }

    /// One unreachable peer must not delay dials to a healthy one.
    ///
    /// The dial backoff used to be a single shared record for every peer and
    /// every ALPN. Measured on that version: after six failures dialling one
    /// peer, an unrelated healthy dial waited 3.2 seconds, on its way to the 15
    /// second ceiling. The coupling
    /// also ran the other way — one success on any peer wiped the absent peer's
    /// streak entirely, so the backoff stopped protecting anything.
    // Real time, deliberately: this backoff measures with std::time::Instant, so
    // a paused tokio clock would not move it and would only make the waits spin.
    #[tokio::test]
    async fn one_absent_peer_does_not_delay_or_reset_another() {
        let backoff = FailureBackoff::new(
            DIAL_FAILURE_INITIAL_BACKOFF,
            DIAL_FAILURE_MAX_BACKOFF,
            FAILURE_LOG_INTERVAL,
        );
        let cancel = CancellationToken::new();
        let absent = BackoffKey::dial("peer-a", shell::RESUMABLE_SHELL_ALPN);
        let healthy = BackoffKey::dial("peer-b", shell::RESUMABLE_SHELL_ALPN);

        for _ in 0..6 {
            backoff
                .record_failure(&absent, "dial to peer-a", &"peer-a is unreachable")
                .await;
        }

        // The healthy peer is not charged for it. Asserted on the record set
        // rather than on a stopwatch: under a paused clock a wait of zero still
        // reads as a few microseconds, and "no record" is the real claim.
        assert!(
            !backoff.states.lock().await.contains_key(&healthy),
            "a healthy peer must not acquire a backoff record from another peer's failures"
        );
        let started = Instant::now();
        assert!(backoff.wait(&healthy, &cancel).await);
        assert!(
            started.elapsed() < DIAL_FAILURE_INITIAL_BACKOFF,
            "a healthy peer must not wait behind another peer's failures"
        );

        // POSITIVE CONTROL: the absent peer really is still backed off, so the
        // check above is about attribution and not about a backoff that stopped
        // working altogether.
        assert_eq!(
            backoff
                .states
                .lock()
                .await
                .get(&absent)
                .map(|state| state.consecutive_failures),
            Some(6),
            "the absent peer must carry its own streak"
        );
        let started = Instant::now();
        assert!(backoff.wait(&absent, &cancel).await);
        assert!(
            started.elapsed() >= DIAL_FAILURE_INITIAL_BACKOFF,
            "the absent peer must still be serving its own backoff"
        );

        // And success on the healthy peer does not wipe the absent peer's streak.
        backoff.record_success(&healthy).await;
        backoff
            .record_failure(&absent, "dial to peer-a", &"peer-a is still unreachable")
            .await;
        let started = Instant::now();
        assert!(backoff.wait(&absent, &cancel).await);
        assert!(
            started.elapsed() > DIAL_FAILURE_INITIAL_BACKOFF,
            "an unrelated success must not reset another peer's escalation"
        );
    }

    /// The same ALPN distinction: a peer that does not offer one protocol must
    /// not make its other protocols look unreachable.
    // Real time, deliberately: this backoff measures with std::time::Instant, so
    // a paused tokio clock would not move it and would only make the waits spin.
    #[tokio::test]
    async fn one_refused_protocol_does_not_delay_another_on_the_same_peer() {
        let backoff = FailureBackoff::new(
            DIAL_FAILURE_INITIAL_BACKOFF,
            DIAL_FAILURE_MAX_BACKOFF,
            FAILURE_LOG_INTERVAL,
        );
        let cancel = CancellationToken::new();
        let exec = BackoffKey::dial("peer-a", exec::EXEC_ALPN);
        let shell = BackoffKey::dial("peer-a", shell::RESUMABLE_SHELL_ALPN);

        for _ in 0..4 {
            backoff
                .record_failure(&exec, "dial exec", &"exec is not allowed on peer-a")
                .await;
        }

        assert!(
            !backoff.states.lock().await.contains_key(&shell),
            "a refused exec must not create a backoff record for the shell"
        );
        let started = Instant::now();
        assert!(backoff.wait(&shell, &cancel).await);
        assert!(
            started.elapsed() < DIAL_FAILURE_INITIAL_BACKOFF,
            "a refused exec must not delay a shell to the same peer"
        );
    }

    /// Records must not accumulate for peers that are fine.
    // Real time, deliberately: this backoff measures with std::time::Instant, so
    // a paused tokio clock would not move it and would only make the waits spin.
    #[tokio::test]
    async fn recovered_and_idle_backoff_records_are_dropped() {
        let backoff = FailureBackoff::new(
            DIAL_FAILURE_INITIAL_BACKOFF,
            DIAL_FAILURE_MAX_BACKOFF,
            FAILURE_LOG_INTERVAL,
        );
        let cancel = CancellationToken::new();
        let key = BackoffKey::dial("peer-a", shell::RESUMABLE_SHELL_ALPN);

        backoff.record_failure(&key, "dial", &"boom").await;
        assert_eq!(backoff.states.lock().await.len(), 1);

        // A success drops its own record.
        backoff.record_success(&key).await;
        assert_eq!(backoff.states.lock().await.len(), 0);

        // A record whose owner served its window and then stopped dialling ages
        // out, so a stale streak cannot be charged to some later attempt.
        backoff.record_failure(&key, "dial", &"boom").await;
        assert!(backoff.wait(&key, &cancel).await);
        assert_eq!(
            backoff.states.lock().await.len(),
            1,
            "the record must survive its own backoff window"
        );
        tokio::time::sleep(DIAL_FAILURE_INITIAL_BACKOFF * 2).await;
        assert!(backoff.wait(&key, &cancel).await);
        assert_eq!(
            backoff.states.lock().await.len(),
            0,
            "an aged-out record must not be retained"
        );
    }

    #[test]
    fn live_sessions_block_an_endpoint_recycle() {
        let idle = tunnel::ServerSessionStats::default();
        assert_eq!(recycle_blocked_by_sessions(&idle, 0), None);

        let with_session = tunnel::ServerSessionStats {
            active_sessions: 1,
            ..Default::default()
        };
        assert_eq!(recycle_blocked_by_sessions(&with_session, 0), Some(1));

        let with_attach = tunnel::ServerSessionStats {
            active_attaches: 2,
            ..Default::default()
        };
        assert_eq!(recycle_blocked_by_sessions(&with_attach, 0), Some(2));

        let both = tunnel::ServerSessionStats {
            active_sessions: 1,
            active_attaches: 3,
            ..Default::default()
        };
        assert_eq!(recycle_blocked_by_sessions(&both, 0), Some(4));

        // A detached-but-resumable session is not an attached one; it must not
        // pin the endpoint forever.
        let detached_only = tunnel::ServerSessionStats {
            detached_sessions: 5,
            ..Default::default()
        };
        assert_eq!(recycle_blocked_by_sessions(&detached_only, 0), None);

        // An OUTBOUND attach counts too. Nothing we serve is attached here, which
        // is exactly the state that used to read as "idle" while a user held a
        // working shell out to a peer.
        assert_eq!(recycle_blocked_by_sessions(&idle, 1), Some(1));
        assert_eq!(recycle_blocked_by_sessions(&detached_only, 2), Some(2));
        assert_eq!(recycle_blocked_by_sessions(&both, 2), Some(6));
    }

    #[tokio::test]
    async fn peer_recovery_never_recycles_the_shared_endpoint() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let node = FabricNode::start(FabricHome::new(temp.path())).await?;
        let state = node.state();
        let laptop = iroh::SecretKey::generate().public();
        let before = state.endpoint_handle().generation;

        state
            .recover_unreachable_peer(laptop, "laptop", 3, Instant::now())
            .await;
        assert_eq!(
            state.endpoint_handle().generation,
            before,
            "one peer's absence must never replace the shared endpoint"
        );

        state
            .recover_unreachable_peer(laptop, "laptop", 100, Instant::now())
            .await;
        assert_eq!(state.endpoint_handle().generation, before);

        node.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn one_old_absence_and_one_fresh_miss_do_not_recycle_the_shared_endpoint() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let node = FabricNode::start(FabricHome::new(temp.path())).await?;
        let state = node.state();
        let laptop = iroh::SecretKey::generate().public();
        let vps = iroh::SecretKey::generate().public();
        let mut tracker = PeerHealthTracker::new(3, Duration::ZERO, Duration::ZERO);
        const OLD_RECYCLE_ATTEMPT: usize = 3;
        let now = Instant::now();
        let before = state.endpoint_handle().generation;

        assert_eq!(
            tracker.on_probe(laptop, false, false, now),
            PeerHealthAction::None
        );
        assert_eq!(
            tracker.on_probe(laptop, false, false, now),
            PeerHealthAction::None
        );
        for expected_attempt in 1..OLD_RECYCLE_ATTEMPT {
            let PeerHealthAction::Recover { attempt } = tracker.on_probe(laptop, false, false, now)
            else {
                panic!("laptop did not request recovery attempt {expected_attempt}");
            };
            assert_eq!(attempt, expected_attempt);
            state
                .recover_unreachable_peer(laptop, "laptop", attempt, now)
                .await;
        }

        assert_eq!(
            tracker.on_probe(vps, false, false, now),
            PeerHealthAction::None,
            "one missed vps probe must stay below its own threshold"
        );
        let PeerHealthAction::Recover { attempt } = tracker.on_probe(laptop, false, false, now)
        else {
            panic!("laptop did not retain its independent failure history");
        };
        assert_eq!(attempt, OLD_RECYCLE_ATTEMPT);
        state
            .recover_unreachable_peer(laptop, "laptop", attempt, now)
            .await;

        assert_eq!(
            state.endpoint_handle().generation,
            before,
            "laptop's old absence replaced the shared endpoint after one vps miss"
        );

        node.shutdown().await?;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_endpoint_replacement_reconverges_without_restarting_either_daemon() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (server, client, _server_home, _client_home) = probe_pair(temp.path()).await?;
        let (lower, higher, lower_target, higher_target) = if server.id() < client.id() {
            (&server, &client, "client", "server")
        } else {
            (&client, &server, "server", "client")
        };

        lower.ping(lower_target).await?;
        let lower_generation = lower.state().endpoint_handle().generation;
        let higher_generation = higher.state().endpoint_handle().generation;
        let lower_id = lower.id();
        let higher_id = higher.id();

        higher
            .state()
            .force_endpoint_recycle("test endpoint replacement")
            .await?;

        higher.ping(higher_target).await?;
        lower.ping(lower_target).await?;
        assert_eq!(lower.id(), lower_id);
        assert_eq!(higher.id(), higher_id);
        assert_eq!(lower.state().endpoint_handle().generation, lower_generation);
        assert!(higher.state().endpoint_handle().generation > higher_generation);

        client.shutdown().await?;
        server.shutdown().await?;
        Ok(())
    }

    /// A probe answers a question about a peer. These pin the four answers and,
    /// just as importantly, that asking never changes local state.
    #[tokio::test]
    async fn probe_reports_supported_for_a_served_protocol() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (server, client, server_home, client_home) = probe_pair(temp.path()).await?;
        let _ = (&server_home, &client_home);

        let probe = client
            .state()
            .probe_service("server", "fabric/echo/0", Duration::from_secs(5))
            .await?;
        assert_eq!(probe.outcome, ProbeOutcome::Supported, "{probe:?}");
        assert!(probe.round_trip.is_some());
        assert!(probe.error.is_none());

        client.shutdown().await?;
        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn probe_reports_unsupported_for_a_protocol_the_peer_does_not_serve() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (server, client, server_home, client_home) = probe_pair(temp.path()).await?;
        let _ = (&server_home, &client_home);

        // The literal PTY uses today, so this test also pins that exact string.
        let probe = client
            .state()
            .probe_service("server", "pty-remote", Duration::from_secs(5))
            .await?;
        assert_eq!(probe.outcome, ProbeOutcome::Unsupported, "{probe:?}");
        assert!(probe.round_trip.is_none());

        client.shutdown().await?;
        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn probe_reports_timeout_when_the_deadline_is_shorter_than_the_attempt() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let home = FabricHome::new(temp.path());
        let client = FabricNode::start(home.clone()).await?;
        let absent = unroutable_peer(&home, &client, "absent").await?;

        let probe = client
            .state()
            .probe_service(&absent, "fabric/echo/0", Duration::from_millis(50))
            .await?;
        assert_eq!(probe.outcome, ProbeOutcome::Timeout, "{probe:?}");
        assert!(probe.error.is_some());

        client.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn probe_creates_no_listener_and_never_touches_dial_backoff() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let home = FabricHome::new(temp.path());
        let client = FabricNode::start(home.clone()).await?;
        let state = client.state();
        let absent = unroutable_peer(&home, &client, "absent").await?;

        let listeners_before = state.active_dial_listeners.load(Ordering::SeqCst);
        let records_before = state.dial_failures.states.lock().await.len();

        // A failing probe is the interesting case: a dial here would have
        // recorded a failure and parked every other peer's next attempt.
        let probe = state
            .probe_service(&absent, "fabric/echo/0", Duration::from_millis(80))
            .await?;
        assert_ne!(probe.outcome, ProbeOutcome::Supported);

        assert_eq!(
            state.active_dial_listeners.load(Ordering::SeqCst),
            listeners_before,
            "a probe must not install a dial listener"
        );
        let records_after = state.dial_failures.states.lock().await.len();
        assert_eq!(
            records_after, records_before,
            "a probe must not record a dial failure for anyone"
        );
        assert_eq!(
            records_after, 0,
            "a probe must leave no backoff record at all, so it cannot park any dial"
        );

        client.shutdown().await?;
        Ok(())
    }

    #[test]
    fn no_fixed_rss_threshold_exists_in_the_daemon() {
        // Product rule: Fabric must not enforce a fixed RSS recycle or kill limit
        // before healthy working sets are measured. Asking the allocator to return
        // pages it already considers free is not such a limit. This pins that RSS
        // cannot recycle or stop the daemon at one total. Needles are split so this
        // assertion does not match itself.
        let source = include_str!("daemon.rs");
        for needle in [
            concat!("ENDPOINT_RSS_RECYCLE", "_THRESHOLD_BYTES"),
            concat!("rss threshold", " exceeded"),
            concat!("rss_exceeds", "_recycle_threshold"),
        ] {
            assert!(!source.contains(needle), "{needle} is back in the daemon");
        }
    }

    #[tokio::test]
    async fn high_rss_trims_retained_memory_and_never_recycles_the_endpoint() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let node = FabricNode::start(FabricHome::new(temp.path())).await?;
        let state = node.state();
        let initial = state.endpoint_handle();
        tokio::time::timeout(ENDPOINT_HEALTH_TIMEOUT, initial.endpoint.online()).await?;
        let trim_calls = Arc::new(AtomicUsize::new(0));
        let trim_calls_for_observer = trim_calls.clone();

        // Ten gigabytes, far above any threshold this daemon used to enforce.
        let observer = tokio::spawn(run_endpoint_rss_observe_loop_with_sampler(
            state.clone(),
            Duration::from_millis(20),
            ENDPOINT_RSS_GROWTH_STEP_BYTES,
            Arc::new(|| Some(10 * 1024 * 1024 * 1024)),
            Arc::new(move || {
                trim_calls_for_observer.fetch_add(1, Ordering::SeqCst);
                AllocatorTrimResult {
                    attempted: true,
                    succeeded: true,
                }
            }),
        ));
        tokio::time::sleep(Duration::from_millis(300)).await;

        assert_eq!(
            trim_calls.load(Ordering::SeqCst),
            1,
            "one new RSS growth step must request one allocator trim"
        );
        assert_eq!(
            state.endpoint_handle().generation,
            initial.generation,
            "sustained high RSS must not recycle the endpoint"
        );
        state.cancel.cancel();
        observer.await??;
        node.shutdown().await?;
        Ok(())
    }

    #[test]
    fn routine_rss_trim_notices_are_summarized_without_hiding_abnormal_outcomes() {
        let started = Instant::now();
        let mut reports = RssTrimSuccessReports::default();
        let one_step = ENDPOINT_RSS_GROWTH_STEP_BYTES;

        let first = reports
            .record(
                started,
                4 * one_step,
                3 * one_step,
                Duration::from_millis(20),
            )
            .expect("the first successful trim must report immediately");
        assert_eq!(first.successes, 1);
        assert_eq!(first.returned_bytes, one_step);

        for minute in 1..30 {
            assert!(
                reports
                    .record(
                        started + Duration::from_secs(minute * 60),
                        4 * one_step,
                        3 * one_step,
                        Duration::from_millis(20),
                    )
                    .is_none(),
                "a routine success before 30 minutes must stay out of the default log"
            );
        }

        let summary = reports
            .record(
                started + ENDPOINT_RSS_SUCCESS_REPORT_INTERVAL,
                4 * one_step,
                3 * one_step,
                Duration::from_millis(20),
            )
            .expect("the 30-minute success must report the suppressed work");
        assert_eq!(summary.successes, 30);
        assert_eq!(summary.returned_bytes, 30 * one_step);
        assert_eq!(summary.trim_duration, Duration::from_millis(600));

        assert!(rss_trim_needs_immediate_notice(
            AllocatorTrimResult {
                attempted: true,
                succeeded: false,
            },
            Some(3 * one_step),
        ));
        assert!(rss_trim_needs_immediate_notice(
            AllocatorTrimResult {
                attempted: true,
                succeeded: true,
            },
            None,
        ));
        assert!(rss_trim_needs_immediate_notice(
            AllocatorTrimResult {
                attempted: false,
                succeeded: false,
            },
            Some(3 * one_step),
        ));
        assert!(!rss_trim_needs_immediate_notice(
            AllocatorTrimResult {
                attempted: true,
                succeeded: true,
            },
            Some(3 * one_step),
        ));
    }

    #[test]
    fn validation_logging_init_is_idempotent() {
        let temp = tempfile::tempdir().unwrap();
        let home = FabricHome::new(temp.path());

        init_daemon_tracing(&home).unwrap();
        init_daemon_tracing(&home).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn failure_backoff_parks_after_failure_instead_of_tight_looping() {
        let backoff = FailureBackoff::new(
            Duration::from_millis(25),
            Duration::from_millis(100),
            Duration::from_secs(60),
        );
        let cancel = CancellationToken::new();

        let key = BackoffKey::dial("peer", b"fabric/echo/0");
        backoff.record_failure(&key, "test failure", &"boom").await;
        assert!(
            tokio::time::timeout(Duration::from_millis(5), backoff.wait(&key, &cancel))
                .await
                .is_err(),
            "failed work should be parked instead of immediately retried"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(250), backoff.wait(&key, &cancel))
                .await
                .expect("backoff did not clear")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn failure_backoff_resets_after_success() {
        let backoff = FailureBackoff::new(
            Duration::from_millis(25),
            Duration::from_millis(100),
            Duration::from_secs(60),
        );
        let cancel = CancellationToken::new();

        let key = BackoffKey::dial("peer", b"fabric/echo/0");
        backoff.record_failure(&key, "test failure", &"boom").await;
        backoff.record_success(&key).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(5), backoff.wait(&key, &cancel))
                .await
                .expect("success should clear backoff")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn failure_backoff_can_be_cancelled_while_parked() {
        let backoff = FailureBackoff::new(
            Duration::from_secs(60),
            Duration::from_secs(60),
            Duration::from_secs(60),
        );
        let cancel = CancellationToken::new();

        let key = BackoffKey::dial("peer", b"fabric/echo/0");
        backoff.record_failure(&key, "test failure", &"boom").await;
        cancel.cancel();
        assert!(!backoff.wait(&key, &cancel).await);
    }

    #[tokio::test]
    async fn dial_listener_stop_joins_cancellation_and_bounds_a_wedged_task() -> Result<()> {
        struct DropFlag(Arc<AtomicBool>);

        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let temp = tempfile::tempdir()?;
        let peer_addr = EndpointAddr::new(iroh::SecretKey::generate().public());

        let graceful_path = temp.path().join("graceful.sock");
        fs::write(&graceful_path, b"socket placeholder")?;
        let graceful_cancel = CancellationToken::new();
        let graceful_exited = Arc::new(AtomicBool::new(false));
        let graceful_task = {
            let cancel = graceful_cancel.clone();
            let exited = graceful_exited.clone();
            tokio::spawn(async move {
                cancel.cancelled().await;
                exited.store(true, Ordering::SeqCst);
            })
        };
        let graceful = DialSocket {
            queue_timeout_ms: Arc::new(AtomicU64::new(
                crate::config::DEFAULT_DIAL_QUEUE_TIMEOUT_MS,
            )),
            path: graceful_path.clone(),
            peer_addr: peer_addr.clone(),
            listener_cancel: graceful_cancel,
            listener_task: Some(graceful_task),
        };

        assert!(
            graceful.stop_with_timeout(Duration::from_secs(1)).await,
            "normal listener cancellation should join without timing out"
        );
        assert!(
            graceful_exited.load(Ordering::SeqCst),
            "stop returned before the canceled listener task terminated"
        );
        assert!(!graceful_path.exists());

        let wedged_path = temp.path().join("wedged.sock");
        fs::write(&wedged_path, b"socket placeholder")?;
        let wedged_cancel = CancellationToken::new();
        let wedged_dropped = Arc::new(AtomicBool::new(false));
        let (wedged_started_tx, wedged_started_rx) = tokio::sync::oneshot::channel();
        let wedged_task = {
            let dropped = wedged_dropped.clone();
            tokio::spawn(async move {
                let _drop_flag = DropFlag(dropped);
                let _ = wedged_started_tx.send(());
                std::future::pending::<()>().await;
            })
        };
        wedged_started_rx
            .await
            .expect("wedged listener task did not start");
        let wedged = DialSocket {
            queue_timeout_ms: Arc::new(AtomicU64::new(
                crate::config::DEFAULT_DIAL_QUEUE_TIMEOUT_MS,
            )),
            path: wedged_path.clone(),
            peer_addr,
            listener_cancel: wedged_cancel,
            listener_task: Some(wedged_task),
        };

        assert!(
            !wedged.stop_with_timeout(Duration::from_millis(10)).await,
            "wedged listener should take the timeout/abort path"
        );
        assert!(
            wedged_dropped.load(Ordering::SeqCst),
            "stop returned before the aborted listener task was joined"
        );
        assert!(!wedged_path.exists());
        Ok(())
    }

    #[tokio::test]
    async fn replaced_dials_stop_old_listeners_and_reusable_dials_keep_their_task() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let home = FabricHome::new(temp.path());
        let peer_a = iroh::SecretKey::generate().public();
        let peer_b = iroh::SecretKey::generate().public();
        let mut peers = PeerBook::default();
        peers.add(peer_a, Some("peer-a".to_string()), None);
        peers.add(peer_b, Some("peer-b".to_string()), None);
        peers.save(&home)?;

        let node = FabricNode::start(home.clone()).await?;
        let state = node.state();
        let cases = [
            ("peer-a", "test/replaced/1", b"test/replaced/1".as_slice()),
            ("peer-a", "test/replaced/2", b"test/replaced/2".as_slice()),
            ("peer-b", "test/replaced/1", b"test/replaced/1".as_slice()),
            ("peer-b", "test/replaced/2", b"test/replaced/2".as_slice()),
        ];

        // More replacements than the production macOS soft FD limit. The old
        // implementation left every unlinked listener task alive and exhausted
        // the process after this pattern repeated in long-running daemons.
        for _ in 0..300 {
            for (peer, protocol, alpn) in cases {
                state
                    .dial_alpn(peer, protocol, alpn.to_vec(), false)
                    .await?;
            }
            assert_eq!(
                state.active_dial_listeners.load(Ordering::SeqCst),
                cases.len(),
                "replacement leaked an accept loop"
            );
        }

        let generic_path = state.dial("peer-a", "test/reused/1").await?;
        let generic_key = (peer_a.to_string(), "test/reused/1".to_string());
        let first_task = state
            .dial_sockets
            .lock()
            .await
            .get(&generic_key)
            .and_then(|socket| socket.listener_task.as_ref())
            .map(JoinHandle::id)
            .expect("generic listener missing");
        assert_eq!(state.dial("peer-a", "test/reused/1").await?, generic_path);
        let second_task = state
            .dial_sockets
            .lock()
            .await
            .get(&generic_key)
            .and_then(|socket| socket.listener_task.as_ref())
            .map(JoinHandle::id)
            .expect("reused generic listener missing");
        assert_eq!(
            first_task, second_task,
            "reusable dial listener was replaced"
        );

        let stopped_task = state
            .dial_sockets
            .lock()
            .await
            .get_mut(&generic_key)
            .and_then(|socket| socket.listener_task.take())
            .expect("generic listener task missing before fault injection");
        stopped_task.abort();
        let _ = stopped_task.await;
        assert_eq!(
            state.active_dial_listeners.load(Ordering::SeqCst),
            cases.len()
        );
        assert_eq!(state.dial("peer-a", "test/reused/1").await?, generic_path);
        let replacement_task = state
            .dial_sockets
            .lock()
            .await
            .get(&generic_key)
            .and_then(|socket| socket.listener_task.as_ref())
            .map(JoinHandle::id)
            .expect("dead reusable listener was not replaced");
        assert_ne!(
            replacement_task, first_task,
            "finished reusable listener task was retained"
        );
        assert_eq!(
            state.active_dial_listeners.load(Ordering::SeqCst),
            cases.len() + 1
        );

        let paths: Vec<PathBuf> = state
            .dial_sockets
            .lock()
            .await
            .values()
            .map(|socket| socket.path.clone())
            .collect();
        assert_eq!(paths.len(), cases.len() + 1);
        assert!(paths.iter().all(|path| path.exists()));

        node.shutdown().await?;
        assert_eq!(state.active_dial_listeners.load(Ordering::SeqCst), 0);
        assert!(
            paths.iter().all(|path| !path.exists()),
            "daemon teardown left dial socket paths behind"
        );
        Ok(())
    }

    #[tokio::test]
    async fn one_shot_exec_listener_cleanup_preserves_accepted_session() -> Result<()> {
        let server_dir = tempfile::tempdir()?;
        let client_dir = tempfile::tempdir()?;
        let server_home = FabricHome::new(server_dir.path());
        let client_home = FabricHome::new(client_dir.path());
        let server = FabricNode::start_with_daemon_options(
            server_home.clone(),
            DaemonOptions {
                allow_exec: true,
                ..DaemonOptions::default()
            },
        )
        .await?;
        let client = FabricNode::start(client_home.clone()).await?;

        trust_test_peer(&server_home, &server, client.id(), "client", client.addr()).await?;
        trust_test_peer(&client_home, &client, server.id(), "server", server.addr()).await?;

        let state = client.state();
        let socket = state.dial_service("server", "exec").await?;
        let mut first = UnixStream::connect(&socket).await?;
        let release = server_dir.path().join("release-exec");
        let argv = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "printf ready; while [ ! -e \"$1\" ]; do sleep 0.01; done; printf done".to_string(),
            "fabric-listener-test".to_string(),
            release.display().to_string(),
        ];
        exec::write_client_argv(&mut first, &argv).await?;

        let ready = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match exec::read_server_frame(&mut first).await? {
                    Some(exec::ServerFrame::Stdout(bytes)) => break Ok(bytes),
                    Some(exec::ServerFrame::Stderr(_)) => {}
                    Some(exec::ServerFrame::Error(error)) => bail!("{error}"),
                    Some(exec::ServerFrame::Exit(code)) => {
                        bail!("exec exited before listener replacement: {code}")
                    }
                    None => bail!("exec closed before listener replacement"),
                }
            }
        })
        .await??;
        assert_eq!(ready, b"ready");

        let replacement = state.dial_service("server", "exec").await?;
        assert_ne!(replacement, socket);
        assert!(
            !socket.exists(),
            "first accept left its rendezvous path behind"
        );
        assert!(UnixStream::connect(&socket).await.is_err());
        assert_eq!(state.active_dial_listeners.load(Ordering::SeqCst), 1);

        fs::write(&release, b"go")?;
        let (stdout, exit) =
            tokio::time::timeout(Duration::from_secs(10), collect_exec(&mut first)).await??;
        assert_eq!(stdout, b"done");
        assert_eq!(exit, 0, "accepted exec did not survive listener cleanup");

        let mut second = UnixStream::connect(&replacement).await?;
        exec::write_client_argv(
            &mut second,
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "printf replacement".to_string(),
            ],
        )
        .await?;
        let (stdout, exit) =
            tokio::time::timeout(Duration::from_secs(10), collect_exec(&mut second)).await??;
        assert_eq!(stdout, b"replacement");
        assert_eq!(exit, 0);

        server.shutdown().await?;
        client.shutdown().await?;
        assert_eq!(state.active_dial_listeners.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[tokio::test]
    async fn audit_denial_precedes_invalid_argv_and_records_the_policy_code() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let server_home = FabricHome::new(temp.path().join("server"));
        let client_home = FabricHome::new(temp.path().join("client"));
        let server = FabricNode::start(server_home.clone()).await?;
        let client = FabricNode::start(client_home.clone()).await?;
        trust_test_peer_allowing(
            &server_home,
            &server,
            client.id(),
            "client",
            client.addr(),
            &["echo"],
        )
        .await?;
        trust_test_peer(&client_home, &client, server.id(), "server", server.addr()).await?;
        let path = client.state().dial_service("server", "exec").await?;
        let mut stream = UnixStream::connect(path).await?;
        // This is an invalid argv frame (far above the decoder's size bound).
        // Decoding it before the policy gate would fail instead of refusing.
        let _ = stream
            .write_all(b"\x01\xff\xff\xff\xffdenied-input-sentinel-2194")
            .await;
        let (message, exit) = tokio::time::timeout(Duration::from_secs(5), async {
            let mut message = String::new();
            loop {
                match exec::read_server_frame(&mut stream).await? {
                    Some(exec::ServerFrame::Error(error)) => message = error,
                    Some(exec::ServerFrame::Exit(code)) => {
                        break Ok::<_, anyhow::Error>((message, code));
                    }
                    Some(_) => {}
                    None => bail!("denied exec closed without a refusal"),
                }
            }
        })
        .await??;
        assert_eq!(exit, exec::EXIT_EXEC_DISABLED);
        assert!(message.contains("fabric:peer_not_permitted_for_service"));
        assert!(server.state().audit.drain(Duration::from_secs(3)).await);
        let records =
            crate::audit::read(server_home.root(), None, Some(&client.id().to_string()))?.records;
        let calls: Vec<_> = records
            .iter()
            .filter_map(|record| record.call())
            .filter(|record| record.service.as_deref() == Some("exec"))
            .collect();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].argv.is_none());
        assert_eq!(calls[0].name.as_deref(), Some("client"));
        assert_eq!(calls[0].outcome, Some(crate::audit::Outcome::Refused));
        assert_eq!(
            calls[0].code.as_deref(),
            Some("fabric:peer_not_permitted_for_service")
        );
        assert!(!serde_json::to_string(&records)?.contains("denied-input-sentinel-2194"));
        client.shutdown().await?;
        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn audit_exposure_resume_counts_unique_payload_and_records_child_cap_refusal()
    -> Result<()> {
        let temp = tempfile::tempdir()?;
        let server_home = FabricHome::new(temp.path().join("server"));
        let client_home = FabricHome::new(temp.path().join("client"));
        let server = FabricNode::start(server_home.clone()).await?;
        let client = FabricNode::start(client_home.clone()).await?;
        trust_test_peer_allowing(
            &server_home,
            &server,
            client.id(),
            "client",
            client.addr(),
            &["echo", "audit/stdio"],
        )
        .await?;
        trust_test_peer(&client_home, &client, server.id(), "server", server.addr()).await?;
        let script = temp.path().join("stdio.sh");
        fs::write(
            &script,
            b"cat; printf audit-output-sentinel-7314 >&2; exit 7\n",
        )?;
        server
            .expose_exec_ephemeral(
                "audit/stdio",
                vec!["/bin/sh".into(), script.to_string_lossy().into_owned()],
                1,
            )
            .await?;
        let path = client
            .state()
            .dial_with_options(
                "server",
                "audit/stdio",
                DialOptions {
                    queue_timeout_ms: 0,
                },
            )
            .await?;
        let mut first = UnixStream::connect(&path).await?;
        let payload = b"audit-stdin-sentinel-3541";
        first.write_all(payload).await?;
        let mut response = vec![0; payload.len()];
        tokio::time::timeout(Duration::from_secs(5), first.read_exact(&mut response)).await??;
        assert_eq!(response, payload);

        let mut excess = UnixStream::connect(&path).await?;
        let _ = excess.write_all(b"refused-stdin-sentinel-9613").await;
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), excess.read_to_end(&mut response)).await??;
        assert!(response.is_empty());
        // Hold the cap refusal to a stable connection, then exercise resume
        // of the admitted process with no new call during the debug drop.
        client.state().drop_tunnel_connections();
        first.write_all(b"after-resume").await?;
        let mut resumed = [0; 12];
        tokio::time::timeout(Duration::from_secs(10), first.read_exact(&mut resumed)).await??;
        assert_eq!(&resumed, b"after-resume");

        first.shutdown().await?;
        tokio::time::timeout(Duration::from_secs(5), first.read_to_end(&mut response)).await??;
        assert!(server.state().audit.drain(Duration::from_secs(5)).await);
        let records =
            crate::audit::read(server_home.root(), None, Some(&client.id().to_string()))?.records;
        let selected: Vec<_> = records
            .iter()
            .filter(|record| {
                record
                    .call()
                    .is_some_and(|call| call.service.as_deref() == Some("audit/stdio"))
            })
            .collect();
        let starts: Vec<_> = selected
            .iter()
            .filter_map(|record| match record {
                crate::audit::Record::ExecStart(call) => Some(call),
                _ => None,
            })
            .collect();
        let ends: Vec<_> = selected
            .iter()
            .filter_map(|record| match record {
                crate::audit::Record::ExecEnd(call) => Some(call),
                _ => None,
            })
            .collect();
        let refused: Vec<_> = selected
            .iter()
            .filter_map(|record| match record {
                crate::audit::Record::Refused(call) => Some(call),
                _ => None,
            })
            .collect();
        assert_eq!(starts.len(), 1, "resume started another process");
        assert_eq!(ends.len(), 1);
        assert_eq!(refused.len(), 1);
        assert_eq!(starts[0].session_id, ends[0].session_id);
        match ends[0].outcome {
            Some(crate::audit::Outcome::Ok) => assert_eq!(ends[0].exit_status, Some(7)),
            Some(crate::audit::Outcome::Cancelled) => {
                // Transport EOF can reap the session before child.wait wins
                // the race. kill() has reaped it, so retain that actual status.
                assert!(matches!(ends[0].exit_status, Some(7) | Some(137)));
            }
            ref outcome => panic!("unexpected exposed command outcome: {outcome:?}"),
        }
        assert_eq!(
            ends[0].bytes_in,
            (payload.len() + b"after-resume".len()) as u64
        );
        assert_eq!(
            ends[0].bytes_out,
            (payload.len() + b"after-resume".len() + b"audit-output-sentinel-7314".len()) as u64
        );
        assert!(refused[0].argv.is_none());
        assert_eq!(
            refused[0].code.as_deref(),
            Some("fabric:session_limit_reached")
        );
        let text = serde_json::to_string(&records)?;
        for secret in [
            "audit-stdin-sentinel-3541",
            "audit-output-sentinel-7314",
            "refused-stdin-sentinel-9613",
        ] {
            assert!(!text.contains(secret));
        }
        client.shutdown().await?;
        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn audit_shell_resume_keeps_one_start_and_end_without_keystrokes() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let server_home = FabricHome::new(temp.path().join("server"));
        let client_home = FabricHome::new(temp.path().join("client"));
        let server = start_shell_server(server_home.clone()).await?;
        let client = FabricNode::start(client_home.clone()).await?;
        trust_test_peer(&server_home, &server, client.id(), "client", client.addr()).await?;
        trust_test_peer(&client_home, &client, server.id(), "server", server.addr()).await?;
        let state = client.state();
        let path = state
            .dial_alpn(
                "server",
                shell::SHELL_PROTOCOL,
                shell::RESUMABLE_SHELL_ALPN.to_vec(),
                false,
            )
            .await?;
        let mut stream = UnixStream::connect(path).await?;
        let first = b"AUDIT_MARK=private-6942; printf '%s-%s\n' before drop\n";
        shell::write_client_stdin(&mut stream, first).await?;
        read_shell_marker(&mut stream, b"before-drop").await?;
        // Seeing the synced start before reconnect also proves that a live,
        // unfinished shell has an audit trace; it does not await process exit.
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let records =
                crate::audit::read(server_home.root(), None, Some(&client.id().to_string()))?
                    .records;
            if records
                .iter()
                .any(|record| matches!(record, crate::audit::Record::ShellStart(_)))
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "running shell never wrote its start"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        state.drop_tunnel_connections();
        let second = b"printf '%s-%s\n' $AUDIT_MARK survived\n";
        shell::write_client_stdin(&mut stream, second).await?;
        read_shell_marker(&mut stream, b"private-6942-survived").await?;
        shell::write_client_stdin(&mut stream, b"exit 9\n").await?;
        let code = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match shell::read_server_frame(&mut stream).await? {
                    Some(shell::ServerFrame::Exit(code)) => return Ok::<_, anyhow::Error>(code),
                    Some(shell::ServerFrame::Error(error)) => bail!("{error}"),
                    Some(_) => {}
                    None => bail!("shell closed without exit"),
                }
            }
        })
        .await??;
        assert_eq!(code, 9);
        assert!(server.state().audit.drain(Duration::from_secs(3)).await);
        let records =
            crate::audit::read(server_home.root(), None, Some(&client.id().to_string()))?.records;
        let starts: Vec<_> = records
            .iter()
            .filter_map(|record| match record {
                crate::audit::Record::ShellStart(call) => Some(call),
                _ => None,
            })
            .collect();
        let ends: Vec<_> = records
            .iter()
            .filter_map(|record| match record {
                crate::audit::Record::ShellEnd(call) => Some(call),
                _ => None,
            })
            .collect();
        assert_eq!(starts.len(), 1);
        assert_eq!(ends.len(), 1);
        assert_eq!(starts[0].session_id, ends[0].session_id);
        assert_eq!(ends[0].exit_status, Some(9));
        assert_eq!(
            ends[0].bytes_in,
            (first.len() + second.len() + b"exit 9\n".len()) as u64
        );
        assert!(ends[0].bytes_out > 0);
        assert!(starts[0].argv.is_none() && ends[0].argv.is_none());
        let text = serde_json::to_string(&records)?;
        assert!(!text.contains("private-6942") && !text.contains("AUDIT_MARK"));
        client.shutdown().await?;
        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn audit_rejected_handshake_flood_preserves_legitimate_exec_start_and_end() -> Result<()>
    {
        let temp = tempfile::tempdir()?;
        let server_home = FabricHome::new(temp.path().join("server"));
        let client_home = FabricHome::new(temp.path().join("client"));
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let records = output.clone();
        let mut first = true;
        let audit = crate::audit::Audit::with_sink(16, 65536, move |record| {
            if first {
                first = false;
                release_rx.recv().unwrap();
            }
            records.lock().unwrap().push(record.clone());
            Ok(())
        });
        let server = FabricNode::start_with_audit(
            server_home.clone(),
            DaemonOptions::default(),
            services::builtin(&server_home),
            Some(audit.clone()),
        )
        .await?;
        let client = FabricNode::start(client_home.clone()).await?;
        trust_test_peer(&server_home, &server, client.id(), "client", client.addr()).await?;
        trust_test_peer(&client_home, &client, server.id(), "server", server.addr()).await?;
        client.ping("server").await?;
        // Each endpoint has a different authenticated key. Also reject echo:
        // unrelated ALPNs must not consume audit capacity at all.
        for _ in 0..32 {
            let untrusted = Endpoint::builder(presets::N0)
                .relay_mode(iroh::RelayMode::Disabled)
                .bind()
                .await?;
            for alpn in [exec::EXEC_ALPN, BUILTIN_ECHO_ALPN] {
                let result = tokio::time::timeout(
                    Duration::from_secs(3),
                    untrusted.connect(server.addr(), alpn),
                )
                .await?;
                let text = match result {
                    Ok(connection) => format!(
                        "{}",
                        tokio::time::timeout(Duration::from_secs(3), connection.closed()).await?
                    ),
                    Err(error) => format!("{error:#}"),
                };
                assert!(text.contains("fabric:peer_not_in_allow_list"), "{text}");
            }
            untrusted.close().await;
        }
        assert_eq!(audit.status().dropped_records, 0);
        assert!(audit.status().queued_records <= 4);
        let path = client.state().dial_service("server", "exec").await?;
        let mut stream = UnixStream::connect(path).await?;
        exec::write_client_argv(
            &mut stream,
            &["/bin/sh".into(), "-c".into(), "printf ready".into()],
        )
        .await?;
        let (stdout, code) =
            tokio::time::timeout(Duration::from_secs(3), collect_exec(&mut stream)).await??;
        assert_eq!(stdout, b"ready");
        assert_eq!(code, 0);
        assert_eq!(audit.status().dropped_records, 0);
        release_tx.send(())?;
        assert!(audit.drain(Duration::from_secs(3)).await);
        let records = output.lock().unwrap();
        assert_eq!(
            records
                .iter()
                .filter(|r| matches!(r, crate::audit::Record::ExecStart(_)))
                .count(),
            1
        );
        assert_eq!(
            records
                .iter()
                .filter(|r| matches!(r, crate::audit::Record::ExecEnd(_)))
                .count(),
            1
        );
        assert!(
            records
                .iter()
                .filter_map(|r| r.call())
                .all(|r| r.service.as_deref() == Some("exec"))
        );
        drop(records);
        client.shutdown().await?;
        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn audit_stalled_writer_leaves_same_daemon_exec_and_echo_responsive() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let server_home = FabricHome::new(temp.path().join("server"));
        let client_home = FabricHome::new(temp.path().join("client"));
        let armed = Arc::new(AtomicBool::new(false));
        let sink_armed = armed.clone();
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let audit = crate::audit::Audit::with_sink(1, 65536, move |_| {
            if sink_armed.swap(false, Ordering::AcqRel) {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            }
            Ok(())
        });
        let server = FabricNode::start_with_audit(
            server_home.clone(),
            DaemonOptions::default(),
            services::builtin(&server_home),
            Some(audit.clone()),
        )
        .await?;
        let client = FabricNode::start(client_home.clone()).await?;
        trust_test_peer(&server_home, &server, client.id(), "client", client.addr()).await?;
        trust_test_peer(&client_home, &client, server.id(), "server", server.addr()).await?;
        client.ping("server").await?;
        assert!(audit.drain(Duration::from_secs(2)).await);
        let release = std::thread::spawn(move || {
            entered_rx.recv().unwrap();
            std::thread::sleep(Duration::from_secs(3));
            release_tx.send(()).unwrap();
        });
        armed.store(true, Ordering::Release);
        let began = Instant::now();
        let path = client.state().dial_service("server", "exec").await?;
        let mut stream = UnixStream::connect(path).await?;
        exec::write_client_argv(
            &mut stream,
            &["/bin/sh".into(), "-c".into(), "printf ready".into()],
        )
        .await?;
        let (output, code) =
            tokio::time::timeout(Duration::from_secs(1), collect_exec(&mut stream)).await??;
        assert_eq!(output, b"ready");
        assert_eq!(code, 0);
        // The writer still holds the first start. One queued end fills the
        // queue; another real call must fail open and surface both losses.
        let path = client.state().dial_service("server", "exec").await?;
        let mut second = UnixStream::connect(path).await?;
        exec::write_client_argv(
            &mut second,
            &["/bin/sh".into(), "-c".into(), "printf second".into()],
        )
        .await?;
        let (output, code) =
            tokio::time::timeout(Duration::from_secs(1), collect_exec(&mut second)).await??;
        assert_eq!(output, b"second");
        assert_eq!(code, 0);
        match server.state().status_response().await? {
            ControlResponse::Status {
                audit: Some(status),
                ..
            } => {
                assert_eq!(status.dropped_records, 2);
                assert_eq!(status.queued_records, 2);
            }
            response => panic!("missing live audit loss counter: {response:?}"),
        }
        for _ in 0..3 {
            tokio::time::timeout(Duration::from_millis(500), client.ping("server")).await??;
        }
        assert!(began.elapsed() < Duration::from_secs(2));
        assert!(!audit.drain(Duration::from_millis(20)).await);
        assert!(audit.status().queued_records > 0);
        tokio::task::spawn_blocking(move || release.join().unwrap()).await?;
        assert!(audit.drain(Duration::from_secs(2)).await);
        client.shutdown().await?;
        server.shutdown().await?;
        Ok(())
    }

    /// The sink blocks for three real seconds while the single runtime thread
    /// serves echo. Installing the sink directly makes the elapsed assertion fail.
    #[tokio::test]
    async fn blocked_validation_writer_does_not_delay_same_daemon_echo() -> Result<()> {
        use std::io::Write;
        struct SlowSink {
            entered: std::sync::mpsc::SyncSender<()>,
            release: std::sync::mpsc::Receiver<()>,
            first: bool,
        }
        impl Write for SlowSink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.first {
                    self.first = false;
                    self.entered.send(()).unwrap();
                    self.release.recv().unwrap();
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let temp = tempfile::tempdir()?;
        let server_home = FabricHome::new(temp.path().join("server"));
        let client_home = FabricHome::new(temp.path().join("client"));
        let server = FabricNode::start(server_home.clone()).await?;
        let client = FabricNode::start(client_home.clone()).await?;
        trust_test_peer(&server_home, &server, client.id(), "client", client.addr()).await?;
        trust_test_peer(&client_home, &client, server.id(), "server", server.addr()).await?;
        client.ping("server").await?;
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let (blocked_tx, blocked_rx) = std::sync::mpsc::sync_channel(1);
        let release = std::thread::spawn(move || {
            entered_rx.recv().unwrap();
            blocked_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_secs(3));
            release_tx.send(()).unwrap();
        });
        let writer = fabric_config::background_writer::BackgroundWriter::spawn(
            "test-validation",
            SlowSink {
                entered: entered_tx,
                release: release_rx,
                first: true,
            },
            16,
            4096,
        )?;
        let subscriber_writer = writer.clone();
        let subscriber = validation_subscriber(move || subscriber_writer.clone());
        let began = Instant::now();
        tracing::subscriber::with_default(subscriber, || tracing::info!("injected slow log sink"));
        tokio::task::spawn_blocking(move || blocked_rx.recv().unwrap()).await?;
        for _ in 0..3 {
            tokio::time::timeout(Duration::from_millis(500), client.ping("server")).await??;
        }
        assert!(
            began.elapsed() < Duration::from_secs(1),
            "log write stalled echo for {:?}",
            began.elapsed()
        );
        assert!(!writer.drain(Duration::from_millis(20)).await);
        tokio::task::spawn_blocking(move || release.join().unwrap()).await?;
        assert!(writer.drain(Duration::from_secs(1)).await);
        server.shutdown().await?;
        client.shutdown().await?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn one_shot_queue_uses_default_deadline_and_releases_cancelled_reservations() -> Result<()>
    {
        let queues = crate::dial_queue::DialQueues::default();
        let queue = queues.peer(iroh::SecretKey::generate().public());
        let slots = Arc::new(Semaphore::new(0));
        let cancel = CancellationToken::new();
        let reservation = ServiceDialReservation::reserve(&slots, Some(&queue))?;
        let waiting = tokio::spawn({
            let slots = slots.clone();
            let cancel = cancel.clone();
            async move { reservation.acquire(slots, &cancel).await }
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(
            crate::config::DEFAULT_DIAL_QUEUE_TIMEOUT_MS - 1,
        ))
        .await;
        assert!(!waiting.is_finished());
        tokio::time::advance(Duration::from_millis(1)).await;
        let error = match waiting.await? {
            Err(error) => error,
            Ok(_) => bail!("full daemon capacity did not expire"),
        };
        assert_eq!(
            fabric_config::error::code_of(&error),
            ErrorCode::SessionLimitReached
        );
        let reservation = ServiceDialReservation::reserve(&slots, Some(&queue))?;
        cancel.cancel();
        assert!(reservation.acquire(slots.clone(), &cancel).await?.is_none());
        slots.add_permits(1);
        let reservation = ServiceDialReservation::reserve(&slots, Some(&queue))?;
        let active = reservation
            .acquire(slots.clone(), &CancellationToken::new())
            .await?;
        assert!(active.is_some());
        drop(active);
        assert_eq!(slots.available_permits(), 1);
        Ok(())
    }

    /// Removing a one-shot rendezvous after accept must not discard a call
    /// waiting for the same daemon budget used by generic dial listeners.
    #[tokio::test]
    async fn one_shot_exec_and_shell_wait_for_capacity_without_sharing_sockets() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let server_home = FabricHome::new(temp.path().join("server"));
        let client_home = FabricHome::new(temp.path().join("client"));
        let server = FabricNode::start(server_home.clone()).await?;
        let client = FabricNode::start(client_home.clone()).await?;
        trust_test_peer(&server_home, &server, client.id(), "client", client.addr()).await?;
        trust_test_peer(&client_home, &client, server.id(), "server", server.addr()).await?;
        let state = client.state();
        let held = state
            .dial_slots
            .clone()
            .acquire_many_owned(state.dial_slots.available_permits() as u32)
            .await?;
        let mut paths = HashSet::new();
        let mut calls = tokio::task::JoinSet::new();
        for index in 0..4 {
            let service = if index % 2 == 0 { "exec" } else { "shell" };
            let path = state.dial_service("server", service).await?;
            assert!(paths.insert(path.clone()), "calls shared a rendezvous");
            let mut stream = UnixStream::connect(&path).await?;
            calls.spawn(async move {
                let expected = format!("queued{index}");
                let command = format!("printf '{expected}'; exit {index}");
                let (output, code) = if service == "exec" {
                    exec::write_client_argv(&mut stream, &["/bin/sh".into(), "-c".into(), command])
                        .await?;
                    collect_exec(&mut stream).await?
                } else {
                    shell::write_client_stdin(&mut stream, format!("{command}\n").as_bytes())
                        .await?;
                    let mut output = Vec::new();
                    let code = loop {
                        match shell::read_server_frame(&mut stream).await? {
                            Some(shell::ServerFrame::Output(bytes)) => output.extend(bytes),
                            Some(shell::ServerFrame::Exit(code)) => break code,
                            Some(shell::ServerFrame::Error(error)) => bail!("{error}"),
                            Some(shell::ServerFrame::Status(_)) => {}
                            None => bail!("queued shell closed without exit status"),
                        }
                    };
                    (output, code)
                };
                assert_eq!(code, index);
                assert!(String::from_utf8_lossy(&output).contains(&expected));
                Ok::<_, anyhow::Error>(())
            });
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while state.active_dial_listeners.load(Ordering::SeqCst) != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        assert!(paths.iter().all(|path| !path.exists()));
        assert!(state.dial_sockets.lock().await.is_empty());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), calls.join_next())
                .await
                .is_err(),
            "one-shot call ended while daemon capacity was still occupied"
        );
        drop(held);
        tokio::time::timeout(Duration::from_secs(15), async {
            while let Some(result) = calls.join_next().await {
                result??;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        server.shutdown().await?;
        client.shutdown().await?;
        Ok(())
    }

    /// All calls obtain their rendezvous before any connects. Reusing the
    /// deterministic peer/protocol path fails the uniqueness check, even when
    /// scheduling happens to hide the original connect/unlink race.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn one_shot_concurrent_exec_and_shell_calls_keep_their_own_output() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let client_home = FabricHome::new(temp.path().join("client"));
        let client = FabricNode::start(client_home.clone()).await?;
        let state = client.state();
        // Exercise rendezvous isolation above the unrelated 32-handler and
        // 16-session defaults, without changing either production limit.
        state.dial_slots.add_permits(64);
        let mut servers = Vec::new();
        for label in ["peer-a", "peer-b"] {
            let home = FabricHome::new(temp.path().join(label));
            let server = FabricNode::start_with_daemon_options(
                home.clone(),
                DaemonOptions {
                    server_session_max_total: Some(128),
                    server_session_max_per_peer: Some(128),
                    ..DaemonOptions::default()
                },
            )
            .await?;
            trust_test_peer(&home, &server, client.id(), "client", client.addr()).await?;
            trust_test_peer(&client_home, &client, server.id(), label, server.addr()).await?;
            servers.push(server);
        }
        for _ in 0..2 {
            for service in ["exec", "shell"] {
                for mixed in [false, true] {
                    let barrier = Arc::new(tokio::sync::Barrier::new(50));
                    let mut calls = tokio::task::JoinSet::new();
                    for index in 0..50 {
                        let state = state.clone();
                        let barrier = barrier.clone();
                        calls.spawn(async move {
                            let peer = if mixed && index % 2 == 1 {
                                "peer-b"
                            } else {
                                "peer-a"
                            };
                            let path = state.dial_service(peer, service).await?;
                            barrier.wait().await;
                            let mut stream = UnixStream::connect(&path).await?;
                            let command = format!("printf 'out%03d' {index}; exit {}", index % 7);
                            let (output, code) = if service == "exec" {
                                exec::write_client_argv(
                                    &mut stream,
                                    &["/bin/sh".into(), "-c".into(), command],
                                )
                                .await?;
                                collect_exec(&mut stream).await?
                            } else {
                                shell::write_client_stdin(
                                    &mut stream,
                                    format!("{command}\n").as_bytes(),
                                )
                                .await?;
                                let mut output = Vec::new();
                                let code = loop {
                                    match shell::read_server_frame(&mut stream).await? {
                                        Some(shell::ServerFrame::Output(bytes)) => {
                                            output.extend(bytes)
                                        }
                                        Some(shell::ServerFrame::Exit(code)) => break code,
                                        Some(shell::ServerFrame::Error(error)) => bail!("{error}"),
                                        Some(shell::ServerFrame::Status(_)) => {}
                                        None => bail!("shell closed without exit status"),
                                    }
                                };
                                (output, code)
                            };
                            assert_eq!(code, index % 7);
                            let expected = format!("out{index:03}");
                            if service == "exec" {
                                assert_eq!(output, expected.as_bytes());
                            } else {
                                assert!(
                                    String::from_utf8_lossy(&output).contains(&expected),
                                    "shell output: {:?}",
                                    String::from_utf8_lossy(&output)
                                );
                            }
                            Ok::<_, anyhow::Error>(path)
                        });
                    }
                    let paths = tokio::time::timeout(Duration::from_secs(30), async {
                        let mut paths = HashSet::new();
                        while let Some(result) = calls.join_next().await {
                            paths.insert(result??);
                        }
                        Ok::<_, anyhow::Error>(paths)
                    })
                    .await??;
                    assert_eq!(paths.len(), 50, "commands shared a rendezvous path");
                    assert!(paths.iter().all(|path| !path.exists()));
                    assert!(state.dial_sockets.lock().await.is_empty());
                    assert_eq!(state.active_dial_listeners.load(Ordering::SeqCst), 0);
                    assert_eq!(fs::read_dir(client_home.root().join("dials"))?.count(), 0);
                }
            }
        }
        for server in servers {
            server.shutdown().await?;
        }
        client.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn one_shot_unused_sockets_expire_and_shutdown_removes_pending_ones() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let home = FabricHome::new(temp.path());
        let mut peers = PeerBook::default();
        peers.add(
            iroh::SecretKey::generate().public(),
            Some("peer".into()),
            None,
        );
        peers.save(&home)?;
        let node = FabricNode::start(home.clone()).await?;
        let state = node.state();
        for service in ["exec", "shell"] {
            let socket = state.dial_service("peer", service).await?;
            assert!(socket.exists());
            tokio::time::pause();
            tokio::time::advance(ONE_SHOT_DIAL_WAIT + Duration::from_millis(1)).await;
            // Join the accept task rather than race its cleanup after advance.
            let tasks = std::mem::take(&mut *state.one_shot_dials.lock().await);
            for task in tasks {
                task.await?;
            }
            tokio::time::resume();
            assert!(!socket.exists());
            assert!(UnixStream::connect(&socket).await.is_err());
            assert_eq!(state.active_dial_listeners.load(Ordering::SeqCst), 0);
        }
        let exec = state.dial_service("peer", "exec").await?;
        let shell = state.dial_service("peer", "shell").await?;
        node.shutdown().await?;
        assert!(!exec.exists() && !shell.exists());
        assert_eq!(state.active_dial_listeners.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[tokio::test]
    async fn one_shot_service_dials_preserve_shared_git_and_persisted_exec_dials() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let home = FabricHome::new(temp.path());
        let mut peers = PeerBook::default();
        peers.add(
            iroh::SecretKey::generate().public(),
            Some("peer".into()),
            None,
        );
        peers.save(&home)?;
        let node = FabricNode::start(home).await?;
        let state = node.state();
        let git = state.dial_service("peer", "git").await?;
        assert_eq!(state.dial_service("peer", "git").await?, git);
        let persisted = state.dial("peer", exec::EXEC_PROTOCOL).await?;
        assert_eq!(state.dial("peer", exec::EXEC_PROTOCOL).await?, persisted);
        let command = state.dial_service("peer", "exec").await?;
        assert_ne!(command, persisted);
        assert!(git.exists() && persisted.exists() && command.exists());
        assert_eq!(state.dial_sockets.lock().await.len(), 2);
        node.shutdown().await?;
        assert!(!git.exists() && !persisted.exists() && !command.exists());
        Ok(())
    }

    #[test]
    fn one_shot_startup_sweep_preserves_shared_dials_and_other_files() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let home = FabricHome::new(temp.path());
        home.prepare()?;
        let dir = home.root().join("dials");
        let stale = dir.join("once-0123456789abcdef.sock");
        let shared = dir.join("12345678-0123456789abcdef.sock");
        let other = dir.join("once-not-a-nonce.sock");
        let regular = dir.join("once-fedcba9876543210.sock");
        let directory = dir.join("once-aaaaaaaaaaaaaaaa.sock");
        fs::create_dir(&directory)?;
        // std sockets do not require a Tokio runtime for this startup test.
        let _stale = std::os::unix::net::UnixListener::bind(&stale)?;
        let _shared = std::os::unix::net::UnixListener::bind(&shared)?;
        let _other = std::os::unix::net::UnixListener::bind(&other)?;
        fs::write(&regular, b"keep")?;
        sweep_one_shot_dials(&home);
        assert!(!stale.exists());
        assert!(shared.exists() && other.exists() && regular.exists() && directory.exists());
        Ok(())
    }

    #[test]
    fn one_shot_startup_sweep_tolerates_missing_or_unreadable_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let home = FabricHome::new(temp.path());
        sweep_one_shot_dials(&home); // No dials directory yet.
        let dir = home.root().join("dials");
        fs::write(&dir, b"not a directory")?;
        sweep_one_shot_dials(&home); // Deterministic read_dir error on both OSes.
        assert_eq!(fs::read(&dir)?, b"not a directory");
        Ok(())
    }

    #[tokio::test]
    async fn command_flags_cannot_open_machine_services() -> Result<()> {
        let server_dir = tempfile::tempdir()?;
        let server_home = FabricHome::new(server_dir.path());
        let server = FabricNode::start_with_daemon_options(
            server_home.clone(),
            DaemonOptions {
                allow_shell: true,
                allow_exec: true,
                ..DaemonOptions::default()
            },
        )
        .await?;

        let peer_book = server.state.peer_book.read().await;
        assert!(!peer_book.grants_service("shell"));
        assert!(!peer_book.grants_service("exec"));
        drop(peer_book);

        server.shutdown().await?;
        Ok(())
    }

    /// Two mutually trusting nodes, the shape every probe test needs.
    async fn probe_pair(
        root: &std::path::Path,
    ) -> Result<(FabricNode, FabricNode, FabricHome, FabricHome)> {
        let server_home = FabricHome::new(root.join("server"));
        let client_home = FabricHome::new(root.join("client"));
        let server = FabricNode::start(server_home.clone()).await?;
        let client = FabricNode::start(client_home.clone()).await?;
        trust_test_peer(&server_home, &server, client.id(), "client", client.addr()).await?;
        trust_test_peer(&client_home, &client, server.id(), "server", server.addr()).await?;
        Ok((server, client, server_home, client_home))
    }

    /// A trusted peer id that resolves but can never be reached, so a probe has
    /// to fall through to its deadline rather than answering quickly.
    async fn unroutable_peer(home: &FabricHome, node: &FabricNode, name: &str) -> Result<String> {
        let mut peers = PeerBook::load(home)?;
        peers.add_with_allow(
            iroh::SecretKey::generate().public(),
            Some(name.to_string()),
            None,
            Some(vec!["echo".to_string()]),
        );
        peers.save(home)?;
        node.state().reload_peers().await?;
        Ok(name.to_string())
    }

    async fn trust_test_peer(
        home: &FabricHome,
        node: &FabricNode,
        id: EndpointId,
        name: &str,
        addr: EndpointAddr,
    ) -> Result<()> {
        trust_test_peer_allowing(
            home,
            node,
            id,
            name,
            addr,
            &[
                "shell",
                "exec",
                "sync",
                "echo",
                "send-file",
                "audit/echo",
                "audit/sink",
                "test/reused/1",
            ],
        )
        .await
    }

    /// Trust `id` for exactly the named services, so a test can model a peer
    /// whose grant leaves a built-in out.
    async fn trust_test_peer_allowing(
        home: &FabricHome,
        node: &FabricNode,
        id: EndpointId,
        name: &str,
        addr: EndpointAddr,
        allow: &[&str],
    ) -> Result<()> {
        let mut peers = PeerBook::load(home)?;
        peers.add_with_allow(
            id,
            Some(name.to_string()),
            Some(addr),
            Some(allow.iter().map(|service| (*service).to_string()).collect()),
        );
        peers.save(home)?;
        node.state().reload_peers().await
    }

    async fn start_shell_server(home: FabricHome) -> Result<FabricNode> {
        FabricNode::start_with_options(home, true).await
    }

    async fn collect_exec(stream: &mut UnixStream) -> Result<(Vec<u8>, i32)> {
        let mut stdout = Vec::new();
        loop {
            match exec::read_server_frame(stream).await? {
                Some(exec::ServerFrame::Stdout(bytes)) => stdout.extend_from_slice(&bytes),
                Some(exec::ServerFrame::Stderr(_)) => {}
                Some(exec::ServerFrame::Error(error)) => bail!("{error}"),
                Some(exec::ServerFrame::Exit(code)) => return Ok((stdout, code)),
                None => bail!("exec closed without an exit frame"),
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn daemon_lease_rejects_concurrent_owner_and_allows_stale_file() {
        let temp = tempfile::tempdir().unwrap();
        let home = FabricHome::new(temp.path());
        home.prepare().unwrap();
        std::fs::write(home.root().join("run/daemon.lock"), b"stale-pid\n").unwrap();
        let stale = DaemonLease::acquire(&home).unwrap();
        drop(stale);
        let first = DaemonLease::acquire(&home).unwrap();
        assert!(!daemon_lock_available(&home).unwrap());
        assert!(DaemonLease::acquire(&home).is_err());
        drop(first);
        assert!(daemon_lock_available(&home).unwrap());
        assert!(DaemonLease::acquire(&home).is_ok());
    }

    #[test]
    fn restart_down_decision_requires_status_failure_and_free_lease() {
        assert!(!restart_down_decision(false, false));
        assert!(restart_down_decision(false, true));
        assert!(!restart_down_decision(true, true));
    }

    /// A network-change notice on a healthy machine must not disturb a working
    /// shell.
    ///
    /// The regression this pins was live and visible: the notice fires
    /// constantly on an idle laptop, 449 times in one day with an identical
    /// unchanged reason each time, and the handler used to drop every tunnel
    /// connection on every one of them. A held remote shell was therefore
    /// interrupted about every 76 seconds indefinitely, resuming each time and
    /// so looking like a flaky network rather than self-inflicted churn.
    #[tokio::test]
    async fn repeated_network_changes_do_not_disturb_a_live_resumable_shell() -> Result<()> {
        let server_dir = tempfile::tempdir()?;
        let client_dir = tempfile::tempdir()?;
        let server_home = FabricHome::new(server_dir.path());
        let client_home = FabricHome::new(client_dir.path());
        let server = start_shell_server(server_home.clone()).await?;
        let client = FabricNode::start(client_home.clone()).await?;
        trust_test_peer(&server_home, &server, client.id(), "client", client.addr()).await?;
        trust_test_peer(&client_home, &client, server.id(), "server", server.addr()).await?;

        let state = client.state();
        let socket = state
            .dial_alpn(
                "server",
                shell::SHELL_PROTOCOL,
                shell::RESUMABLE_SHELL_ALPN.to_vec(),
                false,
            )
            .await?;
        let mut shell_stream = UnixStream::connect(&socket).await?;

        // Mark this PTY, so a silently replaced session is detectable.
        shell::write_client_stdin(
            &mut shell_stream,
            b"MARK=original; printf '%s-%s\n' before change\n",
        )
        .await?;
        read_shell_marker(&mut shell_stream, b"before-change").await?;

        let drops_before = *state.tunnel_drop_tx.borrow();
        for _ in 0..5 {
            state
                .rehome_after_network_change("test: healthy no-op notice", true)
                .await;
        }
        let drops_after = *state.tunnel_drop_tx.borrow();
        assert_eq!(
            drops_before, drops_after,
            "a healthy network-change notice must not close working tunnels"
        );

        // The same PTY is still there, still holding the shell variable it set
        // before the notices, so nothing was torn down and re-established.
        shell::write_client_stdin(&mut shell_stream, b"printf '%s-%s\n' $MARK survived\n").await?;
        read_shell_marker(&mut shell_stream, b"original-survived").await?;

        // Positive control. The check above is an equality, which would also
        // hold if the counter simply could not move here — a watch send with no
        // receivers is silently a no-op. Prove the probe works before trusting
        // what it did not observe.
        state.drop_tunnel_connections();
        assert!(
            *state.tunnel_drop_tx.borrow() > drops_after,
            "the tunnel-drop probe never moves, so the check above proved nothing"
        );

        client.shutdown().await?;
        server.shutdown().await?;
        Ok(())
    }

    /// The retention default is a decided value, so pin it.
    ///
    /// It is derived from the job: retention must outlast a month-long trip so a
    /// fault in week one is still readable on return, plus margin for the gap
    /// before anyone looks. Changing it should require changing this assertion
    /// and saying why.
    #[test]
    fn log_retention_default_outlasts_a_month_long_trip() {
        assert_eq!(DEFAULT_LOG_RETENTION_DAYS, 45);
        assert!(
            DEFAULT_LOG_RETENTION_DAYS > 31,
            "retention must exceed a month-long trip or an early fault is deleted \
             before anyone returns to the machine to investigate it"
        );
        assert_eq!(resolve_log_retention_days(None), Some(45));
    }

    /// An explicit 0 restores the old unbounded behaviour, on purpose.
    #[test]
    fn zero_days_disables_deletion() {
        assert_eq!(resolve_log_retention_days(Some("0")), None);
    }

    #[test]
    fn an_override_is_honoured() {
        assert_eq!(resolve_log_retention_days(Some("7")), Some(7));
        assert_eq!(resolve_log_retention_days(Some("  7  ")), Some(7));
    }

    /// A typo must not silently restore unbounded growth.
    ///
    /// Failing open here would be the worst outcome: nobody is at this machine's
    /// keyboard, so the defect would return unnoticed and look like the fix
    /// never worked.
    #[test]
    fn an_unparseable_override_falls_back_to_the_bound_not_to_unbounded() {
        for bad in ["", "  ", "lots", "-1", "9999999999999999999999", "7d"] {
            assert_eq!(
                resolve_log_retention_days(Some(bad)),
                Some(DEFAULT_LOG_RETENTION_DAYS),
                "{bad:?} must fall back to the bound, never to unbounded"
            );
        }
    }

    /// The counters must move because the real notice path ran.
    ///
    /// The store has its own unit tests, and they prove only that the store
    /// counts what it is told. They cannot catch the failure that matters here:
    /// a daemon that never calls it. So this drives a real shell over two real
    /// daemons, takes its transport away, and reads the counters back through
    /// the same control response an operator would use.
    #[tokio::test]
    async fn a_real_shell_loss_and_resume_moves_the_durable_counters() -> Result<()> {
        let server_dir = tempfile::tempdir()?;
        let client_dir = tempfile::tempdir()?;
        let server_home = FabricHome::new(server_dir.path());
        let client_home = FabricHome::new(client_dir.path());
        let server = start_shell_server(server_home.clone()).await?;
        let client = FabricNode::start(client_home.clone()).await?;
        trust_test_peer(&server_home, &server, client.id(), "client", client.addr()).await?;
        trust_test_peer(&client_home, &client, server.id(), "server", server.addr()).await?;

        let state = client.state();
        let telemetry = state.telemetry();
        let socket = state
            .dial_alpn(
                "server",
                shell::SHELL_PROTOCOL,
                shell::RESUMABLE_SHELL_ALPN.to_vec(),
                false,
            )
            .await?;
        let mut shell_stream = UnixStream::connect(&socket).await?;
        shell::write_client_stdin(
            &mut shell_stream,
            b"MARK=original; printf '%s-%s\n' before drop\n",
        )
        .await?;
        read_shell_marker(&mut shell_stream, b"before-drop").await?;

        // The negative control, and it runs BEFORE the loss on purpose. A
        // counter that was already at 1 would make the assertion below pass
        // without the drop having done anything.
        assert!(
            telemetry
                .peer("server")
                .is_none_or(|stats| stats.losses == 0),
            "a healthy shell must record no loss; the later count would prove nothing"
        );

        state.drop_tunnel_connections();

        let deadline = Instant::now() + Duration::from_secs(30);
        let recorded = loop {
            if let Some(stats) = telemetry.peer("server")
                && stats.resumes >= 1
            {
                break stats;
            }
            if Instant::now() >= deadline {
                let seen = telemetry.peer("server");
                panic!("the shell never recorded a resume within 30s; counters: {seen:?}");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };

        assert_eq!(
            recorded.losses, 1,
            "one dropped transport is one loss, however many retries it took"
        );
        assert_eq!(recorded.resumes, 1);
        assert!(
            recorded.reconnect_attempts >= 1,
            "a loss that resumed must have taken at least one attempt"
        );
        assert_eq!(
            recorded.reconnect.samples, 1,
            "the reconnect must be measured, not merely counted"
        );
        assert!(
            recorded.reconnect.max_micros > 0,
            "a measured reconnect cannot take zero time"
        );

        // The same PTY, so this counted a genuine resume of the original
        // session rather than a silent replacement that would also look like
        // a resume from the outside.
        shell::write_client_stdin(&mut shell_stream, b"printf '%s-%s\n' $MARK survived\n").await?;
        read_shell_marker(&mut shell_stream, b"original-survived").await?;

        // And the operator-facing read carries it, not just the in-process store.
        let response = state.reachability_status_response().await?;
        match response {
            ControlResponse::ReachabilityStatus {
                connection_telemetry,
                ..
            } => {
                let reported = connection_telemetry
                    .get("server")
                    .expect("the control response must carry the peer's counters");
                assert_eq!(reported.losses, 1);
                assert_eq!(reported.resumes, 1);
            }
            other => panic!("unexpected response: {other:?}"),
        }

        client.shutdown().await?;
        server.shutdown().await?;
        Ok(())
    }

    /// Peer recovery must not close a tunnel that belongs to another peer.
    #[tokio::test]
    async fn peer_recovery_never_closes_other_tunnels() -> Result<()> {
        let home_dir = tempfile::tempdir()?;
        let home = FabricHome::new(home_dir.path());
        let node = FabricNode::start(home.clone()).await?;
        let state = node.state();

        // Stand in for a live tunnel. The drop signal is a watch channel, and a
        // send with no receivers fails and leaves the value untouched, so
        // without this subscription the probe below could never move and the
        // test would fail for the wrong reason.
        let _tunnel = state.tunnel_drop_rx();

        let absent = iroh::SecretKey::generate().public();
        let drops_before = *state.tunnel_drop_tx.borrow();
        state
            .recover_unreachable_peer(absent, "absent-peer", 100, Instant::now())
            .await;
        let drops_after = *state.tunnel_drop_tx.borrow();
        assert_eq!(drops_after, drops_before);

        node.shutdown().await?;
        Ok(())
    }

    /// Read framed shell output until `marker` appears.
    async fn read_shell_marker<R>(stream: &mut R, marker: &[u8]) -> Result<()>
    where
        R: tokio::io::AsyncRead + Unpin,
    {
        let mut seen = Vec::new();
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                match shell::read_server_frame(stream).await? {
                    Some(shell::ServerFrame::Output(bytes)) => {
                        seen.extend_from_slice(&bytes);
                        if seen.windows(marker.len()).any(|window| window == marker) {
                            return Ok(());
                        }
                    }
                    Some(shell::ServerFrame::Status(_)) => {}
                    Some(shell::ServerFrame::Error(error)) => bail!("shell error: {error}"),
                    Some(shell::ServerFrame::Exit(code)) => bail!("shell exited: {code}"),
                    None => bail!(
                        "shell stream closed before {:?}; saw {:?}",
                        String::from_utf8_lossy(marker),
                        String::from_utf8_lossy(&seen)
                    ),
                }
            }
        })
        .await
        .with_context(|| {
            format!(
                "timed out waiting for {:?}",
                String::from_utf8_lossy(marker)
            )
        })?
    }

    /// One peer's rejected handshakes must not delay accepting a healthy peer.
    ///
    /// The accept loop used to wait on a single shared failure record before it
    /// called accept at all, and every handler charged that same record. So an
    /// untrusted peer hammering the door escalated a delay that healthy peers
    /// then queued behind. Per-connection outcomes now bound nothing but their own
    /// diagnostics.
    #[tokio::test]
    async fn rejected_inbound_connections_do_not_delay_a_healthy_peer() -> Result<()> {
        let server_dir = tempfile::tempdir()?;
        let good_dir = tempfile::tempdir()?;
        let server_home = FabricHome::new(server_dir.path());
        let good_home = FabricHome::new(good_dir.path());
        let server = FabricNode::start(server_home.clone()).await?;
        let good = FabricNode::start(good_home.clone()).await?;
        trust_test_peer(&server_home, &server, good.id(), "good", good.addr()).await?;
        trust_test_peer(&good_home, &good, server.id(), "server", server.addr()).await?;

        // Baseline the healthy path before adding pressure. The assertion below is
        // relative to this, because any gate on the accept loop must add at least
        // one whole backoff step on top of a normal accept.
        good.state().ping("server").await?;
        let started = Instant::now();
        good.state().ping("server").await?;
        let baseline = started.elapsed();

        // An untrusted endpoint: its handshakes are genuinely rejected by the
        // allow-list, so these are real inbound failures and not simulated ones.
        let intruder = Endpoint::bind(iroh::endpoint::presets::N0).await?;
        intruder.online().await;
        for _ in 0..6 {
            // Drive each rejection to completion, so any escalation the old code
            // would have recorded has definitely been recorded before we measure.
            let attempt = intruder.connect(server.addr(), BUILTIN_ECHO_ALPN).await;
            if let Ok(connection) = attempt {
                let _ = connection.open_bi().await;
                connection.close(0u32.into(), b"done");
            }
        }

        // The healthy peer is let in without queueing behind that.
        let started = Instant::now();
        good.state().ping("server").await?;
        let waited = started.elapsed();
        assert!(
            waited < baseline + INCOMING_FAILURE_INITIAL_BACKOFF,
            "a healthy peer waited {waited:?} behind another peer's rejected handshakes, \
             against a {baseline:?} baseline; a gate on the accept loop would add at \
             least one {INCOMING_FAILURE_INITIAL_BACKOFF:?} step"
        );

        intruder.close().await;
        good.shutdown().await?;
        server.shutdown().await?;
        Ok(())
    }

    /// A reconnecting session must not block the recycle that could restore it.
    ///
    /// This is the deadlock direction of the same guard: if a session whose
    /// transport is down still pinned the endpoint, then the endpoint could never
    /// be rebuilt, and rebuilding it may be exactly what lets that session
    /// reconnect. The guard is therefore held per-attach, not per-session.
    #[tokio::test]
    async fn a_reconnecting_session_does_not_block_the_recycle() -> Result<()> {
        let server_dir = tempfile::tempdir()?;
        let client_dir = tempfile::tempdir()?;
        let server_home = FabricHome::new(server_dir.path());
        let client_home = FabricHome::new(client_dir.path());
        let server = start_shell_server(server_home.clone()).await?;
        let client = FabricNode::start(client_home.clone()).await?;
        trust_test_peer(&server_home, &server, client.id(), "client", client.addr()).await?;
        trust_test_peer(&client_home, &client, server.id(), "server", server.addr()).await?;

        let state = client.state();
        let socket = state
            .dial_alpn(
                "server",
                shell::SHELL_PROTOCOL,
                shell::RESUMABLE_SHELL_ALPN.to_vec(),
                false,
            )
            .await?;
        let mut shell_stream = UnixStream::connect(&socket).await?;
        shell::write_client_stdin(&mut shell_stream, b"printf '%s-%s\n' recon up\n").await?;
        read_shell_marker(&mut shell_stream, b"recon-up").await?;
        assert_eq!(state.client_attaches.attached(), 1);

        // Take the transport away and keep it away, so the session is genuinely
        // between attaches rather than momentarily so. Stopping the peer is the
        // deterministic way to do that: dropping the tunnel alone lets the client
        // reattach within about 100ms and the window would be a race.
        server.shutdown().await?;

        // While it is reconnecting, the guard must be down.
        let unheld = tokio::time::timeout(Duration::from_secs(20), async {
            while state.client_attaches.attached() > 0 {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await;
        assert!(
            unheld.is_ok(),
            "a session between attaches must not hold the recycle guard"
        );

        // And the recycle it might need is therefore allowed.
        let generation = state.endpoint_handle().generation;
        let outcome = state
            .recycle_endpoint_if_generation(generation, "reconnecting session")
            .await?;
        assert!(
            matches!(outcome, EndpointRecycleOutcome::Recycled),
            "a reconnecting session must not block the recycle, got {outcome:?}"
        );

        drop(shell_stream);
        client.shutdown().await?;
        Ok(())
    }

    /// A half-closed local input releases the recycle guard, and the session
    /// still delivers its remaining remote output across the recycle that
    /// releasing allowed.
    ///
    /// This is the correction to a wrong assumption of mine. I first released the
    /// guard when the whole attach returned, on the reasoning that a closed local
    /// socket meant no user was left to protect. Two things were wrong with that.
    /// The attach can stay up for a long time after the local side is done —
    /// measured at over 40 seconds on Linux, with the server still reporting the
    /// session attached, which pinned the endpoint-recycle guard for that whole
    /// window and made endpoint repair impossible. And a client that has finished
    /// SENDING may still be READING: a half-close is not a close, so the session
    /// must keep working after the guard is released.
    #[tokio::test]
    async fn half_closed_local_input_releases_guard_and_still_delivers_output() -> Result<()> {
        let server_dir = tempfile::tempdir()?;
        let client_dir = tempfile::tempdir()?;
        let server_home = FabricHome::new(server_dir.path());
        let client_home = FabricHome::new(client_dir.path());
        let server = start_shell_server(server_home.clone()).await?;
        let client = FabricNode::start(client_home.clone()).await?;
        trust_test_peer(&server_home, &server, client.id(), "client", client.addr()).await?;
        trust_test_peer(&client_home, &client, server.id(), "server", server.addr()).await?;

        let state = client.state();
        let socket = state
            .dial_alpn(
                "server",
                shell::SHELL_PROTOCOL,
                shell::RESUMABLE_SHELL_ALPN.to_vec(),
                false,
            )
            .await?;
        let shell_stream = UnixStream::connect(&socket).await?;
        let (mut read_half, mut write_half) = shell_stream.into_split();

        shell::write_client_stdin(&mut write_half, b"printf '%s-%s\n' shell up\n").await?;
        read_shell_marker(&mut read_half, b"shell-up").await?;

        // PROOF 1: a live bidirectional local client blocks the recycle.
        assert_eq!(state.client_attaches.attached(), 1);
        let generation = state.endpoint_handle().generation;
        let outcome = tokio::time::timeout(
            Duration::from_secs(30),
            state.recycle_endpoint_if_generation(generation, "half-close: still bidirectional"),
        )
        .await
        .context("the refused recycle did not return within 30s")??;
        assert!(
            matches!(outcome, EndpointRecycleOutcome::SessionsAttached { .. }),
            "a live bidirectional local client must block the recycle, got {outcome:?}"
        );

        // Queue work whose output arrives AFTER the local input is finished, then
        // half-close: stop sending, keep reading.
        shell::write_client_stdin(
            &mut write_half,
            b"sleep 1; printf '%s-%s\n' delayed output\n",
        )
        .await?;
        write_half.shutdown().await?;
        drop(write_half);

        // PROOF 2: local input EOF releases the guard, without waiting for the
        // remote teardown that on Linux may not have happened at all.
        //
        // The bound is deliberately far below the remote's completion time. The
        // queued command sleeps for a second before it prints, so the session
        // cannot possibly have finished tearing down inside this window, and a
        // release observed here can only have come from local-input EOF. Without
        // that reasoning the check is not load-bearing at all: on macOS the remote
        // tears down in about 300ms, so a generous timeout passes either way, which
        // is exactly how I first failed to notice this assertion proved nothing.
        let release_bound = Duration::from_millis(500);
        let release_started = Instant::now();
        let released = tokio::time::timeout(release_bound, async {
            while state.client_attaches.attached() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            released.is_ok(),
            "local input EOF must release the recycle guard within {release_bound:?} \
             regardless of remote teardown; still held after {:?}",
            release_started.elapsed()
        );

        // The recycle that releasing allowed now proceeds.
        let outcome = tokio::time::timeout(
            Duration::from_secs(30),
            state.recycle_endpoint_if_generation(generation, "half-close: input finished"),
        )
        .await
        .context("the permitted recycle did not return within 30s")??;
        assert!(
            matches!(outcome, EndpointRecycleOutcome::Recycled),
            "with local input finished the recycle must proceed, got {outcome:?}"
        );

        // PROOF 3: the half-closed reader still receives the delayed output, and
        // receives it exactly once, across the recycle it just permitted.
        let mut seen = Vec::new();
        let read_result = tokio::time::timeout(Duration::from_secs(45), async {
            loop {
                match shell::read_server_frame(&mut read_half).await {
                    Ok(Some(shell::ServerFrame::Output(bytes))) => seen.extend_from_slice(&bytes),
                    Ok(Some(shell::ServerFrame::Exit(_))) | Ok(None) => return Ok(()),
                    Ok(Some(shell::ServerFrame::Status(_))) => {}
                    Ok(Some(shell::ServerFrame::Error(error))) => {
                        return Err(anyhow::anyhow!("shell error: {error}"));
                    }
                    Err(error) => return Err(error),
                }
                if count_occurrences(&seen, b"delayed-output") > 0 {
                    // Keep draining briefly to catch a duplicate rather than
                    // returning at the first sighting.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        })
        .await;
        let text = String::from_utf8_lossy(&seen).into_owned();
        let occurrences = count_occurrences(&seen, b"delayed-output");
        assert_eq!(
            occurrences, 1,
            "delayed output must arrive exactly once across the recycle, saw {occurrences} in {text:?} (read result: {read_result:?})"
        );

        tokio::time::timeout(Duration::from_secs(30), client.shutdown())
            .await
            .context("the client daemon did not shut down within 30s")??;
        tokio::time::timeout(Duration::from_secs(30), server.shutdown())
            .await
            .context("the server daemon did not shut down within 30s")??;
        Ok(())
    }

    fn count_occurrences(haystack: &[u8], needle: &[u8]) -> usize {
        if needle.is_empty() || haystack.len() < needle.len() {
            return 0;
        }
        haystack
            .windows(needle.len())
            .filter(|w| *w == needle)
            .count()
    }

    /// One peer's success must not clear another peer's failure record on the
    /// same ALPN.
    ///
    /// record_success removes a key, so if inbound records are not keyed per peer
    /// then any peer completing a connection wipes every other peer's diagnostic
    /// history for that protocol. That is what happened before identity.peer was
    /// assigned: every record landed on <unidentified> and they all shared one
    /// entry.
    ///
    /// Both endpoints here are TRUSTED and use the same ALPN, because that is the
    /// only arrangement that exercises the clearing path. An earlier version of
    /// this test used a failing untrusted peer as the second party, which never
    /// calls record_success and so never tested the boundary it claimed to.
    #[tokio::test]
    async fn one_peers_success_does_not_clear_another_peers_inbound_record() -> Result<()> {
        let server_dir = tempfile::tempdir()?;
        let server_home = FabricHome::new(server_dir.path());
        let server = FabricNode::start(server_home.clone()).await?;
        let state = server.state();

        let failing = Endpoint::bind(iroh::endpoint::presets::N0).await?;
        let succeeding = Endpoint::bind(iroh::endpoint::presets::N0).await?;
        failing.online().await;
        succeeding.online().await;
        trust_test_peer(
            &server_home,
            &server,
            failing.id(),
            "peer-failing",
            failing.addr(),
        )
        .await?;
        trust_test_peer(
            &server_home,
            &server,
            succeeding.id(),
            "peer-succeeding",
            succeeding.addr(),
        )
        .await?;

        let failing_key = BackoffKey {
            peer: failing.id().to_string(),
            alpn: String::from_utf8_lossy(BUILTIN_ECHO_ALPN).to_string(),
        };
        let succeeding_key = BackoffKey {
            peer: succeeding.id().to_string(),
            alpn: String::from_utf8_lossy(BUILTIN_ECHO_ALPN).to_string(),
        };

        // Peer A fails after a completed handshake. The echo handler propagates
        // its errors, so closing before opening a stream fails accept_bi.
        for _ in 0..3 {
            if let Ok(connection) = failing.connect(server.addr(), BUILTIN_ECHO_ALPN).await {
                connection.close(0u32.into(), b"no stream");
                connection.closed().await;
            }
        }

        // A's record exists and is keyed on A. This is also the check that fails
        // when identity.peer is not assigned, printing <unidentified>.
        let recorded = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let keys: Vec<BackoffKey> = state
                    .incoming_failures
                    .states
                    .lock()
                    .await
                    .keys()
                    .cloned()
                    .collect();
                if !keys.is_empty() {
                    return keys;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .context("no inbound failure was ever recorded")?;
        assert!(
            recorded.contains(&failing_key),
            "a failure after a completed handshake must be keyed on its peer; \
             recorded {recorded:?}, expected {failing_key:?}"
        );

        // Peer B now completes a full echo round trip, which is the success that
        // used to wipe A's record.
        let handled_before = state.builtin_echo_hits();
        let nonce = [7u8; 32];
        let connection = succeeding.connect(server.addr(), BUILTIN_ECHO_ALPN).await?;
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(&nonce).await?;
        send.finish()?;
        let echoed = recv.read_to_end(nonce.len() + 1).await?;
        assert_eq!(echoed, nonce, "peer B's echo must actually have succeeded");
        connection.close(0u32.into(), b"done");
        connection.closed().await;

        // Wait for the server to have actually run B's handler. A success leaves
        // no record of its own, so there is nothing in the record set to wait on:
        // an earlier draft waited for "B has no record", which was true before B
        // was ever processed and made this whole check vacuous. The echo counter
        // is the observable that B's handler ran.
        tokio::time::timeout(Duration::from_secs(20), async {
            while state.builtin_echo_hits() <= handled_before {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .context("peer B's echo was never handled by the server")?;
        // Then let the success be recorded, which happens after the handler
        // returns.
        tokio::time::sleep(Duration::from_secs(1)).await;

        // THE BOUNDARY: B succeeded, and A's record is untouched.
        let after: Vec<BackoffKey> = state
            .incoming_failures
            .states
            .lock()
            .await
            .keys()
            .cloned()
            .collect();
        assert!(
            after.contains(&failing_key),
            "peer B's success cleared peer A's record: {after:?}"
        );
        assert!(
            !after.contains(&succeeding_key),
            "peer B succeeded, so it must hold no failure record: {after:?}"
        );

        succeeding.close().await;
        failing.close().await;
        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn flag_off_backpressure_reserves_handler_before_accept() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let home = FabricHome::new(dir.path());
        let server = FabricNode::start(home.clone()).await?;
        let trusted = Endpoint::bind(presets::N0).await?;
        trust_test_peer(&home, &server, trusted.id(), "trusted", trusted.addr()).await?;
        let state = server.state();
        assert!(state.runtime_peers.is_none());
        // The accept loop already owns one ordinary slot. Reserve the rest,
        // then let its one pending accept become a long-lived trusted handler.
        let slots = state
            .incoming_slots
            .clone()
            .acquire_many_owned((MAX_INCOMING_HANDLERS - 1) as u32)
            .await?;
        let connection = tokio::time::timeout(
            Duration::from_secs(3),
            trusted.connect(server.addr(), BUILTIN_ECHO_ALPN),
        )
        .await??;
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(b"queued").await?;
        assert_eq!(state.incoming_slots.available_permits(), 0);
        assert_eq!(
            state.handshake_slots.available_permits(),
            MAX_INCOMING_HANDLERS
        );
        let next = trusted.connect(server.addr(), BUILTIN_ECHO_ALPN);
        tokio::pin!(next);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut next)
                .await
                .is_err(),
            "flag-off accepted another handshake with every ordinary slot held"
        );
        drop(slots);
        let next = tokio::time::timeout(Duration::from_secs(3), next).await??;
        next.close(0u32.into(), b"done");
        send.finish()?;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), recv.read_to_end(16),).await??,
            b"queued"
        );
        connection.close(0u32.into(), b"done");
        trusted.close().await;
        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn runtime_ordinary_saturation_has_no_waiting_handshaken_connections() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let home = FabricHome::new(dir.path());
        let server = FabricNode::start_with_daemon_options(
            home.clone(),
            DaemonOptions {
                runtime_peers: true,
                ..DaemonOptions::default()
            },
        )
        .await?;
        let trusted = Endpoint::bind(presets::N0).await?;
        trust_test_peer(&home, &server, trusted.id(), "trusted", trusted.addr()).await?;
        let state = server.state();
        let _slots = state
            .incoming_slots
            .clone()
            .acquire_many_owned(MAX_INCOMING_HANDLERS as u32)
            .await?;
        let mut attempts = tokio::task::JoinSet::new();
        for _ in 0..(MAX_INCOMING_HANDLERS * 2) {
            let trusted = trusted.clone();
            let addr = server.addr();
            attempts.spawn(async move {
                if let Ok(connection) = trusted.connect(addr, BUILTIN_ECHO_ALPN).await {
                    tokio::time::timeout(Duration::from_secs(3), connection.closed()).await?;
                }
                Ok::<_, anyhow::Error>(())
            });
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(result) = attempts.join_next().await {
                result??;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        // All ordinary connections were refused, not parked holding handshakes.
        // Only the loop's pending accept can retain a handshake slot.
        let _barrier = tokio::time::timeout(
            Duration::from_secs(3),
            state
                .handshake_slots
                .clone()
                .acquire_many_owned((MAX_INCOMING_HANDLERS - 1) as u32),
        )
        .await??;
        // Pairing must still be accepted while ordinary capacity remains zero.
        let pairing = trusted
            .connect(server.addr(), crate::runtime_peers::pairing::PAIR_ALPN)
            .await?;
        pairing.close(0u32.into(), b"done");
        trusted.close().await;
        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn rotating_pairing_identities_share_one_failure_record() {
        let backoff = FailureBackoff::new(
            INCOMING_FAILURE_INITIAL_BACKOFF,
            INCOMING_FAILURE_MAX_BACKOFF,
            FAILURE_LOG_INTERVAL,
        );
        for seed in 0..64u8 {
            let identity = IncomingIdentity {
                alpn: Some(
                    String::from_utf8_lossy(crate::runtime_peers::pairing::PAIR_ALPN).into_owned(),
                ),
                peer: Some(
                    iroh::SecretKey::from_bytes(&[seed; 32])
                        .public()
                        .to_string(),
                ),
            };
            backoff
                .record_failure_for_diagnostics(
                    &identity.backoff_key(),
                    "test pairing failure",
                    &"refused",
                )
                .await;
        }
        let records = backoff.states.lock().await;
        assert_eq!(records.len(), 1);
        assert!(records.contains_key(&BackoffKey::dial(
            "<pairing>",
            crate::runtime_peers::pairing::PAIR_ALPN,
        )));
    }

    #[tokio::test]
    async fn saturated_pairing_capacity_preserves_trusted_service_connections() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let home = FabricHome::new(dir.path());
        let server = FabricNode::start_with_daemon_options(
            home.clone(),
            DaemonOptions {
                runtime_peers: true,
                ..DaemonOptions::default()
            },
        )
        .await?;
        let trusted = Endpoint::bind(presets::N0).await?;
        trust_test_peer(&home, &server, trusted.id(), "trusted", trusted.addr()).await?;
        let state = server.state();
        // Deterministically hold both dedicated pairing pools. Wire clients
        // without credentials intentionally expire after three seconds and
        // cannot serve as stable capacity leases on slow CI runners.
        let _connection_capacity = state.pairing_gate.reserve_connection_capacity_for_test();
        let _handler_capacity = state
            .pairing_slots
            .clone()
            .acquire_many_owned(pairing::MAX_CONNECTIONS as u32)
            .await?;
        assert_eq!(
            state.incoming_slots.available_permits(),
            MAX_INCOMING_HANDLERS
        );
        // Trusted work must proceed while both pairing pools remain saturated.
        tokio::time::timeout(Duration::from_secs(3), async {
            let connection = trusted.connect(server.addr(), BUILTIN_ECHO_ALPN).await?;
            let (mut send, mut recv) = connection.open_bi().await?;
            send.write_all(b"trusted").await?;
            send.finish()?;
            assert_eq!(recv.read_to_end(8).await?, b"trusted");
            assert_eq!(state.pairing_slots.available_permits(), 0);
            connection.close(0u32.into(), b"done");
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        trusted.close().await;
        server.shutdown().await?;
        Ok(())
    }

    /// Sustained inbound failure must stay bounded in both concurrency and log
    /// volume.
    ///
    /// Removing the accept gate must not trade a delay for an unbounded spin, so
    /// this is the control for that: handlers stay inside the semaphore's capacity
    /// and the failure log keeps suppressing instead of emitting a line each time.
    #[tokio::test]
    async fn sustained_inbound_failure_stays_bounded() -> Result<()> {
        let server_dir = tempfile::tempdir()?;
        let server_home = FabricHome::new(server_dir.path());
        let server = FabricNode::start_with_daemon_options(
            server_home.clone(),
            DaemonOptions {
                runtime_peers: true,
                ..DaemonOptions::default()
            },
        )
        .await?;
        let state = server.state();

        let intruder = Endpoint::bind(iroh::endpoint::presets::N0).await?;
        intruder.online().await;

        let mut peak_in_flight = 0usize;
        for _ in 0..24 {
            let attempt = intruder.connect(server.addr(), BUILTIN_ECHO_ALPN).await;
            if let Ok(connection) = attempt {
                let _ = connection.open_bi().await;
                connection.close(0u32.into(), b"done");
            }
            peak_in_flight = peak_in_flight.max(
                MAX_INCOMING_HANDLERS.saturating_sub(state.handshake_slots.available_permits()),
            );
        }

        assert!(
            peak_in_flight <= MAX_INCOMING_HANDLERS,
            "in-flight handlers {peak_in_flight} exceeded the semaphore capacity"
        );

        // Log pressure: the suppression window is doing its job rather than
        // emitting one line per rejection.
        let records = state.incoming_failures.states.lock().await;
        let logged_and_suppressed: Vec<_> = records
            .values()
            .map(|record| (record.consecutive_failures, record.suppressed))
            .collect();
        drop(records);
        if let Some((failures, suppressed)) = logged_and_suppressed
            .iter()
            .copied()
            .max_by_key(|(failures, _)| *failures)
        {
            assert!(
                failures <= 1 || suppressed > 0,
                "repeated inbound failures must be rate-limited: {failures} failures, {suppressed} suppressed"
            );
        }

        intruder.close().await;
        server.shutdown().await?;
        Ok(())
    }

    /// The whole audit in one place: two peers, two concurrent sessions of
    /// different kinds, and every notice class fired at them.
    ///
    /// Each disruption was found and fixed separately, so this exists to catch a
    /// future one that only shows up with more than one peer or more than one
    /// session in flight — the shape none of the single-session tests can see.
    #[tokio::test]
    async fn concurrent_sessions_survive_every_healthy_notice() -> Result<()> {
        let client_dir = tempfile::tempdir()?;
        let shell_dir = tempfile::tempdir()?;
        let echo_dir = tempfile::tempdir()?;
        let client_home = FabricHome::new(client_dir.path());
        let shell_home = FabricHome::new(shell_dir.path());
        let echo_home = FabricHome::new(echo_dir.path());
        let client = FabricNode::start(client_home.clone()).await?;
        let shell_peer = start_shell_server(shell_home.clone()).await?;
        let echo_peer = FabricNode::start(echo_home.clone()).await?;

        for (home, node, name) in [
            (&shell_home, &shell_peer, "shell-peer"),
            (&echo_home, &echo_peer, "echo-peer"),
        ] {
            trust_test_peer(home, node, client.id(), "client", client.addr()).await?;
            trust_test_peer(&client_home, &client, node.id(), name, node.addr()).await?;
        }

        // Session one: a resumable shell to the first peer.
        let state = client.state();
        let shell_socket = state
            .dial_alpn(
                "shell-peer",
                shell::SHELL_PROTOCOL,
                shell::RESUMABLE_SHELL_ALPN.to_vec(),
                false,
            )
            .await?;
        let mut shell_stream = UnixStream::connect(&shell_socket).await?;
        shell::write_client_stdin(
            &mut shell_stream,
            b"MARK=session-one; printf '%s-%s\n' shell up\n",
        )
        .await?;
        read_shell_marker(&mut shell_stream, b"shell-up").await?;

        // Session two: a generic dial to a different peer, carrying raw bytes.
        let echo_socket_path = echo_dir.path().join("echo.sock");
        let echo_listener = UnixListener::bind(&echo_socket_path)?;
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        echo_peer.expose("audit/echo", echo_socket_path).await?;
        let dial_socket = state
            .dial_alpn("echo-peer", "audit/echo", b"audit/echo".to_vec(), false)
            .await?;
        let mut dial = UnixStream::connect(&dial_socket).await?;
        dial.write_all(b"dial-up-").await?;
        let mut echoed = [0u8; 8];
        tokio::time::timeout(Duration::from_secs(20), dial.read_exact(&mut echoed)).await??;
        assert_eq!(&echoed, b"dial-up-");

        assert_eq!(
            state.client_attaches.attached(),
            2,
            "both concurrent sessions must be counted"
        );
        let drops_before = *state.tunnel_drop_tx.borrow();
        let generation_before = state.endpoint_handle().generation;

        // Every notice class, in turn, none of which describes a broken endpoint.
        for _ in 0..3 {
            state
                .rehome_after_network_change("audit: healthy no-op notice", true)
                .await;
        }
        state
            .rehome_after_network_change("audit: route update", true)
            .await;
        // One peer away while the other answers: cheap recovery, no teardown.
        state
            .recover_unreachable_peer(
                iroh::SecretKey::generate().public(),
                "absent",
                3,
                Instant::now(),
            )
            .await;
        // And a recycle attempt, which is what a failed health poll ends in.
        let outcome = state
            .recycle_endpoint_if_generation(generation_before, "audit: health poll")
            .await?;
        assert!(
            matches!(outcome, EndpointRecycleOutcome::SessionsAttached { .. }),
            "live sessions must hold off the recycle, got {outcome:?}"
        );

        assert_eq!(
            *state.tunnel_drop_tx.borrow(),
            drops_before,
            "no healthy notice may close a tunnel"
        );
        assert_eq!(
            state.endpoint_handle().generation,
            generation_before,
            "no healthy notice may rebuild the endpoint"
        );

        // Both sessions are the same sessions, not fresh replacements.
        shell::write_client_stdin(&mut shell_stream, b"printf '%s-%s\n' $MARK alive\n").await?;
        read_shell_marker(&mut shell_stream, b"session-one-alive").await?;
        dial.write_all(b"still-ok").await?;
        tokio::time::timeout(Duration::from_secs(20), dial.read_exact(&mut echoed)).await??;
        assert_eq!(
            &echoed, b"still-ok",
            "the generic dial must still carry exact bytes"
        );

        // POSITIVE CONTROL: the drop probe used above can actually move.
        state.drop_tunnel_connections();
        assert!(
            *state.tunnel_drop_tx.borrow() > drops_before,
            "the tunnel-drop probe never moves, so the checks above proved nothing"
        );

        client.shutdown().await?;
        shell_peer.shutdown().await?;
        echo_peer.shutdown().await?;
        Ok(())
    }

    /// A generic dial's reconnect telemetry must reach the log and nothing else.
    ///
    /// The event names are the contract an operator greps for, so pin them here
    /// rather than discovering they changed while reading a live incident.
    #[test]
    fn generic_dial_notices_log_every_event_and_encode_nothing() {
        let notices = generic_dial_notices(
            "peer-a".to_string(),
            "pty-remote".to_string(),
            tunnel::ClientAttachGauge::new(),
            ConnectionRecorder::new(
                Arc::new(TelemetryStore::ephemeral()),
                Arc::new(StdRwLock::new(HashMap::new())),
            ),
        );
        for event in [
            tunnel::ClientConnectionEvent::Reconnecting {
                attempt: 3,
                delay: Duration::from_millis(250),
                error: "connection lost".to_string(),
            },
            tunnel::ClientConnectionEvent::Resumed,
            tunnel::ClientConnectionEvent::Failed {
                error: "session expired".to_string(),
            },
        ] {
            assert!(
                notices.encode_for_test(&event).is_none(),
                "a generic dial must never have bytes written into its stream"
            );
        }
    }

    /// A live GENERIC dial must block a recycle too, and must receive no
    /// injected bytes while doing so.
    ///
    /// The gauge rides the notices mechanism, which on the shell path also writes
    /// status frames into the local stream. A generic dial carries raw bytes for
    /// somebody else's protocol, so the same mechanism must stay silent here or
    /// it corrupts the stream it is trying to describe.
    #[tokio::test]
    async fn live_generic_dial_blocks_recycle_without_injecting_bytes() -> Result<()> {
        let server_dir = tempfile::tempdir()?;
        let client_dir = tempfile::tempdir()?;
        let server_home = FabricHome::new(server_dir.path());
        let client_home = FabricHome::new(client_dir.path());
        let server = FabricNode::start(server_home.clone()).await?;
        let client = FabricNode::start(client_home.clone()).await?;
        trust_test_peer(&server_home, &server, client.id(), "client", client.addr()).await?;
        trust_test_peer(&client_home, &client, server.id(), "server", server.addr()).await?;

        // An echo service behind a plain exposure: raw bytes, no framing.
        let echo_socket = server_dir.path().join("echo.sock");
        let echo_listener = UnixListener::bind(&echo_socket)?;
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        server.expose("audit/echo", echo_socket.clone()).await?;

        let state = client.state();
        let socket = state
            .dial_alpn("server", "audit/echo", b"audit/echo".to_vec(), false)
            .await?;
        let mut dial = UnixStream::connect(&socket).await?;
        dial.write_all(b"ping-one").await?;
        let mut echoed = [0u8; 8];
        tokio::time::timeout(Duration::from_secs(20), dial.read_exact(&mut echoed)).await??;
        assert_eq!(
            &echoed, b"ping-one",
            "the generic dial must round-trip raw bytes untouched"
        );

        assert_eq!(
            state.client_attaches.attached(),
            1,
            "a live generic dial must register an attach"
        );
        let generation = state.endpoint_handle().generation;
        let outcome = state
            .recycle_endpoint_if_generation(generation, "audit: live generic dial")
            .await?;
        assert!(
            matches!(outcome, EndpointRecycleOutcome::SessionsAttached { .. }),
            "a live generic dial must block the recycle, got {outcome:?}"
        );

        // Still raw, still exact: the notices mechanism wrote nothing into it.
        dial.write_all(b"ping-two").await?;
        tokio::time::timeout(Duration::from_secs(20), dial.read_exact(&mut echoed)).await??;
        assert_eq!(
            &echoed, b"ping-two",
            "a generic dial must never receive injected status bytes"
        );

        client.shutdown().await?;
        server.shutdown().await?;
        Ok(())
    }

    /// An attached OUTBOUND session must block an endpoint recycle, and a
    /// session that is not attached must not.
    ///
    /// The guard reads the store of sessions we SERVE, so before the gauge it saw
    /// nothing at all while this machine held a working shell out to a peer:
    /// measured as served sessions=0, attaches=0, verdict None, and the recycle
    /// went ahead and bumped the generation from 0 to 1 underneath a live shell.
    /// That is the common case on a laptop, where every shell is outbound.
    ///
    /// The negative control matters as much as the positive one. A session stuck
    /// reconnecting because the local endpoint is broken must not hold off the
    /// recycle that would repair it, or a disruption bug becomes a deadlock.
    #[tokio::test]
    async fn attached_outbound_session_blocks_recycle_and_a_dead_one_does_not() -> Result<()> {
        let server_dir = tempfile::tempdir()?;
        let client_dir = tempfile::tempdir()?;
        let server_home = FabricHome::new(server_dir.path());
        let client_home = FabricHome::new(client_dir.path());
        let server = start_shell_server(server_home.clone()).await?;
        let client = FabricNode::start(client_home.clone()).await?;
        trust_test_peer(&server_home, &server, client.id(), "client", client.addr()).await?;
        trust_test_peer(&client_home, &client, server.id(), "server", server.addr()).await?;

        let state = client.state();
        let socket = state
            .dial_alpn(
                "server",
                shell::SHELL_PROTOCOL,
                shell::RESUMABLE_SHELL_ALPN.to_vec(),
                false,
            )
            .await?;
        let mut shell_stream = UnixStream::connect(&socket).await?;
        shell::write_client_stdin(&mut shell_stream, b"printf '%s-%s\n' out bound\n").await?;
        read_shell_marker(&mut shell_stream, b"out-bound").await?;

        // POSITIVE CONTROL. Nothing is served here, so this is entirely the
        // outbound gauge doing the work.
        let served = state.tunnel_sessions.stats().await;
        assert_eq!(
            served.active_sessions + served.active_attaches,
            0,
            "the client serves nothing; this test must exercise the outbound path"
        );
        assert_eq!(
            state.client_attaches.attached(),
            1,
            "a live outbound shell must register exactly one attach"
        );
        let generation = state.endpoint_handle().generation;
        let outcome = state
            .recycle_endpoint_if_generation(generation, "audit: attached outbound session")
            .await?;
        assert!(
            matches!(outcome, EndpointRecycleOutcome::SessionsAttached { .. }),
            "an attached outbound session must block the recycle, got {outcome:?}"
        );
        assert_eq!(
            state.endpoint_handle().generation,
            generation,
            "a blocked recycle must not bump the endpoint generation"
        );

        // The shell is untouched by the refused recycle.
        shell::write_client_stdin(&mut shell_stream, b"printf '%s-%s\n' still here\n").await?;
        read_shell_marker(&mut shell_stream, b"still-here").await?;

        // NEGATIVE CONTROL. Drop the local end so the outbound session goes away,
        // then prove the endpoint is recyclable again.
        drop(shell_stream);
        let released = tokio::time::timeout(Duration::from_secs(20), async {
            while state.client_attaches.attached() > 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        assert!(
            released.is_ok(),
            "the gauge must release when an outbound session ends, or a recycle can never run again"
        );
        let outcome = state
            .recycle_endpoint_if_generation(generation, "audit: no outbound session")
            .await?;
        assert!(
            matches!(outcome, EndpointRecycleOutcome::Recycled),
            "with nothing attached the recycle must proceed, got {outcome:?}"
        );

        client.shutdown().await?;
        server.shutdown().await?;
        Ok(())
    }

    /// The SERVER must stop counting a session as attached once the client's
    /// local end goes away.
    ///
    /// The test above proves the client releases its own gauge. It says nothing
    /// about the far end, and the far end is what pins the server's endpoint.
    /// This asserts the far end, on a quiet tunnel so no remote output can end
    /// the session by a second route.
    ///
    /// **This is NOT a regression guard for issue 32, and it was wrong to
    /// present it as one.** Issue 32 lives in the branch where the local read
    /// returns an ERROR, and dropping a `UnixStream` in-process closes it
    /// cleanly, so both platforms take the EOF branch here. I confirmed that on
    /// Linux CI twice: with the pre-fix teardown restored, this test passed,
    /// first with a shell and then with this quiet tunnel. Reaching the error
    /// branch needs an abrupt close such as a killed process or an RST, which is
    /// how the original trace produced it.
    ///
    /// The real guard for issue 32 is
    /// `tunnel::tests::an_abrupt_local_close_reports_the_end_just_like_a_clean_eof`,
    /// which injects the ending directly and therefore fails on every platform
    /// when the defect is present. What this test still earns is the healthy
    /// path: a clean local close must detach the session on the server promptly,
    /// and that must not regress.
    #[tokio::test]
    async fn a_clean_local_close_detaches_a_quiet_session_on_the_server_too() -> Result<()> {
        let server_dir = tempfile::tempdir()?;
        let client_dir = tempfile::tempdir()?;
        let server_home = FabricHome::new(server_dir.path());
        let client_home = FabricHome::new(client_dir.path());
        let server = FabricNode::start(server_home.clone()).await?;
        let client = FabricNode::start(client_home.clone()).await?;
        trust_test_peer(&server_home, &server, client.id(), "client", client.addr()).await?;
        trust_test_peer(&client_home, &client, server.id(), "server", server.addr()).await?;

        // A sink: it reads and never writes back. Anything it echoed would give
        // the teardown a second route and mask exactly what this test isolates.
        let sink_socket = server_dir.path().join("sink.sock");
        let sink_listener = UnixListener::bind(&sink_socket)?;
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = sink_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    while let Ok(read) = stream.read(&mut buf).await {
                        if read == 0 {
                            break;
                        }
                    }
                });
            }
        });
        server.expose("audit/sink", sink_socket.clone()).await?;

        let client_state = client.state();
        let server_state = server.state();
        let socket = client_state
            .dial_alpn("server", "audit/sink", b"audit/sink".to_vec(), false)
            .await?;
        let mut dial = UnixStream::connect(&socket).await?;
        dial.write_all(b"open-the-session").await?;

        // POSITIVE CONTROL. Prove the server really is holding an attach before
        // asserting that it lets one go, or a server that never counted the
        // session would pass the real check for the wrong reason.
        let attached = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if server_state.tunnel_sessions.stats().await.active_attaches > 0 {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        assert!(
            attached.is_ok(),
            "the server never counted the quiet session as attached, so this test \
             could not observe it detaching either"
        );

        drop(dial);

        // Bounded well under the 40s stall and well over the ~53ms healthy case,
        // so this fails on the defect and does not flake on a slow machine.
        let detached = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if server_state.tunnel_sessions.stats().await.active_attaches == 0 {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        assert!(
            detached.is_ok(),
            "the server still counts the session as attached 20s after the client \
             dropped its local end; a finished session pins the server's endpoint"
        );

        client.shutdown().await?;
        server.shutdown().await?;
        Ok(())
    }

    /// The direct exposure wire, frozen byte for byte.
    ///
    /// A client outside fabric can reach an exposed service with nothing but an
    /// iroh endpoint: connect with the exposure's name as the ALPN, open one
    /// stream, and speak the tunnel frames. That makes these bytes a
    /// compatibility surface (docs/tunnel-wire.md), and this test is such a
    /// client. Every byte it sends or expects is written out here rather than
    /// produced by the tunnel codec, so a change that moves the encoder and the
    /// decoder together, and keeps fabric talking to itself, still fails here.
    #[tokio::test]
    async fn the_direct_exposure_wire_is_frozen() -> Result<()> {
        const PROTOCOL: &str = "test/wire/1";
        const SESSION: [u8; 16] = [0xa5; 16];

        let server_dir = tempfile::tempdir()?;
        let server_home = FabricHome::new(server_dir.path());
        let server = FabricNode::start(server_home.clone()).await?;

        // The service answers only after its request ends: it reads to EOF,
        // writes back what it read, and closes. So its reply can arrive only if
        // the client's Close was delivered to it as a half-close.
        let echo_socket = server_dir.path().join("echo.sock");
        let echo_listener = UnixListener::bind(&echo_socket)?;
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    if stream.read_to_end(&mut request).await.is_ok() {
                        let _ = stream.write_all(&request).await;
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });
        server.expose(PROTOCOL, echo_socket).await?;

        let client = Endpoint::bind(iroh::endpoint::presets::N0).await?;
        trust_test_peer_allowing(
            &server_home,
            &server,
            client.id(),
            "wire-client",
            client.addr(),
            &[PROTOCOL],
        )
        .await?;

        let connection = client.connect(server.addr(), PROTOCOL.as_bytes()).await?;
        let (mut send, mut recv) = connection.open_bi().await?;

        // Hello: kind 1, length 25, the session id, recv_next 0, resume 0.
        let mut hello = vec![0x01, 0x00, 0x00, 0x00, 0x19];
        hello.extend_from_slice(&SESSION);
        hello.extend_from_slice(&[0; 8]);
        hello.push(0x00);
        send.write_all(&hello).await?;

        // The server answers with the same Hello and then, before any data, a
        // cumulative Ack of nothing.
        let mut expected = hello.clone();
        expected.extend_from_slice(&[0x03, 0x00, 0x00, 0x00, 0x08]);
        expected.extend_from_slice(&[0; 8]);
        let mut opening = vec![0; expected.len()];
        tokio::time::timeout(Duration::from_secs(10), recv.read_exact(&mut opening))
            .await
            .context("the server did not answer the Hello within 10s")??;
        assert_eq!(opening, expected, "the server's Hello, then Ack 0");

        // The request "ping" as Data at offset 0, then Close at offset 4.
        send.write_all(&[
            0x02, 0x00, 0x00, 0x00, 0x0c, 0, 0, 0, 0, 0, 0, 0, 0, b'p', b'i', b'n', b'g',
        ])
        .await?;
        send.write_all(&[0x04, 0x00, 0x00, 0x00, 0x08, 0, 0, 0, 0, 0, 0, 0, 4])
            .await?;

        // Read up to the server's Close. Its Data must run contiguously from
        // offset 0, and its Acks must come to cover the four bytes sent.
        let mut reply = Vec::new();
        let mut acked = 0u64;
        let server_close = loop {
            let (kind, payload) = read_wire_frame(&mut recv).await?;
            match kind {
                0x02 => {
                    let offset = u64::from_be_bytes(payload[..8].try_into()?);
                    assert_eq!(
                        offset,
                        reply.len() as u64,
                        "the server's Data is contiguous"
                    );
                    reply.extend_from_slice(&payload[8..]);
                }
                0x03 => {
                    acked = acked.max(u64::from_be_bytes(payload[..].try_into()?));
                }
                0x04 => break u64::from_be_bytes(payload[..].try_into()?),
                other => panic!("unexpected frame kind {other} before the server's Close"),
            }
        };
        assert_eq!(reply, b"ping");
        assert_eq!(server_close, 4, "the server's Close names its final offset");
        assert_eq!(acked, 4, "the server acknowledged the whole request");

        // Acknowledge the reply. Both directions are now closed and fully
        // acknowledged, so the server drops the session and the connection. The
        // client may see the stream end or the connection close; both mean the
        // same here, and no bytes follow the Close either way.
        send.write_all(&[0x03, 0x00, 0x00, 0x00, 0x08, 0, 0, 0, 0, 0, 0, 0, 4])
            .await?;
        assert_nothing_follows(&mut recv, "Close").await?;
        let server_state = server.state();
        let drained = tokio::time::timeout(Duration::from_secs(10), async {
            while server_state.tunnel_sessions.stats().await.total_sessions > 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        assert!(
            drained.is_ok(),
            "the server kept a session that both sides closed and acknowledged"
        );

        // A resume of a session the server does not hold is answered with an
        // Error frame, kind 5, and then the end of the stream. Its text is a
        // diagnostic, not part of the contract.
        let connection = client.connect(server.addr(), PROTOCOL.as_bytes()).await?;
        let (mut send, mut recv) = connection.open_bi().await?;
        let mut resume = vec![0x01, 0x00, 0x00, 0x00, 0x19];
        resume.extend_from_slice(&[0x5a; 16]);
        resume.extend_from_slice(&[0; 8]);
        resume.push(0x01);
        send.write_all(&resume).await?;
        let (kind, message) = read_wire_frame(&mut recv).await?;
        assert_eq!(kind, 0x05, "a refused Hello is answered with Error");
        // Its text starts with the stable token (docs/errors.md); the words
        // after it are a diagnostic.
        let message = String::from_utf8(message)?;
        assert!(
            message.starts_with("fabric:session_expired ") && message.len() > 23,
            "{message:?}"
        );
        assert_nothing_follows(&mut recv, "Error").await?;

        client.close().await;
        server.shutdown().await?;
        Ok(())
    }

    /// Both refusals on the direct wire close with 403 and a reason that
    /// starts with its code's token, followed by the sentence older clients
    /// match (docs/errors.md).
    #[tokio::test]
    async fn direct_wire_refusals_carry_their_code_before_the_old_text() -> Result<()> {
        const PROTOCOL: &str = "test/wire/refusals";
        let server_dir = tempfile::tempdir()?;
        let server_home = FabricHome::new(server_dir.path());
        let server = FabricNode::start(server_home.clone()).await?;
        let socket = server_dir.path().join("refusals.sock");
        let _listener = UnixListener::bind(&socket)?;
        server.expose(PROTOCOL, socket).await?;

        async fn refusal(client: &Endpoint, server: &FabricNode) -> Result<(u64, String)> {
            let closed = match client.connect(server.addr(), PROTOCOL.as_bytes()).await {
                Ok(connection) => {
                    tokio::time::timeout(Duration::from_secs(10), connection.closed())
                        .await
                        .context("a refused connection stayed open")?
                }
                Err(error) => {
                    let error = anyhow::Error::new(error);
                    return error
                        .chain()
                        .find_map(|cause| match cause.downcast_ref() {
                            Some(iroh::endpoint::ConnectionError::ApplicationClosed(close)) => {
                                Some((
                                    close.error_code.into_inner(),
                                    String::from_utf8_lossy(&close.reason).into_owned(),
                                ))
                            }
                            _ => None,
                        })
                        .with_context(|| format!("not an application close: {error:#}"));
                }
            };
            let iroh::endpoint::ConnectionError::ApplicationClosed(close) = closed else {
                bail!("not an application close: {closed}");
            };
            Ok((
                close.error_code.into_inner(),
                String::from_utf8_lossy(&close.reason).into_owned(),
            ))
        }

        let stranger = Endpoint::bind(iroh::endpoint::presets::N0).await?;
        let (code, reason) = refusal(&stranger, &server).await?;
        assert_eq!(code, 403);
        assert_eq!(
            reason,
            "fabric:peer_not_in_allow_list node is not in fabric allow-list"
        );

        let ungranted = Endpoint::bind(iroh::endpoint::presets::N0).await?;
        trust_test_peer_allowing(
            &server_home,
            &server,
            ungranted.id(),
            "ungranted",
            ungranted.addr(),
            &["echo"],
        )
        .await?;
        let (code, reason) = refusal(&ungranted, &server).await?;
        assert_eq!(code, 403);
        assert!(
            reason.starts_with("fabric:peer_not_permitted_for_service ")
                && reason.contains("not permitted for service"),
            "{reason:?}"
        );

        stranger.close().await;
        ungranted.close().await;
        server.shutdown().await?;
        Ok(())
    }

    /// After a session's last frame the stream ends, or the server closes the
    /// connection under it. Either is the end; a further byte is not.
    async fn assert_nothing_follows(recv: &mut RecvStream, last: &str) -> Result<()> {
        let rest = tokio::time::timeout(Duration::from_secs(10), recv.read_to_end(1024))
            .await
            .with_context(|| format!("the stream was still open 10s after the server's {last}"))?;
        if let Ok(rest) = rest {
            assert!(rest.is_empty(), "bytes after the server's {last}: {rest:?}");
        }
        Ok(())
    }

    /// One tunnel frame, read the way a client outside fabric would: a kind
    /// byte, a big-endian u32 length, then exactly that many payload bytes.
    async fn read_wire_frame(recv: &mut RecvStream) -> Result<(u8, Vec<u8>)> {
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut header = [0u8; 5];
            recv.read_exact(&mut header).await?;
            let len = u32::from_be_bytes(header[1..].try_into()?) as usize;
            let mut payload = vec![0; len];
            recv.read_exact(&mut payload).await?;
            Ok((header[0], payload))
        })
        .await
        .context("no tunnel frame within 10s")?
    }

    /// A reload that takes access away ends what the peer already has open, and
    /// only that. Admission checks a grant when a session starts; without this
    /// a session admitted before the reload outlives the grant that let it in.
    ///
    /// Three sessions cover both ways in: a trusted client keeps one exposure
    /// and loses another over the shared connection, and a client outside
    /// fabric, which stops being trusted at all, holds one on its own direct
    /// connection.
    #[tokio::test]
    async fn a_successful_reload_ends_the_sessions_it_no_longer_allows() -> Result<()> {
        const KEPT: &str = "test/revoke/kept";
        const CUT: &str = "test/revoke/cut";
        let server_dir = tempfile::tempdir()?;
        let client_dir = tempfile::tempdir()?;
        let server_home = FabricHome::new(server_dir.path());
        let client_home = FabricHome::new(client_dir.path());
        let server = FabricNode::start(server_home.clone()).await?;
        let client = FabricNode::start(client_home.clone()).await?;
        let outsider = Endpoint::bind(iroh::endpoint::presets::N0).await?;
        trust_test_peer_allowing(
            &server_home,
            &server,
            client.id(),
            "client",
            client.addr(),
            &[KEPT, CUT],
        )
        .await?;
        trust_test_peer_allowing(
            &server_home,
            &server,
            outsider.id(),
            "outsider",
            outsider.addr(),
            &[CUT],
        )
        .await?;
        trust_test_peer(&client_home, &client, server.id(), "server", server.addr()).await?;
        for (protocol, file) in [(KEPT, "kept.sock"), (CUT, "cut.sock")] {
            let socket = server_dir.path().join(file);
            spawn_echo_socket(&socket)?;
            server.expose(protocol, socket).await?;
        }

        let client_state = client.state();
        let kept_socket = client_state
            .dial_alpn("server", KEPT, KEPT.as_bytes().to_vec(), false)
            .await?;
        let cut_socket = client_state
            .dial_alpn("server", CUT, CUT.as_bytes().to_vec(), false)
            .await?;
        let mut kept = UnixStream::connect(&kept_socket).await?;
        let mut cut = UnixStream::connect(&cut_socket).await?;
        round_trip(&mut kept, b"one").await?;
        round_trip(&mut cut, b"one").await?;
        let (_outsider_connection, _outsider_send, mut outsider_recv) =
            open_direct_session(&outsider, &server, CUT).await?;
        let server_state = server.state();
        assert!(
            wait_for_sessions(&server_state, 3).await,
            "the server never held all three sessions, so it cannot show which it ends"
        );

        let mut peers = PeerBook::load(&server_home)?;
        peers.add_with_allow(
            client.id(),
            Some("client".into()),
            Some(client.addr()),
            Some(vec![KEPT.into()]),
        );
        assert!(peers.remove("outsider"));
        peers.save(&server_home)?;
        server_state.reload_peers().await?;

        assert!(
            closes_within(&mut cut, Duration::from_secs(20)).await,
            "the client's session to a service it lost stayed open"
        );
        assert!(
            direct_session_ends(&mut outsider_recv).await,
            "the session of a peer no longer trusted stayed open"
        );
        assert!(
            wait_for_sessions(&server_state, 1).await,
            "the server still holds a session the new peer book does not allow"
        );
        round_trip(&mut kept, b"two").await?;

        outsider.close().await;
        client.shutdown().await?;
        server.shutdown().await?;
        Ok(())
    }

    /// A reload that fails ends nothing, in either way a reload can fail. A
    /// failed load closes the book to new connections, which is right for new
    /// connections and would be wrong for live ones: one bad edit to the peer
    /// file must not cut every session on the machine.
    #[tokio::test]
    async fn a_failed_reload_never_ends_a_live_session() -> Result<()> {
        const KEPT: &str = "test/revoke/kept";
        let server_dir = tempfile::tempdir()?;
        let client_dir = tempfile::tempdir()?;
        let server_home = FabricHome::new(server_dir.path());
        let client_home = FabricHome::new(client_dir.path());
        let server = FabricNode::start(server_home.clone()).await?;
        let client = FabricNode::start(client_home.clone()).await?;
        trust_test_peer_allowing(
            &server_home,
            &server,
            client.id(),
            "client",
            client.addr(),
            &[KEPT],
        )
        .await?;
        trust_test_peer(&client_home, &client, server.id(), "server", server.addr()).await?;
        let socket = server_dir.path().join("kept.sock");
        spawn_echo_socket(&socket)?;
        server.expose(KEPT, socket).await?;

        let client_state = client.state();
        let kept_socket = client_state
            .dial_alpn("server", KEPT, KEPT.as_bytes().to_vec(), false)
            .await?;
        let mut kept = UnixStream::connect(&kept_socket).await?;
        round_trip(&mut kept, b"one").await?;
        let server_state = server.state();
        let valid = fs::read(server_home.peers_path())?;

        // The sync book rejects a new peer book that drops the client. The
        // reload fails, and the book it rejected must not decide anything.
        write_test_sync(&server_home, server_dir.path().join("catalog"), "client")?;
        PeerBook::default().save(&server_home)?;
        assert!(server_state.reload_peers().await.is_err());
        fs::remove_file(server_home.syncs_path())?;
        round_trip(&mut kept, b"two").await?;

        // The peer file does not parse. New connections are refused, and the
        // live session carries on.
        fs::write(server_home.peers_path(), "[[peers]\nnot toml")?;
        assert!(server_state.reload_peers().await.is_err());
        assert!(
            server_state.may(&client.id(), KEPT).await.is_err(),
            "a failed load left a grant open to new connections"
        );
        round_trip(&mut kept, b"three").await?;

        // A reload that succeeds and still allows the session leaves it alone.
        fs::write(server_home.peers_path(), &valid)?;
        server_state.reload_peers().await?;
        round_trip(&mut kept, b"four").await?;
        assert!(wait_for_sessions(&server_state, 1).await);

        client.shutdown().await?;
        server.shutdown().await?;
        Ok(())
    }

    /// A Unix service that echoes each read straight back, so a session through
    /// it stays attached for as long as the test keeps it open.
    fn spawn_echo_socket(path: &std::path::Path) -> Result<()> {
        let listener = UnixListener::bind(path)?;
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(read) = stream.read(&mut buf).await {
                        if read == 0 || stream.write_all(&buf[..read]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        Ok(())
    }

    async fn round_trip(stream: &mut UnixStream, bytes: &[u8]) -> Result<()> {
        stream.write_all(bytes).await?;
        let mut echoed = vec![0; bytes.len()];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut echoed))
            .await
            .context("no echo within 10s")??;
        assert_eq!(echoed, bytes);
        Ok(())
    }

    /// Does the local end see the session end (EOF or an error) in time?
    async fn closes_within(stream: &mut UnixStream, within: Duration) -> bool {
        let mut buf = [0u8; 64];
        matches!(
            tokio::time::timeout(within, stream.read(&mut buf)).await,
            Ok(Ok(0)) | Ok(Err(_))
        )
    }

    async fn wait_for_sessions(state: &DaemonState, want: usize) -> bool {
        tokio::time::timeout(Duration::from_secs(20), async {
            while state.tunnel_sessions.stats().await.total_sessions != want {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .is_ok()
    }

    /// A client outside fabric with one live session to `protocol`, proven by
    /// an echo of `one`. The wire is the one docs/tunnel-wire.md describes.
    async fn open_direct_session(
        client: &Endpoint,
        server: &FabricNode,
        protocol: &str,
    ) -> Result<(Connection, SendStream, RecvStream)> {
        let connection = client.connect(server.addr(), protocol.as_bytes()).await?;
        let (mut send, mut recv) = connection.open_bi().await?;
        let mut hello = vec![0x01, 0x00, 0x00, 0x00, 0x19];
        hello.extend_from_slice(&rand::random::<[u8; 16]>());
        hello.extend_from_slice(&[0; 9]);
        send.write_all(&hello).await?;
        let (kind, _) = read_wire_frame(&mut recv).await?;
        assert_eq!(kind, 0x01, "the server answers a Hello with a Hello");
        send.write_all(&[
            0x02, 0x00, 0x00, 0x00, 0x0b, 0, 0, 0, 0, 0, 0, 0, 0, b'o', b'n', b'e',
        ])
        .await?;
        let mut echoed = Vec::new();
        while echoed.len() < 3 {
            let (kind, payload) = read_wire_frame(&mut recv).await?;
            if kind == 0x02 {
                echoed.extend_from_slice(&payload[8..]);
            }
        }
        assert_eq!(echoed, b"one");
        Ok((connection, send, recv))
    }

    /// Does a direct session's stream end, or its connection close, in time?
    async fn direct_session_ends(recv: &mut RecvStream) -> bool {
        tokio::time::timeout(Duration::from_secs(20), async {
            let mut buf = [0u8; 256];
            while let Ok(Some(_)) = recv.read(&mut buf).await {}
        })
        .await
        .is_ok()
    }

    /// A CI host may never run a command on a development host, and a
    /// development host may run one on a CI host. Enforced by `dial_only` in
    /// the development host's peers.toml, which this test writes the way a
    /// careless hand edit would: dial-only AND every grant besides. The flag
    /// must win.
    ///
    /// Two real nodes with exec enabled on both. The positive control runs a
    /// command in the allowed direction, so a refusal in the other proves the
    /// flag and not a broken setup. Every attempt from the CI side tries to
    /// create a file on the development host, and the file must not exist.
    #[tokio::test]
    async fn a_ci_host_cannot_exec_on_a_dev_host_but_the_dev_host_can_exec_on_it() -> Result<()> {
        let dev_dir = tempfile::tempdir()?;
        let ci_dir = tempfile::tempdir()?;
        let dev_home = FabricHome::new(dev_dir.path());
        let ci_home = FabricHome::new(ci_dir.path());
        let exec_on = || DaemonOptions {
            allow_exec: true,
            allow_shell: true,
            ..DaemonOptions::default()
        };
        let dev = FabricNode::start_with_daemon_options(dev_home.clone(), exec_on()).await?;
        let ci = FabricNode::start_with_daemon_options(ci_home.clone(), exec_on()).await?;
        let outsider = Endpoint::bind(iroh::endpoint::presets::N0).await?;

        // The CI host grants the development host everything, as a CI host
        // would for the machines that drive it.
        trust_test_peer(&ci_home, &ci, dev.id(), "dev", dev.addr()).await?;
        // The development host trusts both of them for dialling only, with
        // every grant listed beside the flag.
        let everything = [
            "shell",
            "exec",
            "sync",
            "echo",
            "send-file",
            "audit/echo",
            "audit/sink",
        ];
        trust_test_peer_allowing(&dev_home, &dev, ci.id(), "ci", ci.addr(), &everything).await?;
        trust_test_peer_allowing(
            &dev_home,
            &dev,
            outsider.id(),
            "ci-raw",
            outsider.addr(),
            &everything,
        )
        .await?;
        let raw = fs::read_to_string(dev_home.peers_path())?;
        let flagged = raw.replace("name = \"ci\"\n", "name = \"ci\"\ndial_only = true\n");
        let flagged = flagged.replace(
            "name = \"ci-raw\"\n",
            "name = \"ci-raw\"\ndial_only = true\n",
        );
        assert_eq!(
            flagged.matches("dial_only = true").count(),
            2,
            "the edit did not apply: {raw}"
        );
        fs::write(dev_home.peers_path(), flagged)?;
        dev.state().reload_peers().await?;
        let peers = dev.state().peer_book.read().await.clone();
        assert!(
            peers.ignored_grants(&ci.id()) && peers.ignored_grants(&outsider.id()),
            "the test did not build the contradictory file it means to test"
        );

        // POSITIVE CONTROL: dev -> ci.
        let socket = dev
            .state()
            .dial_alpn("ci", exec::EXEC_PROTOCOL, exec::EXEC_ALPN.to_vec(), false)
            .await?;
        let mut stream = UnixStream::connect(&socket).await?;
        exec::write_client_argv(
            &mut stream,
            &["/bin/sh".into(), "-c".into(), "printf from-dev".into()],
        )
        .await?;
        let (stdout, exit) =
            tokio::time::timeout(Duration::from_secs(30), collect_exec(&mut stream)).await??;
        assert_eq!(stdout, b"from-dev");
        assert_eq!(
            exit, 0,
            "the allowed direction does not work, so a refusal proves nothing"
        );

        // ci -> dev through the CI host's own daemon. The dev host's connection
        // to it is now open and cached on both sides, which is the reverse
        // path a hostile host would use.
        let marker = dev_dir.path().join("ran-from-ci");
        let socket = ci
            .state()
            .dial_alpn("dev", exec::EXEC_PROTOCOL, exec::EXEC_ALPN.to_vec(), false)
            .await?;
        let mut stream = UnixStream::connect(&socket).await?;
        exec::write_client_argv(
            &mut stream,
            &[
                "/bin/sh".into(),
                "-c".into(),
                format!("touch {}", marker.display()),
            ],
        )
        .await?;
        let outcome =
            tokio::time::timeout(Duration::from_secs(60), collect_exec(&mut stream)).await;
        assert!(
            !matches!(&outcome, Ok(Ok((_, 0)))),
            "a CI host's exec ran on a development host: {outcome:?}"
        );
        assert!(!marker.exists(), "the command ran on the development host");

        // A CI host dialling in by itself, on each ALPN it could use. It is
        // not let in at all, so none of them gets as far as a stream.
        for alpn in [exec::EXEC_ALPN, shell::RESUMABLE_SHELL_ALPN, mux::MUX_ALPN] {
            match outsider.connect(dev.addr(), alpn).await {
                Err(_) => {}
                Ok(connection) => {
                    let closed =
                        tokio::time::timeout(Duration::from_secs(20), connection.closed()).await;
                    assert!(
                        closed.is_ok(),
                        "a dial-only host kept a connection open on {}",
                        String::from_utf8_lossy(alpn)
                    );
                }
            }
        }
        assert!(!marker.exists());

        // The same list does grant a peer that is not dial-only: the flag, and
        // not the setup, is what refused the others.
        let ordinary = Endpoint::bind(iroh::endpoint::presets::N0).await?;
        trust_test_peer_allowing(
            &dev_home,
            &dev,
            ordinary.id(),
            "ordinary",
            ordinary.addr(),
            &everything,
        )
        .await?;
        let connection = ordinary.connect(dev.addr(), BUILTIN_ECHO_ALPN).await?;
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(b"ping").await?;
        send.finish()?;
        let echoed = tokio::time::timeout(Duration::from_secs(20), recv.read_to_end(16)).await??;
        assert_eq!(
            echoed, b"ping",
            "an ordinary peer with the same grants was refused"
        );

        ordinary.close().await;
        outsider.close().await;
        ci.shutdown().await?;
        dev.shutdown().await?;
        Ok(())
    }

    /// A host that runs code this machine does not trust must not be able to
    /// slow this daemon down. Every peer let in at the transport can open mux
    /// streams that never send a header, and each holds one of the daemon's
    /// 32 stream slots for ten seconds, whatever its grants say. A dial-only
    /// host is not let in, and the streams it opens on the connection this
    /// machine dialled are refused from that connection's own loop.
    #[tokio::test]
    async fn a_dial_only_host_cannot_hold_this_daemons_stream_slots() -> Result<()> {
        async fn slots_left_after_a_flood(dial_only: bool) -> Result<usize> {
            let dev_dir = tempfile::tempdir()?;
            let ci_dir = tempfile::tempdir()?;
            let dev_home = FabricHome::new(dev_dir.path());
            let ci_home = FabricHome::new(ci_dir.path());
            let dev = FabricNode::start(dev_home.clone()).await?;
            let ci = FabricNode::start(ci_home.clone()).await?;
            trust_test_peer(&ci_home, &ci, dev.id(), "dev", dev.addr()).await?;
            if dial_only {
                let mut peers = PeerBook::load(&dev_home)?;
                peers.add_dial_only(ci.id(), Some("ci".into()), Some(ci.addr()));
                peers.save(&dev_home)?;
                dev.state().reload_peers().await?;
            } else {
                trust_test_peer_allowing(&dev_home, &dev, ci.id(), "ci", ci.addr(), &[]).await?;
            }

            // The development host opens the connection, as it does to a CI host.
            let echo = std::str::from_utf8(BUILTIN_ECHO_ALPN)?;
            let mut stream = dev
                .state()
                .open_peer_stream(&ci.addr(), echo, mux::StreamActivity::Application)
                .await?;
            stream.send.write_all(b"ping").await?;
            stream.send.finish()?;
            let echoed = tokio::time::timeout(Duration::from_secs(20), stream.recv.read_to_end(16))
                .await??;
            assert_eq!(echoed, b"ping", "the allowed direction does not work");

            // The CI host floods that connection with streams that never speak.
            let connection = tokio::time::timeout(Duration::from_secs(20), async {
                loop {
                    if let Some(connection) = ci.state().peer_connections.connection(dev.id()).await
                    {
                        return connection;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await?;
            let mut held = Vec::new();
            for _ in 0..(MAX_INCOMING_HANDLERS + 16) {
                held.push(connection.open_bi().await?);
            }
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let left = dev.state().mux_stream_slots.available_permits();
            drop(held);
            ci.shutdown().await?;
            dev.shutdown().await?;
            Ok(left)
        }

        let control = slots_left_after_a_flood(false).await?;
        assert!(
            control < MAX_INCOMING_HANDLERS,
            "the flood held no slots from an ordinary trusted peer ({control} of \
             {MAX_INCOMING_HANDLERS} left), so it shows nothing about a dial-only one"
        );
        let dial_only = slots_left_after_a_flood(true).await?;
        assert_eq!(
            dial_only,
            MAX_INCOMING_HANDLERS,
            "a dial-only host held {} of this daemon's stream slots",
            MAX_INCOMING_HANDLERS - dial_only
        );
        Ok(())
    }

    /// A phone only ever dials in. Everything this machine does on its own
    /// (announcing, probing, the liveness loop, the network-change checks, a
    /// status report) must leave it alone, and a person asking to reach it is
    /// told why that cannot happen. Its own connection is still served.
    #[tokio::test]
    async fn an_inbound_only_peer_is_never_dialled_and_is_still_served() -> Result<()> {
        let hub_dir = tempfile::tempdir()?;
        let phone_dir = tempfile::tempdir()?;
        let hub_home = FabricHome::new(hub_dir.path());
        let phone_home = FabricHome::new(phone_dir.path());
        let hub = FabricNode::start(hub_home.clone()).await?;
        let phone = FabricNode::start(phone_home.clone()).await?;
        trust_test_peer(&phone_home, &phone, hub.id(), "hub", hub.addr()).await?;
        let mut peers = PeerBook::load(&hub_home)?;
        peers.add_inbound_only(
            phone.id(),
            Some("phone".into()),
            Some(phone.addr()),
            Some(vec!["echo".into()]),
        );
        peers.save(&hub_home)?;
        hub.state().reload_peers().await?;

        // Everything the hub does without being asked.
        let state = hub.state().clone();
        let health = tokio::spawn(run_peer_health_loop_with(
            state.clone(),
            Duration::from_millis(50),
            1,
            Duration::from_millis(10),
            Duration::from_millis(20),
        ));
        state.announce_to_peers().await;
        state.check_held_peer_connections("test").await;
        let endpoint = state.endpoint_handle();
        assert!(!state.any_peer_reachable_on_endpoint(endpoint, "test").await);
        let statuses = state.peer_reachability().await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        health.abort();

        assert_eq!(statuses.len(), 1);
        assert!(statuses[0].inbound_only);
        assert!(!statuses[0].reachable, "{:?}", statuses[0]);
        assert!(statuses[0].error.is_none(), "{:?}", statuses[0]);
        assert_eq!(
            state.peer_connections.connect_attempts(),
            0,
            "the hub dialled an inbound-only peer"
        );

        // A person who asks to reach it is told why that cannot work, and
        // that does not dial it either.
        for result in [
            state.ping("phone").await.map(|_| ()),
            state.dial("phone", "echo").await.map(|_| ()),
            state
                .open_stream("phone", BUILTIN_ECHO_ALPN)
                .await
                .map(|_| ()),
        ] {
            let error = result.err().context("an inbound-only peer was dialled")?;
            assert!(
                format!("{error:#}").contains("inbound-only"),
                "the refusal did not say why: {error:#}"
            );
        }
        assert_eq!(state.peer_connections.connect_attempts(), 0);

        // The phone dials in and is served under its grants.
        let outcome = tokio::time::timeout(Duration::from_secs(20), phone.ping("hub")).await??;
        assert_eq!(outcome.bytes, 32);
        let statuses = state.peer_reachability().await;
        assert!(
            statuses[0].reachable,
            "connected, but not reported: {:?}",
            statuses[0]
        );
        assert_eq!(
            state.peer_connections.connect_attempts(),
            0,
            "serving the phone made the hub dial it"
        );

        phone.shutdown().await?;
        hub.shutdown().await?;
        Ok(())
    }

    /// A peer that trusts this machine but has not granted it `echo` is up, and
    /// the reachability check must say so: it used to report such a peer as
    /// offline, with a refusal as the reason, although the refusal was the
    /// peer answering. Nothing in the liveness loop may treat it as absent
    /// either, or it would try to recover a connection that is fine.
    #[tokio::test]
    async fn a_peer_that_has_not_granted_echo_is_up_not_offline() -> Result<()> {
        let hub_dir = tempfile::tempdir()?;
        let peer_dir = tempfile::tempdir()?;
        let hub_home = FabricHome::new(hub_dir.path());
        let peer_home = FabricHome::new(peer_dir.path());
        let hub = FabricNode::start(hub_home.clone()).await?;
        let peer = FabricNode::start(peer_home.clone()).await?;
        trust_test_peer_allowing(&hub_home, &hub, peer.id(), "peer", peer.addr(), &["echo"])
            .await?;
        for (case, granted) in [("nothing", &[][..]), ("something else", &["send-file"][..])] {
            trust_test_peer_allowing(&peer_home, &peer, hub.id(), "hub", hub.addr(), granted)
                .await?;

            let statuses = hub.state().peer_reachability().await;
            assert_eq!(statuses.len(), 1, "{case}");
            let status = &statuses[0];
            assert!(
                status.reachable,
                "{case}: a live peer was called offline: {status:?}"
            );
            assert!(
                status.echo_denied,
                "{case}: the refusal was not recorded: {status:?}"
            );
            assert!(status.error.is_none(), "{case}: {status:?}");
            assert!(status.round_trip_micros.is_none() && status.transport.is_none());

            let error = hub.state().ping("peer").await.expect_err("ping was served");
            let text = format!("{error:#}");
            assert!(
                text.contains("is up but has not granted this machine echo"),
                "{case}: the refusal did not say the peer is up: {text}"
            );
            assert_eq!(
                crate::error::code_of(&error),
                crate::error::ErrorCode::PeerNotPermittedForService,
                "{case}: {text}"
            );
        }

        // Granted, the same check measures it and reports no denial.
        trust_test_peer_allowing(&peer_home, &peer, hub.id(), "hub", hub.addr(), &["echo"]).await?;
        let status = hub.state().peer_reachability().await.remove(0);
        assert!(status.reachable && !status.echo_denied, "{status:?}");
        assert!(status.round_trip_micros.is_some(), "{status:?}");

        peer.shutdown().await?;
        hub.shutdown().await?;
        Ok(())
    }

    /// A host this machine dialled and marked dial-only keeps getting answers.
    /// Its health probe opens streams on the connection this machine made, and a
    /// host that is never answered decides the connection is dead, closes it and
    /// dials again, over and over, while this side refuses its own requests to
    /// that host as offline for a moment after each one. The refusal is the
    /// answer, and it must arrive promptly and leave the connection alone.
    #[tokio::test]
    async fn a_dial_only_host_is_refused_promptly_and_keeps_its_connection() -> Result<()> {
        let dev_dir = tempfile::tempdir()?;
        let ci_dir = tempfile::tempdir()?;
        let dev_home = FabricHome::new(dev_dir.path());
        let ci_home = FabricHome::new(ci_dir.path());
        let dev = FabricNode::start(dev_home.clone()).await?;
        let ci = FabricNode::start(ci_home.clone()).await?;
        trust_test_peer(&ci_home, &ci, dev.id(), "dev", dev.addr()).await?;
        let mut peers = PeerBook::load(&dev_home)?;
        peers.add_dial_only(ci.id(), Some("ci".into()), Some(ci.addr()));
        peers.save(&dev_home)?;
        dev.state().reload_peers().await?;

        // The development host dials, and the connection is established.
        let echo = std::str::from_utf8(BUILTIN_ECHO_ALPN)?;
        let mut stream = dev
            .state()
            .open_peer_stream(&ci.addr(), echo, mux::StreamActivity::Application)
            .await?;
        stream.send.write_all(b"ping").await?;
        stream.send.finish()?;
        let echoed =
            tokio::time::timeout(Duration::from_secs(20), stream.recv.read_to_end(16)).await??;
        assert_eq!(echoed, b"ping", "the allowed direction does not work");
        let connection = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if let Some(connection) = ci.state().peer_connections.connection(dev.id()).await {
                    return connection;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await?;
        let before = connection.stable_id();

        // The CI host probes it five times. Three unanswered attempts are
        // enough for a host to replace the connection.
        for attempt in 1..=5 {
            let started = Instant::now();
            let error = ci
                .state()
                .open_peer_stream(&dev.addr(), echo, mux::StreamActivity::Probe)
                .await
                .err()
                .with_context(|| format!("attempt {attempt}: a dial-only host was served"))?;
            assert!(
                mux::is_stream_denied(&error),
                "attempt {attempt}: not a refusal, so the CI host would count it as a dead \
                 connection: {error:#}"
            );
            assert!(
                format!("{error:#}").contains("not permitted for service"),
                "attempt {attempt}: {error:#}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "attempt {attempt}: the refusal took {:?}",
                started.elapsed()
            );
        }
        let after = ci.state().peer_connections.connection(dev.id()).await;
        assert_eq!(
            after.map(|connection| connection.stable_id()),
            Some(before),
            "the CI host replaced its connection"
        );

        ci.shutdown().await?;
        dev.shutdown().await?;
        Ok(())
    }

    #[test]
    fn explicit_acl_names_match_every_builtin_gate_name() {
        let dir = tempfile::tempdir().unwrap();
        let services = services::builtin(&FabricHome::new(dir.path()));
        let mapped = [
            service_name_for_alpn(&services, shell::SHELL_ALPN),
            service_name_for_alpn(&services, exec::EXEC_ALPN),
            service_name_for_alpn(&services, SYNC_ALPN),
            service_name_for_alpn(&services, BUILTIN_ECHO_ALPN),
            service_name_for_alpn(&services, crate::services::send_file::SEND_FILE_ALPN),
            service_name_for_alpn(&services, crate::services::git::GIT_ALPN),
        ];
        assert_eq!(
            mapped,
            ["shell", "exec", "sync", "echo", "send-file", "git"]
        );
        assert_eq!(
            service_name_for_alpn(&services, shell::RESUMABLE_SHELL_ALPN),
            "shell",
            "both shell wire versions must use one permission name"
        );
        // Every protocol of every service answers to that service's word.
        for name in services.names() {
            for protocol in services.named(name).unwrap().protocols() {
                assert_eq!(service_name_for_alpn(&services, protocol.alpn), name);
            }
        }
    }

    /// Finding 9 of the 2026-08-29 review. When the OS network monitor stops,
    /// the rehome loop must PARK, not return. `serve()` runs every background
    /// loop in one `select!` and shuts the daemon down when the first one
    /// returns, so a loop that returns `Ok` on "the monitor went away" exits the
    /// whole daemon with code 0 — which neither supervisor restarts.
    ///
    /// The test drives the loop with an update source that reports the monitor
    /// stopped, and asserts the loop does not return until the daemon is
    /// cancelled. Without the fix the loop returns `Ok` at once and this fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stopped_network_monitor_parks_the_loop_instead_of_ending_the_daemon() -> Result<()> {
        struct MonitorStopped;
        impl InterfaceUpdates for MonitorStopped {
            async fn next_update(&mut self) -> Result<netwatch::interfaces::State> {
                anyhow::bail!("the OS network monitor stopped")
            }
        }

        let dir = tempfile::tempdir()?;
        let cancel = CancellationToken::new();
        let home = FabricHome::new(dir.path());
        let services = services::builtin(&home);
        let state =
            DaemonState::new(home, cancel.clone(), DaemonOptions::default(), services).await?;

        let loop_task = tokio::spawn(run_rehome_updates(state.clone(), MonitorStopped));

        // Long enough for the loop to hit the monitor-stopped branch several
        // times over. With the bug it has already returned by now.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(
            !loop_task.is_finished(),
            "the rehome loop returned after the monitor stopped; serve() would \
             treat that as a clean shutdown and the daemon would exit with code \
             0, which no supervisor restarts"
        );

        // And it unwinds cleanly once the daemon really is cancelled, so the
        // fix does not turn a lost monitor into a loop that never stops.
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(5), loop_task)
            .await
            .expect("the loop did not return after the daemon was cancelled")??;
        Ok(())
    }

    /// One reset per peer per cooldown from the network-change check, and peers
    /// do not share a cooldown.
    #[test]
    fn held_connection_resets_are_limited_to_one_per_peer_per_cooldown() {
        let mut limiter = HeldConnectionResetLimiter::new(Duration::from_secs(60));
        let a = iroh::SecretKey::generate().public();
        let b = iroh::SecretKey::generate().public();
        let start = Instant::now();

        assert!(
            limiter.permit(a, start),
            "the first reset of a peer is permitted"
        );
        assert!(
            !limiter.permit(a, start + Duration::from_secs(30)),
            "a second reset inside the cooldown is refused"
        );
        assert!(
            limiter.permit(b, start + Duration::from_secs(30)),
            "another peer's first reset is not held back by this one"
        );
        assert!(
            limiter.permit(a, start + Duration::from_secs(60)),
            "the reset is permitted again once the cooldown has passed"
        );
        assert!(
            !limiter.permit(a, start + Duration::from_secs(61)),
            "and the permitted reset starts a new cooldown"
        );
    }

    /// A mux peer under the test's control. It echoes every stream until told to
    /// stall; while stalled it reads the stream header and never answers, which
    /// is what a held connection whose selected path just died looks like from
    /// this side: the stream opens locally and nothing ever comes back.
    #[derive(Debug, Clone)]
    struct StallableMuxPeer {
        stalled: Arc<AtomicBool>,
        echoes: Arc<AtomicUsize>,
    }

    impl iroh::protocol::ProtocolHandler for StallableMuxPeer {
        async fn accept(&self, connection: Connection) -> Result<(), iroh::protocol::AcceptError> {
            mux::PeerConnections::accept_generation(&connection, 0)
                .await
                .map_err(|error| {
                    iroh::protocol::AcceptError::from_err(std::io::Error::other(format!(
                        "{error:#}"
                    )))
                })?;
            loop {
                let (mut send, mut recv) = match connection.accept_bi().await {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let stalled = self.stalled.clone();
                let echoes = self.echoes.clone();
                let connection = connection.clone();
                tokio::spawn(async move {
                    if mux::MuxStreamHeader::read(&mut recv).await.is_err() {
                        return;
                    }
                    if stalled.load(Ordering::SeqCst) {
                        connection.closed().await;
                        return;
                    }
                    echoes.fetch_add(1, Ordering::SeqCst);
                    let _ = mux::write_ready(&mut send).await;
                    let _ = tokio::io::copy(&mut recv, &mut send).await;
                    let _ = send.finish();
                });
            }
            Ok(())
        }
    }

    async fn start_stallable_peer() -> Result<(iroh::protocol::Router, StallableMuxPeer)> {
        let peer = StallableMuxPeer {
            stalled: Arc::new(AtomicBool::new(false)),
            echoes: Arc::new(AtomicUsize::new(0)),
        };
        let router = iroh::protocol::Router::builder(
            Endpoint::builder(presets::N0)
                .alpns(vec![mux::MUX_ALPN.to_vec()])
                .bind()
                .await?,
        )
        .accept(mux::MUX_ALPN, peer.clone())
        .spawn();
        let _ = tokio::time::timeout(ENDPOINT_ONLINE_TIMEOUT, router.endpoint().online()).await;
        Ok((router, peer))
    }

    #[derive(Debug, Clone)]
    struct ClosingEchoPeer {
        requests: Arc<AtomicUsize>,
        close_every_request: bool,
    }

    impl iroh::protocol::ProtocolHandler for ClosingEchoPeer {
        async fn accept(&self, connection: Connection) -> Result<(), iroh::protocol::AcceptError> {
            mux::PeerConnections::accept_generation(&connection, 0)
                .await
                .map_err(|error| {
                    iroh::protocol::AcceptError::from_err(std::io::Error::other(format!(
                        "{error:#}"
                    )))
                })?;
            while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                let peer = self.clone();
                let connection = connection.clone();
                tokio::spawn(async move {
                    if mux::MuxStreamHeader::read(&mut recv).await.is_err() {
                        return;
                    }
                    if mux::write_ready(&mut send).await.is_err() {
                        return;
                    }
                    let Ok(nonce) = recv.read_to_end(64).await else {
                        return;
                    };
                    if peer.requests.fetch_add(1, Ordering::SeqCst) == 0 || peer.close_every_request
                    {
                        connection.close(0u32.into(), b"fabric duplicate mux connection");
                    } else {
                        let _ = send.write_all(&nonce).await;
                        let _ = send.finish();
                    }
                });
            }
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_ping_retries_one_closed_transport_without_an_unbounded_loop() -> Result<()> {
        for close_every_request in [false, true] {
            let peer = ClosingEchoPeer {
                requests: Arc::new(AtomicUsize::new(0)),
                close_every_request,
            };
            let router =
                iroh::protocol::Router::builder(Endpoint::builder(presets::N0).bind().await?)
                    .accept(mux::MUX_ALPN, peer.clone())
                    .spawn();
            let _ = tokio::time::timeout(ENDPOINT_ONLINE_TIMEOUT, router.endpoint().online()).await;
            let dir = tempfile::tempdir()?;
            let home = FabricHome::new(dir.path());
            let node = FabricNode::start(home.clone()).await?;
            trust_test_peer(
                &home,
                &node,
                router.endpoint().id(),
                "peer",
                router.endpoint().addr(),
            )
            .await?;
            let outcome = tokio::time::timeout(Duration::from_secs(5), node.ping("peer")).await?;
            if close_every_request {
                assert!(outcome.is_err());
            } else {
                assert_eq!(outcome?.bytes, 32);
            }
            assert_eq!(peer.requests.load(Ordering::SeqCst), 2);
            node.shutdown().await?;
            router.shutdown().await?;
        }
        Ok(())
    }

    /// Interface updates the test writes, standing in for the OS monitor.
    struct ScriptedUpdates(mpsc::UnboundedReceiver<netwatch::interfaces::State>);

    impl InterfaceUpdates for ScriptedUpdates {
        async fn next_update(&mut self) -> Result<netwatch::interfaces::State> {
            self.0
                .recv()
                .await
                .ok_or_else(|| anyhow::anyhow!("the scripted network monitor ended"))
        }
    }

    /// A usable network whose default route is `default_route`.
    fn usable_network(default_route: &str, have_v6: bool) -> netwatch::interfaces::State {
        netwatch::interfaces::State {
            interfaces: HashMap::new(),
            local_addresses: netwatch::ip::LocalAddresses {
                loopback: Vec::new(),
                regular: Vec::new(),
            },
            have_v6,
            have_v4: true,
            is_expensive: false,
            default_route_interface: Some(default_route.to_string()),
            last_unsuspend: None,
        }
    }

    async fn held_connection_id(state: &DaemonState, peer: EndpointId) -> Option<u64> {
        state
            .peer_connections
            .connection(peer)
            .await
            .map(|connection| connection.stable_id() as u64)
    }

    /// A network change whose peer stops answering: the held connection is
    /// reset within the probe deadline, the endpoint is not rebuilt, and the
    /// next request reaches the peer over a fresh connection.
    ///
    /// Before this check the daemon trusted `Endpoint::online()` after a network
    /// change and left the connection alone; only the QUIC path-idle timeout
    /// (64.6 s measured) or three failed 20 s peer probes would have noticed.
    /// The 10 s deadline here is well inside both, so this fails without the
    /// check and passes with it. The healthy change first is the control: the
    /// check runs, asks, and keeps a connection that answers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_network_change_resets_a_held_connection_that_stopped_answering_without_a_recycle()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let home = FabricHome::new(dir.path());
        let node = FabricNode::start(home.clone()).await?;
        let (router, peer) = start_stallable_peer().await?;
        let peer_id = router.endpoint().id();
        trust_test_peer(&home, &node, peer_id, "peer", router.endpoint().addr()).await?;
        let state = node.state();

        state
            .ping("peer")
            .await
            .context("the first ping should reach the peer")?;
        let held = held_connection_id(&state, peer_id)
            .await
            .context("the ping should leave a held connection")?;
        let generation = state.endpoint_handle().generation;
        let echoes_after_ping = peer.echoes.load(Ordering::SeqCst);
        let (updates_tx, updates_rx) = mpsc::unbounded_channel();
        let rehome = tokio::spawn(run_rehome_updates(
            state.clone(),
            ScriptedUpdates(updates_rx),
        ));

        // Control: a change on a healthy network. The check must ask the held
        // connection and keep it.
        updates_tx.send(usable_network("en0", false))?;
        let asked_at = Instant::now();
        while peer.echoes.load(Ordering::SeqCst) == echoes_after_ping {
            assert!(
                asked_at.elapsed() < Duration::from_secs(10),
                "the check did not ask the held connection within 10 s of a healthy change"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            held_connection_id(&state, peer_id).await,
            Some(held),
            "a held connection that answers must be kept"
        );
        assert_eq!(state.endpoint_handle().generation, generation);

        // The default route moves to another interface, and the peer stops
        // answering on the connection this daemon still holds.
        peer.stalled.store(true, Ordering::SeqCst);
        let changed_at = Instant::now();
        updates_tx.send(usable_network("en1", false))?;
        let reset_after = loop {
            if held_connection_id(&state, peer_id).await != Some(held) {
                break changed_at.elapsed();
            }
            assert!(
                changed_at.elapsed() < Duration::from_secs(10),
                "held connection {held} was still in place 10 s after the network change; \
                 the check did not reset it"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(
            state.endpoint_handle().generation,
            generation,
            "one peer's dead connection must not rebuild the shared endpoint"
        );
        eprintln!(
            "held connection reset {:.3} s after the network change",
            reset_after.as_secs_f64()
        );

        // The next request dials fresh and reaches the peer again.
        peer.stalled.store(false, Ordering::SeqCst);
        state
            .ping("peer")
            .await
            .context("the ping after the reset should reach the peer")?;
        let fresh = held_connection_id(&state, peer_id)
            .await
            .context("the ping should leave a fresh held connection")?;
        assert_ne!(
            fresh, held,
            "the request after the reset must ride a new connection"
        );

        drop(updates_tx);
        node.shutdown().await?;
        tokio::time::timeout(Duration::from_secs(5), rehome)
            .await
            .context("the rehome loop did not return after the daemon was cancelled")???;
        router.shutdown().await?;
        Ok(())
    }

    /// A VPN coming up on a healthy machine: the interface set changes, the
    /// default route does not, and the peer keeps answering. The held connection
    /// is kept, the endpoint is not rebuilt, and the next request rides the same
    /// connection. This holds with and without the check; it pins what the
    /// check must not do.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_vpn_coming_up_keeps_a_held_connection_that_still_answers() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let home = FabricHome::new(dir.path());
        let node = FabricNode::start(home.clone()).await?;
        let (router, _peer) = start_stallable_peer().await?;
        let peer_id = router.endpoint().id();
        trust_test_peer(&home, &node, peer_id, "peer", router.endpoint().addr()).await?;
        let state = node.state();

        state.ping("peer").await?;
        let held = held_connection_id(&state, peer_id)
            .await
            .context("the ping should leave a held connection")?;
        let generation = state.endpoint_handle().generation;
        let (updates_tx, updates_rx) = mpsc::unbounded_channel();
        let rehome = tokio::spawn(run_rehome_updates(
            state.clone(),
            ScriptedUpdates(updates_rx),
        ));

        updates_tx.send(usable_network("en0", false))?;
        tokio::time::sleep(Duration::from_millis(500)).await;
        // The VPN adds a tunnel interface with a global v6 address; the default
        // route stays on the same interface.
        updates_tx.send(usable_network("en0", true))?;
        tokio::time::sleep(Duration::from_secs(2)).await;

        assert_eq!(
            held_connection_id(&state, peer_id).await,
            Some(held),
            "a VPN coming up must not reset a held connection that still answers"
        );
        assert_eq!(
            state.endpoint_handle().generation,
            generation,
            "a VPN coming up must not rebuild the endpoint"
        );
        state.ping("peer").await?;
        assert_eq!(
            held_connection_id(&state, peer_id).await,
            Some(held),
            "the next request must ride the same held connection"
        );

        drop(updates_tx);
        node.shutdown().await?;
        tokio::time::timeout(Duration::from_secs(5), rehome)
            .await
            .context("the rehome loop did not return after the daemon was cancelled")???;
        router.shutdown().await?;
        Ok(())
    }

    fn long_dial_home(dir: &std::path::Path) -> FabricHome {
        use std::os::unix::ffi::OsStrExt;
        // Leave room for run/control.sock on macOS while making the dial
        // socket about 120 bytes, beyond both supported sockaddr_un limits.
        let extra = 80 - dir.as_os_str().as_bytes().len() - 1;
        FabricHome::new(dir.join("x".repeat(extra)))
    }

    #[tokio::test]
    async fn failed_long_unix_dial_is_not_saved_and_restart_succeeds() -> Result<()> {
        let dir = tempfile::tempdir_in("/tmp")?;
        let home = long_dial_home(dir.path());
        let node = FabricNode::start(home.clone()).await?;
        trust_test_peer(&home, &node, node.id(), "peer", node.addr()).await?;
        let before = fs::read(home.config_path()).ok();
        let error = node.dial("peer", "audit/echo").await.unwrap_err();
        assert_eq!(crate::error::code_of(&error), ErrorCode::InvalidArgument);
        assert!(format!("{error:#}").contains("--home path of at most"));
        assert_eq!(fs::read(home.config_path()).ok(), before);
        assert_eq!(node.state().active_dial_listeners.load(Ordering::SeqCst), 0);
        node.shutdown().await?;
        let restarted = FabricNode::start(home).await?;
        restarted.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn bad_saved_unix_dial_is_reported_without_stopping_startup() -> Result<()> {
        let dir = tempfile::tempdir_in("/tmp")?;
        let home = long_dial_home(dir.path());
        let node = FabricNode::start(home.clone()).await?;
        trust_test_peer(&home, &node, node.id(), "peer", node.addr()).await?;
        let id = node.id().to_string();
        node.shutdown().await?;
        let mut config = FabricConfig::load(&home)?;
        config.upsert_dial(PersistedDial {
            options: DialOptions::default(),
            peer: id.clone(),
            protocol: "audit/echo".into(),
            tcp: None,
        });
        config.save(&home)?;
        let before = fs::read(home.config_path())?;
        let restarted = FabricNode::start(home.clone()).await?;
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if matches!(
                    send_control(&home, ControlRequest::Status).await,
                    Ok(ControlResponse::Status { .. })
                ) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        match send_control(&home, ControlRequest::ReachabilityStatus).await? {
            ControlResponse::ReachabilityStatus {
                dial_restore_failures,
                ..
            } => {
                assert_eq!(dial_restore_failures.len(), 1);
                assert_eq!(dial_restore_failures[0].peer, id);
                assert_eq!(dial_restore_failures[0].code, "invalid_argument");
            }
            response => panic!("unexpected {response:?}"),
        }
        assert_eq!(fs::read(home.config_path())?, before);
        restarted.state().undial("peer", "audit/echo").await?;
        assert!(
            restarted
                .state()
                .dial_restore_failures
                .lock()
                .await
                .is_empty()
        );
        restarted.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn occupied_saved_tcp_dial_is_skipped_and_other_listener_restores() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let home = FabricHome::new(dir.path());
        let node = FabricNode::start(home.clone()).await?;
        trust_test_peer(&home, &node, node.id(), "peer", node.addr()).await?;
        let occupied = TcpListener::bind("127.0.0.1:0").await?;
        let blocked_addr = occupied.local_addr()?.to_string();
        let before = fs::read(home.config_path()).ok();
        assert!(
            node.dial_tcp("peer", "audit/echo", blocked_addr.clone())
                .await
                .is_err()
        );
        assert_eq!(fs::read(home.config_path()).ok(), before);
        let valid_path = node.dial("peer", "audit/echo").await?;
        let id = node.id().to_string();
        node.shutdown().await?;
        let mut config = FabricConfig::load(&home)?;
        config.upsert_dial(PersistedDial {
            options: DialOptions::default(),
            peer: id,
            protocol: "audit/echo".into(),
            tcp: Some(blocked_addr.clone()),
        });
        config.save(&home)?;
        let before = fs::read(home.config_path())?;
        let restarted = FabricNode::start(home.clone()).await?;
        assert!(
            UnixStream::connect(&valid_path).await.is_ok(),
            "unrelated saved listener must bind"
        );
        let state = restarted.state();
        let failures = state.dial_restore_failures.lock().await.clone();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].tcp.as_deref(), Some(blocked_addr.as_str()));
        assert_eq!(fs::read(home.config_path())?, before);
        drop(occupied);
        restarted
            .dial_tcp("peer", "audit/echo", blocked_addr)
            .await?;
        assert!(state.dial_restore_failures.lock().await.is_empty());
        restarted.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn config_save_failure_leaves_no_unix_dial_listener() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let home = FabricHome::new(dir.path());
        let node = FabricNode::start(home.clone()).await?;
        trust_test_peer(&home, &node, node.id(), "peer", node.addr()).await?;
        // Invalid config forces persistence to fail after the successful bind.
        fs::write(home.config_path(), "[")?;
        let path = home.dial_socket_path(node.id(), "audit/echo");
        assert!(node.dial("peer", "audit/echo").await.is_err());
        assert!(!path.exists());
        assert_eq!(fs::read(home.config_path())?, b"[");
        assert_eq!(node.state().active_dial_listeners.load(Ordering::SeqCst), 0);
        node.shutdown().await?;
        Ok(())
    }

    /// A peer that grants this daemon no echo refuses the probe over the very
    /// connection being checked. That refusal is the peer answering: the path
    /// is alive, so the connection must be kept. Without this, a peer without
    /// an echo grant would have its connection reset on every network change.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_network_change_keeps_a_held_connection_whose_peer_refuses_echo() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (server, client, server_home, _client_home) = probe_pair(dir.path()).await?;
        // The server grants the client a shell and nothing else.
        trust_test_peer_allowing(
            &server_home,
            &server,
            client.id(),
            "client",
            client.addr(),
            &["shell"],
        )
        .await?;
        let state = client.state();

        let refused = state.ping("server").await;
        assert!(
            refused.is_err(),
            "the server must refuse the echo by policy, got {refused:?}"
        );
        let held = held_connection_id(&state, server.id())
            .await
            .context("a refused echo still leaves the shared connection held")?;
        let generation = state.endpoint_handle().generation;

        state
            .rehome_after_network_change("test: change with a peer that refuses echo", true)
            .await;

        assert_eq!(
            held_connection_id(&state, server.id()).await,
            Some(held),
            "a refusal is the peer answering; the held connection must be kept"
        );
        assert_eq!(state.endpoint_handle().generation, generation);

        client.shutdown().await?;
        server.shutdown().await?;
        Ok(())
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn interface_address_and_wake_changes_preserve_live_sessions_and_declarations()
    -> Result<()> {
        let a_dir = tempfile::tempdir()?;
        let b_dir = tempfile::tempdir()?;
        let a_home = FabricHome::new(a_dir.path());
        let b_home = FabricHome::new(b_dir.path());
        let a = FabricNode::start(a_home.clone()).await?;
        let b = FabricNode::start(b_home.clone()).await?;
        trust_test_peer(&a_home, &a, b.id(), "client", b.addr()).await?;
        trust_test_peer(&b_home, &b, a.id(), "server", a.addr()).await?;
        a.expose_exec("audit/echo", vec!["/bin/cat".into()]).await?;
        let addr = b
            .dial_tcp("server", "audit/echo", "127.0.0.1:0".into())
            .await?;
        let socket = b.dial("server", "audit/echo").await?;
        let mut live = tokio::net::TcpStream::connect(&addr).await?;
        live.write_all(b"a").await?;
        let mut byte = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(3), live.read_exact(&mut byte)).await??;
        let state = b.state();
        let held = held_connection_id(&state, a.id()).await;
        let generation = state.endpoint_handle().generation;
        let declarations = FabricConfig::load(&b_home)?.dials().to_vec();
        let (updates_tx, updates_rx) = mpsc::unbounded_channel();
        let monitor = tokio::spawn(run_rehome_updates(
            state.clone(),
            ScriptedUpdates(updates_rx),
        ));
        let mut previous = usable_network("wifi-a", true);
        previous.local_addresses.regular = vec!["192.0.2.1".parse()?];
        for (case, route, ip, usable, wake) in [
            ("switch_wifi", "wifi-a", "192.0.2.2", true, false),
            ("wifi_to_ethernet", "ethernet-a", "192.0.2.3", true, false),
            ("vpn_up", "vpn-a", "198.51.100.1", true, false),
            ("vpn_down", "ethernet-a", "192.0.2.3", true, false),
            ("rotate_ipv6", "ethernet-a", "2001:db8::2", true, false),
            ("nat_rebinding", "ethernet-a", "192.0.2.4", true, false),
            ("captive_portal", "ethernet-a", "192.0.2.4", false, false),
            ("portal_cleared", "ethernet-a", "192.0.2.4", true, false),
            ("sleep", "ethernet-a", "192.0.2.4", false, false),
            ("wake", "ethernet-a", "192.0.2.4", true, true),
            (
                "server_uplink_lost",
                "ethernet-a",
                "192.0.2.4",
                false,
                false,
            ),
            (
                "server_uplink_returned",
                "ethernet-a",
                "192.0.2.4",
                true,
                false,
            ),
        ] {
            previous.default_route_interface = usable.then(|| route.into());
            previous.local_addresses.regular = vec![ip.parse()?];
            previous.last_unsuspend = wake.then(tokio::time::Instant::now);
            updates_tx.send(previous.clone())?;
            tokio::time::sleep(NETWORK_CHANGE_DEBOUNCE + Duration::from_millis(100)).await;
            tokio::time::timeout(Duration::from_secs(3), async {
                live.write_all(b"b").await?;
                live.read_exact(&mut byte).await?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .with_context(|| format!("{case} lost a live session"))??;
            assert_eq!(byte, *b"b", "{case}");
            assert_eq!(
                held_connection_id(&state, a.id()).await,
                held,
                "{case} replaced a usable connection"
            );
            assert_eq!(
                state.endpoint_handle().generation,
                generation,
                "{case} rebuilt the endpoint"
            );
            assert_eq!(
                FabricConfig::load(&b_home)?.dials(),
                declarations,
                "{case} lost a declaration"
            );
            assert!(socket.exists(), "{case} lost the Unix listener");
        }
        drop(live);
        drop(updates_tx);
        b.shutdown().await?;
        monitor.await??;
        a.shutdown().await?;
        Ok(())
    }

    /// Virtual elapsed time with real isolated endpoints and local listeners.
    /// The returning daemon binds a new UDP address with the same identity;
    /// the waiting daemon is never reconfigured or restarted.
    #[tokio::test]
    async fn a_peer_returns_after_minutes_and_hours_without_errors_or_a_helper() -> Result<()> {
        let a_dir = tempfile::tempdir()?;
        let b_dir = tempfile::tempdir()?;
        let a_home = FabricHome::new(a_dir.path());
        let b_home = FabricHome::new(b_dir.path());
        let mut a = FabricNode::start(a_home.clone()).await?;
        let b = FabricNode::start(b_home.clone()).await?;
        trust_test_peer(&a_home, &a, b.id(), "client", b.addr()).await?;
        trust_test_peer(&b_home, &b, a.id(), "server", a.addr()).await?;
        a.expose_exec("audit/echo", vec!["/bin/cat".into()]).await?;
        let addr = b
            .dial_tcp("server", "audit/echo", "127.0.0.1:0".into())
            .await?;
        for outage in [
            Duration::from_secs(5 * 60),
            Duration::from_secs(4 * 60 * 60),
        ] {
            let mut online = tokio::net::TcpStream::connect(&addr)
                .await
                .with_context(|| format!("outage={outage:?}: initial readiness connect"))?;
            online
                .write_all(b"x")
                .await
                .with_context(|| format!("outage={outage:?}: initial readiness write"))?;
            let mut byte = [0u8; 1];
            tokio::time::timeout(Duration::from_secs(3), online.read_exact(&mut byte))
                .await
                .with_context(|| format!("outage={outage:?}: initial readiness read timed out"))?
                .with_context(|| format!("outage={outage:?}: initial readiness read"))?;
            drop(online);
            let peer = a.id();
            a.shutdown()
                .await
                .with_context(|| format!("outage={outage:?}: stop peer before outage"))?;
            let state = b.state();
            tokio::time::timeout(Duration::from_secs(3), async {
                while !state.peer_connections.presence.offline(peer) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .with_context(|| format!("outage={outage:?}: wait for offline presence"))?;
            let failures_before = state
                .telemetry
                .peer("server")
                .map_or(0, |stats| stats.resume_failures);
            tokio::time::pause();
            tokio::time::advance(outage).await;
            for _ in 0..8 {
                let mut offline = tokio::net::TcpStream::connect(&addr).await?;
                let result =
                    tokio::time::timeout(Duration::from_millis(200), offline.read(&mut byte)).await;
                assert!(
                    matches!(result, Ok(Ok(0)) | Ok(Err(_))),
                    "cached offline request hung after {outage:?}"
                );
            }
            tokio::time::resume();
            assert_eq!(
                state
                    .telemetry
                    .peer("server")
                    .map_or(0, |stats| stats.resume_failures),
                failures_before,
                "absence was counted as a failure"
            );
            let returned = Instant::now();
            a = FabricNode::start(a_home.clone())
                .await
                .with_context(|| format!("outage={outage:?}: restart peer"))?;
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    if !state.peer_connections.presence.offline(peer) {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                let mut live = tokio::net::TcpStream::connect(&addr)
                    .await
                    .with_context(|| format!("outage={outage:?}: post-return connect"))?;
                live.write_all(b"y")
                    .await
                    .with_context(|| format!("outage={outage:?}: post-return write"))?;
                live.read_exact(&mut byte)
                    .await
                    .with_context(|| format!("outage={outage:?}: post-return read"))?;
                assert_eq!(byte, *b"y");
                Ok::<_, anyhow::Error>(())
            })
            .await
            .with_context(|| {
                format!("outage={outage:?}: wait for online presence and return reply")
            })??;
            assert!(returned.elapsed() < Duration::from_secs(5));
            println!(
                "outage={outage:?} virtual; real return tunnel={:?}",
                returned.elapsed()
            );
        }
        b.shutdown().await?;
        a.shutdown().await?;
        Ok(())
    }
}
