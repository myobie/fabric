//! The daemon's side of admission keys: answering the admission handshake,
//! joining the machines a held key names, and installing new members.
//!
//! The handshake itself lives in `crate::trust::admit` and knows nothing about
//! the daemon; this module gives it this machine's rules, held keys and member
//! store. See docs/trust.md.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use iroh::{EndpointAddr, EndpointId, PublicKey, endpoint::Connection};
use time::OffsetDateTime;
use tokio::sync::{Mutex, Semaphore};
use tracing::{debug, info, warn};

use super::DaemonState;
use crate::{
    config::PeerBook,
    trust::{
        HeldKey, KeyStore, Refusal,
        admit::{self, ADMIT_ALPN, Admitter, Joined},
    },
};

/// At most this many admission handshakes are answered at once. A handshake is
/// cheap, and anyone may start one, so this bounds what a stranger can cost.
static ANSWERING: Semaphore = Semaphore::const_new(4);
/// Member-store writes are read-modify-write; one at a time.
static MEMBER_WRITES: Mutex<()> = Mutex::const_new(());

/// How long the join loop waits between rounds when every target is done, and
/// the longest it backs off to when some are not.
const SETTLED_INTERVAL: Duration = Duration::from_secs(30 * 60);
const FIRST_RETRY: Duration = Duration::from_secs(15);
const MAX_RETRY: Duration = Duration::from_secs(10 * 60);

/// This machine's view of trust at one moment, as the handshake needs it.
struct DaemonAdmitter {
    state: Arc<DaemonState>,
    book: PeerBook,
    held: Vec<HeldKey>,
    /// Set when a member was admitted, so the caller installs the new book.
    admitted_any: std::sync::atomic::AtomicBool,
}

impl DaemonAdmitter {
    async fn snapshot(state: &Arc<DaemonState>) -> Self {
        let book = state.peer_book.read().await.clone();
        let store = KeyStore::new(state.home.keys_dir());
        let held = tokio::task::spawn_blocking(move || store.load_all())
            .await
            .map_err(anyhow::Error::from)
            .and_then(|loaded| loaded)
            .unwrap_or_else(|error| {
                warn!(%error, "could not read held admission keys");
                Vec::new()
            });
        Self {
            state: state.clone(),
            book,
            held,
            admitted_any: false.into(),
        }
    }

    /// Install the member list written by this handshake, through the same
    /// reload every other policy change goes through.
    async fn install_if_changed(&self) {
        if self.admitted_any.load(std::sync::atomic::Ordering::SeqCst)
            && let Err(error) = self.state.reload_peers().await
        {
            warn!(%error, "admitted a member but could not reload the peer book");
        }
    }
}

impl Admitter for DaemonAdmitter {
    fn accepted(&self) -> Vec<PublicKey> {
        self.book.trust().accepted_keys(OffsetDateTime::now_utc())
    }

    fn held(&self) -> Vec<HeldKey> {
        self.held.clone()
    }

    async fn admit(&self, node: EndpointId, key: PublicKey) -> Result<Vec<EndpointId>, Refusal> {
        let _write = MEMBER_WRITES.lock().await;
        let store = PeerBook::member_store(&self.state.home);
        let now = OffsetDateTime::now_utc();
        let trust = self.book.trust().clone();
        let result =
            tokio::task::spawn_blocking(move || -> Result<Result<Vec<EndpointId>, Refusal>> {
                let mut members = store.load()?;
                if let Err(refusal) = members.admit(node, key, &trust, now) {
                    return Ok(Err(refusal));
                }
                let live = members
                    .live_members_of(&key, &trust, now)
                    .map(|member| member.node)
                    .collect();
                store.save(&members)?;
                Ok(Ok(live))
            })
            .await;
        match result {
            Ok(Ok(Ok(live))) => {
                self.admitted_any
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                info!(peer = %node, key = %key.fmt_short(), "admitted a member by admission key");
                Ok(live)
            }
            Ok(Ok(Err(refusal))) => Err(refusal),
            Ok(Err(error)) => {
                warn!(%error, peer = %node, "could not record an admitted member");
                Err(Refusal::KeyNotAccepted)
            }
            Err(error) => {
                warn!(%error, peer = %node, "member store task failed");
                Err(Refusal::KeyNotAccepted)
            }
        }
    }
}

/// Answer one incoming admission connection.
pub(super) async fn serve(connection: Connection, state: Arc<DaemonState>) -> Result<()> {
    let Ok(_slot) = ANSWERING.try_acquire() else {
        connection.close(503u32.into(), b"admission capacity exhausted");
        anyhow::bail!("admission capacity exhausted");
    };
    let client = connection.remote_id();
    let (send, recv) = tokio::time::timeout(admit::DEADLINE, connection.accept_bi())
        .await
        .context("admission stream did not open")??;
    let admitter = DaemonAdmitter::snapshot(&state).await;
    let outcome = admit::serve(tokio::io::join(recv, send), state.id(), client, &admitter).await;
    admitter.install_if_changed().await;
    // Let the client read the outcome before the connection goes away.
    let _ = tokio::time::timeout(Duration::from_secs(5), connection.closed()).await;
    let outcome = outcome?;
    debug!(peer = %client, admitted = outcome.admitted_by.is_some(), "answered an admission handshake");
    Ok(())
}

impl DaemonState {
    /// Run the admission handshake against `target` with every key this
    /// machine holds and accepts. Used by the join loop and by tests.
    pub async fn admit_to(self: &Arc<Self>, target: EndpointAddr) -> Result<Joined> {
        let server = target.id;
        let endpoint = self.current_endpoint();
        let connection =
            tokio::time::timeout(admit::DEADLINE, endpoint.connect(target, ADMIT_ALPN))
                .await
                .context("admission connection timed out")??;
        let (send, recv) = connection.open_bi().await?;
        let admitter = DaemonAdmitter::snapshot(self).await;
        let joined = admit::join(
            tokio::io::join(recv, send),
            endpoint.id(),
            server,
            &admitter,
        )
        .await;
        connection.close(0u32.into(), b"done");
        admitter.install_if_changed().await;
        joined
    }
}

/// What decides who the join loop must (re)admit with: the keys this machine
/// accepts and the keys it holds, with their bootstrap machines. A change means
/// a handshake that already happened may now record more, so every target is
/// joined again.
type TrustSignature = (Vec<PublicKey>, Vec<(PublicKey, Vec<EndpointId>)>);

async fn load_held(state: &Arc<DaemonState>) -> Vec<HeldKey> {
    let store = KeyStore::new(state.home.keys_dir());
    match tokio::task::spawn_blocking(move || store.load_all()).await {
        Ok(Ok(held)) => held,
        Ok(Err(error)) => {
            warn!(%error, "could not read held admission keys");
            Vec::new()
        }
        Err(_) => Vec::new(),
    }
}

async fn trust_signature(state: &Arc<DaemonState>, held: &[HeldKey]) -> TrustSignature {
    let mut accepted = state
        .peer_book
        .read()
        .await
        .trust()
        .accepted_keys(OffsetDateTime::now_utc());
    accepted.sort();
    let mut held: Vec<_> = held
        .iter()
        .map(|key| {
            let mut bootstrap = key.bootstrap.clone();
            bootstrap.sort();
            (key.id(), bootstrap)
        })
        .collect();
    held.sort();
    (accepted, held)
}

/// Keep joining the machines named by held keys, and the members they report,
/// until each has admitted this machine. Quiet once settled: one round per
/// `SETTLED_INTERVAL`, and only for targets that have not admitted us yet. A
/// reload that changes which keys are held or accepted starts a round at once
/// and joins every target again, so both sides record each other without a
/// restart.
pub(super) async fn join_loop(state: Arc<DaemonState>) {
    let mut admitted_us: HashSet<EndpointId> = HashSet::new();
    let mut learned: HashMap<PublicKey, HashSet<EndpointId>> = HashMap::new();
    let mut retry = FIRST_RETRY;
    let mut signature: Option<TrustSignature> = None;
    loop {
        let held = load_held(&state).await;
        let current = trust_signature(&state, &held).await;
        if signature.as_ref() != Some(&current) {
            admitted_us.clear();
            retry = FIRST_RETRY;
            signature = Some(current);
        }
        let local = state.id();
        let mut pending = 0usize;
        let mut tried: HashSet<(PublicKey, EndpointId)> = HashSet::new();
        // A handshake reports the key's other members, and they are joined in
        // this same round: waiting for the next one would leave a new member
        // unknown to the others for as long as the settled interval.
        loop {
            let tried_before = tried.len();
            for key in &held {
                let mut targets: Vec<EndpointId> = key.bootstrap.clone();
                targets.extend(learned.get(&key.id()).into_iter().flatten().copied());
                let mut seen = HashSet::new();
                targets.retain(|target| {
                    *target != local
                        && seen.insert(*target)
                        && !tried.contains(&(key.id(), *target))
                });
                for target in targets {
                    tried.insert((key.id(), target));
                    if admitted_us.contains(&target) {
                        continue;
                    }
                    if state.cancel.is_cancelled() {
                        return;
                    }
                    match state.admit_to(EndpointAddr::new(target)).await {
                        Ok(joined) if joined.outcome.admitted_by.is_some() => {
                            admitted_us.insert(target);
                            learned
                                .entry(key.id())
                                .or_default()
                                .extend(joined.outcome.members.iter().copied());
                            info!(peer = %target, key = %key.name, "joined by admission key");
                        }
                        Ok(joined) => {
                            pending += 1;
                            debug!(peer = %target, key = %key.name, refusal = ?joined.outcome.refusal, "not admitted");
                        }
                        Err(error) => {
                            pending += 1;
                            debug!(peer = %target, key = %key.name, %error, "admission attempt failed");
                        }
                    }
                }
            }
            if tried.len() == tried_before {
                break;
            }
        }
        let wait = if pending == 0 {
            retry = FIRST_RETRY;
            SETTLED_INTERVAL
        } else {
            let wait = retry;
            retry = (retry * 2).min(MAX_RETRY);
            wait
        };
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            tokio::select! {
                _ = state.cancel.cancelled() => return,
                _ = tokio::time::sleep_until(deadline) => break,
                _ = state.trust_changed.notified() => {
                    let held = load_held(&state).await;
                    if signature.as_ref() != Some(&trust_signature(&state, &held).await) {
                        break;
                    }
                }
            }
        }
    }
}
