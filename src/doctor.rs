//! What is wrong with this machine, in words a stranger can act on.
//!
//! # Honest verdicts
//!
//! `Ok`, `Informational`, `Setup`, `Problem`, and `Unknown`. A doctor is
//! trusted INSTEAD of investigating, so a check that says `ok` when it could not
//! look is worse than one that admits it — the person stops looking and the
//! fault stays. Four separate checks did exactly that this week, and every one
//! of them erred toward "fine".
//!
//! So `Unknown` is first class and it counts as needing attention.
//!
//! # `Setup` is not a fault
//!
//! A machine that installed fabric five minutes ago has nothing wrong with it.
//! Reporting a wall of red on the first run teaches a person to ignore the tool,
//! and this is the page a stranger meets first.
//!
//! The discriminator is not a softer verdict, it is a different question:
//! **absence of EVERYTHING is setup, absence of one thing among many is a
//! problem.** A machine with no key, no peers and no service has never been
//! configured. A machine with a key and peers but no service was configured and
//! something is missing.
//!
//! The exit code stays honest either way — an unconfigured machine is not ready,
//! and a script asking "is this ready" gets told no. An unknown-only run uses
//! code 3, so a script can distinguish uncertainty from work it must perform.
//!
//! # It never fixes anything
//!
//! It says what is wrong and what to type. A tool that changes things is a
//! different tool with a different risk profile.

use std::path::PathBuf;

/// How a single check came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Ok,
    /// The check established a useful limitation that needs no action.
    Informational,
    /// Not done yet on a machine that has never been configured.
    Setup,
    Problem,
    /// The check could not establish an answer. Counts as needing attention,
    /// because a guess in the reassuring direction is the failure this tool
    /// exists to prevent.
    Unknown,
}

impl Verdict {
    pub fn needs_attention(self) -> bool {
        !matches!(self, Verdict::Ok | Verdict::Informational)
    }

    pub fn token(self) -> &'static str {
        match self {
            Verdict::Ok => "ok",
            Verdict::Informational => "info",
            Verdict::Setup => "setup",
            Verdict::Problem => "problem",
            Verdict::Unknown => "unknown",
        }
    }
}

/// Why doctor could not learn a reachable peer's build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerVersionError {
    /// The peer intentionally does not serve exec to this machine.
    PolicyRefusal(String),
    /// The version command or its connection failed unexpectedly.
    Failed(String),
}

impl PeerVersionError {
    fn reason(&self) -> &str {
        match self {
            Self::PolicyRefusal(reason) | Self::Failed(reason) => reason,
        }
    }
}

/// One line of the report.
#[derive(Debug, Clone)]
pub struct Finding {
    pub check: String,
    pub verdict: Verdict,
    /// What is true, in a sentence.
    pub detail: String,
    /// What to type next. Present whenever there is something to do.
    pub action: Option<String>,
}

impl Finding {
    fn new(check: &str, verdict: Verdict, detail: impl Into<String>) -> Self {
        Self {
            check: check.to_string(),
            verdict,
            detail: detail.into(),
            action: None,
        }
    }

    fn with_action(mut self, action: impl Into<String>) -> Self {
        self.action = Some(action.into());
        self
    }
}

/// What a peer looks like from here.
#[derive(Debug, Clone)]
pub struct PeerFact {
    pub label: String,
    /// This peer is expected to disconnect and return.
    pub roaming: bool,
    pub has_address: bool,
    /// Whether this peer has at least one incoming service grant here.
    /// `None` means the peer configuration could not be read.
    pub has_grants: Option<bool>,
    /// This machine may dial the peer and the peer may never use anything here.
    pub dial_only: bool,
    /// The peer only connects here. This machine never dials or probes it, so
    /// its reachability is whether it is connected now, and its build is not
    /// asked for.
    pub inbound_only: bool,
    /// The peer is dial-only and peers.toml still lists grants for it. They are
    /// ignored; the file contradicts itself.
    pub ignored_grants: bool,
    /// `None` when the check could not run at all.
    pub reachable: Option<bool>,
    /// The peer is up and trusts this machine but has not granted it `echo`, so
    /// the ping that measures reachability was refused.
    pub echo_denied: bool,
    /// What the peer reports as its version, if it could be asked.
    pub version: Option<String>,
    /// Why it could not be asked. A count of peers you could not reach is not
    /// something a stranger can act on; the name and the reason are.
    pub version_error: Option<PeerVersionError>,
}

/// What one sync entry looks like.
#[derive(Debug, Clone)]
pub struct SyncFact {
    pub name: String,
    pub folder: PathBuf,
    pub folder_exists: bool,
    pub drift_clean: bool,
    /// Paths the last scan saw but could not read as syncable files.
    pub scan_issues: Vec<(String, String)>,
    /// Peers this entry has stopped syncing with, and why.
    pub stopped: Vec<(String, String)>,
    /// The process that currently owns this configured entry.
    pub runtime_owner: String,
}

/// Everything the checks reason about. Gathered by IO, then handed to pure code.
#[derive(Debug, Clone)]
pub struct Facts {
    pub has_identity: bool,
    /// Does an OS service apply to this home at all?
    ///
    /// `service install` is prod-only, so for a `--home` that is not the default
    /// state root there is no unit to look for. The unit path is per-USER, not
    /// per-home, so without this a fresh `--home` on a configured machine sees
    /// the prod plist and reports itself as configured. That turned the whole
    /// first-run report red, which is the one thing this design was for.
    pub manages_service: bool,
    pub daemon_running: bool,
    /// Whether the managed service will start on boot, not merely whether its
    /// unit file exists. Presence is not enablement.
    pub service: ServiceEnablement,
    pub sync_service: ServiceEnablement,
    /// Whether the managed install path has a sibling `fabric-sync` binary.
    /// `None` means the path could not be established.
    pub sync_companion_binary: Option<bool>,
    pub sync_runtime: crate::control::SyncRuntimeStatus,
    /// What the macOS service runs. `None` unless this is the managed home on
    /// macOS with a signing identity configured.
    pub macos_app: Option<crate::macos_app::AppState>,
    pub own_version: String,
    pub peers: Vec<PeerFact>,
    pub syncs: Vec<SyncFact>,
}

impl Facts {
    /// Has this machine ever been configured?
    ///
    /// No identity, no peers, and no service. Anything else means somebody set
    /// something up, so a gap is a fault rather than a next step.
    fn never_configured(&self) -> bool {
        !self.has_identity
            && self.peers.is_empty()
            && !(self.manages_service
                && matches!(
                    self.service,
                    ServiceEnablement::Enabled | ServiceEnablement::PresentNotEnabled
                ))
    }
}

fn is_fabric_only_transition(facts: &Facts) -> bool {
    facts.manages_service
        && facts.daemon_running
        && facts.sync_service == ServiceEnablement::NotInstalled
        && facts.sync_companion_binary == Some(false)
        && facts.sync_runtime.owner == "embedded"
        && facts.sync_runtime.companion == "absent"
}

/// Turn facts into findings. Pure, so every outcome is testable.
pub fn diagnose(facts: &Facts) -> Vec<Finding> {
    let fresh = facts.never_configured();
    let fabric_only_transition = is_fabric_only_transition(facts);
    let mut out = Vec::new();

    out.push(if facts.has_identity {
        Finding::new("identity", Verdict::Ok, "this machine has a key")
    } else {
        Finding::new(
            "identity",
            if fresh {
                Verdict::Setup
            } else {
                Verdict::Problem
            },
            "this machine has no key, so no peer can recognise it",
        )
        .with_action("fabric key generate")
    });

    out.push(if !facts.manages_service {
        Finding::new(
            "service",
            Verdict::Ok,
            "this home is not the managed one, so no OS service applies to it",
        )
    } else {
        match facts.service {
            ServiceEnablement::Enabled => Finding::new(
                "service",
                Verdict::Ok,
                "installed, enabled, and will start on boot",
            ),
            // The unit file exists but the manager will not start it on boot. This
            // is NOT the same as "installed": a reboot leaves no daemon. It reads
            // differently from "not installed" because the repair differs.
            ServiceEnablement::PresentNotEnabled => Finding::new(
                "service",
                if fresh {
                    Verdict::Setup
                } else {
                    Verdict::Problem
                },
                "the service is installed but not enabled, so it will not start after a reboot",
            )
            .with_action("fabric service install"),
            ServiceEnablement::NotInstalled => Finding::new(
                "service",
                if fresh {
                    Verdict::Setup
                } else {
                    Verdict::Problem
                },
                "fabric is not installed as a service, so it will not come back after a reboot",
            )
            .with_action("fabric service install"),
            ServiceEnablement::Unknown => Finding::new(
                "service",
                Verdict::Unknown,
                "could not tell whether fabric is enabled as a service",
            ),
        }
    });

    out.push(if facts.daemon_running {
        Finding::new("daemon", Verdict::Ok, "running and answering")
    } else if fresh {
        Finding::new("daemon", Verdict::Setup, "not running yet").with_action("fabric up")
    } else {
        Finding::new(
            "daemon",
            Verdict::Problem,
            "not running, so nothing on this machine is reachable by a peer",
        )
        .with_action("fabric up")
    });

    if facts.manages_service {
        out.push(if fabric_only_transition {
            Finding::new(
                "sync service",
                Verdict::Ok,
                "the fabric-only transition does not install a sync companion service",
            )
        } else {
            match (facts.sync_service, facts.sync_companion_binary) {
                (ServiceEnablement::Enabled, Some(true)) => Finding::new(
                    "sync service",
                    Verdict::Ok,
                    "the sync companion is installed and enabled",
                ),
                (ServiceEnablement::Enabled, Some(false)) => Finding::new(
                    "sync service",
                    Verdict::Problem,
                    "the sync companion service is enabled, but its binary is absent",
                )
                .with_action("install a matched fabric and fabric-sync pair"),
                (ServiceEnablement::Enabled, None) => Finding::new(
                    "sync service",
                    Verdict::Unknown,
                    "could not verify the binary used by the sync companion service",
                ),
                (ServiceEnablement::PresentNotEnabled, Some(false)) => Finding::new(
                    "sync service",
                    if fresh {
                        Verdict::Setup
                    } else {
                        Verdict::Problem
                    },
                    "the sync companion service is not enabled, and its binary is absent",
                )
                .with_action("install a matched fabric and fabric-sync pair"),
                (ServiceEnablement::PresentNotEnabled, _) => Finding::new(
                    "sync service",
                    if fresh {
                        Verdict::Setup
                    } else {
                        Verdict::Problem
                    },
                    "the sync companion is installed but not enabled",
                )
                .with_action("fabric service install"),
                (ServiceEnablement::NotInstalled, Some(true)) => Finding::new(
                    "sync service",
                    if fresh {
                        Verdict::Setup
                    } else {
                        Verdict::Problem
                    },
                    "the sync companion service is absent",
                )
                .with_action("fabric service install"),
                (ServiceEnablement::NotInstalled, Some(false)) => Finding::new(
                    "sync service",
                    if fresh {
                        Verdict::Setup
                    } else {
                        Verdict::Problem
                    },
                    "the sync companion binary and service are absent",
                )
                .with_action("install a matched fabric and fabric-sync pair"),
                (ServiceEnablement::NotInstalled, None) => Finding::new(
                    "sync service",
                    Verdict::Unknown,
                    "could not tell whether the absent sync service has a companion binary",
                ),
                (ServiceEnablement::Unknown, _) => Finding::new(
                    "sync service",
                    Verdict::Unknown,
                    "could not tell whether the sync companion is enabled",
                ),
            }
        });
    }

    if let Some(state) = &facts.macos_app {
        use crate::macos_app::AppState;
        out.push(match state {
            AppState::Current { identity } => Finding::new(
                "macos app",
                Verdict::Ok,
                format!(
                    "the service runs the installed build signed by {identity}, so macOS keeps \
                     its privacy permissions across updates"
                ),
            ),
            AppState::PlainBinary => Finding::new(
                "macos app",
                Verdict::Problem,
                "a signing identity is configured, but the service runs the installed binary \
                 directly, so macOS asks again for its privacy permissions after each update",
            )
            .with_action("fabric service install"),
            AppState::Stale => Finding::new(
                "macos app",
                Verdict::Problem,
                "the service runs a signed app that is not the installed build",
            )
            .with_action("fabric service install"),
        });
    }

    out.push(if facts.sync_runtime.owner == "unavailable" {
        Finding::new(
            "sync runtime",
            if fresh {
                Verdict::Setup
            } else {
                Verdict::Problem
            },
            "the sync runtime is unavailable",
        )
        .with_action("start the fabric daemon and sync companion")
    } else if fabric_only_transition {
        Finding::new(
            "sync runtime",
            Verdict::Ok,
            "embedded sync is active; this fabric-only transition has no companion",
        )
    } else if facts.manages_service && facts.sync_runtime.companion == "absent" {
        let finding = Finding::new(
            "sync runtime",
            Verdict::Problem,
            format!(
                "{} sync is active, but the supervised companion is absent",
                facts.sync_runtime.owner
            ),
        );
        match facts.sync_companion_binary {
            Some(true) => finding.with_action("fabric service install"),
            Some(false) => finding.with_action("install a matched fabric and fabric-sync pair"),
            None => Finding::new(
                "sync runtime",
                Verdict::Unknown,
                "the sync companion is absent, and its binary could not be checked",
            ),
        }
    } else if facts.sync_runtime.companion == "incompatible" {
        Finding::new(
            "sync runtime",
            Verdict::Problem,
            "the sync companion does not match the running daemon",
        )
        .with_action("install a matched fabric and fabric-sync pair")
    } else if facts.sync_runtime.companion == "unknown" {
        Finding::new(
            "sync runtime",
            Verdict::Unknown,
            "could not tell whether the sync companion is compatible",
        )
    } else {
        Finding::new(
            "sync runtime",
            Verdict::Ok,
            format!(
                "owner={}, companion={}",
                facts.sync_runtime.owner, facts.sync_runtime.companion
            ),
        )
    });

    if facts.peers.is_empty() {
        out.push(
            Finding::new(
                "peers",
                if fresh {
                    Verdict::Setup
                } else {
                    Verdict::Problem
                },
                "no peers are trusted, so there is nobody to reach",
            )
            .with_action("fabric add <their node id> <a name for them>"),
        );
    } else {
        for peer in &facts.peers {
            out.push(peer_finding(peer));
        }
        out.extend(version_findings(facts));
    }

    for sync in &facts.syncs {
        out.extend(sync_findings(sync));
    }

    out
}

fn peer_finding(peer: &PeerFact) -> Finding {
    let label = &peer.label;
    if peer.inbound_only {
        let state = if peer.reachable == Some(true) {
            "connected now"
        } else {
            "not connected now, which is normal"
        };
        return Finding::new(
            "peer",
            Verdict::Informational,
            format!(
                "{label} is inbound-only: it only connects here, so this machine never \
                 dials or probes it ({state})"
            ),
        );
    }
    let finding = match peer.reachable {
        Some(true) if peer.echo_denied => Finding::new(
            "peer",
            Verdict::Informational,
            format!(
                "{label} is up, but has not granted this machine echo, so fabric ping and \
                 fabric status cannot measure it"
            ),
        ),
        Some(true) => Finding::new("peer", Verdict::Ok, format!("{label} is reachable")),
        Some(false) => Finding::new(
            "peer",
            Verdict::Informational,
            format!("{label} is offline; it may return at any time"),
        ),
        None => Finding::new(
            "peer",
            Verdict::Unknown,
            format!("could not test whether {label} is reachable"),
        ),
    };
    if peer.dial_only {
        if peer.ignored_grants {
            return Finding::new(
                "peer",
                Verdict::Problem,
                format!(
                    "{label} is dial-only but peers.toml still lists grants for it; fabric \
                     ignores them and grants it nothing"
                ),
            )
            .with_action(format!(
                "delete the allow entries for {label} from peers.toml; the next save would remove them anyway"
            ));
        }
        return Finding {
            verdict: match finding.verdict {
                Verdict::Ok => Verdict::Informational,
                verdict => verdict,
            },
            detail: format!(
                "{}; it is dial-only, so this machine may dial it and it can use nothing here",
                finding.detail
            ),
            ..finding
        };
    }
    if peer.has_grants != Some(false) {
        return finding;
    }
    // An empty allow list is a choice, not a fault: this machine knows the
    // peer and grants it nothing, which is what `fabric add` without --allow
    // writes. Worth saying, never worth an exit code.
    Finding {
        verdict: match finding.verdict {
            Verdict::Ok => Verdict::Informational,
            verdict => verdict,
        },
        detail: format!(
            "{}; it has no grants on this machine, so it can reach no service here",
            finding.detail
        ),
        ..finding
    }
}

/// A fleet on mixed builds runs the degraded path and says nothing about it.
///
/// This check exists because that cost two days: one old peer among three was
/// producing 99.996% of the wire traffic, and every counter read healthy.
fn version_findings(facts: &Facts) -> Vec<Finding> {
    let mut behind: Vec<&PeerFact> = Vec::new();
    let mut unknown: Vec<&PeerFact> = Vec::new();
    let mut policy_unavailable: Vec<&PeerFact> = Vec::new();
    let mut away: Vec<&PeerFact> = Vec::new();
    let mut inbound: Vec<&PeerFact> = Vec::new();
    for peer in &facts.peers {
        if peer.inbound_only {
            inbound.push(peer);
            continue;
        }
        match &peer.version {
            Some(version) if version != &facts.own_version => behind.push(peer),
            Some(_) => {}
            None if peer.reachable == Some(false) => away.push(peer),
            None if matches!(peer.version_error, Some(PeerVersionError::PolicyRefusal(_))) => {
                policy_unavailable.push(peer);
            }
            None => unknown.push(peer),
        }
    }
    let mut out = Vec::new();
    if !behind.is_empty() {
        let names: Vec<&str> = behind.iter().map(|p| p.label.as_str()).collect();
        out.push(
            Finding::new(
                "versions",
                Verdict::Problem,
                format!(
                    "{} is on a different build from this machine ({}). A mixed fleet \
                     falls back to sending whole manifests, which is slow and silent",
                    names.join(", "),
                    facts.own_version
                ),
            )
            .with_action(format!("fabric exec {} -- fabric update", names[0])),
        );
    }

    if !unknown.is_empty() || !policy_unavailable.is_empty() || !away.is_empty() {
        // Say what IS known as well. On the fleet's first real run this
        // reported one unknown peer and nothing else, so a reader could not
        // tell "one of three" from "one of one" — and the reassuring half is
        // the half that says how much of the fleet was actually checked.
        let asked = facts.peers.len() - inbound.len();
        let known = asked - unknown.len() - policy_unavailable.len() - away.len();
        if known > 0 && behind.is_empty() {
            out.push(Finding::new(
                "versions",
                Verdict::Ok,
                format!(
                    "{known} of {asked} peers answered, and all of them are on {}",
                    facts.own_version
                ),
            ));
        }
        for peer in &unknown {
            let reason = peer
                .version_error
                .as_ref()
                .map(PeerVersionError::reason)
                .unwrap_or("it did not answer");
            let detail = if peer.roaming {
                format!(
                    "{} build is unknown, roaming: {reason}. A peer on an older build makes \
                     the whole fleet send whole manifests, and nothing else reports that",
                    peer.label
                )
            } else {
                format!(
                    "could not ask {} which build it is on: {reason}. A peer on an \
                     older build makes the whole fleet send whole manifests, and \
                     nothing else reports that",
                    peer.label
                )
            };
            out.push(Finding::new("versions", Verdict::Unknown, detail));
        }
        for peer in &policy_unavailable {
            let reason = peer
                .version_error
                .as_ref()
                .map(PeerVersionError::reason)
                .unwrap_or("the peer refused exec");
            out.push(Finding::new(
                "versions",
                Verdict::Informational,
                format!(
                    "cannot check {} build because it does not serve exec: {reason}. If it runs an \
                     older build, the fleet sends whole manifests",
                    peer.label
                ),
            ));
        }
        for peer in &away {
            out.push(Finding::new(
                "versions",
                Verdict::Informational,
                format!(
                    "{} is offline; its build can be checked when it returns",
                    peer.label
                ),
            ));
        }
    }

    for peer in &inbound {
        out.push(Finding::new(
            "versions",
            Verdict::Informational,
            format!(
                "{} build is not checked: it is inbound-only, so this machine never dials it",
                peer.label
            ),
        ));
    }

    if behind.is_empty()
        && unknown.is_empty()
        && policy_unavailable.is_empty()
        && away.is_empty()
        && inbound.len() < facts.peers.len()
    {
        out.push(Finding::new(
            "versions",
            Verdict::Ok,
            if inbound.is_empty() {
                format!("every peer is on {}", facts.own_version)
            } else {
                format!("every peer this machine dials is on {}", facts.own_version)
            },
        ));
    }
    out
}

fn sync_findings(sync: &SyncFact) -> Vec<Finding> {
    let name = &sync.name;
    let mut out = Vec::new();

    if sync.runtime_owner == "unavailable" {
        out.push(
            Finding::new(
                "sync",
                Verdict::Problem,
                format!("{name} is configured, but its sync runtime is unavailable"),
            )
            .with_action("start the fabric daemon and sync companion"),
        );
    }

    if !sync.folder_exists {
        // Deliberately silent in the engine: a folder that vanished must not be
        // read as "everything was deleted". Correct, and invisible, which is
        // exactly why it belongs here.
        out.push(
            Finding::new(
                "sync",
                Verdict::Problem,
                format!(
                    "{name} points at {} , which does not exist. fabric will not \
                     replicate anything for this entry and will not complain, \
                     because a folder that disappears must never be read as a \
                     mass delete",
                    sync.folder.display()
                ),
            )
            .with_action(format!(
                "create {} , or fix the folder in syncs.toml",
                sync.folder.display()
            )),
        );
        return out;
    }

    for (path, reason) in &sync.scan_issues {
        let finding = if reason == "too-large" {
            Finding::new(
                "sync",
                Verdict::Problem,
                format!(
                    "{name} cannot sync {path}: the file exceeds 512 MiB. fabric still treats it as present"
                ),
            )
            .with_action(format!(
                "reduce {path} to 512 MiB or less, or exclude it from {name}"
            ))
        } else {
            Finding::new(
                "sync",
                Verdict::Unknown,
                format!(
                    "{name} cannot read {path} as a syncable file. fabric will not treat it as deleted"
                ),
            )
            .with_action(format!("make {path} a readable regular file, or exclude it from {name}"))
        };
        out.push(finding);
    }

    for (peer, reason) in &sync.stopped {
        // Denied waits for a person; unreachable waits for the network. Telling
        // them apart is the difference between a chore and weather.
        let finding = if reason == "away" {
            Finding::new(
                "sync",
                Verdict::Ok,
                format!("{name} is waiting for roaming peer {peer}, which is away"),
            )
        } else if reason == "unknown" && peer == "*" {
            Finding::new(
                "sync",
                Verdict::Problem,
                format!(
                    "{name} selects every trusted peer and this machine has no trusted \
                     peer, so it is syncing with nobody"
                ),
            )
            .with_action("fabric add <nodeid> <name> for at least one peer")
        } else if reason == "unknown" {
            Finding::new(
                "sync",
                Verdict::Problem,
                format!(
                    "{name} names a peer {peer} that is not in peers.toml, so it is \
                     syncing with nobody by that name. This will not fix itself"
                ),
            )
            .with_action(format!(
                "fix the name in syncs.toml, or `fabric add <nodeid> {peer}`"
            ))
        } else if reason == "denied" {
            Finding::new(
                "sync",
                Verdict::Problem,
                format!(
                    "{name} has stopped syncing with {peer}: it is not permitted to. \
                     This will not fix itself"
                ),
            )
            .with_action(format!(
                "on {peer}, add `sync` to this machine's allow list in peers.toml"
            ))
        } else if reason == "missing-entry" {
            Finding::new(
                "sync",
                Verdict::Problem,
                format!(
                    "{name} has stopped syncing with {peer}: {peer} has no local sync entry named {name}"
                ),
            )
            .with_action(format!(
                "on {peer}, add {name} to syncs.toml or fix the shared entry name"
            ))
        } else if reason == "too-large" {
            Finding::new(
                "sync",
                Verdict::Problem,
                format!("{name} has stopped syncing with {peer}: sync content exceeds 512 MiB"),
            )
            .with_action(format!(
                "reduce the large file to 512 MiB or less, or exclude it from {name}"
            ))
        } else {
            Finding::new(
                "sync",
                Verdict::Problem,
                format!("{name} has stopped syncing with {peer}: {peer} is unreachable"),
            )
            .with_action(format!("this usually clears when {peer} comes back"))
        };
        out.push(finding);
    }

    if sync.runtime_owner != "unavailable" && !sync.drift_clean {
        out.push(Finding::new(
            "sync",
            Verdict::Problem,
            format!("{name} has drifted: what is on disk does not match what fabric recorded"),
        ));
    }

    if sync.runtime_owner != "unavailable"
        && sync.stopped.is_empty()
        && sync.scan_issues.is_empty()
        && sync.drift_clean
    {
        out.push(Finding::new(
            "sync",
            Verdict::Ok,
            format!("{name} is clean and syncing with every peer"),
        ));
    }
    out
}

/// How the whole run came out.
pub fn exit_code(findings: &[Finding]) -> i32 {
    if findings
        .iter()
        .any(|f| matches!(f.verdict, Verdict::Setup | Verdict::Problem))
    {
        1
    } else if findings.iter().any(|f| f.verdict == Verdict::Unknown) {
        3
    } else {
        0
    }
}

/// The opening line, which is different on a machine that is simply new.
pub fn opening(facts: &Facts) -> Option<String> {
    if facts.never_configured() {
        Some(
            "fabric is not set up on this machine yet. Nothing is wrong; this is \
             where every machine starts. The steps marked `setup` below are what \
             is left to do."
                .to_string(),
        )
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn configured() -> Facts {
        Facts {
            has_identity: true,
            manages_service: true,
            daemon_running: true,
            service: ServiceEnablement::Enabled,
            sync_service: ServiceEnablement::Enabled,
            sync_companion_binary: Some(true),
            sync_runtime: crate::control::SyncRuntimeStatus {
                owner: "embedded".to_string(),
                companion: "standby".to_string(),
            },
            macos_app: None,
            own_version: "0.2.0+abc".to_string(),
            peers: vec![PeerFact {
                label: "vps".to_string(),
                roaming: false,
                has_address: true,
                has_grants: Some(true),
                dial_only: false,
                inbound_only: false,
                ignored_grants: false,
                reachable: Some(true),
                echo_denied: false,
                version: Some("0.2.0+abc".to_string()),
                version_error: None,
            }],
            syncs: vec![SyncFact {
                name: "bus".to_string(),
                folder: PathBuf::from("/tmp/bus"),
                folder_exists: true,
                drift_clean: true,
                scan_issues: Vec::new(),
                stopped: Vec::new(),
                runtime_owner: "embedded".to_string(),
            }],
        }
    }

    fn find<'a>(findings: &'a [Finding], check: &str) -> Vec<&'a Finding> {
        findings.iter().filter(|f| f.check == check).collect()
    }

    /// The prompts come back silently if the service falls back to the plain
    /// binary, so doctor is where that has to show.
    #[test]
    fn a_service_off_its_signed_app_is_a_problem_with_a_repair() {
        use crate::macos_app::AppState;

        let unsigned = diagnose(&configured());
        assert!(find(&unsigned, "macos app").is_empty());

        let mut facts = configured();
        facts.macos_app = Some(AppState::Current {
            identity: "0123456789ABCDEF0123456789ABCDEF01234567".to_string(),
        });
        let findings = diagnose(&facts);
        let app = find(&findings, "macos app");
        assert_eq!(app.len(), 1);
        assert_eq!(app[0].verdict, Verdict::Ok);
        assert!(
            app[0]
                .detail
                .contains("0123456789ABCDEF0123456789ABCDEF01234567")
        );

        for state in [AppState::PlainBinary, AppState::Stale] {
            facts.macos_app = Some(state.clone());
            let findings = diagnose(&facts);
            let app = find(&findings, "macos app");
            assert_eq!(app.len(), 1, "{state:?}");
            assert_eq!(app[0].verdict, Verdict::Problem, "{state:?}");
            assert_eq!(app[0].action.as_deref(), Some("fabric service install"));
        }
    }

    #[test]
    fn a_healthy_machine_reports_nothing_to_do() {
        let findings = diagnose(&configured());
        let attention: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.verdict.needs_attention())
            .collect();
        assert!(
            attention.is_empty(),
            "a healthy machine reported work to do: {attention:?}"
        );
        assert_eq!(exit_code(&findings), 0);
        assert!(opening(&configured()).is_none());
    }

    #[test]
    fn a_fabric_only_transition_does_not_offer_a_stranding_action() {
        let mut facts = configured();
        facts.sync_service = ServiceEnablement::NotInstalled;
        facts.sync_companion_binary = Some(false);
        facts.sync_runtime.companion = "absent".to_string();

        let findings = diagnose(&facts);
        for finding in find(&findings, "sync service")
            .into_iter()
            .chain(find(&findings, "sync runtime"))
        {
            assert_eq!(finding.verdict, Verdict::Ok, "wrong finding: {finding:?}");
            assert!(
                finding.action.is_none(),
                "the transition offered an unsafe action: {finding:?}"
            );
        }
        assert_eq!(exit_code(&findings), 0);
    }

    #[test]
    fn a_paired_binary_without_its_service_stays_loud() {
        let mut facts = configured();
        facts.sync_service = ServiceEnablement::NotInstalled;
        facts.sync_runtime.companion = "absent".to_string();

        let findings = diagnose(&facts);
        for finding in find(&findings, "sync service")
            .into_iter()
            .chain(find(&findings, "sync runtime"))
        {
            assert_eq!(finding.verdict, Verdict::Problem);
            assert_eq!(finding.action.as_deref(), Some("fabric service install"));
        }
    }

    #[test]
    fn an_enabled_companion_service_without_its_binary_stays_loud() {
        let mut facts = configured();
        facts.sync_companion_binary = Some(false);
        facts.sync_runtime.companion = "absent".to_string();

        let findings = diagnose(&facts);
        for finding in find(&findings, "sync service")
            .into_iter()
            .chain(find(&findings, "sync runtime"))
        {
            assert_eq!(finding.verdict, Verdict::Problem);
            assert!(
                finding
                    .action
                    .as_deref()
                    .is_some_and(|action| action.contains("matched")),
                "the missing binary got the wrong action: {finding:?}"
            );
            assert_ne!(finding.action.as_deref(), Some("fabric service install"));
        }
    }

    #[test]
    fn an_unknown_companion_binary_offers_no_action() {
        let mut facts = configured();
        facts.sync_companion_binary = None;
        facts.sync_runtime.companion = "absent".to_string();

        let findings = diagnose(&facts);
        for finding in find(&findings, "sync service")
            .into_iter()
            .chain(find(&findings, "sync runtime"))
        {
            assert_eq!(finding.verdict, Verdict::Unknown);
            assert!(finding.action.is_none(), "unknown state offered an action");
        }
    }

    /// A dial-only peer is information, and doctor still says whether it is
    /// reachable. One whose file also lists grants contradicts itself, and the
    /// grants are ignored; that is worth a problem, because someone meant to
    /// grant something and it is not happening.
    #[test]
    fn a_dial_only_peer_is_information_unless_the_file_lists_grants_for_it() {
        for (reachable, ignored, verdict) in [
            (Some(true), false, Verdict::Informational),
            (Some(false), false, Verdict::Informational),
            (None, false, Verdict::Unknown),
            (Some(true), true, Verdict::Problem),
            (Some(false), true, Verdict::Problem),
        ] {
            let mut facts = configured();
            facts.peers[0].dial_only = true;
            facts.peers[0].ignored_grants = ignored;
            facts.peers[0].has_grants = Some(ignored);
            facts.peers[0].reachable = reachable;

            let findings = diagnose(&facts);
            let peer = find(&findings, "peer")[0];

            assert_eq!(
                peer.verdict, verdict,
                "{reachable:?}/{ignored}: {}",
                peer.detail
            );
            if ignored {
                assert!(peer.detail.contains("dial-only") && peer.detail.contains("ignores"));
                assert!(
                    peer.action
                        .as_deref()
                        .is_some_and(|a| a.contains("peers.toml"))
                );
            } else {
                assert!(peer.detail.contains("dial-only"), "{}", peer.detail);
                assert!(
                    peer.action.is_none(),
                    "an intended setting asked for action"
                );
            }
        }
    }

    /// A phone that only dials in is not probed, so "not connected" is not
    /// "offline", and its build is not asked for. Doctor says so.
    #[test]
    fn an_inbound_only_peer_is_information_and_is_never_asked_its_build() {
        for reachable in [Some(true), Some(false)] {
            let mut facts = configured();
            facts.peers[0].inbound_only = true;
            facts.peers[0].reachable = reachable;
            facts.peers[0].version = None;
            facts.peers[0].version_error = None;

            let findings = diagnose(&facts);
            let peer = find(&findings, "peer");
            assert_eq!(peer.len(), 1);
            assert_eq!(peer[0].verdict, Verdict::Informational);
            assert!(
                peer[0].detail.contains("inbound-only"),
                "{}",
                peer[0].detail
            );
            assert!(peer[0].detail.contains("never dials"), "{}", peer[0].detail);
            assert!(!peer[0].detail.contains("offline"), "{}", peer[0].detail);

            let versions = find(&findings, "versions");
            assert_eq!(versions.len(), 1, "{versions:?}");
            assert_eq!(versions[0].verdict, Verdict::Informational);
            assert!(versions[0].detail.contains("inbound-only"));
            assert_eq!(exit_code(&findings), 0, "{findings:?}");
        }
    }

    #[test]
    fn an_inbound_only_peer_does_not_hide_a_dialled_peer_on_another_build() {
        let mut facts = configured();
        facts.peers[0].version = Some("0.1.0+old".to_string());
        let mut phone = facts.peers[0].clone();
        phone.label = "phone".to_string();
        phone.inbound_only = true;
        phone.version = None;
        facts.peers.push(phone);

        let findings = diagnose(&facts);
        let versions = find(&findings, "versions");
        assert!(
            versions
                .iter()
                .any(|f| f.verdict == Verdict::Problem && f.detail.contains("vps")),
            "{versions:?}"
        );
        assert_eq!(exit_code(&findings), 1);
    }

    #[test]
    fn a_fleet_with_an_inbound_only_peer_does_not_claim_the_phone_was_checked() {
        let mut facts = configured();
        let mut phone = facts.peers[0].clone();
        phone.label = "phone".to_string();
        phone.inbound_only = true;
        phone.version = None;
        facts.peers.push(phone);

        let findings = diagnose(&facts);
        let versions = find(&findings, "versions");
        assert!(
            versions
                .iter()
                .any(|f| f.verdict == Verdict::Ok && f.detail.contains("this machine dials")),
            "{versions:?}"
        );
        assert!(
            !versions
                .iter()
                .any(|f| f.detail.contains("every peer is on")),
            "{versions:?}"
        );
    }

    /// A peer with an empty allow list is a valid choice: this machine knows
    /// its identity and grants it nothing, which is what `fabric add` without
    /// `--allow` and the default side of `fabric join` write. Doctor says so
    /// and asks for nothing, and still reports whether the peer is reachable.
    #[test]
    fn a_peer_with_no_grants_is_information_not_a_problem() {
        for (reachable, verdict, said) in [
            (Some(true), Verdict::Informational, "is reachable"),
            (Some(false), Verdict::Informational, "is offline"),
            (None, Verdict::Unknown, "could not test"),
        ] {
            let mut facts = configured();
            facts.peers[0].has_grants = Some(false);
            facts.peers[0].reachable = reachable;

            let findings = diagnose(&facts);
            let peer = find(&findings, "peer")[0];

            assert_eq!(
                peer.verdict, verdict,
                "reachable {reachable:?}: {}",
                peer.detail
            );
            assert!(
                peer.detail.contains(said) && peer.detail.contains("no grants"),
                "reachable {reachable:?}: wrong detail: {}",
                peer.detail
            );
            assert!(
                peer.action.is_none(),
                "an empty allow list asked for action"
            );
            if reachable.is_some() {
                assert_eq!(exit_code(&[peer.clone()]), 0);
            }
        }
    }

    #[test]
    fn a_brand_new_machine_reads_as_setup_not_as_broken() {
        let facts = Facts {
            has_identity: false,
            manages_service: true,
            daemon_running: false,
            service: ServiceEnablement::NotInstalled,
            sync_service: ServiceEnablement::NotInstalled,
            sync_companion_binary: Some(false),
            sync_runtime: crate::control::SyncRuntimeStatus {
                owner: "unavailable".to_string(),
                companion: "unknown".to_string(),
            },
            macos_app: None,
            own_version: "0.2.0+abc".to_string(),
            peers: Vec::new(),
            syncs: Vec::new(),
        };
        let findings = diagnose(&facts);
        assert!(
            findings
                .iter()
                .all(|f| matches!(f.verdict, Verdict::Setup | Verdict::Ok)),
            "a new machine reported problems: {:?}",
            findings
                .iter()
                .filter(|f| f.verdict == Verdict::Problem)
                .collect::<Vec<_>>()
        );
        assert!(
            opening(&facts).is_some_and(|line| line.contains("Nothing is wrong")),
            "the first run does not say that nothing is wrong"
        );
        // Still not READY, and a script asking that deserves the truth.
        assert_eq!(exit_code(&findings), 1);
    }

    /// The unit path is per-USER, not per-home, so a fresh `--home` on a
    /// configured machine finds the prod plist.
    ///
    /// This is the case my first fresh-machine test could not produce: it set
    /// the facts by hand and the real gatherer could not reach that combination
    /// here. The binary reported three problems on an empty home, which is the
    /// exact first-run wall of red the design exists to avoid. Assert against
    /// the combination the world actually hands us.
    #[test]
    fn a_fresh_unmanaged_home_beside_an_installed_service_is_still_setup() {
        let facts = Facts {
            has_identity: false,
            // Not the prod home, so no OS service applies to it...
            manages_service: false,
            // ...but the unit is on disk for the prod home, and this is exactly
            // what the gatherer sees.
            service: ServiceEnablement::Enabled,
            sync_service: ServiceEnablement::Enabled,
            sync_companion_binary: Some(true),
            sync_runtime: crate::control::SyncRuntimeStatus {
                owner: "unavailable".to_string(),
                companion: "unknown".to_string(),
            },
            daemon_running: false,
            macos_app: None,
            own_version: "0.2.0+abc".to_string(),
            peers: Vec::new(),
            syncs: Vec::new(),
        };
        let findings = diagnose(&facts);
        assert!(
            findings
                .iter()
                .all(|f| matches!(f.verdict, Verdict::Setup | Verdict::Ok)),
            "a fresh home reported problems: {:?}",
            findings
                .iter()
                .filter(|f| f.verdict == Verdict::Problem)
                .collect::<Vec<_>>()
        );
        assert!(
            opening(&facts).is_some(),
            "it did not open by saying it is new"
        );
    }

    /// The same gap on a machine that WAS configured is a fault, not a step.
    #[test]
    fn the_same_gap_on_a_configured_machine_is_a_problem() {
        let mut facts = configured();
        facts.service = ServiceEnablement::NotInstalled;
        let findings = diagnose(&facts);
        let service = find(&findings, "service");
        assert_eq!(service[0].verdict, Verdict::Problem);
        assert!(service[0].action.is_some(), "no action was offered");
    }

    #[test]
    fn an_incompatible_companion_is_not_reported_as_healthy() {
        let mut facts = configured();
        facts.sync_runtime.companion = "incompatible".to_string();
        let findings = diagnose(&facts);
        let runtime = find(&findings, "sync runtime");
        assert_eq!(runtime[0].verdict, Verdict::Problem);
        assert!(runtime[0].detail.contains("does not match"));
        assert!(
            runtime[0]
                .action
                .as_deref()
                .is_some_and(|action| action.contains("matched"))
        );
    }

    #[tokio::test]
    async fn a_configured_sync_does_not_disappear_when_the_daemon_is_down() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let home = FabricHome::new(dir.path());
        let folder = dir.path().join("catalog");
        std::fs::create_dir_all(&folder)?;
        std::fs::write(
            home.syncs_path(),
            format!(
                "[[sync]]\nname = \"catalog\"\nfolder = {:?}\npeers = \"*\"\npolicy = \"catalog\"\n",
                folder
            ),
        )?;

        let facts = gather(&home, |_| async {
            Err(anyhow::anyhow!("the daemon is down"))
        })
        .await;
        assert_eq!(facts.syncs.len(), 1);
        assert_eq!(facts.syncs[0].name, "catalog");
        assert_eq!(facts.syncs[0].runtime_owner, "unavailable");
        assert!(
            diagnose(&facts).iter().any(|finding| {
                finding.check == "sync"
                    && finding.verdict == Verdict::Problem
                    && finding.detail.contains("catalog is configured")
            }),
            "the configured entry vanished with its runtime"
        );
        assert!(
            !diagnose(&facts)
                .iter()
                .any(|finding| finding.detail.contains("has drifted")),
            "an unavailable runtime was guessed to have drift"
        );
        Ok(())
    }

    /// A check that could not look must never say ok.
    #[test]
    fn a_check_that_could_not_look_says_unknown_and_counts() {
        let mut facts = configured();
        facts.service = ServiceEnablement::Unknown;
        facts.peers[0].reachable = None;

        let findings = diagnose(&facts);
        for check in ["service", "peer"] {
            assert!(
                find(&findings, check)
                    .iter()
                    .any(|f| f.verdict == Verdict::Unknown),
                "{check} reported something other than unknown when it could not look"
            );
        }
        assert_eq!(exit_code(&findings), 3, "unknown needs its own exit code");
    }

    #[test]
    fn an_absent_roaming_peer_is_normal_including_its_unavailable_build() {
        let mut facts = configured();
        facts.peers[0].label = "laptop".to_string();
        facts.peers[0].roaming = true;
        facts.peers[0].reachable = Some(false);
        facts.peers[0].version = None;
        facts.syncs[0].stopped = vec![("laptop".to_string(), "away".to_string())];

        let findings = diagnose(&facts);
        let peers = find(&findings, "peer");
        let syncs = find(&findings, "sync");

        assert_eq!(peers[0].verdict, Verdict::Informational);
        assert!(peers[0].detail.contains("offline"));
        assert_eq!(syncs[0].verdict, Verdict::Ok);
        assert!(syncs[0].detail.contains("away"));
        assert!(find(&findings, "versions").iter().all(|finding| {
            !finding.verdict.needs_attention() && !finding.detail.contains("build is unknown")
        }));
        assert_eq!(exit_code(&findings), 0);
    }

    /// Finding 3 of the 2026-08-29 review. A peer named in `syncs.toml` that is
    /// not in `peers.toml` is a third kind of stopped: not a refusal, not the
    /// network, a name nobody answers to. It needs a person to fix a file, and
    /// it must not be reported as "unreachable ... clears when it comes back",
    /// because it never will.
    #[test]
    fn a_sync_peer_that_resolves_to_nobody_is_named_as_such() {
        let mut facts = configured();
        facts.syncs[0].stopped = vec![("vps".to_string(), "unknown".to_string())];
        let findings = diagnose(&facts);
        let syncs = find(&findings, "sync");
        let unknown = syncs
            .iter()
            .find(|f| f.detail.contains("vps"))
            .expect("no finding for the unknown peer");
        assert_eq!(unknown.verdict, Verdict::Problem);
        assert!(
            unknown.detail.contains("peers.toml") && !unknown.detail.contains("unreachable"),
            "an unknown peer was described as a network fault: {}",
            unknown.detail
        );
        assert!(
            unknown
                .action
                .as_deref()
                .is_some_and(|a| a.contains("syncs.toml") || a.contains("fabric add")),
            "the action must point at the file to fix: {:?}",
            unknown.action
        );
        assert!(
            !syncs
                .iter()
                .any(|f| f.detail.contains("syncing with every peer")),
            "an entry syncing with nobody was still called clean and syncing with every peer"
        );

        // The wildcard form: nothing trusted at all.
        facts.syncs[0].stopped = vec![("*".to_string(), "unknown".to_string())];
        let findings = diagnose(&facts);
        let syncs = find(&findings, "sync");
        assert!(
            syncs
                .iter()
                .any(|f| f.verdict == Verdict::Problem && f.detail.contains("no trusted peer")),
            "a wildcard with no peers was not named: {:?}",
            syncs.iter().map(|f| &f.detail).collect::<Vec<_>>()
        );
    }

    /// Finding 12: doctor must ask a peer its version over the home it was
    /// invoked with, or on a non-default home it asks the wrong daemon and
    /// reports `unknown peer` for a peer that is fine.
    #[test]
    fn peer_version_carries_the_home_flag_before_exec() {
        let home = FabricHome::new(std::path::Path::new("/srv/fabric"));
        let argv = peer_version_argv(&home, "vps");
        let home_at = argv
            .iter()
            .position(|a| a == "--home")
            .expect("no --home flag");
        assert_eq!(
            argv.get(home_at + 1).map(String::as_str),
            Some("/srv/fabric")
        );
        let exec_at = argv.iter().position(|a| a == "exec").expect("no exec verb");
        assert!(
            home_at < exec_at,
            "--home must come before the exec subcommand or clap rejects it: {argv:?}"
        );
        // And it still runs the version query it describes.
        let dashes = argv
            .iter()
            .position(|a| a == "--")
            .expect("no argv separator");
        assert_eq!(
            &argv[dashes + 1..],
            ["fabric".to_string(), "--version".to_string()]
        );
        assert_eq!(argv.get(exec_at + 1).map(String::as_str), Some("vps"));
    }

    /// Finding 10: a unit file left in place by a `disable` is NOT "installed
    /// and managed by the OS". It will not start after a reboot, and it reads
    /// as a problem with a different repair from "never installed".
    #[test]
    fn a_present_but_not_enabled_service_is_a_problem_not_ok() {
        let mut facts = configured();
        facts.service = ServiceEnablement::PresentNotEnabled;
        let findings = diagnose(&facts);
        let service = find(&findings, "service");
        assert!(
            service
                .iter()
                .any(|f| f.verdict == Verdict::Problem && f.detail.contains("not enabled")),
            "a disabled-but-present service did not read as a problem: {:?}",
            service
                .iter()
                .map(|f| (&f.verdict, &f.detail))
                .collect::<Vec<_>>()
        );
        assert!(
            !service
                .iter()
                .any(|f| f.detail.contains("installed, enabled")),
            "a disabled service was still called enabled"
        );

        // And the healthy case still reads Ok, so the test is about the state
        // and not about the check being broken.
        facts.service = ServiceEnablement::Enabled;
        let findings = diagnose(&facts);
        assert!(
            find(&findings, "service")
                .iter()
                .any(|f| f.verdict == Verdict::Ok && f.detail.contains("will start on boot"))
        );
    }

    #[test]
    fn a_denied_sync_and_an_unreachable_one_read_differently() {
        let mut facts = configured();
        facts.syncs[0].stopped = vec![
            ("desktop".to_string(), "denied".to_string()),
            ("vps".to_string(), "unreachable".to_string()),
        ];
        let findings = diagnose(&facts);
        let syncs = find(&findings, "sync");
        let denied = syncs
            .iter()
            .find(|f| f.detail.contains("desktop"))
            .expect("no finding for the denied peer");
        let unreachable = syncs
            .iter()
            .find(|f| f.detail.contains("vps"))
            .expect("no finding for the unreachable peer");

        assert!(
            denied.detail.contains("will not fix itself"),
            "a denied sync did not say a person has to act: {}",
            denied.detail
        );
        assert!(
            denied
                .action
                .as_deref()
                .is_some_and(|a| a.contains("peers.toml")),
            "a denied sync did not say what to edit"
        );
        assert!(
            unreachable
                .action
                .as_deref()
                .is_some_and(|a| a.contains("comes back")),
            "an unreachable peer was reported as a chore rather than weather"
        );
    }

    #[test]
    fn local_sync_faults_do_not_read_as_unreachable() {
        let mut facts = configured();
        facts.syncs[0].stopped = vec![
            ("desktop".to_string(), "missing-entry".to_string()),
            ("vps".to_string(), "too-large".to_string()),
        ];
        let findings = diagnose(&facts);
        let syncs = find(&findings, "sync");

        for peer in ["desktop", "vps"] {
            let finding = syncs
                .iter()
                .find(|finding| finding.detail.contains(peer))
                .expect("no finding for the local sync fault");
            assert!(!finding.detail.contains("unreachable"));
            assert!(
                !finding
                    .action
                    .as_deref()
                    .unwrap_or_default()
                    .contains("comes back")
            );
        }
        assert!(
            syncs
                .iter()
                .find(|finding| finding.detail.contains("desktop"))
                .unwrap()
                .action
                .as_deref()
                .is_some_and(|action| action.contains("syncs.toml"))
        );
        assert!(
            syncs
                .iter()
                .find(|finding| finding.detail.contains("vps"))
                .unwrap()
                .action
                .as_deref()
                .is_some_and(|action| action.contains("512 MiB"))
        );
    }

    #[test]
    fn an_oversized_local_path_is_named_and_is_not_called_clean() {
        let mut facts = configured();
        facts.syncs[0].scan_issues = vec![("archive.bin".into(), "too-large".into())];
        let findings = diagnose(&facts);
        let syncs = find(&findings, "sync");
        let issue = syncs
            .iter()
            .find(|finding| finding.detail.contains("archive.bin"))
            .expect("the scan issue did not name its path");
        assert!(issue.detail.contains("still treats it as present"));
        assert!(
            issue
                .action
                .as_deref()
                .is_some_and(|action| action.contains("512 MiB"))
        );
        assert!(
            !syncs
                .iter()
                .any(|finding| finding.detail.contains("clean and syncing"))
        );
    }

    /// The engine treats a missing folder as "wait", deliberately, so nothing
    /// else will ever mention it.
    #[test]
    fn a_sync_entry_pointing_at_nothing_is_reported() {
        let mut facts = configured();
        facts.syncs[0].folder_exists = false;
        let findings = diagnose(&facts);
        let sync = find(&findings, "sync");
        assert_eq!(sync[0].verdict, Verdict::Problem);
        assert!(
            sync[0].detail.contains("does not exist"),
            "the missing folder was not named: {}",
            sync[0].detail
        );
        assert!(
            sync[0].detail.contains("will not complain"),
            "it did not explain why nothing else told them"
        );
    }

    /// A mixed fleet runs the degraded path and nothing else says so.
    /// "could not ask 1 peer" is a count. A count is not something a stranger
    /// can act on, and this check exists to be acted on.
    #[test]
    fn a_peer_that_has_not_granted_echo_is_up_and_needs_no_action() {
        let mut facts = configured();
        facts.peers[0].echo_denied = true;

        let findings = diagnose(&facts);
        let peer = find(&findings, "peer");
        assert_eq!(peer.len(), 1);
        assert_eq!(peer[0].verdict, Verdict::Informational);
        assert!(peer[0].detail.contains("vps is up"), "{}", peer[0].detail);
        assert!(peer[0].detail.contains("has not granted this machine echo"));
        assert!(!peer[0].detail.contains("offline"), "{}", peer[0].detail);
        assert!(peer[0].action.is_none());
        assert_eq!(exit_code(&findings), 0, "{findings:?}");
    }

    #[test]
    fn an_exec_policy_refusal_is_informational_and_does_not_count() {
        let mut facts = configured();
        facts.peers[0].version = None;
        facts.peers[0].version_error = Some(PeerVersionError::PolicyRefusal(
            "peer not permitted for service \"exec\"".to_string(),
        ));

        let findings = diagnose(&facts);
        let versions = find(&findings, "versions");
        assert_eq!(versions[0].verdict, Verdict::Informational);
        assert!(
            versions[0].detail.contains("vps"),
            "the peer was not named: {}",
            versions[0].detail
        );
        assert!(
            versions[0].detail.contains("does not serve exec"),
            "the reason was not given: {}",
            versions[0].detail
        );
        assert!(
            versions[0].detail.contains("whole manifests"),
            "the fallback risk was not given: {}",
            versions[0].detail
        );
        assert!(versions[0].action.is_none());
        assert!(!versions[0].verdict.needs_attention());
        assert_eq!(exit_code(&findings), 0);
    }

    #[test]
    fn a_broken_version_command_remains_unknown_and_counts() {
        let mut facts = configured();
        facts.peers[0].version = None;
        facts.peers[0].version_error = Some(PeerVersionError::Failed(
            "connection closed before a reply".to_string(),
        ));

        let findings = diagnose(&facts);
        let versions = find(&findings, "versions");
        assert_eq!(versions[0].verdict, Verdict::Unknown);
        assert!(versions[0].verdict.needs_attention());
        assert_eq!(exit_code(&findings), 3);
    }

    #[test]
    fn exit_126_identifies_an_exec_policy_refusal() {
        let refusal = classify_peer_version_failure(
            Some(fabric_service_api::REFUSED_EXIT_CODE),
            "",
            "peer \"laptop\" refused service \"exec\"",
        );
        let failure =
            classify_peer_version_failure(Some(1), "", "peer \"laptop\" closed service \"exec\"");

        assert!(matches!(refusal, PeerVersionError::PolicyRefusal(_)));
        assert!(matches!(failure, PeerVersionError::Failed(_)));

        // The error line `fabric exec` prints reads as the sentence alone.
        let coded = classify_peer_version_failure(
            Some(fabric_service_api::REFUSED_EXIT_CODE),
            "",
            "Error: fabric:peer_not_permitted_for_service peer \"laptop\" refused service \"exec\"",
        );
        assert!(matches!(
            coded,
            PeerVersionError::PolicyRefusal(reason)
                if reason == "peer \"laptop\" refused service \"exec\""
        ));
    }

    #[test]
    fn an_unreachable_roaming_peer_build_does_not_need_attention() {
        let mut facts = configured();
        facts.peers[0].roaming = true;
        facts.peers[0].reachable = Some(false);
        facts.peers[0].version = None;
        facts.peers[0].version_error = None;

        let findings = diagnose(&facts);
        let versions = find(&findings, "versions");
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].verdict, Verdict::Informational);
        assert!(versions[0].detail.contains("offline"));
        assert!(versions[0].detail.contains("when it returns"));
        assert_eq!(exit_code(&findings), 0);
        let summary = closing(&facts, &findings);
        assert_eq!(summary, "nothing to do.");
    }

    /// "one peer could not be asked" does not say one of how many.
    #[test]
    fn the_peers_that_did_answer_are_reported_too() {
        let mut facts = configured();
        facts.peers.push(PeerFact {
            label: "desktop".to_string(),
            roaming: false,
            has_address: true,
            has_grants: Some(true),
            dial_only: false,
            inbound_only: false,
            ignored_grants: false,
            reachable: Some(true),
            echo_denied: false,
            version: None,
            version_error: Some(PeerVersionError::PolicyRefusal(
                "remote exec is disabled".to_string(),
            )),
        });
        let findings = diagnose(&facts);
        let versions = find(&findings, "versions");
        assert!(
            versions
                .iter()
                .any(|f| f.verdict == Verdict::Ok && f.detail.contains("1 of 2")),
            "it did not say how much of the fleet it actually checked: {:?}",
            versions.iter().map(|f| &f.detail).collect::<Vec<_>>()
        );
        assert!(
            versions.iter().any(|f| f.verdict == Verdict::Informational),
            "the policy-unavailable peer stopped being reported"
        );
    }

    /// Reachability and build agreement are separate facts. A failed dial must
    /// not turn the build check into an affirmative fleet-wide answer.
    #[test]
    fn an_offline_peer_build_can_be_checked_when_it_returns() {
        let mut facts = configured();
        facts.peers[0].reachable = Some(false);
        facts.peers[0].version = None;
        facts.peers[0].version_error = None;

        let findings = diagnose(&facts);
        let versions = find(&findings, "versions");
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].verdict, Verdict::Informational);
        assert!(versions[0].detail.contains("when it returns"));
    }

    #[test]
    fn a_peer_on_a_different_build_is_reported() {
        let mut facts = configured();
        facts.peers[0].version = Some("0.2.0+old".to_string());
        let findings = diagnose(&facts);
        let versions = find(&findings, "versions");
        assert_eq!(versions[0].verdict, Verdict::Problem);
        assert!(
            versions[0].detail.contains("whole manifests"),
            "it did not say what a mixed fleet costs: {}",
            versions[0].detail
        );
    }
}

// ---------------------------------------------------------------------------
// Gathering. Everything above this line is pure; everything below touches the
// world. The split is the point: it is what lets every verdict be tested at
// every outcome, including the ones that are painful to reproduce.
// ---------------------------------------------------------------------------

use anyhow::Result;

use crate::config::{FabricHome, PeerBook};
use crate::control::{ControlRequest, ControlResponse, PeerReachability, SyncRuntimeStatus};
use crate::service::ServiceEnablement;

/// Where the OS service definition would live on this platform.

/// Collect everything the checks reason about.
///
/// Anything that cannot be established becomes `None`, never a cheerful
/// default. That is the whole contract with the pure half: it may only report
/// `Ok` from a fact, so a fact it could not get must arrive as absence.
pub async fn gather<F, Fut>(home: &FabricHome, send_control: F) -> Facts
where
    F: Fn(ControlRequest) -> Fut,
    Fut: std::future::Future<Output = Result<ControlResponse>>,
{
    let has_identity = home.identity_path().exists();
    let manages_service = home.is_default_state_root();

    let service = crate::service::service_enablement();
    let sync_service = crate::service::sync_service_enablement();
    let sync_companion_binary = crate::update::managed_binary_path()
        .and_then(|path| crate::update::companion_binary_path(&path))
        .map(|path| path.exists())
        .ok();

    let mut own_version = env!("CARGO_PKG_VERSION").to_string();
    let mut daemon_running = false;
    let mut reachability: Vec<PeerReachability> = Vec::new();

    if let Ok(ControlResponse::ReachabilityStatus { version, peers, .. }) =
        send_control(ControlRequest::ReachabilityStatus).await
    {
        daemon_running = true;
        own_version = version;
        reachability = peers;
    }

    let peer_book = PeerBook::load(home).ok();
    let peers = reachability
        .iter()
        .map(|peer| {
            let label = peer.name.clone().unwrap_or_else(|| peer.id.clone());

            let inbound_only = peer.inbound_only;
            let (version, version_error) = if peer.reachable && !inbound_only {
                match peer_version(home, &label) {
                    Ok(version) => (Some(version), None),
                    Err(why) => (None, Some(why)),
                }
            } else {
                (None, None)
            };
            PeerFact {
                version,
                version_error,
                roaming: peer.roaming,
                inbound_only,
                // "no address" is how an unreachable peer with nowhere to dial
                // reports itself; the error text is the only signal we have.
                has_address: !peer
                    .error
                    .as_deref()
                    .is_some_and(|e| e.contains("no address") || e.contains("no addr")),
                has_grants: peer_book.as_ref().and_then(|book| {
                    book.peers()
                        .iter()
                        .find(|configured| configured.id.to_string() == peer.id)
                        .map(|configured| !configured.allow.is_empty())
                }),
                dial_only: peer_book.as_ref().is_some_and(|book| {
                    book.peers().iter().any(|configured| {
                        configured.id.to_string() == peer.id && configured.dial_only
                    })
                }),
                ignored_grants: peer_book.as_ref().is_some_and(|book| {
                    book.peers().iter().any(|configured| {
                        configured.id.to_string() == peer.id && book.ignored_grants(&configured.id)
                    })
                }),
                reachable: Some(peer.reachable),
                echo_denied: peer.echo_denied,
                label,
            }
        })
        .collect::<Vec<_>>();

    let (entries, sync_runtime) = match send_control(ControlRequest::SyncStatus).await {
        Ok(ControlResponse::SyncStatus { entries, runtime }) => (entries, runtime),
        _ => (
            Vec::new(),
            SyncRuntimeStatus {
                owner: "unavailable".to_string(),
                companion: "unknown".to_string(),
            },
        ),
    };

    let entries_by_name = entries
        .iter()
        .map(|entry| (entry.name.as_str(), entry))
        .collect::<std::collections::HashMap<_, _>>();
    let configured = crate::sync::SyncBook::load(home).ok();
    let syncs = configured
        .as_ref()
        .map(|book| book.entries())
        .unwrap_or_default()
        .iter()
        .map(|configured| {
            let runtime = entries_by_name.get(configured.name.as_str()).copied();
            let folder = configured.folder.clone();
            SyncFact {
                name: configured.name.clone(),
                folder_exists: folder.exists(),
                folder,
                drift_clean: runtime.is_some_and(|entry| {
                    entry.missing == 0 && entry.mismatched == 0 && entry.scan_issues.is_empty()
                }),
                scan_issues: runtime
                    .map(|entry| entry.scan_issues.clone())
                    .unwrap_or_default(),
                stopped: runtime
                    .map(|entry| entry.stopped_peers.clone())
                    .unwrap_or_default(),
                runtime_owner: sync_runtime.owner.clone(),
            }
        })
        .collect::<Vec<_>>();

    #[cfg(target_os = "macos")]
    let macos_app = manages_service.then(|| gather_macos_app(home)).flatten();
    #[cfg(not(target_os = "macos"))]
    let macos_app = None;

    Facts {
        has_identity,
        manages_service,
        daemon_running,
        service,
        sync_service,
        sync_companion_binary,
        sync_runtime,
        macos_app,
        own_version,
        peers,
        syncs,
    }
}

#[cfg(target_os = "macos")]
fn gather_macos_app(home: &FabricHome) -> Option<crate::macos_app::AppState> {
    let config = crate::config::FabricConfig::load(home).ok()?;
    let identity = config.macos_signing_identity()?;
    let payload = crate::update::managed_binary_path().ok()?;
    let home_dir = std::env::var_os("HOME").map(PathBuf::from)?;
    Some(crate::macos_app::state(
        &crate::macos_app::bundle_path(&home_dir),
        &crate::service::launch_agent_path().ok()?,
        &payload,
        identity,
    ))
}

/// Ask a peer which build it runs, over the path a person would use.
///
/// Deliberately the real command rather than something inferred locally: a
/// check that does not exercise the path it describes is how four status fields
/// reported fine this week having established nothing. `None` when it could not
/// be asked, which includes exec not being permitted.
/// The arguments doctor runs to ask a peer its version, over the SAME home it
/// was invoked with.
///
/// `--home` must be here. `fabric --home X doctor` asks about a peer only the X
/// daemon knows, but the child `exec` without `--home` talks to the DEFAULT
/// daemon, which reports `unknown peer`. FABRIC_HOME in the environment does
/// propagate to the child; the flag a person typed does not, unless doctor
/// carries it. Finding 12 of the 2026-08-29 review.
fn peer_version_argv(home: &FabricHome, label: &str) -> Vec<String> {
    vec![
        "--home".to_string(),
        home.root().display().to_string(),
        "exec".to_string(),
        label.to_string(),
        "--".to_string(),
        "fabric".to_string(),
        "--version".to_string(),
    ]
}

fn peer_version(home: &FabricHome, label: &str) -> std::result::Result<String, PeerVersionError> {
    let exe =
        std::env::current_exe().map_err(|error| PeerVersionError::Failed(error.to_string()))?;
    let output = std::process::Command::new(exe)
        .args(peer_version_argv(home, label))
        .output()
        .map_err(|error| PeerVersionError::Failed(error.to_string()))?;
    if !output.status.success() {
        return Err(classify_peer_version_failure(
            output.status.code(),
            &String::from_utf8_lossy(&output.stdout),
            &String::from_utf8_lossy(&output.stderr),
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    // `fabric --version` prints `fabric 0.2.0+abc`; keep the version alone.
    match text.split_whitespace().next_back() {
        Some(version) if !version.is_empty() => Ok(version.to_string()),
        _ => Err(PeerVersionError::Failed(
            "it answered with no version".to_string(),
        )),
    }
}

fn classify_peer_version_failure(
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> PeerVersionError {
    let reason = stderr
        .lines()
        .chain(stdout.lines())
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("the command failed");
    // A person reads this; the code is for programs (docs/errors.md).
    let reason = crate::error::without_tokens(reason.strip_prefix("Error: ").unwrap_or(reason));
    if exit_code == Some(fabric_service_api::REFUSED_EXIT_CODE) {
        PeerVersionError::PolicyRefusal(reason)
    } else {
        PeerVersionError::Failed(reason)
    }
}

/// Print a report and return the exit code.
pub fn report(facts: &Facts, findings: &[Finding]) -> i32 {
    if let Some(line) = opening(facts) {
        println!("{line}");
        println!();
    }
    for finding in findings {
        println!(
            "{:<8} {:<9} {}",
            finding.verdict.token(),
            finding.check,
            finding.detail
        );
        if let Some(action) = &finding.action {
            println!("{:<8} {:<9}   try: {action}", "", "");
        }
    }
    let code = exit_code(findings);
    println!();
    println!("{}", closing(facts, findings));
    code
}

fn closing(facts: &Facts, findings: &[Finding]) -> String {
    let code = exit_code(findings);
    let count = findings
        .iter()
        .filter(|f| f.verdict.needs_attention())
        .count();
    if code == 0 {
        "nothing to do.".to_string()
    } else if opening(facts).is_some() {
        // Say steps, not attention. The closing line is the last thing read and
        // it must not undo the framing the opening line just set.
        format!("{count} {} left.", plural(count, "step", "steps"))
    } else {
        format!(
            "{count} {} above {} attention.",
            plural(count, "thing", "things"),
            plural(count, "needs", "need")
        )
    }
}

fn plural(count: usize, one: &'static str, many: &'static str) -> &'static str {
    if count == 1 { one } else { many }
}
