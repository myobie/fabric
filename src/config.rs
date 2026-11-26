use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
    str::FromStr,
};

use anyhow::{Context, Result, bail};
use fabric_config::error::{ErrorCode, FabricError};
use fabric_config::log_eprintln as eprintln;
use iroh::{EndpointAddr, EndpointId, SecretKey};
use serde::{Deserialize, Serialize};
use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, Value};

use crate::trust::{Decision, MemberStore, Members, TrustRule, TrustRules};

pub const DEFAULT_EXEC_MAX_CHILDREN: usize = 32;
pub const DEFAULT_SERVER_SESSION_MAX_TOTAL: usize = 64;
pub const DEFAULT_SERVER_SESSION_MAX_PER_PEER: usize = 16;

fn is_false(value: &bool) -> bool {
    !*value
}

/// How long a detached shell or tunnel session is kept before its PTY is reaped.
///
/// Fifteen minutes, chosen from measurement rather than taste. The cost of a
/// longer window is bounded by what a detached session actually retains: an idle
/// shell buffers nothing at all, measured at 0 bytes across a full detached
/// window, so holding it costs a session struct and a PTY process and nothing
/// that grows with time.
///
/// The benefit is the case that actually happens: a closed laptop lid over lunch
/// keeps its shell. Sixty seconds did not survive a coffee break.
///
/// A session still producing output is the expensive case, and it is bounded
/// too. The tunnel replay buffer stops at its own cap, currently 4 MiB:
/// nothing ACKs a detached session, the reader waits for buffer space
/// that never frees, and the remote process then blocks on its own PTY write.
/// Measured directly, a runaway producer pins at exactly 4 MiB and stays there.
/// So retention is bounded per session no matter how long this window is, and in
/// aggregate by `DEFAULT_SERVER_SESSION_MAX_TOTAL`, which is 256 MiB at the
/// defaults.
///
/// This doc previously said the buffer had no cap, that a runaway shell would
/// reach roughly 17 MB across this window, and that this TTL was the only
/// backstop. All three were wrong, and the first was the stated reason not to
/// raise this value further. Backpressure is the backstop against a runaway
/// process; this TTL bounds how long a session lives, not how much it holds.
pub const DEFAULT_SERVER_SESSION_DETACHED_TTL_SECS: u64 = 15 * 60;

pub use fabric_config::FabricHome;

/// A sync entry may name a trusted peer by its local name or its full id.
impl fabric_config::sync::config::KnownPeers for PeerBook {
    fn knows(&self, selector: &str) -> bool {
        self.peers()
            .iter()
            .any(|peer| peer.name.as_deref() == Some(selector) || peer.id.to_string() == selector)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IdentityFile {
    secret_key: SecretKey,
}

pub fn load_or_create_identity(home: &FabricHome) -> Result<SecretKey> {
    home.prepare()?;
    let path = home.identity_path();
    if path.exists() {
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let file: IdentityFile = toml::from_str(&raw)
            .map_err(|_| anyhow::anyhow!("invalid identity key file {}", path.display()))?;
        return Ok(file.secret_key);
    }

    let file = IdentityFile::generate();
    let raw = toml::to_string_pretty(&file)?;
    write_secret_file(&path, raw.as_bytes())?;
    Ok(file.secret_key)
}

pub fn generate_identity_file(path: &Path) -> Result<EndpointId> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let file = IdentityFile::generate();
    let id = file.secret_key.public();
    let raw = toml::to_string_pretty(&file)?;
    write_secret_file(path, raw.as_bytes())?;
    Ok(id)
}

impl IdentityFile {
    fn generate() -> Self {
        Self {
            secret_key: SecretKey::generate(),
        }
    }
}

#[cfg(unix)]
fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("failed to create {}", path.display()))?;
    file.write_all(bytes)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("failed to create {}", path.display()))?;
    file.write_all(bytes)?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Peer {
    pub id: EndpointId,
    pub name: Option<String>,
    pub addr: Option<EndpointAddr>,
    /// This peer is expected to disconnect and return, such as a laptop.
    /// Its absence is normal and must not drive failure recovery.
    #[serde(default, skip_serializing_if = "is_false")]
    pub roaming: bool,
    /// This machine may dial the peer, and the peer may never use anything
    /// here: no service, no exposure, no sync, no file transfer, and it is not
    /// let in as an inbound connection at all.
    ///
    /// For a host that runs code this machine does not trust, such as a CI
    /// runner. Fabric enforces it where grants are decided, so it holds
    /// whatever `allow` says, and whatever a later `fabric add`, `fabric join`
    /// or hand edit writes there. A saved file always carries `allow = []` for
    /// such a peer, so a rolled-back build that has never heard of this field
    /// grants it nothing either.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dial_only: bool,
    /// The peer only ever connects to this machine, such as a phone: it is
    /// served under its grants when it connects, and this machine never dials,
    /// probes or announces to it.
    ///
    /// The opposite direction from `dial_only`, and the two cannot be combined.
    /// Without this flag a peer that cannot be dialled is probed every few
    /// seconds and reported offline for as long as it is not connected.
    #[serde(default, skip_serializing_if = "is_false")]
    pub inbound_only: bool,
    /// Which services this peer may reach, by the NAME a person types:
    /// `shell`, `exec`, `sync`, `echo`, or any exposed protocol such as `web`.
    ///
    /// NAMES A SERVICE, NOT A PORT, and that is deliberate. Fabric publishes
    /// named services; the port is a detail of the exposing side that never
    /// crosses the wire. A permission naming a port would name something the
    /// peer cannot see and this machine can change without telling anyone.
    ///
    /// Fabric is an allow list. A service not in this list is refused,
    /// including one exposed later. An omitted field becomes an empty list and
    /// grants nothing.
    ///
    /// Policy keys on `id` and never on `name`. A name is a local label that
    /// can be changed at any time, and a permission that follows a rename is a
    /// permission granted to whoever inherits the label.
    #[serde(default)]
    pub allow: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitRemote {
    pub name: String,
    pub path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitAccess {
    Read,
    Write,
}

impl GitAccess {
    /// The grant this access needs on `remote`, in the Git service's words.
    pub fn permission(self, remote: &str) -> String {
        let operation = match self {
            Self::Read => crate::services::git::GitOperation::Read,
            Self::Write => crate::services::git::GitOperation::Write,
        };
        operation.permission(remote)
    }
}

/// Why an incoming connection was refused, in the words a person should read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Denied {
    /// The node is not in the allow-list at all.
    NotTrusted,
    /// The node is trusted, but it has no service grants.
    NoGrants { service: String },
    /// The node is trusted, but not for this service.
    NotPermitted { service: String },
}

impl Denied {
    /// The phrase a refusal carries across the wire.
    ///
    /// A WIRE CONTRACT, not a log string. The refusing side closes the
    /// connection with this text and the dialling side matches on it to tell a
    /// refusal apart from a peer that is merely away. Those need different
    /// reactions: one waits for the network, the other waits for a person.
    ///
    /// `a_refusal_is_recognisable_from_the_other_side` pins both ends.
    pub const WIRE_MARKER: &'static str = fabric_service_api::REFUSAL_MARKER;

    /// Did this error come from a peer refusing us, rather than from the
    /// network?
    pub fn is_refusal(error: &str) -> bool {
        fabric_service_api::is_refusal(error)
    }
}

impl Denied {
    /// The stable code of this refusal (docs/errors.md).
    pub fn code(&self) -> ErrorCode {
        match self {
            Denied::NotTrusted => ErrorCode::PeerNotInAllowList,
            Denied::NoGrants { .. } | Denied::NotPermitted { .. } => {
                ErrorCode::PeerNotPermittedForService
            }
        }
    }

    /// The refusal as the wire carries it: `fabric:<code> ` and the sentence.
    pub fn reason(&self) -> String {
        self.code().reason(&self.to_string())
    }
}

impl std::fmt::Display for Denied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // Two DIFFERENT sentences on purpose. A person who cannot tell
            // denial from a network fault, or one kind of denial from the
            // other, will turn the whole thing off.
            Denied::NotTrusted => write!(f, "peer is not trusted by this node"),
            Denied::NoGrants { service } => {
                write!(
                    f,
                    "peer has no grants; not permitted for service {service:?}"
                )
            }
            Denied::NotPermitted { service } => {
                write!(f, "peer not permitted for service {service:?}")
            }
        }
    }
}

const PEER_FILE_FORMAT: u8 = 2;
const ROLLBACK_MIRROR_COMMENT: &str = "\
# allow_shell and allow_exec are GENERATED ROLLBACK MIRRORS.\n\
#        EDITING THEM DOES NOTHING in format 2. Change each peer's allow array.\n\
#        Fabric overwrites both mirrors on its next save. They exist only so a\n\
#        restored 0.2.5 binary reads the same policy after an update rollback.\n";

#[derive(Debug, Clone)]
pub struct PeerBook {
    peers: Vec<Peer>,
    git_remotes: Vec<GitRemote>,
    expiry: Option<std::sync::Arc<TimedPeers>>,
    /// `[[trust]]` rules from the same file. See docs/trust.md.
    trust: TrustRules,
    /// Nodes admitted by proving an admission key. Runtime state, loaded from
    /// the member store, never written to this file.
    members: std::sync::Arc<Members>,
}

#[derive(Debug)]
struct TimedPeers {
    clock: std::sync::Arc<ExpiryClock>,
    generations: Vec<(u64, Vec<Peer>)>,
}

/// A forward observation establishes a new progressing monotonic floor, not a
/// frozen high-water mark. Shared by authorization, cleanup and reconciliation.
#[derive(Debug)]
pub(crate) struct ExpiryClock {
    anchor: std::sync::Mutex<(std::time::Duration, std::time::Instant)>,
}

impl ExpiryClock {
    pub(crate) fn new(anchor: (u64, std::time::Instant)) -> Self {
        Self {
            anchor: std::sync::Mutex::new((std::time::Duration::from_secs(anchor.0), anchor.1)),
        }
    }

    fn observe_at(
        &self,
        wall: std::time::Duration,
        instant: std::time::Instant,
    ) -> std::time::Duration {
        let mut anchor = self
            .anchor
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let floor = anchor
            .0
            .saturating_add(instant.saturating_duration_since(anchor.1));
        if wall > floor {
            *anchor = (wall, instant);
            wall
        } else {
            floor
        }
    }

    fn observed(&self, floor: u64) -> std::time::Duration {
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .max(std::time::Duration::from_secs(floor));
        self.observe_at(wall, std::time::Instant::now())
    }

    pub(crate) fn timestamp(&self, floor: u64) -> u64 {
        self.observed(floor).as_secs()
    }

    #[cfg(test)]
    pub(crate) fn elapse_for_test(&self, elapsed: std::time::Duration) {
        let timestamp = self.observed(0).saturating_add(elapsed);
        *self
            .anchor
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = (timestamp, std::time::Instant::now());
    }
}

#[derive(Debug, Default, Clone, Deserialize)]
struct StoredPeerBook {
    #[serde(default)]
    format: Option<u8>,
    #[serde(default)]
    allow_shell: Option<bool>,
    #[serde(default)]
    allow_exec: Option<bool>,
    #[serde(default)]
    peers: Vec<Peer>,
    #[serde(default)]
    git_remotes: Vec<GitRemote>,
    #[serde(default)]
    trust: Vec<TrustRule>,
}

#[derive(Serialize)]
struct StoredPeerBookRef<'a> {
    format: u8,
    // REMOVE IN 0.2.7, but only when the newest rollback binary understands
    // format 2. A machine can skip a release, so the capability of the actual
    // rollback binary is the condition. A release number alone is not proof.
    //
    // These are generated compatibility mirrors for a restored 0.2.5 binary.
    // The format 2 reader never uses them to grant access.
    allow_shell: bool,
    allow_exec: bool,
    peers: &'a [Peer],
    #[serde(skip_serializing_if = "slice_is_empty")]
    git_remotes: &'a [GitRemote],
    #[serde(skip_serializing_if = "slice_is_empty")]
    trust: &'a [TrustRule],
}

fn slice_is_empty<T>(values: &&[T]) -> bool {
    values.is_empty()
}

impl Default for PeerBook {
    fn default() -> Self {
        Self {
            peers: Vec::new(),
            git_remotes: Vec::new(),
            expiry: None,
            trust: TrustRules::default(),
            members: Default::default(),
        }
    }
}

impl Serialize for PeerBook {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.stored().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PeerBook {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let stored = StoredPeerBook::deserialize(deserializer)?;
        Self::from_stored(stored)
            .map(|(book, _, _)| book)
            .map_err(serde::de::Error::custom)
    }
}

impl PeerBook {
    /// Runtime mode never runs write-on-load migrations or replaces static symlinks.
    pub(crate) fn parse_read_only(raw: &str) -> Result<Self> {
        let stored: StoredPeerBook = toml::from_str(raw)?;
        if stored.format != Some(PEER_FILE_FORMAT) {
            bail!("migrate static peers.toml to format 2 before enabling --runtime-peers");
        }
        let (book, _, _) = Self::from_stored(stored)?;
        book.validate()?;
        Ok(book)
    }

    pub(crate) fn with_effective_peers(&self, peers: Vec<Peer>) -> Result<Self> {
        let book = Self {
            peers,
            git_remotes: self.git_remotes.clone(),
            expiry: None,
            trust: self.trust.clone(),
            members: self.members.clone(),
        };
        book.validate()?;
        Ok(book)
    }

    pub fn load(home: &FabricHome) -> Result<Self> {
        let mut book = Self::load_policy(home)?;
        book.members = std::sync::Arc::new(Self::member_store(home).load()?);
        Ok(book)
    }

    /// Where this machine keeps the members it admitted by admission key.
    pub fn member_store(home: &FabricHome) -> MemberStore {
        MemberStore::new(home.trust_members_path())
    }

    fn load_policy(home: &FabricHome) -> Result<Self> {
        if let Some((path, book, migrated, removed_grants)) = Self::load_existing(home)? {
            if migrated || path != home.peers_path() {
                book.write_peer_file(home)?;
                if migrated {
                    report_legacy_policy_migration(&path, &removed_grants);
                }
            }
            if path != home.peers_path() {
                home.remove_legacy_peer_config()?;
            }
            Self::remove_embedded_config_peers(home)?;
            return Ok(book);
        }

        let mut config = FabricConfig::load(home)?;
        if config.peers.is_empty() {
            if config.legacy_allow_shell.is_some() || config.legacy_allow_exec.is_some() {
                config.legacy_allow_shell = None;
                config.legacy_allow_exec = None;
                config.save(home)?;
            }
            return Ok(Self::default());
        }

        let stored = StoredPeerBook {
            format: None,
            allow_shell: config.allow_shell(),
            allow_exec: config.allow_exec(),
            peers: std::mem::take(&mut config.peers),
            git_remotes: Vec::new(),
            trust: Vec::new(),
        };
        let (book, _, removed_grants) = Self::from_stored(stored)?;
        book.validate()?;
        book.write_peer_file(home)?;
        report_legacy_policy_migration(&home.config_path(), &removed_grants);
        config.legacy_allow_shell = None;
        config.legacy_allow_exec = None;
        config.save(home)?;
        Ok(book)
    }

    fn load_existing(home: &FabricHome) -> Result<Option<(PathBuf, Self, bool, Vec<String>)>> {
        let Some(path) = home.existing_peers_path() else {
            return Ok(None);
        };
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let stored: StoredPeerBook =
            toml::from_str(&raw).with_context(|| format!("failed to parse {}", path.display()))?;
        let (book, migrated, removed_grants) = Self::from_stored(stored)
            .with_context(|| format!("failed to load {}", path.display()))?;
        book.validate()?;
        Ok(Some((path, book, migrated, removed_grants)))
    }

    fn from_stored(mut stored: StoredPeerBook) -> Result<(Self, bool, Vec<String>)> {
        let mut removed_grants = Vec::new();
        let migrated = match stored.format {
            None => {
                let allow_shell = stored.allow_shell.unwrap_or(false);
                let allow_exec = stored.allow_exec.unwrap_or(false);
                for peer in &mut stored.peers {
                    let label = peer.name.as_deref().unwrap_or("unnamed peer");
                    if !allow_shell {
                        if peer.allow.iter().any(|grant| grant == "shell") {
                            removed_grants.push(format!(
                                "shell from peer {label:?} because legacy allow_shell was {}",
                                if stored.allow_shell.is_some() {
                                    "false"
                                } else {
                                    "omitted, which meant false"
                                }
                            ));
                        }
                        peer.allow.retain(|grant| grant != "shell");
                    }
                    if !allow_exec {
                        if peer.allow.iter().any(|grant| grant == "exec") {
                            removed_grants.push(format!(
                                "exec from peer {label:?} because legacy allow_exec was {}",
                                if stored.allow_exec.is_some() {
                                    "false"
                                } else {
                                    "omitted, which meant false"
                                }
                            ));
                        }
                        peer.allow.retain(|grant| grant != "exec");
                    }
                }
                true
            }
            Some(PEER_FILE_FORMAT) => false,
            Some(format) => bail!(
                "unsupported peers.toml format {format}; this binary supports format {PEER_FILE_FORMAT}"
            ),
        };
        Ok((
            Self {
                peers: stored.peers,
                git_remotes: stored.git_remotes,
                expiry: None,
                trust: TrustRules::new(stored.trust)?,
                members: Default::default(),
            },
            migrated,
            removed_grants,
        ))
    }

    fn stored(&self) -> StoredPeerBookRef<'_> {
        StoredPeerBookRef {
            format: PEER_FILE_FORMAT,
            allow_shell: self.grants_service("shell"),
            allow_exec: self.grants_service("exec"),
            peers: &self.peers,
            git_remotes: &self.git_remotes,
            trust: self.trust.rules(),
        }
    }

    pub fn save(&self, home: &FabricHome) -> Result<()> {
        self.validate()?;
        // A dial-only peer is always written with an empty allow list, so a
        // build that does not know the flag grants it nothing either.
        if self
            .peers
            .iter()
            .any(|peer| peer.dial_only && !peer.allow.is_empty())
        {
            let mut clean = self.clone();
            for peer in clean.peers.iter_mut().filter(|peer| peer.dial_only) {
                peer.allow.clear();
            }
            return clean.save(home);
        }
        self.write_peer_file(home)?;
        home.remove_legacy_peer_config()?;
        Self::remove_embedded_config_peers(home)?;
        Ok(())
    }

    /// The header written above a new `peers.toml`.
    ///
    /// The rule about `name` lives in the FILE, not only in the documentation.
    /// A rule someone has to go and read is a rule that gets designed around by
    /// somebody who did read it.
    const PEER_FILE_HEADER: &'static str = "\
# fabric peers. Written by `fabric add` and `fabric remove`; safe to edit.
#
# allow_shell and allow_exec are GENERATED ROLLBACK MIRRORS.
#        EDITING THEM DOES NOTHING in format 2. Change each peer's allow array.
#        Fabric overwrites both mirrors on its next save. They exist only so a
#        restored 0.2.5 binary reads the same policy after an update rollback.
#
# id     the peer's identity. PERMISSIONS KEY ON THIS AND ONLY THIS.
# name   a local label for your convenience. You can rename it at any time,
#        and nothing about permissions follows the rename. Never write a rule
#        that depends on a name.
# roaming  whether this peer is expected to disconnect and return. Defaults
#        to false. An absent roaming peer is away, not failed.
# dial_only  this machine may dial the peer, and the peer may never use
#        anything here: no service, no sync, no files, and no inbound
#        connection at all. For a host that runs code you do not trust, such
#        as a CI runner. Whatever allow says, it grants such a peer nothing,
#        and fabric keeps allow = [] beside it. Set it with `fabric add --dial-only`;
#        undo it by removing the peer.
# inbound_only  the peer only ever connects to this machine, such as a phone.
#        It is served under its allow list when it connects, and this machine
#        never dials, probes or announces to it, so it is not reported offline.
#        The opposite of dial_only; the two cannot be combined. Set it with
#        `fabric add --inbound-only`; undo it by removing the peer.
# allow  which services this peer may reach, by the name a person types:
#        shell, exec, sync, echo, or any protocol you expose such as web.
#        Git grants are git/<remote>/read and git/<remote>/write.
#        Fabric is an allow list. Anything unlisted is refused, including a
#        service you expose later. Omit this field to grant no services.
# git_remotes  host-local repository names and absolute Git directory paths.
#        A declaration grants nothing until a peer allow list names it.
#
# A service is a NAME, not a port. The port belongs to whichever side runs
# `fabric expose`, and it never crosses the wire.

";

    fn write_peer_file(&self, home: &FabricHome) -> Result<()> {
        home.prepare()?;
        let path = home.peers_path();
        let serialized = toml::to_string_pretty(self)?;
        let raw = match home.existing_peers_path() {
            Some(existing_path) => {
                let existing = fs::read_to_string(&existing_path)
                    .with_context(|| format!("failed to read {}", existing_path.display()))?;
                self.upsert_peer_document(&existing, &serialized, &existing_path)?
            }
            None => format!("{}{}", Self::PEER_FILE_HEADER, serialized),
        };
        write_atomic(&path, raw.as_bytes())
    }

    fn upsert_peer_document(
        &self,
        existing: &str,
        serialized: &str,
        path: &Path,
    ) -> Result<String> {
        let before: StoredPeerBook = toml::from_str(existing)
            .with_context(|| format!("failed to parse {}", path.display()))?;
        let before_book = Self {
            peers: before.peers.clone(),
            git_remotes: before.git_remotes.clone(),
            expiry: None,
            trust: TrustRules::new(before.trust.clone())?,
            members: Default::default(),
        };
        before_book.validate()?;
        let mut document: DocumentMut = existing
            .parse()
            .with_context(|| format!("failed to edit {}", path.display()))?;
        // New nested tables need positions between existing table headers.
        // Wide gaps preserve the parsed order and give each edit that space.
        spread_table_positions(document.as_table_mut());
        let desired: DocumentMut = serialized
            .parse()
            .context("failed to prepare the peers.toml update")?;
        let desired_root = desired.as_table();
        let root = document.as_table_mut();

        if before.format != Some(PEER_FILE_FORMAT) {
            upsert_table_field(root, desired_root, "format")?;
        }
        let stored = self.stored();
        if before.allow_shell != Some(stored.allow_shell) {
            upsert_table_field(root, desired_root, "allow_shell")?;
        }
        if before.allow_exec != Some(stored.allow_exec) {
            upsert_table_field(root, desired_root, "allow_exec")?;
        }
        ensure_rollback_mirror_comment(root);
        let appended_peers = upsert_peer_tables(root, desired_root, &before.peers, &self.peers)?;
        upsert_git_remote_tables(root, desired_root, &before.git_remotes, &self.git_remotes)?;
        // Rules are replaced as a whole when they change. Comments inside a
        // `[[trust]]` table do not survive a rule edit made by a command.
        if before.trust.as_slice() != self.trust.rules() {
            upsert_table_field(root, desired_root, "trust")?;
        }

        let mut updated = document.to_string();
        // A peer address contains nested tables. Append each complete record so
        // its address stays directly after its own `[[peers]]` header.
        for peer in appended_peers {
            if !updated.ends_with('\n') {
                updated.push('\n');
            }
            if !updated.ends_with("\n\n") {
                updated.push('\n');
            }
            updated.push_str(&toml::to_string_pretty(&PeerEntries {
                peers: std::slice::from_ref(&peer),
            })?);
        }
        Ok(updated)
    }

    fn remove_embedded_config_peers(home: &FabricHome) -> Result<()> {
        if !home.config_path().exists() {
            return Ok(());
        }
        let mut config = FabricConfig::load(home)?;
        let has_legacy_policy =
            config.legacy_allow_shell.is_some() || config.legacy_allow_exec.is_some();
        if config.peers.is_empty() && !has_legacy_policy {
            return Ok(());
        }
        config.peers.clear();
        config.legacy_allow_shell = None;
        config.legacy_allow_exec = None;
        config.save(home)
    }

    pub(crate) fn into_effective_peers(self) -> Vec<Peer> {
        self.peers
    }

    /// Prevalidated immutable generations keep expiry checks allocation-free
    /// and independent of the policy writer and filesystem.
    pub(crate) fn with_expiry_generations(
        mut self,
        clock: std::sync::Arc<ExpiryClock>,
        generations: Vec<(u64, Vec<Peer>)>,
    ) -> Self {
        if !generations.is_empty() {
            self.expiry = Some(std::sync::Arc::new(TimedPeers { clock, generations }));
        }
        self
    }

    pub(crate) fn expiry_lateness(&self, deadline: u64) -> std::time::Duration {
        self.expiry
            .as_ref()
            .map_or(std::time::Duration::ZERO, |expiry| {
                expiry
                    .clock
                    .observed(0)
                    .saturating_sub(std::time::Duration::from_secs(deadline))
            })
    }

    fn expiry_index(&self) -> usize {
        let Some(expiry) = &self.expiry else {
            return 0;
        };
        let timestamp = expiry.clock.timestamp(0);
        expiry
            .generations
            .partition_point(|(deadline, _)| *deadline <= timestamp)
    }

    pub(crate) fn expired_generation(&self) -> Option<u64> {
        let index = self.expiry_index();
        (index > 0).then(|| self.expiry.as_ref().unwrap().generations[index - 1].0)
    }

    pub(crate) fn same_expiry_policy(&self, other: &Self) -> bool {
        match (&self.expiry, &other.expiry) {
            (Some(left), Some(right)) => std::sync::Arc::ptr_eq(left, right),
            (None, None) => true,
            _ => false,
        }
    }

    pub fn peers(&self) -> &[Peer] {
        let index = self.expiry_index();
        if index > 0 {
            return &self.expiry.as_ref().unwrap().generations[index - 1].1;
        }
        &self.peers
    }

    pub fn grants_service(&self, service: &str) -> bool {
        self.peers()
            .iter()
            .any(|peer| peer.allow.iter().any(|grant| grant == service))
    }

    pub fn git_remotes(&self) -> &[GitRemote] {
        &self.git_remotes
    }

    pub fn git_remote(&self, name: &str) -> Option<&GitRemote> {
        self.git_remotes.iter().find(|remote| remote.name == name)
    }

    pub fn share_git_remote(&mut self, name: &str, path: PathBuf) -> Result<()> {
        validate_git_remote_name(name)?;
        if !path.is_absolute() {
            bail!("Git remote path must be absolute: {}", path.display());
        }
        if self.git_remote(name).is_some() {
            bail!("Git remote {name:?} is already shared; unshare it before changing its path");
        }
        self.git_remotes.push(GitRemote {
            name: name.to_string(),
            path,
        });
        self.git_remotes
            .sort_by(|left, right| left.name.cmp(&right.name));
        Ok(())
    }

    pub fn unshare_git_remote(&mut self, name: &str) -> Result<()> {
        validate_git_remote_name(name)?;
        let before = self.git_remotes.len();
        self.git_remotes.retain(|remote| remote.name != name);
        if self.git_remotes.len() == before {
            bail!("Git remote {name:?} is not shared");
        }
        let prefix = format!("git/{name}/");
        for peer in &mut self.peers {
            peer.allow
                .retain(|permission| !permission.starts_with(&prefix));
        }
        Ok(())
    }

    pub fn grant_git_remote(
        &mut self,
        remote: &str,
        peer: &str,
        access: GitAccess,
    ) -> Result<bool> {
        self.require_git_remote(remote)?;
        let permission = access.permission(remote);
        let peer_name = peer;
        let peer = self.peer_mut(peer)?;
        if peer.dial_only {
            bail!("{peer_name} is dial-only: it may never use a service here, Git included");
        }
        if peer.allow.contains(&permission) {
            return Ok(false);
        }
        peer.allow.push(permission);
        peer.allow.sort();
        peer.allow.dedup();
        Ok(true)
    }

    pub fn revoke_git_remote(
        &mut self,
        remote: &str,
        peer: &str,
        access: GitAccess,
    ) -> Result<bool> {
        self.require_git_remote(remote)?;
        let permission = access.permission(remote);
        let peer = self.peer_mut(peer)?;
        let before = peer.allow.len();
        peer.allow.retain(|allowed| allowed != &permission);
        Ok(peer.allow.len() != before)
    }

    fn require_git_remote(&self, name: &str) -> Result<&GitRemote> {
        validate_git_remote_name(name)?;
        self.git_remote(name)
            .with_context(|| format!("Git remote {name:?} is not shared"))
    }

    fn peer_mut(&mut self, peer: &str) -> Result<&mut Peer> {
        let id = EndpointId::from_str(peer).ok();
        self.peers
            .iter_mut()
            .find(|entry| id == Some(entry.id) || entry.name.as_deref() == Some(peer))
            .ok_or_else(|| {
                FabricError::new(
                    ErrorCode::UnknownPeer,
                    format!("unknown peer {peer:?}; add it before granting Git access"),
                )
                .peer(peer)
                .into()
            })
    }

    /// May `id` reach `service`? The ONLY place this question is answered.
    ///
    /// Trusted and permitted are two different answers. A peer absent from the
    /// book is `NotTrusted`; a peer present but restricted is `NotPermitted`.
    ///
    /// This peer grant is the complete policy for the service.
    pub fn may(&self, id: &EndpointId, service: &str) -> Result<(), Denied> {
        // `[[trust]]` rules first: a deny there wins over everything, and a
        // grant there needs no `[[peers]]` entry.
        let ruled = self.trust_decision(id, service);
        match &ruled {
            Decision::Denied { .. } => {
                return Err(Denied::NotPermitted {
                    service: service.to_string(),
                });
            }
            Decision::Permitted => return Ok(()),
            Decision::NotPermitted | Decision::NotTrusted => {}
        }
        let Some(peer) = self.peers().iter().find(|peer| peer.id == *id) else {
            return Err(match ruled {
                Decision::NotPermitted => Denied::NotPermitted {
                    service: service.to_string(),
                },
                _ => Denied::NotTrusted,
            });
        };
        // Before the allow list is read, so nothing written there matters.
        if peer.dial_only {
            return Err(Denied::NotPermitted {
                service: service.to_string(),
            });
        }
        match &peer.allow {
            allowed if allowed.is_empty() => Err(Denied::NoGrants {
                service: service.to_string(),
            }),
            allowed if allowed.iter().any(|s| s == service) => Ok(()),
            _ => Err(Denied::NotPermitted {
                service: service.to_string(),
            }),
        }
    }

    /// The peers let in as inbound connections: every peer but a dial-only one,
    /// which this machine dials and which never gets to dial it.
    pub fn trusted_ids(&self) -> HashSet<EndpointId> {
        let now = time::OffsetDateTime::now_utc();
        self.peers()
            .iter()
            .filter(|peer| !peer.dial_only)
            .map(|peer| peer.id)
            .chain(self.members.all().iter().map(|member| member.node))
            .chain(self.trust.rules().iter().filter_map(|rule| match rule.who {
                crate::trust::Subject::Node(node) => Some(node),
                crate::trust::Subject::Key(_) => None,
            }))
            .filter(|id| self.accepts_inbound_at(id, now))
            .collect()
    }

    /// Is `id` a peer that may connect to this machine at all?
    pub fn accepts_inbound(&self, id: &EndpointId) -> bool {
        self.accepts_inbound_at(id, time::OffsetDateTime::now_utc())
    }

    fn accepts_inbound_at(&self, id: &EndpointId, now: time::OffsetDateTime) -> bool {
        let admitted_by = self.members.key_of(id);
        let denied_everything = self
            .trust
            .rule_for(&crate::trust::Subject::Node(*id))
            .is_some_and(|rule| {
                rule.deny
                    .iter()
                    .any(|s| s == crate::trust::rules::EVERYTHING)
            });
        if denied_everything {
            return false;
        }
        self.trust.trusts(id, admitted_by, now)
            || self
                .peers()
                .iter()
                .any(|peer| peer.id == *id && !peer.dial_only)
    }

    /// What the `[[trust]]` rules alone say about `id` reaching `service` now.
    pub fn trust_decision(&self, id: &EndpointId, service: &str) -> Decision {
        self.trust.decide(
            id,
            self.members.key_of(id),
            service,
            time::OffsetDateTime::now_utc(),
        )
    }

    /// The `[[trust]]` rules in this book.
    pub fn trust(&self) -> &TrustRules {
        &self.trust
    }

    /// Replace the `[[trust]]` rules, validated, keeping everything else.
    pub fn set_trust(&mut self, trust: TrustRules) {
        self.trust = trust;
    }

    /// The members admitted by admission key, as last loaded.
    pub fn members(&self) -> &Members {
        &self.members
    }

    /// This book with a new member list, as installed after an admission.
    pub fn with_members(&self, members: Members) -> Self {
        let mut book = self.clone();
        book.members = std::sync::Arc::new(members);
        book
    }

    /// Is `id` a peer this machine dials and never lets in?
    pub fn is_dial_only(&self, id: &EndpointId) -> bool {
        self.peers()
            .iter()
            .any(|peer| peer.id == *id && peer.dial_only)
    }

    /// Does this peer list grants that a dial-only flag overrides? A file in
    /// that state is safe and contradicts itself; `fabric doctor` says so.
    pub fn ignored_grants(&self, id: &EndpointId) -> bool {
        self.peers()
            .iter()
            .any(|peer| peer.id == *id && peer.dial_only && !peer.allow.is_empty())
    }

    /// Refuse to put grants on a peer that is dial-only. `peer` is a name or a
    /// NodeID; an unknown one is fine, since it will be added without the flag.
    pub fn refuse_grants_for_dial_only(&self, peer: &str, allow: &[String]) -> Result<()> {
        let id = EndpointId::from_str(peer).ok();
        let existing = self
            .peers
            .iter()
            .find(|entry| id == Some(entry.id) || entry.name.as_deref() == Some(peer));
        if allow.is_empty() || !existing.is_some_and(|entry| entry.dial_only) {
            return Ok(());
        }
        bail!(
            "{peer} is dial-only: it may never use a service here, so it cannot be granted {}. \
             Run `fabric remove {peer}` first if it is no longer a host this machine must not trust",
            allow.join(",")
        )
    }

    /// Trust `id` for dialling only. Anything it was granted is dropped.
    pub fn add_dial_only(
        &mut self,
        id: EndpointId,
        name: Option<String>,
        addr: Option<EndpointAddr>,
    ) {
        self.add_with_allow(id, name, addr, Some(Vec::new()));
        if let Some(peer) = self.peers.iter_mut().find(|peer| peer.id == id) {
            peer.dial_only = true;
        }
    }

    /// Trust `id` as a peer that only connects here. Its grants are kept as
    /// given: it is served under them when it connects.
    pub fn add_inbound_only(
        &mut self,
        id: EndpointId,
        name: Option<String>,
        addr: Option<EndpointAddr>,
        allow: Option<Vec<String>>,
    ) {
        self.add_with_allow(id, name, addr, allow);
        if let Some(peer) = self.peers.iter_mut().find(|peer| peer.id == id) {
            peer.inbound_only = true;
        }
    }

    /// Is `id` a peer that only connects here, and that this machine never dials?
    pub fn is_inbound_only(&self, id: &EndpointId) -> bool {
        self.peers()
            .iter()
            .any(|peer| peer.id == *id && peer.inbound_only)
    }

    /// The peers this machine may dial, probe and announce to: every peer but
    /// an inbound-only one.
    pub fn dialable_peers(&self) -> impl Iterator<Item = &Peer> {
        self.peers().iter().filter(|peer| !peer.inbound_only)
    }

    /// Refuse to mix the two directions. `peer` is a name or a NodeID; an
    /// unknown one is fine, since it will be added with the flag asked for.
    /// `inbound_only` says which flag is being set now.
    pub fn refuse_opposite_direction(&self, peer: &str, inbound_only: bool) -> Result<()> {
        let id = EndpointId::from_str(peer).ok();
        let Some(existing) = self
            .peers
            .iter()
            .find(|entry| id == Some(entry.id) || entry.name.as_deref() == Some(peer))
        else {
            return Ok(());
        };
        if inbound_only && existing.dial_only {
            bail!(
                "{peer} is dial-only, and inbound-only is the opposite direction. \
                 Run `fabric remove {peer}` first to change it"
            );
        }
        if !inbound_only && existing.inbound_only {
            bail!(
                "{peer} is inbound-only, and dial-only is the opposite direction. \
                 Run `fabric remove {peer}` first to change it"
            );
        }
        Ok(())
    }

    pub fn add(&mut self, id: EndpointId, name: Option<String>, addr: Option<EndpointAddr>) {
        self.add_with_allow(id, name, addr, None)
    }

    /// Add a peer, optionally restricting it to a set of services.
    ///
    /// An existing entry's `allow` is preserved when this is called without
    /// one, so re-adding a peer to update its address cannot silently widen its
    /// permissions.
    pub fn add_with_allow(
        &mut self,
        id: EndpointId,
        name: Option<String>,
        addr: Option<EndpointAddr>,
        allow: Option<Vec<String>>,
    ) {
        let roaming = self
            .peers
            .iter()
            .find(|peer| peer.id == id)
            .is_some_and(|peer| peer.roaming);
        // A re-add never clears it: undoing dial-only means removing the peer.
        let dial_only = self
            .peers
            .iter()
            .find(|peer| peer.id == id)
            .is_some_and(|peer| peer.dial_only);
        let inbound_only = self
            .peers
            .iter()
            .find(|peer| peer.id == id)
            .is_some_and(|peer| peer.inbound_only);
        let allow = allow
            .or_else(|| {
                self.peers
                    .iter()
                    .find(|peer| peer.id == id)
                    .map(|peer| peer.allow.clone())
            })
            .unwrap_or_default();
        self.peers.retain(|peer| peer.id != id);
        if let Some(name) = &name {
            self.peers
                .retain(|peer| peer.name.as_deref() != Some(name.as_str()));
        }
        self.peers.push(Peer {
            id,
            name,
            addr,
            roaming,
            dial_only,
            inbound_only,
            allow: if dial_only { Vec::new() } else { allow },
        });
        self.peers
            .sort_by_key(|peer| (peer.name.clone().unwrap_or_default(), peer.id.to_string()));
    }

    pub fn remove(&mut self, peer: &str) -> bool {
        let before = self.peers.len();
        if let Ok(id) = EndpointId::from_str(peer) {
            self.peers.retain(|entry| entry.id != id);
        } else {
            self.peers
                .retain(|entry| entry.name.as_deref() != Some(peer));
        }
        self.peers.len() != before
    }

    /// The address to dial `peer` at, by name or NodeID. An inbound-only peer
    /// has none: this machine never dials it.
    pub fn resolve(&self, peer: &str) -> Result<EndpointAddr> {
        if let Ok(id) = EndpointId::from_str(peer) {
            self.refuse_inbound_only_dial(peer, &id)?;
            return Ok(self.addr_for_id(id));
        }

        let matches: Vec<&Peer> = self
            .peers()
            .iter()
            .filter(|entry| entry.name.as_deref() == Some(peer))
            .collect();
        match matches.as_slice() {
            [entry] => {
                self.refuse_inbound_only_dial(peer, &entry.id)?;
                Ok(entry
                    .addr
                    .clone()
                    .unwrap_or_else(|| EndpointAddr::new(entry.id)))
            }
            [] => Err(FabricError::new(
                ErrorCode::UnknownPeer,
                format!(
                    "unknown peer {peer:?}; add it to peers.toml or use `fabric add <nodeid> [name]`"
                ),
            )
            .peer(peer)
            .into()),
            _ => Err(FabricError::new(
                ErrorCode::InvalidArgument,
                format!("ambiguous peer name {peer:?}; name it by its node id"),
            )
            .peer(peer)
            .into()),
        }
    }

    fn refuse_inbound_only_dial(&self, peer: &str, id: &EndpointId) -> Result<()> {
        if self.is_inbound_only(id) {
            bail!("{peer} is inbound-only: it only connects to this machine, which never dials it");
        }
        Ok(())
    }

    fn addr_for_id(&self, id: EndpointId) -> EndpointAddr {
        self.peers()
            .iter()
            .find(|entry| entry.id == id)
            .and_then(|entry| entry.addr.clone())
            .unwrap_or_else(|| EndpointAddr::new(id))
    }

    fn validate(&self) -> Result<()> {
        let mut ids = HashSet::new();
        let mut names = HashMap::new();
        for peer in &self.peers {
            if !ids.insert(peer.id) {
                bail!("duplicate peer id {}", peer.id);
            }
            if let Some(name) = &peer.name {
                if name.trim().is_empty() {
                    bail!("peer name cannot be empty");
                }
                if names.insert(name, peer.id).is_some() {
                    bail!("duplicate peer name {name:?}");
                }
            }
            if let Some(addr) = &peer.addr
                && addr.id != peer.id
            {
                bail!("address hint for {} points at {}", peer.id, addr.id);
            }
        }
        let mut remote_names = HashSet::new();
        for remote in &self.git_remotes {
            validate_git_remote_name(&remote.name)?;
            if !remote.path.is_absolute() {
                bail!(
                    "Git remote {:?} path must be absolute: {}",
                    remote.name,
                    remote.path.display()
                );
            }
            if !remote_names.insert(remote.name.as_str()) {
                bail!("duplicate Git remote name {:?}", remote.name);
            }
        }
        for peer in &self.peers {
            for permission in &peer.allow {
                let Some(rest) = permission.strip_prefix("git/") else {
                    continue;
                };
                let Some((remote, operation)) = rest.rsplit_once('/') else {
                    bail!("invalid Git permission {permission:?}");
                };
                validate_git_remote_name(remote)?;
                if !matches!(operation, "read" | "write") {
                    bail!("invalid Git permission {permission:?}");
                }
                if !remote_names.contains(remote) {
                    bail!("Git permission {permission:?} names an unshared remote {remote:?}");
                }
            }
        }
        Ok(())
    }
}

fn upsert_peer_tables(
    root: &mut Table,
    desired_root: &Table,
    before: &[Peer],
    after: &[Peer],
) -> Result<Vec<Peer>> {
    if before == after {
        return Ok(Vec::new());
    }
    let Some(desired_tables) = desired_root.get("peers").and_then(Item::as_array_of_tables) else {
        upsert_table_field(root, desired_root, "peers")?;
        return Ok(Vec::new());
    };
    let Some(current_tables) = root.get_mut("peers").and_then(Item::as_array_of_tables_mut) else {
        let Some(first) = desired_tables.iter().next() else {
            upsert_table_field(root, desired_root, "peers")?;
            return Ok(Vec::new());
        };
        let mut first_table = ArrayOfTables::new();
        first_table.push(first.clone());
        let first_id = table_endpoint_id(first, "id")
            .context("the prepared peers.toml update has no first peer id")?;
        let mut first_item = Item::ArrayOfTables(first_table);
        let first_position = root.position().unwrap_or(0).saturating_add(1);
        if let Some(item) = root.get_mut("peers") {
            replace_item_preserving_decor(item, first_item, first_position);
        } else {
            let mut next_position = first_position;
            assign_item_positions(&mut first_item, &mut next_position);
            root.insert("peers", first_item);
        }
        return Ok(after
            .iter()
            .filter(|peer| peer.id != first_id)
            .cloned()
            .collect());
    };

    let desired_ids: HashSet<EndpointId> = after.iter().map(|peer| peer.id).collect();
    if before.iter().any(|peer| !desired_ids.contains(&peer.id)) {
        current_tables.retain(|table| {
            table_endpoint_id(table, "id").is_some_and(|id| desired_ids.contains(&id))
        });
    }

    for table in current_tables.iter_mut() {
        let id = table_endpoint_id(table, "id")
            .context("a validated peers.toml table lost its peer id")?;
        let old_peer = before
            .iter()
            .find(|peer| peer.id == id)
            .context("a validated peers.toml table lost its old peer")?;
        let new_peer = after
            .iter()
            .find(|peer| peer.id == id)
            .context("a retained peers.toml table lost its new peer")?;
        let desired_table = desired_tables
            .iter()
            .find(|candidate| table_endpoint_id(candidate, "id") == Some(id))
            .context("the prepared peers.toml update lost a peer table")?;

        if old_peer.name != new_peer.name {
            upsert_table_field(table, desired_table, "name")?;
        }
        if old_peer.addr != new_peer.addr {
            upsert_table_field(table, desired_table, "addr")?;
        }
        if old_peer.roaming != new_peer.roaming {
            upsert_table_field(table, desired_table, "roaming")?;
        }
        if old_peer.dial_only != new_peer.dial_only {
            upsert_table_field(table, desired_table, "dial_only")?;
        }
        if old_peer.inbound_only != new_peer.inbound_only {
            upsert_table_field(table, desired_table, "inbound_only")?;
        }
        if old_peer.allow != new_peer.allow {
            upsert_string_array_field(table, desired_table, "allow")?;
        }
    }

    let present: HashSet<EndpointId> = current_tables
        .iter()
        .filter_map(|table| table_endpoint_id(table, "id"))
        .collect();
    Ok(after
        .iter()
        .filter(|peer| !present.contains(&peer.id))
        .cloned()
        .collect())
}

#[derive(Serialize)]
struct PeerEntries<'a> {
    peers: &'a [Peer],
}

fn upsert_git_remote_tables(
    root: &mut Table,
    desired_root: &Table,
    before: &[GitRemote],
    after: &[GitRemote],
) -> Result<()> {
    if before == after {
        return Ok(());
    }
    let Some(current_tables) = root
        .get_mut("git_remotes")
        .and_then(Item::as_array_of_tables_mut)
    else {
        return upsert_table_field(root, desired_root, "git_remotes");
    };
    let Some(desired_tables) = desired_root
        .get("git_remotes")
        .and_then(Item::as_array_of_tables)
    else {
        return upsert_table_field(root, desired_root, "git_remotes");
    };

    let desired_names: HashSet<&str> = after.iter().map(|remote| remote.name.as_str()).collect();
    current_tables.retain(|table| {
        table_string(table, "name").is_some_and(|name| desired_names.contains(name))
    });

    for table in current_tables.iter_mut() {
        let name = table_string(table, "name")
            .context("a validated peers.toml table lost its Git remote name")?;
        let old_remote = before
            .iter()
            .find(|remote| remote.name == name)
            .context("a validated peers.toml table lost its old Git remote")?;
        let new_remote = after
            .iter()
            .find(|remote| remote.name == name)
            .context("a retained peers.toml table lost its new Git remote")?;
        if old_remote.path != new_remote.path {
            let desired_table = desired_tables
                .iter()
                .find(|candidate| table_string(candidate, "name") == Some(name))
                .context("the prepared peers.toml update lost a Git remote table")?;
            upsert_table_field(table, desired_table, "path")?;
        }
    }

    let present: HashSet<String> = current_tables
        .iter()
        .filter_map(|table| table_string(table, "name"))
        .map(str::to_owned)
        .collect();
    let mut next_position = current_tables
        .iter()
        .filter_map(Table::position)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    for desired_table in desired_tables.iter() {
        let name = table_string(desired_table, "name")
            .context("the prepared peers.toml update has no Git remote name")?;
        if !present.contains(name) {
            let mut desired_table = desired_table.clone();
            assign_table_positions(&mut desired_table, &mut next_position);
            current_tables.push(desired_table);
        }
    }
    Ok(())
}

fn table_endpoint_id(table: &Table, key: &str) -> Option<EndpointId> {
    EndpointId::from_str(table_string(table, key)?).ok()
}

fn table_string<'a>(table: &'a Table, key: &str) -> Option<&'a str> {
    table.get(key)?.as_str()
}

fn upsert_string_array_field(table: &mut Table, desired: &Table, key: &str) -> Result<()> {
    let desired_item = desired
        .get(key)
        .with_context(|| format!("the prepared peers.toml update has no {key} field"))?;
    let Some(current_array) = table.get_mut(key).and_then(Item::as_array_mut) else {
        return upsert_table_field(table, desired, key);
    };
    let Some(desired_array) = desired_item.as_array() else {
        return upsert_table_field(table, desired, key);
    };

    let mut old_values: Vec<Value> = current_array.iter().cloned().collect();
    let desired_values: Vec<Value> = desired_array.iter().cloned().collect();
    let decor = current_array.decor().clone();
    let trailing = current_array.trailing().clone();
    let trailing_comma = current_array.trailing_comma();
    current_array.clear();
    *current_array.decor_mut() = decor;
    current_array.set_trailing(trailing);
    current_array.set_trailing_comma(trailing_comma);

    for desired_value in desired_values {
        let matching = old_values
            .iter()
            .position(|old_value| old_value.as_str() == desired_value.as_str());
        let value = matching
            .map(|index| old_values.remove(index))
            .unwrap_or(desired_value);
        current_array.push_formatted(value);
    }
    Ok(())
}

fn upsert_table_field(table: &mut Table, desired: &Table, key: &str) -> Result<()> {
    let Some(desired_item) = desired.get(key).cloned() else {
        table.remove(key);
        return Ok(());
    };
    let child_position = table.position().unwrap_or(0).saturating_add(1);
    if let Some(current_item) = table.get_mut(key) {
        let current_is_table = matches!(current_item, Item::Table(_) | Item::ArrayOfTables(_));
        let desired_is_table = matches!(desired_item, Item::Table(_) | Item::ArrayOfTables(_));
        replace_item_preserving_decor(current_item, desired_item, child_position);
        if current_is_table != desired_is_table
            && let Some(mut current_key) = table.key_mut(key)
        {
            // A key-value line uses one space before `=`, while a table header
            // uses no space before `]`. Clear the old context's key decor when
            // a field changes between these two shapes.
            current_key.fmt();
        }
    } else {
        let mut desired_item = desired_item;
        let mut next_position = child_position;
        assign_item_positions(&mut desired_item, &mut next_position);
        table.insert(key, desired_item);
    }
    Ok(())
}

fn report_legacy_policy_migration(path: &Path, removed_grants: &[String]) {
    if removed_grants.is_empty() {
        eprintln!(
            "fabric: migrated legacy shell and exec policy in {}; no peer grant was removed",
            path.display()
        );
    } else {
        for removed in removed_grants {
            eprintln!("fabric: migrated {}: removed {removed}", path.display());
        }
    }
}

fn ensure_rollback_mirror_comment(table: &mut Table) {
    let Some(mut key) = table.key_mut("allow_shell") else {
        return;
    };
    let existing = key
        .leaf_decor()
        .prefix()
        .and_then(|prefix| prefix.as_str())
        .unwrap_or_default();
    if existing.contains("GENERATED ROLLBACK MIRRORS") {
        return;
    }
    let mut prefix = existing.to_string();
    if !prefix.is_empty() && !prefix.ends_with('\n') {
        prefix.push('\n');
    }
    prefix.push_str(ROLLBACK_MIRROR_COMMENT);
    key.leaf_decor_mut().set_prefix(prefix);
}

fn replace_item_preserving_decor(current: &mut Item, mut desired: Item, fallback_position: isize) {
    let mut next_position = match &*current {
        Item::Table(table) => table.position().unwrap_or(fallback_position),
        Item::ArrayOfTables(tables) => tables
            .iter()
            .filter_map(Table::position)
            .min()
            .unwrap_or(fallback_position),
        _ => fallback_position,
    };
    assign_item_positions(&mut desired, &mut next_position);
    match (&*current, &mut desired) {
        (Item::Value(old), Item::Value(new)) => *new.decor_mut() = old.decor().clone(),
        (Item::Table(old), Item::Table(new)) => *new.decor_mut() = old.decor().clone(),
        _ => {}
    }
    *current = desired;
}

const TABLE_POSITION_GAP: isize = 1_000_000;

fn spread_table_positions(table: &mut Table) {
    if let Some(position) = table.position() {
        table.set_position(Some(position.saturating_mul(TABLE_POSITION_GAP)));
    }
    for (_, item) in table.iter_mut() {
        match item {
            Item::Table(child) => spread_table_positions(child),
            Item::ArrayOfTables(children) => {
                for child in children.iter_mut() {
                    spread_table_positions(child);
                }
            }
            _ => {}
        }
    }
}

fn assign_item_positions(item: &mut Item, next_position: &mut isize) {
    match item {
        Item::Table(table) => assign_table_positions(table, next_position),
        Item::ArrayOfTables(tables) => {
            for table in tables.iter_mut() {
                assign_table_positions(table, next_position);
            }
        }
        _ => {}
    }
}

fn assign_table_positions(table: &mut Table, next_position: &mut isize) {
    table.set_position(Some(*next_position));
    *next_position = next_position.saturating_add(1);
    for (_, item) in table.iter_mut() {
        assign_item_positions(item, next_position);
    }
}

/// The Git service's rule for a shared remote's name.
pub fn validate_git_remote_name(name: &str) -> Result<()> {
    crate::services::git::validate_remote_name(name)
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let permissions = fs::metadata(path)
        .ok()
        .map(|metadata| metadata.permissions());
    let temp = path.with_extension(format!(
        "toml.fabric-tmp-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let written = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .with_context(|| format!("failed to create {}", temp.display()))?;
        if let Some(permissions) = permissions {
            file.set_permissions(permissions)
                .with_context(|| format!("failed to preserve permissions on {}", temp.display()))?;
        }
        file.write_all(bytes)
            .with_context(|| format!("failed to write {}", temp.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to flush {}", temp.display()))?;
        fs::rename(&temp, path)
            .with_context(|| format!("failed to rename into {}", path.display()))?;
        if let Some(parent) = path.parent()
            && let Ok(directory) = fs::File::open(parent)
        {
            let _ = directory.sync_all();
        }
        Ok(())
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temp);
    }
    written
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedExpose {
    pub protocol: String,
    #[serde(flatten)]
    pub target: PersistedExposeTarget,
}

impl PersistedExpose {
    pub fn socket(protocol: String, socket: PathBuf, peer_header: bool) -> Self {
        Self {
            protocol,
            target: PersistedExposeTarget::Socket {
                socket,
                peer_header,
            },
        }
    }

    pub fn exec(protocol: String, argv: Vec<String>, max_children: usize) -> Self {
        Self {
            protocol,
            target: PersistedExposeTarget::Exec { argv, max_children },
        }
    }

    pub fn tcp(protocol: String, addr: String) -> Self {
        Self {
            protocol,
            target: PersistedExposeTarget::Tcp { addr },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PersistedExposeTarget {
    Socket {
        socket: PathBuf,
        /// Write one line naming the connecting peer to the socket before any of
        /// the peer's own bytes (`{"peer":"<NodeID>","name":"<local name>"}`).
        #[serde(default, skip_serializing_if = "is_false")]
        peer_header: bool,
    },
    Tcp {
        addr: String,
    },
    Exec {
        argv: Vec<String>,
        #[serde(default = "default_exec_max_children")]
        max_children: usize,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedDial {
    /// Stable peer identity; renaming a local alias must not redirect a listener.
    pub peer: String,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp: Option<String>,
    #[serde(flatten)]
    pub options: DialOptions,
}

pub const DEFAULT_DIAL_QUEUE_TIMEOUT_MS: u64 = 10_000;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct DialOptions {
    #[serde(
        default = "default_dial_queue_timeout_ms",
        skip_serializing_if = "is_default_dial_queue_timeout_ms"
    )]
    pub queue_timeout_ms: u64,
}

fn default_dial_queue_timeout_ms() -> u64 {
    DEFAULT_DIAL_QUEUE_TIMEOUT_MS
}
fn is_default_dial_queue_timeout_ms(value: &u64) -> bool {
    *value == DEFAULT_DIAL_QUEUE_TIMEOUT_MS
}

impl Default for DialOptions {
    fn default() -> Self {
        Self {
            queue_timeout_ms: DEFAULT_DIAL_QUEUE_TIMEOUT_MS,
        }
    }
}

impl DialOptions {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    pub fn validate(&self) -> Result<()> {
        Ok(())
    }

    pub fn from_seconds(seconds: f64) -> Result<Self> {
        let duration = std::time::Duration::try_from_secs_f64(seconds)
            .map_err(|_| invalid_argument("queue timeout must be finite and nonnegative".into()))?;
        let queue_timeout_ms = u64::try_from(duration.as_millis())
            .map_err(|_| invalid_argument("queue timeout is too large".into()))?;
        if seconds > 0.0 && queue_timeout_ms == 0 {
            return Err(invalid_argument(
                "positive queue timeout must be at least one millisecond".into(),
            ));
        }
        let options = Self { queue_timeout_ms };
        options.validate()?;
        Ok(options)
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct FabricConfig {
    // Keep these values through unrelated config saves until PeerBook migrates
    // them. PeerBook clears them only after the format 2 write succeeds.
    #[serde(
        default,
        rename = "allow_shell",
        skip_serializing_if = "Option::is_none"
    )]
    legacy_allow_shell: Option<bool>,
    #[serde(
        default,
        rename = "allow_exec",
        skip_serializing_if = "Option::is_none"
    )]
    legacy_allow_exec: Option<bool>,
    /// The memory ceiling the last install asked for, in MiB.
    ///
    /// The rendered plist or unit is not a place to remember an operator's
    /// choice. The next render starts from the caller's values and otherwise
    /// drops an unpersisted ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    memory_max_mb: Option<u64>,
    /// The certificate hash the macOS service's app is signed with. Kept here
    /// for the same reason as the ceiling above: an update re-renders the
    /// service without naming it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    macos_signing_identity: Option<String>,
    #[serde(default)]
    server_sessions: ServerSessionConfig,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    peers: Vec<Peer>,
    #[serde(default)]
    exposes: Vec<PersistedExpose>,
    #[serde(default)]
    dials: Vec<PersistedDial>,
    /// Relays, proxy and extra CA roots. See `crate::network`.
    #[serde(
        default,
        skip_serializing_if = "crate::network::NetworkConfig::is_default"
    )]
    network: crate::network::NetworkConfig,
    /// The HTTP ingress. See `crate::edge`.
    #[serde(default, skip_serializing_if = "crate::edge::EdgeConfig::is_default")]
    edge: crate::edge::EdgeConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerSessionConfig {
    #[serde(default = "default_server_session_max_total")]
    max_total: usize,
    #[serde(default = "default_server_session_max_per_peer")]
    max_per_peer: usize,
    #[serde(default = "default_server_session_detached_ttl_secs")]
    detached_ttl_secs: u64,
}

impl Default for ServerSessionConfig {
    fn default() -> Self {
        Self {
            max_total: DEFAULT_SERVER_SESSION_MAX_TOTAL,
            max_per_peer: DEFAULT_SERVER_SESSION_MAX_PER_PEER,
            detached_ttl_secs: DEFAULT_SERVER_SESSION_DETACHED_TTL_SECS,
        }
    }
}

impl ServerSessionConfig {
    pub fn max_total(&self) -> usize {
        self.max_total
    }

    pub fn max_per_peer(&self) -> usize {
        self.max_per_peer
    }

    pub fn detached_ttl_secs(&self) -> u64 {
        self.detached_ttl_secs
    }
}

impl FabricConfig {
    pub fn load(home: &FabricHome) -> Result<Self> {
        let path = home.config_path();
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let book: Self =
            toml::from_str(&raw).with_context(|| format!("failed to parse {}", path.display()))?;
        book.validate()?;
        Ok(book)
    }

    pub fn save(&self, home: &FabricHome) -> Result<()> {
        home.prepare()?;
        self.validate()?;
        let raw = toml::to_string_pretty(self)?;
        let path = home.config_path();
        if !self.edge.routes.is_empty() {
            // Edge routes carry secrets. Restrict the file before writing, so
            // the atomic write keeps these permissions and there is no window
            // in which the secrets are readable by other users.
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            if path.exists() {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            } else {
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)?;
            }
        }
        write_atomic(&path, raw.as_bytes())?;
        Ok(())
    }

    pub fn allow_shell(&self) -> Option<bool> {
        self.legacy_allow_shell
    }

    pub fn allow_exec(&self) -> Option<bool> {
        self.legacy_allow_exec
    }

    pub fn memory_max_mb(&self) -> Option<u64> {
        self.memory_max_mb
    }

    pub fn server_sessions(&self) -> &ServerSessionConfig {
        &self.server_sessions
    }

    /// `None` clears the ceiling, which is what `--no-memory-max-mb` asks for.
    pub fn set_memory_max_mb(&mut self, memory_max_mb: Option<u64>) {
        self.memory_max_mb = memory_max_mb;
    }

    pub fn macos_signing_identity(&self) -> Option<&str> {
        self.macos_signing_identity.as_deref()
    }

    pub fn set_macos_signing_identity(&mut self, identity: Option<String>) {
        self.macos_signing_identity = identity;
    }

    pub fn edge(&self) -> &crate::edge::EdgeConfig {
        &self.edge
    }

    pub fn edge_mut(&mut self) -> &mut crate::edge::EdgeConfig {
        &mut self.edge
    }

    pub fn network(&self) -> &crate::network::NetworkConfig {
        &self.network
    }

    pub fn network_mut(&mut self) -> &mut crate::network::NetworkConfig {
        &mut self.network
    }

    pub fn dials(&self) -> &[PersistedDial] {
        &self.dials
    }

    pub fn upsert_dial(&mut self, dial: PersistedDial) {
        self.dials.retain(|entry| {
            !(entry.peer == dial.peer && entry.protocol == dial.protocol && entry.tcp == dial.tcp)
        });
        self.dials.push(dial);
        self.dials
            .sort_by(|a, b| (&a.peer, &a.protocol, &a.tcp).cmp(&(&b.peer, &b.protocol, &b.tcp)));
    }

    pub fn remove_dial(&mut self, peer: &str, protocol: &str) {
        self.dials
            .retain(|entry| entry.peer != peer || entry.protocol != protocol);
    }

    pub fn exposes(&self) -> &[PersistedExpose] {
        &self.exposes
    }

    pub fn upsert_expose(&mut self, expose: PersistedExpose) {
        self.exposes
            .retain(|entry| entry.protocol != expose.protocol);
        self.exposes.push(expose);
        self.exposes
            .sort_by(|left, right| left.protocol.cmp(&right.protocol));
    }

    pub fn remove_expose(&mut self, protocol: &str) -> bool {
        let before = self.exposes.len();
        self.exposes.retain(|entry| entry.protocol != protocol);
        self.exposes.len() != before
    }

    fn validate(&self) -> Result<()> {
        self.network.validate()?;
        self.edge.validate()?;
        PeerBook {
            peers: self.peers.clone(),
            ..PeerBook::default()
        }
        .validate()?;

        validate_server_session_config(
            self.server_sessions.max_total,
            self.server_sessions.max_per_peer,
            self.server_sessions.detached_ttl_secs,
        )?;

        let mut dials = HashSet::new();
        for dial in &self.dials {
            dial.options.validate()?;
            dial.peer
                .parse::<EndpointId>()
                .context("invalid persisted dial peer id")?;
            validate_protocol(&dial.protocol)?;
            if let Some(tcp) = &dial.tcp {
                validate_tcp_addr(tcp)?;
            }
            if !dials.insert((&dial.peer, &dial.protocol, &dial.tcp)) {
                bail!("duplicate persisted dial");
            }
        }
        let mut protocols = HashSet::new();
        for expose in &self.exposes {
            validate_protocol(&expose.protocol)?;
            if !protocols.insert(expose.protocol.as_str()) {
                bail!("duplicate expose protocol {:?}", expose.protocol);
            }
            match &expose.target {
                PersistedExposeTarget::Socket { socket, .. } => {
                    if !socket.is_absolute() {
                        bail!("expose {:?} socket path must be absolute", expose.protocol);
                    }
                }
                PersistedExposeTarget::Tcp { addr } => {
                    validate_tcp_addr(addr)?;
                }
                PersistedExposeTarget::Exec { argv, max_children } => {
                    if argv.is_empty() {
                        bail!("expose {:?} exec command cannot be empty", expose.protocol);
                    }
                    if *max_children == 0 {
                        bail!(
                            "expose {:?} max_children must be greater than zero",
                            expose.protocol
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

fn default_exec_max_children() -> usize {
    DEFAULT_EXEC_MAX_CHILDREN
}

fn default_server_session_max_total() -> usize {
    DEFAULT_SERVER_SESSION_MAX_TOTAL
}

fn default_server_session_max_per_peer() -> usize {
    DEFAULT_SERVER_SESSION_MAX_PER_PEER
}

fn default_server_session_detached_ttl_secs() -> u64 {
    DEFAULT_SERVER_SESSION_DETACHED_TTL_SECS
}

pub fn validate_server_session_caps(max_total: usize, max_per_peer: usize) -> Result<()> {
    if max_total == 0 {
        bail!("server_sessions.max_total must be greater than zero");
    }
    if max_per_peer == 0 {
        bail!("server_sessions.max_per_peer must be greater than zero");
    }
    if max_per_peer > max_total {
        bail!("server_sessions.max_per_peer cannot exceed server_sessions.max_total");
    }
    Ok(())
}

pub fn validate_server_session_config(
    max_total: usize,
    max_per_peer: usize,
    detached_ttl_secs: u64,
) -> Result<()> {
    validate_server_session_caps(max_total, max_per_peer)?;
    if detached_ttl_secs == 0 {
        bail!("server_sessions.detached_ttl_secs must be greater than zero");
    }
    Ok(())
}

pub fn validate_tcp_addr(addr: &str) -> Result<()> {
    if addr.trim().is_empty() {
        return Err(invalid_argument("tcp address cannot be empty".into()));
    }
    if addr.bytes().any(|byte| byte == 0 || byte == b'\n') {
        return Err(invalid_argument(
            "tcp address cannot contain NUL or newline bytes".into(),
        ));
    }
    if !addr.contains(':') {
        return Err(invalid_argument("tcp address must be HOST:PORT".into()));
    }
    Ok(())
}

pub fn parse_node_id(node_id: &str) -> Result<EndpointId> {
    EndpointId::from_str(node_id).map_err(|error| {
        FabricError::new(
            ErrorCode::InvalidArgument,
            format!("invalid node id {node_id:?}: {error}"),
        )
        .into()
    })
}

pub fn parse_addr_json(addr: Option<&str>, expected: EndpointId) -> Result<Option<EndpointAddr>> {
    let Some(addr) = addr else {
        return Ok(None);
    };
    let parsed: EndpointAddr = serde_json::from_str(addr).map_err(|error| {
        invalid_argument(format!("address hints must be EndpointAddr JSON: {error}"))
    })?;
    if parsed.id != expected {
        return Err(invalid_argument(format!(
            "address hint id {} does not match node id {}",
            parsed.id, expected
        )));
    }
    Ok(Some(parsed))
}

pub fn validate_protocol(protocol: &str) -> Result<Vec<u8>> {
    if protocol.is_empty() {
        return Err(invalid_argument("protocol cannot be empty".into()));
    }
    if protocol.len() > 255 {
        bail!("protocol ALPN is too long; keep it at 255 bytes or less");
    }
    if protocol.bytes().any(|byte| byte == 0 || byte == b'\n') {
        return Err(invalid_argument(
            "protocol cannot contain NUL or newline bytes".into(),
        ));
    }
    if protocol.starts_with("git/") {
        return Err(invalid_argument(
            "the git/ protocol namespace is reserved for Fabric Git remotes".into(),
        ));
    }
    Ok(protocol.as_bytes().to_vec())
}

/// An argument fabric rejects: `invalid_argument` (docs/errors.md).
fn invalid_argument(message: String) -> anyhow::Error {
    FabricError::new(ErrorCode::InvalidArgument, message).into()
}

#[cfg(test)]
mod tests {
    #[test]
    fn expiry_clock_reanchors_forward_steps_before_wall_rollback() {
        use std::time::{Duration, Instant};
        let origin = Instant::now();
        let clock = super::ExpiryClock::new((1_000, origin));
        assert_eq!(
            clock.observe_at(Duration::from_secs(4_610), origin + Duration::from_secs(10)),
            Duration::from_secs(4_610),
        );
        assert_eq!(
            clock.observe_at(
                Duration::from_secs(1_610),
                origin + Duration::from_secs(610)
            ),
            Duration::from_secs(5_210),
        );
        assert_eq!(
            clock.observe_at(
                Duration::from_secs(1_611),
                origin + Duration::from_secs(611)
            ),
            Duration::from_secs(5_211),
        );
    }

    #[test]
    fn dial_queue_timeout_is_additive_and_rejects_invalid_deadlines() -> anyhow::Result<()> {
        let legacy: super::PersistedDial = toml::from_str("peer = 'example'\nprotocol = 'web'\n")?;
        assert_eq!(legacy.options, super::DialOptions::default());
        let mut configured = legacy;
        configured.options = super::DialOptions::from_seconds(0.15)?;
        assert_eq!(configured.options.queue_timeout_ms, 150);
        let encoded = toml::to_string(&configured)?;
        let decoded: super::PersistedDial = toml::from_str(&encoded)?;
        assert_eq!(decoded, configured);
        assert_eq!(super::DialOptions::from_seconds(0.0)?.queue_timeout_ms, 0);
        for seconds in [-1.0, f64::NAN, f64::INFINITY, 0.0001] {
            let error = super::DialOptions::from_seconds(seconds).unwrap_err();
            assert_eq!(
                fabric_config::error::code_of(&error),
                fabric_config::error::ErrorCode::InvalidArgument
            );
        }
        let request: crate::control::ControlRequest = serde_json::from_str(
            r#"{"type":"dial_tcp","peer":"example","protocol":"web","bind":"127.0.0.1:0"}"#,
        )?;
        assert!(
            !serde_json::to_value(request)?
                .as_object()
                .unwrap()
                .contains_key("options")
        );
        Ok(())
    }

    use super::*;

    #[derive(Debug, Deserialize)]
    struct FrozenV025PeerBook {
        #[serde(default)]
        allow_shell: bool,
        #[serde(default)]
        allow_exec: bool,
        peers: Vec<Peer>,
    }

    /// A distinct, valid identity per call. An `EndpointId` is an ed25519
    /// public key, so it cannot be conjured from an arbitrary byte pattern.
    fn an_id(_seed: u8) -> EndpointId {
        SecretKey::generate().public()
    }

    /// A false legacy machine gate can be the only thing that refuses shell.
    /// Migration must move that refusal into the peer array before the gate goes.
    #[test]
    fn legacy_false_shell_gate_remains_closed_after_migration() {
        let directory = tempfile::tempdir().unwrap();
        let home = FabricHome::new(directory.path());
        home.prepare().unwrap();
        let id = an_id(90);
        fs::write(
            home.peers_path(),
            format!(
                "allow_shell = false\nallow_exec = true\n\n\
                 [[peers]]\nid = \"{id}\"\nallow = [\"shell\", \"exec\"]\n"
            ),
        )
        .unwrap();

        let book = PeerBook::load(&home).unwrap();

        assert!(book.may(&id, "shell").is_err());
        assert_eq!(book.may(&id, "exec"), Ok(()));
        let migrated = fs::read_to_string(home.peers_path()).unwrap();
        assert!(migrated.contains("format = 2"));
        assert!(!book.peers()[0].allow.iter().any(|grant| grant == "shell"));
    }

    /// The automatic update supervisor restores 0.2.5 on verification failure.
    /// Its frozen reader must see the exact policy that existed before migration.
    #[test]
    fn v025_rollback_reader_gets_the_same_effective_policy() {
        for legacy_shell in [None, Some(false), Some(true)] {
            for legacy_exec in [None, Some(false), Some(true)] {
                for peer_grants_shell in [false, true] {
                    for peer_grants_exec in [false, true] {
                        let directory = tempfile::tempdir().unwrap();
                        let home = FabricHome::new(directory.path());
                        home.prepare().unwrap();
                        let id = an_id(91);
                        let mut keys = legacy_shell
                            .map(|value| format!("allow_shell = {value}\n"))
                            .unwrap_or_default();
                        if let Some(value) = legacy_exec {
                            keys.push_str(&format!("allow_exec = {value}\n"));
                        }
                        let mut grants = Vec::new();
                        if peer_grants_shell {
                            grants.push("\"shell\"");
                        }
                        if peer_grants_exec {
                            grants.push("\"exec\"");
                        }
                        let allow = format!("[{}]", grants.join(", "));
                        fs::write(
                            home.peers_path(),
                            format!("{keys}\n[[peers]]\nid = \"{id}\"\nallow = {allow}\n"),
                        )
                        .unwrap();
                        let shell_before = legacy_shell.unwrap_or(false) && peer_grants_shell;
                        let exec_before = legacy_exec.unwrap_or(false) && peer_grants_exec;

                        PeerBook::load(&home).unwrap();
                        let migrated = fs::read_to_string(home.peers_path()).unwrap();
                        assert!(migrated.contains("format = 2"));
                        let rollback: FrozenV025PeerBook = toml::from_str(&migrated).unwrap();
                        let shell_after = rollback.allow_shell
                            && rollback.peers[0].allow.iter().any(|grant| grant == "shell");
                        let exec_after = rollback.allow_exec
                            && rollback.peers[0].allow.iter().any(|grant| grant == "exec");

                        assert_eq!(shell_after, shell_before);
                        assert_eq!(exec_after, exec_before);
                    }
                }
            }
        }
    }

    #[test]
    fn format_two_mirrors_are_ignored_and_overwritten_on_save() {
        let directory = tempfile::tempdir().unwrap();
        let home = FabricHome::new(directory.path());
        home.prepare().unwrap();
        let id = an_id(93);
        fs::write(
            home.peers_path(),
            format!(
                "format = 2\nallow_shell = false\nallow_exec = true\n\n\
                 [[peers]]\nid = \"{id}\"\nallow = [\"shell\"]\n"
            ),
        )
        .unwrap();

        let book = PeerBook::load(&home).unwrap();
        assert_eq!(book.may(&id, "shell"), Ok(()));
        assert!(book.may(&id, "exec").is_err());
        book.save(&home).unwrap();

        let raw = fs::read_to_string(home.peers_path()).unwrap();
        assert!(raw.contains("allow_shell = true"));
        assert!(raw.contains("allow_exec = false"));
        assert!(raw.contains("GENERATED ROLLBACK MIRRORS"));
        assert!(raw.contains("EDITING THEM DOES NOTHING in format 2"));
    }

    #[test]
    fn every_format_two_legacy_key_combination_loads_and_uses_peer_grants() {
        for shell in [None, Some(false), Some(true)] {
            for exec in [None, Some(false), Some(true)] {
                let directory = tempfile::tempdir().unwrap();
                let home = FabricHome::new(directory.path());
                home.prepare().unwrap();
                let id = an_id(94);
                let mut keys = String::new();
                if let Some(value) = shell {
                    keys.push_str(&format!("allow_shell = {value}\n"));
                }
                if let Some(value) = exec {
                    keys.push_str(&format!("allow_exec = {value}\n"));
                }
                fs::write(
                    home.peers_path(),
                    format!(
                        "format = 2\n{keys}\n[[peers]]\nid = \"{id}\"\nallow = [\"shell\", \"exec\"]\n"
                    ),
                )
                .unwrap();

                let book = PeerBook::load(&home).unwrap();

                assert_eq!(book.may(&id, "shell"), Ok(()), "shell={shell:?}");
                assert_eq!(book.may(&id, "exec"), Ok(()), "exec={exec:?}");
            }
        }
    }

    #[test]
    fn legacy_migration_names_each_removed_grant_and_reason() {
        let id = an_id(95);
        let stored: StoredPeerBook = toml::from_str(&format!(
            "allow_shell = false\n\n[[peers]]\nid = \"{id}\"\nname = \"friend\"\nallow = [\"shell\", \"exec\"]\n"
        ))
        .unwrap();

        let (_, migrated, removed) = PeerBook::from_stored(stored).unwrap();

        assert!(migrated);
        assert!(removed.iter().any(|line| {
            line.contains("shell from peer \"friend\"") && line.contains("allow_shell was false")
        }));
        assert!(removed.iter().any(|line| {
            line.contains("exec from peer \"friend\"")
                && line.contains("allow_exec was omitted, which meant false")
        }));
    }

    #[test]
    fn unknown_peer_file_format_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let home = FabricHome::new(directory.path());
        home.prepare().unwrap();
        fs::write(home.peers_path(), "format = 99\npeers = []\n").unwrap();

        let error = PeerBook::load(&home).unwrap_err();

        assert!(format!("{error:#}").contains("unsupported peers.toml format 99"));
    }

    /// Fabric is an allow list. An omitted list grants nothing.
    #[test]
    fn a_peer_without_an_allow_list_may_reach_nothing() {
        let mut book = PeerBook::default();
        let vps = an_id(1);
        book.add(vps, Some("vps".into()), None);
        for service in ["sync", "shell", "anything-exposed-later"] {
            let denied = book
                .may(&vps, service)
                .expect_err("an omitted allow list granted a service");
            assert!(
                denied.to_string().contains("no grants"),
                "the refusal hid the empty allow list: {denied}"
            );
        }
    }

    #[test]
    fn omitted_and_explicit_empty_lists_have_the_same_policy() {
        let id = an_id(1);
        let omitted: PeerBook = toml::from_str(&format!("[[peers]]\nid = \"{id}\"\n"))
            .expect("an omitted allow field must parse");
        let explicit: PeerBook = toml::from_str(&format!("[[peers]]\nid = \"{id}\"\nallow = []\n"))
            .expect("an explicit empty allow field must parse");

        for service in ["sync", "shell", "anything-exposed-later"] {
            assert_eq!(omitted.may(&id, service), explicit.may(&id, service));
            assert!(omitted.may(&id, service).is_err());
        }

        let written = toml::to_string_pretty(&omitted).expect("the peer book must serialize");
        assert!(
            written.contains("allow = []"),
            "saving did not make the empty allow list explicit: {written}"
        );
    }

    #[test]
    fn git_remote_and_peer_grants_round_trip_in_one_file() {
        let id = an_id(2);
        let mut book = PeerBook::default();
        book.add(id, Some("friend".into()), None);
        book.share_git_remote("garden", PathBuf::from("/srv/git/garden.git"))
            .unwrap();
        book.grant_git_remote("garden", "friend", GitAccess::Read)
            .unwrap();

        let raw = toml::to_string_pretty(&book).unwrap();
        let restored: PeerBook = toml::from_str(&raw).unwrap();
        assert_eq!(
            restored.git_remote("garden").unwrap().path,
            PathBuf::from("/srv/git/garden.git")
        );
        assert_eq!(restored.may(&id, "git/garden/read"), Ok(()));
        assert!(restored.may(&id, "git/garden/write").is_err());
    }

    #[test]
    fn ordinary_service_grants_do_not_grant_git_access() {
        let id = an_id(3);
        let mut book = PeerBook::default();
        book.add_with_allow(
            id,
            Some("friend".into()),
            None,
            Some(vec!["shell".into(), "exec".into(), "pty-view".into()]),
        );
        book.share_git_remote("garden", PathBuf::from("/srv/git/garden.git"))
            .unwrap();

        assert!(book.may(&id, "git/garden/read").is_err());
        assert!(book.may(&id, "git/garden/write").is_err());
    }

    #[test]
    fn unsharing_removes_only_that_remotes_grants() {
        let id = an_id(4);
        let mut book = PeerBook::default();
        book.add(id, Some("friend".into()), None);
        for remote in ["garden", "other"] {
            book.share_git_remote(remote, PathBuf::from(format!("/srv/git/{remote}.git")))
                .unwrap();
            book.grant_git_remote(remote, "friend", GitAccess::Read)
                .unwrap();
        }

        book.unshare_git_remote("garden").unwrap();
        assert!(book.git_remote("garden").is_none());
        assert!(book.may(&id, "git/garden/read").is_err());
        assert_eq!(book.may(&id, "git/other/read"), Ok(()));
    }

    #[test]
    fn git_remote_names_and_paths_are_strict() {
        let mut book = PeerBook::default();
        for name in ["", ".", "..", "has/slash", "percent%20name"] {
            assert!(
                book.share_git_remote(name, PathBuf::from("/srv/git/repo.git"))
                    .is_err(),
                "invalid remote name {name:?} was accepted"
            );
        }
        assert!(
            book.share_git_remote("garden", PathBuf::from("relative/repo.git"))
                .is_err()
        );
        book.share_git_remote("garden", PathBuf::from("/srv/git/garden.git"))
            .unwrap();
        assert!(
            book.share_git_remote("garden", PathBuf::from("/srv/git/other.git"))
                .is_err(),
            "a share was silently rebound"
        );
    }

    #[test]
    fn git_permissions_must_name_a_declared_remote_and_exact_operation() {
        let id = an_id(5);
        for permission in ["git/missing/read", "git/garden/admin", "git/garden"] {
            let mut book = PeerBook::default();
            book.share_git_remote("garden", PathBuf::from("/srv/git/garden.git"))
                .unwrap();
            book.add_with_allow(
                id,
                Some("friend".into()),
                None,
                Some(vec![permission.into()]),
            );
            assert!(
                book.validate().is_err(),
                "invalid Git permission {permission:?} passed validation"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn atomic_peer_save_preserves_existing_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let home = FabricHome::new(directory.path());
        let mut book = PeerBook::default();
        book.save(&home).unwrap();
        fs::set_permissions(home.peers_path(), fs::Permissions::from_mode(0o640)).unwrap();

        book.share_git_remote("garden", PathBuf::from("/srv/git/garden.git"))
            .unwrap();
        book.save(&home).unwrap();

        let mode = fs::metadata(home.peers_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o640);
    }

    #[test]
    fn first_peer_save_creates_the_document_header() {
        let directory = tempfile::tempdir().unwrap();
        let home = FabricHome::new(directory.path());
        assert!(!home.peers_path().exists());

        PeerBook::default().save(&home).unwrap();

        let raw = fs::read_to_string(home.peers_path()).unwrap();
        assert!(raw.starts_with("# fabric peers."));
        PeerBook::load(&home).unwrap();
    }

    #[test]
    fn peer_add_and_remove_preserve_human_formatting() {
        let directory = tempfile::tempdir().unwrap();
        let home = FabricHome::new(directory.path());
        home.prepare().unwrap();
        let kept = an_id(20);
        let removed = an_id(21);
        let added = an_id(22);
        let kept_block = format!(
            "# This comment belongs to the peer.\n\
             [[peers]]\n\
             id   = '{kept}' # Keep this identity note.\n\
             name = 'kept'\n\
             allow = [ 'shell' ] # Keep this grant note.\n"
        );
        let original = format!(
            "# My peer file. Keep this header.\n\
             allow_shell   = true # Keep this setting note.\n\
             allow_exec = false\n\
             future_setting = 'keep me' # Keep unknown data too.\n\
             \n\
             {kept_block}\n\
             # This peer will be removed.\n\
             [[peers]]\n\
             id = '{removed}'\n\
             name = 'removed'\n\
             allow = []\n"
        );
        fs::write(home.peers_path(), original).unwrap();

        let mut book = PeerBook::load(&home).unwrap();
        book.add(added, Some("added".into()), None);
        book.save(&home).unwrap();

        let after_add = fs::read_to_string(home.peers_path()).unwrap();
        assert!(after_add.contains("# My peer file. Keep this header."));
        assert!(after_add.contains(&kept_block));
        assert!(after_add.contains("future_setting = 'keep me' # Keep unknown data too."));
        assert!(!after_add.contains("# fabric peers."));

        let mut book = PeerBook::load(&home).unwrap();
        book.add_with_allow(kept, Some("kept".into()), None, Some(vec!["shell".into()]));
        book.save(&home).unwrap();
        let after_policy = fs::read_to_string(home.peers_path()).unwrap();
        assert!(after_policy.contains("allow_shell   = true # Keep this setting note."));

        let mut book = PeerBook::load(&home).unwrap();
        assert!(book.remove("removed"));
        book.save(&home).unwrap();

        let after_remove = fs::read_to_string(home.peers_path()).unwrap();
        assert!(after_remove.contains("# My peer file. Keep this header."));
        assert!(after_remove.contains(&kept_block));
        assert!(after_remove.contains("future_setting = 'keep me' # Keep unknown data too."));
        assert!(!after_remove.contains("# fabric peers."));
        assert!(!after_remove.contains(&removed.to_string()));
    }

    #[test]
    fn adding_addressed_peers_keeps_a_valid_peer_file() {
        let directory = tempfile::tempdir().unwrap();
        let home = FabricHome::new(directory.path());
        let first = an_id(23);
        let second = an_id(24);
        let third = an_id(25);

        let mut book = PeerBook::load(&home).unwrap();
        book.add(
            first,
            Some("z-first".into()),
            Some(EndpointAddr::new(first).with_ip_addr("127.0.0.1:11204".parse().unwrap())),
        );
        book.save(&home).unwrap();
        let mut book = PeerBook::load(&home).unwrap();
        book.add(
            second,
            Some("a-second".into()),
            Some(EndpointAddr::new(second).with_ip_addr("127.0.0.1:11205".parse().unwrap())),
        );
        book.save(&home).unwrap();

        let raw = fs::read_to_string(home.peers_path()).unwrap();
        toml::from_str::<PeerBook>(&raw)
            .unwrap_or_else(|error| panic!("the updated peer file is invalid: {error}\n{raw}"));

        let mut book = PeerBook::load(&home).unwrap();
        book.add(
            first,
            Some("z-first".into()),
            Some(EndpointAddr::new(first).with_ip_addr("127.0.0.1:11206".parse().unwrap())),
        );
        book.save(&home).unwrap();
        PeerBook::load(&home).unwrap();

        let mut book = PeerBook::load(&home).unwrap();
        book.add(third, Some("third".into()), None);
        book.save(&home).unwrap();
        let mut book = PeerBook::load(&home).unwrap();
        book.add(
            third,
            Some("third".into()),
            Some(EndpointAddr::new(third).with_ip_addr("127.0.0.1:11207".parse().unwrap())),
        );
        book.save(&home).unwrap();
        PeerBook::load(&home).unwrap();

        let mut book = PeerBook::load(&home).unwrap();
        assert!(book.remove("z-first"));
        book.save(&home).unwrap();
        PeerBook::load(&home).unwrap();
    }

    #[test]
    fn generic_exposures_cannot_take_the_git_namespace() {
        let error = validate_protocol("git/garden/read")
            .unwrap_err()
            .to_string();
        assert!(error.contains("reserved"), "wrong refusal: {error}");
    }

    /// A peer WITH a list is deny by default, including for services this
    /// machine exposes later. That is the case worth having: trusting somebody
    /// today must not hand them whatever you publish next month.
    #[test]
    fn a_peer_with_an_allow_list_is_denied_everything_else() {
        let mut book = PeerBook::default();
        let johannes = an_id(2);
        book.add_with_allow(
            johannes,
            Some("johannes".into()),
            None,
            Some(vec!["web".into()]),
        );
        assert_eq!(book.may(&johannes, "web"), Ok(()));
        assert_eq!(
            book.may(&johannes, "shell"),
            Err(Denied::NotPermitted {
                service: "shell".into()
            })
        );
        assert_eq!(
            book.may(&johannes, "exposed-tomorrow"),
            Err(Denied::NotPermitted {
                service: "exposed-tomorrow".into()
            })
        );
    }

    /// Not trusted and not permitted are DIFFERENT answers with different
    /// sentences. Somebody who cannot tell them apart cannot fix either.
    #[test]
    fn an_unknown_peer_is_not_trusted_rather_than_not_permitted() {
        let book = PeerBook::default();
        assert_eq!(book.may(&an_id(3), "web"), Err(Denied::NotTrusted));
        assert_eq!(
            Denied::NotTrusted.to_string(),
            "peer is not trusted by this node"
        );
        assert_eq!(
            Denied::NotPermitted {
                service: "web".into()
            }
            .to_string(),
            "peer not permitted for service \"web\""
        );
    }

    /// On the wire each refusal carries its code ahead of the same sentence.
    #[test]
    fn a_refusal_names_its_code_ahead_of_its_sentence() {
        assert_eq!(
            Denied::NotTrusted.reason(),
            "fabric:peer_not_in_allow_list peer is not trusted by this node"
        );
        for denied in [
            Denied::NotPermitted {
                service: "web".into(),
            },
            Denied::NoGrants {
                service: "web".into(),
            },
        ] {
            assert_eq!(denied.code(), ErrorCode::PeerNotPermittedForService);
            assert_eq!(
                denied.reason(),
                format!("fabric:peer_not_permitted_for_service {denied}")
            );
        }
    }

    /// Re-adding a peer to update its address must not silently widen what it
    /// may reach. This is the shape of accident that grants access nobody meant
    /// to grant.
    #[test]
    fn re_adding_a_peer_keeps_its_permissions() {
        let mut book = PeerBook::default();
        let desktop = an_id(4);
        book.add_with_allow(
            desktop,
            Some("desktop".into()),
            None,
            Some(vec!["web".into()]),
        );
        book.peers[0].roaming = true;
        book.add(desktop, Some("desktop".into()), None);
        assert_eq!(
            book.may(&desktop, "shell"),
            Err(Denied::NotPermitted {
                service: "shell".into()
            }),
            "re-adding a peer widened its permissions"
        );
        assert!(
            book.peers()[0].roaming,
            "re-adding a peer erased its roaming setting"
        );
    }

    /// Policy keys on the id. Renaming a peer changes nothing about what it may
    /// reach, and the label is free to move.
    #[test]
    fn renaming_a_peer_does_not_change_what_it_may_reach() {
        let mut book = PeerBook::default();
        let peer = an_id(5);
        book.add_with_allow(peer, Some("old".into()), None, Some(vec!["web".into()]));
        book.add_with_allow(peer, Some("new".into()), None, Some(vec!["web".into()]));
        assert_eq!(book.may(&peer, "web"), Ok(()));
        assert_eq!(
            book.may(&peer, "shell"),
            Err(Denied::NotPermitted {
                service: "shell".into()
            })
        );
    }

    /// The refusing side's sentence and the dialling side's matcher have to
    /// agree, or a refusal reads as a network fault and a person waits forever
    /// for weather that is actually a chore.
    #[test]
    fn a_sync_selector_names_a_trusted_peer_by_name_or_full_id() {
        use fabric_config::sync::config::KnownPeers;
        let mut peers = PeerBook::default();
        let id = SecretKey::generate().public();
        peers.add(id, Some("desk".into()), None);
        assert!(peers.knows("desk"));
        assert!(peers.knows(&id.to_string()));
        assert!(!peers.knows("laptop"));
        assert!(
            !peers.knows(&id.to_string()[..8]),
            "a short id is not a selector"
        );
        assert!(!PeerBook::default().knows("desk"));
    }

    #[test]
    fn a_refusal_is_recognisable_from_the_other_side() {
        let denied = Denied::NotPermitted {
            service: "web".into(),
        };
        assert!(
            Denied::is_refusal(&denied.to_string()),
            "the sentence this node sends is not recognised by the matcher that \
             reads it"
        );
        // As it actually arrives, wrapped by the transport.
        assert!(Denied::is_refusal(
            "connection lost: closed by peer: peer not permitted for service \"web\" (code 403)"
        ));
        let no_grants = Denied::NoGrants {
            service: "web".into(),
        };
        assert!(
            Denied::is_refusal(&no_grants.to_string()),
            "the empty-grant sentence looks like a network fault: {no_grants}"
        );
        // Not everything is a refusal. A peer that is simply away must NOT be
        // reported as one, or a person goes looking for a permission problem
        // that does not exist.
        assert!(!Denied::is_refusal("connection timed out"));
        assert!(!Denied::is_refusal("no addresses for peer"));
        assert!(!Denied::is_refusal(&Denied::NotTrusted.to_string()));
    }

    #[test]
    fn peer_config_rejects_duplicate_node_ids() {
        let id = SecretKey::generate().public();
        let book: PeerBook = toml::from_str(&format!(
            "[[peers]]\nid = \"{id}\"\nname = \"first\"\n\n\
             [[peers]]\nid = \"{id}\"\nname = \"second\"\n"
        ))
        .unwrap();

        let error = book.validate().unwrap_err();

        assert!(
            format!("{error:#}").contains("duplicate peer id"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn peer_config_accepts_documented_address_hint_shape() {
        let id = SecretKey::generate().public();
        let book: PeerBook = toml::from_str(&format!(
            "[[peers]]\nid = \"{id}\"\nname = \"workstation\"\n\n\
             [peers.addr]\nid = \"{id}\"\n\n\
             [[peers.addr.addrs]]\nRelay = \"https://relay.example.com/\"\n\n\
             [[peers.addr.addrs]]\nIp = \"203.0.113.10:11204\"\n"
        ))
        .unwrap();

        book.validate().unwrap();
        assert_eq!(book.peers().len(), 1);
        assert_eq!(book.peers()[0].addr.as_ref().unwrap().id, id);
    }

    #[test]
    fn rollback_mirrors_are_derived_from_peer_grants() {
        let mut book = PeerBook::default();
        let id = an_id(92);
        book.add_with_allow(
            id,
            Some("friend".into()),
            None,
            Some(vec!["shell".into(), "exec".into()]),
        );
        let raw = toml::to_string_pretty(&book).unwrap();
        assert!(raw.contains("allow_shell = true"));
        assert!(raw.contains("allow_exec = true"));

        let rollback: FrozenV025PeerBook = toml::from_str(&raw).unwrap();
        assert!(rollback.allow_shell);
        assert!(rollback.allow_exec);

        book.add_with_allow(id, Some("friend".into()), None, Some(Vec::new()));
        let raw = toml::to_string_pretty(&book).unwrap();
        assert!(raw.contains("allow_shell = false"));
        assert!(raw.contains("allow_exec = false"));
    }

    #[test]
    fn roaming_peer_setting_survives_a_peer_file_round_trip() {
        let id = SecretKey::generate().public();
        let book: PeerBook = toml::from_str(&format!(
            "[[peers]]\nid = \"{id}\"\nname = \"laptop\"\nroaming = true\n"
        ))
        .unwrap();

        let raw = toml::to_string_pretty(&book).unwrap();

        assert!(
            raw.contains("roaming = true"),
            "saving peers.toml dropped the roaming contract: {raw}"
        );
    }

    #[test]
    fn server_session_config_uses_defaults_when_missing() {
        let config: FabricConfig = toml::from_str("").unwrap();

        config.validate().unwrap();

        assert_eq!(
            config.server_sessions().max_total(),
            DEFAULT_SERVER_SESSION_MAX_TOTAL
        );
        assert_eq!(
            config.server_sessions().max_per_peer(),
            DEFAULT_SERVER_SESSION_MAX_PER_PEER
        );
        assert_eq!(
            config.server_sessions().detached_ttl_secs(),
            DEFAULT_SERVER_SESSION_DETACHED_TTL_SECS
        );
    }

    /// The retention window is a product decision, so pin the number itself.
    ///
    /// A default that drifts silently is worse than one that is wrong on purpose:
    /// this is what a user's held shell survives, and it was chosen against
    /// measured cost. Changing it should require changing this assertion and
    /// saying why.
    #[test]
    fn detached_retention_default_is_fifteen_minutes() {
        assert_eq!(
            DEFAULT_SERVER_SESSION_DETACHED_TTL_SECS, 900,
            "detached-shell retention is a decided product value, not an incidental one"
        );
        assert_eq!(
            ServerSessionConfig::default().detached_ttl_secs(),
            DEFAULT_SERVER_SESSION_DETACHED_TTL_SECS,
            "the default config must carry the decided value"
        );
    }

    #[test]
    fn unrelated_config_save_keeps_legacy_policy_until_peer_migration() {
        let mut config: FabricConfig =
            toml::from_str("allow_shell = true\nallow_exec = false\n").unwrap();
        config.set_memory_max_mb(Some(512));

        let raw = toml::to_string_pretty(&config).unwrap();

        assert!(raw.contains("allow_shell = true"));
        assert!(raw.contains("allow_exec = false"));
        assert!(raw.contains("memory_max_mb = 512"));
    }

    #[test]
    fn server_session_config_accepts_custom_caps() {
        let config: FabricConfig = toml::from_str(
            r#"
            [server_sessions]
            max_total = 10
            max_per_peer = 3
            detached_ttl_secs = 30
            "#,
        )
        .unwrap();

        config.validate().unwrap();

        assert_eq!(config.server_sessions().max_total(), 10);
        assert_eq!(config.server_sessions().max_per_peer(), 3);
        assert_eq!(config.server_sessions().detached_ttl_secs(), 30);
    }

    #[test]
    fn server_session_config_rejects_invalid_caps() {
        let config: FabricConfig = toml::from_str(
            r#"
            [server_sessions]
            max_total = 2
            max_per_peer = 3
            "#,
        )
        .unwrap();

        let error = config.validate().unwrap_err();

        assert!(
            format!("{error:#}").contains("max_per_peer cannot exceed"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn server_session_config_rejects_zero_detached_ttl() {
        let config: FabricConfig = toml::from_str(
            r#"
            [server_sessions]
            detached_ttl_secs = 0
            "#,
        )
        .unwrap();

        let error = config.validate().unwrap_err();

        assert!(
            format!("{error:#}").contains("detached_ttl_secs must be greater than zero"),
            "unexpected error: {error:#}"
        );
    }

    const DIAL_ONLY_SERVICES: [&str; 8] = [
        "shell",
        "exec",
        "sync",
        "echo",
        "send-file",
        "web",
        "git/repo/read",
        "git/repo/write",
    ];

    fn book_with(peer: Peer) -> PeerBook {
        let mut book = PeerBook::default();
        book.peers.push(peer);
        book
    }

    fn peer_with(id: EndpointId, dial_only: bool, allow: Vec<String>) -> Peer {
        Peer {
            id,
            name: Some("host".into()),
            addr: None,
            roaming: false,
            dial_only,
            inbound_only: false,
            allow,
        }
    }

    proptest::proptest! {
        /// Whatever a dial-only peer's allow list says, for every service it
        /// is denied. The same list does grant a peer that is not dial-only,
        /// so the property is about the flag and not about an empty list.
        #[test]
        fn a_dial_only_peer_is_denied_every_service_whatever_allow_says(
            mask in proptest::collection::vec(proptest::bool::ANY, DIAL_ONLY_SERVICES.len()),
        ) {
            let allow: Vec<String> = DIAL_ONLY_SERVICES
                .iter()
                .zip(&mask)
                .filter(|(_, listed)| **listed)
                .map(|(service, _)| service.to_string())
                .collect();
            let id = an_id(0);
            let dial_only = book_with(peer_with(id, true, allow.clone()));
            let ordinary = book_with(peer_with(id, false, allow));
            for (service, listed) in DIAL_ONLY_SERVICES.iter().zip(&mask) {
                proptest::prop_assert!(dial_only.may(&id, service).is_err(), "{service} was granted");
                proptest::prop_assert_eq!(ordinary.may(&id, service).is_ok(), *listed);
            }
            proptest::prop_assert!(!dial_only.accepts_inbound(&id));
            proptest::prop_assert!(!dial_only.trusted_ids().contains(&id));
            proptest::prop_assert!(ordinary.accepts_inbound(&id));
            proptest::prop_assert!(ordinary.trusted_ids().contains(&id));
        }
    }

    #[test]
    fn a_refusal_of_a_dial_only_peer_carries_the_wire_phrase() {
        let id = an_id(0);
        let book = book_with(peer_with(id, true, vec!["exec".into()]));
        let denied = book.may(&id, "exec").unwrap_err();
        assert!(
            fabric_service_api::is_refusal(&denied.to_string()),
            "the dialling side would take this for a network fault: {denied}"
        );
    }

    #[test]
    fn re_adding_a_dial_only_peer_keeps_it_dial_only_and_ungranted() {
        let id = an_id(0);
        let mut book = PeerBook::default();
        book.add_with_allow(id, Some("ci".into()), None, Some(vec!["exec".into()]));
        book.add_dial_only(id, Some("ci".into()), None);
        assert!(book.is_dial_only(&id));
        assert!(
            book.peers()[0].allow.is_empty(),
            "adding it dial-only kept a grant"
        );

        // `fabric add` with or without --allow, as `fabric join` does it.
        book.add_with_allow(id, Some("ci".into()), None, Some(vec!["shell".into()]));
        book.add_with_allow(id, Some("ci".into()), None, None);
        assert!(book.is_dial_only(&id), "a re-add lifted dial-only");
        assert!(
            book.peers()[0].allow.is_empty(),
            "a re-add granted a dial-only peer"
        );

        let grants = vec!["exec".to_string()];
        assert!(
            book.refuse_grants_for_dial_only(&id.to_string(), &grants)
                .is_err()
        );
        assert!(book.refuse_grants_for_dial_only("ci", &grants).is_err());
        assert!(book.refuse_grants_for_dial_only("ci", &[]).is_ok());
        assert!(
            book.refuse_grants_for_dial_only("someone-else", &grants)
                .is_ok()
        );
    }

    #[test]
    fn a_dial_only_peer_cannot_be_granted_git_access() {
        let id = an_id(0);
        let mut book = PeerBook::default();
        book.add_dial_only(id, Some("ci".into()), None);
        book.git_remotes.push(GitRemote {
            name: "repo".into(),
            path: PathBuf::from("/srv/repo.git"),
        });
        let error = book
            .grant_git_remote("repo", "ci", GitAccess::Read)
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("dial-only"),
            "unexpected: {error:#}"
        );
        assert!(book.peers()[0].allow.is_empty());
    }

    #[test]
    fn saving_a_dial_only_peer_always_writes_an_empty_allow_list() {
        let dir = tempfile::tempdir().unwrap();
        let home = FabricHome::new(dir.path());
        let id = an_id(0);
        let other = an_id(1);
        // The worst a hand edit can write: dial-only, and every grant besides.
        fs::write(
            home.peers_path(),
            format!(
                "format = 2\n\n\
                 [[peers]]\nid = \"{id}\"\nname = \"ci\"\ndial_only = true\n\
                 allow = [\"shell\", \"exec\", \"sync\"]\n\n\
                 [[peers]]\nid = \"{other}\"\nname = \"dev\"\nallow = [\"exec\"]\n"
            ),
        )
        .unwrap();

        let mut book = PeerBook::load(&home).unwrap();
        assert!(book.is_dial_only(&id));
        assert!(
            book.ignored_grants(&id),
            "the contradiction was not noticed"
        );
        assert!(
            book.may(&id, "exec").is_err(),
            "a hand-written grant was honoured"
        );
        assert!(!book.trusted_ids().contains(&id));
        assert!(
            book.may(&other, "exec").is_ok(),
            "an unrelated peer lost its grant"
        );

        // Any save, for any reason, repairs the file.
        book.add_with_allow(other, Some("dev".into()), None, None);
        book.save(&home).unwrap();
        let saved = PeerBook::load(&home).unwrap();
        let ci = saved.peers().iter().find(|peer| peer.id == id).unwrap();
        assert!(ci.dial_only, "saving dropped dial-only");
        assert!(
            ci.allow.is_empty(),
            "saving kept grants for a dial-only peer"
        );
        assert!(!saved.ignored_grants(&id));
        let raw = fs::read_to_string(home.peers_path()).unwrap();
        assert!(
            raw.contains("dial_only = true"),
            "the file lost the flag: {raw}"
        );
        assert!(saved.may(&other, "exec").is_ok());
    }

    #[test]
    fn an_inbound_only_peer_keeps_its_grants_and_is_never_resolved_for_dialling() {
        let id = an_id(0);
        let mut book = PeerBook::default();
        book.add_inbound_only(id, Some("phone".into()), None, Some(vec!["echo".into()]));

        assert!(book.is_inbound_only(&id));
        assert!(book.may(&id, "echo").is_ok(), "its grant was lost");
        assert!(book.accepts_inbound(&id), "it is not let in");
        assert_eq!(book.dialable_peers().count(), 0);
        for peer in [id.to_string(), "phone".to_string()] {
            let error = book.resolve(&peer).unwrap_err();
            assert!(
                format!("{error:#}").contains("inbound-only"),
                "{peer}: {error:#}"
            );
        }
    }

    #[test]
    fn re_adding_an_inbound_only_peer_keeps_it_inbound_only() {
        let id = an_id(0);
        let mut book = PeerBook::default();
        book.add_inbound_only(id, Some("phone".into()), None, Some(vec!["echo".into()]));
        book.add(id, Some("phone".into()), None);
        book.add_with_allow(id, Some("phone".into()), None, Some(vec!["web".into()]));

        assert!(book.is_inbound_only(&id), "a re-add lifted inbound-only");
        assert!(book.may(&id, "web").is_ok());
    }

    #[test]
    fn inbound_only_and_dial_only_refuse_each_other() {
        let phone = an_id(0);
        let ci = an_id(1);
        let mut book = PeerBook::default();
        book.add_inbound_only(phone, Some("phone".into()), None, None);
        book.add_dial_only(ci, Some("ci".into()), None);

        for name in [phone.to_string(), "phone".to_string()] {
            let error = book.refuse_opposite_direction(&name, false).unwrap_err();
            assert!(format!("{error:#}").contains("inbound-only"), "{error:#}");
            assert!(book.refuse_opposite_direction(&name, true).is_ok());
        }
        for name in [ci.to_string(), "ci".to_string()] {
            let error = book.refuse_opposite_direction(&name, true).unwrap_err();
            assert!(format!("{error:#}").contains("dial-only"), "{error:#}");
            assert!(book.refuse_opposite_direction(&name, false).is_ok());
        }
        // A peer nobody has heard of takes either flag.
        assert!(book.refuse_opposite_direction("new", true).is_ok());
        assert!(book.refuse_opposite_direction("new", false).is_ok());
    }

    #[test]
    fn an_inbound_only_peer_survives_a_save_and_a_load() {
        let dir = tempfile::tempdir().unwrap();
        let home = FabricHome::new(dir.path());
        let phone = an_id(0);
        let other = an_id(1);
        let mut book = PeerBook::default();
        book.add_inbound_only(phone, Some("phone".into()), None, Some(vec!["echo".into()]));
        book.add(other, Some("dev".into()), None);
        book.save(&home).unwrap();

        let saved = PeerBook::load(&home).unwrap();
        assert!(saved.is_inbound_only(&phone));
        assert!(!saved.is_inbound_only(&other));
        assert!(saved.may(&phone, "echo").is_ok());
        let raw = fs::read_to_string(home.peers_path()).unwrap();
        assert_eq!(raw.matches("inbound_only = true").count(), 1, "{raw}");

        // A hand edit that adds the flag to a saved file is honoured.
        let edited = raw.replace("name = \"dev\"", "name = \"dev\"\ninbound_only = true");
        fs::write(home.peers_path(), edited).unwrap();
        assert!(PeerBook::load(&home).unwrap().is_inbound_only(&other));
    }
}
