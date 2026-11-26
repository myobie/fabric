use std::{
    collections::HashSet,
    fs,
    io::Write,
    path::{Path, PathBuf},
    str::FromStr,
};

use crate::error::{ErrorCode, FabricError};
use anyhow::{Context, Result, bail};
use iroh::{EndpointAddr, EndpointId, SecretKey};
use serde::{Deserialize, Serialize};

use crate::trust::{Decision, MemberStore, Members, Subject, TrustRule, TrustRules};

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

pub use crate::home::FabricHome;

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

/// A node rule, as the rest of fabric asks about peers. See `TrustRule` for
/// what each field means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub id: EndpointId,
    pub name: Option<String>,
    pub addr: Option<EndpointAddr>,
    pub roaming: bool,
    pub dial_only: bool,
    pub inbound_only: bool,
    /// The services the node rule allows, by the name a person types. A
    /// service is a NAME, not a port.
    pub allow: Vec<String>,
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
    pub const WIRE_MARKER: &'static str = "not permitted for service";

    /// Did this error come from a peer refusing us, rather than from the
    /// network?
    pub fn is_refusal(error: &str) -> bool {
        error.contains(Self::WIRE_MARKER)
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

#[derive(Debug, Clone, Default)]
pub struct PeerBook {
    /// The `[[trust]]` rules: the whole of `peers.toml`. See docs/trust.md.
    trust: TrustRules,
    /// The node rules as peers, derived from `trust` whenever it changes.
    peers: Vec<Peer>,
    /// Nodes admitted by proving an admission key. Runtime state, loaded from
    /// the member store, never written to this file.
    members: std::sync::Arc<Members>,
}

/// `peers.toml`: nothing but `[[trust]]` rules.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredPeerBook {
    #[serde(default)]
    trust: Vec<TrustRule>,
}

#[derive(Serialize)]
struct StoredPeerBookRef<'a> {
    #[serde(skip_serializing_if = "slice_is_empty")]
    trust: &'a [TrustRule],
}

fn slice_is_empty<T>(values: &&[T]) -> bool {
    values.is_empty()
}

impl Serialize for PeerBook {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        StoredPeerBookRef {
            trust: self.trust.rules(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PeerBook {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let stored = StoredPeerBook::deserialize(deserializer)?;
        let trust = TrustRules::new(stored.trust).map_err(serde::de::Error::custom)?;
        Ok(Self::from_rules(trust))
    }
}

impl PeerBook {
    fn from_rules(trust: TrustRules) -> Self {
        let mut book = Self {
            trust,
            peers: Vec::new(),
            members: Default::default(),
        };
        book.derive_peers();
        book
    }

    /// Rebuild the peer view from the node rules.
    fn derive_peers(&mut self) {
        let mut peers: Vec<Peer> = self
            .trust
            .rules()
            .iter()
            .filter_map(|rule| match rule.who {
                Subject::Node(id) => Some(Peer {
                    id,
                    name: rule.name.clone(),
                    addr: rule.addr.clone(),
                    roaming: rule.roaming,
                    dial_only: rule.dial_only,
                    inbound_only: rule.inbound_only,
                    allow: rule.allow.clone(),
                }),
                Subject::Key(_) => None,
            })
            .collect();
        peers.sort_by_key(|peer| (peer.name.clone().unwrap_or_default(), peer.id.to_string()));
        self.peers = peers;
    }

    pub fn load(home: &FabricHome) -> Result<Self> {
        let mut book = Self::read(home)?;
        book.members = std::sync::Arc::new(Self::member_store(home).load()?);
        Ok(book)
    }

    /// Where this machine keeps the members it admitted by admission key.
    pub fn member_store(home: &FabricHome) -> MemberStore {
        MemberStore::new(home.trust_members_path())
    }

    fn read(home: &FabricHome) -> Result<Self> {
        let path = home.peers_path();
        let raw = match fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => {
                return Err(error).with_context(|| format!("failed to read {}", path.display()));
            }
        };
        toml::from_str(&raw).with_context(|| format!("failed to load {}", path.display()))
    }

    pub fn save(&self, home: &FabricHome) -> Result<()> {
        // A dial-only node is always written with an empty allow list.
        if self
            .trust
            .rules()
            .iter()
            .any(|rule| rule.dial_only && !rule.allow.is_empty())
        {
            let rules = self
                .trust
                .rules()
                .iter()
                .cloned()
                .map(|mut rule| {
                    if rule.dial_only {
                        rule.allow.clear();
                    }
                    rule
                })
                .collect();
            return Self::from_rules(TrustRules::new(rules)?).save(home);
        }
        home.prepare()?;
        let path = home.peers_path();
        // Keep the comment block a person wrote above the rules. Comments
        // inside a `[[trust]]` table do not survive a command's edit.
        let header = match fs::read_to_string(&path) {
            Ok(existing)
                if toml::from_str::<StoredPeerBook>(&existing)
                    .is_ok_and(|stored| stored.trust.as_slice() == self.trust.rules()) =>
            {
                // Nothing changed: leave a hand-written file exactly as it is.
                return Ok(());
            }
            Ok(existing) => existing
                .lines()
                .take_while(|line| {
                    let line = line.trim_start();
                    line.is_empty() || line.starts_with('#')
                })
                .map(|line| format!("{line}\n"))
                .collect::<String>(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Self::PEER_FILE_HEADER.to_string()
            }
            Err(error) => {
                return Err(error).with_context(|| format!("failed to read {}", path.display()));
            }
        };
        let mut raw = header;
        if !raw.is_empty() && !raw.ends_with("\n\n") {
            raw.push('\n');
        }
        raw.push_str(&toml::to_string_pretty(self)?);
        write_atomic(&path, raw.as_bytes())
    }

    /// The header written above a new `peers.toml`.
    ///
    /// The rule about `name` lives in the FILE, not only in the documentation.
    /// A rule someone has to go and read is a rule that gets designed around by
    /// somebody who did read it.
    const PEER_FILE_HEADER: &'static str = "\
# fabric trust rules: who may connect to this machine and what they may use.
# Written by `fabric trust` and `fabric add`/`fabric remove`; safe to edit,
# then run `fabric reload-peers`. See docs/trust.md.
#
# who    \"node:<id>\" for one machine, or \"key:<id>\" for every holder of an
#        admission key. PERMISSIONS KEY ON THIS AND ONLY THIS.
# name   a label. On a node rule it is also the name commands accept for that
#        peer. Nothing about permissions follows a rename.
# allow  what the subject may use: echo (fabric's ping), dial:NAME (a service
#        exposed with fabric expose), plugin:NAME (a whole plugin instance) or
#        plugin:NAME/PART (one part of it). Anything unlisted is refused,
#        including a service you expose later.
# deny   the same forms, never usable; \"*\" means everything. Wins over any
#        grant.
#
# Node rules only:
# addr          where to dial the node instead of asking discovery.
# roaming       the node is expected to disconnect and return.
# dial_only     this machine may dial the node; it may never connect here or
#               use anything here, whatever allow says.
# inbound_only  the node only connects here; this machine never dials it.
#
# Key rules only: expires, ephemeral_after, max_members (see docs/trust.md).

";

    pub fn peers(&self) -> &[Peer] {
        &self.peers
    }

    pub fn grants_service(&self, service: &str) -> bool {
        self.peers()
            .iter()
            .any(|peer| peer.allow.iter().any(|grant| grant == service))
    }

    /// May `id` reach `service`? The ONLY place this question is answered.
    ///
    /// Trusted and permitted are two different answers. A node no rule applies
    /// to is `NotTrusted`; one a rule applies to without this grant is
    /// `NotPermitted`, or `NoGrants` when nothing grants it anything at all.
    pub fn may(&self, id: &EndpointId, service: &str) -> Result<(), Denied> {
        let refused = || Denied::NotPermitted {
            service: service.to_string(),
        };
        if self.is_dial_only(id) {
            return Err(refused());
        }
        match self.trust_decision(id, service) {
            Decision::Permitted => Ok(()),
            Decision::Denied { .. } => Err(refused()),
            Decision::NotTrusted => Err(Denied::NotTrusted),
            Decision::NotPermitted => {
                let granted_nothing = self
                    .trust
                    .grants(id, self.members.key_of(id), time::OffsetDateTime::now_utc())
                    .is_empty()
                    && self
                        .trust
                        .rule_for(&Subject::Node(*id))
                        .is_some_and(|rule| rule.allow.is_empty() && rule.deny.is_empty());
                if granted_nothing {
                    Err(Denied::NoGrants {
                        service: service.to_string(),
                    })
                } else {
                    Err(refused())
                }
            }
        }
    }

    /// The nodes let in as inbound connections right now: node rules (but not
    /// dial-only ones) and members admitted by a live key.
    pub fn trusted_ids(&self) -> HashSet<EndpointId> {
        let now = time::OffsetDateTime::now_utc();
        self.members
            .all()
            .iter()
            .map(|member| member.node)
            .chain(self.peers.iter().map(|peer| peer.id))
            .filter(|id| self.accepts_inbound_at(id, now))
            .collect()
    }

    /// Is `id` a node that may connect to this machine at all?
    pub fn accepts_inbound(&self, id: &EndpointId) -> bool {
        self.accepts_inbound_at(id, time::OffsetDateTime::now_utc())
    }

    fn accepts_inbound_at(&self, id: &EndpointId, now: time::OffsetDateTime) -> bool {
        self.trust.trusts(id, self.members.key_of(id), now)
    }

    /// Which parts of plugin instance `plugin` `id` may use now.
    pub fn part_grants(&self, id: &EndpointId, plugin: &str) -> crate::trust::rules::PartGrants {
        if self.is_dial_only(id) {
            return crate::trust::rules::PartGrants::default();
        }
        self.trust.part_grants(
            id,
            self.members.key_of(id),
            plugin,
            time::OffsetDateTime::now_utc(),
        )
    }

    /// What the `[[trust]]` rules say about `id` reaching `service` now.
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

    /// Replace the `[[trust]]` rules, keeping the member list.
    pub fn set_trust(&mut self, trust: TrustRules) {
        self.trust = trust;
        self.derive_peers();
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

    fn node_rule(&self, peer: &str) -> Option<&TrustRule> {
        let id = EndpointId::from_str(peer).ok();
        self.trust.rules().iter().find(|rule| match rule.who {
            Subject::Node(node) => id == Some(node) || rule.name.as_deref() == Some(peer),
            Subject::Key(_) => false,
        })
    }

    /// Is `id` a node this machine dials and never lets in?
    pub fn is_dial_only(&self, id: &EndpointId) -> bool {
        self.peers()
            .iter()
            .any(|peer| peer.id == *id && peer.dial_only)
    }

    /// Does this node list grants that a dial-only flag overrides? A file in
    /// that state is safe and contradicts itself; `fabric doctor` says so.
    pub fn ignored_grants(&self, id: &EndpointId) -> bool {
        self.peers()
            .iter()
            .any(|peer| peer.id == *id && peer.dial_only && !peer.allow.is_empty())
    }

    /// Refuse to put grants on a node that is dial-only. `peer` is a name or a
    /// NodeID; an unknown one is fine, since it will be added without the flag.
    pub fn refuse_grants_for_dial_only(&self, peer: &str, allow: &[String]) -> Result<()> {
        if allow.is_empty() || !self.node_rule(peer).is_some_and(|rule| rule.dial_only) {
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
        self.upsert_node(id, name, addr, Some(Vec::new()), |rule| {
            rule.dial_only = true
        });
    }

    /// Trust `id` as a node that only connects here. Its grants are kept as
    /// given: it is served under them when it connects.
    pub fn add_inbound_only(
        &mut self,
        id: EndpointId,
        name: Option<String>,
        addr: Option<EndpointAddr>,
        allow: Option<Vec<String>>,
    ) {
        self.upsert_node(id, name, addr, allow, |rule| rule.inbound_only = true);
    }

    /// Is `id` a node that only connects here, and that this machine never dials?
    pub fn is_inbound_only(&self, id: &EndpointId) -> bool {
        self.peers()
            .iter()
            .any(|peer| peer.id == *id && peer.inbound_only)
    }

    /// The nodes this machine may dial, probe and announce to: every node rule
    /// but an inbound-only one.
    pub fn dialable_peers(&self) -> impl Iterator<Item = &Peer> {
        self.peers().iter().filter(|peer| !peer.inbound_only)
    }

    /// Refuse to mix the two directions. `peer` is a name or a NodeID; an
    /// unknown one is fine, since it will be added with the flag asked for.
    /// `inbound_only` says which flag is being set now.
    pub fn refuse_opposite_direction(&self, peer: &str, inbound_only: bool) -> Result<()> {
        let Some(existing) = self.node_rule(peer) else {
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

    /// Write the node rule for `id`, optionally setting its grants.
    ///
    /// An existing rule's `allow` is preserved when this is called without
    /// one, so re-adding a node to update its address cannot silently widen
    /// its permissions.
    pub fn add_with_allow(
        &mut self,
        id: EndpointId,
        name: Option<String>,
        addr: Option<EndpointAddr>,
        allow: Option<Vec<String>>,
    ) {
        self.upsert_node(id, name, addr, allow, |_| {});
    }

    fn upsert_node(
        &mut self,
        id: EndpointId,
        name: Option<String>,
        addr: Option<EndpointAddr>,
        allow: Option<Vec<String>>,
        flag: impl FnOnce(&mut TrustRule),
    ) {
        let who = Subject::Node(id);
        let mut rule = self
            .trust
            .rule_for(&who)
            .cloned()
            .unwrap_or_else(|| TrustRule::new(who));
        rule.name = name;
        rule.addr = addr;
        if let Some(allow) = allow {
            rule.allow = allow;
        }
        flag(&mut rule);
        // A re-add never clears dial-only: undoing it means removing the node.
        if rule.dial_only {
            rule.allow.clear();
        }
        let mut rules: Vec<TrustRule> = self
            .trust
            .rules()
            .iter()
            .filter(|existing| {
                existing.who != who
                    && !(matches!(existing.who, Subject::Node(_))
                        && rule.name.is_some()
                        && existing.name == rule.name)
            })
            .cloned()
            .collect();
        rules.push(rule);
        self.set_trust(TrustRules::new(rules).expect("a node rule built from valid parts"));
    }

    /// Remove the node rule for `peer`, by NodeID or name.
    pub fn remove(&mut self, peer: &str) -> bool {
        let Some(who) = self.node_rule(peer).map(|rule| rule.who) else {
            return false;
        };
        let mut trust = self.trust.clone();
        let removed = trust.remove(&who);
        self.set_trust(trust);
        removed
    }

    /// The address to dial `peer` at, by name or NodeID. An inbound-only node
    /// has none: this machine never dials it.
    pub fn resolve(&self, peer: &str) -> Result<EndpointAddr> {
        if let Ok(id) = EndpointId::from_str(peer) {
            self.refuse_inbound_only_dial(peer, &id)?;
            return Ok(self.addr_for_id(id));
        }
        match self
            .peers()
            .iter()
            .find(|entry| entry.name.as_deref() == Some(peer))
        {
            Some(entry) => {
                self.refuse_inbound_only_dial(peer, &entry.id)?;
                Ok(entry
                    .addr
                    .clone()
                    .unwrap_or_else(|| EndpointAddr::new(entry.id)))
            }
            None => Err(FabricError::new(
                ErrorCode::UnknownPeer,
                format!("unknown peer {peer:?}; add a node rule with `fabric add <nodeid> [name]`"),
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
    /// The plugin program this exposure runs (`shell` for `fabric-shell`).
    /// Grants for it are `plugin:<protocol>` and `plugin:<protocol>/<part>`;
    /// without it they are `dial:<protocol>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin: Option<String>,
    #[serde(flatten)]
    pub target: PersistedExposeTarget,
}

impl PersistedExpose {
    /// Mark this exposure as an instance of `plugin`.
    pub fn with_plugin(mut self, plugin: Option<String>) -> Self {
        self.plugin = plugin;
        self
    }

    pub fn socket(protocol: String, socket: PathBuf, peer_header: bool) -> Self {
        Self {
            protocol,
            plugin: None,
            target: PersistedExposeTarget::Socket {
                socket,
                peer_header,
            },
        }
    }

    pub fn exec(protocol: String, argv: Vec<String>, max_children: usize) -> Self {
        Self {
            protocol,
            plugin: None,
            target: PersistedExposeTarget::Exec { argv, max_children },
        }
    }

    pub fn tcp(protocol: String, addr: String) -> Self {
        Self {
            protocol,
            plugin: None,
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
#[serde(deny_unknown_fields)]
pub struct FabricConfig {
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
    Ok(protocol.as_bytes().to_vec())
}

/// An argument fabric rejects: `invalid_argument` (docs/errors.md).
fn invalid_argument(message: String) -> anyhow::Error {
    FabricError::new(ErrorCode::InvalidArgument, message).into()
}

#[cfg(test)]
mod tests {

    #[test]
    fn dial_queue_timeout_is_additive_and_rejects_invalid_deadlines() -> anyhow::Result<()> {
        let plain: super::PersistedDial = toml::from_str("peer = 'example'\nprotocol = 'web'\n")?;
        assert_eq!(plain.options, super::DialOptions::default());
        let mut configured = plain;
        configured.options = super::DialOptions::from_seconds(0.15)?;
        assert_eq!(configured.options.queue_timeout_ms, 150);
        let encoded = toml::to_string(&configured)?;
        let decoded: super::PersistedDial = toml::from_str(&encoded)?;
        assert_eq!(decoded, configured);
        assert_eq!(super::DialOptions::from_seconds(0.0)?.queue_timeout_ms, 0);
        for seconds in [-1.0, f64::NAN, f64::INFINITY, 0.0001] {
            let error = super::DialOptions::from_seconds(seconds).unwrap_err();
            assert_eq!(
                crate::error::code_of(&error),
                crate::error::ErrorCode::InvalidArgument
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

    /// A distinct, valid identity per call. An `EndpointId` is an ed25519
    /// public key, so it cannot be conjured from an arbitrary byte pattern.
    fn an_id(_seed: u8) -> EndpointId {
        SecretKey::generate().public()
    }

    #[test]
    fn anything_but_trust_rules_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let home = FabricHome::new(directory.path());
        home.prepare().unwrap();
        for raw in ["format = 2\n", "peers = []\n", "allow_shell = true\n"] {
            fs::write(home.peers_path(), raw).unwrap();
            let error = PeerBook::load(&home).unwrap_err();
            assert!(
                format!("{error:#}").contains("unknown field"),
                "{raw:?}: {error:#}"
            );
        }
        let id = an_id(1);
        fs::write(
            home.peers_path(),
            format!("[[trust]]\nwho = \"node:{id}\"\nallow_shell = true\n"),
        )
        .unwrap();
        assert!(PeerBook::load(&home).is_err());
    }

    /// Fabric is an allow list. An omitted list grants nothing.
    #[test]
    fn a_peer_without_an_allow_list_may_reach_nothing() {
        let mut book = PeerBook::default();
        let vps = an_id(1);
        book.add(vps, Some("vps".into()), None);
        for service in ["plugin:sync", "plugin:shell", "dial:anything-exposed-later"] {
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
        let omitted: PeerBook = toml::from_str(&format!("[[trust]]\nwho = \"node:{id}\"\n"))
            .expect("an omitted allow field must parse");
        let explicit: PeerBook =
            toml::from_str(&format!("[[trust]]\nwho = \"node:{id}\"\nallow = []\n"))
                .expect("an explicit empty allow field must parse");

        for service in ["plugin:sync", "plugin:shell", "dial:anything-exposed-later"] {
            assert_eq!(omitted.may(&id, service), explicit.may(&id, service));
            assert!(omitted.may(&id, service).is_err());
        }
        assert!(omitted.accepts_inbound(&id));
    }

    #[test]
    fn a_save_keeps_the_comment_block_above_the_rules() {
        let directory = tempfile::tempdir().unwrap();
        let home = FabricHome::new(directory.path());
        home.prepare().unwrap();
        fs::write(
            home.peers_path(),
            "# My trust rules. Keep this header.\n\n[[trust]]\nwho = \"node:".to_string()
                + &an_id(1).to_string()
                + "\"\nname = \"kept\"\n",
        )
        .unwrap();
        let mut book = PeerBook::load(&home).unwrap();
        book.add(an_id(2), Some("added".into()), None);
        book.save(&home).unwrap();
        let raw = fs::read_to_string(home.peers_path()).unwrap();
        assert!(
            raw.starts_with("# My trust rules. Keep this header.\n\n[[trust]]"),
            "{raw}"
        );
        let reloaded = PeerBook::load(&home).unwrap();
        assert_eq!(reloaded.peers().len(), 2);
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

        book.add(an_id(1), Some("garden".into()), None);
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
        assert!(raw.starts_with("# fabric trust rules"));
        PeerBook::load(&home).unwrap();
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
            Some(vec!["dial:web".into()]),
        );
        assert_eq!(book.may(&johannes, "dial:web"), Ok(()));
        assert_eq!(
            book.may(&johannes, "plugin:shell"),
            Err(Denied::NotPermitted {
                service: "plugin:shell".into()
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
        assert_eq!(book.may(&an_id(3), "dial:web"), Err(Denied::NotTrusted));
        assert_eq!(
            Denied::NotTrusted.to_string(),
            "peer is not trusted by this node"
        );
        assert_eq!(
            Denied::NotPermitted {
                service: "dial:web".into()
            }
            .to_string(),
            "peer not permitted for service \"dial:web\""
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
                service: "dial:web".into(),
            },
            Denied::NoGrants {
                service: "dial:web".into(),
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
            Some(vec!["dial:web".into()]),
        );
        let mut rules = book.trust().clone();
        let mut rule = rules.rule_for(&Subject::Node(desktop)).unwrap().clone();
        rule.roaming = true;
        rules.upsert(rule).unwrap();
        book.set_trust(rules);
        book.add(desktop, Some("desktop".into()), None);
        assert_eq!(
            book.may(&desktop, "plugin:shell"),
            Err(Denied::NotPermitted {
                service: "plugin:shell".into()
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
        book.add_with_allow(
            peer,
            Some("old".into()),
            None,
            Some(vec!["dial:web".into()]),
        );
        book.add_with_allow(
            peer,
            Some("new".into()),
            None,
            Some(vec!["dial:web".into()]),
        );
        assert_eq!(book.may(&peer, "dial:web"), Ok(()));
        assert_eq!(
            book.may(&peer, "plugin:shell"),
            Err(Denied::NotPermitted {
                service: "plugin:shell".into()
            })
        );
    }

    #[test]
    fn a_refusal_is_recognisable_from_the_other_side() {
        let denied = Denied::NotPermitted {
            service: "dial:web".into(),
        };
        assert!(
            Denied::is_refusal(&denied.to_string()),
            "the sentence this node sends is not recognised by the matcher that \
             reads it"
        );
        // As it actually arrives, wrapped by the transport.
        assert!(Denied::is_refusal(
            "connection lost: closed by peer: peer not permitted for service \"dial:web\" (code 403)"
        ));
        let no_grants = Denied::NoGrants {
            service: "dial:web".into(),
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
        let error = toml::from_str::<PeerBook>(&format!(
            "[[trust]]\nwho = \"node:{id}\"\nname = \"first\"\n\n\
             [[trust]]\nwho = \"node:{id}\"\nname = \"second\"\n"
        ))
        .unwrap_err();

        assert!(
            format!("{error:#}").contains("two trust rules name"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn peer_config_accepts_documented_address_hint_shape() {
        let id = SecretKey::generate().public();
        let book: PeerBook = toml::from_str(&format!(
            "[[trust]]\nwho = \"node:{id}\"\nname = \"workstation\"\n\n\
             [trust.addr]\nid = \"{id}\"\n\n\
             [[trust.addr.addrs]]\nRelay = \"https://relay.example.com/\"\n\n\
             [[trust.addr.addrs]]\nIp = \"203.0.113.10:11204\"\n"
        ))
        .unwrap();

        assert_eq!(book.peers().len(), 1);
        let round_trip: PeerBook = toml::from_str(&toml::to_string_pretty(&book).unwrap()).unwrap();
        assert_eq!(round_trip.peers(), book.peers());
        assert_eq!(book.peers()[0].addr.as_ref().unwrap().id, id);
    }

    #[test]
    fn roaming_peer_setting_survives_a_peer_file_round_trip() {
        let id = SecretKey::generate().public();
        let book: PeerBook = toml::from_str(&format!(
            "[[trust]]\nwho = \"node:{id}\"\nname = \"laptop\"\nroaming = true\n"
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

    const DIAL_ONLY_SERVICES: [&str; 6] = [
        "plugin:shell",
        "plugin:exec",
        "plugin:sync",
        "echo",
        "plugin:send-file",
        "dial:web",
    ];

    fn book_with(rule: TrustRule) -> PeerBook {
        PeerBook::from_rules(TrustRules::new(vec![rule]).unwrap())
    }

    /// A node rule as a hand edit could write it, dial-only grants included.
    fn peer_with(id: EndpointId, dial_only: bool, allow: Vec<String>) -> TrustRule {
        TrustRule {
            name: Some("host".into()),
            dial_only,
            allow,
            ..TrustRule::new(Subject::Node(id))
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
        let book = book_with(peer_with(id, true, vec!["plugin:exec".into()]));
        let denied = book.may(&id, "plugin:exec").unwrap_err();
        assert!(
            Denied::is_refusal(&denied.to_string()),
            "the dialling side would take this for a network fault: {denied}"
        );
    }

    #[test]
    fn re_adding_a_dial_only_peer_keeps_it_dial_only_and_ungranted() {
        let id = an_id(0);
        let mut book = PeerBook::default();
        book.add_with_allow(
            id,
            Some("ci".into()),
            None,
            Some(vec!["plugin:exec".into()]),
        );
        book.add_dial_only(id, Some("ci".into()), None);
        assert!(book.is_dial_only(&id));
        assert!(
            book.peers()[0].allow.is_empty(),
            "adding it dial-only kept a grant"
        );

        // `fabric add` with or without --allow.
        book.add_with_allow(
            id,
            Some("ci".into()),
            None,
            Some(vec!["plugin:shell".into()]),
        );
        book.add_with_allow(id, Some("ci".into()), None, None);
        assert!(book.is_dial_only(&id), "a re-add lifted dial-only");
        assert!(
            book.peers()[0].allow.is_empty(),
            "a re-add granted a dial-only peer"
        );

        let grants = vec!["plugin:exec".to_string()];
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
    fn saving_a_dial_only_peer_always_writes_an_empty_allow_list() {
        let dir = tempfile::tempdir().unwrap();
        let home = FabricHome::new(dir.path());
        let id = an_id(0);
        let other = an_id(1);
        // The worst a hand edit can write: dial-only, and every grant besides.
        fs::write(
            home.peers_path(),
            format!(
                "[[trust]]\nwho = \"node:{id}\"\nname = \"ci\"\ndial_only = true\n\
                 allow = [\"plugin:shell\", \"plugin:exec\", \"plugin:sync\"]\n\n\
                 [[trust]]\nwho = \"node:{other}\"\nname = \"dev\"\nallow = [\"plugin:exec\"]\n"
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
            book.may(&id, "plugin:exec").is_err(),
            "a hand-written grant was honoured"
        );
        assert!(!book.trusted_ids().contains(&id));
        assert!(
            book.may(&other, "plugin:exec").is_ok(),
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
        assert!(saved.may(&other, "plugin:exec").is_ok());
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
        book.add_with_allow(
            id,
            Some("phone".into()),
            None,
            Some(vec!["dial:web".into()]),
        );

        assert!(book.is_inbound_only(&id), "a re-add lifted inbound-only");
        assert!(book.may(&id, "dial:web").is_ok());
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
