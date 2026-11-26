//! Write a fabric plugin.
//!
//! A plugin is a separate program that fabric hands an authenticated byte
//! stream to, together with the identity of the peer on the other end. Fabric
//! owns service names, `[[trust]]` grants, passing the peer's identity, and
//! opening streams on the client side; the plugin owns its protocol. See
//! docs/plugins.md for the whole contract. This crate is that contract in Rust:
//!
//! * Server side, started by the daemon once per stream (`--exec`):
//!   [`Peer::from_env`] reads who is on the other end and which of the
//!   plugin's parts they were granted; stdin and stdout are the stream.
//! * Server side, a long-running server on a Unix socket: [`Peer::read_header`]
//!   reads the one JSON line the daemon writes before the peer's bytes.
//! * Client side, `fabric <name> …` runs `fabric-<name> …` with `FABRIC_HOME`
//!   set: [`connect`] opens a stream to a service on a peer through the local
//!   daemon, exactly as `fabric connect` does, and reports a refusal or an
//!   unreachable peer as a [`ConnectError`] carrying fabric's error code.
//!
//! [`child_spawn`] and [`child_pipes`] start commands and read their output the
//! way the daemon itself does, for plugins that run programs.

mod child_ownership;
pub mod child_pipes;
pub mod child_spawn;
pub mod child_tracking;
pub mod codes;

use std::{
    fmt,
    path::PathBuf,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

/// The connecting peer's node ID, as the handshake proved it.
pub const ENV_PEER_ID: &str = "FABRIC_PEER_ID";
/// The name this machine's `[[trust]]` node rule gives the peer, or empty.
pub const ENV_PEER_NAME: &str = "FABRIC_PEER_NAME";
/// The service (exposure) name the peer asked for.
pub const ENV_SERVICE: &str = "FABRIC_SERVICE";
/// The plugin program's name (`shell` for `fabric-shell`), set for plugins.
pub const ENV_PLUGIN: &str = "FABRIC_PLUGIN";
/// The parts granted: `all`, or a comma-separated list (possibly empty).
pub const ENV_GRANTED_PARTS: &str = "FABRIC_GRANTED_PARTS";
/// Parts denied by name, comma separated. They win over `all`.
pub const ENV_DENIED_PARTS: &str = "FABRIC_DENIED_PARTS";
/// The fabric home, so a plugin can call back into its daemon.
pub const ENV_HOME: &str = "FABRIC_HOME";
/// The daemon's control socket.
pub const ENV_CONTROL_SOCKET: &str = "FABRIC_CONTROL_SOCKET";

/// The exit status a command-style plugin reports when the peer refused it:
/// the 126 `sh` uses for "found but cannot execute".
pub const REFUSED_EXIT_CODE: i32 = 126;

/// Which parts of a plugin a peer may use. Fabric already checked that the
/// peer may use the plugin at all; the plugin enforces parts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartGrants {
    /// Every part, including ones added later, except `denied`.
    pub all: bool,
    /// Parts granted by name, when not `all`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<String>,
    /// Parts denied by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied: Vec<String>,
}

impl PartGrants {
    /// Every part.
    pub fn everything() -> Self {
        Self {
            all: true,
            ..Self::default()
        }
    }

    /// May the peer use `part`?
    pub fn allows(&self, part: &str) -> bool {
        !self.denied.iter().any(|denied| denied == part)
            && (self.all || self.parts.iter().any(|granted| granted == part))
    }

    /// The value of [`ENV_GRANTED_PARTS`].
    pub fn granted_env(&self) -> String {
        if self.all {
            "all".to_string()
        } else {
            self.parts.join(",")
        }
    }

    /// The value of [`ENV_DENIED_PARTS`].
    pub fn denied_env(&self) -> String {
        self.denied.join(",")
    }

    /// Parse the two environment values.
    pub fn from_env_values(granted: &str, denied: &str) -> Self {
        let list = |raw: &str| -> Vec<String> {
            raw.split(',')
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .map(str::to_string)
                .collect()
        };
        let all = granted.trim() == "all";
        Self {
            all,
            parts: if all { Vec::new() } else { list(granted) },
            denied: list(denied),
        }
    }
}

/// Who is on the other end of a stream, as fabric told the plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peer {
    /// The peer's node ID. Never something the peer chose.
    #[serde(rename = "peer")]
    pub id: String,
    /// This machine's name for the peer, or empty.
    #[serde(default)]
    pub name: String,
    /// The service the peer asked for.
    #[serde(default)]
    pub service: String,
    /// The parts granted to the peer. Absent for a plain exposure.
    #[serde(default)]
    pub parts: Option<PartGrants>,
}

impl Peer {
    /// The peer of an `--exec` plugin, from the environment the daemon set.
    pub fn from_env() -> Result<Self, PluginError> {
        let id = std::env::var(ENV_PEER_ID).map_err(|_| {
            PluginError(format!(
                "{ENV_PEER_ID} is not set: this side of the plugin is started by the fabric daemon"
            ))
        })?;
        let var = |name: &str| std::env::var(name).unwrap_or_default();
        let parts = std::env::var(ENV_GRANTED_PARTS)
            .ok()
            .map(|granted| PartGrants::from_env_values(&granted, &var(ENV_DENIED_PARTS)));
        Ok(Self {
            id,
            name: var(ENV_PEER_NAME),
            service: var(ENV_SERVICE),
            parts,
        })
    }

    /// The peer of a socket plugin: the first line the daemon writes to each
    /// accepted connection, before any byte of the peer's.
    pub async fn read_header<R: AsyncRead + Unpin>(read: &mut R) -> Result<Self, PluginError> {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = read
                .read(&mut byte)
                .await
                .map_err(|error| PluginError(format!("reading the peer header: {error}")))?;
            if n == 0 {
                return Err(PluginError(
                    "the stream ended before the peer header".into(),
                ));
            }
            if byte[0] == b'\n' {
                break;
            }
            line.push(byte[0]);
            if line.len() > 64 * 1024 {
                return Err(PluginError("the peer header is too long".into()));
            }
        }
        serde_json::from_slice(&line)
            .map_err(|error| PluginError(format!("the peer header is not valid: {error}")))
    }

    /// The line the daemon writes for this peer, newline included.
    pub fn header_line(&self) -> Vec<u8> {
        let mut line = serde_json::to_vec(self).expect("a peer always serializes");
        line.push(b'\n');
        line
    }

    /// May this peer use `part`? A plain exposure has no parts and allows all.
    pub fn may(&self, part: &str) -> bool {
        self.parts.as_ref().is_none_or(|parts| parts.allows(part))
    }

    /// The name to show for the peer: its local name, else its ID.
    pub fn label(&self) -> &str {
        if self.name.is_empty() {
            &self.id
        } else {
            &self.name
        }
    }
}

/// A plugin-side failure with a message for people.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginError(pub String);

impl fmt::Display for PluginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PluginError {}

/// Where the local daemon's control socket is: `FABRIC_CONTROL_SOCKET`, else
/// `$FABRIC_HOME/run/control.sock`, else the default home's.
pub fn control_socket() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os(ENV_CONTROL_SOCKET) {
        return Some(PathBuf::from(path));
    }
    if let Some(home) = std::env::var_os(ENV_HOME) {
        return Some(PathBuf::from(home).join("run/control.sock"));
    }
    std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join(".local/share/fabric/run/control.sock"))
}

/// Why a stream could not be opened. `code` is one of fabric's stable error
/// codes (docs/errors.md), such as `peer_not_permitted_for_service`,
/// `peer_not_in_allow_list`, `service_not_exposed`, `peer_offline`,
/// `unreachable` or `daemon_not_running`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectError {
    pub code: String,
    /// `refusal`, `fault` or `usage`.
    pub class: String,
    pub message: String,
}

impl ConnectError {
    fn new(code: &str, class: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            class: class.to_string(),
            message: message.into(),
        }
    }

    /// Trust said no: retrying will not help.
    pub fn is_refusal(&self) -> bool {
        self.class == "refusal"
    }

    /// The exit status fabric itself uses for this failure: 77 for a refusal,
    /// 69 for a fault, 2 for usage, 1 for an internal error.
    pub fn exit_status(&self) -> i32 {
        match (self.code.as_str(), self.class.as_str()) {
            ("internal", _) => 1,
            (_, "refusal") => 77,
            (_, "usage") => 2,
            _ => 69,
        }
    }

    /// The line fabric prints for an error: `Error: fabric:<code> <message>`.
    pub fn line(&self) -> String {
        format!("Error: fabric:{} {}", self.code, self.message)
    }
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "fabric:{} {}", self.code, self.message)
    }
}

impl std::error::Error for ConnectError {}

/// Progress while the daemon waits for a peer that is away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Waiting {
    /// How long the daemon has waited so far.
    pub waited: Duration,
    /// When it tries again.
    pub next_attempt: Duration,
}

/// How long [`connect`] lets the daemon wait for an away peer.
pub const DEFAULT_CONNECT_WAIT: Duration = Duration::from_secs(10);

/// Open a stream to `service` on `peer` (a name or node ID) through the
/// local daemon, waiting up to [`DEFAULT_CONNECT_WAIT`] for an away peer.
pub async fn connect(peer: &str, service: &str) -> Result<UnixStream, ConnectError> {
    connect_with(peer, service, DEFAULT_CONNECT_WAIT, |_| {}).await
}

/// [`connect`], waiting up to `wait` for an away peer and calling `waiting`
/// each time the daemon reports it is still waiting.
///
/// The returned socket is the stream: bytes written reach the plugin on the
/// peer, and the stream survives transport loss the way every fabric session
/// does. Shut down its write half to end the request side.
pub async fn connect_with(
    peer: &str,
    service: &str,
    wait: Duration,
    waiting: impl FnMut(Waiting),
) -> Result<UnixStream, ConnectError> {
    let path = control_socket().ok_or_else(|| {
        ConnectError::new(
            "daemon_not_running",
            "fault",
            "no fabric home: set FABRIC_HOME",
        )
    })?;
    connect_at(&path, peer, service, wait, waiting).await
}

/// [`connect_with`] through the control socket at `path`.
pub async fn connect_at(
    path: &std::path::Path,
    peer: &str,
    service: &str,
    wait: Duration,
    mut waiting: impl FnMut(Waiting),
) -> Result<UnixStream, ConnectError> {
    let mut stream = UnixStream::connect(path).await.map_err(|error| {
        ConnectError::new(
            "daemon_not_running",
            "fault",
            format!("fabric daemon is not running; run `fabric up` first: {error}"),
        )
    })?;
    let request = serde_json::json!({
        "type": "connect",
        "peer": peer,
        "service": service,
        "wait_ms": u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
    });
    let mut line = serde_json::to_vec(&request).expect("a request serializes");
    line.push(b'\n');
    stream
        .write_all(&line)
        .await
        .map_err(|error| ConnectError::new("internal", "fault", error.to_string()))?;
    let started = Instant::now();
    // Read reply lines a byte at a time: nothing after the final line may be
    // consumed, because it is the peer's.
    loop {
        let line = read_line(&mut stream).await.map_err(|error| {
            ConnectError::new(
                "internal",
                "fault",
                format!("the daemon closed the connect request: {error}"),
            )
        })?;
        let reply: serde_json::Value = serde_json::from_str(&line).map_err(|error| {
            ConnectError::new("internal", "fault", format!("bad daemon reply: {error}"))
        })?;
        match reply["type"].as_str() {
            Some("connected") => return Ok(stream),
            Some("waiting") => waiting(Waiting {
                waited: Duration::from_millis(reply["waited_ms"].as_u64().unwrap_or_default())
                    .max(started.elapsed()),
                next_attempt: Duration::from_millis(reply["delay_ms"].as_u64().unwrap_or(0)),
            }),
            Some("error") => {
                let message = reply["message"].as_str().unwrap_or("failed").to_string();
                let code = reply["code"].as_str().unwrap_or("internal");
                return Err(ConnectError::new(
                    code,
                    class_of(code),
                    strip_token(&message),
                ));
            }
            other => {
                return Err(ConnectError::new(
                    "internal",
                    "fault",
                    format!("unexpected daemon reply {other:?}"),
                ));
            }
        }
    }
}

/// The class of one of fabric's error codes (docs/errors.md).
fn class_of(code: &str) -> &'static str {
    match code {
        "peer_not_in_allow_list" | "peer_not_permitted_for_service" => "refusal",
        "invalid_argument" | "identity_mismatch" => "usage",
        _ => "fault",
    }
}

fn strip_token(message: &str) -> String {
    message
        .split_whitespace()
        .filter(|word| !word.starts_with("fabric:"))
        .collect::<Vec<_>>()
        .join(" ")
}

async fn read_line(stream: &mut UnixStream) -> std::io::Result<String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if stream.read(&mut byte).await? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        if byte[0] == b'\n' {
            return String::from_utf8(line).map_err(std::io::Error::other);
        }
        line.push(byte[0]);
    }
}

/// Answer `fabric-<name> parts [--json]`: print `parts` one per line, or as
/// a JSON array with `--json`.
pub fn print_parts(parts: &[String], json: bool) {
    if json {
        println!(
            "{}",
            serde_json::to_string(parts).expect("strings serialize")
        );
    } else {
        for part in parts {
            println!("{part}");
        }
    }
}

/// Read one newline-terminated line from a buffered reader, without the
/// newline. `None` at end of stream.
pub async fn read_text_line<R: tokio::io::AsyncBufRead + Unpin>(
    read: &mut R,
) -> std::io::Result<Option<String>> {
    let mut line = String::new();
    if read.read_line(&mut line).await? == 0 {
        return Ok(None);
    }
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(Some(line))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn part_grants_round_trip_through_the_environment() {
        let all = PartGrants::from_env_values("all", "delete");
        assert!(all.allows("read") && !all.allows("delete"));
        let some = PartGrants::from_env_values("read, write", "");
        assert!(some.allows("write") && !some.allows("admin"));
        assert_eq!(
            PartGrants::from_env_values(&some.granted_env(), &some.denied_env()),
            some
        );
        assert!(!PartGrants::from_env_values("", "").allows("read"));
    }

    #[tokio::test]
    async fn the_header_line_reads_back() {
        let peer = Peer {
            id: "abc".into(),
            name: "desk".into(),
            service: "git".into(),
            parts: Some(PartGrants {
                all: false,
                parts: vec!["read".into()],
                denied: vec![],
            }),
        };
        let line = peer.header_line();
        let mut input = &line[..];
        assert_eq!(Peer::read_header(&mut input).await.unwrap(), peer);
        assert!(peer.may("read") && !peer.may("write"));
    }
}
