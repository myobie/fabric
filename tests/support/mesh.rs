//! A mesh of real `fabric` daemons on this one machine.
//!
//! Each node is the built `fabric` binary running `fabric daemon` as its own
//! process, in its own process group, with its own home under a short `/tmp`
//! directory (a Unix socket path must fit in about 104 bytes). Networking is
//! hermetic: the mesh runs an iroh relay and a pkarr discovery relay on
//! loopback inside the test process, and every node's `config.toml` points
//! `[network]` at them, so nothing reaches n0 or the internet and a node is
//! found by its ID alone, as on a real fleet.
//!
//! `PATH` for every node, and for every command run as a node, starts with the
//! directory holding the built binaries, so `fabric-<plugin>` programs built
//! in this workspace are found the way an installed plugin would be.
//!
//! Nothing here sleeps for a fixed time: every wait polls a condition with a
//! deadline and fails naming what it waited for. Dropping the mesh, including
//! during a panic, kills every daemon's process group and deletes the homes.
//!
//! ```ignore
//! let mesh = Mesh::start(2).await?;
//! let (a, b) = (mesh.node(0), mesh.node(1));
//! mesh.trust(a, b, &["dial:echo"]).await?;     // a lets b use dial:echo
//! a.ok(&["expose", "echo", "--exec", "--", "cat"]).await?;
//! let out = b.connect_with_input(a, "echo", b"hi").await?;
//! ```
#![allow(dead_code)]

use std::{
    collections::HashMap,
    ffi::OsString,
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Output, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use iroh_relay::server::{CertConfig, QuicConfig, RelayConfig, Server, ServerConfig, TlsConfig};
use tokio::{io::AsyncWriteExt, net::TcpListener, process::Command};

/// How long a wait may take before the test fails. Generous, because CI
/// machines are slow; a passing run never waits this long.
pub const WAIT: Duration = Duration::from_secs(30);

/// Names for nodes, in order. Invented, never real machines.
const NAMES: &[&str] = &["alpha", "bravo", "charlie", "delta", "echo-node", "foxtrot"];

/// Poll `check` until it returns true, or fail after `WAIT` naming `what`.
pub async fn wait_until<F, Fut>(what: &str, mut check: F) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = Instant::now() + WAIT;
    loop {
        if check().await {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("timed out after {WAIT:?} waiting for {what}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The directory holding the built `fabric` and plugin binaries.
pub fn bin_dir() -> PathBuf {
    Path::new(env!("CARGO_BIN_EXE_fabric"))
        .parent()
        .expect("the fabric binary has a directory")
        .to_path_buf()
}

/// The plugin binaries the harness puts on every node's PATH. `cargo test -p
/// fabric` builds only fabric's own binaries, so the first mesh in a test
/// process builds these, once, with the same cargo and profile.
pub const PLUGIN_PACKAGES: &[&str] = &[
    "fabric-exec",
    "fabric-shell",
    "fabric-send-file",
    "fabric-git",
    "fabric-mcp",
    "fabric-testbins",
];

/// Build [`PLUGIN_PACKAGES`] once per test process.
pub fn ensure_plugins_built() -> Result<()> {
    static BUILT: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    BUILT
        .get_or_init(|| {
            let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
            let mut command = std::process::Command::new(cargo);
            command
                .arg("build")
                .current_dir(env!("CARGO_MANIFEST_DIR"))
                .stdout(Stdio::null());
            for package in PLUGIN_PACKAGES {
                if Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("crates")
                    .join(package)
                    .exists()
                {
                    command.args(["-p", package]);
                }
            }
            if bin_dir().ends_with("release") {
                command.arg("--release");
            }
            let output = command.output().map_err(|error| error.to_string())?;
            if !output.status.success() {
                return Err(String::from_utf8_lossy(&output.stderr).into_owned());
            }
            Ok(())
        })
        .clone()
        .map_err(|error| anyhow::anyhow!("building the plugins failed: {error}"))
}

/// A pkarr relay: PUT stores a signed packet under a key, GET returns it.
/// Enough for iroh's `PkarrPublisher` and `PkarrResolver`.
#[derive(Clone, Default)]
struct Pkarr {
    packets: Arc<Mutex<HashMap<String, Bytes>>>,
}

impl Pkarr {
    async fn serve(self) -> Result<SocketAddr> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let pkarr = self.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request| {
                        let pkarr = pkarr.clone();
                        async move { pkarr.handle(request).await }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(socket), service)
                        .await;
                });
            }
        });
        Ok(addr)
    }

    async fn handle(&self, request: Request<Incoming>) -> Result<Response<Full<Bytes>>> {
        let key = request
            .uri()
            .path()
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_string();
        let response = |status: StatusCode, body: Bytes| {
            let mut response = Response::new(Full::new(body));
            *response.status_mut() = status;
            response
        };
        match *request.method() {
            Method::PUT => {
                let body = request.into_body().collect().await?.to_bytes();
                self.packets.lock().unwrap().insert(key, body);
                Ok(response(StatusCode::NO_CONTENT, Bytes::new()))
            }
            Method::GET => match self.packets.lock().unwrap().get(&key).cloned() {
                Some(packet) => Ok(response(StatusCode::OK, packet)),
                None => Ok(response(StatusCode::NOT_FOUND, Bytes::new())),
            },
            _ => Ok(response(StatusCode::METHOD_NOT_ALLOWED, Bytes::new())),
        }
    }

    fn published(&self, z32: &str) -> bool {
        self.packets.lock().unwrap().contains_key(z32)
    }
}

fn pem(der: &[u8]) -> String {
    let body = data_encoding::BASE64.encode(der);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).unwrap())
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

/// The mesh: its loopback infrastructure and its nodes.
pub struct Mesh {
    nodes: Vec<Node>,
    pkarr: Pkarr,
    _relay: Server,
    // Declared last so it is removed after every daemon is dead.
    dir: tempfile::TempDir,
}

impl Mesh {
    /// Start `count` nodes, each running and published to discovery.
    pub async fn start(count: usize) -> Result<Self> {
        let mut mesh = Self::new().await?;
        for _ in 0..count {
            mesh.add_node().await?;
        }
        Ok(mesh)
    }

    /// The infrastructure alone, with no nodes yet.
    pub async fn new() -> Result<Self> {
        tokio::task::spawn_blocking(ensure_plugins_built).await??;
        let dir = tempfile::Builder::new()
            .prefix("fm")
            .tempdir_in("/tmp")
            .context("could not make the mesh directory under /tmp")?;

        let (certs, server_config) =
            iroh_relay::server::testing::self_signed_tls_certs_and_config();
        let mut relay = RelayConfig::new((Ipv4Addr::LOCALHOST, 0));
        relay.tls = Some(TlsConfig::new(
            (Ipv4Addr::LOCALHOST, 0),
            CertConfig::Manual { server_config },
        ));
        let mut config = ServerConfig::default();
        config.relay = Some(relay);
        config.quic = Some(QuicConfig::new((Ipv4Addr::LOCALHOST, 0)));
        let relay = Server::spawn(config).await?;
        let relay_url = format!(
            "https://127.0.0.1:{}",
            relay
                .https_addr()
                .context("relay has no https address")?
                .port()
        );
        let ca = dir.path().join("relay-ca.pem");
        std::fs::write(&ca, pem(&certs[0]))?;

        let pkarr = Pkarr::default();
        let pkarr_addr = pkarr.clone().serve().await?;
        let network = format!(
            "[network]\nrelays = [{relay_url:?}]\nproxy = \"none\"\nextra_ca_roots = [{:?}]\ndiscovery = \"http://{pkarr_addr}/pkarr\"\n",
            ca.display().to_string()
        );
        std::fs::write(dir.path().join("network.toml"), network)?;

        Ok(Self {
            nodes: Vec::new(),
            pkarr,
            _relay: relay,
            dir,
        })
    }

    /// Add one node, start its daemon and wait until it is published.
    pub async fn add_node(&mut self) -> Result<&Node> {
        let index = self.nodes.len();
        let name = NAMES
            .get(index)
            .map(|name| name.to_string())
            .unwrap_or_else(|| format!("node{index}"));
        let home = self.dir.path().join(format!("n{index}"));
        std::fs::create_dir_all(&home)?;
        std::fs::write(
            home.join("config.toml"),
            std::fs::read_to_string(self.dir.path().join("network.toml"))?,
        )?;
        let mut node = Node {
            name,
            home,
            id: String::new(),
            daemon: Mutex::new(None),
        };
        node.id = node.ok(&["id"]).await?;
        node.start().await?;
        let z32 = node
            .id
            .parse::<iroh::EndpointId>()
            .context("fabric id printed something that is not a node id")?
            .to_z32();
        let pkarr = self.pkarr.clone();
        wait_until(&format!("{} to publish its address", node.name), || {
            let published = pkarr.published(&z32);
            async move { published }
        })
        .await?;
        self.nodes.push(node);
        Ok(self.nodes.last().unwrap())
    }

    pub fn node(&self, index: usize) -> &Node {
        &self.nodes[index]
    }

    pub fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    /// The directory every node's home is under; for scratch files a test needs.
    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// Make `on` trust `peer` with a node rule allowing `allow`, named after
    /// the peer. Found through discovery: the rule carries no address.
    pub async fn trust(&self, on: &Node, peer: &Node, allow: &[&str]) -> Result<()> {
        let mut args = vec!["add", &peer.id, &peer.name];
        let joined = allow.join(",");
        if !allow.is_empty() {
            args.push("--allow");
            args.push(&joined);
        }
        on.ok(&args).await?;
        Ok(())
    }

    /// Make `hub` an admission key `name` accepting holders with `allow`, have
    /// every one of `joiners` hold it and accept its holders with the same
    /// grants, and wait until every pair has admitted each other. Returns the
    /// ticket.
    pub async fn join_by_key(
        &self,
        hub: &Node,
        joiners: &[&Node],
        name: &str,
        allow: &[&str],
    ) -> Result<String> {
        let joined = allow.join(",");
        let mut args = vec!["trust", "key", "new", name];
        if !allow.is_empty() {
            args.extend(["--allow", &joined]);
        }
        let ticket = hub.ok(&args).await?;
        for joiner in joiners {
            let mut args = vec!["trust", "key", "import", &ticket, "--accept"];
            if !allow.is_empty() {
                args.extend(["--allow", &joined]);
            }
            joiner.ok(&args).await?;
        }
        for joiner in joiners {
            hub.wait_member(joiner).await?;
            joiner.wait_member(hub).await?;
        }
        Ok(ticket)
    }
}

impl Drop for Mesh {
    fn drop(&mut self) {
        for node in &self.nodes {
            node.kill();
        }
    }
}

/// One `fabric` daemon and its home.
pub struct Node {
    pub name: String,
    pub home: PathBuf,
    pub id: String,
    daemon: Mutex<Option<std::process::Child>>,
}

impl Node {
    /// The environment every process run as this node gets.
    fn path_env() -> OsString {
        let mut path = OsString::from(bin_dir());
        if let Some(existing) = std::env::var_os("PATH") {
            path.push(":");
            path.push(existing);
        }
        path
    }

    /// A `fabric --home <home> <args>` command, configured as this node, for
    /// tests that need to drive stdin or read output as it arrives.
    pub fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_fabric"));
        command
            .arg("--home")
            .arg(&self.home)
            .args(args)
            .env("PATH", Self::path_env())
            .env("FABRIC_HOME", &self.home)
            .env_remove("FABRIC_LOG")
            .kill_on_drop(true);
        command
    }

    /// Run any program (a plugin, git) with this node's environment.
    pub fn program(&self, program: &str, args: &[&str]) -> Command {
        let mut command = Command::new(program);
        command
            .args(args)
            .env("PATH", Self::path_env())
            .env("FABRIC_HOME", &self.home)
            .kill_on_drop(true);
        command
    }

    /// Run `fabric <args>` as this node and return its output, whatever its
    /// exit status.
    pub async fn run(&self, args: &[&str]) -> Result<Output> {
        self.command(args)
            .stdin(Stdio::null())
            .output()
            .await
            .with_context(|| format!("could not run fabric {args:?} as {}", self.name))
    }

    /// Run `fabric <args>` as this node, fail unless it succeeds, and return
    /// its trimmed stdout.
    pub async fn ok(&self, args: &[&str]) -> Result<String> {
        let output = self.run(args).await?;
        if !output.status.success() {
            bail!(
                "fabric {args:?} as {} failed with {}: {}{}",
                self.name,
                output.status,
                String::from_utf8_lossy(&output.stderr),
                self.log_tail()
            );
        }
        Ok(String::from_utf8(output.stdout)?.trim().to_string())
    }

    /// Run `fabric <args>` with `input` on stdin; return the output.
    pub async fn run_with_input(&self, args: &[&str], input: &[u8]) -> Result<Output> {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stdin = child.stdin.take().unwrap();
        let input = input.to_vec();
        let writer = tokio::spawn(async move {
            let _ = stdin.write_all(&input).await;
            let _ = stdin.shutdown().await;
        });
        let output = tokio::time::timeout(WAIT, child.wait_with_output())
            .await
            .with_context(|| format!("fabric {args:?} as {} did not finish", self.name))??;
        let _ = writer.await;
        Ok(output)
    }

    /// `fabric connect <peer> <service>` with `input` on stdin.
    pub async fn connect_with_input(
        &self,
        peer: &Node,
        service: &str,
        input: &[u8],
    ) -> Result<Output> {
        self.run_with_input(&["connect", &peer.name, service], input)
            .await
    }

    /// Start the daemon and wait until its control socket answers.
    pub async fn start(&self) -> Result<()> {
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.home.join("daemon.out"))?;
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_fabric"));
        command
            .arg("--home")
            .arg(&self.home)
            .arg("daemon")
            .env("PATH", Self::path_env())
            .env("FABRIC_HOME", &self.home)
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log);
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
        let child = command.spawn().context("could not start fabric daemon")?;
        *self.daemon.lock().unwrap() = Some(child);
        let home = fabric::config::FabricHome::new(&self.home);
        let name = self.name.clone();
        wait_until(&format!("{name}'s daemon to answer"), || {
            let home = home.clone();
            async move {
                fabric::daemon::send_control(&home, fabric::control::ControlRequest::Status)
                    .await
                    .is_ok()
            }
        })
        .await
        .map_err(|error| anyhow::anyhow!("{error}{}", self.log_tail()))
    }

    /// Stop the daemon the way an operator would, and wait for it to exit.
    pub async fn stop(&self) -> Result<()> {
        let _ = self.run(&["down"]).await;
        let child = self.daemon.lock().unwrap().take();
        if let Some(mut child) = child {
            let deadline = Instant::now() + WAIT;
            while child.try_wait()?.is_none() {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    bail!("{}'s daemon did not stop", self.name);
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        Ok(())
    }

    pub async fn restart(&self) -> Result<()> {
        self.stop().await?;
        self.start().await
    }

    /// Kill the daemon's whole process group: the daemon and anything it
    /// started, such as plugin servers.
    fn kill(&self) {
        if let Some(mut child) = self.daemon.lock().unwrap().take() {
            let group = child.id() as i32;
            unsafe {
                libc::killpg(group, libc::SIGKILL);
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// The end of this node's daemon output, for failure messages.
    pub fn log_tail(&self) -> String {
        let text = std::fs::read_to_string(self.home.join("daemon.out")).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        let start = lines.len().saturating_sub(40);
        format!(
            "\n--- last lines of {}'s daemon output ---\n{}",
            self.name,
            lines[start..].join("\n")
        )
    }

    pub fn fabric_home(&self) -> fabric::config::FabricHome {
        fabric::config::FabricHome::new(&self.home)
    }

    /// Has this node admitted `other` as a member by admission key?
    pub fn has_member(&self, other: &Node) -> bool {
        let Ok(id) = other.id.parse::<iroh::EndpointId>() else {
            return false;
        };
        fabric::config::PeerBook::load(&self.fabric_home())
            .map(|book| book.members().key_of(&id).is_some())
            .unwrap_or(false)
    }

    /// Wait until this node has admitted `other` by admission key.
    pub async fn wait_member(&self, other: &Node) -> Result<()> {
        wait_until(&format!("{} to admit {}", self.name, other.name), || {
            let admitted = self.has_member(other);
            async move { admitted }
        })
        .await
    }

    /// Ask the daemon to reload peers.toml.
    pub async fn reload(&self) -> Result<()> {
        self.ok(&["reload-peers"]).await.map(drop)
    }

    /// Write peers.toml by hand and reload it.
    pub async fn write_peers(&self, text: &str) -> Result<()> {
        std::fs::write(self.home.join("peers.toml"), text)?;
        self.reload().await
    }
}

/// Stdout of an output, as text.
pub fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

/// Stderr of an output, as text.
pub fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}
