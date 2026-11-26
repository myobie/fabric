use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use fabric::services::shell::{self, ServerFrame};
use fabric::{
    config::{FabricHome, PeerBook},
    daemon::{DaemonOptions, FabricNode},
};
use iroh::{
    Endpoint,
    endpoint::{Connection, presets},
    protocol::{AcceptError, ProtocolHandler, Router},
};
#[cfg(unix)]
use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

fn fabric_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fabric")
}

async fn start_shell_server(home: FabricHome) -> Result<FabricNode> {
    FabricNode::start_with_options(home, true).await
}

fn run_shell(home: &FabricHome, peer: &str, input: &str) -> Result<Output> {
    let mut child = Command::new(fabric_bin())
        .arg("--home")
        .arg(home.root())
        .arg("shell")
        .arg(peer)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to spawn fabric shell")?;

    child
        .stdin
        .as_mut()
        .context("fabric shell stdin missing")?
        .write_all(input.as_bytes())?;

    child.wait_with_output().context("fabric shell failed")
}

#[derive(Debug, Clone)]
struct LegacyRawShell;

impl ProtocolHandler for LegacyRawShell {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let peer = connection.remote_id().to_string();
        let (mut send, mut recv) = connection.accept_bi().await?;
        shell::serve_shell_session(&mut recv, &mut send, &peer)
            .await
            .map_err(|error| AcceptError::from_boxed(error.into_boxed_dyn_error()))?;
        send.finish()?;
        connection.closed().await;
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct LegacyDisabledShell;

impl ProtocolHandler for LegacyDisabledShell {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let (mut send, _recv) = connection.accept_bi().await?;
        shell::serve_shell_disabled(&mut send)
            .await
            .map_err(|error| AcceptError::from_boxed(error.into_boxed_dyn_error()))?;
        send.finish()?;
        connection.closed().await;
        Ok(())
    }
}

/// The legacy ALPN is a wire contract with every released Fabric: it carries
/// one-shot shell framing and never generic tunnel frames. A build that routes
/// shell/0 through the tunnel session protocol makes an old peer reject the
/// first server frame with "unknown tunnel frame 17" and reconnect forever,
/// which is exactly what a mixed-version rollout hit in production. This pins
/// the separation so that regression fails here instead of on a real machine.
#[test]
fn legacy_and_resumable_shell_alpns_stay_separate() {
    assert_eq!(shell::SHELL_ALPN, b"fabric/shell/0");
    assert_eq!(shell::RESUMABLE_SHELL_ALPN, b"fabric/shell/1");
    assert_ne!(
        shell::SHELL_ALPN,
        shell::RESUMABLE_SHELL_ALPN,
        "the resumable tunnel framing must never reuse the legacy ALPN"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_client_falls_back_to_legacy_raw_shell_zero() -> Result<()> {
    let legacy_endpoint = Endpoint::bind(presets::N0).await?;
    let legacy = Router::builder(legacy_endpoint)
        .accept(shell::SHELL_ALPN, LegacyRawShell)
        .spawn();
    legacy.endpoint().online().await;

    let client_dir = TempDir::new()?;
    let client_home = FabricHome::new(client_dir.path());
    let client = FabricNode::start(client_home.clone()).await?;
    trust_peer(
        &client_home,
        &client,
        legacy.endpoint().id(),
        Some("legacy"),
        Some(legacy.endpoint().addr()),
    )
    .await?;

    let output = run_shell(
        &client_home,
        "legacy",
        "printf 'legacy-shell-zero-ok\\n'; exit 0\n",
    )?;
    assert_success(&output, "legacy shell/0 fallback");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("legacy-shell-zero-ok"),
        "stdout was: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("unknown tunnel frame"),
        "stderr was: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    client.shutdown().await?;
    legacy.shutdown().await?;
    Ok(())
}

/// A legacy peer can send a refusal and stop reading at the same time. The
/// stopped send direction must not cancel the Error and Exit frames already in
/// the receive direction.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_shell_refusal_frames_survive_a_stopped_send_direction() -> Result<()> {
    let legacy_endpoint = Endpoint::bind(presets::N0).await?;
    let legacy = Router::builder(legacy_endpoint)
        .accept(shell::SHELL_ALPN, LegacyDisabledShell)
        .spawn();
    legacy.endpoint().online().await;

    let client_dir = TempDir::new()?;
    let client_home = FabricHome::new(client_dir.path());
    let client = FabricNode::start(client_home.clone()).await?;
    trust_peer(
        &client_home,
        &client,
        legacy.endpoint().id(),
        Some("legacy-disabled"),
        Some(legacy.endpoint().addr()),
    )
    .await?;

    let output = run_shell(&client_home, "legacy-disabled", "")?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(126), "stderr: {stderr}");
    assert!(
        stderr.contains("legacy-disabled") && stderr.contains("shell"),
        "the legacy refusal omitted the peer or service: {stderr:?}"
    );

    client.shutdown().await?;
    legacy.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unavailable_old_peer_later_falls_back_to_raw_shell_zero() -> Result<()> {
    let legacy_secret = iroh::SecretKey::generate();
    let legacy_id = legacy_secret.public();
    let client_dir = TempDir::new()?;
    let client_home = FabricHome::new(client_dir.path());
    let client = FabricNode::start(client_home.clone()).await?;
    trust_peer(
        &client_home,
        &client,
        legacy_id,
        Some("legacy-later"),
        Some(iroh::EndpointAddr::new(legacy_id)),
    )
    .await?;

    let mut shell_child = tokio::process::Command::new(fabric_bin())
        .arg("--home")
        .arg(client_home.root())
        .arg("shell")
        .arg("legacy-later")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Reap the child on any abnormal exit. A panicking assertion unwinds
        // past the explicit kill, and a leaked `fabric shell` would keep a
        // tunnel session alive on the server for the rest of the run.
        .kill_on_drop(true)
        .spawn()
        .context("failed to spawn shell for unavailable legacy peer")?;
    let mut stdin = shell_child.stdin.take().context("shell stdin missing")?;
    let mut stdout = shell_child.stdout.take().context("shell stdout missing")?;
    let mut stderr = shell_child.stderr.take().context("shell stderr missing")?;
    stdin
        .write_all(b"printf '%s-%s\\n' legacy later; exit 0\n")
        .await?;

    // Do not start the old endpoint until the client has observed a real
    // transient pre-attach failure. The command is already buffered on the
    // local socket, proving protocol selection has not consumed or reframed it.
    // Either wait notice: "probing ... again in" or, for a peer that is away,
    // "waiting for a connection ...; trying again in".
    let mut stderr_output = read_until_marker(&mut stderr, b"again in").await?;

    let legacy_endpoint = Endpoint::builder(presets::N0)
        .secret_key(legacy_secret)
        .bind()
        .await?;
    let legacy = Router::builder(legacy_endpoint)
        .accept(shell::SHELL_ALPN, LegacyRawShell)
        .spawn();
    legacy.endpoint().online().await;
    trust_peer(
        &client_home,
        &client,
        legacy_id,
        Some("legacy-later"),
        Some(legacy.endpoint().addr()),
    )
    .await?;

    let output = read_until_marker(&mut stdout, b"legacy-later").await?;
    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(30), shell_child.wait())
        .await
        .context("legacy fallback shell did not exit")??;
    stderr.read_to_end(&mut stderr_output).await?;

    assert_eq!(status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&output).contains("legacy-later"),
        "stdout was: {}",
        String::from_utf8_lossy(&output)
    );
    assert!(
        !String::from_utf8_lossy(&stderr_output).contains("unknown tunnel frame"),
        "stderr was: {}",
        String::from_utf8_lossy(&stderr_output)
    );

    client.shutdown().await?;
    legacy.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_raw_shell_zero_client_talks_to_new_server() -> Result<()> {
    let server_dir = TempDir::new()?;
    let server_home = FabricHome::new(server_dir.path());
    let server = start_shell_server(server_home.clone()).await?;
    let legacy_client = Endpoint::bind(presets::N0).await?;
    trust_peer(
        &server_home,
        &server,
        legacy_client.id(),
        Some("legacy-client"),
        Some(legacy_client.addr()),
    )
    .await?;

    let connection = legacy_client
        .connect(server.addr(), shell::SHELL_ALPN)
        .await?;
    let (mut send, mut recv) = connection.open_bi().await?;
    shell::write_client_stdin(&mut send, b"printf 'new-server-shell-zero-ok\\n'; exit 0\n").await?;
    shell::write_client_eof(&mut send).await?;

    let mut output = Vec::new();
    let mut exit = None;
    while let Some(frame) = shell::read_server_frame(&mut recv).await? {
        match frame {
            ServerFrame::Output(bytes) => output.extend_from_slice(&bytes),
            ServerFrame::Exit(code) => {
                exit = Some(code);
                break;
            }
            ServerFrame::Error(error) => bail!("legacy shell/0 server error: {error}"),
            ServerFrame::Status(status) => {
                bail!("legacy shell/0 unexpectedly emitted resumable status: {status}")
            }
        }
    }

    assert_eq!(exit, Some(0));
    assert!(
        String::from_utf8_lossy(&output).contains("new-server-shell-zero-ok"),
        "output was: {}",
        String::from_utf8_lossy(&output)
    );

    connection.close(0u32.into(), b"done");
    legacy_client.close().await;
    server.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resumable_shell_one_survives_transport_drop() -> Result<()> {
    let server_dir = TempDir::new()?;
    let client_dir = TempDir::new()?;
    let server_home = FabricHome::new(server_dir.path());
    let client_home = FabricHome::new(client_dir.path());
    let server = start_shell_server(server_home.clone()).await?;
    let client = FabricNode::start(client_home.clone()).await?;
    trust_peer(
        &server_home,
        &server,
        client.id(),
        Some("client"),
        Some(client.addr()),
    )
    .await?;
    trust_peer(
        &client_home,
        &client,
        server.id(),
        Some("server"),
        Some(server.addr()),
    )
    .await?;

    let mut shell_child = tokio::process::Command::new(fabric_bin())
        .arg("--home")
        .arg(client_home.root())
        .arg("shell")
        .arg("server")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Reap the child on any abnormal exit. A panicking assertion unwinds
        // past the explicit kill, and a leaked `fabric shell` would keep a
        // tunnel session alive on the server for the rest of the run.
        .kill_on_drop(true)
        .spawn()
        .context("failed to spawn resumable fabric shell")?;
    let mut stdin = shell_child.stdin.take().context("shell stdin missing")?;
    let mut stdout = shell_child.stdout.take().context("shell stdout missing")?;

    stdin.write_all(b"printf '%s-%s\\n' before drop\n").await?;
    read_until_marker(&mut stdout, b"before-drop").await?;

    let blocked = fabric_output(&server_home, &["debug", "block-tunnels"])?;
    assert_success(&blocked, "block shell tunnels");
    let dropped = fabric_output(&server_home, &["debug", "drop-tunnels"])?;
    assert_success(&dropped, "drop shell tunnel connection");
    stdin.write_all(b"printf '%s-%s\\n' during drop\n").await?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let unblocked = fabric_output(&server_home, &["debug", "unblock-tunnels"])?;
    assert_success(&unblocked, "unblock shell tunnels");

    read_until_marker(&mut stdout, b"during-drop").await?;
    stdin
        .write_all(b"printf '%s-%s\\n' after drop; exit 0\n")
        .await?;
    read_until_marker(&mut stdout, b"after-drop").await?;
    drop(stdin);

    let status = tokio::time::timeout(Duration::from_secs(30), shell_child.wait())
        .await
        .context("resumable shell did not exit")??;
    assert_eq!(status.code(), Some(0));

    client.shutdown().await?;
    server.shutdown().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shell_starts_a_new_session_after_the_remote_daemon_restarts() -> Result<()> {
    // The daily-use question behind issue #21: a laptop sleeps longer than the
    // 15 minute detached TTL, or the remote daemon restarts, and the client
    // wakes up to a server that has no memory of its session. The PTY cannot
    // survive either event: the session store is in memory and the shell is a
    // child of the process that went away.
    //
    // What used to happen is pinned by history: the client reported that the
    // session could not resume and exited 1, and a person retyped the command.
    // This test asks for the command to stay up instead. The loss is still
    // reported, the refused resume is still never turned into a silent
    // replacement, and then a NEW shell is started and announced, in the same
    // terminal, so the person is back at a prompt without retyping anything.
    //
    // Expiry has to be forced deterministically, or this proves nothing, and
    // two obvious ways do not work. Dropping the tunnel and reaping shortly
    // after does not: `debug block-tunnels` is only consulted on the generic
    // exposure accept path, not on the builtin resumable-shell one, so the
    // client reattaches inside the gap and the reap skips a session that still
    // has an attach. SIGSTOP on the `fabric shell` process does not either: the
    // tunnel client lives in the local daemon, not in the CLI, so freezing the
    // CLI leaves the daemon reconnecting and resuming on its own.
    //
    // Restarting the server daemon is deterministic and needs no timing. The
    // restarted daemon cannot know any session id, which is the same rejection
    // an expired session produces and the same thing a laptop finds after
    // sleeping past the TTL.
    let server_dir = TempDir::new()?;
    let client_dir = TempDir::new()?;
    let server_home = FabricHome::new(server_dir.path());
    let client_home = FabricHome::new(client_dir.path());
    let server = start_shell_server(server_home.clone()).await?;
    let client = FabricNode::start(client_home.clone()).await?;
    trust_peer(
        &server_home,
        &server,
        client.id(),
        Some("client"),
        Some(client.addr()),
    )
    .await?;
    trust_peer(
        &client_home,
        &client,
        server.id(),
        Some("server"),
        Some(server.addr()),
    )
    .await?;

    let mut shell_child = tokio::process::Command::new(fabric_bin())
        .arg("--home")
        .arg(client_home.root())
        .arg("shell")
        .arg("server")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Reap the child on any abnormal exit. A panicking assertion unwinds
        // past the explicit kill, and a leaked `fabric shell` would keep a
        // tunnel session alive on the server for the rest of the run.
        .kill_on_drop(true)
        .spawn()
        .context("failed to spawn resumable fabric shell")?;
    let mut stdin = shell_child.stdin.take().context("shell stdin missing")?;
    let mut stdout = shell_child.stdout.take().context("shell stdout missing")?;
    let mut stderr = shell_child.stderr.take().context("shell stderr missing")?;

    // Mark the PTY so a replacement can be told from a resume.
    stdin
        .write_all(b"MARK=original; printf '%s-%s\n' before restart\n")
        .await?;
    read_until_marker(&mut stdout, b"before-restart").await?;

    // Lose the session for real: the restarted daemon keeps its identity and
    // its allow-list, and has no memory of any session.
    let restarted_at = Instant::now();
    server.shutdown().await?;
    let server = start_shell_server(server_home.clone()).await?;
    trust_peer(
        &client_home,
        &client,
        server.id(),
        Some("server"),
        Some(server.addr()),
    )
    .await?;

    // The loss is reported and the resume is refused: a resume cannot
    // legitimately succeed against a daemon that just lost its session store,
    // so seeing one means the test measured the wrong thing.
    let mut seen = Vec::new();
    read_more_until_marker(&mut stderr, &mut seen, b"remote shell could not resume").await?;
    let reported = String::from_utf8_lossy(&seen).into_owned();
    assert!(
        !reported.contains("session resumed"),
        "session was not actually lost; the client resumed it:\n{reported}"
    );
    assert!(
        reported.contains("expired"),
        "the refusal did not name the expired session:\n{reported}"
    );

    // Then the command stays up and says what it is doing. The stderr pipe
    // closing here is the old behaviour: the client exited instead. The three
    // notices can arrive in one read, so each search covers everything seen.
    read_more_until_marker(&mut stderr, &mut seen, b"starting a new shell")
        .await
        .context("client did not announce a replacement shell")?;
    read_more_until_marker(&mut stderr, &mut seen, b"is ready")
        .await
        .context("client did not announce the replacement shell as ready")?;
    let restart_to_ready = restarted_at.elapsed();

    // The replacement is a fresh PTY: the marker set before the restart is not
    // there. Typing only after "is ready" is what a person does too, since
    // input typed while disconnected is discarded rather than replayed into a
    // shell with a different working directory and history.
    stdin
        .write_all(b"printf 'fresh-%s\n' \"${MARK:-pty}\"; exit 0\n")
        .await?;
    read_until_marker(&mut stdout, b"fresh-pty")
        .await
        .context("the replacement shell did not answer as a fresh PTY")?;
    drop(stdin);

    let status = tokio::time::timeout(Duration::from_secs(30), shell_child.wait())
        .await
        .context("replacement shell did not exit")??;
    assert_eq!(
        status.code(),
        Some(0),
        "exit was not the replacement shell's"
    );
    eprintln!(
        "MEASURE restart_to_replacement_ready_ms={}",
        restart_to_ready.as_millis()
    );

    client.shutdown().await?;
    server.shutdown().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shell_waits_for_its_own_daemon_to_restart_and_starts_a_new_session() -> Result<()> {
    // The other daemon that can go away is the client's own. Its restart
    // closes the local socket the CLI holds with no exit status, and for a
    // moment there is nobody to ask for a replacement: the control socket is
    // gone too. The CLI has to keep asking, once a second, until the daemon is
    // back, and then start a new shell exactly as it does after a remote
    // restart. The server still holds the old session detached; that is the
    // server's business and expires on its own.
    let server_dir = TempDir::new()?;
    let client_dir = TempDir::new()?;
    let server_home = FabricHome::new(server_dir.path());
    let client_home = FabricHome::new(client_dir.path());
    let server = start_shell_server(server_home.clone()).await?;
    let client = FabricNode::start(client_home.clone()).await?;
    trust_peer(
        &server_home,
        &server,
        client.id(),
        Some("client"),
        Some(client.addr()),
    )
    .await?;
    trust_peer(
        &client_home,
        &client,
        server.id(),
        Some("server"),
        Some(server.addr()),
    )
    .await?;

    let mut shell_child = tokio::process::Command::new(fabric_bin())
        .arg("--home")
        .arg(client_home.root())
        .arg("shell")
        .arg("server")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("failed to spawn resumable fabric shell")?;
    let mut stdin = shell_child.stdin.take().context("shell stdin missing")?;
    let mut stdout = shell_child.stdout.take().context("shell stdout missing")?;
    let mut stderr = shell_child.stderr.take().context("shell stderr missing")?;

    stdin
        .write_all(b"MARK=original; printf '%s-%s-%s\n' before local restart\n")
        .await?;
    read_until_marker(&mut stdout, b"before-local-restart").await?;

    // The client's own daemon goes away and comes back with the same identity.
    client.shutdown().await?;
    let mut seen = Vec::new();
    read_more_until_marker(&mut stderr, &mut seen, b"starting a new shell").await?;
    assert!(
        !String::from_utf8_lossy(&seen).contains("session resumed"),
        "the session should have been lost, not resumed:\n{}",
        String::from_utf8_lossy(&seen)
    );
    // Long enough for at least one refused request to the absent daemon.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let client = FabricNode::start(client_home.clone()).await?;
    trust_peer(
        &server_home,
        &server,
        client.id(),
        Some("client"),
        Some(client.addr()),
    )
    .await?;

    read_more_until_marker(&mut stderr, &mut seen, b"is ready")
        .await
        .context("client did not announce the replacement shell as ready")?;
    // Not asserted: whether the client asked before the daemon was back is a
    // race with the restart. Shown so a run can be read.
    eprintln!(
        "client stderr while its daemon restarted:\n{}",
        String::from_utf8_lossy(&seen)
    );
    stdin
        .write_all(b"printf 'fresh-%s\n' \"${MARK:-pty}\"; exit 0\n")
        .await?;
    read_until_marker(&mut stdout, b"fresh-pty")
        .await
        .context("the replacement shell did not answer as a fresh PTY")?;
    drop(stdin);

    let status = tokio::time::timeout(Duration::from_secs(30), shell_child.wait())
        .await
        .context("replacement shell did not exit")??;
    assert_eq!(
        status.code(),
        Some(0),
        "exit was not the replacement shell's"
    );

    client.shutdown().await?;
    server.shutdown().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shell_sigterm_restores_exact_terminal_mode() -> Result<()> {
    let server_dir = TempDir::new()?;
    let client_dir = TempDir::new()?;
    let server_home = FabricHome::new(server_dir.path());
    let client_home = FabricHome::new(client_dir.path());
    let server = start_shell_server(server_home.clone()).await?;
    let client = FabricNode::start(client_home.clone()).await?;
    trust_peer(
        &server_home,
        &server,
        client.id(),
        Some("client"),
        Some(client.addr()),
    )
    .await?;
    trust_peer(
        &client_home,
        &client,
        server.id(),
        Some("server"),
        Some(server.addr()),
    )
    .await?;

    let pair = native_pty_system().openpty(PtySize::default())?;
    let terminal_fd = pair
        .master
        .as_raw_fd()
        .context("pseudo-terminal did not expose a raw fd")?;
    let before = terminal_snapshot(terminal_fd)?;
    let mut command = CommandBuilder::new(fabric_bin());
    command.arg("--home");
    command.arg(client_home.root());
    command.arg("shell");
    command.arg("server");
    let mut child = pair.slave.spawn_command(command)?;
    drop(pair.slave);

    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if terminal_snapshot(terminal_fd)? != before {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .context("fabric shell never entered raw terminal mode")??;

    let pid = child
        .process_id()
        .context("shell child has no process id")?;
    let killed = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
    if killed == -1 {
        return Err(std::io::Error::last_os_error().into());
    }
    wait_for_pty_child(child.as_mut())
        .await
        .context("fabric shell did not terminate after SIGTERM")?;

    let after = terminal_snapshot(terminal_fd)?;
    assert_eq!(
        after, before,
        "fabric shell did not restore the exact pre-existing terminal mode"
    );

    client.shutdown().await?;
    server.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsupervised_restart_preserves_shell_and_exec_in_both_directions() -> Result<()> {
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());
    let _node_a_guard = CliDaemonGuard::new(node_a_home.clone());

    let output = fabric_output(&node_a_home, &["up", "--allow-shell"])?;
    assert_success(&output, "fabric up --allow-shell");
    let node_a_id: iroh::EndpointId = fabric_stdout(&node_a_home, &["id"])?.trim().parse()?;
    let node_a_addr = cli_addr(&node_a_home)?;

    let node_b = FabricNode::start(node_b_home.clone()).await?;
    cli_add_peer(
        &node_a_home,
        node_b.id(),
        "node-b",
        serde_json::to_string(&node_b.addr())?,
    )?;
    wait_for_cli_status(&node_a_home).await?;
    trust_peer_allowing(
        &node_b_home,
        &node_b,
        node_a_id,
        Some("node-a"),
        Some(node_a_addr),
        &["shell", "exec", "echo"],
    )
    .await?;
    wait_for_cli_status(&node_b_home).await?;

    let before = run_shell(
        &node_b_home,
        "node-a",
        "printf 'before-restart\\n'; exit 0\n",
    )?;
    assert_success(&before, "pre-restart shell");
    assert!(
        String::from_utf8_lossy(&before.stdout).contains("before-restart"),
        "stdout was: {}",
        String::from_utf8_lossy(&before.stdout)
    );

    let restart_input = format!(
        "{} --home {} restart\nexit 0\n",
        sh_quote(fabric_bin()),
        sh_quote_path(node_a_home.root())
    );
    let restart = run_shell(&node_b_home, "node-a", &restart_input)?;
    assert_success(&restart, "remote fabric restart");
    assert!(
        String::from_utf8_lossy(&restart.stdout).contains("restart scheduled"),
        "stdout was: {}",
        String::from_utf8_lossy(&restart.stdout)
    );

    wait_for_restart_complete(&node_a_home).await?;
    wait_for_cli_status(&node_a_home).await?;

    let restarted_addr = cli_addr(&node_a_home)?;
    trust_peer_allowing(
        &node_b_home,
        &node_b,
        node_a_id,
        Some("node-a"),
        Some(restarted_addr),
        &["shell", "exec", "echo"],
    )
    .await?;
    let node_b_status = fabric_stdout(&node_b_home, &["status"])?;
    assert!(
        node_b_status.contains("node-a") && node_b_status.contains("reachable"),
        "node B reachability did not recover: {node_b_status}"
    );

    let after = run_shell(
        &node_b_home,
        "node-a",
        "printf 'after-restart\\n'; exit 0\n",
    )?;
    assert_success(&after, "post-restart shell");
    assert!(
        String::from_utf8_lossy(&after.stdout).contains("after-restart"),
        "stdout was: {}",
        String::from_utf8_lossy(&after.stdout)
    );

    let exec_b_to_a = fabric_output(
        &node_b_home,
        &["exec", "node-a", "--", "/usr/bin/printf", "exec-b-to-a"],
    )?;
    assert_success(&exec_b_to_a, "post-restart exec from B to A");
    assert_eq!(exec_b_to_a.stdout, b"exec-b-to-a");

    let shell_a_to_b = run_shell(&node_a_home, "node-b", "printf 'shell-a-to-b\\n'; exit 0\n")?;
    assert_success(&shell_a_to_b, "post-restart shell from A to B");
    assert!(
        String::from_utf8_lossy(&shell_a_to_b.stdout).contains("shell-a-to-b"),
        "stdout was: {}",
        String::from_utf8_lossy(&shell_a_to_b.stdout)
    );

    let exec_a_to_b = fabric_output(
        &node_a_home,
        &["exec", "node-b", "--", "/usr/bin/printf", "exec-a-to-b"],
    )?;
    assert_success(&exec_a_to_b, "post-restart exec from A to B");
    assert_eq!(exec_a_to_b.stdout, b"exec-a-to-b");

    let restart_log = fs::read_to_string(node_a_home.restart_log_path())?;
    assert!(
        restart_log.contains("restart complete"),
        "restart log was: {restart_log}"
    );

    node_b.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_with_shell_grant_runs_remote_shell_and_propagates_exit() -> Result<()> {
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_a = start_shell_server(node_a_home.clone()).await?;
    let node_b = FabricNode::start(node_b_home.clone()).await?;
    trust_peer(
        &node_a_home,
        &node_a,
        node_b.id(),
        Some("node-b"),
        Some(node_b.addr()),
    )
    .await?;
    trust_peer(
        &node_b_home,
        &node_b,
        node_a.id(),
        Some("node-a"),
        Some(node_a.addr()),
    )
    .await?;
    wait_for_cli_status(&node_b_home).await?;

    let output = run_shell(
        &node_b_home,
        "node-a",
        "printf 'fabric-shell-ok\\n'; exit 7\n",
    )?;
    assert_eq!(output.status.code(), Some(7));
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("fabric-shell-ok"),
        "stdout was: {}",
        String::from_utf8_lossy(&output.stdout)
    );

    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_shell_exposes_fabric_marker_env() -> Result<()> {
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_a = start_shell_server(node_a_home.clone()).await?;
    let node_b = FabricNode::start(node_b_home.clone()).await?;
    trust_peer(
        &node_a_home,
        &node_a,
        node_b.id(),
        Some("node-b"),
        Some(node_b.addr()),
    )
    .await?;
    trust_peer(
        &node_b_home,
        &node_b,
        node_a.id(),
        Some("node-a"),
        Some(node_a.addr()),
    )
    .await?;
    wait_for_cli_status(&node_b_home).await?;

    // node_b shells into node_a, so inside node_a's shell FABRIC_SHELL=1 and
    // FABRIC_PEER is node_b's NodeID (the connecting peer).
    let output = run_shell(
        &node_b_home,
        "node-a",
        "printf 'MARK=%s:%s\\n' \"$FABRIC_SHELL\" \"$FABRIC_PEER\"; exit 0\n",
    )?;
    assert_success(&output, "marker-env shell");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let expected = format!("MARK=1:{}", node_b.id());
    assert!(
        stdout.contains(&expected),
        "expected {expected}, stdout was: {stdout}"
    );

    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_false_shell_gate_stays_refused_after_migration() -> Result<()> {
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_b = FabricNode::start(node_b_home.clone()).await?;
    node_a_home.prepare()?;
    fs::write(
        node_a_home.peers_path(),
        format!(
            "allow_shell = false\nallow_exec = false\n\n\
             [[peers]]\nid = \"{}\"\nname = \"node-b\"\nallow = [\"shell\", \"exec\"]\n",
            node_b.id()
        ),
    )?;
    // The compatibility flags cannot override the migrated peer policy.
    let node_a = FabricNode::start_with_daemon_options(
        node_a_home.clone(),
        DaemonOptions {
            allow_shell: true,
            allow_exec: true,
            ..DaemonOptions::default()
        },
    )
    .await?;
    let mut node_a_peers = PeerBook::load(&node_a_home)?;
    node_a_peers.add(node_b.id(), Some("node-b".to_string()), Some(node_b.addr()));
    node_a_peers.save(&node_a_home)?;
    node_a.state().reload_peers().await?;
    trust_peer(
        &node_b_home,
        &node_b,
        node_a.id(),
        Some("node-a"),
        Some(node_a.addr()),
    )
    .await?;
    wait_for_cli_status(&node_b_home).await?;

    let output = run_shell(&node_b_home, "node-a", "exit 0\n")?;
    assert_eq!(output.status.code(), Some(126));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("shell"),
        "stderr was: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let marker = node_a_dir.path().join("exec-must-not-run");
    let marker_arg = marker.to_string_lossy();
    let output = fabric_output(
        &node_b_home,
        &["exec", "node-a", "--", "/usr/bin/touch", &marker_arg],
    )?;
    assert!(
        !output.status.success(),
        "a compatibility flag opened remote exec"
    );
    let exec_stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(126), "stderr: {exec_stderr}");
    assert!(
        exec_stderr.contains("node-a") && exec_stderr.contains("exec"),
        "the refusal did not name the peer and service: {exec_stderr:?}"
    );
    assert!(!marker.exists(), "the refused remote command ran");

    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

/// A per-peer ACL refusal happens before the resumable shell session starts.
/// The local daemon must still send shell frames to the CLI. Otherwise the CLI
/// returns status 1 with no reason, even though the peer is reachable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shell_names_the_peer_and_service_when_the_peer_acl_refuses_it() -> Result<()> {
    let server_dir = TempDir::new()?;
    let client_dir = TempDir::new()?;
    let server_home = FabricHome::new(server_dir.path());
    let client_home = FabricHome::new(client_dir.path());
    let server = start_shell_server(server_home.clone()).await?;
    let client = FabricNode::start(client_home.clone()).await?;

    trust_peer_allowing(
        &server_home,
        &server,
        client.id(),
        Some("client"),
        Some(client.addr()),
        &["echo"],
    )
    .await?;
    trust_peer(
        &client_home,
        &client,
        server.id(),
        Some("server"),
        Some(server.addr()),
    )
    .await?;
    assert_eq!(client.ping("server").await?.bytes, 32);

    let output = run_shell(&client_home, "server", "")?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(126), "stderr: {stderr}");
    assert!(
        stderr.contains("server"),
        "the refusal omitted the peer: {stderr:?}"
    );
    assert!(
        stderr.contains("shell"),
        "the refusal omitted the service: {stderr:?}"
    );

    client.shutdown().await?;
    server.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn untrusted_peer_is_refused_when_another_peer_has_a_shell_grant() -> Result<()> {
    let node_a_dir = TempDir::new()?;
    let node_c_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_c_home = FabricHome::new(node_c_dir.path());

    let node_a = start_shell_server(node_a_home.clone()).await?;
    let node_c = FabricNode::start(node_c_home.clone()).await?;
    trust_peer(
        &node_c_home,
        &node_c,
        node_a.id(),
        Some("node-a"),
        Some(node_a.addr()),
    )
    .await?;
    wait_for_cli_status(&node_c_home).await?;

    let output = run_shell(&node_c_home, "node-a", "echo should-not-run\n")?;
    assert!(
        !output.status.success(),
        "untrusted shell unexpectedly succeeded"
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("should-not-run"),
        "untrusted shell command ran: {}",
        String::from_utf8_lossy(&output.stdout)
    );

    node_c.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

async fn trust_peer(
    home: &FabricHome,
    node: &FabricNode,
    id: iroh::EndpointId,
    name: Option<&str>,
    addr: Option<iroh::EndpointAddr>,
) -> Result<()> {
    trust_peer_allowing(home, node, id, name, addr, &["shell"]).await
}

async fn trust_peer_allowing(
    home: &FabricHome,
    node: &FabricNode,
    id: iroh::EndpointId,
    name: Option<&str>,
    addr: Option<iroh::EndpointAddr>,
    allow: &[&str],
) -> Result<()> {
    let mut peers = PeerBook::load(home)?;
    peers.add_with_allow(
        id,
        name.map(str::to_string),
        addr,
        Some(allow.iter().map(|service| (*service).to_string()).collect()),
    );
    peers.save(home)?;
    node.state().reload_peers().await?;
    Ok(())
}

struct CliDaemonGuard {
    home: FabricHome,
}

impl CliDaemonGuard {
    fn new(home: FabricHome) -> Self {
        Self { home }
    }
}

impl Drop for CliDaemonGuard {
    fn drop(&mut self) {
        let _ = Command::new(fabric_bin())
            .arg("--home")
            .arg(self.home.root())
            .arg("down")
            .output();
    }
}

fn fabric_output(home: &FabricHome, args: &[&str]) -> Result<Output> {
    Command::new(fabric_bin())
        .arg("--home")
        .arg(home.root())
        .args(args)
        .output()
        .context("failed to run fabric")
}

fn fabric_stdout(home: &FabricHome, args: &[&str]) -> Result<String> {
    let output = fabric_output(home, args)?;
    assert_success(&output, &format!("fabric {}", args.join(" ")));
    Ok(String::from_utf8(output.stdout)?)
}

fn assert_success(output: &Output, context: &str) {
    assert!(
        output.status.success(),
        "{context} failed: status={:?}\nstdout={}\nstderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn cli_addr(home: &FabricHome) -> Result<iroh::EndpointAddr> {
    Ok(serde_json::from_str(
        fabric_stdout(home, &["addr"])?.trim(),
    )?)
}

fn cli_add_peer(
    home: &FabricHome,
    id: iroh::EndpointId,
    name: &str,
    addr_json: String,
) -> Result<()> {
    let output = Command::new(fabric_bin())
        .arg("--home")
        .arg(home.root())
        .arg("add")
        .arg(id.to_string())
        .arg(name)
        .arg("--addr-json")
        .arg(addr_json)
        .arg("--allow")
        .arg("shell,exec,echo")
        .output()
        .context("failed to run fabric add")?;
    assert_success(&output, "fabric add");
    Ok(())
}

async fn wait_for_cli_status(home: &FabricHome) -> Result<String> {
    let started = Instant::now();
    loop {
        let output = fabric_output(home, &["status"])?;
        let current;
        if output.status.success() {
            let stdout = String::from_utf8(output.stdout)?;
            return Ok(stdout);
        } else {
            current = format!(
                "status={:?}\nstdout={}\nstderr={}",
                output.status.code(),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        if started.elapsed() > Duration::from_secs(20) {
            bail!("timed out waiting for fabric status; last output: {current}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_for_restart_complete(home: &FabricHome) -> Result<()> {
    let started = Instant::now();
    loop {
        let current = match fs::read_to_string(home.restart_log_path()) {
            Ok(log) if log.contains("restart complete") => return Ok(()),
            Ok(log) => log,
            Err(error) => format!("{error:#}"),
        };
        if started.elapsed() > Duration::from_secs(20) {
            bail!("timed out waiting for restart completion; last log: {current}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Like `read_until_marker`, but on a stream read in several steps: `seen`
/// keeps everything read so far, and a marker that already arrived in an
/// earlier chunk is found there instead of being waited for. A read returns
/// whole chunks, so two notices written microseconds apart land in one read;
/// searching only what arrives after the previous marker missed the second
/// notice on a fast runner and timed out on a line that had already passed.
async fn read_more_until_marker<R: AsyncRead + Unpin>(
    read: &mut R,
    seen: &mut Vec<u8>,
    marker: &[u8],
) -> Result<()> {
    let contains = |buffer: &[u8]| buffer.windows(marker.len()).any(|window| window == marker);
    if contains(seen) {
        return Ok(());
    }
    let result = tokio::time::timeout(Duration::from_secs(30), async {
        let mut chunk = [0u8; 4096];
        loop {
            let count = read.read(&mut chunk).await?;
            if count == 0 {
                bail!(
                    "shell output closed before marker {:?}; output={}",
                    String::from_utf8_lossy(marker),
                    String::from_utf8_lossy(seen)
                );
            }
            seen.extend_from_slice(&chunk[..count]);
            if contains(seen) {
                return Ok(());
            }
        }
    })
    .await;
    match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error),
        Err(_) => bail!(
            "timed out waiting for shell output marker {:?}; output so far={}",
            String::from_utf8_lossy(marker),
            String::from_utf8_lossy(seen)
        ),
    }
}

async fn read_until_marker<R: AsyncRead + Unpin>(read: &mut R, marker: &[u8]) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    let result = tokio::time::timeout(Duration::from_secs(30), async {
        let mut chunk = [0u8; 4096];
        loop {
            let count = read.read(&mut chunk).await?;
            if count == 0 {
                bail!(
                    "shell output closed before marker {:?}; output={}",
                    String::from_utf8_lossy(marker),
                    String::from_utf8_lossy(&output)
                );
            }
            output.extend_from_slice(&chunk[..count]);
            if output.windows(marker.len()).any(|window| window == marker) {
                return Ok(());
            }
        }
    })
    .await;
    match result {
        Ok(Ok(())) => Ok(output),
        Ok(Err(error)) => Err(error),
        Err(_) => bail!(
            "timed out waiting for shell output marker {:?}; output so far={}",
            String::from_utf8_lossy(marker),
            String::from_utf8_lossy(&output)
        ),
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct TerminalSnapshot {
    input: libc::tcflag_t,
    output: libc::tcflag_t,
    control: libc::tcflag_t,
    local: libc::tcflag_t,
    characters: Vec<libc::cc_t>,
    input_speed: libc::speed_t,
    output_speed: libc::speed_t,
}

#[cfg(unix)]
fn terminal_snapshot(fd: std::os::fd::RawFd) -> Result<TerminalSnapshot> {
    let mut termios = std::mem::MaybeUninit::<libc::termios>::uninit();
    let result = unsafe { libc::tcgetattr(fd, termios.as_mut_ptr()) };
    if result == -1 {
        return Err(std::io::Error::last_os_error().into());
    }
    let termios = unsafe { termios.assume_init() };
    Ok(TerminalSnapshot {
        input: termios.c_iflag,
        output: termios.c_oflag,
        control: termios.c_cflag,
        local: termios.c_lflag,
        characters: termios.c_cc.to_vec(),
        input_speed: unsafe { libc::cfgetispeed(&termios) },
        output_speed: unsafe { libc::cfgetospeed(&termios) },
    })
}

/// A timeout around spawn_blocking(child.wait()) cannot cancel that wait:
/// Tokio then waits forever for it while dropping the test runtime. Poll the
/// child instead, and reap it on timeout so CI reports the failing assertion.
#[cfg(unix)]
async fn wait_for_pty_child(
    child: &mut dyn portable_pty::Child,
) -> Result<portable_pty::ExitStatus> {
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if started.elapsed() >= Duration::from_secs(30) {
            child.kill()?;
            child.wait()?;
            bail!("fabric shell did not exit within 30 seconds");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn sh_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn sh_quote_path(path: &Path) -> String {
    sh_quote(&path.display().to_string())
}

/// What a program inside the remote shell writes when it behaves like a
/// terminal multiplexer's attach client: raw termios on the remote pty, then
/// the alternate screen, bracketed paste, mouse and focus reporting,
/// synchronized output, a hidden cursor, the application keypad and a text
/// attribute. It prints a marker with its pid and blocks, so a test can kill
/// it before it cleans anything up, which is what a lost daemon does to it.
#[cfg(unix)]
const INNER_PROGRAM: &[u8] = b"sh -c 'stty raw -echo; printf \"\\033[?1049h\\033[?2004h\\033[?1000h\\033[?1006h\\033[?1004h\\033[?2026h\\033[?25l\\033=\\033[1;31m\"; printf \"INNER-%s-%s-END\\n\" PID $$; exec sleep 60'\n";

/// The bytes the inner program puts on the local terminal, contiguous.
#[cfg(unix)]
const INNER_MODES_SET: &[u8] =
    b"\x1b[?1049h\x1b[?2004h\x1b[?1000h\x1b[?1006h\x1b[?1004h\x1b[?2026h\x1b[?25l\x1b=\x1b[1;31m";

/// Modes the inner program set that no shell prompt touches on its own, so a
/// reset of them after the program died can only have come from the client.
#[cfg(unix)]
const MODES_ONLY_THE_CLIENT_RESETS: &[u16] = &[1049, 1000, 1006, 1004, 2026];

#[cfg(unix)]
struct PtyShell {
    _master: Box<dyn portable_pty::MasterPty + Send>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
    writer: Box<dyn Write + Send>,
    /// Everything the local terminal has received, stdout and stderr alike.
    seen: Arc<Mutex<Vec<u8>>>,
    terminal_fd: std::os::fd::RawFd,
    before: TerminalSnapshot,
}

#[cfg(unix)]
impl PtyShell {
    fn spawn(client_home: &FabricHome, peer: &str) -> Result<Self> {
        let pair = native_pty_system().openpty(PtySize::default())?;
        let terminal_fd = pair
            .master
            .as_raw_fd()
            .context("pseudo-terminal did not expose a raw fd")?;
        let before = terminal_snapshot(terminal_fd)?;
        let mut command = CommandBuilder::new(fabric_bin());
        command.arg("--home");
        command.arg(client_home.root());
        command.arg("shell");
        command.arg(peer);
        let child = pair.slave.spawn_command(command)?;
        drop(pair.slave);
        let mut reader = pair.master.try_clone_reader()?;
        let writer = pair.master.take_writer()?;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(count) => sink.lock().unwrap().extend_from_slice(&chunk[..count]),
                }
            }
        });
        Ok(Self {
            _master: pair.master,
            child,
            writer,
            seen,
            terminal_fd,
            before,
        })
    }

    fn pid(&self) -> Result<libc::pid_t> {
        Ok(self
            .child
            .process_id()
            .context("shell child has no process id")? as libc::pid_t)
    }

    fn seen(&self) -> Vec<u8> {
        self.seen.lock().unwrap().clone()
    }

    /// Index just past the first `marker` at or after `from`, waiting for it.
    async fn wait_for(&self, marker: &[u8], from: usize) -> Result<usize> {
        let started = Instant::now();
        loop {
            let seen = self.seen();
            if let Some(at) = find_from(&seen, marker, from) {
                return Ok(at + marker.len());
            }
            if started.elapsed() > Duration::from_secs(30) {
                bail!(
                    "timed out waiting for {:?} on the terminal; seen={}",
                    String::from_utf8_lossy(marker),
                    String::from_utf8_lossy(&seen)
                );
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// Type the inner program and wait for it to be running with its modes
    /// set. Returns its pid and the index just past its marker.
    async fn start_inner_program(&mut self) -> Result<(libc::pid_t, usize)> {
        self.writer.write_all(INNER_PROGRAM)?;
        self.writer.flush()?;
        // The shell echoes the typed line, which contains "-END" as text, so
        // the pid marker (which the echo cannot contain) is waited for first.
        let digits_at = self.wait_for(b"INNER-PID-", 0).await?;
        let after_marker = self.wait_for(b"-END", digits_at).await?;
        let seen = self.seen();
        let digits = &seen[digits_at..after_marker - b"-END".len()];
        let pid: libc::pid_t = std::str::from_utf8(digits)?.trim().parse()?;
        assert!(
            find_from(&seen, INNER_MODES_SET, 0).is_some(),
            "the inner program's mode sequences did not reach the local terminal as bytes; seen={}",
            String::from_utf8_lossy(&seen)
        );
        Ok((pid, after_marker))
    }

    async fn wait(self) -> Result<(portable_pty::ExitStatus, TerminalSnapshot, Vec<u8>)> {
        // The master stays open until the child has exited on its own: closing
        // it would hang the child up, which is not the exit under test.
        let Self {
            _master,
            mut child,
            writer,
            seen,
            terminal_fd,
            before: _,
        } = self;
        let status = wait_for_pty_child(child.as_mut()).await?;
        // The reader thread drains what the exiting client wrote last.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let after = terminal_snapshot(terminal_fd)?;
        let seen = seen.lock().unwrap().clone();
        drop(writer);
        drop(_master);
        Ok((status, after, seen))
    }
}

#[cfg(unix)]
fn find_from(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from > haystack.len() {
        return None;
    }
    haystack[from..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|at| at + from)
}

#[cfg(unix)]
fn rfind_from(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from > haystack.len() {
        return None;
    }
    haystack[from..]
        .windows(needle.len())
        .rposition(|window| window == needle)
        .map(|at| at + from)
}

/// The last thing done to a private mode after `from`: Some(true) set,
/// Some(false) reset, None untouched.
#[cfg(unix)]
fn last_private_mode_op(seen: &[u8], from: usize, mode: u16) -> Option<bool> {
    let set = rfind_from(seen, format!("\x1b[?{mode}h").as_bytes(), from);
    let reset = rfind_from(seen, format!("\x1b[?{mode}l").as_bytes(), from);
    match (set, reset) {
        (None, None) => None,
        (Some(_), None) => Some(true),
        (None, Some(_)) => Some(false),
        (Some(set), Some(reset)) => Some(set > reset),
    }
}

/// The parameters of the last SGR sequence after `from`, if any.
#[cfg(unix)]
fn last_sgr_params(seen: &[u8], from: usize) -> Option<String> {
    let mut last = None;
    let mut at = from;
    while let Some(start) = find_from(seen, b"\x1b[", at) {
        at = start + 2;
        let body_end = seen[at..]
            .iter()
            .position(|byte| !(byte.is_ascii_digit() || *byte == b';'))
            .map(|len| at + len);
        if let Some(end) = body_end
            && seen[end] == b'm'
        {
            last = Some(String::from_utf8_lossy(&seen[at..end]).into_owned());
        }
    }
    last
}

/// Every mode the inner program set has been put back, whoever did it, and the
/// ones only the client would touch were reset after `from`.
#[cfg(unix)]
fn assert_terminal_put_back(seen: &[u8], from: usize, what: &str) {
    let shown = String::from_utf8_lossy(&seen[from.min(seen.len())..]).replace('\x1b', "\\e");
    for mode in [1049, 2004, 1000, 1006, 1004, 2026] {
        assert_eq!(
            last_private_mode_op(seen, from, mode),
            Some(false),
            "{what}: mode {mode} was not left reset; after the marker: {shown}"
        );
    }
    assert_eq!(
        last_private_mode_op(seen, from, 25),
        Some(true),
        "{what}: the cursor was not shown again; after the marker: {shown}"
    );
    let keypad_application = rfind_from(seen, b"\x1b=", from);
    let keypad_numeric = rfind_from(seen, b"\x1b>", from);
    assert!(
        keypad_numeric > keypad_application,
        "{what}: the keypad was left in application mode; after the marker: {shown}"
    );
    let sgr = last_sgr_params(seen, from);
    assert!(
        sgr.as_deref().is_some_and(|params| params
            .split(';')
            .all(|param| param.is_empty() || param.parse::<u32>() == Ok(0))),
        "{what}: text attributes were left set (last SGR {sgr:?}); after the marker: {shown}"
    );
    for mode in MODES_ONLY_THE_CLIENT_RESETS {
        assert!(
            find_from(seen, format!("\x1b[?{mode}l").as_bytes(), from).is_some(),
            "{what}: no reset of mode {mode} after the marker, so the client did not clean up: {shown}"
        );
    }
}

#[cfg(unix)]
async fn pty_shell_pair() -> Result<(
    TempDir,
    TempDir,
    FabricHome,
    FabricHome,
    FabricNode,
    FabricNode,
)> {
    let server_dir = TempDir::new()?;
    let client_dir = TempDir::new()?;
    let server_home = FabricHome::new(server_dir.path());
    let client_home = FabricHome::new(client_dir.path());
    let server = start_shell_server(server_home.clone()).await?;
    let client = FabricNode::start(client_home.clone()).await?;
    trust_peer(
        &server_home,
        &server,
        client.id(),
        Some("client"),
        Some(client.addr()),
    )
    .await?;
    trust_peer(
        &client_home,
        &client,
        server.id(),
        Some("server"),
        Some(server.addr()),
    )
    .await?;
    Ok((
        server_dir,
        client_dir,
        server_home,
        client_home,
        server,
        client,
    ))
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shell_exit_puts_the_terminal_back_after_a_program_inside_it_died_uncleanly() -> Result<()>
{
    // A program attached inside the remote shell (a multiplexer's attach
    // client, an editor) puts the terminal in front of the person into the
    // alternate screen with mouse reporting and a hidden cursor, and then its
    // daemon goes away and it is killed before it can undo any of that. The
    // remote shell comes back to a prompt; the local terminal is still in
    // those modes, and every mouse movement now arrives as text. The outer
    // client cannot see the inner program die, but it can see what the
    // session did to the terminal, and when the session ends it puts the
    // terminal back, and restores termios exactly as before.
    let (_server_dir, _client_dir, _server_home, client_home, server, client) =
        pty_shell_pair().await?;
    let mut shell = PtyShell::spawn(&client_home, "server")?;
    let before = shell.before.clone();
    let (inner_pid, after_marker) = shell.start_inner_program().await?;

    let killed = unsafe { libc::kill(inner_pid, libc::SIGKILL) };
    assert_eq!(killed, 0, "could not kill the inner program");
    // Back at the remote prompt, with the terminal still polluted. Leave with
    // an explicit status: a bare `exit` would carry the killed program's 137.
    tokio::time::sleep(Duration::from_millis(300)).await;
    shell.writer.write_all(b"exit 0\n")?;
    shell.writer.flush()?;

    let (status, after, seen) = shell.wait().await?;
    assert!(status.success(), "fabric shell exit status: {status:?}");
    assert_eq!(
        after, before,
        "fabric shell did not restore the exact pre-existing terminal mode"
    );
    assert_terminal_put_back(&seen, after_marker, "exit after the inner program died");

    client.shutdown().await?;
    server.shutdown().await?;
    Ok(())
}

/// While the peer is away, the shell says it is waiting for a connection. A
/// roaming peer is not an error, and "peer is offline" read as one while the
/// connection was being re-established.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shell_waiting_for_an_away_peer_says_what_it_waits_for() -> Result<()> {
    let (_server_dir, _client_dir, _server_home, client_home, server, client) =
        pty_shell_pair().await?;
    server.shutdown().await?;
    let mut shell = PtyShell::spawn(&client_home, "server")?;
    let first = shell.wait_for(b"again in", 0).await?;
    shell.wait_for(b"again in", first).await?;
    let seen = String::from_utf8_lossy(&shell.seen()).into_owned();
    assert!(seen.contains("waiting for a connection"), "{seen}");
    assert!(!seen.contains("offline"), "{seen}");
    let pid = shell.pid()?;
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let _ = wait_for_pty_child(shell.child.as_mut()).await;
    client.shutdown().await?;
    Ok(())
}

/// The first session's wait for an away peer has a bound, and ends with a
/// sentence instead of holding the terminal.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shell_gives_up_on_an_away_peer_after_its_bound() -> Result<()> {
    let (_server_dir, _client_dir, _server_home, client_home, server, client) =
        pty_shell_pair().await?;
    server.shutdown().await?;
    let pair = native_pty_system().openpty(PtySize::default())?;
    let mut command = CommandBuilder::new(fabric_bin());
    command.env("FABRIC_SHELL_CONNECT_DEADLINE_SECS", "3");
    command.args(["--home"]);
    command.arg(client_home.root());
    command.args(["shell", "server"]);
    let mut child = pair.slave.spawn_command(command)?;
    drop(pair.slave);
    let mut reader = pair.master.try_clone_reader()?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    std::thread::spawn(move || {
        let mut chunk = [0u8; 4096];
        while let Ok(count) = reader.read(&mut chunk) {
            if count == 0 {
                break;
            }
            sink.lock().unwrap().extend_from_slice(&chunk[..count]);
        }
    });
    let status = wait_for_pty_child(child.as_mut()).await?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let seen = String::from_utf8_lossy(&seen.lock().unwrap()).into_owned();
    assert_eq!(status.exit_code(), 1, "{seen}");
    assert!(
        seen.contains("no connection to \"server\" within 3s"),
        "{seen}"
    );
    drop(pair.master);
    client.shutdown().await?;
    Ok(())
}

/// Ctrl-C ends `fabric shell` while it waits for a peer that is away. The
/// terminal is raw, so the key is a byte rather than a signal, and nothing on
/// the far side reads it during the wait: it used to be forwarded into nothing,
/// and the person could not get out.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ctrl_c_ends_a_shell_waiting_for_an_away_peer() -> Result<()> {
    let (_server_dir, _client_dir, _server_home, client_home, server, client) =
        pty_shell_pair().await?;
    server.shutdown().await?;

    let mut shell = PtyShell::spawn(&client_home, "server")?;
    let before = shell.before.clone();
    // Both the old and the new wait notices end in "again in"; this waits for
    // the daemon to report a wait, whatever it calls it.
    shell.wait_for(b"again in", 0).await?;
    shell.writer.write_all(&[0x03])?;
    shell.writer.flush()?;

    let (status, after, seen) = shell.wait().await?;
    assert_eq!(
        status.exit_code(),
        130,
        "Ctrl-C did not end the wait; seen={}",
        String::from_utf8_lossy(&seen)
    );
    assert_eq!(after, before, "the terminal was not put back exactly");
    client.shutdown().await?;
    Ok(())
}

/// A shell waiting for an away peer starts once the peer is reachable again,
/// even when the peer cannot dial back, as a server cannot reach a roaming
/// laptop.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shell_starts_once_an_away_peer_returns() -> Result<()> {
    let (_server_dir, _client_dir, server_home, client_home, server, client) =
        pty_shell_pair().await?;
    let client_id = client.id();
    server.shutdown().await?;
    // The returning server will not know the client's address, so only the
    // client's own attempts can bring the connection back.
    let mut peers = PeerBook::load(&server_home)?;
    peers.add_with_allow(
        client_id,
        Some("client".to_string()),
        None,
        Some(vec!["shell".to_string()]),
    );
    peers.save(&server_home)?;

    let mut shell = PtyShell::spawn(&client_home, "server")?;
    shell.wait_for(b"again in", 0).await?;
    tokio::time::sleep(Duration::from_secs(15)).await;

    let server = start_shell_server(server_home.clone()).await?;
    let returned = Instant::now();
    trust_peer(
        &client_home,
        &client,
        server.id(),
        Some("server"),
        Some(server.addr()),
    )
    .await?;
    // The echo of the typed line holds the format, never the expanded word.
    shell.writer.write_all(b"printf 'BACK-%s-END\\n' HERE\n")?;
    shell.writer.flush()?;
    while find_from(&shell.seen(), b"BACK-HERE-END", 0).is_none() {
        assert!(
            returned.elapsed() < Duration::from_secs(30),
            "the shell did not start within 30 s of the peer returning; seen={}",
            String::from_utf8_lossy(&shell.seen())
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    shell.writer.write_all(b"exit 0\n")?;
    shell.writer.flush()?;
    let (status, _, _) = shell.wait().await?;
    assert!(status.success(), "{status:?}");
    client.shutdown().await?;
    server.shutdown().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_shell_starts_on_a_terminal_put_back_first() -> Result<()> {
    // The remote daemon restarts while a program inside the shell holds the
    // terminal in the alternate screen with mouse reporting on. The session is
    // lost and the client starts a new shell in the same terminal. That new
    // shell must not start inside the old program's alternate screen with the
    // mouse still reporting: the client resets what the old session set before
    // it announces the loss, and does not reset anything again at the end,
    // because the fresh shell set nothing.
    let (_server_dir, _client_dir, server_home, client_home, server, client) =
        pty_shell_pair().await?;
    let mut shell = PtyShell::spawn(&client_home, "server")?;
    let before = shell.before.clone();
    let (_inner_pid, after_marker) = shell.start_inner_program().await?;

    server.shutdown().await?;
    let server = start_shell_server(server_home.clone()).await?;
    trust_peer(
        &client_home,
        &client,
        server.id(),
        Some("server"),
        Some(server.addr()),
    )
    .await?;

    let announced = shell
        .wait_for(b"starting a new shell", after_marker)
        .await?;
    let seen = shell.seen();
    let notice_at = announced - b"starting a new shell".len();
    assert_terminal_put_back(&seen[..notice_at], after_marker, "loss of the session");
    shell.wait_for(b"is ready", announced).await?;
    shell.writer.write_all(b"exit\n")?;
    shell.writer.flush()?;

    let (status, after, seen) = shell.wait().await?;
    assert!(status.success(), "fabric shell exit status: {status:?}");
    assert_eq!(
        after, before,
        "fabric shell did not restore the exact pre-existing terminal mode"
    );
    let leaves = seen
        .windows(b"\x1b[?1049l".len())
        .filter(|window| *window == b"\x1b[?1049l")
        .count();
    assert_eq!(
        leaves,
        1,
        "the alternate screen was left once for the lost session and never again: {}",
        String::from_utf8_lossy(&seen[after_marker..]).replace('\x1b', "\\e")
    );

    client.shutdown().await?;
    server.shutdown().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signal_ending_the_shell_puts_the_terminal_back_first() -> Result<()> {
    // The client is told to stop (SIGINT from another terminal, SIGTERM from a
    // parent) while the session holds the terminal in the alternate screen. It
    // already restored termios before re-raising the signal; it must also put
    // the emulator back, or the person's terminal stays in the alternate screen
    // with the cursor hidden after the process is gone.
    let (_server_dir, _client_dir, _server_home, client_home, server, client) =
        pty_shell_pair().await?;
    let mut shell = PtyShell::spawn(&client_home, "server")?;
    let before = shell.before.clone();
    let (_inner_pid, after_marker) = shell.start_inner_program().await?;

    let signalled = unsafe { libc::kill(shell.pid()?, libc::SIGINT) };
    assert_eq!(signalled, 0, "could not signal fabric shell");

    let (status, after, seen) = shell.wait().await?;
    assert!(
        !status.success(),
        "fabric shell should have died of the signal: {status:?}"
    );
    assert_eq!(
        after, before,
        "fabric shell did not restore the exact pre-existing terminal mode"
    );
    assert_terminal_put_back(&seen, after_marker, "a signal ending the client");

    client.shutdown().await?;
    server.shutdown().await?;
    Ok(())
}
