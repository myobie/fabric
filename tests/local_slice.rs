use std::{
    ffi::OsStr,
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use fabric::{
    config::{FabricConfig, FabricHome, GitAccess, PeerBook, generate_identity_file},
    control::{ControlRequest, ControlResponse},
    daemon::{DaemonOptions, FabricNode, send_control},
};

#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UnixListener, UnixStream},
    task::JoinHandle,
};

// These tests start real iroh endpoints and daemon tasks; keep the default
// test runner from exercising that transport stack concurrently.
// Each test still creates its Tokio runtime before acquiring the guard, so keep
// worker counts low to avoid starving the one active transport test.
static LOCAL_SLICE_LOCKED: AtomicBool = AtomicBool::new(false);
const FABRIC_COMMAND_TIMEOUT: Duration = Duration::from_secs(20);
const LOCAL_IO_TIMEOUT: Duration = Duration::from_secs(60);
const LARGE_PAYLOAD_TIMEOUT: Duration = Duration::from_secs(60);
const LOCAL_SLICE_SETTLE: Duration = Duration::from_millis(500);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_activation_retires_old_transport_and_dials_preserving_policy_and_exposures()
-> Result<()> {
    use fabric::runtime_peers::{Operation, Request, Transaction};
    let _guard = local_slice_guard().await;
    let server_dir = TempDir::new()?;
    let client_dir = TempDir::new()?;
    let server_home = FabricHome::new(server_dir.path());
    let client_home = FabricHome::new(client_dir.path());
    server_home.prepare()?;
    let historical_audit = fabric::audit::Record::AuditLoss {
        time: "2026-01-01T00:00:00Z".into(),
        count: 7,
        first_time: "2026-01-01T00:00:00Z".into(),
        last_time: "2026-01-01T00:00:00Z".into(),
    };
    let mut historical_line = fabric::audit::encode(&historical_audit)?;
    historical_line.push(b'\n');
    fs::write(server_home.root().join("audit.jsonl"), historical_line)?;
    let options = DaemonOptions {
        runtime_peers: true,
        ..DaemonOptions::default()
    };
    let server = FabricNode::start_with_daemon_options(server_home.clone(), options).await?;
    let client = FabricNode::start_with_daemon_options(
        client_home.clone(),
        DaemonOptions {
            server_session_max_total: Some(1),
            server_session_max_per_peer: Some(1),
            ..DaemonOptions::default()
        },
    )
    .await?;
    trust_peer_allowing(
        &server_home,
        &server,
        client.id(),
        Some("client"),
        Some(client.addr()),
        &["tcp-echo", "echo"],
    )
    .await?;
    trust_peer_allowing(
        &client_home,
        &client,
        server.id(),
        Some("server"),
        Some(server.addr()),
        &["echo", "outgoing"],
    )
    .await?;
    let (backend, _, service) = spawn_tcp_echo_service().await?;
    client.expose_tcp("outgoing", backend.clone()).await?;
    server.expose_tcp("tcp-echo", backend.clone()).await?;
    server
        .expose_tcp_ephemeral("ephemeral-echo", backend)
        .await?;
    let static_before = fs::read(server_home.peers_path())?;
    let runtime_peer = iroh::SecretKey::generate().public();
    let revoked_peer = iroh::SecretKey::generate().public();
    let ControlResponse::RuntimePeers { reply } = send_control(
        &server_home,
        ControlRequest::RuntimePeers {
            request: Request::List { cursor: None },
        },
    )
    .await?
    else {
        bail!("expected policy revision")
    };
    let revision = reply.snapshot.context("initial policy")?.policy_revision;
    let transaction = Transaction {
        owner: "identity-proof".into(),
        request_id: "preserved-receipt".into(),
        expected_revision: revision,
        operations: vec![
            Operation::AddPeer {
                node_id: runtime_peer,
                name: Some("runtime".into()),
                direction: None,
                addr: None,
            },
            Operation::SetGrants {
                node_id: runtime_peer,
                grants: vec!["echo".into()],
            },
            Operation::AddPeer {
                node_id: revoked_peer,
                name: None,
                direction: None,
                addr: None,
            },
        ],
    };
    let response = send_control(
        &server_home,
        ControlRequest::RuntimePeers {
            request: Request::Batch {
                transaction: transaction.clone(),
            },
        },
    )
    .await?;
    let ControlResponse::RuntimePeers { reply } = response else {
        bail!("expected runtime reply")
    };
    assert!(reply.error.is_none(), "{:?}", reply.error);
    let revoke = Transaction {
        owner: "identity-proof".into(),
        request_id: "preserved-revocation".into(),
        expected_revision: revision + 1,
        operations: vec![Operation::RemovePeer {
            node_id: revoked_peer,
        }],
    };
    let ControlResponse::RuntimePeers { reply } = send_control(
        &server_home,
        ControlRequest::RuntimePeers {
            request: Request::Batch {
                transaction: revoke.clone(),
            },
        },
    )
    .await?
    else {
        bail!("expected revoke reply")
    };
    assert!(reply.error.is_none(), "{:?}", reply.error);
    let receipt_before = serde_json::to_value(&reply.mutation)?;
    let prepared = fabric::identity::prepare(&server_home)?;
    // Peers publish the new public identity before activation; old stays live.
    trust_peer_allowing(
        &client_home,
        &client,
        prepared.next,
        Some("next"),
        None,
        &["echo", "outgoing"],
    )
    .await?;
    let old_addr = server.addr();
    let dial = client
        .dial_tcp("server", "tcp-echo", "127.0.0.1:0".into())
        .await?;
    let mut stream = TcpStream::connect(&dial).await?;
    stream.write_all(b"before").await?;
    let mut before = [0; 6];
    tokio::time::timeout(LOCAL_IO_TIMEOUT, stream.read_exact(&mut before))
        .await
        .context("initial incoming echo timed out")??;
    assert_eq!(&before, b"before");
    // A local declaration bound to the old local identity must not be restored.
    let outgoing_addr = server
        .dial_tcp("client", "outgoing", "127.0.0.1:0".into())
        .await?;
    let mut outgoing = TcpStream::connect(&outgoing_addr).await?;
    outgoing.write_all(b"held").await?;
    let mut held = [0; 4];
    tokio::time::timeout(LOCAL_IO_TIMEOUT, outgoing.read_exact(&mut held))
        .await
        .context("initial outgoing echo timed out")??;
    assert_eq!(&held, b"held");
    let mut queued = TcpStream::connect(&outgoing_addr).await?;
    queued.write_all(b"queued").await?;
    let mut queued_byte = [0];
    assert!(
        tokio::time::timeout(Duration::from_millis(200), queued.read(&mut queued_byte))
            .await
            .is_err(),
        "second outgoing dial was not queued behind the one-session cap"
    );
    assert!(!FabricConfig::load(&server_home)?.dials().is_empty());
    send_control(
        &server_home,
        ControlRequest::IdentitySnapshot {
            current: prepared.current,
            next: prepared.next,
        },
    )
    .await?;
    let withdrawal = server.unexpose("tcp-echo").await.unwrap_err();
    assert_eq!(
        fabric::error::code_of(&withdrawal),
        fabric::error::ErrorCode::IdentityBusy
    );
    server.shutdown().await?;
    let activation = fabric::identity::activate(&server_home, prepared.current, prepared.next)?;
    // The original daemon has stopped before the authoritative key rename.
    let mut byte = [0];
    // The peer's local listener may retain its socket while retrying the now
    // retired remote identity; it must not receive data from the old endpoint.
    let closed = tokio::time::timeout(Duration::from_millis(300), stream.read(&mut byte)).await;
    assert!(
        !matches!(closed, Ok(Ok(n)) if n > 0),
        "old tunnel remained usable"
    );
    for pending in [&mut outgoing, &mut queued] {
        let closed = tokio::time::timeout(Duration::from_secs(5), pending.read(&mut byte))
            .await
            .context("old outgoing/queued tunnel did not close")?;
        assert!(
            matches!(closed, Ok(0) | Err(_)),
            "old outgoing or queued dial survived shutdown"
        );
    }
    // Start through the same fresh-construction path as the restart helper.
    let server = FabricNode::start_with_daemon_options(
        server_home.clone(),
        DaemonOptions {
            runtime_peers: true,
            ..DaemonOptions::default()
        },
    )
    .await?;
    assert_eq!(server.id(), prepared.next);
    wait_for_status(&server_home).await?;
    assert!(FabricConfig::load(&server_home)?.dials().is_empty());
    assert_eq!(fs::read(server_home.peers_path())?, static_before);
    let response = send_control(
        &server_home,
        ControlRequest::RuntimePeers {
            request: Request::Batch {
                transaction: revoke,
            },
        },
    )
    .await?;
    let ControlResponse::RuntimePeers { reply } = response else {
        bail!("expected replay reply")
    };
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(serde_json::to_value(reply.mutation)?, receipt_before);
    let ControlResponse::RuntimePeers { reply } = send_control(
        &server_home,
        ControlRequest::RuntimePeers {
            request: Request::List { cursor: None },
        },
    )
    .await?
    else {
        bail!("expected policy snapshot")
    };
    let snapshot = reply.snapshot.context("effective policy")?;
    assert!(
        snapshot
            .peers
            .iter()
            .any(|peer| peer.node_id == runtime_peer && peer.services.contains_key("echo"))
    );
    assert!(
        !snapshot
            .peers
            .iter()
            .any(|peer| peer.node_id == revoked_peer)
    );
    let ControlResponse::Status {
        exposed_protocols, ..
    } = send_control(&server_home, ControlRequest::Status).await?
    else {
        bail!("expected status")
    };
    assert!(
        exposed_protocols
            .iter()
            .any(|protocol| protocol == "tcp-echo")
    );
    assert!(
        exposed_protocols
            .iter()
            .any(|protocol| protocol == "ephemeral-echo")
    );
    let audit = fabric::audit::read(server_home.root(), None, None)?;
    assert!(
        audit
            .records
            .iter()
            .any(|record| matches!(record, fabric::audit::Record::AuditLoss { count: 7, .. }))
    );
    // Address hints for the old public key cannot connect to the replacement.
    let probe = iroh::Endpoint::builder(iroh::endpoint::presets::N0)
        .secret_key(fabric::config::load_or_create_identity(&client_home)?)
        .bind()
        .await?;
    assert!(!matches!(
        tokio::time::timeout(
            Duration::from_secs(2),
            probe.connect(old_addr, b"fabric/mux/2")
        )
        .await,
        Ok(Ok(_))
    ));
    probe.close().await;
    trust_peer_allowing(
        &client_home,
        &client,
        server.id(),
        Some("next"),
        Some(server.addr()),
        &["echo", "outgoing"],
    )
    .await?;
    let new_dial = client
        .dial_tcp("next", "tcp-echo", "127.0.0.1:0".into())
        .await?;
    let mut fresh = TcpStream::connect(new_dial).await?;
    fresh.write_all(b"after").await?;
    let mut after = [0; 5];
    tokio::time::timeout(LOCAL_IO_TIMEOUT, fresh.read_exact(&mut after))
        .await
        .context("replacement incoming echo timed out")??;
    assert_eq!(&after, b"after");
    drop(activation);
    server.shutdown().await?;
    let server = FabricNode::start_with_daemon_options(
        server_home.clone(),
        DaemonOptions {
            runtime_peers: true,
            ..DaemonOptions::default()
        },
    )
    .await?;
    let ControlResponse::Status {
        exposed_protocols, ..
    } = wait_for_status(&server_home).await?
    else {
        bail!("expected ordinary restart status")
    };
    assert!(
        exposed_protocols
            .iter()
            .any(|protocol| protocol == "tcp-echo")
    );
    assert!(
        !exposed_protocols
            .iter()
            .any(|protocol| protocol == "ephemeral-echo"),
        "activation made an ephemeral exposure permanent"
    );
    assert!(
        !server_home.root().join("identity.exposures").exists(),
        "replacement startup did not consume the one-start handoff"
    );
    server.shutdown().await?;
    client.shutdown().await?;
    service.abort();
    Ok(())
}

/// The #304 workload: ten batches of twenty fresh HTTP connections through
/// one dial listener. A successful bind must not conceal admission failures.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_dial_serves_all_two_hundred_fanout_requests() -> Result<()> {
    let _guard = local_slice_guard().await;
    tcp_dial_fanout(DaemonOptions::default(), &[20; 10], 1).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_dial_queues_sixty_four_connections_above_a_custom_server_cap() -> Result<()> {
    let _guard = local_slice_guard().await;
    tcp_dial_fanout(
        DaemonOptions {
            server_session_max_total: Some(4),
            server_session_max_per_peer: Some(2),
            ..DaemonOptions::default()
        },
        &[64],
        1,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_dial_queues_competing_dialers_at_the_total_server_cap() -> Result<()> {
    let _guard = local_slice_guard().await;
    tcp_dial_fanout(
        DaemonOptions {
            server_session_max_total: Some(2),
            server_session_max_per_peer: Some(2),
            ..DaemonOptions::default()
        },
        &[32],
        2,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_dial_queue_timeout_survives_restart_and_updates_the_live_listener() -> Result<()> {
    let _guard = local_slice_guard().await;
    let server_dir = TempDir::new()?;
    let client_dir = TempDir::new()?;
    let server_home = FabricHome::new(server_dir.path());
    let client_home = FabricHome::new(client_dir.path());
    let server = FabricNode::start_with_daemon_options(
        server_home.clone(),
        DaemonOptions {
            server_session_max_total: Some(1),
            server_session_max_per_peer: Some(1),
            ..DaemonOptions::default()
        },
    )
    .await
    .context("start queue-timeout test server")?;
    let client = FabricNode::start(client_home.clone())
        .await
        .context("start initial client")?;
    trust_peer_allowing(
        &server_home,
        &server,
        client.id(),
        Some("client"),
        Some(client.addr()),
        &["tcp-echo"],
    )
    .await
    .context("trust initial client at server")?;
    trust_peer_allowing(
        &client_home,
        &client,
        server.id(),
        Some("server"),
        Some(server.addr()),
        &[],
    )
    .await
    .context("trust server at initial client")?;
    let (echo_addr, _, service) = spawn_tcp_echo_service()
        .await
        .context("start TCP echo backend")?;
    server
        .expose_tcp("tcp-echo", echo_addr)
        .await
        .context("expose TCP echo backend")?;
    let addr = run_fabric(
        &client_home,
        &[
            "dial",
            "server",
            "tcp-echo",
            "--tcp",
            "127.0.0.1:0",
            "--queue-timeout",
            "0.15",
        ],
    )?;
    assert_eq!(
        FabricConfig::load(&client_home)?.dials()[0]
            .options
            .queue_timeout_ms,
        150
    );
    client
        .shutdown()
        .await
        .context("stop client before listener restore")?;
    let client = FabricNode::start(client_home.clone())
        .await
        .context("restart client and restore TCP listener")?;
    trust_peer_allowing(
        &server_home,
        &server,
        client.id(),
        Some("client"),
        Some(client.addr()),
        &["tcp-echo"],
    )
    .await
    .context("refresh client address at server after restart")?;
    // fabric#321 tracks a candidate duplicate-mux replacement between Ready
    // and Hello. Permit one first-connect retry after restart only for EOF or
    // reset before any response byte; later streams remain strict. Keep the
    // original three-second deadline across both attempts and count any retry.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let payload = b"hold-capacity";
    let mut first_retry = false;
    let mut live = loop {
        let mut stream = tokio::time::timeout_at(deadline, TcpStream::connect(&addr))
            .await
            .context("initial restored TCP connect deadline")?
            .context("initial restored TCP connect")?;
        let mut response = vec![0; payload.len()];
        let mut received = 0;
        let result: std::io::Result<()> = tokio::time::timeout_at(deadline, async {
            stream.write_all(payload).await?;
            while received < response.len() {
                let count = stream.read(&mut response[received..]).await?;
                if count == 0 {
                    return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
                }
                received += count;
            }
            Ok(())
        })
        .await
        .context("initial restored TCP round-trip deadline")?;
        match result {
            Ok(()) => {
                assert_eq!(response, payload);
                break stream;
            }
            Err(error)
                if !first_retry
                    && received == 0
                    && matches!(
                        error.kind(),
                        std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                    ) =>
            {
                first_retry = true;
                // Direct stderr bypasses libtest's capture of passing tests.
                std::io::Write::write_fmt(
                    &mut std::io::stderr().lock(),
                    format_args!(
                        "fabric#321: retrying initial restored TCP connection once after zero-byte {error}\n"
                    ),
                )?;
            }
            Err(error) => return Err(error).context("initial restored TCP round trip"),
        }
    };

    for (seconds, expected_ms) in [("0.15", 150), ("0.30", 300)] {
        if expected_ms == 300 {
            assert_eq!(
                run_fabric(
                    &client_home,
                    &[
                        "dial",
                        "server",
                        "tcp-echo",
                        "--tcp",
                        &addr,
                        "--queue-timeout",
                        seconds
                    ]
                )?,
                addr
            );
        }
        let started = Instant::now();
        let mut waiting = TcpStream::connect(&addr)
            .await
            .with_context(|| format!("connect capacity waiter at {expected_ms}ms timeout"))?;
        waiting
            .write_all(b"must-not-reach-service")
            .await
            .with_context(|| format!("write capacity waiter at {expected_ms}ms timeout"))?;
        let mut byte = [0];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), waiting.read(&mut byte))
                .await
                .with_context(|| format!("capacity waiter deadline at {expected_ms}ms timeout"))?
                .with_context(|| format!("read capacity refusal at {expected_ms}ms timeout"))?,
            0,
            "a full remote cap must expire with EOF"
        );
        assert!(
            started.elapsed() >= Duration::from_millis(expected_ms - 25),
            "capacity was refused before the queue deadline"
        );
        assert_eq!(
            FabricConfig::load(&client_home)?.dials()[0]
                .options
                .queue_timeout_ms,
            expected_ms
        );
        tokio::time::timeout(
            Duration::from_secs(3),
            tcp_stream_round_trip(&mut live, b"still-live"),
        )
        .await
        .with_context(|| format!("admitted stream deadline after {expected_ms}ms waiter"))?
        .with_context(|| format!("admitted stream round trip after {expected_ms}ms waiter"))?;
    }
    drop(live);
    client.shutdown().await.context("stop restored client")?;
    server
        .shutdown()
        .await
        .context("stop queue-timeout test server")?;
    service.abort();
    Ok(())
}

async fn tcp_dial_fanout(
    options: DaemonOptions,
    batches: &[usize],
    client_count: usize,
) -> Result<()> {
    let server_dir = TempDir::new()?;
    let server_home = FabricHome::new(server_dir.path());
    let server = FabricNode::start_with_daemon_options(server_home.clone(), options).await?;
    let mut clients = Vec::new();
    for i in 0..client_count {
        let dir = TempDir::new()?;
        let home = FabricHome::new(dir.path());
        let client = FabricNode::start(home.clone()).await?;
        trust_peer_allowing(
            &server_home,
            &server,
            client.id(),
            Some(&format!("client-{i}")),
            Some(client.addr()),
            &["web"],
        )
        .await?;
        trust_peer_allowing(
            &home,
            &client,
            server.id(),
            Some("server"),
            Some(server.addr()),
            &[],
        )
        .await?;
        clients.push((dir, client));
    }
    let http = TcpListener::bind("127.0.0.1:0").await?;
    let http_addr = http.local_addr()?.to_string();
    let requests_served = Arc::new(AtomicUsize::new(0));
    let service = tokio::spawn({
        let requests_served = requests_served.clone();
        async move {
            while let Ok((mut stream, _)) = http.accept().await {
                let requests_served = requests_served.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    loop {
                        let mut byte = [0];
                        if stream.read_exact(&mut byte).await.is_err() {
                            return;
                        }
                        request.push(byte[0]);
                        if request.ends_with(b"\r\n\r\n") {
                            break;
                        }
                        if request.len() > 4096 {
                            return;
                        }
                    }
                    requests_served.fetch_add(1, Ordering::SeqCst);
                    let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n",
                    )
                    .await;
                    let _ = stream.shutdown().await;
                });
            }
        }
    });
    server.expose_tcp("web", http_addr).await?;
    let mut addrs = Vec::new();
    for (_, client) in &clients {
        addrs.push(
            client
                .dial_tcp("server", "web", "127.0.0.1:0".into())
                .await?,
        );
    }
    let mut successes = 0;
    let started = Instant::now();
    for (batch, &count) in batches.iter().enumerate() {
        let barrier = Arc::new(tokio::sync::Barrier::new(count * client_count));
        let mut requests = tokio::task::JoinSet::new();
        for addr in &addrs {
            for _ in 0..count {
                let addr = addr.clone();
                let barrier = barrier.clone();
                requests.spawn(async move {
                    barrier.wait().await;
                    tokio::time::timeout(Duration::from_secs(30), async {
                        let mut stream = TcpStream::connect(addr).await?;
                        stream
                        .write_all(
                            b"GET /small HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                        )
                        .await?;
                        let mut byte = [0];
                        stream.read_exact(&mut byte).await?;
                        anyhow::ensure!(byte[0] == b'H', "unexpected first response byte");
                        Ok::<_, anyhow::Error>(())
                    })
                    .await
                    .map(|result| result.is_ok())
                    .unwrap_or(false)
                });
            }
        }
        let mut ok = 0;
        while let Some(result) = requests.join_next().await {
            ok += usize::from(result?);
        }
        eprintln!(
            "fanout batch {batch}: {ok}/{} first bytes",
            count * client_count
        );
        successes += ok;
    }
    let expected: usize = batches.iter().sum::<usize>() * client_count;
    eprintln!(
        "fanout total: {successes}/{expected} in {:?}",
        started.elapsed()
    );
    for (_, client) in clients {
        client.shutdown().await?;
    }
    server.shutdown().await?;
    service.abort();
    assert_eq!(successes, expected, "every request must get a first byte");
    assert_eq!(
        requests_served.load(Ordering::SeqCst),
        expected,
        "admission retries must not duplicate application requests"
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn git_clone_push_and_revocation_use_exact_repository_grants() -> Result<()> {
    let _guard = local_slice_guard().await;
    let server_dir = TempDir::new()?;
    let client_dir = TempDir::new()?;
    let source_dir = TempDir::new()?;
    let clone_root = TempDir::new()?;
    let helper_dir = TempDir::new()?;
    let remote = server_dir.path().join("garden.git");
    let source = source_dir.path();
    let clone = clone_root.path().join("clone");

    git_ok(None, &["init", "--bare", remote.to_str().unwrap()])?;
    git_ok(Some(&remote), &["symbolic-ref", "HEAD", "refs/heads/main"])?;
    git_ok(Some(source), &["init"])?;
    git_ok(Some(source), &["config", "user.name", "Fabric Test"])?;
    git_ok(
        Some(source),
        &["config", "user.email", "fabric@example.invalid"],
    )?;
    let large = (0..(256 * 1024))
        .map(|offset| (offset % 251) as u8)
        .collect::<Vec<_>>();
    fs::write(source.join("large.bin"), &large)?;
    fs::write(source.join("README.md"), b"first\n")?;
    git_ok(Some(source), &["add", "."])?;
    git_ok(Some(source), &["commit", "-m", "First"])?;
    git_ok(
        Some(source),
        &["remote", "add", "origin", remote.to_str().unwrap()],
    )?;
    git_ok(Some(source), &["push", "origin", "HEAD:refs/heads/main"])?;
    let initial = git_ok(Some(source), &["rev-parse", "HEAD"])?;

    let server_home = FabricHome::new(server_dir.path());
    let client_home = FabricHome::new(client_dir.path());
    let server = FabricNode::start(server_home.clone()).await?;
    let client = FabricNode::start(client_home.clone()).await?;

    let mut server_book = PeerBook::load(&server_home)?;
    server_book.add_with_allow(
        client.id(),
        Some("client".into()),
        Some(client.addr()),
        Some(vec!["echo".into()]),
    );
    server_book.share_git_remote("garden", remote.clone())?;
    server_book.grant_git_remote("garden", "client", GitAccess::Read)?;
    server_book.save(&server_home)?;
    server.state().reload_peers().await?;

    let mut client_book = PeerBook::load(&client_home)?;
    client_book.add_with_allow(
        server.id(),
        Some("server".into()),
        Some(server.addr()),
        Some(vec!["echo".into()]),
    );
    client_book.save(&client_home)?;
    client.state().reload_peers().await?;

    assert_eq!(client.ping("server").await?.bytes, 32);

    let helper = helper_dir.path().join("git-remote-fabric");
    symlink(fabric_bin(), &helper)?;
    let mut paths = vec![helper_dir.path().to_path_buf()];
    if let Some(inherited) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&inherited));
    }
    let path = std::env::join_paths(paths)?;
    let fabric_env = [
        ("FABRIC_HOME", client_home.root().as_os_str()),
        ("PATH", path.as_os_str()),
        ("GIT_TERMINAL_PROMPT", OsStr::new("0")),
    ];

    let cloned = run_git_process(
        None,
        &["clone", "fabric://server/garden", clone.to_str().unwrap()],
        &fabric_env,
    )?;
    assert_process_ok("fabric clone", &cloned)?;
    assert_eq!(git_ok(Some(&clone), &["rev-parse", "HEAD"])?, initial);
    assert_eq!(fs::read(clone.join("large.bin"))?, large);
    assert_eq!(
        client.state().peer_connection_count().await,
        1,
        "echo and Git must share one generation-aware peer connection"
    );

    git_ok(Some(&clone), &["config", "user.name", "Fabric Test"])?;
    git_ok(
        Some(&clone),
        &["config", "user.email", "fabric@example.invalid"],
    )?;
    fs::write(clone.join("README.md"), b"second\n")?;
    git_ok(Some(&clone), &["add", "README.md"])?;
    git_ok(Some(&clone), &["commit", "-m", "Second"])?;
    let second = git_ok(Some(&clone), &["rev-parse", "HEAD"])?;
    let marker = remote.join("fabric-hook-ran");
    let hook = remote.join("hooks/pre-receive");
    fs::write(
        &hook,
        b"#!/bin/sh\ntest \"$FABRIC_GIT_REMOTE\" = garden || exit 90\ntest \"$FABRIC_GIT_ACCESS\" = write || exit 91\ntest -n \"$FABRIC_PEER\" || exit 92\nprintf ran > \"$GIT_DIR/fabric-hook-ran\"\n",
    )?;
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755))?;

    let denied = run_git_process(
        Some(&clone),
        &["push", "origin", "HEAD:refs/heads/main"],
        &fabric_env,
    )?;
    assert!(!denied.status.success(), "a read grant allowed a push");
    let denial = String::from_utf8_lossy(&denied.stderr);
    assert!(
        denial.contains("did not grant write access"),
        "the denial was not actionable: {denial}"
    );
    assert_eq!(git_bare_head(&remote)?, initial);
    assert!(!marker.exists(), "a denied push started Git or its hook");

    let mut server_book = PeerBook::load(&server_home)?;
    server_book.grant_git_remote("garden", "client", GitAccess::Write)?;
    server_book.save(&server_home)?;
    server.state().reload_peers().await?;
    let pushed = run_git_process(
        Some(&clone),
        &["push", "origin", "HEAD:refs/heads/main"],
        &fabric_env,
    )?;
    assert_process_ok("granted fabric push", &pushed)?;
    assert_eq!(git_bare_head(&remote)?, second);
    assert_eq!(fs::read(&marker)?, b"ran");

    let mut server_book = PeerBook::load(&server_home)?;
    server_book.revoke_git_remote("garden", "client", GitAccess::Write)?;
    server_book.save(&server_home)?;
    server.state().reload_peers().await?;
    fs::write(clone.join("README.md"), b"third\n")?;
    git_ok(Some(&clone), &["add", "README.md"])?;
    git_ok(Some(&clone), &["commit", "-m", "Third"])?;
    let revoked = run_git_process(
        Some(&clone),
        &["push", "origin", "HEAD:refs/heads/main"],
        &fabric_env,
    )?;
    assert!(
        !revoked.status.success(),
        "a revoked write grant still pushed"
    );
    assert_eq!(git_bare_head(&remote)?, second);

    client.shutdown().await?;
    server.shutdown().await?;
    Ok(())
}

struct LocalSliceGuard;

impl Drop for LocalSliceGuard {
    fn drop(&mut self) {
        LOCAL_SLICE_LOCKED.store(false, Ordering::Release);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_expose_dial_round_trips_and_acl_rejects_unknown_node() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_c_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());
    let node_c_home = FabricHome::new(node_c_dir.path());

    let node_a = FabricNode::start(node_a_home.clone()).await?;
    let node_b = FabricNode::start(node_b_home.clone()).await?;
    let node_c = FabricNode::start(node_c_home.clone()).await?;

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
    trust_peer(
        &node_c_home,
        &node_c,
        node_a.id(),
        Some("node-a"),
        Some(node_a.addr()),
    )
    .await?;

    let echo_socket = node_a_dir.path().join("echo.sock");
    let echo_hits = Arc::new(AtomicUsize::new(0));
    let echo_task = spawn_echo_service(&echo_socket, echo_hits.clone()).await?;
    node_a.expose("pty-view", echo_socket).await?;

    let dial_socket = node_b.dial("node-a", "pty-view").await?;
    let payload = b"pty-view bytes through fabric";
    let response = unix_round_trip(&dial_socket, payload).await?;
    assert_eq!(response, payload);
    assert_eq!(echo_hits.load(Ordering::SeqCst), 1);

    let ping = node_b.ping("node-a").await?;
    assert_eq!(ping.bytes, 32);

    let unauthorized_socket = node_c.dial("node-a", "pty-view").await?;
    let unauthorized = tokio::time::timeout(
        Duration::from_secs(5),
        unix_round_trip(&unauthorized_socket, b"not trusted"),
    )
    .await;
    assert!(
        !matches!(unauthorized, Ok(Ok(_))),
        "unauthorized node unexpectedly reached the exposed service"
    );
    assert_eq!(
        echo_hits.load(Ordering::SeqCst),
        1,
        "unauthorized node reached node A's local service"
    );

    let rejected_ping = node_c.ping("node-a").await;
    assert!(
        rejected_ping.is_err(),
        "unauthorized node unexpectedly reached the built-in echo"
    );

    trust_peer(
        &node_a_home,
        &node_a,
        node_c.id(),
        Some("node-c"),
        Some(node_c.addr()),
    )
    .await?;
    let trusted_later_ping = node_c.ping("node-a").await?;
    assert_eq!(trusted_later_ping.bytes, 32);

    echo_task.abort();
    node_c.shutdown().await?;
    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generic_tunnel_survives_transport_reconnect_without_reopening_local_service() -> Result<()>
{
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_a = FabricNode::start(node_a_home.clone()).await?;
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

    let echo_socket = node_a_dir.path().join("echo.sock");
    let echo_hits = Arc::new(AtomicUsize::new(0));
    let echo_task = spawn_echo_service(&echo_socket, echo_hits.clone()).await?;
    node_a.expose("pty-view", echo_socket).await?;

    let dial_socket = node_b.dial("node-a", "pty-view").await?;
    let mut stream = UnixStream::connect(&dial_socket).await?;

    stream_round_trip(&mut stream, b"before-drop").await?;

    run_fabric(&node_a_home, &["debug", "block-tunnels"])?;
    run_fabric(&node_a_home, &["debug", "drop-tunnels"])?;
    stream.write_all(b"during-drop").await?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    run_fabric(&node_a_home, &["debug", "unblock-tunnels"])?;

    tokio::time::timeout(LOCAL_IO_TIMEOUT, read_expected(&mut stream, b"during-drop"))
        .await
        .context("generic reconnect payload timed out")??;
    stream_round_trip(&mut stream, b"after-drop").await?;
    assert_eq!(
        echo_hits.load(Ordering::SeqCst),
        1,
        "reconnect should keep the exposed Unix service connection alive"
    );

    echo_task.abort();
    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generic_tunnel_survives_client_endpoint_recycle_without_process_restart() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_a = FabricNode::start(node_a_home.clone()).await?;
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

    let node_b_id = node_b.id();
    let echo_socket = node_a_dir.path().join("echo.sock");
    let echo_hits = Arc::new(AtomicUsize::new(0));
    let echo_task = spawn_echo_service(&echo_socket, echo_hits.clone()).await?;
    node_a.expose("pty-view", echo_socket).await?;

    let dial_socket = node_b.dial("node-a", "pty-view").await?;
    let mut stream = UnixStream::connect(&dial_socket).await?;
    stream_round_trip(&mut stream, b"before-recycle").await?;

    send_control(&node_b_home, ControlRequest::RecycleEndpoint).await?;
    assert_eq!(
        node_b.id(),
        node_b_id,
        "endpoint recycle must preserve NodeID"
    );

    stream.write_all(b"during-recycle").await?;
    tokio::time::timeout(
        LOCAL_IO_TIMEOUT,
        read_expected(&mut stream, b"during-recycle"),
    )
    .await
    .context("endpoint recycle reconnect payload timed out")??;
    stream_round_trip(&mut stream, b"after-recycle").await?;
    assert_eq!(
        echo_hits.load(Ordering::SeqCst),
        1,
        "endpoint recycle should keep the exposed Unix service connection alive"
    );

    let ping = node_b.ping("node-a").await?;
    assert_eq!(ping.bytes, 32);

    echo_task.abort();
    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generic_tunnel_reap_closes_existing_client_socket() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_a = FabricNode::start(node_a_home.clone()).await?;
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

    let echo_socket = node_a_dir.path().join("echo.sock");
    let echo_hits = Arc::new(AtomicUsize::new(0));
    let echo_task = spawn_echo_service(&echo_socket, echo_hits.clone()).await?;
    node_a.expose("pty-view", echo_socket).await?;

    let dial_socket = node_b.dial("node-a", "pty-view").await?;
    let mut stream = UnixStream::connect(&dial_socket).await?;
    stream_round_trip(&mut stream, b"before-reap").await?;

    run_fabric(&node_a_home, &["debug", "block-tunnels"])?;
    run_fabric(&node_a_home, &["debug", "drop-tunnels"])?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    run_fabric(&node_a_home, &["debug", "reap-tunnels", "--ttl-ms", "0"])?;
    run_fabric(&node_a_home, &["debug", "unblock-tunnels"])?;

    let mut buf = [0; 1];
    let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf))
        .await
        .context("reaped tunnel did not close client socket")??;
    assert_eq!(read, 0, "reaped tunnel should close the client socket");
    assert_eq!(
        echo_hits.load(Ordering::SeqCst),
        1,
        "expired reconnect should not open a replacement service connection"
    );

    echo_task.abort();
    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_expose_round_trips_stdio_handler() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_a = FabricNode::start(node_a_home.clone()).await?;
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

    run_fabric(
        &node_a_home,
        &["expose", "stdio-cat", "--exec", "--", "/bin/cat"],
    )?;

    let dial_socket = node_b.dial("node-a", "stdio-cat").await?;
    let payload = b"stdio bytes through exec expose";
    let response = unix_round_trip(&dial_socket, payload).await?;
    assert_eq!(response, payload);

    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_expose_reconnect_keeps_child_bound_to_tunnel_session() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_a = FabricNode::start(node_a_home.clone()).await?;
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

    let marker = node_a_dir.path().join("exec-spawns.txt");
    node_a
        .expose_exec(
            "stdio-cat",
            vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "printf spawn >> \"$1\"; exec cat".to_string(),
                "fabric-test".to_string(),
                marker.display().to_string(),
            ],
        )
        .await?;

    let dial_socket = node_b.dial("node-a", "stdio-cat").await?;
    let mut stream = UnixStream::connect(&dial_socket).await?;

    stream_round_trip(&mut stream, b"before-drop").await?;
    assert_eq!(fs::read_to_string(&marker)?, "spawn");

    run_fabric(&node_a_home, &["debug", "block-tunnels"])?;
    run_fabric(&node_a_home, &["debug", "drop-tunnels"])?;
    stream.write_all(b"during-drop").await?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    run_fabric(&node_a_home, &["debug", "unblock-tunnels"])?;

    tokio::time::timeout(LOCAL_IO_TIMEOUT, read_expected(&mut stream, b"during-drop"))
        .await
        .context("exec reconnect payload timed out")??;
    stream_round_trip(&mut stream, b"after-drop").await?;
    assert_eq!(
        fs::read_to_string(&marker)?,
        "spawn",
        "reconnect should reuse the existing exec child"
    );

    drop(stream);
    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_expose_child_exits_on_stdin_eof() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_a = FabricNode::start(node_a_home.clone()).await?;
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

    let pid_file = node_a_dir.path().join("exec-child.pid");
    node_a
        .expose_exec("stdio-cat", pid_cat_argv(&pid_file))
        .await?;

    let dial_socket = node_b.dial("node-a", "stdio-cat").await?;
    let mut stream = UnixStream::connect(&dial_socket).await?;
    stream_round_trip(&mut stream, b"before-eof").await?;
    let pid = read_pid(&pid_file)?;
    assert!(process_running(pid), "exec child should be running");

    drop(stream);
    wait_for_process_exit(pid).await?;

    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_expose_reaps_child_on_session_ttl_expiry() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_a = FabricNode::start(node_a_home.clone()).await?;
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

    let pid_file = node_a_dir.path().join("exec-child.pid");
    node_a
        .expose_exec("stdio-cat", pid_cat_argv(&pid_file))
        .await?;

    let dial_socket = node_b.dial("node-a", "stdio-cat").await?;
    let mut stream = UnixStream::connect(&dial_socket).await?;
    stream_round_trip(&mut stream, b"before-drop").await?;
    let pid = read_pid(&pid_file)?;
    assert!(process_running(pid), "exec child should be running");

    run_fabric(&node_a_home, &["debug", "block-tunnels"])?;
    run_fabric(&node_a_home, &["debug", "drop-tunnels"])?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    run_fabric(&node_a_home, &["debug", "reap-tunnels", "--ttl-ms", "0"])?;
    wait_for_process_exit(pid).await?;

    drop(stream);
    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_expose_enforces_per_exposure_child_limit() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_a = FabricNode::start(node_a_home.clone()).await?;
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

    let marker = node_a_dir.path().join("exec-spawns.txt");
    let ready = node_a_dir.path().join("exec-ready.txt");
    let release = node_a_dir.path().join("exec-release");
    node_a
        .expose_exec_with_limit(
            "limited-cat",
            vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "printf spawn >> \"$1\"; printf ready > \"$2\"; while [ ! -e \"$3\" ]; do sleep 0.1; done; exec cat".to_string(),
                "fabric-test".to_string(),
                marker.display().to_string(),
                ready.display().to_string(),
                release.display().to_string(),
            ],
            1,
        )
        .await?;

    // A child-cap refusal now waits in the generic dial admission queue.
    // Keep this test focused on enforcing the cap and expiring that wait.
    let dial_socket = PathBuf::from(run_fabric(
        &node_b_home,
        &["dial", "node-a", "limited-cat", "--queue-timeout", "0.15"],
    )?);
    let mut first = UnixStream::connect(&dial_socket).await?;
    wait_for_file_contents(&ready, "ready").await?;
    assert_eq!(fs::read_to_string(&marker)?, "spawn");

    for seconds in ["0", "0.15"] {
        run_fabric(
            &node_b_home,
            &["dial", "node-a", "limited-cat", "--queue-timeout", seconds],
        )?;
        let start = Instant::now();
        assert_tunnel_rejects_quickly(&dial_socket, b"second-child").await?;
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "short or disabled queue did not refuse promptly"
        );
        if seconds == "0.15" {
            assert!(
                start.elapsed() >= Duration::from_millis(125),
                "refused before the queue deadline"
            );
        }
        assert_eq!(
            fs::read_to_string(&marker)?,
            "spawn",
            "limit rejection must not spawn a second child"
        );
    }

    fs::write(&release, "go")?;
    stream_round_trip(&mut first, b"first-still-alive").await?;

    drop(first);
    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

/// Hold the new default through an actual daemon listener, including the
/// coded diagnostic that is emitted after the admission deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_child_cap_default_waits_ten_seconds_then_reports_coded_refusal() -> Result<()> {
    let _guard = local_slice_guard().await;
    struct Foreground(std::process::Child);
    impl Drop for Foreground {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let server_dir = TempDir::new()?;
    let client_dir = TempDir::new()?;
    let server_home = FabricHome::new(server_dir.path());
    let client_home = FabricHome::new(client_dir.path());
    let server = FabricNode::start(server_home.clone()).await?;
    let log_path = client_dir.path().join("foreground.log");
    let log = fs::File::create(&log_path)?;
    let _client = Foreground(
        Command::new(env!("CARGO_BIN_EXE_fabric"))
            .args([
                "--home",
                client_home.root().to_str().unwrap(),
                "up",
                "--foreground",
            ])
            .stdout(Stdio::from(log.try_clone()?))
            .stderr(Stdio::from(log))
            .spawn()?,
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        while !client_home.control_socket_path().exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("foreground dialer never started")?;
    let client_id = run_fabric(&client_home, &["id"])?.parse()?;
    let client_addr = serde_json::from_str(&run_fabric(&client_home, &["addr"])?)?;
    trust_peer(
        &server_home,
        &server,
        client_id,
        Some("client"),
        Some(client_addr),
    )
    .await?;
    run_fabric(
        &client_home,
        &[
            "add",
            &server.id().to_string(),
            "server",
            "--addr-json",
            &serde_json::to_string(&server.addr())?,
            "--dial-only",
        ],
    )?;
    let ready = server_dir.path().join("ready");
    let release = server_dir.path().join("release");
    let marker = server_dir.path().join("spawns");
    server.expose_exec_with_limit("limited-cat", vec![
        "/bin/sh".into(), "-c".into(),
        "printf spawn >> \"$1\"; printf ready > \"$2\"; while [ ! -e \"$3\" ]; do sleep 0.1; done; exec cat".into(),
        "fabric-test".into(), marker.display().to_string(), ready.display().to_string(), release.display().to_string(),
    ], 1).await?;
    let socket = PathBuf::from(run_fabric(
        &client_home,
        &["dial", "server", "limited-cat"],
    )?);
    let mut first = UnixStream::connect(&socket).await?;
    wait_for_file_contents(&ready, "ready").await?;
    let started = Instant::now();
    let mut second = UnixStream::connect(&socket).await?;
    second.write_all(b"no-second-child").await?;
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), second.read_to_end(&mut bytes))
        .await
        .context("default child-cap queue never expired")??;
    assert!(bytes.is_empty(), "default dial injected bytes");
    assert!(
        started.elapsed() >= Duration::from_millis(9_975),
        "default refusal did not wait ten seconds"
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if fs::read_to_string(&log_path)?
                .contains("fabric:session_limit_reached dial queue timeout expired")
            {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("default refusal did not report its coded diagnostic")??;
    assert_eq!(fs::read_to_string(&marker)?, "spawn");
    fs::write(&release, "go")?;
    stream_round_trip(&mut first, b"first-still-alive").await?;
    drop(first);
    run_fabric(&client_home, &["down"])?;
    server.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_expose_spawn_failure_closes_local_stream_and_daemon_survives() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_a = FabricNode::start(node_a_home.clone()).await?;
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

    node_a
        .expose_exec(
            "bad-exec",
            vec!["/definitely/not/a/fabric-test-command".to_string()],
        )
        .await?;

    let dial_socket = node_b.dial("node-a", "bad-exec").await?;
    assert_tunnel_rejects_quickly(&dial_socket, b"will-not-run").await?;

    let ping = node_b.ping("node-a").await?;
    assert_eq!(ping.bytes, 32);

    fs::write(
        node_a_home.peers_path(),
        format!(
            "format = 99\n\n[[peers]]\nid = \"{}\"\nname = \"node-b\"\nallow = [\"echo\"]\n",
            node_b.id()
        ),
    )?;
    assert!(
        run_fabric(&node_a_home, &["reload-peers"]).is_err(),
        "unknown peers.toml format unexpectedly reloaded"
    );
    let error = node_b
        .ping("node-a")
        .await
        .expect_err("an unknown policy format kept the old grant open");
    assert!(
        format!("{error:#}").contains("not trusted"),
        "unknown policy format did not fail closed: {error:#}"
    );

    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_expose_streams_payload_larger_than_tunnel_buffer() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_a = FabricNode::start(node_a_home.clone()).await?;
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

    node_a
        .expose_exec("stdio-cat", vec!["/bin/cat".to_string()])
        .await?;

    let dial_socket = node_b.dial("node-a", "stdio-cat").await?;
    let stream = UnixStream::connect(&dial_socket).await?;
    let payload = vec![42; 5 * 1024 * 1024];
    let mut response = vec![0; payload.len()];
    let (mut read, mut write) = stream.into_split();
    let writer = async {
        write.write_all(&payload).await?;
        write.shutdown().await?;
        Ok::<(), anyhow::Error>(())
    };
    let reader = async {
        read.read_exact(&mut response).await?;
        Ok::<(), anyhow::Error>(())
    };
    tokio::time::timeout(LARGE_PAYLOAD_TIMEOUT, async {
        tokio::try_join!(writer, reader)?;
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("large exec payload round trip timed out")??;
    assert_eq!(response, payload);

    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

/// The exec service the daemon sees for a terminal attach: a child that answers
/// with one line and then copies an idle socket into a dup of its stdout. On
/// Linux `std::io::copy` turns that into `splice(2)`, which sleeps with the
/// stdout pipe locked, and the daemon's read of that pipe used to park a runtime
/// worker for as long as the terminal stayed quiet. Only started as the exposed
/// command of the test below (`--ignored --exact`); a normal run skips it.
#[cfg(unix)]
#[test]
#[ignore = "the exposed command of exec_expose_idle_splicing_sessions_do_not_stall_the_daemon"]
fn idle_splice_exposed_command() {
    use std::io::Write;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream as StdUnixStream;

    let mut stdout = std::fs::File::from(
        std::io::stdout()
            .as_fd()
            .try_clone_to_owned()
            .expect("dup stdout"),
    );
    writeln!(stdout, "{{\"ok\":true}}").expect("answer");
    // A child that outlived its daemon would hold the output pipe of whatever ran
    // the test (cargo waits for it); the daemon closing our stdin is the signal to go.
    std::thread::spawn(|| {
        let mut sink = [0u8; 4096];
        let mut stdin = std::io::stdin().lock();
        while matches!(std::io::Read::read(&mut stdin, &mut sink), Ok(n) if n > 0) {}
        std::process::exit(0);
    });
    let (mut idle, _peer) = StdUnixStream::pair().expect("idle socket");
    let _ = std::io::copy(&mut idle, &mut stdout);
}

/// Wait until this process has exactly `count` running idle-splice children.
#[cfg(unix)]
async fn wait_for_exposed_children(count: usize) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let found = Command::new("pgrep")
            .args([
                "-P",
                &std::process::id().to_string(),
                "-f",
                "idle_splice_exposed_command",
            ])
            .output()?;
        let running = String::from_utf8_lossy(&found.stdout).lines().count();
        if running == count {
            return Ok(());
        }
        if Instant::now() > deadline {
            bail!("{running} idle-splice children are running, expected {count}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Many idle attaches at once, with the daemon running on only two workers: the
/// runtime must keep ticking, a fresh session must still be served, and closing
/// the sessions must free the exposure's child slots.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_expose_idle_splicing_sessions_do_not_stall_the_daemon() -> Result<()> {
    let _guard = local_slice_guard().await;
    // A runtime that has stopped cannot time itself out, so an ordinary thread does.
    let finished = Arc::new(AtomicBool::new(false));
    let watchdog_finished = finished.clone();
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(120));
        if !watchdog_finished.load(Ordering::SeqCst) {
            eprintln!("idle splicing sessions stopped the daemon's runtime for 120 s");
            std::process::exit(3);
        }
    });

    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());
    let node_a = FabricNode::start(node_a_home.clone()).await?;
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

    let exe = std::env::current_exe()?;
    let exe = exe.to_str().context("test binary path is not UTF-8")?;
    run_fabric(
        &node_a_home,
        &[
            "expose",
            "idle-splice",
            "--exec",
            "--max-children",
            "32",
            "--",
            exe,
            "--ignored",
            "--exact",
            "idle_splice_exposed_command",
            "--nocapture",
            "--test-threads=1",
        ],
    )?;

    let dial_socket = node_b.dial("node-a", "idle-splice").await?;
    // The command's answer is not read: it writes the answer and goes straight into
    // the splice, so whether the daemon's first read of the pipe beats the child's
    // splice to the pipe's lock is a race that this test is not about (and that
    // only the terminal service's own fix removes). What it checks is that the
    // sessions exist and the daemon stays healthy around them.
    let sessions = 12;
    let mut held = Vec::new();
    for _ in 0..sessions {
        let mut stream = UnixStream::connect(&dial_socket).await?;
        stream.write_all(b"x").await?;
        held.push(stream);
    }
    wait_for_exposed_children(sessions).await?;
    // Every session is now idle: its child sits in a splice with the pipe locked.
    tokio::time::sleep(Duration::from_secs(1)).await;
    tokio::time::timeout(Duration::from_secs(10), async {
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .context("the runtime stopped while idle sessions were open")?;

    // The daemon still answers its own control socket and still starts a new session.
    let status = tokio::time::timeout(Duration::from_secs(10), async {
        run_fabric(&node_a_home, &["status"])
    })
    .await
    .context("status did not answer while idle sessions were open")??;
    assert!(status.contains("version"), "{status}");
    let mut extra = UnixStream::connect(&dial_socket).await?;
    extra.write_all(b"x").await?;
    wait_for_exposed_children(sessions + 1)
        .await
        .context("a new session was not started while idle sessions were open")?;

    drop(extra);
    drop(held);
    node_b.shutdown().await?;
    node_a.shutdown().await?;
    // A stopped daemon leaves none of its exec children behind: one that did could
    // hold a pipe locked and keep the process from exiting.
    let remaining = Command::new("pgrep")
        .args([
            "-P",
            &std::process::id().to_string(),
            "-f",
            "idle_splice_exposed_command",
        ])
        .output()?;
    assert!(
        remaining.stdout.is_empty(),
        "exec children survived the daemon: {}",
        String::from_utf8_lossy(&remaining.stdout)
    );
    finished.store(true, Ordering::SeqCst);
    Ok(())
}

/// Write, half-close, read to the end: for services that answer once their input ends.
#[cfg(unix)]
async fn half_close_round_trip(socket: &PathBuf, payload: &[u8]) -> Result<Vec<u8>> {
    let mut stream = UnixStream::connect(socket).await?;
    stream.write_all(payload).await?;
    stream.shutdown().await?;
    let mut reply = Vec::new();
    tokio::time::timeout(LOCAL_IO_TIMEOUT, stream.read_to_end(&mut reply))
        .await
        .context("the service never answered after the half-close")??;
    Ok(reply)
}

/// A socket exposure with `--peer-header` writes the peer's identity as the first
/// line, before any byte the peer sends; one without it writes nothing extra, and
/// a peer cannot forge or suppress the line by sending one of its own.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socket_expose_peer_header_names_the_peer_before_its_bytes() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let service_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());
    let node_a = FabricNode::start(node_a_home.clone()).await?;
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

    // Each service answers with everything it was sent, up to the client's half-close.
    let mut paths = Vec::new();
    for name in ["with-header.sock", "without-header.sock"] {
        let path = service_dir.path().join(name);
        let listener = UnixListener::bind(&path)?;
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut seen = Vec::new();
                    let _ = stream.read_to_end(&mut seen).await;
                    let _ = stream.write_all(&seen).await;
                });
            }
        });
        paths.push(path);
    }
    run_fabric(
        &node_a_home,
        &[
            "expose",
            "peer-header",
            "--socket",
            paths[0].to_str().unwrap(),
            "--peer-header",
        ],
    )?;
    run_fabric(
        &node_a_home,
        &[
            "expose",
            "plain-socket",
            "--socket",
            paths[1].to_str().unwrap(),
        ],
    )?;

    // The exposure is persisted with the option, and survives a config round trip.
    let config = fs::read_to_string(node_a_home.config_path())?;
    assert!(config.contains("peer_header = true"), "{config}");

    let forged = b"{\"peer\":\"not-me\",\"name\":\"forged\"}\nreal bytes";
    let with = node_b.dial("node-a", "peer-header").await?;
    let reply = half_close_round_trip(&with, forged).await?;
    let text = String::from_utf8(reply)?;
    let (first, rest) = text.split_once('\n').context("no header line")?;
    let header: serde_json::Value = serde_json::from_str(first)?;
    assert_eq!(header["peer"], node_b.id().to_string());
    assert_eq!(header["name"], "node-b");
    assert_eq!(
        rest.as_bytes(),
        forged,
        "the peer's own bytes follow, untouched"
    );

    let without = node_b.dial("node-a", "plain-socket").await?;
    let reply = half_close_round_trip(&without, b"just bytes").await?;
    assert_eq!(reply, b"just bytes");

    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

/// A service behind a socket exposure that behaves as its first byte asks:
/// `i` idle (say hello, then read until the client is done), `e` echo, `s` slow
/// (read 1 KiB every 20 ms), `a` abrupt (say hello and hang up). Counts its live
/// connections so the test can tell that closed streams are not leaked.
#[cfg(unix)]
async fn socket_soak_service(listener: UnixListener, live: Arc<AtomicUsize>) {
    loop {
        let (mut stream, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                eprintln!("soak service: accept failed, the service stops: {error}");
                return;
            }
        };
        let live = live.clone();
        live.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            let mut mode = [0u8; 1];
            if stream.read_exact(&mut mode).await.is_ok()
                && stream.write_all(b"hello\n").await.is_ok()
            {
                let mut buf = vec![0u8; 16 * 1024];
                match mode[0] {
                    b'i' => while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {},
                    b'e' => loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    },
                    b's' => loop {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        match stream.read(&mut buf[..1024]).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    },
                    _ => {} // 'a': drop at once
                }
            }
            live.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

/// Read the service's greeting from a freshly opened stream.
#[cfg(unix)]
async fn soak_hello(stream: &mut UnixStream, mode: u8) -> Result<()> {
    stream
        .write_all(&[mode])
        .await
        .with_context(|| format!("writing mode {:?} to a fresh stream", mode as char))?;
    let mut hello = [0u8; 6];
    tokio::time::timeout(LOCAL_IO_TIMEOUT, stream.read_exact(&mut hello))
        .await
        .context("the socket service never greeted the stream")??;
    assert_eq!(&hello, b"hello\n");
    Ok(())
}

/// A socket exposure under the traffic a terminal service sees: idle streams
/// that stay open, an echo that moves real data past them, a slow reader, streams
/// the service hangs up on, and a churn of short sessions, all while the
/// daemon's runtime (two workers) must keep ticking. Afterwards nothing may be
/// left open on the service.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socket_expose_survives_idle_slow_concurrent_and_abrupt_streams() -> Result<()> {
    let _guard = local_slice_guard().await;
    let finished = Arc::new(AtomicBool::new(false));
    let watchdog_finished = finished.clone();
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(150));
        if !watchdog_finished.load(Ordering::SeqCst) {
            eprintln!("the socket soak stopped making progress for 150 s");
            std::process::exit(3);
        }
    });

    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let service_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());
    let node_a = FabricNode::start(node_a_home.clone()).await?;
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

    let socket_path = service_dir.path().join("soak.sock");
    let live = Arc::new(AtomicUsize::new(0));
    let service = tokio::spawn(socket_soak_service(
        UnixListener::bind(&socket_path)?,
        live.clone(),
    ));
    run_fabric(
        &node_a_home,
        &[
            "expose",
            "socket-soak",
            "--socket",
            socket_path.to_str().unwrap(),
        ],
    )?;
    let dial_socket = node_b.dial("node-a", "socket-soak").await?;

    // The runtime's heartbeat, measured for the whole run.
    let beat_started = Instant::now();
    let worst_gap = Arc::new(AtomicUsize::new(0));
    let beat_gap = worst_gap.clone();
    let heartbeat = tokio::spawn(async move {
        let mut last = Instant::now();
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let gap = last.elapsed().as_millis() as usize;
            beat_gap.fetch_max(gap, Ordering::SeqCst);
            last = Instant::now();
        }
    });

    // Held open for the whole run: idle streams and a slow reader being fed.
    let mut held = Vec::new();
    let held_idle: usize = std::env::var("FABRIC_SOAK_HELD")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4);
    for _ in 0..held_idle {
        let mut stream = UnixStream::connect(&dial_socket).await?;
        soak_hello(&mut stream, b'i').await?;
        held.push(stream);
    }
    let mut slow = UnixStream::connect(&dial_socket).await?;
    soak_hello(&mut slow, b's').await?;
    let slow_feeder = tokio::spawn(async move {
        let chunk = vec![9u8; 4096];
        for _ in 0..30 {
            if slow.write_all(&chunk).await.is_err() {
                return;
            }
        }
        let _ = slow.shutdown().await;
    });

    // Streams the service hangs up on: the client must see the end promptly.
    for _ in 0..3 {
        let mut stream = UnixStream::connect(&dial_socket).await?;
        soak_hello(&mut stream, b'a')
            .await
            .context("abrupt stream")?;
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut rest))
            .await
            .context("a stream the service closed never ended for its client")?
            .ok();
    }

    // Real data through an echo while the idle streams sit open.
    let payload: Vec<u8> = (0..300_000u32).map(|n| (n % 253) as u8).collect();
    let mut echo = UnixStream::connect(&dial_socket).await?;
    soak_hello(&mut echo, b'e').await.context("echo stream")?;
    let (mut echo_read, mut echo_write) = echo.into_split();
    let sent = payload.clone();
    let writer = tokio::spawn(async move {
        echo_write.write_all(&sent).await.expect("echo write");
        echo_write.shutdown().await.expect("echo shutdown");
    });
    let mut echoed = Vec::new();
    tokio::time::timeout(LARGE_PAYLOAD_TIMEOUT, echo_read.read_to_end(&mut echoed))
        .await
        .context("the echo through the exposure stalled")??;
    writer.await?;
    assert_eq!(echoed.len(), payload.len());
    assert!(echoed == payload, "the echoed bytes differ");

    // A churn of short sessions, four at a time.
    let mut churn = Vec::new();
    let churn_workers: u8 = std::env::var("FABRIC_SOAK_WORKERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4);
    for worker in 0..churn_workers {
        let dial_socket = dial_socket.clone();
        churn.push(tokio::spawn(async move {
            let pause_ms: u64 = std::env::var("FABRIC_SOAK_PAUSE_MS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let rounds: u16 = std::env::var("FABRIC_SOAK_ROUNDS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(25);
            for round in 0..rounds {
                // Unpaced by default: the shared peer queue must absorb short
                // sessions without the caller pausing to avoid a refusal.
                // A release soak can still request a pause explicitly.
                tokio::time::sleep(Duration::from_millis(pause_ms)).await;
                let mut stream = UnixStream::connect(&dial_socket).await?;
                soak_hello(&mut stream, b'e')
                    .await
                    .with_context(|| format!("churn worker {worker} round {round}: hello"))?;
                let message = [worker, (round % 251) as u8, 7, 7];
                stream
                    .write_all(&message)
                    .await
                    .with_context(|| format!("churn worker {worker} round {round}: write"))?;
                let mut back = [0u8; 4];
                tokio::time::timeout(LOCAL_IO_TIMEOUT, stream.read_exact(&mut back))
                    .await
                    .context("a short session was not echoed")??;
                assert_eq!(back, message);
            }
            Ok::<_, anyhow::Error>(())
        }));
    }
    let mut churn_error = None;
    for task in churn {
        if let Err(error) = task.await? {
            churn_error.get_or_insert(error);
        }
    }
    if let Some(error) = churn_error {
        eprintln!(
            "soak diagnostics: socket exists={} service finished={} live={} node_a status:\n{}\nnode_b status:\n{}",
            socket_path.exists(),
            service.is_finished(),
            live.load(Ordering::SeqCst),
            run_fabric(&node_a_home, &["status"]).unwrap_or_default(),
            run_fabric(&node_b_home, &["status"]).unwrap_or_default(),
        );
        for (name, home) in [("node_a", &node_a_home), ("node_b", &node_b_home)] {
            if let Ok(entries) = fs::read_dir(home.root().join("logs")) {
                for entry in entries.flatten() {
                    if let Ok(text) = fs::read_to_string(entry.path()) {
                        let lines: Vec<&str> = text.lines().collect();
                        let tail = &lines[lines.len().saturating_sub(40)..];
                        eprintln!(
                            "--- {name} {}:\n{}",
                            entry.path().display(),
                            tail.join("\n")
                        );
                    }
                }
            }
        }
        return Err(error);
    }
    slow_feeder.await?;

    assert!(
        worst_gap.load(Ordering::SeqCst) < 3000,
        "the runtime stopped ticking for {} ms in {:?}",
        worst_gap.load(Ordering::SeqCst),
        beat_started.elapsed()
    );

    // Close everything; the service must see every connection end.
    drop(held);
    tokio::time::timeout(Duration::from_secs(30), async {
        while live.load(Ordering::SeqCst) != 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .with_context(|| {
        format!(
            "{} service connections were left open after every client closed",
            live.load(Ordering::SeqCst)
        )
    })?;

    heartbeat.abort();
    service.abort();
    node_b.shutdown().await?;
    node_a.shutdown().await?;
    finished.store(true, Ordering::SeqCst);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn separate_peer_and_daemon_configs_restore_on_restart() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_a = FabricNode::start_with_options(node_a_home.clone(), true).await?;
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

    node_a
        .expose_exec("stdio-cat", vec!["/bin/cat".to_string()])
        .await?;
    assert_status_exposes(&node_a_home, "stdio-cat").await?;
    assert_status_has_shell_grant(&node_a_home).await?;
    assert!(
        node_a_home.config_path().exists(),
        "daemon config should be persisted to config.toml"
    );
    let raw_config = fs::read_to_string(node_a_home.config_path())?;
    assert!(!raw_config.contains("allow_shell"));
    assert!(raw_config.contains("stdio-cat"));
    assert!(!raw_config.contains("node-b"));
    let raw_peers = fs::read_to_string(node_a_home.peers_path())?;
    assert!(raw_peers.contains("allow_shell = true"));
    assert!(raw_peers.contains("node-b"));

    node_a.shutdown().await?;
    let node_a = FabricNode::start(node_a_home.clone()).await?;
    trust_peer(
        &node_b_home,
        &node_b,
        node_a.id(),
        Some("node-a"),
        Some(node_a.addr()),
    )
    .await?;

    assert_status_has_shell_grant(&node_a_home).await?;
    assert_status_exposes(&node_a_home, "stdio-cat").await?;
    let ping = node_b.ping("node-a").await?;
    assert_eq!(ping.bytes, 32);
    let dial_socket = node_b.dial("node-a", "stdio-cat").await?;
    let response = unix_round_trip(&dial_socket, b"after-restart").await?;
    assert_eq!(response, b"after-restart");

    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unexpose_clears_persisted_config_and_restart_does_not_restore() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());

    let node_a = FabricNode::start(node_a_home.clone()).await?;
    node_a
        .expose_exec("stdio-cat", vec!["/bin/cat".to_string()])
        .await?;
    assert_status_exposes(&node_a_home, "stdio-cat").await?;
    assert!(fs::read_to_string(node_a_home.config_path())?.contains("stdio-cat"));

    run_fabric(&node_a_home, &["unexpose", "stdio-cat"])?;
    assert_status_does_not_expose(&node_a_home, "stdio-cat").await?;
    assert!(
        !fs::read_to_string(node_a_home.config_path())?.contains("stdio-cat"),
        "unexpose should remove the durable config entry"
    );

    node_a.shutdown().await?;
    let node_a = FabricNode::start(node_a_home.clone()).await?;
    assert_status_does_not_expose(&node_a_home, "stdio-cat").await?;

    node_a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_expose_dial_listener_round_trips_and_reconnects() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_a = FabricNode::start(node_a_home.clone()).await?;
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

    let (tcp_echo_addr, echo_hits, echo_task) = spawn_tcp_echo_service().await?;
    run_fabric(
        &node_a_home,
        &["expose", "tcp-echo", "--tcp", tcp_echo_addr.as_str()],
    )?;
    let local_addr = run_fabric(
        &node_b_home,
        &["dial", "node-a", "tcp-echo", "--tcp", "127.0.0.1:0"],
    )?;
    let mut stream = TcpStream::connect(&local_addr).await?;

    tcp_stream_round_trip(&mut stream, b"before-drop").await?;

    run_fabric(&node_a_home, &["debug", "block-tunnels"])?;
    run_fabric(&node_a_home, &["debug", "drop-tunnels"])?;
    stream.write_all(b"during-drop").await?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    run_fabric(&node_a_home, &["debug", "unblock-tunnels"])?;

    tokio::time::timeout(
        LOCAL_IO_TIMEOUT,
        read_expected_tcp(&mut stream, b"during-drop"),
    )
    .await
    .context("tcp reconnect payload timed out")??;
    tcp_stream_round_trip(&mut stream, b"after-drop").await?;
    assert_eq!(
        echo_hits.load(Ordering::SeqCst),
        1,
        "reconnect should keep the exposed TCP connection alive"
    );

    drop(stream);
    echo_task.abort();
    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

/// A consumer that opens one short TCP connection per request through a dial
/// listener produces sessions of this shape: connect, send, half-close, read
/// to EOF. Each one is a tunnel session that ends because both sides finished. Six of them must leave the
/// shared peer connection exactly as it was, with no attach failure counted on
/// either daemon. Before the fix both daemons counted every clean end as an
/// attach failure, and the third one closed the shared connection with
/// "repeated tunnel attach failures". The live fleet did that every one to
/// four seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_request_tcp_sessions_leave_the_shared_connection_alone() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_a = FabricNode::start(node_a_home.clone()).await?;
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

    let (tcp_echo_addr, echo_hits, echo_task) = spawn_tcp_echo_service().await?;
    run_fabric(
        &node_a_home,
        &["expose", "tcp-echo", "--tcp", tcp_echo_addr.as_str()],
    )?;
    let local_addr = run_fabric(
        &node_b_home,
        &["dial", "node-a", "tcp-echo", "--tcp", "127.0.0.1:0"],
    )?;

    // The first request opens the shared connection. Read its identity on
    // both sides before the sessions under test.
    assert_eq!(
        tcp_one_request(&local_addr, b"request-0").await?,
        b"request-0"
    );
    tokio::time::sleep(LOCAL_SLICE_SETTLE).await;
    let before_client = connection_health(&node_b_home, "node-a").await?;
    let before_server = connection_health(&node_a_home, "node-b").await?;

    for i in 1..=6 {
        let payload = format!("request-{i}");
        assert_eq!(
            tcp_one_request(&local_addr, payload.as_bytes()).await?,
            payload.as_bytes()
        );
    }
    tokio::time::sleep(LOCAL_SLICE_SETTLE).await;
    assert_eq!(
        echo_hits.load(Ordering::SeqCst),
        7,
        "every request must reach the exposed service"
    );

    let after_client = connection_health(&node_b_home, "node-a").await?;
    let after_server = connection_health(&node_a_home, "node-b").await?;
    for (side, before, after) in [
        ("client", before_client, after_client),
        ("server", before_server, after_server),
    ] {
        assert_eq!(
            after.connection_id, before.connection_id,
            "{side}: clean session ends replaced the shared connection: {after:?}"
        );
        assert_eq!(
            after.consecutive_attach_failures, 0,
            "{side}: a clean session end was counted as an attach failure: {after:?}"
        );
    }

    echo_task.abort();
    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

/// When an exposed service restarts, the consumer at the far end can keep
/// writing into the session that served it, the way a peer protocol's
/// heartbeat does. The server cannot deliver those bytes. It used to keep the
/// session anyway, so every resume passed the hello, failed on the same dead
/// socket, and ended at once, and the client, reset by each hello, came back
/// a tenth of a second later. On a live pair two such sessions reattached
/// about ten times a second for fourteen hours. The attach ends they counted
/// replaced the shared connection every few seconds, and every other stream
/// on it went down too: an exec whose reply was lost that way just stalled.
/// The session must end instead, closing the consumer's socket so it can
/// reconnect, and the shared connection must stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_whose_exposed_service_restarted_ends_and_leaves_the_connection_alone()
-> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_a = FabricNode::start(node_a_home.clone()).await?;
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

    let (service_addr, restart, service_task) = spawn_restartable_tcp_service().await?;
    run_fabric(
        &node_a_home,
        &["expose", "tcp-echo", "--tcp", service_addr.as_str()],
    )?;
    let local_addr = run_fabric(
        &node_b_home,
        &["dial", "node-a", "tcp-echo", "--tcp", "127.0.0.1:0"],
    )?;
    let mut consumer = TcpStream::connect(&local_addr).await?;
    tcp_stream_round_trip(&mut consumer, b"before-restart").await?;
    tokio::time::sleep(LOCAL_SLICE_SETTLE).await;
    let before_client = connection_health(&node_b_home, "node-a").await?;
    let before_server = connection_health(&node_a_home, "node-b").await?;

    restart.notify_waiters();
    let heartbeat = tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if consumer.write_all(b"heartbeat").await.is_err() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    });
    assert!(
        heartbeat.await?,
        "the consumer's socket stayed open for 10 s after the service restarted: \
         the dead session is still being resumed"
    );
    assert_eq!(
        wait_for_dial_handlers(&node_b.state(), 0).await,
        0,
        "the dead session still holds its dial permit"
    );

    assert_eq!(
        tcp_one_request(&local_addr, b"after-restart").await?,
        b"after-restart",
        "a new session must reach the restarted service"
    );
    tokio::time::sleep(LOCAL_SLICE_SETTLE).await;
    let after_client = connection_health(&node_b_home, "node-a").await?;
    let after_server = connection_health(&node_a_home, "node-b").await?;
    for (side, before, after) in [
        ("client", before_client, after_client),
        ("server", before_server, after_server),
    ] {
        assert_eq!(
            after.connection_id, before.connection_id,
            "{side}: the dead session replaced the shared connection: {after:?}"
        );
        assert_eq!(
            after.consecutive_attach_failures, 0,
            "{side}: the dead session counted against the shared connection: {after:?}"
        );
    }

    service_task.abort();
    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persisted_tcp_expose_survives_daemon_restart() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_a = FabricNode::start(node_a_home.clone()).await?;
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

    let (tcp_echo_addr, _echo_hits, echo_task) = spawn_tcp_echo_service().await?;
    node_a.expose_tcp("tcp-echo", tcp_echo_addr).await?;
    assert_status_exposes(&node_a_home, "tcp-echo").await?;

    node_a.shutdown().await?;
    let node_a = FabricNode::start(node_a_home.clone()).await?;
    trust_peer(
        &node_b_home,
        &node_b,
        node_a.id(),
        Some("node-a"),
        Some(node_a.addr()),
    )
    .await?;

    assert_status_exposes(&node_a_home, "tcp-echo").await?;
    let ping = node_b.ping("node-a").await?;
    assert_eq!(ping.bytes, 32);
    let local_addr = node_b
        .dial_tcp("node-a", "tcp-echo", "127.0.0.1:0".to_string())
        .await?;
    let response = tcp_round_trip(&local_addr, b"tcp-after-restart").await?;
    assert_eq!(response, b"tcp-after-restart");

    echo_task.abort();
    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ping_round_trips_builtin_echo() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_a = FabricNode::start(node_a_home.clone()).await?;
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

    let before = node_a.state().builtin_echo_hits();
    let ping = node_b.ping("node-a").await?;
    assert_eq!(ping.bytes, 32);
    assert_eq!(node_a.state().builtin_echo_hits(), before + 1);

    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simultaneous_peer_traffic_converges_to_one_shared_connection() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());
    let node_a = FabricNode::start(node_a_home.clone()).await?;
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

    let (from_a, from_b) = tokio::join!(node_a.ping("node-b"), node_b.ping("node-a"));
    assert_eq!(from_a?.bytes, 32);
    assert_eq!(from_b?.bytes, 32);
    assert_eq!(node_a.state().peer_connection_count().await, 1);
    assert_eq!(node_b.state().peer_connection_count().await, 1);

    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ping_acl_rejects_untrusted_before_echo_handler() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_c_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());
    let node_c_home = FabricHome::new(node_c_dir.path());

    let node_a = FabricNode::start(node_a_home.clone()).await?;
    let node_b = FabricNode::start(node_b_home.clone()).await?;
    let node_c = FabricNode::start(node_c_home.clone()).await?;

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
    trust_peer(
        &node_c_home,
        &node_c,
        node_a.id(),
        Some("node-a"),
        Some(node_a.addr()),
    )
    .await?;

    let trusted_ping = node_b.ping("node-a").await?;
    assert_eq!(trusted_ping.bytes, 32);
    let after_trusted = node_a.state().builtin_echo_hits();

    let rejected_ping = node_c.ping("node-a").await;
    assert!(
        rejected_ping.is_err(),
        "untrusted node unexpectedly reached built-in echo"
    );
    assert_eq!(
        node_a.state().builtin_echo_hits(),
        after_trusted,
        "untrusted ping reached node A's built-in echo handler"
    );

    node_c.shutdown().await?;
    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_reports_peer_reachability() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_a = FabricNode::start(node_a_home.clone()).await?;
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

    let response = wait_for_reachability_status(&node_b_home).await?;
    let ControlResponse::ReachabilityStatus { version, peers, .. } = response else {
        panic!("unexpected response: {response:?}");
    };
    assert_eq!(version, fabric::version_string());
    let peer = peers
        .iter()
        .find(|peer| peer.name.as_deref() == Some("node-a"))
        .expect("node-a peer status missing");
    assert!(peer.reachable, "node-a should be reachable: {peer:?}");
    assert_eq!(peer.bytes, Some(32));
    assert!(peer.round_trip_micros.is_some());

    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn declarative_peer_config_is_loaded_on_start() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_b_id = generate_identity_file(&node_b_home.identity_path())?;
    fs::write(
        node_a_home.peers_path(),
        format!("[[peers]]\nid = \"{node_b_id}\"\nname = \"node-b\"\nallow = [\"echo\"]\n"),
    )?;

    let node_a = FabricNode::start(node_a_home.clone()).await?;

    let mut node_b_peers = PeerBook::default();
    node_b_peers.add_with_allow(
        node_a.id(),
        Some("node-a".to_string()),
        Some(node_a.addr()),
        Some(vec!["echo".to_string()]),
    );
    node_b_peers.save(&node_b_home)?;

    let node_b = FabricNode::start(node_b_home).await?;
    assert_eq!(node_b.id(), node_b_id);

    let ping = node_b.ping("node-a").await?;
    assert_eq!(ping.bytes, 32);

    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn declarative_peer_config_can_be_reloaded_without_restart() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_a = FabricNode::start(node_a_home.clone()).await?;
    let node_b = FabricNode::start(node_b_home.clone()).await?;
    trust_peer(
        &node_b_home,
        &node_b,
        node_a.id(),
        Some("node-a"),
        Some(node_a.addr()),
    )
    .await?;

    assert!(
        node_b.ping("node-a").await.is_err(),
        "node A unexpectedly trusted node B before peers.toml reload"
    );
    fs::write(
        node_a_home.peers_path(),
        format!(
            "allow_shell = true\nallow_exec = false\n\n[[peers]]\nid = \"{}\"\nname = \"node-b\"\nallow = [\"echo\"]\n",
            node_b.id()
        ),
    )?;
    assert_eq!(run_fabric(&node_a_home, &["reload-peers"])?, "reloaded");

    let ping = node_b.ping("node-a").await?;
    assert_eq!(ping.bytes, 32);

    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

/// An ACL refusal happens before the remote exec handler starts. The local
/// daemon must still send a framed failure to the CLI. Otherwise `fabric exec`
/// exits with no output and a person cannot tell a refusal from a broken dial.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_names_the_peer_and_service_when_the_peer_acl_refuses_it() -> Result<()> {
    let _guard = local_slice_guard().await;
    let server_dir = TempDir::new()?;
    let client_dir = TempDir::new()?;
    let server_home = FabricHome::new(server_dir.path());
    let client_home = FabricHome::new(client_dir.path());
    let server = FabricNode::start(server_home.clone()).await?;
    let client = FabricNode::start(client_home.clone()).await?;

    let mut server_book = PeerBook::load(&server_home)?;
    server_book.add_with_allow(
        client.id(),
        Some("client".into()),
        Some(client.addr()),
        Some(vec!["echo".into()]),
    );
    server_book.save(&server_home)?;
    server.state().reload_peers().await?;
    trust_peer(
        &client_home,
        &client,
        server.id(),
        Some("server"),
        Some(server.addr()),
    )
    .await?;
    assert_eq!(client.ping("server").await?.bytes, 32);

    let output = tokio::time::timeout(
        FABRIC_COMMAND_TIMEOUT,
        tokio::process::Command::new(fabric_bin())
            .arg("--home")
            .arg(client_home.root())
            .args(["exec", "server", "--", "fabric", "--version"])
            .output(),
    )
    .await
    .context("fabric exec timed out after an ACL refusal")??;
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(126), "stderr: {stderr}");
    assert!(
        stderr.contains("server"),
        "the refusal omitted the peer: {stderr:?}"
    );
    assert!(
        stderr.contains("exec"),
        "the refusal omitted the service: {stderr:?}"
    );
    assert!(
        stderr.contains("Error: fabric:peer_not_permitted_for_service "),
        "the refusal did not carry its code: {stderr:?}"
    );

    client.shutdown().await?;
    server.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_exits_when_the_command_exits_even_if_a_background_child_holds_its_pipes() -> Result<()>
{
    // A command that starts something in the background and exits is an
    // ordinary thing to run remotely. The background child inherits the
    // command's stdout and stderr, and the exec server used to wait for both
    // pipes to reach end of file before it reported the exit status, so the
    // local `fabric exec` lived exactly as long as that child did: measured
    // live at 5.08 s for a `sleep 5 &` against 0.06 s for the same command
    // without it. The remote command's exit is the event to report; output a
    // stranger writes to the inherited pipes afterwards is not the command's.
    let _guard = local_slice_guard().await;
    let server_dir = TempDir::new()?;
    let client_dir = TempDir::new()?;
    let server_home = FabricHome::new(server_dir.path());
    let client_home = FabricHome::new(client_dir.path());
    let server = FabricNode::start(server_home.clone()).await?;
    let client = FabricNode::start(client_home.clone()).await?;
    trust_peer_allowing(
        &server_home,
        &server,
        client.id(),
        Some("client"),
        Some(client.addr()),
        &["exec", "echo"],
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

    // Control: the same command with nothing left behind. Most of this time is
    // two fresh daemons meeting for the first time, which is why the property
    // below is the difference, not the absolute.
    let exec = |script: &'static str| {
        let home = client_home.root().to_path_buf();
        async move {
            let started = Instant::now();
            let output = tokio::time::timeout(
                FABRIC_COMMAND_TIMEOUT,
                tokio::process::Command::new(fabric_bin())
                    .arg("--home")
                    .arg(home)
                    .args(["exec", "server", "--", "sh", "-c", script])
                    .output(),
            )
            .await
            .with_context(|| format!("fabric exec did not return for {script:?}"))??;
            Ok::<_, anyhow::Error>((output, started.elapsed()))
        }
    };
    let (control, control_lifetime) = exec("printf done; exit 3").await?;
    assert_eq!(
        control.status.code(),
        Some(3),
        "stderr: {}",
        String::from_utf8_lossy(&control.stderr)
    );

    let (output, client_lifetime) = exec("printf done; sleep 15 & exit 3").await?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    eprintln!(
        "MEASURE exec_client_lifetime_ms={} control_ms={} exit={:?}",
        client_lifetime.as_millis(),
        control_lifetime.as_millis(),
        output.status.code()
    );

    assert_eq!(output.status.code(), Some(3), "stderr: {stderr}");
    assert_eq!(stdout, "done", "stderr: {stderr}");
    // The command exits at once. Anything near the child's 15 s is the client
    // waiting for a pipe the command no longer owns; the exit frame may follow
    // the final output by at most the server's short drain grace.
    assert!(
        client_lifetime < Duration::from_secs(5),
        "fabric exec lived {client_lifetime:?} after a command that exited at once"
    );
    assert!(
        client_lifetime.saturating_sub(control_lifetime) < Duration::from_secs(2),
        "a background child added {:?} to the client's lifetime (control {control_lifetime:?})",
        client_lifetime.saturating_sub(control_lifetime)
    );

    // Every way a remote command can end must end its local client: success
    // and failure with a background child left behind, a death by signal, and
    // a command that never started. Each is bounded by the same difference
    // against the warm control, and each reports the code the shell would.
    // The shell's own code for an exec that cannot start differs by shell
    // (126 or 127); the point is that the client ends with the shell's code.
    let shapes: [(&str, &'static str, &[i32]); 4] = [
        (
            "success with a background child",
            "printf ok; sleep 15 & exit 0",
            &[0],
        ),
        (
            "failure with a background child",
            "printf no; sleep 15 & exit 9",
            &[9],
        ),
        ("killed by a signal", "sleep 15 & kill -TERM $$", &[1]),
        (
            "command that does not exist",
            "exec /nonexistent/fabric-test-binary",
            &[126, 127],
        ),
    ];
    for (name, script, expected) in shapes {
        let (output, lifetime) = exec(script).await?;
        eprintln!(
            "MEASURE shape={name:?} client_lifetime_ms={} exit={:?}",
            lifetime.as_millis(),
            output.status.code()
        );
        assert!(
            output
                .status
                .code()
                .is_some_and(|code| expected.contains(&code)),
            "{name}: exit {:?}, expected one of {expected:?}; stdout={:?} stderr={:?}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            lifetime.saturating_sub(control_lifetime) < Duration::from_secs(2),
            "{name}: the client lived {lifetime:?} against a control of {control_lifetime:?}"
        );
    }

    client.shutdown().await?;
    server.shutdown().await?;
    Ok(())
}

/// A peer that refuses exec by policy is a configuration, not a fault: doctor
/// says its build is unavailable and does not call the fleet unhealthy for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn doctor_reports_an_exec_refusing_peer_build_as_information() -> Result<()> {
    let _guard = local_slice_guard().await;
    let server_dir = TempDir::new()?;
    let client_dir = TempDir::new()?;
    let server_home = FabricHome::new(server_dir.path());
    let client_home = FabricHome::new(client_dir.path());
    let server = FabricNode::start(server_home.clone()).await?;
    let client = FabricNode::start(client_home.clone()).await?;

    let mut server_book = PeerBook::load(&server_home)?;
    server_book.add_with_allow(
        client.id(),
        Some("client".into()),
        Some(client.addr()),
        Some(vec!["echo".into()]),
    );
    server_book.save(&server_home)?;
    server.state().reload_peers().await?;
    trust_peer(
        &client_home,
        &client,
        server.id(),
        Some("server"),
        Some(server.addr()),
    )
    .await?;
    assert_eq!(client.ping("server").await?.bytes, 32);

    let output = tokio::time::timeout(
        FABRIC_COMMAND_TIMEOUT,
        tokio::process::Command::new(fabric_bin())
            .arg("--home")
            .arg(client_home.root())
            .arg("doctor")
            .output(),
    )
    .await
    .context("fabric doctor timed out")??;
    let stdout = String::from_utf8_lossy(&output.stdout);

    let versions: Vec<&str> = stdout
        .lines()
        .filter(|line| line.contains(" versions "))
        .collect();
    assert_eq!(versions.len(), 1, "doctor output: {stdout}");
    assert!(
        versions[0].starts_with("info "),
        "an exec refusal was not informational: {stdout}"
    );
    assert!(
        versions[0].contains("server") && versions[0].contains("does not serve exec"),
        "the line did not name the peer and the reason: {stdout}"
    );
    assert!(
        !stdout.lines().any(|line| line.starts_with("unknown ")),
        "an exec refusal was reported as unknown: {stdout}"
    );

    client.shutdown().await?;
    server.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_file_remains_authoritative_when_daemon_config_is_created() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());

    let node_b = FabricNode::start(node_b_home.clone()).await?;
    fs::write(
        node_a_home.peers_path(),
        format!(
            "allow_shell = true\n\n[[peers]]\nid = \"{}\"\nname = \"node-b\"\nallow = [\"echo\"]\n",
            node_b.id()
        ),
    )?;

    let node_a = FabricNode::start_with_options(node_a_home.clone(), true).await?;
    trust_peer(
        &node_b_home,
        &node_b,
        node_a.id(),
        Some("node-a"),
        Some(node_a.addr()),
    )
    .await?;

    let ControlResponse::Status { allow_shell, .. } = wait_for_status(&node_a_home).await? else {
        panic!("unexpected status response");
    };
    assert!(!allow_shell, "legacy global key created a shell grant");
    let ping = node_b.ping("node-a").await?;
    assert_eq!(ping.bytes, 32);
    assert!(!node_a_home.config_path().exists());
    assert!(
        node_a_home.peers_path().exists(),
        "peers.toml should remain the authoritative allow-list"
    );
    assert!(fs::read_to_string(node_a_home.peers_path())?.contains("node-b"));

    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

/// Finding 1 of the 2026-08-29 review. A dial to a peer that cannot be reached
/// held its permit for ever, and kept holding it after the consumer closed its
/// socket. With all 32 held, every `shell`, `exec` and new dial on the machine
/// waited with no error, while `status` and `ping` stayed green.
///
/// A roaming laptop is the peer that makes this live: it is unreachable most of
/// the time by design, and anything that dials it and gives up leaves a permit
/// behind.
///
/// Each offline consumer must see EOF or reset within 200 ms, and a fresh
/// dial to a real peer must still round-trip after the flood.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_abandoned_dial_to_an_unreachable_peer_releases_its_permit() -> Result<()> {
    let _guard = local_slice_guard().await;
    let node_a_dir = TempDir::new()?;
    let node_b_dir = TempDir::new()?;
    let node_a_home = FabricHome::new(node_a_dir.path());
    let node_b_home = FabricHome::new(node_b_dir.path());
    let node_a = FabricNode::start(node_a_home.clone()).await?;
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

    // A trusted peer with no address and nobody behind it: what a roaming
    // laptop looks like while it is asleep.
    let ghost = iroh::SecretKey::generate().public();
    trust_peer(&node_a_home, &node_a, ghost, Some("ghost"), None).await?;
    let ghost_socket = node_a.dial("ghost", "pty-view").await?;

    let echo_socket = node_b_dir.path().join("echo.sock");
    let echo_hits = Arc::new(AtomicUsize::new(0));
    let echo_task = spawn_echo_service(&echo_socket, echo_hits.clone()).await?;
    node_b.expose("pty-view", echo_socket).await?;
    let echo_dial = node_a.dial("node-b", "pty-view").await?;

    let state = node_a.state();
    let max = state.max_dial_handlers();
    assert_eq!(
        state.active_dial_handlers(),
        0,
        "permits in use before anything dialed"
    );

    let mut consumers = Vec::new();
    for _ in 0..max {
        consumers.push(UnixStream::connect(&ghost_socket).await?);
    }
    // Cached offline requests must end promptly, never occupy the whole cap.
    for consumer in &mut consumers {
        let mut byte = [0u8; 1];
        let closed =
            tokio::time::timeout(Duration::from_millis(200), consumer.read(&mut byte)).await;
        assert!(
            matches!(closed, Ok(Ok(0)) | Ok(Err(_))),
            "an offline consumer retained its permit"
        );
    }
    // Every consumer gives up. Nobody is waiting on any of these sessions now.
    drop(consumers);

    let released = wait_for_dial_handlers(&state, 0).await;
    assert_eq!(
        released, 0,
        "{released} dial permits are still held by sessions whose consumer closed. \
         Every shell, exec and dial on this machine now waits for a restart"
    );

    // The symptom a person sees, checked directly: a dial to a real peer works.
    let mut stream = tokio::time::timeout(LOCAL_IO_TIMEOUT, UnixStream::connect(&echo_dial))
        .await
        .context("connecting to the echo dial socket")??;
    tokio::time::timeout(
        LOCAL_IO_TIMEOUT,
        stream_round_trip(&mut stream, b"after-the-ghosts"),
    )
    .await
    .context("a dial to a reachable peer hung after abandoned dials to an unreachable one")??;

    echo_task.abort();
    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

/// Poll the permit count until it reads `want`, for up to 30 s. Returns the
/// last reading either way so the assertion can say what it saw.
async fn wait_for_dial_handlers(state: &fabric::daemon::DaemonState, want: usize) -> usize {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let now = state.active_dial_handlers();
        if now == want || Instant::now() >= deadline {
            return now;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn trust_peer(
    home: &FabricHome,
    node: &FabricNode,
    id: iroh::EndpointId,
    name: Option<&str>,
    addr: Option<iroh::EndpointAddr>,
) -> Result<()> {
    let mut peers = PeerBook::load(home)?;
    peers.add_with_allow(
        id,
        name.map(str::to_string),
        addr,
        Some(
            [
                "shell",
                "exec",
                "sync",
                "echo",
                "send-file",
                "pty-view",
                "stdio-cat",
                "idle-splice",
                "socket-soak",
                "peer-header",
                "plain-socket",
                "limited-cat",
                "bad-exec",
                "tcp-echo",
                "web",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
        ),
    );
    peers.save(home)?;
    node.state().reload_peers().await?;
    Ok(())
}

async fn exposed_protocols(home: &FabricHome) -> Result<Vec<String>> {
    let response = wait_for_status(home).await?;
    let ControlResponse::Status {
        exposed_protocols, ..
    } = response
    else {
        panic!("unexpected response: {response:?}");
    };
    Ok(exposed_protocols)
}

async fn wait_for_status(home: &FabricHome) -> Result<ControlResponse> {
    for _ in 0..50 {
        match send_control(home, ControlRequest::Status).await {
            Ok(response) => return Ok(response),
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
    send_control(home, ControlRequest::Status).await
}

/// The daemon's view of its current shared connection to `peer`, by label.
async fn connection_health(
    home: &FabricHome,
    peer: &str,
) -> Result<fabric::mux::CurrentConnectionHealth> {
    let response = wait_for_reachability_status(home).await?;
    let ControlResponse::ReachabilityStatus {
        current_connection_health,
        ..
    } = response
    else {
        panic!("unexpected response: {response:?}");
    };
    current_connection_health
        .get(peer)
        .cloned()
        .with_context(|| format!("no current connection to {peer}: {current_connection_health:?}"))
}

async fn wait_for_reachability_status(home: &FabricHome) -> Result<ControlResponse> {
    for _ in 0..50 {
        match send_control(home, ControlRequest::ReachabilityStatus).await {
            Ok(response) => return Ok(response),
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
    send_control(home, ControlRequest::ReachabilityStatus).await
}

async fn assert_status_exposes(home: &FabricHome, protocol: &str) -> Result<()> {
    let exposed = exposed_protocols(home).await?;
    assert!(
        exposed.iter().any(|entry| entry == protocol),
        "{protocol:?} missing from exposed protocols: {exposed:?}"
    );
    Ok(())
}

async fn assert_status_does_not_expose(home: &FabricHome, protocol: &str) -> Result<()> {
    let exposed = exposed_protocols(home).await?;
    assert!(
        exposed.iter().all(|entry| entry != protocol),
        "{protocol:?} unexpectedly exposed: {exposed:?}"
    );
    Ok(())
}

async fn assert_status_has_shell_grant(home: &FabricHome) -> Result<()> {
    let response = wait_for_status(home).await?;
    let ControlResponse::Status { allow_shell, .. } = response else {
        panic!("unexpected response: {response:?}");
    };
    assert!(allow_shell, "daemon should report a peer shell grant");
    Ok(())
}

async fn local_slice_guard() -> LocalSliceGuard {
    while LOCAL_SLICE_LOCKED
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(LOCAL_SLICE_SETTLE).await;
    LocalSliceGuard
}

fn fabric_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fabric")
}

#[cfg(unix)]
fn git_ok(cwd: Option<&Path>, args: &[&str]) -> Result<String> {
    let output = run_git_process(cwd, args, &[])?;
    assert_process_ok(&format!("git {args:?}"), &output)?;
    Ok(String::from_utf8(output.stdout)?.trim().to_string())
}

#[cfg(unix)]
fn git_bare_head(repository: &Path) -> Result<String> {
    git_ok(
        None,
        &[
            "--git-dir",
            repository.to_str().unwrap(),
            "rev-parse",
            "refs/heads/main",
        ],
    )
}

#[cfg(unix)]
fn run_git_process(
    cwd: Option<&Path>,
    args: &[&str],
    env: &[(&str, &OsStr)],
) -> Result<std::process::Output> {
    let mut command = Command::new("git");
    command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    for (name, value) in env {
        command.env(name, value);
    }
    let mut child = command
        .spawn()
        .with_context(|| format!("failed to spawn git {args:?}"))?;
    let started = Instant::now();
    let (status, timed_out) = loop {
        if let Some(status) = child.try_wait()? {
            break (status, false);
        }
        if started.elapsed() >= Duration::from_secs(60) {
            let _ = child.kill();
            break (child.wait()?, true);
        }
        thread::sleep(Duration::from_millis(20));
    };
    let mut stdout = Vec::new();
    child
        .stdout
        .take()
        .context("Git stdout was not piped")?
        .read_to_end(&mut stdout)?;
    let mut stderr = Vec::new();
    child
        .stderr
        .take()
        .context("Git stderr was not piped")?
        .read_to_end(&mut stderr)?;
    if timed_out {
        bail!(
            "git {args:?} timed out after 60 seconds\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr)
        );
    }
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

#[cfg(unix)]
fn assert_process_ok(label: &str, output: &std::process::Output) -> Result<()> {
    if output.status.success() {
        return Ok(());
    }
    bail!(
        "{label} failed with {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn run_fabric(home: &FabricHome, args: &[&str]) -> Result<String> {
    let mut child = Command::new(fabric_bin())
        .arg("--home")
        .arg(home.root())
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn fabric {args:?}"))?;
    let started = Instant::now();
    let (status, timed_out) = loop {
        if let Some(status) = child.try_wait()? {
            break (status, false);
        }
        if started.elapsed() >= FABRIC_COMMAND_TIMEOUT {
            let _ = child.kill();
            break (child.wait()?, true);
        }
        thread::sleep(Duration::from_millis(20));
    };

    let mut stdout = Vec::new();
    if let Some(mut pipe) = child.stdout.take() {
        pipe.read_to_end(&mut stdout)?;
    }
    let mut stderr = Vec::new();
    if let Some(mut pipe) = child.stderr.take() {
        pipe.read_to_end(&mut stderr)?;
    }

    if timed_out {
        bail!(
            "fabric {:?} timed out after {:?}\nstdout:\n{}\nstderr:\n{}",
            args,
            FABRIC_COMMAND_TIMEOUT,
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr)
        );
    }

    if !status.success() {
        bail!(
            "fabric {:?} failed with status {}\nstdout:\n{}\nstderr:\n{}",
            args,
            status,
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr)
        );
    }
    Ok(String::from_utf8(stdout)?.trim().to_string())
}

async fn spawn_echo_service(path: &Path, hits: Arc<AtomicUsize>) -> Result<JoinHandle<()>> {
    if path.exists() {
        fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    Ok(tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            hits.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(echo_connection(stream));
        }
    }))
}

async fn spawn_tcp_echo_service() -> Result<(String, Arc<AtomicUsize>, JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    let hits = Arc::new(AtomicUsize::new(0));
    let task_hits = hits.clone();
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            task_hits.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(tcp_echo_connection(stream));
        }
    });
    Ok((addr, hits, task))
}

/// A TCP echo service whose open connections all close when `restart` fires,
/// the way a local service drops its clients when it restarts. The listener
/// stays up, as the restarted service's would.
async fn spawn_restartable_tcp_service()
-> Result<(String, Arc<tokio::sync::Notify>, JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    let restart = Arc::new(tokio::sync::Notify::new());
    let task_restart = restart.clone();
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let restarted = task_restart.clone();
            tokio::spawn(async move {
                let restarted = restarted.notified();
                tokio::select! {
                    _ = tcp_echo_connection(stream) => {}
                    _ = restarted => {}
                }
            });
        }
    });
    Ok((addr, restart, task))
}

async fn echo_connection(stream: UnixStream) {
    let (mut read, mut write) = stream.into_split();
    let _ = tokio::io::copy(&mut read, &mut write).await;
}

async fn tcp_echo_connection(stream: TcpStream) {
    let (mut read, mut write) = stream.into_split();
    let _ = tokio::io::copy(&mut read, &mut write).await;
}

async fn unix_round_trip(socket: &PathBuf, payload: &[u8]) -> Result<Vec<u8>> {
    let mut stream = UnixStream::connect(socket).await?;
    stream_round_trip(&mut stream, payload).await
}

/// One request the way such a consumer makes it: connect, write, half-close,
/// read to EOF.
async fn tcp_one_request(addr: &str, payload: &[u8]) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(payload).await?;
    stream.shutdown().await?;
    let mut echoed = Vec::new();
    tokio::time::timeout(LOCAL_IO_TIMEOUT, stream.read_to_end(&mut echoed))
        .await
        .context("one-request echo timed out")??;
    Ok(echoed)
}

async fn tcp_round_trip(addr: &str, payload: &[u8]) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect(addr).await?;
    tcp_stream_round_trip(&mut stream, payload).await
}

async fn assert_tunnel_rejects_quickly(socket: &PathBuf, payload: &[u8]) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = UnixStream::connect(socket).await?;
        let _ = stream.write_all(payload).await;
        let mut buf = [0; 1];
        let read = stream.read(&mut buf).await?;
        if read != 0 {
            bail!("rejected tunnel unexpectedly returned {read} bytes");
        }
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("tunnel reject timed out")??;
    Ok(())
}

async fn stream_round_trip(stream: &mut UnixStream, payload: &[u8]) -> Result<Vec<u8>> {
    tokio::time::timeout(LOCAL_IO_TIMEOUT, async {
        stream.write_all(payload).await?;
        read_expected(stream, payload).await?;
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("unix round trip timed out")??;
    Ok(payload.to_vec())
}

async fn read_expected(stream: &mut UnixStream, expected: &[u8]) -> Result<()> {
    let mut response = vec![0; expected.len()];
    stream.read_exact(&mut response).await?;
    assert_eq!(response, expected);
    Ok(())
}

async fn tcp_stream_round_trip(stream: &mut TcpStream, payload: &[u8]) -> Result<Vec<u8>> {
    tokio::time::timeout(LOCAL_IO_TIMEOUT, async {
        stream.write_all(payload).await?;
        read_expected_tcp(stream, payload).await?;
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("tcp round trip timed out")??;
    Ok(payload.to_vec())
}

async fn read_expected_tcp(stream: &mut TcpStream, expected: &[u8]) -> Result<()> {
    let mut response = vec![0; expected.len()];
    stream.read_exact(&mut response).await?;
    assert_eq!(response, expected);
    Ok(())
}

async fn wait_for_file_contents(path: &Path, expected: &str) -> Result<()> {
    tokio::time::timeout(LOCAL_IO_TIMEOUT, async {
        loop {
            match fs::read_to_string(path) {
                Ok(contents) if contents == expected => return Ok(()),
                Ok(_) | Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    })
    .await
    .with_context(|| format!("{} did not contain {expected:?}", path.display()))?
}

fn pid_cat_argv(pid_file: &Path) -> Vec<String> {
    vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "printf '%s' \"$$\" > \"$1\"; exec cat".to_string(),
        "fabric-test".to_string(),
        pid_file.display().to_string(),
    ]
}

fn read_pid(path: &Path) -> Result<i32> {
    fs::read_to_string(path)?
        .parse()
        .with_context(|| format!("failed to parse pid from {}", path.display()))
}

fn process_running(pid: i32) -> bool {
    unsafe { libc::kill(pid, 0) == 0 }
}

async fn wait_for_process_exit(pid: i32) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        while process_running(pid) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok::<(), anyhow::Error>(())
    })
    .await
    .with_context(|| format!("process {pid} did not exit"))??;
    Ok(())
}

// ---------------------------------------------------------------------------
// NAMED PARTITION FAILURE MODES
//
// One test per way the network goes wrong, each measuring how long recovery
// took and asserting a stated bound. "It recovers" is not a property; "it
// carries bytes again within N seconds and nobody typed anything" is.
//
// EVERY TEST HERE IS A ROW IN docs/failure-modes.md, and every row there names
// the test that proves it. If you add a mode, add the row. If you change what a
// test proves, change the row. If you find a mode with no test, add the row
// anyway and write NOT PROVEN in it: a page listing only the failures we
// happened to test reads as a complete list of what can go wrong, and is not.
//
// That page is written for somebody who does not know fabric and is deciding
// whether to trust it on their own machines, so its numbers are the measured
// ones printed by these tests rather than adjectives.
// ---------------------------------------------------------------------------

/// How long a partition test will wait for the tunnel to carry bytes again.
/// Generous, because the assertion that matters is the MEASURED time printed
/// beside it, not this ceiling.
const RECOVERY_BUDGET: Duration = Duration::from_secs(30);

/// Wait until a NEW connection carries a payload again, and return how long.
///
/// This is the page-reload question: is the service reachable again. It is NOT
/// the recovery question, and on its own it guards nothing. A fresh dial builds
/// a fresh session and succeeds whether or not the retry loop exists at all,
/// which is exactly how the first version of these tests passed with recovery
/// removed. Every mode below therefore ALSO holds a live connection across the
/// partition, and that half is what fails when recovery is broken.
async fn time_until_tunnel_carries(local_addr: &str, payload: &[u8]) -> Result<Duration> {
    let started = std::time::Instant::now();
    loop {
        if started.elapsed() > RECOVERY_BUDGET {
            anyhow::bail!(
                "the tunnel never carried bytes again within {:?}, so service was \
                 NOT restored without intervention",
                RECOVERY_BUDGET
            );
        }
        if let Ok(mut stream) = TcpStream::connect(local_addr).await
            && tokio::time::timeout(
                Duration::from_secs(2),
                tcp_stream_round_trip(&mut stream, payload),
            )
            .await
            .is_ok()
        {
            return Ok(started.elapsed());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Stand up the everyday dev-server shape: a TCP service on one machine,
/// exposed, and dialed to a local port on the other.
async fn tcp_tunnel_pair() -> Result<(
    TempDir,
    TempDir,
    FabricHome,
    FabricHome,
    FabricNode,
    FabricNode,
    String,
    Arc<AtomicUsize>,
    JoinHandle<()>,
)> {
    let a_dir = TempDir::new()?;
    let b_dir = TempDir::new()?;
    let a_home = FabricHome::new(a_dir.path());
    let b_home = FabricHome::new(b_dir.path());
    let node_a = FabricNode::start(a_home.clone()).await?;
    let node_b = FabricNode::start(b_home.clone()).await?;
    trust_peer(
        &a_home,
        &node_a,
        node_b.id(),
        Some("node-b"),
        Some(node_b.addr()),
    )
    .await?;
    trust_peer(
        &b_home,
        &node_b,
        node_a.id(),
        Some("node-a"),
        Some(node_a.addr()),
    )
    .await?;

    let (echo_addr, hits, task) = spawn_tcp_echo_service().await?;
    run_fabric(&a_home, &["expose", "web", "--tcp", echo_addr.as_str()])?;
    let local_addr = run_fabric(&b_home, &["dial", "node-a", "web", "--tcp", "127.0.0.1:0"])?;
    // Wait for the tunnel to actually carry before handing it over. `dial`
    // binds the local port immediately, so a caller that connects straight away
    // is racing the first attach. Under a loaded machine that race is lost, and
    // the resulting timeout looks like a recovery failure in whichever test
    // happens to be running.
    time_until_tunnel_carries(&local_addr, b"ready").await?;
    Ok((
        a_dir, b_dir, a_home, b_home, node_a, node_b, local_addr, hits, task,
    ))
}

/// MODE 3: ASYMMETRIC. The exposing side stops accepting, while its own
/// outbound path stays up.
///
/// This is the one that usually breaks retry logic, because each side's view of
/// the other is different and only one of them knows anything is wrong.
///
/// The asymmetry is asserted rather than assumed: the blocked side must still
/// reach its peer while the peer cannot reach it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tunnel_recovers_from_an_asymmetric_partition() -> Result<()> {
    let _guard = local_slice_guard().await;
    let (_a_dir, _b_dir, a_home, _b_home, node_a, node_b, local_addr, _hits, task) =
        tcp_tunnel_pair().await?;

    // A LIVE connection, held across the partition. This is the live-reload
    // socket: the thing a browser leaves open and silently stops using.
    let mut live = TcpStream::connect(&local_addr).await?;
    tcp_stream_round_trip(&mut live, b"before").await?;

    // One direction only: A refuses new attaches and drops the live one.
    run_fabric(&a_home, &["debug", "block-tunnels"])?;
    run_fabric(&a_home, &["debug", "drop-tunnels"])?;
    // Written while the network is down. It must arrive later, unacknowledged
    // bytes being replayed by the session rather than lost.
    live.write_all(b"during-asymmetric").await?;

    // Prove the partition is genuinely one-way. A's own outbound still works,
    // or this is a full outage wearing an asymmetric name.
    let outbound = run_fabric(&a_home, &["ping", "node-b"]);
    assert!(
        outbound.is_ok(),
        "the blocked side lost its OUTBOUND path too, so this is not an \
         asymmetric partition and the test is measuring the wrong thing"
    );

    run_fabric(&a_home, &["debug", "unblock-tunnels"])?;

    // The held connection must resume on its own. THIS is the half that fails
    // when the retry loop is removed.
    let resumed = std::time::Instant::now();
    tokio::time::timeout(
        RECOVERY_BUDGET,
        read_expected_tcp(&mut live, b"during-asymmetric"),
    )
    .await
    .context("the LIVE connection never resumed after an asymmetric partition")??;
    let live_took = resumed.elapsed();
    tcp_stream_round_trip(&mut live, b"after-asymmetric").await?;

    let took = time_until_tunnel_carries(&local_addr, b"new-after-asymmetric").await?;
    println!(
        "MODE 3 asymmetric: live connection resumed in {live_took:?}, a new one \
         connected in {took:?}, nothing typed"
    );
    drop(live);

    task.abort();
    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

/// MODE 4: FLAPPING. Repeated brief drops, then one heal.
///
/// The question is not whether it recovers but whether BACKOFF makes recovery
/// take longer than the outage did. A retry schedule that widens on every
/// failure can leave a tunnel dark long after the network came back, and that
/// is indistinguishable from a hang to whoever is waiting.
///
/// So this measures recovery after five flaps and compares it against the
/// budget a single drop gets. It does not assert a specific backoff policy,
/// only that flapping does not turn a healed network into a long silence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flapping_does_not_make_recovery_slower_than_the_outage() -> Result<()> {
    let _guard = local_slice_guard().await;
    let (_a_dir, _b_dir, a_home, _b_home, node_a, node_b, local_addr, _hits, task) =
        tcp_tunnel_pair().await?;

    let mut live = TcpStream::connect(&local_addr).await?;
    tcp_stream_round_trip(&mut live, b"before").await?;

    for _ in 0..5 {
        run_fabric(&a_home, &["debug", "block-tunnels"])?;
        run_fabric(&a_home, &["debug", "drop-tunnels"])?;
        tokio::time::sleep(Duration::from_millis(200)).await;
        run_fabric(&a_home, &["debug", "unblock-tunnels"])?;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // The held connection must still be usable after five flaps.
    //
    // RED measurement before the fix: a single partition resumed in about 20
    // ms. Five 200 ms flaps resumed in 1.2 to 1.9 seconds, and sometimes took
    // the full 15-second backoff step.
    //
    // The cause is not mysterious. `next_delay` walks
    // 100, 250, 500, 1000, 2000, 5000, 10000, 15000 ms and only resets once an
    // attach had been stable for two seconds. A tunnel that flapped faster than
    // that never reset, so brief independent outages became one long outage.
    //
    // A successful protocol attach proves that the peer is back. The next loss
    // must therefore restart at the 100 ms step. A 1.5 second budget allows the
    // complete first three-step sequence, including maximum jitter, without
    // permitting a retained 2, 5, 10, or 15 second delay.
    let resumed = std::time::Instant::now();
    tokio::time::timeout(Duration::from_millis(1500), async {
        live.write_all(b"after-flapping").await?;
        read_expected_tcp(&mut live, b"after-flapping").await?;
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context(
        "the LIVE connection never resumed after flapping, even allowing for \
              a fresh three-step reconnect sequence",
    )??;
    let live_took = resumed.elapsed();

    let took = time_until_tunnel_carries(&local_addr, b"new-after-flapping").await?;
    println!(
        "MODE 4 flapping: live connection resumed in {live_took:?} after 5 flaps, \
         a new one connected in {took:?}, nothing typed"
    );
    drop(live);

    task.abort();
    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

/// Trust a peer and restrict it to a set of services.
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
        Some(allow.iter().map(|s| s.to_string()).collect()),
    );
    peers.save(home)?;
    node.state().reload_peers().await?;
    Ok(())
}

/// A peer restricted to other services cannot reach this one, and a permitted
/// peer is unaffected.
///
/// This is the sharing feature: "Alex may dial my web and nothing else" is the
/// same mechanism as "desktop may not". Both halves are asserted here, because a
/// permission system that denies everything is as useless as one that permits
/// everything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_not_permitted_for_a_service_cannot_reach_it() -> Result<()> {
    let _guard = local_slice_guard().await;
    let a_dir = TempDir::new()?;
    let b_dir = TempDir::new()?;
    let a_home = FabricHome::new(a_dir.path());
    let b_home = FabricHome::new(b_dir.path());
    let node_a = FabricNode::start(a_home.clone()).await?;
    let node_b = FabricNode::start(b_home.clone()).await?;

    // A trusts B, but only for `echo`. `web` is exposed and NOT listed.
    trust_peer_allowing(
        &a_home,
        &node_a,
        node_b.id(),
        Some("node-b"),
        Some(node_b.addr()),
        &["echo"],
    )
    .await?;
    trust_peer(
        &b_home,
        &node_b,
        node_a.id(),
        Some("node-a"),
        Some(node_a.addr()),
    )
    .await?;

    let (echo_addr, hits, task) = spawn_tcp_echo_service().await?;
    run_fabric(&a_home, &["expose", "web", "--tcp", echo_addr.as_str()])?;
    let local_addr = run_fabric(&b_home, &["dial", "node-a", "web", "--tcp", "127.0.0.1:0"])?;

    // The dial listener binds locally either way; the refusal happens when the
    // connection is actually made. So this must not carry bytes.
    let denied = async {
        let mut stream = TcpStream::connect(&local_addr).await?;
        tcp_stream_round_trip(&mut stream, b"should-not-arrive").await
    };
    assert!(
        tokio::time::timeout(Duration::from_secs(10), denied)
            .await
            .map(|r| r.is_err())
            .unwrap_or(true),
        "a peer with allow = [echo] reached `web`, so the gate is not gating"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "the exposed service was reached despite the peer not being permitted"
    );

    // Now permit it. The SAME dial must work, unchanged.
    trust_peer_allowing(
        &a_home,
        &node_a,
        node_b.id(),
        Some("node-b"),
        Some(node_b.addr()),
        &["echo", "web"],
    )
    .await?;
    let mut stream = TcpStream::connect(&local_addr).await?;
    tokio::time::timeout(
        Duration::from_secs(15),
        tcp_stream_round_trip(&mut stream, b"now-permitted"),
    )
    .await
    .context("a permitted peer could not reach the service it was just granted")??;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "the permitted dial did not reach the exposed service"
    );

    drop(stream);
    task.abort();
    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

/// MODE 5: THE FAR PEER RESTARTS MID-SESSION. New process, same identity.
///
/// This is not an edge case, it is the daily workflow: a dev server is
/// restarted while a browser is connected to it through the tunnel. The
/// question a person actually has is "do I have to reload the page", and it has
/// two halves that can differ:
///
///   1. Does a NEW request work again, with nothing typed?
///   2. Does the connection that was already open survive?
///
/// The second is the live-reload socket. A page that looks fine and has quietly
/// stopped updating is worse than one that visibly died, so this test records
/// which of the two actually happens rather than asserting the comfortable one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_restarting_mid_session_restores_service_without_intervention() -> Result<()> {
    let _guard = local_slice_guard().await;
    let a_dir = TempDir::new()?;
    let b_dir = TempDir::new()?;
    let a_home = FabricHome::new(a_dir.path());
    let b_home = FabricHome::new(b_dir.path());
    let node_a = FabricNode::start(a_home.clone()).await?;
    let node_b = FabricNode::start(b_home.clone()).await?;
    trust_peer(
        &a_home,
        &node_a,
        node_b.id(),
        Some("node-b"),
        Some(node_b.addr()),
    )
    .await?;
    trust_peer(
        &b_home,
        &node_b,
        node_a.id(),
        Some("node-a"),
        Some(node_a.addr()),
    )
    .await?;

    let (echo_addr, hits, task) = spawn_tcp_echo_service().await?;
    run_fabric(&a_home, &["expose", "web", "--tcp", echo_addr.as_str()])?;
    let local_addr = run_fabric(&b_home, &["dial", "node-a", "web", "--tcp", "127.0.0.1:0"])?;
    time_until_tunnel_carries(&local_addr, b"ready").await?;

    let mut live = TcpStream::connect(&local_addr).await?;
    tcp_stream_round_trip(&mut live, b"before-restart").await?;

    // The dev server's machine restarts fabric. Same identity, new process.
    node_a.shutdown().await?;

    // WHOSE PROBLEM IS IT? A successful request after recovery cannot say.
    //
    // A live-reload socket dying when the server restarts is normal and is not
    // fabric's doing: run the same dev server locally with no fabric involved
    // and the socket dies too, because the process that owned it is gone. What
    // makes it a non-event locally is that the CLIENT RECONNECTS, which vite and
    // webpack both do within a second or two.
    //
    // So the question is what happens to that reconnect through the tunnel. It
    // has two parts a real client cares about:
    //
    //   1. How long until a reconnect succeeds after the peer returns.
    //   2. What a reconnect attempted DURING the outage does. A prompt failure
    //      lets a retrying client try again; a hang holds it until its own
    //      timeout, which for a browser can be tens of seconds.
    //
    // Keep the peer down while measuring the second part. The old test started
    // this measurement after recovery, so its name and its proof disagreed.
    let during = std::time::Instant::now();
    let attempted_during_outage = tokio::time::timeout(Duration::from_secs(5), async {
        let mut probe = TcpStream::connect(&local_addr).await?;
        tcp_stream_round_trip(&mut probe, b"reconnect-during-outage").await
    })
    .await;
    let during_took = during.elapsed();
    let outcome = match &attempted_during_outage {
        Ok(Ok(_)) => "succeeded",
        Ok(Err(_)) => "failed promptly, so a retrying client retries",
        Err(_) => "HUNG, which holds a retrying client until its own timeout",
    };

    // A reconnect must not hang. If it does, a client that retries is punished
    // for retrying and the failure IS fabric's.
    assert!(
        during_took < Duration::from_secs(5),
        "a reconnect attempted during the outage hung for {during_took:?}. A \
         client that retries would be held until its own timeout, and that makes \
         this fabric's problem rather than the application's"
    );
    assert!(
        matches!(attempted_during_outage, Ok(Err(_))),
        "a request succeeded while the peer was stopped: {attempted_during_outage:?}"
    );

    let node_a = FabricNode::start(a_home.clone()).await?;
    trust_peer(
        &a_home,
        &node_a,
        node_b.id(),
        Some("node-b"),
        Some(node_b.addr()),
    )
    .await?;

    // Half one: a NEW request, which is a person reloading the page.
    let fresh = time_until_tunnel_carries(&local_addr, b"after-restart").await?;

    // Half two: the connection that was already open. Recorded, not demanded,
    // because whichever way it goes belongs in the document as a fact.
    let live_survived = tokio::time::timeout(Duration::from_secs(20), async {
        live.write_all(b"live-after-restart").await?;
        read_expected_tcp(&mut live, b"live-after-restart").await?;
        Ok::<(), anyhow::Error>(())
    })
    .await
    .map(|r| r.is_ok())
    .unwrap_or(false);

    println!(
        "MODE 5 peer restart: a reconnect attempted during the outage {outcome} \
         in {during_took:?}; a new request succeeded {fresh:?} after the restart; \
         the already-open connection survived: {live_survived}"
    );

    // The property that must hold either way: service is restored with nothing
    // typed. If a person must reload, the document has to say so, and that is
    // what `live_survived` records.
    assert!(
        hits.load(Ordering::SeqCst) >= 1,
        "the exposed service was never reached after the peer restarted"
    );

    drop(live);
    task.abort();
    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

/// MODE 2: A LONG DROP. Does anything time out permanently and never come back?
///
/// The backoff ceiling is 15 seconds, so a 90 second outage walks the whole
/// schedule several times over and sits at the top of it. That is the state
/// where a retry loop with a bad terminal condition gives up for good, and the
/// difference between "slow" and "never" is the only thing that matters here.
///
/// 90 seconds rather than the "minutes" in the brief: it clears the ceiling with
/// room to spare, and a test nobody will run because it takes five minutes
/// proves less than one that runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_outage_does_not_time_out_permanently() -> Result<()> {
    let _guard = local_slice_guard().await;
    let (_a_dir, _b_dir, a_home, _b_home, node_a, node_b, local_addr, _hits, task) =
        tcp_tunnel_pair().await?;

    let mut live = TcpStream::connect(&local_addr).await?;
    tcp_stream_round_trip(&mut live, b"before").await?;

    run_fabric(&a_home, &["debug", "block-tunnels"])?;
    run_fabric(&a_home, &["debug", "drop-tunnels"])?;
    live.write_all(b"during-long-outage").await?;

    // Ninety seconds of nothing working.
    tokio::time::sleep(Duration::from_secs(90)).await;
    run_fabric(&a_home, &["debug", "unblock-tunnels"])?;

    let resumed = std::time::Instant::now();
    tokio::time::timeout(
        Duration::from_secs(45),
        read_expected_tcp(&mut live, b"during-long-outage"),
    )
    .await
    .context(
        "after a 90 second outage the live connection never came back, so \
         something timed out permanently",
    )??;
    let live_took = resumed.elapsed();
    let fresh = time_until_tunnel_carries(&local_addr, b"after-long-outage").await?;
    println!(
        "MODE 2 long outage (90 s): live connection resumed in {live_took:?}, a new \
         one connected in {fresh:?}, nothing typed"
    );

    drop(live);
    task.abort();
    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn registered_dials_and_default_exposure_survive_both_daemon_restarts() -> Result<()> {
    let _guard = local_slice_guard().await;
    let a_dir = TempDir::new()?;
    let b_dir = TempDir::new()?;
    let a_home = FabricHome::new(a_dir.path());
    let b_home = FabricHome::new(b_dir.path());
    let a = FabricNode::start(a_home.clone()).await?;
    let b = FabricNode::start(b_home.clone()).await?;
    trust_peer(&a_home, &a, b.id(), Some("node-b"), Some(b.addr())).await?;
    trust_peer(&b_home, &b, a.id(), Some("node-a"), Some(a.addr())).await?;
    a.expose_exec("stdio-cat", vec!["/bin/cat".into()]).await?;
    let socket = b.dial("node-a", "stdio-cat").await?;
    let addr = b
        .dial_tcp("node-a", "stdio-cat", "127.0.0.1:0".into())
        .await?;
    assert_eq!(tcp_round_trip(&addr, b"before").await?, b"before");
    b.shutdown().await?;
    a.shutdown().await?;
    let a = FabricNode::start(a_home.clone()).await?;
    let b = FabricNode::start(b_home.clone()).await?;
    // Address hints are refreshed just as discovery would refresh them in a mesh.
    trust_peer(&a_home, &a, b.id(), Some("node-b"), Some(b.addr())).await?;
    trust_peer(&b_home, &b, a.id(), Some("node-a"), Some(a.addr())).await?;
    assert_status_exposes(&a_home, "stdio-cat").await?;
    assert!(
        socket.exists(),
        "the registered Unix dial vanished on daemon restart"
    );
    assert_eq!(
        unix_round_trip(&socket, b"after-unix").await?,
        b"after-unix"
    );
    assert_eq!(tcp_round_trip(&addr, b"after-tcp").await?, b"after-tcp");
    run_fabric(&b_home, &["undial", "node-a", "stdio-cat"])?;
    assert!(!socket.exists());
    assert!(FabricConfig::load(&b_home)?.dials().is_empty());
    b.shutdown().await?;
    let b = FabricNode::start(b_home.clone()).await?;
    assert!(
        !socket.exists(),
        "an undialed listener returned after restart"
    );
    assert!(TcpStream::connect(&addr).await.is_err());
    b.shutdown().await?;
    a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offline_peer_closes_new_tcp_requests_in_milliseconds_without_retry_errors() -> Result<()>
{
    let _guard = local_slice_guard().await;
    let a_dir = TempDir::new()?;
    let b_dir = TempDir::new()?;
    let a_home = FabricHome::new(a_dir.path());
    let b_home = FabricHome::new(b_dir.path());
    let a = FabricNode::start(a_home.clone()).await?;
    let b = FabricNode::start(b_home.clone()).await?;
    trust_peer(&a_home, &a, b.id(), Some("node-b"), Some(b.addr())).await?;
    trust_peer(&b_home, &b, a.id(), Some("node-a"), Some(a.addr())).await?;
    a.expose_exec("stdio-cat", vec!["/bin/cat".into()]).await?;
    let addr = b
        .dial_tcp("node-a", "stdio-cat", "127.0.0.1:0".into())
        .await?;
    assert_eq!(tcp_round_trip(&addr, b"online").await?, b"online");
    let a_id = a.id();
    a.shutdown().await?;
    // One bounded discovery attempt establishes absence; later requests use it.
    let mut initial = TcpStream::connect(&addr).await?;
    let mut byte = [0u8; 1];
    let _ = tokio::time::timeout(Duration::from_secs(5), initial.read(&mut byte)).await?;
    for _ in 0..4 {
        let mut request = TcpStream::connect(&addr).await?;
        let started = Instant::now();
        let result =
            tokio::time::timeout(Duration::from_millis(200), request.read(&mut byte)).await;
        assert!(
            matches!(result, Ok(Ok(0)) | Ok(Err(_))),
            "offline TCP request hung for {:?}",
            started.elapsed()
        );
    }
    let response = send_control(&b_home, ControlRequest::ReachabilityStatus).await?;
    let ControlResponse::ReachabilityStatus {
        connection_telemetry,
        ..
    } = response
    else {
        unreachable!()
    };
    assert!(
        connection_telemetry
            .values()
            .all(|stats| stats.resume_failures == 0 && stats.probes_unreachable == 0),
        "absence was counted as an error: {connection_telemetry:?}"
    );
    let returned_at = Instant::now();
    let a = FabricNode::start(a_home.clone()).await?;
    assert_eq!(a.id(), a_id);
    // B retains its old address hint. A announces itself from its new port;
    // no re-dial, peer reload or helper on B is allowed here.
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(answer) = tcp_round_trip(&addr, b"returned").await {
                assert_eq!(answer, b"returned");
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    println!(
        "cached offline requests <=200 ms; return tunnel ready in {:?}",
        returned_at.elapsed()
    );
    b.shutdown().await?;
    a.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_online_signal_answers_without_an_application_request() -> Result<()> {
    let _guard = local_slice_guard().await;
    let a_dir = TempDir::new()?;
    let b_dir = TempDir::new()?;
    let a_home = FabricHome::new(a_dir.path());
    let b_home = FabricHome::new(b_dir.path());
    let a = FabricNode::start(a_home.clone()).await?;
    let b = FabricNode::start(b_home.clone()).await?;
    trust_peer(&a_home, &a, b.id(), Some("node-b"), Some(b.addr())).await?;
    trust_peer(&b_home, &b, a.id(), Some("node-a"), Some(a.addr())).await?;
    let mut socket = UnixStream::connect(a_home.control_socket_path()).await?;
    socket
        .write_all(b"{\"type\":\"peer_events\",\"after\":0,\"timeout_ms\":3000}\n")
        .await?;
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(4), socket.read_to_end(&mut raw)).await??;
    let response: serde_json::Value = serde_json::from_slice(&raw)?;
    assert_eq!(
        response["type"], "peer_events",
        "no online subscription: {response}"
    );
    assert!(
        response["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["peer_id"] == b.id().to_string() && event["online"] == true),
        "the daemon did not announce its peer without a consumer: {response}"
    );
    b.shutdown().await?;
    a.shutdown().await?;
    Ok(())
}

/// Exercise the actual CLI and process lease, rather than in-process node
/// shutdown (which never owns the daemon lease). The live half alternates a
/// normal child with one that inherits SIGTERM ignored through exec. CI runs
/// 10 cycles per mode; FABRIC_DOWN_CYCLES=100 runs the full release check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn down_then_up_is_a_barrier_for_idle_and_live_exec_cycles() -> Result<()> {
    let cycles = match std::env::var("FABRIC_DOWN_CYCLES") {
        Ok(value) => value
            .parse::<usize>()
            .context("FABRIC_DOWN_CYCLES must be an integer of at least 2")?,
        Err(std::env::VarError::NotPresent) => 10,
        Err(error) => return Err(error.into()),
    };
    if cycles < 2 {
        bail!(
            "FABRIC_DOWN_CYCLES must be at least 2 to cover normal and SIGTERM-ignoring children"
        );
    }
    let _guard = local_slice_guard().await;
    let server_dir = TempDir::new()?;
    let client_dir = TempDir::new()?;
    let server_home = FabricHome::new(server_dir.path());
    let client_home = FabricHome::new(client_dir.path());
    struct StopOnDrop(FabricHome);
    impl Drop for StopOnDrop {
        fn drop(&mut self) {
            let _ = run_fabric(&self.0, &["down"]);
        }
    }
    run_fabric(&server_home, &["up"])?;
    let _cleanup = StopOnDrop(server_home.clone());
    let started = Instant::now();
    for cycle in 0..cycles {
        run_fabric(&server_home, &["down"]).with_context(|| format!("idle down {cycle}"))?;
        assert!(
            fabric::daemon::daemon_lock_available(&server_home)?,
            "idle down {cycle} returned with lease held"
        );
        run_fabric(&server_home, &["up"]).with_context(|| format!("idle up {cycle}"))?;
    }
    println!("idle down/up: {cycles}/{cycles} in {:?}", started.elapsed());

    let client = FabricNode::start(client_home.clone()).await?;
    let server_id = run_fabric(&server_home, &["id"])?;
    let server_id = server_id.trim().parse::<iroh::EndpointId>()?;
    run_fabric(
        &server_home,
        &[
            "add",
            &client.id().to_string(),
            "client",
            "--allow",
            "stdio-cat/normal,stdio-cat/ignore-term",
            "--inbound-only",
        ],
    )?;
    for (protocol, script) in [
        ("stdio-cat/normal", "printf ready; exec cat"),
        (
            "stdio-cat/ignore-term",
            "trap '' TERM; printf ready; exec cat",
        ),
    ] {
        run_fabric(
            &server_home,
            &["expose", protocol, "--exec", "--", "/bin/sh", "-c", script],
        )?;
    }
    let started = Instant::now();
    for cycle in 0..cycles {
        let addr: iroh::EndpointAddr = serde_json::from_str(&run_fabric(&server_home, &["addr"])?)?;
        trust_peer(&client_home, &client, server_id, Some("server"), Some(addr)).await?;
        let protocol = if cycle % 2 == 0 {
            "stdio-cat/normal"
        } else {
            "stdio-cat/ignore-term"
        };
        let path = client.dial("server", protocol).await?;
        let mut stream = UnixStream::connect(path).await?;
        let mut ready = [0; 5];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut ready)).await??;
        assert_eq!(&ready, b"ready", "live exec must start before down {cycle}");
        run_fabric(&server_home, &["down"]).with_context(|| format!("live down {cycle}"))?;
        assert!(
            fabric::daemon::daemon_lock_available(&server_home)?,
            "live down {cycle} returned with lease held"
        );
        run_fabric(&server_home, &["up"]).with_context(|| format!("live up {cycle}"))?;
        drop(stream);
    }
    println!(
        "live exec down/up: {cycles}/{cycles} ({} SIGTERM-ignoring children) in {:?}",
        cycles / 2,
        started.elapsed()
    );
    client.shutdown().await?;
    Ok(())
}

/// The detached restart helper must carry the explicit runtime-mode choice;
/// otherwise a healthy restart quietly replaces effective runtime policy with
/// the static-only book.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_peer_mode_and_grants_survive_the_real_restart_helper() -> Result<()> {
    use fabric::runtime_peers::{Direction, Operation, Request, Transaction};
    let _serial = local_slice_guard().await;
    let dir = TempDir::new()?;
    let home = FabricHome::new(dir.path());
    struct Cleanup(FabricHome);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = run_fabric(&self.0, &["down"]);
        }
    }
    let _cleanup = Cleanup(home.clone());
    run_fabric(&home, &["up", "--runtime-peers"])?;
    let list = || ControlRequest::RuntimePeers {
        request: Request::List { cursor: None },
    };
    let before = match send_control(&home, list()).await? {
        ControlResponse::RuntimePeers { reply } => {
            reply.snapshot.context("missing runtime snapshot")?
        }
        other => bail!("unexpected runtime response {other:?}"),
    };
    let node_id = iroh::SecretKey::from_bytes(&[93; 32]).public();
    let request = ControlRequest::RuntimePeers {
        request: Request::Batch {
            transaction: Transaction {
                owner: "controller-a".into(),
                request_id: "install".into(),
                expected_revision: 0,
                operations: vec![
                    Operation::AddPeer {
                        node_id,
                        name: Some("phone".into()),
                        direction: Some(Direction::InboundOnly),
                        addr: None,
                    },
                    Operation::SetGrants {
                        node_id,
                        grants: vec!["work/0".into()],
                    },
                ],
            },
        },
    };
    match send_control(&home, request).await? {
        ControlResponse::RuntimePeers { reply } => {
            assert!(reply.error.is_none(), "{:?}", reply.error);
            assert_eq!(reply.mutation.unwrap().committed_revision, 1);
        }
        other => bail!("unexpected runtime response {other:?}"),
    }
    assert!(matches!(
        send_control(&home, ControlRequest::Restart { allow_shell: None }).await?,
        ControlResponse::Restarting { .. }
    ));
    let after = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Ok(ControlResponse::RuntimePeers { reply }) = send_control(&home, list()).await {
                if let Some(snapshot) = reply.snapshot {
                    if snapshot.instance != before.instance {
                        break snapshot;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .context("restart helper did not restore runtime mode")?;
    assert_eq!(after.policy_revision, 1);
    assert_eq!(after.peers.len(), 1);
    assert_eq!(after.peers[0].node_id, node_id);
    assert!(after.peers[0].services.contains_key("work/0"));
    assert!(!after.peers[0].services.contains_key("echo"));
    assert!(
        !home.peers_path().exists(),
        "runtime operations created static peer input"
    );
    run_fabric(&home, &["down"])?;
    Ok(())
}
