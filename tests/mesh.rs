//! Real daemons on one machine, through the multi-node harness in
//! tests/support/mesh.rs: admission by key, node rules, refusals, and
//! `fabric connect` to an exposure.

mod support;

use anyhow::Result;
use support::mesh::{Mesh, stderr, stdout, wait_until};

/// A holder of a key joins with `fabric trust key import`, no restart on
/// either side, and both machines admit each other with the key's grants.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn key_admission_works_both_ways_without_a_restart() -> Result<()> {
    let mesh = Mesh::start(3).await?;
    let (hub, laptop, other) = (mesh.node(0), mesh.node(1), mesh.node(2));

    // Before admission nobody gets in.
    let refused = laptop.run(&["ping", &hub.id]).await?;
    assert!(!refused.status.success(), "{}", stdout(&refused));

    mesh.join_by_key(hub, &[laptop, other], "fleet", &["echo"])
        .await?;
    laptop.ok(&["ping", &hub.id]).await?;
    hub.ok(&["ping", &laptop.id]).await?;
    // The third machine learned of the laptop through the member list.
    other.wait_member(laptop).await?;
    laptop.wait_member(other).await?;
    wait_until("the laptop to reach the other member", || async {
        laptop
            .run(&["ping", &other.id])
            .await
            .is_ok_and(|output| output.status.success())
    })
    .await?;
    Ok(())
}

/// A node rule grants exactly what it lists, and a hand edit to peers.toml
/// followed by a reload changes that on the running daemon.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_rule_grants_what_it_lists_and_reloads_live() -> Result<()> {
    let mesh = Mesh::start(2).await?;
    let (server, client) = (mesh.node(0), mesh.node(1));
    mesh.trust(server, client, &["echo"]).await?;
    mesh.trust(client, server, &[]).await?;
    client.ok(&["ping", &server.name]).await?;

    // The file equivalent: rewrite the rule without echo.
    server
        .write_peers(&format!(
            "[[trust]]\nwho = \"node:{}\"\nname = \"{}\"\n",
            client.id, client.name
        ))
        .await?;
    let output = client.run(&["ping", &server.name]).await?;
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("has not granted this machine echo"),
        "{}",
        stderr(&output)
    );
    Ok(())
}

/// A node no rule names is refused outright, and a deny wins over a grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strangers_and_denied_nodes_are_refused() -> Result<()> {
    let mesh = Mesh::start(3).await?;
    let (server, friend, stranger) = (mesh.node(0), mesh.node(1), mesh.node(2));
    mesh.trust(server, friend, &["echo"]).await?;
    mesh.trust(friend, server, &[]).await?;
    mesh.trust(stranger, server, &[]).await?;
    friend.ok(&["ping", &server.name]).await?;

    let output = stranger.run(&["ping", &server.name]).await?;
    assert!(!output.status.success(), "a stranger could ping");

    server
        .ok(&[
            "trust",
            "add",
            &format!("node:{}", friend.id),
            "--deny",
            "*",
        ])
        .await?;
    let output = friend.run(&["ping", &server.name]).await?;
    assert!(!output.status.success(), "a denied node could still ping");
    Ok(())
}

/// `fabric connect` joins stdin and stdout to an `--exec` exposure on a peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_reaches_an_exec_exposure() -> Result<()> {
    let mesh = Mesh::start(2).await?;
    let (server, client) = (mesh.node(0), mesh.node(1));
    mesh.trust(server, client, &["dial:upper"]).await?;
    mesh.trust(client, server, &[]).await?;
    server
        .ok(&["expose", "upper", "--exec", "--", "tr", "a-z", "A-Z"])
        .await?;

    let output = client
        .connect_with_input(server, "upper", b"hello over fabric\n")
        .await?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output), "HELLO OVER FABRIC\n");
    Ok(())
}

/// `fabric connect` says why it could not connect, on stderr with the code,
/// and exits with the code's status: 77 for a refusal, 69 for a fault.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_explains_a_refusal_a_missing_service_and_an_unreachable_peer() -> Result<()> {
    let mesh = Mesh::start(3).await?;
    let (server, client, stranger) = (mesh.node(0), mesh.node(1), mesh.node(2));
    mesh.trust(server, client, &["dial:upper"]).await?;
    mesh.trust(client, server, &[]).await?;
    mesh.trust(stranger, server, &[]).await?;
    server
        .ok(&["expose", "upper", "--exec", "--", "tr", "a-z", "A-Z"])
        .await?;
    server
        .ok(&["expose", "secret", "--exec", "--", "cat"])
        .await?;

    let cases: [(&support::mesh::Node, &str, &str, i32); 3] = [
        (client, "secret", "peer_not_permitted_for_service", 77),
        (client, "nothing-here", "service_not_exposed", 69),
        (stranger, "upper", "peer_not_in_allow_list", 77),
    ];
    for (node, service, code, status) in cases {
        let output = node.connect_with_input(server, service, b"x\n").await?;
        let err = stderr(&output);
        assert_eq!(
            output.status.code(),
            Some(status),
            "{} connect {service}: {err}",
            node.name
        );
        assert!(
            err.contains(&format!("fabric:{code}")),
            "{} connect {service}: {err}",
            node.name
        );
        assert!(stdout(&output).is_empty());
    }

    // An unreachable peer: stopped, so nothing answers within the wait.
    server.stop().await?;
    let output = client
        .run_with_input(&["connect", &server.name, "upper", "--wait", "1"], b"x\n")
        .await?;
    let err = stderr(&output);
    assert_eq!(output.status.code(), Some(69), "{err}");
    assert!(
        err.contains("fabric:peer_offline") || err.contains("fabric:unreachable"),
        "{err}"
    );
    Ok(())
}

/// An HTTP/1.1 server answering every request with its path.
async fn path_echo_server() -> Result<std::net::SocketAddr> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if socket.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    head.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&head).to_string();
                let path = head.split_whitespace().nth(1).unwrap_or("?").to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{path}",
                    path.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    Ok(addr)
}

fn free_local_addr() -> Result<std::net::SocketAddr> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?)
}

/// GET `path` from `addr`; the status code, or None when nothing answers.
async fn http_status(addr: std::net::SocketAddr, path: &str) -> Option<u16> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut socket = tokio::net::TcpStream::connect(addr).await.ok()?;
    let request = format!("GET {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n");
    socket.write_all(request.as_bytes()).await.ok()?;
    let mut response = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        socket.read_to_end(&mut response),
    )
    .await
    .ok()?
    .ok()?;
    String::from_utf8_lossy(&response)
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// `fabric edge add | rm | listen`, and a hand edit with `fabric edge reload`,
/// take effect on the running daemon: a new route works, a removed one is a
/// 404 at once, and a new listen address is bound and the old one released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edge_changes_apply_to_a_running_daemon() -> Result<()> {
    let mesh = Mesh::start(2).await?;
    let (service, edge) = (mesh.node(0), mesh.node(1));
    let upstream = path_echo_server().await?;
    service
        .ok(&["expose", "web", "--tcp", &upstream.to_string()])
        .await?;
    mesh.trust(service, edge, &["dial:web"]).await?;
    mesh.trust(edge, service, &[]).await?;

    let first = free_local_addr()?;
    edge.ok(&["edge", "listen", &first.to_string()]).await?;
    let web = edge
        .ok(&[
            "edge",
            "add",
            "web",
            "--peer",
            &service.name,
            "--service",
            "web",
        ])
        .await?;
    wait_until("the new route to answer", || async {
        http_status(first, &format!("{web}/hello")).await == Some(200)
    })
    .await?;

    // A second route, added while the first is in use.
    let other = edge
        .ok(&[
            "edge",
            "add",
            "other",
            "--peer",
            &service.name,
            "--service",
            "web",
        ])
        .await?;
    assert_eq!(http_status(first, &format!("{other}/x")).await, Some(200));

    // Removed: 404 at once, and the other route still works.
    edge.ok(&["edge", "rm", "web"]).await?;
    assert_eq!(http_status(first, &format!("{web}/hello")).await, Some(404));
    assert_eq!(http_status(first, &format!("{other}/x")).await, Some(200));

    // A new listen address is bound and the old one released.
    let second = free_local_addr()?;
    edge.ok(&["edge", "listen", &second.to_string()]).await?;
    wait_until("the edge to answer on its new address", || async {
        http_status(second, &format!("{other}/x")).await == Some(200)
    })
    .await?;
    wait_until("the old address to be released", || async {
        tokio::net::TcpStream::connect(first).await.is_err()
    })
    .await?;

    // A hand edit, applied with `fabric edge reload`: drop every route.
    let config_path = edge.home.join("config.toml");
    let mut config: toml::Table = std::fs::read_to_string(&config_path)?.parse()?;
    config
        .get_mut("edge")
        .and_then(|edge| edge.as_table_mut())
        .expect("config.toml has an [edge] section")
        .remove("route");
    std::fs::write(&config_path, toml::to_string(&config)?)?;
    edge.ok(&["edge", "reload"]).await?;
    assert_eq!(http_status(second, &format!("{other}/x")).await, Some(404));
    Ok(())
}
