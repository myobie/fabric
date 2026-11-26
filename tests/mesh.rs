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
