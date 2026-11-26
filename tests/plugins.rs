//! The exec, send-file and shell plugins between real daemons, set up the way
//! a person would (`fabric plugin add`, or config.toml by hand) and granted by
//! `[[trust]]` rules at the plugin and the part level.

mod support;

use anyhow::Result;
use support::mesh::{Mesh, Node, stderr, stdout};

/// A server with the exec plugin, and a client it trusts with `allow`.
async fn exec_pair(allow: &[&str]) -> Result<Mesh> {
    let mesh = Mesh::start(2).await?;
    let (server, client) = (mesh.node(0), mesh.node(1));
    server.ok(&["plugin", "add", "exec"]).await?;
    mesh.trust(server, client, allow).await?;
    mesh.trust(client, server, &[]).await?;
    Ok(mesh)
}

async fn exec(client: &Node, server: &Node, cmd: &[&str]) -> Result<std::process::Output> {
    let mut args = vec!["exec", server.name.as_str(), "--"];
    args.extend_from_slice(cmd);
    client.run(&args).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exec_keeps_stdout_stderr_and_the_exit_code_apart() -> Result<()> {
    let mesh = exec_pair(&["plugin:exec"]).await?;
    let (server, client) = (mesh.node(0), mesh.node(1));
    let output = exec(
        client,
        server,
        &["sh", "-c", "printf out; printf err >&2; exit 7"],
    )
    .await?;
    assert_eq!(stdout(&output), "out");
    assert_eq!(stderr(&output), "err");
    assert_eq!(output.status.code(), Some(7));

    // The command runs with the peer's identity in its environment.
    let output = exec(client, server, &["sh", "-c", "printf %s \"$FABRIC_PEER\""]).await?;
    assert_eq!(stdout(&output), client.id);

    // `fabric exec <peer> -- fabric …` finds the fabric next to the plugin.
    let output = exec(client, server, &["fabric", "id"]).await?;
    assert_eq!(stdout(&output).trim(), server.id);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_part_grant_allows_only_that_part_and_a_part_deny_wins() -> Result<()> {
    // Granted the part by name: runs.
    let mesh = exec_pair(&["plugin:exec/run"]).await?;
    let (server, client) = (mesh.node(0), mesh.node(1));
    let output = exec(client, server, &["true"]).await?;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));

    // The whole plugin allowed, its one part denied: refused, exit 126.
    server
        .ok(&[
            "trust",
            "add",
            &format!("node:{}", client.id),
            "--allow",
            "plugin:exec",
            "--deny",
            "plugin:exec/run",
        ])
        .await?;
    let output = exec(client, server, &["true"]).await?;
    assert_eq!(output.status.code(), Some(126), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("fabric:peer_not_permitted_for_service"),
        "{}",
        stderr(&output)
    );

    // Granted some other part only: the plugin lets the stream in and refuses.
    server
        .ok(&[
            "trust",
            "add",
            &format!("node:{}", client.id),
            "--allow",
            "plugin:exec/something-else",
        ])
        .await?;
    let output = exec(client, server, &["true"]).await?;
    assert_eq!(output.status.code(), Some(126), "{}", stderr(&output));

    // Not granted the plugin at all: the daemon refuses, still 126.
    server
        .ok(&[
            "trust",
            "add",
            &format!("node:{}", client.id),
            "--allow",
            "echo",
        ])
        .await?;
    let output = exec(client, server, &["true"]).await?;
    assert_eq!(output.status.code(), Some(126), "{}", stderr(&output));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plugin_can_be_set_up_by_hand_in_config_toml() -> Result<()> {
    let mesh = Mesh::start(2).await?;
    let (server, client) = (mesh.node(0), mesh.node(1));
    server.stop().await?;
    let config_path = server.home.join("config.toml");
    let mut config = std::fs::read_to_string(&config_path)?;
    config.push_str(
        "\n[[exposes]]\nprotocol = \"run-here\"\nplugin = \"exec\"\ntype = \"exec\"\nargv = [\"fabric-exec\", \"serve\"]\n",
    );
    std::fs::write(&config_path, config)?;
    std::fs::write(
        server.home.join("peers.toml"),
        format!(
            "[[trust]]\nwho = \"node:{}\"\nname = \"{}\"\nallow = [\"plugin:run-here\"]\n",
            client.id, client.name
        ),
    )?;
    server.start().await?;
    mesh.trust(client, server, &[]).await?;
    let output = client
        .run(&[
            "exec",
            &server.name,
            "--service",
            "run-here",
            "--",
            "echo",
            "by hand",
        ])
        .await?;
    assert_eq!(stdout(&output), "by hand\n", "{}", stderr(&output));
    let listed = server.ok(&["plugin", "list"]).await?;
    assert!(listed.contains("run-here\tfabric-exec"), "{listed}");
    let parts = server.ok(&["plugin", "parts", "run-here"]).await?;
    assert_eq!(parts, "run");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn send_file_lands_in_the_senders_inbox() -> Result<()> {
    let mesh = Mesh::start(2).await?;
    let (server, client) = (mesh.node(0), mesh.node(1));
    server.ok(&["plugin", "add", "send-file"]).await?;
    mesh.trust(server, client, &["plugin:send-file"]).await?;
    mesh.trust(client, server, &[]).await?;
    let file = mesh.dir().join("notes.txt");
    std::fs::write(&file, b"hello inbox")?;
    let sent = client
        .ok(&[
            "send-file",
            &server.name,
            file.to_str().unwrap(),
            "--as",
            "sub/notes.txt",
        ])
        .await?;
    assert!(sent.contains("sent\t11 bytes"), "{sent}");
    let landed = server
        .home
        .join("inbox")
        .join(&client.id)
        .join("sub/notes.txt");
    assert_eq!(std::fs::read(&landed)?, b"hello inbox");

    // A name that escapes the inbox is refused before anything is sent.
    let output = client
        .run(&[
            "send-file",
            &server.name,
            file.to_str().unwrap(),
            "--as",
            "../escape",
        ])
        .await?;
    assert!(!output.status.success());

    // Without the send part the receiver refuses.
    server
        .ok(&[
            "trust",
            "add",
            &format!("node:{}", client.id),
            "--allow",
            "plugin:send-file",
            "--deny",
            "plugin:send-file/send",
        ])
        .await?;
    let output = client
        .run(&[
            "send-file",
            &server.name,
            file.to_str().unwrap(),
            "--as",
            "two",
        ])
        .await?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("refused"), "{}", stderr(&output));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shell_runs_commands_and_returns_their_exit_status() -> Result<()> {
    let mesh = Mesh::start(2).await?;
    let (server, client) = (mesh.node(0), mesh.node(1));
    server.ok(&["plugin", "add", "shell"]).await?;
    mesh.trust(server, client, &["plugin:shell"]).await?;
    mesh.trust(client, server, &[]).await?;
    let output = client
        .run_with_input(
            &["shell", &server.name],
            b"printf 'marker:%s:%s\\n' \"$FABRIC_SHELL\" \"$FABRIC_PEER\"; exit 3\n",
        )
        .await?;
    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
    assert!(
        stdout(&output).contains(&format!("marker:1:{}", client.id)),
        "{}",
        stdout(&output)
    );

    // Refused: the reason on stderr, exit 126.
    server
        .ok(&[
            "trust",
            "add",
            &format!("node:{}", client.id),
            "--allow",
            "echo",
        ])
        .await?;
    let output = client
        .run_with_input(&["shell", &server.name], b"exit 0\n")
        .await?;
    assert_eq!(output.status.code(), Some(126), "{}", stderr(&output));
    assert!(stderr(&output).contains("refused"), "{}", stderr(&output));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_command_without_a_plugin_says_so() -> Result<()> {
    let mesh = Mesh::start(1).await?;
    let output = mesh.node(0).run(&["no-such-thing", "x"]).await?;
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("fabric-no-such-thing"),
        "{}",
        stderr(&output)
    );
    Ok(())
}
