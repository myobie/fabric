//! The MCP plugin between real daemons: per-tool grants over `fabric mcp
//! connect`, a reload changing them, and the same service through `fabric
//! edge` as Streamable HTTP.

mod support;

use std::{process::Stdio, time::Duration};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use support::mesh::{Mesh, Node, bin_dir, stderr, wait_until};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// An MCP client session over `fabric mcp connect`.
struct Session {
    child: tokio::process::Child,
    input: tokio::process::ChildStdin,
    output: BufReader<tokio::process::ChildStdout>,
    next: u64,
}

impl Session {
    async fn open(client: &Node, server: &Node, name: &str) -> Result<Self> {
        let mut child = client
            .command(&["mcp", "connect", &server.name, name])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let input = child.stdin.take().context("stdin")?;
        let output = BufReader::new(child.stdout.take().context("stdout")?);
        let mut session = Self {
            child,
            input,
            output,
            next: 1,
        };
        session
            .call(
                "initialize",
                json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}),
            )
            .await?;
        session
            .send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await?;
        Ok(session)
    }

    async fn send(&mut self, message: Value) -> Result<()> {
        let mut line = serde_json::to_vec(&message)?;
        line.push(b'\n');
        self.input.write_all(&line).await?;
        self.input.flush().await?;
        Ok(())
    }

    async fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next;
        self.next += 1;
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await?;
        loop {
            let mut line = String::new();
            let read =
                tokio::time::timeout(Duration::from_secs(30), self.output.read_line(&mut line))
                    .await
                    .context("no reply")??;
            if read == 0 {
                let mut err = String::new();
                if let Some(stderr) = self.child.stderr.as_mut() {
                    use tokio::io::AsyncReadExt;
                    let _ = stderr.read_to_string(&mut err).await;
                }
                bail!("the session ended: {err}");
            }
            let reply: Value = serde_json::from_str(&line)?;
            if reply["id"] == id {
                return Ok(reply);
            }
        }
    }

    async fn tools(&mut self) -> Result<Vec<String>> {
        let reply = self.call("tools/list", json!({})).await?;
        Ok(tool_names(&reply))
    }
}

fn tool_names(reply: &Value) -> Vec<String> {
    reply["result"]["tools"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|tool| tool["name"].as_str().map(str::to_string))
        .collect()
}

fn fake_server() -> String {
    bin_dir().join("fake-mcp-server").display().to_string()
}

/// A node serving the fake MCP server as `tools`, and a client.
async fn mcp_mesh(nodes: usize) -> Result<Mesh> {
    let mesh = Mesh::start(nodes).await?;
    mesh.node(0)
        .ok(&["mcp", "expose", "tools", "--", &fake_server()])
        .await?;
    Ok(mesh)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_sees_and_calls_only_its_granted_tools() -> Result<()> {
    let mesh = mcp_mesh(2).await?;
    let (server, client) = (mesh.node(0), mesh.node(1));
    assert_eq!(
        server.ok(&["plugin", "parts", "tools"]).await?,
        "echo\nadd\nsecret"
    );
    mesh.trust(server, client, &["plugin:tools/echo", "plugin:tools/add"])
        .await?;
    mesh.trust(client, server, &[]).await?;

    let mut session = Session::open(client, server, "tools").await?;
    assert_eq!(session.tools().await?, ["echo", "add"]);
    let echoed = session
        .call(
            "tools/call",
            json!({"name": "echo", "arguments": {"text": "hi"}}),
        )
        .await?;
    assert_eq!(echoed["result"]["content"][0]["text"], "hi");
    let refused = session
        .call("tools/call", json!({"name": "secret", "arguments": {}}))
        .await?;
    assert_eq!(refused["error"]["code"], -32602, "{refused}");
    assert!(
        refused["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("not permitted"),
        "{refused}"
    );
    drop(session);

    // Not granted the service at all: a clear refusal and a non-zero exit.
    let output = mesh
        .node(1)
        .run_with_input(&["mcp", "connect", &server.name, "nothing"], b"")
        .await?;
    assert_eq!(output.status.code(), Some(69), "{}", stderr(&output));
    assert!(stderr(&output).contains("fabric:service_not_exposed"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rule_change_changes_the_tools_without_a_restart() -> Result<()> {
    let mesh = mcp_mesh(2).await?;
    let (server, client) = (mesh.node(0), mesh.node(1));
    mesh.trust(server, client, &["plugin:tools/echo"]).await?;
    mesh.trust(client, server, &[]).await?;
    let mut session = Session::open(client, server, "tools").await?;
    assert_eq!(session.tools().await?, ["echo"]);

    // The whole plugin, but not `secret`: a hand edit and a reload.
    server
        .write_peers(&format!(
            "[[trust]]\nwho = \"node:{}\"\nname = \"{}\"\nallow = [\"plugin:tools\"]\ndeny = [\"plugin:tools/secret\"]\n",
            client.id, client.name
        ))
        .await?;
    // The parts changed, so the open session was ended; a new one sees them.
    let mut session = Session::open(client, server, "tools").await?;
    assert_eq!(session.tools().await?, ["echo", "add"]);
    let refused = session
        .call("tools/call", json!({"name": "secret", "arguments": {}}))
        .await?;
    assert!(refused.get("error").is_some(), "{refused}");
    Ok(())
}

/// POST one JSON-RPC body over HTTP/1.1; the status and the parsed body.
async fn post(addr: std::net::SocketAddr, path: &str, body: &Value) -> Result<(u16, Value)> {
    use tokio::io::AsyncReadExt;
    let mut socket = tokio::net::TcpStream::connect(addr).await?;
    let body = body.to_string();
    socket
        .write_all(
            format!(
                "POST {path} HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\naccept: application/json, text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await?;
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), socket.read_to_end(&mut response)).await??;
    let text = String::from_utf8_lossy(&response).to_string();
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .context("no status")?
        .parse()?;
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or("");
    let parsed = if body.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(body).with_context(|| format!("body: {body}"))?
    };
    Ok((status, parsed))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_service_answers_streamable_http_through_the_edge() -> Result<()> {
    let mesh = mcp_mesh(3).await?;
    let (server, edge) = (mesh.node(0), mesh.node(2));
    // The edge machine's own rules decide: it may use echo only.
    mesh.trust(server, edge, &["plugin:tools/echo"]).await?;
    mesh.trust(edge, server, &[]).await?;
    let listen = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    edge.ok(&["edge", "listen", &listen.to_string()]).await?;
    let route = edge
        .ok(&[
            "edge",
            "add",
            "tools",
            "--peer",
            &server.name,
            "--service",
            "tools",
        ])
        .await?;
    let url = format!("{route}/mcp");

    wait_until("the edge to answer", || async {
        tokio::net::TcpStream::connect(listen).await.is_ok()
    })
    .await?;
    let (status, init) = post(
        listen,
        &url,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "web", "version": "1"}}}),
    )
    .await?;
    assert_eq!(status, 200, "{init}");
    assert_eq!(init["result"]["serverInfo"]["name"], "fake-mcp-server");

    let (status, _) = post(
        listen,
        &url,
        &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    )
    .await?;
    assert_eq!(status, 202);

    let (_, listed) = post(
        listen,
        &url,
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    )
    .await?;
    assert_eq!(tool_names(&listed), ["echo"]);

    let (_, called) = post(
        listen,
        &url,
        &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "over http"}}}),
    )
    .await?;
    assert_eq!(called["result"]["content"][0]["text"], "over http");

    let (_, refused) = post(
        listen,
        &url,
        &json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "add", "arguments": {"a": 1, "b": 2}}}),
    )
    .await?;
    assert_eq!(refused["error"]["code"], -32602, "{refused}");
    Ok(())
}

/// A real MCP server, if this machine has one: `smalltalk mcp --stdio`, found
/// through `FABRIC_TEST_SMALLTALK`, `PATH` or `~/.cargo/bin`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_real_mcp_server_works_when_installed() -> Result<()> {
    let candidates = std::env::var_os("PATH")
        .map(|path| std::env::split_paths(&path).collect::<Vec<_>>())
        .unwrap_or_default()
        .into_iter()
        .chain(
            std::env::var_os("HOME").map(|home| std::path::PathBuf::from(home).join(".cargo/bin")),
        )
        .map(|dir| dir.join("smalltalk"));
    let named = std::env::var_os("FABRIC_TEST_SMALLTALK").map(std::path::PathBuf::from);
    let Some(smalltalk) = named
        .into_iter()
        .chain(candidates)
        .find(|path| path.is_file())
    else {
        eprintln!(
            "skipped: no smalltalk binary in FABRIC_TEST_SMALLTALK, on PATH or in ~/.cargo/bin"
        );
        return Ok(());
    };
    let mesh = Mesh::start(2).await?;
    let (server, client) = (mesh.node(0), mesh.node(1));
    server
        .ok(&[
            "mcp",
            "expose",
            "smalltalk",
            "--",
            smalltalk.to_str().unwrap(),
            "mcp",
            "--stdio",
        ])
        .await?;
    mesh.trust(server, client, &["plugin:smalltalk"]).await?;
    mesh.trust(client, server, &[]).await?;
    let mut session = Session::open(client, server, "smalltalk").await?;
    let tools = session.tools().await?;
    assert!(!tools.is_empty(), "smalltalk offered no tools");
    let first = tools[0].clone();

    // Only the first tool, now: the others disappear from the list.
    server
        .ok(&[
            "trust",
            "add",
            &format!("node:{}", client.id),
            "--allow",
            &format!("plugin:smalltalk/{first}"),
        ])
        .await?;
    let mut session = Session::open(client, server, "smalltalk").await?;
    assert_eq!(session.tools().await?, [first]);
    Ok(())
}
