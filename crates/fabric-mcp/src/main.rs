//! `fabric-mcp`: the MCP plugin.
//!
//! * `fabric mcp expose NAME [--allow-tools a,b] -- CMD…`: serve the stdio MCP
//!   server CMD to peers as service NAME. The same as `fabric plugin add mcp
//!   --name NAME -- [--allow-tools a,b] -- CMD…`, which config.toml records.
//! * `fabric mcp connect PEER NAME`: a stdio MCP server for `.mcp.json` that
//!   reaches NAME on PEER.
//! * `fabric-mcp serve [--allow-tools a,b] -- CMD…`: started by the daemon once
//!   per stream. It starts CMD and stands in front of it, knowing the peer.
//! * `fabric-mcp parts [--json] -- [--allow-tools a,b] -- CMD…`: the tool
//!   names, which `plugin:NAME/TOOL` grants name.
//!
//! Per-tool grants: the daemon admits a peer granted `plugin:NAME` or any
//! `plugin:NAME/TOOL`; this proxy then shows the peer only the tools it may
//! use in `tools/list` and answers `tools/call` for any other tool with a
//! JSON-RPC error. Everything else passes through untouched.
//!
//! A stream that starts with an HTTP request line is Streamable HTTP (what
//! `fabric edge` forwards from claude.ai or ChatGPT); anything else is
//! newline-delimited JSON-RPC (what `fabric mcp connect` sends). HTTP is
//! stateless here: each request gets a fresh server, which the proxy
//! initializes itself when the request is not `initialize`. See
//! docs/plugins.md.

use std::{
    collections::HashSet,
    process::{ExitCode, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use fabric_plugin::Peer;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
    sync::mpsc,
};

const USAGE: &str = "usage:\n  fabric mcp expose NAME [--allow-tools a,b] [--max-children N] -- CMD [ARGS...]\n  fabric mcp connect PEER NAME\n  fabric mcp parts NAME";
/// The JSON-RPC error a refused `tools/call` gets. MCP uses invalid params
/// for a tool the server does not have; a tool this peer may not see is, to
/// it, a tool that is not there.
const TOOL_REFUSED: i64 = -32602;
const PROTOCOL_VERSION: &str = "2025-06-18";

fn main() -> ExitCode {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("a tokio runtime");
    match runtime.block_on(run(std::env::args().skip(1).collect())) {
        Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
        Err(error) => {
            eprintln!("Error: {error:#}");
            ExitCode::from(1)
        }
    }
}

async fn run(args: Vec<String>) -> Result<i32> {
    match args.first().map(String::as_str) {
        Some("serve") => serve(Server::from_args(&args[1..])?).await.map(|()| 0),
        Some("parts") => parts(&args[1..]).await,
        Some("expose") => expose(&args[1..]),
        Some("connect") => connect(&args[1..]).await,
        Some("-h" | "--help") | None => {
            println!("{USAGE}");
            Ok(0)
        }
        Some(other) => {
            eprintln!("unknown mcp command {other:?}\n{USAGE}");
            Ok(2)
        }
    }
}

/// How to start the stdio server, and which tools it may show at all.
#[derive(Debug, Clone)]
struct Server {
    allow_tools: Option<Vec<String>>,
    command: Vec<String>,
}

impl Server {
    /// `[--allow-tools a,b] [--] CMD [ARGS...]`, after `serve` or `parts`.
    fn from_args(args: &[String]) -> Result<Self> {
        let mut allow_tools = None;
        let mut rest = args.iter().filter(|arg| *arg != "--json").peekable();
        while let Some(arg) = rest.peek() {
            match arg.as_str() {
                "--allow-tools" => {
                    rest.next();
                    let list = rest.next().context("--allow-tools needs a list")?;
                    allow_tools = Some(
                        list.split(',')
                            .map(str::trim)
                            .filter(|tool| !tool.is_empty())
                            .map(str::to_string)
                            .collect(),
                    );
                }
                "--" => {
                    rest.next();
                }
                _ => break,
            }
        }
        let command: Vec<String> = rest.cloned().collect();
        if command.is_empty() {
            bail!("no MCP server command: put it after --");
        }
        Ok(Self {
            allow_tools,
            command,
        })
    }

    fn start(&self) -> Result<Child> {
        let mut command = Command::new(&self.command[0]);
        command
            .args(&self.command[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        command
            .spawn()
            .with_context(|| format!("could not start the MCP server {:?}", self.command[0]))
    }

    /// Is `tool` offered at all, before any peer's grants?
    fn offers(&self, tool: &str) -> bool {
        self.allow_tools
            .as_ref()
            .is_none_or(|tools| tools.iter().any(|allowed| allowed == tool))
    }
}

/// Which tools this peer sees and may call.
#[derive(Debug, Clone)]
struct Policy {
    server: Server,
    peer: Option<Peer>,
}

impl Policy {
    fn may(&self, tool: &str) -> bool {
        self.server.offers(tool) && self.peer.as_ref().is_none_or(|peer| peer.may(tool))
    }

    /// `result.tools` with only the tools this peer may use.
    fn filter_tools(&self, result: &mut Value) {
        if let Some(tools) = result.get_mut("tools").and_then(Value::as_array_mut) {
            tools.retain(|tool| tool["name"].as_str().is_some_and(|name| self.may(name)));
        }
    }

    /// The refusal for a `tools/call` this peer may not make, if it is one.
    fn refusal(&self, message: &Value) -> Option<Value> {
        if message["method"] != "tools/call" {
            return None;
        }
        let tool = message["params"]["name"].as_str().unwrap_or_default();
        if self.may(tool) {
            return None;
        }
        let who = self
            .peer
            .as_ref()
            .map(|peer| peer.label().to_string())
            .unwrap_or_default();
        Some(json!({
            "jsonrpc": "2.0",
            "id": message.get("id").cloned().unwrap_or(Value::Null),
            "error": {
                "code": TOOL_REFUSED,
                "message": format!("fabric: {who} is not permitted to call tool {tool:?}"),
            }
        }))
    }
}

/// `fabric mcp expose NAME [--allow-tools a,b] [--max-children N] -- CMD…`
fn expose(args: &[String]) -> Result<i32> {
    let Some((name, rest)) = args.split_first() else {
        eprintln!("{USAGE}");
        return Ok(2);
    };
    let mut serve_args = Vec::new();
    let mut add_args = vec!["plugin".to_string(), "add".to_string(), "mcp".to_string()];
    add_args.extend(["--name".to_string(), name.clone()]);
    let mut rest = rest.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--allow-tools" => {
                serve_args.push(arg.clone());
                serve_args.push(rest.next().context("--allow-tools needs a list")?.clone());
            }
            "--max-children" | "--socket" => {
                add_args.push(arg.clone());
                add_args.push(rest.next().context("missing value")?.clone());
            }
            "--ephemeral" => add_args.push(arg.clone()),
            "--" => {
                serve_args.push("--".to_string());
                serve_args.extend(rest.by_ref().cloned());
            }
            other => bail!("unknown argument {other:?}\n{USAGE}"),
        }
    }
    if !serve_args.iter().any(|arg| arg == "--") {
        bail!("no MCP server command: put it after --\n{USAGE}");
    }
    add_args.push("--".to_string());
    add_args.extend(serve_args);
    let status = std::process::Command::new("fabric")
        .args(&add_args)
        .status()?;
    Ok(status.code().unwrap_or(1))
}

/// `fabric mcp connect PEER NAME`: stdio in and out, the peer's MCP service in
/// between. A refusal or an unreachable peer is said on stderr, with fabric's
/// code, and ends the command with fabric's exit status for it.
async fn connect(args: &[String]) -> Result<i32> {
    let [peer, name] = args else {
        eprintln!("{USAGE}");
        return Ok(2);
    };
    let stream = match fabric_plugin::connect(peer, name).await {
        Ok(stream) => stream,
        Err(error) => {
            eprintln!("{}", error.line());
            return Ok(error.exit_status());
        }
    };
    let stream = stream.into_std()?;
    stream.set_nonblocking(false)?;
    tokio::task::spawn_blocking(move || fabric_stdio::serve_stdio(stream)).await??;
    Ok(0)
}

/// `fabric-mcp parts [--json] -- …serve arguments`: start the server, list its
/// tools, print the ones it offers.
async fn parts(args: &[String]) -> Result<i32> {
    let json = args.iter().any(|arg| arg == "--json");
    let server = Server::from_args(args)?;
    let mut child = server.start()?;
    let mut input = child.stdin.take().context("server stdin")?;
    let mut output = BufReader::new(child.stdout.take().context("server stdout")?);
    initialize(&mut input, &mut output).await?;
    let reply = request(
        &mut input,
        &mut output,
        json!({"jsonrpc": "2.0", "id": "fabric-parts", "method": "tools/list"}),
    )
    .await?;
    let tools: Vec<String> = reply["result"]["tools"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|tool| tool["name"].as_str())
        .filter(|tool| server.offers(tool))
        .map(str::to_string)
        .collect();
    fabric_plugin::print_parts(&tools, json);
    let _ = child.kill().await;
    Ok(0)
}

/// Send one JSON-RPC line.
async fn send_line(write: &mut (impl AsyncWrite + Unpin), message: &Value) -> Result<()> {
    let mut line = serde_json::to_vec(message)?;
    line.push(b'\n');
    write.write_all(&line).await?;
    write.flush().await?;
    Ok(())
}

/// Send a request and wait for the reply with its id, skipping anything else
/// the server says meanwhile.
async fn request(
    input: &mut ChildStdin,
    output: &mut BufReader<ChildStdout>,
    message: Value,
) -> Result<Value> {
    let id = message["id"].clone();
    send_line(input, &message).await?;
    let mut line = String::new();
    loop {
        line.clear();
        if tokio::time::timeout(Duration::from_secs(30), output.read_line(&mut line))
            .await
            .context("the MCP server did not answer")??
            == 0
        {
            bail!("the MCP server closed before answering");
        }
        if let Ok(reply) = serde_json::from_str::<Value>(&line)
            && reply["id"] == id
            && reply.get("method").is_none()
        {
            return Ok(reply);
        }
    }
}

/// The handshake a client would make, made by the proxy for a request that
/// arrives at a fresh server without one.
async fn initialize(input: &mut ChildStdin, output: &mut BufReader<ChildStdout>) -> Result<Value> {
    let reply = request(
        input,
        output,
        json!({
            "jsonrpc": "2.0",
            "id": "fabric-initialize",
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "fabric-mcp", "version": env!("CARGO_PKG_VERSION")},
            },
        }),
    )
    .await?;
    send_line(
        input,
        &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    )
    .await?;
    Ok(reply)
}

/// One stream from one peer.
async fn serve(server: Server) -> Result<()> {
    let peer = Peer::from_env()?;
    let policy = Policy {
        server,
        peer: Some(peer),
    };
    let mut stdin = BufReader::new(tokio::io::stdin());
    let mut stdout = tokio::io::stdout();
    // A Streamable HTTP request starts with its method; JSON-RPC with `{`.
    let starts = stdin.fill_buf().await?;
    if starts.is_empty() {
        return Ok(());
    }
    let first_word: String = starts
        .iter()
        .take_while(|byte| byte.is_ascii_uppercase())
        .map(|byte| *byte as char)
        .collect();
    if matches!(
        first_word.as_str(),
        "POST" | "GET" | "DELETE" | "OPTIONS" | "HEAD" | "PUT"
    ) {
        serve_http(policy, &mut stdin, &mut stdout).await
    } else {
        serve_lines(policy, stdin, stdout).await
    }
}

/// Newline-delimited JSON-RPC for as long as the stream lasts, filtered.
async fn serve_lines(
    policy: Policy,
    mut client_in: BufReader<impl AsyncRead + Unpin + Send + 'static>,
    client_out: impl AsyncWrite + Unpin + Send + 'static,
) -> Result<()> {
    let mut child = policy.server.start()?;
    let mut server_in = child.stdin.take().context("server stdin")?;
    let mut server_out = BufReader::new(child.stdout.take().context("server stdout")?);
    // Ids of `tools/list` requests whose replies must be filtered.
    let listing: Arc<Mutex<HashSet<String>>> = Arc::default();
    let (to_client, mut outbox) = mpsc::channel::<Value>(64);

    let writer = tokio::spawn(async move {
        let mut client_out = client_out;
        while let Some(message) = outbox.recv().await {
            if send_line(&mut client_out, &message).await.is_err() {
                break;
            }
        }
    });

    let from_server = {
        let (listing, to_client, policy) = (listing.clone(), to_client.clone(), policy.clone());
        tokio::spawn(async move {
            let mut line = String::new();
            loop {
                line.clear();
                match server_out.read_line(&mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let Ok(mut message) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                if message.get("method").is_none()
                    && let Some(id) = message.get("id")
                    && listing.lock().unwrap().remove(&id.to_string())
                    && let Some(result) = message.get_mut("result")
                {
                    policy.filter_tools(result);
                }
                if to_client.send(message).await.is_err() {
                    break;
                }
            }
        })
    };

    let mut line = String::new();
    loop {
        line.clear();
        if client_in.read_line(&mut line).await? == 0 {
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        let message: Value = match serde_json::from_str(&line) {
            Ok(message) => message,
            Err(error) => {
                let _ = to_client
                    .send(json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": format!("parse error: {error}")}}))
                    .await;
                continue;
            }
        };
        if let Some(refusal) = policy.refusal(&message) {
            let _ = to_client.send(refusal).await;
            continue;
        }
        if message["method"] == "tools/list"
            && let Some(id) = message.get("id")
        {
            listing.lock().unwrap().insert(id.to_string());
        }
        send_line(&mut server_in, &message).await?;
    }
    // The client is done: let the server finish what it was asked, then stop.
    drop(server_in);
    let _ = tokio::time::timeout(Duration::from_secs(10), from_server).await;
    drop(to_client);
    let _ = writer.await;
    let _ = child.kill().await;
    Ok(())
}

/// One HTTP/1.1 request, answered and closed. Streamable HTTP: a POST carries
/// one JSON-RPC message or a batch; replies come back as `application/json`,
/// notifications alone get 202.
async fn serve_http(
    policy: Policy,
    read: &mut (impl AsyncBufReadExt + Unpin),
    write: &mut (impl AsyncWrite + Unpin),
) -> Result<()> {
    let mut head = Vec::new();
    loop {
        let mut line = String::new();
        if read.read_line(&mut line).await? == 0 {
            return Ok(());
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        head.push(line.trim_end().to_string());
        if head.len() > 128 {
            return respond(write, 431, "text/plain", b"headers too large", &[]).await;
        }
    }
    let method = head
        .first()
        .and_then(|line| line.split_whitespace().next())
        .unwrap_or_default()
        .to_string();
    let header = |name: &str| {
        head.iter().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_string())
        })
    };
    match method.as_str() {
        "POST" => {}
        "DELETE" => return respond(write, 204, "text/plain", b"", &[]).await,
        "OPTIONS" => {
            return respond(
                write,
                204,
                "text/plain",
                b"",
                &[("allow", "POST, DELETE, OPTIONS")],
            )
            .await;
        }
        // No server-initiated stream: every reply rides its request.
        _ => {
            return respond(
                write,
                405,
                "text/plain",
                b"POST JSON-RPC to this URL",
                &[("allow", "POST, DELETE, OPTIONS")],
            )
            .await;
        }
    }
    let body = if header("transfer-encoding").is_some_and(|value| value.contains("chunked")) {
        read_chunked(read).await?
    } else {
        let length: usize = header("content-length")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        if length > 16 * 1024 * 1024 {
            return respond(write, 413, "text/plain", b"too large", &[]).await;
        }
        let mut body = vec![0u8; length];
        read.read_exact(&mut body).await?;
        body
    };
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(error) => {
            let reply = json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": format!("parse error: {error}")}});
            return respond(
                write,
                400,
                "application/json",
                reply.to_string().as_bytes(),
                &[],
            )
            .await;
        }
    };
    let (messages, batch) = match parsed {
        Value::Array(messages) => (messages, true),
        message => (vec![message], false),
    };
    let replies = answer_http(&policy, messages).await?;
    let session = header("mcp-session-id").unwrap_or_else(new_session_id);
    let extra = [("mcp-session-id", session.as_str())];
    if replies.is_empty() {
        return respond(write, 202, "text/plain", b"", &extra).await;
    }
    let body = if batch {
        Value::Array(replies)
    } else {
        replies.into_iter().next().unwrap_or(Value::Null)
    };
    respond(
        write,
        200,
        "application/json",
        body.to_string().as_bytes(),
        &extra,
    )
    .await
}

/// Answer the requests among `messages` with a fresh server, filtered.
async fn answer_http(policy: &Policy, messages: Vec<Value>) -> Result<Vec<Value>> {
    let mut replies = Vec::new();
    let mut forward = Vec::new();
    for message in messages {
        match policy.refusal(&message) {
            Some(refusal) => replies.push(refusal),
            None => forward.push(message),
        }
    }
    let requests: Vec<&Value> = forward
        .iter()
        .filter(|message| message.get("id").is_some() && message.get("method").is_some())
        .collect();
    if requests.is_empty() {
        return Ok(replies);
    }
    let mut child = policy.server.start()?;
    let mut input = child.stdin.take().context("server stdin")?;
    let mut output = BufReader::new(child.stdout.take().context("server stdout")?);
    if !requests
        .iter()
        .any(|message| message["method"] == "initialize")
    {
        initialize(&mut input, &mut output).await?;
    }
    for message in &forward {
        if message.get("id").is_none() || message.get("method").is_none() {
            send_line(&mut input, message).await?;
            continue;
        }
        let mut reply = request(&mut input, &mut output, message.clone()).await?;
        if message["method"] == "tools/list"
            && let Some(result) = reply.get_mut("result")
        {
            policy.filter_tools(result);
        }
        if message["method"] == "initialize" {
            send_line(
                &mut input,
                &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            )
            .await?;
        }
        replies.push(reply);
    }
    let _ = child.kill().await;
    Ok(replies)
}

async fn read_chunked(read: &mut (impl AsyncBufReadExt + Unpin)) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let mut size = String::new();
        read.read_line(&mut size).await?;
        let size = usize::from_str_radix(size.trim().split(';').next().unwrap_or("0"), 16)
            .context("bad chunk size")?;
        if size == 0 {
            let mut trailer = String::new();
            while read.read_line(&mut trailer).await? > 0 && trailer.trim() != "" {
                trailer.clear();
            }
            return Ok(body);
        }
        if body.len() + size > 16 * 1024 * 1024 {
            bail!("request body too large");
        }
        let start = body.len();
        body.resize(start + size, 0);
        read.read_exact(&mut body[start..]).await?;
        let mut crlf = [0u8; 2];
        read.read_exact(&mut crlf).await?;
    }
}

async fn respond(
    write: &mut (impl AsyncWrite + Unpin),
    status: u16,
    content_type: &str,
    body: &[u8],
    extra: &[(&str, &str)],
) -> Result<()> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        _ => "Error",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n",
        body.len()
    );
    for (name, value) in extra {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    write.write_all(head.as_bytes()).await?;
    write.write_all(body).await?;
    write.flush().await?;
    write.shutdown().await?;
    Ok(())
}

fn new_session_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    format!("fabric-{:x}-{:x}", nanos, std::process::id())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(granted: &str, denied: &str, allow_tools: Option<&[&str]>) -> Policy {
        Policy {
            server: Server {
                allow_tools: allow_tools.map(|tools| tools.iter().map(|t| t.to_string()).collect()),
                command: vec!["x".into()],
            },
            peer: Some(Peer {
                id: "peer-id".into(),
                name: "laptop".into(),
                service: "tools".into(),
                parts: Some(fabric_plugin::PartGrants::from_env_values(granted, denied)),
            }),
        }
    }

    #[test]
    fn tools_list_shows_only_granted_tools() {
        let mut result = json!({"tools": [{"name": "echo"}, {"name": "add"}, {"name": "secret"}]});
        policy("echo,add", "", Some(&["echo", "secret"])).filter_tools(&mut result);
        assert_eq!(result, json!({"tools": [{"name": "echo"}]}));
        let mut result = json!({"tools": [{"name": "echo"}, {"name": "secret"}]});
        policy("all", "secret", None).filter_tools(&mut result);
        assert_eq!(result, json!({"tools": [{"name": "echo"}]}));
    }

    #[test]
    fn a_call_to_another_tool_is_refused_and_everything_else_passes() {
        let policy = policy("echo", "", None);
        let call = |tool: &str| json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": tool}});
        assert!(policy.refusal(&call("echo")).is_none());
        let refused = policy.refusal(&call("secret")).unwrap();
        assert_eq!(refused["id"], 7);
        assert_eq!(refused["error"]["code"], TOOL_REFUSED);
        assert!(
            policy
                .refusal(&json!({"jsonrpc": "2.0", "id": 1, "method": "resources/list"}))
                .is_none()
        );
    }

    #[test]
    fn serve_arguments_parse() {
        let server = Server::from_args(&[
            "--allow-tools".into(),
            "a,b".into(),
            "--".into(),
            "srv".into(),
            "--stdio".into(),
        ])
        .unwrap();
        assert_eq!(server.allow_tools, Some(vec!["a".into(), "b".into()]));
        assert_eq!(server.command, ["srv", "--stdio"]);
        assert!(Server::from_args(&[]).is_err());
    }
}
