//! `fabric-send-file`: the send-file plugin.
//!
//! * `fabric send-file PEER PATH [--as NAME] [--service NAME] [--json]`
//!   (client): send one file to PEER's inbox.
//! * `fabric-send-file serve` (server): started by the daemon once per stream.
//!   Files land under `<fabric home>/inbox/<sender's node id>/`, and the sender
//!   only names a relative path inside that.
//! * `fabric-send-file parts [--json]`: `send`.
//!
//! Set it up on the receiving machine with `fabric plugin add send-file` and
//! grant it with `--allow plugin:send-file`. See docs/plugins.md.

mod proto;

use std::{path::PathBuf, process::ExitCode};

use anyhow::{Context, Result, bail};
use fabric_plugin::Peer;
use tokio::io::AsyncWriteExt;

const USAGE: &str = "usage: fabric send-file PEER PATH [--as NAME] [--service NAME] [--json]";
/// The part a peer must be granted to send a file here.
const SEND: &str = "send";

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
        Some("serve") => serve().await,
        Some("parts") => {
            fabric_plugin::print_parts(&[SEND.to_string()], args.iter().any(|a| a == "--json"));
            Ok(0)
        }
        _ => client(args).await,
    }
}

async fn serve() -> Result<i32> {
    let peer = Peer::from_env()?;
    let home = std::env::var_os(fabric_plugin::ENV_HOME)
        .map(PathBuf::from)
        .context("FABRIC_HOME is not set")?;
    let mut stream = tokio::io::join(tokio::io::stdin(), tokio::io::stdout());
    if !peer.may(SEND) {
        // Refused before anything is read: the sender reads a refusal ack.
        stream.write_all(&[0u8]).await?;
        stream.flush().await?;
        return Ok(0);
    }
    match proto::receive(&mut stream, &home.join("inbox"), &peer.id).await {
        Ok(path) => eprintln!("received {} from {}", path.display(), peer.label()),
        Err(error) => eprintln!("refused or failed a file from {}: {error:#}", peer.label()),
    }
    stream.flush().await?;
    Ok(0)
}

async fn client(args: Vec<String>) -> Result<i32> {
    let mut service = "send-file".to_string();
    let mut name = None;
    let mut json = std::env::var_os("FABRIC_JSON").is_some();
    let mut positional = Vec::new();
    let mut rest = args.into_iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--as" => name = Some(rest.next().context(USAGE)?),
            "--service" => service = rest.next().context(USAGE)?,
            "--json" => json = true,
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(0);
            }
            _ => positional.push(arg),
        }
    }
    let [peer, path] = <[String; 2]>::try_from(positional).map_err(|_| anyhow::anyhow!(USAGE))?;
    let path = PathBuf::from(path);
    let name = match name {
        Some(name) => name,
        None => path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
            .context("that path has no file name; pass --as")?,
    };
    let bytes = std::fs::metadata(&path)
        .with_context(|| format!("could not read {}", path.display()))?
        .len();
    if !proto::name_is_safe(&name) {
        bail!(
            "{name:?} is not a name fabric will write. Use a relative path with no parent components"
        );
    }
    let stream = match fabric_plugin::connect(&peer, &service).await {
        Ok(stream) => stream,
        Err(error) => {
            eprintln!("{}", error.line());
            return Ok(error.exit_status());
        }
    };
    proto::send_file(stream, &name, &path).await?;
    if json {
        println!(
            "{}",
            serde_json::json!({"ok": true, "peer": peer, "name": name, "bytes": bytes})
        );
    } else {
        println!("sent\t{bytes} bytes");
        println!("to\t{peer}");
        println!("as\t{name}");
    }
    Ok(0)
}
