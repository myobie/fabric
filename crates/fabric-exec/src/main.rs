//! `fabric-exec`: the exec plugin.
//!
//! * `fabric exec PEER [--service NAME] -- CMD…` (client): run CMD on PEER,
//!   streaming its stdout and stderr back separately, and exit with its exit
//!   code. A refusal exits 126.
//! * `fabric-exec serve` (server): started by the daemon once per stream, with
//!   the stream on stdin and stdout and the peer in the environment.
//! * `fabric-exec parts [--json]`: the parts a grant can name: `run`.
//!
//! Set it up on the machine that runs commands with `fabric plugin add exec`
//! and grant it with `--allow plugin:exec`. See docs/plugins.md.

mod proto;

use std::process::ExitCode;

use anyhow::Result;
use fabric_plugin::Peer;

const USAGE: &str = "usage: fabric exec PEER [--service NAME] -- CMD [ARGS...]";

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
            fabric_plugin::print_parts(
                &[proto::RUN.to_string()],
                args.iter().any(|a| a == "--json"),
            );
            Ok(0)
        }
        _ => client(args).await,
    }
}

async fn serve() -> Result<i32> {
    let peer = Peer::from_env()?;
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    if !peer.may(proto::RUN) {
        proto::serve_exec_disabled(&mut stdout).await?;
    } else {
        proto::serve_exec_session(&mut stdin, &mut stdout, &peer.id).await?;
    }
    use tokio::io::AsyncWriteExt;
    stdout.flush().await?;
    Ok(0)
}

async fn client(args: Vec<String>) -> Result<i32> {
    let mut service = "exec".to_string();
    let mut peer = None;
    let mut rest = args.into_iter();
    let mut cmd = Vec::new();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--" => {
                cmd.extend(rest.by_ref());
            }
            "--service" => service = rest.next().ok_or_else(|| anyhow::anyhow!(USAGE))?,
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(0);
            }
            _ if peer.is_none() => peer = Some(arg),
            _ => {
                cmd.push(arg);
                cmd.extend(rest.by_ref());
            }
        }
    }
    let (Some(peer), false) = (peer, cmd.is_empty()) else {
        eprintln!("{USAGE}");
        return Ok(2);
    };
    let stream = match fabric_plugin::connect(&peer, &service).await {
        Ok(stream) => stream,
        Err(error) => {
            eprintln!("{}", error.line());
            return Ok(if error.is_refusal() {
                proto::EXIT_EXEC_DISABLED
            } else {
                error.exit_status()
            });
        }
    };
    proto::run_client(stream, &peer, &cmd).await
}
