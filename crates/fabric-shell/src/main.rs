//! `fabric-shell`: the shell plugin.
//!
//! * `fabric shell PEER [--service NAME]` (client): an interactive login shell
//!   on PEER, in this terminal.
//! * `fabric-shell serve` (server): started by the daemon once per session,
//!   with the session on stdin and stdout. The daemon's tunnel session carries
//!   it across transport loss, so the shell resumes where it was.
//! * `fabric-shell parts [--json]`: `open`.
//!
//! Set it up on the machine to log in to with `fabric plugin add shell` and
//! grant it with `--allow plugin:shell`. See docs/plugins.md.

mod client;
mod proto;
mod terminal;

use std::{process::ExitCode, time::Duration};

use anyhow::Result;
use fabric_plugin::Peer;
use tokio::io::AsyncWriteExt;

const USAGE: &str = "usage: fabric shell PEER [--service NAME]";
/// How long a first session waits for a connection to a peer that is away.
/// A roaming peer usually returns within a minute; one that does not gets a
/// clear end instead of a terminal held forever.
/// `FABRIC_SHELL_CONNECT_DEADLINE_SECS` overrides it.
const SHELL_CONNECT_DEADLINE: Duration = Duration::from_secs(2 * 60);
/// How long one attempt to open a replacement session may wait for the peer.
const REPLACEMENT_ATTEMPT_WAIT: Duration = Duration::from_secs(5);

fn shell_connect_deadline() -> Duration {
    std::env::var("FABRIC_SHELL_CONNECT_DEADLINE_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(SHELL_CONNECT_DEADLINE)
}

fn main() -> ExitCode {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("a tokio runtime");
    let code = match runtime.block_on(run(std::env::args().skip(1).collect())) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("Error: {error:#}");
            1
        }
    };
    // The stdin pump may still be parked in a blocking read of the terminal.
    // Do not wait for it.
    runtime.shutdown_background();
    ExitCode::from(code.clamp(0, 255) as u8)
}

async fn run(args: Vec<String>) -> Result<i32> {
    match args.first().map(String::as_str) {
        Some("serve") => serve().await,
        Some("parts") => {
            fabric_plugin::print_parts(
                &[proto::OPEN.to_string()],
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
    if peer.may(proto::OPEN) {
        // The daemon ends a session with SIGTERM, then SIGKILL after a grace:
        // hang the shell up within it, since the shell has a session of its own
        // that killing this process's group does not reach.
        let stop = tokio_util::sync::CancellationToken::new();
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let on_term = stop.clone();
        tokio::spawn(async move {
            terminate.recv().await;
            on_term.cancel();
        });
        proto::serve_shell_session(&mut stdin, &mut stdout, &peer.id, stop).await?;
    } else {
        proto::serve_shell_disabled(&mut stdout).await?;
    }
    stdout.flush().await?;
    Ok(0)
}

async fn client(args: Vec<String>) -> Result<i32> {
    let mut service = "shell".to_string();
    let mut peer = None;
    let mut rest = args.into_iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--service" => service = rest.next().ok_or_else(|| anyhow::anyhow!(USAGE))?,
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(0);
            }
            _ if peer.is_none() => peer = Some(arg),
            _ => {
                eprintln!("{USAGE}");
                return Ok(2);
            }
        }
    }
    let Some(peer) = peer else {
        eprintln!("{USAGE}");
        return Ok(2);
    };

    let deadline = shell_connect_deadline();
    let label = peer.clone();
    let connect = fabric_plugin::connect_with(&peer, &service, deadline, move |waiting| {
        eprintln!(
            "fabric: waiting for a connection to {label:?} ({}s so far); trying again in {:.1}s; Ctrl-C stops",
            waiting.waited.as_secs(),
            waiting.next_attempt.as_secs_f32()
        );
    });
    let stream = tokio::select! {
        result = connect => result,
        _ = tokio::signal::ctrl_c() => {
            eprintln!("fabric: stopped waiting for {peer:?}");
            return Ok(130);
        }
    };
    let stream = match stream {
        Ok(stream) => stream,
        Err(error) if error.is_refusal() => {
            eprintln!(
                "fabric: peer {peer:?} refused service {service:?}: {}",
                error
            );
            return Ok(proto::EXIT_SHELL_DISABLED);
        }
        Err(error)
            if matches!(
                error.code.as_str(),
                "peer_offline" | "unreachable" | "timeout"
            ) =>
        {
            eprintln!(
                "fabric: no connection to {peer:?} within {}s; it may be away. Try again later ({error})",
                deadline.as_secs()
            );
            return Ok(1);
        }
        Err(error) => {
            eprintln!("{}", error.line());
            return Ok(error.exit_status());
        }
    };
    let (peer_ref, service_ref) = (peer.as_str(), service.as_str());
    client::run_client(&peer, stream, move || async move {
        fabric_plugin::connect_with(peer_ref, service_ref, REPLACEMENT_ATTEMPT_WAIT, |_| {})
            .await
            .map_err(anyhow::Error::from)
    })
    .await
}
