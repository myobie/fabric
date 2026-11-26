//! `git-remote-fabric`: lets git use `fabric::<peer>/<repo>` URLs.
//!
//! git runs `git-remote-fabric <remote> <peer>/<repo>` and talks to it on stdin
//! and stdout (gitremote-helpers(7)). This helper offers only `connect`: it
//! opens a stream to the `git` service on the peer through the local fabric
//! daemon, asks for the repository, and then joins git to the stream, so git's
//! own protocol runs end to end. `FABRIC_HOME` picks the daemon, as for every
//! fabric command; `FABRIC_GIT_SERVICE` names a plugin instance other than
//! `git`.

use std::{
    io::{self, Write},
    os::unix::net::UnixStream,
    process::ExitCode,
};

use anyhow::{Context, Result, bail};
use fabric_git::{GitService, Request, Response, read_line};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("fatal: fabric: {error:#}");
            ExitCode::from(128)
        }
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let url = args
        .get(1)
        .or_else(|| args.first())
        .context("usage: git-remote-fabric <remote> <peer>/<repo>")?;
    let url = url.strip_prefix("fabric://").unwrap_or(url);
    let (peer, repo) = url
        .split_once('/')
        .with_context(|| format!("{url:?} is not <peer>/<repo>"))?;
    let service = std::env::var("FABRIC_GIT_SERVICE").unwrap_or_else(|_| "git".to_string());

    let mut stdout = io::stdout().lock();
    loop {
        let line = match read_line(io::stdin().lock()) {
            Ok(line) => line,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let line = line.trim_end();
        if line.is_empty() {
            return Ok(());
        }
        if line == "capabilities" {
            stdout.write_all(b"connect\n\n")?;
            stdout.flush()?;
        } else if let Some(name) = line.strip_prefix("connect ") {
            let git_service = GitService::from_git(name)
                .with_context(|| format!("git asked for an unknown service {name:?}"))?;
            let stream = open(peer, &service, repo, git_service)?;
            // An empty line tells git the connection is up; then the stream is
            // git's.
            stdout.write_all(b"\n")?;
            stdout.flush()?;
            drop(stdout);
            fabric_stdio::serve_stdio(stream)?;
            return Ok(());
        } else if line.starts_with("option ") {
            stdout.write_all(b"unsupported\n")?;
            stdout.flush()?;
        } else {
            bail!("git asked for {line:?}, which this helper does not do");
        }
    }
}

fn open(peer: &str, service: &str, repo: &str, git_service: GitService) -> Result<UnixStream> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let stream = runtime
        .block_on(fabric_plugin::connect(peer, service))
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let mut stream = stream.into_std()?;
    stream.set_nonblocking(false)?;
    let request = Request {
        repo: repo.to_string(),
        service: git_service,
        git_protocol: std::env::var("GIT_PROTOCOL").ok(),
    };
    let mut line = serde_json::to_vec(&request)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    let answer = read_line(&mut stream).context("the peer closed before answering")?;
    match serde_json::from_str::<Response>(&answer).context("the peer's answer is not valid")? {
        Response::Ready => Ok(stream),
        Response::Denied { message } => bail!("{peer:?} refused: {message}"),
        Response::Unavailable { message } => bail!("{peer:?}: {message}"),
    }
}
