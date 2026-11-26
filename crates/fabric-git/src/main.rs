//! `fabric-git`: the git plugin's server side.
//!
//! * `fabric-git serve [--repo NAME=PATH]… [--root DIR]`: started by the daemon
//!   once per stream. Reads the request line, checks the peer's parts, answers,
//!   and then becomes `git upload-pack` or `git receive-pack` on the stream.
//! * `fabric-git parts [--json] [-- SERVE ARGS]`: `read`, `write`, and
//!   `read:REPO` / `write:REPO` for each served repository.
//!
//! Set it up with `fabric plugin add git -- --repo dotfiles=/srv/dotfiles.git`
//! and grant it with `--allow plugin:git` or `plugin:git/read`. Clients use
//! `git clone fabric::<peer>/<repo>` through `git-remote-fabric`.

use std::{
    io::Write,
    os::unix::process::CommandExt,
    process::{Command, ExitCode},
};

use anyhow::{Context, Result};
use fabric_git::{Repos, Request, Response, permitted, read_line};
use fabric_plugin::Peer;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("serve") => serve(&args[1..]),
        Some("parts") => parts(&args[1..]),
        _ => {
            eprintln!(
                "usage: fabric-git serve [--repo NAME=PATH]... [--root DIR]\n       fabric-git parts [--json] [-- SERVE ARGS]\n\nOn a client, git uses git-remote-fabric: git clone fabric::<peer>/<repo>"
            );
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("fabric-git: {error:#}");
            ExitCode::from(1)
        }
    }
}

fn parts(args: &[String]) -> Result<()> {
    let json = args.iter().any(|arg| arg == "--json");
    let repos = Repos::from_args(args)?;
    fabric_plugin::print_parts(&repos.parts(), json);
    Ok(())
}

fn answer(response: &Response) -> Result<()> {
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer(&mut stdout, response)?;
    stdout.write_all(b"\n")?;
    stdout.flush()?;
    Ok(())
}

fn serve(args: &[String]) -> Result<()> {
    let peer = Peer::from_env()?;
    let repos = Repos::from_args(args)?;
    let line = read_line(std::io::stdin().lock()).context("reading the request")?;
    let request: Request = serde_json::from_str(&line).context("the request is not valid")?;
    if !permitted(&peer, request.service, &request.repo) {
        let part = request.service.part();
        return answer(&Response::Denied {
            message: format!(
                "{} may not {} {:?}: grant plugin:{}/{part} or plugin:{}/{part}:{}",
                peer.label(),
                if part == "read" {
                    "fetch from"
                } else {
                    "push to"
                },
                request.repo,
                peer.service,
                peer.service,
                request.repo
            ),
        });
    }
    let Some(path) = repos.resolve(&request.repo) else {
        return answer(&Response::Unavailable {
            message: format!("no repository {:?} is served here", request.repo),
        });
    };
    answer(&Response::Ready)?;
    // Become git on this stream. Nothing past the request line was read, so
    // git sees exactly what the client sends next.
    let mut command = Command::new("git");
    command.arg(request.service.git_subcommand()).arg(&path);
    match &request.git_protocol {
        Some(protocol) => command.env("GIT_PROTOCOL", protocol),
        None => command.env_remove("GIT_PROTOCOL"),
    };
    Err(command.exec()).context("could not run git")
}
