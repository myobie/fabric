//! The fabric git plugin's wire contract and repository rules, shared by its
//! server (`fabric-git serve`) and its client (`git-remote-fabric`).
//!
//! A stream starts with one JSON line from the client naming the repository
//! and git's service, and one JSON line back. After a `ready` answer the
//! stream is git's own smart protocol, exactly as `git upload-pack` or `git
//! receive-pack` speak it on stdin and stdout:
//!
//! ```text
//! client -> {"repo":"dotfiles","service":"upload-pack","git_protocol":"version=2"}
//! server -> {"result":"ready"}
//!           ...git's protocol...
//! ```
//!
//! Parts, for `plugin:git/PART` grants: `read` (fetch and clone any served
//! repository), `write` (push to any), and `read:REPO` / `write:REPO` for one.

use std::{
    io::{self, Read},
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

/// What the client asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub repo: String,
    pub service: GitService,
    /// The client's `GIT_PROTOCOL`, passed to git on the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_protocol: Option<String>,
}

/// Which side of git's protocol to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GitService {
    /// Fetch and clone.
    UploadPack,
    /// Push.
    ReceivePack,
}

impl GitService {
    /// From the name git gives a remote helper's `connect` command.
    pub fn from_git(name: &str) -> Option<Self> {
        match name {
            "git-upload-pack" => Some(Self::UploadPack),
            "git-receive-pack" => Some(Self::ReceivePack),
            _ => None,
        }
    }

    /// The git subcommand that serves it.
    pub fn git_subcommand(self) -> &'static str {
        match self {
            Self::UploadPack => "upload-pack",
            Self::ReceivePack => "receive-pack",
        }
    }

    /// The part a peer needs for it on any repository.
    pub fn part(self) -> &'static str {
        match self {
            Self::UploadPack => "read",
            Self::ReceivePack => "write",
        }
    }
}

/// The server's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Response {
    Ready,
    /// The peer may not do this. `message` names the part it needs.
    Denied {
        message: String,
    },
    /// No such repository, or it could not be served.
    Unavailable {
        message: String,
    },
}

/// Read one newline-terminated line a byte at a time, so nothing after it is
/// consumed: what follows belongs to git.
pub fn read_line(mut read: impl Read) -> io::Result<String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if read.read(&mut byte)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if byte[0] == b'\n' {
            return String::from_utf8(line).map_err(io::Error::other);
        }
        line.push(byte[0]);
        if line.len() > 16 * 1024 {
            return Err(io::Error::other("line too long"));
        }
    }
}

/// The repositories one server serves: named ones, and everything under a root.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Repos {
    named: Vec<(String, PathBuf)>,
    root: Option<PathBuf>,
}

/// Is `name` a repository name a client may send? Relative, with no `..`.
pub fn name_is_safe(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_./".contains(&byte))
        && Path::new(name)
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

impl Repos {
    /// From `fabric-git serve` arguments: `--repo NAME=PATH` (repeatable) and
    /// `--root DIR`.
    pub fn from_args(args: &[String]) -> Result<Self> {
        let mut repos = Self::default();
        let mut rest = args.iter();
        while let Some(arg) = rest.next() {
            match arg.as_str() {
                "--repo" => {
                    let value = rest.next().context("--repo needs NAME=PATH")?;
                    let (name, path) = value
                        .split_once('=')
                        .with_context(|| format!("--repo {value:?} is not NAME=PATH"))?;
                    if !name_is_safe(name) {
                        bail!("{name:?} is not a repository name");
                    }
                    repos.named.push((name.to_string(), PathBuf::from(path)));
                }
                "--root" => {
                    repos.root = Some(PathBuf::from(rest.next().context("--root needs DIR")?));
                }
                "--json" | "--" => {}
                other => bail!("unknown argument {other:?}; use --repo NAME=PATH or --root DIR"),
            }
        }
        Ok(repos)
    }

    /// Where `name` lives, if it is served.
    pub fn resolve(&self, name: &str) -> Option<PathBuf> {
        if !name_is_safe(name) {
            return None;
        }
        if let Some((_, path)) = self.named.iter().find(|(named, _)| named == name) {
            return Some(path.clone());
        }
        let root = self.root.as_ref()?;
        [root.join(name), root.join(format!("{name}.git"))]
            .into_iter()
            .find(|path| path.is_dir())
    }

    /// The names served now: the named ones and the directories under the root.
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.named.iter().map(|(name, _)| name.clone()).collect();
        if let Some(root) = &self.root
            && let Ok(entries) = std::fs::read_dir(root)
        {
            for entry in entries.flatten() {
                if entry.path().is_dir()
                    && let Some(name) = entry.file_name().to_str()
                {
                    let name = name.strip_suffix(".git").unwrap_or(name).to_string();
                    if name_is_safe(&name) && !names.contains(&name) {
                        names.push(name);
                    }
                }
            }
        }
        names.sort();
        names
    }

    /// Every part a grant can name for these repositories.
    pub fn parts(&self) -> Vec<String> {
        let mut parts = vec!["read".to_string(), "write".to_string()];
        for name in self.names() {
            parts.push(format!("read:{name}"));
            parts.push(format!("write:{name}"));
        }
        parts
    }
}

/// May a peer with `peer`'s grants run `service` on `repo`?
pub fn permitted(peer: &fabric_plugin::Peer, service: GitService, repo: &str) -> bool {
    let part = service.part();
    // Denying `write` denies writing anywhere, whatever repository part is
    // granted.
    let denied = peer
        .parts
        .as_ref()
        .is_some_and(|parts| parts.denied.iter().any(|denied| denied == part));
    !denied && (peer.may(part) || peer.may(&format!("{part}:{repo}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cannot_escape() {
        assert!(name_is_safe("dotfiles"));
        assert!(name_is_safe("team/site.git"));
        for bad in ["", "../x", "/etc", "a/../b", "a b"] {
            assert!(!name_is_safe(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_repo_part_grants_that_repo_only() {
        let peer = |granted: &str, denied: &str| fabric_plugin::Peer {
            id: "x".into(),
            name: String::new(),
            service: "git".into(),
            parts: Some(fabric_plugin::PartGrants::from_env_values(granted, denied)),
        };
        let reader = peer("read:site", "");
        assert!(permitted(&reader, GitService::UploadPack, "site"));
        assert!(!permitted(&reader, GitService::UploadPack, "other"));
        assert!(!permitted(&reader, GitService::ReceivePack, "site"));
        let all_but_write = peer("all", "write");
        assert!(permitted(&all_but_write, GitService::UploadPack, "x"));
        assert!(!permitted(&all_but_write, GitService::ReceivePack, "x"));
    }

    #[test]
    fn requests_round_trip() {
        let request = Request {
            repo: "site".into(),
            service: GitService::ReceivePack,
            git_protocol: Some("version=2".into()),
        };
        let line = serde_json::to_string(&request).unwrap();
        assert!(line.contains("\"receive-pack\""), "{line}");
        assert_eq!(serde_json::from_str::<Request>(&line).unwrap(), request);
    }
}
