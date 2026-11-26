//! The git plugin between two real daemons: clone, push and fetch with
//! ordinary git through `git-remote-fabric`, and the read/write parts.

mod support;

use std::path::Path;

use anyhow::{Result, bail};
use support::mesh::{Mesh, Node, stderr};

/// Run git as `node` (its PATH finds git-remote-fabric, FABRIC_HOME its daemon).
async fn git(node: &Node, dir: &Path, args: &[&str]) -> Result<std::process::Output> {
    let output = node
        .program("git", args)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_NAME", "Test Person")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test Person")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .await?;
    Ok(output)
}

async fn git_ok(node: &Node, dir: &Path, args: &[&str]) -> Result<String> {
    let output = git(node, dir, args).await?;
    if !output.status.success() {
        bail!("git {args:?} failed: {}", stderr(&output));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clone_push_and_fetch_over_fabric() -> Result<()> {
    let mesh = Mesh::start(2).await?;
    let (server, client) = (mesh.node(0), mesh.node(1));

    // A bare repository on the server, with one commit.
    let bare = mesh.dir().join("site.git");
    let seed = mesh.dir().join("seed");
    std::fs::create_dir_all(&seed)?;
    git_ok(
        server,
        mesh.dir(),
        &["init", "--bare", "-b", "main", bare.to_str().unwrap()],
    )
    .await?;
    git_ok(server, &seed, &["init", "-b", "main"]).await?;
    std::fs::write(seed.join("README"), "hello\n")?;
    git_ok(server, &seed, &["add", "README"]).await?;
    git_ok(server, &seed, &["commit", "-m", "first"]).await?;
    git_ok(server, &seed, &["push", bare.to_str().unwrap(), "main"]).await?;

    server
        .ok(&[
            "plugin",
            "add",
            "git",
            "--",
            "--repo",
            &format!("site={}", bare.display()),
        ])
        .await?;
    let parts = server.ok(&["plugin", "parts", "git"]).await?;
    assert_eq!(parts, "read\nwrite\nread:site\nwrite:site");
    mesh.trust(server, client, &["plugin:git/read"]).await?;
    mesh.trust(client, server, &[]).await?;

    // Clone with read only.
    let work = mesh.dir().join("work");
    git_ok(
        client,
        mesh.dir(),
        &[
            "clone",
            &format!("fabric::{}/site", server.name),
            work.to_str().unwrap(),
        ],
    )
    .await?;
    assert_eq!(std::fs::read_to_string(work.join("README"))?, "hello\n");

    // Push is refused without write, and says why.
    std::fs::write(work.join("NEW"), "from the client\n")?;
    git_ok(client, &work, &["add", "NEW"]).await?;
    git_ok(client, &work, &["commit", "-m", "second"]).await?;
    let refused = git(client, &work, &["push", "origin", "main"]).await?;
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("may not push"),
        "{}",
        stderr(&refused)
    );

    // With write for this repository, the push lands.
    server
        .ok(&[
            "trust",
            "add",
            &format!("node:{}", client.id),
            "--allow",
            "plugin:git/read,plugin:git/write:site",
        ])
        .await?;
    git_ok(client, &work, &["push", "origin", "main"]).await?;
    let log = git_ok(
        server,
        mesh.dir(),
        &[
            "--git-dir",
            bare.to_str().unwrap(),
            "log",
            "--format=%s",
            "main",
        ],
    )
    .await?;
    assert_eq!(log, "second\nfirst");

    // A change made on the server arrives with fetch.
    git_ok(server, &seed, &["pull", bare.to_str().unwrap(), "main"]).await?;
    std::fs::write(seed.join("THIRD"), "third\n")?;
    git_ok(server, &seed, &["add", "THIRD"]).await?;
    git_ok(server, &seed, &["commit", "-m", "third"]).await?;
    git_ok(server, &seed, &["push", bare.to_str().unwrap(), "main"]).await?;
    git_ok(client, &work, &["fetch", "origin"]).await?;
    let fetched = git_ok(client, &work, &["log", "--format=%s", "origin/main"]).await?;
    assert_eq!(fetched, "third\nsecond\nfirst");

    // A repository nobody serves is an error, not a hang.
    let missing = git(
        client,
        mesh.dir(),
        &[
            "clone",
            &format!("fabric::{}/nothing", server.name),
            mesh.dir().join("nothing").to_str().unwrap(),
        ],
    )
    .await?;
    assert!(!missing.status.success());
    assert!(
        stderr(&missing).contains("no repository"),
        "{}",
        stderr(&missing)
    );
    Ok(())
}
