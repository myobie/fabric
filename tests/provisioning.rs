use std::{fs, process::Command};

use anyhow::{Context, Result, bail};
use tempfile::TempDir;

fn fabric_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fabric")
}

fn stdout(output: std::process::Output) -> Result<String> {
    if !output.status.success() {
        bail!(
            "command failed with status {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_string())
}

#[test]
fn key_gen_writes_identity_consumed_by_id() -> Result<()> {
    let temp = TempDir::new()?;
    let key_path = temp.path().join("box-key.toml");

    let node_id = stdout(
        Command::new(fabric_bin())
            .args(["key", "gen", "--out"])
            .arg(&key_path)
            .output()
            .context("failed to run fabric key gen")?,
    )?;
    assert!(!node_id.is_empty());

    let home = temp.path().join("home");
    fs::create_dir_all(&home)?;
    fs::copy(&key_path, home.join("identity.toml"))?;

    let reported_id = stdout(
        Command::new(fabric_bin())
            .arg("--home")
            .arg(&home)
            .arg("id")
            .output()
            .context("failed to run fabric id")?,
    )?;
    assert_eq!(reported_id, node_id);
    Ok(())
}

#[test]
fn version_flag_prints_semver_and_build_sha() -> Result<()> {
    let version = stdout(
        Command::new(fabric_bin())
            .arg("--version")
            .output()
            .context("failed to run fabric --version")?,
    )?;
    let prefix = format!("{}+", env!("CARGO_PKG_VERSION"));
    assert!(
        version.starts_with(&prefix),
        "version {version:?} did not start with {prefix:?}"
    );
    assert!(version.len() > prefix.len());
    Ok(())
}

#[test]
fn service_help_lists_user_service_lifecycle_commands() -> Result<()> {
    let help = stdout(
        Command::new(fabric_bin())
            .args(["service", "--help"])
            .output()
            .context("failed to run fabric service --help")?,
    )?;
    assert!(help.contains("install"));
    assert!(help.contains("status"));
    assert!(help.contains("uninstall"));
    Ok(())
}

#[test]
fn there_are_no_machine_wide_shell_or_exec_flags() -> Result<()> {
    for args in [
        &["up", "--help"][..],
        &["restart", "--help"][..],
        &["service", "install", "--help"][..],
    ] {
        let help = stdout(
            Command::new(fabric_bin())
                .args(args)
                .output()
                .with_context(|| format!("failed to run fabric {}", args.join(" ")))?,
        )?;
        assert!(
            !help.contains("allow-shell"),
            "help exposed allow-shell: {help}"
        );
        assert!(
            !help.contains("allow-exec"),
            "help exposed allow-exec: {help}"
        );
    }
    Ok(())
}

#[test]
fn top_level_help_lists_declarative_peer_reload() -> Result<()> {
    let help = stdout(
        Command::new(fabric_bin())
            .arg("--help")
            .output()
            .context("failed to run fabric --help")?,
    )?;
    assert!(help.contains("reload-peers"));
    Ok(())
}

#[test]
fn peers_lists_declarative_config_without_add() -> Result<()> {
    let temp = TempDir::new()?;
    let home = temp.path().join("home");
    fs::create_dir_all(&home)?;

    let peer_key = temp.path().join("peer-key.toml");
    let peer_id = stdout(
        Command::new(fabric_bin())
            .args(["key", "gen", "--out"])
            .arg(&peer_key)
            .output()
            .context("failed to run fabric key gen")?,
    )?;
    fs::write(
        home.join("peers.toml"),
        format!("[[trust]]\nwho = \"node:{peer_id}\"\nname = \"box-a\"\n"),
    )?;

    let peers = stdout(
        Command::new(fabric_bin())
            .arg("--home")
            .arg(&home)
            .arg("peers")
            .output()
            .context("failed to run fabric peers")?,
    )?;
    assert_eq!(peers, format!("{peer_id}\tbox-a\tno services"));
    Ok(())
}

#[test]
fn default_home_reads_peers_from_config_dir() -> Result<()> {
    let temp = TempDir::new()?;
    let fake_home = temp.path().join("user-home");
    let config_dir = fake_home.join(".config/fabric");
    fs::create_dir_all(&config_dir)?;

    let peer_key = temp.path().join("peer-key.toml");
    let peer_id = stdout(
        Command::new(fabric_bin())
            .args(["key", "gen", "--out"])
            .arg(&peer_key)
            .output()
            .context("failed to run fabric key gen")?,
    )?;
    fs::write(
        config_dir.join("peers.toml"),
        format!("[[trust]]\nwho = \"node:{peer_id}\"\nname = \"config-peer\"\n"),
    )?;

    let peers = stdout(
        Command::new(fabric_bin())
            .env("HOME", &fake_home)
            .env_remove("FABRIC_HOME")
            .env_remove("XDG_CONFIG_HOME")
            .arg("peers")
            .output()
            .context("failed to run fabric peers")?,
    )?;
    assert_eq!(peers, format!("{peer_id}\tconfig-peer\tno services"));
    Ok(())
}

fn make_home(temp: &TempDir, name: &str) -> Result<std::path::PathBuf> {
    let home = temp.path().join(name);
    fs::create_dir_all(&home)?;
    stdout(
        Command::new(fabric_bin())
            .arg("--home")
            .arg(&home)
            .args(["key", "gen", "--out"])
            .arg(home.join("identity.toml"))
            .output()?,
    )?;
    Ok(home)
}

fn node_id(home: &std::path::Path) -> Result<String> {
    stdout(
        Command::new(fabric_bin())
            .arg("--home")
            .arg(home)
            .arg("id")
            .output()?,
    )
}

fn fabric(home: &std::path::Path, args: &[&str]) -> Result<std::process::Output> {
    Ok(Command::new(fabric_bin())
        .arg("--home")
        .arg(home)
        .args(args)
        .output()?)
}

#[test]
fn add_inbound_only_marks_the_peer_and_refuses_the_opposite_flag() -> Result<()> {
    let temp = TempDir::new()?;
    let home = make_home(&temp, "hub")?;
    let phone = node_id(&make_home(&temp, "phone")?)?;
    let ci = node_id(&make_home(&temp, "ci")?)?;

    // The two flags are opposite directions: one command cannot ask for both.
    let both = fabric(
        &home,
        &["add", &phone, "phone", "--inbound-only", "--dial-only"],
    )?;
    assert!(!both.status.success(), "both flags were accepted");

    stdout(fabric(
        &home,
        &[
            "add",
            &phone,
            "phone",
            "--inbound-only",
            "--allow",
            "echo,dial:web",
        ],
    )?)?;
    let peers = stdout(fabric(&home, &["peers"])?)?;
    assert_eq!(
        peers,
        format!("{phone}\tphone\tinbound-only,echo,dial:web"),
        "peers did not say so"
    );
    let file = fs::read_to_string(home.join("peers.toml"))?;
    assert!(file.contains("inbound_only = true"), "{file}");

    // A later add without the flag keeps it, and the grants it was given.
    stdout(fabric(&home, &["add", &phone, "phone"])?)?;
    let peers = stdout(fabric(&home, &["peers"])?)?;
    assert!(peers.contains("inbound-only,echo,dial:web"), "{peers}");

    // The opposite flag on an existing peer is refused and changes nothing.
    let refused = fabric(&home, &["add", &phone, "phone", "--dial-only"])?;
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("opposite direction"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    stdout(fabric(&home, &["add", &ci, "ci", "--dial-only"])?)?;
    let refused = fabric(&home, &["add", &ci, "ci", "--inbound-only"])?;
    assert!(!refused.status.success());
    let peers = stdout(fabric(&home, &["peers"])?)?;
    assert!(peers.contains(&format!("{phone}\tphone\tinbound-only,echo,dial:web")));
    assert!(peers.contains(&format!("{ci}\tci\tdial-only")));

    // Removing the peer is the only way back.
    stdout(fabric(&home, &["remove", "phone"])?)?;
    stdout(fabric(&home, &["add", &phone, "phone", "--allow", "echo"])?)?;
    let peers = stdout(fabric(&home, &["peers"])?)?;
    assert!(peers.contains(&format!("{phone}\tphone\techo")), "{peers}");
    Ok(())
}
