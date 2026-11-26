//! Plugins: separate programs fabric hands authenticated streams to.
//!
//! The daemon side lives with exposures in `daemon.rs`: a plugin instance is
//! an exposure with a `plugin` name, served by `fabric-<plugin> serve` once per
//! stream or by the plugin's own server on a Unix socket. This module holds
//! what the command line needs: finding `fabric-<name>` and running it with
//! the environment a plugin expects. See docs/plugins.md.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};

use crate::config::FabricHome;

/// The program that implements plugin `name`.
pub fn program(name: &str) -> String {
    format!("fabric-{name}")
}

/// `PATH` for a plugin or a command a plugin starts: fabric's own directory,
/// then whatever this process inherited.
///
/// Prepended, so the plugins installed next to the running fabric are the ones
/// found, not an older copy earlier in the path. Unresolvable, the inherited
/// value is returned unchanged.
pub fn path_env() -> String {
    let inherited = std::env::var("PATH").unwrap_or_default();
    let Some(dir) = std::env::current_exe().ok().and_then(|exe| {
        fabric_dir(
            &exe,
            std::env::args_os().next().map(PathBuf::from).as_deref(),
        )
    }) else {
        return inherited;
    };
    let dir = dir.display().to_string();
    if inherited.is_empty() {
        return dir;
    }
    if inherited.split(':').any(|entry| entry == dir) {
        return inherited;
    }
    format!("{dir}:{inherited}")
}

/// The directory of the fabric whose plugins should be found first.
///
/// A macOS service runs a signed copy of fabric inside an app bundle (see
/// `macos_app`). The bundle holds only `fabric`, never its plugins, so when
/// running from it the directory of the installed binary the bundle mirrors
/// (launchd's argv[0]) is used instead.
fn fabric_dir(exe: &Path, argv0: Option<&Path>) -> Option<PathBuf> {
    if crate::macos_app::is_app_executable(exe)
        && let Some(argv0) = argv0
        && argv0.is_absolute()
    {
        return argv0.parent().map(Path::to_path_buf);
    }
    exe.parent().map(Path::to_path_buf)
}

/// Find `fabric-<name>` on [`path_env`].
pub fn find(name: &str) -> Option<PathBuf> {
    let program = program(name);
    std::env::split_paths(&OsString::from(path_env()))
        .map(|dir| dir.join(&program))
        .find(|candidate| is_executable(candidate))
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

/// Run `fabric-<name> args…` in place of this process, git style, with the
/// environment a plugin's client side expects. Returns only on failure.
///
/// `json` (the global `--json`, which fabric parsed before the plugin's name)
/// reaches the plugin as `FABRIC_JSON=1`.
pub fn exec(
    home: &FabricHome,
    name: &str,
    args: &[OsString],
    json: bool,
) -> Result<std::convert::Infallible> {
    use std::os::unix::process::CommandExt;
    let path = find(name).with_context(|| {
        format!(
            "unknown command {name:?}: no `fabric {name}` and no {} on PATH",
            program(name)
        )
    })?;
    let mut command = std::process::Command::new(&path);
    if json {
        command.env("FABRIC_JSON", "1");
    }
    let error = command
        .args(args)
        .env("PATH", path_env())
        .env(fabric_plugin::ENV_HOME, home.root())
        .env(
            fabric_plugin::ENV_CONTROL_SOCKET,
            home.control_socket_path(),
        )
        .exec();
    Err(error).with_context(|| format!("could not run {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugins_are_found_next_to_the_installed_binary_not_inside_the_app() {
        let app = Path::new("/Users/someone/Applications/Fabric.app/Contents/MacOS/fabric");
        let installed = Path::new("/Users/someone/.local/bin/fabric");
        if crate::macos_app::is_app_executable(app) {
            assert_eq!(
                fabric_dir(app, Some(installed)).unwrap(),
                Path::new("/Users/someone/.local/bin")
            );
        }
        assert_eq!(
            fabric_dir(installed, Some(Path::new("fabric"))).unwrap(),
            Path::new("/Users/someone/.local/bin")
        );
    }
}
