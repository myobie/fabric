use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};

use crate::config::{FabricConfig, FabricHome};

/// Not `cfg`-gated, so the restart argv below and its test build on every
/// platform. A Linux-only string cannot be tested from a Mac, and this is the
/// exact shape whose regression takes a remote machine down.
const SERVICE_NAME: &str = "fabric.service";
const SYNC_SERVICE_NAME: &str = "fabric-sync.service";
const LAUNCHD_LABEL: &str = "com.compoundingtech.fabric";
const LAUNCHD_SYNC_LABEL: &str = "com.compoundingtech.fabric-sync";
/// How long to wait for launchd to fully unload a booted-out service before
/// bootstrapping the same label again — bootout is async, and bootstrapping a
/// still-loaded label races into "Bootstrap failed: 5: Input/output error".
const LAUNCHD_UNLOAD_TIMEOUT: Duration = Duration::from_secs(5);
/// Poll interval while waiting for unload / between bootstrap retries.
const LAUNCHD_RETRY_BACKOFF: Duration = Duration::from_millis(300);
/// How long install waits for the freshly started daemon to accept on its
/// control socket before reporting that it did not come up.
const CONTROL_READY_TIMEOUT: Duration = Duration::from_secs(15);
const CONTROL_READY_POLL: Duration = Duration::from_millis(100);
/// Bootstrap attempts before giving up — a re-install must be safe to re-run.
const LAUNCHD_BOOTSTRAP_MAX_ATTEMPTS: usize = 5;

#[derive(Debug, Clone)]
pub struct ServiceInstallOptions {
    pub allow_shell: Option<bool>,
    pub allow_exec: Option<bool>,
    /// Operator-declared memory ceiling, tri-state because a ceiling is itself
    /// optional. `None` means the caller never mentioned it, so keep whatever is
    /// persisted. `Some(None)` clears it. `Some(Some(mb))` sets it.
    pub memory_max_mb: Option<Option<u64>>,
    /// The certificate hash the macOS service's app is signed with, in the same
    /// tri-state, so an update that names nothing keeps it. See `macos_app`.
    pub macos_signing_identity: Option<Option<String>>,
}

#[derive(Debug, Clone)]
pub struct ServiceSpec {
    exe: PathBuf,
    home: PathBuf,
    memory_max_mb: Option<u64>,
    /// The signed app's executable directory, when launchd runs the app's copy
    /// of `exe` instead of `exe` itself. argv[0] still names `exe`.
    app_dir: Option<PathBuf>,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug)]
pub(crate) struct RollbackServiceDefinitions {
    pub main: String,
    pub companion: Option<String>,
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn rollback_systemd_definitions(
    spec: &ServiceSpec,
    companion_exists: bool,
) -> Result<RollbackServiceDefinitions> {
    Ok(RollbackServiceDefinitions {
        main: render_systemd_user_unit(spec),
        companion: companion_exists
            .then(|| render_systemd_sync_user_unit(spec))
            .transpose()?,
    })
}

#[cfg(test)]
pub(crate) fn rollback_launchd_definitions(
    home: &FabricHome,
    spec: &ServiceSpec,
    companion_exists: bool,
) -> Result<RollbackServiceDefinitions> {
    Ok(RollbackServiceDefinitions {
        main: render_launch_agent_plist(home, spec)?,
        companion: companion_exists
            .then(|| render_launch_sync_agent_plist(home, spec))
            .transpose()?,
    })
}

impl ServiceSpec {
    pub fn new(
        exe: impl Into<PathBuf>,
        home: impl Into<PathBuf>,
        _allow_shell: bool,
        _allow_exec: bool,
        memory_max_mb: Option<u64>,
    ) -> Result<Self> {
        if memory_max_mb == Some(0) {
            bail!("--memory-max-mb must be greater than zero");
        }
        Ok(Self {
            exe: exe.into(),
            home: home.into(),
            memory_max_mb,
            app_dir: None,
        })
    }

    /// Run the signed copies in `app_dir` while argv[0] keeps naming the
    /// installed binaries, so every reader of the definition finds those.
    pub fn running_app(mut self, app_dir: Option<PathBuf>) -> Self {
        self.app_dir = app_dir;
        self
    }

    fn program(&self) -> Option<PathBuf> {
        self.app_dir.as_ref().map(|dir| dir.join("fabric"))
    }

    fn sync_program(&self) -> Option<PathBuf> {
        self.app_dir.as_ref().map(|dir| dir.join("fabric-sync"))
    }

    fn current(
        home: &FabricHome,
        allow_shell: bool,
        allow_exec: bool,
        memory_max_mb: Option<u64>,
    ) -> Result<Self> {
        let exe = env::current_exe().context("failed to resolve current fabric executable")?;
        Self::new(exe, home.root(), allow_shell, allow_exec, memory_max_mb)
    }

    fn program_arguments(&self) -> Vec<String> {
        vec![
            self.exe.display().to_string(),
            "--home".to_string(),
            self.home.display().to_string(),
            "daemon".to_string(),
        ]
    }

    fn sync_exe(&self) -> Result<PathBuf> {
        let dir = self
            .exe
            .parent()
            .context("the fabric executable has no parent directory")?;
        Ok(dir.join("fabric-sync"))
    }

    fn sync_program_arguments(&self) -> Result<Vec<String>> {
        Ok(vec![
            self.sync_exe()?.display().to_string(),
            "--home".to_string(),
            self.home.display().to_string(),
            "--standby".to_string(),
        ])
    }
}

pub fn install(home: &FabricHome, options: ServiceInstallOptions) -> Result<()> {
    let exe = env::current_exe().context("failed to resolve current fabric executable")?;
    // Run from inside the app, install the binary that the app mirrors.
    #[cfg(target_os = "macos")]
    let exe = match crate::macos_app::payload_for_app_executable(&exe) {
        Some(payload) => payload?,
        None => exe,
    };
    install_at(home, &exe, options)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstallVerification {
    Immediate,
    DetachedSupervisor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlSocketState {
    Ready,
    NotReady,
    Pending,
}

fn control_socket_state(
    verification: InstallVerification,
    wait: impl FnOnce() -> bool,
) -> ControlSocketState {
    match verification {
        InstallVerification::Immediate if wait() => ControlSocketState::Ready,
        InstallVerification::Immediate => ControlSocketState::NotReady,
        InstallVerification::DetachedSupervisor => ControlSocketState::Pending,
    }
}

/// Install the service so it runs `exe`, whatever binary is asking.
///
/// The caller gives the path that the service manager must run. Rendering from
/// `current_exe` would point the daemon at whichever binary ran this command.
/// During a test that can be a `target/debug` build. It is not necessarily the
/// installed Fabric binary.
///
/// That is the same trap as installing at `command -v fabric`, entered from the
/// other side.
pub fn install_at(home: &FabricHome, exe: &Path, options: ServiceInstallOptions) -> Result<()> {
    install_at_with_verification(home, exe, options, InstallVerification::Immediate, true)
}

pub(crate) fn install_at_for_update(
    home: &FabricHome,
    exe: &Path,
    options: ServiceInstallOptions,
    companion_exists: bool,
    detached_supervisor: bool,
) -> Result<()> {
    let verification = if detached_supervisor {
        InstallVerification::DetachedSupervisor
    } else {
        InstallVerification::Immediate
    };
    install_at_with_verification(home, exe, options, verification, companion_exists)
}

fn install_at_with_verification(
    home: &FabricHome,
    exe: &Path,
    options: ServiceInstallOptions,
    verification: InstallVerification,
    companion_exists: bool,
) -> Result<()> {
    // The managed OS-service is a PROD-only concept, under a single global label.
    // Installing it against a dev/custom home would register a SECOND service on
    // the same label that fights the prod daemon (the service-vs-manual race).
    // A dev instance runs manually via `fabric up` on its own --home instead.
    if !home.is_default_state_root() {
        let default = FabricHome::default_state_root()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "$HOME/.local/share/fabric".to_string());
        bail!(
            "refusing to install the managed fabric service for a non-default home ({}).\n\
             The managed service is prod-only and lives on the default home ({default}); a second \
             managed service would fight the prod daemon.\n\
             For a dev instance, run it manually instead: `fabric --home {0} up` \
             (or set FABRIC_HOME to that home).",
            home.root().display(),
        );
    }
    home.prepare()?;
    // Old callers and installed launch definitions can still provide these
    // options. They are parse-only compatibility values and never set policy.
    let _ = (options.allow_shell, options.allow_exec);
    let memory_max_mb = resolve_memory_max_mb(home, options.memory_max_mb)?;
    let macos_signing_identity =
        resolve_macos_signing_identity(home, options.macos_signing_identity)?;
    let spec = ServiceSpec::new(exe, home.root(), false, false, memory_max_mb)?;
    if companion_exists {
        require_sync_companion(&spec)?;
    }
    match ServiceManager::current()? {
        #[cfg(target_os = "linux")]
        ServiceManager::SystemdUser => {
            let _ = macos_signing_identity;
            install_systemd_user(&spec, companion_exists)?;
        }
        #[cfg(target_os = "macos")]
        ServiceManager::LaunchdUser => {
            // Before the app is built, so a refusal here still changes nothing.
            let domain = launchd_domain();
            if !launchd_domain_available(&domain) {
                bail!("{}", launchd_domain_unavailable_message(&domain));
            }
            let app_dir =
                prepare_macos_app(&spec, companion_exists, macos_signing_identity.as_deref())?;
            let spec = spec.running_app(app_dir);
            if !companion_exists {
                remove_launchd_sync_for_rollback()?;
            }
            install_launchd_user(home, &spec)?;
            if companion_exists {
                install_launchd_sync_user(home, &spec)?;
            }
        }
    }

    // A direct service install waits until the daemon can answer. An update has
    // a detached supervisor that verifies the exact new version or restores the
    // prior binaries. The update must not call an old answering socket ready.
    let control_socket = control_socket_state(verification, || {
        wait_for_control_socket(home, CONTROL_READY_TIMEOUT)
    });
    println!("installed");
    println!("home\t{}", home.root().display());
    // Report the RESOLVED ceiling, not what the caller passed. They differ
    // whenever the caller said nothing and a persisted ceiling was kept, which
    // is precisely the case this line exists to make visible.
    println!(
        "memory-max-mb\t{}",
        memory_max_mb
            .map(|mb| mb.to_string())
            .unwrap_or_else(|| "unset".to_string())
    );
    match control_socket {
        ControlSocketState::Ready => println!("control-socket\tready"),
        ControlSocketState::Pending => {}
        ControlSocketState::NotReady => {
            bail!(
                "the service is registered and {} reports it started, but its control socket at {} \
                 did not accept a connection within {:?}.\n\
                 The install itself succeeded; the daemon is either still coming up or failing at \
                 startup. Check `fabric service status` and the daemon log at {} before re-running \
                 install, which would only restart it.",
                "the service manager",
                home.control_socket_path().display(),
                CONTROL_READY_TIMEOUT,
                home.root().join("logs/service.err.log").display(),
            );
        }
    }
    Ok(())
}

/// Stop and remove a companion service that does not exist in the rollback
/// target. A running process may still hold the replaced executable inode, so
/// this step proves that the new companion no longer owns machine state.
pub(crate) fn prepare_update_rollback(companion_will_exist: bool) -> Result<()> {
    if companion_will_exist {
        return Ok(());
    }
    match ServiceManager::current()? {
        #[cfg(target_os = "linux")]
        ServiceManager::SystemdUser => remove_systemd_sync_for_rollback(),
        #[cfg(target_os = "macos")]
        ServiceManager::LaunchdUser => remove_launchd_sync_for_rollback(),
    }
}

/// Restore the native service definitions with the known-good reader.
///
/// The new release may have changed these files. Re-rendering them from the
/// rollback binary keeps the service-manager contract matched to the restored
/// executable. The companion is installed only when the rollback set has one.
pub(crate) fn restore_after_update_rollback(
    home: &FabricHome,
    exe: &Path,
    companion_exists: bool,
) -> Result<()> {
    home.prepare()?;
    let memory_max_mb = resolve_memory_max_mb(home, None)?;
    let spec = ServiceSpec::new(exe, home.root(), false, false, memory_max_mb)?;
    if companion_exists {
        require_sync_companion(&spec)?;
    }
    match ServiceManager::current()? {
        #[cfg(target_os = "linux")]
        ServiceManager::SystemdUser => {
            restore_systemd_after_update_rollback(&spec, companion_exists)
        }
        #[cfg(target_os = "macos")]
        ServiceManager::LaunchdUser => {
            // The known-good binary is back in place, so the app mirrors it
            // again. Its signature still satisfies every grant macOS holds.
            let identity = resolve_macos_signing_identity(home, None)?;
            let app_dir = prepare_macos_app(&spec, companion_exists, identity.as_deref())?;
            let spec = spec.running_app(app_dir);
            install_launchd_user(home, &spec)?;
            if companion_exists {
                install_launchd_sync_user(home, &spec)?;
            }
            Ok(())
        }
    }
}

/// Build or refresh the signed app for `spec`'s binaries. `None` means the
/// service runs the installed binaries directly.
#[cfg(target_os = "macos")]
fn prepare_macos_app(
    spec: &ServiceSpec,
    companion_exists: bool,
    identity: Option<&str>,
) -> Result<Option<PathBuf>> {
    let bundle = crate::macos_app::bundle_path(&home_dir()?);
    Ok(crate::macos_app::prepare(
        &bundle,
        &spec.exe,
        companion_exists,
        identity,
    ))
}

fn require_sync_companion(spec: &ServiceSpec) -> Result<PathBuf> {
    let sync_exe = spec.sync_exe()?;
    if !sync_exe.is_file() {
        bail!(
            "the managed fabric binary has no fabric-sync companion at {}",
            sync_exe.display()
        );
    }
    Ok(sync_exe)
}

/// Poll the daemon's control socket until it accepts, or the deadline passes.
///
/// Connect-and-drop is the honest check: the socket file appears before the
/// daemon is listening on it, so existence proves nothing.
pub(crate) fn wait_for_control_socket(home: &FabricHome, timeout: Duration) -> bool {
    let path = home.control_socket_path();
    let deadline = Instant::now() + timeout;
    loop {
        if std::os::unix::net::UnixStream::connect(&path).is_ok() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(CONTROL_READY_POLL);
    }
}

pub fn status() -> Result<()> {
    match ServiceManager::current()? {
        #[cfg(target_os = "linux")]
        ServiceManager::SystemdUser => {
            println!("daemon service");
            let daemon = run_command(
                "systemctl",
                &["--user", "status", SERVICE_NAME, "--no-pager"],
            );
            println!("sync companion service");
            let sync = run_command(
                "systemctl",
                &["--user", "status", SYNC_SERVICE_NAME, "--no-pager"],
            );
            daemon.and(sync)
        }
        #[cfg(target_os = "macos")]
        ServiceManager::LaunchdUser => {
            let target = launchd_service_target();
            let sync_target = launchd_sync_service_target();
            println!("daemon service");
            let daemon = run_command("launchctl", &["print", &target]);
            println!("sync companion service");
            let sync = run_command("launchctl", &["print", &sync_target]);
            daemon.and(sync)
        }
    }
}

pub fn uninstall() -> Result<()> {
    match ServiceManager::current()? {
        #[cfg(target_os = "linux")]
        ServiceManager::SystemdUser => uninstall_systemd_user()?,
        #[cfg(target_os = "macos")]
        ServiceManager::LaunchdUser => uninstall_launchd_user()?,
    }
    println!("uninstalled");
    Ok(())
}

/// The command that restarts the managed Linux service, handed to systemd to
/// run on its own rather than issued in place.
///
/// `fabric exec` runs inside `fabric.service`'s cgroup, so a direct
/// `systemctl --user restart` tears down the caller mid-command. Scheduling it
/// as a transient unit moves the restart out of that cgroup and lets the caller
/// return first.
///
/// No `--unit` name is passed on purpose. systemd names the transient unit
/// itself, so two updates close together cannot collide on a name that already
/// exists — which would fail the second one for a reason nobody would guess.
fn systemd_restart_argv(companion_exists: bool) -> (&'static str, Vec<String>) {
    let mut args = vec![
        "--user".into(),
        // THE VERIFIER TRUSTS THIS DELAY, so systemd must honour it.
        //
        // `fabric update` schedules this restart at +3s and a verifier at
        // +12s that waits 45s for the new version and rolls back if it does
        // not see it. systemd defaults to AccuracySec=1min and batches
        // timers, so without this line the restart can fire up to a minute
        // late while the verifier fires on time, sees the OLD daemon for its
        // whole window, and rolls a good update back to the previous binary
        // — cleanly, with the only record in the journal. The verifier's own
        // timer already sets this; the restart it verifies must too, or the
        // two delays encode an order systemd is free to ignore. Finding 6 of
        // the 2026-08-29 review.
        "--timer-property=AccuracySec=1s".into(),
        // Long enough that the caller returns before its cgroup goes away,
        // short enough that an operator is not left waiting on it.
        "--on-active=3".into(),
        "systemctl".into(),
        "--user".into(),
        "restart".into(),
        SERVICE_NAME.into(),
    ];
    if companion_exists {
        args.push(SYNC_SERVICE_NAME.into());
    }
    ("systemd-run", args)
}

/// Resolve the macOS signing identity in the memory ceiling's tri-state.
///
/// Persisted rather than read from the launch definition, because `fabric
/// update` names nothing: every later build must be signed the way the first
/// one was, or the grants macOS holds stop matching.
fn resolve_macos_signing_identity(
    home: &FabricHome,
    requested: Option<Option<String>>,
) -> Result<Option<String>> {
    let mut config = FabricConfig::load(home)?;
    if let Some(identity) = requested {
        let identity = identity
            .map(|raw| crate::macos_app::normalise_signing_identity(&raw))
            .transpose()?;
        config.set_macos_signing_identity(identity.clone());
        config.save(home)?;
        return Ok(identity);
    }
    Ok(config.macos_signing_identity().map(str::to_string))
}

/// Resolve the memory ceiling, in the same shape as the two allow flags above.
///
/// The tri-state matters. A caller that says nothing must KEEP the persisted
/// ceiling; only an explicit `--no-memory-max-mb` removes one. Before this
/// existed the ceiling lived solely in the rendered unit, so every re-render
/// that did not name it threw it away, silently.
fn resolve_memory_max_mb(home: &FabricHome, requested: Option<Option<u64>>) -> Result<Option<u64>> {
    let mut config = FabricConfig::load(home)?;
    if let Some(memory_max_mb) = requested {
        config.set_memory_max_mb(memory_max_mb);
        config.save(home)?;
        return Ok(memory_max_mb);
    }
    Ok(config.memory_max_mb())
}

/// Whether the managed service will actually start on boot — not merely whether
/// its unit file exists.
///
/// Presence is not enablement. A service disabled during an incident, with its
/// unit file left in place, read as "installed and managed by the OS" and never
/// came back after a reboot. The CA trust check was fixed for exactly this
/// mistake; the service check was not. Finding 10 of the 2026-08-29 review.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceEnablement {
    /// Enabled: the manager will start it on boot.
    Enabled,
    /// The unit or plist is present, but the manager will not start it on boot.
    PresentNotEnabled,
    /// No unit or plist at all.
    NotInstalled,
    /// Could not determine (the manager could not be queried).
    Unknown,
}

/// Query the OS service manager for the real enablement state.
pub fn service_enablement() -> ServiceEnablement {
    match ServiceManager::current() {
        Ok(manager) => manager.enablement(),
        Err(_) => ServiceEnablement::Unknown,
    }
}

/// Query whether the independently supervised sync companion starts on boot.
pub fn sync_service_enablement() -> ServiceEnablement {
    match ServiceManager::current() {
        Ok(manager) => manager.sync_enablement(),
        Err(_) => ServiceEnablement::Unknown,
    }
}

/// Refuse the standalone restart helper when the native service owns this home.
///
/// The helper starts an unmanaged daemon. If it stops a launchd- or
/// systemd-owned daemon first, the service manager can remain loaded while no
/// longer supervising the replacement. A crash then stays down. Only an absent
/// native service proves that the standalone helper is the right owner.
pub fn ensure_unsupervised_restart(home: &FabricHome) -> Result<()> {
    if !home.is_default_state_root() {
        return Ok(());
    }
    restart_ownership_decision(
        service_enablement(),
        &native_service_restart_command()?,
        &native_service_status_command()?,
    )
}

/// Restart a native owner without replacing its definition or changing enablement.
/// Returns false only when the selected home has no native owner.
pub async fn restart_identity_service(home: &FabricHome) -> Result<bool> {
    if !home.is_default_state_root() {
        return Ok(false);
    }
    match identity_service_enablement(false).await? {
        ServiceEnablement::NotInstalled => return Ok(false),
        ServiceEnablement::Unknown => bail!("cannot establish native service ownership"),
        ServiceEnablement::Enabled | ServiceEnablement::PresentNotEnabled => {}
    }
    #[cfg(target_os = "linux")]
    {
        let companion = match identity_service_enablement(true).await? {
            ServiceEnablement::NotInstalled => false,
            ServiceEnablement::Unknown => bail!("cannot establish sync service ownership"),
            _ => true,
        };
        let (program, args) = systemd_restart_argv(companion);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let output = identity_service_output(program, &args, Duration::from_secs(15)).await?;
        if !output.status.success() {
            bail!(
                "native restart failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    #[cfg(target_os = "macos")]
    {
        let output = identity_service_output(
            "launchctl",
            &["kickstart", "-k", &launchd_service_target()],
            Duration::from_secs(15),
        )
        .await?;
        if !output.status.success() {
            bail!(
                "native restart failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    bail!("native identity restart is unsupported on this platform");
    Ok(true)
}

async fn identity_service_output(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<std::process::Output> {
    let mut command = tokio::process::Command::new(program);
    command.args(args).kill_on_drop(true);
    tokio::time::timeout(timeout, command.output())
        .await
        .map_err(|_| {
            fabric_config::error::FabricError::new(
                fabric_config::error::ErrorCode::Timeout,
                format!("{program} timed out during identity restart"),
            )
        })?
        .with_context(|| format!("run {program} for identity restart"))
}

async fn identity_service_enablement(sync: bool) -> Result<ServiceEnablement> {
    #[cfg(target_os = "linux")]
    {
        let path = if sync {
            systemd_sync_user_unit_path()
        } else {
            systemd_user_unit_path()
        };
        let present = path.map(|path| path.exists()).unwrap_or(false);
        let name = if sync {
            SYNC_SERVICE_NAME
        } else {
            SERVICE_NAME
        };
        identity_systemd_enablement("systemctl", name, present).await
    }
    #[cfg(target_os = "macos")]
    {
        let path = if sync {
            launch_sync_agent_path()
        } else {
            launch_agent_path()
        };
        let present = path.map(|path| path.exists()).unwrap_or(false);
        let target = if sync {
            launchd_sync_service_target()
        } else {
            launchd_service_target()
        };
        let loaded =
            match identity_service_output("launchctl", &["print", &target], Duration::from_secs(5))
                .await
            {
                Ok(output) => output.status.success(),
                Err(error)
                    if fabric_config::error::code_of(&error)
                        == fabric_config::error::ErrorCode::Timeout =>
                {
                    return Err(error);
                }
                Err(_) => false,
            };
        Ok(interpret_launchd(present, loaded))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    bail!("native identity restart is unsupported on this platform")
}

#[cfg(target_os = "linux")]
async fn identity_systemd_enablement(
    program: &str,
    name: &str,
    present: bool,
) -> Result<ServiceEnablement> {
    match identity_service_output(
        program,
        &["--user", "is-enabled", name],
        Duration::from_secs(5),
    )
    .await
    {
        Ok(output) => Ok(interpret_systemd_is_enabled(
            present,
            true,
            &String::from_utf8_lossy(&output.stdout),
        )),
        Err(error)
            if fabric_config::error::code_of(&error)
                == fabric_config::error::ErrorCode::Timeout =>
        {
            Err(error)
        }
        Err(_) => Ok(interpret_systemd_is_enabled(present, false, "")),
    }
}
fn restart_ownership_decision(
    enablement: ServiceEnablement,
    native_restart_command: &str,
    native_status_command: &str,
) -> Result<()> {
    if enablement == ServiceEnablement::NotInstalled {
        return Ok(());
    }

    let ownership = match enablement {
        ServiceEnablement::Enabled => "enabled",
        ServiceEnablement::PresentNotEnabled => "installed",
        ServiceEnablement::Unknown => "present but not readable",
        ServiceEnablement::NotInstalled => unreachable!(),
    };
    let inspection = if enablement == ServiceEnablement::Unknown {
        format!(
            "\nInspect native ownership with `{native_status_command}` and fix that error before retrying."
        )
    } else {
        String::new()
    };
    bail!(
        "refusing `fabric restart`: the native Fabric service is {ownership} for the selected home.{inspection}\n\
         Restart it with `{native_restart_command}` so the service manager keeps ownership.\n\
         `fabric restart` is only for an unsupervised daemon started by `fabric up`."
    )
}

fn native_service_restart_command() -> Result<String> {
    #[cfg(target_os = "linux")]
    {
        return Ok(format!("systemctl --user restart {SERVICE_NAME}"));
    }
    #[cfg(target_os = "macos")]
    {
        return Ok(format!(
            "launchctl kickstart -k {}",
            launchd_service_target()
        ));
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        bail!("fabric service is currently supported on Linux systemd-user and macOS launchd");
    }
}

fn native_service_status_command() -> Result<String> {
    #[cfg(target_os = "linux")]
    {
        return Ok(format!("systemctl --user status {SERVICE_NAME} --no-pager"));
    }
    #[cfg(target_os = "macos")]
    {
        return Ok(format!("launchctl print {}", launchd_service_target()));
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        bail!("fabric service is currently supported on Linux systemd-user and macOS launchd");
    }
}

/// Interpret `systemctl --user is-enabled fabric.service`.
///
/// `present` is whether the unit file exists, `ran` whether the query executed,
/// and `stdout` its first word. Kept free of `cfg` so it is tested on any host.
fn interpret_systemd_is_enabled(present: bool, ran: bool, stdout: &str) -> ServiceEnablement {
    if !present {
        return ServiceEnablement::NotInstalled;
    }
    if !ran {
        return ServiceEnablement::Unknown;
    }
    match stdout.split_whitespace().next().unwrap_or("") {
        "enabled" | "enabled-runtime" => ServiceEnablement::Enabled,
        // The unit exists but will not be started on boot. `static`, `masked`,
        // `linked`, `indirect`, `generated`, `transient` all mean "not enabled
        // to start" for our purposes, and so does an empty answer with the file
        // present.
        "disabled" | "static" | "masked" | "linked" | "indirect" | "generated" | "transient"
        | "" => ServiceEnablement::PresentNotEnabled,
        _ => ServiceEnablement::Unknown,
    }
}

/// Interpret launchd signals: whether the plist is present and whether the
/// label is currently loaded (`launchctl print` succeeds).
fn interpret_launchd(present: bool, loaded: bool) -> ServiceEnablement {
    if !present {
        return ServiceEnablement::NotInstalled;
    }
    if loaded {
        ServiceEnablement::Enabled
    } else {
        // The plist is on disk but launchd has not loaded it, so a reboot will
        // not start it. This is the disabled-during-an-incident case.
        ServiceEnablement::PresentNotEnabled
    }
}

enum ServiceManager {
    #[cfg(target_os = "linux")]
    SystemdUser,
    #[cfg(target_os = "macos")]
    LaunchdUser,
}

impl ServiceManager {
    fn current() -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            return Ok(Self::SystemdUser);
        }
        #[cfg(target_os = "macos")]
        {
            return Ok(Self::LaunchdUser);
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            bail!("fabric service is currently supported on Linux systemd-user and macOS launchd");
        }
    }

    fn enablement(&self) -> ServiceEnablement {
        match self {
            #[cfg(target_os = "linux")]
            ServiceManager::SystemdUser => {
                let present = systemd_user_unit_path()
                    .map(|path| path.exists())
                    .unwrap_or(false);
                let query = Command::new("systemctl")
                    .args(["--user", "is-enabled", SERVICE_NAME])
                    .output();
                let (ran, stdout) = match &query {
                    Ok(output) => (true, String::from_utf8_lossy(&output.stdout).into_owned()),
                    Err(_) => (false, String::new()),
                };
                interpret_systemd_is_enabled(present, ran, &stdout)
            }
            #[cfg(target_os = "macos")]
            ServiceManager::LaunchdUser => {
                let present = launch_agent_path()
                    .map(|path| path.exists())
                    .unwrap_or(false);
                let target = launchd_service_target();
                let loaded = Command::new("launchctl")
                    .args(["print", &target])
                    .output()
                    .map(|output| output.status.success())
                    .unwrap_or(false);
                interpret_launchd(present, loaded)
            }
        }
    }

    fn sync_enablement(&self) -> ServiceEnablement {
        match self {
            #[cfg(target_os = "linux")]
            ServiceManager::SystemdUser => {
                let present = systemd_sync_user_unit_path()
                    .map(|path| path.exists())
                    .unwrap_or(false);
                let query = Command::new("systemctl")
                    .args(["--user", "is-enabled", SYNC_SERVICE_NAME])
                    .output();
                let (ran, stdout) = match &query {
                    Ok(output) => (true, String::from_utf8_lossy(&output.stdout).into_owned()),
                    Err(_) => (false, String::new()),
                };
                interpret_systemd_is_enabled(present, ran, &stdout)
            }
            #[cfg(target_os = "macos")]
            ServiceManager::LaunchdUser => {
                let present = launch_sync_agent_path()
                    .map(|path| path.exists())
                    .unwrap_or(false);
                let target = launchd_sync_service_target();
                let loaded = Command::new("launchctl")
                    .args(["print", &target])
                    .output()
                    .map(|output| output.status.success())
                    .unwrap_or(false);
                interpret_launchd(present, loaded)
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn install_systemd_user(spec: &ServiceSpec, companion_exists: bool) -> Result<()> {
    let unit_path = systemd_user_unit_path()?;
    let sync_unit_path = systemd_sync_user_unit_path()?;
    if !companion_exists {
        remove_systemd_sync_for_rollback()?;
    }
    if let Some(parent) = unit_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    fs::write(&unit_path, render_systemd_user_unit(spec))
        .with_context(|| format!("failed to write {}", unit_path.display()))?;
    if companion_exists {
        fs::write(&sync_unit_path, render_systemd_sync_user_unit(spec)?)
            .with_context(|| format!("failed to write {}", sync_unit_path.display()))?;
    }

    run_command("systemctl", &["--user", "daemon-reload"])?;
    run_command("systemctl", &["--user", "enable", SERVICE_NAME])?;
    if companion_exists {
        run_command("systemctl", &["--user", "enable", SYNC_SERVICE_NAME])?;
    }
    let (program, args) = systemd_restart_argv(companion_exists);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    run_command(program, &args)?;
    println!("unit\t{}", unit_path.display());
    if companion_exists {
        println!("sync-unit\t{}", sync_unit_path.display());
    }
    // Say scheduled, because it is. Claiming a restart that has not happened yet
    // would make a failed start look like a successful install.
    println!("restart\tscheduled");
    Ok(())
}

#[cfg(target_os = "linux")]
fn remove_systemd_sync_for_rollback() -> Result<()> {
    let stop = Command::new("systemctl")
        .args(["--user", "stop", SYNC_SERVICE_NAME])
        .output()
        .context("failed to stop the fabric-sync service")?;
    let active = Command::new("systemctl")
        .args(["--user", "is-active", SYNC_SERVICE_NAME])
        .output()
        .context("failed to check the fabric-sync service")?;
    let still_active = systemd_unit_is_active(
        &String::from_utf8_lossy(&active.stdout),
        &String::from_utf8_lossy(&active.stderr),
    )?;
    rollback_service_command_result(
        "stop the fabric-sync service",
        still_active,
        &String::from_utf8_lossy(&stop.stderr),
    )?;

    let disable = Command::new("systemctl")
        .args(["--user", "disable", SYNC_SERVICE_NAME])
        .output()
        .context("failed to disable the fabric-sync service")?;
    let still_enabled = match ServiceManager::SystemdUser.sync_enablement() {
        ServiceEnablement::Enabled => true,
        ServiceEnablement::PresentNotEnabled | ServiceEnablement::NotInstalled => false,
        ServiceEnablement::Unknown => {
            bail!("could not verify that the fabric-sync service is disabled")
        }
    };
    rollback_service_command_result(
        "disable the fabric-sync service",
        still_enabled,
        &String::from_utf8_lossy(&disable.stderr),
    )?;

    let sync_unit_path = systemd_sync_user_unit_path()?;
    if sync_unit_path.exists() {
        fs::remove_file(&sync_unit_path)
            .with_context(|| format!("failed to remove {}", sync_unit_path.display()))?;
    }
    run_command("systemctl", &["--user", "daemon-reload"])
}

#[cfg(any(target_os = "linux", test))]
fn systemd_unit_is_active(stdout: &str, stderr: &str) -> Result<bool> {
    match stdout.split_whitespace().next().unwrap_or("") {
        "active" | "activating" | "reloading" | "deactivating" => Ok(true),
        "inactive" | "failed" => Ok(false),
        state => {
            let detail = stderr.trim();
            bail!("could not determine the fabric-sync service state: {state} {detail}")
        }
    }
}

#[cfg(target_os = "linux")]
fn restore_systemd_after_update_rollback(spec: &ServiceSpec, companion_exists: bool) -> Result<()> {
    let definitions = rollback_systemd_definitions(spec, companion_exists)?;
    let unit_path = systemd_user_unit_path()?;
    if let Some(parent) = unit_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    fs::write(&unit_path, definitions.main)
        .with_context(|| format!("failed to write {}", unit_path.display()))?;
    let sync_unit_path = systemd_sync_user_unit_path()?;
    if let Some(companion) = definitions.companion {
        fs::write(&sync_unit_path, companion)
            .with_context(|| format!("failed to write {}", sync_unit_path.display()))?;
    } else if sync_unit_path.exists() {
        fs::remove_file(&sync_unit_path)
            .with_context(|| format!("failed to remove {}", sync_unit_path.display()))?;
    }
    run_command("systemctl", &["--user", "daemon-reload"])?;
    run_command("systemctl", &["--user", "enable", SERVICE_NAME])?;
    if companion_exists {
        run_command("systemctl", &["--user", "enable", SYNC_SERVICE_NAME])?;
        run_command(
            "systemctl",
            &["--user", "restart", SERVICE_NAME, SYNC_SERVICE_NAME],
        )
    } else {
        run_command("systemctl", &["--user", "restart", SERVICE_NAME])
    }
}

#[cfg(target_os = "linux")]
fn uninstall_systemd_user() -> Result<()> {
    for service in systemd_uninstall_order() {
        let _ = Command::new("systemctl")
            .args(["--user", "disable", "--now", service])
            .status();
    }
    let unit_path = systemd_user_unit_path()?;
    if unit_path.exists() {
        fs::remove_file(&unit_path)
            .with_context(|| format!("failed to remove {}", unit_path.display()))?;
    }
    let sync_unit_path = systemd_sync_user_unit_path()?;
    if sync_unit_path.exists() {
        fs::remove_file(&sync_unit_path)
            .with_context(|| format!("failed to remove {}", sync_unit_path.display()))?;
    }
    run_command("systemctl", &["--user", "daemon-reload"])?;
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn systemd_uninstall_order() -> [&'static str; 2] {
    [SYNC_SERVICE_NAME, SERVICE_NAME]
}

#[cfg(target_os = "macos")]
fn install_launchd_user(home: &FabricHome, spec: &ServiceSpec) -> Result<()> {
    let plist_path = launch_agent_path()?;
    let domain = launchd_domain();
    let target = launchd_service_target();

    // Check the domain BEFORE writing anything. A LaunchAgent lives in the gui
    // domain, which only exists for a uid with an active login session, so
    // installing over ssh cannot work and launchctl reports it as an opaque
    // "Bootstrap failed: 5: Input/output error". Say what is actually wrong, and
    // leave the filesystem untouched rather than depositing a plist for a
    // service that was never registered.
    if !launchd_domain_available(&domain) {
        bail!("{}", launchd_domain_unavailable_message(&domain));
    }

    if let Some(parent) = plist_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    // Anything that fails from here leaves the host as it was found: the plist
    // back to its previous bytes or absent, and the label back to whatever
    // enable/disable state launchd had for it. Installing should not be able to
    // half-change a machine.
    let previously_disabled = launchd_label_disabled(&domain, LAUNCHD_LABEL);
    let previous = fs::read(&plist_path).ok();
    fs::write(&plist_path, render_launch_agent_plist(home, spec)?)
        .with_context(|| format!("failed to write {}", plist_path.display()))?;
    let result = bootstrap_and_start(&plist_path, &domain, &target);
    if result.is_err() {
        restore_plist(&plist_path, previous.as_deref());
        if previously_disabled == Some(true) {
            let _ = Command::new("launchctl")
                .args(["disable", &target])
                .status();
        }
        return result;
    }

    println!("plist\t{}", plist_path.display());
    Ok(())
}

#[cfg(target_os = "macos")]
fn install_launchd_sync_user(home: &FabricHome, spec: &ServiceSpec) -> Result<()> {
    let plist_path = launch_sync_agent_path()?;
    let domain = launchd_domain();
    let target = launchd_sync_service_target();
    if !launchd_domain_available(&domain) {
        bail!("{}", launchd_domain_unavailable_message(&domain));
    }
    if let Some(parent) = plist_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let previously_disabled = launchd_label_disabled(&domain, LAUNCHD_SYNC_LABEL);
    let previous = fs::read(&plist_path).ok();
    fs::write(&plist_path, render_launch_sync_agent_plist(home, spec)?)
        .with_context(|| format!("failed to write {}", plist_path.display()))?;
    let result = bootstrap_and_start(&plist_path, &domain, &target);
    if result.is_err() {
        restore_plist(&plist_path, previous.as_deref());
        if previously_disabled == Some(true) {
            let _ = Command::new("launchctl")
                .args(["disable", &target])
                .status();
        }
        return result;
    }
    println!("sync-plist\t{}", plist_path.display());
    Ok(())
}

#[cfg(target_os = "macos")]
fn remove_launchd_sync_for_rollback() -> Result<()> {
    let target = launchd_sync_service_target();
    let bootout = Command::new("launchctl")
        .args(["bootout", &target])
        .output()
        .context("failed to unload the fabric-sync service")?;
    wait_for_launchd_unloaded(&target, LAUNCHD_UNLOAD_TIMEOUT);
    rollback_service_command_result(
        "unload the fabric-sync service",
        launchd_service_loaded(&target),
        &String::from_utf8_lossy(&bootout.stderr),
    )?;
    let plist_path = launch_sync_agent_path()?;
    if plist_path.exists() {
        fs::remove_file(&plist_path)
            .with_context(|| format!("failed to remove {}", plist_path.display()))?;
    }
    // Do not call `launchctl disable`. That override survives the plist and
    // would poison a later paired install.
    Ok(())
}

fn rollback_service_command_result(
    action: &str,
    service_remains: bool,
    stderr: &str,
) -> Result<()> {
    if !service_remains {
        return Ok(());
    }
    let detail = stderr.trim();
    if detail.is_empty() {
        bail!("failed to {action}; the service remains present");
    }
    bail!("failed to {action}; the service remains present: {detail}")
}

/// Restore a plist to what it was before a failed install: its previous bytes,
/// or absent if there was no file to begin with.
fn restore_plist(path: &std::path::Path, previous: Option<&[u8]>) {
    let restored = match previous {
        Some(bytes) => fs::write(path, bytes),
        None => fs::remove_file(path).or_else(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                Ok(())
            } else {
                Err(error)
            }
        }),
    };
    if let Err(error) = restored {
        eprintln!(
            "fabric: install failed and {} could not be restored: {error}",
            path.display()
        );
    }
}

/// Whether launchd holds a persistent disable override for our label, or None
/// when that cannot be determined. `fabric service uninstall` sets this, and it
/// outlives the plist, so install both clears it and restores it on failure.
fn launchd_label_disabled(domain: &str, label: &str) -> Option<bool> {
    let output = Command::new("launchctl")
        .args(["print-disabled", domain])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let listing = String::from_utf8_lossy(&output.stdout);
    let line = listing.lines().find(|line| line.contains(label))?;
    Some(line.contains("true") || line.contains("disabled"))
}

/// True when launchd can address this domain from the current session.
fn launchd_domain_available(domain: &str) -> bool {
    Command::new("launchctl")
        .args(["print", domain])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn launchd_domain_unavailable_message(domain: &str) -> String {
    format!(
        "launchd domain {domain} is not available from this session, so the managed service \
         cannot be registered.\n\
         A LaunchAgent lives in the gui domain, which exists only while that user has an active \
         login session, so `fabric service install` cannot work over ssh or from a headless \
         context.\n\
         Either run it from a terminal in a graphical session on that machine, or run the daemon \
         unmanaged with `fabric up` if the host has no login session to attach to.\n\
         Nothing was written; the previous service state is unchanged."
    )
}

#[cfg(target_os = "macos")]
fn bootstrap_and_start(plist_path: &std::path::Path, domain: &str, target: &str) -> Result<()> {
    let plist = plist_path.display().to_string();
    launchd_register(&plist, domain, target, &mut real_launchctl)
}

/// What `launchctl` did, so a test can assert the order rather than the source.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LaunchctlStep {
    Bootout,
    Enable,
    Bootstrap,
    Kickstart,
}

fn real_launchctl(step: LaunchctlStep, args: &[&str]) -> Result<()> {
    match step {
        LaunchctlStep::Bootout => {
            // On a FRESH install there is nothing to unload, and launchctl exits
            // non-zero with "Boot-out failed: 3: No such process" — harmless and
            // confusing. Swallow that case; surface a REAL bootout failure.
            if let Ok(output) = Command::new("launchctl").args(args).output()
                && !output.status.success()
            {
                let stderr = String::from_utf8_lossy(&output.stderr);
                if !bootout_failure_is_ignorable(output.status.code(), &stderr) {
                    eprint!("{stderr}");
                }
            }
            Ok(())
        }
        LaunchctlStep::Bootstrap => {
            // args are ["bootstrap", domain, plist]; the loaded-check target is
            // domain/label, which the caller passes as the fourth element.
            bootstrap_launchd_with_retry(args[1], args[2], args[3])
        }
        _ => run_command("launchctl", args),
    }
}

/// Register the service with launchd, in the one order that works from any prior
/// state.
///
/// `fabric service uninstall` runs `launchctl disable`, and that override
/// persists in launchd's per-user database across reboots and plist rewrites. A
/// disabled label cannot be bootstrapped, so enabling AFTER bootstrap meant an
/// uninstall permanently poisoned every later install: bootstrap failed with an
/// opaque "Input/output error" and never reached the enable that would have
/// fixed it. Enable first and install is idempotent from any prior state.
fn launchd_register(
    plist: &str,
    domain: &str,
    target: &str,
    run: &mut dyn FnMut(LaunchctlStep, &[&str]) -> Result<()>,
) -> Result<()> {
    // Stop any existing instance and WAIT for launchd to fully unload it, so a
    // re-install over a running managed daemon does not race bootout->bootstrap.
    run(LaunchctlStep::Bootout, &["bootout", target])?;
    wait_for_launchd_unloaded(target, LAUNCHD_UNLOAD_TIMEOUT);
    run(LaunchctlStep::Enable, &["enable", target])?;
    run(
        LaunchctlStep::Bootstrap,
        &["bootstrap", domain, plist, target],
    )?;
    // `bootstrap` starts a RunAtLoad job. A plain kickstart covers a service that
    // had previously been disabled without killing a process still binding its
    // endpoint and control socket; `kickstart -k` would race readiness.
    run(LaunchctlStep::Kickstart, &["kickstart", target])?;
    Ok(())
}

/// launchctl `bootout` fails when there is nothing to unload — a fresh install or
/// an already-stopped service — with "No such process" (ESRCH, code 3) or
/// "Could not find service …". That is expected and harmless; every other failure
/// (e.g. an I/O error) is worth surfacing.
fn bootout_failure_is_ignorable(code: Option<i32>, stderr: &str) -> bool {
    code == Some(3) || stderr.contains("No such process") || stderr.contains("Could not find")
}

/// True if launchd currently has the service loaded in the domain.
fn launchd_service_loaded(target: &str) -> bool {
    Command::new("launchctl")
        .args(["print", target])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

/// Block until the service is no longer loaded, or the timeout elapses. `bootout`
/// returns before launchd has finished unloading, so bootstrapping immediately
/// can hit the loaded/unloading label and fail with EIO.
fn wait_for_launchd_unloaded(target: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while launchd_service_loaded(target) && Instant::now() < deadline {
        thread::sleep(LAUNCHD_RETRY_BACKOFF);
    }
}

/// Bootstrap the service, retrying on transient failure. Treats "already loaded"
/// (e.g. a concurrent bootstrap won the race) as success, so a re-install is
/// idempotent and never leaves the daemon dead.
fn bootstrap_launchd_with_retry(domain: &str, plist: &str, target: &str) -> Result<()> {
    let mut last = String::new();
    for attempt in 1..=LAUNCHD_BOOTSTRAP_MAX_ATTEMPTS {
        let status = Command::new("launchctl")
            .args(["bootstrap", domain, plist])
            .status()
            .with_context(|| "failed to run launchctl bootstrap")?;
        if status.success() || launchd_service_loaded(target) {
            return Ok(());
        }
        last = status.to_string();
        if attempt < LAUNCHD_BOOTSTRAP_MAX_ATTEMPTS {
            thread::sleep(LAUNCHD_RETRY_BACKOFF);
            // A prior instance may still have been settling; re-wait before retry.
            wait_for_launchd_unloaded(target, LAUNCHD_UNLOAD_TIMEOUT);
        }
    }
    bail!(
        "launchctl bootstrap {plist} failed after {LAUNCHD_BOOTSTRAP_MAX_ATTEMPTS} attempts \
         (last {last}).\n\
         A persistent launchd override is the usual cause: check \
         `launchctl print-disabled {domain} | grep fabric`. A label left disabled by a previous \
         `fabric service uninstall` cannot be bootstrapped, and launchctl reports it as an \
         opaque I/O error. This install enables the label first, so if you still see this, \
         capture `launchctl print {target}` before re-running."
    )
}

#[cfg(target_os = "macos")]
fn uninstall_launchd_user() -> Result<()> {
    let sync_plist_path = launch_sync_agent_path()?;
    let sync_target = launchd_sync_service_target();
    let _ = Command::new("launchctl")
        .args(["bootout", &sync_target])
        .status();
    let _ = Command::new("launchctl")
        .args(["disable", &sync_target])
        .status();
    if sync_plist_path.exists() {
        fs::remove_file(&sync_plist_path)
            .with_context(|| format!("failed to remove {}", sync_plist_path.display()))?;
    }
    let plist_path = launch_agent_path()?;
    let target = launchd_service_target();
    let _ = Command::new("launchctl")
        .args(["bootout", &target])
        .status();
    let _ = Command::new("launchctl")
        .args(["disable", &target])
        .status();
    if plist_path.exists() {
        fs::remove_file(&plist_path)
            .with_context(|| format!("failed to remove {}", plist_path.display()))?;
    }
    crate::macos_app::remove(&crate::macos_app::bundle_path(&home_dir()?));
    Ok(())
}

fn run_command(program: &str, args: &[&str]) -> Result<()> {
    let status = Command::new(program)
        .args(args)
        .status()
        .with_context(|| format!("failed to run {program} {}", args.join(" ")))?;
    if !status.success() {
        bail!("{program} {} failed with status {status}", args.join(" "));
    }
    Ok(())
}

fn home_dir() -> Result<PathBuf> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .context("HOME is not set")
}

#[cfg(target_os = "linux")]
pub(crate) fn systemd_user_unit_path() -> Result<PathBuf> {
    let base = match env::var_os("XDG_CONFIG_HOME") {
        Some(path) => PathBuf::from(path),
        None => home_dir()?.join(".config"),
    };
    Ok(base.join("systemd/user").join(SERVICE_NAME))
}

#[cfg(target_os = "linux")]
pub(crate) fn systemd_sync_user_unit_path() -> Result<PathBuf> {
    Ok(systemd_user_unit_path()?.with_file_name(SYNC_SERVICE_NAME))
}

#[cfg(target_os = "macos")]
pub(crate) fn launch_agent_path() -> Result<PathBuf> {
    Ok(home_dir()?
        .join("Library/LaunchAgents")
        .join(format!("{LAUNCHD_LABEL}.plist")))
}

#[cfg(target_os = "macos")]
pub(crate) fn launch_sync_agent_path() -> Result<PathBuf> {
    Ok(home_dir()?
        .join("Library/LaunchAgents")
        .join(format!("{LAUNCHD_SYNC_LABEL}.plist")))
}

#[cfg(target_os = "macos")]
fn launchd_domain() -> String {
    format!("gui/{}", unsafe { libc::geteuid() })
}

#[cfg(target_os = "macos")]
fn launchd_service_target() -> String {
    format!("{}/{}", launchd_domain(), LAUNCHD_LABEL)
}

#[cfg(target_os = "macos")]
fn launchd_sync_service_target() -> String {
    format!("{}/{}", launchd_domain(), LAUNCHD_SYNC_LABEL)
}

pub fn render_systemd_user_unit(spec: &ServiceSpec) -> String {
    let exec_start = spec
        .program_arguments()
        .iter()
        .map(|arg| systemd_quote_arg(arg))
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "[Unit]\n\
Description=fabric iroh transport daemon\n\
\n\
[Service]\n\
Type=simple\n\
KillMode=process\n\
ExecStart={exec_start}\n\
Restart=on-failure\n\
RestartSec=5s\n\
LimitNOFILE=8192\n\
{memory_max}WorkingDirectory={}\n\
\n\
[Install]\n\
WantedBy=default.target\n",
        systemd_quote_arg(&spec.home.display().to_string()),
        memory_max = spec
            .memory_max_mb
            .map(|mb| format!("MemoryMax={mb}M\n"))
            .unwrap_or_default()
    )
}

pub fn render_systemd_sync_user_unit(spec: &ServiceSpec) -> Result<String> {
    let exec_start = spec
        .sync_program_arguments()?
        .iter()
        .map(|arg| systemd_quote_arg(arg))
        .collect::<Vec<_>>()
        .join(" ");
    Ok(format!(
        "[Unit]\n\
Description=fabric sync compatibility companion\n\
After=fabric.service\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={exec_start}\n\
Restart=on-failure\n\
RestartSec=5s\n\
LimitNOFILE=8192\n\
WorkingDirectory={}\n\
\n\
[Install]\n\
WantedBy=default.target\n",
        systemd_quote_arg(&spec.home.display().to_string())
    ))
}

pub fn render_launch_agent_plist(home: &FabricHome, spec: &ServiceSpec) -> Result<String> {
    render_launch_agent_plist_for(
        home,
        LAUNCHD_LABEL,
        spec.program(),
        spec.program_arguments(),
        "service",
        spec.memory_max_mb,
    )
}

pub fn render_launch_sync_agent_plist(home: &FabricHome, spec: &ServiceSpec) -> Result<String> {
    render_launch_agent_plist_for(
        home,
        LAUNCHD_SYNC_LABEL,
        spec.sync_program(),
        spec.sync_program_arguments()?,
        "sync-service",
        None,
    )
}

fn render_launch_agent_plist_for(
    home: &FabricHome,
    label: &str,
    program: Option<PathBuf>,
    program_arguments: Vec<String>,
    log_name: &str,
    memory_max_mb: Option<u64>,
) -> Result<String> {
    // A resident-set ceiling is written only when the operator asked for one.
    // launchd treats ResidentSetSize as a reclaim preference rather than a kill,
    // but it is still a fixed number, and shipping one by default declares a
    // healthy working set nobody has measured yet.
    // A DESCRIPTOR CEILING IS NOT OPTIONAL, unlike the resident-set one.
    //
    // A launchd agent inherits launchd's own default, and that default is small.
    // This daemon holds a QUIC endpoint, a connection per peer, a control
    // socket, a dial socket per tunnel and the files it is syncing, so the
    // default is not a ceiling anybody chose for it.
    //
    // It ran out: `service.err.log` on the Mac carries
    // `Error: Too many open files (os error 24)` and the daemon died there.
    //
    // 8192 is not a measurement, and saying so matters. It is simply far above
    // any working set this daemon has shown, which for the entry that syncs
    // 17,600 files sat at a few dozen descriptors. The point is to remove an
    // arbitrary small number, not to install a different arbitrary number close
    // enough to matter.
    let mut soft_limits = String::from(
        "        <key>NumberOfFiles</key>\n\
        <integer>8192</integer>\n",
    );
    let mut hard_limits = String::new();

    // The resident-set ceiling stays opt-in. launchd treats ResidentSetSize as a
    // reclaim preference rather than a kill, but it is still a fixed number, and
    // shipping one by default declares a healthy working set nobody has measured.
    if let Some(mb) = memory_max_mb {
        let rss_bytes = mb
            .checked_mul(1024)
            .and_then(|value| value.checked_mul(1024))
            .context("--memory-max-mb is too large")?;
        soft_limits.push_str(&format!(
            "        <key>ResidentSetSize</key>\n\
        <integer>{rss_bytes}</integer>\n"
        ));
        hard_limits = format!(
            "    <key>HardResourceLimits</key>\n\
    <dict>\n\
        <key>ResidentSetSize</key>\n\
        <integer>{rss_bytes}</integer>\n\
    </dict>\n"
        );
    }
    let resource_limits = format!(
        "    <key>SoftResourceLimits</key>\n\
    <dict>\n\
{soft_limits}    </dict>\n\
{hard_limits}"
    );
    let stdout_path = home.root().join(format!("logs/{log_name}.out.log"));
    let stderr_path = home.root().join(format!("logs/{log_name}.err.log"));
    let args = program_arguments
        .iter()
        .map(|arg| format!("        <string>{}</string>", xml_escape(arg)))
        .collect::<Vec<_>>()
        .join("\n");
    // `Program` is what launchd executes and what macOS privacy controls see;
    // argv[0] stays the installed binary, which the updater and older rollback
    // binaries read back from this file. Naming the app lets local network
    // privacy and System Settings attribute the agent to it.
    let program = program
        .map(|program| {
            format!(
                "    <key>Program</key>\n\
    <string>{}</string>\n\
    <key>AssociatedBundleIdentifiers</key>\n\
    <array>\n\
        <string>{}</string>\n\
    </array>\n",
                xml_escape(&program.display().to_string()),
                xml_escape(crate::macos_app::BUNDLE_ID),
            )
        })
        .unwrap_or_default();
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
    <key>Label</key>\n\
    <string>{}</string>\n\
{program}\
    <key>ProgramArguments</key>\n\
    <array>\n\
{}\n\
    </array>\n\
    <key>RunAtLoad</key>\n\
    <true/>\n\
    <key>KeepAlive</key>\n\
    <dict>\n\
        <key>SuccessfulExit</key>\n\
        <false/>\n\
    </dict>\n\
    <key>WorkingDirectory</key>\n\
    <string>{}</string>\n\
    <key>StandardOutPath</key>\n\
    <string>{}</string>\n\
    <key>StandardErrorPath</key>\n\
    <string>{}</string>\n\
{resource_limits}\
</dict>\n\
</plist>\n",
        xml_escape(label),
        args,
        xml_escape(&home.root().display().to_string()),
        xml_escape(&stdout_path.display().to_string()),
        xml_escape(&stderr_path.display().to_string())
    ))
}

fn systemd_quote_arg(arg: &str) -> String {
    if !arg.is_empty()
        && arg.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'/' | b'.' | b'_' | b':' | b'-' | b'+' | b'=')
        })
    {
        return arg.to_string();
    }

    let mut quoted = String::from("\"");
    for ch in arg.chars() {
        match ch {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '$' => quoted.push_str("$$"),
            '%' => quoted.push_str("%%"),
            _ => quoted.push(ch),
        }
    }
    quoted.push('"');
    quoted
}

fn xml_escape(value: &str) -> String {
    let mut escaped = String::new();
    for ch in value.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn identity_missing_native_tool_preserves_uninstalled_ownership() -> anyhow::Result<()> {
        assert_eq!(
            super::identity_systemd_enablement("/fabric/no-such-systemctl", "fabric", false)
                .await?,
            ServiceEnablement::NotInstalled
        );
        assert_eq!(
            super::identity_systemd_enablement("/fabric/no-such-systemctl", "fabric", true).await?,
            ServiceEnablement::Unknown
        );
        Ok(())
    }

    #[tokio::test]
    async fn identity_native_command_timeout_is_bounded_and_coded() -> anyhow::Result<()> {
        let error = super::identity_service_output(
            "/bin/sh",
            &["-c", "exec sleep 5"],
            std::time::Duration::from_millis(50),
        )
        .await
        .unwrap_err();
        assert_eq!(
            fabric_config::error::code_of(&error),
            fabric_config::error::ErrorCode::Timeout
        );
        Ok(())
    }

    use super::{
        ControlSocketState, InstallVerification, ServiceEnablement, control_socket_state,
        interpret_launchd, interpret_systemd_is_enabled, rollback_service_command_result,
        systemd_unit_is_active,
    };

    #[test]
    fn a_detached_supervisor_does_not_check_the_old_control_socket() {
        let mut waited = false;
        let state = control_socket_state(InstallVerification::DetachedSupervisor, || {
            waited = true;
            true
        });

        assert_eq!(state, ControlSocketState::Pending);
        assert!(!waited, "the update treated the old daemon as the new one");
    }

    #[test]
    fn a_direct_install_still_checks_its_control_socket() {
        let mut waited = false;
        let state = control_socket_state(InstallVerification::Immediate, || {
            waited = true;
            true
        });

        assert_eq!(state, ControlSocketState::Ready);
        assert!(waited, "the direct install skipped its readiness check");
    }

    #[test]
    fn rollback_ignores_only_a_failed_command_for_an_absent_service() {
        rollback_service_command_result("stop it", false, "not found")
            .expect("an absent service made rollback noisy");

        let error = rollback_service_command_result("stop it", true, "permission denied")
            .expect_err("a service that remained active was ignored");
        assert!(error.to_string().contains("permission denied"));
    }

    #[test]
    fn systemd_absence_is_inactive_but_an_unknown_reply_is_not_safe() {
        assert!(!systemd_unit_is_active("inactive\n", "").unwrap());
        assert!(systemd_unit_is_active("active\n", "").unwrap());
        assert!(systemd_unit_is_active("", "bus error").is_err());
    }

    #[test]
    fn systemd_is_enabled_reading_tells_enabled_from_merely_present() {
        // The bug this replaces: a disabled service with its unit file present
        // read as installed and never came back after a reboot.
        assert_eq!(
            interpret_systemd_is_enabled(true, true, "enabled\n"),
            ServiceEnablement::Enabled
        );
        for present_not_enabled in ["disabled", "static", "masked", "linked", ""] {
            assert_eq!(
                interpret_systemd_is_enabled(true, true, present_not_enabled),
                ServiceEnablement::PresentNotEnabled,
                "is-enabled={present_not_enabled:?} must not read as enabled"
            );
        }
        // No unit file at all, whatever the query says.
        assert_eq!(
            interpret_systemd_is_enabled(false, true, "enabled"),
            ServiceEnablement::NotInstalled
        );
        // Could not run the query, but the file is there: not a claim either way.
        assert_eq!(
            interpret_systemd_is_enabled(true, false, ""),
            ServiceEnablement::Unknown
        );
    }

    #[test]
    fn launchd_reading_tells_loaded_from_merely_present() {
        assert_eq!(interpret_launchd(true, true), ServiceEnablement::Enabled);
        assert_eq!(
            interpret_launchd(true, false),
            ServiceEnablement::PresentNotEnabled,
            "a plist on disk that launchd has not loaded will not start on boot"
        );
        assert_eq!(
            interpret_launchd(false, false),
            ServiceEnablement::NotInstalled
        );
    }

    use super::*;

    #[test]
    fn an_absent_native_service_permits_the_standalone_restart() {
        restart_ownership_decision(
            ServiceEnablement::NotInstalled,
            "systemctl --user restart fabric.service",
            "systemctl --user status fabric.service --no-pager",
        )
        .expect("an absent service must leave the unsupervised restart usable");
    }

    #[test]
    fn every_possible_native_owner_refuses_the_standalone_restart() {
        let command = "systemctl --user restart fabric.service";
        let status = "systemctl --user status fabric.service --no-pager";
        for enablement in [
            ServiceEnablement::Enabled,
            ServiceEnablement::PresentNotEnabled,
            ServiceEnablement::Unknown,
        ] {
            let error = restart_ownership_decision(enablement, command, status)
                .expect_err("a possible native owner must stop the standalone helper");
            let message = format!("{error:#}");
            assert!(message.contains("refusing `fabric restart`"), "{message}");
            assert!(message.contains(command), "{message}");
            assert!(
                message.contains("service manager keeps ownership"),
                "{message}"
            );
            assert_eq!(
                message.contains(status),
                enablement == ServiceEnablement::Unknown,
                "only an unreadable ownership check needs the diagnostic command: {message}"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_macos_refusal_names_the_exact_launchd_restart() {
        let command = native_service_restart_command().unwrap();
        assert_eq!(
            command,
            format!(
                "launchctl kickstart -k gui/{}/com.compoundingtech.fabric",
                unsafe { libc::geteuid() }
            )
        );
        assert_eq!(
            native_service_status_command().unwrap(),
            format!(
                "launchctl print gui/{}/com.compoundingtech.fabric",
                unsafe { libc::geteuid() }
            )
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_linux_refusal_names_the_exact_systemd_restart() {
        assert_eq!(
            native_service_restart_command().unwrap(),
            "systemctl --user restart fabric.service"
        );
        assert_eq!(
            native_service_status_command().unwrap(),
            "systemctl --user status fabric.service --no-pager"
        );
    }

    /// The unit must name the binary it was GIVEN, not the one rendering it.
    ///
    /// `fabric update` installs new bytes at the path the service manager
    /// already runs, then re-renders. If rendering used `current_exe` the unit
    /// would point at whichever binary ran the update — a `target/debug` build
    /// while testing, and in general nobody's idea of the installed fabric. That
    /// is the "install at the wrong path" trap entered from the other side.
    #[test]
    fn the_unit_names_the_binary_it_was_given_not_the_one_rendering_it() -> Result<()> {
        let home = FabricHome::new(Path::new("/home/alex/.local/share/fabric"));
        let spec = ServiceSpec::new("/usr/local/bin/fabric", home.root(), true, true, None)?;

        let unit = render_systemd_user_unit(&spec);
        assert!(
            unit.contains("ExecStart=/usr/local/bin/fabric"),
            "the unit does not run the binary it was given:\n{unit}"
        );
        let plist = render_launch_agent_plist(&home, &spec)?;
        assert!(
            plist.contains("<string>/usr/local/bin/fabric</string>"),
            "the plist does not run the binary it was given:\n{plist}"
        );

        // And specifically not this test binary, which is what `current_exe`
        // would have produced.
        let running = std::env::current_exe()?.display().to_string();
        assert!(
            !unit.contains(&running) && !plist.contains(&running),
            "the rendered unit picked up the running binary instead of the given one"
        );
        Ok(())
    }

    /// A restart issued from inside the service's own cgroup kills the process
    /// issuing it.
    ///
    /// `fabric exec` runs its session inside `fabric.service`, so
    /// `fabric exec vps -- fabric service install` restarts the very cgroup the
    /// caller lives in and dies partway through. That is reachable today with a
    /// command any of us might run.
    ///
    /// The restart therefore has to be handed to systemd to run on its own,
    /// outside the caller's cgroup. This pins the shape rather than the effect,
    /// because the failure mode is that the CALLER dies — a test that waited for
    /// the effect would be the thing that got killed.
    #[test]
    fn the_linux_service_restart_is_detached_from_the_caller() {
        let (program, args) = systemd_restart_argv(true);
        assert_eq!(
            program, "systemd-run",
            "the restart is issued in place, so it kills its own caller"
        );
        assert!(
            args.iter().any(|arg| arg == "--user"),
            "a user service restart must stay in the user manager: {args:?}"
        );
        assert!(
            args.iter().any(|arg| arg.starts_with("--on-active=")),
            "the restart must be scheduled, so the caller can return first: {args:?}"
        );
        assert!(
            args.iter()
                .any(|arg| arg == "--timer-property=AccuracySec=1s"),
            "the restart must be as punctual as the verifier that checks it, or              systemd may batch it late and the verifier rolls a good update              back: {args:?}"
        );
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        assert!(
            args.windows(4)
                .any(|w| w == ["systemctl", "--user", "restart", SERVICE_NAME]),
            "whatever wrapping it gains, it must still restart {SERVICE_NAME}: {args:?}"
        );
        assert!(
            args.contains(&SYNC_SERVICE_NAME),
            "the same detached action must restart the companion: {args:?}"
        );

        let (_, single_args) = systemd_restart_argv(false);
        assert!(
            !single_args.iter().any(|arg| arg == SYNC_SERVICE_NAME),
            "a fabric-only release must not restart the absent companion: {single_args:?}"
        );
    }

    #[test]
    fn a_service_that_runs_the_app_still_names_the_installed_binaries() -> Result<()> {
        let home = FabricHome::new("/Users/alex/.local/share/fabric");
        let app = PathBuf::from("/Users/alex/Applications/Fabric.app/Contents/MacOS");
        let spec = ServiceSpec::new(
            "/Users/alex/.local/bin/fabric",
            home.root(),
            false,
            false,
            None,
        )?
        .running_app(Some(app));
        let plists = [
            (
                render_launch_agent_plist(&home, &spec)?,
                "/Users/alex/Applications/Fabric.app/Contents/MacOS/fabric",
                "/Users/alex/.local/bin/fabric",
            ),
            (
                render_launch_sync_agent_plist(&home, &spec)?,
                "/Users/alex/Applications/Fabric.app/Contents/MacOS/fabric-sync",
                "/Users/alex/.local/bin/fabric-sync",
            ),
        ];
        for (plist, program, argv0) in plists {
            // The app's copy is what launchd executes and what macOS privacy
            // controls see.
            assert!(
                plist.contains(&format!("<key>Program</key>\n<string>{program}</string>")),
                "{plist}"
            );
            assert!(plist.contains(
                "<key>AssociatedBundleIdentifiers</key>\n<array>\n<string>com.compoundingtech.fabric</string>"
            ));
            // argv[0] is what the updater, and any older rollback binary,
            // reads back as the binary it manages.
            assert!(
                plist.contains(&format!(
                    "<key>ProgramArguments</key>\n<array>\n        <string>{argv0}</string>"
                )),
                "{plist}"
            );
            #[cfg(target_os = "macos")]
            {
                let dir = tempfile::tempdir()?;
                let path = dir.path().join("agent.plist");
                std::fs::write(&path, &plist)?;
                let read = |key: &str| -> Result<String> {
                    let output = std::process::Command::new("plutil")
                        .args(["-extract", key, "raw", "-o", "-"])
                        .arg(&path)
                        .output()?;
                    assert!(output.status.success(), "plutil cannot read {key}");
                    Ok(String::from_utf8(output.stdout)?.trim().to_string())
                };
                assert_eq!(read("ProgramArguments.0")?, argv0);
                assert_eq!(read("Program")?, program);
            }
        }

        let plain = ServiceSpec::new(
            "/Users/alex/.local/bin/fabric",
            home.root(),
            false,
            false,
            None,
        )?;
        let plist = render_launch_agent_plist(&home, &plain)?;
        assert!(!plist.contains("<key>Program</key>"));
        assert!(!plist.contains("AssociatedBundleIdentifiers"));
        Ok(())
    }

    #[test]
    fn companion_units_run_only_the_compatibility_standby() -> Result<()> {
        let home = FabricHome::new("/Users/alex/.local/share/fabric");
        let spec = ServiceSpec::new(
            "/Users/alex/.local/bin/fabric",
            home.root(),
            true,
            true,
            Some(512),
        )?;

        let unit = render_systemd_sync_user_unit(&spec)?;
        assert!(unit.contains("After=fabric.service"));
        assert!(unit.contains("ExecStart=/Users/alex/.local/bin/fabric-sync --home /Users/alex/.local/share/fabric --standby"));
        assert!(unit.contains("Restart=on-failure"));
        assert!(!unit.contains(" daemon"));

        let plist = render_launch_sync_agent_plist(&home, &spec)?;
        assert!(plist.contains("<string>com.compoundingtech.fabric-sync</string>"));
        assert!(plist.contains("<string>/Users/alex/.local/bin/fabric-sync</string>"));
        assert!(plist.contains("<string>--standby</string>"));
        assert!(plist.contains("sync-service.out.log"));
        assert!(plist.contains("sync-service.err.log"));
        assert!(!plist.contains("<string>daemon</string>"));
        assert!(
            !plist.contains("ResidentSetSize"),
            "the daemon memory setting must not become an unmeasured companion limit"
        );
        Ok(())
    }

    #[test]
    fn service_install_requires_the_sibling_companion() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let fabric = dir.path().join("fabric");
        std::fs::write(&fabric, b"daemon")?;
        let spec = ServiceSpec::new(&fabric, dir.path(), false, false, None)?;

        let error = require_sync_companion(&spec)
            .expect_err("a service without the companion was accepted");
        assert!(format!("{error:#}").contains("fabric-sync"));

        let companion = dir.path().join("fabric-sync");
        std::fs::write(&companion, b"companion")?;
        assert_eq!(require_sync_companion(&spec)?, companion);
        Ok(())
    }

    #[test]
    fn uninstall_stops_the_companion_before_the_daemon() {
        assert_eq!(systemd_uninstall_order(), [SYNC_SERVICE_NAME, SERVICE_NAME]);
    }

    /// A ceiling an operator set once must survive a re-install that does not
    /// mention it.
    ///
    /// `memory_max_mb` lived only in the rendered plist or unit. `render_*`
    /// emits it only when it is `Some`. Thus, a re-install without
    /// `--memory-max-mb` removed a ceiling somebody set earlier, silently.
    ///
    /// `fabric update` re-renders the unit on every run, so this would have
    /// fired constantly rather than rarely.
    #[test]
    fn a_memory_ceiling_survives_a_reinstall_that_does_not_mention_it() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let home = FabricHome::new(dir.path());
        home.prepare()?;

        // An operator sets a ceiling once.
        assert_eq!(
            resolve_memory_max_mb(&home, Some(Some(512)))?,
            Some(512),
            "the ceiling the operator asked for was not the one applied"
        );

        // A later install says nothing about memory. It must not remove it.
        assert_eq!(
            resolve_memory_max_mb(&home, None)?,
            Some(512),
            "a re-install that never mentioned the ceiling removed it"
        );
        Ok(())
    }

    #[test]
    fn bootout_no_such_process_is_ignorable_but_real_errors_surface() {
        // Fresh install / already-stopped service — nothing to unload — suppress.
        assert!(bootout_failure_is_ignorable(
            Some(3),
            "Boot-out failed: 3: No such process\n"
        ));
        assert!(bootout_failure_is_ignorable(
            None,
            "Could not find service \"com.compoundingtech.fabric\" in domain\n"
        ));
        // A real failure (e.g. the bootstrap-race I/O error) must still surface.
        assert!(!bootout_failure_is_ignorable(
            Some(5),
            "Boot-out failed: 5: Input/output error\n"
        ));
        assert!(!bootout_failure_is_ignorable(
            Some(1),
            "some other launchctl error\n"
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn launchd_kickstart_does_not_kill_the_bootstrapped_process() {
        // `kickstart -k` would terminate the PID bootstrap just created and race
        // readiness; the plain form only covers a previously disabled service.
        let mut kickstart_args = Vec::new();
        let _ = launchd_register(
            "/tmp/x.plist",
            "gui/501",
            "gui/501/com.compoundingtech.fabric",
            &mut |step, args| {
                if step == LaunchctlStep::Kickstart {
                    kickstart_args = args.iter().map(|a| a.to_string()).collect();
                }
                Ok(())
            },
        );
        assert_eq!(
            kickstart_args,
            ["kickstart", "gui/501/com.compoundingtech.fabric"]
        );
        assert!(!kickstart_args.iter().any(|a| a == "-k"));
    }

    #[test]
    fn control_socket_wait_returns_false_when_nothing_is_listening() {
        // A service manager returns once it has STARTED the daemon, not once the
        // daemon can answer, so install waits for a real accept. The socket file
        // appears before anything listens on it, which is why the check connects
        // rather than checking existence.
        let temp = tempfile::tempdir().expect("tempdir");
        let home = FabricHome::new(temp.path());
        std::fs::create_dir_all(temp.path().join("run")).expect("run dir");
        std::fs::write(home.control_socket_path(), b"not a socket").expect("decoy");
        assert!(home.control_socket_path().exists());

        let started = Instant::now();
        assert!(
            !wait_for_control_socket(&home, Duration::from_millis(250)),
            "a path that exists but does not accept must not count as ready"
        );
        assert!(
            started.elapsed() >= Duration::from_millis(250),
            "must wait the full deadline"
        );
    }

    #[test]
    fn control_socket_wait_returns_true_once_something_accepts() {
        let temp = tempfile::tempdir().expect("tempdir");
        let home = FabricHome::new(temp.path());
        std::fs::create_dir_all(temp.path().join("run")).expect("run dir");
        let _listener = std::os::unix::net::UnixListener::bind(home.control_socket_path())
            .expect("bind control socket");
        assert!(wait_for_control_socket(&home, Duration::from_secs(2)));
    }

    #[test]
    fn install_enables_the_label_before_bootstrapping_it() {
        // The roaming-laptop incident: `fabric service uninstall` runs `launchctl disable`,
        // that override persists, and a disabled label cannot be bootstrapped.
        // Enabling only after bootstrap made an uninstall poison every later
        // install with an opaque I/O error. This fake refuses to bootstrap while
        // the label is disabled, exactly as launchd does, so the test fails if the
        // order regresses.
        let mut disabled = true;
        let mut steps = Vec::new();
        let result = launchd_register(
            "/tmp/com.compoundingtech.fabric.plist",
            "gui/502",
            "gui/502/com.compoundingtech.fabric",
            &mut |step, args| {
                steps.push(step.clone());
                match step {
                    LaunchctlStep::Enable => {
                        assert_eq!(args[0], "enable");
                        disabled = false;
                        Ok(())
                    }
                    LaunchctlStep::Bootstrap if disabled => {
                        bail!("Bootstrap failed: 5: Input/output error")
                    }
                    _ => Ok(()),
                }
            },
        );

        assert!(result.is_ok(), "install must succeed from a disabled label");
        let enable = steps
            .iter()
            .position(|step| *step == LaunchctlStep::Enable)
            .expect("enable ran");
        let bootstrap = steps
            .iter()
            .position(|step| *step == LaunchctlStep::Bootstrap)
            .expect("bootstrap ran");
        assert!(
            enable < bootstrap,
            "enable must precede bootstrap, got {steps:?}"
        );
        assert_eq!(steps.first(), Some(&LaunchctlStep::Bootout));
        assert_eq!(steps.last(), Some(&LaunchctlStep::Kickstart));
    }

    #[test]
    fn a_failed_install_leaves_no_plist_behind() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("com.compoundingtech.fabric.plist");

        // Nothing there before: a failure must leave nothing there after.
        std::fs::write(&path, b"written by a failing install").expect("write");
        restore_plist(&path, None);
        assert!(
            !path.exists(),
            "a failed fresh install must remove its plist"
        );

        // Something there before: a failure must put the original bytes back.
        let original = b"<plist>previous</plist>";
        std::fs::write(&path, original).expect("write");
        std::fs::write(&path, b"half-written replacement").expect("overwrite");
        restore_plist(&path, Some(original));
        assert_eq!(
            std::fs::read(&path).expect("read"),
            original,
            "a failed re-install must restore the previous plist"
        );
    }

    #[test]
    fn service_declares_no_memory_ceiling_unless_the_operator_sets_one() -> Result<()> {
        // Product rule: no fixed product memory policy while a healthy working
        // set is unmeasured. An install with no --memory-max-mb must emit neither
        // a systemd MemoryMax nor launchd resident-set limits.
        let home = FabricHome::new(std::path::Path::new("/home/alex/.local/share/fabric"));
        let spec = ServiceSpec::new("/usr/local/bin/fabric", home.root(), true, true, None)?;

        let unit = render_systemd_user_unit(&spec);
        assert!(!unit.contains("MemoryMax"));
        assert!(unit.contains("Restart=on-failure"));
        // Same reasoning as the launchd plist: the descriptor ceiling is not
        // opt-in, because the inherited default is a number nobody chose.
        assert!(unit.contains("LimitNOFILE=8192"));

        let plist = render_launch_agent_plist(&home, &spec)?;
        // The resident-set ceiling stays opt-in, so none of it appears here.
        assert!(!plist.contains("ResidentSetSize"));
        assert!(!plist.contains("HardResourceLimits"));
        // The DESCRIPTOR ceiling is not opt-in. Without it the daemon inherits
        // launchd's own small default, and it has already died of that:
        // `Error: Too many open files (os error 24)`.
        assert!(plist.contains("<key>SoftResourceLimits</key>"));
        assert!(plist.contains("<key>NumberOfFiles</key>"));
        assert!(plist.contains("<integer>8192</integer>"));
        assert!(plist.contains("<key>KeepAlive</key>"));
        Ok(())
    }

    #[test]
    fn systemd_unit_runs_foreground_daemon_with_restart_and_memory_limit() -> Result<()> {
        let spec = ServiceSpec::new(
            "/usr/local/bin/fabric",
            "/home/alex/.local/share/fabric",
            true,
            true,
            Some(512),
        )?;

        let unit = render_systemd_user_unit(&spec);

        assert!(unit.contains(
            "ExecStart=/usr/local/bin/fabric --home /home/alex/.local/share/fabric daemon"
        ));
        assert!(!unit.contains("--allow-shell"));
        assert!(!unit.contains("--allow-exec"));
        assert!(unit.contains("Restart=on-failure"));
        assert!(unit.contains("RestartSec=5s"));
        assert!(unit.contains("MemoryMax=512M"));
        assert!(unit.contains("WantedBy=default.target"));
        Ok(())
    }

    #[test]
    fn systemd_restart_stops_only_the_daemon_process() -> Result<()> {
        let spec = ServiceSpec::new(
            "/usr/local/bin/fabric",
            "/home/alex/.local/share/fabric",
            true,
            true,
            None,
        )?;

        let unit = render_systemd_user_unit(&spec);

        assert!(
            unit.contains("\nKillMode=process\n"),
            "systemd would kill every process in the service cgroup:\n{unit}"
        );
        Ok(())
    }

    #[test]
    fn systemd_unit_quotes_paths_and_escapes_specifiers() -> Result<()> {
        let spec = ServiceSpec::new(
            "/Applications/Fabric Tools/fabric",
            "/Users/alex/Fabric 100%",
            false,
            false,
            Some(256),
        )?;

        let unit = render_systemd_user_unit(&spec);

        assert!(unit.contains("ExecStart=\"/Applications/Fabric Tools/fabric\" --home \"/Users/alex/Fabric 100%%\" daemon"));
        assert!(unit.contains("WorkingDirectory=\"/Users/alex/Fabric 100%%\""));
        Ok(())
    }

    #[test]
    fn default_launch_agent_uses_one_gib_resident_set_headroom() -> Result<()> {
        let home = FabricHome::new("/Users/alex/.local/share/fabric");
        let spec = ServiceSpec::new(
            "/Users/alex/.local/bin/fabric",
            home.root(),
            false,
            false,
            Some(1024),
        )?;

        let plist = render_launch_agent_plist(&home, &spec)?;

        assert!(plist.contains("<integer>1073741824</integer>"));
        Ok(())
    }

    #[test]
    fn launch_agent_runs_foreground_daemon_with_keepalive_and_memory_limit() -> Result<()> {
        let home = FabricHome::new("/Users/alex/.local/share/fabric");
        let spec = ServiceSpec::new(
            "/Users/alex/.local/bin/fabric",
            home.root(),
            true,
            true,
            Some(512),
        )?;

        let plist = render_launch_agent_plist(&home, &spec)?;

        assert!(plist.contains("<string>com.compoundingtech.fabric</string>"));
        assert!(plist.contains("<string>/Users/alex/.local/bin/fabric</string>"));
        assert!(plist.contains("<string>--home</string>"));
        assert!(plist.contains("<string>/Users/alex/.local/share/fabric</string>"));
        assert!(plist.contains("<string>daemon</string>"));
        assert!(!plist.contains("<string>--allow-shell</string>"));
        assert!(!plist.contains("<string>--allow-exec</string>"));
        assert!(plist.contains("<key>SuccessfulExit</key>"));
        assert!(plist.contains("<false/>"));
        assert!(plist.contains("<key>ResidentSetSize</key>"));
        assert!(plist.contains("<integer>536870912</integer>"));
        Ok(())
    }

    #[test]
    fn launch_agent_xml_escapes_paths() -> Result<()> {
        let home = FabricHome::new("/Users/alex/Fabric & Test");
        let spec = ServiceSpec::new("/tmp/fabric<dev>", home.root(), false, false, Some(128))?;

        let plist = render_launch_agent_plist(&home, &spec)?;

        assert!(plist.contains("<string>/tmp/fabric&lt;dev&gt;</string>"));
        assert!(plist.contains("<string>/Users/alex/Fabric &amp; Test</string>"));
        assert!(!plist.contains("<string>--allow-shell</string>"));
        Ok(())
    }
}

#[cfg(test)]
mod plist_validity {
    use super::*;

    /// A malformed plist does not fail a string assertion, it fails at install
    /// time on somebody's machine. Render both branches and hand them to the
    /// system parser.
    #[test]
    fn rendered_plists_are_valid_property_lists() -> Result<()> {
        let home = FabricHome::new(std::path::Path::new("/home/alex/.local/share/fabric"));
        let app = Some(PathBuf::from(
            "/Users/alex/Applications/Fabric.app/Contents/MacOS",
        ));
        for (memory, app) in [(None, None), (Some(512u64), None), (None, app)] {
            let spec = ServiceSpec::new("/usr/local/bin/fabric", home.root(), true, true, memory)?
                .running_app(app.clone());
            let info = crate::macos_app::render_info_plist(
                "0.2.24+abc1234",
                std::path::Path::new("/usr/local/bin/fabric"),
                "deadbeef & <more>",
                "0123456789ABCDEF0123456789ABCDEF01234567",
            );
            for (name, plist) in [
                ("fabric", render_launch_agent_plist(&home, &spec)?),
                ("fabric-sync", render_launch_sync_agent_plist(&home, &spec)?),
                ("app-info", info),
            ] {
                let path = std::env::temp_dir().join(format!(
                    "{name}-plist-{:?}-{}-{}.plist",
                    memory,
                    app.is_some(),
                    std::process::id()
                ));
                std::fs::write(&path, &plist)?;
                let out = std::process::Command::new("plutil")
                    .arg("-lint")
                    .arg(&path)
                    .output();
                let _ = std::fs::remove_file(&path);
                match out {
                    Ok(out) => assert!(
                        out.status.success(),
                        "plutil rejected {name} for memory_max_mb={memory:?}: {}\n{plist}",
                        String::from_utf8_lossy(&out.stderr)
                    ),
                    // Not a Mac, so there is nothing to lint with. Say so rather
                    // than passing silently as if it had been checked.
                    Err(_) => eprintln!("plutil unavailable, {name} plist not linted here"),
                }
            }
        }
        Ok(())
    }
}
