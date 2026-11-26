//! The `fabric shell` protocol, and its server side: a login shell on this
//! machine's PTY, for one stream.

use std::{
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc as std_mpsc,
    },
    time::Duration,
};

use anyhow::{Context, Result, bail};
use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    process::Command,
    sync::mpsc,
};
use tokio_util::sync::CancellationToken;

/// The part a peer must be granted to open a shell.
pub const OPEN: &str = "open";

const MAX_FRAME_LEN: usize = 1024 * 1024;
const CLIENT_STDIN: u8 = 1;
const CLIENT_RESIZE: u8 = 2;
const CLIENT_EOF: u8 = 3;
const SERVER_OUTPUT: u8 = 17;
const SERVER_EXIT: u8 = 18;
const SERVER_ERROR: u8 = 19;
pub const EXIT_SHELL_DISABLED: i32 = fabric_plugin::REFUSED_EXIT_CODE;

#[derive(Debug)]
pub enum ClientFrame {
    Stdin(Vec<u8>),
    Resize { rows: u16, cols: u16 },
    Eof,
}

#[derive(Debug)]
pub enum ServerFrame {
    Output(Vec<u8>),
    Exit(i32),
    Error(String),
}

pub async fn serve_shell_disabled<W>(send: &mut W) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    serve_shell_failure(
        send,
        "refused service \"shell\": grant plugin:shell/open to this peer in peers.toml",
        EXIT_SHELL_DISABLED,
    )
    .await
}

/// Send a complete failure response when a shell session cannot start.
pub async fn serve_shell_failure<W>(send: &mut W, message: &str, exit_code: i32) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_server_frame(send, ServerFrame::Error(message.to_string())).await?;
    write_server_frame(send, ServerFrame::Exit(exit_code)).await
}

/// How long a hung-up shell gets to exit on its own before it is killed.
const SHELL_HANGUP_GRACE: Duration = Duration::from_secs(1);
/// The grace when the stream itself is gone: the daemon died or dropped the
/// session, and whatever cleans up after it (a replacement daemon's crash
/// cleanup) may end this process at any moment, so the shell gets SIGKILL
/// right after SIGHUP. Nobody is left to read what it would say.
const SHELL_ORPHAN_GRACE: Duration = Duration::ZERO;

/// Hangs the shell up however its session ends.
///
/// The cleanup at the end of a session runs only when the session future runs
/// to completion. A daemon that shuts down drops the future instead, and a
/// shell left running keeps the session's blocking PTY reader and child wait
/// alive. A tokio runtime does not finish dropping until every blocking task
/// has returned, so the daemon could not exit. A hang-up is what a shell
/// expects when its terminal goes away: SIGHUP, then SIGKILL if it is still
/// there after a grace period.
///
/// Once the wait or its managed handle is released, final cleanup belongs
/// to the managed child and this delayed task stops using the raw pid.
struct HangUpOnDrop {
    pid: Option<libc::pid_t>,
    reaped: Arc<AtomicBool>,
    grace: Duration,
}

impl Drop for HangUpOnDrop {
    fn drop(&mut self) {
        let Some(pid) = self.pid.take() else {
            return;
        };
        if self.reaped.load(Ordering::SeqCst) {
            return;
        }
        unsafe { libc::kill(-pid, libc::SIGHUP) };
        if self.grace.is_zero() {
            unsafe { libc::kill(-pid, libc::SIGKILL) };
            return;
        }
        let reaped = self.reaped.clone();
        let grace = self.grace;
        std::thread::spawn(move || {
            std::thread::sleep(grace);
            if !reaped.load(Ordering::SeqCst) {
                unsafe { libc::kill(-pid, libc::SIGKILL) };
            }
        });
    }
}

// Dropping an unpolled/cancelled wait still hands final cleanup to the
// managed child. The delayed hangup task must then stop using its raw pid.
struct ShellChild {
    child: fabric_plugin::child_spawn::Child,
    reaped: Arc<AtomicBool>,
}
impl ShellChild {
    async fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        self.child.wait().await
    }
}
impl Drop for ShellChild {
    fn drop(&mut self) {
        self.reaped.store(true, Ordering::SeqCst);
    }
}

/// Serve one shell on `recv`/`send` until it exits. The session ends early,
/// hanging the shell up, when `recv` ends (the daemon is gone or ended the
/// session) or when `stop` is cancelled (the daemon asked with SIGTERM).
pub async fn serve_shell_session<R, W>(
    recv: &mut R,
    send: &mut W,
    peer: &str,
    stop: CancellationToken,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let pty_system = native_pty_system();
    let pair = pty_system.openpty(PtySize::default())?;
    let setup: Result<Command> = (|| {
        let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string());
        let environment = CommandBuilder::new(&shell);
        let mut command = Command::new(shell);
        command.env("SHELL", environment.get_shell());
        let home = std::env::var_os("HOME")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                use std::os::unix::ffi::OsStrExt;
                let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
                let mut result = std::ptr::null_mut();
                let mut buffer = vec![0u8; 16384];
                let status = unsafe {
                    libc::getpwuid_r(
                        libc::getuid(),
                        &mut entry,
                        buffer.as_mut_ptr().cast(),
                        buffer.len(),
                        &mut result,
                    )
                };
                if status == 0 && !result.is_null() {
                    let path = unsafe { std::ffi::CStr::from_ptr(entry.pw_dir) };
                    std::path::PathBuf::from(std::ffi::OsStr::from_bytes(path.to_bytes()))
                } else {
                    std::path::PathBuf::from("/")
                }
            });
        command.current_dir(home);
        command.env("FABRIC_SHELL", "1");
        command.env("FABRIC_PEER", peer);
        // Keep portable-pty's terminal allocation, resizing and I/O. Spawn the
        // shell through the common pre-exec ownership gate, which its opaque
        // spawn_command entry point cannot install.
        let tty = pair
            .master
            .tty_name()
            .context("PTY has no slave terminal path")?;
        let slave = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open(tty)?;
        command
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave));
        unsafe {
            command.pre_exec(|| {
                for signal in [
                    libc::SIGCHLD,
                    libc::SIGHUP,
                    libc::SIGINT,
                    libc::SIGQUIT,
                    libc::SIGTERM,
                    libc::SIGALRM,
                ] {
                    libc::signal(signal, libc::SIG_DFL);
                }
                let empty: libc::sigset_t = std::mem::zeroed();
                libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
                if libc::setsid() == -1 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok(command)
    })();
    let command = setup?;
    let child = fabric_plugin::child_spawn::spawn("shell PTY", command).await?;
    let mut reader = pair.master.try_clone_reader()?;
    let mut writer = pair.master.take_writer()?;
    let master = pair.master;
    drop(pair.slave);
    let reaped = Arc::new(AtomicBool::new(false));
    let pid = child.id().map(|pid| pid as libc::pid_t);
    let mut child = ShellChild {
        child,
        reaped: reaped.clone(),
    };
    let mut hang_up = HangUpOnDrop {
        pid,
        reaped,
        grace: SHELL_HANGUP_GRACE,
    };
    let mut orphaned = false;

    let (output_tx, mut output_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let reader_task = tokio::task::spawn_blocking(move || {
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if output_tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let (input_tx, input_rx) = std_mpsc::channel::<Option<Vec<u8>>>();
    let writer_task = tokio::task::spawn_blocking(move || {
        for chunk in input_rx {
            let Some(chunk) = chunk else {
                break;
            };
            if writer.write_all(&chunk).is_err() {
                break;
            }
            let _ = writer.flush();
        }
    });

    let mut wait_task = tokio::spawn(async move { child.wait().await });
    let mut stdin_done = false;
    let mut output_done = false;
    let mut exit_code = None;

    let result: Result<()> = async {
        // MasterPty is Send, not Sync: this loop owns it across its awaits.
        let master = master;
        let incoming = next_client_frame(recv);
        tokio::pin!(incoming);
        while !output_done || exit_code.is_none() {
            tokio::select! {
                frame = &mut incoming, if !stdin_done => {
                    let (frame, recv) = frame;
                    incoming.set(next_client_frame(recv));
                    match frame? {
                        Some(ClientFrame::Stdin(bytes)) => {
                            let _ = input_tx.send(Some(bytes));
                        }
                        Some(ClientFrame::Resize { rows, cols }) => {
                            master.resize(PtySize {
                                rows,
                                cols,
                                pixel_width: 0,
                                pixel_height: 0,
                            })?;
                        }
                        Some(ClientFrame::Eof) => {
                            let _ = input_tx.send(None);
                            stdin_done = true;
                        }
                        // The stream itself ended, not just the person's
                        // input: nobody is left to read the shell.
                        None => {
                            orphaned = true;
                            return Ok(());
                        }
                    }
                }
                output = output_rx.recv(), if !output_done => {
                    match output {
                        Some(bytes) => write_server_frame(send, ServerFrame::Output(bytes)).await?,
                        None => output_done = true,
                    }
                }
                status = &mut wait_task, if exit_code.is_none() => {
                    let status = status.context("shell wait task failed")??;
                    exit_code = Some(status.code().unwrap_or(1));
                    let _ = input_tx.send(None);
                }
                _ = stop.cancelled() => return Ok(()),
            }
        }
        Ok(())
    }
    .await;

    // A framing or output error owns the same cleanup as cancellation. Leaving
    // early via `?` otherwise detaches the blocking PTY reader and child wait.
    if exit_code.is_none() {
        if orphaned {
            hang_up.grace = SHELL_ORPHAN_GRACE;
        }
        drop(hang_up);
        let _ = input_tx.send(None);
        let _ = wait_task.await;
    }
    drop(input_tx);
    let _ = reader_task.await;
    let _ = writer_task.await;
    result?;
    match exit_code {
        Some(code) => write_server_frame(send, ServerFrame::Exit(code)).await,
        None => Ok(()),
    }
}

// A partial frame must remain alive when output wins the select. Returning
// the reader lets the completed future be replaced without aliasing its borrow.
async fn next_client_frame<R>(read: &mut R) -> (Result<Option<ClientFrame>>, &mut R)
where
    R: AsyncRead + Unpin,
{
    let frame = read_client_frame(read).await;
    (frame, read)
}

pub(crate) async fn next_server_frame<R>(read: &mut R) -> (Result<Option<ServerFrame>>, &mut R)
where
    R: AsyncRead + Unpin,
{
    let frame = read_server_frame(read).await;
    (frame, read)
}

pub async fn read_client_frame<R>(read: &mut R) -> Result<Option<ClientFrame>>
where
    R: AsyncRead + Unpin,
{
    let Some((kind, payload)) = read_frame(read).await? else {
        return Ok(None);
    };
    match kind {
        CLIENT_STDIN => Ok(Some(ClientFrame::Stdin(payload))),
        CLIENT_RESIZE => {
            if payload.len() != 4 {
                bail!("invalid resize frame length {}", payload.len());
            }
            Ok(Some(ClientFrame::Resize {
                rows: u16::from_be_bytes([payload[0], payload[1]]),
                cols: u16::from_be_bytes([payload[2], payload[3]]),
            }))
        }
        CLIENT_EOF => Ok(Some(ClientFrame::Eof)),
        _ => bail!("unknown shell client frame {kind}"),
    }
}

pub async fn write_client_stdin<W>(write: &mut W, bytes: &[u8]) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_frame(write, CLIENT_STDIN, bytes).await
}

pub async fn write_client_resize<W>(write: &mut W, rows: u16, cols: u16) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut payload = Vec::with_capacity(4);
    payload.extend_from_slice(&rows.to_be_bytes());
    payload.extend_from_slice(&cols.to_be_bytes());
    write_frame(write, CLIENT_RESIZE, &payload).await
}

pub async fn write_client_eof<W>(write: &mut W) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_frame(write, CLIENT_EOF, &[]).await
}

pub async fn read_server_frame<R>(read: &mut R) -> Result<Option<ServerFrame>>
where
    R: AsyncRead + Unpin,
{
    let Some((kind, payload)) = read_frame(read).await? else {
        return Ok(None);
    };
    match kind {
        SERVER_OUTPUT => Ok(Some(ServerFrame::Output(payload))),
        SERVER_EXIT => {
            if payload.len() != 4 {
                bail!("invalid exit frame length {}", payload.len());
            }
            Ok(Some(ServerFrame::Exit(i32::from_be_bytes([
                payload[0], payload[1], payload[2], payload[3],
            ]))))
        }
        SERVER_ERROR => Ok(Some(ServerFrame::Error(String::from_utf8(payload)?))),
        _ => bail!("unknown shell server frame {kind}"),
    }
}

async fn write_server_frame<W>(write: &mut W, frame: ServerFrame) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    match frame {
        ServerFrame::Output(bytes) => write_frame(write, SERVER_OUTPUT, &bytes).await,
        ServerFrame::Exit(code) => write_frame(write, SERVER_EXIT, &code.to_be_bytes()).await,
        ServerFrame::Error(message) => write_frame(write, SERVER_ERROR, message.as_bytes()).await,
    }
}

async fn read_frame<R>(read: &mut R) -> Result<Option<(u8, Vec<u8>)>>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 5];
    if let Err(error) = read.read_exact(&mut header).await {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            return Ok(None);
        }
        return Err(error.into());
    }

    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > MAX_FRAME_LEN {
        bail!("shell frame too large: {len} bytes");
    }

    let mut payload = vec![0; len];
    read.read_exact(&mut payload).await?;
    Ok(Some((header[0], payload)))
}

async fn write_frame<W>(write: &mut W, kind: u8, payload: &[u8]) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    write.write_all(&encode_frame(kind, payload)?).await?;
    // The stream may be this process's stdout, which tokio writes from a
    // background thread: flush so a frame leaves when it is written, not when
    // the next one arrives.
    write.flush().await?;
    Ok(())
}

fn encode_frame(kind: u8, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_FRAME_LEN {
        bail!("shell frame too large: {} bytes", payload.len());
    }

    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(kind);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::{ServerFrame, read_server_frame};
    use std::time::Duration;

    struct KillOnDrop(libc::pid_t);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            // The old implementation deliberately fails the assertion;
            // reap its leaked child rather than hanging the test runtime.
            unsafe { libc::kill(self.0, libc::SIGKILL) };
        }
    }

    /// A session dropped before its cleanup runs, as every session is when the
    /// daemon's runtime shuts down, still hangs its shell up. A shell left
    /// running keeps the blocking PTY reader and child wait alive, and a tokio
    /// runtime does not finish dropping until those return.
    ///
    /// The shell here has become a program that reads nothing, as an editor or
    /// a build would be: the end-of-file a dropped PTY writer sends ends a
    /// shell idle at its prompt, but not this.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_dropped_shell_session_hangs_up_its_pty_child() -> anyhow::Result<()> {
        let (server, client) = tokio::io::duplex(8192);
        let (mut recv, mut send) = tokio::io::split(server);
        let task = tokio::spawn(async move {
            super::serve_shell_session(
                &mut recv,
                &mut send,
                "peer",
                tokio_util::sync::CancellationToken::new(),
            )
            .await
        });
        let (mut read, mut write) = tokio::io::split(client);
        super::write_client_stdin(
            &mut write,
            b"printf 'SHELLPID-%s-END\\n' $$; exec sleep 60\n",
        )
        .await?;
        let pid = tokio::time::timeout(Duration::from_secs(5), async {
            let mut seen = Vec::new();
            loop {
                if let Some(ServerFrame::Output(bytes)) = read_server_frame(&mut read).await? {
                    seen.extend(bytes);
                    for candidate in String::from_utf8_lossy(&seen).split("SHELLPID-") {
                        if let Some((digits, _)) = candidate.split_once("-END")
                            && let Ok(pid) = digits.parse::<libc::pid_t>()
                        {
                            return Ok::<_, anyhow::Error>(pid);
                        }
                    }
                }
            }
        })
        .await??;
        let cleanup = KillOnDrop(pid);

        // The client end stays open, so only the drop can end the shell.
        task.abort();
        let _ = task.await;
        let started = std::time::Instant::now();
        let mut alive = true;
        while started.elapsed() < Duration::from_secs(10) {
            if unsafe { libc::kill(pid, 0) } != 0 {
                alive = false;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        if alive {
            drop(cleanup);
        } else {
            // The service reaped the PID. Never signal a reused PID.
            std::mem::forget(cleanup);
        }
        assert!(!alive, "a dropped shell session left its PTY child alive");
        drop((read, write));
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_shell_stream_error_terminates_and_reaps_its_pty_child() -> anyhow::Result<()> {
        for output_error in [false, true] {
            let (server, client) = tokio::io::duplex(8192);
            let (mut recv, mut send) = tokio::io::split(server);
            let task = tokio::spawn(async move {
                super::serve_shell_session(
                    &mut recv,
                    &mut send,
                    "peer",
                    tokio_util::sync::CancellationToken::new(),
                )
                .await
            });
            let (mut read, mut write) = tokio::io::split(client);
            let program: &[u8] = if output_error {
                b"stty raw -echo; printf 'SHELLPID-%s-END\\n' $$; while :; do printf .; sleep 0.05; done\n"
            } else {
                b"stty raw -echo; printf 'SHELLPID-%s-END\\n' $$; read ignored; exec sleep 60\n"
            };
            super::write_client_stdin(&mut write, program).await?;
            let pid = tokio::time::timeout(Duration::from_secs(5), async {
                let mut seen = Vec::new();
                loop {
                    if let Some(ServerFrame::Output(bytes)) = read_server_frame(&mut read).await? {
                        seen.extend(bytes);
                        for candidate in String::from_utf8_lossy(&seen).split("SHELLPID-") {
                            if let Some((digits, _)) = candidate.split_once("-END")
                                && let Ok(pid) = digits.parse::<libc::pid_t>()
                            {
                                return Ok::<_, anyhow::Error>(pid);
                            }
                        }
                    }
                }
            })
            .await??;
            let cleanup = KillOnDrop(pid);
            if output_error {
                drop(read);
                drop(write);
            } else {
                super::write_frame(&mut write, 255, &[]).await?;
            }
            let result = tokio::time::timeout(Duration::from_secs(5), task).await??;
            // A closed stream is the session ending; a bad frame is an error.
            // Either way the shell must be gone.
            if !output_error {
                assert!(result.is_err(), "the stream failure was swallowed");
            }
            let alive = unsafe { libc::kill(pid, 0) } == 0;
            if alive {
                drop(cleanup);
            } else {
                // The service reaped the PID. Never signal a reused PID.
                std::mem::forget(cleanup);
            }
            assert!(!alive, "shell stream error left its PTY child alive");
        }
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_partial_shell_frame_survives_interleaved_pty_output() -> anyhow::Result<()> {
        use anyhow::Context as _;
        use std::{
            pin::Pin,
            sync::Arc,
            sync::atomic::{AtomicUsize, Ordering},
            task::{Context, Poll},
        };
        use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};
        use tokio::sync::Notify;

        struct CountRead<R> {
            inner: R,
            bytes: Arc<AtomicUsize>,
            changed: Arc<Notify>,
        }
        impl<R: AsyncRead + Unpin> AsyncRead for CountRead<R> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                let before = buf.filled().len();
                let result = Pin::new(&mut self.inner).poll_read(cx, buf);
                let consumed = buf.filled().len() - before;
                if consumed != 0 {
                    self.bytes.fetch_add(consumed, Ordering::SeqCst);
                    self.changed.notify_one();
                }
                result
            }
        }
        let gate_dir = tempfile::tempdir()?;
        let gate = gate_dir.path().join("ready");
        let program = format!(
            "stty raw -echo; printf 'SHELLPID-%s-END\\n' $$; while [ ! -f '{}' ]; do sleep 0.01; done; printf 'INTERLEAVED\\n'; read ignored; printf 'FRAGMENT_REACHED\\n'; read final\n",
            gate.display()
        );
        let (server, client) = tokio::io::duplex(8192);
        let (recv, mut send) = tokio::io::split(server);
        let bytes = Arc::new(AtomicUsize::new(0));
        let changed = Arc::new(Notify::new());
        let mut recv = CountRead {
            inner: recv,
            bytes: bytes.clone(),
            changed: changed.clone(),
        };
        let task = tokio::spawn(async move {
            super::serve_shell_session(
                &mut recv,
                &mut send,
                "peer",
                tokio_util::sync::CancellationToken::new(),
            )
            .await
        });
        let (mut read, mut write) = tokio::io::split(client);
        super::write_client_stdin(&mut write, program.as_bytes()).await?;
        let mut seen = Vec::new();
        let pid = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(ServerFrame::Output(chunk)) = read_server_frame(&mut read).await? {
                    seen.extend(chunk);
                    for candidate in String::from_utf8_lossy(&seen).split("SHELLPID-") {
                        if let Some((digits, _)) = candidate.split_once("-END")
                            && let Ok(pid) = digits.parse::<libc::pid_t>()
                        {
                            return Ok::<_, anyhow::Error>(pid);
                        }
                    }
                }
            }
        })
        .await
        .context("waiting for shell PID")??;
        let cleanup = KillOnDrop(pid);
        // Deliver only the kind byte. Wait until the service consumed it,
        // then make its other select branch win before delivering the length.
        write.write_all(&[super::CLIENT_STDIN]).await?;
        tokio::time::timeout(Duration::from_secs(5), async {
            while bytes.load(Ordering::SeqCst) < 5 + program.len() + 1 {
                changed.notified().await;
            }
        })
        .await
        .context("waiting for partial header consumption")?;
        std::fs::write(gate, [])?;
        seen.clear();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !String::from_utf8_lossy(&seen).contains("INTERLEAVED\n") {
                if let Some(ServerFrame::Output(chunk)) = read_server_frame(&mut read).await? {
                    seen.extend(chunk);
                }
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("waiting for interleaved output")??;
        write.write_all(&[0, 0, 0, 1, b'\n']).await?;
        seen.clear();
        let delivered = tokio::time::timeout(Duration::from_secs(5), async {
            while !String::from_utf8_lossy(&seen).contains("FRAGMENT_REACHED\n") {
                match read_server_frame(&mut read).await? {
                    Some(ServerFrame::Output(chunk)) => seen.extend(chunk),
                    None => anyhow::bail!("shell ended before fragmented input arrived"),
                    _ => {}
                }
            }
            Ok::<_, anyhow::Error>(())
        })
        .await;
        // The session ends the way the daemon ends it: the future is dropped.
        task.abort();
        let stopped = tokio::time::timeout(Duration::from_secs(5), task).await;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut alive = true;
        while alive && std::time::Instant::now() < deadline {
            let mut status = 0;
            unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
            alive = unsafe { libc::kill(pid, 0) } == 0;
            if alive {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        if alive {
            drop(cleanup);
        } else {
            std::mem::forget(cleanup);
        }
        delivered.context("waiting for fragmented input effect")??;
        assert!(
            stopped.context("waiting for shell cancellation")?.is_err(),
            "the aborted session was not cancelled"
        );
        assert!(!alive, "cancelled shell left its PTY child alive");
        Ok(())
    }
}
