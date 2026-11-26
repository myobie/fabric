//! The `fabric exec` protocol: the scriptable, non-interactive counterpart to
//! `fabric shell`.
//!
//! Where `shell` runs a remote process on a PTY and pipes it interactively,
//! `exec` runs a command with no tty, captures its stdout and stderr as separate
//! streams, and propagates the remote process's exit code back as the local exit
//! code. That makes `fabric exec <peer> -- <cmd...>` safe to script over
//! (`out=$(fabric exec vps -- cat /etc/hostname)`), with none of the
//! pipe-into-an-interactive-shell gymnastics.
//!
//! Security mirrors `shell`: this is arbitrary remote command execution. The
//! daemon lets a stream in only when the peer is granted `plugin:exec` (or a
//! part of it), and this side runs a command only when the peer may use the
//! part `run`.

use anyhow::{Context, Result, bail};
use fabric_plugin::codes;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    process::Command,
};

/// The part a peer must be granted to run a command.
pub const RUN: &str = "run";

const MAX_FRAME_LEN: usize = 1024 * 1024;
const CLIENT_ARGV: u8 = 1;
const SERVER_STDOUT: u8 = 17;
const SERVER_STDERR: u8 = 18;
const SERVER_EXIT: u8 = 19;
const SERVER_ERROR: u8 = 20;

/// Exit code sent when policy refuses exec (mirrors `shell`'s 126).
pub const EXIT_EXEC_DISABLED: i32 = fabric_plugin::REFUSED_EXIT_CODE;
/// Exit code sent when the requested command could not be spawned (mirrors sh 127).
const EXIT_SPAWN_FAILED: i32 = 127;
/// How long to keep forwarding pipe output after the command has exited. The
/// command's own output is already in the pipe buffers by then, so this only
/// bounds how long a descendant holding the pipes can delay the exit frame.
const EXIT_DRAIN_GRACE: std::time::Duration = std::time::Duration::from_millis(200);

#[derive(Debug)]
pub enum ServerFrame {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Exit(i32),
    Error(String),
}

/// Reply to an exec request when policy does not permit remote exec.
pub async fn serve_exec_disabled<W>(send: &mut W) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    serve_exec_failure(
        send,
        &codes::reason(
            "peer_not_permitted_for_service",
            "refused service \"exec\": grant plugin:exec/run to this peer in peers.toml",
        ),
        EXIT_EXEC_DISABLED,
    )
    .await
}

/// Send a complete failure response when exec cannot start a remote command.
pub async fn serve_exec_failure<W>(send: &mut W, message: &str, exit_code: i32) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_server_frame(send, ServerFrame::Error(message.to_string())).await?;
    write_server_frame(send, ServerFrame::Exit(exit_code)).await
}

/// Drive the client side of a `fabric exec` session over the daemon-provided
/// socket: send the argv, forward the remote stdout/stderr to the local
/// stdout/stderr on their own streams, and return the remote command's exit code.
pub async fn run_client<S>(stream: S, peer: &str, cmd: &[String]) -> Result<i32>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut read, mut write) = tokio::io::split(stream);
    // A refusal is answered and the stream closed without reading the argv, so
    // this write can lose that race with a broken pipe. The refusal is already
    // waiting to be read; the write error only matters if nothing answers.
    let write_error = write_client_argv(&mut write, cmd).await.err();

    let mut stdout = tokio::io::stdout();
    let mut stderr = tokio::io::stderr();
    let mut exit_code = None;

    loop {
        let frame = match read_server_frame(&mut read).await {
            Ok(Some(frame)) => frame,
            Ok(None) => break,
            Err(_) if write_error.is_some() => break,
            Err(error) => return Err(error),
        };
        match frame {
            ServerFrame::Stdout(bytes) => {
                stdout.write_all(&bytes).await?;
                stdout.flush().await?;
            }
            ServerFrame::Stderr(bytes) => {
                stderr.write_all(&bytes).await?;
                stderr.flush().await?;
            }
            ServerFrame::Error(message) => {
                // The error line every command ends with (docs/errors.md),
                // naming the code the peer sent, or the one its old text means.
                let code = codes::code_in_text(&message).unwrap_or("internal");
                let text = codes::without_tokens(&message);
                let line = codes::reason(code, &format!("peer {peer:?} {text}"));
                stderr
                    .write_all(format!("Error: {line}\n").as_bytes())
                    .await?;
                stderr.flush().await?;
            }
            ServerFrame::Exit(code) => {
                exit_code = Some(code.clamp(0, 255));
                break;
            }
        }
    }

    if exit_code.is_none() {
        if let Some(error) = write_error {
            return Err(error);
        }
        stderr
            .write_all(
                format!(
                    "fabric: peer {peer:?} closed service \"exec\" before it returned an exit status\n"
                )
                .as_bytes(),
            )
            .await?;
    }

    stdout.flush().await?;
    stderr.flush().await?;
    Ok(exit_code.unwrap_or(1))
}

pub async fn serve_exec_session<R, W>(recv: &mut R, send: &mut W, peer: &str) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let argv = match read_argv(recv).await? {
        Some(argv) => argv,
        None => return Ok(()),
    };
    if argv.is_empty() {
        write_server_frame(send, ServerFrame::Error("empty command".to_string())).await?;
        return write_server_frame(send, ServerFrame::Exit(EXIT_SPAWN_FAILED)).await;
    }

    let mut command = Command::new(&argv[0]);
    command
        .args(&argv[1..])
        // Markers so the spawned command (and any shell it sources) can tell it is
        // running under fabric exec — in the daemon's session, not the caller's.
        // FABRIC_PEER is the connecting peer's NodeID — who ran this command.
        .env("FABRIC_EXEC", "1")
        .env("FABRIC_PEER", peer)
        .kill_on_drop(true)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let mut child = match fabric_plugin::child_spawn::spawn_in_caller_group(
        &format!("exec {:?} for {peer}", argv[0]),
        command,
    )
    .await
    {
        Ok(child) => child,
        Err(error) => {
            write_server_frame(
                send,
                ServerFrame::Error(codes::reason(
                    "spawn_failed",
                    &format!("failed to spawn {:?}: {error}", argv[0]),
                )),
            )
            .await?;
            return write_server_frame(send, ServerFrame::Exit(EXIT_SPAWN_FAILED)).await;
        }
    };

    // Read on threads of their own, never on a runtime worker (see child_pipes).
    let pipe_label = format!("exec {:?} for {peer}", argv[0]);
    let mut stdout = fabric_plugin::child_pipes::stdout_reader(
        child.stdout.take().context("child stdout missing")?,
        &pipe_label,
    )?;
    let mut stderr = fabric_plugin::child_pipes::stderr_reader(
        child.stderr.take().context("child stderr missing")?,
        &pipe_label,
    )?;
    let mut out_buf = [0u8; 8192];
    let mut err_buf = [0u8; 8192];
    let mut client_buf = [0u8; 1];
    let mut out_done = false;
    let mut err_done = false;
    let mut status = None;

    // Drain both pipes concurrently so a chatty stderr can't deadlock stdout,
    // and watch the child at the same time. Keep reading the client side after
    // argv so a quiet child cannot hide a disconnected caller.
    //
    // The child's exit, not the pipes' end of file, is the end of the command.
    // A command that starts something in the background and exits leaves that
    // background process holding the inherited pipes, and waiting for them to
    // close made the caller live exactly as long as the stranger did: 5.08 s
    // for a `sleep 5 &` against 0.06 s for the same command without it,
    // measured live. What the command wrote before exiting is already in the
    // pipe buffers, so it is drained below; what a descendant writes later is
    // not the command's output.
    while !(out_done && err_done) && status.is_none() {
        tokio::select! {
            result = recv.read(&mut client_buf) => match result? {
                0 => return Ok(()),
                _ => bail!("unexpected exec client data after argv"),
            },
            result = stdout.read(&mut out_buf), if !out_done => match result? {
                0 => out_done = true,
                n => {
                    write_server_frame(send, ServerFrame::Stdout(out_buf[..n].to_vec())).await?;
                },
            },
            result = stderr.read(&mut err_buf), if !err_done => match result? {
                0 => err_done = true,
                n => {
                    write_server_frame(send, ServerFrame::Stderr(err_buf[..n].to_vec())).await?;
                },
            },
            result = child.wait() => status = Some(result.context("exec wait failed")?),
        }
    }

    let status = match status {
        Some(status) => status,
        None => tokio::select! {
            result = child.wait() => result.context("exec wait failed")?,
            result = recv.read(&mut client_buf) => match result? {
                0 => return Ok(()),
                _ => bail!("unexpected exec client data after argv"),
            },
        },
    };

    // The command has exited. Forward what it left in the pipes, then stop at
    // end of file or after a short silence, whichever comes first: a pipe that
    // stays open now belongs to a descendant that outlived the command.
    let drain_until = tokio::time::Instant::now() + EXIT_DRAIN_GRACE;
    while !(out_done && err_done) {
        tokio::select! {
            result = stdout.read(&mut out_buf), if !out_done => match result? {
                0 => out_done = true,
                n => {
                    write_server_frame(send, ServerFrame::Stdout(out_buf[..n].to_vec())).await?;
                },
            },
            result = stderr.read(&mut err_buf), if !err_done => match result? {
                0 => err_done = true,
                n => {
                    write_server_frame(send, ServerFrame::Stderr(err_buf[..n].to_vec())).await?;
                },
            },
            _ = tokio::time::sleep_until(drain_until) => break,
        }
    }

    // `code()` is None when the child was killed by a signal; report 1 there.
    write_server_frame(send, ServerFrame::Exit(status.code().unwrap_or(1))).await
}

/// Client: send the command argv that the peer should run.
pub async fn write_client_argv<W>(write: &mut W, argv: &[String]) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    // NUL-separated: argv members cannot contain a NUL byte, so this is lossless.
    let payload = argv.join("\0").into_bytes();
    write_frame(write, CLIENT_ARGV, &payload).await
}

/// Client: read the next server frame (stdout/stderr chunk, error, or exit).
pub async fn read_server_frame<R>(read: &mut R) -> Result<Option<ServerFrame>>
where
    R: AsyncRead + Unpin,
{
    let Some((kind, payload)) = read_frame(read).await? else {
        return Ok(None);
    };
    match kind {
        SERVER_STDOUT => Ok(Some(ServerFrame::Stdout(payload))),
        SERVER_STDERR => Ok(Some(ServerFrame::Stderr(payload))),
        SERVER_EXIT => {
            if payload.len() != 4 {
                bail!("invalid exit frame length {}", payload.len());
            }
            Ok(Some(ServerFrame::Exit(i32::from_be_bytes([
                payload[0], payload[1], payload[2], payload[3],
            ]))))
        }
        SERVER_ERROR => Ok(Some(ServerFrame::Error(String::from_utf8(payload)?))),
        _ => bail!("unknown exec server frame {kind}"),
    }
}

/// Server: read the argv frame the client sends first.
async fn read_argv<R>(read: &mut R) -> Result<Option<Vec<String>>>
where
    R: AsyncRead + Unpin,
{
    let Some((kind, payload)) = read_frame(read).await? else {
        return Ok(None);
    };
    if kind != CLIENT_ARGV {
        bail!("unexpected exec client frame {kind}");
    }
    if payload.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let text = String::from_utf8(payload).context("exec argv is not valid UTF-8")?;
    Ok(Some(text.split('\0').map(str::to_string).collect()))
}

async fn write_server_frame<W>(write: &mut W, frame: ServerFrame) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    match frame {
        ServerFrame::Stdout(bytes) => write_frame(write, SERVER_STDOUT, &bytes).await,
        ServerFrame::Stderr(bytes) => write_frame(write, SERVER_STDERR, &bytes).await,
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
        bail!("exec frame too large: {len} bytes");
    }

    let mut payload = vec![0; len];
    read.read_exact(&mut payload).await?;
    Ok(Some((header[0], payload)))
}

async fn write_frame<W>(write: &mut W, kind: u8, payload: &[u8]) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    if payload.len() > MAX_FRAME_LEN {
        bail!("exec frame too large: {} bytes", payload.len());
    }
    let mut header = [0u8; 5];
    header[0] = kind;
    header[1..].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    write.write_all(&header).await?;
    write.write_all(payload).await?;
    // The stream may be this process's stdout: flush so a frame leaves now.
    write.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, time::Duration};
    use tempfile::TempDir;

    // argv round-trips through the NUL-separated wire encoding, including args
    // that contain spaces and newlines (only NUL is disallowed).
    #[tokio::test]
    async fn argv_round_trips_through_the_wire() {
        let argv = vec![
            "sh".to_string(),
            "-c".to_string(),
            "echo hi there\nsecond line".to_string(),
        ];
        let mut buf = Vec::new();
        write_client_argv(&mut buf, &argv).await.unwrap();
        let decoded = read_argv(&mut buf.as_slice()).await.unwrap().unwrap();
        assert_eq!(decoded, argv);
    }

    #[tokio::test]
    async fn empty_argv_round_trips_as_empty() {
        let mut buf = Vec::new();
        write_client_argv(&mut buf, &[]).await.unwrap();
        let decoded = read_argv(&mut buf.as_slice()).await.unwrap().unwrap();
        assert!(decoded.is_empty());
    }

    // A real command streams stdout + stderr on their own frames and reports its
    // exit code — the core exec contract.
    #[tokio::test]
    async fn serve_exec_session_streams_streams_and_exit_code() {
        let argv = vec![
            "sh".to_string(),
            "-c".to_string(),
            "printf out; printf err 1>&2; exit 7".to_string(),
        ];
        let (mut client_to_server, mut server_recv) = tokio::io::duplex(4096);
        write_client_argv(&mut client_to_server, &argv)
            .await
            .unwrap();

        let mut server_to_client = Vec::new();
        serve_exec_session(&mut server_recv, &mut server_to_client, "test-peer")
            .await
            .unwrap();

        let mut reader = server_to_client.as_slice();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit = None;
        while let Some(frame) = read_server_frame(&mut reader).await.unwrap() {
            match frame {
                ServerFrame::Stdout(b) => stdout.extend_from_slice(&b),
                ServerFrame::Stderr(b) => stderr.extend_from_slice(&b),
                ServerFrame::Exit(code) => {
                    exit = Some(code);
                    break;
                }
                ServerFrame::Error(msg) => panic!("unexpected error frame: {msg}"),
            }
        }
        assert_eq!(stdout, b"out");
        assert_eq!(stderr, b"err");
        assert_eq!(exit, Some(7));
    }

    // The spawned command sees FABRIC_EXEC=1 and FABRIC_PEER=<connecting peer>, so
    // a script/rc can detect it is running under fabric exec and who invoked it.
    #[tokio::test]
    async fn serve_exec_session_sets_marker_env() {
        let argv = vec![
            "sh".to_string(),
            "-c".to_string(),
            "printf '%s:%s' \"$FABRIC_EXEC\" \"$FABRIC_PEER\"".to_string(),
        ];
        let (mut client_to_server, mut server_recv) = tokio::io::duplex(4096);
        write_client_argv(&mut client_to_server, &argv)
            .await
            .unwrap();

        let mut server_to_client = Vec::new();
        serve_exec_session(&mut server_recv, &mut server_to_client, "peer-abc123")
            .await
            .unwrap();

        let mut reader = server_to_client.as_slice();
        let mut stdout = Vec::new();
        while let Some(frame) = read_server_frame(&mut reader).await.unwrap() {
            match frame {
                ServerFrame::Stdout(b) => stdout.extend_from_slice(&b),
                ServerFrame::Exit(_) => break,
                ServerFrame::Error(msg) => panic!("unexpected error frame: {msg}"),
                ServerFrame::Stderr(_) => {}
            }
        }
        assert_eq!(stdout, b"1:peer-abc123");
    }

    // A missing binary is reported as an error frame + non-zero exit, not a hang.
    #[tokio::test]
    async fn serve_exec_session_reports_spawn_failure() {
        let argv = vec!["this-binary-does-not-exist-xyz".to_string()];
        let mut client_to_server = Vec::new();
        write_client_argv(&mut client_to_server, &argv)
            .await
            .unwrap();

        let mut server_to_client = Vec::new();
        serve_exec_session(
            &mut client_to_server.as_slice(),
            &mut server_to_client,
            "test-peer",
        )
        .await
        .unwrap();

        let mut reader = server_to_client.as_slice();
        let mut saw_error = false;
        let mut exit = None;
        while let Some(frame) = read_server_frame(&mut reader).await.unwrap() {
            match frame {
                ServerFrame::Error(_) => saw_error = true,
                ServerFrame::Exit(code) => {
                    exit = Some(code);
                    break;
                }
                _ => {}
            }
        }
        assert!(saw_error, "expected an error frame for a missing binary");
        assert_eq!(exit, Some(EXIT_SPAWN_FAILED));
    }

    #[tokio::test]
    async fn serve_exec_session_reaps_a_quiet_child_after_client_disconnect() {
        let dir = TempDir::new().unwrap();
        let pid_file = dir.path().join("child.pid");
        let argv = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "printf '%s' \"$$\" > \"$1\"; exec /bin/sleep 60".to_string(),
            "fabric-test".to_string(),
            pid_file.display().to_string(),
        ];
        let (mut client_send, mut server_recv) = tokio::io::duplex(4096);
        let (mut server_send, _client_recv) = tokio::io::duplex(4096);
        let mut server = tokio::spawn(async move {
            serve_exec_session(&mut server_recv, &mut server_send, "test-peer").await
        });

        write_client_argv(&mut client_send, &argv).await.unwrap();
        let pid = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                // The shell creates/truncates the file before writing its PID.
                // A readable empty file is not evidence the child is ready.
                if let Ok(contents) = fs::read_to_string(&pid_file)
                    && let Ok(pid) = contents.parse::<i32>()
                {
                    break pid;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the quiet exec child did not write its pid");

        drop(client_send);
        let server_result = tokio::time::timeout(Duration::from_secs(1), &mut server).await;
        let server_stopped = server_result.is_ok();
        let child_stopped = tokio::time::timeout(Duration::from_secs(1), async {
            while unsafe { libc::kill(pid, 0) == 0 } {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok();

        if !child_stopped {
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        if !server_stopped {
            server.abort();
        }
        assert!(server_stopped, "the exec session ignored client EOF");
        assert!(child_stopped, "the disconnected exec child stayed alive");
        server_result
            .unwrap()
            .expect("the exec server task panicked")
            .expect("the exec server rejected client EOF");
    }

    /// A command that starts a background child and exits is over when it
    /// exits. The child inherited the pipes and keeps them open; the exit frame
    /// must not wait for it.
    #[tokio::test]
    async fn serve_exec_session_reports_exit_while_a_background_child_holds_the_pipes() {
        let dir = TempDir::new().unwrap();
        let pid_file = dir.path().join("background.pid");
        let argv = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "printf before; /bin/sleep 30 & printf '%s' \"$!\" > \"$1\"; exit 5".to_string(),
            "fabric-test".to_string(),
            pid_file.display().to_string(),
        ];
        // A duplex, not a slice: a slice reads as end of file once the argv is
        // consumed, which the server rightly takes for a disconnected caller.
        let (mut client_send, mut server_recv) = tokio::io::duplex(4096);
        write_client_argv(&mut client_send, &argv).await.unwrap();

        let started = std::time::Instant::now();
        let mut server_to_client = Vec::new();
        let served = tokio::time::timeout(
            Duration::from_secs(5),
            serve_exec_session(&mut server_recv, &mut server_to_client, "test-peer"),
        )
        .await;
        drop(client_send);
        let elapsed = started.elapsed();
        // Reap the orphaned background child whatever the outcome.
        if let Ok(pid) = fs::read_to_string(&pid_file).map(|s| s.trim().parse::<i32>().unwrap_or(0))
            && pid > 0
        {
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        served
            .expect("the exec session waited for a background child instead of the command")
            .expect("the exec session failed");

        let mut reader = server_to_client.as_slice();
        let mut stdout = Vec::new();
        let mut exit = None;
        while let Some(frame) = read_server_frame(&mut reader).await.unwrap() {
            match frame {
                ServerFrame::Stdout(b) => stdout.extend_from_slice(&b),
                ServerFrame::Exit(code) => {
                    exit = Some(code);
                    break;
                }
                ServerFrame::Error(msg) => panic!("unexpected error frame: {msg}"),
                ServerFrame::Stderr(_) => {}
            }
        }
        assert_eq!(stdout, b"before", "output written before the exit was lost");
        assert_eq!(exit, Some(5));
        assert!(
            elapsed < Duration::from_secs(2),
            "the exit frame took {elapsed:?}; it waited for the background child"
        );
    }

    /// The daemon answers a refusal and closes without reading the argv, so the
    /// client's write can fail while the answer sits unread.
    struct ClosedForWriting(std::io::Cursor<Vec<u8>>);

    impl AsyncRead for ClosedForWriting {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for ClosedForWriting {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn a_refusal_is_read_even_when_writing_the_argv_failed() {
        let mut reply = Vec::new();
        serve_exec_disabled(&mut reply).await.unwrap();
        let stream = ClosedForWriting(std::io::Cursor::new(reply));

        let code = run_client(stream, "laptop", &["fabric".into(), "--version".into()])
            .await
            .unwrap();

        assert_eq!(code, EXIT_EXEC_DISABLED);
    }

    #[tokio::test]
    async fn a_failed_write_with_no_reply_is_still_an_error() {
        let stream = ClosedForWriting(std::io::Cursor::new(Vec::new()));

        let error = run_client(stream, "laptop", &["fabric".into()])
            .await
            .unwrap_err();

        assert!(format!("{error:#}").to_lowercase().contains("broken pipe"));
    }

    #[tokio::test]
    async fn serve_exec_disabled_sends_error_then_126() {
        let mut buf = Vec::new();
        serve_exec_disabled(&mut buf).await.unwrap();
        let mut reader = buf.as_slice();
        assert!(matches!(
            read_server_frame(&mut reader).await.unwrap(),
            Some(ServerFrame::Error(_))
        ));
        assert!(matches!(
            read_server_frame(&mut reader).await.unwrap(),
            Some(ServerFrame::Exit(EXIT_EXEC_DISABLED))
        ));
    }
}
