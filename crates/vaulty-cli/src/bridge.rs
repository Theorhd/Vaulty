use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::Context;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use vaulty_core::ipc::{IpcRequest, IpcResponse};
use vaulty_core::paths::VaultyPaths;
use zeroize::Zeroizing;

use crate::ipc_transport::{read_ndjson_line, BridgeInit, IpcClient, IpcStream};

const DAEMON_SPAWN_TIMEOUT: Duration = Duration::from_secs(3);
const PING_TIMEOUT: Duration = Duration::from_secs(2);
const BACKOFF_MS: [u64; 3] = [10, 20, 40];
const MAX_BACKOFF_MS: u64 = 50;

/// Ensures a Vaulty daemon is listening on `paths.ipc_endpoint()`, spawning a detached
/// `vaulty daemon` process if none is reachable.
pub async fn ensure_daemon_running(paths: &VaultyPaths) -> anyhow::Result<()> {
    let exe = std::env::current_exe().context("failed to resolve current executable path")?;
    ensure_daemon_running_with(paths, &exe, &["daemon"]).await
}

/// Ensures a Vaulty daemon is reachable, spawning `exe` with `args` if `Ping` fails.
pub async fn ensure_daemon_running_with(
    paths: &VaultyPaths,
    exe: &Path,
    args: &[&str],
) -> anyhow::Result<()> {
    let endpoint = paths.ipc_endpoint();
    if is_daemon_alive(&endpoint, PING_TIMEOUT).await {
        return Ok(());
    }

    paths
        .ensure_dirs()
        .context("failed to ensure Vaulty directories before spawning daemon")?;

    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn detached daemon `{}`", exe.display()))?;

    let deadline = tokio::time::Instant::now() + DAEMON_SPAWN_TIMEOUT;
    let mut attempt = 0usize;

    loop {
        let now = tokio::time::Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        if is_daemon_alive(&endpoint, remaining.min(PING_TIMEOUT)).await {
            return Ok(());
        }

        if let Ok(Some(status)) = child.try_wait() {
            // Re-check Ping in case a concurrent bridge won the bind race and our child exited.
            let recheck_remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if is_daemon_alive(&endpoint, recheck_remaining.min(PING_TIMEOUT)).await {
                return Ok(());
            }
            return Err(anyhow::anyhow!(
                "spawned daemon `{}` exited prematurely with status {status}",
                exe.display()
            ));
        }

        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(anyhow::anyhow!(
                "timed out waiting for Vaulty daemon at `{endpoint}` to respond to Ping"
            ));
        }

        let delay_ms = BACKOFF_MS.get(attempt).copied().unwrap_or(MAX_BACKOFF_MS);
        attempt += 1;
        let sleep_remaining = deadline.saturating_duration_since(now);
        tokio::time::sleep(Duration::from_millis(delay_ms).min(sleep_remaining)).await;
    }
}

async fn is_daemon_alive(endpoint: &str, timeout: Duration) -> bool {
    if timeout.is_zero() {
        return false;
    }
    matches!(
        tokio::time::timeout(timeout, IpcClient::request(endpoint, &IpcRequest::Ping)).await,
        Ok(Ok(IpcResponse::Ok { .. }))
    )
}

/// Auto-spawns the daemon if needed, opens an IPC bridge session, and relays stdio <-> IPC NDJSON.
pub async fn run_bridge(
    paths: &VaultyPaths,
    profile: Option<String>,
    server: Option<String>,
    client_name: String,
) -> anyhow::Result<()> {
    ensure_daemon_running(paths).await?;

    let init = BridgeInit {
        client_name,
        profile,
        server,
        cwd: std::env::current_dir().ok(),
        roots: Vec::new(),
    };

    let stream = IpcClient::open_bridge(&paths.ipc_endpoint(), &init)
        .await
        .context("failed to open IPC bridge stream")?;

    relay_bridge_io(stream, tokio::io::stdin(), tokio::io::stdout()).await
}

/// Relays NDJSON lines bidirectionally between `stdin`/`stdout` and an IPC bridge `stream`.
pub async fn relay_bridge_io<R, W>(stream: IpcStream, stdin: R, mut stdout: W) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (ipc_read, mut ipc_write) = tokio::io::split(stream);
    let mut ipc_reader = BufReader::new(ipc_read);
    let mut stdin_reader = BufReader::new(stdin);
    let mut stdin_line_buf = Zeroizing::new(Vec::new());
    let mut ipc_line_buf = Zeroizing::new(Vec::new());

    loop {
        tokio::select! {
            stdin_line = read_ndjson_line(&mut stdin_reader, &mut stdin_line_buf) => {
                match stdin_line {
                    Ok(Some(line)) => {
                        if line.trim().is_empty() {
                            continue;
                        }
                        write_raw_ndjson_line(&mut ipc_write, &line)
                            .await
                            .context("failed to forward stdin line to daemon bridge")?;
                    }
                    Ok(None) => {
                        let _ = ipc_write.shutdown().await;
                        break;
                    }
                    Err(err) => {
                        let _ = ipc_write.shutdown().await;
                        return Err(anyhow::anyhow!("bridge stdin read error: {err}"));
                    }
                }
            }
            ipc_line = read_ndjson_line(&mut ipc_reader, &mut ipc_line_buf) => {
                match ipc_line {
                    Ok(Some(line)) => {
                        if line.trim().is_empty() {
                            continue;
                        }
                        write_raw_ndjson_line(&mut stdout, &line)
                            .await
                            .context("failed to flush bridge line to stdout")?;
                    }
                    Ok(None) => break,
                    Err(err) => {
                        return Err(anyhow::anyhow!("bridge IPC read error: {err}"));
                    }
                }
            }
        }
    }

    Ok(())
}

async fn write_raw_ndjson_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    line: &str,
) -> std::io::Result<()> {
    writer.write_all(line.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tokio::io::AsyncBufReadExt;
    use tokio_util::sync::CancellationToken;
    use vaulty_core::Platform;

    use crate::daemon::start_daemon;

    fn test_paths(dir: &tempfile::TempDir) -> VaultyPaths {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let user = format!("bridge-test-{}-{id}", std::process::id());
        let home = dir.path().to_string_lossy().to_string();
        VaultyPaths::resolve_with(Platform::current(), |k| match k {
            "VAULTY_HOME" => Some(home.clone()),
            "USER" => Some(user.clone()),
            _ => None,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn ensure_daemon_running_succeeds_immediately_when_daemon_is_up() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        let cancel = CancellationToken::new();
        let handle = start_daemon(paths.clone(), None, None, cancel)
            .await
            .unwrap();

        ensure_daemon_running(&paths).await.unwrap();
        handle.shutdown_and_wait().await.unwrap();
    }

    #[tokio::test]
    async fn relay_bridge_io_relays_requests_and_flushes_stdout_immediately() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        let cancel = CancellationToken::new();
        let handle = start_daemon(paths.clone(), None, None, cancel)
            .await
            .unwrap();

        let stream = IpcClient::open_bridge(
            &paths.ipc_endpoint(),
            &BridgeInit {
                client_name: "test-stdio".into(),
                profile: Some("default".into()),
                server: None,
                cwd: None,
                roots: Vec::new(),
            },
        )
        .await
        .unwrap();

        let (stdin_read, mut stdin_write) = tokio::io::duplex(4096);
        let (stdout_read, stdout_write) = tokio::io::duplex(4096);

        let relay_task =
            tokio::spawn(async move { relay_bridge_io(stream, stdin_read, stdout_write).await });

        stdin_write
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n")
            .await
            .unwrap();
        stdin_write.flush().await.unwrap();

        let mut out_reader = BufReader::new(stdout_read);
        let mut resp_line = String::new();
        out_reader.read_line(&mut resp_line).await.unwrap();
        let resp: serde_json::Value = serde_json::from_str(&resp_line).unwrap();
        assert_eq!(resp["id"], 1);
        assert_eq!(resp["result"]["serverInfo"]["name"], "vaulty");

        // Close stdin -> relay exits cleanly
        drop(stdin_write);
        relay_task.await.unwrap().unwrap();
        handle.shutdown_and_wait().await.unwrap();
    }
}
