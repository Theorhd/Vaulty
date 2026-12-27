use std::collections::VecDeque;
use std::fmt;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::Url;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};
use tokio::process::{Child, ChildStderr, Command};
use tokio::task::JoinHandle;
use vaulty_core::config::{TunnelConfig, TunnelDriverKind};
use vaulty_vault::resolver::{collect_infra_references, resolve_infra_string};
use vaulty_vault::SecretStore;
use zeroize::Zeroizing;

use crate::error::RemoteError;

const DEFAULT_TAILSCALE_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_CLOUDFLARED_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
const NAMED_EARLY_EXIT_CHECK: Duration = Duration::from_millis(250);
const MAX_STDERR_LINES: usize = 16;
const MAX_STDERR_LINE_CHARS: usize = 256;
const MAX_READ_LINE_BYTES: usize = 8 * 1024;
const CHILD_STOP_TIMEOUT: Duration = Duration::from_secs(3);
const TRYCLOUDFLARE_SUFFIX: &str = ".trycloudflare.com";

/// Pluggable HTTPS tunnel driver exposing Vaulty's loopback HTTP listener.
#[async_trait]
pub trait TunnelDriver: Send + Sync + fmt::Debug {
    /// Short stable identifier for this tunnel driver (e.g. `"tailscale"`, `"cloudflared_quick"`).
    fn name(&self) -> &'static str;

    /// Starts exposing `http://127.0.0.1:<local_port>` and returns an active [`TunnelHandle`].
    async fn start(&self, local_port: u16) -> Result<TunnelHandle, RemoteError>;
}

enum TunnelShutdown {
    Child {
        child: Box<Child>,
        drain_task: Option<JoinHandle<()>>,
    },
    Tailscale {
        binary: PathBuf,
        local_port: u16,
        timeout: Duration,
    },
    #[cfg(test)]
    Synthetic {
        exit_rx: tokio::sync::oneshot::Receiver<String>,
    },
}

/// Active tunnel handle owning the public HTTPS URL and optional shutdown hook.
pub struct TunnelHandle {
    driver: &'static str,
    public_url: String,
    shutdown: Option<TunnelShutdown>,
}

impl fmt::Debug for TunnelHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelHandle")
            .field("driver", &self.driver)
            .field("public_url", &self.public_url)
            .field("has_shutdown", &self.shutdown.is_some())
            .finish()
    }
}

impl TunnelHandle {
    #[must_use]
    pub fn driver(&self) -> &'static str {
        self.driver
    }

    #[must_use]
    pub fn public_url(&self) -> &str {
        &self.public_url
    }

    #[cfg(test)]
    pub(crate) fn synthetic(
        driver: &'static str,
        public_url: String,
        exit_rx: tokio::sync::oneshot::Receiver<String>,
    ) -> Self {
        Self {
            driver,
            public_url,
            shutdown: Some(TunnelShutdown::Synthetic { exit_rx }),
        }
    }

    /// Waits until the underlying tunnel subprocess exits unexpectedly.
    ///
    /// Drivers without a long-running child process (Tailscale Funnel, External BYO)
    /// pend until this future is cancelled. Returns a sanitized exit summary when available.
    pub async fn wait_exit(&mut self) -> Option<String> {
        match self.shutdown.as_mut() {
            Some(TunnelShutdown::Child { child, drain_task }) => {
                let status = child.wait().await;
                if let Some(task) = drain_task.take() {
                    let _ = tokio::time::timeout(Duration::from_millis(500), task).await;
                }
                match status {
                    Ok(exit) => Some(format!(
                        "tunnel process '{}' exited with {exit}",
                        self.driver
                    )),
                    Err(err) => Some(format!(
                        "tunnel process '{}' wait failed: {err}",
                        self.driver
                    )),
                }
            }
            #[cfg(test)]
            Some(TunnelShutdown::Synthetic { exit_rx }) => match exit_rx.await {
                Ok(reason) => Some(reason),
                Err(_) => std::future::pending().await,
            },
            Some(TunnelShutdown::Tailscale { .. }) | None => std::future::pending().await,
        }
    }

    /// Gracefully stops the tunnel subprocess or tears down Tailscale Funnel.
    pub async fn stop(mut self) {
        let Some(shutdown) = self.shutdown.take() else {
            return;
        };
        match shutdown {
            TunnelShutdown::Child {
                mut child,
                drain_task,
            } => {
                let _ = child.start_kill();
                let _ = tokio::time::timeout(CHILD_STOP_TIMEOUT, child.wait()).await;
                if let Some(task) = drain_task {
                    let _ = tokio::time::timeout(Duration::from_millis(500), task).await;
                }
            }
            TunnelShutdown::Tailscale {
                binary,
                local_port,
                timeout,
            } => {
                let port_arg = local_port.to_string();
                let args = ["funnel", "--bg", port_arg.as_str(), "off"];
                if let Err(err) = run_command_bounded(&binary, &args, timeout, "tailscale").await {
                    tracing::warn!(error = %err, port = local_port, "failed to stop tailscale funnel");
                }
            }
            #[cfg(test)]
            TunnelShutdown::Synthetic { .. } => {}
        }
    }
}

impl Drop for TunnelHandle {
    fn drop(&mut self) {
        if let Some(TunnelShutdown::Child {
            mut child,
            drain_task,
        }) = self.shutdown.take()
        {
            let _ = child.start_kill();
            if let Some(task) = drain_task {
                task.abort();
            }
        }
    }
}

fn validate_local_port(local_port: u16) -> Result<(), RemoteError> {
    if local_port == 0 {
        return Err(RemoteError::Tunnel(
            "tunnel local_port must be greater than 0".into(),
        ));
    }
    Ok(())
}

/// Validates that `raw` is a clean `https://` origin URL without userinfo, query, fragment, or path.
pub fn validate_https_public_url(raw: &str) -> Result<String, RemoteError> {
    if raw.is_empty()
        || raw.len() > 512
        || raw.trim() != raw
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'\\')
    {
        return Err(RemoteError::Tunnel(
            "public_url must be a valid https:// origin URL without whitespace or backslashes"
                .into(),
        ));
    }

    let url = Url::parse(raw).map_err(|_| {
        RemoteError::Tunnel("public_url must be a valid https:// origin URL".into())
    })?;

    if url.cannot_be_a_base() || url.scheme() != "https" {
        return Err(RemoteError::Tunnel(
            "public_url must use the https:// scheme".into(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(RemoteError::Tunnel(
            "public_url must not contain embedded userinfo credentials".into(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(RemoteError::Tunnel(
            "public_url must not contain a query string or fragment".into(),
        ));
    }
    if !matches!(url.path(), "" | "/") {
        return Err(RemoteError::Tunnel(
            "public_url must be an origin URL without a path".into(),
        ));
    }
    let Some(host) = url.host_str().filter(|h| !h.is_empty()) else {
        return Err(RemoteError::Tunnel(
            "public_url must include a valid host".into(),
        ));
    };

    Ok(match url.port() {
        Some(port) => format!("https://{host}:{port}"),
        None => format!("https://{host}"),
    })
}

/// Validates that `raw` is a strict `https://<label>.trycloudflare.com` quick-tunnel origin URL.
pub fn validate_trycloudflare_url(raw: &str) -> Result<String, RemoteError> {
    let normalized = validate_https_public_url(raw)?;
    let url = Url::parse(&normalized)
        .map_err(|_| RemoteError::Tunnel("invalid trycloudflare.com URL".into()))?;
    if url.port().is_some() {
        return Err(RemoteError::Tunnel(
            "trycloudflare.com URL must use the default HTTPS port".into(),
        ));
    }
    let Some(host) = url.host_str() else {
        return Err(RemoteError::Tunnel(
            "trycloudflare.com URL is missing host".into(),
        ));
    };
    let lower = host.to_ascii_lowercase();
    let Some(label) = lower.strip_suffix(TRYCLOUDFLARE_SUFFIX) else {
        return Err(RemoteError::Tunnel(
            "quick tunnel URL host must end with .trycloudflare.com".into(),
        ));
    };
    let valid_label = !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if !valid_label {
        return Err(RemoteError::Tunnel(
            "quick tunnel URL must have a single valid subdomain label".into(),
        ));
    }
    Ok(normalized)
}

/// Extracts a validated `https://<label>.trycloudflare.com` URL from a `cloudflared` stderr line.
#[must_use]
pub fn extract_trycloudflare_url_from_line(line: &str) -> Option<String> {
    for raw_part in line
        .split(|c: char| c.is_whitespace() || matches!(c, '|' | '[' | ']' | '<' | '>' | '"' | '\''))
    {
        if !raw_part.contains("https://") {
            continue;
        }
        let Some(start) = raw_part.find("https://") else {
            continue;
        };
        let candidate = raw_part[start..].trim_end_matches(['.', ',', ';', ')', '(']);
        if let Ok(valid) = validate_trycloudflare_url(candidate) {
            return Some(valid);
        }
    }
    None
}

/// Validates that `token_ref` is strictly a single `secret://infra/<key>` vault reference.
pub fn validate_cloudflared_token_ref(token_ref: &str) -> Result<(), RemoteError> {
    if token_ref.is_empty() || !token_ref.starts_with("secret://infra/") {
        return Err(RemoteError::Tunnel(
            "cloudflare_token must be a secret://infra/<key> reference (plaintext tokens and secret://user/... are rejected)"
                .into(),
        ));
    }
    let refs = collect_infra_references(token_ref).map_err(|_| {
        RemoteError::Tunnel(
            "cloudflare_token must be a single valid secret://infra/<key> reference".into(),
        )
    })?;
    if refs.len() != 1 || token_ref != format!("secret://infra/{}", refs[0]) {
        return Err(RemoteError::Tunnel(
            "cloudflare_token must be strictly a single secret://infra/<key> reference".into(),
        ));
    }
    Ok(())
}

/// Parses `tailscale status --json` output and returns `https://<Self.DNSName>`.
pub fn parse_tailscale_dns_name(status_json: &str) -> Result<String, RemoteError> {
    let parsed: Value = serde_json::from_str(status_json).map_err(|err| {
        RemoteError::Tunnel(format!("failed to parse `tailscale status --json`: {err}"))
    })?;

    if let Some(backend_state) = parsed.get("BackendState").and_then(Value::as_str) {
        if backend_state != "Running" {
            return Err(RemoteError::Tunnel(format!(
                "tailscale is not running (state: {backend_state}); run `tailscale up`"
            )));
        }
    }

    let dns_name = parsed
        .get("Self")
        .and_then(|s| s.get("DNSName"))
        .and_then(Value::as_str)
        .map(|s| s.trim().trim_end_matches('.'))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            RemoteError::Tunnel(
                "tailscale status JSON does not contain a non-empty Self.DNSName".into(),
            )
        })?;

    validate_https_public_url(&format!("https://{dns_name}"))
}

/// Tunnel driver using Tailscale Funnel (`tailscale funnel --bg <local_port>`).
#[derive(Debug, Clone)]
pub struct TailscaleFunnelDriver {
    binary: PathBuf,
    command_timeout: Duration,
}

impl Default for TailscaleFunnelDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl TailscaleFunnelDriver {
    #[must_use]
    pub fn new() -> Self {
        Self {
            binary: PathBuf::from("tailscale"),
            command_timeout: DEFAULT_TAILSCALE_TIMEOUT,
        }
    }

    #[must_use]
    pub fn with_binary(binary: PathBuf) -> Self {
        Self {
            binary,
            command_timeout: DEFAULT_TAILSCALE_TIMEOUT,
        }
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.command_timeout = timeout;
        self
    }
}

#[async_trait]
impl TunnelDriver for TailscaleFunnelDriver {
    fn name(&self) -> &'static str {
        "tailscale"
    }

    async fn start(&self, local_port: u16) -> Result<TunnelHandle, RemoteError> {
        validate_local_port(local_port)?;

        let status_out = run_command_bounded(
            &self.binary,
            &["status", "--json"],
            self.command_timeout,
            "tailscale",
        )
        .await?;
        let public_url = parse_tailscale_dns_name(&status_out)?;

        let port_arg = local_port.to_string();
        run_command_bounded(
            &self.binary,
            &["funnel", "--bg", port_arg.as_str()],
            self.command_timeout,
            "tailscale funnel (ensure Funnel is enabled on your tailnet)",
        )
        .await?;

        Ok(TunnelHandle {
            driver: self.name(),
            public_url,
            shutdown: Some(TunnelShutdown::Tailscale {
                binary: self.binary.clone(),
                local_port,
                timeout: self.command_timeout,
            }),
        })
    }
}

enum CloudflaredMode {
    Quick,
    Named {
        token_ref: String,
        public_url: String,
        vault: Arc<dyn SecretStore>,
    },
}

impl fmt::Debug for CloudflaredMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Quick => f.write_str("Quick"),
            Self::Named {
                token_ref,
                public_url,
                ..
            } => f
                .debug_struct("Named")
                .field("token_ref", token_ref)
                .field("public_url", public_url)
                .field("vault", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Tunnel driver supporting Cloudflare Quick Tunnels and Named Tunnels (`TUNNEL_TOKEN` env var).
#[derive(Debug)]
pub struct CloudflaredDriver {
    mode: CloudflaredMode,
    binary: PathBuf,
    startup_timeout: Duration,
    #[cfg(test)]
    early_exit_check: Duration,
}

pub(crate) struct CloudflaredCommandSpec {
    pub(crate) command: Command,
    pub(crate) public_url: Option<String>,
    pub(crate) secret_token: Option<Zeroizing<String>>,
}

impl fmt::Debug for CloudflaredCommandSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudflaredCommandSpec")
            .field("public_url", &self.public_url)
            .field("has_secret_token", &self.secret_token.is_some())
            .finish()
    }
}

impl CloudflaredDriver {
    #[must_use]
    pub fn quick() -> Self {
        Self {
            mode: CloudflaredMode::Quick,
            binary: PathBuf::from("cloudflared"),
            startup_timeout: DEFAULT_CLOUDFLARED_STARTUP_TIMEOUT,
            #[cfg(test)]
            early_exit_check: NAMED_EARLY_EXIT_CHECK,
        }
    }

    #[must_use]
    pub fn named(
        token_ref: impl Into<String>,
        public_url: impl Into<String>,
        vault: Arc<dyn SecretStore>,
    ) -> Self {
        Self {
            mode: CloudflaredMode::Named {
                token_ref: token_ref.into(),
                public_url: public_url.into(),
                vault,
            },
            binary: PathBuf::from("cloudflared"),
            startup_timeout: DEFAULT_CLOUDFLARED_STARTUP_TIMEOUT,
            #[cfg(test)]
            early_exit_check: NAMED_EARLY_EXIT_CHECK,
        }
    }

    #[must_use]
    pub fn with_binary(mut self, binary: PathBuf) -> Self {
        self.binary = binary;
        self
    }

    #[must_use]
    pub fn with_startup_timeout(mut self, timeout: Duration) -> Self {
        self.startup_timeout = timeout;
        self
    }

    #[cfg(all(test, unix))]
    pub(crate) fn with_early_exit_check(mut self, timeout: Duration) -> Self {
        self.early_exit_check = timeout;
        self
    }

    pub(crate) fn build_command(
        &self,
        local_port: u16,
    ) -> Result<CloudflaredCommandSpec, RemoteError> {
        validate_local_port(local_port)?;
        let mut cmd = Command::new(&self.binary);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        match &self.mode {
            CloudflaredMode::Quick => {
                cmd.args([
                    "tunnel",
                    "--no-autoupdate",
                    "--url",
                    &format!("http://127.0.0.1:{local_port}"),
                ]);
                Ok(CloudflaredCommandSpec {
                    command: cmd,
                    public_url: None,
                    secret_token: None,
                })
            }
            CloudflaredMode::Named {
                token_ref,
                public_url,
                vault,
            } => {
                validate_cloudflared_token_ref(token_ref)?;
                let normalized_url = validate_https_public_url(public_url)?;
                let token = resolve_infra_string(vault.as_ref(), token_ref)?;
                if token.trim().is_empty() || token.bytes().any(|b| b.is_ascii_control()) {
                    return Err(RemoteError::Tunnel(
                        "resolved cloudflare tunnel token is empty or contains invalid characters"
                            .into(),
                    ));
                }
                cmd.args(["tunnel", "--no-autoupdate", "run"]);
                cmd.env("TUNNEL_TOKEN", token.as_str());
                Ok(CloudflaredCommandSpec {
                    command: cmd,
                    public_url: Some(normalized_url),
                    secret_token: Some(token),
                })
            }
        }
    }
}

#[async_trait]
impl TunnelDriver for CloudflaredDriver {
    fn name(&self) -> &'static str {
        match self.mode {
            CloudflaredMode::Quick => "cloudflared_quick",
            CloudflaredMode::Named { .. } => "cloudflared_named",
        }
    }

    async fn start(&self, local_port: u16) -> Result<TunnelHandle, RemoteError> {
        let CloudflaredCommandSpec {
            command: mut cmd,
            public_url: configured_url,
            secret_token,
        } = self.build_command(local_port)?;

        let mut child = cmd.spawn().map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                RemoteError::Tunnel(
                    "cloudflared binary not found; install cloudflared or choose another tunnel driver"
                        .into(),
                )
            } else {
                RemoteError::Tunnel(format!("failed to spawn cloudflared: {err}"))
            }
        })?;

        let Some(stderr) = child.stderr.take() else {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(CHILD_STOP_TIMEOUT, child.wait()).await;
            return Err(RemoteError::Tunnel(
                "failed to capture cloudflared stderr stream".into(),
            ));
        };

        if let Some(public_url) = configured_url {
            let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(MAX_STDERR_LINES);
            let drain_task = tokio::spawn(drain_stderr_loop(stderr, secret_token, Some(tx)));

            #[cfg(test)]
            let early_exit_check = self.early_exit_check;
            #[cfg(not(test))]
            let early_exit_check = NAMED_EARLY_EXIT_CHECK;

            match tokio::time::timeout(early_exit_check, child.wait()).await {
                Ok(Ok(status)) => {
                    let _ = tokio::time::timeout(Duration::from_millis(250), drain_task).await;
                    let mut recent = VecDeque::new();
                    while let Ok(line) = rx.try_recv() {
                        push_capped_line(&mut recent, &line);
                    }
                    let summary = join_stderr_summary(&recent);
                    return Err(RemoteError::Tunnel(format!(
                        "cloudflared named tunnel exited immediately with {status}{summary}"
                    )));
                }
                Ok(Err(err)) => {
                    let _ = child.start_kill();
                    drain_task.abort();
                    return Err(RemoteError::Tunnel(format!(
                        "failed to inspect cloudflared process state: {err}"
                    )));
                }
                Err(_) => {
                    // Still running past early-exit grace window.
                }
            }
            drop(rx);

            return Ok(TunnelHandle {
                driver: self.name(),
                public_url,
                shutdown: Some(TunnelShutdown::Child {
                    child: Box::new(child),
                    drain_task: Some(drain_task),
                }),
            });
        }

        // Quick tunnel mode: read stderr until a validated trycloudflare.com URL appears.
        let mut reader = BufReader::new(stderr);
        let mut recent = VecDeque::new();
        let mut line_buf = Zeroizing::new(Vec::new());
        let discovered = tokio::time::timeout(self.startup_timeout, async {
            loop {
                match read_bounded_line(&mut reader, &mut line_buf, MAX_READ_LINE_BYTES).await {
                    Ok(true) => {
                        let line = String::from_utf8_lossy(&line_buf);
                        if let Some(url) = extract_trycloudflare_url_from_line(&line) {
                            return Ok(url);
                        }
                        push_capped_line(&mut recent, &line);
                    }
                    Ok(false) => {
                        let summary = join_stderr_summary(&recent);
                        return Err(RemoteError::Tunnel(format!(
                            "cloudflared quick tunnel exited before reporting a public URL{summary}"
                        )));
                    }
                    Err(err) => {
                        return Err(RemoteError::Tunnel(format!(
                            "failed reading cloudflared stderr: {err}"
                        )));
                    }
                }
            }
        })
        .await;

        let public_url = match discovered {
            Ok(Ok(url)) => url,
            Ok(Err(err)) => {
                let _ = child.start_kill();
                let _ = tokio::time::timeout(CHILD_STOP_TIMEOUT, child.wait()).await;
                return Err(err);
            }
            Err(_) => {
                let _ = child.start_kill();
                let _ = tokio::time::timeout(CHILD_STOP_TIMEOUT, child.wait()).await;
                let summary = join_stderr_summary(&recent);
                return Err(RemoteError::Tunnel(format!(
                    "timed out waiting for cloudflared quick tunnel URL after {}s{summary}",
                    self.startup_timeout.as_secs()
                )));
            }
        };

        // Keep draining stderr in the background so the pipe buffer never stalls cloudflared.
        let drain_task = tokio::spawn(drain_reader_loop(reader, None, None));

        Ok(TunnelHandle {
            driver: self.name(),
            public_url,
            shutdown: Some(TunnelShutdown::Child {
                child: Box::new(child),
                drain_task: Some(drain_task),
            }),
        })
    }
}

/// No-subprocess driver for users running their own HTTPS reverse proxy (Caddy, Nginx, ngrok).
#[derive(Debug, Clone)]
pub struct ExternalByoDriver {
    public_url: String,
}

impl ExternalByoDriver {
    #[must_use]
    pub fn new(public_url: impl Into<String>) -> Self {
        Self {
            public_url: public_url.into(),
        }
    }
}

#[async_trait]
impl TunnelDriver for ExternalByoDriver {
    fn name(&self) -> &'static str {
        "external"
    }

    async fn start(&self, local_port: u16) -> Result<TunnelHandle, RemoteError> {
        validate_local_port(local_port)?;
        let public_url = validate_https_public_url(&self.public_url)?;
        Ok(TunnelHandle {
            driver: self.name(),
            public_url,
            shutdown: None,
        })
    }
}

/// Constructs the configured [`TunnelDriver`] from [`TunnelConfig`], or `Ok(None)` when disabled.
pub fn build_tunnel_driver(
    config: &TunnelConfig,
    vault: Arc<dyn SecretStore>,
) -> Result<Option<Arc<dyn TunnelDriver>>, RemoteError> {
    match config.driver {
        TunnelDriverKind::None => Ok(None),
        TunnelDriverKind::Tailscale => Ok(Some(Arc::new(TailscaleFunnelDriver::new()))),
        TunnelDriverKind::CloudflaredQuick => Ok(Some(Arc::new(CloudflaredDriver::quick()))),
        TunnelDriverKind::CloudflaredNamed => {
            let token_ref = config.cloudflare_token.as_deref().ok_or_else(|| {
                RemoteError::Tunnel(
                    "tunnel.cloudflare_token is required when driver = 'cloudflared_named'".into(),
                )
            })?;
            validate_cloudflared_token_ref(token_ref)?;
            let public_url = validate_https_public_url(&config.public_url)?;
            Ok(Some(Arc::new(CloudflaredDriver::named(
                token_ref, public_url, vault,
            ))))
        }
        TunnelDriverKind::External => {
            let public_url = validate_https_public_url(&config.public_url)?;
            Ok(Some(Arc::new(ExternalByoDriver::new(public_url))))
        }
    }
}

async fn run_command_bounded(
    binary: &PathBuf,
    args: &[&str],
    timeout: Duration,
    context_label: &str,
) -> Result<String, RemoteError> {
    let mut cmd = Command::new(binary);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let output = tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| {
            RemoteError::Tunnel(format!(
                "{context_label} command timed out after {}s",
                timeout.as_secs()
            ))
        })?
        .map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                RemoteError::Tunnel(format!(
                    "{context_label} binary not found; install it or choose another tunnel driver"
                ))
            } else {
                RemoteError::Tunnel(format!("failed to run {context_label}: {err}"))
            }
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = sanitize_short_message(stderr.trim());
        let suffix = if detail.is_empty() {
            String::new()
        } else {
            format!(": {detail}")
        };
        return Err(RemoteError::Tunnel(format!(
            "{context_label} exited with {}{suffix}",
            output.status
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

async fn drain_stderr_loop(
    stderr: ChildStderr,
    secret_to_scrub: Option<Zeroizing<String>>,
    early_tx: Option<tokio::sync::mpsc::Sender<String>>,
) {
    let reader = BufReader::new(stderr);
    drain_reader_loop(reader, secret_to_scrub, early_tx).await;
}

async fn drain_reader_loop<R: AsyncRead + Unpin>(
    mut reader: BufReader<R>,
    mut secret_to_scrub: Option<Zeroizing<String>>,
    mut early_tx: Option<tokio::sync::mpsc::Sender<String>>,
) {
    let mut line_buf = Zeroizing::new(Vec::new());
    loop {
        let read_result = if let Some(ref tx) = early_tx {
            tokio::select! {
                biased;
                () = tx.closed() => {
                    early_tx = None;
                    secret_to_scrub = None;
                    line_buf = Zeroizing::new(Vec::new());
                    continue;
                }
                res = read_bounded_line(&mut reader, &mut line_buf, MAX_READ_LINE_BYTES) => res,
            }
        } else {
            read_bounded_line(&mut reader, &mut line_buf, MAX_READ_LINE_BYTES).await
        };

        let Ok(true) = read_result else {
            break;
        };

        if let Some(ref tx) = early_tx {
            if tx.is_closed() {
                early_tx = None;
                secret_to_scrub = None;
                line_buf = Zeroizing::new(Vec::new());
                continue;
            }
            let mut line = Zeroizing::new(String::from_utf8_lossy(&line_buf).into_owned());
            if let Some(ref secret) = secret_to_scrub {
                if !secret.is_empty() && line.contains(secret.as_str()) {
                    let scrubbed = line.replace(secret.as_str(), "[REDACTED]");
                    *line = scrubbed;
                }
            }
            if tx.try_send(sanitize_short_message(&line)).is_err() && tx.is_closed() {
                early_tx = None;
                secret_to_scrub = None;
                line_buf = Zeroizing::new(Vec::new());
            }
        }
    }
}

async fn read_bounded_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<bool> {
    buf.clear();
    let mut limited = reader.take((max_bytes as u64).saturating_add(1));
    let n = limited.read_until(b'\n', buf).await?;
    if n == 0 {
        return Ok(false);
    }
    // If a single line exceeded max_bytes without a newline, discard strictly through that line's '\n'.
    if buf.len() > max_bytes && buf.last() != Some(&b'\n') {
        buf.truncate(max_bytes);
        loop {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                break;
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                reader.consume(pos + 1);
                break;
            }
            let len = available.len();
            reader.consume(len);
        }
    }
    Ok(true)
}

fn sanitize_short_message(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !c.is_control() || c == ' ')
        .take(MAX_STDERR_LINE_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

fn push_capped_line(buf: &mut VecDeque<String>, line: &str) {
    let sanitized = sanitize_short_message(line);
    if sanitized.is_empty() {
        return;
    }
    if buf.len() >= MAX_STDERR_LINES {
        buf.pop_front();
    }
    buf.push_back(sanitized);
}

fn join_stderr_summary(buf: &VecDeque<String>) -> String {
    if buf.is_empty() {
        return String::new();
    }
    let joined = buf.iter().cloned().collect::<Vec<_>>().join(" | ");
    format!(" (stderr: {joined})")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use vaulty_core::config::TunnelDriverKind;
    use vaulty_vault::{InMemorySecretStore, SecretNamespace};

    #[test]
    fn external_url_validation_accepts_clean_https_and_rejects_unsafe_urls() {
        assert_eq!(
            validate_https_public_url("https://mcp.example.com").unwrap(),
            "https://mcp.example.com"
        );
        assert_eq!(
            validate_https_public_url("https://MCP.Example.com/").unwrap(),
            "https://mcp.example.com"
        );
        assert_eq!(
            validate_https_public_url("https://mcp.example.com:8443").unwrap(),
            "https://mcp.example.com:8443"
        );

        for bad in [
            "",
            "http://mcp.example.com",
            "https://user:pass@mcp.example.com",
            "https://user@mcp.example.com",
            "https://mcp.example.com/subpath",
            "https://mcp.example.com?foo=bar",
            "https://mcp.example.com#frag",
            "https://mcp.example.com\\evil",
            "ftp://mcp.example.com",
            " https://mcp.example.com",
        ] {
            assert!(
                validate_https_public_url(bad).is_err(),
                "expected URL to be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn trycloudflare_url_parser_validates_strictly() {
        assert_eq!(
            validate_trycloudflare_url("https://abc-123.trycloudflare.com").unwrap(),
            "https://abc-123.trycloudflare.com"
        );
        assert_eq!(
            extract_trycloudflare_url_from_line(
                "2026-12-26T12:00:00Z INF |  https://brave-fox-42.trycloudflare.com  |"
            ),
            Some("https://brave-fox-42.trycloudflare.com".to_string())
        );
        assert_eq!(
            extract_trycloudflare_url_from_line("INF Visit https://quick-name.trycloudflare.com."),
            Some("https://quick-name.trycloudflare.com".to_string())
        );

        for bad in [
            "http://abc-123.trycloudflare.com",
            "https://evil.com",
            "https://trycloudflare.com",
            "https://a.b.trycloudflare.com",
            "https://abc-123.trycloudflare.com@evil.com",
            "https://abc-123.trycloudflare.com.evil.com",
            "https://-bad.trycloudflare.com",
            "https://bad-.trycloudflare.com",
            "https://abc-123.trycloudflare.com:8443",
            "https://abc-123.trycloudflare.com/path",
            "https://evil.com/abc-123.trycloudflare.com",
        ] {
            assert!(
                validate_trycloudflare_url(bad).is_err(),
                "expected trycloudflare URL to be rejected: {bad:?}"
            );
            assert!(
                extract_trycloudflare_url_from_line(&format!("INF {bad}")).is_none(),
                "expected stderr line to reject URL: {bad:?}"
            );
        }
    }

    #[test]
    fn named_tunnel_rejects_plaintext_tokens_and_user_namespace_refs() {
        let store = Arc::new(InMemorySecretStore::unlocked());
        let plaintext = "eyJhIjoiMTIzNDU2Nzg5MCIsInQiOiJhYmNkZWYifQ==";
        store
            .set(
                SecretNamespace::User,
                "my_token",
                Zeroizing::new("user-secret".into()),
            )
            .unwrap();

        for bad in [
            "",
            plaintext,
            "secret://user/my_token",
            "secret://infra/",
            "prefix secret://infra/cf_token",
            "secret://infra/cf_token secret://user/my_token",
            "secret://infra/cf_token extra",
        ] {
            let err = validate_cloudflared_token_ref(bad).unwrap_err();
            assert!(
                !err.to_string().contains(plaintext),
                "error leaked plaintext token: {err}"
            );
            let driver = CloudflaredDriver::named(bad, "https://tunnel.example.com", store.clone());
            let build_err = driver.build_command(4173).unwrap_err();
            assert!(
                !build_err.to_string().contains(plaintext),
                "build error leaked plaintext token: {build_err}"
            );
        }

        assert!(validate_cloudflared_token_ref("secret://infra/cloudflare_tunnel_token").is_ok());
    }

    #[test]
    fn named_tunnel_passes_token_strictly_via_env_and_never_in_argv_or_debug() {
        let secret_token = "cf-secret-token-never-in-argv-987654";
        let store = Arc::new(InMemorySecretStore::unlocked());
        store
            .set(
                SecretNamespace::Infra,
                "cf_token",
                Zeroizing::new(secret_token.into()),
            )
            .unwrap();

        let driver =
            CloudflaredDriver::named("secret://infra/cf_token", "https://mcp.example.com", store);
        let dbg = format!("{driver:?}");
        assert!(!dbg.contains(secret_token));

        let spec = driver.build_command(4173).unwrap();
        assert_eq!(spec.public_url.as_deref(), Some("https://mcp.example.com"));
        assert_eq!(
            spec.secret_token.as_deref().map(String::as_str),
            Some(secret_token)
        );

        let std_cmd = spec.command.as_std();
        let args: Vec<String> = std_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args, vec!["tunnel", "--no-autoupdate", "run"]);
        assert!(!args.iter().any(|a| a.contains("--token")));
        assert!(!args.iter().any(|a| a.contains(secret_token)));

        let env_token = std_cmd
            .get_envs()
            .find(|(k, _)| *k == "TUNNEL_TOKEN")
            .and_then(|(_, v)| v)
            .map(|v| v.to_string_lossy().into_owned());
        assert_eq!(env_token.as_deref(), Some(secret_token));
    }

    #[test]
    fn tailscale_status_json_parser_extracts_dns_name_cleanly() {
        let ok_json = r#"{
            "BackendState": "Running",
            "Self": { "DNSName": "my-macbook.tail12345.ts.net." }
        }"#;
        assert_eq!(
            parse_tailscale_dns_name(ok_json).unwrap(),
            "https://my-macbook.tail12345.ts.net"
        );

        let minimal_json = r#"{"Self":{"DNSName":"box.ts.net"}}"#;
        assert_eq!(
            parse_tailscale_dns_name(minimal_json).unwrap(),
            "https://box.ts.net"
        );

        let stopped_json = r#"{
            "BackendState": "NeedsLogin",
            "Self": { "DNSName": "my-macbook.tail12345.ts.net." }
        }"#;
        assert!(parse_tailscale_dns_name(stopped_json).is_err());

        let missing_dns = r#"{"BackendState":"Running","Self":{}}"#;
        assert!(parse_tailscale_dns_name(missing_dns).is_err());

        assert!(parse_tailscale_dns_name("not json").is_err());
    }

    #[tokio::test]
    async fn external_byo_driver_validates_https_url_and_rejects_http_or_userinfo() {
        let ok_driver = ExternalByoDriver::new("https://mcp.example.com/");
        let handle = ok_driver.start(4173).await.unwrap();
        assert_eq!(handle.driver(), "external");
        assert_eq!(handle.public_url(), "https://mcp.example.com");
        handle.stop().await;

        assert!(ExternalByoDriver::new("http://mcp.example.com")
            .start(4173)
            .await
            .is_err());
        assert!(ExternalByoDriver::new("https://user:pass@mcp.example.com")
            .start(4173)
            .await
            .is_err());
    }

    #[test]
    fn build_tunnel_driver_maps_all_config_kinds() {
        let store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::unlocked());
        assert!(build_tunnel_driver(&TunnelConfig::default(), store.clone())
            .unwrap()
            .is_none());

        let ts = TunnelConfig {
            driver: TunnelDriverKind::Tailscale,
            ..TunnelConfig::default()
        };
        assert_eq!(
            build_tunnel_driver(&ts, store.clone())
                .unwrap()
                .unwrap()
                .name(),
            "tailscale"
        );

        let quick = TunnelConfig {
            driver: TunnelDriverKind::CloudflaredQuick,
            ..TunnelConfig::default()
        };
        assert_eq!(
            build_tunnel_driver(&quick, store.clone())
                .unwrap()
                .unwrap()
                .name(),
            "cloudflared_quick"
        );

        let named = TunnelConfig {
            driver: TunnelDriverKind::CloudflaredNamed,
            public_url: "https://mcp.example.com".into(),
            cloudflare_token: Some("secret://infra/cf".into()),
            ..TunnelConfig::default()
        };
        assert_eq!(
            build_tunnel_driver(&named, store.clone())
                .unwrap()
                .unwrap()
                .name(),
            "cloudflared_named"
        );

        let ext = TunnelConfig {
            driver: TunnelDriverKind::External,
            public_url: "https://byo.example.com".into(),
            ..TunnelConfig::default()
        };
        assert_eq!(
            build_tunnel_driver(&ext, store).unwrap().unwrap().name(),
            "external"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fake_scripts_exercise_cloudflared_quick_named_and_tailscale_lifecycle() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();

        // 1. Fake cloudflared scripts for quick & named modes (isolated atomic capture files)
        let quick_script = dir.path().join("fake-cloudflared-quick");
        let quick_body = r#"#!/bin/sh
if [ "$1" = "tunnel" ] && [ "$2" = "--no-autoupdate" ] && [ "$3" = "--url" ]; then
  echo "2026-12-26T00:00:00Z INF |  https://demo-quick-77.trycloudflare.com  |" >&2
fi
sleep 10
"#;
        std::fs::write(&quick_script, quick_body).unwrap();
        std::fs::set_permissions(&quick_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let quick_driver = CloudflaredDriver::quick()
            .with_binary(quick_script)
            .with_startup_timeout(Duration::from_secs(5));
        let quick_handle = quick_driver.start(4173).await.unwrap();
        assert_eq!(
            quick_handle.public_url(),
            "https://demo-quick-77.trycloudflare.com"
        );
        quick_handle.stop().await;

        let out_file = dir.path().join("cf_named_capture.txt");
        let tmp_file = dir.path().join("cf_named_capture.tmp");
        let named_script = dir.path().join("fake-cloudflared-named");
        let named_body = format!(
            r#"#!/bin/sh
{{
  echo "ARGS=$*"
  echo "TOKEN_LEN=${{#TUNNEL_TOKEN}}"
}} > "{tmp}"
mv "{tmp}" "{out}"
sleep 10
"#,
            tmp = tmp_file.display(),
            out = out_file.display()
        );
        std::fs::write(&named_script, named_body).unwrap();
        std::fs::set_permissions(&named_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let secret_token = "super-secret-cf-token-abc";
        let store = Arc::new(InMemorySecretStore::unlocked());
        store
            .set(
                SecretNamespace::Infra,
                "cf_tok",
                Zeroizing::new(secret_token.into()),
            )
            .unwrap();
        let named_driver =
            CloudflaredDriver::named("secret://infra/cf_tok", "https://named.example.com", store)
                .with_binary(named_script);
        let named_handle = named_driver.start(4173).await.unwrap();
        assert_eq!(named_handle.public_url(), "https://named.example.com");
        assert!(!format!("{named_handle:?}").contains(secret_token));
        let captured = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(content) = std::fs::read_to_string(&out_file) {
                    return content;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert!(captured.contains("ARGS=tunnel --no-autoupdate run"));
        assert!(!captured.contains(secret_token));
        assert!(captured.contains(&format!("TOKEN_LEN={}", secret_token.len())));
        named_handle.stop().await;

        // 2. Named tunnel immediate failure scrubs token from stderr error
        let fail_script = dir.path().join("fake-cloudflared-fail");
        let fail_body = "#!/bin/sh\necho \"fatal: bad token $TUNNEL_TOKEN\" >&2\nexit 1\n";
        std::fs::write(&fail_script, fail_body).unwrap();
        std::fs::set_permissions(&fail_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let store2 = Arc::new(InMemorySecretStore::unlocked());
        store2
            .set(
                SecretNamespace::Infra,
                "cf_tok",
                Zeroizing::new(secret_token.into()),
            )
            .unwrap();
        let fail_err =
            CloudflaredDriver::named("secret://infra/cf_tok", "https://named.example.com", store2)
                .with_binary(fail_script)
                .with_early_exit_check(Duration::from_secs(5))
                .start(4173)
                .await
                .unwrap_err();
        assert!(!fail_err.to_string().contains(secret_token));
        assert!(fail_err.to_string().contains("[REDACTED]"));

        // 3. Fake tailscale script capturing start/stop invocations
        let ts_log = dir.path().join("ts_calls.txt");
        let ts_script = dir.path().join("fake-tailscale");
        let ts_body = format!(
            r#"#!/bin/sh
echo "$*" >> "{log}"
if [ "$1" = "status" ] && [ "$2" = "--json" ]; then
  echo '{{"BackendState":"Running","Self":{{"DNSName":"devbox.tail999.ts.net."}}}}'
  exit 0
fi
exit 0
"#,
            log = ts_log.display()
        );
        std::fs::write(&ts_script, ts_body).unwrap();
        std::fs::set_permissions(&ts_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let ts_driver = TailscaleFunnelDriver::with_binary(ts_script);
        let ts_handle = ts_driver.start(4173).await.unwrap();
        assert_eq!(ts_handle.public_url(), "https://devbox.tail999.ts.net");
        ts_handle.stop().await;

        let calls = std::fs::read_to_string(&ts_log).unwrap();
        let lines: Vec<&str> = calls.lines().collect();
        assert_eq!(
            lines,
            vec!["status --json", "funnel --bg 4173", "funnel --bg 4173 off"]
        );

        // 4. Missing tailscale binary reports clear error
        let missing_err = TailscaleFunnelDriver::with_binary(dir.path().join("no-such-tailscale"))
            .start(4173)
            .await
            .unwrap_err();
        assert!(missing_err.to_string().contains("not found"));
    }

    #[tokio::test]
    async fn read_bounded_line_preserves_next_line_after_oversized_line() {
        let mut payload = vec![b'a'; 64];
        payload.extend_from_slice(b"TAIL\nnext-line-intact\n");
        let mut reader = BufReader::new(std::io::Cursor::new(payload));
        let mut buf = Zeroizing::new(Vec::new());

        assert!(read_bounded_line(&mut reader, &mut buf, 16).await.unwrap());
        assert_eq!(buf.len(), 16);
        assert!(buf.iter().all(|&b| b == b'a'));

        assert!(read_bounded_line(&mut reader, &mut buf, 64).await.unwrap());
        assert_eq!(buf.as_slice(), b"next-line-intact\n");

        assert!(!read_bounded_line(&mut reader, &mut buf, 64).await.unwrap());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tunnel_handle_wait_exit_reports_child_crash() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 0.05; exit 42"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let child = cmd.spawn().unwrap();
        let mut handle = TunnelHandle {
            driver: "cloudflared_quick",
            public_url: "https://crash-test.trycloudflare.com".into(),
            shutdown: Some(TunnelShutdown::Child {
                child: Box::new(child),
                drain_task: None,
            }),
        };

        let reason = tokio::time::timeout(Duration::from_secs(2), handle.wait_exit())
            .await
            .unwrap()
            .unwrap();
        assert!(reason.contains("cloudflared_quick"));
        assert!(reason.contains("42"));
    }
}
