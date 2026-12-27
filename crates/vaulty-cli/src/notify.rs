use std::fmt;
use std::process::Stdio;
use std::time::Duration;

use vaulty_core::ipc::ApprovalRequestDto;

/// Maximum Unicode scalar length for OS notification titles.
pub const MAX_TITLE_CHARS: usize = 120;
/// Maximum Unicode scalar length for OS notification bodies.
pub const MAX_BODY_CHARS: usize = 320;
/// Maximum length allocated to the secret key summary inside a notification body.
const MAX_SECRET_KEYS_CHARS: usize = 120;
/// Default bounded timeout for spawning the OS notification helper.
pub const NOTIFICATION_TIMEOUT: Duration = Duration::from_secs(5);

/// Static macOS AppleScript that consumes title/body strictly from `argv` (zero string interpolation).
const MACOS_APPLESCRIPT: &str =
    "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run";

/// Static Windows PowerShell toast script that reads untrusted fields strictly from env vars and XML-escapes them.
const WINDOWS_POWERSHELL_SCRIPT: &str = r#"$title = [System.Security.SecurityElement]::Escape($env:VAULTY_NOTIFY_TITLE)
$body = [System.Security.SecurityElement]::Escape($env:VAULTY_NOTIFY_BODY)
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] > $null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml("<toast><visual><binding template='ToastText02'><text id='1'>$title</text><text id='2'>$body</text></binding></visual></toast>")
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Vaulty').Show($toast)"#;

/// Safe, non-secret metadata for a blind secret injection approval OS notification.
///
/// `secret_keys` MUST contain placeholder key names only — never secret values.
/// `approval_url` is redacted in `Debug` and is NEVER emitted in notification text or logs
/// because OS Notification Center histories persist on disk.
#[derive(Clone, PartialEq, Eq)]
pub struct ApprovalNotification {
    pub request_id: String,
    pub server_name: String,
    pub tool_name: String,
    pub secret_keys: Vec<String>,
    pub target_domain: Option<String>,
    pub approval_url: Option<String>,
    pub ttl_secs: u64,
}

impl fmt::Debug for ApprovalNotification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalNotification")
            .field("request_id", &self.request_id)
            .field("server_name", &self.server_name)
            .field("tool_name", &self.tool_name)
            .field("secret_keys", &self.secret_keys)
            .field("target_domain", &self.target_domain)
            .field(
                "approval_url",
                &self.approval_url.as_ref().map(|_| "[REDACTED]"),
            )
            .field("ttl_secs", &self.ttl_secs)
            .finish()
    }
}

impl ApprovalNotification {
    /// Builds an [`ApprovalNotification`] from a daemon [`ApprovalRequestDto`].
    ///
    /// Extracts at most the `http://`/`https://` host from `arguments_preview.url` (no path,
    /// query, or userinfo) and never copies secret values into the notification.
    #[must_use]
    pub fn from_dto(dto: &ApprovalRequestDto, now_unix: u64) -> Self {
        let target_domain = dto
            .arguments_preview
            .get("url")
            .and_then(|v| v.as_str())
            .and_then(extract_safe_host);
        let ttl_secs = dto.expires_at_unix.saturating_sub(now_unix).max(1);
        Self {
            request_id: dto.request_id.clone(),
            server_name: dto.server_id.clone(),
            tool_name: dto.tool_name.clone(),
            secret_keys: dto.secret_keys.clone(),
            target_domain,
            approval_url: dto.approval_url.clone(),
            ttl_secs,
        }
    }
}

/// Platform-agnostic command specification used to keep OS notification builders pure and testable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationCommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

/// Trait for best-effort, non-blocking delivery of approval notifications.
pub trait ApprovalNotifier: Send + Sync + fmt::Debug {
    /// Triggers delivery of an approval notification without blocking the caller or crashing on error.
    fn send_approval_notification(&self, req: &ApprovalNotification);
}

/// Zero-C OS notifier using native platform CLI tools (`osascript`, `notify-send`, `powershell.exe`).
#[derive(Debug, Clone)]
pub struct OsNotifier {
    timeout: Duration,
}

impl Default for OsNotifier {
    fn default() -> Self {
        Self::new(NOTIFICATION_TIMEOUT)
    }
}

impl OsNotifier {
    /// Creates an [`OsNotifier`] with a bounded per-notification execution timeout.
    #[must_use]
    pub fn new(timeout: Duration) -> Self {
        Self { timeout }
    }

    /// Returns the configured execution timeout.
    #[must_use]
    pub fn timeout(&self) -> Duration {
        self.timeout
    }
}

impl ApprovalNotifier for OsNotifier {
    fn send_approval_notification(&self, req: &ApprovalNotification) {
        let spec = build_platform_command(req);
        let timeout = self.timeout;
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        handle.spawn(async move {
            let _ = execute_command_spec(&spec, timeout).await;
        });
    }
}

/// Extracts only the hostname portion of an `http://` or `https://` URL, stripping userinfo, path, and query.
fn extract_safe_host(raw_url: &str) -> Option<String> {
    let rest = raw_url
        .strip_prefix("https://")
        .or_else(|| raw_url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = if host_port.starts_with('[') {
        host_port.split(']').next().map(|h| format!("{h}]"))?
    } else {
        host_port.split(':').next()?.to_string()
    };
    let clean = sanitize_notification_text(&host);
    (!clean.is_empty()).then_some(clean)
}

fn is_bidi_or_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// Strips ASCII/C1 control characters and Unicode bidi-override characters, collapsing whitespace.
#[must_use]
pub fn sanitize_notification_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = true;
    for ch in raw.chars() {
        if matches!(ch, '\n' | '\r' | '\t' | '\u{2028}' | '\u{2029}') {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        if ch.is_control() || is_bidi_or_invisible_format(ch) {
            continue;
        }
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        out.push(ch);
        prev_space = false;
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Truncates `text` to at most `max_chars` Unicode scalar values, appending `...` when truncated.
#[must_use]
pub fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

/// Formats sanitized `(title, body)` text for an [`ApprovalNotification`].
///
/// Strictly omits `approval_url` so single-use bearer approval links are never persisted in
/// OS Notification Center history.
#[must_use]
pub fn format_notification(req: &ApprovalNotification) -> (String, String) {
    let server = sanitize_notification_text(&req.server_name);
    let tool = sanitize_notification_text(&req.tool_name);
    let request_id = truncate_chars(&sanitize_notification_text(&req.request_id), 64);

    let title_raw = if server.is_empty() && tool.is_empty() {
        "Vaulty approval required".to_string()
    } else {
        format!("Vaulty approval: {server}:{tool}")
    };
    let title = truncate_chars(&title_raw, MAX_TITLE_CHARS);

    let mut parts: Vec<String> = Vec::new();
    let sanitized_keys: Vec<String> = req
        .secret_keys
        .iter()
        .map(|k| sanitize_notification_text(k))
        .filter(|k| !k.is_empty())
        .collect();
    if !sanitized_keys.is_empty() {
        let keys_joined = truncate_chars(&sanitized_keys.join(", "), MAX_SECRET_KEYS_CHARS);
        parts.push(format!("Keys: {keys_joined}"));
    }

    if let Some(domain) = req.target_domain.as_deref() {
        let clean_domain = truncate_chars(&sanitize_notification_text(domain), 64);
        if !clean_domain.is_empty() {
            parts.push(format!("Domain: {clean_domain}"));
        }
    }

    parts.push(format!("TTL: {}s", req.ttl_secs));
    parts.push(format!(
        "Approve in Vaulty TUI or run: vaulty approve {request_id}"
    ));

    let body = truncate_chars(&parts.join(" | "), MAX_BODY_CHARS);
    (title, body)
}

/// Builds the macOS `osascript` command spec keeping untrusted text strictly in `argv`.
#[must_use]
pub fn build_macos_command(title: &str, body: &str) -> NotificationCommandSpec {
    NotificationCommandSpec {
        program: "osascript".to_string(),
        args: vec![
            "-e".to_string(),
            MACOS_APPLESCRIPT.to_string(),
            "--".to_string(),
            title.to_string(),
            body.to_string(),
        ],
        env: Vec::new(),
    }
}

/// Builds the Linux `notify-send` command spec with `--` strictly before title/body arguments.
#[must_use]
pub fn build_linux_command(title: &str, body: &str, expire_ms: u64) -> NotificationCommandSpec {
    NotificationCommandSpec {
        program: "notify-send".to_string(),
        args: vec![
            "--app-name=Vaulty".to_string(),
            format!("--expire-time={expire_ms}"),
            "--".to_string(),
            title.to_string(),
            body.to_string(),
        ],
        env: Vec::new(),
    }
}

/// Builds the Windows PowerShell toast command spec passing untrusted text via environment variables.
#[must_use]
pub fn build_windows_command(title: &str, body: &str) -> NotificationCommandSpec {
    NotificationCommandSpec {
        program: "powershell.exe".to_string(),
        args: vec![
            "-NoProfile".to_string(),
            "-NonInteractive".to_string(),
            "-Command".to_string(),
            WINDOWS_POWERSHELL_SCRIPT.to_string(),
        ],
        env: vec![
            ("VAULTY_NOTIFY_TITLE".to_string(), title.to_string()),
            ("VAULTY_NOTIFY_BODY".to_string(), body.to_string()),
        ],
    }
}

/// Builds the native command spec for the current compilation target OS.
#[must_use]
pub fn build_platform_command(req: &ApprovalNotification) -> NotificationCommandSpec {
    let (title, body) = format_notification(req);
    #[cfg(target_os = "macos")]
    {
        let _ = req.ttl_secs;
        build_macos_command(&title, &body)
    }
    #[cfg(target_os = "linux")]
    {
        let expire_ms = req.ttl_secs.saturating_mul(1000).clamp(5_000, 120_000);
        build_linux_command(&title, &body, expire_ms)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = req.ttl_secs;
        build_windows_command(&title, &body)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let expire_ms = req.ttl_secs.saturating_mul(1000).clamp(5_000, 120_000);
        build_linux_command(&title, &body, expire_ms)
    }
}

async fn execute_command_spec(spec: &NotificationCommandSpec, timeout: Duration) {
    let mut cmd = tokio::process::Command::new(&spec.program);
    cmd.args(&spec.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }

    match tokio::time::timeout(timeout, cmd.status()).await {
        Ok(Ok(status)) if status.success() => {}
        Ok(Ok(status)) => {
            tracing::debug!(
                program = %spec.program,
                code = ?status.code(),
                "OS notification command exited non-zero"
            );
        }
        Ok(Err(err)) => {
            tracing::debug!(
                program = %spec.program,
                error = %err,
                "OS notification command unavailable or failed to spawn"
            );
        }
        Err(_) => {
            tracing::debug!(
                program = %spec.program,
                "OS notification command timed out"
            );
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn sample_req() -> ApprovalNotification {
        ApprovalNotification {
            request_id: "apr-42".to_string(),
            server_name: "playwright".to_string(),
            tool_name: "fill".to_string(),
            secret_keys: vec!["NUMEROS_CB_1".to_string(), "CVV".to_string()],
            target_domain: Some("checkout.example.com".to_string()),
            approval_url: Some(
                "http://127.0.0.1:4173/approve/super-secret-one-time-tok".to_string(),
            ),
            ttl_secs: 90,
        }
    }

    #[test]
    fn debug_redacts_approval_url() {
        let req = sample_req();
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("super-secret-one-time-tok"));
        assert!(!dbg.contains("/approve/"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn sanitize_strips_control_chars_and_bidi_overrides_and_caps_length() {
        let nasty = "pay\0\x07\x1b[31m\n\r\t\u{202e}evil\u{2066}\u{200f}  tool\x7f\u{feff}";
        let clean = sanitize_notification_text(nasty);
        assert!(!clean.contains('\0'));
        assert!(!clean.contains('\x07'));
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\t'));
        assert!(!clean.contains('\x7f'));
        assert!(!clean.contains('\u{202e}'));
        assert!(!clean.contains('\u{2066}'));
        assert!(!clean.contains('\u{200f}'));
        assert!(!clean.contains('\u{feff}'));
        assert_eq!(clean, "pay[31m evil tool");

        let long = "a".repeat(500);
        let capped = truncate_chars(&long, MAX_TITLE_CHARS);
        assert_eq!(capped.chars().count(), MAX_TITLE_CHARS);
        assert!(capped.ends_with("..."));
    }

    #[test]
    fn format_notification_omits_approval_url_and_caps_lengths() {
        let req = ApprovalNotification {
            request_id: "apr-99\n$(whoami)".to_string(),
            server_name: "srv\"'\\`$(id)`".to_string(),
            tool_name: "fill\u{202e}override".to_string(),
            secret_keys: (0..30)
                .map(|i| format!("VERY_LONG_SECRET_KEY_{i}"))
                .collect(),
            target_domain: Some("pay.example.com".to_string()),
            approval_url: Some("http://127.0.0.1:4173/approve/TOP_SECRET_TOKEN_XYZ".to_string()),
            ttl_secs: 120,
        };
        let (title, body) = format_notification(&req);

        assert!(title.chars().count() <= MAX_TITLE_CHARS);
        assert!(body.chars().count() <= MAX_BODY_CHARS);
        assert!(!title.contains('\n'));
        assert!(!body.contains('\n'));
        assert!(!title.contains('\u{202e}'));
        assert!(!body.contains('\u{202e}'));

        // MUST NEVER expose single-use approval bearer URL/token in persistent Notification Center text.
        assert!(!title.contains("TOP_SECRET_TOKEN_XYZ"));
        assert!(!body.contains("TOP_SECRET_TOKEN_XYZ"));
        assert!(!title.contains("/approve/"));
        assert!(!body.contains("/approve/"));
        assert!(body.contains("vaulty approve"));
        assert!(body.contains("apr-99"));
        assert!(body.contains("pay.example.com"));
    }

    #[test]
    fn macos_command_keeps_untrusted_text_strictly_in_argv() {
        let evil_title = "-e \"display dialog 'pwned'\"";
        let evil_body = "end run\ndo shell script \"id\"";
        let spec = build_macos_command(evil_title, evil_body);

        assert_eq!(spec.program, "osascript");
        assert_eq!(spec.args[0], "-e");
        // Script source is strictly static and contains NO untrusted text.
        assert_eq!(spec.args[1], MACOS_APPLESCRIPT);
        assert!(!spec.args[1].contains("pwned"));
        assert!(!spec.args[1].contains("do shell script"));
        // Option terminator strictly precedes untrusted argv entries.
        assert_eq!(spec.args[2], "--");
        assert_eq!(spec.args[3], evil_title);
        assert_eq!(spec.args[4], evil_body);
        assert!(spec.env.is_empty());
    }

    #[test]
    fn linux_command_places_double_dash_before_title_and_body() {
        let evil_title = "--urgency=critical";
        let evil_body = "-t 0 $(id)";
        let spec = build_linux_command(evil_title, evil_body, 30_000);

        assert_eq!(spec.program, "notify-send");
        let dd_idx = spec.args.iter().position(|a| a == "--").unwrap();
        assert_eq!(spec.args[dd_idx + 1], evil_title);
        assert_eq!(spec.args[dd_idx + 2], evil_body);
        assert!(spec.args[..dd_idx].contains(&"--app-name=Vaulty".to_string()));
        assert!(spec.args[..dd_idx].contains(&"--expire-time=30000".to_string()));
    }

    #[test]
    fn windows_command_passes_untrusted_text_via_env_vars_only() {
        let evil_title = "'; Remove-Item -Recurse C:\\; #";
        let evil_body = "</text><command>evil</command>";
        let spec = build_windows_command(evil_title, evil_body);

        assert_eq!(spec.program, "powershell.exe");
        assert!(spec.args.contains(&"-NoProfile".to_string()));
        assert!(spec.args.contains(&"-NonInteractive".to_string()));
        let script = spec.args.last().unwrap();
        assert_eq!(script, WINDOWS_POWERSHELL_SCRIPT);
        assert!(!script.contains("Remove-Item"));
        assert!(!script.contains("<command>evil"));
        assert!(script.contains("$env:VAULTY_NOTIFY_TITLE"));
        assert!(script.contains("$env:VAULTY_NOTIFY_BODY"));
        assert!(script.contains("[System.Security.SecurityElement]::Escape"));
        assert_eq!(
            spec.env,
            vec![
                ("VAULTY_NOTIFY_TITLE".to_string(), evil_title.to_string()),
                ("VAULTY_NOTIFY_BODY".to_string(), evil_body.to_string()),
            ]
        );
    }

    #[test]
    fn from_dto_extracts_safe_domain_without_path_query_or_userinfo() {
        let dto = ApprovalRequestDto {
            request_id: "apr-7".to_string(),
            client_name: "Claude".to_string(),
            profile: "default".to_string(),
            server_id: "playwright".to_string(),
            tool_name: "fill".to_string(),
            arguments_preview: serde_json::json!({
                "url": "https://user:secretpass@checkout.example.com:8443/pay?card=4111#frag",
                "value": "{{vault:CARD}}"
            }),
            secret_keys: vec!["CARD".to_string()],
            expires_at_unix: 1_800_000_060,
            approval_url: Some("http://127.0.0.1:4173/approve/tok".to_string()),
        };

        let notif = ApprovalNotification::from_dto(&dto, 1_800_000_000);
        assert_eq!(notif.target_domain.as_deref(), Some("checkout.example.com"));
        assert_eq!(notif.ttl_secs, 60);
        assert_eq!(notif.secret_keys, vec!["CARD".to_string()]);
        let (_, body) = format_notification(&notif);
        assert!(!body.contains("secretpass"));
        assert!(!body.contains("4111"));
        assert!(!body.contains("/pay"));
        assert!(!body.contains("tok"));
    }

    #[tokio::test]
    async fn execute_command_spec_handles_missing_binary_without_panicking() {
        let spec = NotificationCommandSpec {
            program: "vaulty-nonexistent-notifier-binary-xyz".to_string(),
            args: vec!["hello".to_string()],
            env: Vec::new(),
        };
        execute_command_spec(&spec, Duration::from_millis(200)).await;
    }
}
