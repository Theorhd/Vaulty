use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use zeroize::Zeroizing;

/// Zeroizing secret string whose `Debug` output is always `[REDACTED]` and
/// which never implements `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedString(Zeroizing<String>);

impl RedactedString {
    /// Wraps a secret string so it is zeroized on drop and redacted in `Debug`.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Exposes the underlying secret string slice for controlled internal use.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for RedactedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Serialize for RedactedString {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.as_str().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RedactedString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self(Zeroizing::new(String::deserialize(deserializer)?)))
    }
}

/// Returns `true` if `hash` is exactly 64 lowercase hexadecimal characters (SHA-256 digest).
#[must_use]
pub fn is_valid_sha256_hex(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    Status,
    ListServers,
    ToggleServer {
        name: String,
        enabled: bool,
    },
    RestartServer {
        name: String,
    },
    ReloadConfig,
    StartPairing {
        profile: String,
        ttl_secs: u64,
    },
    ListCloudClients,
    RevokeCloudClient {
        client_id: String,
    },
    RegisterLocalToken {
        client_id: String,
        profile: String,
        token_hash: String,
    },
    RevokeLocalTokens {
        client_id: String,
    },
    RevokeLocalTokenHash {
        client_id: String,
        token_hash: String,
    },
    PruneLocalTokens {
        client_id: String,
        keep_token_hash: String,
    },
    ListPendingApprovals,
    ResolveApproval {
        request_id: String,
        decision: ApprovalDecision,
    },
    ListSecrets,
    SetSecret {
        namespace: String,
        key: String,
        value: RedactedString,
    },
    DeleteSecret {
        namespace: String,
        key: String,
    },
    GetAuditLog {
        limit: usize,
    },
    LockVault,
    UnlockVault {
        passphrase: Option<RedactedString>,
    },
    ListAssets {
        #[serde(default)]
        kind: Option<crate::config::AssetKind>,
        #[serde(default)]
        scope: Option<crate::config::AssetScope>,
        #[serde(default)]
        client: Option<String>,
    },
    ShowAsset {
        id: String,
        #[serde(default)]
        include_files: bool,
        #[serde(default)]
        cat_file: Option<String>,
        #[serde(default)]
        reveal_sensitive: bool,
    },
    AssetStatus {
        #[serde(default)]
        id: Option<String>,
        #[serde(default)]
        kind: Option<crate::config::AssetKind>,
        #[serde(default)]
        client: Option<String>,
        #[serde(default)]
        project: Option<String>,
    },
    AddAsset {
        id: String,
        source_path: String,
        #[serde(default)]
        kind: Option<crate::config::AssetKind>,
        #[serde(default)]
        scope: crate::config::AssetScope,
        #[serde(default)]
        clients: Vec<String>,
        #[serde(default)]
        targets: Vec<String>,
        #[serde(default)]
        projects: Vec<String>,
        #[serde(default)]
        description: String,
        #[serde(default)]
        tags: Vec<String>,
        #[serde(default)]
        sensitive: bool,
        #[serde(default)]
        allow_secrets: bool,
        #[serde(default)]
        overwrite: bool,
    },
    ImportAssets {
        #[serde(default)]
        clients: Vec<String>,
        #[serde(default)]
        kinds: Vec<crate::config::AssetKind>,
        #[serde(default)]
        project: Option<String>,
        #[serde(default)]
        prefer: Option<String>,
        #[serde(default)]
        dry_run: bool,
        #[serde(default)]
        allow_secrets: bool,
    },
    SyncAssets {
        #[serde(default)]
        id: Option<String>,
        #[serde(default)]
        kind: Option<crate::config::AssetKind>,
        #[serde(default)]
        clients: Vec<String>,
        #[serde(default)]
        project: Option<String>,
        #[serde(default)]
        all_projects: bool,
        #[serde(default)]
        dry_run: bool,
        #[serde(default)]
        force: bool,
        #[serde(default)]
        prune: bool,
    },
    PullAsset {
        id: String,
        from: String,
        #[serde(default)]
        project: Option<String>,
        #[serde(default)]
        dry_run: bool,
        #[serde(default)]
        allow_secrets: bool,
    },
    UninstallAsset {
        id: String,
        #[serde(default)]
        clients: Vec<String>,
        #[serde(default)]
        project: Option<String>,
        #[serde(default)]
        dry_run: bool,
    },
    RemoveAsset {
        id: String,
        #[serde(default)]
        uninstall: bool,
    },
    ToggleAsset {
        id: String,
        enabled: bool,
    },
    SubscribeEvents,
    Shutdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    ApproveOnce,
    ApproveSession,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerRuntimeState {
    Stopped,
    Starting,
    Ready,
    Degraded,
    Failed,
    Stopping,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerStatusSnapshot {
    pub name: String,
    pub enabled: bool,
    pub state: ServerRuntimeState,
    pub tool_count: usize,
    pub avg_latency_ms: Option<u64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelStatusSnapshot {
    pub active: bool,
    pub driver: String,
    pub public_url: Option<String>,
    pub profile: String,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatusSnapshot {
    pub pid: u32,
    pub vault_unlocked: bool,
    pub http_bind: String,
    pub tunnel: TunnelStatusSnapshot,
    pub pending_approvals: usize,
    pub servers: Vec<ServerStatusSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingSessionDto {
    pub pin: RedactedString,
    pub public_mcp_url: Option<String>,
    pub profile: String,
    pub expires_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudClientSummary {
    pub client_id: String,
    pub client_name: String,
    pub profile: String,
    pub created_at_unix: u64,
    pub last_used_unix: Option<u64>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalRequestDto {
    pub request_id: String,
    pub client_name: String,
    pub profile: String,
    pub server_id: String,
    pub tool_name: String,
    pub arguments_preview: Value,
    pub secret_keys: Vec<String>,
    pub expires_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_url: Option<String>,
}

impl fmt::Debug for ApprovalRequestDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalRequestDto")
            .field("request_id", &self.request_id)
            .field("client_name", &self.client_name)
            .field("profile", &self.profile)
            .field("server_id", &self.server_id)
            .field("tool_name", &self.tool_name)
            .field("arguments_preview", &self.arguments_preview)
            .field("secret_keys", &self.secret_keys)
            .field("expires_at_unix", &self.expires_at_unix)
            .field(
                "approval_url",
                &self.approval_url.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntryDto {
    pub timestamp_unix: u64,
    pub level: String,
    pub source: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum DaemonEvent {
    ServerStateChanged(ServerStatusSnapshot),
    ApprovalRequested(ApprovalRequestDto),
    ApprovalResolved {
        request_id: String,
        decision: ApprovalDecision,
    },
    ApprovalCancelled {
        request_id: String,
        reason: String,
    },
    TunnelStateChanged(TunnelStatusSnapshot),
    AssetsChanged,
    Log(LogEntryDto),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Ok { data: Value },
    Error { code: String, message: String },
}

impl IpcResponse {
    /// Serializes `value` into an `Ok` IPC response payload.
    pub fn ok<T: Serialize>(value: &T) -> Result<Self, serde_json::Error> {
        Ok(Self::Ok {
            data: serde_json::to_value(value)?,
        })
    }

    #[must_use]
    pub fn error(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Error {
            code: code.into(),
            message: message.into(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn ipc_requests_and_events_serialize_as_single_line_ndjson() {
        let req = IpcRequest::ResolveApproval {
            request_id: "req-42".into(),
            decision: ApprovalDecision::ApproveOnce,
        };
        let line = serde_json::to_string(&req).unwrap();
        assert!(!line.contains('\n'));
        let decoded: IpcRequest = serde_json::from_str(&line).unwrap();
        assert_eq!(req, decoded);

        let evt = DaemonEvent::ApprovalRequested(ApprovalRequestDto {
            request_id: "req-42".into(),
            client_name: "Claude Code".into(),
            profile: "default".into(),
            server_id: "playwright".into(),
            tool_name: "fill".into(),
            arguments_preview: serde_json::json!({
                "selector": "#card",
                "value": "{{vault:NUMEROS_CB_1}}"
            }),
            secret_keys: vec!["NUMEROS_CB_1".into()],
            expires_at_unix: 1_800_000_000,
            approval_url: None,
        });
        let evt_line = serde_json::to_string(&evt).unwrap();
        assert!(!evt_line.contains('\n'));
        assert!(!evt_line.contains("approval_url"));
        let decoded_evt: DaemonEvent = serde_json::from_str(&evt_line).unwrap();
        assert_eq!(evt, decoded_evt);

        let evt_with_url = DaemonEvent::ApprovalRequested(ApprovalRequestDto {
            request_id: "req-43".into(),
            client_name: "ChatGPT".into(),
            profile: "cloud-safe".into(),
            server_id: "playwright".into(),
            tool_name: "fill".into(),
            arguments_preview: serde_json::json!({}),
            secret_keys: vec!["NUMEROS_CB_1".into()],
            expires_at_unix: 1_800_000_000,
            approval_url: Some("http://127.0.0.1:4173/approve/secret-token-xyz".into()),
        });
        let dbg = format!("{evt_with_url:?}");
        assert!(!dbg.contains("secret-token-xyz"));
        assert!(dbg.contains("[REDACTED]"));
        let roundtrip_url: DaemonEvent =
            serde_json::from_str(&serde_json::to_string(&evt_with_url).unwrap()).unwrap();
        assert_eq!(evt_with_url, roundtrip_url);
    }

    #[test]
    fn list_secrets_request_roundtrips() {
        let req = IpcRequest::ListSecrets;
        let line = serde_json::to_string(&req).unwrap();
        assert_eq!(line, r#"{"type":"list_secrets"}"#);
        let decoded: IpcRequest = serde_json::from_str(&line).unwrap();
        assert_eq!(req, decoded);
    }

    #[test]
    fn ipc_response_roundtrips_ok_and_error() {
        let ok = IpcResponse::ok(&PairingSessionDto {
            pin: RedactedString::new("482913"),
            public_mcp_url: Some("https://box.ts.net/p/cloud-safe/mcp".into()),
            profile: "cloud-safe".into(),
            expires_at_unix: 1_800_000_300,
        })
        .unwrap();
        let raw = serde_json::to_string(&ok).unwrap();
        let parsed: IpcResponse = serde_json::from_str(&raw).unwrap();
        assert_eq!(ok, parsed);

        let err = IpcResponse::error("vault_locked", "Unlock vault first");
        let raw_err = serde_json::to_string(&err).unwrap();
        let parsed_err: IpcResponse = serde_json::from_str(&raw_err).unwrap();
        assert_eq!(err, parsed_err);
    }

    #[test]
    fn redacted_string_preserves_wire_json_and_redacts_debug() {
        let req_some = IpcRequest::UnlockVault {
            passphrase: Some(RedactedString::new("super-secret-passphrase")),
        };
        let wire_some = serde_json::to_string(&req_some).unwrap();
        assert!(!wire_some.contains('\n'));
        assert!(wire_some.contains(r#""passphrase":"super-secret-passphrase""#));
        let decoded_some: IpcRequest = serde_json::from_str(&wire_some).unwrap();
        assert_eq!(req_some, decoded_some);

        let debug_some = format!("{req_some:?}");
        assert!(!debug_some.contains("super-secret-passphrase"));
        assert!(debug_some.contains("[REDACTED]"));

        let req_none = IpcRequest::UnlockVault { passphrase: None };
        let wire_none = serde_json::to_string(&req_none).unwrap();
        let decoded_none: IpcRequest = serde_json::from_str(&wire_none).unwrap();
        assert_eq!(req_none, decoded_none);

        let pairing = PairingSessionDto {
            pin: RedactedString::new("482913"),
            public_mcp_url: Some("https://box.ts.net/p/cloud-safe/mcp".into()),
            profile: "cloud-safe".into(),
            expires_at_unix: 1_800_000_300,
        };
        let pairing_wire = serde_json::to_string(&pairing).unwrap();
        assert!(pairing_wire.contains(r#""pin":"482913""#));
        let decoded_pairing: PairingSessionDto = serde_json::from_str(&pairing_wire).unwrap();
        assert_eq!(pairing, decoded_pairing);
        assert_eq!(decoded_pairing.pin.expose(), "482913");

        let debug_pairing = format!("{pairing:?}");
        assert!(!debug_pairing.contains("482913"));
        assert!(debug_pairing.contains("[REDACTED]"));
    }

    #[test]
    fn ipc_status_log_and_cloud_client_roundtrip() {
        let status = DaemonStatusSnapshot {
            pid: 1234,
            vault_unlocked: true,
            http_bind: "127.0.0.1:4800".into(),
            tunnel: TunnelStatusSnapshot {
                active: true,
                driver: "tailscale".into(),
                public_url: Some("https://box.ts.net".into()),
                profile: "cloud-safe".into(),
                last_error: None,
            },
            pending_approvals: 1,
            servers: vec![ServerStatusSnapshot {
                name: "playwright".into(),
                enabled: true,
                state: ServerRuntimeState::Ready,
                tool_count: 12,
                avg_latency_ms: Some(45),
                last_error: None,
            }],
        };
        let resp = IpcResponse::ok(&status).unwrap();
        let json = serde_json::to_string(&resp).unwrap();
        assert!(!json.contains('\n'));
        let decoded: IpcResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, decoded);

        let client = CloudClientSummary {
            client_id: "cli-1".into(),
            client_name: "Claude Desktop".into(),
            profile: "cloud-safe".into(),
            created_at_unix: 1_800_000_000,
            last_used_unix: Some(1_800_000_100),
        };
        let client_json = serde_json::to_string(&client).unwrap();
        assert_eq!(
            serde_json::from_str::<CloudClientSummary>(&client_json).unwrap(),
            client
        );

        let log_evt = DaemonEvent::Log(LogEntryDto {
            timestamp_unix: 1_800_000_200,
            level: "info".into(),
            source: "daemon".into(),
            message: "started".into(),
        });
        let log_json = serde_json::to_string(&log_evt).unwrap();
        assert!(!log_json.contains('\n'));
        assert_eq!(
            serde_json::from_str::<DaemonEvent>(&log_json).unwrap(),
            log_evt
        );
    }

    #[test]
    fn approval_cancelled_and_get_audit_log_roundtrip() {
        let req = IpcRequest::GetAuditLog { limit: 50 };
        let req_line = serde_json::to_string(&req).unwrap();
        assert!(!req_line.contains('\n'));
        assert_eq!(req_line, r#"{"type":"get_audit_log","limit":50}"#);
        let decoded_req: IpcRequest = serde_json::from_str(&req_line).unwrap();
        assert_eq!(req, decoded_req);

        let evt = DaemonEvent::ApprovalCancelled {
            request_id: "apr-1".into(),
            reason: "timed_out".into(),
        };
        let evt_line = serde_json::to_string(&evt).unwrap();
        assert!(!evt_line.contains('\n'));
        assert_eq!(
            evt_line,
            r#"{"event":"approval_cancelled","request_id":"apr-1","reason":"timed_out"}"#
        );
        let decoded_evt: DaemonEvent = serde_json::from_str(&evt_line).unwrap();
        assert_eq!(evt, decoded_evt);
    }

    #[test]
    fn secret_and_local_token_ipc_requests_roundtrip_and_redact() {
        let valid_hash = "a".repeat(64);
        assert!(is_valid_sha256_hex(&valid_hash));
        assert!(!is_valid_sha256_hex("short"));
        assert!(!is_valid_sha256_hex(&"A".repeat(64)));
        assert!(!is_valid_sha256_hex(&format!("{}g", "a".repeat(63))));

        let set_req = IpcRequest::SetSecret {
            namespace: "infra".into(),
            key: "GH_TOKEN".into(),
            value: RedactedString::new("ghp_super_secret_value"),
        };
        let dbg = format!("{set_req:?}");
        assert!(!dbg.contains("ghp_super_secret_value"));
        assert!(dbg.contains("[REDACTED]"));
        let set_line = serde_json::to_string(&set_req).unwrap();
        assert!(!set_line.contains('\n'));
        assert_eq!(
            serde_json::from_str::<IpcRequest>(&set_line).unwrap(),
            set_req
        );

        for req in [
            IpcRequest::DeleteSecret {
                namespace: "user".into(),
                key: "CARD_1".into(),
            },
            IpcRequest::RegisterLocalToken {
                client_id: "cursor".into(),
                profile: "default".into(),
                token_hash: valid_hash.clone(),
            },
            IpcRequest::RevokeLocalTokens {
                client_id: "cursor".into(),
            },
            IpcRequest::RevokeLocalTokenHash {
                client_id: "cursor".into(),
                token_hash: valid_hash.clone(),
            },
            IpcRequest::PruneLocalTokens {
                client_id: "cursor".into(),
                keep_token_hash: valid_hash,
            },
        ] {
            let line = serde_json::to_string(&req).unwrap();
            assert!(!line.contains('\n'));
            assert_eq!(serde_json::from_str::<IpcRequest>(&line).unwrap(), req);
        }
    }
}
