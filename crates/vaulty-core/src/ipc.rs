use serde::{Deserialize, Serialize};
use serde_json::Value;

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
    ListPendingApprovals,
    ResolveApproval {
        request_id: String,
        decision: ApprovalDecision,
    },
    LockVault,
    UnlockVault {
        passphrase: Option<String>,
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
    pub pin: String,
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalRequestDto {
    pub request_id: String,
    pub client_name: String,
    pub profile: String,
    pub server_id: String,
    pub tool_name: String,
    pub arguments_preview: Value,
    pub secret_keys: Vec<String>,
    pub expires_at_unix: u64,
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
    TunnelStateChanged(TunnelStatusSnapshot),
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
        });
        let evt_line = serde_json::to_string(&evt).unwrap();
        assert!(!evt_line.contains('\n'));
        let decoded_evt: DaemonEvent = serde_json::from_str(&evt_line).unwrap();
        assert_eq!(evt, decoded_evt);
    }

    #[test]
    fn ipc_response_roundtrips_ok_and_error() {
        let ok = IpcResponse::ok(&PairingSessionDto {
            pin: "482913".into(),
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
}
