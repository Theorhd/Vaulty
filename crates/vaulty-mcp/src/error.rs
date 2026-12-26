use thiserror::Error;
use vaulty_core::CoreError;
use vaulty_vault::VaultError;

use crate::protocol::JsonRpcError;

pub const RPC_ERR_INVALID_REQUEST: i32 = -32600;
pub const RPC_ERR_METHOD_NOT_FOUND: i32 = -32601;
pub const RPC_ERR_INVALID_PARAMS: i32 = -32602;
pub const RPC_ERR_INTERNAL: i32 = -32603;
pub const RPC_ERR_APPROVAL_DENIED: i32 = -32001;
pub const RPC_ERR_POLICY_DENIED: i32 = -32002;
pub const RPC_ERR_VAULT_LOCKED: i32 = -32003;
pub const RPC_ERR_UPSTREAM_UNAVAILABLE: i32 = -32004;

#[derive(Debug, Error)]
pub enum McpError {
    #[error(transparent)]
    Core(#[from] CoreError),

    #[error(transparent)]
    Vault(#[from] VaultError),

    #[error("method not found: {0}")]
    MethodNotFound(String),

    #[error("invalid params: {0}")]
    InvalidParams(String),

    #[error("policy denied: {0}")]
    PolicyDenied(String),

    #[error("approval denied: {0}")]
    ApprovalDenied(String),

    #[error("upstream server '{server}' unavailable: {message}")]
    UpstreamUnavailable { server: String, message: String },

    #[error("upstream JSON-RPC error ({code}): {message}")]
    UpstreamRpc { code: i32, message: String },

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("transport error: {0}")]
    Transport(String),
}

impl McpError {
    pub fn json_rpc_code(&self) -> i32 {
        match self {
            Self::MethodNotFound(_) => RPC_ERR_METHOD_NOT_FOUND,
            Self::InvalidParams(_) => RPC_ERR_INVALID_PARAMS,
            Self::ApprovalDenied(_) => RPC_ERR_APPROVAL_DENIED,
            Self::PolicyDenied(_) => RPC_ERR_POLICY_DENIED,
            Self::Vault(VaultError::Locked) => RPC_ERR_VAULT_LOCKED,
            Self::UpstreamUnavailable { .. } => RPC_ERR_UPSTREAM_UNAVAILABLE,
            Self::UpstreamRpc { code, .. } => *code,
            Self::Core(_) | Self::Vault(_) | Self::Protocol(_) | Self::Transport(_) => {
                RPC_ERR_INTERNAL
            }
        }
    }

    pub fn to_json_rpc_error(&self) -> JsonRpcError {
        JsonRpcError {
            code: self.json_rpc_code(),
            message: self.to_string(),
            data: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_errors_to_expected_json_rpc_codes() {
        assert_eq!(
            McpError::MethodNotFound("tools/unknown".into()).json_rpc_code(),
            RPC_ERR_METHOD_NOT_FOUND
        );
        assert_eq!(
            McpError::InvalidParams("missing name".into()).json_rpc_code(),
            RPC_ERR_INVALID_PARAMS
        );
        assert_eq!(
            McpError::ApprovalDenied("rejected".into()).json_rpc_code(),
            RPC_ERR_APPROVAL_DENIED
        );
        assert_eq!(
            McpError::PolicyDenied("denied".into()).json_rpc_code(),
            RPC_ERR_POLICY_DENIED
        );
        assert_eq!(
            McpError::Vault(VaultError::Locked).json_rpc_code(),
            RPC_ERR_VAULT_LOCKED
        );
        assert_eq!(
            McpError::Vault(VaultError::DecryptionFailed).json_rpc_code(),
            RPC_ERR_INTERNAL
        );
        assert_eq!(
            McpError::UpstreamUnavailable {
                server: "github".into(),
                message: "eof".into()
            }
            .json_rpc_code(),
            RPC_ERR_UPSTREAM_UNAVAILABLE
        );
        assert_eq!(
            McpError::UpstreamRpc {
                code: -32099,
                message: "upstream".into()
            }
            .json_rpc_code(),
            -32099
        );
        assert_eq!(
            McpError::Core(CoreError::ConfigValidation("bad".into())).json_rpc_code(),
            RPC_ERR_INTERNAL
        );
        assert_eq!(
            McpError::Protocol("bad frame".into()).json_rpc_code(),
            RPC_ERR_INTERNAL
        );
        assert_eq!(
            McpError::Transport("broken pipe".into()).json_rpc_code(),
            RPC_ERR_INTERNAL
        );

        let err = McpError::PolicyDenied("tool blocked".into()).to_json_rpc_error();
        assert_eq!(err.code, RPC_ERR_POLICY_DENIED);
        assert!(err.message.contains("tool blocked"));
        assert!(err.data.is_none());
    }
}
