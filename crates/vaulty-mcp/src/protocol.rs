use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const JSONRPC_VERSION: &str = "2.0";
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
pub const VIRTUAL_SERVER_ID: &str = "vaulty";
pub const LIST_SECRETS_TOOL: &str = "vaulty__list_secrets";

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JsonRpcId {
    Number(i64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: JsonRpcId,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcNotification {
    pub jsonrpc: String,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Option<JsonRpcId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    pub fn ok(id: JsonRpcId, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id: Some(id),
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Option<JsonRpcId>, error: JsonRpcError) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: None,
            error: Some(error),
        }
    }
}

fn default_object_schema() -> Value {
    serde_json::json!({ "type": "object" })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "inputSchema", default = "default_object_schema")]
    pub input_schema: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceDefinition {
    pub uri: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "mimeType", default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptDefinition {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpRoot {
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallToolParams {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Value>,
}

pub fn namespaced_name(server_id: &str, item_name: &str) -> String {
    format!("{server_id}__{item_name}")
}

pub fn split_namespaced_name(full_name: &str) -> Option<(&str, &str)> {
    let (server_id, item_name) = full_name.split_once("__")?;
    if server_id.is_empty() || item_name.is_empty() {
        return None;
    }
    Some((server_id, item_name))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn namespacing_roundtrips_and_rejects_malformed_names() {
        let full = namespaced_name("github", "create_issue");
        assert_eq!(full, "github__create_issue");
        assert_eq!(
            split_namespaced_name(&full),
            Some(("github", "create_issue"))
        );

        let nested = namespaced_name("github", "nested__tool");
        assert_eq!(nested, "github__nested__tool");
        assert_eq!(
            split_namespaced_name(&nested),
            Some(("github", "nested__tool"))
        );

        assert_eq!(
            split_namespaced_name(LIST_SECRETS_TOOL),
            Some((VIRTUAL_SERVER_ID, "list_secrets"))
        );

        for malformed in ["", "no_separator", "__tool", "github__", "__"] {
            assert_eq!(
                split_namespaced_name(malformed),
                None,
                "expected {malformed:?} to be rejected"
            );
        }
    }

    #[test]
    fn json_rpc_request_and_response_roundtrip() {
        let req_num = JsonRpcRequest {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id: JsonRpcId::Number(42),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": "playwright__fill",
                "arguments": { "selector": "#card" }
            })),
        };
        let encoded = serde_json::to_string(&req_num).unwrap();
        let decoded: JsonRpcRequest = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, req_num);

        let req_str: JsonRpcRequest =
            serde_json::from_str(r#"{"jsonrpc":"2.0","id":"req-1","method":"tools/list"}"#)
                .unwrap();
        assert_eq!(req_str.id, JsonRpcId::String("req-1".to_string()));
        assert!(req_str.params.is_none());

        let notif = JsonRpcNotification {
            jsonrpc: JSONRPC_VERSION.to_string(),
            method: "notifications/initialized".to_string(),
            params: None,
        };
        let notif_json = serde_json::to_string(&notif).unwrap();
        assert!(!notif_json.contains("\"params\""));
        let decoded_notif: JsonRpcNotification = serde_json::from_str(&notif_json).unwrap();
        assert_eq!(decoded_notif, notif);

        let ok_resp = JsonRpcResponse::ok(JsonRpcId::Number(42), json!({ "tools": [] }));
        let ok_json = serde_json::to_string(&ok_resp).unwrap();
        let decoded_ok: JsonRpcResponse = serde_json::from_str(&ok_json).unwrap();
        assert_eq!(decoded_ok, ok_resp);

        let err_resp = JsonRpcResponse::err(
            None,
            JsonRpcError {
                code: -32600,
                message: "invalid request".to_string(),
                data: None,
            },
        );
        let err_json = serde_json::to_string(&err_resp).unwrap();
        assert!(err_json.contains("\"id\":null"));
        let decoded_err: JsonRpcResponse = serde_json::from_str(&err_json).unwrap();
        assert_eq!(decoded_err, err_resp);

        let tool = ToolDefinition {
            name: LIST_SECRETS_TOOL.to_string(),
            description: Some("List available secrets".to_string()),
            input_schema: json!({ "type": "object", "properties": {} }),
        };
        let tool_json = serde_json::to_string(&tool).unwrap();
        assert!(tool_json.contains("\"inputSchema\""));
        assert_eq!(
            serde_json::from_str::<ToolDefinition>(&tool_json).unwrap(),
            tool
        );

        let resource = ResourceDefinition {
            uri: "file:///tmp/test.txt".to_string(),
            name: "test".to_string(),
            description: None,
            mime_type: Some("text/plain".to_string()),
        };
        let resource_json = serde_json::to_string(&resource).unwrap();
        assert!(resource_json.contains("\"mimeType\""));
        assert_eq!(
            serde_json::from_str::<ResourceDefinition>(&resource_json).unwrap(),
            resource
        );

        let prompt = PromptDefinition {
            name: "summarize".to_string(),
            description: Some("Summarize text".to_string()),
            arguments: vec![json!({ "name": "text", "required": true })],
        };
        let prompt_json = serde_json::to_string(&prompt).unwrap();
        assert_eq!(
            serde_json::from_str::<PromptDefinition>(&prompt_json).unwrap(),
            prompt
        );

        let root = McpRoot {
            uri: "file:///workspace".to_string(),
            name: Some("workspace".to_string()),
        };
        let root_json = serde_json::to_string(&root).unwrap();
        assert_eq!(serde_json::from_str::<McpRoot>(&root_json).unwrap(), root);

        let call_params: CallToolParams =
            serde_json::from_value(json!({ "name": "github__list_issues" })).unwrap();
        assert_eq!(call_params.name, "github__list_issues");
        assert!(call_params.arguments.is_none());
    }
}
