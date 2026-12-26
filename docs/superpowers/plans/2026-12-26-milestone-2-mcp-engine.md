# Vaulty — Milestone 2 (Moteur MCP & Injection Aveugle) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Construire le crate `vaulty-mcp` complet : protocole MCP JSON-RPC 2.0, moteur DLP sortant Aho-Corasick, pipeline d'Injection Aveugle 4 barrières avec `ApprovalBroker` et audit JSONL, transports upstream (`stdio`, `Streamable HTTP`, `Legacy SSE`), superviseur de cycle de vie (`shared`/`per-session`, lazy start, idle timeout, backoff + circuit-breaker), et multiplexeur `McpHub` avec serveur virtuel interne `vaulty` et hot-reload `list_changed`.

**Architecture:** `vaulty-mcp` dépend uniquement de `vaulty-core` et `vaulty-vault` (graphe acyclique). Chaque brique critique (DLP, proxy d'injection/approbation, transports upstream, superviseur, hub multiplexeur) est isolée dans un module autonome derrière des traits testables (`UpstreamTransport`, `TransportFactory`, `AuditSink`) afin de valider la sécurité et la résilience par des tests unitaires déterministes et des tests E2E avec de vrais serveurs mock `stdio` et HTTP locaux.

**Tech Stack:** Rust 1.89+ (`edition = "2021"`), `tokio`, `tokio-util`, `async-trait`, `reqwest` (`rustls-tls`), `aho-corasick`, `percent-encoding`, `base64`, `serde`, `serde_json`, `thiserror`, `tracing`, `zeroize`.

**Spec:** [docs/superpowers/specs/2026-12-26-vaulty-design.md](../specs/2026-12-26-vaulty-design.md) (Sections 3, 5, 9, 10, 11 Jalon 2)

## Global Constraints

- Plateformes cibles : macOS, Linux, Windows (`x86_64` et `aarch64`), binaire unique sans dépendance runtime.
- Toolchain locale macOS : préfixer les commandes cargo avec `export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"`.
- MSRV : `rust-version = "1.89"`, `edition = "2021"`, `unsafe_code = "forbid"`, `missing_debug_implementations = "warn"`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `cargo clippy --workspace --all-targets -- -D warnings` et `cargo fmt --check` obligatoires.
- Aucun `unwrap()` / `expect()` dans les chemins production des bibliothèques (uniquement dans `#[cfg(test)]` ou `tests/`).
- Toutes les valeurs secrètes en mémoire utilisent `Zeroizing<String>` et ne sont jamais écrites dans les logs, messages d'erreur, `Debug`/`Display` ou `audit.jsonl`.
- Injection Aveugle : 4 barrières séquentielles obligatoires — (1) Policy Gate *deny-by-default* sur `(server_id, upstream_tool)` au format canonique `<server>:<tool>`, (2) Human-in-the-loop Gate avec keep-alive périodique (10 s via `on_wait_tick`) et timeout configurable (`approval_timeout_secs`, défaut 120 s), (3) injection éphémère en RAM dans un guard `ZeroizingJson` + audit sans valeur, (4) DLP Redaction sortante Aho-Corasick sur 4 formes (brut, normalisé sans espaces/tirets/underscores, URL-encoded upper/lower/`+`, Base64 standard + URL-safe no-pad) + remplacement des blocs `image` si `block_images = true`.
- Double contrôle `allow`/`deny` : filtré sur `tools/list` ET re-vérifié sur `tools/call`.
- Namespacing : `<server>__<tool>` / `<server>__<prompt>` en mode hub/profil (`/mcp`, `/p/<profile>/mcp`), nom brut en mode serveur unique (`/s/<server>/mcp`). Serveur virtuel interne `vaulty` exposant `vaulty__list_secrets(tag?)` (jamais de valeurs).

---

## File Structure (Milestone 2)

```text
Cargo.toml                                     # Ajout crates/vaulty-mcp + deps async/HTTP/DLP au workspace
crates/
├── vaulty-core/
│   └── src/config.rs                          # Durcissement validation clés user_secrets (interdit {, }, :, espaces)
└── vaulty-mcp/
    ├── Cargo.toml
    ├── src/
    │   ├── lib.rs                             # Façade publique de vaulty-mcp
    │   ├── error.rs                           # McpError (thiserror) + codes JSON-RPC (-32601/-32602/-32001..-32004)
    │   ├── protocol.rs                        # JSON-RPC 2.0 + types MCP (Tool/Resource/Prompt/Root/ContentBlock) + namespacing
    │   ├── dlp.rs                             # DlpRedactor (Aho-Corasick 4 variantes + JSON walk + strip_image_blocks)
    │   ├── secret_proxy.rs                    # SecretProxyMiddleware + ApprovalBroker + AuditSink (4 barrières Blind Injection)
    │   ├── transport.rs                       # Trait UpstreamTransport + StdioTransport + StreamableHttpTransport + LegacySseTransport
    │   ├── supervisor.rs                      # UpstreamSupervisor (lazy start, shared/per-session, idle shutdown, backoff/circuit-breaker)
    │   └── hub.rs                             # McpHub (multiplexage 3 vues, serveur virtuel `vaulty`, filtres allow/deny, hot-reload)
    └── tests/
        └── e2e_hub.rs                         # Tests d'intégration E2E (vrai serveur HTTP local + Blind Injection + SingleServer + hot-reload)
```

---

### Task 1: Workspace Deps, `user_secrets` Key Hardening, `vaulty-mcp` Scaffold, Errors & Protocol

**Files:**
- Modify: `Cargo.toml` (ajouter `"crates/vaulty-mcp"` aux `members` et les deps workspace : `aho-corasick`, `async-trait`, `percent-encoding`, `reqwest`, `tokio`, `tokio-util`, `tracing`)
- Modify: `crates/vaulty-core/src/config.rs` (rejeter les clés `user_secrets` vides ou contenant `'{'`, `'}'`, `':'` ou `char::is_whitespace`)
- Create: `crates/vaulty-mcp/Cargo.toml`
- Create: `crates/vaulty-mcp/src/lib.rs`
- Create: `crates/vaulty-mcp/src/error.rs`
- Create: `crates/vaulty-mcp/src/protocol.rs`

**Interfaces:**
- Consumes: `vaulty_core::CoreError`, `vaulty_vault::VaultError`, `serde`, `serde_json`, `thiserror`
- Produces:
  - `vaulty_mcp::McpError` (`pub fn json_rpc_code(&self) -> i32`, `pub fn to_json_rpc_error(&self) -> JsonRpcError`)
  - Constantes d'erreur : `RPC_ERR_INVALID_REQUEST` (`-32600`), `RPC_ERR_METHOD_NOT_FOUND` (`-32601`), `RPC_ERR_INVALID_PARAMS` (`-32602`), `RPC_ERR_INTERNAL` (`-32603`), `RPC_ERR_APPROVAL_DENIED` (`-32001`), `RPC_ERR_POLICY_DENIED` (`-32002`), `RPC_ERR_VAULT_LOCKED` (`-32003`), `RPC_ERR_UPSTREAM_UNAVAILABLE` (`-32004`)
  - `vaulty_mcp::protocol::{JSONRPC_VERSION, MCP_PROTOCOL_VERSION, VIRTUAL_SERVER_ID, LIST_SECRETS_TOOL, JsonRpcId, JsonRpcRequest, JsonRpcNotification, JsonRpcError, JsonRpcResponse, ToolDefinition, ResourceDefinition, PromptDefinition, McpRoot, CallToolParams, namespaced_name, split_namespaced_name}`

- [ ] **Step 1: Mettre à jour `Cargo.toml` racine et créer `crates/vaulty-mcp/Cargo.toml`**

Ajouter `"crates/vaulty-mcp"` dans `[workspace] members` de `Cargo.toml` et ajouter dans `[workspace.dependencies]` :
- `aho-corasick = "1"`
- `async-trait = "0.1"`
- `percent-encoding = "2"`
- `reqwest = { version = "0.12", default-features = false, features = ["json", "rustls-tls"] }`
- `tokio = { version = "1", features = ["rt-multi-thread", "macros", "sync", "time", "process", "io-util", "net"] }`
- `tokio-util = "0.7"`
- `tracing = "0.1"`

Créer `crates/vaulty-mcp/Cargo.toml` héritant de `[workspace.package]` et `[workspace.lints]` avec dépendances workspace (`aho-corasick`, `async-trait`, `base64`, `percent-encoding`, `reqwest`, `serde`, `serde_json`, `thiserror`, `tokio`, `tokio-util`, `tracing`, `zeroize`, `vaulty-core`, `vaulty-vault`) et `[dev-dependencies]` `tempfile.workspace = true`.

- [ ] **Step 2: Durcir la validation des clés `user_secrets` dans `crates/vaulty-core/src/config.rs` (TDD)**

Ajouter un test `rejects_invalid_user_secret_key_delimiters` vérifiant le rejet de clés contenant `'{'`, `'}'`, `':'`, ou un espace, observer l'échec RED, puis durcir `Config::validate` pour rejeter `key.trim().is_empty() || key.contains('{') || key.contains('}') || key.contains(':') || key.chars().any(char::is_whitespace)`.

- [ ] **Step 3: Créer `crates/vaulty-mcp/src/error.rs`, `src/lib.rs` et `src/protocol.rs` (TDD)**

- `error.rs` : `McpError` (`thiserror`) avec variantes `Core(#[from] CoreError)`, `Vault(#[from] VaultError)`, `MethodNotFound(String)`, `InvalidParams(String)`, `PolicyDenied(String)`, `ApprovalDenied(String)`, `UpstreamUnavailable { server: String, message: String }`, `UpstreamRpc { code: i32, message: String }`, `Protocol(String)`, `Transport(String)`. Implémenter `json_rpc_code(&self) -> i32` (`-32601`, `-32602`, `-32001`, `-32002`, `-32003` pour `VaultError::Locked`, `-32004`, upstream `code`, `-32603`) et `to_json_rpc_error(&self) -> JsonRpcError`.
- `protocol.rs` : constantes `JSONRPC_VERSION = "2.0"`, `MCP_PROTOCOL_VERSION = "2025-03-26"`, `VIRTUAL_SERVER_ID = "vaulty"`, `LIST_SECRETS_TOOL = "vaulty__list_secrets"`; types `JsonRpcId` (`Number(i64) | String(String)` untagged), `JsonRpcRequest`, `JsonRpcNotification`, `JsonRpcError`, `JsonRpcResponse`, `ToolDefinition`, `ResourceDefinition`, `PromptDefinition`, `McpRoot`, `CallToolParams`; helpers `namespaced_name(server_id, item_name) -> String` (`"{server_id}__{item_name}"`) et `split_namespaced_name(full_name) -> Option<(&str, &str)>` (sépare sur le premier `"__"`, rejette serveur ou nom vide).
- `lib.rs` : exporter `pub mod error; pub mod protocol; pub use error::McpError;`.
- Écrire stubs + tests (`namespacing_roundtrips_and_rejects_malformed_names`, `json_rpc_request_and_response_roundtrip`), observer RED, implémenter, observer GREEN.

- [ ] **Step 4: Vérifier `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` et commiter**

```bash
git add Cargo.toml Cargo.lock crates/vaulty-core/src/config.rs crates/vaulty-mcp
git commit -m "feat(mcp): scaffold vaulty-mcp crate with JSON-RPC protocol types and error mapping"
```

---

### Task 2: Outbound DLP Redactor & Image Block Stripper (`vaulty-mcp::dlp`)

**Files:**
- Create: `crates/vaulty-mcp/src/dlp.rs`
- Modify: `crates/vaulty-mcp/src/lib.rs` (exporter `pub mod dlp;`)

**Interfaces:**
- Consumes: `aho_corasick`, `base64`, `percent_encoding`, `serde_json::Value`, `zeroize::Zeroizing`
- Produces:
  - `vaulty_mcp::dlp::IMAGE_BLOCKED_NOTICE: &str = "[IMAGE BLOCKED BY VAULTY SECRET POLICY]"`
  - `vaulty_mcp::dlp::DlpRedactor`:
    - `pub fn from_secrets(secrets: &[(String, Zeroizing<String>)]) -> Self`
    - `pub fn redact_str(&self, input: &str) -> String`
    - `pub fn redact_json(&self, value: &mut Value)`
  - `vaulty_mcp::dlp::strip_image_blocks(value: &mut Value) -> usize`

- [ ] **Step 1: Écrire stubs + tests sécurité (RED)**

Tests obligatoires :
- `redacts_raw_normalized_url_encoded_and_base64_variants` : brut, compact (sans espaces/tirets/underscores), URL-encoded (`NON_ALPHANUMERIC`) majuscules & minuscules & `' ' -> '+'`, Base64 `STANDARD` et `URL_SAFE_NO_PAD` (brut & compact), et `Debug` ne fuit jamais les valeurs secrètes.
- `redacts_nested_json_values_and_object_keys` : redaction récursive sur valeurs ET clés JSON.
- `strip_image_blocks_replaces_only_images_in_content_array` : remplace chaque bloc `type == "image"` de `value["content"]` par `{"type": "text", "text": IMAGE_BLOCKED_NOTICE}` en préservant les blocs texte et retourne le compteur exact.

- [ ] **Step 2: Implémenter `DlpRedactor` et `strip_image_blocks`**

Exigences de sécurité strictes :
- Dédupliquer avec `HashSet<Zeroizing<String>>` afin qu'aucune variante dérivée ne reste non-zeroisée sur le heap.
- `Debug` manuel sur `DlpRedactor` n'affichant que `pattern_count`.
- Longueur min `>= 2` pour la forme brute, `>= 3` pour les variantes dérivées (`compact`, percent-encoding, `+`, Base64).
- Compiler `AhoCorasickBuilder::new().match_kind(MatchKind::LeftmostLongest)`.
- `redact_json` traite les chaînes, tableaux et clés/valeurs d'objets récursivement.

- [ ] **Step 3: Vérifier `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` et commiter**

```bash
git add crates/vaulty-mcp/src/dlp.rs crates/vaulty-mcp/src/lib.rs
git commit -m "feat(mcp): implement Aho-Corasick outbound DLP redactor and image block stripper"
```

---

### Task 3: 4-Gate Blind Secret Injection Middleware, `ApprovalBroker` & Audit (`vaulty-mcp::secret_proxy`)

**Files:**
- Create: `crates/vaulty-mcp/src/secret_proxy.rs`
- Modify: `crates/vaulty-mcp/src/lib.rs` (exporter `pub mod secret_proxy;`)

**Interfaces:**
- Consumes: `vaulty_core::config::{ApprovalMode, Config, ProfileConfig}`, `vaulty_core::ipc::{ApprovalDecision, ApprovalRequestDto, DaemonEvent}`, `vaulty_core::paths::create_dir_secure`, `vaulty_core::policy::matches_canonical_tool`, `vaulty_vault::{SecretNamespace, SecretStore, VaultError}`, `crate::dlp::{DlpRedactor, strip_image_blocks}`, `crate::McpError`
- Produces:
  - `vaulty_mcp::secret_proxy::extract_placeholders(value: &Value) -> Vec<String>`
  - `vaulty_mcp::secret_proxy::{AuditRecord, AuditSink, InMemoryAuditSink, JsonlAuditSink}`
  - `vaulty_mcp::secret_proxy::ApprovalBroker` (`new`, `pending_requests`, `resolve`, `pub(crate) register`, `pub(crate) cancel`)
  - `vaulty_mcp::secret_proxy::ToolCallContext { session_id, client_name, profile_name, server_id, upstream_tool }`
  - `vaulty_mcp::secret_proxy::SecretProxyMiddleware`:
    - `pub fn new(store: Arc<dyn SecretStore>, approvals: Arc<ApprovalBroker>, audit: Arc<dyn AuditSink>) -> Self`
    - `pub fn with_timeout_override(self, timeout: Duration) -> Self`
    - `pub fn with_keepalive_interval(self, interval: Duration) -> Self` (défaut `10s`, pratique pour tester le tick keep-alive)
    - `pub fn clear_session(&self, session_id: &str)`
    - `pub async fn execute_with_blind_injection<F, Fut, T, TFut>(&self, ctx: &ToolCallContext, config: &Config, profile: &ProfileConfig, arguments: &Value, on_wait_tick: T, invoke: F) -> Result<Value, McpError>`

- [ ] **Step 1: Implémenter `AuditSink`, `ApprovalBroker`, `ZeroizingJson`, stubs du pipeline et suite complète de tests (RED)**

Tests obligatoires :
- `extracts_deduplicated_placeholders_in_order`
- `denies_disallowed_tool_unknown_key_and_disabled_profile_by_default`
- `approves_injects_redacts_response_strips_images_and_audits_without_value`
- `approve_session_reuses_grant_without_reprompting`
- `user_denial_and_timeout_fire_keepalive_and_block_injection`
- `locked_vault_errors_cleanly_after_approval`
- `redacts_upstream_error_messages_containing_leaked_secret`
- `jsonl_audit_sink_writes_single_line_secure_record`

- [ ] **Step 2: Implémenter le pipeline 4 barrières dans `execute_with_blind_injection`**

- Fast path : si `extract_placeholders(arguments)` est vide → appelle `invoke(arguments.clone()).await`.
- **Gate 1 (Policy Gate — deny-by-default)** : vérifier `profile.expose_user_secrets == true`, existence de chaque clé dans `config.user_secrets`, et `matches_canonical_tool(&policy.allowed_tools, &ctx.server_id, &ctx.upstream_tool) == true`. Sur échec : audit `DENIED_POLICY`, retour `McpError::PolicyDenied` générique (sans révéler si la clé existe).
- **Gate 2 (Human-in-the-loop Gate)** : évaluer `Always` / `Session` (verrou `std::sync::Mutex` court relâché AVANT `.await` !) / `Auto`. Si approbation requise : `approvals.register(dto)`, boucle `tokio::select!` entre `rx`, `tokio::time::sleep_until(deadline)` et un intervalle keep-alive (défaut 10 s) appelant `on_wait_tick().await`. Gérer `ApproveOnce`, `ApproveSession` (enregistre uniquement les clés `ApprovalMode::Session`), `Deny` (`DENIED_USER` + `-32001`), timeout (`TIMED_OUT` + `-32001`).
- **Gate 3 (Ephemeral Memory Injection)** : lire chaque clé dans `SecretStore::get(SecretNamespace::User, key)` en `Zeroizing<String>` (propager `VaultError::Locked` immédiatement), construire `DlpRedactor`, substituer dans un guard `ZeroizingJson(Value)` dont `Drop` appelle `zeroize_json_strings` (garantit le wipe même en cas de panic ou annulation de future), appeler `invoke`, dropper `ZeroizingJson` immédiatement, écrire audit `APPROVED` (clés uniquement).
- **Gate 4 (Outbound DLP Redaction)** : sur `Ok(mut val)`, appeler `redactor.redact_json(&mut val)` puis `strip_image_blocks(&mut val)` si au moins un secret a `block_images == true`. Sur `Err(err)`, redacter le message d'erreur (`UpstreamRpc`, `UpstreamUnavailable`, `Transport`, `Protocol`).

- [ ] **Step 3: Vérifier `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` et commiter**

```bash
git add crates/vaulty-mcp/src/secret_proxy.rs crates/vaulty-mcp/src/lib.rs
git commit -m "feat(mcp): implement 4-gate Blind Secret Injection middleware, ApprovalBroker, and audit sink"
```

---

### Task 4: Upstream Transports (`StdioTransport`, `StreamableHttpTransport`, `LegacySseTransport`) (`vaulty-mcp::transport`)

**Files:**
- Create: `crates/vaulty-mcp/src/transport.rs`
- Modify: `crates/vaulty-mcp/src/lib.rs` (exporter `pub mod transport;`)

**Interfaces:**
- Consumes: `vaulty_core::config::{ServerConfig, TransportKind}`, `vaulty_core::ipc::{DaemonEvent, LogEntryDto}`, `vaulty_vault::resolver::resolve_infra_map`, `vaulty_vault::SecretStore`, `crate::dlp::DlpRedactor`, `crate::protocol::*`, `crate::McpError`
- Produces:
  - `#[async_trait] pub trait UpstreamTransport: Send + Sync + std::fmt::Debug` (`request`, `notify`, `shutdown`, `is_alive`)
  - `#[async_trait] pub trait TransportFactory: Send + Sync + std::fmt::Debug` (`connect`)
  - `build_enriched_path(current: Option<&str>) -> String`
  - `StdioTransport`, `StreamableHttpTransport`, `LegacySseTransport`, `DefaultTransportFactory`

- [ ] **Step 1: Implémenter `transport.rs` et ses 4 tests (réels serveurs TCP/process locaux)**

- `build_enriched_path` : ajoute sans doublon les chemins standards macOS (`/opt/homebrew/bin`, `/usr/local/bin`, `$HOME/.local/bin`, `$HOME/.cargo/bin`) / Linux (`$HOME/.local/bin`, `$HOME/.cargo/bin`) ; préserve le `PATH` Windows séparé par `;`. Sur Windows, résoudre les commandes sans extension via `PATHEXT` (`.cmd`/`.exe`/`.bat`).
- `StdioTransport` : résout `config.env` via `resolve_infra_map`, construit un `DlpRedactor` pour purger les lignes `stderr` avant émission `DaemonEvent::Log`, spawn `tokio::process::Command` avec `stdin/stdout/stderr(Stdio::piped())`, `kill_on_drop(true)`, `#[cfg(unix)] { use std::os::unix::process::CommandExt; cmd.process_group(0); }`, `PATH` enrichi et `current_dir(cwd)`. Reader `stdout` route les réponses par `id` et notifications `list_changed` vers `list_changed_tx`; à EOF, met `alive = false` et échoue immédiatement tous les `oneshot` en attente avec `McpError::UpstreamUnavailable`. `shutdown()` drop `stdin`, attend max 3 s, puis `kill().await` et abort des tâches lecteurs.
- `StreamableHttpTransport` : résout `config.headers` via `resolve_infra_map`, `POST` JSON-RPC avec `Accept: application/json, text/event-stream`, `MCP-Protocol-Version: 2025-03-26` et `Mcp-Session-Id` persistant ; supporte `application/json` direct ET `text/event-stream` (`resp.chunk().await`, blocs `\n\n`/`\r\n\r\n`, concat `data:`) ; `notify()` accepte `200`/`202`/`204`.
- `LegacySseTransport` : `GET <url>` (`Accept: text/event-stream`), attend `event: endpoint` + `data: <post_path>` résolu avec `reqwest::Url::join`, lance la tâche de lecture SSE routant les réponses par `id` et `list_changed` ; `request()`/`notify()` font `POST` vers l'URL d'endpoint découverte.
- `DefaultTransportFactory` dispatche sur `TransportKind::{Stdio, Http, Sse}`.
- Tests :
  1. `enriched_path_appends_missing_dirs_without_duplicating`
  2. `streamable_http_transport_handles_json_sse_and_session_id`
  3. `legacy_sse_transport_discovers_relative_endpoint_and_receives_rpc_reply`
  4. `stdio_transport_exchanges_jsonrpc_scrubs_stderr_and_fails_pending_on_eof`

- [ ] **Step 2: Vérifier `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` et commiter**

```bash
git add crates/vaulty-mcp/src/transport.rs crates/vaulty-mcp/src/lib.rs
git commit -m "feat(mcp): implement stdio, Streamable HTTP, and Legacy SSE upstream transports"
```

---

### Task 5: `UpstreamSupervisor` (`vaulty-mcp::supervisor`)

**Files:**
- Create: `crates/vaulty-mcp/src/supervisor.rs`
- Modify: `crates/vaulty-mcp/src/lib.rs` (exporter `pub mod supervisor;`)

**Interfaces:**
- Consumes: `vaulty_core::config::{Config, LifecycleMode, ServerConfig}`, `vaulty_core::ipc::{DaemonEvent, ServerRuntimeState, ServerStatusSnapshot}`, `vaulty_vault::SecretStore`, `crate::protocol::*`, `crate::transport::{TransportFactory, UpstreamTransport}`, `crate::McpError`
- Produces:
  - `vaulty_mcp::supervisor::ServerCapabilitiesCache` (`tools`, `resources`, `prompts`)
  - `vaulty_mcp::supervisor::UpstreamSupervisor`:
    - `new`, `with_backoff_override`, `ensure_ready`, `list_capabilities`, `call_tool`, `read_resource`, `get_prompt`, `restart_server`, `stop_server`, `close_session`, `sweep_idle`, `invalidate_cache`, `status_snapshots`

- [ ] **Step 1: Implémenter `supervisor.rs` et ses 5 tests avec `FakeTransportFactory`**

- Clé d'instance `InstanceKey::{Shared(String), PerSession { session_id: String, server_id: String }}`.
- Coordination de démarrage par `InstanceKey` (`Arc<tokio::sync::Mutex<()>>`) afin qu'un serveur lent ne bloque jamais le démarrage d'un autre serveur.
- Handshake MCP complet sur chaque nouvelle connexion : `initialize` → `notifications/initialized` → `tools/list`, `resources/list` (tolère `-32601` MethodNotFound), `prompts/list` (tolère `-32601`).
- Machine d'état (`Stopped`, `Starting`, `Ready`, `Degraded`, `Failed`, `Stopping`) + événements `DaemonEvent::ServerStateChanged`.
- Backoff exponentiel `[1, 2, 4, 8, 30]` s (overridable via `with_backoff_override`) + circuit-breaker (5 crashs en 60 s → `Failed`, refuse tout auto-start jusqu'à `restart_server`).
- Latence moyenne glissante par `server_id`.
- `sweep_idle(config)` (respecte `idle_timeout_secs == 0`), `close_session(session_id)`, `invalidate_cache(server_id)`, `status_snapshots(config)`.
- Tests :
  1. `lazy_start_initializes_once_and_caches_capabilities`
  2. `per_session_mode_isolates_instances_by_session_and_closes_cleanly`
  3. `idle_sweep_stops_expired_servers_and_respects_zero_timeout`
  4. `circuit_breaker_trips_after_five_crashes_and_resets_on_restart`
  5. `tolerates_method_not_found_for_optional_resources_and_prompts`

- [ ] **Step 2: Vérifier `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` et commiter**

```bash
git add crates/vaulty-mcp/src/supervisor.rs crates/vaulty-mcp/src/lib.rs
git commit -m "feat(mcp): add UpstreamSupervisor with lazy start, per-session isolation, idle sweep, and circuit breaker"
```

---

### Task 6: `McpHub`, Virtual Internal Server `vaulty`, Hot-Reload & E2E Tests (`hub.rs` + `tests/e2e_hub.rs`)

**Files:**
- Create: `crates/vaulty-mcp/src/hub.rs`
- Modify: `crates/vaulty-mcp/src/lib.rs` (exporter `pub mod hub;` et ré-exporter `McpHub`, `ExposureView`, `ClientSessionContext`)
- Create: `crates/vaulty-mcp/tests/e2e_hub.rs`

**Interfaces:**
- Consumes: `vaulty_core::config::Config`, `vaulty_core::ipc::{DaemonEvent, ServerStatusSnapshot}`, `vaulty_vault::SecretStore`, `crate::protocol::*`, `crate::secret_proxy::*`, `crate::supervisor::UpstreamSupervisor`, `crate::transport::TransportFactory`, `crate::McpError`
- Produces:
  - `vaulty_mcp::hub::{ExposureView, ClientSessionContext, McpHub}` (`new`, `subscribe_events`, `subscribe_notifications`, `approval_broker`, `handle_request`, `reload_config`, `toggle_server`, `restart_server`, `close_session`, `sweep_idle`, `server_statuses`)

- [ ] **Step 1: Implémenter `crates/vaulty-mcp/src/hub.rs`**

- Vues : `DefaultProfile` (profil `"default"`, namespacé), `Profile(String)` (namespacé), `SingleServer(String)` (noms bruts).
- Tâche d'écoute `list_changed_tx` protégée par `CancellationToken` annulé dans `Drop` (zéro tâche orpheline) invalidant le cache superviseur et relayant `notifications/tools/list_changed` vers `notifications_tx`.
- Méthodes JSON-RPC :
  - `initialize` → `protocolVersion`, `serverInfo { name: "vaulty", version }`, `capabilities { tools: { listChanged: true }, resources: { listChanged: true }, prompts: { listChanged: true } }`.
  - `ping` → `{}`.
  - `tools/list` → agrège serveurs activés en isolant les pannes, filtre via `ToolFilter::is_allowed`, namespace en Hub/Profile (brut en SingleServer), ajoute `vaulty__list_secrets` si `profile.expose_user_secrets`.
  - `tools/call` → traite `vaulty__list_secrets` (métadonnées uniquement, filtre `tag` optionnel, JAMAIS de lecture `SecretStore`) ; sinon résout `(server_id, upstream_tool)`, vérifie présence dans vue & `enabled`, **re-vérifie `ToolFilter::is_allowed`**, puis délègue à `secret_proxy.execute_with_blind_injection` (avec `on_wait_tick` émettant `notifications/progress` si `_meta.progressToken` est présent !).
  - `resources/list` & `resources/read` → table de routage `uri -> (server_id, upstream_uri)` avec préfixage `vaulty://<server_id>/<uri>` uniquement en cas de collision entre 2 serveurs.
  - `prompts/list` & `prompts/get` → agrège, namespace en Hub/Profile (brut en SingleServer), route vers l'upstream cible.
  - Méthode inconnue → `McpError::MethodNotFound` (`-32601`).
- Hot-reload : `reload_config` et `toggle_server` émettent `notifications/tools/list_changed`, `notifications/resources/list_changed`, `notifications/prompts/list_changed`. `close_session` ferme à la fois les instances `per-session` du superviseur ET `secret_proxy.clear_session`.

- [ ] **Step 2: Écrire les 3 tests E2E dans `crates/vaulty-mcp/tests/e2e_hub.rs`**

1. `e2e_blind_injection_with_real_http_mcp_server_and_dlp_redaction`
2. `e2e_single_server_view_preserves_bare_tool_names_and_enforces_canonical_policy`
3. `e2e_hot_reload_toggle_emits_list_changed_isolates_crashing_server_and_resolves_resource_collisions`

- [ ] **Step 3: Vérifier `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` et commiter**

```bash
git add crates/vaulty-mcp/src/hub.rs crates/vaulty-mcp/src/lib.rs crates/vaulty-mcp/tests/e2e_hub.rs
git commit -m "feat(mcp): add McpHub multiplexer, virtual vaulty server, hot-reload, and E2E integration tests"
```
