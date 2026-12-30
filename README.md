# Vaulty

**Vaulty** is a standalone, cross-platform Rust MCP (*Model Context Protocol*) hub and blind secret proxy distributed as a single native binary (`vaulty`).

It centralizes all of your upstream MCP servers (`stdio`, `Streamable HTTP`, and `SSE`), distributes them across **local** and **cloud** AI clients via scoped profiles, keeps API credentials encrypted in a single vault (never written in plaintext to client configs), and enables **Blind Secret Injection** so AI agents can use sensitive user secrets (cards, IBANs, passwords, tokens) without ever seeing their values.

---

## Architecture

Vaulty is organized as a 6-crate Cargo workspace with an acyclic dependency graph (`unsafe_code = "forbid"`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`):

```text
  Local Clients (Claude Desktop, Claude Code,        Cloud Clients (ChatGPT, Claude.ai)
  Codex, Antigravity, Gemini CLI, Cursor, ...)                       | HTTPS (Tunnel)
         | Local HTTP or `vaulty bridge`                             v
         | (stdio <-> IPC)                        +------------------------------------+
         v                                        |           vaulty-remote            |
+-------------------------------+                 |   Streamable HTTP + OAuth 2.1      |
|  CLI / TUI (ratatui) --IPC----+---------------> |   PKCE S256 / DCR / Pairing PIN    |
+-------------------------------+                 +------------------+-----------------+
                                                                     |
                                                  +------------------v-----------------+
                                                  |      vaulty-cli (`daemon`)         |
                                                  |  IPC control + Supervision + Logs  |
                                                  +---------+----------------+---------+
                                                            |                |
                                                  +---------v------+  +------v---------+
                                                  |   vaulty-mcp   |  |  vaulty-vault  |
                                                  | Multiplexer &  |  | Envelope Crypto|
                                                  | Secret Proxy   |  | Keychain/Argon2|
                                                  +---------+------+  +----------------+
                                                            |
                                                  Upstream MCP Servers (stdio / HTTP / SSE)
```

| Crate | Responsibility |
| --- | --- |
| `vaulty-core` | Domain config (`config.toml` v1), OS path resolution (`VAULTY_HOME` override), IPC DTOs, policy validation |
| `vaulty-vault` | `vault.enc` envelope encryption (`XChaCha20-Poly1305`), OS Keyring & `Argon2id` backends, `secret://infra/` resolution, `Zeroizing` memory hygiene |
| `vaulty-mcp` | Upstream transports (`stdio`, `http`, `sse`), supervisor/circuit-breaker, hub multiplexing, virtual `vaulty` server, Blind Secret Injection & Aho-Corasick DLP |
| `vaulty-clients` | Local client auto-detection, secret-extracting `import`, timestamped backups, diffs, atomic `connect`/`disconnect` patches |
| `vaulty-remote` | Loopback Axum Streamable HTTP server, OAuth 2.1 + PKCE S256 + DCR, 6-digit pairing PIN, local `/approve/{token}` page, pluggable tunnel drivers |
| `vaulty-cli` | Single `vaulty` binary: `clap` CLI, interactive 5-tab `ratatui` TUI, `daemon`, `bridge`, OS notifications, and `doctor` |

---

## Install

### One-line installer (recommended — verifies SHA-256)

**macOS / Linux** (installs to `~/.local/bin`, override with `VAULTY_INSTALL_DIR`, pin version with `VAULTY_VERSION=v0.2.0`):

```sh
curl -fsSL https://raw.githubusercontent.com/Theorhd/Vaulty/main/install.sh | sh
```

**Windows (PowerShell)** (installs to `%LOCALAPPDATA%\Programs\Vaulty\bin` and adds it to your user `PATH`):

```powershell
irm https://raw.githubusercontent.com/Theorhd/Vaulty/main/install.ps1 | iex
```

### Prebuilt binaries

Download the archive for your platform (`aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, or `x86_64-pc-windows-msvc`) and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/Theorhd/Vaulty/releases).

### Via Cargo

```sh
cargo install --git https://github.com/Theorhd/Vaulty.git vaulty-cli
```

---

## Build & Requirements

- **Rust toolchain:** `>= 1.89` (MSRV declared in `Cargo.toml`)
- **Linux build dependencies:**
  ```sh
  sudo apt-get update && sudo apt-get install -y --no-install-recommends pkg-config libdbus-1-dev
  ```
- **Build:**
  ```sh
  cargo build --release --bin vaulty
  ```
  The compiled binary is written to `target/release/vaulty` (or `target\release\vaulty.exe` on Windows).

### Default Storage Locations

All paths can be overridden with `VAULTY_HOME` (useful for isolated testing or profiles):

- **macOS / Linux:** `${XDG_CONFIG_HOME:-~/.config}/vaulty/` (`config.toml`, `vault.enc`, `backups/`) and `${XDG_STATE_HOME:-~/.local/state}/vaulty/` (`vaulty.sock`, `state.json`, `audit.jsonl`, `logs/vaulty.log`).
- **Windows:** `%APPDATA%\vaulty\` and `%LOCALAPPDATA%\vaulty\`, with IPC over `\\.\pipe\vaulty-<user>`.

---

## Quickstart

### Interactive TUI

Run `vaulty` with no subcommand inside a TTY to open the 5-tab `ratatui` interface:

- **Tabs (`1`–`5` / `Tab`):** `Servers`, `Clients`, `Secrets`, `Profiles`, `Logs`
- **Global approval modal:** intercepts `ApprovalRequested` events with full tool/argument preview, countdown timer, and approve/deny controls.

### CLI Workflow

```sh
# 1. Add and inspect upstream MCP servers (secrets stay in vault via secret://infra/...)
vaulty add github --command npx --arg=-y --arg=@modelcontextprotocol/server-github \
  --env GITHUB_PERSONAL_ACCESS_TOKEN=secret://infra/github_token
vaulty ls --json

# 2. Import existing servers from detected local clients (migrating detected secrets)
vaulty import --dry-run
vaulty import --all --yes

# 3. Create a scoped profile for cloud exposure
vaulty profile create cloud-safe --expose-user-secrets false --server github
vaulty profile set-tool-rule cloud-safe github --deny 'delete_*' --deny 'push_files'

# 4. Store a user secret for Blind Secret Injection (values are NEVER accepted as CLI args)
vaulty secret set CARD_NUM --kind user \
  --label "Main card" \
  --allow-tool 'playwright:fill' \
  --approval always \
  --block-images true

# Non-interactive pipe example:
printf '%s\n' "$CARD_VALUE" | vaulty secret set CARD_NUM --kind user --value-stdin
vaulty secret ls --json

# 5. Connect local clients (preview with --dry-run first)
vaulty connect cursor --profile default --mode http --dry-run
vaulty connect cursor --profile default --mode http
vaulty connect claude_desktop --profile default --mode bridge

# 6. Run and inspect the daemon
vaulty up              # detached daemon (or `vaulty up --foreground`)
vaulty status --json
vaulty logs -n 50      # add -f to follow live DLP-redacted logs
vaulty doctor --json   # runs 6 diagnostic checks; exits 1 on error
vaulty down

# 7. Cloud pairing and approvals
vaulty pair --profile cloud-safe --ttl 300
vaulty cloud clients --json
vaulty cloud revoke <client_id>
vaulty approve --list
vaulty approve <request_id> --once   # or --session / --deny
```

Pass `--json` globally on read commands (`ls`, `status`, `doctor`, `secret ls`, `profile ls`, `clients`, `cloud clients`, `logs`, `approve --list`) for machine-readable output.

---

## Supported Clients

### Local Clients (`vaulty-clients`)

- **Claude Desktop** (default: `vaulty bridge` over `stdio`)
- **Claude Code** (default: local HTTP)
- **Codex** (TOML via `toml_edit`, preserves comments/unrelated config)
- **Antigravity**
- **Gemini CLI**
- **Cursor**
- **Windsurf**
- **VS Code**
- **Generic** (custom JSON/TOML path via `--config-path`)

`vaulty connect` creates a timestamped backup before applying atomic patches and generates a per-client loopback Bearer token (stored hashed via SHA-256 in `state.json`) for HTTP mode. `vaulty disconnect` removes only Vaulty-managed entries and revokes the client's loopback tokens.

### Cloud Clients (`vaulty-remote`)

ChatGPT and Claude.ai connect via **Streamable HTTP** protected by embedded **OAuth 2.1**:

- RFC 9728 (`/.well-known/oauth-protected-resource`) & RFC 8414 (`/.well-known/oauth-authorization-server`)
- RFC 7591 Dynamic Client Registration (`POST /oauth/register`)
- Mandatory **PKCE S256** and explicit pairing window protected by a **6-digit PIN** (`vaulty pair`, invalidated after 3 failed attempts)
- Short-lived Ed25519 JWT access tokens + rotating SHA-256-hashed refresh tokens with immediate revocation (`vaulty cloud revoke`)
- Pluggable HTTPS tunnel drivers (`[tunnel].driver` in `config.toml`):
  - `tailscale` (Tailscale Funnel — permanent `https://<host>.<tailnet>.ts.net` URL)
  - `cloudflared_quick` (zero-account `trycloudflare.com` tunnel)
  - `cloudflared_named` (uses `cloudflare_token = "secret://infra/<key>"` passed via `TUNNEL_TOKEN` env var, never argv)
  - `external` (BYO HTTPS reverse proxy such as Caddy, Nginx, or ngrok)

---

## Blind Secret Injection

When a profile sets `expose_user_secrets = true`, Vaulty exposes the internal `vaulty__list_secrets` tool returning only metadata and placeholder syntax (`{{vault:KEY}}`) — never secret values.

Any tool call containing `{{vault:KEY}}` passes through a 4-gate proxy:

1. **Policy gate (deny-by-default):** verifies `KEY` exists in the `user` namespace, the profile enables `expose_user_secrets`, and the canonical `<server>:<tool>` pair matches `allowed_tools`.
2. **Human-in-the-loop gate:** blocks on approval (`always` or `session`) via the TUI modal, `vaulty approve`, or the loopback-only local approval URL (`http://127.0.0.1:<port>/approve/{token}`), with bounded timeout (`approval_timeout_secs`, default `120s`).
3. **Ephemeral in-memory injection:** decrypts only approved keys into `Zeroizing<String>`, injects them into the upstream call arguments, writes a value-free record to `audit.jsonl`, and drops the buffers immediately.
4. **Outbound DLP redaction & image blocking:** runs an Aho-Corasick automaton covering raw, whitespace/hyphen-stripped, percent-encoded, and Base64 variants across upstream responses and errors (replacing matches with `[REDACTED:<KEY>]`). When `block_images = true` (default), image content blocks in that call's response are stripped and replaced with `[IMAGE BLOCKED BY VAULTY SECRET POLICY]`.

---

## Security Model & Known Limits

### Security Properties

- **Encrypted storage:** all secrets and the OAuth signing seed live in a single `vault.enc` encrypted with `XChaCha20-Poly1305` (header authenticated as AAD), backed by the OS Keyring by default or `Argon2id` passphrase (`m=65536 KiB, t=3, p=4`) for headless environments.
- **Strict file permissions:** on Unix, Vaulty directories use `0700` and sensitive files (`config.toml`, `vault.enc`, `state.json`, `audit.jsonl`, `vaulty.sock`) use `0600`.
- **Namespace separation:** infrastructure secrets (`secret://infra/<key>`, resolved for MCP env/headers/URLs and `cloudflared_named` tokens) are strictly isolated from user blind-injection secrets (`{{vault:<KEY>}}`).
- **No secrets on CLI argv:** `vaulty secret set` rejects positional secret values and `--value` flags; values are read strictly from a masked terminal prompt or `--value-stdin`.
- **Loopback-only approval & hardened HTTP:** Vaulty binds strictly to `127.0.0.1:<port>` (never `0.0.0.0`), validates `Host`/`Origin` headers against DNS rebinding/CSRF, and rejects proxy/tunnel headers (`X-Forwarded-For`, `CF-Connecting-IP`, `Tailscale-User-Login`) on `/approve/{token}`.
- **Safe OS notifications:** native notification helpers omit secret values and never emit the one-time approval URL into OS Notification Center history.

### Known Limits

- **Host compromise:** Vaulty does not defend against a compromised host OS, root attacker, or malware running under the same user account.
- **MCP boundary only:** Blind Secret Injection protects tool calls routed through Vaulty; it cannot intercept native tools inside an AI client that bypass MCP.
- **Trusted upstream recipient:** an upstream MCP server that is explicitly approved in `allowed_tools` necessarily receives the plaintext secret to perform the action and could exfiltrate it out-of-band. Strict allowlists and human approval mitigate prompt-injection risks, not a malicious approved server.
- **Coarse visual leak protection:** text-based DLP cannot redact pixels in screenshots. Image stripping (`block_images = true`) is coarse (all image blocks in that response are dropped); setting `block_images = false` exposes unmasked fields rendered into screenshots.
- **Subprocess tree termination:** OS-level `-pgid` `SIGTERM` -> `SIGKILL` escalation and Windows Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) are deferred under the workspace's `unsafe_code = "forbid"` lint. Current child cleanup relies on `tokio::process::Command::kill_on_drop(true)` (plus Unix `process_group(0)` isolation in `vaulty-mcp`).
- **Windows Named Pipe multi-user isolation:** on Windows, v1 uses `\\.\pipe\vaulty-<sanitized_USER_or_USERNAME>` with `reject_remote_clients(true)` and Tokio's default pipe security descriptor (no raw Win32 per-SID DACL under `unsafe_code = "forbid"`). Single-user hosts are recommended for v1; per-SID DACLs are tracked for post-v1.

---

## Testing & CI

Run the full verification suite locally:

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --bin vaulty
```

End-to-end tests live in `crates/vaulty-cli/tests/`:
- `e2e_daemon_bridge.rs`: daemon IPC, `vaulty bridge` auto-spawn, hot-reload notifications, blind secret injection, DLP redaction, and audit logging.
- `e2e_cli.rs`: compiled `vaulty` binary lifecycle tests executed against isolated `VAULTY_HOME` directories and an Argon2id passphrase vault (never touching user config or OS keyring).

GitHub Actions (`.github/workflows/ci.yml`) runs formatting, Clippy, workspace tests, and release builds on `macos-latest`, `ubuntu-latest`, and `windows-latest`.

## License

Dual-licensed under `MIT OR Apache-2.0`.
