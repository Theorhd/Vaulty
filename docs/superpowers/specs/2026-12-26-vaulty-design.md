# Vaulty — Spécification de Design (v1)

**Date :** 2026-12-26  
**Statut :** Validé en conception — en attente de relecture finale avant plan d'implémentation  
**Stack :** Rust (Workspace Cargo, binaire unique `vaulty`, cross-platform macOS / Windows / Linux)

---

## 1. Contexte et Objectifs

**Vaulty** est un programme terminal 100 % local (standalone) qui centralise tous les serveurs MCP (*Model Context Protocol*) d'un utilisateur et les met à disposition de l'ensemble de ses clients MCP — **locaux** (Claude Desktop, Claude Code, Codex, Antigravity, Gemini CLI, Cursor, Windsurf, VS Code) et **cloud** (ChatGPT, Claude.ai) — dès la v1.

### Objectifs principaux
1. **Source unique de vérité** : configurer chaque serveur MCP une seule fois et le distribuer à tous les clients avec des profils dédiés (`default`, `work`, `cloud-safe`, etc.).
2. **Zéro secret en clair dans les configs clients** : les clés API des serveurs MCP restent chiffrées dans Vaulty et ne sont jamais écrites dans les fichiers JSON/TOML des clients.
3. **Exposition cloud sécurisée sans SaaS tiers** : connecter ChatGPT et Claude.ai à ses MCP locaux via Streamable HTTP + OAuth 2.1 embarqué + tunnel HTTPS pluggable.
4. **Injection Aveugle de Secrets (*Blind Secret Injection*)** : permettre à un agent IA d'utiliser des informations confidentielles utilisateur (numéro de carte bancaire, CVV, date d'expiration, IBAN, mots de passe…) dans des appels d'outils MCP **sans jamais les lire ni les voir** dans son contexte ou ses réponses, grâce à un proxy d'injection avec approbation humaine et redaction DLP sortante.
5. **Expérience terminal soignée** : CLI scriptable (`clap`) + TUI interactive temps réel (`ratatui`) distribués dans un seul binaire natif sans dépendance runtime.

---

## 2. Périmètre v1 vs v1.5

### Inclus en v1
- **Coffre chiffré (`vaulty-vault`)** : chiffrement par enveloppe (`XChaCha20-Poly1305`) avec clé maître stockée dans l'OS Keychain (macOS Keychain, Windows Credential Manager, Linux Secret Service) et fallback mot de passe maître (`Argon2id`) pour environnements headless / opt-in.
- **Deux namespaces de secrets isolés** : `infra` (clés API des MCPs) et `user` (données confidentielles pour Injection Aveugle).
- **Moteur MCP unifié (`vaulty-mcp`)** : transports upstream `stdio`, `Streamable HTTP`, `SSE` ; lazy start, idle timeout, auto-restart avec circuit-breaker ; modes `shared` et `per-session` (relais `roots`/`cwd`) ; multiplexage `tools`/`resources`/`prompts` ; hot-reload (`notifications/tools/list_changed`).
- **Profils & filtrage d'outils** : profils nommés + règles glob `allow`/`deny` appliquées sur `tools/list` et re-vérifiées sur `tools/call`.
- **Injection Aveugle de Secrets + Human-in-the-loop** : serveur MCP interne `vaulty` (`vaulty__list_secrets`), policy *deny-by-default*, approbation interactive (TUI + notification OS + page locale de secours + CLI `vaulty approve`), injection mémoire éphémère (`Zeroizing`), redaction DLP sortante (Aho-Corasick) et blocage optionnel des images (`block_images`).
- **Connecteurs clients locaux (`vaulty-clients`)** : auto-détection cross-platform, `vaulty import` (migration MCP + extraction automatique des secrets), `vaulty connect`/`disconnect` avec backup et diff, shim `vaulty bridge` (`stdio` ↔ IPC avec auto-spawn du daemon).
- **Exposition Cloud (`vaulty-remote`)** : Streamable HTTP, serveur OAuth 2.1 + PKCE S256 + DCR + code d'appairage local, drivers tunnel Tailscale Funnel, Cloudflare Tunnel (Quick & Named) et BYO HTTPS.
- **Interface (`vaulty-cli`)** : CLI complet (`--json` pour lecture/scripts), TUI `ratatui` 5 onglets + modale globale d'approbation, `vaulty doctor`.

### Explicitement reporté en v1.5 (YAGNI)
- Mode **Meta-Tools** (`search_tools` / `describe_tool` / `call_tool`) activable par profil.
- **OAuth Upstream centralisé** (en v1, les MCP distants s'authentifient par headers/Bearer depuis `secret://infra/...`).
- **Installation en service OS natif** (`launchd`, `systemd --user`, Windows Task Scheduler) — en v1 le daemon est lancé par `vaulty up` ou auto-démarré par `vaulty bridge` et la TUI.
- **Export / Import chiffré portable** inter-machines (`vaulty export --encrypted`).

---

## 3. Architecture Modulaire (Cargo Workspace)

```text
  Clients Locaux (Claude, Codex,         Clients Cloud (ChatGPT, Claude.ai)
  Antigravity, Gemini, Cursor...)                       │ HTTPS (Tunnel)
         │ HTTP local ou `vaulty bridge`                ▼
         │ (stdio ↔ IPC)                ┌──────────────────────────────┐
         ▼                              │        vaulty-remote         │
┌─────────────────────────────┐         │ Streamable HTTP + OAuth 2.1  │
│  CLI / TUI (ratatui) ──IPC──┼────►┌───┴──────────────────────────────┴───┐
└─────────────────────────────┘     │     vaulty-cli (mode `daemon`)       │
                                    │  API contrôle + Orchestration + Logs │
                                    └──────────┬───────────────┬───────────┘
                                               ▼               ▼
                                    ┌─────────────────┐ ┌─────────────────┐
                                    │   vaulty-mcp    │ │  vaulty-vault   │
                                    │ Multiplexer &   │ │ Envelope Crypto │
                                    │ Secret Proxy    │ │ Keychain/Argon2 │
                                    └────────┬────────┘ └─────────────────┘
                                             ▼
                                  Serveurs MCP Upstream (stdio / HTTP / SSE)
```

### Découpage en 6 crates (graphe de dépendances acyclique)

| Crate | Responsabilité unique | Dépendances internes |
|---|---|---|
| **`vaulty-core`** | Modèles de domaine (`Config`, `ServerConfig`, `Profile`, `UserSecretPolicy`, `ClientBinding`), résolution chemins OS, parsing/validation `config.toml`, DTOs IPC, types d'erreurs. | *(aucune)* |
| **`vaulty-vault`** | Trait `SecretStore`, chiffrement par enveloppe (`vault.enc`), backends `OsKeyring` et `Argon2id`, résolution `secret://infra/...`, hygiène mémoire (`Zeroizing`). | `vaulty-core` |
| **`vaulty-mcp`** | Transports upstream (`stdio`, `http`, `sse`), supervision processus, multiplexeur MCP (`McpHub`), serveur virtuel `vaulty`, middleware d'injection aveugle & DLP (`SecretProxyMiddleware`). | `vaulty-core`, `vaulty-vault` |
| **`vaulty-remote`** | Serveur Axum Streamable HTTP, serveur OAuth 2.1 / PKCE / DCR, page locale de consentement/approbation, trait `TunnelDriver` (`tailscale`, `cloudflared`, `byo`). | `vaulty-core`, `vaulty-mcp`, `vaulty-vault` |
| **`vaulty-clients`** | Trait `ClientConnector`, adaptateurs par client (macOS/Windows/Linux), `import` avec extraction des secrets, backup horodaté, diff et patch atomique. | `vaulty-core`, `vaulty-vault` |
| **`vaulty-cli`** | Binaire unique `vaulty` : CLI `clap`, TUI `ratatui`, orchestrateur `daemon` (IPC local + supervision globale), shim `bridge` (`stdio` ↔ IPC), `doctor`. | Tous les crates ci-dessus |

---

## 4. Stockage, Coffre de Secrets & Configuration

### 4.1 Arborescence cross-platform
Surchargeable globalement via la variable d'environnement `VAULTY_HOME` (utile pour les tests et profils isolés).

| Type | macOS / Linux | Windows | Contenu |
|---|---|---|---|
| **Config** | `${XDG_CONFIG_HOME:-~/.config}/vaulty/` | `%APPDATA%\vaulty\` | `config.toml`, `vault.enc`, `backups/` |
| **État / Runtime** | `${XDG_STATE_HOME:-~/.local/state}/vaulty/` | `%LOCALAPPDATA%\vaulty\` | `vaulty.sock` (Unix), `state.json` (OAuth + métadonnées), `audit.jsonl`, `logs/vaulty.log` |
| **IPC Windows** | — | `\\.\pipe\vaulty-<user-sid>` | Named Pipe (ACL restreinte au SID courant) |

Tous les répertoires sont créés en `0700` et tous les fichiers sensibles (`vault.enc`, `state.json`, `audit.jsonl`, `vaulty.sock`) en `0600` sous Unix ; sous Windows, une DACL restreinte à l'utilisateur courant est appliquée.

### 4.2 Coffre par Envelope Encryption (`vault.enc`)
Afin d'éviter les popups Keychain répétitifs sur macOS et la limite de 2 560 octets par entrée de Windows Credential Manager, **toutes les valeurs secrètes** sont chiffrées dans un fichier unique `vault.enc` :

- **Format binaire** :
  - `magic` : 4 octets (`"VLTY"`)
  - `version` : `u16` (`1`)
  - `kdf_mode` : `u8` (`0` = DEK 256 bits stockée dans OS Keychain sous `service="vaulty", account="master-key"` ; `1` = clé dérivée par **Argon2id** `m=65536 KiB, t=3, p=4` depuis un mot de passe maître)
  - `salt` : 16 octets (utilisé si `kdf_mode == 1`, sinon zéros)
  - `nonce` : 24 octets générés via CSPRNG (`OsRng`) à chaque écriture
  - `ciphertext` : chiffrement authentifié **XChaCha20-Poly1305** (avec l'en-tête comme AAD) d'un payload JSON `{ "infra": { ... }, "user": { ... }, "oauth_signing_key": "..." }`
- **Écriture atomique** : écriture dans `vault.enc.tmp` → `sync_all()` → `rename()` sous verrou de fichier exclusif (`fs2`).
- **Auto-détection du backend** : `OsKeyring` par défaut sur Desktop ; si indisponible (Linux headless / SSH sans D-Bus Secret Service) ou si l'utilisateur choisit `vaulty vault init --passphrase`, bascule proprement en mode `Argon2id` avec verrouillage automatique configurable (`auto_lock_secs`, défaut `900` en mode passphrase).
- **Hygiène mémoire** : chaque valeur déchiffrée est encapsulée dans `Zeroizing<String>` / `SecretString` (aucune implémentation `Display`/`Debug` exposant la valeur).

### 4.3 Schéma `config.toml` (`version = 1`)
Fichier déclaratif, lisible, sans aucun secret en clair :

```toml
version = 1

[daemon]
host = "127.0.0.1"
port = 4173
approval_timeout_secs = 120
auto_lock_secs = 900               # Utilisé en mode passphrase (0 = désactivé)
log_level = "info"

[tunnel]
driver = "tailscale"               # "none" | "tailscale" | "cloudflared_quick" | "cloudflared_named" | "external"
profile = "cloud-safe"             # Profil exposé par défaut sur l'endpoint public
public_url = ""                    # Requis uniquement si driver = "external"
# cloudflare_token = "secret://infra/cloudflare_tunnel_token"

[servers.github]
enabled = true
transport = "stdio"                # "stdio" | "http" | "sse"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]
env = { GITHUB_PERSONAL_ACCESS_TOKEN = "secret://infra/github_token" }
lifecycle = "shared"               # "shared" | "per-session"
idle_timeout_secs = 300

[servers.linear]
enabled = true
transport = "http"
url = "https://mcp.linear.app/mcp"
headers = { Authorization = "Bearer secret://infra/linear_api_key" }
lifecycle = "shared"

[servers.playwright]
enabled = true
transport = "stdio"
command = "npx"
args = ["-y", "@playwright/mcp"]
lifecycle = "per-session"
idle_timeout_secs = 180

[profiles.default]
servers = ["github", "linear", "playwright"]
expose_user_secrets = true

[profiles.cloud-safe]
servers = ["github", "playwright"]
expose_user_secrets = true
[profiles.cloud-safe.tools.github]
deny = ["delete_*", "push_files", "merge_*"]

[user_secrets.NUMEROS_CB_1]
description = "Numéro de carte bancaire principale"
tags = ["paiement", "cb"]
allowed_tools = ["playwright:browser_type", "playwright:fill"] # Format canonique "<server>:<tool>" (globs supportés)
approval = "always"                # "always" | "session" | "auto"
block_images = true

[clients.claude_code]
profile = "default"
mode = "hub"                       # "hub" | "per-server"
transport = "http"                 # "http" | "stdio"
managed_entries = ["vaulty"]
```

---

## 5. Moteur MCP (`vaulty-mcp`) & Injection Aveugle

### 5.1 Transports Upstream & Supervision
- **`StdioTransport`** :
  - Spawn asynchrone (`tokio::process::Command`), framing JSON-RPC NDJSON sur `stdin`/`stdout`, `stderr` redirigé vers le ring-buffer de logs du daemon (purgé par le DLP).
  - **Anti-orphelins cross-platform** : `process_group` + `SIGTERM` → grâce 3 s → `SIGKILL` sous Unix ; assignation à un **Windows Job Object** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) sous Windows.
  - **Résolution d'exécutables** : enrichissement automatique du `PATH` sur macOS (`/opt/homebrew/bin`, `/usr/local/bin`, `~/.local/bin`, shims `nvm`/`fnm`/`volta`) pour les clients GUI ; résolution `.cmd`/`.bat`/`.exe` (`npx.cmd`, `uvx.exe`) sous Windows.
- **`StreamableHttpTransport`** : client `reqwest` gérant `POST` JSON-RPC, `Mcp-Session-Id`, `MCP-Protocol-Version` et réponses JSON directes ou flux SSE (`text/event-stream`).
- **`LegacySseTransport`** : `GET` sur l'endpoint SSE → récupération de l'URL `endpoint` → `POST` JSON-RPC.
- **`UpstreamSupervisor`** :
  - États : `Stopped`, `Starting`, `Ready`, `Degraded`, `Failed`, `Stopping`.
  - **Lazy start** au premier `tools/list` (ou cache des capacités) / `tools/call`.
  - **Idle shutdown** après `idle_timeout_secs` sans requête active (`0` = désactivé).
  - **Backoff & circuit-breaker** : reconnexion `1s → 2s → 4s → 8s → 30s` ; passage en `Failed` après 5 crashs en moins de 60 s (réinitialisable par `r` dans la TUI ou `vaulty restart`).
  - **Isolation `shared` vs `per-session`** : `shared` mutualise une instance unique ; `per-session` démarre une instance dédiée par session client et lui transmet le `cwd` et les `roots` MCP du client.

### 5.2 Multiplexage & Routage Downstream (`McpHub`)
- **Vues exposées** :
  - `/mcp` → profil `default`
  - `/p/<profile>/mcp` → profil nommé `<profile>`
  - `/s/<server>/mcp` → serveur unique (mode 1-pour-1)
- **Namespacing** :
  - En mode hub/profil (`/mcp`, `/p/<profile>/mcp`) : outils et prompts préfixés `<server>__<name>` (ex. `github__create_issue`). Les URIs de ressources sont routées via une table interne `uri → server_id` (avec préfixage `vaulty://<server>/...` uniquement en cas de collision).
  - En mode serveur unique (`/s/<server>/mcp`) : noms originaux conservés tels quels.
- **Double filtrage `allow`/`deny`** : appliqué lors de `tools/list` **et** re-contrôlé à chaque `tools/call` (règles glob : si `allow` est défini, seuls les outils matchant `allow` et ne matchant pas `deny` passent).
- **Hot-reload** : toute modification d'état de serveur, de profil ou de `user_secrets` diffuse `notifications/tools/list_changed` (ainsi que `resources`/`prompts`) à toutes les sessions actives.

### 5.3 Serveur Virtuel Interne `vaulty` & Pipeline d'Injection Aveugle
Quand un profil a `expose_user_secrets = true`, Vaulty expose l'outil interne :
- **`vaulty__list_secrets(tag?: string)`** : renvoie la liste des clés autorisées (`key`, `description`, `tags`, `allowed_tools`, `approval`, `placeholder: "{{vault:<KEY>}}"`). **Ne renvoie jamais aucune valeur.**

Lorsqu'un client appelle un outil MCP dont les arguments JSON contiennent un ou plusieurs motifs `{{vault:<KEY>}}`, `SecretProxyMiddleware` exécute **4 étapes séquentielles obligatoires** :

1. **Policy Gate (*deny-by-default*)** :
   - Vérifie que `<KEY>` existe dans le namespace `user`, que le profil autorise `expose_user_secrets`, et que la paire canonique `(server_id, upstream_tool_name)` matche une règle `<server>:<tool>` de `allowed_tools` (identique en mode hub `/mcp` comme en mode `/s/<server>/mcp`).
   - En cas d'échec : refus immédiat par erreur JSON-RPC explicite (sans révéler si la clé existe ou non hors politique) + entrée d'audit `DENIED_POLICY`.
2. **Human-in-the-loop Gate** :
   - Si `approval == "always"` (défaut) ou `approval == "session"` (première utilisation dans cette session) :
     - Crée une `ApprovalRequest` contenant : identifiant unique, nom du client appelant (ex. `Claude Code`, `ChatGPT`), profil, serveur & outil cible, **arguments complets visibles** (avec placeholders mis en évidence, ex. sélecteur CSS `#card` / URL cible) et liste des clés demandées.
     - Suspend l'appel JSON-RPC (timeout `approval_timeout_secs`, défaut 120 s) tout en envoyant des heartbeats SSE (`: keep-alive`) et `notifications/progress` (si le client a fourni un `progressToken`) pour prévenir les timeouts réseau/client.
     - Notifie simultanément la **TUI** (modale prioritaire), le système de **notifications OS natives** (macOS / Windows / Linux) avec un lien à usage unique vers la page locale `http://127.0.0.1:<port>/approve/<one-time-token>` (uniquement accessible depuis loopback), et `vaulty approve` en CLI.
     - En cas de refus ou timeout : erreur JSON-RPC `-32001` (`Approval denied or timed out`) + entrée d'audit `DENIED_USER` / `TIMED_OUT`.
3. **Injection éphémère en mémoire** :
   - Déchiffre uniquement les clés approuvées dans `Zeroizing<String>`.
   - Remplace récursivement les placeholders dans les chaînes de `params.arguments`, transmet l'appel à l'upstream, puis drop immédiatement les buffers en mémoire (`zeroize`).
   - Enregistre dans `audit.jsonl` : `{ timestamp, client, profile, server, tool, secret_keys, decision }` (jamais la valeur).
4. **DLP Redaction Sortante (Aho-Corasick)** :
   - Pour chaque valeur injectée, construit un automate **Aho-Corasick** couvrant 4 formes : valeur brute, valeur normalisée sans espaces ni tirets (critique pour numéros CB/IBAN), encodage URL (`percent-encoding`), et encodage Base64.
   - Parcourt récursivement tous les blocs texte/JSON de la réponse upstream (résultat **et** message d'erreur éventuel) et remplace chaque occurrence par `[REDACTED:<KEY>]`.
   - Si au moins un secret injecté a `block_images = true`, tout bloc `content` de type `image` dans la réponse de cet appel est retiré et remplacé par un bloc texte `[IMAGE BLOCKED BY VAULTY SECRET POLICY]`.

### 5.4 Limites de sécurité assumées (documentées à l'utilisateur)
- **Périmètre MCP uniquement** : l'injection aveugle protège tout outil invoqué via Vaulty, mais n'intercepte pas un outil natif interne du client IA qui contournerait MCP.
- **Confiance au serveur MCP destinataire** : le serveur upstream autorisé dans `allowed_tools` reçoit nécessairement la valeur en clair pour exécuter l'action (ex. saisir le champ navigateur). L'allowlist stricte et l'approbation humaine mitigent les attaques par *prompt injection*.
- **Fuites visuelles** : si `block_images = false` sur un secret et qu'un champ web non masqué est capturé en screenshot, le DLP textuel ne floute pas les pixels. `block_images = true` est donc la valeur par défaut à la création d'un secret utilisateur.

---

## 6. Connecteurs Clients Locaux (`vaulty-clients`) & Shim `vaulty bridge`

### 6.1 Clients supportés en v1

| Client | macOS | Linux | Windows | Format | Mode par défaut |
|---|---|---|---|---|---|
| **Claude Desktop** | `~/Library/Application Support/Claude/claude_desktop_config.json` | `~/.config/Claude/claude_desktop_config.json` | `%APPDATA%\Claude\claude_desktop_config.json` | JSON | `vaulty bridge` (`stdio`) |
| **Claude Code** | `~/.claude.json` (+ `.mcp.json`) | `~/.claude.json` (+ `.mcp.json`) | `%USERPROFILE%\.claude.json` | JSON | HTTP local |
| **Codex** | `~/.codex/config.toml` | `~/.codex/config.toml` | `%USERPROFILE%\.codex\config.toml` | TOML (`toml_edit`) | HTTP local |
| **Antigravity** | `~/.gemini/antigravity/mcp_config.json` | `~/.gemini/antigravity/mcp_config.json` | `%USERPROFILE%\.gemini\antigravity\mcp_config.json` | JSON | HTTP local |
| **Gemini CLI** | `~/.gemini/settings.json` | `~/.gemini/settings.json` | `%USERPROFILE%\.gemini\settings.json` | JSON | HTTP local |
| **Cursor** | `~/.cursor/mcp.json` | `~/.cursor/mcp.json` | `%USERPROFILE%\.cursor\mcp.json` | JSON | HTTP local |
| **Windsurf** | `~/.codeium/windsurf/mcp_config.json` | `~/.codeium/windsurf/mcp_config.json` | `%USERPROFILE%\.codeium\windsurf\mcp_config.json` | JSON | HTTP local |
| **VS Code** | `~/Library/Application Support/Code/User/mcp.json` | `~/.config/Code/User/mcp.json` | `%APPDATA%\Code\User\mcp.json` | JSON | HTTP local |
| **Générique** | Chemin personnalisé `--file` | Chemin personnalisé `--file` | Chemin personnalisé `--file` | JSON / TOML | Configurable |

### 6.2 Opérations sûres (`import`, `connect`, `disconnect`)
- **`vaulty import`** : lit les serveurs configurés dans les clients détectés, déduplique par nom/commande, détecte par heuristique les variables d'environnement et headers sensibles (`*_KEY`, `*_TOKEN`, `*_SECRET`, `*_PASSWORD`, `*_AUTH`, `Authorization`, mots de passe dans URLs), demande confirmation (ou `--yes`), migre les valeurs dans `vault.enc` (`infra`) et écrit les définitions propres dans `config.toml`.
- **`vaulty connect <client> [--profile <p>] [--mode hub|per-server] [--transport http|stdio]`** :
  - Calcule et affiche un diff minimal avant modification.
  - Crée une sauvegarde horodatée dans `backups/<client>-<timestamp>.bak`.
  - Écrit atomiquement sans altérer les autres paramètres du client ni les commentaires TOML (`toml_edit`).
  - En mode HTTP local, génère un **token Bearer loopback dédié** à ce client/profil (stocké haché côté daemon) pour bloquer les appels CSRF navigateur sur `127.0.0.1` ; ce jeton n'expose jamais ni l'API de contrôle ni les secrets bruts du coffre. Pour un environnement sans aucun jeton dans les fichiers clients, `--transport stdio` (`vaulty bridge`) s'appuie uniquement sur les permissions OS du socket IPC (`0600` / Named Pipe ACL).
- **`vaulty disconnect <client>`** : supprime uniquement les entrées gérées par Vaulty (identifiées par le registre `[clients.<id>]` dans `config.toml`), en conservant intactes les autres configurations du client.

### 6.3 Shim `vaulty bridge`
- Lancé par les clients `stdio` : `vaulty bridge --profile <p>` ou `vaulty bridge --server <s>`.
- Se connecte au socket IPC local (`vaulty.sock` / Named Pipe Windows). Si le daemon ne répond pas, le démarre automatiquement en processus détaché et attend la disponibilité du socket (cible < 200 ms).
- Envoie le handshake initial (`client_id`, `profile`/`server`, `cwd`) puis relaie en streaming bidirectionnel les messages JSON-RPC `stdin/stdout ↔ IPC` (incluant les notifications serveur `list_changed` et `progress`).

---

## 7. Exposition Cloud Sécurisée (`vaulty-remote`)

### 7.1 Durcissement HTTP local & Routes Axum
Le serveur Axum écoute strictement sur `127.0.0.1:<port>` (jamais `0.0.0.0`) :
- **Anti-DNS rebinding / CSRF** : tout appel vérifie les headers `Host` (uniquement `127.0.0.1`, `localhost`, ou l'hôte du `public_url` tunnel actif) et `Origin`.
- **Séparation locale vs publique** : la route d'approbation web locale `/approve/<one-time-token>` refuse systématiquement toute requête comportant un en-tête de proxy/tunnel (`X-Forwarded-For`, `CF-Connecting-IP`, `Tailscale-User-Login`) ou un `Host` autre que `127.0.0.1`/`localhost`.

### 7.2 OAuth 2.1 embarqué (ChatGPT & Claude.ai)
Conforme à la spécification **MCP Authorization** :
- `GET /.well-known/oauth-protected-resource` (RFC 9728) : annonce le `resource` (URL publique) et `authorization_servers`.
- `GET /.well-known/oauth-authorization-server` (RFC 8414) : annonce `authorization_endpoint`, `token_endpoint`, `registration_endpoint`, `code_challenge_methods_supported: ["S256"]`.
- `POST /oauth/register` (RFC 7591 Dynamic Client Registration) : enregistre le client (ChatGPT / Claude.ai), valide les `redirect_uris` HTTPS (ou loopback).
- `GET/POST /oauth/authorize` :
  - **Protection par appairage explicite** : par défaut, la fenêtre d'appairage est **fermée** (retourne `403 Pairing mode disabled`).
  - L'utilisateur ouvre une fenêtre temporaire via `vaulty pair` ou touche `p` dans la TUI (TTL 5 min par défaut), ce qui génère un **code PIN à 6 chiffres** (invalidation après 3 essais erronés).
  - La page HTML de consentement affiche le nom du client, le profil demandé (ex. `cloud-safe`), la liste des serveurs MCP exposés, et exige le **code PIN** (ou un clic d'approbation dans la TUI).
- `POST /oauth/token` :
  - Vérifie le code d'autorisation à usage unique + **PKCE S256 obligatoire**.
  - Émet un **JWT signé Ed25519** (clé privée stockée dans `vault.enc`, TTL 15 min, claims `sub`, `client_id`, `profile`, `jti`) + un **Refresh Token opaque 256 bits** avec rotation à chaque usage (stocké haché SHA-256 dans `state.json`).
- `POST/GET/DELETE /mcp` et `/p/<profile>/mcp` :
  - Sans token valide : renvoie `401 Unauthorized` + header `WWW-Authenticate: Bearer resource_metadata="<public_url>/.well-known/oauth-protected-resource"`.
  - Révocation immédiate : révoquer un client dans `vaulty cloud revoke <id>` (ou touche `x` dans la TUI) invalide son refresh token et ajoute ses `jti` actifs en liste de révocation en mémoire.

### 7.3 Drivers de Tunnel HTTPS (`TunnelDriver`)
1. **`TailscaleFunnelDriver`** *(recommandé)* : vérifie `tailscale status`, active `tailscale funnel --bg <port>` (ou foreground supervisé), récupère l'URL HTTPS permanente `https://<machine>.<tailnet>.ts.net`.
2. **`CloudflaredDriver`** :
   - `cloudflared_quick` : lance `cloudflared tunnel --url http://127.0.0.1:<port>`, extrait l'URL `https://<rand>.trycloudflare.com` depuis `stderr` (zéro compte requis).
   - `cloudflared_named` : lance `cloudflared tunnel run --token <token-from-vault>` pour une URL HTTPS permanente sur le domaine de l'utilisateur.
3. **`ExternalByoDriver`** : aucun sous-processus lancé ; utilise `tunnel.public_url` (ex. derrière Caddy, Nginx, ngrok) pour configurer les métadonnées OAuth et la validation `Host`.

---

## 8. Protocole IPC, CLI & TUI (`vaulty-cli`)

### 8.1 IPC Local (Daemon ↔ CLI / TUI / Bridge)
- **Transport** : Unix Domain Socket (`vaulty.sock`, `0600`) sur macOS/Linux ; Named Pipe sécurisé sur Windows.
- **Protocole** : lignes JSON (NDJSON) typées dans `vaulty-core` :
  - Requêtes de contrôle (`Status`, `ListServers`, `ToggleServer`, `RestartServer`, `ReloadConfig`, `StartPairing`, `RevokeCloudClient`, `ResolveApproval`, `ListSecrets`, `UnlockVault`, `LockVault`).
  - Abonnement événementiel (`SubscribeEvents` → `ServerStateChanged`, `ApprovalRequested`, `ApprovalResolved`, `TunnelStateChanged`, `LogEntry`).
  - Canal MCP multiplexé dédié pour `vaulty bridge`.

### 8.2 Arborescence CLI (`clap`)
- `vaulty` → lance la TUI (auto-spawn du daemon).
- **Serveurs MCP** : `add`, `ls`, `edit`, `rm`, `enable`, `disable`, `restart`, `import [--from <clients>]`.
- **Secrets** : `secret set <KEY> --user|--infra` (lecture sans écho terminal via `rpassword`, jamais en argument CLI pour éviter l'historique shell ; `--desc`, `--allow-tool <server:tool>`, `--approval`, `--block-images`), `secret ls`, `secret rm`, `lock`, `unlock`.
- **Profils & Clients** : `profile ls|create|edit|rm`, `connect [client|all] [--profile <p>] [--mode hub|per-server] [--transport http|stdio]`, `disconnect [client|all]`.
- **Daemon & Cloud** : `up [--tunnel <driver>] [--profile <p>]`, `down`, `status`, `logs [-f] [--server <s>]`, `pair [--ttl 5m] [--profile <p>]`, `cloud clients`, `cloud revoke <id>`, `approve`.
- **Interne & Diagnostic** : `bridge --profile <p> | --server <s>`, `daemon`, `doctor`.
- Drapeau global `--json` sur toutes les commandes de lecture (`ls`, `status`, `doctor`, `cloud clients`).

### 8.3 TUI Interactive (`ratatui`)
- **Barre supérieure** : statut Daemon (`● UP`), Coffre (`🔓 Unlocked` / `🔒 Locked`), Tunnel (`🌐 https://...` ou `OFF`), Profil actif, compteur d'approbations en attente.
- **5 onglets (`1`–`5` / `Tab`)** :
  1. `Servers` : tableau live (nom, transport, statut, outils, latence) — `Space` toggle ON/OFF, `r` restart, `a` add, `Enter` détails/outils.
  2. `Clients` : clients locaux détectés (`c` connect/disconnect) + clients cloud OAuth (`p` lancer pairing PIN + copier URL, `x` révoquer).
  3. `Secrets` : bascule `User (Blind)` / `Infra`, ajout masqué (`a`), édition policy (`e`), historique d'audit (`l`).
  4. `Profiles` : gestion des profils et filtres `allow`/`deny`.
  5. `Logs` : flux live filtrable (purgé DLP).
- **Modale globale d'approbation** : surimpression immédiate dès qu'un `ApprovalRequested` arrive — affiche client, outil, arguments complets, clés demandées, barre de compte à rebours, `[y]` Approuver / `[n]` Refuser.

### 8.4 `vaulty doctor`
Vérifie et rapporte avec code de sortie exploitable :
1. Validité et version de `config.toml` + résolution de toutes les références `secret://infra/...`.
2. Santé du coffre (`vault.enc`, accès OS Keychain ou état verrouillé).
3. État du daemon, socket IPC et disponibilité du port `daemon.port`.
4. Présence des runtimes utilisés par les serveurs `stdio` (`node`, `npx`, `python3`, `uvx`, `docker`).
5. État de synchronisation et intégrité des clients MCP connectés.
6. Présence du binaire tunnel configuré (`tailscale` / `cloudflared`) et validité de l'URL HTTPS.

---

## 9. Gestion d'Erreurs & Robustesse Cross-Platform

- **Bibliothèques (`vaulty-*`)** : erreurs typées via `thiserror`, sans `unwrap()` en chemin runtime.
- **CLI (`vaulty-cli`)** : formatage humain avec piste d'action concrète (ex. *"Coffre verrouillé — exécutez `vaulty unlock` ou déverrouillez dans la TUI"*).
- **Matrice des modes de panne** :

| Panne | Comportement attendu |
|---|---|
| Crash d'un MCP upstream | Isolé dans sa tâche Tokio ; backoff + circuit-breaker ; erreur JSON-RPC claire vers le client ; les autres MCPs restent opérationnels. |
| Coffre verrouillé lors d'un appel | Refus explicite (erreur MCP dédiée), aucun fallback silencieux, prompt/alerte utilisateur. |
| Timeout d'approbation (120 s) | Requête annulée proprement (`-32001`), aucune valeur injectée, événement loggué dans `audit.jsonl`. |
| Coupure du tunnel HTTPS | Supervision + tentative de reconnexion avec backoff ; alerte TUI (et nouvelle URL affichée en mode Quick Tunnel). |
| Conflit de port local (`4173`) | Détection au démarrage avec message clair suggérant `[daemon].port` ou `vaulty doctor`. |
| Config client corrompue / JSON invalide | `vaulty connect` refuse de patcher et signale la ligne fautive sans rien écraser ; `backups/` permet le rollback à tout moment. |

---

## 10. Stratégie de Tests & Qualité

1. **Tests unitaires par crate** :
   - `vaulty-vault` : round-trip XChaCha20-Poly1305 / Argon2id, rejet d'un `vault.enc` altéré (AAD/tag invalide), implémentation `InMemorySecretStore` pour découpler les autres crates.
   - `vaulty-mcp` : namespacing, filtres glob `allow`/`deny`, **suite sécurité Blind Injection & DLP** (fuite brute, sans espaces/tirets, URL-encoded, Base64, suppression des blocs image si `block_images = true`, refus *deny-by-default*, refus/timeout d'approbation).
   - `vaulty-clients` : tests *golden/snapshot* sur des configs réalistes des 8 clients (vérifie la préservation des clés existantes, commentaires TOML et la réversibilité exacte de `disconnect`), tests heuristiques `import`.
   - `vaulty-remote` : flux OAuth 2.1 complet (DCR, refus hors fenêtre d'appairage, refus après 3 mauvais PIN, refus PKCE invalide, rotation refresh token, révocation immédiate), rejet DNS rebinding (`Host`/`Origin`), blocage de `/approve/<token>` sur requêtes proxifiées.
2. **Tests d'intégration E2E** :
   - Serveurs MCP mock légers (`stdio` et Streamable HTTP) dans les tests de workspace validant : `vaulty bridge` ↔ Daemon ↔ Upstream, auto-spawn, hot-reload `tools/list_changed`, idle shutdown, crash recovery et flux complet d'Injection Aveugle + redaction DLP.
3. **CI GitHub Actions cross-platform** :
   - Matrice `macos-latest`, `ubuntu-latest`, `windows-latest` : `cargo fmt --check`, `cargo clippy --all-targets -D warnings`, `cargo test --workspace`, et build binaire release.

---

## 11. Jalons d'Implémentation (pour le plan détaillé)

L'implémentation s'articule en **5 jalons incrémentaux**, chacun livrant un ensemble compilable et testé :
1. **Jalon 1 — Fondation & Coffre** : workspace Cargo, `vaulty-core` (chemins OS, `config.toml`), `vaulty-vault` (Envelope Encryption `vault.enc`, Keychain + Argon2id, namespaces `infra`/`user`).
2. **Jalon 2 — Moteur MCP & Injection Aveugle** : `vaulty-mcp` (transports `stdio`/`http`/`sse`, supervision, multiplexage, serveur interne `vaulty`, middleware d'injection + approbation + DLP Aho-Corasick).
3. **Jalon 3 — Daemon IPC, Bridge & Connecteurs Locaux** : IPC cross-platform (UDS / Named Pipe), `vaulty daemon`, `vaulty bridge`, `vaulty-clients` (8 clients + générique, `import`, `connect`, `disconnect`).
4. **Jalon 4 — Exposition Cloud (ChatGPT / Claude.ai)** : `vaulty-remote` (Axum Streamable HTTP, OAuth 2.1 / PKCE / DCR, appairage PIN, page locale d'approbation, drivers Tailscale / Cloudflare / BYO).
5. **Jalon 5 — CLI Complet, TUI `ratatui`, `doctor` & CI** : commandes CLI finales, TUI 5 onglets + modale globale d'approbation + notifications OS, `vaulty doctor`, tests E2E et workflow CI cross-platform.
