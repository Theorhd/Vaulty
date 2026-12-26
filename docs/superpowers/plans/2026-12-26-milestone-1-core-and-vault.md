# Vaulty — Milestone 1 (Fondation & Coffre) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Construire la fondation du workspace Rust (`vaulty-core` et `vaulty-vault`) : chemins OS cross-platform, moteur de politiques glob `<server>:<tool>`, schéma et validation `config.toml`, protocole IPC typé, coffre chiffré par enveloppe (`vault.enc` XChaCha20-Poly1305 + OS Keychain / Argon2id) avec séparation stricte `infra`/`user`, et résolveur `secret://infra/...`.

**Architecture:** Workspace Cargo multi-crates à graphe de dépendances acyclique (`vaulty-core` sans dépendance I/O lourde, `vaulty-vault` dépendant uniquement de `vaulty-core`). Les opérations sensibles (chemins, Keychain OS, stockage de secrets) passent par des traits testables afin que toute la suite de tests s'exécute de manière déterministe sur macOS, Linux headless et Windows sans polluer l'environnement hôte.

**Tech Stack:** Rust 1.89+ (`edition = "2021"`), `serde`, `serde_json`, `toml`, `thiserror`, `chacha20poly1305`, `argon2`, `rand_core`, `zeroize`, `base64`, `keyring`, `tempfile` (dev).

**Spec:** [docs/superpowers/specs/2026-12-26-vaulty-design.md](../specs/2026-12-26-vaulty-design.md)

**Roadmap des plans (Scope Check — Section 11 de la spec) :**
- **Plan 1 (ce document) :** Jalon 1 — Fondation & Coffre (`vaulty-core`, `vaulty-vault`)
- **Plan 2 :** Jalon 2 — Moteur MCP & Injection Aveugle (`vaulty-mcp`)
- **Plan 3 :** Jalon 3 — Daemon IPC, `vaulty bridge` & Connecteurs Locaux (`vaulty-clients`, base `vaulty-cli`)
- **Plan 4 :** Jalon 4 — Exposition Cloud OAuth 2.1 & Tunnels (`vaulty-remote`)
- **Plan 5 :** Jalon 5 — CLI Complet, TUI `ratatui`, `vaulty doctor`, E2E & CI (`vaulty-cli`)

## Global Constraints

- Plateformes cibles : macOS, Linux, Windows (`x86_64` et `aarch64`), binaire unique sans dépendance runtime.
- Toolchain locale macOS : préfixer les commandes cargo avec `export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"`.
- MSRV : `rust-version = "1.89"`, `edition = "2021"`, `cargo clippy --workspace --all-targets -- -D warnings` et `cargo fmt --check` obligatoires.
- Aucun `unwrap()` / `expect()` dans les chemins production des bibliothèques (uniquement dans `#[cfg(test)]`).
- Toutes les valeurs secrètes en mémoire utilisent `Zeroizing<String>` et n'implémentent jamais `Display` ou `Debug` en clair.
- Permissions strictes sur Unix : `0700` sur les dossiers Vaulty, `0600` sur les fichiers sensibles (`vault.enc`, `state.json`, `audit.jsonl`, `vaulty.sock`).
- Écriture atomique (`tmp` + `sync_all()` + `rename()`) avec verrou exclusif (`std::fs::File::lock`) pour `config.toml` et `vault.enc`.
- Format binaire `vault.enc` : magic `"VLTY"` (4B) + version `u16` LE (`1`) + `kdf_mode` `u8` (`0` = Keychain DEK, `1` = Argon2id `m=65536, t=3, p=4`) + `salt` (16B) + `nonce` (24B) + ciphertext XChaCha20-Poly1305 (en-tête 47B passé en AAD).
- Deux namespaces strictement isolés : `infra` (`secret://infra/<key>`) et `user` (Blind Injection uniquement ; jamais résolu par `secret://infra/...`).
- Règles `allowed_tools` des secrets utilisateur au format canonique `<server>:<tool>` (globs `*` et `?` supportés), *deny-by-default*.

---

## File Structure (Milestone 1)

```text
Cargo.toml                                     # Workspace root, [workspace.dependencies], [workspace.lints]
.gitignore                                     # Target Cargo + fichiers OS/IDE
crates/
├── vaulty-core/
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs                             # Façade publique de vaulty-core
│       ├── error.rs                           # CoreError (thiserror)
│       ├── paths.rs                           # VaultyPaths (XDG / Windows / VAULTY_HOME) + permissions strictes
│       ├── policy.rs                          # Glob matcher + ToolFilter + canonical <server>:<tool> matcher
│       ├── config.rs                          # Schéma config.toml (v1) + validation + load/save atomique
│       └── ipc.rs                             # DTOs NDJSON IPC (Daemon ↔ CLI / TUI / Bridge)
└── vaulty-vault/
    ├── Cargo.toml
    └── src/
        ├── lib.rs                             # Façade publique + SecretNamespace + SecretStore trait + InMemorySecretStore
        ├── error.rs                           # VaultError (thiserror)
        ├── envelope.rs                        # Format binaire VLTY v1 (XChaCha20-Poly1305 + Argon2id + AAD)
        ├── keyring_backend.rs                 # Trait MasterKeyProvider + OsKeyringMasterKey
        ├── store.rs                           # FileVaultStore (lock/unlock, auto-lock, infra/user, oauth seed)
        └── resolver.rs                        # Résolveur secret://infra/<key> (env/headers/strings, rejette user)
```

---

### Task 1: Workspace Cargo, `vaulty-core` Erreurs & Chemins OS (`VaultyPaths`)

**Files:**
- Create: `.gitignore`
- Create: `Cargo.toml`
- Create: `crates/vaulty-core/Cargo.toml`
- Create: `crates/vaulty-core/src/lib.rs`
- Create: `crates/vaulty-core/src/error.rs`
- Create: `crates/vaulty-core/src/paths.rs`

**Interfaces:**
- Consumes: *(aucune — crate racine)*
- Produces:
  - `vaulty_core::CoreError` (`std::error::Error + Send + Sync + 'static`)
  - `vaulty_core::VaultyPaths`:
    - `pub fn resolve() -> Result<Self, CoreError>`
    - `pub fn resolve_with<F>(platform: Platform, env_get: F) -> Result<Self, CoreError> where F: Fn(&str) -> Option<String>`
    - `pub fn ensure_dirs(&self) -> Result<(), CoreError>`
    - `pub fn config_file(&self) -> PathBuf` (`config.toml`)
    - `pub fn vault_file(&self) -> PathBuf` (`vault.enc`)
    - `pub fn backups_dir(&self) -> PathBuf` (`backups`)
    - `pub fn state_file(&self) -> PathBuf` (`state.json`)
    - `pub fn audit_file(&self) -> PathBuf` (`audit.jsonl`)
    - `pub fn log_file(&self) -> PathBuf` (`logs/vaulty.log`)
    - `pub fn ipc_endpoint(&self) -> String` (chemin socket Unix ou `\\.\pipe\vaulty-<user>`)
  - `vaulty_core::paths::write_atomic_secure(path: &Path, bytes: &[u8]) -> Result<(), CoreError>`

- [ ] **Step 1: Créer `.gitignore`, `Cargo.toml` racine et le manifeste `crates/vaulty-core/Cargo.toml`**

Écrire `.gitignore` :

```gitignore
/target
**/*.rs.bk
.DS_Store
Thumbs.db
```

Écrire `Cargo.toml` :

```toml
[workspace]
resolver = "2"
members = [
    "crates/vaulty-core",
]

[workspace.package]
version = "0.1.0"
edition = "2021"
rust-version = "1.89"
license = "MIT OR Apache-2.0"

[workspace.dependencies]
argon2 = "0.5"
base64 = "0.22"
chacha20poly1305 = "0.10"
keyring = "3"
rand_core = { version = "0.6", features = ["getrandom"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
tempfile = "3"
thiserror = "2"
toml = "0.8"
zeroize = { version = "1", features = ["derive"] }

[workspace.lints.rust]
unsafe_code = "forbid"
missing_debug_implementations = "warn"

[workspace.lints.clippy]
unwrap_used = "deny"
expect_used = "deny"
```

Écrire `crates/vaulty-core/Cargo.toml` :

```toml
[package]
name = "vaulty-core"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true

[dependencies]
serde.workspace = true
serde_json.workspace = true
thiserror.workspace = true
toml.workspace = true

[dev-dependencies]
tempfile.workspace = true

[lints]
workspace = true
```

- [ ] **Step 2: Écrire les types d'erreur `crates/vaulty-core/src/error.rs`, le stub `paths.rs` et les tests qui échouent**

Écrire `crates/vaulty-core/src/error.rs` :

```rust
use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("unable to resolve Vaulty directories: {0}")]
    PathResolution(String),

    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse config TOML: {0}")]
    ConfigParse(#[from] toml::de::Error),

    #[error("failed to serialize config TOML: {0}")]
    ConfigSerialize(#[from] toml::ser::Error),

    #[error("invalid configuration: {0}")]
    ConfigValidation(String),

    #[error("unsupported config version {found} (supported: {supported})")]
    UnsupportedConfigVersion { found: u32, supported: u32 },
}
```

Écrire `crates/vaulty-core/src/lib.rs` :

```rust
pub mod error;
pub mod paths;

pub use error::CoreError;
pub use paths::{Platform, VaultyPaths};
```

Écrire `crates/vaulty-core/src/paths.rs` avec le squelette minimal (qui échoue aux tests) + tests unitaires :

```rust
use std::path::{Path, PathBuf};

use crate::CoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    MacOs,
    Linux,
    Windows,
}

impl Platform {
    #[must_use]
    pub fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::Linux
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultyPaths {
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub platform: Platform,
    pub user_id: String,
}

impl VaultyPaths {
    pub fn resolve() -> Result<Self, CoreError> {
        Self::resolve_with(Platform::current(), |k| std::env::var(k).ok())
    }

    pub fn resolve_with<F>(_platform: Platform, _env_get: F) -> Result<Self, CoreError>
    where
        F: Fn(&str) -> Option<String>,
    {
        Err(CoreError::PathResolution("not implemented".into()))
    }

    pub fn ensure_dirs(&self) -> Result<(), CoreError> {
        Err(CoreError::PathResolution("not implemented".into()))
    }

    #[must_use]
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    #[must_use]
    pub fn vault_file(&self) -> PathBuf {
        self.config_dir.join("vault.enc")
    }

    #[must_use]
    pub fn backups_dir(&self) -> PathBuf {
        self.config_dir.join("backups")
    }

    #[must_use]
    pub fn state_file(&self) -> PathBuf {
        self.state_dir.join("state.json")
    }

    #[must_use]
    pub fn audit_file(&self) -> PathBuf {
        self.state_dir.join("audit.jsonl")
    }

    #[must_use]
    pub fn logs_dir(&self) -> PathBuf {
        self.state_dir.join("logs")
    }

    #[must_use]
    pub fn log_file(&self) -> PathBuf {
        self.logs_dir().join("vaulty.log")
    }

    #[must_use]
    pub fn ipc_endpoint(&self) -> String {
        String::new()
    }
}

pub fn write_atomic_secure(_path: &Path, _bytes: &[u8]) -> Result<(), CoreError> {
    Err(CoreError::PathResolution("not implemented".into()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env_from(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |k: &str| map.get(k).cloned()
    }

    #[test]
    fn resolves_vaulty_home_override_on_any_platform() {
        let env = env_from(&[("VAULTY_HOME", "/tmp/custom-vaulty"), ("USER", "alice")]);
        let paths = VaultyPaths::resolve_with(Platform::MacOs, env).unwrap();
        assert_eq!(paths.config_dir, PathBuf::from("/tmp/custom-vaulty/config"));
        assert_eq!(paths.state_dir, PathBuf::from("/tmp/custom-vaulty/state"));
        assert_eq!(
            paths.ipc_endpoint(),
            "/tmp/custom-vaulty/state/vaulty.sock"
        );
    }

    #[test]
    fn resolves_xdg_defaults_on_macos_and_linux() {
        let env = env_from(&[("HOME", "/Users/theo"), ("USER", "theo")]);
        let paths = VaultyPaths::resolve_with(Platform::MacOs, env).unwrap();
        assert_eq!(paths.config_dir, PathBuf::from("/Users/theo/.config/vaulty"));
        assert_eq!(
            paths.state_dir,
            PathBuf::from("/Users/theo/.local/state/vaulty")
        );

        let env_xdg = env_from(&[
            ("HOME", "/home/theo"),
            ("XDG_CONFIG_HOME", "/xdg/cfg"),
            ("XDG_STATE_HOME", "/xdg/state"),
            ("USER", "theo"),
        ]);
        let paths_xdg = VaultyPaths::resolve_with(Platform::Linux, env_xdg).unwrap();
        assert_eq!(paths_xdg.config_dir, PathBuf::from("/xdg/cfg/vaulty"));
        assert_eq!(paths_xdg.state_dir, PathBuf::from("/xdg/state/vaulty"));
    }

    #[test]
    fn resolves_windows_appdata_and_named_pipe() {
        let env = env_from(&[
            ("APPDATA", r"C:\Users\theo\AppData\Roaming"),
            ("LOCALAPPDATA", r"C:\Users\theo\AppData\Local"),
            ("USERNAME", "Theo User!"),
        ]);
        let paths = VaultyPaths::resolve_with(Platform::Windows, env).unwrap();
        assert_eq!(
            paths.config_dir,
            PathBuf::from(r"C:\Users\theo\AppData\Roaming").join("vaulty")
        );
        assert_eq!(
            paths.state_dir,
            PathBuf::from(r"C:\Users\theo\AppData\Local").join("vaulty")
        );
        assert_eq!(paths.ipc_endpoint(), r"\\.\pipe\vaulty-Theo_User_");
    }

    #[test]
    fn ensure_dirs_and_atomic_write_set_strict_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().to_string_lossy().to_string();
        let env = env_from(&[("VAULTY_HOME", &home), ("USER", "tester")]);
        let paths = VaultyPaths::resolve_with(Platform::current(), env).unwrap();

        paths.ensure_dirs().unwrap();
        assert!(paths.config_dir.is_dir());
        assert!(paths.backups_dir().is_dir());
        assert!(paths.logs_dir().is_dir());

        let target = paths.config_file();
        write_atomic_secure(&target, b"version = 1\n").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"version = 1\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&paths.config_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let file_mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }
    }
}
```

- [ ] **Step 3: Lancer les tests pour vérifier qu'ils échouent bien**

Run:
```bash
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cargo test -p vaulty-core
```
Expected: FAIL sur les 4 tests (`PathResolution("not implemented")`).

- [ ] **Step 4: Implémenter `crates/vaulty-core/src/paths.rs`**

Remplacer les corps stub dans `crates/vaulty-core/src/paths.rs` par l'implémentation complète :

```rust
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::CoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    MacOs,
    Linux,
    Windows,
}

impl Platform {
    #[must_use]
    pub fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::Linux
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultyPaths {
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub platform: Platform,
    pub user_id: String,
}

impl VaultyPaths {
    pub fn resolve() -> Result<Self, CoreError> {
        Self::resolve_with(Platform::current(), |k| std::env::var(k).ok())
    }

    pub fn resolve_with<F>(platform: Platform, env_get: F) -> Result<Self, CoreError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw_user = env_get("USER")
            .or_else(|| env_get("USERNAME"))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "default".to_string());
        let user_id = sanitize_pipe_segment(&raw_user);

        if let Some(home_override) = env_get("VAULTY_HOME").filter(|s| !s.trim().is_empty()) {
            let base = PathBuf::from(home_override);
            return Ok(Self {
                config_dir: base.join("config"),
                state_dir: base.join("state"),
                platform,
                user_id,
            });
        }

        let (config_dir, state_dir) = match platform {
            Platform::MacOs | Platform::Linux => {
                let home = env_get("HOME")
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from);

                let cfg = match env_get("XDG_CONFIG_HOME").filter(|s| !s.trim().is_empty()) {
                    Some(xdg) => PathBuf::from(xdg).join("vaulty"),
                    None => home
                        .as_ref()
                        .ok_or_else(|| {
                            CoreError::PathResolution("HOME and XDG_CONFIG_HOME are unset".into())
                        })?
                        .join(".config")
                        .join("vaulty"),
                };

                let state = match env_get("XDG_STATE_HOME").filter(|s| !s.trim().is_empty()) {
                    Some(xdg) => PathBuf::from(xdg).join("vaulty"),
                    None => home
                        .as_ref()
                        .ok_or_else(|| {
                            CoreError::PathResolution("HOME and XDG_STATE_HOME are unset".into())
                        })?
                        .join(".local")
                        .join("state")
                        .join("vaulty"),
                };

                (cfg, state)
            }
            Platform::Windows => {
                let appdata = env_get("APPDATA")
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| CoreError::PathResolution("APPDATA is unset".into()))?;
                let local_appdata = env_get("LOCALAPPDATA")
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| appdata.clone());
                (
                    PathBuf::from(appdata).join("vaulty"),
                    PathBuf::from(local_appdata).join("vaulty"),
                )
            }
        };

        Ok(Self {
            config_dir,
            state_dir,
            platform,
            user_id,
        })
    }

    pub fn ensure_dirs(&self) -> Result<(), CoreError> {
        for dir in [
            &self.config_dir,
            &self.backups_dir(),
            &self.state_dir,
            &self.logs_dir(),
        ] {
            create_dir_secure(dir)?;
        }
        Ok(())
    }

    #[must_use]
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    #[must_use]
    pub fn vault_file(&self) -> PathBuf {
        self.config_dir.join("vault.enc")
    }

    #[must_use]
    pub fn backups_dir(&self) -> PathBuf {
        self.config_dir.join("backups")
    }

    #[must_use]
    pub fn state_file(&self) -> PathBuf {
        self.state_dir.join("state.json")
    }

    #[must_use]
    pub fn audit_file(&self) -> PathBuf {
        self.state_dir.join("audit.jsonl")
    }

    #[must_use]
    pub fn logs_dir(&self) -> PathBuf {
        self.state_dir.join("logs")
    }

    #[must_use]
    pub fn log_file(&self) -> PathBuf {
        self.logs_dir().join("vaulty.log")
    }

    #[must_use]
    pub fn ipc_endpoint(&self) -> String {
        match self.platform {
            Platform::Windows => format!(r"\\.\pipe\vaulty-{}", self.user_id),
            Platform::MacOs | Platform::Linux => {
                self.state_dir.join("vaulty.sock").to_string_lossy().into_owned()
            }
        }
    }
}

fn sanitize_pipe_segment(input: &str) -> String {
    input
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn create_dir_secure(dir: &Path) -> Result<(), CoreError> {
    fs::create_dir_all(dir).map_err(|source| CoreError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|source| {
            CoreError::Io {
                path: dir.to_path_buf(),
                source,
            }
        })?;
    }
    Ok(())
}

pub fn write_atomic_secure(path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    let parent = path.parent().ok_or_else(|| {
        CoreError::PathResolution(format!("path has no parent directory: {}", path.display()))
    })?;
    create_dir_secure(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| CoreError::PathResolution(format!("invalid file name: {}", path.display())))?;

    let lock_path = parent.join(format!(".{file_name}.lock"));
    let lock_file = open_secure_lock(&lock_path)?;
    lock_file.lock().map_err(|source| CoreError::Io {
        path: lock_path.clone(),
        source,
    })?;

    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
    let write_res = (|| -> Result<(), CoreError> {
        let mut tmp = open_secure_write(&tmp_path)?;
        tmp.write_all(bytes).map_err(|source| CoreError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        tmp.sync_all().map_err(|source| CoreError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        drop(tmp);
        fs::rename(&tmp_path, path).map_err(|source| CoreError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    let _ = lock_file.unlock();
    write_res
}

fn open_secure_lock(path: &Path) -> Result<File, CoreError> {
    open_secure(path, false)
}

fn open_secure_write(path: &Path) -> Result<File, CoreError> {
    open_secure(path, true)
}

fn open_secure(path: &Path, truncate: bool) -> Result<File, CoreError> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(truncate);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path).map_err(|source| CoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| {
            CoreError::Io {
                path: path.to_path_buf(),
                source,
            }
        })?;
    }
    Ok(file)
}
```
*(Conserver le module `#[cfg(test)] mod tests` de l'étape 2 à la fin du fichier.)*

- [ ] **Step 5: Exécuter tests + clippy + fmt**

Run:
```bash
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cargo test -p vaulty-core && cargo clippy -p vaulty-core --all-targets -- -D warnings && cargo fmt --check
```
Expected: 4 tests PASS, 0 warning clippy, fmt clean.

- [ ] **Step 6: Commit**

```bash
git add .gitignore Cargo.toml Cargo.lock crates/vaulty-core
git commit -m "feat(core): scaffold Cargo workspace with VaultyPaths and atomic secure writes"
```

---

### Task 2: Moteur de règles Glob & Matching Canonique d'Outils (`vaulty-core::policy`)

**Files:**
- Create: `crates/vaulty-core/src/policy.rs`
- Modify: `crates/vaulty-core/src/lib.rs`

**Interfaces:**
- Consumes: `serde` (`Serialize`, `Deserialize`)
- Produces:
  - `vaulty_core::policy::glob_match(pattern: &str, text: &str) -> bool`
  - `vaulty_core::policy::ToolFilter` (`allow: Vec<String>`, `deny: Vec<String>`, `pub fn is_allowed(&self, tool_name: &str) -> bool`)
  - `vaulty_core::policy::is_valid_canonical_rule(rule: &str) -> bool` (vérifie la forme `<server>:<tool>`)
  - `vaulty_core::policy::matches_canonical_tool(rules: &[String], server_id: &str, upstream_tool: &str) -> bool` (deny-by-default si `rules` vide)

- [ ] **Step 1: Écrire le module `crates/vaulty-core/src/policy.rs` avec stubs et tests qui échouent**

Ajouter `pub mod policy;` dans `crates/vaulty-core/src/lib.rs` et ré-exporter `ToolFilter`.

Écrire `crates/vaulty-core/src/policy.rs` :

```rust
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolFilter {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
}

impl ToolFilter {
    #[must_use]
    pub fn is_allowed(&self, _tool_name: &str) -> bool {
        false
    }
}

#[must_use]
pub fn glob_match(_pattern: &str, _text: &str) -> bool {
    false
}

#[must_use]
pub fn is_valid_canonical_rule(_rule: &str) -> bool {
    false
}

#[must_use]
pub fn matches_canonical_tool(
    _rules: &[String],
    _server_id: &str,
    _upstream_tool: &str,
) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_supports_star_question_and_exact() {
        assert!(glob_match("delete_*", "delete_repo"));
        assert!(glob_match("delete_*", "delete_"));
        assert!(!glob_match("delete_*", "get_repo"));
        assert!(glob_match("*_file?", "read_files"));
        assert!(!glob_match("*_file?", "read_file"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("exact", "exact"));
        assert!(!glob_match("exact", "exact2"));
    }

    #[test]
    fn tool_filter_allows_by_default_and_deny_overrides_allow() {
        let open = ToolFilter::default();
        assert!(open.is_allowed("list_issues"));

        let deny_only = ToolFilter {
            allow: vec![],
            deny: vec!["delete_*".into(), "push_files".into()],
        };
        assert!(deny_only.is_allowed("list_issues"));
        assert!(!deny_only.is_allowed("delete_branch"));
        assert!(!deny_only.is_allowed("push_files"));

        let allow_and_deny = ToolFilter {
            allow: vec!["get_*".into(), "list_*".into()],
            deny: vec!["get_secret*".into()],
        };
        assert!(allow_and_deny.is_allowed("get_issue"));
        assert!(!allow_and_deny.is_allowed("create_issue"));
        assert!(!allow_and_deny.is_allowed("get_secret_key"));
    }

    #[test]
    fn canonical_tool_matching_is_deny_by_default_and_server_scoped() {
        assert!(!matches_canonical_tool(&[], "playwright", "fill"));

        let rules = vec![
            "playwright:browser_type".to_string(),
            "playwright:fill*".to_string(),
        ];
        assert!(matches_canonical_tool(&rules, "playwright", "browser_type"));
        assert!(matches_canonical_tool(&rules, "playwright", "fill_form"));
        assert!(!matches_canonical_tool(&rules, "playwright", "evaluate"));
        assert!(!matches_canonical_tool(&rules, "curl", "fill"));
    }

    #[test]
    fn canonical_rule_validation_requires_non_empty_server_and_tool() {
        assert!(is_valid_canonical_rule("playwright:fill"));
        assert!(is_valid_canonical_rule("playwright:*"));
        assert!(!is_valid_canonical_rule("playwright__fill"));
        assert!(!is_valid_canonical_rule(":fill"));
        assert!(!is_valid_canonical_rule("playwright:"));
        assert!(!is_valid_canonical_rule("a:b:c"));
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run:
```bash
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cargo test -p vaulty-core policy::tests
```
Expected: FAIL sur les 4 tests `policy::tests`.

- [ ] **Step 3: Implémenter `crates/vaulty-core/src/policy.rs`**

Remplacer les fonctions stub par l'implémentation linéaire sans backtracking exponentiel (algorithme deux-pointeurs) :

```rust
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolFilter {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
}

impl ToolFilter {
    #[must_use]
    pub fn is_allowed(&self, tool_name: &str) -> bool {
        if self.deny.iter().any(|p| glob_match(p, tool_name)) {
            return false;
        }
        if self.allow.is_empty() {
            return true;
        }
        self.allow.iter().any(|p| glob_match(p, tool_name))
    }
}

/// Glob matching supporting `*` (0+ chars) and `?` (1 char) in O(N*M) worst case without recursion.
#[must_use]
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}

/// Validates canonical `<server>:<tool>` rule syntax (exact single colon, non-empty sides).
#[must_use]
pub fn is_valid_canonical_rule(rule: &str) -> bool {
    let mut parts = rule.split(':');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(server), Some(tool), None) => !server.trim().is_empty() && !tool.trim().is_empty(),
        _ => false,
    }
}

/// Evaluates canonical `<server>:<tool>` rules against `(server_id, upstream_tool)`.
/// Strictly deny-by-default: an empty rule list always returns `false`.
#[must_use]
pub fn matches_canonical_tool(
    rules: &[String],
    server_id: &str,
    upstream_tool: &str,
) -> bool {
    rules.iter().any(|rule| {
        let Some((server_pat, tool_pat)) = rule.split_once(':') else {
            return false;
        };
        if tool_pat.contains(':') {
            return false;
        }
        glob_match(server_pat, server_id) && glob_match(tool_pat, upstream_tool)
    })
}
```

- [ ] **Step 4: Exécuter tests + clippy**

Run:
```bash
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cargo test -p vaulty-core && cargo clippy -p vaulty-core --all-targets -- -D warnings && cargo fmt --check
```
Expected: Tous les tests PASS, 0 warning.

- [ ] **Step 5: Commit**

```bash
git add crates/vaulty-core/src/policy.rs crates/vaulty-core/src/lib.rs
git commit -m "feat(core): add glob matcher and canonical server:tool policy engine"
```

---

### Task 3: Schéma `config.toml`, Validation & Persistance Atomique (`vaulty-core::config`)

**Files:**
- Create: `crates/vaulty-core/src/config.rs`
- Modify: `crates/vaulty-core/src/lib.rs`

**Interfaces:**
- Consumes: `CoreError`, `VaultyPaths`, `paths::write_atomic_secure`, `policy::{ToolFilter, is_valid_canonical_rule}`
- Produces:
  - `vaulty_core::config::CURRENT_CONFIG_VERSION: u32 = 1`
  - `vaulty_core::config::Config`:
    - `pub fn parse_toml(raw: &str) -> Result<Self, CoreError>`
    - `pub fn to_toml_string(&self) -> Result<String, CoreError>`
    - `pub fn validate(&self) -> Result<(), CoreError>`
    - `pub fn load_from(path: &Path) -> Result<Self, CoreError>`
    - `pub fn save_to(&self, path: &Path) -> Result<(), CoreError>`
  - Types : `DaemonConfig`, `TunnelConfig`, `TunnelDriverKind`, `ServerConfig`, `TransportKind`, `LifecycleMode`, `ProfileConfig`, `UserSecretPolicy`, `ApprovalMode`, `ClientBinding`, `ExposureMode`, `ClientTransportKind`

- [ ] **Step 1: Créer `crates/vaulty-core/src/config.rs` avec le schéma complet + tests de validation (stub `validate` qui échoue d'abord)**

Mettre à jour `crates/vaulty-core/src/lib.rs` pour exporter `pub mod config;` et `pub use config::Config;`.

Écrire `crates/vaulty-core/src/config.rs` :

```rust
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::paths::write_atomic_secure;
use crate::policy::{is_valid_canonical_rule, ToolFilter};
use crate::CoreError;

pub const CURRENT_CONFIG_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub daemon: DaemonConfig,
    #[serde(default)]
    pub tunnel: TunnelConfig,
    #[serde(default)]
    pub servers: BTreeMap<String, ServerConfig>,
    #[serde(default = "default_profiles")]
    pub profiles: BTreeMap<String, ProfileConfig>,
    #[serde(default)]
    pub user_secrets: BTreeMap<String, UserSecretPolicy>,
    #[serde(default)]
    pub clients: BTreeMap<String, ClientBinding>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: CURRENT_CONFIG_VERSION,
            daemon: DaemonConfig::default(),
            tunnel: TunnelConfig::default(),
            servers: BTreeMap::new(),
            profiles: default_profiles(),
            user_secrets: BTreeMap::new(),
            clients: BTreeMap::new(),
        }
    }
}

fn default_version() -> u32 {
    CURRENT_CONFIG_VERSION
}

fn default_profiles() -> BTreeMap<String, ProfileConfig> {
    let mut map = BTreeMap::new();
    map.insert("default".to_string(), ProfileConfig::default());
    map
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_approval_timeout")]
    pub approval_timeout_secs: u64,
    #[serde(default = "default_auto_lock")]
    pub auto_lock_secs: u64,
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_port(),
            approval_timeout_secs: default_approval_timeout(),
            auto_lock_secs: default_auto_lock(),
            log_level: default_log_level(),
        }
    }
}

fn default_host() -> String {
    "127.0.0.1".to_string()
}

fn default_port() -> u16 {
    4173
}

fn default_approval_timeout() -> u64 {
    120
}

fn default_auto_lock() -> u64 {
    900
}

fn default_log_level() -> String {
    "info".to_string()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelDriverKind {
    #[default]
    None,
    Tailscale,
    CloudflaredQuick,
    CloudflaredNamed,
    External,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelConfig {
    #[serde(default)]
    pub driver: TunnelDriverKind,
    #[serde(default = "default_cloud_profile")]
    pub profile: String,
    #[serde(default)]
    pub public_url: String,
    #[serde(default)]
    pub cloudflare_token: Option<String>,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self {
            driver: TunnelDriverKind::None,
            profile: default_cloud_profile(),
            public_url: String::new(),
            cloudflare_token: None,
        }
    }
}

fn default_cloud_profile() -> String {
    "default".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    Stdio,
    Http,
    Sse,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LifecycleMode {
    #[default]
    Shared,
    PerSession,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub transport: TransportKind,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub lifecycle: LifecycleMode,
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout_secs: u64,
}

fn default_true() -> bool {
    true
}

fn default_idle_timeout() -> u64 {
    300
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileConfig {
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default = "default_true")]
    pub expose_user_secrets: bool,
    #[serde(default)]
    pub tools: BTreeMap<String, ToolFilter>,
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            expose_user_secrets: true,
            tools: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    #[default]
    Always,
    Session,
    Auto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSecretPolicy {
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    #[serde(default)]
    pub approval: ApprovalMode,
    #[serde(default = "default_true")]
    pub block_images: bool,
}

impl Default for UserSecretPolicy {
    fn default() -> Self {
        Self {
            description: String::new(),
            tags: Vec::new(),
            allowed_tools: Vec::new(),
            approval: ApprovalMode::Always,
            block_images: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExposureMode {
    #[default]
    Hub,
    PerServer,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientTransportKind {
    #[default]
    Http,
    Stdio,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientBinding {
    #[serde(default = "default_cloud_profile")]
    pub profile: String,
    #[serde(default)]
    pub mode: ExposureMode,
    #[serde(default)]
    pub transport: ClientTransportKind,
    #[serde(default)]
    pub managed_entries: Vec<String>,
}

impl Config {
    pub fn parse_toml(raw: &str) -> Result<Self, CoreError> {
        let cfg: Self = toml::from_str(raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn to_toml_string(&self) -> Result<String, CoreError> {
        self.validate()?;
        Ok(toml::to_string_pretty(self)?)
    }

    pub fn validate(&self) -> Result<(), CoreError> {
        Err(CoreError::ConfigValidation("not implemented".into()))
    }

    pub fn load_from(path: &Path) -> Result<Self, CoreError> {
        let raw = fs::read_to_string(path).map_err(|source| CoreError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse_toml(&raw)
    }

    pub fn save_to(&self, path: &Path) -> Result<(), CoreError> {
        let rendered = self.to_toml_string()?;
        write_atomic_secure(path, rendered.as_bytes())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const SAMPLE_VALID_TOML: &str = r#"
version = 1

[daemon]
host = "127.0.0.1"
port = 4173
approval_timeout_secs = 120
auto_lock_secs = 900
log_level = "info"

[tunnel]
driver = "tailscale"
profile = "cloud-safe"

[servers.github]
enabled = true
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]
env = { GITHUB_PERSONAL_ACCESS_TOKEN = "secret://infra/github_token" }
lifecycle = "shared"
idle_timeout_secs = 300

[servers.playwright]
enabled = true
transport = "stdio"
command = "npx"
args = ["-y", "@playwright/mcp"]
lifecycle = "per-session"

[profiles.default]
servers = ["github", "playwright"]
expose_user_secrets = true

[profiles.cloud-safe]
servers = ["github", "playwright"]
expose_user_secrets = true
[profiles.cloud-safe.tools.github]
deny = ["delete_*", "push_files"]

[user_secrets.NUMEROS_CB_1]
description = "Numéro de carte bancaire principale"
tags = ["paiement", "cb"]
allowed_tools = ["playwright:browser_type", "playwright:fill"]
approval = "always"
block_images = true

[clients.claude_code]
profile = "default"
mode = "hub"
transport = "http"
managed_entries = ["vaulty"]
"#;

    #[test]
    fn parses_valid_spec_config_and_roundtrips_to_disk() {
        let cfg = Config::parse_toml(SAMPLE_VALID_TOML).unwrap();
        assert_eq!(cfg.version, 1);
        assert_eq!(cfg.servers.len(), 2);
        assert!(cfg.user_secrets["NUMEROS_CB_1"].block_images);

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.toml");
        cfg.save_to(&file).unwrap();
        let loaded = Config::load_from(&file).unwrap();
        assert_eq!(cfg, loaded);
    }

    #[test]
    fn rejects_unsupported_version() {
        let err = Config::parse_toml("version = 99\n").unwrap_err();
        assert!(matches!(
            err,
            CoreError::UnsupportedConfigVersion { found: 99, supported: 1 }
        ));
    }

    #[test]
    fn rejects_non_loopback_daemon_host() {
        let raw = r#"
version = 1
[daemon]
host = "0.0.0.0"
"#;
        let err = Config::parse_toml(raw).unwrap_err();
        assert!(matches!(err, CoreError::ConfigValidation(_)));
    }

    #[test]
    fn rejects_invalid_user_secret_allowed_tools_syntax() {
        let raw = r#"
version = 1
[user_secrets.CB]
allowed_tools = ["playwright__fill"]
"#;
        let err = Config::parse_toml(raw).unwrap_err();
        assert!(matches!(err, CoreError::ConfigValidation(_)));
    }

    #[test]
    fn rejects_profile_referencing_unknown_server() {
        let raw = r#"
version = 1
[profiles.default]
servers = ["ghost"]
"#;
        let err = Config::parse_toml(raw).unwrap_err();
        assert!(matches!(err, CoreError::ConfigValidation(_)));
    }

    #[test]
    fn rejects_external_tunnel_without_https_public_url() {
        let raw = r#"
version = 1
[tunnel]
driver = "external"
public_url = "http://insecure.example.com"
"#;
        let err = Config::parse_toml(raw).unwrap_err();
        assert!(matches!(err, CoreError::ConfigValidation(_)));
    }

    #[test]
    fn rejects_stdio_server_without_command_and_http_server_without_url() {
        let raw_stdio = r#"
version = 1
[servers.bad]
transport = "stdio"
"#;
        assert!(matches!(
            Config::parse_toml(raw_stdio),
            Err(CoreError::ConfigValidation(_))
        ));

        let raw_http = r#"
version = 1
[servers.bad]
transport = "http"
"#;
        assert!(matches!(
            Config::parse_toml(raw_http),
            Err(CoreError::ConfigValidation(_))
        ));
    }
}
```

- [ ] **Step 2: Exécuter les tests pour vérifier qu'ils échouent**

Run:
```bash
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cargo test -p vaulty-core config::tests
```
Expected: FAIL sur `parses_valid_spec_config_and_roundtrips_to_disk` et `rejects_unsupported_version`.

- [ ] **Step 3: Implémenter `Config::validate` dans `crates/vaulty-core/src/config.rs`**

Remplacer `validate(&self)` par :

```rust
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.version != CURRENT_CONFIG_VERSION {
            return Err(CoreError::UnsupportedConfigVersion {
                found: self.version,
                supported: CURRENT_CONFIG_VERSION,
            });
        }

        if self.daemon.host != "127.0.0.1" && self.daemon.host != "localhost" && self.daemon.host != "::1" {
            return Err(CoreError::ConfigValidation(format!(
                "daemon.host must be loopback (127.0.0.1, localhost, or ::1), got '{}'",
                self.daemon.host
            )));
        }

        if self.daemon.port == 0 {
            return Err(CoreError::ConfigValidation(
                "daemon.port must be greater than 0".into(),
            ));
        }

        if self.daemon.approval_timeout_secs == 0 {
            return Err(CoreError::ConfigValidation(
                "daemon.approval_timeout_secs must be greater than 0".into(),
            ));
        }

        for (name, server) in &self.servers {
            if name.trim().is_empty() || name.contains(':') {
                return Err(CoreError::ConfigValidation(format!(
                    "server name '{name}' must be non-empty and cannot contain ':'"
                )));
            }
            match server.transport {
                TransportKind::Stdio => {
                    if server.command.as_deref().unwrap_or("").trim().is_empty() {
                        return Err(CoreError::ConfigValidation(format!(
                            "stdio server '{name}' requires a non-empty 'command'"
                        )));
                    }
                }
                TransportKind::Http | TransportKind::Sse => {
                    let url = server.url.as_deref().unwrap_or("").trim();
                    if !url.starts_with("http://") && !url.starts_with("https://") {
                        return Err(CoreError::ConfigValidation(format!(
                            "remote server '{name}' requires an http:// or https:// 'url'"
                        )));
                    }
                }
            }
        }

        for (profile_name, profile) in &self.profiles {
            for srv in &profile.servers {
                if !self.servers.contains_key(srv) {
                    return Err(CoreError::ConfigValidation(format!(
                        "profile '{profile_name}' references unknown server '{srv}'"
                    )));
                }
            }
            for srv in profile.tools.keys() {
                if !self.servers.contains_key(srv) {
                    return Err(CoreError::ConfigValidation(format!(
                        "profile '{profile_name}' tool filter references unknown server '{srv}'"
                    )));
                }
            }
        }

        if !self.profiles.contains_key(&self.tunnel.profile) {
            return Err(CoreError::ConfigValidation(format!(
                "tunnel.profile '{}' does not exist in [profiles]",
                self.tunnel.profile
            )));
        }

        if self.tunnel.driver == TunnelDriverKind::External
            && !self.tunnel.public_url.starts_with("https://")
        {
            return Err(CoreError::ConfigValidation(
                "tunnel.public_url must start with https:// when driver = 'external'".into(),
            ));
        }

        if self.tunnel.driver == TunnelDriverKind::CloudflaredNamed
            && self
                .tunnel
                .cloudflare_token
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
        {
            return Err(CoreError::ConfigValidation(
                "tunnel.cloudflare_token is required when driver = 'cloudflared_named'".into(),
            ));
        }

        for (key, policy) in &self.user_secrets {
            if key.trim().is_empty() {
                return Err(CoreError::ConfigValidation(
                    "user_secrets key must not be empty".into(),
                ));
            }
            for rule in &policy.allowed_tools {
                if !is_valid_canonical_rule(rule) {
                    return Err(CoreError::ConfigValidation(format!(
                        "user_secrets.{key}.allowed_tools rule '{rule}' must use canonical '<server>:<tool>' format"
                    )));
                }
            }
        }

        for (client_id, binding) in &self.clients {
            if !self.profiles.contains_key(&binding.profile) {
                return Err(CoreError::ConfigValidation(format!(
                    "clients.{client_id}.profile '{}' does not exist in [profiles]",
                    binding.profile
                )));
            }
        }

        Ok(())
    }
```

- [ ] **Step 4: Exécuter tests + clippy + fmt**

Run:
```bash
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cargo test -p vaulty-core && cargo clippy -p vaulty-core --all-targets -- -D warnings && cargo fmt --check
```
Expected: Tous les tests PASS, 0 warning.

- [ ] **Step 5: Commit**

```bash
git add crates/vaulty-core/src/config.rs crates/vaulty-core/src/lib.rs
git commit -m "feat(core): add versioned config.toml schema, validator, and atomic persistence"
```

---

### Task 4: Protocole IPC Typé (`vaulty-core::ipc`)

**Files:**
- Create: `crates/vaulty-core/src/ipc.rs`
- Modify: `crates/vaulty-core/src/lib.rs`

**Interfaces:**
- Consumes: `serde`, `serde_json`
- Produces:
  - `vaulty_core::ipc::{IpcRequest, IpcResponse, DaemonEvent, DaemonStatusSnapshot, ServerRuntimeState, ServerStatusSnapshot, TunnelStatusSnapshot, ApprovalRequestDto, ApprovalDecision, LogEntryDto, PairingSessionDto, CloudClientSummary}`

- [ ] **Step 1: Écrire `crates/vaulty-core/src/ipc.rs` et ses tests de sérialisation NDJSON**

Exporter `pub mod ipc;` dans `crates/vaulty-core/src/lib.rs`.

Écrire `crates/vaulty-core/src/ipc.rs` :

```rust
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    Status,
    ListServers,
    ToggleServer { name: String, enabled: bool },
    RestartServer { name: String },
    ReloadConfig,
    StartPairing { profile: String, ttl_secs: u64 },
    ListCloudClients,
    RevokeCloudClient { client_id: String },
    ListPendingApprovals,
    ResolveApproval { request_id: String, decision: ApprovalDecision },
    LockVault,
    UnlockVault { passphrase: Option<String> },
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
}
```

- [ ] **Step 2: Exécuter tests + clippy + fmt**

Run:
```bash
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cargo test -p vaulty-core && cargo clippy -p vaulty-core --all-targets -- -D warnings && cargo fmt --check
```
Expected: Tous les tests `vaulty-core` PASS, 0 warning.

- [ ] **Step 3: Commit**

```bash
git add crates/vaulty-core/src/ipc.rs crates/vaulty-core/src/lib.rs
git commit -m "feat(core): add typed NDJSON IPC protocol DTOs for daemon, CLI, and TUI"
```

---

### Task 5: Format Binaire Chiffré `vault.enc` (`vaulty-vault::envelope`)

**Files:**
- Modify: `Cargo.toml` (ajouter `"crates/vaulty-vault"` aux `members`)
- Create: `crates/vaulty-vault/Cargo.toml`
- Create: `crates/vaulty-vault/src/lib.rs`
- Create: `crates/vaulty-vault/src/error.rs`
- Create: `crates/vaulty-vault/src/envelope.rs`

**Interfaces:**
- Consumes: `vaulty_core::CoreError`, `vaulty_core::paths::write_atomic_secure`
- Produces:
  - `vaulty_vault::VaultError`
  - `vaulty_vault::envelope::{KdfMode, VaultPayload, ENVELOPE_MAGIC, ENVELOPE_VERSION}`
  - `vaulty_vault::envelope::derive_key_argon2id(passphrase: &str, salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>, VaultError>`
  - `vaulty_vault::envelope::seal_with_dek(payload: &VaultPayload, dek: &[u8; 32]) -> Result<Vec<u8>, VaultError>`
  - `vaulty_vault::envelope::seal_with_passphrase(payload: &VaultPayload, passphrase: &str) -> Result<Vec<u8>, VaultError>`
  - `vaulty_vault::envelope::peek_kdf_mode(bytes: &[u8]) -> Result<KdfMode, VaultError>`
  - `vaulty_vault::envelope::open_with_dek(bytes: &[u8], dek: &[u8; 32]) -> Result<VaultPayload, VaultError>`
  - `vaulty_vault::envelope::open_with_passphrase(bytes: &[u8], passphrase: &str) -> Result<VaultPayload, VaultError>`

- [ ] **Step 1: Ajouter `crates/vaulty-vault` au workspace et créer `Cargo.toml`, `error.rs`, `lib.rs` et `envelope.rs` (avec tests qui échouent)**

Ajouter `"crates/vaulty-vault"` dans `Cargo.toml` racine (`[workspace] members`).

Écrire `crates/vaulty-vault/Cargo.toml` :

```toml
[package]
name = "vaulty-vault"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true

[dependencies]
argon2.workspace = true
base64.workspace = true
chacha20poly1305.workspace = true
rand_core.workspace = true
serde.workspace = true
serde_json.workspace = true
thiserror.workspace = true
vaulty-core = { path = "../vaulty-core" }
zeroize.workspace = true

[target.'cfg(target_os = "macos")'.dependencies]
keyring = { workspace = true, features = ["apple-native"] }

[target.'cfg(target_os = "windows")'.dependencies]
keyring = { workspace = true, features = ["windows-native"] }

[target.'cfg(target_os = "linux")'.dependencies]
keyring = { workspace = true, features = ["sync-secret-service", "crypto-rust"] }

[dev-dependencies]
tempfile.workspace = true

[lints]
workspace = true
```

Écrire `crates/vaulty-vault/src/error.rs` :

```rust
use thiserror::Error;
use vaulty_core::CoreError;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error(transparent)]
    Core(#[from] CoreError),

    #[error("vault is locked; run `vaulty unlock` or unlock in the TUI")]
    Locked,

    #[error("vault file not initialized at {0}")]
    NotInitialized(String),

    #[error("invalid vault envelope: {0}")]
    InvalidEnvelope(String),

    #[error("vault decryption failed (wrong key/passphrase or corrupted file)")]
    DecryptionFailed,

    #[error("key derivation failed: {0}")]
    Kdf(String),

    #[error("OS keyring error: {0}")]
    Keyring(String),

    #[error("secret '{namespace}:{key}' not found")]
    NotFound { namespace: &'static str, key: String },

    #[error("forbidden secret reference '{0}': only secret://infra/<key> is allowed in server configs")]
    ForbiddenReference(String),

    #[error("invalid secret reference '{0}'")]
    InvalidReference(String),

    #[error("vault payload serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}
```

Écrire `crates/vaulty-vault/src/lib.rs` :

```rust
pub mod envelope;
pub mod error;

pub use error::VaultError;
```

Écrire `crates/vaulty-vault/src/envelope.rs` avec stubs qui échouent + tests unitaires complets (round-trip DEK, round-trip Argon2id, rejet tampering header AAD et ciphertext, rejet mauvaise passphrase) :

```rust
use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::VaultError;

pub const ENVELOPE_MAGIC: &[u8; 4] = b"VLTY";
pub const ENVELOPE_VERSION: u16 = 1;
pub const HEADER_LEN: usize = 4 + 2 + 1 + 16 + 24; // 47 bytes

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KdfMode {
    OsKeyringDek = 0,
    Argon2idPassphrase = 1,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultPayload {
    #[serde(default)]
    pub infra: BTreeMap<String, String>,
    #[serde(default)]
    pub user: BTreeMap<String, String>,
    #[serde(default)]
    pub oauth_signing_seed_b64: Option<String>,
}

impl fmt::Debug for VaultPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultPayload")
            .field("infra_count", &self.infra.len())
            .field("user_count", &self.user.len())
            .field("has_oauth_seed", &self.oauth_signing_seed_b64.is_some())
            .finish()
    }
}

impl Drop for VaultPayload {
    fn drop(&mut self) {
        for v in self.infra.values_mut() {
            v.zeroize();
        }
        for v in self.user.values_mut() {
            v.zeroize();
        }
        if let Some(seed) = &mut self.oauth_signing_seed_b64 {
            seed.zeroize();
        }
    }
}

pub fn derive_key_argon2id(_passphrase: &str, _salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    Err(VaultError::Kdf("not implemented".into()))
}

pub fn seal_with_dek(_payload: &VaultPayload, _dek: &[u8; 32]) -> Result<Vec<u8>, VaultError> {
    Err(VaultError::InvalidEnvelope("not implemented".into()))
}

pub fn seal_with_passphrase(_payload: &VaultPayload, _passphrase: &str) -> Result<Vec<u8>, VaultError> {
    Err(VaultError::InvalidEnvelope("not implemented".into()))
}

pub fn peek_kdf_mode(_bytes: &[u8]) -> Result<KdfMode, VaultError> {
    Err(VaultError::InvalidEnvelope("not implemented".into()))
}

pub fn open_with_dek(_bytes: &[u8], _dek: &[u8; 32]) -> Result<VaultPayload, VaultError> {
    Err(VaultError::DecryptionFailed)
}

pub fn open_with_passphrase(_bytes: &[u8], _passphrase: &str) -> Result<VaultPayload, VaultError> {
    Err(VaultError::DecryptionFailed)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn sample_payload() -> VaultPayload {
        let mut p = VaultPayload::default();
        p.infra.insert("github_token".into(), "ghp_secret_123".into());
        p.user.insert("NUMEROS_CB_1".into(), "432423433234".into());
        p.oauth_signing_seed_b64 = Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into());
        p
    }

    #[test]
    fn dek_envelope_roundtrip_and_aad_tamper_detection() {
        let dek = [0x42u8; 32];
        let payload = sample_payload();
        let sealed = seal_with_dek(&payload, &dek).unwrap();

        assert_eq!(&sealed[0..4], ENVELOPE_MAGIC);
        assert_eq!(peek_kdf_mode(&sealed).unwrap(), KdfMode::OsKeyringDek);

        let opened = open_with_dek(&sealed, &dek).unwrap();
        assert_eq!(opened, payload);

        // Wrong key must fail
        let wrong_dek = [0x99u8; 32];
        assert!(matches!(
            open_with_dek(&sealed, &wrong_dek),
            Err(VaultError::DecryptionFailed)
        ));

        // Flipping a bit in header (AAD) must fail
        let mut tampered_header = sealed.clone();
        tampered_header[10] ^= 0x01;
        assert!(matches!(
            open_with_dek(&tampered_header, &dek),
            Err(VaultError::DecryptionFailed)
        ));

        // Flipping a bit in ciphertext must fail
        let mut tampered_ct = sealed;
        let last = tampered_ct.len() - 1;
        tampered_ct[last] ^= 0x01;
        assert!(matches!(
            open_with_dek(&tampered_ct, &dek),
            Err(VaultError::DecryptionFailed)
        ));
    }

    #[test]
    fn passphrase_envelope_roundtrip_and_wrong_passphrase_rejected() {
        let payload = sample_payload();
        let sealed = seal_with_passphrase(&payload, "correct horse battery staple").unwrap();
        assert_eq!(peek_kdf_mode(&sealed).unwrap(), KdfMode::Argon2idPassphrase);

        let opened = open_with_passphrase(&sealed, "correct horse battery staple").unwrap();
        assert_eq!(opened, payload);

        assert!(matches!(
            open_with_passphrase(&sealed, "wrong passphrase"),
            Err(VaultError::DecryptionFailed)
        ));
    }

    #[test]
    fn debug_output_never_leaks_secret_values() {
        let payload = sample_payload();
        let dbg = format!("{payload:?}");
        assert!(!dbg.contains("ghp_secret_123"));
        assert!(!dbg.contains("432423433234"));
    }
}
```

- [ ] **Step 2: Lancer les tests pour vérifier qu'ils échouent**

Run:
```bash
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cargo test -p vaulty-vault
```
Expected: FAIL sur `dek_envelope_roundtrip_and_aad_tamper_detection` et `passphrase_envelope_roundtrip_and_wrong_passphrase_rejected`.

- [ ] **Step 3: Implémenter `crates/vaulty-vault/src/envelope.rs`**

Remplacer les 6 fonctions stub dans `crates/vaulty-vault/src/envelope.rs` par :

```rust
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
```
*(à placer en haut du fichier)* et :

```rust
pub fn derive_key_argon2id(
    passphrase: &str,
    salt: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let params = Params::new(65_536, 3, 4, Some(32))
        .map_err(|e| VaultError::Kdf(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|e| VaultError::Kdf(e.to_string()))?;
    Ok(key)
}

pub fn seal_with_dek(payload: &VaultPayload, dek: &[u8; 32]) -> Result<Vec<u8>, VaultError> {
    seal_internal(payload, KdfMode::OsKeyringDek, [0u8; 16], dek)
}

pub fn seal_with_passphrase(
    payload: &VaultPayload,
    passphrase: &str,
) -> Result<Vec<u8>, VaultError> {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let key = derive_key_argon2id(passphrase, &salt)?;
    seal_internal(payload, KdfMode::Argon2idPassphrase, salt, &key)
}

fn seal_internal(
    payload: &VaultPayload,
    mode: KdfMode,
    salt: [u8; 16],
    key: &[u8; 32],
) -> Result<Vec<u8>, VaultError> {
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(ENVELOPE_MAGIC);
    header.extend_from_slice(&ENVELOPE_VERSION.to_le_bytes());
    header.push(mode as u8);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);

    let plaintext = Zeroizing::new(serde_json::to_vec(payload)?);
    let cipher = XChaCha20Poly1305::new(key.into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_slice(),
                aad: header.as_slice(),
            },
        )
        .map_err(|_| VaultError::InvalidEnvelope("encryption failed".into()))?;

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn parse_header(bytes: &[u8]) -> Result<(KdfMode, [u8; 16], [u8; 24], &[u8], &[u8]), VaultError> {
    if bytes.len() <= HEADER_LEN {
        return Err(VaultError::InvalidEnvelope("envelope too short".into()));
    }
    if &bytes[0..4] != ENVELOPE_MAGIC {
        return Err(VaultError::InvalidEnvelope("invalid magic header".into()));
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != ENVELOPE_VERSION {
        return Err(VaultError::InvalidEnvelope(format!(
            "unsupported envelope version {version}"
        )));
    }
    let mode = match bytes[6] {
        0 => KdfMode::OsKeyringDek,
        1 => KdfMode::Argon2idPassphrase,
        other => {
            return Err(VaultError::InvalidEnvelope(format!(
                "unknown kdf mode {other}"
            )))
        }
    };
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&bytes[7..23]);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&bytes[23..47]);
    Ok((mode, salt, nonce, &bytes[0..HEADER_LEN], &bytes[HEADER_LEN..]))
}

pub fn peek_kdf_mode(bytes: &[u8]) -> Result<KdfMode, VaultError> {
    let (mode, _, _, _, _) = parse_header(bytes)?;
    Ok(mode)
}

pub fn open_with_dek(bytes: &[u8], dek: &[u8; 32]) -> Result<VaultPayload, VaultError> {
    let (mode, _, nonce, header, ciphertext) = parse_header(bytes)?;
    if mode != KdfMode::OsKeyringDek {
        return Err(VaultError::InvalidEnvelope(
            "vault requires passphrase unlock, not OS keyring DEK".into(),
        ));
    }
    decrypt_payload(dek, &nonce, header, ciphertext)
}

pub fn open_with_passphrase(bytes: &[u8], passphrase: &str) -> Result<VaultPayload, VaultError> {
    let (mode, salt, nonce, header, ciphertext) = parse_header(bytes)?;
    if mode != KdfMode::Argon2idPassphrase {
        return Err(VaultError::InvalidEnvelope(
            "vault uses OS keyring DEK, not passphrase".into(),
        ));
    }
    let key = derive_key_argon2id(passphrase, &salt)?;
    decrypt_payload(&key, &nonce, header, ciphertext)
}

fn decrypt_payload(
    key: &[u8; 32],
    nonce: &[u8; 24],
    header: &[u8],
    ciphertext: &[u8],
) -> Result<VaultPayload, VaultError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: header,
                },
            )
            .map_err(|_| VaultError::DecryptionFailed)?,
    );
    Ok(serde_json::from_slice(plaintext.as_slice())?)
}
```

- [ ] **Step 4: Exécuter tests + clippy + fmt**

Run:
```bash
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --check
```
Expected: Tous les tests `vaulty-core` et `vaulty-vault` PASS, 0 warning.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml Cargo.lock crates/vaulty-vault
git commit -m "feat(vault): implement VLTY v1 binary envelope encryption (XChaCha20-Poly1305 + Argon2id)"
```

---

### Task 6: Backends Keychain / Passphrase, `SecretStore` & `FileVaultStore` (`vaulty-vault`)

**Files:**
- Create: `crates/vaulty-vault/src/keyring_backend.rs`
- Create: `crates/vaulty-vault/src/store.rs`
- Modify: `crates/vaulty-vault/src/lib.rs`

**Interfaces:**
- Consumes: `envelope::*`, `VaultError`, `vaulty_core::paths::write_atomic_secure`
- Produces:
  - `vaulty_vault::SecretNamespace` (`Infra`, `User`)
  - `vaulty_vault::SecretStore` trait (`Send + Sync`):
    - `fn is_unlocked(&self) -> bool`
    - `fn get(&self, ns: SecretNamespace, key: &str) -> Result<Zeroizing<String>, VaultError>`
    - `fn set(&self, ns: SecretNamespace, key: &str, value: Zeroizing<String>) -> Result<(), VaultError>`
    - `fn delete(&self, ns: SecretNamespace, key: &str) -> Result<bool, VaultError>`
    - `fn list_keys(&self, ns: SecretNamespace) -> Result<Vec<String>, VaultError>`
    - `fn get_or_create_oauth_signing_seed(&self) -> Result<Zeroizing<[u8; 32]>, VaultError>`
  - `vaulty_vault::InMemorySecretStore` (pour tests des crates aval `vaulty-mcp`, `vaulty-remote`, `vaulty-clients`)
  - `vaulty_vault::keyring_backend::{MasterKeyProvider, OsKeyringMasterKey}`
  - `vaulty_vault::store::FileVaultStore` (`new`, `init_keyring`, `init_passphrase`, `kdf_mode`, `unlock_keyring`, `unlock_passphrase`, `lock`, `set_auto_lock`)

- [ ] **Step 1: Créer `crates/vaulty-vault/src/keyring_backend.rs`**

```rust
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::VaultError;

pub const KEYRING_SERVICE: &str = "vaulty";
pub const KEYRING_ACCOUNT: &str = "master-key";

pub trait MasterKeyProvider: Send + Sync + std::fmt::Debug {
    fn load_dek(&self) -> Result<Option<Zeroizing<[u8; 32]>>, VaultError>;
    fn store_dek(&self, dek: &[u8; 32]) -> Result<(), VaultError>;
    fn delete_dek(&self) -> Result<(), VaultError>;
}

#[derive(Debug, Clone)]
pub struct OsKeyringMasterKey {
    service: String,
    account: String,
}

impl Default for OsKeyringMasterKey {
    fn default() -> Self {
        Self {
            service: KEYRING_SERVICE.to_string(),
            account: KEYRING_ACCOUNT.to_string(),
        }
    }
}

impl OsKeyringMasterKey {
    #[must_use]
    pub fn new(service: impl Into<String>, account: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            account: account.into(),
        }
    }

    fn entry(&self) -> Result<keyring::Entry, VaultError> {
        keyring::Entry::new(&self.service, &self.account)
            .map_err(|e| VaultError::Keyring(e.to_string()))
    }
}

impl MasterKeyProvider for OsKeyringMasterKey {
    fn load_dek(&self) -> Result<Option<Zeroizing<[u8; 32]>>, VaultError> {
        let entry = self.entry()?;
        match entry.get_password() {
            Ok(b64) => {
                let b64 = Zeroizing::new(b64);
                let decoded = Zeroizing::new(
                    STANDARD
                        .decode(b64.as_bytes())
                        .map_err(|e| VaultError::Keyring(format!("corrupted DEK encoding: {e}")))?,
                );
                if decoded.len() != 32 {
                    return Err(VaultError::Keyring(format!(
                        "invalid DEK length: expected 32, got {}",
                        decoded.len()
                    )));
                }
                let mut dek = Zeroizing::new([0u8; 32]);
                dek.copy_from_slice(&decoded);
                Ok(Some(dek))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(VaultError::Keyring(e.to_string())),
        }
    }

    fn store_dek(&self, dek: &[u8; 32]) -> Result<(), VaultError> {
        let entry = self.entry()?;
        let encoded = Zeroizing::new(STANDARD.encode(dek));
        entry
            .set_password(&encoded)
            .map_err(|e| VaultError::Keyring(e.to_string()))
    }

    fn delete_dek(&self) -> Result<(), VaultError> {
        let entry = self.entry()?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(VaultError::Keyring(e.to_string())),
        }
    }
}

#[must_use]
pub fn generate_random_32() -> Zeroizing<[u8; 32]> {
    let mut buf = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(buf.as_mut());
    buf
}
```

- [ ] **Step 2: Écrire `crates/vaulty-vault/src/store.rs` (trait `SecretStore`, `InMemorySecretStore`, squelette `FileVaultStore`) + tests qui échouent**

Mettre à jour `crates/vaulty-vault/src/lib.rs` :

```rust
pub mod envelope;
pub mod error;
pub mod keyring_backend;
pub mod store;

pub use error::VaultError;
pub use store::{FileVaultStore, InMemorySecretStore, SecretNamespace, SecretStore};
```

Écrire `crates/vaulty-vault/src/store.rs` avec le trait, `InMemorySecretStore`, les stubs de `FileVaultStore` et la suite de tests :

```rust
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use vaulty_core::paths::write_atomic_secure;
use zeroize::Zeroizing;

use crate::envelope::{
    open_with_dek, open_with_passphrase, peek_kdf_mode, seal_with_dek, seal_with_passphrase,
    KdfMode, VaultPayload,
};
use crate::keyring_backend::{generate_random_32, MasterKeyProvider};
use crate::VaultError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretNamespace {
    Infra,
    User,
}

impl SecretNamespace {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Infra => "infra",
            Self::User => "user",
        }
    }
}

pub trait SecretStore: Send + Sync {
    fn is_unlocked(&self) -> bool;
    fn get(&self, ns: SecretNamespace, key: &str) -> Result<Zeroizing<String>, VaultError>;
    fn set(
        &self,
        ns: SecretNamespace,
        key: &str,
        value: Zeroizing<String>,
    ) -> Result<(), VaultError>;
    fn delete(&self, ns: SecretNamespace, key: &str) -> Result<bool, VaultError>;
    fn list_keys(&self, ns: SecretNamespace) -> Result<Vec<String>, VaultError>;
    fn get_or_create_oauth_signing_seed(&self) -> Result<Zeroizing<[u8; 32]>, VaultError>;
}

#[derive(Debug, Default)]
pub struct InMemorySecretStore {
    inner: RwLock<Option<VaultPayload>>,
}

impl InMemorySecretStore {
    #[must_use]
    pub fn unlocked() -> Self {
        Self {
            inner: RwLock::new(Some(VaultPayload::default())),
        }
    }

    pub fn lock(&self) {
        if let Ok(mut guard) = self.inner.write() {
            *guard = None;
        }
    }
}

impl SecretStore for InMemorySecretStore {
    fn is_unlocked(&self) -> bool {
        self.inner.read().map(|g| g.is_some()).unwrap_or(false)
    }

    fn get(&self, ns: SecretNamespace, key: &str) -> Result<Zeroizing<String>, VaultError> {
        let guard = self.inner.read().map_err(|_| VaultError::Locked)?;
        let payload = guard.as_ref().ok_or(VaultError::Locked)?;
        let map = match ns {
            SecretNamespace::Infra => &payload.infra,
            SecretNamespace::User => &payload.user,
        };
        map.get(key)
            .map(|v| Zeroizing::new(v.clone()))
            .ok_or_else(|| VaultError::NotFound {
                namespace: ns.as_str(),
                key: key.to_string(),
            })
    }

    fn set(
        &self,
        ns: SecretNamespace,
        key: &str,
        value: Zeroizing<String>,
    ) -> Result<(), VaultError> {
        let mut guard = self.inner.write().map_err(|_| VaultError::Locked)?;
        let payload = guard.as_mut().ok_or(VaultError::Locked)?;
        let map = match ns {
            SecretNamespace::Infra => &mut payload.infra,
            SecretNamespace::User => &mut payload.user,
        };
        map.insert(key.to_string(), (*value).clone());
        Ok(())
    }

    fn delete(&self, ns: SecretNamespace, key: &str) -> Result<bool, VaultError> {
        let mut guard = self.inner.write().map_err(|_| VaultError::Locked)?;
        let payload = guard.as_mut().ok_or(VaultError::Locked)?;
        let map = match ns {
            SecretNamespace::Infra => &mut payload.infra,
            SecretNamespace::User => &mut payload.user,
        };
        Ok(map.remove(key).is_some())
    }

    fn list_keys(&self, ns: SecretNamespace) -> Result<Vec<String>, VaultError> {
        let guard = self.inner.read().map_err(|_| VaultError::Locked)?;
        let payload = guard.as_ref().ok_or(VaultError::Locked)?;
        let map = match ns {
            SecretNamespace::Infra => &payload.infra,
            SecretNamespace::User => &payload.user,
        };
        Ok(map.keys().cloned().collect())
    }

    fn get_or_create_oauth_signing_seed(&self) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let mut guard = self.inner.write().map_err(|_| VaultError::Locked)?;
        let payload = guard.as_mut().ok_or(VaultError::Locked)?;
        extract_or_init_seed(payload)
    }
}

fn extract_or_init_seed(payload: &mut VaultPayload) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    if let Some(b64) = &payload.oauth_signing_seed_b64 {
        let bytes = Zeroizing::new(
            STANDARD
                .decode(b64.as_bytes())
                .map_err(|e| VaultError::InvalidEnvelope(format!("bad oauth seed: {e}")))?,
        );
        if bytes.len() != 32 {
            return Err(VaultError::InvalidEnvelope("invalid oauth seed length".into()));
        }
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&bytes);
        return Ok(out);
    }
    let seed = generate_random_32();
    payload.oauth_signing_seed_b64 = Some(STANDARD.encode(seed.as_slice()));
    Ok(seed)
}

enum UnlockSecret {
    Dek(Zeroizing<[u8; 32]>),
    Passphrase(Zeroizing<String>),
}

struct UnlockedState {
    payload: VaultPayload,
    secret: UnlockSecret,
    last_activity: Instant,
}

pub struct FileVaultStore {
    path: PathBuf,
    keyring: Arc<dyn MasterKeyProvider>,
    auto_lock: RwLock<Option<Duration>>,
    state: RwLock<Option<UnlockedState>>,
}

impl std::fmt::Debug for FileVaultStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileVaultStore")
            .field("path", &self.path)
            .field("unlocked", &self.is_unlocked())
            .finish()
    }
}

impl FileVaultStore {
    #[must_use]
    pub fn new(path: PathBuf, keyring: Arc<dyn MasterKeyProvider>) -> Self {
        Self {
            path,
            keyring,
            auto_lock: RwLock::new(None),
            state: RwLock::new(None),
        }
    }

    pub fn set_auto_lock(&self, timeout: Option<Duration>) {
        if let Ok(mut g) = self.auto_lock.write() {
            *g = timeout;
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn init_keyring(&self) -> Result<(), VaultError> {
        Err(VaultError::NotInitialized("not implemented".into()))
    }

    pub fn init_passphrase(&self, _passphrase: &str) -> Result<(), VaultError> {
        Err(VaultError::NotInitialized("not implemented".into()))
    }

    pub fn kdf_mode(&self) -> Result<KdfMode, VaultError> {
        let raw = fs::read(&self.path).map_err(|_| {
            VaultError::NotInitialized(self.path.display().to_string())
        })?;
        peek_kdf_mode(&raw)
    }

    pub fn unlock_keyring(&self) -> Result<(), VaultError> {
        Err(VaultError::Locked)
    }

    pub fn unlock_passphrase(&self, _passphrase: &str) -> Result<(), VaultError> {
        Err(VaultError::Locked)
    }

    pub fn lock(&self) {
        if let Ok(mut g) = self.state.write() {
            *g = None;
        }
    }
}

impl SecretStore for FileVaultStore {
    fn is_unlocked(&self) -> bool {
        false
    }

    fn get(&self, _ns: SecretNamespace, _key: &str) -> Result<Zeroizing<String>, VaultError> {
        Err(VaultError::Locked)
    }

    fn set(
        &self,
        _ns: SecretNamespace,
        _key: &str,
        _value: Zeroizing<String>,
    ) -> Result<(), VaultError> {
        Err(VaultError::Locked)
    }

    fn delete(&self, _ns: SecretNamespace, _key: &str) -> Result<bool, VaultError> {
        Err(VaultError::Locked)
    }

    fn list_keys(&self, _ns: SecretNamespace) -> Result<Vec<String>, VaultError> {
        Err(VaultError::Locked)
    }

    fn get_or_create_oauth_signing_seed(&self) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        Err(VaultError::Locked)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Debug, Default)]
    struct MockKeyring {
        dek: Mutex<Option<Zeroizing<[u8; 32]>>>,
    }

    impl MasterKeyProvider for MockKeyring {
        fn load_dek(&self) -> Result<Option<Zeroizing<[u8; 32]>>, VaultError> {
            Ok(self.dek.lock().unwrap().clone())
        }
        fn store_dek(&self, dek: &[u8; 32]) -> Result<(), VaultError> {
            *self.dek.lock().unwrap() = Some(Zeroizing::new(*dek));
            Ok(())
        }
        fn delete_dek(&self) -> Result<(), VaultError> {
            *self.dek.lock().unwrap() = None;
            Ok(())
        }
    }

    #[test]
    fn keyring_vault_persists_isolated_namespaces_and_oauth_seed() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.enc");
        let keyring = Arc::new(MockKeyring::default());

        let store = FileVaultStore::new(vault_path.clone(), keyring.clone());
        store.init_keyring().unwrap();
        assert!(store.is_unlocked());

        store
            .set(
                SecretNamespace::Infra,
                "github_token",
                Zeroizing::new("ghp_123".into()),
            )
            .unwrap();
        store
            .set(
                SecretNamespace::User,
                "NUMEROS_CB_1",
                Zeroizing::new("432423433234".into()),
            )
            .unwrap();
        let seed1 = store.get_or_create_oauth_signing_seed().unwrap();

        // Namespaces are strictly isolated
        assert!(matches!(
            store.get(SecretNamespace::Infra, "NUMEROS_CB_1"),
            Err(VaultError::NotFound { namespace: "infra", .. })
        ));
        assert!(matches!(
            store.get(SecretNamespace::User, "github_token"),
            Err(VaultError::NotFound { namespace: "user", .. })
        ));

        // Lock clears memory; reopening from disk restores everything
        store.lock();
        assert!(!store.is_unlocked());
        assert!(matches!(
            store.get(SecretNamespace::Infra, "github_token"),
            Err(VaultError::Locked)
        ));

        let reopened = FileVaultStore::new(vault_path, keyring);
        reopened.unlock_keyring().unwrap();
        assert_eq!(
            reopened
                .get(SecretNamespace::Infra, "github_token")
                .unwrap()
                .as_str(),
            "ghp_123"
        );
        assert_eq!(
            reopened
                .get(SecretNamespace::User, "NUMEROS_CB_1")
                .unwrap()
                .as_str(),
            "432423433234"
        );
        let seed2 = reopened.get_or_create_oauth_signing_seed().unwrap();
        assert_eq!(seed1.as_slice(), seed2.as_slice());
    }

    #[test]
    fn passphrase_vault_locks_after_inactivity_and_rejects_wrong_password() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.enc");
        let keyring = Arc::new(MockKeyring::default());

        let store = FileVaultStore::new(vault_path.clone(), keyring.clone());
        store.init_passphrase("super-secret-pass").unwrap();
        store
            .set(
                SecretNamespace::User,
                "CCV_CB_1",
                Zeroizing::new("3123".into()),
            )
            .unwrap();

        // Simulate expired auto-lock
        store.set_auto_lock(Some(Duration::from_nanos(1)));
        std::thread::sleep(Duration::from_millis(5));
        assert!(!store.is_unlocked());
        assert!(matches!(
            store.get(SecretNamespace::User, "CCV_CB_1"),
            Err(VaultError::Locked)
        ));

        // Wrong passphrase rejected, right passphrase restores access
        store.set_auto_lock(None);
        assert!(matches!(
            store.unlock_passphrase("wrong"),
            Err(VaultError::DecryptionFailed)
        ));
        store.unlock_passphrase("super-secret-pass").unwrap();
        assert_eq!(
            store.get(SecretNamespace::User, "CCV_CB_1").unwrap().as_str(),
            "3123"
        );
    }
}
```

- [ ] **Step 3: Vérifier que les tests échouent**

Run:
```bash
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cargo test -p vaulty-vault store::tests
```
Expected: FAIL sur les 2 tests `store::tests`.

- [ ] **Step 4: Implémenter `FileVaultStore` dans `crates/vaulty-vault/src/store.rs`**

Remplacer les méthodes stub de `FileVaultStore` et son `impl SecretStore` par :

```rust
impl FileVaultStore {
    #[must_use]
    pub fn new(path: PathBuf, keyring: Arc<dyn MasterKeyProvider>) -> Self {
        Self {
            path,
            keyring,
            auto_lock: RwLock::new(None),
            state: RwLock::new(None),
        }
    }

    pub fn set_auto_lock(&self, timeout: Option<Duration>) {
        if let Ok(mut g) = self.auto_lock.write() {
            *g = timeout;
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn init_keyring(&self) -> Result<(), VaultError> {
        let dek = match self.keyring.load_dek()? {
            Some(existing) => existing,
            None => {
                let fresh = generate_random_32();
                self.keyring.store_dek(&fresh)?;
                fresh
            }
        };
        let payload = VaultPayload::default();
        let sealed = seal_with_dek(&payload, &dek)?;
        write_atomic_secure(&self.path, &sealed)?;
        let mut guard = self.state.write().map_err(|_| VaultError::Locked)?;
        *guard = Some(UnlockedState {
            payload,
            secret: UnlockSecret::Dek(dek),
            last_activity: Instant::now(),
        });
        Ok(())
    }

    pub fn init_passphrase(&self, passphrase: &str) -> Result<(), VaultError> {
        let payload = VaultPayload::default();
        let sealed = seal_with_passphrase(&payload, passphrase)?;
        write_atomic_secure(&self.path, &sealed)?;
        let mut guard = self.state.write().map_err(|_| VaultError::Locked)?;
        *guard = Some(UnlockedState {
            payload,
            secret: UnlockSecret::Passphrase(Zeroizing::new(passphrase.to_string())),
            last_activity: Instant::now(),
        });
        Ok(())
    }

    pub fn kdf_mode(&self) -> Result<KdfMode, VaultError> {
        let raw = fs::read(&self.path)
            .map_err(|_| VaultError::NotInitialized(self.path.display().to_string()))?;
        peek_kdf_mode(&raw)
    }

    pub fn unlock_keyring(&self) -> Result<(), VaultError> {
        let raw = fs::read(&self.path)
            .map_err(|_| VaultError::NotInitialized(self.path.display().to_string()))?;
        let dek = self
            .keyring
            .load_dek()?
            .ok_or_else(|| VaultError::Keyring("master key missing from OS keyring".into()))?;
        let payload = open_with_dek(&raw, &dek)?;
        let mut guard = self.state.write().map_err(|_| VaultError::Locked)?;
        *guard = Some(UnlockedState {
            payload,
            secret: UnlockSecret::Dek(dek),
            last_activity: Instant::now(),
        });
        Ok(())
    }

    pub fn unlock_passphrase(&self, passphrase: &str) -> Result<(), VaultError> {
        let raw = fs::read(&self.path)
            .map_err(|_| VaultError::NotInitialized(self.path.display().to_string()))?;
        let payload = open_with_passphrase(&raw, passphrase)?;
        let mut guard = self.state.write().map_err(|_| VaultError::Locked)?;
        *guard = Some(UnlockedState {
            payload,
            secret: UnlockSecret::Passphrase(Zeroizing::new(passphrase.to_string())),
            last_activity: Instant::now(),
        });
        Ok(())
    }

    pub fn lock(&self) {
        if let Ok(mut g) = self.state.write() {
            *g = None;
        }
    }

    fn check_auto_lock(&self, guard: &mut Option<UnlockedState>) {
        let timeout = self.auto_lock.read().ok().and_then(|g| *g);
        if let (Some(limit), Some(unlocked)) = (timeout, guard.as_ref()) {
            if unlocked.last_activity.elapsed() >= limit {
                *guard = None;
            }
        }
    }

    fn persist(path: &Path, unlocked: &UnlockedState) -> Result<(), VaultError> {
        let sealed = match &unlocked.secret {
            UnlockSecret::Dek(dek) => seal_with_dek(&unlocked.payload, dek)?,
            UnlockSecret::Passphrase(pass) => seal_with_passphrase(&unlocked.payload, pass)?,
        };
        write_atomic_secure(path, &sealed)?;
        Ok(())
    }
}

impl SecretStore for FileVaultStore {
    fn is_unlocked(&self) -> bool {
        let Ok(mut guard) = self.state.write() else {
            return false;
        };
        self.check_auto_lock(&mut guard);
        guard.is_some()
    }

    fn get(&self, ns: SecretNamespace, key: &str) -> Result<Zeroizing<String>, VaultError> {
        let mut guard = self.state.write().map_err(|_| VaultError::Locked)?;
        self.check_auto_lock(&mut guard);
        let unlocked = guard.as_mut().ok_or(VaultError::Locked)?;
        unlocked.last_activity = Instant::now();
        let map = match ns {
            SecretNamespace::Infra => &unlocked.payload.infra,
            SecretNamespace::User => &unlocked.payload.user,
        };
        map.get(key)
            .map(|v| Zeroizing::new(v.clone()))
            .ok_or_else(|| VaultError::NotFound {
                namespace: ns.as_str(),
                key: key.to_string(),
            })
    }

    fn set(
        &self,
        ns: SecretNamespace,
        key: &str,
        value: Zeroizing<String>,
    ) -> Result<(), VaultError> {
        let mut guard = self.state.write().map_err(|_| VaultError::Locked)?;
        self.check_auto_lock(&mut guard);
        let unlocked = guard.as_mut().ok_or(VaultError::Locked)?;
        unlocked.last_activity = Instant::now();
        let map = match ns {
            SecretNamespace::Infra => &mut unlocked.payload.infra,
            SecretNamespace::User => &mut unlocked.payload.user,
        };
        map.insert(key.to_string(), (*value).clone());
        Self::persist(&self.path, unlocked)
    }

    fn delete(&self, ns: SecretNamespace, key: &str) -> Result<bool, VaultError> {
        let mut guard = self.state.write().map_err(|_| VaultError::Locked)?;
        self.check_auto_lock(&mut guard);
        let unlocked = guard.as_mut().ok_or(VaultError::Locked)?;
        unlocked.last_activity = Instant::now();
        let map = match ns {
            SecretNamespace::Infra => &mut unlocked.payload.infra,
            SecretNamespace::User => &mut unlocked.payload.user,
        };
        let existed = map.remove(key).is_some();
        if existed {
            Self::persist(&self.path, unlocked)?;
        }
        Ok(existed)
    }

    fn list_keys(&self, ns: SecretNamespace) -> Result<Vec<String>, VaultError> {
        let mut guard = self.state.write().map_err(|_| VaultError::Locked)?;
        self.check_auto_lock(&mut guard);
        let unlocked = guard.as_mut().ok_or(VaultError::Locked)?;
        unlocked.last_activity = Instant::now();
        let map = match ns {
            SecretNamespace::Infra => &unlocked.payload.infra,
            SecretNamespace::User => &unlocked.payload.user,
        };
        Ok(map.keys().cloned().collect())
    }

    fn get_or_create_oauth_signing_seed(&self) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let mut guard = self.state.write().map_err(|_| VaultError::Locked)?;
        self.check_auto_lock(&mut guard);
        let unlocked = guard.as_mut().ok_or(VaultError::Locked)?;
        unlocked.last_activity = Instant::now();
        let had_seed = unlocked.payload.oauth_signing_seed_b64.is_some();
        let seed = extract_or_init_seed(&mut unlocked.payload)?;
        if !had_seed {
            Self::persist(&self.path, unlocked)?;
        }
        Ok(seed)
    }
}
```

- [ ] **Step 5: Exécuter tests + clippy + fmt**

Run:
```bash
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --check
```
Expected: Tous les tests PASS, 0 warning.

- [ ] **Step 6: Commit**

```bash
git add crates/vaulty-vault/src/keyring_backend.rs crates/vaulty-vault/src/store.rs crates/vaulty-vault/src/lib.rs
git commit -m "feat(vault): add SecretStore trait, OS keyring provider, and FileVaultStore with auto-lock"
```

---

### Task 7: Résolveur `secret://infra/<key>` (`vaulty-vault::resolver`) & Vérification Globale Jalon 1

**Files:**
- Create: `crates/vaulty-vault/src/resolver.rs`
- Modify: `crates/vaulty-vault/src/lib.rs`

**Interfaces:**
- Consumes: `SecretStore`, `SecretNamespace`, `VaultError`
- Produces:
  - `vaulty_vault::resolver::resolve_infra_string(store: &dyn SecretStore, input: &str) -> Result<Zeroizing<String>, VaultError>`
  - `vaulty_vault::resolver::resolve_infra_map(store: &dyn SecretStore, map: &BTreeMap<String, String>) -> Result<BTreeMap<String, Zeroizing<String>>, VaultError>`
  - `vaulty_vault::resolver::collect_infra_references(input: &str) -> Result<Vec<String>, VaultError>` (utilisé par `vaulty doctor` pour détecter les références cassées ou interdites sans déchiffrer les valeurs)

- [ ] **Step 1: Écrire `crates/vaulty-vault/src/resolver.rs` avec stubs et tests qui échouent**

Ajouter `pub mod resolver;` dans `crates/vaulty-vault/src/lib.rs`.

Écrire `crates/vaulty-vault/src/resolver.rs` :

```rust
use std::collections::BTreeMap;
use zeroize::Zeroizing;

use crate::{SecretNamespace, SecretStore, VaultError};

const SECRET_SCHEME: &str = "secret://";
const INFRA_PREFIX: &str = "secret://infra/";

pub fn collect_infra_references(_input: &str) -> Result<Vec<String>, VaultError> {
    Err(VaultError::InvalidReference("not implemented".into()))
}

pub fn resolve_infra_string(
    _store: &dyn SecretStore,
    _input: &str,
) -> Result<Zeroizing<String>, VaultError> {
    Err(VaultError::InvalidReference("not implemented".into()))
}

pub fn resolve_infra_map(
    store: &dyn SecretStore,
    map: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, Zeroizing<String>>, VaultError> {
    let mut out = BTreeMap::new();
    for (k, v) in map {
        out.insert(k.clone(), resolve_infra_string(store, v)?);
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::InMemorySecretStore;

    #[test]
    fn resolves_direct_and_embedded_infra_secret_references() {
        let store = InMemorySecretStore::unlocked();
        store
            .set(
                SecretNamespace::Infra,
                "github_token",
                Zeroizing::new("ghp_abc".into()),
            )
            .unwrap();
        store
            .set(
                SecretNamespace::Infra,
                "linear_api_key",
                Zeroizing::new("lin_xyz".into()),
            )
            .unwrap();

        assert_eq!(
            resolve_infra_string(&store, "secret://infra/github_token")
                .unwrap()
                .as_str(),
            "ghp_abc"
        );
        assert_eq!(
            resolve_infra_string(&store, "Bearer secret://infra/linear_api_key")
                .unwrap()
                .as_str(),
            "Bearer lin_xyz"
        );
        assert_eq!(
            resolve_infra_string(&store, "plain-value").unwrap().as_str(),
            "plain-value"
        );
    }

    #[test]
    fn forbids_user_namespace_in_server_config_references() {
        let store = InMemorySecretStore::unlocked();
        store
            .set(
                SecretNamespace::User,
                "NUMEROS_CB_1",
                Zeroizing::new("432423433234".into()),
            )
            .unwrap();

        assert!(matches!(
            resolve_infra_string(&store, "secret://user/NUMEROS_CB_1"),
            Err(VaultError::ForbiddenReference(_))
        ));
        assert!(matches!(
            collect_infra_references("Bearer secret://user/NUMEROS_CB_1"),
            Err(VaultError::ForbiddenReference(_))
        ));
    }

    #[test]
    fn collects_references_and_errors_on_empty_key_or_missing_secret() {
        let refs = collect_infra_references("https://u:secret://infra/db_pass@host/db").unwrap();
        assert_eq!(refs, vec!["db_pass".to_string()]);

        assert!(matches!(
            collect_infra_references("secret://infra/"),
            Err(VaultError::InvalidReference(_))
        ));

        let store = InMemorySecretStore::unlocked();
        assert!(matches!(
            resolve_infra_string(&store, "secret://infra/missing"),
            Err(VaultError::NotFound { namespace: "infra", .. })
        ));
    }
}
```

- [ ] **Step 2: Vérifier que les tests échouent**

Run:
```bash
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cargo test -p vaulty-vault resolver::tests
```
Expected: FAIL sur les 3 tests `resolver::tests`.

- [ ] **Step 3: Implémenter `collect_infra_references` et `resolve_infra_string` dans `crates/vaulty-vault/src/resolver.rs`**

```rust
fn is_key_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'
}

pub fn collect_infra_references(input: &str) -> Result<Vec<String>, VaultError> {
    let mut keys = Vec::new();
    let mut cursor = 0usize;

    while let Some(rel) = input[cursor..].find(SECRET_SCHEME) {
        let start = cursor + rel;
        let rest = &input[start..];
        if let Some(after_infra) = rest.strip_prefix(INFRA_PREFIX) {
            let key_len = after_infra
                .char_indices()
                .take_while(|(_, c)| is_key_char(*c))
                .last()
                .map(|(i, c)| i + c.len_utf8())
                .unwrap_or(0);
            if key_len == 0 {
                return Err(VaultError::InvalidReference(
                    "empty key after secret://infra/".into(),
                ));
            }
            keys.push(after_infra[..key_len].to_string());
            cursor = start + INFRA_PREFIX.len() + key_len;
        } else {
            let token_end = rest
                .find(|c: char| c.is_whitespace() || c == '@' || c == ',' || c == '"')
                .unwrap_or(rest.len());
            return Err(VaultError::ForbiddenReference(rest[..token_end].to_string()));
        }
    }

    Ok(keys)
}

pub fn resolve_infra_string(
    store: &dyn SecretStore,
    input: &str,
) -> Result<Zeroizing<String>, VaultError> {
    let mut out = Zeroizing::new(String::with_capacity(input.len()));
    let mut cursor = 0usize;

    while let Some(rel) = input[cursor..].find(SECRET_SCHEME) {
        let start = cursor + rel;
        out.push_str(&input[cursor..start]);

        let rest = &input[start..];
        if let Some(after_infra) = rest.strip_prefix(INFRA_PREFIX) {
            let key_len = after_infra
                .char_indices()
                .take_while(|(_, c)| is_key_char(*c))
                .last()
                .map(|(i, c)| i + c.len_utf8())
                .unwrap_or(0);
            if key_len == 0 {
                return Err(VaultError::InvalidReference(
                    "empty key after secret://infra/".into(),
                ));
            }
            let key = &after_infra[..key_len];
            let secret = store.get(SecretNamespace::Infra, key)?;
            out.push_str(&secret);
            cursor = start + INFRA_PREFIX.len() + key_len;
        } else {
            let token_end = rest
                .find(|c: char| c.is_whitespace() || c == '@' || c == ',' || c == '"')
                .unwrap_or(rest.len());
            return Err(VaultError::ForbiddenReference(rest[..token_end].to_string()));
        }
    }

    out.push_str(&input[cursor..]);
    Ok(out)
}
```

- [ ] **Step 4: Exécuter toute la suite de validation du Jalon 1**

Run:
```bash
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
```
Expected: 100 % PASS (`vaulty-core` + `vaulty-vault`), 0 warning clippy, formatage propre.

- [ ] **Step 5: Commit**

```bash
git add crates/vaulty-vault/src/resolver.rs crates/vaulty-vault/src/lib.rs
git commit -m "feat(vault): add secret://infra/ resolver with strict namespace isolation"
```
