use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{bail, Context};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::json;
use tokio::process::Command;
use vaulty_core::config::{ManagedNpmConfig, ServerConfig};
use vaulty_core::paths::create_dir_secure;
use vaulty_core::VaultyPaths;
use vaulty_mcp::transport::build_enriched_path;

use crate::doctor::resolve_executable;

const NPM_INSTALL_TIMEOUT: Duration = Duration::from_secs(120);
static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Parsed specification extracted from an `npx` command invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedNpxSpec {
    /// Original npm package specification (e.g. `@modelcontextprotocol/server-github@1.0.0`).
    pub package_spec: String,
    /// Optional binary name explicitly requested via `npx -p <pkg> <bin>`.
    pub explicit_bin: Option<String>,
    /// Remaining arguments forwarded to the MCP server itself.
    pub server_args: Vec<String>,
}

/// Classification result from [`parse_npx_invocation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NpxDetection {
    /// The command is not an `npx` invocation.
    NotNpx,
    /// The command is a supported `npx` invocation eligible for local installation.
    Supported(ParsedNpxSpec),
    /// The command invokes `npx` with flags or a spec unsupported for local installation.
    Unsupported(String),
}

/// Result returned after successfully installing an `npx` MCP server locally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledLocalNpm {
    /// Executable command to store in `ServerConfig::command` (`"node"` or absolute bin path).
    pub command: String,
    /// Argument list to store in `ServerConfig::args`.
    pub args: Vec<String>,
    /// Managed npm metadata persisted in `ServerConfig::managed_npm`.
    pub managed_npm: ManagedNpmConfig,
    /// Final installation directory under `<state_dir>/mcp-packages/<server>`.
    pub install_dir: PathBuf,
}

/// Abstraction around executing `npm install` so tests can mock package installation offline.
#[async_trait]
pub trait NpmRunner: Send + Sync {
    async fn install(&self, prefix_dir: &Path, package_spec: &str) -> anyhow::Result<()>;
}

/// Default [`NpmRunner`] invoking the system `npm` binary with an enriched `PATH`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemNpmRunner;

fn resolve_npm_binary(enriched_path: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        resolve_executable("npm.cmd", enriched_path)
            .or_else(|| resolve_executable("npm.exe", enriched_path))
            .or_else(|| resolve_executable("npm", enriched_path))
    }
    #[cfg(not(windows))]
    {
        resolve_executable("npm", enriched_path)
    }
}

#[async_trait]
impl NpmRunner for SystemNpmRunner {
    async fn install(&self, prefix_dir: &Path, package_spec: &str) -> anyhow::Result<()> {
        let enriched_path = build_enriched_path(std::env::var("PATH").ok().as_deref());
        let npm_bin = resolve_npm_binary(&enriched_path).ok_or_else(|| {
            anyhow::anyhow!(
                "`npm` was not found in PATH. Install Node.js/npm or pass --npx to skip local installation."
            )
        })?;

        let mut cmd = Command::new(&npm_bin);
        cmd.arg("install")
            .arg("--prefix")
            .arg(prefix_dir)
            .arg("--no-audit")
            .arg("--no-fund");
        // Lifecycle scripts of third-party packages are disabled by default.
        if std::env::var_os("VAULTY_NPM_ALLOW_SCRIPTS").is_none() {
            cmd.arg("--ignore-scripts");
        }
        cmd.arg("--")
            .arg(package_spec)
            .current_dir(prefix_dir)
            .env("PATH", &enriched_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let output = tokio::time::timeout(NPM_INSTALL_TIMEOUT, cmd.output())
            .await
            .with_context(|| {
                format!(
                    "npm install for '{package_spec}' timed out after {}s",
                    NPM_INSTALL_TIMEOUT.as_secs()
                )
            })?
            .with_context(|| {
                format!(
                    "failed to spawn '{}' to install '{package_spec}'",
                    npm_bin.display()
                )
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let detail = if !stderr.is_empty() {
                stderr
            } else if !stdout.is_empty() {
                stdout
            } else {
                format!("exit status {}", output.status)
            };
            bail!("npm install failed for '{package_spec}': {detail}");
        }

        Ok(())
    }
}

/// Returns `true` if `command` refers to `npx`, `npx.cmd`, or `npx.exe`.
#[must_use]
pub fn is_npx_command(command: &str) -> bool {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return false;
    }
    let file_name = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    matches!(file_name.as_str(), "npx" | "npx.cmd" | "npx.exe")
}

/// Parses a stdio command and its arguments to detect `npx` invocations.
#[must_use]
pub fn parse_npx_invocation(command: &str, args: &[String]) -> NpxDetection {
    if !is_npx_command(command) {
        return NpxDetection::NotNpx;
    }

    let mut pkg_from_flag: Option<String> = None;
    let mut explicit_bin: Option<String> = None;
    let mut after_double_dash = false;
    let mut i = 0usize;

    while i < args.len() {
        let arg = args[i].as_str();

        if !after_double_dash {
            if arg == "--" {
                after_double_dash = true;
                i += 1;
                continue;
            }
            if matches!(arg, "-c" | "--call") || arg.starts_with("--call=") {
                return NpxDetection::Unsupported(
                    "npx -c/--call shell execution is not supported for local install".to_string(),
                );
            }
            if pkg_from_flag.is_none()
                && matches!(
                    arg,
                    "-y" | "--yes"
                        | "-q"
                        | "--quiet"
                        | "--no-install"
                        | "--no"
                        | "--prefer-online"
                        | "--prefer-offline"
                        | "--offline"
                )
            {
                i += 1;
                continue;
            }
            if arg == "-p" || arg == "--package" {
                if pkg_from_flag.is_some() {
                    return NpxDetection::Unsupported(
                        "multiple -p/--package flags are not supported for local install"
                            .to_string(),
                    );
                }
                let Some(spec) = args.get(i + 1) else {
                    return NpxDetection::Unsupported(format!(
                        "missing package specification after '{arg}'"
                    ));
                };
                if let Err(reason) = validate_package_spec(spec) {
                    return NpxDetection::Unsupported(reason);
                }
                pkg_from_flag = Some(spec.clone());
                i += 2;
                continue;
            }
            if let Some(spec) = arg.strip_prefix("--package=") {
                if pkg_from_flag.is_some() {
                    return NpxDetection::Unsupported(
                        "multiple -p/--package flags are not supported for local install"
                            .to_string(),
                    );
                }
                if let Err(reason) = validate_package_spec(spec) {
                    return NpxDetection::Unsupported(reason);
                }
                pkg_from_flag = Some(spec.to_string());
                i += 1;
                continue;
            }
            if arg.starts_with('-') {
                if let Some(package_spec) = pkg_from_flag {
                    // Flags after `-p <pkg>` belong to the package's default binary.
                    let server_args = args[i..].to_vec();
                    return NpxDetection::Supported(ParsedNpxSpec {
                        package_spec,
                        explicit_bin,
                        server_args,
                    });
                }
                return NpxDetection::Unsupported(format!(
                    "unsupported npx flag '{arg}' before package specification"
                ));
            }
        }

        if let Some(package_spec) = pkg_from_flag {
            // First positional token after `-p <pkg>` selects the binary name.
            if !arg.is_empty() {
                explicit_bin = Some(arg.to_string());
            }
            let server_args = args[i + 1..].to_vec();
            return NpxDetection::Supported(ParsedNpxSpec {
                package_spec,
                explicit_bin,
                server_args,
            });
        }

        if let Err(reason) = validate_package_spec(arg) {
            return NpxDetection::Unsupported(reason);
        }

        return NpxDetection::Supported(ParsedNpxSpec {
            package_spec: arg.to_string(),
            explicit_bin: None,
            server_args: args[i + 1..].to_vec(),
        });
    }

    if let Some(package_spec) = pkg_from_flag {
        return NpxDetection::Supported(ParsedNpxSpec {
            package_spec,
            explicit_bin: None,
            server_args: Vec::new(),
        });
    }

    NpxDetection::Unsupported("no npm package specification found in npx arguments".to_string())
}

fn validate_package_spec(spec: &str) -> Result<(), String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.chars().any(char::is_whitespace) {
        return Err(format!("invalid npm package specification '{spec}'"));
    }
    if trimmed.starts_with('-') {
        return Err(format!(
            "invalid npm package specification '{spec}': must not start with '-'"
        ));
    }
    if trimmed.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '&' | '|' | '%' | '^' | '!' | '<' | '>' | '"' | '\'' | '`' | '$' | ';' | '(' | ')'
            )
    }) {
        return Err(format!(
            "invalid npm package specification '{spec}': contains forbidden characters"
        ));
    }
    if trimmed == "."
        || trimmed == ".."
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.starts_with(".\\")
        || trimmed.starts_with("..\\")
    {
        return Err(format!(
            "local path '{spec}' is not supported for managed npm install"
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    for prefix in [
        "file:",
        "http://",
        "https://",
        "git+",
        "git://",
        "github:",
        "gitlab:",
        "bitbucket:",
    ] {
        if lower.starts_with(prefix) {
            return Err(format!(
                "non-registry npm spec '{spec}' is not supported for managed npm install"
            ));
        }
    }
    Ok(())
}

/// Derives the package name from a registry spec (e.g. `@scope/pkg@1.2.3` -> `@scope/pkg`).
#[must_use]
pub fn derive_package_name(spec: &str) -> String {
    let trimmed = spec.trim();
    if let Some(rest) = trimmed.strip_prefix('@') {
        if let Some((scope_pkg, _ver)) = rest.rsplit_once('@') {
            return format!("@{scope_pkg}");
        }
        return trimmed.to_string();
    }
    match trimmed.split_once('@') {
        Some((pkg, _ver)) => pkg.to_string(),
        None => trimmed.to_string(),
    }
}

fn short_package_name(package_name: &str) -> &str {
    package_name
        .rsplit_once('/')
        .map(|(_, short)| short)
        .unwrap_or(package_name)
}

#[derive(Debug, Deserialize)]
struct RootPackageJson {
    #[serde(default)]
    dependencies: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct InstalledPackageJson {
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    bin: Option<BinField>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum BinField {
    Single(String),
    Map(BTreeMap<String, String>),
}

/// Builds the `npx` command/args equivalent to a [`ManagedNpmConfig`].
#[must_use]
pub fn revert_managed_npm_to_npx(npm: &ManagedNpmConfig) -> (String, Vec<String>) {
    let mut args = vec!["-y".to_string()];
    if let Some(ref bin) = npm.explicit_bin {
        args.push("-p".to_string());
        args.push(npm.package.clone());
        args.push(bin.clone());
    } else {
        args.push(npm.package.clone());
    }
    args.extend(npm.server_args.iter().cloned());
    ("npx".to_string(), args)
}

/// Rebuilds `command` and `args` for a [`ManagedNpmConfig`] using updated `server_args`.
#[must_use]
pub fn build_local_command_and_args(npm: &ManagedNpmConfig) -> (String, Vec<String>) {
    if npm.run_with_node {
        let mut args = Vec::with_capacity(1 + npm.server_args.len());
        args.push(npm.bin_path.clone());
        args.extend(npm.server_args.iter().cloned());
        ("node".to_string(), args)
    } else {
        (npm.bin_path.clone(), npm.server_args.clone())
    }
}

/// Applies an [`InstalledLocalNpm`] result onto a [`ServerConfig`].
pub fn apply_installed_npm(srv: &mut ServerConfig, installed: InstalledLocalNpm) {
    srv.command = Some(installed.command);
    srv.args = installed.args;
    srv.managed_npm = Some(installed.managed_npm);
}

/// Removes the managed local npm directory for `server_name` if it exists.
///
/// Returns `Ok(true)` if a directory was removed, or `Ok(false)` if none existed.
pub fn remove_local_npm_mcp(paths: &VaultyPaths, server_name: &str) -> anyhow::Result<bool> {
    let dir = paths.mcp_package_dir(server_name);
    if !dir.exists() {
        return Ok(false);
    }
    fs::remove_dir_all(&dir)
        .with_context(|| format!("failed to remove local MCP package dir {}", dir.display()))?;
    Ok(true)
}

/// Installs an `npx` MCP package into `<state_dir>/mcp-packages/<server_name>` atomically.
pub async fn install_local_npm_mcp(
    paths: &VaultyPaths,
    server_name: &str,
    spec: &ParsedNpxSpec,
    runner: &dyn NpmRunner,
) -> anyhow::Result<InstalledLocalNpm> {
    if server_name.is_empty()
        || server_name.contains('/')
        || server_name.contains('\\')
        || server_name.contains("..")
    {
        bail!("invalid server name '{server_name}' for local npm install");
    }

    let packages_root = paths.mcp_packages_dir();
    create_dir_secure(&packages_root).with_context(|| {
        format!(
            "failed to create mcp-packages directory {}",
            packages_root.display()
        )
    })?;

    let nonce = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let staging_dir = packages_root.join(format!(".staging-{server_name}-{pid}-{nonce}"));
    if staging_dir.exists() {
        let _ = fs::remove_dir_all(&staging_dir);
    }
    create_dir_secure(&staging_dir)?;

    let staging_guard = StagingGuard::new(staging_dir.clone());
    let root_pkg_path = staging_dir.join("package.json");
    fs::write(&root_pkg_path, json!({ "private": true }).to_string())
        .with_context(|| format!("failed to write {}", root_pkg_path.display()))?;

    runner.install(&staging_dir, &spec.package_spec).await?;

    let resolved = resolve_installed_package(&staging_dir, spec)?;
    let final_dir = paths.mcp_package_dir(server_name);
    atomic_swap_dir(
        &staging_dir,
        &final_dir,
        &packages_root,
        server_name,
        pid,
        nonce,
    )?;
    staging_guard.disarm();

    let final_bin_path = final_dir.join(&resolved.relative_bin_path);
    let final_bin_str = final_bin_path.to_string_lossy().into_owned();

    let managed_npm = ManagedNpmConfig {
        package: spec.package_spec.clone(),
        package_name: resolved.package_name,
        installed_version: resolved.version,
        bin_name: resolved.bin_name,
        bin_path: final_bin_str,
        run_with_node: resolved.run_with_node,
        explicit_bin: spec.explicit_bin.clone(),
        server_args: spec.server_args.clone(),
    };

    let (command, args) = build_local_command_and_args(&managed_npm);
    Ok(InstalledLocalNpm {
        command,
        args,
        managed_npm,
        install_dir: final_dir,
    })
}

struct StagingGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if self.armed && self.path.exists() {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

struct ResolvedPackage {
    package_name: String,
    version: String,
    bin_name: String,
    relative_bin_path: PathBuf,
    run_with_node: bool,
}

fn resolve_installed_package(
    staging_dir: &Path,
    spec: &ParsedNpxSpec,
) -> anyhow::Result<ResolvedPackage> {
    let root_pkg_raw = fs::read_to_string(staging_dir.join("package.json"))
        .context("failed to read staging package.json after npm install")?;
    let root_pkg: RootPackageJson =
        serde_json::from_str(&root_pkg_raw).context("failed to parse staging package.json")?;

    let package_name = if root_pkg.dependencies.len() == 1 {
        root_pkg
            .dependencies
            .keys()
            .next()
            .cloned()
            .unwrap_or_else(|| derive_package_name(&spec.package_spec))
    } else {
        derive_package_name(&spec.package_spec)
    };

    let node_modules_dir = staging_dir.join("node_modules");
    let pkg_dir = node_modules_dir.join(package_name_to_rel_path(&package_name)?);
    let pkg_json_path = pkg_dir.join("package.json");
    let pkg_raw = fs::read_to_string(&pkg_json_path).with_context(|| {
        format!(
            "failed to read installed package metadata at {}",
            pkg_json_path.display()
        )
    })?;
    let pkg: InstalledPackageJson = serde_json::from_str(&pkg_raw)
        .with_context(|| format!("failed to parse {}", pkg_json_path.display()))?;

    let version = pkg
        .version
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "0.0.0".to_string());
    let short_name = short_package_name(&package_name);

    let (bin_name, raw_target) = resolve_bin_target(
        &node_modules_dir,
        &pkg_dir,
        short_name,
        pkg.bin.as_ref(),
        spec.explicit_bin.as_deref(),
    )?;

    let canonical_nm = fs::canonicalize(&node_modules_dir).with_context(|| {
        format!(
            "failed to canonicalize node_modules at {}",
            node_modules_dir.display()
        )
    })?;
    let canonical_target = fs::canonicalize(&raw_target)
        .with_context(|| format!("resolved binary does not exist: {}", raw_target.display()))?;

    if !canonical_target.starts_with(&canonical_nm) {
        bail!(
            "resolved binary '{}' escapes node_modules directory",
            raw_target.display()
        );
    }

    let canonical_staging = fs::canonicalize(staging_dir).with_context(|| {
        format!(
            "failed to canonicalize staging dir {}",
            staging_dir.display()
        )
    })?;
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut relative_bin_path = canonical_target
        .strip_prefix(&canonical_staging)
        .with_context(|| {
            format!(
                "resolved binary '{}' is outside staging dir '{}'",
                canonical_target.display(),
                canonical_staging.display()
            )
        })?
        .to_path_buf();

    let run_with_node = detect_run_with_node(&canonical_target);

    #[cfg(windows)]
    if !run_with_node {
        let cmd_shim = node_modules_dir
            .join(".bin")
            .join(format!("{bin_name}.cmd"));
        if cmd_shim.is_file() {
            relative_bin_path = PathBuf::from("node_modules")
                .join(".bin")
                .join(format!("{bin_name}.cmd"));
        }
    }

    Ok(ResolvedPackage {
        package_name,
        version,
        bin_name,
        relative_bin_path,
        run_with_node,
    })
}

fn package_name_to_rel_path(package_name: &str) -> anyhow::Result<PathBuf> {
    let mut rel = PathBuf::new();
    for segment in package_name.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." || segment.contains('\\') {
            bail!("invalid installed npm package name '{package_name}'");
        }
        rel.push(segment);
    }
    Ok(rel)
}

fn resolve_bin_target(
    node_modules_dir: &Path,
    pkg_dir: &Path,
    short_name: &str,
    bin: Option<&BinField>,
    explicit_bin: Option<&str>,
) -> anyhow::Result<(String, PathBuf)> {
    match bin {
        Some(BinField::Single(rel)) => {
            if let Some(req) = explicit_bin {
                if req != short_name {
                    return resolve_from_dot_bin(node_modules_dir, req);
                }
            }
            let target = join_safe_relative(pkg_dir, rel)?;
            Ok((short_name.to_string(), target))
        }
        Some(BinField::Map(map)) => {
            if map.is_empty() {
                if let Some(req) = explicit_bin {
                    return resolve_from_dot_bin(node_modules_dir, req);
                }
                bail!("installed package declares an empty 'bin' map");
            }
            if let Some(req) = explicit_bin {
                if let Some(rel) = map.get(req) {
                    return Ok((req.to_string(), join_safe_relative(pkg_dir, rel)?));
                }
                if let Ok(found) = resolve_from_dot_bin(node_modules_dir, req) {
                    return Ok(found);
                }
                let available = map.keys().cloned().collect::<Vec<_>>().join(", ");
                bail!("binary '{req}' not found in package; available binaries: {available}");
            }
            if map.len() == 1 {
                if let Some((name, rel)) = map.iter().next() {
                    return Ok((name.clone(), join_safe_relative(pkg_dir, rel)?));
                }
            }
            if let Some(rel) = map.get(short_name) {
                return Ok((short_name.to_string(), join_safe_relative(pkg_dir, rel)?));
            }
            let available = map.keys().cloned().collect::<Vec<_>>().join(", ");
            bail!(
                "package exposes multiple binaries ({available}); specify one with `npx -p <pkg> <bin>`"
            )
        }
        None => {
            if let Some(req) = explicit_bin {
                return resolve_from_dot_bin(node_modules_dir, req);
            }
            bail!("installed package does not declare any 'bin' entry point")
        }
    }
}

fn resolve_from_dot_bin(
    node_modules_dir: &Path,
    bin_name: &str,
) -> anyhow::Result<(String, PathBuf)> {
    if bin_name.is_empty()
        || bin_name.contains('/')
        || bin_name.contains('\\')
        || bin_name.contains("..")
    {
        bail!("invalid binary name '{bin_name}'");
    }
    let dot_bin = node_modules_dir.join(".bin");
    let candidate = dot_bin.join(bin_name);
    if candidate.is_file() {
        return Ok((bin_name.to_string(), candidate));
    }
    #[cfg(windows)]
    {
        let cmd = dot_bin.join(format!("{bin_name}.cmd"));
        if cmd.is_file() {
            return Ok((bin_name.to_string(), cmd));
        }
    }
    bail!("binary '{bin_name}' was not found in node_modules/.bin")
}

fn join_safe_relative(base: &Path, raw_rel: &str) -> anyhow::Result<PathBuf> {
    let rel_path = Path::new(raw_rel);
    if rel_path.is_absolute() {
        bail!("package bin path must be relative, got '{raw_rel}'");
    }
    let mut out = base.to_path_buf();
    for comp in rel_path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => out.push(seg),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("package bin path '{raw_rel}' contains disallowed component");
            }
        }
    }
    Ok(out)
}

fn detect_run_with_node(target: &Path) -> bool {
    if let Some(ext) = target.extension().and_then(|e| e.to_str()) {
        if matches!(ext.to_ascii_lowercase().as_str(), "js" | "mjs" | "cjs") {
            return true;
        }
    }

    let Ok(mut file) = fs::File::open(target) else {
        return false;
    };
    let mut buf = [0u8; 256];
    let Ok(read) = file.read(&mut buf) else {
        return false;
    };
    let head = String::from_utf8_lossy(&buf[..read]);
    let Some(first_line) = head.lines().next() else {
        return false;
    };
    if !first_line.starts_with("#!") {
        return false;
    }
    first_line
        .split(['/', ' ', '\t'])
        .any(|tok| tok.eq_ignore_ascii_case("node"))
}

fn atomic_swap_dir(
    staging_dir: &Path,
    final_dir: &Path,
    packages_root: &Path,
    server_name: &str,
    pid: u32,
    nonce: u64,
) -> anyhow::Result<()> {
    let backup_dir = packages_root.join(format!(".backup-{server_name}-{pid}-{nonce}"));
    let had_existing = final_dir.exists();
    if had_existing {
        if backup_dir.exists() {
            let _ = fs::remove_dir_all(&backup_dir);
        }
        fs::rename(final_dir, &backup_dir).with_context(|| {
            format!(
                "failed to back up existing package dir {} before swap",
                final_dir.display()
            )
        })?;
    }

    if let Err(err) = fs::rename(staging_dir, final_dir) {
        if had_existing && backup_dir.exists() {
            let _ = fs::rename(&backup_dir, final_dir);
        }
        return Err(err).with_context(|| {
            format!(
                "failed to move installed package dir into {}",
                final_dir.display()
            )
        });
    }

    if had_existing && backup_dir.exists() {
        let _ = fs::remove_dir_all(&backup_dir);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use vaulty_core::Platform;

    struct MockNpmRunner {
        package_name: String,
        version: String,
        bin_json: serde_json::Value,
        files: Vec<(String, String)>,
        fail_with: Option<String>,
    }

    impl MockNpmRunner {
        fn js_single(package_name: &str, version: &str) -> Self {
            Self {
                package_name: package_name.to_string(),
                version: version.to_string(),
                bin_json: json!("./dist/index.js"),
                files: vec![(
                    "dist/index.js".to_string(),
                    "#!/usr/bin/env node\nconsole.log('ok');\n".to_string(),
                )],
                fail_with: None,
            }
        }
    }

    #[async_trait]
    impl NpmRunner for MockNpmRunner {
        async fn install(&self, prefix_dir: &Path, _package_spec: &str) -> anyhow::Result<()> {
            if let Some(ref msg) = self.fail_with {
                bail!("{msg}");
            }
            let root_pkg = json!({
                "private": true,
                "dependencies": {
                    &self.package_name: &self.version
                }
            });
            fs::write(prefix_dir.join("package.json"), root_pkg.to_string()).unwrap();

            let pkg_dir = prefix_dir
                .join("node_modules")
                .join(package_name_to_rel_path(&self.package_name).unwrap());
            fs::create_dir_all(&pkg_dir).unwrap();
            let pkg_json = json!({
                "name": &self.package_name,
                "version": &self.version,
                "bin": &self.bin_json,
            });
            fs::write(pkg_dir.join("package.json"), pkg_json.to_string()).unwrap();

            for (rel, content) in &self.files {
                let full = pkg_dir.join(rel);
                if let Some(parent) = full.parent() {
                    fs::create_dir_all(parent).unwrap();
                }
                fs::write(&full, content).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&full, fs::Permissions::from_mode(0o755)).unwrap();
                }
            }
            Ok(())
        }
    }

    fn temp_paths() -> (tempfile::TempDir, VaultyPaths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultyPaths {
            config_dir: dir.path().join("config"),
            state_dir: dir.path().join("state"),
            platform: Platform::current(),
            user_id: "tester".to_string(),
        };
        paths.ensure_dirs().unwrap();
        (dir, paths)
    }

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parses_supported_and_unsupported_npx_invocations() {
        assert_eq!(
            parse_npx_invocation("node", &args(&["server.js"])),
            NpxDetection::NotNpx
        );
        assert_eq!(
            parse_npx_invocation("python3", &args(&["-m", "mcp"])),
            NpxDetection::NotNpx
        );

        assert_eq!(
            parse_npx_invocation("npx", &args(&["-y", "@modelcontextprotocol/server-github"])),
            NpxDetection::Supported(ParsedNpxSpec {
                package_spec: "@modelcontextprotocol/server-github".into(),
                explicit_bin: None,
                server_args: vec![],
            })
        );

        assert_eq!(
            parse_npx_invocation(
                "/opt/homebrew/bin/npx",
                &args(&["-q", "--yes", "@scope/pkg@1.2.3", "--port", "3000"])
            ),
            NpxDetection::Supported(ParsedNpxSpec {
                package_spec: "@scope/pkg@1.2.3".into(),
                explicit_bin: None,
                server_args: args(&["--port", "3000"]),
            })
        );

        assert_eq!(
            parse_npx_invocation(
                "C:\\Program Files\\nodejs\\npx.cmd",
                &args(&["-y", "-p", "@scope/pkg", "my-bin", "--flag"])
            ),
            NpxDetection::Supported(ParsedNpxSpec {
                package_spec: "@scope/pkg".into(),
                explicit_bin: Some("my-bin".into()),
                server_args: args(&["--flag"]),
            })
        );

        assert_eq!(
            parse_npx_invocation("npx", &args(&["--package=@scope/pkg", "--flag"])),
            NpxDetection::Supported(ParsedNpxSpec {
                package_spec: "@scope/pkg".into(),
                explicit_bin: None,
                server_args: args(&["--flag"]),
            })
        );

        assert_eq!(
            parse_npx_invocation("npx", &args(&["--", "my-mcp", "--arg"])),
            NpxDetection::Supported(ParsedNpxSpec {
                package_spec: "my-mcp".into(),
                explicit_bin: None,
                server_args: args(&["--arg"]),
            })
        );

        assert!(matches!(
            parse_npx_invocation("npx", &args(&["-c", "echo hi"])),
            NpxDetection::Unsupported(_)
        ));
        assert!(matches!(
            parse_npx_invocation("npx", &args(&["-p", "a", "-p", "b", "bin"])),
            NpxDetection::Unsupported(_)
        ));
        assert!(matches!(
            parse_npx_invocation("npx", &args(&["-y", "./local-pkg"])),
            NpxDetection::Unsupported(_)
        ));
        assert!(matches!(
            parse_npx_invocation("npx", &args(&["-y", "file:../local"])),
            NpxDetection::Unsupported(_)
        ));
        assert!(matches!(
            parse_npx_invocation("npx", &args(&["-y", "https://example.com/pkg.tgz"])),
            NpxDetection::Unsupported(_)
        ));
        assert!(matches!(
            parse_npx_invocation("npx", &args(&["-y"])),
            NpxDetection::Unsupported(_)
        ));
        assert!(matches!(
            parse_npx_invocation("npx", &args(&["--registry=https://custom.local", "pkg"])),
            NpxDetection::Unsupported(_)
        ));
    }

    #[test]
    fn derives_package_names_and_reverts_to_npx() {
        assert_eq!(derive_package_name("pkg"), "pkg");
        assert_eq!(derive_package_name("pkg@1.2.3"), "pkg");
        assert_eq!(derive_package_name("@scope/pkg"), "@scope/pkg");
        assert_eq!(derive_package_name("@scope/pkg@latest"), "@scope/pkg");

        let npm = ManagedNpmConfig {
            package: "@scope/pkg@1.0.0".into(),
            package_name: "@scope/pkg".into(),
            installed_version: "1.0.0".into(),
            bin_name: "custom-bin".into(),
            bin_path: "/x/index.js".into(),
            run_with_node: true,
            explicit_bin: Some("custom-bin".into()),
            server_args: args(&["--stdio"]),
        };
        assert_eq!(
            revert_managed_npm_to_npx(&npm),
            (
                "npx".to_string(),
                args(&["-y", "-p", "@scope/pkg@1.0.0", "custom-bin", "--stdio"])
            )
        );
    }

    #[tokio::test]
    async fn installs_updates_rolls_back_and_removes_local_npm_mcp() {
        let (_tmp, paths) = temp_paths();
        let spec = ParsedNpxSpec {
            package_spec: "@acme/mcp".into(),
            explicit_bin: None,
            server_args: args(&["--mode", "stdio"]),
        };

        let v1_runner = MockNpmRunner::js_single("@acme/mcp", "1.0.0");
        let installed = install_local_npm_mcp(&paths, "acme", &spec, &v1_runner)
            .await
            .unwrap();
        assert_eq!(installed.command, "node");
        assert_eq!(installed.managed_npm.installed_version, "1.0.0");
        assert_eq!(installed.managed_npm.bin_name, "mcp");
        assert!(installed.managed_npm.run_with_node);
        assert!(Path::new(&installed.managed_npm.bin_path).is_file());
        assert_eq!(installed.args[0], installed.managed_npm.bin_path);
        assert_eq!(&installed.args[1..], &["--mode", "stdio"]);

        // Failed update must preserve v1 intact on disk.
        let failing_runner = MockNpmRunner {
            fail_with: Some("network offline".into()),
            ..MockNpmRunner::js_single("@acme/mcp", "2.0.0")
        };
        assert!(
            install_local_npm_mcp(&paths, "acme", &spec, &failing_runner)
                .await
                .is_err()
        );
        let pkg_json = fs::read_to_string(
            paths
                .mcp_package_dir("acme")
                .join("node_modules/@acme/mcp/package.json"),
        )
        .unwrap();
        assert!(pkg_json.contains("1.0.0"));

        // Successful update atomically replaces v1 with v2.
        let v2_runner = MockNpmRunner::js_single("@acme/mcp", "2.0.0");
        let updated = install_local_npm_mcp(&paths, "acme", &spec, &v2_runner)
            .await
            .unwrap();
        assert_eq!(updated.managed_npm.installed_version, "2.0.0");

        // Cleanup removes the directory cleanly.
        assert!(remove_local_npm_mcp(&paths, "acme").unwrap());
        assert!(!paths.mcp_package_dir("acme").exists());
        assert!(!remove_local_npm_mcp(&paths, "acme").unwrap());
    }

    #[tokio::test]
    async fn resolves_multi_bin_map_and_rejects_traversal() {
        let (_tmp, paths) = temp_paths();
        let runner = MockNpmRunner {
            package_name: "multi-pkg".into(),
            version: "0.5.0".into(),
            bin_json: json!({
                "alpha": "./bin/alpha",
                "beta": "./bin/beta.js"
            }),
            files: vec![
                ("bin/alpha".into(), "#!/bin/sh\necho alpha\n".into()),
                ("bin/beta.js".into(), "console.log('beta');\n".into()),
            ],
            fail_with: None,
        };

        // Ambiguous without explicit bin fails clearly.
        let ambiguous = ParsedNpxSpec {
            package_spec: "multi-pkg".into(),
            explicit_bin: None,
            server_args: vec![],
        };
        let err = install_local_npm_mcp(&paths, "multi", &ambiguous, &runner)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("multiple binaries"));

        // Selecting a shell script runs directly (not with node).
        let alpha_spec = ParsedNpxSpec {
            package_spec: "multi-pkg".into(),
            explicit_bin: Some("alpha".into()),
            server_args: vec![],
        };
        let alpha = install_local_npm_mcp(&paths, "multi", &alpha_spec, &runner)
            .await
            .unwrap();
        assert!(!alpha.managed_npm.run_with_node);
        assert_eq!(alpha.command, alpha.managed_npm.bin_path);

        // Selecting a .js entry runs via node.
        let beta_spec = ParsedNpxSpec {
            package_spec: "multi-pkg".into(),
            explicit_bin: Some("beta".into()),
            server_args: vec![],
        };
        let beta = install_local_npm_mcp(&paths, "multi", &beta_spec, &runner)
            .await
            .unwrap();
        assert!(beta.managed_npm.run_with_node);
        assert_eq!(beta.command, "node");

        // Path traversal in package.json bin is rejected.
        let traversal_runner = MockNpmRunner {
            package_name: "evil".into(),
            version: "1.0.0".into(),
            bin_json: json!("../outside.js"),
            files: vec![],
            fail_with: None,
        };
        let evil_spec = ParsedNpxSpec {
            package_spec: "evil".into(),
            explicit_bin: None,
            server_args: vec![],
        };
        assert!(
            install_local_npm_mcp(&paths, "evil", &evil_spec, &traversal_runner)
                .await
                .is_err()
        );
    }
}
