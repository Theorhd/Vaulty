#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use serde_json::Value;
use vaulty_core::config::Config;
use vaulty_core::{Platform, VaultyPaths};
use vaulty_vault::keyring_backend::OsKeyringMasterKey;
use vaulty_vault::FileVaultStore;

const BIN_PATH: &str = env!("CARGO_BIN_EXE_vaulty");
const TEST_PASSPHRASE: &str = "e2e-npm-passphrase-2026";

fn isolated_paths(dir: &Path) -> VaultyPaths {
    let home = dir.to_string_lossy().to_string();
    VaultyPaths::resolve_with(Platform::current(), |k| match k {
        "VAULTY_HOME" => Some(home.clone()),
        "USER" => Some("npm-e2e".to_string()),
        _ => None,
    })
    .unwrap()
}

fn create_fake_npm_dir(dir: &Path) -> PathBuf {
    let bin_dir = dir.join("fake-bin");
    fs::create_dir_all(&bin_dir).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let npm_path = bin_dir.join("npm");
        let script = r#"#!/bin/sh
set -eu
if [ "$1" != "install" ]; then
  echo "unexpected npm subcommand: $1" >&2
  exit 2
fi
prefix=""
pkg_spec=""
shift
while [ "$#" -gt 0 ]; do
  case "$1" in
    --prefix)
      prefix="$2"
      shift 2
      ;;
    --no-audit|--no-fund)
      shift
      ;;
    *)
      pkg_spec="$1"
      shift
      ;;
  esac
done

if [ -n "${FAKE_NPM_FAIL_PKG:-}" ] && [ "$pkg_spec" = "$FAKE_NPM_FAIL_PKG" ]; then
  echo "simulated npm failure for $pkg_spec" >&2
  exit 1
fi

if [ -n "${FAKE_NPM_LOG:-}" ]; then
  echo "$pkg_spec" >> "$FAKE_NPM_LOG"
fi

# Strip optional @version suffix while preserving @scope/name.
case "$pkg_spec" in
  @*/*@*)
    pkg_name="${pkg_spec%@*}"
    ;;
  @*/*)
    pkg_name="$pkg_spec"
    ;;
  *@*)
    pkg_name="${pkg_spec%%@*}"
    ;;
  *)
    pkg_name="$pkg_spec"
    ;;
esac

ver="${FAKE_NPM_VERSION:-1.0.0}"
pkg_dir="$prefix/node_modules/$pkg_name"
mkdir -p "$pkg_dir/dist"
cat > "$prefix/package.json" <<EOF
{"private":true,"dependencies":{"$pkg_name":"$ver"}}
EOF
cat > "$pkg_dir/package.json" <<EOF
{"name":"$pkg_name","version":"$ver","bin":"./dist/index.js"}
EOF
cat > "$pkg_dir/dist/index.js" <<EOF
#!/usr/bin/env node
console.log("fake mcp $pkg_name $ver");
EOF
chmod 755 "$pkg_dir/dist/index.js"
"#;
        fs::write(&npm_path, script).unwrap();
        fs::set_permissions(&npm_path, fs::Permissions::from_mode(0o755)).unwrap();

        // Also provide a fake `node` binary so `doctor` checks pass deterministically.
        let node_path = bin_dir.join("node");
        fs::write(&node_path, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&node_path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    bin_dir
}

fn prepended_path(bin_dir: &Path) -> std::ffi::OsString {
    let mut dirs = vec![bin_dir.to_path_buf()];
    if let Some(existing) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(dirs).unwrap()
}

fn run_vaulty(
    home: &Path,
    bin_dir: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
    stdin_data: Option<&str>,
) -> Output {
    let mut cmd = Command::new(BIN_PATH);
    cmd.args(args)
        .env("VAULTY_HOME", home)
        .env("USER", "npm-e2e")
        .env("PATH", prepended_path(bin_dir));
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd.spawn().unwrap();
    if let Some(data) = stdin_data {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(data.as_bytes()).unwrap();
    }
    child.wait_with_output().unwrap()
}

#[cfg(unix)]
#[test]
fn add_edit_rm_migrate_update_and_doctor_lifecycle() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("vaulty-home");
    let paths = isolated_paths(&home);
    paths.ensure_dirs().unwrap();
    let fake_bin = create_fake_npm_dir(tmp.path());

    // 1. `vaulty add` with npx installs locally by default.
    let out = run_vaulty(
        &home,
        &fake_bin,
        &[
            "add",
            "acme",
            "--command",
            "npx",
            "--arg=-y",
            "--arg=@acme/mcp",
            "--arg=--flag",
        ],
        &[("FAKE_NPM_VERSION", "1.0.0")],
        None,
    );
    assert!(
        out.status.success(),
        "add failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let cfg = Config::load_from(&paths.config_file()).unwrap();
    let srv = &cfg.servers["acme"];
    assert_eq!(srv.command.as_deref(), Some("node"));
    let npm = srv.managed_npm.as_ref().expect("managed_npm must be set");
    assert_eq!(npm.package_name, "@acme/mcp");
    assert_eq!(npm.installed_version, "1.0.0");
    assert_eq!(npm.server_args, vec!["--flag"]);
    assert_eq!(srv.args, vec![npm.bin_path.clone(), "--flag".to_string()]);
    assert!(Path::new(&npm.bin_path).is_file());

    // 2. `vaulty ls --json` exposes managed_npm.
    let ls_out = run_vaulty(&home, &fake_bin, &["--json", "ls"], &[], None);
    assert!(ls_out.status.success());
    let ls_json: Vec<Value> = serde_json::from_slice(&ls_out.stdout).unwrap();
    assert_eq!(ls_json[0]["managed_npm"]["installed_version"], "1.0.0");
    assert_eq!(ls_json[0]["is_npx"], false);

    // 3. `vaulty add` failure without --npx fails explicitly and leaves config intact.
    let fail_add = run_vaulty(
        &home,
        &fake_bin,
        &[
            "add",
            "broken",
            "--command",
            "npx",
            "--arg=-y",
            "--arg=bad-pkg",
        ],
        &[("FAKE_NPM_FAIL_PKG", "bad-pkg")],
        None,
    );
    assert!(!fail_add.status.success());
    let stderr = String::from_utf8_lossy(&fail_add.stderr);
    assert!(stderr.contains("--npx"), "expected --npx hint in: {stderr}");
    assert!(!Config::load_from(&paths.config_file())
        .unwrap()
        .servers
        .contains_key("broken"));

    // 4. `vaulty add --npx` keeps npx without installing locally.
    let npx_add = run_vaulty(
        &home,
        &fake_bin,
        &[
            "add",
            "kept",
            "--npx",
            "--command",
            "npx",
            "--arg=-y",
            "--arg=keep-pkg",
        ],
        &[],
        None,
    );
    assert!(npx_add.status.success());
    let cfg = Config::load_from(&paths.config_file()).unwrap();
    assert_eq!(cfg.servers["kept"].command.as_deref(), Some("npx"));
    assert!(cfg.servers["kept"].managed_npm.is_none());
    assert!(!paths.mcp_package_dir("kept").exists());

    // 5. `vaulty edit --arg` on managed server updates server_args and preserves entry point.
    let edit_args = run_vaulty(
        &home,
        &fake_bin,
        &["edit", "acme", "--arg=--updated"],
        &[],
        None,
    );
    assert!(edit_args.status.success());
    let cfg = Config::load_from(&paths.config_file()).unwrap();
    let npm = cfg.servers["acme"].managed_npm.as_ref().unwrap();
    assert_eq!(npm.server_args, vec!["--updated"]);
    assert_eq!(
        cfg.servers["acme"].args,
        vec![npm.bin_path.clone(), "--updated".to_string()]
    );

    // 6. `vaulty npm update` bumps version atomically, and failure keeps previous version.
    let upd_fail = run_vaulty(
        &home,
        &fake_bin,
        &["npm", "update", "acme"],
        &[("FAKE_NPM_FAIL_PKG", "@acme/mcp")],
        None,
    );
    assert!(!upd_fail.status.success());
    assert!(fs::read_to_string(
        paths
            .mcp_package_dir("acme")
            .join("node_modules/@acme/mcp/package.json")
    )
    .unwrap()
    .contains("1.0.0"));

    let upd_ok = run_vaulty(
        &home,
        &fake_bin,
        &["--json", "npm", "update", "acme"],
        &[("FAKE_NPM_VERSION", "1.2.0")],
        None,
    );
    assert!(
        upd_ok.status.success(),
        "update failed: {}",
        String::from_utf8_lossy(&upd_ok.stderr)
    );
    let upd_json: Value = serde_json::from_slice(&upd_ok.stdout).unwrap();
    assert_eq!(upd_json["results"][0]["old_version"], "1.0.0");
    assert_eq!(upd_json["results"][0]["new_version"], "1.2.0");
    assert_eq!(upd_json["results"][0]["updated"], true);

    // 7. `vaulty doctor` detects missing local npm binary.
    let bin_path = Config::load_from(&paths.config_file()).unwrap().servers["acme"]
        .managed_npm
        .as_ref()
        .unwrap()
        .bin_path
        .clone();
    fs::remove_file(&bin_path).unwrap();
    let doc_out = run_vaulty(&home, &fake_bin, &["--json", "doctor"], &[], None);
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    let upstream = doc_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "Upstream Dependencies")
        .unwrap();
    assert_eq!(upstream["status"], "error");
    assert!(upstream["hint"]
        .as_str()
        .unwrap()
        .contains("vaulty npm update acme"));

    // 8. `vaulty npm migrate --dry-run` and `migrate` convert `kept`.
    let dry = run_vaulty(
        &home,
        &fake_bin,
        &["--json", "npm", "migrate", "--dry-run"],
        &[],
        None,
    );
    assert!(dry.status.success());
    let dry_json: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["candidates"][0]["name"], "kept");
    assert!(!paths.mcp_package_dir("kept").exists());

    let mig = run_vaulty(
        &home,
        &fake_bin,
        &["--json", "npm", "migrate"],
        &[("FAKE_NPM_VERSION", "2.0.0")],
        None,
    );
    assert!(mig.status.success());
    let cfg = Config::load_from(&paths.config_file()).unwrap();
    assert_eq!(
        cfg.servers["kept"]
            .managed_npm
            .as_ref()
            .unwrap()
            .installed_version,
        "2.0.0"
    );

    // 9. `vaulty edit --npx` reverts managed server back to npx and deletes local dir.
    let revert = run_vaulty(&home, &fake_bin, &["edit", "kept", "--npx"], &[], None);
    assert!(revert.status.success());
    let cfg = Config::load_from(&paths.config_file()).unwrap();
    assert_eq!(cfg.servers["kept"].command.as_deref(), Some("npx"));
    assert!(cfg.servers["kept"].managed_npm.is_none());
    assert!(!paths.mcp_package_dir("kept").exists());

    // 10. `vaulty rm` deletes local dir for managed server.
    let rm_out = run_vaulty(&home, &fake_bin, &["rm", "acme", "--yes"], &[], None);
    assert!(rm_out.status.success());
    assert!(!paths.mcp_package_dir("acme").exists());
}

#[cfg(unix)]
#[test]
fn import_installs_npx_with_fallback_and_respects_npx_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("vaulty-home");
    let fake_user_home = tmp.path().join("user-home");
    fs::create_dir_all(&fake_user_home).unwrap();
    let paths = isolated_paths(&home);
    paths.ensure_dirs().unwrap();
    let fake_bin = create_fake_npm_dir(tmp.path());

    // Seed passphrase vault so import never touches the real OS keyring.
    let store = FileVaultStore::new(paths.vault_file(), Arc::new(OsKeyringMasterKey::default()));
    store.init_passphrase(TEST_PASSPHRASE).unwrap();
    store.lock();

    // Create a fake ~/.claude.json with two npx MCP servers (one succeeds, one fails).
    let claude_json = fake_user_home.join(".claude.json");
    fs::write(
        &claude_json,
        serde_json::json!({
            "mcpServers": {
                "good": {
                    "command": "npx",
                    "args": ["-y", "@acme/good"]
                },
                "flaky": {
                    "command": "npx",
                    "args": ["-y", "@acme/flaky"]
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let user_home_str = fake_user_home.to_string_lossy().into_owned();
    let xdg_cfg = fake_user_home.join(".config");
    let xdg_cfg_str = xdg_cfg.to_string_lossy().into_owned();

    // Dry run lists local_npm_candidates without calling npm.
    let log_file = tmp.path().join("npm.log");
    let log_str = log_file.to_string_lossy().into_owned();
    let dry = run_vaulty(
        &home,
        &fake_bin,
        &["--json", "import", "--client", "claude_code", "--dry-run"],
        &[
            ("HOME", &user_home_str),
            ("XDG_CONFIG_HOME", &xdg_cfg_str),
            ("FAKE_NPM_LOG", &log_str),
        ],
        None,
    );
    assert!(
        dry.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(
        dry_json["local_npm_candidates"].as_array().unwrap().len(),
        2
    );
    assert!(!log_file.exists(), "dry-run must not invoke npm");

    // Full import installs `good` locally and falls back to npx for `flaky` with a warning.
    let stdin_pw = format!("{TEST_PASSPHRASE}\n");
    let imp = run_vaulty(
        &home,
        &fake_bin,
        &["--json", "import", "--client", "claude_code", "--yes"],
        &[
            ("HOME", &user_home_str),
            ("XDG_CONFIG_HOME", &xdg_cfg_str),
            ("FAKE_NPM_FAIL_PKG", "@acme/flaky"),
            ("FAKE_NPM_VERSION", "3.1.0"),
        ],
        Some(&stdin_pw),
    );
    assert!(
        imp.status.success(),
        "import failed: stdout={} stderr={}",
        String::from_utf8_lossy(&imp.stdout),
        String::from_utf8_lossy(&imp.stderr)
    );
    let imp_json: Value = serde_json::from_slice(&imp.stdout).unwrap();
    assert_eq!(
        imp_json["installed_local_servers"],
        serde_json::json!(["good"])
    );
    assert_eq!(imp_json["warnings"].as_array().unwrap().len(), 1);

    let cfg = Config::load_from(&paths.config_file()).unwrap();
    assert!(cfg.servers["good"].managed_npm.is_some());
    assert!(cfg.servers["flaky"].managed_npm.is_none());
    assert_eq!(cfg.servers["flaky"].command.as_deref(), Some("npx"));

    // Reset config and test `import --npx` skips local install completely.
    fs::remove_file(paths.config_file()).unwrap();
    let _ = fs::remove_dir_all(paths.mcp_packages_dir());
    let log2 = tmp.path().join("npm2.log");
    let log2_str = log2.to_string_lossy().into_owned();
    let imp_npx = run_vaulty(
        &home,
        &fake_bin,
        &[
            "--json",
            "import",
            "--client",
            "claude_code",
            "--yes",
            "--npx",
        ],
        &[
            ("HOME", &user_home_str),
            ("XDG_CONFIG_HOME", &xdg_cfg_str),
            ("FAKE_NPM_LOG", &log2_str),
        ],
        Some(&stdin_pw),
    );
    assert!(
        imp_npx.status.success(),
        "import --npx failed: {}",
        String::from_utf8_lossy(&imp_npx.stderr)
    );
    assert!(!log2.exists(), "import --npx must not invoke npm");
    let cfg = Config::load_from(&paths.config_file()).unwrap();
    assert!(cfg.servers["good"].managed_npm.is_none());
    assert_eq!(cfg.servers["good"].command.as_deref(), Some("npx"));
}
