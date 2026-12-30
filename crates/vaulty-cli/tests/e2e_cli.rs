#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::Value;
use vaulty_cli::ipc_transport::IpcClient;
use vaulty_core::config::{Config, TunnelDriverKind, CURRENT_CONFIG_VERSION};
use vaulty_core::ipc::{IpcRequest, IpcResponse, RedactedString};
use vaulty_core::{Platform, VaultyPaths};
use vaulty_vault::keyring_backend::OsKeyringMasterKey;
use vaulty_vault::FileVaultStore;

const BIN_PATH: &str = env!("CARGO_BIN_EXE_vaulty");
const TEST_VAULT_PASSPHRASE: &str = "e2e-cli-isolated-passphrase-2026";
const EXPECTED_DOCTOR_CHECKS: [&str; 7] = [
    "Vault & Keyring",
    "Config (config.toml)",
    "Daemon & IPC",
    "Local Clients",
    "Upstream Dependencies",
    "Remote & Tunnel",
    "Assets & Skills",
];

fn test_user_for(vaulty_home: &Path) -> String {
    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    static MAP: OnceLock<Mutex<HashMap<PathBuf, String>>> = OnceLock::new();
    let map = MAP.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .entry(vaulty_home.to_path_buf())
        .or_insert_with(|| {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            format!("e2e-{}-{id}", std::process::id())
        })
        .clone()
}

fn isolated_paths(dir: &tempfile::TempDir) -> VaultyPaths {
    let home = dir.path().to_string_lossy().to_string();
    let user = test_user_for(dir.path());
    VaultyPaths::resolve_with(Platform::current(), |k| match k {
        "VAULTY_HOME" => Some(home.clone()),
        "USER" => Some(user.clone()),
        _ => None,
    })
    .unwrap()
}

fn free_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn seed_isolated_config_and_passphrase_vault(paths: &VaultyPaths) -> u16 {
    paths.ensure_dirs().unwrap();
    let port = free_loopback_port();
    let mut cfg = Config {
        version: CURRENT_CONFIG_VERSION,
        ..Config::default()
    };
    cfg.daemon.port = port;
    cfg.tunnel.driver = TunnelDriverKind::None;
    cfg.save_to(&paths.config_file()).unwrap();

    // Initialize an Argon2id passphrase vault inside VAULTY_HOME so tests never
    // touch the user's real OS Keychain / Credential Manager / Secret Service.
    let store = FileVaultStore::new(paths.vault_file(), Arc::new(OsKeyringMasterKey::default()));
    store.init_passphrase(TEST_VAULT_PASSPHRASE).unwrap();
    store.lock();
    port
}

fn vaulty_cmd(vaulty_home: &Path) -> Command {
    let user = test_user_for(vaulty_home);
    let mut cmd = Command::new(BIN_PATH);
    cmd.env("VAULTY_HOME", vaulty_home).env("USER", user);
    cmd
}

fn run_vaulty(vaulty_home: &Path, args: &[&str]) -> Output {
    vaulty_cmd(vaulty_home)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap()
}

fn run_vaulty_with_stdin(vaulty_home: &Path, args: &[&str], stdin_bytes: &[u8]) -> Output {
    let mut child = vaulty_cmd(vaulty_home)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(stdin_bytes).unwrap();
        stdin.flush().unwrap();
    }
    child.wait_with_output().unwrap()
}

/// RAII guard guaranteeing a spawned `vaulty daemon` child never leaks on assert panic.
struct DaemonGuard {
    child: Option<Child>,
    endpoint: String,
}

impl DaemonGuard {
    fn spawn(vaulty_home: &Path, endpoint: String) -> Self {
        let child = vaulty_cmd(vaulty_home)
            .arg("daemon")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Self {
            child: Some(child),
            endpoint,
        }
    }

    fn pid(&self) -> u32 {
        self.child.as_ref().unwrap().id()
    }

    async fn wait_ready(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            if let Ok(IpcResponse::Ok { .. }) =
                IpcClient::request(&self.endpoint, &IpcRequest::Ping).await
            {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for vaulty daemon IPC readiness at {}",
                self.endpoint
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    fn wait_exit(&mut self, timeout: Duration) -> std::process::ExitStatus {
        let child = self.child.as_mut().expect("daemon already taken");
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                self.child = None;
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for vaulty daemon to exit"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        #[cfg(unix)]
        {
            let sock = Path::new(&self.endpoint);
            if sock.exists() {
                let _ = std::fs::remove_file(sock);
            }
        }
    }
}

#[test]
fn cli_help_lists_core_commands() {
    let dir = tempfile::tempdir().unwrap();
    let out = run_vaulty(dir.path(), &["--help"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    for cmd in [
        "add", "ls", "disable", "rm", "secret", "profile", "connect", "up", "down", "status",
        "pair", "cloud", "approve", "doctor",
    ] {
        assert!(
            stdout.contains(cmd),
            "expected --help output to list '{cmd}':\n{stdout}"
        );
    }
}

#[test]
fn cli_server_lifecycle_add_ls_disable_rm() {
    let dir = tempfile::tempdir().unwrap();
    let paths = isolated_paths(&dir);
    seed_isolated_config_and_passphrase_vault(&paths);

    // Add server
    let add = run_vaulty(
        dir.path(),
        &[
            "add",
            "demo",
            "--command",
            "echo",
            "--arg=hello",
            "--env",
            "API_KEY=secret://infra/demo_key",
        ],
    );
    assert!(
        add.status.success(),
        "add failed: {}",
        String::from_utf8_lossy(&add.stderr)
    );

    // List JSON shows enabled server
    let ls1 = run_vaulty(dir.path(), &["ls", "--json"]);
    assert!(ls1.status.success());
    let list1: Vec<Value> = serde_json::from_slice(&ls1.stdout).unwrap();
    assert_eq!(list1.len(), 1);
    assert_eq!(list1[0]["name"], "demo");
    assert_eq!(list1[0]["enabled"], true);

    // Disable server
    let disable = run_vaulty(dir.path(), &["disable", "demo"]);
    assert!(
        disable.status.success(),
        "disable failed: {}",
        String::from_utf8_lossy(&disable.stderr)
    );

    let ls2 = run_vaulty(dir.path(), &["ls", "--json"]);
    assert!(ls2.status.success());
    let list2: Vec<Value> = serde_json::from_slice(&ls2.stdout).unwrap();
    assert_eq!(list2.len(), 1);
    assert_eq!(list2[0]["name"], "demo");
    assert_eq!(list2[0]["enabled"], false);

    // Remove server
    let rm = run_vaulty(dir.path(), &["rm", "demo", "--yes"]);
    assert!(
        rm.status.success(),
        "rm failed: {}",
        String::from_utf8_lossy(&rm.stderr)
    );

    let ls3 = run_vaulty(dir.path(), &["ls", "--json"]);
    assert!(ls3.status.success());
    let list3: Vec<Value> = serde_json::from_slice(&ls3.stdout).unwrap();
    assert!(list3.is_empty());
}

#[test]
fn cli_secret_set_rejects_raw_secret_on_argv() {
    let dir = tempfile::tempdir().unwrap();
    let positional = run_vaulty(
        dir.path(),
        &["secret", "set", "CARD_NUM", "raw_secret_on_argv"],
    );
    assert!(
        !positional.status.success(),
        "secret set MUST reject positional secret value on argv"
    );

    let flag = run_vaulty(
        dir.path(),
        &["secret", "set", "CARD_NUM", "--value", "raw_secret_on_argv"],
    );
    assert!(
        !flag.status.success(),
        "secret set MUST reject --value flag on argv"
    );
}

#[test]
fn cli_profile_create_and_ls_json() {
    let dir = tempfile::tempdir().unwrap();
    let paths = isolated_paths(&dir);
    seed_isolated_config_and_passphrase_vault(&paths);

    let create = run_vaulty(
        dir.path(),
        &[
            "profile",
            "create",
            "cloud-safe",
            "--expose-user-secrets",
            "false",
        ],
    );
    assert!(
        create.status.success(),
        "profile create failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );

    let ls = run_vaulty(dir.path(), &["profile", "ls", "--json"]);
    assert!(ls.status.success());
    let profiles: Value = serde_json::from_slice(&ls.stdout).unwrap();
    assert!(
        profiles.get("cloud-safe").is_some(),
        "expected 'cloud-safe' in profiles JSON: {profiles}"
    );
    assert_eq!(profiles["cloud-safe"]["expose_user_secrets"], false);
}

#[test]
fn cli_doctor_json_reports_all_six_checks_and_exits_one_on_broken_config() {
    let dir = tempfile::tempdir().unwrap();
    let paths = isolated_paths(&dir);
    seed_isolated_config_and_passphrase_vault(&paths);

    // Healthy config (daemon not running is a warning, not an error).
    let ok_out = run_vaulty(dir.path(), &["doctor", "--json"]);
    assert!(
        ok_out.status.success(),
        "expected doctor exit 0 on valid config; stdout={} stderr={}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_report: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_report["healthy"], true);
    let ok_checks = ok_report["checks"].as_array().unwrap();
    assert_eq!(ok_checks.len(), 7);
    let names: Vec<&str> = ok_checks
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    assert_eq!(names, EXPECTED_DOCTOR_CHECKS);

    // Corrupt config.toml -> doctor must still emit valid JSON with all 6 checks and exit 1.
    std::fs::write(paths.config_file(), "version = [broken toml\n").unwrap();
    let bad_out = run_vaulty(dir.path(), &["doctor", "--json"]);
    assert_eq!(
        bad_out.status.code(),
        Some(1),
        "expected doctor exit 1 on broken config.toml"
    );
    let bad_report: Value = serde_json::from_slice(&bad_out.stdout).unwrap();
    assert_eq!(bad_report["healthy"], false);
    let bad_checks = bad_report["checks"].as_array().unwrap();
    assert_eq!(bad_checks.len(), 7);
    let cfg_check = bad_checks
        .iter()
        .find(|c| c["name"] == "Config (config.toml)")
        .unwrap();
    assert_eq!(cfg_check["status"], "error");
}

#[tokio::test]
async fn cli_daemon_status_secret_roundtrip_pair_and_down() {
    let dir = tempfile::tempdir().unwrap();
    let paths = isolated_paths(&dir);
    seed_isolated_config_and_passphrase_vault(&paths);
    let endpoint = paths.ipc_endpoint();

    let mut guard = DaemonGuard::spawn(dir.path(), endpoint.clone());
    guard.wait_ready(Duration::from_secs(5)).await;

    // Unlock the isolated Argon2id vault via IPC (never touches OS keyring).
    let unlock = IpcClient::request(
        &endpoint,
        &IpcRequest::UnlockVault {
            passphrase: Some(RedactedString::new(TEST_VAULT_PASSPHRASE)),
        },
    )
    .await
    .unwrap();
    assert!(matches!(unlock, IpcResponse::Ok { .. }));

    // 1. status --json reports live daemon PID and unlocked vault.
    let status_out = run_vaulty(dir.path(), &["status", "--json"]);
    assert!(
        status_out.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status["pid"].as_u64(), Some(u64::from(guard.pid())));
    assert_eq!(status["vault_unlocked"], true);

    // 2. secret set via piped stdin + secret ls --json (raw value MUST never appear).
    let raw_secret = "4111-1111-1111-9876";
    let set_out = run_vaulty_with_stdin(
        dir.path(),
        &[
            "secret",
            "set",
            "CARD_NUM",
            "--kind",
            "user",
            "--value-stdin",
        ],
        format!("{raw_secret}\n").as_bytes(),
    );
    assert!(
        set_out.status.success(),
        "secret set failed: {}",
        String::from_utf8_lossy(&set_out.stderr)
    );
    assert!(!String::from_utf8_lossy(&set_out.stdout).contains(raw_secret));
    assert!(!String::from_utf8_lossy(&set_out.stderr).contains(raw_secret));

    let ls_out = run_vaulty(dir.path(), &["secret", "ls", "--json"]);
    assert!(
        ls_out.status.success(),
        "secret ls failed: {}",
        String::from_utf8_lossy(&ls_out.stderr)
    );
    let ls_stdout = String::from_utf8_lossy(&ls_out.stdout);
    let ls_stderr = String::from_utf8_lossy(&ls_out.stderr);
    assert!(!ls_stdout.contains(raw_secret));
    assert!(!ls_stderr.contains(raw_secret));
    assert!(!ls_stdout.contains("4111111111119876"));
    let ls_json: Value = serde_json::from_str(&ls_stdout).unwrap();
    let has_card = ls_json["user_secrets"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["key"] == "CARD_NUM" && item["has_value"] == true);
    assert!(has_card, "expected CARD_NUM in secret ls JSON: {ls_json}");

    // 3. Create cloud-safe profile and start pairing session; output includes 6-digit PIN.
    let create_profile = run_vaulty(dir.path(), &["profile", "create", "cloud-safe"]);
    assert!(
        create_profile.status.success(),
        "profile create failed: {}",
        String::from_utf8_lossy(&create_profile.stderr)
    );

    let pair_out = run_vaulty(dir.path(), &["pair", "--profile", "cloud-safe"]);
    assert!(
        pair_out.status.success(),
        "pair failed: {}",
        String::from_utf8_lossy(&pair_out.stderr)
    );
    let pair_stdout = String::from_utf8_lossy(&pair_out.stdout);
    let pin_line = pair_stdout
        .lines()
        .find_map(|line| line.strip_prefix("PIN: "))
        .expect("expected PIN line in pair output");
    let pin = pin_line.trim();
    assert_eq!(pin.len(), 6, "expected 6-digit PIN, got '{pin}'");
    assert!(
        pin.bytes().all(|b| b.is_ascii_digit()),
        "expected numeric PIN, got '{pin}'"
    );

    // 4. down cleanly shuts down the daemon and removes the Unix socket.
    let down_out = run_vaulty(dir.path(), &["down"]);
    assert!(
        down_out.status.success(),
        "down failed: {}",
        String::from_utf8_lossy(&down_out.stderr)
    );
    let exit_status = guard.wait_exit(Duration::from_secs(5));
    assert!(exit_status.success(), "daemon exited with {exit_status}");

    #[cfg(unix)]
    assert!(
        !Path::new(&endpoint).exists(),
        "expected Unix socket {endpoint} to be removed on clean shutdown"
    );
}
