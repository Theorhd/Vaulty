#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use vaulty_cli::ipc_transport::IpcClient;
use vaulty_core::config::{Config, TunnelDriverKind, CURRENT_CONFIG_VERSION};
use vaulty_core::ipc::{IpcRequest, IpcResponse, RedactedString};
use vaulty_core::{Platform, VaultyPaths};
use vaulty_vault::keyring_backend::OsKeyringMasterKey;
use vaulty_vault::FileVaultStore;

const BIN_PATH: &str = env!("CARGO_BIN_EXE_vaulty");
const TEST_PASSPHRASE: &str = "e2e-assets-isolated-passphrase-2026";

struct DaemonGuard {
    child: Child,
    endpoint: String,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let ep = self.endpoint.clone();
        let _ = std::thread::spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                rt.block_on(async {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        IpcClient::request(&ep, &IpcRequest::Shutdown),
                    )
                    .await;
                });
            }
        })
        .join();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn run_vaulty(vaulty_home: &Path, fake_home: &Path, user: &str, args: &[&str]) -> Output {
    let mut cmd = Command::new(BIN_PATH);
    cmd.args(args)
        .env("VAULTY_HOME", vaulty_home)
        .env("HOME", fake_home)
        .env("USERPROFILE", fake_home)
        .env("APPDATA", fake_home.join("AppData").join("Roaming"))
        .env("USER", user)
        .env("USERNAME", user)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd.output().expect("failed to execute vaulty binary")
}

fn wait_for_daemon_and_unlock(endpoint: &str) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(IpcResponse::Ok { .. }) =
                IpcClient::request(endpoint, &IpcRequest::Ping).await
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "daemon failed to start on {endpoint}"
            );
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        let resp = IpcClient::request(
            endpoint,
            &IpcRequest::UnlockVault {
                passphrase: Some(RedactedString::new(TEST_PASSPHRASE)),
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(resp, IpcResponse::Ok { .. }),
            "unlock failed: {resp:?}"
        );
    });
}

#[test]
fn e2e_skill_rule_and_sensitive_file_sync_pull_propagate_and_doctor() {
    let tmp = tempfile::tempdir().unwrap();
    let vaulty_home = tmp.path().join("vaulty_home");
    let fake_home = tmp.path().join("fake_home");
    fs::create_dir_all(&vaulty_home).unwrap();
    fs::create_dir_all(&fake_home).unwrap();

    // Simulate installed clients: claude_code, cursor, antigravity, codex
    fs::create_dir_all(fake_home.join(".claude")).unwrap();
    fs::create_dir_all(fake_home.join(".cursor")).unwrap();
    fs::create_dir_all(fake_home.join(".gemini/config")).unwrap();
    fs::create_dir_all(fake_home.join(".codex")).unwrap();
    fs::write(
        fake_home.join(".codex/AGENTS.md"),
        "# Existing Codex Notes\n",
    )
    .unwrap();

    let user = format!("e2e-assets-{}", std::process::id());
    let vh_s = vaulty_home.to_string_lossy().into_owned();
    let u_s = user.clone();
    let paths = VaultyPaths::resolve_with(Platform::current(), move |k| match k {
        "VAULTY_HOME" => Some(vh_s.clone()),
        "USER" => Some(u_s.clone()),
        _ => None,
    })
    .unwrap();
    paths.ensure_dirs().unwrap();

    let mut cfg = Config {
        version: CURRENT_CONFIG_VERSION,
        ..Config::default()
    };
    cfg.daemon.port = free_loopback_port();
    cfg.tunnel.driver = TunnelDriverKind::None;
    cfg.save_to(&paths.config_file()).unwrap();

    let store = FileVaultStore::new(paths.vault_file(), Arc::new(OsKeyringMasterKey::default()));
    store.init_passphrase(TEST_PASSPHRASE).unwrap();

    // Start live daemon so CLI commands exercise the full IPC path
    let child = Command::new(BIN_PATH)
        .arg("daemon")
        .env("VAULTY_HOME", &vaulty_home)
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .env("APPDATA", fake_home.join("AppData").join("Roaming"))
        .env("USER", &user)
        .env("USERNAME", &user)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to spawn daemon");
    let _guard = DaemonGuard {
        child,
        endpoint: paths.ipc_endpoint(),
    };
    wait_for_daemon_and_unlock(&paths.ipc_endpoint());

    // 1. Create a skill directory and add it via `vaulty skill add`
    let src_skill = tmp.path().join("rust-helper");
    fs::create_dir_all(src_skill.join("scripts")).unwrap();
    fs::write(src_skill.join("SKILL.md"), "# Rust Helper v1\n").unwrap();
    fs::write(
        src_skill.join("scripts/lint.sh"),
        "#!/bin/sh\ncargo clippy\n",
    )
    .unwrap();

    let add_out = run_vaulty(
        &vaulty_home,
        &fake_home,
        &user,
        &[
            "skill",
            "add",
            "rust-helper",
            src_skill.to_str().unwrap(),
            "--description",
            "Rust helper skill",
            "--json",
        ],
    );
    assert!(
        add_out.status.success(),
        "skill add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );
    let add_json: Value = serde_json::from_slice(&add_out.stdout).unwrap();
    assert_eq!(add_json["id"], "rust-helper");
    assert_eq!(add_json["kind"], "skill");
    assert_eq!(add_json["file_count"], 2);
    assert!(paths.asset_blob_file("rust-helper").is_file());

    // 2. Dry-run sync does not write to client folders
    let dry_out = run_vaulty(
        &vaulty_home,
        &fake_home,
        &user,
        &["skill", "sync", "--dry-run", "--json"],
    );
    assert!(dry_out.status.success());
    assert!(!fake_home.join(".claude/skills/rust-helper").exists());

    // 3. Real sync deploys skill across claude_code, cursor, antigravity, codex
    let sync_out = run_vaulty(
        &vaulty_home,
        &fake_home,
        &user,
        &["skill", "sync", "--json"],
    );
    assert!(
        sync_out.status.success(),
        "skill sync failed: {}",
        String::from_utf8_lossy(&sync_out.stderr)
    );
    assert_eq!(
        fs::read_to_string(fake_home.join(".claude/skills/rust-helper/SKILL.md")).unwrap(),
        "# Rust Helper v1\n"
    );
    assert_eq!(
        fs::read_to_string(fake_home.join(".cursor/skills/rust-helper/SKILL.md")).unwrap(),
        "# Rust Helper v1\n"
    );
    assert_eq!(
        fs::read_to_string(fake_home.join(".gemini/config/skills/rust-helper/SKILL.md")).unwrap(),
        "# Rust Helper v1\n"
    );

    // 4. Edit skill in claude_code -> status shows local_modified -> pull -> sync propagates!
    fs::write(
        fake_home.join(".claude/skills/rust-helper/SKILL.md"),
        "# Rust Helper v2 (updated in Claude)\n",
    )
    .unwrap();

    let status_out = run_vaulty(
        &vaulty_home,
        &fake_home,
        &user,
        &["skill", "status", "rust-helper", "--json"],
    );
    assert!(status_out.status.success());
    let status_rows: Vec<Value> = serde_json::from_slice(&status_out.stdout).unwrap();
    let claude_row = status_rows
        .iter()
        .find(|r| r["client_id"] == "claude_code")
        .unwrap();
    assert_eq!(claude_row["drift"], "local_modified");

    let pull_out = run_vaulty(
        &vaulty_home,
        &fake_home,
        &user,
        &[
            "skill",
            "pull",
            "rust-helper",
            "--from",
            "claude_code",
            "--json",
        ],
    );
    assert!(
        pull_out.status.success(),
        "skill pull failed: {}",
        String::from_utf8_lossy(&pull_out.stderr)
    );

    let prop_out = run_vaulty(
        &vaulty_home,
        &fake_home,
        &user,
        &["skill", "sync", "rust-helper", "--json"],
    );
    assert!(prop_out.status.success());
    assert_eq!(
        fs::read_to_string(fake_home.join(".cursor/skills/rust-helper/SKILL.md")).unwrap(),
        "# Rust Helper v2 (updated in Claude)\n"
    );
    assert_eq!(
        fs::read_to_string(fake_home.join(".gemini/config/skills/rust-helper/SKILL.md")).unwrap(),
        "# Rust Helper v2 (updated in Claude)\n"
    );

    // 5. Add a rule (tests ManagedSection in Codex AGENTS.md) and a sensitive generic file
    let rule_src = tmp.path().join("team-rule.md");
    fs::write(&rule_src, "Always write unit tests.\n").unwrap();
    let add_rule = run_vaulty(
        &vaulty_home,
        &fake_home,
        &user,
        &[
            "asset",
            "add",
            "team-rule",
            rule_src.to_str().unwrap(),
            "--kind",
            "rule",
        ],
    );
    assert!(
        add_rule.status.success(),
        "rule add failed: {}",
        String::from_utf8_lossy(&add_rule.stderr)
    );

    let env_src = tmp.path().join("service.env");
    fs::write(&env_src, "APP_ENV=staging\n").unwrap();
    let add_file = run_vaulty(
        &vaulty_home,
        &fake_home,
        &user,
        &[
            "asset",
            "add",
            "service-env",
            env_src.to_str().unwrap(),
            "--kind",
            "file",
            "--target",
            "~/.config/demo/service.env",
            "--sensitive",
        ],
    );
    assert!(
        add_file.status.success(),
        "file add failed: {}",
        String::from_utf8_lossy(&add_file.stderr)
    );

    let sync_all = run_vaulty(
        &vaulty_home,
        &fake_home,
        &user,
        &["asset", "sync", "--json"],
    );
    assert!(
        sync_all.status.success(),
        "asset sync failed: {}",
        String::from_utf8_lossy(&sync_all.stderr)
    );
    let agents_md = fs::read_to_string(fake_home.join(".codex/AGENTS.md")).unwrap();
    assert!(agents_md.contains("# Existing Codex Notes"));
    assert!(agents_md.contains("Always write unit tests."));
    assert_eq!(
        fs::read_to_string(fake_home.join(".config/demo/service.env")).unwrap(),
        "APP_ENV=staging\n"
    );

    // Sensitive asset --cat refuses without --reveal-sensitive
    let blocked_cat = run_vaulty(
        &vaulty_home,
        &fake_home,
        &user,
        &["asset", "show", "service-env", "--cat", "service.env"],
    );
    assert!(!blocked_cat.status.success());

    // 6. Doctor reports Assets & Skills check as ok
    let doc_out = run_vaulty(&vaulty_home, &fake_home, &user, &["doctor", "--json"]);
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    let checks = doc_json["checks"].as_array().unwrap();
    let assets_check = checks
        .iter()
        .find(|c| c["name"] == "Assets & Skills")
        .expect("doctor must include Assets & Skills check");
    assert_eq!(assets_check["status"], "ok");
}
