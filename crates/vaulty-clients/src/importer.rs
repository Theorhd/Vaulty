use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use vaulty_core::config::ServerConfig;
use vaulty_core::paths::{create_dir_secure, write_atomic_secure};
use vaulty_vault::resolver::collect_infra_references;
use zeroize::Zeroizing;

use crate::{ClientError, ConnectPlan};

const INFRA_PREFIX: &str = "secret://infra/";
const URL_SCHEMES: &[&str] = &[
    "postgresql",
    "postgres",
    "mongodb",
    "mysql",
    "redis",
    "https",
    "http",
];

/// Returns `true` when `name` looks like a secret-bearing env var or HTTP header key.
#[must_use]
pub fn is_sensitive_key(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }

    let normalized = trimmed.to_ascii_uppercase().replace('-', "_");
    if matches!(
        normalized.as_str(),
        "AUTHORIZATION"
            | "API_KEY"
            | "ACCESS_TOKEN"
            | "PRIVATE_KEY"
            | "COOKIE"
            | "BEARER"
            | "CREDENTIALS"
            | "SECRET"
            | "TOKEN"
            | "PASSWORD"
            | "PASSPHRASE"
            | "PASSWD"
            | "PWD"
            | "JWT"
            | "DSN"
            | "PAT"
            | "OAUTH"
            | "SESSION_ID"
            | "WEBHOOK_URL"
    ) {
        return true;
    }
    if [
        "APIKEY",
        "AUTHTOKEN",
        "CLIENTSECRET",
        "ACCESSTOKEN",
        "PASSPHRASE",
        "PRIVATEKEY",
    ]
    .iter()
    .any(|needle| normalized.contains(needle))
    {
        return true;
    }

    normalized.ends_with("_KEY")
        || normalized.ends_with("_TOKEN")
        || normalized.ends_with("_SECRET")
        || normalized.ends_with("_PASSWORD")
        || normalized.ends_with("_PASS")
        || normalized.ends_with("_AUTH")
        || normalized.ends_with("_AUTHORIZATION")
        || normalized.ends_with("_COOKIE")
        || normalized.ends_with("_BEARER")
        || normalized.ends_with("_CREDENTIALS")
}

/// Sanitizes an arbitrary string into a lowercase ASCII key matching `[a-z0-9_-]+`.
#[must_use]
pub fn sanitize_secret_key(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_underscore = false;

    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if ch == '-' {
            out.push('-');
            prev_underscore = false;
        } else if !prev_underscore {
            out.push('_');
            prev_underscore = true;
        }
    }

    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "secret".to_string()
    } else {
        trimmed.to_string()
    }
}

fn allocate_unique_key(base: &str, used: &mut HashSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    let mut suffix = 2usize;
    loop {
        let candidate = format!("{base}_{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

pub(crate) fn collect_existing_infra_keys(cfg: &ServerConfig, used: &mut HashSet<String>) {
    let mut scan = |value: &str| {
        if let Ok(keys) = collect_infra_references(value) {
            for k in keys {
                used.insert(k);
            }
        }
    };

    if let Some(url) = &cfg.url {
        scan(url);
    }
    for arg in &cfg.args {
        scan(arg);
    }
    for val in cfg.env.values() {
        scan(val);
    }
    for val in cfg.headers.values() {
        scan(val);
    }
}

fn try_extract_url_password(
    input: &str,
    server_name: &str,
    used: &mut HashSet<String>,
) -> Option<(String, String, Zeroizing<String>)> {
    let scheme_end = input.find("://")?;
    let scheme = &input[..scheme_end];
    let scheme_lower = scheme.to_ascii_lowercase();
    if !URL_SCHEMES.contains(&scheme_lower.as_str()) {
        return None;
    }

    let after_scheme = &input[scheme_end + 3..];
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let (userinfo, host) = authority.rsplit_once('@')?;
    let (user, pass) = userinfo.split_once(':')?;
    if pass.is_empty() || pass.contains(INFRA_PREFIX) {
        return None;
    }

    let base_key = sanitize_secret_key(&format!("{server_name}_url_password"));
    let secret_key = allocate_unique_key(&base_key, used);
    let tail = &after_scheme[authority_end..];
    let rewritten = format!("{scheme}://{user}:{INFRA_PREFIX}{secret_key}@{host}{tail}");
    Some((rewritten, secret_key, Zeroizing::new(pass.to_string())))
}

/// Scans a [`ServerConfig`] for plaintext secrets in `url`, `args`, `env`, and `headers`,
/// replacing them with `secret://infra/<key>` placeholders and returning the extracted secrets.
#[must_use]
pub fn extract_secrets_from_server(
    server_name: &str,
    server_cfg: &ServerConfig,
) -> (ServerConfig, Vec<(String, Zeroizing<String>)>) {
    let mut used_keys = HashSet::new();
    extract_secrets_from_server_with_used(server_name, server_cfg, &mut used_keys)
}

/// Scans a [`ServerConfig`] for plaintext secrets using a caller-supplied set of already-used
/// `infra` secret keys so cross-server and existing vault keys never collide.
#[must_use]
pub fn extract_secrets_from_server_with_used(
    server_name: &str,
    server_cfg: &ServerConfig,
    used_keys: &mut HashSet<String>,
) -> (ServerConfig, Vec<(String, Zeroizing<String>)>) {
    let mut patched = server_cfg.clone();
    let mut extracted: Vec<(String, Zeroizing<String>)> = Vec::new();
    collect_existing_infra_keys(server_cfg, used_keys);

    if let Some(url) = patched.url.as_mut() {
        if let Some((rewritten, key, secret)) =
            try_extract_url_password(url, server_name, used_keys)
        {
            *url = rewritten;
            extracted.push((key, secret));
        }
    }

    for arg in &mut patched.args {
        if let Some((rewritten, key, secret)) =
            try_extract_url_password(arg, server_name, used_keys)
        {
            *arg = rewritten;
            extracted.push((key, secret));
        }
    }

    for (env_key, env_val) in &mut patched.env {
        if env_val.is_empty() || env_val.contains(INFRA_PREFIX) {
            continue;
        }
        if let Some((rewritten, key, secret)) =
            try_extract_url_password(env_val, server_name, used_keys)
        {
            *env_val = rewritten;
            extracted.push((key, secret));
            continue;
        }
        if is_sensitive_key(env_key) {
            let base_key = sanitize_secret_key(&format!("{server_name}_{env_key}"));
            let secret_key = allocate_unique_key(&base_key, used_keys);
            let raw_secret = std::mem::replace(env_val, format!("{INFRA_PREFIX}{secret_key}"));
            extracted.push((secret_key, Zeroizing::new(raw_secret)));
        }
    }

    for (header_key, header_val) in &mut patched.headers {
        if header_val.is_empty() || header_val.contains(INFRA_PREFIX) {
            continue;
        }
        if is_sensitive_key(header_key) {
            let base_key = sanitize_secret_key(&format!("{server_name}_{header_key}"));
            if let Some(rest) = header_val
                .get(..7)
                .filter(|p| p.eq_ignore_ascii_case("bearer "))
                .and_then(|_| header_val.get(7..))
            {
                let token = rest.trim();
                if token.is_empty() {
                    continue;
                }
                let secret_key = allocate_unique_key(&base_key, used_keys);
                let extracted_token = Zeroizing::new(token.to_string());
                *header_val = format!("Bearer {INFRA_PREFIX}{secret_key}");
                extracted.push((secret_key, extracted_token));
            } else {
                let secret_key = allocate_unique_key(&base_key, used_keys);
                let raw_secret =
                    std::mem::replace(header_val, format!("{INFRA_PREFIX}{secret_key}"));
                extracted.push((secret_key, Zeroizing::new(raw_secret)));
            }
        } else if let Some((rewritten, key, secret)) =
            try_extract_url_password(header_val, server_name, used_keys)
        {
            *header_val = rewritten;
            extracted.push((key, secret));
        }
    }

    (patched, extracted)
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Copies `source_path` to `backups_dir/<client_id>-<unix_ts>.bak` with `0o600` Unix
/// permissions. Returns `Ok(None)` if `source_path` does not exist.
pub fn backup_client_file(
    backups_dir: &Path,
    client_id: &str,
    source_path: &Path,
) -> Result<Option<PathBuf>, ClientError> {
    let contents = match fs::read(source_path) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(ClientError::Io {
                path: source_path.to_path_buf(),
                source,
            })
        }
    };

    create_dir_secure(backups_dir)?;
    let safe_id = sanitize_secret_key(client_id);
    let ts = unix_timestamp_secs();
    let backup_path = backups_dir.join(format!("{safe_id}-{ts}.bak"));
    write_atomic_secure(&backup_path, &contents)?;
    Ok(Some(backup_path))
}

/// Non-secret metadata describing a potential plaintext secret found in text content.
/// Never stores the matched secret value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretTextFinding {
    pub line: usize,
    pub rule: String,
}

const TOKEN_PREFIX_RULES: &[(&str, &str, usize)] = &[
    ("github_pat_", "github_fine_grained_pat", 12),
    ("ghp_", "github_pat", 12),
    ("gho_", "github_oauth_token", 12),
    ("ghs_", "github_server_token", 12),
    ("sk-proj-", "openai_project_key", 12),
    ("sk-ant-", "anthropic_api_key", 12),
    ("sk_live_", "stripe_live_key", 12),
    ("sk_test_", "stripe_test_key", 12),
    ("sk-", "api_secret_key_prefix", 20),
    ("xoxb-", "slack_bot_token", 12),
    ("xoxp-", "slack_user_token", 12),
    ("AIza", "google_api_key", 12),
    ("AKIA", "aws_access_key_id", 12),
    ("ASIA", "aws_temp_access_key_id", 12),
];

fn is_token_word_boundary(line: &str, pos: usize) -> bool {
    if pos == 0 {
        return true;
    }
    let prev = line.as_bytes()[pos - 1];
    !prev.is_ascii_alphanumeric() && prev != b'_'
}

fn looks_like_placeholder_value(val: &str) -> bool {
    let trimmed = val.trim().trim_matches('"').trim_matches('\'');
    if trimmed.len() < 8 {
        return true;
    }
    if trimmed.starts_with(INFRA_PREFIX)
        || trimmed.starts_with("secret://")
        || trimmed.starts_with('$')
        || trimmed.starts_with('<')
        || trimmed.starts_with("{{")
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "changeme"
            | "change-me"
            | "change_me"
            | "your_api_key"
            | "your-api-key"
            | "your_token"
            | "your-token"
            | "placeholder"
            | "redacted"
            | "example"
            | "example_secret"
            | "replace_me"
            | "replace-me"
            | "xxxxxxxx"
    ) || lower.starts_with("your_")
        || lower.starts_with("your-")
        || lower.contains("example")
        || lower.contains("placeholder")
}

fn is_code_expression_value(val: &str, sep: char) -> bool {
    let trimmed = val.trim();
    if (trimmed.starts_with('"') && trimmed.ends_with('"'))
        || (trimmed.starts_with('\'') && trimmed.ends_with('\''))
    {
        return false;
    }
    if trimmed.contains(['(', ')', '<', '>', '[', ']', '{', '}']) {
        return true;
    }
    if trimmed.starts_with("self.")
        || trimmed.starts_with("this.")
        || trimmed.starts_with("dto.")
        || trimmed.starts_with("req.")
        || trimmed.starts_with("res.")
        || trimmed.starts_with("ctx.")
        || trimmed.starts_with("cfg.")
        || trimmed.starts_with("config.")
        || trimmed.starts_with("env.")
        || trimmed.starts_with("env::")
        || trimmed.starts_with("process.env.")
        || trimmed.starts_with("os.environ")
        || trimmed.starts_with("std::env")
    {
        return true;
    }
    if sep == ':' {
        if matches!(
            trimmed,
            "String"
                | "Secret"
                | "str"
                | "bytes"
                | "Option"
                | "Vec"
                | "bool"
                | "number"
                | "string"
                | "any"
                | "unknown"
                | "null"
                | "None"
                | "undefined"
                | "true"
                | "false"
        ) {
            return true;
        }
        if trimmed.bytes().all(|b| b.is_ascii_alphabetic())
            && trimmed.bytes().any(|b| b.is_ascii_uppercase())
            && trimmed.bytes().any(|b| b.is_ascii_lowercase())
        {
            return true;
        }
    }
    false
}

fn split_assignment(line: &str) -> Option<(&str, char, &str)> {
    if let Some((k, v)) = line.split_once('=') {
        let k_trim = k.trim_end();
        if !k_trim.ends_with(['!', '<', '>', '=']) && !v.starts_with('=') {
            return Some((k, '=', v));
        }
    }
    if let Some((k, v)) = line.split_once(':') {
        if !v.starts_with(':') {
            return Some((k, ':', v));
        }
    }
    None
}

/// Scans UTF-8 text content for likely plaintext credentials (known token prefixes,
/// PEM private keys, or sensitive `KEY=value` assignments).
///
/// Never returns matched secret values.
#[must_use]
pub fn scan_text_for_secrets(text: &str) -> Vec<SecretTextFinding> {
    let mut findings = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }

        if trimmed.starts_with("-----BEGIN ") && trimmed.ends_with("PRIVATE KEY-----") {
            findings.push(SecretTextFinding {
                line: line_no,
                rule: "pem_private_key".into(),
            });
            continue;
        }

        let mut matched_prefix = false;
        'rules: for (prefix, rule, min_tail_len) in TOKEN_PREFIX_RULES {
            let mut search_from = 0;
            while let Some(rel_pos) = trimmed[search_from..].find(prefix) {
                let pos = search_from + rel_pos;
                search_from = pos + prefix.len();
                if !is_token_word_boundary(trimmed, pos) {
                    continue;
                }
                let tail = &trimmed[pos + prefix.len()..];
                let token_tail_len = tail
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                    .count();
                if token_tail_len >= *min_tail_len {
                    findings.push(SecretTextFinding {
                        line: line_no,
                        rule: (*rule).into(),
                    });
                    matched_prefix = true;
                    break 'rules;
                }
            }
        }
        if matched_prefix {
            continue;
        }

        if let Some((raw_key, sep, raw_val)) = split_assignment(trimmed) {
            let key = raw_key
                .trim()
                .trim_start_matches("export ")
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            let val = raw_val
                .split(" //")
                .next()
                .unwrap_or(raw_val)
                .split(" #")
                .next()
                .unwrap_or(raw_val)
                .trim()
                .trim_end_matches([',', ';'])
                .trim();
            if !key.is_empty()
                && !key.contains(' ')
                && is_sensitive_key(key)
                && !is_code_expression_value(val, sep)
                && !looks_like_placeholder_value(val)
            {
                findings.push(SecretTextFinding {
                    line: line_no,
                    rule: format!("sensitive_assignment:{}", sanitize_secret_key(key)),
                });
            }
        }
    }
    findings
}

/// Backs up the existing target config file (if present) and atomically writes
/// `plan.patched_contents` via [`write_atomic_secure`].
pub fn apply_connect_plan(
    backups_dir: &Path,
    plan: &ConnectPlan,
) -> Result<Option<PathBuf>, ClientError> {
    let backup = backup_client_file(backups_dir, &plan.client_id, &plan.config_path)?;
    write_atomic_secure(&plan.config_path, plan.patched_contents.as_bytes())?;
    Ok(backup)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeMap;

    use vaulty_core::config::{LifecycleMode, TransportKind};

    use super::*;

    fn sample_stdio_server() -> ServerConfig {
        ServerConfig {
            enabled: true,
            transport: TransportKind::Stdio,
            command: Some("npx".into()),
            args: vec![],
            env: BTreeMap::new(),
            url: None,
            headers: BTreeMap::new(),
            lifecycle: LifecycleMode::Shared,
            idle_timeout_secs: 300,
            managed_npm: None,
        }
    }

    #[test]
    fn is_sensitive_key_matches_secret_patterns_and_ignores_benign_keys() {
        for sensitive in [
            "API_KEY",
            "openai_api_key",
            "GITHUB_TOKEN",
            "ACCESS_TOKEN",
            "CLIENT_SECRET",
            "DB_PASSWORD",
            "REDIS_PASS",
            "BASIC_AUTH",
            "Authorization",
            "X-API-Key",
            "PRIVATE_KEY",
            "Cookie",
            "BEARER",
            "GOOGLE_CREDENTIALS",
            "credentials",
        ] {
            assert!(
                is_sensitive_key(sensitive),
                "expected '{sensitive}' to be sensitive"
            );
        }

        for benign in [
            "PORT",
            "HOST",
            "NODE_ENV",
            "DEBUG",
            "LOG_LEVEL",
            "PUBLIC_URL",
            "MONKEY",
            "COMPASS",
            "AUTHOR",
        ] {
            assert!(
                !is_sensitive_key(benign),
                "expected '{benign}' to be non-sensitive"
            );
        }
    }

    #[test]
    fn sanitize_secret_key_produces_lowercase_ascii_identifiers() {
        assert_eq!(sanitize_secret_key("X-API-Key"), "x-api-key");
        assert_eq!(
            sanitize_secret_key("My Server/GITHUB_TOKEN!"),
            "my_server_github_token"
        );
        assert_eq!(sanitize_secret_key("___"), "secret");
    }

    #[test]
    fn extract_secrets_handles_env_bearer_url_creds_untouched_and_collisions() {
        let mut srv = sample_stdio_server();
        srv.transport = TransportKind::Http;
        srv.url = Some("https://alice:topsecret@mcp.example.com:8443/sse?v=1".into());
        srv.args = vec![
            "--verbose".into(),
            "postgres://bob:pgpass123@localhost:5432/app".into(),
            "redis://:redispw@127.0.0.1:6379/0".into(),
            "https://already:secret://infra/existing_pw@host/mcp".into(),
        ];
        srv.env.insert("PORT".into(), "8080".into());
        srv.env.insert("NODE_ENV".into(), "production".into());
        srv.env
            .insert("GITHUB_TOKEN".into(), "ghp_secret_abc".into());
        srv.env
            .insert("ALREADY_TEMPLATED".into(), "secret://infra/pre_set".into());
        srv.env.insert("API_KEY".into(), "sk-first".into());
        srv.env.insert("API-KEY".into(), "sk-second".into());
        srv.env.insert(
            "DATABASE_URL".into(),
            "mysql://root:mysqlpw@db.internal/prod".into(),
        );
        srv.headers
            .insert("Authorization".into(), "Bearer tok_bearer_999".into());
        srv.headers.insert("X-Api-Key".into(), "hdr_key_123".into());
        srv.headers.insert(
            "X-Existing-Auth".into(),
            "Bearer secret://infra/keep_me".into(),
        );
        srv.headers.insert("User-Agent".into(), "Vaulty/1.0".into());

        let (patched, secrets) = extract_secrets_from_server("MySrv", &srv);

        // Non-secrets & already-templated secret://infra/ values stay untouched
        assert_eq!(patched.env.get("PORT").unwrap(), "8080");
        assert_eq!(patched.env.get("NODE_ENV").unwrap(), "production");
        assert_eq!(
            patched.env.get("ALREADY_TEMPLATED").unwrap(),
            "secret://infra/pre_set"
        );
        assert_eq!(
            patched.args[3],
            "https://already:secret://infra/existing_pw@host/mcp"
        );
        assert_eq!(
            patched.headers.get("X-Existing-Auth").unwrap(),
            "Bearer secret://infra/keep_me"
        );
        assert_eq!(patched.headers.get("User-Agent").unwrap(), "Vaulty/1.0");

        // URL credentials keep user & host intact and deduplicate collisions
        assert_eq!(
            patched.url.as_deref(),
            Some("https://alice:secret://infra/mysrv_url_password@mcp.example.com:8443/sse?v=1")
        );
        assert_eq!(
            patched.args[1],
            "postgres://bob:secret://infra/mysrv_url_password_2@localhost:5432/app"
        );
        assert_eq!(
            patched.args[2],
            "redis://:secret://infra/mysrv_url_password_3@127.0.0.1:6379/0"
        );
        assert_eq!(
            patched.env.get("DATABASE_URL").unwrap(),
            "mysql://root:secret://infra/mysrv_url_password_4@db.internal/prod"
        );

        // Sensitive env entries & collision deduplication (API-KEY vs API_KEY)
        assert_eq!(
            patched.env.get("GITHUB_TOKEN").unwrap(),
            "secret://infra/mysrv_github_token"
        );
        assert_eq!(
            patched.env.get("API-KEY").unwrap(),
            "secret://infra/mysrv_api-key"
        );
        assert_eq!(
            patched.env.get("API_KEY").unwrap(),
            "secret://infra/mysrv_api_key"
        );

        // Sensitive headers: Bearer prefix preserved, non-Bearer replaced directly
        assert_eq!(
            patched.headers.get("Authorization").unwrap(),
            "Bearer secret://infra/mysrv_authorization"
        );
        assert_eq!(
            patched.headers.get("X-Api-Key").unwrap(),
            "secret://infra/mysrv_x-api-key"
        );

        let extracted_map: BTreeMap<String, String> = secrets
            .into_iter()
            .map(|(k, v)| (k, v.to_string()))
            .collect();
        assert_eq!(extracted_map["mysrv_url_password"], "topsecret");
        assert_eq!(extracted_map["mysrv_url_password_2"], "pgpass123");
        assert_eq!(extracted_map["mysrv_url_password_3"], "redispw");
        assert_eq!(extracted_map["mysrv_url_password_4"], "mysqlpw");
        assert_eq!(extracted_map["mysrv_github_token"], "ghp_secret_abc");
        assert_eq!(extracted_map["mysrv_api-key"], "sk-second");
        assert_eq!(extracted_map["mysrv_api_key"], "sk-first");
        assert_eq!(extracted_map["mysrv_authorization"], "tok_bearer_999");
        assert_eq!(extracted_map["mysrv_x-api-key"], "hdr_key_123");
        assert_eq!(extracted_map.len(), 9);
    }

    #[test]
    fn extract_secrets_deduplicates_when_same_sanitized_key_collides() {
        let mut srv = sample_stdio_server();
        srv.env.insert("API_KEY".into(), "val1".into());
        srv.env.insert("API__KEY".into(), "val2".into());
        srv.headers.insert("API_KEY".into(), "val3".into());

        let (patched, secrets) = extract_secrets_from_server("srv", &srv);
        assert_eq!(
            patched.env.get("API_KEY").unwrap(),
            "secret://infra/srv_api_key"
        );
        assert_eq!(
            patched.env.get("API__KEY").unwrap(),
            "secret://infra/srv_api_key_2"
        );
        assert_eq!(
            patched.headers.get("API_KEY").unwrap(),
            "secret://infra/srv_api_key_3"
        );

        let keys: Vec<&str> = secrets.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, vec!["srv_api_key", "srv_api_key_2", "srv_api_key_3"]);
    }

    #[test]
    fn extract_secrets_handles_multibyte_utf8_header_without_panicking() {
        let mut srv = sample_stdio_server();
        srv.transport = TransportKind::Http;
        srv.url = Some("https://mcp.example.com/mcp".into());
        // "éééé" is 8 UTF-8 bytes, so byte index 7 falls inside the 4th character.
        srv.headers.insert("Authorization".into(), "éééé".into());

        let (patched, secrets) = extract_secrets_from_server("srv", &srv);
        assert_eq!(
            patched.headers.get("Authorization").unwrap(),
            "secret://infra/srv_authorization"
        );
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].0, "srv_authorization");
        assert_eq!(&*secrets[0].1, "éééé");
    }

    #[test]
    fn backup_client_file_returns_none_when_missing_and_writes_0600_backup() {
        let tmp = tempfile::tempdir().unwrap();
        let backups_dir = tmp.path().join("backups");
        let missing = tmp.path().join("nonexistent.json");

        assert_eq!(
            backup_client_file(&backups_dir, "claude_desktop", &missing).unwrap(),
            None
        );
        assert!(!backups_dir.exists());

        let source = tmp.path().join("claude_desktop_config.json");
        let original = r#"{"mcpServers":{"demo":{}}}"#;
        fs::write(&source, original).unwrap();

        let bak = backup_client_file(&backups_dir, "claude_desktop", &source)
            .unwrap()
            .expect("backup should be created");
        let file_name = bak.file_name().unwrap().to_str().unwrap();
        assert!(file_name.starts_with("claude_desktop-"));
        assert!(file_name.ends_with(".bak"));
        assert_eq!(fs::read_to_string(&bak).unwrap(), original);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&backups_dir).unwrap().permissions().mode() & 0o777;
            let bak_mode = fs::metadata(&bak).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(bak_mode, 0o600);
        }
    }

    #[test]
    fn apply_connect_plan_backs_up_and_preserves_parent_dir_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let backups_dir = tmp.path().join("backups");
        let client_dir = tmp.path().join("client_cfg");
        fs::create_dir(&client_dir).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&client_dir, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let target = client_dir.join("mcp.json");
        fs::write(&target, r#"{"mcpServers":{}}"#).unwrap();

        let plan = ConnectPlan {
            client_id: "cursor".into(),
            config_path: target.clone(),
            diff_preview: "+vaulty".into(),
            patched_contents: r#"{"mcpServers":{"vaulty":{}}}"#.into(),
            managed_entries: vec!["vaulty".into()],
            generated_loopback_token: None,
        };

        let bak = apply_connect_plan(&backups_dir, &plan)
            .unwrap()
            .expect("backup should be returned for existing file");
        assert_eq!(fs::read_to_string(&bak).unwrap(), r#"{"mcpServers":{}}"#);
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            r#"{"mcpServers":{"vaulty":{}}}"#
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let parent_mode = fs::metadata(&client_dir).unwrap().permissions().mode() & 0o777;
            let target_mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(parent_mode, 0o755);
            assert_eq!(target_mode, 0o600);
        }
    }

    #[test]
    fn scan_text_for_secrets_flags_real_secrets_and_ignores_placeholders() {
        let content = "\
# Comment with ghp_1234567890abcdef1234567890
API_KEY=secret://infra/my_key
TOKEN=your_api_key_here
GITHUB_TOKEN=ghp_1234567890abcdef1234567890
-----BEGIN OPENSSH PRIVATE KEY-----
DB_PASSWORD=super_secret_prod_password
";
        let findings = scan_text_for_secrets(content);
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].line, 4);
        assert_eq!(findings[0].rule, "github_pat");
        assert_eq!(findings[1].line, 5);
        assert_eq!(findings[1].rule, "pem_private_key");
        assert_eq!(findings[2].line, 6);
        assert!(findings[2].rule.starts_with("sensitive_assignment:"));
    }

    #[test]
    fn scan_text_for_secrets_avoids_doc_and_code_false_positives() {
        let benign = "\
Template: [task-reviewer-prompt.md](task-reviewer-prompt.md)
let api_key = \"sk-1234567890abcdef\";
- `API_KEY=\"sk-real-looking...\"` may be suspicious
auth_token: Option<String>,
self.auth_token = Some(token.into());
auth_token: self.auth_token,
password: String,   // secret
password: hashedPassword,
TOKEN = generateToken();
token = TEXT_SIZE_MAP.get(alias.upper())
\"webhook_secret\": \"change-me\",
CryptoKit supports PKCS#8 (`-----BEGIN PRIVATE KEY-----`).
";
        assert!(
            scan_text_for_secrets(benign).is_empty(),
            "expected no false positives, got {:?}",
            scan_text_for_secrets(benign)
        );

        let real = "\
OPENAI_API_KEY=\"sk-1234567890abcdefghij\"
";
        assert_eq!(scan_text_for_secrets(real).len(), 1);
    }
}
