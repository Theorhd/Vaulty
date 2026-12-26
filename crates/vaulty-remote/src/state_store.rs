use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use vaulty_core::ipc::CloudClientSummary;
use vaulty_core::paths::write_atomic_secure;
use zeroize::Zeroizing;

use crate::error::RemoteError;

/// Current persisted schema version for `state.json`.
pub const STATE_VERSION: u32 = 1;

/// Computes the lowercase hex-encoded SHA-256 digest of `input`.
#[must_use]
pub fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    hex::encode(digest)
}

/// Compares two hex strings in constant time using `subtle::ConstantTimeEq`.
#[must_use]
pub fn constant_time_eq_hex(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Generates `byte_len` cryptographically secure random bytes encoded as lowercase hex.
#[must_use]
pub fn generate_random_hex(byte_len: usize) -> Zeroizing<String> {
    let mut buf = Zeroizing::new(vec![0u8; byte_len]);
    OsRng.fill_bytes(&mut buf);
    Zeroizing::new(hex::encode(&*buf))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClientRecord {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub profile: String,
    pub created_at_unix: u64,
    pub last_used_unix: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshTokenRecord {
    pub client_id: String,
    pub profile: String,
    pub expires_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalBearerTokenRecord {
    pub client_id: String,
    pub profile: String,
    pub created_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedState {
    pub version: u32,
    #[serde(default)]
    pub oauth_clients: BTreeMap<String, OAuthClientRecord>,
    #[serde(default)]
    pub refresh_tokens: BTreeMap<String, RefreshTokenRecord>,
    #[serde(default)]
    pub local_tokens: BTreeMap<String, LocalBearerTokenRecord>,
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            oauth_clients: BTreeMap::new(),
            refresh_tokens: BTreeMap::new(),
            local_tokens: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Default)]
struct StateStoreInner {
    persisted: PersistedState,
    issued_jtis: HashMap<String, Vec<(String, u64)>>,
    revoked_jtis: HashMap<String, u64>,
}

/// Thread-safe persistent store for OAuth clients, hashed refresh/local tokens, and
/// in-memory JTI revocations.
#[derive(Debug)]
pub struct StateStore {
    path: PathBuf,
    inner: Mutex<StateStoreInner>,
}

impl StateStore {
    /// Opens an existing `state.json` or initializes an empty state store at `path`.
    pub fn new(path: PathBuf) -> Result<Self, RemoteError> {
        let persisted = if path.exists() {
            let bytes = fs::read(&path).map_err(|err| {
                RemoteError::Internal(format!(
                    "failed to read state file {}: {err}",
                    path.display()
                ))
            })?;
            let state: PersistedState = serde_json::from_slice(&bytes).map_err(|err| {
                RemoteError::Internal(format!(
                    "failed to parse state file {}: {err}",
                    path.display()
                ))
            })?;
            if state.version != STATE_VERSION {
                return Err(RemoteError::Internal(format!(
                    "unsupported state version {} (expected {STATE_VERSION})",
                    state.version
                )));
            }
            state
        } else {
            PersistedState::default()
        };

        Ok(Self {
            path,
            inner: Mutex::new(StateStoreInner {
                persisted,
                issued_jtis: HashMap::new(),
                revoked_jtis: HashMap::new(),
            }),
        })
    }

    fn persist_locked(path: &Path, persisted: &PersistedState) -> Result<(), RemoteError> {
        let bytes = serde_json::to_vec_pretty(persisted)
            .map_err(|err| RemoteError::Internal(format!("failed to serialize state: {err}")))?;
        write_atomic_secure(path, &bytes)?;
        Ok(())
    }

    /// Registers a new OAuth client and persists `state.json` atomically.
    pub fn register_client(
        &self,
        client_name: &str,
        redirect_uris: Vec<String>,
        profile: &str,
    ) -> Result<OAuthClientRecord, RemoteError> {
        let client_id = format!("client_{}", generate_random_hex(16).as_str());
        let record = OAuthClientRecord {
            client_id: client_id.clone(),
            client_name: client_name.to_string(),
            redirect_uris,
            profile: profile.to_string(),
            created_at_unix: unix_now(),
            last_used_unix: None,
        };

        let mut inner = self
            .inner
            .lock()
            .map_err(|_| RemoteError::Internal("state store lock poisoned".into()))?;
        inner
            .persisted
            .oauth_clients
            .insert(client_id, record.clone());
        Self::persist_locked(&self.path, &inner.persisted)?;
        Ok(record)
    }

    /// Returns the OAuth client record for `client_id`, if present.
    #[must_use]
    pub fn get_client(&self, client_id: &str) -> Option<OAuthClientRecord> {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.persisted.oauth_clients.get(client_id).cloned()
    }

    /// Lists all registered cloud OAuth clients as `CloudClientSummary` DTOs.
    #[must_use]
    pub fn list_clients(&self) -> Vec<CloudClientSummary> {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner
            .persisted
            .oauth_clients
            .values()
            .map(|c| CloudClientSummary {
                client_id: c.client_id.clone(),
                client_name: c.client_name.clone(),
                profile: c.profile.clone(),
                created_at_unix: c.created_at_unix,
                last_used_unix: c.last_used_unix,
            })
            .collect()
    }

    /// Updates `last_used_unix` for `client_id` and persists if changed.
    pub fn touch_client(&self, client_id: &str) -> Result<(), RemoteError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| RemoteError::Internal("state store lock poisoned".into()))?;
        let now = unix_now();
        let should_persist = if let Some(client) = inner.persisted.oauth_clients.get_mut(client_id)
        {
            if client.last_used_unix != Some(now) {
                client.last_used_unix = Some(now);
                true
            } else {
                false
            }
        } else {
            false
        };
        if should_persist {
            Self::persist_locked(&self.path, &inner.persisted)?;
        }
        Ok(())
    }

    /// Revokes `client_id`, deletes its refresh/local tokens, and marks all active JTIs revoked.
    pub fn revoke_client(&self, client_id: &str) -> Result<bool, RemoteError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| RemoteError::Internal("state store lock poisoned".into()))?;
        let now = unix_now();

        let removed_client = inner.persisted.oauth_clients.remove(client_id).is_some();

        let prev_rt_len = inner.persisted.refresh_tokens.len();
        inner
            .persisted
            .refresh_tokens
            .retain(|_, rec| rec.client_id != client_id);
        let removed_rt = inner.persisted.refresh_tokens.len() != prev_rt_len;

        let prev_lt_len = inner.persisted.local_tokens.len();
        inner
            .persisted
            .local_tokens
            .retain(|_, rec| rec.client_id != client_id);
        let removed_lt = inner.persisted.local_tokens.len() != prev_lt_len;

        inner.revoked_jtis.retain(|_, &mut exp| exp > now);
        if let Some(entries) = inner.issued_jtis.remove(client_id) {
            for (jti, exp) in entries {
                if exp > now {
                    inner.revoked_jtis.insert(jti, exp);
                }
            }
        }
        for entries in inner.issued_jtis.values_mut() {
            entries.retain(|(_, exp)| *exp > now);
        }
        inner.issued_jtis.retain(|_, entries| !entries.is_empty());

        if removed_client || removed_rt || removed_lt {
            Self::persist_locked(&self.path, &inner.persisted)?;
        }

        Ok(removed_client)
    }

    /// Stores a SHA-256 hash of `raw_token` as a refresh token and persists atomically.
    pub fn store_refresh_token(
        &self,
        raw_token: &str,
        client_id: &str,
        profile: &str,
        ttl_secs: u64,
    ) -> Result<(), RemoteError> {
        let token_hash = sha256_hex(raw_token);
        let now = unix_now();
        let record = RefreshTokenRecord {
            client_id: client_id.to_string(),
            profile: profile.to_string(),
            expires_at_unix: now.saturating_add(ttl_secs),
        };

        let mut inner = self
            .inner
            .lock()
            .map_err(|_| RemoteError::Internal("state store lock poisoned".into()))?;
        inner
            .persisted
            .refresh_tokens
            .retain(|_, rec| rec.expires_at_unix > now);
        inner.persisted.refresh_tokens.insert(token_hash, record);
        Self::persist_locked(&self.path, &inner.persisted)?;
        Ok(())
    }

    /// Verifies `old_raw_token` in constant time, checks expiry, rotates to `new_raw_token`,
    /// persists atomically, and returns `(client_id, profile)`.
    pub fn rotate_refresh_token(
        &self,
        old_raw_token: &str,
        new_raw_token: &str,
        ttl_secs: u64,
    ) -> Result<(String, String), RemoteError> {
        let old_hash = sha256_hex(old_raw_token);
        let new_hash = sha256_hex(new_raw_token);
        let now = unix_now();

        let mut inner = self
            .inner
            .lock()
            .map_err(|_| RemoteError::Internal("state store lock poisoned".into()))?;

        let mut matched_key: Option<String> = None;
        for key in inner.persisted.refresh_tokens.keys() {
            if constant_time_eq_hex(key, &old_hash) {
                matched_key = Some(key.clone());
            }
        }

        let Some(key) = matched_key else {
            return Err(RemoteError::Unauthorized("invalid refresh token".into()));
        };

        let Some(record) = inner.persisted.refresh_tokens.remove(&key) else {
            return Err(RemoteError::Unauthorized("invalid refresh token".into()));
        };

        if record.expires_at_unix <= now {
            Self::persist_locked(&self.path, &inner.persisted)?;
            return Err(RemoteError::Unauthorized("refresh token expired".into()));
        }

        let new_record = RefreshTokenRecord {
            client_id: record.client_id.clone(),
            profile: record.profile.clone(),
            expires_at_unix: now.saturating_add(ttl_secs),
        };
        inner.persisted.refresh_tokens.insert(new_hash, new_record);
        Self::persist_locked(&self.path, &inner.persisted)?;

        Ok((record.client_id, record.profile))
    }

    /// Generates a 256-bit random local loopback bearer token, persists its SHA-256 hash,
    /// and returns the raw secret token wrapped in `Zeroizing`.
    pub fn register_local_token(
        &self,
        client_id: &str,
        profile: &str,
    ) -> Result<Zeroizing<String>, RemoteError> {
        let raw_token = generate_random_hex(32);
        let token_hash = sha256_hex(raw_token.as_str());
        let record = LocalBearerTokenRecord {
            client_id: client_id.to_string(),
            profile: profile.to_string(),
            created_at_unix: unix_now(),
        };

        let mut inner = self
            .inner
            .lock()
            .map_err(|_| RemoteError::Internal("state store lock poisoned".into()))?;
        inner.persisted.local_tokens.insert(token_hash, record);
        Self::persist_locked(&self.path, &inner.persisted)?;
        Ok(raw_token)
    }

    /// Verifies a raw local loopback bearer token in constant time against stored hashes.
    #[must_use]
    pub fn verify_local_token(&self, raw_token: &str) -> Option<LocalBearerTokenRecord> {
        let candidate_hash = sha256_hex(raw_token);
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let mut matched: Option<&LocalBearerTokenRecord> = None;
        for (stored_hash, record) in &inner.persisted.local_tokens {
            if constant_time_eq_hex(stored_hash, &candidate_hash) {
                matched = Some(record);
            }
        }
        matched.cloned()
    }

    /// Revokes all local loopback bearer tokens belonging to `client_id`.
    pub fn revoke_local_tokens_for_client(&self, client_id: &str) -> Result<usize, RemoteError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| RemoteError::Internal("state store lock poisoned".into()))?;
        let before = inner.persisted.local_tokens.len();
        inner
            .persisted
            .local_tokens
            .retain(|_, rec| rec.client_id != client_id);
        let removed = before.saturating_sub(inner.persisted.local_tokens.len());
        if removed > 0 {
            Self::persist_locked(&self.path, &inner.persisted)?;
        }
        Ok(removed)
    }

    /// Records an issued JWT `jti` for `client_id` so client revocation invalidates active JWTs.
    pub fn record_issued_jti(&self, client_id: &str, jti: &str, exp_unix: u64) {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let now = unix_now();
        inner.revoked_jtis.retain(|_, &mut exp| exp > now);
        for entries in inner.issued_jtis.values_mut() {
            entries.retain(|(_, exp)| *exp > now);
        }
        inner.issued_jtis.retain(|_, entries| !entries.is_empty());

        if exp_unix > now {
            inner
                .issued_jtis
                .entry(client_id.to_string())
                .or_default()
                .push((jti.to_string(), exp_unix));
        }
    }

    /// Returns `true` if `jti` has been revoked and is not yet expired.
    #[must_use]
    pub fn is_jti_revoked(&self, jti: &str) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let now = unix_now();
        matches!(inner.revoked_jtis.get(jti), Some(&exp) if exp > now)
    }
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn random_hex_and_sha256_and_constant_time_eq_work() {
        let a = generate_random_hex(32);
        let b = generate_random_hex(32);
        assert_eq!(a.len(), 64);
        assert_eq!(b.len(), 64);
        assert_ne!(a.as_str(), b.as_str());

        let ha = sha256_hex("hello");
        assert_eq!(ha.len(), 64);
        assert!(constant_time_eq_hex(&ha, &sha256_hex("hello")));
        assert!(!constant_time_eq_hex(&ha, &sha256_hex("world")));
        assert!(!constant_time_eq_hex(&ha, "short"));
    }

    #[test]
    fn persists_clients_and_tokens_atomically_with_secure_permissions_and_hashes_only() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("state.json");

        let store = StateStore::new(state_path.clone()).unwrap();
        let client = store
            .register_client(
                "Claude Desktop",
                vec!["https://claude.ai/api/mcp/auth_callback".into()],
                "work",
            )
            .unwrap();

        let raw_refresh = "rt_super_secret_raw_refresh_value_12345";
        store
            .store_refresh_token(raw_refresh, &client.client_id, "work", 3600)
            .unwrap();
        let raw_local = store
            .register_local_token(&client.client_id, "work")
            .unwrap();

        let disk_contents = std::fs::read_to_string(&state_path).unwrap();
        assert!(!disk_contents.contains(raw_refresh));
        assert!(!disk_contents.contains(raw_local.as_str()));
        assert!(disk_contents.contains(&sha256_hex(raw_refresh)));
        assert!(disk_contents.contains(&sha256_hex(raw_local.as_str())));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Reload from disk in a new StateStore instance
        let reloaded = StateStore::new(state_path).unwrap();
        let fetched = reloaded.get_client(&client.client_id).unwrap();
        assert_eq!(fetched.client_name, "Claude Desktop");
        assert_eq!(reloaded.list_clients().len(), 1);

        let local_rec = reloaded.verify_local_token(raw_local.as_str()).unwrap();
        assert_eq!(local_rec.client_id, client.client_id);
        assert_eq!(local_rec.profile, "work");
        assert!(reloaded.verify_local_token("wrong-token").is_none());
    }

    #[test]
    fn refresh_rotation_invalidates_old_token_and_checks_expiry() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let store = StateStore::new(state_path.clone()).unwrap();
        let client = store
            .register_client("Mobile", vec!["https://app/cb".into()], "personal")
            .unwrap();

        store
            .store_refresh_token("old_rt", &client.client_id, "personal", 3600)
            .unwrap();

        let (cid, profile) = store
            .rotate_refresh_token("old_rt", "new_rt", 3600)
            .unwrap();
        assert_eq!(cid, client.client_id);
        assert_eq!(profile, "personal");

        // Replay of old_rt must fail
        assert!(store
            .rotate_refresh_token("old_rt", "newer_rt", 3600)
            .is_err());

        // Expired token must fail
        store
            .store_refresh_token("expired_rt", &client.client_id, "personal", 0)
            .unwrap();
        assert!(store
            .rotate_refresh_token("expired_rt", "next_rt", 3600)
            .is_err());

        // New token works across reload
        let reloaded = StateStore::new(state_path).unwrap();
        let (cid2, profile2) = reloaded
            .rotate_refresh_token("new_rt", "final_rt", 3600)
            .unwrap();
        assert_eq!(cid2, client.client_id);
        assert_eq!(profile2, "personal");
    }

    #[test]
    fn revoke_client_deletes_client_refresh_tokens_and_marks_active_jtis_revoked() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let store = StateStore::new(state_path.clone()).unwrap();

        let c1 = store
            .register_client("Client 1", vec!["https://c1/cb".into()], "work")
            .unwrap();
        let c2 = store
            .register_client("Client 2", vec!["https://c2/cb".into()], "home")
            .unwrap();

        store
            .store_refresh_token("c1_rt", &c1.client_id, "work", 3600)
            .unwrap();
        store
            .store_refresh_token("c2_rt", &c2.client_id, "home", 3600)
            .unwrap();

        let future_exp = unix_now() + 900;
        let past_exp = unix_now().saturating_sub(10);
        store.record_issued_jti(&c1.client_id, "c1-active-jti", future_exp);
        store.record_issued_jti(&c1.client_id, "c1-expired-jti", past_exp);
        store.record_issued_jti(&c2.client_id, "c2-active-jti", future_exp);

        assert!(!store.is_jti_revoked("c1-active-jti"));
        assert!(store.revoke_client(&c1.client_id).unwrap());
        assert!(!store.revoke_client(&c1.client_id).unwrap());

        assert!(store.get_client(&c1.client_id).is_none());
        assert!(store.get_client(&c2.client_id).is_some());
        assert!(store
            .rotate_refresh_token("c1_rt", "c1_rt_2", 3600)
            .is_err());
        assert!(store.rotate_refresh_token("c2_rt", "c2_rt_2", 3600).is_ok());

        assert!(store.is_jti_revoked("c1-active-jti"));
        assert!(!store.is_jti_revoked("c1-expired-jti"));
        assert!(!store.is_jti_revoked("c2-active-jti"));
    }

    #[test]
    fn local_token_verify_touch_and_revoke_for_client() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let store = StateStore::new(state_path.clone()).unwrap();

        let client = store
            .register_client("Cursor", vec!["http://localhost/cb".into()], "dev")
            .unwrap();
        assert!(client.last_used_unix.is_none());
        store.touch_client(&client.client_id).unwrap();
        assert!(store
            .get_client(&client.client_id)
            .unwrap()
            .last_used_unix
            .is_some());

        let t1 = store
            .register_local_token(&client.client_id, "dev")
            .unwrap();
        let t2 = store
            .register_local_token(&client.client_id, "dev")
            .unwrap();
        let other = store.register_local_token("other-client", "dev").unwrap();

        assert!(store.verify_local_token(t1.as_str()).is_some());
        assert!(store.verify_local_token(t2.as_str()).is_some());

        let removed = store
            .revoke_local_tokens_for_client(&client.client_id)
            .unwrap();
        assert_eq!(removed, 2);
        assert!(store.verify_local_token(t1.as_str()).is_none());
        assert!(store.verify_local_token(t2.as_str()).is_none());
        assert!(store.verify_local_token(other.as_str()).is_some());

        let reloaded = StateStore::new(state_path).unwrap();
        assert!(reloaded.verify_local_token(t1.as_str()).is_none());
        assert!(reloaded.verify_local_token(other.as_str()).is_some());
    }

    #[test]
    fn rejects_unsupported_state_version_and_corrupt_json() {
        let dir = tempdir().unwrap();
        let bad_ver_path = dir.path().join("bad_ver.json");
        std::fs::write(&bad_ver_path, r#"{"version": 99}"#).unwrap();
        assert!(StateStore::new(bad_ver_path).is_err());

        let corrupt_path = dir.path().join("corrupt.json");
        std::fs::write(&corrupt_path, "not-json").unwrap();
        assert!(StateStore::new(corrupt_path).is_err());
    }
}
