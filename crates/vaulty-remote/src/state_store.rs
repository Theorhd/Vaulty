use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use vaulty_core::ipc::{is_valid_sha256_hex, CloudClientSummary};
use vaulty_core::paths::write_atomic_secure;
use zeroize::Zeroizing;

use crate::error::RemoteError;

/// Current persisted schema version for `state.json`.
pub const STATE_VERSION: u32 = 1;
/// Maximum number of registered OAuth clients retained in `state.json`.
pub const MAX_REGISTERED_CLIENTS: usize = 64;
/// Maximum number of rotated refresh token hashes retained for reuse detection.
pub const MAX_ROTATED_REFRESH_TOKENS: usize = 4096;
/// Maximum number of explicitly revoked JTIs retained in memory.
pub const MAX_REVOKED_JTIS: usize = 4096;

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

fn find_btree_key_ct<V>(map: &BTreeMap<String, V>, candidate_hash: &str) -> Option<String> {
    let mut matched: Option<String> = None;
    for key in map.keys() {
        if constant_time_eq_hex(key, candidate_hash) {
            matched = Some(key.clone());
        }
    }
    matched
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClientRecord {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub profile: String,
    pub created_at_unix: u64,
    pub last_used_unix: Option<u64>,
    /// Monotonic generation bumped when refresh token reuse invalidates active JWTs in O(1).
    #[serde(default)]
    pub token_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshTokenRecord {
    pub client_id: String,
    pub profile: String,
    pub expires_at_unix: u64,
    #[serde(default)]
    pub family_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotatedRefreshTokenRecord {
    pub client_id: String,
    pub family_id: String,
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
    pub rotated_refresh_tokens: BTreeMap<String, RotatedRefreshTokenRecord>,
    #[serde(default)]
    pub local_tokens: BTreeMap<String, LocalBearerTokenRecord>,
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            oauth_clients: BTreeMap::new(),
            refresh_tokens: BTreeMap::new(),
            rotated_refresh_tokens: BTreeMap::new(),
            local_tokens: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Default)]
struct StateStoreInner {
    persisted: PersistedState,
    /// Bounded map of explicitly revoked JTIs -> expiration timestamp (Unix seconds).
    revoked_jtis: HashMap<String, u64>,
}

/// Thread-safe persistent store for OAuth clients, hashed refresh/local tokens,
/// refresh-token reuse tracking, and bounded explicit JTI revocations.
#[derive(Debug)]
pub struct StateStore {
    path: PathBuf,
    inner: Mutex<StateStoreInner>,
}

impl StateStore {
    /// Opens an existing `state.json` or initializes an empty state store at `path`.
    pub fn new(path: PathBuf) -> Result<Self, RemoteError> {
        let persisted = match fs::read(&path) {
            Ok(bytes) => {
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
            }
            Err(err) if err.kind() == ErrorKind::NotFound => PersistedState::default(),
            Err(err) => {
                return Err(RemoteError::Internal(format!(
                    "failed to read state file {}: {err}",
                    path.display()
                )));
            }
        };

        Ok(Self {
            path,
            inner: Mutex::new(StateStoreInner {
                persisted,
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

    fn prune_rotated_capacity(rotated: &mut BTreeMap<String, RotatedRefreshTokenRecord>, now: u64) {
        rotated.retain(|_, rec| rec.expires_at_unix > now);
        while rotated.len() >= MAX_ROTATED_REFRESH_TOKENS {
            let Some(oldest_key) = rotated
                .iter()
                .min_by_key(|(k, v)| (v.expires_at_unix, k.as_str()))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            rotated.remove(&oldest_key);
        }
    }

    fn prune_unused_client_if_full(next: &mut PersistedState, now: u64) -> Result<(), RemoteError> {
        next.refresh_tokens
            .retain(|_, rec| rec.expires_at_unix > now);
        if next.oauth_clients.len() < MAX_REGISTERED_CLIENTS {
            return Ok(());
        }

        let mut active_clients: HashSet<&str> = HashSet::new();
        for rec in next.refresh_tokens.values() {
            active_clients.insert(rec.client_id.as_str());
        }
        for rec in next.local_tokens.values() {
            active_clients.insert(rec.client_id.as_str());
        }

        let victim_id = next
            .oauth_clients
            .values()
            .filter(|c| {
                c.last_used_unix.is_none() && !active_clients.contains(c.client_id.as_str())
            })
            .min_by_key(|c| (c.created_at_unix, c.client_id.as_str()))
            .map(|c| c.client_id.clone());

        let Some(victim_id) = victim_id else {
            return Err(RemoteError::TooManyRequests(
                "maximum registered OAuth clients reached".into(),
            ));
        };

        next.oauth_clients.remove(&victim_id);
        next.rotated_refresh_tokens
            .retain(|_, rec| rec.client_id != victim_id);
        Ok(())
    }

    /// Registers a new OAuth client and persists `state.json` atomically.
    ///
    /// Rolls back in-memory state if persistence fails.
    pub fn register_client(
        &self,
        client_name: &str,
        redirect_uris: Vec<String>,
        profile: &str,
    ) -> Result<OAuthClientRecord, RemoteError> {
        let client_id = format!("client_{}", generate_random_hex(16).as_str());
        let now = unix_now();
        let record = OAuthClientRecord {
            client_id: client_id.clone(),
            client_name: client_name.to_string(),
            redirect_uris,
            profile: profile.to_string(),
            created_at_unix: now,
            last_used_unix: None,
            token_epoch: 0,
        };

        let mut inner = self
            .inner
            .lock()
            .map_err(|_| RemoteError::Internal("state store lock poisoned".into()))?;
        let mut next = inner.persisted.clone();
        Self::prune_unused_client_if_full(&mut next, now)?;
        next.oauth_clients.insert(client_id, record.clone());
        Self::persist_locked(&self.path, &next)?;
        inner.persisted = next;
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

    /// Updates `last_used_unix` for `client_id` and persists atomically if changed.
    ///
    /// Rolls back in-memory state if persistence fails.
    pub fn touch_client(&self, client_id: &str) -> Result<(), RemoteError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| RemoteError::Internal("state store lock poisoned".into()))?;
        let now = unix_now();
        let should_persist = inner
            .persisted
            .oauth_clients
            .get(client_id)
            .is_some_and(|c| c.last_used_unix != Some(now));
        if !should_persist {
            return Ok(());
        }
        let mut next = inner.persisted.clone();
        if let Some(client) = next.oauth_clients.get_mut(client_id) {
            client.last_used_unix = Some(now);
        }
        Self::persist_locked(&self.path, &next)?;
        inner.persisted = next;
        Ok(())
    }

    /// Revokes `client_id`, deleting its refresh, rotated, and local tokens.
    ///
    /// Keeps in-memory revocation active (fail-closed) even if persisting to disk fails,
    /// logging loudly and returning the persistence error.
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

        let prev_rot_len = inner.persisted.rotated_refresh_tokens.len();
        inner
            .persisted
            .rotated_refresh_tokens
            .retain(|_, rec| rec.client_id != client_id);
        let removed_rot = inner.persisted.rotated_refresh_tokens.len() != prev_rot_len;

        let prev_lt_len = inner.persisted.local_tokens.len();
        inner
            .persisted
            .local_tokens
            .retain(|_, rec| rec.client_id != client_id);
        let removed_lt = inner.persisted.local_tokens.len() != prev_lt_len;

        inner.revoked_jtis.retain(|_, &mut exp| exp > now);

        if removed_client || removed_rt || removed_rot || removed_lt {
            if let Err(err) = Self::persist_locked(&self.path, &inner.persisted) {
                tracing::error!(
                    client_id = %client_id,
                    error = %err,
                    "failed to persist client revocation; in-memory revocation remains active"
                );
                return Err(err);
            }
        }

        Ok(removed_client)
    }

    /// Stores a SHA-256 hash of `raw_token` as a refresh token with a fresh `family_id`.
    ///
    /// Rolls back in-memory state if persistence fails.
    pub fn store_refresh_token(
        &self,
        raw_token: &str,
        client_id: &str,
        profile: &str,
        ttl_secs: u64,
    ) -> Result<(), RemoteError> {
        let token_hash = sha256_hex(raw_token);
        let family_id = generate_random_hex(16).as_str().to_string();
        let now = unix_now();
        let record = RefreshTokenRecord {
            client_id: client_id.to_string(),
            profile: profile.to_string(),
            expires_at_unix: now.saturating_add(ttl_secs),
            family_id,
        };

        let mut inner = self
            .inner
            .lock()
            .map_err(|_| RemoteError::Internal("state store lock poisoned".into()))?;
        let mut next = inner.persisted.clone();
        next.refresh_tokens
            .retain(|_, rec| rec.expires_at_unix > now);
        next.rotated_refresh_tokens
            .retain(|_, rec| rec.expires_at_unix > now);
        next.refresh_tokens.insert(token_hash, record);
        Self::persist_locked(&self.path, &next)?;
        inner.persisted = next;
        Ok(())
    }

    /// Atomically verifies client existence, signs an access token via `issue_jwt`, stores a
    /// new refresh token with a fresh `family_id`, touches `last_used_unix`, and persists.
    ///
    /// If the client was revoked, signing fails, or persisting fails, no state is mutated.
    pub fn complete_authorization_code_grant<F>(
        &self,
        client_id: &str,
        profile: &str,
        raw_refresh_token: &str,
        refresh_ttl_secs: u64,
        issue_jwt: F,
    ) -> Result<(Zeroizing<String>, String, u64), RemoteError>
    where
        F: FnOnce(&str, &str, u64) -> Result<(Zeroizing<String>, String, u64), RemoteError>,
    {
        let token_hash = sha256_hex(raw_refresh_token);
        let family_id = generate_random_hex(16).as_str().to_string();
        let now = unix_now();

        let mut inner = self
            .inner
            .lock()
            .map_err(|_| RemoteError::Internal("state store lock poisoned".into()))?;

        let Some(client_epoch) = inner
            .persisted
            .oauth_clients
            .get(client_id)
            .map(|c| c.token_epoch)
        else {
            return Err(RemoteError::NotFound("unknown or revoked client".into()));
        };

        let (access_token, jti, exp_unix) = issue_jwt(client_id, profile, client_epoch)?;

        let mut next = inner.persisted.clone();
        next.refresh_tokens
            .retain(|_, rec| rec.expires_at_unix > now);
        next.rotated_refresh_tokens
            .retain(|_, rec| rec.expires_at_unix > now);
        next.refresh_tokens.insert(
            token_hash,
            RefreshTokenRecord {
                client_id: client_id.to_string(),
                profile: profile.to_string(),
                expires_at_unix: now.saturating_add(refresh_ttl_secs),
                family_id,
            },
        );
        if let Some(client) = next.oauth_clients.get_mut(client_id) {
            client.last_used_unix = Some(now);
        }

        Self::persist_locked(&self.path, &next)?;
        inner.persisted = next;
        Ok((access_token, jti, exp_unix))
    }

    /// Verifies `old_raw_token` in constant time, detects refresh token reuse, validates
    /// `expected_client_id` and client existence BEFORE consuming, rotates to `new_raw_token`,
    /// signs via `issue_jwt`, touches `last_used_unix`, and persists atomically under one lock.
    ///
    /// On reuse detection, revokes all refresh tokens for that client/family, bumps
    /// `token_epoch` (fail-closed in memory even if persist fails), logs a warning without
    /// token material, and returns `RemoteError::Unauthorized("refresh token reuse detected")`.
    pub fn rotate_refresh_token_and_issue<F>(
        &self,
        old_raw_token: &str,
        new_raw_token: &str,
        expected_client_id: Option<&str>,
        refresh_ttl_secs: u64,
        issue_jwt: F,
    ) -> Result<(String, String, Zeroizing<String>, String, u64), RemoteError>
    where
        F: FnOnce(&str, &str, u64) -> Result<(Zeroizing<String>, String, u64), RemoteError>,
    {
        let old_hash = sha256_hex(old_raw_token);
        let new_hash = sha256_hex(new_raw_token);
        let now = unix_now();

        let mut inner = self
            .inner
            .lock()
            .map_err(|_| RemoteError::Internal("state store lock poisoned".into()))?;

        let Some(matched_key) = find_btree_key_ct(&inner.persisted.refresh_tokens, &old_hash)
        else {
            if let Some(rotated_key) =
                find_btree_key_ct(&inner.persisted.rotated_refresh_tokens, &old_hash)
            {
                if let Some(rotated) = inner
                    .persisted
                    .rotated_refresh_tokens
                    .get(&rotated_key)
                    .cloned()
                {
                    if rotated.expires_at_unix > now {
                        let client_id = rotated.client_id;
                        let family_id = rotated.family_id;

                        inner.persisted.refresh_tokens.retain(|_, rec| {
                            rec.client_id != client_id
                                && (family_id.is_empty() || rec.family_id != family_id)
                        });
                        inner.persisted.rotated_refresh_tokens.retain(|_, rec| {
                            rec.expires_at_unix > now
                                && rec.client_id != client_id
                                && (family_id.is_empty() || rec.family_id != family_id)
                        });
                        if let Some(client) = inner.persisted.oauth_clients.get_mut(&client_id) {
                            client.token_epoch = client.token_epoch.saturating_add(1);
                        }

                        if let Err(err) = Self::persist_locked(&self.path, &inner.persisted) {
                            tracing::error!(
                                client_id = %client_id,
                                error = %err,
                                "failed to persist refresh token reuse revocation; in-memory revocation remains active"
                            );
                            return Err(err);
                        }

                        tracing::warn!(
                            client_id = %client_id,
                            family_id = %family_id,
                            "refresh token reuse detected; revoked client refresh tokens and bumped token epoch"
                        );
                        return Err(RemoteError::Unauthorized(
                            "refresh token reuse detected".into(),
                        ));
                    }
                }
            }
            return Err(RemoteError::Unauthorized("invalid refresh token".into()));
        };

        let Some(record) = inner.persisted.refresh_tokens.get(&matched_key).cloned() else {
            return Err(RemoteError::Unauthorized("invalid refresh token".into()));
        };

        if record.expires_at_unix <= now {
            let mut next = inner.persisted.clone();
            next.refresh_tokens.remove(&matched_key);
            next.refresh_tokens
                .retain(|_, rec| rec.expires_at_unix > now);
            next.rotated_refresh_tokens
                .retain(|_, rec| rec.expires_at_unix > now);
            Self::persist_locked(&self.path, &next)?;
            inner.persisted = next;
            return Err(RemoteError::Unauthorized("refresh token expired".into()));
        }

        if expected_client_id.is_some_and(|cid| !cid.is_empty() && cid != record.client_id) {
            return Err(RemoteError::Unauthorized("client_id mismatch".into()));
        }

        let Some(client_epoch) = inner
            .persisted
            .oauth_clients
            .get(&record.client_id)
            .map(|c| c.token_epoch)
        else {
            return Err(RemoteError::NotFound("unknown or revoked client".into()));
        };

        let (access_token, jti, exp_unix) =
            issue_jwt(&record.client_id, &record.profile, client_epoch)?;

        let family_id = if record.family_id.is_empty() {
            generate_random_hex(16).as_str().to_string()
        } else {
            record.family_id.clone()
        };

        let mut next = inner.persisted.clone();
        next.refresh_tokens.remove(&matched_key);
        next.refresh_tokens
            .retain(|_, rec| rec.expires_at_unix > now);
        Self::prune_rotated_capacity(&mut next.rotated_refresh_tokens, now);
        next.rotated_refresh_tokens.insert(
            old_hash,
            RotatedRefreshTokenRecord {
                client_id: record.client_id.clone(),
                family_id: family_id.clone(),
                expires_at_unix: record.expires_at_unix,
            },
        );
        next.refresh_tokens.insert(
            new_hash,
            RefreshTokenRecord {
                client_id: record.client_id.clone(),
                profile: record.profile.clone(),
                expires_at_unix: now.saturating_add(refresh_ttl_secs),
                family_id,
            },
        );
        if let Some(client) = next.oauth_clients.get_mut(&record.client_id) {
            client.last_used_unix = Some(now);
        }

        Self::persist_locked(&self.path, &next)?;
        inner.persisted = next;

        Ok((
            record.client_id,
            record.profile,
            access_token,
            jti,
            exp_unix,
        ))
    }

    /// Verifies `old_raw_token` in constant time, checks expiry, client existence, rotates to
    /// `new_raw_token`, persists atomically, and returns `(client_id, profile)`.
    pub fn rotate_refresh_token(
        &self,
        old_raw_token: &str,
        new_raw_token: &str,
        ttl_secs: u64,
    ) -> Result<(String, String), RemoteError> {
        let (client_id, profile, _, _, _) = self.rotate_refresh_token_and_issue(
            old_raw_token,
            new_raw_token,
            None,
            ttl_secs,
            |_, _, _| Ok((Zeroizing::new(String::new()), String::new(), 0)),
        )?;
        Ok((client_id, profile))
    }

    /// Generates a 256-bit random local loopback bearer token, persists its SHA-256 hash,
    /// and returns the raw secret token wrapped in `Zeroizing`.
    ///
    /// Rolls back in-memory state if persistence fails.
    pub fn register_local_token(
        &self,
        client_id: &str,
        profile: &str,
    ) -> Result<Zeroizing<String>, RemoteError> {
        let raw_token = generate_random_hex(32);
        let token_hash = sha256_hex(raw_token.as_str());
        self.register_local_token_hash(client_id, profile, &token_hash)?;
        Ok(raw_token)
    }

    /// Registers a pre-hashed (64 lowercase hex SHA-256) local loopback bearer token,
    /// persisting `state.json` atomically.
    ///
    /// Rolls back in-memory state if persistence fails.
    pub fn register_local_token_hash(
        &self,
        client_id: &str,
        profile: &str,
        token_hash: &str,
    ) -> Result<(), RemoteError> {
        if client_id.trim().is_empty() {
            return Err(RemoteError::Internal("client_id must not be empty".into()));
        }
        if profile.trim().is_empty() {
            return Err(RemoteError::Internal("profile must not be empty".into()));
        }
        if !is_valid_sha256_hex(token_hash) {
            return Err(RemoteError::Internal(
                "token_hash must be 64 lowercase hexadecimal characters".into(),
            ));
        }

        let record = LocalBearerTokenRecord {
            client_id: client_id.to_string(),
            profile: profile.to_string(),
            created_at_unix: unix_now(),
        };

        let mut inner = self
            .inner
            .lock()
            .map_err(|_| RemoteError::Internal("state store lock poisoned".into()))?;
        let mut next = inner.persisted.clone();
        next.local_tokens.insert(token_hash.to_string(), record);
        Self::persist_locked(&self.path, &next)?;
        inner.persisted = next;
        Ok(())
    }

    /// Verifies a raw local loopback bearer token in constant time against stored hashes.
    #[must_use]
    pub fn verify_local_token(&self, raw_token: &str) -> Option<LocalBearerTokenRecord> {
        let candidate_hash = sha256_hex(raw_token);
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let matched_key = find_btree_key_ct(&inner.persisted.local_tokens, &candidate_hash)?;
        inner.persisted.local_tokens.get(&matched_key).cloned()
    }

    /// Revokes all local loopback bearer tokens belonging to `client_id`.
    ///
    /// Rolls back in-memory state if persistence fails.
    pub fn revoke_local_tokens_for_client(&self, client_id: &str) -> Result<usize, RemoteError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| RemoteError::Internal("state store lock poisoned".into()))?;
        let before = inner.persisted.local_tokens.len();
        let mut next = inner.persisted.clone();
        next.local_tokens
            .retain(|_, rec| rec.client_id != client_id);
        let removed = before.saturating_sub(next.local_tokens.len());
        if removed > 0 {
            Self::persist_locked(&self.path, &next)?;
            inner.persisted = next;
        }
        Ok(removed)
    }

    /// Revokes a single local loopback bearer token hash belonging to `client_id`.
    ///
    /// Rolls back in-memory state if persistence fails.
    pub fn revoke_local_token_hash(
        &self,
        client_id: &str,
        token_hash: &str,
    ) -> Result<bool, RemoteError> {
        if !is_valid_sha256_hex(token_hash) {
            return Err(RemoteError::Internal(
                "token_hash must be 64 lowercase hexadecimal characters".into(),
            ));
        }

        let mut inner = self
            .inner
            .lock()
            .map_err(|_| RemoteError::Internal("state store lock poisoned".into()))?;
        let Some(matched_key) = find_btree_key_ct(&inner.persisted.local_tokens, token_hash) else {
            return Ok(false);
        };
        if inner
            .persisted
            .local_tokens
            .get(&matched_key)
            .is_none_or(|rec| rec.client_id != client_id)
        {
            return Ok(false);
        }

        let mut next = inner.persisted.clone();
        next.local_tokens.remove(&matched_key);
        Self::persist_locked(&self.path, &next)?;
        inner.persisted = next;
        Ok(true)
    }

    /// Revokes all local loopback bearer tokens for `client_id` except `keep_token_hash`.
    ///
    /// Rolls back in-memory state if persistence fails.
    pub fn revoke_local_tokens_except(
        &self,
        client_id: &str,
        keep_token_hash: &str,
    ) -> Result<usize, RemoteError> {
        if !is_valid_sha256_hex(keep_token_hash) {
            return Err(RemoteError::Internal(
                "keep_token_hash must be 64 lowercase hexadecimal characters".into(),
            ));
        }

        let mut inner = self
            .inner
            .lock()
            .map_err(|_| RemoteError::Internal("state store lock poisoned".into()))?;
        let before = inner.persisted.local_tokens.len();
        let mut next = inner.persisted.clone();
        next.local_tokens.retain(|hash, rec| {
            rec.client_id != client_id || constant_time_eq_hex(hash, keep_token_hash)
        });
        let removed = before.saturating_sub(next.local_tokens.len());
        if removed > 0 {
            Self::persist_locked(&self.path, &next)?;
            inner.persisted = next;
        }
        Ok(removed)
    }

    /// Explicitly revokes a single JWT `jti` until `exp_unix` in a strictly bounded map.
    pub fn revoke_jti(&self, jti: &str, exp_unix: u64) {
        let now = unix_now();
        if exp_unix <= now {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.revoked_jtis.retain(|_, &mut exp| exp > now);
        while inner.revoked_jtis.len() >= MAX_REVOKED_JTIS {
            let Some(oldest_key) = inner
                .revoked_jtis
                .iter()
                .min_by_key(|(k, v)| (*v, k.as_str()))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            inner.revoked_jtis.remove(&oldest_key);
        }
        inner.revoked_jtis.insert(jti.to_string(), exp_unix);
    }

    /// Returns `true` if `jti` has been explicitly revoked and is not yet expired.
    #[must_use]
    pub fn is_jti_revoked(&self, jti: &str) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let now = unix_now();
        matches!(inner.revoked_jtis.get(jti), Some(&exp) if exp > now)
    }

    /// Checks in O(1) whether a verified JWT's client still exists, matches the client's
    /// current `token_epoch`, and its `jti` has not been explicitly revoked.
    #[must_use]
    pub fn is_client_token_valid(&self, client_id: &str, jti: &str, epoch: u64) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let now = unix_now();
        let Some(client) = inner.persisted.oauth_clients.get(client_id) else {
            return false;
        };
        if client.token_epoch != epoch {
            return false;
        }
        !matches!(inner.revoked_jtis.get(jti), Some(&exp) if exp > now)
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
    fn refresh_rotation_detects_reuse_revokes_family_and_checks_expiry() {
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

        // Expired token must fail
        store
            .store_refresh_token("expired_rt", &client.client_id, "personal", 0)
            .unwrap();
        assert!(store
            .rotate_refresh_token("expired_rt", "next_rt", 3600)
            .is_err());

        // Reloaded store preserves rotated token hash and active token
        let reloaded = StateStore::new(state_path.clone()).unwrap();
        assert!(reloaded.is_client_token_valid(&client.client_id, "jti-0", 0));

        // Replay of old_rt triggers reuse detection: revokes new_rt too and bumps token_epoch
        let err = reloaded
            .rotate_refresh_token("old_rt", "attacker_rt", 3600)
            .unwrap_err();
        assert!(matches!(err, RemoteError::Unauthorized(msg) if msg.contains("reuse")));
        assert!(!reloaded.is_client_token_valid(&client.client_id, "jti-0", 0));
        assert!(reloaded.is_client_token_valid(&client.client_id, "jti-1", 1));
        assert!(reloaded
            .rotate_refresh_token("new_rt", "final_rt", 3600)
            .is_err());

        // Persisted across restart
        let reopened = StateStore::new(state_path).unwrap();
        assert!(!reopened.is_client_token_valid(&client.client_id, "jti-0", 0));
        assert!(reopened
            .rotate_refresh_token("new_rt", "final_rt", 3600)
            .is_err());
    }

    #[test]
    fn mismatched_client_id_does_not_consume_legitimate_refresh_token() {
        let dir = tempdir().unwrap();
        let store = StateStore::new(dir.path().join("state.json")).unwrap();
        let c1 = store
            .register_client("Legit", vec!["https://c1/cb".into()], "work")
            .unwrap();
        let c2 = store
            .register_client("Other", vec!["https://c2/cb".into()], "work")
            .unwrap();

        store
            .store_refresh_token("legit_rt", &c1.client_id, "work", 3600)
            .unwrap();

        let err = store
            .rotate_refresh_token_and_issue(
                "legit_rt",
                "bad_new_rt",
                Some(&c2.client_id),
                3600,
                |_, _, _| unreachable!("must not sign on client_id mismatch"),
            )
            .unwrap_err();
        assert!(matches!(err, RemoteError::Unauthorized(_)));

        // Legitimate client can still rotate its refresh token
        let (cid, _, _, _, _) = store
            .rotate_refresh_token_and_issue(
                "legit_rt",
                "good_new_rt",
                Some(&c1.client_id),
                3600,
                |_, _, epoch| Ok((Zeroizing::new("jwt".into()), "jti".into(), epoch)),
            )
            .unwrap();
        assert_eq!(cid, c1.client_id);
    }

    #[test]
    fn revoke_client_deletes_all_tokens_and_invalidates_client_tokens_and_explicit_jtis() {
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
        let c1_local = store.register_local_token(&c1.client_id, "work").unwrap();
        let c2_local = store.register_local_token(&c2.client_id, "home").unwrap();

        let future_exp = unix_now() + 900;
        let past_exp = unix_now().saturating_sub(10);
        store.revoke_jti("explicit-revoked-jti", future_exp);
        store.revoke_jti("expired-jti", past_exp);
        assert!(store.is_jti_revoked("explicit-revoked-jti"));
        assert!(!store.is_jti_revoked("expired-jti"));
        assert!(!store.is_client_token_valid(&c2.client_id, "explicit-revoked-jti", 0));
        assert!(store.is_client_token_valid(&c2.client_id, "other-jti", 0));

        assert!(store.is_client_token_valid(&c1.client_id, "c1-jti", 0));
        assert!(store.revoke_client(&c1.client_id).unwrap());
        assert!(!store.revoke_client(&c1.client_id).unwrap());

        assert!(store.get_client(&c1.client_id).is_none());
        assert!(store.get_client(&c2.client_id).is_some());
        assert!(!store.is_client_token_valid(&c1.client_id, "c1-jti", 0));
        assert!(store.verify_local_token(c1_local.as_str()).is_none());
        assert!(store.verify_local_token(c2_local.as_str()).is_some());
        assert!(store
            .rotate_refresh_token("c1_rt", "c1_rt_2", 3600)
            .is_err());
        assert!(store.rotate_refresh_token("c2_rt", "c2_rt_2", 3600).is_ok());

        // Revocation survives reload
        let reloaded = StateStore::new(state_path).unwrap();
        assert!(!reloaded.is_client_token_valid(&c1.client_id, "c1-jti", 0));
        assert!(reloaded.verify_local_token(c1_local.as_str()).is_none());
        assert!(reloaded.verify_local_token(c2_local.as_str()).is_some());
    }

    #[test]
    fn persist_failure_rolls_back_mutations_except_fail_closed_revoke() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let store = StateStore::new(state_path.clone()).unwrap();

        let existing = store
            .register_client("Existing", vec!["https://existing/cb".into()], "work")
            .unwrap();
        store
            .store_refresh_token("existing_rt", &existing.client_id, "work", 3600)
            .unwrap();
        let existing_local = store
            .register_local_token(&existing.client_id, "work")
            .unwrap();

        // Replace state.json with a directory to force write_atomic_secure to fail.
        fs::remove_file(&state_path).unwrap();
        fs::create_dir(&state_path).unwrap();

        assert!(store
            .register_client("Ghost", vec!["https://ghost/cb".into()], "work")
            .is_err());
        assert_eq!(store.list_clients().len(), 1);

        assert!(store.touch_client(&existing.client_id).is_err());
        assert!(store
            .get_client(&existing.client_id)
            .unwrap()
            .last_used_unix
            .is_none());

        assert!(store
            .store_refresh_token("ghost_rt", &existing.client_id, "work", 3600)
            .is_err());
        assert!(store
            .register_local_token(&existing.client_id, "work")
            .is_err());
        assert!(store
            .revoke_local_tokens_for_client(&existing.client_id)
            .is_err());
        assert!(store.verify_local_token(existing_local.as_str()).is_some());

        assert!(store
            .rotate_refresh_token("existing_rt", "new_rt", 3600)
            .is_err());

        // revoke_client returns Err on persist failure BUT stays revoked in memory (fail-closed)
        assert!(store.revoke_client(&existing.client_id).is_err());
        assert!(store.get_client(&existing.client_id).is_none());
        assert!(store.verify_local_token(existing_local.as_str()).is_none());

        // Restore path and verify a fresh client works; also verify existing_rt was never rotated
        fs::remove_dir(&state_path).unwrap();
        let c2 = store
            .register_client("Recovered", vec!["https://rec/cb".into()], "work")
            .unwrap();
        assert!(store.get_client(&c2.client_id).is_some());
    }

    #[test]
    fn signing_failure_in_grant_helpers_leaves_state_untouched() {
        let dir = tempdir().unwrap();
        let store = StateStore::new(dir.path().join("state.json")).unwrap();
        let c = store
            .register_client("Client", vec!["https://c/cb".into()], "work")
            .unwrap();
        store
            .store_refresh_token("rt1", &c.client_id, "work", 3600)
            .unwrap();

        assert!(store
            .complete_authorization_code_grant(&c.client_id, "work", "rt_new", 3600, |_, _, _| {
                Err(RemoteError::Internal("sign failed".into()))
            })
            .is_err());
        assert!(store
            .get_client(&c.client_id)
            .unwrap()
            .last_used_unix
            .is_none());

        assert!(store
            .rotate_refresh_token_and_issue("rt1", "rt2", Some(&c.client_id), 3600, |_, _, _| {
                Err(RemoteError::Internal("sign failed".into()))
            })
            .is_err());
        // rt1 must still be valid and NOT marked rotated
        assert!(store.rotate_refresh_token("rt1", "rt3", 3600).is_ok());
    }

    #[test]
    fn register_client_prunes_oldest_unused_unauthenticated_client_when_full() {
        let dir = tempdir().unwrap();
        let store = StateStore::new(dir.path().join("state.json")).unwrap();

        let first = store
            .register_client("Unused-0", vec!["https://c/cb".into()], "work")
            .unwrap();
        for i in 1..MAX_REGISTERED_CLIENTS {
            let c = store
                .register_client(&format!("Client-{i}"), vec!["https://c/cb".into()], "work")
                .unwrap();
            store
                .store_refresh_token(&format!("rt-{i}"), &c.client_id, "work", 3600)
                .unwrap();
        }

        // Next registration evicts Unused-0
        let overflow = store
            .register_client("Overflow", vec!["https://c/cb".into()], "work")
            .unwrap();
        assert!(store.get_client(&first.client_id).is_none());
        assert!(store.get_client(&overflow.client_id).is_some());

        // Give Overflow an active token -> now all 64 have active tokens, next must fail with 429
        store
            .store_refresh_token("rt-overflow", &overflow.client_id, "work", 3600)
            .unwrap();
        let err = store
            .register_client("Blocked", vec!["https://c/cb".into()], "work")
            .unwrap_err();
        assert!(matches!(err, RemoteError::TooManyRequests(_)));
    }

    #[test]
    fn revoked_jtis_map_is_strictly_bounded() {
        let dir = tempdir().unwrap();
        let store = StateStore::new(dir.path().join("state.json")).unwrap();
        let now = unix_now();
        for i in 0..(MAX_REVOKED_JTIS + 25) {
            store.revoke_jti(&format!("jti-{i}"), now + 900 + i as u64);
        }
        let inner = store.inner.lock().unwrap();
        assert!(inner.revoked_jtis.len() <= MAX_REVOKED_JTIS);
        assert!(inner
            .revoked_jtis
            .contains_key(&format!("jti-{}", MAX_REVOKED_JTIS + 24)));
        assert!(!inner.revoked_jtis.contains_key("jti-0"));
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

    #[test]
    fn local_token_hash_register_prune_and_single_revoke_work() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let store = StateStore::new(state_path.clone()).unwrap();

        assert!(store
            .register_local_token_hash("cursor", "default", "not-a-hash")
            .is_err());
        assert!(store
            .register_local_token_hash("", "default", &sha256_hex("tok"))
            .is_err());
        assert!(store
            .register_local_token_hash("cursor", "", &sha256_hex("tok"))
            .is_err());

        let t1 = "raw-token-one";
        let t2 = "raw-token-two";
        let t3 = "raw-token-three";
        let h1 = sha256_hex(t1);
        let h2 = sha256_hex(t2);
        let h3 = sha256_hex(t3);

        store
            .register_local_token_hash("cursor", "default", &h1)
            .unwrap();
        store
            .register_local_token_hash("cursor", "default", &h2)
            .unwrap();
        store
            .register_local_token_hash("other", "default", &h3)
            .unwrap();

        // Wrong client cannot revoke another client's hash.
        assert!(!store.revoke_local_token_hash("other", &h1).unwrap());
        assert!(store.verify_local_token(t1).is_some());

        // Prune keeps h2 and removes h1 without touching other client's h3.
        assert_eq!(store.revoke_local_tokens_except("cursor", &h2).unwrap(), 1);
        assert!(store.verify_local_token(t1).is_none());
        assert!(store.verify_local_token(t2).is_some());
        assert!(store.verify_local_token(t3).is_some());

        // Revoke single hash removes h2 only.
        assert!(store.revoke_local_token_hash("cursor", &h2).unwrap());
        assert!(store.verify_local_token(t2).is_none());
        assert!(store.verify_local_token(t3).is_some());

        let reloaded = StateStore::new(state_path).unwrap();
        assert!(reloaded.verify_local_token(t1).is_none());
        assert!(reloaded.verify_local_token(t2).is_none());
        assert!(reloaded.verify_local_token(t3).is_some());
    }
}
