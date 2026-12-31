use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use vaulty_core::paths::write_atomic_secure;
use vaulty_core::CoreError;
use zeroize::{Zeroize, Zeroizing};

use crate::envelope::{
    open_with_dek, open_with_passphrase_and_key, peek_kdf_mode, seal_with_dek,
    seal_with_passphrase_and_key, seal_with_passphrase_key, KdfMode, VaultPayload,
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
    fn get_oauth_signing_seed(&self) -> Result<Option<Zeroizing<[u8; 32]>>, VaultError>;
    fn get_or_create_oauth_signing_seed(&self) -> Result<Zeroizing<[u8; 32]>, VaultError>;
    fn get_asset_master_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, VaultError>;
    fn get_or_create_asset_master_key(&self) -> Result<Zeroizing<[u8; 32]>, VaultError>;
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
        namespace_map(payload, ns)
            .get(key)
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
        if let Some(mut old) =
            namespace_map_mut(payload, ns).insert(key.to_string(), (*value).clone())
        {
            old.zeroize();
        }
        Ok(())
    }

    fn delete(&self, ns: SecretNamespace, key: &str) -> Result<bool, VaultError> {
        let mut guard = self.inner.write().map_err(|_| VaultError::Locked)?;
        let payload = guard.as_mut().ok_or(VaultError::Locked)?;
        if let Some(mut old) = namespace_map_mut(payload, ns).remove(key) {
            old.zeroize();
            return Ok(true);
        }
        Ok(false)
    }

    fn list_keys(&self, ns: SecretNamespace) -> Result<Vec<String>, VaultError> {
        let guard = self.inner.read().map_err(|_| VaultError::Locked)?;
        let payload = guard.as_ref().ok_or(VaultError::Locked)?;
        Ok(namespace_map(payload, ns).keys().cloned().collect())
    }

    fn get_oauth_signing_seed(&self) -> Result<Option<Zeroizing<[u8; 32]>>, VaultError> {
        let guard = self.inner.read().map_err(|_| VaultError::Locked)?;
        let payload = guard.as_ref().ok_or(VaultError::Locked)?;
        extract_seed(payload)
    }

    fn get_or_create_oauth_signing_seed(&self) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let mut guard = self.inner.write().map_err(|_| VaultError::Locked)?;
        let payload = guard.as_mut().ok_or(VaultError::Locked)?;
        extract_or_init_seed(payload)
    }

    fn get_asset_master_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, VaultError> {
        let guard = self.inner.read().map_err(|_| VaultError::Locked)?;
        let payload = guard.as_ref().ok_or(VaultError::Locked)?;
        extract_key_32(&payload.asset_master_key_b64, "asset master key")
    }

    fn get_or_create_asset_master_key(&self) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let mut guard = self.inner.write().map_err(|_| VaultError::Locked)?;
        let payload = guard.as_mut().ok_or(VaultError::Locked)?;
        extract_or_init_key_32(&mut payload.asset_master_key_b64, "asset master key")
    }
}

fn namespace_map(payload: &VaultPayload, ns: SecretNamespace) -> &BTreeMap<String, String> {
    match ns {
        SecretNamespace::Infra => &payload.infra,
        SecretNamespace::User => &payload.user,
    }
}

fn namespace_map_mut(
    payload: &mut VaultPayload,
    ns: SecretNamespace,
) -> &mut BTreeMap<String, String> {
    match ns {
        SecretNamespace::Infra => &mut payload.infra,
        SecretNamespace::User => &mut payload.user,
    }
}

fn extract_key_32(
    slot: &Option<String>,
    label: &str,
) -> Result<Option<Zeroizing<[u8; 32]>>, VaultError> {
    let Some(b64) = slot else {
        return Ok(None);
    };
    let bytes = Zeroizing::new(
        STANDARD
            .decode(b64.as_bytes())
            .map_err(|e| VaultError::InvalidEnvelope(format!("bad {label}: {e}")))?,
    );
    if bytes.len() != 32 {
        return Err(VaultError::InvalidEnvelope(format!(
            "invalid {label} length"
        )));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&bytes);
    Ok(Some(out))
}

fn extract_or_init_key_32(
    slot: &mut Option<String>,
    label: &str,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    if let Some(key) = extract_key_32(slot, label)? {
        return Ok(key);
    }
    let key = generate_random_32();
    *slot = Some(STANDARD.encode(key.as_slice()));
    Ok(key)
}

fn extract_seed(payload: &VaultPayload) -> Result<Option<Zeroizing<[u8; 32]>>, VaultError> {
    extract_key_32(&payload.oauth_signing_seed_b64, "oauth seed")
}

fn extract_or_init_seed(payload: &mut VaultPayload) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    extract_or_init_key_32(&mut payload.oauth_signing_seed_b64, "oauth seed")
}

enum UnlockSecret {
    Dek(Zeroizing<[u8; 32]>),
    DerivedPassphrase {
        salt: [u8; 16],
        key: Zeroizing<[u8; 32]>,
    },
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
        let state = match self.state.try_read() {
            Ok(guard) => {
                if guard.is_some() {
                    "unlocked"
                } else {
                    "locked"
                }
            }
            Err(_) => "<contended>",
        };
        let mut ds = f.debug_struct("FileVaultStore");
        ds.field("path", &self.path).field("state", &state);
        match self.auto_lock.try_read() {
            Ok(guard) => {
                ds.field("auto_lock", &*guard);
            }
            Err(_) => {
                ds.field("auto_lock", &"<contended>");
            }
        }
        ds.finish()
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
        let (sealed, salt, key) = seal_with_passphrase_and_key(&payload, passphrase)?;
        write_atomic_secure(&self.path, &sealed)?;
        let mut guard = self.state.write().map_err(|_| VaultError::Locked)?;
        *guard = Some(UnlockedState {
            payload,
            secret: UnlockSecret::DerivedPassphrase { salt, key },
            last_activity: Instant::now(),
        });
        Ok(())
    }

    fn read_vault_file(&self) -> Result<Vec<u8>, VaultError> {
        fs::read(&self.path).map_err(|source| {
            if source.kind() == std::io::ErrorKind::NotFound {
                VaultError::NotInitialized(self.path.display().to_string())
            } else {
                VaultError::Core(CoreError::Io {
                    path: self.path.clone(),
                    source,
                })
            }
        })
    }

    pub fn kdf_mode(&self) -> Result<KdfMode, VaultError> {
        let raw = self.read_vault_file()?;
        peek_kdf_mode(&raw)
    }

    pub fn unlock_keyring(&self) -> Result<(), VaultError> {
        let raw = self.read_vault_file()?;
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
        let raw = self.read_vault_file()?;
        let (payload, salt, key) = open_with_passphrase_and_key(&raw, passphrase)?;
        let mut guard = self.state.write().map_err(|_| VaultError::Locked)?;
        *guard = Some(UnlockedState {
            payload,
            secret: UnlockSecret::DerivedPassphrase { salt, key },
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
            UnlockSecret::DerivedPassphrase { salt, key } => {
                seal_with_passphrase_key(&unlocked.payload, *salt, key)?
            }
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
        namespace_map(&unlocked.payload, ns)
            .get(key)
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
        let prev =
            namespace_map_mut(&mut unlocked.payload, ns).insert(key.to_string(), (*value).clone());
        if let Err(e) = Self::persist(&self.path, unlocked) {
            let map = namespace_map_mut(&mut unlocked.payload, ns);
            let rejected = match prev {
                Some(old) => map.insert(key.to_string(), old),
                None => map.remove(key),
            };
            if let Some(mut r) = rejected {
                r.zeroize();
            }
            return Err(e);
        }
        if let Some(mut old) = prev {
            old.zeroize();
        }
        Ok(())
    }

    fn delete(&self, ns: SecretNamespace, key: &str) -> Result<bool, VaultError> {
        let mut guard = self.state.write().map_err(|_| VaultError::Locked)?;
        self.check_auto_lock(&mut guard);
        let unlocked = guard.as_mut().ok_or(VaultError::Locked)?;
        unlocked.last_activity = Instant::now();
        let Some(mut removed) = namespace_map_mut(&mut unlocked.payload, ns).remove(key) else {
            return Ok(false);
        };
        if let Err(e) = Self::persist(&self.path, unlocked) {
            namespace_map_mut(&mut unlocked.payload, ns).insert(key.to_string(), removed);
            return Err(e);
        }
        removed.zeroize();
        Ok(true)
    }

    fn list_keys(&self, ns: SecretNamespace) -> Result<Vec<String>, VaultError> {
        let mut guard = self.state.write().map_err(|_| VaultError::Locked)?;
        self.check_auto_lock(&mut guard);
        let unlocked = guard.as_mut().ok_or(VaultError::Locked)?;
        unlocked.last_activity = Instant::now();
        Ok(namespace_map(&unlocked.payload, ns)
            .keys()
            .cloned()
            .collect())
    }

    fn get_oauth_signing_seed(&self) -> Result<Option<Zeroizing<[u8; 32]>>, VaultError> {
        let (expired, res) = {
            let guard = self.state.read().map_err(|_| VaultError::Locked)?;
            let unlocked = guard.as_ref().ok_or(VaultError::Locked)?;
            let timeout = self.auto_lock.read().ok().and_then(|g| *g);
            if let Some(limit) = timeout {
                if unlocked.last_activity.elapsed() >= limit {
                    (true, Err(VaultError::Locked))
                } else {
                    (false, extract_seed(&unlocked.payload))
                }
            } else {
                (false, extract_seed(&unlocked.payload))
            }
        };
        if expired {
            if let Ok(mut guard) = self.state.write() {
                self.check_auto_lock(&mut guard);
            }
        }
        res
    }

    fn get_or_create_oauth_signing_seed(&self) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let mut guard = self.state.write().map_err(|_| VaultError::Locked)?;
        self.check_auto_lock(&mut guard);
        let unlocked = guard.as_mut().ok_or(VaultError::Locked)?;
        unlocked.last_activity = Instant::now();
        let had_seed = unlocked.payload.oauth_signing_seed_b64.is_some();
        let seed = extract_or_init_seed(&mut unlocked.payload)?;
        if !had_seed {
            if let Err(e) = Self::persist(&self.path, unlocked) {
                if let Some(mut s) = unlocked.payload.oauth_signing_seed_b64.take() {
                    s.zeroize();
                }
                return Err(e);
            }
        }
        Ok(seed)
    }

    fn get_asset_master_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, VaultError> {
        let (expired, res) = {
            let guard = self.state.read().map_err(|_| VaultError::Locked)?;
            let unlocked = guard.as_ref().ok_or(VaultError::Locked)?;
            let timeout = self.auto_lock.read().ok().and_then(|g| *g);
            if let Some(limit) = timeout {
                if unlocked.last_activity.elapsed() >= limit {
                    (true, Err(VaultError::Locked))
                } else {
                    (
                        false,
                        extract_key_32(&unlocked.payload.asset_master_key_b64, "asset master key"),
                    )
                }
            } else {
                (
                    false,
                    extract_key_32(&unlocked.payload.asset_master_key_b64, "asset master key"),
                )
            }
        };
        if expired {
            if let Ok(mut guard) = self.state.write() {
                self.check_auto_lock(&mut guard);
            }
        }
        res
    }

    fn get_or_create_asset_master_key(&self) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let mut guard = self.state.write().map_err(|_| VaultError::Locked)?;
        self.check_auto_lock(&mut guard);
        let unlocked = guard.as_mut().ok_or(VaultError::Locked)?;
        unlocked.last_activity = Instant::now();
        let had_key = unlocked.payload.asset_master_key_b64.is_some();
        let key = extract_or_init_key_32(
            &mut unlocked.payload.asset_master_key_b64,
            "asset master key",
        )?;
        if !had_key {
            if let Err(e) = Self::persist(&self.path, unlocked) {
                if let Some(mut k) = unlocked.payload.asset_master_key_b64.take() {
                    k.zeroize();
                }
                return Err(e);
            }
        }
        Ok(key)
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
            Err(VaultError::NotFound {
                namespace: "infra",
                ..
            })
        ));
        assert!(matches!(
            store.get(SecretNamespace::User, "github_token"),
            Err(VaultError::NotFound {
                namespace: "user",
                ..
            })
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
            store
                .get(SecretNamespace::User, "CCV_CB_1")
                .unwrap()
                .as_str(),
            "3123"
        );
    }

    #[test]
    fn persist_failure_rolls_back_set_delete_and_oauth_seed() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.enc");
        let keyring = Arc::new(MockKeyring::default());

        let store = FileVaultStore::new(vault_path.clone(), keyring.clone());
        store.init_keyring().unwrap();
        store
            .set(
                SecretNamespace::Infra,
                "existing",
                Zeroizing::new("v1".into()),
            )
            .unwrap();

        // Force persist() to fail by replacing the vault file path with a directory.
        fs::remove_file(&vault_path).unwrap();
        fs::create_dir(&vault_path).unwrap();

        assert!(store
            .set(
                SecretNamespace::Infra,
                "new_key",
                Zeroizing::new("new_val".into()),
            )
            .is_err());
        assert!(matches!(
            store.get(SecretNamespace::Infra, "new_key"),
            Err(VaultError::NotFound {
                namespace: "infra",
                ..
            })
        ));
        assert_eq!(
            store.list_keys(SecretNamespace::Infra).unwrap(),
            vec!["existing".to_string()]
        );

        assert!(store
            .set(
                SecretNamespace::Infra,
                "existing",
                Zeroizing::new("v2".into()),
            )
            .is_err());
        assert_eq!(
            store
                .get(SecretNamespace::Infra, "existing")
                .unwrap()
                .as_str(),
            "v1"
        );

        assert!(store.delete(SecretNamespace::Infra, "existing").is_err());
        assert_eq!(
            store
                .get(SecretNamespace::Infra, "existing")
                .unwrap()
                .as_str(),
            "v1"
        );

        assert!(store.get_or_create_oauth_signing_seed().is_err());

        // Restore path and verify subsequent retries succeed and persist to disk.
        fs::remove_dir(&vault_path).unwrap();

        store
            .set(
                SecretNamespace::Infra,
                "existing",
                Zeroizing::new("v2".into()),
            )
            .unwrap();
        assert_eq!(
            store
                .get(SecretNamespace::Infra, "existing")
                .unwrap()
                .as_str(),
            "v2"
        );

        store
            .set(
                SecretNamespace::Infra,
                "new_key",
                Zeroizing::new("new_val".into()),
            )
            .unwrap();
        assert!(store.delete(SecretNamespace::Infra, "existing").unwrap());
        let seed = store.get_or_create_oauth_signing_seed().unwrap();

        let reopened = FileVaultStore::new(vault_path, keyring);
        reopened.unlock_keyring().unwrap();
        assert!(matches!(
            reopened.get(SecretNamespace::Infra, "existing"),
            Err(VaultError::NotFound {
                namespace: "infra",
                ..
            })
        ));
        assert_eq!(
            reopened
                .get(SecretNamespace::Infra, "new_key")
                .unwrap()
                .as_str(),
            "new_val"
        );
        assert_eq!(
            reopened
                .get_or_create_oauth_signing_seed()
                .unwrap()
                .as_slice(),
            seed.as_slice()
        );
    }

    #[test]
    fn overwrite_and_delete_work_for_in_memory_and_file_stores() {
        let mem = InMemorySecretStore::unlocked();
        mem.set(SecretNamespace::User, "k", Zeroizing::new("first".into()))
            .unwrap();
        mem.set(SecretNamespace::User, "k", Zeroizing::new("second".into()))
            .unwrap();
        assert_eq!(
            mem.get(SecretNamespace::User, "k").unwrap().as_str(),
            "second"
        );
        assert!(mem.delete(SecretNamespace::User, "k").unwrap());
        assert!(!mem.delete(SecretNamespace::User, "k").unwrap());
        assert!(matches!(
            mem.get(SecretNamespace::User, "k"),
            Err(VaultError::NotFound {
                namespace: "user",
                ..
            })
        ));
        assert!(mem.list_keys(SecretNamespace::User).unwrap().is_empty());

        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.enc");
        let keyring = Arc::new(MockKeyring::default());
        let file = FileVaultStore::new(vault_path.clone(), keyring.clone());
        file.init_keyring().unwrap();
        file.set(SecretNamespace::Infra, "k1", Zeroizing::new("first".into()))
            .unwrap();
        file.set(
            SecretNamespace::Infra,
            "k1",
            Zeroizing::new("second".into()),
        )
        .unwrap();
        file.set(SecretNamespace::Infra, "k2", Zeroizing::new("keep".into()))
            .unwrap();
        assert_eq!(
            file.get(SecretNamespace::Infra, "k1").unwrap().as_str(),
            "second"
        );
        assert!(file.delete(SecretNamespace::Infra, "k2").unwrap());
        assert!(!file.delete(SecretNamespace::Infra, "k2").unwrap());
        assert_eq!(
            file.list_keys(SecretNamespace::Infra).unwrap(),
            vec!["k1".to_string()]
        );

        let reopened = FileVaultStore::new(vault_path, keyring);
        reopened.unlock_keyring().unwrap();
        assert_eq!(
            reopened.get(SecretNamespace::Infra, "k1").unwrap().as_str(),
            "second"
        );
        assert!(matches!(
            reopened.get(SecretNamespace::Infra, "k2"),
            Err(VaultError::NotFound {
                namespace: "infra",
                ..
            })
        ));
    }

    #[test]
    fn read_errors_distinguish_missing_file_from_io_errors() {
        let dir = tempfile::tempdir().unwrap();
        let keyring = Arc::new(MockKeyring::default());

        let missing = FileVaultStore::new(dir.path().join("missing.enc"), keyring.clone());
        assert!(matches!(
            missing.kdf_mode(),
            Err(VaultError::NotInitialized(_))
        ));
        assert!(matches!(
            missing.unlock_keyring(),
            Err(VaultError::NotInitialized(_))
        ));
        assert!(matches!(
            missing.unlock_passphrase("pw"),
            Err(VaultError::NotInitialized(_))
        ));

        let is_dir = dir.path().join("a_directory");
        fs::create_dir(&is_dir).unwrap();
        let bad = FileVaultStore::new(is_dir, keyring);
        assert!(matches!(
            bad.kdf_mode(),
            Err(VaultError::Core(CoreError::Io { .. }))
        ));
        assert!(matches!(
            bad.unlock_keyring(),
            Err(VaultError::Core(CoreError::Io { .. }))
        ));
        assert!(matches!(
            bad.unlock_passphrase("pw"),
            Err(VaultError::Core(CoreError::Io { .. }))
        ));
    }

    #[test]
    fn debug_fmt_is_non_blocking_read_only_and_redacts_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.enc");
        let keyring = Arc::new(MockKeyring::default());
        let store = FileVaultStore::new(vault_path, keyring);

        let locked_dbg = format!("{store:?}");
        assert!(locked_dbg.contains(r#"state: "locked""#));

        store.init_keyring().unwrap();
        store
            .set(
                SecretNamespace::User,
                "API_KEY",
                Zeroizing::new("super-secret-token-value".into()),
            )
            .unwrap();
        store.set_auto_lock(Some(Duration::from_nanos(1)));
        std::thread::sleep(Duration::from_millis(5));

        let unlocked_dbg = format!("{store:?}");
        assert!(unlocked_dbg.contains(r#"state: "unlocked""#));
        assert!(!unlocked_dbg.contains("super-secret-token-value"));

        // Holding write locks on the same thread must not deadlock or panic.
        {
            let _state_guard = store.state.write().unwrap();
            let _auto_lock_guard = store.auto_lock.write().unwrap();
            let contended_dbg = format!("{store:?}");
            assert!(contended_dbg.contains(r#"state: "<contended>""#));
            assert!(contended_dbg.contains(r#"auto_lock: "<contended>""#));
            assert!(!contended_dbg.contains("super-secret-token-value"));
        }

        // Debug formatting must not have triggered auto-lock mutation.
        assert!(store.state.read().unwrap().is_some());
    }

    #[test]
    fn get_oauth_signing_seed_is_read_only_and_does_not_create_seed_or_reset_activity() {
        let mem = InMemorySecretStore::unlocked();
        assert!(mem.get_oauth_signing_seed().unwrap().is_none());
        let mem_seed = mem.get_or_create_oauth_signing_seed().unwrap();
        assert_eq!(
            mem.get_oauth_signing_seed().unwrap().unwrap().as_slice(),
            mem_seed.as_slice()
        );
        mem.lock();
        assert!(matches!(
            mem.get_oauth_signing_seed(),
            Err(VaultError::Locked)
        ));

        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.enc");
        let keyring = Arc::new(MockKeyring::default());
        let store = FileVaultStore::new(vault_path, keyring);
        store.init_keyring().unwrap();

        assert!(store.get_oauth_signing_seed().unwrap().is_none());
        let created = store.get_or_create_oauth_signing_seed().unwrap();
        assert_eq!(
            store.get_oauth_signing_seed().unwrap().unwrap().as_slice(),
            created.as_slice()
        );

        let before = store.state.read().unwrap().as_ref().unwrap().last_activity;
        std::thread::sleep(Duration::from_millis(5));
        assert!(store.get_oauth_signing_seed().unwrap().is_some());
        let after = store.state.read().unwrap().as_ref().unwrap().last_activity;
        assert_eq!(before, after);

        store.set_auto_lock(Some(Duration::from_nanos(1)));
        std::thread::sleep(Duration::from_millis(5));
        assert!(matches!(
            store.get_oauth_signing_seed(),
            Err(VaultError::Locked)
        ));
    }

    #[test]
    fn asset_master_key_persists_is_read_only_on_get_and_redacted_in_debug() {
        let mem = InMemorySecretStore::unlocked();
        assert!(mem.get_asset_master_key().unwrap().is_none());
        let mem_key = mem.get_or_create_asset_master_key().unwrap();
        assert_eq!(
            mem.get_asset_master_key().unwrap().unwrap().as_slice(),
            mem_key.as_slice()
        );
        assert_eq!(
            mem.get_or_create_asset_master_key().unwrap().as_slice(),
            mem_key.as_slice()
        );

        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.enc");
        let keyring = Arc::new(MockKeyring::default());
        let store = FileVaultStore::new(vault_path.clone(), keyring.clone());
        store.init_keyring().unwrap();

        assert!(store.get_asset_master_key().unwrap().is_none());
        let created = store.get_or_create_asset_master_key().unwrap();
        let dbg = format!("{store:?}");
        assert!(!dbg.contains(&STANDARD.encode(created.as_slice())));

        let reopened = FileVaultStore::new(vault_path, keyring);
        reopened.unlock_keyring().unwrap();
        assert_eq!(
            reopened.get_asset_master_key().unwrap().unwrap().as_slice(),
            created.as_slice()
        );
    }
}
