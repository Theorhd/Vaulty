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
                let decoded =
                    Zeroizing::new(STANDARD.decode(b64.as_bytes()).map_err(|e| {
                        VaultError::Keyring(format!("corrupted DEK encoding: {e}"))
                    })?);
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
