use std::collections::BTreeMap;
use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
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
    #[serde(default)]
    pub asset_master_key_b64: Option<String>,
}

impl fmt::Debug for VaultPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultPayload")
            .field("infra_count", &self.infra.len())
            .field("user_count", &self.user.len())
            .field("has_oauth_seed", &self.oauth_signing_seed_b64.is_some())
            .field("has_asset_master_key", &self.asset_master_key_b64.is_some())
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
        if let Some(key) = &mut self.asset_master_key_b64 {
            key.zeroize();
        }
    }
}

pub fn derive_key_argon2id(
    passphrase: &str,
    salt: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let params = Params::new(65_536, 3, 4, Some(32)).map_err(|e| VaultError::Kdf(e.to_string()))?;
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
    let (sealed, _, _) = seal_with_passphrase_and_key(payload, passphrase)?;
    Ok(sealed)
}

/// Sealed passphrase envelope together with the derived Argon2id `(salt, key)` for write caching.
pub type PassphraseSealed = (Vec<u8>, [u8; 16], Zeroizing<[u8; 32]>);

/// Decrypted passphrase payload together with the derived Argon2id `(salt, key)` for write caching.
pub type PassphraseOpened = (VaultPayload, [u8; 16], Zeroizing<[u8; 32]>);

/// Derives an Argon2id key with a fresh random salt, seals `payload`, and returns `(sealed, salt, key)`
/// so callers can reuse the derived key with fresh random XChaCha20-Poly1305 nonces on subsequent writes.
pub fn seal_with_passphrase_and_key(
    payload: &VaultPayload,
    passphrase: &str,
) -> Result<PassphraseSealed, VaultError> {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let key = derive_key_argon2id(passphrase, &salt)?;
    let sealed = seal_internal(payload, KdfMode::Argon2idPassphrase, salt, &key)?;
    Ok((sealed, salt, key))
}

/// Re-seals a passphrase-mode payload using a previously derived `(salt, key)` and a fresh random nonce.
pub fn seal_with_passphrase_key(
    payload: &VaultPayload,
    salt: [u8; 16],
    key: &[u8; 32],
) -> Result<Vec<u8>, VaultError> {
    seal_internal(payload, KdfMode::Argon2idPassphrase, salt, key)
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

    let plaintext = Zeroizing::new(serde_json::to_vec(payload).map_err(|e| redact_json_err(&e))?);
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

struct ParsedHeader<'a> {
    mode: KdfMode,
    salt: [u8; 16],
    nonce: [u8; 24],
    header: &'a [u8],
    ciphertext: &'a [u8],
}

fn parse_header(bytes: &[u8]) -> Result<ParsedHeader<'_>, VaultError> {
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
    Ok(ParsedHeader {
        mode,
        salt,
        nonce,
        header: &bytes[0..HEADER_LEN],
        ciphertext: &bytes[HEADER_LEN..],
    })
}

pub fn peek_kdf_mode(bytes: &[u8]) -> Result<KdfMode, VaultError> {
    Ok(parse_header(bytes)?.mode)
}

pub fn open_with_dek(bytes: &[u8], dek: &[u8; 32]) -> Result<VaultPayload, VaultError> {
    let parsed = parse_header(bytes)?;
    if parsed.mode != KdfMode::OsKeyringDek {
        return Err(VaultError::InvalidEnvelope(
            "vault requires passphrase unlock, not OS keyring DEK".into(),
        ));
    }
    decrypt_payload(dek, &parsed.nonce, parsed.header, parsed.ciphertext)
}

pub fn open_with_passphrase(bytes: &[u8], passphrase: &str) -> Result<VaultPayload, VaultError> {
    let (payload, _, _) = open_with_passphrase_and_key(bytes, passphrase)?;
    Ok(payload)
}

/// Opens a passphrase-mode envelope and returns `(payload, salt, key)` for safe write-path key caching.
pub fn open_with_passphrase_and_key(
    bytes: &[u8],
    passphrase: &str,
) -> Result<PassphraseOpened, VaultError> {
    let parsed = parse_header(bytes)?;
    if parsed.mode != KdfMode::Argon2idPassphrase {
        return Err(VaultError::InvalidEnvelope(
            "vault uses OS keyring DEK, not passphrase".into(),
        ));
    }
    let key = derive_key_argon2id(passphrase, &parsed.salt)?;
    let payload = decrypt_payload(&key, &parsed.nonce, parsed.header, parsed.ciphertext)?;
    Ok((payload, parsed.salt, key))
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
    serde_json::from_slice(plaintext.as_slice()).map_err(|e| redact_json_err(&e))
}

fn redact_json_err(err: &serde_json::Error) -> VaultError {
    VaultError::Serialization(format!(
        "{:?} at line {}, column {}",
        err.classify(),
        err.line(),
        err.column()
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn sample_payload() -> VaultPayload {
        let mut p = VaultPayload::default();
        p.infra
            .insert("github_token".into(), "ghp_secret_123".into());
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

    #[test]
    fn rejects_malformed_headers_and_mode_mismatches() {
        let dek = [0x42u8; 32];
        let payload = sample_payload();
        let sealed_dek = seal_with_dek(&payload, &dek).unwrap();

        // Too short (even exact HEADER_LEN with empty ciphertext)
        assert!(matches!(
            peek_kdf_mode(&sealed_dek[..HEADER_LEN]),
            Err(VaultError::InvalidEnvelope(_))
        ));

        // Bad magic
        let mut bad_magic = sealed_dek.clone();
        bad_magic[0] = b'X';
        assert!(matches!(
            peek_kdf_mode(&bad_magic),
            Err(VaultError::InvalidEnvelope(_))
        ));

        // Unsupported version
        let mut bad_version = sealed_dek.clone();
        bad_version[4] = 2;
        assert!(matches!(
            peek_kdf_mode(&bad_version),
            Err(VaultError::InvalidEnvelope(_))
        ));

        // Unknown KDF mode
        let mut bad_mode = sealed_dek.clone();
        bad_mode[6] = 9;
        assert!(matches!(
            peek_kdf_mode(&bad_mode),
            Err(VaultError::InvalidEnvelope(_))
        ));

        // Mode mismatch: DEK envelope opened with passphrase, and vice versa
        assert!(matches!(
            open_with_passphrase(&sealed_dek, "any"),
            Err(VaultError::InvalidEnvelope(_))
        ));
        let sealed_pw = seal_with_passphrase(&payload, "pw").unwrap();
        assert!(matches!(
            open_with_dek(&sealed_pw, &dek),
            Err(VaultError::InvalidEnvelope(_))
        ));
    }

    #[test]
    fn serialization_error_redacts_decrypted_payload_secrets() {
        let dek = [0x42u8; 32];
        let nonce = [0x11u8; 24];
        let mut header = Vec::with_capacity(HEADER_LEN);
        header.extend_from_slice(ENVELOPE_MAGIC);
        header.extend_from_slice(&ENVELOPE_VERSION.to_le_bytes());
        header.push(KdfMode::OsKeyringDek as u8);
        header.extend_from_slice(&[0u8; 16]);
        header.extend_from_slice(&nonce);

        let malformed_json = br#"{"infra": "CANARY_SECRET_VALUE"}"#;
        let cipher = XChaCha20Poly1305::new((&dek).into());
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: malformed_json,
                    aad: header.as_slice(),
                },
            )
            .unwrap();

        let mut sealed = Vec::with_capacity(HEADER_LEN + ciphertext.len());
        sealed.extend_from_slice(&header);
        sealed.extend_from_slice(&ciphertext);

        let err = open_with_dek(&sealed, &dek).unwrap_err();
        assert!(matches!(err, VaultError::Serialization(_)));
        let display = format!("{err}");
        let debug = format!("{err:?}");
        assert!(
            !display.contains("CANARY_SECRET_VALUE"),
            "Display leaked secret: {display}"
        );
        assert!(
            !debug.contains("CANARY_SECRET_VALUE"),
            "Debug leaked secret: {debug}"
        );
    }
}
