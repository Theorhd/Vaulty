use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vaulty_clients::scan_text_for_secrets;
use vaulty_core::config::{is_valid_asset_id, AssetKind};
use vaulty_core::paths::{create_dir_secure, write_atomic_secure};
use vaulty_core::VaultyPaths;
use vaulty_vault::SecretStore;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{AssetError, SecretFinding};

pub const ASSET_ENVELOPE_MAGIC: &[u8; 4] = b"VLTA";
pub const ASSET_ENVELOPE_VERSION: u16 = 1;
pub const ASSET_HEADER_LEN: usize = 4 + 2 + 16 + 24; // 46 bytes
pub const ASSET_BUNDLE_FORMAT_VERSION: u32 = 1;
pub const MAX_BUNDLE_BYTES: usize = 50 * 1024 * 1024; // 50 MiB
pub const MAX_BUNDLE_FILES: usize = 500;

/// Layout of an encrypted [`AssetBundle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleLayout {
    SingleFile,
    Directory,
}

impl BundleLayout {
    const fn tag(self) -> &'static str {
        match self {
            Self::SingleFile => "single_file",
            Self::Directory => "directory",
        }
    }
}

/// Single file entry stored inside an encrypted [`AssetBundle`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleFileEntry {
    pub rel_path: String,
    pub content_b64: String,
    #[serde(default)]
    pub executable: bool,
    pub sha256: String,
}

impl BundleFileEntry {
    /// Decodes the base64 file content into a zeroizing byte buffer.
    pub fn decode_bytes(&self) -> Result<Zeroizing<Vec<u8>>, AssetError> {
        let bytes = STANDARD
            .decode(self.content_b64.as_bytes())
            .map_err(|e| AssetError::InvalidEnvelope(format!("invalid entry base64: {e}")))?;
        Ok(Zeroizing::new(bytes))
    }

    /// Constructs a validated entry from raw file bytes.
    pub fn from_bytes(
        rel_path: impl Into<String>,
        bytes: &[u8],
        executable: bool,
    ) -> Result<Self, AssetError> {
        let rel_path = rel_path.into();
        validate_rel_path(&rel_path)?;
        let sha256 = sha256_hex(bytes);
        let content_b64 = STANDARD.encode(bytes);
        Ok(Self {
            rel_path,
            content_b64,
            executable,
            sha256,
        })
    }
}

impl fmt::Debug for BundleFileEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BundleFileEntry")
            .field("rel_path", &self.rel_path)
            .field("executable", &self.executable)
            .field("sha256", &self.sha256)
            .field("content_b64", &"<redacted>")
            .finish()
    }
}

impl Drop for BundleFileEntry {
    fn drop(&mut self) {
        self.content_b64.zeroize();
    }
}

/// Encrypted payload representing a single file or complete directory tree (such as a skill).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetBundle {
    pub format_version: u32,
    pub layout: BundleLayout,
    pub entries: Vec<BundleFileEntry>,
    pub bundle_sha256: String,
}

impl fmt::Debug for AssetBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssetBundle")
            .field("format_version", &self.format_version)
            .field("layout", &self.layout)
            .field("entry_count", &self.entries.len())
            .field("bundle_sha256", &self.bundle_sha256)
            .finish()
    }
}

// `BundleFileEntry::drop` already zeroizes each entry's `content_b64`.

impl AssetBundle {
    /// Builds a validated, deterministically sorted and hashed bundle.
    pub fn build(
        layout: BundleLayout,
        mut entries: Vec<BundleFileEntry>,
    ) -> Result<Self, AssetError> {
        entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let mut seen = BTreeSet::new();
        for entry in &entries {
            validate_rel_path(&entry.rel_path)?;
            if !seen.insert(entry.rel_path.clone()) {
                return Err(AssetError::InvalidEnvelope(format!(
                    "duplicate relative path '{}'",
                    entry.rel_path
                )));
            }
        }
        if entries.is_empty() {
            return Err(AssetError::InvalidEnvelope(
                "asset bundle must contain at least one file".into(),
            ));
        }
        if layout == BundleLayout::SingleFile && entries.len() != 1 {
            return Err(AssetError::InvalidEnvelope(
                "single_file bundle must contain exactly one entry".into(),
            ));
        }
        if entries.len() > MAX_BUNDLE_FILES {
            return Err(AssetError::TooManyFiles {
                limit: MAX_BUNDLE_FILES,
                actual: entries.len(),
            });
        }
        let bundle_sha256 = compute_bundle_sha256(layout, &entries);
        Ok(Self {
            format_version: ASSET_BUNDLE_FORMAT_VERSION,
            layout,
            entries,
            bundle_sha256,
        })
    }

    /// Convenience constructor for a single-file bundle.
    pub fn from_single_bytes(
        filename: &str,
        bytes: &[u8],
        executable: bool,
    ) -> Result<Self, AssetError> {
        if bytes.len() > MAX_BUNDLE_BYTES {
            return Err(AssetError::BundleTooLarge {
                limit_bytes: MAX_BUNDLE_BYTES,
                actual_bytes: bytes.len(),
            });
        }
        let entry = BundleFileEntry::from_bytes(filename, bytes, executable)?;
        Self::build(BundleLayout::SingleFile, vec![entry])
    }

    /// Validates internal invariants, path safety, and `bundle_sha256` integrity.
    pub fn validate(&self) -> Result<(), AssetError> {
        if self.format_version != ASSET_BUNDLE_FORMAT_VERSION {
            return Err(AssetError::InvalidEnvelope(format!(
                "unsupported bundle format version {}",
                self.format_version
            )));
        }
        if self.entries.is_empty() {
            return Err(AssetError::InvalidEnvelope("bundle has no entries".into()));
        }
        if self.layout == BundleLayout::SingleFile && self.entries.len() != 1 {
            return Err(AssetError::InvalidEnvelope(
                "single_file bundle must have exactly 1 entry".into(),
            ));
        }
        if self.entries.len() > MAX_BUNDLE_FILES {
            return Err(AssetError::TooManyFiles {
                limit: MAX_BUNDLE_FILES,
                actual: self.entries.len(),
            });
        }
        let mut seen = BTreeSet::new();
        let mut total_bytes: usize = 0;
        for entry in &self.entries {
            validate_rel_path(&entry.rel_path)?;
            if !seen.insert(entry.rel_path.as_str()) {
                return Err(AssetError::InvalidEnvelope(format!(
                    "duplicate entry '{}'",
                    entry.rel_path
                )));
            }
            let decoded = entry.decode_bytes()?;
            total_bytes = total_bytes.saturating_add(decoded.len());
            if total_bytes > MAX_BUNDLE_BYTES {
                return Err(AssetError::BundleTooLarge {
                    limit_bytes: MAX_BUNDLE_BYTES,
                    actual_bytes: total_bytes,
                });
            }
            let actual_sha = sha256_hex(&decoded);
            if actual_sha != entry.sha256 {
                return Err(AssetError::InvalidEnvelope(format!(
                    "sha256 mismatch for '{}'",
                    entry.rel_path
                )));
            }
        }
        let expected_bundle_sha = compute_bundle_sha256(self.layout, &self.entries);
        if expected_bundle_sha != self.bundle_sha256 {
            return Err(AssetError::InvalidEnvelope(
                "bundle_sha256 integrity mismatch".into(),
            ));
        }
        Ok(())
    }

    /// Validates that the bundle's layout matches the requirements of `kind`.
    pub fn validate_for_kind(&self, kind: AssetKind) -> Result<(), AssetError> {
        match kind {
            AssetKind::Skill => {
                if self.layout != BundleLayout::Directory
                    || !self.entries.iter().any(|e| e.rel_path == "SKILL.md")
                {
                    return Err(AssetError::InvalidLayoutForKind {
                        kind,
                        expected: "a directory containing a root SKILL.md file",
                    });
                }
            }
            AssetKind::Rule | AssetKind::Command | AssetKind::Agent => {
                if self.layout != BundleLayout::SingleFile || self.entries.len() != 1 {
                    return Err(AssetError::InvalidLayoutForKind {
                        kind,
                        expected: "a single file",
                    });
                }
            }
            AssetKind::File => {}
        }
        Ok(())
    }

    /// Scans all UTF-8 entries for potential plaintext secrets.
    pub fn scan_for_secrets(&self) -> Result<Vec<SecretFinding>, AssetError> {
        let mut all = Vec::new();
        for entry in &self.entries {
            let bytes = entry.decode_bytes()?;
            if let Ok(text) = std::str::from_utf8(&bytes) {
                for f in scan_text_for_secrets(text) {
                    all.push(SecretFinding {
                        file: entry.rel_path.clone(),
                        line: f.line,
                        rule: f.rule,
                    });
                }
            }
        }
        Ok(all)
    }

    /// Returns the single UTF-8 content for `SingleFile` bundles.
    pub fn single_entry_utf8(&self) -> Result<Zeroizing<String>, AssetError> {
        if self.entries.len() != 1 {
            return Err(AssetError::InvalidEnvelope(
                "expected single-entry bundle".into(),
            ));
        }
        let bytes = self.entries[0].decode_bytes()?;
        let text = String::from_utf8(bytes.to_vec())
            .map_err(|_| AssetError::InvalidEnvelope("entry is not valid UTF-8".into()))?;
        Ok(Zeroizing::new(text))
    }

    /// Reads a local file or directory into a validated [`AssetBundle`].
    ///
    /// - Enforces size (`MAX_BUNDLE_BYTES`) and file count (`MAX_BUNDLE_FILES`) caps.
    /// - Rejects symlinks escaping the source root.
    /// - Ignores `.git`, `.DS_Store`, and `Thumbs.db`.
    /// - If `kind == AssetKind::Skill` and `source` is a standalone `SKILL.md` file,
    ///   packages it as a `Directory` bundle with the single entry `SKILL.md`.
    pub fn from_path(
        source: &Path,
        kind: AssetKind,
        allow_secrets: bool,
    ) -> Result<Self, AssetError> {
        let meta = fs::symlink_metadata(source)?;
        if meta.file_type().is_symlink() {
            return Err(AssetError::SymlinkEscape(source.to_path_buf()));
        }
        let bundle = if meta.is_dir() {
            read_directory_bundle(source)?
        } else {
            if !meta.is_file() || meta.len() > MAX_BUNDLE_BYTES as u64 {
                return Err(AssetError::BundleTooLarge {
                    limit_bytes: MAX_BUNDLE_BYTES,
                    actual_bytes: usize::try_from(meta.len()).unwrap_or(usize::MAX),
                });
            }
            let bytes = fs::read(source)?;
            if bytes.len() > MAX_BUNDLE_BYTES {
                return Err(AssetError::BundleTooLarge {
                    limit_bytes: MAX_BUNDLE_BYTES,
                    actual_bytes: bytes.len(),
                });
            }
            let executable = is_executable_file(source)?;
            let filename = source
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| AssetError::InvalidInput("source path has no filename".into()))?;
            if kind == AssetKind::Skill && filename == "SKILL.md" {
                let entry = BundleFileEntry::from_bytes("SKILL.md", &bytes, executable)?;
                Self::build(BundleLayout::Directory, vec![entry])?
            } else {
                Self::from_single_bytes(filename, &bytes, executable)?
            }
        };

        bundle.validate_for_kind(kind)?;
        if !allow_secrets {
            let findings = bundle.scan_for_secrets()?;
            if !findings.is_empty() {
                return Err(AssetError::SecretsDetected { findings });
            }
        }
        Ok(bundle)
    }
}

/// Computes the deterministic SHA-256 hex digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Computes the deterministic bundle hash over `(layout, entries[(rel_path, executable, sha256)])`.
#[must_use]
pub fn compute_bundle_sha256(layout: BundleLayout, entries: &[BundleFileEntry]) -> String {
    let mut sorted: Vec<&BundleFileEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let mut hasher = Sha256::new();
    hasher.update(layout.tag().as_bytes());
    hasher.update(b"\0");
    for entry in sorted {
        hasher.update(entry.rel_path.as_bytes());
        hasher.update(b"\0");
        hasher.update(if entry.executable { b"1" } else { b"0" });
        hasher.update(b"\0");
        hasher.update(entry.sha256.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

/// Validates a normalized POSIX relative path against traversal and unsafe components.
pub fn validate_rel_path(rel: &str) -> Result<(), AssetError> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel.contains('\0')
        || rel.starts_with('~')
    {
        return Err(AssetError::PathTraversal(rel.to_string()));
    }
    for segment in rel.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." || segment.contains(':') {
            return Err(AssetError::PathTraversal(rel.to_string()));
        }
    }
    Ok(())
}

fn is_ignored_name(name: &str) -> bool {
    matches!(name, ".git" | ".DS_Store" | "Thumbs.db")
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> Result<bool, AssetError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path)?.permissions().mode();
    Ok((mode & 0o111) != 0)
}

#[cfg(not(unix))]
fn is_executable_file(_path: &Path) -> Result<bool, AssetError> {
    Ok(false)
}

fn read_directory_bundle(root: &Path) -> Result<AssetBundle, AssetError> {
    let canonical_root = fs::canonicalize(root)?;
    let mut entries = Vec::new();
    let mut total_bytes: usize = 0;
    walk_dir_collect(
        &canonical_root,
        &canonical_root,
        "",
        &mut entries,
        &mut total_bytes,
    )?;
    AssetBundle::build(BundleLayout::Directory, entries)
}

fn walk_dir_collect(
    canonical_root: &Path,
    current: &Path,
    rel_prefix: &str,
    entries: &mut Vec<BundleFileEntry>,
    total_bytes: &mut usize,
) -> Result<(), AssetError> {
    let mut dir_entries: Vec<fs::DirEntry> =
        fs::read_dir(current)?.collect::<Result<Vec<_>, _>>()?;
    dir_entries.sort_by_key(|e| e.file_name());

    for entry in dir_entries {
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            return Err(AssetError::PathTraversal(format!(
                "non-UTF-8 filename in {}",
                current.display()
            )));
        };
        if is_ignored_name(name) {
            continue;
        }
        let path = entry.path();
        let sym_meta = fs::symlink_metadata(&path)?;
        if sym_meta.file_type().is_symlink() {
            let resolved =
                fs::canonicalize(&path).map_err(|_| AssetError::SymlinkEscape(path.clone()))?;
            if !resolved.starts_with(canonical_root) {
                return Err(AssetError::SymlinkEscape(path));
            }
        }
        let meta = fs::metadata(&path)?;
        let rel = if rel_prefix.is_empty() {
            name.to_string()
        } else {
            format!("{rel_prefix}/{name}")
        };
        if meta.is_dir() {
            walk_dir_collect(canonical_root, &path, &rel, entries, total_bytes)?;
        } else if meta.is_file() {
            if entries.len() >= MAX_BUNDLE_FILES {
                return Err(AssetError::TooManyFiles {
                    limit: MAX_BUNDLE_FILES,
                    actual: entries.len() + 1,
                });
            }
            let bytes = fs::read(&path)?;
            *total_bytes = total_bytes.saturating_add(bytes.len());
            if *total_bytes > MAX_BUNDLE_BYTES {
                return Err(AssetError::BundleTooLarge {
                    limit_bytes: MAX_BUNDLE_BYTES,
                    actual_bytes: *total_bytes,
                });
            }
            let executable = is_executable_file(&path)?;
            entries.push(BundleFileEntry::from_bytes(rel, &bytes, executable)?);
        }
    }
    Ok(())
}

fn derive_blob_key(master_key: &[u8; 32], salt: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(b"vaulty-asset-v1\0");
    hasher.update(master_key);
    hasher.update(salt);
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    out
}

fn build_aad(header: &[u8], asset_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(header.len() + 1 + asset_id.len());
    aad.extend_from_slice(header);
    aad.push(0);
    aad.extend_from_slice(asset_id.as_bytes());
    aad
}

/// Validates the binary header of a `.vasset` blob without decrypting it (used by `doctor`).
pub fn validate_asset_envelope_header(bytes: &[u8]) -> Result<(), AssetError> {
    if bytes.len() <= ASSET_HEADER_LEN {
        return Err(AssetError::InvalidEnvelope("blob truncated".into()));
    }
    if &bytes[0..4] != ASSET_ENVELOPE_MAGIC {
        return Err(AssetError::InvalidEnvelope("bad magic bytes".into()));
    }
    let version = u16::from_be_bytes([bytes[4], bytes[5]]);
    if version != ASSET_ENVELOPE_VERSION {
        return Err(AssetError::InvalidEnvelope(format!(
            "unsupported envelope version {version}"
        )));
    }
    Ok(())
}

/// Encrypts an [`AssetBundle`] into a `VLTA` v1 envelope bound to `asset_id` via AAD.
pub fn seal_asset_bundle(
    asset_id: &str,
    bundle: &AssetBundle,
    master_key: &[u8; 32],
) -> Result<Vec<u8>, AssetError> {
    if !is_valid_asset_id(asset_id) {
        return Err(AssetError::InvalidAssetId(asset_id.to_string()));
    }
    bundle.validate()?;

    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let mut header = Vec::with_capacity(ASSET_HEADER_LEN);
    header.extend_from_slice(ASSET_ENVELOPE_MAGIC);
    header.extend_from_slice(&ASSET_ENVELOPE_VERSION.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce_bytes);

    let blob_key = derive_blob_key(master_key, &salt);
    let aad = build_aad(&header, asset_id);

    let plaintext = Zeroizing::new(
        serde_json::to_vec(bundle)
            .map_err(|_| AssetError::InvalidEnvelope("bundle serialization failed".into()))?,
    );
    let cipher = XChaCha20Poly1305::new((&*blob_key).into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| AssetError::InvalidEnvelope("encryption failed".into()))?;

    let mut out = Vec::with_capacity(header.len() + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts and verifies a `VLTA` v1 `.vasset` envelope for `asset_id`.
pub fn open_asset_bundle(
    asset_id: &str,
    bytes: &[u8],
    master_key: &[u8; 32],
) -> Result<AssetBundle, AssetError> {
    if !is_valid_asset_id(asset_id) {
        return Err(AssetError::InvalidAssetId(asset_id.to_string()));
    }
    validate_asset_envelope_header(bytes)?;

    let header = &bytes[..ASSET_HEADER_LEN];
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&bytes[6..22]);
    let mut nonce_bytes = [0u8; 24];
    nonce_bytes.copy_from_slice(&bytes[22..46]);
    let ciphertext = &bytes[ASSET_HEADER_LEN..];

    let blob_key = derive_blob_key(master_key, &salt);
    let aad = build_aad(header, asset_id);

    let cipher = XChaCha20Poly1305::new((&*blob_key).into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| AssetError::DecryptionFailed)?,
    );

    let bundle: AssetBundle = serde_json::from_slice(plaintext.as_slice())
        .map_err(|_| AssetError::InvalidEnvelope("decrypted bundle JSON malformed".into()))?;
    bundle.validate()?;
    Ok(bundle)
}

fn ensure_valid_asset_id(asset_id: &str) -> Result<(), AssetError> {
    if vaulty_core::config::is_valid_asset_id(asset_id) {
        Ok(())
    } else {
        Err(AssetError::InvalidAssetId(asset_id.to_string()))
    }
}

/// Encrypts and atomically saves `<config_dir>/assets/<asset_id>.vasset` with `0600` permissions.
pub fn save_asset_blob(
    paths: &VaultyPaths,
    asset_id: &str,
    bundle: &AssetBundle,
    store: &dyn SecretStore,
) -> Result<(), AssetError> {
    ensure_valid_asset_id(asset_id)?;
    create_dir_secure(&paths.assets_dir())?;
    let master_key = store.get_or_create_asset_master_key()?;
    let sealed = seal_asset_bundle(asset_id, bundle, &master_key)?;
    write_atomic_secure(&paths.asset_blob_file(asset_id), &sealed)?;
    Ok(())
}

/// Loads and decrypts `<config_dir>/assets/<asset_id>.vasset`.
pub fn load_asset_blob(
    paths: &VaultyPaths,
    asset_id: &str,
    store: &dyn SecretStore,
) -> Result<AssetBundle, AssetError> {
    ensure_valid_asset_id(asset_id)?;
    let blob_path = paths.asset_blob_file(asset_id);
    let meta = match fs::symlink_metadata(&blob_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(AssetError::AssetNotFound(asset_id.to_string()));
        }
        Err(e) => return Err(AssetError::Io(e)),
    };
    if !meta.is_file() || meta.len() > (MAX_BUNDLE_BYTES as u64) * 2 + 4096 {
        return Err(AssetError::InvalidEnvelope(
            "asset blob is not a regular file or exceeds size limit".into(),
        ));
    }
    let master_key = store
        .get_asset_master_key()?
        .ok_or(AssetError::DecryptionFailed)?;
    let bytes = fs::read(&blob_path)?;
    open_asset_bundle(asset_id, &bytes, &master_key)
}

/// Deletes `<config_dir>/assets/<asset_id>.vasset` if present.
pub fn delete_asset_blob(paths: &VaultyPaths, asset_id: &str) -> Result<bool, AssetError> {
    ensure_valid_asset_id(asset_id)?;
    let blob_path = paths.asset_blob_file(asset_id);
    match fs::remove_file(&blob_path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(AssetError::Io(e)),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip_aad_binding_and_redacted_debug() {
        let master_key = [7u8; 32];
        let entries = vec![
            BundleFileEntry::from_bytes("SKILL.md", b"# Rust Skill\n", false).unwrap(),
            BundleFileEntry::from_bytes("scripts/check.sh", b"#!/bin/sh\necho ok\n", true).unwrap(),
            BundleFileEntry::from_bytes("assets/icon.bin", &[0, 1, 2, 255], false).unwrap(),
        ];
        let bundle = AssetBundle::build(BundleLayout::Directory, entries).unwrap();

        let dbg = format!("{bundle:?}");
        assert!(!dbg.contains("Rust Skill"));
        assert!(dbg.contains(&bundle.bundle_sha256));

        let sealed = seal_asset_bundle("rust-pro", &bundle, &master_key).unwrap();
        validate_asset_envelope_header(&sealed).unwrap();

        let opened = open_asset_bundle("rust-pro", &sealed, &master_key).unwrap();
        assert_eq!(opened, bundle);

        // Renaming blob to a different asset_id fails AAD verification
        assert!(matches!(
            open_asset_bundle("other-skill", &sealed, &master_key),
            Err(AssetError::DecryptionFailed)
        ));

        // Wrong master key fails
        let wrong_key = [9u8; 32];
        assert!(matches!(
            open_asset_bundle("rust-pro", &sealed, &wrong_key),
            Err(AssetError::DecryptionFailed)
        ));

        // Tampering with header byte fails
        let mut tampered = sealed.clone();
        tampered[10] ^= 0xFF;
        assert!(matches!(
            open_asset_bundle("rust-pro", &tampered, &master_key),
            Err(AssetError::DecryptionFailed)
        ));
    }

    #[test]
    fn rejects_path_traversal_and_detects_secrets_unless_allowed() {
        for bad in [
            "",
            "/etc/passwd",
            "../secret",
            "a/../b",
            r"a\b",
            "C:foo",
            "a\0b",
        ] {
            assert!(matches!(
                validate_rel_path(bad),
                Err(AssetError::PathTraversal(_))
            ));
        }

        let dir = tempfile::tempdir().unwrap();
        let skill_dir = dir.path().join("my-skill");
        fs::create_dir_all(&skill_dir).unwrap();
        fs::write(
            skill_dir.join("SKILL.md"),
            "# Skill\nGITHUB_TOKEN=ghp_1234567890abcdef1234567890\n",
        )
        .unwrap();

        let err = AssetBundle::from_path(&skill_dir, AssetKind::Skill, false).unwrap_err();
        assert!(matches!(err, AssetError::SecretsDetected { .. }));
        assert!(!err.to_string().contains("ghp_1234567890"));

        let ok = AssetBundle::from_path(&skill_dir, AssetKind::Skill, true).unwrap();
        assert_eq!(ok.layout, BundleLayout::Directory);
        assert_eq!(ok.entries.len(), 1);
    }

    #[test]
    fn standalone_skill_md_packages_as_directory_bundle_without_walking_parent() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("unrelated.txt"), "do not include").unwrap();
        let skill_file = dir.path().join("SKILL.md");
        fs::write(&skill_file, "# Solo Skill\n").unwrap();

        let bundle = AssetBundle::from_path(&skill_file, AssetKind::Skill, false).unwrap();
        assert_eq!(bundle.layout, BundleLayout::Directory);
        assert_eq!(bundle.entries.len(), 1);
        assert_eq!(bundle.entries[0].rel_path, "SKILL.md");
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escaping_bundle_root() {
        use std::os::unix::fs::symlink;

        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.txt");
        fs::write(&secret, "top-secret").unwrap();

        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("SKILL.md"), "# Skill\n").unwrap();
        symlink(&secret, root.path().join("escape.txt")).unwrap();

        let err = AssetBundle::from_path(root.path(), AssetKind::Skill, true).unwrap_err();
        assert!(matches!(err, AssetError::SymlinkEscape(_)));
    }
}
