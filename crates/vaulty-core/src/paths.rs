use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::CoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    MacOs,
    Linux,
    Windows,
}

impl Platform {
    #[must_use]
    pub fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::Linux
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultyPaths {
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub platform: Platform,
    pub user_id: String,
}

impl VaultyPaths {
    pub fn resolve() -> Result<Self, CoreError> {
        Self::resolve_with(Platform::current(), |k| std::env::var(k).ok())
    }

    pub fn resolve_with<F>(platform: Platform, env_get: F) -> Result<Self, CoreError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw_user = env_get("USER")
            .or_else(|| env_get("USERNAME"))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "default".to_string());
        let user_id = sanitize_pipe_segment(&raw_user);

        if let Some(home_override) = env_get("VAULTY_HOME").filter(|s| !s.trim().is_empty()) {
            let base = PathBuf::from(home_override);
            return Ok(Self {
                config_dir: base.join("config"),
                state_dir: base.join("state"),
                platform,
                user_id,
            });
        }

        let (config_dir, state_dir) = match platform {
            Platform::MacOs | Platform::Linux => {
                let home = env_get("HOME")
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from);

                let cfg = match env_get("XDG_CONFIG_HOME").filter(|s| !s.trim().is_empty()) {
                    Some(xdg) => PathBuf::from(xdg).join("vaulty"),
                    None => home
                        .as_ref()
                        .ok_or_else(|| {
                            CoreError::PathResolution("HOME and XDG_CONFIG_HOME are unset".into())
                        })?
                        .join(".config")
                        .join("vaulty"),
                };

                let state = match env_get("XDG_STATE_HOME").filter(|s| !s.trim().is_empty()) {
                    Some(xdg) => PathBuf::from(xdg).join("vaulty"),
                    None => home
                        .as_ref()
                        .ok_or_else(|| {
                            CoreError::PathResolution("HOME and XDG_STATE_HOME are unset".into())
                        })?
                        .join(".local")
                        .join("state")
                        .join("vaulty"),
                };

                (cfg, state)
            }
            Platform::Windows => {
                let appdata = env_get("APPDATA")
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| CoreError::PathResolution("APPDATA is unset".into()))?;
                let local_appdata = env_get("LOCALAPPDATA")
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| appdata.clone());
                (
                    PathBuf::from(appdata).join("vaulty"),
                    PathBuf::from(local_appdata).join("vaulty"),
                )
            }
        };

        Ok(Self {
            config_dir,
            state_dir,
            platform,
            user_id,
        })
    }

    pub fn ensure_dirs(&self) -> Result<(), CoreError> {
        for dir in [
            &self.config_dir,
            &self.assets_dir(),
            &self.backups_dir(),
            &self.state_dir,
            &self.mcp_packages_dir(),
            &self.logs_dir(),
        ] {
            create_dir_secure(dir)?;
        }
        Ok(())
    }

    #[must_use]
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    #[must_use]
    pub fn vault_file(&self) -> PathBuf {
        self.config_dir.join("vault.enc")
    }

    #[must_use]
    pub fn assets_dir(&self) -> PathBuf {
        self.config_dir.join("assets")
    }

    #[must_use]
    pub fn asset_blob_file(&self, asset_id: &str) -> PathBuf {
        self.assets_dir().join(format!("{asset_id}.vasset"))
    }

    #[must_use]
    pub fn backups_dir(&self) -> PathBuf {
        self.config_dir.join("backups")
    }

    #[must_use]
    pub fn asset_backups_dir(&self) -> PathBuf {
        self.backups_dir().join("assets")
    }

    #[must_use]
    pub fn state_file(&self) -> PathBuf {
        self.state_dir.join("state.json")
    }

    #[must_use]
    pub fn assets_state_file(&self) -> PathBuf {
        self.state_dir.join("assets-state.json")
    }

    #[must_use]
    pub fn hub_cache_file(&self) -> PathBuf {
        self.state_dir.join("hub-cache.json")
    }

    #[must_use]
    pub fn audit_file(&self) -> PathBuf {
        self.state_dir.join("audit.jsonl")
    }

    #[must_use]
    pub fn logs_dir(&self) -> PathBuf {
        self.state_dir.join("logs")
    }

    #[must_use]
    pub fn mcp_packages_dir(&self) -> PathBuf {
        self.state_dir.join("mcp-packages")
    }

    #[must_use]
    pub fn mcp_package_dir(&self, server_name: &str) -> PathBuf {
        self.mcp_packages_dir().join(server_name)
    }

    #[must_use]
    pub fn log_file(&self) -> PathBuf {
        self.logs_dir().join("vaulty.log")
    }

    #[must_use]
    pub fn ipc_endpoint(&self) -> String {
        match self.platform {
            Platform::Windows => format!(r"\\.\pipe\vaulty-{}", self.user_id),
            Platform::MacOs | Platform::Linux => self
                .state_dir
                .join("vaulty.sock")
                .to_string_lossy()
                .into_owned(),
        }
    }
}

fn sanitize_pipe_segment(input: &str) -> String {
    input
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn create_dir_secure(dir: &Path) -> Result<(), CoreError> {
    fs::create_dir_all(dir).map_err(|source| CoreError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|source| {
            CoreError::Io {
                path: dir.to_path_buf(),
                source,
            }
        })?;
    }
    Ok(())
}

fn parent_dir(path: &Path) -> Result<&Path, CoreError> {
    let parent = path.parent().ok_or_else(|| {
        CoreError::PathResolution(format!("path has no parent directory: {}", path.display()))
    })?;
    if parent.as_os_str().is_empty() {
        Ok(Path::new("."))
    } else {
        Ok(parent)
    }
}

pub fn write_atomic_secure(path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    let parent = parent_dir(path)?;
    if !parent.exists() {
        create_dir_secure(parent)?;
    }

    let file_name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        CoreError::PathResolution(format!("invalid file name: {}", path.display()))
    })?;

    let lock_path = parent.join(format!(".{file_name}.lock"));
    if let Ok(meta) = fs::symlink_metadata(&lock_path) {
        if meta.file_type().is_symlink() {
            return Err(CoreError::PathResolution(format!(
                "refusing symlink lock file: {}",
                lock_path.display()
            )));
        }
    }
    let lock_file = open_secure_lock(&lock_path)?;
    lock_file.lock().map_err(|source| CoreError::Io {
        path: lock_path.clone(),
        source,
    })?;

    static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let write_res = (|| -> Result<(), CoreError> {
        let mut tmp = open_secure_write_new(&tmp_path)?;
        tmp.write_all(bytes).map_err(|source| CoreError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        tmp.sync_all().map_err(|source| CoreError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        drop(tmp);
        fs::rename(&tmp_path, path).map_err(|source| CoreError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        #[cfg(unix)]
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    let _ = lock_file.unlock();
    write_res
}

fn open_secure_lock(path: &Path) -> Result<File, CoreError> {
    open_secure(path, false, false)
}

fn open_secure_write_new(path: &Path) -> Result<File, CoreError> {
    open_secure(path, false, true)
}

fn open_secure(path: &Path, truncate: bool, create_new: bool) -> Result<File, CoreError> {
    let mut opts = OpenOptions::new();
    if create_new {
        opts.create_new(true).write(true);
    } else {
        opts.create(true).write(true).truncate(truncate);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path).map_err(|source| CoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|source| CoreError::Io {
                path: path.to_path_buf(),
                source,
            })?;
    }
    Ok(file)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env_from(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |k: &str| map.get(k).cloned()
    }

    #[test]
    fn resolves_vaulty_home_override_on_any_platform() {
        let env = env_from(&[("VAULTY_HOME", "/tmp/custom-vaulty"), ("USER", "alice")]);
        let paths = VaultyPaths::resolve_with(Platform::MacOs, env).unwrap();
        assert_eq!(paths.config_dir, PathBuf::from("/tmp/custom-vaulty/config"));
        assert_eq!(paths.state_dir, PathBuf::from("/tmp/custom-vaulty/state"));
        assert_eq!(
            PathBuf::from(paths.ipc_endpoint()),
            PathBuf::from("/tmp/custom-vaulty")
                .join("state")
                .join("vaulty.sock")
        );
    }

    #[test]
    fn resolves_xdg_defaults_on_macos_and_linux() {
        let env = env_from(&[("HOME", "/Users/theo"), ("USER", "theo")]);
        let paths = VaultyPaths::resolve_with(Platform::MacOs, env).unwrap();
        assert_eq!(
            paths.config_dir,
            PathBuf::from("/Users/theo/.config/vaulty")
        );
        assert_eq!(
            paths.state_dir,
            PathBuf::from("/Users/theo/.local/state/vaulty")
        );

        let env_xdg = env_from(&[
            ("HOME", "/home/theo"),
            ("XDG_CONFIG_HOME", "/xdg/cfg"),
            ("XDG_STATE_HOME", "/xdg/state"),
            ("USER", "theo"),
        ]);
        let paths_xdg = VaultyPaths::resolve_with(Platform::Linux, env_xdg).unwrap();
        assert_eq!(paths_xdg.config_dir, PathBuf::from("/xdg/cfg/vaulty"));
        assert_eq!(paths_xdg.state_dir, PathBuf::from("/xdg/state/vaulty"));
    }

    #[test]
    fn resolves_windows_appdata_and_named_pipe() {
        let env = env_from(&[
            ("APPDATA", r"C:\Users\theo\AppData\Roaming"),
            ("LOCALAPPDATA", r"C:\Users\theo\AppData\Local"),
            ("USERNAME", "Theo User!"),
        ]);
        let paths = VaultyPaths::resolve_with(Platform::Windows, env).unwrap();
        assert_eq!(
            paths.config_dir,
            PathBuf::from(r"C:\Users\theo\AppData\Roaming").join("vaulty")
        );
        assert_eq!(
            paths.state_dir,
            PathBuf::from(r"C:\Users\theo\AppData\Local").join("vaulty")
        );
        assert_eq!(paths.ipc_endpoint(), r"\\.\pipe\vaulty-Theo_User_");
    }

    #[test]
    fn ensure_dirs_and_atomic_write_set_strict_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().to_string_lossy().to_string();
        let env = env_from(&[("VAULTY_HOME", &home), ("USER", "tester")]);
        let paths = VaultyPaths::resolve_with(Platform::current(), env).unwrap();

        paths.ensure_dirs().unwrap();
        assert!(paths.config_dir.is_dir());
        assert!(paths.backups_dir().is_dir());
        assert!(paths.mcp_packages_dir().is_dir());
        assert!(paths.logs_dir().is_dir());
        assert_eq!(
            paths.mcp_package_dir("github"),
            paths.state_dir.join("mcp-packages").join("github")
        );

        let target = paths.config_file();
        write_atomic_secure(&target, b"version = 1\n").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"version = 1\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&paths.config_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let file_mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }
    }

    #[test]
    fn write_atomic_secure_preserves_existing_parent_dir_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let shared_dir = tmp.path().join("shared");
        fs::create_dir(&shared_dir).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&shared_dir, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let target = shared_dir.join("client.json");
        write_atomic_secure(&target, b"{}").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"{}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&shared_dir).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o755);
            assert_eq!(file_mode, 0o600);
        }

        // Bare relative filename must resolve its parent to "." rather than fail.
        assert_eq!(parent_dir(Path::new("foo.toml")).unwrap(), Path::new("."));
        assert!(parent_dir(Path::new("/")).is_err());

        // Missing parent directory is still created with 0700.
        let nested_dir = shared_dir.join("new_sub");
        let nested_file = nested_dir.join("secret.toml");
        write_atomic_secure(&nested_file, b"ok").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&shared_dir).unwrap().permissions().mode() & 0o777,
                0o755
            );
            assert_eq!(
                fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(&nested_file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}
