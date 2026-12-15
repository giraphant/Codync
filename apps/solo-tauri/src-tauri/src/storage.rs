//! Atomic `0600` local persistence under `~/Library/Application Support/Codync Solo/direct/`.
//!
//! Stores the Ed25519 device key in a `0600` file (never touching the legacy Login Keychain so
//! rebuilds and re-signs never trigger macOS Keychain prompts), alongside paired direct computers
//! and simple client preferences.
//!
//! Uses a dedicated `direct/` subdirectory so any legacy Electron `Codync Solo` files sitting
//! directly in `~/Library/Application Support/Codync Solo/` are never touched or parsed, while
//! automatically migrating once from `~/Library/Application Support/Codync Solo Tauri/` on upgrade.

use crate::crypto::{b64url, unb64url_n, DeviceKey};
use crate::pairing::{normalize_direct_urls, DirectComputer};
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroize;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

const APP_DATA_FOLDER: &str = "Codync Solo";
const DIRECT_SUBDIR: &str = "direct";
const LEGACY_TAURI_FOLDER: &str = "Codync Solo Tauri";
const KEY_FILE: &str = "direct-device-key.bin";
const COMPUTERS_FILE: &str = "direct-computers.json";
const PREFS_FILE: &str = "prefs.json";
const MIGRATED_FILES: [&str; 3] = [KEY_FILE, COMPUTERS_FILE, PREFS_FILE];
const MIGRATION_STAGE_PREFIX: &str = ".direct-migrate.";
const MIGRATION_STAGE_SUFFIX: &str = ".tmp";
const KEY_PREFIX_RAW: &[u8] = b"RAW:";

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn parse_notification_level(raw: &str) -> &'static str {
    match raw {
        "all" => "all",
        "important" => "important",
        "needed" => "needed",
        _ => "off",
    }
}

/// Whether an alert should show at this device's notification level (mirrors `shared/alerts.ts`).
/// A host from before notification levels omits `rings`, in which case any non-`off` level shows it.
pub fn alert_shows(level: &str, rings: Option<&[String]>) -> bool {
    let normalized = parse_notification_level(level);
    if normalized == "off" {
        return false;
    }
    match rings {
        None => true,
        Some(list) => list.iter().any(|r| r == normalized),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ClientPrefs {
    #[serde(default = "default_appearance")]
    pub appearance: String,
    #[serde(default = "default_notification_level")]
    pub notification_level: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawClientPrefs {
    #[serde(default = "default_appearance")]
    appearance: String,
    #[serde(default)]
    notification_level: Option<String>,
    /// Legacy boolean preference from Solo <= 2.60.0 (`true` migrates to `"all"`).
    #[serde(default)]
    system_notifications: Option<bool>,
}

fn default_appearance() -> String {
    "system".to_string()
}

fn default_notification_level() -> String {
    "off".to_string()
}

impl Default for ClientPrefs {
    fn default() -> Self {
        Self {
            appearance: default_appearance(),
            notification_level: default_notification_level(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Storage {
    dir: PathBuf,
    legacy_dir: Option<PathBuf>,
}

impl Storage {
    pub fn default_app_storage() -> Result<Self> {
        let base = dirs::data_dir()
            .ok_or_else(|| anyhow!("Could not locate Application Support directory"))?;
        let storage = Self::with_legacy_dir(
            base.join(APP_DATA_FOLDER).join(DIRECT_SUBDIR),
            base.join(LEGACY_TAURI_FOLDER),
        );
        if let Err(err) = storage.migrate_from_legacy_if_needed() {
            eprintln!("[codync-solo] legacy storage migration skipped due to error: {err}");
        }
        Ok(storage)
    }

    pub fn with_legacy_dir(dir: PathBuf, legacy_dir: PathBuf) -> Self {
        Self {
            dir,
            legacy_dir: Some(legacy_dir),
        }
    }

    #[cfg(test)]
    pub fn in_dir(dir: PathBuf) -> Self {
        Self {
            dir,
            legacy_dir: None,
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn key_path(&self) -> PathBuf {
        self.dir.join(KEY_FILE)
    }

    fn computers_path(&self) -> PathBuf {
        self.dir.join(COMPUTERS_FILE)
    }

    fn prefs_path(&self) -> PathBuf {
        self.dir.join(PREFS_FILE)
    }

    fn cleanup_abandoned_migration_dirs(parent: &Path) {
        let Ok(meta) = fs::symlink_metadata(parent) else {
            return;
        };
        if !meta.file_type().is_dir() {
            return;
        }
        let Ok(entries) = fs::read_dir(parent) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.starts_with(MIGRATION_STAGE_PREFIX)
                && name_str.ends_with(MIGRATION_STAGE_SUFFIX)
            {
                let path = entry.path();
                if fs::symlink_metadata(&path)
                    .map(|m| m.file_type().is_dir())
                    .unwrap_or(false)
                {
                    let _ = fs::remove_dir_all(&path);
                }
            }
        }
    }

    /// Performs a one-time atomic copy of known Direct Channel files from the legacy
    /// `Codync Solo Tauri` directory into `Codync Solo/direct` with `0700`/`0600` permissions.
    ///
    /// Returns `Ok(true)` if files were migrated, `Ok(false)` if no migration was needed.
    /// Never follows symlinks and never touches sibling files in `Codync Solo/` (such as old
    /// Electron `direct-device-key.bin` / `direct-computers.json`).
    pub fn migrate_from_legacy_if_needed(&self) -> Result<bool> {
        if let Some(parent) = self.dir.parent() {
            Self::cleanup_abandoned_migration_dirs(parent);
        }

        let Some(legacy_dir) = &self.legacy_dir else {
            return Ok(false);
        };
        match fs::symlink_metadata(&self.dir) {
            Ok(meta) if meta.file_type().is_dir() => return Ok(false),
            Ok(_) => {
                return Err(anyhow!(
                    "storage path {} is not a real directory",
                    self.dir.display()
                ));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to inspect storage path {}", self.dir.display())
                });
            }
        }

        let legacy_meta = match fs::symlink_metadata(legacy_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to inspect legacy storage {}", legacy_dir.display())
                });
            }
        };
        if !legacy_meta.file_type().is_dir() {
            return Ok(false);
        }

        let mut present_files: Vec<&str> = Vec::new();
        for name in MIGRATED_FILES {
            let path = legacy_dir.join(name);
            match fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_file() => present_files.push(name),
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("failed to inspect legacy file {}", path.display())
                    });
                }
            }
        }
        if present_files.is_empty() {
            return Ok(false);
        }

        let parent = self
            .dir
            .parent()
            .ok_or_else(|| anyhow!("storage directory has no parent"))?;
        if !parent.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            builder.mode(0o700);
            builder.create(parent).with_context(|| {
                format!("failed to create parent directory {}", parent.display())
            })?;
        }

        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let staging = parent.join(format!(
            "{MIGRATION_STAGE_PREFIX}{}.{seq}{MIGRATION_STAGE_SUFFIX}",
            std::process::id()
        ));
        let mut stage_builder = fs::DirBuilder::new();
        #[cfg(unix)]
        stage_builder.mode(0o700);
        stage_builder.create(&staging).with_context(|| {
            format!(
                "failed to create migration staging directory {}",
                staging.display()
            )
        })?;

        let result = (|| -> Result<bool> {
            for name in present_files {
                let src = legacy_dir.join(name);
                let dst = staging.join(name);
                let mut bytes = fs::read(&src).with_context(|| {
                    format!("failed to read legacy storage file {}", src.display())
                })?;

                let mut opts = OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                opts.mode(0o600);

                let write_res = (|| -> Result<()> {
                    let mut file = opts.open(&dst).with_context(|| {
                        format!("failed to create migrated file {}", dst.display())
                    })?;
                    file.write_all(&bytes)?;
                    file.sync_all()?;
                    Ok(())
                })();
                bytes.zeroize();
                write_res?;
            }

            match fs::rename(&staging, &self.dir) {
                Ok(()) => Ok(true),
                Err(_)
                    if fs::symlink_metadata(&self.dir)
                        .map(|m| m.file_type().is_dir())
                        .unwrap_or(false) =>
                {
                    Ok(false)
                }
                Err(err) => Err(err).with_context(|| {
                    format!(
                        "failed to finalize migrated storage directory {}",
                        self.dir.display()
                    )
                }),
            }
        })();

        if staging.exists() {
            let _ = fs::remove_dir_all(&staging);
        }
        result
    }

    fn ensure_dir(&self) -> Result<()> {
        if self.dir.exists() {
            return Ok(());
        }
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder
            .create(&self.dir)
            .with_context(|| format!("failed to create data directory {}", self.dir.display()))
    }

    fn atomic_write_private(&self, target: &Path, bytes: &[u8]) -> Result<()> {
        self.ensure_dir()?;
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let file_name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("data");
        let tmp = self
            .dir
            .join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);

        let write_result = (|| -> Result<()> {
            let mut file = opts
                .open(&tmp)
                .with_context(|| format!("failed to create temp file {}", tmp.display()))?;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, target)?;
            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        write_result
    }

    /// Loads the persisted Ed25519 device key or generates and atomically persists a new one.
    /// Never overwrites an existing unreadable or corrupt key file.
    pub fn load_or_create_device_key(&self) -> Result<DeviceKey> {
        let path = self.key_path();
        match fs::read(&path) {
            Ok(bytes) => {
                let raw_b64 = if bytes.starts_with(KEY_PREFIX_RAW) {
                    std::str::from_utf8(&bytes[KEY_PREFIX_RAW.len()..])
                        .map_err(|_| anyhow!("Saved device key is corrupted."))?
                } else {
                    std::str::from_utf8(&bytes)
                        .map_err(|_| anyhow!("Saved device key could not be decoded."))?
                };
                let mut seed = unb64url_n::<32>(raw_b64.trim())
                    .map_err(|_| anyhow!("Saved device key has invalid length or encoding."))?;
                let key = DeviceKey::from_seed(seed);
                seed.zeroize();
                Ok(key)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let key = DeviceKey::generate()?;
                let mut seed = key.seed_bytes();
                let mut payload = Vec::with_capacity(KEY_PREFIX_RAW.len() + 43);
                payload.extend_from_slice(KEY_PREFIX_RAW);
                payload.extend_from_slice(b64url(&seed).as_bytes());
                seed.zeroize();
                let res = self.atomic_write_private(&path, &payload);
                payload.zeroize();
                res?;
                Ok(key)
            }
            Err(err) => Err(anyhow!(
                "Couldn't read the device pairing key ({err}). Check file permissions and try again."
            )),
        }
    }

    pub fn load_computers(&self) -> Vec<DirectComputer> {
        let Ok(raw) = fs::read_to_string(self.computers_path()) else {
            return Vec::new();
        };
        let Ok(mut list) = serde_json::from_str::<Vec<DirectComputer>>(&raw) else {
            return Vec::new();
        };
        list.retain(|c| !c.id.is_empty() && !c.sign_key.is_empty());
        for c in &mut list {
            c.urls = normalize_direct_urls(&c.urls);
        }
        list
    }

    pub fn save_computers(&self, computers: &[DirectComputer]) -> Result<()> {
        let json = serde_json::to_vec_pretty(computers)?;
        self.atomic_write_private(&self.computers_path(), &json)
    }

    pub fn load_prefs(&self) -> ClientPrefs {
        let Ok(raw) = fs::read_to_string(self.prefs_path()) else {
            return ClientPrefs::default();
        };
        let Ok(parsed) = serde_json::from_str::<RawClientPrefs>(&raw) else {
            return ClientPrefs::default();
        };
        let notification_level = match parsed.notification_level {
            Some(level) => parse_notification_level(&level).to_string(),
            None => match parsed.system_notifications {
                Some(true) => "all".to_string(),
                _ => "off".to_string(),
            },
        };
        ClientPrefs {
            appearance: parsed.appearance,
            notification_level,
        }
    }

    pub fn save_prefs(&self, prefs: &ClientPrefs) -> Result<()> {
        let json = serde_json::to_vec_pretty(prefs)?;
        self.atomic_write_private(&self.prefs_path(), &json)
    }

    pub fn reset_all(&self) -> Result<()> {
        if let Some(parent) = self.dir.parent() {
            Self::cleanup_abandoned_migration_dirs(parent);
        }
        // Clean legacy migration sources BEFORE removing `self.dir` so an interrupted reset
        // can never resurrect old pairings on the next launch.
        if let Some(legacy_dir) = &self.legacy_dir {
            match fs::symlink_metadata(legacy_dir) {
                Ok(meta) if meta.file_type().is_dir() => {
                    for name in MIGRATED_FILES {
                        let path = legacy_dir.join(name);
                        match fs::symlink_metadata(&path) {
                            Ok(file_meta) if file_meta.file_type().is_file() => {
                                if let Err(err) = fs::remove_file(&path) {
                                    if err.kind() != std::io::ErrorKind::NotFound {
                                        return Err(err.into());
                                    }
                                }
                            }
                            Ok(_) => {}
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                            Err(err) => return Err(err.into()),
                        }
                    }
                    let _ = fs::remove_dir(legacy_dir);
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }
        match fs::symlink_metadata(&self.dir) {
            Ok(meta) if meta.file_type().is_dir() => fs::remove_dir_all(&self.dir)?,
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    fn temp_storage() -> Storage {
        let dir = std::env::temp_dir().join(format!(
            "codync-solo-storage-test-{}",
            uuid::Uuid::new_v4()
        ));
        Storage::in_dir(dir)
    }

    fn sample_computer(id: &str, name: &str) -> DirectComputer {
        DirectComputer {
            id: id.into(),
            name: name.into(),
            sign_key: "sk-1".into(),
            box_key: None,
            urls: vec![
                "192.168.1.5:19222".into(),
                "http://192.168.1.5:19222".into(),
            ],
            device: Some("macmini".into()),
            color: None,
            paired_at: 12345,
        }
    }

    #[test]
    fn persists_device_key_atomically_with_0600_and_never_overwrites_corrupt_file() {
        let storage = temp_storage();
        let k1 = storage.load_or_create_device_key().unwrap();
        let k2 = storage.load_or_create_device_key().unwrap();
        assert_eq!(k1.public_bytes(), k2.public_bytes());

        #[cfg(unix)]
        {
            let mode = fs::metadata(storage.key_path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Corrupt the key file; loading must fail rather than silently generating a new identity.
        fs::write(storage.key_path(), b"RAW:not-valid").unwrap();
        assert!(storage.load_or_create_device_key().is_err());

        storage.reset_all().unwrap();
    }

    #[test]
    fn persists_computers_and_prefs_with_0600() {
        let storage = temp_storage();
        storage
            .save_computers(&[sample_computer("cid-1", "Mac Mini")])
            .unwrap();
        let loaded = storage.load_computers();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].urls, vec!["http://192.168.1.5:19222"]);

        let prefs = ClientPrefs {
            appearance: "dark".into(),
            notification_level: "important".into(),
        };
        storage.save_prefs(&prefs).unwrap();
        assert_eq!(storage.load_prefs(), prefs);

        // Legacy boolean `systemNotifications` migrates cleanly (`true` -> `"all"`, `false` -> `"off"`).
        fs::write(
            storage.prefs_path(),
            br#"{"appearance":"dark","systemNotifications":true}"#,
        )
        .unwrap();
        assert_eq!(
            storage.load_prefs(),
            ClientPrefs {
                appearance: "dark".into(),
                notification_level: "all".into(),
            }
        );

        fs::write(
            storage.prefs_path(),
            br#"{"appearance":"light","systemNotifications":false}"#,
        )
        .unwrap();
        assert_eq!(
            storage.load_prefs(),
            ClientPrefs {
                appearance: "light".into(),
                notification_level: "off".into(),
            }
        );

        storage.reset_all().unwrap();
    }

    #[test]
    fn notification_level_filtering_matches_shared_alerts_rules() {
        assert!(!alert_shows("off", None));
        assert!(!alert_shows("off", Some(&["all".to_string()])));
        assert!(alert_shows("all", None));
        assert!(alert_shows("important", None));
        assert!(alert_shows("needed", None));

        let important = vec!["all".to_string(), "important".to_string()];
        assert!(alert_shows("all", Some(&important)));
        assert!(alert_shows("important", Some(&important)));
        assert!(!alert_shows("needed", Some(&important)));

        let silent: Vec<String> = Vec::new();
        assert!(!alert_shows("all", Some(&silent)));
    }

    #[test]
    fn migrates_legacy_tauri_storage_with_0600_and_isolates_electron_files() {
        let base = std::env::temp_dir().join(format!(
            "codync-solo-migration-test-{}",
            uuid::Uuid::new_v4()
        ));
        let electron_dir = base.join(APP_DATA_FOLDER);
        let new_dir = electron_dir.join(DIRECT_SUBDIR);
        let legacy_dir = base.join(LEGACY_TAURI_FOLDER);

        // Populate pre-existing Electron-format files directly inside `Codync Solo/`
        // (including non-UTF-8 safeStorage bytes that would break Tauri if read).
        fs::create_dir_all(&electron_dir).unwrap();
        let electron_key_bytes = b"\x00\xffv10electron-safestorage-ciphertext";
        let electron_computers_json = br#"[{"id":"electron-old","name":"Old Electron"}]"#;
        fs::write(electron_dir.join(KEY_FILE), electron_key_bytes).unwrap();
        fs::write(electron_dir.join(COMPUTERS_FILE), electron_computers_json).unwrap();

        // Populate active legacy Tauri pairing inside `Codync Solo Tauri/`.
        let legacy_storage = Storage::in_dir(legacy_dir.clone());
        let legacy_key = legacy_storage.load_or_create_device_key().unwrap();
        legacy_storage
            .save_computers(&[sample_computer("cid-mini", "Mac Mini")])
            .unwrap();
        let legacy_prefs = ClientPrefs {
            appearance: "dark".into(),
            notification_level: "all".into(),
        };
        legacy_storage.save_prefs(&legacy_prefs).unwrap();

        #[cfg(unix)]
        {
            // Loosen source permissions to verify migration enforces 0600.
            fs::set_permissions(legacy_dir.join(KEY_FILE), fs::Permissions::from_mode(0o644))
                .unwrap();
        }

        // First boot migrates atomically into `Codync Solo/direct/`.
        let storage = Storage::with_legacy_dir(new_dir.clone(), legacy_dir.clone());
        assert_eq!(storage.migrate_from_legacy_if_needed().unwrap(), true);

        let migrated_key = storage.load_or_create_device_key().unwrap();
        assert_eq!(migrated_key.public_bytes(), legacy_key.public_bytes());

        let computers = storage.load_computers();
        assert_eq!(computers.len(), 1);
        assert_eq!(computers[0].id, "cid-mini");
        assert_eq!(computers[0].name, "Mac Mini");
        assert_eq!(storage.load_prefs(), legacy_prefs);

        #[cfg(unix)]
        {
            let dir_mode = fs::metadata(&new_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            for file in MIGRATED_FILES {
                let mode = fs::metadata(new_dir.join(file))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600);
            }
        }

        // Electron sibling files in `Codync Solo/` must be completely untouched.
        assert_eq!(
            fs::read(electron_dir.join(KEY_FILE)).unwrap(),
            electron_key_bytes
        );
        assert_eq!(
            fs::read(electron_dir.join(COMPUTERS_FILE)).unwrap(),
            electron_computers_json
        );

        // Subsequent boot is a no-op and never overwrites newer data.
        storage
            .save_computers(&[sample_computer("cid-updated", "Updated Mini")])
            .unwrap();
        assert_eq!(storage.migrate_from_legacy_if_needed().unwrap(), false);
        assert_eq!(storage.load_computers()[0].id, "cid-updated");

        // Explicit reset wipes both new and legacy direct files so pairing doesn't resurrect,
        // while leaving Electron sibling files untouched.
        storage.reset_all().unwrap();
        assert!(!new_dir.exists());
        assert_eq!(storage.migrate_from_legacy_if_needed().unwrap(), false);
        assert!(storage.load_computers().is_empty());
        assert_eq!(
            fs::read(electron_dir.join(KEY_FILE)).unwrap(),
            electron_key_bytes
        );
        assert_eq!(
            fs::read(electron_dir.join(COMPUTERS_FILE)).unwrap(),
            electron_computers_json
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn skips_migration_when_legacy_dir_is_missing_or_empty() {
        let base = std::env::temp_dir().join(format!(
            "codync-solo-migration-empty-{}",
            uuid::Uuid::new_v4()
        ));
        let new_dir = base.join(APP_DATA_FOLDER).join(DIRECT_SUBDIR);
        let legacy_dir = base.join(LEGACY_TAURI_FOLDER);

        let storage = Storage::with_legacy_dir(new_dir.clone(), legacy_dir.clone());
        assert_eq!(storage.migrate_from_legacy_if_needed().unwrap(), false);
        assert!(!new_dir.exists());

        fs::create_dir_all(&legacy_dir).unwrap();
        assert_eq!(storage.migrate_from_legacy_if_needed().unwrap(), false);
        assert!(!new_dir.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn migration_ignores_symlinks_in_legacy_dir() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!(
            "codync-solo-migration-symlink-{}",
            uuid::Uuid::new_v4()
        ));
        let new_dir = base.join(APP_DATA_FOLDER).join(DIRECT_SUBDIR);
        let legacy_dir = base.join(LEGACY_TAURI_FOLDER);
        let secret_target = base.join("outside-secret.txt");

        fs::create_dir_all(&legacy_dir).unwrap();
        fs::write(&secret_target, b"do-not-copy").unwrap();
        symlink(&secret_target, legacy_dir.join(KEY_FILE)).unwrap();

        let storage = Storage::with_legacy_dir(new_dir.clone(), legacy_dir.clone());
        assert_eq!(storage.migrate_from_legacy_if_needed().unwrap(), false);
        assert!(!new_dir.exists());

        // Reject symlink at the destination `direct/` path as well.
        let parent = new_dir.parent().unwrap();
        fs::create_dir_all(parent).unwrap();
        symlink(&legacy_dir, &new_dir).unwrap();
        assert!(storage.migrate_from_legacy_if_needed().is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cleans_up_abandoned_migration_staging_dirs_on_startup_and_reset() {
        let base = std::env::temp_dir().join(format!(
            "codync-solo-migration-staging-{}",
            uuid::Uuid::new_v4()
        ));
        let parent = base.join(APP_DATA_FOLDER);
        let new_dir = parent.join(DIRECT_SUBDIR);
        let legacy_dir = base.join(LEGACY_TAURI_FOLDER);
        let stale_stage = parent.join(".direct-migrate.99999.0.tmp");

        fs::create_dir_all(&stale_stage).unwrap();
        fs::write(stale_stage.join(KEY_FILE), b"RAW:abandoned").unwrap();

        let storage = Storage::with_legacy_dir(new_dir.clone(), legacy_dir);
        assert_eq!(storage.migrate_from_legacy_if_needed().unwrap(), false);
        assert!(!stale_stage.exists());

        // Re-create stale stage and confirm `reset_all` cleans it up too.
        fs::create_dir_all(&stale_stage).unwrap();
        fs::write(stale_stage.join(KEY_FILE), b"RAW:abandoned").unwrap();
        storage.reset_all().unwrap();
        assert!(!stale_stage.exists());

        let _ = fs::remove_dir_all(&base);
    }
}
