//! Atomic `0600` local persistence under `~/Library/Application Support/Codync Solo Tauri/`.
//!
//! Stores the Ed25519 device key in a `0600` file (never touching the legacy Login Keychain so
//! rebuilds and re-signs never trigger macOS Keychain prompts), alongside paired direct computers
//! and simple client preferences.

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

const APP_DATA_FOLDER: &str = "Codync Solo Tauri";
const KEY_FILE: &str = "direct-device-key.bin";
const COMPUTERS_FILE: &str = "direct-computers.json";
const PREFS_FILE: &str = "prefs.json";
const KEY_PREFIX_RAW: &[u8] = b"RAW:";

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ClientPrefs {
    #[serde(default = "default_appearance")]
    pub appearance: String,
    #[serde(default)]
    pub system_notifications: bool,
}

fn default_appearance() -> String {
    "system".to_string()
}

impl Default for ClientPrefs {
    fn default() -> Self {
        Self {
            appearance: default_appearance(),
            system_notifications: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Storage {
    dir: PathBuf,
}

impl Storage {
    pub fn default_app_storage() -> Result<Self> {
        let base = dirs::data_dir()
            .ok_or_else(|| anyhow!("Could not locate Application Support directory"))?;
        Ok(Self {
            dir: base.join(APP_DATA_FOLDER),
        })
    }

    #[cfg(test)]
    pub fn in_dir(dir: PathBuf) -> Self {
        Self { dir }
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
        serde_json::from_str::<ClientPrefs>(&raw).unwrap_or_default()
    }

    pub fn save_prefs(&self, prefs: &ClientPrefs) -> Result<()> {
        let json = serde_json::to_vec_pretty(prefs)?;
        self.atomic_write_private(&self.prefs_path(), &json)
    }

    pub fn reset_all(&self) -> Result<()> {
        if self.dir.exists() {
            fs::remove_dir_all(&self.dir)?;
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
            "codync-solo-tauri-storage-test-{}",
            uuid::Uuid::new_v4()
        ));
        Storage::in_dir(dir)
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
        let comp = DirectComputer {
            id: "cid-1".into(),
            name: "Mac Mini".into(),
            sign_key: "sk-1".into(),
            box_key: None,
            urls: vec!["192.168.1.5:19222".into(), "http://192.168.1.5:19222".into()],
            device: Some("macmini".into()),
            color: None,
            paired_at: 12345,
        };
        storage.save_computers(&[comp]).unwrap();
        let loaded = storage.load_computers();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].urls, vec!["http://192.168.1.5:19222"]);

        let prefs = ClientPrefs {
            appearance: "dark".into(),
            system_notifications: true,
        };
        storage.save_prefs(&prefs).unwrap();
        assert_eq!(storage.load_prefs(), prefs);

        storage.reset_all().unwrap();
    }
}
