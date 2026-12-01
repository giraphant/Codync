//! Native file save sink (SHA-256 verified atomic rename), file pickers, and macOS clipboard helpers.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;
use uuid::Uuid;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

pub const FILE_CHUNK_SIZE: usize = 384 * 1024;
pub const FILE_LIMIT: usize = 100 * 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedFileMeta {
    pub name: String,
    pub size: usize,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WirePickedFile {
    pub name: String,
    pub data_base64: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub oversized: bool,
}

pub fn validate_shared_file(meta: &SharedFileMeta) -> Result<(), String> {
    if meta.size > FILE_LIMIT
        || meta.sha256.len() != 64
        || !meta
            .sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("Invalid file metadata".to_string());
    }
    if meta.name.is_empty()
        || meta.name.len() > 200
        || meta.name == "."
        || meta.name == ".."
        || meta
            .name
            .bytes()
            .any(|b| b == b'/' || b == b'\\' || b < 0x20 || b == 0x7f)
    {
        return Err("Invalid filename".to_string());
    }
    Ok(())
}

pub fn safe_save_name(name: &str) -> String {
    let mut portable: String = name
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '|' | '?' | '*' => '_',
            _ => c,
        })
        .collect();
    while portable.ends_with('.') || portable.ends_with(' ') {
        portable.pop();
    }
    if portable.is_empty() {
        "file-download".to_string()
    } else {
        portable
    }
}

struct FileSink {
    file: Option<File>,
    partial: PathBuf,
    destination: PathBuf,
    meta: SharedFileMeta,
    hasher: Sha256,
    offset: usize,
    closed: bool,
}

impl FileSink {
    fn create(destination: PathBuf, meta: SharedFileMeta, id: &str) -> Result<Self, String> {
        validate_shared_file(&meta)?;
        let partial = PathBuf::from(format!("{}.{id}.codync-partial", destination.display()));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let file = opts
            .open(&partial)
            .map_err(|e| format!("Could not open download file: {e}"))?;
        Ok(Self {
            file: Some(file),
            partial,
            destination,
            meta,
            hasher: Sha256::new(),
            offset: 0,
            closed: false,
        })
    }

    fn write(&mut self, offset: usize, bytes: &[u8]) -> Result<(), String> {
        let expected_len = FILE_CHUNK_SIZE.min(self.meta.size.saturating_sub(offset));
        if self.closed || offset != self.offset || bytes.len() != expected_len {
            return Err("Invalid file chunk".to_string());
        }
        let Some(file) = self.file.as_mut() else {
            return Err("Download cancelled".to_string());
        };
        file.write_all(bytes)
            .map_err(|e| format!("Could not write file: {e}"))?;
        self.hasher.update(bytes);
        self.offset += bytes.len();
        Ok(())
    }

    fn finish(&mut self) -> Result<(), String> {
        if self.closed {
            return Err("Download cancelled".to_string());
        }
        if self.offset != self.meta.size {
            return Err("File integrity check failed; retry the download".to_string());
        }
        let digest = self.hasher.clone().finalize();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        if hex != self.meta.sha256 {
            return Err("File integrity check failed; retry the download".to_string());
        }
        if let Some(file) = self.file.take() {
            file.sync_all()
                .map_err(|e| format!("Could not flush file: {e}"))?;
            drop(file);
        }
        fs::rename(&self.partial, &self.destination)
            .map_err(|e| format!("Could not finalize saved file: {e}"))?;
        self.closed = true;
        Ok(())
    }

    fn cancel(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.file = None;
        let _ = fs::remove_file(&self.partial);
    }
}

#[derive(Clone, Default)]
pub struct FileSaveManager {
    saves: Arc<Mutex<HashMap<String, FileSink>>>,
}

impl FileSaveManager {
    pub async fn begin(&self, destination: PathBuf, meta: SharedFileMeta) -> Result<String, String> {
        let id = Uuid::new_v4().to_string();
        let sink = FileSink::create(destination, meta, &id)?;
        let mut g = self.saves.lock().await;
        g.insert(id.clone(), sink);
        Ok(id)
    }

    pub async fn write(&self, id: &str, offset: usize, data_base64: &str) -> Result<(), String> {
        let bytes = STANDARD
            .decode(data_base64)
            .map_err(|_| "Invalid base64 chunk".to_string())?;
        let mut g = self.saves.lock().await;
        let Some(sink) = g.get_mut(id) else {
            return Err("Unknown download".to_string());
        };
        if let Err(err) = sink.write(offset, &bytes) {
            if let Some(mut removed) = g.remove(id) {
                removed.cancel();
            }
            return Err(err);
        }
        Ok(())
    }

    pub async fn finish(&self, id: &str) -> Result<(), String> {
        let mut g = self.saves.lock().await;
        let Some(mut sink) = g.remove(id) else {
            return Err("Unknown download".to_string());
        };
        let res = sink.finish();
        if res.is_err() {
            sink.cancel();
        }
        res
    }

    pub async fn cancel(&self, id: &str) {
        let mut g = self.saves.lock().await;
        if let Some(mut sink) = g.remove(id) {
            sink.cancel();
        }
    }

    pub async fn cancel_all(&self) {
        let mut g = self.saves.lock().await;
        for (_, mut sink) in g.drain() {
            sink.cancel();
        }
    }
}

pub fn read_picked_paths(paths: Vec<PathBuf>) -> Vec<WirePickedFile> {
    let mut out = Vec::new();
    for path in paths {
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file")
            .to_string();
        if meta.len() as usize > FILE_LIMIT {
            out.push(WirePickedFile {
                name,
                data_base64: String::new(),
                oversized: true,
            });
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        out.push(WirePickedFile {
            name,
            data_base64: STANDARD.encode(&bytes),
            oversized: false,
        });
    }
    out
}

/// Copies UTF-8 text to the macOS clipboard via `pbcopy`.
pub fn copy_text_native(text: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        use std::process::{Command, Stdio};
        let mut child = Command::new("/usr/bin/pbcopy")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("pbcopy failed: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(text.as_bytes());
        }
        let status = child.wait().map_err(|e| format!("pbcopy wait failed: {e}"))?;
        if !status.success() {
            return Err("pbcopy exited with error".to_string());
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = text;
        Err("Clipboard helper only implemented for macOS".to_string())
    }
}

/// Reads copied Finder files or raw PNG/JPEG image data from macOS `NSPasteboard` (using JXA so
/// we need zero extra Objective-C crates and never touch clipboard text).
pub fn read_clipboard_files_native() -> Vec<WirePickedFile> {
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;
        let script = r#"
ObjC.import('AppKit');
ObjC.import('Foundation');
const pb = $.NSPasteboard.generalPasteboard;
const classes = $.NSArray.arrayWithObject($.NSURL);
const opts = $.NSDictionary.dictionaryWithObjectForKey(true, $.NSPasteboardURLReadingFileURLsOnlyKey);
const urls = pb.readObjectsForClassesOptions(classes, opts);
const paths = [];
if (urls && urls.count > 0) {
  for (let i = 0; i < urls.count; i++) {
    const p = ObjC.unwrap(urls.objectAtIndex(i).path);
    if (p) paths.push(p);
  }
}
if (paths.length > 0) {
  JSON.stringify({ kind: 'paths', paths });
} else {
  const hasPlain = pb.stringForType($.NSPasteboardTypeString) !== null && ObjC.unwrap(pb.stringForType($.NSPasteboardTypeString)) !== undefined;
  let data = pb.dataForType($.NSPasteboardTypePNG);
  let ext = 'png';
  if (!data || data.length === 0) {
    data = pb.dataForType('public.jpeg');
    ext = 'jpg';
  }
  if (!hasPlain && data && data.length > 0) {
    const b64 = ObjC.unwrap(data.base64EncodedStringWithOptions(0));
    JSON.stringify({ kind: 'image', ext, b64 });
  } else {
    JSON.stringify({ kind: 'none' });
  }
}
"#;
        let Ok(output) = Command::new("/usr/bin/osascript")
            .args(["-l", "JavaScript", "-e", script])
            .output()
        else {
            return Vec::new();
        };
        if !output.status.success() {
            return Vec::new();
        }
        let Ok(stdout) = String::from_utf8(output.stdout) else {
            return Vec::new();
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(stdout.trim()) else {
            return Vec::new();
        };
        match val.get("kind").and_then(|v| v.as_str()) {
            Some("paths") => {
                let paths: Vec<PathBuf> = val
                    .get("paths")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|p| p.as_str().map(PathBuf::from))
                            .collect()
                    })
                    .unwrap_or_default();
                read_picked_paths(paths)
            }
            Some("image") => {
                let ext = val.get("ext").and_then(|v| v.as_str()).unwrap_or("png");
                let Some(b64) = val.get("b64").and_then(|v| v.as_str()) else {
                    return Vec::new();
                };
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                vec![WirePickedFile {
                    name: format!("pasted-{ts}.{ext}"),
                    data_base64: b64.to_string(),
                    oversized: false,
                }]
            }
            _ => Vec::new(),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn file_sink_verifies_sha256_and_renames_atomically() {
        let dir = std::env::temp_dir().join(format!("codync-solo-tauri-file-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("hello.txt");
        let content = b"Hello verified download!";
        let digest: String = Sha256::digest(content)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let mgr = FileSaveManager::default();
        let id = mgr
            .begin(
                dest.clone(),
                SharedFileMeta {
                    name: "hello.txt".into(),
                    size: content.len(),
                    sha256: digest,
                },
            )
            .await
            .unwrap();
        mgr.write(&id, 0, &STANDARD.encode(content)).await.unwrap();
        mgr.finish(&id).await.unwrap();

        assert_eq!(fs::read(&dest).unwrap(), content);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn file_sink_rejects_bad_sha256_and_cleans_up_partial() {
        let dir = std::env::temp_dir().join(format!("codync-solo-tauri-file-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("bad.txt");
        let content = b"tampered";

        let mgr = FileSaveManager::default();
        let id = mgr
            .begin(
                dest.clone(),
                SharedFileMeta {
                    name: "bad.txt".into(),
                    size: content.len(),
                    sha256: "0".repeat(64),
                },
            )
            .await
            .unwrap();
        mgr.write(&id, 0, &STANDARD.encode(content)).await.unwrap();
        assert!(mgr.finish(&id).await.is_err());
        assert!(!dest.exists());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
