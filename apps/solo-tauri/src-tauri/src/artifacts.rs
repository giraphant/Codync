//! In-memory LRU store for bot HTML artifacts served over the `codync-artifact://<id>/` custom URI scheme.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use std::collections::VecDeque;
use std::fs;
use std::sync::{Arc, Mutex};

const MAX_KEPT: usize = 50;
const MAX_ARTIFACT_BYTES: usize = 32 * 1024 * 1024;

pub fn is_valid_artifact_id(id: &str) -> bool {
    id.len() == 36
        && id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'-'))
}

#[derive(Clone, Default)]
pub struct ArtifactStore {
    entries: Arc<Mutex<VecDeque<(String, Vec<u8>)>>>,
}

impl ArtifactStore {
    pub fn show_base64(&self, id: &str, html_base64: &str) -> Result<(), String> {
        if !is_valid_artifact_id(id) {
            return Err("Invalid artifact id".to_string());
        }
        let html = STANDARD
            .decode(html_base64)
            .map_err(|_| "Invalid artifact base64".to_string())?;
        if html.len() > MAX_ARTIFACT_BYTES {
            return Err("Artifact exceeds size limit".to_string());
        }
        self.insert(id.to_string(), html);
        Ok(())
    }

    pub fn insert(&self, id: String, html: Vec<u8>) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|(existing_id, _)| existing_id != &id);
        guard.push_back((id, html));
        while guard.len() > MAX_KEPT {
            guard.pop_front();
        }
    }

    pub fn get(&self, id: &str) -> Option<Vec<u8>> {
        if !is_valid_artifact_id(id) {
            return None;
        }
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .rev()
            .find(|(existing_id, _)| existing_id == id)
            .map(|(_, bytes)| bytes.clone())
    }

    pub fn write_temp_html(&self, id: &str, html_base64: &str) -> Result<std::path::PathBuf, String> {
        if !is_valid_artifact_id(id) {
            return Err("Invalid artifact id".to_string());
        }
        let html = STANDARD
            .decode(html_base64)
            .map_err(|_| "Invalid artifact base64".to_string())?;
        if html.len() > MAX_ARTIFACT_BYTES {
            return Err("Artifact exceeds size limit".to_string());
        }
        let dir = std::env::temp_dir().join("codync-artifacts");
        fs::create_dir_all(&dir).map_err(|e| format!("Failed to prepare temp directory: {e}"))?;
        let path = dir.join(format!("{id}.html"));
        fs::write(&path, &html).map_err(|e| format!("Failed to write artifact file: {e}"))?;
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_id_and_evicts_lru_past_limit() {
        let store = ArtifactStore::default();
        assert!(store.show_base64("../bad", "PGgxPmhpPC9oMT4=").is_err());

        for i in 0..(MAX_KEPT + 5) {
            let id = format!("00000000-0000-4000-8000-{i:012x}");
            store.insert(id, format!("<h1>{i}</h1>").into_bytes());
        }
        assert!(store.get("00000000-0000-4000-8000-000000000000").is_none());
        assert_eq!(
            store.get(&format!("00000000-0000-4000-8000-{:012x}", MAX_KEPT + 4)),
            Some(format!("<h1>{}</h1>", MAX_KEPT + 4).into_bytes())
        );
    }
}
