//! In-memory store for shared PDF previews served over the `codync-preview://<id>` custom URI scheme.
//!
//! Mirrors `apps/desktop/src/main/previews.ts`: each preview is served from an origin separate
//! from the app's, typed strictly as `application/pdf`, kept in memory only while its sheet is
//! open, and cleared on page hide / reload / exit.

use crate::artifacts::is_valid_artifact_id;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

pub const PREVIEW_SCHEME: &str = "codync-preview";
const MAX_KEPT: usize = 16;
const MAX_PREVIEW_BYTES: usize = 100 * 1024 * 1024;
const PDF_MAGIC: &[u8; 5] = b"%PDF-";

#[derive(Clone, Default)]
pub struct PreviewStore {
    entries: Arc<Mutex<VecDeque<(String, Vec<u8>)>>>,
}

impl PreviewStore {
    pub fn show_base64(&self, id: &str, pdf_base64: &str) -> Result<String, String> {
        if !is_valid_artifact_id(id) {
            return Err("Invalid preview id".to_string());
        }
        let pdf = STANDARD
            .decode(pdf_base64)
            .map_err(|_| "Invalid preview base64".to_string())?;
        if pdf.len() > MAX_PREVIEW_BYTES {
            return Err("Preview exceeds size limit".to_string());
        }
        if !pdf.starts_with(PDF_MAGIC) {
            return Err("Invalid PDF preview".to_string());
        }
        self.insert(id.to_string(), pdf);
        Ok(format!("{PREVIEW_SCHEME}://{id}"))
    }

    pub fn insert(&self, id: String, pdf: Vec<u8>) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|(existing_id, _)| existing_id != &id);
        guard.push_back((id, pdf));
        while guard.len() > MAX_KEPT {
            guard.pop_front();
        }
    }

    pub fn hide(&self, id: &str) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|(existing_id, _)| existing_id != id);
    }

    pub fn clear(&self) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }

    pub fn is_active(&self) -> bool {
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        !guard.is_empty()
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_id_pdf_magic_and_tracks_active_lifecycle() {
        let store = PreviewStore::default();
        assert!(!store.is_active());

        let valid_id = "00000000-0000-4000-8000-000000000001";
        let valid_pdf_b64 = STANDARD.encode(b"%PDF-1.4\n%%EOF");
        let not_pdf_b64 = STANDARD.encode(b"<html>nope</html>");

        assert!(store.show_base64("../bad", &valid_pdf_b64).is_err());
        assert!(store.show_base64(valid_id, "not-valid-base64!!!").is_err());
        assert!(store.show_base64(valid_id, &not_pdf_b64).is_err());
        assert!(!store.is_active());

        let url = store.show_base64(valid_id, &valid_pdf_b64).unwrap();
        assert_eq!(url, format!("codync-preview://{valid_id}"));
        assert!(store.is_active());
        assert_eq!(store.get(valid_id), Some(b"%PDF-1.4\n%%EOF".to_vec()));

        store.hide(valid_id);
        assert!(!store.is_active());
        assert!(store.get(valid_id).is_none());
    }

    #[test]
    fn evicts_oldest_preview_past_limit_and_clears_all() {
        let store = PreviewStore::default();
        for i in 0..(MAX_KEPT + 3) {
            let id = format!("00000000-0000-4000-8000-{i:012x}");
            store.insert(id, format!("%PDF-1.4 {i}").into_bytes());
        }
        assert!(store.get("00000000-0000-4000-8000-000000000000").is_none());
        assert_eq!(
            store.get(&format!("00000000-0000-4000-8000-{:012x}", MAX_KEPT + 2)),
            Some(format!("%PDF-1.4 {}", MAX_KEPT + 2).into_bytes())
        );

        store.clear();
        assert!(!store.is_active());
    }
}
