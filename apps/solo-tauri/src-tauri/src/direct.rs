//! Manages paired remote computers, pairing lifecycle, and multiplexed streams over `DirectChannel`.

use crate::channel::{
    default_pair_timeouts, direct_unreachable, pair_direct, ChannelError, DirectChannelConfig,
    DirectChannelHandle, DirectPairParams, SubEvent,
};
use crate::crypto::DeviceKey;
use crate::pairing::{
    merge_direct_urls, normalize_direct_urls, parse_pairing_link, DirectComputer,
    DirectPairingInput,
};
use crate::storage::Storage;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter};
use tokio::sync::{oneshot, Mutex};
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum DirectPairingStatus {
    Idle,
    Connecting {
        name: String,
    },
    #[serde(rename_all = "camelCase")]
    WaitingApproval {
        name: String,
        check_code: String,
    },
    Paired {
        computer: DirectComputer,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectState {
    pub computers: Vec<DirectComputer>,
    pub pairing: DirectPairingStatus,
}

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum WirePairReply {
    Ok { ok: bool, computer: DirectComputer },
    Err { ok: bool, message: String },
}

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum WireCallReply {
    Ok { ok: bool, value: Value },
    Err { ok: bool, error: ChannelError },
}

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectMetaUpdate {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub device: Option<Option<String>>,
    #[serde(default)]
    pub urls: Option<Vec<String>>,
}

struct ActiveStream {
    channel: DirectChannelHandle,
    sub_handle: u64,
    task: tokio::task::JoinHandle<()>,
}

struct InnerState {
    computers: Vec<DirectComputer>,
    pairing: DirectPairingStatus,
    pairing_seq: u64,
    pairing_cancel: Option<oneshot::Sender<()>>,
    device_key: Option<DeviceKey>,
    channels: HashMap<String, DirectChannelHandle>,
    streams: HashMap<String, ActiveStream>,
}

#[derive(Clone)]
pub struct DirectManager {
    storage: Storage,
    app_version: String,
    device_name: String,
    app: AppHandle,
    inner: Arc<Mutex<InnerState>>,
    urls_cache: Arc<std::sync::RwLock<HashMap<String, Vec<String>>>>,
}

impl DirectManager {
    pub fn new(storage: Storage, app_version: String, device_name: String, app: AppHandle) -> Self {
        let computers = storage.load_computers();
        let initial_urls: HashMap<String, Vec<String>> = computers
            .iter()
            .map(|c| (c.id.clone(), c.urls.clone()))
            .collect();
        Self {
            storage,
            app_version,
            device_name,
            app,
            inner: Arc::new(Mutex::new(InnerState {
                computers,
                pairing: DirectPairingStatus::Idle,
                pairing_seq: 0,
                pairing_cancel: None,
                device_key: None,
                channels: HashMap::new(),
                streams: HashMap::new(),
            })),
            urls_cache: Arc::new(std::sync::RwLock::new(initial_urls)),
        }
    }

    fn sync_urls_cache(&self, computers: &[DirectComputer]) {
        let mut cache = self
            .urls_cache
            .write()
            .unwrap_or_else(|e| e.into_inner());
        cache.clear();
        for c in computers {
            cache.insert(c.id.clone(), c.urls.clone());
        }
    }

    pub async fn state(&self) -> DirectState {
        let guard = self.inner.lock().await;
        DirectState {
            computers: guard.computers.clone(),
            pairing: guard.pairing.clone(),
        }
    }

    fn emit_state(&self, state: DirectState) {
        let _ = self.app.emit("direct:change", state);
    }

    async fn device_key(&self) -> Result<DeviceKey, ChannelError> {
        let mut guard = self.inner.lock().await;
        if let Some(key) = &guard.device_key {
            return Ok(key.clone());
        }
        let key = self.storage.load_or_create_device_key().map_err(|e| ChannelError {
            status: 500,
            message: e.to_string(),
            version_refusal: None,
        })?;
        guard.device_key = Some(key.clone());
        Ok(key)
    }

    async fn channel_for(&self, computer_id: &str) -> Result<DirectChannelHandle, ChannelError> {
        let device = self.device_key().await?;
        let mut guard = self.inner.lock().await;
        let saved = guard
            .computers
            .iter()
            .find(|c| c.id == computer_id)
            .cloned()
            .ok_or_else(|| ChannelError {
                status: 404,
                message: "This direct computer is no longer paired.".to_string(),
                version_refusal: None,
            })?;

        if let Some(existing) = guard.channels.get(computer_id) {
            if existing.sign_key() == saved.sign_key {
                return Ok(existing.clone());
            }
            existing.close();
        }

        let cid_for_urls = saved.id.clone();
        let urls_cache = self.urls_cache.clone();
        let urls_provider = Arc::new(move || {
            urls_cache
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(&cid_for_urls)
                .cloned()
                .unwrap_or_default()
        });

        let mgr_for_connected = self.clone();
        let cid_for_connected = saved.id.clone();
        let on_connected = Arc::new(move |winner_base: String| {
            let mgr = mgr_for_connected.clone();
            let cid = cid_for_connected.clone();
            tokio::spawn(async move {
                mgr.promote_winning_url(&cid, &winner_base).await;
            });
        });

        let inner_for_refused = self.inner.clone();
        let cid_for_refused = saved.id.clone();
        let on_refused = Arc::new(move || {
            let inner = inner_for_refused.clone();
            let cid = cid_for_refused.clone();
            tokio::spawn(async move {
                let mut g = inner.lock().await;
                g.channels.remove(&cid);
            });
        });

        let handle = DirectChannelHandle::spawn(DirectChannelConfig::with_defaults(
            saved.sign_key.clone(),
            device,
            self.app_version.clone(),
            urls_provider,
            on_connected,
            on_refused,
        ))?;
        guard.channels.insert(saved.id, handle.clone());
        Ok(handle)
    }

    async fn promote_winning_url(&self, computer_id: &str, winner_base: &str) {
        let mut guard = self.inner.lock().await;
        let Some(comp) = guard.computers.iter_mut().find(|c| c.id == computer_id) else {
            return;
        };
        if comp.urls.first().map(String::as_str) == Some(winner_base) {
            return;
        }
        let mut next = vec![winner_base.to_string()];
        next.extend(comp.urls.iter().cloned());
        comp.urls = normalize_direct_urls(next);
        self.sync_urls_cache(&guard.computers);
        let _ = self.storage.save_computers(&guard.computers);
    }

    pub async fn pair(&self, input: DirectPairingInput) -> WirePairReply {
        let preview = match parse_pairing_link(&input.link, input.address_override.as_deref()) {
            Ok(p) => p,
            Err(message) => {
                let state = {
                    let mut g = self.inner.lock().await;
                    g.pairing = DirectPairingStatus::Error {
                        message: message.clone(),
                    };
                    DirectState {
                        computers: g.computers.clone(),
                        pairing: g.pairing.clone(),
                    }
                };
                self.emit_state(state);
                return WirePairReply::Err { ok: false, message };
            }
        };

        let (cancel_tx, cancel_rx) = oneshot::channel();
        let my_seq = {
            let mut g = self.inner.lock().await;
            if let Some(prev) = g.pairing_cancel.take() {
                let _ = prev.send(());
            }
            g.pairing_seq += 1;
            let seq = g.pairing_seq;
            g.pairing_cancel = Some(cancel_tx);
            g.pairing = DirectPairingStatus::Connecting {
                name: preview.name.clone(),
            };
            let state = DirectState {
                computers: g.computers.clone(),
                pairing: g.pairing.clone(),
            };
            self.emit_state(state);
            seq
        };

        let device = match self.device_key().await {
            Ok(k) => k,
            Err(err) => {
                let state = {
                    let mut g = self.inner.lock().await;
                    if g.pairing_seq == my_seq {
                        g.pairing_cancel = None;
                        g.pairing = DirectPairingStatus::Error {
                            message: err.message.clone(),
                        };
                    }
                    DirectState {
                        computers: g.computers.clone(),
                        pairing: g.pairing.clone(),
                    }
                };
                self.emit_state(state);
                return WirePairReply::Err {
                    ok: false,
                    message: err.message,
                };
            }
        };

        let (connect_timeout, approval_timeout) = default_pair_timeouts();
        let mgr_wait = self.clone();
        let preview_name = preview.name.clone();

        let result = pair_direct(
            DirectPairParams {
                computer_id: preview.computer_id.clone(),
                sign_key: preview.sign_key.clone(),
                code: preview.code.clone(),
                urls: preview.urls.clone(),
                device,
                device_name: self.device_name.clone(),
                app_version: self.app_version.clone(),
                connect_timeout,
                approval_timeout,
            },
            cancel_rx,
            move |check_code| {
                let mgr = mgr_wait.clone();
                let name = preview_name.clone();
                tokio::spawn(async move {
                    let state = {
                        let mut g = mgr.inner.lock().await;
                        if g.pairing_seq != my_seq {
                            return;
                        }
                        g.pairing = DirectPairingStatus::WaitingApproval { name, check_code };
                        DirectState {
                            computers: g.computers.clone(),
                            pairing: g.pairing.clone(),
                        }
                    };
                    mgr.emit_state(state);
                });
            },
        )
        .await;

        match result {
            Ok(paired) => {
                let now_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                let mut ordered_urls = vec![paired.url];
                ordered_urls.extend(preview.urls.iter().cloned());

                let (reply, maybe_state) = {
                    let mut g = self.inner.lock().await;
                    if g.pairing_seq != my_seq {
                        (
                            WirePairReply::Err {
                                ok: false,
                                message: "Pairing cancelled.".to_string(),
                            },
                            None,
                        )
                    } else {
                        let existing = g
                            .computers
                            .iter()
                            .find(|c| c.id == paired.computer_id)
                            .cloned();
                        let computer = DirectComputer {
                            id: paired.computer_id.clone(),
                            name: if paired.name.is_empty() {
                                preview.name.clone()
                            } else {
                                paired.name
                            },
                            sign_key: preview.sign_key.clone(),
                            box_key: preview.box_key.clone(),
                            urls: normalize_direct_urls(ordered_urls),
                            device: existing.as_ref().and_then(|e| e.device.clone()),
                            color: existing.as_ref().and_then(|e| e.color.clone()),
                            paired_at: now_ms,
                        };
                        let mut next_computers = g.computers.clone();
                        next_computers.retain(|c| c.id != computer.id);
                        next_computers.push(computer.clone());

                        match self.storage.save_computers(&next_computers) {
                            Ok(()) => {
                                g.computers = next_computers;
                                self.sync_urls_cache(&g.computers);
                                if let Some(old) = g.channels.remove(&computer.id) {
                                    old.close();
                                }
                                g.pairing_cancel = None;
                                g.pairing = DirectPairingStatus::Paired {
                                    computer: computer.clone(),
                                };
                                let state = DirectState {
                                    computers: g.computers.clone(),
                                    pairing: g.pairing.clone(),
                                };
                                (WirePairReply::Ok { ok: true, computer }, Some(state))
                            }
                            Err(err) => {
                                let message = format!("Failed to save paired computer: {err}");
                                g.pairing_cancel = None;
                                g.pairing = DirectPairingStatus::Error {
                                    message: message.clone(),
                                };
                                let state = DirectState {
                                    computers: g.computers.clone(),
                                    pairing: g.pairing.clone(),
                                };
                                (WirePairReply::Err { ok: false, message }, Some(state))
                            }
                        }
                    }
                };
                if let Some(state) = maybe_state {
                    self.emit_state(state);
                }
                reply
            }
            Err(message) => {
                let cancelled = message == "Pairing cancelled.";
                let state = {
                    let mut g = self.inner.lock().await;
                    if g.pairing_seq == my_seq {
                        g.pairing_cancel = None;
                        g.pairing = if cancelled {
                            DirectPairingStatus::Idle
                        } else {
                            DirectPairingStatus::Error {
                                message: message.clone(),
                            }
                        };
                    }
                    DirectState {
                        computers: g.computers.clone(),
                        pairing: g.pairing.clone(),
                    }
                };
                self.emit_state(state);
                WirePairReply::Err { ok: false, message }
            }
        }
    }

    pub async fn cancel_pair(&self) {
        let state = {
            let mut g = self.inner.lock().await;
            g.pairing_seq += 1;
            if let Some(tx) = g.pairing_cancel.take() {
                let _ = tx.send(());
            }
            g.pairing = DirectPairingStatus::Idle;
            DirectState {
                computers: g.computers.clone(),
                pairing: g.pairing.clone(),
            }
        };
        self.emit_state(state);
    }

    pub async fn remove(&self, computer_id: &str) -> Result<(), String> {
        let state = {
            let mut g = self.inner.lock().await;
            let mut next_computers = g.computers.clone();
            next_computers.retain(|c| c.id != computer_id);
            self.storage
                .save_computers(&next_computers)
                .map_err(|e| format!("Failed to remove paired computer: {e}"))?;
            if let Some(ch) = g.channels.remove(computer_id) {
                ch.close();
            }
            g.computers = next_computers;
            self.sync_urls_cache(&g.computers);
            DirectState {
                computers: g.computers.clone(),
                pairing: g.pairing.clone(),
            }
        };
        self.emit_state(state);
        Ok(())
    }

    pub async fn update_urls(
        &self,
        computer_id: &str,
        raw_urls: Vec<String>,
    ) -> Result<Option<DirectComputer>, String> {
        let urls = normalize_direct_urls(raw_urls);
        if urls.is_empty() {
            return Ok(None);
        }
        let (updated, state) = {
            let mut g = self.inner.lock().await;
            let mut next_computers = g.computers.clone();
            let Some(comp) = next_computers.iter_mut().find(|c| c.id == computer_id) else {
                return Ok(None);
            };
            comp.urls = urls;
            let updated = comp.clone();
            self.storage
                .save_computers(&next_computers)
                .map_err(|e| format!("Failed to save computer addresses: {e}"))?;
            g.computers = next_computers;
            self.sync_urls_cache(&g.computers);
            if let Some(ch) = g.channels.get(computer_id) {
                ch.reconnect();
            }
            let state = DirectState {
                computers: g.computers.clone(),
                pairing: g.pairing.clone(),
            };
            (updated, state)
        };
        self.emit_state(state);
        Ok(Some(updated))
    }

    pub async fn update_meta(&self, computer_id: &str, meta: DirectMetaUpdate) -> Result<(), String> {
        let state = {
            let mut g = self.inner.lock().await;
            let mut next_computers = g.computers.clone();
            let Some(comp) = next_computers.iter_mut().find(|c| c.id == computer_id) else {
                return Ok(());
            };
            let next_name = meta
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| comp.name.clone());
            let next_device = match meta.device {
                Some(dev) => dev,
                None => comp.device.clone(),
            };
            let next_urls = match meta.urls {
                Some(ref reported) if !reported.is_empty() => {
                    merge_direct_urls(&comp.urls, reported)
                }
                _ => comp.urls.clone(),
            };
            let changed =
                next_name != comp.name || next_device != comp.device || next_urls != comp.urls;
            if !changed {
                return Ok(());
            }
            comp.name = next_name;
            comp.device = next_device;
            comp.urls = next_urls;
            self.storage
                .save_computers(&next_computers)
                .map_err(|e| format!("Failed to save computer metadata: {e}"))?;
            g.computers = next_computers;
            self.sync_urls_cache(&g.computers);
            DirectState {
                computers: g.computers.clone(),
                pairing: g.pairing.clone(),
            }
        };
        self.emit_state(state);
        Ok(())
    }

    pub async fn reconnect(&self, computer_id: &str) {
        let g = self.inner.lock().await;
        if let Some(ch) = g.channels.get(computer_id) {
            ch.reconnect();
        }
    }

    pub async fn call(
        &self,
        computer_id: &str,
        method: String,
        body: Value,
        timeout_ms: u64,
    ) -> WireCallReply {
        let channel = match self.channel_for(computer_id).await {
            Ok(ch) => ch,
            Err(error) => return WireCallReply::Err { ok: false, error },
        };
        // Cover long-running RPCs like `agentAuthenticate` (660s) and `importBots` (600s).
        let timeout = Duration::from_millis(timeout_ms.clamp(500, 900_000));
        match channel.call(method, body, timeout).await {
            Ok(value) => WireCallReply::Ok { ok: true, value },
            Err(error) => WireCallReply::Err { ok: false, error },
        }
    }

    pub async fn open_stream(&self, id: String, computer_id: String, path: String) {
        let Some((sub_kind, body)) = parse_subscription_path(&path) else {
            let _ = self.app.emit(
                "direct:stream:end",
                json!({ "id": id, "error": { "status": 404, "message": "Not found" } }),
            );
            return;
        };

        let channel = match self.channel_for(&computer_id).await {
            Ok(ch) => ch,
            Err(error) => {
                let _ = self
                    .app
                    .emit("direct:stream:end", json!({ "id": id, "error": error }));
                return;
            }
        };

        let (sub_handle, mut ev_rx) = channel.subscribe(sub_kind, body);
        let app = self.app.clone();
        let inner = self.inner.clone();
        let stream_id = id.clone();

        let task = tokio::spawn(async move {
            while let Some(event) = ev_rx.recv().await {
                match event {
                    SubEvent::Data(val) => {
                        if let Ok(line) = serde_json::to_string(&val) {
                            let _ = app.emit(
                                "direct:stream:data",
                                json!({ "id": stream_id, "line": line }),
                            );
                        }
                    }
                    SubEvent::End(error) => {
                        let mut g = inner.lock().await;
                        g.streams.remove(&stream_id);
                        drop(g);
                        let _ = app.emit(
                            "direct:stream:end",
                            json!({ "id": stream_id, "error": error }),
                        );
                        return;
                    }
                }
            }
            let mut g = inner.lock().await;
            g.streams.remove(&stream_id);
            drop(g);
            let _ = app.emit(
                "direct:stream:end",
                json!({ "id": stream_id, "error": direct_unreachable() }),
            );
        });

        let mut g = self.inner.lock().await;
        if let Some(prev) = g.streams.insert(
            id,
            ActiveStream {
                channel,
                sub_handle,
                task,
            },
        ) {
            prev.channel.unsubscribe(prev.sub_handle);
            prev.task.abort();
        }
    }

    pub async fn close_stream(&self, id: &str) {
        let removed = {
            let mut g = self.inner.lock().await;
            g.streams.remove(id)
        };
        if let Some(stream) = removed {
            stream.channel.unsubscribe(stream.sub_handle);
            stream.task.abort();
        }
    }

    pub async fn close_all(&self) {
        let (streams, channels) = {
            let mut g = self.inner.lock().await;
            if let Some(tx) = g.pairing_cancel.take() {
                let _ = tx.send(());
            }
            g.pairing_seq += 1;
            let streams: Vec<ActiveStream> = g.streams.drain().map(|(_, v)| v).collect();
            let channels: Vec<DirectChannelHandle> = g.channels.drain().map(|(_, v)| v).collect();
            (streams, channels)
        };
        for s in streams {
            s.channel.unsubscribe(s.sub_handle);
            s.task.abort();
        }
        for c in channels {
            c.close();
        }
    }

    pub async fn reset_all_data(&self) -> Result<(), String> {
        self.close_all().await;
        {
            let mut g = self.inner.lock().await;
            g.computers.clear();
            g.pairing = DirectPairingStatus::Idle;
            g.device_key = None;
            self.sync_urls_cache(&g.computers);
        }
        self.storage.reset_all().map_err(|e| e.to_string())?;
        self.emit_state(DirectState {
            computers: Vec::new(),
            pairing: DirectPairingStatus::Idle,
        });
        Ok(())
    }
}

/// Parses `/events?since=&client=` and `/term/{id}` identically to `apps/desktop/src/main/direct.ts`.
pub fn parse_subscription_path(path: &str) -> Option<(String, Value)> {
    let url = Url::parse(&format!("http://host{path}")).ok()?;
    if url.path() == "/events" {
        let since = url
            .query_pairs()
            .find(|(k, _)| k == "since")
            .and_then(|(_, v)| v.parse::<u64>().ok())
            .unwrap_or(0);
        let client = url
            .query_pairs()
            .find(|(k, _)| k == "client")
            .map(|(_, v)| v.into_owned())
            .unwrap_or_else(|| "desktop".to_string());
        return Some(("events".to_string(), json!({ "since": since, "client": client })));
    }
    if let Some(rest) = url.path().strip_prefix("/term/") {
        if !rest.is_empty() && !rest.contains('/') {
            return Some(("term".to_string(), json!({ "term": rest })));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_events_and_term_subscription_paths() {
        let (sub, body) = parse_subscription_path("/events?since=42&client=desktop").unwrap();
        assert_eq!(sub, "events");
        assert_eq!(body, json!({ "since": 42, "client": "desktop" }));

        let (sub, body) = parse_subscription_path("/term/term-abc").unwrap();
        assert_eq!(sub, "term");
        assert_eq!(body, json!({ "term": "term-abc" }));

        assert!(parse_subscription_path("/unknown").is_none());
    }

    #[test]
    fn direct_meta_update_distinguishes_omitted_and_null_device() {
        let omitted: DirectMetaUpdate = serde_json::from_str(r#"{"name":"Mini"}"#).unwrap();
        assert_eq!(omitted.device, None);

        let cleared: DirectMetaUpdate = serde_json::from_str(r#"{"device":null}"#).unwrap();
        assert_eq!(cleared.device, Some(None));

        let set: DirectMetaUpdate = serde_json::from_str(r#"{"device":"macstudio"}"#).unwrap();
        assert_eq!(set.device, Some(Some("macstudio".to_string())));
    }
}
