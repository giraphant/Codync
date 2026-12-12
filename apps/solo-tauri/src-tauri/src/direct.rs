//! Manages paired remote computers, pairing lifecycle, and multiplexed streams over `DirectChannel`.

use crate::channel::{
    default_pair_timeouts, direct_unreachable, pair_direct, ChannelError, DirectChannelConfig,
    DirectChannelHandle, DirectPairParams, SubEvent,
};
use crate::crypto::DeviceKey;
use crate::pairing::{
    merge_direct_urls, normalize_direct_url, normalize_direct_urls, parse_pairing_link,
    DirectComputer, DirectPairingInput,
};
use crate::storage::Storage;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter};
use tokio::sync::{oneshot, Mutex};
use url::Url;

const MAX_CANCELLED_IDS: usize = 512;

#[derive(Default)]
struct CancelledIds {
    order: VecDeque<String>,
    set: HashSet<String>,
}

impl CancelledIds {
    fn insert(&mut self, id: String) {
        if !self.set.insert(id.clone()) {
            return;
        }
        self.order.push_back(id);
        while self.order.len() > MAX_CANCELLED_IDS {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            }
        }
    }

    fn take(&mut self, id: &str) -> bool {
        if !self.set.remove(id) {
            return false;
        }
        if let Some(pos) = self.order.iter().position(|entry| entry == id) {
            self.order.remove(pos);
        }
        true
    }
}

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
    seq: u64,
    channel: DirectChannelHandle,
    sub_handle: u64,
    task: tokio::task::JoinHandle<()>,
}

struct InnerState {
    computers: Vec<DirectComputer>,
    pairing: DirectPairingStatus,
    pairing_seq: u64,
    active_pair_id: Option<String>,
    pairing_cancel: Option<oneshot::Sender<()>>,
    cancelled_pairings: CancelledIds,
    device_key: Option<DeviceKey>,
    next_channel_id: u64,
    next_stream_seq: u64,
    channels: HashMap<String, (u64, DirectChannelHandle)>,
    pending_streams: HashMap<String, u64>,
    cancelled_streams: CancelledIds,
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
                active_pair_id: None,
                pairing_cancel: None,
                cancelled_pairings: CancelledIds::default(),
                device_key: None,
                next_channel_id: 0,
                next_stream_seq: 0,
                channels: HashMap::new(),
                pending_streams: HashMap::new(),
                cancelled_streams: CancelledIds::default(),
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

    fn emit_locked(&self, g: &InnerState) {
        self.emit_state(DirectState {
            computers: g.computers.clone(),
            pairing: g.pairing.clone(),
        });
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

        if let Some((_, existing)) = guard.channels.get(computer_id) {
            if existing.sign_key() == saved.sign_key {
                return Ok(existing.clone());
            }
            existing.close();
        }

        guard.next_channel_id += 1;
        let channel_id = guard.next_channel_id;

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
                mgr.promote_winning_url(&cid, channel_id, &winner_base).await;
            });
        });

        let inner_for_refused = self.inner.clone();
        let cid_for_refused = saved.id.clone();
        let on_refused = Arc::new(move || {
            let inner = inner_for_refused.clone();
            let cid = cid_for_refused.clone();
            tokio::spawn(async move {
                let mut g = inner.lock().await;
                if g.channels
                    .get(&cid)
                    .is_some_and(|(id, _)| *id == channel_id)
                {
                    g.channels.remove(&cid);
                }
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
        guard.channels.insert(saved.id, (channel_id, handle.clone()));
        Ok(handle)
    }

    async fn promote_winning_url(&self, computer_id: &str, channel_id: u64, winner_base: &str) {
        let mut guard = self.inner.lock().await;
        if !guard
            .channels
            .get(computer_id)
            .is_some_and(|(id, _)| *id == channel_id)
        {
            return;
        }
        let Some(idx) = guard.computers.iter().position(|c| c.id == computer_id) else {
            return;
        };
        let Some(reordered) = reorder_urls_with_winner(&guard.computers[idx].urls, winner_base)
        else {
            return;
        };
        let mut next_computers = guard.computers.clone();
        next_computers[idx].urls = reordered;
        if self.storage.save_computers(&next_computers).is_ok() {
            guard.computers = next_computers;
            self.sync_urls_cache(&guard.computers);
        }
    }

    pub async fn pair(&self, input: DirectPairingInput, attempt_id: Option<String>) -> WirePairReply {
        let preview = match parse_pairing_link(&input.link, input.address_override.as_deref()) {
            Ok(p) => p,
            Err(message) => {
                let mut g = self.inner.lock().await;
                if attempt_id
                    .as_deref()
                    .is_some_and(|id| g.cancelled_pairings.take(id))
                {
                    return WirePairReply::Err {
                        ok: false,
                        message: "Pairing cancelled.".to_string(),
                    };
                }
                cancel_pairing_locked(&mut g);
                g.pairing = DirectPairingStatus::Error {
                    message: message.clone(),
                };
                self.emit_locked(&g);
                return WirePairReply::Err { ok: false, message };
            }
        };

        let (cancel_tx, cancel_rx) = oneshot::channel();
        let my_seq = {
            let mut g = self.inner.lock().await;
            let Some(seq) = begin_pairing_locked(
                &mut g,
                attempt_id.as_deref(),
                preview.name.clone(),
                cancel_tx,
            ) else {
                return WirePairReply::Err {
                    ok: false,
                    message: "Pairing cancelled.".to_string(),
                };
            };
            self.emit_locked(&g);
            seq
        };

        let device = match self.device_key().await {
            Ok(k) => k,
            Err(err) => {
                let mut g = self.inner.lock().await;
                if g.pairing_seq == my_seq {
                    finish_pairing_locked(
                        &mut g,
                        DirectPairingStatus::Error {
                            message: err.message.clone(),
                        },
                    );
                    self.emit_locked(&g);
                }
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
                    let mut g = mgr.inner.lock().await;
                    if g.pairing_seq != my_seq
                        || !matches!(g.pairing, DirectPairingStatus::Connecting { .. })
                    {
                        return;
                    }
                    g.pairing = DirectPairingStatus::WaitingApproval { name, check_code };
                    mgr.emit_locked(&g);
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

                let mut g = self.inner.lock().await;
                if g.pairing_seq != my_seq {
                    return WirePairReply::Err {
                        ok: false,
                        message: "Pairing cancelled.".to_string(),
                    };
                }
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
                        if let Some((_, old)) = g.channels.remove(&computer.id) {
                            old.close();
                        }
                        finish_pairing_locked(
                            &mut g,
                            DirectPairingStatus::Paired {
                                computer: computer.clone(),
                            },
                        );
                        self.emit_locked(&g);
                        WirePairReply::Ok { ok: true, computer }
                    }
                    Err(err) => {
                        let message = format!("Failed to save paired computer: {err}");
                        finish_pairing_locked(
                            &mut g,
                            DirectPairingStatus::Error {
                                message: message.clone(),
                            },
                        );
                        self.emit_locked(&g);
                        WirePairReply::Err { ok: false, message }
                    }
                }
            }
            Err(message) => {
                let cancelled = message == "Pairing cancelled.";
                let mut g = self.inner.lock().await;
                if g.pairing_seq == my_seq {
                    finish_pairing_locked(
                        &mut g,
                        if cancelled {
                            DirectPairingStatus::Idle
                        } else {
                            DirectPairingStatus::Error {
                                message: message.clone(),
                            }
                        },
                    );
                    self.emit_locked(&g);
                }
                WirePairReply::Err { ok: false, message }
            }
        }
    }

    pub async fn cancel_pair(&self, attempt_id: Option<String>) {
        let mut g = self.inner.lock().await;
        if cancel_pair_locked(&mut g, attempt_id.as_deref()) {
            self.emit_locked(&g);
        }
    }

    pub async fn remove(&self, computer_id: &str) -> Result<(), String> {
        let mut g = self.inner.lock().await;
        let mut next_computers = g.computers.clone();
        next_computers.retain(|c| c.id != computer_id);
        self.storage
            .save_computers(&next_computers)
            .map_err(|e| format!("Failed to remove paired computer: {e}"))?;
        if let Some((_, ch)) = g.channels.remove(computer_id) {
            ch.close();
        }
        g.computers = next_computers;
        self.sync_urls_cache(&g.computers);
        self.emit_locked(&g);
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
        if let Some((_, ch)) = g.channels.get(computer_id) {
            ch.reconnect();
        }
        self.emit_locked(&g);
        Ok(Some(updated))
    }

    pub async fn update_meta(&self, computer_id: &str, meta: DirectMetaUpdate) -> Result<(), String> {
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
        self.emit_locked(&g);
        Ok(())
    }

    pub async fn reconnect(&self, computer_id: &str) {
        let g = self.inner.lock().await;
        if let Some((_, ch)) = g.channels.get(computer_id) {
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

        let Some(pending_seq) = ({
            let mut g = self.inner.lock().await;
            begin_pending_stream_locked(&mut g, id.clone())
        }) else {
            return;
        };

        let channel = match self.channel_for(&computer_id).await {
            Ok(ch) => ch,
            Err(error) => {
                let should_emit = {
                    let mut g = self.inner.lock().await;
                    take_pending_stream_locked(&mut g, &id, pending_seq)
                };
                if should_emit {
                    let _ = self
                        .app
                        .emit("direct:stream:end", json!({ "id": id, "error": error }));
                }
                return;
            }
        };

        let mut g = self.inner.lock().await;
        if !take_pending_stream_locked(&mut g, &id, pending_seq) {
            return;
        }
        if !g.computers.iter().any(|c| c.id == computer_id) {
            drop(g);
            let _ = self.app.emit(
                "direct:stream:end",
                json!({
                    "id": id,
                    "error": { "status": 404, "message": "This direct computer is no longer paired." }
                }),
            );
            return;
        }

        let (sub_handle, mut ev_rx) = channel.subscribe(sub_kind, body);
        g.next_stream_seq += 1;
        let stream_seq = g.next_stream_seq;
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
                        if g.streams.get(&stream_id).is_some_and(|s| s.seq == stream_seq) {
                            g.streams.remove(&stream_id);
                        }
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
            if g.streams.get(&stream_id).is_some_and(|s| s.seq == stream_seq) {
                g.streams.remove(&stream_id);
            }
            drop(g);
            let _ = app.emit(
                "direct:stream:end",
                json!({ "id": stream_id, "error": direct_unreachable() }),
            );
        });

        if let Some(prev) = g.streams.insert(
            id,
            ActiveStream {
                seq: stream_seq,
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
            close_stream_locked(&mut g, id)
        };
        if let Some(stream) = removed {
            stream.channel.unsubscribe(stream.sub_handle);
            stream.task.abort();
        }
    }

    fn drain_runtime_locked(g: &mut InnerState) -> (Vec<ActiveStream>, Vec<DirectChannelHandle>) {
        cancel_pairing_locked(g);
        g.pending_streams.clear();
        let streams: Vec<ActiveStream> = g.streams.drain().map(|(_, v)| v).collect();
        let channels: Vec<DirectChannelHandle> =
            g.channels.drain().map(|(_, (_, ch))| ch).collect();
        (streams, channels)
    }

    fn shutdown_drained(streams: Vec<ActiveStream>, channels: Vec<DirectChannelHandle>) {
        for s in streams {
            s.channel.unsubscribe(s.sub_handle);
            s.task.abort();
        }
        for c in channels {
            c.close();
        }
    }

    pub async fn close_all(&self) {
        let (streams, channels) = {
            let mut g = self.inner.lock().await;
            Self::drain_runtime_locked(&mut g)
        };
        Self::shutdown_drained(streams, channels);
    }

    pub async fn reset_all_data(&self) -> Result<(), String> {
        let (streams, channels) = {
            let mut g = self.inner.lock().await;
            self.storage.reset_all().map_err(|e| e.to_string())?;
            let drained = Self::drain_runtime_locked(&mut g);
            g.computers.clear();
            g.pairing = DirectPairingStatus::Idle;
            g.device_key = None;
            self.sync_urls_cache(&g.computers);
            self.emit_locked(&g);
            drained
        };
        Self::shutdown_drained(streams, channels);
        Ok(())
    }
}

/// Promotes `winner_base` to the front only while it remains in the saved address list.
pub fn reorder_urls_with_winner(urls: &[String], winner_base: &str) -> Option<Vec<String>> {
    let winner = normalize_direct_url(winner_base)?;
    let normalized = normalize_direct_urls(urls);
    if !normalized.iter().any(|u| u == &winner) || normalized.first() == Some(&winner) {
        return None;
    }
    let mut next = vec![winner];
    next.extend(normalized);
    Some(normalize_direct_urls(next))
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

fn cancel_pairing_locked(g: &mut InnerState) -> u64 {
    if let Some(tx) = g.pairing_cancel.take() {
        let _ = tx.send(());
    }
    g.active_pair_id = None;
    g.pairing_seq += 1;
    g.pairing_seq
}

fn finish_pairing_locked(g: &mut InnerState, status: DirectPairingStatus) {
    g.pairing_seq += 1;
    g.pairing_cancel = None;
    g.active_pair_id = None;
    g.pairing = status;
}

fn begin_pairing_locked(
    g: &mut InnerState,
    attempt_id: Option<&str>,
    preview_name: String,
    cancel_tx: oneshot::Sender<()>,
) -> Option<u64> {
    if let Some(id) = attempt_id {
        if g.cancelled_pairings.take(id) {
            return None;
        }
    }
    let seq = cancel_pairing_locked(g);
    g.active_pair_id = attempt_id.map(str::to_string);
    g.pairing_cancel = Some(cancel_tx);
    g.pairing = DirectPairingStatus::Connecting { name: preview_name };
    Some(seq)
}

fn cancel_pair_locked(g: &mut InnerState, attempt_id: Option<&str>) -> bool {
    if let Some(id) = attempt_id {
        if g.active_pair_id.as_deref() != Some(id) {
            g.cancelled_pairings.insert(id.to_string());
            if g.active_pair_id.is_some() {
                return false;
            }
        }
    }
    cancel_pairing_locked(g);
    g.pairing = DirectPairingStatus::Idle;
    true
}

fn begin_pending_stream_locked(g: &mut InnerState, id: String) -> Option<u64> {
    if g.cancelled_streams.take(&id) {
        return None;
    }
    g.next_stream_seq += 1;
    let seq = g.next_stream_seq;
    g.pending_streams.insert(id, seq);
    Some(seq)
}

fn take_pending_stream_locked(g: &mut InnerState, id: &str, seq: u64) -> bool {
    if g.pending_streams.get(id) == Some(&seq) {
        g.pending_streams.remove(id);
        true
    } else {
        false
    }
}

fn close_stream_locked(g: &mut InnerState, id: &str) -> Option<ActiveStream> {
    if g.pending_streams.remove(id).is_some() {
        return None;
    }
    if let Some(stream) = g.streams.remove(id) {
        return Some(stream);
    }
    g.cancelled_streams.insert(id.to_string());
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

    #[test]
    fn reorder_urls_with_winner_never_restores_removed_address() {
        let current = vec!["http://100.64.0.10:19222".to_string()];
        assert_eq!(
            reorder_urls_with_winner(&current, "http://192.168.1.5:19222"),
            None
        );
        assert_eq!(
            reorder_urls_with_winner(&current, "http://100.64.0.10:19222"),
            None
        );

        let two = vec![
            "http://192.168.1.5:19222".to_string(),
            "http://100.64.0.10:19222".to_string(),
        ];
        assert_eq!(
            reorder_urls_with_winner(&two, "http://100.64.0.10:19222"),
            Some(vec![
                "http://100.64.0.10:19222".to_string(),
                "http://192.168.1.5:19222".to_string(),
            ])
        );
    }

    fn dummy_inner_state() -> InnerState {
        InnerState {
            computers: vec![],
            pairing: DirectPairingStatus::Idle,
            pairing_seq: 0,
            active_pair_id: None,
            pairing_cancel: None,
            cancelled_pairings: CancelledIds::default(),
            device_key: None,
            next_channel_id: 0,
            next_stream_seq: 0,
            channels: HashMap::new(),
            pending_streams: HashMap::new(),
            cancelled_streams: CancelledIds::default(),
            streams: HashMap::new(),
        }
    }

    #[test]
    fn cancel_pairing_locked_aborts_inflight_attempt_and_bumps_seq() {
        let mut state = dummy_inner_state();
        let (tx, mut rx) = oneshot::channel();
        state.pairing_seq = 3;
        state.pairing_cancel = Some(tx);

        let next_seq = cancel_pairing_locked(&mut state);
        assert_eq!(next_seq, 4);
        assert_eq!(state.pairing_seq, 4);
        assert!(state.pairing_cancel.is_none());
        assert!(rx.try_recv().is_ok());
    }

    #[test]
    fn cancel_pair_before_registration_aborts_pair_and_preserves_newer_attempts() {
        let mut state = dummy_inner_state();
        assert!(cancel_pair_locked(&mut state, Some("p-early")));
        let (tx1, _rx1) = oneshot::channel();
        assert!(begin_pairing_locked(&mut state, Some("p-early"), "Mac".to_string(), tx1).is_none());
        assert!(matches!(state.pairing, DirectPairingStatus::Idle));

        let (tx2, mut rx2) = oneshot::channel();
        let seq2 = begin_pairing_locked(&mut state, Some("p-2"), "Mac".to_string(), tx2).unwrap();
        assert_eq!(state.active_pair_id.as_deref(), Some("p-2"));
        assert!(!cancel_pair_locked(&mut state, Some("p-stale")));
        assert!(rx2.try_recv().is_err());
        assert_eq!(state.pairing_seq, seq2);

        assert!(cancel_pair_locked(&mut state, Some("p-2")));
        assert!(rx2.try_recv().is_ok());
        assert!(state.active_pair_id.is_none());
        assert!(matches!(state.pairing, DirectPairingStatus::Idle));
    }

    #[test]
    fn pending_stream_cancelled_before_or_during_open_cannot_commit() {
        let mut state = dummy_inner_state();
        let seq1 = begin_pending_stream_locked(&mut state, "s-1".to_string()).unwrap();
        assert!(close_stream_locked(&mut state, "s-1").is_none());
        assert!(!take_pending_stream_locked(&mut state, "s-1", seq1));

        // Close arrives before open_stream registers pending state.
        assert!(close_stream_locked(&mut state, "s-early").is_none());
        assert!(begin_pending_stream_locked(&mut state, "s-early".to_string()).is_none());
        // Consumed tombstone does not block a later distinct open if synthetic same id is reused.
        assert!(begin_pending_stream_locked(&mut state, "s-early".to_string()).is_some());

        let seq2 = begin_pending_stream_locked(&mut state, "s-2".to_string()).unwrap();
        let (_streams, _channels) = DirectManager::drain_runtime_locked(&mut state);
        assert!(!take_pending_stream_locked(&mut state, "s-2", seq2));

        let seq3 = begin_pending_stream_locked(&mut state, "s-3".to_string()).unwrap();
        let seq3_override = begin_pending_stream_locked(&mut state, "s-3".to_string()).unwrap();
        assert!(!take_pending_stream_locked(&mut state, "s-3", seq3));
        assert!(take_pending_stream_locked(&mut state, "s-3", seq3_override));
    }
}
