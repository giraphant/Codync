//! Async Rust E2E Direct Channel client (`ws(s)://<host>/channel?v=1`) matching
//! `apps/desktop/src/main/channel/direct-channel.ts` and `host/src/remote/channel.rs`.

use crate::crypto::{computer_id, pair_check_code, unb64url_n, DeviceHello, DeviceKey, FrameCodec};
use crate::pairing::to_channel_url;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

pub const MIN_HOST_VERSION: &str = "2.58.1";
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(115);

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

pub fn app_header_value(app_version: &str) -> String {
    format!("desktop/{app_version}; minHost={MIN_HOST_VERSION}")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VersionRefusal {
    pub version: Option<String>,
    pub min_app: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChannelError {
    pub status: u16,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_refusal: Option<VersionRefusal>,
}

fn parse_version_refusal(wire: &Value) -> VersionRefusal {
    let text = |key: &str| {
        wire.get(key)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    };
    VersionRefusal {
        version: text("version"),
        min_app: text("minApp"),
    }
}

fn version_refused(refusal: VersionRefusal) -> ChannelError {
    ChannelError {
        status: 426,
        message: "Update Codync to keep using this computer.".to_string(),
        version_refusal: Some(refusal),
    }
}

pub fn direct_unreachable() -> ChannelError {
    ChannelError {
        status: 0,
        message: "Can't reach this computer on your local network or Tailscale. Check that it is on and its address hasn't changed.".to_string(),
        version_refusal: None,
    }
}

#[derive(Debug)]
enum RacerFailure {
    Transient(Option<String>),
    Refusal(ChannelError),
    PairFatal(String),
}

async fn dial_ws(ws_url: &str, app_version: &str) -> Result<WsStream, String> {
    let mut req = ws_url
        .into_client_request()
        .map_err(|e| format!("invalid websocket url: {e}"))?;
    if let Ok(val) = HeaderValue::from_str(&app_header_value(app_version)) {
        req.headers_mut().insert("Codync-App", val);
    }
    let (stream, _) = connect_async(req)
        .await
        .map_err(|e| format!("connect failed: {e}"))?;
    Ok(stream)
}

fn close_code_num(frame: Option<&CloseFrame>) -> u16 {
    frame.map(|f| u16::from(f.code)).unwrap_or(1006)
}

fn reject_pair_message(code: &str, wire: &Value) -> String {
    let message = wire.get("message").and_then(|v| v.as_str());
    if code == "unsupportedVersion" && parse_version_refusal(wire).version.is_none() {
        return "Update Codync on the remote computer (requires 2.58.1 or newer).".to_string();
    }
    if let Some(m) = message.filter(|s| !s.is_empty()) {
        return m.to_string();
    }
    match code {
        "rateLimited" => "Too many pairing attempts. Wait a moment and try again.".to_string(),
        "unsupportedVersion" => "Update Codync to pair with this computer.".to_string(),
        "pairingClosed" => "Pairing is not open on the remote computer.".to_string(),
        "unauthorized" | "revoked" => "The remote computer rejected pairing.".to_string(),
        _ => "Can't reach your computer. Check its address and network connection.".to_string(),
    }
}

async fn handshake_one(
    base_url: String,
    ws_url: String,
    device: DeviceKey,
    host_sign_pub: [u8; 32],
    app_version: String,
    pair: bool,
) -> Result<(String, WsStream, FrameCodec), RacerFailure> {
    let mut ws = dial_ws(&ws_url, &app_version)
        .await
        .map_err(|_| RacerFailure::Transient(None))?;

    let hello = DeviceHello::new(&device, host_sign_pub, pair)
        .map_err(|e| RacerFailure::Transient(Some(e.to_string())))?;
    let hello_json = serde_json::to_string(&hello.wire)
        .map_err(|e| RacerFailure::Transient(Some(e.to_string())))?;

    ws.send(Message::Text(hello_json.into()))
        .await
        .map_err(|_| RacerFailure::Transient(None))?;

    while let Some(msg_res) = ws.next().await {
        let msg = match msg_res {
            Ok(m) => m,
            Err(_) => return Err(RacerFailure::Transient(None)),
        };
        match msg {
            Message::Ping(payload) => {
                let _ = ws.send(Message::Pong(payload)).await;
            }
            Message::Close(frame) => {
                let code = close_code_num(frame.as_ref());
                if pair {
                    return Err(match code {
                        4410 => RacerFailure::PairFatal(
                            "This pairing code expired. Show a new one on the computer."
                                .to_string(),
                        ),
                        4001 | 4003 => RacerFailure::PairFatal(
                            "The remote computer rejected pairing.".to_string(),
                        ),
                        4400 => RacerFailure::PairFatal(
                            "Update Codync on the remote computer or this app to pair.".to_string(),
                        ),
                        _ => RacerFailure::Transient(None),
                    });
                }
                return Err(match code {
                    4001 | 4003 => RacerFailure::Refusal(ChannelError {
                        status: 401,
                        message: "This device isn't allowed on that computer anymore.".to_string(),
                        version_refusal: None,
                    }),
                    4400 => RacerFailure::Refusal(version_refused(VersionRefusal {
                        version: None,
                        min_app: None,
                    })),
                    _ => RacerFailure::Transient(None),
                });
            }
            Message::Text(text) => {
                let Ok(wire) = serde_json::from_str::<Value>(&text) else {
                    continue;
                };
                match wire.get("t").and_then(|v| v.as_str()) {
                    Some("reject") => {
                        let code = wire.get("code").and_then(|v| v.as_str()).unwrap_or("");
                        let msg_str = wire.get("message").and_then(|v| v.as_str());
                        let _ = ws.close(None).await;
                        if pair {
                            return Err(RacerFailure::PairFatal(reject_pair_message(code, &wire)));
                        }
                        if code == "unauthorized" || code == "revoked" {
                            return Err(RacerFailure::Refusal(ChannelError {
                                status: 401,
                                message: msg_str
                                    .unwrap_or("This device isn't allowed on that computer anymore.")
                                    .to_string(),
                                version_refusal: None,
                            }));
                        }
                        if code == "unsupportedVersion" {
                            return Err(RacerFailure::Refusal(version_refused(
                                parse_version_refusal(&wire),
                            )));
                        }
                        return Err(RacerFailure::Transient(msg_str.map(ToString::to_string)));
                    }
                    Some("welcome") => {
                        let ct = wire.get("ct").and_then(|v| v.as_str()).unwrap_or("");
                        let sig = wire.get("sig").and_then(|v| v.as_str()).unwrap_or("");
                        match hello.finish(ct, sig) {
                            Ok(keys) => return Ok((base_url, ws, FrameCodec::new(keys))),
                            Err(_) => {
                                let _ = ws.close(None).await;
                                if pair {
                                    return Err(RacerFailure::PairFatal(
                                        "The remote computer's signing key didn't match the pairing link."
                                            .to_string(),
                                    ));
                                }
                                return Err(RacerFailure::Refusal(ChannelError {
                                    status: 401,
                                    message: "This computer's identity changed. Remove it and pair again."
                                        .to_string(),
                                    version_refusal: None,
                                }));
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    Err(RacerFailure::Transient(None))
}

async fn race_candidates(
    candidates: Vec<(String, String)>,
    device: DeviceKey,
    host_sign_pub: [u8; 32],
    app_version: String,
    pair: bool,
    timeout: Duration,
) -> Result<(String, WsStream, FrameCodec), RacerFailure> {
    let mut set = JoinSet::new();
    for (base_url, ws_url) in candidates {
        set.spawn(handshake_one(
            base_url,
            ws_url,
            device.clone(),
            host_sign_pub,
            app_version.clone(),
            pair,
        ));
    }

    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);

    let mut deferred_refusal: Option<ChannelError> = None;
    let mut deferred_pair_error: Option<String> = None;

    loop {
        tokio::select! {
            _ = &mut deadline => {
                set.abort_all();
                if let Some(err) = deferred_refusal {
                    return Err(RacerFailure::Refusal(err));
                }
                if let Some(msg) = deferred_pair_error {
                    return Err(RacerFailure::PairFatal(msg));
                }
                return Err(RacerFailure::Transient(Some(
                    "Couldn't reach the remote computer. Check that it is on the same Wi-Fi or Tailscale network and that its port is reachable."
                        .to_string(),
                )));
            }
            next = set.join_next() => {
                match next {
                    Some(Ok(Ok(winner))) => {
                        set.abort_all();
                        return Ok(winner);
                    }
                    Some(Ok(Err(RacerFailure::Refusal(err)))) => {
                        if deferred_refusal.is_none() {
                            deferred_refusal = Some(err);
                        }
                    }
                    Some(Ok(Err(RacerFailure::PairFatal(msg)))) => {
                        if deferred_pair_error.is_none() {
                            deferred_pair_error = Some(msg);
                        }
                    }
                    Some(Ok(Err(RacerFailure::Transient(_)))) | Some(Err(_)) => {}
                    None => {
                        if let Some(err) = deferred_refusal {
                            return Err(RacerFailure::Refusal(err));
                        }
                        if let Some(msg) = deferred_pair_error {
                            return Err(RacerFailure::PairFatal(msg));
                        }
                        return Err(RacerFailure::Transient(None));
                    }
                }
            }
        }
    }
}

// ---- Direct Pairing (Caller::Device, platform = "macos") ----

pub struct DirectPairParams {
    pub computer_id: String,
    pub sign_key: String,
    pub code: String,
    pub urls: Vec<String>,
    pub device: DeviceKey,
    pub device_name: String,
    pub app_version: String,
    pub connect_timeout: Duration,
    pub approval_timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectPairResult {
    pub computer_id: String,
    pub name: String,
    pub url: String,
}

pub async fn pair_direct<F>(
    params: DirectPairParams,
    mut cancel_rx: oneshot::Receiver<()>,
    mut on_waiting_approval: F,
) -> Result<DirectPairResult, String>
where
    F: FnMut(String),
{
    let host_sign_pub = unb64url_n::<32>(&params.sign_key)
        .map_err(|_| "Invalid remote computer signing key.".to_string())?;
    if computer_id(&host_sign_pub) != params.computer_id {
        return Err("The pairing link identity does not match its signing key.".to_string());
    }
    let candidates: Vec<(String, String)> = params
        .urls
        .iter()
        .filter_map(|base| to_channel_url(base).map(|ws| (base.clone(), ws)))
        .collect();
    if candidates.is_empty() {
        return Err("No valid direct address to connect to.".to_string());
    }

    let check_code = pair_check_code(params.device.public_bytes(), &host_sign_pub);

    let (winner_base_url, mut ws, mut codec) = tokio::select! {
        _ = &mut cancel_rx => return Err("Pairing cancelled.".to_string()),
        res = race_candidates(
            candidates,
            params.device.clone(),
            host_sign_pub,
            params.app_version.clone(),
            true,
            params.connect_timeout,
        ) => {
            match res {
                Ok(w) => w,
                Err(RacerFailure::PairFatal(msg)) => return Err(msg),
                Err(RacerFailure::Refusal(err)) => return Err(err.message),
                Err(RacerFailure::Transient(Some(msg))) => return Err(msg),
                Err(RacerFailure::Transient(None)) => {
                    return Err("Couldn't reach the remote computer. Check its address and network connection.".to_string());
                }
            }
        }
    };

    on_waiting_approval(check_code);

    let trimmed_name = params.device_name.trim();
    let device_name: String = if trimmed_name.is_empty() {
        "Codync Solo".to_string()
    } else {
        trimmed_name.chars().take(100).collect()
    };

    // Unmodified host/src/remote/channel/pairing.rs accepts "ios" | "macos" | "android".
    // Reporting "macos" ensures connected Solo Mac clients do not suppress iPhone push alerts.
    let pair_rpc = json!({
        "id": 1,
        "m": "pair",
        "b": {
            "code": params.code,
            "name": device_name,
            "platform": "macos",
        }
    });

    let frames = codec
        .seal_json(&pair_rpc)
        .map_err(|_| "Failed to encrypt pairing request.".to_string())?;
    for frame in frames {
        let text = serde_json::to_string(&frame)
            .map_err(|_| "Failed to serialize pairing request.".to_string())?;
        ws.send(Message::Text(text.into()))
            .await
            .map_err(|_| "Lost connection while sending the pairing request.".to_string())?;
    }

    let approval_deadline = tokio::time::sleep(params.approval_timeout);
    tokio::pin!(approval_deadline);

    loop {
        tokio::select! {
            _ = &mut cancel_rx => {
                let _ = ws.close(None).await;
                return Err("Pairing cancelled.".to_string());
            }
            _ = &mut approval_deadline => {
                let _ = ws.close(None).await;
                return Err("Timed out waiting for approval on the remote computer.".to_string());
            }
            next = ws.next() => {
                let Some(msg_res) = next else {
                    return Err("Connection closed before pairing completed.".to_string());
                };
                let msg = match msg_res {
                    Ok(m) => m,
                    Err(_) => return Err("Lost connection to the remote computer while pairing.".to_string()),
                };
                match msg {
                    Message::Ping(payload) => {
                        let _ = ws.send(Message::Pong(payload)).await;
                    }
                    Message::Close(frame) => {
                        let code = close_code_num(frame.as_ref());
                        return Err(match code {
                            4410 => "This pairing code expired. Show a new one on the computer.".to_string(),
                            4001 | 4003 => "Pairing was declined or rejected by the remote computer.".to_string(),
                            4400 => "Update Codync on the remote computer or this app to pair.".to_string(),
                            _ => "Connection closed before pairing completed.".to_string(),
                        });
                    }
                    Message::Text(text) => {
                        let Ok(wire) = serde_json::from_str::<Value>(&text) else {
                            continue;
                        };
                        match wire.get("t").and_then(|v| v.as_str()) {
                            Some("reject") => {
                                let code = wire.get("code").and_then(|v| v.as_str()).unwrap_or("");
                                let _ = ws.close(None).await;
                                return Err(reject_pair_message(code, &wire));
                            }
                            Some("f") => {
                                let Some(c) = wire.get("c").and_then(|v| v.as_u64()) else {
                                    let _ = ws.close(None).await;
                                    return Err("Encrypted channel error while pairing.".to_string());
                                };
                                let Some(d) = wire.get("d").and_then(|v| v.as_str()) else {
                                    let _ = ws.close(None).await;
                                    return Err("Encrypted channel error while pairing.".to_string());
                                };
                                let inner = codec
                                    .open_frame_json(c, d)
                                    .map_err(|_| "Encrypted channel error while pairing.".to_string())?;
                                let Some(inner) = inner else {
                                    continue;
                                };
                                if inner.get("id").and_then(|v| v.as_u64()) != Some(1) {
                                    continue;
                                }
                                if let Some(err_obj) = inner.get("err") {
                                    let status = err_obj.get("status").and_then(|v| v.as_u64()).unwrap_or(403);
                                    let msg = err_obj
                                        .get("message")
                                        .and_then(|v| v.as_str())
                                        .map(ToString::to_string)
                                        .unwrap_or_else(|| format!("Pairing failed ({status})."));
                                    let _ = ws.close(None).await;
                                    return Err(msg);
                                }
                                if let Some(ok_obj) = inner.get("ok").and_then(|v| v.as_object()) {
                                    let cid = ok_obj
                                        .get("computerId")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or(&params.computer_id);
                                    if cid != params.computer_id {
                                        let _ = ws.close(None).await;
                                        return Err("The remote computer returned an unexpected identity.".to_string());
                                    }
                                    let name = ok_obj
                                        .get("name")
                                        .and_then(|v| v.as_str())
                                        .map(str::trim)
                                        .unwrap_or("")
                                        .to_string();
                                    let _ = ws.close(None).await;
                                    return Ok(DirectPairResult {
                                        computer_id: cid.to_string(),
                                        name,
                                        url: winner_base_url,
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

pub fn default_pair_timeouts() -> (Duration, Duration) {
    (DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_APPROVAL_TIMEOUT)
}

// ---- Persistent Multiplexed DirectChannel Actor ----

pub type UrlsProvider = Arc<dyn Fn() -> Vec<String> + Send + Sync>;
pub type OnConnectedHook = Arc<dyn Fn(String) + Send + Sync>;
pub type OnRefusedHook = Arc<dyn Fn() + Send + Sync>;

pub struct DirectChannelConfig {
    pub sign_key: String,
    pub device: DeviceKey,
    pub app_version: String,
    pub urls: UrlsProvider,
    pub on_connected: OnConnectedHook,
    pub on_refused: OnRefusedHook,
    pub handshake_timeout: Duration,
    pub idle_timeout: Duration,
}

impl DirectChannelConfig {
    pub fn with_defaults(
        sign_key: String,
        device: DeviceKey,
        app_version: String,
        urls: UrlsProvider,
        on_connected: OnConnectedHook,
        on_refused: OnRefusedHook,
    ) -> Self {
        Self {
            sign_key,
            device,
            app_version,
            urls,
            on_connected,
            on_refused,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        }
    }
}

pub enum SubEvent {
    Data(Value),
    End(Option<ChannelError>),
}

enum ChannelCmd {
    Call {
        method: String,
        body: Value,
        timeout: Duration,
        reply: oneshot::Sender<Result<Value, ChannelError>>,
    },
    Subscribe {
        sub: String,
        body: Value,
        tx: mpsc::UnboundedSender<SubEvent>,
        handle_id: u64,
    },
    Unsubscribe {
        handle_id: u64,
    },
    Reconnect,
    Close,
}

struct ActiveCall {
    wire_id: Option<u32>,
    method: String,
    body: Value,
    deadline: Instant,
    reply: oneshot::Sender<Result<Value, ChannelError>>,
}

struct ActiveSub {
    handle_id: u64,
    wire_id: Option<u32>,
    sub: String,
    body: Value,
    tx: mpsc::UnboundedSender<SubEvent>,
}

#[derive(Clone)]
pub struct DirectChannelHandle {
    sign_key: String,
    tx: mpsc::UnboundedSender<ChannelCmd>,
    next_sub_handle: Arc<std::sync::atomic::AtomicU64>,
}

impl DirectChannelHandle {
    pub fn spawn(config: DirectChannelConfig) -> Result<Self, ChannelError> {
        let host_sign_pub = unb64url_n::<32>(&config.sign_key).map_err(|_| ChannelError {
            status: 400,
            message: "Invalid remote computer signing key.".to_string(),
            version_refusal: None,
        })?;
        let (tx, rx) = mpsc::unbounded_channel();
        let sign_key = config.sign_key.clone();
        tokio::spawn(run_channel_actor(config, host_sign_pub, rx));
        Ok(Self {
            sign_key,
            tx,
            next_sub_handle: Arc::new(std::sync::atomic::AtomicU64::new(1)),
        })
    }

    pub fn sign_key(&self) -> &str {
        &self.sign_key
    }

    pub async fn call(
        &self,
        method: String,
        body: Value,
        timeout: Duration,
    ) -> Result<Value, ChannelError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(ChannelCmd::Call {
                method,
                body,
                timeout,
                reply: reply_tx,
            })
            .map_err(|_| direct_unreachable())?;
        reply_rx.await.unwrap_or_else(|_| Err(direct_unreachable()))
    }

    pub fn subscribe(
        &self,
        sub: String,
        body: Value,
    ) -> (u64, mpsc::UnboundedReceiver<SubEvent>) {
        let handle_id = self
            .next_sub_handle
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let _ = self.tx.send(ChannelCmd::Subscribe {
            sub,
            body,
            tx: ev_tx,
            handle_id,
        });
        (handle_id, ev_rx)
    }

    pub fn unsubscribe(&self, handle_id: u64) {
        let _ = self.tx.send(ChannelCmd::Unsubscribe { handle_id });
    }

    pub fn reconnect(&self) {
        let _ = self.tx.send(ChannelCmd::Reconnect);
    }

    pub fn close(&self) {
        let _ = self.tx.send(ChannelCmd::Close);
    }
}

struct ActorState {
    config: DirectChannelConfig,
    host_sign_pub: [u8; 32],
    ws: Option<WsStream>,
    codec: Option<FrameCodec>,
    calls: Vec<ActiveCall>,
    subs: HashMap<u64, ActiveSub>,
    next_wire_id: u32,
    refusal: Option<ChannelError>,
    backoff_attempt: u32,
    retry_at: Option<Instant>,
    idle_at: Option<Instant>,
    closed: bool,
}

impl ActorState {
    fn next_id(&mut self) -> u32 {
        self.next_wire_id = if self.next_wire_id == u32::MAX {
            1
        } else {
            self.next_wire_id + 1
        };
        self.next_wire_id
    }

    fn has_demand(&self) -> bool {
        !self.calls.is_empty() || !self.subs.is_empty()
    }

    fn next_call_deadline(&self) -> Option<Instant> {
        self.calls.iter().map(|c| c.deadline).min()
    }

    async fn send_inner(&mut self, value: &Value) -> bool {
        let (Some(ws), Some(codec)) = (self.ws.as_mut(), self.codec.as_mut()) else {
            return false;
        };
        let Ok(frames) = codec.seal_json(value) else {
            return false;
        };
        for frame in frames {
            let Ok(text) = serde_json::to_string(&frame) else {
                return false;
            };
            match tokio::time::timeout(
                Duration::from_secs(10),
                ws.send(Message::Text(text.into())),
            )
            .await
            {
                Ok(Ok(())) => {}
                _ => return false,
            }
        }
        true
    }

    async fn flush_pending(&mut self) {
        // Send unassigned calls.
        let mut idx = 0;
        while idx < self.calls.len() {
            if self.calls[idx].wire_id.is_none() {
                let id = self.next_id();
                self.calls[idx].wire_id = Some(id);
                let payload = json!({
                    "id": id,
                    "m": self.calls[idx].method,
                    "b": self.calls[idx].body,
                });
                if !self.send_inner(&payload).await {
                    self.handle_disconnect(1006).await;
                    return;
                }
            }
            idx += 1;
        }

        // Send unassigned subscriptions.
        let pending_subs: Vec<u64> = self
            .subs
            .values()
            .filter(|s| s.wire_id.is_none())
            .map(|s| s.handle_id)
            .collect();
        for handle_id in pending_subs {
            let id = self.next_id();
            let payload = if let Some(sub) = self.subs.get_mut(&handle_id) {
                sub.wire_id = Some(id);
                json!({
                    "id": id,
                    "sub": sub.sub,
                    "b": sub.body,
                })
            } else {
                continue;
            };
            if !self.send_inner(&payload).await {
                self.handle_disconnect(1006).await;
                return;
            }
        }
        self.refresh_idle_timer();
    }

    fn refresh_idle_timer(&mut self) {
        if !self.has_demand() {
            self.retry_at = None;
        }
        if self.ws.is_some() && !self.has_demand() {
            if self.idle_at.is_none() {
                self.idle_at = Some(Instant::now() + self.config.idle_timeout);
            }
        } else {
            self.idle_at = None;
        }
    }

    async fn expire_calls(&mut self) {
        let now = Instant::now();
        let mut expired = Vec::new();
        let mut i = 0;
        while i < self.calls.len() {
            if self.calls[i].deadline <= now {
                expired.push(self.calls.remove(i));
            } else {
                i += 1;
            }
        }
        for call in expired {
            if let Some(id) = call.wire_id {
                let _ = self.send_inner(&json!({ "id": id, "cancel": true })).await;
            }
            let _ = call.reply.send(Err(direct_unreachable()));
        }
        self.refresh_idle_timer();
    }

    fn schedule_retry(&mut self) {
        if self.closed || self.refusal.is_some() || !self.has_demand() {
            return;
        }
        let exp = self.backoff_attempt.min(5);
        self.backoff_attempt = self.backoff_attempt.saturating_add(1);
        let max_ms = 30_000u64.min(1000u64.saturating_mul(1u64 << exp));
        let jitter = crate::crypto::random_bytes::<2>()
            .map(|b| u16::from_be_bytes(b) as u64)
            .unwrap_or(1000)
            % max_ms.max(1);
        self.retry_at = Some(Instant::now() + Duration::from_millis(jitter.max(50)));
    }

    async fn drop_inflight(&mut self, err: ChannelError) {
        self.codec = None;
        let mut i = 0;
        while i < self.calls.len() {
            if self.calls[i].wire_id.is_some() {
                let call = self.calls.remove(i);
                let _ = call.reply.send(Err(err.clone()));
            } else {
                i += 1;
            }
        }
        let inflight_subs: Vec<u64> = self
            .subs
            .values()
            .filter(|s| s.wire_id.is_some())
            .map(|s| s.handle_id)
            .collect();
        for handle_id in inflight_subs {
            if let Some(sub) = self.subs.remove(&handle_id) {
                let _ = sub.tx.send(SubEvent::End(Some(err.clone())));
            }
        }
    }

    async fn refuse(&mut self, err: ChannelError, report: bool) {
        self.refusal = Some(err.clone());
        self.retry_at = None;
        self.idle_at = None;
        if let Some(mut ws) = self.ws.take() {
            let _ = ws.close(None).await;
        }
        self.codec = None;
        for call in self.calls.drain(..) {
            let _ = call.reply.send(Err(err.clone()));
        }
        for (_, sub) in self.subs.drain() {
            let _ = sub.tx.send(SubEvent::End(Some(err.clone())));
        }
        if report {
            (self.config.on_refused)();
        }
    }

    async fn handle_disconnect(&mut self, close_code: u16) {
        if let Some(mut ws) = self.ws.take() {
            let _ = ws.close(None).await;
        }
        self.idle_at = None;
        if close_code == 4001 || close_code == 4003 {
            self.refuse(
                ChannelError {
                    status: 401,
                    message: "This device isn't allowed on that computer anymore.".to_string(),
                    version_refusal: None,
                },
                true,
            )
            .await;
            return;
        }
        if close_code == 4400 {
            self.refuse(
                version_refused(VersionRefusal {
                    version: None,
                    min_app: None,
                }),
                true,
            )
            .await;
            return;
        }
        self.drop_inflight(direct_unreachable()).await;
        if self.has_demand() {
            if close_code == 4011 {
                // Rekey requested by host: reconnect immediately.
                self.backoff_attempt = 0;
                self.retry_at = Some(Instant::now());
            } else {
                self.schedule_retry();
            }
        }
    }

    async fn handle_wire_text(&mut self, text: &str) {
        let Ok(wire) = serde_json::from_str::<Value>(text) else {
            return;
        };
        match wire.get("t").and_then(|v| v.as_str()) {
            Some("reject") => {
                let code = wire.get("code").and_then(|v| v.as_str()).unwrap_or("");
                let msg = wire.get("message").and_then(|v| v.as_str());
                if code == "unauthorized" || code == "revoked" {
                    self.refuse(
                        ChannelError {
                            status: 401,
                            message: msg
                                .unwrap_or("This device isn't allowed on that computer anymore.")
                                .to_string(),
                            version_refusal: None,
                        },
                        true,
                    )
                    .await;
                } else if code == "unsupportedVersion" {
                    self.refuse(version_refused(parse_version_refusal(&wire)), true)
                        .await;
                } else {
                    self.handle_disconnect(1000).await;
                }
            }
            Some("f") => {
                let (Some(c), Some(d)) = (
                    wire.get("c").and_then(|v| v.as_u64()),
                    wire.get("d").and_then(|v| v.as_str()),
                ) else {
                    self.close_broken(4002).await;
                    return;
                };
                let open_res = self
                    .codec
                    .as_mut()
                    .map(|codec| codec.open_frame_json(c, d));
                let inner = match open_res {
                    Some(Ok(Some(v))) => v,
                    Some(Ok(None)) => return,
                    _ => {
                        self.close_broken(4002).await;
                        return;
                    }
                };
                let Some(id) = inner.get("id").and_then(|v| v.as_u64()).and_then(|n| u32::try_from(n).ok()) else {
                    return;
                };

                if let Some(pos) = self.calls.iter().position(|c| c.wire_id == Some(id)) {
                    let has_ok = inner.get("ok").is_some();
                    let err_val = inner.get("err");
                    if !has_ok && err_val.is_none() {
                        return;
                    }
                    let call = self.calls.remove(pos);
                    if let Some(err_obj) = err_val {
                        let status = err_obj
                            .get("status")
                            .and_then(|v| v.as_u64())
                            .and_then(|n| u16::try_from(n).ok())
                            .unwrap_or(500);
                        let message = err_obj
                            .get("message")
                            .and_then(|v| v.as_str())
                            .map(ToString::to_string)
                            .unwrap_or_else(|| format!("Host error {status}"));
                        let _ = call.reply.send(Err(ChannelError {
                            status,
                            message,
                            version_refusal: None,
                        }));
                    } else {
                        let ok_val = inner.get("ok").cloned().unwrap_or(Value::Null);
                        let _ = call.reply.send(Ok(ok_val));
                    }
                    self.refresh_idle_timer();
                    return;
                }

                let sub_handle = self
                    .subs
                    .values()
                    .find(|s| s.wire_id == Some(id))
                    .map(|s| s.handle_id);
                if let Some(handle_id) = sub_handle {
                    if let Some(ev) = inner.get("ev") {
                        if let Some(sub) = self.subs.get(&handle_id) {
                            let _ = sub.tx.send(SubEvent::Data(ev.clone()));
                        }
                        return;
                    }
                    let ended = inner.get("end").and_then(|v| v.as_bool()).unwrap_or(false);
                    let err_val = inner.get("err");
                    if ended || err_val.is_some() {
                        if let Some(sub) = self.subs.remove(&handle_id) {
                            let err = err_val.map(|err_obj| ChannelError {
                                status: err_obj
                                    .get("status")
                                    .and_then(|v| v.as_u64())
                                    .and_then(|n| u16::try_from(n).ok())
                                    .unwrap_or(500),
                                message: err_obj
                                    .get("message")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("Host error")
                                    .to_string(),
                                version_refusal: None,
                            });
                            let _ = sub.tx.send(SubEvent::End(err));
                        }
                        self.refresh_idle_timer();
                    }
                }
            }
            _ => {}
        }
    }

    async fn close_broken(&mut self, code: u16) {
        if let Some(mut ws) = self.ws.take() {
            let _ = ws
                .close(Some(CloseFrame {
                    code: CloseCode::from(code),
                    reason: "".into(),
                }))
                .await;
        }
        self.handle_disconnect(code).await;
    }

    async fn handle_cmd(&mut self, cmd: ChannelCmd) {
        match cmd {
            ChannelCmd::Call {
                method,
                body,
                timeout,
                reply,
            } => {
                if let Some(refusal) = &self.refusal {
                    let _ = reply.send(Err(refusal.clone()));
                    return;
                }
                self.calls.push(ActiveCall {
                    wire_id: None,
                    method,
                    body,
                    deadline: Instant::now() + timeout,
                    reply,
                });
                self.idle_at = None;
                if self.ws.is_some() {
                    self.flush_pending().await;
                } else if self.retry_at.is_none() {
                    self.retry_at = Some(Instant::now());
                }
            }
            ChannelCmd::Subscribe {
                sub,
                body,
                tx,
                handle_id,
            } => {
                if let Some(refusal) = &self.refusal {
                    let _ = tx.send(SubEvent::End(Some(refusal.clone())));
                    return;
                }
                self.subs.insert(
                    handle_id,
                    ActiveSub {
                        handle_id,
                        wire_id: None,
                        sub,
                        body,
                        tx,
                    },
                );
                self.idle_at = None;
                if self.ws.is_some() {
                    self.flush_pending().await;
                } else if self.retry_at.is_none() {
                    self.retry_at = Some(Instant::now());
                }
            }
            ChannelCmd::Unsubscribe { handle_id } => {
                if let Some(sub) = self.subs.remove(&handle_id) {
                    if let Some(id) = sub.wire_id {
                        let _ = self.send_inner(&json!({ "id": id, "cancel": true })).await;
                    }
                    self.refresh_idle_timer();
                }
            }
            ChannelCmd::Reconnect => {
                if self.closed {
                    return;
                }
                self.refusal = None;
                self.backoff_attempt = 0;
                self.retry_at = None;
                self.idle_at = None;
                if let Some(mut ws) = self.ws.take() {
                    let _ = ws.close(None).await;
                }
                self.drop_inflight(direct_unreachable()).await;
                if self.has_demand() {
                    self.retry_at = Some(Instant::now());
                }
            }
            ChannelCmd::Close => {
                self.closed = true;
                self.refuse(
                    ChannelError {
                        status: 0,
                        message: "Disconnected.".to_string(),
                        version_refusal: None,
                    },
                    false,
                )
                .await;
            }
        }
    }
}

async fn sleep_until_opt(target: Option<Instant>) {
    match target {
        Some(instant) => tokio::time::sleep_until(instant).await,
        None => std::future::pending::<()>().await,
    }
}

async fn run_channel_actor(
    config: DirectChannelConfig,
    host_sign_pub: [u8; 32],
    mut rx: mpsc::UnboundedReceiver<ChannelCmd>,
) {
    let mut state = ActorState {
        config,
        host_sign_pub,
        ws: None,
        codec: None,
        calls: Vec::new(),
        subs: HashMap::new(),
        next_wire_id: 0,
        refusal: None,
        backoff_attempt: 0,
        retry_at: None,
        idle_at: None,
        closed: false,
    };

    while !state.closed {
        if state.ws.is_some() {
            let next_call = state.next_call_deadline();
            let idle_at = state.idle_at;
            tokio::select! {
                cmd = rx.recv() => {
                    match cmd {
                        Some(c) => state.handle_cmd(c).await,
                        None => break,
                    }
                }
                _ = sleep_until_opt(next_call) => {
                    state.expire_calls().await;
                }
                _ = sleep_until_opt(idle_at) => {
                    if !state.has_demand() {
                        state.idle_at = None;
                        if let Some(mut ws) = state.ws.take() {
                            let _ = ws.close(None).await;
                        }
                        state.codec = None;
                    }
                }
                incoming = async {
                    match state.ws.as_mut() {
                        Some(ws) => ws.next().await,
                        None => std::future::pending().await,
                    }
                } => {
                    match incoming {
                        Some(Ok(Message::Text(text))) => {
                            state.handle_wire_text(&text).await;
                        }
                        Some(Ok(Message::Ping(payload))) => {
                            if let Some(ws) = state.ws.as_mut() {
                                let _ = ws.send(Message::Pong(payload)).await;
                            }
                        }
                        Some(Ok(Message::Close(frame))) => {
                            let code = close_code_num(frame.as_ref());
                            state.handle_disconnect(code).await;
                        }
                        Some(Ok(_)) => {}
                        Some(Err(_)) | None => {
                            state.handle_disconnect(1006).await;
                        }
                    }
                }
            }
            continue;
        }

        // Disconnected state: either wait for demand/retry timer or dial immediately.
        let should_dial_now = state.refusal.is_none()
            && state.has_demand()
            && state.retry_at.is_some_and(|t| t <= Instant::now());

        if should_dial_now {
            state.retry_at = None;
            let candidates: Vec<(String, String)> = (state.config.urls)()
                .into_iter()
                .filter_map(|base| to_channel_url(&base).map(|ws| (base, ws)))
                .collect();
            if candidates.is_empty() {
                state.schedule_retry();
                continue;
            }

            let race = race_candidates(
                candidates,
                state.config.device.clone(),
                state.host_sign_pub,
                state.config.app_version.clone(),
                false,
                state.config.handshake_timeout,
            );
            tokio::pin!(race);

            let mut restart_dial = false;
            loop {
                let next_call = state.next_call_deadline();
                tokio::select! {
                    res = &mut race => {
                        match res {
                            Ok((winner_base, ws, codec)) => {
                                state.ws = Some(ws);
                                state.codec = Some(codec);
                                state.backoff_attempt = 0;
                                state.retry_at = None;
                                (state.config.on_connected)(winner_base);
                                state.flush_pending().await;
                            }
                            Err(RacerFailure::Refusal(err)) => {
                                state.refuse(err, true).await;
                            }
                            Err(RacerFailure::Transient(_)) | Err(RacerFailure::PairFatal(_)) => {
                                state.schedule_retry();
                            }
                        }
                        break;
                    }
                    _ = sleep_until_opt(next_call) => {
                        state.expire_calls().await;
                        if !state.has_demand() {
                            break;
                        }
                    }
                    cmd = rx.recv() => {
                        match cmd {
                            Some(ChannelCmd::Reconnect) => {
                                state.handle_cmd(ChannelCmd::Reconnect).await;
                                restart_dial = true;
                                break;
                            }
                            Some(ChannelCmd::Close) => {
                                state.handle_cmd(ChannelCmd::Close).await;
                                break;
                            }
                            Some(other) => {
                                state.handle_cmd(other).await;
                                if !state.has_demand() {
                                    break;
                                }
                            }
                            None => {
                                state.closed = true;
                                break;
                            }
                        }
                    }
                }
            }
            if restart_dial {
                continue;
            }
            continue;
        }

        let next_call = state.next_call_deadline();
        let retry_at = if state.has_demand() && state.refusal.is_none() {
            state.retry_at
        } else {
            state.retry_at = None;
            None
        };
        tokio::select! {
            cmd = rx.recv() => {
                match cmd {
                    Some(c) => state.handle_cmd(c).await,
                    None => break,
                }
            }
            _ = sleep_until_opt(next_call) => {
                state.expire_calls().await;
            }
            _ = sleep_until_opt(retry_at) => {
                // Loop iterates and enters dial phase immediately.
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{
        b64url, computer_id_raw, derive_channel_keys, hs1_sign_input, kem_encapsulate,
        transcript_hash, unb64url, unb64url_n, verify_ed25519, CHUNK_SIZE, KEM_PUB,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_async;

    /// Minimal mock `codync-host` `/channel?v=1` server implementing host-side §6 X-Wing v2 handshake + frames.
    async fn spawn_mock_host(
        host_key: DeviceKey,
        mode: &'static str,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let connections = Arc::new(AtomicUsize::new(0));

        let handle = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let conn_idx = connections.fetch_add(1, Ordering::SeqCst);
                let host_key = host_key.clone();
                tokio::spawn(async move {
                    let Ok(mut ws) = accept_async(tcp).await else {
                        return;
                    };
                    let Some(Ok(Message::Text(hello_raw))) = ws.next().await else {
                        return;
                    };
                    let hello: Value = serde_json::from_str(&hello_raw).unwrap();
                    assert_eq!(hello["t"], "hello");
                    assert_eq!(hello["v"], 2);
                    let dk = unb64url_n::<32>(hello["dk"].as_str().unwrap()).unwrap();
                    let ek_d = unb64url(hello["ek"].as_str().unwrap()).unwrap();
                    assert_eq!(ek_d.len(), KEM_PUB);
                    let nonce = unb64url_n::<32>(hello["n"].as_str().unwrap()).unwrap();
                    let sig = unb64url_n::<64>(hello["sig"].as_str().unwrap()).unwrap();
                    let cid_raw = computer_id_raw(host_key.public_bytes());
                    verify_ed25519(&dk, &hs1_sign_input(&cid_raw, &dk, &ek_d, &nonce), &sig)
                        .expect("client hs1 sig valid");

                    match mode {
                        "revoke" => {
                            let _ = ws
                                .close(Some(CloseFrame {
                                    code: CloseCode::from(4003),
                                    reason: "revoked".into(),
                                }))
                                .await;
                            return;
                        }
                        "unsupported_with_versions" => {
                            let reject = json!({
                                "t": "reject",
                                "code": "unsupportedVersion",
                                "message": "Update Codync",
                                "version": "2.60.0",
                                "minApp": "2.60.0",
                            });
                            let _ = ws.send(Message::Text(reject.to_string().into())).await;
                            let _ = ws
                                .close(Some(CloseFrame {
                                    code: CloseCode::from(4400),
                                    reason: "rejected".into(),
                                }))
                                .await;
                            return;
                        }
                        "unsupported_pre_pq" => {
                            let reject = json!({
                                "t": "reject",
                                "code": "unsupportedVersion",
                                "message": "Unsupported protocol version",
                            });
                            let _ = ws.send(Message::Text(reject.to_string().into())).await;
                            let _ = ws
                                .close(Some(CloseFrame {
                                    code: CloseCode::from(4400),
                                    reason: "rejected".into(),
                                }))
                                .await;
                            return;
                        }
                        "close_4400" => {
                            let _ = ws
                                .close(Some(CloseFrame {
                                    code: CloseCode::from(4400),
                                    reason: "unsupported".into(),
                                }))
                                .await;
                            return;
                        }
                        _ => {}
                    }

                    let (ct, shared) = kem_encapsulate(&ek_d).unwrap();
                    let th = transcript_hash(&cid_raw, &dk, &ek_d, &nonce, &ct);
                    let mut hs2_sig = host_key.sign(&th);
                    if mode == "bad_welcome_sig" {
                        hs2_sig[0] ^= 0xff;
                    }
                    let keys = derive_channel_keys(&shared, &th).unwrap();
                    // Swap d2h / h2d on host side!
                    let mut host_codec = FrameCodec::new(crate::crypto::ChannelKeys {
                        d2h: keys.h2d,
                        h2d: keys.d2h,
                    });

                    let welcome = json!({
                        "t": "welcome",
                        "v": 2,
                        "ct": b64url(&ct),
                        "sig": b64url(&hs2_sig),
                    });
                    ws.send(Message::Text(welcome.to_string().into()))
                        .await
                        .unwrap();

                    if mode == "ping" {
                        ws.send(Message::Ping(b"keepalive".to_vec().into()))
                            .await
                            .unwrap();
                    }

                    let mut saw_pong = false;
                    while let Some(Ok(msg)) = ws.next().await {
                        if let Message::Pong(p) = msg {
                            if p.as_ref() == b"keepalive" {
                                saw_pong = true;
                            }
                            continue;
                        }
                        let Message::Text(text) = msg else {
                            continue;
                        };
                        let wire: Value = serde_json::from_str(&text).unwrap();
                        if wire["t"] != "f" {
                            continue;
                        }
                        let inner = host_codec
                            .open_frame_json(wire["c"].as_u64().unwrap(), wire["d"].as_str().unwrap())
                            .unwrap();
                        let Some(inner) = inner else {
                            continue;
                        };
                        let id = inner["id"].as_u64().unwrap();
                        if inner.get("cancel").and_then(|v| v.as_bool()) == Some(true) {
                            continue;
                        }
                        if let Some(m) = inner.get("m").and_then(|v| v.as_str()) {
                            let reply = match m {
                                "pair" if mode == "hold_pair" => {
                                    // Hold waiting for user approval until client cancels.
                                    tokio::time::sleep(Duration::from_secs(30)).await;
                                    return;
                                }
                                "pair" => {
                                    assert_eq!(inner["b"]["platform"], "macos");
                                    json!({
                                        "id": id,
                                        "ok": {
                                            "computerId": computer_id(host_key.public_bytes()),
                                            "name": "Mock Studio",
                                        }
                                    })
                                }
                                "echoBig" => {
                                    let big = "Z".repeat(CHUNK_SIZE + 77);
                                    json!({ "id": id, "ok": { "payload": big } })
                                }
                                "checkPong" => {
                                    json!({ "id": id, "ok": { "pong": saw_pong } })
                                }
                                "rekeyMe" if mode == "rekey" && conn_idx == 0 => {
                                    let _ = ws
                                        .close(Some(CloseFrame {
                                            code: CloseCode::from(4011),
                                            reason: "rekey".into(),
                                        }))
                                        .await;
                                    return;
                                }
                                _ => json!({ "id": id, "ok": { "method": m, "conn": conn_idx } }),
                            };
                            for f in host_codec.seal_json(&reply).unwrap() {
                                ws.send(Message::Text(serde_json::to_string(&f).unwrap().into()))
                                    .await
                                    .unwrap();
                            }
                        } else if inner.get("sub").and_then(|v| v.as_str()) == Some("events") {
                            let ev1 = json!({ "id": id, "ev": { "type": "hello", "rev": 1 } });
                            let end = json!({ "id": id, "end": true });
                            for msg in [ev1, end] {
                                for f in host_codec.seal_json(&msg).unwrap() {
                                    ws.send(Message::Text(serde_json::to_string(&f).unwrap().into()))
                                        .await
                                        .unwrap();
                                }
                            }
                        }
                    }
                });
            }
        });

        (base_url, handle)
    }

    #[tokio::test]
    async fn pair_direct_races_bad_and_good_urls_and_verifies_check_code() {
        let host_key = DeviceKey::from_seed([0x11; 32]);
        let device_key = DeviceKey::from_seed([0x22; 32]);
        let (good_url, server) = spawn_mock_host(host_key.clone(), "normal").await;

        let expected_code = pair_check_code(device_key.public_bytes(), host_key.public_bytes());
        let mut seen_code = None;
        let (_cancel_tx, cancel_rx) = oneshot::channel();

        let res = pair_direct(
            DirectPairParams {
                computer_id: computer_id(host_key.public_bytes()),
                sign_key: b64url(host_key.public_bytes()),
                code: b64url(&[0x33; 16]),
                urls: vec!["http://127.0.0.1:1".to_string(), good_url.clone()],
                device: device_key,
                device_name: "Test Mac".to_string(),
                app_version: "2.55.0".to_string(),
                connect_timeout: Duration::from_secs(5),
                approval_timeout: Duration::from_secs(5),
            },
            cancel_rx,
            |code| seen_code = Some(code),
        )
        .await
        .expect("pairing succeeds");

        assert_eq!(seen_code.as_deref(), Some(expected_code.as_str()));
        assert_eq!(res.name, "Mock Studio");
        assert_eq!(res.url, good_url);
        server.abort();
    }

    #[tokio::test]
    async fn direct_channel_handles_multichunk_calls_streams_and_revocation() {
        let host_key = DeviceKey::from_seed([0x41; 32]);
        let device_key = DeviceKey::from_seed([0x42; 32]);
        let (good_url, server) = spawn_mock_host(host_key.clone(), "normal").await;

        let handle = DirectChannelHandle::spawn(DirectChannelConfig::with_defaults(
            b64url(host_key.public_bytes()),
            device_key.clone(),
            "2.55.0".into(),
            Arc::new(move || vec![good_url.clone()]),
            Arc::new(|_| {}),
            Arc::new(|| {}),
        ))
        .unwrap();

        let big = handle
            .call("echoBig".into(), json!({}), Duration::from_secs(5))
            .await
            .expect("multichunk call succeeds");
        assert_eq!(big["payload"].as_str().unwrap().len(), CHUNK_SIZE + 77);

        let (_sub_id, mut sub_rx) = handle.subscribe("events".into(), json!({ "since": 0 }));
        match sub_rx.recv().await {
            Some(SubEvent::Data(ev)) => assert_eq!(ev["type"], "hello"),
            other => panic!("unexpected event: {:?}", other.is_some()),
        }
        match sub_rx.recv().await {
            Some(SubEvent::End(None)) => {}
            _ => panic!("expected clean stream end"),
        }

        handle.close();
        server.abort();

        // Revocation (close code 4003) must permanently refuse with 401.
        let (revoke_url, revoke_server) = spawn_mock_host(host_key.clone(), "revoke").await;
        let refused = Arc::new(AtomicUsize::new(0));
        let refused_clone = refused.clone();
        let rev_handle = DirectChannelHandle::spawn(DirectChannelConfig::with_defaults(
            b64url(host_key.public_bytes()),
            device_key,
            "2.55.0".into(),
            Arc::new(move || vec![revoke_url.clone()]),
            Arc::new(|_| {}),
            Arc::new(move || {
                refused_clone.fetch_add(1, Ordering::SeqCst);
            }),
        ))
        .unwrap();

        let err = rev_handle
            .call("hello".into(), json!({}), Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(err.status, 401);
        assert_eq!(refused.load(Ordering::SeqCst), 1);
        rev_handle.close();
        revoke_server.abort();
    }

    #[tokio::test]
    async fn direct_channel_reconnects_immediately_after_4011_rekey() {
        let host_key = DeviceKey::from_seed([0x51; 32]);
        let device_key = DeviceKey::from_seed([0x52; 32]);
        let (rekey_url, server) = spawn_mock_host(host_key.clone(), "rekey").await;

        let handle = DirectChannelHandle::spawn(DirectChannelConfig::with_defaults(
            b64url(host_key.public_bytes()),
            device_key,
            "2.55.0".into(),
            Arc::new(move || vec![rekey_url.clone()]),
            Arc::new(|_| {}),
            Arc::new(|| {}),
        ))
        .unwrap();

        let first = handle
            .call("rekeyMe".into(), json!({}), Duration::from_secs(5))
            .await;
        assert!(first.is_err());

        // Subsequent call reconnects on a fresh handshake (conn == 1).
        let second = handle
            .call("hello".into(), json!({}), Duration::from_secs(5))
            .await
            .expect("call succeeds after 4011 rekey");
        assert_eq!(second["conn"], 1);
        handle.close();
        server.abort();
    }

    #[tokio::test]
    async fn pair_direct_cancels_cleanly_while_waiting_for_approval() {
        let host_key = DeviceKey::from_seed([0x61; 32]);
        let device_key = DeviceKey::from_seed([0x62; 32]);
        let (hold_url, server) = spawn_mock_host(host_key.clone(), "hold_pair").await;
        let (cancel_tx, cancel_rx) = oneshot::channel();
        let cancel_slot = Arc::new(std::sync::Mutex::new(Some(cancel_tx)));
        let cancel_slot_cb = cancel_slot.clone();

        let err = pair_direct(
            DirectPairParams {
                computer_id: computer_id(host_key.public_bytes()),
                sign_key: b64url(host_key.public_bytes()),
                code: b64url(&[0x63; 16]),
                urls: vec![hold_url],
                device: device_key,
                device_name: "Cancel Mac".into(),
                app_version: "2.55.0".into(),
                connect_timeout: Duration::from_secs(5),
                approval_timeout: Duration::from_secs(30),
            },
            cancel_rx,
            move |_| {
                if let Some(tx) = cancel_slot_cb.lock().unwrap().take() {
                    let _ = tx.send(());
                }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err, "Pairing cancelled.");
        server.abort();
    }

    #[tokio::test]
    async fn pair_direct_rejects_wrong_host_signing_key() {
        let real_host_key = DeviceKey::from_seed([0x71; 32]);
        let expected_other_key = DeviceKey::from_seed([0x72; 32]);
        let device_key = DeviceKey::from_seed([0x73; 32]);
        let (url, server) = spawn_mock_host(real_host_key, "normal").await;
        let (_cancel_tx, cancel_rx) = oneshot::channel();

        let err = pair_direct(
            DirectPairParams {
                computer_id: computer_id(expected_other_key.public_bytes()),
                sign_key: b64url(expected_other_key.public_bytes()),
                code: b64url(&[0x74; 16]),
                urls: vec![url],
                device: device_key,
                device_name: "Test Mac".into(),
                app_version: "2.55.0".into(),
                connect_timeout: Duration::from_secs(5),
                approval_timeout: Duration::from_secs(5),
            },
            cancel_rx,
            |_| panic!("should not reach approval when host key mismatches"),
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("signing key") || err.contains("reach"),
            "unexpected error: {err}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn direct_channel_replies_to_rfc6455_ping_frames() {
        let host_key = DeviceKey::from_seed([0x81; 32]);
        let device_key = DeviceKey::from_seed([0x82; 32]);
        let (ping_url, server) = spawn_mock_host(host_key.clone(), "ping").await;

        let handle = DirectChannelHandle::spawn(DirectChannelConfig::with_defaults(
            b64url(host_key.public_bytes()),
            device_key,
            "2.55.0".into(),
            Arc::new(move || vec![ping_url.clone()]),
            Arc::new(|_| {}),
            Arc::new(|| {}),
        ))
        .unwrap();

        let first = handle
            .call("hello".into(), json!({}), Duration::from_secs(5))
            .await
            .expect("first call succeeds");
        assert_eq!(first["method"], "hello");

        // Give the mock host a moment to process our Pong before checking.
        tokio::time::sleep(Duration::from_millis(30)).await;
        let check = handle
            .call("checkPong".into(), json!({}), Duration::from_secs(5))
            .await
            .expect("checkPong succeeds");
        assert_eq!(check["pong"], true);

        handle.close();
        server.abort();
    }

    #[tokio::test]
    async fn race_deadline_preserves_recorded_refusal_over_stalled_address() {
        let host_key = DeviceKey::from_seed([0x91; 32]);
        let device_key = DeviceKey::from_seed([0x92; 32]);
        let (revoke_url, revoke_server) = spawn_mock_host(host_key.clone(), "revoke").await;

        // Second candidate accepts TCP and stalls forever without replying.
        let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_url = format!("http://{}", stall_listener.local_addr().unwrap());
        let stall_server = tokio::spawn(async move {
            if let Ok((_tcp, _)) = stall_listener.accept().await {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });

        let mut cfg = DirectChannelConfig::with_defaults(
            b64url(host_key.public_bytes()),
            device_key,
            "2.55.0".into(),
            Arc::new(move || vec![revoke_url.clone(), stall_url.clone()]),
            Arc::new(|_| {}),
            Arc::new(|| {}),
        );
        cfg.handshake_timeout = Duration::from_millis(250);
        let handle = DirectChannelHandle::spawn(cfg).unwrap();

        let err = handle
            .call("hello".into(), json!({}), Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(err.status, 401);

        handle.close();
        revoke_server.abort();
        stall_server.abort();
    }

    #[test]
    fn app_header_advertises_pq_min_host_version() {
        assert_eq!(MIN_HOST_VERSION, "2.58.1");
        assert_eq!(
            app_header_value("2.58.3"),
            "desktop/2.58.3; minHost=2.58.1"
        );
    }

    #[tokio::test]
    async fn direct_channel_rejects_bad_welcome_signature_as_identity_mismatch() {
        let host_key = DeviceKey::from_seed([0xa1; 32]);
        let device_key = DeviceKey::from_seed([0xa2; 32]);
        let (bad_url, server) = spawn_mock_host(host_key.clone(), "bad_welcome_sig").await;

        let refused = Arc::new(AtomicUsize::new(0));
        let refused_clone = refused.clone();
        let handle = DirectChannelHandle::spawn(DirectChannelConfig::with_defaults(
            b64url(host_key.public_bytes()),
            device_key,
            "2.58.3".into(),
            Arc::new(move || vec![bad_url.clone()]),
            Arc::new(|_| {}),
            Arc::new(move || {
                refused_clone.fetch_add(1, Ordering::SeqCst);
            }),
        ))
        .unwrap();

        let err = handle
            .call("hello".into(), json!({}), Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(err.status, 401);
        assert!(err.message.contains("identity changed"));
        assert_eq!(refused.load(Ordering::SeqCst), 1);

        handle.close();
        server.abort();
    }

    #[tokio::test]
    async fn direct_channel_propagates_unsupported_version_refusal_fields_and_close_4400() {
        let host_key = DeviceKey::from_seed([0xb1; 32]);
        let device_key = DeviceKey::from_seed([0xb2; 32]);

        let (newer_url, newer_server) =
            spawn_mock_host(host_key.clone(), "unsupported_with_versions").await;
        let refused_newer = Arc::new(AtomicUsize::new(0));
        let refused_newer_cb = refused_newer.clone();
        let h_newer = DirectChannelHandle::spawn(DirectChannelConfig::with_defaults(
            b64url(host_key.public_bytes()),
            device_key.clone(),
            "2.58.3".into(),
            Arc::new(move || vec![newer_url.clone()]),
            Arc::new(|_| {}),
            Arc::new(move || {
                refused_newer_cb.fetch_add(1, Ordering::SeqCst);
            }),
        ))
        .unwrap();

        let err = h_newer
            .call("hello".into(), json!({}), Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(err.status, 426);
        assert_eq!(
            err.version_refusal,
            Some(VersionRefusal {
                version: Some("2.60.0".to_string()),
                min_app: Some("2.60.0".to_string()),
            })
        );
        let err_json = serde_json::to_value(&err).unwrap();
        assert_eq!(err_json["versionRefusal"]["version"], "2.60.0");
        assert_eq!(err_json["versionRefusal"]["minApp"], "2.60.0");
        assert_eq!(refused_newer.load(Ordering::SeqCst), 1);
        h_newer.close();
        newer_server.abort();

        let (old_url, old_server) = spawn_mock_host(host_key.clone(), "unsupported_pre_pq").await;
        let h_old = DirectChannelHandle::spawn(DirectChannelConfig::with_defaults(
            b64url(host_key.public_bytes()),
            device_key.clone(),
            "2.58.3".into(),
            Arc::new(move || vec![old_url.clone()]),
            Arc::new(|_| {}),
            Arc::new(|| {}),
        ))
        .unwrap();
        let err_old = h_old
            .call("hello".into(), json!({}), Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(err_old.status, 426);
        assert_eq!(
            err_old.version_refusal,
            Some(VersionRefusal {
                version: None,
                min_app: None,
            })
        );
        h_old.close();
        old_server.abort();

        let (close_url, close_server) = spawn_mock_host(host_key.clone(), "close_4400").await;
        let h_close = DirectChannelHandle::spawn(DirectChannelConfig::with_defaults(
            b64url(host_key.public_bytes()),
            device_key,
            "2.58.3".into(),
            Arc::new(move || vec![close_url.clone()]),
            Arc::new(|_| {}),
            Arc::new(|| {}),
        ))
        .unwrap();
        let err_close = h_close
            .call("hello".into(), json!({}), Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(err_close.status, 426);
        assert_eq!(
            err_close.version_refusal,
            Some(VersionRefusal {
                version: None,
                min_app: None,
            })
        );
        h_close.close();
        close_server.abort();
    }
}
