//! Codync Solo: lightweight pure client-only desktop app (Tauri v2 + WKWebView).
//!
//! Security guarantees:
//! - ZERO local `codync-host` binary or process.
//! - ZERO listening TCP/UDP sockets.
//! - ZERO cloud/Clerk authentication or relay fallback.
//! - ZERO analytics, crash uploads, APNs push, or auto-updater phoning home.

pub mod artifacts;
pub mod channel;
pub mod crypto;
pub mod direct;
pub mod files;
pub mod menu;
pub mod pairing;
pub mod previews;
pub mod storage;

use crate::artifacts::ArtifactStore;
use crate::direct::{DirectManager, DirectMetaUpdate, DirectState, WireCallReply, WirePairReply};
use crate::files::{
    copy_text_native, read_clipboard_files_native, read_picked_paths, safe_save_name,
    validate_shared_file, FileSaveManager, SharedFileMeta, WirePickedFile,
};
use crate::pairing::{DirectComputer, DirectPairingInput};
use crate::previews::{PreviewStore, PREVIEW_SCHEME};
use crate::storage::{alert_shows, parse_notification_level, ClientPrefs, Storage};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::Mutex;
use tauri::http::{Response, StatusCode};
use tauri::{
    AppHandle, Emitter, Manager, State, Theme, TitleBarStyle, WebviewUrl, WebviewWindowBuilder,
    WindowEvent, Wry,
};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_notification::NotificationExt;
use tauri_plugin_opener::OpenerExt;
use url::Url;

const CHAT_WINDOW_MIN_WIDTH: f64 = 688.0;
const CHAT_WINDOW_MIN_HEIGHT: f64 = 500.0;
pub(crate) const APP_NAME: &str = "Codync Solo";

struct AppState {
    direct: DirectManager,
    artifacts: ArtifactStore,
    previews: PreviewStore,
    files: FileSaveManager,
    storage: Storage,
    prefs: Mutex<ClientPrefs>,
    attended: Arc<AtomicBool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DesktopAlertInput {
    title: String,
    body: String,
    #[serde(default)]
    rings: Option<Vec<String>>,
}

fn computer_name() -> String {
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = std::process::Command::new("/usr/sbin/scutil")
            .args(["--get", "ComputerName"])
            .output()
        {
            if output.status.success() {
                if let Ok(s) = String::from_utf8(output.stdout) {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        return trimmed.to_string();
                    }
                }
            }
        }
    }
    std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Mac".to_string())
}

fn is_allowed_external_url(raw: &str) -> bool {
    let Ok(parsed) = Url::parse(raw) else {
        return false;
    };
    matches!(parsed.scheme(), "http" | "https" | "mailto")
}

fn is_allowed_settings_url(raw: &str) -> bool {
    raw.starts_with("x-apple.systempreferences:")
}

fn parse_appearance(raw: &str) -> &'static str {
    match raw {
        "light" => "light",
        "dark" => "dark",
        _ => "system",
    }
}

fn should_allow_navigation(url: &Url, preview_active: bool) -> bool {
    let scheme = url.scheme();
    // While a shared PDF is previewed, keep any link inside the PDF from navigating
    // the app or loading external pages (mirrors Electron's `keepArtifactsInFrame`).
    if preview_active {
        return scheme == PREVIEW_SCHEME;
    }
    // On macOS, Wry passes subframe navigations here too; allow http(s) so sandboxed
    // BrowserTab preview iframes render, while blocking file:/javascript:/smb:/etc.
    matches!(
        scheme,
        "tauri" | "codync-artifact" | "codync-preview" | "about" | "blob" | "http" | "https"
    )
}

fn apply_window_theme(app: &AppHandle<Wry>, appearance: &str) {
    if let Some(win) = app.get_webview_window("main") {
        let theme = match appearance {
            "light" => Some(Theme::Light),
            "dark" => Some(Theme::Dark),
            _ => None,
        };
        let _ = win.set_theme(theme);
    }
}

// ---- Tauri IPC Commands: Direct Channel ----

#[tauri::command]
async fn direct_state(state: State<'_, AppState>) -> Result<DirectState, String> {
    Ok(state.direct.state().await)
}

#[tauri::command]
async fn direct_pair(
    state: State<'_, AppState>,
    input: DirectPairingInput,
    attempt_id: Option<String>,
) -> Result<WirePairReply, String> {
    Ok(state.direct.pair(input, attempt_id).await)
}

#[tauri::command]
async fn direct_cancel_pair(
    state: State<'_, AppState>,
    attempt_id: Option<String>,
) -> Result<(), String> {
    state.direct.cancel_pair(attempt_id).await;
    Ok(())
}

#[tauri::command]
async fn direct_remove(state: State<'_, AppState>, computer_id: String) -> Result<(), String> {
    state.direct.remove(&computer_id).await
}

#[tauri::command]
async fn direct_update_urls(
    state: State<'_, AppState>,
    computer_id: String,
    urls: Vec<String>,
) -> Result<Option<DirectComputer>, String> {
    state.direct.update_urls(&computer_id, urls).await
}

#[tauri::command]
async fn direct_update_meta(
    state: State<'_, AppState>,
    computer_id: String,
    meta: DirectMetaUpdate,
) -> Result<(), String> {
    state.direct.update_meta(&computer_id, meta).await
}

#[tauri::command]
async fn direct_reconnect(state: State<'_, AppState>, computer_id: String) -> Result<(), String> {
    state.direct.reconnect(&computer_id).await;
    Ok(())
}

#[tauri::command]
async fn direct_call(
    state: State<'_, AppState>,
    computer_id: String,
    method: String,
    body: Value,
    timeout_ms: u64,
) -> Result<WireCallReply, String> {
    Ok(state
        .direct
        .call(&computer_id, method, body, timeout_ms)
        .await)
}

#[tauri::command]
async fn direct_stream_open(
    state: State<'_, AppState>,
    id: String,
    computer_id: String,
    path: String,
) -> Result<(), String> {
    state.direct.open_stream(id, computer_id, path).await;
    Ok(())
}

#[tauri::command]
async fn direct_stream_close(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state.direct.close_stream(&id).await;
    Ok(())
}

// ---- Tauri IPC Commands: Artifacts ----

#[tauri::command]
fn artifacts_show(
    state: State<'_, AppState>,
    id: String,
    html_base64: String,
) -> Result<(), String> {
    state.artifacts.show_base64(&id, &html_base64)
}

#[tauri::command]
fn artifacts_open_in_browser(
    app: AppHandle<Wry>,
    state: State<'_, AppState>,
    id: String,
    html_base64: String,
) -> Result<(), String> {
    let path = state.artifacts.write_temp_html(&id, &html_base64)?;
    app.opener()
        .open_path(path.to_string_lossy().to_string(), None::<&str>)
        .map_err(|e| format!("Failed to open artifact in browser: {e}"))
}

// ---- Tauri IPC Commands: Shared PDF Previews ----

#[tauri::command]
fn previews_show(
    state: State<'_, AppState>,
    id: String,
    pdf_base64: String,
) -> Result<String, String> {
    state.previews.show_base64(&id, &pdf_base64)
}

#[tauri::command]
fn previews_hide(state: State<'_, AppState>, id: String) {
    state.previews.hide(&id);
}

#[tauri::command]
fn previews_clear(state: State<'_, AppState>) {
    state.previews.clear();
}

// ---- Tauri IPC Commands: File Saves & Pickers ----

#[tauri::command]
async fn files_begin(
    app: AppHandle<Wry>,
    state: State<'_, AppState>,
    file: SharedFileMeta,
) -> Result<Option<String>, String> {
    validate_shared_file(&file)?;
    let suggested = safe_save_name(&file.name);
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_file_name(&suggested)
        .save_file(move |path| {
            let _ = tx.send(path);
        });
    let chosen = rx.await.ok().flatten();
    let Some(file_path) = chosen else {
        return Ok(None);
    };
    let dest = file_path
        .into_path()
        .map_err(|_| "Unsupported destination path".to_string())?;
    let id = state.files.begin(dest, file).await?;
    Ok(Some(id))
}

#[tauri::command]
async fn files_write(
    state: State<'_, AppState>,
    id: String,
    offset: usize,
    data_base64: String,
) -> Result<(), String> {
    state.files.write(&id, offset, &data_base64).await
}

#[tauri::command]
async fn files_finish(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state.files.finish(&id).await
}

#[tauri::command]
async fn files_cancel(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state.files.cancel(&id).await;
    Ok(())
}

#[tauri::command]
async fn app_pick_files(app: AppHandle<Wry>) -> Result<Vec<WirePickedFile>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog().file().pick_files(move |paths| {
        let _ = tx.send(paths);
    });
    let Some(chosen) = rx.await.ok().flatten() else {
        return Ok(Vec::new());
    };
    let paths: Vec<_> = chosen
        .into_iter()
        .filter_map(|p| p.into_path().ok())
        .collect();
    tokio::task::spawn_blocking(move || read_picked_paths(paths))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn app_pick_export(app: AppHandle<Wry>) -> Result<Option<String>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .add_filter("Bot export", &["zip"])
        .pick_file(move |path| {
            let _ = tx.send(path);
        });
    let Some(chosen) = rx.await.ok().flatten() else {
        return Ok(None);
    };
    Ok(chosen
        .into_path()
        .ok()
        .map(|p| p.to_string_lossy().to_string()))
}

#[tauri::command]
async fn app_read_clipboard_files() -> Result<Vec<WirePickedFile>, String> {
    tokio::task::spawn_blocking(read_clipboard_files_native)
        .await
        .map_err(|e| e.to_string())
}

// ---- Tauri IPC Commands: Notifications & App UX ----

#[tauri::command]
async fn notifications_level(state: State<'_, AppState>) -> Result<String, String> {
    Ok(state.prefs.lock().await.notification_level.clone())
}

#[tauri::command]
async fn notifications_set_level(
    state: State<'_, AppState>,
    level: String,
) -> Result<String, String> {
    let selected = parse_notification_level(&level).to_string();
    let mut guard = state.prefs.lock().await;
    if guard.notification_level != selected {
        let mut next = guard.clone();
        next.notification_level = selected;
        match state.storage.save_prefs(&next) {
            Ok(()) => *guard = next,
            Err(err) => {
                eprintln!("[codync-solo] failed to persist notification preference: {err}");
            }
        }
    }
    Ok(guard.notification_level.clone())
}

#[tauri::command]
async fn notifications_show(
    app: AppHandle<Wry>,
    state: State<'_, AppState>,
    alert: DesktopAlertInput,
) -> Result<(), String> {
    let level = state.prefs.lock().await.notification_level.clone();
    if !alert_shows(&level, alert.rings.as_deref()) {
        return Ok(());
    }
    let _ = app
        .notification()
        .builder()
        .title(&alert.title)
        .body(&alert.body)
        .show();
    Ok(())
}

#[tauri::command]
fn app_attended(state: State<'_, AppState>) -> bool {
    state.attended.load(Ordering::Relaxed)
}

#[tauri::command]
fn app_open_external(app: AppHandle<Wry>, url: String) -> Result<(), String> {
    if !is_allowed_external_url(&url) {
        return Err("Refused to open URL with disallowed scheme".to_string());
    }
    app.opener()
        .open_url(&url, None::<&str>)
        .map_err(|e| format!("Failed to open URL: {e}"))
}

#[tauri::command]
fn app_open_settings(app: AppHandle<Wry>, url: String) -> Result<(), String> {
    if !is_allowed_settings_url(&url) {
        return Err("Refused to open disallowed settings URL".to_string());
    }
    app.opener()
        .open_url(&url, None::<&str>)
        .map_err(|e| format!("Failed to open settings: {e}"))
}

#[tauri::command]
fn app_copy(text: String) -> Result<(), String> {
    copy_text_native(&text)
}

#[tauri::command]
fn app_show_window(app: AppHandle<Wry>) {
    menu::show_main_window(&app);
}

#[tauri::command]
fn app_set_attention(app: AppHandle<Wry>, needs_attention: bool) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.set_badge_label(needs_attention.then(|| "•".to_string()));
    }
}

#[tauri::command]
async fn app_appearance(state: State<'_, AppState>) -> Result<String, String> {
    Ok(state.prefs.lock().await.appearance.clone())
}

#[tauri::command]
async fn app_set_appearance(
    app: AppHandle<Wry>,
    state: State<'_, AppState>,
    value: String,
) -> Result<String, String> {
    let selected = parse_appearance(&value).to_string();
    let applied = {
        let mut guard = state.prefs.lock().await;
        if guard.appearance != selected {
            let mut next = guard.clone();
            next.appearance = selected;
            match state.storage.save_prefs(&next) {
                Ok(()) => *guard = next,
                Err(err) => {
                    eprintln!("[codync-solo] failed to persist appearance preference: {err}");
                }
            }
        }
        guard.appearance.clone()
    };
    apply_window_theme(&app, &applied);
    Ok(applied)
}

#[tauri::command]
fn app_set_remote_keyboard(app: AppHandle<Wry>, active: bool) -> Result<(), String> {
    let next_menu =
        menu::build_menu_for_mode(&app, active).map_err(|e| format!("menu error: {e}"))?;
    app.set_menu(next_menu)
        .map_err(|e| format!("failed to switch menu: {e}"))?;
    Ok(())
}

#[tauri::command]
fn app_log_error(message: String) {
    // Pure client-only: print renderer errors to local stderr only, never upload telemetry.
    let truncated: String = message.chars().take(1024).collect();
    eprintln!("[codync-solo renderer] {truncated}");
}

#[tauri::command]
async fn app_reset_all_data(app: AppHandle<Wry>, state: State<'_, AppState>) -> Result<(), String> {
    let default_appearance = {
        let mut guard = state.prefs.lock().await;
        state.previews.clear();
        state.files.cancel_all().await;
        state.direct.reset_all_data().await?;
        *guard = ClientPrefs::default();
        guard.appearance.clone()
    };
    apply_window_theme(&app, &default_appearance);
    Ok(())
}

pub fn run() {
    // Install rustls aws-lc-rs provider once for WSS Direct Channel connections.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let storage = Storage::default_app_storage().expect("locate app data directory");
    let artifacts = ArtifactStore::default();
    let artifacts_for_protocol = artifacts.clone();
    let previews = PreviewStore::default();
    let previews_for_protocol = previews.clone();
    let previews_for_nav = previews.clone();
    let previews_for_new_win = previews.clone();
    let previews_for_load = previews.clone();
    #[cfg(target_os = "macos")]
    let previews_for_terminate = previews.clone();
    let files = FileSaveManager::default();
    let attended = Arc::new(AtomicBool::new(true));

    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init());
    #[cfg(target_os = "macos")]
    let builder = builder.on_web_content_process_terminate(move |webview| {
        // A crashed WKWebView never fires JS `pagehide`; clear active previews before reloading
        // so `on_navigation` allows the app's own `tauri://` recovery reload.
        previews_for_terminate.clear();
        if let Err(err) = webview.reload() {
            eprintln!("[codync-solo] failed to reload webview after content process termination: {err}");
        }
    });
    let app = builder
        .register_uri_scheme_protocol("codync-artifact", move |_ctx, request| {
            let id = request
                .uri()
                .host()
                .unwrap_or_default()
                .to_ascii_lowercase();
            match artifacts_for_protocol.get(&id) {
                Some(html) => Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/html; charset=utf-8")
                    .body(html)
                    .unwrap_or_else(|_| Response::new(Vec::new())),
                None => Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .header("content-type", "text/plain; charset=utf-8")
                    .body(Vec::new())
                    .unwrap_or_else(|_| Response::new(Vec::new())),
            }
        })
        .register_uri_scheme_protocol(PREVIEW_SCHEME, move |_ctx, request| {
            let id = request
                .uri()
                .host()
                .unwrap_or_default()
                .to_ascii_lowercase();
            match previews_for_protocol.get(&id) {
                Some(pdf) => Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/pdf")
                    .header("x-content-type-options", "nosniff")
                    .body(pdf)
                    .unwrap_or_else(|_| Response::new(Vec::new())),
                None => Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .header("content-type", "text/plain; charset=utf-8")
                    .body(Vec::new())
                    .unwrap_or_else(|_| Response::new(Vec::new())),
            }
        })
        .setup(move |app| {
            let handle = app.handle().clone();
            let app_version = app.package_info().version.to_string();
            let comp_name = computer_name();
            let prefs = storage.load_prefs();
            let initial_appearance = prefs.appearance.clone();

            let direct = DirectManager::new(
                storage.clone(),
                app_version.clone(),
                comp_name.clone(),
                handle.clone(),
            );

            app.manage(AppState {
                direct,
                artifacts,
                previews,
                files,
                storage,
                prefs: Mutex::new(prefs),
                attended: attended.clone(),
            });

            // Native macOS menu bar with standard Edit PredefinedMenuItems (required for Cmd+C/V/X/A/Z in WKWebView).
            let native_menu = menu::build_menu(&handle)?;
            app.set_menu(native_menu)?;
            app.on_menu_event(|app_handle, event| {
                menu::handle_menu_event(app_handle, event);
            });

            // Inject synchronous boot config BEFORE any page script executes.
            let boot_json = json!({
                "platform": "darwin",
                "appName": APP_NAME,
                "appScheme": "codync",
                "hostPort": 0,
                "appVersion": app_version,
                "clientOnly": true,
                "computerName": comp_name,
                "openedAtLogin": false,
                "debugOpen": Value::Null,
            });
            let init_script = format!("window.__CODYNC_TAURI_BOOT__ = {boot_json};");

            let nav_handle = handle.clone();
            let new_win_handle = handle.clone();
            let mut builder = WebviewWindowBuilder::new(
                app,
                "main",
                WebviewUrl::App("index.html?window=chat".into()),
            )
            .title(APP_NAME)
            .inner_size(1100.0, 760.0)
            .min_inner_size(CHAT_WINDOW_MIN_WIDTH, CHAT_WINDOW_MIN_HEIGHT)
            // Let DOM onDrop receive Finder file drops directly in the reused composer.
            .disable_drag_drop_handler()
            .initialization_script(&init_script)
            .on_page_load(move |_window, payload| {
                if payload.event() == tauri::webview::PageLoadEvent::Started
                    && payload.url().scheme() == "tauri"
                {
                    previews_for_load.clear();
                }
            })
            .on_navigation(move |url| {
                let preview_active = previews_for_nav.is_active();
                if should_allow_navigation(url, preview_active) {
                    return true;
                }
                if !preview_active && url.scheme() == "mailto" {
                    let _ = nav_handle.opener().open_url(url.as_str(), None::<&str>);
                }
                false
            })
            .on_new_window(move |url, _features| {
                if previews_for_new_win.is_active() {
                    return tauri::webview::NewWindowResponse::Deny;
                }
                if matches!(url.scheme(), "http" | "https" | "mailto") {
                    let _ = new_win_handle.opener().open_url(url.as_str(), None::<&str>);
                }
                tauri::webview::NewWindowResponse::Deny
            });

            #[cfg(target_os = "macos")]
            {
                builder = builder
                    .title_bar_style(TitleBarStyle::Overlay)
                    .hidden_title(true);
            }

            let window = builder.build()?;
            apply_window_theme(&handle, &initial_appearance);

            let attended_win = attended.clone();
            let emit_handle = handle.clone();
            let win_for_close = window.clone();
            window.on_window_event(move |event| match event {
                WindowEvent::Focused(focused) => {
                    attended_win.store(*focused, Ordering::Relaxed);
                    let _ = emit_handle.emit("app:attended", *focused);
                }
                #[cfg(target_os = "macos")]
                WindowEvent::CloseRequested { api, .. } => {
                    api.prevent_close();
                    attended_win.store(false, Ordering::Relaxed);
                    let _ = emit_handle.emit("app:attended", false);
                    let _ = win_for_close.hide();
                }
                WindowEvent::Destroyed => {
                    let h = emit_handle.clone();
                    tauri::async_runtime::spawn(async move {
                        if let Some(st) = h.try_state::<AppState>() {
                            st.previews.clear();
                            st.direct.close_all().await;
                            st.files.cancel_all().await;
                        }
                    });
                }
                _ => {}
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            direct_state,
            direct_pair,
            direct_cancel_pair,
            direct_remove,
            direct_update_urls,
            direct_update_meta,
            direct_reconnect,
            direct_call,
            direct_stream_open,
            direct_stream_close,
            artifacts_show,
            artifacts_open_in_browser,
            previews_show,
            previews_hide,
            previews_clear,
            files_begin,
            files_write,
            files_finish,
            files_cancel,
            app_pick_files,
            app_pick_export,
            app_read_clipboard_files,
            notifications_level,
            notifications_set_level,
            notifications_show,
            app_attended,
            app_open_external,
            app_open_settings,
            app_copy,
            app_show_window,
            app_set_attention,
            app_appearance,
            app_set_appearance,
            app_set_remote_keyboard,
            app_log_error,
            app_reset_all_data,
        ])
        .build(tauri::generate_context!())
        .expect("error building Codync Solo");

    app.run(|app_handle, event| match event {
        #[cfg(target_os = "macos")]
        tauri::RunEvent::Reopen {
            has_visible_windows: false,
            ..
        } => {
            menu::show_main_window(app_handle);
        }
        tauri::RunEvent::ExitRequested { .. } | tauri::RunEvent::Exit => {
            let h = app_handle.clone();
            tauri::async_runtime::block_on(async move {
                if let Some(st) = h.try_state::<AppState>() {
                    st.previews.clear();
                    st.direct.close_all().await;
                    st.files.cancel_all().await;
                }
            });
        }
        _ => {}
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_url_validation_allows_only_safe_schemes() {
        assert!(is_allowed_external_url("https://codync.dev"));
        assert!(is_allowed_external_url("http://192.168.1.5:3000"));
        assert!(is_allowed_external_url("mailto:hi@example.com"));
        assert!(!is_allowed_external_url("file:///etc/passwd"));
        assert!(!is_allowed_external_url("javascript:alert(1)"));
        assert!(!is_allowed_external_url("smb://evil/share"));
        assert!(!is_allowed_external_url("codync-network:abc"));
    }

    #[test]
    fn settings_url_validation_allows_only_system_preferences() {
        assert!(is_allowed_settings_url(
            "x-apple.systempreferences:com.apple.preference.security"
        ));
        assert!(!is_allowed_settings_url("https://example.com"));
        assert!(!is_allowed_settings_url("file:///Applications"));
    }

    #[test]
    fn navigation_locks_to_preview_scheme_while_pdf_preview_is_active() {
        let preview = Url::parse("codync-preview://00000000-0000-4000-8000-000000000001").unwrap();
        let app_url = Url::parse("tauri://localhost/index.html?window=chat").unwrap();
        let external = Url::parse("https://example.com/phish").unwrap();
        let file_url = Url::parse("file:///etc/passwd").unwrap();

        assert!(should_allow_navigation(&preview, true));
        assert!(!should_allow_navigation(&app_url, true));
        assert!(!should_allow_navigation(&external, true));
        assert!(!should_allow_navigation(&file_url, true));

        assert!(should_allow_navigation(&app_url, false));
        assert!(should_allow_navigation(&external, false));
        assert!(!should_allow_navigation(&file_url, false));
    }
}
