//! Native macOS application menu bar.
//!
//! CRITICAL WKWebView requirement: on macOS, `Cmd+C`, `Cmd+V`, `Cmd+X`, `Cmd+A`, and `Cmd+Z`
//! silently stop working inside `WKWebView` unless the native menu bar contains standard
//! `PredefinedMenuItem` Edit items! This module provides the full native App / File / Edit /
//! View / Window menu and forwards View shortcuts to the renderer as `app:command` events.

use serde_json::json;
use tauri::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tauri::{AppHandle, Emitter, Manager, Wry};

pub const CMD_TEXT_BIGGER: &str = "view:text-bigger";
pub const CMD_TEXT_SMALLER: &str = "view:text-smaller";
pub const CMD_TEXT_ACTUAL: &str = "view:text-actual";
pub const CMD_NEW_BOT: &str = "view:new-bot";
pub const CMD_SEARCH: &str = "view:search";
pub const CMD_FIND: &str = "view:find";
pub const CMD_FIND_NEXT: &str = "view:find-next";
pub const CMD_FIND_PREV: &str = "view:find-prev";
pub const CMD_TOGGLE_SIDEBAR: &str = "view:toggle-sidebar";
pub const CMD_TOGGLE_DETAILS: &str = "view:toggle-details";
pub const CMD_REFRESH: &str = "view:refresh";

pub fn build_menu(app: &AppHandle<Wry>) -> tauri::Result<Menu<Wry>> {
    build_menu_for_mode(app, false)
}

pub fn build_menu_for_mode(app: &AppHandle<Wry>, remote_keyboard: bool) -> tauri::Result<Menu<Wry>> {
    let app_name = app
        .config()
        .product_name
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| crate::APP_NAME.to_string());

    let app_menu = Submenu::with_items(
        app,
        &app_name,
        true,
        &[
            &PredefinedMenuItem::about(app, Some(&format!("About {app_name}")), None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::services(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::hide(app, Some(&format!("Hide {app_name}")))?,
            &PredefinedMenuItem::hide_others(app, None)?,
            &PredefinedMenuItem::show_all(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::quit(app, Some(&format!("Quit {app_name}")))?,
        ],
    )?;

    if remote_keyboard {
        let window_menu = Submenu::with_items(
            app,
            "Window",
            true,
            &[
                &PredefinedMenuItem::minimize(app, None)?,
                &PredefinedMenuItem::maximize(app, Some("Zoom"))?,
            ],
        )?;
        return Menu::with_items(app, &[&app_menu, &window_menu]);
    }

    let file_menu = Submenu::with_items(
        app,
        "File",
        true,
        &[&PredefinedMenuItem::close_window(app, None)?],
    )?;

    let edit_menu = Submenu::with_items(
        app,
        "Edit",
        true,
        &[
            &PredefinedMenuItem::undo(app, None)?,
            &PredefinedMenuItem::redo(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::cut(app, None)?,
            &PredefinedMenuItem::copy(app, None)?,
            &PredefinedMenuItem::paste(app, None)?,
            &PredefinedMenuItem::select_all(app, None)?,
        ],
    )?;

    let bigger = MenuItem::with_id(app, CMD_TEXT_BIGGER, "Bigger", true, Some("CmdOrCtrl+="))?;
    let smaller = MenuItem::with_id(app, CMD_TEXT_SMALLER, "Smaller", true, Some("CmdOrCtrl+-"))?;
    let actual = MenuItem::with_id(app, CMD_TEXT_ACTUAL, "Actual Size", true, Some("CmdOrCtrl+0"))?;
    let new_bot = MenuItem::with_id(app, CMD_NEW_BOT, "New Bot", true, Some("CmdOrCtrl+N"))?;
    let search = MenuItem::with_id(app, CMD_SEARCH, "Search Bots", true, Some("CmdOrCtrl+K"))?;
    let find = MenuItem::with_id(app, CMD_FIND, "Find in Conversation", true, Some("CmdOrCtrl+F"))?;
    let find_next = MenuItem::with_id(app, CMD_FIND_NEXT, "Next Match", true, Some("CmdOrCtrl+G"))?;
    let find_prev = MenuItem::with_id(
        app,
        CMD_FIND_PREV,
        "Previous Match",
        true,
        Some("Shift+CmdOrCtrl+G"),
    )?;
    let toggle_sidebar = MenuItem::with_id(
        app,
        CMD_TOGGLE_SIDEBAR,
        "Toggle Sidebar",
        true,
        Some("Ctrl+CmdOrCtrl+S"),
    )?;
    let toggle_details = MenuItem::with_id(
        app,
        CMD_TOGGLE_DETAILS,
        "Conversation Details",
        true,
        Some("Alt+CmdOrCtrl+I"),
    )?;
    let refresh = MenuItem::with_id(app, CMD_REFRESH, "Refresh", true, Some("CmdOrCtrl+R"))?;

    let view_menu = Submenu::with_items(
        app,
        "View",
        true,
        &[
            &bigger,
            &smaller,
            &actual,
            &PredefinedMenuItem::separator(app)?,
            &new_bot,
            &search,
            &find,
            &find_next,
            &find_prev,
            &toggle_sidebar,
            &toggle_details,
            &refresh,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::fullscreen(app, None)?,
        ],
    )?;

    let window_menu = Submenu::with_items(
        app,
        "Window",
        true,
        &[
            &PredefinedMenuItem::minimize(app, None)?,
            &PredefinedMenuItem::maximize(app, Some("Zoom"))?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::close_window(app, None)?,
        ],
    )?;

    Menu::with_items(
        app,
        &[&app_menu, &file_menu, &edit_menu, &view_menu, &window_menu],
    )
}

pub fn handle_menu_event(app: &AppHandle<Wry>, event: MenuEvent) {
    let payload = match event.id().as_ref() {
        CMD_TEXT_BIGGER => json!({ "kind": "stepTextSize", "up": true }),
        CMD_TEXT_SMALLER => json!({ "kind": "stepTextSize", "up": false }),
        CMD_TEXT_ACTUAL => json!({ "kind": "stepTextSize", "up": null }),
        CMD_NEW_BOT => {
            show_main_window(app);
            json!({ "kind": "newBot" })
        }
        CMD_SEARCH => {
            show_main_window(app);
            json!({ "kind": "search" })
        }
        CMD_FIND => json!({ "kind": "find" }),
        CMD_FIND_NEXT => json!({ "kind": "findStep", "forward": true }),
        CMD_FIND_PREV => json!({ "kind": "findStep", "forward": false }),
        CMD_TOGGLE_SIDEBAR => json!({ "kind": "toggleSidebar" }),
        CMD_TOGGLE_DETAILS => json!({ "kind": "toggleDetails" }),
        CMD_REFRESH => json!({ "kind": "refresh" }),
        _ => return,
    };
    let _ = app.emit("app:command", payload);
}

pub fn show_main_window(app: &AppHandle<Wry>) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}
