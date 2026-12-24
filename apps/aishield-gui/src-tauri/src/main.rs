#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;

use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager, WindowEvent};

const REFRESH_ALERTS_EVENT: &str = "aishield://refresh-alerts";

fn show_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let open_item = MenuItem::with_id(app, "open", "打开控制台", true, None::<&str>)?;
            let refresh_item = MenuItem::with_id(app, "refresh", "刷新告警", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "退出", true, None::<&str>)?;
            let tray_menu = Menu::with_items(app, &[&open_item, &refresh_item, &quit_item])?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&tray_menu)
                .tooltip("aishield — 本地 AI 安全守护")
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "open" => show_main_window(app),
                    "refresh" => {
                        let _ = app.emit(REFRESH_ALERTS_EVENT, ());
                    }
                    "quit" => {
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                });

            if let Some(icon) = app.default_window_icon().cloned() {
                tray_builder = tray_builder.icon(icon);
            }

            tray_builder.build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::ping_daemon,
            commands::scan_path,
            commands::list_pending_alerts,
            commands::resolve_alert,
            commands::list_quarantine,
            commands::restore_quarantine,
            commands::list_trust,
            commands::revoke_trust,
            commands::list_audit,
            commands::managed_model_status,
            commands::start_managed_model,
            commands::stop_managed_model,
            commands::probe_local_models,
        ])
        .run(tauri::generate_context!())
        .expect("error while running aishield desktop console");
}
