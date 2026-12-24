//! The Sanctum desktop app: a window, a tray icon, dialogs, the clipboard and
//! one HTTPS request. The vault itself is in `sanctum-app`.
//!
//! The page is only a view. It never receives a key, a file path to use, or
//! access to the network; it can call the commands of [`commands`] and nothing
//! else (`build.rs`, `capabilities/main.json`).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod breaches;
mod clipboard;
mod commands;
mod files;
mod shell;

fn main() {
    let app = tauri::Builder::default()
        // First, so that a second launch only brings back the first window.
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            shell::show(app);
        }))
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            commands::status,
            commands::create_vault,
            commands::unlock,
            commands::lock,
            commands::change_password,
            commands::create_recovery_key,
            commands::has_recovery_key,
            commands::recover,
            commands::list,
            commands::get_item,
            commands::save_item,
            commands::set_favorite,
            commands::move_items,
            commands::delete_item,
            commands::list_trash,
            commands::restore_item,
            commands::empty_trash,
            commands::totp_code,
            commands::generate_password,
            commands::generate_passphrase,
            commands::score_password,
            commands::health,
            commands::check_breaches,
            commands::import_open,
            commands::import_commit,
            commands::import_cancel,
            commands::export_vault,
            commands::copy_text,
            commands::get_settings,
            commands::set_settings,
            commands::activity,
            commands::open_uri,
            commands::unsaved,
            commands::quit,
        ])
        .setup(shell::setup)
        .on_window_event(shell::on_window_event)
        .build(tauri::generate_context!())
        .expect("the application is configured correctly");
    app.run(shell::on_run_event);
}
