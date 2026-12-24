//! The window, the tray icon, the timers, and the end of the program.

use std::error::Error;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use sanctum_app::{App as Vault, Language, Options, Settings, State as VaultState};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{
    App, AppHandle, Emitter, Manager, RunEvent, Url, WebviewUrl, WebviewWindowBuilder, Window,
    WindowEvent,
};
use tauri_plugin_dialog::{DialogExt, MessageDialogKind};

use crate::clipboard::Clipboard;

/// Opens the vault of this folder instead of the usual one, for tests and for a
/// vault on a USB stick.
const FOLDER_VARIABLE: &str = "SANCTUM_DIR";
const TRAY: &str = "main";

pub struct State {
    pub vault: Mutex<Vault>,
    pub clipboard: Mutex<Clipboard>,
    /// The page holds changes that closing would lose. Set by the page; taken
    /// back when it is asked, so that insisting always closes.
    pub unsaved: AtomicBool,
}

/// A panic elsewhere must not make the vault impossible to lock.
pub fn hold<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl State {
    pub fn vault(&self) -> MutexGuard<'_, Vault> {
        hold(&self.vault)
    }

    pub fn is_unlocked(&self) -> bool {
        matches!(self.vault().status().state, VaultState::Unlocked)
    }
}

/// Not Tauri's own folder: the uninstaller offers to delete that one.
fn folder(app: &App) -> tauri::Result<PathBuf> {
    match std::env::var_os(FOLDER_VARIABLE) {
        Some(folder) if !folder.is_empty() => Ok(folder.into()),
        _ => Ok(app.path().data_dir()?.join("Sanctum")),
    }
}

pub fn setup(app: &mut App) -> Result<(), Box<dyn Error>> {
    let options = Options {
        version: env!("CARGO_PKG_VERSION").into(),
        ..Options::default()
    };
    let vault = match Vault::open_with(&folder(app)?, options) {
        Ok(vault) => vault,
        Err(error) => {
            // Without a vault there is nothing to show: say why, and stop.
            let handle = app.handle().clone();
            app.dialog()
                .message(startup_message(error.code(), error.message()))
                .title("Sanctum")
                .kind(MessageDialogKind::Error)
                .show(move |_| handle.exit(1));
            return Ok(());
        }
    };
    let settings = vault.get_settings();
    app.manage(State {
        vault: Mutex::new(vault),
        clipboard: Mutex::default(),
        unsaved: AtomicBool::new(false),
    });

    WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
        .title("Sanctum")
        .inner_size(1120.0, 740.0)
        .min_inner_size(720.0, 520.0)
        .center()
        // Nothing typed here may be remembered by the browser engine.
        .incognito(true)
        .general_autofill_enabled(false)
        // No reload, print or search: a reload would lose what is being typed.
        .browser_accelerator_keys(false)
        // Lets the page have its own drag and drop (items to folders).
        .disable_drag_drop_handler()
        .on_navigation(is_ours)
        .build()?;

    let (menu, tooltip) = (tray_menu(app.handle(), &settings)?, "Sanctum");
    let mut tray = TrayIconBuilder::with_id(TRAY)
        .menu(&menu)
        .tooltip(tooltip)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show(app),
            "lock" => lock(app),
            "quit" => quit(app),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;

    let handle = app.handle().clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(1));
        let state = handle.state::<State>();
        hold(&state.clipboard).tick();
        let locked = state.vault().lock_if_idle();
        if locked {
            after_lock(&handle);
        }
    });
    Ok(())
}

/// The page stays on the files of the application.
fn is_ours(url: &Url) -> bool {
    match (url.scheme(), url.host_str()) {
        ("http" | "https", Some("tauri.localhost")) | ("tauri", Some("localhost")) => true,
        ("http", Some("127.0.0.1")) => cfg!(debug_assertions),
        _ => false,
    }
}

pub fn show(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        // If one of these fails, the others are still worth trying.
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

pub fn lock(app: &AppHandle) {
    if let Some(state) = app.try_state::<State>() {
        let was_unlocked = state.is_unlocked();
        state.vault().lock();
        if was_unlocked {
            after_lock(app);
        }
    }
}

/// Quits, unless the page must first ask what to do with unsaved changes.
fn quit(app: &AppHandle) {
    if !asks_first(app) {
        app.exit(0);
    }
}

fn asks_first(app: &AppHandle) -> bool {
    let unsaved = app
        .try_state::<State>()
        .is_some_and(|s| s.unsaved.swap(false, Ordering::SeqCst));
    if unsaved {
        show(app);
    }
    unsaved && app.emit("quit-requested", ()).is_ok()
}

fn after_lock(app: &AppHandle) {
    let state = app.state::<State>();
    state.unsaved.store(false, Ordering::SeqCst);
    hold(&state.clipboard).clear();
    // Fails only if the page is gone, and then there is nothing to clear.
    let _ = app.emit("locked", ());
}

pub fn is_french(settings: &Settings) -> bool {
    match settings.language {
        Language::Fr => true,
        Language::En => false,
        Language::Auto => system_is_french(),
    }
}

fn system_is_french() -> bool {
    sys_locale::get_locale().is_some_and(|l| l.to_lowercase().starts_with("fr"))
}

fn startup_message(code: &str, message: &str) -> String {
    if !system_is_french() {
        return message.into();
    }
    let text = match code {
        "unsupported" => "Ce coffre vient d'une version plus récente de Sanctum. Mettez l'application à jour pour l'ouvrir. Le coffre n'a pas été modifié.",
        "already_exists" => "Ce coffre est déjà ouvert par un autre programme.",
        _ => "Le coffre ne peut pas être ouvert. Il n'a pas été modifié.",
    };
    format!("{text}\n\n({message})")
}

fn tray_menu(app: &AppHandle, settings: &Settings) -> tauri::Result<Menu<tauri::Wry>> {
    let [open, lock, quit] = if is_french(settings) {
        ["Ouvrir Sanctum", "Verrouiller", "Quitter"]
    } else {
        ["Open Sanctum", "Lock", "Quit"]
    };
    Menu::with_items(
        app,
        &[
            &MenuItem::with_id(app, "open", open, true, None::<&str>)?,
            &MenuItem::with_id(app, "lock", lock, true, None::<&str>)?,
            &MenuItem::with_id(app, "quit", quit, true, None::<&str>)?,
        ],
    )
}

/// Puts the tray menu in the chosen language.
pub fn refresh_tray(app: &AppHandle, settings: &Settings) {
    if let (Some(tray), Ok(menu)) = (app.tray_by_id(TRAY), tray_menu(app, settings)) {
        // The old menu still works if this fails.
        let _ = tray.set_menu(Some(menu));
    }
}

pub fn on_window_event(window: &Window, event: &WindowEvent) {
    if let WindowEvent::CloseRequested { api, .. } = event {
        let state = window.try_state::<State>();
        if state.is_some_and(|s| s.vault().get_settings().close_to_tray) {
            api.prevent_close();
            let _ = window.hide();
        } else if asks_first(window.app_handle()) {
            api.prevent_close();
        }
    }
}

pub fn on_run_event(app: &AppHandle, event: RunEvent) {
    if let RunEvent::Exit = event {
        lock(app);
        if let Some(state) = app.try_state::<State>() {
            hold(&state.clipboard).clear_before_exit();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_cannot_leave_the_application() {
        let ours = |u: &str| is_ours(&Url::parse(u).unwrap());
        assert!(ours("http://tauri.localhost/index.html"));
        assert!(ours("tauri://localhost/"));
        for other in [
            "https://example.com/",
            "http://tauri.localhost.example.com/",
            "file:///C:/Windows/win.ini",
            "data:text/html,x",
            "about:blank",
        ] {
            assert!(!ours(other), "{other}");
        }
    }
}
