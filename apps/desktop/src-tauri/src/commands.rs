//! The commands of the contract (`docs/design/2026-12-24-desktop-app.md`).
//!
//! All of them run outside the main thread, so that the window stays alive.

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Mutex;

use sanctum_app::{
    App as Vault, AppError, BreachReport, ExportMode, Health, ImportFormat, ImportPreview, Item,
    PassphraseOptions, PasswordOptions, Settings, Status, Summary, TotpCode,
};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State as Managed, Url};
use tauri_plugin_dialog::{DialogExt, FileDialogBuilder};
use zeroize::Zeroizing;

use crate::shell::{self, hold, is_french, State};
use crate::{breaches, files};

type Result<T> = std::result::Result<T, AppError>;
type Id = uuid::Uuid;

/// Requests to the breach service running at the same time.
const BREACH_REQUESTS: usize = 6;

/// Runs something long (a key derivation, a dialog, requests) on a thread that
/// may block.
async fn slow<T, F>(app: AppHandle, work: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(&AppHandle, &State) -> Result<T> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(move || work(&app, &app.state::<State>()))
        .await
        .unwrap_or_else(|_| Err(AppError::Internal("The operation stopped.".into())))
}

/// Makes a job with the vault held, then runs it with the vault free, so that
/// `status` and `lock` answer meanwhile.
macro_rules! job {
    ($vault:expr, $method:ident($($arg:expr),*)) => {{
        let vault: &Mutex<Vault> = $vault;
        let job = hold(vault).$method($($arg),*)?;
        job.run_shared(vault)
    }};
}

#[derive(Serialize)]
pub struct ShellStatus {
    #[serde(flatten)]
    status: Status,
    /// Items that could not be decrypted, and are missing from the lists.
    unreadable: usize,
}

#[tauri::command(async)]
pub fn status(state: Managed<'_, State>) -> ShellStatus {
    let vault = state.vault();
    ShellStatus {
        status: vault.status(),
        unreadable: vault.unreadable_items(),
    }
}

#[tauri::command]
pub async fn create_vault(app: AppHandle, password: String) -> Result<()> {
    let password = Zeroizing::new(password);
    slow(app, move |_, s| job!(&s.vault, create_vault_job(&password))).await
}

#[tauri::command]
pub async fn unlock(app: AppHandle, password: String) -> Result<()> {
    let password = Zeroizing::new(password);
    slow(app, move |_, s| job!(&s.vault, unlock_job(&password))).await
}

#[tauri::command(async)]
pub fn lock(app: AppHandle) {
    shell::lock(&app);
}

#[tauri::command(rename_all = "snake_case")]
pub async fn change_password(app: AppHandle, password: String, new_password: String) -> Result<()> {
    let (old, new) = (Zeroizing::new(password), Zeroizing::new(new_password));
    slow(app, move |_, s| {
        job!(&s.vault, change_password_job(&old, &new))
    })
    .await
}

#[tauri::command]
pub async fn create_recovery_key(app: AppHandle, password: String) -> Result<Zeroizing<String>> {
    let password = Zeroizing::new(password);
    slow(app, move |_, s| {
        job!(&s.vault, create_recovery_key_job(&password))
    })
    .await
}

#[tauri::command(async)]
pub fn has_recovery_key(state: Managed<'_, State>) -> Result<bool> {
    state.vault().has_recovery_key()
}

#[tauri::command(rename_all = "snake_case")]
pub async fn recover(app: AppHandle, recovery_code: String, new_password: String) -> Result<()> {
    let (code, new) = (Zeroizing::new(recovery_code), Zeroizing::new(new_password));
    slow(app, move |_, s| job!(&s.vault, recover_job(&code, &new))).await
}

#[tauri::command(async)]
pub fn list(state: Managed<'_, State>) -> Result<Vec<Summary>> {
    state.vault().list()
}

#[tauri::command(async)]
pub fn get_item(state: Managed<'_, State>, id: Id) -> Result<Item> {
    state.vault().get_item(id)
}

#[tauri::command(async)]
pub fn save_item(state: Managed<'_, State>, item: Item) -> Result<Item> {
    state.vault().save_item(item)
}

#[tauri::command(async)]
pub fn set_favorite(state: Managed<'_, State>, id: Id, favorite: bool) -> Result<()> {
    state.vault().set_favorite(id, favorite)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn move_items(state: Managed<'_, State>, ids: Vec<Id>, folder_id: Option<Id>) -> Result<()> {
    state.vault().move_items(&ids, folder_id)
}

#[tauri::command(async)]
pub fn delete_item(state: Managed<'_, State>, id: Id) -> Result<()> {
    state.vault().delete_item(id)
}

#[tauri::command(async)]
pub fn list_trash(state: Managed<'_, State>) -> Result<Vec<Summary>> {
    state.vault().list_trash()
}

#[tauri::command(async)]
pub fn restore_item(state: Managed<'_, State>, id: Id) -> Result<()> {
    state.vault().restore_item(id)
}

#[tauri::command(async)]
pub fn empty_trash(state: Managed<'_, State>) -> Result<()> {
    state.vault().empty_trash()
}

#[tauri::command(async)]
pub fn totp_code(state: Managed<'_, State>, id: Id) -> Result<TotpCode> {
    state.vault().totp_code(id)
}

#[tauri::command(async)]
pub fn generate_password(
    state: Managed<'_, State>,
    options: PasswordOptions,
) -> Result<Zeroizing<String>> {
    state.vault().generate_password(&options)
}

#[tauri::command(async)]
pub fn generate_passphrase(
    state: Managed<'_, State>,
    options: PassphraseOptions,
) -> Result<Zeroizing<String>> {
    state.vault().generate_passphrase(&options)
}

#[tauri::command(async)]
pub fn score_password(state: Managed<'_, State>, password: String) -> u8 {
    let password = Zeroizing::new(password);
    state.vault().score_password(&password)
}

#[tauri::command(async)]
pub fn health(state: Managed<'_, State>) -> Result<Health> {
    state.vault().health()
}

#[tauri::command]
pub async fn check_breaches(app: AppHandle) -> Result<BreachReport> {
    slow(app, |app, state| {
        let prefixes = state.vault().breach_start()?;
        let next = Mutex::new(prefixes.iter());
        let agent = breaches::agent();
        let worker = || -> Result<()> {
            loop {
                let Some(prefix) = hold(&next).next() else {
                    return Ok(());
                };
                let body = breaches::range(&agent, prefix);
                let progress = state.vault().breach_answer(prefix, body.as_deref())?;
                // Only moves a progress bar.
                let _ = app.emit("breach-progress", progress);
            }
        };
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..BREACH_REQUESTS).map(|_| scope.spawn(worker)).collect();
            workers.into_iter().try_for_each(|w| {
                w.join()
                    .unwrap_or_else(|_| Err(AppError::Internal("The check stopped.".into())))
            })
        })?;
        let report = state.vault().breach_finish()?;
        if report.checked == 0 && report.failed > 0 {
            return Err(AppError::Network("The service did not answer.".into()));
        }
        Ok(report)
    })
    .await
}

/// A file dialog attached to the window.
fn dialog(app: &AppHandle) -> FileDialogBuilder<tauri::Wry> {
    let dialog = app.dialog().file();
    match app.get_webview_window("main") {
        Some(window) => dialog.set_parent(&window),
        None => dialog,
    }
}

/// The vault may have locked itself while a dialog was open.
fn still_unlocked(state: &State) -> Result<()> {
    if state.is_unlocked() {
        Ok(())
    } else {
        Err(AppError::Locked)
    }
}

fn path(chosen: tauri_plugin_dialog::FilePath) -> Result<PathBuf> {
    chosen
        .into_path()
        .map_err(|_| AppError::Io("This is not a file on this computer.".into()))
}

#[tauri::command]
pub async fn import_open(
    app: AppHandle,
    format: ImportFormat,
    password: Option<String>,
) -> Result<Option<ImportPreview>> {
    let password = password.map(Zeroizing::new);
    slow(app, move |app, state| {
        still_unlocked(state)?;
        let extension = match format {
            ImportFormat::BitwardenJson | ImportFormat::SanctumV1 | ImportFormat::SanctumBackup => {
                "json"
            }
            ImportFormat::KeePassXml => "xml",
            _ => "csv",
        };
        let name = extension.to_uppercase();
        let Some(chosen) = dialog(app)
            .add_filter(name, &[extension])
            .blocking_pick_file()
        else {
            return Ok(None);
        };
        let data = files::read(&path(chosen)?)
            .map_err(|_| AppError::Io("The file cannot be read.".into()))?
            .ok_or_else(|| AppError::Import("The file is too large.".into()))?;
        let password = password.as_ref().map(|p| p.as_str());
        job!(&state.vault, import_open_job(format, &data, password)).map(Some)
    })
    .await
}

#[tauri::command(async)]
pub fn import_commit(state: Managed<'_, State>) -> Result<usize> {
    state.vault().import_commit()
}

#[tauri::command(async)]
pub fn import_cancel(state: Managed<'_, State>) {
    state.vault().import_cancel();
}

#[derive(Serialize)]
pub struct Exported {
    items: usize,
    /// Damaged items, which are not in the file.
    skipped: usize,
}

#[tauri::command(rename_all = "snake_case")]
pub async fn export_vault(
    app: AppHandle,
    mode: ExportMode,
    password: String,
    export_password: Option<String>,
) -> Result<Option<Exported>> {
    let password = Zeroizing::new(password);
    let export_password = export_password.map(Zeroizing::new);
    slow(app, move |app, state| {
        // First, so that a wrong password is known before choosing a file. The
        // vault is decrypted only after, not while the dialog waits.
        job!(&state.vault, check_password_job(&password))?;
        let french = is_french(&state.vault().get_settings());
        let name = match (french, mode) {
            (true, ExportMode::Encrypted) => "sauvegarde-sanctum.json",
            (true, ExportMode::Plain) => "sanctum-en-clair.json",
            (false, ExportMode::Encrypted) => "sanctum-backup.json",
            (false, ExportMode::Plain) => "sanctum-plain-text.json",
        };
        let Some(chosen) = dialog(app)
            .add_filter("JSON", &["json"])
            .set_file_name(name)
            .blocking_save_file()
        else {
            return Ok(None);
        };
        let export_password = export_password.as_ref().map(|p| p.as_str());
        let export = job!(
            &state.vault,
            export_vault_job(mode, &password, export_password)
        )?;
        files::write(&path(chosen)?, &export.data)
            .map_err(|_| AppError::Io("The file cannot be written.".into()))?;
        Ok(Some(Exported {
            items: export.items,
            skipped: export.skipped,
        }))
    })
    .await
}

#[tauri::command(async)]
pub fn copy_text(state: Managed<'_, State>, text: String) -> Result<()> {
    let text = Zeroizing::new(text);
    still_unlocked(&state)?;
    let seconds = state.vault().get_settings().clipboard_seconds;
    let mut clipboard = hold(&state.clipboard);
    clipboard
        .copy(text, seconds)
        .map_err(|_| AppError::Internal("The clipboard is not available.".into()))?;
    // A lock in between has already cleared the clipboard: do it again.
    still_unlocked(&state).inspect_err(|_| clipboard.clear())
}

#[tauri::command(async)]
pub fn get_settings(state: Managed<'_, State>) -> Settings {
    state.vault().get_settings()
}

#[tauri::command(async)]
pub fn set_settings(app: AppHandle, state: Managed<'_, State>, settings: Settings) -> Result<()> {
    state.vault().set_settings(settings.clone())?;
    shell::refresh_tray(&app, &settings);
    Ok(())
}

#[tauri::command(async)]
pub fn activity(state: Managed<'_, State>) {
    state.vault().activity();
}

/// Only the web: any other scheme could start a program.
fn web_address(uri: &str) -> Option<Url> {
    let url = Url::parse(uri).ok()?;
    matches!(url.scheme(), "http" | "https").then_some(url)
}

#[tauri::command(async)]
pub fn open_uri(uri: String) -> Result<()> {
    let url = web_address(&uri)
        .ok_or_else(|| AppError::Invalid("Only web addresses can be opened.".into()))?;
    tauri_plugin_opener::open_url(url.as_str(), None::<&str>)
        .map_err(|_| AppError::Internal("The browser did not open.".into()))
}

/// The page has, or no longer has, changes that closing would lose.
#[tauri::command(async)]
pub fn unsaved(state: Managed<'_, State>, unsaved: bool) {
    state.unsaved.store(unsaved, Ordering::SeqCst);
}

/// The answer to the event `quit-requested`.
#[tauri::command(async)]
pub fn quit(app: AppHandle) {
    app.exit(0);
}

#[cfg(test)]
mod tests {
    use super::web_address;

    #[test]
    fn only_web_addresses_are_opened() {
        for good in [
            "https://example.com/a?b=c",
            "http://192.168.1.10:8006",
            "HTTPS://EXAMPLE.COM",
        ] {
            assert!(web_address(good).is_some(), "{good}");
        }
        for bad in [
            "file:///C:/Windows/System32/calc.exe",
            "C:\\Windows\\System32\\calc.exe",
            "\\\\server\\share\\x.exe",
            "javascript:alert(1)",
            "ms-settings:privacy",
            "example.com",
            "",
        ] {
            assert!(web_address(bad).is_none(), "{bad}");
        }
    }
}
