/// Every command the page may call. A command missing here, or in
/// `capabilities/main.json`, is refused.
const COMMANDS: &[&str] = &[
    "status",
    "create_vault",
    "unlock",
    "lock",
    "change_password",
    "create_recovery_key",
    "has_recovery_key",
    "recover",
    "list",
    "get_item",
    "save_item",
    "set_favorite",
    "move_items",
    "delete_item",
    "list_trash",
    "restore_item",
    "empty_trash",
    "totp_code",
    "generate_password",
    "generate_passphrase",
    "score_password",
    "health",
    "check_breaches",
    "import_open",
    "import_commit",
    "import_cancel",
    "export_vault",
    "copy_text",
    "get_settings",
    "set_settings",
    "activity",
    "open_uri",
    "unsaved",
    "quit",
];

fn main() {
    let manifest = tauri_build::AppManifest::new().commands(COMMANDS);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest))
        .expect("the Tauri configuration is valid");
}
