//! What the unit tests share.

use sanctum_core::kdf::KdfParams;
use sanctum_core::vault::{Item, ItemKind};
use tempfile::TempDir;
use uuid::Uuid;

use crate::{App, Options};

pub(crate) const PASSWORD: &str = "correct horse battery";
pub(crate) const OTHER_PASSWORD: &str = "another long password";

pub(crate) fn options() -> Options {
    Options {
        kdf: KdfParams::MIN,
        ..Options::default()
    }
}

/// A new, unlocked vault.
pub(crate) fn app() -> (TempDir, App) {
    let folder = tempfile::tempdir().unwrap();
    let mut app = App::open_with(folder.path(), options()).unwrap();
    app.create_vault(PASSWORD).unwrap();
    (folder, app)
}

pub(crate) fn note(name: &str, notes: &str) -> Item {
    Item {
        id: Uuid::nil(),
        kind: ItemKind::SecureNote,
        name: name.into(),
        folder_id: None,
        favorite: false,
        icon: None,
        notes: notes.into(),
        custom_fields: Vec::new(),
        password_history: Vec::new(),
        created_ms: 0,
        updated_ms: 0,
    }
}
