//! Imports, backups and exports.

mod common;

use common::*;
use sanctum_app::{AppError, ExportMode, Icon, ImportFormat, Item, ItemKind};
use sanctum_core::backup;
use sanctum_core::vault::{PasskeyData, PasswordHistoryEntry};
use uuid::Uuid;

const EXPORT_PASSWORD: &str = "password of the backup";

fn code<T>(result: Result<T, AppError>) -> &'static str {
    result.err().expect("an error").code()
}

/// An item of a file made elsewhere.
fn foreign(id: u128, mut item: Item, folder: Option<u128>) -> Item {
    item.id = Uuid::from_u128(id);
    item.folder_id = folder.map(Uuid::from_u128);
    item.created_ms = 1;
    item.updated_ms = 2;
    item
}

fn restore(test: &mut Test, items: &[Item]) -> usize {
    let data = backup::write_plain(items).unwrap();
    test.app
        .import_open(ImportFormat::SanctumBackup, &data, None)
        .unwrap();
    test.app.import_commit().unwrap()
}

/// Everything, sorted by id.
fn all(test: &Test) -> Vec<Item> {
    let list = test.app.list().unwrap();
    let mut items: Vec<Item> = list
        .iter()
        .map(|s| test.app.get_item(s.id).unwrap())
        .collect();
    items.sort_by_key(|item| item.id);
    items
}

#[test]
fn an_export_restores_a_vault_in_a_new_folder() {
    let mut test = Test::new();
    let folder = test.folder("folder", None);
    let inner = test.folder("inner", Some(folder));
    let mut item = test.add(within(login("site", "first"), Some(inner)));
    login_mut(&mut item).password = "second".into();
    login_mut(&mut item).totp = Some("GEZDGNBV".into());
    test.add(item);
    test.add(card("card", "4539148803436467"));
    test.add(identity("me"));
    let gone = test.add(login("gone", "x"));
    test.app.delete_item(gone.id).unwrap();
    let before = all(&test);

    let app = &mut test.app;
    let export =
        |app: &mut sanctum_app::App, mode, password, with| app.export_vault(mode, password, with);
    assert_eq!(
        code(export(app, ExportMode::Plain, "wrong password", None)),
        "wrong_password"
    );
    assert_eq!(
        code(export(app, ExportMode::Encrypted, PASSWORD, None)),
        "invalid"
    );
    assert_eq!(
        code(export(app, ExportMode::Encrypted, PASSWORD, Some("short"))),
        "invalid"
    );
    let encrypted = export(app, ExportMode::Encrypted, PASSWORD, Some(EXPORT_PASSWORD)).unwrap();
    let plain = export(app, ExportMode::Plain, PASSWORD, None).unwrap();
    assert_eq!((encrypted.items, encrypted.skipped), (5, 0));
    let has = |data: &[u8], text: &str| data.windows(text.len()).any(|w| w == text.as_bytes());
    assert!(has(&plain.data, "second") && !has(&encrypted.data, "second"));
    assert!(!has(&plain.data, "gone"));

    for (export, password) in [(encrypted, Some(EXPORT_PASSWORD)), (plain, None)] {
        let mut other = Test::new();
        let format = ImportFormat::SanctumBackup;
        if password.is_some() {
            let missing = other.app.import_open(format, &export.data, None);
            let missing = missing.unwrap_err();
            assert_eq!(missing.code(), "wrong_password");
            assert!(missing.message().contains("needs its password"));
            let wrong = other.app.import_open(format, &export.data, Some("wrong"));
            assert_eq!(code(wrong), "wrong_password");
        }
        let preview = other
            .app
            .import_open(format, &export.data, password)
            .unwrap();
        assert_eq!((preview.items, preview.folders), (3, 2));
        assert!(other.app.list().unwrap().is_empty());
        assert_eq!(other.app.import_commit().unwrap(), 3);
        assert_eq!(all(&other), before);
        // Once more: everything is there already.
        other
            .app
            .import_open(format, &export.data, password)
            .unwrap();
        assert_eq!(other.app.import_commit().unwrap(), 0);
        let mut other = other.restart();
        other.app.unlock(PASSWORD).unwrap();
        assert_eq!(all(&other), before);
    }
}

#[test]
fn restoring_never_overwrites_nor_brings_back() {
    let mut test = Test::new();
    let folder = test.folder("folder", None);
    let kept = test.add(within(login("kept", "same"), Some(folder)));
    let edited = test.add(within(login("edited", "old"), Some(folder)));
    let trashed = test.add(within(login("trashed", "x"), Some(folder)));
    let purged = test.add(login("purged", "x"));
    let backup = test
        .app
        .export_vault(ExportMode::Plain, PASSWORD, None)
        .unwrap();

    let mut now = edited.clone();
    login_mut(&mut now).password = "new".into();
    let now = test.add(now);
    test.app.delete_item(purged.id).unwrap();
    test.app.empty_trash().unwrap();
    test.app.delete_item(trashed.id).unwrap();
    // Renamed: the backup brings the folder under a new id, and what it adds goes
    // in that one.
    let mut renamed = test.app.get_item(folder).unwrap();
    renamed.name = "renamed".into();
    test.add(renamed);

    let format = ImportFormat::SanctumBackup;
    test.app.import_open(format, &backup.data, None).unwrap();
    assert_eq!(test.app.import_commit().unwrap(), 3);
    assert_eq!(test.app.get_item(kept.id).unwrap(), kept);
    assert_eq!(test.app.get_item(now.id).unwrap(), now);
    assert_eq!(
        test.names(),
        ["edited", "edited", "folder", "kept", "purged", "renamed", "trashed"]
    );
    let list = test.app.list().unwrap();
    let by_name = |name: &'static str| list.iter().filter(move |s| s.name == name);
    let new_folder = by_name("folder").next().unwrap().id;
    assert_ne!(new_folder, folder);
    let copy = by_name("edited").find(|s| s.id != edited.id).unwrap();
    assert_eq!(copy.folder_id, Some(new_folder));
    let mut copy = test.app.get_item(copy.id).unwrap();
    assert_eq!(login_mut(&mut copy).password, "old");
    let back = by_name("trashed").next().unwrap();
    assert_ne!(back.id, trashed.id);
    assert_eq!(back.folder_id, Some(new_folder));
    assert_ne!(by_name("purged").next().unwrap().id, purged.id);
    // The deleted one is still in the trash.
    assert_eq!(names(&test.app.list_trash().unwrap()), ["trashed"]);
}

#[test]
fn a_folder_link_can_lead_into_the_vault() {
    let mut test = Test::new();
    let folder = test.folder("folder", None);
    let items = [
        foreign(1, login("in", "x"), Some(folder.as_u128())),
        foreign(2, login("lost", "x"), Some(99)),
        // A link to an item that is no folder.
        foreign(3, login("odd", "x"), Some(1)),
    ];
    assert_eq!(restore(&mut test, &items), 3);
    let place = |id| test.summary(Uuid::from_u128(id)).folder_id;
    assert_eq!((place(1), place(2), place(3)), (Some(folder), None, None));
}

#[test]
fn folders_of_a_file_are_put_in_order() {
    let mut test = Test::new();
    let folder = |id: u128, parent| foreign(id, new(&id.to_string(), ItemKind::Folder), parent);
    // A line of 70, last first; a loop of three with an item; one inside itself.
    let mut items: Vec<Item> = (1..=70)
        .rev()
        .map(|id| folder(id, (id > 1).then(|| id - 1)))
        .collect();
    items.push(foreign(500, login("deep", "x"), Some(70)));
    items.extend([
        folder(101, Some(103)),
        folder(102, Some(101)),
        folder(103, Some(102)),
    ]);
    items.push(foreign(501, login("looped", "x"), Some(102)));
    items.push(folder(200, Some(200)));
    assert_eq!(restore(&mut test, &items), 2);

    let parent = |id: u128| {
        let folder = test.summary(Uuid::from_u128(id)).folder_id;
        folder.map(|id| id.as_u128())
    };
    assert_eq!(parent(64), Some(63));
    assert_eq!(parent(65), None);
    assert_eq!((parent(66), parent(70)), (Some(65), Some(69)));
    // Items keep their folder.
    assert_eq!((parent(500), parent(501)), (Some(70), Some(102)));
    let looped = [parent(101), parent(102), parent(103)];
    assert_eq!(looped.iter().filter(|parent| parent.is_none()).count(), 1);
    assert_eq!(parent(200), None);

    // Under a folder that is deep already in the vault.
    let items = [folder(301, Some(64)), folder(302, Some(301))];
    restore(&mut test, &items);
    let parent = |id| test.summary(Uuid::from_u128(id)).folder_id;
    assert_eq!(parent(301), None);
    assert_eq!(parent(302), Some(Uuid::from_u128(301)));
}

#[test]
fn unsafe_icons_of_a_file_are_left_out() {
    let mut test = Test::new();
    let icon = |id, icon| foreign(id, with_icon(login("a", "x"), icon), None);
    let svg = Icon::Custom {
        mime: "image/svg+xml".into(),
        data: b"<svg/>".to_vec(),
    };
    let good = Icon::Builtin("key".into());
    let items = [
        icon(1, Icon::Builtin("../../x".into())),
        icon(2, svg),
        icon(3, good.clone()),
    ];
    let data = backup::write_plain(&items).unwrap();
    let format = ImportFormat::SanctumBackup;
    let preview = test.app.import_open(format, &data, None).unwrap();
    assert_eq!(preview.warnings, ["icons not imported (count: 2)"]);
    assert_eq!(test.app.import_commit().unwrap(), 3);
    let icons = [1, 2, 3].map(|id| test.summary(Uuid::from_u128(id)).icon.clone());
    assert_eq!(icons, [None, None, Some(good)]);
    // Restored again, they are the same items.
    assert_eq!(restore(&mut test, &items), 0);
}

#[test]
fn a_pending_import_can_be_cancelled_and_does_not_survive_a_lock() {
    let mut test = Test::new();
    let csv = b"name,url,username,password\na,https://a.example,ann,secret\n";
    let format = ImportFormat::ChromeCsv;
    let app = &mut test.app;
    assert_eq!(code(app.import_commit()), "not_found");
    let preview = app.import_open(format, csv, None).unwrap();
    assert_eq!((preview.items, preview.folders), (1, 0));
    app.import_cancel();
    assert_eq!(code(app.import_commit()), "not_found");
    app.import_open(format, csv, None).unwrap();
    app.lock();
    app.import_cancel();
    assert_eq!(code(app.import_open(format, csv, None)), "locked");
    app.unlock(PASSWORD).unwrap();
    assert_eq!(code(app.import_commit()), "not_found");

    // A file that is no backup always adds.
    for _ in 0..2 {
        app.import_open(format, csv, None).unwrap();
        assert_eq!(app.import_commit().unwrap(), 1);
    }
    assert_eq!(app.list().unwrap().len(), 2);
    for format in [
        ImportFormat::SanctumBackup,
        ImportFormat::BitwardenJson,
        ImportFormat::KeePassXml,
        ImportFormat::SanctumV1,
    ] {
        let error = app.import_open(format, b"nonsense", Some("password"));
        assert_eq!(code(error), "import", "{format:?}");
    }
}

#[test]
fn a_passkey_is_kept_but_its_private_key_is_not_shown() {
    let mut test = Test::new();
    let kind = ItemKind::Passkey(PasskeyData {
        rp_id: "site.example".into(),
        rp_name: "Site".into(),
        user_name: "ann".into(),
        user_handle: vec![1],
        credential_id: vec![2],
        private_key_pkcs8: b"private".to_vec(),
        alg: -7,
        sign_count: 0,
    });
    let passkey = foreign(1, new("key", kind), None);
    restore(&mut test, std::slice::from_ref(&passkey));
    assert_eq!(test.summary(passkey.id).subtitle, "ann");
    let folder = test.folder("folder", None);
    test.app.move_items(&[passkey.id], Some(folder)).unwrap();
    test.app.set_favorite(passkey.id, true).unwrap();
    let shown = test.app.get_item(passkey.id).unwrap();
    let ItemKind::Passkey(data) = &shown.kind else {
        panic!("not a passkey");
    };
    assert!(data.private_key_pkcs8.is_empty());
    assert_eq!(code(test.app.save_item(shown.clone())), "unsupported");
    // It is still there after all this.
    test.app.move_items(&[passkey.id], None).unwrap();
    test.app.set_favorite(passkey.id, false).unwrap();
    let export = test
        .app
        .export_vault(ExportMode::Plain, PASSWORD, None)
        .unwrap();
    let backup::Backup::Items(items) = backup::read(&export.data, None).unwrap() else {
        panic!("not encrypted");
    };
    assert!(items.contains(&passkey));
    test.app.delete_item(passkey.id).unwrap();
}

#[test]
fn an_old_history_without_dates_uses_the_creation_date() {
    let mut test = Test::new();
    let mut item = foreign(1, login("a", "Kp7#mQz!x2Lw9&Rt"), None);
    item.created_ms = NOW - 10 * DAY;
    item.password_history = vec![PasswordHistoryEntry {
        password: "before".into(),
        changed_ms: 0,
    }];
    restore(&mut test, &[item]);
    assert!(test.app.health().unwrap().old.is_empty());
    test.time.advance(355 * DAY);
    assert_eq!(test.app.health().unwrap().old.len(), 1);
}
