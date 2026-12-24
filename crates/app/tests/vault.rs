//! The vault file: creation, passwords, locking, damage, and what it shows.

mod common;

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

use common::*;
use sanctum_app::{App, AppError, ItemKind, Language, Options, Settings, State};
use sanctum_core::vault::CustomField;

fn code<T>(result: Result<T, AppError>) -> &'static str {
    result.err().expect("an error").code()
}

#[test]
fn a_vault_lives_across_restarts() {
    let folder = tempfile::tempdir().unwrap();
    // The folder itself may not exist yet.
    let path = folder.path().join("new/folder");
    let time = Time::new();
    let mut app = open(&path, &time);
    assert_eq!(app.status().state, State::New);
    assert!(app.status().vault_path.ends_with("vault.db"));
    assert_eq!(code(app.unlock(PASSWORD)), "not_found");
    assert_eq!(code(app.list()), "locked");
    assert_eq!(code(app.create_vault("elevenchars")), "invalid");
    assert_eq!(code(app.create_vault(&"x".repeat(1025))), "invalid");
    assert_eq!(app.status().state, State::New);
    assert!(!path.join("vault.db").exists());

    app.create_vault(PASSWORD).unwrap();
    assert_eq!(app.status().state, State::Unlocked);
    assert_eq!(code(app.create_vault(PASSWORD)), "already_exists");
    let saved = app.save_item(login("site", "secret")).unwrap();
    drop(app);

    let mut app = open(&path, &time);
    assert_eq!(app.status().state, State::Locked);
    assert_eq!(code(app.create_vault(PASSWORD)), "already_exists");
    assert_eq!(code(app.get_item(saved.id)), "locked");
    assert_eq!(code(app.save_item(login("x", "y"))), "locked");
    assert_eq!(code(app.unlock("wrong password")), "wrong_password");
    app.unlock(PASSWORD).unwrap();
    app.unlock(PASSWORD).unwrap();
    assert_eq!(app.get_item(saved.id).unwrap(), saved);
    app.lock();
    app.lock();
    assert_eq!(code(app.list()), "locked");
}

#[test]
fn changing_the_password_leaves_exactly_one_that_works() {
    let mut test = Test::new();
    let saved = test.add(login("site", "secret"));
    let before = tempfile::tempdir().unwrap();
    fs::copy(
        test.folder.path().join("vault.db"),
        before.path().join("vault.db"),
    )
    .unwrap();

    let app = &mut test.app;
    let wrong = app.change_password("wrong password", OTHER_PASSWORD);
    assert_eq!(code(wrong), "wrong_password");
    assert_eq!(code(app.change_password(PASSWORD, "short")), "invalid");
    app.change_password(PASSWORD, OTHER_PASSWORD).unwrap();
    // The session goes on.
    assert_eq!(app.get_item(saved.id).unwrap(), saved);
    assert_eq!(
        code(app.change_password(PASSWORD, PASSWORD)),
        "wrong_password"
    );

    let mut test = test.restart();
    assert_eq!(code(test.app.unlock(PASSWORD)), "wrong_password");
    test.app.unlock(OTHER_PASSWORD).unwrap();
    assert_eq!(test.app.get_item(saved.id).unwrap(), saved);

    // The file as it was before the commit opens with the old one.
    let mut old = open(before.path(), &test.time);
    assert_eq!(code(old.unlock(OTHER_PASSWORD)), "wrong_password");
    old.unlock(PASSWORD).unwrap();
}

#[test]
fn the_recovery_key_opens_a_forgotten_vault() {
    let mut test = Test::new();
    let saved = test.add(login("site", "secret"));
    let app = &mut test.app;
    assert!(!app.has_recovery_key().unwrap());
    assert_eq!(code(app.recover("0000", OTHER_PASSWORD)), "not_found");
    assert_eq!(
        code(app.create_recovery_key("wrong password")),
        "wrong_password"
    );
    let first = app.create_recovery_key(PASSWORD).unwrap();
    let key = app.create_recovery_key(PASSWORD).unwrap();

    let mut test = test.restart();
    let app = &mut test.app;
    assert!(app.has_recovery_key().unwrap());
    assert_eq!(code(app.recover(&key, "short")), "invalid");
    for wrong in [first.as_str(), "nonsense", ""] {
        assert_eq!(code(app.recover(wrong, OTHER_PASSWORD)), "wrong_password");
    }
    assert_eq!(app.status().state, State::Locked);
    app.recover(&key.to_lowercase(), OTHER_PASSWORD).unwrap();
    assert_eq!(app.status().state, State::Unlocked);
    assert_eq!(app.get_item(saved.id).unwrap(), saved);
    app.save_item(login("after", "secret")).unwrap();

    let mut test = test.restart();
    assert_eq!(code(test.app.unlock(PASSWORD)), "wrong_password");
    test.app.unlock(OTHER_PASSWORD).unwrap();
    assert_eq!(test.names(), ["after", "site"]);
    // The key still works.
    test.app.recover(&key, PASSWORD).unwrap();
}

#[test]
fn nothing_readable_is_in_the_files() {
    let mut test = Test::new();
    let folder = test.folder("Folder-Name", None);
    let mut item = within(login("Login-Name", "Pass-Word-1"), Some(folder));
    login_mut(&mut item).totp = Some("GEZDGNBVGY3TQOJQ".into());
    item.notes = "Note-Text".into();
    item.custom_fields.push(CustomField {
        name: "Field-Name".into(),
        value: "Field-Value".into(),
        hidden: true,
    });
    let mut item = test.add(item);
    login_mut(&mut item).password = "Pass-Word-2".into();
    let item = test.add(item);
    let card = test.add(card("Card-Name", "4539148803436467"));
    test.add(identity("Identity-Name"));
    test.app.set_favorite(item.id, true).unwrap();
    test.app.delete_item(folder).unwrap();
    test.app.restore_item(folder).unwrap();
    test.app.delete_item(card.id).unwrap();
    test.app.create_recovery_key(PASSWORD).unwrap();
    test.app.change_password(PASSWORD, OTHER_PASSWORD).unwrap();

    let secrets = [
        PASSWORD,
        OTHER_PASSWORD,
        "Folder-Name",
        "Login-Name",
        "Pass-Word",
        "GEZDGNBV",
        "Note-Text",
        "Field-Name",
        "Field-Value",
        "Card-Name",
        "4539148803436467",
        "Ann",
        "Identity-Name",
        "ann@mail",
        "Secret Street",
        "secure_note",
        "example",
    ];
    let scan = |folder: &Path| {
        let mut files = 0;
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            // Held by the application, and empty.
            if path.ends_with("vault.lock") {
                continue;
            }
            files += 1;
            let bytes = fs::read(&path).unwrap();
            for secret in secrets {
                let wide: Vec<u8> = secret.encode_utf16().flat_map(u16::to_le_bytes).collect();
                for needle in [secret.as_bytes(), &wide] {
                    let found = bytes.windows(needle.len()).any(|window| window == needle);
                    assert!(!found, "{secret} in {}", path.display());
                }
            }
        }
        files
    };
    // While it runs, with the journal, then closed.
    assert_eq!(scan(test.folder.path()), 2);
    let test = test.restart();
    assert!(scan(test.folder.path()) >= 1);
}

#[test]
fn a_newer_vault_is_refused_and_left_alone() {
    let test = Test::new();
    let Test { folder, time, app } = test;
    drop(app);
    let path = folder.path().join("vault.db");
    let mut file = fs::read(&path).unwrap();
    // `user_version`, in the header of SQLite.
    assert_eq!(file[60..64], [0, 0, 0, 1]);
    file[63] = 2;
    fs::write(&path, &file).unwrap();
    // Even a journal is left for the newer version to undo.
    let journal = folder.path().join("vault.db-journal");
    fs::write(&journal, [7; 600]).unwrap();

    let error = App::open_with(folder.path(), time.options()).err().unwrap();
    assert_eq!(error.code(), "unsupported");
    assert!(error.message().contains("newer version"));
    assert!(fs::read(&path).unwrap() == file);
    assert_eq!(fs::read(&journal).unwrap(), [7; 600]);
}

#[test]
fn a_damaged_vault_is_reported_and_never_replaced() {
    let Test { folder, time, app } = Test::new();
    drop(app);
    let path = folder.path().join("vault.db");
    let good = fs::read(&path).unwrap();
    let mut scrambled = good.clone();
    scrambled[4096..].fill(0x5a);
    for bad in [
        Vec::new(),
        b"short".to_vec(),
        vec![0; 20_000],
        b"not a database ".repeat(1000),
        good[..good.len() / 2].to_vec(),
        scrambled,
    ] {
        fs::write(&path, &bad).unwrap();
        let _ = fs::remove_file(folder.path().join("vault.db-journal"));
        let error = App::open_with(folder.path(), time.options()).err().unwrap();
        assert_eq!(error.code(), "io", "{error}");
        assert!(error.message().contains("damaged"), "{error}");
        assert!(fs::read(&path).unwrap() == bad);
    }

    // A file that appears once the application runs is not replaced either.
    fs::remove_file(&path).unwrap();
    let mut app = open(folder.path(), &time);
    assert_eq!(app.status().state, State::New);
    fs::write(&path, b"precious").unwrap();
    assert_eq!(code(app.create_vault(PASSWORD)), "already_exists");
    assert_eq!(fs::read(&path).unwrap(), b"precious");
}

#[test]
fn an_interrupted_creation_can_start_again() {
    let folder = tempfile::tempdir().unwrap();
    for name in ["vault.db.new", "vault.db.new-journal", "vault.db-journal"] {
        fs::write(folder.path().join(name), b"half of a vault").unwrap();
    }
    let time = Time::new();
    let mut app = open(folder.path(), &time);
    assert_eq!(app.status().state, State::New);
    app.create_vault(PASSWORD).unwrap();
    drop(app);
    open(folder.path(), &time).unlock(PASSWORD).unwrap();
    assert!(!folder.path().join("vault.db.new").exists());
    // Set aside, not erased: it belonged to a vault that is gone.
    assert!(folder.path().join("vault.db-journal.old").exists());
}

const FOLDER_VARIABLE: &str = "SANCTUM_TEST_FOLDER";

/// Run by the next test, in another process.
#[test]
fn second_process() {
    if let Some(folder) = std::env::var_os(FOLDER_VARIABLE) {
        let error = App::open(Path::new(&folder)).err().expect("refused");
        assert_eq!(error.code(), "already_exists");
        assert!(error.message().contains("already running"));
    }
}

#[test]
fn a_second_process_is_told_so() {
    let run = |folder: &Path| {
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "second_process"])
            .env(FOLDER_VARIABLE, folder)
            .output()
            .unwrap()
            .status
            .success()
    };
    let test = Test::new();
    assert!(run(test.folder.path()));
    // Also before there is a vault.
    let empty = tempfile::tempdir().unwrap();
    let app = open(empty.path(), &test.time);
    assert!(run(empty.path()));
    // And no longer once the first is closed.
    drop(app);
    assert!(!run(empty.path()));
}

#[test]
fn a_job_leaves_the_application_free_and_a_lock_cancels_it() {
    let test = Test::new();
    let Test {
        folder: _folder,
        time: _,
        mut app,
    } = test;
    app.lock();
    let app = Mutex::new(app);
    let start = || app.lock().unwrap().unlock_job(PASSWORD).unwrap();

    let job = start();
    assert_eq!(app.lock().unwrap().status().state, State::Locked);
    job.run_shared(&app).unwrap();
    assert_eq!(app.lock().unwrap().status().state, State::Unlocked);

    // Locked while the password changes: the old one stays.
    let job = app
        .lock()
        .unwrap()
        .change_password_job(PASSWORD, OTHER_PASSWORD)
        .unwrap();
    app.lock().unwrap().lock();
    assert_eq!(code(job.run_shared(&app)), "locked");
    let job = start();
    app.lock().unwrap().lock();
    assert_eq!(code(job.run_shared(&app)), "locked");
    start().run_shared(&app).unwrap();

    // Two changes of the account at once: the second does not undo the first.
    let job = app
        .lock()
        .unwrap()
        .change_password_job(PASSWORD, "yet another password")
        .unwrap();
    app.lock()
        .unwrap()
        .change_password(PASSWORD, OTHER_PASSWORD)
        .unwrap();
    assert_eq!(code(job.run_shared(&app)), "internal");
    let mut app = app.into_inner().unwrap();
    app.lock();
    app.unlock(OTHER_PASSWORD).unwrap();
}

#[test]
fn the_password_can_be_checked_alone() {
    let mut test = Test::new();
    let app = &mut test.app;
    app.check_password_job(PASSWORD).unwrap().run(app).unwrap();
    let wrong = app.check_password_job("wrong password").unwrap();
    assert_eq!(code(wrong.run(app)), "wrong_password");
    app.lock();
    assert_eq!(
        app.check_password_job(PASSWORD).err().unwrap().code(),
        "locked"
    );
}

#[test]
fn an_idle_vault_locks_itself() {
    let mut test = Test::new();
    let (app, time) = (&mut test.app, &test.time);
    time.advance(10 * 60_000 - 1);
    assert!(!app.lock_if_idle());
    app.activity();
    time.advance(10 * 60_000 - 1);
    assert!(!app.lock_if_idle());
    time.advance(1);
    assert!(app.lock_if_idle());
    assert_eq!(app.status().state, State::Locked);
    assert!(!app.lock_if_idle());

    app.unlock(PASSWORD).unwrap();
    assert!(!app.lock_if_idle());
    app.set_settings(Settings {
        auto_lock_minutes: 0,
        ..Settings::default()
    })
    .unwrap();
    time.advance(1000 * DAY);
    assert!(!app.lock_if_idle());
}

#[test]
fn settings_are_kept_and_protected_by_the_lock() {
    let folder = tempfile::tempdir().unwrap();
    let time = Time::new();
    let mut app = open(folder.path(), &time);
    assert_eq!(app.get_settings(), Settings::default());
    // Chosen before the vault exists, stored with it.
    let mut settings = Settings {
        language: Language::Fr,
        ..Settings::default()
    };
    app.set_settings(settings.clone()).unwrap();
    app.create_vault(PASSWORD).unwrap();
    settings.auto_lock_minutes = 5;
    app.set_settings(settings.clone()).unwrap();
    drop(app);

    let mut app = open(folder.path(), &time);
    assert_eq!(app.get_settings(), settings);
    settings.language = Language::En;
    app.set_settings(settings.clone()).unwrap();
    let unsafe_change = Settings {
        auto_lock_minutes: 0,
        ..settings.clone()
    };
    assert_eq!(code(app.set_settings(unsafe_change)), "locked");
    app.unlock(PASSWORD).unwrap();
    let too_long = Settings {
        auto_lock_minutes: 100_000,
        ..settings.clone()
    };
    assert_eq!(code(app.set_settings(too_long)), "invalid");
    assert_eq!(app.get_settings(), settings);
}

#[test]
fn the_json_is_the_one_of_the_contract() {
    use serde_json::{json, to_value};
    let error = AppError::Locked;
    assert_eq!(
        to_value(&error).unwrap(),
        json!({"code": "locked", "message": "The vault is locked."})
    );
    assert_eq!(
        to_value(Settings::default()).unwrap(),
        json!({"language": "auto", "theme": "auto", "auto_lock_minutes": 10,
               "clipboard_seconds": 30, "breach_check": true, "close_to_tray": false})
    );
    let formats = json!([
        "bitwarden_json",
        "bitwarden_csv",
        "chrome_csv",
        "firefox_csv",
        "onepassword_csv",
        "keepass_xml",
        "keepass_csv",
        "sanctum_v1",
        "sanctum_backup"
    ]);
    let parsed: Vec<sanctum_app::ImportFormat> = serde_json::from_value(formats.clone()).unwrap();
    assert_eq!(to_value(parsed).unwrap(), formats);

    let mut test = Test::new();
    let status = to_value(test.app.status()).unwrap();
    assert_eq!(status["state"], "unlocked");
    assert_eq!(status["version"], Options::default().version);
    let mut item = login("site", "secret");
    login_mut(&mut item).totp = Some("GEZDGNBV".into());
    let item = test.add(item);
    assert_eq!(
        to_value(test.summary(item.id)).unwrap(),
        json!({"id": item.id, "type": "login", "name": "site", "subtitle": "site user",
               "folder_id": null, "favorite": false, "icon": null, "uri": "https://site.example",
               "has_totp": true, "updated_ms": NOW, "conflict": false})
    );
    let note = test.add(new("note", ItemKind::SecureNote));
    assert_eq!(
        to_value(test.summary(note.id)).unwrap()["type"],
        "secure_note"
    );
    // Not even in the debug output.
    let debug = format!("{:?} {:?}", test.summary(item.id), item);
    assert!(!debug.contains("secret") && !debug.contains("GEZDGNBV"));
}

/// 5,000 items, with the time of the key derivation apart. Run in release:
/// `cargo test -p sanctum-app --release -- --ignored --nocapture`.
#[test]
#[ignore = "slow: measures a large vault"]
fn five_thousand_items_open_quickly() {
    use std::time::Instant;
    let mut test = Test::new();
    let csv: String = (0..5_000)
        .map(|i| format!("site {i},https://site{i}.example,user{i},password {i},some notes\n"))
        .collect();
    let csv = format!("name,url,username,password,note\n{csv}");
    let app = &mut test.app;
    app.import_open(sanctum_app::ImportFormat::ChromeCsv, csv.as_bytes(), None)
        .unwrap();
    let start = Instant::now();
    assert_eq!(app.import_commit().unwrap(), 5_000);
    println!("import: {:?}", start.elapsed());

    let Test { folder, time, app } = test;
    drop(app);
    let start = Instant::now();
    let app = Mutex::new(open(folder.path(), &time));
    println!("open the file: {:?}", start.elapsed());
    let start = Instant::now();
    app.lock().unwrap().unlock(PASSWORD).unwrap();
    let total = start.elapsed();
    app.lock().unwrap().lock();
    // A wrong password costs the derivation only.
    let start = Instant::now();
    assert!(app.lock().unwrap().unlock("wrong password").is_err());
    let argon = start.elapsed();
    app.lock().unwrap().unlock(PASSWORD).unwrap();
    let unlock = total.saturating_sub(argon);
    println!("unlock without Argon2id: {unlock:?} (Argon2id: {argon:?})");

    let mut app = app.into_inner().unwrap();
    let start = Instant::now();
    let list = app.list().unwrap();
    let listing = start.elapsed();
    println!("list: {listing:?}");
    assert_eq!(list.len(), 5_000);
    let start = Instant::now();
    app.health().unwrap();
    println!("health: {:?}", start.elapsed());
    let mut item = app.get_item(list[0].id).unwrap();
    item.notes = "edited".into();
    let start = Instant::now();
    app.save_item(item).unwrap();
    println!("save: {:?}", start.elapsed());
    assert!((unlock + listing).as_millis() < 1_000);
}

/// The real cost of what derives keys, for the shell to show a progress.
#[test]
#[ignore = "slow: uses the parameters of the desktop app"]
fn desktop_key_derivation_times() {
    use std::time::Instant;
    let folder = tempfile::tempdir().unwrap();
    let mut app = App::open(folder.path()).unwrap();
    let time = |name: &str, run: &mut dyn FnMut()| {
        let start = Instant::now();
        run();
        println!("{name}: {:?}", start.elapsed());
    };
    time("create", &mut || app.create_vault(PASSWORD).unwrap());
    app.lock();
    time("unlock", &mut || app.unlock(PASSWORD).unwrap());
    let mut key = None;
    time("recovery key", &mut || {
        key = Some(app.create_recovery_key(PASSWORD).unwrap());
    });
    time("change password", &mut || {
        app.change_password(PASSWORD, OTHER_PASSWORD).unwrap();
    });
    let key = key.unwrap();
    time("recover", &mut || app.recover(&key, PASSWORD).unwrap());
    time("export", &mut || {
        let mode = sanctum_app::ExportMode::Encrypted;
        app.export_vault(mode, PASSWORD, Some(PASSWORD)).unwrap();
    });
}
