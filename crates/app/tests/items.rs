//! Items, folders, trash, one-time codes, health and breaches.

mod common;

use common::*;
use sanctum_app::{App, AppError, Icon, Item, ItemKind, PassphraseOptions, PasswordOptions};
use sanctum_app::{ItemType, Settings};
use sanctum_core::generator::hibp_prefix_suffix;
use sanctum_core::vault::{CustomField, PasskeyData, PasswordHistoryEntry};
use uuid::Uuid;

fn code<T>(result: Result<T, AppError>) -> &'static str {
    result.err().expect("an error").code()
}

#[test]
fn saving_sets_the_id_the_dates_and_the_history() {
    let mut test = Test::new();
    let mut item = login("site", "first");
    // All of this is ignored.
    item.created_ms = 5;
    item.updated_ms = 6;
    item.password_history.push(PasswordHistoryEntry {
        password: "invented".into(),
        changed_ms: 1,
    });
    let mut item = test.add(item);
    assert!(!item.id.is_nil());
    assert_eq!((item.created_ms, item.updated_ms), (NOW, NOW));
    assert!(item.password_history.is_empty());

    test.time.advance(1000);
    item.created_ms = 1;
    login_mut(&mut item).password = " second ".into();
    item.notes = "  kept as typed\n".into();
    let item = test.add(item);
    assert_eq!((item.created_ms, item.updated_ms), (NOW, NOW + 1000));
    assert_eq!(item.notes, "  kept as typed\n");
    assert_eq!(item.password_history.len(), 1);
    assert_eq!(item.password_history[0].password, "first");
    assert_eq!(item.password_history[0].changed_ms, NOW + 1000);
    assert_eq!(test.app.get_item(item.id).unwrap(), item);

    // The page cannot erase the history, and an unchanged item is not written.
    test.time.advance(1000);
    let mut same = item.clone();
    same.password_history.clear();
    assert_eq!(test.add(same), item);
}

#[test]
fn the_history_of_passwords_is_capped() {
    let mut test = Test::new();
    let mut item = test.add(login("site", "0"));
    for i in 1..=260 {
        login_mut(&mut item).password = i.to_string();
        item = test.add(item);
    }
    assert_eq!(item.password_history.len(), 256);
    assert_eq!(item.password_history[0].password, "259");
    assert_eq!(item.password_history[255].password, "4");
}

#[test]
fn unacceptable_items_are_refused() {
    let mut test = Test::new();
    let app = &mut test.app;
    let mut refuse = |item: Item, expected: &str| {
        assert_eq!(code(app.save_item(item)), expected);
    };
    refuse(new("  ", ItemKind::SecureNote), "invalid");
    refuse(within(login("a", "b"), Some(Uuid::from_u128(5))), "invalid");
    let mut unknown = login("a", "b");
    unknown.id = Uuid::from_u128(5);
    refuse(unknown, "not_found");
    let mut huge = login("a", "b");
    huge.notes = "x".repeat(17 << 20);
    refuse(huge, "invalid");
    let mut fields = login("a", "b");
    let field = CustomField {
        name: "f".into(),
        value: "v".into(),
        hidden: false,
    };
    fields.custom_fields = vec![field; 257];
    refuse(fields, "invalid");
    let mut uris = login("a", "b");
    login_mut(&mut uris).uris = vec!["https://x.example".into(); 257];
    refuse(uris, "invalid");
    let mut totp = login("a", "b");
    login_mut(&mut totp).totp = Some("not base32 !".into());
    refuse(totp, "invalid");
    let passkey = ItemKind::Passkey(PasskeyData {
        rp_id: "site.example".into(),
        rp_name: "Site".into(),
        user_name: "ann".into(),
        user_handle: vec![1],
        credential_id: vec![2],
        private_key_pkcs8: vec![3],
        alg: -7,
        sign_count: 0,
    });
    refuse(new("key", passkey), "unsupported");
    assert!(app.list().unwrap().is_empty());

    let item = test.add(login("a", "b"));
    let mut other = item.clone();
    other.kind = ItemKind::SecureNote;
    assert_eq!(code(test.app.save_item(other)), "invalid");
    assert_eq!(test.app.get_item(item.id).unwrap(), item);
}

#[test]
fn only_safe_icons_are_saved() {
    let mut test = Test::new();
    let builtin = |name: &str| Icon::Builtin(name.into());
    let custom = |mime: &str| Icon::Custom {
        mime: mime.into(),
        data: vec![1, 2, 3],
    };
    let long = "a".repeat(33);
    for icon in [
        builtin(""),
        builtin(&long),
        builtin("Key"),
        builtin("a b"),
        builtin("../x"),
        builtin("clé"),
        custom("image/svg+xml"),
        custom("text/html"),
        custom("image/PNG"),
        custom(""),
    ] {
        let item = with_icon(login("a", "b"), icon);
        assert_eq!(code(test.app.save_item(item)), "invalid");
    }
    for icon in [
        builtin("k"),
        builtin("credit_card-2"),
        builtin(&long[1..]),
        custom("image/png"),
        custom("image/jpeg"),
        custom("image/webp"),
        custom("image/gif"),
    ] {
        let item = test.add(with_icon(login("a", "b"), icon.clone()));
        assert_eq!(test.summary(item.id).icon, Some(icon));
    }
}

#[test]
fn summaries_show_no_secret() {
    let mut test = Test::new();
    let mut item = login("site", "secret");
    login_mut(&mut item).uris = vec![" ".into(), "https://a.example".into(), String::new()];
    login_mut(&mut item).totp = Some(" ".into());
    let site = test.add(item);
    let summary = test.summary(site.id);
    assert_eq!(summary.item_type, ItemType::Login);
    assert_eq!(summary.subtitle, "site user");
    assert_eq!(summary.uri.as_deref(), Some("https://a.example"));
    assert!(!summary.has_totp);

    let subtitle = |test: &mut Test, item| {
        let id = test.add(item).id;
        test.summary(id).subtitle.clone()
    };
    let long = card("card", "4539 1488 0343 6467");
    assert_eq!(subtitle(&mut test, long), "•••• 6467");
    // Too short for four digits to say little.
    assert_eq!(subtitle(&mut test, card("card", "1234")), "Ann Holder");
    assert_eq!(subtitle(&mut test, identity("me")), "First-Name Lastname");
    assert_eq!(subtitle(&mut test, new("n", ItemKind::SecureNote)), "");
}

#[test]
fn a_favorite_or_a_move_keeps_the_date() {
    let mut test = Test::new();
    let folder = test.folder("folder", None);
    let item = test.add(login("site", "secret"));
    test.time.advance(1000);
    test.app.set_favorite(item.id, true).unwrap();
    test.app.move_items(&[item.id], Some(folder)).unwrap();
    let summary = test.summary(item.id);
    assert!(summary.favorite);
    assert_eq!((summary.folder_id, summary.updated_ms), (Some(folder), NOW));
    let missing = Uuid::from_u128(1);
    assert_eq!(code(test.app.set_favorite(missing, true)), "not_found");
    // All or none.
    assert_eq!(
        code(test.app.move_items(&[item.id, missing], None)),
        "not_found"
    );
    assert_eq!(
        code(test.app.move_items(&[item.id], Some(item.id))),
        "invalid"
    );
    assert_eq!(test.summary(item.id).folder_id, Some(folder));
    test.app.move_items(&[item.id], None).unwrap();
    assert_eq!(test.summary(item.id).folder_id, None);
}

#[test]
fn a_folder_is_never_inside_itself() {
    let mut test = Test::new();
    let a = test.folder("a", None);
    let b = test.folder("b", Some(a));
    let c = test.folder("c", Some(b));
    for target in [a, b, c] {
        assert_eq!(code(test.app.move_items(&[a], Some(target))), "invalid");
        let item = within(test.app.get_item(a).unwrap(), Some(target));
        assert_eq!(code(test.app.save_item(item)), "invalid");
    }
    test.app.move_items(&[c], Some(a)).unwrap();
    test.app.move_items(&[b], Some(c)).unwrap();
    assert_eq!(test.summary(b).folder_id, Some(c));
}

#[test]
fn folders_go_64_levels_deep() {
    let mut test = Test::new();
    let mut chain = vec![test.folder("1", None)];
    for level in 2..=64 {
        let parent = chain.last().copied();
        chain.push(test.folder(&level.to_string(), parent));
    }
    let deepest = chain[63];
    let too_deep = within(new("65", ItemKind::Folder), Some(deepest));
    assert_eq!(code(test.app.save_item(too_deep)), "invalid");
    // An item is not a level.
    let item = test.add(within(login("a", "b"), Some(deepest)));

    // What a moved folder holds counts.
    let top = test.folder("top", None);
    let inside = test.folder("inside", Some(top));
    assert_eq!(
        code(test.app.move_items(&[top], Some(chain[62]))),
        "invalid"
    );
    let saved = within(test.app.get_item(top).unwrap(), Some(chain[62]));
    assert_eq!(code(test.app.save_item(saved)), "invalid");
    test.app.move_items(&[top], Some(chain[61])).unwrap();
    assert_eq!(
        code(test.app.move_items(&[chain[0]], Some(inside))),
        "invalid"
    );
    test.app.move_items(&[item.id], Some(inside)).unwrap();

    // A folder too deep to go back where it was is restored at the root.
    test.app.move_items(&[top], None).unwrap();
    test.app.move_items(&[inside], Some(deepest)).err().unwrap();
    test.app.delete_item(deepest).unwrap();
    let new_top = test.folder("new top", None);
    test.app.move_items(&[chain[0]], Some(new_top)).unwrap();
    test.app.restore_item(deepest).unwrap();
    assert_eq!(test.summary(deepest).folder_id, None);
}

#[test]
fn deleting_a_folder_keeps_what_it_holds() {
    let mut test = Test::new();
    let parent = test.folder("parent", None);
    let folder = test.folder("folder", Some(parent));
    let child = test.folder("child", Some(folder));
    let item = test.add(within(login("item", "x"), Some(folder)));
    let deep = test.add(within(login("deep", "x"), Some(child)));
    test.app.delete_item(folder).unwrap();
    assert_eq!(test.summary(child).folder_id, Some(parent));
    assert_eq!(test.summary(item.id).folder_id, Some(parent));
    assert_eq!(test.summary(deep.id).folder_id, Some(child));
    test.app.delete_item(parent).unwrap();
    assert_eq!(test.summary(item.id).folder_id, None);

    // Its folder is gone: back at the root.
    test.app.restore_item(folder).unwrap();
    assert_eq!(test.summary(folder).folder_id, None);
    let mut test = test.restart();
    test.app.unlock(PASSWORD).unwrap();
    assert_eq!(test.names(), ["child", "deep", "folder", "item"]);
}

#[test]
fn the_trash_gives_items_back() {
    let mut test = Test::new();
    let first = test.add(login("first", "x"));
    let second = test.add(login("second", "x"));
    test.app.delete_item(second.id).unwrap();
    test.app.delete_item(first.id).unwrap();
    assert!(test.names().is_empty());
    let trash: Vec<String> = test
        .app
        .list_trash()
        .unwrap()
        .iter()
        .map(|s| s.name.clone())
        .collect();
    assert_eq!(trash, ["first", "second"]);
    // Neither read, saved nor deleted again.
    assert_eq!(code(test.app.get_item(first.id)), "not_found");
    assert_eq!(code(test.app.save_item(first.clone())), "not_found");
    assert_eq!(code(test.app.delete_item(first.id)), "not_found");

    test.app.restore_item(first.id).unwrap();
    assert_eq!(code(test.app.restore_item(first.id)), "not_found");
    assert_eq!(test.app.get_item(first.id).unwrap(), first);
    test.app.empty_trash().unwrap();
    assert!(test.app.list_trash().unwrap().is_empty());
    assert_eq!(code(test.app.restore_item(second.id)), "not_found");
    assert_eq!(test.names(), ["first"]);
}

#[test]
fn one_time_codes() {
    let mut test = Test::new();
    let mut item = login("site", "x");
    login_mut(&mut item).totp = Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into());
    let item = test.add(item);
    test.time.advance(12_000);
    let totp = test.app.totp_code(item.id).unwrap();
    assert_eq!((totp.code.len(), totp.period, totp.remaining), (6, 30, 18));
    let without = test.add(login("other", "x"));
    assert_eq!(code(test.app.totp_code(without.id)), "not_found");
}

#[test]
fn health_finds_weak_reused_and_old_passwords() {
    let mut test = Test::new();
    let strong = "vexing-Oblong7-harvest-Quill";
    let mut changed = test.add(login("changed", "password"));
    let old = test.add(login("old", "Kp7#mQz!x2Lw9&Rt"));
    test.add(login("empty", ""));
    test.time.advance(365 * DAY - 1);
    login_mut(&mut changed).password = strong.into();
    let changed = test.add(changed);
    let twin = test.add(login("twin", strong));
    let weak = test.add(login("weak", "123456"));
    assert!(test.app.health().unwrap().old.is_empty());
    test.time.advance(1);
    let health = test.app.health().unwrap();
    assert_eq!(health.weak, [weak.id]);
    assert_eq!(health.old, [old.id]);
    assert_eq!(health.reused.len(), 1);
    let mut group = health.reused[0].clone();
    group.sort();
    let mut expected = [changed.id, twin.id];
    expected.sort();
    assert_eq!(group, expected);
}

#[test]
fn a_breach_check_asks_once_for_each_password() {
    let mut test = Test::new();
    let a = test.add(login("a", "password"));
    let b = test.add(login("b", "password"));
    let c = test.add(login("c", "123456"));
    let safe = test.add(login("safe", "Kp7#mQz!x2Lw9&Rt"));
    test.add(login("empty", ""));
    let prefix = |password| hibp_prefix_suffix(password).0;
    let prefixes = test.app.breach_start().unwrap();
    assert_eq!(prefixes.len(), 3);
    assert!(prefixes.iter().all(|prefix| prefix.len() == 5));

    let body = |password: &str, count| {
        let (_, suffix) = hibp_prefix_suffix(password);
        format!("{}:3\r\n{}:{count}\r\n", "0".repeat(35), *suffix)
    };
    let app = &mut test.app;
    let progress = app
        .breach_answer(&prefix("password"), Some(&body("password", 7)))
        .unwrap();
    assert_eq!((progress.done, progress.total), (1, 3));
    app.breach_answer(&prefix("123456"), Some(&body("123456", 9)))
        .unwrap();
    // Answered once only.
    assert_eq!(
        code(app.breach_answer(&prefix("123456"), None)),
        "not_found"
    );
    // No answer for the last one.
    let report = app.breach_finish().unwrap();
    assert_eq!((report.checked, report.failed), (3, 1));
    let found: Vec<(Uuid, u64)> = report.found.iter().map(|f| (f.id, f.count)).collect();
    let mut twins = [a.id, b.id];
    twins.sort();
    assert_eq!(found, [(c.id, 9), (twins[0], 7), (twins[1], 7)]);
    assert_eq!(code(app.breach_finish()), "not_found");

    // An error page, and a failed request, are not "not found in a breach".
    app.delete_item(a.id).unwrap();
    app.delete_item(b.id).unwrap();
    app.breach_start().unwrap();
    app.breach_answer(&prefix("123456"), Some("<html>"))
        .unwrap();
    app.breach_answer(&prefix("Kp7#mQz!x2Lw9&Rt"), None)
        .unwrap();
    let report = app.breach_finish().unwrap();
    assert_eq!((report.checked, report.failed), (0, 2));
    assert!(report.found.is_empty());
    let _ = safe;

    // Forgotten by a lock, and refused by the settings.
    app.breach_start().unwrap();
    app.lock();
    app.unlock(PASSWORD).unwrap();
    assert_eq!(code(app.breach_finish()), "not_found");
    app.set_settings(Settings {
        breach_check: false,
        ..Settings::default()
    })
    .unwrap();
    assert_eq!(code(app.breach_start()), "unsupported");
}

#[test]
fn the_generator_works_while_locked() {
    let folder = tempfile::tempdir().unwrap();
    let app: App = open(folder.path(), &Time::new());
    let mut options = PasswordOptions {
        length: 24,
        lower: true,
        upper: true,
        digits: true,
        symbols: true,
        exclude_ambiguous: true,
    };
    let password = app.generate_password(&options).unwrap();
    assert_eq!(password.chars().count(), 24);
    // Three equal characters in a row, by chance, cost a point.
    assert!(app.score_password(&password) >= 3);
    assert!(app.score_password("password") < 2);
    options.length = 2;
    assert_eq!(code(app.generate_password(&options)), "invalid");
    let words = PassphraseOptions {
        words: 4,
        separator: ".".into(),
        capitalize: false,
        include_number: false,
    };
    assert_eq!(
        app.generate_passphrase(&words).unwrap().split('.').count(),
        4
    );
}
