//! The backup format: round trips, authentication, limits, hostile input.

use proptest::prelude::*;
use sanctum_core::aead::{open, seal};
use sanctum_core::backup::{read, write_encrypted, write_plain, Backup};
use sanctum_core::import::{MAX_INPUT_BYTES, MAX_ITEMS, MAX_PER_ITEM};
use sanctum_core::kdf::{derive_master_key, hkdf32, KdfParams};
use sanctum_core::vault::{
    CardData, CustomField, Icon, IdentityData, Item, ItemKind, LoginData, PasskeyData,
    PasswordHistoryEntry,
};
use sanctum_core::{CoreError, SecretKey32};
use serde_json::{json, Value};
use uuid::Uuid;

const PASSWORD: &str = "a password for the backup";

fn item(id: u128, kind: ItemKind) -> Item {
    Item {
        id: Uuid::from_u128(id),
        kind,
        name: format!("item {id} é🔑"),
        folder_id: None,
        favorite: id.is_multiple_of(2),
        icon: None,
        notes: "line 1\nline \"2\" \\ , ,".into(),
        custom_fields: Vec::new(),
        password_history: Vec::new(),
        created_ms: 1_000 + id as u64,
        updated_ms: 2_000 + id as u64,
    }
}

fn login(password: &str) -> ItemKind {
    ItemKind::Login(LoginData {
        username: "ann".into(),
        password: password.into(),
        uris: vec!["https://example.com".into()],
        totp: Some("GEZDGNBVGY3TQOJQ".into()),
    })
}

/// One item of every kind, with every optional part.
fn vault() -> Vec<Item> {
    let mut full = item(2, login("s3cret-Password"));
    full.folder_id = Some(Uuid::from_u128(1));
    full.icon = Some(Icon::Custom {
        mime: "image/png".into(),
        data: vec![0, 255, 7],
    });
    full.custom_fields.push(CustomField {
        name: "pin".into(),
        value: "4071".into(),
        hidden: true,
    });
    full.password_history.push(PasswordHistoryEntry {
        password: "older".into(),
        changed_ms: 1,
    });
    vec![
        item(1, ItemKind::Folder),
        full,
        item(3, ItemKind::SecureNote),
        item(
            4,
            ItemKind::Card(CardData {
                holder: "Ann".into(),
                number: "4111111111111111".into(),
                exp_month: "01".into(),
                exp_year: "2030".into(),
                cvv: "123".into(),
                brand: "Visa".into(),
            }),
        ),
        item(
            5,
            ItemKind::Identity(IdentityData {
                title: "Dr".into(),
                first_name: "Ann".into(),
                last_name: "Example".into(),
                email: "ann@example.com".into(),
                phone: "1".into(),
                address: "2".into(),
            }),
        ),
        item(
            6,
            ItemKind::Passkey(PasskeyData {
                rp_id: "example.com".into(),
                rp_name: "Example".into(),
                user_handle: vec![1],
                user_name: "ann".into(),
                credential_id: vec![2],
                private_key_pkcs8: vec![3, 4],
                alg: -7,
                sign_count: 9,
            }),
        ),
    ]
}

fn items(backup: Backup) -> Vec<Item> {
    match backup {
        Backup::Items(items) => items,
        Backup::PasswordRequired => panic!("a password is required"),
    }
}

fn plain_with(items: Value) -> Vec<u8> {
    json!({"format": "sanctum-backup", "version": 1, "encrypted": false, "items": items})
        .to_string()
        .into_bytes()
}

fn is_import_error(result: Result<Backup, CoreError>, words: &str) {
    match result {
        Err(CoreError::Import(message)) => assert!(message.contains(words), "{message}"),
        other => panic!("expected an import error, got {other:?}"),
    }
}

#[test]
fn both_forms_keep_every_item_and_id() {
    for vault in [Vec::new(), vault()] {
        let plain = write_plain(&vault).unwrap();
        assert_eq!(items(read(&plain, None).unwrap()), vault);
        // A password that is not needed is ignored.
        assert_eq!(items(read(&plain, Some("x")).unwrap()), vault);

        let encrypted = write_encrypted(&vault, PASSWORD, KdfParams::MIN).unwrap();
        assert_eq!(items(read(&encrypted, Some(PASSWORD)).unwrap()), vault);
    }
}

#[test]
fn an_encrypted_backup_asks_for_its_password() {
    let file = write_encrypted(&vault(), PASSWORD, KdfParams::MIN).unwrap();
    assert!(matches!(read(&file, None), Ok(Backup::PasswordRequired)));
    assert!(matches!(
        read(&file, Some("another one")),
        Err(CoreError::WrongPassword)
    ));
}

#[test]
fn an_encrypted_backup_shows_nothing() {
    let file = String::from_utf8(write_encrypted(&vault(), PASSWORD, KdfParams::MIN).unwrap());
    let file = file.unwrap();
    for text in ["item 1", "s3cret", "ann", "example.com", "4071", "items"] {
        assert!(!file.contains(text), "{text}");
    }
}

#[test]
fn an_encrypted_backup_follows_the_documented_layout() {
    let file = write_encrypted(&vault(), PASSWORD, KdfParams::MIN).unwrap();
    let file: Value = serde_json::from_slice(&file).unwrap();
    let mut fields: Vec<_> = file.as_object().unwrap().keys().cloned().collect();
    fields.sort();
    assert_eq!(
        fields,
        ["data", "encrypted", "format", "kdf", "salt", "version"]
    );
    assert_eq!(file["format"], "sanctum-backup");
    assert_eq!(file["version"], 1);
    assert_eq!(file["encrypted"], true);
    assert_eq!(file["kdf"], json!({"m_kib": 65536, "t": 3, "p": 1}));

    let decode = |field: &str| {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        URL_SAFE_NO_PAD
            .decode(file[field].as_str().unwrap())
            .unwrap()
    };
    let salt: [u8; 32] = decode("salt").try_into().unwrap();
    let mut aad = b"sanctum-backup".to_vec();
    aad.extend([0, 0, 0, 1]);
    aad.extend(salt);
    aad.extend([0, 1, 0, 0]);
    aad.extend([0, 0, 0, 3]);
    aad.extend([0, 0, 0, 1]);
    let master = derive_master_key(PASSWORD, &salt, &KdfParams::MIN).unwrap();
    let key = hkdf32(master.expose(), b"sanctum/v2/backup");
    let plain = open(&key, &decode("data"), &aad).unwrap();
    assert_eq!(*plain, *write_plain(&vault()).unwrap());
    assert_eq!(items(read(&plain, None).unwrap()), vault());
}

#[test]
fn every_field_of_the_header_is_authenticated() {
    let file = write_encrypted(&vault(), PASSWORD, KdfParams::MIN).unwrap();
    let good: Value = serde_json::from_slice(&file).unwrap();
    let flip = |field: &str| {
        let mut file = good.clone();
        let text = file[field].as_str().unwrap();
        let first = if text.starts_with('A') { "B" } else { "A" };
        file[field] = format!("{first}{}", &text[1..]).into();
        file
    };
    let mut heavier = good.clone();
    heavier["kdf"]["t"] = 4.into();
    for file in [flip("salt"), heavier] {
        let result = read(file.to_string().as_bytes(), Some(PASSWORD));
        assert!(matches!(result, Err(CoreError::WrongPassword)));
    }
    // The first byte of `data` is the version of the envelope.
    let result = read(flip("data").to_string().as_bytes(), Some(PASSWORD));
    assert!(matches!(result, Err(CoreError::Malformed(_))));
}

#[test]
fn kdf_parameters_are_checked_before_anything_is_derived() {
    let file = write_encrypted(&[], PASSWORD, KdfParams::MIN).unwrap();
    let good: Value = serde_json::from_slice(&file).unwrap();
    for (field, value) in [
        ("m_kib", 65_535u32),
        ("m_kib", u32::MAX),
        ("t", 2),
        ("t", u32::MAX),
        ("p", 0),
        ("p", 17),
    ] {
        let mut file = good.clone();
        file["kdf"][field] = value.into();
        for password in [None, Some(PASSWORD)] {
            let result = read(file.to_string().as_bytes(), password);
            assert!(matches!(result, Err(CoreError::WeakKdfParams)), "{field}");
        }
    }
    let weak = KdfParams {
        t: 1,
        ..KdfParams::MIN
    };
    assert!(matches!(
        write_encrypted(&[], PASSWORD, weak),
        Err(CoreError::WeakKdfParams)
    ));
}

#[test]
fn an_unknown_version_is_named() {
    // Even when the rest of the file is of an unknown shape.
    let file = json!({"format": "sanctum-backup", "version": 2, "encrypted": "aes", "x": [1]});
    is_import_error(read(file.to_string().as_bytes(), None), "version 2");
    let file = json!({"format": "sanctum-backup", "version": 0, "encrypted": false, "items": []});
    is_import_error(read(file.to_string().as_bytes(), None), "version 0");
}

#[test]
fn other_files_are_refused_without_quoting_them() {
    is_import_error(read(b"{}", None), "not a Sanctum backup");
    is_import_error(read(br#"{"format":"other"}"#, None), "not a Sanctum backup");
    is_import_error(
        read(br#"{"format":"sanctum-backup"}"#, None),
        "incomplete backup header",
    );
    for data in [
        &b""[..],
        b"null",
        b"[]",
        b"\xff\xfe\x00",
        b"secret,text",
        b"{\"format\":\"sanctum-backup\",\"version\":\"secret\"}",
        b"{\"format\":\"sanctum-backup\",\"version\":1,\"encrypted\":true}",
        b"{\"format\":\"sanctum-backup\",\"version\":1,\"encrypted\":false}",
        b"{\"format\":\"sanctum-backup\",\"version\":1,\"encrypted\":false,\"items\":[],\"secret\":1}",
        &plain_with(json!([{"id": "secret"}])),
        &plain_with(json!("secret")),
    ] {
        match read(data, Some(PASSWORD)) {
            Err(CoreError::Import(message)) => assert!(!message.contains("secret"), "{message}"),
            other => panic!("{other:?}"),
        }
    }
    // Nesting is bounded by the parser.
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    assert!(read(deep.as_bytes(), None).is_err());
}

#[test]
fn a_backup_inside_a_backup_is_refused() {
    let inner = write_encrypted(&[], PASSWORD, KdfParams::MIN).unwrap();
    let mut file: Value = serde_json::from_slice(&inner).unwrap();
    let salt = [7u8; 32];
    let mut aad = b"sanctum-backup\0\0\0\x01".to_vec();
    aad.extend(salt);
    aad.extend([0, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1]);
    let master = derive_master_key(PASSWORD, &salt, &KdfParams::MIN).unwrap();
    let key: SecretKey32 = hkdf32(master.expose(), b"sanctum/v2/backup");
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    file["salt"] = URL_SAFE_NO_PAD.encode(salt).into();
    file["data"] = URL_SAFE_NO_PAD.encode(seal(&key, &inner, &aad)).into();
    is_import_error(
        read(file.to_string().as_bytes(), Some(PASSWORD)),
        "inside another",
    );
}

/// More elements in all than another manager's file may bring in one import.
#[test]
fn a_vault_with_very_many_fields_can_be_exported() {
    let field = CustomField {
        name: String::new(),
        value: String::new(),
        hidden: false,
    };
    let vault: Vec<Item> = (1..=2_000)
        .map(|id| {
            let mut item = item(id, ItemKind::SecureNote);
            item.custom_fields = vec![field.clone(); MAX_PER_ITEM];
            item
        })
        .collect();
    let file = write_plain(&vault).unwrap();
    assert!(read(&file, None).is_ok());
}

#[test]
fn the_import_limits_apply_to_reading_and_writing() {
    let refused = |vault: &[Item]| {
        assert!(matches!(write_plain(vault), Err(CoreError::Malformed(_))));
        let file = plain_with(serde_json::to_value(vault).unwrap());
        assert!(matches!(read(&file, None), Err(CoreError::Malformed(_))));
    };

    // Ids.
    refused(&[item(0, ItemKind::Folder)]);
    refused(&[item(1, ItemKind::Folder), item(1, ItemKind::SecureNote)]);

    // Elements of one item.
    let mut wide = item(1, ItemKind::SecureNote);
    wide.custom_fields = vec![
        CustomField {
            name: String::new(),
            value: String::new(),
            hidden: false,
        };
        MAX_PER_ITEM
    ];
    assert!(write_plain(std::slice::from_ref(&wide)).is_ok());
    wide.custom_fields.push(wide.custom_fields[0].clone());
    refused(&[wide]);

    // Icons.
    let mut icon = item(1, ItemKind::SecureNote);
    icon.icon = Some(Icon::Custom {
        mime: "image/png".into(),
        data: vec![0; 64 * 1024 + 1],
    });
    refused(&[icon]);

    // The size of an item.
    let mut large = item(1, ItemKind::SecureNote);
    large.notes = "a".repeat(16 * 1024 * 1024);
    refused(&[large]);

    // The size of the file.
    assert!(matches!(
        read(&vec![b' '; MAX_INPUT_BYTES + 1], None),
        Err(CoreError::Malformed(_))
    ));
    let vault: Vec<Item> = (1..=4)
        .map(|id| {
            let mut item = item(id, ItemKind::SecureNote);
            item.notes = "a".repeat(13 * 1024 * 1024);
            item
        })
        .collect();
    // 52 MiB fit in a plain backup, but not once they are encrypted and in base64.
    assert!(write_plain(&vault).is_ok());
    assert!(matches!(
        write_encrypted(&vault, PASSWORD, KdfParams::MIN),
        Err(CoreError::Malformed(_))
    ));
}

#[test]
fn too_many_items_or_values_are_refused() {
    let one = serde_json::to_string(&item(1, ItemKind::Folder)).unwrap();
    let file = format!(
        r#"{{"format":"sanctum-backup","version":1,"encrypted":false,"items":[{}{one}]}}"#,
        format!("{one},").repeat(MAX_ITEMS)
    );
    match read(file.as_bytes(), None) {
        Err(CoreError::Malformed(message)) => assert!(message.contains("too many items")),
        other => panic!("{other:?}"),
    }

    // A small file that would take a gigabyte once parsed.
    let file = plain_with(json!([])).to_vec();
    let text = String::from_utf8(file).unwrap();
    let bomb = text.replace("[]", &format!("[{}\"\"]", "\"\",".repeat(8_000_001)));
    match read(bomb.as_bytes(), None) {
        Err(CoreError::Malformed(message)) => assert!(message.contains("too many JSON values")),
        other => panic!("{other:?}"),
    }
}

/// The content of `kind` is held in memory before its fields are checked, and a
/// list in a list costs far more there than its two bytes in the file.
#[test]
fn nested_lists_are_refused_before_they_are_parsed() {
    let refused = |kind: &str, words: &str| {
        let mut file = plain_with(json!([item(1, ItemKind::Folder)]));
        let text = String::from_utf8(std::mem::take(&mut file)).unwrap();
        let bomb = text.replace(r#"{"type":"folder"}"#, kind);
        assert_ne!(bomb, text);
        match read(bomb.as_bytes(), None) {
            Err(CoreError::Malformed(message)) => assert!(message.contains(words), "{message}"),
            other => panic!("{other:?}"),
        }
    };
    // Few commas, one element in every list, within the parser's own depth.
    let deep = format!("{}{},", "[".repeat(100), "]".repeat(100));
    refused(
        &format!(r#"{{"type":"folder","x":[{}0]}}"#, deep.repeat(200_000)),
        "nested too deeply",
    );
    refused(r#"{"type":"folder","x":[[]]}"#, "nested too deeply");
    refused(r#"{"type":"folder","x":[{"y":0}]}"#, "nested too deeply");
    // As flat as the model, but far too many of them.
    refused(
        &format!(r#"{{"type":"folder"{}}}"#, r#","x":[0]"#.repeat(2_000_001)),
        "too many JSON values",
    );
}

proptest! {
    #[test]
    fn altered_files_never_panic(at in any::<prop::sample::Index>(), byte in any::<u8>()) {
        let mut file = write_plain(&vault()).unwrap().to_vec();
        let at = at.index(file.len());
        file[at] = byte;
        let _ = read(&file, Some(PASSWORD));
        file.truncate(at);
        prop_assert!(read(&file, Some(PASSWORD)).is_err());
    }

    #[test]
    fn random_bytes_never_panic(data in prop::collection::vec(any::<u8>(), 0..200)) {
        prop_assert!(read(&data, None).is_err());
    }
}
