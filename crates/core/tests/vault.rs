use std::time::Instant;

use sanctum_core::aead::seal;
use sanctum_core::identity::DeviceId;
use sanctum_core::sync::hlc::Hlc;
use sanctum_core::vault::{
    decrypt_item, encrypt_item, rewrap_item_key, tombstone, CardData, CustomField, EncryptedItem,
    FolderData, Icon, IdentityData, Item, ItemKind, LoginData, PasskeyData, PasswordHistoryEntry,
    MAX_CUSTOM_ICON_BYTES,
};
use sanctum_core::{CoreError, SecretKey32};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn uuid(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn device(byte: u8) -> DeviceId {
    DeviceId([byte; 16])
}

fn hlc(wall_ms: u64, counter: u32, device_byte: u8) -> Hlc {
    Hlc {
        wall_ms,
        counter,
        device: device(device_byte),
    }
}

fn login_data() -> LoginData {
    LoginData {
        username: "alice@example.org".into(),
        password: "hunter2-login-password".into(),
        uris: vec![
            "https://example.org".into(),
            "https://example.org/sso".into(),
        ],
        totp: Some("otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP".into()),
    }
}

fn passkey_data() -> PasskeyData {
    PasskeyData {
        rp_id: "example.org".into(),
        rp_name: "Example".into(),
        user_handle: vec![1, 2, 3, 250, 251],
        user_name: "alice".into(),
        credential_id: vec![9; 32],
        private_key_pkcs8: vec![0xAB; 138],
        alg: -7,
        sign_count: 42,
    }
}

fn card_data() -> CardData {
    CardData {
        holder: "Alice Martin".into(),
        number: "4111111111111111".into(),
        exp_month: "12".into(),
        exp_year: "2031".into(),
        cvv: "737".into(),
        brand: "visa".into(),
    }
}

fn identity_data() -> IdentityData {
    IdentityData {
        title: "Dr".into(),
        first_name: "Alice".into(),
        last_name: "Martin".into(),
        email: "alice@example.org".into(),
        phone: "+33 1 23 45 67 89".into(),
        address: "1 rue de la Paix, 75002 Paris".into(),
    }
}

fn all_kinds() -> Vec<(&'static str, ItemKind)> {
    vec![
        ("login", ItemKind::Login(login_data())),
        ("passkey", ItemKind::Passkey(passkey_data())),
        ("card", ItemKind::Card(card_data())),
        ("secure_note", ItemKind::SecureNote),
        ("identity", ItemKind::Identity(identity_data())),
        (
            "folder",
            ItemKind::Folder(FolderData {
                parent_id: Some(uuid(7)),
            }),
        ),
    ]
}

fn item_with(id: u128, kind: ItemKind) -> Item {
    Item {
        id: uuid(id),
        kind,
        name: format!("item {id}"),
        folder_id: Some(uuid(99)),
        favorite: true,
        icon: Some(Icon::Builtin("globe".into())),
        notes: "private notes about this item".into(),
        custom_fields: vec![
            CustomField {
                name: "pin".into(),
                value: "1234-custom-value".into(),
                hidden: true,
            },
            CustomField {
                name: "site".into(),
                value: "example".into(),
                hidden: false,
            },
        ],
        password_history: vec![PasswordHistoryEntry {
            password: "old-password-in-history".into(),
            changed_ms: 5,
        }],
        created_ms: 1_000,
        updated_ms: 2_000,
    }
}

fn login_item(id: u128) -> Item {
    item_with(id, ItemKind::Login(login_data()))
}

fn account_key() -> SecretKey32 {
    SecretKey32::random()
}

/// `b"sanctum/v2/item" || id || wall_ms(be) || counter(be) || device`, spelled out here
/// independently of the implementation.
fn blob_aad(id: Uuid, hlc: &Hlc) -> Vec<u8> {
    let mut aad = b"sanctum/v2/item".to_vec();
    aad.extend_from_slice(id.as_bytes());
    aad.extend_from_slice(&hlc.wall_ms.to_be_bytes());
    aad.extend_from_slice(&hlc.counter.to_be_bytes());
    aad.extend_from_slice(&hlc.device.0);
    aad
}

fn key_aad(id: Uuid) -> Vec<u8> {
    let mut aad = b"sanctum/v2/itemkey".to_vec();
    aad.extend_from_slice(id.as_bytes());
    aad
}

/// Builds an envelope by hand, from the documented AAD layout.
fn manual_envelope(
    account_key: &SecretKey32,
    envelope_id: Uuid,
    hlc: Hlc,
    item_key_bytes: &[u8],
    item_json: &[u8],
) -> EncryptedItem {
    // For a wrong-length key the blob key is irrelevant: decryption stops at the unwrap step.
    let blob_key = match <[u8; 32]>::try_from(item_key_bytes) {
        Ok(bytes) => SecretKey32::from_bytes(bytes),
        Err(_) => SecretKey32::from_bytes([0u8; 32]),
    };
    EncryptedItem {
        id: envelope_id,
        hlc,
        prev_hlc: None,
        deleted: false,
        wrapped_item_key: seal(account_key, item_key_bytes, &key_aad(envelope_id)),
        blob: seal(&blob_key, item_json, &blob_aad(envelope_id, &hlc)),
    }
}

// ---------------------------------------------------------------------------
// Hlc
// ---------------------------------------------------------------------------

#[test]
fn hlc_orders_by_wall_then_counter_then_device() {
    assert!(hlc(1, 9, 9) < hlc(2, 0, 0));
    assert!(hlc(2, 0, 9) < hlc(2, 1, 0));
    assert!(hlc(2, 1, 1) < hlc(2, 1, 2));
    assert_eq!(hlc(2, 1, 1), hlc(2, 1, 1));
}

#[test]
fn hlc_bytes_are_big_endian_wall_counter_device() {
    let h = Hlc {
        wall_ms: 0x0102_0304_0506_0708,
        counter: 0x0A0B_0C0D,
        device: DeviceId([0xEE; 16]),
    };
    let mut expected = vec![1, 2, 3, 4, 5, 6, 7, 8, 0x0A, 0x0B, 0x0C, 0x0D];
    expected.extend_from_slice(&[0xEE; 16]);
    assert_eq!(h.to_bytes().to_vec(), expected);
}

// ---------------------------------------------------------------------------
// Round trips
// ---------------------------------------------------------------------------

#[test]
fn roundtrip_each_kind() {
    let key = account_key();
    for (n, (label, kind)) in all_kinds().into_iter().enumerate() {
        let item = item_with(100 + n as u128, kind);
        let h = hlc(10_000 + n as u64, n as u32, 1);
        let prev = Some(hlc(9_000, 0, 2));
        let encrypted = encrypt_item(&key, &item, h, prev).unwrap();

        assert_eq!(encrypted.id, item.id, "{label}");
        assert_eq!(encrypted.hlc, h, "{label}");
        assert_eq!(encrypted.prev_hlc, prev, "{label}");
        assert!(!encrypted.deleted, "{label}");
        assert!(!encrypted.wrapped_item_key.is_empty(), "{label}");
        assert!(!encrypted.blob.is_empty(), "{label}");

        assert_eq!(decrypt_item(&key, &encrypted).unwrap(), item, "{label}");
    }
}

#[test]
fn roundtrip_with_custom_icon_and_minimal_fields() {
    let key = account_key();
    let mut item = item_with(1, ItemKind::Folder(FolderData { parent_id: None }));
    item.icon = Some(Icon::Custom {
        mime: "image/png".into(),
        data: vec![0x89, b'P', b'N', b'G', 0, 255],
    });
    item.folder_id = None;
    item.custom_fields.clear();
    item.password_history.clear();
    item.notes.clear();

    let encrypted = encrypt_item(&key, &item, hlc(1, 0, 1), None).unwrap();
    assert_eq!(encrypted.prev_hlc, None);
    assert_eq!(decrypt_item(&key, &encrypted).unwrap(), item);

    item.icon = None;
    let encrypted = encrypt_item(&key, &item, hlc(2, 0, 1), None).unwrap();
    assert_eq!(decrypt_item(&key, &encrypted).unwrap(), item);
}

#[test]
fn every_encryption_uses_a_fresh_item_key_and_nonce() {
    let key = account_key();
    let item = login_item(1);
    let h = hlc(1, 0, 1);
    let a = encrypt_item(&key, &item, h, None).unwrap();
    let b = encrypt_item(&key, &item, h, None).unwrap();
    assert_ne!(a.wrapped_item_key, b.wrapped_item_key);
    assert_ne!(a.blob, b.blob);
    assert_eq!(decrypt_item(&key, &a).unwrap(), item);
    assert_eq!(decrypt_item(&key, &b).unwrap(), item);
}

#[test]
fn ciphertext_does_not_contain_the_plaintext() {
    let key = account_key();
    let encrypted = encrypt_item(&key, &login_item(1), hlc(1, 0, 1), None).unwrap();
    let haystack = [encrypted.blob.as_slice(), &encrypted.wrapped_item_key].concat();
    for needle in [
        "hunter2-login-password",
        "alice@example.org",
        "private notes",
    ] {
        assert!(!haystack
            .windows(needle.len())
            .any(|w| w == needle.as_bytes()));
    }
}

#[test]
fn wrong_account_key_fails_to_decrypt() {
    let encrypted = encrypt_item(&account_key(), &login_item(1), hlc(1, 0, 1), None).unwrap();
    assert_eq!(
        decrypt_item(&account_key(), &encrypted).unwrap_err(),
        CoreError::Decrypt
    );
}

#[test]
fn envelope_follows_the_documented_aad_layout() {
    let key = account_key();
    let item = login_item(5);
    let h = hlc(77, 3, 4);
    let item_key = [0x42u8; 32];
    let json = serde_json::to_vec(&item).unwrap();
    let envelope = manual_envelope(&key, item.id, h, &item_key, &json);
    assert_eq!(decrypt_item(&key, &envelope).unwrap(), item);
}

// ---------------------------------------------------------------------------
// Binding of the blob and of the key to their context
// ---------------------------------------------------------------------------

#[test]
fn blob_swapped_between_items_fails() {
    let key = account_key();
    let h = hlc(1, 0, 1);
    let a = encrypt_item(&key, &login_item(1), h, None).unwrap();
    let b = encrypt_item(&key, &login_item(2), h, None).unwrap();

    // Only the blob moves: it is bound to the id (and the key is not b's).
    let blob_only = EncryptedItem {
        blob: b.blob.clone(),
        ..a.clone()
    };
    assert_eq!(
        decrypt_item(&key, &blob_only).unwrap_err(),
        CoreError::Decrypt
    );

    // Blob and wrapped key move together, under a's id: the wrapped key is bound to the id.
    let both = EncryptedItem {
        blob: b.blob.clone(),
        wrapped_item_key: b.wrapped_item_key.clone(),
        ..a.clone()
    };
    assert_eq!(decrypt_item(&key, &both).unwrap_err(), CoreError::Decrypt);

    // Only the wrapped key moves.
    let key_only = EncryptedItem {
        wrapped_item_key: b.wrapped_item_key.clone(),
        ..a.clone()
    };
    assert_eq!(
        decrypt_item(&key, &key_only).unwrap_err(),
        CoreError::Decrypt
    );

    // Untouched envelopes still open.
    assert_eq!(decrypt_item(&key, &a).unwrap(), login_item(1));
    assert_eq!(decrypt_item(&key, &b).unwrap(), login_item(2));
}

#[test]
fn blob_replayed_with_new_hlc_fails() {
    let key = account_key();
    let old = encrypt_item(&key, &login_item(1), hlc(1_000, 0, 1), None).unwrap();

    for newer in [hlc(2_000, 0, 1), hlc(1_000, 1, 1), hlc(1_000, 0, 2)] {
        let replayed = EncryptedItem {
            hlc: newer,
            ..old.clone()
        };
        assert_eq!(
            decrypt_item(&key, &replayed).unwrap_err(),
            CoreError::Decrypt,
            "{newer:?}"
        );
    }
    assert!(decrypt_item(&key, &old).is_ok());
}

#[test]
fn tampered_blob_or_key_fails() {
    let key = account_key();
    let good = encrypt_item(&key, &login_item(1), hlc(1, 0, 1), None).unwrap();

    let mut bad_blob = good.clone();
    let last = bad_blob.blob.len() - 1;
    bad_blob.blob[last] ^= 1;
    assert_eq!(
        decrypt_item(&key, &bad_blob).unwrap_err(),
        CoreError::Decrypt
    );

    let mut bad_key = good.clone();
    bad_key.wrapped_item_key[30] ^= 1;
    assert_eq!(
        decrypt_item(&key, &bad_key).unwrap_err(),
        CoreError::Decrypt
    );
}

#[test]
fn envelope_id_must_match_inner_item_id() {
    let key = account_key();
    let item = login_item(1);
    let json = serde_json::to_vec(&item).unwrap();
    // Authentic envelope (correct AAD for id 2) whose JSON says id 1.
    let envelope = manual_envelope(&key, uuid(2), hlc(1, 0, 1), &[7u8; 32], &json);
    assert!(matches!(
        decrypt_item(&key, &envelope),
        Err(CoreError::Malformed(_))
    ));
}

#[test]
fn unwrapped_item_key_must_be_32_bytes() {
    let key = account_key();
    let item = login_item(1);
    let json = serde_json::to_vec(&item).unwrap();
    let envelope = manual_envelope(&key, item.id, hlc(1, 0, 1), &[7u8; 16], &json);
    assert!(matches!(
        decrypt_item(&key, &envelope),
        Err(CoreError::Malformed(_))
    ));
    assert!(matches!(
        rewrap_item_key(&key, &account_key(), &envelope),
        Err(CoreError::Malformed(_))
    ));
}

#[test]
fn authentic_but_non_item_json_is_malformed_without_leaking() {
    let key = account_key();
    let envelope = manual_envelope(
        &key,
        uuid(1),
        hlc(1, 0, 1),
        &[7u8; 32],
        br#"{"id":"not-a-uuid","secret":"leaky-secret-value"}"#,
    );
    let err = decrypt_item(&key, &envelope).unwrap_err();
    assert!(matches!(err, CoreError::Malformed(_)));
    assert!(!err.to_string().contains("leaky-secret-value"));
}

#[test]
fn garbage_blob_and_key_never_panic() {
    let key = account_key();
    for len in [0usize, 1, 41, 42, 43, 100] {
        let e = EncryptedItem {
            id: uuid(1),
            hlc: hlc(1, 0, 1),
            prev_hlc: None,
            deleted: false,
            wrapped_item_key: vec![0x55; len],
            blob: vec![0xAA; len],
        };
        assert!(decrypt_item(&key, &e).is_err());
        assert!(rewrap_item_key(&key, &account_key(), &e).is_err());
    }
}

// ---------------------------------------------------------------------------
// Key rotation
// ---------------------------------------------------------------------------

#[test]
fn rewrap_then_decrypt_with_new_key() {
    let old = account_key();
    let new = account_key();
    let item = login_item(1);
    let original = encrypt_item(&old, &item, hlc(5, 1, 1), Some(hlc(4, 0, 1))).unwrap();

    let rewrapped = rewrap_item_key(&old, &new, &original).unwrap();

    // The blob, the hlc, the lineage and the id are untouched; only the wrapped key changes.
    assert_eq!(rewrapped.blob, original.blob);
    assert_eq!(rewrapped.hlc, original.hlc);
    assert_eq!(rewrapped.prev_hlc, original.prev_hlc);
    assert_eq!(rewrapped.id, original.id);
    assert_eq!(rewrapped.deleted, original.deleted);
    assert_ne!(rewrapped.wrapped_item_key, original.wrapped_item_key);

    assert_eq!(decrypt_item(&new, &rewrapped).unwrap(), item);
    assert_eq!(
        decrypt_item(&old, &rewrapped).unwrap_err(),
        CoreError::Decrypt
    );
    // Rewrapping with the wrong old key fails.
    assert_eq!(
        rewrap_item_key(&new, &account_key(), &original).unwrap_err(),
        CoreError::Decrypt
    );
}

#[test]
fn rewrapping_a_tombstone_leaves_it_unchanged() {
    let t = tombstone(uuid(1), hlc(5, 0, 1), None);
    assert_eq!(
        rewrap_item_key(&account_key(), &account_key(), &t).unwrap(),
        t
    );
}

// ---------------------------------------------------------------------------
// Tombstones
// ---------------------------------------------------------------------------

#[test]
fn tombstone_has_no_content() {
    let h = hlc(8, 2, 3);
    let prev = hlc(7, 0, 3);
    let t = tombstone(uuid(1), h, Some(prev));
    assert_eq!(t.id, uuid(1));
    assert_eq!(t.hlc, h);
    assert_eq!(t.prev_hlc, Some(prev));
    assert!(t.deleted);
    assert!(t.blob.is_empty());
    assert!(t.wrapped_item_key.is_empty());

    assert_eq!(
        decrypt_item(&account_key(), &t).unwrap_err(),
        CoreError::Malformed("tombstone".into())
    );
}

// ---------------------------------------------------------------------------
// Custom icon limit
// ---------------------------------------------------------------------------

#[test]
fn oversized_custom_icon_rejected() {
    let key = account_key();
    assert_eq!(MAX_CUSTOM_ICON_BYTES, 65_536);

    let mut item = login_item(1);
    item.icon = Some(Icon::Custom {
        mime: "image/png".into(),
        data: vec![0; MAX_CUSTOM_ICON_BYTES + 1],
    });
    assert!(matches!(
        encrypt_item(&key, &item, hlc(1, 0, 1), None),
        Err(CoreError::Malformed(_))
    ));

    // Exactly 64 KiB is accepted.
    item.icon = Some(Icon::Custom {
        mime: "image/png".into(),
        data: vec![0; MAX_CUSTOM_ICON_BYTES],
    });
    let encrypted = encrypt_item(&key, &item, hlc(1, 0, 1), None).unwrap();
    assert_eq!(decrypt_item(&key, &encrypted).unwrap(), item);
}

// ---------------------------------------------------------------------------
// Serialized form
// ---------------------------------------------------------------------------

#[test]
fn item_kind_json_tags() {
    for (tag, kind) in all_kinds() {
        let value = serde_json::to_value(&kind).unwrap();
        assert_eq!(value["type"], tag);
        let back: ItemKind = serde_json::from_value(value).unwrap();
        assert_eq!(back, kind);
    }
}

#[test]
fn binary_fields_are_base64url_strings() {
    // Passkey byte fields.
    let value = serde_json::to_value(passkey_data()).unwrap();
    for field in ["user_handle", "credential_id", "private_key_pkcs8"] {
        let text = value[field].as_str().unwrap_or_else(|| panic!("{field}"));
        assert!(
            text.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "{field}: {text}"
        );
    }
    assert_eq!(value["user_handle"], "AQID-vs");

    // Custom icon data.
    let icon = Icon::Custom {
        mime: "image/png".into(),
        data: vec![0xFB, 0xFF, 0xFE],
    };
    let value = serde_json::to_value(&icon).unwrap();
    assert_eq!(value["custom"]["data"], "-__-");
    assert_eq!(serde_json::from_value::<Icon>(value).unwrap(), icon);

    // Encrypted item: blob and wrapped key.
    let key = account_key();
    let encrypted = encrypt_item(&key, &login_item(1), hlc(1, 0, 1), Some(hlc(0, 0, 1))).unwrap();
    let value = serde_json::to_value(&encrypted).unwrap();
    assert!(value["blob"].is_string());
    assert!(value["wrapped_item_key"].is_string());
    assert!(value["hlc"]["device"].is_string());
    let back: EncryptedItem = serde_json::from_value(value).unwrap();
    assert_eq!(back, encrypted);
    assert_eq!(decrypt_item(&key, &back).unwrap(), login_item(1));
}

// ---------------------------------------------------------------------------
// Secret hygiene
// ---------------------------------------------------------------------------

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

#[test]
fn secret_bearing_types_zeroize_on_drop() {
    assert_zeroize_on_drop::<LoginData>();
    assert_zeroize_on_drop::<PasskeyData>();
    assert_zeroize_on_drop::<CardData>();
    assert_zeroize_on_drop::<CustomField>();
    assert_zeroize_on_drop::<PasswordHistoryEntry>();
    assert_zeroize_on_drop::<Item>();
}

#[test]
fn zeroize_wipes_every_secret_field() {
    let mut login = login_data();
    login.zeroize();
    assert!(login.password.is_empty());
    assert!(login.totp.is_none());

    let mut passkey = passkey_data();
    passkey.zeroize();
    assert!(passkey.private_key_pkcs8.is_empty());

    let mut card = card_data();
    card.zeroize();
    assert!(card.number.is_empty());
    assert!(card.cvv.is_empty());

    let mut field = CustomField {
        name: "pin".into(),
        value: "1234".into(),
        hidden: true,
    };
    field.zeroize();
    assert!(field.value.is_empty());

    let mut entry = PasswordHistoryEntry {
        password: "old".into(),
        changed_ms: 1,
    };
    entry.zeroize();
    assert!(entry.password.is_empty());

    let mut item = login_item(1);
    item.zeroize();
    assert!(item.notes.is_empty());
}

#[test]
fn debug_output_redacts_secrets() {
    let secrets = [
        "hunter2-login-password",
        "JBSWY3DPEHPK3PXP",
        "4111111111111111",
        "737",
        "1234-custom-value",
        "old-password-in-history",
        "private notes about this item",
    ];
    let mut dumps = Vec::new();
    for (_, kind) in all_kinds() {
        let item = item_with(1, kind);
        dumps.push(format!("{item:?}"));
        dumps.push(format!("{item:#?}"));
        dumps.push(format!("{:?}", item.kind));
    }
    let passkey = format!("{:?}", passkey_data());
    assert!(!passkey.contains("171"), "pkcs8 bytes leaked: {passkey}");
    assert!(passkey.contains("***"));
    dumps.push(passkey);

    for dump in &dumps {
        for secret in secrets {
            assert!(!dump.contains(secret), "{secret} leaked in {dump}");
        }
    }

    // Non-secret fields stay visible, secret ones are replaced.
    let login = format!("{:?}", login_data());
    assert!(login.contains("alice@example.org"));
    assert!(login.contains("***"));
    let card = format!("{:?}", card_data());
    assert!(card.contains("Alice Martin"));
    assert!(card.contains("***"));
}

// ---------------------------------------------------------------------------
// Performance
// ---------------------------------------------------------------------------

#[test]
#[ignore = "timing test: run with `cargo test --release -p sanctum-core --test vault -- --ignored`"]
fn decrypt_5000_items_fast() {
    let key = account_key();
    let encrypted: Vec<EncryptedItem> = (0..5_000u128)
        .map(|i| encrypt_item(&key, &login_item(i + 1), hlc(1_000 + i as u64, 0, 1), None).unwrap())
        .collect();

    let start = Instant::now();
    let mut decrypted = 0usize;
    for e in &encrypted {
        let item = decrypt_item(&key, e).unwrap();
        assert_eq!(item.id, e.id);
        decrypted += 1;
    }
    let elapsed = start.elapsed();

    assert_eq!(decrypted, 5_000);
    println!("decrypted 5000 login items in {elapsed:?}");
    assert!(
        elapsed.as_secs_f64() < 2.0,
        "decrypting 5000 items took {elapsed:?}"
    );
}
