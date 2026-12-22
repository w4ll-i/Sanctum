use std::time::Instant;

use sanctum_core::aead::{open, seal};
use sanctum_core::identity::DeviceId;
use sanctum_core::kdf::hkdf32;
use sanctum_core::sync::hlc::Hlc;
use sanctum_core::sync::merge::HISTORY_CAP;
use sanctum_core::vault::{
    decrypt_item, encrypt_item, reencrypt_item, tombstone, verify_item, CardData, CustomField,
    EncryptedItem, Icon, IdentityData, Item, ItemKind, LoginData, PasskeyData,
    PasswordHistoryEntry, MAX_CUSTOM_ICON_BYTES, MAX_ITEM_BLOB_BYTES, MAX_ITEM_PLAINTEXT_BYTES,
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
        title: "Docteure".into(),
        first_name: "Aurelie".into(),
        last_name: "Delacroix".into(),
        email: "aurelie.delacroix@home.example".into(),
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
        ("folder", ItemKind::Folder),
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

fn hlc_bytes(hlc: &Hlc) -> Vec<u8> {
    let mut bytes = hlc.wall_ms.to_be_bytes().to_vec();
    bytes.extend_from_slice(&hlc.counter.to_be_bytes());
    bytes.extend_from_slice(&hlc.device.0);
    bytes
}

/// `b"sanctum/v2/item" || id || hlc || prev_marker || merged_list || deleted_byte`, spelled out
/// here independently of the implementation. `prev_marker` is `0x00` without a previous hlc, else
/// `0x01 || prev_hlc`; `merged_list` is one count byte and the merged hlcs; `deleted_byte` is
/// `0x00` for a live item and `0x01` for a tombstone.
fn blob_aad(id: Uuid, hlc: &Hlc, prev_hlc: Option<&Hlc>, merged: &[Hlc], deleted: bool) -> Vec<u8> {
    let mut aad = b"sanctum/v2/item".to_vec();
    aad.extend_from_slice(id.as_bytes());
    aad.extend_from_slice(&hlc_bytes(hlc));
    match prev_hlc {
        None => aad.push(0x00),
        Some(prev) => {
            aad.push(0x01);
            aad.extend_from_slice(&hlc_bytes(prev));
        }
    }
    aad.push(merged.len().try_into().unwrap());
    for entry in merged {
        aad.extend_from_slice(&hlc_bytes(entry));
    }
    aad.push(u8::from(deleted));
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
    prev_hlc: Option<Hlc>,
    merged: &[Hlc],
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
        prev_hlc,
        merged: merged.to_vec(),
        deleted: false,
        wrapped_item_key: seal(account_key, item_key_bytes, &key_aad(envelope_id)),
        blob: seal(
            &blob_key,
            item_json,
            &blob_aad(envelope_id, &hlc, prev_hlc.as_ref(), merged, false),
        ),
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
        let encrypted = encrypt_item(&key, &item, h, prev, &[]).unwrap();

        assert_eq!(encrypted.id, item.id, "{label}");
        assert_eq!(encrypted.hlc, h, "{label}");
        assert_eq!(encrypted.prev_hlc, prev, "{label}");
        assert!(!encrypted.deleted, "{label}");
        assert!(!encrypted.wrapped_item_key.is_empty(), "{label}");
        assert!(!encrypted.blob.is_empty(), "{label}");

        assert_eq!(decrypt_item(&key, &encrypted).unwrap(), item, "{label}");
    }
}

/// A note whose JSON is `size` bytes long.
fn note_of(size: usize) -> Item {
    let mut item = item_with(1, ItemKind::SecureNote);
    item.notes.clear();
    let rest = serde_json::to_vec(&item).unwrap().len();
    item.notes = "x".repeat(size - rest);
    assert_eq!(serde_json::to_vec(&item).unwrap().len(), size);
    item
}

#[test]
fn the_largest_item_is_16_mib_of_json() {
    assert_eq!(MAX_ITEM_PLAINTEXT_BYTES, 16 * 1024 * 1024);
    let (key, new_key) = (account_key(), SecretKey32::random());
    let largest = note_of(MAX_ITEM_PLAINTEXT_BYTES);
    let encrypted = encrypt_item(&key, &largest, hlc(1, 0, 1), None, &[]).unwrap();
    assert_eq!(encrypted.blob.len(), MAX_ITEM_BLOB_BYTES);
    verify_item(&key, &encrypted).unwrap();
    assert!(decrypt_item(&key, &encrypted).unwrap() == largest);
    // What can be saved can also be rotated.
    reencrypt_item(&key, &new_key, &encrypted, hlc(2, 0, 1)).unwrap();

    let too_large = note_of(MAX_ITEM_PLAINTEXT_BYTES + 1);
    assert!(matches!(
        encrypt_item(&key, &too_large, hlc(1, 0, 1), None, &[]),
        Err(CoreError::Malformed(_))
    ));
    // The size is that of the JSON, not of the text: a quote takes two bytes there.
    let mut escaped = note_of(1_000);
    escaped.notes = "\"".repeat(MAX_ITEM_PLAINTEXT_BYTES / 2);
    assert!(matches!(
        encrypt_item(&key, &escaped, hlc(1, 0, 1), None, &[]),
        Err(CoreError::Malformed(_))
    ));
}

#[test]
fn a_blob_over_the_limit_is_refused_before_it_is_opened() {
    let key = account_key();
    let live = encrypt_item(&key, &login_item(1), hlc(1, 0, 1), None, &[]).unwrap();
    let dead = tombstone(&key, uuid(1), hlc(1, 0, 1), None, &[]).unwrap();
    for record in [live, dead] {
        // At the limit it is opened, and found not to be authentic.
        let mut e = record.clone();
        e.blob.resize(MAX_ITEM_BLOB_BYTES, 0);
        assert_eq!(verify_item(&key, &e), Err(CoreError::Decrypt));
        assert_eq!(decrypt_item(&key, &e).unwrap_err(), CoreError::Decrypt);
        e.blob.push(0);
        assert!(matches!(
            verify_item(&key, &e),
            Err(CoreError::Malformed(_))
        ));
        assert!(matches!(
            decrypt_item(&key, &e),
            Err(CoreError::Malformed(_))
        ));
    }
}

#[test]
fn a_folder_has_one_parent_link() {
    // `folder_id`, as for every item: a second link could say something else.
    let mut folder = item_with(1, ItemKind::Folder);
    folder.folder_id = Some(uuid(7));
    let json = serde_json::to_value(&folder).unwrap();
    assert_eq!(json["kind"], serde_json::json!({"type": "folder"}));
    assert_eq!(json["folder_id"], serde_json::json!(uuid(7)));

    for parent in [serde_json::Value::Null, serde_json::json!(uuid(7))] {
        let mut old = json.clone();
        old["kind"]["parent_id"] = parent;
        assert!(serde_json::from_value::<Item>(old).is_err());
    }
}

#[test]
fn roundtrip_with_custom_icon_and_minimal_fields() {
    let key = account_key();
    let mut item = item_with(1, ItemKind::Folder);
    item.icon = Some(Icon::Custom {
        mime: "image/png".into(),
        data: vec![0x89, b'P', b'N', b'G', 0, 255],
    });
    item.folder_id = None;
    item.custom_fields.clear();
    item.password_history.clear();
    item.notes.clear();

    let encrypted = encrypt_item(&key, &item, hlc(1, 0, 1), None, &[]).unwrap();
    assert_eq!(encrypted.prev_hlc, None);
    assert_eq!(decrypt_item(&key, &encrypted).unwrap(), item);

    item.icon = None;
    let encrypted = encrypt_item(&key, &item, hlc(2, 0, 1), None, &[]).unwrap();
    assert_eq!(decrypt_item(&key, &encrypted).unwrap(), item);
}

#[test]
fn every_encryption_uses_a_fresh_item_key_and_nonce() {
    let key = account_key();
    let item = login_item(1);
    let h = hlc(1, 0, 1);
    let a = encrypt_item(&key, &item, h, None, &[]).unwrap();
    let b = encrypt_item(&key, &item, h, None, &[]).unwrap();
    assert_ne!(a.wrapped_item_key, b.wrapped_item_key);
    assert_ne!(a.blob, b.blob);
    assert_eq!(decrypt_item(&key, &a).unwrap(), item);
    assert_eq!(decrypt_item(&key, &b).unwrap(), item);
}

#[test]
fn ciphertext_does_not_contain_the_plaintext() {
    let key = account_key();
    let encrypted = encrypt_item(&key, &login_item(1), hlc(1, 0, 1), None, &[]).unwrap();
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
    let encrypted = encrypt_item(&account_key(), &login_item(1), hlc(1, 0, 1), None, &[]).unwrap();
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
    for (prev, merged) in documented_lineages() {
        let envelope = manual_envelope(&key, item.id, h, prev, &merged, &item_key, &json);
        assert_eq!(decrypt_item(&key, &envelope).unwrap(), item);
        verify_item(&key, &envelope).unwrap();

        // The documented sizes, and what the library writes opens with the same AAD.
        let aad = blob_aad(item.id, &h, prev.as_ref(), &merged, false);
        let base = if prev.is_some() { 90 } else { 62 };
        assert_eq!(aad.len(), base + 28 * merged.len());
        let built = encrypt_item(&key, &item, h, prev, &merged).unwrap();
        assert_eq!(built.merged, merged);
        let item_key = open(&key, &built.wrapped_item_key, &key_aad(item.id)).unwrap();
        let item_key = SecretKey32::from_bytes(item_key.as_slice().try_into().unwrap());
        assert_eq!(open(&item_key, &built.blob, &aad).unwrap().as_slice(), json);
    }
}

/// With and without a previous version, with 0, 1, 2 and `HISTORY_CAP` merged ones.
fn documented_lineages() -> Vec<(Option<Hlc>, Vec<Hlc>)> {
    let full: Vec<Hlc> = (1..=HISTORY_CAP as u64).map(|n| hlc(n, 0, 1)).collect();
    [None, Some(hlc(70, 9, 5))]
        .into_iter()
        .flat_map(|prev| [0, 1, 2, HISTORY_CAP].map(|n| (prev, full[..n].to_vec())))
        .collect()
}

#[test]
fn tombstone_follows_the_documented_layout() {
    let key = account_key();
    let id = uuid(5);
    let h = hlc(77, 3, 4);
    for (prev, merged) in documented_lineages() {
        // Sealed by hand: empty plaintext under HKDF(account_key, "sanctum/v2/tombstone"), with the
        // blob AAD whose last byte is 0x01.
        let tombstone_key = hkdf32(key.expose(), b"sanctum/v2/tombstone");
        let aad = blob_aad(id, &h, prev.as_ref(), &merged, true);
        let by_hand = EncryptedItem {
            id,
            hlc: h,
            prev_hlc: prev,
            merged: merged.clone(),
            deleted: true,
            wrapped_item_key: Vec::new(),
            blob: seal(&tombstone_key, b"", &aad),
        };
        verify_item(&key, &by_hand).unwrap();

        // And what the library produces opens with the same key and AAD.
        let built = tombstone(&key, id, h, prev, &merged).unwrap();
        assert_eq!(built.merged, merged);
        assert!(open(&tombstone_key, &built.blob, &aad).unwrap().is_empty());
    }
}

// ---------------------------------------------------------------------------
// Binding of the blob and of the key to their context
// ---------------------------------------------------------------------------

#[test]
fn blob_swapped_between_items_fails() {
    let key = account_key();
    let h = hlc(1, 0, 1);
    let a = encrypt_item(&key, &login_item(1), h, None, &[]).unwrap();
    let b = encrypt_item(&key, &login_item(2), h, None, &[]).unwrap();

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
    let old = encrypt_item(&key, &login_item(1), hlc(1_000, 0, 1), None, &[]).unwrap();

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
    let good = encrypt_item(&key, &login_item(1), hlc(1, 0, 1), None, &[]).unwrap();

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
    let envelope = manual_envelope(&key, uuid(2), hlc(1, 0, 1), None, &[], &[7u8; 32], &json);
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
    let envelope = manual_envelope(&key, item.id, hlc(1, 0, 1), None, &[], &[7u8; 16], &json);
    assert!(matches!(
        decrypt_item(&key, &envelope),
        Err(CoreError::Malformed(_))
    ));
    assert!(matches!(
        reencrypt_item(&key, &account_key(), &envelope, hlc(2, 0, 1)),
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
        None,
        &[],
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
            merged: Vec::new(),
            deleted: false,
            wrapped_item_key: vec![0x55; len],
            blob: vec![0xAA; len],
        };
        assert!(decrypt_item(&key, &e).is_err());
        assert!(verify_item(&key, &e).is_err());
        assert!(reencrypt_item(&key, &account_key(), &e, hlc(2, 0, 1)).is_err());

        let t = EncryptedItem { deleted: true, ..e };
        assert!(decrypt_item(&key, &t).is_err());
        assert!(verify_item(&key, &t).is_err());
        assert!(reencrypt_item(&key, &account_key(), &t, hlc(2, 0, 1)).is_err());
    }
}

// ---------------------------------------------------------------------------
// Key rotation
// ---------------------------------------------------------------------------

#[test]
fn reencrypt_then_decrypt_with_new_key() {
    let old = account_key();
    let new = account_key();
    let item = login_item(1);
    let resolved = [hlc(3, 0, 1)];
    let original = encrypt_item(&old, &item, hlc(5, 1, 1), Some(hlc(4, 0, 1)), &resolved).unwrap();
    let new_hlc = hlc(9, 0, 2);

    let rotated = reencrypt_item(&old, &new, &original, new_hlc).unwrap();

    // A new version of the same item: new timestamp, following the one it replaces.
    assert_eq!(rotated.id, original.id);
    assert_eq!(rotated.hlc, new_hlc);
    assert_eq!(rotated.prev_hlc, Some(original.hlc));
    assert!(rotated.merged.is_empty(), "a rotation resolves nothing");
    assert!(!rotated.deleted);
    // A fresh item key and a fresh blob: nothing of the old envelope is carried over.
    assert_ne!(rotated.wrapped_item_key, original.wrapped_item_key);
    assert_ne!(rotated.blob, original.blob);

    assert_eq!(decrypt_item(&new, &rotated).unwrap(), item);
    verify_item(&new, &rotated).unwrap();
    assert_eq!(
        decrypt_item(&old, &rotated).unwrap_err(),
        CoreError::Decrypt
    );
    // Re-encrypting with the wrong old key fails.
    assert_eq!(
        reencrypt_item(&new, &account_key(), &original, new_hlc).unwrap_err(),
        CoreError::Decrypt
    );
}

#[test]
fn reencrypt_must_produce_a_newer_version() {
    let old = account_key();
    let new = account_key();
    let at = hlc(5, 1, 1);
    let live = encrypt_item(&old, &login_item(1), at, None, &[]).unwrap();
    let dead = tombstone(&old, uuid(2), at, None, &[]).unwrap();

    // Same timestamp or older: it would be a twin of the version it replaces, or lose to it.
    for not_newer in [at, hlc(5, 0, 1), hlc(4, 9, 9), hlc(0, 0, 0)] {
        for e in [&live, &dead] {
            assert!(matches!(
                reencrypt_item(&old, &new, e, not_newer),
                Err(CoreError::Malformed(_))
            ));
        }
    }
    // The smallest steps up are fine.
    assert!(reencrypt_item(&old, &new, &live, hlc(5, 1, 2)).is_ok());
    assert!(reencrypt_item(&old, &new, &dead, hlc(5, 2, 1)).is_ok());
}

#[test]
fn tombstone_verifies_after_reencrypt() {
    let old = account_key();
    let new = account_key();
    let prev = hlc(4, 0, 1);
    let t = tombstone(&old, uuid(1), hlc(5, 0, 1), Some(prev), &[]).unwrap();
    verify_item(&old, &t).unwrap();
    let new_hlc = hlc(9, 0, 1);

    let rotated = reencrypt_item(&old, &new, &t, new_hlc).unwrap();

    // A new tombstone, sealed under the new account key, following the old one.
    assert_eq!(rotated.id, t.id);
    assert_eq!(rotated.hlc, new_hlc);
    assert_eq!(rotated.prev_hlc, Some(t.hlc));
    assert!(rotated.merged.is_empty());
    assert!(rotated.deleted);
    assert!(rotated.wrapped_item_key.is_empty());
    verify_item(&new, &rotated).unwrap();
    assert_eq!(verify_item(&old, &rotated), Err(CoreError::Decrypt));
}

#[test]
fn reencrypt_rejects_live_item_with_garbage_blob() {
    let old = account_key();
    let new = account_key();
    let new_hlc = hlc(9, 0, 1);
    let good = encrypt_item(&old, &login_item(1), hlc(5, 0, 1), Some(hlc(4, 0, 1)), &[]).unwrap();

    // Authentic wrapped key, but the blob is junk, altered, replayed or moved.
    let mut flipped = good.clone();
    let last = flipped.blob.len() - 1;
    flipped.blob[last] ^= 1;
    let other = encrypt_item(&old, &login_item(2), hlc(5, 0, 1), None, &[]).unwrap();
    for bad in [
        // Well-formed header (version 2, XChaCha20-Poly1305), random-looking rest.
        EncryptedItem {
            blob: [vec![0x02, 0x01], vec![0xAA; 80]].concat(),
            ..good.clone()
        },
        flipped,
        EncryptedItem {
            hlc: hlc(6, 0, 1),
            ..good.clone()
        },
        EncryptedItem {
            prev_hlc: None,
            ..good.clone()
        },
        EncryptedItem {
            blob: other.blob.clone(),
            ..good.clone()
        },
    ] {
        assert_eq!(
            reencrypt_item(&old, &new, &bad, new_hlc).unwrap_err(),
            CoreError::Decrypt
        );
    }
    // Structurally broken blobs are Malformed.
    for blob in [Vec::new(), vec![0u8; 10], vec![0xAA; 100]] {
        let bad = EncryptedItem {
            blob,
            ..good.clone()
        };
        assert!(matches!(
            reencrypt_item(&old, &new, &bad, new_hlc),
            Err(CoreError::Malformed(_))
        ));
    }
    assert!(reencrypt_item(&old, &new, &good, new_hlc).is_ok());
}

#[test]
fn reencrypting_a_forged_tombstone_fails() {
    let forged = tombstone(&account_key(), uuid(1), hlc(5, 0, 1), None, &[]).unwrap();
    assert_eq!(
        reencrypt_item(&account_key(), &account_key(), &forged, hlc(9, 0, 1)).unwrap_err(),
        CoreError::Decrypt
    );
}

// ---------------------------------------------------------------------------
// Tombstones
// ---------------------------------------------------------------------------

#[test]
fn tombstone_has_no_content() {
    let key = account_key();
    let h = hlc(8, 2, 3);
    let prev = hlc(7, 0, 3);
    let t = tombstone(&key, uuid(1), h, Some(prev), &[]).unwrap();
    assert_eq!(t.id, uuid(1));
    assert_eq!(t.hlc, h);
    assert_eq!(t.prev_hlc, Some(prev));
    assert!(t.deleted);
    assert!(t.wrapped_item_key.is_empty());
    // The blob seals an empty plaintext: header (2) + nonce (24) + tag (16), nothing else.
    assert_eq!(t.blob.len(), 42);

    assert_eq!(
        decrypt_item(&key, &t).unwrap_err(),
        CoreError::Malformed("tombstone".into())
    );
}

// ---------------------------------------------------------------------------
// Authenticity of tombstones, prev_hlc and the deleted flag
// ---------------------------------------------------------------------------

#[test]
fn verify_item_accepts_valid_live_and_tombstone() {
    let key = account_key();
    let live = encrypt_item(&key, &login_item(1), hlc(5, 0, 1), Some(hlc(4, 0, 2)), &[]).unwrap();
    let first = encrypt_item(&key, &login_item(2), hlc(5, 0, 1), None, &[]).unwrap();
    let dead = tombstone(&key, uuid(3), hlc(6, 0, 1), Some(hlc(5, 0, 1)), &[]).unwrap();
    let dead_first = tombstone(&key, uuid(4), hlc(6, 0, 1), None, &[]).unwrap();
    for e in [&live, &first, &dead, &dead_first] {
        verify_item(&key, e).unwrap();
    }
    // A wrong key is rejected for both.
    assert_eq!(verify_item(&account_key(), &live), Err(CoreError::Decrypt));
    assert_eq!(verify_item(&account_key(), &dead), Err(CoreError::Decrypt));
}

#[test]
fn forged_tombstone_without_key_fails_verify() {
    let key = account_key();
    // A server (or anyone without the account key) fabricates a deletion of a real item.
    let forged = tombstone(&account_key(), uuid(1), hlc(99, 0, 1), None, &[]).unwrap();
    assert_eq!(verify_item(&key, &forged), Err(CoreError::Decrypt));

    // Hand-made forgery: right shape and right AAD, but a key it made up.
    let guessed_key = SecretKey32::from_bytes([0u8; 32]);
    let by_hand = EncryptedItem {
        id: uuid(1),
        hlc: hlc(99, 0, 1),
        prev_hlc: None,
        merged: Vec::new(),
        deleted: true,
        wrapped_item_key: Vec::new(),
        blob: seal(
            &guessed_key,
            b"",
            &blob_aad(uuid(1), &hlc(99, 0, 1), None, &[], true),
        ),
    };
    assert_eq!(verify_item(&key, &by_hand), Err(CoreError::Decrypt));

    // Empty or junk blobs are no better.
    for blob in [Vec::new(), vec![0u8; 42], vec![0xFF; 100]] {
        let junk = EncryptedItem {
            blob,
            ..by_hand.clone()
        };
        assert!(verify_item(&key, &junk).is_err());
    }
}

#[test]
fn genuine_tombstone_cannot_be_moved_or_replayed() {
    let key = account_key();
    let t = tombstone(&key, uuid(1), hlc(5, 0, 1), Some(hlc(4, 0, 1)), &[]).unwrap();

    // Onto another item id.
    let other_id = EncryptedItem {
        id: uuid(2),
        ..t.clone()
    };
    assert_eq!(verify_item(&key, &other_id), Err(CoreError::Decrypt));

    // Under another timestamp, or another previous timestamp (or none).
    for changed in [
        EncryptedItem {
            hlc: hlc(6, 0, 1),
            ..t.clone()
        },
        EncryptedItem {
            prev_hlc: Some(hlc(3, 0, 1)),
            ..t.clone()
        },
        EncryptedItem {
            prev_hlc: None,
            ..t.clone()
        },
    ] {
        assert_eq!(verify_item(&key, &changed), Err(CoreError::Decrypt));
    }

    // A tombstone must not carry a key.
    let with_key = EncryptedItem {
        wrapped_item_key: vec![1, 2, 3],
        ..t.clone()
    };
    assert!(matches!(
        verify_item(&key, &with_key),
        Err(CoreError::Malformed(_))
    ));

    verify_item(&key, &t).unwrap();
}

#[test]
fn tampered_prev_hlc_fails_decrypt() {
    let key = account_key();
    let prev = hlc(4, 0, 1);
    let good = encrypt_item(&key, &login_item(1), hlc(5, 0, 1), Some(prev), &[]).unwrap();
    assert!(decrypt_item(&key, &good).is_ok());

    // Rewritten, erased, or invented previous timestamp.
    for tampered in [
        Some(hlc(3, 0, 1)),
        Some(hlc(4, 1, 1)),
        Some(hlc(4, 0, 2)),
        None,
    ] {
        let e = EncryptedItem {
            prev_hlc: tampered,
            ..good.clone()
        };
        assert_eq!(decrypt_item(&key, &e).unwrap_err(), CoreError::Decrypt);
        assert_eq!(verify_item(&key, &e), Err(CoreError::Decrypt));
    }

    let first = encrypt_item(&key, &login_item(1), hlc(5, 0, 1), None, &[]).unwrap();
    let invented = EncryptedItem {
        prev_hlc: Some(prev),
        ..first
    };
    assert_eq!(
        decrypt_item(&key, &invented).unwrap_err(),
        CoreError::Decrypt
    );
}

#[test]
fn tampered_merged_fails_decrypt() {
    let key = account_key();
    let (a, b) = (hlc(2, 0, 1), hlc(3, 0, 1));
    let (h, prev) = (hlc(5, 0, 1), Some(hlc(4, 0, 1)));
    let item = login_item(1);
    let listing = |merged: &[Hlc]| {
        [
            encrypt_item(&key, &item, h, prev, merged).unwrap(),
            tombstone(&key, uuid(1), h, prev, merged).unwrap(),
        ]
    };

    // Erased, shortened, extended, replaced or invented: valid lists, but not the sealed one.
    for (sealed, tampered) in [
        (vec![a, b], vec![]),
        (vec![a, b], vec![a]),
        (vec![a, b], vec![b]),
        (vec![a], vec![a, b]),
        (vec![a], vec![b]),
        (vec![], vec![a]),
    ] {
        for good in listing(&sealed) {
            verify_item(&key, &good).unwrap();
            let e = EncryptedItem {
                merged: tampered.clone(),
                ..good
            };
            assert_eq!(verify_item(&key, &e), Err(CoreError::Decrypt));
            assert_eq!(decrypt_item(&key, &e).unwrap_err(), CoreError::Decrypt);
        }
    }

    // `prev_hlc` cannot be passed off as a merged entry, nor the other way round.
    for good in listing(&[]) {
        let moved = EncryptedItem {
            prev_hlc: None,
            merged: vec![prev.unwrap()],
            ..good
        };
        assert_eq!(verify_item(&key, &moved), Err(CoreError::Decrypt));
    }
}

#[test]
fn an_invalid_merged_list_is_malformed() {
    let key = account_key();
    let item = login_item(1);
    let (h, prev) = (hlc(100, 0, 1), hlc(50, 0, 1));
    let json = serde_json::to_vec(&item).unwrap();
    let too_many: Vec<Hlc> = (1..=HISTORY_CAP as u64 + 1).map(|n| hlc(n, 0, 1)).collect();
    let far_too_many: Vec<Hlc> = (0..256).map(|n| hlc(1, n, 1)).collect();

    for (why, merged) in [
        ("unsorted", vec![hlc(3, 0, 1), hlc(2, 0, 1)]),
        ("duplicate", vec![hlc(2, 0, 1), hlc(2, 0, 1)]),
        ("one too many", too_many),
        ("a count that wraps to 0 in a byte", far_too_many),
        ("the version itself", vec![h]),
        ("a newer version", vec![hlc(2, 0, 1), hlc(100, 0, 2)]),
        ("the previous version", vec![hlc(2, 0, 1), prev]),
    ] {
        let malformed = |result: Result<(), CoreError>| {
            assert!(
                matches!(result, Err(CoreError::Malformed(_))),
                "{why}: {result:?}"
            );
        };
        malformed(encrypt_item(&key, &item, h, Some(prev), &merged).map(drop));
        malformed(tombstone(&key, item.id, h, Some(prev), &merged).map(drop));

        // Refused when reading as well, even from a holder of the key who sealed exactly that.
        // (The hand-written AAD has no count above 255: the list is refused before it matters.)
        let sealed_as = &merged[..merged.len().min(255)];
        let mut live = manual_envelope(&key, item.id, h, Some(prev), sealed_as, &[7; 32], &json);
        live.merged = merged.clone();
        let dead = EncryptedItem {
            deleted: true,
            wrapped_item_key: Vec::new(),
            blob: seal(
                &hkdf32(key.expose(), b"sanctum/v2/tombstone"),
                b"",
                &blob_aad(item.id, &h, Some(&prev), sealed_as, true),
            ),
            ..live.clone()
        };
        for e in [live, dead] {
            malformed(verify_item(&key, &e));
            malformed(decrypt_item(&key, &e).map(drop));
            malformed(reencrypt_item(&key, &key, &e, hlc(200, 0, 1)).map(drop));
        }
    }

    // Right at the limits: a full list, whose newest entry is just older than the version.
    let mut full: Vec<Hlc> = (1..HISTORY_CAP as u64).map(|n| hlc(n, 0, 1)).collect();
    full.push(hlc(100, 0, 0));
    let e = encrypt_item(&key, &item, h, Some(prev), &full).unwrap();
    assert_eq!(decrypt_item(&key, &e).unwrap(), item);
}

#[test]
fn a_version_must_be_newer_than_the_one_it_follows() {
    let key = account_key();
    let item = login_item(1);
    let json = serde_json::to_vec(&item).unwrap();
    let h = hlc(5, 1, 2);
    let malformed = |result: Result<(), CoreError>, prev: Hlc| {
        assert!(
            matches!(result, Err(CoreError::Malformed(_))),
            "{prev:?}: {result:?}"
        );
    };

    // The version itself, then newer by device, counter and wall time.
    for prev in [h, hlc(5, 1, 3), hlc(5, 2, 0), hlc(6, 0, 0)] {
        malformed(
            encrypt_item(&key, &item, h, Some(prev), &[]).map(drop),
            prev,
        );
        malformed(tombstone(&key, item.id, h, Some(prev), &[]).map(drop), prev);

        // Refused when reading as well, from a holder of the key who sealed exactly that.
        let live = manual_envelope(&key, item.id, h, Some(prev), &[], &[7; 32], &json);
        let dead = EncryptedItem {
            deleted: true,
            wrapped_item_key: Vec::new(),
            blob: seal(
                &hkdf32(key.expose(), b"sanctum/v2/tombstone"),
                b"",
                &blob_aad(item.id, &h, Some(&prev), &[], true),
            ),
            ..live.clone()
        };
        for e in [live, dead] {
            malformed(verify_item(&key, &e), prev);
            malformed(decrypt_item(&key, &e).map(drop), prev);
            malformed(reencrypt_item(&key, &key, &e, hlc(9, 0, 1)).map(drop), prev);

            // Authentication comes first: without the key, it is just a forgery.
            let other = account_key();
            assert_eq!(verify_item(&other, &e), Err(CoreError::Decrypt));
            assert_eq!(decrypt_item(&other, &e).unwrap_err(), CoreError::Decrypt);
        }
        for good in [
            encrypt_item(&key, &item, h, Some(hlc(4, 0, 1)), &[]).unwrap(),
            tombstone(&key, item.id, h, Some(hlc(4, 0, 1)), &[]).unwrap(),
        ] {
            let rewritten = EncryptedItem {
                prev_hlc: Some(prev),
                ..good
            };
            assert_eq!(verify_item(&key, &rewritten), Err(CoreError::Decrypt));
        }
    }

    // Just older is enough.
    for prev in [hlc(5, 1, 1), hlc(5, 0, 9), hlc(4, 9, 9)] {
        let live = encrypt_item(&key, &item, h, Some(prev), &[]).unwrap();
        let dead = tombstone(&key, item.id, h, Some(prev), &[]).unwrap();
        verify_item(&key, &live).unwrap();
        verify_item(&key, &dead).unwrap();
    }
}

#[test]
fn merged_is_always_written_and_required_in_json() {
    let key = account_key();
    let merged = [hlc(2, 0, 1), hlc(3, 0, 1)];
    for list in [&merged[..0], &merged[..]] {
        let e = encrypt_item(&key, &login_item(1), hlc(5, 0, 1), None, list).unwrap();
        let mut value = serde_json::to_value(&e).unwrap();
        assert_eq!(value["merged"], serde_json::to_value(list).unwrap());
        assert!(serde_json::from_value::<EncryptedItem>(value.clone()).unwrap() == e);

        value["merged"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<EncryptedItem>(value.clone()).is_err());
        value.as_object_mut().unwrap().remove("merged");
        assert!(serde_json::from_value::<EncryptedItem>(value).is_err());
    }
}

#[test]
fn flipped_deleted_flag_fails() {
    let key = account_key();

    // A live item declared deleted: a forged deletion, refused as such (not as a "tombstone"),
    // whether the server keeps or blanks the wrapped key.
    let live = encrypt_item(&key, &login_item(1), hlc(5, 0, 1), None, &[]).unwrap();
    let as_deleted = EncryptedItem {
        deleted: true,
        ..live.clone()
    };
    assert_eq!(
        decrypt_item(&key, &as_deleted).unwrap_err(),
        CoreError::Decrypt
    );
    assert_eq!(verify_item(&key, &as_deleted), Err(CoreError::Decrypt));
    let blanked = EncryptedItem {
        deleted: true,
        wrapped_item_key: Vec::new(),
        ..live.clone()
    };
    assert_eq!(
        decrypt_item(&key, &blanked).unwrap_err(),
        CoreError::Decrypt
    );
    assert_eq!(verify_item(&key, &blanked), Err(CoreError::Decrypt));

    // A tombstone declared live: refused. Without a key it is structurally not a live item.
    let t = tombstone(&key, uuid(1), hlc(6, 0, 1), Some(hlc(5, 0, 1)), &[]).unwrap();
    let as_live = EncryptedItem {
        deleted: false,
        ..t.clone()
    };
    assert!(matches!(
        decrypt_item(&key, &as_live),
        Err(CoreError::Malformed(_))
    ));
    assert!(matches!(
        verify_item(&key, &as_live),
        Err(CoreError::Malformed(_))
    ));
    // Dressed with the wrapped key of an earlier live version of the same item, it fails
    // authentication.
    let resurrected = EncryptedItem {
        deleted: false,
        wrapped_item_key: live.wrapped_item_key.clone(),
        ..t
    };
    assert_eq!(
        decrypt_item(&key, &resurrected).unwrap_err(),
        CoreError::Decrypt
    );
    assert_eq!(verify_item(&key, &resurrected), Err(CoreError::Decrypt));
}

#[test]
fn genuine_tombstone_decrypt_is_malformed_tombstone() {
    let key = account_key();
    let t = tombstone(&key, uuid(1), hlc(6, 0, 1), None, &[]).unwrap();
    assert_eq!(
        decrypt_item(&key, &t).unwrap_err(),
        CoreError::Malformed("tombstone".into())
    );
    // The tombstone is authenticated first: under another account key it is a Decrypt failure,
    // so a forged deletion is never mistaken for a real one.
    assert_eq!(
        decrypt_item(&account_key(), &t).unwrap_err(),
        CoreError::Decrypt
    );
    assert_eq!(
        decrypt_item(
            &key,
            &tombstone(&account_key(), uuid(1), hlc(6, 0, 1), None, &[]).unwrap()
        )
        .unwrap_err(),
        CoreError::Decrypt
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
        encrypt_item(&key, &item, hlc(1, 0, 1), None, &[]),
        Err(CoreError::Malformed(_))
    ));

    // Exactly 64 KiB is accepted.
    item.icon = Some(Icon::Custom {
        mime: "image/png".into(),
        data: vec![0; MAX_CUSTOM_ICON_BYTES],
    });
    let encrypted = encrypt_item(&key, &item, hlc(1, 0, 1), None, &[]).unwrap();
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
    let encrypted =
        encrypt_item(&key, &login_item(1), hlc(1, 0, 1), Some(hlc(0, 0, 1)), &[]).unwrap();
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
    assert_zeroize_on_drop::<IdentityData>();
    assert_zeroize_on_drop::<ItemKind>();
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

    let mut identity = identity_data();
    identity.zeroize();
    assert_eq!(identity.title, "");
    assert_eq!(identity.first_name, "");
    assert_eq!(identity.last_name, "");
    assert_eq!(identity.email, "");
    assert_eq!(identity.phone, "");
    assert_eq!(identity.address, "");
}

#[test]
fn item_zeroize_reaches_kind_custom_fields_and_history() {
    // Login: the password and TOTP seed inside `kind`.
    let mut item = login_item(1);
    item.zeroize();
    assert!(item.notes.is_empty());
    match &item.kind {
        ItemKind::Login(login) => {
            assert!(login.password.is_empty());
            assert!(login.totp.is_none());
            assert_eq!(login.username, "alice@example.org"); // not a secret: left alone
        }
        other => panic!("kind changed: {other:?}"),
    }
    // The vectors of secret-bearing entries are wiped element by element, then emptied.
    assert!(item.custom_fields.is_empty());
    assert!(item.password_history.is_empty());

    // Every other kind's secrets.
    let mut passkey = ItemKind::Passkey(passkey_data());
    passkey.zeroize();
    assert!(matches!(&passkey, ItemKind::Passkey(p) if p.private_key_pkcs8.is_empty()));

    let mut card = ItemKind::Card(card_data());
    card.zeroize();
    assert!(matches!(&card, ItemKind::Card(c) if c.number.is_empty() && c.cvv.is_empty()));

    let mut identity = ItemKind::Identity(identity_data());
    identity.zeroize();
    assert!(
        matches!(&identity, ItemKind::Identity(i) if i.email.is_empty() && i.address.is_empty())
    );

    let mut note = ItemKind::SecureNote;
    note.zeroize();
    assert_eq!(note, ItemKind::SecureNote);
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
        // IdentityData: all personal data.
        "Docteure",
        "Aurelie",
        "Delacroix",
        "aurelie.delacroix@home.example",
        "+33 1 23 45 67 89",
        "1 rue de la Paix",
    ];
    let mut dumps = Vec::new();
    for (_, kind) in all_kinds() {
        let item = item_with(1, kind);
        dumps.push(format!("{item:?}"));
        dumps.push(format!("{item:#?}"));
        dumps.push(format!("{:?}", item.kind));
    }
    dumps.push(format!("{:?}", identity_data()));
    dumps.push(format!("{:#?}", identity_data()));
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
    let identity = format!("{:?}", identity_data());
    assert!(identity.contains("IdentityData"));
    assert!(identity.contains("***"));
}

// ---------------------------------------------------------------------------
// Performance
// ---------------------------------------------------------------------------

#[test]
#[ignore = "timing test: run with `cargo test --release -p sanctum-core --test vault -- --ignored`"]
fn decrypt_5000_items_fast() {
    let key = account_key();
    let encrypted: Vec<EncryptedItem> = (0..5_000u128)
        .map(|i| {
            encrypt_item(
                &key,
                &login_item(i + 1),
                hlc(1_000 + i as u64, 0, 1),
                None,
                &[],
            )
            .unwrap()
        })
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

/// A field the model does not know (a typo, or data of a newer version) is
/// refused: accepted, it would be lost at the next save.
#[test]
fn unknown_item_fields_are_refused() {
    let base = |kind: serde_json::Value| {
        serde_json::json!({
            "id": "11111111-2222-4333-8444-555555555555",
            "kind": kind,
            "name": "n",
            "favorite": false,
            "notes": "",
            "custom_fields": [],
            "password_history": [],
            "created_ms": 1,
            "updated_ms": 1,
        })
    };
    let kinds = [
        serde_json::json!({"type": "login", "username": "u", "password": "p", "uris": []}),
        serde_json::json!({"type": "passkey", "rp_id": "r", "rp_name": "r", "user_handle": "",
            "user_name": "u", "credential_id": "", "private_key_pkcs8": "", "alg": -7,
            "sign_count": 0}),
        serde_json::json!({"type": "card", "holder": "", "number": "", "exp_month": "",
            "exp_year": "", "cvv": "", "brand": ""}),
        serde_json::json!({"type": "secure_note"}),
        serde_json::json!({"type": "identity", "title": "", "first_name": "", "last_name": "",
            "email": "", "phone": "", "address": ""}),
        serde_json::json!({"type": "folder"}),
    ];
    let parse = serde_json::from_value::<Item>;
    for kind in kinds {
        // The absent optional fields (`folder_id`, `icon`, `totp`) are
        // still accepted, and what is written is read back.
        let item = parse(base(kind.clone())).expect("older data without optional fields");
        let written = serde_json::to_value(&item).unwrap();
        assert!(parse(written).unwrap() == item);

        let mut extra = kind.clone();
        extra["totpp"] = "x".into();
        assert!(parse(base(extra)).is_err(), "kind.totpp accepted in {kind}");

        let mut extra = base(kind);
        extra["folderId"] = serde_json::Value::Null;
        assert!(parse(extra).is_err(), "folderId accepted");
    }

    let note = serde_json::json!({"type": "secure_note"});
    for (field, value) in [
        (
            "custom_fields",
            serde_json::json!([{"name": "a", "value": "b", "hidden": false, "x": 1}]),
        ),
        (
            "password_history",
            serde_json::json!([{"password": "a", "changed_ms": 1, "x": 1}]),
        ),
        (
            "icon",
            serde_json::json!({"custom": {"mime": "a/b", "data": "", "x": 1}}),
        ),
    ] {
        let mut item = base(note.clone());
        item[field] = value;
        assert!(parse(item).is_err(), "unknown field accepted in {field}");
    }
}
