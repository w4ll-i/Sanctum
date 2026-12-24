use regex::Regex;
use sanctum_core::account::{
    add_recovery_key, change_password, change_password_and_rotate_key, compare_bundles,
    create_account, devlist_root, recover, rotate_account_key, unlock, AccountBundle, BundleAge,
    UnlockedAccount, MAX_GENERATION, MAX_GENERATION_JUMP,
};
use sanctum_core::aead::seal;
use sanctum_core::identity::DeviceIdentity;
use sanctum_core::kdf::{derive_master_key, hkdf32, KdfParams};
use sanctum_core::{CoreError, SecretKey32};
use uuid::Uuid;
use zeroize::Zeroizing;

const KDF: KdfParams = KdfParams::MIN;
const PASSWORD: &str = "correct horse battery staple";

fn new_account() -> (AccountBundle, UnlockedAccount) {
    create_account(PASSWORD, KDF).unwrap()
}

#[test]
fn create_then_unlock() {
    let (bundle, created) = new_account();
    assert_eq!(bundle.version, 2);
    assert_eq!(bundle.kdf, KDF);
    assert_eq!(bundle.account_id, created.account_id);
    assert!(bundle.recovery_wrapped_account_key.is_none());
    assert_eq!(bundle.generation, 1);
    assert_eq!(
        bundle.account_key_id,
        key_id(created.account_key().expose())
    );

    let unlocked = unlock(PASSWORD, &bundle).unwrap();
    assert_eq!(unlocked.account_id, created.account_id);
    assert_eq!(unlocked.account_key(), created.account_key());
    assert_eq!(unlocked.auth_key, created.auth_key);
}

#[test]
fn create_account_rejects_weak_params() {
    let weak = KdfParams { t: 2, ..KDF };
    assert_eq!(
        create_account(PASSWORD, weak).unwrap_err(),
        CoreError::WeakKdfParams
    );
}

#[test]
fn accounts_are_independent() {
    let (bundle_a, a) = new_account();
    let (bundle_b, b) = new_account();
    assert_ne!(bundle_a.account_id, bundle_b.account_id);
    assert_ne!(bundle_a.salt, bundle_b.salt);
    assert_ne!(a.account_key(), b.account_key());
    assert_ne!(a.auth_key, b.auth_key);
}

#[test]
fn wrong_password_is_wrong_password() {
    let (bundle, _) = new_account();
    assert_eq!(
        unlock("not the password", &bundle).unwrap_err(),
        CoreError::WrongPassword
    );
}

#[test]
fn unlock_rejects_unsupported_bundle_version() {
    let (mut bundle, _) = new_account();
    bundle.version = 3;
    assert!(matches!(
        unlock(PASSWORD, &bundle).unwrap_err(),
        CoreError::Malformed(_)
    ));
}

#[test]
fn unlock_rejects_weak_kdf_params_in_bundle() {
    let (mut bundle, _) = new_account();
    bundle.kdf.m_kib = 1024;
    assert_eq!(
        unlock(PASSWORD, &bundle).unwrap_err(),
        CoreError::WeakKdfParams
    );
}

#[test]
fn unlock_rejects_truncated_wrapped_key() {
    let (mut bundle, _) = new_account();
    bundle.wrapped_account_key.truncate(10);
    assert!(matches!(
        unlock(PASSWORD, &bundle).unwrap_err(),
        CoreError::Malformed(_)
    ));
}

#[test]
fn tampered_wrapped_key_is_wrong_password() {
    let (mut bundle, _) = new_account();
    let last = bundle.wrapped_account_key.len() - 1;
    bundle.wrapped_account_key[last] ^= 1;
    assert_eq!(
        unlock(PASSWORD, &bundle).unwrap_err(),
        CoreError::WrongPassword
    );
}

/// The documented identifier of an account key.
fn key_id(key: &[u8; 32]) -> [u8; 16] {
    hkdf32(key, b"sanctum/v2/account-key-id").expose()[..16]
        .try_into()
        .unwrap()
}

/// `label || account_id || account_key_id`.
fn recovery_aad(account_id: Uuid, key_id: [u8; 16]) -> Vec<u8> {
    [
        b"sanctum/v2/account-recovery".as_slice(),
        account_id.as_bytes(),
        &key_id,
    ]
    .concat()
}

/// Builds a bundle by hand with the documented AAD, to pin the on-disk format.
/// `account_key_id` is what the bundle says, whether or not it is the one of
/// `plaintext`.
fn handmade_bundle(plaintext: &[u8], account_key_id: [u8; 16], generation: u64) -> AccountBundle {
    let account_id = Uuid::from_bytes([0xA5; 16]);
    let salt = [9u8; 32];
    let master = derive_master_key(PASSWORD, &salt, &KDF).unwrap();
    let wrap_key = hkdf32(master.expose(), b"sanctum/v2/wrap");
    let aad = [
        b"sanctum/v2/account".as_slice(),
        account_id.as_bytes(),
        &account_key_id,
        &generation.to_be_bytes(),
    ]
    .concat();
    AccountBundle {
        version: 2,
        account_id,
        generation,
        account_key_id,
        salt,
        kdf: KDF,
        wrapped_account_key: seal(&wrap_key, plaintext, &aad),
        recovery_wrapped_account_key: None,
    }
}

#[test]
fn wrapped_key_uses_documented_aad() {
    let key = [0x42u8; 32];
    let bundle = handmade_bundle(&key, key_id(&key), 7);
    let unlocked = unlock(PASSWORD, &bundle).unwrap();
    assert_eq!(unlocked.account_key().expose(), &key);
}

#[test]
fn account_key_of_wrong_length_is_malformed() {
    let bundle = handmade_bundle(&[0x42u8; 31], [0; 16], 1);
    assert!(matches!(
        unlock(PASSWORD, &bundle).unwrap_err(),
        CoreError::Malformed(_)
    ));
    let bundle = handmade_bundle(&[0x42u8; 33], [0; 16], 1);
    assert!(matches!(
        unlock(PASSWORD, &bundle).unwrap_err(),
        CoreError::Malformed(_)
    ));
}

#[test]
fn bundle_bound_to_account_id() {
    let (mut bundle, _) = new_account();
    bundle.account_id = Uuid::from_bytes([1; 16]);
    assert_eq!(
        unlock(PASSWORD, &bundle).unwrap_err(),
        CoreError::WrongPassword
    );
}

#[test]
fn change_password_keeps_account_key_and_old_password_fails() {
    let (bundle, acc) = new_account();
    let (new_bundle, new_acc) =
        change_password(&acc, &bundle, PASSWORD, "new password", KDF).unwrap();

    assert_eq!(new_bundle.account_id, bundle.account_id);
    assert_eq!(new_bundle.version, 2);
    assert_ne!(new_bundle.salt, bundle.salt, "a fresh salt is drawn");
    assert_ne!(new_bundle.wrapped_account_key, bundle.wrapped_account_key);
    assert_eq!(new_acc.account_key(), acc.account_key());
    assert_ne!(
        new_acc.auth_key, acc.auth_key,
        "auth key follows the password"
    );

    let unlocked = unlock("new password", &new_bundle).unwrap();
    assert_eq!(unlocked.account_key(), acc.account_key());
    assert_eq!(unlocked.auth_key, new_acc.auth_key);
    assert_eq!(
        unlock(PASSWORD, &new_bundle).unwrap_err(),
        CoreError::WrongPassword
    );
}

#[test]
fn change_password_can_raise_kdf_params() {
    let (bundle, acc) = new_account();
    let stronger = KdfParams { t: 4, ..KDF };
    let (new_bundle, _) =
        change_password(&acc, &bundle, PASSWORD, "new password", stronger).unwrap();
    assert_eq!(new_bundle.kdf, stronger);
    unlock("new password", &new_bundle).unwrap();
}

#[test]
fn change_password_rejects_weak_params() {
    let (bundle, acc) = new_account();
    let weak = KdfParams { m_kib: 1024, ..KDF };
    assert_eq!(
        change_password(&acc, &bundle, PASSWORD, "new password", weak).unwrap_err(),
        CoreError::WeakKdfParams
    );
}

#[test]
fn change_password_rejects_account_of_another_bundle() {
    let (bundle, _) = new_account();
    let (_, other_acc) = new_account();
    assert!(matches!(
        change_password(&other_acc, &bundle, PASSWORD, "new password", KDF).unwrap_err(),
        CoreError::Malformed(_)
    ));
}

#[test]
fn change_password_keeps_recovery_key_valid() {
    let (mut bundle, acc) = new_account();
    let code = add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();
    let (new_bundle, _) = change_password(&acc, &bundle, PASSWORD, "new password", KDF).unwrap();
    assert_eq!(
        new_bundle.recovery_wrapped_account_key,
        bundle.recovery_wrapped_account_key
    );

    let (_, recovered) = recover(&code, &new_bundle, None, "another password", KDF).unwrap();
    assert_eq!(recovered.account_key(), acc.account_key());
}

#[test]
fn recovery_code_format() {
    let (mut bundle, acc) = new_account();
    let code = add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();
    let format = Regex::new(r"^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){12}$").unwrap();
    assert!(
        format.is_match(&code),
        "unexpected code format: {}",
        code.as_str()
    );
    assert_eq!(code.len(), 52 + 12);
    assert!(bundle.recovery_wrapped_account_key.is_some());

    // Each code is fresh.
    let mut other = bundle.clone();
    assert_ne!(add_recovery_key(&acc, &mut other, PASSWORD).unwrap(), code);
}

#[test]
fn recovery_accepts_lowercase_and_missing_dashes() {
    let (mut bundle, acc) = new_account();
    let code = add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();

    let lowercase = code.to_lowercase();
    let (_, a) = recover(&lowercase, &bundle, None, "pw one", KDF).unwrap();
    assert_eq!(a.account_key(), acc.account_key());

    let no_dashes = code.replace('-', "");
    let (_, b) = recover(&no_dashes, &bundle, None, "pw two", KDF).unwrap();
    assert_eq!(b.account_key(), acc.account_key());

    let spaced = format!("  {} ", code.replace('-', " ").to_lowercase());
    let (_, c) = recover(&spaced, &bundle, None, "pw three", KDF).unwrap();
    assert_eq!(c.account_key(), acc.account_key());
}

#[test]
fn recovery_applies_crockford_ambiguity_rules() {
    let (mut bundle, acc) = new_account();
    // Draw codes until one contains both a '0' and a '1' (almost all do).
    let code = loop {
        let code = add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();
        if code.contains('0') && code.contains('1') {
            break code;
        }
    };
    // O reads as 0; I and L read as 1.
    let with_o_and_i = code.replace('0', "O").replace('1', "I");
    let (_, a) = recover(&with_o_and_i, &bundle, None, "pw one", KDF).unwrap();
    assert_eq!(a.account_key(), acc.account_key());

    let with_o_and_l = code.replace('0', "o").replace('1', "l");
    let (_, b) = recover(&with_o_and_l, &bundle, None, "pw two", KDF).unwrap();
    assert_eq!(b.account_key(), acc.account_key());
}

#[test]
fn recover_sets_new_password() {
    let (mut bundle, acc) = new_account();
    let code = add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();

    let (new_bundle, new_acc) = recover(&code, &bundle, None, "brand new password", KDF).unwrap();
    assert_eq!(new_bundle.account_id, bundle.account_id);
    assert_ne!(new_bundle.salt, bundle.salt, "a fresh salt is drawn");
    assert_eq!(new_acc.account_key(), acc.account_key());

    let unlocked = unlock("brand new password", &new_bundle).unwrap();
    assert_eq!(unlocked.account_key(), acc.account_key());
    assert_eq!(unlocked.auth_key, new_acc.auth_key);
    assert_eq!(
        unlock(PASSWORD, &new_bundle).unwrap_err(),
        CoreError::WrongPassword
    );

    // The recovery code stays valid after a recovery: the account key is unchanged.
    recover(&code, &new_bundle, None, "yet another", KDF).unwrap();
}

#[test]
fn recover_with_wrong_code_is_wrong_password() {
    let (mut bundle, acc) = new_account();
    let _code = add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();

    let mut other = bundle.clone();
    let other_code = add_recovery_key(&acc, &mut other, PASSWORD).unwrap();
    assert_eq!(
        recover(&other_code, &bundle, None, "pw", KDF).unwrap_err(),
        CoreError::WrongPassword
    );
}

#[test]
fn recover_rejects_unparseable_codes_as_wrong_password() {
    let (mut bundle, acc) = new_account();
    let code = add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();
    let compact = code.replace('-', "");

    let candidates = [
        String::new(),
        "not a recovery code".to_string(),
        compact[..51].to_string(),      // one character short
        format!("{compact}0"),          // one character too many
        format!("{}U", &compact[..51]), // 'U' is not in the alphabet
        format!("{}!", &compact[..51]), // not alphanumeric
        format!("{}é", &compact[..51]), // not ASCII
        // Last character carries non-zero padding bits: not a canonical encoding.
        format!("{}Z", &compact[..51]),
    ];
    for candidate in &candidates {
        assert_eq!(
            recover(candidate, &bundle, None, "pw", KDF).unwrap_err(),
            CoreError::WrongPassword,
            "candidate {candidate:?}"
        );
    }
}

#[test]
fn recover_without_recovery_key_is_malformed() {
    let (bundle, _) = new_account();
    assert!(matches!(
        recover("0000-0000", &bundle, None, "pw", KDF).unwrap_err(),
        CoreError::Malformed(_)
    ));
}

#[test]
fn recover_rejects_weak_params() {
    let (mut bundle, acc) = new_account();
    let code = add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();
    let weak = KdfParams { t: 1, ..KDF };
    assert_eq!(
        recover(&code, &bundle, None, "pw", weak).unwrap_err(),
        CoreError::WeakKdfParams
    );
}

#[test]
fn recovery_wrap_is_bound_to_account_id() {
    let (mut bundle, acc) = new_account();
    let code = add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();
    bundle.account_id = Uuid::from_bytes([2; 16]);
    assert_eq!(
        recover(&code, &bundle, None, "pw", KDF).unwrap_err(),
        CoreError::WrongPassword
    );
}

#[test]
fn recovery_wrap_is_not_the_main_wrap() {
    // The recovery envelope uses a different key and AAD: it can never be
    // swapped in as the password-wrapped key.
    let (mut bundle, acc) = new_account();
    let _code = add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();
    bundle.wrapped_account_key = bundle.recovery_wrapped_account_key.clone().unwrap();
    assert_eq!(
        unlock(PASSWORD, &bundle).unwrap_err(),
        CoreError::WrongPassword
    );
}

#[test]
fn rotate_changes_account_key_and_returns_old_one() {
    let (bundle, acc) = new_account();
    let old_key = SecretKey32::from_bytes(*acc.account_key().expose());

    let (new_bundle, new_acc, returned_old) = rotate_account_key(&acc, &bundle, PASSWORD).unwrap();

    assert_eq!(returned_old, old_key);
    assert_ne!(new_acc.account_key(), &old_key);
    assert_eq!(new_bundle.account_id, bundle.account_id);
    assert_eq!(new_bundle.salt, bundle.salt);
    assert_eq!(new_bundle.kdf, bundle.kdf);
    assert_ne!(new_bundle.wrapped_account_key, bundle.wrapped_account_key);
    assert_eq!(new_acc.auth_key, acc.auth_key, "same password, same salt");

    let unlocked = unlock(PASSWORD, &new_bundle).unwrap();
    assert_eq!(unlocked.account_key(), new_acc.account_key());
    assert_ne!(unlocked.account_key(), &old_key);
}

#[test]
fn rotate_clears_recovery_key() {
    let (mut bundle, acc) = new_account();
    let old_code = add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();

    let (mut new_bundle, new_acc, _old) = rotate_account_key(&acc, &bundle, PASSWORD).unwrap();
    assert!(new_bundle.recovery_wrapped_account_key.is_none());

    // The old code can no longer recover anything: the old wrap is gone, and
    // it would only ever have unwrapped the old key.
    assert!(matches!(
        recover(&old_code, &new_bundle, None, "pw", KDF).unwrap_err(),
        CoreError::Malformed(_)
    ));

    // A fresh code can be issued for the new key; the old one does not match it.
    let new_code = add_recovery_key(&new_acc, &mut new_bundle, PASSWORD).unwrap();
    assert_ne!(new_code, old_code);
    assert_eq!(
        recover(&old_code, &new_bundle, None, "pw", KDF).unwrap_err(),
        CoreError::WrongPassword
    );
    let (_, recovered) = recover(&new_code, &new_bundle, None, "pw", KDF).unwrap();
    assert_eq!(recovered.account_key(), new_acc.account_key());
}

#[test]
fn rotate_wrong_password_is_wrong_password() {
    let (bundle, acc) = new_account();
    assert_eq!(
        rotate_account_key(&acc, &bundle, "not the password").unwrap_err(),
        CoreError::WrongPassword
    );
}

#[test]
fn rotate_rejects_account_that_does_not_match_bundle() {
    let (bundle, _) = new_account();
    let (_, other_acc) = new_account();
    assert!(matches!(
        rotate_account_key(&other_acc, &bundle, PASSWORD).unwrap_err(),
        CoreError::Malformed(_)
    ));

    // Same account id but a stale account key (e.g. from before a rotation).
    let stale = unlock(PASSWORD, &bundle).unwrap();
    let (rotated_bundle, _, _) = rotate_account_key(&stale, &bundle, PASSWORD).unwrap();
    assert!(matches!(
        rotate_account_key(&stale, &rotated_bundle, PASSWORD).unwrap_err(),
        CoreError::Malformed(_)
    ));
}

#[test]
fn bundle_json_roundtrip() {
    let (mut bundle, acc) = new_account();
    let json = serde_json::to_value(&bundle).unwrap();

    // Binary fields are URL-safe base64 strings without padding.
    let url_safe_no_pad = Regex::new(r"^[A-Za-z0-9_-]+$").unwrap();
    for field in ["salt", "wrapped_account_key"] {
        let text = json[field]
            .as_str()
            .unwrap_or_else(|| panic!("{field} not a string"));
        assert!(url_safe_no_pad.is_match(text), "{field}: {text}");
    }
    assert_eq!(json["salt"].as_str().unwrap().len(), 43); // 32 bytes
    assert!(json["recovery_wrapped_account_key"].is_null());
    assert_eq!(json["version"], 2);
    assert_eq!(json["generation"], 1);
    assert_eq!(json["account_key_id"].as_str().unwrap().len(), 22); // 16 bytes
    assert_eq!(json["account_id"], bundle.account_id.to_string());
    assert_eq!(json["kdf"]["m_kib"], KDF.m_kib);

    let back: AccountBundle = serde_json::from_value(json).unwrap();
    assert_eq!(back, bundle);
    assert_eq!(
        unlock(PASSWORD, &back).unwrap().account_key(),
        acc.account_key()
    );

    // With a recovery key, as text this time.
    let code = add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();
    let text = serde_json::to_string(&bundle).unwrap();
    let back: AccountBundle = serde_json::from_str(&text).unwrap();
    assert_eq!(back, bundle);
    assert!(back
        .recovery_wrapped_account_key
        .as_ref()
        .is_some_and(|wrap| !wrap.is_empty()));
    recover(&code, &back, None, "pw", KDF).unwrap();
}

#[test]
fn bundle_deserialization_rejects_bad_binary_fields() {
    let (bundle, _) = new_account();
    let good = serde_json::to_value(&bundle).unwrap();

    let mut bad = good.clone();
    bad["salt"] = "AAAA".into(); // valid base64, 3 bytes instead of 32
    assert!(serde_json::from_value::<AccountBundle>(bad).is_err());

    for field in ["generation", "account_key_id"] {
        let mut bad = good.clone();
        bad.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<AccountBundle>(bad).is_err());
        let mut bad = good.clone();
        bad[field] = "AAAA".into();
        assert!(serde_json::from_value::<AccountBundle>(bad).is_err());
    }

    let mut bad = good.clone();
    bad["salt"] = "!!not base64!!".into();
    assert!(serde_json::from_value::<AccountBundle>(bad).is_err());

    let mut bad = good.clone();
    bad["wrapped_account_key"] = "AAAA====".into(); // padding is not accepted
    assert!(serde_json::from_value::<AccountBundle>(bad).is_err());

    let mut bad = good;
    bad["recovery_wrapped_account_key"] = "***".into();
    assert!(serde_json::from_value::<AccountBundle>(bad).is_err());
}

#[test]
fn bundle_json_without_recovery_field_means_none() {
    let (bundle, acc) = new_account();
    let mut json = serde_json::to_value(&bundle).unwrap();
    json.as_object_mut()
        .unwrap()
        .remove("recovery_wrapped_account_key")
        .expect("field is serialized");

    let back: AccountBundle = serde_json::from_value(json).unwrap();
    assert!(back.recovery_wrapped_account_key.is_none());
    assert_eq!(back, bundle);
    assert_eq!(
        unlock(PASSWORD, &back).unwrap().account_key(),
        acc.account_key()
    );
}

#[test]
fn recovery_code_is_returned_in_a_wiping_buffer() {
    // `Zeroizing<String>` derefs to `&str`; this pins the return type.
    let (mut bundle, acc) = new_account();
    let code: zeroize::Zeroizing<String> = add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();
    let text: &str = &code;
    assert_eq!(text.len(), 64);
}

// ---------------------------------------------------------------------------
// The account key identifier
// ---------------------------------------------------------------------------

fn assert_malformed<T: std::fmt::Debug>(result: Result<T, CoreError>, what: &str) {
    assert!(
        matches!(result, Err(CoreError::Malformed(_))),
        "{what}: {result:?}"
    );
}

/// The state after another device rotated the account key: the new bundle, its
/// account, and an account that still holds the old key.
fn after_a_rotation_elsewhere() -> (AccountBundle, UnlockedAccount, UnlockedAccount) {
    let (bundle, stale) = new_account();
    let (rotated, current, _) = rotate_account_key(&stale, &bundle, PASSWORD).unwrap();
    (rotated, current, stale)
}

#[test]
fn a_stale_account_key_is_never_sealed_again() {
    let (bundle, current, stale) = after_a_rotation_elsewhere();
    assert_ne!(stale.account_key(), current.account_key());

    assert_malformed(
        change_password(&stale, &bundle, PASSWORD, "new", KDF),
        "password",
    );
    assert_malformed(rotate_account_key(&stale, &bundle, PASSWORD), "rotation");
    assert_malformed(
        change_password_and_rotate_key(&stale, &bundle, PASSWORD, "new", KDF),
        "both",
    );
    let mut target = bundle.clone();
    assert_malformed(
        add_recovery_key(&stale, &mut target, PASSWORD),
        "recovery key",
    );
    assert_eq!(target, bundle, "a refused operation changes nothing");

    // The account of the bundle can do all of it.
    change_password(&current, &bundle, PASSWORD, "new", KDF).unwrap();
    add_recovery_key(&current, &mut target, PASSWORD).unwrap();
}

#[test]
fn an_account_of_another_bundle_is_refused_by_every_operation() {
    let (bundle, _) = new_account();
    let (_, other) = new_account();
    let mut target = bundle.clone();
    assert_malformed(
        add_recovery_key(&other, &mut target, PASSWORD),
        "recovery key",
    );
    assert_eq!(target, bundle);
    assert_malformed(
        change_password_and_rotate_key(&other, &bundle, PASSWORD, "new", KDF),
        "both",
    );
}

#[test]
fn the_account_key_id_follows_the_key_and_only_the_key() {
    let (mut bundle, acc) = new_account();
    let id = bundle.account_key_id;
    add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();
    assert_eq!(bundle.account_key_id, id);
    let (changed, acc) = change_password(&acc, &bundle, PASSWORD, "new", KDF).unwrap();
    assert_eq!(changed.account_key_id, id);
    let (rotated, acc, _) = rotate_account_key(&acc, &changed, "new").unwrap();
    assert_ne!(rotated.account_key_id, id);
    assert_eq!(rotated.account_key_id, key_id(acc.account_key().expose()));
}

#[test]
fn a_changed_account_key_id_is_not_authentic() {
    let (mut bundle, acc) = new_account();
    let code = add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();
    bundle.account_key_id[15] ^= 1;
    assert_eq!(
        unlock(PASSWORD, &bundle).unwrap_err(),
        CoreError::WrongPassword
    );
    assert_eq!(
        devlist_root(PASSWORD, &bundle).unwrap_err(),
        CoreError::WrongPassword
    );
    assert_eq!(
        recover(&code, &bundle, None, "new", KDF).unwrap_err(),
        CoreError::WrongPassword
    );
}

#[test]
fn an_authentic_wrap_of_a_key_with_another_id_is_malformed() {
    // Sealed for an identifier that is not the one of the key inside: only a
    // broken writer makes one.
    let key = [0x42u8; 32];
    let mut bundle = handmade_bundle(&key, [7; 16], 1);
    assert_malformed(unlock(PASSWORD, &bundle), "unlock");
    assert_malformed(devlist_root(PASSWORD, &bundle), "root");

    let code_bytes = [0u8; 32];
    let code = "0".repeat(52);
    let wrap_key = hkdf32(&code_bytes, b"sanctum/v2/recovery");
    let aad = recovery_aad(bundle.account_id, bundle.account_key_id);
    bundle.recovery_wrapped_account_key = Some(seal(&wrap_key, &key, &aad));
    assert_malformed(recover(&code, &bundle, None, "new", KDF), "recover");
}

#[test]
fn recovery_wrap_uses_documented_aad() {
    let key = [0x42u8; 32];
    let mut bundle = handmade_bundle(&key, key_id(&key), 5);
    let wrap_key = hkdf32(&[0u8; 32], b"sanctum/v2/recovery");
    let aad = recovery_aad(bundle.account_id, bundle.account_key_id);
    bundle.recovery_wrapped_account_key = Some(seal(&wrap_key, &key, &aad));
    let (recovered, acc) = recover(&"0".repeat(52), &bundle, None, "new", KDF).unwrap();
    assert_eq!(acc.account_key().expose(), &key);
    assert_eq!(recovered.generation, 6);
}

// ---------------------------------------------------------------------------
// The generation
// ---------------------------------------------------------------------------

#[test]
fn every_operation_raises_the_generation_by_one() {
    let (mut bundle, acc) = new_account();
    assert_eq!(bundle.generation, 1);
    let code = add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();
    assert_eq!(bundle.generation, 2);
    let (bundle, _) = recover(&code, &bundle, None, "two", KDF).unwrap();
    assert_eq!(bundle.generation, 3);
    let acc = unlock("two", &bundle).unwrap();
    let (bundle, acc) = change_password(&acc, &bundle, "two", "three", KDF).unwrap();
    assert_eq!(bundle.generation, 4);
    let (bundle, acc, _) = rotate_account_key(&acc, &bundle, "three").unwrap();
    assert_eq!(bundle.generation, 5);
    let (bundle, _, _) =
        change_password_and_rotate_key(&acc, &bundle, "three", "four", KDF).unwrap();
    assert_eq!(bundle.generation, 6);
    unlock("four", &bundle).unwrap();
}

#[test]
fn a_changed_generation_is_not_authentic() {
    let (bundle, _) = new_account();
    for generation in [2, MAX_GENERATION] {
        let mut altered = bundle.clone();
        altered.generation = generation;
        assert_eq!(
            unlock(PASSWORD, &altered).unwrap_err(),
            CoreError::WrongPassword
        );
    }
}

#[test]
fn recovery_reads_an_unauthenticated_generation() {
    // Documented: the recovery wrap cannot be bound to the generation.
    let (mut bundle, acc) = new_account();
    let code = add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();
    bundle.generation = 40;
    let (recovered, _) = recover(&code, &bundle, None, "new", KDF).unwrap();
    assert_eq!(recovered.generation, 41);
    unlock("new", &recovered).unwrap();
}

#[test]
fn a_generation_out_of_range_is_malformed_everywhere() {
    assert_eq!(MAX_GENERATION, (1 << 53) - 1);
    let (mut bundle, acc) = new_account();
    let code = add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();
    for generation in [0, MAX_GENERATION + 1, u64::MAX] {
        let mut bad = bundle.clone();
        bad.generation = generation;
        assert_malformed(unlock(PASSWORD, &bad), "unlock");
        assert_malformed(devlist_root(PASSWORD, &bad), "root");
        assert_malformed(
            change_password(&acc, &bad, PASSWORD, "new", KDF),
            "password",
        );
        assert_malformed(rotate_account_key(&acc, &bad, PASSWORD), "rotation");
        assert_malformed(recover(&code, &bad, None, "new", KDF), "recover");
        assert_malformed(add_recovery_key(&acc, &mut bad.clone(), PASSWORD), "code");
        assert_malformed(compare_bundles(&bundle, &bad), "compare");
        assert_malformed(compare_bundles(&bad, &bundle), "compare");
    }
}

#[test]
fn the_last_generation_unlocks_but_cannot_be_followed() {
    let key = [0x42u8; 32];
    let bundle = handmade_bundle(&key, key_id(&key), MAX_GENERATION);
    let acc = unlock(PASSWORD, &bundle).unwrap();
    assert_malformed(
        change_password(&acc, &bundle, PASSWORD, "new", KDF),
        "password",
    );
    assert_malformed(rotate_account_key(&acc, &bundle, PASSWORD), "rotation");
    assert_malformed(
        change_password_and_rotate_key(&acc, &bundle, PASSWORD, "new", KDF),
        "both",
    );
    let mut target = bundle.clone();
    assert_malformed(add_recovery_key(&acc, &mut target, PASSWORD), "code");
    assert_eq!(target, bundle);

    // The one before it can.
    let bundle = handmade_bundle(&key, key_id(&key), MAX_GENERATION - 1);
    let (last, _) = change_password(&acc, &bundle, PASSWORD, "new", KDF).unwrap();
    assert_eq!(last.generation, MAX_GENERATION);
    unlock("new", &last).unwrap();
}

#[test]
fn add_recovery_key_needs_the_password() {
    let (mut bundle, acc) = new_account();
    let before = bundle.clone();
    assert_eq!(
        add_recovery_key(&acc, &mut bundle, "not the password").unwrap_err(),
        CoreError::WrongPassword
    );
    assert_eq!(bundle, before);

    // The bundle it makes still opens with that password, to the same account.
    add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();
    assert_eq!(bundle.salt, before.salt);
    let unlocked = unlock(PASSWORD, &bundle).unwrap();
    assert_eq!(unlocked.account_key(), acc.account_key());
    assert_eq!(unlocked.auth_key, acc.auth_key);
}

#[test]
fn no_operation_builds_on_a_tampered_bundle() {
    // Every field that the password wrap authenticates, changed by whoever stores the bundle.
    let (mut bundle, acc) = new_account();
    add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();
    let mut generation = bundle.clone();
    generation.generation += 1;
    let mut ceiling = bundle.clone();
    ceiling.generation = MAX_GENERATION;
    let mut salt = bundle.clone();
    salt.salt[0] ^= 1;
    let mut kdf = bundle.clone();
    kdf.kdf.t += 1;
    let mut wrap = bundle.clone();
    *wrap.wrapped_account_key.last_mut().unwrap() ^= 1;

    for (what, bad) in [
        ("generation", generation),
        ("last generation", ceiling),
        ("salt", salt),
        ("kdf", kdf),
        ("wrap", wrap),
    ] {
        let wrong = CoreError::WrongPassword;
        assert_eq!(
            change_password(&acc, &bad, PASSWORD, "new", KDF).unwrap_err(),
            wrong,
            "change_password: {what}"
        );
        assert_eq!(
            rotate_account_key(&acc, &bad, PASSWORD).unwrap_err(),
            wrong,
            "rotate_account_key: {what}"
        );
        assert_eq!(
            change_password_and_rotate_key(&acc, &bad, PASSWORD, "new", KDF).unwrap_err(),
            wrong,
            "change_password_and_rotate_key: {what}"
        );
        let mut target = bad.clone();
        assert_eq!(
            add_recovery_key(&acc, &mut target, PASSWORD).unwrap_err(),
            wrong,
            "add_recovery_key: {what}"
        );
        assert_eq!(target, bad);
    }
}

#[test]
fn change_password_needs_the_current_password() {
    let (bundle, acc) = new_account();
    assert_eq!(
        change_password(&acc, &bundle, "not the password", "new", KDF).unwrap_err(),
        CoreError::WrongPassword
    );
}

/// A bundle with a recovery code, whose generation the server has set.
fn recoverable_at(generation: u64) -> (AccountBundle, zeroize::Zeroizing<String>) {
    let (mut bundle, acc) = new_account();
    let code = add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();
    bundle.generation = generation;
    (bundle, code)
}

#[test]
fn recovery_refuses_a_generation_that_jumps_too_far() {
    assert_eq!(MAX_GENERATION_JUMP, 1 << 32);
    // At least two million jumps before the ceiling.
    const { assert!(MAX_GENERATION / MAX_GENERATION_JUMP >= 2_000_000) };

    let (mut bundle, code) = recoverable_at(MAX_GENERATION);
    let known = 1_000;
    for (known, generation) in [
        (None, MAX_GENERATION),
        (None, MAX_GENERATION - 1),
        (None, MAX_GENERATION_JUMP + 1),
        (Some(known), MAX_GENERATION),
        (Some(known), known + MAX_GENERATION_JUMP + 1),
    ] {
        bundle.generation = generation;
        assert_eq!(
            recover(&code, &bundle, known, "new", KDF).unwrap_err(),
            CoreError::UntrustedGeneration,
            "{known:?} {generation}"
        );
    }
    // Not the error of a wrong code, whatever the code is.
    assert_eq!(
        recover("0000", &bundle, None, "new", KDF).unwrap_err(),
        CoreError::UntrustedGeneration
    );
    bundle.generation = 2;
    assert_eq!(
        recover("0000", &bundle, None, "new", KDF).unwrap_err(),
        CoreError::WrongPassword
    );
}

#[test]
fn recovery_refuses_a_rollback() {
    let (mut bundle, code) = recoverable_at(9);
    for generation in [1, 8] {
        bundle.generation = generation;
        assert_eq!(
            recover(&code, &bundle, Some(9), "new", KDF).unwrap_err(),
            CoreError::UntrustedGeneration
        );
    }
    // The known one itself, and a later one, are accepted.
    for generation in [9, 10] {
        bundle.generation = generation;
        let (recovered, _) = recover(&code, &bundle, Some(9), "new", KDF).unwrap();
        assert_eq!(recovered.generation, generation + 1);
    }
}

#[test]
fn the_account_stays_usable_after_the_highest_accepted_recovery() {
    let known = 1_000;
    for (known, generation) in [
        (None, MAX_GENERATION_JUMP),
        (Some(known), known + MAX_GENERATION_JUMP),
        // A high but legitimate value: the caller says that it knows it.
        (Some(MAX_GENERATION - 9), MAX_GENERATION - 9),
    ] {
        let (bundle, code) = recoverable_at(generation);
        let (bundle, acc) = recover(&code, &bundle, known, "one", KDF).unwrap();
        assert_eq!(bundle.generation, generation + 1);
        let (bundle, acc) = change_password(&acc, &bundle, "one", "two", KDF).unwrap();
        let (bundle, acc, _) = rotate_account_key(&acc, &bundle, "two").unwrap();
        let (mut bundle, acc, _) =
            change_password_and_rotate_key(&acc, &bundle, "two", "three", KDF).unwrap();
        // And it can be recovered again, from what it knows now.
        let trusted = bundle.generation;
        let code = add_recovery_key(&acc, &mut bundle, "three").unwrap();
        let (bundle, _) = recover(&code, &bundle, Some(trusted), "four", KDF).unwrap();
        assert_eq!(bundle.generation, generation + 6);
        unlock("four", &bundle).unwrap();
    }
}

#[test]
fn compare_bundles_tells_older_same_newer_and_fork() {
    let (first, acc) = new_account();
    let (second, _) = change_password(&acc, &first, PASSWORD, "two", KDF).unwrap();
    assert_eq!(compare_bundles(&first, &first), Ok(BundleAge::Same));
    assert_eq!(compare_bundles(&first, &second), Ok(BundleAge::Newer));
    assert_eq!(compare_bundles(&second, &first), Ok(BundleAge::Older));

    // Two devices made a second generation, each its own.
    let (other_second, _) = change_password(&acc, &first, PASSWORD, "two", KDF).unwrap();
    assert_eq!(compare_bundles(&second, &other_second), Ok(BundleAge::Fork));
    // Any difference counts, even in a field the password wrap does not cover.
    let mut stripped = second.clone();
    stripped.recovery_wrapped_account_key = Some(vec![1]);
    assert_eq!(compare_bundles(&second, &stripped), Ok(BundleAge::Fork));

    // Another account, or another format, cannot be compared.
    let (other, _) = new_account();
    assert_malformed(compare_bundles(&first, &other), "another account");
    let mut version = second.clone();
    version.version = 3;
    assert_malformed(compare_bundles(&first, &version), "another version");
}

// ---------------------------------------------------------------------------
// After a theft
// ---------------------------------------------------------------------------

#[test]
fn change_password_and_rotate_key_changes_both_at_once() {
    let (mut bundle, acc) = new_account();
    let old_code = add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();
    let (new_bundle, new_acc, old_key) =
        change_password_and_rotate_key(&acc, &bundle, PASSWORD, "new password", KDF).unwrap();

    assert_eq!(&old_key, acc.account_key());
    assert_ne!(new_acc.account_key(), acc.account_key());
    assert_ne!(new_acc.auth_key, acc.auth_key);
    assert_ne!(new_bundle.salt, bundle.salt);
    assert_eq!(new_bundle.account_id, bundle.account_id);
    // One step: there was no bundle in between.
    assert_eq!(new_bundle.generation, bundle.generation + 1);

    let unlocked = unlock("new password", &new_bundle).unwrap();
    assert_eq!(unlocked.account_key(), new_acc.account_key());
    assert_eq!(unlocked.auth_key, new_acc.auth_key);
    // Neither the old password nor the old code opens the new bundle, and the
    // new password does not open the old one.
    assert_eq!(
        unlock(PASSWORD, &new_bundle).unwrap_err(),
        CoreError::WrongPassword
    );
    assert!(new_bundle.recovery_wrapped_account_key.is_none());
    assert_malformed(recover(&old_code, &new_bundle, None, "pw", KDF), "old code");
    assert_eq!(
        unlock("new password", &bundle).unwrap_err(),
        CoreError::WrongPassword
    );
    // The device-list root follows the password.
    assert_ne!(
        devlist_root("new password", &new_bundle).unwrap().public(),
        devlist_root(PASSWORD, &bundle).unwrap().public()
    );
}

#[test]
fn change_password_and_rotate_key_checks_its_input() {
    let (bundle, acc) = new_account();
    assert_eq!(
        change_password_and_rotate_key(&acc, &bundle, "wrong", "new", KDF).unwrap_err(),
        CoreError::WrongPassword
    );
    let weak = KdfParams { t: 1, ..KDF };
    assert_eq!(
        change_password_and_rotate_key(&acc, &bundle, PASSWORD, "new", weak).unwrap_err(),
        CoreError::WeakKdfParams
    );
}

// ---------------------------------------------------------------------------
// devlist_root: the identity that signs the device list
// ---------------------------------------------------------------------------

#[test]
fn devlist_root_wrong_password_is_wrong_password() {
    let (bundle, _) = new_account();
    assert_eq!(
        devlist_root("not the password", &bundle).unwrap_err(),
        CoreError::WrongPassword
    );
    // Nothing is returned for an almost-right password either.
    assert_eq!(
        devlist_root("correct horse battery stapl", &bundle).unwrap_err(),
        CoreError::WrongPassword
    );
}

#[test]
fn devlist_root_is_deterministic_for_the_same_password_and_bundle() {
    let (bundle, _) = new_account();
    let first = devlist_root(PASSWORD, &bundle).unwrap();
    let second = devlist_root(PASSWORD, &bundle).unwrap();
    assert_eq!(first.public(), second.public());
    assert_eq!(first.seed().as_slice(), second.seed().as_slice());
}

#[test]
fn devlist_root_follows_the_documented_derivation() {
    let (bundle, _) = new_account();
    let master = derive_master_key(PASSWORD, &bundle.salt, &bundle.kdf).unwrap();
    let expected = hkdf32(master.expose(), b"sanctum/v2/devlist-root");
    let root = devlist_root(PASSWORD, &bundle).unwrap();
    assert_eq!(root.seed().as_slice(), expected.expose().as_slice());
}

#[test]
fn devlist_root_differs_after_change_password() {
    let (bundle, acc) = new_account();
    let before = devlist_root(PASSWORD, &bundle).unwrap();

    // Another password.
    let (changed, _) = change_password(&acc, &bundle, PASSWORD, "another password", KDF).unwrap();
    let after = devlist_root("another password", &changed).unwrap();
    assert_ne!(before.public(), after.public());

    // The same password again still gives another root: the salt is new.
    let (same_password, _) = change_password(&acc, &bundle, PASSWORD, PASSWORD, KDF).unwrap();
    let again = devlist_root(PASSWORD, &same_password).unwrap();
    assert_ne!(before.public(), again.public());

    // The old password does not give the new root any more.
    assert_eq!(
        devlist_root(PASSWORD, &changed).unwrap_err(),
        CoreError::WrongPassword
    );
}

#[test]
fn devlist_root_differs_after_recovery() {
    // Recovery (a forgotten password) starts a new device list: the new
    // password and salt give another root.
    let (mut bundle, acc) = new_account();
    let before = devlist_root(PASSWORD, &bundle).unwrap();
    let code = add_recovery_key(&acc, &mut bundle, PASSWORD).unwrap();
    let (recovered_bundle, _) = recover(&code, &bundle, None, PASSWORD, KDF).unwrap();
    let after = devlist_root(PASSWORD, &recovered_bundle).unwrap();
    assert_ne!(before.public(), after.public());
}

#[test]
fn devlist_root_survives_account_key_rotation() {
    // Rotating the account key keeps the password and the salt: the root, and
    // with it the device list, stays.
    let (bundle, acc) = new_account();
    let before = devlist_root(PASSWORD, &bundle).unwrap();
    let (rotated, _, _) = rotate_account_key(&acc, &bundle, PASSWORD).unwrap();
    let after = devlist_root(PASSWORD, &rotated).unwrap();
    assert_eq!(before.public(), after.public());
}

#[test]
fn devlist_root_is_not_any_other_identity_of_the_account() {
    let (bundle, acc) = new_account();
    let root = devlist_root(PASSWORD, &bundle).unwrap().public();
    let master = derive_master_key(PASSWORD, &bundle.salt, &bundle.kdf).unwrap();

    let seeds = [
        *master.expose(),
        *acc.account_key().expose(),
        *acc.auth_key.expose(),
        *hkdf32(master.expose(), b"sanctum/v2/wrap").expose(),
    ];
    for seed in seeds {
        let identity = DeviceIdentity::from_seed(Zeroizing::new(seed));
        assert_ne!(identity.public(), root);
    }
    assert_ne!(DeviceIdentity::generate().public(), root);
}

#[test]
fn devlist_root_checks_the_bundle_like_unlock() {
    let (bundle, _) = new_account();

    let mut wrong_version = bundle.clone();
    wrong_version.version = 3;
    assert!(matches!(
        devlist_root(PASSWORD, &wrong_version).unwrap_err(),
        CoreError::Malformed(_)
    ));

    let mut weak = bundle.clone();
    weak.kdf = KdfParams { t: 2, ..KDF };
    assert_eq!(
        devlist_root(PASSWORD, &weak).unwrap_err(),
        CoreError::WeakKdfParams
    );

    // A bundle moved to another account id does not unwrap: wrong password,
    // as for `unlock`.
    let mut moved = bundle.clone();
    moved.account_id = Uuid::from_u128(1);
    assert_eq!(
        devlist_root(PASSWORD, &moved).unwrap_err(),
        CoreError::WrongPassword
    );

    let mut broken = bundle;
    broken.wrapped_account_key = vec![1, 2, 3];
    assert!(devlist_root(PASSWORD, &broken).is_err());
}

// ---------------------------------------------------------------------------
// The device seed at rest
// ---------------------------------------------------------------------------

#[test]
fn device_seed_follows_the_documented_layout() {
    use sanctum_core::account::{open_device_seed, seal_device_seed};
    use sanctum_core::identity::DeviceIdentity;

    let (_, acc) = create_account("pw", KdfParams::MIN).unwrap();
    let device = DeviceIdentity::generate();
    let id = device.public().id();
    let sealed = seal_device_seed(&acc, &device);

    let mut aad = b"sanctum/v2/device-seed".to_vec();
    aad.extend(acc.account_id.as_bytes());
    aad.extend(id.0);
    let seed = sanctum_core::aead::open(acc.account_key(), &sealed, &aad).unwrap();
    assert_eq!(seed.as_slice(), device.seed().as_slice());

    let opened = open_device_seed(&acc, &id, &sealed).unwrap();
    assert_eq!(opened.public(), device.public());
}

#[test]
fn device_seed_is_bound_to_its_account_and_device() {
    use sanctum_core::account::{open_device_seed, seal_device_seed};
    use sanctum_core::aead::seal;
    use sanctum_core::identity::DeviceIdentity;

    let (_, acc) = create_account("pw", KdfParams::MIN).unwrap();
    let (_, other) = create_account("pw", KdfParams::MIN).unwrap();
    let (device, stranger) = (DeviceIdentity::generate(), DeviceIdentity::generate());
    let (id, stranger_id) = (device.public().id(), stranger.public().id());
    let sealed = seal_device_seed(&acc, &device);

    let open = |acc, id, sealed: &[u8]| open_device_seed(acc, id, sealed).map(|_| ());
    assert_eq!(open(&other, &id, &sealed), Err(CoreError::Decrypt));
    assert_eq!(open(&acc, &stranger_id, &sealed), Err(CoreError::Decrypt));
    assert!(matches!(
        open(&acc, &id, &sealed[..10]),
        Err(CoreError::Malformed(_))
    ));

    // Authentic, but not the seed of that device, or not a seed.
    let mut aad = b"sanctum/v2/device-seed".to_vec();
    aad.extend(acc.account_id.as_bytes());
    aad.extend(id.0);
    for content in [stranger.seed().as_slice(), &[1u8; 31]] {
        let sealed = seal(acc.account_key(), content, &aad);
        assert!(matches!(
            open(&acc, &id, &sealed),
            Err(CoreError::Malformed(_))
        ));
    }
}
