use regex::Regex;
use sanctum_core::account::{
    add_recovery_key, change_password, create_account, devlist_root, recover, rotate_account_key,
    unlock, AccountBundle,
};
use sanctum_core::aead::seal;
use sanctum_core::identity::DeviceIdentity;
use sanctum_core::kdf::{derive_master_key, hkdf32, KdfParams};
use sanctum_core::{CoreError, SecretKey32};
use uuid::Uuid;
use zeroize::Zeroizing;

const KDF: KdfParams = KdfParams::MIN;
const PASSWORD: &str = "correct horse battery staple";

fn new_account() -> (AccountBundle, sanctum_core::account::UnlockedAccount) {
    create_account(PASSWORD, KDF).unwrap()
}

#[test]
fn create_then_unlock() {
    let (bundle, created) = new_account();
    assert_eq!(bundle.version, 2);
    assert_eq!(bundle.kdf, KDF);
    assert_eq!(bundle.account_id, created.account_id);
    assert!(bundle.recovery_wrapped_account_key.is_none());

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

/// Builds a bundle by hand with the documented AAD, to pin the on-disk format.
fn handmade_bundle(plaintext: &[u8]) -> AccountBundle {
    let account_id = Uuid::from_bytes([0xA5; 16]);
    let salt = [9u8; 32];
    let master = derive_master_key(PASSWORD, &salt, &KDF).unwrap();
    let wrap_key = hkdf32(master.expose(), b"sanctum/v2/wrap");
    let aad = [b"sanctum/v2/account".as_slice(), account_id.as_bytes()].concat();
    AccountBundle {
        version: 2,
        account_id,
        salt,
        kdf: KDF,
        wrapped_account_key: seal(&wrap_key, plaintext, &aad),
        recovery_wrapped_account_key: None,
    }
}

#[test]
fn wrapped_key_uses_documented_aad() {
    let key = [0x42u8; 32];
    let bundle = handmade_bundle(&key);
    let unlocked = unlock(PASSWORD, &bundle).unwrap();
    assert_eq!(unlocked.account_key().expose(), &key);
}

#[test]
fn account_key_of_wrong_length_is_malformed() {
    let bundle = handmade_bundle(&[0x42u8; 31]);
    assert!(matches!(
        unlock(PASSWORD, &bundle).unwrap_err(),
        CoreError::Malformed(_)
    ));
    let bundle = handmade_bundle(&[0x42u8; 33]);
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
    let (new_bundle, new_acc) = change_password(&acc, &bundle, "new password", KDF).unwrap();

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
    let (new_bundle, _) = change_password(&acc, &bundle, "new password", stronger).unwrap();
    assert_eq!(new_bundle.kdf, stronger);
    unlock("new password", &new_bundle).unwrap();
}

#[test]
fn change_password_rejects_weak_params() {
    let (bundle, acc) = new_account();
    let weak = KdfParams { m_kib: 1024, ..KDF };
    assert_eq!(
        change_password(&acc, &bundle, "new password", weak).unwrap_err(),
        CoreError::WeakKdfParams
    );
}

#[test]
fn change_password_rejects_account_of_another_bundle() {
    let (bundle, _) = new_account();
    let (_, other_acc) = new_account();
    assert!(matches!(
        change_password(&other_acc, &bundle, "new password", KDF).unwrap_err(),
        CoreError::Malformed(_)
    ));
}

#[test]
fn change_password_keeps_recovery_key_valid() {
    let (mut bundle, acc) = new_account();
    let code = add_recovery_key(&acc, &mut bundle);
    let (new_bundle, _) = change_password(&acc, &bundle, "new password", KDF).unwrap();
    assert_eq!(
        new_bundle.recovery_wrapped_account_key,
        bundle.recovery_wrapped_account_key
    );

    let (_, recovered) = recover(&code, &new_bundle, "another password", KDF).unwrap();
    assert_eq!(recovered.account_key(), acc.account_key());
}

#[test]
fn recovery_code_format() {
    let (mut bundle, acc) = new_account();
    let code = add_recovery_key(&acc, &mut bundle);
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
    assert_ne!(add_recovery_key(&acc, &mut other), code);
}

#[test]
fn recovery_accepts_lowercase_and_missing_dashes() {
    let (mut bundle, acc) = new_account();
    let code = add_recovery_key(&acc, &mut bundle);

    let lowercase = code.to_lowercase();
    let (_, a) = recover(&lowercase, &bundle, "pw one", KDF).unwrap();
    assert_eq!(a.account_key(), acc.account_key());

    let no_dashes = code.replace('-', "");
    let (_, b) = recover(&no_dashes, &bundle, "pw two", KDF).unwrap();
    assert_eq!(b.account_key(), acc.account_key());

    let spaced = format!("  {} ", code.replace('-', " ").to_lowercase());
    let (_, c) = recover(&spaced, &bundle, "pw three", KDF).unwrap();
    assert_eq!(c.account_key(), acc.account_key());
}

#[test]
fn recovery_applies_crockford_ambiguity_rules() {
    let (mut bundle, acc) = new_account();
    // Draw codes until one contains both a '0' and a '1' (almost all do).
    let code = loop {
        let code = add_recovery_key(&acc, &mut bundle);
        if code.contains('0') && code.contains('1') {
            break code;
        }
    };
    // O reads as 0; I and L read as 1.
    let with_o_and_i = code.replace('0', "O").replace('1', "I");
    let (_, a) = recover(&with_o_and_i, &bundle, "pw one", KDF).unwrap();
    assert_eq!(a.account_key(), acc.account_key());

    let with_o_and_l = code.replace('0', "o").replace('1', "l");
    let (_, b) = recover(&with_o_and_l, &bundle, "pw two", KDF).unwrap();
    assert_eq!(b.account_key(), acc.account_key());
}

#[test]
fn recover_sets_new_password() {
    let (mut bundle, acc) = new_account();
    let code = add_recovery_key(&acc, &mut bundle);

    let (new_bundle, new_acc) = recover(&code, &bundle, "brand new password", KDF).unwrap();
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
    recover(&code, &new_bundle, "yet another", KDF).unwrap();
}

#[test]
fn recover_with_wrong_code_is_wrong_password() {
    let (mut bundle, acc) = new_account();
    let _code = add_recovery_key(&acc, &mut bundle);

    let mut other = bundle.clone();
    let other_code = add_recovery_key(&acc, &mut other);
    assert_eq!(
        recover(&other_code, &bundle, "pw", KDF).unwrap_err(),
        CoreError::WrongPassword
    );
}

#[test]
fn recover_rejects_unparseable_codes_as_wrong_password() {
    let (mut bundle, acc) = new_account();
    let code = add_recovery_key(&acc, &mut bundle);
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
            recover(candidate, &bundle, "pw", KDF).unwrap_err(),
            CoreError::WrongPassword,
            "candidate {candidate:?}"
        );
    }
}

#[test]
fn recover_without_recovery_key_is_malformed() {
    let (bundle, _) = new_account();
    assert!(matches!(
        recover("0000-0000", &bundle, "pw", KDF).unwrap_err(),
        CoreError::Malformed(_)
    ));
}

#[test]
fn recover_rejects_weak_params() {
    let (mut bundle, acc) = new_account();
    let code = add_recovery_key(&acc, &mut bundle);
    let weak = KdfParams { t: 1, ..KDF };
    assert_eq!(
        recover(&code, &bundle, "pw", weak).unwrap_err(),
        CoreError::WeakKdfParams
    );
}

#[test]
fn recovery_wrap_is_bound_to_account_id() {
    let (mut bundle, acc) = new_account();
    let code = add_recovery_key(&acc, &mut bundle);
    bundle.account_id = Uuid::from_bytes([2; 16]);
    assert_eq!(
        recover(&code, &bundle, "pw", KDF).unwrap_err(),
        CoreError::WrongPassword
    );
}

#[test]
fn recovery_wrap_is_not_the_main_wrap() {
    // The recovery envelope uses a different key and AAD: it can never be
    // swapped in as the password-wrapped key.
    let (mut bundle, acc) = new_account();
    let _code = add_recovery_key(&acc, &mut bundle);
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
    let old_code = add_recovery_key(&acc, &mut bundle);

    let (mut new_bundle, new_acc, _old) = rotate_account_key(&acc, &bundle, PASSWORD).unwrap();
    assert!(new_bundle.recovery_wrapped_account_key.is_none());

    // The old code can no longer recover anything: the old wrap is gone, and
    // it would only ever have unwrapped the old key.
    assert!(matches!(
        recover(&old_code, &new_bundle, "pw", KDF).unwrap_err(),
        CoreError::Malformed(_)
    ));

    // A fresh code can be issued for the new key; the old one does not match it.
    let new_code = add_recovery_key(&new_acc, &mut new_bundle);
    assert_ne!(new_code, old_code);
    assert_eq!(
        recover(&old_code, &new_bundle, "pw", KDF).unwrap_err(),
        CoreError::WrongPassword
    );
    let (_, recovered) = recover(&new_code, &new_bundle, "pw", KDF).unwrap();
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
    assert_eq!(json["account_id"], bundle.account_id.to_string());
    assert_eq!(json["kdf"]["m_kib"], KDF.m_kib);

    let back: AccountBundle = serde_json::from_value(json).unwrap();
    assert_eq!(back, bundle);
    assert_eq!(
        unlock(PASSWORD, &back).unwrap().account_key(),
        acc.account_key()
    );

    // With a recovery key, as text this time.
    let code = add_recovery_key(&acc, &mut bundle);
    let text = serde_json::to_string(&bundle).unwrap();
    let back: AccountBundle = serde_json::from_str(&text).unwrap();
    assert_eq!(back, bundle);
    assert!(back
        .recovery_wrapped_account_key
        .as_ref()
        .is_some_and(|wrap| !wrap.is_empty()));
    recover(&code, &back, "pw", KDF).unwrap();
}

#[test]
fn bundle_deserialization_rejects_bad_binary_fields() {
    let (bundle, _) = new_account();
    let good = serde_json::to_value(&bundle).unwrap();

    let mut bad = good.clone();
    bad["salt"] = "AAAA".into(); // valid base64, 3 bytes instead of 32
    assert!(serde_json::from_value::<AccountBundle>(bad).is_err());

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
    let code: zeroize::Zeroizing<String> = add_recovery_key(&acc, &mut bundle);
    let text: &str = &code;
    assert_eq!(text.len(), 64);
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "does not belong to this bundle")]
fn add_recovery_key_rejects_account_of_another_bundle_in_debug_builds() {
    let (mut bundle, _) = new_account();
    let (_, other_acc) = new_account();
    let _ = add_recovery_key(&other_acc, &mut bundle);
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
    let (changed, _) = change_password(&acc, &bundle, "another password", KDF).unwrap();
    let after = devlist_root("another password", &changed).unwrap();
    assert_ne!(before.public(), after.public());

    // The same password again still gives another root: the salt is new.
    let (same_password, _) = change_password(&acc, &bundle, PASSWORD, KDF).unwrap();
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
    let code = add_recovery_key(&acc, &mut bundle);
    let (recovered_bundle, _) = recover(&code, &bundle, PASSWORD, KDF).unwrap();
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
