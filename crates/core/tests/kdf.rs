use sanctum_core::kdf::{derive_master_key, derive_subkeys, hkdf32, KdfParams};
use sanctum_core::{CoreError, SecretKey32};

const SALT: [u8; 32] = [7u8; 32];

fn hex32(s: &str) -> [u8; 32] {
    assert_eq!(s.len(), 64);
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

#[test]
fn rejects_params_below_floor() {
    let weak_memory = KdfParams {
        m_kib: 65535,
        ..KdfParams::MIN
    };
    assert_eq!(
        derive_master_key("pw", &SALT, &weak_memory).unwrap_err(),
        CoreError::WeakKdfParams
    );

    let weak_time = KdfParams {
        t: 2,
        ..KdfParams::MIN
    };
    assert_eq!(
        derive_master_key("pw", &SALT, &weak_time).unwrap_err(),
        CoreError::WeakKdfParams
    );

    let no_parallelism = KdfParams {
        p: 0,
        ..KdfParams::MIN
    };
    assert_eq!(
        derive_master_key("pw", &SALT, &no_parallelism).unwrap_err(),
        CoreError::WeakKdfParams
    );
}

#[test]
fn floor_and_desktop_presets_have_the_documented_values() {
    assert_eq!(
        KdfParams::MIN,
        KdfParams {
            m_kib: 65536,
            t: 3,
            p: 1
        }
    );
    assert_eq!(
        KdfParams::DESKTOP,
        KdfParams {
            m_kib: 262144,
            t: 3,
            p: 4
        }
    );
}

#[test]
fn params_too_large_for_argon2_are_an_error_not_a_panic() {
    // p above the Argon2 maximum (2^24 - 1) must be reported, never panic.
    let absurd = KdfParams {
        p: u32::MAX,
        ..KdfParams::MIN
    };
    assert!(derive_master_key("pw", &SALT, &absurd).is_err());
}

#[test]
fn same_input_same_key() {
    let a = derive_master_key("correct horse", &SALT, &KdfParams::MIN).unwrap();
    let b = derive_master_key("correct horse", &SALT, &KdfParams::MIN).unwrap();
    assert_eq!(a, b);
}

#[test]
fn different_salt_different_key() {
    let a = derive_master_key("correct horse", &[1u8; 32], &KdfParams::MIN).unwrap();
    let b = derive_master_key("correct horse", &[2u8; 32], &KdfParams::MIN).unwrap();
    assert_ne!(a, b);
}

#[test]
fn different_password_different_key() {
    let a = derive_master_key("correct horse", &SALT, &KdfParams::MIN).unwrap();
    let b = derive_master_key("correct horsf", &SALT, &KdfParams::MIN).unwrap();
    assert_ne!(a, b);
}

#[test]
fn nfc_and_nfd_passwords_derive_same_key() {
    let nfc = derive_master_key("caf\u{e9}", &SALT, &KdfParams::MIN).unwrap();
    let nfd = derive_master_key("cafe\u{301}", &SALT, &KdfParams::MIN).unwrap();
    assert_eq!(nfc, nfd);
}

#[test]
fn subkeys_are_distinct() {
    let master = SecretKey32::from_bytes([42u8; 32]);
    let subkeys = derive_subkeys(&master);
    assert_ne!(subkeys.wrap_key, subkeys.auth_key);
    assert_ne!(subkeys.wrap_key, master);
    assert_ne!(subkeys.auth_key, master);
}

#[test]
fn subkeys_use_the_documented_info_labels() {
    let master = SecretKey32::from_bytes([42u8; 32]);
    let subkeys = derive_subkeys(&master);
    assert_eq!(
        subkeys.wrap_key,
        hkdf32(master.expose(), b"sanctum/v2/wrap")
    );
    assert_eq!(
        subkeys.auth_key,
        hkdf32(master.expose(), b"sanctum/v2/auth")
    );
}

// Known-answer tests. Expected values were produced by independent
// implementations (OpenSSL Argon2id through `cryptography`, and HMAC-SHA-512
// from Python's standard library for HKDF), not by this crate.

#[test]
fn argon2id_known_answer() {
    let salt: [u8; 32] = core::array::from_fn(|i| i as u8);
    let key = derive_master_key("caf\u{e9} s\u{e9}same", &salt, &KdfParams::MIN).unwrap();
    assert_eq!(
        key.expose(),
        &hex32("6daa1e695b6ed30fa4cf8ff83f8d62f1c7d26cd7ce02ac7c3591d8e19406985f")
    );
}

#[test]
fn hkdf32_known_answer() {
    let key = hkdf32(&[0u8; 32], b"sanctum/v2/test");
    assert_eq!(
        key.expose(),
        &hex32("66de500ec6bf7f52827528b426db7f5c3e97f75efef54dd1def863d7d5caa4af")
    );
}

#[test]
fn full_derivation_chain_known_answer() {
    let salt: [u8; 32] = core::array::from_fn(|i| i as u8);
    let master = derive_master_key("caf\u{e9} s\u{e9}same", &salt, &KdfParams::MIN).unwrap();
    let subkeys = derive_subkeys(&master);
    assert_eq!(
        subkeys.wrap_key.expose(),
        &hex32("105acf2ad42542594f46d78656573734bbaeb52268bb5d28b2a640f996198742")
    );
    assert_eq!(
        subkeys.auth_key.expose(),
        &hex32("6d12851ca904de3a9ff8ebf38278f724b3f418ff383631b6672dff6eb3d874bb")
    );
}
