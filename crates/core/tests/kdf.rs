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
fn rejects_params_above_ceiling() {
    let too_much_memory = KdfParams {
        m_kib: 1_048_577,
        ..KdfParams::MIN
    };
    let too_many_passes = KdfParams {
        t: 11,
        ..KdfParams::MIN
    };
    let too_many_lanes = KdfParams {
        p: 17,
        ..KdfParams::MIN
    };
    for params in [too_much_memory, too_many_passes, too_many_lanes] {
        assert_eq!(params.validate().unwrap_err(), CoreError::WeakKdfParams);
        // Rejected before anything is allocated, so this is fast.
        assert_eq!(
            derive_master_key("pw", &SALT, &params).unwrap_err(),
            CoreError::WeakKdfParams
        );
    }
}

#[test]
fn accepts_exact_floor_and_ceiling_bounds() {
    // Validation only: no 1 GiB derivation is run here.
    assert_eq!(
        KdfParams::MAX,
        KdfParams {
            m_kib: 1_048_576,
            t: 10,
            p: 16
        }
    );
    assert_eq!(KdfParams::MIN.validate(), Ok(()));
    assert_eq!(KdfParams::DESKTOP.validate(), Ok(()));
    assert_eq!(KdfParams::MAX.validate(), Ok(()));

    // Each bound is inclusive, independently of the other two fields.
    for params in [
        KdfParams {
            m_kib: 65536,
            ..KdfParams::MAX
        },
        KdfParams {
            m_kib: 1_048_576,
            ..KdfParams::MIN
        },
        KdfParams {
            t: 3,
            ..KdfParams::MAX
        },
        KdfParams {
            t: 10,
            ..KdfParams::MIN
        },
        KdfParams {
            p: 1,
            ..KdfParams::MAX
        },
        KdfParams {
            p: 16,
            ..KdfParams::MIN
        },
    ] {
        assert_eq!(params.validate(), Ok(()), "{params:?}");
    }
}

#[test]
fn absurd_params_are_rejected_not_a_panic() {
    // Values far beyond what Argon2 itself supports (p > 2^24 - 1, 4 TiB of
    // memory) must be reported as an error before any allocation, never panic
    // or abort.
    let absurd = KdfParams {
        m_kib: u32::MAX,
        t: u32::MAX,
        p: u32::MAX,
    };
    assert_eq!(absurd.validate(), Err(CoreError::WeakKdfParams));
    assert_eq!(
        derive_master_key("pw", &SALT, &absurd).unwrap_err(),
        CoreError::WeakKdfParams
    );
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
fn argon2id_known_answer_with_several_lanes() {
    // Same independent source (OpenSSL), 4 lanes: checks that the working
    // memory handed to Argon2 is sized correctly when p > 1.
    let salt: [u8; 32] = core::array::from_fn(|i| i as u8);
    let params = KdfParams {
        p: 4,
        ..KdfParams::MIN
    };
    let key = derive_master_key("caf\u{e9} s\u{e9}same", &salt, &params).unwrap();
    assert_eq!(
        key.expose(),
        &hex32("c20b4f0cf2dff87e9cf86575843c121201247b3e47efb2a1b5cae31c9ea46cca")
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
