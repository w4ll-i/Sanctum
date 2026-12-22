use ml_dsa::{KeyExport as _, Keypair as _, MlDsa65, SigningKey as MlDsaSigningKey};
use ml_kem::{kem::Decapsulate as _, kem::FromSeed as _, MlKem768};
use proptest::prelude::*;
use regex::Regex;
use sanctum_core::identity::{
    hybrid_encapsulate, DeviceId, DeviceIdentity, DevicePublic, HybridCiphertext, HybridSignature,
};
use sanctum_core::kdf::hkdf32;
use sanctum_core::{CoreError, SecretKey32};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const MLKEM768_EK_LEN: usize = 1184;
const MLKEM768_CT_LEN: usize = 1088;
const MLDSA65_VK_LEN: usize = 1952;
const MLDSA65_SIG_LEN: usize = 3309;
const ED25519_SIG_LEN: usize = 64;

fn identity(byte: u8) -> DeviceIdentity {
    DeviceIdentity::from_seed(Zeroizing::new([byte; 32]))
}

fn flip(bytes: &mut [u8], index: usize) {
    bytes[index] ^= 0x01;
}

// ---------------------------------------------------------------------------
// Identity, public keys, derivation
// ---------------------------------------------------------------------------

#[test]
fn from_seed_is_deterministic() {
    let a = identity(1);
    let b = identity(1);
    assert_eq!(a.public(), b.public());
    assert_eq!(a.public().id(), b.public().id());
    assert_eq!(*a.seed(), [1u8; 32]);
    assert_ne!(a.public(), identity(2).public());
}

#[test]
fn generate_gives_distinct_identities_that_roundtrip_through_their_seed() {
    let a = DeviceIdentity::generate();
    let b = DeviceIdentity::generate();
    assert_ne!(a.public(), b.public());
    assert_ne!(*a.seed(), *b.seed());

    let restored = DeviceIdentity::from_seed(a.seed());
    assert_eq!(restored.public(), a.public());
}

#[test]
fn public_key_sizes() {
    let public = identity(3).public();
    assert_eq!(public.mlkem768_ek.len(), MLKEM768_EK_LEN);
    assert_eq!(public.mldsa65_vk.len(), MLDSA65_VK_LEN);
    assert!(public.validate().is_ok());
}

#[test]
fn public_keys_follow_the_documented_derivation() {
    // Re-derives the four key pairs from the seed with the crates directly, so
    // that the info labels and the ML-KEM d||z layout are pinned independently
    // of the implementation under test.
    let seed = [9u8; 32];
    let public = DeviceIdentity::from_seed(Zeroizing::new(seed)).public();

    let x_secret =
        x25519_dalek::StaticSecret::from(*hkdf32(&seed, b"sanctum/v2/dev/x25519").expose());
    assert_eq!(
        public.x25519,
        x25519_dalek::PublicKey::from(&x_secret).to_bytes()
    );

    let ed =
        ed25519_dalek::SigningKey::from_bytes(hkdf32(&seed, b"sanctum/v2/dev/ed25519").expose());
    assert_eq!(public.ed25519, ed.verifying_key().to_bytes());

    let mut kem_seed = [0u8; 64];
    kem_seed[..32].copy_from_slice(hkdf32(&seed, b"sanctum/v2/dev/mlkem-d").expose());
    kem_seed[32..].copy_from_slice(hkdf32(&seed, b"sanctum/v2/dev/mlkem-z").expose());
    let (_, ek) = MlKem768::from_seed(&kem_seed.into());
    assert_eq!(public.mlkem768_ek, ek.to_bytes().to_vec());

    let dsa = MlDsaSigningKey::<MlDsa65>::from_seed(
        hkdf32(&seed, b"sanctum/v2/dev/mldsa").expose().into(),
    );
    assert_eq!(public.mldsa65_vk, dsa.verifying_key().to_bytes().to_vec());
}

#[test]
fn id_and_fingerprint_come_from_the_canonical_encoding() {
    let public = identity(4).public();
    let mut encoding = b"sanctum/v2/devpub".to_vec();
    encoding.extend_from_slice(&public.x25519);
    encoding.extend_from_slice(&public.mlkem768_ek);
    encoding.extend_from_slice(&public.ed25519);
    encoding.extend_from_slice(&public.mldsa65_vk);
    let expected: [u8; 32] = Sha256::digest(&encoding).into();

    assert_eq!(public.fingerprint(), expected);
    assert_eq!(public.id(), DeviceId(expected[..16].try_into().unwrap()));
}

#[test]
fn every_public_field_changes_the_fingerprint() {
    let public = identity(5).public();
    let base = public.fingerprint();

    let mut changed = public.clone();
    flip(&mut changed.x25519, 0);
    assert_ne!(changed.fingerprint(), base);

    let mut changed = public.clone();
    flip(&mut changed.mlkem768_ek, 100);
    assert_ne!(changed.fingerprint(), base);

    let mut changed = public.clone();
    flip(&mut changed.ed25519, 0);
    assert_ne!(changed.fingerprint(), base);

    let mut changed = public.clone();
    flip(&mut changed.mldsa65_vk, 100);
    assert_ne!(changed.fingerprint(), base);
}

#[test]
fn id_and_fingerprint_do_not_panic_on_odd_lengths() {
    let odd = DevicePublic {
        x25519: [0; 32],
        mlkem768_ek: Vec::new(),
        ed25519: [0; 32],
        mldsa65_vk: vec![1; 7],
    };
    assert_eq!(odd.id().0, odd.fingerprint()[..16]);
    assert_eq!(odd.fingerprint_text().len(), 79);
}

#[test]
fn fingerprint_text_is_hex_in_groups_of_four() {
    let public = identity(6).public();
    let text = public.fingerprint_text();
    assert!(Regex::new(r"^([0-9a-f]{4} ){15}[0-9a-f]{4}$")
        .unwrap()
        .is_match(&text));
    let hex: String = text.split(' ').collect();
    let expected: String = public
        .fingerprint()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(hex, expected);
}

#[test]
fn from_seed_known_fingerprint() {
    // Guards against an accidental change of the derivation (labels, ML-KEM
    // seed layout, canonical encoding): every device identity ever issued would
    // silently change with it.
    assert_eq!(
        identity(7).public().fingerprint_text(),
        "b8d0 515c bbc1 a831 f490 1c0c 5bbf 07fe 16c8 e3ab a629 cbf4 6bb9 51eb c6b8 65cc"
    );
}

#[test]
fn device_identity_debug_hides_the_seed() {
    let id = DeviceIdentity::from_seed(Zeroizing::new([0xAB; 32]));
    assert_eq!(format!("{id:?}"), "DeviceIdentity(***)");
}

// ---------------------------------------------------------------------------
// Validation of an untrusted DevicePublic
// ---------------------------------------------------------------------------

#[test]
fn validate_rejects_wrong_lengths() {
    let public = identity(8).public();

    let mut bad = public.clone();
    bad.mlkem768_ek.pop();
    assert!(matches!(bad.validate(), Err(CoreError::Malformed(_))));

    let mut bad = public.clone();
    bad.mlkem768_ek.push(0);
    assert!(matches!(bad.validate(), Err(CoreError::Malformed(_))));

    let mut bad = public.clone();
    bad.mldsa65_vk.pop();
    assert!(matches!(bad.validate(), Err(CoreError::Malformed(_))));

    let mut bad = public;
    bad.mldsa65_vk.clear();
    assert!(matches!(bad.validate(), Err(CoreError::Malformed(_))));
}

#[test]
fn validate_rejects_an_invalid_mlkem_key() {
    // 0xFF.. decodes to coefficients >= q: fails the FIPS 203 modulus check.
    let mut bad = identity(8).public();
    bad.mlkem768_ek = vec![0xFF; MLKEM768_EK_LEN];
    assert!(matches!(bad.validate(), Err(CoreError::Malformed(_))));
}

#[test]
fn validate_rejects_an_ed25519_key_that_is_not_a_point() {
    // About half of all 32-byte strings do not decode to a curve point.
    let mut rejected = 0;
    for byte in 0..=255u8 {
        let mut candidate = identity(8).public();
        candidate.ed25519 = [byte; 32];
        if let Err(err) = candidate.validate() {
            assert!(matches!(err, CoreError::Malformed(_)));
            rejected += 1;
        }
    }
    assert!(rejected > 0);
}

// ---------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------

#[test]
fn sign_verify_roundtrip() {
    let id = identity(10);
    let public = id.public();
    for msg in [&b""[..], b"hello", &[0xA5; 10_000]] {
        let sig = id.sign(msg);
        assert_eq!(sig.ed25519.len(), ED25519_SIG_LEN);
        assert_eq!(sig.mldsa65.len(), MLDSA65_SIG_LEN);
        public.verify(msg, &sig).unwrap();
    }
}

#[test]
fn verify_rejects_another_message() {
    let id = identity(10);
    let sig = id.sign(b"message");
    assert_eq!(
        id.public().verify(b"messagE", &sig).unwrap_err(),
        CoreError::InvalidSignature
    );
}

#[test]
fn tampered_ed25519_half_fails() {
    let id = identity(11);
    let mut sig = id.sign(b"message");
    flip(&mut sig.ed25519, 5);
    assert_eq!(
        id.public().verify(b"message", &sig).unwrap_err(),
        CoreError::InvalidSignature
    );
}

#[test]
fn tampered_mldsa_half_fails() {
    let id = identity(11);
    let mut sig = id.sign(b"message");
    flip(&mut sig.mldsa65, 5);
    assert_eq!(
        id.public().verify(b"message", &sig).unwrap_err(),
        CoreError::InvalidSignature
    );
}

#[test]
fn signature_of_other_device_fails() {
    let signer = identity(12);
    let other = identity(13);
    let sig = signer.sign(b"message");
    assert_eq!(
        other.public().verify(b"message", &sig).unwrap_err(),
        CoreError::InvalidSignature
    );
}

#[test]
fn both_halves_are_required() {
    // A valid half from the right device is not enough: mixing in the matching
    // half of another device's signature (or dropping one) must fail.
    let id = identity(14);
    let other = identity(15);
    let sig = id.sign(b"message");
    let other_sig = other.sign(b"message");

    let ed_only = HybridSignature {
        ed25519: sig.ed25519.clone(),
        mldsa65: other_sig.mldsa65.clone(),
    };
    let dsa_only = HybridSignature {
        ed25519: other_sig.ed25519.clone(),
        mldsa65: sig.mldsa65.clone(),
    };
    let missing_dsa = HybridSignature {
        ed25519: sig.ed25519.clone(),
        mldsa65: Vec::new(),
    };
    let missing_ed = HybridSignature {
        ed25519: Vec::new(),
        mldsa65: sig.mldsa65.clone(),
    };
    for bad in [ed_only, dsa_only, missing_dsa, missing_ed] {
        assert_eq!(
            id.public().verify(b"message", &bad).unwrap_err(),
            CoreError::InvalidSignature
        );
    }
}

#[test]
fn swapped_signature_halves_fail() {
    let id = identity(14);
    let sig = id.sign(b"message");
    let swapped = HybridSignature {
        ed25519: sig.mldsa65.clone(),
        mldsa65: sig.ed25519.clone(),
    };
    assert_eq!(
        id.public().verify(b"message", &swapped).unwrap_err(),
        CoreError::InvalidSignature
    );
}

#[test]
fn verify_rejects_a_malformed_public_key() {
    let id = identity(16);
    let sig = id.sign(b"message");

    let mut bad = id.public();
    bad.mldsa65_vk.pop();
    assert!(matches!(
        bad.verify(b"message", &sig),
        Err(CoreError::Malformed(_))
    ));

    // The KEM half is not used to verify, but a record with a wrong length is
    // rejected everywhere.
    let mut bad = id.public();
    bad.mlkem768_ek.pop();
    assert!(matches!(
        bad.verify(b"message", &sig),
        Err(CoreError::Malformed(_))
    ));
}

/// Random bytes whose length is usually exactly `exact` (so that the parsers
/// get past the length check and meet garbage), sometimes slightly off.
fn bytes_near(exact: usize) -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![3 => Just(exact), 1 => 0..exact + 200]
        .prop_flat_map(|len| proptest::collection::vec(any::<u8>(), len))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn verify_never_panics_on_garbage(
        x25519 in any::<[u8; 32]>(),
        ed25519 in any::<[u8; 32]>(),
        ek in bytes_near(MLKEM768_EK_LEN),
        vk in bytes_near(MLDSA65_VK_LEN),
        ed_sig in bytes_near(ED25519_SIG_LEN),
        dsa_sig in bytes_near(MLDSA65_SIG_LEN),
    ) {
        let garbage = DevicePublic { x25519, mlkem768_ek: ek, ed25519, mldsa65_vk: vk };
        // A valid public key, so that the signature parsers also run.
        let valid = identity(40).public();
        let sig = HybridSignature { ed25519: ed_sig, mldsa65: dsa_sig };
        for candidate in [garbage, valid] {
            prop_assert!(candidate.verify(b"msg", &sig).is_err());
            // Whatever the outcome, none of these may panic.
            let _ = candidate.validate();
            let _ = hybrid_encapsulate(&candidate, b"context");
            let _ = candidate.fingerprint_text();
        }
    }

    #[test]
    fn decapsulate_never_panics_on_garbage(
        x25519_eph in any::<[u8; 32]>(),
        mlkem768_ct in bytes_near(MLKEM768_CT_LEN),
    ) {
        let ct = HybridCiphertext { x25519_eph, mlkem768_ct };
        // Ok (implicit rejection) or Malformed, never a panic.
        let _ = identity(41).decapsulate(&ct, b"context");
    }
}

// ---------------------------------------------------------------------------
// Hybrid KEM
// ---------------------------------------------------------------------------

#[test]
fn kem_roundtrip() {
    let id = identity(20);
    let (ct, sent) = hybrid_encapsulate(&id.public(), b"context").unwrap();
    assert_eq!(ct.mlkem768_ct.len(), MLKEM768_CT_LEN);
    let received = id.decapsulate(&ct, b"context").unwrap();
    assert_eq!(sent, received);
}

#[test]
fn kem_encapsulations_are_randomized() {
    let public = identity(20).public();
    let (ct_a, key_a) = hybrid_encapsulate(&public, b"context").unwrap();
    let (ct_b, key_b) = hybrid_encapsulate(&public, b"context").unwrap();
    assert_ne!(ct_a.x25519_eph, ct_b.x25519_eph);
    assert_ne!(ct_a.mlkem768_ct, ct_b.mlkem768_ct);
    assert_ne!(key_a, key_b);
}

#[test]
fn kem_combiner_matches_the_documented_construction() {
    // Recomputes the key from the two shared secrets with the crates directly:
    // hkdf32(ss_mlkem || ss_x25519,
    //        "sanctum/v2/kem" || mlkem_ct || x25519_eph || to.x25519 || context).
    let seed = [21u8; 32];
    let id = DeviceIdentity::from_seed(Zeroizing::new(seed));
    let public = id.public();
    let context = b"some context";
    let (ct, key) = hybrid_encapsulate(&public, context).unwrap();

    let x_secret =
        x25519_dalek::StaticSecret::from(*hkdf32(&seed, b"sanctum/v2/dev/x25519").expose());
    let ss_x = x_secret.diffie_hellman(&x25519_dalek::PublicKey::from(ct.x25519_eph));
    let mut kem_seed = [0u8; 64];
    kem_seed[..32].copy_from_slice(hkdf32(&seed, b"sanctum/v2/dev/mlkem-d").expose());
    kem_seed[32..].copy_from_slice(hkdf32(&seed, b"sanctum/v2/dev/mlkem-z").expose());
    let (dk, _) = MlKem768::from_seed(&kem_seed.into());
    let ss_k = dk.decapsulate(&ct.mlkem768_ct.as_slice().try_into().unwrap());

    let mut ikm = Vec::new();
    ikm.extend_from_slice(&ss_k);
    ikm.extend_from_slice(ss_x.as_bytes());
    let mut info = b"sanctum/v2/kem".to_vec();
    info.extend_from_slice(&ct.mlkem768_ct);
    info.extend_from_slice(&ct.x25519_eph);
    info.extend_from_slice(&public.x25519);
    info.extend_from_slice(context);
    assert_eq!(key, hkdf32(&ikm, &info));
}

#[test]
fn kem_context_mismatch_gives_different_key() {
    let id = identity(22);
    let (ct, sent) = hybrid_encapsulate(&id.public(), b"context A").unwrap();
    let received = id.decapsulate(&ct, b"context B").unwrap();
    assert_ne!(sent, received);
}

#[test]
fn kem_to_another_device_gives_different_key() {
    let (ct, sent) = hybrid_encapsulate(&identity(23).public(), b"context").unwrap();
    let received = identity(24).decapsulate(&ct, b"context").unwrap();
    assert_ne!(sent, received);
}

#[test]
fn tampered_kem_ciphertext_gives_different_key_or_error() {
    let id = identity(25);
    let (ct, sent) = hybrid_encapsulate(&id.public(), b"context").unwrap();

    // ML-KEM implicit rejection: no error, but an unrelated key.
    for index in [0, 500, MLKEM768_CT_LEN - 1] {
        let mut bad = ct.clone();
        flip(&mut bad.mlkem768_ct, index);
        let key = id.decapsulate(&bad, b"context").unwrap();
        assert_ne!(key, sent, "ml-kem byte {index}");
    }

    // A changed ephemeral X25519 key gives another shared secret.
    for index in [0, 31] {
        let mut bad = ct.clone();
        flip(&mut bad.x25519_eph, index);
        let key = id.decapsulate(&bad, b"context").unwrap();
        assert_ne!(key, sent, "x25519 byte {index}");
    }
}

#[test]
fn decapsulate_rejects_a_wrong_length_ciphertext() {
    let id = identity(26);
    let (ct, _) = hybrid_encapsulate(&id.public(), b"context").unwrap();

    let mut short = ct.clone();
    short.mlkem768_ct.pop();
    assert!(matches!(
        id.decapsulate(&short, b"context"),
        Err(CoreError::Malformed(_))
    ));

    let mut long = ct;
    long.mlkem768_ct.push(0);
    assert!(matches!(
        id.decapsulate(&long, b"context"),
        Err(CoreError::Malformed(_))
    ));
}

#[test]
fn decapsulate_rejects_a_low_order_ephemeral_key() {
    let id = identity(27);
    let (ct, _) = hybrid_encapsulate(&id.public(), b"context").unwrap();
    // u = 0 and u = 1 are small-order points: the shared secret is all zero.
    for point in [[0u8; 32], {
        let mut one = [0u8; 32];
        one[0] = 1;
        one
    }] {
        let bad = HybridCiphertext {
            x25519_eph: point,
            mlkem768_ct: ct.mlkem768_ct.clone(),
        };
        assert!(matches!(
            id.decapsulate(&bad, b"context"),
            Err(CoreError::Malformed(_))
        ));
    }
}

#[test]
fn encapsulate_rejects_a_low_order_x25519_key() {
    let mut public = identity(28).public();
    public.x25519 = [0u8; 32];
    assert!(matches!(
        hybrid_encapsulate(&public, b"context"),
        Err(CoreError::Malformed(_))
    ));
}

#[test]
fn encapsulate_rejects_a_malformed_public_key() {
    let public = identity(29).public();

    let mut short = public.clone();
    short.mlkem768_ek.pop();
    assert!(matches!(
        hybrid_encapsulate(&short, b"context"),
        Err(CoreError::Malformed(_))
    ));

    let mut invalid = public.clone();
    invalid.mlkem768_ek = vec![0xFF; MLKEM768_EK_LEN];
    assert!(matches!(
        hybrid_encapsulate(&invalid, b"context"),
        Err(CoreError::Malformed(_))
    ));

    // The signature half is not used to encapsulate, but a record with a wrong
    // length is rejected everywhere.
    let mut bad_vk = public;
    bad_vk.mldsa65_vk.pop();
    assert!(matches!(
        hybrid_encapsulate(&bad_vk, b"context"),
        Err(CoreError::Malformed(_))
    ));
}

// ---------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------

#[test]
fn json_roundtrip_uses_base64url_strings() {
    let id = identity(30);
    let public = id.public();
    let sig = id.sign(b"message");
    let (ct, _) = hybrid_encapsulate(&public, b"context").unwrap();

    let public_json = serde_json::to_value(&public).unwrap();
    let base64url = Regex::new(r"^[A-Za-z0-9_-]+$").unwrap();
    for field in ["x25519", "mlkem768_ek", "ed25519", "mldsa65_vk"] {
        let text = public_json[field].as_str().expect(field);
        assert!(base64url.is_match(text), "{field}");
    }
    assert_eq!(
        serde_json::from_value::<DevicePublic>(public_json).unwrap(),
        public
    );

    let sig_json = serde_json::to_string(&sig).unwrap();
    assert_eq!(
        serde_json::from_str::<HybridSignature>(&sig_json).unwrap(),
        sig
    );
    public
        .verify(b"message", &serde_json::from_str(&sig_json).unwrap())
        .unwrap();

    let ct_json = serde_json::to_string(&ct).unwrap();
    assert!(serde_json::from_str::<serde_json::Value>(&ct_json).unwrap()["x25519_eph"].is_string());
    assert_eq!(
        serde_json::from_str::<HybridCiphertext>(&ct_json).unwrap(),
        ct
    );
}

#[test]
fn device_id_json_is_base64url_string() {
    let device_id = identity(30).public().id();
    let json = serde_json::to_value(device_id).unwrap();
    let text = json.as_str().expect("a JSON string");
    assert_eq!(text.len(), 22); // 16 bytes, unpadded
    assert!(Regex::new(r"^[A-Za-z0-9_-]{22}$").unwrap().is_match(text));
    assert_eq!(serde_json::from_value::<DeviceId>(json).unwrap(), device_id);

    // Wrong length and padding are refused.
    assert!(serde_json::from_str::<DeviceId>("\"AAAA\"").is_err());
    assert!(serde_json::from_str::<DeviceId>("\"AAAAAAAAAAAAAAAAAAAAAA==\"").is_err());
}

#[test]
fn json_rejects_a_wrong_length_fixed_field() {
    let public = identity(31).public();
    let mut json = serde_json::to_value(&public).unwrap();
    json["x25519"] = serde_json::Value::String("AAAA".into());
    assert!(serde_json::from_value::<DevicePublic>(json).is_err());
}

#[test]
fn kem_key_debug_is_redacted() {
    let id = identity(32);
    let (ct, sent) = hybrid_encapsulate(&id.public(), b"c").unwrap();
    let received: SecretKey32 = id.decapsulate(&ct, b"c").unwrap();
    assert_eq!(format!("{received:?}"), "SecretKey32(***)");
    assert_eq!(sent, received);
}
