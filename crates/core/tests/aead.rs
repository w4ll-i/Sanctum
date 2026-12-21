use proptest::prelude::*;
use sanctum_core::aead::{open, seal};
use sanctum_core::{CoreError, SecretKey32};

/// Header (2) + XChaCha20 nonce (24) + Poly1305 tag (16).
const OVERHEAD: usize = 42;

fn key() -> SecretKey32 {
    SecretKey32::from_bytes([9; 32])
}

#[test]
fn roundtrip() {
    let key = key();
    let envelope = seal(&key, b"correct horse battery staple", b"vault-item-17");
    let plaintext = open(&key, &envelope, b"vault-item-17").unwrap();
    assert_eq!(plaintext.as_slice(), b"correct horse battery staple");
}

#[test]
fn roundtrip_empty_plaintext_and_aad() {
    let key = key();
    let envelope = seal(&key, b"", b"");
    assert_eq!(envelope.len(), OVERHEAD);
    assert!(open(&key, &envelope, b"").unwrap().is_empty());
}

#[test]
fn envelope_layout() {
    let envelope = seal(&key(), b"hello", b"");
    assert_eq!(envelope.len(), OVERHEAD + 5);
    assert_eq!(envelope[0], 0x02, "version byte");
    assert_eq!(envelope[1], 0x01, "algorithm byte (XChaCha20-Poly1305)");
}

#[test]
fn tampered_ciphertext_fails() {
    let key = key();
    let mut envelope = seal(&key, b"secret", b"aad");
    // One bit in the first ciphertext byte (right after header + nonce).
    envelope[26] ^= 0x01;
    assert_eq!(
        open(&key, &envelope, b"aad").unwrap_err(),
        CoreError::Decrypt
    );
}

#[test]
fn tampered_nonce_fails() {
    let key = key();
    let mut envelope = seal(&key, b"secret", b"aad");
    envelope[2] ^= 0x80;
    assert_eq!(
        open(&key, &envelope, b"aad").unwrap_err(),
        CoreError::Decrypt
    );
}

#[test]
fn tampered_tag_fails() {
    let key = key();
    let mut envelope = seal(&key, b"secret", b"aad");
    let last = envelope.len() - 1;
    envelope[last] ^= 0x01;
    assert_eq!(
        open(&key, &envelope, b"aad").unwrap_err(),
        CoreError::Decrypt
    );
}

#[test]
fn truncated_ciphertext_fails_authentication() {
    let key = key();
    let envelope = seal(&key, b"a longer secret message", b"aad");
    // Still >= 42 bytes, so it is structurally valid: the tag check must catch it.
    let truncated = &envelope[..envelope.len() - 1];
    assert_eq!(
        open(&key, truncated, b"aad").unwrap_err(),
        CoreError::Decrypt
    );
}

#[test]
fn wrong_aad_fails() {
    let key = key();
    let envelope = seal(&key, b"secret", b"item-1");
    assert_eq!(
        open(&key, &envelope, b"item-2").unwrap_err(),
        CoreError::Decrypt
    );
    assert_eq!(open(&key, &envelope, b"").unwrap_err(), CoreError::Decrypt);
}

#[test]
fn wrong_key_fails() {
    let envelope = seal(&key(), b"secret", b"aad");
    let other = SecretKey32::from_bytes([10; 32]);
    assert_eq!(
        open(&other, &envelope, b"aad").unwrap_err(),
        CoreError::Decrypt
    );
}

#[test]
fn two_seals_differ() {
    let key = key();
    let a = seal(&key, b"same input", b"same aad");
    let b = seal(&key, b"same input", b"same aad");
    assert_ne!(a[2..26], b[2..26], "nonces must differ");
    assert_ne!(a, b);
    // Both still open to the same plaintext.
    assert_eq!(
        open(&key, &a, b"same aad").unwrap().as_slice(),
        open(&key, &b, b"same aad").unwrap().as_slice()
    );
}

#[test]
fn unknown_version_is_malformed() {
    let key = key();
    let mut envelope = seal(&key, b"secret", b"");
    for version in [0x00, 0x01, 0x03, 0xff] {
        envelope[0] = version;
        assert!(
            matches!(open(&key, &envelope, b""), Err(CoreError::Malformed(_))),
            "version {version:#04x} must be Malformed"
        );
    }
}

#[test]
fn unknown_algorithm_is_malformed() {
    let key = key();
    let mut envelope = seal(&key, b"secret", b"");
    for alg in [0x00, 0x02, 0xff] {
        envelope[1] = alg;
        assert!(
            matches!(open(&key, &envelope, b""), Err(CoreError::Malformed(_))),
            "algorithm {alg:#04x} must be Malformed"
        );
    }
}

#[test]
fn too_short_is_malformed() {
    let key = key();
    // Even with a perfect header, anything under 42 bytes cannot hold nonce + tag.
    for len in 0..OVERHEAD {
        let mut short = vec![0u8; len];
        if len >= 2 {
            short[0] = 0x02;
            short[1] = 0x01;
        }
        assert!(
            matches!(open(&key, &short, b""), Err(CoreError::Malformed(_))),
            "{len} bytes must be Malformed"
        );
    }
}

#[test]
fn minimum_length_with_bad_tag_is_decrypt_not_malformed() {
    // Exactly 42 bytes with a valid header is structurally fine; the failure
    // must come from authentication, never from parsing.
    let mut envelope = vec![0u8; OVERHEAD];
    envelope[0] = 0x02;
    envelope[1] = 0x01;
    assert_eq!(
        open(&key(), &envelope, b"").unwrap_err(),
        CoreError::Decrypt
    );
}

proptest! {
    #[test]
    fn open_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..=200)) {
        prop_assert!(open(&key(), &bytes, b"").is_err());
    }

    #[test]
    fn roundtrip_any_input(
        plaintext in proptest::collection::vec(any::<u8>(), 0..=300),
        aad in proptest::collection::vec(any::<u8>(), 0..=64),
    ) {
        let key = key();
        let envelope = seal(&key, &plaintext, &aad);
        prop_assert_eq!(envelope.len(), OVERHEAD + plaintext.len());
        let opened = open(&key, &envelope, &aad).unwrap();
        prop_assert_eq!(opened.as_slice(), plaintext.as_slice());
    }

    #[test]
    fn any_single_bit_flip_is_rejected(
        plaintext in proptest::collection::vec(any::<u8>(), 0..=64),
        aad in proptest::collection::vec(any::<u8>(), 0..=16),
        position in any::<prop::sample::Index>(),
        bit in 0u8..8,
    ) {
        let key = key();
        let mut envelope = seal(&key, &plaintext, &aad);
        let i = position.index(envelope.len());
        envelope[i] ^= 1 << bit;
        let err = open(&key, &envelope, &aad).unwrap_err();
        if i < 2 {
            // Header bytes are checked before any decryption is attempted.
            prop_assert!(matches!(err, CoreError::Malformed(_)));
        } else {
            prop_assert_eq!(err, CoreError::Decrypt);
        }
    }
}

/// Deterministic sealing, compiled only with `--features test-vectors`.
#[cfg(feature = "test-vectors")]
mod known_answer {
    use super::*;
    use sanctum_core::aead::seal_with_nonce;

    fn hex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    // Inputs of draft-irtf-cfrg-xchacha-03, appendix A.3.1.
    const PLAINTEXT: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    const AAD: &str = "50515253c0c1c2c3c4c5c6c7";
    const NONCE: &str = "404142434445464748494a4b4c4d4e4f5051525354555657";

    // Ciphertext of the draft vector. The AAD does not influence it, so it is
    // identical inside our envelope.
    const DRAFT_CIPHERTEXT: &str = "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e";

    // Full envelope, computed independently with libsodium (PyNaCl
    // `crypto_aead_xchacha20poly1305_ietf_encrypt`) over
    // AAD = [0x02, 0x01] || draft AAD. The tag therefore differs from the
    // draft's (c0875924...): it also authenticates the header.
    const ENVELOPE_TAG: &str = "467476ba366d73334a530a36257e0fb2";

    // Same key and nonce, empty plaintext, AAD = [0x02, 0x01] only.
    const EMPTY_ENVELOPE: &str =
        "0201404142434445464748494a4b4c4d4e4f5051525354555657bbcf3a7616c4170c0db2fa6b4fbe6f5e";

    fn draft_key() -> SecretKey32 {
        let bytes: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
        SecretKey32::from_bytes(bytes)
    }

    fn draft_nonce() -> [u8; 24] {
        hex(NONCE).try_into().unwrap()
    }

    #[test]
    fn seal_with_nonce_matches_independent_vector() {
        let envelope = seal_with_nonce(&draft_key(), &draft_nonce(), PLAINTEXT, &hex(AAD));
        let expected = [
            hex("0201").as_slice(),
            hex(NONCE).as_slice(),
            hex(DRAFT_CIPHERTEXT).as_slice(),
            hex(ENVELOPE_TAG).as_slice(),
        ]
        .concat();
        assert_eq!(envelope, expected);
    }

    #[test]
    fn open_accepts_independent_vector() {
        let envelope = [
            hex("0201").as_slice(),
            hex(NONCE).as_slice(),
            hex(DRAFT_CIPHERTEXT).as_slice(),
            hex(ENVELOPE_TAG).as_slice(),
        ]
        .concat();
        let opened = open(&draft_key(), &envelope, &hex(AAD)).unwrap();
        assert_eq!(opened.as_slice(), PLAINTEXT);
    }

    #[test]
    fn header_is_authenticated() {
        // The draft's own tag (computed without the header in the AAD) must be
        // rejected: if the header were left out of the AAD this would verify.
        let envelope = [
            hex("0201").as_slice(),
            hex(NONCE).as_slice(),
            hex(DRAFT_CIPHERTEXT).as_slice(),
            hex("c0875924c1c7987947deafd8780acf49").as_slice(),
        ]
        .concat();
        assert_eq!(
            open(&draft_key(), &envelope, &hex(AAD)).unwrap_err(),
            CoreError::Decrypt
        );
    }

    #[test]
    fn seal_with_nonce_empty_plaintext_vector() {
        let envelope = seal_with_nonce(&draft_key(), &draft_nonce(), b"", b"");
        assert_eq!(envelope, hex(EMPTY_ENVELOPE));
    }

    #[test]
    fn seal_with_nonce_is_deterministic_and_embeds_nonce() {
        let key = key();
        let nonce = [0x5a; 24];
        let a = seal_with_nonce(&key, &nonce, b"payload", b"aad");
        let b = seal_with_nonce(&key, &nonce, b"payload", b"aad");
        assert_eq!(a, b);
        assert_eq!(a[2..26], nonce);
        assert_eq!(open(&key, &a, b"aad").unwrap().as_slice(), b"payload");
    }
}
