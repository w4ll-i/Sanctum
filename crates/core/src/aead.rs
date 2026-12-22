//! Authenticated encryption envelope (XChaCha20-Poly1305).
//!
//! Every encrypted blob of the core (vault items, wrapped keys, ...) uses the
//! same self-describing layout:
//!
//! ```text
//! [0x02 version][0x01 algorithm][nonce: 24 bytes][ciphertext][Poly1305 tag: 16 bytes]
//! ```
//!
//! - The nonce is drawn from the OS CSPRNG for every [`seal`]. At 192 bits,
//!   random nonces are collision-free in practice, so no counter has to be
//!   stored or synchronized between devices.
//! - The two header bytes are **authenticated**: the associated data handed to
//!   the cipher is `[version, algorithm] || aad`, where `aad` is the caller's
//!   own context (e.g. an item id). Altering the version or algorithm byte of
//!   a stored envelope can therefore never go unnoticed, and a future format
//!   change cannot be used to downgrade an envelope.
//! - [`open`] rejects an unknown version or algorithm, or an envelope shorter
//!   than 42 bytes, with [`CoreError::Malformed`]; any authentication failure
//!   (wrong key, wrong `aad`, tampered nonce / ciphertext / tag) is reported as
//!   [`CoreError::Decrypt`], without saying which.

use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::{CoreError, SecretKey32};

/// Envelope format version.
const VERSION: u8 = 0x02;
/// Algorithm identifier: XChaCha20-Poly1305.
const ALG_XCHACHA20_POLY1305: u8 = 0x01;
const HEADER: [u8; 2] = [VERSION, ALG_XCHACHA20_POLY1305];
const HEADER_LEN: usize = HEADER.len();
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
/// How much longer an envelope is than its plaintext.
pub(crate) const OVERHEAD: usize = HEADER_LEN + NONCE_LEN + TAG_LEN;

/// Encrypts and authenticates `plaintext` under `key`, binding it to `aad`.
///
/// `aad` is *not* encrypted and not stored in the envelope: the caller must
/// supply the same bytes to [`open`]. Use it to tie a ciphertext to its
/// context so that it cannot be moved elsewhere unnoticed.
///
/// A fresh random nonce is generated for every call, so sealing the same input
/// twice gives two different envelopes.
///
/// # Panics
///
/// Panics if the OS random number generator is unavailable (continuing without
/// secure randomness would be unsafe), or if `plaintext` is longer than the
/// ~256 GiB the cipher can authenticate under one nonce.
pub fn seal(key: &SecretKey32, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).expect("OS random number generator unavailable");
    seal_with_nonce_impl(key, &nonce, plaintext, aad)
}

/// Like [`seal`], but with a caller-chosen nonce, for known-answer tests.
///
/// **Never enable the `test-vectors` feature in a shipped build**: encrypting
/// two messages under the same key and nonce destroys the confidentiality and
/// authenticity guarantees of XChaCha20-Poly1305.
///
/// # Panics
///
/// Panics if `plaintext` is longer than the ~256 GiB the cipher can
/// authenticate under one nonce.
#[cfg(feature = "test-vectors")]
pub fn seal_with_nonce(
    key: &SecretKey32,
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Vec<u8> {
    seal_with_nonce_impl(key, nonce, plaintext, aad)
}

fn seal_with_nonce_impl(
    key: &SecretKey32,
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Vec<u8> {
    // Lay the envelope out first, then encrypt the plaintext part in place: no
    // second copy of the plaintext is made.
    let mut envelope = Vec::with_capacity(HEADER_LEN + NONCE_LEN + plaintext.len() + TAG_LEN);
    envelope.extend_from_slice(&HEADER);
    envelope.extend_from_slice(nonce);
    envelope.extend_from_slice(plaintext);

    let tag = cipher(key)
        .encrypt_inout_detached(
            &XNonce::from(*nonce),
            &associated_data(aad),
            (&mut envelope[HEADER_LEN + NONCE_LEN..]).into(),
        )
        .expect("plaintext within the XChaCha20-Poly1305 length limit");
    envelope.extend_from_slice(&tag);
    envelope
}

/// Verifies and decrypts an envelope produced by [`seal`].
///
/// `aad` must be exactly the bytes given to [`seal`]. The plaintext is
/// returned in a buffer that is wiped when dropped.
///
/// # Errors
///
/// - [`CoreError::Malformed`] if the envelope is shorter than 42 bytes, or its
///   version or algorithm byte is not the supported one.
/// - [`CoreError::Decrypt`] if authentication fails: wrong key, wrong `aad`,
///   or a modified nonce, ciphertext, tag or header.
pub fn open(
    key: &SecretKey32,
    envelope: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let too_short = || CoreError::Malformed("encrypted envelope too short".into());
    let (header, rest) = envelope
        .split_first_chunk::<HEADER_LEN>()
        .ok_or_else(too_short)?;
    let (nonce, rest) = rest
        .split_first_chunk::<NONCE_LEN>()
        .ok_or_else(too_short)?;
    let (ciphertext, tag) = rest.split_last_chunk::<TAG_LEN>().ok_or_else(too_short)?;

    if header[0] != VERSION {
        return Err(CoreError::Malformed(
            "unsupported encrypted envelope version".into(),
        ));
    }
    if header[1] != ALG_XCHACHA20_POLY1305 {
        return Err(CoreError::Malformed(
            "unsupported encryption algorithm".into(),
        ));
    }

    // Decrypt a copy so that the caller's envelope stays untouched. The buffer
    // is wiped on drop, including when authentication fails.
    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    cipher(key)
        .decrypt_inout_detached(
            &XNonce::from(*nonce),
            &associated_data(aad),
            plaintext.as_mut_slice().into(),
            &Tag::from(*tag),
        )
        .map_err(|_| CoreError::Decrypt)?;
    Ok(plaintext)
}

/// Builds the cipher. It keeps its own copy of the key and wipes it on drop
/// (`chacha20poly1305` is built with its `zeroize` feature).
fn cipher(key: &SecretKey32) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(key.expose().into())
}

/// `[version, algorithm] || aad`: what the cipher authenticates besides the
/// ciphertext.
fn associated_data(aad: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(HEADER_LEN + aad.len());
    data.extend_from_slice(&HEADER);
    data.extend_from_slice(aad);
    data
}
