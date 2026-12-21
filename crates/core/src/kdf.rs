//! Key derivation: master password to master key (Argon2id), master key to
//! purpose-specific sub-keys (HKDF-SHA-512).

use argon2::{Algorithm, Argon2, Block, Params, Version};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::{CoreError, SecretKey32};

/// Argon2id cost parameters.
///
/// They are stored next to the vault so that they can be raised over time, and
/// are therefore external input: [`derive_master_key`] rejects anything below
/// [`KdfParams::MIN`] (too weak to protect the vault) or above
/// [`KdfParams::MAX`] (a hostile vault header could otherwise make a device
/// allocate terabytes or spin for hours).
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Debug)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m_kib: u32,
    /// Number of passes over the memory.
    pub t: u32,
    /// Degree of parallelism (lanes).
    pub p: u32,
}

impl KdfParams {
    /// Security floor: 64 MiB, 3 passes, 1 lane. Nothing weaker is accepted.
    pub const MIN: KdfParams = KdfParams {
        m_kib: 65536,
        t: 3,
        p: 1,
    };

    /// Default target for desktop devices: 256 MiB, 3 passes, 4 lanes.
    pub const DESKTOP: KdfParams = KdfParams {
        m_kib: 262144,
        t: 3,
        p: 4,
    };

    /// Security ceiling: 1 GiB, 10 passes, 16 lanes. Nothing heavier is accepted.
    pub const MAX: KdfParams = KdfParams {
        m_kib: 1_048_576,
        t: 10,
        p: 16,
    };

    /// Checks that every field lies within `[MIN, MAX]` (both inclusive).
    ///
    /// # Errors
    ///
    /// [`CoreError::WeakKdfParams`] if any field is outside the range, whether
    /// below the security floor or above the ceiling.
    pub fn validate(&self) -> Result<(), CoreError> {
        let (min, max) = (Self::MIN, Self::MAX);
        let in_bounds = (min.m_kib..=max.m_kib).contains(&self.m_kib)
            && (min.t..=max.t).contains(&self.t)
            && (min.p..=max.p).contains(&self.p);
        if in_bounds {
            Ok(())
        } else {
            Err(CoreError::WeakKdfParams)
        }
    }
}

/// Sub-keys derived from the master key, one per purpose.
pub struct SubKeys {
    /// Unwraps the vault key.
    pub wrap_key: SecretKey32,
    /// Proves knowledge of the password to the server without revealing the
    /// master key.
    pub auth_key: SecretKey32,
}

/// Derives the 32-byte master key from the master password.
///
/// The password is normalized to Unicode NFC first, so that the same visible
/// password typed on different platforms (composed vs. decomposed accents)
/// yields the same key. Argon2id (version 0x13) then runs with `params`.
///
/// # Errors
///
/// - [`CoreError::WeakKdfParams`] if `params` is outside
///   [`KdfParams::MIN`]..=[`KdfParams::MAX`].
/// - [`CoreError::Malformed`] if the working memory cannot be allocated, or
///   Argon2 rejects the input.
pub fn derive_master_key(
    password: &str,
    salt: &[u8; 32],
    params: &KdfParams,
) -> Result<SecretKey32, CoreError> {
    params.validate()?;
    let argon_params = Params::new(params.m_kib, params.t, params.p, Some(32))
        .map_err(|_| CoreError::Malformed("unsupported key derivation parameters".into()))?;

    // NFC never expands UTF-8 by more than 3x, so this capacity avoids a
    // reallocation that would leave an unwiped copy of the password behind.
    let mut normalized = Zeroizing::new(String::with_capacity(password.len().saturating_mul(3)));
    normalized.extend(password.nfc());

    // The Argon2 working memory is derived from the password: allocate it
    // fallibly (out of memory is an error, not an abort) and wipe it on drop.
    let block_count = argon_params.block_count();
    let mut memory: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
    memory
        .try_reserve_exact(block_count)
        .map_err(|_| CoreError::Malformed("not enough memory for key derivation".into()))?;
    memory.resize(block_count, Block::new());

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    // The output is written straight into the final key: no intermediate copy.
    let mut key = SecretKey32::zeroed();
    argon2
        .hash_password_into_with_memory(
            normalized.as_bytes(),
            salt,
            key.as_mut_bytes(),
            memory.as_mut_slice(),
        )
        .map_err(|_| CoreError::Malformed("key derivation failed".into()))?;
    Ok(key)
}

/// Derives the wrap and auth sub-keys from the master key.
///
/// HKDF-SHA-512 without salt; the `info` strings (`sanctum/v2/wrap`,
/// `sanctum/v2/auth`) separate the two purposes.
pub fn derive_subkeys(master: &SecretKey32) -> SubKeys {
    SubKeys {
        wrap_key: hkdf32(master.expose(), b"sanctum/v2/wrap"),
        auth_key: hkdf32(master.expose(), b"sanctum/v2/auth"),
    }
}

/// HKDF-SHA-512 (RFC 5869) with no salt and a 32-byte output.
///
/// `ikm` must already be high-entropy key material (a master key, a shared
/// secret), never a password. By convention every `info` starts with
/// `sanctum/v2/` and names a single purpose.
pub fn hkdf32(ikm: &[u8], info: &[u8]) -> SecretKey32 {
    let hkdf = Hkdf::<Sha512>::new(None, ikm);
    let mut key = SecretKey32::zeroed();
    // Cannot fail: HKDF-SHA-512 can produce up to 255 * 64 bytes and we ask
    // for 32, whatever `ikm` and `info` are.
    hkdf.expand(info, key.as_mut_bytes())
        .expect("32 bytes is within the HKDF-SHA-512 output limit");
    key
}
