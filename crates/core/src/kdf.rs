//! Key derivation: master password to master key (Argon2id), master key to
//! purpose-specific sub-keys (HKDF-SHA-512).
//!
//! The sub-keys (`SubKeys`, `derive_subkeys`) are crate-private on purpose:
//! the `auth_key` that proves the password to the server must only come out of
//! the [`account`](crate::account) functions, so that a caller cannot obtain
//! one without going through a successful unwrap of the account key (`unlock`)
//! or an existing [`UnlockedAccount`](crate::account::UnlockedAccount). This is
//! a guarantee of the public API surface, not a cryptographic one.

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
///
/// Crate-private: see the module documentation.
pub(crate) struct SubKeys {
    /// Unwraps the account key.
    pub(crate) wrap_key: SecretKey32,
    /// Proves knowledge of the password to the server without revealing the
    /// master key.
    pub(crate) auth_key: SecretKey32,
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
///
/// Crate-private: only the [`account`](crate::account) functions hand out an
/// `auth_key`.
pub(crate) fn derive_subkeys(master: &SecretKey32) -> SubKeys {
    SubKeys {
        wrap_key: hkdf32(master.expose(), b"sanctum/v2/wrap"),
        auth_key: hkdf32(master.expose(), b"sanctum/v2/auth"),
    }
}

/// Derives the seed of the device-list root identity from the master key.
///
/// HKDF-SHA-512 with `info = "sanctum/v2/devlist-root"`: a purpose of its own,
/// distinct from the wrap and auth sub-keys. The seed becomes a
/// [`DeviceIdentity`](crate::identity::DeviceIdentity) in
/// [`account::devlist_root`](crate::account::devlist_root); that is the only
/// caller, so the root never exists without the master password.
///
/// The seed is written straight into its final wiped buffer, without a by-value
/// temporary.
pub(crate) fn devlist_root_seed(master: &SecretKey32) -> Zeroizing<[u8; 32]> {
    let key = hkdf32(master.expose(), b"sanctum/v2/devlist-root");
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(key.expose());
    seed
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

// Unit tests for the crate-private sub-key derivation (moved here from
// `tests/kdf.rs` when `derive_subkeys` stopped being public).
#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        assert_eq!(s.len(), 64);
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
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

    // Known-answer test; the expected values come from independent
    // implementations (OpenSSL Argon2id, HMAC-SHA-512 for HKDF), not this crate.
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

    #[test]
    fn devlist_root_seed_uses_its_own_label() {
        let master = SecretKey32::from_bytes([42u8; 32]);
        let seed = devlist_root_seed(&master);
        assert_eq!(
            seed.as_slice(),
            hkdf32(master.expose(), b"sanctum/v2/devlist-root").expose()
        );
        // Not the master key, and not another purpose-specific sub-key.
        let subkeys = derive_subkeys(&master);
        assert_ne!(seed.as_slice(), master.expose());
        assert_ne!(seed.as_slice(), subkeys.wrap_key.expose());
        assert_ne!(seed.as_slice(), subkeys.auth_key.expose());
        // A different master key gives a different seed.
        let other = SecretKey32::from_bytes([43u8; 32]);
        assert_ne!(devlist_root_seed(&other).as_slice(), seed.as_slice());
    }
}
