//! The account: one random *account key* protected by the master password and,
//! optionally, by a recovery code.
//!
//! ```text
//! password ──Argon2id(salt, kdf)──▶ master key ──HKDF──▶ wrap_key ──▶ wraps account_key
//!                                                   └──▶ auth_key   (proves the password to the server)
//! recovery code (32 random bytes) ──HKDF──▶ recovery wrap key ──▶ also wraps account_key
//! ```
//!
//! The account key is what actually protects the vault; the password only
//! wraps it. That is what makes [`change_password`] and [`recover`] cheap (the
//! vault is not re-encrypted) and what [`rotate_account_key`] replaces when the
//! key itself is suspected to be compromised.
//!
//! [`AccountBundle`] is the part that is stored (server side or on disk): it
//! holds no secret, only the salt, the KDF parameters, the two wrapped copies of
//! the account key, an identifier of that key and a counter. The wraps are bound
//! to their context through the AEAD associated data:
//!
//! - `wrapped_account_key`: AAD `b"sanctum/v2/account" || account_id ||
//!   account_key_id || generation` (`generation` as a big-endian `u64`)
//! - `recovery_wrapped_account_key`: AAD `b"sanctum/v2/account-recovery" ||
//!   account_id || account_key_id`
//!
//! So a wrap cannot be moved to another account, and whoever stores the bundle
//! cannot change its `account_key_id` or, for somebody who opens it with the
//! password, its `generation`.
//!
//! # The account key identifier
//!
//! `account_key_id` is the first 16 bytes of `HKDF-SHA-512(account key,
//! "sanctum/v2/account-key-id")`. It is public and says *which* account key the
//! bundle holds, so that a device that still has an older one in memory (another
//! device rotated the key) finds out: every function here that takes an
//! [`UnlockedAccount`] and a bundle refuses the pair with
//! [`CoreError::Malformed`] when they do not belong together, instead of
//! sealing the old key again.
//!
//! # The generation
//!
//! `generation` starts at 1 and every operation that makes a new bundle raises
//! it by one, up to [`MAX_GENERATION`]. A client that remembers the last bundle
//! it accepted uses [`compare_bundles`] to notice one that is older, or a second
//! one with the same generation. A client that remembers nothing (a browser on
//! its first visit) **cannot** notice that it was given an old bundle.
//!
//! [`recover`] opens the recovery wrap, which is not bound to the generation: it
//! could only be sealed again with the recovery code, which nobody keeps. **The
//! generation read during a recovery is therefore unauthenticated**: whoever
//! stores the bundle can choose it, and with it the generation of the recovered
//! bundle, within bounds. [`recover`] takes the last generation the caller trusts,
//! and refuses one below it, or more than [`MAX_GENERATION_JUMP`] above it:
//! otherwise a hostile server could push the account to [`MAX_GENERATION`], after
//! which nothing can be changed any more. Every other operation opens the
//! password wrap before it reads the generation.
//!
//! # After a theft
//!
//! When a device was stolen or the password has leaked, use
//! [`change_password_and_rotate_key`]. Never do it with [`change_password`] and
//! [`rotate_account_key`] one after the other: the bundle in between opens with
//! the new password to the *old* account key (or with the old password to the
//! new one), and if it is published, whoever keeps a copy can serve it later.
//!
//! After [`rotate_account_key`] alone, the current password also opens the
//! bundles from before the rotation, to the old account key.
//!
//! # The `auth_key` only comes out of an account
//!
//! The crate's account API never hands out an `auth_key` without a successful
//! unwrap (or an existing [`UnlockedAccount`]): one is only built after the
//! account key has been unwrapped ([`unlock`], [`recover`],
//! [`rotate_account_key`]) or freshly created ([`create_account`],
//! [`change_password`]). The sub-key derivation of [`kdf`](crate::kdf) is
//! crate-private, but its primitives ([`derive_master_key`], [`hkdf32`]) are
//! public, so this is an API convention, not a cryptographic barrier: callers
//! must obtain the `auth_key` from the account functions and never derive it
//! separately.
//!
//! # The device-list root
//!
//! [`devlist_root`] derives, from the master password, the identity that signs
//! the [device list](crate::devices) (`HKDF-SHA-512(master key,
//! "sanctum/v2/devlist-root")`). It is the only authority over which devices
//! belong to the account: unlocking the vault does not give it to a device, the
//! caller asks for the password again each time. It is a function of the
//! password **and the salt**, so [`change_password`] and [`recover`] (new salt)
//! change it, while [`rotate_account_key`] (same salt, same password) does not.
//! [`recover`] cannot carry the device list over; see [`devlist_root`].
//!
//! # The device seed at rest
//!
//! [`seal_device_seed`] protects the seed of this device's
//! [`DeviceIdentity`] under the account key, for the application to store:
//! AAD `b"sanctum/v2/device-seed" || account_id || device_id`. The account key
//! does not change with the password, so neither does the sealed seed; after an
//! account key rotation it has to be sealed again.
//!
//! # Preconditions shared by the functions taking an [`UnlockedAccount`]
//!
//! The `acc` argument must be the account obtained from the *same* `bundle`
//! (the account id and the account key identifier are checked). A bundle that
//! was just received has to be opened with [`unlock`] to get its `acc`. Keep
//! `acc` and `bundle` in step: always replace both by the pair a function
//! returns.
//!
//! They also take the current master password, and open the password wrap with it
//! before they use the generation or seal anything. An altered bundle therefore
//! never leads to a new bundle that builds on it: an altered account key
//! identifier gives [`CoreError::Malformed`] (it no longer matches `acc`), any
//! other altered authenticated field gives [`CoreError::WrongPassword`].

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::aead::{open, seal};
use crate::identity::{DeviceId, DeviceIdentity};
use crate::kdf::{
    derive_master_key, derive_subkeys, devlist_root_seed, hkdf32, KdfParams, SubKeys,
};
use crate::{CoreError, SecretKey32};

/// The only bundle format version this code reads and writes.
const BUNDLE_VERSION: u8 = 2;
/// AAD prefix of the password-wrapped account key.
const ACCOUNT_AAD: &[u8] = b"sanctum/v2/account";
/// AAD prefix of the recovery-wrapped account key (distinct from [`ACCOUNT_AAD`]).
const RECOVERY_AAD: &[u8] = b"sanctum/v2/account-recovery";
/// HKDF `info` deriving the recovery wrap key from the recovery code bytes.
const RECOVERY_INFO: &[u8] = b"sanctum/v2/recovery";
/// HKDF `info` deriving the public identifier of an account key.
const KEY_ID_INFO: &[u8] = b"sanctum/v2/account-key-id";
/// AAD prefix of a device seed sealed under the account key.
const DEVICE_SEED_AAD: &[u8] = b"sanctum/v2/device-seed";
/// The greatest [`AccountBundle::generation`]: 2^53 - 1, the greatest integer
/// that a JavaScript number holds exactly.
pub const MAX_GENERATION: u64 = (1 << 53) - 1;
/// How far above the generation the caller knows [`recover`] accepts a bundle:
/// 2^32. More than two million such jumps fit below [`MAX_GENERATION`].
pub const MAX_GENERATION_JUMP: u64 = 1 << 32;

/// Everything needed to unlock an account, in a form that can be stored and
/// synchronized freely: it contains no secret.
///
/// In JSON, `account_key_id`, `salt` and the wrapped keys are URL-safe base64 without padding,
/// and `account_id` is the hyphenated UUID string.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct AccountBundle {
    /// Format version; always `2`.
    pub version: u8,
    /// Identifier of the account, bound into both wraps.
    pub account_id: Uuid,
    /// How many bundles this account has had, from 1 to [`MAX_GENERATION`]:
    /// raised by every operation that makes a new one. Bound into the password
    /// wrap only (see the module documentation).
    pub generation: u64,
    /// Which account key the wraps hold (see the module documentation). Public,
    /// bound into both wraps.
    #[serde(with = "crate::encoding::base64_array")]
    pub account_key_id: [u8; 16],
    /// Argon2id salt, random per password.
    #[serde(with = "crate::encoding::base64_array")]
    pub salt: [u8; 32],
    /// Argon2id cost used with `salt`.
    pub kdf: KdfParams,
    /// The account key sealed under the password-derived wrap key.
    #[serde(with = "crate::encoding::base64_bytes")]
    pub wrapped_account_key: Vec<u8>,
    /// The account key sealed under the recovery code, if one was issued. May
    /// be `null` or omitted in JSON (both mean no recovery key).
    #[serde(default, with = "crate::encoding::base64_option_bytes")]
    pub recovery_wrapped_account_key: Option<Vec<u8>>,
}

/// An account whose key is available in memory. Both keys are wiped on drop.
#[derive(Debug)]
pub struct UnlockedAccount {
    /// Identifier of the account.
    pub account_id: Uuid,
    account_key: SecretKey32,
    /// Proves knowledge of the password to the server.
    pub auth_key: SecretKey32,
}

impl UnlockedAccount {
    /// The key protecting the vault of this account.
    pub fn account_key(&self) -> &SecretKey32 {
        &self.account_key
    }
}

/// Creates a new account protected by `password`.
///
/// Draws a random account id, salt and account key. The returned bundle has no
/// recovery key yet: call [`add_recovery_key`] for that.
///
/// # Errors
///
/// [`CoreError::WeakKdfParams`] if `kdf` is outside
/// [`KdfParams::MIN`]..=[`KdfParams::MAX`].
///
/// # Panics
///
/// Panics if the OS random number generator is unavailable.
pub fn create_account(
    password: &str,
    kdf: KdfParams,
) -> Result<(AccountBundle, UnlockedAccount), CoreError> {
    let account_id = random_account_id();
    seal_account(account_id, 1, SecretKey32::random(), password, kdf, None)
}

/// Unlocks an account with its master password.
///
/// # Errors
///
/// - [`CoreError::Malformed`] if the bundle version is not `2`, its generation
///   is not between 1 and [`MAX_GENERATION`], the wrapped key is not a valid
///   envelope, or it does not hold the 32-byte key that `account_key_id` names.
/// - [`CoreError::WeakKdfParams`] if the bundle's KDF parameters are outside
///   the accepted range.
/// - [`CoreError::WrongPassword`] if the password is wrong, or the bundle was
///   tampered with (including a changed `account_id`, `account_key_id` or
///   `generation`): the two cannot be told apart.
pub fn unlock(password: &str, bundle: &AccountBundle) -> Result<UnlockedAccount, CoreError> {
    check_bundle(bundle)?;
    let SubKeys { wrap_key, auth_key } = derive_keys(password, &bundle.salt, &bundle.kdf)?;
    let account_key = open_password_wrap(&wrap_key, bundle)?;
    Ok(UnlockedAccount {
        account_id: bundle.account_id,
        account_key,
        auth_key,
    })
}

/// Derives the **device-list root identity**: the only key that can change the
/// membership of the [device list](crate::devices).
///
/// The master key is re-derived from `password` (Argon2id, with the bundle's
/// salt and parameters, validated exactly as [`unlock`] does), and the password
/// is proven by unwrapping `wrapped_account_key`, as [`unlock`] does. The root
/// is then `DeviceIdentity::from_seed(HKDF-SHA-512(master key,
/// "sanctum/v2/devlist-root"))`: a pure function of the password and of the
/// bundle's salt. The master key and the unwrapped account key are wiped before
/// returning.
///
/// # What callers do with it
///
/// Nothing keeps the root between uses. A device that pairs a new device,
/// revokes one, or rotates the root asks for the master password **again**,
/// calls this function, signs, and drops the returned identity right away.
/// Unlocking the vault does not give a device the root: a stolen, unlocked
/// device cannot change the list.
///
/// The root *public* key is published in the device list. It is derived from
/// the master key, i.e. after Argon2id, so publishing it gives nobody a faster
/// way to test password guesses than `wrapped_account_key` already does (both
/// are checked against the output of the same Argon2id).
///
/// # Password changes and recovery
///
/// The salt is new at every [`change_password`],
/// [`change_password_and_rotate_key`] and [`recover`], so the root changes with
/// them. After a password change, the user rotates the device
/// list's root (`DeviceList::rotate_root`, called with the old and the new
/// root) so that the new one is accepted and the old one retires.
///
/// A recovery (forgotten password) has no old root to sign a rotation: the
/// recovered account **starts a new device list** (a new genesis under the new
/// root) and the devices are paired again. The device list is not carried over.
/// [`rotate_account_key`] keeps the salt and the password, so the root and the
/// list stay.
///
/// # Errors
///
/// - [`CoreError::Malformed`] if the bundle version is not `2`, its generation
///   is not between 1 and [`MAX_GENERATION`], the wrapped key is not a valid
///   envelope, or it does not hold the 32-byte key that `account_key_id` names.
/// - [`CoreError::WeakKdfParams`] if the bundle's KDF parameters are outside
///   the accepted range.
/// - [`CoreError::WrongPassword`] if the password is wrong, or the bundle was
///   tampered with (the two cannot be told apart).
pub fn devlist_root(password: &str, bundle: &AccountBundle) -> Result<DeviceIdentity, CoreError> {
    check_bundle(bundle)?;
    let master = derive_master_key(password, &bundle.salt, &bundle.kdf)?;
    let SubKeys { wrap_key, .. } = derive_subkeys(&master);
    // Only the proof matters: the account key is wiped as soon as it is dropped.
    let _account_key = open_password_wrap(&wrap_key, bundle)?;
    Ok(DeviceIdentity::from_seed(devlist_root_seed(&master)))
}

/// Replaces the master password, keeping the account key.
///
/// A new random salt is drawn and the account key is wrapped again under
/// `new_password` with `kdf`. The account key does not change, so the vault
/// stays as it is and an existing recovery key stays valid. The returned
/// account has a new `auth_key` (it follows the password).
///
/// Not for use after a theft: see [`change_password_and_rotate_key`].
///
/// `password` is the current master password. `acc` must come from `bundle` (see
/// the module documentation).
///
/// # Errors
///
/// - [`CoreError::WrongPassword`] if `password` does not unlock `bundle`, or
///   `bundle` was tampered with.
/// - [`CoreError::WeakKdfParams`] if `kdf`, or the bundle's own parameters, are
///   outside the accepted range.
/// - [`CoreError::Malformed`] if the bundle version is not `2`, its generation
///   is out of range or already [`MAX_GENERATION`], or `acc` does not belong to
///   `bundle` (another account, or another account key).
///
/// # Panics
///
/// Panics if the OS random number generator is unavailable.
pub fn change_password(
    acc: &UnlockedAccount,
    bundle: &AccountBundle,
    password: &str,
    new_password: &str,
    kdf: KdfParams,
) -> Result<(AccountBundle, UnlockedAccount), CoreError> {
    kdf.validate()?;
    let current = open_current(acc, bundle, password)?;
    seal_account(
        bundle.account_id,
        current.next_generation,
        current.account_key,
        new_password,
        kdf,
        bundle.recovery_wrapped_account_key.clone(),
    )
}

/// Issues a recovery code for the account and stores its wrap in `bundle`.
///
/// The code is 32 random bytes written in Crockford base32: 52 characters in
/// 13 groups of 4 separated by `-`. It is the only copy: show it to the user
/// once, to be stored offline. Calling this again replaces the previous code,
/// which stops working.
///
/// The code is returned in a buffer that is wiped when dropped (it derefs to
/// `&str`).
///
/// `password` is the current master password: the new bundle has a new
/// generation, so its password wrap has to be sealed again. (Keeping the
/// generation would make two different bundles with the same one, which
/// [`compare_bundles`] reports as a fork.) The password, salt, account key and
/// `auth_key` do not change, so `acc` stays valid.
///
/// `acc` must come from `bundle` (see the module documentation). `bundle` is
/// only changed on success.
///
/// # Errors
///
/// - [`CoreError::WrongPassword`] if `password` does not unlock `bundle`.
/// - [`CoreError::Malformed`] if the bundle version is not `2`, its generation
///   is out of range or already [`MAX_GENERATION`], or `acc` does not belong to
///   `bundle` (another account, or another account key).
/// - [`CoreError::WeakKdfParams`] if the bundle's KDF parameters are outside
///   the accepted range.
///
/// # Panics
///
/// Panics if the OS random number generator is unavailable.
pub fn add_recovery_key(
    acc: &UnlockedAccount,
    bundle: &mut AccountBundle,
    password: &str,
) -> Result<Zeroizing<String>, CoreError> {
    let Current {
        keys: SubKeys { wrap_key, .. },
        account_key,
        next_generation,
    } = open_current(acc, bundle, password)?;

    let code_bytes = SecretKey32::random();
    let recovery_wrap_key = hkdf32(code_bytes.expose(), RECOVERY_INFO);
    bundle.generation = next_generation;
    bundle.wrapped_account_key = seal(&wrap_key, account_key.expose(), &account_aad(bundle));
    bundle.recovery_wrapped_account_key = Some(seal(
        &recovery_wrap_key,
        account_key.expose(),
        &recovery_aad(bundle),
    ));
    Ok(encode_recovery_code(code_bytes.expose()))
}

/// Regains access to the account with the recovery code, and sets a new
/// master password.
///
/// The code is read case-insensitively; `-` and whitespace are ignored, `O`
/// reads as `0` and `I`/`L` as `1` (Crockford). A new salt is drawn. The
/// account key is unchanged, so the vault stays as it is and the same recovery
/// code keeps working.
///
/// **The generation of `bundle` is not authenticated here** (see the module
/// documentation), and the new bundle's is one more. `known_generation` is the
/// last one that this client trusts, `None` (read as 0) if it remembers nothing.
/// A bundle below it, or more than [`MAX_GENERATION_JUMP`] above it, is refused
/// with [`CoreError::UntrustedGeneration`]: the server serves an old bundle, or
/// has made the number up. An account that really is that high can still be
/// recovered, by passing a generation that the user or another device vouches
/// for.
///
/// # Errors
///
/// - [`CoreError::UntrustedGeneration`] if the generation of `bundle` is not
///   between `known_generation` and [`MAX_GENERATION_JUMP`] above it. This is
///   checked before the code.
/// - [`CoreError::WrongPassword`] if the code is not a well-formed recovery
///   code (bad character, wrong length) or does not unlock this account. The
///   two cases are deliberately not told apart.
/// - [`CoreError::Malformed`] if the bundle version is not `2`, its generation
///   is out of range or already [`MAX_GENERATION`], the bundle has no recovery
///   key, or the stored wrap is not a valid envelope holding the 32-byte key
///   that `account_key_id` names.
/// - [`CoreError::WeakKdfParams`] if `kdf` is outside the accepted range.
///
/// # Panics
///
/// Panics if the OS random number generator is unavailable.
pub fn recover(
    code: &str,
    bundle: &AccountBundle,
    known_generation: Option<u64>,
    new_password: &str,
    kdf: KdfParams,
) -> Result<(AccountBundle, UnlockedAccount), CoreError> {
    check_bundle(bundle)?;
    let known = known_generation.unwrap_or(0);
    if !(known..=known.saturating_add(MAX_GENERATION_JUMP)).contains(&bundle.generation) {
        return Err(CoreError::UntrustedGeneration);
    }
    let generation = next_generation(bundle)?;
    kdf.validate()?;
    let envelope = bundle
        .recovery_wrapped_account_key
        .as_deref()
        .ok_or_else(|| CoreError::Malformed("account has no recovery key".into()))?;
    let code_bytes = decode_recovery_code(code).ok_or(CoreError::WrongPassword)?;
    let wrap_key = hkdf32(code_bytes.expose(), RECOVERY_INFO);
    let account_key = unwrap_account_key(
        &wrap_key,
        envelope,
        &recovery_aad(bundle),
        &bundle.account_key_id,
    )?;
    seal_account(
        bundle.account_id,
        generation,
        account_key,
        new_password,
        kdf,
        bundle.recovery_wrapped_account_key.clone(),
    )
}

/// Replaces the account key by a new random one.
///
/// For an ordinary renewal of the key. **After a theft, or when the password may
/// be known to somebody else, use [`change_password_and_rotate_key`] instead**:
/// here the password stays, so it also opens every earlier bundle, to the old
/// account key.
///
/// The password, salt and KDF parameters are kept (`password` is checked against the bundle
/// and re-derives the wrap key). Returns the new bundle and account, and the
/// **old** account key, so that the caller can re-wrap the vault items still
/// encrypted under it.
///
/// The recovery key is **removed** from the new bundle
/// (`recovery_wrapped_account_key` is `None`): the old recovery code only
/// unwraps the old account key, so it can no longer recover this account.
/// Call [`add_recovery_key`] with the returned account to issue a new code.
///
/// `acc` must come from `bundle` (see the module documentation).
///
/// # Errors
///
/// - [`CoreError::WrongPassword`] if `password` does not unlock `bundle`.
/// - [`CoreError::Malformed`] if the bundle version is not `2`, its generation
///   is out of range or already [`MAX_GENERATION`], or `acc` does not belong to
///   `bundle` (another account, or a stale account key).
/// - [`CoreError::WeakKdfParams`] if the bundle's KDF parameters are outside
///   the accepted range.
///
/// # Panics
///
/// Panics if the OS random number generator is unavailable.
pub fn rotate_account_key(
    acc: &UnlockedAccount,
    bundle: &AccountBundle,
    password: &str,
) -> Result<(AccountBundle, UnlockedAccount, SecretKey32), CoreError> {
    let current = open_current(acc, bundle, password)?;
    let (new_bundle, new_acc) = seal_under(
        current.keys,
        AccountBundle {
            generation: current.next_generation,
            recovery_wrapped_account_key: None,
            ..bundle.clone()
        },
        SecretKey32::random(),
    );
    Ok((new_bundle, new_acc, current.account_key))
}

/// Replaces the master password **and** the account key in one step: what to do
/// after a theft, or when the password has leaked.
///
/// Returns only the final bundle and account, and the **old** account key, to
/// re-encrypt the items with (see
/// [`reencrypt_item`](crate::vault::reencrypt_item)). No bundle with the new
/// password and the old key, or the reverse, ever leaves this function, so none
/// can be published by mistake and served back later (see the module
/// documentation).
///
/// `password` is the current master password, `new_password` the next one; a new
/// salt is drawn, so the device-list root changes and has to be rotated
/// (`DeviceList::rotate_root`, with the roots that [`devlist_root`] gives for the
/// old password and bundle and for the new ones). As with
/// [`rotate_account_key`], the recovery key is **removed**: call
/// [`add_recovery_key`] with what this returns to issue a new code.
///
/// What the old password and an old bundle open stays open: data that was
/// already copied cannot be taken back.
///
/// `acc` must come from `bundle` (see the module documentation).
///
/// # Errors
///
/// - [`CoreError::WrongPassword`] if `password` does not unlock `bundle`.
/// - [`CoreError::Malformed`] if the bundle version is not `2`, its generation
///   is out of range or already [`MAX_GENERATION`], or `acc` does not belong to
///   `bundle` (another account, or a stale account key).
/// - [`CoreError::WeakKdfParams`] if `kdf`, or the bundle's own parameters, are
///   outside the accepted range.
///
/// # Panics
///
/// Panics if the OS random number generator is unavailable.
pub fn change_password_and_rotate_key(
    acc: &UnlockedAccount,
    bundle: &AccountBundle,
    password: &str,
    new_password: &str,
    kdf: KdfParams,
) -> Result<(AccountBundle, UnlockedAccount, SecretKey32), CoreError> {
    kdf.validate()?;
    let current = open_current(acc, bundle, password)?;
    let (new_bundle, new_acc) = seal_account(
        bundle.account_id,
        current.next_generation,
        SecretKey32::random(),
        new_password,
        kdf,
        None,
    )?;
    Ok((new_bundle, new_acc, current.account_key))
}

/// Seals the seed of `device` under the account key, to be stored on that device
/// (see the module documentation). Its [`DeviceId`] is stored next to it.
///
/// # Panics
///
/// Panics if the OS random number generator is unavailable.
pub fn seal_device_seed(acc: &UnlockedAccount, device: &DeviceIdentity) -> Vec<u8> {
    let aad = device_seed_aad(acc, &device.public().id());
    seal(&acc.account_key, device.seed().as_slice(), &aad)
}

/// Opens a seed sealed by [`seal_device_seed`] for the device `id`.
///
/// # Errors
///
/// - [`CoreError::Decrypt`] if it was altered, or sealed under another account
///   key, for another account or for another device.
/// - [`CoreError::Malformed`] if it is not a valid envelope, or does not hold the
///   32-byte seed of the device `id`.
pub fn open_device_seed(
    acc: &UnlockedAccount,
    id: &DeviceId,
    sealed: &[u8],
) -> Result<DeviceIdentity, CoreError> {
    let malformed = || CoreError::Malformed("device seed does not match its device".into());
    let bytes = open(&acc.account_key, sealed, &device_seed_aad(acc, id))?;
    if bytes.len() != 32 {
        return Err(malformed());
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&bytes);
    let device = DeviceIdentity::from_seed(seed);
    if device.public().id() != *id {
        return Err(malformed());
    }
    Ok(device)
}

/// How a received bundle relates to the one a client knows (see
/// [`compare_bundles`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BundleAge {
    /// It comes before the known one: a rollback, or a server that is behind.
    /// Do not use it.
    Older,
    /// It is the known one.
    Same,
    /// It says that it comes after the known one. Only [`unlock`] tells whether
    /// that is authentic.
    Newer,
    /// Another bundle with the same generation: two devices changed the account
    /// at the same time, or somebody altered the bundle. Do not pick one
    /// silently: tell the user.
    Fork,
}

/// Tells whether `received` is older than, the same as, or newer than `known`,
/// the last bundle this client accepted.
///
/// Neither bundle is authenticated here. Adopt a [`BundleAge::Newer`] one only
/// after [`unlock`] has opened it. Whoever knows the master password can make a
/// bundle of any generation, so this detects a server that serves old data, not
/// a thief of the password.
///
/// # Errors
///
/// [`CoreError::Malformed`] if the bundles are of different accounts, or one of
/// them has another version than `2` or a generation out of range.
pub fn compare_bundles(
    known: &AccountBundle,
    received: &AccountBundle,
) -> Result<BundleAge, CoreError> {
    check_bundle(known)?;
    check_bundle(received)?;
    if known.account_id != received.account_id {
        return Err(CoreError::Malformed(
            "bundles belong to different accounts".into(),
        ));
    }
    Ok(match received.generation.cmp(&known.generation) {
        Ordering::Less => BundleAge::Older,
        Ordering::Greater => BundleAge::Newer,
        Ordering::Equal if received == known => BundleAge::Same,
        Ordering::Equal => BundleAge::Fork,
    })
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

/// The version and the generation of a bundle are ones this code handles.
fn check_bundle(bundle: &AccountBundle) -> Result<(), CoreError> {
    if bundle.version != BUNDLE_VERSION {
        return Err(CoreError::Malformed(
            "unsupported account bundle version".into(),
        ));
    }
    if !(1..=MAX_GENERATION).contains(&bundle.generation) {
        return Err(CoreError::Malformed(
            "account bundle generation is out of range".into(),
        ));
    }
    Ok(())
}

/// The generation of the bundle that follows `bundle`, which has passed
/// [`check_bundle`]. Only [`recover`] calls this on a generation that is not
/// authenticated.
fn next_generation(bundle: &AccountBundle) -> Result<u64, CoreError> {
    if bundle.generation == MAX_GENERATION {
        return Err(CoreError::Malformed(
            "account bundle has reached its last generation".into(),
        ));
    }
    Ok(bundle.generation + 1)
}

/// `bundle` is valid, and `acc` holds the account key that it wraps.
pub(crate) fn check_same_account(
    acc: &UnlockedAccount,
    bundle: &AccountBundle,
) -> Result<(), CoreError> {
    check_bundle(bundle)?;
    if acc.account_id != bundle.account_id {
        return Err(CoreError::Malformed(
            "unlocked account does not belong to this bundle".into(),
        ));
    }
    if account_key_id(&acc.account_key) != bundle.account_key_id {
        return Err(CoreError::Malformed(
            "unlocked account is out of date for this bundle".into(),
        ));
    }
    Ok(())
}

/// What [`open_current`] finds in a bundle.
struct Current {
    keys: SubKeys,
    account_key: SecretKey32,
    next_generation: u64,
}

/// The start of every operation that makes a new bundle, except [`recover`]:
/// opens the password wrap of `bundle`, which authenticates its fields, and only
/// then reads its generation.
fn open_current(
    acc: &UnlockedAccount,
    bundle: &AccountBundle,
    password: &str,
) -> Result<Current, CoreError> {
    check_same_account(acc, bundle)?;
    let keys = derive_keys(password, &bundle.salt, &bundle.kdf)?;
    let account_key = open_password_wrap(&keys.wrap_key, bundle)?;
    Ok(Current {
        keys,
        account_key,
        next_generation: next_generation(bundle)?,
    })
}

/// The public identifier of an account key: the first 16 bytes of its HKDF
/// output under a label of its own.
fn account_key_id(key: &SecretKey32) -> [u8; 16] {
    let mut id = [0u8; 16];
    id.copy_from_slice(&hkdf32(key.expose(), KEY_ID_INFO).expose()[..16]);
    id
}

/// Builds a bundle (fresh salt) wrapping `account_key` under `password`.
fn seal_account(
    account_id: Uuid,
    generation: u64,
    account_key: SecretKey32,
    password: &str,
    kdf: KdfParams,
    recovery_wrapped_account_key: Option<Vec<u8>>,
) -> Result<(AccountBundle, UnlockedAccount), CoreError> {
    let salt = random_salt();
    let keys = derive_keys(password, &salt, &kdf)?;
    let bundle = AccountBundle {
        version: BUNDLE_VERSION,
        account_id,
        generation,
        account_key_id: [0; 16],
        salt,
        kdf,
        wrapped_account_key: Vec::new(),
        recovery_wrapped_account_key,
    };
    Ok(seal_under(keys, bundle, account_key))
}

/// Puts `account_key` in `bundle`: sets its identifier and its password wrap,
/// under the keys derived from the bundle's salt. The other fields have to be
/// final: the wrap is bound to some of them.
fn seal_under(
    SubKeys { wrap_key, auth_key }: SubKeys,
    mut bundle: AccountBundle,
    account_key: SecretKey32,
) -> (AccountBundle, UnlockedAccount) {
    bundle.account_key_id = account_key_id(&account_key);
    bundle.wrapped_account_key = seal(&wrap_key, account_key.expose(), &account_aad(&bundle));
    let acc = UnlockedAccount {
        account_id: bundle.account_id,
        account_key,
        auth_key,
    };
    (bundle, acc)
}

/// Password to sub-keys; the intermediate master key is wiped on return.
fn derive_keys(password: &str, salt: &[u8; 32], kdf: &KdfParams) -> Result<SubKeys, CoreError> {
    let master = derive_master_key(password, salt, kdf)?;
    Ok(derive_subkeys(&master))
}

/// Opens a wrapped account key. An authentication failure means the key
/// (password or recovery code) is wrong, so it is reported as such. The key
/// inside must be the one that `key_id` names.
fn unwrap_account_key(
    wrap_key: &SecretKey32,
    envelope: &[u8],
    aad: &[u8],
    key_id: &[u8; 16],
) -> Result<SecretKey32, CoreError> {
    let plaintext = open(wrap_key, envelope, aad).map_err(|err| match err {
        CoreError::Decrypt => CoreError::WrongPassword,
        other => other,
    })?;
    let bytes: &[u8; 32] = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| CoreError::Malformed("account key has the wrong length".into()))?;
    let key = duplicate_bytes(bytes);
    if account_key_id(&key) != *key_id {
        return Err(CoreError::Malformed(
            "account key does not match its identifier".into(),
        ));
    }
    Ok(key)
}

/// Opens the password wrap of `bundle`.
fn open_password_wrap(
    wrap_key: &SecretKey32,
    bundle: &AccountBundle,
) -> Result<SecretKey32, CoreError> {
    unwrap_account_key(
        wrap_key,
        &bundle.wrapped_account_key,
        &account_aad(bundle),
        &bundle.account_key_id,
    )
}

/// A key from its bytes, written straight into it without a by-value temporary.
fn duplicate_bytes(bytes: &[u8; 32]) -> SecretKey32 {
    let mut key = SecretKey32::zeroed();
    key.as_mut_bytes().copy_from_slice(bytes);
    key
}

/// `b"sanctum/v2/account" || account_id || account_key_id || generation`.
fn account_aad(bundle: &AccountBundle) -> Vec<u8> {
    [
        ACCOUNT_AAD,
        bundle.account_id.as_bytes(),
        &bundle.account_key_id,
        &bundle.generation.to_be_bytes(),
    ]
    .concat()
}

/// `b"sanctum/v2/account-recovery" || account_id || account_key_id`. Not the
/// generation: this wrap could not follow it (see the module documentation).
fn recovery_aad(bundle: &AccountBundle) -> Vec<u8> {
    [
        RECOVERY_AAD,
        bundle.account_id.as_bytes(),
        &bundle.account_key_id,
    ]
    .concat()
}

/// `b"sanctum/v2/device-seed" || account_id || device_id`.
fn device_seed_aad(acc: &UnlockedAccount, id: &DeviceId) -> Vec<u8> {
    [DEVICE_SEED_AAD, acc.account_id.as_bytes(), &id.0].concat()
}

pub(crate) fn random_salt() -> [u8; 32] {
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).expect("OS random number generator unavailable");
    salt
}

/// A random (version 4) UUID, built from the same CSPRNG as everything else
/// rather than through the `uuid` crate's own random source.
fn random_account_id() -> Uuid {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("OS random number generator unavailable");
    uuid::Builder::from_random_bytes(bytes).into_uuid()
}

// ---------------------------------------------------------------------------
// Recovery code encoding: Crockford base32, 32 bytes -> 52 symbols in groups of 4
// ---------------------------------------------------------------------------

/// Crockford's alphabet: no `I`, `L`, `O`, `U`.
const CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// 32 bytes = 256 bits = 51 symbols + 1 bit, padded with zero bits to 52 symbols.
const CODE_SYMBOLS: usize = 52;
const CODE_GROUP: usize = 4;

fn encode_recovery_code(bytes: &[u8; 32]) -> Zeroizing<String> {
    // Capacity for the whole code so that it is never reallocated (which would
    // leave an unwiped copy behind).
    let mut code = Zeroizing::new(String::with_capacity(
        CODE_SYMBOLS + CODE_SYMBOLS / CODE_GROUP - 1,
    ));
    let (mut buffer, mut bits, mut symbols) = (0u32, 0u32, 0usize);
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            push_symbol(&mut code, symbols, buffer >> bits);
            symbols += 1;
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        push_symbol(&mut code, symbols, buffer << (5 - bits));
        symbols += 1;
    }
    debug_assert_eq!(symbols, CODE_SYMBOLS);
    code
}

fn push_symbol(code: &mut String, index: usize, value: u32) {
    if index > 0 && index.is_multiple_of(CODE_GROUP) {
        code.push('-');
    }
    code.push(char::from(CODE_ALPHABET[(value & 31) as usize]));
}

/// Parses a recovery code; `None` for anything that is not exactly one.
///
/// Case-insensitive; `-` and whitespace are skipped; `O` is `0`, `I` and `L`
/// are `1`. The 4 padding bits must be zero, so every code has a single
/// accepted spelling (modulo the above).
fn decode_recovery_code(code: &str) -> Option<SecretKey32> {
    let mut key = SecretKey32::zeroed();
    let out = key.as_mut_bytes();
    let (mut buffer, mut bits, mut symbols, mut written) = (0u32, 0u32, 0usize, 0usize);
    for ch in code.chars() {
        if ch == '-' || ch.is_whitespace() {
            continue;
        }
        symbols += 1;
        if symbols > CODE_SYMBOLS {
            return None;
        }
        buffer = (buffer << 5) | symbol_value(ch)?;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            // `buffer < 1 << (bits + 8)` here, so the shift leaves a byte.
            *out.get_mut(written)? = (buffer >> bits) as u8;
            written += 1;
            buffer &= (1 << bits) - 1;
        }
    }
    (symbols == CODE_SYMBOLS && buffer == 0).then_some(key)
}

fn symbol_value(ch: char) -> Option<u32> {
    let symbol = match ch.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        other => other,
    };
    let index = CODE_ALPHABET
        .iter()
        .position(|&candidate| char::from(candidate) == symbol)?;
    u32::try_from(index).ok()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn code_known_answers() {
        // Independent computation (big-integer base32, zero-padded to 260 bits).
        let sequential: [u8; 32] = core::array::from_fn(|i| i as u8);
        assert_eq!(
            encode_recovery_code(&sequential).as_str(),
            "000G-40R4-0M30-E209-185G-R38E-1W81-24GK-2GAH-C5RR-34D1-P70X-3RFG"
        );
        assert_eq!(
            encode_recovery_code(&[0u8; 32]).as_str(),
            "0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000"
        );
        assert_eq!(
            encode_recovery_code(&[0xFF; 32]).as_str(),
            "ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZG"
        );
        assert_eq!(
            encode_recovery_code(&[0xA5; 32]).as_str(),
            "MPJT-B9D5-MPJT-B9D5-MPJT-B9D5-MPJT-B9D5-MPJT-B9D5-MPJT-B9D5-MPJG"
        );
    }

    #[test]
    fn code_decodes_known_answer() {
        let key = decode_recovery_code(
            "000g 40r4 0m30 e209 185g r38e 1w81 24gk 2gah c5rr 34d1 p70x 3rfg",
        )
        .expect("valid code");
        let sequential: [u8; 32] = core::array::from_fn(|i| i as u8);
        assert_eq!(key.expose(), &sequential);
    }

    #[test]
    fn recovery_wrap_key_known_answer() {
        // HKDF-SHA-512(ikm = 00 01 .. 1f, no salt, info = "sanctum/v2/recovery"), computed with
        // Python's hmac and hashlib.
        let wrap_key = "aa3f7bd44ec6ca98dc811c1b03d29a3ccfdb9af357c2570948faac5ddf9ac008";
        let wrap_key: [u8; 32] =
            core::array::from_fn(|i| u8::from_str_radix(&wrap_key[2 * i..2 * i + 2], 16).unwrap());
        let wrap_key = SecretKey32::from_bytes(wrap_key);
        let code_bytes: [u8; 32] = core::array::from_fn(|i| i as u8);

        // `recover` opens a wrap made under that key.
        let account_key = SecretKey32::from_bytes([9; 32]);
        let (mut bundle, account) = create_account("pw", KdfParams::MIN).unwrap();
        let mut other = bundle.clone();
        other.account_key_id = account_key_id(&account_key);
        other.recovery_wrapped_account_key =
            Some(seal(&wrap_key, account_key.expose(), &recovery_aad(&other)));
        let code = encode_recovery_code(&code_bytes);
        let (_, recovered) = recover(&code, &other, None, "new", KdfParams::MIN).unwrap();
        assert!(*recovered.account_key() == account_key);

        // And `add_recovery_key` uses the same derivation, with the bytes of its own code.
        let code = add_recovery_key(&account, &mut bundle, "pw").unwrap();
        let (_, recovered) = recover(&code, &bundle, None, "new", KdfParams::MIN).unwrap();
        assert!(recovered.account_key() == account.account_key());
    }

    #[test]
    fn account_key_id_known_answer() {
        // The first 16 bytes of HKDF-SHA-512(ikm = 00 01 .. 1f, no salt, info =
        // "sanctum/v2/account-key-id"), computed with Python's hmac and hashlib.
        let key = SecretKey32::from_bytes(core::array::from_fn(|i| i as u8));
        let id: String = account_key_id(&key)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(id, "e3d0b0b45a165a1a48a3f1526baf7730");
    }

    #[test]
    fn code_decoding_is_strict() {
        let zeros = "0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000";
        let zero_key = decode_recovery_code(zeros).expect("valid code");
        assert_eq!(zero_key.expose(), &[0u8; 32]);

        // Crockford: O reads as 0, I and L as 1.
        let rest = &zeros[4..];
        let o_for_zero = decode_recovery_code(&format!("OOOO{rest}")).expect("O is 0");
        assert!(o_for_zero == zero_key);
        let one = decode_recovery_code(&format!("1000{rest}")).expect("1");
        assert_eq!(one.expose()[0], 0x08);
        for spelling in ["I000", "i000", "L000", "l000"] {
            let key = decode_recovery_code(&format!("{spelling}{rest}")).expect("I/L is 1");
            assert!(key == one, "{spelling}");
        }

        // The last symbol carries 4 padding bits, which must be zero.
        assert!(decode_recovery_code(&format!("{}1", &zeros[..zeros.len() - 1])).is_none());

        // Wrong length, characters outside the alphabet.
        assert!(decode_recovery_code("").is_none());
        assert!(decode_recovery_code(&zeros[..zeros.len() - 1]).is_none());
        assert!(decode_recovery_code(&format!("{zeros}0")).is_none());
        assert!(decode_recovery_code(&zeros.replace("0000", "U000")).is_none());
        assert!(decode_recovery_code(&"-".repeat(10_000)).is_none());
    }

    proptest! {
        #[test]
        fn code_roundtrip(bytes in any::<[u8; 32]>()) {
            let code = encode_recovery_code(&bytes);
            prop_assert_eq!(code.len(), CODE_SYMBOLS + 12);
            let decoded = decode_recovery_code(&code).expect("own encoding decodes");
            prop_assert_eq!(decoded.expose(), &bytes);
            // Spelling variants decode to the same key.
            let sloppy = code.to_lowercase().replace('-', " ");
            let decoded = decode_recovery_code(&sloppy).expect("sloppy spelling decodes");
            prop_assert_eq!(decoded.expose(), &bytes);
        }
    }
}
