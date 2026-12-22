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
//! holds no secret, only the salt, the KDF parameters and the two wrapped
//! copies of the account key. Both wraps are bound to `account_id` through the
//! AEAD associated data, so a wrap cannot be moved to another account:
//!
//! - `wrapped_account_key`: AAD `b"sanctum/v2/account" || account_id`
//! - `recovery_wrapped_account_key`: AAD `b"sanctum/v2/account-recovery" || account_id`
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
//! # Preconditions shared by the functions taking an [`UnlockedAccount`]
//!
//! The `acc` argument must be the account obtained from the *same* `bundle`
//! (through [`create_account`], [`unlock`], [`change_password`], [`recover`]
//! or [`rotate_account_key`]). The account id is checked; the key itself can
//! only be checked where the password is at hand ([`rotate_account_key`]).
//! Keep `acc` and `bundle` in step: always replace both by the pair a function
//! returns.

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::aead::{open, seal};
use crate::identity::DeviceIdentity;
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

/// Everything needed to unlock an account, in a form that can be stored and
/// synchronized freely: it contains no secret.
///
/// In JSON, `salt` and the wrapped keys are URL-safe base64 without padding,
/// and `account_id` is the hyphenated UUID string.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct AccountBundle {
    /// Format version; always `2`.
    pub version: u8,
    /// Identifier of the account, bound into both wraps.
    pub account_id: Uuid,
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
    seal_account(account_id, SecretKey32::random(), password, kdf, None)
}

/// Unlocks an account with its master password.
///
/// # Errors
///
/// - [`CoreError::Malformed`] if the bundle version is not `2`, the wrapped key
///   is not a valid envelope, or it does not hold a 32-byte key.
/// - [`CoreError::WeakKdfParams`] if the bundle's KDF parameters are outside
///   the accepted range.
/// - [`CoreError::WrongPassword`] if the password is wrong, or the bundle was
///   tampered with (including a changed `account_id`): the two cannot be told
///   apart.
pub fn unlock(password: &str, bundle: &AccountBundle) -> Result<UnlockedAccount, CoreError> {
    check_version(bundle)?;
    let SubKeys { wrap_key, auth_key } = derive_keys(password, &bundle.salt, &bundle.kdf)?;
    let account_key = unwrap_account_key(
        &wrap_key,
        &bundle.wrapped_account_key,
        &account_aad(&bundle.account_id),
    )?;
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
/// The salt is new at every [`change_password`] and [`recover`], so the root
/// changes with them. After a password change, the user rotates the device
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
/// - [`CoreError::Malformed`] if the bundle version is not `2`, the wrapped key
///   is not a valid envelope, or it does not hold a 32-byte key.
/// - [`CoreError::WeakKdfParams`] if the bundle's KDF parameters are outside
///   the accepted range.
/// - [`CoreError::WrongPassword`] if the password is wrong, or the bundle was
///   tampered with (the two cannot be told apart).
pub fn devlist_root(password: &str, bundle: &AccountBundle) -> Result<DeviceIdentity, CoreError> {
    check_version(bundle)?;
    let master = derive_master_key(password, &bundle.salt, &bundle.kdf)?;
    let SubKeys { wrap_key, .. } = derive_subkeys(&master);
    // Only the proof matters: the account key is wiped as soon as it is dropped.
    let _account_key = unwrap_account_key(
        &wrap_key,
        &bundle.wrapped_account_key,
        &account_aad(&bundle.account_id),
    )?;
    Ok(DeviceIdentity::from_seed(devlist_root_seed(&master)))
}

/// Replaces the master password, keeping the account key.
///
/// A new random salt is drawn and the account key is wrapped again under
/// `new_password` with `kdf`. The account key does not change, so the vault
/// stays as it is and an existing recovery key stays valid. The returned
/// account has a new `auth_key` (it follows the password).
///
/// `acc` must come from `bundle` (see the module documentation).
///
/// # Errors
///
/// - [`CoreError::WeakKdfParams`] if `kdf` is outside the accepted range.
/// - [`CoreError::Malformed`] if the bundle version is not `2` or `acc` does
///   not belong to `bundle`.
///
/// # Panics
///
/// Panics if the OS random number generator is unavailable.
pub fn change_password(
    acc: &UnlockedAccount,
    bundle: &AccountBundle,
    new_password: &str,
    kdf: KdfParams,
) -> Result<(AccountBundle, UnlockedAccount), CoreError> {
    check_version(bundle)?;
    check_same_account(acc, bundle)?;
    kdf.validate()?;
    seal_account(
        bundle.account_id,
        duplicate(&acc.account_key),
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
/// `acc` must come from `bundle` (see the module documentation).
///
/// # Panics
///
/// - Panics if the OS random number generator is unavailable.
/// - In debug builds, panics if `acc` does not belong to `bundle` (different
///   `account_id`): this function cannot report an error, and the mismatch is a
///   programming error, not external input.
pub fn add_recovery_key(acc: &UnlockedAccount, bundle: &mut AccountBundle) -> Zeroizing<String> {
    debug_assert_eq!(
        acc.account_id, bundle.account_id,
        "unlocked account does not belong to this bundle"
    );
    let code_bytes = SecretKey32::random();
    let wrap_key = hkdf32(code_bytes.expose(), RECOVERY_INFO);
    bundle.recovery_wrapped_account_key = Some(seal(
        &wrap_key,
        acc.account_key.expose(),
        &recovery_aad(&bundle.account_id),
    ));
    encode_recovery_code(code_bytes.expose())
}

/// Regains access to the account with the recovery code, and sets a new
/// master password.
///
/// The code is read case-insensitively; `-` and whitespace are ignored, `O`
/// reads as `0` and `I`/`L` as `1` (Crockford). A new salt is drawn. The
/// account key is unchanged, so the vault stays as it is and the same recovery
/// code keeps working.
///
/// # Errors
///
/// - [`CoreError::WrongPassword`] if the code is not a well-formed recovery
///   code (bad character, wrong length) or does not unlock this account. The
///   two cases are deliberately not told apart.
/// - [`CoreError::Malformed`] if the bundle version is not `2`, the bundle has
///   no recovery key, or the stored wrap is not a valid envelope holding a
///   32-byte key.
/// - [`CoreError::WeakKdfParams`] if `kdf` is outside the accepted range.
///
/// # Panics
///
/// Panics if the OS random number generator is unavailable.
pub fn recover(
    code: &str,
    bundle: &AccountBundle,
    new_password: &str,
    kdf: KdfParams,
) -> Result<(AccountBundle, UnlockedAccount), CoreError> {
    check_version(bundle)?;
    kdf.validate()?;
    let envelope = bundle
        .recovery_wrapped_account_key
        .as_deref()
        .ok_or_else(|| CoreError::Malformed("account has no recovery key".into()))?;
    let code_bytes = decode_recovery_code(code).ok_or(CoreError::WrongPassword)?;
    let wrap_key = hkdf32(code_bytes.expose(), RECOVERY_INFO);
    let account_key = unwrap_account_key(&wrap_key, envelope, &recovery_aad(&bundle.account_id))?;
    seal_account(
        bundle.account_id,
        account_key,
        new_password,
        kdf,
        bundle.recovery_wrapped_account_key.clone(),
    )
}

/// Replaces the account key by a new random one.
///
/// Meant for when the account key itself may have been exposed. The password,
/// salt and KDF parameters are kept (`password` is checked against the bundle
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
/// - [`CoreError::Malformed`] if the bundle version is not `2`, or `acc` does
///   not match `bundle` (other account, or a stale account key).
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
    check_version(bundle)?;
    check_same_account(acc, bundle)?;
    let SubKeys { wrap_key, auth_key } = derive_keys(password, &bundle.salt, &bundle.kdf)?;
    let old_key = unwrap_account_key(
        &wrap_key,
        &bundle.wrapped_account_key,
        &account_aad(&bundle.account_id),
    )?;
    if old_key != acc.account_key {
        return Err(CoreError::Malformed(
            "unlocked account is out of date for this bundle".into(),
        ));
    }

    let new_key = SecretKey32::random();
    let new_bundle = AccountBundle {
        version: BUNDLE_VERSION,
        account_id: bundle.account_id,
        salt: bundle.salt,
        kdf: bundle.kdf,
        wrapped_account_key: seal(
            &wrap_key,
            new_key.expose(),
            &account_aad(&bundle.account_id),
        ),
        recovery_wrapped_account_key: None,
    };
    let new_acc = UnlockedAccount {
        account_id: bundle.account_id,
        account_key: new_key,
        auth_key,
    };
    Ok((new_bundle, new_acc, old_key))
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

fn check_version(bundle: &AccountBundle) -> Result<(), CoreError> {
    if bundle.version == BUNDLE_VERSION {
        Ok(())
    } else {
        Err(CoreError::Malformed(
            "unsupported account bundle version".into(),
        ))
    }
}

fn check_same_account(acc: &UnlockedAccount, bundle: &AccountBundle) -> Result<(), CoreError> {
    if acc.account_id == bundle.account_id {
        Ok(())
    } else {
        Err(CoreError::Malformed(
            "unlocked account does not belong to this bundle".into(),
        ))
    }
}

/// Builds a bundle (fresh salt) wrapping `account_key` under `password`.
fn seal_account(
    account_id: Uuid,
    account_key: SecretKey32,
    password: &str,
    kdf: KdfParams,
    recovery_wrapped_account_key: Option<Vec<u8>>,
) -> Result<(AccountBundle, UnlockedAccount), CoreError> {
    let salt = random_salt();
    let SubKeys { wrap_key, auth_key } = derive_keys(password, &salt, &kdf)?;
    let bundle = AccountBundle {
        version: BUNDLE_VERSION,
        account_id,
        salt,
        kdf,
        wrapped_account_key: seal(&wrap_key, account_key.expose(), &account_aad(&account_id)),
        recovery_wrapped_account_key,
    };
    let acc = UnlockedAccount {
        account_id,
        account_key,
        auth_key,
    };
    Ok((bundle, acc))
}

/// Password to sub-keys; the intermediate master key is wiped on return.
fn derive_keys(password: &str, salt: &[u8; 32], kdf: &KdfParams) -> Result<SubKeys, CoreError> {
    let master = derive_master_key(password, salt, kdf)?;
    Ok(derive_subkeys(&master))
}

/// Opens a wrapped account key. An authentication failure means the key
/// (password or recovery code) is wrong, so it is reported as such.
fn unwrap_account_key(
    wrap_key: &SecretKey32,
    envelope: &[u8],
    aad: &[u8],
) -> Result<SecretKey32, CoreError> {
    let plaintext = open(wrap_key, envelope, aad).map_err(|err| match err {
        CoreError::Decrypt => CoreError::WrongPassword,
        other => other,
    })?;
    let bytes: &[u8; 32] = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| CoreError::Malformed("account key has the wrong length".into()))?;
    Ok(duplicate_bytes(bytes))
}

/// Explicit copy of a key (`SecretKey32` is deliberately not `Clone`), written
/// straight into the new key without a by-value temporary.
fn duplicate(key: &SecretKey32) -> SecretKey32 {
    duplicate_bytes(key.expose())
}

fn duplicate_bytes(bytes: &[u8; 32]) -> SecretKey32 {
    let mut key = SecretKey32::zeroed();
    key.as_mut_bytes().copy_from_slice(bytes);
    key
}

fn account_aad(account_id: &Uuid) -> Vec<u8> {
    [ACCOUNT_AAD, account_id.as_bytes()].concat()
}

fn recovery_aad(account_id: &Uuid) -> Vec<u8> {
    [RECOVERY_AAD, account_id.as_bytes()].concat()
}

fn random_salt() -> [u8; 32] {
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
        bundle.recovery_wrapped_account_key = Some(seal(
            &wrap_key,
            account_key.expose(),
            &recovery_aad(&bundle.account_id),
        ));
        let code = encode_recovery_code(&code_bytes);
        let (_, recovered) = recover(&code, &bundle, "new", KdfParams::MIN).unwrap();
        assert!(*recovered.account_key() == account_key);

        // And `add_recovery_key` uses the same derivation, with the bytes of its own code.
        let code = add_recovery_key(&account, &mut bundle);
        let (_, recovered) = recover(&code, &bundle, "new", KdfParams::MIN).unwrap();
        assert!(recovered.account_key() == account.account_key());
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
