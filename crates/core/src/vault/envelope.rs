//! Per-item encryption envelope.
//!
//! Every item is encrypted under its own random 256-bit **item key**; the item
//! key is in turn wrapped under the account key:
//!
//! ```text
//! account_key ──seal──▶ wrapped_item_key   AAD: b"sanctum/v2/itemkey" || id
//! item_key    ──seal──▶ blob               AAD: b"sanctum/v2/item" || id || hlc
//!                                               || prev_marker || deleted_byte
//!                       (blob plaintext = the item as JSON)
//! ```
//!
//! `id` is the item's 16 UUID bytes and `hlc` is [`Hlc::to_bytes`] (28 bytes).
//! `prev_marker` is `0x00` when the item has no previous version, else `0x01`
//! followed by the previous `hlc` (28 bytes). `deleted_byte` is `0x00` for a
//! live item and `0x01` for a tombstone. So the AADs are exactly:
//!
//! - key: `b"sanctum/v2/itemkey" || id` (34 bytes)
//! - blob: `b"sanctum/v2/item" || id || hlc || 0x00 || 0x00` (61 bytes) or
//!   `... || hlc || 0x01 || prev_hlc || 0x00` (89 bytes) for a live item, with
//!   a final `0x01` for a tombstone
//!
//! What the bindings buy:
//!
//! - A blob or a wrapped key cannot be moved onto another item: both are bound
//!   to the item id.
//! - A blob cannot be replayed under a newer (or any other) timestamp: it is
//!   bound to the `hlc` it was written with, so an old version cannot be
//!   passed off as the latest one.
//! - The lineage (`prev_hlc`) cannot be rewritten, erased or invented by
//!   whoever stores the data: it is part of the AAD, so faking or hiding a
//!   conflict fails authentication.
//! - A live item cannot be declared deleted, nor a tombstone declared live:
//!   `deleted` is part of the AAD too.
//! - Rotating the account key re-encrypts every item as a *new version*
//!   ([`reencrypt_item`]): fresh item key, fresh blob, a newer `hlc`.
//!
//! # Tombstones
//!
//! A deleted item is a *tombstone* ([`tombstone`]): it keeps its id and
//! timestamps (so the deletion synchronizes) but holds no content and no item
//! key. Its blob seals an **empty** plaintext under a *tombstone key*,
//! `HKDF(account_key, "sanctum/v2/tombstone")`, with the AAD above. Only a
//! holder of the account key can therefore produce a valid tombstone, so a
//! server cannot delete items by forging deletions; [`verify_item`] checks
//! this for live items and tombstones alike, without decrypting any content.
//! Rotating the account key replaces the tombstone by a new one, sealed under
//! the new key ([`reencrypt_item`]).

use std::io;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::model::{Icon, Item, MAX_CUSTOM_ICON_BYTES};
use crate::aead::{open, seal};
use crate::kdf::hkdf32;
use crate::sync::hlc::Hlc;
use crate::{CoreError, SecretKey32};

const BLOB_AAD_PREFIX: &[u8] = b"sanctum/v2/item";
const KEY_AAD_PREFIX: &[u8] = b"sanctum/v2/itemkey";
const TOMBSTONE_KEY_INFO: &[u8] = b"sanctum/v2/tombstone";

/// An encrypted vault item, as stored and synchronized.
///
/// In JSON, `wrapped_item_key` and `blob` are base64url strings.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct EncryptedItem {
    pub id: Uuid,
    /// Timestamp of this version.
    pub hlc: Hlc,
    /// Timestamp of the version this one replaced, if any. Authenticated (part
    /// of the blob's AAD).
    pub prev_hlc: Option<Hlc>,
    /// `true` for a tombstone. Authenticated (part of the blob's AAD).
    pub deleted: bool,
    /// The item key, wrapped under the account key. Empty for a tombstone.
    #[serde(with = "crate::encoding::base64_bytes")]
    pub wrapped_item_key: Vec<u8>,
    /// The item as JSON, sealed under the item key; for a tombstone, an empty
    /// plaintext sealed under the tombstone key.
    #[serde(with = "crate::encoding::base64_bytes")]
    pub blob: Vec<u8>,
}

/// Encrypts `item` under a fresh random item key, itself wrapped under
/// `account_key`.
///
/// The envelope takes its id from `item.id`.
///
/// # Errors
///
/// [`CoreError::Malformed`] if the item has a custom icon larger than
/// [`MAX_CUSTOM_ICON_BYTES`] (checked before anything is encrypted).
pub fn encrypt_item(
    account_key: &SecretKey32,
    item: &Item,
    hlc: Hlc,
    prev_hlc: Option<Hlc>,
) -> Result<EncryptedItem, CoreError> {
    if let Some(Icon::Custom { data, .. }) = &item.icon {
        if data.len() > MAX_CUSTOM_ICON_BYTES {
            return Err(CoreError::Malformed(
                "custom icon is larger than 64 KiB".into(),
            ));
        }
    }

    let json = item_to_json(item)?;
    let item_key = SecretKey32::random();
    let blob = seal(
        &item_key,
        &json,
        &blob_aad(&item.id, &hlc, prev_hlc.as_ref(), false),
    );
    let wrapped_item_key = seal(account_key, item_key.expose(), &key_aad(&item.id));

    Ok(EncryptedItem {
        id: item.id,
        hlc,
        prev_hlc,
        deleted: false,
        wrapped_item_key,
        blob,
    })
}

/// A tombstone: the record that item `id` was deleted at `hlc`.
///
/// It has no content and no item key (`wrapped_item_key` is empty). Its blob
/// is an empty plaintext sealed under a key derived from `account_key`, bound
/// to `id`, `hlc`, `prev_hlc` and `deleted = true`: without the account key
/// nobody can build one that [`verify_item`] accepts.
pub fn tombstone(
    account_key: &SecretKey32,
    id: Uuid,
    hlc: Hlc,
    prev_hlc: Option<Hlc>,
) -> EncryptedItem {
    EncryptedItem {
        id,
        hlc,
        prev_hlc,
        deleted: true,
        wrapped_item_key: Vec::new(),
        blob: seal(
            &tombstone_key(account_key),
            b"",
            &blob_aad(&id, &hlc, prev_hlc.as_ref(), true),
        ),
    }
}

/// Checks that `e` is authentic, without returning its content.
///
/// - A live item: its item key unwraps under `account_key` and its blob
///   authenticates (the plaintext is discarded).
/// - A tombstone: it has no wrapped key, and its blob authenticates under the
///   tombstone key with an empty plaintext.
///
/// Either way `id`, `hlc`, `prev_hlc` and `deleted` are all covered: changing
/// any of them, or fabricating the record without the account key, fails.
///
/// # Errors
///
/// - [`CoreError::Decrypt`] if authentication fails (this includes a forged
///   `deleted` flag on a live item), for a well-formed record: a structurally
///   broken blob (too short to be an envelope) gives `Malformed` before any
///   authentication can be attempted.
/// - [`CoreError::Malformed`] for a structural problem: an authentic tombstone
///   that carries a wrapped key (that field is not authenticated) or content,
///   a live item with a missing or truncated key or blob, a blob too short to
///   be an envelope.
pub fn verify_item(account_key: &SecretKey32, e: &EncryptedItem) -> Result<(), CoreError> {
    if e.deleted {
        // Authenticate first, so that a forged deletion of a well-formed record (a live item whose
        // flag was flipped, or a tombstone made without the key) is always reported as an
        // authentication failure, and the structural checks below only ever look at authentic data.
        // A structurally broken blob (too short to be an envelope) gives `Malformed` before any
        // authentication can be attempted.
        let content = open(&tombstone_key(account_key), &e.blob, &e.aad())?;
        if !content.is_empty() {
            return Err(CoreError::Malformed("tombstone carries content".into()));
        }
        if !e.wrapped_item_key.is_empty() {
            return Err(CoreError::Malformed("tombstone carries a key".into()));
        }
    } else {
        let item_key = unwrap_item_key(account_key, e)?;
        open(&item_key, &e.blob, &e.aad())?;
    }
    Ok(())
}

/// Decrypts an item.
///
/// # Errors
///
/// - [`CoreError::Malformed`] if `e` is a *genuine* tombstone (there is nothing
///   to decrypt: `Malformed("tombstone")`), if the unwrapped item key is not 32
///   bytes, if the decrypted content is not a valid item, or if the item
///   inside carries a different id than the envelope.
/// - [`CoreError::Decrypt`] if authentication fails: wrong account key, or a
///   blob or key that was altered, moved to another item, or given another
///   `hlc`, `prev_hlc` or `deleted` flag. A tombstone is authenticated before
///   it is reported as one, so a forged deletion of a well-formed record is a
///   `Decrypt` failure, never `Malformed("tombstone")`. (A structurally broken
///   blob, too short to be an envelope, gives `Malformed` before any
///   authentication can be attempted.)
pub fn decrypt_item(account_key: &SecretKey32, e: &EncryptedItem) -> Result<Item, CoreError> {
    if e.deleted {
        verify_item(account_key, e)?;
        return Err(CoreError::Malformed("tombstone".into()));
    }
    let item_key = unwrap_item_key(account_key, e)?;
    let json = open(&item_key, &e.blob, &e.aad())?;

    // A fixed message: serde_json errors can quote the offending value.
    let item: Item = serde_json::from_slice(&json)
        .map_err(|_| CoreError::Malformed("invalid item content".into()))?;
    if item.id != e.id {
        return Err(CoreError::Malformed(
            "item id does not match its envelope".into(),
        ));
    }
    Ok(item)
}

/// Re-encrypts `e` from the account key `old` to `new` (account key rotation),
/// as a **new version** of the item stamped `new_hlc`.
///
/// - A live item: decrypted under `old`, then encrypted again under `new` with
///   a *fresh* item key and a fresh blob, `prev_hlc = Some(e.hlc)`.
/// - A tombstone: checked under `old`, then replaced by a new tombstone sealed
///   under `new`, `prev_hlc = Some(e.hlc)`. A forged tombstone is refused
///   rather than blessed with the new key.
///
/// Why a new version, and not the same record with only its key re-wrapped:
///
/// - The old item keys are not carried over. A device that was revoked may
///   have kept them (or copies of the old wrapped keys); a blob that is still
///   encrypted under one of them would stay readable to it. Re-encrypting makes
///   the current blobs independent of everything the old account key ever
///   unlocked.
/// - No two authentic records share an `hlc`. A re-wrapped record would be a
///   twin of the original (same `hlc`, `prev_hlc` and `blob`, different
///   `wrapped_item_key`), and the merge could not tell which one is the
///   up-to-date one. A new version with a newer `hlc` simply wins everywhere.
///
/// `new_hlc` is expected to come from the device's clock (see
/// `sync::merge::edit_hlc`). The cost is that rotation rewrites every blob.
/// Versions in an item's history stay sealed under the old key; handling them
/// is up to the caller.
///
/// Rotating an item that is *in conflict* clears its conflict flag: the rotated
/// version follows `e` (`prev_hlc = Some(e.hlc)`), so the merge no longer sees
/// concurrent edits, and the losing version stays in the history only. Callers
/// must therefore surface and resolve conflicts *before* rotating, or the user
/// is no longer told about them.
///
/// # Errors
///
/// - [`CoreError::Decrypt`] if `old` does not unwrap the key, or the blob (or
///   tombstone) does not authenticate (for a well-formed record).
/// - [`CoreError::Malformed`] if the unwrapped key is not 32 bytes, the blob or
///   tombstone is structurally invalid, or the content is not a valid item (see
///   [`decrypt_item`]); also if `new_hlc` is not greater than `e.hlc`, which
///   would make a twin of `e` or a version that loses against it. This is
///   checked once `e` has authenticated.
pub fn reencrypt_item(
    old: &SecretKey32,
    new: &SecretKey32,
    e: &EncryptedItem,
    new_hlc: Hlc,
) -> Result<EncryptedItem, CoreError> {
    let not_newer = || CoreError::Malformed("new hlc must be greater than the current one".into());

    if e.deleted {
        verify_item(old, e)?;
        if new_hlc <= e.hlc {
            return Err(not_newer());
        }
        return Ok(tombstone(new, e.id, new_hlc, Some(e.hlc)));
    }
    let item = decrypt_item(old, e)?;
    if new_hlc <= e.hlc {
        return Err(not_newer());
    }
    encrypt_item(new, &item, new_hlc, Some(e.hlc))
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

/// The AAD of every blob, live or tombstone, for sealing and opening alike:
/// `b"sanctum/v2/item" || id || hlc || prev_marker || deleted_byte`, where
/// `prev_marker` is `0x00` without a previous hlc, else `0x01 || prev_hlc`, and
/// `deleted_byte` is `0x00` (live) or `0x01` (tombstone).
fn blob_aad(id: &Uuid, hlc: &Hlc, prev_hlc: Option<&Hlc>, deleted: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(BLOB_AAD_PREFIX.len() + 16 + Hlc::ENCODED_LEN * 2 + 2);
    aad.extend_from_slice(BLOB_AAD_PREFIX);
    aad.extend_from_slice(id.as_bytes());
    aad.extend_from_slice(&hlc.to_bytes());
    match prev_hlc {
        None => aad.push(0x00),
        Some(prev) => {
            aad.push(0x01);
            aad.extend_from_slice(&prev.to_bytes());
        }
    }
    aad.push(u8::from(deleted));
    aad
}

impl EncryptedItem {
    /// The blob AAD of this record as stored.
    fn aad(&self) -> Vec<u8> {
        blob_aad(&self.id, &self.hlc, self.prev_hlc.as_ref(), self.deleted)
    }
}

/// The key under which tombstones are sealed: only the account key holder can
/// derive it.
fn tombstone_key(account_key: &SecretKey32) -> SecretKey32 {
    hkdf32(account_key.expose(), TOMBSTONE_KEY_INFO)
}

/// `b"sanctum/v2/itemkey" || id`.
fn key_aad(id: &Uuid) -> Vec<u8> {
    let mut aad = Vec::with_capacity(KEY_AAD_PREFIX.len() + 16);
    aad.extend_from_slice(KEY_AAD_PREFIX);
    aad.extend_from_slice(id.as_bytes());
    aad
}

fn unwrap_item_key(account_key: &SecretKey32, e: &EncryptedItem) -> Result<SecretKey32, CoreError> {
    let bytes = open(account_key, &e.wrapped_item_key, &key_aad(&e.id))?;
    let bytes: &[u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| CoreError::Malformed("item key must be 32 bytes".into()))?;
    // Copy straight into the final key: no by-value array left behind.
    let mut key = SecretKey32::zeroed();
    key.as_mut_bytes().copy_from_slice(bytes);
    Ok(key)
}

/// Serializes the item to JSON in a buffer that is wiped on drop.
///
/// The size is measured first so that the buffer is allocated once at its final
/// size: growing a `Vec` while it holds secrets would leave abandoned, unwiped
/// copies on the heap.
fn item_to_json(item: &Item) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let failed = |_| CoreError::Malformed("item cannot be serialized".into());

    let mut size = CountingWriter(0);
    serde_json::to_writer(&mut size, item).map_err(failed)?;

    let mut json = Zeroizing::new(Vec::with_capacity(size.0));
    serde_json::to_writer(&mut *json, item).map_err(failed)?;
    Ok(json)
}

/// An `io::Write` that only counts the bytes written to it.
struct CountingWriter(usize);

impl io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
