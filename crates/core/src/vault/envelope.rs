//! Per-item encryption envelope.
//!
//! Every item is encrypted under its own random 256-bit **item key**; the item
//! key is in turn wrapped under the account key:
//!
//! ```text
//! account_key ──seal──▶ wrapped_item_key   AAD: b"sanctum/v2/itemkey" || id
//! item_key    ──seal──▶ blob               AAD: b"sanctum/v2/item" || id || hlc
//!                       (blob plaintext = the item as JSON)
//! ```
//!
//! `id` is the item's 16 UUID bytes and `hlc` is [`Hlc::to_bytes`] (28 bytes),
//! so the AADs are exactly:
//!
//! - key: `b"sanctum/v2/itemkey" || id` (34 bytes)
//! - blob: `b"sanctum/v2/item" || id || hlc` (59 bytes)
//!
//! What the bindings buy:
//!
//! - A blob or a wrapped key cannot be moved onto another item: both are bound
//!   to the item id.
//! - A blob cannot be replayed under a newer (or any other) timestamp: it is
//!   bound to the `hlc` it was written with, so an old version cannot be
//!   passed off as the latest one.
//! - Rotating the account key only re-wraps the 32-byte item keys
//!   ([`rewrap_item_key`]); blobs are never re-encrypted.
//!
//! `prev_hlc` (the version this one replaced) and `deleted` are **not**
//! authenticated by the AEAD: they are sync metadata.
//!
//! A deleted item is a *tombstone* ([`tombstone`]): it keeps its id and
//! timestamps (so the deletion synchronizes) but holds no content.

use std::io;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::model::{Icon, Item, MAX_CUSTOM_ICON_BYTES};
use crate::aead::{open, seal};
use crate::sync::hlc::Hlc;
use crate::{CoreError, SecretKey32};

const BLOB_AAD_PREFIX: &[u8] = b"sanctum/v2/item";
const KEY_AAD_PREFIX: &[u8] = b"sanctum/v2/itemkey";

/// An encrypted vault item, as stored and synchronized.
///
/// In JSON, `wrapped_item_key` and `blob` are base64url strings.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct EncryptedItem {
    pub id: Uuid,
    /// Timestamp of this version.
    pub hlc: Hlc,
    /// Timestamp of the version this one replaced, if any.
    pub prev_hlc: Option<Hlc>,
    /// `true` for a tombstone.
    pub deleted: bool,
    /// The item key, wrapped under the account key. Empty for a tombstone.
    #[serde(with = "crate::encoding::base64_bytes")]
    pub wrapped_item_key: Vec<u8>,
    /// The item as JSON, sealed under the item key. Empty for a tombstone.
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
    let blob = seal(&item_key, &json, &blob_aad(&item.id, &hlc));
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

/// A tombstone: the record that item `id` was deleted at `hlc`. It has no
/// content (`blob` and `wrapped_item_key` are empty).
pub fn tombstone(id: Uuid, hlc: Hlc, prev_hlc: Option<Hlc>) -> EncryptedItem {
    EncryptedItem {
        id,
        hlc,
        prev_hlc,
        deleted: true,
        wrapped_item_key: Vec::new(),
        blob: Vec::new(),
    }
}

/// Decrypts an item.
///
/// # Errors
///
/// - [`CoreError::Malformed`] if `e` is a tombstone (there is nothing to
///   decrypt), if the unwrapped item key is not 32 bytes, if the decrypted
///   content is not a valid item, or if the item inside carries a different id
///   than the envelope.
/// - [`CoreError::Decrypt`] if authentication fails: wrong account key, or a
///   blob or key that was altered, moved to another item, or given another
///   `hlc`.
pub fn decrypt_item(account_key: &SecretKey32, e: &EncryptedItem) -> Result<Item, CoreError> {
    if e.deleted {
        return Err(CoreError::Malformed("tombstone".into()));
    }
    let item_key = unwrap_item_key(account_key, e)?;
    let json = open(&item_key, &e.blob, &blob_aad(&e.id, &e.hlc))?;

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

/// Re-wraps the item key of `e` from `old` to `new` (account key rotation).
///
/// Neither `blob` nor `hlc` (nor anything else but `wrapped_item_key`) changes.
/// A tombstone has no key and is returned unchanged, so a rotation can run over
/// every stored item.
///
/// # Errors
///
/// - [`CoreError::Decrypt`] if `old` does not unwrap the key.
/// - [`CoreError::Malformed`] if the unwrapped key is not 32 bytes.
pub fn rewrap_item_key(
    old: &SecretKey32,
    new: &SecretKey32,
    e: &EncryptedItem,
) -> Result<EncryptedItem, CoreError> {
    if e.deleted {
        return Ok(e.clone());
    }
    let item_key = unwrap_item_key(old, e)?;
    Ok(EncryptedItem {
        id: e.id,
        hlc: e.hlc,
        prev_hlc: e.prev_hlc,
        deleted: e.deleted,
        wrapped_item_key: seal(new, item_key.expose(), &key_aad(&e.id)),
        blob: e.blob.clone(),
    })
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

/// `b"sanctum/v2/item" || id || hlc`.
fn blob_aad(id: &Uuid, hlc: &Hlc) -> Vec<u8> {
    let mut aad = Vec::with_capacity(BLOB_AAD_PREFIX.len() + 16 + Hlc::ENCODED_LEN);
    aad.extend_from_slice(BLOB_AAD_PREFIX);
    aad.extend_from_slice(id.as_bytes());
    aad.extend_from_slice(&hlc.to_bytes());
    aad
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
