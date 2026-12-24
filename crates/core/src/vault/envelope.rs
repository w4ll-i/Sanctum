//! Per-item encryption envelope.
//!
//! Every item is encrypted under its own random 256-bit **item key**; the item
//! key is in turn wrapped under the account key:
//!
//! ```text
//! account_key ──seal──▶ wrapped_item_key   AAD: b"sanctum/v2/itemkey" || id
//! item_key    ──seal──▶ blob               AAD: b"sanctum/v2/item" || id || hlc
//!                                               || prev_marker || merged_list
//!                                               || deleted_byte
//!                       (blob plaintext = the item as JSON)
//! ```
//!
//! `id` is the item's 16 UUID bytes and `hlc` is [`Hlc::to_bytes`] (28 bytes).
//! `prev_marker` is `0x00` when the item has no previous version, else `0x01`
//! followed by the previous `hlc` (28 bytes). `merged_list` is the number of
//! entries of `merged` as one byte (0 to 20), followed by the 28 bytes of each
//! in order. `deleted_byte` is `0x00` for a live item and `0x01` for a
//! tombstone. Every part has a fixed length or announces it, so two different
//! records never share an AAD. The AADs are exactly:
//!
//! - key: `b"sanctum/v2/itemkey" || id` (34 bytes)
//! - blob: `b"sanctum/v2/item" || id || hlc || 0x00 || n || merged || 0x00`
//!   (62 bytes plus 28 per merged entry) or
//!   `... || hlc || 0x01 || prev_hlc || n || merged || 0x00` (90 bytes plus 28
//!   per merged entry) for a live item, with a final `0x01` for a tombstone
//!
//! What the bindings buy:
//!
//! - A blob or a wrapped key cannot be moved onto another item: both are bound
//!   to the item id.
//! - A blob cannot be replayed under a newer (or any other) timestamp: it is
//!   bound to the `hlc` it was written with, so an old version cannot be
//!   passed off as the latest one.
//! - The lineage (`prev_hlc` and `merged`) cannot be rewritten, erased or
//!   invented by whoever stores the data: it is part of the AAD, so claiming
//!   that a version follows or resolves another one fails authentication.
//! - A live item cannot be declared deleted, nor a tombstone declared live:
//!   `deleted` is part of the AAD too.
//! - Rotating the account key re-encrypts every item as a *new version*
//!   ([`reencrypt_item`]): fresh item key, fresh blob, a newer `hlc`.
//!
//! # Lineage: `prev_hlc` and `merged`
//!
//! A version follows the one it was made from (`prev_hlc`), which must be older:
//! `prev_hlc < hlc`. Anything else is [`CoreError::Malformed`], when writing and,
//! once the record has authenticated, when reading. The merge relies on it: it
//! is why dropping old versions never makes a false conflict (see
//! [`sync::merge`](crate::sync::merge)).
//!
//! When it also settles a conflict, `merged` names the other versions its author
//! has seen and resolved (see [`unresolved_heads`](crate::sync::merge::unresolved_heads)).
//! The list has a single valid form: strictly ascending (so without
//! duplicates), at most [`HISTORY_CAP`] entries, each older than the version's
//! own `hlc` and different from `prev_hlc`. Any other list is
//! [`CoreError::Malformed`], when writing and when reading; it is checked before
//! anything is sealed or opened.
//!
//! # Size
//!
//! The JSON of an item is at most [`MAX_ITEM_PLAINTEXT_BYTES`]: [`encrypt_item`]
//! refuses a larger one before it allocates anything, and a blob over
//! [`MAX_ITEM_BLOB_BYTES`] is refused before it is opened. So whatever can be
//! saved can be read, and rotated, on every device.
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
use crate::aead::{open, seal, OVERHEAD};
use crate::kdf::hkdf32;
use crate::sync::hlc::Hlc;
use crate::sync::merge::HISTORY_CAP;
use crate::{CoreError, SecretKey32};

const BLOB_AAD_PREFIX: &[u8] = b"sanctum/v2/item";
const KEY_AAD_PREFIX: &[u8] = b"sanctum/v2/itemkey";
const TOMBSTONE_KEY_INFO: &[u8] = b"sanctum/v2/tombstone";

/// The largest item, in bytes of JSON (the plaintext of a blob): 16 MiB.
pub const MAX_ITEM_PLAINTEXT_BYTES: usize = 16 * 1024 * 1024;
/// The largest [`EncryptedItem::blob`]: a sealed item of
/// [`MAX_ITEM_PLAINTEXT_BYTES`].
pub const MAX_ITEM_BLOB_BYTES: usize = MAX_ITEM_PLAINTEXT_BYTES + OVERHEAD;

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
    /// The other versions this one knowingly resolves, besides `prev_hlc`:
    /// empty for an ordinary edit. Authenticated (part of the blob's AAD); see
    /// the module documentation for the only form accepted. Always present in
    /// JSON, even when empty.
    pub merged: Vec<Hlc>,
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
/// `merged` is empty for an ordinary edit. To resolve a conflict, pass what
/// [`unresolved_heads`](crate::sync::merge::unresolved_heads) returned, with the
/// current version as `prev_hlc`.
///
/// # Errors
///
/// [`CoreError::Malformed`] if the item has a custom icon larger than
/// [`MAX_CUSTOM_ICON_BYTES`] or takes more than [`MAX_ITEM_PLAINTEXT_BYTES`] as
/// JSON, if `prev_hlc` is not older than `hlc` (stamp edits
/// with [`edit_hlc`](crate::sync::merge::edit_hlc)), or if `merged` is not strictly ascending, has more
/// than [`HISTORY_CAP`] entries, or has one that is not older than `hlc` or is
/// `prev_hlc` (all checked before anything is encrypted).
pub fn encrypt_item(
    account_key: &SecretKey32,
    item: &Item,
    hlc: Hlc,
    prev_hlc: Option<Hlc>,
    merged: &[Hlc],
) -> Result<EncryptedItem, CoreError> {
    if let Some(Icon::Custom { data, .. }) = &item.icon {
        if data.len() > MAX_CUSTOM_ICON_BYTES {
            return Err(CoreError::Malformed(
                "custom icon is larger than 64 KiB".into(),
            ));
        }
    }

    check_prev(&hlc, prev_hlc.as_ref())?;
    let aad = blob_aad(&item.id, &hlc, prev_hlc.as_ref(), merged, false)?;

    let json = item_to_json(item)?;
    let item_key = SecretKey32::random();
    let blob = seal(&item_key, &json, &aad);
    let wrapped_item_key = seal(account_key, item_key.expose(), &key_aad(&item.id));

    Ok(EncryptedItem {
        id: item.id,
        hlc,
        prev_hlc,
        merged: merged.to_vec(),
        deleted: false,
        wrapped_item_key,
        blob,
    })
}

/// A tombstone: the record that item `id` was deleted at `hlc`.
///
/// It has no content and no item key (`wrapped_item_key` is empty). Its blob
/// is an empty plaintext sealed under a key derived from `account_key`, bound
/// to `id`, `hlc`, `prev_hlc`, `merged` and `deleted = true`: without the
/// account key nobody can build one that [`verify_item`] accepts.
///
/// `merged` is as for [`encrypt_item`]: a deletion can resolve a conflict too.
///
/// # Errors
///
/// [`CoreError::Malformed`] if `prev_hlc` is not older than `hlc` or `merged` is
/// not valid (see [`encrypt_item`]).
pub fn tombstone(
    account_key: &SecretKey32,
    id: Uuid,
    hlc: Hlc,
    prev_hlc: Option<Hlc>,
    merged: &[Hlc],
) -> Result<EncryptedItem, CoreError> {
    check_prev(&hlc, prev_hlc.as_ref())?;
    let aad = blob_aad(&id, &hlc, prev_hlc.as_ref(), merged, true)?;
    Ok(EncryptedItem {
        id,
        hlc,
        prev_hlc,
        merged: merged.to_vec(),
        deleted: true,
        wrapped_item_key: Vec::new(),
        blob: seal(&tombstone_key(account_key), b"", &aad),
    })
}

/// Checks that `e` is authentic, without returning its content.
///
/// - A live item: its item key unwraps under `account_key` and its blob
///   authenticates (the plaintext is discarded).
/// - A tombstone: it has no wrapped key, and its blob authenticates under the
///   tombstone key with an empty plaintext.
///
/// Either way `id`, `hlc`, `prev_hlc`, `merged` and `deleted` are all covered:
/// changing any of them, or fabricating the record without the account key,
/// fails.
///
/// # Errors
///
/// - [`CoreError::Decrypt`] if authentication fails (this includes a forged
///   `deleted` flag on a live item), for a well-formed record: a structurally
///   broken blob (too short to be an envelope) gives `Malformed` before any
///   authentication can be attempted.
/// - [`CoreError::Malformed`] for a structural problem: a `merged` list that is
///   not in its only valid form (see the module documentation; checked first,
///   so whether or not the record is authentic), an authentic record whose
///   `prev_hlc` is not older than its `hlc`, an authentic tombstone
///   that carries a wrapped key (that field is not authenticated) or content,
///   a live item with a missing or truncated key or blob, a blob too short to
///   be an envelope, a blob over [`MAX_ITEM_BLOB_BYTES`] (not opened at all).
pub fn verify_item(account_key: &SecretKey32, e: &EncryptedItem) -> Result<(), CoreError> {
    check_blob_size(e)?;
    let aad = e.aad()?;
    if e.deleted {
        // Authenticate first, so that a forged deletion of a well-formed record (a live item whose
        // flag was flipped, or a tombstone made without the key) is always reported as an
        // authentication failure, and the structural checks below only ever look at authentic data.
        // A structurally broken blob (too short to be an envelope) gives `Malformed` before any
        // authentication can be attempted.
        let content = open(&tombstone_key(account_key), &e.blob, &aad)?;
        if !content.is_empty() {
            return Err(CoreError::Malformed("tombstone carries content".into()));
        }
        if !e.wrapped_item_key.is_empty() {
            return Err(CoreError::Malformed("tombstone carries a key".into()));
        }
    } else {
        let item_key = unwrap_item_key(account_key, e)?;
        open(&item_key, &e.blob, &aad)?;
    }
    check_prev(&e.hlc, e.prev_hlc.as_ref())
}

/// Decrypts an item.
///
/// # Errors
///
/// - [`CoreError::Malformed`] if `e` is a *genuine* tombstone (there is nothing
///   to decrypt: `Malformed("tombstone")`), if `prev_hlc` or `merged` is not
///   valid (see [`verify_item`]), if the unwrapped item key is not 32 bytes, if the
///   decrypted content is not a valid item, if the blob is over
///   [`MAX_ITEM_BLOB_BYTES`] (not opened at all), or if the item inside carries a
///   different id than the envelope.
/// - [`CoreError::Decrypt`] if authentication fails: wrong account key, or a
///   blob or key that was altered, moved to another item, or given another
///   `hlc`, `prev_hlc`, `merged` or `deleted` flag. A tombstone is
///   authenticated before it is reported as one, so a forged deletion of a well-formed record is a
///   `Decrypt` failure, never `Malformed("tombstone")`. (A structurally broken
///   blob, too short to be an envelope, gives `Malformed` before any
///   authentication can be attempted.)
pub fn decrypt_item(account_key: &SecretKey32, e: &EncryptedItem) -> Result<Item, CoreError> {
    if e.deleted {
        verify_item(account_key, e)?;
        return Err(CoreError::Malformed("tombstone".into()));
    }
    check_blob_size(e)?;
    let aad = e.aad()?;
    let item_key = unwrap_item_key(account_key, e)?;
    let json = open(&item_key, &e.blob, &aad)?;
    check_prev(&e.hlc, e.prev_hlc.as_ref())?;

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
/// The new version has an empty `merged` list: it follows `e` and resolves
/// nothing. Rotating an item that is *in conflict* therefore leaves the conflict
/// visible, as long as the losing version is still in the history. A device that
/// has not received that version yet never will: it is sealed under the old key,
/// so [`apply_remote_verified`](crate::sync::merge::apply_remote_verified) refuses
/// it under the new one. It then never learns of that edit, or, if a later
/// version it does have depends on the missing one, shows a conflict that no
/// delivery can clear. So **synchronize fully and settle the conflicts of every
/// item before rotating**.
///
/// An item can be impossible to rotate: at the maximum timestamp there may be no
/// newer `hlc` to give it (see [`edit_hlc`](crate::sync::merge::edit_hlc)), and
/// this returns `Malformed`. A loop over the vault must handle an error **item by
/// item**, not stop at the first one, or a single such item would block the
/// rotation of all the others. For that item, decrypt it under `old` and encrypt
/// the content under `new` with a new item id (a tombstone has nothing to copy).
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
        return tombstone(new, e.id, new_hlc, Some(e.hlc), &[]);
    }
    let item = decrypt_item(old, e)?;
    if new_hlc <= e.hlc {
        return Err(not_newer());
    }
    encrypt_item(new, &item, new_hlc, Some(e.hlc), &[])
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

/// The AAD of every blob, live or tombstone, for sealing and opening alike:
/// `b"sanctum/v2/item" || id || hlc || prev_marker || merged_list ||
/// deleted_byte` (see the module documentation).
///
/// Refuses an invalid `merged`, so that no record with one is written or read.
fn blob_aad(
    id: &Uuid,
    hlc: &Hlc,
    prev_hlc: Option<&Hlc>,
    merged: &[Hlc],
    deleted: bool,
) -> Result<Vec<u8>, CoreError> {
    let count = check_merged(hlc, prev_hlc, merged)?;

    let mut aad =
        Vec::with_capacity(BLOB_AAD_PREFIX.len() + 16 + Hlc::ENCODED_LEN * (2 + merged.len()) + 3);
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
    aad.push(count);
    for entry in merged {
        aad.extend_from_slice(&entry.to_bytes());
    }
    aad.push(u8::from(deleted));
    Ok(aad)
}

/// `Malformed` unless the version is newer than the one it follows.
fn check_prev(hlc: &Hlc, prev_hlc: Option<&Hlc>) -> Result<(), CoreError> {
    if prev_hlc.is_some_and(|prev| prev >= hlc) {
        return Err(CoreError::Malformed(
            "a version must be newer than the one it follows".into(),
        ));
    }
    Ok(())
}

/// `Malformed` for a blob that no accepted item can have.
fn check_blob_size(e: &EncryptedItem) -> Result<(), CoreError> {
    if e.blob.len() > MAX_ITEM_BLOB_BYTES {
        return Err(CoreError::Malformed("encrypted item is too large".into()));
    }
    Ok(())
}

/// The number of entries of a valid `merged` list, `Malformed` for any other
/// (the rules are in the module documentation).
fn check_merged(hlc: &Hlc, prev_hlc: Option<&Hlc>, merged: &[Hlc]) -> Result<u8, CoreError> {
    let malformed = |why: &str| Err(CoreError::Malformed(format!("merged list {why}")));

    let count = match u8::try_from(merged.len()) {
        Ok(count) if merged.len() <= HISTORY_CAP => count,
        _ => return malformed("is too long"),
    };
    if !merged.is_sorted_by(|a, b| a < b) {
        return malformed("is not strictly ascending");
    }
    if merged.last().is_some_and(|newest| newest >= hlc) {
        return malformed("has an entry that is not older than its version");
    }
    if prev_hlc.is_some_and(|prev| merged.contains(prev)) {
        return malformed("repeats the previous version");
    }
    Ok(count)
}

impl EncryptedItem {
    /// The blob AAD of this record as stored; `Malformed` if its `merged` list
    /// is not valid.
    fn aad(&self) -> Result<Vec<u8>, CoreError> {
        blob_aad(
            &self.id,
            &self.hlc,
            self.prev_hlc.as_ref(),
            &self.merged,
            self.deleted,
        )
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
    let size = json_size(item)?;
    if size > MAX_ITEM_PLAINTEXT_BYTES {
        return Err(CoreError::Malformed("item is larger than 16 MiB".into()));
    }
    let mut json = Zeroizing::new(Vec::with_capacity(size));
    serde_json::to_writer(&mut *json, item).map_err(not_serialized)?;
    Ok(json)
}

/// The size of a value (an item) as JSON, measured without writing it anywhere.
pub(crate) fn json_size(value: &impl Serialize) -> Result<usize, CoreError> {
    let mut size = CountingWriter(0);
    serde_json::to_writer(&mut size, value).map_err(not_serialized)?;
    Ok(size.0)
}

fn not_serialized(_: serde_json::Error) -> CoreError {
    CoreError::Malformed("item cannot be serialized".into())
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
