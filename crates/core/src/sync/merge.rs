//! Deterministic per-item merge.
//!
//! Every item is merged on its own, from the *set* of versions known for it:
//! the version in the store, its history, and whatever arrives. The result is a
//! function of that set only, never of the order in which the versions came in,
//! so two devices (or a device and a relay) that have seen the same versions end
//! up with the same state, whatever the order or the number of batches:
//!
//! - Versions are identified by their [`Hlc`](super::hlc::Hlc); a version seen twice counts once.
//! - `current` is the version with the greatest `hlc`. The `HISTORY_CAP`
//!   versions just before it, oldest first, are the `history`. Anything older is
//!   dropped.
//! - `conflict` is set when the history is not empty and `current` does not
//!   follow the newest version of the history, that is when
//!   `current.prev_hlc != Some(newest history hlc)`. In other words: the latest
//!   edit was made without knowing about the version just before it, so two
//!   devices edited concurrently, and the loser is kept in the history so that
//!   nothing is lost. The flag clears by itself if the missing version shows up
//!   later and turns out to be the one that `current` follows.
//! - Deleting is a version like any other (a tombstone): a later edit
//!   resurrects the item, a later deletion deletes it.
//!
//! Dropping the oldest versions keeps the merge order-independent: keeping the
//! newest 21 versions of a set is the same as keeping the newest 21 of the
//! newest 21 of a part of it.
//!
//! # Who calls what
//!
//! - A **client** holds the account key and must use [`apply_remote_verified`],
//!   which authenticates every incoming record before it can touch the store.
//! - [`apply_remote`] does no authentication. It is meant for the **relay
//!   server**, which never has the account key and only forwards ciphertext. A
//!   client that called it would let whoever sits between the server and the
//!   client forge deletions or overwrite items: the hlc and the lineage of a
//!   record are only meaningful once authenticated.
//! - [`apply_local`] stores a version this device just wrote.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use uuid::Uuid;

use super::hlc::HlcClock;
use crate::vault::{verify_item, EncryptedItem};
use crate::SecretKey32;

/// How many versions are kept in the history of an item, besides the current
/// one.
pub const HISTORY_CAP: usize = 20;

/// An item as held by a store: its current version, the versions it replaced,
/// and the bookkeeping the merge needs.
#[derive(Clone, PartialEq, Debug)]
pub struct StoredItem {
    /// The version with the greatest `hlc`.
    pub current: EncryptedItem,
    /// The versions just before `current`, at most [`HISTORY_CAP`], sorted by
    /// `hlc` ascending.
    pub history: Vec<EncryptedItem>,
    /// `true` when `current` does not follow the newest version of the history
    /// (concurrent edits; see the module documentation).
    pub conflict: bool,
    /// Position of the last change of `current` in this store's own change
    /// sequence (see [`ItemStore::next_seq`]). Local to the store: it is not
    /// part of the merge result, and two converged stores can differ on it.
    pub local_seq: u64,
}

/// Where the merge keeps items. The merge does the thinking; a store only
/// remembers.
pub trait ItemStore {
    /// The item with this id, if any.
    fn get(&self, id: &Uuid) -> Option<StoredItem>;

    /// Stores `item` under `item.current.id`, replacing whatever was there.
    fn put(&mut self, item: StoredItem);

    /// A fresh sequence number, greater than every one handed out before.
    fn next_seq(&mut self) -> u64;

    /// The current version of every item whose `local_seq` is greater than
    /// `seq`: what has changed here since the caller last looked (use `0` for
    /// everything). The order is unspecified.
    fn changed_since(&self, seq: u64) -> Vec<EncryptedItem>;
}

/// The reference [`ItemStore`]: everything in memory, ordered by id.
#[derive(Debug, Default)]
pub struct MemoryStore {
    items: BTreeMap<Uuid, StoredItem>,
    seq: u64,
}

impl MemoryStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl ItemStore for MemoryStore {
    fn get(&self, id: &Uuid) -> Option<StoredItem> {
        self.items.get(id).cloned()
    }

    fn put(&mut self, item: StoredItem) {
        self.items.insert(item.current.id, item);
    }

    /// Starts at 1, so that `changed_since(0)` is everything.
    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    /// In ascending `local_seq` order, that is in the order the items changed.
    fn changed_since(&self, seq: u64) -> Vec<EncryptedItem> {
        let mut changed: Vec<&StoredItem> = self
            .items
            .values()
            .filter(|item| item.local_seq > seq)
            .collect();
        changed.sort_by_key(|item| item.local_seq);
        changed
            .into_iter()
            .map(|item| item.current.clone())
            .collect()
    }
}

/// What a call to [`apply_remote`] or [`apply_remote_verified`] did, one entry
/// per incoming record (so an id can appear more than once, and in more than
/// one list when a batch holds several versions of it).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct MergeReport {
    /// The record changed the store: it became the current version, or went
    /// into the history of an item.
    pub applied: Vec<Uuid>,
    /// The record changed nothing: already known (the same version again), or
    /// older than everything the history still keeps.
    pub ignored: Vec<Uuid>,
    /// Records that were applied and left their item in conflict.
    pub conflicts: Vec<Uuid>,
    /// Records whose timestamp is too far ahead of `now_ms` for the clock to
    /// follow (see [`HlcClock::observe`]). They are merged all the same (an
    /// authentic record is data, whatever its clock says), so these ids also
    /// appear in `applied` or `ignored`; the clock is left untouched.
    ///
    /// Such a version stays the current one until something with a greater
    /// `hlc` replaces it, and the local clock does not catch up with it: an
    /// edit made here in the meantime is older than it and ends up in the
    /// history. Callers should surface this list to the user.
    pub skewed: Vec<Uuid>,
    /// Records refused by [`apply_remote_verified`] because they do not
    /// authenticate. They are never stored and never touch the clock. Always
    /// empty for [`apply_remote`].
    pub rejected: Vec<Uuid>,
}

/// Merges a version this device just wrote.
///
/// It follows the very same rules as [`apply_remote`]; the clock is not
/// involved, since the version was stamped by it in the first place.
pub fn apply_local(store: &mut impl ItemStore, e: EncryptedItem) {
    merge_one(store, e);
}

/// Merges records received from elsewhere, **without authenticating them**.
///
/// This is for the relay server, which has no account key. A client must use
/// [`apply_remote_verified`] instead.
///
/// Each record is first shown to `clock` ([`HlcClock::observe`]), so that the
/// next local edit is ordered after everything received; a record too far in
/// the future does not move the clock and is listed in
/// [`MergeReport::skewed`], but is merged nonetheless.
pub fn apply_remote(
    store: &mut impl ItemStore,
    clock: &mut HlcClock,
    incoming: Vec<EncryptedItem>,
    now_ms: u64,
) -> MergeReport {
    let mut report = MergeReport::default();
    for e in incoming {
        absorb(store, clock, e, now_ms, &mut report);
    }
    report
}

/// Merges records received from elsewhere, after checking each one with
/// [`verify_item`] under `account_key`.
///
/// This is what a client must call. A record that does not authenticate (a
/// forged deletion, a blob or key that was altered or moved to another item, a
/// rewritten `hlc`, `prev_hlc` or `deleted`, a record of another account) goes
/// to [`MergeReport::rejected`] and is dropped: it does not reach the store and
/// does not move the clock. The others are merged exactly as by
/// [`apply_remote`].
///
/// Authentication tells that a record is genuine, not that it is recent: an
/// authentic old version is merged like any other and simply lands in the
/// history.
pub fn apply_remote_verified(
    store: &mut impl ItemStore,
    clock: &mut HlcClock,
    account_key: &SecretKey32,
    incoming: Vec<EncryptedItem>,
    now_ms: u64,
) -> MergeReport {
    let mut report = MergeReport::default();
    for e in incoming {
        if verify_item(account_key, &e).is_err() {
            report.rejected.push(e.id);
            continue;
        }
        absorb(store, clock, e, now_ms, &mut report);
    }
    report
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

/// One received record: observe its timestamp, merge it, write it down in
/// `report`.
fn absorb(
    store: &mut impl ItemStore,
    clock: &mut HlcClock,
    e: EncryptedItem,
    now_ms: u64,
    report: &mut MergeReport,
) {
    let id = e.id;
    if clock.observe(&e.hlc, now_ms).is_err() {
        report.skewed.push(id);
    }
    match merge_one(store, e) {
        Outcome::Applied { conflict } => {
            report.applied.push(id);
            if conflict {
                report.conflicts.push(id);
            }
        }
        Outcome::Ignored => report.ignored.push(id),
    }
}

enum Outcome {
    Applied { conflict: bool },
    Ignored,
}

/// The single merge step, shared by local and remote versions: the new state of
/// the item is computed from the set `{current} ∪ history ∪ {incoming}`, and
/// written only if it differs from what the store holds.
fn merge_one(store: &mut impl ItemStore, incoming: EncryptedItem) -> Outcome {
    let existing = store.get(&incoming.id);

    let mut versions = Vec::new();
    if let Some(old) = &existing {
        versions.push(old.current.clone());
        versions.extend(old.history.iter().cloned());
    }
    versions.push(incoming);

    let Some((current, history)) = resolve(versions) else {
        // Unreachable: `versions` holds at least the incoming record.
        return Outcome::Ignored;
    };
    let conflict = history
        .last()
        .is_some_and(|newest| current.prev_hlc != Some(newest.hlc));

    let local_seq = match &existing {
        Some(old)
            if (&old.current, &old.history, old.conflict) == (&current, &history, conflict) =>
        {
            return Outcome::Ignored;
        }
        // Only the history (or the flag) moved: there is nothing new to push.
        Some(old) if old.current == current => old.local_seq,
        _ => store.next_seq(),
    };
    store.put(StoredItem {
        current,
        history,
        conflict,
        local_seq,
    });
    Outcome::Applied { conflict }
}

/// Splits a set of versions into the current one and its history: one version
/// per `hlc`, sorted, the newest as current, the [`HISTORY_CAP`] before it as
/// history. `None` only for an empty set.
///
/// Two versions with the same `hlc` but different content cannot come from an
/// honest device (an hlc is never reused); only a bug or a forgery gets here.
/// To keep every device in agreement anyway, the one with the greater
/// serialization wins and the other is dropped without trace.
fn resolve(mut versions: Vec<EncryptedItem>) -> Option<(EncryptedItem, Vec<EncryptedItem>)> {
    versions.sort_by(|a, b| a.hlc.cmp(&b.hlc).then_with(|| tie_break(a, b)));

    let mut distinct: Vec<EncryptedItem> = Vec::with_capacity(versions.len());
    for version in versions {
        match distinct.last_mut() {
            // Sorted ascending: the later of two equal hlcs is the greater one.
            Some(last) if last.hlc == version.hlc => *last = version,
            _ => distinct.push(version),
        }
    }

    let current = distinct.pop()?;
    let excess = distinct.len().saturating_sub(HISTORY_CAP);
    distinct.drain(..excess);
    Some((current, distinct))
}

/// Total order between two versions that share an `hlc`: the bytes of their
/// JSON serialization, the same on every device.
fn tie_break(a: &EncryptedItem, b: &EncryptedItem) -> Ordering {
    canonical_bytes(a).cmp(&canonical_bytes(b))
}

fn canonical_bytes(e: &EncryptedItem) -> Vec<u8> {
    // Serializing this struct cannot fail (strings, integers and byte arrays
    // only); the empty fallback only keeps the function total.
    serde_json::to_vec(e).unwrap_or_default()
}
