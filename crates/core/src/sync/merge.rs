//! Deterministic per-item merge.
//!
//! Every item is merged on its own, from the *set* of versions known for it:
//! the version in the store, its history, and whatever arrives. The result is a
//! function of that set only, never of the order in which the versions came in,
//! so two devices (or a device and a relay) that have seen the same versions end
//! up with the same state, whatever the order or the number of batches:
//!
//! - Versions are identified by their [`Hlc`]; a version seen twice counts once.
//! - `current` is the version with the greatest `hlc`. The `HISTORY_CAP`
//!   versions just before it, oldest first, are the `history`. Anything older is
//!   dropped.
//! - `conflict` is set when some version of the history is not an *ancestor* of
//!   `current`, that is, cannot be reached from it by following `prev_hlc` and
//!   `merged` from version to version. The author of `current` then never saw
//!   that version: two devices edited concurrently, and the loser is kept in the
//!   history so that nothing is lost.
//! - Deleting is a version like any other (a tombstone): a later edit
//!   resurrects the item, a later deletion deletes it.
//! - Honest devices never produce two different records with the same `hlc`
//!   (not even account key rotation: [`reencrypt_item`](crate::vault::reencrypt_item)
//!   makes a new version). Should it happen anyway, through a bug or, on the
//!   unverified relay path, a forgery, the record with the greater JSON
//!   serialization is kept and the other dropped, so that every device still
//!   agrees.
//!
//! Dropping the oldest versions keeps the merge order-independent: keeping the
//! newest 21 versions of a set is the same as keeping the newest 21 of the
//! newest 21 of a part of it.
//!
//! # Conflicts
//!
//! - **Resolving.** An ordinary edit follows `current` only, so it does not
//!   clear the flag. A version that resolves the conflict has `prev_hlc` set to
//!   the current version and `merged` set to [`unresolved_heads`].
//! - **Gaps.** A link to a version that is not in the stored item leads nowhere,
//!   so what lies behind it counts as unseen: a missing version reads as a
//!   conflict until it arrives. That errs on the side of telling the user. It
//!   also means that a device has to be sent the versions it missed, not only
//!   the newest one ([`ItemStore::changed_since`] hands out current versions
//!   only), or the flag stays on.
//! - **The cap.** Dropping the oldest versions never raises the flag by itself:
//!   every version is newer than those it follows, so all the versions on the way
//!   from `current` to a kept one are newer than it and are kept too.
//!   [`edit_hlc`] stamps edits that way, skewed clocks included, and a record
//!   that breaks the rule is `Malformed`: nobody writes one, and
//!   [`apply_remote_verified`] rejects it. Dropping can *clear* the flag: an unseen edit that 20 newer
//!   versions have pushed out is gone, and no longer reported. One that arrives
//!   when it is already too old is in [`MergeReport::dropped`].
//! - Links are data: on the unverified relay path they can be forged, to a newer
//!   version or even into a cycle. Following them always ends, and the result is
//!   still the same in any order, so this only affects what the relay's own flag
//!   says.
//! - **Rotation.** Versions sealed under the old account key do not verify under
//!   the new one, so a gap still open then can no longer be filled. Synchronize
//!   fully and settle conflicts before rotating (see
//!   [`reencrypt_item`](crate::vault::reencrypt_item)).
//!
//! # Who calls what
//!
//! - A **client** holds the account key and must use [`apply_remote_verified`],
//!   which authenticates every incoming record before it can touch the store.
//! - [`apply_remote`] does no authentication (it only refuses oversized
//!   `merged` lists). It is meant for the **relay
//!   server**, which never has the account key and only forwards ciphertext. A
//!   client that called it would let whoever sits between the server and the
//!   client forge deletions or overwrite items: the hlc and the lineage of a
//!   record are only meaningful once authenticated.
//! - [`apply_local`] stores a version this device just wrote, stamped with
//!   [`edit_hlc`].

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use uuid::Uuid;

use super::hlc::{next_counter, Hlc, HlcClock};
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
    /// `true` when a version of the history is not an ancestor of `current`
    /// (concurrent edits; see the module documentation). Cleared by a version
    /// that lists [`unresolved_heads`] as `merged`.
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
///
/// Every record is in exactly one of `applied`, `ignored`, `dropped` and
/// `rejected`; `conflicts` and `skewed` say more about some of them.
///
/// Unlike the stored state, **the report depends on the order of delivery**: it
/// says what each record did when it came. An old edit that arrives first is
/// `applied`, and nothing is reported when later versions push it out of the
/// history; the same edit arriving last is `dropped`.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct MergeReport {
    /// The record changed the store: it became the current version, or went
    /// into the history of an item.
    pub applied: Vec<Uuid>,
    /// The record changed nothing: already known (the same version again), or
    /// it lost a tie against a different record with the same `hlc` (see the
    /// module documentation).
    pub ignored: Vec<Uuid>,
    /// Records that were not kept because they are older than everything in a
    /// full history (see [`HISTORY_CAP`]). The store is unchanged.
    ///
    /// This can be an edit that nobody here has seen and that is now lost to
    /// this store: tell the user, or keep the record elsewhere. It can also be
    /// harmless: an ordinary ancestor of the kept versions, or a version that
    /// was here once, left the history, and is delivered again. The store does
    /// not remember what left it, so these cases **cannot be told apart** here.
    pub dropped: Vec<Uuid>,
    /// Records that were applied and left their item in conflict.
    pub conflicts: Vec<Uuid>,
    /// Records whose timestamp is too far ahead of `now_ms` for the clock to
    /// follow (see [`HlcClock::observe`]). They are merged all the same (an
    /// authentic record is data, whatever its clock says), so these ids also
    /// appear in `applied`, `ignored` or `dropped`; the clock is left
    /// untouched.
    ///
    /// Such a version stays the current one until something with a greater
    /// `hlc` replaces it, and the local clock does not catch up with it: an
    /// edit stamped by a plain [`HlcClock::tick`] would be older than it and
    /// end up in the history. Stamp edits with [`edit_hlc`], which goes past
    /// the version being edited, and surface this list to the user.
    pub skewed: Vec<Uuid>,
    /// Records that were refused: never stored, and never shown to the clock.
    ///
    /// - [`apply_remote_verified`] refuses those that do not authenticate or are
    ///   malformed.
    /// - [`apply_remote`] only refuses a `merged` list of more than
    ///   [`HISTORY_CAP`] entries.
    pub rejected: Vec<Uuid>,
}

/// The timestamp for a new version of an item, to be used by every edit,
/// deletion or re-encryption of an item that already exists.
///
/// `current` is the `hlc` of the version being replaced (`None` for a brand new
/// item). The result is greater than both `clock.tick(now_ms)` and `current`,
/// and carries this clock's device id: a plain `tick` alone is not enough when
/// the version being edited comes from a device whose clock is ahead of this
/// one, in particular a *skewed* one that [`HlcClock::observe`] refused to
/// follow (see [`MergeReport::skewed`]). An edit stamped by `tick` would then
/// be older than the version it edits, lose the merge, and land in the history
/// with the item flagged in conflict. Stamped here, it wins.
///
/// When the stamp had to go past the clock (the version being edited is ahead
/// of it), the clock follows it, so that later stamps stay above, unless the
/// stamp is beyond the drift limit ([`MAX_DRIFT_MS`](super::hlc::MAX_DRIFT_MS)):
/// the clock is then left alone, so that a far-future version cannot drag it
/// into the future for good. Editing that item again is still safe, since
/// the next stamp is computed from its new current version in the same way.
///
/// In that beyond-the-drift case the clock is *not* advanced, so a second call
/// with the same clock could return the same stamp again. Apply or publish the
/// stamped version (so that it becomes the item's current one) before stamping
/// the same item again; otherwise two different records could share an `hlc`.
///
/// # The maximum timestamp
///
/// "Greater than `current`" holds everywhere except at the absolute maximum,
/// `(u64::MAX, u32::MAX)`, where only a greater device id is above (see
/// [`HlcClock`]). For any other device the result is then not greater than
/// `current`, and writing with it is refused as
/// [`Malformed`](crate::CoreError::Malformed): the item cannot be edited,
/// deleted, resolved or rotated there. Only a holder of the account key can have
/// made such a version (a broken or hostile device). It can still be decrypted:
/// the caller copies the content to an item with a **new id**, and hides the old
/// one, which it cannot delete.
pub fn edit_hlc(clock: &mut HlcClock, current: Option<&Hlc>, now_ms: u64) -> Hlc {
    let ticked = clock.tick(now_ms);
    let Some(current) = current else {
        return ticked;
    };
    let (wall_ms, counter) = next_counter(current.wall_ms, current.counter);
    let after_current = Hlc {
        wall_ms,
        counter,
        device: ticked.device,
    };
    if ticked >= after_current {
        return ticked;
    }
    // Refused only when beyond the drift limit, which is what we want then.
    let _ = clock.observe(&after_current, now_ms);
    after_current
}

/// The versions of the history that a new version has to name in `merged`, with
/// `prev_hlc` set to the current version, to resolve the conflict of `stored`.
/// Empty exactly when there is no conflict.
///
/// They are the versions `current` does not descend from, without those that
/// another of them already descends from: the last edit of each concurrent
/// line. Sorted ascending and at most [`HISTORY_CAP`], as
/// [`encrypt_item`](crate::vault::encrypt_item) and
/// [`tombstone`](crate::vault::tombstone) require.
///
/// Show the user the content of these versions before resolving: listing one
/// says that it has been taken into account.
///
/// If forged links form a cycle of versions that descend from each other, the
/// newest of them stands for all.
pub fn unresolved_heads(stored: &StoredItem) -> Vec<Hlc> {
    heads(&stored.current, &stored.history)
}

/// Merges a version this device just wrote (stamped with [`edit_hlc`]).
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
/// The only check is on the length of `merged`: a record that lists more than
/// [`HISTORY_CAP`] versions goes to [`MergeReport::rejected`] and is not
/// stored, without moving the clock. No client would accept it, and every merge of the
/// item would have to go through the list again.
///
/// This does not make the relay safe against large inputs. By the time a record
/// gets here it is already in memory. **The relay must itself bound the size of a
/// record** (its blob above all) **and the number of records in a batch**, before
/// parsing them.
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
        if e.merged.len() > HISTORY_CAP {
            report.rejected.push(e.id);
            continue;
        }
        absorb(store, clock, e, now_ms, &mut report);
    }
    report
}

/// Merges records received from elsewhere, after checking each one with
/// [`verify_item`] under `account_key`.
///
/// This is what a client must call. A record that does not authenticate (a
/// forged deletion, a blob or key that was altered or moved to another item, a
/// rewritten `hlc`, `prev_hlc`, `merged` or `deleted`, a record of another
/// account), or whose `prev_hlc` or `merged` is not valid, goes to
/// [`MergeReport::rejected`]: it does not reach the store and does
/// not move the clock. The others are merged exactly as by [`apply_remote`].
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
        Outcome::Dropped => report.dropped.push(id),
    }
}

enum Outcome {
    Applied {
        conflict: bool,
    },
    Ignored,
    /// Not kept: older than a full history.
    Dropped,
}

/// The single merge step, shared by local and remote versions: the new state of
/// the item is computed from the set `{current} ∪ history ∪ {incoming}`, and
/// written only if it differs from what the store holds.
fn merge_one(store: &mut impl ItemStore, incoming: EncryptedItem) -> Outcome {
    let existing = store.get(&incoming.id);
    let hlc = incoming.hlc;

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
    let conflict = !heads(&current, &history).is_empty();
    let kept = hlc == current.hlc || history.iter().any(|version| version.hlc == hlc);

    let local_seq = match &existing {
        Some(old)
            if (&old.current, &old.history, old.conflict) == (&current, &history, conflict) =>
        {
            return if kept {
                Outcome::Ignored
            } else {
                Outcome::Dropped
            };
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
    if kept {
        Outcome::Applied { conflict }
    } else {
        // Only for a stored item that this module did not write.
        Outcome::Dropped
    }
}

/// Splits a set of versions into the current one and its history: one version
/// per `hlc`, sorted, the newest as current, the [`HISTORY_CAP`] before it as
/// history. `None` only for an empty set.
///
/// Two versions with the same `hlc` but different content cannot come from an
/// honest device (an hlc is never reused, and account key rotation makes new
/// versions rather than twins). Only a bug, or a forgery on the unverified
/// relay path ([`apply_remote`]; the verified path rejects forgeries), gets
/// here. To keep every device in agreement anyway, the one with the greater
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

/// See [`unresolved_heads`].
fn heads(current: &EncryptedItem, history: &[EncryptedItem]) -> Vec<Hlc> {
    let versions: BTreeMap<Hlc, &EncryptedItem> = history
        .iter()
        .chain([current])
        .map(|version| (version.hlc, version))
        .collect();

    let mut seen = with_ancestors(&versions, current.hlc);
    let mut heads = BTreeSet::new();
    // Newest first, so that without forged links a head comes before its ancestors.
    for &hlc in versions.keys().rev() {
        if seen.contains(&hlc) {
            continue;
        }
        let line = with_ancestors(&versions, hlc);
        // Only links to a newer version get here with a head already in `line`.
        heads.retain(|head| !line.contains(head));
        heads.insert(hlc);
        seen.extend(line);
    }
    heads.into_iter().collect()
}

/// `from` and every version that can be reached from it through `prev_hlc` and
/// `merged`, among `versions`.
///
/// Every version is expanded at most once, so this ends whatever the links say.
fn with_ancestors(versions: &BTreeMap<Hlc, &EncryptedItem>, from: Hlc) -> BTreeSet<Hlc> {
    let mut reached = BTreeSet::new();
    let mut pending = vec![from];
    while let Some(hlc) = pending.pop() {
        let Some(version) = versions.get(&hlc) else {
            continue;
        };
        if reached.insert(hlc) {
            pending.extend(version.prev_hlc);
            pending.extend_from_slice(&version.merged);
        }
    }
    reached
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
