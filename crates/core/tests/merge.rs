use proptest::prelude::*;
use sanctum_core::identity::DeviceId;
use sanctum_core::sync::hlc::{Hlc, HlcClock, MAX_DRIFT_MS};
use sanctum_core::sync::merge::{
    apply_local, apply_remote, apply_remote_verified, ItemStore, MemoryStore, MergeReport,
    StoredItem, HISTORY_CAP,
};
use sanctum_core::vault::{encrypt_item, tombstone, EncryptedItem, Item, ItemKind};
use sanctum_core::SecretKey32;
use uuid::Uuid;

/// A plausible "now", in milliseconds since the Unix epoch (January 2027).
const NOW: u64 = 1_800_000_000_000;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn uuid(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn hlc(wall_ms: u64, counter: u32, device_byte: u8) -> Hlc {
    Hlc {
        wall_ms,
        counter,
        device: DeviceId([device_byte; 16]),
    }
}

/// An hlc on device 1, counter 0: enough to order versions.
fn at(wall_ms: u64) -> Hlc {
    hlc(wall_ms, 0, 1)
}

/// An envelope built by hand, for the tests of the (key-less) unverified merge. `tag` is the whole
/// blob, so that two records with the same hlc can be told apart. Nothing here authenticates.
fn raw(id: u128, hlc: Hlc, prev_hlc: Option<Hlc>, deleted: bool, tag: u8) -> EncryptedItem {
    EncryptedItem {
        id: uuid(id),
        hlc,
        prev_hlc,
        deleted,
        wrapped_item_key: Vec::new(),
        blob: vec![tag],
    }
}

fn live(id: u128, hlc: Hlc, prev_hlc: Option<Hlc>) -> EncryptedItem {
    raw(id, hlc, prev_hlc, false, 0)
}

fn dead(id: u128, hlc: Hlc, prev_hlc: Option<Hlc>) -> EncryptedItem {
    raw(id, hlc, prev_hlc, true, 0)
}

fn clock() -> HlcClock {
    HlcClock::new(DeviceId([9; 16]))
}

fn remote(store: &mut MemoryStore, incoming: Vec<EncryptedItem>) -> MergeReport {
    apply_remote(store, &mut clock(), incoming, NOW)
}

fn stored(store: &MemoryStore, id: u128) -> StoredItem {
    store.get(&uuid(id)).expect("item is in the store")
}

fn hlcs(versions: &[EncryptedItem]) -> Vec<Hlc> {
    versions.iter().map(|v| v.hlc).collect()
}

// ---------------------------------------------------------------------------
// Real envelopes, for the verified merge
// ---------------------------------------------------------------------------

fn account_key() -> SecretKey32 {
    SecretKey32::from_bytes([7; 32])
}

fn other_key() -> SecretKey32 {
    SecretKey32::from_bytes([8; 32])
}

fn note(id: u128) -> Item {
    Item {
        id: uuid(id),
        kind: ItemKind::SecureNote,
        name: format!("note {id}"),
        folder_id: None,
        favorite: false,
        icon: None,
        notes: "private text".into(),
        custom_fields: Vec::new(),
        password_history: Vec::new(),
        created_ms: 1,
        updated_ms: 1,
    }
}

fn sealed(id: u128, hlc: Hlc, prev_hlc: Option<Hlc>) -> EncryptedItem {
    encrypt_item(&account_key(), &note(id), hlc, prev_hlc).expect("encrypts")
}

fn verified(
    store: &mut MemoryStore,
    clock: &mut HlcClock,
    incoming: Vec<EncryptedItem>,
) -> MergeReport {
    apply_remote_verified(store, clock, &account_key(), incoming, NOW)
}

// ---------------------------------------------------------------------------
// Insert, idempotence, ordering
// ---------------------------------------------------------------------------

#[test]
fn new_item_inserted() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);

    let report = remote(&mut store, vec![v1.clone()]);

    assert_eq!(
        report,
        MergeReport {
            applied: vec![uuid(1)],
            ..MergeReport::default()
        }
    );
    let item = stored(&store, 1);
    assert_eq!(item.current, v1);
    assert!(item.history.is_empty());
    assert!(!item.conflict);
    assert!(item.local_seq > 0);
}

#[test]
fn same_version_twice_is_ignored() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    remote(&mut store, vec![v1.clone()]);
    let before = stored(&store, 1);

    let report = remote(&mut store, vec![v1.clone()]);

    assert!(report.applied.is_empty());
    assert_eq!(report.ignored, vec![uuid(1)]);
    assert_eq!(
        stored(&store, 1),
        before,
        "an idempotent merge must not touch the item, local_seq included"
    );
    assert!(store.changed_since(before.local_seq).is_empty());
}

#[test]
fn newer_wins_older_goes_to_history() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    let v2 = live(1, at(20), Some(v1.hlc));
    remote(&mut store, vec![v1.clone()]);
    let seq_after_v1 = stored(&store, 1).local_seq;

    let report = remote(&mut store, vec![v2.clone()]);

    assert_eq!(report.applied, vec![uuid(1)]);
    let item = stored(&store, 1);
    assert_eq!(item.current, v2);
    assert_eq!(item.history, vec![v1]);
    assert!(
        item.local_seq > seq_after_v1,
        "a new current needs a new local_seq"
    );
}

#[test]
fn older_remote_goes_to_history_not_current() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    let v2 = live(1, at(20), Some(v1.hlc));
    remote(&mut store, vec![v2.clone()]);
    let seq_after_v2 = stored(&store, 1).local_seq;

    let report = remote(&mut store, vec![v1.clone()]);

    assert_eq!(report.applied, vec![uuid(1)]);
    let item = stored(&store, 1);
    assert_eq!(item.current, v2);
    assert_eq!(item.history, vec![v1]);
    assert!(!item.conflict);
    assert_eq!(
        item.local_seq, seq_after_v2,
        "the current version did not change, so there is nothing new to push"
    );
}

#[test]
fn history_is_sorted_by_hlc_whatever_the_arrival_order() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    let v2 = live(1, at(20), Some(v1.hlc));
    let v3 = live(1, at(30), Some(v2.hlc));
    let v4 = live(1, at(40), Some(v3.hlc));

    remote(&mut store, vec![v3, v1.clone(), v4.clone(), v2.clone()]);

    let item = stored(&store, 1);
    assert_eq!(item.current, v4);
    assert_eq!(hlcs(&item.history), vec![at(10), at(20), at(30)]);
    assert!(!item.conflict);
}

// ---------------------------------------------------------------------------
// Conflicts
// ---------------------------------------------------------------------------

#[test]
fn sequential_edit_is_not_conflict() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    let v2 = live(1, at(20), Some(v1.hlc));
    remote(&mut store, vec![v1]);

    let report = remote(&mut store, vec![v2]);

    assert!(!stored(&store, 1).conflict);
    assert!(report.conflicts.is_empty());
}

#[test]
fn concurrent_edits_keep_both_and_flag_conflict() {
    let mut store = MemoryStore::new();
    let base = live(1, at(10), None);
    // Two devices edit the same base version.
    let left = live(1, hlc(20, 0, 1), Some(base.hlc));
    let right = live(1, hlc(20, 0, 2), Some(base.hlc));
    remote(&mut store, vec![base.clone(), left.clone()]);
    assert!(!stored(&store, 1).conflict);

    let report = remote(&mut store, vec![right.clone()]);

    let item = stored(&store, 1);
    assert_eq!(item.current, right, "the greatest hlc wins");
    assert_eq!(item.history, vec![base, left], "the loser is kept");
    assert!(item.conflict);
    assert_eq!(report.applied, vec![uuid(1)]);
    assert_eq!(report.conflicts, vec![uuid(1)]);
}

#[test]
fn concurrent_edits_are_flagged_in_either_arrival_order() {
    let base = live(1, at(10), None);
    let left = live(1, hlc(20, 0, 1), Some(base.hlc));
    let right = live(1, hlc(20, 0, 2), Some(base.hlc));

    let mut winner_last = MemoryStore::new();
    remote(
        &mut winner_last,
        vec![base.clone(), left.clone(), right.clone()],
    );
    let mut winner_first = MemoryStore::new();
    remote(&mut winner_first, vec![base, right.clone(), left]);

    for store in [&winner_last, &winner_first] {
        let item = stored(store, 1);
        assert_eq!(item.current, right);
        assert!(item.conflict);
    }
}

#[test]
fn late_arrival_of_the_missing_version_clears_the_conflict() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    let v2 = live(1, at(20), Some(v1.hlc));
    let v3 = live(1, at(30), Some(v2.hlc));

    // v2 is not here yet: v3 does not follow the newest version we know.
    remote(&mut store, vec![v1, v3]);
    assert!(stored(&store, 1).conflict);

    let report = remote(&mut store, vec![v2]);

    assert!(!stored(&store, 1).conflict);
    assert_eq!(report.applied, vec![uuid(1)]);
    assert!(report.conflicts.is_empty());
}

// ---------------------------------------------------------------------------
// Tombstones
// ---------------------------------------------------------------------------

#[test]
fn tombstone_newer_deletes() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    let gone = dead(1, at(20), Some(v1.hlc));
    remote(&mut store, vec![v1.clone()]);

    remote(&mut store, vec![gone.clone()]);

    let item = stored(&store, 1);
    assert_eq!(item.current, gone);
    assert!(item.current.deleted);
    assert_eq!(item.history, vec![v1]);
    assert!(!item.conflict);
}

#[test]
fn edit_newer_than_tombstone_resurrects() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    let gone = dead(1, at(20), Some(v1.hlc));
    let back = live(1, at(30), Some(gone.hlc));
    remote(&mut store, vec![v1, gone.clone()]);

    remote(&mut store, vec![back.clone()]);

    let item = stored(&store, 1);
    assert_eq!(item.current, back);
    assert!(!item.current.deleted);
    assert_eq!(item.history.last(), Some(&gone));
    assert!(!item.conflict);
}

#[test]
fn older_edit_does_not_resurrect_a_tombstone() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    let gone = dead(1, at(30), Some(v1.hlc));
    // A concurrent edit of v1, older than the deletion.
    let stray = live(1, at(20), Some(v1.hlc));
    remote(&mut store, vec![v1, gone.clone()]);

    remote(&mut store, vec![stray]);

    let item = stored(&store, 1);
    assert_eq!(item.current, gone);
    assert!(
        item.conflict,
        "the deletion did not follow the stray edit: that is a conflict"
    );
}

// ---------------------------------------------------------------------------
// History cap
// ---------------------------------------------------------------------------

/// `count` versions of item 1 at wall time 1..=count, each following the previous one.
fn chain(count: u64) -> Vec<EncryptedItem> {
    let mut versions: Vec<EncryptedItem> = Vec::new();
    for wall in 1..=count {
        let prev = versions.last().map(|v| v.hlc);
        versions.push(live(1, at(wall), prev));
    }
    versions
}

#[test]
fn history_cap_is_twenty() {
    assert_eq!(HISTORY_CAP, 20);
}

#[test]
fn history_capped_at_20_keeps_most_recent() {
    let mut store = MemoryStore::new();
    let versions = chain(25);
    for v in &versions {
        remote(&mut store, vec![v.clone()]);
    }

    let item = stored(&store, 1);
    assert_eq!(item.current, versions[24]);
    assert_eq!(item.history.len(), HISTORY_CAP);
    assert_eq!(
        item.history,
        versions[4..24].to_vec(),
        "the 20 versions just before the current one"
    );
    assert!(!item.conflict);
}

#[test]
fn history_cap_applies_when_everything_arrives_at_once_too() {
    let mut store = MemoryStore::new();
    let mut versions = chain(25);
    versions.reverse();

    remote(&mut store, versions.clone());

    let item = stored(&store, 1);
    assert_eq!(item.current.hlc, at(25));
    assert_eq!(hlcs(&item.history), (5..=24).map(at).collect::<Vec<_>>());
}

#[test]
fn a_version_older_than_the_whole_history_is_ignored() {
    let mut store = MemoryStore::new();
    let versions = chain(25);
    remote(&mut store, versions.clone());
    let before = stored(&store, 1);

    // v1 fell off the history long ago: delivering it again changes nothing.
    let report = remote(&mut store, vec![versions[0].clone()]);

    assert_eq!(report.ignored, vec![uuid(1)]);
    assert!(report.applied.is_empty());
    assert_eq!(stored(&store, 1), before);
}

// ---------------------------------------------------------------------------
// Several items, local_seq, changed_since
// ---------------------------------------------------------------------------

#[test]
fn items_are_merged_independently() {
    let mut store = MemoryStore::new();
    let a1 = live(1, at(10), None);
    let b1 = live(2, at(5), None);
    let a2 = live(1, at(20), Some(a1.hlc));

    let report = remote(&mut store, vec![a1, b1.clone(), a2.clone()]);

    assert_eq!(report.applied, vec![uuid(1), uuid(2), uuid(1)]);
    assert_eq!(stored(&store, 1).current, a2);
    assert_eq!(stored(&store, 2).current, b1);
    assert!(stored(&store, 2).history.is_empty());
}

#[test]
fn local_seq_increases_with_each_new_current() {
    let mut store = MemoryStore::new();
    remote(&mut store, vec![live(1, at(10), None)]);
    let first = stored(&store, 1).local_seq;
    remote(&mut store, vec![live(2, at(10), None)]);
    let second = stored(&store, 2).local_seq;
    remote(&mut store, vec![live(1, at(20), Some(at(10)))]);
    let third = stored(&store, 1).local_seq;

    assert!(first < second);
    assert!(second < third);
}

#[test]
fn changed_since_returns_the_current_versions_after_a_seq() {
    let mut store = MemoryStore::new();
    let a1 = live(1, at(10), None);
    let b1 = live(2, at(10), None);
    remote(&mut store, vec![a1.clone(), b1.clone()]);
    let mark = stored(&store, 2).local_seq;
    let a2 = live(1, at(20), Some(a1.hlc));
    remote(&mut store, vec![a2.clone()]);

    assert_eq!(store.changed_since(mark), vec![a2.clone()]);
    let mut everything = store.changed_since(0);
    everything.sort_by_key(|e| e.id);
    assert_eq!(everything, vec![a2, b1]);
    assert!(store.changed_since(stored(&store, 1).local_seq).is_empty());
}

#[test]
fn changed_since_hands_out_only_the_current_version() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    let v2 = live(1, at(20), Some(v1.hlc));
    remote(&mut store, vec![v1, v2.clone()]);

    assert_eq!(store.changed_since(0), vec![v2]);
}

// ---------------------------------------------------------------------------
// apply_local
// ---------------------------------------------------------------------------

#[test]
fn apply_local_inserts_and_supersedes() {
    let mut store = MemoryStore::new();
    let v1 = live(1, at(10), None);
    let v2 = live(1, at(20), Some(v1.hlc));

    apply_local(&mut store, v1.clone());
    assert_eq!(stored(&store, 1).current, v1);
    let seq1 = stored(&store, 1).local_seq;

    apply_local(&mut store, v2.clone());
    let item = stored(&store, 1);
    assert_eq!(item.current, v2);
    assert_eq!(item.history, vec![v1]);
    assert!(!item.conflict);
    assert!(item.local_seq > seq1);
}

#[test]
fn apply_local_follows_the_same_rules_as_remote() {
    // Same versions, one store through apply_local, the other through apply_remote.
    let base = live(1, at(10), None);
    let left = live(1, hlc(20, 0, 1), Some(base.hlc));
    let right = live(1, hlc(20, 0, 2), Some(base.hlc));
    let gone = dead(2, at(5), None);

    let mut local = MemoryStore::new();
    for v in [&base, &right, &gone, &left, &base] {
        apply_local(&mut local, v.clone());
    }
    let mut via_remote = MemoryStore::new();
    remote(&mut via_remote, vec![base.clone(), right, gone, left, base]);

    for id in [1, 2] {
        let (a, b) = (stored(&local, id), stored(&via_remote, id));
        assert_eq!(
            (a.current, a.history, a.conflict),
            (b.current, b.history, b.conflict)
        );
    }
}

// ---------------------------------------------------------------------------
// Clock handling
// ---------------------------------------------------------------------------

#[test]
fn remote_merge_moves_the_clock_past_what_it_saw() {
    let mut store = MemoryStore::new();
    let mut clock = clock();
    let seen = hlc(NOW + 5_000, 7, 3);

    apply_remote(&mut store, &mut clock, vec![live(1, seen, None)], NOW);

    // The next local edit is ordered after the remote version it follows.
    assert!(clock.tick(NOW) > seen);
}

#[test]
fn skewed_remote_is_stored_and_reported() {
    let mut store = MemoryStore::new();
    let mut clock = clock();
    let before = clock.last();
    let far_future = at(NOW + MAX_DRIFT_MS + 1);
    let v = live(1, far_future, None);

    let report = apply_remote(&mut store, &mut clock, vec![v.clone()], NOW);

    assert_eq!(report.skewed, vec![uuid(1)]);
    assert_eq!(
        report.applied,
        vec![uuid(1)],
        "a skewed version is still merged"
    );
    assert_eq!(stored(&store, 1).current, v);
    assert_eq!(
        clock.last(),
        before,
        "a skewed timestamp must not drag the clock"
    );
}

#[test]
fn a_remote_just_inside_the_drift_limit_is_not_skewed() {
    let mut store = MemoryStore::new();
    let report = remote(&mut store, vec![live(1, at(NOW + MAX_DRIFT_MS), None)]);

    assert!(report.skewed.is_empty());
    assert_eq!(report.applied, vec![uuid(1)]);
}

// ---------------------------------------------------------------------------
// Same hlc, different content
// ---------------------------------------------------------------------------

#[test]
fn same_hlc_different_content_converges() {
    // Two records claiming the same hlc but not the same content: only a bug or a forgery gets
    // here, yet every device must still end up with the same one.
    let a = raw(1, at(10), None, false, 1);
    let b = raw(1, at(10), None, false, 2);
    let c = raw(1, at(10), None, true, 2);

    let mut orders: Vec<Vec<EncryptedItem>> = Vec::new();
    for order in [
        [0, 1, 2],
        [2, 1, 0],
        [1, 0, 2],
        [1, 2, 0],
        [0, 2, 1],
        [2, 0, 1],
    ] {
        orders.push(order.iter().map(|&i| [&a, &b, &c][i].clone()).collect());
    }

    let mut results = Vec::new();
    for order in orders {
        // One batch, and one version at a time.
        let mut batch = MemoryStore::new();
        remote(&mut batch, order.clone());
        let mut one_by_one = MemoryStore::new();
        for v in order {
            remote(&mut one_by_one, vec![v]);
        }
        for store in [batch, one_by_one] {
            let item = stored(&store, 1);
            assert!(item.history.is_empty(), "the loser is dropped, not kept");
            results.push(item.current);
        }
    }

    assert!(results.windows(2).all(|pair| pair[0] == pair[1]));
    // The larger serialization wins; both live variants and the tombstone are candidates.
    let expected = [&a, &b, &c]
        .into_iter()
        .max_by_key(|e| serde_json::to_vec(e).unwrap())
        .unwrap()
        .clone();
    assert_eq!(results[0], expected);
}

// ---------------------------------------------------------------------------
// Verified merge
// ---------------------------------------------------------------------------

#[test]
fn valid_items_applied_by_verified_merge() {
    let mut store = MemoryStore::new();
    let mut clock = clock();
    let v1 = sealed(1, at(10), None);
    let v2 = encrypt_item(&account_key(), &note(1), at(20), Some(v1.hlc)).unwrap();
    let gone = tombstone(&account_key(), uuid(2), at(15), None);

    let report = verified(
        &mut store,
        &mut clock,
        vec![v1.clone(), v2.clone(), gone.clone()],
    );

    assert_eq!(report.applied, vec![uuid(1), uuid(1), uuid(2)]);
    assert!(report.rejected.is_empty());
    assert!(report.ignored.is_empty());
    assert_eq!(stored(&store, 1).current, v2);
    assert_eq!(stored(&store, 1).history, vec![v1]);
    assert_eq!(stored(&store, 2).current, gone);
}

#[test]
fn forged_tombstone_is_rejected_by_verified_merge() {
    let mut store = MemoryStore::new();
    let mut clock = clock();
    let real = sealed(1, at(10), None);
    verified(&mut store, &mut clock, vec![real.clone()]);
    let before = stored(&store, 1);
    let clock_before = clock.last();

    // A server (or anyone without the account key) deletes the item in the future.
    let forged = tombstone(&other_key(), uuid(1), at(20), Some(real.hlc));
    let report = verified(&mut store, &mut clock, vec![forged]);

    assert_eq!(report.rejected, vec![uuid(1)]);
    assert!(report.applied.is_empty());
    assert!(report.ignored.is_empty());
    assert_eq!(stored(&store, 1), before, "the forgery must leave no trace");
    assert!(!stored(&store, 1).current.deleted);
    assert_eq!(
        clock.last(),
        clock_before,
        "a rejected record must not move the clock"
    );
}

#[test]
fn a_live_item_with_its_deleted_flag_flipped_is_rejected() {
    let mut store = MemoryStore::new();
    let mut clock = clock();
    let real = sealed(1, at(10), None);
    let mut flipped = sealed(1, at(20), Some(real.hlc));
    flipped.deleted = true;
    flipped.wrapped_item_key.clear();

    let report = verified(&mut store, &mut clock, vec![real, flipped]);

    assert_eq!(report.rejected, vec![uuid(1)]);
    assert!(!stored(&store, 1).current.deleted);
}

#[test]
fn tampered_item_is_rejected() {
    let mut store = MemoryStore::new();
    let mut clock = clock();

    let mut altered_blob = sealed(1, at(10), None);
    let last = altered_blob.blob.len() - 1;
    altered_blob.blob[last] ^= 1;

    let mut moved = sealed(2, at(10), None);
    moved.id = uuid(3);

    let mut replayed = sealed(4, at(10), None);
    replayed.hlc = at(99);

    let mut rewritten_lineage = sealed(5, at(10), None);
    rewritten_lineage.prev_hlc = Some(at(1));

    let wrong_account = encrypt_item(&other_key(), &note(6), at(10), None).unwrap();

    let report = verified(
        &mut store,
        &mut clock,
        vec![
            altered_blob,
            moved,
            replayed,
            rewritten_lineage,
            wrong_account,
        ],
    );

    assert_eq!(
        report.rejected,
        vec![uuid(1), uuid(3), uuid(4), uuid(5), uuid(6)]
    );
    assert!(report.applied.is_empty());
    assert!(store.changed_since(0).is_empty(), "nothing was stored");
}

#[test]
fn verified_merge_keeps_the_good_records_of_a_mixed_batch() {
    let mut store = MemoryStore::new();
    let mut clock = clock();
    let good = sealed(1, at(10), None);
    let forged = tombstone(&other_key(), uuid(2), at(10), None);
    let also_good = sealed(3, at(10), None);

    let report = verified(
        &mut store,
        &mut clock,
        vec![good.clone(), forged, also_good.clone()],
    );

    assert_eq!(report.applied, vec![uuid(1), uuid(3)]);
    assert_eq!(report.rejected, vec![uuid(2)]);
    assert_eq!(stored(&store, 1).current, good);
    assert_eq!(stored(&store, 3).current, also_good);
    assert!(store.get(&uuid(2)).is_none());
}

#[test]
fn verified_merge_still_reports_skew_and_conflicts() {
    let mut store = MemoryStore::new();
    let mut clock = clock();
    let base = sealed(1, at(10), None);
    let left = sealed(1, hlc(20, 0, 1), Some(base.hlc));
    let right = sealed(1, hlc(20, 0, 2), Some(base.hlc));
    let skewed = sealed(2, at(NOW + MAX_DRIFT_MS + 1), None);

    let report = verified(
        &mut store,
        &mut clock,
        vec![base, left, right, skewed.clone()],
    );

    assert_eq!(report.conflicts, vec![uuid(1)]);
    assert_eq!(report.skewed, vec![uuid(2)]);
    assert_eq!(stored(&store, 2).current, skewed);
}

#[test]
fn verified_merge_is_idempotent() {
    let mut store = MemoryStore::new();
    let mut clock = clock();
    let v1 = sealed(1, at(10), None);
    verified(&mut store, &mut clock, vec![v1.clone()]);

    let report = verified(&mut store, &mut clock, vec![v1]);

    assert_eq!(report.ignored, vec![uuid(1)]);
    assert!(report.applied.is_empty());
    assert!(report.rejected.is_empty());
}

// ---------------------------------------------------------------------------
// Convergence
// ---------------------------------------------------------------------------

/// A generated version, before it is given a lineage.
#[derive(Debug, Clone)]
struct Draft {
    item: u8,
    wall_ms: u64,
    counter: u32,
    device: u8,
    deleted: bool,
    /// Which earlier version of the same item this one follows (modulo how many there are).
    follows: Option<usize>,
}

fn arb_draft() -> impl Strategy<Value = Draft> {
    (
        0u8..3,
        1u64..40,
        0u32..3,
        1u8..4,
        prop::bool::weighted(0.2),
        prop::option::weighted(0.8, 0usize..64),
    )
        .prop_map(|(item, wall_ms, counter, device, deleted, follows)| Draft {
            item,
            wall_ms,
            counter,
            device,
            deleted,
            follows,
        })
}

/// Turns drafts into versions whose `prev_hlc` points at an earlier version of the same item:
/// chains, forks (two versions following the same one: concurrent edits), tombstones in the
/// middle of a chain, duplicated hlcs. Up to 60 versions over 3 items: enough to overflow the
/// history of an item.
fn build(drafts: &[Draft]) -> Vec<EncryptedItem> {
    let mut versions: Vec<EncryptedItem> = Vec::new();
    for draft in drafts {
        let id = uuid(u128::from(draft.item) + 1);
        let earlier: Vec<Hlc> = versions
            .iter()
            .filter(|v| v.id == id)
            .map(|v| v.hlc)
            .collect();
        let prev_hlc = draft
            .follows
            .filter(|_| !earlier.is_empty())
            .map(|k| earlier[k % earlier.len()]);
        let version_hlc = hlc(draft.wall_ms, draft.counter, draft.device);
        // The blob stands for the content: a deletion and a live edit never share it.
        versions.push(raw(
            u128::from(draft.item) + 1,
            version_hlc,
            prev_hlc,
            draft.deleted,
            u8::from(draft.deleted) + 2 * draft.device,
        ));
    }
    versions
}

fn arb_scenario() -> impl Strategy<Value = (Vec<EncryptedItem>, Vec<EncryptedItem>)> {
    prop::collection::vec(arb_draft(), 1..60)
        .prop_map(|drafts| build(&drafts))
        .prop_flat_map(|versions| {
            (
                Just(versions.clone()).prop_shuffle(),
                Just(versions).prop_shuffle(),
            )
        })
}

fn state(store: &MemoryStore, id: Uuid) -> Option<(EncryptedItem, Vec<EncryptedItem>, bool)> {
    store
        .get(&id)
        .map(|item| (item.current, item.history, item.conflict))
}

proptest! {
    #[test]
    fn merge_converges_in_any_order((first, second) in arb_scenario()) {
        // One store takes everything in a single batch, the other one version at a time.
        let mut batch = MemoryStore::new();
        apply_remote(&mut batch, &mut clock(), first.clone(), NOW);
        let mut one_by_one = MemoryStore::new();
        let mut c = clock();
        for v in second {
            apply_remote(&mut one_by_one, &mut c, vec![v], NOW);
        }

        for n in 1..=3u128 {
            let id = uuid(n);
            let (a, b) = (state(&batch, id), state(&one_by_one, id));
            prop_assert_eq!(&a, &b);

            let delivered: Vec<&EncryptedItem> = first.iter().filter(|v| v.id == id).collect();
            let Some((current, history, conflict)) = a else {
                prop_assert!(delivered.is_empty());
                continue;
            };

            // Properties of the result, independent of the order of arrival.
            let newest = delivered.iter().map(|v| v.hlc).max().unwrap();
            prop_assert_eq!(current.hlc, newest);
            prop_assert!(history.len() <= HISTORY_CAP);
            prop_assert!(history.windows(2).all(|w| w[0].hlc < w[1].hlc));
            prop_assert!(history.iter().all(|v| v.hlc < current.hlc));
            prop_assert_eq!(
                conflict,
                history.last().is_some_and(|h| current.prev_hlc != Some(h.hlc))
            );
        }
    }

    #[test]
    fn merging_twice_changes_nothing((versions, _) in arb_scenario()) {
        let mut store = MemoryStore::new();
        apply_remote(&mut store, &mut clock(), versions.clone(), NOW);
        let snapshot: Vec<_> = (1..=3u128).map(|n| store.get(&uuid(n))).collect();

        let report = apply_remote(&mut store, &mut clock(), versions.clone(), NOW);

        prop_assert!(report.applied.is_empty());
        prop_assert_eq!(report.ignored.len(), versions.len());
        let after: Vec<_> = (1..=3u128).map(|n| store.get(&uuid(n))).collect();
        prop_assert_eq!(snapshot, after);
    }
}
